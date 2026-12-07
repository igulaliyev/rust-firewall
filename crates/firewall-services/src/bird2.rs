//! Типизированный `Zero-Shell` адаптер `BIRD 2` (`/run/bird/bird.ctl`):
//! компиляция Rust AST в канонический конфиг (`TCP-AO`, `RFC 8212`, `RFC 9234 OTC`, `RPKI-RTR` в `vrf-mgmt`,
//! `BFD`, `OSPF stub`, `HA Standby Graceful Shutdown 65535:0`, `RTBH`/`FlowSpec` под `Policy Guard`)
//! и двухфазная транзакция `configure check` -> `configure` без `/bin/sh` и `birdc`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{BufRead as _, BufReader, Write as _};
use std::net::IpAddr;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use firewall_config::{
    AddressFamily, BgpAuthMode, BgpHaStandbyMode, BgpRole, FlowSpecRuleConfig, MaxPrefixAction,
    PrefixListConfig,
};
use ipnet::IpNet;
use policy_ir::PolicyIr;
use serde::{Deserialize, Serialize};

use crate::ServiceError;

/// Проверяет идентификатор `BIRD 2` на допустимые безопасные символы (защита от инъекции в конфиг).
fn validate_bird_ident(name: &str) -> Result<(), ServiceError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(ServiceError::InvalidConfig(format!(
            "недопустимый идентификатор BIRD 2: '{name}'"
        )));
    }
    Ok(())
}

fn validate_bird_secret(key_ref: &str, secret: &str) -> Result<(), ServiceError> {
    if secret.is_empty()
        || secret.len() > 256
        || secret
            .bytes()
            .any(|b| b == b'"' || b == b'\\' || b == b'\n' || b == b'\r' || b < 0x20 || b == 0x7F)
    {
        return Err(ServiceError::InvalidConfig(format!(
            "недопустимое значение секрета BIRD 2 для '{key_ref}' (пусто или содержит кавычки/управляющие символы)"
        )));
    }
    Ok(())
}

fn sanitize_bird_ident(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

/// Генерирует канонический конфиг `BIRD 2` из скомпилированного `PolicyIr`.
/// При `standby_mode = true` применяет деградированный профиль анонсов (`Graceful Shutdown 65535:0` + `AS-PATH prepend` + `OSPF stub router yes`).
pub fn render_bird2_config(
    ir: &PolicyIr,
    standby_mode: bool,
    secrets: &BTreeMap<String, String>,
) -> Result<String, ServiceError> {
    let Some(dyn_cfg) = &ir.dynamic_routing else {
        return Err(ServiceError::InvalidConfig(
            "секция dynamic_routing не сконфигурирована".to_owned(),
        ));
    };
    validate_bird_ident(&dyn_cfg.router_id)?;

    let mut out = String::with_capacity(4096);
    let _ = writeln!(
        out,
        "# Автоматически сгенерировано rust-firewall (BIRD 2 Zero-Shell AST)"
    );
    let _ = writeln!(out, "router id {};", dyn_cfg.router_id);
    let _ = writeln!(out, "protocol device {{ scan time 10; }}");
    let _ = writeln!(out, "protocol direct {{ ipv4; ipv6; }}");

    // Kernel sync строго в таблицу main с ECMP L4 hash при включённом ecmp_l4_hash
    let _ = writeln!(out, "protocol kernel kernel_v4 {{");
    let _ = writeln!(out, "    ipv4 {{ export all; import none; }};");
    if dyn_cfg.ecmp_l4_hash {
        let _ = writeln!(out, "    merge paths on;");
    }
    let _ = writeln!(out, "}}");
    let _ = writeln!(out, "protocol kernel kernel_v6 {{");
    let _ = writeln!(out, "    ipv6 {{ export all; import none; }};");
    if dyn_cfg.ecmp_l4_hash {
        let _ = writeln!(out, "    merge paths on;");
    }
    let _ = writeln!(out, "}}");

    // RPKI-RTR строго в `vrf "vrf-mgmt"` (`ROUTE-01..03`)
    if dyn_cfg.rpki.enabled {
        let _ = writeln!(out, "roa4 table rpki_roa4;");
        let _ = writeln!(out, "roa6 table rpki_roa6;");
        for (idx, val) in dyn_cfg.rpki.validators.iter().enumerate() {
            validate_bird_ident(&val.vrf)?;
            let _ = writeln!(out, "protocol rpki rpki_val_{idx} {{");
            let _ = writeln!(out, "    vrf \"{}\";", val.vrf);
            let _ = writeln!(out, "    roa4 {{ table rpki_roa4; }};");
            let _ = writeln!(out, "    roa6 {{ table rpki_roa6; }};");
            let _ = writeln!(out, "    remote \"{}\" port {};", val.address, val.port);
            let _ = writeln!(out, "    expire {};", dyn_cfg.rpki.stale_ttl_sec);
            let _ = writeln!(out, "}}");
        }
    }

    // BFD (< 300 мс)
    if !dyn_cfg.bfd_profiles.is_empty() {
        let _ = writeln!(out, "protocol bfd {{");
        for bp in &dyn_cfg.bfd_profiles {
            validate_bird_ident(&bp.name)?;
            let _ = writeln!(out, "    # profile: {}", bp.name);
            let _ = writeln!(out, "    interface \"*\" {{");
            let _ = writeln!(out, "        min rx interval {} ms;", bp.min_rx_ms);
            let _ = writeln!(out, "        min tx interval {} ms;", bp.min_tx_ms);
            let _ = writeln!(out, "        multiplier {};", bp.detect_multiplier);
            let _ = writeln!(out, "    }};");
        }
        let _ = writeln!(out, "}}");
    }

    // Prefix-lists -> функции фильтрации BIRD 2
    let pl_map: BTreeMap<&str, &PrefixListConfig> = dyn_cfg
        .prefix_lists
        .iter()
        .map(|p| (p.name.as_str(), p))
        .collect();
    for pl in &dyn_cfg.prefix_lists {
        validate_bird_ident(&pl.name)?;
        let fn_name = sanitize_bird_ident(&pl.name);
        let _ = writeln!(out, "function pl_{fn_name}() -> bool {{");
        let mut sorted = pl.entries.clone();
        sorted.sort_by_key(|e| e.seq);
        for e in sorted {
            let ret = if e.permit { "true" } else { "false" };
            let max_len = match e.cidr {
                IpNet::V4(_) => 32u8,
                IpNet::V6(_) => 128u8,
            };
            let base_len = e.cidr.prefix_len();
            let matcher = if e.ge.is_some() || e.le.is_some() {
                let ge = e.ge.unwrap_or(base_len);
                let le = e.le.unwrap_or(max_len);
                if ge < base_len || le > max_len || ge > le {
                    return Err(ServiceError::InvalidConfig(format!(
                        "некорректный диапазон ge={ge}/le={le} для префикса {} в prefix_list '{}'",
                        e.cidr, pl.name
                    )));
                }
                format!("{} {{{ge},{le}}}", e.cidr)
            } else if base_len == max_len {
                format!("{}", e.cidr)
            } else {
                format!("{}+", e.cidr)
            };
            let _ = writeln!(out, "    if net ~ [ {matcher} ] then return {ret};");
        }
        let _ = writeln!(out, "    return false;");
        let _ = writeln!(out, "}}");
    }

    // BGP (RFC 8212 default-deny, RFC 9234 OTC, TCP-AO HMAC-SHA256, RPKI ROV strict, Graceful Shutdown)
    if dyn_cfg.bgp.enabled {
        let local_as = dyn_cfg.bgp.local_as;
        // Policy Guard для RTBH префиксов (IPv4 и IPv6)
        let safe_rtbh = filter_rtbh_with_policy_guard(ir, &dyn_cfg.bgp.rtbh_prefixes);
        let rtbh_v4: Vec<IpNet> = safe_rtbh
            .iter()
            .copied()
            .filter(|p| matches!(p, IpNet::V4(_)))
            .collect();
        if !rtbh_v4.is_empty() {
            let _ = writeln!(out, "protocol static rtbh_v4 {{");
            let _ = writeln!(out, "    ipv4;");
            for pfx in &rtbh_v4 {
                let _ = writeln!(out, "    route {pfx} blackhole;");
            }
            let _ = writeln!(out, "}}");
        }
        let rtbh_v6: Vec<IpNet> = safe_rtbh
            .iter()
            .copied()
            .filter(|p| matches!(p, IpNet::V6(_)))
            .collect();
        if !rtbh_v6.is_empty() {
            let _ = writeln!(out, "protocol static rtbh_v6 {{");
            let _ = writeln!(out, "    ipv6;");
            for pfx in &rtbh_v6 {
                let _ = writeln!(out, "    route {pfx} blackhole;");
            }
            let _ = writeln!(out, "}}");
        }

        for n in dyn_cfg.bgp.neighbors.iter().filter(|n| n.enabled) {
            validate_bird_ident(&n.id)?;
            validate_bird_ident(&n.interface)?;
            let proto_name = format!("bgp_{}", sanitize_bird_ident(&n.id));
            let is_v6 = n.peer_ip.is_ipv6();
            let afi = if is_v6 { "ipv6" } else { "ipv4" };
            let _ = writeln!(out, "protocol bgp {proto_name} {{");
            if let Some(desc) = &n.description {
                let safe_desc: String = desc
                    .chars()
                    .filter(|c| !c.is_control() && *c != '"' && *c != '\\')
                    .take(64)
                    .collect();
                if !safe_desc.is_empty() {
                    let _ = writeln!(out, "    description \"{safe_desc}\";");
                }
            }
            let _ = writeln!(out, "    local as {local_as};");
            let _ = writeln!(out, "    neighbor {} as {};", n.peer_ip, n.remote_as);
            let _ = writeln!(out, "    interface \"{}\";", n.interface);
            if let Some(role) = n.bgp_role {
                let role_str = match role {
                    BgpRole::Customer => "customer",
                    BgpRole::Provider => "provider",
                    BgpRole::Peer => "peer",
                };
                let _ = writeln!(out, "    local role {role_str};");
            }
            if n.gtsm_hops == 1 {
                let _ = writeln!(out, "    ttl security on;");
            }
            if dyn_cfg.bgp.graceful_restart {
                let _ = writeln!(out, "    graceful restart on;");
            }
            if n.bfd_profile.is_some() {
                let _ = writeln!(out, "    bfd on;");
            }
            if let Some(auth) = &n.auth {
                let key_val = secrets
                    .get(&auth.key_ref)
                    .map(String::as_str)
                    .ok_or_else(|| {
                        ServiceError::InvalidConfig(format!(
                            "отсутствует секрет BGP auth key_ref '{}'",
                            auth.key_ref
                        ))
                    })?;
                validate_bird_secret(&auth.key_ref, key_val)?;
                match auth.mode {
                    BgpAuthMode::TcpAo => {
                        let _ = writeln!(out, "    authentication ao;");
                        let _ = writeln!(
                            out,
                            "    password \"{key_val}\" {{ id 1; algorithm hmac sha256; }};"
                        );
                    }
                    BgpAuthMode::TcpMd5Legacy => {
                        let _ = writeln!(out, "    password \"{key_val}\";");
                    }
                }
            }

            let _ = writeln!(out, "    {afi} {{");
            // RFC 8212: default-deny при отсутствии явной политики!
            match n
                .import_policy
                .as_deref()
                .filter(|p| pl_map.contains_key(*p))
            {
                Some(pl_name) => {
                    let f = sanitize_bird_ident(pl_name);
                    if dyn_cfg.rpki.enabled && dyn_cfg.rpki.rov_strict {
                        let roa_tbl = if is_v6 { "rpki_roa6" } else { "rpki_roa4" };
                        let _ = writeln!(
                            out,
                            "        import filter {{ if roa_check({roa_tbl}, net, bgp_path.last) = ROA_INVALID then reject; if pl_{f}() then accept; reject; }};"
                        );
                    } else {
                        let _ = writeln!(out, "        import where pl_{f}();");
                    }
                }
                None => {
                    let _ = writeln!(out, "        import none;");
                }
            }
            match n
                .export_policy
                .as_deref()
                .filter(|p| pl_map.contains_key(*p))
            {
                Some(pl_name) => {
                    let f = sanitize_bird_ident(pl_name);
                    if standby_mode
                        && dyn_cfg.bgp.ha_standby_mode == BgpHaStandbyMode::DegradedAnnounce
                    {
                        let _ = writeln!(
                            out,
                            "        export filter {{ if !pl_{f}() then reject; bgp_community.add((65535, 0)); bgp_path.prepend({local_as}); bgp_med = 1000; accept; }};"
                        );
                    } else {
                        let _ = writeln!(out, "        export where pl_{f}();");
                    }
                }
                None => {
                    let _ = writeln!(out, "        export none;");
                }
            }
            if let Some(mp) = &n.max_prefix {
                let act = match mp.action {
                    MaxPrefixAction::Restart => "restart",
                    MaxPrefixAction::Disable => "disable",
                    MaxPrefixAction::WarnOnly => "warn",
                };
                let _ = writeln!(out, "        import limit {} action {act};", mp.limit);
            }
            let _ = writeln!(out, "    }};");
            if n.flowspec_rx {
                let fs_chan = match n.peer_ip {
                    std::net::IpAddr::V4(_) => "flow4",
                    std::net::IpAddr::V6(_) => "flow6",
                };
                let _ = writeln!(
                    out,
                    "    {fs_chan} {{ import limit 256 action disable; export none; }};"
                );
            }
            let _ = writeln!(out, "}}");
        }
    }

    // P2 Multi-Tenant VRF-Lite: пер-VRF таблицы `BIRD 2` строго БЕЗ `protocol pipe`
    // (меж-VRF маршрутизация контролируется исключительно через Netfilter `filter_forward` ACL!).
    for vrf_name in &dyn_cfg.allowed_tenant_vrfs {
        if let Some(tv) = ir.tenant_vrfs.iter().find(|t| &t.name == vrf_name) {
            validate_bird_ident(&tv.name)?;
            let safe_vrf = sanitize_bird_ident(&tv.name);
            let _ = writeln!(out, "ipv4 table t_vrf_{safe_vrf}_v4;");
            let _ = writeln!(out, "ipv6 table t_vrf_{safe_vrf}_v6;");
            let _ = writeln!(out, "protocol kernel kernel_vrf_{safe_vrf}_v4 {{");
            let _ = writeln!(out, "    vrf \"{}\";", tv.name);
            let _ = writeln!(out, "    kernel table {};", tv.table_id);
            let _ = writeln!(
                out,
                "    ipv4 {{ table t_vrf_{safe_vrf}_v4; export all; import none; }};"
            );
            let _ = writeln!(out, "}}");
            let _ = writeln!(out, "protocol kernel kernel_vrf_{safe_vrf}_v6 {{");
            let _ = writeln!(out, "    vrf \"{}\";", tv.name);
            let _ = writeln!(out, "    kernel table {};", tv.table_id);
            let _ = writeln!(
                out,
                "    ipv6 {{ table t_vrf_{safe_vrf}_v6; export all; import none; }};"
            );
            let _ = writeln!(out, "}}");
        }
    }

    // OSPF (`stub yes` по умолчанию, `stub router yes` на HA Standby)
    if dyn_cfg.ospf.enabled {
        let _ = writeln!(out, "protocol ospf v2 ospf_v4 {{");
        let _ = writeln!(
            out,
            "    ipv4 {{ import all; export where source = RTS_DEVICE; }};"
        );
        if standby_mode && dyn_cfg.ospf.ha_standby_stub_router {
            let _ = writeln!(out, "    stub router yes;");
        }
        for area in &dyn_cfg.ospf.areas {
            validate_bird_ident(&area.id)?;
            let _ = writeln!(out, "    area {} {{", area.id);
            for oif in &area.interfaces {
                validate_bird_ident(&oif.name)?;
                let _ = writeln!(out, "        interface \"{}\" {{", oif.name);
                if oif.point_to_point {
                    let _ = writeln!(out, "            type ptp;");
                }
                if oif.passive {
                    let _ = writeln!(out, "            stub yes;");
                }
                if oif.bfd_profile.is_some() {
                    let _ = writeln!(out, "            bfd yes;");
                }
                if let Some(key_ref) = &oif.auth_key_ref {
                    let k = secrets.get(key_ref).map(String::as_str).ok_or_else(|| {
                        ServiceError::InvalidConfig(format!(
                            "отсутствует секрет OSPF auth_key_ref '{key_ref}'"
                        ))
                    })?;
                    validate_bird_secret(key_ref, k)?;
                    let _ = writeln!(
                        out,
                        "            authentication cryptographic; password \"{k}\" {{ id 1; algorithm hmac sha256; }};"
                    );
                }
                let _ = writeln!(out, "        }};");
            }
            if dyn_cfg.ospf.stub_by_default {
                let _ = writeln!(out, "        interface \"*\" {{ stub yes; }};");
            }
            let _ = writeln!(out, "    }};");
        }
        let _ = writeln!(out, "}}");
    }

    let _ = AddressFamily::Ipv4;
    Ok(out)
}

/// Policy Guard: вычитает `Never-Block Allowlist`, `vrf-mgmt`, `vrf-telemetry`, `HA sync` и BGP peers из `RTBH`.
#[must_use]
pub fn filter_rtbh_with_policy_guard(ir: &PolicyIr, requested: &[IpNet]) -> Vec<IpNet> {
    let mut protected = ir.ti_and_dns.never_block_allowlist.clone();
    for iface in ir.network.by_name.values() {
        if matches!(
            iface.master_vrf.as_deref(),
            Some("vrf-mgmt") | Some("vrf-telemetry")
        ) || iface.name == ir.ha.sync_interface
        {
            protected.extend(iface.node_addresses.iter().copied());
        }
    }
    if let Some(dyn_cfg) = &ir.dynamic_routing {
        for n in dyn_cfg.bgp.neighbors.iter().filter(|n| n.enabled) {
            protected.push(IpNet::from(n.peer_ip));
        }
    }
    requested
        .iter()
        .copied()
        .filter(|pfx| {
            !protected.iter().any(|prot| match (*pfx, *prot) {
                (IpNet::V4(a), IpNet::V4(b)) => {
                    a.contains(&b.network()) || b.contains(&a.network())
                }
                (IpNet::V6(a), IpNet::V6(b)) => {
                    a.contains(&b.network()) || b.contains(&a.network())
                }
                _ => false,
            })
        })
        .collect()
}

/// Результат ответа демона `BIRD 2` через UNIX-сокет `/run/bird/bird.ctl`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bird2Reply {
    pub code: u16,
    pub lines: Vec<String>,
}

/// Двухфазный `Zero-Shell` клиент `/run/bird/bird.ctl` (`configure check` -> `configure`, `Looking Glass`).
pub struct Bird2ControlClient {
    socket_path: std::path::PathBuf,
    timeout: Duration,
}

impl Bird2ControlClient {
    #[must_use]
    pub fn new(socket_path: impl AsRef<Path>) -> Self {
        Self {
            socket_path: socket_path.as_ref().to_path_buf(),
            timeout: Duration::from_secs(5),
        }
    }

    /// Выполняет команду в `bird.ctl` по бинарно-текстовому протоколу BIRD (`0000..9999`).
    pub fn execute_command(&self, command: &str) -> Result<Bird2Reply, ServiceError> {
        if command.contains('\n') || command.contains('\r') {
            return Err(ServiceError::Protocol(
                "команда bird.ctl не может содержать переводы строк".to_owned(),
            ));
        }
        let mut stream = UnixStream::connect(&self.socket_path)?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;

        let mut reader = BufReader::new(stream.try_clone()?);
        // Читаем баннер приветствия `0001 BIRD ... ready.`
        let greeting = read_bird_response(&mut reader)?;
        if greeting.code != 1 {
            return Err(ServiceError::Protocol(format!(
                "неожиданное приветствие bird.ctl: code={}",
                greeting.code
            )));
        }

        stream.write_all(command.as_bytes())?;
        stream.write_all(b"\n")?;
        stream.flush()?;

        read_bird_response(&mut reader)
    }

    /// Атомарное двухфазное применение: сначала `configure check`, затем `configure`.
    pub fn configure_two_phase(&self, config_path: &Path) -> Result<Bird2Reply, ServiceError> {
        let path_str = config_path.to_str().ok_or_else(|| {
            ServiceError::InvalidConfig("некорректный UTF-8 путь конфига BIRD 2".to_owned())
        })?;
        if path_str.contains('"') || path_str.contains('\n') {
            return Err(ServiceError::InvalidConfig(
                "недопустимые символы в пути конфига BIRD 2".to_owned(),
            ));
        }
        let check_reply = self.execute_command(&format!("configure check \"{path_str}\""))?;
        if check_reply.code >= 8000 {
            return Err(ServiceError::Protocol(format!(
                "BIRD 2 configure check отклонил конфиг (code {}): {}",
                check_reply.code,
                check_reply.lines.join(" | ")
            )));
        }
        let apply_reply = self.execute_command(&format!("configure \"{path_str}\""))?;
        if apply_reply.code >= 8000 {
            return Err(ServiceError::Protocol(format!(
                "BIRD 2 configure завершился с ошибкой (code {}): {}",
                apply_reply.code,
                apply_reply.lines.join(" | ")
            )));
        }
        Ok(apply_reply)
    }

    /// Read-only Looking Glass (`show protocols all`).
    pub fn show_protocols_all(&self) -> Result<Bird2Reply, ServiceError> {
        self.execute_command("show protocols all")
    }

    /// Безопасный строго типизированный read-only Looking Glass (`bird.ctl`).
    pub fn query_looking_glass(
        &self,
        q: &BirdLookingGlassQuery,
    ) -> Result<Bird2Reply, ServiceError> {
        let cmd = q.to_safe_bird_command()?;
        self.execute_command(&cmd)
    }
}

/// Строго типизированные безопасные read-only запросы BIRD 2 Looking Glass (запрещён произвольный CLI-ввод).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "query", rename_all = "snake_case")]
pub enum BirdLookingGlassQuery {
    Status,
    ProtocolsAll,
    RoutesSummary,
    RouteForIp {
        target: IpAddr,
        #[serde(default)]
        table: Option<String>,
    },
    BfdSessions,
}

impl BirdLookingGlassQuery {
    /// Транслирует типизированный запрос в безопасную команду `bird.ctl` без риска командной инъекции.
    pub fn to_safe_bird_command(&self) -> Result<String, ServiceError> {
        match self {
            Self::Status => Ok("show status".to_owned()),
            Self::ProtocolsAll => Ok("show protocols all".to_owned()),
            Self::RoutesSummary => Ok("show route count".to_owned()),
            Self::RouteForIp { target, table } => {
                if let Some(tbl) = table.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    if tbl.len() > 32
                        || !tbl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    {
                        return Err(ServiceError::InvalidConfig(
                            "имя таблицы BIRD 2 может содержать только [A-Za-z0-9_] (<= 32 симв.)"
                                .to_owned(),
                        ));
                    }
                    Ok(format!("show route table {tbl} for {target} all"))
                } else {
                    Ok(format!("show route for {target} all"))
                }
            }
            Self::BfdSessions => Ok("show bfd sessions".to_owned()),
        }
    }
}

/// `Policy Guard` для приёмника `P2 BGP FlowSpec RX` (`ROUTE-03`):
/// отсекает правила, задевающие `Never-Block Allowlist`, `vrf-mgmt`/`vrf-telemetry`/`ha-sync`,
/// собственные адреса/VIP, IP BGP-пиров или слишком широкие префиксы (`< /24` IPv4, `< /48` IPv6).
#[must_use]
pub fn filter_flowspec_rx_with_policy_guard(
    candidates: &[FlowSpecRuleConfig],
    never_block_allowlist: &[IpNet],
    protected_nets: &[IpNet],
) -> (Vec<FlowSpecRuleConfig>, Vec<FlowSpecRuleConfig>) {
    let mut allowed = Vec::new();
    let mut blocked = Vec::new();
    for rule in candidates {
        let too_broad = match rule.dst_prefix {
            IpNet::V4(v4) => v4.prefix_len() < 24,
            IpNet::V6(v6) => v6.prefix_len() < 48,
        };
        let hits_guard = too_broad
            || never_block_allowlist
                .iter()
                .chain(protected_nets.iter())
                .any(|g| nets_overlap_local(*g, rule.dst_prefix));
        if hits_guard {
            blocked.push(rule.clone());
        } else {
            allowed.push(rule.clone());
        }
    }
    (allowed, blocked)
}

fn nets_overlap_local(a: IpNet, b: IpNet) -> bool {
    match (a, b) {
        (IpNet::V4(x), IpNet::V4(y)) => x.contains(&y.network()) || y.contains(&x.network()),
        (IpNet::V6(x), IpNet::V6(y)) => x.contains(&y.network()) || y.contains(&x.network()),
        _ => false,
    }
}

fn read_bird_response(reader: &mut BufReader<UnixStream>) -> Result<Bird2Reply, ServiceError> {
    let mut lines = Vec::new();
    for _ in 0..4096 {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Err(ServiceError::Protocol(
                "неожиданный EOF от bird.ctl".to_owned(),
            ));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let tb = trimmed.as_bytes();
        // Проверяем ASCII-границы до среза, чтобы многобайтный UTF-8 (например кириллица) никогда не паниковал!
        if tb.len() >= 5
            && tb[..4].iter().all(u8::is_ascii_digit)
            && matches!(tb[4], b' ' | b'-')
            && let Ok(code) = trimmed[..4].parse::<u16>()
        {
            let sep = tb[4];
            lines.push(trimmed[5..].to_owned());
            if sep == b' ' {
                return Ok(Bird2Reply { code, lines });
            }
        } else if !trimmed.is_empty() {
            lines.push(trimmed.to_owned());
        }
    }
    Err(ServiceError::Protocol(
        "превышен лимит строк ответа bird.ctl".to_owned(),
    ))
}

#[cfg(test)]
mod looking_glass_tests {
    use super::*;

    #[test]
    fn bird_looking_glass_serializes_safe_commands_and_rejects_injection() {
        assert_eq!(
            BirdLookingGlassQuery::Status
                .to_safe_bird_command()
                .ok()
                .as_deref(),
            Some("show status")
        );
        assert_eq!(
            BirdLookingGlassQuery::ProtocolsAll
                .to_safe_bird_command()
                .ok()
                .as_deref(),
            Some("show protocols all")
        );
        assert_eq!(
            BirdLookingGlassQuery::RoutesSummary
                .to_safe_bird_command()
                .ok()
                .as_deref(),
            Some("show route count")
        );
        assert_eq!(
            BirdLookingGlassQuery::BfdSessions
                .to_safe_bird_command()
                .ok()
                .as_deref(),
            Some("show bfd sessions")
        );
        assert_eq!(
            BirdLookingGlassQuery::RouteForIp {
                target: "198.51.100.1"
                    .parse()
                    .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
                table: Some("master4".to_owned()),
            }
            .to_safe_bird_command()
            .ok()
            .as_deref(),
            Some("show route table master4 for 198.51.100.1 all")
        );
        // Reject command injection in table name
        assert!(
            BirdLookingGlassQuery::RouteForIp {
                target: "198.51.100.1"
                    .parse()
                    .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
                table: Some("master4; configure".to_owned()),
            }
            .to_safe_bird_command()
            .is_err()
        );
    }
}
