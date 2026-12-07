//! `Barrier-First Commit-Confirm Saga`, `Dual-Bind`, `UdsBrokerExecutor`, раздельные
//! `staged_revoked_labels` / `candidate_only_labels` и сохранение `RevocationOverlayV1` при откате.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead as _, BufReader as StdBufReader, Read as _, Write as _};
use std::net::IpAddr;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aws_lc_rs::agreement::{PrivateKey, X25519};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use firewall_config::{
    BondMode, FirewallConfig, FlowSpecAction, InterfaceKind, PendingCommitBarrier, RevisionHeader,
    RevisionStore, RevocationOverlayV1, RevokeMode, SystemSlot, ZoneRole, save_overlay_atomic,
};
use firewall_crypto::{
    HardwareSecurityModule, HybridKeyPair, HybridPublicKey, NV_INDEX_REVISION_EPOCH,
    NV_INDEX_REVOCATION_EPOCH,
};
use firewall_diag::{TracerouteReportDto, traceroute_mtr_pinned_ip};
use firewall_ha::HaBondSpec;
use firewall_netlink::{
    ConntrackEntrySummary, ConntrackFilterSpec, CtNetlinkClient, KernelRouteEntryDto,
    KernelRpdbRuleDto, NeighborEntryDto, NftCompileEnv, NftNetlinkClient, NftraceEvent,
    NftraceFilter, RtNetlinkClient, RuleHitCounterDto, WgDeviceNetlinkSpec,
    build_bootstrap_lockdown_table, compile_arp_table, compile_policy_to_nft,
};
use firewall_privileged::{
    DiagTelemetryDto, IPC_IO_TIMEOUT_SECS, MAX_IPC_FRAME_BYTES, PrivilegedRequest,
    PrivilegedResponse, PrivilegedRuntimeStatusDto, Stage7PrivilegedData, VpnRuntimeStatusDto,
    apply_sysctl_plan, plan_boot_lockdown, plan_policy_sysctls, read_total_ram_mb,
    resolve_allowed_uids,
};
use firewall_services::{
    BirdLookingGlassQuery, build_kea4_hardening_limits, build_wg_netlink_spec, decode_wg_key_b64,
    read_rosenpass_psk, render_bird2_config, render_chrony_nts_config, render_radvd_config,
    render_rosenpass_config,
};
use firewall_update::{BootSlotState, SlotManager};
use ipnet::IpNet;
use policy_core::{CanaryFlow, RuntimeEvaluationEnv, run_canary_suite};
use policy_ir::{CompileContext, CtRuleLabel, PolicyIr, compile_policy, compute_revocation_plan};
use rustix::net::sockopt::socket_peercred;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::UnixStream;

use crate::error::AgentError;
use crate::multi_draft::MultiDraftStore;
use crate::sshd_gen::sync_sshd_runtime_files;
use crate::time_floor::{
    TIME_FLOOR_FILENAME, current_unix_sec, evaluate_time_floor, load_persisted_time_floor,
    save_persisted_time_floor,
};

/// Абстракция применения скомпилированной политики в data plane (UDS-брокер, прямой Netlink или mock).
pub trait DataplaneExecutor {
    fn apply_policy(&mut self, ir: &PolicyIr, env: &NftCompileEnv) -> Result<(), AgentError>;
    fn revoke_immediate(&mut self, labels: &[CtRuleLabel]) -> Result<usize, AgentError>;
    fn enforce_boot_lockdown(&mut self) -> Result<(), AgentError>;
    fn crypto_shred_luks2(&mut self, _luks2_header_path: Option<&str>) -> Result<(), AgentError> {
        Ok(())
    }
    /// P2 Section 9 (Фаза 1): подготавливает неактивное поколение XDP LPM ДО переключения `nftables`.
    fn stage_xdp_generation(
        &mut self,
        _deny_cidrs: &[ipnet::IpNet],
    ) -> Result<Option<u32>, AgentError> {
        Ok(None)
    }
    /// P2 Section 9 (Фаза 3): атомарно переключает `gen_map[0]` ПОСЛЕ успешного `nftables` коммита.
    fn flip_xdp_generation(&mut self, _target_gen: u32) -> Result<(), AgentError> {
        Ok(())
    }
    /// Безопасная перезагрузка master `sshd` (SIGHUP) после обновления `/run/firewall/sshd/*`.
    fn reload_sshd(&mut self) -> Result<(), AgentError> {
        Ok(())
    }
    /// Сброс активных сессий `conntrack` по списку CIDR (`EDL` / `@posture_quarantine`).
    fn flush_conntrack_by_cidrs(&mut self, _cidrs: &[ipnet::IpNet]) -> Result<usize, AgentError> {
        Ok(0)
    }
    /// Включает `pwru` (`raw_tracepoint kfree_skb`) в брокере строго на `<= 30с`.
    fn enable_pwru_trace(
        &mut self,
        _ttl_secs: u64,
        _reason_filter: u32,
    ) -> Result<String, AgentError> {
        Ok("noop".to_owned())
    }
    /// Отключает `pwru` в брокере.
    fn disable_pwru_trace(&mut self) -> Result<(), AgentError> {
        Ok(())
    }
    /// Дренирует диагностическую телеметрию (`pwru`, `NFLOG` L3/L4 кадры, счётчики XDP).
    fn drain_diag_telemetry(&mut self) -> Result<DiagTelemetryDto, AgentError> {
        Ok(DiagTelemetryDto::default())
    }
    /// Дренирует ТОЛЬКО кадры `NFLOG` (`diag_pcap_frames`) без потери событий `pwru`.
    fn drain_pcap_frames(&mut self) -> Result<DiagTelemetryDto, AgentError> {
        Ok(DiagTelemetryDto::default())
    }
    /// Включает/отключает режим `FullPayload` (`DIAG-04`) в `fw-nflog-pcap` брокера.
    fn set_pcap_full_payload(&mut self, _enabled: bool, _ttl_secs: u64) -> Result<(), AgentError> {
        Ok(())
    }
    /// Выполняет `PromoteHaNode` через брокер (используется как fallback без `/run/firewall-ha/control.sock`).
    fn promote_ha_node(
        &mut self,
        _floating_vips: &[(String, ipnet::IpNet)],
    ) -> Result<String, AgentError> {
        Ok("noop".to_owned())
    }
    /// Согласует системные службы (`BIRD 2`, `mstpd`, `Kea DHCP`, `strongSwan`) в брокере.
    fn reconcile_services(&mut self, _ir: &PolicyIr, _ha_standby: bool) -> Result<(), AgentError> {
        Ok(())
    }
    /// Применяет конфигурацию или ротацию постквантовых PSK WireGuard через `GENL` брокера.
    fn configure_wireguard_device(
        &mut self,
        _spec: &WgDeviceNetlinkSpec,
    ) -> Result<(), AgentError> {
        Ok(())
    }
    /// Недеструктивно запрашивает живой снимок состояния датаплейна и служб у брокера.
    fn get_runtime_status(&mut self) -> Result<PrivilegedRuntimeStatusDto, AgentError> {
        Ok(PrivilegedRuntimeStatusDto::default())
    }
    /// Поиск активных сессий `conntrack` по фильтру (Conntrack Explorer).
    fn query_conntrack(
        &mut self,
        _filter: &ConntrackFilterSpec,
        _limit: usize,
    ) -> Result<(usize, Vec<ConntrackEntrySummary>), AgentError> {
        Ok((0, Vec::new()))
    }
    /// Хирургический обрыв сессий `conntrack` по непустому фильтру.
    fn kill_conntrack(&mut self, _filter: &ConntrackFilterSpec) -> Result<usize, AgentError> {
        Ok(0)
    }
    /// Включает `nftrace` (`meta nftrace set 1`) с узким фильтром и TTL `<= 30s`.
    fn enable_nftrace(
        &mut self,
        _ttl_secs: u64,
        _filter: &NftraceFilter,
    ) -> Result<String, AgentError> {
        Ok("noop".to_owned())
    }
    /// Немедленно отключает `nftrace`.
    fn disable_nftrace(&mut self) -> Result<(), AgentError> {
        Ok(())
    }
    /// Дренирует события `nftrace` из буфера брокера.
    fn drain_nftrace_events(
        &mut self,
    ) -> Result<(bool, Option<NftraceFilter>, Vec<NftraceEvent>), AgentError> {
        Ok((false, None, Vec::new()))
    }
    /// Недеструктивный снимок VPN-подсистем (`WireGuard` GENL + `strongSwan` VICI).
    fn get_vpn_runtime_status(&mut self) -> Result<VpnRuntimeStatusDto, AgentError> {
        Ok(VpnRuntimeStatusDto::default())
    }
    /// Сбрасывает активные `conntrack`-сессии по меткам правил без добавления в `@revoked_ct_labels`
    /// (используется при закрытии временного окна `Schedule` для `RevokeMode::Immediate`).
    fn flush_conntrack_by_labels(&mut self, _labels: &[CtRuleLabel]) -> Result<usize, AgentError> {
        Ok(0)
    }
    /// Stage 7: Счётчики срабатываний правил из ядра (`NFT_MSG_GETRULE`).
    fn get_rule_counters(&mut self) -> Result<Vec<RuleHitCounterDto>, AgentError> {
        Ok(Vec::new())
    }
    /// Stage 7: Живые таблицы соседей ядра (`ARP` / `NDP` / `Bridge FDB`).
    fn get_neighbors(&mut self) -> Result<Vec<NeighborEntryDto>, AgentError> {
        Ok(Vec::new())
    }
    /// Stage 7: Удаление аренды `Kea DHCPv4/v6`.
    fn delete_dhcp_lease(&mut self, _ip: IpAddr) -> Result<(), AgentError> {
        Ok(())
    }
    /// Stage 7: Таблицы маршрутов и правил RPDB ядра (`RTM_GETROUTE` + `RTM_GETRULE`).
    fn get_kernel_routing(
        &mut self,
        _table_filter: Option<u32>,
    ) -> Result<(Vec<KernelRouteEntryDto>, Vec<KernelRpdbRuleDto>), AgentError> {
        Ok((Vec::new(), Vec::new()))
    }
    /// Stage 7: Pure-Rust Traceroute / MTR по уже закреплённому IP (`anti-SSRF`).
    fn run_traceroute(
        &mut self,
        target_ip: IpAddr,
        target_label: &str,
        max_hops: u8,
        probes_per_hop: u8,
        timeout_ms: u64,
    ) -> Result<TracerouteReportDto, AgentError> {
        traceroute_mtr_pinned_ip(
            target_ip,
            target_label,
            max_hops,
            probes_per_hop,
            timeout_ms,
        )
        .map_err(|e| AgentError::Broker(e.to_string()))
    }
    /// Stage 7: Read-only BIRD 2 Looking Glass через `bird.ctl`.
    fn query_bird_looking_glass(
        &mut self,
        query: &BirdLookingGlassQuery,
    ) -> Result<Stage7PrivilegedData, AgentError> {
        let cmd = query
            .to_safe_bird_command()
            .unwrap_or_else(|_| "show status".to_owned());
        Ok(Stage7PrivilegedData::BirdLookingGlass {
            available: false,
            command: cmd,
            code: 0,
            lines: Vec::new(),
            detail: "BIRD 2 control socket is unavailable in mock executor".to_owned(),
        })
    }
    /// Возвращает текущий режим датаплейна (`privileged_broker`, `direct_netlink`, `dev_mock`, `broker_unreachable`, `mock`).
    fn dataplane_mode(&self) -> &'static str {
        "mock"
    }
}

/// Боевой непривилегированный исполнитель через Unix Domain Socket брокера `firewall-privileged` (`SO_PEERCRED`).
pub struct UdsBrokerExecutor {
    pub socket_path: PathBuf,
    pub table_name: String,
    pub reconcile_routes: bool,
    pub apply_sysctls: bool,
}

impl UdsBrokerExecutor {
    #[must_use]
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            table_name: "firewall".to_owned(),
            reconcile_routes: true,
            apply_sysctls: true,
        }
    }

    #[cfg(all(not(feature = "appliance-release"), feature = "dev-mock-hsm"))]
    fn dev_mock_dataplane_active(&self) -> bool {
        let enabled = std::env::var("FW_DEV_MOCK_DATAPLANE")
            .ok()
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        enabled && !self.socket_path.exists()
    }

    fn send_blocking(&self, req: &PrivilegedRequest) -> Result<PrivilegedResponse, AgentError> {
        #[cfg(all(not(feature = "appliance-release"), feature = "dev-mock-hsm"))]
        if self.dev_mock_dataplane_active() {
            return Self::handle_dev_mock_request(req);
        }
        send_broker_rpc_blocking(&self.socket_path, req)
    }

    #[cfg(all(not(feature = "appliance-release"), feature = "dev-mock-hsm"))]
    fn handle_dev_mock_request(req: &PrivilegedRequest) -> Result<PrivilegedResponse, AgentError> {
        static DEV_MOCK_NFTRACE: std::sync::OnceLock<
            std::sync::Mutex<(bool, Option<NftraceFilter>)>,
        > = std::sync::OnceLock::new();
        let nftrace_state = DEV_MOCK_NFTRACE.get_or_init(|| std::sync::Mutex::new((false, None)));

        let (cur_nftrace_active, cur_nftrace_filter) = nftrace_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();

        let mut resp = PrivilegedResponse::Ok {
            detail: "dev-mock-dataplane ok".to_owned(),
            ct_deleted: 0,
            boot_lockdown: false,
            nftrace_active: cur_nftrace_active,
            has_active_policy: true,
            diag_telemetry: None,
            conntrack_entries: None,
            ct_total_matched: None,
            runtime_status: None,
            nftrace_events: None,
            nftrace_filter: None,
            vpn_status: None,
            stage7_data: None,
        };
        match req {
            PrivilegedRequest::ApplyDataplane {
                ir,
                env,
                table_name,
                ..
            } => {
                let _ = compile_policy_to_nft(ir, env, table_name);
            }
            PrivilegedRequest::RevokeImmediate { labels, .. } => {
                if let PrivilegedResponse::Ok { ct_deleted, .. } = &mut resp {
                    *ct_deleted = labels.len();
                }
            }
            PrivilegedRequest::SetBootLockdown { .. } => {
                if let PrivilegedResponse::Ok { boot_lockdown, .. } = &mut resp {
                    *boot_lockdown = true;
                }
            }
            PrivilegedRequest::StageXdpGeneration { .. } => {
                if let PrivilegedResponse::Ok { detail, .. } = &mut resp {
                    *detail = "xdp_staged_gen=1".to_owned();
                }
            }
            PrivilegedRequest::DrainDiagTelemetry | PrivilegedRequest::DrainPcapFrames => {
                if let PrivilegedResponse::Ok { diag_telemetry, .. } = &mut resp {
                    *diag_telemetry = Some(Box::new(DiagTelemetryDto::default()));
                }
            }
            PrivilegedRequest::GetRuntimeStatus => {
                if let PrivilegedResponse::Ok { runtime_status, .. } = &mut resp {
                    *runtime_status = Some(Box::new(PrivilegedRuntimeStatusDto {
                        nftrace_active: cur_nftrace_active,
                        nftrace_filter: cur_nftrace_filter,
                        ..Default::default()
                    }));
                }
            }
            PrivilegedRequest::QueryConntrack { .. } => {
                if let PrivilegedResponse::Ok {
                    conntrack_entries,
                    ct_total_matched,
                    ..
                } = &mut resp
                {
                    *conntrack_entries = Some(Vec::new());
                    *ct_total_matched = Some(0);
                }
            }
            PrivilegedRequest::KillConntrack { filter } => {
                if !filter.has_any_selector() {
                    return Ok(PrivilegedResponse::Error {
                        message: "KillConntrack требует минимум один сужающий фильтр".to_owned(),
                    });
                }
            }
            PrivilegedRequest::EnableNftrace { ttl_secs, filter } => {
                if !filter.has_any_selector() {
                    return Ok(PrivilegedResponse::Error {
                        message: "nftrace требует минимум один сужающий предикат".to_owned(),
                    });
                }
                let clamped = (*ttl_secs).clamp(1, firewall_privileged::MAX_TRACE_TTL_SECS);
                {
                    let mut g = nftrace_state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    *g = (true, Some(filter.clone()));
                }
                if let PrivilegedResponse::Ok {
                    detail,
                    nftrace_active,
                    nftrace_filter,
                    ..
                } = &mut resp
                {
                    *detail = format!("nftrace enabled for {clamped}s (dev_mock)");
                    *nftrace_active = true;
                    *nftrace_filter = Some(filter.clone());
                }
            }
            PrivilegedRequest::DisableNftrace => {
                {
                    let mut g = nftrace_state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    *g = (false, None);
                }
                if let PrivilegedResponse::Ok {
                    detail,
                    nftrace_active,
                    nftrace_filter,
                    ..
                } = &mut resp
                {
                    *detail = "nftrace disabled (dev_mock)".to_owned();
                    *nftrace_active = false;
                    *nftrace_filter = None;
                }
            }
            PrivilegedRequest::DrainNftraceEvents => {
                if let PrivilegedResponse::Ok {
                    nftrace_events,
                    nftrace_filter,
                    ..
                } = &mut resp
                {
                    *nftrace_events = Some(Vec::new());
                    *nftrace_filter = cur_nftrace_filter;
                }
            }
            PrivilegedRequest::GetVpnRuntimeStatus => {
                if let PrivilegedResponse::Ok { vpn_status, .. } = &mut resp {
                    *vpn_status = Some(Box::new(VpnRuntimeStatusDto::default()));
                }
            }
            PrivilegedRequest::GetRuleCounters { .. } => {
                if let PrivilegedResponse::Ok { stage7_data, .. } = &mut resp {
                    *stage7_data = Some(Box::new(Stage7PrivilegedData::RuleCounters {
                        counters: Vec::new(),
                    }));
                }
            }
            PrivilegedRequest::GetNeighbors => {
                let neighbors = RtNetlinkClient::open()
                    .and_then(|mut rt| rt.list_neighbors())
                    .unwrap_or_default();
                if let PrivilegedResponse::Ok { stage7_data, .. } = &mut resp {
                    *stage7_data = Some(Box::new(Stage7PrivilegedData::Neighbors { neighbors }));
                }
            }
            PrivilegedRequest::DeleteDhcpLease { ip } => {
                if let PrivilegedResponse::Ok { detail, .. } = &mut resp {
                    *detail = format!("dev-mock deleted DHCP lease {ip}");
                }
            }
            PrivilegedRequest::GetKernelRouting { table_filter } => {
                let (routes, rpdb_rules) = RtNetlinkClient::open()
                    .map(|mut rt| {
                        let r = rt.dump_routes(*table_filter).unwrap_or_default();
                        let rules = rt.dump_rpdb_rules().unwrap_or_default();
                        (r, rules)
                    })
                    .unwrap_or_default();
                if let PrivilegedResponse::Ok { stage7_data, .. } = &mut resp {
                    *stage7_data = Some(Box::new(Stage7PrivilegedData::KernelRouting {
                        routes,
                        rpdb_rules,
                    }));
                }
            }
            PrivilegedRequest::RunTraceroute {
                target_ip,
                target_label,
                max_hops,
                probes_per_hop,
                timeout_ms,
            } => {
                let label = if target_label.trim().is_empty() {
                    target_ip.to_string()
                } else {
                    target_label.clone()
                };
                match traceroute_mtr_pinned_ip(
                    *target_ip,
                    &label,
                    *max_hops,
                    *probes_per_hop,
                    *timeout_ms,
                ) {
                    Ok(report) => {
                        if let PrivilegedResponse::Ok { stage7_data, .. } = &mut resp {
                            *stage7_data =
                                Some(Box::new(Stage7PrivilegedData::Traceroute { report }));
                        }
                    }
                    Err(e) => {
                        return Ok(PrivilegedResponse::Error {
                            message: e.to_string(),
                        });
                    }
                }
            }
            PrivilegedRequest::QueryBirdLookingGlass { query } => {
                let command = query
                    .to_safe_bird_command()
                    .unwrap_or_else(|_| "show status".to_owned());
                if let PrivilegedResponse::Ok { stage7_data, .. } = &mut resp {
                    *stage7_data = Some(Box::new(Stage7PrivilegedData::BirdLookingGlass {
                        available: false,
                        command,
                        code: 0,
                        lines: Vec::new(),
                        detail: "BIRD 2 control socket is unavailable in dev_mock mode".to_owned(),
                    }));
                }
            }
            _ => {}
        }
        Ok(resp)
    }
}

impl DataplaneExecutor for UdsBrokerExecutor {
    fn apply_policy(&mut self, ir: &PolicyIr, env: &NftCompileEnv) -> Result<(), AgentError> {
        let req = PrivilegedRequest::ApplyDataplane {
            ir: Box::new(ir.clone()),
            env: Box::new(env.clone()),
            table_name: self.table_name.clone(),
            reconcile_routes: self.reconcile_routes,
            apply_sysctls: self.apply_sysctls,
        };
        match self.send_blocking(&req)? {
            PrivilegedResponse::Ok { .. } => {}
            PrivilegedResponse::Error { message } => return Err(AgentError::Broker(message)),
        }
        // Если в PolicyIr сконфигурированы QoS, L2 Storm Control, Port Mirroring, Multi-WAN RPDB или TC RTT eBPF,
        // применяем полный граф TC/RPDB через брокер.
        if !ir.qos.interfaces.is_empty()
            || !ir.mirroring.sessions.is_empty()
            || !ir.mirroring.destinations.is_empty()
            || !ir.l2_storm_control.interfaces.is_empty()
            || !ir.routing.gateway_groups.is_empty()
            || !ir.routing.gateways.is_empty()
            || ir.ebpf.tc_rtt_telemetry_enabled
        {
            let mut iface_indices = std::collections::BTreeMap::new();
            for ifname in ir.network.by_name.keys() {
                if let Ok(raw) = std::fs::read_to_string(format!("/sys/class/net/{ifname}/ifindex"))
                    && let Ok(idx) = raw.trim().parse::<i32>()
                {
                    iface_indices.insert(ifname.clone(), idx);
                }
            }
            let tc_req = PrivilegedRequest::ApplyTcAndRpdb {
                ir: Box::new(ir.clone()),
                iface_indices,
            };
            match self.send_blocking(&tc_req)? {
                PrivilegedResponse::Ok { .. } => {}
                PrivilegedResponse::Error { message } => return Err(AgentError::Broker(message)),
            }
        }
        // Прикрепляем/открепляем XDP Early Filter на целевых интерфейсах политики (`ebpf.xdp_interfaces`)
        let xdp_sync_req = PrivilegedRequest::SyncXdpInterfaces {
            enabled: ir.ebpf.xdp_enabled,
            interfaces: ir.ebpf.xdp_interfaces.clone(),
        };
        match self.send_blocking(&xdp_sync_req) {
            Ok(PrivilegedResponse::Ok { .. }) => {}
            Ok(PrivilegedResponse::Error { message }) if ir.ebpf.xdp_enabled => {
                return Err(AgentError::Broker(message));
            }
            Err(e) if ir.ebpf.xdp_enabled => return Err(e),
            _ => {}
        }
        // Конфигурируем ядерный WireGuard + Rosenpass PSK (`WG_CMD_SET_DEVICE`, строго fail-closed при rosenpass_enabled)
        for iface in ir.network.by_name.values() {
            if iface.kind == InterfaceKind::Wireguard
                && let Some(wg_cfg) = &iface.wireguard
            {
                let priv_key = load_wg_private_key_optional(wg_cfg.private_key_ref.as_deref())?;
                let psks = if wg_cfg.rosenpass_enabled {
                    load_rosenpass_psks_for_peers(wg_cfg)?
                } else {
                    BTreeMap::new()
                };
                let spec = build_wg_netlink_spec(&iface.name, wg_cfg, priv_key, &psks)
                    .map_err(|e| AgentError::Broker(format!("WireGuard '{}': {e}", iface.name)))?;
                let wg_req = PrivilegedRequest::ConfigureWireguardDevice {
                    spec: Box::new(spec),
                };
                match self.send_blocking(&wg_req)? {
                    PrivilegedResponse::Ok { .. } => {}
                    PrivilegedResponse::Error { message } => {
                        return Err(AgentError::Broker(message));
                    }
                }
            }
        }
        // Согласуем системные службы (`BIRD 2`, `mstpd`, `Kea DHCP -> DAI`) через Zero-Shell UDS
        let bird_conf_path = std::env::var_os("FIREWALL_BIRD_CONF")
            .map(|v| PathBuf::from(v).display().to_string())
            .unwrap_or_else(|| "/run/firewall-config/bird.conf".to_owned());
        let svc_req = PrivilegedRequest::ReconcileServices {
            ir: Box::new(ir.clone()),
            bird_conf_path: Some(bird_conf_path),
            ha_standby: env.ha_standby,
        };
        match self.send_blocking(&svc_req)? {
            PrivilegedResponse::Ok { .. } => {}
            PrivilegedResponse::Error { message } => return Err(AgentError::Broker(message)),
        }
        // Передаём конфигурацию NFQUEUE FD через привилегированный брокер БЕЗ вызова `Path::exists()` в `_fwagent`
        // (каталог `/run/firewall-l7-guard` имеет права `0750 _fwl7:_fwl7` -> `stat()` из `_fwagent` всегда давал EACCES!).
        // При `defer_if_missing: true` супервизор брокера (root) доставит FD при готовности и при каждом рестарте `firewall-l7-guard`.
        let handoff_sock = std::env::var("FIREWALL_L7_GUARD_HANDOFF_SOCK")
            .unwrap_or_else(|_| "/run/firewall-l7-guard/nfq-handoff.sock".to_owned());
        let (q_start, q_end) = ir.ips.l7_guard_nfq_range;
        let queue_ids: Vec<u16> = if ir.ips.enabled && q_end >= q_start {
            (q_start..=q_end).take(64).collect()
        } else {
            Vec::new()
        };
        let nfq_req = PrivilegedRequest::OpenNfqueueSockets {
            queue_ids,
            copy_range: firewall_netlink::DEFAULT_NFQ_COPY_RANGE,
            queue_maxlen: 4096,
            handoff_socket: handoff_sock,
            defer_if_missing: true,
        };
        match self.send_blocking(&nfq_req)? {
            PrivilegedResponse::Ok { .. } => {}
            PrivilegedResponse::Error { message } => return Err(AgentError::Broker(message)),
        }
        Ok(())
    }

    fn revoke_immediate(&mut self, labels: &[CtRuleLabel]) -> Result<usize, AgentError> {
        let req = PrivilegedRequest::RevokeImmediate {
            table_name: self.table_name.clone(),
            labels: labels.to_vec(),
        };
        match self.send_blocking(&req)? {
            PrivilegedResponse::Ok { ct_deleted, .. } => Ok(ct_deleted),
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn enforce_boot_lockdown(&mut self) -> Result<(), AgentError> {
        let req = PrivilegedRequest::SetBootLockdown {
            table_name: self.table_name.clone(),
        };
        match self.send_blocking(&req)? {
            PrivilegedResponse::Ok { .. } => Ok(()),
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn crypto_shred_luks2(&mut self, luks2_header_path: Option<&str>) -> Result<(), AgentError> {
        let req = PrivilegedRequest::CryptoShred {
            luks2_header_path: luks2_header_path.map(ToOwned::to_owned),
        };
        match self.send_blocking(&req)? {
            PrivilegedResponse::Ok { .. } => Ok(()),
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn stage_xdp_generation(
        &mut self,
        deny_cidrs: &[ipnet::IpNet],
    ) -> Result<Option<u32>, AgentError> {
        let req = PrivilegedRequest::StageXdpGeneration {
            deny_cidrs: deny_cidrs.to_vec(),
        };
        match self.send_blocking(&req)? {
            PrivilegedResponse::Ok { detail, .. } => {
                let gen_id = detail
                    .strip_prefix("xdp_staged_gen=")
                    .and_then(|s| s.parse::<u32>().ok());
                Ok(gen_id)
            }
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn flip_xdp_generation(&mut self, target_gen: u32) -> Result<(), AgentError> {
        let req = PrivilegedRequest::FlipXdpGeneration { target_gen };
        match self.send_blocking(&req)? {
            PrivilegedResponse::Ok { .. } => Ok(()),
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn reload_sshd(&mut self) -> Result<(), AgentError> {
        match self.send_blocking(&PrivilegedRequest::ReloadSshd)? {
            PrivilegedResponse::Ok { .. } => Ok(()),
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn flush_conntrack_by_cidrs(&mut self, cidrs: &[ipnet::IpNet]) -> Result<usize, AgentError> {
        if cidrs.is_empty() {
            return Ok(0);
        }
        let req = PrivilegedRequest::FlushConntrackByCidrs {
            cidrs: cidrs.to_vec(),
        };
        match self.send_blocking(&req)? {
            PrivilegedResponse::Ok { ct_deleted, .. } => Ok(ct_deleted),
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn enable_pwru_trace(
        &mut self,
        ttl_secs: u64,
        reason_filter: u32,
    ) -> Result<String, AgentError> {
        let req = PrivilegedRequest::EnablePwruTrace {
            ttl_secs,
            reason_filter,
        };
        match self.send_blocking(&req)? {
            PrivilegedResponse::Ok { detail, .. } => Ok(detail),
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn disable_pwru_trace(&mut self) -> Result<(), AgentError> {
        match self.send_blocking(&PrivilegedRequest::DisablePwruTrace)? {
            PrivilegedResponse::Ok { .. } => Ok(()),
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn drain_diag_telemetry(&mut self) -> Result<DiagTelemetryDto, AgentError> {
        match self.send_blocking(&PrivilegedRequest::DrainDiagTelemetry)? {
            PrivilegedResponse::Ok { diag_telemetry, .. } => {
                Ok(diag_telemetry.map(|b| *b).unwrap_or_default())
            }
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn drain_pcap_frames(&mut self) -> Result<DiagTelemetryDto, AgentError> {
        match self.send_blocking(&PrivilegedRequest::DrainPcapFrames)? {
            PrivilegedResponse::Ok { diag_telemetry, .. } => {
                Ok(diag_telemetry.map(|b| *b).unwrap_or_default())
            }
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn set_pcap_full_payload(&mut self, enabled: bool, ttl_secs: u64) -> Result<(), AgentError> {
        match self.send_blocking(&PrivilegedRequest::SetPcapFullPayload { enabled, ttl_secs })? {
            PrivilegedResponse::Ok { .. } => Ok(()),
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn get_runtime_status(&mut self) -> Result<PrivilegedRuntimeStatusDto, AgentError> {
        match self.send_blocking(&PrivilegedRequest::GetRuntimeStatus)? {
            PrivilegedResponse::Ok { runtime_status, .. } => {
                Ok(runtime_status.map(|b| *b).unwrap_or_default())
            }
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn query_conntrack(
        &mut self,
        filter: &ConntrackFilterSpec,
        limit: usize,
    ) -> Result<(usize, Vec<ConntrackEntrySummary>), AgentError> {
        let req = PrivilegedRequest::QueryConntrack {
            filter: filter.clone(),
            limit,
        };
        match self.send_blocking(&req)? {
            PrivilegedResponse::Ok {
                conntrack_entries,
                ct_total_matched,
                ..
            } => {
                let entries = conntrack_entries.unwrap_or_default();
                let total = ct_total_matched.unwrap_or(entries.len());
                Ok((total, entries))
            }
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn kill_conntrack(&mut self, filter: &ConntrackFilterSpec) -> Result<usize, AgentError> {
        let req = PrivilegedRequest::KillConntrack {
            filter: filter.clone(),
        };
        match self.send_blocking(&req)? {
            PrivilegedResponse::Ok { ct_deleted, .. } => Ok(ct_deleted),
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn enable_nftrace(
        &mut self,
        ttl_secs: u64,
        filter: &NftraceFilter,
    ) -> Result<String, AgentError> {
        let req = PrivilegedRequest::EnableNftrace {
            ttl_secs,
            filter: filter.clone(),
        };
        match self.send_blocking(&req)? {
            PrivilegedResponse::Ok { detail, .. } => Ok(detail),
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn disable_nftrace(&mut self) -> Result<(), AgentError> {
        match self.send_blocking(&PrivilegedRequest::DisableNftrace)? {
            PrivilegedResponse::Ok { .. } => Ok(()),
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn drain_nftrace_events(
        &mut self,
    ) -> Result<(bool, Option<NftraceFilter>, Vec<NftraceEvent>), AgentError> {
        match self.send_blocking(&PrivilegedRequest::DrainNftraceEvents)? {
            PrivilegedResponse::Ok {
                nftrace_active,
                nftrace_filter,
                nftrace_events,
                ..
            } => Ok((
                nftrace_active,
                nftrace_filter,
                nftrace_events.unwrap_or_default(),
            )),
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn get_vpn_runtime_status(&mut self) -> Result<VpnRuntimeStatusDto, AgentError> {
        match self.send_blocking(&PrivilegedRequest::GetVpnRuntimeStatus)? {
            PrivilegedResponse::Ok { vpn_status, .. } => {
                Ok(vpn_status.map(|b| *b).unwrap_or_default())
            }
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn flush_conntrack_by_labels(&mut self, labels: &[CtRuleLabel]) -> Result<usize, AgentError> {
        if labels.is_empty() {
            return Ok(0);
        }
        let req = PrivilegedRequest::FlushConntrack {
            labels: labels.to_vec(),
        };
        match self.send_blocking(&req)? {
            PrivilegedResponse::Ok { ct_deleted, .. } => Ok(ct_deleted),
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn get_rule_counters(&mut self) -> Result<Vec<RuleHitCounterDto>, AgentError> {
        let req = PrivilegedRequest::GetRuleCounters {
            table_name: self.table_name.clone(),
        };
        match self.send_blocking(&req)? {
            PrivilegedResponse::Ok { stage7_data, .. } => match stage7_data.map(|b| *b) {
                Some(Stage7PrivilegedData::RuleCounters { counters }) => Ok(counters),
                _ => Ok(Vec::new()),
            },
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn get_neighbors(&mut self) -> Result<Vec<NeighborEntryDto>, AgentError> {
        match self.send_blocking(&PrivilegedRequest::GetNeighbors)? {
            PrivilegedResponse::Ok { stage7_data, .. } => match stage7_data.map(|b| *b) {
                Some(Stage7PrivilegedData::Neighbors { neighbors }) => Ok(neighbors),
                _ => Ok(Vec::new()),
            },
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn delete_dhcp_lease(&mut self, ip: IpAddr) -> Result<(), AgentError> {
        match self.send_blocking(&PrivilegedRequest::DeleteDhcpLease { ip })? {
            PrivilegedResponse::Ok { .. } => Ok(()),
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn get_kernel_routing(
        &mut self,
        table_filter: Option<u32>,
    ) -> Result<(Vec<KernelRouteEntryDto>, Vec<KernelRpdbRuleDto>), AgentError> {
        let req = PrivilegedRequest::GetKernelRouting { table_filter };
        match self.send_blocking(&req)? {
            PrivilegedResponse::Ok { stage7_data, .. } => match stage7_data.map(|b| *b) {
                Some(Stage7PrivilegedData::KernelRouting { routes, rpdb_rules }) => {
                    Ok((routes, rpdb_rules))
                }
                _ => Ok((Vec::new(), Vec::new())),
            },
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn run_traceroute(
        &mut self,
        target_ip: IpAddr,
        target_label: &str,
        max_hops: u8,
        probes_per_hop: u8,
        timeout_ms: u64,
    ) -> Result<TracerouteReportDto, AgentError> {
        let req = PrivilegedRequest::RunTraceroute {
            target_ip,
            target_label: target_label.to_owned(),
            max_hops,
            probes_per_hop,
            timeout_ms,
        };
        match self.send_blocking(&req)? {
            PrivilegedResponse::Ok { stage7_data, .. } => match stage7_data.map(|b| *b) {
                Some(Stage7PrivilegedData::Traceroute { report }) => Ok(report),
                _ => Err(AgentError::Broker(
                    "брокер не вернул TracerouteReportDto".to_owned(),
                )),
            },
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn query_bird_looking_glass(
        &mut self,
        query: &BirdLookingGlassQuery,
    ) -> Result<Stage7PrivilegedData, AgentError> {
        let req = PrivilegedRequest::QueryBirdLookingGlass {
            query: query.clone(),
        };
        match self.send_blocking(&req)? {
            PrivilegedResponse::Ok { stage7_data, .. } => match stage7_data.map(|b| *b) {
                Some(data @ Stage7PrivilegedData::BirdLookingGlass { .. }) => Ok(data),
                _ => Err(AgentError::Broker(
                    "брокер не вернул BirdLookingGlass".to_owned(),
                )),
            },
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn dataplane_mode(&self) -> &'static str {
        #[cfg(all(not(feature = "appliance-release"), feature = "dev-mock-hsm"))]
        if self.dev_mock_dataplane_active() {
            return "dev_mock";
        }
        if self.socket_path.exists() {
            "privileged_broker"
        } else {
            "broker_unreachable"
        }
    }

    fn promote_ha_node(
        &mut self,
        floating_vips: &[(String, ipnet::IpNet)],
    ) -> Result<String, AgentError> {
        let req = PrivilegedRequest::PromoteHaNode {
            entries: Vec::new(),
            revoked_cidrs: Vec::new(),
            quarantine_cidrs: Vec::new(),
            revoked_labels: Vec::new(),
            floating_vips: floating_vips.to_vec(),
        };
        match self.send_blocking(&req)? {
            PrivilegedResponse::Ok { detail, .. } => Ok(detail),
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn reconcile_services(&mut self, ir: &PolicyIr, ha_standby: bool) -> Result<(), AgentError> {
        let bird_conf = std::env::var_os("FIREWALL_BIRD_CONF")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/run/firewall-config/bird.conf"));
        let req = PrivilegedRequest::ReconcileServices {
            ir: Box::new(ir.clone()),
            bird_conf_path: bird_conf
                .exists()
                .then(|| bird_conf.to_string_lossy().into_owned()),
            ha_standby,
        };
        match self.send_blocking(&req)? {
            PrivilegedResponse::Ok { .. } => Ok(()),
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn configure_wireguard_device(&mut self, spec: &WgDeviceNetlinkSpec) -> Result<(), AgentError> {
        let req = PrivilegedRequest::ConfigureWireguardDevice {
            spec: Box::new(spec.clone()),
        };
        match self.send_blocking(&req)? {
            PrivilegedResponse::Ok { .. } => Ok(()),
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }
}

/// Прямой исполнитель поверх чисто Rust `firewall-netlink` + Linux 6.12 sysctl (для `netns` и unit-стендов).
pub struct DirectNetlinkExecutor {
    pub table_name: String,
    pub reconcile_routes: bool,
    pub apply_sysctls: bool,
    pub proc_sys_root: PathBuf,
}

impl Default for DirectNetlinkExecutor {
    fn default() -> Self {
        Self {
            table_name: "firewall".to_owned(),
            reconcile_routes: true,
            apply_sysctls: true,
            proc_sys_root: PathBuf::from("/proc/sys"),
        }
    }
}

impl DataplaneExecutor for DirectNetlinkExecutor {
    fn apply_policy(&mut self, ir: &PolicyIr, env: &NftCompileEnv) -> Result<(), AgentError> {
        let compiled_inet = compile_policy_to_nft(ir, env, &self.table_name)?;
        let compiled_arp = compile_arp_table(ir, &self.table_name);
        let mut nft = NftNetlinkClient::open()?;
        nft.shadow_dry_run(&compiled_inet)?;
        nft.shadow_dry_run(&compiled_arp)?;
        nft.apply_atomic(&compiled_inet)?;
        nft.apply_atomic(&compiled_arp)?;
        if self.reconcile_routes {
            let mut rt = RtNetlinkClient::open()?;
            rt.reconcile_with_ha(&ir.network, env.ha_standby)?;
        }
        if self.apply_sysctls {
            let plan = plan_policy_sysctls(ir, read_total_ram_mb());
            let _ = apply_sysctl_plan(&self.proc_sys_root, &plan, false);
        }
        Ok(())
    }

    fn revoke_immediate(&mut self, labels: &[CtRuleLabel]) -> Result<usize, AgentError> {
        let mut nft = NftNetlinkClient::open()?;
        for l in labels {
            nft.add_revoked_ct_label(&self.table_name, *l)?;
        }
        let mut ct = CtNetlinkClient::open()?;
        Ok(ct.delete_by_ct_labels(labels)?)
    }

    fn enforce_boot_lockdown(&mut self) -> Result<(), AgentError> {
        let _ = apply_sysctl_plan(&self.proc_sys_root, &plan_boot_lockdown(), false);
        let mut nft = NftNetlinkClient::open()?;
        nft.apply_atomic(&build_bootstrap_lockdown_table(&self.table_name))?;
        Ok(())
    }

    fn crypto_shred_luks2(&mut self, luks2_header_path: Option<&str>) -> Result<(), AgentError> {
        if let Some(p) = luks2_header_path {
            firewall_crypto::wipe_luks2_header_area(Path::new(p))?;
        }
        Ok(())
    }

    fn flush_conntrack_by_cidrs(&mut self, cidrs: &[ipnet::IpNet]) -> Result<usize, AgentError> {
        if cidrs.is_empty() {
            return Ok(0);
        }
        let mut ct = CtNetlinkClient::open()?;
        Ok(ct.delete_by_cidrs(cidrs)?)
    }

    fn query_conntrack(
        &mut self,
        filter: &ConntrackFilterSpec,
        limit: usize,
    ) -> Result<(usize, Vec<ConntrackEntrySummary>), AgentError> {
        let mut ct = CtNetlinkClient::open()?;
        Ok(ct.query_entries(filter, limit)?)
    }

    fn kill_conntrack(&mut self, filter: &ConntrackFilterSpec) -> Result<usize, AgentError> {
        if !filter.has_any_selector() {
            return Err(AgentError::Broker(
                "KillConntrack требует минимум один сужающий фильтр".to_owned(),
            ));
        }
        let mut ct = CtNetlinkClient::open()?;
        Ok(ct.delete_by_filter(filter)?)
    }

    fn flush_conntrack_by_labels(&mut self, labels: &[CtRuleLabel]) -> Result<usize, AgentError> {
        if labels.is_empty() {
            return Ok(0);
        }
        let mut ct = CtNetlinkClient::open()?;
        Ok(ct.delete_by_ct_labels(labels)?)
    }

    fn get_rule_counters(&mut self) -> Result<Vec<RuleHitCounterDto>, AgentError> {
        let mut nft = NftNetlinkClient::open()?;
        Ok(nft.dump_rule_counters(&self.table_name, firewall_netlink::uapi::NFPROTO_INET)?)
    }

    fn get_neighbors(&mut self) -> Result<Vec<NeighborEntryDto>, AgentError> {
        let mut rt = RtNetlinkClient::open()?;
        Ok(rt.list_neighbors()?)
    }

    fn get_kernel_routing(
        &mut self,
        table_filter: Option<u32>,
    ) -> Result<(Vec<KernelRouteEntryDto>, Vec<KernelRpdbRuleDto>), AgentError> {
        let mut rt = RtNetlinkClient::open()?;
        let routes = rt.dump_routes(table_filter)?;
        let rpdb_rules = rt.dump_rpdb_rules()?;
        Ok((routes, rpdb_rules))
    }

    fn dataplane_mode(&self) -> &'static str {
        "direct_netlink"
    }
}

fn verify_broker_server_peercred(peer_uid: u32) -> Result<(), AgentError> {
    let allowed = resolve_allowed_uids(&["root"], &[0]);
    if !allowed.contains(&peer_uid) {
        return Err(AgentError::Broker(format!(
            "SO_PEERCRED брокера privileged.sock отклонён: UID={peer_uid} (ожидался один из {allowed:?})"
        )));
    }
    Ok(())
}

/// Синхронная отправка ограниченного RPC-запроса в `firewall-privileged` (без вложенного Tokio runtime).
pub fn send_broker_rpc_blocking(
    sock_path: &Path,
    req: &PrivilegedRequest,
) -> Result<PrivilegedResponse, AgentError> {
    let mut stream = StdUnixStream::connect(sock_path)?;
    let ucred = socket_peercred(&stream).map_err(std::io::Error::from)?;
    verify_broker_server_peercred(ucred.uid.as_raw())?;
    let timeout = Duration::from_secs(IPC_IO_TIMEOUT_SECS);
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let mut json_line = serde_json::to_string(req)
        .map_err(|e| AgentError::Broker(format!("serialize RPC: {e}")))?;
    json_line.push('\n');
    stream.write_all(json_line.as_bytes())?;
    stream.flush()?;

    let mut reader = StdBufReader::new(stream);
    let mut raw = Vec::new();
    (&mut reader)
        .take((MAX_IPC_FRAME_BYTES + 1) as u64)
        .read_until(b'\n', &mut raw)?;
    if raw.len() > MAX_IPC_FRAME_BYTES {
        return Err(AgentError::Broker(
            "превышен допустимый размер ответа брокера".to_owned(),
        ));
    }
    serde_json::from_slice(&raw).map_err(|e| AgentError::Broker(format!("parse RPC response: {e}")))
}

/// Асинхронная отправка ограниченного RPC-запроса через UDS в `firewall-privileged` (SO_PEERCRED).
pub async fn send_broker_rpc(
    sock_path: &Path,
    req: &PrivilegedRequest,
) -> Result<PrivilegedResponse, AgentError> {
    let io_timeout = Duration::from_secs(IPC_IO_TIMEOUT_SECS);
    let stream = tokio::time::timeout(io_timeout, UnixStream::connect(sock_path))
        .await
        .map_err(|_| {
            AgentError::Broker("timeout подключения к firewall-privileged".to_owned())
        })??;
    let ucred = socket_peercred(&stream).map_err(std::io::Error::from)?;
    verify_broker_server_peercred(ucred.uid.as_raw())?;
    let (rd, mut wr) = stream.into_split();
    let mut json_line = serde_json::to_string(req)
        .map_err(|e| AgentError::Broker(format!("serialize RPC: {e}")))?;
    json_line.push('\n');

    tokio::time::timeout(io_timeout, async {
        wr.write_all(json_line.as_bytes()).await?;
        wr.flush().await
    })
    .await
    .map_err(|_| AgentError::Broker("timeout записи RPC в firewall-privileged".to_owned()))??;

    let mut reader = BufReader::new(rd);
    let mut raw = Vec::new();
    tokio::time::timeout(
        io_timeout,
        (&mut reader)
            .take((MAX_IPC_FRAME_BYTES + 1) as u64)
            .read_until(b'\n', &mut raw),
    )
    .await
    .map_err(|_| AgentError::Broker("timeout чтения ответа firewall-privileged".to_owned()))??;

    if raw.len() > MAX_IPC_FRAME_BYTES {
        return Err(AgentError::Broker(
            "превышен допустимый размер ответа брокера".to_owned(),
        ));
    }
    serde_json::from_slice(&raw).map_err(|e| AgentError::Broker(format!("parse RPC response: {e}")))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingCommitState {
    pub barrier: PendingCommitBarrier,
    pub candidate_config: FirewallConfig,
    pub candidate_ir: PolicyIr,
    pub dual_bind_web_ports: Vec<u16>,
    pub dual_bind_ssh_ports: Vec<u16>,
    /// Метки, отозванные только в рамках ожидающего кандидата (не загрязняют `active` при откате!).
    pub staged_revoked_labels: BTreeSet<CtRuleLabel>,
    /// Метки новых/изменённых правил кандидата, которые ОБЯЗАТЕЛЬНО отзываются при откате.
    pub candidate_only_labels: Vec<CtRuleLabel>,
    /// Монотонный дедлайн автоотката (неуязвим для скачков системных часов).
    #[serde(skip)]
    pub deadline_monotonic: Option<Instant>,
}

const fn default_true_commit() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitOutcome {
    pub candidate_rev_id: u64,
    pub pending_commit_id: String,
    pub dual_bind_web_ports: Vec<u16>,
    pub dual_bind_ssh_ports: Vec<u16>,
    /// Новый порт Web Portal из кандидата (устанавливается всегда при смене порта — и при Dual-Bind, и при одиночном переключении).
    #[serde(default)]
    pub candidate_web_port: Option<u16>,
    /// Нужно ли держать старый и новый порт одновременно в окне `commit-confirm` (`false` => немедленный rebind primary).
    #[serde(default = "default_true_commit")]
    pub dual_port_during_commit_confirm: bool,
    pub revoked_labels: Vec<CtRuleLabel>,
    pub ct_deleted: usize,
}

/// Оркестратор жизненного цикла конфигурации: `Barrier-First Saga`, `Dual-Bind` и межслотовый отзыв.
pub struct PolicyOrchestrator {
    pub state_dir: PathBuf,
    pub store: RevisionStore,
    pub slot: SystemSlot,
    pub active_rev_id: Option<u64>,
    pub active_config: Option<FirewallConfig>,
    pub active_ir: Option<PolicyIr>,
    pub pending: Option<PendingCommitState>,
    pub revocation_overlay: RevocationOverlayV1,
    pub revoked_ct_labels: BTreeSet<CtRuleLabel>,
    pub posture_quarantine_cidrs: Vec<ipnet::IpNet>,
    pub ti_edl_deny_cidrs: Vec<ipnet::IpNet>,
    pub drafts: MultiDraftStore,
    pub last_verified_utc_sec: u64,
    pub sshd_runtime_dir: Option<PathBuf>,
    time_floor_file: PathBuf,
}

impl PolicyOrchestrator {
    #[must_use]
    pub fn new(base_dir: impl Into<PathBuf>, slot: SystemSlot) -> Self {
        let base: PathBuf = base_dir.into();
        let floor_path = base.join(TIME_FLOOR_FILENAME);
        let persisted_floor =
            load_persisted_time_floor(&floor_path).unwrap_or_else(|_| current_unix_sec());
        Self {
            state_dir: base.clone(),
            store: RevisionStore::new(base, slot),
            slot,
            active_rev_id: None,
            active_config: None,
            active_ir: None,
            pending: None,
            revocation_overlay: RevocationOverlayV1::default(),
            revoked_ct_labels: BTreeSet::new(),
            posture_quarantine_cidrs: Vec::new(),
            ti_edl_deny_cidrs: Vec::new(),
            drafts: MultiDraftStore::default(),
            last_verified_utc_sec: persisted_floor,
            sshd_runtime_dir: None,
            time_floor_file: floor_path,
        }
    }

    #[must_use]
    pub fn load_slot_state(&self) -> BootSlotState {
        SlotManager::new(&self.state_dir).load().unwrap_or_default()
    }

    #[must_use]
    pub fn load_slot_state_if_present(&self) -> Option<BootSlotState> {
        if self.state_dir.join("ab_slot_state.json").exists() {
            SlotManager::new(&self.state_dir).load().ok()
        } else {
            None
        }
    }

    #[must_use]
    pub fn with_sshd_runtime_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.sshd_runtime_dir = Some(dir.into());
        self
    }

    /// Записывает fail-closed конфигурацию `SshMode::Disabled` (`DenyUsers *`, пустой `authorized_keys`)
    /// в `sshd_runtime_dir` (для холодного старта OOBE, Boot Lockdown и отката первого OOBE-кандидата).
    pub fn write_lockdown_sshd_files(&self) -> Result<(), AgentError> {
        let Some(dir) = &self.sshd_runtime_dir else {
            return Ok(());
        };
        let mut disabled_mgmt = firewall_config::ManagementAuthConfig::default();
        disabled_mgmt.ssh.mode = firewall_config::SshMode::Disabled;
        sync_sshd_runtime_files(dir, &disabled_mgmt, &self.revocation_overlay, None)
    }

    /// Переводит `sshd` в fail-closed lockdown (`SshMode::Disabled`, `DenyUsers *`) и уведомляет брокер
    /// остановить демон `sshd` и разорвать активные SSH-сессии.
    pub fn enforce_lockdown_sshd(
        &self,
        exec: &mut impl DataplaneExecutor,
    ) -> Result<(), AgentError> {
        if self.sshd_runtime_dir.is_some() {
            self.write_lockdown_sshd_files()?;
            exec.reload_sshd()?;
        }
        Ok(())
    }

    #[must_use]
    pub fn build_compile_env(
        &self,
        ir: &PolicyIr,
        revoked_ct_labels: BTreeSet<CtRuleLabel>,
        dual_bind_web_ports: Vec<u16>,
        dual_bind_ssh_ports: Vec<u16>,
        now_unix: u64,
    ) -> NftCompileEnv {
        NftCompileEnv {
            dynamic_iface_ips: firewall_netlink::collect_live_dynamic_iface_ips(&ir.network),
            revocation_overlay: self.revocation_overlay.clone(),
            revoked_ct_labels,
            dual_bind_web_ports,
            dual_bind_ssh_ports,
            emergency_edl_deny: self.ti_edl_deny_cidrs.clone(),
            posture_quarantine: self.posture_quarantine_cidrs.clone(),
            now_unix: Some(now_unix),
            ha_standby: detect_local_ha_standby(ir),
            ..Default::default()
        }
    }

    /// Собирает полный список CIDR для XDP Early Filter: `revocation_overlay`, TI EDL и чисто-L3 `FlowSpecAction::Drop`.
    #[must_use]
    pub fn collect_xdp_deny_cidrs(&self, ir: &PolicyIr) -> Vec<ipnet::IpNet> {
        let now = current_unix_sec();
        let mut out: Vec<ipnet::IpNet> = self
            .revocation_overlay
            .revoked_cidrs
            .iter()
            .filter(|e| e.expires_at_unix.is_none_or(|exp| exp > now))
            .map(|e| e.cidr)
            .collect();
        out.extend(self.ti_edl_deny_cidrs.iter().copied());
        for fs in &ir.flowspec_rx_rules {
            if fs.action == FlowSpecAction::Drop && fs.protocol.is_none() && fs.dst_port.is_none() {
                out.push(fs.src_prefix.unwrap_or(fs.dst_prefix));
            }
        }
        out
    }

    fn time_floor_path(&self) -> PathBuf {
        self.time_floor_file.clone()
    }

    pub fn sync_runtime_snapshots(&self, cfg: &FirewallConfig, ir: Option<&PolicyIr>) {
        if let Some(dir) = std::env::var_os("FW_RUNTIME_CONFIG_DIR").map(PathBuf::from) {
            sync_p1_runtime_snapshots(&dir, cfg, ir);
        } else if let Some(runtime_root) = self.sshd_runtime_dir.as_deref().and_then(Path::parent) {
            sync_p1_runtime_snapshots(runtime_root, cfg, ir);
        }
    }

    /// Синхронизирует `bird.conf`, снапшоты служб и Data Plane при смене роли HA (`Active <-> Standby`).
    pub fn reconcile_ha_role_transition(
        &mut self,
        exec: &mut impl DataplaneExecutor,
    ) -> Result<(), AgentError> {
        let now = current_unix_sec();
        if let Some(pending) = &self.pending {
            self.sync_runtime_snapshots(&pending.candidate_config, Some(&pending.candidate_ir));
            let mut revoked = self.revoked_ct_labels.clone();
            revoked.extend(pending.staged_revoked_labels.iter().copied());
            let env = self.build_compile_env(
                &pending.candidate_ir,
                revoked,
                pending.dual_bind_web_ports.clone(),
                pending.dual_bind_ssh_ports.clone(),
                now,
            );
            let standby = env.ha_standby;
            exec.apply_policy(&pending.candidate_ir, &env)?;
            exec.reconcile_services(&pending.candidate_ir, standby)?;
        } else if let (Some(cfg), Some(ir)) = (&self.active_config, &self.active_ir) {
            self.sync_runtime_snapshots(cfg, Some(ir));
            let env = self.build_compile_env(
                ir,
                self.revoked_ct_labels.clone(),
                Vec::new(),
                Vec::new(),
                now,
            );
            let standby = env.ha_standby;
            exec.apply_policy(ir, &env)?;
            exec.reconcile_services(ir, standby)?;
        }
        Ok(())
    }

    fn sync_sshd_if_configured(
        &self,
        cfg: &FirewallConfig,
        ir: Option<&PolicyIr>,
        dual_ssh_port: Option<u16>,
    ) -> Result<(), AgentError> {
        if let Some(dir) = &self.sshd_runtime_dir {
            sync_sshd_runtime_files(
                dir,
                &cfg.cluster_shared.management_auth,
                &self.revocation_overlay,
                dual_ssh_port,
            )?;
        }
        self.sync_runtime_snapshots(cfg, ir);
        Ok(())
    }

    /// Краш-безопасный порядок: СНАЧАЛА атомарно сохраняем `overlay_v1.json` с `cur + 1` на диск,
    /// и ТОЛЬКО ПОСЛЕ `fsync` инкрементируем монотонный TPM NV-счётчик `NV_INDEX_REVOCATION_EPOCH`.
    fn persist_overlay_and_increment_epoch(
        &mut self,
        signer: &HybridKeyPair,
        hsm: &mut dyn HardwareSecurityModule,
        now_unix: u64,
    ) -> Result<u64, AgentError> {
        let cur_epoch = hsm.read_or_init_nv_counter(NV_INDEX_REVOCATION_EPOCH)?;
        let planned_epoch = cur_epoch.saturating_add(1);
        self.revocation_overlay.security_epoch = planned_epoch;
        self.store.ensure_dirs()?;
        save_overlay_atomic(
            &self.store.revocations_dir(),
            signer,
            &self.revocation_overlay,
            &format!("unix:{now_unix}"),
        )?;
        let actual_epoch = hsm.increment_nv_counter(NV_INDEX_REVOCATION_EPOCH)?;
        if actual_epoch != planned_epoch {
            self.revocation_overlay.security_epoch = actual_epoch;
            save_overlay_atomic(
                &self.store.revocations_dir(),
                signer,
                &self.revocation_overlay,
                &format!("unix:{now_unix}"),
            )?;
        }
        Ok(actual_epoch)
    }

    /// Холодное восстановление при загрузке (`recover_on_boot_validated` с раздельными TPM NV-эпохами,
    /// загрузкой `time_floor.json` и наложением `RevocationOverlayV1`, включая `revoked_ct_labels`).
    pub fn bootstrap_from_disk(
        &mut self,
        pubkey: &HybridPublicKey,
        min_revision_epoch: u64,
        min_revocation_epoch: u64,
        exec: &mut impl DataplaneExecutor,
    ) -> Result<bool, AgentError> {
        let floor_path = self.time_floor_path();
        self.last_verified_utc_sec = load_persisted_time_floor(&floor_path)?;
        let now = current_unix_sec();
        let time_eval = evaluate_time_floor(now, self.last_verified_utc_sec);
        if time_eval.allow_scheduled_windows {
            self.last_verified_utc_sec = save_persisted_time_floor(&floor_path, now)?;
        }

        let outcome = self.store.recover_on_boot_validated(
            pubkey,
            min_revision_epoch,
            min_revocation_epoch,
            |cfg| compile_policy(cfg, &CompileContext::default()).is_ok(),
        )?;

        self.revocation_overlay = outcome.revocation_overlay.clone();
        self.revoked_ct_labels.clear();
        for &(uid, rgen) in &self.revocation_overlay.revoked_ct_labels {
            self.revoked_ct_labels.insert(CtRuleLabel::new(uid, rgen));
        }

        let boot_ctx = CompileContext {
            revoked_ct_labels: self.revoked_ct_labels.clone(),
            eval_unix_sec: time_eval.allow_scheduled_windows.then_some(now),
            ..Default::default()
        };
        let mut ir = compile_policy(&outcome.config, &boot_ctx).map_err(AgentError::Validation)?;
        if !time_eval.allow_scheduled_windows {
            for r in &mut ir.rules {
                r.schedule_active = false;
            }
        }

        let xdp_deny = self.collect_xdp_deny_cidrs(&ir);
        let staged_xdp_gen = if ir.ebpf.xdp_enabled {
            exec.stage_xdp_generation(&xdp_deny)?
        } else {
            None
        };
        let env = self.build_compile_env(
            &ir,
            self.revoked_ct_labels.clone(),
            Vec::new(),
            Vec::new(),
            now,
        );
        self.sync_sshd_if_configured(&outcome.config, Some(&ir), None)?;
        exec.apply_policy(&ir, &env)?;
        if let Some(target_gen) = staged_xdp_gen {
            exec.flip_xdp_generation(target_gen)?;
        }
        if self.sshd_runtime_dir.is_some() {
            exec.reload_sshd()?;
        }
        self.active_rev_id = Some(outcome.loaded_rev_id);
        self.active_config = Some(outcome.config);
        self.active_ir = Some(ir);
        self.pending = None;
        Ok(outcome.rolled_back_from_pending_commit)
    }

    /// Стадия 1 Саги (`commit-confirm`): оптимистичная проверка `expected_base_rev_id`,
    /// запись подписанного кандидата и подписанного барьера `pending_commit.json` ДО Netlink,
    /// Canary, Dual-Bind и раздельное хранение `staged_revoked_labels`.
    #[allow(clippy::too_many_arguments)]
    pub fn stage_commit_confirm(
        &mut self,
        candidate_cfg: &FirewallConfig,
        expected_base_rev_id: Option<u64>,
        admin_source_ip: Option<IpAddr>,
        confirm_ttl_secs: u64,
        canary_flows: &[CanaryFlow],
        signer: &HybridKeyPair,
        exec: &mut impl DataplaneExecutor,
    ) -> Result<CommitOutcome, AgentError> {
        if self.pending.is_some() {
            return Err(AgentError::SagaState(
                "уже есть активный незавершённый коммит (confirm или rollback обязательны)"
                    .to_owned(),
            ));
        }
        if let Some(expected) = expected_base_rev_id {
            let current = self.active_rev_id.unwrap_or(0);
            if current != expected {
                return Err(AgentError::SagaState(format!(
                    "конфликт базовой ревизии (optimistic concurrency): ожидалась {expected}, активна {current}"
                )));
            }
        }

        let prev_gens = self.active_ir.as_ref().map_or_else(Default::default, |ir| {
            ir.rules
                .iter()
                .map(|r| {
                    (
                        r.id.clone(),
                        (r.semantics_digest.clone(), r.ct_label.rule_gen),
                    )
                })
                .collect()
        });
        // Проверяем Secure Time Floor до компиляции, чтобы расписания `schedule_ref`
        // сразу оценивались в актуальном времени (fail-closed при отставании часов).
        let now = current_unix_sec();
        let time_eval = evaluate_time_floor(now, self.last_verified_utc_sec);
        let ctx = CompileContext {
            active_admin_source_ip: admin_source_ip,
            previous_rule_gens: prev_gens,
            revoked_ct_labels: self.revoked_ct_labels.clone(),
            eval_unix_sec: time_eval.allow_scheduled_windows.then_some(now),
        };
        let mut candidate_ir =
            compile_policy(candidate_cfg, &ctx).map_err(AgentError::Validation)?;

        if !time_eval.allow_scheduled_windows {
            for r in &mut candidate_ir.rules {
                r.schedule_active = false;
            }
        } else {
            let _ = save_persisted_time_floor(&self.time_floor_path(), now);
            self.last_verified_utc_sec = self.last_verified_utc_sec.max(now);
        }

        // Вычисляем план отзыва устаревших правил по `CtRuleLabel` (храним отдельно до confirm!)
        let prev_snaps: Vec<_> = self
            .active_ir
            .as_ref()
            .map(|ir| ir.rules.iter().map(|r| r.to_gen_snapshot()).collect())
            .unwrap_or_default();
        let next_snaps: Vec<_> = candidate_ir
            .rules
            .iter()
            .map(|r| r.to_gen_snapshot())
            .collect();
        let rev_plan = compute_revocation_plan(&prev_snaps, &next_snaps);
        let staged_revoked_labels: BTreeSet<CtRuleLabel> =
            rev_plan.revoked_labels.iter().copied().collect();

        // Метки новых/изменённых правил кандидата, которые НЕ существовали в active_ir
        let active_labels: BTreeSet<CtRuleLabel> = self
            .active_ir
            .as_ref()
            .map(|ir| ir.rules.iter().map(|r| r.ct_label).collect())
            .unwrap_or_default();
        let candidate_only_labels: Vec<CtRuleLabel> = candidate_ir
            .rules
            .iter()
            .map(|r| r.ct_label)
            .filter(|lbl| !active_labels.contains(lbl))
            .collect();

        let mut effective_revoked = self.revoked_ct_labels.clone();
        effective_revoked.extend(staged_revoked_labels.iter().copied());

        // Проверяем Canary-потоки до любого касания Netlink
        if !canary_flows.is_empty() {
            let eval_env = RuntimeEvaluationEnv {
                dynamic_iface_ips: firewall_netlink::collect_live_dynamic_iface_ips(
                    &candidate_ir.network,
                ),
                revocation_overlay: self.revocation_overlay.clone(),
                revoked_ct_labels: effective_revoked.clone(),
                emergency_edl_deny: self.ti_edl_deny_cidrs.clone(),
                posture_quarantine: self.posture_quarantine_cidrs.clone(),
                now_unix: Some(now),
                ..Default::default()
            };
            let canary_res = run_canary_suite(&candidate_ir, &eval_env, canary_flows);
            let failures: Vec<String> = canary_res
                .into_iter()
                .filter(|c| !c.passed)
                .map(|c| {
                    format!(
                        "{} (ожидалось {:?}, получено {:?})",
                        c.name, c.expected_verdict, c.actual_verdict
                    )
                })
                .collect();
            if !failures.is_empty() {
                return Err(AgentError::CanaryFailed(failures));
            }
        }

        // Dual-Bind на время commit-confirm окна
        let mut dual_web = Vec::new();
        let mut dual_ssh = Vec::new();
        let cand_web_port = candidate_cfg.cluster_shared.management_auth.web_portal.port;
        let cand_ssh_port = candidate_cfg.cluster_shared.management_auth.ssh.port;
        let prev_web_port = self
            .active_config
            .as_ref()
            .map_or(8443, |c| c.cluster_shared.management_auth.web_portal.port);
        let dual_port_enabled = candidate_cfg
            .cluster_shared
            .management_auth
            .dual_port_during_commit_confirm;
        if dual_port_enabled && let Some(prev_cfg) = &self.active_config {
            let p_web = prev_cfg.cluster_shared.management_auth.web_portal.port;
            let p_ssh = prev_cfg.cluster_shared.management_auth.ssh.port;
            if p_web != cand_web_port && p_web != 0 {
                dual_web.push(p_web);
            }
            if p_ssh != cand_ssh_port && p_ssh != 0 {
                dual_ssh.push(p_ssh);
            }
        }
        let candidate_web_port =
            (cand_web_port != prev_web_port && cand_web_port != 0).then_some(cand_web_port);

        // 1. СНАЧАЛА сохраняем на диск подписанную ревизию-кандидат и подписанный барьер `pending_commit.json`
        let next_rev_id = self.active_rev_id.map_or(1, |id| id + 1);
        let prev_rev_id = self.active_rev_id.unwrap_or(0);
        let ttl = confirm_ttl_secs.clamp(5, 3600);

        let staged_header = RevisionHeader {
            rev_id: next_rev_id,
            security_epoch: 0, // Обновляется реальным TPM NV при confirm
            schema_version: candidate_cfg.version,
            slot: self.slot,
            author: "staged".to_owned(),
            reason: "commit-confirm-candidate".to_owned(),
            created_at_utc: format!("unix:{now}"),
        };
        self.store
            .stage_candidate_revision(signer, &staged_header, candidate_cfg)?;

        let barrier = PendingCommitBarrier {
            pending_commit_id: format!("pending-{next_rev_id}"),
            candidate_rev_id: next_rev_id,
            previous_confirmed_rev_id: prev_rev_id,
            expires_at_unix_sec: now.saturating_add(ttl),
            security_epoch: self.revocation_overlay.security_epoch,
        };
        self.store.write_pending_barrier(signer, &barrier)?;

        let compile_env = self.build_compile_env(
            &candidate_ir,
            effective_revoked,
            dual_web.clone(),
            dual_ssh.clone(),
            now,
        );

        // 2. Двухфазное переключение XDP + nftables (Section 9) под барьером защитного пересечения:
        //    Фаза 1: stage неактивного поколения XDP LPM -> Фаза 2: atomic nftables -> Фаза 3: atomic flip XDP!
        let xdp_deny = self.collect_xdp_deny_cidrs(&candidate_ir);
        let staged_xdp_gen = if candidate_ir.ebpf.xdp_enabled {
            match exec.stage_xdp_generation(&xdp_deny) {
                Ok(g) => g,
                Err(err) => {
                    let _ = self.store.clear_pending_barrier();
                    return Err(err);
                }
            }
        } else {
            None
        };

        self.sync_sshd_if_configured(
            candidate_cfg,
            Some(&candidate_ir),
            dual_ssh.first().copied(),
        )?;
        if let Err(err) = exec.apply_policy(&candidate_ir, &compile_env) {
            let _ = self.store.clear_pending_barrier();
            return Err(err);
        }
        if let Some(target_gen) = staged_xdp_gen {
            exec.flip_xdp_generation(target_gen)?;
        }
        let ct_deleted = if rev_plan.revoked_labels.is_empty() {
            0
        } else {
            exec.revoke_immediate(&rev_plan.revoked_labels)?
        };
        if self.sshd_runtime_dir.is_some() {
            exec.reload_sshd()?;
        }

        self.pending = Some(PendingCommitState {
            barrier: barrier.clone(),
            candidate_config: candidate_cfg.clone(),
            candidate_ir,
            dual_bind_web_ports: dual_web.clone(),
            dual_bind_ssh_ports: dual_ssh.clone(),
            staged_revoked_labels,
            candidate_only_labels,
            deadline_monotonic: Some(Instant::now() + Duration::from_secs(ttl)),
        });

        Ok(CommitOutcome {
            candidate_rev_id: next_rev_id,
            pending_commit_id: barrier.pending_commit_id,
            dual_bind_web_ports: dual_web,
            dual_bind_ssh_ports: dual_ssh,
            candidate_web_port,
            dual_port_during_commit_confirm: dual_port_enabled,
            revoked_labels: rev_plan.revoked_labels,
            ct_deleted,
        })
    }

    /// Стадия 2 Саги: явное подтверждение (`confirm`), фиксация в кольце слота,
    /// персистентный отзыв `staged_revoked_labels` в `RevocationOverlayV1` (до инкремента TPM NV).
    /// В штатном `confirm_pending` читаем текущую `NV_INDEX_REVISION_EPOCH` без инкремента,
    /// чтобы LKG-1..4 и Golden оставались восстанавливаемыми по `BCK-03`.
    pub fn confirm_pending(
        &mut self,
        signer: &HybridKeyPair,
        hsm: &mut dyn HardwareSecurityModule,
        exec: &mut impl DataplaneExecutor,
        mark_as_golden: bool,
    ) -> Result<u64, AgentError> {
        let pending = self.pending.take().ok_or_else(|| {
            AgentError::SagaState("нет активного незавершённого коммита (pending)".to_owned())
        })?;
        let now = current_unix_sec();
        let mono_expired = pending
            .deadline_monotonic
            .is_some_and(|d| Instant::now() >= d);
        let wall_expired = now >= pending.barrier.expires_at_unix_sec;
        if mono_expired || wall_expired {
            self.pending = Some(pending);
            self.rollback_pending(signer, hsm, exec)?;
            return Err(AgentError::SagaState(
                "срок подтверждения commit-confirm истёк; выполнен автоматический откат".to_owned(),
            ));
        }

        let rev_epoch = hsm.read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)?;

        // Сливаем staged_revoked_labels в подтверждённое множество и краш-безопасно сохраняем в RevocationOverlayV1
        if !pending.staged_revoked_labels.is_empty() {
            let mut changed = false;
            for lbl in &pending.staged_revoked_labels {
                self.revoked_ct_labels.insert(*lbl);
                let pair = (lbl.rule_uid, lbl.rule_gen);
                if !self.revocation_overlay.revoked_ct_labels.contains(&pair) {
                    self.revocation_overlay.revoked_ct_labels.push(pair);
                    changed = true;
                }
            }
            if changed {
                self.persist_overlay_and_increment_epoch(signer, hsm, now)?;
            }
        }

        let header = RevisionHeader {
            rev_id: pending.barrier.candidate_rev_id,
            security_epoch: rev_epoch,
            schema_version: pending.candidate_config.version,
            slot: self.slot,
            author: "admin".to_owned(),
            reason: "commit-confirm".to_owned(),
            created_at_utc: format!("unix:{now}"),
        };
        self.store
            .commit_revision(signer, &header, &pending.candidate_config, mark_as_golden)?;
        self.store.clear_pending_barrier()?;

        // Снимаем временные dual-bind порты на боевом датаплейне и в sshd_config
        self.sync_sshd_if_configured(&pending.candidate_config, Some(&pending.candidate_ir), None)?;
        if !pending.dual_bind_web_ports.is_empty() || !pending.dual_bind_ssh_ports.is_empty() {
            let env = self.build_compile_env(
                &pending.candidate_ir,
                self.revoked_ct_labels.clone(),
                Vec::new(),
                Vec::new(),
                now,
            );
            exec.apply_policy(&pending.candidate_ir, &env)?;
        }
        if self.sshd_runtime_dir.is_some() {
            exec.reload_sshd()?;
        }

        self.active_rev_id = Some(header.rev_id);
        self.active_config = Some(pending.candidate_config);
        self.active_ir = Some(pending.candidate_ir);
        let _ = self.drafts.on_active_revision_advanced(header.rev_id);
        let _ = save_persisted_time_floor(&self.time_floor_path(), now);
        Ok(header.rev_id)
    }

    /// Явный security-инцидентный сдвиг анти-откатной эпохи `NV_INDEX_REVISION_EPOCH`:
    /// переподписывает активную ревизию как новый `Golden` на эпохе `cur + 1`, инвалидируя старые ревизии.
    pub fn ratchet_revision_security_epoch(
        &mut self,
        signer: &HybridKeyPair,
        hsm: &mut dyn HardwareSecurityModule,
    ) -> Result<u64, AgentError> {
        let (Some(active_id), Some(active_cfg)) = (self.active_rev_id, self.active_config.clone())
        else {
            return Err(AgentError::SagaState(
                "нет активной подтверждённой ревизии для сдвига security_epoch".to_owned(),
            ));
        };
        let now = current_unix_sec();
        let cur_epoch = hsm.read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)?;
        let next_epoch = cur_epoch.saturating_add(1);
        let next_rev_id = active_id.saturating_add(1);
        let header = RevisionHeader {
            rev_id: next_rev_id,
            security_epoch: next_epoch,
            schema_version: active_cfg.version,
            slot: self.slot,
            author: "security-ratchet".to_owned(),
            reason: "security-epoch-ratchet".to_owned(),
            created_at_utc: format!("unix:{now}"),
        };
        // Сначала записываем ревизию на диск, затем поднимаем монотонный TPM NV счётчик!
        self.store
            .commit_revision(signer, &header, &active_cfg, true)?;
        let actual_epoch = hsm.increment_nv_counter(NV_INDEX_REVISION_EPOCH)?;
        if actual_epoch != next_epoch {
            let mut fixed = header;
            fixed.security_epoch = actual_epoch;
            self.store
                .commit_revision(signer, &fixed, &active_cfg, true)?;
        }
        self.active_rev_id = Some(next_rev_id);
        Ok(actual_epoch)
    }

    /// Откат активного `pending` (по тайм-ауту или команде `rollback`):
    /// - НЕ отравляет предыдущую ревизию `staged_revoked_labels`;
    /// - немедленно отзывает `candidate_only_labels` (убивая сессии, открытые в окне pending);
    /// - восстанавливает предыдущую политику (или включает `Boot Lockdown` при откате OOBE rev 1) ДО снятия `pending_commit.json`;
    /// - гарантированно сохраняет `RevocationOverlayV1`!
    pub fn rollback_pending(
        &mut self,
        signer: &HybridKeyPair,
        hsm: &mut dyn HardwareSecurityModule,
        exec: &mut impl DataplaneExecutor,
    ) -> Result<(), AgentError> {
        // Не очищаем `self.pending` до успешного завершения всех шагов отката:
        // при транзиентном сбое брокера или HSM повторный тик/вызов сможет повторить откат!
        let candidate_only_labels = self
            .pending
            .as_ref()
            .ok_or_else(|| AgentError::SagaState("нет ожидающего коммита для отката".to_owned()))?
            .candidate_only_labels
            .clone();
        let now = current_unix_sec();

        // Отзываем метки, созданные исключительно кандидатом, чтобы сессии из окна pending не пережили rollback!
        if !candidate_only_labels.is_empty() {
            let mut changed = false;
            for lbl in &candidate_only_labels {
                self.revoked_ct_labels.insert(*lbl);
                let pair = (lbl.rule_uid, lbl.rule_gen);
                if !self.revocation_overlay.revoked_ct_labels.contains(&pair) {
                    self.revocation_overlay.revoked_ct_labels.push(pair);
                    changed = true;
                }
            }
            if changed {
                self.persist_overlay_and_increment_epoch(signer, hsm, now)?;
            }
            exec.revoke_immediate(&candidate_only_labels)?;
        }

        // Сначала восстанавливаем предыдущую политику в data plane (или Boot Lockdown при OOBE без active_ir),
        // и ТОЛЬКО затем очищаем барьер `pending_commit.json` и `self.pending`!
        if let Some(prev_ir) = &self.active_ir {
            let xdp_deny = self.collect_xdp_deny_cidrs(prev_ir);
            let staged_xdp_gen = if prev_ir.ebpf.xdp_enabled {
                exec.stage_xdp_generation(&xdp_deny)?
            } else {
                None
            };
            let env = self.build_compile_env(
                prev_ir,
                self.revoked_ct_labels.clone(),
                Vec::new(),
                Vec::new(),
                now,
            );
            if let Some(prev_cfg) = &self.active_config {
                self.sync_sshd_if_configured(prev_cfg, Some(prev_ir), None)?;
            }
            exec.apply_policy(prev_ir, &env)?;
            if let Some(target_gen) = staged_xdp_gen {
                exec.flip_xdp_generation(target_gen)?;
            }
            if self.active_config.is_some() && self.sshd_runtime_dir.is_some() {
                exec.reload_sshd()?;
            }
        } else {
            self.write_lockdown_sshd_files()?;
            exec.enforce_boot_lockdown()?;
            if self.sshd_runtime_dir.is_some() {
                exec.reload_sshd()?;
            }
        }
        self.store.clear_pending_barrier()?;
        self.pending = None;
        Ok(())
    }

    /// Проверяет истечение дедлайна (по монотонному `Instant` и UTC-времени) и при просрочке
    /// автоматически откатывает `pending`-коммит.
    pub fn check_and_expire_pending(
        &mut self,
        signer: &HybridKeyPair,
        hsm: &mut dyn HardwareSecurityModule,
        exec: &mut impl DataplaneExecutor,
    ) -> Result<bool, AgentError> {
        let expired = match &self.pending {
            Some(p) => {
                let mono_expired = p.deadline_monotonic.is_some_and(|d| Instant::now() >= d);
                let wall_expired = current_unix_sec() >= p.barrier.expires_at_unix_sec;
                mono_expired || wall_expired
            }
            None => false,
        };
        if expired {
            self.rollback_pending(signer, hsm, exec)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Экстренный отзыв (IP CIDR / `CtRuleLabel`) с краш-безопасным сохранением `RevocationOverlayV1`
    /// до инкремента `NV_INDEX_REVOCATION_EPOCH` и перекомпиляцией активного либо pending-кандидата.
    pub fn emergency_revoke_cidr_and_label(
        &mut self,
        cidr: Option<firewall_config::RevokedCidrEntry>,
        label: Option<CtRuleLabel>,
        signer: &HybridKeyPair,
        hsm: &mut dyn HardwareSecurityModule,
        exec: &mut impl DataplaneExecutor,
    ) -> Result<(), AgentError> {
        let revoked_cidr_for_flush = cidr.as_ref().map(|c| c.cidr);
        let mut overlay_dirty = false;
        if let Some(c) = cidr {
            self.revocation_overlay.revoked_cidrs.push(c);
            overlay_dirty = true;
        }
        if let Some(lbl) = label {
            self.revoked_ct_labels.insert(lbl);
            let pair = (lbl.rule_uid, lbl.rule_gen);
            if !self.revocation_overlay.revoked_ct_labels.contains(&pair) {
                self.revocation_overlay.revoked_ct_labels.push(pair);
                overlay_dirty = true;
            }
        }
        let now = current_unix_sec();
        if overlay_dirty {
            self.persist_overlay_and_increment_epoch(signer, hsm, now)?;
        }
        if let Some(lbl) = label {
            exec.revoke_immediate(&[lbl])?;
        }
        // Если есть активный pending-кандидат, переприменяем именно его (сохраняя dual_bind и staged_revoked_labels)!
        if let Some(pending) = &self.pending {
            let mut effective_revoked = self.revoked_ct_labels.clone();
            effective_revoked.extend(pending.staged_revoked_labels.iter().copied());
            let xdp_deny = self.collect_xdp_deny_cidrs(&pending.candidate_ir);
            let staged_xdp_gen = if pending.candidate_ir.ebpf.xdp_enabled {
                exec.stage_xdp_generation(&xdp_deny)?
            } else {
                None
            };
            let env = self.build_compile_env(
                &pending.candidate_ir,
                effective_revoked,
                pending.dual_bind_web_ports.clone(),
                pending.dual_bind_ssh_ports.clone(),
                now,
            );
            exec.apply_policy(&pending.candidate_ir, &env)?;
            if let Some(target_gen) = staged_xdp_gen {
                exec.flip_xdp_generation(target_gen)?;
            }
        } else if let Some(active_ir) = &self.active_ir {
            let xdp_deny = self.collect_xdp_deny_cidrs(active_ir);
            let staged_xdp_gen = if active_ir.ebpf.xdp_enabled {
                exec.stage_xdp_generation(&xdp_deny)?
            } else {
                None
            };
            let env = self.build_compile_env(
                active_ir,
                self.revoked_ct_labels.clone(),
                Vec::new(),
                Vec::new(),
                now,
            );
            exec.apply_policy(active_ir, &env)?;
            if let Some(target_gen) = staged_xdp_gen {
                exec.flip_xdp_generation(target_gen)?;
            }
        }
        if let Some(revoked_cidr) = revoked_cidr_for_flush {
            let _ = exec.flush_conntrack_by_cidrs(&[revoked_cidr]);
        }
        Ok(())
    }

    /// Экстренный отзыв учётной записи администратора (`revoked_subjects`) с сохранением оверлея
    /// и мгновенным пересозданием `/run/firewall/sshd/authorized_keys`.
    pub fn emergency_revoke_subject(
        &mut self,
        subject: &str,
        signer: &HybridKeyPair,
        hsm: &mut dyn HardwareSecurityModule,
    ) -> Result<(), AgentError> {
        let trimmed = subject.trim();
        if trimmed.is_empty() {
            return Err(AgentError::SagaState(
                "пустой subject для отзыва".to_owned(),
            ));
        }
        if !self
            .revocation_overlay
            .revoked_subjects
            .iter()
            .any(|s| s == trimmed)
        {
            self.revocation_overlay
                .revoked_subjects
                .push(trimmed.to_owned());
            self.persist_overlay_and_increment_epoch(signer, hsm, current_unix_sec())?;
            self.resync_sshd_active_or_pending()?;
        }
        Ok(())
    }

    /// Экстренный отзыв клиентского сертификата (`revoked_cert_x5t_s256`) и/или SSH-ключа (`revoked_key_ids`)
    /// с краш-безопасным сохранением `RevocationOverlayV1` и пересозданием `authorized_keys`.
    pub fn emergency_revoke_cert_and_key(
        &mut self,
        cert_x5t_s256: Option<&str>,
        key_id: Option<&str>,
        signer: &HybridKeyPair,
        hsm: &mut dyn HardwareSecurityModule,
    ) -> Result<(), AgentError> {
        let mut dirty = false;
        let mut ssh_dirty = false;
        if let Some(x5t) = cert_x5t_s256.map(str::trim).filter(|s| !s.is_empty())
            && !self
                .revocation_overlay
                .revoked_cert_x5t_s256
                .iter()
                .any(|c| c == x5t)
        {
            self.revocation_overlay
                .revoked_cert_x5t_s256
                .push(x5t.to_owned());
            dirty = true;
        }
        if let Some(kid) = key_id.map(str::trim).filter(|s| !s.is_empty())
            && !self
                .revocation_overlay
                .revoked_key_ids
                .iter()
                .any(|k| k == kid)
        {
            self.revocation_overlay.revoked_key_ids.push(kid.to_owned());
            dirty = true;
            ssh_dirty = true;
        }
        if dirty {
            self.persist_overlay_and_increment_epoch(signer, hsm, current_unix_sec())?;
            if ssh_dirty {
                self.resync_sshd_active_or_pending()?;
            }
        }
        Ok(())
    }

    /// Снимает запись из `RevocationOverlayV1` (CIDR, субъект, отпечаток сертификата, ключ или метку правила)
    /// с монотонным ростом эпохи оверлея и переприменением датаплейна / sshd.
    #[allow(clippy::too_many_arguments)]
    pub fn unrevoke_overlay_entry(
        &mut self,
        cidr: Option<IpNet>,
        label: Option<CtRuleLabel>,
        subject: Option<&str>,
        cert_x5t_s256: Option<&str>,
        key_id: Option<&str>,
        signer: &HybridKeyPair,
        hsm: &mut dyn HardwareSecurityModule,
        exec: &mut impl DataplaneExecutor,
    ) -> Result<bool, AgentError> {
        let mut removed_any = false;
        let mut dataplane_dirty = false;
        let mut ssh_dirty = false;

        if let Some(target_cidr) = cidr {
            let before = self.revocation_overlay.revoked_cidrs.len();
            self.revocation_overlay
                .revoked_cidrs
                .retain(|c| c.cidr != target_cidr);
            if self.revocation_overlay.revoked_cidrs.len() != before {
                removed_any = true;
                dataplane_dirty = true;
            }
        }
        if let Some(lbl) = label {
            let pair = (lbl.rule_uid, lbl.rule_gen);
            let removed_set = self.revoked_ct_labels.remove(&lbl);
            let before = self.revocation_overlay.revoked_ct_labels.len();
            self.revocation_overlay
                .revoked_ct_labels
                .retain(|&p| p != pair);
            if removed_set || self.revocation_overlay.revoked_ct_labels.len() != before {
                removed_any = true;
                dataplane_dirty = true;
            }
        }
        if let Some(sub) = subject.map(str::trim).filter(|s| !s.is_empty()) {
            let before = self.revocation_overlay.revoked_subjects.len();
            self.revocation_overlay
                .revoked_subjects
                .retain(|s| s != sub);
            if self.revocation_overlay.revoked_subjects.len() != before {
                removed_any = true;
                ssh_dirty = true;
            }
        }
        if let Some(x5t) = cert_x5t_s256.map(str::trim).filter(|s| !s.is_empty()) {
            let before = self.revocation_overlay.revoked_cert_x5t_s256.len();
            self.revocation_overlay
                .revoked_cert_x5t_s256
                .retain(|c| c != x5t);
            if self.revocation_overlay.revoked_cert_x5t_s256.len() != before {
                removed_any = true;
            }
        }
        if let Some(kid) = key_id.map(str::trim).filter(|s| !s.is_empty()) {
            let before = self.revocation_overlay.revoked_key_ids.len();
            self.revocation_overlay.revoked_key_ids.retain(|k| k != kid);
            if self.revocation_overlay.revoked_key_ids.len() != before {
                removed_any = true;
                ssh_dirty = true;
            }
        }

        if !removed_any {
            return Ok(false);
        }

        let now = current_unix_sec();
        self.persist_overlay_and_increment_epoch(signer, hsm, now)?;

        if ssh_dirty {
            self.resync_sshd_active_or_pending()?;
        }
        if dataplane_dirty {
            if let Some(pending) = &self.pending {
                let mut effective_revoked = self.revoked_ct_labels.clone();
                effective_revoked.extend(pending.staged_revoked_labels.iter().copied());
                let xdp_deny = self.collect_xdp_deny_cidrs(&pending.candidate_ir);
                let staged_xdp_gen = if pending.candidate_ir.ebpf.xdp_enabled {
                    exec.stage_xdp_generation(&xdp_deny)?
                } else {
                    None
                };
                let env = self.build_compile_env(
                    &pending.candidate_ir,
                    effective_revoked,
                    pending.dual_bind_web_ports.clone(),
                    pending.dual_bind_ssh_ports.clone(),
                    now,
                );
                exec.apply_policy(&pending.candidate_ir, &env)?;
                if let Some(target_gen) = staged_xdp_gen {
                    exec.flip_xdp_generation(target_gen)?;
                }
            } else if let Some(active_ir) = &self.active_ir {
                let xdp_deny = self.collect_xdp_deny_cidrs(active_ir);
                let staged_xdp_gen = if active_ir.ebpf.xdp_enabled {
                    exec.stage_xdp_generation(&xdp_deny)?
                } else {
                    None
                };
                let env = self.build_compile_env(
                    active_ir,
                    self.revoked_ct_labels.clone(),
                    Vec::new(),
                    Vec::new(),
                    now,
                );
                exec.apply_policy(active_ir, &env)?;
                if let Some(target_gen) = staged_xdp_gen {
                    exec.flip_xdp_generation(target_gen)?;
                }
            }
        }
        Ok(true)
    }

    /// Периодическая сверка временных окон `ScheduleObjectConfig` (дни недели / HH:MM / часовой пояс):
    /// при изменении активности любого правила перекомпилирует активную политику, применяет её в `nftables`
    /// и при закрытии окна правила с `RevokeMode::Immediate` сбрасывает его активные `conntrack`-сессии.
    pub fn reconcile_schedule_transitions(
        &mut self,
        exec: &mut impl DataplaneExecutor,
    ) -> Result<bool, AgentError> {
        if self.pending.is_some() {
            return Ok(false);
        }
        let (Some(active_cfg), Some(active_ir)) = (&self.active_config, &self.active_ir) else {
            return Ok(false);
        };
        if !active_ir.rules.iter().any(|r| r.schedule_ref.is_some()) {
            return Ok(false);
        }

        let now = current_unix_sec();
        let time_eval = evaluate_time_floor(now, self.last_verified_utc_sec);
        if time_eval.allow_scheduled_windows {
            let _ = save_persisted_time_floor(&self.time_floor_path(), now);
            self.last_verified_utc_sec = self.last_verified_utc_sec.max(now);
        }

        let schedules_by_name: BTreeMap<&str, &firewall_config::ScheduleObjectConfig> = active_cfg
            .cluster_shared
            .objects
            .schedules
            .iter()
            .map(|s| (s.id.as_str(), s))
            .collect();

        let mut changed = false;
        let mut newly_closed_immediate_labels = Vec::new();
        for rule in &active_ir.rules {
            let Some(ref sched_name) = rule.schedule_ref else {
                continue;
            };
            let desired_active = if !time_eval.allow_scheduled_windows {
                false
            } else {
                schedules_by_name
                    .get(sched_name.as_str())
                    .is_some_and(|s| s.is_active_at_unix(now))
            };
            if desired_active != rule.schedule_active {
                changed = true;
                if rule.schedule_active
                    && !desired_active
                    && rule.revoke_mode == RevokeMode::Immediate
                {
                    newly_closed_immediate_labels.push(rule.ct_label);
                }
            }
        }
        if !changed {
            return Ok(false);
        }

        let prev_gens: BTreeMap<String, (String, u32)> = active_ir
            .rules
            .iter()
            .map(|r| {
                (
                    r.id.clone(),
                    (r.semantics_digest.clone(), r.ct_label.rule_gen),
                )
            })
            .collect();
        let ctx = CompileContext {
            active_admin_source_ip: None,
            previous_rule_gens: prev_gens,
            revoked_ct_labels: self.revoked_ct_labels.clone(),
            eval_unix_sec: time_eval.allow_scheduled_windows.then_some(now),
        };
        let mut next_ir = compile_policy(active_cfg, &ctx).map_err(AgentError::Validation)?;
        if !time_eval.allow_scheduled_windows {
            for r in &mut next_ir.rules {
                r.schedule_active = false;
            }
        }

        let xdp_deny = self.collect_xdp_deny_cidrs(&next_ir);
        let staged_xdp_gen = if next_ir.ebpf.xdp_enabled {
            exec.stage_xdp_generation(&xdp_deny)?
        } else {
            None
        };
        let env = self.build_compile_env(
            &next_ir,
            self.revoked_ct_labels.clone(),
            Vec::new(),
            Vec::new(),
            now,
        );
        exec.apply_policy(&next_ir, &env)?;
        if let Some(target_gen) = staged_xdp_gen {
            exec.flip_xdp_generation(target_gen)?;
        }
        if !newly_closed_immediate_labels.is_empty() {
            let _ = exec.flush_conntrack_by_labels(&newly_closed_immediate_labels);
        }
        self.active_ir = Some(next_ir);
        Ok(true)
    }

    fn resync_sshd_active_or_pending(&self) -> Result<(), AgentError> {
        if let Some(pending) = &self.pending {
            self.sync_sshd_if_configured(
                &pending.candidate_config,
                Some(&pending.candidate_ir),
                pending.dual_bind_ssh_ports.first().copied(),
            )?;
        } else if let Some(active_cfg) = &self.active_config {
            self.sync_sshd_if_configured(active_cfg, self.active_ir.as_ref(), None)?;
        }
        Ok(())
    }
}

fn read_non_symlink_text(path: &Path) -> Result<String, AgentError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(AgentError::Broker(format!(
            "запрещено чтение секрета по симлинку/не-файлу {}",
            path.display()
        )));
    }
    Ok(std::fs::read_to_string(path)?)
}

/// Проверяет безопасное имя секрета в `/run/firewall-secrets` (`[A-Za-z0-9_.-]{1,64}`, без `..` и ведущей точки).
#[must_use]
pub fn is_safe_secret_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn load_wg_private_key_optional(
    key_ref: Option<&str>,
) -> Result<Option<zeroize::Zeroizing<[u8; 32]>>, AgentError> {
    load_wg_private_key_optional_in_dir(key_ref, None)
}

fn load_wg_private_key_optional_in_dir(
    key_ref: Option<&str>,
    secrets_dir_override: Option<&Path>,
) -> Result<Option<zeroize::Zeroizing<[u8; 32]>>, AgentError> {
    let Some(raw_ref) = key_ref.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let secrets_dir = secrets_dir_override
        .map(Path::to_path_buf)
        .or_else(|| std::env::var_os("FIREWALL_SECRETS_DIR").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("/run/firewall-secrets"));
    let text = if raw_ref.starts_with('/') {
        read_non_symlink_text(Path::new(raw_ref))?
    } else if let Some(secret_name) = raw_ref.strip_prefix("secret:") {
        if !is_safe_secret_name(secret_name) {
            return Err(AgentError::Broker(format!(
                "недопустимое имя секрета WireGuard '{secret_name}'"
            )));
        }
        read_non_symlink_text(&secrets_dir.join(secret_name))?
    } else if is_safe_secret_name(raw_ref) && secrets_dir.join(raw_ref).exists() {
        read_non_symlink_text(&secrets_dir.join(raw_ref))?
    } else {
        raw_ref.to_owned()
    };
    let decoded = decode_wg_key_b64(&text)
        .map_err(|e| AgentError::Broker(format!("WireGuard private_key: {e}")))?;
    Ok(Some(decoded))
}

/// Вычисляет публичный ключ X25519 (base64) WireGuard по `private_key_ref` (`secret:<name>`, файл или base64)
/// с опциональной подменой каталога секретов (используется `InProcessBackend` и тестами).
#[must_use]
pub fn derive_wg_public_key_b64_from_ref_in_dir(
    key_ref: Option<&str>,
    secrets_dir_override: Option<&Path>,
) -> Option<String> {
    let priv_bytes = load_wg_private_key_optional_in_dir(key_ref, secrets_dir_override).ok()??;
    let sk = PrivateKey::from_private_key(&X25519, &priv_bytes[..]).ok()?;
    let pk = sk.compute_public_key().ok()?;
    Some(B64.encode(pk.as_ref()))
}

/// Вычисляет публичный ключ X25519 (base64) WireGuard по `private_key_ref` (`secret:<name>`, файл или base64).
#[must_use]
pub fn derive_wg_public_key_b64_from_ref(key_ref: Option<&str>) -> Option<String> {
    derive_wg_public_key_b64_from_ref_in_dir(key_ref, None)
}

/// Генерирует криптографически стойкую пару ключей WireGuard X25519 `(private_b64, public_b64)` на `aws-lc-rs`.
pub fn generate_wg_x25519_keypair() -> Result<(zeroize::Zeroizing<String>, String), AgentError> {
    let mut raw = zeroize::Zeroizing::new([0u8; 32]);
    aws_lc_rs::rand::fill(&mut raw[..])
        .map_err(|_| AgentError::Broker("сбой CSPRNG при генерации ключа WireGuard".to_owned()))?;
    // Стандартный clamping RFC 7748 / WireGuard Curve25519
    raw[0] &= 248;
    raw[31] = (raw[31] & 127) | 64;
    let sk = PrivateKey::from_private_key(&X25519, &raw[..]).map_err(|_| {
        AgentError::Broker("не удалось создать X25519 PrivateKey из случайного ключа".to_owned())
    })?;
    let pk = sk.compute_public_key().map_err(|_| {
        AgentError::Broker("не удалось вычислить публичный ключ X25519 WireGuard".to_owned())
    })?;
    Ok((
        zeroize::Zeroizing::new(B64.encode(&raw[..])),
        B64.encode(pk.as_ref()),
    ))
}

/// Генерирует криптографически стойкий 32-байтный PresharedKey (base64) на `aws-lc-rs`.
pub fn generate_wg_preshared_key() -> Result<zeroize::Zeroizing<String>, AgentError> {
    let mut raw = zeroize::Zeroizing::new([0u8; 32]);
    aws_lc_rs::rand::fill(&mut raw[..])
        .map_err(|_| AgentError::Broker("сбой CSPRNG при генерации PSK WireGuard".to_owned()))?;
    Ok(zeroize::Zeroizing::new(B64.encode(&raw[..])))
}

fn load_rosenpass_psks_for_peers(
    wg_cfg: &firewall_config::WireguardConfig,
) -> Result<BTreeMap<String, zeroize::Zeroizing<[u8; 32]>>, AgentError> {
    let rp_dir = std::env::var_os("FIREWALL_ROSENPASS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/rosenpass"));
    let mut out = BTreeMap::new();
    for peer in &wg_cfg.peers {
        let Some(rp_id) = peer
            .rosenpass_peer_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if rp_id.contains('/') || rp_id.contains("..") {
            return Err(AgentError::Broker(format!(
                "недопустимый rosenpass_peer_id '{rp_id}'"
            )));
        }
        let psk_path = rp_dir.join(format!("{rp_id}.psk"));
        if let Ok(meta) = std::fs::symlink_metadata(&psk_path)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_file()
        {
            let psk = read_rosenpass_psk(&psk_path)
                .map_err(|e| AgentError::Broker(format!("Rosenpass PSK '{rp_id}': {e}")))?;
            out.insert(rp_id.to_owned(), psk);
        }
    }
    Ok(out)
}

fn load_optional_routing_secrets() -> BTreeMap<String, String> {
    let mut secrets = BTreeMap::new();
    let secrets_dir = std::env::var_os("FIREWALL_SECRETS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall-secrets"));
    let Ok(entries) = std::fs::read_dir(&secrets_dir) else {
        return secrets;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        if let Some(name) = entry.file_name().to_str()
            && let Ok(val) = std::fs::read_to_string(&path)
        {
            let trimmed = val.trim().to_owned();
            secrets.insert(name.to_owned(), trimmed.clone());
            secrets.insert(format!("secret:{name}"), trimmed);
        }
    }
    secrets
}

pub(crate) fn sync_p1_runtime_snapshots(
    runtime_root: &Path,
    cfg: &FirewallConfig,
    ir: Option<&PolicyIr>,
) {
    use std::fs::OpenOptions;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    let target_dir = std::env::var_os("FW_RUNTIME_CONFIG_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let shared = PathBuf::from("/run/firewall-config");
            if runtime_root == Path::new("/run/firewall") && shared.exists() {
                shared
            } else {
                runtime_root.to_path_buf()
            }
        });
    let _ = std::fs::create_dir_all(&target_dir);

    let write_atomic = |name: &str, bytes: &[u8]| {
        let target = target_dir.join(name);
        let tmp = target_dir.join(format!(".{name}.tmp"));
        for p in [&tmp, &target] {
            if let Ok(meta) = std::fs::symlink_metadata(p)
                && meta.file_type().is_symlink()
            {
                return;
            }
        }
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o644)
            .open(&tmp)
        {
            let _ = f.set_permissions(std::fs::Permissions::from_mode(0o644));
            if f.write_all(bytes).is_ok() && f.sync_all().is_ok() {
                drop(f);
                let _ = std::fs::rename(&tmp, &target);
            }
        }
    };
    if let Ok(raw) = serde_json::to_vec_pretty(&cfg.cluster_shared.ips) {
        write_atomic("l7-guard-config.json", &raw);
    }
    if let Ok(raw) = serde_json::to_vec_pretty(&cfg.cluster_shared.ti_and_dns.dns_proxy) {
        write_atomic("dns-proxy-config.json", &raw);
    }
    if let Some(compiled_ir) = ir {
        let l7_objects_payload = serde_json::json!({
            "domains": compiled_ir.objects.domain_sets,
            "urls": compiled_ir.objects.url_sets,
        });
        if let Ok(raw) = serde_json::to_vec_pretty(&l7_objects_payload) {
            write_atomic("l7-objects.json", &raw);
        }
    }
    // Сохраняем операторские локальные поля в `ti-config.json` и выгружаем ПОЛНУЮ конфигурацию TI из политики.
    let ti_target = target_dir.join("ti-config.json");
    let mut ti_obj = std::fs::read(&ti_target)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    ti_obj
        .entry("local_domain_feed_files".to_owned())
        .or_insert_with(|| serde_json::json!(Vec::<String>::new()));
    ti_obj
        .entry("local_cidr_feed_files".to_owned())
        .or_insert_with(|| serde_json::json!(Vec::<String>::new()));
    ti_obj
        .entry("refresh_interval_secs".to_owned())
        .or_insert_with(|| serde_json::json!(60u64));
    let ti_cfg = &cfg.cluster_shared.ti_and_dns;
    if let Ok(v) = serde_json::to_value(&ti_cfg.feeds) {
        ti_obj.insert("feeds".to_owned(), v);
    }
    if let Ok(v) = serde_json::to_value(&ti_cfg.never_block_allowlist) {
        ti_obj.insert("never_block_allowlist".to_owned(), v);
    }
    if let Ok(v) = serde_json::to_value(&ti_cfg.never_block_domains) {
        ti_obj.insert("never_block_domains".to_owned(), v);
    }
    ti_obj.insert(
        "max_total_cidr_elements".to_owned(),
        serde_json::Value::from(ti_cfg.max_total_cidr_elements),
    );
    ti_obj.insert(
        "max_https_redirects".to_owned(),
        serde_json::Value::from(ti_cfg.max_https_redirects),
    );
    let protected_cidrs: Vec<ipnet::IpNet> = cfg
        .node_local
        .interfaces
        .iter()
        .flat_map(|iface| {
            iface
                .node_addresses
                .iter()
                .copied()
                .chain(iface.floating_vips.iter().map(|v| v.address))
        })
        .collect();
    if let Ok(v) = serde_json::to_value(&protected_cidrs) {
        ti_obj.insert("protected_interface_cidrs".to_owned(), v);
    }
    if let Some(ref mmdb) = cfg.cluster_shared.ti_and_dns.mmdb_path {
        ti_obj.insert(
            "mmdb_path".to_owned(),
            serde_json::Value::String(mmdb.clone()),
        );
    }
    if let Ok(v) = serde_json::to_value(&cfg.cluster_shared.ti_and_dns.blocked_countries) {
        ti_obj.insert("blocked_countries".to_owned(), v);
    }
    if let Ok(raw) = serde_json::to_vec_pretty(&serde_json::Value::Object(ti_obj)) {
        write_atomic("ti-config.json", &raw);
    }
    // Список доменов `ObjectKind::Domain` для синхронного DNS-snooping (`@dns_snoop_ip_v4/v6`)
    let snoop_domains: Vec<String> = cfg
        .cluster_shared
        .objects
        .domains
        .iter()
        .flat_map(|d| d.domains.iter().cloned())
        .collect();
    if let Ok(raw) = serde_json::to_vec_pretty(&snoop_domains) {
        write_atomic("dns-snoop-domains.json", &raw);
    }
    // Защитные лимиты `Kea DHCPv4` (`DHCP Starvation`)
    let kea_limits = build_kea4_hardening_limits(20, 4096);
    if let Ok(raw) = serde_json::to_vec_pretty(&kea_limits) {
        write_atomic("kea4-limits.json", &raw);
    }
    // Рендер конфигурации `BIRD 2` (`bird.conf`) при включённом `dynamic_routing`
    if let Some(ir_ref) = ir
        && cfg.cluster_shared.dynamic_routing.is_some()
    {
        let secrets = load_optional_routing_secrets();
        if let Ok(bird_conf) =
            render_bird2_config(ir_ref, detect_local_ha_standby(ir_ref), &secrets)
        {
            write_atomic("bird.conf", bird_conf.as_bytes());
        }
    }
    // Рендер Zero-Shell конфигов `rosenpass-<ifname>.toml` для WireGuard-интерфейсов с `rosenpass_enabled`
    for iface in &cfg.node_local.interfaces {
        if iface.kind == InterfaceKind::Wireguard
            && let Some(ref wg) = iface.wireguard
            && wg.rosenpass_enabled
        {
            let rp_toml = render_rosenpass_config(&iface.name, wg);
            write_atomic(
                &format!("rosenpass-{}.toml", iface.name),
                rp_toml.as_bytes(),
            );
        }
    }
    // Рендер конфигурации `Chrony + NTS` (`chrony.conf`) и `IPv6 RA` (`radvd.conf`)
    if cfg.cluster_shared.ntp.enabled {
        let chrony_conf = render_chrony_nts_config(&cfg.cluster_shared.ntp);
        write_atomic("chrony.conf", chrony_conf.as_bytes());
    }
    if let Some(ir_ref) = ir
        && ir_ref
            .network
            .ordered_interfaces
            .iter()
            .any(|i| i.ipv6_ra_server)
    {
        let radvd_conf = render_radvd_config(&ir_ref.network, detect_local_ha_standby(ir_ref));
        write_atomic("radvd.conf", radvd_conf.as_bytes());
    }
    // Сохраняем операторские/секретные поля из существующего `ha-config.json`
    // (`psk_b64`, `initial_active`, `bind_addr`, `peer_node_id`), дополняя актуальными полями политики!
    let ha_target = target_dir.join("ha-config.json");
    let mut ha_obj = std::fs::read(&ha_target)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    let ha_cfg = &cfg.cluster_shared.ha;
    ha_obj.insert(
        "node_id".to_owned(),
        serde_json::Value::String(cfg.node_local.node_id.clone()),
    );
    let failover_threshold = (u32::from(ha_cfg.failover_timeout_ms)
        / u32::from(ha_cfg.heartbeat_interval_ms.max(1)))
    .clamp(2, 20);
    ha_obj.insert(
        "failover_threshold".to_owned(),
        serde_json::Value::from(failover_threshold),
    );
    if let Some(peer_ip) = ha_cfg.peer_sync_ip {
        let peer_sock = std::net::SocketAddr::new(peer_ip, ha_cfg.sync_port).to_string();
        ha_obj.insert("peer_addr".to_owned(), serde_json::Value::String(peer_sock));
    }
    if let Some(witness) = &ha_cfg.witness_endpoint {
        ha_obj.insert(
            "witness_tcp_addr".to_owned(),
            serde_json::Value::String(witness.clone()),
        );
    }
    let floating_vips: Vec<(String, ipnet::IpNet)> = cfg
        .node_local
        .interfaces
        .iter()
        .flat_map(|iface| {
            iface
                .floating_vips
                .iter()
                .map(|vip| (iface.name.clone(), vip.address))
        })
        .collect();
    if let Ok(vips_val) = serde_json::to_value(&floating_vips) {
        ha_obj.insert("floating_vips".to_owned(), vips_val);
    }
    let mgmt_zones: BTreeSet<&str> = cfg
        .cluster_shared
        .zones
        .iter()
        .filter(|z| z.role == ZoneRole::Mgmt)
        .map(|z| z.name.as_str())
        .collect();
    let bridge_port_names: BTreeSet<&str> = cfg
        .cluster_shared
        .bridge_profiles
        .iter()
        .flat_map(|bp| bp.ports.iter().map(|p| p.name.as_str()))
        .collect();
    let mut ha_bonds: Vec<HaBondSpec> = Vec::new();
    let mut bond_slave_names: BTreeSet<&str> = BTreeSet::new();
    for iface in &cfg.node_local.interfaces {
        if iface.kind == InterfaceKind::Bond
            && let Some(ref b) = iface.bond
        {
            for s in &b.slaves {
                bond_slave_names.insert(s.as_str());
            }
            ha_bonds.push(HaBondSpec {
                name: iface.name.clone(),
                slaves: b.slaves.clone(),
                min_links: u8::try_from(b.min_links.max(1)).unwrap_or(u8::MAX),
                is_8023ad: b.mode == BondMode::Ieee8023ad,
            });
        }
    }
    // Критические интерфейсы Data Plane для HA health: строго исключаем Bridge/SVI/bridge-slave
    // (на Standby slave-порты моста намеренно ADMIN DOWN!), management/telemetry VRF и HA sync-линк.
    let critical_interfaces: Vec<String> = cfg
        .node_local
        .interfaces
        .iter()
        .filter(|iface| {
            matches!(
                iface.kind,
                InterfaceKind::Physical | InterfaceKind::Vlan8021q | InterfaceKind::Vlan8021ad
            ) && !iface.untagged_trunk
                && iface.master_bridge.is_none()
                && !bridge_port_names.contains(iface.name.as_str())
                && !bond_slave_names.contains(iface.name.as_str())
                && !matches!(
                    iface.master_vrf.as_deref(),
                    Some("vrf-mgmt" | "vrf-telemetry")
                )
                && (ha_cfg.sync_interface.is_empty() || ha_cfg.sync_interface != iface.name)
                && iface
                    .zone
                    .as_deref()
                    .is_some_and(|z| !mgmt_zones.contains(z))
        })
        .map(|iface| iface.name.clone())
        .collect();
    if let Ok(bonds_val) = serde_json::to_value(&ha_bonds) {
        ha_obj.insert("bonds".to_owned(), bonds_val);
    }
    if let Ok(crit_val) = serde_json::to_value(&critical_interfaces) {
        ha_obj.insert("critical_interfaces".to_owned(), crit_val);
    }
    if let Ok(raw) = serde_json::to_vec_pretty(&serde_json::Value::Object(ha_obj)) {
        write_atomic("ha-config.json", &raw);
    }
}

pub fn detect_local_ha_standby(ir: &PolicyIr) -> bool {
    if !(ir.ha_enabled || ir.ha.enabled) {
        return false;
    }
    let status_path = std::env::var("FIREWALL_HA_STATUS")
        .unwrap_or_else(|_| "/run/firewall-ha/status.json".to_owned());
    if let Ok(raw) = std::fs::read_to_string(&status_path)
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
    {
        return matches!(
            val.get("state").and_then(serde_json::Value::as_str),
            Some("standby" | "fenced_standby" | "Standby" | "FencedStandby")
        );
    }
    if let Ok(v) = std::env::var("FIREWALL_HA_INITIAL_ACTIVE")
        && (v == "0" || v.eq_ignore_ascii_case("false"))
    {
        return true;
    }
    let ha_cfg_path = std::env::var("FIREWALL_HA_CONFIG")
        .unwrap_or_else(|_| "/run/firewall-config/ha-config.json".to_owned());
    if let Ok(raw) = std::fs::read_to_string(&ha_cfg_path)
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        && val
            .get("initial_active")
            .and_then(serde_json::Value::as_bool)
            == Some(false)
    {
        return true;
    }
    false
}
