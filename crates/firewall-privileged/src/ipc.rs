//! Безопасный Unix Domain Socket RPC с обязательной проверкой `SO_PEERCRED` (`rustix`),
//! ограниченным размером кадров (`<= 8 МиБ`), таймаутом I/O (`15 с`), лимитом подключений (`32`)
//! и строгой сериализацией всех Netlink / sysctl транзакций.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use firewall_diag::{redact_text_secrets, sanitize_ansi_and_control, traceroute_mtr_pinned_ip};
use firewall_netlink::{
    BRIDGE_DHCP_SNOOP_NFLOG_GROUP, ConntrackEntrySummary, ConntrackFilterSpec, CtNetlinkClient,
    GenlClient, NflogSocket, NftCompileEnv, NftNetlinkClient, NftraceEvent, NftraceFilter,
    RtNetlinkClient, RuleHitCounterDto, SetElemSpec, WgDeviceNetlinkSpec,
    build_bootstrap_lockdown_table, collect_live_dynamic_iface_ips, compile_arp_table,
    compile_bridge_table, compile_policy_to_nft, truncate_ip_l3_l4,
    uapi::{
        AF_INET, AF_INET6, IPS_ASSURED, IPS_CONFIRMED, NFPROTO_INET, TCP_CONNTRACK_ESTABLISHED,
    },
};
use firewall_services::{
    Bird2ControlClient, BirdLookingGlassQuery, KeaControlClient, MultiWanHealthTracker,
    StrongSwanViciClient, WanTransitionAction, build_icmpv6_ra_packet, extract_dhcpv4_giaddr,
    inject_dhcpv4_option82, open_isolated_wan_probe_socket, probe_wan_icmp_isolated,
    render_bird2_config, strip_dhcpv4_option82,
};
use firewall_telemetry::{SecurityEvent, decode_ebpf_rtt_record, sd_notify};
use ipnet::IpNet;
use packet_core::{
    DEFAULT_COMMUNITY_ID_SEED, PROTO_TCP, PROTO_UDP, community_id_v1, parse_ipv4_nfq_slice,
    parse_ipv6_nfq_slice, parse_tcp, parse_udp,
};
use policy_ir::{CtRuleLabel, PolicyIr};
use rustix::net::sockopt::socket_peercred;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, Semaphore};

use crate::dhcp4_runtime::spawn_dhcp4_client_loop;
use crate::error::PrivilegedError;
use crate::p1_ops::{
    exec_apply_tc_and_rpdb_ext, exec_configure_wireguard, exec_flush_conntrack_by_cidrs,
    exec_flush_conntrack_by_mark, exec_open_nfqueue_sockets, exec_promote_ha_node,
    exec_reconcile_services_with_state, is_safe_linux_ifname, process_trusted_dhcp_nflog_event,
    resync_full_bridge_bindings_to_nft, send_nfqueue_desired_sync, sync_binding_diff_to_nft,
};
use crate::p2_ops::{XdpLoadedState, check_br_netfilter_disabled, exec_apply_p2_bridge_and_vrf};
use crate::sysctl::{
    apply_sysctl_plan, plan_boot_lockdown, plan_policy_sysctls, read_total_ram_mb,
};
use crate::trace_watchdog::{
    ActiveNfqHandoffConfig, DiagTelemetryDto, FULL_PAYLOAD_PCAP_COPY_RANGE, MAX_DIAG_PCAP_FRAMES,
    MAX_DNS_SNOOP_IPS, MAX_FULL_PAYLOAD_PCAP_TTL_SECS, MAX_KERNEL_SECURITY_EVENTS,
    MAX_TC_RTT_SAMPLES, PrivilegedRuntimeStatusDto, SharedDataplaneState, Stage7PrivilegedData,
    TraceWatchdog, VpnRuntimeStatusDto,
};

/// Максимальный размер одного JSON-кадра IPC (8 МиБ).
pub const MAX_IPC_FRAME_BYTES: usize = 8 * 1024 * 1024;
/// Таймаут чтения/записи IPC-кадра (15 с).
pub const IPC_IO_TIMEOUT_SECS: u64 = 15;
/// Максимум одновременных клиентских соединений к брокеру.
pub const MAX_CONCURRENT_IPC_CONNS: usize = 32;
/// Минимальный интервал между вызовами `FlushConntrack` (защита от DoS conntrack).
pub const FLUSH_CONNTRACK_COOLDOWN_SECS: u64 = 10;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum PrivilegedRequest {
    Ping,
    GetStatus,
    SetBootLockdown {
        #[serde(default = "default_table_name")]
        table_name: String,
    },
    ApplyDataplane {
        ir: Box<PolicyIr>,
        env: Box<NftCompileEnv>,
        #[serde(default = "default_table_name")]
        table_name: String,
        #[serde(default = "default_true")]
        reconcile_routes: bool,
        #[serde(default = "default_true")]
        apply_sysctls: bool,
    },
    RevokeImmediate {
        #[serde(default = "default_table_name")]
        table_name: String,
        labels: Vec<CtRuleLabel>,
    },
    FlushConntrack {
        labels: Vec<CtRuleLabel>,
    },
    EnableNftrace {
        ttl_secs: u64,
        filter: NftraceFilter,
    },
    DisableNftrace,
    CryptoShred {
        #[serde(default)]
        luks2_header_path: Option<String>,
    },
    /// P1: Открывает `NFQUEUE` сокеты и передаёт `OwnedFd` непривилегированному `firewall-l7-guard` по `SCM_RIGHTS`.
    OpenNfqueueSockets {
        queue_ids: Vec<u16>,
        copy_range: u32,
        queue_maxlen: u32,
        handoff_socket: String,
        /// При `true` отсутствие/неготовность сокета не валит коммит политики: брокер сохраняет
        /// конфигурацию очередей и автоматически передаёт FD, как только `firewall-l7-guard` поднимет сокет (включая рестарт!).
        #[serde(default)]
        defer_if_missing: bool,
    },
    /// P1: Конфигурирует ядерный `WireGuard` через `NETLINK_GENERIC` (`WG_CMD_SET_DEVICE`).
    ConfigureWireguardDevice {
        spec: Box<WgDeviceNetlinkSpec>,
    },
    /// P1: Применяет 7-уровневую `RPDB` и граф `TC` (`clsact`/`cake`/`htb`/`mirred`).
    ApplyTcAndRpdb {
        ir: Box<PolicyIr>,
        iface_indices: BTreeMap<String, i32>,
    },
    /// P1: Сброс `conntrack` по маске `CTA_MARK` (`Multi-WAN` down/recover).
    FlushConntrackByMark {
        mask: u32,
        expected: u32,
        #[serde(default)]
        only_l4_proto: Option<u8>,
    },
    /// P1: Сброс `conntrack` по списку CIDR (`EDL` / `@posture_quarantine`).
    FlushConntrackByCidrs {
        cidrs: Vec<IpNet>,
    },
    /// P1: Промоут узла HA (`Standby -> Active`) с санитарной фильтрацией conntrack и `IFA_F_NODAD` VIP.
    PromoteHaNode {
        entries: Vec<ConntrackEntrySummary>,
        #[serde(default)]
        revoked_cidrs: Vec<IpNet>,
        #[serde(default)]
        quarantine_cidrs: Vec<IpNet>,
        #[serde(default)]
        revoked_labels: Vec<CtRuleLabel>,
        #[serde(default)]
        floating_vips: Vec<(String, IpNet)>,
    },
    /// P1: Демоут/фенсинг узла HA (`Active -> Standby/FencedStandby`) — снятие плавающих `floating_vips`.
    DemoteHaNode {
        #[serde(default)]
        floating_vips: Vec<(String, IpNet)>,
    },
    /// P2: Согласует `VLAN-aware Bridge / SVI`, `table bridge` (`NFPROTO_BRIDGE`), `br_netfilter == 0`
    /// и `Multi-Tenant VRF-Lite` (`RPDB pref 160/150` + меж-VRF маршруты).
    ApplyP2BridgeAndVrf {
        ir: Box<PolicyIr>,
        #[serde(default = "default_table_name")]
        table_name: String,
        #[serde(default)]
        ha_standby: bool,
    },
    /// P2: Фаза 1 переключения XDP — заполняет НЕАКТИВНОЕ поколение LPM без касания активного трафика.
    StageXdpGeneration {
        deny_cidrs: Vec<IpNet>,
    },
    /// P2: Фаза 2 переключения XDP — атомарно переключает `gen_map[0]` на целевое поколение (`0` или `1`).
    FlipXdpGeneration {
        target_gen: u32,
    },
    /// P2: Прикрепляет загруженный `XDP Early Filter` к интерфейсу (`IFLA_XDP`).
    AttachXdpInterface {
        ifindex: i32,
        #[serde(default)]
        driver_mode: bool,
    },
    /// P2 `DIAG-05`: Включает `raw_tracepoint "kfree_skb"` (`pwru`) с жёстким таймером `<= 30с`.
    EnablePwruTrace {
        ttl_secs: u64,
        #[serde(default)]
        reason_filter: u32,
    },
    /// P2 `DIAG-05`: Немедленно отключает `pwru`.
    DisablePwruTrace,
    /// Безопасная перезагрузка master-процесса `sshd` (SIGHUP через `pidfd_open`/`pidfd_send_signal`).
    ReloadSshd,
    /// P2: Прикрепляет/открепляет загруженный `XDP Early Filter` ко всем целевым интерфейсам политики.
    SyncXdpInterfaces {
        enabled: bool,
        interfaces: Vec<String>,
    },
    /// P2: Согласует системные службы (`BIRD 2`, `mstpd`, `Kea DHCP -> DAI`) через Zero-Shell UDS.
    ReconcileServices {
        ir: Box<PolicyIr>,
        #[serde(default)]
        bird_conf_path: Option<String>,
        #[serde(default)]
        ha_standby: bool,
    },
    /// P2: Дренирует диагностическую телеметрию (`pwru` RingBuf, `NFLOG` L3/L4 кадры для `pcap_ring`, счётчики XDP).
    DrainDiagTelemetry,
    /// P2: Дренирует ТОЛЬКО кадры `NFLOG` (`diag_pcap_frames`) без разрушения буфера событий `pwru`.
    DrainPcapFrames,
    /// P2 `DIAG-04`: Включает/отключает `FullPayload` захват в `fw-nflog-pcap` (`<= 16 KiB`, `<= 600s` TTL).
    SetPcapFullPayload {
        enabled: bool,
        #[serde(default)]
        ttl_secs: u64,
    },
    /// P2: Синхронное пополнение `@dns_snoop_ip_v4`/`@dns_snoop_ip_v6` из `firewall-dns-proxy` (до ответа клиенту).
    UpdateDnsSnoopIps {
        domain: String,
        ips_with_ttl: Vec<(IpAddr, u32)>,
    },
    /// P2: Дамп подтверждённых записей `conntrack` для live-синхронизации `firewall-ha`.
    DumpConntrack {
        #[serde(default = "default_max_ct_dump")]
        max_entries: usize,
    },
    /// Недеструктивный снимок runtime-состояния датаплейна и служб (Multi-WAN, BIRD 2, Kea/DAI, XDP, TC RTT, IPS).
    GetRuntimeStatus,
    /// Поиск и пагинация активных сессий `conntrack` по структурированному фильтру (Stage 6 Conntrack Explorer).
    QueryConntrack {
        #[serde(default)]
        filter: ConntrackFilterSpec,
        #[serde(default = "default_ct_query_limit")]
        limit: usize,
    },
    /// Хирургический обрыв активных сессий `conntrack` строго по непустому `ConntrackFilterSpec`.
    KillConntrack {
        filter: ConntrackFilterSpec,
    },
    /// Дренирует накопленные декодированные события `NFT_MSG_TRACE` (`nftrace`, без L7-полезной нагрузки).
    DrainNftraceEvents,
    /// Недеструктивный снимок VPN-подсистем (`WireGuard` GENL + `strongSwan` VICI `list-sas`).
    GetVpnRuntimeStatus,
    /// Stage 7: Счётчики срабатываний правил из ядра (`NFT_MSG_GETRULE` + `NFTA_RULE_USERDATA`).
    GetRuleCounters {
        #[serde(default = "default_table_name")]
        table_name: String,
    },
    /// Stage 7: Живые таблицы соседей ядра (`ARP` / `NDP` / `Bridge FDB` через `RTM_GETNEIGH`).
    GetNeighbors,
    /// Stage 7: Удаление активной аренды `Kea DHCPv4/v6` (`lease4-del` / `lease6-del`).
    DeleteDhcpLease {
        ip: IpAddr,
    },
    /// Stage 7: Таблицы маршрутов и правил RPDB ядра (`RTM_GETROUTE` + `RTM_GETRULE`).
    GetKernelRouting {
        #[serde(default)]
        table_filter: Option<u32>,
    },
    /// Stage 7: Zero-Shell Traceroute / MTR с `CAP_NET_RAW` (`ICMP Time Exceeded`).
    RunTraceroute {
        target_ip: IpAddr,
        #[serde(default)]
        target_label: String,
        #[serde(default = "default_trace_max_hops")]
        max_hops: u8,
        #[serde(default = "default_trace_probes")]
        probes_per_hop: u8,
        #[serde(default = "default_trace_timeout_ms")]
        timeout_ms: u64,
    },
    /// Stage 7: Безопасный read-only BIRD 2 Looking Glass (`bird.ctl`).
    QueryBirdLookingGlass {
        query: BirdLookingGlassQuery,
    },
}

const fn default_trace_max_hops() -> u8 {
    16
}
const fn default_trace_probes() -> u8 {
    2
}
const fn default_trace_timeout_ms() -> u64 {
    400
}

const fn default_ct_query_limit() -> usize {
    200
}

fn default_table_name() -> String {
    "firewall".to_owned()
}

const fn default_true() -> bool {
    true
}

const fn default_max_ct_dump() -> usize {
    4096
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PrivilegedResponse {
    Ok {
        detail: String,
        #[serde(default)]
        ct_deleted: usize,
        #[serde(default)]
        boot_lockdown: bool,
        #[serde(default)]
        nftrace_active: bool,
        #[serde(default)]
        has_active_policy: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        diag_telemetry: Option<Box<DiagTelemetryDto>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conntrack_entries: Option<Vec<ConntrackEntrySummary>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ct_total_matched: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        runtime_status: Option<Box<PrivilegedRuntimeStatusDto>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nftrace_events: Option<Vec<NftraceEvent>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nftrace_filter: Option<NftraceFilter>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vpn_status: Option<Box<VpnRuntimeStatusDto>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stage7_data: Option<Box<Stage7PrivilegedData>>,
    },
    Error {
        message: String,
    },
}

impl PrivilegedResponse {
    fn basic_ok(detail: String, ct_deleted: usize, st: &SharedDataplaneState) -> Self {
        Self::Ok {
            detail,
            ct_deleted,
            boot_lockdown: st.boot_lockdown_active,
            nftrace_active: st.nftrace_active,
            has_active_policy: st.last_ir.is_some(),
            diag_telemetry: None,
            conntrack_entries: None,
            ct_total_matched: None,
            runtime_status: None,
            nftrace_events: None,
            nftrace_filter: None,
            vpn_status: None,
            stage7_data: None,
        }
    }
}

type ParsedL3L4Tuple = (IpAddr, IpAddr, u8, Option<u16>, Option<u16>);

/// Извлекает 5-кортеж `(src_ip, dst_ip, l4_proto, src_port, dst_port)` из сырого L3-пакета `NFLOG`.
fn extract_l3_l4_tuple(raw_l3: &[u8]) -> Option<ParsedL3L4Tuple> {
    let ver = raw_l3.first().map(|b| b >> 4)?;
    let (src_ip, dst_ip, proto, l4) = if ver == 4 {
        let (hdr, l4) = parse_ipv4_nfq_slice(raw_l3).ok()?;
        (
            IpAddr::V4(hdr.src_ip),
            IpAddr::V4(hdr.dst_ip),
            hdr.protocol,
            l4,
        )
    } else if ver == 6 {
        let (hdr, l4) = parse_ipv6_nfq_slice(raw_l3).ok()?;
        (
            IpAddr::V6(hdr.src_ip),
            IpAddr::V6(hdr.dst_ip),
            hdr.upper_layer_proto,
            l4,
        )
    } else {
        return None;
    };
    let (sp, dp) = match proto {
        PROTO_TCP => parse_tcp(l4)
            .ok()
            .map_or((None, None), |t| (Some(t.src_port), Some(t.dst_port))),
        PROTO_UDP => parse_udp(l4)
            .ok()
            .map_or((None, None), |u| (Some(u.src_port), Some(u.dst_port))),
        132 if l4.len() >= 4 => (
            Some(u16::from_be_bytes([l4[0], l4[1]])),
            Some(u16::from_be_bytes([l4[2], l4[3]])),
        ),
        _ => (None, None),
    };
    Some((src_ip, dst_ip, proto, sp, dp))
}

/// Строит канонический `SecurityEvent` из события `NFLOG` (группа 10 ACL или группа 21 DAI/Rogue DHCP)
/// и отправляет его неблокирующей датаграммой в `FW_TELEMETRY_SOCK` (best-effort).
fn emit_kernel_security_event(
    ring: &std::sync::Mutex<std::collections::VecDeque<SecurityEvent>>,
    dgram_sock: Option<&std::os::unix::net::UnixDatagram>,
    telemetry_sock_path: &Path,
    ev: SecurityEvent,
) {
    if let Some(sock) = dgram_sock
        && let Ok(bytes) = serde_json::to_vec(&ev)
    {
        let _ = sock.send_to(&bytes, telemetry_sock_path);
    }
    let mut q = ring
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    while q.len() >= MAX_KERNEL_SECURITY_EVENTS {
        q.pop_front();
    }
    q.push_back(ev);
}

/// Проверяет UID клиента на сокете `UnixStream` по списку `allowed_uids` через `SO_PEERCRED` (100% без `unsafe`).
pub fn verify_peer_uid(stream: &UnixStream, allowed_uids: &[u32]) -> Result<u32, PrivilegedError> {
    let ucred = socket_peercred(stream).map_err(std::io::Error::from)?;
    let uid = ucred.uid.as_raw();
    if !allowed_uids.contains(&uid) {
        return Err(PrivilegedError::UnauthorizedPeer {
            uid,
            allowed: allowed_uids.to_vec(),
        });
    }
    Ok(uid)
}

/// Разрешает UID одного системного пользователя из `/etc/passwd` с fallback-значением.
fn resolve_single_uid(uname: &str, fallback_uid: u32) -> u32 {
    let passwd_text = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    for line in passwd_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split(':');
        if let (Some(name), Some(_pw), Some(uid_str)) =
            (fields.next(), fields.next(), fields.next())
            && name == uname
            && let Ok(uid) = uid_str.parse::<u32>()
        {
            return uid;
        }
    }
    fallback_uid
}

/// Чисто-Rust разрешение списка допустимых UID по `/etc/passwd` (Zero-Shell, без `libc`),
/// со статическими fallback-UID из `sysusers.d`. В `appliance-release` текущий `geteuid()`
/// НИКОГДА не добавляется автоматически.
#[must_use]
pub fn resolve_allowed_uids(usernames: &[&str], fallback_uids: &[u32]) -> Vec<u32> {
    let mut uids = Vec::new();
    let passwd_text = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let mut non_root_resolved_from_passwd = false;

    for (idx, &uname) in usernames.iter().enumerate() {
        let mut found = None;
        for line in passwd_text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let mut fields = trimmed.split(':');
            if let (Some(name), Some(_pw), Some(uid_str)) =
                (fields.next(), fields.next(), fields.next())
                && name == uname
                && let Ok(uid) = uid_str.parse::<u32>()
            {
                found = Some(uid);
                break;
            }
        }
        if let Some(uid) = found {
            if uname != "root" {
                non_root_resolved_from_passwd = true;
            }
            uids.push(uid);
        } else if let Some(&fb) = fallback_uids.get(idx) {
            uids.push(fb);
        }
    }

    #[cfg(not(feature = "appliance-release"))]
    {
        let allow_current = cfg!(test)
            || std::env::var_os("FW_ALLOW_CURRENT_EUID").is_some()
            || !non_root_resolved_from_passwd;
        let current_euid = rustix::process::geteuid().as_raw();
        if allow_current && current_euid != 0 && !uids.contains(&current_euid) {
            uids.push(current_euid);
        }
    }
    #[cfg(feature = "appliance-release")]
    {
        let _ = non_root_resolved_from_passwd;
    }

    uids.sort_unstable();
    uids.dedup();
    uids
}

pub struct BrokerConfig {
    pub socket_path: PathBuf,
    pub allowed_uids: Vec<u32>,
    pub ha_socket_path: Option<PathBuf>,
    pub ha_allowed_uids: Vec<u32>,
    pub dns_socket_path: Option<PathBuf>,
    pub dns_allowed_uids: Vec<u32>,
    pub proc_sys_root: PathBuf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SocketRole {
    Control,
    HaRestricted,
    DnsRestricted,
}

fn bind_broker_uds(socket_path: &Path) -> Result<UnixListener, PrivilegedError> {
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(socket_path) {
        if meta.file_type().is_symlink() {
            return Err(PrivilegedError::InvalidRequest(format!(
                "запрещено связывать UDS поверх симлинка {}",
                socket_path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let my_euid = rustix::process::geteuid().as_raw();
            if meta.uid() != my_euid {
                return Err(PrivilegedError::InvalidRequest(format!(
                    "запрещено удалять сокет {} чужого владельца UID={} (ожидался {my_euid})",
                    socket_path.display(),
                    meta.uid()
                )));
            }
        }
        std::fs::remove_file(socket_path)?;
    }

    let listener = UnixListener::bind(socket_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o660))?;
    }
    Ok(listener)
}

/// Запускает сервер брокера `firewall-privileged` (принимает ограниченный построчный JSON по UDS).
pub async fn run_broker_server(cfg: BrokerConfig) -> Result<(), PrivilegedError> {
    let listener = bind_broker_uds(&cfg.socket_path)?;
    let ha_listener = match &cfg.ha_socket_path {
        Some(ha_path) => Some(bind_broker_uds(ha_path)?),
        None => None,
    };
    let dns_listener = match &cfg.dns_socket_path {
        Some(dns_path) => Some(bind_broker_uds(dns_path)?),
        None => None,
    };

    // Уведомляем systemd о готовности сокета (Type=notify)
    let _ = sd_notify("READY=1");

    let dp_state = Arc::new(Mutex::new(SharedDataplaneState::default()));
    let watchdog = Arc::new(Mutex::new(TraceWatchdog::new(Arc::clone(&dp_state))));
    let proc_root = Arc::new(cfg.proc_sys_root);
    let allowed_uids = Arc::new(cfg.allowed_uids);
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_IPC_CONNS));

    // Фоновый супервизор NFQUEUE FD handoff (500 мс):
    // автоматически доставляет/передоставляет NFQUEUE FD при гонке старта при загрузке
    // и при перезапуске `firewall-l7-guard` (`Restart=always`, смена `(dev, ino)` сокета).
    let nfq_dp_weak = Arc::downgrade(&dp_state);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(500));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let Some(dp_arc) = nfq_dp_weak.upgrade() else {
                break;
            };
            let maybe_work = {
                let st = dp_arc.lock().await;
                st.active_nfq_handoff
                    .clone()
                    .map(|cfg| (cfg, st.last_nfq_handoff_ino, Arc::clone(&st.netlink_lock)))
            };
            let Some((nfq_cfg, last_ino, nl_lock)) = maybe_work else {
                continue;
            };
            let Some(curr_ino) = socket_dev_ino(&nfq_cfg.handoff_socket) else {
                continue;
            };
            if last_ino == Some(curr_ino) {
                continue;
            }
            let cfg_bg = nfq_cfg.clone();
            let res = tokio::task::spawn_blocking(move || {
                let _guard = nl_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                exec_open_nfqueue_sockets(
                    &cfg_bg.queue_ids,
                    cfg_bg.copy_range,
                    cfg_bg.queue_maxlen,
                    &cfg_bg.handoff_socket,
                    &cfg_bg.allowed_uids,
                )
            })
            .await;
            if let Ok(Ok(_)) = res {
                let mut st = dp_arc.lock().await;
                if st
                    .active_nfq_handoff
                    .as_ref()
                    .is_some_and(|c| c.handoff_socket == nfq_cfg.handoff_socket)
                {
                    st.last_nfq_handoff_ino = Some(curr_ino);
                }
            }
        }
    });

    // Фоновый Multi-WAN SLA prober (`WAN-01..05`): проверяет цели шлюзов с учётом индивидуального
    // `health_check.interval_ms` и `health_check.method` (`Icmp`, `Tcp`, `IcmpAndTcp`, `IcmpOrSipOptions`)
    // через изолированные сокеты (`SO_BINDTODEVICE` + `SO_MARK | MARK_STRICT_OVERRIDE`),
    // переключает таблицу упавшего WAN на `blackhole`, обновляет `down_wan_marks` и сбрасывает `conntrack`.
    let wan_dp_weak = Arc::downgrade(&dp_state);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(200));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut tracker: Option<MultiWanHealthTracker> = None;
        let mut tracked_routing_json: Vec<u8> = Vec::new();
        let mut last_probed_at: BTreeMap<String, Instant> = BTreeMap::new();
        let mut icmp_seq: u16 = 1;
        loop {
            ticker.tick().await;
            let Some(dp_arc) = wan_dp_weak.upgrade() else {
                break;
            };
            let maybe_routing = {
                let st = dp_arc.lock().await;
                st.last_ir.as_ref().and_then(|ir| {
                    if ir.routing.gateways.is_empty() {
                        None
                    } else {
                        Some((
                            ir.network.clone(),
                            ir.routing.clone(),
                            Arc::clone(&st.netlink_lock),
                            Arc::clone(&st.wan_gateway_status),
                        ))
                    }
                })
            };
            let Some((network_bg, routing, nl_lock, status_arc)) = maybe_routing else {
                tracker = None;
                tracked_routing_json.clear();
                last_probed_at.clear();
                continue;
            };
            let routing_sig = serde_json::to_vec(&routing).unwrap_or_default();
            if routing_sig != tracked_routing_json {
                let tr = MultiWanHealthTracker::new(&routing);
                if let Ok(mut sg) = status_arc.lock() {
                    *sg = tr.snapshot();
                }
                tracker = Some(tr);
                tracked_routing_json = routing_sig;
                last_probed_at.clear();
            }
            let now_inst = Instant::now();
            let mut probe_jobs = Vec::new();
            for g in &routing.gateways {
                if g.health_check.targets.is_empty() {
                    continue;
                }
                let interval =
                    Duration::from_millis(u64::from(g.health_check.interval_ms.clamp(200, 60_000)));
                let due = last_probed_at
                    .get(&g.id)
                    .is_none_or(|prev| now_inst.duration_since(*prev) >= interval);
                if due {
                    last_probed_at.insert(g.id.clone(), now_inst);
                    let seq = icmp_seq;
                    icmp_seq = icmp_seq.wrapping_add(1).max(1);
                    probe_jobs.push((
                        g.id.clone(),
                        g.interface.clone(),
                        g.mark_id,
                        g.health_check.method,
                        g.health_check.targets.clone(),
                        seq,
                    ));
                }
            }
            if probe_jobs.is_empty() {
                continue;
            }
            let probe_results = tokio::task::spawn_blocking(move || {
                let timeout = Duration::from_millis(800);
                let mut results = Vec::with_capacity(probe_jobs.len());
                let tcp_probe = |ifname: &str, mark_id: u8, ip: IpAddr, port: u16| -> Option<u32> {
                    let target = SocketAddr::new(ip, port);
                    let started = Instant::now();
                    let fd =
                        open_isolated_wan_probe_socket(ifname, mark_id, target, timeout).ok()?;
                    let sock = socket2::Socket::from(fd);
                    if sock.connect_timeout(&target.into(), timeout).is_ok() {
                        u32::try_from(started.elapsed().as_micros()).ok()
                    } else {
                        None
                    }
                };
                for (gw_id, ifname, mark_id, method, targets, seq) in probe_jobs {
                    let mut ok = false;
                    let mut rtt_us = None;
                    for target_ip in targets {
                        let res = match method {
                            firewall_config::GatewayHealthMethod::Icmp => {
                                probe_wan_icmp_isolated(&ifname, mark_id, target_ip, seq, timeout)
                                    .ok()
                            }
                            firewall_config::GatewayHealthMethod::Tcp => {
                                tcp_probe(&ifname, mark_id, target_ip, 443)
                            }
                            firewall_config::GatewayHealthMethod::IcmpAndTcp => {
                                let icmp_r = probe_wan_icmp_isolated(
                                    &ifname, mark_id, target_ip, seq, timeout,
                                )
                                .ok();
                                let tcp_r = tcp_probe(&ifname, mark_id, target_ip, 443);
                                match (icmp_r, tcp_r) {
                                    (Some(a), Some(b)) => Some(a.min(b)),
                                    _ => None,
                                }
                            }
                            firewall_config::GatewayHealthMethod::IcmpOrSipOptions => {
                                probe_wan_icmp_isolated(&ifname, mark_id, target_ip, seq, timeout)
                                    .ok()
                                    .or_else(|| tcp_probe(&ifname, mark_id, target_ip, 5060))
                            }
                        };
                        if let Some(rtt) = res {
                            ok = true;
                            rtt_us = Some(rtt);
                            break;
                        }
                    }
                    results.push((gw_id, ok, rtt_us));
                }
                results
            })
            .await
            .unwrap_or_default();

            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let mut actions = Vec::new();
            let mut new_down_marks = std::collections::BTreeSet::new();
            if let Some(tr) = tracker.as_mut() {
                for (gw_id, ok, rtt) in probe_results {
                    actions.extend(tr.record_probe(&gw_id, ok, rtt, now_unix));
                }
                new_down_marks = tr.down_marks();
                if let Ok(mut sg) = status_arc.lock() {
                    *sg = tr.snapshot();
                }
            }
            if actions.is_empty() {
                continue;
            }
            let (ir_opt, env_opt, table_name) = {
                let mut st = dp_arc.lock().await;
                let changed = st.last_env.as_mut().is_some_and(|env| {
                    if env.down_wan_marks == new_down_marks {
                        false
                    } else {
                        env.down_wan_marks = new_down_marks.clone();
                        true
                    }
                });
                if changed {
                    (
                        st.last_ir.clone(),
                        st.last_env.clone(),
                        st.table_name.clone(),
                    )
                } else {
                    (None, None, st.table_name.clone())
                }
            };
            let routing_bg = routing.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let _guard = nl_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let (Some(ir), Some(env)) = (ir_opt, env_opt)
                    && let Ok(compiled) = compile_policy_to_nft(&ir, &env, &table_name)
                    && let Ok(mut nft) = NftNetlinkClient::open()
                {
                    let _ = nft.apply_atomic(&compiled);
                }
                for act in actions {
                    match act {
                        WanTransitionAction::SetTableBlackhole {
                            gateway_id,
                            table_id,
                        } => {
                            let family = routing_bg
                                .gateways
                                .iter()
                                .find(|g| g.id == gateway_id)
                                .map_or(firewall_config::AddressFamily::Ipv4, |g| g.family);
                            if let Ok(mut rt) = RtNetlinkClient::open() {
                                let _ = rt.set_gateway_table_blackhole(table_id, family);
                            }
                        }
                        WanTransitionAction::RestoreGatewayTable { .. } => {
                            if let Ok(mut rt) = RtNetlinkClient::open() {
                                let _ = rt.reconcile_multi_wan_rpdb(&network_bg, &routing_bg);
                            }
                        }
                        WanTransitionAction::FlushConntrackByWanMark {
                            target_mark_id,
                            mask,
                            only_l4_proto,
                            ..
                        } => {
                            let _ = exec_flush_conntrack_by_mark(
                                mask,
                                u32::from(target_mark_id),
                                only_l4_proto,
                            );
                        }
                    }
                }
            })
            .await;
        }
    });

    // Фоновый сборщик кадров из `NFLOG` group 10 в кольцевой буфер `diag_pcap_frames`:
    // по умолчанию строго 128B L3/L4 заголовков (0 байт L7), при активном `pcap_full_payload_until` (`DIAG-04`)
    // динамически расширяет `NFULA_CFG_MODE` до 16 KiB и автоматически сбрасывает обратно на 128B с очисткой буфера по TTL.
    {
        let (pcap_buf_arc, full_until_arc, sec_events_arc, rule_verdicts_arc) = {
            let st = dp_state.lock().await;
            (
                Arc::clone(&st.diag_pcap_frames),
                Arc::clone(&st.pcap_full_payload_until),
                Arc::clone(&st.kernel_security_events),
                Arc::clone(&st.active_rule_verdicts),
            )
        };
        let _ = std::thread::Builder::new()
            .name("fw-nflog-pcap".to_owned())
            .spawn(move || {
                let Ok(mut nflog) =
                    NflogSocket::open_and_bind_ext(10, 128, Duration::from_millis(250))
                else {
                    return;
                };
                let telemetry_sock_path = std::env::var_os("FW_TELEMETRY_SOCK")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("/run/firewall-telemetry/l7-guard.sock"));
                let dgram = std::os::unix::net::UnixDatagram::unbound()
                    .ok()
                    .inspect(|s| {
                        let _ = s.set_nonblocking(true);
                    });
                let mut rx = vec![0u8; 65_536];
                let mut active_full_mode = false;
                loop {
                    let should_be_full = {
                        let mut guard = full_until_arc
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if let Some(deadline) = *guard {
                            if Instant::now() < deadline {
                                true
                            } else {
                                *guard = None;
                                false
                            }
                        } else {
                            false
                        }
                    };
                    if should_be_full != active_full_mode {
                        let target_range = if should_be_full {
                            FULL_PAYLOAD_PCAP_COPY_RANGE
                        } else {
                            128
                        };
                        let _ = nflog.reconfigure_copy_range(10, target_range);
                        if !should_be_full {
                            // При завершении или истечении FullPayload мгновенно затираем L7-кадры из RAM брокера
                            let mut q = pcap_buf_arc
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            q.clear();
                        }
                        active_full_mode = should_be_full;
                    }

                    let max_bytes = if active_full_mode {
                        FULL_PAYLOAD_PCAP_COPY_RANGE as usize
                    } else {
                        256
                    };
                    match nflog.recv_raw_events(&mut rx, max_bytes) {
                        Ok(events) => {
                            if events.is_empty() {
                                continue;
                            }
                            let ts_us = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .map_or(0, |d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX));
                            let ts_ms = ts_us / 1000;
                            let mut q = pcap_buf_arc
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            for ev in events {
                                // Маршрутизируем ядерные ACL-вердикты (`NFLOG` group 10) в SecurityEventRing + SSE!
                                if let Some((src_ip, dst_ip, proto, src_port, dst_port)) =
                                    extract_l3_l4_tuple(&ev.raw_l3_packet)
                                {
                                    let pref = ev.prefix.trim();
                                    let (rule_id, verdict, reason) =
                                        if let Some(rid) = pref.strip_prefix("fw:") {
                                            let rid_clean = rid.trim();
                                            let v = rule_verdicts_arc
                                                .lock()
                                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                                .get(rid_clean)
                                                .cloned()
                                                .unwrap_or_else(|| "LOG".to_owned());
                                            (
                                                Some(rid_clean.to_owned()),
                                                v,
                                                Some("kernel_acl_nflog".to_owned()),
                                            )
                                        } else {
                                            let v = if pref.to_ascii_lowercase().contains("drop")
                                                || pref.to_ascii_lowercase().contains("deny")
                                                || pref.to_ascii_lowercase().contains("bogon")
                                            {
                                                "DROP".to_owned()
                                            } else {
                                                "LOG".to_owned()
                                            };
                                            (
                                                (!pref.is_empty()).then(|| pref.to_owned()),
                                                v,
                                                Some("kernel_nflog_group10".to_owned()),
                                            )
                                        };
                                    let cid = community_id_v1(
                                        DEFAULT_COMMUNITY_ID_SEED,
                                        src_ip,
                                        dst_ip,
                                        proto,
                                        src_port,
                                        dst_port,
                                    );
                                    emit_kernel_security_event(
                                        &sec_events_arc,
                                        dgram.as_ref(),
                                        &telemetry_sock_path,
                                        SecurityEvent {
                                            timestamp_utc_ms: ts_ms,
                                            src_ip,
                                            dst_ip,
                                            proto,
                                            src_port,
                                            dst_port,
                                            community_id: cid,
                                            verdict,
                                            rule_id,
                                            reason,
                                            sni: None,
                                            alpn: None,
                                            ja4: None,
                                            ja4s: None,
                                            ja4x: None,
                                        },
                                    );
                                }
                                let frame = if active_full_mode {
                                    ev.raw_l3_packet
                                } else {
                                    truncate_ip_l3_l4(&ev.raw_l3_packet)
                                };
                                if frame.is_empty() {
                                    continue;
                                }
                                while q.len() >= MAX_DIAG_PCAP_FRAMES {
                                    q.pop_front();
                                }
                                q.push_back((ts_us, frame));
                            }
                        }
                        Err(firewall_netlink::NetlinkError::Io(ref io_e))
                            if matches!(
                                io_e.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) => {}
                        Err(_) => {
                            std::thread::sleep(Duration::from_millis(200));
                        }
                    }
                }
            });
    }

    // Фоновый слушатель пассивного DHCP Snooping (`NFLOG` group 21 -> `@dai_bindings_v4` / `@ndp_bindings_v6`)
    // + периодический сброс просроченных динамических привязок DAI/NDP.
    {
        let (bindings_arc, snoop_ctx_arc, nl_lock_arc, dai_sec_arc) = {
            let st = dp_state.lock().await;
            (
                Arc::clone(&st.bridge_bindings),
                Arc::clone(&st.bridge_snoop_ctx),
                Arc::clone(&st.netlink_lock),
                Arc::clone(&st.kernel_security_events),
            )
        };
        let bindings_snoop = Arc::clone(&bindings_arc);
        let ctx_snoop = Arc::clone(&snoop_ctx_arc);
        let nl_snoop = Arc::clone(&nl_lock_arc);
        let _ = std::thread::Builder::new()
            .name("fw-nflog-dhcp-snoop".to_owned())
            .spawn(move || {
                let Ok(nflog) = NflogSocket::open_and_bind_ext(
                    BRIDGE_DHCP_SNOOP_NFLOG_GROUP,
                    2048,
                    Duration::from_millis(500),
                ) else {
                    return;
                };
                let telemetry_sock_path = std::env::var_os("FW_TELEMETRY_SOCK")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("/run/firewall-telemetry/l7-guard.sock"));
                let dgram = std::os::unix::net::UnixDatagram::unbound()
                    .ok()
                    .inspect(|s| {
                        let _ = s.set_nonblocking(true);
                    });
                let mut rx = vec![0u8; 65_536];
                let sysfs_dir = PathBuf::from("/sys/class/net");
                loop {
                    match nflog.recv_raw_events(&mut rx, 2048) {
                        Ok(events) => {
                            if events.is_empty() {
                                continue;
                            }
                            let (table_name, profiles) = {
                                let g = ctx_snoop
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                (g.0.clone(), g.1.clone())
                            };
                            if profiles.is_empty() {
                                continue;
                            }
                            let now_ms = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
                            let now_unix = now_ms / 1000;
                            let mut combined = firewall_services::BindingSyncDiff::default();
                            {
                                let mut table = bindings_snoop
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                for ev in &events {
                                    let pref = ev.prefix.trim();
                                    if pref.contains("ROGUE")
                                        || pref.contains("DAI")
                                        || pref.contains("RA_GUARD")
                                    {
                                        let (src_ip, dst_ip, proto, sp, dp) =
                                            extract_l3_l4_tuple(&ev.raw_l3_packet).unwrap_or((
                                                IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                                                IpAddr::V4(std::net::Ipv4Addr::BROADCAST),
                                                PROTO_UDP,
                                                Some(67),
                                                Some(68),
                                            ));
                                        let cid = community_id_v1(
                                            DEFAULT_COMMUNITY_ID_SEED,
                                            src_ip,
                                            dst_ip,
                                            proto,
                                            sp,
                                            dp,
                                        );
                                        emit_kernel_security_event(
                                            &dai_sec_arc,
                                            dgram.as_ref(),
                                            &telemetry_sock_path,
                                            SecurityEvent {
                                                timestamp_utc_ms: now_ms,
                                                src_ip,
                                                dst_ip,
                                                proto,
                                                src_port: sp,
                                                dst_port: dp,
                                                community_id: cid,
                                                verdict: "DROP".to_owned(),
                                                rule_id: Some("l2-dai-dhcp-guard".to_owned()),
                                                reason: Some(format!("l2_alert:{pref}")),
                                                sni: None,
                                                alpn: None,
                                                ja4: None,
                                                ja4s: None,
                                                ja4x: None,
                                            },
                                        );
                                    }
                                    combined.merge(process_trusted_dhcp_nflog_event(
                                        ev, &profiles, &mut table, now_unix, &sysfs_dir,
                                    ));
                                }
                            }
                            if !combined.is_empty() {
                                let _nl_guard = nl_snoop
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                let _ = sync_binding_diff_to_nft(&table_name, &combined);
                            }
                        }
                        Err(firewall_netlink::NetlinkError::Io(ref io_e))
                            if matches!(
                                io_e.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) => {}
                        Err(_) => {
                            std::thread::sleep(Duration::from_millis(250));
                        }
                    }
                }
            });

        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(10));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                let now_unix = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                let pruned = {
                    let mut table = bindings_arc
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    table.prune_expired(now_unix)
                };
                if !pruned.is_empty() {
                    let table_name = {
                        let g = snoop_ctx_arc
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        g.0.clone()
                    };
                    let nl_clone = Arc::clone(&nl_lock_arc);
                    let _ = tokio::task::spawn_blocking(move || {
                        let _nl = nl_clone
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let _ = sync_binding_diff_to_nft(&table_name, &pruned);
                    })
                    .await;
                }
            }
        });
    }

    // Фоновый дренаж eBPF `TC RTT` RingBuf (`OBS-04`, `fw_tc_rtt`) в `tc_rtt_samples`
    {
        let (consumers_arc, tracker_arc, samples_arc) = {
            let st = dp_state.lock().await;
            (
                Arc::clone(&st.tc_rtt_consumers),
                Arc::clone(&st.tc_rtt_tracker),
                Arc::clone(&st.tc_rtt_samples),
            )
        };
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                let raw_records: Vec<Vec<u8>> = {
                    let mut guard = consumers_arc
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let mut batch = Vec::new();
                    for (_ifname, _prog_fd, consumer) in guard.iter_mut() {
                        batch.extend(consumer.drain_records(128));
                    }
                    batch
                };
                if raw_records.is_empty() {
                    continue;
                }
                let mut tracker = tracker_arc
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let mut samples = samples_arc
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for raw in raw_records {
                    if let Some(ev) = decode_ebpf_rtt_record(&raw)
                        && let Some(sample) = tracker.ingest_event(ev)
                    {
                        while samples.len() >= MAX_TC_RTT_SAMPLES {
                            samples.pop_front();
                        }
                        samples.push_back(sample);
                    }
                }
            }
        });
    }

    // Фоновый IPv6 Router Advertisement (RFC 4861) для интерфейсов с `ipv6_ra_server: true` (только на Active-узле!)
    {
        let ra_dp_weak = Arc::downgrade(&dp_state);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(30));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                let Some(dp_arc) = ra_dp_weak.upgrade() else {
                    break;
                };
                let jobs: Vec<(String, u16, Vec<ipnet::Ipv6Net>)> = {
                    let st = dp_arc.lock().await;
                    let standby = st.last_env.as_ref().is_some_and(|e| e.ha_standby);
                    if standby {
                        Vec::new()
                    } else if let Some(ref ir) = st.last_ir {
                        ir.network
                            .ordered_interfaces
                            .iter()
                            .filter(|i| i.ipv6_ra_server && is_safe_linux_ifname(&i.name))
                            .filter_map(|i| {
                                let pfxs: Vec<ipnet::Ipv6Net> = i
                                    .node_addresses
                                    .iter()
                                    .copied()
                                    .chain(i.floating_vips.iter().map(|v| v.address))
                                    .filter_map(|n| match n {
                                        IpNet::V6(v6)
                                            if !v6.addr().is_loopback()
                                                && !v6.addr().is_unspecified() =>
                                        {
                                            ipnet::Ipv6Net::new(v6.network(), v6.prefix_len()).ok()
                                        }
                                        _ => None,
                                    })
                                    .collect();
                                (!pfxs.is_empty()).then_some((i.name.clone(), i.mtu, pfxs))
                            })
                            .collect()
                    } else {
                        Vec::new()
                    }
                };
                if jobs.is_empty() {
                    continue;
                }
                let _ = tokio::task::spawn_blocking(move || {
                    let Ok(sock) = rustix::net::socket_with(
                        rustix::net::AddressFamily::INET6,
                        rustix::net::SocketType::RAW,
                        rustix::net::SocketFlags::CLOEXEC | rustix::net::SocketFlags::NONBLOCK,
                        Some(rustix::net::ipproto::ICMPV6),
                    ) else {
                        return;
                    };
                    let _ = rustix::net::sockopt::set_ipv6_multicast_hops(&sock, 255);
                    for (ifname, mtu, pfxs) in jobs {
                        let Some(ifidx) =
                            std::fs::read_to_string(format!("/sys/class/net/{ifname}/ifindex"))
                                .ok()
                                .and_then(|s| s.trim().parse::<u32>().ok())
                        else {
                            continue;
                        };
                        let pkt = build_icmpv6_ra_packet(&pfxs, mtu, 1800);
                        let all_nodes = rustix::net::SocketAddrV6::new(
                            std::net::Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1),
                            0,
                            0,
                            ifidx,
                        );
                        let _ = rustix::net::sendto(
                            &sock,
                            &pkt,
                            rustix::net::SendFlags::empty(),
                            &all_nodes,
                        );
                    }
                })
                .await;
            }
        });
    }

    // Фоновый DHCPv4 Relay Agent (RFC 2131 + RFC 3046 Option 82) — активен только при `dhcp_relay.enabled && !ha_standby`
    {
        let relay_dp_weak = Arc::downgrade(&dp_state);
        tokio::spawn(async move {
            let mut active_sock: Option<tokio::net::UdpSocket> = None;
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut buf = [0u8; 2048];
            loop {
                let Some(dp_arc) = relay_dp_weak.upgrade() else {
                    break;
                };
                let relay_ctx = {
                    let st = dp_arc.lock().await;
                    let standby = st.last_env.as_ref().is_some_and(|e| e.ha_standby);
                    if standby {
                        None
                    } else {
                        st.last_ir.as_ref().and_then(|ir| {
                            if !ir.dhcp_relay.enabled
                                || ir.dhcp_relay.upstream_servers.is_empty()
                                || ir.dhcp_relay.downstream_interfaces.is_empty()
                            {
                                return None;
                            }
                            let giaddr = ir
                                .dhcp_relay
                                .downstream_interfaces
                                .iter()
                                .find_map(|dn| {
                                    ir.network
                                        .ordered_interfaces
                                        .iter()
                                        .find(|i| i.name == *dn)
                                        .and_then(|i| {
                                            i.floating_vips
                                                .iter()
                                                .map(|v| v.address)
                                                .chain(i.node_addresses.iter().copied())
                                                .find_map(|n| match n {
                                                    IpNet::V4(v4) => Some(v4.addr()),
                                                    IpNet::V6(_) => None,
                                                })
                                        })
                                })
                                .unwrap_or(std::net::Ipv4Addr::UNSPECIFIED);
                            Some((ir.dhcp_relay.clone(), giaddr))
                        })
                    }
                };
                let Some((relay_cfg, giaddr)) = relay_ctx else {
                    active_sock = None;
                    tick.tick().await;
                    continue;
                };
                if active_sock.is_none() {
                    if let Ok(sock) = tokio::net::UdpSocket::bind("0.0.0.0:67").await {
                        let _ = sock.set_broadcast(true);
                        active_sock = Some(sock);
                    } else {
                        tick.tick().await;
                        continue;
                    }
                }
                if let Some(ref sock) = active_sock {
                    match tokio::time::timeout(Duration::from_secs(1), sock.recv_from(&mut buf))
                        .await
                    {
                        Ok(Ok((n, _peer))) if n >= 240 => {
                            let pkt = &buf[..n];
                            if pkt[0] == 1 {
                                let cid = relay_cfg.insert_option82.then(|| {
                                    let pfx = if relay_cfg.circuit_id_prefix.is_empty() {
                                        "fw-relay"
                                    } else {
                                        relay_cfg.circuit_id_prefix.as_str()
                                    };
                                    let iface = relay_cfg
                                        .downstream_interfaces
                                        .first()
                                        .map_or("lan", String::as_str);
                                    format!("{pfx}:{iface}").into_bytes()
                                });
                                if let Some(relayed) =
                                    inject_dhcpv4_option82(pkt, giaddr, cid.as_deref())
                                {
                                    for &srv in &relay_cfg.upstream_servers {
                                        if let IpAddr::V4(v4) = srv {
                                            let _ = sock
                                                .send_to(
                                                    &relayed,
                                                    SocketAddr::new(IpAddr::V4(v4), 67),
                                                )
                                                .await;
                                        }
                                    }
                                }
                            } else if pkt[0] == 2
                                && let Some(stripped) = strip_dhcpv4_option82(pkt)
                            {
                                let target_v4 = extract_dhcpv4_giaddr(pkt)
                                    .filter(|ip| !ip.is_unspecified() && *ip != giaddr)
                                    .unwrap_or(std::net::Ipv4Addr::BROADCAST);
                                let _ = sock
                                    .send_to(&stripped, SocketAddr::new(IpAddr::V4(target_v4), 68))
                                    .await;
                            }
                        }
                        _ => {}
                    }
                }
            }
        });
    }

    // Фоновый нативный safe-Rust DHCPv4-клиент (RFC 2131 / RFC 3442) и синхронизация dynamic_iface_ips
    spawn_dhcp4_client_loop(Arc::downgrade(&dp_state));

    if let Some(ha_sock) = ha_listener {
        let ha_uids = Arc::new(cfg.ha_allowed_uids);
        let dp_ha = Arc::clone(&dp_state);
        let wd_ha = Arc::clone(&watchdog);
        let root_ha = Arc::clone(&proc_root);
        let sem_ha = Arc::clone(&conn_sem);
        tokio::spawn(async move {
            loop {
                let Ok(permit) = Arc::clone(&sem_ha).acquire_owned().await else {
                    break;
                };
                let Ok((stream, _)) = ha_sock.accept().await else {
                    drop(permit);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    continue;
                };
                let uids_c = Arc::clone(&ha_uids);
                let dp_c = Arc::clone(&dp_ha);
                let wd_c = Arc::clone(&wd_ha);
                let root_c = Arc::clone(&root_ha);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = handle_client(
                        stream,
                        &uids_c,
                        SocketRole::HaRestricted,
                        dp_c,
                        wd_c,
                        root_c,
                    )
                    .await;
                });
            }
        });
    }

    if let Some(dns_sock) = dns_listener {
        let dns_uids = Arc::new(cfg.dns_allowed_uids);
        let dp_dns = Arc::clone(&dp_state);
        let wd_dns = Arc::clone(&watchdog);
        let root_dns = Arc::clone(&proc_root);
        let sem_dns = Arc::clone(&conn_sem);
        tokio::spawn(async move {
            loop {
                let Ok(permit) = Arc::clone(&sem_dns).acquire_owned().await else {
                    break;
                };
                let Ok((stream, _)) = dns_sock.accept().await else {
                    drop(permit);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    continue;
                };
                let uids_c = Arc::clone(&dns_uids);
                let dp_c = Arc::clone(&dp_dns);
                let wd_c = Arc::clone(&wd_dns);
                let root_c = Arc::clone(&root_dns);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = handle_client(
                        stream,
                        &uids_c,
                        SocketRole::DnsRestricted,
                        dp_c,
                        wd_c,
                        root_c,
                    )
                    .await;
                });
            }
        });
    }

    loop {
        let permit = Arc::clone(&conn_sem)
            .acquire_owned()
            .await
            .map_err(|e| PrivilegedError::Io(std::io::Error::other(e.to_string())))?;
        let (stream, _) = listener.accept().await?;
        let uids_clone = Arc::clone(&allowed_uids);
        let dp_clone = Arc::clone(&dp_state);
        let wd_clone = Arc::clone(&watchdog);
        let root_clone = Arc::clone(&proc_root);

        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_client(
                stream,
                &uids_clone,
                SocketRole::Control,
                dp_clone,
                wd_clone,
                root_clone,
            )
            .await;
        });
    }
}

async fn handle_client(
    stream: UnixStream,
    allowed_uids: &[u32],
    role: SocketRole,
    dp_state: Arc<Mutex<SharedDataplaneState>>,
    watchdog: Arc<Mutex<TraceWatchdog>>,
    proc_sys_root: Arc<PathBuf>,
) -> Result<(), PrivilegedError> {
    let peer_uid = verify_peer_uid(&stream, allowed_uids)?;
    let (rd, mut wr) = stream.into_split();
    let mut reader = BufReader::new(rd);
    let io_timeout = Duration::from_secs(IPC_IO_TIMEOUT_SECS);

    loop {
        let mut raw_buf = Vec::new();
        let read_res = tokio::time::timeout(
            io_timeout,
            (&mut reader)
                .take((MAX_IPC_FRAME_BYTES + 1) as u64)
                .read_until(b'\n', &mut raw_buf),
        )
        .await;

        let n = match read_res {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(PrivilegedError::Io(e)),
            Err(_) => {
                let err_resp = PrivilegedResponse::Error {
                    message: "IPC read timeout".to_owned(),
                };
                let _ = write_json_line(&mut wr, &err_resp, io_timeout).await;
                break;
            }
        };
        if n == 0 {
            break;
        }
        if raw_buf.len() > MAX_IPC_FRAME_BYTES {
            let err_resp = PrivilegedResponse::Error {
                message: format!("превышен лимит размера IPC кадра ({MAX_IPC_FRAME_BYTES} Б)"),
            };
            let _ = write_json_line(&mut wr, &err_resp, io_timeout).await;
            break;
        }
        let Ok(line) = String::from_utf8(raw_buf) else {
            let err_resp = PrivilegedResponse::Error {
                message: "некорректный UTF-8 в RPC кадре".to_owned(),
            };
            write_json_line(&mut wr, &err_resp, io_timeout).await?;
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<PrivilegedRequest>(trimmed) {
            Ok(req) => {
                if role == SocketRole::HaRestricted
                    && !matches!(
                        req,
                        PrivilegedRequest::Ping
                            | PrivilegedRequest::GetStatus
                            | PrivilegedRequest::PromoteHaNode { .. }
                            | PrivilegedRequest::DemoteHaNode { .. }
                            | PrivilegedRequest::DumpConntrack { .. }
                    )
                {
                    PrivilegedResponse::Error {
                        message: "выделенный HA IPC сокет разрешает только Ping, GetStatus, PromoteHaNode, DemoteHaNode и DumpConntrack".to_owned(),
                    }
                } else if role == SocketRole::DnsRestricted
                    && !matches!(
                        req,
                        PrivilegedRequest::Ping | PrivilegedRequest::UpdateDnsSnoopIps { .. }
                    )
                {
                    PrivilegedResponse::Error {
                        message:
                            "выделенный DNS IPC сокет разрешает только Ping и UpdateDnsSnoopIps"
                                .to_owned(),
                    }
                } else {
                    process_request_inner(
                        req,
                        Some(peer_uid),
                        role == SocketRole::HaRestricted,
                        &dp_state,
                        &watchdog,
                        &proc_sys_root,
                        allowed_uids,
                    )
                    .await
                }
            }
            Err(e) => PrivilegedResponse::Error {
                message: format!("ошибка разбора RPC JSON: {e}"),
            },
        };
        write_json_line(&mut wr, &resp, io_timeout).await?;
    }

    Ok(())
}

async fn write_json_line(
    wr: &mut tokio::net::unix::OwnedWriteHalf,
    resp: &PrivilegedResponse,
    timeout: Duration,
) -> Result<(), PrivilegedError> {
    let mut out = serde_json::to_string(resp)
        .unwrap_or_else(|e| format!("{{\"status\":\"error\",\"message\":\"{e}\"}}"));
    out.push('\n');
    tokio::time::timeout(timeout, async {
        wr.write_all(out.as_bytes()).await?;
        wr.flush().await
    })
    .await
    .map_err(|_| {
        PrivilegedError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "IPC write timeout",
        ))
    })??;
    Ok(())
}

pub async fn process_request(
    req: PrivilegedRequest,
    dp_state: &Arc<Mutex<SharedDataplaneState>>,
    watchdog: &Arc<Mutex<TraceWatchdog>>,
    proc_sys_root: &Path,
    allowed_uids: &[u32],
) -> PrivilegedResponse {
    process_request_for_peer(req, None, dp_state, watchdog, proc_sys_root, allowed_uids).await
}

pub async fn process_request_for_peer(
    req: PrivilegedRequest,
    peer_uid: Option<u32>,
    dp_state: &Arc<Mutex<SharedDataplaneState>>,
    watchdog: &Arc<Mutex<TraceWatchdog>>,
    proc_sys_root: &Path,
    allowed_uids: &[u32],
) -> PrivilegedResponse {
    process_request_inner(
        req,
        peer_uid,
        false,
        dp_state,
        watchdog,
        proc_sys_root,
        allowed_uids,
    )
    .await
}

async fn process_request_inner(
    req: PrivilegedRequest,
    peer_uid: Option<u32>,
    socket_role_is_ha: bool,
    dp_state: &Arc<Mutex<SharedDataplaneState>>,
    watchdog: &Arc<Mutex<TraceWatchdog>>,
    proc_sys_root: &Path,
    _allowed_uids: &[u32],
) -> PrivilegedResponse {
    let fwha_uid = resolve_single_uid("_fwha", 946);
    let fwdns_uid = resolve_single_uid("_fwdns", 947);
    let fwagent_uid = resolve_single_uid("_fwagent", 940);
    let is_ha_restricted_caller = socket_role_is_ha
        || peer_uid.is_some_and(|u| u == fwha_uid && fwha_uid != 0 && fwha_uid != fwagent_uid);
    if let Some(uid) = peer_uid {
        if uid == fwha_uid && fwha_uid != 0 && fwha_uid != fwagent_uid {
            let allowed_for_ha = matches!(
                req,
                PrivilegedRequest::Ping
                    | PrivilegedRequest::GetStatus
                    | PrivilegedRequest::PromoteHaNode { .. }
                    | PrivilegedRequest::DemoteHaNode { .. }
                    | PrivilegedRequest::DumpConntrack { .. }
            );
            if !allowed_for_ha {
                return PrivilegedResponse::Error {
                    message:
                        "403 Forbidden: UID _fwha ограничен операциями Ping/GetStatus/PromoteHaNode/DemoteHaNode/DumpConntrack"
                            .to_owned(),
                };
            }
        }
        if uid == fwdns_uid && fwdns_uid != 0 && fwdns_uid != fwagent_uid {
            let allowed_for_dns = matches!(
                req,
                PrivilegedRequest::Ping | PrivilegedRequest::UpdateDnsSnoopIps { .. }
            );
            if !allowed_for_dns {
                return PrivilegedResponse::Error {
                    message:
                        "403 Forbidden: UID _fwdns ограничен операциями Ping/UpdateDnsSnoopIps"
                            .to_owned(),
                };
            }
        }
    }
    match req {
        PrivilegedRequest::Ping => {
            let st = dp_state.lock().await;
            PrivilegedResponse::basic_ok("pong".to_owned(), 0, &st)
        }
        PrivilegedRequest::GetStatus => {
            let st = dp_state.lock().await;
            PrivilegedResponse::basic_ok(
                format!(
                    "table={} lockdown={} nftrace={} active_policy={}",
                    st.table_name,
                    st.boot_lockdown_active,
                    st.nftrace_active,
                    st.last_ir.is_some()
                ),
                0,
                &st,
            )
        }
        PrivilegedRequest::SetBootLockdown { table_name } => {
            // Удерживаем async-мьютекс dp_state на всё время Netlink/sysctl транзакции (исключает TOCTOU-гонки!).
            let mut st = dp_state.lock().await;
            let nl_lock = Arc::clone(&st.netlink_lock);
            let root_owned = proc_sys_root.to_path_buf();
            let lockdown_tbl = build_bootstrap_lockdown_table(&table_name);
            let res = tokio::task::spawn_blocking(move || -> Result<usize, String> {
                let _guard = nl_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let n = apply_sysctl_plan(&root_owned, &plan_boot_lockdown(), false)
                    .map_err(|e| format!("boot lockdown sysctl: {e}"))?;
                let mut nft = NftNetlinkClient::open().map_err(|e| format!("nft open: {e}"))?;
                nft.apply_atomic(&lockdown_tbl)
                    .map_err(|e| format!("nft lockdown apply: {e}"))?;
                Ok(n)
            })
            .await;

            match res {
                Ok(Ok(n)) => {
                    st.boot_lockdown_active = true;
                    st.table_name = table_name;
                    PrivilegedResponse::basic_ok(
                        format!("boot lockdown applied ({n} sysctls + fail-closed DROP table)"),
                        0,
                        &st,
                    )
                }
                Ok(Err(e)) => PrivilegedResponse::Error { message: e },
                Err(e) => PrivilegedResponse::Error {
                    message: format!("spawn_blocking error: {e}"),
                },
            }
        }
        PrivilegedRequest::ApplyDataplane {
            ir,
            mut env,
            table_name,
            reconcile_routes,
            apply_sysctls,
        } => {
            let mut st = dp_state.lock().await;
            if st.nftrace_active {
                env.enable_nftrace = true;
                env.nftrace_filter = st.nftrace_filter.clone();
            }
            // Подмешиваем актуальные (не просроченные) DNS-snooped IP в `@dns_snoop_ip_v4/v6`
            let now_snoop = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            st.dns_snoop_ips.retain(|_, exp| *exp > now_snoop);
            for &ip in st.dns_snoop_ips.keys() {
                if !env.dns_snoop_ips.contains(&ip) {
                    env.dns_snoop_ips.push(ip);
                }
            }
            // Подмешиваем актуальные живые динамические IPv4/IPv6 адреса ядра для `dhcp4_client` / `wan_slaac` / `pppoe`
            if reconcile_routes
                && ir.network.ordered_interfaces.iter().any(|i| {
                    i.dhcp4_client || i.wan_slaac || i.kind == firewall_config::InterfaceKind::Pppoe
                })
            {
                let net_probe = ir.network.clone();
                let live_dyn =
                    tokio::task::spawn_blocking(move || collect_live_dynamic_iface_ips(&net_probe))
                        .await
                        .unwrap_or_default();
                for (ifname, ips) in live_dyn {
                    let entry = env.dynamic_iface_ips.entry(ifname).or_default();
                    for ip in ips {
                        if !entry.contains(&ip) {
                            entry.push(ip);
                        }
                    }
                }
            }
            if env.enable_nftrace
                && !env
                    .nftrace_filter
                    .as_ref()
                    .is_some_and(NftraceFilter::has_any_selector)
            {
                return PrivilegedResponse::Error {
                    message: "запрещён nftrace без узкого NftraceFilter".to_owned(),
                };
            }

            let compiled_inet = match compile_policy_to_nft(&ir, &env, &table_name) {
                Ok(c) => c,
                Err(e) => {
                    return PrivilegedResponse::Error {
                        message: e.to_string(),
                    };
                }
            };
            let compiled_arp = compile_arp_table(&ir, &table_name);
            let compiled_bridge = if ir.bridge_profiles.is_empty() {
                None
            } else {
                Some(compile_bridge_table(&ir, &table_name))
            };

            let nl_lock = Arc::clone(&st.netlink_lock);
            let bindings_arc = Arc::clone(&st.bridge_bindings);
            let table_name_for_resync = table_name.clone();
            let ir_for_sys = ir.clone();
            let prev_ir_opt = st.last_ir.clone();
            let env_ha_standby = env.ha_standby;
            let root_owned = proc_sys_root.to_path_buf();
            // Строгий порядок под удержанным dp_state lock:
            // shadow_dry_run(inet + arp + bridge) -> apply_atomic(inet + arp + bridge) -> resync DAI -> rt.reconcile -> ethtool GRO/LRO -> sysctl
            let dp_res = tokio::task::spawn_blocking(move || -> Result<(), String> {
                let _guard = nl_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if compiled_bridge.is_some() {
                    check_br_netfilter_disabled(&root_owned).map_err(|e| e.to_string())?;
                }
                let mut nft = NftNetlinkClient::open().map_err(|e| format!("nft open: {e}"))?;
                nft.shadow_dry_run(&compiled_inet)
                    .map_err(|e| format!("nft inet shadow_dry_run: {e}"))?;
                nft.shadow_dry_run(&compiled_arp)
                    .map_err(|e| format!("nft arp shadow_dry_run: {e}"))?;
                if let Some(ref br_tbl) = compiled_bridge {
                    nft.shadow_dry_run(br_tbl)
                        .map_err(|e| format!("nft bridge shadow_dry_run: {e}"))?;
                }
                nft.apply_atomic(&compiled_inet)
                    .map_err(|e| format!("nft inet apply_atomic: {e}"))?;
                nft.apply_atomic(&compiled_arp)
                    .map_err(|e| format!("nft arp apply_atomic: {e}"))?;
                if let Some(ref br_tbl) = compiled_bridge {
                    nft.apply_atomic(br_tbl)
                        .map_err(|e| format!("nft bridge apply_atomic: {e}"))?;
                    let bguard = bindings_arc
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let _ = resync_full_bridge_bindings_to_nft(&table_name_for_resync, &bguard);
                }
                if reconcile_routes {
                    let ha_standby = detect_ha_standby_state(&ir_for_sys, env_ha_standby);
                    let mut rt = RtNetlinkClient::open().map_err(|e| format!("rt open: {e}"))?;
                    rt.reconcile_with_ha_ext(
                        &ir_for_sys.network,
                        ha_standby,
                        prev_ir_opt.as_ref().map(|p| &p.network),
                    )
                    .map_err(|e| format!("rt reconcile: {e}"))?;
                    if !ir_for_sys.bridge_profiles.is_empty() {
                        rt.reconcile_bridge_profiles(&ir_for_sys.bridge_profiles, ha_standby)
                            .map_err(|e| format!("rt bridge reconcile: {e}"))?;
                    }
                    if !ir_for_sys.tenant_vrfs.is_empty() {
                        rt.reconcile_p2_vrf_rpdb(
                            &ir_for_sys.network,
                            &ir_for_sys.routing,
                            &ir_for_sys.tenant_vrfs,
                        )
                        .map_err(|e| format!("rt p2 vrf rpdb: {e}"))?;
                        rt.apply_inter_vrf_leak_routes(
                            &ir_for_sys.inter_vrf_leaks,
                            &ir_for_sys.tenant_vrfs,
                        )
                        .map_err(|e| format!("rt inter-vrf leaks: {e}"))?;
                    }
                }
                if ir_for_sys.ips.enabled
                    && ir_for_sys.ips.disable_gro_lro
                    && let Ok(mut genl) = GenlClient::open()
                {
                    for iface in ir_for_sys.network.by_name.values() {
                        if matches!(
                            iface.kind,
                            firewall_config::InterfaceKind::Physical
                                | firewall_config::InterfaceKind::Bond
                                | firewall_config::InterfaceKind::Vlan8021q
                                | firewall_config::InterfaceKind::Vlan8021ad
                        ) {
                            let _ = genl.disable_gro_lro(&iface.name);
                        }
                    }
                }
                if apply_sysctls {
                    let sys_plan = plan_policy_sysctls(&ir_for_sys, read_total_ram_mb());
                    apply_sysctl_plan(&root_owned, &sys_plan, false)
                        .map_err(|e| format!("sysctl: {e}"))?;
                }
                Ok(())
            })
            .await;

            match dp_res {
                Ok(Ok(())) => {
                    {
                        let mut snoop_ctx = st
                            .bridge_snoop_ctx
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        *snoop_ctx = (table_name.clone(), ir.bridge_profiles.clone());
                    }
                    {
                        let mut verdicts = st
                            .active_rule_verdicts
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        verdicts.clear();
                        for r in &ir.rules {
                            let label = match r.action {
                                firewall_config::RuleAction::Allow => "ALLOW",
                                firewall_config::RuleAction::Deny => "DENY",
                                firewall_config::RuleAction::Drop => "DROP",
                                firewall_config::RuleAction::Reject => "REJECT",
                            };
                            verdicts.insert(r.id.clone(), label.to_owned());
                        }
                    }
                    st.last_ir = Some(*ir);
                    st.last_env = Some(*env);
                    st.table_name = table_name;
                    st.boot_lockdown_active = false;
                    PrivilegedResponse::basic_ok(
                        "dataplane updated atomically (inet + arp + routes + sysctl)".to_owned(),
                        0,
                        &st,
                    )
                }
                Ok(Err(e)) => PrivilegedResponse::Error { message: e },
                Err(e) => PrivilegedResponse::Error {
                    message: format!("spawn_blocking panic/cancel: {e}"),
                },
            }
        }
        PrivilegedRequest::RevokeImmediate { table_name, labels } => {
            let mut st = dp_state.lock().await;
            let nl_lock = Arc::clone(&st.netlink_lock);
            let labels_for_nl = labels.clone();
            let res = tokio::task::spawn_blocking(move || -> Result<usize, PrivilegedError> {
                let _guard = nl_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let mut nft = NftNetlinkClient::open()?;
                for l in &labels_for_nl {
                    nft.add_revoked_ct_label(&table_name, *l)?;
                }
                let mut ct = CtNetlinkClient::open()?;
                let deleted = ct.delete_by_ct_labels(&labels_for_nl)?;
                Ok(deleted)
            })
            .await;

            match res {
                Ok(Ok(deleted)) => {
                    if let Some(env) = st.last_env.as_mut() {
                        for lbl in &labels {
                            env.revoked_ct_labels.insert(*lbl);
                            let pair = (lbl.rule_uid, lbl.rule_gen);
                            if !env.revocation_overlay.revoked_ct_labels.contains(&pair) {
                                env.revocation_overlay.revoked_ct_labels.push(pair);
                            }
                        }
                    }
                    PrivilegedResponse::basic_ok(
                        "revocation enforced in @revoked_rule_gens + ctnetlink".to_owned(),
                        deleted,
                        &st,
                    )
                }
                Ok(Err(e)) => PrivilegedResponse::Error {
                    message: e.to_string(),
                },
                Err(e) => PrivilegedResponse::Error {
                    message: format!("spawn_blocking error: {e}"),
                },
            }
        }
        PrivilegedRequest::FlushConntrack { labels } => {
            let mut st = dp_state.lock().await;
            if let Some(last) = st.last_flush_at
                && last.elapsed() < Duration::from_secs(FLUSH_CONNTRACK_COOLDOWN_SECS)
            {
                return PrivilegedResponse::Error {
                    message: format!(
                        "FlushConntrack ограничен по частоте (минимум раз в {FLUSH_CONNTRACK_COOLDOWN_SECS}с)"
                    ),
                };
            }
            st.last_flush_at = Some(Instant::now());
            let nl_lock = Arc::clone(&st.netlink_lock);
            let res = tokio::task::spawn_blocking(move || -> Result<usize, PrivilegedError> {
                let _guard = nl_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let mut ct = CtNetlinkClient::open()?;
                Ok(ct.delete_by_ct_labels(&labels)?)
            })
            .await;
            match res {
                Ok(Ok(deleted)) => PrivilegedResponse::basic_ok(
                    "conntrack flushed by labels".to_owned(),
                    deleted,
                    &st,
                ),
                Ok(Err(e)) => PrivilegedResponse::Error {
                    message: e.to_string(),
                },
                Err(e) => PrivilegedResponse::Error {
                    message: format!("spawn_blocking error: {e}"),
                },
            }
        }
        PrivilegedRequest::EnableNftrace { ttl_secs, filter } => {
            let mut wd = watchdog.lock().await;
            match wd.enable(ttl_secs, filter).await {
                Ok(actual) => {
                    let st = dp_state.lock().await;
                    PrivilegedResponse::basic_ok(format!("nftrace enabled for {actual}s"), 0, &st)
                }
                Err(e) => PrivilegedResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        PrivilegedRequest::DisableNftrace => {
            let mut wd = watchdog.lock().await;
            match wd.disable().await {
                Ok(()) => {
                    let st = dp_state.lock().await;
                    PrivilegedResponse::basic_ok("nftrace disabled".to_owned(), 0, &st)
                }
                Err(e) => PrivilegedResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        PrivilegedRequest::CryptoShred { luks2_header_path } => {
            let st = dp_state.lock().await;
            if let Some(raw_path) = luks2_header_path {
                let p = PathBuf::from(&raw_path);
                if let Err(msg) = validate_luks2_shred_path(&p) {
                    return PrivilegedResponse::Error { message: msg };
                }
                let nl_lock = Arc::clone(&st.netlink_lock);
                let res = tokio::task::spawn_blocking(move || -> Result<(), String> {
                    let _guard = nl_lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    firewall_crypto::wipe_luks2_header_area(&p)
                        .map_err(|e| format!("wipe LUKS2 header {}: {e}", p.display()))
                })
                .await;
                match res {
                    Ok(Ok(())) => PrivilegedResponse::basic_ok(
                        format!("LUKS2 header area securely wiped ({raw_path})"),
                        0,
                        &st,
                    ),
                    Ok(Err(e)) => PrivilegedResponse::Error { message: e },
                    Err(e) => PrivilegedResponse::Error {
                        message: format!("spawn_blocking error: {e}"),
                    },
                }
            } else {
                PrivilegedResponse::basic_ok(
                    "no LUKS2 header path specified; broker shred noop".to_owned(),
                    0,
                    &st,
                )
            }
        }
        PrivilegedRequest::OpenNfqueueSockets {
            queue_ids,
            copy_range,
            queue_maxlen,
            handoff_socket,
            defer_if_missing,
        } => {
            if queue_ids.is_empty() && defer_if_missing {
                #[cfg(feature = "appliance-release")]
                let clear_allowed = resolve_allowed_uids(&["root", "_fwl7"], &[0, 944]);
                #[cfg(not(feature = "appliance-release"))]
                let clear_allowed = {
                    let mut v = resolve_allowed_uids(&["root", "_fwl7"], &[0, 944]);
                    for &u in _allowed_uids {
                        if !v.contains(&u) {
                            v.push(u);
                        }
                    }
                    v
                };
                let clear_sock = handoff_socket.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = send_nfqueue_desired_sync(&[], &clear_sock, &clear_allowed);
                })
                .await;
                let mut st = dp_state.lock().await;
                st.active_nfq_handoff = None;
                st.last_nfq_handoff_ino = None;
                return PrivilegedResponse::basic_ok(
                    "NFQUEUE handoff cleared (IPS disabled)".to_owned(),
                    0,
                    &st,
                );
            }
            // Для handoff_socket NFQUEUE проверяем выделенный UID непривилегированного `_fwl7`,
            // не предоставляя `_fwl7` доступ к управляющему `privileged.sock`!
            // В тестовой сборке (`not(appliance-release)`) допускаем также переданный `allowed_uids` (для netns-оракула).
            #[cfg(feature = "appliance-release")]
            let l7_allowed = resolve_allowed_uids(&["root", "_fwl7"], &[0, 944]);
            #[cfg(not(feature = "appliance-release"))]
            let l7_allowed = {
                let mut v = resolve_allowed_uids(&["root", "_fwl7"], &[0, 944]);
                for &u in _allowed_uids {
                    if !v.contains(&u) {
                        v.push(u);
                    }
                }
                v
            };
            let pending_cfg = ActiveNfqHandoffConfig {
                queue_ids: queue_ids.clone(),
                copy_range,
                queue_maxlen,
                handoff_socket: handoff_socket.clone(),
                allowed_uids: l7_allowed.clone(),
            };
            let nl_lock = Arc::clone(&dp_state.lock().await.netlink_lock);
            let sock_bg = handoff_socket.clone();
            let res = tokio::task::spawn_blocking(move || -> Result<usize, PrivilegedError> {
                let _guard = nl_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                exec_open_nfqueue_sockets(
                    &queue_ids,
                    copy_range,
                    queue_maxlen,
                    &sock_bg,
                    &l7_allowed,
                )
            })
            .await;
            let mut st = dp_state.lock().await;
            match res {
                Ok(Ok(count)) => {
                    st.active_nfq_handoff = Some(pending_cfg);
                    st.last_nfq_handoff_ino = socket_dev_ino(&handoff_socket);
                    PrivilegedResponse::basic_ok(
                        format!("handed off {count} NFQUEUE sockets via SCM_RIGHTS"),
                        0,
                        &st,
                    )
                }
                Ok(Err(PrivilegedError::Io(ref io_e)))
                    if defer_if_missing
                        && matches!(
                            io_e.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                        ) =>
                {
                    st.active_nfq_handoff = Some(pending_cfg);
                    st.last_nfq_handoff_ino = None;
                    PrivilegedResponse::basic_ok(
                        format!(
                            "NFQUEUE handoff deferred ({io_e}); supervisor will deliver FDs once {handoff_socket} is ready"
                        ),
                        0,
                        &st,
                    )
                }
                Ok(Err(e)) => PrivilegedResponse::Error {
                    message: e.to_string(),
                },
                Err(e) => PrivilegedResponse::Error {
                    message: format!("spawn_blocking error: {e}"),
                },
            }
        }
        PrivilegedRequest::ConfigureWireguardDevice { spec } => {
            let st = dp_state.lock().await;
            let nl_lock = Arc::clone(&st.netlink_lock);
            let res = tokio::task::spawn_blocking(move || -> Result<(), PrivilegedError> {
                let _guard = nl_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                exec_configure_wireguard(&spec)
            })
            .await;
            match res {
                Ok(Ok(())) => PrivilegedResponse::basic_ok(
                    "wireguard device configured via NETLINK_GENERIC".to_owned(),
                    0,
                    &st,
                ),
                Ok(Err(e)) => PrivilegedResponse::Error {
                    message: e.to_string(),
                },
                Err(e) => PrivilegedResponse::Error {
                    message: format!("spawn_blocking error: {e}"),
                },
            }
        }
        PrivilegedRequest::ApplyTcAndRpdb { ir, iface_indices } => {
            let st = dp_state.lock().await;
            let nl_lock = Arc::clone(&st.netlink_lock);
            let rtt_consumers_arc = Arc::clone(&st.tc_rtt_consumers);
            let res =
                tokio::task::spawn_blocking(move || -> Result<(usize, usize), PrivilegedError> {
                    let _guard = nl_lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let (rpdb_n, tc_n, rtt_fds) = exec_apply_tc_and_rpdb_ext(&ir, &iface_indices)?;
                    let mut attached = Vec::with_capacity(rtt_fds.len());
                    for (ifname, prog_fd, rb_fd) in rtt_fds {
                        if let Ok(consumer) =
                            firewall_bpf_sys::RingBufConsumer::attach(rb_fd, 64 * 1024)
                        {
                            attached.push((ifname, prog_fd, consumer));
                        }
                    }
                    let mut guard = rtt_consumers_arc
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    *guard = attached;
                    Ok((rpdb_n, tc_n))
                })
                .await;
            match res {
                Ok(Ok((rpdb_n, tc_n))) => PrivilegedResponse::basic_ok(
                    format!("applied {rpdb_n} RPDB rules and {tc_n} TC filters"),
                    0,
                    &st,
                ),
                Ok(Err(e)) => PrivilegedResponse::Error {
                    message: e.to_string(),
                },
                Err(e) => PrivilegedResponse::Error {
                    message: format!("spawn_blocking error: {e}"),
                },
            }
        }
        PrivilegedRequest::FlushConntrackByMark {
            mask,
            expected,
            only_l4_proto,
        } => {
            let st = dp_state.lock().await;
            let nl_lock = Arc::clone(&st.netlink_lock);
            let res = tokio::task::spawn_blocking(move || -> Result<usize, PrivilegedError> {
                let _guard = nl_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                exec_flush_conntrack_by_mark(mask, expected, only_l4_proto)
            })
            .await;
            match res {
                Ok(Ok(deleted)) => PrivilegedResponse::basic_ok(
                    "conntrack flushed by mark mask".to_owned(),
                    deleted,
                    &st,
                ),
                Ok(Err(e)) => PrivilegedResponse::Error {
                    message: e.to_string(),
                },
                Err(e) => PrivilegedResponse::Error {
                    message: format!("spawn_blocking error: {e}"),
                },
            }
        }
        PrivilegedRequest::FlushConntrackByCidrs { cidrs } => {
            let st = dp_state.lock().await;
            let nl_lock = Arc::clone(&st.netlink_lock);
            let res = tokio::task::spawn_blocking(move || -> Result<usize, PrivilegedError> {
                let _guard = nl_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                exec_flush_conntrack_by_cidrs(&cidrs)
            })
            .await;
            match res {
                Ok(Ok(deleted)) => PrivilegedResponse::basic_ok(
                    "conntrack flushed by CIDR list".to_owned(),
                    deleted,
                    &st,
                ),
                Ok(Err(e)) => PrivilegedResponse::Error {
                    message: e.to_string(),
                },
                Err(e) => PrivilegedResponse::Error {
                    message: format!("spawn_blocking error: {e}"),
                },
            }
        }
        PrivilegedRequest::PromoteHaNode {
            entries,
            mut revoked_cidrs,
            mut quarantine_cidrs,
            mut revoked_labels,
            mut floating_vips,
        } => {
            let mut st = dp_state.lock().await;
            // Обновляем локальный флаг ha_standby=false в брокере сразу при промоуте
            if let Some(env) = st.last_env.as_mut() {
                env.ha_standby = false;
            }
            // Принудительно подмешиваем авторитетный список отзывов и карантина брокера (`last_env`),
            // чтобы скомпрометированный `_fwha` не мог обойти фильтрацию, передав пустые списки.
            if let Some(env) = &st.last_env {
                for cidr in &env.emergency_edl_deny {
                    if !revoked_cidrs.contains(cidr) {
                        revoked_cidrs.push(*cidr);
                    }
                }
                for entry in &env.revocation_overlay.revoked_cidrs {
                    if !revoked_cidrs.contains(&entry.cidr) {
                        revoked_cidrs.push(entry.cidr);
                    }
                }
                for &(uid, rgen) in &env.revocation_overlay.revoked_ct_labels {
                    let lbl = CtRuleLabel::new(uid, rgen);
                    if !revoked_labels.contains(&lbl) {
                        revoked_labels.push(lbl);
                    }
                }
                for lbl in &env.revoked_ct_labels {
                    if !revoked_labels.contains(lbl) {
                        revoked_labels.push(*lbl);
                    }
                }
                for q in &env.posture_quarantine {
                    if !quarantine_cidrs.contains(q) {
                        quarantine_cidrs.push(*q);
                    }
                }
            }
            if floating_vips
                .iter()
                .any(|(ifname, _)| !is_safe_linux_ifname(ifname))
            {
                return PrivilegedResponse::Error {
                    message: "400 Bad Request: недопустимое имя интерфейса в floating_vips"
                        .to_owned(),
                };
            }
            if let Some(ir) = &st.last_ir {
                let ir_vips = extract_floating_vips_from_ir(ir);
                if !floating_vips.is_empty() && floating_vips.iter().any(|v| !ir_vips.contains(v)) {
                    return PrivilegedResponse::Error {
                        message:
                            "403 Forbidden: запрошенные floating_vips отсутствуют в активной политике IR"
                                .to_owned(),
                    };
                }
                floating_vips = ir_vips;
            } else if is_ha_restricted_caller && !floating_vips.is_empty() {
                return PrivilegedResponse::Error {
                    message:
                        "403 Forbidden: _fwha не может назначать произвольные floating_vips до загрузки активной политики IR"
                            .to_owned(),
                };
            }
            let bridge_profiles = st
                .last_ir
                .as_ref()
                .map(|ir| ir.bridge_profiles.clone())
                .unwrap_or_default();
            let last_ir_for_bird = st.last_ir.clone();
            let nl_lock = Arc::clone(&st.netlink_lock);
            let res = tokio::task::spawn_blocking(move || {
                let _guard = nl_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let out = exec_promote_ha_node(
                    &entries,
                    &revoked_cidrs,
                    &quarantine_cidrs,
                    &revoked_labels,
                    &floating_vips,
                )?;
                if !bridge_profiles.is_empty()
                    && let Ok(mut rt) = RtNetlinkClient::open()
                {
                    let _ = rt.reconcile_bridge_profiles(&bridge_profiles, false);
                }
                reload_bird_with_ha_role(last_ir_for_bird.as_ref(), false);
                Ok::<_, PrivilegedError>(out)
            })
            .await;
            match res {
                Ok(Ok((injected, rep))) => PrivilegedResponse::basic_ok(
                    format!(
                        "HA promoted: injected={injected} dropped_revoked={} dropped_quarantined={} dropped_malformed={} cleared_bypass={}",
                        rep.dropped_revoked,
                        rep.dropped_quarantined,
                        rep.dropped_malformed,
                        rep.cleared_bypass_for_dpi
                    ),
                    rep.dropped_revoked + rep.dropped_quarantined + rep.dropped_malformed,
                    &st,
                ),
                Ok(Err(e)) => PrivilegedResponse::Error {
                    message: e.to_string(),
                },
                Err(e) => PrivilegedResponse::Error {
                    message: format!("spawn_blocking error: {e}"),
                },
            }
        }
        PrivilegedRequest::DemoteHaNode { mut floating_vips } => {
            let mut st = dp_state.lock().await;
            if let Some(env) = st.last_env.as_mut() {
                env.ha_standby = true;
            }
            if floating_vips
                .iter()
                .any(|(ifname, _)| !is_safe_linux_ifname(ifname))
            {
                return PrivilegedResponse::Error {
                    message: "400 Bad Request: недопустимое имя интерфейса в floating_vips"
                        .to_owned(),
                };
            }
            if let Some(ir) = &st.last_ir {
                let ir_vips = extract_floating_vips_from_ir(ir);
                if !floating_vips.is_empty() && floating_vips.iter().any(|v| !ir_vips.contains(v)) {
                    return PrivilegedResponse::Error {
                        message:
                            "403 Forbidden: запрошенные floating_vips отсутствуют в активной политике IR"
                                .to_owned(),
                    };
                }
                floating_vips = ir_vips;
            } else if is_ha_restricted_caller && !floating_vips.is_empty() {
                return PrivilegedResponse::Error {
                    message:
                        "403 Forbidden: _fwha не может удалять произвольные floating_vips до загрузки активной политики IR"
                            .to_owned(),
                };
            }
            let bridge_profiles = st
                .last_ir
                .as_ref()
                .map(|ir| ir.bridge_profiles.clone())
                .unwrap_or_default();
            let last_ir_for_bird = st.last_ir.clone();
            let nl_lock = Arc::clone(&st.netlink_lock);
            let res = tokio::task::spawn_blocking(move || -> Result<usize, String> {
                let _guard = nl_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let mut removed = 0usize;
                if !floating_vips.is_empty() || !bridge_profiles.is_empty() {
                    let mut rt = RtNetlinkClient::open().map_err(|e| format!("rt open: {e}"))?;
                    if !floating_vips.is_empty() {
                        removed = rt
                            .apply_floating_vips_nodad(&floating_vips, false)
                            .map_err(|e| format!("remove floating_vips: {e}"))?;
                    }
                    if !bridge_profiles.is_empty() {
                        let _ = rt.reconcile_bridge_profiles(&bridge_profiles, true);
                    }
                }
                reload_bird_with_ha_role(last_ir_for_bird.as_ref(), true);
                Ok(removed)
            })
            .await;
            match res {
                Ok(Ok(removed)) => PrivilegedResponse::basic_ok(
                    format!("HA demoted: removed_vips={removed}"),
                    0,
                    &st,
                ),
                Ok(Err(e)) => PrivilegedResponse::Error { message: e },
                Err(e) => PrivilegedResponse::Error {
                    message: format!("spawn_blocking error: {e}"),
                },
            }
        }
        PrivilegedRequest::ApplyP2BridgeAndVrf {
            ir,
            table_name,
            ha_standby,
        } => {
            let mut st = dp_state.lock().await;
            let nl_lock = Arc::clone(&st.netlink_lock);
            let bindings_arc = Arc::clone(&st.bridge_bindings);
            let root_owned = proc_sys_root.to_path_buf();
            let effective_standby = detect_ha_standby_state(&ir, ha_standby);
            let tbl_for_task = table_name.clone();
            let ir_profiles = ir.bridge_profiles.clone();
            let res = tokio::task::spawn_blocking(move || {
                let _guard = nl_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let detail = exec_apply_p2_bridge_and_vrf(
                    &ir,
                    &tbl_for_task,
                    effective_standby,
                    &root_owned,
                )?;
                if !ir.bridge_profiles.is_empty() {
                    let bguard = bindings_arc
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let _ = resync_full_bridge_bindings_to_nft(&tbl_for_task, &bguard);
                }
                Ok::<String, PrivilegedError>(detail)
            })
            .await;
            match res {
                Ok(Ok(detail)) => {
                    st.table_name = table_name.clone();
                    {
                        let mut snoop_ctx = st
                            .bridge_snoop_ctx
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        *snoop_ctx = (table_name, ir_profiles);
                    }
                    PrivilegedResponse::basic_ok(detail, 0, &st)
                }
                Ok(Err(e)) => PrivilegedResponse::Error {
                    message: e.to_string(),
                },
                Err(e) => PrivilegedResponse::Error {
                    message: format!("spawn_blocking error: {e}"),
                },
            }
        }
        PrivilegedRequest::StageXdpGeneration { deny_cidrs } => {
            let st = dp_state.lock().await;
            let xdp_arc = Arc::clone(&st.xdp_state);
            let res = tokio::task::spawn_blocking(move || -> Result<u32, PrivilegedError> {
                let mut guard = xdp_arc
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if guard.is_none() {
                    *guard = Some(XdpLoadedState::load_into_kernel()?);
                }
                let Some(xdp) = guard.as_mut() else {
                    return Err(PrivilegedError::InvalidRequest(
                        "xdp state missing".to_owned(),
                    ));
                };
                xdp.stage_inactive_generation(&deny_cidrs)
            })
            .await;
            match res {
                Ok(Ok(staged_gen)) => {
                    PrivilegedResponse::basic_ok(format!("xdp_staged_gen={staged_gen}"), 0, &st)
                }
                Ok(Err(e)) => PrivilegedResponse::Error {
                    message: e.to_string(),
                },
                Err(e) => PrivilegedResponse::Error {
                    message: format!("spawn_blocking error: {e}"),
                },
            }
        }
        PrivilegedRequest::FlipXdpGeneration { target_gen } => {
            let st = dp_state.lock().await;
            let xdp_arc = Arc::clone(&st.xdp_state);
            let res = tokio::task::spawn_blocking(move || -> Result<u32, PrivilegedError> {
                let mut guard = xdp_arc
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let Some(xdp) = guard.as_mut() else {
                    return Err(PrivilegedError::InvalidRequest(
                        "XDP программа не загружена (сначала вызовите StageXdpGeneration)"
                            .to_owned(),
                    ));
                };
                xdp.flip_active_generation(target_gen)
            })
            .await;
            match res {
                Ok(Ok(active_gen)) => {
                    PrivilegedResponse::basic_ok(format!("xdp_active_gen={active_gen}"), 0, &st)
                }
                Ok(Err(e)) => PrivilegedResponse::Error {
                    message: e.to_string(),
                },
                Err(e) => PrivilegedResponse::Error {
                    message: format!("spawn_blocking error: {e}"),
                },
            }
        }
        PrivilegedRequest::AttachXdpInterface {
            ifindex,
            driver_mode,
        } => {
            let st = dp_state.lock().await;
            let xdp_arc = Arc::clone(&st.xdp_state);
            let res = tokio::task::spawn_blocking(move || -> Result<(), PrivilegedError> {
                let mut guard = xdp_arc
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if guard.is_none() {
                    *guard = Some(XdpLoadedState::load_into_kernel()?);
                }
                let Some(xdp) = guard.as_ref() else {
                    return Err(PrivilegedError::InvalidRequest(
                        "xdp state missing".to_owned(),
                    ));
                };
                xdp.attach_to_interface(ifindex, driver_mode)
            })
            .await;
            match res {
                Ok(Ok(())) => PrivilegedResponse::basic_ok(
                    format!("xdp attached to ifindex={ifindex} driver_mode={driver_mode}"),
                    0,
                    &st,
                ),
                Ok(Err(e)) => PrivilegedResponse::Error {
                    message: e.to_string(),
                },
                Err(e) => PrivilegedResponse::Error {
                    message: format!("spawn_blocking error: {e}"),
                },
            }
        }
        PrivilegedRequest::SyncXdpInterfaces {
            enabled,
            interfaces,
        } => {
            let st = dp_state.lock().await;
            let xdp_arc = Arc::clone(&st.xdp_state);
            let nl_lock = Arc::clone(&st.netlink_lock);
            let res = tokio::task::spawn_blocking(move || -> Result<usize, PrivilegedError> {
                let _nl_guard = nl_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let mut guard = xdp_arc
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if !enabled {
                    if let Some(xdp) = guard.as_mut() {
                        return xdp.sync_interfaces(&[]);
                    }
                    return Ok(0);
                }
                if guard.is_none() {
                    *guard = Some(XdpLoadedState::load_into_kernel()?);
                }
                let mut target_ifindices = Vec::with_capacity(interfaces.len());
                for ifname in &interfaces {
                    if let Ok(raw) =
                        std::fs::read_to_string(format!("/sys/class/net/{ifname}/ifindex"))
                        && let Ok(idx) = raw.trim().parse::<i32>()
                        && idx > 0
                    {
                        target_ifindices.push(idx);
                    }
                }
                let Some(xdp) = guard.as_mut() else {
                    return Ok(0);
                };
                xdp.sync_interfaces(&target_ifindices)
            })
            .await;
            match res {
                Ok(Ok(attached)) => {
                    PrivilegedResponse::basic_ok(format!("xdp synced: attached={attached}"), 0, &st)
                }
                Ok(Err(e)) => PrivilegedResponse::Error {
                    message: e.to_string(),
                },
                Err(e) => PrivilegedResponse::Error {
                    message: format!("spawn_blocking error: {e}"),
                },
            }
        }
        PrivilegedRequest::ReconcileServices {
            ir,
            bird_conf_path,
            ha_standby,
        } => {
            let st = dp_state.lock().await;
            let nl_lock = Arc::clone(&st.netlink_lock);
            let bindings_arc = Arc::clone(&st.bridge_bindings);
            let table_name = st.table_name.clone();
            let effective_standby = detect_ha_standby_state(&ir, ha_standby);
            let res = tokio::task::spawn_blocking(move || {
                let _guard = nl_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let conf_path = bird_conf_path.as_deref().map(Path::new);
                exec_reconcile_services_with_state(
                    &ir,
                    conf_path,
                    effective_standby,
                    &bindings_arc,
                    &table_name,
                )
            })
            .await;
            match res {
                Ok(Ok(detail)) => PrivilegedResponse::basic_ok(detail, 0, &st),
                Ok(Err(e)) => PrivilegedResponse::Error {
                    message: e.to_string(),
                },
                Err(e) => PrivilegedResponse::Error {
                    message: format!("spawn_blocking error: {e}"),
                },
            }
        }
        PrivilegedRequest::DrainDiagTelemetry => {
            let st = dp_state.lock().await;
            let pwru_events: Vec<_> = {
                let mut q = st
                    .pwru_events
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                q.drain(..).collect()
            };
            let captured_frames: Vec<_> = {
                let mut q = st
                    .diag_pcap_frames
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                q.drain(..).collect()
            };
            let (xdp_pass, xdp_drop_v4, xdp_drop_v6) = {
                let guard = st
                    .xdp_state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard
                    .as_ref()
                    .and_then(|x| x.read_percpu_stats().ok())
                    .map_or((0, 0, 0), |stats| (stats[0], stats[1], stats[2]))
            };
            let dto = DiagTelemetryDto {
                pwru_events,
                captured_frames,
                xdp_pass_packets: xdp_pass,
                xdp_drop_v4_packets: xdp_drop_v4,
                xdp_drop_v6_packets: xdp_drop_v6,
            };
            PrivilegedResponse::Ok {
                detail: format!(
                    "drained pwru={} frames={}",
                    dto.pwru_events.len(),
                    dto.captured_frames.len()
                ),
                ct_deleted: 0,
                boot_lockdown: st.boot_lockdown_active,
                nftrace_active: st.nftrace_active,
                has_active_policy: st.last_ir.is_some(),
                diag_telemetry: Some(Box::new(dto)),
                conntrack_entries: None,
                ct_total_matched: None,
                runtime_status: None,
                nftrace_events: None,
                nftrace_filter: None,
                vpn_status: None,
                stage7_data: None,
            }
        }
        PrivilegedRequest::DrainPcapFrames => {
            let st = dp_state.lock().await;
            let captured_frames: Vec<_> = {
                let mut q = st
                    .diag_pcap_frames
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                q.drain(..).collect()
            };
            let (xdp_pass, xdp_drop_v4, xdp_drop_v6) = {
                let guard = st
                    .xdp_state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard
                    .as_ref()
                    .and_then(|x| x.read_percpu_stats().ok())
                    .map_or((0, 0, 0), |stats| (stats[0], stats[1], stats[2]))
            };
            let dto = DiagTelemetryDto {
                pwru_events: Vec::new(),
                captured_frames,
                xdp_pass_packets: xdp_pass,
                xdp_drop_v4_packets: xdp_drop_v4,
                xdp_drop_v6_packets: xdp_drop_v6,
            };
            PrivilegedResponse::Ok {
                detail: format!("drained pcap_frames={}", dto.captured_frames.len()),
                ct_deleted: 0,
                boot_lockdown: st.boot_lockdown_active,
                nftrace_active: st.nftrace_active,
                has_active_policy: st.last_ir.is_some(),
                diag_telemetry: Some(Box::new(dto)),
                conntrack_entries: None,
                ct_total_matched: None,
                runtime_status: None,
                nftrace_events: None,
                nftrace_filter: None,
                vpn_status: None,
                stage7_data: None,
            }
        }
        PrivilegedRequest::SetPcapFullPayload { enabled, ttl_secs } => {
            let st = dp_state.lock().await;
            let clamped = ttl_secs.clamp(1, MAX_FULL_PAYLOAD_PCAP_TTL_SECS);
            {
                let mut guard = st
                    .pcap_full_payload_until
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if enabled {
                    *guard = Some(Instant::now() + Duration::from_secs(clamped));
                } else {
                    *guard = None;
                }
            }
            if !enabled {
                let mut q = st
                    .diag_pcap_frames
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                q.clear();
            }
            PrivilegedResponse::basic_ok(
                if enabled {
                    format!("pcap full_payload enabled for {clamped}s")
                } else {
                    "pcap full_payload disabled and buffer wiped".to_owned()
                },
                0,
                &st,
            )
        }
        PrivilegedRequest::UpdateDnsSnoopIps {
            domain,
            ips_with_ttl,
        } => {
            if ips_with_ttl.len() > 256 {
                return PrivilegedResponse::Error {
                    message: "превышен лимит IP на один вызов UpdateDnsSnoopIps (<= 256)"
                        .to_owned(),
                };
            }
            let mut st = dp_state.lock().await;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            st.dns_snoop_ips.retain(|_, exp| *exp > now);
            let mut v4_elems = Vec::new();
            let mut v6_elems = Vec::new();
            for (ip, ttl_sec) in ips_with_ttl {
                let exp = now.saturating_add(u64::from(ttl_sec.clamp(5, 86_400)));
                if st.dns_snoop_ips.len() < MAX_DNS_SNOOP_IPS || st.dns_snoop_ips.contains_key(&ip)
                {
                    st.dns_snoop_ips.insert(ip, exp);
                    match ip {
                        IpAddr::V4(v4) => v4_elems.push(SetElemSpec {
                            key: v4.octets().to_vec(),
                            is_interval_end: false,
                        }),
                        IpAddr::V6(v6) => v6_elems.push(SetElemSpec {
                            key: v6.octets().to_vec(),
                            is_interval_end: false,
                        }),
                    }
                }
            }
            let table_name = st.table_name.clone();
            let nl_lock = Arc::clone(&st.netlink_lock);
            let has_policy = st.last_ir.is_some();
            if has_policy && (!v4_elems.is_empty() || !v6_elems.is_empty()) {
                let res = tokio::task::spawn_blocking(move || -> Result<(), PrivilegedError> {
                    let _guard = nl_lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let mut nft = NftNetlinkClient::open()?;
                    if !v4_elems.is_empty() {
                        nft.update_set_interval_elements(
                            &table_name,
                            "dns_snoop_ip_v4",
                            &v4_elems,
                            false,
                        )?;
                    }
                    if !v6_elems.is_empty() {
                        nft.update_set_interval_elements(
                            &table_name,
                            "dns_snoop_ip_v6",
                            &v6_elems,
                            false,
                        )?;
                    }
                    Ok(())
                })
                .await;
                if let Ok(Err(e)) = res {
                    return PrivilegedResponse::Error {
                        message: format!("UpdateDnsSnoopIps nftables error: {e}"),
                    };
                }
            }
            PrivilegedResponse::basic_ok(
                format!(
                    "dns snoop updated for '{domain}' (total_cached={})",
                    st.dns_snoop_ips.len()
                ),
                0,
                &st,
            )
        }
        PrivilegedRequest::DumpConntrack { max_entries } => {
            let cap = max_entries.clamp(1, 16_384);
            let st = dp_state.lock().await;
            let nl_lock = Arc::clone(&st.netlink_lock);
            let res = tokio::task::spawn_blocking(
                move || -> Result<Vec<ConntrackEntrySummary>, PrivilegedError> {
                    let _guard = nl_lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let mut ct = CtNetlinkClient::open()?;
                    let mut out = Vec::new();
                    for fam in [AF_INET, AF_INET6] {
                        if let Ok(entries) = ct.dump_entries(fam) {
                            for e in entries {
                                let confirmed_assured = e.status.is_some_and(|s| {
                                    (s & IPS_CONFIRMED) != 0 && (s & IPS_ASSURED) != 0
                                });
                                let tcp_est = e.l4_proto != Some(6)
                                    || e.tcp_state == Some(TCP_CONNTRACK_ESTABLISHED);
                                if confirmed_assured && tcp_est {
                                    out.push(e);
                                    if out.len() >= cap {
                                        return Ok(out);
                                    }
                                }
                            }
                        }
                    }
                    Ok(out)
                },
            )
            .await;
            match res {
                Ok(Ok(entries)) => PrivilegedResponse::Ok {
                    detail: format!("dumped {} confirmed conntrack entries", entries.len()),
                    ct_deleted: 0,
                    boot_lockdown: st.boot_lockdown_active,
                    nftrace_active: st.nftrace_active,
                    has_active_policy: st.last_ir.is_some(),
                    diag_telemetry: None,
                    conntrack_entries: Some(entries),
                    ct_total_matched: None,
                    runtime_status: None,
                    nftrace_events: None,
                    nftrace_filter: None,
                    vpn_status: None,
                    stage7_data: None,
                },
                Ok(Err(e)) => PrivilegedResponse::Error {
                    message: e.to_string(),
                },
                Err(e) => PrivilegedResponse::Error {
                    message: format!("spawn_blocking error: {e}"),
                },
            }
        }
        PrivilegedRequest::GetRuntimeStatus => {
            let (mut dto, boot_lockdown, nftrace_active, has_active_policy) = {
                let st = dp_state.lock().await;
                let wan_gateways = st
                    .wan_gateway_status
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                let down_wan_marks: Vec<u8> = st
                    .last_env
                    .as_ref()
                    .map(|e| e.down_wan_marks.iter().copied().collect())
                    .unwrap_or_default();
                let (dai_v4, ndp_v6) = st
                    .bridge_bindings
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .counts_v4_v6();
                let (xdp_active_gen, xdp_attached_ifaces, xdp_stats) = {
                    let g = st
                        .xdp_state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    match g.as_ref() {
                        Some(x) => (
                            Some(x.active_gen),
                            x.attached_ifaces_len(),
                            x.read_percpu_stats().unwrap_or([0; 4]),
                        ),
                        None => (None, 0, [0; 4]),
                    }
                };
                let tc_rtt_samples: Vec<_> = st
                    .tc_rtt_samples
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .iter()
                    .cloned()
                    .collect();
                let (ips_nfq_active, ips_nfq_queues) = match st.active_nfq_handoff.as_ref() {
                    Some(cfg) if !cfg.queue_ids.is_empty() => (true, cfg.queue_ids.len()),
                    _ => (false, 0),
                };
                let recent_security_events: Vec<SecurityEvent> = st
                    .kernel_security_events
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .iter()
                    .rev()
                    .take(256)
                    .cloned()
                    .collect();
                (
                    PrivilegedRuntimeStatusDto {
                        wan_gateways,
                        down_wan_marks,
                        bird_reachable: false,
                        bird_protocols: Vec::new(),
                        kea_leases: Vec::new(),
                        kea6_leases: Vec::new(),
                        recent_security_events,
                        dai_bindings_v4_count: dai_v4,
                        ndp_bindings_v6_count: ndp_v6,
                        xdp_active_gen,
                        xdp_attached_ifaces,
                        xdp_pass_packets: xdp_stats[0],
                        xdp_drop_v4_packets: xdp_stats[1],
                        xdp_drop_v6_packets: xdp_stats[2],
                        xdp_frag_pass_packets: xdp_stats[3],
                        tc_rtt_samples,
                        ips_nfq_active,
                        ips_nfq_queues,
                        dns_snoop_ips_count: st.dns_snoop_ips.len(),
                        nftrace_active: st.nftrace_active,
                        nftrace_filter: st.nftrace_filter.clone(),
                    },
                    st.boot_lockdown_active,
                    st.nftrace_active,
                    st.last_ir.is_some(),
                )
            };
            let (bird_reachable, bird_protocols, kea_leases, kea6_leases) =
                tokio::task::spawn_blocking(|| {
                    let bird_sock = std::env::var_os("FIREWALL_BIRD_SOCK")
                        .map(PathBuf::from)
                        .unwrap_or_else(|| PathBuf::from("/run/bird/bird.ctl"));
                    let (bird_ok, bird_lines) = if bird_sock.exists() {
                        match Bird2ControlClient::new(&bird_sock).show_protocols_all() {
                            Ok(reply) => (true, reply.lines.into_iter().take(128).collect()),
                            Err(_) => (false, Vec::new()),
                        }
                    } else {
                        (false, Vec::new())
                    };
                    let kea_sock = std::env::var_os("FIREWALL_KEA4_SOCK")
                        .map(PathBuf::from)
                        .unwrap_or_else(|| PathBuf::from("/run/kea/kea4-ctrl-socket"));
                    let leases = if kea_sock.exists() {
                        KeaControlClient::new(&kea_sock)
                            .list_leases4()
                            .unwrap_or_default()
                            .into_iter()
                            .take(256)
                            .collect()
                    } else {
                        Vec::new()
                    };
                    let kea6_sock = std::env::var_os("FIREWALL_KEA6_SOCK")
                        .map(PathBuf::from)
                        .unwrap_or_else(|| PathBuf::from("/run/kea/kea6-ctrl-socket"));
                    let leases6 = if kea6_sock.exists() {
                        KeaControlClient::new(&kea6_sock)
                            .list_leases6()
                            .unwrap_or_default()
                            .into_iter()
                            .take(256)
                            .collect()
                    } else {
                        Vec::new()
                    };
                    (bird_ok, bird_lines, leases, leases6)
                })
                .await
                .unwrap_or((false, Vec::new(), Vec::new(), Vec::new()));
            dto.bird_reachable = bird_reachable;
            dto.bird_protocols = bird_protocols;
            dto.kea_leases = kea_leases;
            dto.kea6_leases = kea6_leases;
            PrivilegedResponse::Ok {
                detail: "runtime status snapshot".to_owned(),
                ct_deleted: 0,
                boot_lockdown,
                nftrace_active,
                has_active_policy,
                diag_telemetry: None,
                conntrack_entries: None,
                ct_total_matched: None,
                runtime_status: Some(Box::new(dto)),
                nftrace_events: None,
                nftrace_filter: None,
                vpn_status: None,
                stage7_data: None,
            }
        }
        PrivilegedRequest::QueryConntrack { filter, limit } => {
            let cap = limit.clamp(1, 2000);
            let st = dp_state.lock().await;
            let nl_lock = Arc::clone(&st.netlink_lock);
            let res = tokio::task::spawn_blocking(
                move || -> Result<(usize, Vec<ConntrackEntrySummary>), PrivilegedError> {
                    let _guard = nl_lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let mut ct = CtNetlinkClient::open()?;
                    Ok(ct.query_entries(&filter, cap)?)
                },
            )
            .await;
            match res {
                Ok(Ok((total_matched, entries))) => PrivilegedResponse::Ok {
                    detail: format!(
                        "queried {} conntrack entries (total_matched={total_matched})",
                        entries.len()
                    ),
                    ct_deleted: 0,
                    boot_lockdown: st.boot_lockdown_active,
                    nftrace_active: st.nftrace_active,
                    has_active_policy: st.last_ir.is_some(),
                    diag_telemetry: None,
                    conntrack_entries: Some(entries),
                    ct_total_matched: Some(total_matched),
                    runtime_status: None,
                    nftrace_events: None,
                    nftrace_filter: None,
                    vpn_status: None,
                    stage7_data: None,
                },
                Ok(Err(e)) => PrivilegedResponse::Error {
                    message: e.to_string(),
                },
                Err(e) => PrivilegedResponse::Error {
                    message: format!("spawn_blocking error: {e}"),
                },
            }
        }
        PrivilegedRequest::KillConntrack { filter } => {
            if !filter.has_any_selector() {
                return PrivilegedResponse::Error {
                    message: "KillConntrack требует минимум один сужающий фильтр (ct_id/src_cidr/dst_cidr/l4_proto/src_port/dst_port/mark)"
                        .to_owned(),
                };
            }
            let st = dp_state.lock().await;
            let nl_lock = Arc::clone(&st.netlink_lock);
            let res = tokio::task::spawn_blocking(move || -> Result<usize, PrivilegedError> {
                let _guard = nl_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let mut ct = CtNetlinkClient::open()?;
                Ok(ct.delete_by_filter(&filter)?)
            })
            .await;
            match res {
                Ok(Ok(deleted)) => PrivilegedResponse::basic_ok(
                    format!("killed {deleted} conntrack sessions"),
                    deleted,
                    &st,
                ),
                Ok(Err(e)) => PrivilegedResponse::Error {
                    message: e.to_string(),
                },
                Err(e) => PrivilegedResponse::Error {
                    message: format!("spawn_blocking error: {e}"),
                },
            }
        }
        PrivilegedRequest::DrainNftraceEvents => {
            let st = dp_state.lock().await;
            let events: Vec<NftraceEvent> = {
                let mut q = st
                    .nftrace_events
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                q.drain(..).collect()
            };
            PrivilegedResponse::Ok {
                detail: format!("drained {} nftrace events", events.len()),
                ct_deleted: 0,
                boot_lockdown: st.boot_lockdown_active,
                nftrace_active: st.nftrace_active,
                has_active_policy: st.last_ir.is_some(),
                diag_telemetry: None,
                conntrack_entries: None,
                ct_total_matched: None,
                runtime_status: None,
                nftrace_events: Some(events),
                nftrace_filter: st.nftrace_filter.clone(),
                vpn_status: None,
                stage7_data: None,
            }
        }
        PrivilegedRequest::GetVpnRuntimeStatus => {
            let (wg_ifnames, nl_lock, boot_lockdown, nftrace_active, has_active_policy) = {
                let st = dp_state.lock().await;
                let ifnames: Vec<String> = st
                    .last_ir
                    .as_ref()
                    .map(|ir| {
                        ir.network
                            .ordered_interfaces
                            .iter()
                            .filter(|i| {
                                i.kind == firewall_config::InterfaceKind::Wireguard
                                    || i.wireguard.is_some()
                            })
                            .map(|i| i.name.clone())
                            .collect()
                    })
                    .unwrap_or_default();
                (
                    ifnames,
                    Arc::clone(&st.netlink_lock),
                    st.boot_lockdown_active,
                    st.nftrace_active,
                    st.last_ir.is_some(),
                )
            };
            let vpn_dto = tokio::task::spawn_blocking(move || {
                let mut wireguard = Vec::new();
                if !wg_ifnames.is_empty() {
                    let _guard = nl_lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Ok(mut genl) = GenlClient::open() {
                        for ifname in &wg_ifnames {
                            if let Ok(status) = genl.get_wireguard_device(ifname) {
                                wireguard.push(status);
                            }
                        }
                    }
                }
                let vici_sock = std::env::var_os("FIREWALL_VICI_SOCK")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("/run/charon.vici"));
                let (vici_reachable, ipsec_sas) = if vici_sock.exists() {
                    match StrongSwanViciClient::new(&vici_sock).list_sas() {
                        Ok(sas) => (true, sas),
                        Err(_) => (false, Vec::new()),
                    }
                } else {
                    (false, Vec::new())
                };
                VpnRuntimeStatusDto {
                    wireguard,
                    ipsec_sas,
                    vici_reachable,
                }
            })
            .await
            .unwrap_or_default();
            PrivilegedResponse::Ok {
                detail: format!(
                    "vpn runtime snapshot (wg={}, ipsec_sas={}, vici={})",
                    vpn_dto.wireguard.len(),
                    vpn_dto.ipsec_sas.len(),
                    vpn_dto.vici_reachable
                ),
                ct_deleted: 0,
                boot_lockdown,
                nftrace_active,
                has_active_policy,
                diag_telemetry: None,
                conntrack_entries: None,
                ct_total_matched: None,
                runtime_status: None,
                nftrace_events: None,
                nftrace_filter: None,
                vpn_status: Some(Box::new(vpn_dto)),
                stage7_data: None,
            }
        }
        PrivilegedRequest::GetRuleCounters { table_name } => {
            let (nl_lock, fallback_rule_ids, boot_lockdown, nftrace_active, has_active_policy) = {
                let st = dp_state.lock().await;
                let ids: Vec<String> = st
                    .last_ir
                    .as_ref()
                    .map(|ir| ir.rules.iter().map(|r| r.id.clone()).collect())
                    .unwrap_or_default();
                (
                    Arc::clone(&st.netlink_lock),
                    ids,
                    st.boot_lockdown_active,
                    st.nftrace_active,
                    st.last_ir.is_some(),
                )
            };
            let counters = tokio::task::spawn_blocking(move || {
                let _guard = nl_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match NftNetlinkClient::open()
                    .and_then(|mut c| c.dump_rule_counters(&table_name, NFPROTO_INET))
                {
                    Ok(list) => list,
                    Err(_) => fallback_rule_ids
                        .into_iter()
                        .map(|rule_id| RuleHitCounterDto {
                            rule_id,
                            kind: "acl".to_owned(),
                            packets: 0,
                            bytes: 0,
                        })
                        .collect(),
                }
            })
            .await
            .unwrap_or_default();
            PrivilegedResponse::Ok {
                detail: format!("dumped {} nft rule counters", counters.len()),
                ct_deleted: 0,
                boot_lockdown,
                nftrace_active,
                has_active_policy,
                diag_telemetry: None,
                conntrack_entries: None,
                ct_total_matched: None,
                runtime_status: None,
                nftrace_events: None,
                nftrace_filter: None,
                vpn_status: None,
                stage7_data: Some(Box::new(Stage7PrivilegedData::RuleCounters { counters })),
            }
        }
        PrivilegedRequest::GetNeighbors => {
            let (nl_lock, boot_lockdown, nftrace_active, has_active_policy) = {
                let st = dp_state.lock().await;
                (
                    Arc::clone(&st.netlink_lock),
                    st.boot_lockdown_active,
                    st.nftrace_active,
                    st.last_ir.is_some(),
                )
            };
            let neighbors = tokio::task::spawn_blocking(move || {
                let _guard = nl_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                RtNetlinkClient::open()
                    .and_then(|mut rt| rt.list_neighbors())
                    .unwrap_or_default()
            })
            .await
            .unwrap_or_default();
            PrivilegedResponse::Ok {
                detail: format!("dumped {} kernel neighbor/FDB entries", neighbors.len()),
                ct_deleted: 0,
                boot_lockdown,
                nftrace_active,
                has_active_policy,
                diag_telemetry: None,
                conntrack_entries: None,
                ct_total_matched: None,
                runtime_status: None,
                nftrace_events: None,
                nftrace_filter: None,
                vpn_status: None,
                stage7_data: Some(Box::new(Stage7PrivilegedData::Neighbors { neighbors })),
            }
        }
        PrivilegedRequest::DeleteDhcpLease { ip } => {
            let res = tokio::task::spawn_blocking(move || -> Result<(), String> {
                match ip {
                    IpAddr::V4(v4) => {
                        let kea_sock = std::env::var_os("FIREWALL_KEA4_SOCK")
                            .map(PathBuf::from)
                            .unwrap_or_else(|| PathBuf::from("/run/kea/kea4-ctrl-socket"));
                        if !kea_sock.exists() {
                            return Err("Kea DHCPv4 control socket is not active".to_owned());
                        }
                        KeaControlClient::new(&kea_sock)
                            .delete_lease4(v4)
                            .map_err(|e| e.to_string())
                    }
                    IpAddr::V6(v6) => {
                        let kea6_sock = std::env::var_os("FIREWALL_KEA6_SOCK")
                            .map(PathBuf::from)
                            .unwrap_or_else(|| PathBuf::from("/run/kea/kea6-ctrl-socket"));
                        if !kea6_sock.exists() {
                            return Err("Kea DHCPv6 control socket is not active".to_owned());
                        }
                        KeaControlClient::new(&kea6_sock)
                            .delete_lease6(v6)
                            .map_err(|e| e.to_string())
                    }
                }
            })
            .await;
            let st = dp_state.lock().await;
            match res {
                Ok(Ok(())) => {
                    PrivilegedResponse::basic_ok(format!("deleted DHCP lease {ip}"), 0, &st)
                }
                Ok(Err(e)) => PrivilegedResponse::Error { message: e },
                Err(e) => PrivilegedResponse::Error {
                    message: format!("spawn_blocking error: {e}"),
                },
            }
        }
        PrivilegedRequest::GetKernelRouting { table_filter } => {
            let (nl_lock, boot_lockdown, nftrace_active, has_active_policy) = {
                let st = dp_state.lock().await;
                (
                    Arc::clone(&st.netlink_lock),
                    st.boot_lockdown_active,
                    st.nftrace_active,
                    st.last_ir.is_some(),
                )
            };
            let (routes, rpdb_rules) = tokio::task::spawn_blocking(move || {
                let _guard = nl_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match RtNetlinkClient::open() {
                    Ok(mut rt) => (
                        rt.dump_routes(table_filter).unwrap_or_default(),
                        rt.dump_rpdb_rules().unwrap_or_default(),
                    ),
                    Err(_) => (Vec::new(), Vec::new()),
                }
            })
            .await
            .unwrap_or_default();
            PrivilegedResponse::Ok {
                detail: format!(
                    "dumped {} kernel routes and {} RPDB rules",
                    routes.len(),
                    rpdb_rules.len()
                ),
                ct_deleted: 0,
                boot_lockdown,
                nftrace_active,
                has_active_policy,
                diag_telemetry: None,
                conntrack_entries: None,
                ct_total_matched: None,
                runtime_status: None,
                nftrace_events: None,
                nftrace_filter: None,
                vpn_status: None,
                stage7_data: Some(Box::new(Stage7PrivilegedData::KernelRouting {
                    routes,
                    rpdb_rules,
                })),
            }
        }
        PrivilegedRequest::RunTraceroute {
            target_ip,
            target_label,
            max_hops,
            probes_per_hop,
            timeout_ms,
        } => {
            let (boot_lockdown, nftrace_active, has_active_policy) = {
                let st = dp_state.lock().await;
                (
                    st.boot_lockdown_active,
                    st.nftrace_active,
                    st.last_ir.is_some(),
                )
            };
            let label = if target_label.trim().is_empty() {
                target_ip.to_string()
            } else {
                target_label
            };
            let res = tokio::task::spawn_blocking(move || {
                traceroute_mtr_pinned_ip(target_ip, &label, max_hops, probes_per_hop, timeout_ms)
            })
            .await;
            match res {
                Ok(Ok(report)) => PrivilegedResponse::Ok {
                    detail: format!(
                        "traceroute to {} completed ({} hops, reached={})",
                        report.resolved_ip,
                        report.hops.len(),
                        report.reached
                    ),
                    ct_deleted: 0,
                    boot_lockdown,
                    nftrace_active,
                    has_active_policy,
                    diag_telemetry: None,
                    conntrack_entries: None,
                    ct_total_matched: None,
                    runtime_status: None,
                    nftrace_events: None,
                    nftrace_filter: None,
                    vpn_status: None,
                    stage7_data: Some(Box::new(Stage7PrivilegedData::Traceroute { report })),
                },
                Ok(Err(e)) => PrivilegedResponse::Error { message: e },
                Err(e) => PrivilegedResponse::Error {
                    message: format!("traceroute task error: {e}"),
                },
            }
        }
        PrivilegedRequest::QueryBirdLookingGlass { query } => {
            let (boot_lockdown, nftrace_active, has_active_policy) = {
                let st = dp_state.lock().await;
                (
                    st.boot_lockdown_active,
                    st.nftrace_active,
                    st.last_ir.is_some(),
                )
            };
            let cmd = match query.to_safe_bird_command() {
                Ok(c) => c,
                Err(e) => {
                    return PrivilegedResponse::Error {
                        message: e.to_string(),
                    };
                }
            };
            let cmd_clone = cmd.clone();
            let lg_res = tokio::task::spawn_blocking(move || {
                let bird_sock = std::env::var_os("FIREWALL_BIRD_SOCK")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("/run/bird/bird.ctl"));
                if !bird_sock.exists() {
                    return Stage7PrivilegedData::BirdLookingGlass {
                        available: false,
                        command: cmd_clone,
                        code: 0,
                        lines: Vec::new(),
                        detail:
                            "BIRD 2 control socket (/run/bird/bird.ctl) is not active on this node."
                                .to_owned(),
                    };
                }
                match Bird2ControlClient::new(&bird_sock).query_looking_glass(&query) {
                    Ok(reply) => {
                        let sanitized: Vec<String> = reply
                            .lines
                            .into_iter()
                            .take(512)
                            .map(|l| redact_text_secrets(&sanitize_ansi_and_control(&l)))
                            .collect();
                        Stage7PrivilegedData::BirdLookingGlass {
                            available: true,
                            command: cmd_clone,
                            code: reply.code,
                            lines: sanitized,
                            detail: "ok".to_owned(),
                        }
                    }
                    Err(e) => Stage7PrivilegedData::BirdLookingGlass {
                        available: false,
                        command: cmd_clone,
                        code: 0,
                        lines: Vec::new(),
                        detail: sanitize_ansi_and_control(&e.to_string()),
                    },
                }
            })
            .await
            .unwrap_or(Stage7PrivilegedData::BirdLookingGlass {
                available: false,
                command: cmd,
                code: 0,
                lines: Vec::new(),
                detail: "BIRD 2 task failed".to_owned(),
            });
            PrivilegedResponse::Ok {
                detail: "bird2 looking glass query completed".to_owned(),
                ct_deleted: 0,
                boot_lockdown,
                nftrace_active,
                has_active_policy,
                diag_telemetry: None,
                conntrack_entries: None,
                ct_total_matched: None,
                runtime_status: None,
                nftrace_events: None,
                nftrace_filter: None,
                vpn_status: None,
                stage7_data: Some(Box::new(lg_res)),
            }
        }
        PrivilegedRequest::EnablePwruTrace {
            ttl_secs,
            reason_filter,
        } => {
            let mut wd = watchdog.lock().await;
            match wd.enable_pwru(ttl_secs, reason_filter).await {
                Ok(actual) => {
                    let st = dp_state.lock().await;
                    PrivilegedResponse::basic_ok(
                        format!("pwru kfree_skb enabled for {actual}s"),
                        0,
                        &st,
                    )
                }
                Err(e) => PrivilegedResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        PrivilegedRequest::DisablePwruTrace => {
            let mut wd = watchdog.lock().await;
            wd.disable_pwru().await;
            let st = dp_state.lock().await;
            PrivilegedResponse::basic_ok("pwru kfree_skb disabled".to_owned(), 0, &st)
        }
        PrivilegedRequest::ReloadSshd => {
            let st = dp_state.lock().await;
            match reload_master_sshd_safe() {
                Ok(detail) => PrivilegedResponse::basic_ok(detail, 0, &st),
                Err(message) => PrivilegedResponse::Error { message },
            }
        }
    }
}

fn extract_floating_vips_from_ir(ir: &PolicyIr) -> Vec<(String, IpNet)> {
    ir.network
        .by_name
        .values()
        .flat_map(|iface| {
            iface
                .floating_vips
                .iter()
                .map(|vip| (iface.name.clone(), vip.address))
        })
        .collect()
}

fn load_optional_routing_secrets_broker() -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let dir = std::env::var_os("FIREWALL_SECRETS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall-secrets"));
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > 16 * 1024 {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Ok(raw) = std::fs::read_to_string(&path) {
            let val = raw.trim().to_owned();
            if !val.is_empty() {
                out.insert(format!("secret:{name}"), val.clone());
                out.insert(name.to_owned(), val);
            }
        }
    }
    out
}

/// Перегенерирует `/run/firewall-config/bird.conf` с актуальным флагом `ha_standby`
/// (BGP `prepend` / `graceful_shutdown` и OSPF `stub router yes`) и применяет его в `BIRD 2` через two-phase UDS.
pub fn reload_bird_with_ha_role(last_ir: Option<&PolicyIr>, ha_standby: bool) {
    let bird_sock = std::env::var_os("FIREWALL_BIRD_SOCK")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/bird/bird.ctl"));
    let bird_conf = std::env::var_os("FIREWALL_BIRD_CONF")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall-config/bird.conf"));

    if let Some(ir) = last_ir
        && ir.dynamic_routing.is_some()
    {
        let secrets = load_optional_routing_secrets_broker();
        if let Ok(rendered) = render_bird2_config(ir, ha_standby, &secrets)
            && let Some(parent) = bird_conf.parent()
        {
            let _ = std::fs::create_dir_all(parent);
            let tmp = bird_conf.with_extension("conf.tmp");
            let safe = [&tmp, &bird_conf].iter().all(|p| {
                std::fs::symlink_metadata(p).map_or(true, |m| !m.file_type().is_symlink())
            });
            if safe {
                use std::io::Write as _;
                use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
                if let Ok(mut f) = std::fs::OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .mode(0o644)
                    .open(&tmp)
                {
                    let _ = f.set_permissions(std::fs::Permissions::from_mode(0o644));
                    if f.write_all(rendered.as_bytes()).is_ok() {
                        drop(f);
                        let _ = std::fs::rename(&tmp, &bird_conf);
                    }
                }
            }
        }
    }

    if bird_sock.exists() && bird_conf.exists() {
        let _ = Bird2ControlClient::new(&bird_sock).configure_two_phase(&bird_conf);
    }
}

/// Проверяет по сгенерированному `/run/firewall/sshd/sshd_config`, отключён ли SSH-портал (`DenyUsers *`).
fn is_sshd_disabled_in_runtime_config() -> bool {
    let dir = std::env::var_os("FW_SSHD_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall/sshd"));
    let cfg_path = dir.join("sshd_config");
    let Ok(meta) = std::fs::symlink_metadata(&cfg_path) else {
        return false;
    };
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        return false;
    }
    std::fs::read_to_string(&cfg_path)
        .map(|s| s.lines().any(|l| l.trim() == "DenyUsers *"))
        .unwrap_or(false)
}

/// Безопасная (TOCTOU-free, Zero-Shell, без `unsafe`) синхронизация демона `sshd` через `pidfd_open` +
/// повторную проверку `/proc/<pid>` + `pidfd_send_signal`:
/// - при активном SSH отправляет `SIGHUP` мастер-процессу `sshd` (`comm == "sshd"`, `Uid: 0`, `PPid: 1`);
/// - при `SshMode::Disabled` (`DenyUsers *`) отправляет `SIGTERM` мастер-процессу `sshd` И немедленно
///   завершает все активные SSH-сессии (`sshd` / `sshd-session` / `sshd-auth` от `_fwcli` или дочерние master `sshd`)!
fn reload_master_sshd_safe() -> Result<String, String> {
    use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};

    let ssh_disabled = is_sshd_disabled_in_runtime_config();
    let entries = std::fs::read_dir("/proc")
        .map_err(|e| format!("не удалось прочитать /proc для ReloadSshd: {e}"))?;
    let mut signaled_masters = 0usize;
    let mut master_pids = Vec::new();

    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(pid_str) = fname.to_str() else {
            continue;
        };
        let Ok(raw_pid) = pid_str.parse::<i32>() else {
            continue;
        };
        if raw_pid <= 1 {
            continue;
        }
        let proc_dir = entry.path();
        if !is_master_sshd_proc(&proc_dir) {
            continue;
        }
        let Some(pid) = Pid::from_raw(raw_pid) else {
            continue;
        };
        let Ok(pidfd) = pidfd_open(pid, PidfdFlags::empty()) else {
            continue;
        };
        // Повторно проверяем /proc/<pid> ПОСЛЕ pidfd_open, полностью исключая PID-reuse TOCTOU!
        if !is_master_sshd_proc(&proc_dir) {
            continue;
        }
        master_pids.push(raw_pid);
        let sig = if ssh_disabled {
            Signal::TERM
        } else {
            Signal::HUP
        };
        pidfd_send_signal(&pidfd, sig)
            .map_err(|e| format!("pidfd_send_signal({sig:?}, sshd pid={raw_pid}): {e}"))?;
        signaled_masters += 1;
    }

    if ssh_disabled {
        let fwcli_uid = resolve_single_uid("_fwcli", 943);
        let mut terminated_sessions = 0usize;
        if let Ok(sess_entries) = std::fs::read_dir("/proc") {
            for entry in sess_entries.flatten() {
                let fname = entry.file_name();
                let Some(pid_str) = fname.to_str() else {
                    continue;
                };
                let Ok(raw_pid) = pid_str.parse::<i32>() else {
                    continue;
                };
                if raw_pid <= 1 || master_pids.contains(&raw_pid) {
                    continue;
                }
                let proc_dir = entry.path();
                if !is_sshd_session_proc(&proc_dir, fwcli_uid, &master_pids) {
                    continue;
                }
                let Some(pid) = Pid::from_raw(raw_pid) else {
                    continue;
                };
                let Ok(pidfd) = pidfd_open(pid, PidfdFlags::empty()) else {
                    continue;
                };
                if !is_sshd_session_proc(&proc_dir, fwcli_uid, &master_pids) {
                    continue;
                }
                if pidfd_send_signal(&pidfd, Signal::TERM).is_ok() {
                    terminated_sessions += 1;
                }
            }
        }
        return Ok(format!(
            "sshd disabled: stopped_masters={signaled_masters}, terminated_sessions={terminated_sessions}"
        ));
    }

    if signaled_masters == 0 {
        Ok("sshd master process not running (noop)".to_owned())
    } else {
        Ok(format!(
            "sshd master reloaded via pidfd SIGHUP (count={signaled_masters})"
        ))
    }
}

fn is_sshd_session_proc(proc_dir: &Path, fwcli_uid: u32, master_pids: &[i32]) -> bool {
    let Ok(comm) = std::fs::read_to_string(proc_dir.join("comm")) else {
        return false;
    };
    if !matches!(comm.trim(), "sshd" | "sshd-session" | "sshd-auth") {
        return false;
    }
    let Ok(status) = std::fs::read_to_string(proc_dir.join("status")) else {
        return false;
    };
    let fwcli_str = fwcli_uid.to_string();
    let mut matches_fwcli_uid = false;
    let mut matches_master_ppid = false;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            if rest.split_whitespace().any(|tok| tok == fwcli_str) && fwcli_uid != 0 {
                matches_fwcli_uid = true;
            }
        } else if let Some(rest) = line.strip_prefix("PPid:")
            && let Ok(ppid) = rest.trim().parse::<i32>()
            && master_pids.contains(&ppid)
        {
            matches_master_ppid = true;
        }
    }
    matches_fwcli_uid || matches_master_ppid
}

fn is_master_sshd_proc(proc_dir: &Path) -> bool {
    let Ok(comm) = std::fs::read_to_string(proc_dir.join("comm")) else {
        return false;
    };
    if comm.trim() != "sshd" {
        return false;
    }
    let Ok(status) = std::fs::read_to_string(proc_dir.join("status")) else {
        return false;
    };
    let mut uid_root = false;
    let mut ppid_init = false;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut parts = rest.split_whitespace();
            if parts.next() == Some("0") && parts.next() == Some("0") {
                uid_root = true;
            }
        } else if let Some(rest) = line.strip_prefix("PPid:")
            && rest.trim() == "1"
        {
            ppid_init = true;
        }
    }
    uid_root && ppid_init
}

fn format_dev_maj_min(dev: u64) -> String {
    format!("{}:{}", rustix::fs::major(dev), rustix::fs::minor(dev))
}

fn collect_block_slaves(maj_min: &str) -> Vec<String> {
    let mut out = Vec::new();
    let slaves_dir = PathBuf::from(format!("/sys/dev/block/{maj_min}/slaves"));
    let Ok(entries) = std::fs::read_dir(slaves_dir) else {
        return out;
    };
    for entry in entries.flatten() {
        if let Ok(raw) = std::fs::read_to_string(entry.path().join("dev")) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_owned());
            }
        }
    }
    out
}

fn validate_block_device_is_var_partition(p: &Path, rdev: u64) -> Result<(), String> {
    let target_mm = format_dev_maj_min(rdev);
    let sys_block = PathBuf::from(format!("/sys/dev/block/{target_mm}"));

    // 1. Запрещаем целые диски (например /dev/nvme0n1, /dev/sda): обязан существовать узел partition!
    if !sys_block.join("partition").exists() {
        return Err(format!(
            "crypto-shred запрещён для целого диска или не-раздела {} ({target_mm})",
            p.display()
        ));
    }

    // 2. Запрещаем корневую ФС `/`, `/efi` и `/boot`, а также их underlying slaves
    let mut protected_devs: Vec<String> = Vec::new();
    let mut root_dev: Option<u64> = None;
    for sys_mount in ["/", "/efi", "/boot"] {
        if let Ok(m) = std::fs::metadata(sys_mount) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                let d = m.dev();
                if sys_mount == "/" {
                    root_dev = Some(d);
                }
                let mm = format_dev_maj_min(d);
                protected_devs.push(mm.clone());
                protected_devs.extend(collect_block_slaves(&mm));
            }
        }
    }
    if protected_devs.iter().any(|d| d == &target_mm) {
        return Err(format!(
            "crypto-shred запрещён для системного раздела '/', '/efi' или '/boot' ({}, {target_mm})",
            p.display()
        ));
    }

    // 3. Требуем положительную привязку к разделу `/var` (через slaves активного mount `/var` либо GPT PARTNAME=var)
    let mut bound_to_var = false;
    if let Ok(var_meta) = std::fs::metadata("/var") {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let var_dev = var_meta.dev();
            if root_dev != Some(var_dev) {
                let var_mm = format_dev_maj_min(var_dev);
                if var_mm == target_mm
                    || collect_block_slaves(&var_mm)
                        .iter()
                        .any(|s| s == &target_mm)
                {
                    bound_to_var = true;
                }
            }
        }
    }
    if !bound_to_var && let Ok(uevent) = std::fs::read_to_string(sys_block.join("uevent")) {
        let mut is_part = false;
        let mut partname_is_var = false;
        for line in uevent.lines() {
            if line.trim() == "DEVTYPE=partition" {
                is_part = true;
            } else if let Some(pn) = line.trim().strip_prefix("PARTNAME=") {
                let lower = pn.to_ascii_lowercase();
                if lower == "var" || lower == "firewall-var" {
                    partname_is_var = true;
                }
            }
        }
        if is_part && partname_is_var {
            bound_to_var = true;
        }
    }

    if !bound_to_var {
        return Err(format!(
            "crypto-shred отклонён: блочное устройство {} ({target_mm}) не привязано к разделу /var",
            p.display()
        ));
    }
    Ok(())
}

pub(crate) fn validate_luks2_shred_path(p: &Path) -> Result<(), String> {
    if !p.is_absolute()
        || p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("luks2_header_path обязан быть абсолютным путём без '..'".to_owned());
    }
    let meta = std::fs::symlink_metadata(p)
        .map_err(|e| format!("не удалось проверить цель LUKS2 shred {}: {e}", p.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("запрещён crypto-shred по симлинку {}", p.display()));
    }
    #[cfg(unix)]
    let is_block = {
        use std::os::unix::fs::FileTypeExt as _;
        meta.file_type().is_block_device()
    };
    #[cfg(not(unix))]
    let is_block = false;

    if p.starts_with("/dev/") && is_block {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            validate_block_device_is_var_partition(p, meta.rdev())?;
        }
        return Ok(());
    }
    #[cfg(feature = "appliance-release")]
    {
        Err(format!(
            "в appliance-release crypto-shred разрешён строго для блочного раздела /var в /dev/* (получено {})",
            p.display()
        ))
    }
    #[cfg(not(feature = "appliance-release"))]
    {
        let allowed_test_dir = p.starts_with("/tmp/") || p.starts_with("/var/lib/firewall/");
        if allowed_test_dir && meta.file_type().is_file() {
            Ok(())
        } else {
            Err(format!(
                "недопустимая цель LUKS2 crypto-shred {}: разрешены блочные разделы /var в /dev/* (или тестовые файлы в /tmp и /var/lib/firewall)",
                p.display()
            ))
        }
    }
}

fn socket_dev_ino(path: &str) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.dev(), meta.ino()))
}

/// Определяет, находится ли узел в режиме `HA Standby` / `FencedStandby`, чтобы при реконсиляции
/// сети не поднимать плавающие `floating_vips` (защита от L2/ARP split-brain при cold-boot и runtime).
fn detect_ha_standby_state(ir: &PolicyIr, explicit_standby: bool) -> bool {
    if explicit_standby {
        return true;
    }
    if !(ir.ha_enabled || ir.ha.enabled) {
        return false;
    }
    if let Ok(raw) = std::fs::read_to_string("/run/firewall-ha/status.json")
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
    {
        return matches!(
            val.get("state").and_then(serde_json::Value::as_str),
            Some("standby" | "fenced_standby" | "Standby" | "FencedStandby")
        );
    }
    // Резервная проверка на cold-boot до первого тика `firewall-ha`:
    // проверяем `FIREWALL_HA_INITIAL_ACTIVE` и `/run/firewall-config/ha-config.json`.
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
