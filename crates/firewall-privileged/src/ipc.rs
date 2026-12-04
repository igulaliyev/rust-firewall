//! Безопасный Unix Domain Socket RPC с обязательной проверкой `SO_PEERCRED` (`rustix`),
//! ограниченным размером кадров (`<= 8 МиБ`), таймаутом I/O (`15 с`), лимитом подключений (`32`)
//! и строгой сериализацией всех Netlink / sysctl транзакций.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use firewall_netlink::{
    ConntrackEntrySummary, CtNetlinkClient, NftCompileEnv, NftNetlinkClient, NftraceFilter,
    RtNetlinkClient, WgDeviceNetlinkSpec, build_bootstrap_lockdown_table, compile_arp_table,
    compile_bridge_table, compile_policy_to_nft,
};
use firewall_telemetry::sd_notify;
use ipnet::IpNet;
use policy_ir::{CtRuleLabel, PolicyIr};
use rustix::net::sockopt::socket_peercred;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, Semaphore};

use crate::error::PrivilegedError;
use crate::p1_ops::{
    exec_apply_tc_and_rpdb, exec_configure_wireguard, exec_flush_conntrack_by_cidrs,
    exec_flush_conntrack_by_mark, exec_open_nfqueue_sockets, exec_promote_ha_node,
};
use crate::p2_ops::{XdpLoadedState, check_br_netfilter_disabled, exec_apply_p2_bridge_and_vrf};
use crate::sysctl::{
    apply_sysctl_plan, plan_boot_lockdown, plan_policy_sysctls, read_total_ram_mb,
};
use crate::trace_watchdog::{SharedDataplaneState, TraceWatchdog};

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
}

fn default_table_name() -> String {
    "firewall".to_owned()
}

const fn default_true() -> bool {
    true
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
    },
    Error {
        message: String,
    },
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
    pub proc_sys_root: PathBuf,
}

/// Запускает сервер брокера `firewall-privileged` (принимает ограниченный построчный JSON по UDS).
pub async fn run_broker_server(cfg: BrokerConfig) -> Result<(), PrivilegedError> {
    if let Some(parent) = cfg.socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(&cfg.socket_path) {
        if meta.file_type().is_symlink() {
            return Err(PrivilegedError::InvalidRequest(format!(
                "запрещено связывать UDS поверх симлинка {}",
                cfg.socket_path.display()
            )));
        }
        let _ = std::fs::remove_file(&cfg.socket_path);
    }

    let listener = UnixListener::bind(&cfg.socket_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&cfg.socket_path, std::fs::Permissions::from_mode(0o660))?;
    }

    // Уведомляем systemd о готовности сокета (Type=notify)
    let _ = sd_notify("READY=1");

    let dp_state = Arc::new(Mutex::new(SharedDataplaneState::default()));
    let watchdog = Arc::new(Mutex::new(TraceWatchdog::new(Arc::clone(&dp_state))));
    let proc_root = Arc::new(cfg.proc_sys_root);
    let allowed_uids = Arc::new(cfg.allowed_uids);
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_IPC_CONNS));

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
            let _ = handle_client(stream, &uids_clone, dp_clone, wd_clone, root_clone).await;
        });
    }
}

async fn handle_client(
    stream: UnixStream,
    allowed_uids: &[u32],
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
                process_request_for_peer(
                    req,
                    Some(peer_uid),
                    &dp_state,
                    &watchdog,
                    &proc_sys_root,
                    allowed_uids,
                )
                .await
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
    _allowed_uids: &[u32],
) -> PrivilegedResponse {
    if let Some(uid) = peer_uid {
        let fwha_uid = resolve_single_uid("_fwha", 946);
        let fwagent_uid = resolve_single_uid("_fwagent", 940);
        if uid == fwha_uid && fwha_uid != 0 && fwha_uid != fwagent_uid {
            let allowed_for_ha = matches!(
                req,
                PrivilegedRequest::Ping
                    | PrivilegedRequest::GetStatus
                    | PrivilegedRequest::PromoteHaNode { .. }
            );
            if !allowed_for_ha {
                return PrivilegedResponse::Error {
                    message:
                        "403 Forbidden: UID _fwha ограничен операциями Ping/GetStatus/PromoteHaNode"
                            .to_owned(),
                };
            }
        }
    }
    match req {
        PrivilegedRequest::Ping => {
            let st = dp_state.lock().await;
            PrivilegedResponse::Ok {
                detail: "pong".to_owned(),
                ct_deleted: 0,
                boot_lockdown: st.boot_lockdown_active,
                nftrace_active: st.nftrace_active,
                has_active_policy: st.last_ir.is_some(),
            }
        }
        PrivilegedRequest::GetStatus => {
            let st = dp_state.lock().await;
            PrivilegedResponse::Ok {
                detail: format!(
                    "table={} lockdown={} nftrace={} active_policy={}",
                    st.table_name,
                    st.boot_lockdown_active,
                    st.nftrace_active,
                    st.last_ir.is_some()
                ),
                ct_deleted: 0,
                boot_lockdown: st.boot_lockdown_active,
                nftrace_active: st.nftrace_active,
                has_active_policy: st.last_ir.is_some(),
            }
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
                    PrivilegedResponse::Ok {
                        detail: format!(
                            "boot lockdown applied ({n} sysctls + fail-closed DROP table)"
                        ),
                        ct_deleted: 0,
                        boot_lockdown: true,
                        nftrace_active: st.nftrace_active,
                        has_active_policy: st.last_ir.is_some(),
                    }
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
            let ir_for_sys = ir.clone();
            let root_owned = proc_sys_root.to_path_buf();
            // Строгий порядок под удержанным dp_state lock:
            // shadow_dry_run(inet + arp + bridge) -> apply_atomic(inet + arp + bridge) -> rt.reconcile -> sysctl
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
                }
                if reconcile_routes {
                    let mut rt = RtNetlinkClient::open().map_err(|e| format!("rt open: {e}"))?;
                    rt.reconcile(&ir_for_sys.network)
                        .map_err(|e| format!("rt reconcile: {e}"))?;
                    if !ir_for_sys.bridge_profiles.is_empty() {
                        rt.reconcile_bridge_profiles(&ir_for_sys.bridge_profiles, false)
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
                    st.last_ir = Some(*ir);
                    st.last_env = Some(*env);
                    st.table_name = table_name;
                    st.boot_lockdown_active = false;
                    PrivilegedResponse::Ok {
                        detail: "dataplane updated atomically (inet + arp + routes + sysctl)"
                            .to_owned(),
                        ct_deleted: 0,
                        boot_lockdown: false,
                        nftrace_active: st.nftrace_active,
                        has_active_policy: true,
                    }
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
                    PrivilegedResponse::Ok {
                        detail: "revocation enforced in @revoked_rule_gens + ctnetlink".to_owned(),
                        ct_deleted: deleted,
                        boot_lockdown: st.boot_lockdown_active,
                        nftrace_active: st.nftrace_active,
                        has_active_policy: st.last_ir.is_some(),
                    }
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
                Ok(Ok(deleted)) => PrivilegedResponse::Ok {
                    detail: "conntrack flushed by labels".to_owned(),
                    ct_deleted: deleted,
                    boot_lockdown: st.boot_lockdown_active,
                    nftrace_active: st.nftrace_active,
                    has_active_policy: st.last_ir.is_some(),
                },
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
                    PrivilegedResponse::Ok {
                        detail: format!("nftrace enabled for {actual}s"),
                        ct_deleted: 0,
                        boot_lockdown: st.boot_lockdown_active,
                        nftrace_active: true,
                        has_active_policy: st.last_ir.is_some(),
                    }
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
                    PrivilegedResponse::Ok {
                        detail: "nftrace disabled".to_owned(),
                        ct_deleted: 0,
                        boot_lockdown: st.boot_lockdown_active,
                        nftrace_active: false,
                        has_active_policy: st.last_ir.is_some(),
                    }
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
                    Ok(Ok(())) => PrivilegedResponse::Ok {
                        detail: format!("LUKS2 header area securely wiped ({raw_path})"),
                        ct_deleted: 0,
                        boot_lockdown: st.boot_lockdown_active,
                        nftrace_active: st.nftrace_active,
                        has_active_policy: st.last_ir.is_some(),
                    },
                    Ok(Err(e)) => PrivilegedResponse::Error { message: e },
                    Err(e) => PrivilegedResponse::Error {
                        message: format!("spawn_blocking error: {e}"),
                    },
                }
            } else {
                PrivilegedResponse::Ok {
                    detail: "no LUKS2 header path specified; broker shred noop".to_owned(),
                    ct_deleted: 0,
                    boot_lockdown: st.boot_lockdown_active,
                    nftrace_active: st.nftrace_active,
                    has_active_policy: st.last_ir.is_some(),
                }
            }
        }
        PrivilegedRequest::OpenNfqueueSockets {
            queue_ids,
            copy_range,
            queue_maxlen,
            handoff_socket,
        } => {
            let st = dp_state.lock().await;
            let nl_lock = Arc::clone(&st.netlink_lock);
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
            let res = tokio::task::spawn_blocking(move || -> Result<usize, PrivilegedError> {
                let _guard = nl_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                exec_open_nfqueue_sockets(
                    &queue_ids,
                    copy_range,
                    queue_maxlen,
                    &handoff_socket,
                    &l7_allowed,
                )
            })
            .await;
            match res {
                Ok(Ok(count)) => PrivilegedResponse::Ok {
                    detail: format!("handed off {count} NFQUEUE sockets via SCM_RIGHTS"),
                    ct_deleted: 0,
                    boot_lockdown: st.boot_lockdown_active,
                    nftrace_active: st.nftrace_active,
                    has_active_policy: st.last_ir.is_some(),
                },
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
                Ok(Ok(())) => PrivilegedResponse::Ok {
                    detail: "wireguard device configured via NETLINK_GENERIC".to_owned(),
                    ct_deleted: 0,
                    boot_lockdown: st.boot_lockdown_active,
                    nftrace_active: st.nftrace_active,
                    has_active_policy: st.last_ir.is_some(),
                },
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
            let res =
                tokio::task::spawn_blocking(move || -> Result<(usize, usize), PrivilegedError> {
                    let _guard = nl_lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    exec_apply_tc_and_rpdb(&ir, &iface_indices)
                })
                .await;
            match res {
                Ok(Ok((rpdb_n, tc_n))) => PrivilegedResponse::Ok {
                    detail: format!("applied {rpdb_n} RPDB rules and {tc_n} TC filters"),
                    ct_deleted: 0,
                    boot_lockdown: st.boot_lockdown_active,
                    nftrace_active: st.nftrace_active,
                    has_active_policy: st.last_ir.is_some(),
                },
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
                Ok(Ok(deleted)) => PrivilegedResponse::Ok {
                    detail: "conntrack flushed by mark mask".to_owned(),
                    ct_deleted: deleted,
                    boot_lockdown: st.boot_lockdown_active,
                    nftrace_active: st.nftrace_active,
                    has_active_policy: st.last_ir.is_some(),
                },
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
                Ok(Ok(deleted)) => PrivilegedResponse::Ok {
                    detail: "conntrack flushed by CIDR list".to_owned(),
                    ct_deleted: deleted,
                    boot_lockdown: st.boot_lockdown_active,
                    nftrace_active: st.nftrace_active,
                    has_active_policy: st.last_ir.is_some(),
                },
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
            revoked_cidrs,
            quarantine_cidrs,
            revoked_labels,
            floating_vips,
        } => {
            let st = dp_state.lock().await;
            let nl_lock = Arc::clone(&st.netlink_lock);
            let res = tokio::task::spawn_blocking(move || {
                let _guard = nl_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                exec_promote_ha_node(
                    &entries,
                    &revoked_cidrs,
                    &quarantine_cidrs,
                    &revoked_labels,
                    &floating_vips,
                )
            })
            .await;
            match res {
                Ok(Ok((injected, rep))) => PrivilegedResponse::Ok {
                    detail: format!(
                        "HA promoted: injected={injected} dropped_revoked={} dropped_quarantined={} cleared_bypass={}",
                        rep.dropped_revoked, rep.dropped_quarantined, rep.cleared_bypass_for_dpi
                    ),
                    ct_deleted: rep.dropped_revoked + rep.dropped_quarantined,
                    boot_lockdown: st.boot_lockdown_active,
                    nftrace_active: st.nftrace_active,
                    has_active_policy: st.last_ir.is_some(),
                },
                Ok(Err(e)) => PrivilegedResponse::Error {
                    message: e.to_string(),
                },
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
            let st = dp_state.lock().await;
            let nl_lock = Arc::clone(&st.netlink_lock);
            let root_owned = proc_sys_root.to_path_buf();
            let res = tokio::task::spawn_blocking(move || {
                let _guard = nl_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                exec_apply_p2_bridge_and_vrf(&ir, &table_name, ha_standby, &root_owned)
            })
            .await;
            match res {
                Ok(Ok(detail)) => PrivilegedResponse::Ok {
                    detail,
                    ct_deleted: 0,
                    boot_lockdown: st.boot_lockdown_active,
                    nftrace_active: st.nftrace_active,
                    has_active_policy: st.last_ir.is_some(),
                },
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
                Ok(Ok(staged_gen)) => PrivilegedResponse::Ok {
                    detail: format!("xdp_staged_gen={staged_gen}"),
                    ct_deleted: 0,
                    boot_lockdown: st.boot_lockdown_active,
                    nftrace_active: st.nftrace_active,
                    has_active_policy: st.last_ir.is_some(),
                },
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
                Ok(Ok(active_gen)) => PrivilegedResponse::Ok {
                    detail: format!("xdp_active_gen={active_gen}"),
                    ct_deleted: 0,
                    boot_lockdown: st.boot_lockdown_active,
                    nftrace_active: st.nftrace_active,
                    has_active_policy: st.last_ir.is_some(),
                },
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
                Ok(Ok(())) => PrivilegedResponse::Ok {
                    detail: format!("xdp attached to ifindex={ifindex} driver_mode={driver_mode}"),
                    ct_deleted: 0,
                    boot_lockdown: st.boot_lockdown_active,
                    nftrace_active: st.nftrace_active,
                    has_active_policy: st.last_ir.is_some(),
                },
                Ok(Err(e)) => PrivilegedResponse::Error {
                    message: e.to_string(),
                },
                Err(e) => PrivilegedResponse::Error {
                    message: format!("spawn_blocking error: {e}"),
                },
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
                    PrivilegedResponse::Ok {
                        detail: format!("pwru kfree_skb enabled for {actual}s"),
                        ct_deleted: 0,
                        boot_lockdown: st.boot_lockdown_active,
                        nftrace_active: st.nftrace_active,
                        has_active_policy: st.last_ir.is_some(),
                    }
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
            PrivilegedResponse::Ok {
                detail: "pwru kfree_skb disabled".to_owned(),
                ct_deleted: 0,
                boot_lockdown: st.boot_lockdown_active,
                nftrace_active: st.nftrace_active,
                has_active_policy: st.last_ir.is_some(),
            }
        }
    }
}

fn validate_luks2_shred_path(p: &Path) -> Result<(), String> {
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
        return Ok(());
    }
    #[cfg(feature = "appliance-release")]
    {
        Err(format!(
            "в appliance-release crypto-shred разрешён строго для блочного устройства /dev/* (получено {})",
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
                "недопустимая цель LUKS2 crypto-shred {}: разрешены блочные устройства /dev/* (или тестовые файлы в /tmp и /var/lib/firewall)",
                p.display()
            ))
        }
    }
}
