//! Безопасный Unix Domain Socket RPC с обязательной проверкой `SO_PEERCRED` (`rustix`).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use firewall_netlink::{
    CtNetlinkClient, NftCompileEnv, NftNetlinkClient, RtNetlinkClient, compile_policy_to_nft,
};
use policy_ir::{CtRuleLabel, PolicyIr};
use rustix::net::sockopt::socket_peercred;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;

use crate::error::PrivilegedError;
use crate::sysctl::{
    apply_sysctl_plan, plan_boot_lockdown, plan_policy_sysctls, read_total_ram_mb,
};
use crate::trace_watchdog::{SharedDataplaneState, TraceWatchdog};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PrivilegedRequest {
    Ping,
    SetBootLockdown,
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
    EnableNftrace {
        ttl_secs: u64,
    },
    DisableNftrace,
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
    },
    Error {
        message: String,
    },
}

/// Проверяет UID клиента на сокете `UnixStream` через `SO_PEERCRED` (100% без `unsafe`).
pub fn verify_peer_uid(stream: &UnixStream, expected_uid: u32) -> Result<u32, PrivilegedError> {
    let ucred = socket_peercred(stream).map_err(std::io::Error::from)?;
    let uid = ucred.uid.as_raw();
    if uid != expected_uid {
        return Err(PrivilegedError::UnauthorizedPeer {
            uid,
            expected: expected_uid,
        });
    }
    Ok(uid)
}

pub struct BrokerConfig {
    pub socket_path: PathBuf,
    pub allowed_uid: u32,
    pub proc_sys_root: PathBuf,
}

/// Запускает сервер брокера `firewall-privileged` (принимает построчный JSON по UDS).
pub async fn run_broker_server(cfg: BrokerConfig) -> Result<(), PrivilegedError> {
    if cfg.socket_path.exists() {
        let _ = std::fs::remove_file(&cfg.socket_path);
    }
    if let Some(parent) = cfg.socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let listener = UnixListener::bind(&cfg.socket_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(&cfg.socket_path, std::fs::Permissions::from_mode(0o660));
    }

    let dp_state = Arc::new(Mutex::new(SharedDataplaneState::default()));
    let watchdog = Arc::new(Mutex::new(TraceWatchdog::new(Arc::clone(&dp_state))));
    let proc_root = Arc::new(cfg.proc_sys_root);

    loop {
        let (stream, _) = listener.accept().await?;
        let allowed_uid = cfg.allowed_uid;
        let dp_clone = Arc::clone(&dp_state);
        let wd_clone = Arc::clone(&watchdog);
        let root_clone = Arc::clone(&proc_root);

        tokio::spawn(async move {
            let _ = handle_client(stream, allowed_uid, dp_clone, wd_clone, root_clone).await;
        });
    }
}

async fn handle_client(
    stream: UnixStream,
    allowed_uid: u32,
    dp_state: Arc<Mutex<SharedDataplaneState>>,
    watchdog: Arc<Mutex<TraceWatchdog>>,
    proc_sys_root: Arc<PathBuf>,
) -> Result<(), PrivilegedError> {
    verify_peer_uid(&stream, allowed_uid)?;
    let (rd, mut wr) = stream.into_split();
    let mut reader = BufReader::new(rd);
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<PrivilegedRequest>(trimmed) {
            Ok(req) => process_request(req, &dp_state, &watchdog, &proc_sys_root).await,
            Err(e) => PrivilegedResponse::Error {
                message: format!("ошибка разбора RPC JSON: {e}"),
            },
        };
        let mut out = serde_json::to_string(&resp)
            .unwrap_or_else(|e| format!("{{\"status\":\"error\",\"message\":\"{e}\"}}"));
        out.push('\n');
        wr.write_all(out.as_bytes()).await?;
        wr.flush().await?;
    }

    Ok(())
}

pub async fn process_request(
    req: PrivilegedRequest,
    dp_state: &Arc<Mutex<SharedDataplaneState>>,
    watchdog: &Arc<Mutex<TraceWatchdog>>,
    proc_sys_root: &Path,
) -> PrivilegedResponse {
    match req {
        PrivilegedRequest::Ping => PrivilegedResponse::Ok {
            detail: "pong".to_owned(),
            ct_deleted: 0,
        },
        PrivilegedRequest::SetBootLockdown => {
            let plan = plan_boot_lockdown();
            match apply_sysctl_plan(proc_sys_root, &plan, false) {
                Ok(n) => PrivilegedResponse::Ok {
                    detail: format!("boot lockdown applied ({n} sysctls)"),
                    ct_deleted: 0,
                },
                Err(e) => PrivilegedResponse::Error {
                    message: e.to_string(),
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
            let trace_on = dp_state.lock().await.nftrace_active;
            env.enable_nftrace = env.enable_nftrace || trace_on;

            let compiled = match compile_policy_to_nft(&ir, &env, &table_name) {
                Ok(c) => c,
                Err(e) => {
                    return PrivilegedResponse::Error {
                        message: e.to_string(),
                    };
                }
            };

            let ir_for_sys = ir.clone();
            let root_owned = proc_sys_root.to_path_buf();
            let dp_res = tokio::task::spawn_blocking(move || -> Result<(), String> {
                if reconcile_routes {
                    let mut rt = RtNetlinkClient::open().map_err(|e| format!("rt open: {e}"))?;
                    rt.reconcile(&ir_for_sys.network)
                        .map_err(|e| format!("rt reconcile: {e}"))?;
                }
                let mut nft = NftNetlinkClient::open().map_err(|e| format!("nft open: {e}"))?;
                nft.shadow_dry_run(&compiled)
                    .map_err(|e| format!("nft shadow_dry_run: {e}"))?;
                nft.apply_atomic(&compiled)
                    .map_err(|e| format!("nft apply_atomic: {e}"))?;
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
                    let mut st = dp_state.lock().await;
                    st.last_ir = Some(*ir);
                    st.last_env = Some(*env);
                    st.table_name = table_name;
                    PrivilegedResponse::Ok {
                        detail: "dataplane updated atomically".to_owned(),
                        ct_deleted: 0,
                    }
                }
                Ok(Err(e)) => PrivilegedResponse::Error { message: e },
                Err(e) => PrivilegedResponse::Error {
                    message: format!("spawn_blocking panic/cancel: {e}"),
                },
            }
        }
        PrivilegedRequest::RevokeImmediate { table_name, labels } => {
            let res = tokio::task::spawn_blocking(move || -> Result<usize, PrivilegedError> {
                let mut nft = NftNetlinkClient::open()?;
                for l in &labels {
                    nft.add_revoked_ct_label(&table_name, *l)?;
                }
                let mut ct = CtNetlinkClient::open()?;
                let deleted = ct.delete_by_ct_labels(&labels)?;
                Ok(deleted)
            })
            .await;

            match res {
                Ok(Ok(deleted)) => PrivilegedResponse::Ok {
                    detail: "revocation enforced in @revoked_rule_gens + ctnetlink".to_owned(),
                    ct_deleted: deleted,
                },
                Ok(Err(e)) => PrivilegedResponse::Error {
                    message: e.to_string(),
                },
                Err(e) => PrivilegedResponse::Error {
                    message: format!("spawn_blocking error: {e}"),
                },
            }
        }
        PrivilegedRequest::EnableNftrace { ttl_secs } => {
            let mut wd = watchdog.lock().await;
            match wd.enable(ttl_secs).await {
                Ok(actual) => PrivilegedResponse::Ok {
                    detail: format!("nftrace enabled for {actual}s"),
                    ct_deleted: 0,
                },
                Err(e) => PrivilegedResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        PrivilegedRequest::DisableNftrace => {
            let mut wd = watchdog.lock().await;
            match wd.disable().await {
                Ok(()) => PrivilegedResponse::Ok {
                    detail: "nftrace disabled".to_owned(),
                    ct_deleted: 0,
                },
                Err(e) => PrivilegedResponse::Error {
                    message: e.to_string(),
                },
            }
        }
    }
}
