//! Демон `firewall-ha` (Active/Passive кластер без Keepalived/VRRP, `<= 1360 Б` WG/mTLS синхронизация).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use firewall_ha::{
    HaHealthInputs, HaNodeState, HaStateMachine, HaSyncPayload, HaTransitionAction,
    MAX_HA_SYNC_FRAME_BYTES, StandbyExternalConntrackCache, decode_ha_sync_frame,
    encode_ha_sync_frame,
};
use firewall_privileged::{PrivilegedRequest, PrivilegedResponse};
use firewall_telemetry::sd_notify;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpStream, UdpSocket, UnixStream};
use zeroize::Zeroizing;

#[derive(Clone, Debug, Default, Deserialize)]
struct HaRuntimeConfig {
    #[serde(default)]
    node_id: Option<String>,
    #[serde(default)]
    initial_active: Option<bool>,
    #[serde(default)]
    bind_addr: Option<String>,
    #[serde(default)]
    peer_addr: Option<String>,
    #[serde(default)]
    witness_tcp_addr: Option<String>,
    #[serde(default)]
    psk_b64: Option<String>,
    #[serde(default)]
    floating_vips: Vec<(String, IpNet)>,
    #[serde(default = "default_failover_threshold")]
    failover_threshold: u8,
}

const fn default_failover_threshold() -> u8 {
    3
}

#[derive(Clone, Debug, Serialize)]
struct HaStatusFile {
    node_id: String,
    state: HaNodeState,
    read_only: bool,
    preempt: bool,
    standby_ct_entries: usize,
    peer_reachable: bool,
    witness_reachable: bool,
    updated_at_unix: u64,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn atomic_write_json(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let tmp = path.with_extension("tmp");
    if std::fs::write(&tmp, bytes).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

async fn send_promote_to_broker(
    broker_sock: &Path,
    req: &PrivilegedRequest,
) -> Result<PrivilegedResponse, String> {
    let stream = tokio::time::timeout(Duration::from_secs(5), UnixStream::connect(broker_sock))
        .await
        .map_err(|_| "timeout connect privileged.sock".to_owned())?
        .map_err(|e| format!("connect privileged.sock: {e}"))?;
    let (rd, mut wr) = stream.into_split();
    let mut line = serde_json::to_string(req).map_err(|e| format!("encode rpc: {e}"))?;
    line.push('\n');
    wr.write_all(line.as_bytes())
        .await
        .map_err(|e| format!("write rpc: {e}"))?;
    wr.flush().await.map_err(|e| format!("flush rpc: {e}"))?;
    let mut reader = BufReader::new(rd);
    let mut resp_line = String::new();
    tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut resp_line))
        .await
        .map_err(|_| "timeout read privileged.sock".to_owned())?
        .map_err(|e| format!("read rpc: {e}"))?;
    serde_json::from_str(&resp_line).map_err(|e| format!("decode rpc resp: {e}"))
}

async fn probe_witness(addr: Option<SocketAddr>) -> (bool, bool) {
    let Some(target) = addr else {
        // Standalone узел без сконфигурированного witness не должен терять локальный lease
        return (true, true);
    };
    match tokio::time::timeout(Duration::from_millis(800), TcpStream::connect(target)).await {
        Ok(Ok(_)) => (true, true),
        _ => (false, false),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let cfg_path = std::env::var_os("FIREWALL_HA_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall/ha-config.json"));
    let status_path = std::env::var_os("FIREWALL_HA_STATUS")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall/ha-status.json"));
    let broker_sock = std::env::var_os("FW_PRIVILEGED_SOCK")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall/privileged.sock"));

    let cfg: HaRuntimeConfig = std::fs::read(&cfg_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();

    let node_id = cfg
        .node_id
        .clone()
        .or_else(|| std::env::var("FIREWALL_NODE_ID").ok())
        .unwrap_or_else(|| "fw-node-a".to_owned());
    let initial_active = cfg.initial_active.unwrap_or_else(|| {
        std::env::var("FIREWALL_HA_INITIAL_ACTIVE")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(true)
    });

    let psk = cfg
        .psk_b64
        .as_deref()
        .and_then(|b| B64.decode(b.trim()).ok())
        .and_then(|v| <[u8; 32]>::try_from(v).ok())
        .map(Zeroizing::new);

    let peer_addr: Option<SocketAddr> = cfg.peer_addr.as_deref().and_then(|s| s.parse().ok());
    let witness_addr: Option<SocketAddr> =
        cfg.witness_tcp_addr.as_deref().and_then(|s| s.parse().ok());
    let udp_sock: Option<UdpSocket> = match cfg.bind_addr.as_deref() {
        Some(bind) => match UdpSocket::bind(bind).await {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("firewall-ha: ошибка bind UDP {bind}: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    let mut sm = HaStateMachine::new(node_id, initial_active, cfg.failover_threshold);
    let mut cache = StandbyExternalConntrackCache::default();
    let mut tx_seq: u64 = 1;
    let mut last_peer_rx_seq: Option<u64> = None;
    let mut last_peer_seen_unix: u64 = 0;
    let mut peer_claims_active = false;
    let mut rx_buf = vec![0u8; MAX_HA_SYNC_FRAME_BYTES + 64];

    let _ = sd_notify("READY=1");
    let mut tick = tokio::time::interval(Duration::from_secs(1));

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                break;
            }
            recv_res = async {
                match &udp_sock {
                    Some(s) => s.recv_from(&mut rx_buf).await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok((n, _from)) = recv_res
                    && let Some(key) = &psk
                    && let Ok(frame) = decode_ha_sync_frame(key, &rx_buf[..n], last_peer_rx_seq)
                {
                    last_peer_rx_seq = Some(frame.seq);
                    last_peer_seen_unix = now_unix();
                    match frame.payload {
                        HaSyncPayload::Heartbeat { is_active, .. } => {
                            peer_claims_active = is_active;
                        }
                        HaSyncPayload::ConntrackUpsert { entry } => {
                            cache.upsert(*entry, last_peer_seen_unix);
                        }
                        HaSyncPayload::ConntrackDelete { ct_id } => {
                            cache.remove(ct_id);
                        }
                        _ => {}
                    }
                }
            }
            _ = tick.tick() => {
                let now = now_unix();
                cache.evict_expired(now);

                // Отправка heartbeat пиру при наличии сокета и PSK
                if let (Some(sock), Some(peer), Some(key)) = (&udp_sock, peer_addr, &psk) {
                    let hb = HaSyncPayload::Heartbeat {
                        node_id: sm.node_id.clone(),
                        is_active: !sm.is_read_only(),
                        active_rev_id: 0,
                        security_epoch: 0,
                        sent_at_unix: now,
                    };
                    if let Ok(frame) = encode_ha_sync_frame(key, tx_seq, &hb) {
                        tx_seq = tx_seq.saturating_add(1);
                        let _ = sock.send_to(&frame, peer).await;
                    }
                }

                let peer_configured = peer_addr.is_some();
                let peer_reachable = if peer_configured {
                    now.saturating_sub(last_peer_seen_unix) <= 3
                } else {
                    false
                };
                let (witness_reachable, witness_grants_lease) = probe_witness(witness_addr).await;

                // Если peer не сконфигурирован (standalone), сохраняем исходный статус без лишнего fencing
                if peer_configured {
                    let action = sm.evaluate_tick(&HaHealthInputs {
                        peer_reachable,
                        peer_claims_active: peer_reachable && peer_claims_active,
                        witness_reachable,
                        witness_grants_lease,
                        bonds: Vec::new(),
                        critical_dataplane_ifaces_up: true,
                    });
                    if let HaTransitionAction::PromoteToActive { reason } = action {
                        eprintln!("firewall-ha: PromoteToActive ({reason})");
                        let req = cache.build_promote_request(
                            now,
                            Vec::new(),
                            Vec::new(),
                            Vec::new(),
                            cfg.floating_vips.clone(),
                        );
                        if let Err(e) = send_promote_to_broker(&broker_sock, &req).await {
                            eprintln!("firewall-ha: ошибка PromoteHaNode через брокер: {e}");
                        }
                    }
                }

                let status = HaStatusFile {
                    node_id: sm.node_id.clone(),
                    state: sm.state,
                    read_only: sm.is_read_only(),
                    preempt: sm.preempt,
                    standby_ct_entries: cache.len(),
                    peer_reachable,
                    witness_reachable,
                    updated_at_unix: now,
                };
                if let Ok(bytes) = serde_json::to_vec_pretty(&status) {
                    atomic_write_json(&status_path, &bytes);
                }
                let _ = sd_notify("WATCHDOG=1");
            }
        }
    }

    ExitCode::SUCCESS
}
