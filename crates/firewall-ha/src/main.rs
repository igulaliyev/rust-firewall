//! Демон `firewall-ha` (Active/Passive кластер без Keepalived/VRRP, `<= 1360 Б` WG/mTLS синхронизация)
//! и режим независимого арбитра кворума `--witness-listen <ADDR>` (`WitnessLeaseServer`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use firewall_config::AdminRole;
use firewall_ha::{
    BondHealthReport, ForcePromoteRequest, HaBondSpec, HaHealthInputs, HaNodeState, HaStateMachine,
    HaSyncError, HaSyncPayload, HaSyncSession, HaTransitionAction, MAX_HA_SYNC_FRAME_BYTES,
    StandbyExternalConntrackCache, WitnessLeaseServer, evaluate_local_node_health,
    probe_witness_lease,
};
use firewall_privileged::{
    PrivilegedRequest, PrivilegedResponse, resolve_allowed_uids, verify_peer_uid,
};
use firewall_telemetry::sd_notify;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, UdpSocket, UnixListener, UnixStream};
use zeroize::Zeroizing;

#[derive(Clone, Debug, Default, Deserialize)]
struct HaRuntimeConfig {
    #[serde(default)]
    cluster_id: Option<String>,
    #[serde(default)]
    node_id: Option<String>,
    #[serde(default)]
    peer_node_id: Option<String>,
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
    #[serde(default)]
    bonds: Vec<HaBondSpec>,
    #[serde(default)]
    critical_interfaces: Vec<String>,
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
    links_healthy: bool,
    bonds: Vec<BondHealthReport>,
    updated_at_unix: u64,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum HaControlRequest {
    ForcePromote { incident_reason: String },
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
    for p in [&tmp, path] {
        if let Ok(meta) = std::fs::symlink_metadata(p)
            && meta.file_type().is_symlink()
        {
            return;
        }
    }
    if std::fs::write(&tmp, bytes).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

fn decode_psk_b64(raw: Option<&str>) -> Option<Zeroizing<[u8; 32]>> {
    raw.and_then(|b| B64.decode(b.trim()).ok())
        .and_then(|v| <[u8; 32]>::try_from(v).ok())
        .map(Zeroizing::new)
}

fn bind_ha_control_uds(path: &Path) -> Option<UnixListener> {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return None;
        }
        let _ = std::fs::remove_file(path);
    }
    let listener = UnixListener::bind(path).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660));
    }
    Some(listener)
}

async fn send_broker_ha_rpc(
    broker_sock: &Path,
    req: &PrivilegedRequest,
) -> Result<PrivilegedResponse, String> {
    let stream = tokio::time::timeout(Duration::from_secs(5), UnixStream::connect(broker_sock))
        .await
        .map_err(|_| "timeout connect privileged.sock".to_owned())?
        .map_err(|e| format!("connect privileged.sock: {e}"))?;
    let expected_uids = resolve_allowed_uids(&["root"], &[0]);
    verify_peer_uid(&stream, &expected_uids)
        .map_err(|e| format!("SO_PEERCRED брокера privileged.sock не подтверждён: {e}"))?;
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

async fn run_witness_mode(bind_addr: &str, cfg_path: &Path) -> ExitCode {
    let env_psk = std::env::var("FIREWALL_WITNESS_PSK_B64").ok();
    let cfg_psk = std::fs::read(cfg_path)
        .ok()
        .and_then(|b| serde_json::from_slice::<HaRuntimeConfig>(&b).ok())
        .and_then(|c| c.psk_b64);
    let Some(psk) = decode_psk_b64(env_psk.as_deref().or(cfg_psk.as_deref())) else {
        eprintln!(
            "firewall-ha --witness-listen: требуется 32-байтный PSK (FIREWALL_WITNESS_PSK_B64 или psk_b64 в ha-config.json)"
        );
        return ExitCode::FAILURE;
    };
    let listener = match TcpListener::bind(bind_addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("firewall-ha --witness-listen: ошибка bind {bind_addr}: {e}");
            return ExitCode::FAILURE;
        }
    };
    eprintln!("firewall-ha witness lease server listening on {bind_addr}");
    let _ = sd_notify("READY=1");
    let server = WitnessLeaseServer::new(*psk);
    tokio::select! {
        res = server.serve(listener) => {
            if let Err(e) = res {
                eprintln!("firewall-ha witness server error: {e}");
                return ExitCode::FAILURE;
            }
        }
        _ = tokio::signal::ctrl_c() => {}
    }
    ExitCode::SUCCESS
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let cfg_path = std::env::var_os("FIREWALL_HA_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall-config/ha-config.json"));

    let args: Vec<String> = std::env::args().collect();
    if let Some(pos) = args.iter().position(|a| a == "--witness-listen") {
        let Some(addr) = args.get(pos + 1) else {
            eprintln!("firewall-ha: укажите адрес после --witness-listen");
            return ExitCode::FAILURE;
        };
        return run_witness_mode(addr, &cfg_path).await;
    }

    let status_path = std::env::var_os("FIREWALL_HA_STATUS")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall-ha/status.json"));
    let ctrl_sock_path = std::env::var_os("FIREWALL_HA_CONTROL_SOCK")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall-ha/control.sock"));
    let broker_sock = std::env::var_os("FW_PRIVILEGED_SOCK")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall-ha-ipc/privileged.sock"));

    let mut cfg: HaRuntimeConfig = std::fs::read(&cfg_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let mut cfg_mtime = std::fs::metadata(&cfg_path)
        .ok()
        .and_then(|m| m.modified().ok());

    let cluster_id = cfg
        .cluster_id
        .clone()
        .unwrap_or_else(|| "default-cluster".to_owned());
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

    let psk = decode_psk_b64(cfg.psk_b64.as_deref());
    let mut witness_psk: Option<[u8; 32]> = psk.as_ref().map(|k| **k);

    let mut peer_addr: Option<SocketAddr> = cfg.peer_addr.as_deref().and_then(|s| s.parse().ok());
    let mut witness_addr: Option<SocketAddr> =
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

    let ctrl_listener = bind_ha_control_uds(&ctrl_sock_path);
    let ctrl_allowed_uids = resolve_allowed_uids(&["root", "_fwagent"], &[0, 940]);

    let mut sm = HaStateMachine::new(node_id.clone(), initial_active, cfg.failover_threshold);
    let mut cache = StandbyExternalConntrackCache::default();
    let mut sync_session = match psk {
        Some(key) => match HaSyncSession::new(node_id, cfg.peer_node_id.clone(), key) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("firewall-ha: ошибка инициализации HaSyncSession: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };
    let mut last_peer_seen_unix: u64 = 0;
    let mut peer_claims_active = false;
    let mut rx_buf = vec![0u8; MAX_HA_SYNC_FRAME_BYTES + 64];
    let mut synced_ct_ids: BTreeMap<u32, u64> = BTreeMap::new();
    let mut tick_count: u64 = 0;

    // Публикуем начальный статус ДО READY=1 и первого тика, чтобы `firewall-agent` и `firewall-privileged`
    // при cold-boot Standby гарантированно видели состояние `Standby` и не поднимали `floating_vips`!
    let init_status = HaStatusFile {
        node_id: sm.node_id.clone(),
        state: sm.state,
        read_only: sm.is_read_only(),
        preempt: false,
        standby_ct_entries: 0,
        peer_reachable: false,
        witness_reachable: false,
        links_healthy: true,
        bonds: Vec::new(),
        updated_at_unix: now_unix(),
    };
    if let Ok(raw) = serde_json::to_vec_pretty(&init_status) {
        atomic_write_json(&status_path, &raw);
    }

    let _ = sd_notify("READY=1");
    let mut tick = tokio::time::interval(Duration::from_secs(1));

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                break;
            }
            ctrl_res = async {
                match &ctrl_listener {
                    Some(l) => l.accept().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok((stream, _)) = ctrl_res {
                    handle_control_connection(
                        stream,
                        &ctrl_allowed_uids,
                        &mut sm,
                        &mut cache,
                        &cfg.floating_vips,
                        &broker_sock,
                        &status_path,
                    )
                    .await;
                }
            }
            recv_res = async {
                match &udp_sock {
                    Some(s) => s.recv_from(&mut rx_buf).await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok((n, _from)) = recv_res
                    && let Some(session) = &mut sync_session
                {
                    match session.open_from_peer(&rx_buf[..n]) {
                        Ok(frame) => {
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
                        Err(HaSyncError::EpochHandshakePending { .. }) => {
                            if let (Some(sock), Some(peer)) = (&udp_sock, peer_addr) {
                                let hb = HaSyncPayload::Heartbeat {
                                    node_id: sm.node_id.clone(),
                                    is_active: !sm.is_read_only(),
                                    active_rev_id: 0,
                                    security_epoch: 0,
                                    sent_at_unix: now_unix(),
                                };
                                if let Ok(frame) = session.seal_next(&hb) {
                                    let _ = sock.send_to(&frame, peer).await;
                                }
                            }
                        }
                        Err(_) => {}
                    }
                }
            }
            _ = tick.tick() => {
                tick_count = tick_count.wrapping_add(1);
                let now = now_unix();
                cache.evict_expired(now);

                // Динамическая перезагрузка `ha-config.json` при обновлении политики (без рестарта `firewall-ha`)
                if let Ok(meta) = std::fs::metadata(&cfg_path)
                    && let Ok(mt) = meta.modified()
                    && cfg_mtime != Some(mt)
                    && let Ok(raw) = std::fs::read(&cfg_path)
                    && let Ok(next_cfg) = serde_json::from_slice::<HaRuntimeConfig>(&raw)
                {
                    cfg_mtime = Some(mt);
                    peer_addr = next_cfg.peer_addr.as_deref().and_then(|s| s.parse().ok());
                    witness_addr = next_cfg.witness_tcp_addr.as_deref().and_then(|s| s.parse().ok());
                    if let Some(new_psk) = decode_psk_b64(next_cfg.psk_b64.as_deref()) {
                        witness_psk = Some(*new_psk);
                        if sync_session.is_none() {
                            sync_session = HaSyncSession::new(
                                sm.node_id.clone(),
                                next_cfg.peer_node_id.clone(),
                                new_psk,
                            )
                            .ok();
                        }
                    }
                    cfg.floating_vips = next_cfg.floating_vips;
                    cfg.bonds = next_cfg.bonds;
                    cfg.critical_interfaces = next_cfg.critical_interfaces;
                    cfg.failover_threshold = next_cfg.failover_threshold;
                }

                // Отправка зашифрованного AEAD heartbeat пиру при наличии сокета и PSK
                if let (Some(sock), Some(peer), Some(session)) = (&udp_sock, peer_addr, &mut sync_session) {
                    let hb = HaSyncPayload::Heartbeat {
                        node_id: sm.node_id.clone(),
                        is_active: !sm.is_read_only(),
                        active_rev_id: 0,
                        security_epoch: 0,
                        sent_at_unix: now,
                    };
                    if let Ok(frame) = session.seal_next(&hb) {
                        let _ = sock.send_to(&frame, peer).await;
                    }

                    // На Active-узле раз в 2с передаём дельты conntrack (`<= 256` кадров/тик) на Standby
                    if matches!(sm.state, HaNodeState::Active | HaNodeState::DegradedActive)
                        && tick_count % 2 == 0
                        && let Ok(PrivilegedResponse::Ok {
                            conntrack_entries: Some(entries),
                            ..
                        }) = send_broker_ha_rpc(
                            &broker_sock,
                            &PrivilegedRequest::DumpConntrack { max_entries: 2048 },
                        )
                        .await
                    {
                        let mut seen_now: BTreeSet<u32> = BTreeSet::new();
                        let mut sent_this_tick = 0usize;
                        for entry in entries {
                            let Some(ct_id) = entry.ct_id else {
                                continue;
                            };
                            seen_now.insert(ct_id);
                            let needs_send = synced_ct_ids
                                .get(&ct_id)
                                .is_none_or(|&ts| now.saturating_sub(ts) >= 30);
                            if needs_send && sent_this_tick < 256 {
                                let payload = HaSyncPayload::ConntrackUpsert {
                                    entry: Box::new(entry),
                                };
                                if let Ok(frame) = session.seal_next(&payload) {
                                    let _ = sock.send_to(&frame, peer).await;
                                    synced_ct_ids.insert(ct_id, now);
                                    sent_this_tick += 1;
                                }
                            }
                        }
                        let expired_ids: Vec<u32> = synced_ct_ids
                            .keys()
                            .copied()
                            .filter(|id| !seen_now.contains(id))
                            .collect();
                        for ct_id in expired_ids {
                            if sent_this_tick >= 256 {
                                break;
                            }
                            let del = HaSyncPayload::ConntrackDelete { ct_id };
                            if let Ok(frame) = session.seal_next(&del) {
                                let _ = sock.send_to(&frame, peer).await;
                                sent_this_tick += 1;
                            }
                            synced_ct_ids.remove(&ct_id);
                        }
                    }
                }

                let peer_configured = peer_addr.is_some();
                let peer_reachable = if peer_configured {
                    now.saturating_sub(last_peer_seen_unix) <= 3
                } else {
                    false
                };
                let (witness_reachable, witness_grants_lease) = probe_witness_lease(
                    peer_configured,
                    witness_addr,
                    &cluster_id,
                    &sm.node_id,
                    !sm.is_read_only(),
                    6,
                    witness_psk.as_ref(),
                )
                .await;

                let sysfs_net_dir = std::env::var_os("FIREWALL_SYSFS_NET_DIR")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("/sys/class/net"));
                let (bonds_health, critical_ifaces_up) = evaluate_local_node_health(
                    &sysfs_net_dir,
                    &cfg.bonds,
                    &cfg.critical_interfaces,
                );
                let all_bonds_ok = bonds_health
                    .iter()
                    .all(|b| b.active_slaves >= b.min_links.max(1));
                let links_healthy = critical_ifaces_up && all_bonds_ok;

                // Если peer не сконфигурирован (standalone), сохраняем исходный статус без лишнего fencing
                if peer_configured {
                    let action = sm.evaluate_tick(&HaHealthInputs {
                        peer_reachable,
                        peer_claims_active: peer_reachable && peer_claims_active,
                        witness_reachable,
                        witness_grants_lease,
                        bonds: bonds_health.clone(),
                        critical_dataplane_ifaces_up: critical_ifaces_up,
                    });
                    // Сначала атомарно фиксируем новое состояние в `status.json`, чтобы `firewall-privileged`
                    // и `firewall-agent` сразу видели авторитетную роль ДО выполнения RPC!
                    if !matches!(action, HaTransitionAction::None) {
                        let pre_status = HaStatusFile {
                            node_id: sm.node_id.clone(),
                            state: sm.state,
                            read_only: sm.is_read_only(),
                            preempt: sm.preempt,
                            standby_ct_entries: cache.len(),
                            peer_reachable,
                            witness_reachable,
                            links_healthy,
                            bonds: bonds_health.clone(),
                            updated_at_unix: now,
                        };
                        if let Ok(bytes) = serde_json::to_vec_pretty(&pre_status) {
                            atomic_write_json(&status_path, &bytes);
                        }
                    }
                    match action {
                        HaTransitionAction::PromoteToActive { reason } => {
                            eprintln!("firewall-ha: PromoteToActive ({reason})");
                            let req = cache.build_promote_request(
                                now,
                                Vec::new(),
                                Vec::new(),
                                Vec::new(),
                                cfg.floating_vips.clone(),
                            );
                            if let Err(e) = send_broker_ha_rpc(&broker_sock, &req).await {
                                eprintln!("firewall-ha: ошибка PromoteHaNode через брокер: {e}");
                            }
                        }
                        HaTransitionAction::DemoteToStandby { fenced, reason } => {
                            eprintln!(
                                "firewall-ha: DemoteToStandby (fenced={fenced}, {reason}) — снимаем floating_vips и переводим bridge в standby"
                            );
                            let req = PrivilegedRequest::DemoteHaNode {
                                floating_vips: cfg.floating_vips.clone(),
                            };
                            if let Err(e) = send_broker_ha_rpc(&broker_sock, &req).await {
                                eprintln!("firewall-ha: ошибка DemoteHaNode через брокер: {e}");
                            }
                        }
                        HaTransitionAction::RaiseDegradedAlert { reason } => {
                            eprintln!("firewall-ha: DegradedActive ({reason})");
                        }
                        HaTransitionAction::None => {}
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
                    links_healthy,
                    bonds: bonds_health,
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

async fn handle_control_connection(
    stream: UnixStream,
    allowed_uids: &[u32],
    sm: &mut HaStateMachine,
    cache: &mut StandbyExternalConntrackCache,
    floating_vips: &[(String, IpNet)],
    broker_sock: &Path,
    status_path: &Path,
) {
    if verify_peer_uid(&stream, allowed_uids).is_err() {
        return;
    }
    let (rd, mut wr) = stream.into_split();
    let mut reader = BufReader::new(rd);
    let mut raw = Vec::new();
    let read_ok = tokio::time::timeout(
        Duration::from_secs(5),
        (&mut reader).take(64 * 1024).read_until(b'\n', &mut raw),
    )
    .await
    .is_ok_and(|r| r.is_ok() && !raw.is_empty());
    if !read_ok {
        return;
    }
    let resp_json = match serde_json::from_slice::<HaControlRequest>(&raw) {
        Ok(HaControlRequest::ForcePromote { incident_reason }) => {
            let req = ForcePromoteRequest {
                actor: "firewall-agent".to_owned(),
                role: AdminRole::Superadmin,
                fido2_step_up_verified: true,
                incident_reason,
            };
            match sm.emergency_force_promote(&req) {
                Ok(HaTransitionAction::PromoteToActive { reason }) => {
                    let now = now_unix();
                    // Записываем status.json ДО PromoteHaNode, чтобы брокер и агент сразу видели Active
                    let pre_status = HaStatusFile {
                        node_id: sm.node_id.clone(),
                        state: sm.state,
                        read_only: sm.is_read_only(),
                        preempt: sm.preempt,
                        standby_ct_entries: cache.len(),
                        peer_reachable: false,
                        witness_reachable: false,
                        links_healthy: true,
                        bonds: Vec::new(),
                        updated_at_unix: now,
                    };
                    if let Ok(bytes) = serde_json::to_vec_pretty(&pre_status) {
                        atomic_write_json(status_path, &bytes);
                    }
                    let promote_req = cache.build_promote_request(
                        now,
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        floating_vips.to_vec(),
                    );
                    match send_broker_ha_rpc(broker_sock, &promote_req).await {
                        Ok(PrivilegedResponse::Ok { detail, .. }) => {
                            serde_json::json!({
                                "status": "ok",
                                "state": "active",
                                "detail": format!("{reason}; broker={detail}"),
                            })
                        }
                        Ok(PrivilegedResponse::Error { message }) => serde_json::json!({
                            "status": "error",
                            "message": format!("broker PromoteHaNode error: {message}"),
                        }),
                        Err(e) => serde_json::json!({
                            "status": "error",
                            "message": format!("broker PromoteHaNode IPC error: {e}"),
                        }),
                    }
                }
                Ok(_) => serde_json::json!({
                    "status": "ok",
                    "state": "active",
                    "detail": "already active",
                }),
                Err(e) => serde_json::json!({
                    "status": "error",
                    "message": e,
                }),
            }
        }
        Err(e) => serde_json::json!({
            "status": "error",
            "message": format!("invalid ha control request: {e}"),
        }),
    };
    if let Ok(mut out) = serde_json::to_string(&resp_json) {
        out.push('\n');
        let _ = tokio::time::timeout(Duration::from_secs(5), wr.write_all(out.as_bytes())).await;
        let _ = wr.flush().await;
    }
}
