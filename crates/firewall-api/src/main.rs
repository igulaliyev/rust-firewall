//! Точка входа HTTP/mTLS Control Plane (`firewall-api`).
//! Работает строго непривилегированно без доступа к `/dev/tpmrm0`, `/var/lib/firewall/keystore`
//! и `/run/firewall/privileged.sock`: единственной точкой взаимодействия с TPM, политикой
//! и mTLS CA является `firewall-agent` через `/run/firewall/agent.sock` (`AgentRpcBackend`).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use firewall_agent::{AgentRequest, AgentResponse, current_unix_sec, send_agent_rpc_async};
use firewall_api::{
    AgentRpcBackend, ApiServerState, AuthManager, DualBindListenerManager,
    StreamRevocationRegistry, SubnetRateLimiter, bind_mtls_uds, build_api_tls_acceptor,
    ensure_secondary_for_state, ingest_captured_diag_frame, load_or_generate_tls_identity,
    rebind_primary_for_state, serve_managed_listener, serve_mtls_uds_with_listener,
};
use firewall_crypto::CryptoPan;
use firewall_diag::HeadersOnlyPcapRing;
use firewall_privileged::resolve_allowed_uids;
use firewall_telemetry::{
    AuditRing, InterfaceRateTracker, collect_sysfs_interface_counters, sd_notify,
};
use firewall_update::SlotManager;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, broadcast};
use zeroize::Zeroizing;

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let api_state_dir =
        std::env::var("FW_API_STATE_DIR").unwrap_or_else(|_| "/var/lib/firewall-api".to_owned());
    let api_state_path = PathBuf::from(&api_state_dir);
    let slot_state_dir =
        std::env::var("FW_STATE_DIR").unwrap_or_else(|_| "/var/lib/firewall".to_owned());
    let agent_sock = PathBuf::from(
        std::env::var("FW_AGENT_SOCK").unwrap_or_else(|_| "/run/firewall/agent.sock".to_owned()),
    );
    let token_path = PathBuf::from(
        std::env::var("FW_BOOTSTRAP_TOKEN_PATH")
            .unwrap_or_else(|_| "/run/firewall/bootstrap.token".to_owned()),
    );
    let auth_store_path = api_state_path.join("auth_store.json");

    // 1. Получаем эпоху загрузки и корневой ключ цепочки аудита строго от firewall-agent (единого владельца TPM 2.0)
    let (boot_epoch, audit_key) = fetch_boot_audit_key_with_retry(&agent_sock).await?;

    // 2. Сначала загружаем существующее хранилище auth_store.json и только при отсутствии учётных записей
    // записываем одноразовый bootstrap.token (`0o600`), исключая его утечку после завершения OOBE!
    let (mut auth, _ephemeral_tok) = AuthManager::initialize_with_bootstrap(None)?;
    if auth.load_from_disk(&auth_store_path)? {
        let _ = std::fs::remove_file(&token_path);
    } else {
        auth.write_bootstrap_token_file(&token_path)?;
    }

    // 3. Общий эфемерный ключ Crypto-PAn для единого отображения IP в PCAP-кольце и Diag Bundle
    let mut cpan_seed = Zeroizing::new([0u8; 32]);
    SystemRandom::new()
        .fill(&mut cpan_seed[..])
        .map_err(|_| "сбой RNG для Crypto-PAn")?;
    let pcap_cpan = CryptoPan::from_seed(cpan_seed.clone())?;
    let diag_cpan = CryptoPan::from_seed(cpan_seed)?;

    let initial_snapshot = match send_agent_rpc_async(&agent_sock, &AgentRequest::GetSnapshot).await
    {
        Ok(AgentResponse::Ok {
            snapshot: Some(snap),
            ..
        }) => Some(*snap),
        _ => None,
    };
    let listen = std::env::var("FW_API_LISTEN").unwrap_or_else(|_| {
        let port = initial_snapshot
            .as_ref()
            .and_then(|s| s.active_web_port)
            .unwrap_or(8443);
        format!("127.0.0.1:{port}")
    });
    let primary_bind_ip = listen
        .parse::<SocketAddr>()
        .map_or(IpAddr::V4(Ipv4Addr::LOCALHOST), |sa| sa.ip());

    let (sse_tx, _) = broadcast::channel(256);
    let audit_log_path = api_state_path.join(format!("audit-epoch-{boot_epoch:08}.jsonl"));
    let mut audit_ring = AuditRing::new(4096, boot_epoch, audit_key, Some(audit_log_path));
    let _historical_audit_loaded = audit_ring.load_historical_dir(&api_state_path, boot_epoch);

    let st: Arc<Mutex<ApiServerState<AgentRpcBackend>>> = Arc::new(Mutex::new(ApiServerState {
        backend: AgentRpcBackend::new(agent_sock.clone()),
        auth,
        auth_store_path: Some(auth_store_path),
        rate_limiter: SubnetRateLimiter::new(60, 5),
        challenge_limiter: SubnetRateLimiter::new(60, 16),
        audit: audit_ring,
        pcap_ring: HeadersOnlyPcapRing::new_anonymized(32 * 1024 * 1024, 900, pcap_cpan),
        crypto_pan: Some(diag_cpan),
        slot_manager: SlotManager::new(&slot_state_dir),
        ui_dist_dir: PathBuf::from(
            std::env::var("FW_UI_DIST_DIR")
                .unwrap_or_else(|_| "/usr/share/firewall/gateway-ui/dist".to_owned()),
        ),
        bootstrap_token_file: Some(token_path),
        dropped_events_total: 0,
        stream_registry: StreamRevocationRegistry::default(),
        sse_tx,
        dual_bind: DualBindListenerManager::new(primary_bind_ip),
        iface_rates: InterfaceRateTracker::new(),
    }));

    // 4. Фоновый тикер: синхронизация Dual-Bind (открытие при pending_web_port, повышение до primary
    //    при confirm или остановка при автооткате в firewall-agent) и WATCHDOG=1
    let sweep_state = Arc::clone(&st);
    let sweep_sock = agent_sock.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let mut wd_counter: u64 = 0;
        loop {
            tick.tick().await;
            if let Ok(AgentResponse::Ok {
                pending_commit_id,
                active_web_port,
                pending_web_port,
                pending_dual_bind,
                ..
            }) = send_agent_rpc_async(&sweep_sock, &AgentRequest::GetStatus).await
            {
                if let Some(p_port) = pending_web_port {
                    if pending_dual_bind {
                        let _ = ensure_secondary_for_state(Arc::clone(&sweep_state), p_port).await;
                    } else {
                        let _ = rebind_primary_for_state(Arc::clone(&sweep_state), p_port).await;
                    }
                } else if pending_commit_id.is_none() {
                    let rebind_target = {
                        let mut guard = sweep_state.lock().await;
                        if let Some(sec_port) = guard.dual_bind.active_secondary_port() {
                            if active_web_port == Some(sec_port) {
                                guard.dual_bind.promote_secondary_to_primary();
                                None
                            } else {
                                guard.dual_bind.stop_secondary();
                                let want = active_web_port
                                    .or_else(|| guard.dual_bind.initial_primary_port());
                                match (guard.dual_bind.active_primary_port(), want) {
                                    (Some(cur), Some(w)) if cur != w => Some(w),
                                    _ => None,
                                }
                            }
                        } else {
                            let want =
                                active_web_port.or_else(|| guard.dual_bind.initial_primary_port());
                            match (guard.dual_bind.active_primary_port(), want) {
                                (Some(cur), Some(w)) if cur != w => Some(w),
                                _ => None,
                            }
                        }
                    };
                    if let Some(target_port) = rebind_target {
                        let _ =
                            rebind_primary_for_state(Arc::clone(&sweep_state), target_port).await;
                    }
                }
            }
            wd_counter = wd_counter.wrapping_add(1);
            if wd_counter % 5 == 0 {
                if let Ok(AgentResponse::Ok {
                    diag_telemetry: Some(dto),
                    ..
                }) = send_agent_rpc_async(&sweep_sock, &AgentRequest::DrainPcapFrames).await
                    && !dto.captured_frames.is_empty()
                {
                    let mut guard = sweep_state.lock().await;
                    for (ts_us, frame) in dto.captured_frames {
                        ingest_captured_diag_frame(&mut guard.pcap_ring, ts_us, &frame);
                    }
                }
                if let Ok(counters) = tokio::task::spawn_blocking(|| {
                    collect_sysfs_interface_counters(Path::new("/sys/class/net"))
                })
                .await
                {
                    let now_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
                    let mut guard = sweep_state.lock().await;
                    let _ = guard.iface_rates.ingest_snapshot(now_ms, counters);
                }
                let _ = sd_notify("WATCHDOG=1");
            }
        }
    });

    // 5. Связываем оба сокета (mTLS UDS и HTTP TCP) ДО единого вызова `sd_notify("READY=1")`
    let mtls_sock = std::env::var("FW_API_MTLS_SOCK")
        .unwrap_or_else(|_| "/run/firewall/api-mtls.sock".to_owned());
    let mtls_listener = if !mtls_sock.is_empty() {
        Some(bind_mtls_uds(&PathBuf::from(&mtls_sock))?)
    } else {
        None
    };
    let tcp_listener = TcpListener::bind(&listen).await?;

    let plaintext_http = cfg!(not(feature = "appliance-release"))
        && std::env::var("FW_API_PLAINTEXT_HTTP").as_deref() == Ok("1");
    let tls_acceptor = if plaintext_http {
        None
    } else {
        let cert_path = std::env::var("FW_API_TLS_CERT")
            .map(PathBuf::from)
            .unwrap_or_else(|_| api_state_path.join("tls.crt.der"));
        let key_path = std::env::var("FW_API_TLS_KEY")
            .map(PathBuf::from)
            .unwrap_or_else(|_| api_state_path.join("tls.key.der"));
        let (cert_der, key_der) =
            load_or_generate_tls_identity(&cert_path, &key_path, current_unix_sec())?;
        let client_ca_der = initial_snapshot.and_then(|snap| {
            (!snap.client_ca_cert_der.is_empty()).then_some(snap.client_ca_cert_der)
        });
        Some(build_api_tls_acceptor(
            cert_der,
            &key_der,
            client_ca_der.as_deref(),
        )?)
    };

    let _ = sd_notify("READY=1");

    if let Some(uds_listener) = mtls_listener {
        let st_uds = Arc::clone(&st);
        let allowed_uids = parse_allowed_uids();
        tokio::spawn(async move {
            let _ = serve_mtls_uds_with_listener(uds_listener, allowed_uids, st_uds).await;
        });
    }

    serve_managed_listener(tcp_listener, tls_acceptor, st).await?;
    Ok(())
}

async fn fetch_boot_audit_key_with_retry(
    agent_sock: &Path,
) -> Result<(u64, Zeroizing<[u8; 32]>), Box<dyn std::error::Error>> {
    let mut last_err = String::from("нет ответа от firewall-agent");
    for attempt in 0..30u32 {
        match send_agent_rpc_async(agent_sock, &AgentRequest::DeriveBootAuditKey).await {
            Ok(AgentResponse::Ok {
                boot_audit_key: Some(dto),
                ..
            }) => {
                let decoded = B64.decode(dto.initial_key_b64.as_bytes())?;
                if decoded.len() != 32 {
                    return Err(format!(
                        "неверная длина initial_key_b64 от firewall-agent: {}",
                        decoded.len()
                    )
                    .into());
                }
                let mut key = Zeroizing::new([0u8; 32]);
                key.copy_from_slice(&decoded);
                return Ok((dto.boot_epoch, key));
            }
            Ok(AgentResponse::Error { message }) => {
                last_err = message;
            }
            Ok(_) => {
                last_err = "firewall-agent не вернул boot_audit_key".to_owned();
            }
            Err(e) => {
                last_err = e.to_string();
            }
        }
        if attempt < 29 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    Err(format!(
        "не удалось получить boot_audit_key от firewall-agent ({}): {last_err}",
        agent_sock.display()
    )
    .into())
}

fn parse_allowed_uids() -> Vec<u32> {
    #[cfg(not(feature = "appliance-release"))]
    if let Ok(raw) = std::env::var("FW_API_ALLOWED_UIDS") {
        let parsed: Vec<u32> = raw
            .split(',')
            .filter_map(|s| s.trim().parse::<u32>().ok())
            .collect();
        if !parsed.is_empty() {
            return parsed;
        }
    }
    resolve_allowed_uids(&["root", "_fwagent", "_fwapi"], &[0, 940, 941])
}
