//! Демон `firewall-dns-proxy` (`UDP/53`, `TCP/53`, `DoT TCP/853` перед loopback `Unbound` или `SafeRustRecursor`).
//! - Горячая перезагрузка `/run/firewall-ti/domains.fwds`, `/run/firewall-config/dns-proxy-config.json`
//!   и `/run/firewall-config/dns-snoop-domains.json` через `ArcSwap`;
//! - Синхронная доставка `@dns_snoop_ip_v4/v6` в привилегированный брокер через выделенный UDS
//!   `/run/firewall-dns-ipc/privileged.sock` (`SO_PEERCRED` root) СТРОГО ДО ответа клиенту;
//! - Слушатель `DoT` (`TCP/853`, TLS 1.3 `aws_lc_rs`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use firewall_config::DnsProxyConfig;
use firewall_crypto::generate_self_signed_tls_server_cert;
use firewall_dns_proxy::{
    DnsClientPolicy, DnsSnoopUpdate, ProtectiveDnsEngine, SnoopSink, serve_dot_tls13,
    serve_tcp_dns, serve_udp_dns,
};
use firewall_ti_ingestor::{HotDomainFilter, SuffixRadixSnapshot};
use ipnet::IpNet;
use rustix::net::sockopt::socket_peercred;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, UdpSocket, UnixStream as TokioUnixStream};
use tokio_rustls::TlsAcceptor;

#[derive(Deserialize)]
struct TiCidrsSnapshotFile {
    #[serde(default)]
    cidrs: Vec<IpNet>,
}

#[derive(Deserialize)]
struct L7ObjectsSnapshotFile {
    #[serde(default)]
    domains: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    urls: BTreeMap<String, Vec<String>>,
}

fn build_dns_snoop_sink(ipc_sock: PathBuf) -> SnoopSink {
    Arc::new(move |upd: DnsSnoopUpdate| {
        let sock_path = ipc_sock.clone();
        Box::pin(async move {
            let io_timeout = Duration::from_secs(2);
            let _ = tokio::time::timeout(io_timeout, async move {
                let Ok(mut stream) = TokioUnixStream::connect(&sock_path).await else {
                    return;
                };
                let Ok(ucred) = socket_peercred(&stream) else {
                    return;
                };
                let peer_uid = ucred.uid.as_raw();
                #[cfg(not(feature = "appliance-release"))]
                let dev_ok = cfg!(test) || std::env::var_os("FW_ALLOW_CURRENT_EUID").is_some();
                #[cfg(feature = "appliance-release")]
                let dev_ok = false;
                if peer_uid != 0 && !(dev_ok && peer_uid == rustix::process::geteuid().as_raw()) {
                    return;
                }
                let req = serde_json::json!({
                    "op": "update_dns_snoop_ips",
                    "domain": upd.domain,
                    "ips_with_ttl": upd.ips_with_ttl,
                });
                let Ok(mut line) = serde_json::to_string(&req) else {
                    return;
                };
                line.push('\n');
                if stream.write_all(line.as_bytes()).await.is_err() || stream.flush().await.is_err()
                {
                    return;
                }
                let mut reader = BufReader::new(stream);
                let mut resp = Vec::new();
                let _ = (&mut reader)
                    .take(16 * 1024)
                    .read_until(b'\n', &mut resp)
                    .await;
            })
            .await;
        })
    })
}

fn decode_pem_or_der(bytes: &[u8]) -> Option<Vec<u8>> {
    if let Ok(text) = std::str::from_utf8(bytes)
        && text.contains("-----BEGIN ")
    {
        let mut b64 = String::new();
        let mut inside = false;
        for line in text.lines() {
            let t = line.trim();
            if t.starts_with("-----BEGIN ") {
                inside = true;
            } else if t.starts_with("-----END ") {
                break;
            } else if inside {
                b64.push_str(t);
            }
        }
        return B64.decode(b64.as_bytes()).ok();
    }
    Some(bytes.to_vec())
}

fn build_dot_tls13_acceptor() -> Result<TlsAcceptor, String> {
    let (cert_der, key_der) = if let (Ok(cert_path), Ok(key_path)) = (
        std::env::var("FIREWALL_DOT_TLS_CERT"),
        std::env::var("FIREWALL_DOT_TLS_KEY"),
    ) {
        let cert_raw =
            std::fs::read(&cert_path).map_err(|e| format!("read DoT cert {cert_path}: {e}"))?;
        let key_raw =
            std::fs::read(&key_path).map_err(|e| format!("read DoT key {key_path}: {e}"))?;
        let cert = decode_pem_or_der(&cert_raw)
            .ok_or_else(|| "некорректный PEM/DER сертификат DoT".to_owned())?;
        let key = decode_pem_or_der(&key_raw)
            .ok_or_else(|| "некорректный PEM/DER приватный ключ DoT".to_owned())?;
        (cert, zeroize::Zeroizing::new(key))
    } else {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(1_750_000_000, |d| d.as_secs());
        generate_self_signed_tls_server_cert(
            "dns.firewall.local",
            &["dns.firewall.local"],
            now_unix,
            86_400 * 365,
        )
        .map_err(|e| format!("ephemeral DoT cert: {e}"))?
    };

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("DoT TLS 1.3 protocol: {e}"))?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.to_vec())),
        )
        .map_err(|e| format!("DoT TLS cert/key: {e}"))?;
    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

fn load_snoop_domains(path: &Path) -> Option<Vec<String>> {
    let raw = std::fs::read(path).ok()?;
    serde_json::from_slice::<Vec<String>>(&raw).ok()
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    let cfg_path = std::env::var_os("FIREWALL_DNS_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall-config/dns-proxy-config.json"));
    let snoop_domains_path = std::env::var_os("FIREWALL_DNS_SNOOP_DOMAINS")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            cfg_path.parent().map_or_else(
                || PathBuf::from("/run/firewall-config/dns-snoop-domains.json"),
                |p| p.join("dns-snoop-domains.json"),
            )
        });
    let l7_objects_path = std::env::var_os("FIREWALL_L7_OBJECTS_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            cfg_path.parent().map_or_else(
                || PathBuf::from("/run/firewall-config/l7-objects.json"),
                |p| p.join("l7-objects.json"),
            )
        });
    let dns_cfg: DnsProxyConfig = std::fs::read(&cfg_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();

    let bind_addr: SocketAddr = std::env::var("FIREWALL_DNS_LISTEN")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 53)));
    let upstream: SocketAddr = std::env::var("FIREWALL_UNBOUND_UPSTREAM")
        .ok()
        .and_then(|s| s.parse().ok())
        .or_else(|| dns_cfg.unbound_upstream.parse().ok())
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 5353)));
    let ti_snapshot_path = std::env::var_os("FIREWALL_TI_SNAPSHOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall-ti/domains.fwds"));
    let ti_cidrs_path = std::env::var_os("FIREWALL_TI_CIDRS_SNAPSHOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            ti_snapshot_path.parent().map_or_else(
                || PathBuf::from("/run/firewall-ti/cidrs.json"),
                |p| p.join("cidrs.json"),
            )
        });
    let dns_ipc_sock = std::env::var_os("FW_DNS_IPC_SOCK")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall-dns-ipc/privileged.sock"));

    let domain_filter = Arc::new(HotDomainFilter::default());
    if let Ok(bytes) = std::fs::read(&ti_snapshot_path)
        && let Some(snap) = SuffixRadixSnapshot::from_bytes(&bytes)
    {
        domain_filter.swap_snapshot(snap);
    }

    let engine = Arc::new(ProtectiveDnsEngine::new(
        dns_cfg.clone(),
        upstream,
        Arc::clone(&domain_filter),
        Some(build_dns_snoop_sink(dns_ipc_sock)),
    ));
    if let Some(domains) = load_snoop_domains(&snoop_domains_path) {
        engine.swap_snoop_domains(domains);
    }
    if let Ok(bytes) = std::fs::read(&ti_cidrs_path)
        && let Ok(parsed) = serde_json::from_slice::<TiCidrsSnapshotFile>(&bytes)
    {
        engine.swap_ti_cidrs(&parsed.cidrs);
    }
    if let Ok(bytes) = std::fs::read(&l7_objects_path)
        && let Ok(parsed) = serde_json::from_slice::<L7ObjectsSnapshotFile>(&bytes)
    {
        engine.swap_l7_objects(parsed.domains, parsed.urls);
    }

    // Периодическая горячая перезагрузка `domains.fwds`, `cidrs.json`, `dns-proxy-config.json`, `l7-objects.json` и `dns-snoop-domains.json` (ArcSwap)
    let reload_filter = Arc::clone(&domain_filter);
    let reload_engine = Arc::clone(&engine);
    let reload_ti_path = ti_snapshot_path.clone();
    let reload_ti_cidrs_path = ti_cidrs_path.clone();
    let reload_cfg_path = cfg_path.clone();
    let reload_snoop_path = snoop_domains_path.clone();
    let reload_l7_obj_path = l7_objects_path.clone();
    tokio::spawn(async move {
        let mut last_ti_mtime = None;
        let mut last_cidrs_mtime = None;
        let mut last_cfg_mtime = None;
        let mut last_snoop_mtime = None;
        let mut last_l7_obj_mtime = None;
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        loop {
            tick.tick().await;
            if let Ok(meta) = tokio::fs::metadata(&reload_l7_obj_path).await
                && let Ok(mt) = meta.modified()
                && last_l7_obj_mtime != Some(mt)
                && let Ok(bytes) = tokio::fs::read(&reload_l7_obj_path).await
                && let Ok(parsed) = serde_json::from_slice::<L7ObjectsSnapshotFile>(&bytes)
            {
                reload_engine.swap_l7_objects(parsed.domains, parsed.urls);
                last_l7_obj_mtime = Some(mt);
            }
            if let Ok(meta) = tokio::fs::metadata(&reload_ti_path).await
                && let Ok(mt) = meta.modified()
                && last_ti_mtime != Some(mt)
                && let Ok(bytes) = tokio::fs::read(&reload_ti_path).await
                && let Some(snap) = SuffixRadixSnapshot::from_bytes(&bytes)
            {
                reload_filter.swap_snapshot(snap);
                last_ti_mtime = Some(mt);
            }
            if let Ok(meta) = tokio::fs::metadata(&reload_ti_cidrs_path).await
                && let Ok(mt) = meta.modified()
                && last_cidrs_mtime != Some(mt)
                && let Ok(bytes) = tokio::fs::read(&reload_ti_cidrs_path).await
                && let Ok(parsed) = serde_json::from_slice::<TiCidrsSnapshotFile>(&bytes)
            {
                reload_engine.swap_ti_cidrs(&parsed.cidrs);
                last_cidrs_mtime = Some(mt);
            }
            if let Ok(meta) = tokio::fs::metadata(&reload_cfg_path).await
                && let Ok(mt) = meta.modified()
                && last_cfg_mtime != Some(mt)
                && let Ok(bytes) = tokio::fs::read(&reload_cfg_path).await
                && let Ok(next_cfg) = serde_json::from_slice::<DnsProxyConfig>(&bytes)
            {
                reload_engine.swap_config(next_cfg);
                last_cfg_mtime = Some(mt);
            }
            if let Ok(meta) = tokio::fs::metadata(&reload_snoop_path).await
                && let Ok(mt) = meta.modified()
                && last_snoop_mtime != Some(mt)
                && let Ok(bytes) = tokio::fs::read(&reload_snoop_path).await
                && let Ok(domains) = serde_json::from_slice::<Vec<String>>(&bytes)
            {
                reload_engine.swap_snoop_domains(domains);
                last_snoop_mtime = Some(mt);
            }
        }
    });

    let default_profile = dns_cfg
        .profiles
        .iter()
        .find(|p| p.source_cidrs.is_empty())
        .or_else(|| dns_cfg.profiles.first());
    let strip_ech = default_profile.is_some_and(|p| p.strip_ech_svcb);
    let policy = DnsClientPolicy {
        profile_id: default_profile.map_or_else(|| "default".to_owned(), |p| p.id.clone()),
        apply_ti_blocking: true,
        block_categories: default_profile
            .map(|p| p.block_categories.clone())
            .unwrap_or_default(),
        strip_ech,
        snoop_domains: vec![],
        blocked_answer_cidrs: default_profile
            .map(|p| p.blocked_answer_cidrs.clone())
            .unwrap_or_default(),
        custom_allowed_domains: vec![],
        custom_blocked_domains: vec![],
    };

    let Ok(udp) = UdpSocket::bind(bind_addr).await else {
        eprintln!("firewall-dns-proxy: не удалось привязать UDP {bind_addr}");
        return ExitCode::FAILURE;
    };
    let Ok(tcp) = TcpListener::bind(bind_addr).await else {
        eprintln!("firewall-dns-proxy: не удалось привязать TCP {bind_addr}");
        return ExitCode::FAILURE;
    };

    // Опциональный DoT (`TCP/853` поверх TLS 1.3 `aws_lc_rs`)
    let explicit_dot = std::env::var("FIREWALL_DOT_LISTEN").ok();
    let dot_addr_opt: Option<SocketAddr> = explicit_dot
        .as_deref()
        .and_then(|s| s.parse().ok())
        .or_else(|| {
            (dns_cfg.dot_port > 0).then(|| SocketAddr::new(bind_addr.ip(), dns_cfg.dot_port))
        });
    let dot_listener_and_acceptor = if let Some(dot_addr) = dot_addr_opt {
        match (
            TcpListener::bind(dot_addr).await,
            build_dot_tls13_acceptor(),
        ) {
            (Ok(l), Ok(acc)) => {
                eprintln!("firewall-dns-proxy DoT TLS 1.3 listening on {dot_addr}");
                Some((l, acc))
            }
            (Err(e), _) => {
                eprintln!("firewall-dns-proxy: DoT bind {dot_addr} пропущен: {e}");
                if explicit_dot.is_some() {
                    return ExitCode::FAILURE;
                }
                None
            }
            (_, Err(e)) => {
                eprintln!("firewall-dns-proxy: ошибка TLS DoT: {e}");
                if explicit_dot.is_some() {
                    return ExitCode::FAILURE;
                }
                None
            }
        }
    } else {
        None
    };

    eprintln!("firewall-dns-proxy listening on UDP/TCP {bind_addr} -> Unbound {upstream}");
    let u_eng = Arc::clone(&engine);
    let u_pol = policy.clone();
    let t_eng = Arc::clone(&engine);
    let t_pol = policy.clone();
    let d_eng = Arc::clone(&engine);
    let d_pol = policy;
    tokio::select! {
        _ = serve_udp_dns(udp, u_eng, u_pol) => {}
        _ = serve_tcp_dns(tcp, t_eng, t_pol) => {}
        _ = async {
            if let Some((dot_tcp, dot_acc)) = dot_listener_and_acceptor {
                let _ = serve_dot_tls13(dot_tcp, dot_acc, d_eng, d_pol).await;
            } else {
                std::future::pending::<()>().await;
            }
        } => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    ExitCode::SUCCESS
}
