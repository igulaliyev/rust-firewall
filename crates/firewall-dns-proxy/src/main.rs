//! Демон `firewall-dns-proxy` (`UDP/53`, `TCP/53`, `DoT TCP/853` перед loopback `Unbound`).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use firewall_config::DnsProxyConfig;
use firewall_dns_proxy::{DnsClientPolicy, ProtectiveDnsEngine, serve_tcp_dns, serve_udp_dns};
use firewall_ti_ingestor::{HotDomainFilter, SuffixRadixSnapshot};
use tokio::net::{TcpListener, UdpSocket};

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    let bind_addr: SocketAddr = std::env::var("FIREWALL_DNS_LISTEN")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 5354)));
    let upstream: SocketAddr = std::env::var("FIREWALL_UNBOUND_UPSTREAM")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 5353)));
    let ti_snapshot_path = std::env::var_os("FIREWALL_TI_SNAPSHOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall-ti/domains.fwds"));
    let cfg_path = std::env::var_os("FIREWALL_DNS_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall/dns-proxy-config.json"));

    let dns_cfg: DnsProxyConfig = std::fs::read(&cfg_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();

    let domain_filter = Arc::new(HotDomainFilter::default());
    if let Ok(bytes) = std::fs::read(&ti_snapshot_path)
        && let Some(snap) = SuffixRadixSnapshot::from_bytes(&bytes)
    {
        domain_filter.swap_snapshot(snap);
    }

    // Периодическая горячая перезагрузка суффиксного снапшота TI (lock-free ArcSwap)
    let reload_filter = Arc::clone(&domain_filter);
    let reload_path = ti_snapshot_path.clone();
    tokio::spawn(async move {
        let mut last_mtime = None;
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        loop {
            tick.tick().await;
            if let Ok(meta) = tokio::fs::metadata(&reload_path).await
                && let Ok(mt) = meta.modified()
                && last_mtime != Some(mt)
                && let Ok(bytes) = tokio::fs::read(&reload_path).await
                && let Some(snap) = SuffixRadixSnapshot::from_bytes(&bytes)
            {
                reload_filter.swap_snapshot(snap);
                last_mtime = Some(mt);
            }
        }
    });

    let engine = Arc::new(ProtectiveDnsEngine::new(
        dns_cfg.clone(),
        upstream,
        domain_filter,
        None,
    ));
    let strip_ech = dns_cfg.profiles.first().is_some_and(|p| p.strip_ech_svcb);
    let policy = DnsClientPolicy {
        profile_id: dns_cfg
            .profiles
            .first()
            .map_or_else(|| "default".to_owned(), |p| p.id.clone()),
        apply_ti_blocking: true,
        strip_ech,
        snoop_domains: vec![],
        blocked_answer_cidrs: vec![],
    };

    let Ok(udp) = UdpSocket::bind(bind_addr).await else {
        eprintln!("firewall-dns-proxy: не удалось привязать UDP {bind_addr}");
        return ExitCode::FAILURE;
    };
    let Ok(tcp) = TcpListener::bind(bind_addr).await else {
        eprintln!("firewall-dns-proxy: не удалось привязать TCP {bind_addr}");
        return ExitCode::FAILURE;
    };

    eprintln!("firewall-dns-proxy listening on UDP/TCP {bind_addr} -> Unbound {upstream}");
    let u_eng = Arc::clone(&engine);
    let u_pol = policy.clone();
    let t_eng = Arc::clone(&engine);
    let t_pol = policy;
    tokio::select! {
        _ = serve_udp_dns(udp, u_eng, u_pol) => {}
        _ = serve_tcp_dns(tcp, t_eng, t_pol) => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    ExitCode::SUCCESS
}
