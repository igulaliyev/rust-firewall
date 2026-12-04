//! Демон `firewall-dns-proxy` (`UDP/53`, `TCP/53`, `DoT TCP/853` перед loopback `Unbound`).

use std::net::SocketAddr;
use std::sync::Arc;

use firewall_config::DnsProxyConfig;
use firewall_dns_proxy::{DnsClientPolicy, ProtectiveDnsEngine, serve_tcp_dns, serve_udp_dns};
use firewall_ti_ingestor::HotDomainFilter;
use tokio::net::{TcpListener, UdpSocket};

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let bind_addr: SocketAddr = std::env::var("FIREWALL_DNS_LISTEN")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 5354)));
    let upstream: SocketAddr = std::env::var("FIREWALL_UNBOUND_UPSTREAM")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 5353)));

    let engine = Arc::new(ProtectiveDnsEngine::new(
        DnsProxyConfig::default(),
        upstream,
        Arc::new(HotDomainFilter::default()),
        None,
    ));
    let policy = DnsClientPolicy {
        profile_id: "default".to_owned(),
        apply_ti_blocking: true,
        strip_ech: false,
        snoop_domains: vec![],
        blocked_answer_cidrs: vec![],
    };

    let Ok(udp) = UdpSocket::bind(bind_addr).await else {
        eprintln!("firewall-dns-proxy: не удалось привязать UDP {bind_addr}");
        return;
    };
    let Ok(tcp) = TcpListener::bind(bind_addr).await else {
        eprintln!("firewall-dns-proxy: не удалось привязать TCP {bind_addr}");
        return;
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
}
