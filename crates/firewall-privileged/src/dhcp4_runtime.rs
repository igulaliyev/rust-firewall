//! Фоновый нативный safe-Rust `DHCPv4 Client` рантайм (`RFC 2131` + `RFC 3442`)
//! и живая синхронизация `dynamic_iface_ips` в `nftables` (`@iface_addr_*`, снятие `fwd-fail-closed-dynamic-*`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use firewall_config::{AddressFamily, InterfaceKind};
use firewall_netlink::{
    NftNetlinkClient, RtNetlinkClient, collect_live_dynamic_iface_ips, compile_policy_to_nft,
    uapi::RT_TABLE_MAIN,
};
use firewall_services::{
    Dhcp4Lease, Dhcp4MsgType, ParsedDhcp4Reply, build_dhcp4_discover, build_dhcp4_release,
    build_dhcp4_request_renewing, build_dhcp4_request_selecting, parse_dhcp4_reply,
};
use ipnet::Ipv4Net;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;

use crate::p1_ops::is_safe_linux_ifname;
use crate::trace_watchdog::SharedDataplaneState;

static XID_SEQ: AtomicU32 = AtomicU32::new(1);

const DHCP4_CLIENT_PORT: u16 = 68;
const DHCP4_SERVER_PORT: u16 = 67;
const DHCP4_MAIN_ROUTE_METRIC: u32 = 200;
const DHCP4_VRF_ROUTE_METRIC: u32 = 100;
const MAX_BACKOFF_SECS: u64 = 32;

#[derive(Clone, Debug)]
struct ManagedDhcpTarget {
    ifname: String,
    hostname: Option<String>,
    target_table_id: u32,
    route_metric: u32,
    extra_multiwan_tables: Vec<u32>,
    pinned_static_v4: BTreeSet<Ipv4Net>,
}

enum ClientPhase {
    Selecting {
        xid: u32,
        retries: u32,
        next_send_unix: u64,
    },
    Requesting {
        xid: u32,
        offer: ParsedDhcp4Reply,
        retries: u32,
        next_send_unix: u64,
    },
    Bound {
        lease: Dhcp4Lease,
    },
    Renewing {
        xid: u32,
        lease: Dhcp4Lease,
        retries: u32,
        next_send_unix: u64,
    },
    Rebinding {
        xid: u32,
        lease: Dhcp4Lease,
        retries: u32,
        next_send_unix: u64,
    },
}

struct IfaceDhcp4Client {
    ifindex: u32,
    mac: [u8; 6],
    sock: UdpSocket,
    phase: ClientPhase,
    installed_lease: Option<Dhcp4Lease>,
}

fn current_unix_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn next_random_xid() -> u32 {
    let mut bytes = [0u8; 4];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom")
        && f.read_exact(&mut bytes).is_ok()
    {
        let v = u32::from_be_bytes(bytes);
        if v != 0 {
            return v;
        }
    }
    let seq = XID_SEQ.fetch_add(1, Ordering::Relaxed);
    let ts = u32::try_from(current_unix_sec() & 0xFFFF_FFFF).unwrap_or(1);
    (ts.rotate_left(7) ^ seq.wrapping_mul(0x9E37_79B1)).max(1)
}

fn backoff_delay_secs(retries: u32) -> u64 {
    let shift = retries.min(5);
    (2u64 << shift).min(MAX_BACKOFF_SECS)
}

fn read_sysfs_ifindex_and_mac(ifname: &str) -> Option<(u32, [u8; 6])> {
    if !is_safe_linux_ifname(ifname) {
        return None;
    }
    let ifindex = std::fs::read_to_string(format!("/sys/class/net/{ifname}/ifindex"))
        .ok()?
        .trim()
        .parse::<u32>()
        .ok()?;
    let mac_str = std::fs::read_to_string(format!("/sys/class/net/{ifname}/address")).ok()?;
    let mut mac = [0u8; 6];
    let parts: Vec<&str> = mac_str.trim().split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    for (idx, part) in parts.iter().enumerate() {
        mac[idx] = u8::from_str_radix(part, 16).ok()?;
    }
    if mac == [0u8; 6] || (mac[0] & 0x01) != 0 {
        return None;
    }
    Some((ifindex, mac))
}

fn open_dhcp4_iface_socket(ifname: &str) -> std::io::Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    #[cfg(target_os = "linux")]
    let _ = sock.set_reuse_port(true);
    sock.set_broadcast(true)?;
    #[cfg(target_os = "linux")]
    sock.bind_device(Some(ifname.as_bytes()))?;
    sock.set_nonblocking(true)?;
    let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, DHCP4_CLIENT_PORT);
    sock.bind(&bind_addr.into())?;
    UdpSocket::from_std(std::net::UdpSocket::from(sock))
}

/// Проверяет актуальные динамические IP интерфейсов ядра (`RTM_GETADDR`) и при изменении
/// атомарно перекомпилирует `table inet` (`@iface_addr_*` и снятие/возврат `fwd-fail-closed-dynamic-*`).
pub async fn sync_and_recompile_dynamic_ips_if_changed(
    dp_state: &Arc<Mutex<SharedDataplaneState>>,
) -> Result<bool, String> {
    let mut st = dp_state.lock().await;
    let (Some(ir), Some(env)) = (st.last_ir.clone(), st.last_env.clone()) else {
        return Ok(false);
    };
    let has_dyn = ir
        .network
        .ordered_interfaces
        .iter()
        .any(|i| i.dhcp4_client || i.wan_slaac || i.kind == InterfaceKind::Pppoe);
    if !has_dyn {
        return Ok(false);
    }

    let net_for_probe = ir.network.clone();
    let live_dyn =
        tokio::task::spawn_blocking(move || collect_live_dynamic_iface_ips(&net_for_probe))
            .await
            .map_err(|e| format!("collect_live_dynamic_iface_ips join error: {e}"))?;

    let mut next_env = env;
    let mut changed = false;
    for iface in &ir.network.ordered_interfaces {
        if !(iface.dhcp4_client || iface.wan_slaac || iface.kind == InterfaceKind::Pppoe) {
            continue;
        }
        let new_ips = live_dyn.get(&iface.name).cloned().unwrap_or_default();
        let old_ips = next_env
            .dynamic_iface_ips
            .get(&iface.name)
            .cloned()
            .unwrap_or_default();
        if new_ips != old_ips {
            changed = true;
            if new_ips.is_empty() {
                next_env.dynamic_iface_ips.remove(&iface.name);
            } else {
                next_env
                    .dynamic_iface_ips
                    .insert(iface.name.clone(), new_ips);
            }
        }
    }
    if !changed {
        return Ok(false);
    }

    let table_name = st.table_name.clone();
    let compiled_inet = compile_policy_to_nft(&ir, &next_env, &table_name)
        .map_err(|e| format!("dynamic IP nft compile failed: {e}"))?;
    let nl_lock = Arc::clone(&st.netlink_lock);
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        let _guard = nl_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut nft = NftNetlinkClient::open().map_err(|e| format!("nft open: {e}"))?;
        nft.shadow_dry_run(&compiled_inet)
            .map_err(|e| format!("nft dynamic shadow_dry_run: {e}"))?;
        nft.apply_atomic(&compiled_inet)
            .map_err(|e| format!("nft dynamic apply_atomic: {e}"))?;
        Ok(())
    })
    .await
    .map_err(|e| format!("nft dynamic apply join error: {e}"))??;

    st.last_env = Some(next_env);
    Ok(true)
}

async fn install_lease_to_kernel(
    nl_lock: Arc<std::sync::Mutex<()>>,
    ifindex: u32,
    lease: Dhcp4Lease,
    target: ManagedDhcpTarget,
) -> Result<(), String> {
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        let _guard = nl_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut rt = RtNetlinkClient::open().map_err(|e| format!("rt open: {e}"))?;
        rt.ensure_dynamic_ipv4_address(
            ifindex,
            lease.address,
            lease.lease_time_sec,
            lease.t1_renew_sec,
        )
        .map_err(|e| format!("ensure_dynamic_ipv4_address: {e}"))?;
        let _ = rt.flush_dhcp_ipv4_routes_for_oif(ifindex);
        if let Some(gw) = lease.router
            && let Ok(default_net) = Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0)
        {
            let _ = rt.ensure_dhcp_ipv4_route(
                default_net,
                Some(gw),
                ifindex,
                target.target_table_id,
                target.route_metric,
            );
            for extra_tbl in &target.extra_multiwan_tables {
                let _ = rt.ensure_dhcp_ipv4_route(
                    default_net,
                    Some(gw),
                    ifindex,
                    *extra_tbl,
                    DHCP4_VRF_ROUTE_METRIC,
                );
            }
        }
        for (dst, gw) in &lease.classless_routes {
            let _ = rt.ensure_dhcp_ipv4_route(
                *dst,
                *gw,
                ifindex,
                target.target_table_id,
                target.route_metric,
            );
        }
        Ok(())
    })
    .await
    .map_err(|e| format!("install_lease join error: {e}"))?
}

async fn cleanup_lease_from_kernel(
    nl_lock: Arc<std::sync::Mutex<()>>,
    ifindex: u32,
    lease_addr: Option<Ipv4Net>,
    preserve_ip: bool,
) {
    let _ = tokio::task::spawn_blocking(move || {
        let _guard = nl_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Ok(mut rt) = RtNetlinkClient::open() else {
            return;
        };
        let _ = rt.flush_dhcp_ipv4_routes_for_oif(ifindex);
        if !preserve_ip && let Some(addr) = lease_addr {
            let _ = rt.delete_ipv4_address(ifindex, addr);
        }
    })
    .await;
}

/// Запускает фоновую задачу встроенного safe-Rust DHCPv4-клиента и периодической синхронизации `dynamic_iface_ips`.
pub fn spawn_dhcp4_client_loop(dp_state: Weak<Mutex<SharedDataplaneState>>) {
    tokio::spawn(async move {
        let builtin_disabled =
            std::env::var("FW_DISABLE_BUILTIN_DHCP4_CLIENT").is_ok_and(|v| v == "1");
        let mut clients: BTreeMap<String, IfaceDhcp4Client> = BTreeMap::new();
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut tick_count: u64 = 0;
        let mut recv_buf = [0u8; 2048];

        loop {
            tick.tick().await;
            tick_count = tick_count.wrapping_add(1);
            let Some(dp_arc) = dp_state.upgrade() else {
                break;
            };

            let (targets, nl_lock, all_pinned_v4) = {
                let st = dp_arc.lock().await;
                let standby = st.last_env.as_ref().is_some_and(|e| e.ha_standby);
                let mut map: BTreeMap<String, ManagedDhcpTarget> = BTreeMap::new();
                let mut pinned_by_iface: BTreeMap<String, BTreeSet<Ipv4Net>> = BTreeMap::new();
                if let Some(ir) = st.last_ir.as_ref() {
                    for iface in &ir.network.ordered_interfaces {
                        let static_v4: BTreeSet<Ipv4Net> = iface
                            .node_addresses
                            .iter()
                            .filter_map(|n| match n {
                                ipnet::IpNet::V4(v4) => Some(*v4),
                                ipnet::IpNet::V6(_) => None,
                            })
                            .collect();
                        pinned_by_iface.insert(iface.name.clone(), static_v4.clone());
                        if standby
                            || !iface.dhcp4_client
                            || matches!(
                                iface.kind,
                                InterfaceKind::VrfMgmt
                                    | InterfaceKind::VrfTelemetry
                                    | InterfaceKind::VrfTenant
                                    | InterfaceKind::Bridge
                                    | InterfaceKind::Erspan
                                    | InterfaceKind::Loopback
                            )
                        {
                            continue;
                        }
                        let (target_table_id, route_metric) = iface
                            .master_vrf
                            .as_deref()
                            .and_then(|vrf_name| ir.network.by_name.get(vrf_name))
                            .and_then(|vrf| vrf.vrf_table_id)
                            .map_or((u32::from(RT_TABLE_MAIN), DHCP4_MAIN_ROUTE_METRIC), |tbl| {
                                (tbl, DHCP4_VRF_ROUTE_METRIC)
                            });
                        let extra_multiwan_tables: Vec<u32> = ir
                            .routing
                            .gateways
                            .iter()
                            .filter(|gw| {
                                gw.interface == iface.name
                                    && gw.family == AddressFamily::Ipv4
                                    && gw.nexthop.is_none()
                            })
                            .map(|gw| gw.table_id)
                            .collect();
                        map.insert(
                            iface.name.clone(),
                            ManagedDhcpTarget {
                                ifname: iface.name.clone(),
                                hostname: None,
                                target_table_id,
                                route_metric,
                                extra_multiwan_tables,
                                pinned_static_v4: static_v4,
                            },
                        );
                    }
                }
                (map, Arc::clone(&st.netlink_lock), pinned_by_iface)
            };

            if builtin_disabled {
                clients.clear();
                if tick_count % 3 == 0 {
                    let _ = sync_and_recompile_dynamic_ips_if_changed(&dp_arc).await;
                }
                continue;
            }

            // 1. Остановка и очистка клиентов на интерфейсах, где DHCPv4 отключён / узел в HA Standby
            let stale_names: Vec<String> = clients
                .keys()
                .filter(|name| !targets.contains_key(*name))
                .cloned()
                .collect();
            for stale_name in stale_names {
                if let Some(client) = clients.remove(&stale_name) {
                    let pinned_set = all_pinned_v4.get(&stale_name);
                    if let Some(lease) = client.installed_lease {
                        let is_pinned = pinned_set.is_some_and(|s| s.contains(&lease.address));
                        if !is_pinned {
                            let target_dst = lease.server_id.unwrap_or(Ipv4Addr::BROADCAST);
                            let rel_pkt = build_dhcp4_release(
                                next_random_xid(),
                                client.mac,
                                lease.address.addr(),
                                lease.server_id,
                            );
                            let _ = client
                                .sock
                                .send_to(
                                    &rel_pkt,
                                    SocketAddr::V4(SocketAddrV4::new(
                                        target_dst,
                                        DHCP4_SERVER_PORT,
                                    )),
                                )
                                .await;
                        }
                        cleanup_lease_from_kernel(
                            Arc::clone(&nl_lock),
                            client.ifindex,
                            Some(lease.address),
                            is_pinned,
                        )
                        .await;
                    }
                }
            }

            let now = current_unix_sec();
            let mut need_nft_sync = false;

            // 2. Инициализация новых DHCPv4-клиентов
            for target in targets.values() {
                if clients.contains_key(&target.ifname) {
                    continue;
                }
                let Some((ifindex, mac)) = read_sysfs_ifindex_and_mac(&target.ifname) else {
                    continue;
                };
                let Ok(sock) = open_dhcp4_iface_socket(&target.ifname) else {
                    continue;
                };
                clients.insert(
                    target.ifname.clone(),
                    IfaceDhcp4Client {
                        ifindex,
                        mac,
                        sock,
                        phase: ClientPhase::Selecting {
                            xid: next_random_xid(),
                            retries: 0,
                            next_send_unix: now,
                        },
                        installed_lease: None,
                    },
                );
            }

            // 3. Обработка таймеров, отправки пакетов и входящих ответов для каждого интерфейса
            for (ifname, target) in &targets {
                let Some(client) = clients.get_mut(ifname) else {
                    continue;
                };
                let bcast_dst =
                    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, DHCP4_SERVER_PORT));

                // 3a. Переходы по таймерам (T1 -> Renewing, T2 -> Rebinding, Expiry -> Selecting)
                match &client.phase {
                    ClientPhase::Bound { lease } => {
                        if now >= lease.expiry_deadline_unix() {
                            let expired = lease.address;
                            let preserve = target.pinned_static_v4.contains(&expired);
                            cleanup_lease_from_kernel(
                                Arc::clone(&nl_lock),
                                client.ifindex,
                                Some(expired),
                                preserve,
                            )
                            .await;
                            client.installed_lease = None;
                            client.phase = ClientPhase::Selecting {
                                xid: next_random_xid(),
                                retries: 0,
                                next_send_unix: now,
                            };
                            need_nft_sync = true;
                        } else if now >= lease.t2_deadline_unix() {
                            client.phase = ClientPhase::Rebinding {
                                xid: next_random_xid(),
                                lease: lease.clone(),
                                retries: 0,
                                next_send_unix: now,
                            };
                        } else if now >= lease.t1_deadline_unix() {
                            client.phase = ClientPhase::Renewing {
                                xid: next_random_xid(),
                                lease: lease.clone(),
                                retries: 0,
                                next_send_unix: now,
                            };
                        }
                    }
                    ClientPhase::Renewing { lease, .. } => {
                        if now >= lease.expiry_deadline_unix() {
                            let expired = lease.address;
                            let preserve = target.pinned_static_v4.contains(&expired);
                            cleanup_lease_from_kernel(
                                Arc::clone(&nl_lock),
                                client.ifindex,
                                Some(expired),
                                preserve,
                            )
                            .await;
                            client.installed_lease = None;
                            client.phase = ClientPhase::Selecting {
                                xid: next_random_xid(),
                                retries: 0,
                                next_send_unix: now,
                            };
                            need_nft_sync = true;
                        } else if now >= lease.t2_deadline_unix() {
                            client.phase = ClientPhase::Rebinding {
                                xid: next_random_xid(),
                                lease: lease.clone(),
                                retries: 0,
                                next_send_unix: now,
                            };
                        }
                    }
                    ClientPhase::Rebinding { lease, .. } => {
                        if now >= lease.expiry_deadline_unix() {
                            let expired = lease.address;
                            let preserve = target.pinned_static_v4.contains(&expired);
                            cleanup_lease_from_kernel(
                                Arc::clone(&nl_lock),
                                client.ifindex,
                                Some(expired),
                                preserve,
                            )
                            .await;
                            client.installed_lease = None;
                            client.phase = ClientPhase::Selecting {
                                xid: next_random_xid(),
                                retries: 0,
                                next_send_unix: now,
                            };
                            need_nft_sync = true;
                        }
                    }
                    ClientPhase::Selecting { .. } | ClientPhase::Requesting { .. } => {}
                }

                // 3b. Отправка запланированного запроса (Discover / Request)
                match &mut client.phase {
                    ClientPhase::Selecting {
                        xid,
                        retries,
                        next_send_unix,
                    } if now >= *next_send_unix => {
                        let pkt =
                            build_dhcp4_discover(*xid, client.mac, target.hostname.as_deref());
                        let _ = client.sock.send_to(&pkt, bcast_dst).await;
                        *next_send_unix = now.saturating_add(backoff_delay_secs(*retries));
                        *retries = retries.saturating_add(1);
                    }
                    ClientPhase::Requesting {
                        xid,
                        offer,
                        retries,
                        next_send_unix,
                    } if now >= *next_send_unix => {
                        if *retries >= 4 {
                            client.phase = ClientPhase::Selecting {
                                xid: next_random_xid(),
                                retries: 0,
                                next_send_unix: now,
                            };
                        } else {
                            let pkt = build_dhcp4_request_selecting(
                                *xid,
                                client.mac,
                                offer.yiaddr,
                                offer.server_id,
                                target.hostname.as_deref(),
                            );
                            let _ = client.sock.send_to(&pkt, bcast_dst).await;
                            *next_send_unix = now.saturating_add(backoff_delay_secs(*retries));
                            *retries = retries.saturating_add(1);
                        }
                    }
                    ClientPhase::Renewing {
                        xid,
                        lease,
                        retries,
                        next_send_unix,
                    } if now >= *next_send_unix => {
                        let dst = lease.server_id.map_or(bcast_dst, |sid| {
                            SocketAddr::V4(SocketAddrV4::new(sid, DHCP4_SERVER_PORT))
                        });
                        let pkt = build_dhcp4_request_renewing(
                            *xid,
                            client.mac,
                            lease.address.addr(),
                            lease.server_id.is_none(),
                            target.hostname.as_deref(),
                        );
                        let _ = client.sock.send_to(&pkt, dst).await;
                        *next_send_unix = now.saturating_add(backoff_delay_secs(*retries));
                        *retries = retries.saturating_add(1);
                    }
                    ClientPhase::Rebinding {
                        xid,
                        lease,
                        retries,
                        next_send_unix,
                    } if now >= *next_send_unix => {
                        let pkt = build_dhcp4_request_renewing(
                            *xid,
                            client.mac,
                            lease.address.addr(),
                            true,
                            target.hostname.as_deref(),
                        );
                        let _ = client.sock.send_to(&pkt, bcast_dst).await;
                        *next_send_unix = now.saturating_add(backoff_delay_secs(*retries));
                        *retries = retries.saturating_add(1);
                    }
                    _ => {}
                }

                // 3c. Неблокирующий дренаж входящих пакетов DHCP (Offer / Ack / Nak)
                for _ in 0..8 {
                    match client.sock.try_recv_from(&mut recv_buf) {
                        Ok((n, _peer)) if n >= 240 => {
                            let expected_xid = match &client.phase {
                                ClientPhase::Selecting { xid, .. }
                                | ClientPhase::Requesting { xid, .. }
                                | ClientPhase::Renewing { xid, .. }
                                | ClientPhase::Rebinding { xid, .. } => *xid,
                                ClientPhase::Bound { .. } => continue,
                            };
                            let Some(reply) =
                                parse_dhcp4_reply(&recv_buf[..n], expected_xid, client.mac)
                            else {
                                continue;
                            };
                            match (&client.phase, reply.msg_type) {
                                (ClientPhase::Selecting { xid, .. }, Dhcp4MsgType::Offer) => {
                                    let req_xid = *xid;
                                    let req_pkt = build_dhcp4_request_selecting(
                                        req_xid,
                                        client.mac,
                                        reply.yiaddr,
                                        reply.server_id,
                                        target.hostname.as_deref(),
                                    );
                                    let _ = client.sock.send_to(&req_pkt, bcast_dst).await;
                                    client.phase = ClientPhase::Requesting {
                                        xid: req_xid,
                                        offer: reply,
                                        retries: 1,
                                        next_send_unix: now.saturating_add(2),
                                    };
                                }
                                (
                                    ClientPhase::Requesting { .. }
                                    | ClientPhase::Renewing { .. }
                                    | ClientPhase::Rebinding { .. },
                                    Dhcp4MsgType::Ack,
                                ) => {
                                    if let Some(new_lease) = reply.into_lease(now) {
                                        let prev_addr =
                                            client.installed_lease.as_ref().map(|l| l.address);
                                        if install_lease_to_kernel(
                                            Arc::clone(&nl_lock),
                                            client.ifindex,
                                            new_lease.clone(),
                                            target.clone(),
                                        )
                                        .await
                                        .is_ok()
                                        {
                                            if let Some(old_net) = prev_addr
                                                && old_net != new_lease.address
                                                && !target.pinned_static_v4.contains(&old_net)
                                            {
                                                let nl_del = Arc::clone(&nl_lock);
                                                let ifidx = client.ifindex;
                                                let _ = tokio::task::spawn_blocking(move || {
                                                    let _g = nl_del.lock().unwrap_or_else(
                                                        std::sync::PoisonError::into_inner,
                                                    );
                                                    if let Ok(mut rt) = RtNetlinkClient::open() {
                                                        let _ =
                                                            rt.delete_ipv4_address(ifidx, old_net);
                                                    }
                                                })
                                                .await;
                                            }
                                            client.installed_lease = Some(new_lease.clone());
                                            client.phase = ClientPhase::Bound { lease: new_lease };
                                            need_nft_sync = true;
                                        }
                                    }
                                }
                                (
                                    ClientPhase::Requesting { .. }
                                    | ClientPhase::Renewing { .. }
                                    | ClientPhase::Rebinding { .. },
                                    Dhcp4MsgType::Nak,
                                ) => {
                                    if let Some(old_lease) = client.installed_lease.take() {
                                        let preserve =
                                            target.pinned_static_v4.contains(&old_lease.address);
                                        cleanup_lease_from_kernel(
                                            Arc::clone(&nl_lock),
                                            client.ifindex,
                                            Some(old_lease.address),
                                            preserve,
                                        )
                                        .await;
                                        need_nft_sync = true;
                                    }
                                    client.phase = ClientPhase::Selecting {
                                        xid: next_random_xid(),
                                        retries: 0,
                                        next_send_unix: now.saturating_add(1),
                                    };
                                }
                                _ => {}
                            }
                        }
                        Ok(_) => continue,
                        Err(ref io_e) if io_e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(_) => break,
                    }
                }
            }

            if need_nft_sync || tick_count % 3 == 0 {
                let _ = sync_and_recompile_dynamic_ips_if_changed(&dp_arc).await;
            }
        }
    });
}

/// Выполняет одиночный полный цикл `DISCOVER -> OFFER -> REQUEST -> ACK` поверх переданного UDP-сокета.
/// Используется для детерминированного тестирования сетевого обмена без привилегий `CAP_NET_ADMIN`.
pub async fn exchange_dhcp4_handshake_on_socket(
    sock: &UdpSocket,
    server_addr: SocketAddr,
    mac: [u8; 6],
    hostname: Option<&str>,
    now_unix: u64,
    timeout: Duration,
) -> Option<Dhcp4Lease> {
    let xid = next_random_xid();
    let disc = build_dhcp4_discover(xid, mac, hostname);
    sock.send_to(&disc, server_addr).await.ok()?;

    let mut buf = [0u8; 2048];
    let offer = loop {
        let (n, _peer) = tokio::time::timeout(timeout, sock.recv_from(&mut buf))
            .await
            .ok()?
            .ok()?;
        if let Some(reply) = parse_dhcp4_reply(&buf[..n], xid, mac)
            && reply.msg_type == Dhcp4MsgType::Offer
        {
            break reply;
        }
    };

    let req = build_dhcp4_request_selecting(xid, mac, offer.yiaddr, offer.server_id, hostname);
    sock.send_to(&req, server_addr).await.ok()?;

    loop {
        let (n, _peer) = tokio::time::timeout(timeout, sock.recv_from(&mut buf))
            .await
            .ok()?
            .ok()?;
        if let Some(reply) = parse_dhcp4_reply(&buf[..n], xid, mac) {
            if reply.msg_type == Dhcp4MsgType::Ack {
                return reply.into_lease(now_unix);
            }
            if reply.msg_type == Dhcp4MsgType::Nak {
                return None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_mock_server_reply(
        req: &[u8],
        msg_type: Dhcp4MsgType,
        yiaddr: Ipv4Addr,
        server_id: Ipv4Addr,
        router: Ipv4Addr,
    ) -> Vec<u8> {
        let mut resp = vec![0u8; 240];
        resp[0] = 2; // BOOTREPLY
        resp[1] = 1;
        resp[2] = 6;
        resp[4..8].copy_from_slice(&req[4..8]); // echo xid
        resp[16..20].copy_from_slice(&yiaddr.octets());
        resp[28..34].copy_from_slice(&req[28..34]); // echo chaddr
        resp[236..240].copy_from_slice(&[99, 130, 83, 99]);
        // Option 53 (Msg Type)
        resp.extend_from_slice(&[53, 1, msg_type as u8]);
        // Option 1 (Subnet Mask /24)
        resp.extend_from_slice(&[1, 4, 255, 255, 255, 0]);
        // Option 3 (Router)
        resp.extend_from_slice(&[3, 4]);
        resp.extend_from_slice(&router.octets());
        // Option 54 (Server ID)
        resp.extend_from_slice(&[54, 4]);
        resp.extend_from_slice(&server_id.octets());
        // Option 51 (Lease Time = 3600s)
        resp.extend_from_slice(&[51, 4]);
        resp.extend_from_slice(&3600u32.to_be_bytes());
        resp.push(255);
        resp.resize(300, 0);
        resp
    }

    #[tokio::test]
    async fn dhcp4_udp_discover_offer_request_ack_handshake_succeeds_over_loopback() {
        let server_sock = UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind mock dhcp server: {e}"));
        let server_addr = server_sock
            .local_addr()
            .unwrap_or_else(|e| panic!("server local_addr: {e}"));
        let client_sock = UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind mock dhcp client: {e}"));

        let offered_ip = Ipv4Addr::new(192, 168, 100, 77);
        let server_id = Ipv4Addr::new(192, 168, 100, 1);
        let router = Ipv4Addr::new(192, 168, 100, 1);

        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n1, peer1) = server_sock
                .recv_from(&mut buf)
                .await
                .unwrap_or_else(|e| panic!("recv discover: {e}"));
            let offer = build_mock_server_reply(
                &buf[..n1],
                Dhcp4MsgType::Offer,
                offered_ip,
                server_id,
                router,
            );
            let _ = server_sock.send_to(&offer, peer1).await;

            let (n2, peer2) = server_sock
                .recv_from(&mut buf)
                .await
                .unwrap_or_else(|e| panic!("recv request: {e}"));
            let ack = build_mock_server_reply(
                &buf[..n2],
                Dhcp4MsgType::Ack,
                offered_ip,
                server_id,
                router,
            );
            let _ = server_sock.send_to(&ack, peer2).await;
        });

        let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
        let lease = exchange_dhcp4_handshake_on_socket(
            &client_sock,
            server_addr,
            mac,
            Some("edge-fw"),
            1_750_000_000,
            Duration::from_secs(2),
        )
        .await
        .unwrap_or_else(|| panic!("expected DHCPv4 lease from loopback mock server"));

        let _ = srv_task.await;
        assert_eq!(lease.address.to_string(), "192.168.100.77/24");
        assert_eq!(lease.router, Some(router));
        assert_eq!(lease.server_id, Some(server_id));
        assert_eq!(lease.lease_time_sec, 3600);
        assert_eq!(lease.t1_renew_sec, 1800);
    }
}
