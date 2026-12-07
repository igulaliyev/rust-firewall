//! Двойной источник привязок `(port, MAC, IP)` для `P2 Bridge` (`DAI`, `IP Source Guard`, `NDP Inspection`):
//! 1. Синхронизация локальных аренд `Kea DHCP` (`DhcpLeaseRecord` по UDS);
//! 2. Безопасный (100% safe Rust) пассивный разбор кадров `DHCPv4 ACK` (`UDP 67 -> 68`) и
//!    `DHCPv6 REPLY` (`UDP 547 -> 546`), перехваченных `nflog` с доверенных портов `trusted_dhcp`
//!    (работает в режиме `Transparent Bridge / Bump-in-the-Wire` с внешним DHCP-сервером!).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use firewall_config::StaticBridgeBindingConfig;
use policy_ir::parse_mac_str;
use serde::{Deserialize, Serialize};

use crate::kea_ctrl::DhcpLeaseRecord;

/// Максимальное число активных L2-привязок в таблице `BridgeBindingTable`.
pub const MAX_BRIDGE_DAI_BINDINGS: usize = 16_384;
const MIN_SNOOP_LEASE_SECS: u64 = 60;
const MAX_SNOOP_LEASE_SECS: u64 = 86_400;

/// Источник L2-привязки.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingSource {
    StaticConfig,
    KeaLease,
    DhcpSnoopingNflog,
}

/// Запись привязки `(port, mac, ip)` с временем истечения.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeDaiBinding {
    pub port: String,
    pub mac: [u8; 6],
    pub ip: IpAddr,
    pub source: BindingSource,
    /// `None` для бессрочных статических записей.
    pub expires_at_unix: Option<u64>,
}

/// Результат вычисления дельты для инкрементального обновления `@dai_bindings_v4` / `@ndp_bindings_v6`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BindingSyncDiff {
    pub added_v4: Vec<(String, [u8; 6], Ipv4Addr)>,
    pub removed_v4: Vec<(String, [u8; 6], Ipv4Addr)>,
    pub added_v6: Vec<(String, [u8; 6], Ipv6Addr)>,
    pub removed_v6: Vec<(String, [u8; 6], Ipv6Addr)>,
}

impl BindingSyncDiff {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.added_v4.is_empty()
            && self.removed_v4.is_empty()
            && self.added_v6.is_empty()
            && self.removed_v6.is_empty()
    }

    pub fn merge(&mut self, other: Self) {
        self.added_v4.extend(other.added_v4);
        self.removed_v4.extend(other.removed_v4);
        self.added_v6.extend(other.added_v6);
        self.removed_v6.extend(other.removed_v6);
    }
}

/// Агрегатор и хранилище L2-привязок `DAI` / `IP Source Guard` / `NDP Inspection`.
#[derive(Clone, Debug, Default)]
pub struct BridgeBindingTable {
    entries: BTreeMap<(String, [u8; 6], IpAddr), BridgeDaiBinding>,
}

impl BridgeBindingTable {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Загружает статические привязки из декларативного профиля моста.
    pub fn load_static_bindings(&mut self, bindings: &[StaticBridgeBindingConfig]) {
        for b in bindings {
            let Some(mac) = parse_mac_str(&b.mac) else {
                continue;
            };
            let key = (b.port.clone(), mac, b.ip);
            self.entries.insert(
                key,
                BridgeDaiBinding {
                    port: b.port.clone(),
                    mac,
                    ip: b.ip,
                    source: BindingSource::StaticConfig,
                    expires_at_unix: None,
                },
            );
        }
    }

    /// Пополняет таблицу из локальных аренд `Kea DHCP` (привязка к указанному порту или SVI).
    pub fn ingest_kea_leases(
        &mut self,
        port: &str,
        leases: &[DhcpLeaseRecord],
        now_unix: u64,
    ) -> BindingSyncDiff {
        let mut diff = BindingSyncDiff::default();
        for lease in leases {
            let Some(mac) = parse_mac_str(&lease.hw_address) else {
                continue;
            };
            if lease.valid_lft_sec == 0 {
                continue;
            }
            let binding = BridgeDaiBinding {
                port: port.to_owned(),
                mac,
                ip: lease.ip_address,
                source: BindingSource::KeaLease,
                expires_at_unix: Some(now_unix.saturating_add(u64::from(lease.valid_lft_sec))),
            };
            self.upsert(binding, &mut diff);
        }
        diff
    }

    /// Пополняет таблицу из кадра `nflog`, перехваченного с доверенного порта `trusted_dhcp`.
    pub fn ingest_trusted_dhcp_frame(
        &mut self,
        client_port: &str,
        frame: &[u8],
        now_unix: u64,
    ) -> Option<BindingSyncDiff> {
        let binding = parse_dhcpv4_ack_frame(client_port, frame, now_unix)
            .or_else(|| parse_dhcpv6_reply_frame(client_port, frame, now_unix))?;
        let mut diff = BindingSyncDiff::default();
        self.upsert(binding, &mut diff);
        Some(diff)
    }

    /// Удаляет истёкшие динамические привязки и возвращает дельту на удаление из `nftables`.
    pub fn prune_expired(&mut self, now_unix: u64) -> BindingSyncDiff {
        let mut diff = BindingSyncDiff::default();
        let expired_keys: Vec<_> = self
            .entries
            .iter()
            .filter_map(|(k, v)| {
                if v.expires_at_unix.is_some_and(|exp| exp <= now_unix) {
                    Some(k.clone())
                } else {
                    None
                }
            })
            .collect();
        for k in expired_keys {
            self.entries.remove(&k);
            match k.2 {
                IpAddr::V4(v4) => diff.removed_v4.push((k.0, k.1, v4)),
                IpAddr::V6(v6) => diff.removed_v6.push((k.0, k.1, v6)),
            }
        }
        diff
    }

    #[must_use]
    pub fn contains(&self, port: &str, mac: [u8; 6], ip: IpAddr) -> bool {
        self.entries.contains_key(&(port.to_owned(), mac, ip))
    }

    #[must_use]
    pub fn all_bindings(&self) -> Vec<BridgeDaiBinding> {
        self.entries.values().cloned().collect()
    }

    #[must_use]
    pub fn counts_v4_v6(&self) -> (usize, usize) {
        let mut v4 = 0usize;
        let mut v6 = 0usize;
        for b in self.entries.values() {
            match b.ip {
                IpAddr::V4(_) => v4 += 1,
                IpAddr::V6(_) => v6 += 1,
            }
        }
        (v4, v6)
    }

    /// Возвращает все активные динамические и статические ключи `(port, mac, ip)` для полной ресинхронизации `nftables`.
    #[must_use]
    #[allow(clippy::type_complexity)]
    pub fn export_active_keys(
        &self,
    ) -> (
        Vec<(String, [u8; 6], Ipv4Addr)>,
        Vec<(String, [u8; 6], Ipv6Addr)>,
    ) {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for b in self.entries.values() {
            match b.ip {
                IpAddr::V4(ip4) => v4.push((b.port.clone(), b.mac, ip4)),
                IpAddr::V6(ip6) => v6.push((b.port.clone(), b.mac, ip6)),
            }
        }
        (v4, v6)
    }

    fn upsert(&mut self, binding: BridgeDaiBinding, diff: &mut BindingSyncDiff) {
        let key = (binding.port.clone(), binding.mac, binding.ip);
        if self.entries.len() >= MAX_BRIDGE_DAI_BINDINGS && !self.entries.contains_key(&key) {
            return;
        }
        // Не перезаписываем статические привязки динамическими арендами
        if let Some(existing) = self.entries.get(&key)
            && existing.source == BindingSource::StaticConfig
            && binding.source != BindingSource::StaticConfig
        {
            return;
        }
        let is_new = self.entries.insert(key.clone(), binding).is_none();
        if is_new {
            match key.2 {
                IpAddr::V4(v4) => diff.added_v4.push((key.0, key.1, v4)),
                IpAddr::V6(v6) => diff.added_v6.push((key.0, key.1, v6)),
            }
        }
    }
}

/// Извлекает смещение L3-заголовка и EtherType из кадра Ethernet (поддерживает 0, 1 или 2 VLAN-тега `802.1Q`/`802.1ad`).
fn peel_ethernet_and_vlans(frame: &[u8]) -> Option<([u8; 6], u16, usize)> {
    if frame.len() < 14 {
        return None;
    }
    let dst_mac = [frame[0], frame[1], frame[2], frame[3], frame[4], frame[5]];
    let mut off = 12usize;
    let mut ethertype = u16::from_be_bytes([frame[off], frame[off + 1]]);
    off += 2;
    for _ in 0..2 {
        if ethertype == 0x8100 || ethertype == 0x88A8 {
            if frame.len() < off + 4 {
                return None;
            }
            ethertype = u16::from_be_bytes([frame[off + 2], frame[off + 3]]);
            off += 4;
        } else {
            break;
        }
    }
    Some((dst_mac, ethertype, off))
}

/// Разбирает Ethernet/VLAN + IPv4 + UDP (67->68) + DHCPv4 `ACK` (Option 53 == 5) для подпитки DAI.
#[must_use]
pub fn parse_dhcpv4_ack_frame(port: &str, frame: &[u8], now_unix: u64) -> Option<BridgeDaiBinding> {
    let (_dst_mac, ethertype, l3_off) = peel_ethernet_and_vlans(frame)?;
    if ethertype != 0x0800 || frame.len() < l3_off + 20 {
        return None;
    }
    let ip = &frame[l3_off..];
    if (ip[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(ip[0] & 0x0F) * 4;
    if ihl < 20 || ip.len() < ihl + 8 {
        return None;
    }
    // Отбрасываем IPv4-фрагменты (MF или frag_off != 0)
    let frag = u16::from_be_bytes([ip[6], ip[7]]);
    if (frag & 0x3FFF) != 0 {
        return None;
    }
    if ip[9] != 17 {
        return None;
    }
    let udp = &ip[ihl..];
    let sport = u16::from_be_bytes([udp[0], udp[1]]);
    let dport = u16::from_be_bytes([udp[2], udp[3]]);
    if sport != 67 || dport != 68 {
        return None;
    }
    let bootp = &udp[8..];
    // BOOTP фиксированный заголовок (236 Б) + magic cookie (4 Б) = 240 Б
    if bootp.len() < 240 {
        return None;
    }
    // op == 2 (BOOTREPLY), htype == 1 (Ethernet), hlen == 6
    if bootp[0] != 2 || bootp[1] != 1 || bootp[2] != 6 {
        return None;
    }
    if bootp[236..240] != [99, 130, 83, 99] {
        return None;
    }
    let yiaddr = Ipv4Addr::new(bootp[16], bootp[17], bootp[18], bootp[19]);
    if yiaddr.is_unspecified() || yiaddr.is_broadcast() || yiaddr.is_multicast() {
        return None;
    }
    let chaddr = [
        bootp[28], bootp[29], bootp[30], bootp[31], bootp[32], bootp[33],
    ];
    if chaddr == [0; 6] || (chaddr[0] & 0x01) != 0 {
        return None;
    }

    // Парсим DHCP TLV-опции (Option 53 == 5 DHCPACK, Option 51 lease time)
    let mut pos = 240usize;
    let mut is_ack = false;
    let mut lease_secs: u64 = 3600;
    while pos < bootp.len() {
        let code = bootp[pos];
        pos += 1;
        if code == 0 {
            continue; // Pad
        }
        if code == 255 {
            break; // End
        }
        if pos >= bootp.len() {
            break;
        }
        let len = usize::from(bootp[pos]);
        pos += 1;
        if pos + len > bootp.len() {
            return None;
        }
        let val = &bootp[pos..pos + len];
        if code == 53 && len == 1 && val[0] == 5 {
            is_ack = true;
        } else if code == 51 && len == 4 {
            let secs = u64::from(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            lease_secs = secs.clamp(MIN_SNOOP_LEASE_SECS, MAX_SNOOP_LEASE_SECS);
        }
        pos += len;
    }
    if !is_ack {
        return None;
    }

    Some(BridgeDaiBinding {
        port: port.to_owned(),
        mac: chaddr,
        ip: IpAddr::V4(yiaddr),
        source: BindingSource::DhcpSnoopingNflog,
        expires_at_unix: Some(now_unix.saturating_add(lease_secs)),
    })
}

/// Разбирает Ethernet/VLAN + IPv6 + UDP (547->546) + DHCPv6 `REPLY` (msg-type == 7) для `NDP Inspection`.
#[must_use]
pub fn parse_dhcpv6_reply_frame(
    port: &str,
    frame: &[u8],
    now_unix: u64,
) -> Option<BridgeDaiBinding> {
    let (dst_mac, ethertype, l3_off) = peel_ethernet_and_vlans(frame)?;
    if ethertype != 0x86DD || frame.len() < l3_off + 48 {
        return None;
    }
    let ip6 = &frame[l3_off..];
    if (ip6[0] >> 4) != 6 {
        return None;
    }
    // Строгий запрет IPv6-фрагментов (nexthdr == 44) и требование прямого UDP (17)
    if ip6[6] != 17 {
        return None;
    }
    let udp = &ip6[40..];
    let sport = u16::from_be_bytes([udp[0], udp[1]]);
    let dport = u16::from_be_bytes([udp[2], udp[3]]);
    if sport != 547 || dport != 546 {
        return None;
    }
    let dhcp6 = &udp[8..];
    if dhcp6.len() < 4 || dhcp6[0] != 7 {
        return None; // msg-type 7 = REPLY
    }

    let mut pos = 4usize;
    let mut duid_mac: Option<[u8; 6]> = None;
    let mut assigned_ip6: Option<(Ipv6Addr, u64)> = None;

    while pos + 4 <= dhcp6.len() {
        let opt_code = u16::from_be_bytes([dhcp6[pos], dhcp6[pos + 1]]);
        let opt_len = usize::from(u16::from_be_bytes([dhcp6[pos + 2], dhcp6[pos + 3]]));
        pos += 4;
        if pos + opt_len > dhcp6.len() {
            return None;
        }
        let val = &dhcp6[pos..pos + opt_len];
        // Option 1 (CLIENTID): DUID-LLT (type 1, len >= 14) или DUID-LL (type 3, len >= 10)
        if opt_code == 1 && opt_len >= 10 {
            let duid_type = u16::from_be_bytes([val[0], val[1]]);
            if duid_type == 1 && opt_len >= 14 {
                duid_mac = Some([val[8], val[9], val[10], val[11], val[12], val[13]]);
            } else if duid_type == 3 {
                duid_mac = Some([val[4], val[5], val[6], val[7], val[8], val[9]]);
            }
        }
        // Option 3 (IA_NA): IAID(4) + T1(4) + T2(4) + вложенные опции (Option 5 = IAADDR)
        if opt_code == 3 && opt_len >= 12 {
            let mut sub = 12usize;
            while sub + 4 <= val.len() {
                let sc = u16::from_be_bytes([val[sub], val[sub + 1]]);
                let sl = usize::from(u16::from_be_bytes([val[sub + 2], val[sub + 3]]));
                sub += 4;
                if sub + sl > val.len() {
                    break;
                }
                if sc == 5 && sl >= 24 {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&val[sub..sub + 16]);
                    let addr = Ipv6Addr::from(octets);
                    let valid_lt = u64::from(u32::from_be_bytes([
                        val[sub + 20],
                        val[sub + 21],
                        val[sub + 22],
                        val[sub + 23],
                    ]));
                    if !addr.is_unspecified() && !addr.is_multicast() {
                        assigned_ip6 = Some((
                            addr,
                            valid_lt.clamp(MIN_SNOOP_LEASE_SECS, MAX_SNOOP_LEASE_SECS),
                        ));
                    }
                }
                sub += sl;
            }
        }
        pos += opt_len;
    }

    let (ip6_addr, lease_secs) = assigned_ip6?;
    let mac = duid_mac.unwrap_or(dst_mac);
    if mac == [0; 6] || (mac[0] & 0x01) != 0 {
        return None;
    }

    Some(BridgeDaiBinding {
        port: port.to_owned(),
        mac,
        ip: IpAddr::V6(ip6_addr),
        source: BindingSource::DhcpSnoopingNflog,
        expires_at_unix: Some(now_unix.saturating_add(lease_secs)),
    })
}
