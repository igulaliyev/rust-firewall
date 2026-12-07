//! Pure safe-Rust `DHCPv4 Client` кодек и парсер аренд (`RFC 2131` + `RFC 3442 Option 121`).
//!
//! Предназначен для автономного получения IPv4-адресов и маршрутов на WAN/Mgmt интерфейсах
//! без внешних процессов (`Zero-Shell`) и без `unsafe`.

use std::net::Ipv4Addr;

use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};

const DHCP_HEADER_LEN: usize = 240;
const DHCP_MIN_PACKET_LEN: usize = 300;
const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
const DHCP_FLAG_BROADCAST: u16 = 0x8000;

const OPT_PAD: u8 = 0;
const OPT_SUBNET_MASK: u8 = 1;
const OPT_ROUTER: u8 = 3;
const OPT_DNS_SERVERS: u8 = 6;
const OPT_HOSTNAME: u8 = 12;
const OPT_REQUESTED_IP: u8 = 50;
const OPT_LEASE_TIME: u8 = 51;
const OPT_OVERLOAD: u8 = 52;
const OPT_MSG_TYPE: u8 = 53;
const OPT_SERVER_ID: u8 = 54;
const OPT_PARAM_REQ_LIST: u8 = 55;
const OPT_MAX_MSG_SIZE: u8 = 57;
const OPT_RENEWAL_T1: u8 = 58;
const OPT_REBINDING_T2: u8 = 59;
const OPT_CLIENT_ID: u8 = 61;
const OPT_CLASSLESS_STATIC_ROUTES: u8 = 121;
const OPT_END: u8 = 255;

const MIN_LEASE_TIME_SEC: u32 = 60;
const MAX_LEASE_TIME_SEC: u32 = 31_536_000;
const DEFAULT_LEASE_TIME_SEC: u32 = 3_600;
const MAX_CLASSLESS_ROUTES: usize = 32;

/// Типы сообщений DHCPv4 (`RFC 2131` Option 53).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum Dhcp4MsgType {
    Discover = 1,
    Offer = 2,
    Request = 3,
    Decline = 4,
    Ack = 5,
    Nak = 6,
    Release = 7,
}

impl Dhcp4MsgType {
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Discover),
            2 => Some(Self::Offer),
            3 => Some(Self::Request),
            4 => Some(Self::Decline),
            5 => Some(Self::Ack),
            6 => Some(Self::Nak),
            7 => Some(Self::Release),
            _ => None,
        }
    }
}

/// Подтверждённая аренда DHCPv4 (`DHCPACK`), готовая к установке через `rtnetlink`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dhcp4Lease {
    pub address: Ipv4Net,
    pub server_id: Option<Ipv4Addr>,
    pub router: Option<Ipv4Addr>,
    /// Дополнительные маршруты `RFC 3442 Option 121` (исключая `0.0.0.0/0`, вынесенный в `router`).
    pub classless_routes: Vec<(Ipv4Net, Option<Ipv4Addr>)>,
    /// DNS-серверы из Option 6 (хранятся только для диагностики, не подменяют локальный DNSSEC-рекурсор).
    pub dns_servers: Vec<Ipv4Addr>,
    pub lease_time_sec: u32,
    pub t1_renew_sec: u32,
    pub t2_rebind_sec: u32,
    pub obtained_at_unix: u64,
}

impl Dhcp4Lease {
    #[must_use]
    pub const fn t1_deadline_unix(&self) -> u64 {
        self.obtained_at_unix
            .saturating_add(self.t1_renew_sec as u64)
    }

    #[must_use]
    pub const fn t2_deadline_unix(&self) -> u64 {
        self.obtained_at_unix
            .saturating_add(self.t2_rebind_sec as u64)
    }

    #[must_use]
    pub const fn expiry_deadline_unix(&self) -> u64 {
        self.obtained_at_unix
            .saturating_add(self.lease_time_sec as u64)
    }

    #[must_use]
    pub fn remaining_valid_sec(&self, now_unix: u64) -> u32 {
        let rem = self.expiry_deadline_unix().saturating_sub(now_unix);
        u32::try_from(rem).unwrap_or(u32::MAX)
    }
}

/// Разобранный ответ DHCPv4-сервера (`DHCPOFFER`, `DHCPACK`, `DHCPNAK`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedDhcp4Reply {
    pub xid: u32,
    pub msg_type: Dhcp4MsgType,
    pub yiaddr: Ipv4Addr,
    pub siaddr: Ipv4Addr,
    pub chaddr_mac: [u8; 6],
    pub subnet_mask: Option<Ipv4Addr>,
    pub routers: Vec<Ipv4Addr>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub server_id: Option<Ipv4Addr>,
    pub lease_time_sec: Option<u32>,
    pub t1_sec: Option<u32>,
    pub t2_sec: Option<u32>,
    pub classless_routes: Vec<(Ipv4Net, Option<Ipv4Addr>)>,
}

impl ParsedDhcp4Reply {
    /// Преобразует подтверждённый `DHCPACK` в валидную аренду `Dhcp4Lease`.
    #[must_use]
    pub fn into_lease(self, now_unix: u64) -> Option<Dhcp4Lease> {
        if self.msg_type != Dhcp4MsgType::Ack {
            return None;
        }
        if !is_valid_client_ipv4(self.yiaddr) {
            return None;
        }
        let prefix_len = match self.subnet_mask {
            Some(mask) => contiguous_mask_to_prefix(mask)?,
            None => 24,
        };
        let address = Ipv4Net::new(self.yiaddr, prefix_len).ok()?;

        let lease_time_sec = self
            .lease_time_sec
            .unwrap_or(DEFAULT_LEASE_TIME_SEC)
            .clamp(MIN_LEASE_TIME_SEC, MAX_LEASE_TIME_SEC);
        let default_t2 = ((u64::from(lease_time_sec) * 7) / 8).max(2);
        let t2_cap = lease_time_sec.saturating_sub(1).max(1);
        let t2_rebind_sec = self
            .t2_sec
            .unwrap_or_else(|| u32::try_from(default_t2).unwrap_or(t2_cap))
            .clamp(2.min(t2_cap), t2_cap);
        let t1_cap = t2_rebind_sec.saturating_sub(1).max(1);
        let t1_renew_sec = self
            .t1_sec
            .unwrap_or((lease_time_sec / 2).max(1))
            .clamp(1, t1_cap);

        // RFC 3442: при наличии Option 121 маршруты из Option 3 игнорируются в пользу Option 121.
        let (router, classless_routes) = if !self.classless_routes.is_empty() {
            let mut default_gw = None;
            let mut extra = Vec::new();
            for (dst, gw) in self.classless_routes {
                if dst.prefix_len() == 0 && dst.network().is_unspecified() {
                    if default_gw.is_none() {
                        default_gw = gw;
                    }
                } else {
                    extra.push((dst, gw));
                }
            }
            (default_gw, extra)
        } else {
            let first_gw = self
                .routers
                .into_iter()
                .find(|ip| is_valid_gateway_ipv4(*ip));
            (first_gw, Vec::new())
        };

        let server_id = self
            .server_id
            .filter(|ip| is_valid_gateway_ipv4(*ip))
            .or_else(|| is_valid_gateway_ipv4(self.siaddr).then_some(self.siaddr));

        Some(Dhcp4Lease {
            address,
            server_id,
            router,
            classless_routes,
            dns_servers: self.dns_servers,
            lease_time_sec,
            t1_renew_sec,
            t2_rebind_sec,
            obtained_at_unix: now_unix,
        })
    }
}

/// Строит пакет `DHCPDISCOVER` (`flags = 0x8000` Broadcast, Option 53/55/57/61 + опциональный Hostname).
#[must_use]
pub fn build_dhcp4_discover(xid: u32, mac: [u8; 6], hostname: Option<&str>) -> Vec<u8> {
    let mut pkt = begin_bootrequest(xid, mac, Ipv4Addr::UNSPECIFIED, true);
    push_opt(&mut pkt, OPT_MSG_TYPE, &[Dhcp4MsgType::Discover as u8]);
    push_client_common_opts(&mut pkt, mac, hostname);
    finish_dhcp_packet(&mut pkt);
    pkt
}

/// Строит `DHCPREQUEST` в состоянии `SELECTING` (после `DHCPOFFER`, с Option 50 и Option 54).
#[must_use]
pub fn build_dhcp4_request_selecting(
    xid: u32,
    mac: [u8; 6],
    requested_ip: Ipv4Addr,
    server_id: Option<Ipv4Addr>,
    hostname: Option<&str>,
) -> Vec<u8> {
    let mut pkt = begin_bootrequest(xid, mac, Ipv4Addr::UNSPECIFIED, true);
    push_opt(&mut pkt, OPT_MSG_TYPE, &[Dhcp4MsgType::Request as u8]);
    push_opt(&mut pkt, OPT_REQUESTED_IP, &requested_ip.octets());
    if let Some(sid) = server_id {
        push_opt(&mut pkt, OPT_SERVER_ID, &sid.octets());
    }
    push_client_common_opts(&mut pkt, mac, hostname);
    finish_dhcp_packet(&mut pkt);
    pkt
}

/// Строит `DHCPREQUEST` в состоянии `RENEWING` (`broadcast = false`) или `REBINDING` (`broadcast = true`).
/// Согласно `RFC 2131 §4.3.6` (Table 5), `ciaddr` заполнен текущим IP, а Option 50 и Option 54 не включаются.
#[must_use]
pub fn build_dhcp4_request_renewing(
    xid: u32,
    mac: [u8; 6],
    ciaddr: Ipv4Addr,
    broadcast: bool,
    hostname: Option<&str>,
) -> Vec<u8> {
    let mut pkt = begin_bootrequest(xid, mac, ciaddr, broadcast);
    push_opt(&mut pkt, OPT_MSG_TYPE, &[Dhcp4MsgType::Request as u8]);
    push_client_common_opts(&mut pkt, mac, hostname);
    finish_dhcp_packet(&mut pkt);
    pkt
}

/// Строит `DHCPRELEASE` для добровольного освобождения аренды перед отключением DHCPv4-клиента.
#[must_use]
pub fn build_dhcp4_release(
    xid: u32,
    mac: [u8; 6],
    ciaddr: Ipv4Addr,
    server_id: Option<Ipv4Addr>,
) -> Vec<u8> {
    let mut pkt = begin_bootrequest(xid, mac, ciaddr, false);
    push_opt(&mut pkt, OPT_MSG_TYPE, &[Dhcp4MsgType::Release as u8]);
    if let Some(sid) = server_id {
        push_opt(&mut pkt, OPT_SERVER_ID, &sid.octets());
    }
    let mut client_id = [0u8; 7];
    client_id[0] = 1;
    client_id[1..7].copy_from_slice(&mac);
    push_opt(&mut pkt, OPT_CLIENT_ID, &client_id);
    finish_dhcp_packet(&mut pkt);
    pkt
}

/// Разбирает входящий `BOOTREPLY` и строго проверяет `xid`, `chaddr` и magic cookie.
#[must_use]
pub fn parse_dhcp4_reply(
    pkt: &[u8],
    expected_xid: u32,
    expected_mac: [u8; 6],
) -> Option<ParsedDhcp4Reply> {
    if pkt.len() < DHCP_HEADER_LEN {
        return None;
    }
    if pkt[0] != 2 || pkt[1] != 1 || pkt[2] != 6 {
        return None;
    }
    if pkt[236..240] != DHCP_MAGIC_COOKIE {
        return None;
    }
    let xid = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if xid != expected_xid {
        return None;
    }
    let mut chaddr_mac = [0u8; 6];
    chaddr_mac.copy_from_slice(&pkt[28..34]);
    if chaddr_mac != expected_mac {
        return None;
    }

    let yiaddr = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let siaddr = Ipv4Addr::new(pkt[20], pkt[21], pkt[22], pkt[23]);

    let mut acc = OptionAccumulator::default();
    parse_option_slice(&pkt[DHCP_HEADER_LEN..], &mut acc, true)?;
    if (acc.overload & 0x01) != 0 {
        parse_option_slice(&pkt[108..236], &mut acc, false)?;
    }
    if (acc.overload & 0x02) != 0 {
        parse_option_slice(&pkt[44..108], &mut acc, false)?;
    }

    let msg_type = acc.msg_type?;
    Some(ParsedDhcp4Reply {
        xid,
        msg_type,
        yiaddr,
        siaddr,
        chaddr_mac,
        subnet_mask: acc.subnet_mask,
        routers: acc.routers,
        dns_servers: acc.dns_servers,
        server_id: acc.server_id,
        lease_time_sec: acc.lease_time_sec,
        t1_sec: acc.t1_sec,
        t2_sec: acc.t2_sec,
        classless_routes: acc.classless_routes,
    })
}

#[derive(Default)]
struct OptionAccumulator {
    msg_type: Option<Dhcp4MsgType>,
    subnet_mask: Option<Ipv4Addr>,
    routers: Vec<Ipv4Addr>,
    dns_servers: Vec<Ipv4Addr>,
    server_id: Option<Ipv4Addr>,
    lease_time_sec: Option<u32>,
    t1_sec: Option<u32>,
    t2_sec: Option<u32>,
    overload: u8,
    classless_routes: Vec<(Ipv4Net, Option<Ipv4Addr>)>,
}

fn parse_option_slice(
    opts: &[u8],
    acc: &mut OptionAccumulator,
    allow_overload: bool,
) -> Option<()> {
    let mut i = 0usize;
    while i < opts.len() {
        let code = opts[i];
        i += 1;
        if code == OPT_PAD {
            continue;
        }
        if code == OPT_END {
            break;
        }
        if i >= opts.len() {
            return None;
        }
        let len = usize::from(opts[i]);
        i += 1;
        if i.saturating_add(len) > opts.len() {
            return None;
        }
        let val = &opts[i..i + len];
        i += len;

        match code {
            OPT_MSG_TYPE if val.len() == 1 => {
                acc.msg_type = Dhcp4MsgType::from_u8(val[0]);
            }
            OPT_SUBNET_MASK if val.len() == 4 => {
                acc.subnet_mask = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
            }
            OPT_ROUTER if val.len() >= 4 && val.len() % 4 == 0 => {
                for chunk in val.chunks_exact(4).take(8) {
                    acc.routers
                        .push(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]));
                }
            }
            OPT_DNS_SERVERS if val.len() >= 4 && val.len() % 4 == 0 => {
                for chunk in val.chunks_exact(4).take(8) {
                    acc.dns_servers
                        .push(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]));
                }
            }
            OPT_LEASE_TIME if val.len() == 4 => {
                acc.lease_time_sec = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            }
            OPT_SERVER_ID if val.len() == 4 => {
                acc.server_id = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
            }
            OPT_RENEWAL_T1 if val.len() == 4 => {
                acc.t1_sec = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            }
            OPT_REBINDING_T2 if val.len() == 4 => {
                acc.t2_sec = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            }
            OPT_OVERLOAD if allow_overload && val.len() == 1 => {
                acc.overload = val[0] & 0x03;
            }
            OPT_CLASSLESS_STATIC_ROUTES => {
                parse_classless_static_routes(val, &mut acc.classless_routes);
            }
            _ => {}
        }
    }
    Some(())
}

fn parse_classless_static_routes(val: &[u8], out: &mut Vec<(Ipv4Net, Option<Ipv4Addr>)>) {
    let mut pos = 0usize;
    while pos < val.len() && out.len() < MAX_CLASSLESS_ROUTES {
        let prefix_len = val[pos];
        pos += 1;
        if prefix_len > 32 {
            break;
        }
        let sig_octets = usize::from(prefix_len.div_ceil(8));
        if pos.saturating_add(sig_octets).saturating_add(4) > val.len() {
            break;
        }
        let mut dst_octets = [0u8; 4];
        dst_octets[..sig_octets].copy_from_slice(&val[pos..pos + sig_octets]);
        pos += sig_octets;
        let gw_raw = Ipv4Addr::new(val[pos], val[pos + 1], val[pos + 2], val[pos + 3]);
        pos += 4;
        let Ok(net) = Ipv4Net::new(Ipv4Addr::from(dst_octets), prefix_len) else {
            continue;
        };
        let gw = if gw_raw.is_unspecified() {
            None
        } else if is_valid_gateway_ipv4(gw_raw) {
            Some(gw_raw)
        } else {
            continue;
        };
        out.push((net.trunc(), gw));
    }
}

fn begin_bootrequest(xid: u32, mac: [u8; 6], ciaddr: Ipv4Addr, broadcast: bool) -> Vec<u8> {
    let mut pkt = vec![0u8; DHCP_HEADER_LEN];
    pkt[0] = 1; // BOOTREQUEST
    pkt[1] = 1; // Ethernet
    pkt[2] = 6; // MAC length
    pkt[3] = 0; // hops
    pkt[4..8].copy_from_slice(&xid.to_be_bytes());
    if broadcast {
        pkt[10..12].copy_from_slice(&DHCP_FLAG_BROADCAST.to_be_bytes());
    }
    pkt[12..16].copy_from_slice(&ciaddr.octets());
    pkt[28..34].copy_from_slice(&mac);
    pkt[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
    pkt
}

fn push_client_common_opts(pkt: &mut Vec<u8>, mac: [u8; 6], hostname: Option<&str>) {
    let mut client_id = [0u8; 7];
    client_id[0] = 1;
    client_id[1..7].copy_from_slice(&mac);
    push_opt(pkt, OPT_CLIENT_ID, &client_id);
    push_opt(pkt, OPT_MAX_MSG_SIZE, &1500u16.to_be_bytes());
    push_opt(
        pkt,
        OPT_PARAM_REQ_LIST,
        &[
            OPT_SUBNET_MASK,
            OPT_ROUTER,
            OPT_DNS_SERVERS,
            15, // Domain Name
            28, // Broadcast Address
            OPT_LEASE_TIME,
            OPT_RENEWAL_T1,
            OPT_REBINDING_T2,
            OPT_CLASSLESS_STATIC_ROUTES,
        ],
    );
    if let Some(raw_host) = hostname {
        let sanitized: Vec<u8> = raw_host
            .bytes()
            .filter(|b| b.is_ascii_alphanumeric() || *b == b'-')
            .take(63)
            .collect();
        if !sanitized.is_empty() {
            push_opt(pkt, OPT_HOSTNAME, &sanitized);
        }
    }
}

fn push_opt(pkt: &mut Vec<u8>, code: u8, data: &[u8]) {
    if let Ok(len) = u8::try_from(data.len()) {
        pkt.push(code);
        pkt.push(len);
        pkt.extend_from_slice(data);
    }
}

fn finish_dhcp_packet(pkt: &mut Vec<u8>) {
    pkt.push(OPT_END);
    if pkt.len() < DHCP_MIN_PACKET_LEN {
        pkt.resize(DHCP_MIN_PACKET_LEN, 0);
    }
}

fn contiguous_mask_to_prefix(mask: Ipv4Addr) -> Option<u8> {
    let raw = u32::from(mask);
    let inv = !raw;
    let prefix = raw.leading_ones();
    if prefix == 0 || prefix > 32 || (inv.wrapping_add(1) & inv) != 0 {
        return None;
    }
    u8::try_from(prefix).ok()
}

const fn is_valid_client_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && ip.octets()[0] < 240
}

const fn is_valid_gateway_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && ip.octets()[0] < 240
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_bootreply(
        xid: u32,
        mac: [u8; 6],
        yiaddr: Ipv4Addr,
        msg_type: Dhcp4MsgType,
        extra_opts: &[(u8, &[u8])],
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; DHCP_HEADER_LEN];
        pkt[0] = 2; // BOOTREPLY
        pkt[1] = 1;
        pkt[2] = 6;
        pkt[4..8].copy_from_slice(&xid.to_be_bytes());
        pkt[16..20].copy_from_slice(&yiaddr.octets());
        pkt[28..34].copy_from_slice(&mac);
        pkt[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
        push_opt(&mut pkt, OPT_MSG_TYPE, &[msg_type as u8]);
        for (code, data) in extra_opts {
            push_opt(&mut pkt, *code, data);
        }
        finish_dhcp_packet(&mut pkt);
        pkt
    }

    fn collect_option_codes(pkt: &[u8]) -> Vec<u8> {
        let mut codes = Vec::new();
        let mut i = DHCP_HEADER_LEN;
        while i < pkt.len() {
            let code = pkt[i];
            i += 1;
            if code == OPT_PAD {
                continue;
            }
            if code == OPT_END {
                break;
            }
            if i >= pkt.len() {
                break;
            }
            let len = usize::from(pkt[i]);
            i += 1 + len;
            codes.push(code);
        }
        codes
    }

    #[test]
    fn builds_compliant_discover_request_renew_and_release_packets() {
        let mac = [0x00, 0x15, 0x5d, 0x01, 0x46, 0x08];
        let disc = build_dhcp4_discover(0x1122_3344, mac, Some("edge-fw-01"));
        assert!(disc.len() >= DHCP_MIN_PACKET_LEN);
        assert_eq!(disc[0], 1);
        assert_eq!(&disc[10..12], &DHCP_FLAG_BROADCAST.to_be_bytes());
        let disc_codes = collect_option_codes(&disc);
        assert!(disc_codes.contains(&OPT_MSG_TYPE));
        assert!(disc_codes.contains(&OPT_CLIENT_ID));
        assert!(disc_codes.contains(&OPT_PARAM_REQ_LIST));
        assert!(disc_codes.contains(&OPT_HOSTNAME));

        let req_sel = build_dhcp4_request_selecting(
            0x1122_3344,
            mac,
            Ipv4Addr::new(192, 168, 1, 70),
            Some(Ipv4Addr::new(192, 168, 1, 1)),
            Some("edge-fw-01"),
        );
        let sel_codes = collect_option_codes(&req_sel);
        assert!(sel_codes.contains(&OPT_REQUESTED_IP));
        assert!(sel_codes.contains(&OPT_SERVER_ID));
        assert_eq!(&req_sel[12..16], &[0, 0, 0, 0]);

        let req_ren = build_dhcp4_request_renewing(
            0x5566_7788,
            mac,
            Ipv4Addr::new(192, 168, 1, 70),
            false,
            None,
        );
        assert_eq!(&req_ren[10..12], &[0, 0]);
        assert_eq!(&req_ren[12..16], &[192, 168, 1, 70]);
        let ren_codes = collect_option_codes(&req_ren);
        assert!(!ren_codes.contains(&OPT_REQUESTED_IP));
        assert!(!ren_codes.contains(&OPT_SERVER_ID));

        let rel = build_dhcp4_release(
            0x99aa_bbcc,
            mac,
            Ipv4Addr::new(192, 168, 1, 70),
            Some(Ipv4Addr::new(192, 168, 1, 1)),
        );
        assert_eq!(&rel[12..16], &[192, 168, 1, 70]);
        assert!(collect_option_codes(&rel).contains(&OPT_SERVER_ID));
    }

    #[test]
    fn parses_ack_and_rfc3442_classless_static_routes_and_rejects_bad_replies() {
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
        let xid = 0xdead_beef;
        let ack_pkt = make_bootreply(
            xid,
            mac,
            Ipv4Addr::new(203, 0, 113, 42),
            Dhcp4MsgType::Ack,
            &[
                (OPT_SUBNET_MASK, &[255, 255, 255, 0]),
                (OPT_ROUTER, &[203, 0, 113, 1]),
                (OPT_SERVER_ID, &[203, 0, 113, 254]),
                (OPT_DNS_SERVERS, &[1, 1, 1, 1, 9, 9, 9, 9]),
                (OPT_LEASE_TIME, &7200u32.to_be_bytes()),
            ],
        );
        let parsed = parse_dhcp4_reply(&ack_pkt, xid, mac)
            .unwrap_or_else(|| panic!("expected valid DHCPACK"));
        let lease = parsed
            .into_lease(1_750_000_000)
            .unwrap_or_else(|| panic!("expected valid Dhcp4Lease"));
        assert_eq!(lease.address.to_string(), "203.0.113.42/24");
        assert_eq!(lease.router, Some(Ipv4Addr::new(203, 0, 113, 1)));
        assert_eq!(lease.server_id, Some(Ipv4Addr::new(203, 0, 113, 254)));
        assert_eq!(lease.lease_time_sec, 7200);
        assert_eq!(lease.t1_renew_sec, 3600);
        assert_eq!(lease.t2_rebind_sec, 6300);
        assert_eq!(lease.dns_servers.len(), 2);

        // Wrong XID or wrong MAC must be rejected
        assert!(parse_dhcp4_reply(&ack_pkt, xid ^ 1, mac).is_none());
        assert!(parse_dhcp4_reply(&ack_pkt, xid, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02]).is_none());

        // Non-contiguous subnet mask must be rejected in into_lease
        let bad_mask_pkt = make_bootreply(
            xid,
            mac,
            Ipv4Addr::new(10, 0, 0, 5),
            Dhcp4MsgType::Ack,
            &[(OPT_SUBNET_MASK, &[255, 0, 255, 0])],
        );
        let bad_parsed = parse_dhcp4_reply(&bad_mask_pkt, xid, mac)
            .unwrap_or_else(|| panic!("reply parses before lease validation"));
        assert!(bad_parsed.into_lease(1_750_000_000).is_none());

        // RFC 3442 Option 121 overrides Option 3 router and preserves extra classless routes
        // Entry 1: 0.0.0.0/0 -> 198.51.100.1  ([0, 198, 51, 100, 1])
        // Entry 2: 10.20.0.0/16 -> 198.51.100.2 ([16, 10, 20, 198, 51, 100, 2])
        let opt121 = [0u8, 198, 51, 100, 1, 16, 10, 20, 198, 51, 100, 2];
        let rfc3442_pkt = make_bootreply(
            xid,
            mac,
            Ipv4Addr::new(198, 51, 100, 50),
            Dhcp4MsgType::Ack,
            &[
                (OPT_SUBNET_MASK, &[255, 255, 255, 0]),
                (OPT_ROUTER, &[198, 51, 100, 254]),
                (OPT_CLASSLESS_STATIC_ROUTES, &opt121),
            ],
        );
        let lease3442 = parse_dhcp4_reply(&rfc3442_pkt, xid, mac)
            .and_then(|r| r.into_lease(1_750_000_000))
            .unwrap_or_else(|| panic!("expected RFC 3442 lease"));
        assert_eq!(lease3442.router, Some(Ipv4Addr::new(198, 51, 100, 1)));
        assert_eq!(lease3442.classless_routes.len(), 1);
        assert_eq!(lease3442.classless_routes[0].0.to_string(), "10.20.0.0/16");
        assert_eq!(
            lease3442.classless_routes[0].1,
            Some(Ipv4Addr::new(198, 51, 100, 2))
        );
    }
}
