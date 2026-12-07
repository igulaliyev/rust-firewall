//! Pure-Rust `NETLINK_GENERIC` клиент для ядерного `WireGuard` (`WG_CMD_SET_DEVICE`)
//! и `ETHTOOL_GENL` (отключение `GRO`/`LRO` и симметричный ключ Toeplitz RSS под inline IPS).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::NetlinkError;
use crate::nl_wire::{NetlinkProto, NetlinkSocket, NlBuf, iter_nlas};
use crate::uapi::{
    AF_INET, AF_INET6, CTRL_ATTR_FAMILY_ID, CTRL_ATTR_FAMILY_NAME, CTRL_CMD_GETFAMILY,
    ETHTOOL_A_HEADER_DEV_NAME, ETHTOOL_GENL_NAME, ETHTOOL_GENL_VERSION, ETHTOOL_MSG_FEATURES_SET,
    GENL_ID_CTRL, NLM_F_ACK, NLM_F_ACK_TLVS, NLM_F_DUMP, NLM_F_REQUEST, WG_CMD_GET_DEVICE,
    WG_CMD_SET_DEVICE, WG_GENL_NAME, WG_GENL_VERSION, WGALLOWEDIP_A_CIDR_MASK,
    WGALLOWEDIP_A_FAMILY, WGALLOWEDIP_A_IPADDR, WGDEVICE_A_FLAGS, WGDEVICE_A_FWMARK,
    WGDEVICE_A_IFINDEX, WGDEVICE_A_IFNAME, WGDEVICE_A_LISTEN_PORT, WGDEVICE_A_PEERS,
    WGDEVICE_A_PRIVATE_KEY, WGDEVICE_A_PUBLIC_KEY, WGDEVICE_F_REPLACE_PEERS, WGPEER_A_ALLOWEDIPS,
    WGPEER_A_ENDPOINT, WGPEER_A_LAST_HANDSHAKE_TIME, WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL,
    WGPEER_A_PRESHARED_KEY, WGPEER_A_PUBLIC_KEY, WGPEER_A_RX_BYTES, WGPEER_A_TX_BYTES,
};

/// Живое runtime-состояние пира WireGuard из `WG_CMD_GET_DEVICE` (без утечки сырых секретов).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WgPeerRuntimeStatus {
    pub public_key_b64: String,
    pub has_preshared_key: bool,
    pub endpoint: Option<SocketAddr>,
    pub persistent_keepalive_sec: u16,
    pub last_handshake_unix: Option<u64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub allowed_ips: Vec<IpNet>,
}

/// Живое runtime-состояние устройства WireGuard из `WG_CMD_GET_DEVICE` (приватный ключ НИКОГДА не возвращается).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WgDeviceRuntimeStatus {
    pub ifname: String,
    pub ifindex: Option<u32>,
    pub public_key_b64: Option<String>,
    pub listen_port: u16,
    pub fwmark: u32,
    pub peers: Vec<WgPeerRuntimeStatus>,
}

/// Описание пира для `WG_CMD_SET_DEVICE`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WgPeerNetlinkSpec {
    pub public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub endpoint: Option<SocketAddr>,
    pub allowed_ips: Vec<IpNet>,
    pub persistent_keepalive_sec: u16,
}

const fn default_replace_peers() -> bool {
    true
}

/// Описание устройства для `WG_CMD_SET_DEVICE` (приватный ключ в `Zeroizing`).
#[derive(Clone, Serialize, Deserialize)]
pub struct WgDeviceNetlinkSpec {
    pub ifname: String,
    pub private_key: Option<Zeroizing<[u8; 32]>>,
    pub listen_port: u16,
    pub fwmark: u32,
    #[serde(default = "default_replace_peers")]
    pub replace_peers: bool,
    pub peers: Vec<WgPeerNetlinkSpec>,
}

impl std::fmt::Debug for WgDeviceNetlinkSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WgDeviceNetlinkSpec")
            .field("ifname", &self.ifname)
            .field(
                "private_key",
                &self.private_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("listen_port", &self.listen_port)
            .field("fwmark", &self.fwmark)
            .field("peers_count", &self.peers.len())
            .finish()
    }
}

/// Симметричный 40-байтный ключ Toeplitz RSS (обеспечивает попадание обоих направлений 5-tuple в одну очередь NIC).
pub const SYMMETRIC_TOEPLITZ_RSS_KEY: [u8; 40] = [
    0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a,
    0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a,
    0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a, 0x6d, 0x5a,
];

/// Pure-Rust `NETLINK_GENERIC` клиент.
pub struct GenlClient {
    sock: NetlinkSocket,
}

impl GenlClient {
    pub fn open() -> Result<Self, NetlinkError> {
        Ok(Self {
            sock: NetlinkSocket::open(NetlinkProto::Generic, 0)?,
        })
    }

    /// Разрешает динамический идентификатор семейства Generic Netlink (`"wireguard"`, `"ethtool"`).
    pub fn resolve_family_id(&mut self, family_name: &str) -> Result<u16, NetlinkError> {
        let mut buf = NlBuf::new();
        let seq = self.sock.next_seq();
        let m = buf.begin_nlmsg(GENL_ID_CTRL, NLM_F_REQUEST, seq);
        buf.push_genlmsghdr(CTRL_CMD_GETFAMILY, 1);
        buf.attr_str(CTRL_ATTR_FAMILY_NAME, family_name);
        buf.end_nlmsg(m);

        let replies = self.sock.dump(buf.as_slice(), seq)?;
        for (_t, payload) in replies {
            if payload.len() < 4 {
                continue;
            }
            if let Ok(nlas) = iter_nlas(&payload[4..]) {
                for a in nlas {
                    if a.attr_type == CTRL_ATTR_FAMILY_ID && a.payload.len() == 2 {
                        return Ok(u16::from_ne_bytes([a.payload[0], a.payload[1]]));
                    }
                }
            }
        }
        Err(NetlinkError::CompileError(format!(
            "Generic Netlink семейство '{family_name}' не зарегистрировано в ядре"
        )))
    }

    /// Применяет конфигурацию WireGuard (`WG_CMD_SET_DEVICE`) напрямую в ядро без CLI `wg`.
    pub fn set_wireguard_device(&mut self, spec: &WgDeviceNetlinkSpec) -> Result<(), NetlinkError> {
        let family_id = self.resolve_family_id(WG_GENL_NAME)?;
        let seq = self.sock.next_seq();
        let msg = encode_wg_set_device_msg(family_id, spec, seq);
        self.sock.transact_ack(&msg, &[seq])
    }

    /// Читает живое состояние устройства и пиров WireGuard через `WG_CMD_GET_DEVICE` (multipart coalescing,
    /// без возврата приватного ключа и сырого PSK).
    pub fn get_wireguard_device(
        &mut self,
        ifname: &str,
    ) -> Result<WgDeviceRuntimeStatus, NetlinkError> {
        let family_id = self.resolve_family_id(WG_GENL_NAME)?;
        let mut buf = NlBuf::new();
        let seq = self.sock.next_seq();
        let m = buf.begin_nlmsg(family_id, NLM_F_REQUEST | NLM_F_DUMP, seq);
        buf.push_genlmsghdr(WG_CMD_GET_DEVICE, WG_GENL_VERSION);
        buf.attr_str(WGDEVICE_A_IFNAME, ifname);
        buf.end_nlmsg(m);

        let replies = self.sock.dump(buf.as_slice(), seq)?;
        let payloads: Vec<&[u8]> = replies.iter().map(|(_, p)| p.as_slice()).collect();
        parse_wg_get_device_replies(ifname, &payloads)
    }

    /// Отключает `rx-gro` / `rx-lro` на порту через `ETHTOOL_GENL` перед запуском inline IPS.
    pub fn disable_gro_lro(&mut self, ifname: &str) -> Result<(), NetlinkError> {
        let family_id = self.resolve_family_id(ETHTOOL_GENL_NAME)?;
        let seq = self.sock.next_seq();
        let msg = encode_ethtool_disable_gro_lro_msg(family_id, ifname, seq);
        self.sock.transact_ack(&msg, &[seq])
    }
}

/// Сериализует `WG_CMD_SET_DEVICE` (приватный ключ, `listen_port`, `IFLA_WG_FWMARK`, пиры и `preshared_key`).
#[must_use]
pub fn encode_wg_set_device_msg(family_id: u16, spec: &WgDeviceNetlinkSpec, seq: u32) -> Vec<u8> {
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(family_id, NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS, seq);
    buf.push_genlmsghdr(WG_CMD_SET_DEVICE, WG_GENL_VERSION);
    buf.attr_str(WGDEVICE_A_IFNAME, &spec.ifname);
    // При полном коммите политики атомарно заменяем пиров (`WGDEVICE_F_REPLACE_PEERS`);
    // при фоновой ~2-минутной ротации PSK Rosenpass обновляем ключи in-place БЕЗ разрыва сессий!
    if spec.replace_peers {
        buf.attr_ne32(WGDEVICE_A_FLAGS, WGDEVICE_F_REPLACE_PEERS);
    }
    if let Some(pk) = &spec.private_key {
        buf.attr(WGDEVICE_A_PRIVATE_KEY, &pk[..]);
    }
    if spec.listen_port > 0 {
        buf.attr_ne16(WGDEVICE_A_LISTEN_PORT, spec.listen_port);
    }
    if spec.replace_peers || spec.fwmark > 0 {
        buf.attr_ne32(WGDEVICE_A_FWMARK, spec.fwmark);
    }

    if !spec.peers.is_empty() {
        buf.nested(WGDEVICE_A_PEERS, |peers_nla| {
            for (idx, peer) in spec.peers.iter().enumerate() {
                let item_type = u16::try_from(idx + 1).unwrap_or(1);
                peers_nla.nested(item_type, |p| {
                    p.attr(WGPEER_A_PUBLIC_KEY, &peer.public_key);
                    if let Some(psk) = &peer.preshared_key {
                        p.attr(WGPEER_A_PRESHARED_KEY, psk);
                    }
                    if let Some(ep) = peer.endpoint {
                        let sockaddr = encode_sockaddr(ep);
                        p.attr(WGPEER_A_ENDPOINT, &sockaddr);
                    }
                    if peer.persistent_keepalive_sec > 0 {
                        p.attr_ne16(
                            WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL,
                            peer.persistent_keepalive_sec,
                        );
                    }
                    if !peer.allowed_ips.is_empty() {
                        p.nested(WGPEER_A_ALLOWEDIPS, |aips| {
                            for (aidx, net) in peer.allowed_ips.iter().enumerate() {
                                let at = u16::try_from(aidx + 1).unwrap_or(1);
                                aips.nested(at, |a| match net {
                                    IpNet::V4(v4) => {
                                        a.attr_ne16(WGALLOWEDIP_A_FAMILY, u16::from(AF_INET));
                                        a.attr(WGALLOWEDIP_A_IPADDR, &v4.network().octets());
                                        a.attr_u8(WGALLOWEDIP_A_CIDR_MASK, v4.prefix_len());
                                    }
                                    IpNet::V6(v6) => {
                                        a.attr_ne16(WGALLOWEDIP_A_FAMILY, u16::from(AF_INET6));
                                        a.attr(WGALLOWEDIP_A_IPADDR, &v6.network().octets());
                                        a.attr_u8(WGALLOWEDIP_A_CIDR_MASK, v6.prefix_len());
                                    }
                                });
                            }
                        });
                    }
                });
            }
        });
    }
    buf.end_nlmsg(m);
    buf.into_vec()
}

fn encode_sockaddr(ep: SocketAddr) -> Vec<u8> {
    match ep {
        SocketAddr::V4(v4) => {
            // struct sockaddr_in (16 байт)
            let mut out = vec![0u8; 16];
            out[0..2].copy_from_slice(&u16::from(AF_INET).to_ne_bytes());
            out[2..4].copy_from_slice(&v4.port().to_be_bytes());
            out[4..8].copy_from_slice(&v4.ip().octets());
            out
        }
        SocketAddr::V6(v6) => {
            // struct sockaddr_in6 (28 байт)
            let mut out = vec![0u8; 28];
            out[0..2].copy_from_slice(&u16::from(AF_INET6).to_ne_bytes());
            out[2..4].copy_from_slice(&v6.port().to_be_bytes());
            out[8..24].copy_from_slice(&v6.ip().octets());
            out
        }
    }
}

/// Сериализует `ETHTOOL_MSG_FEATURES_SET` для отключения `rx-gro` и `rx-lro` (NOMASK bitset).
#[must_use]
pub fn encode_ethtool_disable_gro_lro_msg(family_id: u16, ifname: &str, seq: u32) -> Vec<u8> {
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(family_id, NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS, seq);
    buf.push_genlmsghdr(ETHTOOL_MSG_FEATURES_SET, ETHTOOL_GENL_VERSION);
    buf.nested(1, |hdr| {
        // ETHTOOL_A_FEATURES_HEADER = 1
        hdr.attr_str(ETHTOOL_A_HEADER_DEV_NAME, ifname);
    });
    buf.nested(2, |wanted| {
        // ETHTOOL_A_FEATURES_WANTED = 2; ETHTOOL_A_BITSET_BITS = 3
        wanted.nested(3, |bits| {
            for feat in ["rx-gro", "rx-lro"] {
                bits.nested(1, |bit| {
                    // ETHTOOL_A_BITSET_BITS_BIT = 1; NAME = 2 (VALUE отсутствует => 0 / выкл)
                    bit.attr_str(2, feat);
                });
            }
        });
    });
    buf.end_nlmsg(m);
    buf.into_vec()
}

fn decode_sockaddr(raw: &[u8]) -> Option<SocketAddr> {
    if raw.len() < 16 {
        return None;
    }
    let fam = u16::from_ne_bytes([raw[0], raw[1]]);
    let port = u16::from_be_bytes([raw[2], raw[3]]);
    if fam == u16::from(AF_INET) {
        let ip = Ipv4Addr::new(raw[4], raw[5], raw[6], raw[7]);
        Some(SocketAddr::new(IpAddr::V4(ip), port))
    } else if fam == u16::from(AF_INET6) && raw.len() >= 28 {
        let mut octs = [0u8; 16];
        octs.copy_from_slice(&raw[8..24]);
        Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octs)), port))
    } else {
        None
    }
}

/// Разбирает multipart-ответы `WG_CMD_GET_DEVICE`, склеивая пиров и их `allowed_ips` по `public_key`.
/// Приватный ключ (`WGDEVICE_A_PRIVATE_KEY`) и сырой `WGPEER_A_PRESHARED_KEY` намеренно НЕ сохраняются.
pub fn parse_wg_get_device_replies(
    requested_ifname: &str,
    genl_payloads: &[&[u8]],
) -> Result<WgDeviceRuntimeStatus, NetlinkError> {
    let mut status = WgDeviceRuntimeStatus {
        ifname: requested_ifname.to_owned(),
        ..Default::default()
    };
    let mut peer_order: Vec<String> = Vec::new();
    let mut peers_by_key: BTreeMap<String, WgPeerRuntimeStatus> = BTreeMap::new();

    for payload in genl_payloads {
        if payload.len() < 4 {
            continue;
        }
        let nlas = iter_nlas(&payload[4..])?;
        for attr in nlas {
            match attr.attr_type {
                WGDEVICE_A_IFINDEX if attr.payload.len() == 4 => {
                    status.ifindex = Some(u32::from_ne_bytes([
                        attr.payload[0],
                        attr.payload[1],
                        attr.payload[2],
                        attr.payload[3],
                    ]));
                }
                WGDEVICE_A_IFNAME => {
                    let s = String::from_utf8_lossy(attr.payload)
                        .trim_end_matches('\0')
                        .to_owned();
                    if !s.is_empty() {
                        status.ifname = s;
                    }
                }
                WGDEVICE_A_PUBLIC_KEY if attr.payload.len() == 32 => {
                    if attr.payload.iter().any(|&b| b != 0) {
                        status.public_key_b64 = Some(B64.encode(attr.payload));
                    }
                }
                WGDEVICE_A_PRIVATE_KEY => {
                    // Запрет экспозиции приватного ключа устройства WireGuard
                }
                WGDEVICE_A_LISTEN_PORT if attr.payload.len() == 2 => {
                    status.listen_port = u16::from_ne_bytes([attr.payload[0], attr.payload[1]]);
                }
                WGDEVICE_A_FWMARK if attr.payload.len() == 4 => {
                    status.fwmark = u32::from_ne_bytes([
                        attr.payload[0],
                        attr.payload[1],
                        attr.payload[2],
                        attr.payload[3],
                    ]);
                }
                WGDEVICE_A_PEERS => {
                    let peer_items = iter_nlas(attr.payload)?;
                    for peer_item in peer_items {
                        let peer_nlas = iter_nlas(peer_item.payload)?;
                        let mut pub_b64: Option<String> = None;
                        let mut has_psk = false;
                        let mut endpoint: Option<SocketAddr> = None;
                        let mut keepalive: Option<u16> = None;
                        let mut last_hs: Option<u64> = None;
                        let mut rx_bytes: Option<u64> = None;
                        let mut tx_bytes: Option<u64> = None;
                        let mut allowed_ips: Vec<IpNet> = Vec::new();

                        for pa in peer_nlas {
                            match pa.attr_type {
                                WGPEER_A_PUBLIC_KEY if pa.payload.len() == 32 => {
                                    pub_b64 = Some(B64.encode(pa.payload));
                                }
                                WGPEER_A_PRESHARED_KEY if pa.payload.len() == 32 => {
                                    has_psk = pa.payload.iter().any(|&b| b != 0);
                                }
                                WGPEER_A_ENDPOINT => {
                                    endpoint = decode_sockaddr(pa.payload);
                                }
                                WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL if pa.payload.len() == 2 => {
                                    keepalive =
                                        Some(u16::from_ne_bytes([pa.payload[0], pa.payload[1]]));
                                }
                                WGPEER_A_LAST_HANDSHAKE_TIME if pa.payload.len() >= 8 => {
                                    let secs = i64::from_ne_bytes([
                                        pa.payload[0],
                                        pa.payload[1],
                                        pa.payload[2],
                                        pa.payload[3],
                                        pa.payload[4],
                                        pa.payload[5],
                                        pa.payload[6],
                                        pa.payload[7],
                                    ]);
                                    if secs > 0 {
                                        last_hs = u64::try_from(secs).ok();
                                    }
                                }
                                WGPEER_A_RX_BYTES if pa.payload.len() == 8 => {
                                    rx_bytes = Some(u64::from_ne_bytes([
                                        pa.payload[0],
                                        pa.payload[1],
                                        pa.payload[2],
                                        pa.payload[3],
                                        pa.payload[4],
                                        pa.payload[5],
                                        pa.payload[6],
                                        pa.payload[7],
                                    ]));
                                }
                                WGPEER_A_TX_BYTES if pa.payload.len() == 8 => {
                                    tx_bytes = Some(u64::from_ne_bytes([
                                        pa.payload[0],
                                        pa.payload[1],
                                        pa.payload[2],
                                        pa.payload[3],
                                        pa.payload[4],
                                        pa.payload[5],
                                        pa.payload[6],
                                        pa.payload[7],
                                    ]));
                                }
                                WGPEER_A_ALLOWEDIPS => {
                                    if let Ok(aip_items) = iter_nlas(pa.payload) {
                                        for aip_item in aip_items {
                                            let Ok(fields) = iter_nlas(aip_item.payload) else {
                                                continue;
                                            };
                                            let mut fam: Option<u16> = None;
                                            let mut addr_raw: Option<&[u8]> = None;
                                            let mut cidr: Option<u8> = None;
                                            for fa in fields {
                                                match fa.attr_type {
                                                    WGALLOWEDIP_A_FAMILY
                                                        if fa.payload.len() == 2 =>
                                                    {
                                                        fam = Some(u16::from_ne_bytes([
                                                            fa.payload[0],
                                                            fa.payload[1],
                                                        ]));
                                                    }
                                                    WGALLOWEDIP_A_IPADDR => {
                                                        addr_raw = Some(fa.payload);
                                                    }
                                                    WGALLOWEDIP_A_CIDR_MASK
                                                        if fa.payload.len() == 1 =>
                                                    {
                                                        cidr = Some(fa.payload[0]);
                                                    }
                                                    _ => {}
                                                }
                                            }
                                            if let (Some(f), Some(raw), Some(p)) =
                                                (fam, addr_raw, cidr)
                                            {
                                                if f == u16::from(AF_INET)
                                                    && raw.len() == 4
                                                    && let Ok(v4) = Ipv4Net::new(
                                                        Ipv4Addr::new(
                                                            raw[0], raw[1], raw[2], raw[3],
                                                        ),
                                                        p,
                                                    )
                                                {
                                                    allowed_ips.push(IpNet::V4(v4));
                                                } else if f == u16::from(AF_INET6)
                                                    && raw.len() == 16
                                                {
                                                    let mut octs = [0u8; 16];
                                                    octs.copy_from_slice(raw);
                                                    if let Ok(v6) =
                                                        Ipv6Net::new(Ipv6Addr::from(octs), p)
                                                    {
                                                        allowed_ips.push(IpNet::V6(v6));
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }

                        if let Some(pk) = pub_b64 {
                            let entry = peers_by_key.entry(pk.clone()).or_insert_with(|| {
                                peer_order.push(pk.clone());
                                WgPeerRuntimeStatus {
                                    public_key_b64: pk,
                                    ..Default::default()
                                }
                            });
                            if has_psk {
                                entry.has_preshared_key = true;
                            }
                            if let Some(ep) = endpoint {
                                entry.endpoint = Some(ep);
                            }
                            if let Some(ka) = keepalive {
                                entry.persistent_keepalive_sec = ka;
                            }
                            if let Some(hs) = last_hs {
                                entry.last_handshake_unix = Some(hs);
                            }
                            if let Some(rx) = rx_bytes {
                                entry.rx_bytes = rx;
                            }
                            if let Some(tx) = tx_bytes {
                                entry.tx_bytes = tx;
                            }
                            for aip in allowed_ips {
                                if !entry.allowed_ips.contains(&aip) {
                                    entry.allowed_ips.push(aip);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    status.peers = peer_order
        .into_iter()
        .filter_map(|k| peers_by_key.remove(&k))
        .collect();
    Ok(status)
}
