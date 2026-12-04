//! Pure-Rust `NETLINK_GENERIC` клиент для ядерного `WireGuard` (`WG_CMD_SET_DEVICE`)
//! и `ETHTOOL_GENL` (отключение `GRO`/`LRO` и симметричный ключ Toeplitz RSS под inline IPS).

use std::net::SocketAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::NetlinkError;
use crate::nl_wire::{NetlinkProto, NetlinkSocket, NlBuf, iter_nlas};
use crate::uapi::{
    AF_INET, AF_INET6, CTRL_ATTR_FAMILY_ID, CTRL_ATTR_FAMILY_NAME, CTRL_CMD_GETFAMILY,
    ETHTOOL_A_HEADER_DEV_NAME, ETHTOOL_GENL_NAME, ETHTOOL_GENL_VERSION, ETHTOOL_MSG_FEATURES_SET,
    GENL_ID_CTRL, NLM_F_ACK, NLM_F_ACK_TLVS, NLM_F_REQUEST, WG_CMD_SET_DEVICE, WG_GENL_NAME,
    WG_GENL_VERSION, WGALLOWEDIP_A_CIDR_MASK, WGALLOWEDIP_A_FAMILY, WGALLOWEDIP_A_IPADDR,
    WGDEVICE_A_FLAGS, WGDEVICE_A_FWMARK, WGDEVICE_A_IFNAME, WGDEVICE_A_LISTEN_PORT,
    WGDEVICE_A_PEERS, WGDEVICE_A_PRIVATE_KEY, WGDEVICE_F_REPLACE_PEERS, WGPEER_A_ALLOWEDIPS,
    WGPEER_A_ENDPOINT, WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, WGPEER_A_PRESHARED_KEY,
    WGPEER_A_PUBLIC_KEY,
};

/// Описание пира для `WG_CMD_SET_DEVICE`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WgPeerNetlinkSpec {
    pub public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub endpoint: Option<SocketAddr>,
    pub allowed_ips: Vec<IpNet>,
    pub persistent_keepalive_sec: u16,
}

/// Описание устройства для `WG_CMD_SET_DEVICE` (приватный ключ в `Zeroizing`).
#[derive(Clone, Serialize, Deserialize)]
pub struct WgDeviceNetlinkSpec {
    pub ifname: String,
    pub private_key: Option<Zeroizing<[u8; 32]>>,
    pub listen_port: u16,
    pub fwmark: u32,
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
    // Атомарно заменяем список пиров в ядре, чтобы отозванные пиры гарантированно удалялись
    buf.attr_ne32(WGDEVICE_A_FLAGS, WGDEVICE_F_REPLACE_PEERS);
    if let Some(pk) = &spec.private_key {
        buf.attr(WGDEVICE_A_PRIVATE_KEY, &pk[..]);
    }
    if spec.listen_port > 0 {
        buf.attr_ne16(WGDEVICE_A_LISTEN_PORT, spec.listen_port);
    }
    buf.attr_ne32(WGDEVICE_A_FWMARK, spec.fwmark);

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
