//! Pure-Rust `NETLINK_XFRM` клиент для базовой проверки и программирования `XFRM interfaces` (`XFRMA_IF_ID`).

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::error::NetlinkError;
use crate::nl_wire::{NetlinkProto, NetlinkSocket, NlBuf};
use crate::uapi::{
    AF_INET, AF_INET6, NLM_F_ACK, NLM_F_ACK_TLVS, NLM_F_CREATE, NLM_F_REPLACE, NLM_F_REQUEST,
    XFRM_MSG_NEWPOLICY, XFRMA_IF_ID,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct XfrmPolicySpec {
    pub if_id: u32,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub prefixlen_src: u8,
    pub prefixlen_dst: u8,
    pub direction: u8, // 0 = XFRM_POLICY_IN, 1 = XFRM_POLICY_OUT, 2 = XFRM_POLICY_FWD
    pub priority: u32,
}

/// Pure-Rust `NETLINK_XFRM` клиент.
pub struct XfrmNetlinkClient {
    sock: NetlinkSocket,
}

impl XfrmNetlinkClient {
    pub fn open() -> Result<Self, NetlinkError> {
        Ok(Self {
            sock: NetlinkSocket::open(NetlinkProto::Xfrm, 0)?,
        })
    }

    pub fn upsert_if_id_policy(&mut self, spec: &XfrmPolicySpec) -> Result<(), NetlinkError> {
        let seq = self.sock.next_seq();
        let msg = encode_xfrm_newpolicy_msg(spec, seq);
        self.sock.transact_ack(&msg, &[seq])
    }
}

/// Сериализует `XFRM_MSG_NEWPOLICY` с атрибутом `XFRMA_IF_ID = 31` (`struct xfrm_userpolicy_info`, 168 байт).
#[must_use]
pub fn encode_xfrm_newpolicy_msg(spec: &XfrmPolicySpec, seq: u32) -> Vec<u8> {
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(
        XFRM_MSG_NEWPOLICY,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    let mut info = [0u8; 168];
    let family = match (spec.dst, spec.src) {
        (IpAddr::V4(d), IpAddr::V4(s)) => {
            info[0..4].copy_from_slice(&d.octets());
            info[16..20].copy_from_slice(&s.octets());
            u16::from(AF_INET)
        }
        (IpAddr::V6(d), IpAddr::V6(s)) => {
            info[0..16].copy_from_slice(&d.octets());
            info[16..32].copy_from_slice(&s.octets());
            u16::from(AF_INET6)
        }
        _ => u16::from(AF_INET),
    };
    // selector.family (offset 44), prefixlen_d (46), prefixlen_s (47)
    info[44..46].copy_from_slice(&family.to_ne_bytes());
    info[46] = spec.prefixlen_dst;
    info[47] = spec.prefixlen_src;
    // priority (offset 152), dir (offset 160), action=ALLOW(0) (161)
    info[152..156].copy_from_slice(&spec.priority.to_ne_bytes());
    info[160] = spec.direction;
    buf.push_bytes(&info);
    buf.attr_ne32(XFRMA_IF_ID, spec.if_id);
    buf.end_nlmsg(m);
    buf.into_vec()
}
