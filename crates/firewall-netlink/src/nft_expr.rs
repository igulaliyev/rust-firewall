//! Конструкторы и Netlink-сериализатор выражений `nf_tables` (`NFTA_RULE_EXPRESSIONS`).

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::nl_wire::NlBuf;
use crate::uapi::{
    NF_ACCEPT, NF_DROP, NF_NAT_RANGE_MAP_IPS, NF_NAT_RANGE_PROTO_SPECIFIED, NF_SYNPROXY_OPT_MSS,
    NF_SYNPROXY_OPT_SACK_PERM, NF_SYNPROXY_OPT_TIMESTAMP, NF_SYNPROXY_OPT_WSCALE, NFPROTO_IPV4,
    NFPROTO_IPV6, NFT_BITWISE_MASK_XOR, NFT_BYTEORDER_HTON, NFT_CMP_EQ, NFT_CMP_GT, NFT_CMP_GTE,
    NFT_CMP_LT, NFT_CMP_LTE, NFT_CMP_NEQ, NFT_CT_BYTES, NFT_CT_LABELS, NFT_CT_MARK, NFT_CT_PKTS,
    NFT_CT_STATE, NFT_CT_STATUS, NFT_CT_ZONE, NFT_EXTHDR_F_PRESENT, NFT_EXTHDR_OP_IPV6,
    NFT_EXTHDR_OP_TCPOPT, NFT_FIB_RESULT_ADDRTYPE, NFT_FIB_RESULT_OIF, NFT_JUMP, NFT_LIMIT_F_INV,
    NFT_LIMIT_PKTS, NFT_META_IIFNAME, NFT_META_L4PROTO, NFT_META_MARK, NFT_META_NFPROTO,
    NFT_META_NFTRACE, NFT_META_OIFNAME, NFT_META_PROTOCOL, NFT_META_SDIFNAME, NFT_NAT_DNAT,
    NFT_NAT_SNAT, NFT_PAYLOAD_LL_HEADER, NFT_PAYLOAD_NETWORK_HEADER, NFT_PAYLOAD_TRANSPORT_HEADER,
    NFT_QUEUE_FLAG_BYPASS, NFT_QUEUE_FLAG_CPU_FANOUT, NFT_REG_1, NFT_REG_2, NFT_REG_VERDICT,
    NFT_REJECT_TCP_RST, NFT_RETURN, NFT_RT_TCPMSS, NFTA_BITWISE_DREG, NFTA_BITWISE_LEN,
    NFTA_BITWISE_MASK, NFTA_BITWISE_OP, NFTA_BITWISE_SREG, NFTA_BITWISE_XOR, NFTA_BYTEORDER_DREG,
    NFTA_BYTEORDER_LEN, NFTA_BYTEORDER_OP, NFTA_BYTEORDER_SIZE, NFTA_BYTEORDER_SREG, NFTA_CMP_DATA,
    NFTA_CMP_OP, NFTA_CMP_SREG, NFTA_COUNTER_BYTES, NFTA_COUNTER_PACKETS, NFTA_CT_DREG,
    NFTA_CT_KEY, NFTA_CT_SREG, NFTA_DATA_VALUE, NFTA_DATA_VERDICT, NFTA_EXPR_DATA, NFTA_EXPR_NAME,
    NFTA_EXTHDR_DREG, NFTA_EXTHDR_FLAGS, NFTA_EXTHDR_LEN, NFTA_EXTHDR_OFFSET, NFTA_EXTHDR_OP,
    NFTA_EXTHDR_SREG, NFTA_EXTHDR_TYPE, NFTA_FIB_DREG, NFTA_FIB_FLAGS, NFTA_FIB_RESULT,
    NFTA_FLOW_TABLE_NAME, NFTA_IMMEDIATE_DATA, NFTA_IMMEDIATE_DREG, NFTA_LIMIT_BURST,
    NFTA_LIMIT_FLAGS, NFTA_LIMIT_RATE, NFTA_LIMIT_TYPE, NFTA_LIMIT_UNIT, NFTA_LIST_ELEM,
    NFTA_LOG_GROUP, NFTA_LOG_PREFIX, NFTA_LOG_QTHRESHOLD, NFTA_LOG_SNAPLEN, NFTA_LOOKUP_DREG,
    NFTA_LOOKUP_FLAGS, NFTA_LOOKUP_SET, NFTA_LOOKUP_SREG, NFTA_MASQ_FLAGS, NFTA_META_DREG,
    NFTA_META_KEY, NFTA_META_SREG, NFTA_NAT_FAMILY, NFTA_NAT_FLAGS, NFTA_NAT_REG_ADDR_MAX,
    NFTA_NAT_REG_ADDR_MIN, NFTA_NAT_REG_PROTO_MIN, NFTA_NAT_TYPE, NFTA_PAYLOAD_BASE,
    NFTA_PAYLOAD_DREG, NFTA_PAYLOAD_LEN, NFTA_PAYLOAD_OFFSET, NFTA_QUEUE_FLAGS, NFTA_QUEUE_NUM,
    NFTA_QUEUE_TOTAL, NFTA_REJECT_ICMP_CODE, NFTA_REJECT_TYPE, NFTA_RT_DREG, NFTA_RT_KEY,
    NFTA_SYNPROXY_FLAGS, NFTA_SYNPROXY_MSS, NFTA_SYNPROXY_WSCALE, NFTA_VERDICT_CHAIN,
    NFTA_VERDICT_CODE, TCPOPT_MAXSEG,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerdictCode {
    Drop,
    Accept,
    Return,
    Jump(String),
}

impl VerdictCode {
    fn to_raw(&self) -> i32 {
        match self {
            Self::Drop => NF_DROP as i32,
            Self::Accept => NF_ACCEPT as i32,
            Self::Return => NFT_RETURN,
            Self::Jump(_) => NFT_JUMP,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CmpOp {
    Eq,
    Neq,
    Lt,
    Lte,
    Gt,
    Gte,
}

impl CmpOp {
    const fn to_raw(self) -> u32 {
        match self {
            Self::Eq => NFT_CMP_EQ,
            Self::Neq => NFT_CMP_NEQ,
            Self::Lt => NFT_CMP_LT,
            Self::Lte => NFT_CMP_LTE,
            Self::Gt => NFT_CMP_GT,
            Self::Gte => NFT_CMP_GTE,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PayloadBase {
    LinkLayer,
    Network,
    Transport,
}

impl PayloadBase {
    const fn to_raw(self) -> u32 {
        match self {
            Self::LinkLayer => NFT_PAYLOAD_LL_HEADER,
            Self::Network => NFT_PAYLOAD_NETWORK_HEADER,
            Self::Transport => NFT_PAYLOAD_TRANSPORT_HEADER,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MetaKey {
    Protocol,
    NfProto,
    L4Proto,
    IifName,
    OifName,
    SdifName,
    Mark,
}

impl MetaKey {
    const fn to_raw(self) -> u32 {
        match self {
            Self::Protocol => NFT_META_PROTOCOL,
            Self::NfProto => NFT_META_NFPROTO,
            Self::L4Proto => NFT_META_L4PROTO,
            Self::IifName => NFT_META_IIFNAME,
            Self::OifName => NFT_META_OIFNAME,
            Self::SdifName => NFT_META_SDIFNAME,
            Self::Mark => NFT_META_MARK,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CtLoadKey {
    State,
    Status,
    Labels,
    Mark,
    Packets,
    Bytes,
    Zone,
}

impl CtLoadKey {
    const fn to_raw(self) -> u32 {
        match self {
            Self::State => NFT_CT_STATE,
            Self::Status => NFT_CT_STATUS,
            Self::Labels => NFT_CT_LABELS,
            Self::Mark => NFT_CT_MARK,
            Self::Packets => NFT_CT_PKTS,
            Self::Bytes => NFT_CT_BYTES,
            Self::Zone => NFT_CT_ZONE,
        }
    }
}

/// Атомарное выражение внутри правила `nf_tables`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NftExpr {
    MetaLoad {
        key: MetaKey,
        dreg: u32,
    },
    MetaSetNftrace(u8),
    PayloadLoad {
        base: PayloadBase,
        offset: u32,
        len: u32,
        dreg: u32,
    },
    Cmp {
        sreg: u32,
        op: CmpOp,
        data: Vec<u8>,
    },
    BitwiseMaskXor {
        sreg: u32,
        dreg: u32,
        len: u32,
        mask: Vec<u8>,
        xor: Vec<u8>,
    },
    ImmediateData {
        dreg: u32,
        data: Vec<u8>,
    },
    ImmediateVerdict(VerdictCode),
    Lookup {
        set_name: String,
        sreg: u32,
        invert: bool,
    },
    /// Поиск в словаре (`NFT_SET_MAP`) с записью результата в `dreg` (например, `@vrf_iface_to_zone`).
    LookupMap {
        set_name: String,
        sreg: u32,
        dreg: u32,
    },
    CtLoad {
        key: CtLoadKey,
        dreg: u32,
    },
    CtSetLabel {
        sreg: u32,
    },
    /// Назначение `ct zone` из регистра `sreg` (2 байта host-endian, `NFT_CT_ZONE = 17`).
    CtSetZone {
        sreg: u32,
    },
    RtLoadTcpMss {
        dreg: u32,
    },
    ByteorderHton16 {
        sreg: u32,
        dreg: u32,
    },
    ExthdrLoadTcpOptMss {
        dreg: u32,
    },
    ExthdrWriteTcpOptMss {
        sreg: u32,
    },
    /// Проверка наличия IPv6 Extension Header (`NFT_EXTHDR_OP_IPV6 | NFT_EXTHDR_F_PRESENT`, например Fragment=44)
    /// по всей цепочке заголовков расширения (защита от обхода через Hop-by-Hop / DestOpts).
    ExthdrIpv6Present {
        hdr_type: u8,
        dreg: u32,
    },
    FibPresentOif {
        flags: u32,
        dreg: u32,
    },
    FibAddrType {
        flags: u32,
        dreg: u32,
    },
    Limit {
        rate: u64,
        unit_secs: u64,
        burst: u32,
        invert: bool,
    },
    Reject {
        reject_type: u32,
        icmp_code: u8,
    },
    Counter,
    Notrack,
    Log {
        group: u16,
        prefix: String,
    },
    DnatV4 {
        addr: Ipv4Addr,
        port: Option<u16>,
    },
    DnatV6 {
        addr: Ipv6Addr,
        port: Option<u16>,
    },
    SnatV4 {
        addr_min: Ipv4Addr,
        addr_max: Option<Ipv4Addr>,
    },
    SnatV6 {
        addr_min: Ipv6Addr,
        addr_max: Option<Ipv6Addr>,
    },
    Masquerade,
    Synproxy {
        mss: u16,
        wscale: u8,
    },
    MetaSetMark {
        sreg: u32,
    },
    CtSetMark {
        sreg: u32,
    },
    Queue {
        num: u16,
        total: u16,
        bypass: bool,
        fanout: bool,
    },
    FlowOffload {
        flowtable: String,
    },
}

/// Дополняет имя интерфейса нулями до полного `IFNAMSIZ` (16 байт), как требует `NFT_META_IIFNAME/OIFNAME`.
#[must_use]
pub fn ifname_padded(name: &str) -> Vec<u8> {
    let mut out = vec![0u8; 16];
    let bytes = name.as_bytes();
    let copy_len = bytes.len().min(15);
    out[..copy_len].copy_from_slice(&bytes[..copy_len]);
    out
}

pub fn serialize_expressions(buf: &mut NlBuf, exprs: &[NftExpr]) {
    for expr in exprs {
        if let NftExpr::MetaSetNftrace(val) = expr {
            buf.nested(NFTA_LIST_ELEM, |b| {
                wrap_expr(b, "immediate", |d| {
                    d.attr_be32(NFTA_IMMEDIATE_DREG, NFT_REG_1);
                    d.nested(NFTA_IMMEDIATE_DATA, |dv| {
                        dv.attr(NFTA_DATA_VALUE, &[*val]);
                    });
                });
            });
            buf.nested(NFTA_LIST_ELEM, |b| {
                wrap_expr(b, "meta", |d| {
                    d.attr_be32(NFTA_META_KEY, NFT_META_NFTRACE);
                    d.attr_be32(NFTA_META_SREG, NFT_REG_1);
                });
            });
            continue;
        }
        buf.nested(NFTA_LIST_ELEM, |b| {
            serialize_single_expr(b, expr);
        });
    }
}

fn serialize_single_expr(buf: &mut NlBuf, expr: &NftExpr) {
    match expr {
        NftExpr::MetaLoad { key, dreg } => wrap_expr(buf, "meta", |d| {
            d.attr_be32(NFTA_META_DREG, *dreg);
            d.attr_be32(NFTA_META_KEY, key.to_raw());
        }),
        NftExpr::MetaSetNftrace(_) => {}
        NftExpr::PayloadLoad {
            base,
            offset,
            len,
            dreg,
        } => wrap_expr(buf, "payload", |d| {
            d.attr_be32(NFTA_PAYLOAD_DREG, *dreg);
            d.attr_be32(NFTA_PAYLOAD_BASE, base.to_raw());
            d.attr_be32(NFTA_PAYLOAD_OFFSET, *offset);
            d.attr_be32(NFTA_PAYLOAD_LEN, *len);
        }),
        NftExpr::Cmp { sreg, op, data } => wrap_expr(buf, "cmp", |d| {
            d.attr_be32(NFTA_CMP_SREG, *sreg);
            d.attr_be32(NFTA_CMP_OP, op.to_raw());
            d.nested(NFTA_CMP_DATA, |dv| {
                dv.attr(NFTA_DATA_VALUE, data);
            });
        }),
        NftExpr::BitwiseMaskXor {
            sreg,
            dreg,
            len,
            mask,
            xor,
        } => wrap_expr(buf, "bitwise", |d| {
            d.attr_be32(NFTA_BITWISE_SREG, *sreg);
            d.attr_be32(NFTA_BITWISE_DREG, *dreg);
            d.attr_be32(NFTA_BITWISE_LEN, *len);
            d.attr_be32(NFTA_BITWISE_OP, NFT_BITWISE_MASK_XOR);
            d.nested(NFTA_BITWISE_MASK, |dv| dv.attr(NFTA_DATA_VALUE, mask));
            d.nested(NFTA_BITWISE_XOR, |dv| dv.attr(NFTA_DATA_VALUE, xor));
        }),
        NftExpr::ImmediateData { dreg, data } => wrap_expr(buf, "immediate", |d| {
            d.attr_be32(NFTA_IMMEDIATE_DREG, *dreg);
            d.nested(NFTA_IMMEDIATE_DATA, |dv| dv.attr(NFTA_DATA_VALUE, data));
        }),
        NftExpr::ImmediateVerdict(v) => wrap_expr(buf, "immediate", |d| {
            d.attr_be32(NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT);
            d.nested(NFTA_IMMEDIATE_DATA, |dv| {
                dv.nested(NFTA_DATA_VERDICT, |vc| {
                    vc.attr_be32_signed(NFTA_VERDICT_CODE, v.to_raw());
                    if let VerdictCode::Jump(chain_name) = v {
                        vc.attr_str(NFTA_VERDICT_CHAIN, chain_name);
                    }
                });
            });
        }),
        NftExpr::Lookup {
            set_name,
            sreg,
            invert,
        } => wrap_expr(buf, "lookup", |d| {
            d.attr_str(NFTA_LOOKUP_SET, set_name);
            d.attr_be32(NFTA_LOOKUP_SREG, *sreg);
            if *invert {
                d.attr_be32(NFTA_LOOKUP_FLAGS, crate::uapi::NFT_LOOKUP_F_INV);
            }
        }),
        NftExpr::CtLoad { key, dreg } => wrap_expr(buf, "ct", |d| {
            d.attr_be32(NFTA_CT_DREG, *dreg);
            d.attr_be32(NFTA_CT_KEY, key.to_raw());
        }),
        NftExpr::CtSetLabel { sreg } => wrap_expr(buf, "ct", |d| {
            d.attr_be32(NFTA_CT_KEY, NFT_CT_LABELS);
            d.attr_be32(NFTA_CT_SREG, *sreg);
        }),
        NftExpr::RtLoadTcpMss { dreg } => wrap_expr(buf, "rt", |d| {
            d.attr_be32(NFTA_RT_DREG, *dreg);
            d.attr_be32(NFTA_RT_KEY, NFT_RT_TCPMSS);
        }),
        NftExpr::ByteorderHton16 { sreg, dreg } => wrap_expr(buf, "byteorder", |d| {
            d.attr_be32(NFTA_BYTEORDER_SREG, *sreg);
            d.attr_be32(NFTA_BYTEORDER_DREG, *dreg);
            d.attr_be32(NFTA_BYTEORDER_OP, NFT_BYTEORDER_HTON);
            d.attr_be32(NFTA_BYTEORDER_LEN, 2);
            d.attr_be32(NFTA_BYTEORDER_SIZE, 2);
        }),
        NftExpr::ExthdrLoadTcpOptMss { dreg } => wrap_expr(buf, "exthdr", |d| {
            d.attr_be32(NFTA_EXTHDR_DREG, *dreg);
            d.attr_u8(NFTA_EXTHDR_TYPE, TCPOPT_MAXSEG);
            d.attr_be32(NFTA_EXTHDR_OFFSET, 2);
            d.attr_be32(NFTA_EXTHDR_LEN, 2);
            d.attr_be32(NFTA_EXTHDR_OP, NFT_EXTHDR_OP_TCPOPT);
        }),
        NftExpr::ExthdrWriteTcpOptMss { sreg } => wrap_expr(buf, "exthdr", |d| {
            d.attr_u8(NFTA_EXTHDR_TYPE, TCPOPT_MAXSEG);
            d.attr_be32(NFTA_EXTHDR_OFFSET, 2);
            d.attr_be32(NFTA_EXTHDR_LEN, 2);
            d.attr_be32(NFTA_EXTHDR_OP, NFT_EXTHDR_OP_TCPOPT);
            d.attr_be32(NFTA_EXTHDR_SREG, *sreg);
        }),
        NftExpr::ExthdrIpv6Present { hdr_type, dreg } => wrap_expr(buf, "exthdr", |d| {
            d.attr_be32(NFTA_EXTHDR_DREG, *dreg);
            d.attr_u8(NFTA_EXTHDR_TYPE, *hdr_type);
            d.attr_be32(NFTA_EXTHDR_OFFSET, 0);
            d.attr_be32(NFTA_EXTHDR_LEN, 1);
            d.attr_be32(NFTA_EXTHDR_FLAGS, NFT_EXTHDR_F_PRESENT);
            d.attr_be32(NFTA_EXTHDR_OP, NFT_EXTHDR_OP_IPV6);
        }),
        NftExpr::FibPresentOif { flags, dreg } => wrap_expr(buf, "fib", |d| {
            d.attr_be32(NFTA_FIB_DREG, *dreg);
            d.attr_be32(NFTA_FIB_RESULT, NFT_FIB_RESULT_OIF);
            d.attr_be32(NFTA_FIB_FLAGS, *flags);
        }),
        NftExpr::FibAddrType { flags, dreg } => wrap_expr(buf, "fib", |d| {
            d.attr_be32(NFTA_FIB_DREG, *dreg);
            d.attr_be32(NFTA_FIB_RESULT, NFT_FIB_RESULT_ADDRTYPE);
            d.attr_be32(NFTA_FIB_FLAGS, *flags);
        }),
        NftExpr::Limit {
            rate,
            unit_secs,
            burst,
            invert,
        } => wrap_expr(buf, "limit", |d| {
            d.attr(NFTA_LIMIT_RATE, &rate.to_be_bytes());
            d.attr(NFTA_LIMIT_UNIT, &unit_secs.to_be_bytes());
            d.attr_be32(NFTA_LIMIT_BURST, *burst);
            d.attr_be32(NFTA_LIMIT_TYPE, NFT_LIMIT_PKTS);
            if *invert {
                d.attr_be32(NFTA_LIMIT_FLAGS, NFT_LIMIT_F_INV);
            }
        }),
        NftExpr::Reject {
            reject_type,
            icmp_code,
        } => wrap_expr(buf, "reject", |d| {
            d.attr_be32(NFTA_REJECT_TYPE, *reject_type);
            if *reject_type != NFT_REJECT_TCP_RST {
                d.attr_u8(NFTA_REJECT_ICMP_CODE, *icmp_code);
            }
        }),
        NftExpr::Counter => wrap_expr(buf, "counter", |d| {
            d.attr(NFTA_COUNTER_BYTES, &0u64.to_be_bytes());
            d.attr(NFTA_COUNTER_PACKETS, &0u64.to_be_bytes());
        }),
        NftExpr::Notrack => wrap_expr(buf, "notrack", |_d| {}),
        NftExpr::Log { group, prefix } => wrap_expr(buf, "log", |d| {
            d.attr_be16(NFTA_LOG_GROUP, *group);
            if !prefix.is_empty() {
                d.attr_str(NFTA_LOG_PREFIX, prefix);
            }
            d.attr_be32(NFTA_LOG_SNAPLEN, 0);
            d.attr_be16(NFTA_LOG_QTHRESHOLD, 0);
        }),
        NftExpr::DnatV4 { addr, port } => {
            let _ = (addr, port);
            wrap_expr(buf, "nat", |d| {
                d.attr_be32(NFTA_NAT_TYPE, NFT_NAT_DNAT);
                d.attr_be32(NFTA_NAT_FAMILY, NFPROTO_IPV4 as u32);
                d.attr_be32(NFTA_NAT_REG_ADDR_MIN, NFT_REG_1);
                if port.is_some() {
                    d.attr_be32(NFTA_NAT_REG_PROTO_MIN, NFT_REG_2);
                    d.attr_be32(NFTA_NAT_FLAGS, NF_NAT_RANGE_PROTO_SPECIFIED);
                }
            });
        }
        NftExpr::DnatV6 { addr, port } => {
            let _ = (addr, port);
            wrap_expr(buf, "nat", |d| {
                d.attr_be32(NFTA_NAT_TYPE, NFT_NAT_DNAT);
                d.attr_be32(NFTA_NAT_FAMILY, NFPROTO_IPV6 as u32);
                d.attr_be32(NFTA_NAT_REG_ADDR_MIN, NFT_REG_1);
                if port.is_some() {
                    d.attr_be32(NFTA_NAT_REG_PROTO_MIN, NFT_REG_2);
                    d.attr_be32(NFTA_NAT_FLAGS, NF_NAT_RANGE_PROTO_SPECIFIED);
                }
            });
        }
        NftExpr::SnatV4 { addr_max, .. } => wrap_expr(buf, "nat", |d| {
            d.attr_be32(NFTA_NAT_TYPE, NFT_NAT_SNAT);
            d.attr_be32(NFTA_NAT_FAMILY, NFPROTO_IPV4 as u32);
            d.attr_be32(NFTA_NAT_REG_ADDR_MIN, NFT_REG_1);
            if addr_max.is_some() {
                d.attr_be32(NFTA_NAT_REG_ADDR_MAX, NFT_REG_2);
            }
            d.attr_be32(NFTA_NAT_FLAGS, NF_NAT_RANGE_MAP_IPS);
        }),
        NftExpr::SnatV6 { addr_max, .. } => wrap_expr(buf, "nat", |d| {
            d.attr_be32(NFTA_NAT_TYPE, NFT_NAT_SNAT);
            d.attr_be32(NFTA_NAT_FAMILY, NFPROTO_IPV6 as u32);
            d.attr_be32(NFTA_NAT_REG_ADDR_MIN, NFT_REG_1);
            if addr_max.is_some() {
                d.attr_be32(NFTA_NAT_REG_ADDR_MAX, NFT_REG_2);
            }
            d.attr_be32(NFTA_NAT_FLAGS, NF_NAT_RANGE_MAP_IPS);
        }),
        NftExpr::Masquerade => wrap_expr(buf, "masq", |d| {
            d.attr_be32(NFTA_MASQ_FLAGS, 0);
        }),
        NftExpr::Synproxy { mss, wscale } => wrap_expr(buf, "synproxy", |d| {
            d.attr_be16(NFTA_SYNPROXY_MSS, *mss);
            d.attr_u8(NFTA_SYNPROXY_WSCALE, *wscale);
            d.attr_be32(
                NFTA_SYNPROXY_FLAGS,
                NF_SYNPROXY_OPT_MSS
                    | NF_SYNPROXY_OPT_WSCALE
                    | NF_SYNPROXY_OPT_SACK_PERM
                    | NF_SYNPROXY_OPT_TIMESTAMP,
            );
        }),
        NftExpr::MetaSetMark { sreg } => wrap_expr(buf, "meta", |d| {
            d.attr_be32(NFTA_META_KEY, NFT_META_MARK);
            d.attr_be32(NFTA_META_SREG, *sreg);
        }),
        NftExpr::CtSetMark { sreg } => wrap_expr(buf, "ct", |d| {
            d.attr_be32(NFTA_CT_KEY, NFT_CT_MARK);
            d.attr_be32(NFTA_CT_SREG, *sreg);
        }),
        NftExpr::CtSetZone { sreg } => wrap_expr(buf, "ct", |d| {
            d.attr_be32(NFTA_CT_KEY, NFT_CT_ZONE);
            d.attr_be32(NFTA_CT_SREG, *sreg);
        }),
        NftExpr::LookupMap {
            set_name,
            sreg,
            dreg,
        } => wrap_expr(buf, "lookup", |d| {
            d.attr_str(NFTA_LOOKUP_SET, set_name);
            d.attr_be32(NFTA_LOOKUP_SREG, *sreg);
            d.attr_be32(NFTA_LOOKUP_DREG, *dreg);
        }),
        NftExpr::Queue {
            num,
            total,
            bypass,
            fanout,
        } => wrap_expr(buf, "queue", |d| {
            d.attr_be16(NFTA_QUEUE_NUM, *num);
            d.attr_be16(NFTA_QUEUE_TOTAL, (*total).max(1));
            let mut flags = 0u16;
            if *bypass {
                flags |= NFT_QUEUE_FLAG_BYPASS;
            }
            if *fanout {
                flags |= NFT_QUEUE_FLAG_CPU_FANOUT;
            }
            if flags != 0 {
                d.attr_be16(NFTA_QUEUE_FLAGS, flags);
            }
        }),
        NftExpr::FlowOffload { flowtable } => wrap_expr(buf, "flow_offload", |d| {
            d.attr_str(NFTA_FLOW_TABLE_NAME, flowtable);
        }),
    }
}

fn wrap_expr(buf: &mut NlBuf, name: &str, data_fn: impl FnOnce(&mut NlBuf)) {
    buf.attr_str(NFTA_EXPR_NAME, name);
    buf.nested(NFTA_EXPR_DATA, data_fn);
}

/// Добавляет пару `[immediate reg1 = addr] [+ immediate reg2 = port] + dnat` в список выражений.
pub fn push_dnat_v4(out: &mut Vec<NftExpr>, addr: Ipv4Addr, port: Option<u16>) {
    out.push(NftExpr::ImmediateData {
        dreg: NFT_REG_1,
        data: addr.octets().to_vec(),
    });
    if let Some(p) = port {
        out.push(NftExpr::ImmediateData {
            dreg: NFT_REG_2,
            data: p.to_be_bytes().to_vec(),
        });
    }
    out.push(NftExpr::DnatV4 { addr, port });
}

pub fn push_dnat_v6(out: &mut Vec<NftExpr>, addr: Ipv6Addr, port: Option<u16>) {
    out.push(NftExpr::ImmediateData {
        dreg: NFT_REG_1,
        data: addr.octets().to_vec(),
    });
    if let Some(p) = port {
        out.push(NftExpr::ImmediateData {
            dreg: NFT_REG_2,
            data: p.to_be_bytes().to_vec(),
        });
    }
    out.push(NftExpr::DnatV6 { addr, port });
}

pub fn push_snat_v4(out: &mut Vec<NftExpr>, min: Ipv4Addr, max: Option<Ipv4Addr>) {
    out.push(NftExpr::ImmediateData {
        dreg: NFT_REG_1,
        data: min.octets().to_vec(),
    });
    if let Some(m) = max {
        out.push(NftExpr::ImmediateData {
            dreg: NFT_REG_2,
            data: m.octets().to_vec(),
        });
    }
    out.push(NftExpr::SnatV4 {
        addr_min: min,
        addr_max: max,
    });
}

pub fn push_snat_v6(out: &mut Vec<NftExpr>, min: Ipv6Addr, max: Option<Ipv6Addr>) {
    out.push(NftExpr::ImmediateData {
        dreg: NFT_REG_1,
        data: min.octets().to_vec(),
    });
    if let Some(m) = max {
        out.push(NftExpr::ImmediateData {
            dreg: NFT_REG_2,
            data: m.octets().to_vec(),
        });
    }
    out.push(NftExpr::SnatV6 {
        addr_min: min,
        addr_max: max,
    });
}
