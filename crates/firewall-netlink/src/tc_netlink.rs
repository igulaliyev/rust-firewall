//! Pure-Rust `NETLINK_ROUTE` подсистема `Linux TC` (`clsact`, `sch_cake`, `sch_htb` + `fq_codel`,
//! `Port Mirroring` `act_mirred`, `L2 Storm Control`, `QoS` `act_ctinfo cpmark`).
//! Строгая единая лестница приоритетов:
//! - `100..=149`: RSPAN/ERSPAN loop-skip (`vlan_id == rspan_vid`, GRE, outer WG UDP);
//! - `150..=199`: L2 Storm Control (`flower` + `act_police`);
//! - `200..=249`: Port Mirroring (`act_mirred egress mirror` + `ingress drop` на зеркале);
//! - `300..=399`: QoS (`act_ctinfo cpmark` + `IFB` редирект).

use std::collections::BTreeMap;

use firewall_config::{
    MirrorDestinationKind, MirrorDirection, MirroringConfig, QosConfig, QosInterfaceConfig,
    QosProfileKind, StormControlConfig, StormControlInterfaceConfig,
};
use serde::{Deserialize, Serialize};

use crate::error::NetlinkError;
use crate::nl_wire::{NetlinkProto, NetlinkSocket, NlBuf};
use crate::uapi::{
    AF_UNSPEC, ETH_P_8021Q, ETH_P_IP, MARK_QOS_CLASS_MASK, NLM_F_ACK, NLM_F_ACK_TLVS, NLM_F_CREATE,
    NLM_F_REPLACE, NLM_F_REQUEST, RTM_DELQDISC, RTM_NEWQDISC, RTM_NEWTCLASS, RTM_NEWTFILTER,
    TC_ACT_OK, TC_ACT_SHOT, TC_H_CLSACT, TC_H_MIN_EGRESS, TC_H_MIN_INGRESS, TC_H_ROOT, TCA_BPF_FD,
    TCA_BPF_FLAG_ACT_DIRECT, TCA_BPF_FLAGS, TCA_BPF_NAME, TCA_CAKE_BASE_RATE64,
    TCA_CAKE_DIFFSERV_MODE, TCA_CAKE_FWMARK, TCA_CAKE_NAT, TCA_CAKE_OVERHEAD, TCA_CTINFO_ACT,
    TCA_CTINFO_PARMS_CPMARK_MASK, TCA_CTINFO_ZONE, TCA_EGRESS_MIRROR, TCA_EGRESS_REDIR,
    TCA_FLOWER_ACT, TCA_FLOWER_KEY_ETH_DST, TCA_FLOWER_KEY_ETH_DST_MASK, TCA_FLOWER_KEY_ETH_TYPE,
    TCA_FLOWER_KEY_IP_PROTO, TCA_FLOWER_KEY_VLAN_ID, TCA_KIND, TCA_MIRRED_PARMS, TCA_OPTIONS,
    TCA_POLICE_PKTBURST64, TCA_POLICE_PKTRATE64, TCA_POLICE_RESULT, TCA_POLICE_TBF,
};

pub const TC_PREF_LOOP_SKIP_BASE: u16 = 100;
pub const TC_PREF_STORM_CONTROL_BASE: u16 = 150;
pub const TC_PREF_PORT_MIRROR_BASE: u16 = 200;
/// P2 (`OBS-04`): пассивная read-only `eBPF L7/RTT Telemetry` (`TC_ACT_UNSPEC`) строго между Mirroring и QoS.
pub const TC_PREF_EBPF_TELEMETRY_BASE: u16 = 250;
pub const TC_PREF_QOS_CTINFO_BASE: u16 = 300;

/// Инвариантная спецификация TC-фильтра с явным приоритетом для детерминированного планирования.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcFilterPlanItem {
    pub interface: String,
    pub is_egress: bool,
    pub priority: u16,
    pub stage: String,
    pub detail: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcReconcilePlan {
    pub qdiscs: Vec<(String, String)>,
    pub filters: Vec<TcFilterPlanItem>,
}

/// Строит детерминированный план `TC` (`clsact` + `cake`/`htb` + лестница `100..399`).
#[must_use]
pub fn build_tc_plan(
    qos: &QosConfig,
    mirroring: &MirroringConfig,
    storm: &StormControlConfig,
) -> TcReconcilePlan {
    let mut plan = TcReconcilePlan::default();

    // 1. Qdiscs (clsact + CAKE / HTB)
    for q in &qos.interfaces {
        plan.qdiscs.push((q.interface.clone(), "clsact".to_owned()));
        let kind = match q.profile {
            QosProfileKind::FairAqm => "cake",
            QosProfileKind::SlaHierarchical => "htb",
            QosProfileKind::HighSpeedEdt => "fq",
        };
        plan.qdiscs.push((q.interface.clone(), kind.to_owned()));
        if q.profile == QosProfileKind::HighSpeedEdt {
            plan.filters.push(TcFilterPlanItem {
                interface: q.interface.clone(),
                is_egress: true,
                priority: TC_PREF_QOS_CTINFO_BASE,
                stage: "qos_ebpf_edt".to_owned(),
                detail: format!(
                    "tc-bpf EDT BPF_SKB_TSTAMP_DELIVERY_MONO + sch_fq ({} kbps)",
                    q.egress_kbps
                ),
            });
        }
        if let Some(ingress_kbps) = q.ingress_kbps {
            plan.filters.push(TcFilterPlanItem {
                interface: q.interface.clone(),
                is_egress: false,
                priority: TC_PREF_QOS_CTINFO_BASE,
                stage: "qos_ctinfo_ifb".to_owned(),
                detail: format!(
                    "act_ctinfo cpmark mask={MARK_QOS_CLASS_MASK:#x} zone={} -> ifb ({ingress_kbps} kbps)",
                    q.vrf_ct_zone
                ),
            });
        }
    }

    // 2. Storm Control (pref 150..199)
    for sc in &storm.interfaces {
        plan.qdiscs
            .push((sc.interface.clone(), "clsact".to_owned()));
        plan.filters.push(TcFilterPlanItem {
            interface: sc.interface.clone(),
            is_egress: false,
            priority: TC_PREF_STORM_CONTROL_BASE,
            stage: "l2_storm_control".to_owned(),
            detail: format!(
                "bcast={}pps mcast={}pps unk_ucast={}pps",
                sc.broadcast_pps, sc.multicast_pps, sc.unknown_unicast_pps
            ),
        });
    }

    // 3. Port Mirroring (pref 100..149 loop-skip, pref 200..249 mirror, ingress drop на зеркале)
    let dst_map: BTreeMap<&str, &firewall_config::MirrorDestinationConfig> = mirroring
        .destinations
        .iter()
        .map(|d| (d.id.as_str(), d))
        .collect();
    for dst in &mirroring.destinations {
        if let Some(ifname) = dst.interface.as_deref() {
            plan.qdiscs.push((ifname.to_owned(), "clsact".to_owned()));
            plan.filters.push(TcFilterPlanItem {
                interface: ifname.to_owned(),
                is_egress: false,
                priority: TC_PREF_LOOP_SKIP_BASE,
                stage: "mirror_no_rx_drop".to_owned(),
                detail: "TX-only mirror_port: безусловный ingress drop all".to_owned(),
            });
        }
    }

    let mut next_mirror_prio: BTreeMap<(String, bool), u16> = BTreeMap::new();
    for sess in &mirroring.sessions {
        let Some(dst) = dst_map.get(sess.destination.as_str()) else {
            continue;
        };
        for src in &sess.sources {
            plan.qdiscs
                .push((src.interface.clone(), "clsact".to_owned()));
            // pref 100..149: loop-skip для RSPAN VLAN / ERSPAN GRE
            match dst.kind {
                MirrorDestinationKind::MirrorVlan => {
                    if let Some(vid) = dst.vlan_id {
                        plan.filters.push(TcFilterPlanItem {
                            interface: src.interface.clone(),
                            is_egress: false,
                            priority: TC_PREF_LOOP_SKIP_BASE,
                            stage: "rspan_loop_skip".to_owned(),
                            detail: format!("skip vlan_id={vid}"),
                        });
                    }
                }
                MirrorDestinationKind::Erspan => {
                    plan.filters.push(TcFilterPlanItem {
                        interface: src.interface.clone(),
                        is_egress: false,
                        priority: TC_PREF_LOOP_SKIP_BASE + 1,
                        stage: "erspan_loop_skip".to_owned(),
                        detail: "skip ip proto gre / outer tunnel".to_owned(),
                    });
                }
                MirrorDestinationKind::MirrorPort => {}
            }

            let dirs: &[bool] = match src.direction {
                MirrorDirection::Ingress => &[false],
                MirrorDirection::Egress => &[true],
                MirrorDirection::Both => &[false, true],
            };
            for &is_egress in dirs {
                let entry = next_mirror_prio
                    .entry((src.interface.clone(), is_egress))
                    .or_insert(TC_PREF_PORT_MIRROR_BASE);
                let prio = (*entry).min(TC_PREF_EBPF_TELEMETRY_BASE.saturating_sub(1));
                *entry = entry
                    .saturating_add(1)
                    .min(TC_PREF_EBPF_TELEMETRY_BASE.saturating_sub(1));
                plan.filters.push(TcFilterPlanItem {
                    interface: src.interface.clone(),
                    is_egress,
                    priority: prio,
                    stage: "port_mirror_act_mirred".to_owned(),
                    detail: format!(
                        "session={} dst={} rate={}Mbps sample=1/{}",
                        sess.id, dst.id, sess.rate_limit_mbps, sess.sampling_ratio
                    ),
                });
            }
        }
    }

    plan
}

/// Pure-Rust клиент `Linux TC` поверх `NETLINK_ROUTE`.
pub struct TcNetlinkClient {
    sock: NetlinkSocket,
}

impl TcNetlinkClient {
    pub fn open() -> Result<Self, NetlinkError> {
        Ok(Self {
            sock: NetlinkSocket::open(NetlinkProto::Route, 0)?,
        })
    }

    /// Устанавливает qdisc `clsact` на заданный `ifindex`.
    pub fn ensure_clsact(&mut self, ifindex: i32) -> Result<(), NetlinkError> {
        let seq = self.sock.next_seq();
        let msg = encode_clsact_qdisc_msg(ifindex, seq);
        match self.sock.transact_ack(&msg, &[seq]) {
            Ok(()) | Err(NetlinkError::KernelAck { code: -17, .. }) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Атомарно пересоздаёт `clsact` (`RTM_DELQDISC` + `RTM_NEWQDISC`), очищая устаревшие TC-фильтры
    /// перед идемпотентным применением актуального `TcReconcilePlan`.
    pub fn reset_clsact(&mut self, ifindex: i32) -> Result<(), NetlinkError> {
        let seq = self.sock.next_seq();
        let del_msg = encode_del_clsact_qdisc_msg(ifindex, seq);
        match self.sock.transact_ack(&del_msg, &[seq]) {
            Ok(())
            | Err(NetlinkError::KernelAck { code: -2, .. })
            | Err(NetlinkError::KernelAck { code: -22, .. }) => {}
            Err(e) => return Err(e),
        }
        self.ensure_clsact(ifindex)
    }

    /// Устанавливает root qdisc `sch_cake` (`fair_aqm`: `nat` + `diffserv4` + `fwmark 0x00FF0000` + `overhead`).
    pub fn apply_cake_qdisc(
        &mut self,
        ifindex: i32,
        cfg: &QosInterfaceConfig,
    ) -> Result<(), NetlinkError> {
        let seq = self.sock.next_seq();
        let msg = encode_cake_qdisc_msg(ifindex, cfg, seq);
        self.sock.transact_ack(&msg, &[seq])
    }

    /// Устанавливает root `HTB` + листовые классы `CIR`/`PIR` + `fq_codel` (`sla_hierarchical`).
    pub fn apply_htb_sla_qdisc(
        &mut self,
        ifindex: i32,
        cfg: &QosInterfaceConfig,
    ) -> Result<(), NetlinkError> {
        let default_minor = cfg
            .sla_classes
            .last()
            .map_or(1u32, |c| u32::from(c.class_id).max(1));
        let seq_root = self.sock.next_seq();
        let root_msg = encode_htb_root_qdisc_msg_with_defcls(ifindex, default_minor, seq_root);
        self.sock.transact_ack(&root_msg, &[seq_root])?;

        for cls in &cfg.sla_classes {
            let class_handle = (1u32 << 16) | u32::from(cls.class_id).max(1);
            let seq_c = self.sock.next_seq();
            let c_msg = encode_htb_class_msg(
                ifindex,
                class_handle,
                1u32 << 16,
                cls.cir_kbps,
                cls.pir_kbps,
                seq_c,
            );
            self.sock.transact_ack(&c_msg, &[seq_c])?;

            let leaf_handle = (u32::from(cls.class_id).max(1) * 10) << 16;
            let seq_q = self.sock.next_seq();
            let q_msg = encode_fq_codel_leaf_msg(ifindex, class_handle, leaf_handle, seq_q);
            self.sock.transact_ack(&q_msg, &[seq_q])?;
        }
        Ok(())
    }

    /// Вешает фильтр `matchall` + `act_mirred` (`egress mirror` или `egress redirect` в `IFB`).
    pub fn add_matchall_mirred_filter(
        &mut self,
        src_ifindex: i32,
        dst_ifindex: u32,
        is_egress: bool,
        priority: u16,
        redirect_to_ifb: bool,
    ) -> Result<(), NetlinkError> {
        let seq = self.sock.next_seq();
        let msg = encode_matchall_mirred_filter_msg(
            src_ifindex,
            dst_ifindex,
            is_egress,
            priority,
            redirect_to_ifb,
            seq,
        );
        self.sock.transact_ack(&msg, &[seq])
    }

    /// Вешает безусловный `matchall action drop` на `ingress` зеркального порта (`TX-only`, `IFACE-06`).
    pub fn add_mirror_ingress_drop(&mut self, mirror_ifindex: i32) -> Result<(), NetlinkError> {
        let seq = self.sock.next_seq();
        let msg = encode_matchall_gact_drop_msg(mirror_ifindex, TC_PREF_LOOP_SKIP_BASE, seq);
        self.sock.transact_ack(&msg, &[seq])
    }

    /// Вешает `matchall` + `act_ctinfo cpmark` (`mask 0x00FF0000`, `zone <vrf_id>`) для QoS (`QOS-01..03`).
    pub fn add_qos_ctinfo_filter(
        &mut self,
        ifindex: i32,
        vrf_ct_zone: u16,
        priority: u16,
    ) -> Result<(), NetlinkError> {
        let seq = self.sock.next_seq();
        let msg = encode_matchall_ctinfo_filter_msg(ifindex, vrf_ct_zone, priority, seq);
        self.sock.transact_ack(&msg, &[seq])
    }

    /// Устанавливает root `sch_fq` qdisc на интерфейсе (`P2 HighSpeedEdt`, `QOS-04`).
    pub fn apply_fq_root_qdisc(&mut self, ifindex: i32) -> Result<(), NetlinkError> {
        let seq = self.sock.next_seq();
        let msg = encode_fq_root_qdisc_msg(ifindex, seq);
        self.sock.transact_ack(&msg, &[seq])
    }

    /// Вешает `cls_bpf` фильтр (`direct-action`) на `TC clsact` (`pref 250` RTT / `pref 300` EDT).
    pub fn attach_tc_bpf_filter(
        &mut self,
        ifindex: i32,
        is_egress: bool,
        priority: u16,
        prog_fd: i32,
        name: &str,
    ) -> Result<(), NetlinkError> {
        let seq = self.sock.next_seq();
        let msg = encode_tc_bpf_filter_msg(ifindex, is_egress, priority, prog_fd, name, seq);
        self.sock.transact_ack(&msg, &[seq])
    }

    /// Устанавливает фильтры `L2 Storm Control` (`pref 150..=152`, `cls_flower` + `act_police` PPS) на `clsact ingress`.
    pub fn add_storm_control_filters(
        &mut self,
        ifindex: i32,
        sc: &StormControlInterfaceConfig,
    ) -> Result<usize, NetlinkError> {
        let mut applied = 0usize;
        if sc.broadcast_pps > 0 {
            let seq = self.sock.next_seq();
            let msg = encode_flower_police_mac_msg(
                ifindex,
                TC_PREF_STORM_CONTROL_BASE,
                [0xff; 6],
                [0xff; 6],
                u64::from(sc.broadcast_pps),
                seq,
            );
            self.sock.transact_ack(&msg, &[seq])?;
            applied += 1;
        }
        if sc.multicast_pps > 0 {
            let seq = self.sock.next_seq();
            let msg = encode_flower_police_mac_msg(
                ifindex,
                TC_PREF_STORM_CONTROL_BASE + 1,
                [0x01, 0, 0, 0, 0, 0],
                [0x01, 0, 0, 0, 0, 0],
                u64::from(sc.multicast_pps),
                seq,
            );
            self.sock.transact_ack(&msg, &[seq])?;
            applied += 1;
        }
        if sc.unknown_unicast_pps > 0 {
            let seq = self.sock.next_seq();
            let msg = encode_flower_police_mac_msg(
                ifindex,
                TC_PREF_STORM_CONTROL_BASE + 2,
                [0x00; 6],
                [0x01, 0, 0, 0, 0, 0],
                u64::from(sc.unknown_unicast_pps),
                seq,
            );
            self.sock.transact_ack(&msg, &[seq])?;
            applied += 1;
        }
        Ok(applied)
    }

    /// Вешает `cls_flower` loop-skip для `RSPAN` (`vlan_id == rspan_vid`, `pref 100`, `TC_ACT_OK`).
    pub fn add_rspan_loop_skip(
        &mut self,
        ifindex: i32,
        vlan_id: u16,
        priority: u16,
    ) -> Result<(), NetlinkError> {
        let seq = self.sock.next_seq();
        let msg = encode_flower_vlan_skip_msg(ifindex, vlan_id, priority, seq);
        self.sock.transact_ack(&msg, &[seq])
    }

    /// Вешает `cls_flower` loop-skip для `ERSPAN` (`ip proto GRE=47`, `pref 101`, `TC_ACT_OK`).
    pub fn add_erspan_loop_skip(
        &mut self,
        ifindex: i32,
        priority: u16,
    ) -> Result<(), NetlinkError> {
        let seq = self.sock.next_seq();
        let msg = encode_flower_gre_skip_msg(ifindex, priority, seq);
        self.sock.transact_ack(&msg, &[seq])
    }
}

#[must_use]
pub fn encode_del_clsact_qdisc_msg(ifindex: i32, seq: u32) -> Vec<u8> {
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(
        RTM_DELQDISC,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS,
        seq,
    );
    buf.push_tcmsg(AF_UNSPEC, ifindex, 0xFFFF_0000, TC_H_CLSACT, 0);
    buf.attr_str(TCA_KIND, "clsact");
    buf.end_nlmsg(m);
    buf.into_vec()
}

#[must_use]
pub fn encode_clsact_qdisc_msg(ifindex: i32, seq: u32) -> Vec<u8> {
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(
        RTM_NEWQDISC,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    buf.push_tcmsg(AF_UNSPEC, ifindex, 0xFFFF_0000, TC_H_CLSACT, 0);
    buf.attr_str(TCA_KIND, "clsact");
    buf.end_nlmsg(m);
    buf.into_vec()
}

#[must_use]
pub fn encode_cake_qdisc_msg(ifindex: i32, cfg: &QosInterfaceConfig, seq: u32) -> Vec<u8> {
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(
        RTM_NEWQDISC,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    buf.push_tcmsg(AF_UNSPEC, ifindex, 1u32 << 16, TC_H_ROOT, 0);
    buf.attr_str(TCA_KIND, "cake");
    let rate_bytes_per_sec = u64::from(cfg.egress_kbps) * 125;
    buf.nested(TCA_OPTIONS, |opt| {
        opt.attr_ne64(TCA_CAKE_BASE_RATE64, rate_bytes_per_sec);
        opt.attr_ne32(TCA_CAKE_DIFFSERV_MODE, 0); // CAKE_DIFFSERV_DIFFSERV4 = 0
        opt.attr_ne32(TCA_CAKE_NAT, 1);
        opt.attr_ne32(TCA_CAKE_OVERHEAD, u32::from(cfg.overhead_bytes));
        opt.attr_ne32(TCA_CAKE_FWMARK, MARK_QOS_CLASS_MASK);
    });
    buf.end_nlmsg(m);
    buf.into_vec()
}

#[must_use]
pub fn encode_htb_root_qdisc_msg(ifindex: i32, seq: u32) -> Vec<u8> {
    encode_htb_root_qdisc_msg_with_defcls(ifindex, 1, seq)
}

#[must_use]
pub(crate) fn encode_htb_root_qdisc_msg_with_defcls(
    ifindex: i32,
    defcls: u32,
    seq: u32,
) -> Vec<u8> {
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(
        RTM_NEWQDISC,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    buf.push_tcmsg(AF_UNSPEC, ifindex, 1u32 << 16, TC_H_ROOT, 0);
    buf.attr_str(TCA_KIND, "htb");
    // struct tc_htb_glob { version=3, rate2quantum=10, defcls, debug=0, direct_pkts=0 }
    let mut glob = [0u8; 20];
    glob[0..4].copy_from_slice(&3u32.to_ne_bytes());
    glob[4..8].copy_from_slice(&10u32.to_ne_bytes());
    glob[8..12].copy_from_slice(&defcls.max(1).to_ne_bytes());
    buf.nested(TCA_OPTIONS, |opt| {
        opt.attr(2, &glob); // TCA_HTB_INIT = 2
    });
    buf.end_nlmsg(m);
    buf.into_vec()
}

#[must_use]
pub fn encode_htb_class_msg(
    ifindex: i32,
    handle: u32,
    parent: u32,
    cir_kbps: u32,
    pir_kbps: u32,
    seq: u32,
) -> Vec<u8> {
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(
        RTM_NEWTCLASS,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    buf.push_tcmsg(AF_UNSPEC, ifindex, handle, parent, 0);
    buf.attr_str(TCA_KIND, "htb");
    // struct tc_htb_opt (44 байта): rate (12B) + ceil (12B) + buffer + cbuffer + quantum + level + prio
    let mut opt_bytes = [0u8; 44];
    let cir_bps = cir_kbps.saturating_mul(125);
    let pir_bps = pir_kbps.saturating_mul(125);
    opt_bytes[8..12].copy_from_slice(&cir_bps.to_ne_bytes());
    opt_bytes[20..24].copy_from_slice(&pir_bps.to_ne_bytes());
    opt_bytes[24..28].copy_from_slice(&1600u32.to_ne_bytes()); // buffer
    opt_bytes[28..32].copy_from_slice(&1600u32.to_ne_bytes()); // cbuffer
    buf.nested(TCA_OPTIONS, |opt| {
        opt.attr(1, &opt_bytes); // TCA_HTB_PARMS = 1
        opt.attr_ne64(6, u64::from(cir_bps)); // TCA_HTB_RATE64 = 6
        opt.attr_ne64(7, u64::from(pir_bps)); // TCA_HTB_CEIL64 = 7
    });
    buf.end_nlmsg(m);
    buf.into_vec()
}

#[must_use]
pub fn encode_fq_codel_leaf_msg(ifindex: i32, parent: u32, handle: u32, seq: u32) -> Vec<u8> {
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(
        RTM_NEWQDISC,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    buf.push_tcmsg(AF_UNSPEC, ifindex, handle, parent, 0);
    buf.attr_str(TCA_KIND, "fq_codel");
    buf.end_nlmsg(m);
    buf.into_vec()
}

#[must_use]
pub fn encode_matchall_mirred_filter_msg(
    src_ifindex: i32,
    dst_ifindex: u32,
    is_egress: bool,
    priority: u16,
    redirect_to_ifb: bool,
    seq: u32,
) -> Vec<u8> {
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(
        RTM_NEWTFILTER,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    let parent = 0xFFFF_0000
        | if is_egress {
            TC_H_MIN_EGRESS
        } else {
            TC_H_MIN_INGRESS
        };
    // tcm_info = (priority << 16) | htons(ETH_P_ALL = 0x0003); tcm_handle = 1 для идемпотентного REPLACE (иначе -EEXIST!)
    let proto_be = u32::from(0x0003u16.to_be());
    let info = (u32::from(priority) << 16) | proto_be;
    buf.push_tcmsg(AF_UNSPEC, src_ifindex, 1, parent, info);
    buf.attr_str(TCA_KIND, "matchall");
    buf.nested(TCA_OPTIONS, |opt| {
        opt.nested(2, |acts| {
            // TCA_MATCHALL_ACT = 2
            acts.nested(1, |act| {
                act.attr_str(1, "mirred"); // TCA_ACT_KIND = 1
                act.nested(2, |mopt| {
                    // TCA_ACT_OPTIONS = 2; struct tc_mirred (28B):
                    // tc_gen { index(0..4), capab(4..8), action(8..12), refcnt(12..16), bindcnt(16..20) },
                    // eaction(20..24), ifindex(24..28)
                    let mut parms = [0u8; 28];
                    let tc_action: i32 = if redirect_to_ifb { 4 } else { 3 }; // TC_ACT_STOLEN=4 / TC_ACT_PIPE=3
                    let eaction: i32 = if redirect_to_ifb {
                        TCA_EGRESS_REDIR
                    } else {
                        TCA_EGRESS_MIRROR
                    };
                    parms[8..12].copy_from_slice(&tc_action.to_ne_bytes());
                    parms[20..24].copy_from_slice(&eaction.to_ne_bytes());
                    parms[24..28].copy_from_slice(&dst_ifindex.to_ne_bytes());
                    mopt.attr(TCA_MIRRED_PARMS, &parms);
                });
            });
        });
    });
    buf.end_nlmsg(m);
    buf.into_vec()
}

#[must_use]
pub fn encode_matchall_gact_drop_msg(ifindex: i32, priority: u16, seq: u32) -> Vec<u8> {
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(
        RTM_NEWTFILTER,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    let parent = 0xFFFF_0000 | TC_H_MIN_INGRESS;
    let info = (u32::from(priority) << 16) | u32::from(0x0003u16.to_be());
    buf.push_tcmsg(AF_UNSPEC, ifindex, 1, parent, info);
    buf.attr_str(TCA_KIND, "matchall");
    buf.nested(TCA_OPTIONS, |opt| {
        opt.nested(2, |acts| {
            acts.nested(1, |act| {
                act.attr_str(1, "gact");
                act.nested(2, |gopt| {
                    // struct tc_gact (20B): index, capab, action=TC_ACT_SHOT(2), refcnt, bindcnt
                    let mut parms = [0u8; 20];
                    parms[8..12].copy_from_slice(&TC_ACT_SHOT.to_ne_bytes());
                    gopt.attr(2, &parms); // TCA_GACT_PARMS = 2
                });
            });
        });
    });
    buf.end_nlmsg(m);
    buf.into_vec()
}

#[must_use]
pub fn encode_matchall_ctinfo_filter_msg(
    ifindex: i32,
    vrf_ct_zone: u16,
    priority: u16,
    seq: u32,
) -> Vec<u8> {
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(
        RTM_NEWTFILTER,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    let parent = 0xFFFF_0000 | TC_H_MIN_INGRESS;
    let info = (u32::from(priority) << 16) | u32::from(0x0003u16.to_be());
    buf.push_tcmsg(AF_UNSPEC, ifindex, 1, parent, info);
    buf.attr_str(TCA_KIND, "matchall");
    buf.nested(TCA_OPTIONS, |opt| {
        opt.nested(2, |acts| {
            acts.nested(1, |act| {
                act.attr_str(1, "ctinfo");
                act.nested(2, |copt| {
                    let mut parms = [0u8; 20];
                    parms[8..12].copy_from_slice(&3i32.to_ne_bytes()); // TC_ACT_PIPE = 3
                    copt.attr(TCA_CTINFO_ACT, &parms);
                    copt.attr_ne16(TCA_CTINFO_ZONE, vrf_ct_zone);
                    copt.attr_ne32(TCA_CTINFO_PARMS_CPMARK_MASK, MARK_QOS_CLASS_MASK);
                });
            });
        });
    });
    buf.end_nlmsg(m);
    buf.into_vec()
}

/// Сериализует root `sch_fq` qdisc (`P2 HighSpeedEdt`, `QOS-04`: lockless EDT pacing поверх `BPF_SKB_TSTAMP_DELIVERY_MONO`).
#[must_use]
pub fn encode_fq_root_qdisc_msg(ifindex: i32, seq: u32) -> Vec<u8> {
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(
        RTM_NEWQDISC,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    buf.push_tcmsg(AF_UNSPEC, ifindex, 0x0001_0000, TC_H_ROOT, 0);
    buf.attr_str(TCA_KIND, "fq");
    buf.end_nlmsg(m);
    buf.into_vec()
}

/// Сериализует `RTM_NEWTFILTER` с `TCA_KIND = "bpf"` (`direct-action`) для `TC clsact` (`pref 250` RTT / `pref 300` EDT).
#[must_use]
pub fn encode_tc_bpf_filter_msg(
    ifindex: i32,
    is_egress: bool,
    priority: u16,
    prog_fd: i32,
    name: &str,
    seq: u32,
) -> Vec<u8> {
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(
        RTM_NEWTFILTER,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    let parent = 0xFFFF_0000
        | if is_egress {
            TC_H_MIN_EGRESS
        } else {
            TC_H_MIN_INGRESS
        };
    let info = (u32::from(priority) << 16) | u32::from(0x0003u16.to_be());
    buf.push_tcmsg(AF_UNSPEC, ifindex, 1, parent, info);
    buf.attr_str(TCA_KIND, "bpf");
    buf.nested(TCA_OPTIONS, |opt| {
        opt.attr_ne32(TCA_BPF_FD, u32::from_ne_bytes(prog_fd.to_ne_bytes()));
        opt.attr_str(TCA_BPF_NAME, name);
        opt.attr_ne32(TCA_BPF_FLAGS, TCA_BPF_FLAG_ACT_DIRECT);
    });
    buf.end_nlmsg(m);
    buf.into_vec()
}

/// Сериализует `RTM_NEWTFILTER` (`cls_flower` по `dst_mac/mask` + `act_police` `PKTRATE64`) для L2 Storm Control.
#[must_use]
pub fn encode_flower_police_mac_msg(
    ifindex: i32,
    priority: u16,
    dst_mac: [u8; 6],
    dst_mac_mask: [u8; 6],
    pps_limit: u64,
    seq: u32,
) -> Vec<u8> {
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(
        RTM_NEWTFILTER,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    let parent = 0xFFFF_0000 | TC_H_MIN_INGRESS;
    let info = (u32::from(priority) << 16) | u32::from(0x0003u16.to_be());
    buf.push_tcmsg(AF_UNSPEC, ifindex, 1, parent, info);
    buf.attr_str(TCA_KIND, "flower");
    buf.nested(TCA_OPTIONS, |opt| {
        opt.attr(TCA_FLOWER_KEY_ETH_DST, &dst_mac);
        opt.attr(TCA_FLOWER_KEY_ETH_DST_MASK, &dst_mac_mask);
        opt.nested(TCA_FLOWER_ACT, |acts| {
            acts.nested(1, |act| {
                act.attr_str(1, "police");
                act.nested(2, |popt| {
                    let mut parms = [0u8; 56];
                    parms[4..8].copy_from_slice(&TC_ACT_SHOT.to_ne_bytes());
                    popt.attr(TCA_POLICE_TBF, &parms);
                    popt.attr(TCA_POLICE_RESULT, &TC_ACT_OK.to_ne_bytes());
                    let burst = pps_limit.clamp(16, 4096);
                    popt.attr(TCA_POLICE_PKTRATE64, &pps_limit.to_ne_bytes());
                    popt.attr(TCA_POLICE_PKTBURST64, &burst.to_ne_bytes());
                });
            });
        });
    });
    buf.end_nlmsg(m);
    buf.into_vec()
}

/// Сериализует `RTM_NEWTFILTER` (`cls_flower` по `802.1Q VLAN ID` + `act_gact TC_ACT_OK`) для RSPAN loop-skip.
#[must_use]
pub fn encode_flower_vlan_skip_msg(ifindex: i32, vlan_id: u16, priority: u16, seq: u32) -> Vec<u8> {
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(
        RTM_NEWTFILTER,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    let parent = 0xFFFF_0000 | TC_H_MIN_INGRESS;
    let info = (u32::from(priority) << 16) | u32::from(ETH_P_8021Q.to_be());
    buf.push_tcmsg(AF_UNSPEC, ifindex, 1, parent, info);
    buf.attr_str(TCA_KIND, "flower");
    buf.nested(TCA_OPTIONS, |opt| {
        opt.attr_ne16(TCA_FLOWER_KEY_VLAN_ID, vlan_id & 0x0FFF);
        opt.nested(TCA_FLOWER_ACT, |acts| {
            acts.nested(1, |act| {
                act.attr_str(1, "gact");
                act.nested(2, |gopt| {
                    let mut parms = [0u8; 20];
                    parms[8..12].copy_from_slice(&TC_ACT_OK.to_ne_bytes());
                    gopt.attr(2, &parms);
                });
            });
        });
    });
    buf.end_nlmsg(m);
    buf.into_vec()
}

/// Сериализует `RTM_NEWTFILTER` (`cls_flower` по `IPv4 GRE=47` + `act_gact TC_ACT_OK`) для ERSPAN loop-skip.
#[must_use]
pub fn encode_flower_gre_skip_msg(ifindex: i32, priority: u16, seq: u32) -> Vec<u8> {
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(
        RTM_NEWTFILTER,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    let parent = 0xFFFF_0000 | TC_H_MIN_INGRESS;
    let info = (u32::from(priority) << 16) | u32::from(ETH_P_IP.to_be());
    buf.push_tcmsg(AF_UNSPEC, ifindex, 1, parent, info);
    buf.attr_str(TCA_KIND, "flower");
    buf.nested(TCA_OPTIONS, |opt| {
        opt.attr_be16(TCA_FLOWER_KEY_ETH_TYPE, ETH_P_IP);
        opt.attr_u8(TCA_FLOWER_KEY_IP_PROTO, 47);
        opt.nested(TCA_FLOWER_ACT, |acts| {
            acts.nested(1, |act| {
                act.attr_str(1, "gact");
                act.nested(2, |gopt| {
                    let mut parms = [0u8; 20];
                    parms[8..12].copy_from_slice(&TC_ACT_OK.to_ne_bytes());
                    gopt.attr(2, &parms);
                });
            });
        });
    });
    buf.end_nlmsg(m);
    buf.into_vec()
}
