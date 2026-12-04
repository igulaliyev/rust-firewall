//! Изолированный `#![no_std]` eBPF-крейт профиля ускорения P2 (`MIT OR GPL-2.0-only`,
//! ELF-секция `license = "Dual MIT/GPL\0"`):
//! - `XDP Early Filter` с 2-поколенческой атомарной LPM-таблицей и **обязательным `XDP_PASS`**
//!   для IPv4-фрагментов и IPv6 Fragment Header (`nexthdr == 44`);
//! - `TC egress EDT` (`bpf_skb_set_tstamp` + `sch_fq`, `QOS-04`) и `TC ingress policer`;
//! - `TC clsact pref 250` пассивная `TCP RTT` телеметрия в `RingBuf` (`OBS-04`, всегда `TC_ACT_UNSPEC`);
//! - `raw_tracepoint "kfree_skb"` трассировщик причин сброса `pwru` (`DIAG-05`).
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod elf_builder;
pub mod programs;

pub use elf_builder::{EBPF_LICENSE_BYTES, EM_BPF, build_ebpf_elf64};
pub use programs::{
    BPF_FUNC_KTIME_GET_NS, BPF_FUNC_MAP_LOOKUP_ELEM, BPF_FUNC_RINGBUF_OUTPUT,
    BPF_FUNC_SKB_SET_TSTAMP, BPF_SKB_TSTAMP_DELIVERY_MONO, BpfInsn, EbpfRttEventRaw,
    PwruDropEventRaw, TC_ACT_OK, TC_ACT_SHOT, TC_ACT_UNSPEC, XDP_DROP, XDP_PASS, XdpProgramMapFds,
    build_pwru_kfree_skb_prog, build_tc_egress_edt_prog, build_tc_ingress_policer_prog,
    build_tc_rtt_telemetry_prog, build_xdp_early_filter_prog,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_ebpf_programs_and_dual_mit_gpl_elf64() {
        let xdp = build_xdp_early_filter_prog(XdpProgramMapFds {
            gen_map_fd: 3,
            deny_v4_gen0_fd: 4,
            deny_v4_gen1_fd: 5,
            deny_v6_gen0_fd: 6,
            deny_v6_gen1_fd: 7,
            stats_map_fd: 8,
        });
        assert!(xdp.len() > 80);
        // Последняя инструкция обязана быть BPF_EXIT (0x95)
        assert_eq!(xdp[xdp.len() - 1].code, 0x95);

        let elf = build_ebpf_elf64("xdp", &xdp);
        assert_eq!(&elf[0..4], b"\x7fELF");
        assert_eq!(u16::from_le_bytes([elf[18], elf[19]]), EM_BPF);
        assert!(
            elf.windows(EBPF_LICENSE_BYTES.len())
                .any(|w| w == EBPF_LICENSE_BYTES)
        );

        let edt = build_tc_egress_edt_prog(9);
        assert!(edt.iter().any(|i| i.imm == BPF_FUNC_SKB_SET_TSTAMP));
        let policer = build_tc_ingress_policer_prog(10);
        assert!(!policer.is_empty());
        let rtt = build_tc_rtt_telemetry_prog(11);
        assert!(rtt.iter().any(|i| i.imm == BPF_FUNC_RINGBUF_OUTPUT));
        assert!(rtt.iter().any(|i| i.imm == TC_ACT_UNSPEC));
        let pwru = build_pwru_kfree_skb_prog(12, 13);
        assert!(pwru.iter().any(|i| i.imm == BPF_FUNC_RINGBUF_OUTPUT));
    }
}
