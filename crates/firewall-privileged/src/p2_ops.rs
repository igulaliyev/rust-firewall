//! P2 Extensions привилегированные операции брокера (`firewall-privileged`, 100% без `unsafe`):
//! - Управление eBPF/XDP (`EbpfDataplaneRuntime`): 2-поколенческий атомарный LPM (`gen 0 <-> gen 1`),
//!   привязка `IFLA_XDP`, `TC egress EDT` (`QOS-04`), `TC clsact pref 250` RTT (`OBS-04`)
//!   и `raw_tracepoint "kfree_skb"` (`DIAG-05` pwru с жёстким лимитом `<= 30с`);
//! - Согласование `VLAN-aware Bridge / SVI`, `table bridge` (`NFPROTO_BRIDGE`), проверка `br_netfilter == 0`,
//!   и `Multi-Tenant VRF-Lite` (`RPDB pref 160/150` + меж-VRF маршруты).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::IpAddr;
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::path::Path;

use firewall_bpf_sys::{
    BPF_ANY, BPF_F_NO_PREALLOC, BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_LPM_TRIE,
    BPF_MAP_TYPE_PERCPU_ARRAY, BPF_MAP_TYPE_RINGBUF, BPF_PROG_TYPE_RAW_TRACEPOINT,
    BPF_PROG_TYPE_SCHED_CLS, BPF_PROG_TYPE_XDP, BpfSysError, BpfTestRunOutcome, create_bpf_map,
    load_bpf_prog, map_delete_batch, map_lookup_elem, map_update_batch, map_update_elem,
    num_possible_cpus, open_raw_tracepoint, prog_test_run_pkt,
};
use firewall_ebpf::{
    BpfInsn, EBPF_LICENSE_BYTES, XdpProgramMapFds, build_pwru_kfree_skb_prog,
    build_tc_egress_edt_prog, build_tc_ingress_policer_prog, build_tc_rtt_telemetry_prog,
    build_xdp_early_filter_prog,
};
use firewall_netlink::{
    NftNetlinkClient, RtNetlinkClient, TC_PREF_EBPF_TELEMETRY_BASE, TcNetlinkClient,
    compile_bridge_table,
};
use ipnet::IpNet;
use policy_ir::PolicyIr;

use crate::error::PrivilegedError;

const XDP_LPM_MAX_ENTRIES: u32 = 16_384;

fn map_bpf_err(err: BpfSysError) -> PrivilegedError {
    PrivilegedError::InvalidRequest(err.to_string())
}

/// Безопасно сериализует инструкции `BpfInsn` в little-endian байты (0 `unsafe`).
#[must_use]
pub fn insns_to_le_bytes(insns: &[BpfInsn]) -> Vec<u8> {
    let mut out = Vec::with_capacity(insns.len().saturating_mul(8));
    for insn in insns {
        out.extend_from_slice(&insn.to_le_bytes());
    }
    out
}

/// Кодирует IPv4/IPv6 CIDR в ключ `BPF_MAP_TYPE_LPM_TRIE`.
fn encode_lpm_key(net: IpNet) -> Vec<u8> {
    match net {
        IpNet::V4(v4) => {
            let mut key = Vec::with_capacity(8);
            key.extend_from_slice(&u32::from(v4.prefix_len()).to_ne_bytes());
            key.extend_from_slice(&v4.network().octets());
            key
        }
        IpNet::V6(v6) => {
            let mut key = Vec::with_capacity(20);
            key.extend_from_slice(&u32::from(v6.prefix_len()).to_ne_bytes());
            key.extend_from_slice(&v6.network().octets());
            key
        }
    }
}

/// Загруженный в Linux 6.12 экземпляр 2-поколенческого `XDP Early Filter`.
pub struct XdpLoadedState {
    pub prog_fd: OwnedFd,
    pub gen_map_fd: OwnedFd,
    pub deny_v4_gen0_fd: OwnedFd,
    pub deny_v4_gen1_fd: OwnedFd,
    pub deny_v6_gen0_fd: OwnedFd,
    pub deny_v6_gen1_fd: OwnedFd,
    pub stats_map_fd: OwnedFd,
    pub active_gen: u32,
    gen0_cidrs: Vec<IpNet>,
    gen1_cidrs: Vec<IpNet>,
    attached_ifaces: BTreeMap<i32, bool>,
}

impl XdpLoadedState {
    /// Создаёт все 6 eBPF-карт и загружает программу `XDP Early Filter` через `BPF_PROG_LOAD`.
    pub fn load_into_kernel() -> Result<Self, PrivilegedError> {
        let gen_map_fd =
            create_bpf_map(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0, "fw_xdp_gen").map_err(map_bpf_err)?;
        let deny_v4_gen0_fd = create_bpf_map(
            BPF_MAP_TYPE_LPM_TRIE,
            8,
            4,
            XDP_LPM_MAX_ENTRIES,
            BPF_F_NO_PREALLOC,
            "fw_deny_v4_g0",
        )
        .map_err(map_bpf_err)?;
        let deny_v4_gen1_fd = create_bpf_map(
            BPF_MAP_TYPE_LPM_TRIE,
            8,
            4,
            XDP_LPM_MAX_ENTRIES,
            BPF_F_NO_PREALLOC,
            "fw_deny_v4_g1",
        )
        .map_err(map_bpf_err)?;
        let deny_v6_gen0_fd = create_bpf_map(
            BPF_MAP_TYPE_LPM_TRIE,
            20,
            4,
            XDP_LPM_MAX_ENTRIES,
            BPF_F_NO_PREALLOC,
            "fw_deny_v6_g0",
        )
        .map_err(map_bpf_err)?;
        let deny_v6_gen1_fd = create_bpf_map(
            BPF_MAP_TYPE_LPM_TRIE,
            20,
            4,
            XDP_LPM_MAX_ENTRIES,
            BPF_F_NO_PREALLOC,
            "fw_deny_v6_g1",
        )
        .map_err(map_bpf_err)?;
        let stats_map_fd = create_bpf_map(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 4, 0, "fw_xdp_stats")
            .map_err(map_bpf_err)?;

        let zero_key = 0u32.to_ne_bytes();
        let zero_val = 0u32.to_ne_bytes();
        map_update_elem(gen_map_fd.as_fd(), &zero_key, &zero_val, BPF_ANY).map_err(map_bpf_err)?;

        let insns = build_xdp_early_filter_prog(XdpProgramMapFds {
            gen_map_fd: gen_map_fd.as_raw_fd(),
            deny_v4_gen0_fd: deny_v4_gen0_fd.as_raw_fd(),
            deny_v4_gen1_fd: deny_v4_gen1_fd.as_raw_fd(),
            deny_v6_gen0_fd: deny_v6_gen0_fd.as_raw_fd(),
            deny_v6_gen1_fd: deny_v6_gen1_fd.as_raw_fd(),
            stats_map_fd: stats_map_fd.as_raw_fd(),
        });
        let insn_bytes = insns_to_le_bytes(&insns);
        let prog_fd = load_bpf_prog(
            BPF_PROG_TYPE_XDP,
            &insn_bytes,
            EBPF_LICENSE_BYTES,
            "fw_xdp_early",
        )
        .map_err(map_bpf_err)?;

        Ok(Self {
            prog_fd,
            gen_map_fd,
            deny_v4_gen0_fd,
            deny_v4_gen1_fd,
            deny_v6_gen0_fd,
            deny_v6_gen1_fd,
            stats_map_fd,
            active_gen: 0,
            gen0_cidrs: Vec::new(),
            gen1_cidrs: Vec::new(),
            attached_ifaces: BTreeMap::new(),
        })
    }

    /// Заполняет НЕАКТИВНОЕ поколение (`1 - active_gen`) новыми CIDR без касания активного трафика.
    pub fn stage_inactive_generation(
        &mut self,
        deny_cidrs: &[IpNet],
    ) -> Result<u32, PrivilegedError> {
        let target_gen = u32::from(self.active_gen == 0);
        let (v4_map, v6_map, tracked) = if target_gen == 0 {
            (
                self.deny_v4_gen0_fd.as_fd(),
                self.deny_v6_gen0_fd.as_fd(),
                &mut self.gen0_cidrs,
            )
        } else {
            (
                self.deny_v4_gen1_fd.as_fd(),
                self.deny_v6_gen1_fd.as_fd(),
                &mut self.gen1_cidrs,
            )
        };

        let mut old_v4_keys = Vec::new();
        let mut old_v4_count = 0u32;
        let mut old_v6_keys = Vec::new();
        let mut old_v6_count = 0u32;
        let mut seen_old = BTreeSet::new();
        for old in tracked.drain(..) {
            if !seen_old.insert(old) {
                continue;
            }
            let key = encode_lpm_key(old);
            match old.addr() {
                IpAddr::V4(_) => {
                    old_v4_keys.extend_from_slice(&key);
                    old_v4_count = old_v4_count.saturating_add(1);
                }
                IpAddr::V6(_) => {
                    old_v6_keys.extend_from_slice(&key);
                    old_v6_count = old_v6_count.saturating_add(1);
                }
            }
        }
        if old_v4_count > 0 {
            let _ = map_delete_batch(v4_map, &old_v4_keys, old_v4_count);
        }
        if old_v6_count > 0 {
            let _ = map_delete_batch(v6_map, &old_v6_keys, old_v6_count);
        }

        let one_val = 1u32.to_ne_bytes();
        let mut new_v4_keys = Vec::new();
        let mut new_v4_vals = Vec::new();
        let mut new_v4_count = 0u32;
        let mut new_v6_keys = Vec::new();
        let mut new_v6_vals = Vec::new();
        let mut new_v6_count = 0u32;
        let mut seen_new = BTreeSet::new();
        for &cidr in deny_cidrs {
            if !seen_new.insert(cidr) {
                continue;
            }
            let key = encode_lpm_key(cidr);
            match cidr.addr() {
                IpAddr::V4(_) => {
                    new_v4_keys.extend_from_slice(&key);
                    new_v4_vals.extend_from_slice(&one_val);
                    new_v4_count = new_v4_count.saturating_add(1);
                }
                IpAddr::V6(_) => {
                    new_v6_keys.extend_from_slice(&key);
                    new_v6_vals.extend_from_slice(&one_val);
                    new_v6_count = new_v6_count.saturating_add(1);
                }
            }
            tracked.push(cidr);
        }
        if new_v4_count > 0 {
            map_update_batch(v4_map, &new_v4_keys, &new_v4_vals, new_v4_count, BPF_ANY)
                .map_err(map_bpf_err)?;
        }
        if new_v6_count > 0 {
            map_update_batch(v6_map, &new_v6_keys, &new_v6_vals, new_v6_count, BPF_ANY)
                .map_err(map_bpf_err)?;
        }
        Ok(target_gen)
    }

    /// Атомарно переключает `gen_map[0]` на целевое поколение (`0` или `1`).
    pub fn flip_active_generation(&mut self, target_gen: u32) -> Result<u32, PrivilegedError> {
        let g = target_gen & 1;
        let key = 0u32.to_ne_bytes();
        let val = g.to_ne_bytes();
        map_update_elem(self.gen_map_fd.as_fd(), &key, &val, BPF_ANY).map_err(map_bpf_err)?;
        self.active_gen = g;
        Ok(g)
    }

    /// Прикрепляет загруженную XDP-программу к интерфейсу (`IFLA_XDP`: driver или generic SKB mode).
    pub fn attach_to_interface(
        &self,
        ifindex: i32,
        driver_mode: bool,
    ) -> Result<(), PrivilegedError> {
        let mut rt = RtNetlinkClient::open()?;
        rt.attach_xdp_fd(ifindex, self.prog_fd.as_raw_fd(), driver_mode)?;
        Ok(())
    }

    /// Синхронизирует привязку `IFLA_XDP` с целевым списком `desired_ifindices`:
    /// - открепляет снятые интерфейсы (`prog_fd = -1`, игнорируя `-ENODEV`);
    /// - прикрепляет новые в `driver_mode`, с автоматическим откатом на `XDP_FLAGS_SKB_MODE`
    ///   при `-EOPNOTSUPP` (`-95`) или `-EINVAL` (`-22`, например `veth`/`virtio`).
    pub fn sync_interfaces(&mut self, desired_ifindices: &[i32]) -> Result<usize, PrivilegedError> {
        let desired_set: BTreeSet<i32> = desired_ifindices.iter().copied().collect();
        let mut rt = RtNetlinkClient::open()?;
        let to_detach: Vec<(i32, bool)> = self
            .attached_ifaces
            .iter()
            .filter(|(idx, _)| !desired_set.contains(idx))
            .map(|(&idx, &drv)| (idx, drv))
            .collect();
        for (old_idx, was_drv) in to_detach {
            match rt.attach_xdp_fd(old_idx, -1, was_drv) {
                Ok(())
                | Err(firewall_netlink::NetlinkError::KernelAck { code: -19, .. })
                | Err(firewall_netlink::NetlinkError::KernelAck { code: -2, .. }) => {}
                Err(e) => return Err(e.into()),
            }
            self.attached_ifaces.remove(&old_idx);
        }

        let prog_raw = self.prog_fd.as_raw_fd();
        for &ifidx in &desired_set {
            if self.attached_ifaces.contains_key(&ifidx) {
                continue;
            }
            match rt.attach_xdp_fd(ifidx, prog_raw, true) {
                Ok(()) => {
                    self.attached_ifaces.insert(ifidx, true);
                }
                Err(firewall_netlink::NetlinkError::KernelAck {
                    code: -95 | -22, ..
                }) => {
                    rt.attach_xdp_fd(ifidx, prog_raw, false)?;
                    self.attached_ifaces.insert(ifidx, false);
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(self.attached_ifaces.len())
    }

    /// Число интерфейсов, к которым сейчас прикреплён `XDP Early Filter`.
    #[must_use]
    pub fn attached_ifaces_len(&self) -> usize {
        self.attached_ifaces.len()
    }

    /// Выполняет реальный прогон пакета через загруженную XDP-программу (`BPF_PROG_TEST_RUN`).
    pub fn test_run_packet(&self, pkt: &[u8]) -> Result<BpfTestRunOutcome, PrivilegedError> {
        prog_test_run_pkt(self.prog_fd.as_fd(), pkt, 1).map_err(map_bpf_err)
    }

    /// Суммирует per-CPU счётчики `[pass, drop_v4, drop_v6, frag_pass]` из `stats_map`.
    pub fn read_percpu_stats(&self) -> Result<[u64; 4], PrivilegedError> {
        let cpus = num_possible_cpus().map_err(map_bpf_err)?;
        let mut buf = vec![0u8; cpus.saturating_mul(8)];
        let mut totals = [0u64; 4];
        for (idx, slot) in totals.iter_mut().enumerate() {
            let key = (idx as u32).to_ne_bytes();
            if map_lookup_elem(self.stats_map_fd.as_fd(), &key, &mut buf).map_err(map_bpf_err)? {
                let mut sum = 0u64;
                for chunk in buf.chunks_exact(8) {
                    sum = sum.saturating_add(u64::from_ne_bytes([
                        chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6],
                        chunk[7],
                    ]));
                }
                *slot = sum;
            }
        }
        Ok(totals)
    }
}

/// Загружает `TC egress EDT` (`QOS-04`) в ядро и возвращает `(prog_fd, pacing_map_fd)`.
pub fn load_tc_egress_edt_prog(pacing_gap_ns: u64) -> Result<(OwnedFd, OwnedFd), PrivilegedError> {
    let pacing_map =
        create_bpf_map(BPF_MAP_TYPE_ARRAY, 4, 8, 1, 0, "fw_edt_pace").map_err(map_bpf_err)?;
    map_update_elem(
        pacing_map.as_fd(),
        &0u32.to_ne_bytes(),
        &pacing_gap_ns.to_ne_bytes(),
        BPF_ANY,
    )
    .map_err(map_bpf_err)?;
    let insns = build_tc_egress_edt_prog(pacing_map.as_raw_fd());
    let bytes = insns_to_le_bytes(&insns);
    let prog = load_bpf_prog(
        BPF_PROG_TYPE_SCHED_CLS,
        &bytes,
        EBPF_LICENSE_BYTES,
        "fw_tc_edt",
    )
    .map_err(map_bpf_err)?;
    Ok((prog, pacing_map))
}

/// Загружает `TC ingress policer` (`QOS-04`) в ядро и возвращает `(prog_fd, policer_map_fd)`.
pub fn load_tc_ingress_policer_prog(
    max_pkt_bytes: u32,
) -> Result<(OwnedFd, OwnedFd), PrivilegedError> {
    let map = create_bpf_map(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0, "fw_tc_pol").map_err(map_bpf_err)?;
    map_update_elem(
        map.as_fd(),
        &0u32.to_ne_bytes(),
        &max_pkt_bytes.to_ne_bytes(),
        BPF_ANY,
    )
    .map_err(map_bpf_err)?;
    let insns = build_tc_ingress_policer_prog(map.as_raw_fd());
    let bytes = insns_to_le_bytes(&insns);
    let prog = load_bpf_prog(
        BPF_PROG_TYPE_SCHED_CLS,
        &bytes,
        EBPF_LICENSE_BYTES,
        "fw_tc_policer",
    )
    .map_err(map_bpf_err)?;
    Ok((prog, map))
}

/// Загружает пассивную read-only `TC clsact pref 250` программу `TCP RTT` (`OBS-04`).
pub fn load_tc_rtt_telemetry_prog(ring_bytes: u32) -> Result<(OwnedFd, OwnedFd), PrivilegedError> {
    let ring_size = ring_bytes.max(4096).next_power_of_two();
    let rb = create_bpf_map(BPF_MAP_TYPE_RINGBUF, 0, 0, ring_size, 0, "fw_rtt_rb")
        .map_err(map_bpf_err)?;
    let insns = build_tc_rtt_telemetry_prog(rb.as_raw_fd());
    let bytes = insns_to_le_bytes(&insns);
    let prog = load_bpf_prog(
        BPF_PROG_TYPE_SCHED_CLS,
        &bytes,
        EBPF_LICENSE_BYTES,
        "fw_tc_rtt",
    )
    .map_err(map_bpf_err)?;
    Ok((prog, rb))
}

/// Загружает и подключает `raw_tracepoint "kfree_skb"` (`DIAG-05` pwru) в ядро.
/// Возвращает `(prog_fd, tracepoint_link_fd, filter_map_fd, ringbuf_fd)`.
pub fn load_and_attach_pwru_kfree_skb(
    reason_filter: u32,
    ring_bytes: u32,
) -> Result<(OwnedFd, OwnedFd, OwnedFd, OwnedFd), PrivilegedError> {
    let ring_size = ring_bytes.max(4096).next_power_of_two();
    let filter_map =
        create_bpf_map(BPF_MAP_TYPE_ARRAY, 4, 8, 1, 0, "fw_pwru_flt").map_err(map_bpf_err)?;
    let mut flt_val = [0u8; 8];
    flt_val[0..4].copy_from_slice(&1u32.to_ne_bytes()); // enabled = 1
    flt_val[4..8].copy_from_slice(&reason_filter.to_ne_bytes());
    map_update_elem(filter_map.as_fd(), &0u32.to_ne_bytes(), &flt_val, BPF_ANY)
        .map_err(map_bpf_err)?;

    let rb = create_bpf_map(BPF_MAP_TYPE_RINGBUF, 0, 0, ring_size, 0, "fw_pwru_rb")
        .map_err(map_bpf_err)?;
    let insns = build_pwru_kfree_skb_prog(filter_map.as_raw_fd(), rb.as_raw_fd());
    let bytes = insns_to_le_bytes(&insns);
    let prog = load_bpf_prog(
        BPF_PROG_TYPE_RAW_TRACEPOINT,
        &bytes,
        EBPF_LICENSE_BYTES,
        "fw_pwru_kfree",
    )
    .map_err(map_bpf_err)?;
    let link = open_raw_tracepoint("kfree_skb", prog.as_fd()).map_err(map_bpf_err)?;
    Ok((prog, link, filter_map, rb))
}

/// Прикрепляет `TC egress EDT` (`sch_fq` + `clsact egress`) и/или `TC RTT` (`clsact ingress pref 250`)
/// к интерфейсу через pure-Rust `TcNetlinkClient`.
pub fn attach_tc_edt_and_rtt(
    ifindex: i32,
    edt_prog_fd: Option<i32>,
    rtt_prog_fd: Option<i32>,
) -> Result<(), PrivilegedError> {
    let mut tc = TcNetlinkClient::open()?;
    tc.ensure_clsact(ifindex)?;
    if let Some(fd) = edt_prog_fd {
        tc.apply_fq_root_qdisc(ifindex)?;
        tc.attach_tc_bpf_filter(ifindex, true, 100, fd, "fw_tc_edt")?;
    }
    if let Some(fd) = rtt_prog_fd {
        tc.attach_tc_bpf_filter(ifindex, false, TC_PREF_EBPF_TELEMETRY_BASE, fd, "fw_tc_rtt")?;
    }
    Ok(())
}

/// Проверяет жёсткий инвариант `IFACE-05`: `br_netfilter` отключён (`bridge-nf-call-* == 0`),
/// чтобы L2-кадры моста не проваливались в `table inet`.
pub fn check_br_netfilter_disabled(proc_sys_root: &Path) -> Result<(), PrivilegedError> {
    for rel in [
        "net/bridge/bridge-nf-call-iptables",
        "net/bridge/bridge-nf-call-ip6tables",
        "net/bridge/bridge-nf-call-arptables",
    ] {
        let p = proc_sys_root.join(rel);
        if let Ok(raw) = fs::read_to_string(&p)
            && raw.trim() != "0"
        {
            return Err(PrivilegedError::InvalidRequest(format!(
                "нарушен инвариант IFACE-05: {rel} = '{}' (требуется 0, br_netfilter запрещён!)",
                raw.trim()
            )));
        }
    }
    Ok(())
}

/// Применяет P2 L2/L3 датаплейн:
/// 1. Проверяет `br_netfilter == 0`;
/// 2. Согласует `VLAN-aware Bridge / SVI` и порты (при `ha_standby=true` переводит slave-порты в `ADMIN DOWN`);
/// 3. Согласует `Multi-Tenant VRF-Lite` (`RPDB pref 160/150` + меж-VRF маршруты);
/// 4. Атомарно применяет `table bridge` (`shadow_dry_run -> apply_atomic`).
pub fn exec_apply_p2_bridge_and_vrf(
    ir: &PolicyIr,
    table_name: &str,
    ha_standby: bool,
    proc_sys_root: &Path,
) -> Result<String, PrivilegedError> {
    if !ir.bridge_profiles.is_empty() {
        check_br_netfilter_disabled(proc_sys_root)?;
    }

    let mut rt = RtNetlinkClient::open()?;
    rt.reconcile_with_ha(&ir.network, ha_standby)?;

    if !ir.bridge_profiles.is_empty() {
        rt.reconcile_bridge_profiles(&ir.bridge_profiles, ha_standby)?;
    }
    if !ir.tenant_vrfs.is_empty() {
        rt.reconcile_p2_vrf_rpdb(&ir.network, &ir.routing, &ir.tenant_vrfs)?;
        rt.apply_inter_vrf_leak_routes(&ir.inter_vrf_leaks, &ir.tenant_vrfs)?;
    }

    let mut bridge_applied = false;
    if !ir.bridge_profiles.is_empty() {
        let bridge_tbl = compile_bridge_table(ir, table_name);
        let mut nft = NftNetlinkClient::open()?;
        nft.shadow_dry_run(&bridge_tbl)?;
        nft.apply_atomic(&bridge_tbl)?;
        bridge_applied = true;
    }

    Ok(format!(
        "p2 applied: bridges={} (table_bridge={bridge_applied}, ha_standby={ha_standby}), tenant_vrfs={}, inter_vrf_leaks={}",
        ir.bridge_profiles.len(),
        ir.tenant_vrfs.len(),
        ir.inter_vrf_leaks.len()
    ))
}
