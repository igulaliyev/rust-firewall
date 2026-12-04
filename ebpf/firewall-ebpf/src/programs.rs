//! Типизированный `#![no_std]` генератор программ Linux 6.12 eBPF (`XDP`, `TC EDT`,
//! `TC Ingress Policer`, `TC RTT Telemetry`, `raw_tracepoint kfree_skb pwru`) с проверкой границ
//! и строгим инвариантом **Section 9**: IPv4-фрагменты и IPv6 Fragment Header (`nexthdr == 44`)
//! всегда получают немедленный `XDP_PASS` для штатной дефрагментации в `nf_conntrack`.

use alloc::vec::Vec;

/// 64-битная инструкция eBPF (`struct bpf_insn`, RFC 9669 / Linux UAPI).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BpfInsn {
    pub code: u8,
    pub regs: u8,
    pub off: i16,
    pub imm: i32,
}

impl BpfInsn {
    #[must_use]
    pub const fn new(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        Self {
            code,
            regs: ((src & 0x0F) << 4) | (dst & 0x0F),
            off,
            imm,
        }
    }

    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; 8] {
        let off = self.off.to_le_bytes();
        let imm = self.imm.to_le_bytes();
        [
            self.code, self.regs, off[0], off[1], imm[0], imm[1], imm[2], imm[3],
        ]
    }
}

// ---- eBPF ISA constants (Linux 6.12 UAPI / RFC 9669) ----
pub const BPF_LD: u8 = 0x00;
pub const BPF_LDX: u8 = 0x01;
pub const BPF_ST: u8 = 0x02;
pub const BPF_STX: u8 = 0x03;
pub const BPF_ALU: u8 = 0x04;
pub const BPF_JMP: u8 = 0x05;
pub const BPF_ALU64: u8 = 0x07;

pub const BPF_W: u8 = 0x00;
pub const BPF_H: u8 = 0x08;
pub const BPF_B: u8 = 0x10;
pub const BPF_DW: u8 = 0x18;

pub const BPF_IMM: u8 = 0x00;
pub const BPF_MEM: u8 = 0x60;

pub const BPF_K: u8 = 0x00;
pub const BPF_X: u8 = 0x08;

pub const BPF_ADD: u8 = 0x00;
pub const BPF_AND: u8 = 0x50;
pub const BPF_MOV: u8 = 0xb0;

pub const BPF_JA: u8 = 0x00;
pub const BPF_JEQ: u8 = 0x10;
pub const BPF_JGT: u8 = 0x20;
pub const BPF_JNE: u8 = 0x50;
pub const BPF_CALL: u8 = 0x80;
pub const BPF_EXIT: u8 = 0x90;

pub const BPF_PSEUDO_MAP_FD: u8 = 1;

// ---- Linux 6.12 BPF Helper IDs ----
pub const BPF_FUNC_MAP_LOOKUP_ELEM: i32 = 1;
pub const BPF_FUNC_KTIME_GET_NS: i32 = 5;
pub const BPF_FUNC_RINGBUF_OUTPUT: i32 = 130;
pub const BPF_FUNC_SKB_SET_TSTAMP: i32 = 192;
pub const BPF_SKB_TSTAMP_DELIVERY_MONO: i32 = 1;

// ---- XDP / TC Verdicts ----
pub const XDP_DROP: i32 = 1;
pub const XDP_PASS: i32 = 2;
pub const TC_ACT_UNSPEC: i32 = -1;
pub const TC_ACT_OK: i32 = 0;
pub const TC_ACT_SHOT: i32 = 2;

// ---- Registers ----
pub const R0: u8 = 0;
pub const R1: u8 = 1;
pub const R2: u8 = 2;
pub const R3: u8 = 3;
pub const R4: u8 = 4;
pub const R6: u8 = 6;
pub const R7: u8 = 7;
pub const R8: u8 = 8;
pub const R9: u8 = 9;
pub const R10: u8 = 10;

/// Набор файловых дескрипторов eBPF-карт для 2-поколенческого `XDP Early Filter`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XdpProgramMapFds {
    /// `BPF_MAP_TYPE_ARRAY` (1 элемент `u32`: `0` или `1` — активное поколение).
    pub gen_map_fd: i32,
    /// `BPF_MAP_TYPE_LPM_TRIE` (key 8B: prefixlen+ipv4) для поколения 0.
    pub deny_v4_gen0_fd: i32,
    /// `BPF_MAP_TYPE_LPM_TRIE` (key 8B: prefixlen+ipv4) для поколения 1.
    pub deny_v4_gen1_fd: i32,
    /// `BPF_MAP_TYPE_LPM_TRIE` (key 20B: prefixlen+ipv6) для поколения 0.
    pub deny_v6_gen0_fd: i32,
    /// `BPF_MAP_TYPE_LPM_TRIE` (key 20B: prefixlen+ipv6) для поколения 1.
    pub deny_v6_gen1_fd: i32,
    /// `BPF_MAP_TYPE_PERCPU_ARRAY` (4 счётчика `u64`: 0=pass, 1=drop_v4, 2=drop_v6, 3=frag_pass).
    pub stats_map_fd: i32,
}

/// Запись RingBuf пассивной RTT-телеметрии (`OBS-04`, 24 байта, строго выровнена).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EbpfRttEventRaw {
    pub tstamp_ns: u64,
    pub src_ipv4_be: u32,
    pub dst_ipv4_be: u32,
    pub src_port_be: u16,
    pub dst_port_be: u16,
    pub tcp_flags: u8,
    pub _pad: [u8; 3],
}

/// Запись RingBuf трассировщика `kfree_skb` (`DIAG-05` pwru, 24 байта).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PwruDropEventRaw {
    pub tstamp_ns: u64,
    pub location_ptr: u64,
    pub drop_reason: u32,
    pub _pad: u32,
}

/// Минимальный ассемблер eBPF с отложенным разрешением переходов по меткам.
struct BpfAsm {
    insns: Vec<BpfInsn>,
    fixups: Vec<(usize, u16)>,
    labels: Vec<(u16, usize)>,
}

impl BpfAsm {
    fn new() -> Self {
        Self {
            insns: Vec::new(),
            fixups: Vec::new(),
            labels: Vec::new(),
        }
    }

    fn emit(&mut self, insn: BpfInsn) {
        self.insns.push(insn);
    }

    fn label(&mut self, id: u16) {
        self.labels.push((id, self.insns.len()));
    }

    fn jmp_to(&mut self, code: u8, dst: u8, src: u8, imm: i32, label_id: u16) {
        let idx = self.insns.len();
        self.insns.push(BpfInsn::new(code, dst, src, 0, imm));
        self.fixups.push((idx, label_id));
    }

    fn ja(&mut self, label_id: u16) {
        self.jmp_to(BPF_JMP | BPF_JA, 0, 0, 0, label_id);
    }

    fn jeq_k(&mut self, dst: u8, imm: i32, label_id: u16) {
        self.jmp_to(BPF_JMP | BPF_JEQ | BPF_K, dst, 0, imm, label_id);
    }

    fn jne_k(&mut self, dst: u8, imm: i32, label_id: u16) {
        self.jmp_to(BPF_JMP | BPF_JNE | BPF_K, dst, 0, imm, label_id);
    }

    fn jgt_x(&mut self, dst: u8, src: u8, label_id: u16) {
        self.jmp_to(BPF_JMP | BPF_JGT | BPF_X, dst, src, 0, label_id);
    }

    fn jne_x(&mut self, dst: u8, src: u8, label_id: u16) {
        self.jmp_to(BPF_JMP | BPF_JNE | BPF_X, dst, src, 0, label_id);
    }

    fn ld_map_fd(&mut self, dst: u8, fd: i32) {
        self.emit(BpfInsn::new(
            BPF_LD | BPF_DW | BPF_IMM,
            dst,
            BPF_PSEUDO_MAP_FD,
            0,
            fd,
        ));
        self.emit(BpfInsn::new(0, 0, 0, 0, 0));
    }

    fn mov64_k(&mut self, dst: u8, imm: i32) {
        self.emit(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, dst, 0, 0, imm));
    }

    fn mov64_x(&mut self, dst: u8, src: u8) {
        self.emit(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, dst, src, 0, 0));
    }

    fn add64_k(&mut self, dst: u8, imm: i32) {
        self.emit(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, dst, 0, 0, imm));
    }

    fn add64_x(&mut self, dst: u8, src: u8) {
        self.emit(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_X, dst, src, 0, 0));
    }

    fn and64_k(&mut self, dst: u8, imm: i32) {
        self.emit(BpfInsn::new(BPF_ALU64 | BPF_AND | BPF_K, dst, 0, 0, imm));
    }

    fn ldx_mem(&mut self, size: u8, dst: u8, src: u8, off: i16) {
        self.emit(BpfInsn::new(BPF_LDX | size | BPF_MEM, dst, src, off, 0));
    }

    fn stx_mem(&mut self, size: u8, dst: u8, src: u8, off: i16) {
        self.emit(BpfInsn::new(BPF_STX | size | BPF_MEM, dst, src, off, 0));
    }

    fn st_mem(&mut self, size: u8, dst: u8, off: i16, imm: i32) {
        self.emit(BpfInsn::new(BPF_ST | size | BPF_MEM, dst, 0, off, imm));
    }

    fn call(&mut self, helper_id: i32) {
        self.emit(BpfInsn::new(BPF_JMP | BPF_CALL, 0, 0, 0, helper_id));
    }

    fn exit(&mut self) {
        self.emit(BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));
    }

    fn finish(mut self) -> Vec<BpfInsn> {
        for (idx, lbl) in self.fixups {
            if let Some(&(_, target)) = self.labels.iter().find(|(id, _)| *id == lbl) {
                let delta = (target as isize) - (idx as isize) - 1;
                self.insns[idx].off = delta as i16;
            }
        }
        self.insns
    }
}

/// Строит верифицируемую Linux 6.12 программу `XDP Early Filter` (`BPF_PROG_TYPE_XDP`):
/// - Разбирает Ethernet + до двух тегов `802.1ad`/`802.1Q` с полной проверкой границ `data_end`;
/// - **Обязательно возвращает `XDP_PASS`** на любом IPv4-фрагменте (`(frag_off_le & 0xFF3F) != 0`)
///   и на любом IPv6 с Fragment Header (`nexthdr == 44`);
/// - Однократно считывает активное поколение `gen_map[0]` (`0` или `1`) и выполняет `LPM_TRIE` lookup
///   по `deny_v4_gen{0,1}` / `deny_v6_gen{0,1}`;
/// - Инкрементирует per-CPU счётчик `stats_map` (`0=pass`, `1=drop_v4`, `2=drop_v6`, `3=frag_pass`).
#[must_use]
pub fn build_xdp_early_filter_prog(fds: XdpProgramMapFds) -> Vec<BpfInsn> {
    const L_VLAN1_PARSE: u16 = 1;
    const L_AFTER_VLAN: u16 = 2;
    const L_IPV4: u16 = 3;
    const L_IPV4_GEN1: u16 = 4;
    const L_IPV4_LOOKUP: u16 = 5;
    const L_IPV6: u16 = 6;
    const L_IPV6_GEN1: u16 = 7;
    const L_IPV6_LOOKUP: u16 = 8;
    const L_DROP_V4: u16 = 9;
    const L_DROP_V6: u16 = 10;
    const L_FRAG_PASS: u16 = 11;
    const L_PASS: u16 = 12;
    const L_EXIT_DROP: u16 = 13;
    const L_EXIT_PASS: u16 = 14;

    let mut a = BpfAsm::new();

    // r6 = ctx->data, r7 = ctx->data_end
    a.ldx_mem(BPF_W, R6, R1, 0);
    a.ldx_mem(BPF_W, R7, R1, 4);

    // Ethernet header bounds check (14B)
    a.mov64_x(R2, R6);
    a.add64_k(R2, 14);
    a.jgt_x(R2, R7, L_PASS);

    // r9 = ethertype (LE wire representation: IPv4=0x0008, IPv6=0xDD86, 802.1Q=0x0081, 802.1ad=0xA888)
    a.ldx_mem(BPF_H, R9, R6, 12);
    a.add64_k(R6, 14);

    // Optional VLAN tag 1 (802.1Q or 802.1ad)
    a.jeq_k(R9, 0x0081, L_VLAN1_PARSE);
    a.jeq_k(R9, 0xA888, L_VLAN1_PARSE);
    a.ja(L_AFTER_VLAN);

    a.label(L_VLAN1_PARSE);
    a.mov64_x(R2, R6);
    a.add64_k(R2, 4);
    a.jgt_x(R2, R7, L_PASS);
    a.ldx_mem(BPF_H, R9, R6, 2);
    a.add64_k(R6, 4);

    // Optional VLAN tag 2 (inner 802.1Q for QinQ)
    a.jne_k(R9, 0x0081, L_AFTER_VLAN);
    a.mov64_x(R2, R6);
    a.add64_k(R2, 4);
    a.jgt_x(R2, R7, L_PASS);
    a.ldx_mem(BPF_H, R9, R6, 2);
    a.add64_k(R6, 4);

    a.label(L_AFTER_VLAN);
    a.jeq_k(R9, 0x0008, L_IPV4);
    a.jeq_k(R9, 0xDD86, L_IPV6);
    a.ja(L_PASS);

    // ---- IPv4 Path ----
    a.label(L_IPV4);
    a.mov64_x(R2, R6);
    a.add64_k(R2, 20);
    a.jgt_x(R2, R7, L_PASS);

    // ОБЯЗАТЕЛЬНОЕ ПРАВИЛО Section 9: IPv4-фрагменты (MF=0x0020 или offset!=0) -> немедленный XDP_PASS!
    a.ldx_mem(BPF_H, R3, R6, 6);
    a.and64_k(R3, 0xFF3F);
    a.jne_k(R3, 0, L_FRAG_PASS);

    // Читаем активное поколение `gen_map[0]` ОДИН РАЗ
    a.st_mem(BPF_W, R10, -4, 0);
    a.ld_map_fd(R1, fds.gen_map_fd);
    a.mov64_x(R2, R10);
    a.add64_k(R2, -4);
    a.call(BPF_FUNC_MAP_LOOKUP_ELEM);
    a.jeq_k(R0, 0, L_PASS);
    a.ldx_mem(BPF_W, R8, R0, 0);

    // Собираем ключ IPv4 LPM (prefixlen=32 + src_ip) на стеке [fp-32..fp-24]
    a.st_mem(BPF_W, R10, -32, 32);
    a.ldx_mem(BPF_W, R3, R6, 12);
    a.stx_mem(BPF_W, R10, R3, -28);

    a.jne_k(R8, 0, L_IPV4_GEN1);
    a.ld_map_fd(R1, fds.deny_v4_gen0_fd);
    a.ja(L_IPV4_LOOKUP);

    a.label(L_IPV4_GEN1);
    a.ld_map_fd(R1, fds.deny_v4_gen1_fd);

    a.label(L_IPV4_LOOKUP);
    a.mov64_x(R2, R10);
    a.add64_k(R2, -32);
    a.call(BPF_FUNC_MAP_LOOKUP_ELEM);
    a.jne_k(R0, 0, L_DROP_V4);
    a.ja(L_PASS);

    // ---- IPv6 Path ----
    a.label(L_IPV6);
    a.mov64_x(R2, R6);
    a.add64_k(R2, 40);
    a.jgt_x(R2, R7, L_PASS);

    // ОБЯЗАТЕЛЬНОЕ ПРАВИЛО Section 9: IPv6 Fragment Header (`nexthdr == 44`) -> немедленный XDP_PASS!
    a.ldx_mem(BPF_B, R3, R6, 6);
    a.jeq_k(R3, 44, L_FRAG_PASS);

    // Читаем активное поколение `gen_map[0]` ОДИН РАЗ
    a.st_mem(BPF_W, R10, -4, 0);
    a.ld_map_fd(R1, fds.gen_map_fd);
    a.mov64_x(R2, R10);
    a.add64_k(R2, -4);
    a.call(BPF_FUNC_MAP_LOOKUP_ELEM);
    a.jeq_k(R0, 0, L_PASS);
    a.ldx_mem(BPF_W, R8, R0, 0);

    // Ключ IPv6 LPM (prefixlen=128 + 16B src_ipv6) на стеке [fp-32..fp-12]
    a.st_mem(BPF_W, R10, -32, 128);
    a.ldx_mem(BPF_W, R3, R6, 8);
    a.stx_mem(BPF_W, R10, R3, -28);
    a.ldx_mem(BPF_W, R3, R6, 12);
    a.stx_mem(BPF_W, R10, R3, -24);
    a.ldx_mem(BPF_W, R3, R6, 16);
    a.stx_mem(BPF_W, R10, R3, -20);
    a.ldx_mem(BPF_W, R3, R6, 20);
    a.stx_mem(BPF_W, R10, R3, -16);

    a.jne_k(R8, 0, L_IPV6_GEN1);
    a.ld_map_fd(R1, fds.deny_v6_gen0_fd);
    a.ja(L_IPV6_LOOKUP);

    a.label(L_IPV6_GEN1);
    a.ld_map_fd(R1, fds.deny_v6_gen1_fd);

    a.label(L_IPV6_LOOKUP);
    a.mov64_x(R2, R10);
    a.add64_k(R2, -32);
    a.call(BPF_FUNC_MAP_LOOKUP_ELEM);
    a.jne_k(R0, 0, L_DROP_V6);
    a.ja(L_PASS);

    // ---- Stats & Verdicts ----
    a.label(L_DROP_V4);
    a.st_mem(BPF_W, R10, -4, 1);
    a.ld_map_fd(R1, fds.stats_map_fd);
    a.mov64_x(R2, R10);
    a.add64_k(R2, -4);
    a.call(BPF_FUNC_MAP_LOOKUP_ELEM);
    a.jeq_k(R0, 0, L_EXIT_DROP);
    a.ldx_mem(BPF_DW, R3, R0, 0);
    a.add64_k(R3, 1);
    a.stx_mem(BPF_DW, R0, R3, 0);
    a.ja(L_EXIT_DROP);

    a.label(L_DROP_V6);
    a.st_mem(BPF_W, R10, -4, 2);
    a.ld_map_fd(R1, fds.stats_map_fd);
    a.mov64_x(R2, R10);
    a.add64_k(R2, -4);
    a.call(BPF_FUNC_MAP_LOOKUP_ELEM);
    a.jeq_k(R0, 0, L_EXIT_DROP);
    a.ldx_mem(BPF_DW, R3, R0, 0);
    a.add64_k(R3, 1);
    a.stx_mem(BPF_DW, R0, R3, 0);

    a.label(L_EXIT_DROP);
    a.mov64_k(R0, XDP_DROP);
    a.exit();

    a.label(L_FRAG_PASS);
    a.st_mem(BPF_W, R10, -4, 3);
    a.ld_map_fd(R1, fds.stats_map_fd);
    a.mov64_x(R2, R10);
    a.add64_k(R2, -4);
    a.call(BPF_FUNC_MAP_LOOKUP_ELEM);
    a.jeq_k(R0, 0, L_EXIT_PASS);
    a.ldx_mem(BPF_DW, R3, R0, 0);
    a.add64_k(R3, 1);
    a.stx_mem(BPF_DW, R0, R3, 0);
    a.ja(L_EXIT_PASS);

    a.label(L_PASS);
    a.st_mem(BPF_W, R10, -4, 0);
    a.ld_map_fd(R1, fds.stats_map_fd);
    a.mov64_x(R2, R10);
    a.add64_k(R2, -4);
    a.call(BPF_FUNC_MAP_LOOKUP_ELEM);
    a.jeq_k(R0, 0, L_EXIT_PASS);
    a.ldx_mem(BPF_DW, R3, R0, 0);
    a.add64_k(R3, 1);
    a.stx_mem(BPF_DW, R0, R3, 0);

    a.label(L_EXIT_PASS);
    a.mov64_k(R0, XDP_PASS);
    a.exit();

    a.finish()
}

/// Строит `TC egress EDT` программу (`QOS-04`, `BPF_PROG_TYPE_SCHED_CLS`):
/// выставляет `bpf_skb_set_tstamp(skb, now + pacing_gap_ns, BPF_SKB_TSTAMP_DELIVERY_MONO)`
/// для высокоскоростного шейпинга 10G–100G поверх `sch_fq`.
#[must_use]
pub fn build_tc_egress_edt_prog(pacing_map_fd: i32) -> Vec<BpfInsn> {
    const L_SET_TS: u16 = 1;
    let mut a = BpfAsm::new();

    // r6 = skb ctx
    a.mov64_x(R6, R1);
    a.call(BPF_FUNC_KTIME_GET_NS);
    a.mov64_x(R7, R0);

    // Читаем pacing_gap_ns из pacing_map[0] (BPF_MAP_TYPE_ARRAY, value=u64)
    a.st_mem(BPF_W, R10, -4, 0);
    a.ld_map_fd(R1, pacing_map_fd);
    a.mov64_x(R2, R10);
    a.add64_k(R2, -4);
    a.call(BPF_FUNC_MAP_LOOKUP_ELEM);
    a.jeq_k(R0, 0, L_SET_TS);
    a.ldx_mem(BPF_DW, R8, R0, 0);
    a.add64_x(R7, R8);

    a.label(L_SET_TS);
    a.mov64_x(R1, R6);
    a.mov64_x(R2, R7);
    a.mov64_k(R3, BPF_SKB_TSTAMP_DELIVERY_MONO);
    a.call(BPF_FUNC_SKB_SET_TSTAMP);

    a.mov64_k(R0, TC_ACT_OK);
    a.exit();

    a.finish()
}

/// Строит `TC ingress policer` (`QOS-04`, `BPF_PROG_TYPE_SCHED_CLS`):
/// проверяет лимит размера пакета/потока из `policer_map[0]` (`0` = без ограничений -> `TC_ACT_OK`).
#[must_use]
pub fn build_tc_ingress_policer_prog(policer_map_fd: i32) -> Vec<BpfInsn> {
    const L_OK: u16 = 1;
    let mut a = BpfAsm::new();

    // r6 = skb->len (offset 0)
    a.ldx_mem(BPF_W, R6, R1, 0);
    a.st_mem(BPF_W, R10, -4, 0);
    a.ld_map_fd(R1, policer_map_fd);
    a.mov64_x(R2, R10);
    a.add64_k(R2, -4);
    a.call(BPF_FUNC_MAP_LOOKUP_ELEM);
    a.jeq_k(R0, 0, L_OK);
    a.ldx_mem(BPF_W, R7, R0, 0);
    a.jeq_k(R7, 0, L_OK);
    a.jgt_x(R6, R7, 2);
    a.ja(L_OK);

    a.label(2);
    a.mov64_k(R0, TC_ACT_SHOT);
    a.exit();

    a.label(L_OK);
    a.mov64_k(R0, TC_ACT_OK);
    a.exit();

    a.finish()
}

/// Строит read-only `TC clsact pref 250` программу пассивной телеметрии `TCP RTT` (`OBS-04`):
/// фиксирует TCP SYN / SYN-ACK метки времени в `BPF_MAP_TYPE_RINGBUF` (`EbpfRttEventRaw`, 24B)
/// и **всегда возвращает `TC_ACT_UNSPEC (-1)`**, никогда не вмешиваясь в фильтрацию или QoS.
#[must_use]
pub fn build_tc_rtt_telemetry_prog(ringbuf_fd: i32) -> Vec<BpfInsn> {
    const L_DONE: u16 = 1;
    let mut a = BpfAsm::new();

    // r6 = skb->data (offset 76), r7 = skb->data_end (offset 80)
    a.ldx_mem(BPF_W, R6, R1, 76);
    a.ldx_mem(BPF_W, R7, R1, 80);

    // Требуется минимум 14 (Eth) + 20 (IPv4) + 20 (TCP) = 54 байта
    a.mov64_x(R2, R6);
    a.add64_k(R2, 54);
    a.jgt_x(R2, R7, L_DONE);

    // Ethertype == IPv4 (0x0008 LE) и IPv4 protocol == TCP (6)
    a.ldx_mem(BPF_H, R3, R6, 12);
    a.jne_k(R3, 0x0008, L_DONE);
    a.ldx_mem(BPF_B, R3, R6, 23);
    a.jne_k(R3, 6, L_DONE);

    // TCP flags (offset 14+20+13 = 47): проверяем бит SYN (0x02)
    a.ldx_mem(BPF_B, R9, R6, 47);
    a.mov64_x(R3, R9);
    a.and64_k(R3, 0x02);
    a.jeq_k(R3, 0, L_DONE);

    // Получаем монотонное время ядра
    a.call(BPF_FUNC_KTIME_GET_NS);
    a.stx_mem(BPF_DW, R10, R0, -24);

    // Заполняем остальные поля EbpfRttEventRaw (24B на стеке [fp-24..fp])
    a.ldx_mem(BPF_W, R3, R6, 26); // src_ip
    a.stx_mem(BPF_W, R10, R3, -16);
    a.ldx_mem(BPF_W, R3, R6, 30); // dst_ip
    a.stx_mem(BPF_W, R10, R3, -12);
    a.ldx_mem(BPF_H, R3, R6, 34); // src_port
    a.stx_mem(BPF_H, R10, R3, -8);
    a.ldx_mem(BPF_H, R3, R6, 36); // dst_port
    a.stx_mem(BPF_H, R10, R3, -6);
    // Обнуляем 4 байта хвоста [fp-4..fp] и записываем tcp_flags в fp-4
    a.st_mem(BPF_W, R10, -4, 0);
    a.stx_mem(BPF_B, R10, R9, -4);

    // bpf_ringbuf_output(ringbuf_fd, fp - 24, 24, 0)
    a.ld_map_fd(R1, ringbuf_fd);
    a.mov64_x(R2, R10);
    a.add64_k(R2, -24);
    a.mov64_k(R3, 24);
    a.mov64_k(R4, 0);
    a.call(BPF_FUNC_RINGBUF_OUTPUT);

    a.label(L_DONE);
    a.mov64_k(R0, TC_ACT_UNSPEC);
    a.exit();

    a.finish()
}

/// Строит `raw_tracepoint "kfree_skb"` трассировщик причин сброса (`DIAG-05` pwru):
/// читает `filter_map[0]` (`{ enabled: u32, reason_filter: u32 }`), при совпадении отправляет
/// `PwruDropEventRaw` (24B: `tstamp_ns`, `location_ptr`, `drop_reason`) в `RingBuf`.
#[must_use]
pub fn build_pwru_kfree_skb_prog(filter_map_fd: i32, ringbuf_fd: i32) -> Vec<BpfInsn> {
    const L_EMIT: u16 = 1;
    const L_DONE: u16 = 2;
    let mut a = BpfAsm::new();

    // raw_tracepoint kfree_skb args: [0]=skb, [1]=location, [2]=reason
    a.ldx_mem(BPF_DW, R6, R1, 8);
    a.ldx_mem(BPF_DW, R7, R1, 16);

    // Проверяем фильтр filter_map[0] (value = 8B: [0..4]=enabled, [4..8]=reason_filter)
    a.st_mem(BPF_W, R10, -4, 0);
    a.ld_map_fd(R1, filter_map_fd);
    a.mov64_x(R2, R10);
    a.add64_k(R2, -4);
    a.call(BPF_FUNC_MAP_LOOKUP_ELEM);
    a.jeq_k(R0, 0, L_DONE);

    a.ldx_mem(BPF_W, R3, R0, 0); // enabled
    a.jeq_k(R3, 0, L_DONE);
    a.ldx_mem(BPF_W, R4, R0, 4); // reason_filter (0 = any)
    a.jeq_k(R4, 0, L_EMIT);
    a.mov64_x(R3, R7);
    a.and64_k(R3, 0xFFFF);
    a.jne_x(R3, R4, L_DONE);

    a.label(L_EMIT);
    a.call(BPF_FUNC_KTIME_GET_NS);
    a.stx_mem(BPF_DW, R10, R0, -24);
    a.stx_mem(BPF_DW, R10, R6, -16);
    a.stx_mem(BPF_W, R10, R7, -8);
    a.st_mem(BPF_W, R10, -4, 0);

    a.ld_map_fd(R1, ringbuf_fd);
    a.mov64_x(R2, R10);
    a.add64_k(R2, -24);
    a.mov64_k(R3, 24);
    a.mov64_k(R4, 0);
    a.call(BPF_FUNC_RINGBUF_OUTPUT);

    a.label(L_DONE);
    a.mov64_k(R0, 0);
    a.exit();

    a.finish()
}
