//! Сборщик минимального валидного ELF64-объекта (`EM_BPF = 247`) с секциями
//! `.text` / `xdp` / `classifier` / `raw_tp`, `license` (`"Dual MIT/GPL\0"`) и `.shstrtab`
//! для аудита, инспекции `readelf`/`llvm-objdump` и оффлайн-верифкации.

use alloc::vec::Vec;

use crate::programs::BpfInsn;

/// Строка двойной лицензии eBPF для доступа к GPL-only хелперам Linux 6.12 (`BPF_MAP_TYPE_RINGBUF`, `kfree_skb`).
pub const EBPF_LICENSE_BYTES: &[u8; 13] = b"Dual MIT/GPL\0";

/// Константа ELF `e_machine` для eBPF (`EM_BPF = 247`).
pub const EM_BPF: u16 = 247;

/// Собирает стандартный relocatable ELF64 little-endian объект (`ET_REL`, `EM_BPF = 247`)
/// с секцией кода `section_name` и секцией `license` (`"Dual MIT/GPL\0"`).
#[must_use]
pub fn build_ebpf_elf64(section_name: &str, insns: &[BpfInsn]) -> Vec<u8> {
    let mut code_bytes = Vec::with_capacity(insns.len() * 8);
    for insn in insns {
        code_bytes.extend_from_slice(&insn.to_le_bytes());
    }

    // Таблица имён секций `.shstrtab`:
    // 0: ""
    // prog_name_off: section_name\0
    // lic_name_off: "license\0"
    // shstr_name_off: ".shstrtab\0"
    let mut shstrtab = Vec::new();
    shstrtab.push(0);
    let prog_name_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(section_name.as_bytes());
    shstrtab.push(0);
    let lic_name_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b"license\0");
    let shstr_name_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".shstrtab\0");

    // Layout:
    // [0..64): ELF64 header
    // [64..64+code): program section (8-byte aligned)
    // [lic_off..lic_off+13): license section
    // [shstr_off..shstr_off+shstr_len): .shstrtab
    // [shoff..): 4 Section Headers (64B each = 256B), 8-byte aligned
    let prog_off: u64 = 64;
    let lic_off: u64 = prog_off + code_bytes.len() as u64;
    let shstr_off: u64 = lic_off + EBPF_LICENSE_BYTES.len() as u64;
    let shoff_raw = shstr_off + shstrtab.len() as u64;
    let pad = (8 - (shoff_raw % 8)) % 8;
    let shoff = shoff_raw + pad;

    let mut elf = Vec::with_capacity((shoff + 4 * 64) as usize);

    // ---- ELF64 Header (64 bytes) ----
    elf.extend_from_slice(&[0x7f, b'E', b'L', b'F']); // e_ident[0..4]
    elf.push(2); // ELFCLASS64
    elf.push(1); // ELFDATA2LSB
    elf.push(1); // EV_CURRENT
    elf.extend_from_slice(&[0u8; 9]); // OSABI + padding
    elf.extend_from_slice(&1u16.to_le_bytes()); // e_type = ET_REL
    elf.extend_from_slice(&EM_BPF.to_le_bytes()); // e_machine = EM_BPF (247)
    elf.extend_from_slice(&1u32.to_le_bytes()); // e_version = 1
    elf.extend_from_slice(&0u64.to_le_bytes()); // e_entry
    elf.extend_from_slice(&0u64.to_le_bytes()); // e_phoff
    elf.extend_from_slice(&shoff.to_le_bytes()); // e_shoff
    elf.extend_from_slice(&0u32.to_le_bytes()); // e_flags
    elf.extend_from_slice(&64u16.to_le_bytes()); // e_ehsize
    elf.extend_from_slice(&0u16.to_le_bytes()); // e_phentsize
    elf.extend_from_slice(&0u16.to_le_bytes()); // e_phnum
    elf.extend_from_slice(&64u16.to_le_bytes()); // e_shentsize
    elf.extend_from_slice(&4u16.to_le_bytes()); // e_shnum (NULL, prog, license, .shstrtab)
    elf.extend_from_slice(&3u16.to_le_bytes()); // e_shstrndx = 3

    // ---- Section payloads ----
    elf.extend_from_slice(&code_bytes);
    elf.extend_from_slice(EBPF_LICENSE_BYTES);
    elf.extend_from_slice(&shstrtab);
    for _ in 0..pad {
        elf.push(0);
    }

    // ---- Section Headers (4 * 64B) ----
    // 0: SHT_NULL
    elf.extend_from_slice(&[0u8; 64]);
    // 1: Program section (SHT_PROGBITS=1, SHF_ALLOC|SHF_EXECINSTR=0x6)
    push_shdr(
        &mut elf,
        prog_name_off,
        1,
        0x6,
        prog_off,
        code_bytes.len() as u64,
        8,
    );
    // 2: license (SHT_PROGBITS=1, SHF_ALLOC=0x2)
    push_shdr(
        &mut elf,
        lic_name_off,
        1,
        0x2,
        lic_off,
        EBPF_LICENSE_BYTES.len() as u64,
        1,
    );
    // 3: .shstrtab (SHT_STRTAB=3, flags=0)
    push_shdr(
        &mut elf,
        shstr_name_off,
        3,
        0,
        shstr_off,
        shstrtab.len() as u64,
        1,
    );

    elf
}

fn push_shdr(
    out: &mut Vec<u8>,
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_addralign: u64,
) {
    out.extend_from_slice(&sh_name.to_le_bytes());
    out.extend_from_slice(&sh_type.to_le_bytes());
    out.extend_from_slice(&sh_flags.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes()); // sh_addr
    out.extend_from_slice(&sh_offset.to_le_bytes());
    out.extend_from_slice(&sh_size.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // sh_link
    out.extend_from_slice(&0u32.to_le_bytes()); // sh_info
    out.extend_from_slice(&sh_addralign.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes()); // sh_entsize
}
