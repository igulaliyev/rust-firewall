//! Минимальная аудируемая безопасная обёртка (`OwnedFd`) над системным вызовом
//! Linux 6.12 `SYS_bpf (321)` и `mmap`-потребителем `BPF_MAP_TYPE_RINGBUF`.
//!
//! Этот крейт намеренно вынесен в `ebpf/firewall-bpf-sys/` (вне `crates/*`) под пермиссивной
//! лицензией `MIT OR Apache-2.0`, чтобы все 18 крейтов в `crates/*` сохраняли 100%
//! `#![deny(unsafe_code)]` и проходили статический аудит `scripts/check_zero_shell.py`.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

// ---- Linux 6.12 BPF UAPI constants ----
pub const BPF_MAP_CREATE: u32 = 0;
pub const BPF_MAP_LOOKUP_ELEM: u32 = 1;
pub const BPF_MAP_UPDATE_ELEM: u32 = 2;
pub const BPF_MAP_DELETE_ELEM: u32 = 3;
pub const BPF_PROG_LOAD: u32 = 5;
pub const BPF_PROG_TEST_RUN: u32 = 10;
pub const BPF_RAW_TRACEPOINT_OPEN: u32 = 17;

pub const BPF_MAP_TYPE_HASH: u32 = 1;
pub const BPF_MAP_TYPE_ARRAY: u32 = 2;
pub const BPF_MAP_TYPE_PERCPU_ARRAY: u32 = 6;
pub const BPF_MAP_TYPE_LRU_HASH: u32 = 9;
pub const BPF_MAP_TYPE_LPM_TRIE: u32 = 11;
pub const BPF_MAP_TYPE_RINGBUF: u32 = 27;

pub const BPF_F_NO_PREALLOC: u32 = 1;
pub const BPF_ANY: u64 = 0;

pub const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;
pub const BPF_PROG_TYPE_XDP: u32 = 6;
pub const BPF_PROG_TYPE_RAW_TRACEPOINT: u32 = 17;

const BPF_RINGBUF_BUSY_BIT: u32 = 1 << 31;
const BPF_RINGBUF_DISCARD_BIT: u32 = 1 << 30;
const BPF_RINGBUF_HDR_SZ: usize = 8;

#[repr(C)]
struct BpfAttrMapCreate {
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
    inner_map_fd: u32,
    numa_node: u32,
    map_name: [u8; 16],
}

#[repr(C)]
struct BpfAttrMapElem {
    map_fd: u32,
    _pad: u32,
    key: u64,
    value: u64,
    flags: u64,
}

#[repr(C)]
struct BpfAttrProgLoad {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; 16],
}

#[repr(C)]
struct BpfAttrTestRun {
    prog_fd: u32,
    retval: u32,
    data_size_in: u32,
    data_size_out: u32,
    data_in: u64,
    data_out: u64,
    repeat: u32,
    duration: u32,
    ctx_size_in: u32,
    ctx_size_out: u32,
    ctx_in: u64,
    ctx_out: u64,
}

#[repr(C)]
struct BpfAttrRawTracepointOpen {
    name: u64,
    prog_fd: u32,
    _pad: u32,
}

/// Результат выполнения `BPF_PROG_TEST_RUN` в реальном ядре Linux 6.12.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BpfTestRunOutcome {
    pub retval: u32,
    pub duration_ns: u32,
    pub data_out: Vec<u8>,
}

/// Ошибка системного вызова `SYS_bpf` (включая подробный лог верификатора Linux 6.12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BpfSysError {
    pub op: &'static str,
    pub errno: i32,
    pub message: String,
    pub verifier_log: Option<String>,
}

impl std::fmt::Display for BpfSysError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.verifier_log {
            Some(log) if !log.is_empty() => write!(
                f,
                "bpf({}) failed (errno={}): {} | verifier:\n{}",
                self.op, self.errno, self.message, log
            ),
            _ => write!(
                f,
                "bpf({}) failed (errno={}): {}",
                self.op, self.errno, self.message
            ),
        }
    }
}

impl std::error::Error for BpfSysError {}

fn last_err(op: &'static str, verifier_log: Option<String>) -> BpfSysError {
    let err = io::Error::last_os_error();
    let errno = err.raw_os_error().unwrap_or(-1);
    BpfSysError {
        op,
        errno,
        message: err.to_string(),
        verifier_log,
    }
}

fn copy_obj_name(name: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    let bytes = name.as_bytes();
    let n = bytes.len().min(15);
    out[..n].copy_from_slice(&bytes[..n]);
    out
}

/// Возвращает количество возможных CPU в ядре (`/sys/devices/system/cpu/possible`) для `PERCPU_ARRAY`.
#[must_use]
pub fn num_possible_cpus() -> usize {
    if let Ok(raw) = std::fs::read_to_string("/sys/devices/system/cpu/possible") {
        let mut max_cpu = 0usize;
        for part in raw.trim().split(',') {
            if let Some((_, hi)) = part.split_once('-') {
                if let Ok(v) = hi.trim().parse::<usize>() {
                    max_cpu = max_cpu.max(v);
                }
            } else if let Ok(v) = part.trim().parse::<usize>() {
                max_cpu = max_cpu.max(v);
            }
        }
        return max_cpu.saturating_add(1).max(1);
    }
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
}

/// Создаёт карту eBPF (`BPF_MAP_CREATE`) и возвращает безопасный `OwnedFd`.
pub fn create_bpf_map(
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
    name: &str,
) -> Result<OwnedFd, BpfSysError> {
    let attr = BpfAttrMapCreate {
        map_type,
        key_size,
        value_size,
        max_entries,
        map_flags,
        inner_map_fd: 0,
        numa_node: 0,
        map_name: copy_obj_name(name),
    };
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_CREATE as libc::c_long,
            (&raw const attr).cast::<libc::c_void>(),
            std::mem::size_of::<BpfAttrMapCreate>() as libc::c_uint,
        )
    };
    if ret < 0 {
        return Err(last_err("BPF_MAP_CREATE", None));
    }
    let fd = ret as libc::c_int;
    // SAFETY: ядро вернуло новый валидный файловый дескриптор BPF-карты.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Обновляет элемент eBPF-карты (`BPF_MAP_UPDATE_ELEM`).
pub fn map_update_elem(
    map_fd: BorrowedFd<'_>,
    key: &[u8],
    value: &[u8],
    flags: u64,
) -> Result<(), BpfSysError> {
    let attr = BpfAttrMapElem {
        map_fd: u32::from_ne_bytes(map_fd.as_raw_fd().to_ne_bytes()),
        _pad: 0,
        key: key.as_ptr() as usize as u64,
        value: value.as_ptr() as usize as u64,
        flags,
    };
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_UPDATE_ELEM as libc::c_long,
            (&raw const attr).cast::<libc::c_void>(),
            std::mem::size_of::<BpfAttrMapElem>() as libc::c_uint,
        )
    };
    if ret < 0 {
        return Err(last_err("BPF_MAP_UPDATE_ELEM", None));
    }
    Ok(())
}

/// Читает элемент eBPF-карты (`BPF_MAP_LOOKUP_ELEM`) в `value_out`.
pub fn map_lookup_elem(
    map_fd: BorrowedFd<'_>,
    key: &[u8],
    value_out: &mut [u8],
) -> Result<bool, BpfSysError> {
    let attr = BpfAttrMapElem {
        map_fd: u32::from_ne_bytes(map_fd.as_raw_fd().to_ne_bytes()),
        _pad: 0,
        key: key.as_ptr() as usize as u64,
        value: value_out.as_mut_ptr() as usize as u64,
        flags: 0,
    };
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_LOOKUP_ELEM as libc::c_long,
            (&raw const attr).cast::<libc::c_void>(),
            std::mem::size_of::<BpfAttrMapElem>() as libc::c_uint,
        )
    };
    if ret < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(false);
        }
        return Err(last_err("BPF_MAP_LOOKUP_ELEM", None));
    }
    Ok(true)
}

/// Удаляет элемент из eBPF-карты (`BPF_MAP_DELETE_ELEM`).
pub fn map_delete_elem(map_fd: BorrowedFd<'_>, key: &[u8]) -> Result<bool, BpfSysError> {
    let attr = BpfAttrMapElem {
        map_fd: u32::from_ne_bytes(map_fd.as_raw_fd().to_ne_bytes()),
        _pad: 0,
        key: key.as_ptr() as usize as u64,
        value: 0,
        flags: 0,
    };
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_DELETE_ELEM as libc::c_long,
            (&raw const attr).cast::<libc::c_void>(),
            std::mem::size_of::<BpfAttrMapElem>() as libc::c_uint,
        )
    };
    if ret < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(false);
        }
        return Err(last_err("BPF_MAP_DELETE_ELEM", None));
    }
    Ok(true)
}

/// Загружает eBPF-программу в ядро (`BPF_PROG_LOAD`) с 64 КиБ буфером лога верификатора
/// и лицензией `"Dual MIT/GPL\0"` (или пользовательской строкой с нулевым терминатором).
pub fn load_bpf_prog(
    prog_type: u32,
    insns_bytes: &[u8],
    license_nul: &[u8],
    name: &str,
) -> Result<OwnedFd, BpfSysError> {
    if insns_bytes.is_empty() || (insns_bytes.len() % 8) != 0 {
        return Err(BpfSysError {
            op: "BPF_PROG_LOAD",
            errno: libc::EINVAL,
            message: "insns_bytes должен быть непустым и кратным 8 байтам".to_owned(),
            verifier_log: None,
        });
    }
    if license_nul.last() != Some(&0) {
        return Err(BpfSysError {
            op: "BPF_PROG_LOAD",
            errno: libc::EINVAL,
            message: "license_nul обязан завершаться нулевым байтом".to_owned(),
            verifier_log: None,
        });
    }
    let insn_cnt = u32::try_from(insns_bytes.len() / 8).map_err(|_| BpfSysError {
        op: "BPF_PROG_LOAD",
        errno: libc::E2BIG,
        message: "слишком много инструкций eBPF".to_owned(),
        verifier_log: None,
    })?;

    // Сначала загружаем без лога; при ошибке повторяем с log_level=1 (64 КиБ) для точной диагностики верификатора
    let attr = BpfAttrProgLoad {
        prog_type,
        insn_cnt,
        insns: insns_bytes.as_ptr() as usize as u64,
        license: license_nul.as_ptr() as usize as u64,
        log_level: 0,
        log_size: 0,
        log_buf: 0,
        kern_version: 0,
        prog_flags: 0,
        prog_name: copy_obj_name(name),
    };
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_PROG_LOAD as libc::c_long,
            (&raw const attr).cast::<libc::c_void>(),
            std::mem::size_of::<BpfAttrProgLoad>() as libc::c_uint,
        )
    };
    if ret >= 0 {
        return Ok(unsafe { OwnedFd::from_raw_fd(ret as libc::c_int) });
    }

    let mut log_buf = vec![0u8; 65_536];
    let attr_diag = BpfAttrProgLoad {
        prog_type,
        insn_cnt,
        insns: insns_bytes.as_ptr() as usize as u64,
        license: license_nul.as_ptr() as usize as u64,
        log_level: 1,
        log_size: log_buf.len() as u32,
        log_buf: log_buf.as_mut_ptr() as usize as u64,
        kern_version: 0,
        prog_flags: 0,
        prog_name: copy_obj_name(name),
    };
    let ret2 = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_PROG_LOAD as libc::c_long,
            (&raw const attr_diag).cast::<libc::c_void>(),
            std::mem::size_of::<BpfAttrProgLoad>() as libc::c_uint,
        )
    };
    if ret2 >= 0 {
        return Ok(unsafe { OwnedFd::from_raw_fd(ret2 as libc::c_int) });
    }
    let nul_pos = log_buf
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(log_buf.len());
    let log_str = String::from_utf8_lossy(&log_buf[..nul_pos]).into_owned();
    Err(last_err("BPF_PROG_LOAD", Some(log_str)))
}

/// Запускает `BPF_PROG_TEST_RUN` для загруженной XDP/TC программы на заданном тестовом пакете.
pub fn prog_test_run_pkt(
    prog_fd: BorrowedFd<'_>,
    pkt_in: &[u8],
    repeat: u32,
) -> Result<BpfTestRunOutcome, BpfSysError> {
    let mut out_buf = vec![0u8; pkt_in.len().max(64)];
    let mut attr = BpfAttrTestRun {
        prog_fd: u32::from_ne_bytes(prog_fd.as_raw_fd().to_ne_bytes()),
        retval: 0,
        data_size_in: u32::try_from(pkt_in.len()).unwrap_or(0),
        data_size_out: u32::try_from(out_buf.len()).unwrap_or(0),
        data_in: pkt_in.as_ptr() as usize as u64,
        data_out: out_buf.as_mut_ptr() as usize as u64,
        repeat: repeat.max(1),
        duration: 0,
        ctx_size_in: 0,
        ctx_size_out: 0,
        ctx_in: 0,
        ctx_out: 0,
    };
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_PROG_TEST_RUN as libc::c_long,
            (&raw mut attr).cast::<libc::c_void>(),
            std::mem::size_of::<BpfAttrTestRun>() as libc::c_uint,
        )
    };
    if ret < 0 {
        return Err(last_err("BPF_PROG_TEST_RUN", None));
    }
    let out_len = (attr.data_size_out as usize).min(out_buf.len());
    out_buf.truncate(out_len);
    Ok(BpfTestRunOutcome {
        retval: attr.retval,
        duration_ns: attr.duration,
        data_out: out_buf,
    })
}

/// Присоединяет загруженную `BPF_PROG_TYPE_RAW_TRACEPOINT` программу к точке трассировки (например `"kfree_skb"`).
pub fn open_raw_tracepoint(tp_name: &str, prog_fd: BorrowedFd<'_>) -> Result<OwnedFd, BpfSysError> {
    let c_name = CString::new(tp_name).map_err(|_| BpfSysError {
        op: "BPF_RAW_TRACEPOINT_OPEN",
        errno: libc::EINVAL,
        message: "некорректное имя tracepoint (содержит NUL)".to_owned(),
        verifier_log: None,
    })?;
    let attr = BpfAttrRawTracepointOpen {
        name: c_name.as_ptr() as usize as u64,
        prog_fd: u32::from_ne_bytes(prog_fd.as_raw_fd().to_ne_bytes()),
        _pad: 0,
    };
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_RAW_TRACEPOINT_OPEN as libc::c_long,
            (&raw const attr).cast::<libc::c_void>(),
            std::mem::size_of::<BpfAttrRawTracepointOpen>() as libc::c_uint,
        )
    };
    if ret < 0 {
        return Err(last_err("BPF_RAW_TRACEPOINT_OPEN", None));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(ret as libc::c_int) })
}

/// Безопасный userspace-потребитель `BPF_MAP_TYPE_RINGBUF` через `libc::mmap`/`munmap`
/// (без сторонних крейтов, строгий `Acquire`/`Release` протокол `kernel/bpf/ringbuf.c`).
pub struct RingBufConsumer {
    consumer_ptr: *mut libc::c_void,
    producer_ptr: *mut libc::c_void,
    page_size: usize,
    ring_bytes: usize,
    mask: u64,
}

// SAFETY: `RingBufConsumer` владеет уникальными mmap-отображениями и не делит их без `&mut self`.
unsafe impl Send for RingBufConsumer {}

impl RingBufConsumer {
    /// Отображает consumer- и producer/data-страницы `BPF_MAP_TYPE_RINGBUF` в адресное пространство процесса.
    pub fn attach(ringbuf_fd: BorrowedFd<'_>, ring_bytes: usize) -> Result<Self, BpfSysError> {
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if page_size <= 0 {
            return Err(last_err("sysconf(_SC_PAGESIZE)", None));
        }
        let pg = page_size as usize;
        if ring_bytes == 0 || !ring_bytes.is_power_of_two() || (ring_bytes % pg) != 0 {
            return Err(BpfSysError {
                op: "ringbuf_mmap",
                errno: libc::EINVAL,
                message: "размер RingBuf обязан быть степенью двойки и кратен размеру страницы"
                    .to_owned(),
                verifier_log: None,
            });
        }

        let consumer_ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                pg,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                ringbuf_fd.as_raw_fd(),
                0,
            )
        };
        if consumer_ptr == libc::MAP_FAILED {
            return Err(last_err("ringbuf_mmap_consumer", None));
        }

        let prod_len = pg.saturating_add(ring_bytes.saturating_mul(2));
        let producer_ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                prod_len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                ringbuf_fd.as_raw_fd(),
                pg as libc::off_t,
            )
        };
        if producer_ptr == libc::MAP_FAILED {
            unsafe {
                libc::munmap(consumer_ptr, pg);
            }
            return Err(last_err("ringbuf_mmap_producer", None));
        }

        Ok(Self {
            consumer_ptr,
            producer_ptr,
            page_size: pg,
            ring_bytes,
            mask: (ring_bytes as u64).saturating_sub(1),
        })
    }

    /// Неблокирующе извлекает до `max_records` готовых записей из `BPF_MAP_TYPE_RINGBUF`.
    pub fn drain_records(&mut self, max_records: usize) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        // SAFETY: первые 8 байт consumer_ptr и producer_ptr — выровненные 64-битные счётчики ядра.
        let cons_atomic = unsafe { &*(self.consumer_ptr.cast::<AtomicU64>()) };
        let prod_atomic = unsafe { &*(self.producer_ptr.cast::<AtomicU64>()) };
        let data_base = unsafe { self.producer_ptr.cast::<u8>().add(self.page_size) };

        let mut cons_pos = cons_atomic.load(Ordering::Relaxed);
        let prod_pos = prod_atomic.load(Ordering::Acquire);

        while cons_pos < prod_pos && out.len() < max_records {
            let offset = (cons_pos & self.mask) as usize;
            let hdr_ptr = unsafe { data_base.add(offset) };
            let raw_len = unsafe {
                u32::from_le_bytes([*hdr_ptr, *hdr_ptr.add(1), *hdr_ptr.add(2), *hdr_ptr.add(3)])
            };
            if (raw_len & BPF_RINGBUF_BUSY_BIT) != 0 {
                break;
            }
            let payload_len = (raw_len & 0x3FFF_FFFF) as usize;
            let aligned = (payload_len + 7) & !7;
            if (raw_len & BPF_RINGBUF_DISCARD_BIT) == 0 && payload_len <= self.ring_bytes {
                let mut rec = vec![0u8; payload_len];
                unsafe {
                    ptr::copy_nonoverlapping(
                        hdr_ptr.add(BPF_RINGBUF_HDR_SZ),
                        rec.as_mut_ptr(),
                        payload_len,
                    );
                }
                out.push(rec);
            }
            cons_pos = cons_pos.wrapping_add((BPF_RINGBUF_HDR_SZ + aligned) as u64);
            cons_atomic.store(cons_pos, Ordering::Release);
        }
        out
    }
}

impl Drop for RingBufConsumer {
    fn drop(&mut self) {
        let prod_len = self
            .page_size
            .saturating_add(self.ring_bytes.saturating_mul(2));
        unsafe {
            libc::munmap(self.producer_ptr, prod_len);
            libc::munmap(self.consumer_ptr, self.page_size);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_count_and_uapi_struct_sizes_match_linux_612_abi() {
        assert!(num_possible_cpus() >= 1);
        assert_eq!(std::mem::size_of::<BpfAttrMapCreate>(), 44);
        assert_eq!(std::mem::size_of::<BpfAttrMapElem>(), 32);
        assert_eq!(std::mem::size_of::<BpfAttrProgLoad>(), 64);
        assert_eq!(std::mem::size_of::<BpfAttrTestRun>(), 64);
        assert_eq!(std::mem::size_of::<BpfAttrRawTracepointOpen>(), 16);
    }
}
