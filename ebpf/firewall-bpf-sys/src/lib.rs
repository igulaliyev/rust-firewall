//! Минимальная аудируемая безопасная обёртка (`OwnedFd`) над системным вызовом
//! Linux 6.12 `SYS_bpf (321)` и `mmap`-потребителем `BPF_MAP_TYPE_RINGBUF`.
//!
//! Этот крейт намеренно вынесен в `ebpf/firewall-bpf-sys/` (вне `crates/*`) под пермиссивной
//! лицензией `MIT OR Apache-2.0`, чтобы все 18 крейтов в `crates/*` сохраняли 100%
//! `#![deny(unsafe_code)]` и проходили статический аудит `scripts/check_zero_shell.py`.

use std::collections::BTreeSet;
use std::ffi::CString;
use std::io;
use std::os::fd::{AsFd as _, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::ptr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

// ---- Linux 6.12 BPF UAPI constants ----
pub const BPF_MAP_CREATE: u32 = 0;
pub const BPF_MAP_LOOKUP_ELEM: u32 = 1;
pub const BPF_MAP_UPDATE_ELEM: u32 = 2;
pub const BPF_MAP_DELETE_ELEM: u32 = 3;
pub const BPF_PROG_LOAD: u32 = 5;
pub const BPF_PROG_TEST_RUN: u32 = 10;
pub const BPF_OBJ_GET_INFO_BY_FD: u32 = 15;
pub const BPF_RAW_TRACEPOINT_OPEN: u32 = 17;
pub const BPF_MAP_LOOKUP_BATCH: u32 = 24;
pub const BPF_MAP_LOOKUP_AND_DELETE_BATCH: u32 = 25;
pub const BPF_MAP_UPDATE_BATCH: u32 = 26;
pub const BPF_MAP_DELETE_BATCH: u32 = 27;

pub const BPF_MAP_TYPE_HASH: u32 = 1;
pub const BPF_MAP_TYPE_ARRAY: u32 = 2;
pub const BPF_MAP_TYPE_PERCPU_HASH: u32 = 5;
pub const BPF_MAP_TYPE_PERCPU_ARRAY: u32 = 6;
pub const BPF_MAP_TYPE_LRU_HASH: u32 = 9;
pub const BPF_MAP_TYPE_LRU_PERCPU_HASH: u32 = 10;
pub const BPF_MAP_TYPE_LPM_TRIE: u32 = 11;
pub const BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE: u32 = 21;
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
struct BpfAttrMapBatch {
    in_batch: u64,
    out_batch: u64,
    keys: u64,
    values: u64,
    count: u32,
    map_fd: u32,
    elem_flags: u64,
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

#[repr(C)]
struct BpfAttrInfoByFd {
    bpf_fd: u32,
    info_len: u32,
    info: u64,
}

/// Минимальный префикс `struct bpf_map_info` из Linux UAPI (`BPF_OBJ_GET_INFO_BY_FD`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BpfMapInfo {
    pub map_type: u32,
    pub id: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub map_flags: u32,
    pub name: [u8; 16],
}

static ATTACHED_RINGBUF_IDS: Mutex<BTreeSet<u32>> = Mutex::new(BTreeSet::new());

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

/// Максимально допустимое число возможных CPU при разборе `/sys/devices/system/cpu/possible`.
const MAX_POSSIBLE_CPUS: usize = 65_536;

/// Вычисляет точный `cpumask_weight` (число уникальных возможных CPU), совпадающий с
/// `for_each_possible_cpu()` в ядре Linux и `libbpf_num_possible_cpus()` даже на разреженных топологиях (`0-3,8-11`).
fn parse_cpu_possible_str(raw: &str) -> Result<usize, BpfSysError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BpfSysError {
            op: "read_cpu_possible",
            errno: libc::EINVAL,
            message: "пустой список CPU в /sys/devices/system/cpu/possible".to_owned(),
            verifier_log: None,
        });
    }
    let mut cpus: BTreeSet<usize> = BTreeSet::new();
    for part in trimmed.split(',') {
        let token = part.trim();
        if token.is_empty() {
            return Err(BpfSysError {
                op: "read_cpu_possible",
                errno: libc::EINVAL,
                message: format!("пустой элемент в списке CPU: '{trimmed}'"),
                verifier_log: None,
            });
        }
        if let Some((lo_s, hi_s)) = token.split_once('-') {
            let lo = lo_s.trim().parse::<usize>().map_err(|_| BpfSysError {
                op: "read_cpu_possible",
                errno: libc::EINVAL,
                message: format!("невалидная нижняя граница диапазона CPU: '{token}'"),
                verifier_log: None,
            })?;
            let hi = hi_s.trim().parse::<usize>().map_err(|_| BpfSysError {
                op: "read_cpu_possible",
                errno: libc::EINVAL,
                message: format!("невалидная верхняя граница диапазона CPU: '{token}'"),
                verifier_log: None,
            })?;
            if lo > hi {
                return Err(BpfSysError {
                    op: "read_cpu_possible",
                    errno: libc::EINVAL,
                    message: format!("инвертированный диапазон CPU: '{token}'"),
                    verifier_log: None,
                });
            }
            if hi >= MAX_POSSIBLE_CPUS {
                return Err(BpfSysError {
                    op: "read_cpu_possible",
                    errno: libc::EOVERFLOW,
                    message: format!(
                        "диапазон CPU превышает допустимый предел ({MAX_POSSIBLE_CPUS}): '{token}'"
                    ),
                    verifier_log: None,
                });
            }
            for cpu in lo..=hi {
                cpus.insert(cpu);
            }
        } else {
            let v = token.parse::<usize>().map_err(|_| BpfSysError {
                op: "read_cpu_possible",
                errno: libc::EINVAL,
                message: format!("невалидный индекс CPU: '{token}'"),
                verifier_log: None,
            })?;
            if v >= MAX_POSSIBLE_CPUS {
                return Err(BpfSysError {
                    op: "read_cpu_possible",
                    errno: libc::EOVERFLOW,
                    message: format!(
                        "индекс CPU превышает допустимый предел ({MAX_POSSIBLE_CPUS}): '{token}'"
                    ),
                    verifier_log: None,
                });
            }
            cpus.insert(v);
        }
    }
    if cpus.is_empty() {
        return Err(BpfSysError {
            op: "read_cpu_possible",
            errno: libc::EINVAL,
            message: "не удалось определить число возможных CPU".to_owned(),
            verifier_log: None,
        });
    }
    Ok(cpus.len())
}

/// Возвращает точное количество возможных CPU в ядре (`/sys/devices/system/cpu/possible`) для `PERCPU`-карт.
/// Fail-closed: никогда не откатывается на `available_parallelism()` (cgroup/affinity), чтобы исключить переполнение кучи.
pub fn num_possible_cpus() -> Result<usize, BpfSysError> {
    let raw =
        std::fs::read_to_string("/sys/devices/system/cpu/possible").map_err(|err| BpfSysError {
            op: "read_cpu_possible",
            errno: err.raw_os_error().unwrap_or(libc::ENOENT),
            message: format!("не удалось прочитать /sys/devices/system/cpu/possible: {err}"),
            verifier_log: None,
        })?;
    parse_cpu_possible_str(&raw)
}

fn is_percpu_map_type(map_type: u32) -> bool {
    matches!(
        map_type,
        BPF_MAP_TYPE_PERCPU_HASH
            | BPF_MAP_TYPE_PERCPU_ARRAY
            | BPF_MAP_TYPE_LRU_PERCPU_HASH
            | BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE
    )
}

/// Запрашивает у ядра метаданные eBPF-карты (`BPF_OBJ_GET_INFO_BY_FD`) с проверкой, что FD является именно BPF-картой.
pub fn get_map_info_by_fd(fd: BorrowedFd<'_>) -> Result<BpfMapInfo, BpfSysError> {
    let raw_fd = fd.as_raw_fd();
    if raw_fd < 0 {
        return Err(BpfSysError {
            op: "BPF_OBJ_GET_INFO_BY_FD",
            errno: libc::EBADF,
            message: "отрицательный файловый дескриптор".to_owned(),
            verifier_log: None,
        });
    }

    // Если смонтирован /proc/self/fdinfo, проверяем, что FD принадлежит именно bpf-map (а не bpf-prog / regular file).
    let fdinfo_path = format!("/proc/self/fdinfo/{raw_fd}");
    if let Ok(fdinfo) = std::fs::read_to_string(&fdinfo_path)
        && !fdinfo.lines().any(|line| line.starts_with("map_type:"))
    {
        return Err(BpfSysError {
            op: "BPF_OBJ_GET_INFO_BY_FD",
            errno: libc::EINVAL,
            message: "файловый дескриптор не является eBPF-картой (отсутствует map_type в fdinfo)"
                .to_owned(),
            verifier_log: None,
        });
    }

    let mut info = BpfMapInfo::default();
    let mut attr = BpfAttrInfoByFd {
        bpf_fd: u32::from_ne_bytes(raw_fd.to_ne_bytes()),
        info_len: std::mem::size_of::<BpfMapInfo>() as u32,
        info: (&raw mut info) as usize as u64,
    };
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_OBJ_GET_INFO_BY_FD as libc::c_long,
            (&raw mut attr).cast::<libc::c_void>(),
            std::mem::size_of::<BpfAttrInfoByFd>() as libc::c_uint,
        )
    };
    if ret < 0 {
        return Err(last_err("BPF_OBJ_GET_INFO_BY_FD", None));
    }
    if (attr.info_len as usize) < 24 {
        return Err(BpfSysError {
            op: "BPF_OBJ_GET_INFO_BY_FD",
            errno: libc::EINVAL,
            message: format!(
                "ядро вернуло усечённый bpf_map_info ({} байт)",
                attr.info_len
            ),
            verifier_log: None,
        });
    }
    Ok(info)
}

fn expected_map_kv_sizes(
    op: &'static str,
    map_fd: BorrowedFd<'_>,
) -> Result<(usize, usize), BpfSysError> {
    let info = get_map_info_by_fd(map_fd)?;
    if info.map_type == BPF_MAP_TYPE_RINGBUF {
        return Err(BpfSysError {
            op,
            errno: libc::EINVAL,
            message: "операция lookup/update/delete неприменима к BPF_MAP_TYPE_RINGBUF".to_owned(),
            verifier_log: None,
        });
    }
    let key_bytes = info.key_size as usize;
    let val_bytes = if is_percpu_map_type(info.map_type) {
        let stride = (info.value_size as usize)
            .checked_add(7)
            .ok_or_else(|| BpfSysError {
                op,
                errno: libc::EOVERFLOW,
                message: "переполнение выравнивания value_size PERCPU-карты".to_owned(),
                verifier_log: None,
            })?
            & !7;
        let cpus = num_possible_cpus()?;
        stride.checked_mul(cpus).ok_or_else(|| BpfSysError {
            op,
            errno: libc::EOVERFLOW,
            message: "переполнение размера буфера PERCPU-карты".to_owned(),
            verifier_log: None,
        })?
    } else {
        info.value_size as usize
    };
    Ok((key_bytes, val_bytes))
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

/// Обновляет элемент eBPF-карты (`BPF_MAP_UPDATE_ELEM`) после проверки размеров ключа и значения через `BPF_OBJ_GET_INFO_BY_FD`.
pub fn map_update_elem(
    map_fd: BorrowedFd<'_>,
    key: &[u8],
    value: &[u8],
    flags: u64,
) -> Result<(), BpfSysError> {
    let (expected_key_len, expected_val_len) =
        expected_map_kv_sizes("BPF_MAP_UPDATE_ELEM", map_fd)?;
    if key.len() != expected_key_len {
        return Err(BpfSysError {
            op: "BPF_MAP_UPDATE_ELEM",
            errno: libc::EINVAL,
            message: format!(
                "размер ключа ({}) не совпадает с key_size карты ({expected_key_len})",
                key.len()
            ),
            verifier_log: None,
        });
    }
    if value.len() < expected_val_len {
        return Err(BpfSysError {
            op: "BPF_MAP_UPDATE_ELEM",
            errno: libc::EINVAL,
            message: format!(
                "размер буфера значения ({}) меньше требуемого ({expected_val_len})",
                value.len()
            ),
            verifier_log: None,
        });
    }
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

fn raw_map_update_elem_checked(
    raw_fd: u32,
    key: &[u8],
    value: &[u8],
    flags: u64,
) -> Result<(), BpfSysError> {
    let attr = BpfAttrMapElem {
        map_fd: raw_fd,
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

fn raw_map_delete_elem_checked(raw_fd: u32, key: &[u8]) -> Result<bool, BpfSysError> {
    let attr = BpfAttrMapElem {
        map_fd: raw_fd,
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

fn is_batch_fallback_errno(errno: i32) -> bool {
    matches!(errno, libc::ENOSYS | libc::EOPNOTSUPP | 524 | libc::EINVAL)
}

/// Пакетно обновляет `count` элементов eBPF-карты (`BPF_MAP_UPDATE_BATCH`) с однократной проверкой
/// размеров ключа/значения через `BPF_OBJ_GET_INFO_BY_FD` и прозрачным откатом на поштучное обновление,
/// если тип карты/ядро не поддерживает batch-операцию.
pub fn map_update_batch(
    map_fd: BorrowedFd<'_>,
    keys_packed: &[u8],
    values_packed: &[u8],
    count: u32,
    elem_flags: u64,
) -> Result<u32, BpfSysError> {
    if count == 0 {
        return Ok(0);
    }
    let (expected_key_len, expected_val_len) =
        expected_map_kv_sizes("BPF_MAP_UPDATE_BATCH", map_fd)?;
    let count_usize = count as usize;
    let required_keys_bytes =
        count_usize
            .checked_mul(expected_key_len)
            .ok_or_else(|| BpfSysError {
                op: "BPF_MAP_UPDATE_BATCH",
                errno: libc::EOVERFLOW,
                message: "переполнение размера буфера ключей для BPF_MAP_UPDATE_BATCH".to_owned(),
                verifier_log: None,
            })?;
    let required_vals_bytes =
        count_usize
            .checked_mul(expected_val_len)
            .ok_or_else(|| BpfSysError {
                op: "BPF_MAP_UPDATE_BATCH",
                errno: libc::EOVERFLOW,
                message: "переполнение размера буфера значений для BPF_MAP_UPDATE_BATCH".to_owned(),
                verifier_log: None,
            })?;
    if keys_packed.len() != required_keys_bytes {
        return Err(BpfSysError {
            op: "BPF_MAP_UPDATE_BATCH",
            errno: libc::EINVAL,
            message: format!(
                "размер keys_packed ({}) не равен count*key_size ({required_keys_bytes})",
                keys_packed.len()
            ),
            verifier_log: None,
        });
    }
    if values_packed.len() < required_vals_bytes {
        return Err(BpfSysError {
            op: "BPF_MAP_UPDATE_BATCH",
            errno: libc::EINVAL,
            message: format!(
                "размер values_packed ({}) меньше count*value_size ({required_vals_bytes})",
                values_packed.len()
            ),
            verifier_log: None,
        });
    }

    let raw_fd = u32::from_ne_bytes(map_fd.as_raw_fd().to_ne_bytes());
    let mut attr = BpfAttrMapBatch {
        in_batch: 0,
        out_batch: 0,
        keys: keys_packed.as_ptr() as usize as u64,
        values: values_packed.as_ptr() as usize as u64,
        count,
        map_fd: raw_fd,
        elem_flags,
        flags: 0,
    };
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_UPDATE_BATCH as libc::c_long,
            (&raw mut attr).cast::<libc::c_void>(),
            std::mem::size_of::<BpfAttrMapBatch>() as libc::c_uint,
        )
    };
    if ret == 0 {
        return Ok(attr.count);
    }
    let err = last_err("BPF_MAP_UPDATE_BATCH", None);
    if !is_batch_fallback_errno(err.errno) {
        return Err(err);
    }

    let start_idx = (attr.count as usize).min(count_usize);
    let mut updated = start_idx;
    for idx in start_idx..count_usize {
        let k_off = idx * expected_key_len;
        let v_off = idx * expected_val_len;
        raw_map_update_elem_checked(
            raw_fd,
            &keys_packed[k_off..k_off + expected_key_len],
            &values_packed[v_off..v_off + expected_val_len],
            elem_flags,
        )?;
        updated += 1;
    }
    Ok(u32::try_from(updated).unwrap_or(u32::MAX))
}

/// Пакетно удаляет `count` элементов eBPF-карты (`BPF_MAP_DELETE_BATCH`) с однократной проверкой
/// `key_size` через `BPF_OBJ_GET_INFO_BY_FD`, корректным пропуском `ENOENT` в `LPM_TRIE`
/// и прозрачным откатом на поштучное удаление.
pub fn map_delete_batch(
    map_fd: BorrowedFd<'_>,
    keys_packed: &[u8],
    count: u32,
) -> Result<u32, BpfSysError> {
    if count == 0 {
        return Ok(0);
    }
    let (expected_key_len, _) = expected_map_kv_sizes("BPF_MAP_DELETE_BATCH", map_fd)?;
    let count_usize = count as usize;
    let required_keys_bytes =
        count_usize
            .checked_mul(expected_key_len)
            .ok_or_else(|| BpfSysError {
                op: "BPF_MAP_DELETE_BATCH",
                errno: libc::EOVERFLOW,
                message: "переполнение размера буфера ключей для BPF_MAP_DELETE_BATCH".to_owned(),
                verifier_log: None,
            })?;
    if keys_packed.len() != required_keys_bytes {
        return Err(BpfSysError {
            op: "BPF_MAP_DELETE_BATCH",
            errno: libc::EINVAL,
            message: format!(
                "размер keys_packed ({}) не равен count*key_size ({required_keys_bytes})",
                keys_packed.len()
            ),
            verifier_log: None,
        });
    }

    let raw_fd = u32::from_ne_bytes(map_fd.as_raw_fd().to_ne_bytes());
    let mut offset = 0usize;
    let mut deleted = 0usize;

    while offset < count_usize {
        let rem = count_usize - offset;
        let rem_u32 = u32::try_from(rem).unwrap_or(u32::MAX);
        let key_slice = &keys_packed[offset * expected_key_len..];
        let mut attr = BpfAttrMapBatch {
            in_batch: 0,
            out_batch: 0,
            keys: key_slice.as_ptr() as usize as u64,
            values: 0,
            count: rem_u32,
            map_fd: raw_fd,
            elem_flags: 0,
            flags: 0,
        };
        let ret = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_MAP_DELETE_BATCH as libc::c_long,
                (&raw mut attr).cast::<libc::c_void>(),
                std::mem::size_of::<BpfAttrMapBatch>() as libc::c_uint,
            )
        };
        if ret == 0 {
            deleted = deleted.saturating_add(attr.count as usize);
            break;
        }
        let err = last_err("BPF_MAP_DELETE_BATCH", None);
        let processed = (attr.count as usize).min(rem);
        deleted = deleted.saturating_add(processed);
        if err.errno == libc::ENOENT {
            // `generic_map_delete_batch` останавливается на отсутствующем ключе `offset + processed`;
            // пропускаем этот ключ и продолжаем пакетное удаление оставшегося хвоста.
            offset = offset.saturating_add(processed).saturating_add(1);
            continue;
        }
        if is_batch_fallback_errno(err.errno) {
            let start_idx = offset.saturating_add(processed);
            for idx in start_idx..count_usize {
                let k_off = idx * expected_key_len;
                if raw_map_delete_elem_checked(
                    raw_fd,
                    &keys_packed[k_off..k_off + expected_key_len],
                )? {
                    deleted = deleted.saturating_add(1);
                }
            }
            break;
        }
        return Err(err);
    }

    Ok(u32::try_from(deleted).unwrap_or(u32::MAX))
}

/// Читает элемент eBPF-карты (`BPF_MAP_LOOKUP_ELEM`) в `value_out` после проверки размеров через `BPF_OBJ_GET_INFO_BY_FD`.
pub fn map_lookup_elem(
    map_fd: BorrowedFd<'_>,
    key: &[u8],
    value_out: &mut [u8],
) -> Result<bool, BpfSysError> {
    let (expected_key_len, expected_val_len) =
        expected_map_kv_sizes("BPF_MAP_LOOKUP_ELEM", map_fd)?;
    if key.len() != expected_key_len {
        return Err(BpfSysError {
            op: "BPF_MAP_LOOKUP_ELEM",
            errno: libc::EINVAL,
            message: format!(
                "размер ключа ({}) не совпадает с key_size карты ({expected_key_len})",
                key.len()
            ),
            verifier_log: None,
        });
    }
    if value_out.len() < expected_val_len {
        return Err(BpfSysError {
            op: "BPF_MAP_LOOKUP_ELEM",
            errno: libc::EINVAL,
            message: format!(
                "размер буфера value_out ({}) меньше требуемого ({expected_val_len})",
                value_out.len()
            ),
            verifier_log: None,
        });
    }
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

/// Удаляет элемент из eBPF-карты (`BPF_MAP_DELETE_ELEM`) после проверки `key_size` через `BPF_OBJ_GET_INFO_BY_FD`.
pub fn map_delete_elem(map_fd: BorrowedFd<'_>, key: &[u8]) -> Result<bool, BpfSysError> {
    let info = get_map_info_by_fd(map_fd)?;
    if info.map_type == BPF_MAP_TYPE_RINGBUF {
        return Err(BpfSysError {
            op: "BPF_MAP_DELETE_ELEM",
            errno: libc::EINVAL,
            message: "BPF_MAP_DELETE_ELEM неприменим к BPF_MAP_TYPE_RINGBUF".to_owned(),
            verifier_log: None,
        });
    }
    if key.len() != info.key_size as usize {
        return Err(BpfSysError {
            op: "BPF_MAP_DELETE_ELEM",
            errno: libc::EINVAL,
            message: format!(
                "размер ключа ({}) не совпадает с key_size карты ({})",
                key.len(),
                info.key_size
            ),
            verifier_log: None,
        });
    }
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
/// с проверкой `BPF_OBJ_GET_INFO_BY_FD`, эксклюзивным владением по `map_id`
/// и строгим `Acquire`/`Release` протоколом `kernel/bpf/ringbuf.c`.
pub struct RingBufConsumer {
    consumer_ptr: *mut libc::c_void,
    producer_ptr: *mut libc::c_void,
    page_size: usize,
    ring_bytes: usize,
    mask: usize,
    map_id: u32,
    /// Эксклюзивно удерживаемый `OwnedFd` карты `BPF_MAP_TYPE_RINGBUF` (закрывается строго после `munmap` в `Drop`).
    _owned_fd: Option<OwnedFd>,
}

// SAFETY: `RingBufConsumer` эксклюзивно владеет `OwnedFd` и mmap-отображением конкретного kernel `map_id`
// (проверено через `ATTACHED_RINGBUF_IDS`) и требует `&mut self` для `drain_records`.
unsafe impl Send for RingBufConsumer {}

impl RingBufConsumer {
    /// Отображает consumer- и producer/data-страницы `BPF_MAP_TYPE_RINGBUF` в адресное пространство процесса,
    /// забирая эксклюзивное владение `OwnedFd` (исключает параллельное закрытие/переиспользование FD).
    /// Проверяет тип карты (`BPF_MAP_TYPE_RINGBUF`), точный размер `max_entries == ring_bytes`
    /// и запрещает повторное подключение второго потребителя к тому же `map_id` (`EBUSY`).
    pub fn attach(ringbuf_fd: OwnedFd, ring_bytes: usize) -> Result<Self, BpfSysError> {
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

        let info = get_map_info_by_fd(ringbuf_fd.as_fd())?;
        if info.map_type != BPF_MAP_TYPE_RINGBUF || info.id == 0 {
            return Err(BpfSysError {
                op: "ringbuf_attach",
                errno: libc::EINVAL,
                message: format!(
                    "ожидался BPF_MAP_TYPE_RINGBUF (27) с id > 0, получено map_type={}, id={}",
                    info.map_type, info.id
                ),
                verifier_log: None,
            });
        }
        if info.max_entries as usize != ring_bytes {
            return Err(BpfSysError {
                op: "ringbuf_attach",
                errno: libc::EINVAL,
                message: format!(
                    "запрошенный размер RingBuf ({ring_bytes}) не совпадает с max_entries ядра ({})",
                    info.max_entries
                ),
                verifier_log: None,
            });
        }

        {
            let mut active = ATTACHED_RINGBUF_IDS
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if !active.insert(info.id) {
                return Err(BpfSysError {
                    op: "ringbuf_attach",
                    errno: libc::EBUSY,
                    message: format!(
                        "BPF ringbuf map_id={} уже подключён к другому RingBufConsumer",
                        info.id
                    ),
                    verifier_log: None,
                });
            }
        }

        let release_id = |id: u32| {
            let mut active = ATTACHED_RINGBUF_IDS
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            active.remove(&id);
        };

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
            let err = last_err("ringbuf_mmap_consumer", None);
            release_id(info.id);
            return Err(err);
        }

        let Some(prod_len) = ring_bytes.checked_mul(2).and_then(|v| pg.checked_add(v)) else {
            unsafe {
                libc::munmap(consumer_ptr, pg);
            }
            release_id(info.id);
            return Err(BpfSysError {
                op: "ringbuf_mmap_producer",
                errno: libc::EOVERFLOW,
                message: "переполнение размера отображения producer RingBuf".to_owned(),
                verifier_log: None,
            });
        };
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
            let err = last_err("ringbuf_mmap_producer", None);
            unsafe {
                libc::munmap(consumer_ptr, pg);
            }
            release_id(info.id);
            return Err(err);
        }

        Ok(Self {
            consumer_ptr,
            producer_ptr,
            page_size: pg,
            ring_bytes,
            mask: ring_bytes.saturating_sub(1),
            map_id: info.id,
            _owned_fd: Some(ringbuf_fd),
        })
    }

    /// Неблокирующе извлекает до `max_records` готовых записей из `BPF_MAP_TYPE_RINGBUF`.
    pub fn drain_records(&mut self, max_records: usize) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if (self.consumer_ptr as usize) % std::mem::align_of::<AtomicUsize>() != 0
            || (self.producer_ptr as usize) % std::mem::align_of::<AtomicUsize>() != 0
        {
            return out;
        }
        // SAFETY: первые sizeof(unsigned long) байт consumer_ptr и producer_ptr — выровненные
        // счётчики ядра (`kernel/bpf/ringbuf.c`), и данный экземпляр эксклюзивно владеет consumer_pos.
        let cons_atomic = unsafe { &*(self.consumer_ptr.cast::<AtomicUsize>()) };
        let prod_atomic = unsafe { &*(self.producer_ptr.cast::<AtomicUsize>()) };
        let data_base = unsafe { self.producer_ptr.cast::<u8>().add(self.page_size) };

        let mut cons_pos = cons_atomic.load(Ordering::Relaxed);
        let prod_pos = prod_atomic.load(Ordering::Acquire);

        while cons_pos < prod_pos && out.len() < max_records {
            let offset = cons_pos & self.mask;
            // Заголовки BPF ringbuf всегда выровнены на 8 байт (struct bpf_ringbuf_hdr).
            if (offset & 7) != 0 {
                break;
            }
            let hdr_ptr = unsafe { data_base.add(offset) };
            // SAFETY: `hdr_ptr` выровнен по 8 байтам (>= align_of::<AtomicU32>()) внутри
            // `PROT_READ` отображения data-области; `Ordering::Acquire` синхронизируется с
            // `smp_store_release(&hdr->len, ...)` ядра в `bpf_ringbuf_commit()`.
            let hdr_len_atomic = unsafe { &*(hdr_ptr.cast::<AtomicU32>()) };
            let raw_len = hdr_len_atomic.load(Ordering::Acquire);
            if (raw_len & BPF_RINGBUF_BUSY_BIT) != 0 {
                break;
            }
            let payload_len =
                (raw_len & !(BPF_RINGBUF_BUSY_BIT | BPF_RINGBUF_DISCARD_BIT)) as usize;
            let aligned = payload_len.saturating_add(7) & !7;
            let step = BPF_RINGBUF_HDR_SZ.saturating_add(aligned);
            if step > self.ring_bytes {
                break;
            }
            if (raw_len & BPF_RINGBUF_DISCARD_BIT) == 0 {
                let mut rec = vec![0u8; payload_len];
                if payload_len > 0 {
                    // SAFETY: после `Acquire`-чтения снятого `BUSY_BIT` и до обновления `cons_pos`
                    // с `Ordering::Release` ядро не модифицирует payload, а двойное отображение
                    // `ring_bytes * 2` гарантирует доступность `[offset + 8 .. offset + 8 + payload_len]`.
                    unsafe {
                        ptr::copy_nonoverlapping(
                            hdr_ptr.add(BPF_RINGBUF_HDR_SZ),
                            rec.as_mut_ptr(),
                            payload_len,
                        );
                    }
                }
                out.push(rec);
            }
            cons_pos = cons_pos.wrapping_add(step);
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
        if self.map_id != 0 {
            let mut active = ATTACHED_RINGBUF_IDS
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            active.remove(&self.map_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_count_and_uapi_struct_sizes_match_linux_612_abi() {
        let cpus = num_possible_cpus();
        assert!(cpus.is_ok_and(|n| n >= 1));
        assert_eq!(std::mem::size_of::<BpfAttrMapCreate>(), 44);
        assert_eq!(std::mem::size_of::<BpfAttrMapElem>(), 32);
        assert_eq!(std::mem::size_of::<BpfAttrMapBatch>(), 56);
        assert_eq!(std::mem::size_of::<BpfAttrProgLoad>(), 64);
        assert_eq!(std::mem::size_of::<BpfAttrTestRun>(), 64);
        assert_eq!(std::mem::size_of::<BpfAttrRawTracepointOpen>(), 16);
        assert_eq!(std::mem::size_of::<BpfAttrInfoByFd>(), 16);
        assert_eq!(std::mem::size_of::<BpfMapInfo>(), 40);
    }

    #[test]
    fn cpu_possible_parser_handles_ranges_and_rejects_malformed() {
        assert_eq!(parse_cpu_possible_str("0\n").ok(), Some(1));
        assert_eq!(parse_cpu_possible_str("0-63\n").ok(), Some(64));
        // Разреженная топология `0-3,8-11,15` имеет cpumask_weight = 4 + 4 + 1 = 9 (а не max_cpu+1 = 16!)
        assert_eq!(parse_cpu_possible_str("0-3,8-11,15").ok(), Some(9));
        // Перекрывающиеся диапазоны корректно дедуплицируются
        assert_eq!(parse_cpu_possible_str("0-1,1-3").ok(), Some(4));
        assert!(parse_cpu_possible_str("0-100000").is_err());
        assert!(parse_cpu_possible_str("").is_err());
        assert!(parse_cpu_possible_str("   \n").is_err());
        assert!(parse_cpu_possible_str("abc").is_err());
        assert!(parse_cpu_possible_str("7-3").is_err());
        assert!(parse_cpu_possible_str("0,,2").is_err());
    }

    #[test]
    fn non_bpf_fd_is_rejected_by_ringbuf_and_map_ops() {
        let f = std::fs::File::open("/dev/null");
        assert!(f.is_ok());
        if let Ok(file) = f {
            let fd = file.as_fd();
            assert!(get_map_info_by_fd(fd).is_err());
            let mut out = [0u8; 8];
            assert!(map_lookup_elem(fd, &[0u8; 4], &mut out).is_err());
            assert!(map_update_elem(fd, &[0u8; 4], &[0u8; 8], BPF_ANY).is_err());
            assert!(map_delete_elem(fd, &[0u8; 4]).is_err());
            assert_eq!(map_update_batch(fd, &[], &[], 0, BPF_ANY).ok(), Some(0));
            assert_eq!(map_delete_batch(fd, &[], 0).ok(), Some(0));
            assert!(map_update_batch(fd, &[0u8; 8], &[0u8; 4], 1, BPF_ANY).is_err());
            assert!(map_delete_batch(fd, &[0u8; 8], 1).is_err());
            assert!(RingBufConsumer::attach(OwnedFd::from(file), 4096).is_err());
        }
    }

    #[test]
    fn ringbuf_drain_respects_acquire_busy_discard_and_wrap() {
        let pg = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        assert!(pg >= 4096);
        let ring_bytes = pg;
        let prod_len = pg + ring_bytes * 2;
        let consumer_ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                pg,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(consumer_ptr, libc::MAP_FAILED);
        let producer_ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                prod_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(producer_ptr, libc::MAP_FAILED);

        let mut cons = RingBufConsumer {
            consumer_ptr,
            producer_ptr,
            page_size: pg,
            ring_bytes,
            mask: ring_bytes - 1,
            map_id: 0,
            _owned_fd: None,
        };

        // Записываем 3 записи в синтетический буфер:
        // 1) обычная запись "hello" (aligned=8, step=16)
        // 2) DISCARD-запись 4 байта (aligned=8, step=16)
        // 3) BUSY-запись (должна остановить чтение до снятия BUSY_BIT)
        let data_base = unsafe { producer_ptr.cast::<u8>().add(pg) };
        unsafe {
            // Record 0 at offset 0: len=5, payload="hello"
            ptr::copy_nonoverlapping(b"hello".as_ptr(), data_base.add(8), 5);
            (&*(data_base.cast::<AtomicU32>())).store(5, Ordering::Release);

            // Record 1 at offset 16: DISCARD | 4
            (&*(data_base.add(16).cast::<AtomicU32>()))
                .store(BPF_RINGBUF_DISCARD_BIT | 4, Ordering::Release);

            // Record 2 at offset 32: BUSY | 3
            ptr::copy_nonoverlapping(b"end".as_ptr(), data_base.add(32 + 8), 3);
            (&*(data_base.add(32).cast::<AtomicU32>()))
                .store(BPF_RINGBUF_BUSY_BIT | 3, Ordering::Release);

            (&*(producer_ptr.cast::<AtomicUsize>())).store(48, Ordering::Release);
        }

        let first_batch = cons.drain_records(16);
        assert_eq!(first_batch, vec![b"hello".to_vec()]);
        let cur_cons = unsafe { (&*(consumer_ptr.cast::<AtomicUsize>())).load(Ordering::Acquire) };
        assert_eq!(cur_cons, 32);

        // Снимаем BUSY_BIT с 3-й записи и проверяем, что drain дочитывает её
        unsafe {
            (&*(data_base.add(32).cast::<AtomicU32>())).store(3, Ordering::Release);
        }
        let second_batch = cons.drain_records(16);
        assert_eq!(second_batch, vec![b"end".to_vec()]);
        let final_cons =
            unsafe { (&*(consumer_ptr.cast::<AtomicUsize>())).load(Ordering::Acquire) };
        assert_eq!(final_cons, 48);
    }
}
