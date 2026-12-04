//! Встроенная локальная самодиагностика (`self-check`) состояния sysctl и базовых инвариантов.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfCheckItem {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfCheckReport {
    pub overall_ok: bool,
    pub checks: Vec<SelfCheckItem>,
}

/// Проверяет фактические значения sysctl в `proc_sys_root` на отсутствие дрейфа от `expected`.
#[must_use]
pub fn run_sysctl_self_check(
    proc_sys_root: &Path,
    expected: &[(String, String)],
) -> SelfCheckReport {
    let mut checks = Vec::with_capacity(expected.len());
    let mut overall_ok = true;

    for (key, want) in expected {
        let p = proc_sys_root.join(key);
        match fs::read_to_string(&p) {
            Ok(actual_raw) => {
                let actual = actual_raw.trim();
                let passed = actual == want;
                if !passed {
                    overall_ok = false;
                }
                checks.push(SelfCheckItem {
                    name: format!("sysctl:{key}"),
                    passed,
                    detail: if passed {
                        format!("ok ({actual})")
                    } else {
                        format!("drift: expected '{want}', actual '{actual}'")
                    },
                });
            }
            Err(e) => {
                overall_ok = false;
                checks.push(SelfCheckItem {
                    name: format!("sysctl:{key}"),
                    passed: false,
                    detail: format!("unreadable ({e})"),
                });
            }
        }
    }

    SelfCheckReport { overall_ok, checks }
}

/// P2 `DIAG-05`: Декодированное событие трассировщика сброса пакетов `pwru` (`kfree_skb_reason`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PwruDropEvent {
    pub tstamp_ns: u64,
    pub location_hex: String,
    pub drop_reason: u32,
}

/// Декодирует 24-байтную запись `PwruDropEventRaw` из eBPF `RingBuf` без `unsafe`.
#[must_use]
pub fn decode_pwru_ringbuf_record(raw: &[u8]) -> Option<PwruDropEvent> {
    if raw.len() < 24 {
        return None;
    }
    let tstamp_ns = u64::from_ne_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);
    let location = u64::from_ne_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ]);
    let drop_reason = u32::from_ne_bytes([raw[16], raw[17], raw[18], raw[19]]);
    Some(PwruDropEvent {
        tstamp_ns,
        location_hex: format!("0x{location:016x}"),
        drop_reason,
    })
}

/// P2 `IFACE-05`: Проверка self-check, что `br_netfilter` отключён (`bridge-nf-call-* == 0`).
#[must_use]
pub fn check_bridge_netfilter_disabled(proc_sys_root: &Path) -> SelfCheckItem {
    for rel in [
        "net/bridge/bridge-nf-call-iptables",
        "net/bridge/bridge-nf-call-ip6tables",
        "net/bridge/bridge-nf-call-arptables",
    ] {
        let p = proc_sys_root.join(rel);
        if let Ok(raw) = fs::read_to_string(&p)
            && raw.trim() != "0"
        {
            return SelfCheckItem {
                name: "bridge:br_netfilter_disabled".to_owned(),
                passed: false,
                detail: format!(
                    "{rel} = '{}' (must be 0 for IFACE-05 isolation)",
                    raw.trim()
                ),
            };
        }
    }
    SelfCheckItem {
        name: "bridge:br_netfilter_disabled".to_owned(),
        passed: true,
        detail: "ok (br_netfilter disabled or not loaded)".to_owned(),
    }
}
