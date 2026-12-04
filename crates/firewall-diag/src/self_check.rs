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
