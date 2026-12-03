//! Оркестратор A/B слотов (`systemd-sysupdate` логика переключения и автооткат `boot-complete`).

use std::fs;
use std::path::{Path, PathBuf};

use firewall_config::SystemSlot;
use serde::{Deserialize, Serialize};

pub const MAX_PENDING_BOOT_ATTEMPTS: u32 = 3;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootSlotState {
    pub active_slot: SystemSlot,
    pub fallback_slot: SystemSlot,
    pub pending_upgrade: bool,
    pub tries_remaining: u32,
    pub active_version: String,
    pub fallback_version: String,
}

impl Default for BootSlotState {
    fn default() -> Self {
        Self {
            active_slot: SystemSlot::SlotA,
            fallback_slot: SystemSlot::SlotB,
            pending_upgrade: false,
            tries_remaining: MAX_PENDING_BOOT_ATTEMPTS,
            active_version: "0.1.0-p0".to_owned(),
            fallback_version: "0.1.0-p0".to_owned(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootHealthAction {
    HealthyConfirmed,
    WaitForHealthCheck,
    RollbackToFallback(SystemSlot),
}

pub struct SlotManager {
    state_path: PathBuf,
}

impl SlotManager {
    #[must_use]
    pub fn new(state_dir: impl AsRef<Path>) -> Self {
        Self {
            state_path: state_dir.as_ref().join("ab_slot_state.json"),
        }
    }

    pub fn load(&self) -> Result<BootSlotState, std::io::Error> {
        if !self.state_path.exists() {
            return Ok(BootSlotState::default());
        }
        let raw = fs::read(&self.state_path)?;
        serde_json::from_slice(&raw)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }

    pub fn save(&self, st: &BootSlotState) -> Result<(), std::io::Error> {
        if let Some(p) = self.state_path.parent() {
            fs::create_dir_all(p)?;
        }
        let data = serde_json::to_vec_pretty(st)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let tmp = self.state_path.with_extension("json.tmp");
        fs::write(&tmp, &data)?;
        fs::rename(&tmp, &self.state_path)
    }

    /// Переключает следующий слот как активный с 3 попытками загрузки (`pending_upgrade = true`).
    pub fn stage_next_slot(&self, new_version: &str) -> Result<BootSlotState, std::io::Error> {
        let cur = self.load()?;
        let next = BootSlotState {
            active_slot: cur.fallback_slot,
            fallback_slot: cur.active_slot,
            pending_upgrade: true,
            tries_remaining: MAX_PENDING_BOOT_ATTEMPTS,
            active_version: new_version.to_owned(),
            fallback_version: cur.active_version,
        };
        self.save(&next)?;
        Ok(next)
    }

    /// Проверяет состояние при старте или по итогам health-check (`boot-complete`).
    pub fn evaluate_boot_attempt(
        &self,
        system_healthy: bool,
    ) -> Result<BootHealthAction, std::io::Error> {
        let mut st = self.load()?;
        if !st.pending_upgrade {
            return Ok(BootHealthAction::HealthyConfirmed);
        }
        if system_healthy {
            st.pending_upgrade = false;
            st.tries_remaining = MAX_PENDING_BOOT_ATTEMPTS;
            self.save(&st)?;
            return Ok(BootHealthAction::HealthyConfirmed);
        }
        if st.tries_remaining <= 1 {
            let target_fb = st.fallback_slot;
            let rolled = BootSlotState {
                active_slot: target_fb,
                fallback_slot: st.active_slot,
                pending_upgrade: false,
                tries_remaining: MAX_PENDING_BOOT_ATTEMPTS,
                active_version: st.fallback_version,
                fallback_version: st.active_version,
            };
            self.save(&rolled)?;
            return Ok(BootHealthAction::RollbackToFallback(target_fb));
        }
        st.tries_remaining -= 1;
        self.save(&st)?;
        Ok(BootHealthAction::WaitForHealthCheck)
    }
}
