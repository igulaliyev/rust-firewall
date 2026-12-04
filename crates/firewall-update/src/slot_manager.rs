//! Оркестратор A/B слотов (`systemd-sysupdate` логика переключения, краш-консистентный `fsync`
//! и управление boot-counting файлами `systemd-boot` для автоотката `boot-complete`).

use std::fs::{self, OpenOptions};
use std::io::{Error, ErrorKind, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use aws_lc_rs::digest;
use firewall_config::SystemSlot;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;

pub const MAX_PENDING_BOOT_ATTEMPTS: u32 = 3;

/// Проверяет строго безопасный идентификатор версии слота (исключает path traversal и инъекцию cmdline в `.conf`).
pub fn validate_slot_version(version: &str) -> Result<(), Error> {
    if version.is_empty()
        || version.len() > 64
        || version.starts_with('-')
        || version.starts_with('.')
        || version.contains("..")
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            format!("небезопасный формат версии A/B слота: '{version}'"),
        ));
    }
    Ok(())
}

fn compute_slot_state_sha256_hex(st: &BootSlotState) -> String {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(b"FW-AB-SLOT-STATE-V1:");
    ctx.update(st.active_slot.dir_name().as_bytes());
    ctx.update(b":");
    ctx.update(st.fallback_slot.dir_name().as_bytes());
    ctx.update(b":");
    ctx.update(&[u8::from(st.pending_upgrade)]);
    ctx.update(&st.tries_remaining.to_be_bytes());
    ctx.update(b":");
    ctx.update(st.active_version.as_bytes());
    ctx.update(b":");
    ctx.update(st.fallback_version.as_bytes());
    hex::encode(ctx.finish().as_ref())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootSlotState {
    pub active_slot: SystemSlot,
    pub fallback_slot: SystemSlot,
    pub pending_upgrade: bool,
    pub tries_remaining: u32,
    pub active_version: String,
    pub fallback_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_sha256_hex: Option<String>,
}

impl Default for BootSlotState {
    fn default() -> Self {
        let mut st = Self {
            active_slot: SystemSlot::SlotA,
            fallback_slot: SystemSlot::SlotB,
            pending_upgrade: false,
            tries_remaining: MAX_PENDING_BOOT_ATTEMPTS,
            active_version: "0.1.0-p0".to_owned(),
            fallback_version: "0.1.0-p0".to_owned(),
            state_sha256_hex: None,
        };
        st.state_sha256_hex = Some(compute_slot_state_sha256_hex(&st));
        st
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
    esp_loader_dir: Option<PathBuf>,
}

impl SlotManager {
    #[must_use]
    pub fn new(state_dir: impl AsRef<Path>) -> Self {
        Self {
            state_path: state_dir.as_ref().join("ab_slot_state.json"),
            esp_loader_dir: None,
        }
    }

    /// Создаёт `SlotManager` с привязкой к каталогу записей `systemd-boot` (например, `/efi/loader/entries`).
    #[must_use]
    pub fn with_esp_loader_dir(
        state_dir: impl AsRef<Path>,
        esp_loader_dir: impl AsRef<Path>,
    ) -> Self {
        Self {
            state_path: state_dir.as_ref().join("ab_slot_state.json"),
            esp_loader_dir: Some(esp_loader_dir.as_ref().to_path_buf()),
        }
    }

    pub fn load(&self) -> Result<BootSlotState, Error> {
        match fs::symlink_metadata(&self.state_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(Error::new(
                        ErrorKind::PermissionDenied,
                        "ab_slot_state.json не может быть симлинком",
                    ));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(BootSlotState::default()),
            Err(e) => return Err(e),
        }
        let raw = fs::read(&self.state_path)?;
        let st: BootSlotState =
            serde_json::from_slice(&raw).map_err(|e| Error::new(ErrorKind::InvalidData, e))?;
        validate_slot_version(&st.active_version)?;
        validate_slot_version(&st.fallback_version)?;
        if let Some(expected_hash) = &st.state_sha256_hex {
            let actual_hash = compute_slot_state_sha256_hex(&st);
            if !bool::from(actual_hash.as_bytes().ct_eq(expected_hash.as_bytes())) {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "нарушена контрольная сумма state_sha256_hex в ab_slot_state.json",
                ));
            }
        }
        Ok(st)
    }

    pub fn save(&self, st: &BootSlotState) -> Result<(), Error> {
        validate_slot_version(&st.active_version)?;
        validate_slot_version(&st.fallback_version)?;
        let mut to_save = st.clone();
        to_save.state_sha256_hex = Some(compute_slot_state_sha256_hex(&to_save));
        let parent = self
            .state_path
            .parent()
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "missing parent dir"))?;
        fs::create_dir_all(parent)?;

        let tmp = self.state_path.with_extension("json.tmp");
        for p in [&tmp, &self.state_path] {
            if let Ok(meta) = fs::symlink_metadata(p)
                && meta.file_type().is_symlink()
            {
                return Err(Error::new(
                    ErrorKind::PermissionDenied,
                    "запрещена запись поверх симлинка ab_slot_state",
                ));
            }
        }

        let data = serde_json::to_vec_pretty(&to_save)
            .map_err(|e| Error::new(ErrorKind::InvalidData, e))?;
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(&data)?;
        f.sync_all()?;
        drop(f);

        fs::rename(&tmp, &self.state_path)?;
        let dir_fd = fs::File::open(parent)?;
        dir_fd.sync_all()?;
        Ok(())
    }

    /// Переключает следующий слот как активный с 3 попытками загрузки (`pending_upgrade = true`).
    /// Запрещает повторный `stage_next_slot`, пока предыдущее обновление не подтверждено (`pending_upgrade == true`),
    /// чтобы не затереть рабочий fallback-слот.
    pub fn stage_next_slot(&self, new_version: &str) -> Result<BootSlotState, Error> {
        let cur = self.load()?;
        if cur.pending_upgrade {
            return Err(Error::new(
                ErrorKind::AlreadyExists,
                "предыдущее A/B обновление ещё не подтверждено (pending_upgrade = true): отказ во избежание затирания fallback-слота",
            ));
        }
        validate_slot_version(new_version)?;
        let new_ver = semver::Version::parse(new_version).map_err(|e| {
            Error::new(
                ErrorKind::InvalidInput,
                format!("некорректная SemVer версия '{new_version}': {e}"),
            )
        })?;
        if !new_ver.build.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "SemVer build-метаданные (+{}) запрещены в stage_next_slot",
                    new_ver.build
                ),
            ));
        }
        let cur_ver = semver::Version::parse(&cur.active_version).map_err(|e| {
            Error::new(
                ErrorKind::InvalidData,
                format!(
                    "некорректная активная SemVer версия '{}': {e}",
                    cur.active_version
                ),
            )
        })?;
        if new_ver < cur_ver {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!("обнаружен даунгрейд A/B слота: {new_ver} < {cur_ver}"),
            ));
        }

        let mut next = BootSlotState {
            active_slot: cur.fallback_slot,
            fallback_slot: cur.active_slot,
            pending_upgrade: true,
            tries_remaining: MAX_PENDING_BOOT_ATTEMPTS,
            active_version: new_version.to_owned(),
            fallback_version: cur.active_version,
            state_sha256_hex: None,
        };
        next.state_sha256_hex = Some(compute_slot_state_sha256_hex(&next));
        self.save(&next)?;
        self.sync_boot_counting_entry(
            next.active_slot,
            &next.active_version,
            Some(next.tries_remaining),
        )?;
        Ok(next)
    }

    /// Проверяет состояние при старте или по итогам health-check (`boot-complete`).
    pub fn evaluate_boot_attempt(&self, system_healthy: bool) -> Result<BootHealthAction, Error> {
        let mut st = self.load()?;
        if !st.pending_upgrade {
            return Ok(BootHealthAction::HealthyConfirmed);
        }
        if system_healthy {
            let slot = st.active_slot;
            let ver = st.active_version.clone();
            st.pending_upgrade = false;
            st.tries_remaining = MAX_PENDING_BOOT_ATTEMPTS;
            self.save(&st)?;
            // Убираем суффикс +tries в systemd-boot -> слот признан здоровым (boot-complete).
            self.sync_boot_counting_entry(slot, &ver, None)?;
            return Ok(BootHealthAction::HealthyConfirmed);
        }
        if st.tries_remaining <= 1 {
            let failed_slot = st.active_slot;
            let failed_ver = st.active_version.clone();
            let target_fb = st.fallback_slot;
            let mut rolled = BootSlotState {
                active_slot: target_fb,
                fallback_slot: failed_slot,
                pending_upgrade: false,
                tries_remaining: MAX_PENDING_BOOT_ATTEMPTS,
                active_version: st.fallback_version,
                fallback_version: failed_ver.clone(),
                state_sha256_hex: None,
            };
            rolled.state_sha256_hex = Some(compute_slot_state_sha256_hex(&rolled));
            self.save(&rolled)?;
            self.remove_slot_boot_entries(failed_slot, &failed_ver)?;
            return Ok(BootHealthAction::RollbackToFallback(target_fb));
        }
        st.tries_remaining -= 1;
        self.save(&st)?;
        self.sync_boot_counting_entry(
            st.active_slot,
            &st.active_version,
            Some(st.tries_remaining),
        )?;
        Ok(BootHealthAction::WaitForHealthCheck)
    }

    fn sync_boot_counting_entry(
        &self,
        slot: SystemSlot,
        version: &str,
        tries_left: Option<u32>,
    ) -> Result<(), Error> {
        validate_slot_version(version)?;
        let Some(loader_dir) = &self.esp_loader_dir else {
            return Ok(());
        };
        fs::create_dir_all(loader_dir)?;

        let slot_name = slot.dir_name();
        let slot_param = match slot {
            SystemSlot::SlotA => "a",
            SystemSlot::SlotB => "b",
        };
        let target_file_name = match tries_left {
            Some(tries) => format!("firewall-{slot_name}-{version}+{tries}.conf"),
            None => format!("firewall-{slot_name}-{version}.conf"),
        };
        let target_path = loader_dir.join(&target_file_name);
        let tmp_path = loader_dir.join(".firewall-entry.tmp");
        for p in [&tmp_path, &target_path] {
            if let Ok(meta) = fs::symlink_metadata(p)
                && meta.file_type().is_symlink()
            {
                return Err(Error::new(
                    ErrorKind::PermissionDenied,
                    format!(
                        "запрещена запись поверх симлинка boot entry: {}",
                        p.display()
                    ),
                ));
            }
        }

        let content = format!(
            "title Rust Firewall ({slot_name} {version})\nefi /EFI/Linux/firewall-{slot_name}-{version}.efi\noptions fw.slot={slot_param}\n"
        );
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        drop(f);

        // Краш-безопасный порядок: сначала атомарно публикуем новую запись, затем удаляем устаревшие!
        fs::rename(&tmp_path, &target_path)?;

        let slot_prefix = format!("firewall-{slot_name}-");
        for entry in fs::read_dir(loader_dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(s) = name.to_str()
                && s != target_file_name
                && s.starts_with(&slot_prefix)
                && s.ends_with(".conf")
            {
                let _ = fs::remove_file(entry.path());
            }
        }
        let dir_fd = fs::File::open(loader_dir)?;
        dir_fd.sync_all()?;
        Ok(())
    }

    fn remove_slot_boot_entries(&self, slot: SystemSlot, version: &str) -> Result<(), Error> {
        let Some(loader_dir) = &self.esp_loader_dir else {
            return Ok(());
        };
        if !loader_dir.exists() {
            return Ok(());
        }
        let prefix = format!("firewall-{}-{version}", slot.dir_name());
        for entry in fs::read_dir(loader_dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(s) = name.to_str()
                && s.starts_with(&prefix)
                && s.ends_with(".conf")
            {
                let _ = fs::remove_file(entry.path());
            }
        }
        Ok(())
    }
}
