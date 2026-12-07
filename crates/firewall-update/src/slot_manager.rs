//! Оркестратор A/B слотов (`systemd-sysupdate` логика переключения, краш-консистентный `fsync`
//! и управление boot-counting файлами `systemd-boot` для автоотката `boot-complete`).

use std::fs::{self, OpenOptions};
use std::io::{Error, ErrorKind, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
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
            .mode(0o644)
            .open(&tmp)?;
        f.set_permissions(fs::Permissions::from_mode(0o644))?;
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
        // Сначала проверяем наличие подписанного Type #2 UKI и переименовываем его (+tries) + loader.conf,
        // и только затем фиксируем ab_slot_state.json (при отсутствии UKI состояние остаётся неизменным!).
        self.sync_boot_counting_uki(
            next.active_slot,
            &next.active_version,
            Some(next.tries_remaining),
            true,
        )?;
        self.save(&next)?;
        Ok(next)
    }

    /// Устанавливает подписанный Type #2 UKI-образ (`PE/COFF` `MZ...`) в `<esp>/EFI/Linux/`
    /// без симлинков и с полным `fsync` файла и каталога.
    pub fn install_signed_uki(
        &self,
        slot: SystemSlot,
        version: &str,
        signed_uki_bytes: &[u8],
    ) -> Result<PathBuf, Error> {
        validate_slot_version(version)?;
        if signed_uki_bytes.len() < 64 || &signed_uki_bytes[..2] != b"MZ" {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "подписанный UKI-образ обязан иметь валидный заголовок PE/COFF (MZ, >= 64 байт)",
            ));
        }
        let esp_root = self.resolve_esp_root().ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidInput,
                "каталог ESP не настроен для установки подписанного UKI",
            )
        })?;
        let uki_dir = esp_root.join("EFI").join("Linux");
        fs::create_dir_all(&uki_dir)?;

        let slot_name = slot.dir_name();
        let target = uki_dir.join(format!("firewall-{slot_name}-{version}.efi"));
        let tmp = uki_dir.join(format!(".firewall-{slot_name}-{version}.efi.tmp"));
        for p in [&tmp, &target] {
            if let Ok(meta) = fs::symlink_metadata(p)
                && meta.file_type().is_symlink()
            {
                return Err(Error::new(
                    ErrorKind::PermissionDenied,
                    format!("запрещена запись UKI поверх симлинка {}", p.display()),
                ));
            }
        }
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(signed_uki_bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &target)?;
        let dir_fd = fs::File::open(&uki_dir)?;
        dir_fd.sync_all()?;
        Ok(target)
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
            // Убираем суффикс +tries в имени Type #2 UKI `.efi` -> слот признан здоровым (boot-complete).
            self.sync_boot_counting_uki(slot, &ver, None, true)?;
            return Ok(BootHealthAction::HealthyConfirmed);
        }
        if st.tries_remaining <= 1 {
            let failed_slot = st.active_slot;
            let failed_ver = st.active_version.clone();
            let target_fb = st.fallback_slot;
            let fb_ver = st.fallback_version.clone();
            let mut rolled = BootSlotState {
                active_slot: target_fb,
                fallback_slot: failed_slot,
                pending_upgrade: false,
                tries_remaining: MAX_PENDING_BOOT_ATTEMPTS,
                active_version: fb_ver.clone(),
                fallback_version: failed_ver.clone(),
                state_sha256_hex: None,
            };
            rolled.state_sha256_hex = Some(compute_slot_state_sha256_hex(&rolled));
            self.save(&rolled)?;
            self.remove_slot_uki_entries(failed_slot, &failed_ver)?;
            self.write_loader_conf_default(target_fb, &fb_ver)?;
            return Ok(BootHealthAction::RollbackToFallback(target_fb));
        }
        st.tries_remaining -= 1;
        self.save(&st)?;
        self.sync_boot_counting_uki(
            st.active_slot,
            &st.active_version,
            Some(st.tries_remaining),
            false,
        )?;
        Ok(BootHealthAction::WaitForHealthCheck)
    }

    /// Немедленно отменяет/откатывает неподтверждённое A/B обновление (`pending_upgrade == true`),
    /// возвращая предыдущий рабочий fallback-слот и удаляя `+tries` UKI-записи.
    pub fn rollback_pending_upgrade(&self) -> Result<BootSlotState, Error> {
        let cur = self.load()?;
        if !cur.pending_upgrade {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "нет неподтверждённого A/B обновления для отката (pending_upgrade = false)",
            ));
        }
        let failed_slot = cur.active_slot;
        let failed_ver = cur.active_version.clone();
        let target_fb = cur.fallback_slot;
        let fb_ver = cur.fallback_version.clone();
        let mut rolled = BootSlotState {
            active_slot: target_fb,
            fallback_slot: failed_slot,
            pending_upgrade: false,
            tries_remaining: MAX_PENDING_BOOT_ATTEMPTS,
            active_version: fb_ver.clone(),
            fallback_version: failed_ver.clone(),
            state_sha256_hex: None,
        };
        rolled.state_sha256_hex = Some(compute_slot_state_sha256_hex(&rolled));
        self.save(&rolled)?;
        self.remove_slot_uki_entries(failed_slot, &failed_ver)?;
        self.write_loader_conf_default(target_fb, &fb_ver)?;
        Ok(rolled)
    }

    /// Возвращает список установленных не-симлинк `.efi` UKI-образов в `<esp>/EFI/Linux/`.
    #[must_use]
    pub fn list_installed_uki_artifacts(&self) -> Vec<(String, u64)> {
        let Some(esp_root) = self.resolve_esp_root() else {
            return Vec::new();
        };
        let uki_dir = esp_root.join("EFI").join("Linux");
        let Ok(entries) = fs::read_dir(&uki_dir) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                continue;
            }
            if let Some(name) = entry.file_name().to_str()
                && name.ends_with(".efi")
                && !name.starts_with('.')
            {
                out.push((name.to_owned(), meta.len()));
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    fn resolve_esp_root(&self) -> Option<PathBuf> {
        let raw = self.esp_loader_dir.as_ref()?;
        // Поддерживаем как новый путь ESP-корня `/efi`, так и старый `/efi/loader/entries`
        if raw.file_name().and_then(|n| n.to_str()) == Some("entries")
            && raw
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                == Some("loader")
            && let Some(root) = raw.parent().and_then(Path::parent)
        {
            return Some(root.to_path_buf());
        }
        Some(raw.clone())
    }

    /// Управляет исключительно Type #2 UKI `.efi` файлами в `<esp>/EFI/Linux/` через атомарный `rename`
    /// (0 изменений подписанного PE-образа и 0 неподписанных Type #1 `.conf` записей с `options`).
    fn sync_boot_counting_uki(
        &self,
        slot: SystemSlot,
        version: &str,
        tries_left: Option<u32>,
        update_loader_default: bool,
    ) -> Result<(), Error> {
        validate_slot_version(version)?;
        let Some(esp_root) = self.resolve_esp_root() else {
            return Ok(());
        };
        let uki_dir = esp_root.join("EFI").join("Linux");
        if !uki_dir.exists() {
            return Err(Error::new(
                ErrorKind::NotFound,
                format!(
                    "отсутствует каталог подписанных Type #2 UKI {}",
                    uki_dir.display()
                ),
            ));
        }

        let slot_name = slot.dir_name();
        let ver_prefix = format!("firewall-{slot_name}-{version}");
        let target_file_name = match tries_left {
            Some(tries) => format!("{ver_prefix}+{tries}.efi"),
            None => format!("{ver_prefix}.efi"),
        };
        let target_path = uki_dir.join(&target_file_name);

        // Находим текущий подписанный UKI данной версии (либо `.efi`, либо `+<tries>.efi`)
        let mut current_source: Option<PathBuf> = None;
        for entry in fs::read_dir(&uki_dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(s) = name.to_str()
                && s.ends_with(".efi")
                && (s == format!("{ver_prefix}.efi") || s.starts_with(&format!("{ver_prefix}+")))
            {
                let p = entry.path();
                if let Ok(meta) = fs::symlink_metadata(&p)
                    && meta.file_type().is_symlink()
                {
                    return Err(Error::new(
                        ErrorKind::PermissionDenied,
                        format!("запрещён симлинк UKI в ESP: {}", p.display()),
                    ));
                }
                current_source = Some(p);
                break;
            }
        }
        let source_path = current_source.ok_or_else(|| {
            Error::new(
                ErrorKind::NotFound,
                format!(
                    "подписанный UKI-файл {ver_prefix}*.efi не установлен в {} (вызовите install_signed_uki)",
                    uki_dir.display()
                ),
            )
        })?;

        if source_path != target_path {
            if let Ok(meta) = fs::symlink_metadata(&target_path)
                && meta.file_type().is_symlink()
            {
                return Err(Error::new(
                    ErrorKind::PermissionDenied,
                    format!("запрещён rename поверх симлинка {}", target_path.display()),
                ));
            }
            fs::rename(&source_path, &target_path)?;
        }

        // При подтверждении здоровья (`tries_left == None`) подчищаем старые версии того же слота
        if tries_left.is_none() {
            let slot_prefix = format!("firewall-{slot_name}-");
            for entry in fs::read_dir(&uki_dir)? {
                let entry = entry?;
                let name = entry.file_name();
                if let Some(s) = name.to_str()
                    && s != target_file_name
                    && s.starts_with(&slot_prefix)
                    && s.ends_with(".efi")
                {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }

        let dir_fd = fs::File::open(&uki_dir)?;
        dir_fd.sync_all()?;

        if update_loader_default {
            self.write_loader_conf_default(slot, version)?;
        }
        Ok(())
    }

    fn write_loader_conf_default(&self, slot: SystemSlot, version: &str) -> Result<(), Error> {
        validate_slot_version(version)?;
        let Some(esp_root) = self.resolve_esp_root() else {
            return Ok(());
        };
        let loader_dir = esp_root.join("loader");
        fs::create_dir_all(&loader_dir)?;

        let loader_conf = loader_dir.join("loader.conf");
        let tmp_conf = loader_dir.join(".loader.conf.tmp");
        for p in [&tmp_conf, &loader_conf] {
            if let Ok(meta) = fs::symlink_metadata(p)
                && meta.file_type().is_symlink()
            {
                return Err(Error::new(
                    ErrorKind::PermissionDenied,
                    format!("запрещена запись поверх симлинка {}", p.display()),
                ));
            }
        }
        let slot_name = slot.dir_name();
        let content = format!("default firewall-{slot_name}-{version}*\ntimeout 0\neditor no\n");
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_conf)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp_conf, &loader_conf)?;
        let dir_fd = fs::File::open(&loader_dir)?;
        dir_fd.sync_all()?;
        Ok(())
    }

    fn remove_slot_uki_entries(&self, slot: SystemSlot, version: &str) -> Result<(), Error> {
        let Some(esp_root) = self.resolve_esp_root() else {
            return Ok(());
        };
        let uki_dir = esp_root.join("EFI").join("Linux");
        if !uki_dir.exists() {
            return Ok(());
        }
        let prefix = format!("firewall-{}-{version}", slot.dir_name());
        for entry in fs::read_dir(&uki_dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(s) = name.to_str()
                && s.ends_with(".efi")
                && (s == format!("{prefix}.efi") || s.starts_with(&format!("{prefix}+")))
            {
                let _ = fs::remove_file(entry.path());
            }
        }
        let dir_fd = fs::File::open(&uki_dir)?;
        dir_fd.sync_all()?;
        Ok(())
    }
}
