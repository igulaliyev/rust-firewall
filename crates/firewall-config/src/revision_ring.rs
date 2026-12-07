//! Пер-слотовое атомарное файловое кольцо подписанных ревизий (`slot-a` / `slot-b`, `Zero-SQLite`).
//!
//! Обеспечивает:
//! - хранение до 40 подтверждённых ревизий + `Golden` + `LKG-1..LKG-4`;
//! - проверку гибридной подписи `Ed25519 + ML-DSA-65` над JCS до парсинга конфигурации, индекса и барьера;
//! - подписанный маркер `pending_commit.json` для `Barrier-First Saga` (`commit-confirm` переживает ребут);
//! - устойчивое восстановление при холодном старте (`max_recovery_attempts = 5`, fallback-сканирование
//!   при повреждённом индексе/барьере, раздельная проверка `min_revision_epoch` / `min_revocation_epoch`
//!   и переход в `SafeRecoveryLockdown` при исчерпании кандидатов).

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use firewall_crypto::{
    DOMAIN_PENDING_BARRIER_V1, DOMAIN_REVISION_V1, DOMAIN_SLOT_INDEX_V1, HybridKeyPair,
    HybridPublicKey, SignedJcsEnvelope, verify_envelope_bytes,
};
use serde::{Deserialize, Serialize};

use crate::error::ConfigError;
use crate::revocation_overlay::{
    RevocationOverlayV1, atomic_write_and_sync, load_overlay_verified,
};
use crate::schema::FirewallConfig;
use crate::yaml_guard::parse_strict_json;

/// Максимальное число подтверждённых ревизий в кольце одного слота.
pub const MAX_RING_REVISIONS: usize = 40;
/// Максимальное число кандидатов LKG (4 LKG + 1 Golden = 5 попыток восстановления).
pub const MAX_LKG_CANDIDATES: usize = 4;
/// Жёсткий порог попыток восстановления при холодном старте (`BCK-03`).
pub const MAX_RECOVERY_ATTEMPTS: usize = 5;

/// Активный системный слот неизменяемого A/B образа.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SystemSlot {
    SlotA,
    SlotB,
}

impl SystemSlot {
    #[must_use]
    pub const fn dir_name(self) -> &'static str {
        match self {
            Self::SlotA => "slot-a",
            Self::SlotB => "slot-b",
        }
    }
}

/// Заголовок подписанной ревизии в файле кольца.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevisionHeader {
    pub rev_id: u64,
    pub security_epoch: u64,
    pub schema_version: u32,
    pub slot: SystemSlot,
    pub author: String,
    pub reason: String,
    pub created_at_utc: String,
}

/// Состояние незавершённого `commit-confirm` до перезагрузки или подтверждения (`Barrier-First Saga`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingCommitBarrier {
    pub pending_commit_id: String,
    pub candidate_rev_id: u64,
    pub previous_confirmed_rev_id: u64,
    pub expires_at_unix_sec: u64,
    #[serde(default)]
    pub security_epoch: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SlotIndexHeader {
    schema_version: u32,
    slot: SystemSlot,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingBarrierHeader {
    schema_version: u32,
    slot: SystemSlot,
}

/// Метаданные индекса активного слота.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotIndex {
    pub active_rev_id: Option<u64>,
    pub golden_rev_id: Option<u64>,
    /// Отсортированный список от самого свежего к самому старому (`<= 4` LKG).
    pub lkg_rev_ids: Vec<u64>,
    pub history_rev_ids: Vec<u64>,
    #[serde(default)]
    pub security_epoch: u64,
}

/// Итог процедуры холодного восстановления при старте ОС (`Boot Fail-Closed Lockdown`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootRecoveryOutcome {
    pub loaded_rev_id: u64,
    pub config: FirewallConfig,
    pub revocation_overlay: RevocationOverlayV1,
    pub rolled_back_from_pending_commit: bool,
    pub recovery_attempts_used: usize,
    pub source_label: String,
}

/// Управление пер-слотовым файловым кольцом ревизий и межслотовым оверлеем отзыва.
pub struct RevisionStore {
    base_dir: PathBuf,
    slot: SystemSlot,
}

impl RevisionStore {
    #[must_use]
    pub fn new(base_dir: impl Into<PathBuf>, slot: SystemSlot) -> Self {
        Self {
            base_dir: base_dir.into(),
            slot,
        }
    }

    #[must_use]
    pub fn slot(&self) -> SystemSlot {
        self.slot
    }

    #[must_use]
    pub fn slot_dir(&self) -> PathBuf {
        self.base_dir.join("revisions").join(self.slot.dir_name())
    }

    #[must_use]
    pub fn revocations_dir(&self) -> PathBuf {
        self.base_dir.join("revocations")
    }

    fn rev_file_path(&self, rev_id: u64) -> PathBuf {
        self.slot_dir().join(format!("rev-{rev_id:08}.json"))
    }

    fn staged_file_path(&self, rev_id: u64) -> PathBuf {
        self.slot_dir().join(format!("staged-{rev_id:08}.json"))
    }

    fn cleanup_staged_files(&self) {
        let Ok(entries) = fs::read_dir(self.slot_dir()) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            if let Some(s) = name.to_str()
                && s.starts_with("staged-")
                && s.ends_with(".json")
            {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    fn write_revision_envelope_at(
        &self,
        signer: &HybridKeyPair,
        header: &RevisionHeader,
        config: &FirewallConfig,
        tmp: &Path,
        target: &Path,
    ) -> Result<(), ConfigError> {
        self.ensure_dirs()?;
        if header.slot != self.slot {
            return Err(ConfigError::ParseFailed(
                "заголовок ревизии не соответствует целевому слоту".to_owned(),
            ));
        }
        let envelope: SignedJcsEnvelope = signer.sign_jcs(DOMAIN_REVISION_V1, header, config)?;
        let bytes = serde_json::to_vec_pretty(&envelope)
            .map_err(|e| ConfigError::ParseFailed(format!("serialize rev envelope: {e}")))?;
        let slot_dir = self.slot_dir();
        atomic_write_and_sync(tmp, target, &slot_dir, &bytes)
    }

    fn index_path(&self) -> PathBuf {
        self.slot_dir().join("index.json")
    }

    fn pending_barrier_path(&self) -> PathBuf {
        self.slot_dir().join("pending_commit.json")
    }

    /// Инициализирует директории слота.
    pub fn ensure_dirs(&self) -> Result<(), ConfigError> {
        fs::create_dir_all(self.slot_dir())
            .map_err(|e| ConfigError::StorageIo(format!("mkdir slot: {e}")))?;
        fs::create_dir_all(self.revocations_dir())
            .map_err(|e| ConfigError::StorageIo(format!("mkdir revocations: {e}")))?;
        Ok(())
    }

    /// Читает и криптографически проверяет подписанный индекс слота (`DOMAIN_SLOT_INDEX_V1`).
    pub fn load_index_verified(&self, pubkey: &HybridPublicKey) -> Result<SlotIndex, ConfigError> {
        let p = self.index_path();
        let raw = match read_regular_file_no_symlink(&p) {
            Ok(bytes) => bytes,
            Err(ConfigError::StorageIo(msg)) if msg.contains("NotFound") => {
                return Ok(SlotIndex::default());
            }
            Err(err) => return Err(err),
        };
        let verified = verify_envelope_bytes(&raw, DOMAIN_SLOT_INDEX_V1, pubkey)?;
        let hdr: SlotIndexHeader = serde_json::from_slice(&verified.header_jcs)
            .map_err(|e| ConfigError::ParseFailed(format!("slot index header: {e}")))?;
        if hdr.schema_version != 1 || hdr.slot != self.slot {
            return Err(ConfigError::ParseFailed(
                "несоответствие слота или версии в index.json".to_owned(),
            ));
        }
        serde_json::from_slice(&verified.payload_jcs)
            .map_err(|e| ConfigError::ParseFailed(format!("slot index payload: {e}")))
    }

    /// Подписывает и атомарно сохраняет индекс слота (`DOMAIN_SLOT_INDEX_V1`).
    pub fn save_index(&self, signer: &HybridKeyPair, index: &SlotIndex) -> Result<(), ConfigError> {
        let dir = self.slot_dir();
        let hdr = SlotIndexHeader {
            schema_version: 1,
            slot: self.slot,
        };
        let env = signer.sign_jcs(DOMAIN_SLOT_INDEX_V1, &hdr, index)?;
        let bytes = serde_json::to_vec_pretty(&env)
            .map_err(|e| ConfigError::ParseFailed(format!("serialize slot index: {e}")))?;
        atomic_write_and_sync(
            &dir.join(".index.json.tmp"),
            &self.index_path(),
            &dir,
            &bytes,
        )
    }

    /// Подписывает и атомарно записывает файл ревизии-кандидата в изолированный `staged-*.json`
    /// без обновления `index.json` и без загрязнения кольца подтверждённых `rev-*.json`.
    pub fn stage_candidate_revision(
        &self,
        signer: &HybridKeyPair,
        header: &RevisionHeader,
        config: &FirewallConfig,
    ) -> Result<PathBuf, ConfigError> {
        let slot_dir = self.slot_dir();
        let target = self.staged_file_path(header.rev_id);
        let tmp = slot_dir.join(format!(".staged-{:08}.json.tmp", header.rev_id));
        self.write_revision_envelope_at(signer, header, config, &tmp, &target)?;
        Ok(target)
    }

    /// Подписывает и атомарно записывает подтверждённую ревизию в кольцо слота (поддерживая лимит 40 + 4 LKG + Golden).
    pub fn commit_revision(
        &self,
        signer: &HybridKeyPair,
        header: &RevisionHeader,
        config: &FirewallConfig,
        mark_as_golden: bool,
    ) -> Result<PathBuf, ConfigError> {
        let slot_dir = self.slot_dir();
        let target = self.rev_file_path(header.rev_id);
        let tmp = slot_dir.join(format!(".rev-{:08}.json.tmp", header.rev_id));
        self.write_revision_envelope_at(signer, header, config, &tmp, &target)?;

        let pubkey = signer.public_key();
        let mut index = self.load_index_verified(&pubkey).unwrap_or_default();
        if let Some(prev_active) = index.active_rev_id
            && prev_active != header.rev_id
        {
            index.lkg_rev_ids.retain(|&id| id != prev_active);
            index.lkg_rev_ids.insert(0, prev_active);
            index.lkg_rev_ids.truncate(MAX_LKG_CANDIDATES);
        }

        index.active_rev_id = Some(header.rev_id);
        index.security_epoch = index.security_epoch.max(header.security_epoch);
        if mark_as_golden || index.golden_rev_id.is_none() {
            index.golden_rev_id = Some(header.rev_id);
        }
        index.history_rev_ids.retain(|&id| id != header.rev_id);
        index.history_rev_ids.insert(0, header.rev_id);

        // Вытесняем старые файлы за пределами 40, если они не являются Golden или LKG-1..4.
        while index.history_rev_ids.len() > MAX_RING_REVISIONS {
            if let Some(evicted) = index.history_rev_ids.pop() {
                let protected = index.golden_rev_id == Some(evicted)
                    || index.lkg_rev_ids.contains(&evicted)
                    || index.active_rev_id == Some(evicted);
                if !protected {
                    let _ = fs::remove_file(self.rev_file_path(evicted));
                }
            }
        }

        self.save_index(signer, &index)?;
        self.cleanup_staged_files();
        Ok(target)
    }

    /// Помечает существующую подписанную ревизию как `Golden` в индексе слота.
    pub fn mark_revision_golden(
        &self,
        rev_id: u64,
        signer: &HybridKeyPair,
        min_revision_epoch: u64,
    ) -> Result<(), ConfigError> {
        let pubkey = signer.public_key();
        let (_hdr, _cfg) = self.load_verified_revision(rev_id, &pubkey, min_revision_epoch)?;
        let mut index = self.load_index_verified(&pubkey)?;
        index.golden_rev_id = Some(rev_id);
        self.save_index(signer, &index)
    }

    /// Подписывает (`DOMAIN_PENDING_BARRIER_V1`) и атомарно записывает барьер `pending_commit`
    /// перед применением изменений в ядро (`Barrier-First Saga`).
    pub fn write_pending_barrier(
        &self,
        signer: &HybridKeyPair,
        barrier: &PendingCommitBarrier,
    ) -> Result<(), ConfigError> {
        self.ensure_dirs()?;
        let dir = self.slot_dir();
        let hdr = PendingBarrierHeader {
            schema_version: 1,
            slot: self.slot,
        };
        let env = signer.sign_jcs(DOMAIN_PENDING_BARRIER_V1, &hdr, barrier)?;
        let bytes = serde_json::to_vec_pretty(&env)
            .map_err(|e| ConfigError::ParseFailed(format!("serialize pending barrier: {e}")))?;
        atomic_write_and_sync(
            &dir.join(".pending_commit.json.tmp"),
            &self.pending_barrier_path(),
            &dir,
            &bytes,
        )
    }

    /// Читает и проверяет подпись `pending_commit.json`, если барьер присутствует на диске.
    pub fn load_pending_barrier_verified(
        &self,
        pubkey: &HybridPublicKey,
    ) -> Result<Option<PendingCommitBarrier>, ConfigError> {
        let p = self.pending_barrier_path();
        let raw = match read_regular_file_no_symlink(&p) {
            Ok(bytes) => bytes,
            Err(ConfigError::StorageIo(msg)) if msg.contains("NotFound") => return Ok(None),
            Err(err) => return Err(err),
        };
        let verified = verify_envelope_bytes(&raw, DOMAIN_PENDING_BARRIER_V1, pubkey)?;
        let hdr: PendingBarrierHeader = serde_json::from_slice(&verified.header_jcs)
            .map_err(|e| ConfigError::ParseFailed(format!("pending barrier header: {e}")))?;
        if hdr.schema_version != 1 || hdr.slot != self.slot {
            return Err(ConfigError::ParseFailed(
                "несоответствие слота или версии в pending_commit.json".to_owned(),
            ));
        }
        let barrier: PendingCommitBarrier = serde_json::from_slice(&verified.payload_jcs)
            .map_err(|e| ConfigError::ParseFailed(format!("pending barrier payload: {e}")))?;
        Ok(Some(barrier))
    }

    /// Снимает барьер `pending_commit` после явного `Confirm`/отката, очищает `staged-*.json` и выполняет `fsync` каталога слота.
    pub fn clear_pending_barrier(&self) -> Result<(), ConfigError> {
        self.cleanup_staged_files();
        let p = self.pending_barrier_path();
        match fs::remove_file(&p) {
            Ok(()) => {
                if let Ok(dir_fd) = fs::File::open(self.slot_dir()) {
                    dir_fd.sync_all().map_err(|e| {
                        ConfigError::StorageIo(format!("fsync slot dir after clear barrier: {e}"))
                    })?;
                }
                Ok(())
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(ConfigError::StorageIo(format!(
                "remove {}: {e}",
                p.display()
            ))),
        }
    }

    /// Читает и криптографически верифицирует конкретный файл ревизии **до** разбора его конфигурации.
    pub fn load_verified_revision(
        &self,
        rev_id: u64,
        pubkey: &HybridPublicKey,
        min_revision_epoch: u64,
    ) -> Result<(RevisionHeader, FirewallConfig), ConfigError> {
        let path = self.rev_file_path(rev_id);
        let raw = read_regular_file_no_symlink(&path)?;

        let verified = verify_envelope_bytes(&raw, DOMAIN_REVISION_V1, pubkey)?;
        let header: RevisionHeader = serde_json::from_slice(&verified.header_jcs)
            .map_err(|e| ConfigError::ParseFailed(format!("revision header: {e}")))?;

        if header.schema_version != 1 {
            return Err(ConfigError::ParseFailed(format!(
                "неподдерживаемая schema_version ревизии: {}",
                header.schema_version
            )));
        }
        if header.rev_id != rev_id {
            return Err(ConfigError::ParseFailed(format!(
                "подмена имени файла ревизии: запрошен rev_id={rev_id}, в заголовке={}",
                header.rev_id
            )));
        }
        if header.slot != self.slot {
            return Err(ConfigError::ParseFailed(format!(
                "ревизия принадлежит слоту {:?}, а не {:?}",
                header.slot, self.slot
            )));
        }
        if header.security_epoch < min_revision_epoch {
            return Err(ConfigError::Crypto(
                firewall_crypto::CryptoError::RollbackEpochDetected {
                    provided: header.security_epoch,
                    min_required: min_revision_epoch,
                },
            ));
        }

        let cfg: FirewallConfig = parse_strict_json(&verified.payload_jcs)?;
        Ok((header, cfg))
    }

    /// Алгоритм восстановления при холодном старте (`Boot Fail-Closed Lockdown`, `BCK-03`, `BCK-04`)
    /// без внешнего компилятора политики (удобно для модульных тестов `firewall-config`).
    pub fn recover_on_boot(
        &self,
        pubkey: &HybridPublicKey,
        min_revision_epoch: u64,
        min_revocation_epoch: u64,
    ) -> Result<BootRecoveryOutcome, ConfigError> {
        self.recover_on_boot_validated(pubkey, min_revision_epoch, min_revocation_epoch, |_| true)
    }

    /// Алгоритм восстановления при холодном старте с проверкой каждого кандидата через `validator`
    /// (в бою `firewall-agent` передаёт `policy_ir::compile_policy`):
    /// 1) сначала строго загружает межслотовый `RevocationOverlayV1` (fail-closed по `min_revocation_epoch`);
    /// 2) проверяет `pending_commit.json` (при повреждении или наличии откатывается, не падая раньше времени);
    /// 3) читает подписанный `index.json`, а при его повреждении сканирует `rev-*.json` на диске;
    /// 4) пробует `active`/`pending_rollback`, затем до 5 резервных кандидатов (`LKG-1..4` + `Golden` + диск);
    /// 5) при исчерпании кандидатов возвращает `SafeRecoveryLockdownTriggered`.
    pub fn recover_on_boot_validated<F>(
        &self,
        pubkey: &HybridPublicKey,
        min_revision_epoch: u64,
        min_revocation_epoch: u64,
        validator: F,
    ) -> Result<BootRecoveryOutcome, ConfigError>
    where
        F: Fn(&FirewallConfig) -> bool,
    {
        let overlay = load_overlay_verified(&self.revocations_dir(), pubkey, min_revocation_epoch)?;

        // Не прерываем загрузку при повреждении index.json — откатываемся к сканированию rev-*.json на диске!
        // Отклоняем устаревший index.json с откатом security_epoch (если эпоха зафиксирована в индексе).
        let index_opt = self
            .load_index_verified(pubkey)
            .ok()
            .filter(|idx| idx.security_epoch == 0 || idx.security_epoch >= min_revision_epoch);

        let mut rolled_back_from_pending = false;
        let mut primary: Option<(String, u64)> = None;
        let mut fallbacks: Vec<(String, u64)> = Vec::new();

        if fs::symlink_metadata(self.pending_barrier_path()).is_ok() {
            rolled_back_from_pending = true;
            if let Ok(Some(barrier)) = self.load_pending_barrier_verified(pubkey)
                && (barrier.security_epoch == 0 || barrier.security_epoch >= min_revision_epoch)
            {
                primary = Some((
                    "pending_commit_rollback".to_owned(),
                    barrier.previous_confirmed_rev_id,
                ));
            }
            let _ = self.clear_pending_barrier();
        }

        if let Some(index) = &index_opt {
            if primary.is_none()
                && let Some(active) = index.active_rev_id
            {
                primary = Some(("active".to_owned(), active));
            }
            for (i, &lkg_id) in index
                .lkg_rev_ids
                .iter()
                .take(MAX_LKG_CANDIDATES)
                .enumerate()
            {
                push_unique_candidate(&mut fallbacks, &primary, format!("LKG-{}", i + 1), lkg_id);
            }
            if let Some(golden) = index.golden_rev_id {
                push_unique_candidate(&mut fallbacks, &primary, "Golden".to_owned(), golden);
            }
        }

        // Если индекс повреждён или часть файлов утрачена, добавляем найденные на диске rev-*.json (от свежих к старым).
        if index_opt.is_none() || fallbacks.is_empty() {
            let mut scanned = self.scan_revision_ids_desc();
            if primary.is_none()
                && let Some(latest) = scanned.first().copied()
            {
                primary = Some(("disk-scan-latest".to_owned(), latest));
                scanned.remove(0);
            }
            if let Some((_, pid)) = &primary {
                scanned.retain(|&id| id != *pid);
            }
            // Всегда гарантируем, что самая старая (Golden) ревизия помещается в 5 резервных попыток
            if scanned.len() > MAX_RECOVERY_ATTEMPTS
                && let Some(oldest) = scanned.last().copied()
            {
                scanned.truncate(MAX_RECOVERY_ATTEMPTS - 1);
                scanned.push(oldest);
            }
            for rev_id in scanned {
                push_unique_candidate(
                    &mut fallbacks,
                    &primary,
                    format!("disk-scan-{rev_id}"),
                    rev_id,
                );
            }
        }

        // 1. Первичная попытка (active или pending_commit_rollback) не тратит резервные 5 попыток LKG/Golden.
        if let Some((label, rev_id)) = primary
            && let Ok((_hdr, cfg)) = self.load_verified_revision(rev_id, pubkey, min_revision_epoch)
            && validator(&cfg)
        {
            return Ok(BootRecoveryOutcome {
                loaded_rev_id: rev_id,
                config: cfg,
                revocation_overlay: overlay,
                rolled_back_from_pending_commit: rolled_back_from_pending,
                recovery_attempts_used: usize::from(rolled_back_from_pending),
                source_label: label,
            });
        }

        // 2. Ровно до MAX_RECOVERY_ATTEMPTS (5) резервных попыток: LKG-1..4 + Golden (никогда не обрезая Golden!).
        for (idx, (label, rev_id)) in fallbacks
            .into_iter()
            .take(MAX_RECOVERY_ATTEMPTS)
            .enumerate()
        {
            let attempts = idx + 1;
            if let Ok((_hdr, cfg)) = self.load_verified_revision(rev_id, pubkey, min_revision_epoch)
                && validator(&cfg)
            {
                return Ok(BootRecoveryOutcome {
                    loaded_rev_id: rev_id,
                    config: cfg,
                    revocation_overlay: overlay,
                    rolled_back_from_pending_commit: rolled_back_from_pending,
                    recovery_attempts_used: attempts,
                    source_label: label,
                });
            }
        }

        Err(ConfigError::SafeRecoveryLockdownTriggered(
            "все локальные ревизии (Active, LKG-1..4, Golden) отсутствуют, повреждены или не прошли валидацию"
                .to_owned(),
        ))
    }

    fn scan_revision_ids_desc(&self) -> Vec<u64> {
        let Ok(entries) = fs::read_dir(self.slot_dir()) else {
            return Vec::new();
        };
        let mut ids = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if let Some(stem) = name_str
                .strip_prefix("rev-")
                .and_then(|s| s.strip_suffix(".json"))
                && let Ok(id) = stem.parse::<u64>()
            {
                ids.push(id);
            }
        }
        ids.sort_unstable_by(|a, b| b.cmp(a));
        ids
    }

    /// Клонирует активный снимок из текущего слота в целевой слот при обновлении A/B (`slot-a -> slot-b`),
    /// оставляя исходный слот нетронутым и сохраняя общий межслотовый `Revocation Overlay`.
    pub fn clone_active_to_slot(
        &self,
        target_slot: SystemSlot,
        signer: &HybridKeyPair,
        pubkey: &HybridPublicKey,
        min_revision_epoch: u64,
    ) -> Result<u64, ConfigError> {
        let index = self.load_index_verified(pubkey)?;
        let active_id = index.active_rev_id.ok_or_else(|| {
            ConfigError::SafeRecoveryLockdownTriggered(
                "в исходном слоте нет активной ревизии".to_owned(),
            )
        })?;
        let (mut hdr, cfg) = self.load_verified_revision(active_id, pubkey, min_revision_epoch)?;
        hdr.slot = target_slot;

        let target_store = RevisionStore::new(&self.base_dir, target_slot);
        target_store.commit_revision(signer, &hdr, &cfg, true)?;
        Ok(active_id)
    }
}

fn push_unique_candidate(
    list: &mut Vec<(String, u64)>,
    primary: &Option<(String, u64)>,
    label: String,
    rev_id: u64,
) {
    if primary.as_ref().is_some_and(|(_, id)| *id == rev_id) {
        return;
    }
    if !list.iter().any(|(_, id)| *id == rev_id) {
        list.push((label, rev_id));
    }
}

fn read_regular_file_no_symlink(path: &Path) -> Result<Vec<u8>, ConfigError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        ConfigError::StorageIo(format!(
            "symlink_metadata {} ({:?}): {e}",
            path.display(),
            e.kind()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(ConfigError::StorageIo(format!(
            "запрещён симлинк или нерегулярный файл ревизии: {}",
            path.display()
        )));
    }
    fs::read(path).map_err(|e| ConfigError::StorageIo(format!("read {}: {e}", path.display())))
}

/// Вспомогательный счётчик доступных LKG-файлов.
#[must_use]
pub fn revision_file_exists(base_dir: &Path, slot: SystemSlot, rev_id: u64) -> bool {
    base_dir
        .join("revisions")
        .join(slot.dir_name())
        .join(format!("rev-{rev_id:08}.json"))
        .exists()
}

#[cfg(test)]
mod tests {
    use firewall_crypto::CryptoError;
    use ipnet::IpNet;

    use super::*;
    use crate::revocation_overlay::{RevokedCidrEntry, save_overlay_atomic};
    use crate::schema::empty_test_config;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fw-cfg-test-{name}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn make_header(rev_id: u64, epoch: u64, slot: SystemSlot) -> RevisionHeader {
        RevisionHeader {
            rev_id,
            security_epoch: epoch,
            schema_version: 1,
            slot,
            author: "superadmin".to_owned(),
            reason: "test".to_owned(),
            created_at_utc: "2026-12-03T20:00:00Z".to_owned(),
        }
    }

    #[test]
    fn boot_recovery_falls_back_through_all_5_candidates_and_keeps_overlay()
    -> Result<(), ConfigError> {
        let dir = temp_dir("recovery5");
        let store = RevisionStore::new(&dir, SystemSlot::SlotA);
        let kp = HybridKeyPair::generate()?;
        let pk = kp.public_key();

        // Сохраняем 6 ревизий: Golden=1, LKG-4=2, LKG-3=3, LKG-2=4, LKG-1=5, Active=6
        for rev in 1..=6u64 {
            let cfg = empty_test_config(&format!("fw-rev-{rev}"), "cl-1");
            store.commit_revision(
                &kp,
                &make_header(rev, 10, SystemSlot::SlotA),
                &cfg,
                rev == 1,
            )?;
        }

        // Добавляем экстренный отзыв в межслотовый Revocation Overlay
        let cidr: IpNet = "198.51.100.77/32"
            .parse()
            .map_err(|_| ConfigError::ParseFailed("bad ipnet".to_owned()))?;
        let overlay = RevocationOverlayV1 {
            security_epoch: 10,
            revoked_subjects: vec!["compromised-admin".to_owned()],
            revoked_cert_x5t_s256: vec![],
            revoked_key_ids: vec![],
            revoked_cidrs: vec![RevokedCidrEntry {
                cidr,
                reason: "incident".to_owned(),
                expires_at_unix: None,
            }],
            revoked_ct_labels: vec![(42, 1)],
        };
        save_overlay_atomic(
            &store.revocations_dir(),
            &kp,
            &overlay,
            "2026-12-03T20:01:00Z",
        )?;

        // Портим Active (6) и LKG-1..LKG-4 (5, 4, 3, 2) -> должен дойти до Golden (1) на 5-й попытке!
        for corrupt_id in [6u64, 5, 4, 3, 2] {
            let p = store.rev_file_path(corrupt_id);
            fs::write(&p, b"{corrupted-bit-rot}")
                .map_err(|e| ConfigError::StorageIo(e.to_string()))?;
        }

        let outcome = store.recover_on_boot(&pk, 10, 10)?;
        assert_eq!(outcome.loaded_rev_id, 1);
        assert_eq!(outcome.source_label, "Golden");
        assert_eq!(outcome.recovery_attempts_used, 5);
        assert!(
            outcome
                .revocation_overlay
                .is_subject_revoked("compromised-admin")
        );
        assert!(outcome.revocation_overlay.is_ct_label_revoked(42, 1));

        // Повреждённый index.json НЕ мешает восстановлению через сканирование диска!
        fs::write(store.index_path(), b"tampered-index")
            .map_err(|e| ConfigError::StorageIo(e.to_string()))?;
        let recovered_no_index = store.recover_on_boot(&pk, 10, 10)?;
        assert_eq!(recovered_no_index.loaded_rev_id, 1);

        // Удаление overlay_v1.json при min_revocation_epoch > 1 обязано отклоняться (fail-closed)!
        let _ = fs::remove_file(store.revocations_dir().join("overlay_v1.json"));
        assert!(matches!(
            store.recover_on_boot(&pk, 10, 10),
            Err(ConfigError::Crypto(
                CryptoError::RollbackEpochDetected { .. }
            ))
        ));

        // Восстанавливаем оверлей и портим ещё и Golden (1) -> должен сработать Safe Recovery Lockdown!
        save_overlay_atomic(
            &store.revocations_dir(),
            &kp,
            &overlay,
            "2026-12-03T20:02:00Z",
        )?;
        fs::write(store.rev_file_path(1), b"corrupt")
            .map_err(|e| ConfigError::StorageIo(e.to_string()))?;
        assert!(matches!(
            store.recover_on_boot(&pk, 10, 10),
            Err(ConfigError::SafeRecoveryLockdownTriggered(_))
        ));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn pending_commit_barrier_rolls_back_on_cold_reboot_and_keeps_overlay()
    -> Result<(), ConfigError> {
        let dir = temp_dir("pending");
        let store = RevisionStore::new(&dir, SystemSlot::SlotA);
        let kp = HybridKeyPair::generate()?;
        let pk = kp.public_key();

        let cfg1 = empty_test_config("fw-confirmed", "cl-1");
        store.commit_revision(&kp, &make_header(1, 5, SystemSlot::SlotA), &cfg1, true)?;

        // Неподтверждённый stage пишет только в staged-*.json, не загрязняя rev-*.json!
        let cfg2 = empty_test_config("fw-unconfirmed", "cl-1");
        let staged_path =
            store.stage_candidate_revision(&kp, &make_header(2, 5, SystemSlot::SlotA), &cfg2)?;
        assert!(
            staged_path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("staged-"))
        );
        assert!(!revision_file_exists(&dir, SystemSlot::SlotA, 2));

        store.write_pending_barrier(
            &kp,
            &PendingCommitBarrier {
                pending_commit_id: "commit-99".to_owned(),
                candidate_rev_id: 2,
                previous_confirmed_rev_id: 1,
                expires_at_unix_sec: 9_999_999_999,
                security_epoch: 5,
            },
        )?;

        // Даже при повреждении index.json холодная загрузка откатится на подтверждённую ревизию 1, а не на staged 2!
        fs::write(store.index_path(), b"corrupt-index")
            .map_err(|e| ConfigError::StorageIo(e.to_string()))?;

        let outcome = store.recover_on_boot(&pk, 5, 1)?;
        assert!(outcome.rolled_back_from_pending_commit);
        assert_eq!(outcome.loaded_rev_id, 1);
        assert_eq!(outcome.config.node_local.node_id, "fw-confirmed");
        assert!(!staged_path.exists());
        let _ = fs::remove_dir_all(&dir);
        let _: Result<(), CryptoError> = Ok(());
        Ok(())
    }
}
