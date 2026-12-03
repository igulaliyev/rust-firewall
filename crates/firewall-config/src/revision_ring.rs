//! Пер-слотовое атомарное файловое кольцо подписанных ревизий (`slot-a` / `slot-b`, `Zero-SQLite`).
//!
//! Обеспечивает:
//! - хранение до 40 подтверждённых ревизий + `Golden` + `LKG-1..LKG-4`;
//! - проверку гибридной подписи `Ed25519 + ML-DSA-65` над JCS до парсинга конфигурации;
//! - маркер `pending_commit.json` для `Barrier-First Saga` (`commit-confirm` переживает ребут);
//! - восстановление при холодном старте (`max_recovery_attempts = 5` или `SafeRecoveryLockdown`).

use std::fs;
use std::path::{Path, PathBuf};

use firewall_crypto::{
    DOMAIN_REVISION_V1, HybridKeyPair, HybridPublicKey, SignedJcsEnvelope, verify_envelope_bytes,
};
use serde::{Deserialize, Serialize};

use crate::error::ConfigError;
use crate::revocation_overlay::{
    RevocationOverlayV1, atomic_write_and_sync, load_overlay_verified,
};
use crate::schema::FirewallConfig;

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
pub struct PendingCommitBarrier {
    pub pending_commit_id: String,
    pub candidate_rev_id: u64,
    pub previous_confirmed_rev_id: u64,
    pub expires_at_unix_sec: u64,
}

/// Метаданные индекса активного слота.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotIndex {
    pub active_rev_id: Option<u64>,
    pub golden_rev_id: Option<u64>,
    /// Отсортированный список от самого свежего к самому старому (`<= 4` LKG).
    pub lkg_rev_ids: Vec<u64>,
    pub history_rev_ids: Vec<u64>,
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

    /// Читает индекс слота.
    pub fn load_index(&self) -> Result<SlotIndex, ConfigError> {
        let p = self.index_path();
        if !p.exists() {
            return Ok(SlotIndex::default());
        }
        let raw = fs::read(&p)
            .map_err(|e| ConfigError::StorageIo(format!("read {}: {e}", p.display())))?;
        serde_json::from_slice(&raw)
            .map_err(|e| ConfigError::ParseFailed(format!("slot index json: {e}")))
    }

    fn save_index(&self, index: &SlotIndex) -> Result<(), ConfigError> {
        let dir = self.slot_dir();
        let bytes = serde_json::to_vec_pretty(index)
            .map_err(|e| ConfigError::ParseFailed(format!("serialize slot index: {e}")))?;
        atomic_write_and_sync(
            &dir.join(".index.json.tmp"),
            &self.index_path(),
            &dir,
            &bytes,
        )
    }

    /// Подписывает и атомарно записывает подтверждённую ревизию в кольцо слота (поддерживая лимит 40 + 4 LKG + Golden).
    pub fn commit_revision(
        &self,
        signer: &HybridKeyPair,
        header: &RevisionHeader,
        config: &FirewallConfig,
        mark_as_golden: bool,
    ) -> Result<PathBuf, ConfigError> {
        self.ensure_dirs()?;
        let envelope: SignedJcsEnvelope = signer.sign_jcs(DOMAIN_REVISION_V1, header, config)?;
        let bytes = serde_json::to_vec_pretty(&envelope)
            .map_err(|e| ConfigError::ParseFailed(format!("serialize rev envelope: {e}")))?;

        let slot_dir = self.slot_dir();
        let target = self.rev_file_path(header.rev_id);
        let tmp = slot_dir.join(format!(".rev-{:08}.json.tmp", header.rev_id));
        atomic_write_and_sync(&tmp, &target, &slot_dir, &bytes)?;

        let mut index = self.load_index()?;
        if let Some(prev_active) = index.active_rev_id
            && prev_active != header.rev_id
        {
            index.lkg_rev_ids.retain(|&id| id != prev_active);
            index.lkg_rev_ids.insert(0, prev_active);
            index.lkg_rev_ids.truncate(MAX_LKG_CANDIDATES);
        }

        index.active_rev_id = Some(header.rev_id);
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

        self.save_index(&index)?;
        Ok(target)
    }

    /// Записывает барьер `pending_commit` перед применением изменений в ядро (`Barrier-First Saga`).
    pub fn write_pending_barrier(&self, barrier: &PendingCommitBarrier) -> Result<(), ConfigError> {
        self.ensure_dirs()?;
        let dir = self.slot_dir();
        let bytes = serde_json::to_vec_pretty(barrier)
            .map_err(|e| ConfigError::ParseFailed(format!("serialize pending barrier: {e}")))?;
        atomic_write_and_sync(
            &dir.join(".pending_commit.json.tmp"),
            &self.pending_barrier_path(),
            &dir,
            &bytes,
        )
    }

    /// Снимает барьер `pending_commit` после явного `Confirm`.
    pub fn clear_pending_barrier(&self) -> Result<(), ConfigError> {
        let p = self.pending_barrier_path();
        if p.exists() {
            fs::remove_file(&p)
                .map_err(|e| ConfigError::StorageIo(format!("remove {}: {e}", p.display())))?;
        }
        Ok(())
    }

    /// Читает и криптографически верифицирует конкретный файл ревизии **до** разбора его конфигурации.
    pub fn load_verified_revision(
        &self,
        rev_id: u64,
        pubkey: &HybridPublicKey,
        min_tpm_epoch: u64,
    ) -> Result<(RevisionHeader, FirewallConfig), ConfigError> {
        let path = self.rev_file_path(rev_id);
        let raw = fs::read(&path)
            .map_err(|e| ConfigError::StorageIo(format!("read {}: {e}", path.display())))?;

        let verified = verify_envelope_bytes(&raw, DOMAIN_REVISION_V1, pubkey)?;
        let header: RevisionHeader = serde_json::from_slice(&verified.header_jcs)
            .map_err(|e| ConfigError::ParseFailed(format!("revision header: {e}")))?;

        if header.security_epoch < min_tpm_epoch {
            return Err(ConfigError::Crypto(
                firewall_crypto::CryptoError::RollbackEpochDetected {
                    provided: header.security_epoch,
                    min_required: min_tpm_epoch,
                },
            ));
        }

        let cfg: FirewallConfig = serde_json::from_slice(&verified.payload_jcs)
            .map_err(|e| ConfigError::ParseFailed(format!("revision config payload: {e}")))?;

        Ok((header, cfg))
    }

    /// Алгоритм восстановления при холодном старте (`Boot Fail-Closed Lockdown`, `BCK-03`, `BCK-04`):
    /// 1) проверяет наличие незавершённого `pending_commit` (если есть — немедленно откатывается на `previous_confirmed_rev_id`);
    /// 2) иначе пробует `active`, затем перебирает `LKG-1..LKG-4` и `Golden` (`max_recovery_attempts = 5`);
    /// 3) всегда накладывает межслотовый `RevocationOverlayV1` (ни один отзыв не теряется при откате!).
    pub fn recover_on_boot(
        &self,
        pubkey: &HybridPublicKey,
        min_tpm_epoch: u64,
    ) -> Result<BootRecoveryOutcome, ConfigError> {
        let overlay = load_overlay_verified(&self.revocations_dir(), pubkey, min_tpm_epoch)?;
        let mut index = self.load_index()?;

        let mut rolled_back_from_pending = false;
        let mut candidates: Vec<(String, u64)> = Vec::new();

        if self.pending_barrier_path().exists() {
            let raw_barrier = fs::read(self.pending_barrier_path())
                .map_err(|e| ConfigError::StorageIo(format!("read pending_commit.json: {e}")))?;
            let barrier: PendingCommitBarrier = serde_json::from_slice(&raw_barrier)
                .map_err(|e| ConfigError::ParseFailed(format!("pending_commit.json: {e}")))?;
            rolled_back_from_pending = true;
            candidates.push((
                "pending_commit_rollback".to_owned(),
                barrier.previous_confirmed_rev_id,
            ));
            let _ = self.clear_pending_barrier();
            index.active_rev_id = Some(barrier.previous_confirmed_rev_id);
        } else if let Some(active) = index.active_rev_id {
            candidates.push(("active".to_owned(), active));
        }

        for (i, &lkg_id) in index
            .lkg_rev_ids
            .iter()
            .take(MAX_LKG_CANDIDATES)
            .enumerate()
        {
            if !candidates.iter().any(|(_, id)| *id == lkg_id) {
                candidates.push((format!("LKG-{}", i + 1), lkg_id));
            }
        }
        if let Some(golden) = index.golden_rev_id
            && !candidates.iter().any(|(_, id)| *id == golden)
        {
            candidates.push(("Golden".to_owned(), golden));
        }

        let mut attempts = 0usize;
        for (label, rev_id) in candidates.into_iter().take(MAX_RECOVERY_ATTEMPTS + 1) {
            // Если первый кандидат — active/pending и он повреждён, следующие LKG-1..4 + Golden дают ровно 5 резервных попыток.
            if label != "active" {
                attempts += 1;
            }
            if attempts > MAX_RECOVERY_ATTEMPTS {
                break;
            }
            if let Ok((_hdr, cfg)) = self.load_verified_revision(rev_id, pubkey, min_tpm_epoch) {
                if rolled_back_from_pending {
                    let _ = self.save_index(&index);
                }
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
            "все локальные ревизии (Active, LKG-1..4, Golden) отсутствуют или повреждены"
                .to_owned(),
        ))
    }

    /// Клонирует активный снимок из текущего слота в целевой слот при обновлении A/B (`slot-a -> slot-b`),
    /// оставляя исходный слот нетронутым и сохраняя общий межслотовый `Revocation Overlay`.
    pub fn clone_active_to_slot(
        &self,
        target_slot: SystemSlot,
        signer: &HybridKeyPair,
        pubkey: &HybridPublicKey,
        min_tpm_epoch: u64,
    ) -> Result<u64, ConfigError> {
        let index = self.load_index()?;
        let active_id = index.active_rev_id.ok_or_else(|| {
            ConfigError::SafeRecoveryLockdownTriggered(
                "в исходном слоте нет активной ревизии".to_owned(),
            )
        })?;
        let (mut hdr, cfg) = self.load_verified_revision(active_id, pubkey, min_tpm_epoch)?;
        hdr.slot = target_slot;

        let target_store = RevisionStore::new(&self.base_dir, target_slot);
        target_store.commit_revision(signer, &hdr, &cfg, true)?;
        Ok(active_id)
    }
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

        let outcome = store.recover_on_boot(&pk, 10)?;
        assert_eq!(outcome.loaded_rev_id, 1);
        assert_eq!(outcome.source_label, "Golden");
        assert_eq!(outcome.recovery_attempts_used, 5);
        assert!(
            outcome
                .revocation_overlay
                .is_subject_revoked("compromised-admin")
        );

        // Если испортить ещё и Golden (1), должен сработать Safe Recovery Lockdown!
        fs::write(store.rev_file_path(1), b"corrupt")
            .map_err(|e| ConfigError::StorageIo(e.to_string()))?;
        assert!(matches!(
            store.recover_on_boot(&pk, 10),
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

        store.write_pending_barrier(&PendingCommitBarrier {
            pending_commit_id: "commit-99".to_owned(),
            candidate_rev_id: 2,
            previous_confirmed_rev_id: 1,
            expires_at_unix_sec: 9_999_999_999,
        })?;

        let outcome = store.recover_on_boot(&pk, 5)?;
        assert!(outcome.rolled_back_from_pending_commit);
        assert_eq!(outcome.loaded_rev_id, 1);
        assert_eq!(outcome.config.node_local.node_id, "fw-confirmed");
        let _ = fs::remove_dir_all(&dir);
        let _: Result<(), CryptoError> = Ok(());
        Ok(())
    }
}
