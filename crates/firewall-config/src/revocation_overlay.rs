//! Межслотовый `Revocation Overlay v1`: сохраняет экстренные отзывы доступа, сертификаты,
//! отозванные метки `ct label` и блокировки IP при откатах ревизий, тайм-аутах `commit-confirm`
//! и A/B-переключениях слотов.

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use firewall_crypto::{
    CryptoError, DOMAIN_REVOCATION_V1, HybridKeyPair, HybridPublicKey, SignedJcsEnvelope,
    verify_envelope_bytes,
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

/// Заголовок межслотового оверлея отзыва (формат v1, обратно совместим между версиями N и N-1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationOverlayHeader {
    pub schema_version: u32,
    pub security_epoch: u64,
    pub updated_at_utc: String,
}

/// Запись экстренно заблокированного IP/CIDR префикса.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokedCidrEntry {
    pub cidr: IpNet,
    pub reason: String,
    pub expires_at_unix: Option<u64>,
}

/// Содержимое межслотового оверлея отзыва (`/var/lib/firewall/revocations/overlay_v1.json`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationOverlayV1 {
    pub security_epoch: u64,
    /// Идентификаторы отозванных пользователей/ролей (`admin_id` / `ztna_sub`).
    #[serde(default)]
    pub revoked_subjects: Vec<String>,
    /// Отпечатки отозванных клиентских сертификатов `mTLS` (`RFC 8705 x5t#S256` hex/b64url).
    #[serde(default)]
    pub revoked_cert_x5t_s256: Vec<String>,
    /// Отпечатки отозванных публичных ключей SSH / WireGuard.
    #[serde(default)]
    pub revoked_key_ids: Vec<String>,
    /// Экстренно заблокированные IPv4/IPv6 префиксы (`Emergency Revoke`).
    #[serde(default)]
    pub revoked_cidrs: Vec<RevokedCidrEntry>,
    /// Персистентный список отозванных 64-бит меток `(rule_uid, rule_gen)` для `@revoked_rule_gens`.
    #[serde(default)]
    pub revoked_ct_labels: Vec<(u32, u32)>,
}

impl RevocationOverlayV1 {
    /// Возвращает `true`, если указанный субъект числится в оверлее отзыва.
    #[must_use]
    pub fn is_subject_revoked(&self, subject: &str) -> bool {
        self.revoked_subjects.iter().any(|s| s == subject)
    }

    /// Возвращает `true`, если отпечаток клиентского сертификата `x5t#S256` отозван.
    #[must_use]
    pub fn is_cert_revoked(&self, x5t_s256: &str) -> bool {
        self.revoked_cert_x5t_s256.iter().any(|x| x == x5t_s256)
    }

    /// Возвращает `true`, если отпечаток SSH/WG ключа числится в оверлее отзыва.
    #[must_use]
    pub fn is_key_revoked(&self, key_id: &str) -> bool {
        self.revoked_key_ids.iter().any(|k| k == key_id)
    }

    /// Возвращает `true`, если пара `(rule_uid, rule_gen)` занесена в отозванные метки conntrack.
    #[must_use]
    pub fn is_ct_label_revoked(&self, rule_uid: u32, rule_gen: u32) -> bool {
        self.revoked_ct_labels
            .iter()
            .any(|&(uid, rgen)| uid == rule_uid && rgen == rule_gen)
    }
}

/// Атомарно сохраняет подписанный `RevocationOverlayV1` в общий межслотовый каталог.
pub fn save_overlay_atomic(
    revocations_dir: &Path,
    signer: &HybridKeyPair,
    overlay: &RevocationOverlayV1,
    updated_at_utc: &str,
) -> Result<PathBuf, ConfigError> {
    fs::create_dir_all(revocations_dir)
        .map_err(|e| ConfigError::StorageIo(format!("mkdir revocations: {e}")))?;

    let header = RevocationOverlayHeader {
        schema_version: 1,
        security_epoch: overlay.security_epoch,
        updated_at_utc: updated_at_utc.to_owned(),
    };
    let envelope: SignedJcsEnvelope = signer.sign_jcs(DOMAIN_REVOCATION_V1, &header, overlay)?;
    let bytes = serde_json::to_vec_pretty(&envelope)
        .map_err(|e| ConfigError::ParseFailed(format!("serialize overlay envelope: {e}")))?;

    let target = revocations_dir.join("overlay_v1.json");
    let tmp = revocations_dir.join(".overlay_v1.json.tmp");

    atomic_write_and_sync(&tmp, &target, revocations_dir, &bytes)?;
    Ok(target)
}

/// Загружает межслотовый `RevocationOverlayV1`, проверяя подпись `Ed25519 + ML-DSA-65` до парсинга
/// и контролируя монотонный `security_epoch >= min_revocation_epoch`.
///
/// При `min_revocation_epoch > 1` отсутствие файла оверлея на диске жёстко блокируется (fail-closed),
/// чтобы удаление файла не позволяло сбросить историю отзывов.
pub fn load_overlay_verified(
    revocations_dir: &Path,
    pubkey: &HybridPublicKey,
    min_revocation_epoch: u64,
) -> Result<RevocationOverlayV1, ConfigError> {
    let target = revocations_dir.join("overlay_v1.json");
    let meta = match fs::symlink_metadata(&target) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if min_revocation_epoch > 1 {
                return Err(ConfigError::Crypto(CryptoError::RollbackEpochDetected {
                    provided: 0,
                    min_required: min_revocation_epoch,
                }));
            }
            return Ok(RevocationOverlayV1 {
                security_epoch: min_revocation_epoch,
                ..Default::default()
            });
        }
        Err(e) => {
            return Err(ConfigError::StorageIo(format!(
                "symlink_metadata {}: {e}",
                target.display()
            )));
        }
    };

    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(ConfigError::StorageIo(format!(
            "запрещён симлинк или нерегулярный файл оверлея: {}",
            target.display()
        )));
    }

    let raw = fs::read(&target)
        .map_err(|e| ConfigError::StorageIo(format!("read {}: {e}", target.display())))?;
    let verified = verify_envelope_bytes(&raw, DOMAIN_REVOCATION_V1, pubkey)?;

    let header: RevocationOverlayHeader = serde_json::from_slice(&verified.header_jcs)
        .map_err(|e| ConfigError::ParseFailed(format!("overlay header: {e}")))?;
    if header.schema_version != 1 {
        return Err(ConfigError::ParseFailed(format!(
            "неподдерживаемая schema_version оверлея: {}",
            header.schema_version
        )));
    }
    if header.security_epoch < min_revocation_epoch {
        return Err(ConfigError::Crypto(CryptoError::RollbackEpochDetected {
            provided: header.security_epoch,
            min_required: min_revocation_epoch,
        }));
    }

    let overlay: RevocationOverlayV1 = serde_json::from_slice(&verified.payload_jcs)
        .map_err(|e| ConfigError::ParseFailed(format!("overlay payload: {e}")))?;
    if overlay.security_epoch != header.security_epoch {
        return Err(ConfigError::ParseFailed(format!(
            "рассогласование security_epoch оверлея: header={}, payload={}",
            header.security_epoch, overlay.security_epoch
        )));
    }
    if overlay.security_epoch < min_revocation_epoch {
        return Err(ConfigError::Crypto(CryptoError::RollbackEpochDetected {
            provided: overlay.security_epoch,
            min_required: min_revocation_epoch,
        }));
    }

    Ok(overlay)
}

/// Выполняет протокол краш-консистентной записи `write temp(0600) -> fsync(fd) -> rename -> fsync(dir)`,
/// предварительно отклоняя любые симлинки по пути назначения или временного файла.
pub(crate) fn atomic_write_and_sync(
    tmp_path: &Path,
    target_path: &Path,
    parent_dir: &Path,
    bytes: &[u8],
) -> Result<(), ConfigError> {
    use std::io::Write as _;

    for check_path in [tmp_path, target_path] {
        if let Ok(meta) = fs::symlink_metadata(check_path)
            && meta.file_type().is_symlink()
        {
            return Err(ConfigError::StorageIo(format!(
                "запрещена запись поверх симлинка: {}",
                check_path.display()
            )));
        }
    }

    let mut file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(tmp_path)
        .map_err(|e| ConfigError::StorageIo(format!("open tmp {}: {e}", tmp_path.display())))?;
    file.write_all(bytes)
        .map_err(|e| ConfigError::StorageIo(format!("write tmp {}: {e}", tmp_path.display())))?;
    file.sync_all()
        .map_err(|e| ConfigError::StorageIo(format!("fsync tmp {}: {e}", tmp_path.display())))?;
    drop(file);

    fs::rename(tmp_path, target_path).map_err(|e| {
        ConfigError::StorageIo(format!(
            "rename {} -> {}: {e}",
            tmp_path.display(),
            target_path.display()
        ))
    })?;

    let dir_fd = fs::File::open(parent_dir)
        .map_err(|e| ConfigError::StorageIo(format!("open dir {}: {e}", parent_dir.display())))?;
    dir_fd
        .sync_all()
        .map_err(|e| ConfigError::StorageIo(format!("fsync dir {}: {e}", parent_dir.display())))?;

    Ok(())
}
