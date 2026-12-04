//! Кольцевые журналы аудита и событий безопасности (`Zero-SQLite`):
//! `CRC32C` целостность записей + прямая `HMAC-SHA256` ratchet-цепочка + `AuditChainAnchor` + `Crypto-PAn` (`OBS-05`).

use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::Write as _;
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use firewall_crypto::{
    AuditChainAnchor, AuditChainEntry, AuditRatchet, AuditVerifySummary, CryptoError, CryptoPan,
    to_canonical_bytes, verify_audit_chain_from_seq,
};
use packet_core::{DEFAULT_COMMUNITY_ID_SEED, community_id_v1};
use rustix::fs::{CWD, Mode, OFlags, openat};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crc32c::crc32c;
use crate::spsc_queue::BoundedTelemetryQueue;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyMode {
    #[default]
    Full,
    Anonymized,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditRingRecord {
    pub crc32c: u32,
    pub entry: AuditChainEntry,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityEvent {
    pub timestamp_utc_ms: u64,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub proto: u8,
    #[serde(default)]
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub community_id: String,
    pub verdict: String,
    pub rule_id: Option<String>,
}

/// Персистентное кольцо аудита (в памяти + опционально `0o600` дозапись JSONL без симлинков)
/// с `CRC32C`, `HMAC-SHA256` ратчетом и якорным состоянием `AuditChainAnchor` при вытеснении.
pub struct AuditRing {
    max_entries: usize,
    ratchet: AuditRatchet,
    anchor: AuditChainAnchor,
    records: VecDeque<AuditRingRecord>,
    backing_path: Option<PathBuf>,
    total_appended: u64,
}

impl AuditRing {
    #[must_use]
    pub fn new(
        max_entries: usize,
        boot_epoch: u64,
        initial_key: Zeroizing<[u8; 32]>,
        backing_path: Option<PathBuf>,
    ) -> Self {
        Self {
            max_entries: max_entries.max(8),
            ratchet: AuditRatchet::new(boot_epoch, initial_key),
            anchor: AuditChainAnchor {
                boot_epoch,
                start_seq: 0,
                expected_first_prev_hash: [0u8; 32],
            },
            records: VecDeque::new(),
            backing_path,
            total_appended: 0,
        }
    }

    /// Фиксирует новую запись аудита с дельтой отброшенных событий `dropped_delta` (не накопительной суммой!).
    pub fn append_event(
        &mut self,
        timestamp_utc_ms: u64,
        dropped_delta: u64,
        event_kind: impl Into<String>,
        actor: impl Into<String>,
        payload: &impl Serialize,
    ) -> Result<&AuditRingRecord, CryptoError> {
        let jcs = to_canonical_bytes(payload)?;
        let entry = self
            .ratchet
            .append(timestamp_utc_ms, dropped_delta, event_kind, actor, jcs)?;
        let seq = entry.seq;
        let entry_bytes =
            serde_json::to_vec(&entry).map_err(|e| CryptoError::AuditChainBroken {
                seq,
                reason: format!("сериализация audit entry: {e}"),
            })?;
        let sum = crc32c(&entry_bytes);
        let rec = AuditRingRecord { crc32c: sum, entry };

        if let Some(p) = &self.backing_path {
            append_record_0600_no_symlink(p, &rec, seq)?;
        }

        if self.records.len() >= self.max_entries
            && let Some(evicted) = self.records.pop_front()
        {
            self.anchor.start_seq = evicted.entry.seq.saturating_add(1);
            self.anchor.expected_first_prev_hash = evicted.entry.entry_hash;
        }
        self.total_appended = self.total_appended.saturating_add(1);
        self.records.push_back(rec);
        self.records
            .back()
            .ok_or_else(|| CryptoError::AuditChainBroken {
                seq,
                reason: "audit ring пуст после добавления".to_owned(),
            })
    }

    /// Удобная обёртка: забирает точную дельту отброшенных событий (`take_dropped_delta()`) из очереди.
    pub fn append_event_with_queue_delta<T>(
        &mut self,
        timestamp_utc_ms: u64,
        queue: &BoundedTelemetryQueue<T>,
        event_kind: impl Into<String>,
        actor: impl Into<String>,
        payload: &impl Serialize,
    ) -> Result<&AuditRingRecord, CryptoError> {
        let delta = queue.take_dropped_delta();
        self.append_event(timestamp_utc_ms, delta, event_kind, actor, payload)
    }

    #[must_use]
    pub fn verify_crc32c_all(&self) -> bool {
        self.records.iter().all(|r| {
            serde_json::to_vec(&r.entry)
                .map(|b| crc32c(&b) == r.crc32c)
                .unwrap_or(false)
        })
    }

    /// Проверяет криптографическую целостность всех находящихся в кольце записей,
    /// корректно учитывая `AuditChainAnchor` даже после вытеснения старых записей!
    pub fn verify_ring_chain(
        &self,
        initial_key: &[u8; 32],
    ) -> Result<AuditVerifySummary, CryptoError> {
        let entries: Vec<AuditChainEntry> = self.records.iter().map(|r| r.entry.clone()).collect();
        verify_audit_chain_from_seq(
            initial_key,
            self.anchor.boot_epoch,
            self.anchor.start_seq,
            self.anchor.expected_first_prev_hash,
            &entries,
        )
    }

    #[must_use]
    pub fn chain_anchor(&self) -> &AuditChainAnchor {
        &self.anchor
    }

    #[must_use]
    pub fn total_appended(&self) -> u64 {
        self.total_appended
    }

    #[must_use]
    pub fn entries(&self) -> &VecDeque<AuditRingRecord> {
        &self.records
    }
}

fn append_record_0600_no_symlink(
    path: &Path,
    rec: &AuditRingRecord,
    seq: u64,
) -> Result<(), CryptoError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| CryptoError::AuditChainBroken {
            seq,
            reason: format!("create audit parent dir: {e}"),
        })?;
    }
    // Атомарное открытие с явным `O_NOFOLLOW | O_CLOEXEC | O_APPEND | O_CREAT` (без TOCTOU-гонки симлинков!).
    let fd = openat(
        CWD,
        path,
        OFlags::CREATE | OFlags::APPEND | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| CryptoError::AuditChainBroken {
        seq,
        reason: format!("openat(O_NOFOLLOW) audit log {}: {e}", path.display()),
    })?;
    let mut f = File::from(fd);
    f.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| CryptoError::AuditChainBroken {
            seq,
            reason: format!("chmod 0600 audit log {}: {e}", path.display()),
        })?;
    let mut line = serde_json::to_vec(rec).map_err(|e| CryptoError::AuditChainBroken {
        seq,
        reason: format!("encode audit record: {e}"),
    })?;
    line.push(b'\n');
    f.write_all(&line)
        .and_then(|()| f.sync_data())
        .map_err(|e| CryptoError::AuditChainBroken {
            seq,
            reason: format!("write/sync_data audit log {}: {e}", path.display()),
        })
}

/// Кольцевой буфер сетевых событий с поддержкой `PrivacyMode::Anonymized` через `Crypto-PAn` (`OBS-05`),
/// включая пересчёт `community_id` строго поверх анонимизированных IP!
pub struct SecurityEventRing {
    max_events: usize,
    privacy: PrivacyMode,
    crypto_pan: Option<CryptoPan>,
    events: VecDeque<SecurityEvent>,
}

impl SecurityEventRing {
    pub fn new(max_events: usize, privacy: PrivacyMode) -> Result<Self, CryptoError> {
        let crypto_pan = match privacy {
            PrivacyMode::Full => None,
            PrivacyMode::Anonymized => Some(CryptoPan::random()?),
        };
        Ok(Self {
            max_events: max_events.max(16),
            privacy,
            crypto_pan,
            events: VecDeque::new(),
        })
    }

    pub fn record(&mut self, mut ev: SecurityEvent) -> Result<(), CryptoError> {
        if let (PrivacyMode::Anonymized, Some(cpan)) = (self.privacy, &self.crypto_pan) {
            ev.src_ip = cpan.anonymize_ip(ev.src_ip)?;
            ev.dst_ip = cpan.anonymize_ip(ev.dst_ip)?;
            // Пересчитываем Community ID v1 строго поверх анонимизированных IP,
            // чтобы исключить деанонимизацию по исходному хэшу 5-кортежа!
            ev.community_id = community_id_v1(
                DEFAULT_COMMUNITY_ID_SEED,
                ev.src_ip,
                ev.dst_ip,
                ev.proto,
                ev.src_port,
                ev.dst_port,
            );
        }
        if self.events.len() >= self.max_events {
            self.events.pop_front();
        }
        self.events.push_back(ev);
        Ok(())
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.events.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    #[must_use]
    pub fn latest_src_ip(&self) -> Option<IpAddr> {
        self.events.back().map(|e| e.src_ip)
    }

    #[must_use]
    pub fn snapshot(&self) -> Vec<SecurityEvent> {
        self.events.iter().cloned().collect()
    }
}

/// Вспомогательное чтение и CRC32C-проверка JSONL-файла аудита с диска (без перехода по симлинкам).
pub fn load_verified_audit_jsonl(path: &Path) -> Result<Vec<AuditRingRecord>, String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "запрещено чтение аудита по симлинку {}",
            path.display()
        ));
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut out = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec: AuditRingRecord =
            serde_json::from_str(trimmed).map_err(|e| format!("строка {} JSON: {e}", idx + 1))?;
        let bytes = serde_json::to_vec(&rec.entry).map_err(|e| e.to_string())?;
        if crc32c(&bytes) != rec.crc32c {
            return Err(format!("нарушение CRC32C в строке {}", idx + 1));
        }
        out.push(rec);
    }
    Ok(out)
}
