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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alpn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ja4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ja4s: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ja4x: Option<String>,
}

/// Разбирает входящую datagram-запись телеметрии (`firewall-l7-guard` -> `firewall-agent --telemetry`)
/// в канонический `SecurityEvent` (с обрезкой завершающего `\n` / пробелов).
pub fn parse_telemetry_datagram(raw: &[u8]) -> Result<SecurityEvent, serde_json::Error> {
    let mut trimmed = raw;
    while let Some(&last) = trimmed.last() {
        if last.is_ascii_whitespace() {
            trimmed = &trimmed[..trimmed.len() - 1];
        } else {
            break;
        }
    }
    serde_json::from_slice(trimmed)
}

/// Персистентное кольцо аудита (в памяти + опционально `0o600` дозапись JSONL без симлинков)
/// с `CRC32C`, `HMAC-SHA256` ратчетом и якорным состоянием `AuditChainAnchor` при вытеснении.
pub struct AuditRing {
    max_entries: usize,
    ratchet: AuditRatchet,
    anchor: AuditChainAnchor,
    historical: VecDeque<AuditRingRecord>,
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
            historical: VecDeque::new(),
            records: VecDeque::new(),
            backing_path,
            total_appended: 0,
        }
    }

    /// Загружает прошлые эпохи `audit-epoch-XXXXXXXX.jsonl` с диска (`CRC32C` + без симлинков),
    /// сохраняя цепочку текущей эпохи `records` и `verify_ring_chain()` полностью неизменными.
    pub fn load_historical_dir(&mut self, dir: &Path, exclude_boot_epoch: u64) -> usize {
        let Ok(entries) = fs::read_dir(dir) else {
            return 0;
        };
        let mut files: Vec<(u64, PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if let Some(stem) = fname
                .strip_prefix("audit-epoch-")
                .and_then(|s| s.strip_suffix(".jsonl"))
                && let Ok(epoch) = stem.parse::<u64>()
                && epoch != exclude_boot_epoch
            {
                files.push((epoch, path));
            }
        }
        files.sort_by_key(|(epoch, _)| *epoch);
        let mut loaded = 0usize;
        for (_epoch, path) in files {
            if let Ok(recs) = load_verified_audit_jsonl(&path) {
                for rec in recs {
                    if self.historical.len() >= self.max_entries {
                        self.historical.pop_front();
                    }
                    self.historical.push_back(rec);
                    loaded += 1;
                }
            }
        }
        loaded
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

    #[must_use]
    pub fn historical_entries(&self) -> &VecDeque<AuditRingRecord> {
        &self.historical
    }

    /// Возвращает до `limit` последних записей аудита (сначала текущая эпоха, затем прошлые эпохи).
    #[must_use]
    pub fn recent_entries(&self, limit: usize) -> Vec<&AuditRingRecord> {
        self.records
            .iter()
            .rev()
            .chain(self.historical.iter().rev())
            .take(limit)
            .collect()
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
