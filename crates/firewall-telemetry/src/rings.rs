//! Кольцевые журналы аудита и событий безопасности (`Zero-SQLite`):
//! `CRC32C` целостность записей + прямая `HMAC-SHA256` ratchet-цепочка + `Crypto-PAn` (`OBS-05`).

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use firewall_crypto::{AuditChainEntry, AuditRatchet, CryptoError, CryptoPan, to_canonical_bytes};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crc32c::crc32c;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyMode {
    #[default]
    Full,
    Anonymized,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRingRecord {
    pub crc32c: u32,
    pub entry: AuditChainEntry,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub timestamp_utc_ms: u64,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub proto: u8,
    pub dst_port: Option<u16>,
    pub community_id: String,
    pub verdict: String,
    pub rule_id: Option<String>,
}

/// Персистентное кольцо аудита (в памяти + опционально дозапись JSONL на диск) с `CRC32C` и `HMAC-SHA256` ратчетом.
pub struct AuditRing {
    max_entries: usize,
    ratchet: AuditRatchet,
    records: VecDeque<AuditRingRecord>,
    backing_path: Option<PathBuf>,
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
            records: VecDeque::new(),
            backing_path,
        }
    }

    pub fn append_event(
        &mut self,
        timestamp_utc_ms: u64,
        dropped_count: u64,
        event_kind: impl Into<String>,
        actor: impl Into<String>,
        payload: &impl Serialize,
    ) -> Result<&AuditRingRecord, CryptoError> {
        let jcs = to_canonical_bytes(payload)?;
        let entry = self
            .ratchet
            .append(timestamp_utc_ms, dropped_count, event_kind, actor, jcs)?;
        let seq = entry.seq;
        let entry_bytes =
            serde_json::to_vec(&entry).map_err(|e| CryptoError::AuditChainBroken {
                seq,
                reason: format!("сериализация audit entry: {e}"),
            })?;
        let sum = crc32c(&entry_bytes);
        let rec = AuditRingRecord { crc32c: sum, entry };

        if let Some(p) = &self.backing_path {
            if let Some(parent) = p.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(p) {
                let mut line = serde_json::to_vec(&rec).unwrap_or_default();
                line.push(b'\n');
                let _ = f.write_all(&line);
            }
        }

        if self.records.len() >= self.max_entries {
            self.records.pop_front();
        }
        self.records.push_back(rec);
        self.records
            .back()
            .ok_or_else(|| CryptoError::AuditChainBroken {
                seq,
                reason: "audit ring пуст после добавления".to_owned(),
            })
    }

    #[must_use]
    pub fn verify_crc32c_all(&self) -> bool {
        self.records.iter().all(|r| {
            serde_json::to_vec(&r.entry)
                .map(|b| crc32c(&b) == r.crc32c)
                .unwrap_or(false)
        })
    }

    #[must_use]
    pub fn entries(&self) -> &VecDeque<AuditRingRecord> {
        &self.records
    }
}

/// Кольцевой буфер сетевых событий с поддержкой `PrivacyMode::Anonymized` через `Crypto-PAn` (`OBS-05`).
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
        }
        if self.events.len() >= self.max_events {
            self.events.pop_front();
        }
        self.events.push_back(ev);
        Ok(())
    }

    #[must_use]
    pub fn snapshot(&self) -> Vec<SecurityEvent> {
        self.events.iter().cloned().collect()
    }
}

/// Вспомогательное чтение и CRC32C-проверка JSONL-файла аудита с диска.
pub fn load_verified_audit_jsonl(path: &Path) -> Result<Vec<AuditRingRecord>, String> {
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
