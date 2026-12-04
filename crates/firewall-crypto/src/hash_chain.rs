//! Forward-secure журнал аудита (`Hash-Chain` с эволюцией ключа `HMAC-SHA256` и затиранием ключей).
//!
//! Реализует схему раздела 18 (`OBS-01`):
//! - кодирование полей строго с префиксами длины (`u32 BE`);
//! - вычисление `M_n = HMAC-SHA256(K_n, 0x01 || H_n)`;
//! - немедленная односторонняя прокрутка `K_{n+1} = HMAC-SHA256(K_n, 0x02 || be64(n))`
//!   с очисткой предыдущего ключа `K_n` через `Zeroizing`.

use aws_lc_rs::{digest, hmac};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::error::CryptoError;

/// Длина ключа и тега HMAC-SHA256.
pub const HASH_CHAIN_TAG_LEN: usize = 32;

/// Якорь для верификации хвоста кольцевого буфера аудита после вытеснения старых записей.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditChainAnchor {
    pub boot_epoch: u64,
    /// Номер первой сохранившейся в буфере записи (`evicted_count`).
    pub start_seq: u64,
    /// `entry_hash` последней вытесненной записи (`[0u8; 32]`, если вытеснений не было).
    pub expected_first_prev_hash: [u8; 32],
}

/// Запись аудита, защищённая цепочкой хэшей с прямой секретностью.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditChainEntry {
    pub boot_epoch: u64,
    pub seq: u64,
    pub timestamp_utc_ms: u64,
    pub dropped_count: u64,
    pub event_kind: String,
    pub actor: String,
    pub payload_jcs: Vec<u8>,
    pub prev_entry_hash: [u8; 32],
    pub entry_hash: [u8; 32],
    pub mac_tag: [u8; 32],
}

/// Результат успешной верификации фрагмента или полной цепочки аудита.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditVerifySummary {
    pub boot_epoch: u64,
    pub verified_entries: usize,
    pub last_seq: Option<u64>,
    pub total_dropped_reported: u64,
}

/// Генератор forward-secure цепочки аудита с затиранием отработанных ключей.
pub struct AuditRatchet {
    boot_epoch: u64,
    next_seq: u64,
    prev_hash: [u8; 32],
    current_key: Zeroizing<[u8; 32]>,
}

impl AuditRatchet {
    /// Инициализирует ратчет начальным корневым ключом эпохи перезагрузки (`boot_epoch` из TPM NV).
    #[must_use]
    pub fn new(boot_epoch: u64, initial_key: Zeroizing<[u8; 32]>) -> Self {
        Self {
            boot_epoch,
            next_seq: 0,
            prev_hash: [0u8; 32],
            current_key: initial_key,
        }
    }

    /// Возвращает текущий ключ ратчета исключительно для снятия снимка в тестах; в бою наружу не отдаётся.
    #[cfg(test)]
    pub(crate) fn current_key_for_test(&self) -> [u8; 32] {
        *self.current_key
    }

    /// Фиксирует новую запись, подписывает её текущим ключом и необратимо прокручивает ключ дальше.
    pub fn append(
        &mut self,
        timestamp_utc_ms: u64,
        dropped_count: u64,
        event_kind: impl Into<String>,
        actor: impl Into<String>,
        payload_jcs: Vec<u8>,
    ) -> Result<AuditChainEntry, CryptoError> {
        let seq = self.next_seq;
        let next_seq = seq
            .checked_add(1)
            .ok_or_else(|| CryptoError::AuditChainBroken {
                seq,
                reason: "переполнение счётчика seq (u64::MAX): требуется ротация boot_epoch"
                    .to_owned(),
            })?;
        let event_kind = event_kind.into();
        let actor = actor.into();
        let prev_entry_hash = self.prev_hash;

        let entry_hash = compute_entry_hash(
            self.boot_epoch,
            seq,
            timestamp_utc_ms,
            dropped_count,
            &event_kind,
            &actor,
            &payload_jcs,
            &prev_entry_hash,
        )?;

        let mac_tag = compute_mac_with_domain(&self.current_key, 0x01, &entry_hash);
        let next_key = Zeroizing::new(compute_mac_with_domain(
            &self.current_key,
            0x02,
            &seq.to_be_bytes(),
        ));

        // Затирание старого ключа и сдвиг состояния ратчета.
        *self.current_key = *next_key;
        self.prev_hash = entry_hash;
        self.next_seq = next_seq;

        Ok(AuditChainEntry {
            boot_epoch: self.boot_epoch,
            seq,
            timestamp_utc_ms,
            dropped_count,
            event_kind,
            actor,
            payload_jcs,
            prev_entry_hash,
            entry_hash,
            mac_tag,
        })
    }
}

/// Проверяет непрерывную цепочку записей аудита от начального ключа `initial_key` начиная с `seq = 0`.
pub fn verify_audit_chain(
    initial_key: &[u8; 32],
    expected_boot_epoch: u64,
    entries: &[AuditChainEntry],
) -> Result<AuditVerifySummary, CryptoError> {
    verify_audit_chain_from_seq(initial_key, expected_boot_epoch, 0, [0u8; 32], entries)
}

/// Жёсткий верхний предел шагов перемотки ратчета в `verify_audit_chain_from_seq` (защита от CPU DoS).
pub const MAX_AUDIT_CHAIN_FAST_FORWARD: u64 = 1_000_000;

/// Проверяет непрерывный хвост цепочки аудита начиная с `start_seq` и `expected_first_prev_hash`,
/// предварительно прокручивая корневой ключ `initial_key` на `start_seq` шагов (например, после
/// вытеснения старых записей из RAM-кольца `AuditRing`).
pub fn verify_audit_chain_from_seq(
    initial_key: &[u8; 32],
    expected_boot_epoch: u64,
    start_seq: u64,
    expected_first_prev_hash: [u8; 32],
    entries: &[AuditChainEntry],
) -> Result<AuditVerifySummary, CryptoError> {
    if start_seq > MAX_AUDIT_CHAIN_FAST_FORWARD {
        return Err(CryptoError::AuditChainBroken {
            seq: start_seq,
            reason: format!(
                "start_seq ({start_seq}) превышает предел перемотки ({MAX_AUDIT_CHAIN_FAST_FORWARD})"
            ),
        });
    }
    let mut key = Zeroizing::new(*initial_key);
    for seq in 0..start_seq {
        let next_key = Zeroizing::new(compute_mac_with_domain(&key, 0x02, &seq.to_be_bytes()));
        *key = *next_key;
    }

    let mut expected_prev_hash = expected_first_prev_hash;
    let mut total_dropped_reported = 0u64;
    let mut last_seq = None;

    for (idx, entry) in entries.iter().enumerate() {
        let expected_seq =
            start_seq
                .checked_add(idx as u64)
                .ok_or_else(|| CryptoError::AuditChainBroken {
                    seq: entry.seq,
                    reason: "переполнение ожидаемого seq при проверке цепочки".to_owned(),
                })?;
        if entry.boot_epoch != expected_boot_epoch {
            return Err(CryptoError::AuditChainBroken {
                seq: entry.seq,
                reason: format!(
                    "несоответствие boot_epoch: ожидалось {expected_boot_epoch}, получено {}",
                    entry.boot_epoch
                ),
            });
        }
        if entry.seq != expected_seq {
            return Err(CryptoError::AuditChainBroken {
                seq: entry.seq,
                reason: format!("нарушен порядок или пропуск seq: ожидалось {expected_seq}"),
            });
        }
        if entry.prev_entry_hash != expected_prev_hash {
            return Err(CryptoError::AuditChainBroken {
                seq: entry.seq,
                reason: "prev_entry_hash не совпадает с предыдущей записью".to_owned(),
            });
        }

        let recomputed_hash = compute_entry_hash(
            entry.boot_epoch,
            entry.seq,
            entry.timestamp_utc_ms,
            entry.dropped_count,
            &entry.event_kind,
            &entry.actor,
            &entry.payload_jcs,
            &entry.prev_entry_hash,
        )?;
        if recomputed_hash != entry.entry_hash {
            return Err(CryptoError::AuditChainBroken {
                seq: entry.seq,
                reason: "entry_hash не совпадает с содержимым полей".to_owned(),
            });
        }

        let expected_mac = compute_mac_with_domain(&key, 0x01, &entry.entry_hash);
        if !bool::from(expected_mac.ct_eq(&entry.mac_tag)) {
            return Err(CryptoError::AuditChainBroken {
                seq: entry.seq,
                reason: "подделка или повреждение mac_tag (HMAC-SHA256)".to_owned(),
            });
        }

        let next_key = Zeroizing::new(compute_mac_with_domain(
            &key,
            0x02,
            &entry.seq.to_be_bytes(),
        ));
        *key = *next_key;
        expected_prev_hash = entry.entry_hash;
        total_dropped_reported = total_dropped_reported.saturating_add(entry.dropped_count);
        last_seq = Some(entry.seq);
    }

    Ok(AuditVerifySummary {
        boot_epoch: expected_boot_epoch,
        verified_entries: entries.len(),
        last_seq,
        total_dropped_reported,
    })
}

#[allow(clippy::too_many_arguments)]
fn compute_entry_hash(
    boot_epoch: u64,
    seq: u64,
    timestamp_utc_ms: u64,
    dropped_count: u64,
    event_kind: &str,
    actor: &str,
    payload_jcs: &[u8],
    prev_entry_hash: &[u8; 32],
) -> Result<[u8; 32], CryptoError> {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(b"FW-AUDIT-ENTRY-V1");
    update_len_prefixed(&mut ctx, &boot_epoch.to_be_bytes())?;
    update_len_prefixed(&mut ctx, &seq.to_be_bytes())?;
    update_len_prefixed(&mut ctx, &timestamp_utc_ms.to_be_bytes())?;
    update_len_prefixed(&mut ctx, &dropped_count.to_be_bytes())?;
    update_len_prefixed(&mut ctx, event_kind.as_bytes())?;
    update_len_prefixed(&mut ctx, actor.as_bytes())?;
    update_len_prefixed(&mut ctx, payload_jcs)?;
    update_len_prefixed(&mut ctx, prev_entry_hash)?;
    let d = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    Ok(out)
}

fn update_len_prefixed(ctx: &mut digest::Context, field: &[u8]) -> Result<(), CryptoError> {
    let len = u32::try_from(field.len())
        .map_err(|_| CryptoError::MalformedEnvelope("слишком длинное поле аудита".to_owned()))?;
    ctx.update(&len.to_be_bytes());
    ctx.update(field);
    Ok(())
}

fn compute_mac_with_domain(key_bytes: &[u8; 32], domain_byte: u8, data: &[u8]) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key_bytes);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(&[domain_byte]);
    ctx.update(data);
    let tag = ctx.sign();
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forward_secure_ratchet_detects_tampering_and_verifies_anchored_suffix()
    -> Result<(), CryptoError> {
        let initial = Zeroizing::new([0x7Au8; 32]);
        let mut ratchet = AuditRatchet::new(11, initial.clone());

        let e0 = ratchet.append(
            1_700_000_000_000,
            0,
            "COMMIT_APPLY",
            "admin1",
            b"{}".to_vec(),
        )?;
        let e1 = ratchet.append(
            1_700_000_001_000,
            3,
            "AUDIT_RING_OVERFLOW",
            "system",
            b"{}".to_vec(),
        )?;
        let e2 = ratchet.append(1_700_000_002_000, 0, "REVOKE", "admin2", b"{}".to_vec())?;

        // Текущий ключ K_3 не равен начальному ключу K_0
        assert_ne!(ratchet.current_key_for_test(), *initial);

        let summary = verify_audit_chain(&initial, 11, &[e0.clone(), e1.clone(), e2.clone()])?;
        assert_eq!(summary.verified_entries, 3);
        assert_eq!(summary.last_seq, Some(2));
        assert_eq!(summary.total_dropped_reported, 3);

        // Верификация хвоста [e1, e2] после вытеснения e0 с использованием якоря e0.entry_hash
        let suffix =
            verify_audit_chain_from_seq(&initial, 11, 1, e0.entry_hash, &[e1.clone(), e2.clone()])?;
        assert_eq!(suffix.verified_entries, 2);
        assert_eq!(suffix.last_seq, Some(2));

        // Модификация payload прошлой записи обнаруживается сразу на e1
        let mut tampered_e1 = e1.clone();
        tampered_e1.payload_jcs = b"{\"evil\":true}".to_vec();
        assert!(verify_audit_chain(&initial, 11, &[e0.clone(), tampered_e1, e2.clone()]).is_err());

        // Пропуск записи (усечение середины) обнаруживается
        assert!(verify_audit_chain(&initial, 11, &[e0, e2]).is_err());
        Ok(())
    }
}
