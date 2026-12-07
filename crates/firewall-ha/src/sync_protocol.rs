//! Протокол синхронизации HA v2 поверх `WireGuard` / `mTLS` (`<= 1360 Б` кадры, `HA-04`):
//! - жёсткий лимит размера `MAX_HA_SYNC_FRAME_BYTES = 1360` (исключает IP-фрагментацию внутри WireGuard!);
//! - шифрование и аутентификация `ChaCha20-Poly1305` (`aws-lc-rs`) с направленными подключами `HKDF-SHA256`
//!   по `(psk, sender_node_id, sender_epoch_nonce)` и защитой заголовка в AAD;
//! - защита от отражения (`sender_node_id != local_node_id`), повторов (`monotonic seq`),
//!   межзагрузочных повторов (`acked_peer_epoch_nonce == local_epoch_nonce`) и split-brain после рестарта пира!

use std::collections::VecDeque;
use std::net::IpAddr;

use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Salt};
use aws_lc_rs::rand;
use firewall_config::RevocationOverlayV1;
use firewall_netlink::ConntrackEntrySummary;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Жёсткий потолок размера одного кадра синхронизации HA (`<= 1360 Б`, без IP-фрагментации в WireGuard).
pub const MAX_HA_SYNC_FRAME_BYTES: usize = 1360;
const HA_SYNC_MAGIC: &[u8; 4] = b"FWHA";
const HA_SYNC_VERSION_V2: u8 = 2;
/// Фиксированный префикс заголовка v2: magic(4) + ver(1) + flags(1) + sender_epoch(8) + acked_peer_epoch(8) + seq(8) + id_len(1) = 31 Б.
const HA_V2_FIXED_PREFIX_LEN: usize = 31;
const HA_V2_MAX_NODE_ID_LEN: usize = 64;
const HA_V2_CT_LEN_FIELD: usize = 2;
const HA_AEAD_TAG_LEN: usize = 16;
const MAX_RETIRED_PEER_EPOCHS: usize = 16;

struct ChaChaKeyLen;
impl KeyType for ChaChaKeyLen {
    fn len(&self) -> usize {
        32
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HaSyncPayload {
    Heartbeat {
        node_id: String,
        is_active: bool,
        active_rev_id: u64,
        security_epoch: u64,
        sent_at_unix: u64,
    },
    RevisionSyncNotice {
        rev_id: u64,
        security_epoch: u64,
        digest_sha256_hex: String,
    },
    RevocationOverlayDelta {
        overlay: RevocationOverlayV1,
    },
    DynamicSetUpdate {
        set_name: String, // "@posture_quarantine", "@posture_compliant", "@crowdsec_ban"
        cidrs: Vec<IpNet>,
    },
    DnsSnoopDelta {
        domain: String,
        entries: Vec<(IpAddr, u32)>, // (ip, residual_ttl_sec)
    },
    CommitConfirmSync {
        pending_commit_id: Option<String>,
        expires_at_unix: Option<u64>,
    },
    ConntrackUpsert {
        entry: Box<ConntrackEntrySummary>,
    },
    ConntrackDelete {
        ct_id: u32,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedHaSyncFrame {
    pub sender_node_id: String,
    pub sender_epoch_nonce: u64,
    pub acked_peer_epoch_nonce: u64,
    pub seq: u64,
    pub payload: HaSyncPayload,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HaSyncError {
    FrameTooLarge { len: usize, max: usize },
    Truncated,
    InvalidMagicOrVersion,
    InvalidNodeId,
    ReflectedOrWrongPeer { sender_node_id: String },
    AuthTagMismatch,
    ReplaySequence { last_seq: u64, received_seq: u64 },
    ReplayEpoch { epoch: u64 },
    EpochHandshakePending { peer_epoch: u64 },
    Codec(String),
}

impl std::fmt::Display for HaSyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FrameTooLarge { len, max } => {
                write!(f, "HA sync кадр превысил лимит {max} Б ({len} Б)")
            }
            Self::Truncated => write!(f, "усечённый HA sync кадр"),
            Self::InvalidMagicOrVersion => write!(f, "некорректный magic/версия HA sync кадра"),
            Self::InvalidNodeId => write!(f, "некорректный sender_node_id в HA sync кадре"),
            Self::ReflectedOrWrongPeer { sender_node_id } => write!(
                f,
                "отклонён отражённый или посторонний HA sync кадр от '{sender_node_id}'"
            ),
            Self::AuthTagMismatch => write!(f, "неверный AEAD-тег ChaCha20-Poly1305 HA sync кадра"),
            Self::ReplaySequence {
                last_seq,
                received_seq,
            } => write!(
                f,
                "повтор/устаревший seq HA sync кадра: received={received_seq} <= last={last_seq}"
            ),
            Self::ReplayEpoch { epoch } => {
                write!(f, "повтор/откат устаревшей эпохи загрузки HA: {epoch:#x}")
            }
            Self::EpochHandshakePending { peer_epoch } => write!(
                f,
                "ожидается 1-RTT подтверждение локальной эпохи от перезапущенного пира (peer_epoch={peer_epoch:#x})"
            ),
            Self::Codec(m) => write!(f, "ошибка кодека HA sync: {m}"),
        }
    }
}

impl std::error::Error for HaSyncError {}

fn derive_directional_aead_key(
    psk: &Zeroizing<[u8; 32]>,
    sender_node_id: &str,
    sender_epoch_nonce: u64,
) -> Result<LessSafeKey, HaSyncError> {
    let salt = Salt::new(HKDF_SHA256, b"rust-firewall-ha-sync-v2");
    let prk = salt.extract(&psk[..]);
    let epoch_be = sender_epoch_nonce.to_be_bytes();
    let info: [&[u8]; 4] = [b"fw-ha-v2:", sender_node_id.as_bytes(), b":", &epoch_be];
    let okm = prk
        .expand(&info, ChaChaKeyLen)
        .map_err(|_| HaSyncError::Codec("hkdf expand".to_owned()))?;
    let mut raw_key = Zeroizing::new([0u8; 32]);
    okm.fill(&mut raw_key[..])
        .map_err(|_| HaSyncError::Codec("hkdf fill".to_owned()))?;
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &raw_key[..])
        .map_err(|_| HaSyncError::Codec("aead key init".to_owned()))?;
    Ok(LessSafeKey::new(unbound))
}

fn build_aead_nonce(sender_epoch_nonce: u64, seq: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[0..4].copy_from_slice(&sender_epoch_nonce.to_be_bytes()[4..8]);
    n[4..12].copy_from_slice(&seq.to_be_bytes());
    Nonce::assume_unique_for_key(n)
}

fn validate_node_id(node_id: &str) -> Result<(), HaSyncError> {
    if node_id.is_empty()
        || node_id.len() > HA_V2_MAX_NODE_ID_LEN
        || !node_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(HaSyncError::InvalidNodeId);
    }
    Ok(())
}

/// Кодирует и шифрует (`ChaCha20-Poly1305` + `HKDF-SHA256`) кадр синхронизации HA v2 (`<= 1360 Б`)
/// с привязкой к `sender_node_id`, `sender_epoch_nonce` и `acked_peer_epoch_nonce` в AAD.
pub fn encode_ha_sync_frame_v2(
    psk: &Zeroizing<[u8; 32]>,
    sender_node_id: &str,
    sender_epoch_nonce: u64,
    acked_peer_epoch_nonce: u64,
    seq: u64,
    payload: &HaSyncPayload,
) -> Result<Vec<u8>, HaSyncError> {
    validate_node_id(sender_node_id)?;
    if seq == 0 {
        return Err(HaSyncError::Codec("seq обязан быть >= 1".to_owned()));
    }
    let id_bytes = sender_node_id.as_bytes();
    let header_len = HA_V2_FIXED_PREFIX_LEN + id_bytes.len() + HA_V2_CT_LEN_FIELD;
    let mut body = serde_json::to_vec(payload).map_err(|e| HaSyncError::Codec(e.to_string()))?;
    let total_len = header_len + body.len() + HA_AEAD_TAG_LEN;
    if total_len > MAX_HA_SYNC_FRAME_BYTES {
        return Err(HaSyncError::FrameTooLarge {
            len: total_len,
            max: MAX_HA_SYNC_FRAME_BYTES,
        });
    }
    let body_len_u16 = u16::try_from(body.len()).map_err(|_| HaSyncError::FrameTooLarge {
        len: total_len,
        max: MAX_HA_SYNC_FRAME_BYTES,
    })?;
    let id_len_u8 = u8::try_from(id_bytes.len()).map_err(|_| HaSyncError::InvalidNodeId)?;

    let mut frame = Vec::with_capacity(total_len);
    frame.extend_from_slice(HA_SYNC_MAGIC);
    frame.push(HA_SYNC_VERSION_V2);
    frame.push(0u8); // flags
    frame.extend_from_slice(&sender_epoch_nonce.to_be_bytes());
    frame.extend_from_slice(&acked_peer_epoch_nonce.to_be_bytes());
    frame.extend_from_slice(&seq.to_be_bytes());
    frame.push(id_len_u8);
    frame.extend_from_slice(id_bytes);
    frame.extend_from_slice(&body_len_u16.to_be_bytes());

    let key = derive_directional_aead_key(psk, sender_node_id, sender_epoch_nonce)?;
    let nonce = build_aead_nonce(sender_epoch_nonce, seq);
    key.seal_in_place_append_tag(nonce, Aad::from(frame.as_slice()), &mut body)
        .map_err(|_| HaSyncError::Codec("aead seal failed".to_owned()))?;
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Fuzz-безопасный декодер и AEAD-верификатор кадра синхронизации HA v2 (`<= 1360 Б`)
/// с проверкой `sender_node_id != local_node_id` (защита от атак отражения).
pub fn decode_ha_sync_frame_v2(
    psk: &Zeroizing<[u8; 32]>,
    local_node_id: &str,
    expected_peer_node_id: Option<&str>,
    raw: &[u8],
) -> Result<DecodedHaSyncFrame, HaSyncError> {
    if raw.len() > MAX_HA_SYNC_FRAME_BYTES {
        return Err(HaSyncError::FrameTooLarge {
            len: raw.len(),
            max: MAX_HA_SYNC_FRAME_BYTES,
        });
    }
    if raw.len() < HA_V2_FIXED_PREFIX_LEN + 1 + HA_V2_CT_LEN_FIELD + HA_AEAD_TAG_LEN {
        return Err(HaSyncError::Truncated);
    }
    if &raw[0..4] != HA_SYNC_MAGIC || raw[4] != HA_SYNC_VERSION_V2 || raw[5] != 0 {
        return Err(HaSyncError::InvalidMagicOrVersion);
    }
    let sender_epoch_nonce = u64::from_be_bytes([
        raw[6], raw[7], raw[8], raw[9], raw[10], raw[11], raw[12], raw[13],
    ]);
    let acked_peer_epoch_nonce = u64::from_be_bytes([
        raw[14], raw[15], raw[16], raw[17], raw[18], raw[19], raw[20], raw[21],
    ]);
    let seq = u64::from_be_bytes([
        raw[22], raw[23], raw[24], raw[25], raw[26], raw[27], raw[28], raw[29],
    ]);
    let id_len = usize::from(raw[30]);
    if id_len == 0 || id_len > HA_V2_MAX_NODE_ID_LEN {
        return Err(HaSyncError::InvalidNodeId);
    }
    let header_len = HA_V2_FIXED_PREFIX_LEN + id_len + HA_V2_CT_LEN_FIELD;
    if raw.len() < header_len + HA_AEAD_TAG_LEN {
        return Err(HaSyncError::Truncated);
    }
    let sender_node_id =
        std::str::from_utf8(&raw[HA_V2_FIXED_PREFIX_LEN..HA_V2_FIXED_PREFIX_LEN + id_len])
            .map_err(|_| HaSyncError::InvalidNodeId)?;
    validate_node_id(sender_node_id)?;

    let body_len = usize::from(u16::from_be_bytes([
        raw[header_len - 2],
        raw[header_len - 1],
    ]));
    let expected_total = header_len + body_len + HA_AEAD_TAG_LEN;
    if raw.len() != expected_total {
        return Err(HaSyncError::Truncated);
    }

    // Защита от отражения (reflection) и подмены отправителя
    if sender_node_id == local_node_id
        || expected_peer_node_id.is_some_and(|exp| sender_node_id != exp)
    {
        return Err(HaSyncError::ReflectedOrWrongPeer {
            sender_node_id: sender_node_id.to_owned(),
        });
    }

    let aad = &raw[..header_len];
    let key = derive_directional_aead_key(psk, sender_node_id, sender_epoch_nonce)?;
    let nonce = build_aead_nonce(sender_epoch_nonce, seq);
    let mut in_out = raw[header_len..].to_vec();
    let plaintext = key
        .open_in_place(nonce, Aad::from(aad), &mut in_out)
        .map_err(|_| HaSyncError::AuthTagMismatch)?;

    let payload: HaSyncPayload =
        serde_json::from_slice(plaintext).map_err(|e| HaSyncError::Codec(e.to_string()))?;

    Ok(DecodedHaSyncFrame {
        sender_node_id: sender_node_id.to_owned(),
        sender_epoch_nonce,
        acked_peer_epoch_nonce,
        seq,
        payload,
    })
}

/// Состояние HA-сеанса синхронизации с защитой от отражения, повторов (64-пакетное скользящее окно),
/// ротацией `local_epoch_nonce` при смене эпохи пира (защита от cross-boot replay после >16 рестартов)
/// и автоматическим 1-RTT восстановлением без split-brain.
pub struct HaSyncSession {
    local_node_id: String,
    expected_peer_node_id: Option<String>,
    psk: Zeroizing<[u8; 32]>,
    local_epoch_nonce: u64,
    tx_seq: u64,
    pending_peer_epoch_nonce: Option<u64>,
    active_peer_epoch_nonce: Option<u64>,
    last_verified_seq: u64,
    /// 64-битное скользящее анти-replay окно (бит 0 = `last_verified_seq`, бит `d` = `last_verified_seq - d`).
    replay_bitmap: u64,
    retired_peer_epochs: VecDeque<u64>,
}

fn generate_nonzero_epoch_nonce() -> Result<u64, HaSyncError> {
    let mut buf = [0u8; 8];
    rand::fill(&mut buf).map_err(|_| HaSyncError::Codec("csprng error".to_owned()))?;
    Ok(u64::from_be_bytes(buf).max(1))
}

impl HaSyncSession {
    pub fn new(
        local_node_id: String,
        expected_peer_node_id: Option<String>,
        psk: Zeroizing<[u8; 32]>,
    ) -> Result<Self, HaSyncError> {
        validate_node_id(&local_node_id)?;
        if let Some(ref peer_id) = expected_peer_node_id {
            validate_node_id(peer_id)?;
        }
        let epoch = generate_nonzero_epoch_nonce()?;
        Ok(Self {
            local_node_id,
            expected_peer_node_id,
            psk,
            local_epoch_nonce: epoch,
            tx_seq: 1,
            pending_peer_epoch_nonce: None,
            active_peer_epoch_nonce: None,
            last_verified_seq: 0,
            replay_bitmap: 0,
            retired_peer_epochs: VecDeque::with_capacity(MAX_RETIRED_PEER_EPOCHS),
        })
    }

    #[must_use]
    pub const fn local_epoch_nonce(&self) -> u64 {
        self.local_epoch_nonce
    }

    /// Шифрует и подписывает следующий исходящий кадр (автоматически эхо-подтверждая эпоху пира).
    pub fn seal_next(&mut self, payload: &HaSyncPayload) -> Result<Vec<u8>, HaSyncError> {
        let seq = self.tx_seq;
        self.tx_seq = self.tx_seq.saturating_add(1);
        let acked_peer = self
            .pending_peer_epoch_nonce
            .or(self.active_peer_epoch_nonce)
            .unwrap_or(0);
        encode_ha_sync_frame_v2(
            &self.psk,
            &self.local_node_id,
            self.local_epoch_nonce,
            acked_peer,
            seq,
            payload,
        )
    }

    /// Проверяет и расшифровывает входящий кадр пира:
    /// - отклоняет отражённые кадры (`sender_node_id == local_node_id`) и ошибки AEAD;
    /// - в рамках активной эпохи пира применяет 64-пакетное скользящее окно анти-replay (`replay_bitmap`);
    /// - при новой эпохе пира (например, после рестарта отправителя с `tx_seq = 1`) требует
    ///   подтверждения `acked_peer_epoch_nonce == self.local_epoch_nonce` (защита от old-boot replay),
    ///   запрещает откат к `retired_peer_epochs` и ротирует `local_epoch_nonce` при смене эпохи
    ///   (исключая cross-boot replay даже после >16 рестартов пира).
    pub fn open_from_peer(&mut self, raw: &[u8]) -> Result<DecodedHaSyncFrame, HaSyncError> {
        let frame = decode_ha_sync_frame_v2(
            &self.psk,
            &self.local_node_id,
            self.expected_peer_node_id.as_deref(),
            raw,
        )?;
        if frame.sender_epoch_nonce == 0 || frame.seq == 0 {
            return Err(HaSyncError::InvalidMagicOrVersion);
        }

        if self.active_peer_epoch_nonce == Some(frame.sender_epoch_nonce) {
            if frame.seq > self.last_verified_seq {
                let diff = frame.seq - self.last_verified_seq;
                if diff >= 64 {
                    self.replay_bitmap = 1u64;
                } else {
                    self.replay_bitmap = (self.replay_bitmap << diff) | 1u64;
                }
                self.last_verified_seq = frame.seq;
            } else {
                let diff = self.last_verified_seq - frame.seq;
                if diff >= 64 || (self.replay_bitmap & (1u64 << diff)) != 0 {
                    return Err(HaSyncError::ReplaySequence {
                        last_seq: self.last_verified_seq,
                        received_seq: frame.seq,
                    });
                }
                self.replay_bitmap |= 1u64 << diff;
            }
            // Валидный трафик активной эпохи сбрасывает случайный pending-эхо (защита от отравления acked_peer).
            self.pending_peer_epoch_nonce = None;
            return Ok(frame);
        }

        // Новая или сменившаяся эпоха пира
        if self.retired_peer_epochs.contains(&frame.sender_epoch_nonce) {
            return Err(HaSyncError::ReplayEpoch {
                epoch: frame.sender_epoch_nonce,
            });
        }

        if frame.acked_peer_epoch_nonce != self.local_epoch_nonce {
            // Запоминаем неподтверждённую эпоху пира только после успешной AEAD-аутентификации,
            // чтобы в следующем исходящем Heartbeat подтвердить её свежим `local_epoch_nonce`.
            self.pending_peer_epoch_nonce = Some(frame.sender_epoch_nonce);
            return Err(HaSyncError::EpochHandshakePending {
                peer_epoch: frame.sender_epoch_nonce,
            });
        }

        if let Some(prev_epoch) = self
            .active_peer_epoch_nonce
            .replace(frame.sender_epoch_nonce)
        {
            if self.retired_peer_epochs.len() >= MAX_RETIRED_PEER_EPOCHS {
                self.retired_peer_epochs.pop_front();
                // При вытеснении самой старой эпохи из `retired_peer_epochs` ротируем `local_epoch_nonce`:
                // все ранее перехваченные кадры со старым `acked_peer_epoch_nonce` навсегда теряют силу,
                // при этом ротация происходит не чаще 1 раза в `MAX_RETIRED_PEER_EPOCHS` рестартов (без ping-pong).
                let mut rotated = generate_nonzero_epoch_nonce()?;
                if rotated == self.local_epoch_nonce {
                    rotated = rotated.wrapping_add(1).max(1);
                }
                self.local_epoch_nonce = rotated;
                self.tx_seq = 1;
            }
            self.retired_peer_epochs.push_back(prev_epoch);
        }
        self.pending_peer_epoch_nonce = None;
        self.last_verified_seq = frame.seq;
        self.replay_bitmap = 1u64;
        Ok(frame)
    }
}

/// Совместимая обёртка кодирования v2 AEAD кадра (для одиночных тестов / fuzz-целей).
pub fn encode_ha_sync_frame(
    psk: &Zeroizing<[u8; 32]>,
    seq: u64,
    payload: &HaSyncPayload,
) -> Result<Vec<u8>, HaSyncError> {
    encode_ha_sync_frame_v2(psk, "node-a", 1, 1, seq, payload)
}

/// Совместимая обёртка декодирования v2 AEAD кадра (для одиночных тестов / fuzz-целей).
pub fn decode_ha_sync_frame(
    psk: &Zeroizing<[u8; 32]>,
    raw: &[u8],
    last_verified_seq: Option<u64>,
) -> Result<DecodedHaSyncFrame, HaSyncError> {
    let frame = decode_ha_sync_frame_v2(psk, "node-b", None, raw)?;
    if let Some(prev) = last_verified_seq
        && frame.seq <= prev
    {
        return Err(HaSyncError::ReplaySequence {
            last_seq: prev,
            received_seq: frame.seq,
        });
    }
    Ok(frame)
}
