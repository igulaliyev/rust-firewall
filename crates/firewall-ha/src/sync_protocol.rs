//! Протокол синхронизации HA поверх `WireGuard` / `mTLS` (`<= 1360 Б` кадры, `HA-04`):
//! - жёсткий лимит размера `MAX_HA_SYNC_FRAME_BYTES = 1360` (исключает IP-фрагментацию внутри WireGuard!);
//! - аутентификация `HMAC-SHA256` (`aws-lc-rs`) + защита от повторов по `monotonic_seq`;
//! - репликация: подписанные ревизии, `security_epoch`, `RevocationOverlayV1`, `@posture_*`,
//!   `@crowdsec_ban`, `dns_snoop_ip` (с остаточным TTL), активный `commit-confirm` и дельты `conntrack`.

use std::net::IpAddr;

use aws_lc_rs::hmac;
use firewall_config::RevocationOverlayV1;
use firewall_netlink::ConntrackEntrySummary;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Жёсткий потолок размера одного кадра синхронизации HA (`<= 1360 Б`, без IP-фрагментации в WireGuard).
pub const MAX_HA_SYNC_FRAME_BYTES: usize = 1360;
const HA_SYNC_MAGIC: &[u8; 4] = b"FWHA";
const HA_SYNC_VERSION: u8 = 1;
const HA_HEADER_LEN: usize = 4 + 1 + 8 + 2; // magic(4) + ver(1) + seq(8) + payload_len(2)
const HA_TAG_LEN: usize = 32; // HMAC-SHA256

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
    pub seq: u64,
    pub payload: HaSyncPayload,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HaSyncError {
    FrameTooLarge { len: usize, max: usize },
    Truncated,
    InvalidMagicOrVersion,
    AuthTagMismatch,
    ReplaySequence { last_seq: u64, received_seq: u64 },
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
            Self::AuthTagMismatch => write!(f, "неверная HMAC-SHA256 подпись HA sync кадра"),
            Self::ReplaySequence {
                last_seq,
                received_seq,
            } => write!(
                f,
                "повтор/устаревший seq HA sync кадра: received={received_seq} <= last={last_seq}"
            ),
            Self::Codec(m) => write!(f, "ошибка кодека HA sync: {m}"),
        }
    }
}

impl std::error::Error for HaSyncError {}

/// Кодирует и подписывает (`HMAC-SHA256`) кадр синхронизации HA, строго гарантируя `len <= 1360 Б`.
pub fn encode_ha_sync_frame(
    psk: &Zeroizing<[u8; 32]>,
    seq: u64,
    payload: &HaSyncPayload,
) -> Result<Vec<u8>, HaSyncError> {
    let body = serde_json::to_vec(payload).map_err(|e| HaSyncError::Codec(e.to_string()))?;
    let total_len = HA_HEADER_LEN + body.len() + HA_TAG_LEN;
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

    let mut frame = Vec::with_capacity(total_len);
    frame.extend_from_slice(HA_SYNC_MAGIC);
    frame.push(HA_SYNC_VERSION);
    frame.extend_from_slice(&seq.to_be_bytes());
    frame.extend_from_slice(&body_len_u16.to_be_bytes());
    frame.extend_from_slice(&body);

    let key = hmac::Key::new(hmac::HMAC_SHA256, &psk[..]);
    let tag = hmac::sign(&key, &frame);
    frame.extend_from_slice(tag.as_ref());
    Ok(frame)
}

/// Fuzz-безопасный декодер и верификатор кадра синхронизации HA (`<= 1360 Б`).
pub fn decode_ha_sync_frame(
    psk: &Zeroizing<[u8; 32]>,
    raw: &[u8],
    last_verified_seq: Option<u64>,
) -> Result<DecodedHaSyncFrame, HaSyncError> {
    if raw.len() > MAX_HA_SYNC_FRAME_BYTES {
        return Err(HaSyncError::FrameTooLarge {
            len: raw.len(),
            max: MAX_HA_SYNC_FRAME_BYTES,
        });
    }
    if raw.len() < HA_HEADER_LEN + HA_TAG_LEN {
        return Err(HaSyncError::Truncated);
    }
    if &raw[0..4] != HA_SYNC_MAGIC || raw[4] != HA_SYNC_VERSION {
        return Err(HaSyncError::InvalidMagicOrVersion);
    }
    let seq = u64::from_be_bytes([
        raw[5], raw[6], raw[7], raw[8], raw[9], raw[10], raw[11], raw[12],
    ]);
    let body_len = usize::from(u16::from_be_bytes([raw[13], raw[14]]));
    let expected_total = HA_HEADER_LEN + body_len + HA_TAG_LEN;
    if raw.len() != expected_total {
        return Err(HaSyncError::Truncated);
    }

    let signed_part = &raw[..HA_HEADER_LEN + body_len];
    let tag_part = &raw[HA_HEADER_LEN + body_len..];
    let key = hmac::Key::new(hmac::HMAC_SHA256, &psk[..]);
    hmac::verify(&key, signed_part, tag_part).map_err(|_| HaSyncError::AuthTagMismatch)?;

    if let Some(prev) = last_verified_seq
        && seq <= prev
    {
        return Err(HaSyncError::ReplaySequence {
            last_seq: prev,
            received_seq: seq,
        });
    }

    let payload: HaSyncPayload =
        serde_json::from_slice(&raw[HA_HEADER_LEN..HA_HEADER_LEN + body_len])
            .map_err(|e| HaSyncError::Codec(e.to_string()))?;

    Ok(DecodedHaSyncFrame { seq, payload })
}
