//! Прямой приём `Signed Posture & Quarantine Feed` (`ZTNA-01`, `XDR-01`) и per-node
//! `OpenID SSF Poll` (RFC 8936, `NHI-01` / `XDR-02`):
//! - ОБЯЗАТЕЛЬНАЯ проверка гибридной подписи `Ed25519 + ML-DSA-65` над сырыми байтами
//!   конверта СТРОГО ДО вызова `serde_json::from_slice`!
//! - контроль монотонной последовательности `monotonic_sequence`, свежести `max_age_sec`,
//!   вычитания `never_block_allowlist` и `blast_radius_max_quarantine_percent <= 5%`;
//! - возврат списка новых карантинных CIDR для синхронного `FlushConntrackByCidrs` (`SLA <= 10 с`);
//! - независимый `OpenID SSF Poll` на каждый узел кластера (`stream_node_a` / `stream_node_b`).

use std::collections::{BTreeSet, HashSet, VecDeque};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, ED25519, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use firewall_crypto::{HybridKeyPair, HybridPublicKey, SignedJcsEnvelope, verify_envelope};
use firewall_ti_ingestor::subtract_cidr_list;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::time_floor::current_unix_sec;

/// Предохранитель максимального радиуса поражения карантина по умолчанию (`<= 5%`).
pub const DEFAULT_BLAST_RADIUS_MAX_PERCENT: u8 = 5;
/// Домен криптографического разделения для гибридной подписи `Posture & Quarantine Feed`.
pub const POSTURE_FEED_DOMAIN: &str = "rust-firewall:posture-feed:v1";

/// Внешний подписанный конверт Posture Feed (`Ed25519 + ML-DSA-65` над сырыми base64-байтами ДО JSON-парсинга!).
pub type SignedPostureEnvelope = SignedJcsEnvelope;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostureFeedHeader {
    pub monotonic_sequence: u64,
    pub issued_at_unix: u64,
}

/// Внутренняя полезная нагрузка Posture & Quarantine Feed (десериализуется СТРОГО ПОСЛЕ проверки подписи).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostureFeedPayload {
    pub monotonic_sequence: u64,
    pub issued_at_unix: u64,
    pub total_managed_endpoints: u32,
    pub compliant_cidrs: Vec<IpNet>,
    pub quarantine_cidrs: Vec<IpNet>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PostureError {
    InvalidBase64(String),
    SignatureInvalid(String),
    MalformedPayload(String),
    StaleSequence {
        last: u64,
        received: u64,
    },
    ExpiredFeed {
        issued_at: u64,
        now: u64,
        max_age_sec: u64,
    },
    BlastRadiusExceeded {
        quarantine_count: usize,
        total_managed: u32,
        max_percent: u8,
    },
}

impl std::fmt::Display for PostureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidBase64(m) => write!(f, "некорректный base64 Posture-конверта: {m}"),
            Self::SignatureInvalid(m) => {
                write!(
                    f,
                    "ОТКЛОНЕНО ДО JSON-ПАРСИНГА: невалидная гибридная подпись Ed25519+ML-DSA-65: {m}"
                )
            }
            Self::MalformedPayload(m) => write!(f, "повреждённый JSON Posture Feed: {m}"),
            Self::StaleSequence { last, received } => {
                write!(
                    f,
                    "replay/устаревший monotonic_sequence Posture Feed: received={received} <= last={last}"
                )
            }
            Self::ExpiredFeed {
                issued_at,
                now,
                max_age_sec,
            } => write!(
                f,
                "просроченный Posture Feed: issued_at={issued_at}, now={now}, max_age={max_age_sec}s"
            ),
            Self::BlastRadiusExceeded {
                quarantine_count,
                total_managed,
                max_percent,
            } => write!(
                f,
                "POSTURE_BLAST_RADIUS_EXCEEDED: попытка поместить {quarantine_count} из {total_managed} узлов в карантин (> {max_percent}%)"
            ),
        }
    }
}

impl std::error::Error for PostureError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PostureApplyResult {
    pub sequence: u64,
    pub compliant_cidrs: Vec<IpNet>,
    pub quarantine_cidrs: Vec<IpNet>,
    /// Новые карантинные CIDR для немедленного синхронного `FlushConntrackByCidrs` (`SLA <= 10 с`).
    pub newly_quarantined_for_ct_flush: Vec<IpNet>,
}

/// Движок проверки и применения `Signed Posture & Quarantine Feed`.
pub struct PostureFeedEngine {
    trusted_pubkey: HybridPublicKey,
    never_block_allowlist: Vec<IpNet>,
    max_age_sec: u64,
    blast_radius_max_percent: u8,
    last_sequence: u64,
    active_compliant: Vec<IpNet>,
    active_quarantine: Vec<IpNet>,
}

impl PostureFeedEngine {
    #[must_use]
    pub fn new(
        trusted_pubkey: HybridPublicKey,
        never_block_allowlist: Vec<IpNet>,
        max_age_sec: u64,
        blast_radius_max_percent: u8,
    ) -> Self {
        Self {
            trusted_pubkey,
            never_block_allowlist,
            max_age_sec: max_age_sec.clamp(30, 3600),
            blast_radius_max_percent: blast_radius_max_percent.clamp(1, 25),
            last_sequence: 0,
            active_compliant: Vec::new(),
            active_quarantine: Vec::new(),
        }
    }

    /// Текущее число активных карантинных CIDR (для `/api/v1/runtime/status`).
    #[must_use]
    pub fn quarantine_count(&self) -> usize {
        self.active_quarantine.len()
    }

    /// Проверяет ОБЕ подписи (`Ed25519 + ML-DSA-65`) над сырыми байтами конверта ДО десериализации JSON,
    /// затем валидирует `monotonic_sequence`, `max_age_sec`, вычитает `never_block_allowlist`
    /// и проверяет `blast_radius_max_quarantine_percent`.
    pub fn ingest_signed_envelope(
        &mut self,
        envelope: &SignedPostureEnvelope,
        now_unix: u64,
    ) -> Result<PostureApplyResult, PostureError> {
        // КРИТИЧЕСКИЙ ИНВАРИАНТ (`ZTNA-01`): проверяем ОБЕ подписи Ed25519 + ML-DSA-65
        // над сырыми байтами ДО вызова `serde_json::from_slice`!
        let verified = verify_envelope(envelope, POSTURE_FEED_DOMAIN, &self.trusted_pubkey)
            .map_err(|e| PostureError::SignatureInvalid(e.to_string()))?;

        let payload: PostureFeedPayload = serde_json::from_slice(&verified.payload_jcs)
            .map_err(|e| PostureError::MalformedPayload(e.to_string()))?;

        if payload.monotonic_sequence <= self.last_sequence {
            return Err(PostureError::StaleSequence {
                last: self.last_sequence,
                received: payload.monotonic_sequence,
            });
        }
        if now_unix.saturating_sub(payload.issued_at_unix) > self.max_age_sec {
            return Err(PostureError::ExpiredFeed {
                issued_at: payload.issued_at_unix,
                now: now_unix,
                max_age_sec: self.max_age_sec,
            });
        }

        let sanitized_quarantine =
            subtract_cidr_list(&payload.quarantine_cidrs, &self.never_block_allowlist);

        if payload.total_managed_endpoints > 0 {
            let pct = sanitized_quarantine.len().saturating_mul(100)
                / usize::try_from(payload.total_managed_endpoints).unwrap_or(1);
            if pct > usize::from(self.blast_radius_max_percent) {
                return Err(PostureError::BlastRadiusExceeded {
                    quarantine_count: sanitized_quarantine.len(),
                    total_managed: payload.total_managed_endpoints,
                    max_percent: self.blast_radius_max_percent,
                });
            }
        }

        let prev_set: BTreeSet<IpNet> = self.active_quarantine.iter().copied().collect();
        let newly_quarantined_for_ct_flush: Vec<IpNet> = sanitized_quarantine
            .iter()
            .copied()
            .filter(|c| !prev_set.contains(c))
            .collect();

        self.last_sequence = payload.monotonic_sequence;
        self.active_compliant = payload.compliant_cidrs.clone();
        self.active_quarantine = sanitized_quarantine.clone();

        Ok(PostureApplyResult {
            sequence: payload.monotonic_sequence,
            compliant_cidrs: payload.compliant_cidrs,
            quarantine_cidrs: sanitized_quarantine,
            newly_quarantined_for_ct_flush,
        })
    }

    #[must_use]
    pub fn active_quarantine(&self) -> &[IpNet] {
        &self.active_quarantine
    }
}

/// Упаковывает и подписывает `PostureFeedPayload` гибридным ключом `Ed25519 + ML-DSA-65` (RFC 8785 JCS).
pub fn sign_posture_payload(
    signer: &HybridKeyPair,
    payload: &PostureFeedPayload,
) -> Result<SignedPostureEnvelope, String> {
    let hdr = PostureFeedHeader {
        monotonic_sequence: payload.monotonic_sequence,
        issued_at_unix: payload.issued_at_unix,
    };
    signer
        .sign_jcs(POSTURE_FEED_DOMAIN, &hdr, payload)
        .map_err(|e| format!("hybrid sign posture: {e}"))
}

// ============================================================================
// Per-node OpenID Shared Signals Framework (SSF) Poll (RFC 8936, `XDR-02`)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsfRevocationEvent {
    pub jti: String,
    pub stream_id: String,
    pub subject: String,
    pub event_uri: String,
    pub issued_at_unix: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SsfVerifyAlg {
    Ed25519,
    EcdsaP256,
}

/// Независимый per-node трекер `OpenID SSF Poll` (`stream_node_a` vs `stream_node_b`),
/// гарантирующий, что узлы HA не «воруют» друг у друга события отзыва (`ACK` раздельный!)
/// и строго проверяющий криптографическую подпись JWS (`EdDSA`/`ES256`), `iss`, `aud` и `exp`.
pub struct PerNodeSsfTracker {
    pub node_stream_id: String,
    seen_jtis: HashSet<String>,
    jti_order: VecDeque<String>,
    verifier: Option<(SsfVerifyAlg, Vec<u8>)>,
    expected_issuer: Option<String>,
    expected_audience: Option<String>,
}

impl PerNodeSsfTracker {
    #[must_use]
    pub fn new(node_stream_id: impl Into<String>) -> Self {
        Self {
            node_stream_id: node_stream_id.into(),
            seen_jtis: HashSet::new(),
            jti_order: VecDeque::new(),
            verifier: None,
            expected_issuer: None,
            expected_audience: None,
        }
    }

    /// Настраивает криптографический ключ проверки JWS (`Ed25519` / `P-256`) и ожидаемые `iss`/`aud`.
    #[must_use]
    pub fn with_verifier(
        mut self,
        alg: SsfVerifyAlg,
        public_key_bytes: Vec<u8>,
        expected_issuer: Option<String>,
        expected_audience: Option<String>,
    ) -> Self {
        self.verifier = Some((alg, public_key_bytes));
        self.expected_issuer = expected_issuer;
        self.expected_audience = expected_audience;
        self
    }

    /// Число обработанных уникальных `jti` в окне анти-replay SSF (для `/api/v1/runtime/status`).
    #[must_use]
    pub fn seen_jtis_len(&self) -> usize {
        self.seen_jtis.len()
    }

    /// Разбирает ответ `SSF Poll` (`{"sets": {"<jti>": "<jwt>", ...}}`), строго проверяет подпись JWS
    /// и возвращает список новых отозванных субъектов для мгновенного обрыва SSE/сессий (`SLA <= 10 с`).
    pub fn process_poll_response_json(
        &mut self,
        body: &[u8],
    ) -> Result<Vec<SsfRevocationEvent>, String> {
        let Some((alg, pubkey)) = self.verifier.as_ref() else {
            return Err(
                "SSF JWS verifier не настроен: неподписанные/непроверенные SET отклонены fail-closed"
                    .to_owned(),
            );
        };
        let root: serde_json::Value =
            serde_json::from_slice(body).map_err(|e| format!("SSF JSON: {e}"))?;
        let Some(sets) = root.get("sets").and_then(serde_json::Value::as_object) else {
            return Ok(Vec::new());
        };
        let now_unix = current_unix_sec();
        let mut events = Vec::new();
        for (jti, val) in sets {
            if self.seen_jtis.contains(jti) {
                continue;
            }
            let Some(jwt) = val.as_str() else {
                continue;
            };
            if let Some(ev) = verify_and_parse_ssf_set_claims(
                &self.node_stream_id,
                jti,
                jwt,
                *alg,
                pubkey,
                self.expected_issuer.as_deref(),
                self.expected_audience.as_deref(),
                now_unix,
            ) {
                if self.seen_jtis.len() >= 16_384
                    && let Some(oldest) = self.jti_order.pop_front()
                {
                    self.seen_jtis.remove(&oldest);
                }
                self.seen_jtis.insert(jti.clone());
                self.jti_order.push_back(jti.clone());
                events.push(ev);
            }
        }
        Ok(events)
    }

    /// Строит JSON-тело запроса `SSF Poll` с `ack` только уже обработанных данным узлом `jti`.
    #[must_use]
    pub fn build_poll_request_json(&self, ack_jtis: &[String]) -> serde_json::Value {
        serde_json::json!({
            "stream_id": self.node_stream_id,
            "returnImmediately": true,
            "maxEvents": 64,
            "ack": ack_jtis,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_and_parse_ssf_set_claims(
    stream_id: &str,
    jti: &str,
    jwt: &str,
    alg: SsfVerifyAlg,
    pubkey: &[u8],
    expected_issuer: Option<&str>,
    expected_audience: Option<&str>,
    now_unix: u64,
) -> Option<SsfRevocationEvent> {
    let mut parts = jwt.split('.');
    let hdr_b64 = parts.next()?;
    let payload_b64 = parts.next()?;
    let sig_b64 = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    let hdr_bytes = URL_SAFE_NO_PAD.decode(hdr_b64.as_bytes()).ok()?;
    let hdr: serde_json::Value = serde_json::from_slice(&hdr_bytes).ok()?;
    let hdr_alg = hdr.get("alg").and_then(serde_json::Value::as_str)?;
    let expected_alg = match alg {
        SsfVerifyAlg::Ed25519 => "EdDSA",
        SsfVerifyAlg::EcdsaP256 => "ES256",
    };
    if hdr_alg != expected_alg {
        return None;
    }

    let sig_bytes = URL_SAFE_NO_PAD.decode(sig_b64.as_bytes()).ok()?;
    let signing_input = format!("{hdr_b64}.{payload_b64}");
    match alg {
        SsfVerifyAlg::Ed25519 => {
            let verifier = UnparsedPublicKey::new(&ED25519, pubkey);
            verifier.verify(signing_input.as_bytes(), &sig_bytes).ok()?;
        }
        SsfVerifyAlg::EcdsaP256 => {
            let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, pubkey);
            verifier.verify(signing_input.as_bytes(), &sig_bytes).ok()?;
        }
    }

    let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64.as_bytes()).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&payload_bytes).ok()?;

    if let Some(exp_iss) = expected_issuer
        && claims.get("iss").and_then(serde_json::Value::as_str) != Some(exp_iss)
    {
        return None;
    }
    if let Some(exp_aud) = expected_audience {
        let aud_ok = match claims.get("aud") {
            Some(serde_json::Value::String(s)) => s == exp_aud,
            Some(serde_json::Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some(exp_aud)),
            _ => false,
        };
        if !aud_ok {
            return None;
        }
    }
    if let Some(exp) = claims.get("exp").and_then(serde_json::Value::as_u64)
        && now_unix > exp.saturating_add(30)
    {
        return None;
    }

    let iat = claims
        .get("iat")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let events_obj = claims.get("events")?.as_object()?;
    for (uri, body) in events_obj {
        if uri.contains("session-revoked")
            || uri.contains("credential-change")
            || uri.contains("token-claims-change")
            || uri.contains("assurance-level-change")
        {
            let sub = body
                .get("subject")
                .and_then(|s| {
                    s.get("email")
                        .or_else(|| s.get("sub"))
                        .or_else(|| s.get("id"))
                })
                .and_then(serde_json::Value::as_str)
                .or_else(|| claims.get("sub").and_then(serde_json::Value::as_str))?;
            return Some(SsfRevocationEvent {
                jti: jti.to_owned(),
                stream_id: stream_id.to_owned(),
                subject: sub.to_owned(),
                event_uri: uri.clone(),
                issued_at_unix: iat,
            });
        }
    }
    None
}
