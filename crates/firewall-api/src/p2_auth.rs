//! P2 Криптографическая привязка сессий и токенов (`AUTH-02 P2`):
//! - **W3C DBSC (`Device Bound Session Credentials`)** в режиме `Disabled | Opportunistic | Required`
//!   поверх обязательной `RFC 8705 x5t#S256` mTLS-привязки (`Sec-Session-Registration`,
//!   одноразовый `Sec-Session-Challenge`, JWS PoP `ES256`/`EdDSA`/`ML-DSA-65`);
//! - **RFC 9449 DPoP (`Demonstrating Proof-of-Possession`)** в режиме `Disabled | Opportunistic | Required`:
//!   compact JWS (`<= 8192 Б`), `typ == "dpop+jwt"`, `alg` (`EdDSA`/`ES256`), RFC 7638 JWK thumbprint (`jkt`),
//!   `htm`, нормализованный `htu` (без query/fragment), `ath == URL_SAFE_NO_PAD(SHA-256(token))`,
//!   окно `iat ± 30с`, ограниченный анти-replay кэш `jti` (`<= 16_384`) и двойная привязка `cnf.jkt + cnf.x5t#S256`.

use std::collections::{BTreeMap, VecDeque};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest;
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ED25519, ML_DSA_65, ML_DSA_65_SIGNING, UnparsedPublicKey,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use firewall_config::parse_strict_json;
use serde::{Deserialize, Serialize};

/// Максимальный размер DPoP / DBSC compact JWS (8 КиБ).
pub const MAX_DPOP_PROOF_BYTES: usize = 8192;
/// Допустимое отклонение метки времени `iat` в DPoP / DBSC proof (секунды).
pub const DPOP_IAT_SKEW_SECS: u64 = 30;
/// TTL записи в анти-replay кэше `jti` (секунды).
pub const DPOP_JTI_TTL_SECS: u64 = 120;
/// TTL одноразового `Sec-Session-Challenge` для DBSC (секунды).
pub const DBSC_CHALLENGE_TTL_SECS: u64 = 120;
/// Жёсткий потолок всех in-memory таблиц P2 auth (защита от OOM).
pub const MAX_P2_AUTH_ENTRIES: usize = 16_384;

/// Алгоритм ключа устройства W3C DBSC.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DbscKeyAlg {
    Es256,
    EdDsa,
    MlDsa65,
}

/// Зарегистрированная DBSC-привязка к активной сессии и mTLS-сертификату.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbscBoundSession {
    pub dbsc_session_id: String,
    pub auth_session_id: String,
    pub username: String,
    pub algorithm: DbscKeyAlg,
    pub public_key_bytes: Vec<u8>,
    pub key_thumbprint: String,
    pub bound_x5t_s256: Option<String>,
    pub created_at_unix: u64,
    pub last_refreshed_unix: u64,
}

/// Одноразовый `Sec-Session-Challenge`, выданный конкретной сессии.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingDbscChallenge {
    pub challenge: String,
    pub auth_session_id: String,
    pub expires_at_unix: u64,
}

/// Результат успешной проверки `RFC 9449 DPoP` proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DpopVerificationResult {
    pub jkt: String,
    pub jti: String,
    pub alg: String,
    pub htm: String,
    pub htu: String,
    pub iat: u64,
    pub ath: Option<String>,
}

/// Хранилище состояния W3C DBSC и RFC 9449 DPoP с жёсткими лимитами памяти (`<= 16_384`).
#[derive(Clone, Debug, Default)]
pub struct P2AuthState {
    pub dbsc_challenges: BTreeMap<String, PendingDbscChallenge>,
    pub dbsc_sessions_by_auth_sid: BTreeMap<String, DbscBoundSession>,
    /// Анти-replay кэш `jti -> expires_at_unix` для DPoP (`<= 16_384`).
    pub dpop_jti_cache: BTreeMap<String, u64>,
    /// Очередь истечения `(expires_at_unix, jti)` в хронологическом порядке (исключает лексикографическое вытеснение).
    dpop_jti_order: VecDeque<(u64, String)>,
}

impl P2AuthState {
    /// Формирует HTTP-заголовок `Sec-Session-Registration` (Structured Fields) для W3C DBSC.
    #[must_use]
    pub fn build_registration_header(challenge: &str) -> String {
        format!(
            "(ES256 EdDSA ML-DSA-65);path=\"/api/v1/auth/dbsc/register\";challenge=\"{challenge}\""
        )
    }

    /// Выпускает одноразовый `Sec-Session-Challenge` для активной сессии.
    pub fn issue_dbsc_challenge(
        &mut self,
        auth_session_id: &str,
        now_unix: u64,
    ) -> Result<String, String> {
        self.dbsc_challenges
            .retain(|_, c| now_unix <= c.expires_at_unix);
        while self.dbsc_challenges.len() >= MAX_P2_AUTH_ENTRIES {
            if let Some(oldest) = self
                .dbsc_challenges
                .iter()
                .min_by_key(|(_, c)| c.expires_at_unix)
                .map(|(k, _)| k.clone())
            {
                self.dbsc_challenges.remove(&oldest);
            } else {
                break;
            }
        }
        let mut raw = [0u8; 24];
        SystemRandom::new()
            .fill(&mut raw)
            .map_err(|_| "RNG dbsc challenge error".to_owned())?;
        let challenge = URL_SAFE_NO_PAD.encode(raw);
        self.dbsc_challenges.insert(
            challenge.clone(),
            PendingDbscChallenge {
                challenge: challenge.clone(),
                auth_session_id: auth_session_id.to_owned(),
                expires_at_unix: now_unix.saturating_add(DBSC_CHALLENGE_TTL_SECS),
            },
        );
        Ok(challenge)
    }

    /// Регистрирует ключ устройства W3C DBSC по JWS Proof-of-Possession поверх `x5t#S256`.
    pub fn register_dbsc_session(
        &mut self,
        auth_session_id: &str,
        username: &str,
        bound_x5t_s256: Option<String>,
        proof_jws: &str,
        now_unix: u64,
    ) -> Result<DbscBoundSession, String> {
        let parsed = parse_and_verify_dbsc_jws(proof_jws, None, now_unix)?;
        let pending = self
            .dbsc_challenges
            .remove(&parsed.jti)
            .ok_or_else(|| "DBSC challenge не найден или уже использован".to_owned())?;
        if now_unix > pending.expires_at_unix || pending.auth_session_id != auth_session_id {
            return Err("DBSC challenge истёк или не принадлежит текущей сессии".to_owned());
        }

        while self.dbsc_sessions_by_auth_sid.len() >= MAX_P2_AUTH_ENTRIES {
            if let Some(oldest) = self
                .dbsc_sessions_by_auth_sid
                .iter()
                .min_by_key(|(_, s)| s.last_refreshed_unix)
                .map(|(k, _)| k.clone())
            {
                self.dbsc_sessions_by_auth_sid.remove(&oldest);
            } else {
                break;
            }
        }

        let mut raw_id = [0u8; 16];
        SystemRandom::new()
            .fill(&mut raw_id)
            .map_err(|_| "RNG dbsc session id".to_owned())?;
        let dbsc_session_id = format!("dbsc-{}", URL_SAFE_NO_PAD.encode(raw_id));

        let bound = DbscBoundSession {
            dbsc_session_id,
            auth_session_id: auth_session_id.to_owned(),
            username: username.to_owned(),
            algorithm: parsed.alg,
            public_key_bytes: parsed.public_key_bytes,
            key_thumbprint: parsed.thumbprint,
            bound_x5t_s256,
            created_at_unix: now_unix,
            last_refreshed_unix: now_unix,
        };
        self.dbsc_sessions_by_auth_sid
            .insert(auth_session_id.to_owned(), bound.clone());
        Ok(bound)
    }

    /// Проверяет DBSC refresh proof строго по ранее привязанному ключу устройства и `x5t#S256`.
    pub fn refresh_dbsc_session(
        &mut self,
        auth_session_id: &str,
        presented_x5t_s256: Option<&str>,
        proof_jws: &str,
        now_unix: u64,
    ) -> Result<DbscBoundSession, String> {
        let existing = self
            .dbsc_sessions_by_auth_sid
            .get(auth_session_id)
            .cloned()
            .ok_or_else(|| "DBSC-сессия не зарегистрирована".to_owned())?;

        if let Some(expected_x5t) = existing.bound_x5t_s256.as_deref() {
            let Some(got) = presented_x5t_s256 else {
                return Err("DBSC refresh требует совпадающий mTLS x5t#S256".to_owned());
            };
            if verify_slices_are_equal(expected_x5t.as_bytes(), got.as_bytes()).is_err() {
                return Err("DBSC refresh: несовпадение mTLS x5t#S256".to_owned());
            }
        }

        let parsed = parse_and_verify_dbsc_jws(
            proof_jws,
            Some((existing.algorithm, existing.public_key_bytes.as_slice())),
            now_unix,
        )?;
        let pending = self
            .dbsc_challenges
            .remove(&parsed.jti)
            .ok_or_else(|| "DBSC refresh challenge не найден или уже использован".to_owned())?;
        if now_unix > pending.expires_at_unix || pending.auth_session_id != auth_session_id {
            return Err("DBSC refresh challenge истёк или принадлежит другой сессии".to_owned());
        }

        let mut updated = existing;
        updated.last_refreshed_unix = now_unix;
        self.dbsc_sessions_by_auth_sid
            .insert(auth_session_id.to_owned(), updated.clone());
        Ok(updated)
    }

    /// Проверяет, что DBSC-привязка (если существует) совпадает с предъявленным mTLS `x5t#S256`.
    #[must_use]
    pub fn get_bound_dbsc(
        &self,
        auth_session_id: &str,
        presented_x5t_s256: Option<&str>,
    ) -> Option<&DbscBoundSession> {
        let bound = self.dbsc_sessions_by_auth_sid.get(auth_session_id)?;
        if let Some(expected_x5t) = bound.bound_x5t_s256.as_deref() {
            let got = presented_x5t_s256?;
            if verify_slices_are_equal(expected_x5t.as_bytes(), got.as_bytes()).is_err() {
                return None;
            }
        }
        Some(bound)
    }

    /// Удаляет DBSC-привязки и одноразовые challenge при отзыве сессии.
    pub fn remove_session(&mut self, auth_session_id: &str) {
        self.dbsc_sessions_by_auth_sid.remove(auth_session_id);
        self.dbsc_challenges
            .retain(|_, c| c.auth_session_id != auth_session_id);
    }

    /// Удаляет DBSC-привязки пользователя.
    pub fn remove_user(&mut self, username: &str) {
        let sids: Vec<String> = self
            .dbsc_sessions_by_auth_sid
            .iter()
            .filter(|(_, s)| s.username == username)
            .map(|(k, _)| k.clone())
            .collect();
        for sid in sids {
            self.remove_session(&sid);
        }
    }

    /// Проверяет `RFC 9449 DPoP` compact JWS (`typ="dpop+jwt"`, `alg` in `EdDSA|ES256`,
    /// `jwk`, RFC 7638 `jkt`, `htm`, нормализованный `htu`, `ath`, `iat ± 30с`, анти-replay `jti`).
    pub fn verify_dpop_proof(
        &mut self,
        proof_jws: &str,
        expected_method: &str,
        expected_htu: &str,
        expected_access_token: Option<&str>,
        expected_bound_jkt: Option<&str>,
        now_unix: u64,
    ) -> Result<DpopVerificationResult, String> {
        if proof_jws.is_empty() || proof_jws.len() > MAX_DPOP_PROOF_BYTES {
            return Err("DPoP proof пуст или превышает 8192 байт".to_owned());
        }
        let mut parts = proof_jws.split('.');
        let (Some(hdr_b64), Some(pay_b64), Some(sig_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("DPoP proof должен иметь формат compact JWS (3 сегмента)".to_owned());
        };

        let hdr_raw = URL_SAFE_NO_PAD
            .decode(hdr_b64.as_bytes())
            .map_err(|_| "DPoP: некорректный base64url заголовка".to_owned())?;
        let pay_raw = URL_SAFE_NO_PAD
            .decode(pay_b64.as_bytes())
            .map_err(|_| "DPoP: некорректный base64url полезной нагрузки".to_owned())?;
        let sig_raw = URL_SAFE_NO_PAD
            .decode(sig_b64.as_bytes())
            .map_err(|_| "DPoP: некорректный base64url подписи".to_owned())?;

        let hdr: serde_json::Value = parse_strict_json(&hdr_raw)
            .map_err(|_| "DPoP: невалидный JSON заголовка".to_owned())?;
        let typ = hdr
            .get("typ")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if typ != "dpop+jwt" {
            return Err("DPoP: заголовок typ обязан быть 'dpop+jwt'".to_owned());
        }
        let alg = hdr
            .get("alg")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if alg != "EdDSA" && alg != "ES256" {
            return Err(format!("DPoP: неподдерживаемый алгоритм alg '{alg}'"));
        }
        let jwk = hdr
            .get("jwk")
            .ok_or_else(|| "DPoP: отсутствует открытый ключ jwk в заголовке".to_owned())?;
        let (jkt, pub_key_alg, pub_key_bytes) = parse_jwk_and_thumbprint(jwk)?;
        let alg_matches = matches!(
            (alg, pub_key_alg),
            ("EdDSA", DbscKeyAlg::EdDsa) | ("ES256", DbscKeyAlg::Es256)
        );
        if !alg_matches {
            return Err("DPoP: несоответствие alg и типа ключа jwk".to_owned());
        }

        if let Some(bound) = expected_bound_jkt
            && verify_slices_are_equal(bound.as_bytes(), jkt.as_bytes()).is_err()
        {
            return Err("DPoP: несовпадение cnf.jkt (ключ не привязан к сессии)".to_owned());
        }

        // Проверяем криптографическую подпись над `hdr_b64.pay_b64` ДО доверия claims
        let signing_input = format!("{hdr_b64}.{pay_b64}");
        verify_jws_signature(
            pub_key_alg,
            &pub_key_bytes,
            signing_input.as_bytes(),
            &sig_raw,
        )?;

        let pay: serde_json::Value = parse_strict_json(&pay_raw)
            .map_err(|_| "DPoP: невалидный JSON полезной нагрузки".to_owned())?;
        let htm = pay
            .get("htm")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| "DPoP: отсутствует claim htm".to_owned())?;
        if !htm.eq_ignore_ascii_case(expected_method) {
            return Err(format!(
                "DPoP: несовпадение HTTP-метода htm='{htm}', ожидался '{expected_method}'"
            ));
        }

        let raw_htu = pay
            .get("htu")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| "DPoP: отсутствует claim htu".to_owned())?;
        let norm_htu = normalize_dpop_htu(raw_htu)?;
        let norm_expected = normalize_dpop_htu(expected_htu)?;
        if norm_htu != norm_expected {
            return Err(format!(
                "DPoP: несовпадение htu='{norm_htu}', ожидался '{norm_expected}'"
            ));
        }

        let iat = pay
            .get("iat")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| "DPoP: отсутствует claim iat".to_owned())?;
        if iat.abs_diff(now_unix) > DPOP_IAT_SKEW_SECS {
            return Err("DPoP: метка времени iat выходит за допустимое окно ±30с".to_owned());
        }

        let jti = pay
            .get("jti")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| "DPoP: отсутствует claim jti".to_owned())?;
        if jti.is_empty() || jti.len() > 128 {
            return Err("DPoP: недопустимая длина jti".to_owned());
        }

        let ath = pay
            .get("ath")
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned);
        if let Some(token) = expected_access_token {
            let Some(got_ath) = ath.as_deref() else {
                return Err(
                    "DPoP: отсутствует обязательный claim ath для привязки токена".to_owned(),
                );
            };
            let want_ath = compute_dpop_ath(token);
            if verify_slices_are_equal(want_ath.as_bytes(), got_ath.as_bytes()).is_err() {
                return Err("DPoP: несовпадение хэша токена доступа ath".to_owned());
            }
        }

        // Анти-replay кэш jti (TTL 120с, лимит 16_384 записей):
        // хронологическое удаление только истёкших записей + fail-closed при переполнении (никакого вытеснения активных jti!).
        while let Some((exp, _)) = self.dpop_jti_order.front() {
            if now_unix > *exp {
                if let Some((_, expired_jti)) = self.dpop_jti_order.pop_front()
                    && self
                        .dpop_jti_cache
                        .get(&expired_jti)
                        .is_some_and(|&stored_exp| now_unix > stored_exp)
                {
                    self.dpop_jti_cache.remove(&expired_jti);
                }
            } else {
                break;
            }
        }
        if self.dpop_jti_cache.len() >= MAX_P2_AUTH_ENTRIES {
            self.dpop_jti_cache.retain(|_, exp| now_unix <= *exp);
        }
        if self.dpop_jti_cache.contains_key(jti) {
            return Err("DPoP: обнаружен повтор (replay) jti".to_owned());
        }
        if self.dpop_jti_cache.len() >= MAX_P2_AUTH_ENTRIES {
            return Err(
                "DPoP: переполнен кэш защиты от повторов jti (fail-closed до истечения TTL)"
                    .to_owned(),
            );
        }
        let exp = now_unix.saturating_add(DPOP_JTI_TTL_SECS);
        self.dpop_jti_cache.insert(jti.to_owned(), exp);
        self.dpop_jti_order.push_back((exp, jti.to_owned()));

        Ok(DpopVerificationResult {
            jkt,
            jti: jti.to_owned(),
            alg: alg.to_owned(),
            htm: htm.to_ascii_uppercase(),
            htu: norm_htu,
            iat,
            ath,
        })
    }
}

struct VerifiedDbscProof {
    alg: DbscKeyAlg,
    public_key_bytes: Vec<u8>,
    thumbprint: String,
    jti: String,
}

fn parse_and_verify_dbsc_jws(
    proof_jws: &str,
    pinned_key: Option<(DbscKeyAlg, &[u8])>,
    now_unix: u64,
) -> Result<VerifiedDbscProof, String> {
    if proof_jws.is_empty() || proof_jws.len() > MAX_DPOP_PROOF_BYTES {
        return Err("DBSC proof пуст или превышает 8192 байт".to_owned());
    }
    let mut parts = proof_jws.split('.');
    let (Some(hdr_b64), Some(pay_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("DBSC proof должен быть compact JWS (3 сегмента)".to_owned());
    };
    let hdr_raw = URL_SAFE_NO_PAD
        .decode(hdr_b64.as_bytes())
        .map_err(|_| "DBSC: некорректный base64url заголовка".to_owned())?;
    let pay_raw = URL_SAFE_NO_PAD
        .decode(pay_b64.as_bytes())
        .map_err(|_| "DBSC: некорректный base64url полезной нагрузки".to_owned())?;
    let sig_raw = URL_SAFE_NO_PAD
        .decode(sig_b64.as_bytes())
        .map_err(|_| "DBSC: некорректный base64url подписи".to_owned())?;

    let hdr: serde_json::Value =
        parse_strict_json(&hdr_raw).map_err(|_| "DBSC: невалидный JSON заголовка".to_owned())?;
    let typ = hdr
        .get("typ")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if typ != "dbsc+jwt" {
        return Err("DBSC: заголовок typ обязан быть 'dbsc+jwt'".to_owned());
    }
    let alg_str = hdr
        .get("alg")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let expected_alg = match alg_str {
        "ES256" => DbscKeyAlg::Es256,
        "EdDSA" => DbscKeyAlg::EdDsa,
        "ML-DSA-65" => DbscKeyAlg::MlDsa65,
        other => return Err(format!("DBSC: неподдерживаемый алгоритм '{other}'")),
    };

    let (thumbprint, key_alg, key_bytes) = if let Some((pinned_alg, pinned_bytes)) = pinned_key {
        if pinned_alg != expected_alg {
            return Err(
                "DBSC: алгоритм refresh не совпадает с зарегистрированным ключом".to_owned(),
            );
        }
        let tp = URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, pinned_bytes).as_ref());
        (tp, pinned_alg, pinned_bytes.to_vec())
    } else {
        let jwk = hdr
            .get("jwk")
            .ok_or_else(|| "DBSC: отсутствует jwk в заголовке регистрации".to_owned())?;
        let (tp, parsed_alg, bytes) = parse_jwk_and_thumbprint(jwk)?;
        if parsed_alg != expected_alg {
            return Err("DBSC: несоответствие alg и jwk".to_owned());
        }
        (tp, parsed_alg, bytes)
    };

    let signing_input = format!("{hdr_b64}.{pay_b64}");
    verify_jws_signature(key_alg, &key_bytes, signing_input.as_bytes(), &sig_raw)?;

    let pay: serde_json::Value = parse_strict_json(&pay_raw)
        .map_err(|_| "DBSC: невалидный JSON полезной нагрузки".to_owned())?;
    let jti = pay
        .get("jti")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "DBSC: отсутствует challenge jti".to_owned())?;
    if let Some(iat) = pay.get("iat").and_then(serde_json::Value::as_u64)
        && iat.abs_diff(now_unix) > DPOP_IAT_SKEW_SECS
    {
        return Err("DBSC: метка времени iat выходит за окно ±30с".to_owned());
    }

    Ok(VerifiedDbscProof {
        alg: key_alg,
        public_key_bytes: key_bytes,
        thumbprint,
        jti: jti.to_owned(),
    })
}

/// Вычисляет `ath = URL_SAFE_NO_PAD(SHA-256(token))` по RFC 9449 Section 4.2.
#[must_use]
pub fn compute_dpop_ath(access_token: &str) -> String {
    let h = digest::digest(&digest::SHA256, access_token.as_bytes());
    URL_SAFE_NO_PAD.encode(h.as_ref())
}

/// Нормализует URI `htu` по RFC 9449 Section 4.2: отбрасывает query (`?...`) и fragment (`#...`),
/// приводит схему и хост к нижнему регистру, требует схему `https://`.
pub fn normalize_dpop_htu(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.len() > 1024 || raw.bytes().any(|b| b.is_ascii_control() || b == b' ')
    {
        return Err("DPoP: недопустимые символы в htu".to_owned());
    }
    let no_frag = raw.split('#').next().unwrap_or(raw);
    let no_query = no_frag.split('?').next().unwrap_or(no_frag);
    let (scheme, rest) = no_query
        .split_once("://")
        .ok_or_else(|| "DPoP: htu должен содержать схему https://".to_owned())?;
    if !scheme.eq_ignore_ascii_case("https") {
        return Err("DPoP: разрешена только схема https в htu".to_owned());
    }
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("DPoP: некорректный host в htu".to_owned());
    }
    Ok(format!(
        "https://{}{}",
        authority.to_ascii_lowercase(),
        path
    ))
}

/// Разбирает открытый `JWK` (строго запрещая приватные параметры `d`/`p`/`q`!)
/// и вычисляет RFC 7638 SHA-256 JWK Thumbprint (`jkt`).
pub fn parse_jwk_and_thumbprint(
    jwk: &serde_json::Value,
) -> Result<(String, DbscKeyAlg, Vec<u8>), String> {
    let obj = jwk
        .as_object()
        .ok_or_else(|| "JWK должен быть JSON-объектом".to_owned())?;
    for forbidden in ["d", "p", "q", "dp", "dq", "qi", "k"] {
        if obj.contains_key(forbidden) {
            return Err(format!(
                "JWK не имеет права содержать приватное поле '{forbidden}'"
            ));
        }
    }
    let kty = obj
        .get("kty")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "JWK: отсутствует поле kty".to_owned())?;
    match kty {
        "OKP" => {
            let crv = obj
                .get("crv")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let x = obj
                .get("x")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "JWK OKP: отсутствует поле x".to_owned())?;
            if crv != "Ed25519" {
                return Err(format!("JWK OKP: неподдерживаемая кривая '{crv}'"));
            }
            let x_bytes = URL_SAFE_NO_PAD
                .decode(x.as_bytes())
                .map_err(|_| "JWK OKP: некорректный base64url x".to_owned())?;
            if x_bytes.len() != 32 || x_bytes.iter().all(|&b| b == 0) {
                return Err("JWK OKP: открытый ключ Ed25519 должен быть 32 байта".to_owned());
            }
            // RFC 7638 canonical JSON: ключи в лексикографическом порядке crv, kty, x
            let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
            let jkt = URL_SAFE_NO_PAD
                .encode(digest::digest(&digest::SHA256, canonical.as_bytes()).as_ref());
            Ok((jkt, DbscKeyAlg::EdDsa, x_bytes))
        }
        "EC" => {
            let crv = obj
                .get("crv")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let x = obj
                .get("x")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "JWK EC: отсутствует поле x".to_owned())?;
            let y = obj
                .get("y")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "JWK EC: отсутствует поле y".to_owned())?;
            if crv != "P-256" {
                return Err(format!("JWK EC: неподдерживаемая кривая '{crv}'"));
            }
            let x_bytes = URL_SAFE_NO_PAD
                .decode(x.as_bytes())
                .map_err(|_| "JWK EC: некорректный base64url x".to_owned())?;
            let y_bytes = URL_SAFE_NO_PAD
                .decode(y.as_bytes())
                .map_err(|_| "JWK EC: некорректный base64url y".to_owned())?;
            if x_bytes.len() != 32 || y_bytes.len() != 32 {
                return Err("JWK EC P-256: координаты x и y должны быть по 32 байта".to_owned());
            }
            let mut sec1 = Vec::with_capacity(65);
            sec1.push(0x04);
            sec1.extend_from_slice(&x_bytes);
            sec1.extend_from_slice(&y_bytes);
            // RFC 7638 canonical JSON: crv, kty, x, y
            let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
            let jkt = URL_SAFE_NO_PAD
                .encode(digest::digest(&digest::SHA256, canonical.as_bytes()).as_ref());
            Ok((jkt, DbscKeyAlg::Es256, sec1))
        }
        "AKP" | "PQ" => {
            let alg = obj
                .get("alg")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let pub_b64 = obj
                .get("pub")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "JWK ML-DSA-65: отсутствует поле pub".to_owned())?;
            if alg != "ML-DSA-65" {
                return Err(format!("JWK PQ: неподдерживаемый алгоритм '{alg}'"));
            }
            let raw = URL_SAFE_NO_PAD
                .decode(pub_b64.as_bytes())
                .map_err(|_| "JWK ML-DSA-65: некорректный base64url pub".to_owned())?;
            if raw.len() != ML_DSA_65_SIGNING.public_key_len() {
                return Err("JWK ML-DSA-65: ожидается открытый ключ длиной 1952 байт".to_owned());
            }
            let canonical = format!(r#"{{"alg":"ML-DSA-65","kty":"{kty}","pub":"{pub_b64}"}}"#);
            let jkt = URL_SAFE_NO_PAD
                .encode(digest::digest(&digest::SHA256, canonical.as_bytes()).as_ref());
            Ok((jkt, DbscKeyAlg::MlDsa65, raw))
        }
        other => Err(format!("JWK: неподдерживаемый тип ключа kty='{other}'")),
    }
}

fn verify_jws_signature(
    alg: DbscKeyAlg,
    pub_key: &[u8],
    signing_input: &[u8],
    sig: &[u8],
) -> Result<(), String> {
    match alg {
        DbscKeyAlg::EdDsa => UnparsedPublicKey::new(&ED25519, pub_key)
            .verify(signing_input, sig)
            .map_err(|_| "JWS EdDSA signature verification failed".to_owned()),
        DbscKeyAlg::Es256 => UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, pub_key)
            .verify(signing_input, sig)
            .map_err(|_| "JWS ES256 signature verification failed".to_owned()),
        DbscKeyAlg::MlDsa65 => {
            if sig.len() != ML_DSA_65_SIGNING.signature_len() {
                return Err("JWS ML-DSA-65 invalid signature length".to_owned());
            }
            UnparsedPublicKey::new(&ML_DSA_65, pub_key)
                .verify(signing_input, sig)
                .map_err(|_| "JWS ML-DSA-65 signature verification failed".to_owned())
        }
    }
}
