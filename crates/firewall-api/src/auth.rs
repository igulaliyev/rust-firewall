//! Аутентификация Zero-Trust Control Plane (`AUTH-01..05`):
//! - одноразовый Bootstrap Token (>= 192 бит, `0o600`, no-symlink);
//! - PBKDF2-HMAC-SHA256 (`210_000` итераций) + dummy timing defense + TOTP replay guard (`last_totp_step`);
//! - аппаратная проверка WebAuthn/CTAP 2.1 (`ES256`/`EdDSA`, `rpIdHash`, `UP=1`, `UV=1`, `BE=0`/`BS=0`, `AAGUID`, `signCount`);
//! - `RFC 8705 x5t#S256` sender-constrained `__Host-session` (`idle_ttl=300`, `abs_ttl=3600`) и `__Host-oidc_state`;
//! - 7-ролевая матрица RBAC + `allowed_source_cidrs` + `allowed_channels`;
//! - асинхронный `Four-Eyes` (`propose -> approve (sub_2 != sub_1) -> stage`) с Cryptographic Action Binding;
//! - персистентное `0o600` хранилище учётных записей и ограничение размера всех in-memory карт (`<= 16_384`).

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest;
use aws_lc_rs::hmac;
use aws_lc_rs::pbkdf2::{self, PBKDF2_HMAC_SHA256};
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ED25519, ML_DSA_65, ML_DSA_65_SIGNING, UnparsedPublicKey,
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD};
use firewall_config::{
    AdminRole, AdminUserConfig, AuthChannel, FirewallConfig, RevocationOverlayV1, parse_strict_json,
};
use firewall_crypto::{
    parse_pem_or_der_cert_bundle, to_canonical_bytes, validate_sec1_uncompressed_p256_point,
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::csrf_and_ratelimit::{rate_limit_bucket_prefix, rate_limit_v6_site_prefix};
use crate::p2_auth::P2AuthState;
use crate::webauthn_cbor::parse_and_verify_attestation_with_roots;

pub const PBKDF2_ITERATIONS: u32 = 210_000;
pub const TOTP_PERIOD_SECS: u64 = 30;
pub const SESSION_IDLE_TTL_SECS: u64 = 300;
pub const SESSION_ABS_TTL_SECS: u64 = 3600;
pub const CHALLENGE_TTL_SECS: u64 = 120;
/// P1: Асинхронный `Four-Eyes` (`2-of-N`) может быть заморожен до 24 часов без запуска `commit-confirm`.
pub const FOUR_EYES_PROPOSAL_TTL_SECS: u64 = 24 * 60 * 60;
pub const MAX_AUTH_MAP_ENTRIES: usize = 16_384;
pub const MAX_CHALLENGES_PER_USER: usize = 64;
pub const MAX_PREAUTH_CHALLENGES_PER_USER: usize = 64;
pub const MAX_STEP_UP_CHALLENGES_PER_USER: usize = 16;
pub const MAX_WEBAUTHN_CREDS_PER_USER: usize = 16;

/// Идентификатор COSE для постквантового CTAP 2.3 ML-DSA-65 (FIPS 204).
pub const COSE_ALG_ML_DSA_65: i32 = -49;

/// Алгоритм открытого ключа WebAuthn/CTAP 2.1/2.3 (COSE alg -7 ES256, -8 EdDSA, -49 ML-DSA-65).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebAuthnAlgorithm {
    Es256,
    EdDsa,
    /// P2: CTAP 2.3 постквантовый ML-DSA-65 (FIPS 204, COSE alg = -49).
    MlDsa65,
}

impl WebAuthnAlgorithm {
    #[must_use]
    pub const fn cose_alg_id(self) -> i32 {
        match self {
            Self::Es256 => -7,
            Self::EdDsa => -8,
            Self::MlDsa65 => COSE_ALG_ML_DSA_65,
        }
    }
}

/// Зарегистрированный аппаратный FIDO2/WebAuthn ключ администратора.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebAuthnCredential {
    pub credential_id_b64: String,
    pub algorithm: WebAuthnAlgorithm,
    /// Для ES256 — 65-байтная несжатая точка `0x04 || X || Y`; для EdDSA — 32 байта Ed25519.
    pub public_key_bytes: Vec<u8>,
    /// 16-байтный AAGUID аппаратного ключа (например, YubiKey FIPS / SoloKeys).
    pub aaguid: [u8; 16],
    /// Монотонный счётчик подписей (`signCount`) для обнаружения клонирования ключа.
    pub sign_count: u32,
}

/// Публичное представление зарегистрированного FIDO2/WebAuthn ключа для Web UI и аудита.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnCredentialSummaryDto {
    pub username: String,
    pub credential_id_b64: String,
    pub algorithm: WebAuthnAlgorithm,
    pub cose_alg_id: i32,
    pub aaguid_hex: String,
    pub sign_count: u32,
}

/// Входные данные WebAuthn `navigator.credentials.get()` от клиента.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebAuthnAssertionInput {
    pub username: String,
    pub credential_id_b64: String,
    pub authenticator_data_b64: String,
    pub client_data_json_b64: String,
    pub signature_b64: String,
}

#[derive(Clone, Debug)]
pub struct PendingWebAuthnChallenge {
    pub challenge_b64: String,
    pub username: String,
    pub action_digest_hex: Option<String>,
    pub expires_at_unix: u64,
    pub requester_bucket: Option<IpNet>,
    pub requester_v6_site: Option<IpNet>,
    pub authenticated_session: bool,
}

#[derive(Clone, Debug)]
pub struct WebAuthnPolicy {
    pub rp_id: String,
    pub expected_origin: String,
    /// Доверенные origins для WebAuthn / DPoP / CSRF (дополняют `expected_origin`).
    pub expected_origins: Vec<String>,
    /// Если непусто, разрешены только ключи с AAGUID из этого списка.
    pub allowed_aaguids: Vec<[u8; 16]>,
    /// Доверенные корневые X.509 CA производителей FIDO2-токенов (FIDO MDS Root CA DER).
    pub trusted_attestation_roots_der: Vec<Vec<u8>>,
    /// Разрешён ли постквантовый CTAP 2.3 ML-DSA-65 (`alg = -49`).
    pub ctap23_mldsa65_enabled: bool,
}

impl Default for WebAuthnPolicy {
    fn default() -> Self {
        Self {
            rp_id: "firewall.local".to_owned(),
            expected_origin: "https://firewall.local".to_owned(),
            expected_origins: Vec::new(),
            allowed_aaguids: Vec::new(),
            trusted_attestation_roots_der: Vec::new(),
            ctap23_mldsa65_enabled: true,
        }
    }
}

/// Разрешения 7-ролевой матрицы RBAC (`AUTH-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Permission {
    ReadStatus,
    ReadMetrics,
    ReadDiag,
    Simulate,
    StagePolicy,
    ApproveFourEyes,
    ConfirmRollback,
    EmergencyRevoke,
    BackupExport,
    ManageAuth,
}

/// Проверяет права роли по 7-ролевой матрице RBAC.
#[must_use]
pub const fn role_has_permission(role: AdminRole, perm: Permission) -> bool {
    match role {
        AdminRole::Superadmin => true,
        AdminRole::BreakGlass => matches!(
            perm,
            Permission::ReadStatus
                | Permission::ReadMetrics
                | Permission::ReadDiag
                | Permission::Simulate
                | Permission::StagePolicy
                | Permission::ApproveFourEyes
                | Permission::ConfirmRollback
                | Permission::EmergencyRevoke
                | Permission::BackupExport
                | Permission::ManageAuth
        ),
        AdminRole::SecurityAdmin => matches!(
            perm,
            Permission::ReadStatus
                | Permission::ReadMetrics
                | Permission::ReadDiag
                | Permission::Simulate
                | Permission::StagePolicy
                | Permission::ApproveFourEyes
                | Permission::ConfirmRollback
                | Permission::EmergencyRevoke
        ),
        AdminRole::NetOps => matches!(
            perm,
            Permission::ReadStatus
                | Permission::ReadMetrics
                | Permission::ReadDiag
                | Permission::Simulate
                | Permission::StagePolicy
                | Permission::ConfirmRollback
        ),
        AdminRole::CiGitops => matches!(
            perm,
            Permission::ReadStatus | Permission::Simulate | Permission::StagePolicy
        ),
        AdminRole::SecurityAuditor => matches!(
            perm,
            Permission::ReadStatus | Permission::ReadMetrics | Permission::ReadDiag
        ),
        AdminRole::ReadOnly => matches!(
            perm,
            Permission::ReadStatus | Permission::ReadMetrics | Permission::Simulate
        ),
    }
}

/// Комплексная проверка доступа: роль, `enabled`, `RevocationOverlayV1`, `allowed_channels` и `allowed_source_cidrs`.
pub fn check_rbac_and_access(
    username: &str,
    role: AdminRole,
    perm: Permission,
    channel: AuthChannel,
    client_ip: IpAddr,
    user_cfg: Option<&AdminUserConfig>,
    overlay: &RevocationOverlayV1,
) -> Result<(), String> {
    if overlay.revoked_subjects.iter().any(|s| s == username) {
        return Err("учётная запись отозвана (RevocationOverlayV1)".to_owned());
    }
    if let Some(cfg) = user_cfg {
        if !cfg.enabled {
            return Err("учётная запись отключена политикой".to_owned());
        }
        if !cfg.allowed_channels.is_empty() && !cfg.allowed_channels.contains(&channel) {
            return Err(format!("канал {channel:?} запрещён для пользователя"));
        }
        if !cfg.allowed_source_cidrs.is_empty()
            && !cfg
                .allowed_source_cidrs
                .iter()
                .any(|c| c.contains(&client_ip))
        {
            return Err("источник IP не входит в allowed_source_cidrs пользователя".to_owned());
        }
    }
    if !role_has_permission(role, perm) {
        return Err(format!("роль {role:?} не имеет права {perm:?}"));
    }
    Ok(())
}

/// Предложение изменения конфигурации в асинхронном `Four-Eyes` (`propose -> approve -> stage`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FourEyesProposal {
    pub proposal_id: String,
    pub proposer: String,
    pub approver: Option<String>,
    pub base_rev_id: u64,
    pub action_digest_hex: String,
    pub config: FirewallConfig,
    pub confirm_ttl_secs: u64,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    pub approved: bool,
}

const fn default_true_account() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdminAccount {
    pub username: String,
    pub role: AdminRole,
    #[serde(default = "default_true_account")]
    pub enabled: bool,
    pub password_salt: [u8; 16],
    pub password_hash: [u8; 32],
    #[serde(with = "zeroizing_vec_serde")]
    pub totp_secret: Zeroizing<Vec<u8>>,
    /// Последний успешно принятый 30-секундный шаг TOTP (защита от replay атаки!).
    #[serde(default)]
    pub last_totp_step: Option<u64>,
    pub must_rotate_password: bool,
    #[serde(default)]
    pub webauthn_credentials: Vec<WebAuthnCredential>,
    /// Наличие выданного клиентского mTLS-сертификата (требуется для входа в профиле `StrictMtlsFido2`).
    #[serde(default = "default_true_account")]
    pub has_client_cert: bool,
}

/// Безопасная публичная сводка учётной записи администратора (без хэшей пароля и TOTP-секретов).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminAccountSummary {
    pub username: String,
    pub role: AdminRole,
    pub enabled: bool,
    pub has_webauthn: bool,
    pub webauthn_count: usize,
    #[serde(default)]
    pub has_client_cert: bool,
}

mod zeroizing_vec_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use zeroize::Zeroizing;

    pub(super) fn serialize<S: Serializer>(
        v: &Zeroizing<Vec<u8>>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        v.as_slice().serialize(s)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Zeroizing<Vec<u8>>, D::Error> {
        let raw = Vec::<u8>::deserialize(d)?;
        Ok(Zeroizing::new(raw))
    }
}

#[derive(Clone, Debug)]
pub struct ActiveSession {
    pub session_id: String,
    pub csrf_token: String,
    pub username: String,
    pub role: AdminRole,
    pub channel: AuthChannel,
    /// Отпечаток клиентского mTLS сертификата (`RFC 8705 x5t#S256`), привязанный к сессии.
    pub bound_x5t_s256: Option<String>,
    /// P2: Привязанный идентификатор сессии W3C DBSC.
    pub bound_dbsc_session_id: Option<String>,
    /// P2: SHA-256 thumbprint ключа устройства W3C DBSC.
    pub bound_dbsc_key_thumbprint: Option<String>,
    /// P2: RFC 7638 JWK thumbprint (`cnf.jkt`) привязки RFC 9449 DPoP.
    pub bound_dpop_jkt: Option<String>,
    pub created_at_unix: u64,
    pub last_activity_unix: u64,
    pub idle_expires_at_unix: u64,
    pub abs_expires_at_unix: u64,
    pub revoked: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedAuthStore {
    accounts: BTreeMap<String, AdminAccount>,
}

pub struct AuthManager {
    bootstrap_token: Option<Zeroizing<String>>,
    pub accounts: BTreeMap<String, AdminAccount>,
    pub sessions: BTreeMap<String, ActiveSession>,
    pub webauthn_challenges: BTreeMap<String, PendingWebAuthnChallenge>,
    pub oidc_states: BTreeMap<String, u64>,
    pub four_eyes_proposals: BTreeMap<String, FourEyesProposal>,
    pub webauthn_policy: WebAuthnPolicy,
    /// P2: Хранилище W3C DBSC и RFC 9449 DPoP (ограничено `<= 16_384`).
    pub p2_auth: P2AuthState,
    dummy_salt: [u8; 16],
    dummy_hash: [u8; 32],
}

impl AuthManager {
    /// Инициализирует `AuthManager` и атомарно записывает одноразовый >= 192-битный bootstrap-токен
    /// строго с правами `0o600` при создании (без симлинков и без TOCTOU-окна прав).
    pub fn initialize_with_bootstrap(
        token_file: Option<&Path>,
    ) -> Result<(Self, Zeroizing<String>), String> {
        let rng = SystemRandom::new();
        let mut raw = [0u8; 24]; // 192 бит энтропии (>= 128 бит по AUTH-01)
        rng.fill(&mut raw)
            .map_err(|_| "сбой RNG для bootstrap token".to_owned())?;
        let token = Zeroizing::new(URL_SAFE_NO_PAD.encode(raw));

        let mut dummy_salt = [0u8; 16];
        let mut dummy_hash = [0u8; 32];
        let _ = rng.fill(&mut dummy_salt);
        let _ = rng.fill(&mut dummy_hash);

        if let Some(path) = token_file {
            write_file_0600_no_symlink(path, token.as_bytes())?;
        }

        let mgr = Self {
            bootstrap_token: Some(token.clone()),
            accounts: BTreeMap::new(),
            sessions: BTreeMap::new(),
            webauthn_challenges: BTreeMap::new(),
            oidc_states: BTreeMap::new(),
            four_eyes_proposals: BTreeMap::new(),
            webauthn_policy: WebAuthnPolicy {
                rp_id: "firewall.local".to_owned(),
                expected_origin: "https://firewall.local".to_owned(),
                expected_origins: Vec::new(),
                allowed_aaguids: Vec::new(),
                trusted_attestation_roots_der: Vec::new(),
                ctap23_mldsa65_enabled: true,
            },
            p2_auth: P2AuthState::default(),
            dummy_salt,
            dummy_hash,
        };
        Ok((mgr, token))
    }

    /// Записывает текущий активный bootstrap-токен на диск (`0o600`, без симлинков),
    /// если узел ещё не прошёл первичную инициализацию.
    pub fn write_bootstrap_token_file(&self, path: &Path) -> Result<(), String> {
        let Some(tok) = &self.bootstrap_token else {
            return Ok(());
        };
        write_file_0600_no_symlink(path, tok.as_bytes())
    }

    #[must_use]
    pub fn user_has_webauthn(&self, username: &str) -> bool {
        self.accounts
            .get(username)
            .is_some_and(|a| !a.webauthn_credentials.is_empty())
    }

    #[must_use]
    pub fn user_role(&self, username: &str) -> Option<AdminRole> {
        self.accounts.get(username).map(|a| a.role)
    }

    #[must_use]
    pub fn enabled_admin_count(&self) -> usize {
        self.accounts.values().filter(|a| a.enabled).count()
    }

    /// Возвращает число реально аутентифицируемых администраторов с правом `ApproveFourEyes`
    /// (`Superadmin` или `SecurityAdmin`, без учёта аварийного `BreakGlass`), которые:
    /// - существуют и активны в `AuthManager.accounts`;
    /// - не отозваны в `RevocationOverlayV1`;
    /// - не отключены и не ограничены исключительно каналом `Ssh` в `management_auth.users`.
    ///
    /// Предотвращает дедлок Four-Eyes при наличии декларативных YAML-записей без реальных учёток.
    #[must_use]
    pub fn authenticatable_approver_count(
        &self,
        active_cfg: Option<&FirewallConfig>,
        overlay: Option<&RevocationOverlayV1>,
    ) -> usize {
        let strict_mtls = active_cfg.is_some_and(|c| {
            c.cluster_shared.management_auth.web_portal.auth_profile
                == firewall_config::WebAuthProfile::StrictMtlsFido2
        });
        self.accounts
            .values()
            .filter(|acc| {
                if !acc.enabled {
                    return false;
                }
                if !matches!(acc.role, AdminRole::Superadmin | AdminRole::SecurityAdmin) {
                    return false;
                }
                if overlay.is_some_and(|ov| ov.is_subject_revoked(&acc.username)) {
                    return false;
                }
                if let Some(cfg) = active_cfg
                    && let Some(u) = cfg
                        .cluster_shared
                        .management_auth
                        .users
                        .iter()
                        .find(|u| u.id == acc.username)
                {
                    if !u.enabled {
                        return false;
                    }
                    if !u.allowed_channels.is_empty()
                        && !u.allowed_channels.contains(&AuthChannel::Web)
                        && !u.allowed_channels.contains(&AuthChannel::Api)
                    {
                        return false;
                    }
                }
                !strict_mtls || acc.has_client_cert
            })
            .count()
    }

    pub fn set_user_has_client_cert(&mut self, username: &str, has_cert: bool) {
        if let Some(acc) = self.accounts.get_mut(username.trim()) {
            acc.has_client_cert = has_cert;
        }
    }

    #[must_use]
    pub fn list_users(&self) -> Vec<AdminAccountSummary> {
        self.accounts
            .values()
            .map(|a| AdminAccountSummary {
                username: a.username.clone(),
                role: a.role,
                enabled: a.enabled,
                has_webauthn: !a.webauthn_credentials.is_empty(),
                webauthn_count: a.webauthn_credentials.len(),
                has_client_cert: a.has_client_cert,
            })
            .collect()
    }

    #[must_use]
    pub fn list_webauthn_credentials(
        &self,
        target_user: Option<&str>,
    ) -> Vec<WebAuthnCredentialSummaryDto> {
        let mut out = Vec::new();
        for acc in self.accounts.values() {
            if let Some(filter) = target_user
                && acc.username != filter
            {
                continue;
            }
            for c in &acc.webauthn_credentials {
                let mut aaguid_hex = String::with_capacity(32);
                for b in c.aaguid {
                    let _ = std::fmt::Write::write_fmt(&mut aaguid_hex, format_args!("{b:02x}"));
                }
                out.push(WebAuthnCredentialSummaryDto {
                    username: acc.username.clone(),
                    credential_id_b64: c.credential_id_b64.clone(),
                    algorithm: c.algorithm,
                    cose_alg_id: c.algorithm.cose_alg_id(),
                    aaguid_hex,
                    sign_count: c.sign_count,
                });
            }
        }
        out
    }

    pub fn delete_webauthn_credential(
        &mut self,
        username: &str,
        credential_id_b64: &str,
        active_cfg: Option<&FirewallConfig>,
    ) -> Result<(), String> {
        let uname = username.trim();
        let cred_id = credential_id_b64.trim();
        if cred_id.is_empty() {
            return Err("credential_id_b64 не может быть пустым".to_owned());
        }
        let strict_fido = active_cfg.is_some_and(|c| {
            c.cluster_shared.management_auth.web_portal.auth_profile
                == firewall_config::WebAuthProfile::StrictMtlsFido2
        });
        let other_super_has_fido = self.accounts.values().any(|a| {
            a.username != uname
                && a.enabled
                && a.role == AdminRole::Superadmin
                && !a.webauthn_credentials.is_empty()
        });
        let Some(acc) = self.accounts.get_mut(uname) else {
            return Err("учётная запись администратора не найдена".to_owned());
        };
        let Some(pos) = acc
            .webauthn_credentials
            .iter()
            .position(|c| c.credential_id_b64 == cred_id)
        else {
            return Err("указанный FIDO2-ключ не найден".to_owned());
        };
        if strict_fido
            && acc.enabled
            && acc.role == AdminRole::Superadmin
            && acc.webauthn_credentials.len() <= 1
            && !other_super_has_fido
        {
            return Err(
                "нельзя удалить последний FIDO2-ключ последнего активного Superadmin при StrictMtlsFido2"
                    .to_owned(),
            );
        }
        acc.webauthn_credentials.remove(pos);
        Ok(())
    }

    fn count_enabled_superadmins(&self, excluding: Option<&str>) -> usize {
        self.accounts
            .values()
            .filter(|a| {
                a.enabled
                    && a.role == AdminRole::Superadmin
                    && excluding.is_none_or(|ex| a.username != ex)
            })
            .count()
    }

    /// Создаёт или обновляет учётную запись администратора (с предвычисленным PBKDF2-хэшем),
    /// защищая последнего активного `Superadmin` от отключения/понижения.
    /// Возвращает `Ok(Some(totp_base32))` при создании нового пользователя или ротации TOTP.
    pub fn provision_or_update_user_prehashed(
        &mut self,
        username: &str,
        role: AdminRole,
        enabled: bool,
        salt_and_hash: Option<([u8; 16], [u8; 32])>,
        rotate_totp: bool,
    ) -> Result<Option<String>, String> {
        let uname = username.trim();
        if uname.is_empty()
            || uname.len() > 64
            || !uname
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err(
                "имя пользователя должно быть длиной 1..=64 из ASCII [a-zA-Z0-9_.-]".to_owned(),
            );
        }

        if let Some(existing) = self.accounts.get(uname) {
            let was_active_super = existing.enabled && existing.role == AdminRole::Superadmin;
            let stays_active_super = enabled && role == AdminRole::Superadmin;
            if was_active_super
                && !stays_active_super
                && self.count_enabled_superadmins(Some(uname)) == 0
            {
                return Err(
                    "нельзя отключить или понизить последнего активного Superadmin".to_owned(),
                );
            }
            let new_totp = if rotate_totp {
                let mut totp_raw = Zeroizing::new(vec![0u8; 20]);
                SystemRandom::new()
                    .fill(&mut totp_raw)
                    .map_err(|_| "RNG totp error".to_owned())?;
                let b32 = base32_encode(&totp_raw);
                Some((totp_raw, b32))
            } else {
                None
            };
            let mut out_b32 = None;
            if let Some(acc) = self.accounts.get_mut(uname) {
                acc.role = role;
                acc.enabled = enabled;
                if let Some((salt, hash)) = salt_and_hash {
                    acc.password_salt = salt;
                    acc.password_hash = hash;
                    acc.must_rotate_password = false;
                }
                if let Some((totp_raw, b32)) = new_totp {
                    acc.totp_secret = totp_raw;
                    acc.last_totp_step = None;
                    out_b32 = Some(b32);
                }
            }
            if !enabled {
                let _ = self.revoke_user_sessions(uname);
            }
            return Ok(out_b32);
        }

        let Some((salt, hash)) = salt_and_hash else {
            return Err(
                "для создания нового администратора требуется пароль (>= 12 символов)".to_owned(),
            );
        };
        let mut totp_raw = Zeroizing::new(vec![0u8; 20]);
        SystemRandom::new()
            .fill(&mut totp_raw)
            .map_err(|_| "RNG totp error".to_owned())?;
        let b32 = base32_encode(&totp_raw);
        self.accounts.insert(
            uname.to_owned(),
            AdminAccount {
                username: uname.to_owned(),
                role,
                enabled,
                password_salt: salt,
                password_hash: hash,
                totp_secret: totp_raw,
                last_totp_step: None,
                must_rotate_password: false,
                webauthn_credentials: Vec::new(),
                has_client_cert: false,
            },
        );
        Ok(Some(b32))
    }

    /// Удаляет учётную запись администратора (запрещено удалять самого себя или последнего активного `Superadmin`).
    pub fn delete_user(&mut self, actor: &str, username: &str) -> Result<(), String> {
        let uname = username.trim();
        if actor == uname {
            return Err("нельзя удалить собственную учётную запись".to_owned());
        }
        let Some(existing) = self.accounts.get(uname) else {
            return Err(format!("пользователь '{uname}' не найден"));
        };
        if existing.enabled
            && existing.role == AdminRole::Superadmin
            && self.count_enabled_superadmins(Some(uname)) == 0
        {
            return Err("нельзя удалить последнего активного Superadmin".to_owned());
        }
        self.accounts.remove(uname);
        let _ = self.revoke_user_sessions(uname);
        Ok(())
    }

    /// Сохраняет учётные записи (`accounts`, включая `signCount` и `last_totp_step`) на диск (`0o600`).
    pub fn save_to_disk(&self, path: &Path) -> Result<(), String> {
        let store = PersistedAuthStore {
            accounts: self.accounts.clone(),
        };
        let bytes = serde_json::to_vec(&store).map_err(|e| format!("encode auth store: {e}"))?;
        write_file_0600_no_symlink(path, &bytes)
    }

    /// Загружает ранее проинициализированные учётные записи с диска (`0o600`, без симлинков).
    pub fn load_from_disk(&mut self, path: &Path) -> Result<bool, String> {
        if !path.exists() {
            return Ok(false);
        }
        if fs::symlink_metadata(path)
            .map_err(|e| e.to_string())?
            .file_type()
            .is_symlink()
        {
            return Err(format!(
                "запрещено чтение auth store по симлинку {}",
                path.display()
            ));
        }
        let raw = fs::read(path).map_err(|e| e.to_string())?;
        let store: PersistedAuthStore =
            serde_json::from_slice(&raw).map_err(|e| format!("decode auth store: {e}"))?;
        if !store.accounts.is_empty() {
            self.accounts = store.accounts;
            self.bootstrap_token = None;
            return Ok(true);
        }
        Ok(false)
    }

    /// Синхронизирует роли, статус включения пользователей, `allowed_aaguids`, `expected_origins`
    /// и `ctap23_mldsa65_enabled` из активной конфигурации `FirewallConfig`, отзывая сессии отключённых администраторов.
    pub fn sync_from_firewall_config(&mut self, cfg: &FirewallConfig) {
        let mut to_revoke = Vec::new();
        for u in &cfg.cluster_shared.management_auth.users {
            if let Some(acc) = self.accounts.get_mut(&u.id) {
                acc.role = u.role;
                acc.enabled = u.enabled;
            }
            if !u.enabled {
                to_revoke.push(u.id.clone());
            }
        }
        for uname in to_revoke {
            let _ = self.revoke_user_sessions(&uname);
        }

        let mgmt = &cfg.cluster_shared.management_auth;
        self.webauthn_policy.ctap23_mldsa65_enabled = mgmt.ctap23_mldsa65_enabled;
        if !mgmt.web_portal.allowed_aaguids.is_empty() {
            let parsed_aaguids: Vec<[u8; 16]> = mgmt
                .web_portal
                .allowed_aaguids
                .iter()
                .filter_map(|s| parse_aaguid_hex_or_uuid(s))
                .collect();
            if !parsed_aaguids.is_empty() {
                self.webauthn_policy.allowed_aaguids = parsed_aaguids;
            }
        }
        let mut parsed_roots: Vec<Vec<u8>> = Vec::new();
        for entry in &mgmt.web_portal.trusted_attestation_roots {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(bundle) = parse_pem_or_der_cert_bundle(trimmed.as_bytes()) {
                parsed_roots.extend(bundle);
            } else if let Ok(der) = BASE64_STD
                .decode(trimmed.as_bytes())
                .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed.as_bytes()))
                && !der.is_empty()
                && der[0] == 0x30
            {
                parsed_roots.push(der);
            }
        }
        let mds_roots_path = std::env::var_os("FW_FIDO_MDS_ROOTS_FILE")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("/etc/firewall/fido_mds_roots.pem"));
        if let Ok(meta) = fs::symlink_metadata(&mds_roots_path)
            && meta.file_type().is_file()
            && !meta.file_type().is_symlink()
            && let Ok(raw) = fs::read(&mds_roots_path)
            && let Ok(bundle) = parse_pem_or_der_cert_bundle(&raw)
        {
            parsed_roots.extend(bundle);
        }
        if !parsed_roots.is_empty() {
            self.webauthn_policy.trusted_attestation_roots_der = parsed_roots;
        }
        let mut origins = mgmt.web_portal.expected_origins.clone();
        let host = cfg.node_local.hostname.trim();
        if !host.is_empty()
            && host.len() <= 253
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        {
            origins.push(format!("https://{host}"));
            let port = mgmt.web_portal.port;
            if port != 0 && port != 443 {
                origins.push(format!("https://{host}:{port}"));
            }
        }
        self.webauthn_policy.expected_origins = origins;
    }

    /// Проверяет предвычисленный токен bootstrap (для выноса PBKDF2 в `spawn_blocking` без удержания lock).
    pub fn verify_bootstrap_token_only(&self, provided_token: &str) -> Result<(), String> {
        let Some(expected) = &self.bootstrap_token else {
            return Err("bootstrap-токен уже использован и аннулирован".to_owned());
        };
        if verify_slices_are_equal(provided_token.as_bytes(), expected.as_bytes()).is_err() {
            return Err("неверный bootstrap-токен".to_owned());
        }
        Ok(())
    }

    /// Вычисляет соль и PBKDF2-HMAC-SHA256 хэш пароля (безопасно выполнять внутри `spawn_blocking`).
    pub fn derive_password_hash(new_password: &str) -> Result<([u8; 16], [u8; 32]), String> {
        if new_password.len() < 12 {
            return Err("минимальная длина пароля администратора — 12 символов".to_owned());
        }
        let mut salt = [0u8; 16];
        SystemRandom::new()
            .fill(&mut salt)
            .map_err(|_| "RNG salt error".to_owned())?;
        let mut hash = [0u8; 32];
        let iters = NonZeroU32::new(PBKDF2_ITERATIONS).ok_or("bad iterations")?;
        pbkdf2::derive(
            PBKDF2_HMAC_SHA256,
            iters,
            &salt,
            new_password.as_bytes(),
            &mut hash,
        );
        Ok((salt, hash))
    }

    /// Завершает OOBE bootstrap с уже вычисленной парой `(salt, hash)` без блокировки async-runtime.
    pub fn complete_bootstrap_prehashed(
        &mut self,
        provided_token: &str,
        salt: [u8; 16],
        hash: [u8; 32],
        token_file: Option<&Path>,
    ) -> Result<String, String> {
        self.verify_bootstrap_token_only(provided_token)?;
        let mut totp_raw = Zeroizing::new(vec![0u8; 20]);
        SystemRandom::new()
            .fill(&mut totp_raw)
            .map_err(|_| "RNG totp error".to_owned())?;
        let b32 = base32_encode(&totp_raw);
        self.accounts.insert(
            "admin".to_owned(),
            AdminAccount {
                username: "admin".to_owned(),
                role: AdminRole::Superadmin,
                enabled: true,
                password_salt: salt,
                password_hash: hash,
                totp_secret: totp_raw,
                last_totp_step: None,
                must_rotate_password: false,
                webauthn_credentials: Vec::new(),
                has_client_cert: true,
            },
        );
        self.bootstrap_token = None;
        if let Some(path) = token_file {
            let _ = fs::remove_file(path);
        }
        Ok(b32)
    }

    /// Извлекает параметры `(salt, hash, account_exists)` для проверки PBKDF2 вне lock (`spawn_blocking`),
    /// всегда возвращая реальные или dummy параметры для защиты от user-enumeration по времени.
    #[must_use]
    pub fn prepare_pbkdf2_verify(&self, username: &str) -> ([u8; 16], [u8; 32], bool) {
        if let Some(acc) = self.accounts.get(username) {
            (acc.password_salt, acc.password_hash, true)
        } else {
            (self.dummy_salt, self.dummy_hash, false)
        }
    }

    /// Выполняет проверку PBKDF2-HMAC-SHA256 вне `Mutex` (вызывается внутри `spawn_blocking`).
    #[must_use]
    pub fn verify_pbkdf2_raw(salt: &[u8; 16], expected_hash: &[u8; 32], password: &str) -> bool {
        let Some(iters) = NonZeroU32::new(PBKDF2_ITERATIONS) else {
            return false;
        };
        pbkdf2::verify(
            PBKDF2_HMAC_SHA256,
            iters,
            salt,
            password.as_bytes(),
            expected_hash,
        )
        .is_ok()
    }

    /// Завершает MFA-вход после предварительно проведённой PBKDF2-проверки.
    pub fn finish_login_mfa_preverified(
        &mut self,
        username: &str,
        password_ok: bool,
        totp_code: &str,
        bound_x5t_s256: Option<String>,
        now_unix: u64,
    ) -> Result<ActiveSession, String> {
        if !password_ok {
            return Err("authentication failed".to_owned());
        }
        let Some(acc) = self.accounts.get_mut(username) else {
            return Err("authentication failed".to_owned());
        };
        if !acc.enabled {
            return Err("authentication failed".to_owned());
        }
        let Some(matched_step) = verify_totp_step(&acc.totp_secret, totp_code, now_unix) else {
            return Err("authentication failed".to_owned());
        };
        if acc.last_totp_step.is_some_and(|prev| matched_step <= prev) {
            return Err("authentication failed".to_owned());
        }
        acc.last_totp_step = Some(matched_step);
        let role = acc.role;
        self.create_session(username, role, AuthChannel::Web, bound_x5t_s256, now_unix)
    }

    /// Одноразовая активация OOBE (`AUTH-01/02`): проверяет токен, создаёт `admin` (`Superadmin`)
    /// со 2-м фактором TOTP и немедленно сжигает bootstrap-токен.
    pub fn complete_bootstrap(
        &mut self,
        provided_token: &str,
        new_password: &str,
        token_file: Option<&Path>,
    ) -> Result<String, String> {
        let Some(expected) = &self.bootstrap_token else {
            return Err("bootstrap-токен уже использован и аннулирован".to_owned());
        };
        if verify_slices_are_equal(provided_token.as_bytes(), expected.as_bytes()).is_err() {
            return Err("неверный bootstrap-токен".to_owned());
        }
        if new_password.len() < 12 {
            return Err("минимальная длина пароля администратора — 12 символов".to_owned());
        }

        let mut salt = [0u8; 16];
        let mut totp_raw = Zeroizing::new(vec![0u8; 20]);
        let rng = SystemRandom::new();
        rng.fill(&mut salt)
            .map_err(|_| "RNG salt error".to_owned())?;
        rng.fill(&mut totp_raw)
            .map_err(|_| "RNG totp error".to_owned())?;

        let mut hash = [0u8; 32];
        let iters = NonZeroU32::new(PBKDF2_ITERATIONS).ok_or("bad iterations")?;
        pbkdf2::derive(
            PBKDF2_HMAC_SHA256,
            iters,
            &salt,
            new_password.as_bytes(),
            &mut hash,
        );

        let b32 = base32_encode(&totp_raw);
        self.accounts.insert(
            "admin".to_owned(),
            AdminAccount {
                username: "admin".to_owned(),
                role: AdminRole::Superadmin,
                enabled: true,
                password_salt: salt,
                password_hash: hash,
                totp_secret: totp_raw,
                last_totp_step: None,
                must_rotate_password: false,
                webauthn_credentials: Vec::new(),
                has_client_cert: true,
            },
        );
        self.bootstrap_token = None;
        if let Some(path) = token_file {
            let _ = fs::remove_file(path);
        }
        Ok(b32)
    }

    /// Проверяет пароль + TOTP (с dummy PBKDF2 timing defense, защитой от replay `last_totp_step`
    /// и единообразной ошибкой, не раскрывающей существование пользователя или причину отказа).
    pub fn login_mfa(
        &mut self,
        username: &str,
        password: &str,
        totp_code: &str,
        bound_x5t_s256: Option<String>,
        now_unix: u64,
    ) -> Result<ActiveSession, String> {
        let iters = NonZeroU32::new(PBKDF2_ITERATIONS).ok_or("bad iterations")?;
        let Some(acc) = self.accounts.get_mut(username) else {
            // Защита от user-enumeration по времени ответа: выполняем dummy PBKDF2
            let _ = pbkdf2::verify(
                PBKDF2_HMAC_SHA256,
                iters,
                &self.dummy_salt,
                password.as_bytes(),
                &self.dummy_hash,
            );
            return Err("authentication failed".to_owned());
        };

        if pbkdf2::verify(
            PBKDF2_HMAC_SHA256,
            iters,
            &acc.password_salt,
            password.as_bytes(),
            &acc.password_hash,
        )
        .is_err()
        {
            return Err("authentication failed".to_owned());
        }
        if !acc.enabled {
            return Err("authentication failed".to_owned());
        }

        let Some(matched_step) = verify_totp_step(&acc.totp_secret, totp_code, now_unix) else {
            return Err("authentication failed".to_owned());
        };
        // Защита от повторного использования того же 30-секундного TOTP-кода (replay attack)
        if acc.last_totp_step.is_some_and(|prev| matched_step <= prev) {
            return Err("authentication failed".to_owned());
        }
        acc.last_totp_step = Some(matched_step);
        let role = acc.role;

        self.create_session(username, role, AuthChannel::Web, bound_x5t_s256, now_unix)
    }

    /// Выполняет повторную проверку Пароль + одноразовый TOTP (Step-Up при первичной привязке FIDO2-ключа)
    /// без создания новой сессии.
    pub fn verify_password_totp_reauth(
        &mut self,
        username: &str,
        password: &str,
        totp_code: &str,
        now_unix: u64,
    ) -> Result<(), String> {
        let iters = NonZeroU32::new(PBKDF2_ITERATIONS).ok_or("bad iterations")?;
        let Some(acc) = self.accounts.get_mut(username) else {
            let _ = pbkdf2::verify(
                PBKDF2_HMAC_SHA256,
                iters,
                &self.dummy_salt,
                password.as_bytes(),
                &self.dummy_hash,
            );
            return Err("authentication failed".to_owned());
        };
        if pbkdf2::verify(
            PBKDF2_HMAC_SHA256,
            iters,
            &acc.password_salt,
            password.as_bytes(),
            &acc.password_hash,
        )
        .is_err()
        {
            return Err("authentication failed".to_owned());
        }
        if !acc.enabled {
            return Err("authentication failed".to_owned());
        }
        let Some(matched_step) = verify_totp_step(&acc.totp_secret, totp_code, now_unix) else {
            return Err("authentication failed".to_owned());
        };
        if acc.last_totp_step.is_some_and(|prev| matched_step <= prev) {
            return Err("authentication failed".to_owned());
        }
        acc.last_totp_step = Some(matched_step);
        Ok(())
    }

    /// Завершает повторную проверку Пароль + TOTP (Step-Up при первичной привязке FIDO2-ключа)
    /// после выполнения PBKDF2 вне `Mutex` (`spawn_blocking`).
    pub fn finish_password_totp_reauth_preverified(
        &mut self,
        username: &str,
        password_ok: bool,
        totp_code: &str,
        now_unix: u64,
    ) -> Result<(), String> {
        if !password_ok {
            return Err("authentication failed".to_owned());
        }
        let Some(acc) = self.accounts.get_mut(username) else {
            return Err("authentication failed".to_owned());
        };
        if !acc.enabled {
            return Err("authentication failed".to_owned());
        }
        let Some(matched_step) = verify_totp_step(&acc.totp_secret, totp_code, now_unix) else {
            return Err("authentication failed".to_owned());
        };
        if acc.last_totp_step.is_some_and(|prev| matched_step <= prev) {
            return Err("authentication failed".to_owned());
        }
        acc.last_totp_step = Some(matched_step);
        Ok(())
    }

    /// Регистрирует аппаратный ключ WebAuthn/CTAP 2.1 для пользователя со строгой проверкой формата открытого ключа.
    pub fn register_webauthn_credential(
        &mut self,
        username: &str,
        cred: WebAuthnCredential,
    ) -> Result<(), String> {
        if cred.credential_id_b64.trim().is_empty() || cred.credential_id_b64.len() > 512 {
            return Err("некорректный credential_id_b64 WebAuthn".to_owned());
        }
        match cred.algorithm {
            WebAuthnAlgorithm::Es256 => {
                // Проверяем не только длину 65 байт, но и математическую принадлежность точки кривой NIST P-256!
                validate_sec1_uncompressed_p256_point(&cred.public_key_bytes)
                    .map_err(|e| format!("невалидный открытый ключ ES256: {e}"))?;
            }
            WebAuthnAlgorithm::EdDsa => {
                if cred.public_key_bytes.len() != 32
                    || cred.public_key_bytes.iter().all(|&b| b == 0)
                {
                    return Err(
                        "невалидный открытый ключ EdDSA: ожидается 32 ненулевых байта Ed25519"
                            .to_owned(),
                    );
                }
            }
            WebAuthnAlgorithm::MlDsa65 => {
                if !self.webauthn_policy.ctap23_mldsa65_enabled {
                    return Err(
                        "CTAP 2.3 ML-DSA-65 отключён политикой ctap23_mldsa65_enabled".to_owned(),
                    );
                }
                let want_len = ML_DSA_65_SIGNING.public_key_len();
                if cred.public_key_bytes.len() != want_len
                    || cred.public_key_bytes.iter().all(|&b| b == 0)
                {
                    return Err(format!(
                        "невалидный открытый ключ CTAP 2.3 ML-DSA-65: ожидается {want_len} ненулевых байт"
                    ));
                }
            }
        }
        if !self.webauthn_policy.allowed_aaguids.is_empty()
            && !self.webauthn_policy.allowed_aaguids.contains(&cred.aaguid)
        {
            return Err("AAGUID аппаратного ключа не входит в разрешённый список".to_owned());
        }
        let acc = self
            .accounts
            .get_mut(username)
            .ok_or_else(|| "пользователь не найден".to_owned())?;
        if !acc.enabled {
            return Err("учётная запись отключена".to_owned());
        }
        if acc
            .webauthn_credentials
            .iter()
            .any(|c| c.credential_id_b64 == cred.credential_id_b64)
        {
            return Err("credential_id уже зарегистрирован для этого пользователя".to_owned());
        }
        if acc.webauthn_credentials.len() >= MAX_WEBAUTHN_CREDS_PER_USER {
            return Err(format!(
                "превышен лимит ключей WebAuthn на пользователя ({MAX_WEBAUTHN_CREDS_PER_USER})"
            ));
        }
        acc.webauthn_credentials.push(cred);
        Ok(())
    }

    /// Криптографически проверяет WebAuthn `attestationObject` + `clientDataJSON` + одноразовый `challenge`
    /// и регистрирует извлечённый аппаратный ключ `COSE_Key` для `username`.
    pub fn verify_and_register_webauthn_attestation(
        &mut self,
        username: &str,
        attestation_object_b64: &str,
        client_data_json_b64: &str,
        expected_action_digest_hex: Option<&str>,
        rp_override: Option<(&str, &str)>,
        now_unix: u64,
    ) -> Result<WebAuthnCredential, String> {
        self.evict_expired_challenges(now_unix);

        let att_raw = URL_SAFE_NO_PAD
            .decode(attestation_object_b64.as_bytes())
            .map_err(|_| "невалидный base64url attestation_object_b64".to_owned())?;
        let client_data_raw = URL_SAFE_NO_PAD
            .decode(client_data_json_b64.as_bytes())
            .map_err(|_| "невалидный base64url client_data_json_b64".to_owned())?;

        let (eff_rp_id, eff_origin) = match rp_override {
            Some((r, o)) => (r, o),
            None => (
                self.webauthn_policy.rp_id.as_str(),
                self.webauthn_policy.expected_origin.as_str(),
            ),
        };

        let cdata: serde_json::Value = parse_strict_json(&client_data_raw)
            .map_err(|_| "невалидный clientDataJSON при регистрации WebAuthn".to_owned())?;
        if cdata
            .get("crossOrigin")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        {
            return Err("crossOrigin WebAuthn registration запрещена".to_owned());
        }
        let ctype = cdata
            .get("type")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let challenge = cdata
            .get("challenge")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let origin = cdata
            .get("origin")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let origin_ok = origin == eff_origin
            || origin == self.webauthn_policy.expected_origin
            || self
                .webauthn_policy
                .expected_origins
                .iter()
                .any(|o| o.eq_ignore_ascii_case(origin));
        if ctype != "webauthn.create" || !origin_ok {
            return Err(
                "clientDataJSON должен иметь type='webauthn.create' и доверенный origin".to_owned(),
            );
        }

        let pending = self.webauthn_challenges.remove(challenge).ok_or_else(|| {
            "одноразовый WebAuthn challenge не найден или уже использован".to_owned()
        })?;
        if now_unix > pending.expires_at_unix || pending.username != username {
            return Err("WebAuthn challenge истёк или принадлежит другому пользователю".to_owned());
        }
        match (
            expected_action_digest_hex,
            pending.action_digest_hex.as_deref(),
        ) {
            (Some(exp_act), Some(bound_act)) => {
                if verify_slices_are_equal(exp_act.as_bytes(), bound_act.as_bytes()).is_err() {
                    return Err(
                        "несовпадение action_digest_hex для регистрации WebAuthn".to_owned()
                    );
                }
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err("несоответствие контекста action_digest_hex для challenge".to_owned());
            }
            (None, None) => {}
        }

        let parsed = parse_and_verify_attestation_with_roots(
            &att_raw,
            &client_data_raw,
            &self.webauthn_policy.allowed_aaguids,
            &self.webauthn_policy.trusted_attestation_roots_der,
            self.webauthn_policy.ctap23_mldsa65_enabled,
            Some(now_unix),
        )?;

        let expected_rp_hash = digest::digest(&digest::SHA256, eff_rp_id.as_bytes());
        let policy_rp_hash = digest::digest(&digest::SHA256, self.webauthn_policy.rp_id.as_bytes());
        let rp_match = bool::from(parsed.rp_id_hash.ct_eq(expected_rp_hash.as_ref()))
            || bool::from(parsed.rp_id_hash.ct_eq(policy_rp_hash.as_ref()));
        if !rp_match {
            return Err("rpIdHash в attestationObject не совпадает с доверенным rp_id".to_owned());
        }

        let cred = parsed.credential;
        self.register_webauthn_credential(username, cred.clone())?;
        Ok(cred)
    }

    /// Выпускает одноразовый WebAuthn challenge (32 байта, TTL 120 с), опционально привязанный к `action_digest_hex`.
    pub fn issue_webauthn_challenge(
        &mut self,
        username: &str,
        action_digest_hex: Option<String>,
        now_unix: u64,
    ) -> Result<String, String> {
        self.issue_webauthn_challenge_ext(username, action_digest_hex, None, true, now_unix)
    }

    /// Выпускает одноразовый WebAuthn challenge с изоляцией по клиентской подсети:
    /// - неизвестные имена пользователей получают случайный эфемерный challenge БЕЗ записи в карту (защита от OOM/вытеснения);
    /// - запросы из одной подсети или одного IPv6 `/48` не могут вытеснить активные challenge легитимного пользователя!
    pub fn issue_webauthn_challenge_for_client(
        &mut self,
        username: &str,
        action_digest_hex: Option<String>,
        client_ip: Option<IpAddr>,
        now_unix: u64,
    ) -> Result<String, String> {
        let authenticated = client_ip.is_none();
        self.issue_webauthn_challenge_ext(
            username,
            action_digest_hex,
            client_ip,
            authenticated,
            now_unix,
        )
    }

    /// Выпускает одноразовый WebAuthn challenge с полным разделением пулов:
    /// - аутентифицированные Step-Up / Registration challenge (`authenticated_session = true`) живут в
    ///   выделенном пуле (`MAX_STEP_UP_CHALLENGES_PER_USER = 16`), полностью защищённом от pre-auth флуда;
    /// - pre-auth login challenge (`authenticated_session = false`) ограничены `per_bucket_limit = 2`
    ///   по `/32` IPv4 / `/64` IPv6, `per_v6_site_limit = 4` по `/48` IPv6 и общим пулом `64` без Lockout DoS!
    pub fn issue_webauthn_challenge_ext(
        &mut self,
        username: &str,
        action_digest_hex: Option<String>,
        client_ip: Option<IpAddr>,
        authenticated_session: bool,
        now_unix: u64,
    ) -> Result<String, String> {
        let mut raw = [0u8; 32];
        SystemRandom::new()
            .fill(&mut raw)
            .map_err(|_| "RNG challenge error".to_owned())?;
        let challenge_b64 = URL_SAFE_NO_PAD.encode(raw);

        // Не засоряем таблицу challenge несуществующими или отключёнными именами (и не раскрываем статус аккаунта!).
        if !self.accounts.get(username).is_some_and(|a| a.enabled) {
            return Ok(challenge_b64);
        }

        self.evict_expired_challenges(now_unix);
        let req_bucket = client_ip.map(rate_limit_bucket_prefix);
        let req_v6_site = client_ip.and_then(rate_limit_v6_site_prefix);

        if self.webauthn_challenges.len() >= MAX_AUTH_MAP_ENTRIES {
            let victim = self
                .webauthn_challenges
                .iter()
                .filter(|(_, c)| !c.authenticated_session)
                .min_by_key(|(_, c)| c.expires_at_unix)
                .or_else(|| {
                    self.webauthn_challenges
                        .iter()
                        .min_by_key(|(_, c)| c.expires_at_unix)
                })
                .map(|(k, _)| k.clone());
            if let Some(k) = victim {
                self.webauthn_challenges.remove(&k);
            }
        }

        if authenticated_session {
            let mut auth_challenges: Vec<(String, u64)> = self
                .webauthn_challenges
                .iter()
                .filter(|(_, c)| c.username == username && c.authenticated_session)
                .map(|(k, c)| (k.clone(), c.expires_at_unix))
                .collect();
            if auth_challenges.len() >= MAX_STEP_UP_CHALLENGES_PER_USER {
                auth_challenges.sort_by_key(|(_, exp)| *exp);
                let to_drop = auth_challenges.len() + 1 - MAX_STEP_UP_CHALLENGES_PER_USER;
                for (old_key, _) in auth_challenges.into_iter().take(to_drop) {
                    self.webauthn_challenges.remove(&old_key);
                }
            }
        } else {
            // 1. Квота на отдельный `/32` IPv4 или `/64` IPv6 (`per_bucket_limit = 2`)
            if req_bucket.is_some() {
                let mut same_bucket: Vec<(String, u64)> = self
                    .webauthn_challenges
                    .iter()
                    .filter(|(_, c)| {
                        c.username == username
                            && !c.authenticated_session
                            && c.requester_bucket == req_bucket
                    })
                    .map(|(k, c)| (k.clone(), c.expires_at_unix))
                    .collect();
                const PER_BUCKET_LIMIT: usize = 2;
                if same_bucket.len() >= PER_BUCKET_LIMIT {
                    same_bucket.sort_by_key(|(_, exp)| *exp);
                    let to_drop = same_bucket.len() + 1 - PER_BUCKET_LIMIT;
                    for (old_key, _) in same_bucket.into_iter().take(to_drop) {
                        self.webauthn_challenges.remove(&old_key);
                    }
                }
            }

            // 2. Агрегатная квота на весь IPv6 `/48` сайт (`per_v6_site_limit = 4`):
            //    ротация любых `/64` внутри `/48` вытесняет только собственные записи того же `/48`!
            if req_v6_site.is_some() {
                let mut same_site: Vec<(String, u64)> = self
                    .webauthn_challenges
                    .iter()
                    .filter(|(_, c)| {
                        c.username == username
                            && !c.authenticated_session
                            && c.requester_v6_site == req_v6_site
                    })
                    .map(|(k, c)| (k.clone(), c.expires_at_unix))
                    .collect();
                const PER_V6_SITE_LIMIT: usize = 4;
                if same_site.len() >= PER_V6_SITE_LIMIT {
                    same_site.sort_by_key(|(_, exp)| *exp);
                    let to_drop = same_site.len() + 1 - PER_V6_SITE_LIMIT;
                    for (old_key, _) in same_site.into_iter().take(to_drop) {
                        self.webauthn_challenges.remove(&old_key);
                    }
                }
            }

            // 3. Общий pre-auth пул пользователя (`MAX_PREAUTH_CHALLENGES_PER_USER = 64`):
            //    при заполнении распределённым флудом вытесняем самый старый pre-auth challenge
            //    (сначала из бакетов с >1 записью), НИКОГДА не блокируя вход легитимного админа!
            let preauth_user_total = self
                .webauthn_challenges
                .values()
                .filter(|c| c.username == username && !c.authenticated_session)
                .count();
            if preauth_user_total >= MAX_PREAUTH_CHALLENGES_PER_USER {
                let mut bucket_counts: BTreeMap<Option<IpNet>, usize> = BTreeMap::new();
                for c in self
                    .webauthn_challenges
                    .values()
                    .filter(|c| c.username == username && !c.authenticated_session)
                {
                    *bucket_counts.entry(c.requester_bucket).or_insert(0) += 1;
                }
                let victim = self
                    .webauthn_challenges
                    .iter()
                    .filter(|(_, c)| {
                        c.username == username
                            && !c.authenticated_session
                            && bucket_counts.get(&c.requester_bucket).copied().unwrap_or(0) > 1
                    })
                    .min_by_key(|(_, c)| c.expires_at_unix)
                    .or_else(|| {
                        self.webauthn_challenges
                            .iter()
                            .filter(|(_, c)| c.username == username && !c.authenticated_session)
                            .min_by_key(|(_, c)| c.expires_at_unix)
                    })
                    .map(|(k, _)| k.clone());
                if let Some(k) = victim {
                    self.webauthn_challenges.remove(&k);
                }
            }
        }

        self.webauthn_challenges.insert(
            challenge_b64.clone(),
            PendingWebAuthnChallenge {
                challenge_b64: challenge_b64.clone(),
                username: username.to_owned(),
                action_digest_hex,
                expires_at_unix: now_unix.saturating_add(CHALLENGE_TTL_SECS),
                requester_bucket: req_bucket,
                requester_v6_site: req_v6_site,
                authenticated_session,
            },
        );
        Ok(challenge_b64)
    }

    /// Выполняет полную криптографическую проверку WebAuthn/CTAP 2.1 assertion:
    /// - `clientDataJSON` (`type == "webauthn.get"`, `challenge`, `origin`);
    /// - `authenticatorData` (`rpIdHash == SHA256(rp_id)`, `UP=1`, `UV=1`, `BE=0 && BS=0` hardware-bound);
    /// - `AAGUID` allowlist и монотонный `signCount` (anti-clone);
    /// - реальная проверка подписи `ECDSA_P256_SHA256_ASN1` или `ED25519` над `authData || SHA256(clientDataJSON)`.
    pub fn verify_webauthn_assertion(
        &mut self,
        input: &WebAuthnAssertionInput,
        expected_action_digest_hex: Option<&str>,
        bound_x5t_s256: Option<String>,
        now_unix: u64,
    ) -> Result<ActiveSession, String> {
        self.verify_webauthn_assertion_with_rp(
            input,
            expected_action_digest_hex,
            None,
            bound_x5t_s256,
            now_unix,
        )
    }

    /// Проверяет WebAuthn assertion для входа с явным динамическим `(rp_id, expected_origin)` (из `Host`).
    pub fn verify_webauthn_assertion_with_rp(
        &mut self,
        input: &WebAuthnAssertionInput,
        expected_action_digest_hex: Option<&str>,
        rp_override: Option<(&str, &str)>,
        bound_x5t_s256: Option<String>,
        now_unix: u64,
    ) -> Result<ActiveSession, String> {
        let role = self.verify_webauthn_assertion_core(
            input,
            expected_action_digest_hex,
            rp_override,
            now_unix,
        )?;
        self.create_session(
            &input.username,
            role,
            AuthChannel::Web,
            bound_x5t_s256,
            now_unix,
        )
    }

    /// Проверяет криптографический Step-Up FIDO2/WebAuthn assertion для критических операций
    /// (`Full-Payload PCAP`, `HA Force-Promote`) без создания новой сессии.
    pub fn verify_webauthn_step_up(
        &mut self,
        expected_username: &str,
        input: &WebAuthnAssertionInput,
        expected_action_digest_hex: Option<&str>,
        rp_override: Option<(&str, &str)>,
        now_unix: u64,
    ) -> Result<(), String> {
        if input.username != expected_username {
            return Err("step-up FIDO2 username mismatch".to_owned());
        }
        let _ = self.verify_webauthn_assertion_core(
            input,
            expected_action_digest_hex,
            rp_override,
            now_unix,
        )?;
        Ok(())
    }

    fn verify_webauthn_assertion_core(
        &mut self,
        input: &WebAuthnAssertionInput,
        expected_action_digest_hex: Option<&str>,
        rp_override: Option<(&str, &str)>,
        now_unix: u64,
    ) -> Result<AdminRole, String> {
        self.evict_expired_challenges(now_unix);

        let auth_data = URL_SAFE_NO_PAD
            .decode(input.authenticator_data_b64.as_bytes())
            .map_err(|_| "authentication failed".to_owned())?;
        let client_data_raw = URL_SAFE_NO_PAD
            .decode(input.client_data_json_b64.as_bytes())
            .map_err(|_| "authentication failed".to_owned())?;
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(input.signature_b64.as_bytes())
            .map_err(|_| "authentication failed".to_owned())?;

        if auth_data.len() < 37 {
            return Err("authentication failed".to_owned());
        }

        let (eff_rp_id, eff_origin) = match rp_override {
            Some((r, o)) => (r, o),
            None => (
                self.webauthn_policy.rp_id.as_str(),
                self.webauthn_policy.expected_origin.as_str(),
            ),
        };

        // 1. Строгий разбор clientDataJSON (защита от дубликатов ключей, control/BiDi и crossOrigin)
        let cdata: serde_json::Value =
            parse_strict_json(&client_data_raw).map_err(|_| "authentication failed".to_owned())?;
        if cdata
            .get("crossOrigin")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        {
            return Err("authentication failed".to_owned());
        }
        let ctype = cdata
            .get("type")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let challenge = cdata
            .get("challenge")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let origin = cdata
            .get("origin")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let origin_ok = origin == eff_origin
            || origin == self.webauthn_policy.expected_origin
            || self
                .webauthn_policy
                .expected_origins
                .iter()
                .any(|o| o.eq_ignore_ascii_case(origin));
        if ctype != "webauthn.get" || !origin_ok {
            return Err("authentication failed".to_owned());
        }

        // 2. Одноразовое потребление challenge (защита от replay и cross-context переиспользования)
        let pending = self
            .webauthn_challenges
            .remove(challenge)
            .ok_or_else(|| "authentication failed".to_owned())?;
        if now_unix > pending.expires_at_unix || pending.username != input.username {
            return Err("authentication failed".to_owned());
        }
        match (
            expected_action_digest_hex,
            pending.action_digest_hex.as_deref(),
        ) {
            (Some(exp_act), Some(bound_act)) => {
                if verify_slices_are_equal(exp_act.as_bytes(), bound_act.as_bytes()).is_err() {
                    return Err("authentication failed".to_owned());
                }
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err("authentication failed".to_owned());
            }
            (None, None) => {}
        }

        // 3. Проверка rpIdHash == SHA-256(rp_id)
        let expected_rp_hash = digest::digest(&digest::SHA256, eff_rp_id.as_bytes());
        let policy_rp_hash = digest::digest(&digest::SHA256, self.webauthn_policy.rp_id.as_bytes());
        let rp_match = bool::from(auth_data[..32].ct_eq(expected_rp_hash.as_ref()))
            || bool::from(auth_data[..32].ct_eq(policy_rp_hash.as_ref()));
        if !rp_match {
            return Err("authentication failed".to_owned());
        }

        // 4. Проверка флагов CTAP 2.1: UP=1 (0x01), UV=1 (0x04), BE=0 (0x08), BS=0 (0x10)
        let flags = auth_data[32];
        let up = (flags & 0x01) != 0;
        let uv = (flags & 0x04) != 0;
        let be = (flags & 0x08) != 0;
        let bs = (flags & 0x10) != 0;
        if !up || !uv || be || bs {
            return Err("authentication failed".to_owned());
        }

        let new_sign_count =
            u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);

        // 5. Подписанное сообщение: authenticatorData || SHA-256(clientDataJSON)
        let client_data_hash = digest::digest(&digest::SHA256, &client_data_raw);
        let mut signed_payload = Vec::with_capacity(auth_data.len() + 32);
        signed_payload.extend_from_slice(&auth_data);
        signed_payload.extend_from_slice(client_data_hash.as_ref());

        // 6. Поиск учётной записи и ключа, проверка AAGUID, подписи и signCount
        let allowed_aaguids = self.webauthn_policy.allowed_aaguids.clone();
        let allow_ml_dsa65 = self.webauthn_policy.ctap23_mldsa65_enabled;
        let acc = self
            .accounts
            .get_mut(&input.username)
            .ok_or_else(|| "authentication failed".to_owned())?;
        if !acc.enabled {
            return Err("authentication failed".to_owned());
        }
        let cred = acc
            .webauthn_credentials
            .iter_mut()
            .find(|c| c.credential_id_b64 == input.credential_id_b64)
            .ok_or_else(|| "authentication failed".to_owned())?;

        if !allowed_aaguids.is_empty() && !allowed_aaguids.contains(&cred.aaguid) {
            return Err("authentication failed".to_owned());
        }
        if !(cred.sign_count == 0 && new_sign_count == 0) && new_sign_count <= cred.sign_count {
            return Err("authentication failed: cloned authenticator signCount".to_owned());
        }

        let verify_res = match cred.algorithm {
            WebAuthnAlgorithm::Es256 => {
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &cred.public_key_bytes)
                    .verify(&signed_payload, &sig_bytes)
            }
            WebAuthnAlgorithm::EdDsa => UnparsedPublicKey::new(&ED25519, &cred.public_key_bytes)
                .verify(&signed_payload, &sig_bytes),
            WebAuthnAlgorithm::MlDsa65 => {
                if !allow_ml_dsa65 || sig_bytes.len() != ML_DSA_65_SIGNING.signature_len() {
                    return Err("authentication failed".to_owned());
                }
                UnparsedPublicKey::new(&ML_DSA_65, &cred.public_key_bytes)
                    .verify(&signed_payload, &sig_bytes)
            }
        };
        if verify_res.is_err() {
            return Err("authentication failed".to_owned());
        }

        cred.sign_count = new_sign_count;
        Ok(acc.role)
    }

    /// Выпускает `__Host-oidc_state` с `SameSite=Lax; Max-Age=120`.
    pub fn issue_oidc_state(&mut self, now_unix: u64) -> Result<(String, String), String> {
        self.oidc_states.retain(|_, exp| now_unix <= *exp);
        while self.oidc_states.len() >= MAX_AUTH_MAP_ENTRIES {
            if let Some(oldest) = self
                .oidc_states
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
            {
                self.oidc_states.remove(&oldest);
            } else {
                break;
            }
        }
        let mut raw = [0u8; 24];
        SystemRandom::new()
            .fill(&mut raw)
            .map_err(|_| "RNG oidc_state".to_owned())?;
        let state = URL_SAFE_NO_PAD.encode(raw);
        self.oidc_states
            .insert(state.clone(), now_unix.saturating_add(CHALLENGE_TTL_SECS));
        let cookie = format!(
            "__Host-oidc_state={state}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age={CHALLENGE_TTL_SECS}"
        );
        Ok((state, cookie))
    }

    /// Создаёт асинхронное предложение `Four-Eyes` с криптографическим дайджестом действия (`SHA-256(JCS)`).
    pub fn propose_four_eyes(
        &mut self,
        proposer: &str,
        base_rev_id: u64,
        config: FirewallConfig,
        confirm_ttl_secs: u64,
        now_unix: u64,
    ) -> Result<FourEyesProposal, String> {
        self.four_eyes_proposals
            .retain(|_, p| now_unix <= p.expires_at_unix);
        while self.four_eyes_proposals.len() >= MAX_AUTH_MAP_ENTRIES {
            if let Some(first) = self.four_eyes_proposals.keys().next().cloned() {
                self.four_eyes_proposals.remove(&first);
            } else {
                break;
            }
        }
        let canonical = to_canonical_bytes(&config).map_err(|e| format!("JCS config: {e}"))?;
        let d = digest::digest(&digest::SHA256, &canonical);
        let action_digest_hex = hex::encode(d.as_ref());

        let mut raw = [0u8; 16];
        SystemRandom::new()
            .fill(&mut raw)
            .map_err(|_| "RNG proposal_id".to_owned())?;
        let proposal_id = format!("fe-{}", URL_SAFE_NO_PAD.encode(raw));
        let prop = FourEyesProposal {
            proposal_id: proposal_id.clone(),
            proposer: proposer.to_owned(),
            approver: None,
            base_rev_id,
            action_digest_hex,
            config,
            confirm_ttl_secs: confirm_ttl_secs.clamp(5, 3600),
            created_at_unix: now_unix,
            expires_at_unix: now_unix.saturating_add(FOUR_EYES_PROPOSAL_TTL_SECS),
            approved: false,
        };
        self.four_eyes_proposals.insert(proposal_id, prop.clone());
        Ok(prop)
    }

    /// Одобряет предложение `Four-Eyes` вторым администратором (`approver != proposer`),
    /// проверяя актуальность `base_rev_id` (иначе ошибка с префиксом `CONFLICT:`) и `action_digest_hex`.
    /// Предложение одноразовое: после успешного одобрения оно удаляется (защита от повторного воспроизведения).
    pub fn approve_four_eyes(
        &mut self,
        proposal_id: &str,
        approver: &str,
        current_active_rev_id: u64,
        expected_action_digest_hex: &str,
        now_unix: u64,
    ) -> Result<FourEyesProposal, String> {
        let Some(prop) = self.four_eyes_proposals.get(proposal_id) else {
            return Err("предложение Four-Eyes не найдено или уже использовано".to_owned());
        };
        if now_unix > prop.expires_at_unix {
            self.four_eyes_proposals.remove(proposal_id);
            return Err("срок действия предложения Four-Eyes истёк".to_owned());
        }
        if prop.proposer == approver {
            return Err("Four-Eyes: самоутверждение (sub_2 == sub_1) запрещено".to_owned());
        }
        if prop.base_rev_id != current_active_rev_id {
            return Err(format!(
                "CONFLICT: базовая ревизия устарела (proposal base={}, active={current_active_rev_id})",
                prop.base_rev_id
            ));
        }
        if verify_slices_are_equal(
            expected_action_digest_hex.as_bytes(),
            prop.action_digest_hex.as_bytes(),
        )
        .is_err()
        {
            return Err("Cryptographic Action Binding: несовпадение action_digest_hex".to_owned());
        }
        let mut consumed = self
            .four_eyes_proposals
            .remove(proposal_id)
            .ok_or_else(|| "предложение Four-Eyes не найдено".to_owned())?;
        consumed.approver = Some(approver.to_owned());
        consumed.approved = true;
        Ok(consumed)
    }

    fn create_session(
        &mut self,
        username: &str,
        role: AdminRole,
        channel: AuthChannel,
        bound_x5t_s256: Option<String>,
        now_unix: u64,
    ) -> Result<ActiveSession, String> {
        self.evict_expired_sessions(now_unix);
        let rng = SystemRandom::new();
        let mut sid_raw = [0u8; 24];
        let mut csrf_raw = [0u8; 24];
        rng.fill(&mut sid_raw).map_err(|_| "RNG sid".to_owned())?;
        rng.fill(&mut csrf_raw).map_err(|_| "RNG csrf".to_owned())?;

        let sess = ActiveSession {
            session_id: URL_SAFE_NO_PAD.encode(sid_raw),
            csrf_token: URL_SAFE_NO_PAD.encode(csrf_raw),
            username: username.to_owned(),
            role,
            channel,
            bound_x5t_s256,
            bound_dbsc_session_id: None,
            bound_dbsc_key_thumbprint: None,
            bound_dpop_jkt: None,
            created_at_unix: now_unix,
            last_activity_unix: now_unix,
            idle_expires_at_unix: now_unix.saturating_add(SESSION_IDLE_TTL_SECS),
            abs_expires_at_unix: now_unix.saturating_add(SESSION_ABS_TTL_SECS),
            revoked: false,
        };
        self.sessions.insert(sess.session_id.clone(), sess.clone());
        Ok(sess)
    }

    /// Проверяет сессию (idle 300с, abs 3600с, не отозвана, mTLS `x5t#S256` привязка) и продлевает idle TTL.
    pub fn get_and_touch_session(
        &mut self,
        session_id: &str,
        presented_x5t_s256: Option<&str>,
        now_unix: u64,
    ) -> Option<ActiveSession> {
        let s = self.sessions.get_mut(session_id)?;
        if s.revoked || now_unix > s.idle_expires_at_unix || now_unix > s.abs_expires_at_unix {
            return None;
        }
        match (s.bound_x5t_s256.as_deref(), presented_x5t_s256) {
            (Some(expected_x5t), Some(got)) => {
                if verify_slices_are_equal(expected_x5t.as_bytes(), got.as_bytes()).is_err() {
                    return None;
                }
            }
            (Some(_), None) | (None, Some(_)) => {
                return None;
            }
            (None, None) => {}
        }
        s.last_activity_unix = now_unix;
        s.idle_expires_at_unix = now_unix
            .saturating_add(SESSION_IDLE_TTL_SECS)
            .min(s.abs_expires_at_unix);
        Some(s.clone())
    }

    #[must_use]
    pub fn get_session(&self, session_id: &str, now_unix: u64) -> Option<&ActiveSession> {
        let s = self.sessions.get(session_id)?;
        (!s.revoked && now_unix <= s.idle_expires_at_unix && now_unix <= s.abs_expires_at_unix)
            .then_some(s)
    }

    /// Немедленно отзывает конкретную сессию (logout) и её P2 DBSC-привязки.
    pub fn revoke_session(&mut self, session_id: &str) -> Option<String> {
        self.p2_auth.remove_session(session_id);
        self.sessions.remove(session_id).map(|s| s.username)
    }

    /// Немедленно отзывает ВСЕ активные сессии пользователя и его DBSC-привязки.
    pub fn revoke_user_sessions(&mut self, username: &str) -> usize {
        self.p2_auth.remove_user(username);
        let before = self.sessions.len();
        self.sessions.retain(|_, s| s.username != username);
        before.saturating_sub(self.sessions.len())
    }

    /// Привязывает W3C DBSC к активной сессии после проверки JWS PoP.
    pub fn attach_dbsc_to_session(
        &mut self,
        session_id: &str,
        dbsc_session_id: String,
        key_thumbprint: String,
    ) {
        if let Some(s) = self.sessions.get_mut(session_id) {
            s.bound_dbsc_session_id = Some(dbsc_session_id);
            s.bound_dbsc_key_thumbprint = Some(key_thumbprint);
        }
    }

    /// Привязывает RFC 9449 DPoP `cnf.jkt` к активной сессии.
    pub fn attach_dpop_jkt_to_session(&mut self, session_id: &str, jkt: String) {
        if let Some(s) = self.sessions.get_mut(session_id) {
            s.bound_dpop_jkt = Some(jkt);
        }
    }

    #[must_use]
    pub fn is_bootstrapped(&self) -> bool {
        self.bootstrap_token.is_none()
    }

    fn evict_expired_sessions(&mut self, now_unix: u64) {
        self.sessions.retain(|_, s| {
            !s.revoked && now_unix <= s.idle_expires_at_unix && now_unix <= s.abs_expires_at_unix
        });
        while self.sessions.len() >= MAX_AUTH_MAP_ENTRIES {
            if let Some(oldest) = self
                .sessions
                .iter()
                .min_by_key(|(_, s)| s.idle_expires_at_unix)
                .map(|(k, _)| k.clone())
            {
                self.sessions.remove(&oldest);
            } else {
                break;
            }
        }
    }

    fn evict_expired_challenges(&mut self, now_unix: u64) {
        self.webauthn_challenges
            .retain(|_, c| now_unix <= c.expires_at_unix);
        while self.webauthn_challenges.len() >= MAX_AUTH_MAP_ENTRIES {
            if let Some(oldest) = self
                .webauthn_challenges
                .iter()
                .min_by_key(|(_, c)| c.expires_at_unix)
                .map(|(k, _)| k.clone())
            {
                self.webauthn_challenges.remove(&oldest);
            } else {
                break;
            }
        }
    }
}

fn parse_aaguid_hex_or_uuid(raw: &str) -> Option<[u8; 16]> {
    let cleaned: String = raw.trim().chars().filter(|&c| c != '-').collect();
    if cleaned.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&cleaned[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn write_file_0600_no_symlink(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).map_err(|e| e.to_string())?;
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!("запрещена запись через симлинк {}", path.display()));
    }
    let tmp = path.with_extension("tmp");
    if let Ok(meta) = fs::symlink_metadata(&tmp)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "временный файл является симлинком {}",
            tmp.display()
        ));
    }
    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| e.to_string())?;
        f.write_all(bytes).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    if let Some(p) = path.parent()
        && !p.as_os_str().is_empty()
    {
        let dir_fd = fs::File::open(p).map_err(|e| e.to_string())?;
        dir_fd.sync_all().map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Вычисляет 6-значный TOTP (RFC 6238 HMAC-SHA256) для заданного временного окна.
#[must_use]
pub fn compute_totp_code(secret: &[u8], unix_sec: u64) -> String {
    let counter = unix_sec / TOTP_PERIOD_SECS;
    compute_totp_for_step(secret, counter)
}

/// RFC 6238 стандартный 6-значный TOTP на `HMAC-SHA1` (совместим с Google Authenticator,
/// Microsoft Authenticator, Apple Passwords и `oathtool --totp -b`).
#[must_use]
pub fn compute_totp_code_sha1(secret: &[u8], unix_sec: u64) -> String {
    let counter = unix_sec / TOTP_PERIOD_SECS;
    compute_totp_for_step_with_alg(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret, counter)
}

fn compute_totp_for_step(secret: &[u8], counter: u64) -> String {
    compute_totp_for_step_with_alg(hmac::HMAC_SHA256, secret, counter)
}

fn compute_totp_for_step_with_alg(alg: hmac::Algorithm, secret: &[u8], counter: u64) -> String {
    let key = hmac::Key::new(alg, secret);
    let tag = hmac::sign(&key, &counter.to_be_bytes());
    let bytes = tag.as_ref();
    let offset = usize::from(bytes[bytes.len() - 1] & 0x0F);
    let binary = (u32::from(bytes[offset] & 0x7F) << 24)
        | (u32::from(bytes[offset + 1]) << 16)
        | (u32::from(bytes[offset + 2]) << 8)
        | u32::from(bytes[offset + 3]);
    let otp = binary % 1_000_000;
    format!("{otp:06}")
}

/// Возвращает номер 30-секундного шага при успешной проверке TOTP (для защиты от replay).
/// Принимает как стандартный RFC 6238 `HMAC-SHA1` (Google Authenticator и ручной ввод Base32),
/// так и `HMAC-SHA256` (обратная совместимость с Aegis / KeePassXC).
#[must_use]
pub fn verify_totp_step(secret: &[u8], code: &str, unix_sec: u64) -> Option<u64> {
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let base_step = unix_sec / TOTP_PERIOD_SECS;
    for delta in [-1i64, 0, 1] {
        let step = if delta < 0 {
            base_step.checked_sub(1)?
        } else if delta > 0 {
            base_step.saturating_add(1)
        } else {
            base_step
        };
        for alg in [hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, hmac::HMAC_SHA256] {
            let expected = compute_totp_for_step_with_alg(alg, secret, step);
            if verify_slices_are_equal(expected.as_bytes(), code.as_bytes()).is_ok() {
                return Some(step);
            }
        }
    }
    None
}

#[must_use]
pub fn verify_totp(secret: &[u8], code: &str, unix_sec: u64) -> bool {
    verify_totp_step(secret, code, unix_sec).is_some()
}

#[must_use]
pub fn base32_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let mut buffer = 0u32;
    let mut bits_left = 0u32;
    for &b in data {
        buffer = (buffer << 8) | u32::from(b);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1F) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1F) as usize;
        out.push(ALPHABET[idx] as char);
    }
    out
}

#[must_use]
pub fn base32_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer = 0u32;
    let mut bits_left = 0u32;
    for ch in input.trim().chars() {
        if ch == '=' {
            break;
        }
        let val = match ch.to_ascii_uppercase() {
            'A'..='Z' => (ch.to_ascii_uppercase() as u32) - ('A' as u32),
            '2'..='7' => ((ch as u32) - ('2' as u32)) + 26,
            _ => return None,
        };
        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xFF) as u8);
        }
    }
    Some(out)
}
