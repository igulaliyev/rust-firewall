//! Аутентификация Zero-Trust Control Plane (`AUTH-01/02`):
//! одноразовый Bootstrap Token (>= 128 бит), PBKDF2-HMAC-SHA256 (>= 210_000 итераций),
//! обязательный 2FA TOTP (RFC 6238 HMAC-SHA256) и __Host-fw_session.

use std::collections::BTreeMap;
use std::fs;
use std::num::NonZeroU32;
use std::path::Path;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::hmac;
use aws_lc_rs::pbkdf2::{self, PBKDF2_HMAC_SHA256};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine as _;
use zeroize::Zeroizing;

pub const PBKDF2_ITERATIONS: u32 = 210_000;
pub const TOTP_PERIOD_SECS: u64 = 30;

#[derive(Clone, Debug)]
pub struct AdminAccount {
    pub username: String,
    pub password_salt: [u8; 16],
    pub password_hash: [u8; 32],
    pub totp_secret: Zeroizing<Vec<u8>>,
    pub must_rotate_password: bool,
}

#[derive(Clone, Debug)]
pub struct ActiveSession {
    pub session_id: String,
    pub csrf_token: String,
    pub username: String,
    pub expires_at_unix: u64,
}

pub struct AuthManager {
    bootstrap_token: Option<Zeroizing<String>>,
    pub accounts: BTreeMap<String, AdminAccount>,
    pub sessions: BTreeMap<String, ActiveSession>,
}

impl AuthManager {
    /// Инициализирует `AuthManager` и записывает одноразовый >= 128-битный bootstrap-токен с правами `0600`.
    pub fn initialize_with_bootstrap(
        token_file: Option<&Path>,
    ) -> Result<(Self, Zeroizing<String>), String> {
        let mut raw = [0u8; 24]; // 192 бит энтропии (>= 128 бит по AUTH-01)
        SystemRandom::new()
            .fill(&mut raw)
            .map_err(|_| "сбой RNG для bootstrap token".to_owned())?;
        let token = Zeroizing::new(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw));

        if let Some(path) = token_file {
            if let Some(p) = path.parent() {
                fs::create_dir_all(p).map_err(|e| e.to_string())?;
            }
            fs::write(path, token.as_bytes()).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                    .map_err(|e| e.to_string())?;
            }
        }

        let mgr = Self {
            bootstrap_token: Some(token.clone()),
            accounts: BTreeMap::new(),
            sessions: BTreeMap::new(),
        };
        Ok((mgr, token))
    }

    /// Одноразовая активация OOBE (`AUTH-01/02`): проверяет токен, создаёт `admin` со 2-м фактором TOTP
    /// и немедленно сжигает bootstrap-токен.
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
                password_salt: salt,
                password_hash: hash,
                totp_secret: totp_raw,
                must_rotate_password: false,
            },
        );
        self.bootstrap_token = None;
        if let Some(path) = token_file {
            let _ = fs::remove_file(path);
        }
        Ok(b32)
    }

    /// Проверяет пароль + обязательный 2-й фактор TOTP (однофакторный вход запрещён!).
    pub fn login_mfa(
        &mut self,
        username: &str,
        password: &str,
        totp_code: &str,
        now_unix: u64,
    ) -> Result<ActiveSession, String> {
        let Some(acc) = self.accounts.get(username) else {
            return Err("неверные учётные данные или MFA".to_owned());
        };
        let iters = NonZeroU32::new(PBKDF2_ITERATIONS).ok_or("bad iterations")?;
        if pbkdf2::verify(
            PBKDF2_HMAC_SHA256,
            iters,
            &acc.password_salt,
            password.as_bytes(),
            &acc.password_hash,
        )
        .is_err()
        {
            return Err("неверные учётные данные или MFA".to_owned());
        }

        if !verify_totp(&acc.totp_secret, totp_code, now_unix) {
            return Err("неверный код второго фактора TOTP".to_owned());
        }

        let rng = SystemRandom::new();
        let mut sid_raw = [0u8; 24];
        let mut csrf_raw = [0u8; 24];
        rng.fill(&mut sid_raw).map_err(|_| "RNG sid".to_owned())?;
        rng.fill(&mut csrf_raw).map_err(|_| "RNG csrf".to_owned())?;

        let sess = ActiveSession {
            session_id: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sid_raw),
            csrf_token: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(csrf_raw),
            username: username.to_owned(),
            expires_at_unix: now_unix.saturating_add(3600),
        };
        self.sessions.insert(sess.session_id.clone(), sess.clone());
        Ok(sess)
    }

    #[must_use]
    pub fn get_session(&self, session_id: &str, now_unix: u64) -> Option<&ActiveSession> {
        let s = self.sessions.get(session_id)?;
        (now_unix <= s.expires_at_unix).then_some(s)
    }

    #[must_use]
    pub fn is_bootstrapped(&self) -> bool {
        self.bootstrap_token.is_none()
    }
}

/// Вычисляет 6-значный TOTP (RFC 6238 HMAC-SHA256) для заданного временного окна.
#[must_use]
pub fn compute_totp_code(secret: &[u8], unix_sec: u64) -> String {
    let counter = unix_sec / TOTP_PERIOD_SECS;
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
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

#[must_use]
pub fn verify_totp(secret: &[u8], code: &str, unix_sec: u64) -> bool {
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    for delta in [-1i64, 0, 1] {
        let ts = if delta < 0 {
            unix_sec.saturating_sub(TOTP_PERIOD_SECS)
        } else if delta > 0 {
            unix_sec.saturating_add(TOTP_PERIOD_SECS)
        } else {
            unix_sec
        };
        let expected = compute_totp_code(secret, ts);
        if verify_slices_are_equal(expected.as_bytes(), code.as_bytes()).is_ok() {
            return true;
        }
    }
    false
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
