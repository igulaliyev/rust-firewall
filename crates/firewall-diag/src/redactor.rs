//! Санитайзер секретов, ANSI-последовательностей и заголовков аутентификации для диагностических бандлов (`DIAG-03`).

use serde_json::Value;

const SECRET_KEYS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "private",
    "privkey",
    "totp",
    "passphrase",
    "pkcs8",
    "bootstrap",
    "cookie",
    "authorization",
    "auth_header",
    "credential",
    "api_key",
    "apikey",
    "session_id",
    "signing_key",
    "master_key",
    "audit_key",
    "age_key",
    "hmac",
    "x-api-key",
    "psk",
    "preshared",
    "seed",
];

const REDACTED: &str = "[REDACTED]";

/// Рекурсивно очищает JSON-структуру от любых секретов, паролей, токенов и ключей.
#[must_use]
pub fn redact_diagnostic_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let clean_key = sanitize_ansi_and_control(k);
                let lower = clean_key.to_ascii_lowercase();
                if SECRET_KEYS.iter().any(|sk| lower.contains(sk)) {
                    out.insert(clean_key, Value::String(REDACTED.to_owned()));
                } else {
                    out.insert(clean_key, redact_diagnostic_value(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(redact_diagnostic_value).collect()),
        Value::String(s) => Value::String(redact_text_secrets(s)),
        other => other.clone(),
    }
}

/// Удаляет многострочные PEM-блоки, ключи `age-secret-key-*` (без учёта регистра),
/// JWT-токены (`eyJ...`), заголовки `Authorization`/`Cookie`/`Set-Cookie`, BIRD `password "..."`
/// и пары `password=`/`secret=`/`token=`/`psk=`/`seed=` (после предварительной очистки ANSI-последовательностей!).
#[must_use]
pub fn redact_text_secrets(input: &str) -> String {
    // Сначала очищаем ANSI/BiDi/управляющие последовательности, чтобы `password\x1b[0m=secret`
    // не обходил сопоставление ключей секретов!
    let normalized = sanitize_ansi_and_control(input);
    let mut out = Vec::new();
    let mut in_pem_secret = false;

    for line in normalized.lines() {
        let trimmed = line.trim();
        let upper = trimmed.to_ascii_uppercase();

        if in_pem_secret {
            if upper.contains("-----END ") && upper.contains("-----") {
                in_pem_secret = false;
            }
            continue;
        }

        if is_pem_begin_marker(&upper) {
            // Если PEM-блок не закрывается в этой же строке, подавляем последующие строки до -----END ...-----
            if !upper.contains("-----END ") {
                in_pem_secret = true;
            }
            out.push(REDACTED.to_owned());
            continue;
        }

        let lower = line.to_ascii_lowercase();
        if lower.contains("age-secret-key-")
            || lower.contains("bearer ")
            || lower.contains("basic ")
            || lower.contains("password=")
            || lower.contains("passwd=")
            || lower.contains("secret=")
            || lower.contains("token=")
            || lower.contains("api_key=")
            || lower.contains("apikey=")
            || lower.contains("psk=")
            || lower.contains("seed=")
            || lower.contains("passphrase=")
            || lower.contains("private_key=")
            || contains_bird_or_quoted_secret(&lower)
            || contains_colon_secret_kv(&lower)
            || starts_with_sensitive_header(&lower)
            || contains_jwt_like_token(line)
        {
            out.push(REDACTED.to_owned());
        } else {
            out.push(line.to_owned());
        }
    }

    if normalized.ends_with('\n') {
        let mut s = out.join("\n");
        s.push('\n');
        s
    } else {
        out.join("\n")
    }
}

/// Удаляет ANSI escape-последовательности (CSI/OSC) и опасные управляющие символы (сохраняя `\n` и `\t`).
#[must_use]
pub fn sanitize_ansi_and_control(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1B {
            i += 1;
            if i < bytes.len() && bytes[i] == b'[' {
                // CSI sequence: ESC [ ... final byte 0x40..=0x7E
                i += 1;
                while i < bytes.len() && !(0x40..=0x7E).contains(&bytes[i]) {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
            } else if i < bytes.len() && bytes[i] == b']' {
                // OSC sequence: ESC ] ... BEL or ST (ESC \)
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
            }
            continue;
        }
        // Декодируем очередной UTF-8 символ
        let rest = &input[i..];
        let Some(ch) = rest.chars().next() else {
            break;
        };
        i += ch.len_utf8();
        if ch == '\n' || ch == '\t' || (!ch.is_control() && !is_bidi_control(ch)) {
            out.push(ch);
        }
    }
    out
}

/// Очищает текст для безопасного включения в отчёты (ANSI/control ДО редактирования секретов + экранирование HTML/XSS).
#[must_use]
pub fn sanitize_report_text(input: &str) -> String {
    let clean = redact_text_secrets(&sanitize_ansi_and_control(input));
    let mut escaped = String::with_capacity(clean.len());
    for ch in clean.chars() {
        match ch {
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

fn contains_bird_or_quoted_secret(lower_line: &str) -> bool {
    const QUOTED_KEYS: &[&str] = &["password", "passwd", "secret", "psk", "seed", "passphrase"];
    let mut parts = lower_line.split_whitespace();
    while let Some(tok) = parts.next() {
        let clean_tok = tok.trim_matches(|c: char| matches!(c, '{' | '}' | '(' | ')' | ';'));
        if QUOTED_KEYS.contains(&clean_tok)
            && let Some(next_tok) = parts.next()
            && (next_tok.starts_with('"') || next_tok.starts_with('\''))
            && next_tok != "\"\""
            && next_tok != "''"
            && !next_tok.starts_with("\"[redacted]")
        {
            return true;
        }
    }
    false
}

fn is_pem_begin_marker(upper_line: &str) -> bool {
    let Some(pos) = upper_line.find("-----BEGIN ") else {
        return false;
    };
    let tail = &upper_line[pos..];
    tail.contains("PRIVATE KEY")
        || tail.contains("OPENSSH PRIVATE")
        || tail.contains("SECRET")
        || tail.contains("ENCRYPTED")
}

fn contains_colon_secret_kv(lower_line: &str) -> bool {
    const COLON_KEYS: &[&str] = &[
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "private_key",
        "passphrase",
        "psk",
        "seed",
    ];
    for key in COLON_KEYS {
        let yaml_pat = format!("{key}:");
        let json_pat = format!("\"{key}\":");
        let json_sp_pat = format!("\"{key}\" :");
        if let Some(pos) = lower_line
            .find(&json_pat)
            .or_else(|| lower_line.find(&json_sp_pat))
            .or_else(|| lower_line.find(&yaml_pat))
        {
            let rest = lower_line[pos..]
                .split_once(':')
                .map_or("", |(_, r)| r.trim());
            if !rest.is_empty() && rest != "\"\"" && rest != "null" && rest != "[redacted]" {
                return true;
            }
        }
    }
    false
}

fn starts_with_sensitive_header(lower_line: &str) -> bool {
    let trimmed = lower_line.trim_start();
    trimmed.starts_with("authorization:")
        || trimmed.starts_with("proxy-authorization:")
        || trimmed.starts_with("cookie:")
        || trimmed.starts_with("set-cookie:")
        || trimmed.starts_with("x-api-key:")
        || trimmed.starts_with("x-auth-token:")
}

fn contains_jwt_like_token(line: &str) -> bool {
    for tok in line.split(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '=' | ':' | '(' | ')')
    }) {
        if let Some(rest) = tok.strip_prefix("eyJ") {
            let mut parts = rest.split('.');
            if let (Some(h), Some(p), Some(s), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
                && h.len() >= 6
                && p.len() >= 6
                && s.len() >= 10
                && p.starts_with("eyJ")
                && h.bytes().all(is_b64url_byte)
                && p.bytes().all(is_b64url_byte)
                && s.bytes().all(is_b64url_byte)
            {
                return true;
            }
        }
    }
    false
}

const fn is_b64url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

const fn is_bidi_control(c: char) -> bool {
    matches!(
        c as u32,
        0x202A..=0x202E | 0x2066..=0x2069 | 0x200E | 0x200F | 0x061C
    )
}
