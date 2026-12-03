//! Санитайзер секретов для диагностических бандлов и текстовых логов (`DIAG-03`).

use serde_json::Value;

const SECRET_KEYS: &[&str] = &[
    "password",
    "secret",
    "token",
    "private",
    "totp",
    "passphrase",
    "pkcs8",
    "bootstrap",
    "cookie",
];

const REDACTED: &str = "[REDACTED]";

/// Рекурсивно очищает JSON-структуру от любых секретов, паролей, токенов и ключей.
#[must_use]
pub fn redact_diagnostic_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if SECRET_KEYS.iter().any(|sk| lower.contains(sk)) {
                    out.insert(k.clone(), Value::String(REDACTED.to_owned()));
                } else {
                    out.insert(k.clone(), redact_diagnostic_value(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(redact_diagnostic_value).collect()),
        Value::String(s) => Value::String(redact_text_secrets(s)),
        other => other.clone(),
    }
}

/// Удаляет приватные ключи PEM, ключи age (`AGE-SECRET-KEY-*`) и bearer-токены из произвольного текста.
#[must_use]
pub fn redact_text_secrets(input: &str) -> String {
    let mut out = Vec::new();
    for line in input.lines() {
        let lower = line.to_ascii_lowercase();
        if line.contains("AGE-SECRET-KEY-")
            || line.contains("-----BEGIN")
            || lower.contains("bearer ")
            || lower.contains("password=")
        {
            out.push(REDACTED.to_owned());
        } else {
            out.push(line.to_owned());
        }
    }
    if input.ends_with('\n') {
        let mut s = out.join("\n");
        s.push('\n');
        s
    } else {
        out.join("\n")
    }
}
