//! Санитизированный экспорт диагностического бандла (`support-bundle`) с манифестом SHA-256,
//! `Crypto-PAn` анонимизацией IP, удалением секретов и нейтрализацией ANSI/XSS.

use std::net::{Ipv4Addr, Ipv6Addr};

use aws_lc_rs::digest;
use firewall_crypto::CryptoPan;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::redactor::{redact_diagnostic_value, sanitize_ansi_and_control, sanitize_report_text};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupportBundleManifestEntry {
    pub path: String,
    pub bytes: usize,
    pub sha256_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupportBundleManifest {
    pub format_version: u32,
    pub generated_at_utc: String,
    pub privacy_anonymized: bool,
    pub files: Vec<SupportBundleManifestEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupportBundleFile {
    pub path: String,
    pub content: String,
    pub sha256_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedSupportBundle {
    pub manifest: SupportBundleManifest,
    pub files: Vec<SupportBundleFile>,
}

/// Собирает полностью очищенный диагностический бандл:
/// - рекурсивно редактирует все JSON-документы (`redact_diagnostic_value`);
/// - санитайзит текстовые логи (секреты, многострочные PEM, JWT, ANSI escape, `<`/`>`);
/// - при `crypto_pan.is_some()` анонимизирует встреченные IPv4/IPv6 адреса;
/// - вычисляет SHA-256 манифест для каждого файла бандла.
#[must_use]
pub fn build_sanitized_support_bundle(
    generated_at_utc: &str,
    json_docs: &[(&str, &Value)],
    text_logs: &[(&str, &str)],
    crypto_pan: Option<&CryptoPan>,
) -> SanitizedSupportBundle {
    let mut files = Vec::with_capacity(json_docs.len() + text_logs.len());
    let mut manifest_entries = Vec::with_capacity(json_docs.len() + text_logs.len());

    for &(path, val) in json_docs {
        // Сначала удаляем ANSI/BiDi/управляющие символы из ключей и строк JSON, чтобы обфускация
        // вида `"password\u001b[0m"` или `"password\u001b[0m=secret"` не обошла редактирование секретов!
        let ansi_clean = strip_ansi_in_json(val);
        let mut clean_val = redact_diagnostic_value(&ansi_clean);
        if let Some(cpan) = crypto_pan {
            clean_val = anonymize_ips_in_json(&clean_val, cpan);
        }
        let raw_json = serde_json::to_string_pretty(&clean_val).unwrap_or_else(|_| "{}".to_owned());
        push_bundle_file(path, raw_json, &mut files, &mut manifest_entries);
    }

    for &(path, raw_text) in text_logs {
        let mut clean = sanitize_report_text(raw_text);
        if let Some(cpan) = crypto_pan {
            clean = anonymize_ips_in_text(&clean, cpan);
        }
        push_bundle_file(path, clean, &mut files, &mut manifest_entries);
    }

    SanitizedSupportBundle {
        manifest: SupportBundleManifest {
            format_version: 1,
            generated_at_utc: generated_at_utc.to_owned(),
            privacy_anonymized: crypto_pan.is_some(),
            files: manifest_entries,
        },
        files,
    }
}

fn push_bundle_file(
    path: &str,
    content: String,
    files: &mut Vec<SupportBundleFile>,
    entries: &mut Vec<SupportBundleManifestEntry>,
) {
    let d = digest::digest(&digest::SHA256, content.as_bytes());
    let sha256_hex = hex::encode(d.as_ref());
    entries.push(SupportBundleManifestEntry {
        path: path.to_owned(),
        bytes: content.len(),
        sha256_hex: sha256_hex.clone(),
    });
    files.push(SupportBundleFile {
        path: path.to_owned(),
        content,
        sha256_hex,
    });
}

fn strip_ansi_in_json(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(sanitize_ansi_and_control(k), strip_ansi_in_json(v));
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(strip_ansi_in_json).collect()),
        Value::String(s) => Value::String(sanitize_ansi_and_control(s)),
        other => other.clone(),
    }
}

fn anonymize_ips_in_json(val: &Value, cpan: &CryptoPan) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k.clone(), anonymize_ips_in_json(v, cpan));
            }
            Value::Object(out)
        }
        Value::Array(arr) => {
            Value::Array(arr.iter().map(|v| anonymize_ips_in_json(v, cpan)).collect())
        }
        Value::String(s) => Value::String(anonymize_ips_in_text(s, cpan)),
        other => other.clone(),
    }
}

fn anonymize_ips_in_text(text: &str, cpan: &CryptoPan) -> String {
    let mut out = String::with_capacity(text.len());
    let mut token = String::new();
    for ch in text.chars() {
        if ch.is_ascii_hexdigit() || ch == '.' || ch == ':' {
            token.push(ch);
        } else {
            flush_ip_token(&mut token, &mut out, cpan);
            out.push(ch);
        }
    }
    flush_ip_token(&mut token, &mut out, cpan);
    out
}

fn flush_ip_token(token: &mut String, out: &mut String, cpan: &CryptoPan) {
    if token.is_empty() {
        return;
    }
    if token.contains('.') {
        if let Ok(v4) = token.parse::<Ipv4Addr>()
            && let Ok(anon) = cpan.anonymize_v4(v4)
        {
            out.push_str(&anon.to_string());
            token.clear();
            return;
        }
        if let Some((ip_part, port_part)) = token.rsplit_once(':')
            && !port_part.is_empty()
            && port_part.bytes().all(|b| b.is_ascii_digit())
            && port_part.parse::<u16>().is_ok()
            && let Ok(v4) = ip_part.parse::<Ipv4Addr>()
            && let Ok(anon) = cpan.anonymize_v4(v4)
        {
            out.push_str(&anon.to_string());
            out.push(':');
            out.push_str(port_part);
            token.clear();
            return;
        }
    }
    if token.contains(':')
        && token.len() >= 3
        && let Ok(v6) = token.parse::<Ipv6Addr>()
        && let Ok(anon) = cpan.anonymize_v6(v6)
    {
        out.push_str(&anon.to_string());
        token.clear();
        return;
    }
    out.push_str(token);
    token.clear();
}
