//! Каноническая сериализация JSON согласно RFC 8785 (JSON Canonicalization Scheme, JCS).

use core::fmt::Write as _;

use serde::Serialize;
use serde_json::Value;

use crate::error::CryptoError;

/// Сериализует произвольную `Serialize`-структуру в канонические байты UTF-8 по RFC 8785 (JCS).
pub fn to_canonical_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, CryptoError> {
    let json_val =
        serde_json::to_value(value).map_err(|e| CryptoError::InvalidJson(e.to_string()))?;
    value_to_canonical_bytes(&json_val)
}

/// Сериализует `serde_json::Value` в канонические байты UTF-8 по RFC 8785 (JCS).
pub fn value_to_canonical_bytes(value: &Value) -> Result<Vec<u8>, CryptoError> {
    let mut out = String::new();
    write_canonical_value(value, &mut out)?;
    Ok(out.into_bytes())
}

/// Разбирает произвольный срез JSON и возвращает его RFC 8785 каноническую форму.
pub fn canonicalize_json_slice(raw: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let val: Value =
        serde_json::from_slice(raw).map_err(|e| CryptoError::InvalidJson(e.to_string()))?;
    value_to_canonical_bytes(&val)
}

fn write_canonical_value(value: &Value, out: &mut String) -> Result<(), CryptoError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                let _ = write!(out, "{i}");
            } else if let Some(u) = num.as_u64() {
                let _ = write!(out, "{u}");
            } else if let Some(f) = num.as_f64() {
                if !f.is_finite() {
                    return Err(CryptoError::NonFiniteNumber);
                }
                if f == 0.0 {
                    out.push('0');
                } else {
                    let mut buf = ryu_js::Buffer::new();
                    out.push_str(buf.format(f));
                }
            } else {
                return Err(CryptoError::InvalidJson(
                    "неподдерживаемое представление числа JSON".to_owned(),
                ));
            }
        }
        Value::String(s) => write_canonical_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            // По RFC 8785 §3.2.3 ключи сортируются по кодовым единицам UTF-16.
            let mut entries: Vec<(&str, &Value)> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));

            out.push('{');
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_string(k, out);
                out.push(':');
                write_canonical_value(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_canonical_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{0009}' => out.push_str("\\t"),
            '\u{000A}' => out.push_str("\\n"),
            '\u{000C}' => out.push_str("\\f"),
            '\u{000D}' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8785_sorts_keys_by_utf16_code_units_and_normalizes_numbers() -> Result<(), CryptoError> {
        // U+E000 (\u{E000}) < U+10000 (\u{D800}\u{DC00}) в UTF-8 наоборот, но в UTF-16 суррогат 0xD800 < 0xE000!
        let input = r#"{
            "\uE000": 1,
            "\uD800\uDC00": 2,
            "b": -0.0,
            "a": [true, false, null, "hi\n\"\\/\u0001"]
        }"#;
        let canonical = canonicalize_json_slice(input.as_bytes())?;
        let text =
            String::from_utf8(canonical).map_err(|e| CryptoError::InvalidJson(e.to_string()))?;
        assert_eq!(
            text,
            "{\"a\":[true,false,null,\"hi\\n\\\"\\\\/\\u0001\"],\"b\":0,\"\u{10000}\":2,\"\u{E000}\":1}"
        );
        Ok(())
    }
}
