//! Каноническая сериализация JSON согласно RFC 8785 (JSON Canonicalization Scheme, JCS).

use core::fmt::{self, Write as _};

use serde::Serialize;
use serde::de::{self, DeserializeSeed as _, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use crate::error::CryptoError;

/// Максимально допустимая глубина вложенности JSON/JCS для защиты от DoS / stack overflow.
pub const MAX_JCS_DEPTH: usize = 32;

/// Границы точных целых чисел IEEE-754 double (`±(2^53 - 1)` по RFC 8785 §3.2.2.3).
const MAX_SAFE_INT_I64: i64 = (1i64 << 53) - 1;
const MIN_SAFE_INT_I64: i64 = -MAX_SAFE_INT_I64;
const MAX_SAFE_INT_U64: u64 = (1u64 << 53) - 1;

/// Строгий потоковый парсер JSON в `serde_json::Value`:
/// - жёстко ограничивает глубину вложенности `max_depth`;
/// - отклоняет дублирующиеся ключи объектов JSON (защита от differential parsing);
/// - отклоняет хвостовой мусор после корневого значения.
pub fn parse_strict_json_value(raw: &[u8], max_depth: usize) -> Result<Value, CryptoError> {
    let mut de = serde_json::Deserializer::from_slice(raw);
    let seed = StrictValueSeed {
        depth: 0,
        max_depth,
    };
    let val = seed
        .deserialize(&mut de)
        .map_err(|e| CryptoError::InvalidJson(e.to_string()))?;
    de.end()
        .map_err(|e| CryptoError::InvalidJson(format!("хвостовые данные после JSON: {e}")))?;
    Ok(val)
}

struct StrictValueSeed {
    depth: usize,
    max_depth: usize,
}

impl<'de> de::DeserializeSeed<'de> for StrictValueSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictValueVisitor {
            depth: self.depth,
            max_depth: self.max_depth,
        })
    }
}

struct StrictValueVisitor {
    depth: usize,
    max_depth: usize,
}

impl<'de> Visitor<'de> for StrictValueVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("корректное значение JSON без дубликатов ключей")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("неконечное число JSON (NaN/Infinity)"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(Value::String(value))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let next_depth = self.depth.saturating_add(1);
        if next_depth > self.max_depth {
            return Err(de::Error::custom(format!(
                "превышена максимальная глубина вложенности JSON ({})",
                self.max_depth
            )));
        }
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictValueSeed {
            depth: next_depth,
            max_depth: self.max_depth,
        })? {
            items.push(elem);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let next_depth = self.depth.saturating_add(1);
        if next_depth > self.max_depth {
            return Err(de::Error::custom(format!(
                "превышена максимальная глубина вложенности JSON ({})",
                self.max_depth
            )));
        }
        let mut entries = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if entries.contains_key(&key) {
                return Err(de::Error::custom(format!(
                    "обнаружен дублирующийся ключ объекта JSON: '{key}'"
                )));
            }
            let val = map.next_value_seed(StrictValueSeed {
                depth: next_depth,
                max_depth: self.max_depth,
            })?;
            entries.insert(key, val);
        }
        Ok(Value::Object(entries))
    }
}

/// Сериализует произвольную `Serialize`-структуру в канонические байты UTF-8 по RFC 8785 (JCS).
pub fn to_canonical_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, CryptoError> {
    let json_val =
        serde_json::to_value(value).map_err(|e| CryptoError::InvalidJson(e.to_string()))?;
    value_to_canonical_bytes(&json_val)
}

/// Сериализует `serde_json::Value` в канонические байты UTF-8 по RFC 8785 (JCS).
pub fn value_to_canonical_bytes(value: &Value) -> Result<Vec<u8>, CryptoError> {
    let mut out = String::new();
    write_canonical_value(value, &mut out, 0)?;
    Ok(out.into_bytes())
}

/// Разбирает произвольный срез JSON строго (без дубликатов ключей и с лимитом глубины)
/// и возвращает его RFC 8785 каноническую форму.
pub fn canonicalize_json_slice(raw: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let val = parse_strict_json_value(raw, MAX_JCS_DEPTH)?;
    value_to_canonical_bytes(&val)
}

fn write_canonical_value(value: &Value, out: &mut String, depth: usize) -> Result<(), CryptoError> {
    if depth > MAX_JCS_DEPTH {
        return Err(CryptoError::InvalidJson(format!(
            "превышена максимальная глубина вложенности JCS ({MAX_JCS_DEPTH})"
        )));
    }
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(num) => {
            // По RFC 8785 §3.2.2.3 числа форматируются как IEEE-754 binary64 (ES6 Number::toString).
            // Целые в безопасном диапазоне [-(2^53 - 1), 2^53 - 1] точно совпадают с десятичной записью;
            // значения за его пределами форматируются через f64 + ryu_js.
            if let Some(i) = num.as_i64()
                && (MIN_SAFE_INT_I64..=MAX_SAFE_INT_I64).contains(&i)
            {
                let _ = write!(out, "{i}");
            } else if let Some(u) = num.as_u64()
                && u <= MAX_SAFE_INT_U64
            {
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
            let next_depth = depth.saturating_add(1);
            if next_depth > MAX_JCS_DEPTH {
                return Err(CryptoError::InvalidJson(format!(
                    "превышена максимальная глубина вложенности JCS ({MAX_JCS_DEPTH})"
                )));
            }
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_value(item, out, next_depth)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let next_depth = depth.saturating_add(1);
            if next_depth > MAX_JCS_DEPTH {
                return Err(CryptoError::InvalidJson(format!(
                    "превышена максимальная глубина вложенности JCS ({MAX_JCS_DEPTH})"
                )));
            }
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
                write_canonical_value(v, out, next_depth)?;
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

    #[test]
    fn rejects_duplicate_json_keys_and_excessive_depth() {
        let dup_top = br#"{"a": 1, "a": 2}"#;
        assert!(matches!(
            canonicalize_json_slice(dup_top),
            Err(CryptoError::InvalidJson(_))
        ));

        let dup_nested = br#"{"outer": {"x": true, "y": false, "x": false}}"#;
        assert!(matches!(
            canonicalize_json_slice(dup_nested),
            Err(CryptoError::InvalidJson(_))
        ));

        // Глубина 33 (> MAX_JCS_DEPTH = 32)
        let mut deep = String::new();
        for _ in 0..33 {
            deep.push('[');
        }
        deep.push('0');
        for _ in 0..33 {
            deep.push(']');
        }
        assert!(matches!(
            canonicalize_json_slice(deep.as_bytes()),
            Err(CryptoError::InvalidJson(_))
        ));

        // Ровно 32 уровня разрешено
        let mut ok_deep = String::new();
        for _ in 0..32 {
            ok_deep.push('[');
        }
        ok_deep.push('0');
        for _ in 0..32 {
            ok_deep.push(']');
        }
        assert!(canonicalize_json_slice(ok_deep.as_bytes()).is_ok());
    }

    #[test]
    fn formats_out_of_safe_range_integers_as_ieee754_es6() -> Result<(), CryptoError> {
        let val = serde_json::json!({
            "min_i64": i64::MIN,
            "max_safe": (1i64 << 53) - 1,
            "over_safe_pos": (1i64 << 53) + 1,
            "over_safe_neg": -(1i64 << 53) - 1,
            "huge_u64": u64::MAX
        });
        let bytes = value_to_canonical_bytes(&val)?;
        let text = String::from_utf8(bytes).map_err(|e| CryptoError::InvalidJson(e.to_string()))?;
        // 2^53 + 1 в IEEE-754 double округляется к чётному 2^53 (9007199254740992),
        // а i64::MIN (-9223372036854775808) форматируется как -9223372036854776000 (ryu_js).
        assert!(text.contains("\"max_safe\":9007199254740991"));
        assert!(text.contains("\"over_safe_pos\":9007199254740992"));
        assert!(text.contains("\"over_safe_neg\":-9007199254740992"));
        assert!(text.contains("\"min_i64\":-9223372036854776000"));
        assert!(text.contains("\"huge_u64\":18446744073709552000"));
        Ok(())
    }

    #[test]
    fn rfc8785_large_exponent_float_roundtrip_is_idempotent() -> Result<(), CryptoError> {
        let input = b"666666666666666666616666666666666666666666666666666666166666666666\t\n";
        let first = canonicalize_json_slice(input)?;
        let second = canonicalize_json_slice(&first)?;
        assert_eq!(second, first);
        Ok(())
    }
}
