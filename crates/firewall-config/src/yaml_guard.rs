//! Безопасный парсер YAML/JSON на базе потокового событийного парсера `ayaml` и строгого JCS-парсера.
//!
//! Обеспечивает защиту от:
//! - anchor bombs (`&`/`*`/`<<`) и произвольных YAML-тегов (`!tag`, `%TAG`), включая многострочные обходы;
//! - дублирующихся ключей в YAML-маппингах и JSON-объектах;
//! - управляющих ASCII-символов и Unicode BiDi-инъекций (Trojan Source);
//! - превышения размера (`> 4 МиБ`), количества документов (`> 1`) и глубины вложенности (`> 16`).

use std::collections::BTreeSet;

use ayaml::limits::LimitKind;
use ayaml::{Event, Limits, ParseOptions, ScalarStyle};
use serde::de::DeserializeOwned;

use crate::error::ConfigError;

/// Максимальный размер одного документа декларативной конфигурации (4 МиБ).
pub const MAX_CONFIG_BYTES: usize = 4 * 1024 * 1024;
/// Максимальная глубина вложенности объектов и массивов в конфигурации.
pub const MAX_NESTING_DEPTH: usize = 16;

/// Разбирает входной YAML (или JSON) со строгой проверкой контрольных/BiDi символов,
/// отсутствия YAML-якорей/алиасов/тегов/merge-ключей, дубликатов ключей и глубины дерева.
pub fn parse_strict_yaml<T: DeserializeOwned>(input: &str) -> Result<T, ConfigError> {
    if input.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::InputTooLarge {
            actual: input.len(),
            max: MAX_CONFIG_BYTES,
        });
    }

    reject_control_and_bidi_chars(input)?;

    let opts = strict_ayaml_options();
    validate_yaml_event_stream(input, &opts)?;

    ayaml::from_str_with(input, &opts).map_err(map_ayaml_error)
}

/// Разбирает строгий JSON с контролем размера, запретом дубликатов ключей и глубины вложенности (`<= 16`).
pub fn parse_strict_json<T: DeserializeOwned>(input: &[u8]) -> Result<T, ConfigError> {
    if input.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::InputTooLarge {
            actual: input.len(),
            max: MAX_CONFIG_BYTES,
        });
    }

    if let Ok(text) = std::str::from_utf8(input) {
        reject_control_and_bidi_chars(text)?;
    }

    let value =
        firewall_crypto::parse_strict_json_value(input, MAX_NESTING_DEPTH).map_err(|e| {
            let msg = e.to_string();
            if msg.contains("максимальная глубина вложенности") {
                ConfigError::MaxNestingExceeded {
                    depth: MAX_NESTING_DEPTH + 1,
                    max: MAX_NESTING_DEPTH,
                }
            } else {
                ConfigError::ParseFailed(msg)
            }
        })?;

    // Проверяем уже декодированные строки и ключи JSON (перехватывает `\u202E`, `\u0000` и т.п.).
    validate_json_strings_no_bidi_or_ctrl(&value)?;

    serde_json::from_value(value).map_err(|e| ConfigError::ParseFailed(e.to_string()))
}

fn validate_json_strings_no_bidi_or_ctrl(value: &serde_json::Value) -> Result<(), ConfigError> {
    match value {
        serde_json::Value::String(s) => reject_control_and_bidi_chars(s),
        serde_json::Value::Array(arr) => {
            for item in arr {
                validate_json_strings_no_bidi_or_ctrl(item)?;
            }
            Ok(())
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                reject_control_and_bidi_chars(k)?;
                validate_json_strings_no_bidi_or_ctrl(v)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn strict_ayaml_options() -> ParseOptions {
    let mut limits = Limits::compat();
    limits.max_input_bytes = MAX_CONFIG_BYTES;
    limits.max_depth = MAX_NESTING_DEPTH;
    limits.max_documents = 1;
    limits.max_anchors = 0;
    limits.max_alias_dereferences = 0;
    limits.max_alias_expansion_bytes = 0;
    ParseOptions::new()
        .with_limits(limits)
        .with_merge_keys(false)
}

fn map_ayaml_error(err: ayaml::Error) -> ConfigError {
    if let Some(limit) = err.limit() {
        return match limit.kind() {
            LimitKind::InputBytes => ConfigError::InputTooLarge {
                actual: limit.observed() as usize,
                max: MAX_CONFIG_BYTES,
            },
            LimitKind::Depth => ConfigError::MaxNestingExceeded {
                depth: limit.observed() as usize,
                max: MAX_NESTING_DEPTH,
            },
            LimitKind::Anchors | LimitKind::AliasDereferences | LimitKind::AliasExpansion => {
                ConfigError::YamlAnchorOrAliasForbidden(limit.kind().to_string())
            }
            _ => ConfigError::ParseFailed(err.masked().to_string()),
        };
    }
    ConfigError::ParseFailed(err.masked().to_string())
}

fn reject_control_and_bidi_chars(input: &str) -> Result<(), ConfigError> {
    for ch in input.chars() {
        let code = ch as u32;
        let is_forbidden_ascii_ctrl =
            (code < 0x20 && !matches!(ch, '\t' | '\n' | '\r')) || code == 0x7F;
        let is_bidi = matches!(
            ch,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        );
        if is_forbidden_ascii_ctrl || is_bidi {
            return Err(ConfigError::ParseFailed(format!(
                "обнаружен запрещённый управляющий или BiDi-символ U+{code:04X}"
            )));
        }
    }
    Ok(())
}

enum ContainerState {
    Seq,
    Map {
        expecting_key: bool,
        seen_keys: BTreeSet<String>,
    },
}

/// Проходит по реальному событийному потоку парсера `ayaml` (YAML 1.2.2) и отклоняет:
/// - любые `&anchor`, `*alias`, `!tag`, `%TAG`;
/// - merge-ключи `<<` в позиции ключа маппинга;
/// - дублирующиеся ключи маппинга на любом уровне вложенности;
/// - нескалярные ключи маппинга;
/// - превышение глубины `MAX_NESTING_DEPTH`.
fn validate_yaml_event_stream(input: &str, opts: &ParseOptions) -> Result<(), ConfigError> {
    let stream = ayaml::parse_events_with(input, opts).map_err(map_ayaml_error)?;
    let mut stack: Vec<ContainerState> = Vec::new();
    let mut doc_count = 0usize;

    for ev_res in stream {
        let ev = ev_res.map_err(map_ayaml_error)?;
        match ev {
            Event::StreamStart { .. } | Event::StreamEnd { .. } => {}
            Event::DocumentStart { .. } => {
                doc_count += 1;
                if doc_count > 1 {
                    return Err(ConfigError::ParseFailed(
                        "допускается строго один YAML-документ".to_owned(),
                    ));
                }
            }
            Event::DocumentEnd { .. } => {}
            Event::Directive { name, .. } => {
                if name.eq_ignore_ascii_case("TAG") {
                    return Err(ConfigError::YamlAnchorOrAliasForbidden("%TAG".to_owned()));
                }
            }
            Event::Alias { .. } => {
                return Err(ConfigError::YamlAnchorOrAliasForbidden("*alias".to_owned()));
            }
            Event::Scalar {
                value,
                style,
                tag,
                anchor,
                ..
            } => {
                if anchor.is_some() {
                    return Err(ConfigError::YamlAnchorOrAliasForbidden(
                        "&anchor".to_owned(),
                    ));
                }
                if tag.is_some() {
                    return Err(ConfigError::YamlAnchorOrAliasForbidden("!tag".to_owned()));
                }
                // Проверяем декодированный скаляр (перехватывает escape-последовательности `\u202E`, `\x00` и др.).
                reject_control_and_bidi_chars(value.as_ref())?;
                if let Some(ContainerState::Map {
                    expecting_key,
                    seen_keys,
                }) = stack.last_mut()
                {
                    if *expecting_key {
                        if style == ScalarStyle::Plain && value.as_ref() == "<<" {
                            return Err(ConfigError::YamlAnchorOrAliasForbidden("<<".to_owned()));
                        }
                        if !seen_keys.insert(value.into_owned()) {
                            return Err(ConfigError::ParseFailed(
                                "обнаружен дублирующийся ключ в YAML-маппинге".to_owned(),
                            ));
                        }
                        *expecting_key = false;
                    } else {
                        *expecting_key = true;
                    }
                }
            }
            Event::SequenceStart { tag, anchor, .. } => {
                if anchor.is_some() {
                    return Err(ConfigError::YamlAnchorOrAliasForbidden(
                        "&anchor".to_owned(),
                    ));
                }
                if tag.is_some() {
                    return Err(ConfigError::YamlAnchorOrAliasForbidden("!tag".to_owned()));
                }
                if matches!(
                    stack.last(),
                    Some(ContainerState::Map {
                        expecting_key: true,
                        ..
                    })
                ) {
                    return Err(ConfigError::ParseFailed(
                        "нескалярный ключ (sequence) в YAML-маппинге запрещён".to_owned(),
                    ));
                }
                let next_depth = stack.len() + 1;
                if next_depth > MAX_NESTING_DEPTH {
                    return Err(ConfigError::MaxNestingExceeded {
                        depth: next_depth,
                        max: MAX_NESTING_DEPTH,
                    });
                }
                stack.push(ContainerState::Seq);
            }
            Event::MappingStart { tag, anchor, .. } => {
                if anchor.is_some() {
                    return Err(ConfigError::YamlAnchorOrAliasForbidden(
                        "&anchor".to_owned(),
                    ));
                }
                if tag.is_some() {
                    return Err(ConfigError::YamlAnchorOrAliasForbidden("!tag".to_owned()));
                }
                if matches!(
                    stack.last(),
                    Some(ContainerState::Map {
                        expecting_key: true,
                        ..
                    })
                ) {
                    return Err(ConfigError::ParseFailed(
                        "нескалярный ключ (mapping) в YAML-маппинге запрещён".to_owned(),
                    ));
                }
                let next_depth = stack.len() + 1;
                if next_depth > MAX_NESTING_DEPTH {
                    return Err(ConfigError::MaxNestingExceeded {
                        depth: next_depth,
                        max: MAX_NESTING_DEPTH,
                    });
                }
                stack.push(ContainerState::Map {
                    expecting_key: true,
                    seen_keys: BTreeSet::new(),
                });
            }
            Event::SequenceEnd { .. } | Event::MappingEnd { .. } => {
                let _ = stack.pop();
                if let Some(ContainerState::Map { expecting_key, .. }) = stack.last_mut() {
                    *expecting_key = true;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;
    use serde_json::Value;

    use super::*;

    #[derive(Debug, Deserialize, PartialEq)]
    #[serde(deny_unknown_fields)]
    struct Sample {
        name: String,
        source: String,
    }

    #[test]
    fn rejects_yaml_anchors_aliases_tags_merge_and_multiline_quote_bypass() {
        let bomb = "a: &x [1, 2]\nb: *x\n";
        assert!(matches!(
            parse_strict_yaml::<Value>(bomb),
            Err(ConfigError::YamlAnchorOrAliasForbidden(_))
        ));

        let merge = "base: {a: 1}\nchild:\n  <<: {a: 2}\n";
        assert!(matches!(
            parse_strict_yaml::<Value>(merge),
            Err(ConfigError::YamlAnchorOrAliasForbidden(_))
        ));

        // 2-строчная инверсия чётности кавычек, обходившая наивный построчный сканер
        let multiline_bypass = "{ a: \"line1\n\", b: &x [1], c: *x } # \"\n";
        assert!(matches!(
            parse_strict_yaml::<Value>(multiline_bypass),
            Err(ConfigError::YamlAnchorOrAliasForbidden(_))
        ));

        let custom_tag = "a: !!str hello\n";
        assert!(matches!(
            parse_strict_yaml::<Value>(custom_tag),
            Err(ConfigError::YamlAnchorOrAliasForbidden(_))
        ));
    }

    #[test]
    fn rejects_duplicate_keys_bidi_and_control_chars_in_yaml_and_json() {
        let dup_yaml = "a: 1\nb: 2\na: 3\n";
        assert!(matches!(
            parse_strict_yaml::<Value>(dup_yaml),
            Err(ConfigError::ParseFailed(_))
        ));

        let dup_nested_yaml = "outer:\n  x: 1\n  x: 2\n";
        assert!(matches!(
            parse_strict_yaml::<Value>(dup_nested_yaml),
            Err(ConfigError::ParseFailed(_))
        ));

        let dup_json = br#"{"a": 1, "a": 2}"#;
        assert!(matches!(
            parse_strict_json::<Value>(dup_json),
            Err(ConfigError::ParseFailed(_))
        ));

        // Trojan Source Unicode BiDi RLO (U+202E)
        let bidi_yaml = "name: \"safe\u{202E}evil\"\nsource: ok\n";
        assert!(matches!(
            parse_strict_yaml::<Sample>(bidi_yaml),
            Err(ConfigError::ParseFailed(_))
        ));

        // ASCII control char (NUL / BEL)
        let ctrl_yaml = "name: \"bad\u{0007}\"\nsource: ok\n";
        assert!(matches!(
            parse_strict_yaml::<Sample>(ctrl_yaml),
            Err(ConfigError::ParseFailed(_))
        ));

        // Escape-обход BiDi и NUL внутри двойных кавычек YAML и JSON
        let escaped_bidi_yaml = "name: \"safe\\u202Eevil\"\nsource: ok\n";
        assert!(matches!(
            parse_strict_yaml::<Sample>(escaped_bidi_yaml),
            Err(ConfigError::ParseFailed(_))
        ));
        let escaped_bidi_json = br#"{"name":"safe\u202eevil","source":"ok"}"#;
        assert!(matches!(
            parse_strict_json::<Sample>(escaped_bidi_json),
            Err(ConfigError::ParseFailed(_))
        ));
        let escaped_nul_json = br#"{"name":"nul\u0000","source":"ok"}"#;
        assert!(matches!(
            parse_strict_json::<Sample>(escaped_nul_json),
            Err(ConfigError::ParseFailed(_))
        ));
    }

    #[test]
    fn allows_negation_inside_quoted_strings_and_rejects_deep_nesting() -> Result<(), ConfigError> {
        let ok_yaml = "name: allow-wan\nsource: \"!edl:threat-feed\"\n";
        let parsed: Sample = parse_strict_yaml(ok_yaml)?;
        assert_eq!(parsed.source, "!edl:threat-feed");

        let deep = "[".repeat(20) + &"]".repeat(20);
        assert!(matches!(
            parse_strict_json::<Value>(deep.as_bytes()),
            Err(ConfigError::MaxNestingExceeded { .. })
        ));
        assert!(matches!(
            parse_strict_yaml::<Value>(&deep),
            Err(ConfigError::MaxNestingExceeded { .. })
        ));
        Ok(())
    }
}
