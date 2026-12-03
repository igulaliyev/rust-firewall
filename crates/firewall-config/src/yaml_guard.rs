//! Безопасный парсер YAML/JSON с защитой от anchor bombs (`&`/`*`/`<<`), тегов и избыточной глубины.

use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::error::ConfigError;

/// Максимальный размер одного документа декларативной конфигурации (4 МиБ).
pub const MAX_CONFIG_BYTES: usize = 4 * 1024 * 1024;
/// Максимальная глубина вложенности объектов и массивов в конфигурации.
pub const MAX_NESTING_DEPTH: usize = 16;

/// Разбирает входной YAML (или JSON) со строгой проверкой размера, отсутствия YAML-алиасов и глубины дерева.
pub fn parse_strict_yaml<T: DeserializeOwned>(input: &str) -> Result<T, ConfigError> {
    if input.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::InputTooLarge {
            actual: input.len(),
            max: MAX_CONFIG_BYTES,
        });
    }

    reject_yaml_anchors_aliases_and_tags(input)?;

    let value: Value =
        ayaml::from_str(input).map_err(|e| ConfigError::ParseFailed(e.to_string()))?;
    check_json_depth(&value, 1)?;

    serde_json::from_value(value).map_err(|e| ConfigError::ParseFailed(e.to_string()))
}

/// Разбирает строгий JSON с контролем размера и глубины вложенности.
pub fn parse_strict_json<T: DeserializeOwned>(input: &[u8]) -> Result<T, ConfigError> {
    if input.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::InputTooLarge {
            actual: input.len(),
            max: MAX_CONFIG_BYTES,
        });
    }

    let value: Value =
        serde_json::from_slice(input).map_err(|e| ConfigError::ParseFailed(e.to_string()))?;
    check_json_depth(&value, 1)?;

    serde_json::from_value(value).map_err(|e| ConfigError::ParseFailed(e.to_string()))
}

/// Лексически сканирует YAML вне строковых литералов и комментариев, отклоняя `&anchor`, `*alias`,
/// `<<` merge keys и произвольные YAML-теги `!tag` для предотвращения Billion Laughs и инъекций типов.
fn reject_yaml_anchors_aliases_and_tags(input: &str) -> Result<(), ConfigError> {
    for raw_line in input.lines() {
        let mut chars = raw_line.chars().peekable();
        let mut in_single = false;
        let mut in_double = false;
        let mut escaped = false;
        let mut at_value_boundary = true;

        while let Some(ch) = chars.next() {
            if in_double {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_double = false;
                }
                continue;
            }
            if in_single {
                if ch == '\'' {
                    if chars.peek() == Some(&'\'') {
                        let _ = chars.next();
                    } else {
                        in_single = false;
                    }
                }
                continue;
            }

            if ch == '#' {
                break;
            }
            if ch == '"' {
                in_double = true;
                at_value_boundary = false;
                continue;
            }
            if ch == '\'' {
                in_single = true;
                at_value_boundary = false;
                continue;
            }

            if ch == '<' && chars.peek() == Some(&'<') {
                return Err(ConfigError::YamlAnchorOrAliasForbidden("<<".to_owned()));
            }

            if at_value_boundary && matches!(ch, '&' | '*' | '!') {
                // Разрешаем единственное логическое отрицание `!` внутри строки, но вне кавычек `&`, `*`, `!` — это маркеры YAML.
                return Err(ConfigError::YamlAnchorOrAliasForbidden(ch.to_string()));
            }

            at_value_boundary = ch.is_whitespace() || matches!(ch, ':' | '-' | '[' | '{' | ',');
        }
    }
    Ok(())
}

fn check_json_depth(value: &Value, depth: usize) -> Result<(), ConfigError> {
    if depth > MAX_NESTING_DEPTH {
        return Err(ConfigError::MaxNestingExceeded {
            depth,
            max: MAX_NESTING_DEPTH,
        });
    }
    match value {
        Value::Array(items) => {
            for item in items {
                check_json_depth(item, depth + 1)?;
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                check_json_depth(v, depth + 1)?;
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    #[derive(Debug, Deserialize, PartialEq)]
    struct Sample {
        name: String,
        source: String,
    }

    #[test]
    fn rejects_yaml_anchors_aliases_and_merge_keys() {
        let bomb = "a: &x [1, 2]\nb: *x\n";
        assert!(matches!(
            parse_strict_yaml::<serde_json::Value>(bomb),
            Err(ConfigError::YamlAnchorOrAliasForbidden(_))
        ));

        let merge = "base: {a: 1}\nchild:\n  <<: *base\n";
        assert!(matches!(
            parse_strict_yaml::<serde_json::Value>(merge),
            Err(ConfigError::YamlAnchorOrAliasForbidden(_))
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
        Ok(())
    }
}
