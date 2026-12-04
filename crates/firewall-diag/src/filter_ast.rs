//! Безопасный типизированный AST-фильтр диагностики (`FilterAst`, `DIAG-04`):
//! - ZERO регулярных выражений (исключает ReDoS);
//! - ZERO сырого BPF-байткода или tcpdump-строк (исключает инъекции и баги парсера ядра);
//! - жёсткие лимиты глубины (`<= 8`) и числа узлов (`<= 64`).

use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

pub const MAX_FILTER_AST_DEPTH: usize = 8;
pub const MAX_FILTER_AST_NODES: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum FilterAst {
    And { items: Vec<FilterAst> },
    Or { items: Vec<FilterAst> },
    Not { item: Box<FilterAst> },
    SrcCidr { cidr: IpNet },
    DstCidr { cidr: IpNet },
    L4Proto { proto: u8 },
    SrcPort { min: u16, max: u16 },
    DstPort { min: u16, max: u16 },
    Zone { name: String },
    Action { value: String },
    SniSuffix { suffix: String },
}

/// Нормализованная запись пакета/события для вычисления `FilterAst`.
#[derive(Clone, Debug, Default)]
pub struct DiagnosticEventMeta {
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    pub l4_proto: Option<u8>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub zone: Option<String>,
    pub action: Option<String>,
    pub sni: Option<String>,
}

impl FilterAst {
    /// Валидирует глубину (`<= 8`), число узлов (`<= 64`) и диапазоны портов.
    pub fn validate(&self) -> Result<(), String> {
        let mut nodes = 0usize;
        self.validate_rec(1, &mut nodes)
    }

    fn validate_rec(&self, depth: usize, nodes: &mut usize) -> Result<(), String> {
        if depth > MAX_FILTER_AST_DEPTH {
            return Err(format!(
                "превышена максимальная глубина FilterAst ({MAX_FILTER_AST_DEPTH})"
            ));
        }
        *nodes += 1;
        if *nodes > MAX_FILTER_AST_NODES {
            return Err(format!(
                "превышено максимальное число узлов FilterAst ({MAX_FILTER_AST_NODES})"
            ));
        }
        match self {
            Self::And { items } | Self::Or { items } => {
                if items.is_empty() {
                    return Err("пустой составной узел And/Or в FilterAst".to_owned());
                }
                for it in items {
                    it.validate_rec(depth + 1, nodes)?;
                }
            }
            Self::Not { item } => item.validate_rec(depth + 1, nodes)?,
            Self::SrcPort { min, max } | Self::DstPort { min, max } => {
                if min > max {
                    return Err(format!("некорректный диапазон портов {min}..={max}"));
                }
            }
            Self::Zone { name } => {
                if name_or_val_invalid(name) {
                    return Err("недопустимые символы в имени зоны FilterAst".to_owned());
                }
            }
            Self::Action { value } => {
                if name_or_val_invalid(value) {
                    return Err("недопустимые символы в действии FilterAst".to_owned());
                }
            }
            Self::SniSuffix { suffix } => {
                if suffix.is_empty()
                    || suffix.len() > 253
                    || suffix.contains(['*', ' ', '\n', '\r'])
                {
                    return Err("недопустимый SniSuffix в FilterAst".to_owned());
                }
            }
            Self::SrcCidr { .. } | Self::DstCidr { .. } | Self::L4Proto { .. } => {}
        }
        Ok(())
    }

    /// Детерминированное вычисление предиката без аллокаций и regex.
    #[must_use]
    pub fn matches(&self, meta: &DiagnosticEventMeta) -> bool {
        match self {
            Self::And { items } => items.iter().all(|i| i.matches(meta)),
            Self::Or { items } => items.iter().any(|i| i.matches(meta)),
            Self::Not { item } => !item.matches(meta),
            Self::SrcCidr { cidr } => meta.src_ip.is_some_and(|ip| cidr.contains(&ip)),
            Self::DstCidr { cidr } => meta.dst_ip.is_some_and(|ip| cidr.contains(&ip)),
            Self::L4Proto { proto } => meta.l4_proto == Some(*proto),
            Self::SrcPort { min, max } => meta.src_port.is_some_and(|p| p >= *min && p <= *max),
            Self::DstPort { min, max } => meta.dst_port.is_some_and(|p| p >= *min && p <= *max),
            Self::Zone { name } => meta.zone.as_deref().is_some_and(|z| z == name),
            Self::Action { value } => meta
                .action
                .as_deref()
                .is_some_and(|a| a.eq_ignore_ascii_case(value)),
            Self::SniSuffix { suffix } => meta.sni.as_deref().is_some_and(|sni| {
                let s = sni.trim_end_matches('.').to_ascii_lowercase();
                let suf = suffix.trim_end_matches('.').to_ascii_lowercase();
                s == suf || s.ends_with(&format!(".{suf}"))
            }),
        }
    }
}

fn name_or_val_invalid(s: &str) -> bool {
    s.is_empty()
        || s.len() > 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}
