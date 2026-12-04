//! Компактный суффиксный Radix/FST-снимок доменов (`SuffixRadixSnapshot`) с wait-free подменой
//! через `ArcSwap`, вычитанием `never_block_domains` и fuzz-безопасной бинарной сериализацией.

use std::collections::BTreeMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};

const SNAPSHOT_MAGIC: &[u8; 6] = b"FWDS1\0";
const MAX_SERIALIZED_NODES: usize = 500_000;
const MAX_DOMAIN_LEN: usize = 253;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainEntry {
    pub domain: String,
    pub feed_id: String,
    pub category: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainMatch {
    pub matched_suffix: String,
    pub feed_id: String,
    pub category: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct SuffixNode {
    children: BTreeMap<String, usize>,
    terminal: Option<(u16, u16)>, // (feed_idx, category_idx)
}

/// Иммутабельный снимок обратного суффиксного префиксного дерева (по меткам DNS справа налево).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuffixRadixSnapshot {
    feeds: Vec<String>,
    categories: Vec<String>,
    nodes: Vec<SuffixNode>,
    allow_nodes: Vec<SuffixNode>,
    domain_count: usize,
}

impl Default for SuffixRadixSnapshot {
    fn default() -> Self {
        Self {
            feeds: Vec::new(),
            categories: Vec::new(),
            nodes: vec![SuffixNode::default()],
            allow_nodes: vec![SuffixNode::default()],
            domain_count: 0,
        }
    }
}

impl SuffixRadixSnapshot {
    /// Компилирует дедуплицированный суффиксный снимок с гарантированным приоритетом `never_block_domains`.
    #[must_use]
    pub fn compile(entries: &[DomainEntry], never_block_domains: &[String]) -> Self {
        let mut snap = Self::default();
        let mut feed_map: BTreeMap<String, u16> = BTreeMap::new();
        let mut cat_map: BTreeMap<String, u16> = BTreeMap::new();

        for allow in never_block_domains {
            if let Some(norm) = normalize_domain(allow) {
                insert_labels(&mut snap.allow_nodes, &norm, (0, 0));
            }
        }

        // Собираем и сортируем по числу меток (сначала более короткие родительские суффиксы) для дедупликации
        let mut normalized: Vec<(String, &str, &str)> = entries
            .iter()
            .filter_map(|e| {
                let norm = normalize_domain(&e.domain)?;
                Some((norm, e.feed_id.as_str(), e.category.as_str()))
            })
            .collect();
        normalized.sort_by(|a, b| {
            let la = a.0.split('.').count();
            let lb = b.0.split('.').count();
            la.cmp(&lb).then_with(|| a.0.cmp(&b.0))
        });

        for (domain, feed_id, category) in normalized {
            // Если точный домен в never_block — не добавляем его в block-дерево
            if lookup_in_tree(&snap.allow_nodes, &domain).is_some() {
                continue;
            }
            // Если родительский суффикс уже заблокирован — пропускаем избыточный поддомен
            if lookup_in_tree(&snap.nodes, &domain).is_some() {
                continue;
            }
            let f_idx = intern(&mut snap.feeds, &mut feed_map, feed_id);
            let c_idx = intern(&mut snap.categories, &mut cat_map, category);
            insert_labels(&mut snap.nodes, &domain, (f_idx, c_idx));
            snap.domain_count += 1;
        }

        snap
    }

    #[must_use]
    pub const fn domain_count(&self) -> usize {
        self.domain_count
    }

    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Проверяет домен (точное совпадение или суффикс любого уровня).
    /// `never_block_domains` всегда имеют абсолютный приоритет над блокировкой.
    #[must_use]
    pub fn lookup_domain(&self, query: &str) -> Option<DomainMatch> {
        let norm = normalize_domain(query)?;
        if lookup_in_tree(&self.allow_nodes, &norm).is_some() {
            return None;
        }
        let (matched_suffix, (f_idx, c_idx)) = lookup_in_tree(&self.nodes, &norm)?;
        Some(DomainMatch {
            matched_suffix,
            feed_id: self
                .feeds
                .get(usize::from(f_idx))
                .cloned()
                .unwrap_or_default(),
            category: self
                .categories
                .get(usize::from(c_idx))
                .cloned()
                .unwrap_or_default(),
        })
    }

    /// Сериализует снимок в компактный детерминированный бинарный буфер (для быстрого старта/обмена).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(SNAPSHOT_MAGIC);
        write_str_table(&mut out, &self.feeds);
        write_str_table(&mut out, &self.categories);
        write_tree(&mut out, &self.nodes);
        write_tree(&mut out, &self.allow_nodes);
        out.extend_from_slice(&(u32::try_from(self.domain_count).unwrap_or(0)).to_le_bytes());
        out
    }

    /// Fuzz-безопасная десериализация снимка (валидирует границы, индексы и число узлов).
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < SNAPSHOT_MAGIC.len() || &bytes[..6] != SNAPSHOT_MAGIC {
            return None;
        }
        let mut cur = &bytes[6..];
        let feeds = read_str_table(&mut cur, 4096)?;
        let categories = read_str_table(&mut cur, 4096)?;
        let nodes = read_tree(&mut cur, feeds.len(), categories.len())?;
        let allow_nodes = read_tree(&mut cur, feeds.len().max(1), categories.len().max(1))?;
        let domain_count = usize::try_from(read_u32(&mut cur)?).ok()?;
        Some(Self {
            feeds,
            categories,
            nodes,
            allow_nodes,
            domain_count,
        })
    }
}

/// Wait-free горячий фильтр доменов на базе `ArcSwap<SuffixRadixSnapshot>`.
pub struct HotDomainFilter {
    current: Arc<ArcSwap<SuffixRadixSnapshot>>,
}

impl Default for HotDomainFilter {
    fn default() -> Self {
        Self::new(SuffixRadixSnapshot::default())
    }
}

impl HotDomainFilter {
    #[must_use]
    pub fn new(initial: SuffixRadixSnapshot) -> Self {
        Self {
            current: Arc::new(ArcSwap::from_pointee(initial)),
        }
    }

    /// Атомарно подменяет снимок без блокировки потоков инспекции (`firewall-l7-guard`, `firewall-dns-proxy`).
    pub fn swap_snapshot(&self, next: SuffixRadixSnapshot) {
        self.current.store(Arc::new(next));
    }

    #[must_use]
    pub fn lookup(&self, domain: &str) -> Option<DomainMatch> {
        self.current.load().lookup_domain(domain)
    }

    #[must_use]
    pub fn domain_count(&self) -> usize {
        self.current.load().domain_count()
    }
}

/// Нормализует DNS-имя: lowercase, убирает ведущие `*.` и завершающую точку, проверяет допустимые символы.
#[must_use]
pub fn normalize_domain(raw: &str) -> Option<String> {
    let mut s = raw.trim().trim_end_matches('.');
    while let Some(rest) = s.strip_prefix("*.") {
        s = rest;
    }
    let s = s.trim_start_matches('.');
    if s.is_empty() || s.len() > MAX_DOMAIN_LEN {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    let mut label_count = 0usize;
    for label in lower.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return None;
        }
        label_count += 1;
    }
    if label_count == 0 {
        return None;
    }
    Some(lower)
}

fn intern(vec: &mut Vec<String>, map: &mut BTreeMap<String, u16>, s: &str) -> u16 {
    if let Some(&idx) = map.get(s) {
        return idx;
    }
    let idx = u16::try_from(vec.len()).unwrap_or(u16::MAX);
    vec.push(s.to_owned());
    map.insert(s.to_owned(), idx);
    idx
}

fn insert_labels(nodes: &mut Vec<SuffixNode>, norm_domain: &str, terminal: (u16, u16)) {
    let mut cur = 0usize;
    for label in norm_domain.rsplit('.') {
        let next = if let Some(&idx) = nodes[cur].children.get(label) {
            idx
        } else {
            let idx = nodes.len();
            nodes.push(SuffixNode::default());
            nodes[cur].children.insert(label.to_owned(), idx);
            idx
        };
        cur = next;
    }
    nodes[cur].terminal = Some(terminal);
}

fn lookup_in_tree(nodes: &[SuffixNode], norm_domain: &str) -> Option<(String, (u16, u16))> {
    if nodes.is_empty() {
        return None;
    }
    let mut cur = 0usize;
    let mut matched_labels: Vec<&str> = Vec::new();
    let mut best: Option<(String, (u16, u16))> = None;

    for label in norm_domain.rsplit('.') {
        let Some(&next) = nodes[cur].children.get(label) else {
            break;
        };
        if next >= nodes.len() {
            break;
        }
        matched_labels.push(label);
        cur = next;
        if let Some(term) = nodes[cur].terminal {
            let mut rev = matched_labels.clone();
            rev.reverse();
            best = Some((rev.join("."), term));
        }
    }
    best
}

fn write_str_table(out: &mut Vec<u8>, items: &[String]) {
    out.extend_from_slice(&(u32::try_from(items.len()).unwrap_or(0)).to_le_bytes());
    for s in items {
        let b = s.as_bytes();
        out.extend_from_slice(&(u16::try_from(b.len()).unwrap_or(0)).to_le_bytes());
        out.extend_from_slice(&b[..b.len().min(usize::from(u16::MAX))]);
    }
}

fn read_str_table(cur: &mut &[u8], max_items: usize) -> Option<Vec<String>> {
    let count = usize::try_from(read_u32(cur)?).ok()?;
    if count > max_items {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let len = usize::from(read_u16(cur)?);
        if cur.len() < len {
            return None;
        }
        let s = std::str::from_utf8(&cur[..len]).ok()?.to_owned();
        *cur = &cur[len..];
        out.push(s);
    }
    Some(out)
}

fn write_tree(out: &mut Vec<u8>, nodes: &[SuffixNode]) {
    out.extend_from_slice(&(u32::try_from(nodes.len()).unwrap_or(0)).to_le_bytes());
    for node in nodes {
        match node.terminal {
            Some((f, c)) => {
                out.push(1);
                out.extend_from_slice(&f.to_le_bytes());
                out.extend_from_slice(&c.to_le_bytes());
            }
            None => out.push(0),
        }
        out.extend_from_slice(&(u32::try_from(node.children.len()).unwrap_or(0)).to_le_bytes());
        for (k, &child_idx) in &node.children {
            let kb = k.as_bytes();
            out.push(u8::try_from(kb.len()).unwrap_or(0));
            out.extend_from_slice(&kb[..kb.len().min(63)]);
            out.extend_from_slice(&(u32::try_from(child_idx).unwrap_or(0)).to_le_bytes());
        }
    }
}

fn read_tree(cur: &mut &[u8], max_feeds: usize, max_cats: usize) -> Option<Vec<SuffixNode>> {
    let count = usize::try_from(read_u32(cur)?).ok()?;
    if count == 0 || count > MAX_SERIALIZED_NODES {
        return None;
    }
    let mut nodes = Vec::with_capacity(count);
    for _ in 0..count {
        let has_term = read_u8(cur)?;
        let terminal = if has_term == 1 {
            let f = read_u16(cur)?;
            let c = read_u16(cur)?;
            if usize::from(f) >= max_feeds.max(1) || usize::from(c) >= max_cats.max(1) {
                return None;
            }
            Some((f, c))
        } else if has_term == 0 {
            None
        } else {
            return None;
        };
        let n_children = usize::try_from(read_u32(cur)?).ok()?;
        if n_children > 65_536 {
            return None;
        }
        let mut children = BTreeMap::new();
        for _ in 0..n_children {
            let klen = usize::from(read_u8(cur)?);
            if klen == 0 || klen > 63 || cur.len() < klen {
                return None;
            }
            let k = std::str::from_utf8(&cur[..klen]).ok()?.to_owned();
            *cur = &cur[klen..];
            let child_idx = usize::try_from(read_u32(cur)?).ok()?;
            if child_idx >= count {
                return None;
            }
            children.insert(k, child_idx);
        }
        nodes.push(SuffixNode { children, terminal });
    }
    Some(nodes)
}

fn read_u8(cur: &mut &[u8]) -> Option<u8> {
    let (&b, rest) = cur.split_first()?;
    *cur = rest;
    Some(b)
}

fn read_u16(cur: &mut &[u8]) -> Option<u16> {
    if cur.len() < 2 {
        return None;
    }
    let v = u16::from_le_bytes([cur[0], cur[1]]);
    *cur = &cur[2..];
    Some(v)
}

fn read_u32(cur: &mut &[u8]) -> Option<u32> {
    if cur.len() < 4 {
        return None;
    }
    let v = u32::from_le_bytes([cur[0], cur[1], cur[2], cur[3]]);
    *cur = &cur[4..];
    Some(v)
}
