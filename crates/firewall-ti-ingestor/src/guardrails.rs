//! `Global Safety Guardrails` для Threat Intelligence (`TI-02..03`):
//! - точное бинарное вычитание `never_block_allowlist` из любых CIDR (исключает самоблокировку `vrf-mgmt` / DNS / шлюза);
//! - контроль глобального бюджета `max_total_cidr_elements`;
//! - защита от отравленного фида (`max_delta_percent`, с `cold_start_bypass_delta`) и сохранение `Last Known Good` (LKG).

use std::collections::{BTreeMap, BTreeSet};

use firewall_config::TiDnsConfig;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

/// Параметры `Global Safety Guardrails` для движка Threat Intelligence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TiGuardrailsConfig {
    pub max_total_cidr_elements: u32,
    pub max_delta_percent: u8,
    pub cold_start_bypass_delta: bool,
    pub never_block_allowlist: Vec<IpNet>,
    pub never_block_domains: Vec<String>,
}

impl TiGuardrailsConfig {
    #[must_use]
    pub fn from_ti_dns_config(cfg: &TiDnsConfig, max_delta_percent: u8) -> Self {
        Self {
            max_total_cidr_elements: cfg.max_total_cidr_elements,
            max_delta_percent,
            cold_start_bypass_delta: true,
            never_block_allowlist: cfg.never_block_allowlist.clone(),
            never_block_domains: cfg.never_block_domains.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TiFeedApplyOutcome {
    Applied {
        feed_id: String,
        cidr_count: usize,
        delta_percent: u8,
        cold_start: bool,
    },
    RejectedPoisonedDelta {
        feed_id: String,
        previous_count: usize,
        candidate_count: usize,
        delta_percent: u16,
        max_delta_percent: u8,
        kept_lkg_count: usize,
    },
    RejectedBudgetExceeded {
        feed_id: String,
        proposed_total: usize,
        max_total: usize,
        kept_lkg_count: usize,
    },
}

/// Движок предохранителей Threat Intelligence с хранением `Last Known Good` по каждому фиду.
#[derive(Clone, Debug)]
pub struct TiGuardrailEngine {
    cfg: TiGuardrailsConfig,
    lkg_by_feed: BTreeMap<String, Vec<IpNet>>,
}

impl TiGuardrailEngine {
    #[must_use]
    pub fn new(cfg: TiGuardrailsConfig) -> Self {
        Self {
            cfg,
            lkg_by_feed: BTreeMap::new(),
        }
    }

    /// Обновляет глобальные параметры предохранителей (`max_total_cidr_elements`, allowlist)
    /// БЕЗ сброса накопленного кэша `lkg_by_feed` (сохраняя защиту от отравления при reload конфига).
    pub fn update_global_config(&mut self, cfg: TiGuardrailsConfig) {
        self.cfg = cfg;
    }

    /// Проверяет и применяет обновлённый набор CIDR для `feed_id` с глобальной политикой.
    /// При нарушении `max_delta_percent` или глобального бюджета сохраняет `Last Known Good`.
    pub fn evaluate_and_commit_feed(
        &mut self,
        feed_id: &str,
        raw_cidrs: &[IpNet],
    ) -> TiFeedApplyOutcome {
        self.evaluate_and_commit_feed_with_policy(
            feed_id,
            raw_cidrs,
            self.cfg.max_delta_percent,
            self.cfg.cold_start_bypass_delta,
        )
    }

    /// Проверяет и применяет обновлённый набор CIDR для `feed_id` с индивидуальной per-feed политикой
    /// (`max_delta_percent`, `cold_start_bypass_delta`).
    pub fn evaluate_and_commit_feed_with_policy(
        &mut self,
        feed_id: &str,
        raw_cidrs: &[IpNet],
        max_delta_percent: u8,
        cold_start_bypass_delta: bool,
    ) -> TiFeedApplyOutcome {
        let sanitized = subtract_cidr_list(raw_cidrs, &self.cfg.never_block_allowlist);
        // Защита от скрытого покрытия всего Интернета малым числом широких префиксов (например, 32× /5 = 0.0.0.0/0):
        // считаем суммарную площадь IPv4-адресного пространства (> 5% от 2^32 или префикс < /8 запрещены!).
        let mut total_v4_ips: u64 = 0;
        let mut has_overbroad_v4 = false;
        for net in &sanitized {
            if let IpNet::V4(v4) = net {
                if v4.prefix_len() < 8 {
                    has_overbroad_v4 = true;
                    break;
                }
                let host_bits = 32u32.saturating_sub(u32::from(v4.prefix_len()));
                let count = 1u64.checked_shl(host_bits).unwrap_or(u64::MAX);
                total_v4_ips = total_v4_ips.saturating_add(count);
            }
        }
        const MAX_FEED_V4_IPS: u64 = (1u64 << 32) / 20; // 5% всего пространства IPv4
        if has_overbroad_v4 || total_v4_ips > MAX_FEED_V4_IPS {
            return TiFeedApplyOutcome::RejectedBudgetExceeded {
                feed_id: feed_id.to_owned(),
                proposed_total: sanitized.len(),
                max_total: usize::try_from(self.cfg.max_total_cidr_elements).unwrap_or(usize::MAX),
                kept_lkg_count: self.lkg_by_feed.get(feed_id).map_or(0, Vec::len),
            };
        }
        let candidate_count = sanitized.len();
        let prev = self.lkg_by_feed.get(feed_id);

        if let Some(prev_list) = prev {
            let prev_count = prev_list.len();
            if prev_count > 0 {
                let diff = candidate_count.abs_diff(prev_count);
                let delta_pct = diff.saturating_mul(100) / prev_count;
                if delta_pct > usize::from(max_delta_percent) {
                    return TiFeedApplyOutcome::RejectedPoisonedDelta {
                        feed_id: feed_id.to_owned(),
                        previous_count: prev_count,
                        candidate_count,
                        delta_percent: u16::try_from(delta_pct).unwrap_or(u16::MAX),
                        max_delta_percent,
                        kept_lkg_count: prev_count,
                    };
                }
            }
        } else if !cold_start_bypass_delta && candidate_count > 0 {
            return TiFeedApplyOutcome::RejectedPoisonedDelta {
                feed_id: feed_id.to_owned(),
                previous_count: 0,
                candidate_count,
                delta_percent: 100,
                max_delta_percent,
                kept_lkg_count: 0,
            };
        }

        let other_total: usize = self
            .lkg_by_feed
            .iter()
            .filter(|(k, _)| k.as_str() != feed_id)
            .map(|(_, v)| v.len())
            .sum();
        let proposed_total = other_total.saturating_add(candidate_count);
        let max_total = usize::try_from(self.cfg.max_total_cidr_elements).unwrap_or(usize::MAX);
        if proposed_total > max_total {
            return TiFeedApplyOutcome::RejectedBudgetExceeded {
                feed_id: feed_id.to_owned(),
                proposed_total,
                max_total,
                kept_lkg_count: prev.map_or(0, Vec::len),
            };
        }

        let cold_start = prev.is_none();
        let delta_percent = prev.filter(|p| !p.is_empty()).map_or(0, |p| {
            u8::try_from(candidate_count.abs_diff(p.len()).saturating_mul(100) / p.len())
                .unwrap_or(100)
        });

        self.lkg_by_feed.insert(feed_id.to_owned(), sanitized);
        TiFeedApplyOutcome::Applied {
            feed_id: feed_id.to_owned(),
            cidr_count: candidate_count,
            delta_percent,
            cold_start,
        }
    }

    /// Возвращает объединённый дедуплицированный список активных CIDR по всем фидам.
    #[must_use]
    pub fn merged_active_cidrs(&self) -> Vec<IpNet> {
        let mut set = BTreeSet::new();
        for list in self.lkg_by_feed.values() {
            for &c in list {
                set.insert(c);
            }
        }
        set.into_iter().collect()
    }
}

/// Вычитает каждый префикс `never_block` из списка `cidrs` (с точным разбиением родительских префиксов).
#[must_use]
pub fn subtract_cidr_list(cidrs: &[IpNet], never_block: &[IpNet]) -> Vec<IpNet> {
    let mut current: Vec<IpNet> = cidrs.iter().map(|c| c.trunc()).collect();
    for &ex in never_block {
        let ex_t = ex.trunc();
        let mut next = Vec::with_capacity(current.len());
        for c in current {
            subtract_one(c, ex_t, &mut next);
        }
        current = next;
    }
    let set: BTreeSet<IpNet> = current.into_iter().collect();
    set.into_iter().collect()
}

fn subtract_one(base: IpNet, exclude: IpNet, out: &mut Vec<IpNet>) {
    match (base, exclude) {
        (IpNet::V4(b), IpNet::V4(e)) => subtract_v4(b, e, out),
        (IpNet::V6(b), IpNet::V6(e)) => subtract_v6(b, e, out),
        _ => out.push(base),
    }
}

fn subtract_v4(base: Ipv4Net, ex: Ipv4Net, out: &mut Vec<IpNet>) {
    if ex.contains(&base) {
        return;
    }
    if !base.contains(&ex) {
        out.push(IpNet::V4(base));
        return;
    }
    // `ex` строго внутри `base`: спускаемся бинарным делением до совпадения
    let mut cur = base;
    while cur.prefix_len() < ex.prefix_len() {
        let next_len = cur.prefix_len() + 1;
        let net_u32 = u32::from(cur.network());
        let bit = 1u32 << (32 - next_len);
        let Ok(left) = Ipv4Net::new(std::net::Ipv4Addr::from(net_u32), next_len) else {
            return;
        };
        let Ok(right) = Ipv4Net::new(std::net::Ipv4Addr::from(net_u32 | bit), next_len) else {
            return;
        };
        if left.contains(&ex) {
            out.push(IpNet::V4(right));
            cur = left;
        } else {
            out.push(IpNet::V4(left));
            cur = right;
        }
    }
}

fn subtract_v6(base: Ipv6Net, ex: Ipv6Net, out: &mut Vec<IpNet>) {
    if ex.contains(&base) {
        return;
    }
    if !base.contains(&ex) {
        out.push(IpNet::V6(base));
        return;
    }
    let mut cur = base;
    while cur.prefix_len() < ex.prefix_len() {
        let next_len = cur.prefix_len() + 1;
        let net_u128 = u128::from(cur.network());
        let bit = 1u128 << (128 - next_len);
        let Ok(left) = Ipv6Net::new(std::net::Ipv6Addr::from(net_u128), next_len) else {
            return;
        };
        let Ok(right) = Ipv6Net::new(std::net::Ipv6Addr::from(net_u128 | bit), next_len) else {
            return;
        };
        if left.contains(&ex) {
            out.push(IpNet::V6(right));
            cur = left;
        } else {
            out.push(IpNet::V6(left));
            cur = right;
        }
    }
}
