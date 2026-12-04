//! Multi-WAN SLA Health Prober (`WAN-01..05`):
//! - изолированные пробы через `SO_BINDTODEVICE` + `SO_MARK = wan_id | MARK_STRICT_OVERRIDE` (100% safe `rustix`);
//! - гистерезис `down_threshold` / `up_threshold` и кольцевой 24h RAM-таймлайн (`<= 4 МБ`);
//! - точная семантика сброса состояний: при `down` сбрасываются сессии `dead_wan_id`,
//!   а при `recover` (в группе `failback: auto`) сбрасываются UDP/SIP/WG сессии **нижестоящих резервных `mark_id`**
//!   той же `gateway_group`, гарантируя возврат потоков на основной WAN!

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::OwnedFd;
use std::time::Duration;

use firewall_config::{
    FailbackPolicy, FlushStatesMode, GatewayGroupConfig, MultiWanRoutingConfig, WanGatewayConfig,
};
use firewall_netlink::uapi::{MARK_STRICT_OVERRIDE, MARK_WAN_ID_MASK};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};

use crate::ServiceError;

/// Жёсткий потолок памяти 24h RAM-таймлайна Multi-WAN health-проб (`<= 4 МБ`).
pub const MAX_WAN_TIMELINE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GatewayHealthStatus {
    Up,
    Down,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeSample {
    pub timestamp_unix: u64,
    pub gateway_id: String,
    pub success: bool,
    pub rtt_us: Option<u32>,
}

/// Точное действие, которое Control Plane обязан выполнить при изменении состояния WAN-шлюза.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WanTransitionAction {
    /// Заменить default в персональной таблице упавшего шлюза на `blackhole default`.
    SetTableBlackhole { gateway_id: String, table_id: u32 },
    /// Восстановить рабочий default-маршрут в персональной таблице шлюза.
    RestoreGatewayTable { gateway_id: String, table_id: u32 },
    /// Сбросить состояния conntrack + nf_flowtable по маске `(mark & 0xFF) == target_mark_id`.
    FlushConntrackByWanMark {
        target_mark_id: u8,
        mask: u32,
        only_l4_proto: Option<u8>,
        reason: String,
    },
}

#[derive(Clone, Debug)]
struct GwRuntime {
    cfg: WanGatewayConfig,
    status: GatewayHealthStatus,
    consecutive_fail: u8,
    consecutive_ok: u8,
}

/// Детерминированный конечный автомат здоровья Multi-WAN шлюзов и 24h RAM-таймлайн.
pub struct MultiWanHealthTracker {
    gateways: BTreeMap<String, GwRuntime>,
    groups: Vec<GatewayGroupConfig>,
    timeline: VecDeque<ProbeSample>,
    timeline_bytes: usize,
}

impl MultiWanHealthTracker {
    #[must_use]
    pub fn new(routing: &MultiWanRoutingConfig) -> Self {
        let mut gateways = BTreeMap::new();
        for gw in &routing.gateways {
            gateways.insert(
                gw.id.clone(),
                GwRuntime {
                    cfg: gw.clone(),
                    status: GatewayHealthStatus::Up,
                    consecutive_fail: 0,
                    consecutive_ok: 0,
                },
            );
        }
        Self {
            gateways,
            groups: routing.gateway_groups.clone(),
            timeline: VecDeque::new(),
            timeline_bytes: 0,
        }
    }

    /// Возвращает множество `mark_id` всех шлюзов в состоянии `Down`.
    #[must_use]
    pub fn down_marks(&self) -> BTreeSet<u8> {
        self.gateways
            .values()
            .filter(|g| g.status == GatewayHealthStatus::Down)
            .map(|g| g.cfg.mark_id)
            .collect()
    }

    #[must_use]
    pub fn status_of(&self, gw_id: &str) -> Option<GatewayHealthStatus> {
        self.gateways.get(gw_id).map(|g| g.status)
    }

    #[must_use]
    pub fn timeline_len(&self) -> usize {
        self.timeline.len()
    }

    #[must_use]
    pub fn timeline_bytes(&self) -> usize {
        self.timeline_bytes
    }

    /// Регистрирует результат очередной пробы и возвращает список необходимых переключений и сбросов `conntrack`.
    pub fn record_probe(
        &mut self,
        gateway_id: &str,
        success: bool,
        rtt_us: Option<u32>,
        now_unix: u64,
    ) -> Vec<WanTransitionAction> {
        let sample = ProbeSample {
            timestamp_unix: now_unix,
            gateway_id: gateway_id.to_owned(),
            success,
            rtt_us,
        };
        let entry_bytes = std::mem::size_of::<ProbeSample>() + sample.gateway_id.capacity();
        while self.timeline_bytes.saturating_add(entry_bytes) > MAX_WAN_TIMELINE_BYTES {
            if let Some(old) = self.timeline.pop_front() {
                self.timeline_bytes = self
                    .timeline_bytes
                    .saturating_sub(std::mem::size_of::<ProbeSample>() + old.gateway_id.capacity());
            } else {
                break;
            }
        }
        self.timeline_bytes = self.timeline_bytes.saturating_add(entry_bytes);
        self.timeline.push_back(sample);

        let mut actions = Vec::new();
        let Some(rt) = self.gateways.get_mut(gateway_id) else {
            return actions;
        };
        let gw_cfg = rt.cfg.clone();

        if success {
            rt.consecutive_fail = 0;
            rt.consecutive_ok = rt.consecutive_ok.saturating_add(1);
            if rt.status == GatewayHealthStatus::Down
                && rt.consecutive_ok >= gw_cfg.health_check.up_threshold.max(1)
            {
                rt.status = GatewayHealthStatus::Up;
                actions.push(WanTransitionAction::RestoreGatewayTable {
                    gateway_id: gw_cfg.id.clone(),
                    table_id: gw_cfg.table_id,
                });
                // Критичный инвариант WAN-03: при восстановлении основного шлюза сбрасываем состояния
                // с `mark_id` НИЖЕСТОЯЩИХ РЕЗЕРВНЫХ шлюзов той же gateway_group (с `failback: auto`)!
                if gw_cfg.health_check.flush_states_on_recover != FlushStatesMode::None {
                    let only_proto = match gw_cfg.health_check.flush_states_on_recover {
                        FlushStatesMode::Udp => Some(17u8),
                        FlushStatesMode::All => None,
                        FlushStatesMode::None => return actions,
                    };
                    let backup_marks = self.lower_tier_backup_marks(&gw_cfg.id);
                    for bm in backup_marks {
                        actions.push(WanTransitionAction::FlushConntrackByWanMark {
                            target_mark_id: bm,
                            mask: MARK_WAN_ID_MASK,
                            only_l4_proto: only_proto,
                            reason: format!(
                                "recover {}: возврат потоков с резервного mark_id={bm}",
                                gw_cfg.id
                            ),
                        });
                    }
                }
            }
        } else {
            rt.consecutive_ok = 0;
            rt.consecutive_fail = rt.consecutive_fail.saturating_add(1);
            if rt.status == GatewayHealthStatus::Up
                && rt.consecutive_fail >= gw_cfg.health_check.down_threshold.max(1)
            {
                rt.status = GatewayHealthStatus::Down;
                actions.push(WanTransitionAction::SetTableBlackhole {
                    gateway_id: gw_cfg.id.clone(),
                    table_id: gw_cfg.table_id,
                });
                if gw_cfg.health_check.flush_states_on_down != FlushStatesMode::None {
                    let only_proto = match gw_cfg.health_check.flush_states_on_down {
                        FlushStatesMode::Udp => Some(17u8),
                        FlushStatesMode::All => None,
                        FlushStatesMode::None => return actions,
                    };
                    actions.push(WanTransitionAction::FlushConntrackByWanMark {
                        target_mark_id: gw_cfg.mark_id,
                        mask: MARK_WAN_ID_MASK,
                        only_l4_proto: only_proto,
                        reason: format!("down {}: сброс сессий упавшего WAN", gw_cfg.id),
                    });
                }
            }
        }

        actions
    }

    fn lower_tier_backup_marks(&self, recovered_gw_id: &str) -> Vec<u8> {
        let mut marks = BTreeSet::new();
        for grp in &self.groups {
            if grp.failback != FailbackPolicy::Auto {
                continue;
            }
            let Some(rec_member) = grp.members.iter().find(|m| m.gateway == recovered_gw_id) else {
                continue;
            };
            for m in &grp.members {
                if m.tier > rec_member.tier
                    && let Some(gw) = self.gateways.get(&m.gateway)
                {
                    marks.insert(gw.cfg.mark_id);
                }
            }
        }
        marks.into_iter().collect()
    }
}

/// Создаёт изолированный TCP-сокет пробы с `SO_BINDTODEVICE` и `SO_MARK = wan_mark_id | MARK_STRICT_OVERRIDE`
/// (гарантирует независимую проверку одного и того же целевого IP через разные WAN без утечки в `main`).
pub fn open_isolated_wan_probe_socket(
    ifname: &str,
    wan_mark_id: u8,
    target: SocketAddr,
    timeout: Duration,
) -> Result<OwnedFd, ServiceError> {
    let domain = match target.ip() {
        IpAddr::V4(_) => Domain::IPV4,
        IpAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::STREAM.cloexec(), Some(Protocol::TCP))?;
    sock.set_read_timeout(Some(timeout))?;
    sock.set_write_timeout(Some(timeout))?;
    sock.bind_device(Some(ifname.as_bytes()))?;
    let mark = u32::from(wan_mark_id) | MARK_STRICT_OVERRIDE;
    sock.set_mark(mark)?;
    Ok(OwnedFd::from(sock))
}
