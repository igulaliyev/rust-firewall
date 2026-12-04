//! Нативный конечный автомат Active/Passive кластера (`firewall-ha`, `HA-01..04`):
//! - ZERO Keepalived / VRRP (All-or-Nothing Sync Group);
//! - `preempt: false` (узел после восстановления остаётся `Standby`, не вызывая flappy failover);
//! - учёт `bond min_links` (`active_slaves >= min_links` = только деградация, `< min_links` = failover);
//! - арбитраж `witness` в `vrf-mgmt` + `FencedStandby` при одновременной потере peer и witness;
//! - аварийный `ha force-promote` строго для `Superadmin`/`BreakGlass` с подтверждённым `Step-Up FIDO2`.

use firewall_config::AdminRole;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HaNodeState {
    Active,
    Standby,
    DegradedActive,
    FencedStandby,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BondHealthReport {
    pub bond_name: String,
    pub active_slaves: u8,
    pub min_links: u8,
    #[serde(default)]
    pub total_slaves: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaHealthInputs {
    pub peer_reachable: bool,
    pub peer_claims_active: bool,
    pub witness_reachable: bool,
    pub witness_grants_lease: bool,
    pub bonds: Vec<BondHealthReport>,
    pub critical_dataplane_ifaces_up: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HaTransitionAction {
    None,
    /// Переход `Standby -> Active`: инъекция внешнего кэша conntrack + `IFA_F_NODAD` VIP + BIRD Active.
    PromoteToActive {
        reason: String,
    },
    /// Переход `Active -> Standby` / `FencedStandby`: снятие VIP + BIRD Standby (с подавлением маршрутов).
    DemoteToStandby {
        fenced: bool,
        reason: String,
    },
    /// Предупреждение о деградации (например, упал один линк bond, но `active_slaves >= min_links`).
    RaiseDegradedAlert {
        reason: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForcePromoteRequest {
    pub actor: String,
    pub role: AdminRole,
    pub fido2_step_up_verified: bool,
    pub incident_reason: String,
}

/// Детерминированный конечный автомат `Active/Passive` без VRRP и с `preempt: false`.
#[derive(Clone, Debug)]
pub struct HaStateMachine {
    pub node_id: String,
    pub state: HaNodeState,
    pub preempt: bool,
    pub missed_peer_heartbeats: u8,
    pub failover_threshold: u8,
}

impl HaStateMachine {
    #[must_use]
    pub fn new(node_id: impl Into<String>, initial_active: bool, failover_threshold: u8) -> Self {
        Self {
            node_id: node_id.into(),
            state: if initial_active {
                HaNodeState::Active
            } else {
                HaNodeState::Standby
            },
            preempt: false, // Строго false по спецификации HA-01
            missed_peer_heartbeats: 0,
            failover_threshold: failover_threshold.clamp(2, 10),
        }
    }

    /// Проверяет, должен ли UI/API находиться в режиме `Read-Only` (на любом не-Active узле).
    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        !matches!(
            self.state,
            HaNodeState::Active | HaNodeState::DegradedActive
        )
    }

    /// Обрабатывает очередной тик здоровья (`bond min_links`, `peer heartbeat`, `witness` в `vrf-mgmt`).
    pub fn evaluate_tick(&mut self, inputs: &HaHealthInputs) -> HaTransitionAction {
        if inputs.peer_reachable {
            self.missed_peer_heartbeats = 0;
        } else {
            self.missed_peer_heartbeats = self.missed_peer_heartbeats.saturating_add(1);
        }

        let bond_below_min = inputs
            .bonds
            .iter()
            .find(|b| b.active_slaves < b.min_links.max(1));
        let bond_degraded_ok = inputs.bonds.iter().find(|b| {
            let effective_total = b.total_slaves.max(b.min_links);
            b.active_slaves >= b.min_links.max(1) && b.active_slaves < effective_total
        });

        match self.state {
            HaNodeState::Active | HaNodeState::DegradedActive => {
                // 1. Потеря критических интерфейсов или bond ниже min_links -> немедленный demote
                if !inputs.critical_dataplane_ifaces_up || bond_below_min.is_some() {
                    let reason = if let Some(b) = bond_below_min {
                        format!(
                            "bond {} ниже min_links ({} < {})",
                            b.bond_name, b.active_slaves, b.min_links
                        )
                    } else {
                        "критический data-plane интерфейс down".to_owned()
                    };
                    self.state = HaNodeState::Standby;
                    return HaTransitionAction::DemoteToStandby {
                        fenced: false,
                        reason,
                    };
                }

                // 1б. Разрешение Active-Active split-brain: если peer утверждает Active,
                // а у нас нет действующего lease от witness -> немедленный demote в Standby!
                if inputs.peer_reachable
                    && inputs.peer_claims_active
                    && (!inputs.witness_reachable || !inputs.witness_grants_lease)
                {
                    self.state = HaNodeState::Standby;
                    return HaTransitionAction::DemoteToStandby {
                        fenced: false,
                        reason: "обнаружен активный peer без нашего witness-lease (защита от Active-Active)"
                            .to_owned(),
                    };
                }

                // 2. Потеря peer без действующего witness-lease -> защита от split-brain (`FencedStandby`)!
                if self.missed_peer_heartbeats >= self.failover_threshold
                    && (!inputs.witness_reachable || !inputs.witness_grants_lease)
                {
                    self.state = HaNodeState::FencedStandby;
                    return HaTransitionAction::DemoteToStandby {
                        fenced: true,
                        reason: "потеря peer без кворума witness: FencedStandby".to_owned(),
                    };
                }

                // 3. Bond деградировал, но active_slaves >= min_links -> только alert, БЕЗ failover!
                if let Some(b) = bond_degraded_ok {
                    if self.state != HaNodeState::DegradedActive {
                        self.state = HaNodeState::DegradedActive;
                        return HaTransitionAction::RaiseDegradedAlert {
                            reason: format!(
                                "bond {} деградирован ({} >= min_links {}): остаёмся Active",
                                b.bond_name, b.active_slaves, b.min_links
                            ),
                        };
                    }
                    return HaTransitionAction::None;
                }

                self.state = HaNodeState::Active;
                HaTransitionAction::None
            }
            HaNodeState::Standby => {
                // При preempt: false, если peer жив и Active -> всегда остаёмся Standby
                if inputs.peer_reachable && inputs.peer_claims_active && !self.preempt {
                    return HaTransitionAction::None;
                }

                if self.missed_peer_heartbeats >= self.failover_threshold {
                    if !inputs.critical_dataplane_ifaces_up || bond_below_min.is_some() {
                        return HaTransitionAction::None;
                    }
                    // Для промоута необходим положительный кворум witness в vrf-mgmt!
                    if inputs.witness_reachable && inputs.witness_grants_lease {
                        self.state = HaNodeState::Active;
                        return HaTransitionAction::PromoteToActive {
                            reason:
                                "peer недоступен + witness выдал lease: failover Standby->Active"
                                    .to_owned(),
                        };
                    }
                    // Двойной отказ (peer + witness) -> FencedStandby (НИКАКОГО split-brain!)
                    if !inputs.witness_reachable {
                        self.state = HaNodeState::FencedStandby;
                        return HaTransitionAction::DemoteToStandby {
                            fenced: true,
                            reason: "peer и witness недоступны: переход в FencedStandby".to_owned(),
                        };
                    }
                }
                HaTransitionAction::None
            }
            HaNodeState::FencedStandby => {
                // Автоматический выход из FencedStandby возможен только в обычный Standby при появлении witness или peer
                if inputs.peer_reachable || inputs.witness_reachable {
                    self.state = HaNodeState::Standby;
                }
                HaTransitionAction::None
            }
        }
    }

    /// Аварийный ручной `ha force-promote` из `FencedStandby`/`Standby`:
    /// требует строго `Superadmin` или `BreakGlass` + подтверждённый `Step-Up FIDO2` + непустую причину!
    pub fn emergency_force_promote(
        &mut self,
        req: &ForcePromoteRequest,
    ) -> Result<HaTransitionAction, String> {
        if !matches!(req.role, AdminRole::Superadmin | AdminRole::BreakGlass) {
            return Err(format!(
                "403 Forbidden: ha force-promote разрешён только Superadmin/BreakGlass (получено {:?})",
                req.role
            ));
        }
        if !req.fido2_step_up_verified {
            return Err(
                "403 Forbidden: ha force-promote требует Step-Up FIDO2/WebAuthn".to_owned(),
            );
        }
        if req.incident_reason.trim().len() < 4 {
            return Err("400 Bad Request: укажите incident_reason (>= 4 символов)".to_owned());
        }
        self.state = HaNodeState::Active;
        Ok(HaTransitionAction::PromoteToActive {
            reason: format!(
                "EMERGENCY FORCE-PROMOTE by {} ({:?}): {}",
                req.actor, req.role, req.incident_reason
            ),
        })
    }
}
