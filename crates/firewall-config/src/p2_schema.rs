//! Декларативная схема расширений `P2`:
//! - `VLAN-aware Bridge + SVI` / `Transparent Mode` (`bridge_profiles`, `mstpd`, `DAI`, `RA/DHCP Guard`, `IFACE-05`, `L2-01..05`);
//! - `Multi-Tenant VRF-Lite` (`tenant_vrfs`, `inter_vrf_leaks`, `ROUTE-05`) и `BGP FlowSpec RX` (`ROUTE-03`);
//! - Прогрессивные режимы аутентификации `P2` (`W3C DBSC`, `RFC 9449 DPoP`, `CTAP 2.3 ML-DSA-65`);
//! - Встроенный safe-Rust итеративный `DNSSEC`-рекурсор (`DnsRecursorEngine::HickoryRecursor`);
//! - Ускорение и диагностика `eBPF / XDP` (`EbpfAccelerationConfig`, `QOS-04`, `OBS-04`, `DIAG-05`).

use std::net::{IpAddr, SocketAddr};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::schema::{AddressFamily, L4Proto};

// ============================================================================
// 1. P2 VLAN-aware Bridge / SVI и Transparent Mode (`IFACE-05`, `L2-01..05`)
// ============================================================================

/// Роль порта в программном L2-мосте.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgePortRole {
    Uplink,
    #[default]
    Access,
}

/// Режим `mcast_router` на порту моста (защита от Rogue IGMP/MLD Querier).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeMcastRouterMode {
    /// `IFLA_BRPORT_MULTICAST_ROUTER = 0` — порт никогда не может стать multicast-роутером.
    #[default]
    Never,
    /// `IFLA_BRPORT_MULTICAST_ROUTER = 1` — автообнаружение на доверенном uplink.
    Auto,
    /// `IFLA_BRPORT_MULTICAST_ROUTER = 2` — постоянный порт multicast-роутера.
    Permanent,
}

/// Профиль STP/RSTP моста (`mstpd` в sandbox + ядерный `bpdu_guard`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeStpConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Режим протокола (`rstp` 802.1w через `mstpd`).
    #[serde(default = "default_rstp_mode")]
    pub mode: String,
    /// Максимальное число TCN-событий в секунду (защита от TCN-шторма, `L2-05`).
    #[serde(default = "default_tcn_rate_pps")]
    pub tcn_rate_limit_pps: u32,
}

impl Default for BridgeStpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: default_rstp_mode(),
            tcn_rate_limit_pps: default_tcn_rate_pps(),
        }
    }
}

/// Политика безопасности отдельного slave-порта моста (`L2-01..05`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgePortSecurityConfig {
    pub name: String,
    #[serde(default)]
    pub role: BridgePortRole,
    #[serde(default = "default_port_mac_limit")]
    pub mac_limit: u32,
    #[serde(default)]
    pub unknown_unicast_flood: bool,
    #[serde(default)]
    pub mcast_flood: bool,
    #[serde(default)]
    pub bcast_flood: bool,
    #[serde(default)]
    pub mcast_router: BridgeMcastRouterMode,
    /// Запрет `fast_leave` на многопользовательских портах против IGMPv2 Leave DoS (`L2-03`).
    #[serde(default)]
    pub fast_leave: bool,
    #[serde(default = "default_true")]
    pub bpdu_guard: bool,
    #[serde(default)]
    pub root_guard: bool,
    #[serde(default)]
    pub loop_guard: bool,
    #[serde(default)]
    pub port_isolation: bool,
    #[serde(default)]
    pub dai: bool,
    #[serde(default)]
    pub dhcp_snooping: bool,
    #[serde(default)]
    pub ra_guard: bool,
    #[serde(default)]
    pub ndp_inspection: bool,
    #[serde(default)]
    pub trusted_dhcp: bool,
    #[serde(default)]
    pub trusted_ra: bool,
    #[serde(default)]
    pub learning_locked: bool,
    /// Нетегированный PVID порта (по умолчанию `1`).
    #[serde(default)]
    pub pvid: Option<u16>,
    /// Явный список разрешённых 802.1Q VLAN на порту (пустой список = разрешить все VLAN `2..=4094` + PVID 1).
    #[serde(default)]
    pub allowed_vlans: Vec<u16>,
}

impl Default for BridgePortSecurityConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            role: BridgePortRole::Access,
            mac_limit: default_port_mac_limit(),
            unknown_unicast_flood: false,
            mcast_flood: false,
            bcast_flood: true,
            mcast_router: BridgeMcastRouterMode::Never,
            fast_leave: false,
            bpdu_guard: true,
            root_guard: false,
            loop_guard: false,
            port_isolation: false,
            dai: false,
            dhcp_snooping: false,
            ra_guard: false,
            ndp_inspection: false,
            trusted_dhcp: false,
            trusted_ra: false,
            learning_locked: false,
            pvid: None,
            allowed_vlans: Vec::new(),
        }
    }
}

/// Статическая L2-привязка `(порт, MAC, IP)` для `DAI` / `IP Source Guard` / `NDP Inspection`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticBridgeBindingConfig {
    pub port: String,
    /// MAC-адрес в каноническом формате `aa:bb:cc:dd:ee:ff`.
    pub mac: String,
    pub ip: IpAddr,
}

/// Декларативный профиль `P2 Bridge / SVI` или `Transparent Bridge` (`IFACE-05`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeProfileConfig {
    pub bridge: String,
    #[serde(default = "default_fdb_max_learned")]
    pub fdb_max_learned: u32,
    #[serde(default = "default_mac_move_threshold")]
    pub mac_move_alert_threshold_per_sec: u32,
    #[serde(default = "default_true")]
    pub multicast_snooping: bool,
    #[serde(default = "default_mcast_max_groups")]
    pub mcast_max_groups: u32,
    #[serde(default = "default_igmp_version")]
    pub igmp_version: u8,
    #[serde(default = "default_mld_version")]
    pub mld_version: u8,
    /// Обязательный инвариант `IFACE-05` без `br_netfilter`: отброс IPv6-фрагментов на L2 (RFC 6980/7113).
    #[serde(default = "default_true")]
    pub drop_ipv6_fragments_in_bridge: bool,
    /// Прозрачный режим `Bump-in-the-Wire` (без SVI-маршрутизации на самом мосту).
    #[serde(default)]
    pub transparent_mode: bool,
    #[serde(default)]
    pub stp: BridgeStpConfig,
    #[serde(default)]
    pub ports: Vec<BridgePortSecurityConfig>,
    #[serde(default)]
    pub static_bindings: Vec<StaticBridgeBindingConfig>,
}

impl Default for BridgeProfileConfig {
    fn default() -> Self {
        Self {
            bridge: String::new(),
            fdb_max_learned: default_fdb_max_learned(),
            mac_move_alert_threshold_per_sec: default_mac_move_threshold(),
            multicast_snooping: true,
            mcast_max_groups: default_mcast_max_groups(),
            igmp_version: default_igmp_version(),
            mld_version: default_mld_version(),
            drop_ipv6_fragments_in_bridge: true,
            transparent_mode: false,
            stp: BridgeStpConfig::default(),
            ports: Vec::new(),
            static_bindings: Vec::new(),
        }
    }
}

// ============================================================================
// 2. P2 Multi-Tenant VRF-Lite (`ROUTE-05`) и BGP FlowSpec RX (`ROUTE-03`)
// ============================================================================

/// Тенантный VRF (`vrf_id: 1..=4095`, `table_id: 1000..=1999`, `l3mdev` + `ct zone`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantVrfConfig {
    pub name: String,
    pub vrf_id: u16,
    pub table_id: u32,
    #[serde(default)]
    pub interfaces: Vec<String>,
    #[serde(default = "default_true")]
    pub fail_closed_unreachable: bool,
}

/// Декларативный контролируемый меж-VRF маршрут (проходит строгую кросс-валидацию с `filter_forward`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterVrfLeakRouteConfig {
    pub from_vrf: String,
    pub to_vrf: String,
    pub destination_cidr: IpNet,
    pub required_forward_rule_id: String,
}

/// Действие правила `BGP FlowSpec RX` (RFC 8955/8956) после `Policy Guard`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowSpecAction {
    Drop,
    RateLimitBps(u64),
}

/// Принятое или сконфигурированное правило `BGP FlowSpec RX` (`ROUTE-03`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowSpecRuleConfig {
    pub id: String,
    pub family: AddressFamily,
    #[serde(default)]
    pub src_prefix: Option<IpNet>,
    pub dst_prefix: IpNet,
    #[serde(default)]
    pub protocol: Option<L4Proto>,
    #[serde(default)]
    pub dst_port: Option<u16>,
    pub action: FlowSpecAction,
}

// ============================================================================
// 3. P2 Прогрессивный AuthN/AuthZ (`DBSC`, `DPoP`, `CTAP 2.3 ML-DSA-65`)
// ============================================================================

/// Трёхуровневый режим принудительности расширений `P2` поверх обязательного `mTLS x5t#S256`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum P2EnforcementMode {
    #[default]
    Disabled,
    Opportunistic,
    Required,
}

// ============================================================================
// 4. P2 Pure-Rust DNSSEC Recursor (`TI-03`/`TI-05`)
// ============================================================================

/// Выбор бэкенд-рекурсора за `firewall-dns-proxy`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsRecursorEngine {
    /// P1 по умолчанию: минимальный изолированный `Unbound` на `127.0.0.1:5353`.
    #[default]
    UnboundLoopback,
    /// P2: встроенный 100% safe-Rust итеративный рекурсор + `DNSSEC`-валидатор на `aws-lc-rs`.
    HickoryRecursor,
}

/// Якорь доверия `DNSSEC DS` (RFC 4034) для корневой или делегированной зоны.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnssecTrustAnchorConfig {
    /// Зона в нижнем регистре (например, `"."` для корневой зоны или `"example.test"`).
    pub zone: String,
    pub key_tag: u16,
    /// Номер алгоритма DNSSEC (`8` RSASHA256, `13` ECDSAP256SHA256, `14` ECDSAP384SHA384, `15` ED25519).
    pub algorithm: u8,
    /// Тип дайджеста DS (`2` SHA-256, `4` SHA-384).
    pub digest_type: u8,
    /// Шестнадцатеричный дайджест DS.
    pub digest_hex: String,
}

/// Параметры встроенного safe-Rust итеративного рекурсора (`firewall-dns-proxy`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustRecursorConfig {
    #[serde(default = "default_true")]
    pub qname_minimisation: bool,
    #[serde(default = "default_true")]
    pub use_0x20: bool,
    #[serde(default = "default_true")]
    pub dnssec_validate: bool,
    #[serde(default = "default_max_delegation_depth")]
    pub max_delegation_depth: u8,
    #[serde(default = "default_max_ns_queries_per_level")]
    pub max_ns_queries_per_level: u8,
    #[serde(default)]
    pub root_hints: Vec<SocketAddr>,
    #[serde(default)]
    pub trust_anchors_ds: Vec<DnssecTrustAnchorConfig>,
    /// Компактный список блокируемых имён/IP NS (`rpz-nsdname` / `rpz-nsip`, `<= 5000`).
    #[serde(default)]
    pub rpz_ns_blocklist: Vec<String>,
}

impl Default for RustRecursorConfig {
    fn default() -> Self {
        Self {
            qname_minimisation: true,
            use_0x20: true,
            dnssec_validate: true,
            max_delegation_depth: default_max_delegation_depth(),
            max_ns_queries_per_level: default_max_ns_queries_per_level(),
            root_hints: Vec::new(),
            trust_anchors_ds: Vec::new(),
            rpz_ns_blocklist: Vec::new(),
        }
    }
}

// ============================================================================
// 5. P2 eBPF / XDP ускорение и диагностика (`QOS-04`, `OBS-04`, `DIAG-05`)
// ============================================================================

/// Конфигурация опционального ускорения на `eBPF / XDP` (`ebpf/firewall-ebpf`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EbpfAccelerationConfig {
    #[serde(default)]
    pub xdp_enabled: bool,
    #[serde(default)]
    pub xdp_interfaces: Vec<String>,
    #[serde(default)]
    pub xdp_syn_cookie: bool,
    /// Пассивная `tc-bpf` телеметрия `TCP RTT` на `TC clsact pref 250` (`OBS-04`).
    #[serde(default)]
    pub tc_rtt_telemetry_enabled: bool,
    #[serde(default)]
    pub tc_rtt_interfaces: Vec<String>,
    /// Ограниченный диагностический трассировщик `kfree_skb_reason` (`DIAG-05`).
    #[serde(default)]
    pub pwru_tracer_enabled: bool,
    #[serde(default = "default_pwru_max_ttl")]
    pub pwru_max_ttl_sec: u32,
}

impl Default for EbpfAccelerationConfig {
    fn default() -> Self {
        Self {
            xdp_enabled: false,
            xdp_interfaces: Vec::new(),
            xdp_syn_cookie: false,
            tc_rtt_telemetry_enabled: false,
            tc_rtt_interfaces: Vec::new(),
            pwru_tracer_enabled: false,
            pwru_max_ttl_sec: default_pwru_max_ttl(),
        }
    }
}

const fn default_true() -> bool {
    true
}
fn default_rstp_mode() -> String {
    "rstp".to_owned()
}
const fn default_tcn_rate_pps() -> u32 {
    5
}
const fn default_port_mac_limit() -> u32 {
    8
}
const fn default_fdb_max_learned() -> u32 {
    2048
}
const fn default_mac_move_threshold() -> u32 {
    20
}
const fn default_mcast_max_groups() -> u32 {
    256
}
const fn default_igmp_version() -> u8 {
    3
}
const fn default_mld_version() -> u8 {
    2
}
const fn default_max_delegation_depth() -> u8 {
    16
}
const fn default_max_ns_queries_per_level() -> u8 {
    4
}
const fn default_pwru_max_ttl() -> u32 {
    30
}
