//! Декларативные структуры конфигурации `P1 Enterprise`:
//! `LAG/LACP`, `QinQ`, `PPPoE`, `WireGuard + Rosenpass`, `XFRM`, `vrf-telemetry`, `Selective Proxy ARP/NDP`,
//! `Multi-WAN / PBR`, `BIRD 2` (`BGP`/`OSPF`/`BFD`/`RPKI`/`RTBH`/`FlowSpec`), `QoS` (`CAKE`/`HTB`),
//! `Port Mirroring`, `L2 Storm Control`, `nf_flowtable`, двухконтурный `IPS`, `TI / Protective DNS`,
//! `Split-Path Telemetry Push`, `Continuous Device Posture / OpenID SSF` и `HA Active/Passive`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

use crate::p2_schema::{DnsRecursorEngine, RustRecursorConfig};
use crate::schema::{AddressFamily, L4Proto, PortRange};

const fn default_true() -> bool {
    true
}

// ============================================================================
// 1. Расширения интерфейсов (`bond`, `WireGuard`, `ERSPAN`, `Proxy Neighbor`)
// ============================================================================

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BondMode {
    #[default]
    #[serde(rename = "802.3ad")]
    Ieee8023ad,
    ActiveBackup,
    BalanceXor,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BondXmitHashPolicy {
    Layer2,
    #[serde(rename = "layer2+3")]
    Layer2Plus3,
    #[default]
    #[serde(rename = "layer3+4")]
    Layer3Plus4,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LacpRate {
    #[default]
    Fast,
    Slow,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BondConfig {
    #[serde(default)]
    pub mode: BondMode,
    #[serde(default)]
    pub slaves: Vec<String>,
    #[serde(default)]
    pub xmit_hash_policy: BondXmitHashPolicy,
    #[serde(default)]
    pub lacp_rate: LacpRate,
    #[serde(default = "default_miimon_ms")]
    pub miimon_ms: u32,
    #[serde(default = "default_min_links")]
    pub min_links: u16,
}

const fn default_miimon_ms() -> u32 {
    100
}

const fn default_min_links() -> u16 {
    1
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireguardPeerConfig {
    pub public_key_b64: String,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub allowed_ips: Vec<IpNet>,
    #[serde(default)]
    pub persistent_keepalive_sec: u16,
    #[serde(default)]
    pub rosenpass_peer_id: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireguardConfig {
    pub listen_port: u16,
    #[serde(default)]
    pub fwmark: u32,
    #[serde(default)]
    pub rosenpass_enabled: bool,
    #[serde(default)]
    pub private_key_ref: Option<String>,
    /// Явный `floating_vip`, на который `nat_postrouting` выполняет `SNAT` внешнего UDP-трафика WireGuard в HA.
    #[serde(default)]
    pub external_snat_vip: Option<IpAddr>,
    #[serde(default)]
    pub egress_wan_interface: Option<String>,
    #[serde(default)]
    pub peers: Vec<WireguardPeerConfig>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErspanConfig {
    #[serde(default = "default_erspan_ver")]
    pub version: u8,
    pub remote_ip: IpAddr,
    pub egress_interface: String,
    pub session_id: u16,
}

const fn default_erspan_ver() -> u8 {
    2
}

/// Адресный `Selective Proxy ARP/NDP` через `rtnetlink RTM_NEWNEIGH` (`NTF_PROXY`, при `proxy_arp = 0`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyNeighborConfig {
    pub ip: IpAddr,
    #[serde(default = "default_true")]
    pub require_unicast_route: bool,
}

// ============================================================================
// 2. Multi-WAN и Policy-Based Routing (PBR)
// ============================================================================

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayHealthMethod {
    Icmp,
    Tcp,
    #[default]
    IcmpAndTcp,
    IcmpOrSipOptions,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlushStatesMode {
    #[default]
    None,
    Udp,
    All,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayHealthCheckConfig {
    #[serde(default)]
    pub targets: Vec<IpAddr>,
    #[serde(default)]
    pub method: GatewayHealthMethod,
    #[serde(default = "default_hc_interval_ms")]
    pub interval_ms: u32,
    #[serde(default = "default_hc_down")]
    pub down_threshold: u8,
    #[serde(default = "default_hc_up")]
    pub up_threshold: u8,
    #[serde(default = "default_flush_all")]
    pub flush_states_on_down: FlushStatesMode,
    #[serde(default)]
    pub flush_states_on_recover: FlushStatesMode,
}

const fn default_hc_interval_ms() -> u32 {
    1000
}
const fn default_hc_down() -> u8 {
    3
}
const fn default_hc_up() -> u8 {
    5
}
const fn default_flush_all() -> FlushStatesMode {
    FlushStatesMode::All
}

impl Default for GatewayHealthCheckConfig {
    fn default() -> Self {
        Self {
            targets: Vec::new(),
            method: GatewayHealthMethod::IcmpAndTcp,
            interval_ms: default_hc_interval_ms(),
            down_threshold: default_hc_down(),
            up_threshold: default_hc_up(),
            flush_states_on_down: FlushStatesMode::All,
            flush_states_on_recover: FlushStatesMode::None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WanGatewayConfig {
    pub id: String,
    pub interface: String,
    pub family: AddressFamily,
    /// `None` означает динамический nexthop (`PPPoE`/`DHCP`), обновляемый через `rtnetlink`.
    #[serde(default)]
    pub nexthop: Option<IpAddr>,
    /// Допустимый диапазон: `100..=199`.
    pub table_id: u32,
    /// Допустимый диапазон: `1..=250` (`0xFE` зарезервирован под `BLACKHOLE`).
    pub mark_id: u8,
    #[serde(default)]
    pub health_check: GatewayHealthCheckConfig,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayGroupMode {
    #[default]
    Failover,
    LoadBalance,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailbackPolicy {
    #[default]
    Auto,
    Manual,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StickyMode {
    #[default]
    SrcDst,
    FiveTuple,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AllDownPolicy {
    #[default]
    Blackhole,
    MainFallback,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayGroupMemberConfig {
    pub gateway: String,
    #[serde(default = "default_tier")]
    pub tier: u8,
    #[serde(default = "default_weight")]
    pub weight: u16,
}

const fn default_tier() -> u8 {
    1
}
const fn default_weight() -> u16 {
    50
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayGroupConfig {
    pub id: String,
    #[serde(default)]
    pub mode: GatewayGroupMode,
    #[serde(default)]
    pub failback: FailbackPolicy,
    #[serde(default)]
    pub sticky: StickyMode,
    #[serde(default)]
    pub members: Vec<GatewayGroupMemberConfig>,
    #[serde(default)]
    pub on_all_down: AllDownPolicy,
    #[serde(default)]
    pub allow_cross_zone_failover: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PbrRuleConfig {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub family: AddressFamily,
    pub ingress_zone: String,
    #[serde(default)]
    pub source_cidr: Option<IpNet>,
    #[serde(default)]
    pub destination_cidr: Option<IpNet>,
    #[serde(default)]
    pub protocol: Option<L4Proto>,
    #[serde(default)]
    pub destination_ports: Vec<PortRange>,
    #[serde(default = "default_true")]
    pub bypass_local_routes: bool,
    pub target_group: String,
    #[serde(default)]
    pub qos_class_id: Option<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MultiWanRoutingConfig {
    #[serde(default)]
    pub gateways: Vec<WanGatewayConfig>,
    #[serde(default)]
    pub gateway_groups: Vec<GatewayGroupConfig>,
    #[serde(default)]
    pub pbr_rules: Vec<PbrRuleConfig>,
}

// ============================================================================
// 3. Динамическая маршрутизация (`BIRD 2`: `BGP`, `OSPF`, `BFD`, `RPKI`)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BfdProfileConfig {
    pub name: String,
    #[serde(default = "default_bfd_ms")]
    pub min_tx_ms: u16,
    #[serde(default = "default_bfd_ms")]
    pub min_rx_ms: u16,
    #[serde(default = "default_bfd_mult")]
    pub detect_multiplier: u8,
    #[serde(default = "default_true")]
    pub gtsm_ttl_255: bool,
}

const fn default_bfd_ms() -> u16 {
    100
}
const fn default_bfd_mult() -> u8 {
    3
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpkiValidatorConfig {
    pub address: IpAddr,
    #[serde(default = "default_rpki_port")]
    pub port: u16,
    #[serde(default = "default_vrf_mgmt_name")]
    pub vrf: String,
}

const fn default_rpki_port() -> u16 {
    8282
}
fn default_vrf_mgmt_name() -> String {
    "vrf-mgmt".to_owned()
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpkiConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub rov_strict: bool,
    #[serde(default = "default_rpki_stale")]
    pub stale_ttl_sec: u32,
    #[serde(default)]
    pub validators: Vec<RpkiValidatorConfig>,
}

const fn default_rpki_stale() -> u32 {
    3600
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefixListEntryConfig {
    pub seq: u32,
    pub permit: bool,
    pub cidr: IpNet,
    /// Нижняя граница длины префикса (`ge`); если не задана (и `le` не задан), применяются все подсети `cidr+`.
    #[serde(default)]
    pub ge: Option<u8>,
    /// Верхняя граница длины префикса (`le`).
    #[serde(default)]
    pub le: Option<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefixListConfig {
    pub name: String,
    pub family: AddressFamily,
    #[serde(default)]
    pub entries: Vec<PrefixListEntryConfig>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BgpRole {
    Customer,
    Provider,
    Peer,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BgpAuthMode {
    #[default]
    TcpAo,
    TcpMd5Legacy,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BgpAuthConfig {
    #[serde(default)]
    pub mode: BgpAuthMode,
    pub key_ref: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaxPrefixAction {
    #[default]
    Restart,
    Disable,
    WarnOnly,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BgpMaxPrefixConfig {
    pub limit: u32,
    #[serde(default = "default_warn_pct")]
    pub warning_percent: u8,
    #[serde(default)]
    pub action: MaxPrefixAction,
}

const fn default_warn_pct() -> u8 {
    80
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BgpHaStandbyMode {
    None,
    #[default]
    DegradedAnnounce,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BgpNeighborConfig {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub peer_ip: IpAddr,
    pub remote_as: u32,
    pub interface: String,
    #[serde(default)]
    pub bgp_role: Option<BgpRole>,
    #[serde(default = "default_gtsm_hops")]
    pub gtsm_hops: u8,
    #[serde(default)]
    pub auth: Option<BgpAuthConfig>,
    #[serde(default)]
    pub bfd_profile: Option<String>,
    #[serde(default)]
    pub max_prefix: Option<BgpMaxPrefixConfig>,
    #[serde(default)]
    pub import_policy: Option<String>,
    #[serde(default)]
    pub export_policy: Option<String>,
    #[serde(default)]
    pub rtbh_community: Option<String>,
    #[serde(default)]
    pub flowspec_tx: bool,
    /// P2: приёмник `BGP FlowSpec RX` (RFC 8955/8956) строго под `Policy Guard`.
    #[serde(default)]
    pub flowspec_rx: bool,
    /// Необязательное человекочитаемое описание пира (безопасно усекается по границе UTF-8).
    #[serde(default)]
    pub description: Option<String>,
}

const fn default_gtsm_hops() -> u8 {
    1
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BgpConfig {
    #[serde(default)]
    pub enabled: bool,
    pub local_as: u32,
    #[serde(default = "default_true")]
    pub ebgp_requires_policy: bool,
    #[serde(default = "default_true")]
    pub graceful_restart: bool,
    #[serde(default = "default_drain_sec")]
    pub graceful_shutdown_drain_sec: u16,
    #[serde(default)]
    pub ha_standby_mode: BgpHaStandbyMode,
    #[serde(default)]
    pub neighbors: Vec<BgpNeighborConfig>,
    #[serde(default)]
    pub rtbh_prefixes: Vec<IpNet>,
}

const fn default_drain_sec() -> u16 {
    15
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OspfInterfaceConfig {
    pub name: String,
    #[serde(default = "default_true")]
    pub point_to_point: bool,
    #[serde(default)]
    pub passive: bool,
    #[serde(default)]
    pub auth_key_ref: Option<String>,
    #[serde(default)]
    pub bfd_profile: Option<String>,
    #[serde(default = "default_true")]
    pub mtu_strict_match: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OspfAreaConfig {
    pub id: String,
    #[serde(default)]
    pub interfaces: Vec<OspfInterfaceConfig>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OspfConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub stub_by_default: bool,
    #[serde(default = "default_true")]
    pub ha_standby_stub_router: bool,
    #[serde(default)]
    pub areas: Vec<OspfAreaConfig>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DynamicRoutingConfig {
    pub router_id: String,
    #[serde(default = "default_true")]
    pub ecmp_l4_hash: bool,
    #[serde(default)]
    pub bfd_profiles: Vec<BfdProfileConfig>,
    #[serde(default)]
    pub rpki: RpkiConfig,
    #[serde(default)]
    pub prefix_lists: Vec<PrefixListConfig>,
    #[serde(default)]
    pub bgp: BgpConfig,
    #[serde(default)]
    pub ospf: OspfConfig,
    /// P2: явно разрешённые тенантные VRF, в таблицы которых `BIRD 2` может синхронизировать маршруты (без `protocol pipe`).
    #[serde(default)]
    pub allowed_tenant_vrfs: Vec<String>,
}

// ============================================================================
// 4. QoS (`CAKE`, `HTB+fq_codel`), Port Mirroring, Storm Control, Flowtable
// ============================================================================

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QosProfileKind {
    #[default]
    FairAqm,
    SlaHierarchical,
    /// P2: lockless egress-only `eBPF EDT` (`BPF_SKB_TSTAMP_DELIVERY_MONO` + `mq` + `sch_fq`, `QOS-04`).
    HighSpeedEdt,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QosSlaClassConfig {
    pub class_id: u8,
    pub name: String,
    pub cir_kbps: u32,
    pub pir_kbps: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QosInterfaceConfig {
    pub interface: String,
    #[serde(default)]
    pub profile: QosProfileKind,
    pub egress_kbps: u32,
    #[serde(default)]
    pub ingress_kbps: Option<u32>,
    #[serde(default)]
    pub overhead_bytes: u16,
    #[serde(default)]
    pub vrf_ct_zone: u16,
    #[serde(default)]
    pub sla_classes: Vec<QosSlaClassConfig>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QosConfig {
    #[serde(default)]
    pub interfaces: Vec<QosInterfaceConfig>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MirrorDestinationKind {
    MirrorPort,
    MirrorVlan,
    Erspan,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MirrorDestinationConfig {
    pub id: String,
    pub kind: MirrorDestinationKind,
    #[serde(default)]
    pub interface: Option<String>,
    #[serde(default)]
    pub parent: Option<String>,
    #[serde(default)]
    pub vlan_id: Option<u16>,
    #[serde(default)]
    pub preserve_inner_vlan: bool,
    #[serde(default)]
    pub erspan: Option<ErspanConfig>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MirrorDirection {
    Ingress,
    Egress,
    #[default]
    Both,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MirrorSourceConfig {
    pub interface: String,
    #[serde(default)]
    pub direction: MirrorDirection,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MirrorSessionConfig {
    pub id: String,
    #[serde(default)]
    pub sources: Vec<MirrorSourceConfig>,
    pub destination: String,
    #[serde(default = "default_mirror_rate_mbps")]
    pub rate_limit_mbps: u32,
    #[serde(default = "default_sampling_ratio")]
    pub sampling_ratio: u32,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

const fn default_mirror_rate_mbps() -> u32 {
    500
}
const fn default_sampling_ratio() -> u32 {
    1
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MirroringConfig {
    #[serde(default)]
    pub destinations: Vec<MirrorDestinationConfig>,
    #[serde(default)]
    pub sessions: Vec<MirrorSessionConfig>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StormControlInterfaceConfig {
    pub interface: String,
    #[serde(default = "default_storm_pps")]
    pub broadcast_pps: u32,
    #[serde(default = "default_storm_pps")]
    pub multicast_pps: u32,
    #[serde(default = "default_storm_pps")]
    pub unknown_unicast_pps: u32,
}

const fn default_storm_pps() -> u32 {
    2000
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StormControlConfig {
    #[serde(default)]
    pub interfaces: Vec<StormControlInterfaceConfig>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowtableConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_tap_packets")]
    pub offload_after_packets: u32,
    #[serde(default = "default_tap_bytes")]
    pub offload_after_bytes: u32,
    #[serde(default)]
    pub hw_offload: bool,
    #[serde(default)]
    pub devices: Vec<String>,
}

const fn default_tap_packets() -> u32 {
    12
}
const fn default_tap_bytes() -> u32 {
    12_288
}

impl Default for FlowtableConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            offload_after_packets: default_tap_packets(),
            offload_after_bytes: default_tap_bytes(),
            hw_offload: false,
            devices: Vec::new(),
        }
    }
}

// ============================================================================
// 5. Двухконтурный IPS, Threat Intelligence / Protective DNS, Telemetry, Posture, HA
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpsEngine {
    L7Guard,
    SuricataDeep,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpsFailMode {
    #[default]
    Closed,
    OpenWithAlert,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpsProfileConfig {
    pub id: String,
    pub engine: IpsEngine,
    #[serde(default)]
    pub fail_mode: IpsFailMode,
    #[serde(default = "default_true")]
    pub enforce_protocol_on_port: bool,
    #[serde(default)]
    pub block_tls_ech: bool,
    #[serde(default)]
    pub force_no_fastpath: bool,
    /// Stage 7: ссылки на `objects.domains` / `groups(domain)`, блокируемые на уровне SNI/HTTP Host.
    #[serde(default)]
    pub blocked_domain_objects: Vec<String>,
    /// Stage 7: ссылки на `objects.domains` / `groups(domain)`, разрешённые (перекрывают блок-список).
    #[serde(default)]
    pub allowed_domain_objects: Vec<String>,
    /// Stage 7: ссылки на `objects.urls` / `groups(url)` для L7 URL/Host-проверки.
    #[serde(default)]
    pub blocked_url_objects: Vec<String>,
    /// Stage 7: ссылки на `objects.urls` / `groups(url)`, исключённые из L7-блокировки.
    #[serde(default)]
    pub allowed_url_objects: Vec<String>,
}

impl Default for IpsProfileConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            engine: IpsEngine::L7Guard,
            fail_mode: IpsFailMode::Closed,
            enforce_protocol_on_port: true,
            block_tls_ech: false,
            force_no_fastpath: false,
            blocked_domain_objects: Vec::new(),
            allowed_domain_objects: Vec::new(),
            blocked_url_objects: Vec::new(),
            allowed_url_objects: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub disable_gro_lro: bool,
    #[serde(default = "default_true")]
    pub symmetric_rss_toeplitz: bool,
    #[serde(default = "default_l7_queues")]
    pub l7_guard_nfq_range: (u16, u16),
    #[serde(default = "default_suricata_queues")]
    pub suricata_nfq_range: (u16, u16),
    #[serde(default = "default_tap_bytes")]
    pub handshake_reassembly_max_bytes: u32,
    #[serde(default = "default_tap_packets")]
    pub handshake_max_packets: u32,
    #[serde(default = "default_min_ttl")]
    pub min_transit_ttl: u8,
    #[serde(default = "default_true")]
    pub block_smb_over_quic_wan: bool,
    #[serde(default)]
    pub suricata_fileinfo_sha256_inline: bool,
    #[serde(default = "default_never_bypass_ports")]
    pub never_bypass_ports: Vec<u16>,
    #[serde(default = "default_never_bypass_alpn")]
    pub never_bypass_alpn: Vec<String>,
    #[serde(default)]
    pub profiles: Vec<IpsProfileConfig>,
}

fn default_never_bypass_ports() -> Vec<u16> {
    vec![389, 636, 445, 135, 88, 3268, 3269, 3389, 5985, 5986]
}

fn default_never_bypass_alpn() -> Vec<String> {
    vec!["smb".to_owned(), "ldap".to_owned(), "msrpc".to_owned()]
}

const fn default_l7_queues() -> (u16, u16) {
    (0, 3)
}
const fn default_suricata_queues() -> (u16, u16) {
    (4, 7)
}
const fn default_min_ttl() -> u8 {
    4
}

impl Default for IpsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            disable_gro_lro: true,
            symmetric_rss_toeplitz: true,
            l7_guard_nfq_range: default_l7_queues(),
            suricata_nfq_range: default_suricata_queues(),
            handshake_reassembly_max_bytes: default_tap_bytes(),
            handshake_max_packets: default_tap_packets(),
            min_transit_ttl: default_min_ttl(),
            block_smb_over_quic_wan: true,
            suricata_fileinfo_sha256_inline: false,
            never_bypass_ports: default_never_bypass_ports(),
            never_bypass_alpn: default_never_bypass_alpn(),
            profiles: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TiFeedKind {
    EdlAllow,
    EdlDeny,
    ShadowAi,
    StixTaxii,
    Misp,
    Rpz,
    Abp,
    Hosts,
    Nrd,
    Ja4Sslbl,
    Crowdsec,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TiFeedConfig {
    pub id: String,
    pub kind: TiFeedKind,
    pub url: String,
    #[serde(default = "default_feed_poll_sec")]
    pub poll_interval_sec: u32,
    #[serde(default = "default_max_delta_pct")]
    pub max_delta_percent: u8,
    #[serde(default)]
    pub cold_start_bypass_delta: bool,
}

const fn default_feed_poll_sec() -> u32 {
    900
}
const fn default_max_delta_pct() -> u8 {
    35
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsProfileConfig {
    pub id: String,
    #[serde(default)]
    pub source_cidrs: Vec<IpNet>,
    #[serde(default)]
    pub block_categories: Vec<String>,
    #[serde(default)]
    pub blocked_answer_cidrs: Vec<IpNet>,
    #[serde(default)]
    pub strip_ech_svcb: bool,
    #[serde(default)]
    pub enable_dns_snoop_ip: bool,
    /// Stage 7: ссылки на `objects.domains` / `groups(domain)`, блокируемые `NXDOMAIN + EDE 15`.
    #[serde(default)]
    pub blocked_domain_objects: Vec<String>,
    /// Stage 7: ссылки на `objects.domains` / `groups(domain)`, разрешённые для профиля.
    #[serde(default)]
    pub allowed_domain_objects: Vec<String>,
    /// Stage 7: ссылки на `objects.urls` / `groups(url)` (извлекаются домены для DNS-блокировки).
    #[serde(default)]
    pub blocked_url_objects: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsProxyConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_unbound_upstream")]
    pub unbound_upstream: String,
    #[serde(default = "default_dot_port")]
    pub dot_port: u16,
    #[serde(default)]
    pub profiles: Vec<DnsProfileConfig>,
    /// P2: выбор рекурсивного движка (`unbound_loopback` | `hickory_recursor`).
    #[serde(default)]
    pub recursor_engine: DnsRecursorEngine,
    /// P2: параметры встроенного safe-Rust итеративного `DNSSEC`-рекурсора.
    #[serde(default)]
    pub rust_recursor: RustRecursorConfig,
}

fn default_unbound_upstream() -> String {
    "127.0.0.1:5353".to_owned()
}
const fn default_dot_port() -> u16 {
    853
}

impl Default for DnsProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            unbound_upstream: default_unbound_upstream(),
            dot_port: default_dot_port(),
            profiles: Vec::new(),
            recursor_engine: DnsRecursorEngine::UnboundLoopback,
            rust_recursor: RustRecursorConfig::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TiDnsConfig {
    #[serde(default)]
    pub never_block_allowlist: Vec<IpNet>,
    #[serde(default)]
    pub never_block_domains: Vec<String>,
    #[serde(default)]
    pub mmdb_path: Option<String>,
    #[serde(default)]
    pub blocked_countries: Vec<String>,
    #[serde(default = "default_max_cidr_budget")]
    pub max_total_cidr_elements: u32,
    #[serde(default = "default_max_redirects")]
    pub max_https_redirects: u8,
    #[serde(default)]
    pub feeds: Vec<TiFeedConfig>,
    #[serde(default)]
    pub dns_proxy: DnsProxyConfig,
}

const fn default_max_cidr_budget() -> u32 {
    250_000
}
const fn default_max_redirects() -> u8 {
    3
}

impl Default for TiDnsConfig {
    fn default() -> Self {
        Self {
            never_block_allowlist: Vec::new(),
            never_block_domains: Vec::new(),
            mmdb_path: None,
            blocked_countries: Vec::new(),
            max_total_cidr_elements: default_max_cidr_budget(),
            max_https_redirects: default_max_redirects(),
            feeds: Vec::new(),
            dns_proxy: DnsProxyConfig::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryPushConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_vrf_telemetry_name")]
    pub vrf: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default = "default_push_interval_sec")]
    pub batch_interval_sec: u16,
    #[serde(default = "default_conn_rotate_sec")]
    pub connection_rotate_sec: u16,
    #[serde(default = "default_hdr_max_bytes")]
    pub response_header_max_bytes: u16,
}

fn default_vrf_telemetry_name() -> String {
    "vrf-telemetry".to_owned()
}
const fn default_push_interval_sec() -> u16 {
    5
}
const fn default_conn_rotate_sec() -> u16 {
    900
}
const fn default_hdr_max_bytes() -> u16 {
    1024
}

impl Default for TelemetryPushConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            vrf: default_vrf_telemetry_name(),
            endpoint: String::new(),
            batch_interval_sec: default_push_interval_sec(),
            connection_rotate_sec: default_conn_rotate_sec(),
            response_header_max_bytes: default_hdr_max_bytes(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryAnalyticsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_tap_packets")]
    pub first_packets_tap_limit: u32,
    #[serde(default = "default_tap_bytes")]
    pub first_bytes_tap_limit: u32,
    #[serde(default = "default_topk_mb")]
    pub local_ram_topk_max_mb: u16,
    #[serde(default)]
    pub push_export: TelemetryPushConfig,
}

const fn default_topk_mb() -> u16 {
    48
}

impl Default for TelemetryAnalyticsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            first_packets_tap_limit: default_tap_packets(),
            first_bytes_tap_limit: default_tap_bytes(),
            local_ram_topk_max_mb: default_topk_mb(),
            push_export: TelemetryPushConfig::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostureStaleAction {
    #[default]
    Restricted,
    FailClosed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XdrPostureConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_vrf_mgmt_name")]
    pub pull_vrf: String,
    #[serde(default)]
    pub feed_url: String,
    #[serde(default)]
    pub ed25519_pubkey_b64: String,
    #[serde(default)]
    pub mldsa65_pubkey_b64: String,
    #[serde(default)]
    pub ssf_stream_id_node_a: String,
    #[serde(default)]
    pub ssf_stream_id_node_b: String,
    #[serde(default)]
    pub ssf_poll_url: String,
    #[serde(default)]
    pub ssf_issuer: String,
    #[serde(default)]
    pub ssf_audience: String,
    #[serde(default = "default_posture_poll_sec")]
    pub poll_interval_sec: u16,
    #[serde(default = "default_posture_max_age_sec")]
    pub max_age_sec: u32,
    #[serde(default = "default_blast_radius_pct")]
    pub blast_radius_max_quarantine_percent: u8,
    #[serde(default)]
    pub on_stale_new_sessions: PostureStaleAction,
    #[serde(default)]
    pub remediation_allowlist: Vec<IpNet>,
}

const fn default_posture_poll_sec() -> u16 {
    10
}
const fn default_posture_max_age_sec() -> u32 {
    60
}
const fn default_blast_radius_pct() -> u8 {
    5
}

impl Default for XdrPostureConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            pull_vrf: default_vrf_mgmt_name(),
            feed_url: String::new(),
            ed25519_pubkey_b64: String::new(),
            mldsa65_pubkey_b64: String::new(),
            ssf_stream_id_node_a: String::new(),
            ssf_stream_id_node_b: String::new(),
            ssf_poll_url: String::new(),
            ssf_issuer: String::new(),
            ssf_audience: String::new(),
            poll_interval_sec: default_posture_poll_sec(),
            max_age_sec: default_posture_max_age_sec(),
            blast_radius_max_quarantine_percent: default_blast_radius_pct(),
            on_stale_new_sessions: PostureStaleAction::Restricted,
            remediation_allowlist: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HaClusterConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_ha_group")]
    pub sync_group: String,
    #[serde(default)]
    pub sync_interface: String,
    #[serde(default)]
    pub peer_sync_ip: Option<IpAddr>,
    #[serde(default = "default_ha_sync_port")]
    pub sync_port: u16,
    #[serde(default)]
    pub witness_endpoint: Option<String>,
    #[serde(default)]
    pub preempt: bool,
    #[serde(default = "default_heartbeat_ms")]
    pub heartbeat_interval_ms: u16,
    #[serde(default = "default_failover_ms")]
    pub failover_timeout_ms: u16,
    #[serde(default = "default_ha_max_frame")]
    pub max_sync_frame_bytes: u16,
}

fn default_ha_group() -> String {
    "main-cluster".to_owned()
}
const fn default_ha_sync_port() -> u16 {
    51990
}
const fn default_heartbeat_ms() -> u16 {
    150
}
const fn default_failover_ms() -> u16 {
    600
}
const fn default_ha_max_frame() -> u16 {
    1360
}

impl Default for HaClusterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            sync_group: default_ha_group(),
            sync_interface: String::new(),
            peer_sync_ip: None,
            sync_port: default_ha_sync_port(),
            witness_endpoint: None,
            preempt: false,
            heartbeat_interval_ms: default_heartbeat_ms(),
            failover_timeout_ms: default_failover_ms(),
            max_sync_frame_bytes: default_ha_max_frame(),
        }
    }
}

/// Декларативная конфигурация одного туннеля `IPsec (strongSwan VICI + XFRM if_id)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpsecTunnelConfig {
    pub id: String,
    /// Имя `InterfaceKind::Xfrm` интерфейса с заданным `xfrm_if_id`.
    pub xfrm_interface: String,
    #[serde(default)]
    pub local_addrs: Vec<IpAddr>,
    #[serde(default)]
    pub remote_addrs: Vec<IpAddr>,
    #[serde(default)]
    pub local_ts: Vec<IpNet>,
    #[serde(default)]
    pub remote_ts: Vec<IpNet>,
    #[serde(default = "default_ike_proposals")]
    pub ike_proposals: String,
    #[serde(default = "default_esp_proposals")]
    pub esp_proposals: String,
    #[serde(default)]
    pub psk_secret_ref: Option<String>,
}

fn default_ike_proposals() -> String {
    "aes256gcm16-prfsha384-x25519".to_owned()
}
fn default_esp_proposals() -> String {
    "aes256gcm16-x25519".to_owned()
}

/// Декларативная секция Site-to-Site `IPsec (strongSwan VICI)`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpsecConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub tunnels: Vec<IpsecTunnelConfig>,
}

/// Сервер точного времени `Chrony` (`NTS` / `vrf-mgmt`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NtpServerConfig {
    pub address: String,
    #[serde(default = "default_true_flag")]
    pub nts: bool,
    #[serde(default = "default_true_flag")]
    pub iburst: bool,
}

const fn default_true_flag() -> bool {
    true
}

/// Декларативная конфигурация `Chrony + NTS` (привязка к `vrf-mgmt` для `Secure Time Floor`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NtpConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_vrf_mgmt_name")]
    pub vrf: String,
    #[serde(default)]
    pub servers: Vec<NtpServerConfig>,
}

impl Default for NtpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            vrf: default_vrf_mgmt_name(),
            servers: Vec::new(),
        }
    }
}

/// Декларативная конфигурация `DHCP Relay` (UDPv4 `67/68` + RFC 3046 Option 82 / UDPv6 `546/547`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DhcpRelayConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub downstream_interfaces: Vec<String>,
    #[serde(default)]
    pub upstream_servers: Vec<IpAddr>,
    #[serde(default)]
    pub insert_option82: bool,
    #[serde(default)]
    pub circuit_id_prefix: String,
}

/// Статическая резервация IPv4 для локального сервера `Kea DHCPv4`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dhcpv4ReservationConfig {
    pub mac: String,
    pub ip: Ipv4Addr,
    #[serde(default)]
    pub hostname: Option<String>,
}

/// Декларативная подсеть и пул локального сервера `Kea DHCPv4`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dhcpv4SubnetConfig {
    pub id: u32,
    pub interface: String,
    pub subnet: Ipv4Net,
    pub pool_start: Ipv4Addr,
    pub pool_end: Ipv4Addr,
    #[serde(default)]
    pub gateway: Option<Ipv4Addr>,
    #[serde(default)]
    pub dns_servers: Vec<Ipv4Addr>,
    #[serde(default)]
    pub domain_name: Option<String>,
    #[serde(default = "default_dhcp_valid_lft")]
    pub valid_lifetime_sec: u32,
    #[serde(default)]
    pub reservations: Vec<Dhcpv4ReservationConfig>,
}

/// Статическая резервация IPv6 для локального сервера `Kea DHCPv6`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dhcpv6ReservationConfig {
    pub duid_or_mac: String,
    pub ip: Ipv6Addr,
    #[serde(default)]
    pub hostname: Option<String>,
}

/// Декларативная подсеть и пул локального сервера `Kea DHCPv6`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dhcpv6SubnetConfig {
    pub id: u32,
    pub interface: String,
    pub subnet: Ipv6Net,
    pub pool_start: Ipv6Addr,
    pub pool_end: Ipv6Addr,
    #[serde(default)]
    pub dns_servers: Vec<Ipv6Addr>,
    #[serde(default = "default_dhcp_valid_lft")]
    pub valid_lifetime_sec: u32,
    #[serde(default)]
    pub reservations: Vec<Dhcpv6ReservationConfig>,
}

/// Декларативная конфигурация локального сервера `Kea DHCPv4 / DHCPv6` (пулы, резервации, лимиты).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DhcpServerConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true_flag")]
    pub authoritative: bool,
    #[serde(default = "default_dhcp_rate_limit")]
    pub max_packets_per_client_per_sec: u32,
    #[serde(default = "default_dhcp_max_leases")]
    pub max_leases_per_subnet: u32,
    #[serde(default)]
    pub subnets4: Vec<Dhcpv4SubnetConfig>,
    #[serde(default)]
    pub subnets6: Vec<Dhcpv6SubnetConfig>,
}

const fn default_dhcp_valid_lft() -> u32 {
    3600
}
const fn default_dhcp_rate_limit() -> u32 {
    15
}
const fn default_dhcp_max_leases() -> u32 {
    4096
}

impl Default for DhcpServerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            authoritative: true,
            max_packets_per_client_per_sec: default_dhcp_rate_limit(),
            max_leases_per_subnet: default_dhcp_max_leases(),
            subnets4: Vec::new(),
            subnets6: Vec::new(),
        }
    }
}
