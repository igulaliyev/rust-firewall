//! Декларативная схема конфигурации с HA-ready разделением `cluster_shared` и `node_local`.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::p1_schema::{
    BondConfig, DhcpRelayConfig, DhcpServerConfig, DynamicRoutingConfig, ErspanConfig,
    FlowtableConfig, HaClusterConfig, IpsConfig, IpsecConfig, MirroringConfig,
    MultiWanRoutingConfig, NtpConfig, ProxyNeighborConfig, QosConfig, StormControlConfig,
    TelemetryAnalyticsConfig, TiDnsConfig, WireguardConfig, XdrPostureConfig,
};
use crate::p2_schema::{
    BridgeProfileConfig, EbpfAccelerationConfig, FlowSpecRuleConfig, InterVrfLeakRouteConfig,
    P2EnforcementMode, TenantVrfConfig,
};

/// Эталонный аппаратный профиль из раздела 12.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HardwareProfile {
    #[default]
    Branch,
    Enterprise,
    Datacenter10g,
}

impl HardwareProfile {
    /// Целевой ориентир таблицы SLO: минимальная полоса IMIX на P0 (`Мбит/с`).
    #[must_use]
    pub const fn slo_p0_imix_mbps(self) -> u32 {
        match self {
            Self::Branch => 1_500,
            Self::Enterprise => 5_500,
            Self::Datacenter10g => 12_000,
        }
    }

    /// Целевой потолок `conntrack` (в рамках бюджета `<= 25%` RAM).
    #[must_use]
    pub const fn target_conntrack_max(self) -> u32 {
        match self {
            Self::Branch => 250_000,
            Self::Enterprise => 1_000_000,
            Self::Datacenter10g => 4_000_000,
        }
    }
}

/// Корневой документ декларативной конфигурации шлюза (версия 1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallConfig {
    #[serde(default = "default_schema_version")]
    pub version: u32,
    #[serde(default)]
    pub profile: HardwareProfile,
    pub node_local: NodeLocalConfig,
    pub cluster_shared: ClusterSharedConfig,
}

const fn default_schema_version() -> u32 {
    1
}

/// Узкоспециализированная конфигурация конкретного физического/виртуального узла (`node_local`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeLocalConfig {
    pub node_id: String,
    pub hostname: String,
    #[serde(default)]
    pub ha_enabled: bool,
    #[serde(default)]
    pub interfaces: Vec<InterfaceConfig>,
    #[serde(default)]
    pub static_routes: Vec<StaticRouteConfig>,
}

/// Кластерная политика, общая для Active и Passive узлов (`cluster_shared`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterSharedConfig {
    pub cluster_id: String,
    #[serde(default)]
    pub default_action: DefaultAction,
    #[serde(default)]
    pub zones: Vec<ZoneConfig>,
    #[serde(default)]
    pub objects: ObjectsCatalog,
    #[serde(default)]
    pub groups: Vec<ObjectGroupConfig>,
    #[serde(default)]
    pub routed_nat_pools: Vec<RoutedNatPoolConfig>,
    #[serde(default)]
    pub nat: NatConfig,
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    #[serde(default)]
    pub management_auth: ManagementAuthConfig,
    #[serde(default)]
    pub web_gui: WebGuiConfig,
    #[serde(default)]
    pub backup: BackupConfig,
    #[serde(default)]
    pub sysctl_tuning: SysctlClassCTuning,
    // ---- Расширения P1 Enterprise ----
    #[serde(default)]
    pub routing: MultiWanRoutingConfig,
    #[serde(default)]
    pub dynamic_routing: Option<DynamicRoutingConfig>,
    #[serde(default)]
    pub qos: QosConfig,
    #[serde(default)]
    pub mirroring: MirroringConfig,
    #[serde(default)]
    pub l2_storm_control: StormControlConfig,
    #[serde(default)]
    pub flowtable: FlowtableConfig,
    #[serde(default)]
    pub ips: IpsConfig,
    #[serde(default)]
    pub ti_and_dns: TiDnsConfig,
    #[serde(default)]
    pub telemetry: TelemetryAnalyticsConfig,
    #[serde(default)]
    pub xdr_posture: XdrPostureConfig,
    #[serde(default)]
    pub ha: HaClusterConfig,
    #[serde(default)]
    pub ipsec: IpsecConfig,
    #[serde(default)]
    pub ntp: NtpConfig,
    #[serde(default)]
    pub dhcp_relay: DhcpRelayConfig,
    #[serde(default)]
    pub dhcp_server: DhcpServerConfig,
    // ---- Расширения P2 ----
    #[serde(default)]
    pub bridge_profiles: Vec<BridgeProfileConfig>,
    #[serde(default)]
    pub tenant_vrfs: Vec<TenantVrfConfig>,
    #[serde(default)]
    pub inter_vrf_leaks: Vec<InterVrfLeakRouteConfig>,
    #[serde(default)]
    pub flowspec_rx_rules: Vec<FlowSpecRuleConfig>,
    #[serde(default)]
    pub ebpf: EbpfAccelerationConfig,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultAction {
    #[default]
    Deny,
}

/// Тип сетевого интерфейса (`P0` + `P1 Enterprise` + `P2` `Interface DAG`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceKind {
    #[default]
    Physical,
    Bond,
    Vlan8021q,
    Vlan8021ad,
    Pppoe,
    Wireguard,
    Xfrm,
    Loopback,
    VrfMgmt,
    VrfTelemetry,
    Erspan,
    /// P2: программный `VLAN-aware Bridge` или `Transparent Bridge`.
    Bridge,
    /// P2: L3-интерфейс `SVI` (`br0.<vid>`) поверх `Bridge`.
    BridgeSvi,
    /// P2: тенантный `VRF-Lite` (`table_id: 1000..=1999`, `vrf_id: 1..=4095`).
    VrfTenant,
}

/// Политика входящего L4-трафика к `floating_vip` на самом шлюзе.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VipInputPolicy {
    #[default]
    Drop,
    AllowService,
}

/// Адрес, принадлежащий конкретному узлу (`node_addresses`), или кластерный плавающий VIP (`floating_vips`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FloatingVipConfig {
    pub address: IpNet,
    #[serde(default)]
    pub input_policy: VipInputPolicy,
}

/// Описание интерфейса в декларативном `Interface DAG`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceConfig {
    pub name: String,
    pub kind: InterfaceKind,
    /// Родительский интерфейс для `Vlan8021q` или VRF-master для `vrf-mgmt`.
    #[serde(default)]
    pub parent: Option<String>,
    /// Идентификатор VLAN (1..=4094) для `Vlan8021q`.
    #[serde(default)]
    pub vlan_id: Option<u16>,
    /// Номер таблицы маршрутизации (для `VrfMgmt` строго `250`).
    #[serde(default)]
    pub vrf_table_id: Option<u32>,
    /// Принадлежность одной зоне доверия (`None` обязательно для `untagged_trunk`).
    #[serde(default)]
    pub zone: Option<String>,
    /// Признак нетерминированного trunk-порта (запрещены IP, зона и link-local IPv6).
    #[serde(default)]
    pub untagged_trunk: bool,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    /// Стабильная PCI/MAC привязка для `Physical`.
    #[serde(default)]
    pub pci_or_mac_match: Option<String>,
    /// Адреса самого узла (в HA запрещены для привязки NAT/VPN).
    #[serde(default)]
    pub node_addresses: Vec<IpNet>,
    /// Плавающие кластерные VIP (`IFA_F_NODAD`).
    #[serde(default)]
    pub floating_vips: Vec<FloatingVipConfig>,
    #[serde(default)]
    pub dhcp4_client: bool,
    #[serde(default)]
    pub wan_slaac: bool,
    #[serde(default)]
    pub ipv6_ra_server: bool,
    /// Для `VrfMgmt`/`VrfTelemetry`/`VrfTenant` slave-интерфейсов: привязка к master VRF.
    #[serde(default)]
    pub master_vrf: Option<String>,
    /// P2: имя master-моста (`InterfaceKind::Bridge`), если интерфейс является slave-портом моста.
    #[serde(default)]
    pub master_bridge: Option<String>,
    /// Параметры агрегации портов (`InterfaceKind::Bond`).
    #[serde(default)]
    pub bond: Option<BondConfig>,
    /// Параметры туннеля `WireGuard` (`InterfaceKind::Wireguard`).
    #[serde(default)]
    pub wireguard: Option<WireguardConfig>,
    /// Идентификатор `XFRM interface` (`InterfaceKind::Xfrm`).
    #[serde(default)]
    pub xfrm_if_id: Option<u32>,
    /// Параметры `ERSPAN` (`InterfaceKind::Erspan`).
    #[serde(default)]
    pub erspan: Option<ErspanConfig>,
    /// Адресный `Selective Proxy ARP/NDP` (`rtnetlink NTF_PROXY`, `proxy_arp = 0`).
    #[serde(default)]
    pub proxy_neighbors: Vec<ProxyNeighborConfig>,
}

impl Default for InterfaceConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            kind: InterfaceKind::Physical,
            parent: None,
            vlan_id: None,
            vrf_table_id: None,
            zone: None,
            untagged_trunk: false,
            mtu: default_mtu(),
            pci_or_mac_match: None,
            node_addresses: Vec::new(),
            floating_vips: Vec::new(),
            dhcp4_client: false,
            wan_slaac: false,
            ipv6_ra_server: false,
            master_vrf: None,
            master_bridge: None,
            bond: None,
            wireguard: None,
            xfrm_if_id: None,
            erspan: None,
            proxy_neighbors: Vec::new(),
        }
    }
}

const fn default_mtu() -> u16 {
    1500
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticRouteConfig {
    pub destination: IpNet,
    pub gateway: Option<IpAddr>,
    pub interface: String,
    #[serde(default)]
    pub table_id: Option<u32>,
    #[serde(default = "default_route_metric")]
    pub metric: u32,
}

const fn default_route_metric() -> u32 {
    100
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZoneRole {
    External,
    ExternalDedicated,
    Internal,
    Dmz,
    Guest,
    Mgmt,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BogonsFilterMode {
    #[default]
    None,
    Strict,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZoneConfig {
    pub name: String,
    pub role: ZoneRole,
    #[serde(default = "default_true")]
    pub default_intra_zone_deny: bool,
    #[serde(default)]
    pub bogons_filter: BogonsFilterMode,
}

const fn default_true() -> bool {
    true
}

/// 6 типизированных классов объектов политики (`RULE-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectKind {
    Address,
    Service,
    Domain,
    Url,
    Identity,
    Schedule,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectsCatalog {
    #[serde(default)]
    pub addresses: Vec<AddressObjectConfig>,
    #[serde(default)]
    pub services: Vec<ServiceObjectConfig>,
    #[serde(default)]
    pub domains: Vec<DomainObjectConfig>,
    #[serde(default)]
    pub urls: Vec<UrlObjectConfig>,
    #[serde(default)]
    pub identities: Vec<IdentityObjectConfig>,
    #[serde(default)]
    pub schedules: Vec<ScheduleObjectConfig>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressObjectConfig {
    pub id: String,
    #[serde(default)]
    pub cidrs: Vec<IpNet>,
    #[serde(default)]
    pub ranges: Vec<(IpAddr, IpAddr)>,
    #[serde(default)]
    pub dynamic_empty_ok: bool,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum L4Proto {
    Tcp,
    Udp,
    Sctp,
    Icmp,
    Icmpv6,
    Gre,
    Esp,
    Ah,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    #[must_use]
    pub const fn single(port: u16) -> Self {
        Self {
            start: port,
            end: port,
        }
    }

    #[must_use]
    pub const fn contains(&self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceObjectConfig {
    pub id: String,
    pub protocol: L4Proto,
    #[serde(default)]
    pub dst_ports: Vec<PortRange>,
    #[serde(default)]
    pub src_ports: Vec<PortRange>,
    #[serde(default)]
    pub icmp_types: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainObjectConfig {
    pub id: String,
    #[serde(default)]
    pub domains: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UrlObjectConfig {
    pub id: String,
    #[serde(default)]
    pub patterns: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityObjectConfig {
    pub id: String,
    #[serde(default)]
    pub subjects: Vec<String>,
    /// P2: машинные идентичности `SPIFFE ID` (`spiffe://<trust-domain>/<path>`).
    #[serde(default)]
    pub spiffe_ids: Vec<String>,
}

/// День недели для полноценного расписания (`ScheduleObjectConfig`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Weekday {
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    Sun,
}

impl Weekday {
    /// Преобразует индекс `0..=6` (`Mon=0 .. Sun=6`) в `Weekday`.
    #[must_use]
    pub const fn from_monday_index(idx: i64) -> Self {
        match idx.rem_euclid(7) {
            0 => Self::Mon,
            1 => Self::Tue,
            2 => Self::Wed,
            3 => Self::Thu,
            4 => Self::Fri,
            5 => Self::Sat,
            _ => Self::Sun,
        }
    }
}

/// Разбирает время в формате `"HH:MM"` в количество минут с начала суток (`0..=1440`).
#[must_use]
pub fn parse_hhmm_minutes(raw: &str, allow_2400: bool) -> Option<u16> {
    let trimmed = raw.trim();
    let (h_str, m_str) = trimmed.split_once(':')?;
    if h_str.len() != 2 || m_str.len() != 2 {
        return None;
    }
    let h: u16 = h_str.parse().ok()?;
    let m: u16 = m_str.parse().ok()?;
    if allow_2400 && h == 24 && m == 0 {
        return Some(1440);
    }
    if h < 24 && m < 60 {
        Some(h * 60 + m)
    } else {
        None
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleObjectConfig {
    pub id: String,
    #[serde(default = "default_true")]
    pub active: bool,
    #[serde(default = "default_revoke_mode_immediate")]
    pub on_expire: RevokeMode,
    /// Дни недели действия расписания (пустой список = ежедневно).
    #[serde(default)]
    pub days_of_week: Vec<Weekday>,
    /// Начало временного окна (`"HH:MM"`, `00:00..=23:59`).
    #[serde(default)]
    pub start_time: Option<String>,
    /// Конец временного окна (`"HH:MM"`, `00:01..=24:00`; допускается ночное окно `start > end`).
    #[serde(default)]
    pub end_time: Option<String>,
    /// Смещение часового пояса от UTC в минутах (`-720..=840`, по умолчанию `0` = UTC).
    #[serde(default)]
    pub utc_offset_minutes: i16,
    /// Человекочитаемая метка часового пояса (например `"UTC"`, `"UTC+04:00"`).
    #[serde(default)]
    pub timezone_label: Option<String>,
}

impl Default for ScheduleObjectConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            active: true,
            on_expire: RevokeMode::Immediate,
            days_of_week: Vec::new(),
            start_time: None,
            end_time: None,
            utc_offset_minutes: 0,
            timezone_label: None,
        }
    }
}

impl ScheduleObjectConfig {
    /// Детерминированно проверяет, активно ли расписание в заданную секунду `unix_sec` (UTC)
    /// с учётом `active`, `days_of_week`, `start_time..end_time` (включая ночной переход) и `utc_offset_minutes`.
    #[must_use]
    pub fn is_active_at_unix(&self, unix_sec: u64) -> bool {
        if !self.active {
            return false;
        }
        if self.days_of_week.is_empty() && self.start_time.is_none() && self.end_time.is_none() {
            return true;
        }
        let offset_sec = i64::from(self.utc_offset_minutes.clamp(-720, 840)) * 60;
        let local_sec = i64::try_from(unix_sec)
            .unwrap_or(i64::MAX / 2)
            .saturating_add(offset_sec);
        let day_num = local_sec.div_euclid(86_400);
        let min_of_day = u16::try_from(local_sec.rem_euclid(86_400) / 60).unwrap_or(0);
        // 1970-01-01 was Thursday (index 3 when Mon=0)
        let today = Weekday::from_monday_index(day_num + 3);
        let yesterday = Weekday::from_monday_index(day_num + 2);
        let day_ok = |d: Weekday| self.days_of_week.is_empty() || self.days_of_week.contains(&d);

        match (self.start_time.as_deref(), self.end_time.as_deref()) {
            (Some(s_raw), Some(e_raw)) => {
                let (Some(start_min), Some(end_min)) = (
                    parse_hhmm_minutes(s_raw, false),
                    parse_hhmm_minutes(e_raw, true),
                ) else {
                    return false;
                };
                if start_min == end_min {
                    return false;
                }
                if start_min < end_min {
                    day_ok(today) && min_of_day >= start_min && min_of_day < end_min
                } else {
                    // Overnight window (e.g. 22:00 -> 06:00)
                    (day_ok(today) && min_of_day >= start_min)
                        || (day_ok(yesterday) && min_of_day < end_min)
                }
            }
            (None, None) => day_ok(today),
            _ => false,
        }
    }
}

const fn default_revoke_mode_immediate() -> RevokeMode {
    RevokeMode::Immediate
}

/// Однородная группа объектов (`Object DAG`, глубина `<= 4`) + P2 динамическая выборка `tag_selector`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectGroupConfig {
    pub id: String,
    pub kind: ObjectKind,
    #[serde(default)]
    pub members: Vec<String>,
    /// P2: динамический предикат тегов (`env:prod AND role:web AND NOT tier:dev`) для `ObjectKind::Address`.
    #[serde(default)]
    pub tag_selector: Option<String>,
    /// Максимальное число элементов при разрешении `tag_selector`.
    #[serde(default = "default_group_max_entries")]
    pub max_entries: usize,
}

const fn default_group_max_entries() -> usize {
    4096
}

/// Маршрутизируемый NAT-пул на WAN (`routed_nat_pools` — не входит в `local`/`INPUT`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutedNatPoolConfig {
    pub id: String,
    pub interface: String,
    pub cidr: IpNet,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NatConfig {
    #[serde(default)]
    pub dnat: Vec<DnatRuleConfig>,
    #[serde(default)]
    pub one_to_one: Vec<OneToOneNatConfig>,
    #[serde(default)]
    pub snat: Vec<SnatRuleConfig>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressFamily {
    Ipv4,
    Ipv6,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalDestSelector {
    Cidr(IpNet),
    InterfaceIp(String),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrossVlanHairpinSnat {
    #[default]
    PreserveClientIp,
    GatewayIp,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HairpinConfig {
    #[serde(default)]
    pub zones: Vec<String>,
    #[serde(default)]
    pub cross_vlan_snat: CrossVlanHairpinSnat,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnatRuleConfig {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub ingress_zone: String,
    #[serde(default)]
    pub ingress_interface: Option<String>,
    pub family: AddressFamily,
    pub original_destination: ExternalDestSelector,
    pub protocol: L4Proto,
    pub original_port: u16,
    pub translate_to: IpAddr,
    pub translate_port: u16,
    #[serde(default)]
    pub hairpin: HairpinConfig,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OneToOneNatConfig {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub external_interface: String,
    pub external_ip: IpAddr,
    pub internal_ip: IpAddr,
    #[serde(default)]
    pub hairpin: HairpinConfig,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnatMode {
    None,
    InterfaceIp,
    StaticIp,
    StaticPool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnatRuleConfig {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub ingress_zones: Vec<String>,
    pub egress_zone: String,
    #[serde(default)]
    pub egress_interface: Option<String>,
    pub family: AddressFamily,
    pub mode: SnatMode,
    #[serde(default)]
    pub static_source: Option<IpNet>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleChain {
    #[default]
    Forward,
    Input,
    Output,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NatMode {
    #[default]
    Routed,
    Dnat,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SynProtectionMode {
    #[default]
    ConntrackQuota,
    Synproxy,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SynProtectionConfig {
    #[serde(default)]
    pub mode: SynProtectionMode,
    #[serde(default)]
    pub per_src_syn_rate: Option<String>,
    #[serde(default)]
    pub max_concurrent_conns: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Allow,
    Deny,
    Drop,
    Reject,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevokeMode {
    #[default]
    Immediate,
    Graceful,
}

/// Эндпоинт источника/назначения в правиле (либо `any`, либо ссылка на типизированный объект/группу, либо отрицание `!id`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointMatch {
    #[default]
    Any,
    Cidr(IpNet),
    ObjectRef(String),
    NegatedObjectRef(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleConfig {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Стабильный числовой UID правила для 128-бит `ct label`.
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default)]
    pub chain: RuleChain,
    pub family: AddressFamily,
    pub ingress_zone: String,
    #[serde(default)]
    pub ingress_interface: Option<String>,
    pub egress_zone: String,
    #[serde(default)]
    pub egress_interface: Option<String>,
    #[serde(default)]
    pub nat_mode: NatMode,
    #[serde(default)]
    pub dnat_ref: Option<String>,
    #[serde(default)]
    pub source: EndpointMatch,
    #[serde(default)]
    pub destination: EndpointMatch,
    #[serde(default)]
    pub destination_ipv6_suffix: Option<Ipv6Addr>,
    #[serde(default)]
    pub prefix_from_interface: Option<String>,
    #[serde(default)]
    pub service_ref: Option<String>,
    #[serde(default)]
    pub protocol: Option<L4Proto>,
    #[serde(default)]
    pub destination_ports: Vec<PortRange>,
    #[serde(default)]
    pub syn_protection: SynProtectionConfig,
    pub action: RuleAction,
    #[serde(default)]
    pub ips_profile: Option<String>,
    #[serde(default)]
    pub schedule_ref: Option<String>,
    #[serde(default)]
    pub revoke_mode: RevokeMode,
    #[serde(default)]
    pub log_enabled: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebAuthProfile {
    #[default]
    StrictMtlsFido2,
    StandardMfaRestrictedIp,
    PasswordOnlyForbidden,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshMode {
    Disabled,
    #[default]
    BreakGlassOnly,
    CliEnabled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminRole {
    Superadmin,
    SecurityAdmin,
    NetOps,
    SecurityAuditor,
    ReadOnly,
    CiGitops,
    BreakGlass,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthChannel {
    Web,
    Api,
    Ssh,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminUserConfig {
    pub id: String,
    pub role: AdminRole,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub allowed_channels: Vec<AuthChannel>,
    #[serde(default)]
    pub allowed_source_cidrs: Vec<IpNet>,
    #[serde(default)]
    pub ssh_public_keys: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebPortalConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_web_port")]
    pub port: u16,
    #[serde(default)]
    pub allowed_cidrs: Vec<IpNet>,
    #[serde(default)]
    pub auth_profile: WebAuthProfile,
    /// Разрешённые доверенные Origins для WebAuthn / DPoP / CSRF (вместо слепого доверия заголовку `Host`).
    #[serde(default)]
    pub expected_origins: Vec<String>,
    /// Белый список аппаратных FIDO2 AAGUID (32 hex-символа или UUID с дефисами).
    #[serde(default)]
    pub allowed_aaguids: Vec<String>,
    /// Доверенные корневые сертификаты производителей FIDO2/WebAuthn токенов (FIDO MDS Root CA в PEM или Base64 DER).
    #[serde(default)]
    pub trusted_attestation_roots: Vec<String>,
}

const fn default_web_port() -> u16 {
    8443
}

impl Default for WebPortalConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            port: default_web_port(),
            allowed_cidrs: vec![],
            auth_profile: WebAuthProfile::StrictMtlsFido2,
            expected_origins: vec![],
            allowed_aaguids: vec![],
            trusted_attestation_roots: vec![],
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshPortalConfig {
    #[serde(default)]
    pub mode: SshMode,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    #[serde(default)]
    pub allowed_cidrs: Vec<IpNet>,
    #[serde(default = "default_true")]
    pub per_source_penalties: bool,
    #[serde(default)]
    pub allow_classic_ed25519_pubkey: bool,
}

const fn default_ssh_port() -> u16 {
    22
}

impl Default for SshPortalConfig {
    fn default() -> Self {
        Self {
            mode: SshMode::BreakGlassOnly,
            port: default_ssh_port(),
            allowed_cidrs: vec![],
            per_source_penalties: true,
            allow_classic_ed25519_pubkey: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagementAuthConfig {
    #[serde(default = "default_vrf_mgmt")]
    pub listen_vrf: String,
    #[serde(default = "default_true")]
    pub dual_port_during_commit_confirm: bool,
    #[serde(default = "default_true")]
    pub zero_password_after_oobe: bool,
    #[serde(default)]
    pub web_portal: WebPortalConfig,
    #[serde(default)]
    pub ssh: SshPortalConfig,
    #[serde(default)]
    pub users: Vec<AdminUserConfig>,
    /// P2: прогрессивная привязка браузерной сессии `W3C DBSC` поверх `RFC 8705 x5t#S256`.
    #[serde(default)]
    pub dbsc_p2_mode: P2EnforcementMode,
    /// P2: `RFC 9449 DPoP` для API/CLI токенов поверх `RFC 8705 x5t#S256`.
    #[serde(default)]
    pub dpop_p2_mode: P2EnforcementMode,
    /// P2: поддержка постквантовых аппаратных ключей `CTAP 2.3 ML-DSA-65` (COSE alg `-49`).
    #[serde(default)]
    pub ctap23_mldsa65_enabled: bool,
}

fn default_vrf_mgmt() -> String {
    "vrf-mgmt".to_owned()
}

impl Default for ManagementAuthConfig {
    fn default() -> Self {
        Self {
            listen_vrf: default_vrf_mgmt(),
            dual_port_during_commit_confirm: true,
            zero_password_after_oobe: true,
            web_portal: WebPortalConfig::default(),
            ssh: SshPortalConfig::default(),
            users: Vec::new(),
            dbsc_p2_mode: P2EnforcementMode::Disabled,
            dpop_p2_mode: P2EnforcementMode::Disabled,
            ctap23_mldsa65_enabled: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebGuiConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub air_gapped_zero_external_requests: bool,
    #[serde(default = "default_commit_confirm_ttl")]
    pub commit_confirm_default_ttl_sec: u32,
}

const fn default_commit_confirm_ttl() -> u32 {
    180
}

impl Default for WebGuiConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            air_gapped_zero_external_requests: true,
            commit_confirm_default_ttl_sec: default_commit_confirm_ttl(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupConfig {
    #[serde(default = "default_true")]
    pub pqc_recipients_only: bool,
    #[serde(default)]
    pub recipient_public_keys: Vec<String>,
}

impl Default for BackupConfig {
    fn default() -> Self {
        Self {
            pqc_recipients_only: true,
            recipient_public_keys: Vec::new(),
        }
    }
}

/// Разрешённый к настройке строго типизированный профиль параметров `sysctl` Класса C (в пределах жёстких min/max).
/// Произвольные пары `key=value` строго запрещены спецификацией (раздел 15.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SysctlClassCTuning {
    /// None = авторасчёт `clamp(RAM_MB * 64, 65536, 4194304)` в пределах `<= 25%` ОЗУ.
    #[serde(default)]
    pub nf_conntrack_max_override: Option<u32>,
    #[serde(default = "default_tcp_established_timeout")]
    pub tcp_timeout_established_sec: u32,
    #[serde(default = "default_tcp_syn_recv_timeout")]
    pub tcp_timeout_syn_recv_sec: u32,
    #[serde(default = "default_udp_timeout")]
    pub udp_timeout_sec: u32,
    #[serde(default)]
    pub tcp_timeout_fin_wait_sec: Option<u32>,
    #[serde(default)]
    pub udp_timeout_stream_sec: Option<u32>,
    #[serde(default)]
    pub icmp_timeout_sec: Option<u32>,
}

const fn default_tcp_established_timeout() -> u32 {
    3600
}

const fn default_tcp_syn_recv_timeout() -> u32 {
    20
}

const fn default_udp_timeout() -> u32 {
    30
}

impl Default for SysctlClassCTuning {
    fn default() -> Self {
        Self {
            nf_conntrack_max_override: None,
            tcp_timeout_established_sec: default_tcp_established_timeout(),
            tcp_timeout_syn_recv_sec: default_tcp_syn_recv_timeout(),
            udp_timeout_sec: default_udp_timeout(),
            tcp_timeout_fin_wait_sec: None,
            udp_timeout_stream_sec: None,
            icmp_timeout_sec: None,
        }
    }
}

/// Вспомогательный конструктор минимальной корректной конфигурации IPv4+IPv6 для тестов.
#[must_use]
pub fn empty_test_config(node_id: &str, cluster_id: &str) -> FirewallConfig {
    FirewallConfig {
        version: 1,
        profile: HardwareProfile::Branch,
        node_local: NodeLocalConfig {
            node_id: node_id.to_owned(),
            hostname: format!("{node_id}.corp.internal"),
            ha_enabled: false,
            interfaces: Vec::new(),
            static_routes: Vec::new(),
        },
        cluster_shared: ClusterSharedConfig {
            cluster_id: cluster_id.to_owned(),
            default_action: DefaultAction::Deny,
            zones: Vec::new(),
            objects: ObjectsCatalog::default(),
            groups: Vec::new(),
            routed_nat_pools: Vec::new(),
            nat: NatConfig::default(),
            rules: Vec::new(),
            management_auth: ManagementAuthConfig {
                listen_vrf: "in-band".to_owned(),
                ..ManagementAuthConfig::default()
            },
            web_gui: WebGuiConfig::default(),
            backup: BackupConfig::default(),
            sysctl_tuning: SysctlClassCTuning::default(),
            routing: MultiWanRoutingConfig::default(),
            dynamic_routing: None,
            qos: QosConfig::default(),
            mirroring: MirroringConfig::default(),
            l2_storm_control: StormControlConfig::default(),
            flowtable: FlowtableConfig::default(),
            ips: IpsConfig::default(),
            ti_and_dns: TiDnsConfig::default(),
            telemetry: TelemetryAnalyticsConfig::default(),
            xdr_posture: XdrPostureConfig::default(),
            ha: HaClusterConfig::default(),
            ipsec: IpsecConfig::default(),
            ntp: NtpConfig::default(),
            dhcp_relay: DhcpRelayConfig::default(),
            dhcp_server: DhcpServerConfig::default(),
            bridge_profiles: Vec::new(),
            tenant_vrfs: Vec::new(),
            inter_vrf_leaks: Vec::new(),
            flowspec_rx_rules: Vec::new(),
            ebpf: EbpfAccelerationConfig::default(),
        },
    }
}

/// Константный адрес для проверки локального loopback IPv4 в валидаторах.
#[must_use]
pub const fn loopback_v4() -> Ipv4Addr {
    Ipv4Addr::LOCALHOST
}

/// Константный адрес для проверки локального loopback IPv6 в валидаторах.
#[must_use]
pub const fn loopback_v6() -> Ipv6Addr {
    Ipv6Addr::LOCALHOST
}

/// Декларативная карта перепривязки интерфейсов и узла при RMA/DR-восстановлении резервной копии.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DrNicRemapSpec {
    /// Переименование интерфейсов `old_name -> new_name` (однопроходная подстановка, безопасно для swap).
    #[serde(default)]
    pub rename_interfaces: BTreeMap<String, String>,
    /// Переопределение `pci_or_mac_match` по имени интерфейса (`Some("aa:bb:...")` или `None` для очистки).
    #[serde(default)]
    pub pci_or_mac_overrides: BTreeMap<String, Option<String>>,
    /// Новое имя узла `node_local.node_id` при восстановлении на RMA-оборудование.
    #[serde(default)]
    pub override_node_id: Option<String>,
}

/// Применяет карту `DrNicRemapSpec` ко всем ссылкам на интерфейсы и `node_id` в конфигурации.
pub fn apply_dr_nic_remap(cfg: &mut FirewallConfig, spec: &DrNicRemapSpec) {
    if let Some(new_node_id) = spec
        .override_node_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        cfg.node_local.node_id = new_node_id.to_owned();
    }

    let map_name = |name: &mut String| {
        if let Some(mapped) = spec.rename_interfaces.get(name.as_str()) {
            let trimmed = mapped.trim();
            if !trimmed.is_empty() {
                *name = trimmed.to_owned();
            }
        }
    };
    let map_opt = |opt: &mut Option<String>| {
        if let Some(name) = opt.as_mut() {
            map_name(name);
        }
    };
    let map_vec = |items: &mut Vec<String>| {
        for item in items.iter_mut() {
            map_name(item);
        }
    };

    for iface in &mut cfg.node_local.interfaces {
        let old_name = iface.name.clone();
        map_name(&mut iface.name);
        map_opt(&mut iface.parent);
        map_opt(&mut iface.master_vrf);
        map_opt(&mut iface.master_bridge);
        if let Some(bond) = iface.bond.as_mut() {
            map_vec(&mut bond.slaves);
        }
        if let Some(wg) = iface.wireguard.as_mut() {
            map_opt(&mut wg.egress_wan_interface);
        }
        if let Some(erspan) = iface.erspan.as_mut() {
            map_name(&mut erspan.egress_interface);
        }
        if let Some(override_match) = spec
            .pci_or_mac_overrides
            .get(&iface.name)
            .or_else(|| spec.pci_or_mac_overrides.get(&old_name))
        {
            iface.pci_or_mac_match = override_match
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
        }
    }

    for route in &mut cfg.node_local.static_routes {
        map_name(&mut route.interface);
    }

    for pool in &mut cfg.cluster_shared.routed_nat_pools {
        map_name(&mut pool.interface);
    }
    for dnat in &mut cfg.cluster_shared.nat.dnat {
        map_opt(&mut dnat.ingress_interface);
        if let ExternalDestSelector::InterfaceIp(ref mut name) = dnat.original_destination {
            map_name(name);
        }
    }
    for one in &mut cfg.cluster_shared.nat.one_to_one {
        map_name(&mut one.external_interface);
    }
    for snat in &mut cfg.cluster_shared.nat.snat {
        map_opt(&mut snat.egress_interface);
    }
    for rule in &mut cfg.cluster_shared.rules {
        map_opt(&mut rule.ingress_interface);
        map_opt(&mut rule.egress_interface);
        map_opt(&mut rule.prefix_from_interface);
    }

    map_name(&mut cfg.cluster_shared.management_auth.listen_vrf);

    for gw in &mut cfg.cluster_shared.routing.gateways {
        map_name(&mut gw.interface);
    }
    if let Some(dr) = cfg.cluster_shared.dynamic_routing.as_mut() {
        for v in &mut dr.rpki.validators {
            map_name(&mut v.vrf);
        }
        for n in &mut dr.bgp.neighbors {
            map_name(&mut n.interface);
        }
        for area in &mut dr.ospf.areas {
            for oi in &mut area.interfaces {
                map_name(&mut oi.name);
            }
        }
        map_vec(&mut dr.allowed_tenant_vrfs);
    }
    for q in &mut cfg.cluster_shared.qos.interfaces {
        map_name(&mut q.interface);
    }
    for dest in &mut cfg.cluster_shared.mirroring.destinations {
        map_opt(&mut dest.interface);
        map_opt(&mut dest.parent);
        if let Some(erspan) = dest.erspan.as_mut() {
            map_name(&mut erspan.egress_interface);
        }
    }
    for session in &mut cfg.cluster_shared.mirroring.sessions {
        for src in &mut session.sources {
            map_name(&mut src.interface);
        }
    }
    for sc in &mut cfg.cluster_shared.l2_storm_control.interfaces {
        map_name(&mut sc.interface);
    }
    map_vec(&mut cfg.cluster_shared.flowtable.devices);
    map_name(&mut cfg.cluster_shared.telemetry.push_export.vrf);
    map_name(&mut cfg.cluster_shared.xdr_posture.pull_vrf);
    map_name(&mut cfg.cluster_shared.ha.sync_interface);
    for tunnel in &mut cfg.cluster_shared.ipsec.tunnels {
        map_name(&mut tunnel.xfrm_interface);
    }
    map_name(&mut cfg.cluster_shared.ntp.vrf);
    map_vec(&mut cfg.cluster_shared.dhcp_relay.downstream_interfaces);
    for sub4 in &mut cfg.cluster_shared.dhcp_server.subnets4 {
        map_name(&mut sub4.interface);
    }
    for sub6 in &mut cfg.cluster_shared.dhcp_server.subnets6 {
        map_name(&mut sub6.interface);
    }
    for bp in &mut cfg.cluster_shared.bridge_profiles {
        map_name(&mut bp.bridge);
        for port in &mut bp.ports {
            map_name(&mut port.name);
        }
        for binding in &mut bp.static_bindings {
            map_name(&mut binding.port);
        }
    }
    for vrf in &mut cfg.cluster_shared.tenant_vrfs {
        map_name(&mut vrf.name);
        map_vec(&mut vrf.interfaces);
    }
    for leak in &mut cfg.cluster_shared.inter_vrf_leaks {
        map_name(&mut leak.from_vrf);
        map_name(&mut leak.to_vrf);
    }
    map_vec(&mut cfg.cluster_shared.ebpf.xdp_interfaces);
    map_vec(&mut cfg.cluster_shared.ebpf.tc_rtt_interfaces);
}

#[cfg(test)]
mod dr_remap_tests {
    use super::*;
    use crate::p1_schema::{
        BgpNeighborConfig, DynamicRoutingConfig, OspfAreaConfig, OspfInterfaceConfig,
        QosInterfaceConfig, StormControlInterfaceConfig, WanGatewayConfig,
    };

    #[test]
    fn dr_nic_remap_rewrites_all_interface_references_and_overrides_mac_and_node_id() {
        let mut cfg = empty_test_config("old-node", "prod-cluster");
        cfg.node_local.interfaces.push(InterfaceConfig {
            name: "eth0".to_owned(),
            kind: InterfaceKind::Physical,
            pci_or_mac_match: Some("00:11:22:33:44:55".to_owned()),
            ..InterfaceConfig::default()
        });
        cfg.node_local.interfaces.push(InterfaceConfig {
            name: "eth0.10".to_owned(),
            kind: InterfaceKind::Vlan8021q,
            parent: Some("eth0".to_owned()),
            vlan_id: Some(10),
            ..InterfaceConfig::default()
        });
        cfg.node_local.static_routes.push(StaticRouteConfig {
            destination: "0.0.0.0/0".parse().ok().unwrap_or_else(|| unreachable!()),
            gateway: None,
            interface: "eth0".to_owned(),
            table_id: None,
            metric: 100,
        });
        cfg.cluster_shared.nat.dnat.push(DnatRuleConfig {
            id: "dnat-1".to_owned(),
            enabled: true,
            ingress_zone: "wan".to_owned(),
            ingress_interface: Some("eth0".to_owned()),
            family: AddressFamily::Ipv4,
            original_destination: ExternalDestSelector::InterfaceIp("eth0".to_owned()),
            protocol: L4Proto::Tcp,
            original_port: 443,
            translate_to: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)),
            translate_port: 443,
            hairpin: HairpinConfig::default(),
        });
        cfg.cluster_shared.routing.gateways.push(WanGatewayConfig {
            id: "gw-1".to_owned(),
            interface: "eth0".to_owned(),
            family: AddressFamily::Ipv4,
            nexthop: None,
            table_id: 100,
            mark_id: 1,
            health_check: Default::default(),
        });
        cfg.cluster_shared.dynamic_routing = Some(DynamicRoutingConfig {
            router_id: "10.0.0.1".to_owned(),
            bgp: crate::p1_schema::BgpConfig {
                enabled: true,
                local_as: 65001,
                neighbors: vec![BgpNeighborConfig {
                    id: "isp".to_owned(),
                    enabled: true,
                    peer_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                    remote_as: 65002,
                    interface: "eth0".to_owned(),
                    bgp_role: None,
                    gtsm_hops: 1,
                    auth: None,
                    bfd_profile: None,
                    max_prefix: None,
                    import_policy: None,
                    export_policy: None,
                    rtbh_community: None,
                    flowspec_tx: false,
                    flowspec_rx: false,
                    description: None,
                }],
                ..Default::default()
            },
            ospf: crate::p1_schema::OspfConfig {
                enabled: true,
                areas: vec![OspfAreaConfig {
                    id: "0.0.0.0".to_owned(),
                    interfaces: vec![OspfInterfaceConfig {
                        name: "eth0.10".to_owned(),
                        point_to_point: true,
                        passive: false,
                        auth_key_ref: None,
                        bfd_profile: None,
                        mtu_strict_match: true,
                    }],
                }],
                ..Default::default()
            },
            ..Default::default()
        });
        cfg.cluster_shared.qos.interfaces.push(QosInterfaceConfig {
            interface: "eth0".to_owned(),
            profile: Default::default(),
            egress_kbps: 100_000,
            ingress_kbps: None,
            overhead_bytes: 0,
            vrf_ct_zone: 0,
            sla_classes: Vec::new(),
        });
        cfg.cluster_shared
            .l2_storm_control
            .interfaces
            .push(StormControlInterfaceConfig {
                interface: "eth0".to_owned(),
                broadcast_pps: 1000,
                multicast_pps: 1000,
                unknown_unicast_pps: 1000,
            });
        cfg.cluster_shared.flowtable.devices.push("eth0".to_owned());
        cfg.cluster_shared.ha.sync_interface = "eth0".to_owned();
        cfg.cluster_shared
            .ebpf
            .xdp_interfaces
            .push("eth0".to_owned());

        let mut spec = DrNicRemapSpec {
            override_node_id: Some("rma-node-02".to_owned()),
            ..DrNicRemapSpec::default()
        };
        spec.rename_interfaces
            .insert("eth0".to_owned(), "enp3s0f0".to_owned());
        spec.rename_interfaces
            .insert("eth0.10".to_owned(), "enp3s0f0.10".to_owned());
        spec.pci_or_mac_overrides
            .insert("enp3s0f0".to_owned(), Some("aa:bb:cc:dd:ee:ff".to_owned()));

        apply_dr_nic_remap(&mut cfg, &spec);

        assert_eq!(cfg.node_local.node_id, "rma-node-02");
        assert_eq!(cfg.node_local.interfaces[0].name, "enp3s0f0");
        assert_eq!(
            cfg.node_local.interfaces[0].pci_or_mac_match.as_deref(),
            Some("aa:bb:cc:dd:ee:ff")
        );
        assert_eq!(cfg.node_local.interfaces[1].name, "enp3s0f0.10");
        assert_eq!(
            cfg.node_local.interfaces[1].parent.as_deref(),
            Some("enp3s0f0")
        );
        assert_eq!(cfg.node_local.static_routes[0].interface, "enp3s0f0");
        assert_eq!(
            cfg.cluster_shared.nat.dnat[0].ingress_interface.as_deref(),
            Some("enp3s0f0")
        );
        assert_eq!(
            cfg.cluster_shared.nat.dnat[0].original_destination,
            ExternalDestSelector::InterfaceIp("enp3s0f0".to_owned())
        );
        assert_eq!(cfg.cluster_shared.routing.gateways[0].interface, "enp3s0f0");
        assert_eq!(
            cfg.cluster_shared
                .dynamic_routing
                .as_ref()
                .map(|d| d.bgp.neighbors[0].interface.as_str()),
            Some("enp3s0f0")
        );
        assert_eq!(
            cfg.cluster_shared
                .dynamic_routing
                .as_ref()
                .map(|d| d.ospf.areas[0].interfaces[0].name.as_str()),
            Some("enp3s0f0.10")
        );
        assert_eq!(cfg.cluster_shared.qos.interfaces[0].interface, "enp3s0f0");
        assert_eq!(
            cfg.cluster_shared.l2_storm_control.interfaces[0].interface,
            "enp3s0f0"
        );
        assert_eq!(cfg.cluster_shared.flowtable.devices[0], "enp3s0f0");
        assert_eq!(cfg.cluster_shared.ha.sync_interface, "enp3s0f0");
        assert_eq!(cfg.cluster_shared.ebpf.xdp_interfaces[0], "enp3s0f0");
    }

    #[test]
    fn schedule_evaluator_supports_weekdays_timezones_and_overnight_windows() {
        // 2026-12-07 00:00:00 UTC is Monday (unix = 1796601600)
        // Verify: 1796601600 / 86400 = 20794; (20794 + 3) % 7 = 20797 % 7 = 0 (Mon)
        let mon_0000_utc: u64 = 1_796_601_600;
        let business = ScheduleObjectConfig {
            id: "sch-business".to_owned(),
            active: true,
            on_expire: RevokeMode::Immediate,
            days_of_week: vec![
                Weekday::Mon,
                Weekday::Tue,
                Weekday::Wed,
                Weekday::Thu,
                Weekday::Fri,
            ],
            start_time: Some("09:00".to_owned()),
            end_time: Some("18:00".to_owned()),
            utc_offset_minutes: 240, // UTC+04:00
            timezone_label: Some("UTC+04:00".to_owned()),
        };
        // Mon 05:00 UTC == Mon 09:00 UTC+4 -> active
        assert!(business.is_active_at_unix(mon_0000_utc + 5 * 3600));
        // Mon 04:59 UTC == Mon 08:59 UTC+4 -> inactive
        assert!(!business.is_active_at_unix(mon_0000_utc + 5 * 3600 - 60));
        // Mon 14:00 UTC == Mon 18:00 UTC+4 -> end boundary exclusive -> inactive
        assert!(!business.is_active_at_unix(mon_0000_utc + 14 * 3600));
        // Sun 06:00 UTC == Sun 10:00 UTC+4 -> weekend -> inactive
        assert!(!business.is_active_at_unix(mon_0000_utc - 18 * 3600));

        // Overnight window: Mon 22:00 .. Tue 06:00 UTC
        let overnight = ScheduleObjectConfig {
            id: "sch-night".to_owned(),
            active: true,
            on_expire: RevokeMode::Graceful,
            days_of_week: vec![Weekday::Mon],
            start_time: Some("22:00".to_owned()),
            end_time: Some("06:00".to_owned()),
            utc_offset_minutes: 0,
            timezone_label: Some("UTC".to_owned()),
        };
        assert!(overnight.is_active_at_unix(mon_0000_utc + 22 * 3600));
        assert!(overnight.is_active_at_unix(mon_0000_utc + 26 * 3600)); // Tue 02:00 UTC
        assert!(!overnight.is_active_at_unix(mon_0000_utc + 30 * 3600)); // Tue 06:00 UTC
        assert!(!overnight.is_active_at_unix(mon_0000_utc + 2 * 3600)); // Mon 02:00 UTC (Sun not in days)
    }
}
