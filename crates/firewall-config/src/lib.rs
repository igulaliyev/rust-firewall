//! Крейт конфигурации шлюза:
//! - строгий YAML/JSON парсер с защитой от YAML-алиасов и глубины вложенности;
//! - HA-ready декларативная схема (`node_local` / `cluster_shared`);
//! - послотовое атомарное кольцо подписанных ревизий (`Zero-SQLite`);
//! - межслотовый `Revocation Overlay v1`.

pub mod error;
pub mod p1_schema;
pub mod p2_schema;
pub mod revision_ring;
pub mod revocation_overlay;
pub mod schema;
pub mod yaml_guard;

pub use error::ConfigError;
pub use p1_schema::{
    AllDownPolicy, BfdProfileConfig, BgpAuthConfig, BgpAuthMode, BgpConfig, BgpHaStandbyMode,
    BgpMaxPrefixConfig, BgpNeighborConfig, BgpRole, BondConfig, BondMode, BondXmitHashPolicy,
    DhcpRelayConfig, DhcpServerConfig, Dhcpv4ReservationConfig, Dhcpv4SubnetConfig,
    Dhcpv6ReservationConfig, Dhcpv6SubnetConfig, DnsProfileConfig, DnsProxyConfig,
    DynamicRoutingConfig, ErspanConfig, FailbackPolicy, FlowtableConfig, FlushStatesMode,
    GatewayGroupConfig, GatewayGroupMemberConfig, GatewayGroupMode, GatewayHealthCheckConfig,
    GatewayHealthMethod, HaClusterConfig, IpsConfig, IpsEngine, IpsFailMode, IpsProfileConfig,
    IpsecConfig, IpsecTunnelConfig, LacpRate, MaxPrefixAction, MirrorDestinationConfig,
    MirrorDestinationKind, MirrorDirection, MirrorSessionConfig, MirrorSourceConfig,
    MirroringConfig, MultiWanRoutingConfig, NtpConfig, NtpServerConfig, OspfAreaConfig, OspfConfig,
    OspfInterfaceConfig, PbrRuleConfig, PostureStaleAction, PrefixListConfig,
    PrefixListEntryConfig, ProxyNeighborConfig, QosConfig, QosInterfaceConfig, QosProfileKind,
    QosSlaClassConfig, RpkiConfig, RpkiValidatorConfig, StickyMode, StormControlConfig,
    StormControlInterfaceConfig, TelemetryAnalyticsConfig, TelemetryPushConfig, TiDnsConfig,
    TiFeedConfig, TiFeedKind, WanGatewayConfig, WireguardConfig, WireguardPeerConfig,
    XdrPostureConfig,
};
pub use p2_schema::{
    BridgeMcastRouterMode, BridgePortRole, BridgePortSecurityConfig, BridgeProfileConfig,
    BridgeStpConfig, DnsRecursorEngine, DnssecTrustAnchorConfig, EbpfAccelerationConfig,
    FlowSpecAction, FlowSpecRuleConfig, InterVrfLeakRouteConfig, P2EnforcementMode,
    RustRecursorConfig, StaticBridgeBindingConfig, TenantVrfConfig,
};
pub use revision_ring::{
    BootRecoveryOutcome, MAX_LKG_CANDIDATES, MAX_RECOVERY_ATTEMPTS, MAX_RING_REVISIONS,
    PendingCommitBarrier, RevisionHeader, RevisionStore, SlotIndex, SystemSlot,
    revision_file_exists,
};
pub use revocation_overlay::{
    RevocationOverlayHeader, RevocationOverlayV1, RevokedCidrEntry, load_overlay_verified,
    save_overlay_atomic,
};
pub use schema::{
    AddressFamily, AddressObjectConfig, AdminRole, AdminUserConfig, AuthChannel, BackupConfig,
    BogonsFilterMode, ClusterSharedConfig, CrossVlanHairpinSnat, DefaultAction, DnatRuleConfig,
    DomainObjectConfig, DrNicRemapSpec, EndpointMatch, ExternalDestSelector, FirewallConfig,
    FloatingVipConfig, HairpinConfig, HardwareProfile, IdentityObjectConfig, InterfaceConfig,
    InterfaceKind, L4Proto, ManagementAuthConfig, NatConfig, NatMode, NodeLocalConfig,
    ObjectGroupConfig, ObjectKind, ObjectsCatalog, OneToOneNatConfig, PortRange, RevokeMode,
    RoutedNatPoolConfig, RuleAction, RuleChain, RuleConfig, ScheduleObjectConfig,
    ServiceObjectConfig, SnatMode, SnatRuleConfig, SshMode, SshPortalConfig, StaticRouteConfig,
    SynProtectionConfig, SynProtectionMode, SysctlClassCTuning, UrlObjectConfig, VipInputPolicy,
    WebAuthProfile, WebGuiConfig, WebPortalConfig, Weekday, ZoneConfig, ZoneRole,
    apply_dr_nic_remap, empty_test_config, loopback_v4, loopback_v6, parse_hhmm_minutes,
};
pub use yaml_guard::{MAX_CONFIG_BYTES, MAX_NESTING_DEPTH, parse_strict_json, parse_strict_yaml};
