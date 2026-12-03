//! Крейт конфигурации шлюза:
//! - строгий YAML/JSON парсер с защитой от YAML-алиасов и глубины вложенности;
//! - HA-ready декларативная схема (`node_local` / `cluster_shared`);
//! - послотовое атомарное кольцо подписанных ревизий (`Zero-SQLite`);
//! - межслотовый `Revocation Overlay v1`.

pub mod error;
pub mod revision_ring;
pub mod revocation_overlay;
pub mod schema;
pub mod yaml_guard;

pub use error::ConfigError;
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
    DomainObjectConfig, EndpointMatch, ExternalDestSelector, FirewallConfig, FloatingVipConfig,
    HairpinConfig, HardwareProfile, IdentityObjectConfig, InterfaceConfig, InterfaceKind, L4Proto,
    ManagementAuthConfig, NatConfig, NatMode, NodeLocalConfig, ObjectGroupConfig, ObjectKind,
    ObjectsCatalog, OneToOneNatConfig, PortRange, RevokeMode, RoutedNatPoolConfig, RuleAction,
    RuleChain, RuleConfig, ScheduleObjectConfig, ServiceObjectConfig, SnatMode, SnatRuleConfig,
    SshMode, SshPortalConfig, StaticRouteConfig, SynProtectionConfig, SynProtectionMode,
    SysctlClassCTuning, UrlObjectConfig, VipInputPolicy, WebAuthProfile, WebGuiConfig,
    WebPortalConfig, ZoneConfig, ZoneRole, empty_test_config, loopback_v4, loopback_v6,
};
pub use yaml_guard::{MAX_CONFIG_BYTES, MAX_NESTING_DEPTH, parse_strict_json, parse_strict_yaml};
