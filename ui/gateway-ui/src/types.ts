// Complete 1-to-1 TypeScript schema matching Rust `firewall-config` (`#[serde(deny_unknown_fields)]`)
// and `firewall-api` REST DTOs.

export type HardwareProfile = "branch" | "enterprise" | "datacenter10g";
export type DefaultAction = "deny";
export type AddressFamily = "ipv4" | "ipv6";
export type L4Proto = "tcp" | "udp" | "sctp" | "icmp" | "icmpv6" | "gre" | "esp" | "ah";

export type InterfaceKind =
  | "physical"
  | "bond"
  | "vlan8021q"
  | "vlan8021ad"
  | "pppoe"
  | "wireguard"
  | "xfrm"
  | "loopback"
  | "vrf_mgmt"
  | "vrf_telemetry"
  | "erspan"
  | "bridge"
  | "bridge_svi"
  | "vrf_tenant";

export type VipInputPolicy = "drop" | "allow_service";
export type BondMode = "802.3ad" | "active_backup" | "balance_xor";
export type BondXmitHashPolicy = "layer2" | "layer2+3" | "layer3+4";
export type LacpRate = "fast" | "slow";

export interface FloatingVipConfig {
  address: string;
  input_policy: VipInputPolicy;
}

export interface BondConfig {
  mode: BondMode;
  slaves: string[];
  xmit_hash_policy: BondXmitHashPolicy;
  lacp_rate: LacpRate;
  miimon_ms: number;
  min_links: number;
}

export interface WireguardPeerConfig {
  public_key_b64: string;
  endpoint: string | null;
  allowed_ips: string[];
  persistent_keepalive_sec: number;
  rosenpass_peer_id: string | null;
}

export interface WireguardConfig {
  listen_port: number;
  fwmark: number;
  rosenpass_enabled: boolean;
  private_key_ref: string | null;
  external_snat_vip: string | null;
  egress_wan_interface: string | null;
  peers: WireguardPeerConfig[];
}

export interface ErspanConfig {
  version: number;
  remote_ip: string;
  egress_interface: string;
  session_id: number;
}

export interface ProxyNeighborConfig {
  ip: string;
  require_unicast_route: boolean;
}

export interface InterfaceConfig {
  name: string;
  kind: InterfaceKind;
  parent: string | null;
  vlan_id: number | null;
  vrf_table_id: number | null;
  zone: string | null;
  untagged_trunk: boolean;
  mtu: number;
  pci_or_mac_match: string | null;
  node_addresses: string[];
  floating_vips: FloatingVipConfig[];
  dhcp4_client: boolean;
  wan_slaac: boolean;
  ipv6_ra_server: boolean;
  master_vrf: string | null;
  master_bridge: string | null;
  bond: BondConfig | null;
  wireguard: WireguardConfig | null;
  xfrm_if_id: number | null;
  erspan: ErspanConfig | null;
  proxy_neighbors: ProxyNeighborConfig[];
}

export interface StaticRouteConfig {
  destination: string;
  gateway: string | null;
  interface: string;
  table_id: number | null;
  metric: number;
}

export interface NodeLocalConfig {
  node_id: string;
  hostname: string;
  ha_enabled: boolean;
  interfaces: InterfaceConfig[];
  static_routes: StaticRouteConfig[];
}

export type ZoneRole =
  | "external"
  | "external_dedicated"
  | "internal"
  | "dmz"
  | "guest"
  | "mgmt";

export type BogonsFilterMode = "none" | "strict";

export interface ZoneConfig {
  name: string;
  role: ZoneRole;
  default_intra_zone_deny: boolean;
  bogons_filter: BogonsFilterMode;
}

export type ObjectKind = "address" | "service" | "domain" | "url" | "identity" | "schedule";
export type RevokeMode = "immediate" | "graceful";

export interface PortRange {
  start: number;
  end: number;
}

export interface AddressObjectConfig {
  id: string;
  cidrs: string[];
  ranges: Array<[string, string]>;
  dynamic_empty_ok: boolean;
  tags: string[];
}

export interface ServiceObjectConfig {
  id: string;
  protocol: L4Proto;
  dst_ports: PortRange[];
  src_ports: PortRange[];
  icmp_types: number[];
}

export interface DomainObjectConfig {
  id: string;
  domains: string[];
}

export interface UrlObjectConfig {
  id: string;
  patterns: string[];
}

export interface IdentityObjectConfig {
  id: string;
  subjects: string[];
  spiffe_ids: string[];
}

export type Weekday = "mon" | "tue" | "wed" | "thu" | "fri" | "sat" | "sun";

export interface ScheduleObjectConfig {
  id: string;
  active: boolean;
  on_expire: RevokeMode;
  days_of_week: Weekday[];
  start_time: string | null;
  end_time: string | null;
  utc_offset_minutes: number;
  timezone_label: string | null;
}

export interface ObjectsCatalog {
  addresses: AddressObjectConfig[];
  services: ServiceObjectConfig[];
  domains: DomainObjectConfig[];
  urls: UrlObjectConfig[];
  identities: IdentityObjectConfig[];
  schedules: ScheduleObjectConfig[];
}

export interface ObjectGroupConfig {
  id: string;
  kind: ObjectKind;
  members: string[];
  tag_selector: string | null;
  max_entries: number;
}

export interface RoutedNatPoolConfig {
  id: string;
  interface: string;
  cidr: string;
}

export type ExternalDestSelector = { cidr: string } | { interface_ip: string };
export type CrossVlanHairpinSnat = "preserve_client_ip" | "gateway_ip";

export interface HairpinConfig {
  zones: string[];
  cross_vlan_snat: CrossVlanHairpinSnat;
}

export interface DnatRuleConfig {
  id: string;
  enabled: boolean;
  ingress_zone: string;
  ingress_interface: string | null;
  family: AddressFamily;
  original_destination: ExternalDestSelector;
  protocol: L4Proto;
  original_port: number;
  translate_to: string;
  translate_port: number;
  hairpin: HairpinConfig;
}

export interface OneToOneNatConfig {
  id: string;
  enabled: boolean;
  external_interface: string;
  external_ip: string;
  internal_ip: string;
  hairpin: HairpinConfig;
}

export type SnatMode = "none" | "interface_ip" | "static_ip" | "static_pool";

export interface SnatRuleConfig {
  id: string;
  enabled: boolean;
  ingress_zones: string[];
  egress_zone: string;
  egress_interface: string | null;
  family: AddressFamily;
  mode: SnatMode;
  static_source: string | null;
}

export interface NatConfig {
  dnat: DnatRuleConfig[];
  one_to_one: OneToOneNatConfig[];
  snat: SnatRuleConfig[];
}

export type RuleChain = "forward" | "input" | "output";
export type NatMode = "routed" | "dnat";
export type SynProtectionMode = "conntrack_quota" | "synproxy";
export type RuleAction = "allow" | "deny" | "drop" | "reject";

export type EndpointMatch =
  | "any"
  | { cidr: string }
  | { object_ref: string }
  | { negated_object_ref: string };

export interface SynProtectionConfig {
  mode: SynProtectionMode;
  per_src_syn_rate: string | null;
  max_concurrent_conns: number | null;
}

export interface RuleConfig {
  id: string;
  enabled: boolean;
  uid: number | null;
  chain: RuleChain;
  family: AddressFamily;
  ingress_zone: string;
  ingress_interface: string | null;
  egress_zone: string;
  egress_interface: string | null;
  nat_mode: NatMode;
  dnat_ref: string | null;
  source: EndpointMatch;
  destination: EndpointMatch;
  destination_ipv6_suffix: string | null;
  prefix_from_interface: string | null;
  service_ref: string | null;
  protocol: L4Proto | null;
  destination_ports: PortRange[];
  syn_protection: SynProtectionConfig;
  action: RuleAction;
  ips_profile: string | null;
  schedule_ref: string | null;
  revoke_mode: RevokeMode;
  log_enabled: boolean;
}

export type WebAuthProfile =
  | "strict_mtls_fido2"
  | "standard_mfa_restricted_ip"
  | "password_only_forbidden";
export type SshMode = "disabled" | "break_glass_only" | "cli_enabled";
export type AdminRole =
  | "superadmin"
  | "security_admin"
  | "net_ops"
  | "security_auditor"
  | "read_only"
  | "ci_gitops"
  | "break_glass";
export type AuthChannel = "web" | "api" | "ssh";
export type P2EnforcementMode = "disabled" | "opportunistic" | "required";

export interface AdminUserConfig {
  id: string;
  role: AdminRole;
  enabled: boolean;
  allowed_channels: AuthChannel[];
  allowed_source_cidrs: string[];
  ssh_public_keys: string[];
}

export interface WebPortalConfig {
  enabled: boolean;
  port: number;
  allowed_cidrs: string[];
  auth_profile: WebAuthProfile;
  expected_origins: string[];
  allowed_aaguids: string[];
  trusted_attestation_roots: string[];
}

export interface SshPortalConfig {
  mode: SshMode;
  port: number;
  allowed_cidrs: string[];
  per_source_penalties: boolean;
  allow_classic_ed25519_pubkey: boolean;
}

export interface ManagementAuthConfig {
  listen_vrf: string;
  dual_port_during_commit_confirm: boolean;
  zero_password_after_oobe: boolean;
  web_portal: WebPortalConfig;
  ssh: SshPortalConfig;
  users: AdminUserConfig[];
  dbsc_p2_mode: P2EnforcementMode;
  dpop_p2_mode: P2EnforcementMode;
  ctap23_mldsa65_enabled: boolean;
}

export interface WebGuiConfig {
  enabled: boolean;
  air_gapped_zero_external_requests: boolean;
  commit_confirm_default_ttl_sec: number;
}

export interface BackupConfig {
  pqc_recipients_only: boolean;
  recipient_public_keys: string[];
}

export interface SysctlClassCTuning {
  nf_conntrack_max_override: number | null;
  tcp_timeout_established_sec: number;
  tcp_timeout_syn_recv_sec: number;
  udp_timeout_sec: number;
  tcp_timeout_fin_wait_sec: number | null;
  udp_timeout_stream_sec: number | null;
  icmp_timeout_sec: number | null;
}

// ---- P1 Enterprise ----

export type GatewayHealthMethod = "icmp" | "tcp" | "icmp_and_tcp" | "icmp_or_sip_options";
export type FlushStatesMode = "none" | "udp" | "all";
export type GatewayGroupMode = "failover" | "load_balance";
export type FailbackPolicy = "auto" | "manual";
export type StickyMode = "src_dst" | "five_tuple";
export type AllDownPolicy = "blackhole" | "main_fallback";

export interface GatewayHealthCheckConfig {
  targets: string[];
  method: GatewayHealthMethod;
  interval_ms: number;
  down_threshold: number;
  up_threshold: number;
  flush_states_on_down: FlushStatesMode;
  flush_states_on_recover: FlushStatesMode;
}

export interface WanGatewayConfig {
  id: string;
  interface: string;
  family: AddressFamily;
  nexthop: string | null;
  table_id: number;
  mark_id: number;
  health_check: GatewayHealthCheckConfig;
}

export interface GatewayGroupMemberConfig {
  gateway: string;
  tier: number;
  weight: number;
}

export interface GatewayGroupConfig {
  id: string;
  mode: GatewayGroupMode;
  failback: FailbackPolicy;
  sticky: StickyMode;
  members: GatewayGroupMemberConfig[];
  on_all_down: AllDownPolicy;
  allow_cross_zone_failover: boolean;
}

export interface PbrRuleConfig {
  id: string;
  enabled: boolean;
  family: AddressFamily;
  ingress_zone: string;
  source_cidr: string | null;
  destination_cidr: string | null;
  protocol: L4Proto | null;
  destination_ports: PortRange[];
  bypass_local_routes: boolean;
  target_group: string;
  qos_class_id: number | null;
}

export interface MultiWanRoutingConfig {
  gateways: WanGatewayConfig[];
  gateway_groups: GatewayGroupConfig[];
  pbr_rules: PbrRuleConfig[];
}

export interface BfdProfileConfig {
  name: string;
  min_tx_ms: number;
  min_rx_ms: number;
  detect_multiplier: number;
  gtsm_ttl_255: boolean;
}

export interface RpkiValidatorConfig {
  address: string;
  port: number;
  vrf: string;
}

export interface RpkiConfig {
  enabled: boolean;
  rov_strict: boolean;
  stale_ttl_sec: number;
  validators: RpkiValidatorConfig[];
}

export interface PrefixListEntryConfig {
  seq: number;
  permit: boolean;
  cidr: string;
  ge: number | null;
  le: number | null;
}

export interface PrefixListConfig {
  name: string;
  family: AddressFamily;
  entries: PrefixListEntryConfig[];
}

export type BgpRole = "customer" | "provider" | "peer";
export type BgpAuthMode = "tcp_ao" | "tcp_md5_legacy";
export type MaxPrefixAction = "restart" | "disable" | "warn_only";
export type BgpHaStandbyMode = "none" | "degraded_announce";

export interface BgpAuthConfig {
  mode: BgpAuthMode;
  key_ref: string;
}

export interface BgpMaxPrefixConfig {
  limit: number;
  warning_percent: number;
  action: MaxPrefixAction;
}

export interface BgpNeighborConfig {
  id: string;
  enabled: boolean;
  peer_ip: string;
  remote_as: number;
  interface: string;
  bgp_role: BgpRole | null;
  gtsm_hops: number;
  auth: BgpAuthConfig | null;
  bfd_profile: string | null;
  max_prefix: BgpMaxPrefixConfig | null;
  import_policy: string | null;
  export_policy: string | null;
  rtbh_community: string | null;
  flowspec_tx: boolean;
  flowspec_rx: boolean;
  description: string | null;
}

export interface BgpConfig {
  enabled: boolean;
  local_as: number;
  ebgp_requires_policy: boolean;
  graceful_restart: boolean;
  graceful_shutdown_drain_sec: number;
  ha_standby_mode: BgpHaStandbyMode;
  neighbors: BgpNeighborConfig[];
  rtbh_prefixes: string[];
}

export interface OspfInterfaceConfig {
  name: string;
  point_to_point: boolean;
  passive: boolean;
  auth_key_ref: string | null;
  bfd_profile: string | null;
  mtu_strict_match: boolean;
}

export interface OspfAreaConfig {
  id: string;
  interfaces: OspfInterfaceConfig[];
}

export interface OspfConfig {
  enabled: boolean;
  stub_by_default: boolean;
  ha_standby_stub_router: boolean;
  areas: OspfAreaConfig[];
}

export interface DynamicRoutingConfig {
  router_id: string;
  ecmp_l4_hash: boolean;
  bfd_profiles: BfdProfileConfig[];
  rpki: RpkiConfig;
  prefix_lists: PrefixListConfig[];
  bgp: BgpConfig;
  ospf: OspfConfig;
  allowed_tenant_vrfs: string[];
}

export type QosProfileKind = "fair_aqm" | "sla_hierarchical" | "high_speed_edt";

export interface QosSlaClassConfig {
  class_id: number;
  name: string;
  cir_kbps: number;
  pir_kbps: number;
}

export interface QosInterfaceConfig {
  interface: string;
  profile: QosProfileKind;
  egress_kbps: number;
  ingress_kbps: number | null;
  overhead_bytes: number;
  vrf_ct_zone: number;
  sla_classes: QosSlaClassConfig[];
}

export interface QosConfig {
  interfaces: QosInterfaceConfig[];
}

export type MirrorDestinationKind = "mirror_port" | "mirror_vlan" | "erspan";
export type MirrorDirection = "ingress" | "egress" | "both";

export interface MirrorDestinationConfig {
  id: string;
  kind: MirrorDestinationKind;
  interface: string | null;
  parent: string | null;
  vlan_id: number | null;
  preserve_inner_vlan: boolean;
  erspan: ErspanConfig | null;
}

export interface MirrorSourceConfig {
  interface: string;
  direction: MirrorDirection;
}

export interface MirrorSessionConfig {
  id: string;
  sources: MirrorSourceConfig[];
  destination: string;
  rate_limit_mbps: number;
  sampling_ratio: number;
  ttl_secs: number | null;
}

export interface MirroringConfig {
  destinations: MirrorDestinationConfig[];
  sessions: MirrorSessionConfig[];
}

export interface StormControlInterfaceConfig {
  interface: string;
  broadcast_pps: number;
  multicast_pps: number;
  unknown_unicast_pps: number;
}

export interface StormControlConfig {
  interfaces: StormControlInterfaceConfig[];
}

export interface FlowtableConfig {
  enabled: boolean;
  offload_after_packets: number;
  offload_after_bytes: number;
  hw_offload: boolean;
  devices: string[];
}

export type IpsEngine = "l7_guard" | "suricata_deep";
export type IpsFailMode = "closed" | "open_with_alert";

export interface IpsProfileConfig {
  id: string;
  engine: IpsEngine;
  fail_mode: IpsFailMode;
  enforce_protocol_on_port: boolean;
  block_tls_ech: boolean;
  force_no_fastpath: boolean;
  blocked_domain_objects: string[];
  allowed_domain_objects: string[];
  blocked_url_objects: string[];
  allowed_url_objects: string[];
}

export interface IpsConfig {
  enabled: boolean;
  disable_gro_lro: boolean;
  symmetric_rss_toeplitz: boolean;
  l7_guard_nfq_range: [number, number];
  suricata_nfq_range: [number, number];
  handshake_reassembly_max_bytes: number;
  handshake_max_packets: number;
  min_transit_ttl: number;
  block_smb_over_quic_wan: boolean;
  suricata_fileinfo_sha256_inline: boolean;
  never_bypass_ports: number[];
  never_bypass_alpn: string[];
  profiles: IpsProfileConfig[];
}

export type TiFeedKind =
  | "edl_allow"
  | "edl_deny"
  | "shadow_ai"
  | "stix_taxii"
  | "misp"
  | "rpz"
  | "abp"
  | "hosts"
  | "nrd"
  | "ja4_sslbl"
  | "crowdsec";

export interface TiFeedConfig {
  id: string;
  kind: TiFeedKind;
  url: string;
  poll_interval_sec: number;
  max_delta_percent: number;
  cold_start_bypass_delta: boolean;
}

export type DnsRecursorEngine = "unbound_loopback" | "hickory_recursor";

export interface DnssecTrustAnchorConfig {
  zone: string;
  key_tag: number;
  algorithm: number;
  digest_type: number;
  digest_hex: string;
}

export interface RustRecursorConfig {
  qname_minimisation: boolean;
  use_0x20: boolean;
  dnssec_validate: boolean;
  max_delegation_depth: number;
  max_ns_queries_per_level: number;
  root_hints: string[];
  trust_anchors_ds: DnssecTrustAnchorConfig[];
  rpz_ns_blocklist: string[];
}

export interface DnsProfileConfig {
  id: string;
  source_cidrs: string[];
  block_categories: string[];
  blocked_answer_cidrs: string[];
  strip_ech_svcb: boolean;
  enable_dns_snoop_ip: boolean;
  blocked_domain_objects: string[];
  allowed_domain_objects: string[];
  blocked_url_objects: string[];
}

export interface DnsProxyConfig {
  enabled: boolean;
  unbound_upstream: string;
  dot_port: number;
  profiles: DnsProfileConfig[];
  recursor_engine: DnsRecursorEngine;
  rust_recursor: RustRecursorConfig;
}

export interface TiDnsConfig {
  never_block_allowlist: string[];
  never_block_domains: string[];
  mmdb_path: string | null;
  blocked_countries: string[];
  max_total_cidr_elements: number;
  max_https_redirects: number;
  feeds: TiFeedConfig[];
  dns_proxy: DnsProxyConfig;
}

export interface TelemetryPushConfig {
  enabled: boolean;
  vrf: string;
  endpoint: string;
  batch_interval_sec: number;
  connection_rotate_sec: number;
  response_header_max_bytes: number;
}

export interface TelemetryAnalyticsConfig {
  enabled: boolean;
  first_packets_tap_limit: number;
  first_bytes_tap_limit: number;
  local_ram_topk_max_mb: number;
  push_export: TelemetryPushConfig;
}

export type PostureStaleAction = "restricted" | "fail_closed";

export interface XdrPostureConfig {
  enabled: boolean;
  pull_vrf: string;
  feed_url: string;
  ed25519_pubkey_b64: string;
  mldsa65_pubkey_b64: string;
  ssf_stream_id_node_a: string;
  ssf_stream_id_node_b: string;
  ssf_poll_url: string;
  ssf_issuer: string;
  ssf_audience: string;
  poll_interval_sec: number;
  max_age_sec: number;
  blast_radius_max_quarantine_percent: number;
  on_stale_new_sessions: PostureStaleAction;
  remediation_allowlist: string[];
}

export interface HaClusterConfig {
  enabled: boolean;
  sync_group: string;
  sync_interface: string;
  peer_sync_ip: string | null;
  sync_port: number;
  witness_endpoint: string | null;
  preempt: boolean;
  heartbeat_interval_ms: number;
  failover_timeout_ms: number;
  max_sync_frame_bytes: number;
}

export interface IpsecTunnelConfig {
  id: string;
  xfrm_interface: string;
  local_addrs: string[];
  remote_addrs: string[];
  local_ts: string[];
  remote_ts: string[];
  ike_proposals: string;
  esp_proposals: string;
  psk_secret_ref: string | null;
}

export interface IpsecConfig {
  enabled: boolean;
  tunnels: IpsecTunnelConfig[];
}

export interface NtpServerConfig {
  address: string;
  nts: boolean;
  iburst: boolean;
}

export interface NtpConfig {
  enabled: boolean;
  vrf: string;
  servers: NtpServerConfig[];
}

export interface DhcpRelayConfig {
  enabled: boolean;
  downstream_interfaces: string[];
  upstream_servers: string[];
  insert_option82: boolean;
  circuit_id_prefix: string;
}

export interface Dhcpv4ReservationConfig {
  mac: string;
  ip: string;
  hostname: string | null;
}

export interface Dhcpv4SubnetConfig {
  id: number;
  interface: string;
  subnet: string;
  pool_start: string;
  pool_end: string;
  gateway: string | null;
  dns_servers: string[];
  domain_name: string | null;
  valid_lifetime_sec: number;
  reservations: Dhcpv4ReservationConfig[];
}

export interface Dhcpv6ReservationConfig {
  duid_or_mac: string;
  ip: string;
  hostname: string | null;
}

export interface Dhcpv6SubnetConfig {
  id: number;
  interface: string;
  subnet: string;
  pool_start: string;
  pool_end: string;
  dns_servers: string[];
  valid_lifetime_sec: number;
  reservations: Dhcpv6ReservationConfig[];
}

export interface DhcpServerConfig {
  enabled: boolean;
  authoritative: boolean;
  max_packets_per_client_per_sec: number;
  max_leases_per_subnet: number;
  subnets4: Dhcpv4SubnetConfig[];
  subnets6: Dhcpv6SubnetConfig[];
}

// ---- P2 Extensions ----

export type BridgePortRole = "uplink" | "access";
export type BridgeMcastRouterMode = "never" | "auto" | "permanent";

export interface BridgeStpConfig {
  enabled: boolean;
  mode: string;
  tcn_rate_limit_pps: number;
}

export interface BridgePortSecurityConfig {
  name: string;
  role: BridgePortRole;
  mac_limit: number;
  unknown_unicast_flood: boolean;
  mcast_flood: boolean;
  bcast_flood: boolean;
  mcast_router: BridgeMcastRouterMode;
  fast_leave: boolean;
  bpdu_guard: boolean;
  root_guard: boolean;
  loop_guard: boolean;
  port_isolation: boolean;
  dai: boolean;
  dhcp_snooping: boolean;
  ra_guard: boolean;
  ndp_inspection: boolean;
  trusted_dhcp: boolean;
  trusted_ra: boolean;
  learning_locked: boolean;
  pvid: number | null;
  allowed_vlans: number[];
}

export interface StaticBridgeBindingConfig {
  port: string;
  mac: string;
  ip: string;
}

export interface BridgeProfileConfig {
  bridge: string;
  fdb_max_learned: number;
  mac_move_alert_threshold_per_sec: number;
  multicast_snooping: boolean;
  mcast_max_groups: number;
  igmp_version: number;
  mld_version: number;
  drop_ipv6_fragments_in_bridge: boolean;
  transparent_mode: boolean;
  stp: BridgeStpConfig;
  ports: BridgePortSecurityConfig[];
  static_bindings: StaticBridgeBindingConfig[];
}

export interface TenantVrfConfig {
  name: string;
  vrf_id: number;
  table_id: number;
  interfaces: string[];
  fail_closed_unreachable: boolean;
}

export interface InterVrfLeakRouteConfig {
  from_vrf: string;
  to_vrf: string;
  destination_cidr: string;
  required_forward_rule_id: string;
}

export type FlowSpecAction = "drop" | { rate_limit_bps: number };

export interface FlowSpecRuleConfig {
  id: string;
  family: AddressFamily;
  src_prefix: string | null;
  dst_prefix: string;
  protocol: L4Proto | null;
  dst_port: number | null;
  action: FlowSpecAction;
}

export interface EbpfAccelerationConfig {
  xdp_enabled: boolean;
  xdp_interfaces: string[];
  xdp_syn_cookie: boolean;
  tc_rtt_telemetry_enabled: boolean;
  tc_rtt_interfaces: string[];
  pwru_tracer_enabled: boolean;
  pwru_max_ttl_sec: number;
}

export interface ClusterSharedConfig {
  cluster_id: string;
  default_action: DefaultAction;
  zones: ZoneConfig[];
  objects: ObjectsCatalog;
  groups: ObjectGroupConfig[];
  routed_nat_pools: RoutedNatPoolConfig[];
  nat: NatConfig;
  rules: RuleConfig[];
  management_auth: ManagementAuthConfig;
  web_gui: WebGuiConfig;
  backup: BackupConfig;
  sysctl_tuning: SysctlClassCTuning;
  routing: MultiWanRoutingConfig;
  dynamic_routing: DynamicRoutingConfig | null;
  qos: QosConfig;
  mirroring: MirroringConfig;
  l2_storm_control: StormControlConfig;
  flowtable: FlowtableConfig;
  ips: IpsConfig;
  ti_and_dns: TiDnsConfig;
  telemetry: TelemetryAnalyticsConfig;
  xdr_posture: XdrPostureConfig;
  ha: HaClusterConfig;
  ipsec: IpsecConfig;
  ntp: NtpConfig;
  dhcp_relay: DhcpRelayConfig;
  dhcp_server: DhcpServerConfig;
  bridge_profiles: BridgeProfileConfig[];
  tenant_vrfs: TenantVrfConfig[];
  inter_vrf_leaks: InterVrfLeakRouteConfig[];
  flowspec_rx_rules: FlowSpecRuleConfig[];
  ebpf: EbpfAccelerationConfig;
}

export interface FirewallConfig {
  version: number;
  profile: HardwareProfile;
  node_local: NodeLocalConfig;
  cluster_shared: ClusterSharedConfig;
}

// ---- API Runtime & Control Plane DTOs ----

export interface P2StatusPayload {
  bridge_profiles?: number;
  tenant_vrfs?: number;
  inter_vrf_leaks?: number;
  flowspec_rx_rules?: number;
  dbsc_p2_mode?: P2EnforcementMode;
  dpop_p2_mode?: P2EnforcementMode;
  ctap23_mldsa65_enabled?: boolean;
  dns_recursor_engine?: DnsRecursorEngine;
  ebpf_xdp_enabled?: boolean;
  ebpf_xdp_syn_cookie?: boolean;
  ebpf_rtt_enabled?: boolean;
  ebpf_pwru_enabled?: boolean;
  session_dbsc_bound?: boolean;
  session_dpop_bound?: boolean;
}

export interface BootSlotStateDto {
  active_slot: string;
  fallback_slot: string;
  pending_upgrade: boolean;
  tries_remaining: number;
  active_version: string;
  fallback_version: string;
  state_sha256_hex?: string | null;
}

export interface StatusPayload {
  active_revision: number;
  has_active_config?: boolean;
  pending_commit_id: string | null;
  pending_ttl_sec: number;
  node_id: string;
  username?: string;
  role?: AdminRole;
  session_mtls_bound?: boolean;
  csrf_token?: string;
  ha_state?: "active" | "degraded_active" | "standby" | "fenced_standby";
  slot_state?: BootSlotStateDto | null;
  p2?: P2StatusPayload | null;
}

export interface RevokedCidrEntry {
  cidr: string;
  reason: string;
  expires_at_unix: number | null;
}

export interface RevocationOverlayPayload {
  schema_version?: number;
  security_epoch?: number;
  revoked_subjects?: string[];
  revoked_cert_x5t_s256?: string[];
  revoked_key_ids?: string[];
  revoked_cidrs?: RevokedCidrEntry[];
  revoked_ct_labels?: Array<[number, number]>;
}

export interface ActivePolicyPayload {
  active_revision: number;
  has_active_config: boolean;
  active_config: FirewallConfig | null;
  revocation_overlay: RevocationOverlayPayload;
  revoked_ct_labels_count: number;
  four_eyes_required: boolean;
  session_role: AdminRole;
  session_has_mtls: boolean;
}

export interface ValidationErrorItem {
  code: string;
  path: string;
  message: string;
}

export interface ShadowingWarningItem {
  shadowed_rule_id: string;
  shadowed_by_rule_id: string;
  reason: string;
}

export interface SemanticDiffPayload {
  added_rules: string[];
  removed_rules: string[];
  modified_rules: string[];
  shadowed_in_candidate: ShadowingWarningItem[];
  revoked_ct_labels_count: number;
}

export interface HostInterfaceWarningItem {
  interface: string;
  message: string;
}

export interface ValidationReportPayload {
  valid: boolean;
  parse_error?: string;
  errors: ValidationErrorItem[];
  shadowed_warnings: ShadowingWarningItem[];
  host_warnings?: HostInterfaceWarningItem[];
  diff?: SemanticDiffPayload | null;
  summary?: {
    interfaces: number;
    routes: number;
    zones: number;
    rules: number;
    dnat_rules: number;
    snat_rules: number;
    address_sets: number;
    services: number;
  };
}

export interface DraftSummaryDto {
  draft_id: string;
  name: string;
  author: string;
  base_rev_id: number;
  etag: string;
  action_hash_hex: string;
  updated_at_unix: number;
  frozen_proposal_id: string | null;
}

export interface NamedDraftDto extends DraftSummaryDto {
  config: FirewallConfig;
}

export interface FourEyesProposalDto {
  proposal_id: string;
  draft_id: string;
  proposer: string;
  base_rev_id: number;
  action_hash_hex: string;
  created_at_unix: number;
  expires_at_unix: number;
  confirm_ttl_secs: number;
  approved_by: string | null;
  invalidated_reason: string | null;
}

export interface WanGatewayStatusItem {
  id: string;
  interface: string;
  table_id: number;
  mark_id: number;
  status: string;
  last_rtt_us: number | null;
  last_probe_unix: number;
  consecutive_failures: number;
  consecutive_successes: number;
}

export interface HaBondStatusItem {
  name: string;
  mode: string;
  ad_aggregator_id?: number | null;
  active_slaves: number;
  total_slaves: number;
  healthy: boolean;
}

export interface DhcpLeaseRecordDto {
  ip_address: string;
  hw_address: string;
  hostname: string;
  subnet_id: number;
  valid_lft_sec: number;
  option55_fingerprint: string | null;
}

export interface PwruDropRecordDto {
  tstamp_ns: number;
  location_ptr: number;
  drop_reason: number;
}

export interface SupportBundleManifestEntryDto {
  path: string;
  bytes: number;
  sha256_hex: string;
}

export interface SupportBundleManifestDto {
  format_version: number;
  generated_at_utc: string;
  privacy_anonymized: boolean;
  files: SupportBundleManifestEntryDto[];
}

export interface EvaluationTraceDto {
  verdict: string;
  stage: string;
  matched_rule_id: string | null;
  matched_dnat_id: string | null;
  assigned_ct_label: { rule_uid: number; rule_gen: number } | null;
  ingress_zone: string | null;
  egress_zone: string | null;
  egress_interface: string | null;
  original_src: string;
  original_dst: string;
  translated_src: string;
  translated_dst: string;
  original_dst_port: number | null;
  translated_dst_port: number | null;
  hairpin_snat_applied: boolean;
  clamped_tcp_mss: number | null;
  assigned_wan_mark?: number | null;
  assigned_ips_mark?: number;
  assigned_qos_class?: number | null;
  assigned_ct_zone?: number;
  reason: string;
}

export interface DraftSemanticDiffReportDto {
  draft_id: string;
  base_rev_id: number;
  action_hash_hex: string;
  added_rules: string[];
  removed_rules: string[];
  modified_rules: string[];
  changed_interfaces: string[];
  routing_changed: boolean;
  ips_changed: boolean;
  canary_ok: boolean;
  canary_rule_count: number;
}

export interface EbpfRttSampleDto {
  client_ip: string;
  server_ip: string;
  client_port: number;
  server_port: number;
  rtt_us: number;
}

export interface TiStatusPayload {
  updated_at_unix?: number;
  active_domains?: number;
  active_cidrs?: number;
  active_ja4?: number;
  snapshot_path?: string;
  cidrs_path?: string;
  ja4_path?: string;
}

export interface NftraceFilterDto {
  iif?: string | null;
  src_ip?: string | null;
  dst_ip?: string | null;
  l4_proto?: number | null;
  dst_port?: number | null;
}

export interface RuntimeStatusPayload {
  dataplane_mode?: string;
  dataplane?: {
    wan_gateways?: WanGatewayStatusItem[];
    down_wan_marks?: number[];
    bird_reachable?: boolean;
    bird_protocols?: string[];
    kea_leases?: DhcpLeaseRecordDto[];
    kea6_leases?: DhcpLeaseRecordDto[];
    recent_security_events?: SecurityDecisionEventDto[];
    dai_bindings_v4_count?: number;
    ndp_bindings_v6_count?: number;
    xdp_active_gen?: number | null;
    xdp_attached_ifaces?: number;
    xdp_pass_packets?: number;
    xdp_drop_v4_packets?: number;
    xdp_drop_v6_packets?: number;
    xdp_frag_pass_packets?: number;
    tc_rtt_samples?: EbpfRttSampleDto[];
    ips_nfq_active?: boolean;
    ips_nfq_queues?: number;
    dns_snoop_ips_count?: number;
    nftrace_active?: boolean;
    nftrace_filter?: NftraceFilterDto | null;
  };
  posture_quarantine_count?: number;
  ssf_seen_jtis_count?: number;
  revoked_subjects_count?: number;
  revoked_cidrs_count?: number;
  ti_status?: TiStatusPayload | null;
  ha_status?: {
    node_id?: string;
    state?: string;
    read_only?: boolean;
    peer_reachable?: boolean;
    witness_reachable?: boolean;
    standby_ct_entries?: number;
    links_healthy?: boolean;
    bonds?: HaBondStatusItem[];
    updated_at_unix?: number;
  } | null;
}

export interface AdminUserSummary {
  username: string;
  role: AdminRole;
  enabled: boolean;
  has_webauthn: boolean;
  webauthn_count: number;
  has_client_cert?: boolean;
}

export interface WebAuthnCredentialSummaryDto {
  username: string;
  credential_id_b64: string;
  algorithm: "es256" | "ed_dsa" | "ml_dsa65";
  cose_alg_id: number;
  aaguid_hex: string;
  sign_count: number;
}

export interface WebAuthnCredentialsPayload {
  username: string;
  self_credentials: WebAuthnCredentialSummaryDto[];
  all_credentials?: WebAuthnCredentialSummaryDto[] | null;
}

export interface ClientCaPemPayload {
  ca_cert_pem: string;
  sha256_fingerprint_hex: string;
}

export interface IssuedMtlsCertPayload {
  common_name: string;
  serial_hex: string;
  x5t_s256: string;
  cert_der_b64?: string;
  private_key_pkcs8_der_b64?: string;
  cert_pem?: string;
  private_key_pem?: string;
}

export interface PcapBannerPayload {
  mode: "headers_only" | "full_payload";
  full_payload_active: boolean;
  incident_reason: string | null;
  authorized_by: string | null;
  expires_at_unix: number | null;
  used_bytes: number;
  max_bytes: number;
  packet_count: number;
}

export interface PcapFrameSummary {
  timestamp_sec: number;
  wire_len: number;
  captured_len: number;
  src_ip: string | null;
  dst_ip: string | null;
  l4_proto: number | null;
  src_port: number | null;
  dst_port: number | null;
  sni?: string | null;
}

export interface TopTalkerSample {
  key: string;
  count: number;
}

export interface LiveTelemetryPayload {
  active_revision: number;
  ring_events: number;
  dropped_events_total: number;
  audit_entries: number;
  pcap_packets: number;
  pcap_used_bytes: number;
  revoked_cidrs: number;
  revoked_labels: number;
  mem_total_kb: number;
  mem_available_kb: number;
  psi_cpu_some_avg10_x100: number;
  psi_mem_some_avg10_x100: number;
  flash_write_kb_per_sec?: number;
  per_core_softirq_delta_x10: Array<[number, number]>;
  top_sources: TopTalkerSample[];
}

export type UiTheme = "light" | "dark";

export interface RevisionEntryDto {
  rev_id: number;
  security_epoch: number;
  slot: string;
  author: string;
  reason: string;
  created_at_utc: string;
  is_active: boolean;
  is_golden: boolean;
  is_lkg: boolean;
}

export interface RevisionRingSummaryPayload {
  slot: string;
  active_rev_id: number | null;
  golden_rev_id: number | null;
  lkg_rev_ids: number[];
  security_epoch: number;
  revisions: RevisionEntryDto[];
}

export interface InterfaceRatePointDto {
  timestamp_unix_ms: number;
  rx_bps: number;
  tx_bps: number;
  rx_pps: number;
  tx_pps: number;
}

export interface InterfaceTelemetryDto {
  name: string;
  ifindex?: number | null;
  mac: string;
  operstate: string;
  carrier: boolean | null;
  speed_mbps: number | null;
  duplex?: string | null;
  mtu: number | null;
  is_virtual: boolean;
  rx_bytes: number;
  tx_bytes: number;
  rx_packets: number;
  tx_packets: number;
  rx_errors: number;
  tx_errors: number;
  rx_dropped: number;
  tx_dropped: number;
  rx_bps: number;
  tx_bps: number;
  rx_pps: number;
  tx_pps: number;
  history: InterfaceRatePointDto[];
}

export interface InterfacesTelemetryPayload {
  timestamp_unix_ms: number;
  uptime_secs: number;
  conntrack_count: number;
  conntrack_max: number;
  interfaces: InterfaceTelemetryDto[];
}

export interface HostInterfaceDto {
  name: string;
  ifindex?: number | null;
  mac: string;
  operstate: string;
  carrier: boolean | null;
  speed_mbps: number | null;
  mtu: number | null;
  is_virtual: boolean;
  link_kind?: string;
  driver?: string | null;
  pci_address?: string | null;
  master?: string | null;
  addresses?: string[];
  dynamic_addresses?: string[];
  permanent_addresses?: string[];
  ipv4_gateway?: string | null;
  ipv6_gateway?: string | null;
  rx_bytes: number;
  tx_bytes: number;
}

export interface ProbeResultPayload {
  target_ip: string;
  target_port: number | null;
  reachable: boolean;
  rtt_ms: number;
  detail: string;
}

export interface SelfCheckItemDto {
  name: string;
  passed: boolean;
  detail: string;
}

export interface SelfCheckReportPayload {
  overall_ok: boolean;
  checks: SelfCheckItemDto[];
}

export interface SecurityDecisionEventDto {
  timestamp_utc_ms: number;
  src_ip: string;
  dst_ip: string;
  proto: number;
  src_port: number | null;
  dst_port: number | null;
  community_id: string;
  verdict: string;
  rule_id: string | null;
  reason?: string | null;
  sni?: string | null;
  alpn?: string | null;
  ja4?: string | null;
}

export interface DecisionsQueryPayload {
  total_events: number;
  matched: number;
  events: SecurityDecisionEventDto[];
}

export interface AuditEntryDto {
  seq: number;
  boot_epoch: number;
  timestamp_utc_ms: number;
  dropped_count: number;
  event_kind: string;
  actor: string;
  payload: unknown;
  crc32c: number;
  entry_hash_prefix: string;
}

export interface AuditTrailPayload {
  total_appended: number;
  historical_loaded?: number;
  crc32c_valid: boolean;
  anchor: {
    boot_epoch: number;
    start_seq: number;
  };
  entries: AuditEntryDto[];
}

export interface WebAuthnAssertionPayload {
  username: string;
  credential_id_b64: string;
  authenticator_data_b64: string;
  client_data_json_b64: string;
  signature_b64: string;
}

export interface EcPublicJwk {
  crv: string;
  kty: string;
  x: string;
  y: string;
}

export interface ConntrackSessionDto {
  ct_id: number | null;
  family: "ipv4" | "ipv6";
  l4_proto: number | null;
  proto_name: string;
  src_ip: string | null;
  dst_ip: string | null;
  src_port: number | null;
  dst_port: number | null;
  reply_src_ip: string | null;
  reply_dst_ip: string | null;
  tcp_state: number | null;
  tcp_state_name: string | null;
  mark: number | null;
  zone_id: number | null;
  rule_uid: number | null;
  rule_gen: number | null;
  timeout_secs: number | null;
  status: number | null;
  orig_packets: number;
  orig_bytes: number;
  reply_packets: number;
  reply_bytes: number;
}

export interface ConntrackQueryPayload {
  total_matched: number;
  returned: number;
  limit: number;
  sessions: ConntrackSessionDto[];
}

export interface ConntrackFilterState {
  srcCidr: string;
  dstCidr: string;
  proto: string;
  srcPort: string;
  dstPort: string;
  mark: string;
  limit: number;
}

export interface UkiArtifactDto {
  filename: string;
  size_bytes: number;
}

export interface BootSlotsStatusPayload {
  slot_state: BootSlotStateDto;
  installed_uki_files: string[];
  installed_uki_artifacts: UkiArtifactDto[];
  current_security_epoch: number;
}

export interface DrBackupIfacePreviewDto {
  name: string;
  kind: InterfaceKind;
  zone: string | null;
  pci_or_mac_match: string | null;
  addresses: string[];
}

export interface DrNicRemapSpecDto {
  rename_interfaces: Record<string, string>;
  pci_or_mac_overrides: Record<string, string | null>;
  override_node_id: string | null;
}

export interface RestoreBundleHeaderDto {
  cluster_id: string;
  node_id: string;
  security_epoch: number;
  backup_generation: number;
  schema_version: number;
  created_at_utc: string;
}

export interface DrBackupVerifyReportPayload {
  header: RestoreBundleHeaderDto;
  bundle_sha256_hex: string;
  has_encrypted_secrets: boolean;
  requires_nic_remap: boolean;
  backup_interfaces: DrBackupIfacePreviewDto[];
  diff_report: DraftSemanticDiffReportDto;
}

export interface NftraceEventDto {
  trace_id: number;
  table: string;
  chain: string;
  rule_handle: number | null;
  trace_type: number;
  iif_index: number | null;
  oif_index: number | null;
  l3_l4_header_only: number[];
}

export interface NftraceStatusPayload {
  active: boolean;
  filter: NftraceFilterDto | null;
  events: NftraceEventDto[];
}

export interface WgPeerRuntimeDto {
  public_key_b64: string;
  has_preshared_key: boolean;
  endpoint: string | null;
  persistent_keepalive_sec: number;
  last_handshake_unix: number | null;
  rx_bytes: number;
  tx_bytes: number;
  allowed_ips: string[];
}

export interface WgDeviceRuntimeDto {
  ifname: string;
  ifindex: number | null;
  public_key_b64: string | null;
  listen_port: number;
  fwmark: number;
  peers: WgPeerRuntimeDto[];
}

export interface IpsecChildSaRuntimeDto {
  name: string;
  state: string;
  mode: string;
  bytes_in: number;
  bytes_out: number;
  packets_in: number;
  packets_out: number;
  local_ts: string[];
  remote_ts: string[];
}

export interface IpsecSaRuntimeDto {
  name: string;
  unique_id: string;
  state: string;
  local_host: string;
  remote_host: string;
  initiator_spi: string;
  responder_spi: string;
  established_sec: number;
  children: IpsecChildSaRuntimeDto[];
}

export interface VpnRuntimePayload {
  wireguard: WgDeviceRuntimeDto[];
  ipsec_sas: IpsecSaRuntimeDto[];
  vici_reachable: boolean;
}

export interface WgGeneratedMaterialPayload {
  secret_ref?: string | null;
  server_public_key_b64?: string | null;
  client_private_key_b64?: string | null;
  client_public_key_b64?: string | null;
  preshared_key_b64?: string | null;
}

export interface SecretMetadataDto {
  name: string;
  size_bytes: number;
  modified_unix: number;
}

export interface RuleHitCounterDto {
  table: string;
  chain: string;
  handle: number;
  comment: string;
  kind: "acl" | "nat" | "pbr" | "other";
  rule_id: string;
  packets: number;
  bytes: number;
}

export interface RuleCountersResponseDto {
  counters: RuleHitCounterDto[];
  unused_acl_rule_ids: string[];
}

export interface NeighborEntryDto {
  table: "arp" | "ndp" | "fdb";
  family: string;
  interface: string;
  ifindex: number;
  ip: string | null;
  mac: string | null;
  state: string;
  vlan: number | null;
  is_router: boolean;
  is_permanent: boolean;
}

export interface TracerouteHopDto {
  ttl: number;
  responder_ip: string | null;
  probes_sent: number;
  probes_received: number;
  loss_percent: number;
  min_rtt_ms: number | null;
  avg_rtt_ms: number | null;
  max_rtt_ms: number | null;
  reached_target: boolean;
}

export interface TracerouteReportDto {
  target: string;
  resolved_ip: string;
  mode: string;
  max_hops: number;
  probes_per_hop: number;
  reached: boolean;
  hops: TracerouteHopDto[];
}

export interface DnsLookingGlassRrDto {
  name: string;
  type: string;
  rtype: number;
  ttl: number;
  data: string;
}

export interface DnsLookingGlassDto {
  qname: string;
  qtype: string;
  mode: string;
  server: string;
  latency_ms: number;
  truncated_tcp_fallback: boolean;
  rcode: number;
  rcode_name: string;
  flags: {
    aa: boolean;
    tc: boolean;
    rd: boolean;
    ra: boolean;
    ad: boolean;
    cd: boolean;
    do_dnssec_ok: boolean;
  };
  dnssec_status: string;
  ede: { code: number; text: string } | null;
  answers: DnsLookingGlassRrDto[];
  authorities: DnsLookingGlassRrDto[];
  additionals: DnsLookingGlassRrDto[];
  recursor_stats?: {
    total_queries_sent: number;
    dnssec_validated: boolean;
    blocked_by_rpz_ns: boolean;
    rejected_out_of_bailiwick_glue: number;
  } | null;
}

export interface KernelRouteEntryDto {
  family: string;
  table: number;
  destination: string;
  gateway: string | null;
  interface: string | null;
  oif_index: number | null;
  priority: number | null;
  protocol: string;
  scope: string;
  route_type: string;
}

export interface KernelRpdbRuleDto {
  family: string;
  priority: number;
  table: number;
  fwmark: number | null;
  fwmask: number | null;
  iif: string | null;
  oif: string | null;
  src: string | null;
  dst: string | null;
  action: string;
}

export interface KernelRoutingSnapshotDto {
  routes: KernelRouteEntryDto[];
  rpdb_rules: KernelRpdbRuleDto[];
}

export interface BirdLookingGlassDto {
  available: boolean;
  command: string;
  code: number;
  lines: string[];
  detail: string;
}

export type NavSectionId =
  | "dashboard"
  | "network"
  | "objects"
  | "policy"
  | "routing"
  | "security"
  | "vpn_ha"
  | "monitor"
  | "diag"
  | "system";
