import type {
  BridgePortSecurityConfig,
  ClusterSharedConfig,
  FirewallConfig,
  HostInterfaceDto,
  InterfaceConfig,
  RuleConfig,
} from "./types.js";

export function makeDefaultInterface(name: string): InterfaceConfig {
  return {
    name,
    kind: "physical",
    parent: null,
    vlan_id: null,
    vrf_table_id: null,
    zone: null,
    untagged_trunk: false,
    mtu: 1500,
    pci_or_mac_match: null,
    node_addresses: [],
    floating_vips: [],
    dhcp4_client: false,
    wan_slaac: false,
    ipv6_ra_server: false,
    master_vrf: null,
    master_bridge: null,
    bond: null,
    wireguard: null,
    xfrm_if_id: null,
    erspan: null,
    proxy_neighbors: [],
  };
}

export function makeDefaultRule(id: string): RuleConfig {
  return {
    id,
    enabled: true,
    uid: null,
    chain: "forward",
    family: "ipv4",
    ingress_zone: "lan",
    ingress_interface: null,
    egress_zone: "wan",
    egress_interface: null,
    nat_mode: "routed",
    dnat_ref: null,
    source: "any",
    destination: "any",
    destination_ipv6_suffix: null,
    prefix_from_interface: null,
    service_ref: null,
    protocol: "tcp",
    destination_ports: [{ start: 443, end: 443 }],
    syn_protection: {
      mode: "conntrack_quota",
      per_src_syn_rate: null,
      max_concurrent_conns: null,
    },
    action: "allow",
    ips_profile: null,
    schedule_ref: null,
    revoke_mode: "immediate",
    log_enabled: true,
  };
}

export function makeDefaultBridgePort(name: string): BridgePortSecurityConfig {
  return {
    name,
    role: "access",
    mac_limit: 8,
    unknown_unicast_flood: false,
    mcast_flood: false,
    bcast_flood: true,
    mcast_router: "never",
    fast_leave: false,
    bpdu_guard: true,
    root_guard: false,
    loop_guard: false,
    port_isolation: false,
    dai: true,
    dhcp_snooping: true,
    ra_guard: true,
    ndp_inspection: true,
    trusted_dhcp: false,
    trusted_ra: false,
    learning_locked: false,
    pvid: 1,
    allowed_vlans: [],
  };
}

function makeEmptyClusterShared(clusterId: string): ClusterSharedConfig {
  return {
    cluster_id: clusterId,
    default_action: "deny",
    zones: [],
    objects: {
      addresses: [],
      services: [],
      domains: [],
      urls: [],
      identities: [],
      schedules: [],
    },
    groups: [],
    routed_nat_pools: [],
    nat: {
      dnat: [],
      one_to_one: [],
      snat: [],
    },
    rules: [],
    management_auth: {
      listen_vrf: "in-band",
      dual_port_during_commit_confirm: true,
      zero_password_after_oobe: false,
      web_portal: {
        enabled: true,
        port: 8443,
        allowed_cidrs: [
          "127.0.0.0/8",
          "::1/128",
          "10.0.0.0/8",
          "172.16.0.0/12",
          "192.168.0.0/16",
        ],
        auth_profile: "standard_mfa_restricted_ip",
        expected_origins: [],
        allowed_aaguids: [],
        trusted_attestation_roots: [],
      },
      ssh: {
        mode: "break_glass_only",
        port: 22,
        allowed_cidrs: ["127.0.0.0/8", "10.0.0.0/8", "192.168.0.0/16"],
        per_source_penalties: true,
        allow_classic_ed25519_pubkey: false,
      },
      users: [],
      dbsc_p2_mode: "disabled",
      dpop_p2_mode: "disabled",
      ctap23_mldsa65_enabled: false,
    },
    web_gui: {
      enabled: true,
      air_gapped_zero_external_requests: true,
      commit_confirm_default_ttl_sec: 180,
    },
    backup: {
      pqc_recipients_only: true,
      recipient_public_keys: [],
    },
    sysctl_tuning: {
      nf_conntrack_max_override: null,
      tcp_timeout_established_sec: 3600,
      tcp_timeout_syn_recv_sec: 20,
      udp_timeout_sec: 30,
      tcp_timeout_fin_wait_sec: null,
      udp_timeout_stream_sec: null,
      icmp_timeout_sec: null,
    },
    routing: {
      gateways: [],
      gateway_groups: [],
      pbr_rules: [],
    },
    dynamic_routing: null,
    qos: { interfaces: [] },
    mirroring: { destinations: [], sessions: [] },
    l2_storm_control: { interfaces: [] },
    flowtable: {
      enabled: false,
      offload_after_packets: 12,
      offload_after_bytes: 12288,
      hw_offload: false,
      devices: [],
    },
    ips: {
      enabled: false,
      disable_gro_lro: true,
      symmetric_rss_toeplitz: true,
      l7_guard_nfq_range: [0, 3],
      suricata_nfq_range: [4, 7],
      handshake_reassembly_max_bytes: 12288,
      handshake_max_packets: 12,
      min_transit_ttl: 4,
      block_smb_over_quic_wan: true,
      suricata_fileinfo_sha256_inline: false,
      never_bypass_ports: [389, 636, 445, 135, 88, 3268, 3269, 3389, 5985, 5986],
      never_bypass_alpn: ["smb", "ldap", "msrpc"],
      profiles: [],
    },
    ti_and_dns: {
      never_block_allowlist: ["127.0.0.0/8", "10.0.0.0/8"],
      never_block_domains: [],
      mmdb_path: null,
      blocked_countries: [],
      max_total_cidr_elements: 250000,
      max_https_redirects: 3,
      feeds: [],
      dns_proxy: {
        enabled: false,
        unbound_upstream: "127.0.0.1:5353",
        dot_port: 853,
        profiles: [],
        recursor_engine: "unbound_loopback",
        rust_recursor: {
          qname_minimisation: true,
          use_0x20: true,
          dnssec_validate: true,
          max_delegation_depth: 16,
          max_ns_queries_per_level: 4,
          root_hints: [],
          trust_anchors_ds: [],
          rpz_ns_blocklist: [],
        },
      },
    },
    telemetry: {
      enabled: false,
      first_packets_tap_limit: 12,
      first_bytes_tap_limit: 12288,
      local_ram_topk_max_mb: 48,
      push_export: {
        enabled: false,
        vrf: "vrf-telemetry",
        endpoint: "",
        batch_interval_sec: 5,
        connection_rotate_sec: 900,
        response_header_max_bytes: 1024,
      },
    },
    xdr_posture: {
      enabled: false,
      pull_vrf: "vrf-mgmt",
      feed_url: "",
      ed25519_pubkey_b64: "",
      mldsa65_pubkey_b64: "",
      ssf_stream_id_node_a: "",
      ssf_stream_id_node_b: "",
      ssf_poll_url: "",
      ssf_issuer: "",
      ssf_audience: "",
      poll_interval_sec: 10,
      max_age_sec: 60,
      blast_radius_max_quarantine_percent: 5,
      on_stale_new_sessions: "restricted",
      remediation_allowlist: [],
    },
    ha: {
      enabled: false,
      sync_group: "main-cluster",
      sync_interface: "",
      peer_sync_ip: null,
      sync_port: 51990,
      witness_endpoint: null,
      preempt: false,
      heartbeat_interval_ms: 150,
      failover_timeout_ms: 600,
      max_sync_frame_bytes: 1360,
    },
    ipsec: {
      enabled: false,
      tunnels: [],
    },
    ntp: {
      enabled: false,
      vrf: "vrf-mgmt",
      servers: [],
    },
    dhcp_relay: {
      enabled: false,
      downstream_interfaces: [],
      upstream_servers: [],
      insert_option82: false,
      circuit_id_prefix: "",
    },
    dhcp_server: {
      enabled: false,
      authoritative: true,
      max_packets_per_client_per_sec: 15,
      max_leases_per_subnet: 4096,
      subnets4: [],
      subnets6: [],
    },
    bridge_profiles: [],
    tenant_vrfs: [],
    inter_vrf_leaks: [],
    flowspec_rx_rules: [],
    ebpf: {
      xdp_enabled: false,
      xdp_interfaces: [],
      xdp_syn_cookie: false,
      tc_rtt_telemetry_enabled: false,
      tc_rtt_interfaces: [],
      pwru_tracer_enabled: false,
      pwru_max_ttl_sec: 30,
    },
  };
}

/** Preset 1: Clean Branch Gateway (LAN + WAN + DMZ + SNAT + basic ACLs) */
export function createStarterBranchConfig(): FirewallConfig {
  const cs = makeEmptyClusterShared("branch-cluster");
  cs.zones = [
    { name: "wan", role: "external", default_intra_zone_deny: true, bogons_filter: "strict" },
    { name: "lan", role: "internal", default_intra_zone_deny: true, bogons_filter: "none" },
    { name: "dmz", role: "dmz", default_intra_zone_deny: true, bogons_filter: "none" },
  ];
  cs.objects.addresses = [
    {
      id: "lan_net",
      cidrs: ["10.0.10.0/24"],
      ranges: [],
      dynamic_empty_ok: false,
      tags: ["env:corp", "zone:lan"],
    },
    {
      id: "dmz_servers",
      cidrs: ["10.0.20.0/24"],
      ranges: [],
      dynamic_empty_ok: false,
      tags: ["env:corp", "zone:dmz"],
    },
  ];
  cs.objects.services = [
    { id: "svc_https", protocol: "tcp", dst_ports: [{ start: 443, end: 443 }], src_ports: [], icmp_types: [] },
    { id: "svc_http", protocol: "tcp", dst_ports: [{ start: 80, end: 80 }], src_ports: [], icmp_types: [] },
    { id: "svc_dns_udp", protocol: "udp", dst_ports: [{ start: 53, end: 53 }], src_ports: [], icmp_types: [] },
    { id: "svc_ntp", protocol: "udp", dst_ports: [{ start: 123, end: 123 }], src_ports: [], icmp_types: [] },
  ];
  cs.nat.snat = [
    {
      id: "snat_lan_to_wan",
      enabled: true,
      ingress_zones: ["lan", "dmz"],
      egress_zone: "wan",
      egress_interface: "wan0",
      family: "ipv4",
      mode: "interface_ip",
      static_source: null,
    },
  ];
  cs.rules = [
    {
      ...makeDefaultRule("allow_lan_https"),
      source: { object_ref: "lan_net" },
      destination: "any",
      service_ref: "svc_https",
      protocol: null,
      destination_ports: [],
    },
    {
      ...makeDefaultRule("allow_lan_http"),
      source: { object_ref: "lan_net" },
      destination: "any",
      service_ref: "svc_http",
      protocol: null,
      destination_ports: [],
    },
    {
      ...makeDefaultRule("allow_lan_dns"),
      source: { object_ref: "lan_net" },
      destination: "any",
      service_ref: "svc_dns_udp",
      protocol: null,
      destination_ports: [],
    },
  ];

  const wan0 = makeDefaultInterface("wan0");
  wan0.zone = "wan";
  wan0.node_addresses = ["198.51.100.2/24"];

  const lan0 = makeDefaultInterface("lan0");
  lan0.zone = "lan";
  lan0.node_addresses = ["10.0.10.1/24"];

  const dmz0 = makeDefaultInterface("dmz0");
  dmz0.zone = "dmz";
  dmz0.node_addresses = ["10.0.20.1/24"];

  return {
    version: 1,
    profile: "branch",
    node_local: {
      node_id: "gw-branch-01",
      hostname: "gw-branch-01.corp.internal",
      ha_enabled: false,
      interfaces: [wan0, lan0, dmz0],
      static_routes: [
        {
          destination: "0.0.0.0/0",
          gateway: "198.51.100.1",
          interface: "wan0",
          table_id: null,
          metric: 100,
        },
      ],
    },
    cluster_shared: cs,
  };
}

/** Preset 2: Enterprise Perimeter P1 (Multi-WAN + L7 IPS + TI/DNS + QoS CAKE) */
export function createEnterprisePerimeterPreset(): FirewallConfig {
  const cfg = createStarterBranchConfig();
  cfg.profile = "enterprise";
  cfg.node_local.node_id = "gw-ent-01";
  cfg.node_local.hostname = "gw-ent-01.corp.internal";
  cfg.cluster_shared.cluster_id = "ent-perimeter";

  const wan1 = makeDefaultInterface("wan1");
  wan1.zone = "wan";
  wan1.node_addresses = ["203.0.113.2/24"];
  cfg.node_local.interfaces.push(wan1);

  // Allow outbound SNAT to apply across both wan0 and wan1 during Multi-WAN failover
  if (cfg.cluster_shared.nat.snat.length > 0) {
    cfg.cluster_shared.nat.snat[0].egress_interface = null;
  }

  cfg.cluster_shared.routing = {
    gateways: [
      {
        id: "gw_isp1",
        interface: "wan0",
        family: "ipv4",
        nexthop: "198.51.100.1",
        table_id: 100,
        mark_id: 1,
        health_check: {
          targets: ["1.1.1.1", "8.8.8.8"],
          method: "icmp_and_tcp",
          interval_ms: 1000,
          down_threshold: 3,
          up_threshold: 5,
          flush_states_on_down: "all",
          flush_states_on_recover: "udp",
        },
      },
      {
        id: "gw_isp2",
        interface: "wan1",
        family: "ipv4",
        nexthop: "203.0.113.1",
        table_id: 101,
        mark_id: 2,
        health_check: {
          targets: ["9.9.9.9", "1.0.0.1"],
          method: "icmp_and_tcp",
          interval_ms: 1000,
          down_threshold: 3,
          up_threshold: 5,
          flush_states_on_down: "all",
          flush_states_on_recover: "none",
        },
      },
    ],
    gateway_groups: [
      {
        id: "wan_failover",
        mode: "failover",
        failback: "auto",
        sticky: "src_dst",
        members: [
          { gateway: "gw_isp1", tier: 1, weight: 100 },
          { gateway: "gw_isp2", tier: 2, weight: 50 },
        ],
        on_all_down: "blackhole",
        allow_cross_zone_failover: false,
      },
    ],
    pbr_rules: [
      {
        id: "pbr_lan_wan",
        enabled: true,
        family: "ipv4",
        ingress_zone: "lan",
        source_cidr: "10.0.10.0/24",
        destination_cidr: null,
        protocol: null,
        destination_ports: [],
        bypass_local_routes: true,
        target_group: "wan_failover",
        qos_class_id: 1,
      },
    ],
  };

  cfg.cluster_shared.qos = {
    interfaces: [
      {
        interface: "wan0",
        profile: "fair_aqm",
        egress_kbps: 500000,
        ingress_kbps: 500000,
        overhead_bytes: 18,
        vrf_ct_zone: 0,
        sla_classes: [],
      },
      {
        interface: "wan1",
        profile: "fair_aqm",
        egress_kbps: 250000,
        ingress_kbps: 250000,
        overhead_bytes: 18,
        vrf_ct_zone: 0,
        sla_classes: [],
      },
    ],
  };

  cfg.cluster_shared.ips.enabled = true;
  cfg.cluster_shared.ips.profiles = [
    {
      id: "l7_strict",
      engine: "l7_guard",
      fail_mode: "closed",
      enforce_protocol_on_port: true,
      block_tls_ech: false,
      force_no_fastpath: false,
      blocked_domain_objects: [],
      allowed_domain_objects: [],
      blocked_url_objects: [],
      allowed_url_objects: [],
    },
  ];
  if (cfg.cluster_shared.rules.length > 0) {
    cfg.cluster_shared.rules[0].ips_profile = "l7_strict";
  }

  // Keep external TI feeds empty by default to respect air-gapped deployments;
  // administrators can attach internal or vetted HTTPS feeds under Security -> Threat Intel.
  cfg.cluster_shared.ti_and_dns.feeds = [];
  cfg.cluster_shared.ti_and_dns.dns_proxy.enabled = true;
  cfg.cluster_shared.ti_and_dns.dns_proxy.profiles = [
    {
      id: "corp_dns_policy",
      source_cidrs: ["10.0.10.0/24"],
      block_categories: ["malware", "phishing", "c2"],
      blocked_answer_cidrs: [],
      strip_ech_svcb: false,
      enable_dns_snoop_ip: true,
      blocked_domain_objects: [],
      allowed_domain_objects: [],
      blocked_url_objects: [],
    },
  ];
  return cfg;
}

/** Preset 3: Datacenter P2 (VLAN Bridge/SVI + DAI + Safe-Rust DNSSEC + eBPF XDP) */
export function createDatacenterP2Preset(): FirewallConfig {
  const cfg = createStarterBranchConfig();
  cfg.profile = "datacenter10g";
  cfg.node_local.node_id = "gw-dc10g-01";
  cfg.node_local.hostname = "gw-dc10g-01.dc.internal";
  cfg.cluster_shared.cluster_id = "dc-core-p2";

  const wan0 = makeDefaultInterface("wan0");
  wan0.zone = "wan";
  wan0.node_addresses = ["198.51.100.2/24"];

  const br0 = makeDefaultInterface("br0");
  br0.kind = "bridge";

  const eth1 = makeDefaultInterface("eth1");
  eth1.master_bridge = "br0";

  const eth2 = makeDefaultInterface("eth2");
  eth2.master_bridge = "br0";

  const br0Svi10 = makeDefaultInterface("br0.10");
  br0Svi10.kind = "bridge_svi";
  br0Svi10.parent = "br0";
  br0Svi10.vlan_id = 10;
  br0Svi10.zone = "lan";
  br0Svi10.node_addresses = ["10.0.10.1/24"];

  cfg.node_local.interfaces = [wan0, br0, eth1, eth2, br0Svi10];

  // Clean up DMZ zone/objects from starter branch template since dmz0 is not present here
  cfg.cluster_shared.zones = cfg.cluster_shared.zones.filter((z) => z.name !== "dmz");
  cfg.cluster_shared.objects.addresses = cfg.cluster_shared.objects.addresses.filter(
    (a) => a.id !== "dmz_servers",
  );
  for (const s of cfg.cluster_shared.nat.snat) {
    s.ingress_zones = s.ingress_zones.filter((z) => z !== "dmz");
  }

  const uplinkPort = makeDefaultBridgePort("eth1");
  uplinkPort.role = "uplink";
  uplinkPort.bpdu_guard = false;
  uplinkPort.trusted_dhcp = true;
  uplinkPort.trusted_ra = true;
  uplinkPort.mcast_router = "auto";
  uplinkPort.pvid = 10;
  uplinkPort.allowed_vlans = [10];

  const accessPort = makeDefaultBridgePort("eth2");
  accessPort.role = "access";
  accessPort.pvid = 10;
  accessPort.allowed_vlans = [10];

  cfg.cluster_shared.bridge_profiles = [
    {
      bridge: "br0",
      fdb_max_learned: 2048,
      mac_move_alert_threshold_per_sec: 20,
      multicast_snooping: true,
      mcast_max_groups: 256,
      igmp_version: 3,
      mld_version: 2,
      drop_ipv6_fragments_in_bridge: true,
      transparent_mode: false,
      stp: { enabled: true, mode: "rstp", tcn_rate_limit_pps: 5 },
      ports: [uplinkPort, accessPort],
      static_bindings: [],
    },
  ];

  cfg.cluster_shared.ti_and_dns.dns_proxy.enabled = true;
  cfg.cluster_shared.ti_and_dns.dns_proxy.recursor_engine = "hickory_recursor";
  cfg.cluster_shared.ti_and_dns.dns_proxy.rust_recursor.root_hints = [
    "198.41.0.4:53",
    "199.9.14.201:53",
  ];
  cfg.cluster_shared.ti_and_dns.dns_proxy.rust_recursor.trust_anchors_ds = [
    {
      zone: ".",
      key_tag: 20326,
      algorithm: 8,
      digest_type: 2,
      digest_hex: "e06d44b80b8f1d39a95c0b0d7c65d08458e880409bbc683457104237c7f8ec8d",
    },
  ];
  cfg.cluster_shared.ti_and_dns.dns_proxy.profiles = [
    {
      id: "dc_lan_dns",
      source_cidrs: ["10.0.10.0/24"],
      block_categories: ["malware", "phishing", "c2"],
      blocked_answer_cidrs: [],
      strip_ech_svcb: false,
      enable_dns_snoop_ip: true,
      blocked_domain_objects: [],
      allowed_domain_objects: [],
      blocked_url_objects: [],
    },
  ];

  cfg.cluster_shared.ebpf = {
    xdp_enabled: true,
    xdp_interfaces: ["wan0"],
    xdp_syn_cookie: true,
    tc_rtt_telemetry_enabled: true,
    tc_rtt_interfaces: ["wan0"],
    pwru_tracer_enabled: true,
    pwru_max_ttl_sec: 30,
  };
  return cfg;
}

export function cloneConfig(cfg: FirewallConfig): FirewallConfig {
  return JSON.parse(JSON.stringify(cfg)) as FirewallConfig;
}

export function normalizeConfig(raw: Partial<FirewallConfig>): FirewallConfig {
  const base = createStarterBranchConfig();
  const emptyCs = makeEmptyClusterShared(raw.cluster_shared?.cluster_id ?? "main-cluster");
  const csIn = raw.cluster_shared ?? ({} as Partial<ClusterSharedConfig>);
  const nlIn = raw.node_local ?? base.node_local;
  const drIn = csIn.dynamic_routing;
  const normalizedDynamicRouting = drIn
    ? {
        router_id: drIn.router_id ?? "10.0.10.1",
        ecmp_l4_hash: drIn.ecmp_l4_hash ?? true,
        bfd_profiles: drIn.bfd_profiles ?? [],
        rpki: {
          enabled: drIn.rpki?.enabled ?? false,
          rov_strict: drIn.rpki?.rov_strict ?? true,
          stale_ttl_sec: drIn.rpki?.stale_ttl_sec ?? 3600,
          validators: drIn.rpki?.validators ?? [],
        },
        prefix_lists: drIn.prefix_lists ?? [],
        bgp: {
          enabled: drIn.bgp?.enabled ?? false,
          local_as: drIn.bgp?.local_as ?? 65000,
          ebgp_requires_policy: drIn.bgp?.ebgp_requires_policy ?? true,
          graceful_restart: drIn.bgp?.graceful_restart ?? true,
          graceful_shutdown_drain_sec: drIn.bgp?.graceful_shutdown_drain_sec ?? 15,
          ha_standby_mode: drIn.bgp?.ha_standby_mode ?? "degraded_announce",
          neighbors: (drIn.bgp?.neighbors ?? []).map((n) => ({
            ...n,
            enabled: n.enabled ?? true,
          })),
          rtbh_prefixes: drIn.bgp?.rtbh_prefixes ?? [],
        },
        ospf: {
          enabled: drIn.ospf?.enabled ?? false,
          stub_by_default: drIn.ospf?.stub_by_default ?? true,
          ha_standby_stub_router: drIn.ospf?.ha_standby_stub_router ?? true,
          areas: drIn.ospf?.areas ?? [],
        },
        allowed_tenant_vrfs: drIn.allowed_tenant_vrfs ?? [],
      }
    : null;

  const normalizedRules = (csIn.rules ?? []).map((r) => {
    const def = makeDefaultRule(r.id);
    return {
      ...def,
      ...r,
      enabled: r.enabled ?? true,
      destination_ports: r.destination_ports ?? [],
      syn_protection: {
        ...def.syn_protection,
        ...(r.syn_protection ?? {}),
      },
    };
  });

  const normalizedBridges = (csIn.bridge_profiles ?? []).map((bp) => ({
    ...bp,
    stp: {
      enabled: bp.stp?.enabled ?? true,
      mode: bp.stp?.mode ?? "rstp",
      tcn_rate_limit_pps: bp.stp?.tcn_rate_limit_pps ?? 5,
    },
    ports: (bp.ports ?? []).map((p) => ({
      ...makeDefaultBridgePort(p.name),
      ...p,
    })),
    static_bindings: bp.static_bindings ?? [],
  }));

  const normalizedDnat = (csIn.nat?.dnat ?? []).map((d) => ({
    ...d,
    enabled: d.enabled ?? true,
    hairpin: {
      zones: d.hairpin?.zones ?? [],
      cross_vlan_snat: d.hairpin?.cross_vlan_snat ?? "preserve_client_ip",
    },
  }));

  const normalizedOneToOne = (csIn.nat?.one_to_one ?? []).map((b) => ({
    ...b,
    enabled: b.enabled ?? true,
    hairpin: {
      zones: b.hairpin?.zones ?? [],
      cross_vlan_snat: b.hairpin?.cross_vlan_snat ?? "preserve_client_ip",
    },
  }));

  const normalizedSnat = (csIn.nat?.snat ?? []).map((s) => ({
    ...s,
    enabled: s.enabled ?? true,
  }));

  const normalizedPbr = (csIn.routing?.pbr_rules ?? []).map((p) => ({
    ...p,
    enabled: p.enabled ?? true,
  }));

  return {
    version: raw.version ?? 1,
    profile: raw.profile ?? "branch",
    node_local: {
      node_id: nlIn.node_id ?? "gw-01",
      hostname: nlIn.hostname ?? "gw-01.corp.internal",
      ha_enabled: nlIn.ha_enabled ?? false,
      interfaces: (nlIn.interfaces ?? []).map((iface) => ({
        ...makeDefaultInterface(iface.name),
        ...iface,
      })),
      static_routes: nlIn.static_routes ?? [],
    },
    cluster_shared: {
      ...emptyCs,
      ...csIn,
      rules: normalizedRules,
      bridge_profiles: normalizedBridges,
      dynamic_routing: normalizedDynamicRouting,
      objects: {
        ...emptyCs.objects,
        ...(csIn.objects ?? {}),
        schedules: (csIn.objects?.schedules ?? []).map((s) => ({
          ...s,
          days_of_week: s.days_of_week ?? [],
          start_time: s.start_time ?? null,
          end_time: s.end_time ?? null,
          utc_offset_minutes: s.utc_offset_minutes ?? 0,
          timezone_label: s.timezone_label ?? null,
        })),
      },
      nat: {
        ...emptyCs.nat,
        ...(csIn.nat ?? {}),
        dnat: normalizedDnat,
        snat: normalizedSnat,
        one_to_one: normalizedOneToOne,
      },
      management_auth: {
        ...emptyCs.management_auth,
        ...(csIn.management_auth ?? {}),
        web_portal: {
          ...emptyCs.management_auth.web_portal,
          ...(csIn.management_auth?.web_portal ?? {}),
        },
        ssh: {
          ...emptyCs.management_auth.ssh,
          ...(csIn.management_auth?.ssh ?? {}),
        },
      },
      web_gui: { ...emptyCs.web_gui, ...(csIn.web_gui ?? {}) },
      backup: { ...emptyCs.backup, ...(csIn.backup ?? {}) },
      sysctl_tuning: { ...emptyCs.sysctl_tuning, ...(csIn.sysctl_tuning ?? {}) },
      routing: {
        ...emptyCs.routing,
        ...(csIn.routing ?? {}),
        pbr_rules: normalizedPbr,
      },
      qos: { ...emptyCs.qos, ...(csIn.qos ?? {}) },
      mirroring: { ...emptyCs.mirroring, ...(csIn.mirroring ?? {}) },
      l2_storm_control: { ...emptyCs.l2_storm_control, ...(csIn.l2_storm_control ?? {}) },
      flowtable: { ...emptyCs.flowtable, ...(csIn.flowtable ?? {}) },
      ips: {
        ...emptyCs.ips,
        ...(csIn.ips ?? {}),
        profiles: (csIn.ips?.profiles ?? []).map((p) => ({
          ...p,
          blocked_domain_objects: p.blocked_domain_objects ?? [],
          allowed_domain_objects: p.allowed_domain_objects ?? [],
          blocked_url_objects: p.blocked_url_objects ?? [],
          allowed_url_objects: p.allowed_url_objects ?? [],
        })),
      },
      ti_and_dns: {
        ...emptyCs.ti_and_dns,
        ...(csIn.ti_and_dns ?? {}),
        dns_proxy: {
          ...emptyCs.ti_and_dns.dns_proxy,
          ...(csIn.ti_and_dns?.dns_proxy ?? {}),
          profiles: (csIn.ti_and_dns?.dns_proxy?.profiles ?? []).map((p) => ({
            ...p,
            blocked_domain_objects: p.blocked_domain_objects ?? [],
            allowed_domain_objects: p.allowed_domain_objects ?? [],
            blocked_url_objects: p.blocked_url_objects ?? [],
          })),
          rust_recursor: {
            ...emptyCs.ti_and_dns.dns_proxy.rust_recursor,
            ...(csIn.ti_and_dns?.dns_proxy?.rust_recursor ?? {}),
          },
        },
      },
      telemetry: {
        ...emptyCs.telemetry,
        ...(csIn.telemetry ?? {}),
        push_export: {
          ...emptyCs.telemetry.push_export,
          ...(csIn.telemetry?.push_export ?? {}),
        },
      },
      xdr_posture: { ...emptyCs.xdr_posture, ...(csIn.xdr_posture ?? {}) },
      ha: { ...emptyCs.ha, ...(csIn.ha ?? {}) },
      ipsec: { ...emptyCs.ipsec, ...(csIn.ipsec ?? {}) },
      ntp: { ...emptyCs.ntp, ...(csIn.ntp ?? {}) },
      dhcp_relay: { ...emptyCs.dhcp_relay, ...(csIn.dhcp_relay ?? {}) },
      dhcp_server: {
        ...emptyCs.dhcp_server,
        ...(csIn.dhcp_server ?? {}),
        subnets4: (csIn.dhcp_server?.subnets4 ?? []).map((s) => ({
          ...s,
          dns_servers: s.dns_servers ?? [],
          reservations: s.reservations ?? [],
        })),
        subnets6: (csIn.dhcp_server?.subnets6 ?? []).map((s) => ({
          ...s,
          dns_servers: s.dns_servers ?? [],
          reservations: s.reservations ?? [],
        })),
      },
      ebpf: { ...emptyCs.ebpf, ...(csIn.ebpf ?? {}) },
    },
  };
}

function presetStableJson(val: unknown): string {
  if (val === null || typeof val !== "object") {
    return JSON.stringify(val);
  }
  if (Array.isArray(val)) {
    return `[${val.map((item) => presetStableJson(item)).join(",")}]`;
  }
  const obj = val as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${presetStableJson(obj[k])}`).join(",")}}`;
}

let presetStarterBaselineCache: FirewallConfig | null = null;

function presetGetStarterBaseline(): FirewallConfig {
  if (!presetStarterBaselineCache) {
    presetStarterBaselineCache = createStarterBranchConfig();
  }
  return presetStarterBaselineCache;
}

export function diffConfigSections(base: FirewallConfig | null, working: FirewallConfig): string[] {
  const ref = base ?? presetGetStarterBaseline();
  const changed: string[] = [];
  const cmp = (label: string, a: unknown, b: unknown) => {
    if (presetStableJson(a) !== presetStableJson(b)) changed.push(label);
  };
  cmp("network", [ref.node_local.interfaces, ref.node_local.static_routes, ref.cluster_shared.zones, ref.cluster_shared.bridge_profiles, ref.cluster_shared.tenant_vrfs, ref.cluster_shared.inter_vrf_leaks, ref.cluster_shared.dhcp_relay, ref.cluster_shared.dhcp_server, ref.cluster_shared.l2_storm_control, ref.cluster_shared.flowtable], [working.node_local.interfaces, working.node_local.static_routes, working.cluster_shared.zones, working.cluster_shared.bridge_profiles, working.cluster_shared.tenant_vrfs, working.cluster_shared.inter_vrf_leaks, working.cluster_shared.dhcp_relay, working.cluster_shared.dhcp_server, working.cluster_shared.l2_storm_control, working.cluster_shared.flowtable]);
  cmp("objects", [ref.cluster_shared.objects, ref.cluster_shared.groups], [working.cluster_shared.objects, working.cluster_shared.groups]);
  cmp("policy", [ref.cluster_shared.default_action, ref.cluster_shared.rules, ref.cluster_shared.nat, ref.cluster_shared.routed_nat_pools], [working.cluster_shared.default_action, working.cluster_shared.rules, working.cluster_shared.nat, working.cluster_shared.routed_nat_pools]);
  cmp("routing", [ref.cluster_shared.routing, ref.cluster_shared.dynamic_routing, ref.cluster_shared.qos, ref.cluster_shared.mirroring, ref.cluster_shared.flowspec_rx_rules], [working.cluster_shared.routing, working.cluster_shared.dynamic_routing, working.cluster_shared.qos, working.cluster_shared.mirroring, working.cluster_shared.flowspec_rx_rules]);
  cmp("security", [ref.cluster_shared.ips, ref.cluster_shared.ti_and_dns, ref.cluster_shared.ebpf, ref.cluster_shared.xdr_posture], [working.cluster_shared.ips, working.cluster_shared.ti_and_dns, working.cluster_shared.ebpf, working.cluster_shared.xdr_posture]);
  cmp("vpn_ha", [ref.node_local.ha_enabled, ref.cluster_shared.ha, ref.cluster_shared.ipsec], [working.node_local.ha_enabled, working.cluster_shared.ha, working.cluster_shared.ipsec]);
  cmp("system", [ref.version, ref.profile, ref.node_local.node_id, ref.node_local.hostname, ref.cluster_shared.cluster_id, ref.cluster_shared.management_auth, ref.cluster_shared.sysctl_tuning, ref.cluster_shared.ntp, ref.cluster_shared.telemetry, ref.cluster_shared.web_gui, ref.cluster_shared.backup], [working.version, working.profile, working.node_local.node_id, working.node_local.hostname, working.cluster_shared.cluster_id, working.cluster_shared.management_auth, working.cluster_shared.sysctl_tuning, working.cluster_shared.ntp, working.cluster_shared.telemetry, working.cluster_shared.web_gui, working.cluster_shared.backup]);
  return changed;
}

export function computeObjectReferences(cfg: FirewallConfig): Map<string, number> {
  const counts = new Map<string, number>();
  const bump = (id: string | null | undefined) => {
    if (!id) return;
    counts.set(id, (counts.get(id) ?? 0) + 1);
  };
  for (const grp of cfg.cluster_shared.groups) {
    for (const m of grp.members) bump(m);
  }
  for (const r of cfg.cluster_shared.rules) {
    if (typeof r.source === "object" && r.source !== null) {
      if ("object_ref" in r.source) bump(r.source.object_ref);
      if ("negated_object_ref" in r.source) bump(r.source.negated_object_ref);
    }
    if (typeof r.destination === "object" && r.destination !== null) {
      if ("object_ref" in r.destination) bump(r.destination.object_ref);
      if ("negated_object_ref" in r.destination) bump(r.destination.negated_object_ref);
    }
    bump(r.service_ref);
    bump(r.schedule_ref);
  }
  for (const p of cfg.cluster_shared.ips.profiles) {
    for (const id of p.blocked_domain_objects ?? []) bump(id);
    for (const id of p.allowed_domain_objects ?? []) bump(id);
    for (const id of p.blocked_url_objects ?? []) bump(id);
    for (const id of p.allowed_url_objects ?? []) bump(id);
  }
  for (const dp of cfg.cluster_shared.ti_and_dns.dns_proxy.profiles) {
    for (const id of dp.blocked_domain_objects ?? []) bump(id);
    for (const id of dp.allowed_domain_objects ?? []) bump(id);
    for (const id of dp.blocked_url_objects ?? []) bump(id);
  }
  return counts;
}

export function normalizeHwMatchValue(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return null;
  if (/^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$/.test(trimmed)) {
    const colon = trimmed.replaceAll("-", ":");
    if (colon === "00:00:00:00:00:00") return null;
    const first = Number.parseInt(colon.slice(0, 2), 16);
    if ((first & 1) !== 0) return null;
    return colon;
  }
  if (/^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$/.test(trimmed)) {
    return trimmed;
  }
  if (/^[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$/.test(trimmed)) {
    return `0000:${trimmed}`;
  }
  return trimmed;
}

export function resolveHostNicForInterface(
  iface: InterfaceConfig,
  hostIfaces: HostInterfaceDto[],
): HostInterfaceDto | undefined {
  const hw = normalizeHwMatchValue(iface.pci_or_mac_match);
  if (hw) {
    const byHw = hostIfaces.find((h) => {
      const hMac = normalizeHwMatchValue(h.mac);
      const hPci = normalizeHwMatchValue(h.pci_address);
      return hMac === hw || hPci === hw;
    });
    if (byHw) return byHw;
  }
  return hostIfaces.find((h) => h.name === iface.name);
}

export function renameInterfaceAcrossConfig(
  cfg: FirewallConfig,
  oldName: string,
  newName: string,
): void {
  if (!oldName || !newName || oldName === newName) return;
  const rep = (v: string | null): string | null => (v === oldName ? newName : v);
  const repStr = (v: string): string => (v === oldName ? newName : v);
  const repArr = (arr: string[]): string[] => arr.map(repStr);

  for (const iface of cfg.node_local.interfaces) {
    if (iface.name === oldName) iface.name = newName;
    iface.parent = rep(iface.parent);
    iface.master_vrf = rep(iface.master_vrf);
    iface.master_bridge = rep(iface.master_bridge);
    if (iface.bond) {
      iface.bond.slaves = repArr(iface.bond.slaves);
    }
    if (iface.wireguard) {
      iface.wireguard.egress_wan_interface = rep(iface.wireguard.egress_wan_interface);
    }
    if (iface.erspan) {
      iface.erspan.egress_interface = repStr(iface.erspan.egress_interface);
    }
  }
  for (const r of cfg.node_local.static_routes) {
    r.interface = repStr(r.interface);
  }
  const cs = cfg.cluster_shared;
  for (const p of cs.routed_nat_pools) {
    p.interface = repStr(p.interface);
  }
  for (const d of cs.nat.dnat) {
    d.ingress_interface = rep(d.ingress_interface);
    if ("interface_ip" in d.original_destination && d.original_destination.interface_ip === oldName) {
      d.original_destination.interface_ip = newName;
    }
  }
  for (const o of cs.nat.one_to_one) {
    o.external_interface = repStr(o.external_interface);
  }
  for (const s of cs.nat.snat) {
    s.egress_interface = rep(s.egress_interface);
  }
  for (const rule of cs.rules) {
    rule.ingress_interface = rep(rule.ingress_interface);
    rule.egress_interface = rep(rule.egress_interface);
    rule.prefix_from_interface = rep(rule.prefix_from_interface);
  }
  for (const gw of cs.routing.gateways) {
    gw.interface = repStr(gw.interface);
  }
  if (cs.dynamic_routing) {
    for (const n of cs.dynamic_routing.bgp.neighbors) {
      n.interface = repStr(n.interface);
    }
    for (const area of cs.dynamic_routing.ospf.areas) {
      for (const oi of area.interfaces) {
        oi.name = repStr(oi.name);
      }
    }
  }
  for (const q of cs.qos.interfaces) {
    q.interface = repStr(q.interface);
  }
  for (const dst of cs.mirroring.destinations) {
    dst.interface = rep(dst.interface);
    dst.parent = rep(dst.parent);
    if (dst.erspan) dst.erspan.egress_interface = repStr(dst.erspan.egress_interface);
  }
  for (const sess of cs.mirroring.sessions) {
    for (const src of sess.sources) {
      src.interface = repStr(src.interface);
    }
  }
  for (const sc of cs.l2_storm_control.interfaces) {
    sc.interface = repStr(sc.interface);
  }
  cs.flowtable.devices = repArr(cs.flowtable.devices);
  cs.ha.sync_interface = repStr(cs.ha.sync_interface);
  for (const t of cs.ipsec.tunnels) {
    t.xfrm_interface = repStr(t.xfrm_interface);
  }
  cs.dhcp_relay.downstream_interfaces = repArr(cs.dhcp_relay.downstream_interfaces);
  for (const s4 of cs.dhcp_server.subnets4) {
    s4.interface = repStr(s4.interface);
  }
  for (const s6 of cs.dhcp_server.subnets6) {
    s6.interface = repStr(s6.interface);
  }
  for (const bp of cs.bridge_profiles) {
    bp.bridge = repStr(bp.bridge);
    for (const port of bp.ports) {
      port.name = repStr(port.name);
    }
    for (const sb of bp.static_bindings) {
      sb.port = repStr(sb.port);
    }
  }
  for (const vrf of cs.tenant_vrfs) {
    vrf.interfaces = repArr(vrf.interfaces);
  }
  cs.ebpf.xdp_interfaces = repArr(cs.ebpf.xdp_interfaces);
  cs.ebpf.tc_rtt_interfaces = repArr(cs.ebpf.tc_rtt_interfaces);
}

export function makeUniqueCopyId(baseId: string, existingIds: Iterable<string>): string {
  const taken = new Set(existingIds);
  let candidate = `${baseId}_copy`;
  let n = 2;
  while (taken.has(candidate)) {
    candidate = `${baseId}_copy${n}`;
    n += 1;
  }
  return candidate;
}

function addRefMapEntry(map: Map<string, string[]>, key: string | null | undefined, refLabel: string): void {
  if (!key) return;
  const list = map.get(key);
  if (list) list.push(refLabel);
  else map.set(key, [refLabel]);
}

export function computeObjectRefDetails(cfg: FirewallConfig): Map<string, string[]> {
  const map = new Map<string, string[]>();
  for (const grp of cfg.cluster_shared.groups) {
    for (const m of grp.members) addRefMapEntry(map, m, `group:${grp.id}`);
  }
  for (const r of cfg.cluster_shared.rules) {
    if (typeof r.source === "object" && r.source !== null) {
      if ("object_ref" in r.source) addRefMapEntry(map, r.source.object_ref, `rule:${r.id}`);
      if ("negated_object_ref" in r.source) addRefMapEntry(map, r.source.negated_object_ref, `rule:${r.id}`);
    }
    if (typeof r.destination === "object" && r.destination !== null) {
      if ("object_ref" in r.destination) addRefMapEntry(map, r.destination.object_ref, `rule:${r.id}`);
      if ("negated_object_ref" in r.destination) addRefMapEntry(map, r.destination.negated_object_ref, `rule:${r.id}`);
    }
    addRefMapEntry(map, r.service_ref, `rule:${r.id}`);
    addRefMapEntry(map, r.schedule_ref, `rule:${r.id}`);
  }
  for (const p of cfg.cluster_shared.ips.profiles) {
    for (const id of p.blocked_domain_objects ?? []) addRefMapEntry(map, id, `ips:${p.id}(block-dom)`);
    for (const id of p.allowed_domain_objects ?? []) addRefMapEntry(map, id, `ips:${p.id}(allow-dom)`);
    for (const id of p.blocked_url_objects ?? []) addRefMapEntry(map, id, `ips:${p.id}(block-url)`);
    for (const id of p.allowed_url_objects ?? []) addRefMapEntry(map, id, `ips:${p.id}(allow-url)`);
  }
  for (const dp of cfg.cluster_shared.ti_and_dns.dns_proxy.profiles) {
    for (const id of dp.blocked_domain_objects ?? []) addRefMapEntry(map, id, `dns:${dp.id}(block-dom)`);
    for (const id of dp.allowed_domain_objects ?? []) addRefMapEntry(map, id, `dns:${dp.id}(allow-dom)`);
    for (const id of dp.blocked_url_objects ?? []) addRefMapEntry(map, id, `dns:${dp.id}(block-url)`);
  }
  return map;
}

export function computeZoneReferences(cfg: FirewallConfig): Map<string, string[]> {
  const map = new Map<string, string[]>();
  for (const iface of cfg.node_local.interfaces) {
    addRefMapEntry(map, iface.zone, `iface:${iface.name}`);
  }
  const cs = cfg.cluster_shared;
  for (const r of cs.rules) {
    addRefMapEntry(map, r.ingress_zone, `rule:${r.id}`);
    addRefMapEntry(map, r.egress_zone, `rule:${r.id}`);
  }
  for (const d of cs.nat.dnat) {
    addRefMapEntry(map, d.ingress_zone, `dnat:${d.id}`);
    for (const hz of d.hairpin.zones) addRefMapEntry(map, hz, `dnat:${d.id}(hairpin)`);
  }
  for (const b of cs.nat.one_to_one) {
    for (const hz of b.hairpin.zones) addRefMapEntry(map, hz, `nat11:${b.id}(hairpin)`);
  }
  for (const s of cs.nat.snat) {
    for (const iz of s.ingress_zones) addRefMapEntry(map, iz, `snat:${s.id}`);
    addRefMapEntry(map, s.egress_zone, `snat:${s.id}`);
  }
  for (const p of cs.routing.pbr_rules) {
    addRefMapEntry(map, p.ingress_zone, `pbr:${p.id}`);
  }
  return map;
}

export function computeDnatReferences(cfg: FirewallConfig): Map<string, string[]> {
  const map = new Map<string, string[]>();
  for (const r of cfg.cluster_shared.rules) {
    if (r.dnat_ref) addRefMapEntry(map, r.dnat_ref, `rule:${r.id}`);
  }
  return map;
}

export function computeGatewayReferences(cfg: FirewallConfig): Map<string, string[]> {
  const map = new Map<string, string[]>();
  for (const gg of cfg.cluster_shared.routing.gateway_groups) {
    for (const m of gg.members) addRefMapEntry(map, m.gateway, `group:${gg.id}`);
  }
  return map;
}

export function computeGatewayGroupReferences(cfg: FirewallConfig): Map<string, string[]> {
  const map = new Map<string, string[]>();
  for (const p of cfg.cluster_shared.routing.pbr_rules) {
    addRefMapEntry(map, p.target_group, `pbr:${p.id}`);
  }
  return map;
}

export function computeBfdProfileReferences(cfg: FirewallConfig): Map<string, string[]> {
  const map = new Map<string, string[]>();
  const dr = cfg.cluster_shared.dynamic_routing;
  if (!dr) return map;
  for (const n of dr.bgp.neighbors) {
    addRefMapEntry(map, n.bfd_profile, `bgp:${n.id}`);
  }
  for (const area of dr.ospf.areas) {
    for (const oi of area.interfaces) {
      addRefMapEntry(map, oi.bfd_profile, `ospf:${area.id}/${oi.name}`);
    }
  }
  return map;
}

export function computePrefixListReferences(cfg: FirewallConfig): Map<string, string[]> {
  const map = new Map<string, string[]>();
  const dr = cfg.cluster_shared.dynamic_routing;
  if (!dr) return map;
  for (const n of dr.bgp.neighbors) {
    addRefMapEntry(map, n.import_policy, `bgp:${n.id}(in)`);
    addRefMapEntry(map, n.export_policy, `bgp:${n.id}(out)`);
  }
  return map;
}

export function computeIpsProfileReferences(cfg: FirewallConfig): Map<string, string[]> {
  const map = new Map<string, string[]>();
  for (const r of cfg.cluster_shared.rules) {
    addRefMapEntry(map, r.ips_profile, `rule:${r.id}`);
  }
  return map;
}

export function computeMirrorDestReferences(cfg: FirewallConfig): Map<string, string[]> {
  const map = new Map<string, string[]>();
  for (const sess of cfg.cluster_shared.mirroring.sessions) {
    addRefMapEntry(map, sess.destination, `session:${sess.id}`);
  }
  return map;
}

export function computeNatPoolReferences(cfg: FirewallConfig): Map<string, string[]> {
  const map = new Map<string, string[]>();
  for (const pool of cfg.cluster_shared.routed_nat_pools) {
    for (const s of cfg.cluster_shared.nat.snat) {
      if (s.mode === "static_pool" && s.static_source === pool.cidr) {
        addRefMapEntry(map, pool.id, `snat:${s.id}`);
      }
    }
  }
  return map;
}

export function renameZoneAcrossConfig(cfg: FirewallConfig, oldName: string, newName: string): void {
  if (!oldName || !newName || oldName === newName) return;
  const rep = (v: string): string => (v === oldName ? newName : v);
  for (const iface of cfg.node_local.interfaces) {
    if (iface.zone === oldName) iface.zone = newName;
  }
  const cs = cfg.cluster_shared;
  for (const r of cs.rules) {
    r.ingress_zone = rep(r.ingress_zone);
    r.egress_zone = rep(r.egress_zone);
  }
  for (const d of cs.nat.dnat) {
    d.ingress_zone = rep(d.ingress_zone);
    d.hairpin.zones = d.hairpin.zones.map(rep);
  }
  for (const b of cs.nat.one_to_one) {
    b.hairpin.zones = b.hairpin.zones.map(rep);
  }
  for (const s of cs.nat.snat) {
    s.ingress_zones = s.ingress_zones.map(rep);
    s.egress_zone = rep(s.egress_zone);
  }
  for (const p of cs.routing.pbr_rules) {
    p.ingress_zone = rep(p.ingress_zone);
  }
}

export function renameObjectAcrossConfig(cfg: FirewallConfig, oldId: string, newId: string): void {
  if (!oldId || !newId || oldId === newId) return;
  const cs = cfg.cluster_shared;
  for (const grp of cs.groups) {
    grp.members = grp.members.map((m) => (m === oldId ? newId : m));
  }
  for (const r of cs.rules) {
    if (typeof r.source === "object" && r.source !== null) {
      if ("object_ref" in r.source && r.source.object_ref === oldId) r.source.object_ref = newId;
      if ("negated_object_ref" in r.source && r.source.negated_object_ref === oldId) {
        r.source.negated_object_ref = newId;
      }
    }
    if (typeof r.destination === "object" && r.destination !== null) {
      if ("object_ref" in r.destination && r.destination.object_ref === oldId) {
        r.destination.object_ref = newId;
      }
      if ("negated_object_ref" in r.destination && r.destination.negated_object_ref === oldId) {
        r.destination.negated_object_ref = newId;
      }
    }
    if (r.service_ref === oldId) r.service_ref = newId;
    if (r.schedule_ref === oldId) r.schedule_ref = newId;
  }
  for (const p of cs.ips.profiles) {
    p.blocked_domain_objects = (p.blocked_domain_objects ?? []).map((x) => (x === oldId ? newId : x));
    p.allowed_domain_objects = (p.allowed_domain_objects ?? []).map((x) => (x === oldId ? newId : x));
    p.blocked_url_objects = (p.blocked_url_objects ?? []).map((x) => (x === oldId ? newId : x));
    p.allowed_url_objects = (p.allowed_url_objects ?? []).map((x) => (x === oldId ? newId : x));
  }
  for (const dp of cs.ti_and_dns.dns_proxy.profiles) {
    dp.blocked_domain_objects = (dp.blocked_domain_objects ?? []).map((x) => (x === oldId ? newId : x));
    dp.allowed_domain_objects = (dp.allowed_domain_objects ?? []).map((x) => (x === oldId ? newId : x));
    dp.blocked_url_objects = (dp.blocked_url_objects ?? []).map((x) => (x === oldId ? newId : x));
  }
}

export function renameDnatAcrossConfig(cfg: FirewallConfig, oldId: string, newId: string): void {
  if (!oldId || !newId || oldId === newId) return;
  for (const r of cfg.cluster_shared.rules) {
    if (r.dnat_ref === oldId) r.dnat_ref = newId;
  }
}

export function renameGatewayAcrossConfig(cfg: FirewallConfig, oldId: string, newId: string): void {
  if (!oldId || !newId || oldId === newId) return;
  for (const gg of cfg.cluster_shared.routing.gateway_groups) {
    for (const m of gg.members) {
      if (m.gateway === oldId) m.gateway = newId;
    }
  }
}

export function renameGatewayGroupAcrossConfig(cfg: FirewallConfig, oldId: string, newId: string): void {
  if (!oldId || !newId || oldId === newId) return;
  for (const p of cfg.cluster_shared.routing.pbr_rules) {
    if (p.target_group === oldId) p.target_group = newId;
  }
}

export function renameBfdProfileAcrossConfig(cfg: FirewallConfig, oldName: string, newName: string): void {
  if (!oldName || !newName || oldName === newName) return;
  const dr = cfg.cluster_shared.dynamic_routing;
  if (!dr) return;
  for (const n of dr.bgp.neighbors) {
    if (n.bfd_profile === oldName) n.bfd_profile = newName;
  }
  for (const area of dr.ospf.areas) {
    for (const oi of area.interfaces) {
      if (oi.bfd_profile === oldName) oi.bfd_profile = newName;
    }
  }
}

export function renamePrefixListAcrossConfig(cfg: FirewallConfig, oldName: string, newName: string): void {
  if (!oldName || !newName || oldName === newName) return;
  const dr = cfg.cluster_shared.dynamic_routing;
  if (!dr) return;
  for (const n of dr.bgp.neighbors) {
    if (n.import_policy === oldName) n.import_policy = newName;
    if (n.export_policy === oldName) n.export_policy = newName;
  }
}

export function renameIpsProfileAcrossConfig(cfg: FirewallConfig, oldId: string, newId: string): void {
  if (!oldId || !newId || oldId === newId) return;
  for (const r of cfg.cluster_shared.rules) {
    if (r.ips_profile === oldId) r.ips_profile = newId;
  }
}

export function renameMirrorDestAcrossConfig(cfg: FirewallConfig, oldId: string, newId: string): void {
  if (!oldId || !newId || oldId === newId) return;
  for (const sess of cfg.cluster_shared.mirroring.sessions) {
    if (sess.destination === oldId) sess.destination = newId;
  }
}
