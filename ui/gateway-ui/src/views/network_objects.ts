import { apiFetch } from "../crypto_api.js";
import {
  badge,
  bindAsyncButton,
  buildStructuredRowsEditor,
  clearEl,
  el,
  emptyState,
  enhanceInteractiveTable,
  fieldWrap,
  formatPortRanges,
  numberInput,
  openConfirmModal,
  openDrawer,
  parseCsvList,
  parseIntList,
  parseIntOr,
  parsePortRangesStrict,
  selectInput,
  showModalError,
  showToast,
  subtabBar,
  svgIcon,
  textInput,
  toggleSwitch,
} from "../dom.js";
import {
  computeObjectRefDetails,
  computeZoneReferences,
  makeDefaultBridgePort,
  makeDefaultInterface,
  normalizeHwMatchValue,
  renameInterfaceAcrossConfig,
  renameObjectAcrossConfig,
  renameZoneAcrossConfig,
  resolveHostNicForInterface,
} from "../presets.js";
import { appState, mutateConfig, setSubTab, setWorkspaceLiveUpdater } from "../state.js";
import { buildTopologySvgElement } from "../topology_svg.js";
import type {
  AddressObjectConfig,
  BogonsFilterMode,
  BondMode,
  BondXmitHashPolicy,
  BridgeMcastRouterMode,
  BridgePortRole,
  BridgePortSecurityConfig,
  BridgeProfileConfig,
  Dhcpv4ReservationConfig,
  Dhcpv4SubnetConfig,
  Dhcpv6ReservationConfig,
  Dhcpv6SubnetConfig,
  DomainObjectConfig,
  FloatingVipConfig,
  HostInterfaceDto,
  IdentityObjectConfig,
  InterfaceConfig,
  InterfaceKind,
  InterVrfLeakRouteConfig,
  L4Proto,
  LacpRate,
  NavSectionId,
  ObjectGroupConfig,
  ObjectKind,
  ProxyNeighborConfig,
  RevokeMode,
  ScheduleObjectConfig,
  ServiceObjectConfig,
  StaticBridgeBindingConfig,
  StaticRouteConfig,
  StormControlInterfaceConfig,
  TenantVrfConfig,
  UrlObjectConfig,
  VipInputPolicy,
  Weekday,
  ZoneConfig,
  ZoneRole,
} from "../types.js";

const INTERFACE_KIND_OPTIONS: Array<{ value: InterfaceKind; label: string }> = [
  { value: "physical", label: "Physical (NIC)" },
  { value: "bond", label: "Bond (LAG / LACP 802.3ad)" },
  { value: "vlan8021q", label: "VLAN 802.1Q" },
  { value: "vlan8021ad", label: "QinQ 802.1ad (S-VLAN)" },
  { value: "pppoe", label: "PPPoE" },
  { value: "bridge", label: "Bridge (L2 VLAN-aware, P2)" },
  { value: "bridge_svi", label: "Bridge SVI (br0.<vid>, P2)" },
  { value: "wireguard", label: "WireGuard VPN" },
  { value: "xfrm", label: "XFRM Interface (IPsec)" },
  { value: "vrf_mgmt", label: "VRF Management (table 250)" },
  { value: "vrf_telemetry", label: "VRF Telemetry (table 251)" },
  { value: "vrf_tenant", label: "VRF Tenant (VRF-Lite, P2)" },
  { value: "erspan", label: "ERSPAN Mirror Tunnel" },
  { value: "loopback", label: "Loopback VIP" },
];

const ZONE_ROLE_OPTIONS: Array<{ value: ZoneRole; label: string }> = [
  { value: "external", label: "External (WAN)" },
  { value: "external_dedicated", label: "External Dedicated" },
  { value: "internal", label: "Internal (LAN)" },
  { value: "dmz", label: "DMZ" },
  { value: "guest", label: "Guest" },
  { value: "mgmt", label: "Management" },
];

const L4_PROTO_OPTIONS: Array<{ value: L4Proto; label: string }> = [
  { value: "tcp", label: "TCP" },
  { value: "udp", label: "UDP" },
  { value: "sctp", label: "SCTP" },
  { value: "icmp", label: "ICMP (IPv4)" },
  { value: "icmpv6", label: "ICMPv6" },
  { value: "gre", label: "GRE" },
  { value: "esp", label: "ESP" },
  { value: "ah", label: "AH" },
];

export interface NetworkViewActions {
  refreshHostInterfaces?: () => Promise<void>;
  refreshRuntimeStatus?: () => Promise<void>;
  refreshNeighbors?: () => Promise<void>;
  navigate?: (section: NavSectionId, subTab?: string) => void;
}

const NET_VIEW_CUSTOM_OPT = "__custom__";

function netViewFormatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 1024) return `${Math.max(0, Math.round(bytes || 0))} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let val = bytes / 1024;
  let u = 0;
  while (val >= 1024 && u < units.length - 1) {
    val /= 1024;
    u += 1;
  }
  return `${val >= 100 ? val.toFixed(0) : val.toFixed(1)} ${units[u]}`;
}

function netViewFormatSpeed(h: HostInterfaceDto): string {
  if (h.speed_mbps && h.speed_mbps > 0) {
    return h.speed_mbps >= 1000
      ? `${(h.speed_mbps / 1000).toFixed(h.speed_mbps % 1000 === 0 ? 0 : 1)}G`
      : `${h.speed_mbps}M`;
  }
  return h.operstate.toUpperCase();
}

function netViewPreferredHwMatch(h: HostInterfaceDto): string | null {
  return normalizeHwMatchValue(h.pci_address) ?? normalizeHwMatchValue(h.mac);
}

function netViewSelectableHostNics(): HostInterfaceDto[] {
  return appState.hostInterfaces
    .filter((h) => h.name !== "lo")
    .slice()
    .sort((a, b) => Number(a.is_virtual) - Number(b.is_virtual) || a.name.localeCompare(b.name));
}

function netViewFindClaimingInterface(
  host: HostInterfaceDto,
  ifaces: InterfaceConfig[],
  excludeIdx: number | null,
): InterfaceConfig | undefined {
  return ifaces.find((iface, idx) => {
    if (excludeIdx !== null && idx === excludeIdx) return false;
    const resolved = resolveHostNicForInterface(iface, [host]);
    return resolved?.name === host.name;
  });
}

function netViewHostNicOptionLabel(h: HostInterfaceDto, claimedBy: string | null): string {
  const isUp = h.carrier === true || h.operstate === "up";
  const parts: string[] = [
    h.name,
    isUp ? `UP (${netViewFormatSpeed(h)})` : h.operstate.toUpperCase(),
  ];
  if (h.mac && h.mac !== "00:00:00:00:00:00") parts.push(h.mac);
  if (h.mtu) parts.push(`MTU ${h.mtu}`);
  if (h.addresses && h.addresses.length > 0) {
    const dynTag = (h.dynamic_addresses?.length ?? 0) > 0 ? " [DHCP]" : "";
    parts.push(`${h.addresses.join(", ")}${dynTag}`);
  }
  const kindTag = h.is_virtual
    ? `[virtual: ${h.link_kind ?? "virtual"}]`
    : h.driver
      ? `[${h.driver}]`
      : "[NIC]";
  parts.push(kindTag);
  if (claimedBy) parts.push(`[used by ${claimedBy}]`);
  return parts.join(" · ");
}

type Ipv4AddressMode = "static" | "dhcp4" | "none";
type Ipv6AddressMode = "disabled" | "static" | "slaac";

function isIpv6String(raw: string): boolean {
  return raw.includes(":");
}

function isIpv4String(raw: string): boolean {
  const t = raw.trim();
  return t.length > 0 && !t.includes(":");
}

function isValidIpv4Addr(raw: string): boolean {
  const parts = raw.trim().split(".");
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return false;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return false;
  }
  return true;
}

function isValidIpv4Cidr(raw: string): boolean {
  const idx = raw.indexOf("/");
  if (idx <= 0) return false;
  const ip = raw.slice(0, idx).trim();
  const pfxStr = raw.slice(idx + 1).trim();
  if (!isValidIpv4Addr(ip) || !/^\d{1,2}$/.test(pfxStr)) return false;
  const pfx = Number(pfxStr);
  return Number.isInteger(pfx) && pfx >= 0 && pfx <= 32;
}

function isValidIpv6Addr(raw: string): boolean {
  const s = raw.trim();
  if (!s || !s.includes(":") || s.includes("/") || s.includes(":::")) return false;
  if (!/^[0-9a-fA-F:]+$/.test(s)) return false;
  const halves = s.split("::");
  if (halves.length > 2) return false;
  const groups = s.split(":").filter((g) => g.length > 0);
  if (halves.length === 1 && groups.length !== 8) return false;
  if (halves.length === 2 && groups.length > 7) return false;
  return groups.every((g) => g.length <= 4);
}

function isValidIpv6Cidr(raw: string): boolean {
  const idx = raw.indexOf("/");
  if (idx <= 0) return false;
  const ip = raw.slice(0, idx).trim();
  const pfxStr = raw.slice(idx + 1).trim();
  if (!isValidIpv6Addr(ip) || !/^\d{1,3}$/.test(pfxStr)) return false;
  const pfx = Number(pfxStr);
  return Number.isInteger(pfx) && pfx >= 0 && pfx <= 128;
}

function resolveIfaceVrfTableId(masterVrf: string | null, allIfaces: InterfaceConfig[]): number | null {
  if (!masterVrf) return null;
  const vrf = allIfaces.find((i) => i.name === masterVrf);
  if (!vrf) return null;
  if (vrf.vrf_table_id !== null) return vrf.vrf_table_id;
  if (vrf.kind === "vrf_mgmt") return 250;
  if (vrf.kind === "vrf_telemetry") return 251;
  return null;
}

function findIfaceDefaultStaticRoute(
  routes: StaticRouteConfig[],
  ifname: string,
  family: "ipv4" | "ipv6",
  vrfTableId: number | null,
): { route: StaticRouteConfig; index: number } | null {
  const dst = family === "ipv4" ? "0.0.0.0/0" : "::/0";
  const wantTbl = vrfTableId ?? 254;
  for (let i = 0; i < routes.length; i += 1) {
    const r = routes[i];
    if (r.interface === ifname && r.destination === dst && (r.table_id ?? 254) === wantTbl) {
      return { route: r, index: i };
    }
  }
  return null;
}

function hostHasDynamicIpv4Only(host: HostInterfaceDto | null | undefined): boolean {
  if (!host) return false;
  const dynV4 = (host.dynamic_addresses ?? []).filter(isIpv4String);
  const permV4 = (host.permanent_addresses ?? []).filter(isIpv4String);
  return dynV4.length > 0 && permV4.length === 0;
}

function hostPermanentAddresses(host: HostInterfaceDto | null | undefined): string[] {
  if (!host) return [];
  if (host.permanent_addresses !== undefined || host.dynamic_addresses !== undefined) {
    return [...(host.permanent_addresses ?? [])];
  }
  return [...(host.addresses ?? [])];
}

function detectLiveHostIpv4Lease(
  host: HostInterfaceDto | null | undefined,
  configuredStaticAddrs: string[],
): { cidr: string | null; gateway: string | null; isDynamic: boolean } {
  if (!host) return { cidr: null, gateway: null, isDynamic: false };
  const dynV4 = (host.dynamic_addresses ?? []).find(isIpv4String);
  if (dynV4) {
    return { cidr: dynV4, gateway: host.ipv4_gateway ?? null, isDynamic: true };
  }
  const fallbackV4 = (host.addresses ?? []).find(
    (a) => isIpv4String(a) && !configuredStaticAddrs.includes(a),
  );
  if (fallbackV4) {
    return { cidr: fallbackV4, gateway: host.ipv4_gateway ?? null, isDynamic: false };
  }
  const anyV4 = (host.addresses ?? []).find(isIpv4String) ?? null;
  return { cidr: anyV4, gateway: host.ipv4_gateway ?? null, isDynamic: false };
}

function pinInterfaceDhcp4LeaseAsStatic(ifaceIdx: number): void {
  const cfg = appState.workingConfig;
  const iface = cfg.node_local.interfaces[ifaceIdx];
  if (!iface) return;
  const host = resolveHostNicForInterface(iface, appState.hostInterfaces);
  const lease = detectLiveHostIpv4Lease(host, iface.node_addresses);
  if (!lease.cidr) {
    showToast(
      "No active DHCPv4 lease detected",
      `Wait for "${iface.name}" to obtain an IPv4 lease, or open Edit Interface to enter a static IPv4 CIDR manually.`,
      "warn",
    );
    return;
  }
  const pinnedCidr = lease.cidr;
  const pinnedGw = lease.gateway;
  const vrfTbl = resolveIfaceVrfTableId(iface.master_vrf, cfg.node_local.interfaces);
  const gwSummary = pinnedGw
    ? ` and configure default gateway ${pinnedGw} (0.0.0.0/0${vrfTbl !== null ? `, table ${vrfTbl}` : ""})`
    : "";

  openConfirmModal(
    `Pin DHCPv4 Lease as Static IP on "${iface.name}"?`,
    `This converts "${iface.name}" from DHCPv4 Client to Static IPv4 using ${pinnedCidr}${gwSummary}. Once applied, the address is stamped permanently (IFA_F_PERMANENT) and will not expire or disappear if the ISP DHCP server is unreachable.`,
    "Pin as Static IP",
    () => {
      mutateConfig((nextCfg) => {
        const target = nextCfg.node_local.interfaces[ifaceIdx];
        if (!target) return;
        const keptV6 = target.node_addresses.filter(isIpv6String);
        target.node_addresses = [pinnedCidr, ...keptV6];
        target.dhcp4_client = false;

        if (pinnedGw && isValidIpv4Addr(pinnedGw)) {
          const tbl = resolveIfaceVrfTableId(target.master_vrf, nextCfg.node_local.interfaces);
          const existingDef = findIfaceDefaultStaticRoute(
            nextCfg.node_local.static_routes,
            target.name,
            "ipv4",
            tbl,
          );
          const routeObj: StaticRouteConfig = {
            destination: "0.0.0.0/0",
            gateway: pinnedGw,
            interface: target.name,
            table_id: tbl,
            metric: existingDef?.route.metric ?? 100,
          };
          if (existingDef) {
            nextCfg.node_local.static_routes[existingDef.index] = routeObj;
          } else {
            nextCfg.node_local.static_routes.push(routeObj);
          }
        }
      });
      showToast(
        `Pinned ${pinnedCidr} as Static IPv4 on ${iface.name}`,
        pinnedGw
          ? `Default gateway ${pinnedGw} saved. Click Review & Apply to commit permanently.`
          : "Click Review & Apply to commit permanently.",
        "success",
      );
    },
  );
}

function netViewOpenBindHostNicModal(ifaceIdx: number): void {
  const target = appState.workingConfig.node_local.interfaces[ifaceIdx];
  if (!target) return;
  const hostNics = netViewSelectableHostNics();
  if (hostNics.length === 0) {
    showToast("No host NICs detected", "Click Refresh Host NICs or check /sys/class/net on the appliance.", "warn");
    return;
  }

  const ifaces = appState.workingConfig.node_local.interfaces;
  const defaultHost =
    hostNics.find((h) => !h.is_virtual && !netViewFindClaimingInterface(h, ifaces, ifaceIdx)) ??
    hostNics[0];

  const hostSel = selectInput(
    hostNics.map((h) => {
      const claimer = netViewFindClaimingInterface(h, ifaces, ifaceIdx);
      return { value: h.name, label: netViewHostNicOptionLabel(h, claimer?.name ?? null) };
    }),
    defaultHost.name,
  );

  const modeSel = selectInput(
    [
      {
        value: "rename",
        label: `Rename "${target.name}" to host NIC name & update all policy references`,
      },
      {
        value: "hw_match",
        label: `Keep logical name "${target.name}" & bind by MAC/PCI (kernel renames on apply)`,
      },
    ],
    "rename",
  );

  const ipStrategySel = selectInput(
    [
      { value: "dhcp4", label: "Enable DHCPv4 Client (obtain IP & gateway automatically)" },
      { value: "static", label: "Import live host IP as Static IPv4 (+ Default Gateway)" },
      { value: "keep", label: "Keep existing interface IP configuration unchanged" },
    ],
    hostHasDynamicIpv4Only(defaultHost)
      ? "dhcp4"
      : (defaultHost.addresses?.length ?? 0) > 0
        ? "static"
        : "keep",
  );

  const liveInfoEl = el("div", { className: "alert-row alert-row-info" });
  const refreshSelectedSummary = () => {
    clearEl(liveInfoEl);
    const chosen = hostNics.find((h) => h.name === hostSel.value);
    if (!chosen) return;
    const liveIps = chosen.addresses?.join(", ") || "none";
    const leaseTag = hostHasDynamicIpv4Only(chosen) ? " (DHCP/dynamic)" : "";
    const gwTag = chosen.ipv4_gateway ? `, GW=${chosen.ipv4_gateway}` : "";
    const hw = netViewPreferredHwMatch(chosen) ?? "none";
    liveInfoEl.appendChild(
      el(
        "span",
        null,
        `Selected ${chosen.name}: state=${chosen.operstate}, MTU=${chosen.mtu ?? 1500}, hardware match=${hw}, live IPs=${liveIps}${leaseTag}${gwTag}`,
      ),
    );
    ipStrategySel.value = hostHasDynamicIpv4Only(chosen)
      ? "dhcp4"
      : (chosen.addresses?.length ?? 0) > 0
        ? "static"
        : "keep";
  };
  hostSel.addEventListener("change", refreshSelectedSummary);
  refreshSelectedSummary();

  openDrawer({
    title: `Bind "${target.name}" to Physical Host NIC`,
    subtitle: "Connect a logical template interface to a real network adapter detected in /sys/class/net",
    wide: true,
    submitLabel: "Bind to Host NIC",
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "form-stack" },
          fieldWrap("Target Host NIC (/sys/class/net) *", hostSel),
          fieldWrap("Binding Strategy", modeSel),
          fieldWrap(
            "IPv4 Addressing on Bound NIC",
            ipStrategySel,
            "Choose DHCPv4 Client for ISP-assigned dynamic leases or import the current IP statically for management links.",
          ),
          liveInfoEl,
        ),
      );
    },
    onSubmit: () => {
      const chosen = hostNics.find((h) => h.name === hostSel.value);
      if (!chosen) {
        showModalError("Select a host NIC.");
        return false;
      }
      const mode = modeSel.value;
      const hwMatch = netViewPreferredHwMatch(chosen);
      if (mode === "hw_match" && !hwMatch) {
        showModalError("Selected NIC has no valid unicast MAC or PCI address. Use the rename strategy instead.");
        return false;
      }
      if (mode === "rename") {
        const collision = appState.workingConfig.node_local.interfaces.some(
          (it, i) => i !== ifaceIdx && it.name === chosen.name,
        );
        if (collision) {
          showModalError(`Interface "${chosen.name}" is already configured. Delete the duplicate or choose another host NIC.`);
          return false;
        }
      }

      const oldName = target.name;
      const ipStrategy = ipStrategySel.value;
      mutateConfig((cfg) => {
        if (mode === "rename" && oldName !== chosen.name) {
          renameInterfaceAcrossConfig(cfg, oldName, chosen.name);
        }
        const updated = cfg.node_local.interfaces[ifaceIdx];
        if (!updated) return;
        updated.kind = "physical";
        if (chosen.mtu && chosen.mtu >= 68) {
          updated.mtu = chosen.mtu;
        }
        updated.pci_or_mac_match = hwMatch;
        const vrfTbl = resolveIfaceVrfTableId(updated.master_vrf, cfg.node_local.interfaces);
        if (ipStrategy === "dhcp4") {
          updated.dhcp4_client = true;
          updated.node_addresses = updated.node_addresses.filter(isIpv6String);
          const existingDef = findIfaceDefaultStaticRoute(
            cfg.node_local.static_routes,
            updated.name,
            "ipv4",
            vrfTbl,
          );
          if (existingDef) {
            cfg.node_local.static_routes.splice(existingDef.index, 1);
          }
        } else if (ipStrategy === "static" && chosen.addresses && chosen.addresses.length > 0) {
          updated.dhcp4_client = false;
          updated.node_addresses = [...chosen.addresses];
          if (chosen.ipv4_gateway && isValidIpv4Addr(chosen.ipv4_gateway)) {
            const existingDef = findIfaceDefaultStaticRoute(
              cfg.node_local.static_routes,
              updated.name,
              "ipv4",
              vrfTbl,
            );
            const routeObj: StaticRouteConfig = {
              destination: "0.0.0.0/0",
              gateway: chosen.ipv4_gateway,
              interface: updated.name,
              table_id: vrfTbl,
              metric: existingDef?.route.metric ?? 100,
            };
            if (existingDef) cfg.node_local.static_routes[existingDef.index] = routeObj;
            else cfg.node_local.static_routes.push(routeObj);
          }
        }
      });
      showToast(
        mode === "rename"
          ? `Bound ${oldName} -> ${chosen.name} (references updated)`
          : `Bound ${oldName} to ${chosen.name} via ${hwMatch}`,
        "Review & Apply when ready to commit changes.",
        "success",
      );
    },
  });
}

export function openInterfaceModal(
  existing: InterfaceConfig | null,
  index: number | null,
  prefillHostNic: HostInterfaceDto | null = null,
): void {
  const zones = appState.workingConfig.cluster_shared.zones;
  const ifaces = appState.workingConfig.node_local.interfaces;
  const hostNics = netViewSelectableHostNics();

  const initialHostNic: HostInterfaceDto | null =
    prefillHostNic ??
    (existing
      ? (resolveHostNicForInterface(existing, hostNics) ?? null)
      : (hostNics.find((h) => !h.is_virtual && !netViewFindClaimingInterface(h, ifaces, null)) ?? null));

  const draft: InterfaceConfig = existing
    ? (JSON.parse(JSON.stringify(existing)) as InterfaceConfig)
    : (() => {
        const base = makeDefaultInterface(initialHostNic ? initialHostNic.name : "");
        if (initialHostNic) {
          base.mtu = initialHostNic.mtu ?? 1500;
          base.pci_or_mac_match = netViewPreferredHwMatch(initialHostNic);
          if (hostHasDynamicIpv4Only(initialHostNic)) {
            base.dhcp4_client = true;
            base.node_addresses = hostPermanentAddresses(initialHostNic).filter(isIpv6String);
          } else {
            const permAddrs = hostPermanentAddresses(initialHostNic);
            if (permAddrs.length > 0) {
              base.node_addresses = permAddrs;
            }
          }
        }
        return base;
      })();

  const kindSel = selectInput(INTERFACE_KIND_OPTIONS, draft.kind);
  const hostNicOptions = [
    ...hostNics.map((h) => {
      const claimer = netViewFindClaimingInterface(h, ifaces, index);
      return { value: h.name, label: netViewHostNicOptionLabel(h, claimer?.name ?? null) };
    }),
    { value: NET_VIEW_CUSTOM_OPT, label: "— Custom / Pre-provisioned NIC name —" },
  ];
  const hostNicSel = selectInput(
    hostNicOptions,
    draft.kind === "physical" && initialHostNic ? initialHostNic.name : NET_VIEW_CUSTOM_OPT,
  );

  const nameIn = textInput(draft.name, "e.g. eth0, wan0, bond0, vlan100, br0.10");
  const zoneSel = selectInput(
    [{ value: "", label: "— no zone (trunk / slave / bridge) —" }, ...zones.map((z) => ({ value: z.name, label: `${z.name} (${z.role})` }))],
    draft.zone ?? "",
  );
  const mtuIn = numberInput(draft.mtu, 68, 9216);

  const buildParentOptions = (kind: InterfaceKind): Array<{ value: string; label: string }> => {
    const opts: Array<{ value: string; label: string }> = [{ value: "", label: "— select parent interface —" }];
    const seen = new Set<string>();
    const filteredIfaces = ifaces.filter((i) => {
      if (existing && i.name === existing.name) return false;
      if (kind === "bridge_svi") return i.kind === "bridge";
      if (kind === "vlan8021ad") return i.kind === "physical" || i.kind === "bond";
      if (kind === "vlan8021q") return i.kind === "physical" || i.kind === "bond" || i.kind === "vlan8021ad";
      return true;
    });
    for (const i of filteredIfaces) {
      seen.add(i.name);
      opts.push({ value: i.name, label: `${i.name} (${i.kind}, MTU ${i.mtu})` });
    }
    if (kind !== "bridge_svi") {
      for (const h of hostNics) {
        if (seen.has(h.name) || h.is_virtual) continue;
        seen.add(h.name);
        opts.push({ value: h.name, label: `${h.name} (host NIC · ${h.operstate} · auto-add)` });
      }
    }
    if (draft.parent && !seen.has(draft.parent)) {
      opts.push({ value: draft.parent, label: `${draft.parent} (custom)` });
    }
    return opts;
  };
  const parentSel = selectInput(buildParentOptions(draft.kind), draft.parent ?? "");
  const vlanIn = numberInput(draft.vlan_id, 1, 4094, "1..4094");
  const vrfTblIn = numberInput(draft.vrf_table_id, 1, 4000, "250 (mgmt), 251 (telemetry), 1000..1999");

  const vrfOptions = [
    { value: "", label: "— none (default main table) —" },
    ...ifaces
      .filter((i) => i.kind === "vrf_mgmt" || i.kind === "vrf_telemetry" || i.kind === "vrf_tenant")
      .map((i) => ({ value: i.name, label: `${i.name} (${i.kind}, table ${i.vrf_table_id ?? "auto"})` })),
  ];
  if (draft.master_vrf && !vrfOptions.some((o) => o.value === draft.master_vrf)) {
    vrfOptions.push({ value: draft.master_vrf, label: `${draft.master_vrf} (configured)` });
  }
  const masterVrfSel = selectInput(vrfOptions, draft.master_vrf ?? "");

  const bridgeOptions = [
    { value: "", label: "— none —" },
    ...ifaces
      .filter((i) => i.kind === "bridge")
      .map((i) => ({ value: i.name, label: `${i.name} (bridge, MTU ${i.mtu})` })),
  ];
  if (draft.master_bridge && !bridgeOptions.some((o) => o.value === draft.master_bridge)) {
    bridgeOptions.push({ value: draft.master_bridge, label: `${draft.master_bridge} (configured)` });
  }
  const masterBridgeSel = selectInput(bridgeOptions, draft.master_bridge ?? "");

  const pciIn = textInput(draft.pci_or_mac_match ?? "", "aa:bb:cc:dd:ee:ff or 0000:01:00.0");

  const initialVrfTbl = resolveIfaceVrfTableId(draft.master_vrf, ifaces);
  const existingV4DefRoute = existing
    ? findIfaceDefaultStaticRoute(
        appState.workingConfig.node_local.static_routes,
        existing.name,
        "ipv4",
        initialVrfTbl,
      )
    : null;
  const existingV6DefRoute = existing
    ? findIfaceDefaultStaticRoute(
        appState.workingConfig.node_local.static_routes,
        existing.name,
        "ipv6",
        initialVrfTbl,
      )
    : null;
  const hadInitialV4DefaultRoute = existingV4DefRoute !== null;
  const hadInitialV6DefaultRoute = existingV6DefRoute !== null;

  const initialStaticV4 = draft.node_addresses.filter(isIpv4String);
  const initialStaticV6 = draft.node_addresses.filter(isIpv6String);

  const initialIpv4Mode: Ipv4AddressMode = draft.dhcp4_client
    ? "dhcp4"
    : initialStaticV4.length > 0 || existing === null
      ? "static"
      : "none";
  const initialIpv6Mode: Ipv6AddressMode = draft.wan_slaac
    ? "slaac"
    : initialStaticV6.length > 0
      ? "static"
      : "disabled";

  const ipv4ModeSel = selectInput(
    [
      { value: "static", label: "Static IPv4 (Manual IP/CIDR & Gateway)" },
      { value: "dhcp4", label: "DHCPv4 Client (Obtain Automatically from ISP)" },
      { value: "none", label: "None / Unnumbered (No IPv4)" },
    ],
    initialIpv4Mode,
  );
  const staticV4In = textInput(
    initialIpv4Mode === "static" ? initialStaticV4.join(", ") : "",
    "e.g. 203.0.113.2/24 or 10.0.10.1/24",
  );
  const dhcpV4AliasIn = textInput(
    initialIpv4Mode === "dhcp4" ? initialStaticV4.join(", ") : "",
    "Optional secondary static IPv4 CIDRs alongside DHCPv4",
  );
  const hasInitialHybridV4Alias = initialIpv4Mode === "dhcp4" && initialStaticV4.length > 0;

  const initialV4Gw =
    existingV4DefRoute?.route.gateway ??
    (!existing && initialIpv4Mode === "static" && initialHostNic?.ipv4_gateway
      ? initialHostNic.ipv4_gateway
      : "");
  const v4GatewayIn = textInput(initialV4Gw, "e.g. 203.0.113.1 (optional — creates 0.0.0.0/0 route)");

  const ipv6ModeSel = selectInput(
    [
      { value: "disabled", label: "Link-Local Only / No Global IPv6" },
      { value: "static", label: "Static IPv6 (Manual CIDR & Gateway)" },
      { value: "slaac", label: "WAN IPv6 SLAAC / DHCPv6 Client" },
    ],
    initialIpv6Mode,
  );
  const staticV6In = textInput(initialStaticV6.join(", "), "e.g. 2001:db8::1/64");
  const initialV6Gw =
    existingV6DefRoute?.route.gateway ??
    (!existing && initialIpv6Mode === "static" && initialHostNic?.ipv6_gateway
      ? initialHostNic.ipv6_gateway
      : "");
  const v6GatewayIn = textInput(initialV6Gw, "e.g. 2001:db8::fe (optional — creates ::/0 route)");

  const vipsEditor = buildStructuredRowsEditor<FloatingVipConfig>({
    items: draft.floating_vips,
    addLabel: "Add Floating VIP",
    emptyText: "No Floating HA VIPs configured.",
    makeDefault: () => ({ address: "", input_policy: "drop" }),
    renderRow: (item) => {
      const addrIn = textInput(item.address, "198.51.100.10/24");
      addrIn.addEventListener("input", () => {
        item.address = addrIn.value.trim();
      });
      const polSel = selectInput(
        [
          { value: "drop", label: "Drop Local Input" },
          { value: "allow_service", label: "Allow Service" },
        ],
        item.input_policy,
      );
      polSel.addEventListener("change", () => {
        item.input_policy = polSel.value as VipInputPolicy;
      });
      return el("div", { className: "form-grid-2 structured-row-fields" }, addrIn, polSel);
    },
  });
  const xfrmIdIn = numberInput(draft.xfrm_if_id, 1, 65535, "XFRM if_id");
  const proxyNeighEditor = buildStructuredRowsEditor<ProxyNeighborConfig>({
    items: draft.proxy_neighbors,
    addLabel: "Add Proxy ARP/NDP IP",
    emptyText: "No selective Proxy ARP/NDP entries.",
    makeDefault: () => ({ ip: "", require_unicast_route: true }),
    renderRow: (item) => {
      const ipIn = textInput(item.ip, "198.51.100.50");
      ipIn.addEventListener("input", () => {
        item.ip = ipIn.value.trim();
      });
      const routeSel = selectInput(
        [
          { value: "true", label: "Require Unicast Route (Strict)" },
          { value: "false", label: "No Unicast Route Required" },
        ],
        item.require_unicast_route ? "true" : "false",
      );
      routeSel.addEventListener("change", () => {
        item.require_unicast_route = routeSel.value === "true";
      });
      return el("div", { className: "form-grid-2 structured-row-fields" }, ipIn, routeSel);
    },
  });

  const resolveCurrentModalHostNic = (): HostInterfaceDto | null => {
    const k = kindSel.value as InterfaceKind;
    if (k === "physical" && hostNicSel.value !== NET_VIEW_CUSTOM_OPT) {
      return hostNics.find((item) => item.name === hostNicSel.value) ?? null;
    }
    const nm = nameIn.value.trim();
    if (nm) {
      return hostNics.find((item) => item.name === nm) ?? initialHostNic;
    }
    return initialHostNic;
  };

  const dhcpLeaseBanner = el("div", { className: "alert-row alert-row-info" });
  const dhcpHaWarnBanner = el(
    "div",
    { className: "alert-row alert-row-warn" },
    el(
      "span",
      null,
      "Note: Floating HA VIPs normally require a static ISP subnet rather than DHCPv4.",
    ),
  );

  // Sync host NIC dropdown selection -> Name / MTU / MAC-PCI / Addressing Mode
  let lastAutoName = draft.name;
  let lastAutoV4 = staticV4In.value;
  let lastAutoV4Gw = v4GatewayIn.value;
  let lastAutoV6 = staticV6In.value;
  hostNicSel.addEventListener("change", () => {
    const selectedName = hostNicSel.value;
    if (selectedName === NET_VIEW_CUSTOM_OPT) {
      refreshDhcpLeaseBanner();
      return;
    }
    const h = hostNics.find((item) => item.name === selectedName);
    if (!h) return;
    if (!nameIn.value.trim() || nameIn.value.trim() === lastAutoName || hostNics.some((x) => x.name === nameIn.value.trim())) {
      nameIn.value = h.name;
      lastAutoName = h.name;
    }
    if (h.mtu && h.mtu >= 68) {
      mtuIn.value = String(h.mtu);
    }
    const hw = netViewPreferredHwMatch(h);
    if (hw) pciIn.value = hw;
    if (!existing) {
      const untouchedV4 = !staticV4In.value.trim() || staticV4In.value.trim() === lastAutoV4;
      const untouchedGw = !v4GatewayIn.value.trim() || v4GatewayIn.value.trim() === lastAutoV4Gw;
      const untouchedV6 = !staticV6In.value.trim() || staticV6In.value.trim() === lastAutoV6;
      if (hostHasDynamicIpv4Only(h) && untouchedV4) {
        ipv4ModeSel.value = "dhcp4";
        staticV4In.value = "";
        lastAutoV4 = "";
        if (untouchedGw) {
          v4GatewayIn.value = "";
          lastAutoV4Gw = "";
        }
      } else {
        const permV4 = hostPermanentAddresses(h).filter(isIpv4String).join(", ");
        if (permV4 && untouchedV4) {
          ipv4ModeSel.value = "static";
          staticV4In.value = permV4;
          lastAutoV4 = permV4;
          if (untouchedGw && h.ipv4_gateway) {
            v4GatewayIn.value = h.ipv4_gateway;
            lastAutoV4Gw = h.ipv4_gateway;
          }
        }
      }
      const permV6 = hostPermanentAddresses(h).filter(isIpv6String).join(", ");
      if (permV6 && untouchedV6) {
        ipv6ModeSel.value = "static";
        staticV6In.value = permV6;
        lastAutoV6 = permV6;
      }
    }
    syncVisibility();
  });

  // Bond fields + interactive physical NIC slave picker
  const bondModeSel = selectInput(
    [
      { value: "802.3ad", label: "802.3ad (LACP)" },
      { value: "active_backup", label: "Active-Backup" },
      { value: "balance_xor", label: "Balance-XOR" },
    ],
    draft.bond?.mode ?? "802.3ad",
  );
  const bondHashSel = selectInput(
    [
      { value: "layer3+4", label: "layer3+4 (recommended)" },
      { value: "layer2+3", label: "layer2+3" },
      { value: "layer2", label: "layer2" },
    ],
    draft.bond?.xmit_hash_policy ?? "layer3+4",
  );
  const bondLacpSel = selectInput(
    [
      { value: "fast", label: "Fast (1s)" },
      { value: "slow", label: "Slow (30s)" },
    ],
    draft.bond?.lacp_rate ?? "fast",
  );
  const selectedSlaves = new Set<string>(draft.bond?.slaves ?? []);
  const bondSlavesIn = textInput(
    (draft.bond?.slaves ?? []).join(", "),
    hostNics.filter((h) => !h.is_virtual).map((h) => h.name).join(", ") || "eth0, eth1",
  );
  const slaveCandidates: Array<{ name: string; meta: string }> = [];
  const seenSlave = new Set<string>();
  for (const h of hostNics) {
    if (h.is_virtual) continue;
    seenSlave.add(h.name);
    slaveCandidates.push({ name: h.name, meta: `${h.operstate} · ${h.mac}` });
  }
  for (const i of ifaces) {
    if (i.kind === "physical" && !seenSlave.has(i.name)) {
      seenSlave.add(i.name);
      slaveCandidates.push({ name: i.name, meta: "configured" });
    }
  }
  const slaveChips = el("div", { className: "nic-picker-list" });
  const slaveCheckboxes = new Map<string, HTMLInputElement>();
  for (const cand of slaveCandidates) {
    const cb = el("input", {
      type: "checkbox",
      checked: selectedSlaves.has(cand.name),
      onChange: () => {
        const current = new Set(parseCsvList(bondSlavesIn.value));
        if (cb.checked) current.add(cand.name);
        else current.delete(cand.name);
        bondSlavesIn.value = Array.from(current).join(", ");
      },
    });
    slaveCheckboxes.set(cand.name, cb);
    slaveChips.appendChild(
      el(
        "label",
        { className: "nic-chip" },
        cb,
        el("strong", { className: "mono" }, cand.name),
        el("span", { className: "nic-chip-meta" }, cand.meta),
      ),
    );
  }
  bondSlavesIn.addEventListener("input", () => {
    const current = new Set(parseCsvList(bondSlavesIn.value));
    for (const [nm, cb] of slaveCheckboxes.entries()) {
      cb.checked = current.has(nm);
    }
  });
  const bondMinLinksIn = numberInput(draft.bond?.min_links ?? 1, 1, 16);
  const bondMiimonIn = numberInput(draft.bond?.miimon_ms ?? 100, 10, 5000);

  // ERSPAN fields
  const erspanVerSel = selectInput(
    [
      { value: "2", label: "ERSPAN v2 (default)" },
      { value: "1", label: "ERSPAN v1" },
    ],
    String(draft.erspan?.version ?? 2),
  );
  const erspanRemoteIn = textInput(draft.erspan?.remote_ip ?? "", "10.251.0.10");
  const erspanEgressIn = textInput(draft.erspan?.egress_interface ?? "", "vrf-telemetry");
  const erspanSessIn = numberInput(draft.erspan?.session_id ?? 1, 0, 1023);

  // WireGuard inline fields (for kind === "wireguard")
  const wgPortIn = numberInput(draft.wireguard?.listen_port ?? 51820, 1, 65535);
  const wgFwmarkIn = numberInput(draft.wireguard?.fwmark ?? 0, 0, 65535);
  const wgKeyRefIn = textInput(draft.wireguard?.private_key_ref ?? "", "/etc/firewall/keys/wg0.key");
  const wgSnatVipIn = textInput(draft.wireguard?.external_snat_vip ?? "", "Floating VIP in HA (opt.)");
  const wgEgressIn = textInput(draft.wireguard?.egress_wan_interface ?? "", "wan0 (opt.)");
  const wgRpSw = toggleSwitch("Enable post-quantum Rosenpass PSK rotation", draft.wireguard?.rosenpass_enabled ?? false);

  const trunkSw = toggleSwitch("Untagged Trunk (forbids L3 IP, zone, and IPv6 link-local)", draft.untagged_trunk);
  const raSw = toggleSwitch("IPv6 RA Server (advertise LAN/VLAN prefixes)", draft.ipv6_ra_server);

  const hostNicField = fieldWrap(
    "Physical Host Port (/sys/class/net)",
    hostNicSel,
    hostNics.length > 0
      ? "Select a detected physical NIC to auto-fill name, MTU, MAC/PCI match, and live IPs."
      : "No physical NICs discovered on host; enter a custom interface name below.",
  );
  const nameField = fieldWrap("Interface Name *", nameIn, "Linux kernel interface name (1..15 chars).");
  const kindField = fieldWrap("Interface Type *", kindSel);
  const zoneField = fieldWrap("Security Zone", zoneSel);
  const mtuField = fieldWrap("MTU (bytes)", mtuIn, "Cascading MTU overhead is enforced for QinQ/PPPoE.");
  const parentField = fieldWrap("Parent Interface", parentSel);
  const vlanField = fieldWrap("VLAN ID (1..4094)", vlanIn);
  const vrfTblField = fieldWrap("VRF Table ID", vrfTblIn);
  const xfrmIdField = fieldWrap("XFRM if_id (IPsec)", xfrmIdIn);
  const masterVrfField = fieldWrap("Master VRF (binding)", masterVrfSel);
  const masterBridgeField = fieldWrap("Master Bridge (slave port)", masterBridgeSel);
  const pciField = fieldWrap("PCI / MAC Match", pciIn, "Unicast MAC (aa:bb:cc:dd:ee:ff) or PCI BDF (0000:01:00.0).");
  const proxyNeighField = fieldWrap(
    "Selective Proxy ARP/NDP Neighbors (NTF_PROXY)",
    proxyNeighEditor.root,
    "Each entry configures a specific IPv4/IPv6 proxy neighbor with explicit unicast route requirement.",
  );

  const bondSection = el(
    "div",
    { className: "card" },
    el("div", { className: "card-title" }, "LAG / Bond Aggregation Settings"),
    slaveCandidates.length > 0
      ? fieldWrap(
          "Select Physical Slave Ports (auto-registered in Interface DAG if unmanaged)",
          slaveChips,
        )
      : null,
    el(
      "div",
      { className: "form-grid" },
      fieldWrap("Bond Mode", bondModeSel),
      fieldWrap("Transmit Hash Policy", bondHashSel),
      fieldWrap("LACP Rate", bondLacpSel),
      fieldWrap("Slave Ports (comma-separated)", bondSlavesIn),
      fieldWrap("Min Links (for HA Sync Group)", bondMinLinksIn),
      fieldWrap("MII Monitor (ms)", bondMiimonIn),
    ),
  );

  const erspanSection = el(
    "div",
    { className: "card" },
    el("div", { className: "card-title" }, "ERSPAN Settings"),
    el(
      "div",
      { className: "form-grid" },
      fieldWrap("ERSPAN Version", erspanVerSel),
      fieldWrap("Remote Collector IP", erspanRemoteIn),
      fieldWrap("Egress Interface", erspanEgressIn),
      fieldWrap("Session ID (0..1023)", erspanSessIn),
    ),
  );

  const wireguardSection = el(
    "div",
    { className: "card form-stack" },
    el(
      "div",
      { className: "card-head" },
      el("div", { className: "card-title" }, "WireGuard Tunnel Settings"),
      badge(`Peers: ${draft.wireguard?.peers.length ?? 0}`, "mono"),
    ),
    el(
      "div",
      { className: "form-grid" },
      fieldWrap("UDP Listen Port *", wgPortIn),
      fieldWrap("FWMark", wgFwmarkIn),
      fieldWrap("Private Key Reference", wgKeyRefIn),
      fieldWrap("External SNAT VIP (HA)", wgSnatVipIn),
      fieldWrap("Egress WAN Interface", wgEgressIn),
    ),
    wgRpSw.root,
    el("p", { className: "cell-sub" }, "Manage WireGuard peers under VPN & HA -> WireGuard."),
  );

  const staticV4Fields = el(
    "div",
    { className: "form-grid-2" },
    fieldWrap(
      "Static IPv4 Address(es) (CIDR)",
      staticV4In,
      "Comma-separated CIDR(s), e.g. 203.0.113.2/24",
    ),
    fieldWrap(
      "IPv4 Default Gateway (optional — WAN / Mgmt)",
      v4GatewayIn,
      "Automatically creates/updates the 0.0.0.0/0 static route for this interface.",
    ),
  );
  const dhcpV4AliasField = fieldWrap(
    "Secondary Static IPv4 Aliases (CIDR, optional)",
    dhcpV4AliasIn,
    "Retained for hybrid interfaces that combine DHCPv4 with extra static IPv4 aliases.",
  );
  const staticV6Fields = el(
    "div",
    { className: "form-grid-2" },
    fieldWrap(
      "Static IPv6 Address(es) (CIDR)",
      staticV6In,
      "Comma-separated CIDR(s), e.g. 2001:db8::1/64",
    ),
    fieldWrap(
      "IPv6 Default Gateway (optional — ::/0)",
      v6GatewayIn,
      "Automatically creates/updates the ::/0 static route for this interface.",
    ),
  );
  const slaacInfoBanner = el(
    "div",
    { className: "alert-row alert-row-info" },
    el(
      "span",
      null,
      "WAN IPv6 SLAAC / DHCPv6 enabled: accepts ISP Router Advertisements (ICMPv6 134) and DHCPv6 (UDP 546/547).",
    ),
  );

  const l3Section = el(
    "div",
    { className: "card form-stack" },
    el("div", { className: "card-title" }, "Layer-3 IPv4 & IPv6 Addressing"),
    el(
      "div",
      { className: "form-grid-2" },
      fieldWrap("IPv4 Addressing Mode", ipv4ModeSel),
      fieldWrap("IPv6 Addressing Mode", ipv6ModeSel),
    ),
    staticV4Fields,
    dhcpLeaseBanner,
    dhcpHaWarnBanner,
    dhcpV4AliasField,
    staticV6Fields,
    slaacInfoBanner,
    raSw.root,
    fieldWrap("Floating HA VIPs (Used for NAT / VPN in HA Clusters)", vipsEditor.root),
  );
  const toggleSection = el("div", { className: "form-stack" }, trunkSw.root);

  const refreshDhcpLeaseBanner = () => {
    clearEl(dhcpLeaseBanner);
    const host = resolveCurrentModalHostNic();
    const lease = detectLiveHostIpv4Lease(host, []);
    if (host && lease.cidr) {
      const text = `Active IPv4 lease on ${host.name}: ${lease.cidr}${lease.gateway ? ` · Default Gateway: ${lease.gateway}` : ""}`;
      const pinBtn = el(
        "button",
        {
          type: "button",
          className: "btn btn-xs btn-secondary",
          title: "Convert current DHCPv4 lease and gateway into permanent Static IPv4 fields",
          onClick: () => {
            ipv4ModeSel.value = "static";
            staticV4In.value = lease.cidr ?? "";
            if (lease.gateway) {
              v4GatewayIn.value = lease.gateway;
            }
            syncVisibility();
            staticV4In.focus();
            showToast(
              "Lease copied into Static IPv4 fields",
              "Review the IPv4 CIDR and Default Gateway below, then save to pin permanently.",
              "info",
            );
          },
        },
        svgIcon("lock"),
        "Pin Lease as Static IPv4",
      );
      dhcpLeaseBanner.appendChild(el("span", { className: "mono" }, text));
      dhcpLeaseBanner.appendChild(el("div", { className: "alert-row-actions" }, pinBtn));
    } else {
      dhcpLeaseBanner.appendChild(
        el(
          "span",
          null,
          "DHCPv4 Client enabled: the gateway will automatically request an IPv4 lease and default route from your ISP on apply.",
        ),
      );
    }
  };

  const syncVisibility = () => {
    const k = kindSel.value as InterfaceKind;
    const isPhys = k === "physical";
    const needsParent = k === "vlan8021q" || k === "vlan8021ad" || k === "bridge_svi" || k === "pppoe" || k === "xfrm";
    const needsVlan = k === "vlan8021q" || k === "vlan8021ad" || k === "bridge_svi";
    const isVrf = k === "vrf_mgmt" || k === "vrf_telemetry" || k === "vrf_tenant";
    const canJoinBridge = k === "physical" || k === "bond" || k === "vlan8021q";
    const isBridgeSlave = canJoinBridge && masterBridgeSel.value !== "";
    const isTrunk = !(isVrf || k === "bridge" || k === "erspan") && trunkSw.input.checked;
    const hideL3 = isVrf || k === "bridge" || k === "erspan" || k === "vlan8021ad" || isBridgeSlave || isTrunk;
    const ipv4Mode = ipv4ModeSel.value as Ipv4AddressMode;
    const ipv6Mode = ipv6ModeSel.value as Ipv6AddressMode;

    hostNicField.classList.toggle("hidden", !isPhys);
    pciField.classList.toggle("hidden", !isPhys);
    zoneField.classList.toggle("hidden", hideL3);
    parentField.classList.toggle("hidden", !needsParent);
    vlanField.classList.toggle("hidden", !needsVlan);
    vrfTblField.classList.toggle("hidden", !isVrf);
    xfrmIdField.classList.toggle("hidden", k !== "xfrm");
    masterVrfField.classList.toggle("hidden", isVrf || k === "bridge" || k === "erspan");
    masterBridgeField.classList.toggle("hidden", !canJoinBridge);
    proxyNeighField.classList.toggle("hidden", hideL3);
    l3Section.classList.toggle("hidden", hideL3);
    staticV4Fields.classList.toggle("hidden", ipv4Mode !== "static");
    dhcpLeaseBanner.classList.toggle("hidden", ipv4Mode !== "dhcp4");
    dhcpHaWarnBanner.classList.toggle(
      "hidden",
      ipv4Mode !== "dhcp4" || vipsEditor.getItems().every((v) => !v.address.trim()),
    );
    dhcpV4AliasField.classList.toggle(
      "hidden",
      ipv4Mode !== "dhcp4" || (!hasInitialHybridV4Alias && !dhcpV4AliasIn.value.trim()),
    );
    staticV6Fields.classList.toggle(
      "hidden",
      ipv6Mode !== "static" && !(ipv6Mode === "slaac" && staticV6In.value.trim().length > 0),
    );
    slaacInfoBanner.classList.toggle("hidden", ipv6Mode !== "slaac");
    raSw.root.classList.toggle("hidden", ipv6Mode === "disabled" && !raSw.input.checked);
    toggleSection.classList.toggle("hidden", isVrf || k === "bridge" || k === "erspan");
    bondSection.classList.toggle("hidden", k !== "bond");
    erspanSection.classList.toggle("hidden", k !== "erspan");
    wireguardSection.classList.toggle("hidden", k !== "wireguard");

    if (!hideL3 && ipv4Mode === "dhcp4") {
      refreshDhcpLeaseBanner();
    }

    if (needsParent) {
      const prevParent = parentSel.value;
      clearEl(parentSel);
      for (const opt of buildParentOptions(k)) {
        const o = document.createElement("option");
        o.value = opt.value;
        o.textContent = opt.label;
        if (opt.value === prevParent) o.selected = true;
        parentSel.appendChild(o);
      }
    }
    if (k === "vrf_mgmt") {
      vrfTblIn.value = "250";
      vrfTblIn.readOnly = true;
    } else if (k === "vrf_telemetry") {
      vrfTblIn.value = "251";
      vrfTblIn.readOnly = true;
    } else if (k === "vrf_tenant") {
      vrfTblIn.readOnly = false;
      if (!vrfTblIn.value.trim() || vrfTblIn.value === "250" || vrfTblIn.value === "251") {
        vrfTblIn.value = "1000";
      }
    } else {
      vrfTblIn.readOnly = false;
    }
  };
  kindSel.addEventListener("change", syncVisibility);
  ipv4ModeSel.addEventListener("change", syncVisibility);
  ipv6ModeSel.addEventListener("change", syncVisibility);
  trunkSw.input.addEventListener("change", syncVisibility);
  masterBridgeSel.addEventListener("change", syncVisibility);
  nameIn.addEventListener("input", () => {
    if (ipv4ModeSel.value === "dhcp4") refreshDhcpLeaseBanner();
  });
  syncVisibility();

  const basicTab = el(
    "div",
    { className: "form-stack" },
    el(
      "div",
      { className: "form-grid" },
      kindField,
      hostNicField,
      nameField,
      zoneField,
      mtuField,
      parentField,
      vlanField,
    ),
    l3Section,
    toggleSection,
    bondSection,
    erspanSection,
    wireguardSection,
  );
  const advTab = el(
    "div",
    { className: "form-stack" },
    el(
      "div",
      { className: "form-grid" },
      vrfTblField,
      xfrmIdField,
      masterVrfField,
      masterBridgeField,
      pciField,
    ),
    proxyNeighField,
  );

  openDrawer({
    title: existing ? `Edit Interface ${existing.name}` : "New Network Interface",
    subtitle: "Declarative Interface DAG: Physical NIC -> Bond -> VLAN/QinQ -> Bridge/SVI / VRF / VPN",
    wide: true,
    sections: { basic: basicTab, advanced: advTab },
    onSubmit: () => {
      const name = nameIn.value.trim();
      if (!name) {
        showModalError("Enter an interface name.");
        return false;
      }
      if (name.length > 15) {
        showModalError("Linux interface name must be at most 15 characters.");
        return false;
      }
      const kind = kindSel.value as InterfaceKind;
      const dup = appState.workingConfig.node_local.interfaces.some(
        (it, i) => it.name === name && i !== index,
      );
      if (dup) {
        showModalError(`Interface "${name}" already exists in candidate.`);
        return false;
      }

      const floating_vips: FloatingVipConfig[] = vipsEditor
        .getItems()
        .map((v) => ({ address: v.address.trim(), input_policy: v.input_policy }))
        .filter((v) => v.address.length > 0);
      const isVrf = kind === "vrf_mgmt" || kind === "vrf_telemetry" || kind === "vrf_tenant";
      const canJoinBridge = kind === "physical" || kind === "bond" || kind === "vlan8021q";
      const needsParent = kind === "vlan8021q" || kind === "vlan8021ad" || kind === "bridge_svi" || kind === "pppoe" || kind === "xfrm";
      const needsVlan = kind === "vlan8021q" || kind === "vlan8021ad" || kind === "bridge_svi";
      const isBridgeSlave = canJoinBridge && masterBridgeSel.value !== "";
      const isTrunk = !(isVrf || kind === "bridge" || kind === "erspan") && trunkSw.input.checked;
      const hideL3 = isVrf || kind === "bridge" || kind === "erspan" || kind === "vlan8021ad" || isBridgeSlave || isTrunk;
      const parentVal = needsParent ? parentSel.value.trim() || null : null;
      const bondSlaves = kind === "bond" ? parseCsvList(bondSlavesIn.value) : [];

      if ((kind === "wireguard" || kind === "xfrm") && !zoneSel.value) {
        showModalError(`Interfaces of kind "${kind}" must be assigned to a Security Zone.`);
        return false;
      }
      if (needsParent && !parentVal) {
        showModalError(`Interfaces of kind "${kind}" require a parent interface.`);
        return false;
      }
      let vlanId: number | null = null;
      if (needsVlan) {
        const parsedVlan = parseIntOr(vlanIn.value, -1);
        if (parsedVlan < 1 || parsedVlan > 4094) {
          showModalError(`VLAN ID for "${kind}" must be an integer between 1 and 4094.`);
          return false;
        }
        vlanId = parsedVlan;
      }
      let vrfTableId: number | null = null;
      if (kind === "vrf_mgmt") {
        vrfTableId = 250;
      } else if (kind === "vrf_telemetry") {
        vrfTableId = 251;
      } else if (kind === "vrf_tenant") {
        const parsedTbl = parseIntOr(vrfTblIn.value, -1);
        if (parsedTbl < 1000 || parsedTbl > 1999) {
          showModalError("VRF Tenant table ID must be in the range 1000..1999.");
          return false;
        }
        vrfTableId = parsedTbl;
      }
      let erspanCfg: InterfaceConfig["erspan"] = null;
      if (kind === "erspan") {
        const remoteIp = erspanRemoteIn.value.trim();
        const egressIf = erspanEgressIn.value.trim();
        const sessId = parseIntOr(erspanSessIn.value, -1);
        if (!remoteIp || !egressIf || sessId < 0 || sessId > 1023) {
          showModalError("ERSPAN requires Remote Collector IP, Egress Interface, and Session ID (0..1023).");
          return false;
        }
        erspanCfg = {
          version: parseIntOr(erspanVerSel.value, 2),
          remote_ip: remoteIp,
          egress_interface: egressIf,
          session_id: sessId,
        };
      }
      if (kind === "wireguard") {
        const wgPort = parseIntOr(wgPortIn.value, -1);
        if (wgPort < 1 || wgPort > 65535) {
          showModalError("WireGuard listen port must be an integer between 1 and 65535.");
          return false;
        }
        if (wgRpSw.input.checked && (draft.wireguard?.peers ?? []).some((p) => !p.rosenpass_peer_id || !/^[A-Za-z0-9_-]{1,64}$/.test(p.rosenpass_peer_id))) {
          showModalError("All WireGuard peers must have a valid Rosenpass Peer ID before enabling Rosenpass.");
          return false;
        }
      }

      const ipv4Mode = ipv4ModeSel.value as Ipv4AddressMode;
      const ipv6Mode = ipv6ModeSel.value as Ipv6AddressMode;
      const v4Cidrs: string[] = [];
      const v6Cidrs: string[] = [];
      const v4Gw = v4GatewayIn.value.trim();
      const v6Gw = v6GatewayIn.value.trim();

      if (!hideL3) {
        if (ipv4Mode === "static") {
          for (const raw of parseCsvList(staticV4In.value)) {
            if (!isValidIpv4Cidr(raw)) {
              showModalError(
                `Invalid Static IPv4 CIDR "${raw}". Include prefix length, e.g. 203.0.113.2/24.`,
              );
              return false;
            }
            v4Cidrs.push(raw);
          }
          if (v4Gw && !isValidIpv4Addr(v4Gw)) {
            showModalError(`Invalid IPv4 Default Gateway "${v4Gw}". Enter an IPv4 address without /prefix, e.g. 203.0.113.1.`);
            return false;
          }
        } else if (ipv4Mode === "dhcp4") {
          for (const raw of parseCsvList(dhcpV4AliasIn.value)) {
            if (!isValidIpv4Cidr(raw)) {
              showModalError(
                `Invalid secondary Static IPv4 CIDR "${raw}". Include prefix length, e.g. 192.0.2.2/24.`,
              );
              return false;
            }
            v4Cidrs.push(raw);
          }
        }
        if (ipv6Mode === "static" || (ipv6Mode === "slaac" && staticV6In.value.trim().length > 0)) {
          for (const raw of parseCsvList(staticV6In.value)) {
            if (!isValidIpv6Cidr(raw)) {
              showModalError(
                `Invalid Static IPv6 CIDR "${raw}". Include prefix length, e.g. 2001:db8::1/64.`,
              );
              return false;
            }
            v6Cidrs.push(raw);
          }
          if (ipv6Mode === "static" && v6Gw && !isValidIpv6Addr(v6Gw)) {
            showModalError(`Invalid IPv6 Default Gateway "${v6Gw}". Enter an IPv6 address without /prefix.`);
            return false;
          }
        }
      }

      const next: InterfaceConfig = {
        ...draft,
        name,
        kind,
        zone: hideL3 ? null : zoneSel.value || null,
        mtu: parseIntOr(mtuIn.value, 1500),
        parent: parentVal,
        vlan_id: vlanId,
        vrf_table_id: vrfTableId,
        master_vrf: !isVrf && kind !== "bridge" && kind !== "erspan" ? masterVrfSel.value || null : null,
        master_bridge: canJoinBridge ? masterBridgeSel.value || null : null,
        pci_or_mac_match: kind === "physical" ? pciIn.value.trim() || null : null,
        node_addresses: hideL3 ? [] : [...v4Cidrs, ...v6Cidrs],
        floating_vips: hideL3 ? [] : floating_vips,
        untagged_trunk: isTrunk,
        dhcp4_client: !hideL3 && ipv4Mode === "dhcp4",
        wan_slaac: !hideL3 && ipv6Mode === "slaac",
        ipv6_ra_server: !hideL3 && raSw.input.checked,
        xfrm_if_id: kind === "xfrm" && xfrmIdIn.value.trim() ? parseIntOr(xfrmIdIn.value, 1) : null,
        proxy_neighbors: hideL3
          ? []
          : proxyNeighEditor
              .getItems()
              .map((p) => ({ ip: p.ip.trim(), require_unicast_route: p.require_unicast_route }))
              .filter((p) => p.ip.length > 0),
        bond:
          kind === "bond"
            ? {
                mode: bondModeSel.value as BondMode,
                slaves: bondSlaves,
                xmit_hash_policy: bondHashSel.value as BondXmitHashPolicy,
                lacp_rate: bondLacpSel.value as LacpRate,
                miimon_ms: parseIntOr(bondMiimonIn.value, 100),
                min_links: parseIntOr(bondMinLinksIn.value, 1),
              }
            : null,
        erspan: erspanCfg,
        wireguard:
          kind === "wireguard"
            ? {
                listen_port: parseIntOr(wgPortIn.value, 51820),
                fwmark: parseIntOr(wgFwmarkIn.value, 0),
                rosenpass_enabled: wgRpSw.input.checked,
                private_key_ref: wgKeyRefIn.value.trim() || null,
                external_snat_vip: wgSnatVipIn.value.trim() || null,
                egress_wan_interface: wgEgressIn.value.trim() || null,
                peers: draft.wireguard?.peers ?? [],
              }
            : null,
      };
      mutateConfig((cfg) => {
        if (existing && index !== null && existing.name !== name) {
          renameInterfaceAcrossConfig(cfg, existing.name, name);
        }
        // Auto-register any selected unmanaged host physical NIC referenced as parent or bond slave
        const autoAddPhysicalIfMissing = (physName: string, clearL3: boolean) => {
          if (cfg.node_local.interfaces.some((i) => i.name === physName)) return;
          const host = hostNics.find((h) => h.name === physName);
          if (!host) return;
          const phys = makeDefaultInterface(host.name);
          phys.mtu = Math.max(host.mtu ?? 1500, next.mtu);
          phys.pci_or_mac_match = netViewPreferredHwMatch(host);
          if (!clearL3) {
            if (hostHasDynamicIpv4Only(host)) {
              phys.dhcp4_client = true;
            } else {
              const perm = hostPermanentAddresses(host);
              if (perm.length > 0) phys.node_addresses = perm;
            }
          }
          cfg.node_local.interfaces.push(phys);
        };
        if (parentVal) {
          autoAddPhysicalIfMissing(parentVal, false);
        }
        for (const slave of bondSlaves) {
          autoAddPhysicalIfMissing(slave, true);
        }

        if (index !== null) cfg.node_local.interfaces[index] = next;
        else cfg.node_local.interfaces.push(next);

        // Sync inline IPv4 / IPv6 Default Gateway with node_local.static_routes
        const targetVrfTbl = resolveIfaceVrfTableId(next.master_vrf, cfg.node_local.interfaces);
        const curV4Def = findIfaceDefaultStaticRoute(
          cfg.node_local.static_routes,
          name,
          "ipv4",
          targetVrfTbl,
        );
        if (!hideL3 && ipv4Mode === "static" && v4Gw) {
          const r: StaticRouteConfig = {
            destination: "0.0.0.0/0",
            gateway: v4Gw,
            interface: name,
            table_id: targetVrfTbl,
            metric: curV4Def?.route.metric ?? 100,
          };
          if (curV4Def) cfg.node_local.static_routes[curV4Def.index] = r;
          else cfg.node_local.static_routes.push(r);
        } else if (curV4Def && (hadInitialV4DefaultRoute || ipv4Mode === "dhcp4" || hideL3)) {
          cfg.node_local.static_routes.splice(curV4Def.index, 1);
        }

        const curV6Def = findIfaceDefaultStaticRoute(
          cfg.node_local.static_routes,
          name,
          "ipv6",
          targetVrfTbl,
        );
        if (!hideL3 && ipv6Mode === "static" && v6Gw) {
          const r: StaticRouteConfig = {
            destination: "::/0",
            gateway: v6Gw,
            interface: name,
            table_id: targetVrfTbl,
            metric: curV6Def?.route.metric ?? 100,
          };
          if (curV6Def) cfg.node_local.static_routes[curV6Def.index] = r;
          else cfg.node_local.static_routes.push(r);
        } else if (curV6Def && (hadInitialV6DefaultRoute || ipv6Mode === "slaac" || hideL3)) {
          cfg.node_local.static_routes.splice(curV6Def.index, 1);
        }
      });
      showToast(`Interface ${name} saved to candidate`, "", "success");
    },
  });
}

function openZoneModal(existing: ZoneConfig | null, index: number | null): void {
  const nameIn = textInput(existing?.name ?? "", "wan, lan, dmz, guest, mgmt");
  const roleSel = selectInput(ZONE_ROLE_OPTIONS, existing?.role ?? "internal");
  const bogonsSel = selectInput(
    [
      { value: "none", label: "Disabled (none)" },
      { value: "strict", label: "Strict Fullbogons (strict — for WAN)" },
    ],
    existing?.bogons_filter ?? "none",
  );
  const intraSw = toggleSwitch(
    "Deny intra-zone traffic by default (Zero-Trust PolicyIr invariant)",
    true,
    undefined,
    "Required by PolicyIr: intra-zone traffic requires explicit allow rules.",
    { disabled: true },
  );

  openDrawer({
    title: existing ? `Security Zone "${existing.name}"` : "New Security Zone",
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Zone Name *", nameIn),
          fieldWrap("Zone Role *", roleSel),
          fieldWrap("Bogons Filter (RFC 1918/Fullbogons)", bogonsSel),
        ),
      );
      box.appendChild(intraSw.root);
    },
    onSubmit: () => {
      const name = nameIn.value.trim();
      if (!name) {
        showModalError("Enter a zone name.");
        return false;
      }
      const dup = appState.workingConfig.cluster_shared.zones.some(
        (z, i) => z.name === name && i !== index,
      );
      if (dup) {
        showModalError(`Zone "${name}" already exists.`);
        return false;
      }
      const next: ZoneConfig = {
        name,
        role: roleSel.value as ZoneRole,
        default_intra_zone_deny: true,
        bogons_filter: bogonsSel.value as BogonsFilterMode,
      };
      mutateConfig((cfg) => {
        if (existing && index !== null && existing.name !== name) {
          renameZoneAcrossConfig(cfg, existing.name, name);
        }
        if (index !== null) cfg.cluster_shared.zones[index] = next;
        else cfg.cluster_shared.zones.push(next);
      });
      showToast(
        existing && existing.name !== name ? `Zone renamed to "${name}" (references updated)` : `Zone "${name}" saved`,
        "",
        "success",
      );
    },
  });
}

function openStaticRouteModal(existing: StaticRouteConfig | null, index: number | null): void {
  const ifaces = appState.workingConfig.node_local.interfaces;
  const dstIn = textInput(existing?.destination ?? "0.0.0.0/0", "0.0.0.0/0 or 10.20.0.0/16");
  const gwIn = textInput(existing?.gateway ?? "", "198.51.100.1 (leave empty for direct)");
  const ifaceSel = selectInput(
    ifaces.length > 0
      ? ifaces.map((i) => ({ value: i.name, label: `${i.name} (${i.kind})` }))
      : [{ value: "wan0", label: "wan0" }],
    existing?.interface ?? ifaces[0]?.name ?? "wan0",
  );
  const tblIn = numberInput(existing?.table_id, 1, 4000, "main (empty)");
  const metricIn = numberInput(existing?.metric ?? 100, 1, 65535);

  openDrawer({
    title: existing ? "Edit Static Route" : "New Static Route",
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Destination Subnet (CIDR) *", dstIn),
          fieldWrap("Gateway IP", gwIn),
          fieldWrap("Egress Interface *", ifaceSel),
          fieldWrap("Routing Table (opt.)", tblIn),
          fieldWrap("Metric", metricIn),
        ),
      );
    },
    onSubmit: () => {
      const destination = dstIn.value.trim();
      if (!destination) {
        showModalError("Enter a destination CIDR (e.g. 0.0.0.0/0 or 10.20.0.0/16).");
        return false;
      }
      if (!ifaceSel.value) {
        showModalError("Select an egress interface for this static route.");
        return false;
      }
      const next: StaticRouteConfig = {
        destination,
        gateway: gwIn.value.trim() || null,
        interface: ifaceSel.value,
        table_id: tblIn.value.trim() ? parseIntOr(tblIn.value, 254) : null,
        metric: parseIntOr(metricIn.value, 100),
      };
      mutateConfig((cfg) => {
        if (index !== null) cfg.node_local.static_routes[index] = next;
        else cfg.node_local.static_routes.push(next);
      });
      showToast("Static route saved", "", "success");
    },
  });
}

function openBridgeProfileModal(existing: BridgeProfileConfig | null, index: number | null): void {
  const bridges = appState.workingConfig.node_local.interfaces.filter((i) => i.kind === "bridge");
  const bridgeIn = textInput(existing?.bridge ?? bridges[0]?.name ?? "br0", "br0");
  const fdbIn = numberInput(existing?.fdb_max_learned ?? 2048, 1, 65536);
  const macMoveIn = numberInput(existing?.mac_move_alert_threshold_per_sec ?? 20, 1, 1000);
  const mcastMaxIn = numberInput(existing?.mcast_max_groups ?? 256, 1, 16384);
  const igmpSel = selectInput([{ value: "3", label: "IGMPv3" }, { value: "2", label: "IGMPv2" }], String(existing?.igmp_version ?? 3));
  const mldSel = selectInput([{ value: "2", label: "MLDv2" }, { value: "1", label: "MLDv1" }], String(existing?.mld_version ?? 2));
  const stpTcnIn = numberInput(existing?.stp.tcn_rate_limit_pps ?? 5, 1, 100);
  const mcastSw = toggleSwitch("IGMP / MLD Multicast Snooping", existing?.multicast_snooping ?? true);
  const stpSw = toggleSwitch("RSTP 802.1w (sandboxed mstpd)", existing?.stp.enabled ?? true);
  const dropFragSw = toggleSwitch(
    "Drop IPv6 fragments at L2 (mandatory RFC 6980 PolicyIr invariant)",
    true,
    undefined,
    "Required by PolicyIr: fragmented IPv6 frames cannot bypass L2 RA/NDP guards.",
    { disabled: true },
  );
  const transpSw = toggleSwitch("Transparent Bump-in-the-Wire Mode", existing?.transparent_mode ?? false);

  openDrawer({
    title: existing ? `Bridge Profile ${existing.bridge}` : "New VLAN-aware Bridge Profile (P2)",
    wide: true,
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Bridge Name (InterfaceKind::Bridge) *", bridgeIn),
          fieldWrap("Max FDB Entries (1..65536)", fdbIn),
          fieldWrap("MAC-Flap Threshold (moves/s)", macMoveIn),
          fieldWrap("Max Multicast Groups (1..16384)", mcastMaxIn),
          fieldWrap("IGMP Version", igmpSel),
          fieldWrap("MLD Version", mldSel),
          fieldWrap("STP TCN Rate Limit (pps)", stpTcnIn),
        ),
      );
      box.appendChild(el("div", { className: "form-grid-2" }, stpSw.root, mcastSw.root, dropFragSw.root, transpSw.root));
    },
    onSubmit: () => {
      const bridge = bridgeIn.value.trim();
      if (!bridge) {
        showModalError("Enter a bridge interface name (e.g. br0).");
        return false;
      }
      const dup = appState.workingConfig.cluster_shared.bridge_profiles.some(
        (b, i) => b.bridge === bridge && i !== index,
      );
      if (dup) {
        showModalError(`Bridge profile for "${bridge}" already exists.`);
        return false;
      }
      const next: BridgeProfileConfig = {
        bridge,
        fdb_max_learned: parseIntOr(fdbIn.value, 2048),
        mac_move_alert_threshold_per_sec: parseIntOr(macMoveIn.value, 20),
        multicast_snooping: mcastSw.input.checked,
        mcast_max_groups: parseIntOr(mcastMaxIn.value, 256),
        igmp_version: parseIntOr(igmpSel.value, 3),
        mld_version: parseIntOr(mldSel.value, 2),
        drop_ipv6_fragments_in_bridge: true,
        transparent_mode: transpSw.input.checked,
        stp: {
          enabled: stpSw.input.checked,
          mode: "rstp",
          tcn_rate_limit_pps: parseIntOr(stpTcnIn.value, 5),
        },
        ports: existing?.ports ?? [],
        static_bindings: existing?.static_bindings ?? [],
      };
      mutateConfig((cfg) => {
        if (index !== null) cfg.cluster_shared.bridge_profiles[index] = next;
        else cfg.cluster_shared.bridge_profiles.push(next);
      });
      showToast(`Bridge profile ${bridge} saved`, "", "success");
    },
  });
}

function openBridgePortModal(bridgeIdx: number, existing: BridgePortSecurityConfig | null, portIdx: number | null): void {
  const base = existing ? { ...existing } : makeDefaultBridgePort("");
  const cfgIfaces = appState.workingConfig.node_local.interfaces;
  const hostNics = netViewSelectableHostNics();
  const portOptions: Array<{ value: string; label: string }> = [];
  const seenPorts = new Set<string>();
  for (const i of cfgIfaces) {
    if (i.kind === "physical" || i.kind === "bond") {
      seenPorts.add(i.name);
      portOptions.push({ value: i.name, label: `${i.name} (${i.kind}, configured)` });
    }
  }
  for (const h of hostNics) {
    if (!h.is_virtual && !seenPorts.has(h.name)) {
      seenPorts.add(h.name);
      portOptions.push({ value: h.name, label: `${h.name} (host NIC · ${h.operstate} · auto-add)` });
    }
  }
  portOptions.push({ value: NET_VIEW_CUSTOM_OPT, label: "— Custom port name —" });

  const initialSel = base.name && seenPorts.has(base.name)
    ? base.name
    : portOptions[0]?.value ?? NET_VIEW_CUSTOM_OPT;
  const portSel = selectInput(portOptions, initialSel);
  const nameIn = textInput(
    base.name || (initialSel !== NET_VIEW_CUSTOM_OPT ? initialSel : ""),
    "eth1, eth2, or bond0",
  );
  portSel.addEventListener("change", () => {
    if (portSel.value !== NET_VIEW_CUSTOM_OPT) {
      nameIn.value = portSel.value;
    }
  });
  const roleSel = selectInput([{ value: "access", label: "Access (client)" }, { value: "uplink", label: "Uplink (trusted)" }], base.role);
  const macLimIn = numberInput(base.mac_limit, 1, 4096);
  const pvidIn = numberInput(base.pvid, 1, 4094, "1");
  const vlansIn = textInput(base.allowed_vlans.join(", "), "10, 20, 30 (empty = all)");
  const mcastSel = selectInput([{ value: "never", label: "Never (0)" }, { value: "auto", label: "Auto (1)" }, { value: "permanent", label: "Permanent (2)" }], base.mcast_router);

  const daiSw = toggleSwitch("Dynamic ARP Inspection (DAI)", base.dai);
  const dhcpSnoopSw = toggleSwitch("DHCP Snooping", base.dhcp_snooping);
  const raGuardSw = toggleSwitch("IPv6 RA Guard (mitm6)", base.ra_guard);
  const ndpSw = toggleSwitch("NDP Inspection", base.ndp_inspection);
  const bpduSw = toggleSwitch("BPDU Guard", base.bpdu_guard);
  const rootSw = toggleSwitch("Root Guard", base.root_guard);
  const loopSw = toggleSwitch("Loop Guard", base.loop_guard);
  const isoSw = toggleSwitch("Port Isolation (PVLAN)", base.port_isolation);
  const trustDhcpSw = toggleSwitch("Trusted DHCP Port (Uplink)", base.trusted_dhcp);
  const trustRaSw = toggleSwitch("Trusted IPv6 RA Port", base.trusted_ra);
  const unkUniFloodSw = toggleSwitch("Unknown Unicast Flood", base.unknown_unicast_flood);
  const mcastFloodSw = toggleSwitch("Multicast Flood", base.mcast_flood);
  const bcastFloodSw = toggleSwitch("Broadcast Flood", base.bcast_flood);
  const fastLeaveSw = toggleSwitch("IGMP/MLD Fast-Leave (single-host ports only)", base.fast_leave);
  const learnLockSw = toggleSwitch("Lock MAC Learning (static FDB only)", base.learning_locked);

  openDrawer({
    title: existing ? `Bridge Port ${existing.name}` : "Add Slave Port to Bridge Profile",
    wide: true,
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Select Port (Physical / Bond)", portSel),
          fieldWrap("Port Name *", nameIn),
          fieldWrap("Port Role", roleSel),
          fieldWrap("MAC Address Limit", macLimIn),
          fieldWrap("PVID (untagged VLAN)", pvidIn),
          fieldWrap("Allowed VLANs (802.1Q)", vlansIn),
          fieldWrap("Multicast Router Mode", mcastSel),
        ),
      );
      box.appendChild(
        el(
          "div",
          { className: "form-grid-2" },
          daiSw.root,
          dhcpSnoopSw.root,
          raGuardSw.root,
          ndpSw.root,
          bpduSw.root,
          rootSw.root,
          loopSw.root,
          isoSw.root,
          trustDhcpSw.root,
          trustRaSw.root,
          unkUniFloodSw.root,
          mcastFloodSw.root,
          bcastFloodSw.root,
          fastLeaveSw.root,
          learnLockSw.root,
        ),
      );
    },
    onSubmit: () => {
      const name = nameIn.value.trim();
      if (!name) {
        showModalError("Enter a bridge slave port name.");
        return false;
      }
      const next: BridgePortSecurityConfig = {
        ...base,
        name,
        role: roleSel.value as BridgePortRole,
        mac_limit: Number.parseInt(macLimIn.value, 10) || 8,
        pvid: pvidIn.value.trim() ? Number.parseInt(pvidIn.value, 10) : null,
        allowed_vlans: parseIntList(vlansIn.value),
        mcast_router: mcastSel.value as BridgeMcastRouterMode,
        dai: daiSw.input.checked,
        dhcp_snooping: dhcpSnoopSw.input.checked,
        ra_guard: raGuardSw.input.checked,
        ndp_inspection: ndpSw.input.checked,
        bpdu_guard: bpduSw.input.checked,
        root_guard: rootSw.input.checked,
        loop_guard: loopSw.input.checked,
        port_isolation: isoSw.input.checked,
        trusted_dhcp: trustDhcpSw.input.checked,
        trusted_ra: trustRaSw.input.checked,
        unknown_unicast_flood: unkUniFloodSw.input.checked,
        mcast_flood: mcastFloodSw.input.checked,
        bcast_flood: bcastFloodSw.input.checked,
        fast_leave: fastLeaveSw.input.checked,
        learning_locked: learnLockSw.input.checked,
      };
      mutateConfig((cfg) => {
        const bp = cfg.cluster_shared.bridge_profiles[bridgeIdx];
        if (!bp) return;
        if (!cfg.node_local.interfaces.some((i) => i.name === name)) {
          const host = hostNics.find((h) => h.name === name);
          if (host) {
            const phys = makeDefaultInterface(host.name);
            phys.mtu = host.mtu ?? 1500;
            phys.pci_or_mac_match = netViewPreferredHwMatch(host);
            phys.master_bridge = bp.bridge;
            cfg.node_local.interfaces.push(phys);
          }
        }
        if (portIdx !== null) bp.ports[portIdx] = next;
        else bp.ports.push(next);
      });
      showToast(`Port ${name} settings saved`, "", "success");
    },
  });
}

function noOpenBridgeStaticBindingModal(
  bridgeIdx: number,
  existing: StaticBridgeBindingConfig | null,
  bindingIdx: number | null,
): void {
  const bp = appState.workingConfig.cluster_shared.bridge_profiles[bridgeIdx];
  if (!bp) return;
  const portOpts = bp.ports.length > 0
    ? bp.ports.map((p) => ({ value: p.name, label: `${p.name} (${p.role})` }))
    : [{ value: existing?.port ?? "", label: existing?.port || "— enter port name below —" }];
  const portSel = selectInput(
    [...portOpts, { value: NET_VIEW_CUSTOM_OPT, label: "— Custom port name —" }],
    existing && bp.ports.some((p) => p.name === existing.port) ? existing.port : (bp.ports[0]?.name ?? NET_VIEW_CUSTOM_OPT),
  );
  const portIn = textInput(existing?.port ?? bp.ports[0]?.name ?? "", "eth2");
  portSel.addEventListener("change", () => {
    if (portSel.value !== NET_VIEW_CUSTOM_OPT) portIn.value = portSel.value;
  });
  const macIn = textInput(existing?.mac ?? "", "aa:bb:cc:dd:ee:ff");
  const ipIn = textInput(existing?.ip ?? "", "10.0.10.50 or 2001:db8::50");

  openDrawer({
    title: existing ? `Edit Static DAI / NDP Binding (${bp.bridge})` : `New Static DAI / NDP Binding (${bp.bridge})`,
    subtitle: "Static L2 (Port, MAC, IP) entry enforced by Dynamic ARP Inspection and IPv6 NDP Inspection.",
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "form-stack" },
          fieldWrap("Bridge Member Port", portSel),
          fieldWrap("Port Name *", portIn),
          fieldWrap("Canonical MAC Address *", macIn),
          fieldWrap("IPv4 / IPv6 Address *", ipIn),
        ),
      );
    },
    onSubmit: () => {
      const port = portIn.value.trim();
      const mac = macIn.value.trim().toLowerCase().replaceAll("-", ":");
      const ip = ipIn.value.trim();
      if (!port) {
        showModalError("Select or enter a bridge member port name.");
        return false;
      }
      if (!/^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/.test(mac)) {
        showModalError("Enter a valid MAC address in canonical format (aa:bb:cc:dd:ee:ff).");
        return false;
      }
      if (!ip) {
        showModalError("Enter a valid IPv4 or IPv6 host address.");
        return false;
      }
      const next: StaticBridgeBindingConfig = { port, mac, ip };
      mutateConfig((cfg) => {
        const targetBp = cfg.cluster_shared.bridge_profiles[bridgeIdx];
        if (!targetBp) return;
        if (bindingIdx !== null) targetBp.static_bindings[bindingIdx] = next;
        else targetBp.static_bindings.push(next);
      });
      showToast(`Static binding ${mac} <-> ${ip} saved`, "", "success");
    },
  });
}

function noOpenStormControlModal(existing: StormControlInterfaceConfig | null, idx: number | null): void {
  const ifaces = appState.workingConfig.node_local.interfaces;
  const ifIn = textInput(existing?.interface ?? ifaces[0]?.name ?? "lan0");
  const bcIn = numberInput(existing?.broadcast_pps ?? 2000, 10, 100000);
  const mcIn = numberInput(existing?.multicast_pps ?? 2000, 10, 100000);
  const uuIn = numberInput(existing?.unknown_unicast_pps ?? 2000, 10, 100000);
  openDrawer({
    title: existing ? `Edit L2 Storm Control (${existing.interface})` : "Add L2 Storm Control Profile",
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Interface *", ifIn),
          fieldWrap("Broadcast (pps)", bcIn),
          fieldWrap("Multicast (pps)", mcIn),
          fieldWrap("Unknown Unicast (pps)", uuIn),
        ),
      );
    },
    onSubmit: () => {
      const item: StormControlInterfaceConfig = {
        interface: ifIn.value.trim(),
        broadcast_pps: parseIntOr(bcIn.value, 2000),
        multicast_pps: parseIntOr(mcIn.value, 2000),
        unknown_unicast_pps: parseIntOr(uuIn.value, 2000),
      };
      if (!item.interface) {
        showModalError("Enter a target interface name for L2 Storm Control.");
        return false;
      }
      mutateConfig((c) => {
        if (idx !== null) c.cluster_shared.l2_storm_control.interfaces[idx] = item;
        else c.cluster_shared.l2_storm_control.interfaces.push(item);
      });
      showToast(`L2 Storm Control saved for ${item.interface}`, "", "success");
    },
  });
}

function openTenantVrfModal(existing: TenantVrfConfig | null, index: number | null): void {
  const nameIn = textInput(existing?.name ?? "", "vrf-tenant-a");
  const vrfIdIn = numberInput(existing?.vrf_id ?? 10, 1, 4095);
  const tblIdIn = numberInput(existing?.table_id ?? 1010, 1000, 1999);
  const ifacesIn = textInput((existing?.interfaces ?? []).join(", "), "eth3, vlan100");
  const fcSw = toggleSwitch(
    "Fail-Closed Unreachable Default (ROUTE-05 PolicyIr invariant)",
    true,
    undefined,
    "Required by PolicyIr: tenant VRF routing tables always install a fail-closed unreachable default.",
    { disabled: true },
  );

  openDrawer({
    title: existing ? `VRF-Lite "${existing.name}"` : "New Tenant VRF-Lite (P2)",
    subtitle: "Automatically creates/synchronizes the paired kind=vrf_tenant interface in Node Interfaces.",
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("VRF Name *", nameIn),
          fieldWrap("VRF ID (ct zone 1..4095) *", vrfIdIn),
          fieldWrap("Routing Table (1000..1999) *", tblIdIn),
          fieldWrap("VRF Interfaces (comma-separated)", ifacesIn),
        ),
      );
      box.appendChild(fcSw.root);
    },
    onSubmit: () => {
      const name = nameIn.value.trim();
      if (!name) {
        showModalError("Enter a tenant VRF name (e.g. vrf-tenant-a).");
        return false;
      }
      if (name.length > 15) {
        showModalError("Tenant VRF name must be at most 15 characters (Linux interface name limit).");
        return false;
      }
      const vrfId = parseIntOr(vrfIdIn.value, -1);
      if (vrfId < 1 || vrfId > 4095) {
        showModalError("VRF ID (conntrack zone) must be an integer between 1 and 4095.");
        return false;
      }
      const tableId = parseIntOr(tblIdIn.value, -1);
      if (tableId < 1000 || tableId > 1999) {
        showModalError("Tenant VRF routing table ID must be in the range 1000..1999.");
        return false;
      }
      const vrfs = appState.workingConfig.cluster_shared.tenant_vrfs;
      if (vrfs.some((v, i) => i !== index && v.name === name)) {
        showModalError(`Tenant VRF "${name}" already exists.`);
        return false;
      }
      if (vrfs.some((v, i) => i !== index && v.vrf_id === vrfId)) {
        showModalError(`VRF ID ${vrfId} is already assigned to another Tenant VRF.`);
        return false;
      }
      if (vrfs.some((v, i) => i !== index && v.table_id === tableId)) {
        showModalError(`Routing table ID ${tableId} is already assigned to another Tenant VRF.`);
        return false;
      }
      const memberIfaces = parseCsvList(ifacesIn.value);
      const knownIfaces = new Set(appState.workingConfig.node_local.interfaces.map((i) => i.name));
      const missingIfaces = memberIfaces.filter((m) => !knownIfaces.has(m));
      if (missingIfaces.length > 0) {
        showModalError(`Unknown member interface(s): ${missingIfaces.join(", ")}. Add them under Interfaces first.`);
        return false;
      }
      const collidingNonVrf = appState.workingConfig.node_local.interfaces.find(
        (i) => i.name === name && i.kind !== "vrf_tenant",
      );
      if (collidingNonVrf) {
        showModalError(`Interface "${name}" already exists with kind "${collidingNonVrf.kind}". Choose another VRF name.`);
        return false;
      }
      const next: TenantVrfConfig = {
        name,
        vrf_id: vrfId,
        table_id: tableId,
        interfaces: memberIfaces,
        fail_closed_unreachable: true,
      };
      mutateConfig((cfg) => {
        if (index !== null) cfg.cluster_shared.tenant_vrfs[index] = next;
        else cfg.cluster_shared.tenant_vrfs.push(next);

        const prevName = existing?.name ?? name;
        const existingIfaceIdx = cfg.node_local.interfaces.findIndex(
          (i) => i.kind === "vrf_tenant" && (i.name === prevName || i.name === name),
        );
        if (existingIfaceIdx >= 0) {
          if (prevName !== name) {
            renameInterfaceAcrossConfig(cfg, prevName, name);
          }
          cfg.node_local.interfaces[existingIfaceIdx].name = name;
          cfg.node_local.interfaces[existingIfaceIdx].vrf_table_id = tableId;
        } else {
          const vrfIface = makeDefaultInterface(name);
          vrfIface.kind = "vrf_tenant";
          vrfIface.zone = null;
          vrfIface.vrf_table_id = tableId;
          cfg.node_local.interfaces.push(vrfIface);
        }
        // Keep master_vrf consistent for declared member interfaces
        for (const iface of cfg.node_local.interfaces) {
          if (memberIfaces.includes(iface.name)) {
            iface.master_vrf = name;
          } else if (existing && iface.master_vrf === prevName && !memberIfaces.includes(iface.name)) {
            iface.master_vrf = null;
          }
        }
      });
      showToast(`Tenant VRF ${name} saved (synced vrf_tenant interface)`, "", "success");
    },
  });
}

function openVrfLeakModal(existing: InterVrfLeakRouteConfig | null, index: number | null): void {
  const fromIn = textInput(existing?.from_vrf ?? "", "vrf-tenant-a");
  const toIn = textInput(existing?.to_vrf ?? "", "vrf-tenant-b");
  const cidrIn = textInput(existing?.destination_cidr ?? "", "10.50.0.0/24");
  const ruleIn = textInput(existing?.required_forward_rule_id ?? "", "allow_vrf_a_to_b");

  openDrawer({
    title: "Controlled Inter-VRF Route Leak",
    subtitle: "Must reference an explicit allow rule in filter_forward",
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "form-grid-2" },
          fieldWrap("From VRF (from_vrf) *", fromIn),
          fieldWrap("To VRF (to_vrf) *", toIn),
          fieldWrap("Destination Subnet (CIDR) *", cidrIn),
          fieldWrap("FORWARD Rule ID (required_forward_rule_id) *", ruleIn),
        ),
      );
    },
    onSubmit: () => {
      if (!fromIn.value.trim() || !toIn.value.trim() || !cidrIn.value.trim() || !ruleIn.value.trim()) {
        showModalError("Fill in all Inter-VRF route leak fields (From VRF, To VRF, Destination CIDR, and FORWARD Rule ID).");
        return false;
      }
      const next: InterVrfLeakRouteConfig = {
        from_vrf: fromIn.value.trim(),
        to_vrf: toIn.value.trim(),
        destination_cidr: cidrIn.value.trim(),
        required_forward_rule_id: ruleIn.value.trim(),
      };
      mutateConfig((cfg) => {
        if (index !== null) cfg.cluster_shared.inter_vrf_leaks[index] = next;
        else cfg.cluster_shared.inter_vrf_leaks.push(next);
      });
      showToast("Inter-VRF leak route saved", "", "success");
    },
  });
}

export function renderNetworkView(root: HTMLElement, actions?: NetworkViewActions): void {
  clearEl(root);
  const cfg = appState.workingConfig;
  const activeTab = appState.subTabs.network || "interfaces";
  if (activeTab === "interfaces" || activeTab === "dhcp_leases" || activeTab === "neighbors" || activeTab === "topology") {
    setWorkspaceLiveUpdater((topics) => {
      if (topics.has("runtime") || topics.has("host_ifaces") || topics.has("neighbors")) {
        renderNetworkView(root, actions);
      }
    });
  }

  root.appendChild(
    el(
      "div",
      { className: "page-header" },
      el(
        "div",
        null,
        el("h2", { className: "page-title" }, "Network, Interfaces & L2 / VRF-Lite"),
        el("p", { className: "page-sub" }, "Manage interface stack (DAG), host NIC bindings, security zones, static routes, Kea DHCPv4/v6 server, live ARP/NDP/FDB neighbors, and SVG topology"),
      ),
    ),
  );

  const liveLeases4 = appState.runtime?.dataplane?.kea_leases ?? [];
  const liveLeases6 = appState.runtime?.dataplane?.kea6_leases ?? [];
  const totalLiveLeases = liveLeases4.length + liveLeases6.length;

  root.appendChild(
    subtabBar(
      [
        { id: "interfaces", label: "Interfaces (DAG)", count: cfg.node_local.interfaces.length },
        { id: "zones", label: "Security Zones", count: cfg.cluster_shared.zones.length },
        { id: "routes", label: "Static Routes", count: cfg.node_local.static_routes.length },
        { id: "l2_bridge", label: "L2 Bridges, Relay & Flowtable", count: cfg.cluster_shared.bridge_profiles.length },
        { id: "dhcp_leases", label: "DHCP Server & Leases", count: totalLiveLeases },
        { id: "neighbors", label: "ARP / NDP / FDB", count: appState.neighbors.length },
        { id: "topology", label: "Topology Map" },
        { id: "vrf_lite", label: "VRF-Lite (P2)", count: cfg.cluster_shared.tenant_vrfs.length },
      ],
      activeTab,
      (id) => {
        setSubTab("network", id);
        if (id === "neighbors") void actions?.refreshNeighbors?.();
        if (id === "dhcp_leases") void actions?.refreshRuntimeStatus?.();
      },
    ),
  );

  if (activeTab === "interfaces") {
    const hostNics = netViewSelectableHostNics();
    const dpMode = appState.runtime?.dataplane_mode ?? "";
    const unboundPhysEntries = cfg.node_local.interfaces
      .map((iface, idx) => ({ iface, idx, host: resolveHostNicForInterface(iface, appState.hostInterfaces) }))
      .filter((entry) => entry.iface.kind === "physical" && !entry.host);

    const banners = el("div", { className: "banner-stack" });
    if (dpMode === "dev_mock") {
      banners.appendChild(
        el(
          "div",
          { className: "alert-row alert-row-info" },
          el(
            "span",
            null,
            "Sandbox / Mock Dataplane Active (FW_DEV_MOCK_DATAPLANE=1): Policies are validated and cryptographically signed in the control plane, while Linux kernel interfaces, IP addresses, and routes remain untouched until firewall-privileged runs.",
          ),
        ),
      );
    } else if (dpMode === "broker_unreachable") {
      banners.appendChild(
        el(
          "div",
          { className: "alert-row alert-row-warn" },
          el(
            "span",
            null,
            "Privileged Dataplane Broker Unreachable: Start firewall-privileged to reconcile interfaces and nftables in the Linux kernel.",
          ),
        ),
      );
    }
    if (unboundPhysEntries.length > 0) {
      banners.appendChild(
        el(
          "div",
          { className: "alert-row alert-row-warn" },
          el(
            "span",
            null,
            `Unbound physical interfaces (${unboundPhysEntries.map((e) => e.iface.name).join(", ")}): These entries do not match any NIC in /sys/class/net (${hostNics.filter((h) => !h.is_virtual).map((h) => h.name).join(", ") || "none detected"}). Bind them to real host adapters or remove unused template stubs.`,
          ),
          hostNics.length > 0
            ? el(
                "div",
                { className: "alert-row-actions" },
                el(
                  "button",
                  {
                    type: "button",
                    className: "btn btn-xs btn-primary mutating-btn",
                    onClick: () => netViewOpenBindHostNicModal(unboundPhysEntries[0].idx),
                  },
                  `Bind ${unboundPhysEntries[0].iface.name} to Host NIC`,
                ),
              )
            : null,
        ),
      );
    }
    if (banners.childNodes.length > 0) {
      root.appendChild(banners);
    }

    const dpBadge =
      dpMode === "privileged_broker" || dpMode === "direct_netlink"
        ? badge("Kernel Netlink Active", "success")
        : dpMode === "dev_mock"
          ? badge("Mock Dataplane (Dev)", "primary")
          : dpMode === "broker_unreachable"
            ? badge("Broker Offline", "warn")
            : null;

    const card = el(
      "section",
      { className: "card" },
      el(
        "div",
        { className: "card-head" },
        el(
          "div",
          { className: "inline-status-row" },
          el("div", { className: "card-title" }, "Node Network Interfaces"),
          dpBadge,
        ),
        el(
          "button",
          {
            type: "button",
            className: "btn btn-sm btn-primary mutating-btn",
            onClick: () => openInterfaceModal(null, null),
          },
          svgIcon("plus"),
          "Add Interface",
        ),
      ),
    );

    if (cfg.node_local.interfaces.length === 0) {
      card.appendChild(emptyState("No interfaces configured", "Configure a discovered physical NIC below or add Bond, VLAN, Bridge/SVI, VRF, or VPN interfaces."));
    } else {
      const tbody = el("tbody");
      cfg.node_local.interfaces.forEach((iface, idx) => {
        const host = resolveHostNicForInterface(iface, appState.hostInterfaces);
        const flags: string[] = [];
        if (iface.dhcp4_client) flags.push("DHCPv4");
        if (iface.wan_slaac) flags.push("SLAAC");
        if (iface.ipv6_ra_server) flags.push("RA-Srv");
        if (iface.untagged_trunk) flags.push("Trunk");
        if (iface.master_bridge) flags.push(`br:${iface.master_bridge}`);
        if (iface.master_vrf) flags.push(`vrf:${iface.master_vrf}`);

        const hostStatusCell = (() => {
          if (host) {
            const isUp = host.carrier === true || host.operstate === "up";
            const liveIps = host.addresses ?? [];
            const ipDiffers =
              liveIps.length > 0 &&
              liveIps.some((ip) => !iface.node_addresses.includes(ip));
            return el(
              "div",
              { className: "cell-stack" },
              el(
                "div",
                { className: "inline-status-row" },
                el("span", { className: isUp ? "port-led led-up" : "port-led led-down" }),
                badge(isUp ? `UP · ${netViewFormatSpeed(host)}` : host.operstate.toUpperCase(), isUp ? "success" : "neutral"),
                host.name !== iface.name ? badge(`→ ${host.name}`, "primary") : null,
              ),
              el(
                "span",
                { className: "cell-sub mono" },
                `${host.mac}${host.driver ? ` · ${host.driver}` : ""}`,
              ),
              ipDiffers
                ? el("span", { className: "cell-sub mono" }, `OS IP: ${liveIps.join(", ")}`)
                : null,
            );
          }
          if (iface.kind === "physical") {
            return el(
              "div",
              { className: "cell-stack" },
              el(
                "div",
                { className: "inline-status-row" },
                badge("Missing on Host", "warn"),
                hostNics.length > 0
                  ? el(
                      "button",
                      {
                        type: "button",
                        className: "btn btn-xs btn-secondary mutating-btn",
                        onClick: () => netViewOpenBindHostNicModal(idx),
                      },
                      "Bind NIC",
                    )
                  : null,
              ),
              iface.pci_or_mac_match
                ? el("span", { className: "cell-sub mono" }, `Match: ${iface.pci_or_mac_match}`)
                : el("span", { className: "cell-sub" }, "Not found in /sys/class/net"),
            );
          }
          return el(
            "div",
            { className: "cell-stack" },
            badge(dpMode === "dev_mock" ? "Staged (Mock)" : "Pending Apply", dpMode === "dev_mock" ? "neutral" : "primary"),
            el("span", { className: "cell-sub" }, "Created via rtnetlink on apply"),
          );
        })();

        const liveLease = iface.dhcp4_client
          ? detectLiveHostIpv4Lease(host, iface.node_addresses)
          : { cidr: null, gateway: null, isDynamic: false };
        const ifaceVrfTbl = resolveIfaceVrfTableId(iface.master_vrf, cfg.node_local.interfaces);
        const staticDefGw = findIfaceDefaultStaticRoute(
          cfg.node_local.static_routes,
          iface.name,
          "ipv4",
          ifaceVrfTbl,
        )?.route.gateway;

        tbody.appendChild(
          el(
            "tr",
            null,
            el("td", { className: "mono" }, el("strong", null, iface.name)),
            el("td", null, badge(iface.kind, iface.kind === "wireguard" || iface.kind === "bridge" ? "purple" : "primary")),
            el("td", null, hostStatusCell),
            el("td", null, iface.zone ? badge(iface.zone, "success") : el("span", { className: "muted" }, "—")),
            el("td", { className: "mono" }, iface.parent ? `${iface.parent}${iface.vlan_id ? `.${iface.vlan_id}` : ""}` : "—"),
            el("td", { className: "mono" }, String(iface.mtu)),
            el(
              "td",
              { className: "mono" },
              el(
                "div",
                { className: "cell-stack" },
                iface.dhcp4_client
                  ? el(
                      "div",
                      { className: "inline-status-row" },
                      badge("DHCPv4", liveLease.cidr ? "success" : "primary"),
                      el("span", null, liveLease.cidr ?? "awaiting lease"),
                    )
                  : null,
                iface.node_addresses.length > 0
                  ? el("span", null, iface.node_addresses.join(", "))
                  : !iface.dhcp4_client
                    ? el("span", null, "—")
                    : null,
                staticDefGw
                  ? el("span", { className: "cell-sub" }, `GW: ${staticDefGw} (static)`)
                  : iface.dhcp4_client && liveLease.gateway
                    ? el("span", { className: "cell-sub" }, `GW: ${liveLease.gateway} (DHCP)`)
                    : null,
                iface.floating_vips.length > 0
                  ? el("span", { className: "cell-sub" }, `VIP: ${iface.floating_vips.map((v) => v.address).join(", ")}`)
                  : null,
              ),
            ),
            el("td", null, flags.length > 0 ? flags.join(", ") : "—"),
            el(
              "td",
              null,
              el(
                "div",
                { className: "row-actions" },
                iface.dhcp4_client && liveLease.cidr
                  ? el(
                      "button",
                      {
                        type: "button",
                        className: "btn btn-xs btn-secondary mutating-btn",
                        title: `Pin current DHCPv4 lease (${liveLease.cidr}) as permanent Static IPv4`,
                        onClick: () => pinInterfaceDhcp4LeaseAsStatic(idx),
                      },
                      svgIcon("lock"),
                      "Pin Static",
                    )
                  : null,
                el(
                  "button",
                  {
                    type: "button",
                    className: "icon-btn mutating-btn",
                    title: "Edit",
                    onClick: () => openInterfaceModal(iface, idx),
                  },
                  svgIcon("edit"),
                ),
                el(
                  "button",
                  {
                    type: "button",
                    className: "icon-btn icon-btn-danger mutating-btn",
                    title: "Delete",
                    onClick: () =>
                      openConfirmModal(
                        `Delete interface ${iface.name}?`,
                        "Ensure this interface is not referenced by VLANs, routes, or NAT.",
                        "Delete",
                        () => {
                          mutateConfig((c) => {
                            c.node_local.interfaces.splice(idx, 1);
                          });
                        },
                      ),
                  },
                  svgIcon("trash"),
                ),
              ),
            ),
          ),
        );
      });
      card.appendChild(
        el(
          "div",
          { className: "table-wrap" },
          el(
            "table",
            { className: "data-table" },
            el(
              "thead",
              null,
              el(
                "tr",
                null,
                el("th", null, "Name"),
                el("th", null, "Type"),
                el("th", null, "Host Link / Binding"),
                el("th", null, "Zone"),
                el("th", null, "Parent / VLAN"),
                el("th", null, "MTU"),
                el("th", null, "IP / Floating VIP"),
                el("th", null, "Options"),
                el("th", null, "Actions"),
              ),
            ),
            tbody,
          ),
        ),
      );
    }
    root.appendChild(card);

    // Discovered Host NIC Inventory (/sys/class/net + rtnetlink)
    const hostCard = el(
      "section",
      { className: "card" },
      el(
        "div",
        { className: "card-head" },
        el(
          "div",
          null,
          el("div", { className: "card-title" }, "Discovered Host Network Interfaces (/sys/class/net)"),
          el(
            "div",
            { className: "card-sub" },
            `${hostNics.filter((h) => !h.is_virtual).length} physical NIC(s) · ${hostNics.filter((h) => h.is_virtual).length} virtual OS interface(s) detected on this node`,
          ),
        ),
        el(
          "button",
          {
            type: "button",
            className: "btn btn-sm btn-secondary",
            onClick: () => {
              if (actions?.refreshHostInterfaces) {
                void actions.refreshHostInterfaces();
              }
            },
          },
          svgIcon("refresh"),
          "Refresh Host NICs",
        ),
      ),
    );

    if (hostNics.length === 0) {
      hostCard.appendChild(
        emptyState(
          "No host network adapters discovered",
          "Could not enumerate interfaces from /sys/class/net. Click Refresh Host NICs to retry.",
        ),
      );
    } else {
      const hTbody = el("tbody");
      for (const h of hostNics) {
        const isUp = h.carrier === true || h.operstate === "up";
        const boundIdx = cfg.node_local.interfaces.findIndex(
          (i) => resolveHostNicForInterface(i, [h])?.name === h.name,
        );
        const boundIface = boundIdx >= 0 ? cfg.node_local.interfaces[boundIdx] : null;
        const bindingCell = boundIface
          ? el(
              "div",
              { className: "inline-status-row" },
              badge(
                boundIface.name === h.name ? "Managed" : `Bound as ${boundIface.name}`,
                "success",
              ),
              boundIface.zone ? badge(`zone: ${boundIface.zone}`, "neutral") : null,
            )
          : badge(h.is_virtual ? "Unmanaged (virtual)" : "Unmanaged (NIC)", h.is_virtual ? "neutral" : "warn");

        hTbody.appendChild(
          el(
            "tr",
            null,
            el(
              "td",
              null,
              el(
                "div",
                { className: "inline-status-row" },
                el("span", { className: isUp ? "port-led led-up" : "port-led led-down" }),
                el("strong", { className: "mono" }, h.name),
                badge(h.link_kind ?? (h.is_virtual ? "virtual" : "physical"), h.is_virtual ? "neutral" : "primary"),
                h.driver ? el("span", { className: "cell-sub mono" }, h.driver) : null,
              ),
            ),
            el(
              "td",
              { className: "mono" },
              el(
                "div",
                { className: "cell-stack" },
                el("span", null, h.mac),
                h.pci_address ? el("span", { className: "cell-sub" }, `PCI ${h.pci_address}`) : null,
                h.master ? el("span", { className: "cell-sub" }, `master: ${h.master}`) : null,
              ),
            ),
            el(
              "td",
              null,
              el(
                "div",
                { className: "inline-status-row" },
                badge(isUp ? `UP · ${netViewFormatSpeed(h)}` : h.operstate.toUpperCase(), isUp ? "success" : "neutral"),
                el("span", { className: "cell-sub mono" }, `MTU ${h.mtu ?? "—"}`),
              ),
            ),
            el(
              "td",
              { className: "mono" },
              el(
                "div",
                { className: "cell-stack" },
                h.addresses && h.addresses.length > 0
                  ? el(
                      "div",
                      { className: "inline-status-row" },
                      el("span", null, h.addresses.join(", ")),
                      (h.dynamic_addresses?.length ?? 0) > 0 ? badge("DHCP", "primary") : null,
                    )
                  : el("span", null, "—"),
                h.ipv4_gateway
                  ? el("span", { className: "cell-sub" }, `GW: ${h.ipv4_gateway}`)
                  : null,
              ),
            ),
            el("td", { className: "mono" }, `${netViewFormatBytes(h.rx_bytes)} / ${netViewFormatBytes(h.tx_bytes)}`),
            el("td", null, bindingCell),
            el(
              "td",
              null,
              boundIface
                ? el(
                    "button",
                    {
                      type: "button",
                      className: "btn btn-xs btn-secondary mutating-btn",
                      onClick: () => openInterfaceModal(boundIface, boundIdx),
                    },
                    "Edit",
                  )
                : el(
                    "button",
                    {
                      type: "button",
                      className: "btn btn-xs btn-primary mutating-btn",
                      onClick: () => openInterfaceModal(null, null, h),
                    },
                    "Configure NIC",
                  ),
            ),
          ),
        );
      }
      hostCard.appendChild(
        el(
          "div",
          { className: "table-wrap" },
          el(
            "table",
            { className: "data-table" },
            el(
              "thead",
              null,
              el(
                "tr",
                null,
                el("th", null, "Host Port"),
                el("th", null, "MAC / Hardware"),
                el("th", null, "Link / MTU"),
                el("th", null, "Live Kernel IPs"),
                el("th", null, "RX / TX"),
                el("th", null, "Policy Binding"),
                el("th", null, "Action"),
              ),
            ),
            hTbody,
          ),
        ),
      );
    }
    root.appendChild(hostCard);
  } else if (activeTab === "zones") {
    const card = el(
      "section",
      { className: "card" },
      el(
        "div",
        { className: "card-head" },
        el("div", { className: "card-title" }, "Trust Zones"),
        el(
          "button",
          {
            type: "button",
            className: "btn btn-sm btn-primary mutating-btn",
            onClick: () => openZoneModal(null, null),
          },
          svgIcon("plus"),
          "Add Zone",
        ),
      ),
    );
    if (cfg.cluster_shared.zones.length === 0) {
      card.appendChild(emptyState("No zones defined", "Create logical zones (wan, lan, dmz, guest, mgmt) to bind interfaces and firewall rules."));
    } else {
      const tbody = el("tbody");
      const zoneRefs = computeZoneReferences(cfg);
      cfg.cluster_shared.zones.forEach((z, idx) => {
        const members = cfg.node_local.interfaces.filter((i) => i.zone === z.name).map((i) => i.name);
        const refsForZone = zoneRefs.get(z.name) ?? [];
        const useCount = refsForZone.length;
        tbody.appendChild(
          el(
            "tr",
            null,
            el("td", { className: "mono" }, el("strong", null, z.name)),
            el("td", null, badge(z.role, z.role.startsWith("external") ? "warn" : z.role === "internal" ? "success" : "primary")),
            el("td", null, badge(z.default_intra_zone_deny ? "Deny" : "Allow", z.default_intra_zone_deny ? "success" : "warn")),
            el("td", null, badge(z.bogons_filter, z.bogons_filter === "strict" ? "purple" : "neutral")),
            el("td", { className: "mono" }, members.join(", ") || "—"),
            el("td", null, badge(`in_use: ${useCount}`, useCount > 0 ? "primary" : "neutral")),
            el(
              "td",
              null,
              el(
                "div",
                { className: "row-actions" },
                el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit", onClick: () => openZoneModal(z, idx) }, svgIcon("edit")),
                el(
                  "button",
                  {
                    type: "button",
                    className: "icon-btn icon-btn-danger mutating-btn",
                    disabled: useCount > 0,
                    title: useCount > 0 ? `In use by: ${refsForZone.slice(0, 4).join(", ")}` : "Delete",
                    onClick: () => {
                      if (useCount > 0) {
                        showToast(`Zone "${z.name}" is in use`, `Referenced by: ${refsForZone.slice(0, 6).join(", ")}`, "warn");
                        return;
                      }
                      openConfirmModal(`Delete zone "${z.name}"?`, "This security zone will be removed from candidate.", "Delete", () => {
                        mutateConfig((c) => {
                          c.cluster_shared.zones.splice(idx, 1);
                        });
                      });
                    },
                  },
                  svgIcon("trash"),
                ),
              ),
            ),
          ),
        );
      });
      card.appendChild(
        el(
          "div",
          { className: "table-wrap" },
          el(
            "table",
            { className: "data-table" },
            el("thead", null, el("tr", null, el("th", null, "Zone"), el("th", null, "Role"), el("th", null, "Intra-Zone"), el("th", null, "Bogons"), el("th", null, "Interfaces"), el("th", null, "References"), el("th", null, "Actions"))),
            tbody,
          ),
        ),
      );
    }
    root.appendChild(card);
  } else if (activeTab === "routes") {
    const card = el(
      "section",
      { className: "card" },
      el(
        "div",
        { className: "card-head" },
        el("div", { className: "card-title" }, "Static Routes (RTPROT_FIREWALL = 186)"),
        el(
          "button",
          {
            type: "button",
            className: "btn btn-sm btn-primary mutating-btn",
            onClick: () => openStaticRouteModal(null, null),
          },
          svgIcon("plus"),
          "Add Route",
        ),
      ),
    );
    if (cfg.node_local.static_routes.length === 0) {
      card.appendChild(emptyState("No static routes", "Add a default route 0.0.0.0/0 or routes to internal subnets."));
    } else {
      const tbody = el("tbody");
      cfg.node_local.static_routes.forEach((r, idx) => {
        tbody.appendChild(
          el(
            "tr",
            null,
            el("td", { className: "mono" }, r.destination),
            el("td", { className: "mono" }, r.gateway ?? "direct"),
            el("td", { className: "mono" }, r.interface),
            el("td", { className: "mono" }, r.table_id !== null ? String(r.table_id) : "main"),
            el("td", { className: "mono" }, String(r.metric)),
            el(
              "td",
              null,
              el(
                "div",
                { className: "row-actions" },
                el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit", onClick: () => openStaticRouteModal(r, idx) }, svgIcon("edit")),
                el(
                  "button",
                  {
                    type: "button",
                    className: "icon-btn icon-btn-danger mutating-btn",
                    title: "Delete",
                    onClick: () => {
                      openConfirmModal(
                        `Delete static route ${r.destination}?`,
                        `Via ${r.gateway ?? "direct"} on interface ${r.interface}.`,
                        "Delete",
                        () => {
                          mutateConfig((c) => {
                            c.node_local.static_routes.splice(idx, 1);
                          });
                        },
                      );
                    },
                  },
                  svgIcon("trash"),
                ),
              ),
            ),
          ),
        );
      });
      card.appendChild(
        el(
          "div",
          { className: "table-wrap" },
          el(
            "table",
            { className: "data-table" },
            el("thead", null, el("tr", null, el("th", null, "Destination"), el("th", null, "Gateway"), el("th", null, "Interface"), el("th", null, "Table"), el("th", null, "Metric"), el("th", null, "Actions"))),
            tbody,
          ),
        ),
      );
    }
    root.appendChild(card);
  } else if (activeTab === "l2_bridge") {
    // 1. Bridge profiles (P2)
    const bpCard = el(
      "section",
      { className: "card" },
      el(
        "div",
        { className: "card-head" },
        el(
          "div",
          null,
          el("div", { className: "card-title" }, "VLAN-aware Bridge / SVI & First-Hop Security (P2)"),
          el("div", { className: "card-sub" }, `Active DAI IPv4 bindings: ${appState.runtime?.dataplane?.dai_bindings_v4_count ?? 0} · NDP IPv6: ${appState.runtime?.dataplane?.ndp_bindings_v6_count ?? 0} · Kea leases: ${(appState.runtime?.dataplane?.kea_leases ?? []).length}`),
        ),
        el(
          "button",
          { type: "button", className: "btn btn-sm btn-primary mutating-btn", onClick: () => openBridgeProfileModal(null, null) },
          svgIcon("plus"),
          "Add Bridge Profile",
        ),
      ),
    );
    if (cfg.cluster_shared.bridge_profiles.length === 0) {
      bpCard.appendChild(emptyState("No L2 bridges configured", "Create a kind=bridge interface and a bridge profile with DAI, DHCP Snooping, RA Guard, and RSTP (mstpd)."));
    } else {
      cfg.cluster_shared.bridge_profiles.forEach((bp, bIdx) => {
        const portRows = bp.ports.map((p, pIdx) =>
          el(
            "tr",
            null,
            el("td", { className: "mono" }, p.name),
            el("td", null, badge(p.role, p.role === "uplink" ? "purple" : "primary")),
            el("td", { className: "mono" }, `PVID ${p.pvid ?? 1} / [${p.allowed_vlans.join(",") || "all"}]`),
            el("td", null, [p.dai ? "DAI" : "", p.dhcp_snooping ? "DHCP-Snoop" : "", p.ra_guard ? "RA-Guard" : "", p.bpdu_guard ? "BPDU" : "", p.port_isolation ? "Isolated" : ""].filter(Boolean).join(", ") || "—"),
            el("td", { className: "mono" }, String(p.mac_limit)),
            el(
              "td",
              null,
              el(
                "div",
                { className: "row-actions" },
                el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit", onClick: () => openBridgePortModal(bIdx, p, pIdx) }, svgIcon("edit")),
                el(
                  "button",
                  {
                    type: "button",
                    className: "icon-btn icon-btn-danger mutating-btn",
                    title: "Delete",
                    onClick: () =>
                      openConfirmModal(`Remove port "${p.name}" from bridge "${bp.bridge}"?`, "Port L2 security rules will be removed from this bridge profile.", "Remove", () => {
                        mutateConfig((c) => {
                          c.cluster_shared.bridge_profiles[bIdx].ports.splice(pIdx, 1);
                        });
                      }),
                  },
                  svgIcon("trash"),
                ),
              ),
            ),
          ),
        );
        const bindingRows = bp.static_bindings.map((sb, sbIdx) =>
          el(
            "tr",
            null,
            el("td", { className: "mono" }, sb.port),
            el("td", { className: "mono" }, sb.mac),
            el("td", { className: "mono" }, sb.ip),
            el(
              "td",
              null,
              el(
                "div",
                { className: "row-actions" },
                el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit", onClick: () => noOpenBridgeStaticBindingModal(bIdx, sb, sbIdx) }, svgIcon("edit")),
                el(
                  "button",
                  {
                    type: "button",
                    className: "icon-btn icon-btn-danger mutating-btn",
                    title: "Delete",
                    onClick: () =>
                      openConfirmModal(`Delete static binding ${sb.mac} <-> ${sb.ip}?`, `Port ${sb.port} on bridge ${bp.bridge}.`, "Delete", () => {
                        mutateConfig((c) => {
                          c.cluster_shared.bridge_profiles[bIdx].static_bindings.splice(sbIdx, 1);
                        });
                      }),
                  },
                  svgIcon("trash"),
                ),
              ),
            ),
          ),
        );
        bpCard.appendChild(
          el(
            "div",
            { className: "card" },
            el(
              "div",
              { className: "card-head" },
              el("div", { className: "card-title" }, `Bridge ${bp.bridge}`, badge(bp.stp.enabled ? "RSTP" : "STP off", "success"), badge(`FDB max ${bp.fdb_max_learned}`, "mono")),
              el(
                "div",
                { className: "row-actions" },
                el("button", { type: "button", className: "btn btn-xs btn-secondary mutating-btn", onClick: () => openBridgePortModal(bIdx, null, null) }, "+ Port"),
                el("button", { type: "button", className: "btn btn-xs btn-secondary mutating-btn", onClick: () => noOpenBridgeStaticBindingModal(bIdx, null, null) }, "+ Static Binding"),
                el("button", { type: "button", className: "btn btn-xs btn-secondary mutating-btn", onClick: () => openBridgeProfileModal(bp, bIdx) }, "Settings"),
                el(
                  "button",
                  {
                    type: "button",
                    className: "btn btn-xs btn-danger-outline mutating-btn",
                    onClick: () =>
                      openConfirmModal(`Delete bridge profile "${bp.bridge}"?`, `Removes ${bp.ports.length} port policy(s) and ${bp.static_bindings.length} static binding(s).`, "Delete", () => {
                        mutateConfig((c) => {
                          c.cluster_shared.bridge_profiles.splice(bIdx, 1);
                        });
                      }),
                  },
                  "Delete",
                ),
              ),
            ),
            el(
              "div",
              { className: "table-wrap" },
              el(
                "table",
                { className: "data-table" },
                el("thead", null, el("tr", null, el("th", null, "Port"), el("th", null, "Role"), el("th", null, "VLAN"), el("th", null, "L2 Protection"), el("th", null, "MAC Limit"), el("th", null, "Actions"))),
                el("tbody", null, ...(portRows.length ? portRows : [el("tr", null, el("td", { colSpan: 6, className: "muted" }, "No slave ports bound"))])),
              ),
            ),
            el(
              "div",
              { className: "sub-section-head" },
              el("span", null, `Static DAI / NDP Bindings (${bp.static_bindings.length})`),
              el("button", { type: "button", className: "btn btn-xs btn-ghost mutating-btn", onClick: () => noOpenBridgeStaticBindingModal(bIdx, null, null) }, "+ Add Binding"),
            ),
            el(
              "div",
              { className: "table-wrap" },
              el(
                "table",
                { className: "data-table" },
                el("thead", null, el("tr", null, el("th", null, "Port"), el("th", null, "MAC Address"), el("th", null, "IP Address"), el("th", null, "Actions"))),
                el("tbody", null, ...(bindingRows.length ? bindingRows : [el("tr", null, el("td", { colSpan: 4, className: "muted" }, "No static DAI / NDP bindings configured"))])),
              ),
            ),
          ),
        );
      });
    }
    root.appendChild(bpCard);

    // 2. Flowtable + DHCP Relay + Storm Control grid
    const ft = cfg.cluster_shared.flowtable;
    const ftEn = toggleSwitch("Enable nf_flowtable (accelerate established flows)", ft.enabled, (v) =>
      mutateConfig((c) => { c.cluster_shared.flowtable.enabled = v; }, { renderWorkspace: false }),
    );
    const ftHw = toggleSwitch("Hardware Flow Offload (forbidden on QoS/Bridge ports)", ft.hw_offload, (v) =>
      mutateConfig((c) => { c.cluster_shared.flowtable.hw_offload = v; }, { renderWorkspace: false }),
    );
    const ftPkts = numberInput(ft.offload_after_packets, 1, 1000);
    const ftBytes = numberInput(ft.offload_after_bytes, 1024, 1048576);
    const ftDevs = textInput(ft.devices.join(", "), "wan0, lan0");
    const saveFtBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-sm btn-secondary mutating-btn",
        onClick: () => {
          mutateConfig((c) => {
            c.cluster_shared.flowtable.enabled = ftEn.input.checked;
            c.cluster_shared.flowtable.hw_offload = ftHw.input.checked;
            c.cluster_shared.flowtable.offload_after_packets = Number.parseInt(ftPkts.value, 10) || 12;
            c.cluster_shared.flowtable.offload_after_bytes = Number.parseInt(ftBytes.value, 10) || 12288;
            c.cluster_shared.flowtable.devices = parseCsvList(ftDevs.value);
          }, { renderWorkspace: false });
          showToast("nf_flowtable settings saved to candidate (unapplied)", "", "success");
        },
      },
      "Save Flowtable",
    );

    const dr = cfg.cluster_shared.dhcp_relay;
    const drEn = toggleSwitch("Enable DHCP Relay (UDPv4 67/68 + Option 82 / DHCPv6)", dr.enabled, (v) =>
      mutateConfig((c) => { c.cluster_shared.dhcp_relay.enabled = v; }, { renderWorkspace: false }),
    );
    const drOpt82 = toggleSwitch("Insert RFC 3046 Option 82", dr.insert_option82, (v) =>
      mutateConfig((c) => { c.cluster_shared.dhcp_relay.insert_option82 = v; }, { renderWorkspace: false }),
    );
    const drDown = textInput(dr.downstream_interfaces.join(", "), "lan0, vlan20");
    const drUp = textInput(dr.upstream_servers.join(", "), "10.0.1.10");
    const drPrefix = textInput(dr.circuit_id_prefix, "gw-branch");
    const saveDrBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-sm btn-secondary mutating-btn",
        onClick: () => {
          mutateConfig((c) => {
            c.cluster_shared.dhcp_relay.enabled = drEn.input.checked;
            c.cluster_shared.dhcp_relay.insert_option82 = drOpt82.input.checked;
            c.cluster_shared.dhcp_relay.downstream_interfaces = parseCsvList(drDown.value);
            c.cluster_shared.dhcp_relay.upstream_servers = parseCsvList(drUp.value);
            c.cluster_shared.dhcp_relay.circuit_id_prefix = drPrefix.value.trim();
          }, { renderWorkspace: false });
          showToast("DHCP Relay settings saved to candidate (unapplied)", "", "success");
        },
      },
      "Save DHCP Relay",
    );

    const scCard = el(
      "section",
      { className: "card" },
      el(
        "div",
        { className: "card-head" },
        el("div", { className: "card-title" }, "L2 Storm Control (TC clsact pref 150)"),
        el(
          "button",
          {
            type: "button",
            className: "btn btn-xs btn-secondary mutating-btn",
            onClick: () => noOpenStormControlModal(null, null),
          },
          "+ Interface",
        ),
      ),
      cfg.cluster_shared.l2_storm_control.interfaces.length === 0
        ? el("p", { className: "muted" }, "No Storm Control profiles configured.")
        : el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", null, "Interface"), el("th", null, "Bcast pps"), el("th", null, "Mcast pps"), el("th", null, "Unk-Uni pps"), el("th", null, "Actions"))),
              el(
                "tbody",
                null,
                ...cfg.cluster_shared.l2_storm_control.interfaces.map((s, idx) =>
                  el(
                    "tr",
                    null,
                    el("td", { className: "mono" }, s.interface),
                    el("td", { className: "mono" }, String(s.broadcast_pps)),
                    el("td", { className: "mono" }, String(s.multicast_pps)),
                    el("td", { className: "mono" }, String(s.unknown_unicast_pps)),
                    el(
                      "td",
                      null,
                      el(
                        "div",
                        { className: "row-actions" },
                        el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit", onClick: () => noOpenStormControlModal(s, idx) }, svgIcon("edit")),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "icon-btn icon-btn-danger mutating-btn",
                            title: "Delete",
                            onClick: () =>
                              openConfirmModal(`Delete L2 Storm Control on "${s.interface}"?`, "Storm rate limits will be removed from this interface.", "Delete", () => {
                                mutateConfig((c) => {
                                  c.cluster_shared.l2_storm_control.interfaces.splice(idx, 1);
                                });
                              }),
                          },
                          svgIcon("trash"),
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ),
    );

    root.appendChild(
      el(
        "div",
        { className: "grid-2" },
        el(
          "section",
          { className: "card form-stack" },
          el("div", { className: "card-title" }, "nf_flowtable Offload"),
          ftEn.root,
          ftHw.root,
          el("div", { className: "form-grid" }, fieldWrap("Offload After Packets", ftPkts), fieldWrap("Offload After Bytes (12288 for PQC)", ftBytes), fieldWrap("Interfaces (devices)", ftDevs)),
          saveFtBtn,
        ),
        el(
          "section",
          { className: "card form-stack" },
          el("div", { className: "card-title" }, "DHCP Relay"),
          drEn.root,
          drOpt82.root,
          el("div", { className: "form-grid" }, fieldWrap("Downstream Interfaces", drDown), fieldWrap("Upstream DHCP Servers", drUp), fieldWrap("Option 82 Circuit-ID Prefix", drPrefix)),
          saveDrBtn,
        ),
      ),
    );
    root.appendChild(scCard);
  } else if (activeTab === "vrf_lite") {
    const vrfCard = el(
      "section",
      { className: "card" },
      el(
        "div",
        { className: "card-head" },
        el("div", { className: "card-title" }, "Multi-Tenant VRF-Lite (l3mdev + ct zone 1..4095, table 1000..1999)"),
        el("button", { type: "button", className: "btn btn-sm btn-primary mutating-btn", onClick: () => openTenantVrfModal(null, null) }, svgIcon("plus"), "Add VRF"),
      ),
      cfg.cluster_shared.tenant_vrfs.length === 0
        ? emptyState("No tenant VRFs created", "Isolate overlapping subnets (e.g., 10.0.0.0/24 across separate tenants).")
        : el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", null, "VRF Name"), el("th", null, "VRF ID"), el("th", null, "Table ID"), el("th", null, "Interfaces"), el("th", null, "Fail-Closed"), el("th", null, "Actions"))),
              el(
                "tbody",
                null,
                ...cfg.cluster_shared.tenant_vrfs.map((v, idx) =>
                  el(
                    "tr",
                    null,
                    el("td", { className: "mono" }, el("strong", null, v.name)),
                    el("td", { className: "mono" }, String(v.vrf_id)),
                    el("td", { className: "mono" }, String(v.table_id)),
                    el("td", { className: "mono" }, v.interfaces.join(", ") || "—"),
                    el("td", null, badge(v.fail_closed_unreachable ? "Yes" : "No", v.fail_closed_unreachable ? "success" : "warn")),
                    el(
                      "td",
                      null,
                      el(
                        "div",
                        { className: "row-actions" },
                        el("button", { type: "button", className: "icon-btn mutating-btn", onClick: () => openTenantVrfModal(v, idx) }, svgIcon("edit")),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "icon-btn icon-btn-danger mutating-btn",
                            onClick: () =>
                              openConfirmModal(
                                `Delete tenant VRF "${v.name}"?`,
                                "Member interfaces will be detached from this VRF and its paired vrf_tenant interface removed if unused.",
                                "Delete",
                                () => {
                                  mutateConfig((c) => {
                                    c.cluster_shared.tenant_vrfs.splice(idx, 1);
                                    const stillUsedByLeak = c.cluster_shared.inter_vrf_leaks.some(
                                      (lk) => lk.from_vrf === v.name || lk.to_vrf === v.name,
                                    );
                                    for (const iface of c.node_local.interfaces) {
                                      if (iface.master_vrf === v.name) iface.master_vrf = null;
                                    }
                                    if (!stillUsedByLeak) {
                                      const vrfIfaceIdx = c.node_local.interfaces.findIndex(
                                        (i) => i.kind === "vrf_tenant" && i.name === v.name,
                                      );
                                      if (vrfIfaceIdx >= 0) {
                                        c.node_local.interfaces.splice(vrfIfaceIdx, 1);
                                      }
                                    }
                                  });
                                },
                              ),
                          },
                          svgIcon("trash"),
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ),
    );

    const leakCard = el(
      "section",
      { className: "card" },
      el(
        "div",
        { className: "card-head" },
        el("div", { className: "card-title" }, "Controlled Inter-VRF Routes (Route Leaking)"),
        el("button", { type: "button", className: "btn btn-sm btn-secondary mutating-btn", onClick: () => openVrfLeakModal(null, null) }, svgIcon("plus"), "Add Inter-VRF Leak"),
      ),
      cfg.cluster_shared.inter_vrf_leaks.length === 0
        ? el("p", { className: "muted" }, "No inter-VRF routes configured (full tenant isolation).")
        : el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", null, "From"), el("th", null, "To"), el("th", null, "CIDR"), el("th", null, "Required FORWARD Rule"), el("th", null, ""))),
              el(
                "tbody",
                null,
                ...cfg.cluster_shared.inter_vrf_leaks.map((lk, idx) =>
                  el(
                    "tr",
                    null,
                    el("td", { className: "mono" }, lk.from_vrf),
                    el("td", { className: "mono" }, lk.to_vrf),
                    el("td", { className: "mono" }, lk.destination_cidr),
                    el("td", { className: "mono" }, lk.required_forward_rule_id),
                    el(
                      "td",
                      null,
                      el(
                        "div",
                        { className: "row-actions" },
                        el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit", onClick: () => openVrfLeakModal(lk, idx) }, svgIcon("edit")),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "icon-btn icon-btn-danger mutating-btn",
                            title: "Delete",
                            onClick: () =>
                              openConfirmModal(
                                `Delete inter-VRF leak ${lk.from_vrf} -> ${lk.to_vrf} (${lk.destination_cidr})?`,
                                "Cross-VRF routing for this destination CIDR will be removed.",
                                "Delete",
                                () => {
                                  mutateConfig((c) => {
                                    c.cluster_shared.inter_vrf_leaks.splice(idx, 1);
                                  });
                                },
                              ),
                          },
                          svgIcon("trash"),
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ),
    );
    root.appendChild(vrfCard);
    root.appendChild(leakCard);
  } else if (activeTab === "dhcp_leases") {
    const dp = appState.runtime?.dataplane;
    const dhcpSrv = cfg.cluster_shared.dhcp_server;
    const l3Ifaces = cfg.node_local.interfaces.filter(
      (i) => i.kind !== "vrf_mgmt" && i.kind !== "vrf_telemetry" && i.kind !== "vrf_tenant" && i.kind !== "erspan",
    );

    const openSubnet4Drawer = (existing: Dhcpv4SubnetConfig | null, idx: number | null) => {
      const nextId = existing?.id ?? Math.max(0, ...dhcpSrv.subnets4.map((s) => s.id)) + 1;
      const idIn = numberInput(nextId, 1, 65535);
      const ifOpts = l3Ifaces.map((i) => ({ value: i.name, label: `${i.name} (${i.zone ?? i.kind})` }));
      if (existing?.interface && !ifOpts.some((o) => o.value === existing.interface)) {
        ifOpts.push({ value: existing.interface, label: existing.interface });
      }
      const ifSel = selectInput(ifOpts.length > 0 ? ifOpts : [{ value: "lan0", label: "lan0" }], existing?.interface ?? ifOpts[0]?.value ?? "lan0");
      const subIn = textInput(existing?.subnet ?? "10.0.10.0/24", "10.0.10.0/24");
      const startIn = textInput(existing?.pool_start ?? "10.0.10.100", "10.0.10.100");
      const endIn = textInput(existing?.pool_end ?? "10.0.10.200", "10.0.10.200");
      const gwIn = textInput(existing?.gateway ?? "", "10.0.10.1");
      const dnsIn = textInput((existing?.dns_servers ?? []).join(", "), "10.0.10.1");
      const domIn = textInput(existing?.domain_name ?? "", "lan.internal");
      const lftIn = numberInput(existing?.valid_lifetime_sec ?? 3600, 60, 604800);
      const resEditor = buildStructuredRowsEditor<Dhcpv4ReservationConfig>({
        items: existing?.reservations ?? [],
        addLabel: "Add Static Reservation",
        emptyText: "No static MAC -> IPv4 reservations.",
        makeDefault: () => ({ mac: "", ip: "", hostname: null }),
        renderRow: (item) => {
          const macIn = textInput(item.mac, "aa:bb:cc:dd:ee:ff");
          macIn.addEventListener("input", () => { item.mac = macIn.value.trim(); });
          const ipIn = textInput(item.ip, "10.0.10.50");
          ipIn.addEventListener("input", () => { item.ip = ipIn.value.trim(); });
          const hostIn = textInput(item.hostname ?? "", "printer-01");
          hostIn.addEventListener("input", () => { item.hostname = hostIn.value.trim() || null; });
          return el("div", { className: "form-grid structured-row-fields" }, macIn, ipIn, hostIn);
        },
      });
      openDrawer({
        title: existing ? `Edit DHCPv4 Subnet #${existing.id}` : "New DHCPv4 Subnet",
        subtitle: "Declarative Kea DHCPv4 subnet, dynamic pool, options, and static reservations",
        wide: true,
        renderBody: (box) => {
          box.appendChild(
            el(
              "div",
              { className: "form-grid" },
              fieldWrap("Subnet ID *", idIn),
              fieldWrap("Interface *", ifSel),
              fieldWrap("Subnet CIDR *", subIn),
              fieldWrap("Pool Start IP *", startIn),
              fieldWrap("Pool End IP *", endIn),
              fieldWrap("Default Gateway (Option 3)", gwIn),
              fieldWrap("DNS Servers (Option 6)", dnsIn),
              fieldWrap("Domain Name (Option 15)", domIn),
              fieldWrap("Lease Lifetime (sec)", lftIn),
            ),
          );
          box.appendChild(fieldWrap("Static Reservations (MAC / IPv4 / Hostname)", resEditor.root));
        },
        onSubmit: () => {
          const id = parseIntOr(idIn.value, 0);
          const subnet = subIn.value.trim();
          const pool_start = startIn.value.trim();
          const pool_end = endIn.value.trim();
          if (id < 1 || !subnet || !pool_start || !pool_end) {
            showModalError("Subnet ID, CIDR, pool start, and pool end are required.");
            return false;
          }
          const next: Dhcpv4SubnetConfig = {
            id,
            interface: ifSel.value.trim(),
            subnet,
            pool_start,
            pool_end,
            gateway: gwIn.value.trim() || null,
            dns_servers: parseCsvList(dnsIn.value),
            domain_name: domIn.value.trim() || null,
            valid_lifetime_sec: parseIntOr(lftIn.value, 3600),
            reservations: resEditor.getItems().filter((r) => r.mac.trim() && r.ip.trim()),
          };
          mutateConfig((c) => {
            if (idx !== null) c.cluster_shared.dhcp_server.subnets4[idx] = next;
            else c.cluster_shared.dhcp_server.subnets4.push(next);
          });
          showToast(`DHCPv4 subnet #${id} saved`, "", "success");
        },
      });
    };

    const openSubnet6Drawer = (existing: Dhcpv6SubnetConfig | null, idx: number | null) => {
      const nextId = existing?.id ?? Math.max(0, ...dhcpSrv.subnets6.map((s) => s.id)) + 1;
      const idIn = numberInput(nextId, 1, 65535);
      const ifOpts = l3Ifaces.map((i) => ({ value: i.name, label: `${i.name} (${i.zone ?? i.kind})` }));
      if (existing?.interface && !ifOpts.some((o) => o.value === existing.interface)) {
        ifOpts.push({ value: existing.interface, label: existing.interface });
      }
      const ifSel = selectInput(ifOpts.length > 0 ? ifOpts : [{ value: "lan0", label: "lan0" }], existing?.interface ?? ifOpts[0]?.value ?? "lan0");
      const subIn = textInput(existing?.subnet ?? "fd00:10::/64", "fd00:10::/64");
      const startIn = textInput(existing?.pool_start ?? "fd00:10::1000", "fd00:10::1000");
      const endIn = textInput(existing?.pool_end ?? "fd00:10::2000", "fd00:10::2000");
      const dnsIn = textInput((existing?.dns_servers ?? []).join(", "), "fd00:10::1");
      const lftIn = numberInput(existing?.valid_lifetime_sec ?? 3600, 60, 604800);
      const resEditor = buildStructuredRowsEditor<Dhcpv6ReservationConfig>({
        items: existing?.reservations ?? [],
        addLabel: "Add IPv6 Reservation",
        emptyText: "No static DUID/MAC -> IPv6 reservations.",
        makeDefault: () => ({ duid_or_mac: "", ip: "", hostname: null }),
        renderRow: (item) => {
          const idfIn = textInput(item.duid_or_mac, "00:01:00:01:... or MAC");
          idfIn.addEventListener("input", () => { item.duid_or_mac = idfIn.value.trim(); });
          const ipIn = textInput(item.ip, "fd00:10::50");
          ipIn.addEventListener("input", () => { item.ip = ipIn.value.trim(); });
          const hostIn = textInput(item.hostname ?? "", "server-v6");
          hostIn.addEventListener("input", () => { item.hostname = hostIn.value.trim() || null; });
          return el("div", { className: "form-grid structured-row-fields" }, idfIn, ipIn, hostIn);
        },
      });
      openDrawer({
        title: existing ? `Edit DHCPv6 Subnet #${existing.id}` : "New DHCPv6 Subnet",
        subtitle: "Declarative Kea DHCPv6 subnet, IA_NA pool, DNS, and reservations",
        wide: true,
        renderBody: (box) => {
          box.appendChild(
            el(
              "div",
              { className: "form-grid" },
              fieldWrap("Subnet ID *", idIn),
              fieldWrap("Interface *", ifSel),
              fieldWrap("IPv6 Prefix CIDR *", subIn),
              fieldWrap("Pool Start IPv6 *", startIn),
              fieldWrap("Pool End IPv6 *", endIn),
              fieldWrap("DNSv6 Servers", dnsIn),
              fieldWrap("Lease Lifetime (sec)", lftIn),
            ),
          );
          box.appendChild(fieldWrap("Static Reservations (DUID/MAC / IPv6 / Hostname)", resEditor.root));
        },
        onSubmit: () => {
          const id = parseIntOr(idIn.value, 0);
          const subnet = subIn.value.trim();
          const pool_start = startIn.value.trim();
          const pool_end = endIn.value.trim();
          if (id < 1 || !subnet || !pool_start || !pool_end) {
            showModalError("Subnet ID, prefix CIDR, pool start, and pool end are required.");
            return false;
          }
          const next: Dhcpv6SubnetConfig = {
            id,
            interface: ifSel.value.trim(),
            subnet,
            pool_start,
            pool_end,
            dns_servers: parseCsvList(dnsIn.value),
            valid_lifetime_sec: parseIntOr(lftIn.value, 3600),
            reservations: resEditor.getItems().filter((r) => r.duid_or_mac.trim() && r.ip.trim()),
          };
          mutateConfig((c) => {
            if (idx !== null) c.cluster_shared.dhcp_server.subnets6[idx] = next;
            else c.cluster_shared.dhcp_server.subnets6.push(next);
          });
          showToast(`DHCPv6 subnet #${id} saved`, "", "success");
        },
      });
    };

    const enabledSw = toggleSwitch("Enable Local Kea DHCPv4 / DHCPv6 Server", dhcpSrv.enabled, (v) => {
      mutateConfig((c) => { c.cluster_shared.dhcp_server.enabled = v; });
    });
    const authSw = toggleSwitch("Authoritative DHCP Server (send NAK to invalid client requests)", dhcpSrv.authoritative, (v) => {
      mutateConfig((c) => { c.cluster_shared.dhcp_server.authoritative = v; });
    });
    const ppsIn = numberInput(dhcpSrv.max_packets_per_client_per_sec, 1, 1000);
    ppsIn.addEventListener("change", () => {
      mutateConfig((c) => { c.cluster_shared.dhcp_server.max_packets_per_client_per_sec = parseIntOr(ppsIn.value, 10); });
    });
    const maxLeasesIn = numberInput(dhcpSrv.max_leases_per_subnet, 1, 65535);
    maxLeasesIn.addEventListener("change", () => {
      mutateConfig((c) => { c.cluster_shared.dhcp_server.max_leases_per_subnet = parseIntOr(maxLeasesIn.value, 4096); });
    });

    const serverCfgCard = el(
      "section",
      { className: "card form-stack" },
      el(
        "div",
        { className: "card-head" },
        el(
          "div",
          null,
          el("div", { className: "card-title" }, svgIcon("server"), "Local Kea DHCPv4 / DHCPv6 Server"),
          el("div", { className: "card-sub" }, "Declarative subnets, dynamic pools, static reservations, and automatic UDP 67/547 input allowances"),
        ),
        badge(dhcpSrv.enabled ? "Enabled" : "Disabled", dhcpSrv.enabled ? "success" : "neutral"),
      ),
      el("div", { className: "form-grid-2" }, enabledSw.root, authSw.root),
      el(
        "div",
        { className: "form-grid-2" },
        fieldWrap("Rate Limit (pkt/sec per client)", ppsIn),
        fieldWrap("Max Leases per Subnet", maxLeasesIn),
      ),
      el(
        "div",
        { className: "card-head" },
        el("div", { className: "card-title" }, `DHCPv4 Subnets (${dhcpSrv.subnets4.length})`),
        el("button", { type: "button", className: "btn btn-xs btn-primary mutating-btn", onClick: () => openSubnet4Drawer(null, null) }, svgIcon("plus"), "Add DHCPv4 Subnet"),
      ),
      dhcpSrv.subnets4.length === 0
        ? el("p", { className: "muted" }, "No DHCPv4 subnets configured.")
        : el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", null, "#"), el("th", null, "Interface"), el("th", null, "Subnet / Pool"), el("th", null, "Gateway / DNS"), el("th", null, "Reservations"), el("th", null, "Actions"))),
              el(
                "tbody",
                null,
                ...dhcpSrv.subnets4.map((s, idx) =>
                  el(
                    "tr",
                    null,
                    el("td", { className: "mono" }, String(s.id)),
                    el("td", { className: "mono" }, badge(s.interface, "primary")),
                    el("td", { className: "mono" }, `${s.subnet} (${s.pool_start} – ${s.pool_end})`),
                    el("td", { className: "cell-sub mono" }, `gw: ${s.gateway ?? "—"} · dns: ${s.dns_servers.join(", ") || "—"}`),
                    el("td", null, badge(`${s.reservations.length}`, s.reservations.length > 0 ? "success" : "neutral")),
                    el(
                      "td",
                      null,
                      el(
                        "div",
                        { className: "row-actions" },
                        el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit DHCPv4 subnet", onClick: () => openSubnet4Drawer(s, idx) }, svgIcon("edit")),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "icon-btn icon-btn-danger mutating-btn",
                            title: "Delete DHCPv4 subnet",
                            onClick: () =>
                              openConfirmModal(`Delete DHCPv4 subnet #${s.id} (${s.subnet})?`, "This subnet will be removed from Kea DHCPv4 candidate config.", "Delete", () => {
                                mutateConfig((c) => { c.cluster_shared.dhcp_server.subnets4.splice(idx, 1); });
                              }),
                          },
                          svgIcon("trash"),
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ),
      el(
        "div",
        { className: "card-head" },
        el("div", { className: "card-title" }, `DHCPv6 Subnets (${dhcpSrv.subnets6.length})`),
        el("button", { type: "button", className: "btn btn-xs btn-secondary mutating-btn", onClick: () => openSubnet6Drawer(null, null) }, svgIcon("plus"), "Add DHCPv6 Subnet"),
      ),
      dhcpSrv.subnets6.length === 0
        ? el("p", { className: "muted" }, "No DHCPv6 subnets configured.")
        : el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", null, "#"), el("th", null, "Interface"), el("th", null, "Prefix / Pool"), el("th", null, "DNSv6"), el("th", null, "Reservations"), el("th", null, "Actions"))),
              el(
                "tbody",
                null,
                ...dhcpSrv.subnets6.map((s, idx) =>
                  el(
                    "tr",
                    null,
                    el("td", { className: "mono" }, String(s.id)),
                    el("td", { className: "mono" }, badge(s.interface, "purple")),
                    el("td", { className: "mono" }, `${s.subnet} (${s.pool_start} – ${s.pool_end})`),
                    el("td", { className: "cell-sub mono" }, s.dns_servers.join(", ") || "—"),
                    el("td", null, badge(`${s.reservations.length}`, s.reservations.length > 0 ? "success" : "neutral")),
                    el(
                      "td",
                      null,
                      el(
                        "div",
                        { className: "row-actions" },
                        el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit DHCPv6 subnet", onClick: () => openSubnet6Drawer(s, idx) }, svgIcon("edit")),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "icon-btn icon-btn-danger mutating-btn",
                            title: "Delete DHCPv6 subnet",
                            onClick: () =>
                              openConfirmModal(`Delete DHCPv6 subnet #${s.id} (${s.subnet})?`, "This subnet will be removed from Kea DHCPv6 candidate config.", "Delete", () => {
                                mutateConfig((c) => { c.cluster_shared.dhcp_server.subnets6.splice(idx, 1); });
                              }),
                          },
                          svgIcon("trash"),
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ),
    );
    root.appendChild(serverCfgCard);

    const combinedLeases = [
      ...liveLeases4.map((l) => ({ family: "IPv4", lease: l })),
      ...liveLeases6.map((l) => ({ family: "IPv6", lease: l })),
    ];
    const refreshLeasesBtn = el("button", { type: "button", className: "btn btn-xs btn-secondary" }, svgIcon("refresh"), "Refresh Leases");
    bindAsyncButton(refreshLeasesBtn, async () => {
      if (actions?.refreshRuntimeStatus) await actions.refreshRuntimeStatus();
    });

    const leasesCard = el(
      "section",
      { className: "card form-stack" },
      el(
        "div",
        { className: "card-head" },
        el(
          "div",
          null,
          el("div", { className: "card-title" }, svgIcon("server"), "Active Kea DHCPv4 / DHCPv6 Leases & DAI / NDP Bindings"),
          el(
            "div",
            { className: "card-sub" },
            `Active IPv4: ${liveLeases4.length} · IPv6: ${liveLeases6.length} · DAI IPv4: ${dp?.dai_bindings_v4_count ?? 0} · NDP IPv6: ${dp?.ndp_bindings_v6_count ?? 0}`,
          ),
        ),
        refreshLeasesBtn,
      ),
      combinedLeases.length === 0
        ? emptyState(
            "No active Kea DHCP leases",
            "Once Kea DHCP assigns IPv4 or IPv6 addresses to clients, they appear here with one-click Release or Static Pinning into your working draft.",
          )
        : enhanceInteractiveTable(
            el(
              "div",
              { className: "table-wrap" },
              el(
                "table",
                { className: "data-table" },
                el(
                  "thead",
                  null,
                  el(
                    "tr",
                    null,
                    el("th", null, "Family"),
                    el("th", null, "IP Address"),
                    el("th", null, "MAC / DUID"),
                    el("th", null, "Hostname"),
                    el("th", null, "Subnet / TTL"),
                    el("th", null, "Option 55"),
                    el("th", null, "Actions"),
                  ),
                ),
                el(
                  "tbody",
                  null,
                  ...combinedLeases.map(({ family, lease }) => {
                    const ip = String(lease.ip_address || "—");
                    const mac = String(lease.hw_address || "—");
                    const hostname = String(lease.hostname || "—");
                    const subnet = lease.subnet_id !== undefined ? String(lease.subnet_id) : "—";
                    const validLft = lease.valid_lft_sec !== undefined ? `${lease.valid_lft_sec}s` : "—";
                    const opt55 = lease.option55_fingerprint ? String(lease.option55_fingerprint) : "—";
                    return el(
                      "tr",
                      null,
                      el("td", null, badge(family, family === "IPv6" ? "purple" : "primary")),
                      el("td", { className: "mono" }, ip),
                      el("td", { className: "mono" }, mac),
                      el("td", null, hostname),
                      el("td", { className: "cell-sub mono" }, `subnet #${subnet} · TTL ${validLft}`),
                      el("td", { className: "cell-sub mono" }, opt55),
                      el(
                        "td",
                        null,
                        el(
                          "div",
                          { className: "row-actions" },
                          el(
                            "button",
                            {
                              type: "button",
                              className: "btn btn-xs btn-secondary mutating-btn",
                              onClick: () => {
                                if (ip === "—") return;
                                netViewOpenPinLeaseModal(ip, mac, hostname);
                              },
                            },
                            svgIcon("plus"),
                            "Pin → Draft",
                          ),
                          el(
                            "button",
                            {
                              type: "button",
                              className: "btn btn-xs btn-danger mutating-btn",
                              onClick: () => {
                                if (ip === "—") return;
                                openConfirmModal(
                                  `Release DHCP lease ${ip}?`,
                                  `This deletes the active ${family} lease for ${ip} (${mac}) from Kea DHCP.`,
                                  "Release Lease",
                                  async () => {
                                    const res = await apiFetch("/api/v1/runtime/dhcp/lease/delete", "POST", { ip });
                                    if (!res.ok) {
                                      const errText = await res.text();
                                      showToast("Failed to release lease", errText || `HTTP ${res.status}`, "error");
                                      return;
                                    }
                                    showToast(`Released lease ${ip}`, "", "success");
                                    if (actions?.refreshRuntimeStatus) await actions.refreshRuntimeStatus();
                                  },
                                );
                              },
                            },
                            "Release",
                          ),
                        ),
                      ),
                    );
                  }),
                ),
              ),
            ),
            { searchPlaceholder: "Filter leases by IP, MAC, hostname…" },
          ),
    );
    root.appendChild(leasesCard);
  } else if (activeTab === "neighbors") {
    let tableFilter: "all" | "arp" | "ndp" | "fdb" = "all";
    const refreshBtn = el("button", { type: "button", className: "btn btn-xs btn-secondary" }, svgIcon("refresh"), "Refresh Kernel Tables");
    bindAsyncButton(refreshBtn, async () => {
      if (actions?.refreshNeighbors) await actions.refreshNeighbors();
    });
    const listHost = el("div");
    const renderNeighborsBody = () => {
      clearEl(listHost);
      const rows = appState.neighbors.filter((n) => tableFilter === "all" || n.table === tableFilter);
      if (rows.length === 0) {
        listHost.appendChild(
          emptyState(
            "No neighbor or FDB entries",
            "Click Refresh Kernel Tables to query live RTM_GETNEIGH (ARP, NDP, and Bridge FDB) from the kernel.",
          ),
        );
        return;
      }
      const tblWrap = el(
        "div",
        { className: "table-wrap" },
        el(
          "table",
          { className: "data-table" },
          el(
            "thead",
            null,
            el(
              "tr",
              null,
              el("th", null, "Table"),
              el("th", null, "Interface"),
              el("th", null, "IP Address"),
              el("th", null, "MAC Address"),
              el("th", null, "State"),
              el("th", null, "VLAN / Flags"),
              el("th", null, "Actions"),
            ),
          ),
          el(
            "tbody",
            null,
            ...rows.map((n) => {
              const stTone =
                n.state === "REACHABLE" || n.state === "PERMANENT"
                  ? "success"
                  : n.state === "STALE" || n.state === "DELAY" || n.state === "PROBE"
                    ? "warn"
                    : n.state === "FAILED"
                      ? "danger"
                      : "neutral";
              const flags: string[] = [];
              if (n.vlan !== null) flags.push(`VLAN ${n.vlan}`);
              if (n.is_router) flags.push("Router");
              if (n.is_permanent) flags.push("Permanent");
              const canPin = Boolean(n.ip && n.mac);
              return el(
                "tr",
                null,
                el("td", null, badge(n.table.toUpperCase(), n.table === "arp" ? "primary" : n.table === "ndp" ? "purple" : "neutral")),
                el("td", { className: "mono" }, n.interface),
                el("td", { className: "mono" }, n.ip ?? "—"),
                el("td", { className: "mono" }, n.mac ?? "—"),
                el("td", null, badge(n.state, stTone)),
                el("td", { className: "cell-sub mono" }, flags.join(" · ") || "—"),
                el(
                  "td",
                  null,
                  canPin
                    ? el(
                        "button",
                        {
                          type: "button",
                          className: "btn btn-xs btn-secondary mutating-btn",
                          onClick: () => netViewOpenPinLeaseModal(n.ip ?? "", n.mac ?? "", n.interface),
                        },
                        svgIcon("plus"),
                        "Pin DAI → Draft",
                      )
                    : el("span", { className: "muted" }, "—"),
                ),
              );
            }),
          ),
        ),
      );
      listHost.appendChild(enhanceInteractiveTable(tblWrap, { searchPlaceholder: "Search ARP / NDP / FDB by IP, MAC, interface, state…" }));
    };

    const filterBtns: Array<{ id: "all" | "arp" | "ndp" | "fdb"; label: string }> = [
      { id: "all", label: `All (${appState.neighbors.length})` },
      { id: "arp", label: `ARP IPv4 (${appState.neighbors.filter((x) => x.table === "arp").length})` },
      { id: "ndp", label: `NDP IPv6 (${appState.neighbors.filter((x) => x.table === "ndp").length})` },
      { id: "fdb", label: `Bridge FDB (${appState.neighbors.filter((x) => x.table === "fdb").length})` },
    ];
    const filterBar = el("div", { className: "inline-status-row" });
    const updateFilterBar = () => {
      clearEl(filterBar);
      for (const f of filterBtns) {
        filterBar.appendChild(
          el(
            "button",
            {
              type: "button",
              className: tableFilter === f.id ? "btn btn-xs btn-primary" : "btn btn-xs btn-ghost",
              onClick: () => {
                tableFilter = f.id;
                updateFilterBar();
                renderNeighborsBody();
              },
            },
            f.label,
          ),
        );
      }
    };
    updateFilterBar();
    renderNeighborsBody();

    root.appendChild(
      el(
        "section",
        { className: "card form-stack" },
        el(
          "div",
          { className: "card-head" },
          el(
            "div",
            null,
            el("div", { className: "card-title" }, svgIcon("network"), "Live Kernel Neighbors (ARP / NDP) & L2 Bridge FDB"),
            el("div", { className: "card-sub" }, "Direct rtnetlink RTM_GETNEIGH inspection with one-click Static DAI/SAVI pinning"),
          ),
          refreshBtn,
        ),
        filterBar,
        listHost,
      ),
    );
  } else if (activeTab === "topology") {
    root.appendChild(
      el(
        "section",
        { className: "card form-stack" },
        el(
          "div",
          { className: "card-head" },
          el(
            "div",
            null,
            el("div", { className: "card-title" }, svgIcon("network"), "Interactive Network & Security Zone Topology"),
            el("div", { className: "card-sub" }, "Live pure-SVG view of WAN gateways, security zones, firewall engine, and WireGuard / IPsec tunnels (click any node to inspect)"),
          ),
        ),
        buildTopologySvgElement(
          cfg,
          appState.runtime,
          (section, subTab) => {
            if (actions?.navigate) {
              actions.navigate(section, subTab);
            } else {
              setSubTab(section, subTab ?? "");
            }
          },
          false,
        ),
      ),
    );
  }
}

function netViewOpenPinLeaseModal(ip: string, mac: string, hostname: string): void {
  const cfg = appState.workingConfig;
  const cidr = ip.includes(":") ? `${ip}/128` : `${ip}/32`;
  const safeHost = (hostname !== "—" && hostname.trim() ? hostname : ip)
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "_")
    .replace(/^_+|_+$/g, "") || "host";
  const existingIds = new Set(cfg.cluster_shared.objects.addresses.map((a) => a.id));
  let defaultObjId = `dhcp_${safeHost}`;
  let suffix = 2;
  while (existingIds.has(defaultObjId)) {
    defaultObjId = `dhcp_${safeHost}_${suffix}`;
    suffix += 1;
  }

  const objIdIn = textInput(defaultObjId, "dhcp_workstation_1");
  const bridgesWithPorts = cfg.cluster_shared.bridge_profiles.filter((bp) => bp.ports.length > 0);
  const hasMac = mac !== "—" && mac.trim().length > 0;
  const canBindDai = hasMac && bridgesWithPorts.length > 0;

  const bindDaiSw = toggleSwitch(
    "Also add Static DAI / SAVI Binding on a Bridge access port",
    canBindDai,
    undefined,
    canBindDai
      ? "Select the target bridge profile and physical/bond member port below."
      : !hasMac
        ? "Lease has no MAC address; static DAI binding is unavailable."
        : "No bridge profile has configured member ports; add slave ports to a bridge profile first.",
    { disabled: !canBindDai },
  );

  const bridgeSel = selectInput(
    bridgesWithPorts.map((bp) => ({ value: bp.bridge, label: `${bp.bridge} (${bp.ports.length} port(s))` })),
    bridgesWithPorts[0]?.bridge ?? "",
  );
  const portSel = selectInput([], "");
  const syncPortOptions = () => {
    clearEl(portSel);
    const bp = bridgesWithPorts.find((b) => b.bridge === bridgeSel.value);
    if (!bp) return;
    const sortedPorts = bp.ports.slice().sort((a, b) => Number(a.role === "uplink") - Number(b.role === "uplink"));
    for (const p of sortedPorts) {
      const o = document.createElement("option");
      o.value = p.name;
      o.textContent = `${p.name} (${p.role})`;
      portSel.appendChild(o);
    }
  };
  bridgeSel.addEventListener("change", syncPortOptions);
  syncPortOptions();

  const daiFields = el(
    "div",
    { className: "form-grid-2" },
    fieldWrap("Bridge Profile", bridgeSel),
    fieldWrap("Bridge Member Port (access preferred)", portSel),
  );
  const syncDaiVis = () => {
    daiFields.classList.toggle("hidden", !bindDaiSw.input.checked || !canBindDai);
  };
  bindDaiSw.input.addEventListener("change", syncDaiVis);
  syncDaiVis();

  openDrawer({
    title: "Pin DHCP Lease to Working Draft",
    subtitle: `${ip} · MAC ${mac} · Host ${hostname}`,
    submitLabel: "Pin to Draft",
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "form-stack" },
          fieldWrap("Address Object ID *", objIdIn, `Creates CIDR ${cidr} tagged with dhcp_pinned.`),
          bindDaiSw.root,
          daiFields,
        ),
      );
    },
    onSubmit: () => {
      const objId = objIdIn.value.trim();
      if (!objId) {
        showModalError("Enter an Address Object ID.");
        return false;
      }
      if (cfg.cluster_shared.objects.addresses.some((a) => a.id === objId)) {
        showModalError(`Address Object "${objId}" already exists. Choose a unique identifier.`);
        return false;
      }
      const doDai = canBindDai && bindDaiSw.input.checked;
      if (doDai && (!bridgeSel.value || !portSel.value)) {
        showModalError("Select both a Bridge Profile and a member port for static DAI binding.");
        return false;
      }
      mutateConfig((c) => {
        c.cluster_shared.objects.addresses.push({
          id: objId,
          cidrs: [cidr],
          ranges: [],
          dynamic_empty_ok: false,
          tags: ["dhcp_pinned"],
        });
        if (doDai) {
          const bp = c.cluster_shared.bridge_profiles.find((b) => b.bridge === bridgeSel.value);
          if (bp) {
            const exists = bp.static_bindings.some((b) => b.ip === ip && b.mac === mac);
            if (!exists) {
              bp.static_bindings.push({ port: portSel.value, mac, ip });
            }
          }
        }
      });
      showToast(
        "Lease pinned to working draft",
        `Created address object "${objId}" (${cidr})${doDai ? ` + static DAI binding on ${bridgeSel.value}/${portSel.value}` : ""}`,
        "success",
      );
    },
  });
}

// ==================== OBJECTS & GROUPS VIEW ====================

function openAddressObjModal(existing: AddressObjectConfig | null, index: number | null): void {
  const idIn = textInput(existing?.id ?? "", "corp_lan, admins_v4");
  const cidrsIn = textInput((existing?.cidrs ?? []).join(", "), "10.0.10.0/24, 10.0.20.0/24");
  const rangesIn = textInput((existing?.ranges ?? []).map((r) => `${r[0]}-${r[1]}`).join(", "), "10.0.10.50-10.0.10.60");
  const tagsIn = textInput((existing?.tags ?? []).join(", "), "env:prod, role:web");
  const dynSw = toggleSwitch("Allow empty dynamic set (dynamic_empty_ok)", existing?.dynamic_empty_ok ?? false);

  openDrawer({
    title: existing ? `Address Object "${existing.id}"` : "New Address Object",
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Identifier *", idIn),
          fieldWrap("CIDR Subnets (comma-separated)", cidrsIn),
          fieldWrap("IP Ranges (start-end)", rangesIn),
          fieldWrap("Tags (for P2 tag_selector)", tagsIn, "e.g.: env:prod, role:db"),
        ),
      );
      box.appendChild(dynSw.root);
    },
    onSubmit: () => {
      const id = idIn.value.trim();
      if (!id) {
        showModalError("Enter an address object identifier.");
        return false;
      }
      const dup = appState.workingConfig.cluster_shared.objects.addresses.some(
        (a, i) => a.id === id && i !== index,
      );
      if (dup) {
        showModalError(`Address object "${id}" already exists.`);
        return false;
      }
      const ranges: Array<[string, string]> = [];
      for (const pair of parseCsvList(rangesIn.value)) {
        const parts = pair.split("-");
        if (parts.length !== 2 || !parts[0].trim() || !parts[1].trim()) {
          showModalError(`Invalid IP range "${pair}" (expected start-end, e.g. 10.0.10.50-10.0.10.60).`);
          return false;
        }
        ranges.push([parts[0].trim(), parts[1].trim()]);
      }
      const next: AddressObjectConfig = {
        id,
        cidrs: parseCsvList(cidrsIn.value),
        ranges,
        dynamic_empty_ok: dynSw.input.checked,
        tags: parseCsvList(tagsIn.value),
      };
      mutateConfig((cfg) => {
        if (existing && index !== null && existing.id !== id) {
          renameObjectAcrossConfig(cfg, existing.id, id);
        }
        if (index !== null) cfg.cluster_shared.objects.addresses[index] = next;
        else cfg.cluster_shared.objects.addresses.push(next);
      });
      showToast(
        existing && existing.id !== id ? `Address object renamed to "${id}" (references updated)` : `Address object "${id}" saved`,
        "",
        "success",
      );
    },
  });
}

function openServiceObjModal(existing: ServiceObjectConfig | null, index: number | null): void {
  const idIn = textInput(existing?.id ?? "", "svc_https, svc_ssh_custom");
  const protoSel = selectInput(L4_PROTO_OPTIONS, existing?.protocol ?? "tcp");
  const dstPortsIn = textInput(formatPortRanges(existing?.dst_ports ?? []), "443, 8000-8080");
  const srcPortsIn = textInput(formatPortRanges(existing?.src_ports ?? []), "optional");
  const icmpIn = textInput((existing?.icmp_types ?? []).join(", "), "8, 0 (ICMP/ICMPv6 only)");

  openDrawer({
    title: existing ? `Service "${existing.id}"` : "New Service Object (L4)",
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Identifier *", idIn),
          fieldWrap("L4 Protocol *", protoSel),
          fieldWrap("Destination Ports (dst_ports)", dstPortsIn, "Single ports or start-end ranges"),
          fieldWrap("Source Ports (src_ports)", srcPortsIn),
          fieldWrap("ICMP Types (numbers)", icmpIn),
        ),
      );
    },
    onSubmit: () => {
      const id = idIn.value.trim();
      if (!id) {
        showModalError("Enter a service object identifier.");
        return false;
      }
      const dup = appState.workingConfig.cluster_shared.objects.services.some(
        (s, i) => s.id === id && i !== index,
      );
      if (dup) {
        showModalError(`Service object "${id}" already exists.`);
        return false;
      }
      const dstRes = parsePortRangesStrict(dstPortsIn.value);
      if (!dstRes.ok) {
        showModalError(`Destination ports: ${dstRes.error}`);
        return false;
      }
      const srcRes = parsePortRangesStrict(srcPortsIn.value);
      if (!srcRes.ok) {
        showModalError(`Source ports: ${srcRes.error}`);
        return false;
      }
      const next: ServiceObjectConfig = {
        id,
        protocol: protoSel.value as L4Proto,
        dst_ports: dstRes.ranges,
        src_ports: srcRes.ranges,
        icmp_types: parseIntList(icmpIn.value),
      };
      mutateConfig((cfg) => {
        if (existing && index !== null && existing.id !== id) {
          renameObjectAcrossConfig(cfg, existing.id, id);
        }
        if (index !== null) cfg.cluster_shared.objects.services[index] = next;
        else cfg.cluster_shared.objects.services.push(next);
      });
      showToast(
        existing && existing.id !== id ? `Service renamed to "${id}" (references updated)` : `Service "${id}" saved`,
        "",
        "success",
      );
    },
  });
}

function openGroupModal(existing: ObjectGroupConfig | null, index: number | null): void {
  const idIn = textInput(existing?.id ?? "", "grp_prod_web");
  const kindSel = selectInput(
    [
      { value: "address", label: "Address (subnets / tag_selector)" },
      { value: "service", label: "Service (ports / protocols)" },
      { value: "domain", label: "Domain" },
      { value: "url", label: "URL" },
      { value: "identity", label: "Identity / SPIFFE" },
      { value: "schedule", label: "Schedule" },
    ],
    existing?.kind ?? "address",
  );
  const membersIn = textInput((existing?.members ?? []).join(", "), "Member IDs of the same type (Object DAG depth <= 4)");
  const tagSelIn = textInput(existing?.tag_selector ?? "", "env:prod AND role:web AND NOT tier:dev");
  const maxIn = numberInput(existing?.max_entries ?? 4096, 1, 65536);

  openDrawer({
    title: existing ? `Object Group "${existing.id}"` : "New Homogeneous Object Group",
    subtitle: "Mixing OSI types within a single group is forbidden by invariant RULE-08",
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Group Identifier *", idIn),
          fieldWrap("Object Type (strictly homogeneous) *", kindSel),
          fieldWrap("Members (comma-separated IDs)", membersIn),
          fieldWrap("P2 Tag Selector (for Address)", tagSelIn),
          fieldWrap("Entry Limit (max_entries)", maxIn),
        ),
      );
    },
    onSubmit: () => {
      const id = idIn.value.trim();
      if (!id) {
        showModalError("Enter a group identifier.");
        return false;
      }
      const dup = appState.workingConfig.cluster_shared.groups.some(
        (g, i) => g.id === id && i !== index,
      );
      if (dup) {
        showModalError(`Object group "${id}" already exists.`);
        return false;
      }
      const next: ObjectGroupConfig = {
        id,
        kind: kindSel.value as ObjectKind,
        members: parseCsvList(membersIn.value),
        tag_selector: tagSelIn.value.trim() || null,
        max_entries: parseIntOr(maxIn.value, 4096),
      };
      mutateConfig((cfg) => {
        if (existing && index !== null && existing.id !== id) {
          renameObjectAcrossConfig(cfg, existing.id, id);
        }
        if (index !== null) cfg.cluster_shared.groups[index] = next;
        else cfg.cluster_shared.groups.push(next);
      });
      showToast(
        existing && existing.id !== id ? `Group renamed to "${id}" (references updated)` : `Group "${id}" saved`,
        "",
        "success",
      );
    },
  });
}

export function renderObjectsView(root: HTMLElement): void {
  clearEl(root);
  const cfg = appState.workingConfig;
  const objs = cfg.cluster_shared.objects;
  const refDetails = computeObjectRefDetails(cfg);
  const activeTab = appState.subTabs.objects || "addresses";

  root.appendChild(
    el(
      "div",
      { className: "page-header" },
      el(
        "div",
        null,
        el("h2", { className: "page-title" }, "Policy Objects & Homogeneous Groups"),
        el("p", { className: "page-sub" }, "6 typed OSI object classes (RULE-08) with in_use reference tracking and dynamic P2 Tag Selector"),
      ),
    ),
  );

  root.appendChild(
    subtabBar(
      [
        { id: "addresses", label: "Addresses", count: objs.addresses.length },
        { id: "services", label: "Services", count: objs.services.length },
        { id: "domains_urls", label: "Domains & URLs", count: objs.domains.length + objs.urls.length },
        { id: "identities_schedules", label: "Identities & Schedules", count: objs.identities.length + objs.schedules.length },
        { id: "groups", label: "Groups (DAG)", count: cfg.cluster_shared.groups.length },
      ],
      activeTab,
      (id) => setSubTab("objects", id),
    ),
  );

  if (activeTab === "addresses") {
    const card = el(
      "section",
      { className: "card" },
      el(
        "div",
        { className: "card-head" },
        el("div", { className: "card-title" }, "Address Objects (IPv4 / IPv6 CIDRs, ranges, tags)"),
        el("button", { type: "button", className: "btn btn-sm btn-primary mutating-btn", onClick: () => openAddressObjModal(null, null) }, svgIcon("plus"), "Add Address"),
      ),
      objs.addresses.length === 0
        ? emptyState("No address objects", "Create named subnets and tags to reuse across firewall rules.")
        : el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", null, "ID"), el("th", null, "CIDRs / Ranges"), el("th", null, "Tags"), el("th", null, "References"), el("th", null, "Actions"))),
              el(
                "tbody",
                null,
                ...objs.addresses.map((a, idx) => {
                  const usedBy = refDetails.get(a.id) ?? [];
                  const useCount = usedBy.length;
                  return el(
                    "tr",
                    null,
                    el("td", { className: "mono" }, el("strong", null, a.id)),
                    el("td", { className: "mono" }, [...a.cidrs, ...a.ranges.map((r) => `${r[0]}-${r[1]}`)].join(", ") || "—"),
                    el("td", null, ...(a.tags.length ? a.tags.map((t) => badge(t, "purple")) : [el("span", { className: "muted" }, "—")])),
                    el("td", null, badge(`in_use: ${useCount}`, useCount > 0 ? "primary" : "neutral")),
                    el(
                      "td",
                      null,
                      el(
                        "div",
                        { className: "row-actions" },
                        el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit", onClick: () => openAddressObjModal(a, idx) }, svgIcon("edit")),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "icon-btn icon-btn-danger mutating-btn",
                            disabled: useCount > 0,
                            title: useCount > 0 ? `In use by: ${usedBy.slice(0, 4).join(", ")}` : "Delete",
                            onClick: () => {
                              if (useCount > 0) {
                                showToast(`Address "${a.id}" is in use`, `Referenced by: ${usedBy.slice(0, 6).join(", ")}`, "warn");
                                return;
                              }
                              openConfirmModal(`Delete address object "${a.id}"?`, "This address object will be removed from candidate.", "Delete", () => {
                                mutateConfig((c) => { c.cluster_shared.objects.addresses.splice(idx, 1); });
                              });
                            },
                          },
                          svgIcon("trash"),
                        ),
                      ),
                    ),
                  );
                }),
              ),
            ),
          ),
    );
    root.appendChild(card);
  } else if (activeTab === "services") {
    const card = el(
      "section",
      { className: "card" },
      el(
        "div",
        { className: "card-head" },
        el("div", { className: "card-title" }, "L4 Services (TCP / UDP / SCTP / ICMP)"),
        el("button", { type: "button", className: "btn btn-sm btn-primary mutating-btn", onClick: () => openServiceObjModal(null, null) }, svgIcon("plus"), "Add Service"),
      ),
      objs.services.length === 0
        ? emptyState("No services", "Define reusable services (HTTPS 443, DNS 53, SSH 22, etc.) to keep firewall rules clean.")
        : el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", null, "ID"), el("th", null, "Protocol"), el("th", null, "Dst Ports"), el("th", null, "Src / ICMP"), el("th", null, "References"), el("th", null, "Actions"))),
              el(
                "tbody",
                null,
                ...objs.services.map((s, idx) => {
                  const usedBy = refDetails.get(s.id) ?? [];
                  const useCount = usedBy.length;
                  return el(
                    "tr",
                    null,
                    el("td", { className: "mono" }, el("strong", null, s.id)),
                    el("td", null, badge(s.protocol.toUpperCase(), "mono")),
                    el("td", { className: "mono" }, formatPortRanges(s.dst_ports) || "any"),
                    el("td", { className: "mono" }, s.icmp_types.length ? `icmp:${s.icmp_types.join(",")}` : formatPortRanges(s.src_ports) || "—"),
                    el("td", null, badge(`in_use: ${useCount}`, useCount > 0 ? "primary" : "neutral")),
                    el(
                      "td",
                      null,
                      el(
                        "div",
                        { className: "row-actions" },
                        el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit", onClick: () => openServiceObjModal(s, idx) }, svgIcon("edit")),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "icon-btn icon-btn-danger mutating-btn",
                            disabled: useCount > 0,
                            title: useCount > 0 ? `In use by: ${usedBy.slice(0, 4).join(", ")}` : "Delete",
                            onClick: () => {
                              if (useCount > 0) {
                                showToast(`Service "${s.id}" is in use`, `Referenced by: ${usedBy.slice(0, 6).join(", ")}`, "warn");
                                return;
                              }
                              openConfirmModal(`Delete service object "${s.id}"?`, "This service object will be removed from candidate.", "Delete", () => {
                                mutateConfig((c) => { c.cluster_shared.objects.services.splice(idx, 1); });
                              });
                            },
                          },
                          svgIcon("trash"),
                        ),
                      ),
                    ),
                  );
                }),
              ),
            ),
          ),
    );
    root.appendChild(card);
  } else if (activeTab === "domains_urls") {
    const addDomain = (existing: DomainObjectConfig | null, idx: number | null) => {
      const idIn = textInput(existing?.id ?? "", "dom_corp_saas");
      const listIn = textInput((existing?.domains ?? []).join(", "), "api.github.com, *.corp.internal");
      openDrawer({
        title: existing ? `Domains "${existing.id}"` : "New Domain Object (DNS / SNI)",
        renderBody: (box) => {
          box.appendChild(el("div", { className: "form-stack" }, fieldWrap("Object ID *", idIn), fieldWrap("Domains (comma-separated)", listIn)));
        },
        onSubmit: () => {
          const id = idIn.value.trim();
          if (!id) {
            showModalError("Enter a domain object ID.");
            return false;
          }
          if (appState.workingConfig.cluster_shared.objects.domains.some((d, i) => d.id === id && i !== idx)) {
            showModalError(`Domain object "${id}" already exists.`);
            return false;
          }
          const next: DomainObjectConfig = { id, domains: parseCsvList(listIn.value) };
          mutateConfig((c) => {
            if (existing && idx !== null && existing.id !== id) {
              renameObjectAcrossConfig(c, existing.id, id);
            }
            if (idx !== null) c.cluster_shared.objects.domains[idx] = next;
            else c.cluster_shared.objects.domains.push(next);
          });
        },
      });
    };
    const addUrl = (existing: UrlObjectConfig | null, idx: number | null) => {
      const idIn = textInput(existing?.id ?? "", "url_updates");
      const listIn = textInput((existing?.patterns ?? []).join(", "), "https://deb.debian.org/*");
      openDrawer({
        title: existing ? `URL Patterns "${existing.id}"` : "New URL Object (L7)",
        renderBody: (box) => {
          box.appendChild(el("div", { className: "form-stack" }, fieldWrap("Object ID *", idIn), fieldWrap("URL Patterns (comma-separated)", listIn)));
        },
        onSubmit: () => {
          const id = idIn.value.trim();
          if (!id) {
            showModalError("Enter a URL object ID.");
            return false;
          }
          if (appState.workingConfig.cluster_shared.objects.urls.some((u, i) => u.id === id && i !== idx)) {
            showModalError(`URL object "${id}" already exists.`);
            return false;
          }
          const next: UrlObjectConfig = { id, patterns: parseCsvList(listIn.value) };
          mutateConfig((c) => {
            if (existing && idx !== null && existing.id !== id) {
              renameObjectAcrossConfig(c, existing.id, id);
            }
            if (idx !== null) c.cluster_shared.objects.urls[idx] = next;
            else c.cluster_shared.objects.urls.push(next);
          });
        },
      });
    };

    root.appendChild(
      el(
        "div",
        { className: "grid-2" },
        el(
          "section",
          { className: "card" },
          el("div", { className: "card-head" }, el("div", { className: "card-title" }, "Domain Objects"), el("button", { type: "button", className: "btn btn-xs btn-primary mutating-btn", onClick: () => addDomain(null, null) }, "+ Add")),
          objs.domains.length === 0
            ? el("p", { className: "muted" }, "No domain objects defined.")
            : el(
                "div",
                { className: "table-wrap" },
                el(
                  "table",
                  { className: "data-table" },
                  el("thead", null, el("tr", null, el("th", null, "ID"), el("th", null, "Domains"), el("th", null, "Refs"), el("th", null, "Actions"))),
                  el(
                    "tbody",
                    null,
                    ...objs.domains.map((d, i) => {
                      const usedBy = refDetails.get(d.id) ?? [];
                      const useCount = usedBy.length;
                      return el(
                        "tr",
                        null,
                        el("td", { className: "mono" }, d.id),
                        el("td", { className: "mono" }, d.domains.join(", ")),
                        el("td", null, badge(`in_use: ${useCount}`, useCount > 0 ? "primary" : "neutral")),
                        el(
                          "td",
                          null,
                          el(
                            "div",
                            { className: "row-actions" },
                            el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit", onClick: () => addDomain(d, i) }, svgIcon("edit")),
                            el(
                              "button",
                              {
                                type: "button",
                                className: "icon-btn icon-btn-danger mutating-btn",
                                disabled: useCount > 0,
                                title: useCount > 0 ? `In use by: ${usedBy.slice(0, 4).join(", ")}` : "Delete",
                                onClick: () => {
                                  if (useCount > 0) {
                                    showToast(`Domain "${d.id}" is in use`, `Referenced by: ${usedBy.slice(0, 6).join(", ")}`, "warn");
                                    return;
                                  }
                                  openConfirmModal(`Delete domain object "${d.id}"?`, "This domain object will be removed from candidate.", "Delete", () => {
                                    mutateConfig((c) => { c.cluster_shared.objects.domains.splice(i, 1); });
                                  });
                                },
                              },
                              svgIcon("trash"),
                            ),
                          ),
                        ),
                      );
                    }),
                  ),
                ),
              ),
        ),
        el(
          "section",
          { className: "card" },
          el("div", { className: "card-head" }, el("div", { className: "card-title" }, "URL Objects (L7)"), el("button", { type: "button", className: "btn btn-xs btn-primary mutating-btn", onClick: () => addUrl(null, null) }, "+ Add")),
          objs.urls.length === 0
            ? el("p", { className: "muted" }, "No URL objects defined.")
            : el(
                "div",
                { className: "table-wrap" },
                el(
                  "table",
                  { className: "data-table" },
                  el("thead", null, el("tr", null, el("th", null, "ID"), el("th", null, "Patterns"), el("th", null, "Refs"), el("th", null, "Actions"))),
                  el(
                    "tbody",
                    null,
                    ...objs.urls.map((u, i) => {
                      const usedBy = refDetails.get(u.id) ?? [];
                      const useCount = usedBy.length;
                      return el(
                        "tr",
                        null,
                        el("td", { className: "mono" }, u.id),
                        el("td", { className: "mono" }, u.patterns.join(", ")),
                        el("td", null, badge(`in_use: ${useCount}`, useCount > 0 ? "primary" : "neutral")),
                        el(
                          "td",
                          null,
                          el(
                            "div",
                            { className: "row-actions" },
                            el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit", onClick: () => addUrl(u, i) }, svgIcon("edit")),
                            el(
                              "button",
                              {
                                type: "button",
                                className: "icon-btn icon-btn-danger mutating-btn",
                                disabled: useCount > 0,
                                title: useCount > 0 ? `In use by: ${usedBy.slice(0, 4).join(", ")}` : "Delete",
                                onClick: () => {
                                  if (useCount > 0) {
                                    showToast(`URL object "${u.id}" is in use`, `Referenced by: ${usedBy.slice(0, 6).join(", ")}`, "warn");
                                    return;
                                  }
                                  openConfirmModal(`Delete URL object "${u.id}"?`, "This URL object will be removed from candidate.", "Delete", () => {
                                    mutateConfig((c) => { c.cluster_shared.objects.urls.splice(i, 1); });
                                  });
                                },
                              },
                              svgIcon("trash"),
                            ),
                          ),
                        ),
                      );
                    }),
                  ),
                ),
              ),
        ),
      ),
    );
  } else if (activeTab === "identities_schedules") {
    const addIdent = (existing: IdentityObjectConfig | null, idx: number | null) => {
      const idIn = textInput(existing?.id ?? "", "id_devops");
      const subjIn = textInput((existing?.subjects ?? []).join(", "), "alice, bob");
      const spiffeIn = textInput((existing?.spiffe_ids ?? []).join(", "), "spiffe://corp.internal/ns/prod/sa/api");
      openDrawer({
        title: existing ? `Identity "${existing.id}"` : "New Identity / SPIFFE Object (P2)",
        renderBody: (box) => {
          box.appendChild(el("div", { className: "form-stack" }, fieldWrap("Object ID *", idIn), fieldWrap("Users / Subjects", subjIn), fieldWrap("SPIFFE Workload IDs (spiffe://...)", spiffeIn)));
        },
        onSubmit: () => {
          const id = idIn.value.trim();
          if (!id) {
            showModalError("Enter an identity object ID.");
            return false;
          }
          if (appState.workingConfig.cluster_shared.objects.identities.some((it, i) => it.id === id && i !== idx)) {
            showModalError(`Identity object "${id}" already exists.`);
            return false;
          }
          const next: IdentityObjectConfig = {
            id,
            subjects: parseCsvList(subjIn.value),
            spiffe_ids: parseCsvList(spiffeIn.value),
          };
          mutateConfig((c) => {
            if (existing && idx !== null && existing.id !== id) {
              renameObjectAcrossConfig(c, existing.id, id);
            }
            if (idx !== null) c.cluster_shared.objects.identities[idx] = next;
            else c.cluster_shared.objects.identities.push(next);
          });
        },
      });
    };
    const WEEKDAY_LIST: Array<{ id: Weekday; label: string }> = [
      { id: "mon", label: "Mon" },
      { id: "tue", label: "Tue" },
      { id: "wed", label: "Wed" },
      { id: "thu", label: "Thu" },
      { id: "fri", label: "Fri" },
      { id: "sat", label: "Sat" },
      { id: "sun", label: "Sun" },
    ];
    const formatScheduleWindow = (sc: ScheduleObjectConfig): string => {
      const days = sc.days_of_week && sc.days_of_week.length > 0 ? sc.days_of_week.map((d) => d.toUpperCase()).join(",") : "Every day";
      const time = sc.start_time && sc.end_time ? `${sc.start_time}–${sc.end_time}` : "00:00–24:00";
      const off = sc.utc_offset_minutes ?? 0;
      const sign = off >= 0 ? "+" : "-";
      const absM = Math.abs(off);
      const tz = sc.timezone_label ? sc.timezone_label : `UTC${sign}${String(Math.floor(absM / 60)).padStart(2, "0")}:${String(absM % 60).padStart(2, "0")}`;
      return `${days} · ${time} (${tz})`;
    };
    const addSched = (existing: ScheduleObjectConfig | null, idx: number | null) => {
      const idIn = textInput(existing?.id ?? "", "sched_workhours");
      const activeSw = toggleSwitch("Schedule enabled (master switch)", existing?.active ?? true);
      const expSel = selectInput(
        [
          { value: "immediate", label: "Immediate (drop conntrack within <= 1s)" },
          { value: "graceful", label: "Graceful (keep existing sessions)" },
        ],
        existing?.on_expire ?? "immediate",
      );
      const selectedDays = new Set<Weekday>(existing?.days_of_week ?? []);
      const dayChips = el("div", { className: "nic-picker-list" });
      for (const wd of WEEKDAY_LIST) {
        const cb = el("input", {
          type: "checkbox",
          checked: selectedDays.has(wd.id),
          onChange: () => {
            if (cb.checked) selectedDays.add(wd.id);
            else selectedDays.delete(wd.id);
          },
        });
        dayChips.appendChild(el("label", { className: "nic-chip" }, cb, el("strong", null, wd.label)));
      }
      const startIn = textInput(existing?.start_time ?? "", "08:00 (blank = all day)");
      const endIn = textInput(existing?.end_time ?? "", "18:00 (overnight supported, e.g. 22:00–06:00)");
      const offsetIn = numberInput(existing?.utc_offset_minutes ?? 0, -720, 840, "0 (UTC), 180 (+03:00)");
      const tzLabelIn = textInput(existing?.timezone_label ?? "", "Europe/Moscow or UTC+3 (opt.)");

      openDrawer({
        title: existing ? `Schedule "${existing.id}"` : "New Time-Window Schedule",
        subtitle: "Evaluated every 30s by firewall-agent with automatic immediate or graceful session expiry",
        renderBody: (box) => {
          box.appendChild(
            el(
              "div",
              { className: "form-stack" },
              fieldWrap("Schedule ID *", idIn),
              activeSw.root,
              fieldWrap("Active Days of Week (leave all unchecked for every day)", dayChips),
              el(
                "div",
                { className: "form-grid-2" },
                fieldWrap("Start Time (HH:MM)", startIn),
                fieldWrap("End Time (HH:MM)", endIn),
              ),
              el(
                "div",
                { className: "form-grid-2" },
                fieldWrap("UTC Offset (minutes)", offsetIn, "e.g. 0 for UTC, 180 for UTC+3, -300 for UTC-5"),
                fieldWrap("Timezone Label", tzLabelIn),
              ),
              fieldWrap("Behavior on Window Expiry (on_expire)", expSel),
            ),
          );
        },
        onSubmit: () => {
          const id = idIn.value.trim();
          if (!id) {
            showModalError("Enter a schedule ID.");
            return false;
          }
          if (appState.workingConfig.cluster_shared.objects.schedules.some((sc, i) => sc.id === id && i !== idx)) {
            showModalError(`Schedule "${id}" already exists.`);
            return false;
          }
          const st = startIn.value.trim() || null;
          const et = endIn.value.trim() || null;
          const hhmmRe = /^([01]\d|2[0-3]):[0-5]\d$/;
          if ((st && !et) || (!st && et)) {
            showModalError("Specify both Start Time and End Time (HH:MM), or leave both blank for 24h.");
            return false;
          }
          if (st && !hhmmRe.test(st)) {
            showModalError("Start Time must be in 24-hour HH:MM format (e.g. 08:30).");
            return false;
          }
          if (et && !hhmmRe.test(et)) {
            showModalError("End Time must be in 24-hour HH:MM format (e.g. 18:00).");
            return false;
          }
          const off = parseIntOr(offsetIn.value, 0);
          if (off < -720 || off > 840) {
            showModalError("UTC offset must be between -720 and +840 minutes.");
            return false;
          }
          const orderedDays = WEEKDAY_LIST.map((w) => w.id).filter((d) => selectedDays.has(d));
          const next: ScheduleObjectConfig = {
            id,
            active: activeSw.input.checked,
            on_expire: expSel.value as RevokeMode,
            days_of_week: orderedDays,
            start_time: st,
            end_time: et,
            utc_offset_minutes: off,
            timezone_label: tzLabelIn.value.trim() || null,
          };
          mutateConfig((c) => {
            if (existing && idx !== null && existing.id !== id) {
              renameObjectAcrossConfig(c, existing.id, id);
            }
            if (idx !== null) c.cluster_shared.objects.schedules[idx] = next;
            else c.cluster_shared.objects.schedules.push(next);
          });
        },
      });
    };

    root.appendChild(
      el(
        "div",
        { className: "grid-2" },
        el(
          "section",
          { className: "card" },
          el("div", { className: "card-head" }, el("div", { className: "card-title" }, "Identities & SPIFFE (P2)"), el("button", { type: "button", className: "btn btn-xs btn-primary mutating-btn", onClick: () => addIdent(null, null) }, "+ Add")),
          objs.identities.length === 0
            ? el("p", { className: "muted" }, "No identity objects defined.")
            : el(
                "div",
                { className: "table-wrap" },
                el(
                  "table",
                  { className: "data-table" },
                  el("thead", null, el("tr", null, el("th", null, "ID"), el("th", null, "Subjects / SPIFFE"), el("th", null, "Refs"), el("th", null, "Actions"))),
                  el(
                    "tbody",
                    null,
                    ...objs.identities.map((it, i) => {
                      const usedBy = refDetails.get(it.id) ?? [];
                      const useCount = usedBy.length;
                      return el(
                        "tr",
                        null,
                        el("td", { className: "mono" }, it.id),
                        el("td", { className: "mono" }, [...it.subjects, ...it.spiffe_ids].join(", ")),
                        el("td", null, badge(`in_use: ${useCount}`, useCount > 0 ? "primary" : "neutral")),
                        el(
                          "td",
                          null,
                          el(
                            "div",
                            { className: "row-actions" },
                            el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit", onClick: () => addIdent(it, i) }, svgIcon("edit")),
                            el(
                              "button",
                              {
                                type: "button",
                                className: "icon-btn icon-btn-danger mutating-btn",
                                disabled: useCount > 0,
                                title: useCount > 0 ? `In use by: ${usedBy.slice(0, 4).join(", ")}` : "Delete",
                                onClick: () => {
                                  if (useCount > 0) {
                                    showToast(`Identity "${it.id}" is in use`, `Referenced by: ${usedBy.slice(0, 6).join(", ")}`, "warn");
                                    return;
                                  }
                                  openConfirmModal(`Delete identity object "${it.id}"?`, "This identity object will be removed from candidate.", "Delete", () => {
                                    mutateConfig((c) => { c.cluster_shared.objects.identities.splice(i, 1); });
                                  });
                                },
                              },
                              svgIcon("trash"),
                            ),
                          ),
                        ),
                      );
                    }),
                  ),
                ),
              ),
        ),
        el(
          "section",
          { className: "card" },
          el("div", { className: "card-head" }, el("div", { className: "card-title" }, "Schedules"), el("button", { type: "button", className: "btn btn-xs btn-primary mutating-btn", onClick: () => addSched(null, null) }, "+ Add")),
          objs.schedules.length === 0
            ? el("p", { className: "muted" }, "No schedules defined.")
            : el(
                "div",
                { className: "table-wrap" },
                el(
                  "table",
                  { className: "data-table" },
                  el("thead", null, el("tr", null, el("th", null, "ID"), el("th", null, "Window"), el("th", null, "Status"), el("th", null, "On Expire"), el("th", null, "Refs"), el("th", null, "Actions"))),
                  el(
                    "tbody",
                    null,
                    ...objs.schedules.map((sc, i) => {
                      const usedBy = refDetails.get(sc.id) ?? [];
                      const useCount = usedBy.length;
                      return el(
                        "tr",
                        null,
                        el("td", { className: "mono" }, sc.id),
                        el("td", { className: "cell-sub mono" }, formatScheduleWindow(sc)),
                        el("td", null, badge(sc.active ? "Active" : "Disabled", sc.active ? "success" : "neutral")),
                        el("td", null, badge(sc.on_expire, "mono")),
                        el("td", null, badge(`in_use: ${useCount}`, useCount > 0 ? "primary" : "neutral")),
                        el(
                          "td",
                          null,
                          el(
                            "div",
                            { className: "row-actions" },
                            el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit", onClick: () => addSched(sc, i) }, svgIcon("edit")),
                            el(
                              "button",
                              {
                                type: "button",
                                className: "icon-btn icon-btn-danger mutating-btn",
                                disabled: useCount > 0,
                                title: useCount > 0 ? `In use by: ${usedBy.slice(0, 4).join(", ")}` : "Delete",
                                onClick: () => {
                                  if (useCount > 0) {
                                    showToast(`Schedule "${sc.id}" is in use`, `Referenced by: ${usedBy.slice(0, 6).join(", ")}`, "warn");
                                    return;
                                  }
                                  openConfirmModal(`Delete schedule "${sc.id}"?`, "This schedule object will be removed from candidate.", "Delete", () => {
                                    mutateConfig((c) => { c.cluster_shared.objects.schedules.splice(i, 1); });
                                  });
                                },
                              },
                              svgIcon("trash"),
                            ),
                          ),
                        ),
                      );
                    }),
                  ),
                ),
              ),
        ),
      ),
    );
  } else if (activeTab === "groups") {
    const card = el(
      "section",
      { className: "card" },
      el(
        "div",
        { className: "card-head" },
        el("div", { className: "card-title" }, "Homogeneous Object Groups (Object DAG + P2 Tag Selector)"),
        el("button", { type: "button", className: "btn btn-sm btn-primary mutating-btn", onClick: () => openGroupModal(null, null) }, svgIcon("plus"), "Add Group"),
      ),
      cfg.cluster_shared.groups.length === 0
        ? emptyState("No object groups", "Combine objects of the same type or use a dynamic tag_selector predicate.")
        : el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", null, "Group ID"), el("th", null, "Type"), el("th", null, "Members"), el("th", null, "Tag Selector (P2)"), el("th", null, "References"), el("th", null, "Actions"))),
              el(
                "tbody",
                null,
                ...cfg.cluster_shared.groups.map((g, idx) => {
                  const usedBy = refDetails.get(g.id) ?? [];
                  const useCount = usedBy.length;
                  return el(
                    "tr",
                    null,
                    el("td", { className: "mono" }, el("strong", null, g.id)),
                    el("td", null, badge(g.kind, "primary")),
                    el("td", { className: "mono" }, g.members.join(", ") || "—"),
                    el("td", { className: "mono" }, g.tag_selector ?? "—"),
                    el("td", null, badge(`in_use: ${useCount}`, useCount > 0 ? "primary" : "neutral")),
                    el(
                      "td",
                      null,
                      el(
                        "div",
                        { className: "row-actions" },
                        el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit", onClick: () => openGroupModal(g, idx) }, svgIcon("edit")),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "icon-btn icon-btn-danger mutating-btn",
                            disabled: useCount > 0,
                            title: useCount > 0 ? `In use by: ${usedBy.slice(0, 4).join(", ")}` : "Delete",
                            onClick: () => {
                              if (useCount > 0) {
                                showToast(`Group "${g.id}" is in use`, `Referenced by: ${usedBy.slice(0, 6).join(", ")}`, "warn");
                                return;
                              }
                              openConfirmModal(`Delete object group "${g.id}"?`, "This homogeneous object group will be removed from candidate.", "Delete", () => {
                                mutateConfig((c) => { c.cluster_shared.groups.splice(idx, 1); });
                              });
                            },
                          },
                          svgIcon("trash"),
                        ),
                      ),
                    ),
                  );
                }),
              ),
            ),
          ),
    );
    root.appendChild(card);
  }
}
