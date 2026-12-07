// Pure-SVG Interactive Network & Zone Topology Map (100% Air-Gapped, Strict CSP compliant).
// Uses document.createElementNS("http://www.w3.org/2000/svg", ...) with CSS variables only.

import { el } from "./dom.js";
import type { FirewallConfig, NavSectionId, RuntimeStatusPayload } from "./types.js";

const TOPO_SVG_NS = "http://www.w3.org/2000/svg";

function topoSvgEl<K extends keyof SVGElementTagNameMap>(
  tag: K,
  attrs?: Record<string, string | number>,
  text?: string,
): SVGElementTagNameMap[K] {
  const node = document.createElementNS(TOPO_SVG_NS, tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      node.setAttribute(k, String(v));
    }
  }
  if (text !== undefined) {
    node.textContent = text;
  }
  return node;
}

function topoTruncate(raw: string, maxLen: number): string {
  if (raw.length <= maxLen) return raw;
  return `${raw.slice(0, Math.max(1, maxLen - 1))}…`;
}

interface TopoNodeSpec {
  id: string;
  title: string;
  subtitle: string;
  status: "up" | "down" | "warn" | "neutral";
  ariaLabel: string;
  onActivate: () => void;
  isCore?: boolean;
}

function topoDrawNode(
  svg: SVGSVGElement,
  x: number,
  y: number,
  w: number,
  h: number,
  spec: TopoNodeSpec,
): void {
  const g = topoSvgEl("g", {
    class: spec.isCore ? "topo-node topo-node-core" : "topo-node",
    tabindex: "0",
    role: "button",
    "aria-label": spec.ariaLabel,
  });

  g.appendChild(topoSvgEl("rect", { x, y, width: w, height: h, class: "topo-node-rect" }));

  const dotClass =
    spec.status === "up"
      ? "topo-node-up"
      : spec.status === "down"
        ? "topo-node-down"
        : spec.status === "warn"
          ? "topo-node-warn"
          : "topo-text-sub";
  g.appendChild(topoSvgEl("circle", { cx: x + 13, cy: y + 17, r: 4.5, class: dotClass }));

  g.appendChild(
    topoSvgEl(
      "text",
      { x: x + 24, y: y + 21, class: "topo-text-title" },
      topoTruncate(spec.title, spec.isCore ? 24 : 20),
    ),
  );
  g.appendChild(
    topoSvgEl(
      "text",
      { x: x + 12, y: y + 39, class: "topo-text-sub" },
      topoTruncate(spec.subtitle, spec.isCore ? 28 : 24),
    ),
  );

  g.addEventListener("click", spec.onActivate);
  g.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" || ev.key === " ") {
      ev.preventDefault();
      spec.onActivate();
    }
  });

  svg.appendChild(g);
}

function topoDrawCurve(
  svg: SVGSVGElement,
  x1: number,
  y1: number,
  x2: number,
  y2: number,
  extraClass = "",
): void {
  const midX = ((x1 + x2) / 2).toFixed(1);
  const d = `M ${x1.toFixed(1)} ${y1.toFixed(1)} C ${midX} ${y1.toFixed(1)}, ${midX} ${y2.toFixed(1)}, ${x2.toFixed(1)} ${y2.toFixed(1)}`;
  const cls = extraClass ? `topo-edge-line ${extraClass}` : "topo-edge-line";
  svg.appendChild(topoSvgEl("path", { d, class: cls }));
}

export function buildTopologySvgElement(
  cfg: FirewallConfig,
  runtime: RuntimeStatusPayload | null,
  onNavigate: (section: NavSectionId, subTab?: string) => void,
  compact = false,
): HTMLDivElement {
  const cs = cfg.cluster_shared;
  const ifaces = cfg.node_local.interfaces;
  const gwStatusById = new Map<string, string>();
  for (const gw of runtime?.dataplane?.wan_gateways ?? []) {
    gwStatusById.set(gw.id, gw.status.toLowerCase());
  }

  // Column 1: WAN Gateways & External Uplinks
  const col1: TopoNodeSpec[] = cs.routing.gateways.map((gw) => {
    const st = gwStatusById.get(gw.id);
    const status: TopoNodeSpec["status"] =
      st === "up" || st === "healthy" ? "up" : st === "down" ? "down" : "warn";
    return {
      id: `gw:${gw.id}`,
      title: gw.id,
      subtitle: `${gw.interface} · ${gw.nexthop ?? "dynamic"}`,
      status,
      ariaLabel: `WAN Gateway ${gw.id} on ${gw.interface}, inspect Multi-WAN routing`,
      onActivate: () => onNavigate("routing", "multiwan"),
    };
  });
  if (col1.length === 0) {
    for (const iface of ifaces.filter((i) => i.zone && cs.zones.some((z) => z.name === i.zone && (z.role === "external" || z.role === "external_dedicated")))) {
      col1.push({
        id: `wan-if:${iface.name}`,
        title: `Uplink ${iface.name}`,
        subtitle: iface.node_addresses[0] ?? (iface.dhcp4_client ? "DHCPv4" : iface.kind),
        status: "up",
        ariaLabel: `External interface ${iface.name}, open Interfaces`,
        onActivate: () => onNavigate("network", "interfaces"),
      });
    }
  }
  if (col1.length === 0) {
    col1.push({
      id: "gw:none",
      title: "No WAN Gateways",
      subtitle: "Click to configure Multi-WAN",
      status: "warn",
      ariaLabel: "Configure WAN Gateways",
      onActivate: () => onNavigate("routing", "multiwan"),
    });
  }

  // Column 2: Security Zones & Bound Interfaces
  const col2: TopoNodeSpec[] = cs.zones.map((z) => {
    const boundIfs = ifaces.filter((i) => i.zone === z.name).map((i) => i.name);
    const ruleCount = cs.rules.filter((r) => r.enabled && (r.ingress_zone === z.name || r.egress_zone === z.name)).length;
    return {
      id: `zone:${z.name}`,
      title: `Zone: ${z.name}`,
      subtitle: `${z.role} · ${boundIfs.length > 0 ? boundIfs.join(",") : "no NIC"} (${ruleCount} ACL)`,
      status: boundIfs.length > 0 ? "up" : "warn",
      ariaLabel: `Security zone ${z.name} (${z.role}), open Firewall Policy`,
      onActivate: () => onNavigate("policy", "rules"),
    };
  });
  if (col2.length === 0) {
    col2.push({
      id: "zone:none",
      title: "No Security Zones",
      subtitle: "Click to create Zones",
      status: "warn",
      ariaLabel: "Create security zones",
      onActivate: () => onNavigate("network", "zones"),
    });
  }

  // Column 3: NGFW Core (Dataplane, HA, IPS, DNS, XDP)
  const haState = runtime?.ha_status?.state ?? (cfg.node_local.ha_enabled ? "active" : "standalone");
  const ipsActive = Boolean(cs.ips.enabled);
  const xdpActive = Boolean(cs.ebpf.xdp_enabled);
  const dnsActive = Boolean(cs.ti_and_dns.dns_proxy.enabled);
  const dhcpActive = Boolean(cs.dhcp_server?.enabled);
  const coreNode: TopoNodeSpec = {
    id: "core:ngfw",
    title: cfg.node_local.node_id || "Rust NGFW Core",
    subtitle: `HA:${haState} · ACL:${cs.rules.length} · ${ipsActive ? "IPS" : "L4"}${xdpActive ? "+XDP" : ""}${dnsActive ? "+DNS" : ""}${dhcpActive ? "+DHCP" : ""}`,
    status: haState === "standby" || haState === "fenced_standby" ? "warn" : "up",
    ariaLabel: "Inspect NGFW Core Policy and System Settings",
    onActivate: () => onNavigate("policy", "rules"),
    isCore: true,
  };

  // Column 4: VRFs, L2 Bridges, WireGuard & IPsec Tunnels
  const col4: TopoNodeSpec[] = [];
  for (const vrf of cs.tenant_vrfs) {
    col4.push({
      id: `vrf:${vrf.name}`,
      title: `VRF ${vrf.name}`,
      subtitle: `tbl ${vrf.table_id} · ${vrf.interfaces.length} NIC(s)`,
      status: "up",
      ariaLabel: `Tenant VRF ${vrf.name}, open VRFs`,
      onActivate: () => onNavigate("network", "vrfs"),
    });
  }
  for (const bp of cs.bridge_profiles) {
    col4.push({
      id: `br:${bp.bridge}`,
      title: `Bridge ${bp.bridge}`,
      subtitle: `${bp.ports.length} port(s) · ${bp.transparent_mode ? "L2-Bridge" : "SVI"}`,
      status: "up",
      ariaLabel: `L2 Bridge ${bp.bridge}, open L2 Bridges`,
      onActivate: () => onNavigate("network", "bridges"),
    });
  }
  for (const wg of ifaces.filter((i) => i.kind === "wireguard")) {
    col4.push({
      id: `wg:${wg.name}`,
      title: `WG ${wg.name}`,
      subtitle: `UDP:${wg.wireguard?.listen_port ?? 51820} · ${wg.wireguard?.peers.length ?? 0} peer(s)`,
      status: wg.wireguard?.rosenpass_enabled ? "up" : "warn",
      ariaLabel: `WireGuard interface ${wg.name}, open VPN`,
      onActivate: () => onNavigate("vpn_ha", "wireguard"),
    });
  }
  for (const tun of cs.ipsec.tunnels) {
    col4.push({
      id: `ipsec:${tun.id}`,
      title: `IPsec ${tun.id}`,
      subtitle: `${tun.xfrm_interface} -> ${tun.remote_addrs[0] ?? "peer"}`,
      status: "up",
      ariaLabel: `IPsec tunnel ${tun.id}, open IPsec VPN`,
      onActivate: () => onNavigate("vpn_ha", "ipsec"),
    });
  }
  if (col4.length === 0) {
    col4.push({
      id: "seg:none",
      title: "Direct L3 Routing",
      subtitle: `${ifaces.length} NIC · ${cfg.node_local.static_routes.length} static route(s)`,
      status: "neutral",
      ariaLabel: "Inspect Network Interfaces and Static Routes",
      onActivate: () => onNavigate("network", "interfaces"),
    });
  }

  const maxItems = compact ? 5 : 10;
  const c1 = col1.slice(0, maxItems);
  const c2 = col2.slice(0, maxItems);
  const c4 = col4.slice(0, maxItems);

  const rowH = 52;
  const rowGap = 12;
  const headerH = 34;
  const padBottom = 18;
  const maxRows = Math.max(c1.length, c2.length, c4.length, 2);
  const totalH = headerH + maxRows * (rowH + rowGap) + padBottom;
  const totalW = 920;

  const col1X = 16;
  const col2X = 236;
  const col3X = 468;
  const col4X = 708;
  const nodeW = 192;
  const coreW = 208;
  const coreH = 68;
  const coreY = Math.round(headerH + (totalH - headerH - padBottom - coreH) / 2);

  const svg = topoSvgEl("svg", {
    viewBox: `0 0 ${totalW} ${totalH}`,
    class: "topo-svg",
    role: "img",
    "aria-label": "Interactive NGFW Network, Zone, and VPN Topology Diagram",
  });

  // Column Headings
  svg.appendChild(topoSvgEl("text", { x: col1X, y: 20, class: "topo-col-title" }, "1. WAN Uplinks / Gateways"));
  svg.appendChild(topoSvgEl("text", { x: col2X, y: 20, class: "topo-col-title" }, "2. Security Zones"));
  svg.appendChild(topoSvgEl("text", { x: col3X, y: 20, class: "topo-col-title" }, "3. NGFW Core"));
  svg.appendChild(topoSvgEl("text", { x: col4X, y: 20, class: "topo-col-title" }, "4. VRFs / Bridges / VPN"));

  const colY = (count: number, idx: number): number => {
    const stackH = count * rowH + Math.max(0, count - 1) * rowGap;
    const availH = totalH - headerH - padBottom;
    const startY = headerH + Math.max(0, (availH - stackH) / 2);
    return Math.round(startY + idx * (rowH + rowGap));
  };

  // Draw curves first (underneath nodes)
  const coreLeftX = col3X;
  const coreRightX = col3X + coreW;
  const coreMidY = coreY + coreH / 2;

  c1.forEach((_, idx1) => {
    const y1 = colY(c1.length, idx1) + rowH / 2;
    const targetIdx = Math.min(idx1, c2.length - 1);
    const y2 = colY(c2.length, targetIdx) + rowH / 2;
    topoDrawCurve(svg, col1X + nodeW, y1, col2X, y2, "topo-edge-wan");
  });

  c2.forEach((_, idx2) => {
    const y2 = colY(c2.length, idx2) + rowH / 2;
    topoDrawCurve(svg, col2X + nodeW, y2, coreLeftX, coreMidY);
  });

  c4.forEach((node, idx4) => {
    const y4 = colY(c4.length, idx4) + rowH / 2;
    const isVpn = node.id.startsWith("wg:") || node.id.startsWith("ipsec:");
    topoDrawCurve(svg, coreRightX, coreMidY, col4X, y4, isVpn ? "topo-edge-vpn" : "");
  });

  // Draw nodes
  c1.forEach((n, idx) => topoDrawNode(svg, col1X, colY(c1.length, idx), nodeW, rowH, n));
  c2.forEach((n, idx) => topoDrawNode(svg, col2X, colY(c2.length, idx), nodeW, rowH, n));
  topoDrawNode(svg, col3X, coreY, coreW, coreH, coreNode);
  c4.forEach((n, idx) => topoDrawNode(svg, col4X, colY(c4.length, idx), nodeW, rowH, n));

  const legend = el(
    "div",
    { className: "topo-legend" },
    el("span", null, "Click or press Enter on any node to navigate to its configuration section."),
    el("span", null, `Showing ${c1.length}/${col1.length} uplinks · ${c2.length}/${col2.length} zones · ${c4.length}/${col4.length} segments/VPNs`),
  );

  return el("div", { className: "topo-wrap" }, svg, legend);
}
