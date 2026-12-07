import { badge, clearEl, el, meterBar, openConfirmModal, showToast, svgIcon } from "../dom.js";
import {
  createDatacenterP2Preset,
  createEnterprisePerimeterPreset,
  createStarterBranchConfig,
  resolveHostNicForInterface,
} from "../presets.js";
import {
  appState,
  getChangedSections,
  isCandidateDirty,
  replaceWorkingConfig,
  setWorkspaceLiveUpdater,
} from "../state.js";
import type { FirewallConfig, InterfaceRatePointDto, InterfaceTelemetryDto, NavSectionId } from "../types.js";
import { buildTopologySvgElement } from "../topology_svg.js";
import { openInterfaceModal } from "./network_objects.js";

export interface DashboardActions {
  navigate: (section: NavSectionId, subTab?: string) => void;
  refreshAll: () => Promise<void>;
  openReviewApply: () => void;
  openEmergencyRevoke: () => void;
}

function dashClassifyPortTile(kind: string, zone: string | null): string {
  if (kind === "wireguard" || kind === "xfrm") return "port-tile port-tile-vpn";
  if (zone && zone.toLowerCase().includes("wan")) return "port-tile port-tile-wan";
  if (zone && zone.toLowerCase().includes("dmz")) return "port-tile port-tile-dmz";
  if (zone && zone.toLowerCase().includes("lan")) return "port-tile port-tile-lan";
  return "port-tile";
}

function dashFormatBps(bps: number): string {
  if (!Number.isFinite(bps) || bps <= 0) return "0 bps";
  if (bps >= 1_000_000_000) return `${(bps / 1_000_000_000).toFixed(2)} Gbps`;
  if (bps >= 1_000_000) return `${(bps / 1_000_000).toFixed(1)} Mbps`;
  if (bps >= 1_000) return `${(bps / 1_000).toFixed(1)} Kbps`;
  return `${Math.round(bps)} bps`;
}

function dashFormatUptime(secs: number | undefined): string {
  if (!secs || secs <= 0) return "—";
  const d = Math.floor(secs / 86400);
  const h = Math.floor((secs % 86400) / 3600);
  const m = Math.floor((secs % 3600) / 60);
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m ${secs % 60}s`;
}

function dashRenderSparklineSvg(points: InterfaceRatePointDto[]): SVGSVGElement {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  const w = 120;
  const h = 24;
  svg.setAttribute("viewBox", `0 0 ${w} ${h}`);
  svg.setAttribute("class", "sparkline-svg");
  svg.setAttribute("preserveAspectRatio", "none");
  svg.setAttribute("aria-hidden", "true");

  const base = document.createElementNS(ns, "line");
  base.setAttribute("x1", "0");
  base.setAttribute("y1", String(h - 1));
  base.setAttribute("x2", String(w));
  base.setAttribute("y2", String(h - 1));
  base.setAttribute("class", "sparkline-baseline");
  svg.appendChild(base);

  if (points.length === 0) return svg;

  const recent = points.slice(-30);
  const maxBps = Math.max(
    1_000,
    ...recent.map((p) => Math.max(p.rx_bps, p.tx_bps)),
  );
  const stepX = recent.length > 1 ? w / (recent.length - 1) : w;

  const buildPolyline = (cls: string, pick: (p: InterfaceRatePointDto) => number) => {
    const coords = recent.map((p, idx) => {
      const x = recent.length === 1 ? w : idx * stepX;
      const ratio = Math.min(1, Math.max(0, pick(p) / maxBps));
      const y = h - 2 - ratio * (h - 5);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    });
    if (recent.length === 1) {
      const y = coords[0].split(",")[1];
      coords.unshift(`0,${y}`);
    }
    const poly = document.createElementNS(ns, "polyline");
    poly.setAttribute("class", cls);
    poly.setAttribute("points", coords.join(" "));
    svg.appendChild(poly);
  };

  buildPolyline("sparkline-rx", (p) => p.rx_bps);
  buildPolyline("sparkline-tx", (p) => p.tx_bps);
  return svg;
}

export function renderDashboardView(root: HTMLElement, actions: DashboardActions): void {
  setWorkspaceLiveUpdater((topics) => {
    if (
      topics.has("status") ||
      topics.has("runtime") ||
      topics.has("telemetry") ||
      topics.has("iface_telemetry") ||
      topics.has("pcap") ||
      topics.has("host_ifaces")
    ) {
      renderDashboardView(root, actions);
    }
  });
  clearEl(root);

  // Strict live source of truth: committed active policy + runtime + host NICs (never unapplied candidate!)
  const activeCfg: FirewallConfig | null = appState.activePolicy?.has_active_config
    ? appState.activePolicy.active_config
    : null;
  const st = appState.status;
  const rt = appState.runtime;
  const live = appState.liveTelemetry;
  const ifaceTel = appState.interfaceTelemetry;
  const changed = getChangedSections();
  const activeRev = st?.active_revision ?? appState.activePolicy?.active_revision ?? 0;
  const isDevMock = rt?.dataplane_mode === "dev_mock";

  const telByName = new Map<string, InterfaceTelemetryDto>();
  for (const item of ifaceTel?.interfaces ?? []) {
    telByName.set(item.name, item);
  }

  // Header
  const headerSub = activeCfg
    ? `Node ${activeCfg.node_local.node_id} (${activeCfg.node_local.hostname}) · Cluster ${activeCfg.cluster_shared.cluster_id}`
    : `Unconfigured Appliance (${st?.node_id ?? "oobe-bootstrap"}) · Revision #0 — No active policy committed to kernel`;

  root.appendChild(
    el(
      "div",
      { className: "page-header" },
      el(
        "div",
        null,
        el("h2", { className: "page-title" }, "Gateway Overview & Health"),
        el("p", { className: "page-sub" }, headerSub),
      ),
      el(
        "div",
        { className: "page-actions" },
        el(
          "button",
          {
            type: "button",
            className: "btn btn-secondary",
            onClick: () => void actions.refreshAll(),
          },
          svgIcon("refresh"),
          "Refresh",
        ),
        el(
          "button",
          {
            type: "button",
            className: "btn btn-primary mutating-btn",
            onClick: () => actions.openReviewApply(),
          },
          svgIcon("check"),
          "Review & Apply",
        ),
      ),
    ),
  );

  // Explicit Sandbox Mock Dataplane Indicator
  if (isDevMock) {
    root.appendChild(
      el(
        "div",
        { className: "alert-row alert-row-warn" },
        el(
          "div",
          { className: "cell-stack" },
          el("strong", null, "Sandbox Mock Dataplane Active (FW_DEV_MOCK_DATAPLANE=1)"),
          el(
            "span",
            { className: "cell-sub" },
            "Policy commits compile, sign, and advance the revision ring in userland without mutating host Linux Netlink interfaces or nftables rules. Host /sys/class/net link & RX/TX counters remain live.",
          ),
        ),
        badge("DEV MOCK", "warn"),
      ),
    );
  }

  const loadPresetSafely = (label: string, detail: string, builder: () => FirewallConfig) => {
    const apply = () => {
      replaceWorkingConfig(builder());
      showToast(`Loaded "${label}" profile into candidate (unapplied)`, detail, "info");
    };
    if (isCandidateDirty()) {
      openConfirmModal(
        `Overwrite unsaved edits with "${label}"?`,
        "Your current unapplied candidate edits will be replaced by this starter template.",
        "Overwrite Candidate",
        apply,
      );
    } else {
      apply();
    }
  };

  // Welcome Quick-Start banner when Rev == 0 (unconfigured OOBE node)
  if (activeRev === 0 || !activeCfg) {
    root.appendChild(
      el(
        "section",
        { className: "card card-accent-primary" },
        el(
          "div",
          { className: "card-head" },
          el(
            "div",
            null,
            el("div", { className: "card-title" }, svgIcon("shield"), "Node Initialized (Revision #0) — Choose a Starter Profile or Adopt NICs"),
            el(
              "div",
              { className: "card-sub" },
              "No active policy has been committed to the kernel yet. Adopt real host NICs below or load a validated starter template into the candidate editor, then click \"Review & Apply\".",
            ),
          ),
        ),
        el(
          "div",
          { className: "preset-row" },
          el(
            "div",
            { className: "preset-card" },
            el("h4", null, "1. Basic Branch Gateway (P0)"),
            el("p", null, "wan0/lan0/dmz0 interfaces, zones with Strict Bogons on WAN, SNAT masquerade, and baseline HTTPS/HTTP/DNS rules."),
            el(
              "button",
              {
                type: "button",
                className: "btn btn-sm btn-secondary mutating-btn",
                onClick: () =>
                  loadPresetSafely(
                    "Branch (P0)",
                    "Edit interfaces/rules or click \"Apply\"",
                    createStarterBranchConfig,
                  ),
              },
              "Load P0 Template",
            ),
          ),
          el(
            "div",
            { className: "preset-card" },
            el("h4", null, "2. Enterprise Perimeter (P1)"),
            el("p", null, "Multi-WAN Failover (wan0+wan1), PBR, CAKE QoS, built-in L7 IPS (l7_guard), and Protective DNS."),
            el(
              "button",
              {
                type: "button",
                className: "btn btn-sm btn-primary mutating-btn",
                onClick: () =>
                  loadPresetSafely(
                    "Enterprise (P1)",
                    "Configured Multi-WAN, L7 IPS, DNS Proxy, and CAKE QoS",
                    createEnterprisePerimeterPreset,
                  ),
              },
              "Load P1 Template",
            ),
          ),
          el(
            "div",
            { className: "preset-card" },
            el("h4", null, "3. Datacenter & L2/eBPF Segmentation (P2)"),
            el("p", null, "VLAN-aware Bridge br0 + SVI br0.10 with DAI/DHCP Snooping/RSTP, Safe-Rust DNSSEC recursor, and eBPF XDP + SYN Cookie + TC RTT."),
            el(
              "button",
              {
                type: "button",
                className: "btn btn-sm btn-secondary mutating-btn",
                onClick: () =>
                  loadPresetSafely(
                    "Datacenter (P2)",
                    "Configured Bridge/SVI + DAI, Rust DNSSEC, and eBPF XDP",
                    createDatacenterP2Preset,
                  ),
              },
              "Load P2 Template",
            ),
          ),
        ),
      ),
    );
  }

  // Live KPI Stat Cards (strictly from activePolicy + runtime + /proc + /sys/class/net)
  const memTotalMb = live && live.mem_total_kb > 0 ? Math.round(live.mem_total_kb / 1024) : 0;
  const memUsedMb =
    live && live.mem_total_kb > 0
      ? Math.max(0, Math.round((live.mem_total_kb - live.mem_available_kb) / 1024))
      : 0;
  const memPct = memTotalMb > 0 ? Math.round((memUsedMb * 100) / memTotalMb) : 0;
  const psiCpu = live ? (live.psi_cpu_some_avg10_x100 / 100).toFixed(2) : "0.00";
  const flashWriteKbps = live?.flash_write_kb_per_sec ?? 0;

  const ctCount = ifaceTel?.conntrack_count ?? 0;
  const ctMax = ifaceTel?.conntrack_max ?? 0;
  const uptimeText = dashFormatUptime(ifaceTel?.uptime_secs);

  let aggRxBps = 0;
  let aggTxBps = 0;
  let aggPps = 0;
  for (const item of ifaceTel?.interfaces ?? []) {
    if (!item.is_virtual) {
      aggRxBps += item.rx_bps;
      aggTxBps += item.tx_bps;
      aggPps += item.rx_pps + item.tx_pps;
    }
  }

  const slotState = st?.slot_state;
  const activeSlot = slotState
    ? `${slotState.active_slot}${slotState.active_version ? ` (${slotState.active_version})` : ""}${slotState.pending_upgrade ? ` · pending (${slotState.tries_remaining} tries)` : ""}`
    : "slot-a";

  const haConfigured = Boolean(activeCfg?.node_local.ha_enabled || activeCfg?.cluster_shared.ha.enabled);
  const haRuntime = rt?.ha_status;
  const haLabel = haRuntime?.state
    ? haRuntime.state.toUpperCase()
    : haConfigured
      ? (st?.ha_state ?? "offline").toUpperCase()
      : "STANDALONE";
  const haMeta = haRuntime
    ? `Peer: ${haRuntime.peer_reachable ? "Online" : "Unreachable"} · Links: ${haRuntime.links_healthy ? "OK" : "Degraded"}`
    : haConfigured
      ? `Sync: ${activeCfg?.cluster_shared.ha.sync_interface || "—"} (HA daemon status unavailable)`
      : "HA disabled (standalone appliance)";

  const enabledAclCount = activeCfg
    ? activeCfg.cluster_shared.rules.filter((r) => r.enabled !== false).length
    : 0;
  const totalAclCount = activeCfg ? activeCfg.cluster_shared.rules.length : 0;

  const dp = rt?.dataplane;
  const ipsLabel = dp?.ips_nfq_active
    ? `IPS Live (${dp.ips_nfq_queues ?? 0}Q)`
    : activeCfg?.cluster_shared.ips.enabled
      ? "IPS Idle"
      : "IPS Off";
  const xdpLabel = (dp?.xdp_attached_ifaces ?? 0) > 0
    ? `XDP (${dp?.xdp_attached_ifaces} NIC)`
    : activeCfg?.cluster_shared.ebpf.xdp_enabled
      ? "XDP Detached"
      : "XDP Off";
  const tiCidrs = rt?.ti_status?.active_cidrs ?? 0;
  const tiDomains = rt?.ti_status?.active_domains ?? 0;

  const ov = appState.activePolicy?.revocation_overlay;
  const revCidrs = ov?.revoked_cidrs?.length ?? rt?.revoked_cidrs_count ?? 0;
  const revSubj = ov?.revoked_subjects?.length ?? rt?.revoked_subjects_count ?? 0;
  const revCerts = ov?.revoked_cert_x5t_s256?.length ?? 0;
  const revKeys = ov?.revoked_key_ids?.length ?? 0;
  const revLabels = ov?.revoked_ct_labels?.length ?? appState.activePolicy?.revoked_ct_labels_count ?? 0;
  const quarantine = rt?.posture_quarantine_count ?? 0;

  root.appendChild(
    el(
      "div",
      { className: "kpi-grid" },
      el(
        "div",
        { className: "kpi-card" },
        el("div", { className: "kpi-label" }, "Active Revision & Uptime"),
        el("div", { className: "kpi-value" }, activeRev > 0 ? `Rev #${activeRev}` : "Rev #0"),
        el(
          "div",
          { className: "kpi-meta" },
          `Slot: ${activeSlot} · Uptime: ${uptimeText}${changed.length > 0 ? ` · Candidate edits: ${changed.length}` : ""}`,
        ),
      ),
      el(
        "div",
        { className: "kpi-card" },
        el("div", { className: "kpi-label" }, "HA Cluster Role"),
        el("div", { className: "kpi-value" }, haLabel),
        el("div", { className: "kpi-meta" }, haMeta),
      ),
      el(
        "div",
        { className: "kpi-card" },
        el("div", { className: "kpi-label" }, "Committed Rules & Conntrack"),
        el("div", { className: "kpi-value" }, activeCfg ? `${enabledAclCount} ACL` : "0 ACL"),
        el(
          "div",
          { className: "kpi-meta" },
          activeCfg
            ? `Total: ${totalAclCount} · DNAT: ${activeCfg.cluster_shared.nat.dnat.length} · SNAT: ${activeCfg.cluster_shared.nat.snat.length} · CT: ${ctCount}${ctMax > 0 ? `/${ctMax}` : ""}`
            : `No committed policy · Kernel CT: ${ctCount}${ctMax > 0 ? `/${ctMax}` : ""}`,
        ),
      ),
      el(
        "div",
        { className: "kpi-card" },
        el("div", { className: "kpi-label" }, "Live Protection Engines"),
        el("div", { className: "kpi-value" }, `${ipsLabel} / ${xdpLabel}`),
        el(
          "div",
          { className: "kpi-meta" },
          `DNS: ${activeCfg?.cluster_shared.ti_and_dns.dns_proxy.enabled ? activeCfg.cluster_shared.ti_and_dns.dns_proxy.recursor_engine : "off"} · TI: ${tiCidrs} CIDRs / ${tiDomains} domains`,
        ),
      ),
      el(
        "div",
        { className: "kpi-card" },
        el("div", { className: "kpi-label" }, "Throughput, RAM & Flash Guard"),
        el(
          "div",
          { className: "kpi-value" },
          memTotalMb > 0 ? `${memPct}% RAM` : `↓ ${dashFormatBps(aggRxBps)}`,
        ),
        meterBar(memPct, 100, memPct > 85 ? "danger" : memPct > 70 ? "warn" : "ok"),
        el(
          "div",
          { className: "kpi-meta" },
          `↓ ${dashFormatBps(aggRxBps)} / ↑ ${dashFormatBps(aggTxBps)} (${aggPps} pps) · PSI ${psiCpu}% · Flash ${flashWriteKbps} KB/s`,
        ),
      ),
      el(
        "div",
        {
          className: "kpi-card kpi-card-clickable",
          title: "Open Emergency Revocation Overlay",
          ariaLabel: "Open Emergency Revocation Overlay",
          onClick: () => actions.openEmergencyRevoke(),
        },
        el("div", { className: "kpi-label" }, "Revocations & Quarantine"),
        el("div", { className: "kpi-value" }, String(revCidrs + revSubj + revCerts + revKeys + revLabels + quarantine)),
        el("div", { className: "kpi-meta" }, `CIDR: ${revCidrs} · Subj: ${revSubj} · Cert/Key: ${revCerts + revKeys} · Labels: ${revLabels} · Posture: ${quarantine}`),
      ),
    ),
  );

  // Front-Panel Port Map: strictly committed activeCfg.node_local.interfaces + live /sys/class/net host NICs
  const activeInterfaces = activeCfg?.node_local.interfaces ?? [];
  const claimedHostNames = new Set<string>();
  const resolvedByActiveIdx = activeInterfaces.map((iface) => {
    const h = resolveHostNicForInterface(iface, appState.hostInterfaces);
    if (h) claimedHostNames.add(h.name);
    return h;
  });
  const unconfiguredHostNics = appState.hostInterfaces.filter(
    (h) => !claimedHostNames.has(h.name) && h.name !== "lo",
  );

  const candidateIfaces = appState.workingConfig.node_local.interfaces;
  const candidateDiffHint = changed.includes("network")
    ? ` · Candidate has unapplied network edits (${candidateIfaces.length} interfaces in draft)`
    : "";

  const portSection = el(
    "section",
    { className: "card" },
    el(
      "div",
      { className: "card-head" },
      el(
        "div",
        null,
        el("div", { className: "card-title" }, svgIcon("network"), "Live Front-Panel Port Map"),
        el(
          "div",
          { className: "card-sub" },
          `Committed interfaces (${activeInterfaces.length}) + live host NICs from /sys/class/net (${appState.hostInterfaces.filter((h) => h.name !== "lo").length})${candidateDiffHint}`,
        ),
      ),
      el(
        "button",
        {
          type: "button",
          className: "btn btn-sm btn-secondary",
          onClick: () => actions.navigate("network", "interfaces"),
        },
        "Configure Interfaces",
      ),
    ),
  );

  if (activeInterfaces.length === 0 && unconfiguredHostNics.length === 0) {
    portSection.appendChild(
      el("p", { className: "muted" }, "No active interfaces or host NICs detected. Go to \"Network & Interfaces\"."),
    );
  } else {
    const grid = el("div", { className: "port-map" });

    // 1. Committed active kernel interfaces (click opens edit modal on working candidate)
    activeInterfaces.forEach((iface, ifaceIdx) => {
      const host = resolvedByActiveIdx[ifaceIdx];
      const tel = telByName.get(host?.name ?? iface.name);
      const isUp = host ? host.carrier === true || host.operstate === "up" : false;
      const ledCls = host
        ? isUp
          ? "port-led led-up"
          : "port-led led-down"
        : "port-led led-virtual";
      const speedVal = tel?.speed_mbps ?? host?.speed_mbps ?? null;
      const duplexSuffix = tel?.duplex ? ` ${tel.duplex}` : "";
      const speedText = speedVal
        ? speedVal >= 1000
          ? `${(speedVal / 1000).toFixed(speedVal % 1000 === 0 ? 0 : 1)}G${duplexSuffix}`
          : `${speedVal}M${duplexSuffix}`
        : host
          ? host.operstate
          : iface.kind === "physical"
            ? "missing"
            : "logical";
      const liveDhcpV4 =
        host?.dynamic_addresses?.find((a) => !a.includes(":")) ??
        host?.addresses?.find((a) => !a.includes(":")) ??
        null;
      const firstIp =
        iface.node_addresses[0] ??
        iface.floating_vips[0]?.address ??
        (iface.dhcp4_client
          ? liveDhcpV4
            ? `DHCPv4 · ${liveDhcpV4}`
            : "DHCPv4 (awaiting lease)"
          : "L2 / no IP");

      grid.appendChild(
        el(
          "button",
          {
            type: "button",
            className: dashClassifyPortTile(iface.kind, iface.zone),
            title: `Click to edit interface ${iface.name} in candidate`,
            onClick: () => {
              const candIdx = appState.workingConfig.node_local.interfaces.findIndex(
                (i) => i.name === iface.name,
              );
              if (candIdx >= 0) {
                openInterfaceModal(
                  appState.workingConfig.node_local.interfaces[candIdx],
                  candIdx,
                  host ?? null,
                );
              } else {
                actions.navigate("network", "interfaces");
              }
            },
          },
          el(
            "div",
            { className: "port-tile-head" },
            el(
              "span",
              { className: "port-name-wrap" },
              el("span", { className: ledCls }),
              el("span", { className: "port-name" }, iface.name),
            ),
            badge(speedText, isUp ? "success" : host ? "neutral" : iface.kind === "physical" ? "warn" : "primary"),
          ),
          el("div", { className: "port-ip" }, firstIp),
          el(
            "div",
            { className: "port-meta" },
            `Zone: ${iface.zone ?? "—"} · ${iface.kind} · MTU ${iface.mtu}`,
          ),
          tel
            ? el(
                "div",
                { className: "port-tile-rates" },
                el("span", { className: "port-rate-rx" }, `↓ ${dashFormatBps(tel.rx_bps)}`),
                el("span", { className: "port-rate-tx" }, `↑ ${dashFormatBps(tel.tx_bps)}`),
              )
            : null,
          tel
            ? el("div", { className: "port-sparkline-wrap" }, dashRenderSparklineSvg(tel.history))
            : null,
          host
            ? el(
                "div",
                { className: "port-meta mono" },
                host.name !== iface.name ? `→ ${host.name} · ${host.mac}` : host.mac,
              )
            : null,
        ),
      );
    });

    // 2. Unmanaged host NICs detected via /sys/class/net with 1-click "Adopt NIC"
    for (const host of unconfiguredHostNics.slice(0, 12)) {
      const tel = telByName.get(host.name);
      const isUp = host.carrier === true || host.operstate === "up";
      const speedVal = tel?.speed_mbps ?? host.speed_mbps ?? null;
      const duplexSuffix = tel?.duplex ? ` ${tel.duplex}` : "";
      const speedText = speedVal
        ? speedVal >= 1000
          ? `${(speedVal / 1000).toFixed(speedVal % 1000 === 0 ? 0 : 1)}G${duplexSuffix}`
          : `${speedVal}M${duplexSuffix}`
        : host.operstate;

      const stagedIdx = candidateIfaces.findIndex(
        (ci) => resolveHostNicForInterface(ci, [host]) !== undefined,
      );
      const isStaged = stagedIdx >= 0;

      grid.appendChild(
        el(
          "div",
          { className: "port-tile port-tile-host port-tile-static" },
          el(
            "div",
            { className: "port-tile-head" },
            el(
              "span",
              { className: "port-name-wrap" },
              el("span", { className: isUp ? "port-led led-up" : "port-led led-down" }),
              el("span", { className: "port-name" }, host.name),
            ),
            badge(speedText, isUp ? "success" : "neutral"),
          ),
          el("div", { className: "port-ip" }, host.addresses?.[0] ?? (host.is_virtual ? "Unmanaged (virtual)" : "Unmanaged (NIC)")),
          el("div", { className: "port-meta mono" }, `${host.mac} · MTU ${host.mtu ?? "—"}${host.driver ? ` · ${host.driver}` : ""}`),
          tel
            ? el(
                "div",
                { className: "port-tile-rates" },
                el("span", { className: "port-rate-rx" }, `↓ ${dashFormatBps(tel.rx_bps)}`),
                el("span", { className: "port-rate-tx" }, `↑ ${dashFormatBps(tel.tx_bps)}`),
              )
            : null,
          tel
            ? el("div", { className: "port-sparkline-wrap" }, dashRenderSparklineSvg(tel.history))
            : null,
          el(
            "div",
            { className: "port-tile-footer" },
            isStaged ? badge("Staged in Draft", "warn") : badge("Unmanaged", "neutral"),
            el(
              "button",
              {
                type: "button",
                className: isStaged ? "btn btn-xs btn-secondary mutating-btn" : "btn btn-xs btn-primary mutating-btn",
                title: isStaged
                  ? `Edit staged interface ${candidateIfaces[stagedIdx].name}`
                  : `Adopt host NIC ${host.name} into candidate configuration`,
                onClick: () => {
                  if (isStaged) {
                    openInterfaceModal(candidateIfaces[stagedIdx], stagedIdx, host);
                  } else {
                    openInterfaceModal(null, null, host);
                  }
                },
              },
              isStaged ? "Edit Staged" : "Adopt NIC",
            ),
          ),
        ),
      );
    }

    portSection.appendChild(grid);
  }
  root.appendChild(portSection);

  // Bottom 2-column grid: Active Alerts & Live Security Posture
  const alerts: Array<{ level: "warn" | "danger" | "info" | "ok"; title: string; desc: string; cta?: { label: string; fn: () => void } }> = [];

  if (activeRev === 0 || !activeCfg) {
    alerts.push({
      level: "warn",
      title: "Configuration Not Committed (Revision #0)",
      desc: "The gateway is in initial bootstrap lockdown state. Adopt interfaces or choose a starter profile and commit the first revision.",
      cta: { label: "Apply Now", fn: () => actions.openReviewApply() },
    });
  }
  const activeAuthCfg = activeCfg?.cluster_shared.management_auth;
  if (
    !appState.sessionHasMtls &&
    (activeAuthCfg?.web_portal.auth_profile === "strict_mtls_fido2" ||
      appState.workingConfig.cluster_shared.management_auth.web_portal.auth_profile === "strict_mtls_fido2")
  ) {
    alerts.push({
      level: "danger",
      title: "Self-Lockout Risk: Strict mTLS Enabled Without Client Certificate",
      desc: "Your current browser session does not present a client mTLS certificate. Issue an mTLS certificate in RBAC or switch the profile to standard_mfa_restricted_ip.",
      cta: { label: "Open RBAC & Portal", fn: () => actions.navigate("system", "rbac_auth") },
    });
  }
  if (appState.pcapBanner?.full_payload_active) {
    alerts.push({
      level: "danger",
      title: `Full-Payload PCAP Active (${appState.pcapBanner.incident_reason ?? "DIAG-04"})`,
      desc: `Captured ${appState.pcapBanner.packet_count} packets (${Math.round(appState.pcapBanner.used_bytes / 1024)} KiB).`,
      cta: { label: "PCAP Diagnostics", fn: () => actions.navigate("diag", "pcap") },
    });
  }
  if (dp?.nftrace_active) {
    alerts.push({
      level: "info",
      title: "Diagnostic nftrace Watchdog Active",
      desc: "Temporary Netfilter packet rule tracing is armed in kernel (auto-disables <= 30s).",
      cta: { label: "Open Diagnostics", fn: () => actions.navigate("diag", "pwru_bundle") },
    });
  }
  const downWans = (dp?.wan_gateways ?? []).filter((g) => g.status.toLowerCase() !== "up");
  if (downWans.length > 0) {
    alerts.push({
      level: "warn",
      title: `Multi-WAN Degradation: ${downWans.map((g) => g.id).join(", ")}`,
      desc: "One or more Multi-WAN gateways are failing SLA health checks.",
      cta: { label: "Open Multi-WAN", fn: () => actions.navigate("routing", "multiwan") },
    });
  }
  if (appState.lastValidation && appState.lastValidation.shadowed_warnings.length > 0) {
    alerts.push({
      level: "warn",
      title: `Shadowed Rules Detected (${appState.lastValidation.shadowed_warnings.length})`,
      desc: "Some ACL rules in candidate are shadowed by earlier first-match rules.",
      cta: { label: "Review Rules", fn: () => actions.navigate("policy", "rules") },
    });
  }
  if (flashWriteKbps > 256) {
    alerts.push({
      level: "warn",
      title: `Disk Write Anomaly: ${flashWriteKbps} KB/s`,
      desc: "Exceeded steady-state Zero-Disk-Write threshold (256 KB/s). Inspect service logs and RAM ring-buffer status.",
      cta: { label: "Open Monitor", fn: () => actions.navigate("monitor", "telemetry") },
    });
  }
  if (alerts.length === 0) {
    alerts.push({
      level: "ok",
      title: "No Critical Alerts",
      desc: "Zero-Shell, Strict CSP, Revocation Overlay, and committed dataplane subsystems are healthy.",
    });
  }

  const alertsCard = el(
    "section",
    { className: "card" },
    el(
      "div",
      { className: "card-head" },
      el("div", { className: "card-title" }, svgIcon("alert"), "Active Alerts & Security Checks"),
      badge(`${alerts.length}`, alerts.some((a) => a.level === "danger") ? "danger" : alerts.some((a) => a.level === "warn") ? "warn" : "success"),
    ),
    el(
      "div",
      { className: "alert-list" },
      ...alerts.map((a) =>
        el(
          "div",
          { className: `alert-row alert-row-${a.level}` },
          el(
            "div",
            { className: "cell-stack" },
            el("strong", null, a.title),
            el("span", { className: "cell-sub" }, a.desc),
          ),
          a.cta
            ? el(
                "button",
                { type: "button", className: "btn btn-xs btn-secondary", onClick: a.cta.fn },
                a.cta.label,
              )
            : null,
        ),
      ),
    ),
  );

  // Live Security & Kernel Dataplane Posture Card (strictly activeCfg + runtime)
  const xdpAttachedCount = dp?.xdp_attached_ifaces ?? 0;
  const xdpStatusText =
    xdpAttachedCount > 0
      ? `Attached (${xdpAttachedCount} NIC)`
      : activeCfg?.cluster_shared.ebpf.xdp_enabled
        ? "Configured (0 attached)"
        : "Disabled";
  const xdpStatusVariant =
    xdpAttachedCount > 0
      ? "success"
      : activeCfg?.cluster_shared.ebpf.xdp_enabled
        ? "warn"
        : "neutral";

  const postureRows: HTMLElement[] = activeCfg
    ? [
        el(
          "tr",
          null,
          el("td", null, "Web Portal Profile"),
          el(
            "td",
            null,
            badge(
              activeCfg.cluster_shared.management_auth.web_portal.auth_profile,
              activeCfg.cluster_shared.management_auth.web_portal.auth_profile === "strict_mtls_fido2"
                ? "success"
                : "primary",
            ),
          ),
          el(
            "td",
            { className: "mono" },
            `:${activeCfg.cluster_shared.management_auth.web_portal.port} (${activeCfg.cluster_shared.management_auth.listen_vrf})`,
          ),
        ),
        el(
          "tr",
          null,
          el("td", null, "SSH Break-Glass / CLI"),
          el(
            "td",
            null,
            badge(
              activeCfg.cluster_shared.management_auth.ssh.mode,
              activeCfg.cluster_shared.management_auth.ssh.mode === "disabled" ? "neutral" : "warn",
            ),
          ),
          el("td", { className: "mono" }, `:${activeCfg.cluster_shared.management_auth.ssh.port}`),
        ),
        el(
          "tr",
          null,
          el("td", null, "W3C DBSC / RFC 9449 DPoP"),
          el(
            "td",
            null,
            badge(
              `DBSC: ${activeCfg.cluster_shared.management_auth.dbsc_p2_mode}`,
              activeCfg.cluster_shared.management_auth.dbsc_p2_mode === "disabled" ? "neutral" : "purple",
            ),
          ),
          el(
            "td",
            null,
            badge(
              `DPoP: ${activeCfg.cluster_shared.management_auth.dpop_p2_mode}`,
              activeCfg.cluster_shared.management_auth.dpop_p2_mode === "disabled" ? "neutral" : "purple",
            ),
          ),
        ),
        el(
          "tr",
          null,
          el("td", null, "Inline IPS (NFQUEUE)"),
          el(
            "td",
            null,
            badge(
              dp?.ips_nfq_active ? "Active in Kernel" : activeCfg.cluster_shared.ips.enabled ? "Configured (Idle)" : "Disabled",
              dp?.ips_nfq_active ? "success" : activeCfg.cluster_shared.ips.enabled ? "warn" : "neutral",
            ),
          ),
          el("td", { className: "cell-sub" }, `Queues: ${dp?.ips_nfq_queues ?? 0} · Profiles: ${activeCfg.cluster_shared.ips.profiles.length}`),
        ),
        el(
          "tr",
          null,
          el("td", null, "eBPF XDP Early Filter"),
          el("td", null, badge(xdpStatusText, xdpStatusVariant)),
          el(
            "td",
            { className: "cell-sub" },
            `Pass: ${dp?.xdp_pass_packets ?? 0} · Drop v4/v6: ${(dp?.xdp_drop_v4_packets ?? 0) + (dp?.xdp_drop_v6_packets ?? 0)}`,
          ),
        ),
        el(
          "tr",
          null,
          el("td", null, "L2 Bridge / VRF-Lite / FlowSpec"),
          el("td", null, badge(`Bridge: ${activeCfg.cluster_shared.bridge_profiles.length}`, "neutral")),
          el(
            "td",
            { className: "cell-sub" },
            `VRF: ${activeCfg.cluster_shared.tenant_vrfs.length} · FlowSpec: ${activeCfg.cluster_shared.flowspec_rx_rules.length} · DAI v4/v6: ${dp?.dai_bindings_v4_count ?? 0}/${dp?.ndp_bindings_v6_count ?? 0}`,
          ),
        ),
      ]
    : [
        el(
          "tr",
          null,
          el("td", null, "Kernel Policy State"),
          el("td", null, badge("Bootstrap Lockdown (Rev #0)", "warn")),
          el("td", { className: "cell-sub" }, "No committed FirewallConfig active yet"),
        ),
        el(
          "tr",
          null,
          el("td", null, "Dataplane Execution Mode"),
          el("td", null, badge(rt?.dataplane_mode ?? "unknown", isDevMock ? "warn" : "primary")),
          el("td", { className: "cell-sub" }, `Kernel CT: ${ctCount} · Uptime: ${uptimeText}`),
        ),
        el(
          "tr",
          null,
          el("td", null, "Inline IPS / eBPF XDP"),
          el("td", null, badge(`${ipsLabel} / ${xdpLabel}`, "neutral")),
          el("td", { className: "cell-sub" }, `TC RTT samples: ${(dp?.tc_rtt_samples ?? []).length} · BIRD: ${dp?.bird_reachable ? "Online" : "Offline"}`),
        ),
      ];

  const postureCard = el(
    "section",
    { className: "card" },
    el(
      "div",
      { className: "card-head" },
      el("div", { className: "card-title" }, svgIcon("lock"), "Live Security Posture & Kernel Modules"),
      el(
        "button",
        {
          type: "button",
          className: "btn btn-xs btn-secondary",
          onClick: () => actions.navigate("security", "ebpf_posture"),
        },
        "Configure",
      ),
    ),
    el(
      "div",
      { className: "table-wrap" },
      el("table", { className: "data-table" }, el("tbody", null, ...postureRows)),
    ),
  );

  root.appendChild(el("div", { className: "grid-2" }, alertsCard, postureCard));

  // Stage 8: Interactive Pure-SVG Network & Zone Topology Map
  root.appendChild(
    el(
      "section",
      { className: "card" },
      el(
        "div",
        { className: "card-head" },
        el(
          "div",
          null,
          el("div", { className: "card-title" }, svgIcon("network"), "Interactive Network & Zone Topology"),
          el(
            "div",
            { className: "card-sub" },
            "Live overview of WAN uplinks, security zones, NGFW core dataplane, VRFs, L2 bridges, and VPN tunnels",
          ),
        ),
        el(
          "button",
          {
            type: "button",
            className: "btn btn-xs btn-secondary",
            onClick: () => actions.navigate("network", "topology"),
          },
          "Full Topology Map",
        ),
      ),
      buildTopologySvgElement(activeCfg ?? appState.workingConfig, rt, actions.navigate, true),
    ),
  );
}
