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
  formatEndpointMatch,
  formatPortRanges,
  numberInput,
  openConfirmModal,
  openDrawer,
  parseCsvList,
  parseIntOr,
  parsePortRangesStrict,
  selectInput,
  showModalError,
  showToast,
  subtabBar,
  svgIcon,
  syncMutatingControls,
  textInput,
  toggleSwitch,
} from "../dom.js";
import {
  computeBfdProfileReferences,
  computeDnatReferences,
  computeGatewayGroupReferences,
  computeGatewayReferences,
  computeMirrorDestReferences,
  computeNatPoolReferences,
  computePrefixListReferences,
  makeDefaultRule,
  makeUniqueCopyId,
  renameBfdProfileAcrossConfig,
  renameDnatAcrossConfig,
  renameGatewayAcrossConfig,
  renameGatewayGroupAcrossConfig,
  renameMirrorDestAcrossConfig,
  renamePrefixListAcrossConfig,
} from "../presets.js";
import {
  appState,
  canEmergencyPromoteHa,
  isUiReadOnly,
  mutateConfig,
  notifyState,
  setSubTab,
  setWorkspaceLiveUpdater,
} from "../state.js";
import type {
  AddressFamily,
  AllDownPolicy,
  BfdProfileConfig,
  BgpAuthMode,
  BgpHaStandbyMode,
  BgpNeighborConfig,
  BgpRole,
  CrossVlanHairpinSnat,
  DnatRuleConfig,
  EndpointMatch,
  FailbackPolicy,
  FlowSpecRuleConfig,
  FlushStatesMode,
  GatewayGroupConfig,
  GatewayGroupMemberConfig,
  GatewayGroupMode,
  GatewayHealthMethod,
  L4Proto,
  MaxPrefixAction,
  MirrorDestinationConfig,
  MirrorDestinationKind,
  MirrorDirection,
  MirrorSessionConfig,
  MirrorSourceConfig,
  NatMode,
  OneToOneNatConfig,
  OspfAreaConfig,
  OspfInterfaceConfig,
  PbrRuleConfig,
  PrefixListConfig,
  PrefixListEntryConfig,
  QosInterfaceConfig,
  QosProfileKind,
  QosSlaClassConfig,
  RevokeMode,
  RoutedNatPoolConfig,
  RpkiValidatorConfig,
  RuleAction,
  RuleChain,
  RuleConfig,
  SnatMode,
  SnatRuleConfig,
  StickyMode,
  SynProtectionMode,
  WanGatewayConfig,
} from "../types.js";

function prEndpointToParts(ep: EndpointMatch): { mode: string; val: string } {
  if (ep === "any") return { mode: "any", val: "" };
  if ("cidr" in ep) return { mode: "cidr", val: ep.cidr };
  if ("object_ref" in ep) return { mode: "object_ref", val: ep.object_ref };
  return { mode: "negated_object_ref", val: ep.negated_object_ref };
}

function prPartsToEndpoint(mode: string, val: string): EndpointMatch {
  const v = val.trim();
  if (mode === "cidr" && v) return { cidr: v };
  if (mode === "object_ref" && v) return { object_ref: v };
  if (mode === "negated_object_ref" && v) return { negated_object_ref: v };
  return "any";
}

function prActionBadge(action: RuleAction): HTMLSpanElement {
  if (action === "allow") return badge("ALLOW", "success");
  if (action === "reject") return badge("REJECT", "warn");
  return badge(action.toUpperCase(), "danger");
}

function prFormatBytesShort(bytes: number): string {
  if (bytes >= 1_073_741_824) return `${(bytes / 1_073_741_824).toFixed(1)} GB`;
  if (bytes >= 1_048_576) return `${(bytes / 1_048_576).toFixed(1)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}

function prLookupRuleHits(kind: "acl" | "nat" | "pbr", ruleId: string): { packets: number; bytes: number } {
  let packets = 0;
  let bytes = 0;
  for (const c of appState.ruleCounters?.counters ?? []) {
    if (c.kind === kind && c.rule_id === ruleId) {
      packets += c.packets;
      bytes += c.bytes;
    }
  }
  return { packets, bytes };
}

function prBuildHitCell(kind: "acl" | "nat" | "pbr", ruleId: string): HTMLTableCellElement {
  if (!appState.ruleCounters) {
    return el("td", { className: "mono muted" }, "—");
  }
  const { packets, bytes } = prLookupRuleHits(kind, ruleId);
  if (packets === 0) {
    return el("td", { className: "mono" }, badge("0 hits", "neutral"));
  }
  return el(
    "td",
    { className: "mono" },
    el(
      "div",
      { className: "cell-stack" },
      el("span", null, `${packets.toLocaleString("en-US")} pkts`),
      el("span", { className: "cell-sub" }, prFormatBytesShort(bytes)),
    ),
  );
}

async function prRefreshRuleCounters(): Promise<void> {
  const res = await apiFetch("/api/v1/runtime/rule-counters", "GET");
  if (!res.ok) {
    showToast("Failed to fetch hit counters", await res.text(), "error");
    return;
  }
  appState.ruleCounters = await res.json();
  notifyState("rule_counters");
}

function prBuildZonePolicyMatrix(
  onSelectionChange: () => void,
  onQuickAdd: (inZone: string, outZone: string) => void,
): HTMLElement {
  const cfg = appState.workingConfig;
  const zones = cfg.cluster_shared.zones.map((z) => z.name);
  if (zones.length === 0) {
    return el("div");
  }
  const rules = cfg.cluster_shared.rules;
  const hasFilter = Boolean(appState.ruleFilterIngressZone || appState.ruleFilterEgressZone);

  const headCells: HTMLElement[] = [el("th", null, "Ingress \\ Egress")];
  for (const ez of zones) {
    headCells.push(el("th", { className: "mono" }, ez));
  }

  const bodyRows: HTMLElement[] = [];
  for (const iz of zones) {
    const rowCells: HTMLElement[] = [el("th", { className: "mono" }, iz)];
    for (const ez of zones) {
      const pairRules = rules.filter((r) => r.enabled !== false && r.ingress_zone === iz && r.egress_zone === ez);
      const allows = pairRules.filter((r) => r.action === "allow").length;
      const denies = pairRules.length - allows;
      let cellCls = "zm-cell zm-cell-empty";
      let summary = "0";
      if (pairRules.length > 0) {
        if (allows > 0 && denies > 0) {
          cellCls = "zm-cell zm-cell-mixed";
          summary = `${allows}A / ${denies}D`;
        } else if (allows > 0) {
          cellCls = "zm-cell zm-cell-allow";
          summary = `${allows} Allow`;
        } else {
          cellCls = "zm-cell zm-cell-deny";
          summary = `${denies} Deny`;
        }
      }
      const isSelected = appState.ruleFilterIngressZone === iz && appState.ruleFilterEgressZone === ez;
      if (isSelected) cellCls += " zm-cell-selected";

      const btn = el(
        "button",
        {
          type: "button",
          className: cellCls,
          title: `Filter rules: ${iz} -> ${ez} (${pairRules.length} active rule(s))`,
          ariaLabel: `Filter firewall rules from zone ${iz} to zone ${ez}, ${pairRules.length} active rules`,
          onClick: () => {
            if (isSelected) {
              appState.ruleFilterIngressZone = "";
              appState.ruleFilterEgressZone = "";
            } else {
              appState.ruleFilterIngressZone = iz;
              appState.ruleFilterEgressZone = ez;
            }
            onSelectionChange();
          },
        },
        el("strong", null, summary),
      );
      rowCells.push(el("td", null, btn));
    }
    bodyRows.push(el("tr", null, ...rowCells));
  }

  return el(
    "section",
    { className: "card" },
    el(
      "div",
      { className: "card-head" },
      el(
        "div",
        null,
        el("div", { className: "card-title" }, svgIcon("layers"), "Inter-Zone Policy Matrix (Ingress × Egress)"),
        el(
          "div",
          { className: "card-sub" },
          hasFilter
            ? `Active matrix filter: ${appState.ruleFilterIngressZone} → ${appState.ruleFilterEgressZone}`
            : "Click any zone pair cell to filter the ACL table below or add a rule directly for that zone pair",
        ),
      ),
      el(
        "div",
        { className: "row-actions" },
        hasFilter
          ? el(
              "button",
              {
                type: "button",
                className: "btn btn-xs btn-primary mutating-btn",
                onClick: () => onQuickAdd(appState.ruleFilterIngressZone, appState.ruleFilterEgressZone),
              },
              svgIcon("plus"),
              `Rule ${appState.ruleFilterIngressZone} → ${appState.ruleFilterEgressZone}`,
            )
          : null,
        hasFilter
          ? el(
              "button",
              {
                type: "button",
                className: "btn btn-xs btn-ghost",
                onClick: () => {
                  appState.ruleFilterIngressZone = "";
                  appState.ruleFilterEgressZone = "";
                  onSelectionChange();
                },
              },
              "Clear Matrix Filter",
            )
          : null,
      ),
    ),
    el(
      "div",
      { className: "zone-matrix-wrap" },
      el(
        "table",
        { className: "zone-matrix-table" },
        el("thead", null, el("tr", null, ...headCells)),
        el("tbody", null, ...bodyRows),
      ),
    ),
  );
}

function prParseIpv4ToUint32(ip: string): number | null {
  const parts = ip.trim().split(".");
  if (parts.length !== 4) return null;
  let val = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number.parseInt(part, 10);
    if (n < 0 || n > 255) return null;
    val = ((val << 8) | n) >>> 0;
  }
  return val;
}

function prParseIpv6ToBigInt(ip: string): bigint | null {
  const clean = ip.trim().toLowerCase();
  if (!clean.includes(":")) return null;
  const halves = clean.split("::");
  if (halves.length > 2) return null;
  const parseSide = (s: string): number[] | null => {
    if (!s) return [];
    const segs = s.split(":");
    const out: number[] = [];
    for (const seg of segs) {
      if (!/^[0-9a-f]{1,4}$/.test(seg)) return null;
      out.push(Number.parseInt(seg, 16));
    }
    return out;
  };
  const left = parseSide(halves[0] ?? "");
  const right = halves.length === 2 ? parseSide(halves[1] ?? "") : [];
  if (!left || !right) return null;
  const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
  if (missing < 0 || (halves.length === 1 && left.length !== 8)) return null;
  const full = [...left, ...Array<number>(missing).fill(0), ...right];
  let acc = 0n;
  for (const w of full) {
    acc = (acc << 16n) | BigInt(w);
  }
  return acc;
}

function prCidrMatchPrefixLen(ip: string, cidr: string): number | null {
  const slash = cidr.indexOf("/");
  if (slash <= 0) return null;
  const netIp = cidr.slice(0, slash).trim();
  const pfx = Number.parseInt(cidr.slice(slash + 1).trim(), 10);
  if (!Number.isFinite(pfx) || pfx < 0) return null;
  if (ip.includes(":") && netIp.includes(":")) {
    if (pfx > 128) return null;
    const ipVal = prParseIpv6ToBigInt(ip);
    const netVal = prParseIpv6ToBigInt(netIp);
    if (ipVal === null || netVal === null) return null;
    if (pfx === 0) return 0;
    const shift = BigInt(128 - pfx);
    return (ipVal >> shift) === (netVal >> shift) ? pfx : null;
  }
  if (!ip.includes(":") && !netIp.includes(":")) {
    if (pfx > 32) return null;
    const ipVal = prParseIpv4ToUint32(ip);
    const netVal = prParseIpv4ToUint32(netIp);
    if (ipVal === null || netVal === null) return null;
    if (pfx === 0) return 0;
    const mask = pfx === 32 ? 0xffffffff : ((0xffffffff << (32 - pfx)) >>> 0);
    return ((ipVal & mask) >>> 0) === ((netVal & mask) >>> 0) ? pfx : null;
  }
  return null;
}

function prResolveEgressForIp(ip: string): { zone: string; iface: string | null } {
  const cfg = appState.workingConfig;
  let bestPfx = -1;
  let bestIface: string | null = null;
  let bestZone: string | null = null;

  for (const iface of cfg.node_local.interfaces) {
    const cidrs = [...iface.node_addresses, ...iface.floating_vips.map((v) => v.address)];
    for (const c of cidrs) {
      const m = prCidrMatchPrefixLen(ip, c);
      if (m !== null && m > bestPfx) {
        bestPfx = m;
        bestIface = iface.name;
        bestZone = iface.zone;
      }
    }
  }
  for (const rt of cfg.node_local.static_routes) {
    const m = prCidrMatchPrefixLen(ip, rt.destination);
    if (m !== null && m > bestPfx) {
      bestPfx = m;
      bestIface = rt.interface;
      bestZone = cfg.node_local.interfaces.find((i) => i.name === rt.interface)?.zone ?? null;
    }
  }
  if (bestZone) return { zone: bestZone, iface: bestIface };
  const fallbackZone =
    cfg.cluster_shared.zones.find((z) => z.role === "dmz")?.name ??
    cfg.cluster_shared.zones.find((z) => z.role === "internal")?.name ??
    cfg.cluster_shared.zones[0]?.name ??
    "lan";
  return { zone: fallbackZone, iface: bestIface };
}

function prOpenRuleModal(
  existing: RuleConfig | null,
  index: number | null,
  prefill?: { ingress_zone?: string; egress_zone?: string },
): void {
  const cfg = appState.workingConfig;
  const draft = existing
    ? (JSON.parse(JSON.stringify(existing)) as RuleConfig)
    : {
        ...makeDefaultRule(`rule_${cfg.cluster_shared.rules.length + 1}`),
        ...(prefill?.ingress_zone ? { ingress_zone: prefill.ingress_zone } : {}),
        ...(prefill?.egress_zone ? { egress_zone: prefill.egress_zone } : {}),
      };

  const zoneOpts =
    cfg.cluster_shared.zones.length > 0
      ? cfg.cluster_shared.zones.map((z) => ({ value: z.name, label: `${z.name} (${z.role})` }))
      : [{ value: "", label: "— no security zones configured —" }];
  const ifaceOpts = [
    { value: "", label: "— any zone interface —" },
    ...cfg.node_local.interfaces.map((i) => ({ value: i.name, label: `${i.name} (${i.kind})` })),
  ];
  const addrObjIds = [
    ...cfg.cluster_shared.objects.addresses.map((a) => a.id),
    ...cfg.cluster_shared.groups.filter((g) => g.kind === "address").map((g) => g.id),
    ...cfg.cluster_shared.objects.identities.map((id) => id.id),
  ];
  const svcOpts = [
    { value: "", label: "— manual (protocol + ports) —" },
    ...cfg.cluster_shared.objects.services.map((s) => ({
      value: s.id,
      label: `${s.id} (${s.protocol.toUpperCase()} ${formatPortRanges(s.dst_ports) || "any"})`,
    })),
    ...cfg.cluster_shared.groups.filter((g) => g.kind === "service").map((g) => ({ value: g.id, label: `group: ${g.id}` })),
  ];
  const dnatOpts = [
    { value: "", label: "— none —" },
    ...cfg.cluster_shared.nat.dnat.map((d) => ({ value: d.id, label: `${d.id} (:${d.original_port} → ${d.translate_to}:${d.translate_port})` })),
    ...cfg.cluster_shared.nat.one_to_one.map((b) => ({ value: b.id, label: `1:1 ${b.id} (${b.external_ip} → ${b.internal_ip})` })),
  ];
  const ipsOpts = [
    { value: "", label: "— no IPS —" },
    ...cfg.cluster_shared.ips.profiles.map((p) => ({ value: p.id, label: `${p.id} (${p.engine})` })),
  ];
  const schedOpts = [
    { value: "", label: "— always active —" },
    ...cfg.cluster_shared.objects.schedules.map((s) => ({ value: s.id, label: `${s.id} (${s.active ? "on" : "off"})` })),
  ];

  const idIn = textInput(draft.id, "allow_lan_https");
  const uidIn = numberInput(draft.uid, 1, 4294967295, "auto (deterministic)");
  const enabledSw = toggleSwitch("Rule enabled (active in compiled PolicyIr)", draft.enabled ?? true);
  const chainSel = selectInput(
    [
      { value: "forward", label: "FORWARD (transit traffic)" },
      { value: "input", label: "INPUT (to gateway itself)" },
      { value: "output", label: "OUTPUT (from gateway itself)" },
    ],
    draft.chain,
  );
  const famSel = selectInput([{ value: "ipv4", label: "IPv4" }, { value: "ipv6", label: "IPv6" }], draft.family);
  const actionSel = selectInput(
    [
      { value: "allow", label: "ALLOW (permit)" },
      { value: "deny", label: "DENY (block)" },
      { value: "drop", label: "DROP (silent drop)" },
      { value: "reject", label: "REJECT (reset with RST/ICMP)" },
    ],
    draft.action,
  );
  const inZoneSel = selectInput(zoneOpts, draft.ingress_zone && zoneOpts.some((z) => z.value === draft.ingress_zone) ? draft.ingress_zone : zoneOpts[0]?.value || "");
  const outZoneSel = selectInput(zoneOpts, draft.egress_zone && zoneOpts.some((z) => z.value === draft.egress_zone) ? draft.egress_zone : zoneOpts[0]?.value || "");
  const inIfaceSel = selectInput(ifaceOpts, draft.ingress_interface ?? "");
  const outIfaceSel = selectInput(ifaceOpts, draft.egress_interface ?? "");

  const srcParts = prEndpointToParts(draft.source);
  const srcModeSel = selectInput(
    [
      { value: "any", label: "Any" },
      { value: "cidr", label: "CIDR subnet" },
      { value: "object_ref", label: "Object / Group (@id)" },
      { value: "negated_object_ref", label: "Negated object (!@id)" },
    ],
    srcParts.mode,
  );
  const srcValIn = textInput(srcParts.val, addrObjIds.length ? `CIDR or ID: ${addrObjIds.slice(0, 3).join(", ")}` : "10.0.10.0/24");

  const dstParts = prEndpointToParts(draft.destination);
  const dstModeSel = selectInput(
    [
      { value: "any", label: "Any" },
      { value: "cidr", label: "CIDR subnet" },
      { value: "object_ref", label: "Object / Group (@id)" },
      { value: "negated_object_ref", label: "Negated object (!@id)" },
    ],
    dstParts.mode,
  );
  const dstValIn = textInput(dstParts.val, addrObjIds.length ? `CIDR or ID: ${addrObjIds.slice(0, 3).join(", ")}` : "198.51.100.0/24");
  const dstV6SuffixIn = textInput(draft.destination_ipv6_suffix ?? "", "::10 (IPv6 dynamic suffix, opt.)");
  const prefixIfaceSel = selectInput(
    [{ value: "", label: "— none —" }, ...cfg.node_local.interfaces.map((i) => ({ value: i.name, label: `${i.name} (${i.kind})` }))],
    draft.prefix_from_interface ?? "",
  );

  const svcSel = selectInput(svcOpts, draft.service_ref ?? "");
  const protoSel = selectInput(
    [
      { value: "", label: "Any protocol" },
      { value: "tcp", label: "TCP" },
      { value: "udp", label: "UDP" },
      { value: "sctp", label: "SCTP" },
      { value: "icmp", label: "ICMP" },
      { value: "icmpv6", label: "ICMPv6" },
      { value: "gre", label: "GRE" },
      { value: "esp", label: "ESP" },
      { value: "ah", label: "AH" },
    ],
    draft.protocol ?? "",
  );
  const portsIn = textInput(formatPortRanges(draft.destination_ports), "443, 8000-8080");
  const natModeSel = selectInput([{ value: "routed", label: "Routed (standard)" }, { value: "dnat", label: "DNAT (published via dnat_ref)" }], draft.nat_mode);
  const dnatSel = selectInput(dnatOpts, draft.dnat_ref ?? "");
  const ipsSel = selectInput(ipsOpts, draft.ips_profile ?? "");
  const schedSel = selectInput(schedOpts, draft.schedule_ref ?? "");
  const revokeSel = selectInput(
    [
      { value: "immediate", label: "Immediate (drop conntrack on removal)" },
      { value: "graceful", label: "Graceful (keep existing flows)" },
    ],
    draft.revoke_mode,
  );
  const synModeSel = selectInput(
    [
      { value: "conntrack_quota", label: "Conntrack Quota" },
      { value: "synproxy", label: "SYNPROXY (incompatible with DNAT/IPS/QoS)" },
    ],
    draft.syn_protection.mode,
  );
  const synRateIn = textInput(draft.syn_protection.per_src_syn_rate ?? "", "e.g. 50/second");
  const synMaxIn = numberInput(draft.syn_protection.max_concurrent_conns, 1, 1000000, "max connections");
  const logSw = toggleSwitch("Log new connections / drops (ct state new / DROP)", draft.log_enabled);

  const basicPane = el(
    "div",
    { className: "form-stack" },
    el(
      "div",
      { className: "form-grid" },
      fieldWrap("Rule ID *", idIn),
      fieldWrap("Action", actionSel),
      fieldWrap("Chain", chainSel),
      fieldWrap("IP Family", famSel),
      fieldWrap("Ingress Zone *", inZoneSel),
      fieldWrap("Egress Zone *", outZoneSel),
      fieldWrap("Source (type)", srcModeSel),
      fieldWrap("Source (CIDR or Object ID)", srcValIn),
      fieldWrap("Destination (type)", dstModeSel),
      fieldWrap("Destination (CIDR or Object ID)", dstValIn),
      fieldWrap("Service Object (service_ref)", svcSel),
      fieldWrap("Protocol (if no service_ref)", protoSel),
      fieldWrap("Destination Ports", portsIn),
    ),
    el("div", { className: "form-grid-2" }, enabledSw.root, logSw.root),
  );

  const advancedPane = el(
    "div",
    { className: "form-stack" },
    el(
      "div",
      { className: "form-grid" },
      fieldWrap("Rule UID (opt., > 0)", uidIn),
      fieldWrap("Ingress Interface (opt.)", inIfaceSel),
      fieldWrap("Egress Interface (opt.)", outIfaceSel),
      fieldWrap("IPv6 Destination Suffix (opt.)", dstV6SuffixIn),
      fieldWrap("Dynamic IPv6 Prefix From Interface", prefixIfaceSel),
      fieldWrap("NAT Mode", natModeSel),
      fieldWrap("DNAT / 1:1 Ref (dnat_ref)", dnatSel),
      fieldWrap("L7 IPS Profile", ipsSel),
      fieldWrap("Schedule (schedule_ref)", schedSel),
      fieldWrap("Revoke Mode (ct label)", revokeSel),
      fieldWrap("SYN Protection", synModeSel),
      fieldWrap("Per-Source SYN Rate", synRateIn),
      fieldWrap("Max Concurrent Sessions", synMaxIn),
    ),
  );

  openDrawer({
    title: existing ? `Firewall Rule "${existing.id}"` : "New Firewall Rule",
    subtitle: "First-match semantics: rules are evaluated strictly top to bottom",
    wide: true,
    sections: {
      basic: basicPane,
      advanced: advancedPane,
      basicLabel: "Basic (Zones, Endpoints & Service)",
      advancedLabel: "Advanced (NAT, IPS, Schedule & SYN)",
    },
    onSubmit: () => {
      const id = idIn.value.trim();
      if (!id) {
        showModalError("Enter a rule ID.");
        return false;
      }
      let parsedUid: number | null = null;
      if (uidIn.value.trim()) {
        const u = parseIntOr(uidIn.value, 0);
        if (u < 1 || u > 4294967295) {
          showModalError("Rule UID must be a positive 32-bit integer (1..4294967295) or left blank.");
          return false;
        }
        parsedUid = u;
      }
      if (dstV6SuffixIn.value.trim() && famSel.value !== "ipv6") {
        showModalError("IPv6 Destination Suffix is only valid when IP Family is IPv6.");
        return false;
      }
      if (!inZoneSel.value || !outZoneSel.value) {
        showModalError("Select valid Ingress and Egress Security Zones (create zones under Network -> Security Zones first).");
        return false;
      }
      if (srcModeSel.value !== "any" && !srcValIn.value.trim()) {
        showModalError("Enter a Source CIDR or Object ID (or switch Source type to Any).");
        return false;
      }
      if (dstModeSel.value !== "any" && !dstValIn.value.trim()) {
        showModalError("Enter a Destination CIDR or Object ID (or switch Destination type to Any).");
        return false;
      }
      if (natModeSel.value === "dnat" && !dnatSel.value) {
        showModalError("Select a DNAT / 1:1 NAT rule for dnat_ref when NAT Mode is DNAT.");
        return false;
      }
      const svcRef = svcSel.value || null;
      let parsedPorts: RuleConfig["destination_ports"] = [];
      if (!svcRef) {
        const portRes = parsePortRangesStrict(portsIn.value);
        if (!portRes.ok) {
          showModalError(`Destination ports: ${portRes.error}`);
          return false;
        }
        parsedPorts = portRes.ranges;
        if (parsedPorts.length > 0 && protoSel.value !== "tcp" && protoSel.value !== "udp" && protoSel.value !== "sctp") {
          showModalError("Destination ports require protocol TCP, UDP, or SCTP.");
          return false;
        }
      }
      const next: RuleConfig = {
        ...draft,
        id,
        enabled: enabledSw.input.checked,
        uid: parsedUid,
        chain: chainSel.value as RuleChain,
        family: famSel.value as AddressFamily,
        action: actionSel.value as RuleAction,
        ingress_zone: inZoneSel.value,
        egress_zone: outZoneSel.value,
        ingress_interface: inIfaceSel.value || null,
        egress_interface: outIfaceSel.value || null,
        source: prPartsToEndpoint(srcModeSel.value, srcValIn.value),
        destination: prPartsToEndpoint(dstModeSel.value, dstValIn.value),
        destination_ipv6_suffix: dstV6SuffixIn.value.trim() || null,
        prefix_from_interface: prefixIfaceSel.value || null,
        service_ref: svcRef,
        protocol: svcRef ? null : ((protoSel.value || null) as L4Proto | null),
        destination_ports: parsedPorts,
        nat_mode: natModeSel.value as NatMode,
        dnat_ref: natModeSel.value === "dnat" ? dnatSel.value || null : null,
        ips_profile: ipsSel.value || null,
        schedule_ref: schedSel.value || null,
        revoke_mode: revokeSel.value as RevokeMode,
        syn_protection: {
          mode: synModeSel.value as SynProtectionMode,
          per_src_syn_rate: synRateIn.value.trim() || null,
          max_concurrent_conns: synMaxIn.value.trim() ? parseIntOr(synMaxIn.value, 1000) : null,
        },
        log_enabled: logSw.input.checked,
      };
      mutateConfig((c) => {
        if (index !== null) c.cluster_shared.rules[index] = next;
        else c.cluster_shared.rules.push(next);
      });
      showToast(`Rule "${id}" saved`, "", "success");
    },
  });
}

function prOpenDnatModal(existing: DnatRuleConfig | null, index: number | null): void {
  const cfg = appState.workingConfig;
  const zoneOpts = cfg.cluster_shared.zones.map((z) => ({ value: z.name, label: z.name }));
  const ifaceOpts = cfg.node_local.interfaces.map((i) => ({ value: i.name, label: i.name }));
  const idIn = textInput(existing?.id ?? `dnat_web_${cfg.cluster_shared.nat.dnat.length + 1}`);
  const zoneSel = selectInput(zoneOpts.length ? zoneOpts : [{ value: "wan", label: "wan" }], existing?.ingress_zone ?? "wan");
  const ifSel = selectInput([{ value: "", label: "— any —" }, ...ifaceOpts], existing?.ingress_interface ?? "");
  const famSel = selectInput([{ value: "ipv4", label: "IPv4" }, { value: "ipv6", label: "IPv6" }], existing?.family ?? "ipv4");
  const origKindSel = selectInput(
    [
      { value: "interface_ip", label: "WAN Interface IP (interface_ip)" },
      { value: "cidr", label: "Fixed External IP/CIDR" },
    ],
    existing && "cidr" in existing.original_destination ? "cidr" : "interface_ip",
  );
  const origValIn = textInput(
    existing
      ? "cidr" in existing.original_destination
        ? existing.original_destination.cidr
        : existing.original_destination.interface_ip
      : ifaceOpts[0]?.value ?? "wan0",
    "wan0 or 198.51.100.10/32",
  );
  const protoSel = selectInput(
    [
      { value: "tcp", label: "TCP" },
      { value: "udp", label: "UDP" },
      { value: "sctp", label: "SCTP" },
    ],
    existing?.protocol ?? "tcp",
  );
  const origPortIn = numberInput(existing?.original_port ?? 443, 1, 65535);
  const toIpIn = textInput(existing?.translate_to ?? "10.0.20.10", "10.0.20.10");
  const toPortIn = numberInput(existing?.translate_port ?? 443, 1, 65535);
  const hairpinZonesIn = textInput((existing?.hairpin.zones ?? []).join(", "), "lan");
  const hairpinSnatSel = selectInput(
    [
      { value: "preserve_client_ip", label: "Preserve Client IP" },
      { value: "gateway_ip", label: "Gateway IP (Cross-VLAN SNAT)" },
    ],
    existing?.hairpin.cross_vlan_snat ?? "preserve_client_ip",
  );
  const enabledSw = toggleSwitch("DNAT rule enabled", existing?.enabled ?? true);

  openDrawer({
    title: existing ? `DNAT "${existing.id}"` : "New DNAT Rule (Port Forward)",
    subtitle: "To allow DNAT traffic, you also need an allowing FORWARD rule referencing dnat_ref",
    wide: true,
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("DNAT Rule ID *", idIn),
          fieldWrap("Ingress Zone *", zoneSel),
          fieldWrap("Ingress Interface", ifSel),
          fieldWrap("IP Family", famSel),
          fieldWrap("External Address Type", origKindSel),
          fieldWrap("External Interface or CIDR *", origValIn),
          fieldWrap("Protocol", protoSel),
          fieldWrap("External Port *", origPortIn),
          fieldWrap("Internal Server IP *", toIpIn),
          fieldWrap("Internal Port *", toPortIn),
          fieldWrap("Hairpin NAT Zones", hairpinZonesIn),
          fieldWrap("Hairpin Cross-VLAN SNAT", hairpinSnatSel),
        ),
      );
      box.appendChild(enabledSw.root);
    },
    onSubmit: () => {
      const id = idIn.value.trim();
      if (!id) {
        showModalError("Enter a DNAT rule ID.");
        return false;
      }
      if (!origValIn.value.trim()) {
        showModalError("Enter an external interface name or CIDR.");
        return false;
      }
      if (!toIpIn.value.trim()) {
        showModalError("Enter an internal server IP address.");
        return false;
      }
      const origPort = parseIntOr(origPortIn.value, -1);
      const toPort = parseIntOr(toPortIn.value, -1);
      if (origPort < 1 || origPort > 65535 || toPort < 1 || toPort > 65535) {
        showModalError("External and internal ports must be integers between 1 and 65535.");
        return false;
      }
      const next: DnatRuleConfig = {
        id,
        enabled: enabledSw.input.checked,
        ingress_zone: zoneSel.value,
        ingress_interface: ifSel.value || null,
        family: famSel.value as AddressFamily,
        original_destination:
          origKindSel.value === "cidr"
            ? { cidr: origValIn.value.trim() }
            : { interface_ip: origValIn.value.trim() },
        protocol: protoSel.value as L4Proto,
        original_port: origPort,
        translate_to: toIpIn.value.trim(),
        translate_port: toPort,
        hairpin: {
          zones: parseCsvList(hairpinZonesIn.value),
          cross_vlan_snat: hairpinSnatSel.value as CrossVlanHairpinSnat,
        },
      };
      mutateConfig((c) => {
        if (existing && index !== null && existing.id !== id) {
          renameDnatAcrossConfig(c, existing.id, id);
        }
        if (index !== null) c.cluster_shared.nat.dnat[index] = next;
        else c.cluster_shared.nat.dnat.push(next);
      });
      showToast(
        existing && existing.id !== id ? `DNAT renamed to "${id}" (ACL references updated)` : `DNAT "${id}" saved`,
        "",
        "success",
      );
    },
  });
}

function prOpenSnatModal(existing: SnatRuleConfig | null, index: number | null): void {
  const cfg = appState.workingConfig;
  const zoneOpts = cfg.cluster_shared.zones.map((z) => ({ value: z.name, label: z.name }));
  const ifaceOpts = cfg.node_local.interfaces.map((i) => ({ value: i.name, label: i.name }));
  const idIn = textInput(existing?.id ?? `snat_${cfg.cluster_shared.nat.snat.length + 1}`);
  const inZonesIn = textInput((existing?.ingress_zones ?? ["lan"]).join(", "), "lan, dmz");
  const outZoneSel = selectInput(zoneOpts.length ? zoneOpts : [{ value: "wan", label: "wan" }], existing?.egress_zone ?? "wan");
  const outIfSel = selectInput([{ value: "", label: "— any zone interface —" }, ...ifaceOpts], existing?.egress_interface ?? "");
  const famSel = selectInput([{ value: "ipv4", label: "IPv4" }, { value: "ipv6", label: "IPv6" }], existing?.family ?? "ipv4");
  const modeSel = selectInput(
    [
      { value: "interface_ip", label: "Interface IP (Masquerade)" },
      { value: "static_ip", label: "Static IP (Floating VIP / external IP)" },
      { value: "static_pool", label: "Static Pool (Routed NAT Pool)" },
      { value: "none", label: "None (disable SNAT / pass-through)" },
    ],
    existing?.mode ?? "interface_ip",
  );
  const staticSrcIn = textInput(existing?.static_source ?? "", "198.51.100.10/32 (for static_ip / static_pool)");
  const enabledSw = toggleSwitch("SNAT rule enabled", existing?.enabled ?? true);

  openDrawer({
    title: existing ? `SNAT "${existing.id}"` : "New SNAT / Masquerade Rule",
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("SNAT Rule ID *", idIn),
          fieldWrap("Ingress Zones (comma-separated) *", inZonesIn),
          fieldWrap("Egress Zone *", outZoneSel),
          fieldWrap("Egress Interface", outIfSel),
          fieldWrap("IP Family", famSel),
          fieldWrap("Translation Mode *", modeSel),
          fieldWrap("Static Source (CIDR)", staticSrcIn),
        ),
      );
      box.appendChild(enabledSw.root);
    },
    onSubmit: () => {
      const id = idIn.value.trim();
      if (!id) {
        showModalError("Enter an SNAT rule ID.");
        return false;
      }
      const ingressZones = parseCsvList(inZonesIn.value);
      if (ingressZones.length === 0) {
        showModalError("Specify at least one ingress zone (e.g. lan).");
        return false;
      }
      if ((modeSel.value === "static_ip" || modeSel.value === "static_pool") && !staticSrcIn.value.trim()) {
        showModalError(`Mode "${modeSel.value}" requires a Static Source CIDR.`);
        return false;
      }
      const next: SnatRuleConfig = {
        id,
        enabled: enabledSw.input.checked,
        ingress_zones: ingressZones,
        egress_zone: outZoneSel.value,
        egress_interface: outIfSel.value || null,
        family: famSel.value as AddressFamily,
        mode: modeSel.value as SnatMode,
        static_source: staticSrcIn.value.trim() || null,
      };
      mutateConfig((c) => {
        if (index !== null) c.cluster_shared.nat.snat[index] = next;
        else c.cluster_shared.nat.snat.push(next);
      });
      showToast(`SNAT "${id}" saved`, "", "success");
    },
  });
}

export function renderPolicyView(root: HTMLElement): void {
  setWorkspaceLiveUpdater((topics) => {
    if (topics.has("rule_counters")) {
      renderPolicyView(root);
    }
  });
  clearEl(root);
  const cfg = appState.workingConfig;
  const activeTab = appState.subTabs.policy || "rules";
  const shadowedSet = new Set(
    (appState.lastValidation?.shadowed_warnings ?? []).map((w) => w.shadowed_rule_id),
  );

  root.appendChild(
    el(
      "div",
      { className: "page-header" },
      el(
        "div",
        null,
        el("h2", { className: "page-title" }, "Firewall Policy & NAT"),
        el("p", { className: "page-sub" }, "Ordered first-match rule matrix (FORWARD/INPUT/OUTPUT), dual-tuple DNAT with dnat_ref, SNAT, and 1:1 NAT"),
      ),
    ),
  );

  root.appendChild(
    subtabBar(
      [
        { id: "rules", label: "Filter Rules (ACL)", count: cfg.cluster_shared.rules.length },
        { id: "dnat", label: "Port Forwarding (DNAT)", count: cfg.cluster_shared.nat.dnat.length },
        { id: "snat", label: "Outbound SNAT", count: cfg.cluster_shared.nat.snat.length },
        { id: "nat_1to1", label: "1:1 NAT & Pools", count: cfg.cluster_shared.nat.one_to_one.length + cfg.cluster_shared.routed_nat_pools.length },
      ],
      activeTab,
      (id) => setSubTab("policy", id),
    ),
  );

  if (activeTab === "rules") {
    const matrixHost = el("div");
    const rulesTableHost = el("div");
    const unusedSet = new Set(appState.ruleCounters?.unused_acl_rule_ids ?? []);

    const renderMatrixSlot = () => {
      clearEl(matrixHost);
      matrixHost.appendChild(
        prBuildZonePolicyMatrix(
          () => {
            renderMatrixSlot();
            renderRulesTableSlot();
          },
          (inZone, outZone) => prOpenRuleModal(null, null, { ingress_zone: inZone, egress_zone: outZone }),
        ),
      );
    };

    const renderRulesTableSlot = () => {
      clearEl(rulesTableHost);
      const filtered = cfg.cluster_shared.rules
        .map((rule, realIdx) => ({ rule, realIdx }))
        .filter(({ rule }) => {
          if (appState.ruleFilterChain !== "all" && rule.chain !== appState.ruleFilterChain) return false;
          if (appState.ruleFilterFamily !== "all" && rule.family !== appState.ruleFilterFamily) return false;
          if (appState.ruleFilterIngressZone && rule.ingress_zone !== appState.ruleFilterIngressZone) return false;
          if (appState.ruleFilterEgressZone && rule.egress_zone !== appState.ruleFilterEgressZone) return false;
          if (appState.ruleFilterUnusedOnly) {
            const hits = prLookupRuleHits("acl", rule.id).packets;
            if (hits > 0 && !unusedSet.has(rule.id)) return false;
          }
          const q = appState.ruleFilterQuery.trim().toLowerCase();
          if (q) {
            const hay = `${rule.id} ${rule.ingress_zone} ${rule.egress_zone} ${formatEndpointMatch(rule.source)} ${formatEndpointMatch(rule.destination)} ${rule.service_ref ?? ""} ${rule.protocol ?? ""}`.toLowerCase();
            if (!hay.includes(q)) return false;
          }
          return true;
        });

      if (filtered.length === 0) {
        rulesTableHost.appendChild(emptyState("No rules found", "Add your first firewall rule or adjust the search / zone matrix filters."));
        return;
      }
      const tbody = el("tbody");
      filtered.forEach(({ rule, realIdx }, filteredPos) => {
        const isShadowed = shadowedSet.has(rule.id);
        const isEnabled = rule.enabled !== false;
        const svcSummary = rule.service_ref
          ? `@${rule.service_ref}`
          : `${(rule.protocol ?? "any").toUpperCase()}${rule.destination_ports.length ? ` :${formatPortRanges(rule.destination_ports)}` : ""}`;
        const extras: HTMLElement[] = [];
        if (!isEnabled) extras.push(badge("DISABLED", "neutral"));
        if (rule.dnat_ref) extras.push(badge(`dnat:${rule.dnat_ref}`, "purple"));
        if (rule.ips_profile) extras.push(badge(`ips:${rule.ips_profile}`, "primary"));
        if (rule.schedule_ref) extras.push(badge(`sched:${rule.schedule_ref}`, "mono"));
        if (rule.log_enabled) extras.push(badge("LOG", "neutral"));
        if (isShadowed && isEnabled) extras.push(badge("SHADOWED", "warn"));

        const rowClass = !isEnabled ? "row-disabled" : isShadowed ? "row-shadowed" : undefined;

        tbody.appendChild(
          el(
            "tr",
            { className: rowClass },
            el("td", { className: "mono" }, `#${realIdx + 1}`),
            el(
              "td",
              null,
              el(
                "div",
                { className: "cell-stack" },
                el("strong", { className: "mono" }, rule.id),
                el(
                  "span",
                  { className: "cell-sub" },
                  `${rule.chain.toUpperCase()} · ${rule.family.toUpperCase()}${rule.uid !== null && rule.uid !== undefined ? ` · uid:${rule.uid}` : ""}`,
                ),
              ),
            ),
            el("td", { className: "mono" }, `${rule.ingress_zone} → ${rule.egress_zone}`),
            el("td", { className: "mono" }, formatEndpointMatch(rule.source)),
            el("td", { className: "mono" }, formatEndpointMatch(rule.destination)),
            el("td", { className: "mono" }, svcSummary),
            el("td", null, prActionBadge(rule.action)),
            prBuildHitCell("acl", rule.id),
            el("td", null, el("div", { className: "row-actions" }, ...extras)),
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
                    className: isEnabled ? "btn btn-xs btn-secondary mutating-btn" : "btn btn-xs btn-ghost mutating-btn",
                    title: isEnabled ? "Disable rule" : "Enable rule",
                    onClick: () => {
                      mutateConfig((c) => {
                        const target = c.cluster_shared.rules[realIdx];
                        if (target) target.enabled = !isEnabled;
                      });
                    },
                  },
                  isEnabled ? "On" : "Off",
                ),
                el(
                  "button",
                  {
                    type: "button",
                    className: "icon-btn mutating-btn",
                    title: "Move up (relative to visible list)",
                    disabled: filteredPos === 0,
                    onClick: () => {
                      if (filteredPos <= 0) return;
                      const prevRealIdx = filtered[filteredPos - 1].realIdx;
                      mutateConfig((c) => {
                        const tmp = c.cluster_shared.rules[prevRealIdx];
                        c.cluster_shared.rules[prevRealIdx] = c.cluster_shared.rules[realIdx];
                        c.cluster_shared.rules[realIdx] = tmp;
                      });
                    },
                  },
                  svgIcon("up"),
                ),
                el(
                  "button",
                  {
                    type: "button",
                    className: "icon-btn mutating-btn",
                    title: "Move down (relative to visible list)",
                    disabled: filteredPos >= filtered.length - 1,
                    onClick: () => {
                      if (filteredPos >= filtered.length - 1) return;
                      const nextRealIdx = filtered[filteredPos + 1].realIdx;
                      mutateConfig((c) => {
                        const tmp = c.cluster_shared.rules[nextRealIdx];
                        c.cluster_shared.rules[nextRealIdx] = c.cluster_shared.rules[realIdx];
                        c.cluster_shared.rules[realIdx] = tmp;
                      });
                    },
                  },
                  svgIcon("down"),
                ),
                el(
                  "button",
                  {
                    type: "button",
                    className: "icon-btn mutating-btn",
                    title: "Clone",
                    onClick: () =>
                      mutateConfig((c) => {
                        const copy = JSON.parse(JSON.stringify(rule)) as RuleConfig;
                        copy.id = makeUniqueCopyId(rule.id, c.cluster_shared.rules.map((r) => r.id));
                        copy.uid = null;
                        c.cluster_shared.rules.splice(realIdx + 1, 0, copy);
                      }),
                  },
                  svgIcon("copy"),
                ),
                el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit", onClick: () => prOpenRuleModal(rule, realIdx) }, svgIcon("edit")),
                el(
                  "button",
                  {
                    type: "button",
                    className: "icon-btn icon-btn-danger mutating-btn",
                    title: "Delete",
                    onClick: () =>
                      openConfirmModal(`Delete rule "${rule.id}"?`, "Active sessions for rules with revoke_mode=immediate will be terminated on commit.", "Delete", () => {
                        mutateConfig((c) => {
                          c.cluster_shared.rules.splice(realIdx, 1);
                        });
                      }),
                  },
                  svgIcon("trash"),
                ),
              ),
            ),
          ),
        );
      });
      const rulesWrap = el(
        "div",
        { className: "table-wrap" },
        el(
          "table",
          { className: "data-table" },
          el(
            "thead",
            null,
            el("tr", null, el("th", null, "#"), el("th", null, "ID / Chain"), el("th", null, "Zones"), el("th", null, "Source"), el("th", null, "Destination"), el("th", null, "Service / Ports"), el("th", null, "Action"), el("th", null, "Hits"), el("th", null, "Flags"), el("th", null, "Actions")),
          ),
          tbody,
        ),
      );
      rulesTableHost.appendChild(enhanceInteractiveTable(rulesWrap, { searchable: false, sortable: true }));
      syncMutatingControls(isUiReadOnly(), canEmergencyPromoteHa());
    };

    const chainFilter = selectInput(
      [
        { value: "all", label: "All chains" },
        { value: "forward", label: "FORWARD" },
        { value: "input", label: "INPUT" },
        { value: "output", label: "OUTPUT" },
      ],
      appState.ruleFilterChain,
    );
    chainFilter.addEventListener("change", () => {
      appState.ruleFilterChain = chainFilter.value;
      renderRulesTableSlot();
    });
    const famFilter = selectInput(
      [
        { value: "all", label: "IPv4 + IPv6" },
        { value: "ipv4", label: "IPv4 only" },
        { value: "ipv6", label: "IPv6 only" },
      ],
      appState.ruleFilterFamily,
    );
    famFilter.addEventListener("change", () => {
      appState.ruleFilterFamily = famFilter.value;
      renderRulesTableSlot();
    });
    const searchIn = textInput(appState.ruleFilterQuery, "Search by ID, zone, IP, or service...");
    searchIn.addEventListener("input", () => {
      appState.ruleFilterQuery = searchIn.value;
      renderRulesTableSlot();
    });

    const unusedBtn = el(
      "button",
      {
        type: "button",
        className: appState.ruleFilterUnusedOnly ? "btn btn-sm btn-warn" : "btn btn-sm btn-secondary",
        title: "Show only enabled rules with 0 kernel packet hits",
        onClick: () => {
          appState.ruleFilterUnusedOnly = !appState.ruleFilterUnusedOnly;
          unusedBtn.className = appState.ruleFilterUnusedOnly ? "btn btn-sm btn-warn" : "btn btn-sm btn-secondary";
          unusedBtn.textContent = appState.ruleFilterUnusedOnly
            ? `Unused Only: ON (${unusedSet.size})`
            : `Unused Rules (${unusedSet.size})`;
          renderRulesTableSlot();
        },
      },
      appState.ruleFilterUnusedOnly ? `Unused Only: ON (${unusedSet.size})` : `Unused Rules (${unusedSet.size})`,
    );

    const refreshHitsBtn = bindAsyncButton(
      el("button", { type: "button", className: "btn btn-sm btn-secondary", title: "Refresh live nftables rule hit counters" }, svgIcon("refresh"), "Refresh Hits"),
      async () => {
        await prRefreshRuleCounters();
      },
    );

    renderMatrixSlot();
    root.appendChild(matrixHost);

    const card = el(
      "section",
      { className: "card" },
      el(
        "div",
        { className: "toolbar" },
        el("div", { className: "toolbar-grow" }, searchIn),
        chainFilter,
        famFilter,
        unusedBtn,
        refreshHitsBtn,
        el("button", { type: "button", className: "btn btn-sm btn-primary mutating-btn", onClick: () => prOpenRuleModal(null, null) }, svgIcon("plus"), "Add Rule"),
      ),
      rulesTableHost,
    );
    renderRulesTableSlot();
    root.appendChild(card);
  } else if (activeTab === "dnat") {
    const dnatRefs = computeDnatReferences(cfg);
    const card = el(
      "section",
      { className: "card" },
      el(
        "div",
        { className: "card-head" },
        el("div", { className: "card-title" }, "DNAT / Port Forwarding Rules (with Hairpin NAT support)"),
        el("button", { type: "button", className: "btn btn-sm btn-primary mutating-btn", onClick: () => prOpenDnatModal(null, null) }, svgIcon("plus"), "Add DNAT"),
      ),
      cfg.cluster_shared.nat.dnat.length === 0
        ? emptyState("No DNAT rules configured", "Publish internal DMZ/LAN services via DNAT with an explicit dnat_ref link in ACL.")
        : enhanceInteractiveTable(
            el(
              "div",
              { className: "table-wrap" },
              el(
                "table",
                { className: "data-table" },
                el("thead", null, el("tr", null, el("th", null, "#"), el("th", null, "ID"), el("th", null, "Zone / External Address"), el("th", null, "Port"), el("th", null, "Translate To"), el("th", null, "Hits"), el("th", null, "Hairpin / Refs"), el("th", null, "Actions"))),
                el(
                  "tbody",
                  null,
                  ...cfg.cluster_shared.nat.dnat.map((d, idx) => {
                    const origStr = "cidr" in d.original_destination ? d.original_destination.cidr : `iface:${d.original_destination.interface_ip}`;
                    const isEnabled = d.enabled !== false;
                    const usedBy = dnatRefs.get(d.id) ?? [];
                    const useCount = usedBy.length;
                    return el(
                      "tr",
                      { className: isEnabled ? undefined : "row-disabled" },
                      el("td", { className: "mono" }, `#${idx + 1}`),
                      el("td", { className: "mono" }, el("strong", null, d.id), !isEnabled ? badge("DISABLED", "neutral") : null),
                      el("td", { className: "mono" }, `${d.ingress_zone} · ${origStr}`),
                      el("td", { className: "mono" }, `${d.protocol.toUpperCase()} :${d.original_port}`),
                      el("td", { className: "mono" }, `${d.translate_to}:${d.translate_port}`),
                      prBuildHitCell("nat", d.id),
                    el(
                      "td",
                      null,
                      el(
                        "div",
                        { className: "row-actions" },
                        el("span", { className: "mono" }, d.hairpin.zones.join(", ") || "—"),
                        badge(`in_use: ${useCount}`, useCount > 0 ? "primary" : "neutral"),
                      ),
                    ),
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
                            className: isEnabled ? "btn btn-xs btn-secondary mutating-btn" : "btn btn-xs btn-ghost mutating-btn",
                            title: isEnabled ? "Disable DNAT rule" : "Enable DNAT rule",
                            onClick: () => {
                              mutateConfig((c) => {
                                const target = c.cluster_shared.nat.dnat[idx];
                                if (target) target.enabled = !isEnabled;
                              });
                            },
                          },
                          isEnabled ? "On" : "Off",
                        ),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "icon-btn mutating-btn",
                            title: "Move up",
                            disabled: idx === 0,
                            onClick: () => {
                              if (idx <= 0) return;
                              mutateConfig((c) => {
                                const tmp = c.cluster_shared.nat.dnat[idx - 1];
                                c.cluster_shared.nat.dnat[idx - 1] = c.cluster_shared.nat.dnat[idx];
                                c.cluster_shared.nat.dnat[idx] = tmp;
                              });
                            },
                          },
                          svgIcon("up"),
                        ),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "icon-btn mutating-btn",
                            title: "Move down",
                            disabled: idx >= cfg.cluster_shared.nat.dnat.length - 1,
                            onClick: () => {
                              if (idx >= cfg.cluster_shared.nat.dnat.length - 1) return;
                              mutateConfig((c) => {
                                const tmp = c.cluster_shared.nat.dnat[idx + 1];
                                c.cluster_shared.nat.dnat[idx + 1] = c.cluster_shared.nat.dnat[idx];
                                c.cluster_shared.nat.dnat[idx] = tmp;
                              });
                            },
                          },
                          svgIcon("down"),
                        ),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "icon-btn mutating-btn",
                            title: "Clone",
                            onClick: () =>
                              mutateConfig((c) => {
                                const copy = JSON.parse(JSON.stringify(d)) as DnatRuleConfig;
                                copy.id = makeUniqueCopyId(d.id, c.cluster_shared.nat.dnat.map((x) => x.id));
                                c.cluster_shared.nat.dnat.splice(idx + 1, 0, copy);
                              }),
                          },
                          svgIcon("copy"),
                        ),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "btn btn-xs btn-secondary mutating-btn",
                            title: "Create paired allowing FORWARD rule with dnat_ref",
                            onClick: () => {
                              const already = cfg.cluster_shared.rules.find(
                                (r) => r.nat_mode === "dnat" && r.dnat_ref === d.id && r.action === "allow",
                              );
                              if (already) {
                                showToast(`Paired ACL rule "${already.id}" already exists`, `dnat_ref=${d.id} is already referenced by rule "${already.id}".`, "warn");
                                return;
                              }
                              const resolved = prResolveEgressForIp(d.translate_to);
                              const existingRuleIds = new Set(cfg.cluster_shared.rules.map((r) => r.id));
                              let ruleId = `allow_${d.id}`;
                              let n = 2;
                              while (existingRuleIds.has(ruleId)) {
                                ruleId = `allow_${d.id}_${n}`;
                                n += 1;
                              }
                              const paired: RuleConfig = {
                                ...makeDefaultRule(ruleId),
                                family: d.family,
                                ingress_zone: d.ingress_zone,
                                ingress_interface: d.ingress_interface,
                                egress_zone: resolved.zone,
                                egress_interface: resolved.iface,
                                nat_mode: "dnat",
                                dnat_ref: d.id,
                                source: "any",
                                destination: { cidr: `${d.translate_to}/${d.family === "ipv6" ? 128 : 32}` },
                                protocol: d.protocol,
                                destination_ports: [{ start: d.translate_port, end: d.translate_port }],
                                action: "allow",
                              };
                              mutateConfig((c) => {
                                c.cluster_shared.rules.push(paired);
                              });
                              showToast(
                                `Created FORWARD rule "${paired.id}"`,
                                `Egress: ${resolved.zone}${resolved.iface ? ` (${resolved.iface})` : ""} · dnat_ref=${d.id}`,
                                "success",
                              );
                            },
                          },
                          "+ ACL",
                        ),
                        el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit", onClick: () => prOpenDnatModal(d, idx) }, svgIcon("edit")),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "icon-btn icon-btn-danger mutating-btn",
                            disabled: useCount > 0,
                            title: useCount > 0 ? `In use by: ${usedBy.slice(0, 4).join(", ")}` : "Delete",
                            onClick: () => {
                              if (useCount > 0) {
                                showToast(`DNAT "${d.id}" is in use`, `Referenced by: ${usedBy.slice(0, 6).join(", ")}`, "warn");
                                return;
                              }
                              openConfirmModal(`Delete DNAT rule "${d.id}"?`, `Port forward :${d.original_port} -> ${d.translate_to}:${d.translate_port} will be removed.`, "Delete", () => {
                                mutateConfig((c) => { c.cluster_shared.nat.dnat.splice(idx, 1); });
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
            { searchPlaceholder: "Filter DNAT rules…" },
          ),
    );
    root.appendChild(card);
  } else if (activeTab === "snat") {
    const card = el(
      "section",
      { className: "card" },
      el(
        "div",
        { className: "card-head" },
        el("div", { className: "card-title" }, "Outbound SNAT / Masquerade"),
        el("button", { type: "button", className: "btn btn-sm btn-primary mutating-btn", onClick: () => prOpenSnatModal(null, null) }, svgIcon("plus"), "Add SNAT"),
      ),
      cfg.cluster_shared.nat.snat.length === 0
        ? emptyState("No SNAT rules configured", "Add an interface_ip or static_ip SNAT rule for internal networks accessing WAN.")
        : enhanceInteractiveTable(
            el(
              "div",
              { className: "table-wrap" },
              el(
                "table",
                { className: "data-table" },
                el("thead", null, el("tr", null, el("th", null, "#"), el("th", null, "ID"), el("th", null, "Ingress Zones"), el("th", null, "Egress Zone / Interface"), el("th", null, "Mode"), el("th", null, "Static Source"), el("th", null, "Hits"), el("th", null, "Actions"))),
                el(
                  "tbody",
                  null,
                  ...cfg.cluster_shared.nat.snat.map((s, idx) => {
                    const isEnabled = s.enabled !== false;
                    return el(
                      "tr",
                      { className: isEnabled ? undefined : "row-disabled" },
                      el("td", { className: "mono" }, `#${idx + 1}`),
                      el("td", { className: "mono" }, el("strong", null, s.id), !isEnabled ? badge("DISABLED", "neutral") : null),
                      el("td", { className: "mono" }, s.ingress_zones.join(", ") || "—"),
                      el("td", { className: "mono" }, `${s.egress_zone}${s.egress_interface ? ` (${s.egress_interface})` : ""}`),
                      el("td", null, badge(s.mode, "primary")),
                      el("td", { className: "mono" }, s.static_source ?? "auto"),
                      prBuildHitCell("nat", s.id),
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
                            className: isEnabled ? "btn btn-xs btn-secondary mutating-btn" : "btn btn-xs btn-ghost mutating-btn",
                            title: isEnabled ? "Disable SNAT rule" : "Enable SNAT rule",
                            onClick: () => {
                              mutateConfig((c) => {
                                const target = c.cluster_shared.nat.snat[idx];
                                if (target) target.enabled = !isEnabled;
                              });
                            },
                          },
                          isEnabled ? "On" : "Off",
                        ),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "icon-btn mutating-btn",
                            title: "Move up",
                            disabled: idx === 0,
                            onClick: () => {
                              if (idx <= 0) return;
                              mutateConfig((c) => {
                                const tmp = c.cluster_shared.nat.snat[idx - 1];
                                c.cluster_shared.nat.snat[idx - 1] = c.cluster_shared.nat.snat[idx];
                                c.cluster_shared.nat.snat[idx] = tmp;
                              });
                            },
                          },
                          svgIcon("up"),
                        ),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "icon-btn mutating-btn",
                            title: "Move down",
                            disabled: idx >= cfg.cluster_shared.nat.snat.length - 1,
                            onClick: () => {
                              if (idx >= cfg.cluster_shared.nat.snat.length - 1) return;
                              mutateConfig((c) => {
                                const tmp = c.cluster_shared.nat.snat[idx + 1];
                                c.cluster_shared.nat.snat[idx + 1] = c.cluster_shared.nat.snat[idx];
                                c.cluster_shared.nat.snat[idx] = tmp;
                              });
                            },
                          },
                          svgIcon("down"),
                        ),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "icon-btn mutating-btn",
                            title: "Clone",
                            onClick: () =>
                              mutateConfig((c) => {
                                const copy = JSON.parse(JSON.stringify(s)) as SnatRuleConfig;
                                copy.id = makeUniqueCopyId(s.id, c.cluster_shared.nat.snat.map((x) => x.id));
                                c.cluster_shared.nat.snat.splice(idx + 1, 0, copy);
                              }),
                          },
                          svgIcon("copy"),
                        ),
                        el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit", onClick: () => prOpenSnatModal(s, idx) }, svgIcon("edit")),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "icon-btn icon-btn-danger mutating-btn",
                            title: "Delete",
                            onClick: () =>
                              openConfirmModal(`Delete SNAT rule "${s.id}"?`, `Outbound SNAT (${s.mode}) on ${s.egress_zone} will be removed.`, "Delete", () => {
                                mutateConfig((c) => { c.cluster_shared.nat.snat.splice(idx, 1); });
                              }),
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
            { searchPlaceholder: "Filter SNAT rules…" },
          ),
    );
    root.appendChild(card);
  } else if (activeTab === "nat_1to1") {
    const dnatRefs = computeDnatReferences(cfg);
    const poolRefs = computeNatPoolReferences(cfg);
    const open11 = (existing: OneToOneNatConfig | null, idx: number | null) => {
      const idIn = textInput(existing?.id ?? `nat11_${cfg.cluster_shared.nat.one_to_one.length + 1}`);
      const extIfIn = textInput(existing?.external_interface ?? "wan0");
      const extIpIn = textInput(existing?.external_ip ?? "198.51.100.50");
      const intIpIn = textInput(existing?.internal_ip ?? "10.0.20.50");
      const hpZonesIn = textInput((existing?.hairpin?.zones ?? []).join(", "), "lan");
      const hpSnatSel = selectInput(
        [
          { value: "preserve_client_ip", label: "Preserve Client IP" },
          { value: "gateway_ip", label: "Gateway IP (Cross-VLAN SNAT)" },
        ],
        existing?.hairpin?.cross_vlan_snat ?? "preserve_client_ip",
      );
      const enabledSw = toggleSwitch("1:1 NAT enabled", existing?.enabled ?? true);
      openDrawer({
        title: existing ? `Edit 1:1 NAT "${existing.id}"` : "New 1:1 NAT (BINAT)",
        wide: true,
        renderBody: (box) => {
          box.appendChild(
            el(
              "div",
              { className: "form-grid-2" },
              fieldWrap("ID *", idIn),
              fieldWrap("External Interface *", extIfIn),
              fieldWrap("External IP *", extIpIn),
              fieldWrap("Internal IP *", intIpIn),
              fieldWrap("Hairpin NAT Zones", hpZonesIn),
              fieldWrap("Hairpin Cross-VLAN SNAT", hpSnatSel),
            ),
          );
          box.appendChild(enabledSw.root);
        },
        onSubmit: () => {
          const id = idIn.value.trim();
          if (!id || !extIfIn.value.trim() || !extIpIn.value.trim() || !intIpIn.value.trim()) {
            showModalError("Fill in ID, External Interface, External IP, and Internal IP.");
            return false;
          }
          const next: OneToOneNatConfig = {
            id,
            enabled: enabledSw.input.checked,
            external_interface: extIfIn.value.trim(),
            external_ip: extIpIn.value.trim(),
            internal_ip: intIpIn.value.trim(),
            hairpin: {
              zones: parseCsvList(hpZonesIn.value),
              cross_vlan_snat: hpSnatSel.value as CrossVlanHairpinSnat,
            },
          };
          mutateConfig((c) => {
            if (existing && idx !== null && existing.id !== id) {
              renameDnatAcrossConfig(c, existing.id, id);
            }
            if (idx !== null) c.cluster_shared.nat.one_to_one[idx] = next;
            else c.cluster_shared.nat.one_to_one.push(next);
          });
          showToast(`1:1 NAT "${id}" saved`, "", "success");
        },
      });
    };
    const openPool = (existing: RoutedNatPoolConfig | null, idx: number | null) => {
      const idIn = textInput(existing?.id ?? `pool_wan_${cfg.cluster_shared.routed_nat_pools.length + 1}`);
      const ifIn = textInput(existing?.interface ?? "wan0");
      const cidrIn = textInput(existing?.cidr ?? "198.51.100.64/28");
      openDrawer({
        title: existing ? `Edit Routed NAT Pool "${existing.id}"` : "Routed NAT Pool (routed_nat_pools)",
        renderBody: (box) => {
          box.appendChild(el("div", { className: "form-stack" }, fieldWrap("Pool ID *", idIn), fieldWrap("WAN Interface *", ifIn), fieldWrap("CIDR Subnet *", cidrIn)));
        },
        onSubmit: () => {
          if (!idIn.value.trim() || !ifIn.value.trim() || !cidrIn.value.trim()) {
            showModalError("Fill in Pool ID, WAN Interface, and CIDR Subnet.");
            return false;
          }
          const next: RoutedNatPoolConfig = { id: idIn.value.trim(), interface: ifIn.value.trim(), cidr: cidrIn.value.trim() };
          mutateConfig((c) => {
            if (existing && idx !== null && existing.cidr !== next.cidr) {
              for (const s of c.cluster_shared.nat.snat) {
                if (s.mode === "static_pool" && s.static_source === existing.cidr) {
                  s.static_source = next.cidr;
                }
              }
            }
            if (idx !== null) c.cluster_shared.routed_nat_pools[idx] = next;
            else c.cluster_shared.routed_nat_pools.push(next);
          });
          showToast(`Routed NAT pool "${next.id}" saved`, "", "success");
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
          el("div", { className: "card-head" }, el("div", { className: "card-title" }, "1:1 NAT (BINAT)"), el("button", { type: "button", className: "btn btn-xs btn-primary mutating-btn", onClick: () => open11(null, null) }, "+ Add")),
          cfg.cluster_shared.nat.one_to_one.length === 0
            ? el("p", { className: "muted" }, "No 1:1 NAT configured.")
            : el(
                "div",
                { className: "table-wrap" },
                el(
                  "table",
                  { className: "data-table" },
                  el("thead", null, el("tr", null, el("th", null, "ID"), el("th", null, "Interface"), el("th", null, "External ↔ Internal"), el("th", null, "Refs"), el("th", null, "Actions"))),
                  el(
                    "tbody",
                    null,
                    ...cfg.cluster_shared.nat.one_to_one.map((b, i) => {
                      const isEnabled = b.enabled !== false;
                      const usedBy = dnatRefs.get(b.id) ?? [];
                      const useCount = usedBy.length;
                      return el(
                        "tr",
                        { className: isEnabled ? undefined : "row-disabled" },
                        el("td", { className: "mono" }, el("strong", null, b.id), !isEnabled ? badge("DISABLED", "neutral") : null),
                        el("td", { className: "mono" }, b.external_interface),
                        el("td", { className: "mono" }, `${b.external_ip} ↔ ${b.internal_ip}`),
                        el("td", null, badge(`in_use: ${useCount}`, useCount > 0 ? "primary" : "neutral")),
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
                                className: isEnabled ? "btn btn-xs btn-secondary mutating-btn" : "btn btn-xs btn-ghost mutating-btn",
                                onClick: () => {
                                  mutateConfig((c) => {
                                    const target = c.cluster_shared.nat.one_to_one[i];
                                    if (target) target.enabled = !isEnabled;
                                  });
                                },
                              },
                              isEnabled ? "On" : "Off",
                            ),
                            el(
                              "button",
                              {
                                type: "button",
                                className: "icon-btn mutating-btn",
                                title: "Move up",
                                disabled: i === 0,
                                onClick: () => {
                                  if (i <= 0) return;
                                  mutateConfig((c) => {
                                    const tmp = c.cluster_shared.nat.one_to_one[i - 1];
                                    c.cluster_shared.nat.one_to_one[i - 1] = c.cluster_shared.nat.one_to_one[i];
                                    c.cluster_shared.nat.one_to_one[i] = tmp;
                                  });
                                },
                              },
                              svgIcon("up"),
                            ),
                            el(
                              "button",
                              {
                                type: "button",
                                className: "icon-btn mutating-btn",
                                title: "Move down",
                                disabled: i >= cfg.cluster_shared.nat.one_to_one.length - 1,
                                onClick: () => {
                                  if (i >= cfg.cluster_shared.nat.one_to_one.length - 1) return;
                                  mutateConfig((c) => {
                                    const tmp = c.cluster_shared.nat.one_to_one[i + 1];
                                    c.cluster_shared.nat.one_to_one[i + 1] = c.cluster_shared.nat.one_to_one[i];
                                    c.cluster_shared.nat.one_to_one[i] = tmp;
                                  });
                                },
                              },
                              svgIcon("down"),
                            ),
                            el(
                              "button",
                              {
                                type: "button",
                                className: "icon-btn mutating-btn",
                                title: "Clone",
                                onClick: () =>
                                  mutateConfig((c) => {
                                    const copy = JSON.parse(JSON.stringify(b)) as OneToOneNatConfig;
                                    copy.id = makeUniqueCopyId(b.id, c.cluster_shared.nat.one_to_one.map((x) => x.id));
                                    c.cluster_shared.nat.one_to_one.splice(i + 1, 0, copy);
                                  }),
                              },
                              svgIcon("copy"),
                            ),
                            el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit", onClick: () => open11(b, i) }, svgIcon("edit")),
                            el(
                              "button",
                              {
                                type: "button",
                                className: "icon-btn icon-btn-danger mutating-btn",
                                disabled: useCount > 0,
                                title: useCount > 0 ? `In use by: ${usedBy.slice(0, 4).join(", ")}` : "Delete",
                                onClick: () => {
                                  if (useCount > 0) {
                                    showToast(`1:1 NAT "${b.id}" is in use`, `Referenced by: ${usedBy.slice(0, 6).join(", ")}`, "warn");
                                    return;
                                  }
                                  openConfirmModal(`Delete 1:1 NAT "${b.id}"?`, `Mapping ${b.external_ip} <-> ${b.internal_ip} will be removed.`, "Delete", () => {
                                    mutateConfig((c) => { c.cluster_shared.nat.one_to_one.splice(i, 1); });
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
          el("div", { className: "card-head" }, el("div", { className: "card-title" }, "Routed NAT Pools"), el("button", { type: "button", className: "btn btn-xs btn-primary mutating-btn", onClick: () => openPool(null, null) }, "+ Add")),
          cfg.cluster_shared.routed_nat_pools.length === 0
            ? el("p", { className: "muted" }, "No pools defined.")
            : el(
                "div",
                { className: "table-wrap" },
                el(
                  "table",
                  { className: "data-table" },
                  el("thead", null, el("tr", null, el("th", null, "ID"), el("th", null, "Interface"), el("th", null, "CIDR"), el("th", null, "Refs"), el("th", null, "Actions"))),
                  el(
                    "tbody",
                    null,
                    ...cfg.cluster_shared.routed_nat_pools.map((p, i) => {
                      const usedBy = poolRefs.get(p.id) ?? [];
                      const useCount = usedBy.length;
                      return el(
                        "tr",
                        null,
                        el("td", { className: "mono" }, p.id),
                        el("td", { className: "mono" }, p.interface),
                        el("td", { className: "mono" }, p.cidr),
                        el("td", null, badge(`in_use: ${useCount}`, useCount > 0 ? "primary" : "neutral")),
                        el(
                          "td",
                          null,
                          el(
                            "div",
                            { className: "row-actions" },
                            el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit", onClick: () => openPool(p, i) }, svgIcon("edit")),
                            el(
                              "button",
                              {
                                type: "button",
                                className: "icon-btn icon-btn-danger mutating-btn",
                                disabled: useCount > 0,
                                title: useCount > 0 ? `In use by: ${usedBy.slice(0, 4).join(", ")}` : "Delete",
                                onClick: () => {
                                  if (useCount > 0) {
                                    showToast(`NAT pool "${p.id}" is in use`, `Referenced by: ${usedBy.slice(0, 6).join(", ")}`, "warn");
                                    return;
                                  }
                                  openConfirmModal(`Delete routed NAT pool "${p.id}"?`, `Pool ${p.cidr} on ${p.interface} will be removed.`, "Delete", () => {
                                    mutateConfig((c) => { c.cluster_shared.routed_nat_pools.splice(i, 1); });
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
  }
}

// ==================== ROUTING, MULTI-WAN, BIRD 2 & QOS VIEW ====================

function prOpenGatewayModal(existing: WanGatewayConfig | null, idx: number | null): void {
  const ifaces = appState.workingConfig.node_local.interfaces;
  const idIn = textInput(existing?.id ?? `gw_wan_${appState.workingConfig.cluster_shared.routing.gateways.length + 1}`);
  const ifSel = selectInput(ifaces.length ? ifaces.map((i) => ({ value: i.name, label: i.name })) : [{ value: "wan0", label: "wan0" }], existing?.interface ?? "wan0");
  const famSel = selectInput([{ value: "ipv4", label: "IPv4" }, { value: "ipv6", label: "IPv6" }], existing?.family ?? "ipv4");
  const nhIn = textInput(existing?.nexthop ?? "", "198.51.100.1 (empty = DHCP/PPPoE)");
  const tblIn = numberInput(existing?.table_id ?? 100 + appState.workingConfig.cluster_shared.routing.gateways.length, 100, 199);
  const markIn = numberInput(existing?.mark_id ?? 1 + appState.workingConfig.cluster_shared.routing.gateways.length, 1, 250);
  const targetsIn = textInput((existing?.health_check.targets ?? ["1.1.1.1", "8.8.8.8"]).join(", "), "1.1.1.1, 8.8.8.8");
  const methodSel = selectInput(
    [
      { value: "icmp_and_tcp", label: "ICMP + TCP" },
      { value: "icmp", label: "ICMP Echo" },
      { value: "tcp", label: "TCP Connect" },
      { value: "icmp_or_sip_options", label: "ICMP / SIP Options" },
    ],
    existing?.health_check.method ?? "icmp_and_tcp",
  );
  const intMsIn = numberInput(existing?.health_check.interval_ms ?? 1000, 200, 60000);
  const downIn = numberInput(existing?.health_check.down_threshold ?? 3, 1, 30);
  const upIn = numberInput(existing?.health_check.up_threshold ?? 5, 1, 30);
  const flDownSel = selectInput([{ value: "all", label: "All" }, { value: "udp", label: "UDP" }, { value: "none", label: "None" }], existing?.health_check.flush_states_on_down ?? "all");
  const flRecSel = selectInput([{ value: "none", label: "None" }, { value: "udp", label: "UDP" }, { value: "all", label: "All" }], existing?.health_check.flush_states_on_recover ?? "none");

  openDrawer({
    title: existing ? `WAN Gateway "${existing.id}"` : "New Multi-WAN Gateway",
    wide: true,
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Gateway ID *", idIn),
          fieldWrap("WAN Interface *", ifSel),
          fieldWrap("IP Family", famSel),
          fieldWrap("Nexthop IP (opt.)", nhIn),
          fieldWrap("Table ID (100..199) *", tblIn),
          fieldWrap("FW Mark ID (1..250) *", markIn),
          fieldWrap("Health-Check Targets (IP)", targetsIn),
          fieldWrap("Probe Method", methodSel),
          fieldWrap("Interval (ms)", intMsIn),
          fieldWrap("Down / Up Threshold", el("div", { className: "form-grid-2" }, downIn, upIn)),
          fieldWrap("Flush on Down", flDownSel),
          fieldWrap("Flush on Recover", flRecSel),
        ),
      );
    },
    onSubmit: () => {
      const id = idIn.value.trim();
      if (!id) {
        showModalError("Enter a WAN Gateway ID.");
        return false;
      }
      const tbl = parseIntOr(tblIn.value, -1);
      const mrk = parseIntOr(markIn.value, -1);
      if (tbl < 100 || tbl > 199 || mrk < 1 || mrk > 250) {
        showModalError("Table ID must be in 100..199 and FW Mark ID must be in 1..250.");
        return false;
      }
      const next: WanGatewayConfig = {
        id,
        interface: ifSel.value,
        family: famSel.value as AddressFamily,
        nexthop: nhIn.value.trim() || null,
        table_id: tbl,
        mark_id: mrk,
        health_check: {
          targets: parseCsvList(targetsIn.value),
          method: methodSel.value as GatewayHealthMethod,
          interval_ms: parseIntOr(intMsIn.value, 1000),
          down_threshold: parseIntOr(downIn.value, 3),
          up_threshold: parseIntOr(upIn.value, 5),
          flush_states_on_down: flDownSel.value as FlushStatesMode,
          flush_states_on_recover: flRecSel.value as FlushStatesMode,
        },
      };
      mutateConfig((c) => {
        if (existing && idx !== null && existing.id !== id) {
          renameGatewayAcrossConfig(c, existing.id, id);
        }
        if (idx !== null) c.cluster_shared.routing.gateways[idx] = next;
        else c.cluster_shared.routing.gateways.push(next);
      });
      showToast(
        existing && existing.id !== id ? `WAN gateway renamed to "${id}" (group refs updated)` : `WAN gateway "${id}" saved`,
        "",
        "success",
      );
    },
  });
}

function prOpenGatewayGroupModal(existing: GatewayGroupConfig | null, idx: number | null): void {
  const gws = appState.workingConfig.cluster_shared.routing.gateways;
  const idIn = textInput(existing?.id ?? "wan_failover");
  const modeSel = selectInput([{ value: "failover", label: "Failover (tier-based)" }, { value: "load_balance", label: "Load Balance (weighted)" }], existing?.mode ?? "failover");
  const fbSel = selectInput([{ value: "auto", label: "Auto" }, { value: "manual", label: "Manual" }], existing?.failback ?? "auto");
  const stickySel = selectInput([{ value: "src_dst", label: "Src + Dst IP" }, { value: "five_tuple", label: "5-Tuple" }], existing?.sticky ?? "src_dst");
  const downSel = selectInput([{ value: "blackhole", label: "Blackhole (prevent leak)" }, { value: "main_fallback", label: "Main table fallback" }], existing?.on_all_down ?? "blackhole");
  const crossSw = toggleSwitch("Allow cross-zone failover", existing?.allow_cross_zone_failover ?? false);

  const initialMembers: GatewayGroupMemberConfig[] = existing?.members?.length
    ? existing.members
    : gws.map((g, i) => ({ gateway: g.id, tier: i + 1, weight: 50 }));

  const membersEditor = buildStructuredRowsEditor<GatewayGroupMemberConfig>({
    items: initialMembers,
    addLabel: "Add Member Gateway",
    emptyText: "No gateways assigned to this group yet.",
    makeDefault: () => ({ gateway: gws[0]?.id ?? "", tier: 1, weight: 50 }),
    renderRow: (item, _idx, notifyChange) => {
      const gwOpts = gws.length > 0
        ? gws.map((g) => ({ value: g.id, label: `${g.id} (${g.interface})` }))
        : [{ value: item.gateway, label: item.gateway || "— create WAN gateway first —" }];
      if (item.gateway && !gwOpts.some((o) => o.value === item.gateway)) {
        gwOpts.unshift({ value: item.gateway, label: item.gateway });
      }
      const gwSel = selectInput(gwOpts, item.gateway);
      gwSel.addEventListener("change", () => {
        item.gateway = gwSel.value;
        notifyChange();
      });
      const tierIn = numberInput(item.tier, 1, 16, "Tier");
      tierIn.addEventListener("input", () => {
        item.tier = Math.max(1, parseIntOr(tierIn.value, 1));
        notifyChange();
      });
      const weightIn = numberInput(item.weight, 1, 1000, "Weight");
      weightIn.addEventListener("input", () => {
        item.weight = Math.max(1, parseIntOr(weightIn.value, 50));
        notifyChange();
      });
      return el(
        "div",
        { className: "form-grid" },
        fieldWrap("Gateway *", gwSel),
        fieldWrap("Tier (1 = primary)", tierIn),
        fieldWrap("Weight", weightIn),
      );
    },
  });

  openDrawer({
    title: existing ? `Gateway Group "${existing.id}"` : "New Multi-WAN Gateway Group",
    wide: true,
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Group ID *", idIn),
          fieldWrap("Balancing Mode", modeSel),
          fieldWrap("Failback Policy", fbSel),
          fieldWrap("Sticky Mode", stickySel),
          fieldWrap("When All Gateways Down", downSel),
        ),
      );
      box.appendChild(fieldWrap("Member Gateways (Structured Tier / Weight)", membersEditor.root));
      box.appendChild(crossSw.root);
    },
    onSubmit: () => {
      const id = idIn.value.trim();
      if (!id) {
        showModalError("Enter a Gateway Group ID.");
        return false;
      }
      const members = membersEditor
        .getItems()
        .map((m) => ({
          gateway: m.gateway.trim(),
          tier: Math.max(1, m.tier),
          weight: Math.max(1, m.weight),
        }))
        .filter((m) => m.gateway.length > 0);
      if (members.length === 0) {
        showModalError("Add at least one member gateway.");
        return false;
      }
      const next: GatewayGroupConfig = {
        id,
        mode: modeSel.value as GatewayGroupMode,
        failback: fbSel.value as FailbackPolicy,
        sticky: stickySel.value as StickyMode,
        members,
        on_all_down: downSel.value as AllDownPolicy,
        allow_cross_zone_failover: crossSw.input.checked,
      };
      mutateConfig((c) => {
        if (existing && idx !== null && existing.id !== id) {
          renameGatewayGroupAcrossConfig(c, existing.id, id);
        }
        if (idx !== null) c.cluster_shared.routing.gateway_groups[idx] = next;
        else c.cluster_shared.routing.gateway_groups.push(next);
      });
      showToast(
        existing && existing.id !== id ? `Gateway group renamed to "${id}" (PBR refs updated)` : `Gateway group "${id}" saved`,
        "",
        "success",
      );
    },
  });
}

function prOpenPbrModal(existing: PbrRuleConfig | null, idx: number | null): void {
  const cfg = appState.workingConfig;
  const idIn = textInput(existing?.id ?? `pbr_${cfg.cluster_shared.routing.pbr_rules.length + 1}`);
  const famSel = selectInput([{ value: "ipv4", label: "IPv4" }, { value: "ipv6", label: "IPv6" }], existing?.family ?? "ipv4");
  const zoneSel = selectInput(cfg.cluster_shared.zones.map((z) => ({ value: z.name, label: z.name })), existing?.ingress_zone ?? "lan");
  const grpSel = selectInput(
    cfg.cluster_shared.routing.gateway_groups.map((g) => ({ value: g.id, label: g.id })),
    existing?.target_group ?? cfg.cluster_shared.routing.gateway_groups[0]?.id ?? "",
  );
  const srcIn = textInput(existing?.source_cidr ?? "", "10.0.10.0/24");
  const dstIn = textInput(existing?.destination_cidr ?? "", "optional");
  const protoSel = selectInput(
    [
      { value: "", label: "Any" },
      { value: "tcp", label: "TCP" },
      { value: "udp", label: "UDP" },
      { value: "sctp", label: "SCTP" },
      { value: "icmp", label: "ICMP" },
      { value: "icmpv6", label: "ICMPv6" },
      { value: "gre", label: "GRE" },
      { value: "esp", label: "ESP" },
      { value: "ah", label: "AH" },
    ],
    existing?.protocol ?? "",
  );
  const portsIn = textInput(formatPortRanges(existing?.destination_ports ?? []), "443, 5060");
  const qosIn = numberInput(existing?.qos_class_id, 1, 255, "QoS class (opt.)");
  const bypassSw = toggleSwitch("Exclude local subnets (bypass_local_routes)", existing?.bypass_local_routes ?? true);
  const enabledSw = toggleSwitch("PBR rule enabled", existing?.enabled ?? true);

  const pbrBasic = el(
    "div",
    { className: "form-stack" },
    el(
      "div",
      { className: "form-grid" },
      fieldWrap("PBR Rule ID *", idIn),
      fieldWrap("IP Family", famSel),
      fieldWrap("Ingress Zone *", zoneSel),
      fieldWrap("Target Gateway Group *", grpSel),
      fieldWrap("Source CIDR", srcIn),
      fieldWrap("Destination CIDR", dstIn),
    ),
    enabledSw.root,
  );
  const pbrAdvanced = el(
    "div",
    { className: "form-stack" },
    el(
      "div",
      { className: "form-grid" },
      fieldWrap("Protocol", protoSel),
      fieldWrap("Destination Ports", portsIn),
      fieldWrap("QoS Class ID (1..255)", qosIn),
    ),
    bypassSw.root,
  );

  openDrawer({
    title: existing ? `PBR Rule "${existing.id}"` : "New Policy-Based Routing Rule",
    wide: true,
    sections: {
      basic: pbrBasic,
      advanced: pbrAdvanced,
      basicLabel: "Basic (Zone, CIDR & Gateway Group)",
      advancedLabel: "Advanced (L4 Match, QoS & Bypass)",
    },
    onSubmit: () => {
      if (!idIn.value.trim()) {
        showModalError("Enter a PBR Rule ID.");
        return false;
      }
      if (!zoneSel.value) {
        showModalError("Select an Ingress Zone.");
        return false;
      }
      if (!grpSel.value) {
        showModalError("Create and select a Target Gateway Group first.");
        return false;
      }
      const portRes = parsePortRangesStrict(portsIn.value);
      if (!portRes.ok) {
        showModalError(`Destination ports: ${portRes.error}`);
        return false;
      }
      const isPortProto = protoSel.value === "tcp" || protoSel.value === "udp" || protoSel.value === "sctp";
      if (portRes.ranges.length > 0 && !isPortProto) {
        showModalError("Destination ports require protocol TCP, UDP, or SCTP.");
        return false;
      }
      const next: PbrRuleConfig = {
        id: idIn.value.trim(),
        enabled: enabledSw.input.checked,
        family: famSel.value as AddressFamily,
        ingress_zone: zoneSel.value,
        source_cidr: srcIn.value.trim() || null,
        destination_cidr: dstIn.value.trim() || null,
        protocol: (protoSel.value || null) as L4Proto | null,
        destination_ports: isPortProto ? portRes.ranges : [],
        bypass_local_routes: bypassSw.input.checked,
        target_group: grpSel.value,
        qos_class_id: qosIn.value.trim() ? parseIntOr(qosIn.value, 1) : null,
      };
      mutateConfig((c) => {
        if (idx !== null) c.cluster_shared.routing.pbr_rules[idx] = next;
        else c.cluster_shared.routing.pbr_rules.push(next);
      });
    },
  });
}

function prOpenBgpNeighborModal(existing: BgpNeighborConfig | null, idx: number | null): void {
  const ifaces = appState.workingConfig.node_local.interfaces;
  const idIn = textInput(existing?.id ?? "isp_bgp_1");
  const peerIn = textInput(existing?.peer_ip ?? "", "198.51.100.1");
  const asnIn = numberInput(existing?.remote_as ?? 65001, 1, 4294967295);
  const ifSel = selectInput(ifaces.length ? ifaces.map((i) => ({ value: i.name, label: i.name })) : [{ value: "wan0", label: "wan0" }], existing?.interface ?? "wan0");
  const roleSel = selectInput(
    [
      { value: "", label: "— no RFC 9234 Role —" },
      { value: "provider", label: "Provider" },
      { value: "customer", label: "Customer" },
      { value: "peer", label: "Peer" },
    ],
    existing?.bgp_role ?? "provider",
  );
  const gtsmIn = numberInput(existing?.gtsm_hops ?? 1, 0, 255);
  const authModeSel = selectInput([{ value: "", label: "No authentication" }, { value: "tcp_ao", label: "TCP-AO (RFC 5925)" }, { value: "tcp_md5_legacy", label: "TCP-MD5 Legacy" }], existing?.auth?.mode ?? "");
  const authKeyIn = textInput(existing?.auth?.key_ref ?? "", "secret:bgp-isp1-key");
  const bfdIn = textInput(existing?.bfd_profile ?? "", "BFD profile name (opt.)");
  const maxPrefIn = numberInput(existing?.max_prefix?.limit ?? 1000, 1, 2000000);
  const maxPrefWarnIn = numberInput(existing?.max_prefix?.warning_percent ?? 80, 1, 100);
  const maxPrefActSel = selectInput([{ value: "disable", label: "Disable" }, { value: "restart", label: "Restart" }, { value: "warn_only", label: "Warn Only" }], existing?.max_prefix?.action ?? "disable");
  const impIn = textInput(existing?.import_policy ?? "", "pl_isp_in (RFC 8212)");
  const expIn = textInput(existing?.export_policy ?? "", "pl_corp_out (RFC 8212)");
  const rtbhCommIn = textInput(existing?.rtbh_community ?? "", "65001:666 (RTBH community, opt.)");
  const descIn = textInput(existing?.description ?? "", "Upstream ISP #1");
  const enabledSw = toggleSwitch("BGP neighbor enabled", existing?.enabled ?? true);
  const fsTxSw = toggleSwitch("FlowSpec TX (announce DDoS mitigation rules)", existing?.flowspec_tx ?? false);
  const fsRxSw = toggleSwitch("FlowSpec RX (accept under Policy Guard, P2)", existing?.flowspec_rx ?? false);

  const bgpBasic = el(
    "div",
    { className: "form-stack" },
    el(
      "div",
      { className: "form-grid" },
      fieldWrap("Neighbor ID *", idIn),
      fieldWrap("Peer IP *", peerIn),
      fieldWrap("Remote AS *", asnIn),
      fieldWrap("Interface *", ifSel),
      fieldWrap("RFC 9234 BGP Role", roleSel),
      fieldWrap("Import Policy (Prefix List)", impIn),
      fieldWrap("Export Policy (Prefix List)", expIn),
      fieldWrap("Description", descIn),
    ),
    enabledSw.root,
  );
  const bgpAdvanced = el(
    "div",
    { className: "form-stack" },
    el(
      "div",
      { className: "form-grid" },
      fieldWrap("GTSM TTL Hops", gtsmIn),
      fieldWrap("TCP-AO/MD5 Authentication", authModeSel),
      fieldWrap("Key Reference (key_ref)", authKeyIn),
      fieldWrap("BFD Profile", bfdIn),
      fieldWrap("Max-Prefix Limit", maxPrefIn),
      fieldWrap("Max-Prefix Warning (%)", maxPrefWarnIn),
      fieldWrap("On Max-Prefix Exceeded", maxPrefActSel),
      fieldWrap("RTBH Community (opt.)", rtbhCommIn),
    ),
    el("div", { className: "form-grid-2" }, fsTxSw.root, fsRxSw.root),
  );

  openDrawer({
    title: existing ? `BGP Neighbor "${existing.id}"` : "New BGP Neighbor (BIRD 2)",
    wide: true,
    sections: {
      basic: bgpBasic,
      advanced: bgpAdvanced,
      basicLabel: "Basic (Peer, AS & RFC 8212 Policies)",
      advancedLabel: "Advanced (TCP-AO, BFD, Max-Prefix & FlowSpec)",
    },
    onSubmit: () => {
      if (!idIn.value.trim() || !peerIn.value.trim()) {
        showModalError("Enter both Neighbor ID and Peer IP address.");
        return false;
      }
      if (authModeSel.value && !authKeyIn.value.trim()) {
        showModalError("Enter a Key Reference when TCP-AO / TCP-MD5 authentication is selected.");
        return false;
      }
      const next: BgpNeighborConfig = {
        id: idIn.value.trim(),
        enabled: enabledSw.input.checked,
        peer_ip: peerIn.value.trim(),
        remote_as: parseIntOr(asnIn.value, 65001),
        interface: ifSel.value,
        bgp_role: (roleSel.value || null) as BgpRole | null,
        gtsm_hops: parseIntOr(gtsmIn.value, 1),
        auth: authModeSel.value && authKeyIn.value.trim() ? { mode: authModeSel.value as BgpAuthMode, key_ref: authKeyIn.value.trim() } : null,
        bfd_profile: bfdIn.value.trim() || null,
        max_prefix: maxPrefIn.value.trim()
          ? {
              limit: parseIntOr(maxPrefIn.value, 1000),
              warning_percent: Math.max(1, Math.min(100, parseIntOr(maxPrefWarnIn.value, 80))),
              action: maxPrefActSel.value as MaxPrefixAction,
            }
          : null,
        import_policy: impIn.value.trim() || null,
        export_policy: expIn.value.trim() || null,
        rtbh_community: rtbhCommIn.value.trim() || null,
        flowspec_tx: fsTxSw.input.checked,
        flowspec_rx: fsRxSw.input.checked,
        description: descIn.value.trim() || null,
      };
      mutateConfig((c) => {
        if (!c.cluster_shared.dynamic_routing) return;
        if (idx !== null) c.cluster_shared.dynamic_routing.bgp.neighbors[idx] = next;
        else c.cluster_shared.dynamic_routing.bgp.neighbors.push(next);
      });
    },
  });
}

function prOpenQosModal(existing: QosInterfaceConfig | null, idx: number | null): void {
  const ifaces = appState.workingConfig.node_local.interfaces;
  const ifSel = selectInput(ifaces.length ? ifaces.map((i) => ({ value: i.name, label: i.name })) : [{ value: "wan0", label: "wan0" }], existing?.interface ?? "wan0");
  const profSel = selectInput(
    [
      { value: "fair_aqm", label: "Fair-AQM (sch_cake + IFB)" },
      { value: "sla_hierarchical", label: "SLA Hierarchical (HTB + fq_codel)" },
      { value: "high_speed_edt", label: "High-Speed eBPF EDT (10G+ sch_fq, P2)" },
    ],
    existing?.profile ?? "fair_aqm",
  );
  const egIn = numberInput(existing?.egress_kbps ?? 500000, 64, 100000000);
  const ingIn = numberInput(existing?.ingress_kbps, 64, 100000000, "opt. (IFB / BPF policer)");
  const ovhIn = numberInput(existing?.overhead_bytes ?? 18, 0, 128);
  const vrfZoneIn = numberInput(existing?.vrf_ct_zone ?? 0, 0, 4095);

  const slaEditor = buildStructuredRowsEditor<QosSlaClassConfig>({
    items: existing?.sla_classes ?? [],
    addLabel: "Add HTB SLA Class",
    emptyText: "No HTB SLA classes (optional for Fair-AQM / EDT).",
    makeDefault: () => ({ class_id: 1, name: "voip", cir_kbps: 50000, pir_kbps: 100000 }),
    renderRow: (item, _idx, notifyChange) => {
      const cidIn = numberInput(item.class_id, 1, 255, "ID");
      cidIn.addEventListener("input", () => {
        item.class_id = Math.max(1, Math.min(255, parseIntOr(cidIn.value, 1)));
        notifyChange();
      });
      const nameIn = textInput(item.name, "voip / corp");
      nameIn.addEventListener("input", () => {
        item.name = nameIn.value.trim();
        notifyChange();
      });
      const cirIn = numberInput(item.cir_kbps, 64, 100000000, "CIR kbps");
      cirIn.addEventListener("input", () => {
        item.cir_kbps = Math.max(64, parseIntOr(cirIn.value, 10000));
        notifyChange();
      });
      const pirIn = numberInput(item.pir_kbps, 64, 100000000, "PIR kbps");
      pirIn.addEventListener("input", () => {
        item.pir_kbps = Math.max(64, parseIntOr(pirIn.value, 50000));
        notifyChange();
      });
      return el(
        "div",
        { className: "form-grid" },
        fieldWrap("Class ID", cidIn),
        fieldWrap("Class Name", nameIn),
        fieldWrap("CIR (kbps)", cirIn),
        fieldWrap("PIR (kbps)", pirIn),
      );
    },
  });

  openDrawer({
    title: existing ? `QoS on ${existing.interface}` : "New Interface QoS Profile",
    wide: true,
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Interface *", ifSel),
          fieldWrap("QoS Profile *", profSel),
          fieldWrap("Egress Bandwidth (kbps) *", egIn),
          fieldWrap("Ingress Bandwidth (kbps, opt.)", ingIn),
          fieldWrap("Overhead (bytes, 18/44)", ovhIn),
          fieldWrap("VRF Conntrack Zone (0 = main)", vrfZoneIn),
        ),
      );
      box.appendChild(fieldWrap("HTB SLA Classes (Structured)", slaEditor.root));
    },
    onSubmit: () => {
      if (!ifSel.value) {
        showModalError("Select a target interface for QoS shaping.");
        return false;
      }
      const egKbps = parseIntOr(egIn.value, -1);
      if (egKbps < 64) {
        showModalError("Egress bandwidth must be at least 64 kbps.");
        return false;
      }
      const sla_classes = slaEditor
        .getItems()
        .map((x) => ({
          class_id: Math.max(1, x.class_id),
          name: x.name.trim(),
          cir_kbps: Math.max(64, x.cir_kbps),
          pir_kbps: Math.max(x.cir_kbps, x.pir_kbps),
        }))
        .filter((x) => x.name.length > 0);
      const next: QosInterfaceConfig = {
        interface: ifSel.value,
        profile: profSel.value as QosProfileKind,
        egress_kbps: egKbps,
        ingress_kbps: ingIn.value.trim() ? parseIntOr(ingIn.value, 64) : null,
        overhead_bytes: parseIntOr(ovhIn.value, 0),
        vrf_ct_zone: Math.max(0, Math.min(4095, parseIntOr(vrfZoneIn.value, 0))),
        sla_classes,
      };
      mutateConfig((c) => {
        if (idx !== null) c.cluster_shared.qos.interfaces[idx] = next;
        else c.cluster_shared.qos.interfaces.push(next);
      });
    },
  });
}

function prOpenOspfAreaModal(existing: OspfAreaConfig | null, idx: number | null): void {
  const cfg = appState.workingConfig;
  const dr = cfg.cluster_shared.dynamic_routing;
  if (!dr) return;
  const areaIn = textInput(existing?.id ?? "0.0.0.0", "0.0.0.0");
  const rows: OspfInterfaceConfig[] = existing
    ? (JSON.parse(JSON.stringify(existing.interfaces)) as OspfInterfaceConfig[])
    : [
        {
          name: cfg.node_local.interfaces[0]?.name ?? "lan0",
          point_to_point: true,
          passive: false,
          auth_key_ref: null,
          bfd_profile: null,
          mtu_strict_match: true,
        },
      ];
  const ifNames = cfg.node_local.interfaces.map((i) => i.name);
  const bfdNames = dr.bfd_profiles.map((b) => b.name);
  const listHost = el("div", { className: "form-stack" });

  const renderRows = () => {
    clearEl(listHost);
    if (rows.length === 0) {
      listHost.appendChild(el("p", { className: "muted" }, "No interfaces in this OSPF area yet."));
    }
    rows.forEach((row, rIdx) => {
      const nameIn = textInput(row.name, ifNames[0] ?? "lan0");
      nameIn.addEventListener("input", () => { row.name = nameIn.value.trim(); });
      const authIn = textInput(row.auth_key_ref ?? "", "secret:ospf-key (opt.)");
      authIn.addEventListener("input", () => { row.auth_key_ref = authIn.value.trim() || null; });
      const bfdSel = selectInput(
        [{ value: "", label: "— no BFD —" }, ...bfdNames.map((b) => ({ value: b, label: b })), ...(row.bfd_profile && !bfdNames.includes(row.bfd_profile) ? [{ value: row.bfd_profile, label: row.bfd_profile }] : [])],
        row.bfd_profile ?? "",
      );
      bfdSel.addEventListener("change", () => { row.bfd_profile = bfdSel.value || null; });
      const passSw = toggleSwitch("Passive", row.passive, (v) => { row.passive = v; }, undefined, { localOnly: true });
      const p2pSw = toggleSwitch("Point-to-Point", row.point_to_point, (v) => { row.point_to_point = v; }, undefined, { localOnly: true });
      const mtuSw = toggleSwitch("Strict MTU Match", row.mtu_strict_match, (v) => { row.mtu_strict_match = v; }, undefined, { localOnly: true });
      listHost.appendChild(
        el(
          "div",
          { className: "card form-stack" },
          el(
            "div",
            { className: "card-head" },
            el("strong", null, `OSPF Interface #${rIdx + 1}`),
            el(
              "button",
              {
                type: "button",
                className: "icon-btn icon-btn-danger",
                title: "Remove interface",
                onClick: () => {
                  rows.splice(rIdx, 1);
                  renderRows();
                },
              },
              svgIcon("trash"),
            ),
          ),
          el("div", { className: "form-grid" }, fieldWrap("Interface Name *", nameIn), fieldWrap("Auth Key Ref (opt.)", authIn), fieldWrap("BFD Profile", bfdSel)),
          el("div", { className: "form-grid" }, passSw.root, p2pSw.root, mtuSw.root),
        ),
      );
    });
  };
  renderRows();

  openDrawer({
    title: existing ? `Edit OSPF Area ${existing.id}` : "Add OSPF Area",
    wide: true,
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "form-stack" },
          fieldWrap("OSPF Area ID *", areaIn, "Dotted quad (e.g. 0.0.0.0) or area integer."),
          el(
            "div",
            { className: "sub-section-head" },
            el("span", null, "Area Interfaces"),
            el(
              "button",
              {
                type: "button",
                className: "btn btn-xs btn-secondary",
                onClick: () => {
                  rows.push({
                    name: ifNames[rows.length % Math.max(1, ifNames.length)] ?? "",
                    point_to_point: true,
                    passive: false,
                    auth_key_ref: null,
                    bfd_profile: null,
                    mtu_strict_match: true,
                  });
                  renderRows();
                },
              },
              "+ Add Interface",
            ),
          ),
          listHost,
        ),
      );
    },
    onSubmit: () => {
      const areaId = areaIn.value.trim();
      if (!areaId) {
        showModalError("Enter an OSPF Area ID (e.g. 0.0.0.0).");
        return false;
      }
      const cleanIfs = rows.filter((r) => r.name.trim().length > 0).map((r) => ({ ...r, name: r.name.trim() }));
      const next: OspfAreaConfig = { id: areaId, interfaces: cleanIfs };
      mutateConfig((c) => {
        if (!c.cluster_shared.dynamic_routing) return;
        if (idx !== null) c.cluster_shared.dynamic_routing.ospf.areas[idx] = next;
        else c.cluster_shared.dynamic_routing.ospf.areas.push(next);
      });
      showToast(`OSPF area "${areaId}" saved`, "", "success");
    },
  });
}

function prOpenBfdProfileModal(existing: BfdProfileConfig | null, idx: number | null): void {
  const nIn = textInput(existing?.name ?? "bfd_fast");
  const txIn = numberInput(existing?.min_tx_ms ?? 100, 50, 5000);
  const rxIn = numberInput(existing?.min_rx_ms ?? 100, 50, 5000);
  const multIn = numberInput(existing?.detect_multiplier ?? 3, 2, 20);
  const gtsmSw = toggleSwitch("Enforce GTSM TTL=255 (RFC 5881 single-hop security)", existing?.gtsm_ttl_255 ?? true);

  openDrawer({
    title: existing ? `Edit BFD Profile "${existing.name}"` : "New BFD Profile",
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "form-grid-2" },
          fieldWrap("Profile Name *", nIn),
          fieldWrap("Min TX (ms)", txIn),
          fieldWrap("Min RX (ms)", rxIn),
          fieldWrap("Detect Multiplier", multIn),
        ),
      );
      box.appendChild(gtsmSw.root);
    },
    onSubmit: () => {
      const name = nIn.value.trim();
      if (!name) {
        showModalError("Enter a BFD profile name.");
        return false;
      }
      const dup = (appState.workingConfig.cluster_shared.dynamic_routing?.bfd_profiles ?? []).some(
        (b, i) => b.name === name && i !== idx,
      );
      if (dup) {
        showModalError(`BFD profile "${name}" already exists.`);
        return false;
      }
      const bfd: BfdProfileConfig = {
        name,
        min_tx_ms: parseIntOr(txIn.value, 100),
        min_rx_ms: parseIntOr(rxIn.value, 100),
        detect_multiplier: parseIntOr(multIn.value, 3),
        gtsm_ttl_255: gtsmSw.input.checked,
      };
      mutateConfig((c) => {
        if (!c.cluster_shared.dynamic_routing) return;
        if (existing && idx !== null && existing.name !== name) {
          renameBfdProfileAcrossConfig(c, existing.name, name);
        }
        if (idx !== null) c.cluster_shared.dynamic_routing.bfd_profiles[idx] = bfd;
        else c.cluster_shared.dynamic_routing.bfd_profiles.push(bfd);
      });
      showToast(`BFD profile "${name}" saved`, "", "success");
    },
  });
}

function prOpenRpkiValidatorModal(existing: RpkiValidatorConfig | null, idx: number | null): void {
  const addrIn = textInput(existing?.address ?? "10.250.0.20");
  const portIn = numberInput(existing?.port ?? 8282, 1, 65535);
  const vrfIn = textInput(existing?.vrf ?? "vrf-mgmt", "vrf-mgmt (mandatory when RPKI enabled)");
  openDrawer({
    title: existing ? `Edit RPKI-RTR Validator (${existing.address})` : "Add RPKI-RTR Validator",
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Validator IP *", addrIn),
          fieldWrap("Port *", portIn),
          fieldWrap("VRF *", vrfIn, "PolicyIr requires vrf-mgmt when RPKI is enabled."),
        ),
      );
    },
    onSubmit: () => {
      const address = addrIn.value.trim();
      const port = parseIntOr(portIn.value, -1);
      if (!address) {
        showModalError("Enter an RPKI-RTR validator IP address.");
        return false;
      }
      if (port < 1 || port > 65535) {
        showModalError("RPKI-RTR port must be between 1 and 65535.");
        return false;
      }
      const rv: RpkiValidatorConfig = { address, port, vrf: vrfIn.value.trim() || "vrf-mgmt" };
      mutateConfig((c) => {
        if (!c.cluster_shared.dynamic_routing) return;
        if (idx !== null) c.cluster_shared.dynamic_routing.rpki.validators[idx] = rv;
        else c.cluster_shared.dynamic_routing.rpki.validators.push(rv);
      });
      showToast(`RPKI validator ${address}:${port} saved`, "", "success");
    },
  });
}

function prOpenPrefixListModal(existing: PrefixListConfig | null, idx: number | null): void {
  const nameIn = textInput(existing?.name ?? "pl_isp_in");
  const famSel = selectInput([{ value: "ipv4", label: "IPv4" }, { value: "ipv6", label: "IPv6" }], existing?.family ?? "ipv4");
  const entries: PrefixListEntryConfig[] = existing
    ? (JSON.parse(JSON.stringify(existing.entries)) as PrefixListEntryConfig[])
    : [{ seq: 10, permit: true, cidr: "0.0.0.0/0", ge: null, le: null }];
  const listHost = el("div", { className: "form-stack" });

  const renderEntries = () => {
    clearEl(listHost);
    entries.forEach((entry, eIdx) => {
      const seqIn = numberInput(entry.seq, 1, 65535);
      seqIn.addEventListener("input", () => { entry.seq = parseIntOr(seqIn.value, (eIdx + 1) * 10); });
      const actSel = selectInput([{ value: "permit", label: "Permit" }, { value: "deny", label: "Deny" }], entry.permit ? "permit" : "deny");
      actSel.addEventListener("change", () => { entry.permit = actSel.value === "permit"; });
      const cidrIn = textInput(entry.cidr, famSel.value === "ipv6" ? "::/0" : "0.0.0.0/0");
      cidrIn.addEventListener("input", () => { entry.cidr = cidrIn.value.trim(); });
      const geIn = numberInput(entry.ge, 0, 128, "ge (opt.)");
      geIn.addEventListener("input", () => { entry.ge = geIn.value.trim() ? parseIntOr(geIn.value, 0) : null; });
      const leIn = numberInput(entry.le, 0, 128, "le (opt.)");
      leIn.addEventListener("input", () => { entry.le = leIn.value.trim() ? parseIntOr(leIn.value, 32) : null; });
      listHost.appendChild(
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Seq *", seqIn),
          fieldWrap("Action", actSel),
          fieldWrap("CIDR Prefix *", cidrIn),
          fieldWrap("Min Len (ge)", geIn),
          fieldWrap("Max Len (le)", leIn),
          el(
            "div",
            { className: "field-wrap" },
            el("span", { className: "field-label" }, "Remove"),
            el(
              "button",
              {
                type: "button",
                className: "icon-btn icon-btn-danger",
                title: "Remove entry",
                onClick: () => {
                  entries.splice(eIdx, 1);
                  renderEntries();
                },
              },
              svgIcon("trash"),
            ),
          ),
        ),
      );
    });
  };
  renderEntries();

  openDrawer({
    title: existing ? `Edit Prefix List "${existing.name}"` : "New Prefix List (BGP Import/Export)",
    wide: true,
    renderBody: (box) => {
      box.appendChild(el("div", { className: "form-grid-2" }, fieldWrap("List Name *", nameIn), fieldWrap("Address Family", famSel)));
      box.appendChild(
        el(
          "div",
          { className: "sub-section-head" },
          el("span", null, "Prefix Entries (evaluated by seq ascending)"),
          el(
            "button",
            {
              type: "button",
              className: "btn btn-xs btn-secondary",
              onClick: () => {
                const nextSeq = entries.reduce((m, e) => Math.max(m, e.seq), 0) + 10;
                entries.push({ seq: nextSeq, permit: true, cidr: "", ge: null, le: null });
                renderEntries();
              },
            },
            "+ Add Entry",
          ),
        ),
      );
      box.appendChild(listHost);
    },
    onSubmit: () => {
      const name = nameIn.value.trim();
      if (!name) {
        showModalError("Enter a Prefix List name.");
        return false;
      }
      const dup = (appState.workingConfig.cluster_shared.dynamic_routing?.prefix_lists ?? []).some(
        (pl, i) => pl.name === name && i !== idx,
      );
      if (dup) {
        showModalError(`Prefix List "${name}" already exists.`);
        return false;
      }
      const validEntries = entries.filter((e) => e.cidr.trim().length > 0).map((e) => ({ ...e, cidr: e.cidr.trim() }));
      if (validEntries.length === 0) {
        showModalError("Add at least one prefix entry with a valid CIDR.");
        return false;
      }
      const pl: PrefixListConfig = {
        name,
        family: famSel.value as AddressFamily,
        entries: validEntries.sort((a, b) => a.seq - b.seq),
      };
      mutateConfig((c) => {
        if (!c.cluster_shared.dynamic_routing) return;
        if (existing && idx !== null && existing.name !== name) {
          renamePrefixListAcrossConfig(c, existing.name, name);
        }
        if (idx !== null) c.cluster_shared.dynamic_routing.prefix_lists[idx] = pl;
        else c.cluster_shared.dynamic_routing.prefix_lists.push(pl);
      });
      showToast(`Prefix List "${name}" saved`, "", "success");
    },
  });
}

function prOpenFlowSpecModal(existing: FlowSpecRuleConfig | null, idx: number | null): void {
  const cfg = appState.workingConfig;
  const idIn = textInput(existing?.id ?? `fs_${cfg.cluster_shared.flowspec_rx_rules.length + 1}`);
  const famSel = selectInput([{ value: "ipv4", label: "IPv4" }, { value: "ipv6", label: "IPv6" }], existing?.family ?? "ipv4");
  const dstIn = textInput(existing?.dst_prefix ?? "198.51.100.88/32");
  const srcIn = textInput(existing?.src_prefix ?? "", "optional");
  const protoSel = selectInput(
    [
      { value: "", label: "Any protocol" },
      { value: "tcp", label: "TCP" },
      { value: "udp", label: "UDP" },
      { value: "sctp", label: "SCTP" },
      { value: "icmp", label: "ICMP" },
      { value: "icmpv6", label: "ICMPv6" },
      { value: "gre", label: "GRE" },
      { value: "esp", label: "ESP" },
      { value: "ah", label: "AH" },
    ],
    existing?.protocol ?? "",
  );
  const dstPortIn = numberInput(existing?.dst_port, 1, 65535, "optional (TCP/UDP/SCTP)");
  const isRate = existing && existing.action !== "drop";
  const actSel = selectInput([{ value: "drop", label: "DROP" }, { value: "rate", label: "Rate Limit (bps)" }], isRate ? "rate" : "drop");
  const bpsIn = numberInput(isRate && typeof existing.action === "object" ? existing.action.rate_limit_bps : 10000000, 1000, 10000000000);

  openDrawer({
    title: existing ? `Edit BGP FlowSpec RX Rule "${existing.id}"` : "Add BGP FlowSpec RX Rule",
    wide: true,
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("ID *", idIn),
          fieldWrap("Family", famSel),
          fieldWrap("Dst Prefix *", dstIn),
          fieldWrap("Src Prefix", srcIn),
          fieldWrap("Protocol (opt.)", protoSel),
          fieldWrap("Destination Port (opt.)", dstPortIn),
          fieldWrap("Action", actSel),
          fieldWrap("Rate Limit (bps)", bpsIn),
        ),
      );
    },
    onSubmit: () => {
      if (!idIn.value.trim() || !dstIn.value.trim()) {
        showModalError("Enter both FlowSpec Rule ID and Destination Prefix.");
        return false;
      }
      const dstPort = dstPortIn.value.trim() ? parseIntOr(dstPortIn.value, -1) : null;
      if (dstPort !== null && (dstPort < 1 || dstPort > 65535)) {
        showModalError("Destination port must be between 1 and 65535.");
        return false;
      }
      if (dstPort !== null && protoSel.value !== "tcp" && protoSel.value !== "udp" && protoSel.value !== "sctp") {
        showModalError("Destination port requires protocol TCP, UDP, or SCTP.");
        return false;
      }
      const rule: FlowSpecRuleConfig = {
        id: idIn.value.trim(),
        family: famSel.value as AddressFamily,
        src_prefix: srcIn.value.trim() || null,
        dst_prefix: dstIn.value.trim(),
        protocol: (protoSel.value || null) as L4Proto | null,
        dst_port: dstPort,
        action: actSel.value === "rate" ? { rate_limit_bps: parseIntOr(bpsIn.value, 10000000) } : "drop",
      };
      mutateConfig((c) => {
        if (idx !== null) c.cluster_shared.flowspec_rx_rules[idx] = rule;
        else c.cluster_shared.flowspec_rx_rules.push(rule);
      });
      showToast(`FlowSpec RX rule "${rule.id}" saved`, "", "success");
    },
  });
}

export function renderRoutingView(root: HTMLElement): void {
  clearEl(root);
  const cfg = appState.workingConfig;
  const dp = appState.runtime?.dataplane;
  const activeTab = appState.subTabs.routing || "multiwan";

  root.appendChild(
    el(
      "div",
      { className: "page-header" },
      el(
        "div",
        null,
        el("h2", { className: "page-title" }, "Multi-WAN Routing, BIRD 2, QoS & Mirroring"),
        el("p", { className: "page-sub" }, "7-level RPDB, Multi-WAN SLA probes, BGP/OSPF/BFD/RPKI (BIRD 2), FlowSpec RX, CAKE/HTB/eBPF EDT, and SPAN/RSPAN/ERSPAN"),
      ),
    ),
  );

  root.appendChild(
    subtabBar(
      [
        { id: "multiwan", label: "Multi-WAN & Groups", count: cfg.cluster_shared.routing.gateways.length },
        { id: "pbr", label: "PBR Rules", count: cfg.cluster_shared.routing.pbr_rules.length },
        { id: "bird2", label: "BIRD 2 (BGP / OSPF / FlowSpec)", count: (cfg.cluster_shared.dynamic_routing?.bgp.neighbors.length ?? 0) + cfg.cluster_shared.flowspec_rx_rules.length },
        { id: "qos_mirror", label: "QoS & Port Mirroring", count: cfg.cluster_shared.qos.interfaces.length + cfg.cluster_shared.mirroring.sessions.length },
      ],
      activeTab,
      (id) => setSubTab("routing", id),
    ),
  );

  if (activeTab === "multiwan") {
    const wanRuntimeSlot = el("div");
    const renderWanRuntime = () => {
      clearEl(wanRuntimeSlot);
      const liveGws = appState.runtime?.dataplane?.wan_gateways ?? [];
      const downMarks = appState.runtime?.dataplane?.down_wan_marks ?? [];
      const gwByMark = new Map<number, string>();
      for (const gw of cfg.cluster_shared.routing.gateways) {
        gwByMark.set(gw.mark_id, gw.id);
      }
      for (const gw of liveGws) {
        gwByMark.set(gw.mark_id, gw.id);
      }
      wanRuntimeSlot.appendChild(
        el(
          "section",
          { className: "card form-stack" },
          el(
            "div",
            { className: "card-head" },
            el("div", { className: "card-title" }, svgIcon("activity"), "Live Multi-WAN SLA Probe Status"),
            el(
              "div",
              { className: "inline-status-row" },
              badge(`Active probes: ${liveGws.length}`, "mono"),
              downMarks.length === 0
                ? badge("@down_wan_marks: clear", "success")
                : badge(`@down_wan_marks: ${downMarks.length} down`, "danger"),
            ),
          ),
          downMarks.length > 0
            ? el(
                "div",
                { className: "alert-row alert-row-danger" },
                el(
                  "div",
                  { className: "cell-stack" },
                  el("strong", null, "Kernel @down_wan_marks Failover Active"),
                  el(
                    "span",
                    { className: "cell-sub mono" },
                    `Down marks: ${downMarks.map((m) => `mark=${m}${gwByMark.has(m) ? ` (${gwByMark.get(m)})` : ""}`).join(", ")}`,
                  ),
                ),
                badge("FAILOVER", "danger"),
              )
            : null,
          liveGws.length === 0
            ? el("p", { className: "muted" }, "No active Multi-WAN probes in dataplane runtime.")
            : el(
                "div",
                { className: "table-wrap" },
                el(
                  "table",
                  { className: "data-table" },
                  el("thead", null, el("tr", null, el("th", null, "Gateway ID"), el("th", null, "Interface"), el("th", null, "Table / Mark"), el("th", null, "Status"), el("th", null, "RTT (µs)"), el("th", null, "Fails / OK"))),
                  el(
                    "tbody",
                    null,
                    ...liveGws.map((g) =>
                      el(
                        "tr",
                        null,
                        el("td", { className: "mono" }, g.id),
                        el("td", { className: "mono" }, g.interface),
                        el("td", { className: "mono" }, `${g.table_id} / ${g.mark_id}`),
                        el("td", null, badge(g.status, g.status.toLowerCase() === "up" ? "success" : "danger")),
                        el("td", { className: "mono" }, g.last_rtt_us !== null ? String(g.last_rtt_us) : "—"),
                        el("td", { className: "mono" }, `${g.consecutive_failures} / ${g.consecutive_successes}`),
                      ),
                    ),
                  ),
                ),
              ),
        ),
      );
    };
    renderWanRuntime();
    setWorkspaceLiveUpdater((topics) => {
      if (topics.has("runtime")) renderWanRuntime();
    });
    root.appendChild(wanRuntimeSlot);

    // Configured Gateways & Groups
    const gwRefs = computeGatewayReferences(cfg);
    const ggRefs = computeGatewayGroupReferences(cfg);
    root.appendChild(
      el(
        "section",
        { className: "card" },
        el("div", { className: "card-head" }, el("div", { className: "card-title" }, "Configured WAN Gateways"), el("button", { type: "button", className: "btn btn-sm btn-primary mutating-btn", onClick: () => prOpenGatewayModal(null, null) }, svgIcon("plus"), "Add WAN Gateway")),
        cfg.cluster_shared.routing.gateways.length === 0
          ? emptyState("No Multi-WAN gateways configured", "Add 2 or more WAN links for failover and load balancing.")
          : enhanceInteractiveTable(
              el(
                "div",
                { className: "table-wrap" },
                el(
                  "table",
                  { className: "data-table" },
                  el("thead", null, el("tr", null, el("th", null, "ID"), el("th", null, "Interface / Nexthop"), el("th", null, "Table / Mark"), el("th", null, "Health-Check"), el("th", null, "References"), el("th", null, "Actions"))),
                el(
                  "tbody",
                  null,
                  ...cfg.cluster_shared.routing.gateways.map((g, i) => {
                    const refs = gwRefs.get(g.id) ?? [];
                    return el(
                      "tr",
                      null,
                      el("td", { className: "mono" }, el("strong", null, g.id)),
                      el("td", { className: "mono" }, `${g.interface} → ${g.nexthop ?? "dynamic"}`),
                      el("td", { className: "mono" }, `tbl ${g.table_id} / mark ${g.mark_id}`),
                      el("td", { className: "mono" }, `${g.health_check.method} [${g.health_check.targets.join(", ")}] ${g.health_check.interval_ms}ms`),
                      el("td", { title: refs.length > 0 ? refs.join(", ") : "Not referenced" }, refs.length > 0 ? badge(`In use (${refs.length})`, "primary") : badge("Unused", "neutral")),
                      el(
                        "td",
                        null,
                        el(
                          "div",
                          { className: "row-actions" },
                          el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit gateway", onClick: () => prOpenGatewayModal(g, i) }, svgIcon("edit")),
                          el(
                            "button",
                            {
                              type: "button",
                              className: "icon-btn icon-btn-danger mutating-btn",
                              title: refs.length > 0 ? `In use by: ${refs.join(", ")}` : "Delete gateway",
                              onClick: () => {
                                if (refs.length > 0) {
                                  showToast(`Cannot delete gateway "${g.id}"`, `Referenced by: ${refs.join(", ")}`, "error");
                                  return;
                                }
                                openConfirmModal(
                                  `Delete WAN gateway "${g.id}"?`,
                                  `Gateway "${g.id}" (${g.interface}) will be removed from the candidate routing table.`,
                                  "Delete Gateway",
                                  () => {
                                    mutateConfig((c) => { c.cluster_shared.routing.gateways.splice(i, 1); });
                                    showToast(`Gateway "${g.id}" deleted`, "", "info");
                                  },
                                );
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
            { searchPlaceholder: "Filter WAN gateways…" },
          ),
      ),
    );

    root.appendChild(
      el(
        "section",
        { className: "card" },
        el("div", { className: "card-head" }, el("div", { className: "card-title" }, "Load-Balancing / Failover Groups"), el("button", { type: "button", className: "btn btn-sm btn-secondary mutating-btn", onClick: () => prOpenGatewayGroupModal(null, null) }, svgIcon("plus"), "Add Group")),
        cfg.cluster_shared.routing.gateway_groups.length === 0
          ? el("p", { className: "muted" }, "No gateway groups created.")
          : enhanceInteractiveTable(
              el(
                "div",
                { className: "table-wrap" },
                el(
                  "table",
                  { className: "data-table" },
                  el("thead", null, el("tr", null, el("th", null, "Group ID"), el("th", null, "Mode"), el("th", null, "Members"), el("th", null, "All Down"), el("th", null, "References"), el("th", null, "Actions"))),
                el(
                  "tbody",
                  null,
                  ...cfg.cluster_shared.routing.gateway_groups.map((gg, i) => {
                    const refs = ggRefs.get(gg.id) ?? [];
                    return el(
                      "tr",
                      null,
                      el("td", { className: "mono" }, el("strong", null, gg.id)),
                      el("td", null, badge(gg.mode, "primary")),
                      el("td", { className: "mono" }, gg.members.map((m) => `${m.gateway}(T${m.tier}/W${m.weight})`).join(", ")),
                      el("td", null, badge(gg.on_all_down, gg.on_all_down === "blackhole" ? "danger" : "warn")),
                      el("td", { title: refs.length > 0 ? refs.join(", ") : "Not referenced" }, refs.length > 0 ? badge(`In use (${refs.length})`, "primary") : badge("Unused", "neutral")),
                      el(
                        "td",
                        null,
                        el(
                          "div",
                          { className: "row-actions" },
                          el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit group", onClick: () => prOpenGatewayGroupModal(gg, i) }, svgIcon("edit")),
                          el(
                            "button",
                            {
                              type: "button",
                              className: "icon-btn icon-btn-danger mutating-btn",
                              title: refs.length > 0 ? `In use by: ${refs.join(", ")}` : "Delete group",
                              onClick: () => {
                                if (refs.length > 0) {
                                  showToast(`Cannot delete gateway group "${gg.id}"`, `Referenced by: ${refs.join(", ")}`, "error");
                                  return;
                                }
                                openConfirmModal(
                                  `Delete gateway group "${gg.id}"?`,
                                  `Load-balancing / failover group "${gg.id}" will be removed from the candidate configuration.`,
                                  "Delete Group",
                                  () => {
                                    mutateConfig((c) => { c.cluster_shared.routing.gateway_groups.splice(i, 1); });
                                    showToast(`Gateway group "${gg.id}" deleted`, "", "info");
                                  },
                                );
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
            { searchPlaceholder: "Filter gateway groups…" },
          ),
      ),
    );
  } else if (activeTab === "pbr") {
    setWorkspaceLiveUpdater((topics) => {
      if (topics.has("rule_counters")) renderRoutingView(root);
    });
    const pbrRules = cfg.cluster_shared.routing.pbr_rules;
    const pbrRefreshHitsBtn = el("button", { type: "button", className: "btn btn-sm btn-secondary" }, svgIcon("refresh"), "Refresh Hits");
    bindAsyncButton(pbrRefreshHitsBtn, prRefreshRuleCounters);
    root.appendChild(
      el(
        "section",
        { className: "card" },
        el(
          "div",
          { className: "card-head" },
          el("div", { className: "card-title" }, "Policy-Based Routing (PBR) Rules"),
          el(
            "div",
            { className: "row-actions" },
            pbrRefreshHitsBtn,
            el("button", { type: "button", className: "btn btn-sm btn-primary mutating-btn", onClick: () => prOpenPbrModal(null, null) }, svgIcon("plus"), "Add PBR"),
          ),
        ),
        pbrRules.length === 0
          ? emptyState("No PBR rules configured", "Steer selected subnets, zones, or ports to a specific Multi-WAN gateway group.")
          : enhanceInteractiveTable(
              el(
                "div",
                { className: "table-wrap" },
                el(
                  "table",
                  { className: "data-table" },
                  el("thead", null, el("tr", null, el("th", null, "#"), el("th", null, "Status"), el("th", null, "ID"), el("th", null, "Zone"), el("th", null, "Src → Dst"), el("th", null, "Gateway Group"), el("th", null, "QoS"), el("th", null, "Hits"), el("th", null, "Actions"))),
                  el(
                    "tbody",
                    null,
                    ...pbrRules.map((p, i) => {
                      const isOn = p.enabled !== false;
                      return el(
                        "tr",
                        { className: isOn ? undefined : "row-disabled" },
                        el("td", { className: "mono" }, `#${i + 1}`),
                        el(
                          "td",
                          null,
                          el(
                            "button",
                            {
                              type: "button",
                              className: isOn ? "btn btn-xs btn-secondary mutating-btn" : "btn btn-xs btn-ghost mutating-btn",
                              title: isOn ? "Disable PBR rule in PolicyIr" : "Enable PBR rule",
                              onClick: () =>
                                mutateConfig((c) => {
                                  const target = c.cluster_shared.routing.pbr_rules[i];
                                  if (target) target.enabled = !isOn;
                                }),
                            },
                            isOn ? "On" : "Off",
                          ),
                        ),
                        el("td", { className: "mono" }, el("strong", null, p.id)),
                        el("td", null, badge(p.ingress_zone, "success")),
                        el("td", { className: "mono" }, `${p.source_cidr ?? "any"} → ${p.destination_cidr ?? "any"}${p.protocol ? ` (${p.protocol}${p.destination_ports.length > 0 ? `:${formatPortRanges(p.destination_ports)}` : ""})` : ""}`),
                        el("td", null, badge(p.target_group, "primary")),
                        el("td", { className: "mono" }, p.qos_class_id !== null ? String(p.qos_class_id) : "—"),
                        prBuildHitCell("pbr", p.id),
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
                              className: "icon-btn mutating-btn",
                              title: "Move up",
                              disabled: i === 0,
                              onClick: () =>
                                mutateConfig((c) => {
                                  const arr = c.cluster_shared.routing.pbr_rules;
                                  if (i > 0) [arr[i - 1], arr[i]] = [arr[i], arr[i - 1]];
                                }),
                            },
                            svgIcon("up"),
                          ),
                          el(
                            "button",
                            {
                              type: "button",
                              className: "icon-btn mutating-btn",
                              title: "Move down",
                              disabled: i === pbrRules.length - 1,
                              onClick: () =>
                                mutateConfig((c) => {
                                  const arr = c.cluster_shared.routing.pbr_rules;
                                  if (i + 1 < arr.length) [arr[i], arr[i + 1]] = [arr[i + 1], arr[i]];
                                }),
                            },
                            svgIcon("down"),
                          ),
                          el(
                            "button",
                            {
                              type: "button",
                              className: "icon-btn mutating-btn",
                              title: "Clone PBR rule",
                              onClick: () => {
                                const copyId = makeUniqueCopyId(p.id, pbrRules.map((x) => x.id));
                                const clone = JSON.parse(JSON.stringify(p)) as PbrRuleConfig;
                                clone.id = copyId;
                                mutateConfig((c) => { c.cluster_shared.routing.pbr_rules.splice(i + 1, 0, clone); });
                                showToast(`PBR rule cloned as "${copyId}"`, "", "success");
                              },
                            },
                            svgIcon("copy"),
                          ),
                          el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit PBR rule", onClick: () => prOpenPbrModal(p, i) }, svgIcon("edit")),
                          el(
                            "button",
                            {
                              type: "button",
                              className: "icon-btn icon-btn-danger mutating-btn",
                              title: "Delete PBR rule",
                              onClick: () =>
                                openConfirmModal(
                                  `Delete PBR rule "${p.id}"?`,
                                  `Policy-based routing rule "${p.id}" will be removed from the candidate configuration.`,
                                  "Delete PBR Rule",
                                  () => {
                                    mutateConfig((c) => { c.cluster_shared.routing.pbr_rules.splice(i, 1); });
                                    showToast(`PBR rule "${p.id}" deleted`, "", "info");
                                  },
                                ),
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
            { searchPlaceholder: "Filter PBR rules…" },
          ),
      ),
    );
  } else if (activeTab === "bird2") {
    const dr = cfg.cluster_shared.dynamic_routing;
    const enableSw = toggleSwitch("Enable BIRD 2 dynamic routing (BGP / OSPF / BFD / RPKI)", dr !== null, (on) => {
      if (on && !cfg.cluster_shared.dynamic_routing) {
        mutateConfig((c) => {
          c.cluster_shared.dynamic_routing = {
            router_id: "10.0.10.1",
            ecmp_l4_hash: true,
            bfd_profiles: [],
            rpki: { enabled: false, rov_strict: true, stale_ttl_sec: 3600, validators: [] },
            prefix_lists: [],
            bgp: {
              enabled: true,
              local_as: 65000,
              ebgp_requires_policy: true,
              graceful_restart: true,
              graceful_shutdown_drain_sec: 15,
              ha_standby_mode: "degraded_announce",
              neighbors: [],
              rtbh_prefixes: [],
            },
            ospf: { enabled: false, stub_by_default: true, ha_standby_stub_router: true, areas: [] },
            allowed_tenant_vrfs: [],
          };
        });
      } else if (!on && dr !== null) {
        enableSw.input.checked = true;
        openConfirmModal(
          "Disable BIRD 2 Dynamic Routing?",
          "Disabling BIRD 2 will clear all BGP neighbors, OSPF areas, BFD profiles, RPKI validators, and Prefix Lists from the candidate configuration.",
          "Disable BIRD 2",
          () => {
            mutateConfig((c) => {
              c.cluster_shared.dynamic_routing = null;
            });
            showToast("BIRD 2 dynamic routing disabled in candidate", "", "info");
          },
        );
      }
    });

    const birdBadgeSlot = el("span");
    const birdProtoSlot = el("div");
    const renderBirdRuntime = () => {
      clearEl(birdBadgeSlot);
      clearEl(birdProtoSlot);
      const liveDp = appState.runtime?.dataplane;
      const lines = liveDp?.bird_protocols ?? [];
      birdBadgeSlot.appendChild(
        badge(
          liveDp?.bird_reachable ? `BIRD 2 Online (${lines.length} lines)` : "BIRD 2 stopped / offline",
          liveDp?.bird_reachable ? "success" : "neutral",
        ),
      );
      if (liveDp?.bird_reachable || lines.length > 0) {
        const parsedRows = lines
          .map((line) => line.trim())
          .filter((line) => line.length > 0 && !line.startsWith("BIRD ") && !line.startsWith("Name "))
          .map((line) => {
            const cols = line.split(/\s+/);
            const name = cols[0] ?? line;
            const proto = cols[1] ?? "";
            const table = cols[2] ?? "";
            const state = cols[3] ?? "";
            const info = cols.slice(4).join(" ");
            const lc = `${state} ${info}`.toLowerCase();
            const stateVar = lc.includes("established") || lc.includes("up") || lc.includes("running")
              ? "success"
              : lc.includes("start") || lc.includes("active") || lc.includes("connect")
                ? "warn"
                : lc.includes("down") || lc.includes("error")
                  ? "danger"
                  : "neutral";
            return { name, proto, table, state, info, stateVar: stateVar as "success" | "warn" | "danger" | "neutral", raw: line };
          });
        birdProtoSlot.appendChild(
          el(
            "div",
            { className: "form-stack" },
            parsedRows.length === 0
              ? el("p", { className: "muted" }, "BIRD 2 control socket reachable; no protocol sessions reported.")
              : el(
                  "div",
                  { className: "table-wrap" },
                  el(
                    "table",
                    { className: "data-table" },
                    el("thead", null, el("tr", null, el("th", null, "Protocol / Session"), el("th", null, "Type"), el("th", null, "Table"), el("th", null, "State"), el("th", null, "Details"))),
                    el(
                      "tbody",
                      null,
                      ...parsedRows.slice(0, 64).map((r) =>
                        el(
                          "tr",
                          null,
                          el("td", { className: "mono" }, el("strong", null, r.name)),
                          el("td", { className: "mono" }, r.proto || "—"),
                          el("td", { className: "mono" }, r.table || "—"),
                          el("td", null, r.state ? badge(r.state, r.stateVar) : badge("info", "neutral")),
                          el("td", { className: "mono cell-sub" }, r.info || r.raw),
                        ),
                      ),
                    ),
                  ),
                ),
          ),
        );
      }
    };
    renderBirdRuntime();
    setWorkspaceLiveUpdater((topics) => {
      if (topics.has("runtime")) renderBirdRuntime();
    });

    const birdCard = el(
      "section",
      { className: "card form-stack" },
      el(
        "div",
        { className: "card-head" },
        el("div", { className: "card-title" }, "BIRD 2 Daemon (Zero-Shell bird.ctl socket)"),
        birdBadgeSlot,
      ),
      birdProtoSlot,
      enableSw.root,
    );

    if (dr) {
      const ridIn = textInput(dr.router_id, "10.0.10.1");
      const localAsIn = numberInput(dr.bgp.local_as, 1, 4294967295);
      const standbySel = selectInput([{ value: "degraded_announce", label: "Degraded Announce (65535:0 + prepend)" }, { value: "none", label: "None" }], dr.bgp.ha_standby_mode);
      const rtbhIn = textInput(dr.bgp.rtbh_prefixes.join(", "), "203.0.113.55/32");
      const allowedVrfsIn = textInput(dr.allowed_tenant_vrfs.join(", "), "vrf-corp-a, vrf-corp-b");
      const bgpDrainIn = numberInput(dr.bgp.graceful_shutdown_drain_sec, 0, 3600);
      const rpkiStaleIn = numberInput(dr.rpki.stale_ttl_sec, 60, 86400);

      const ecmpSw = toggleSwitch("ECMP L4 Hash (fib_multipath_hash_policy=1)", dr.ecmp_l4_hash, (v) =>
        mutateConfig((c) => { if (c.cluster_shared.dynamic_routing) c.cluster_shared.dynamic_routing.ecmp_l4_hash = v; }, { renderWorkspace: false }),
      );
      const bgpEnSw = toggleSwitch("Enable BGP (RFC 8212 / 9234 OTC)", dr.bgp.enabled, (v) =>
        mutateConfig((c) => { if (c.cluster_shared.dynamic_routing) c.cluster_shared.dynamic_routing.bgp.enabled = v; }, { renderWorkspace: false }),
      );
      const ebgpPolicySw = toggleSwitch("Require explicit eBGP import/export policy (RFC 8212)", dr.bgp.ebgp_requires_policy, (v) =>
        mutateConfig((c) => { if (c.cluster_shared.dynamic_routing) c.cluster_shared.dynamic_routing.bgp.ebgp_requires_policy = v; }, { renderWorkspace: false }),
      );
      const bgpGrSw = toggleSwitch("BGP Graceful Restart (RFC 4724)", dr.bgp.graceful_restart, (v) =>
        mutateConfig((c) => { if (c.cluster_shared.dynamic_routing) c.cluster_shared.dynamic_routing.bgp.graceful_restart = v; }, { renderWorkspace: false }),
      );
      const ospfEnSw = toggleSwitch("Enable OSPF (stub by default)", dr.ospf.enabled, (v) =>
        mutateConfig((c) => { if (c.cluster_shared.dynamic_routing) c.cluster_shared.dynamic_routing.ospf.enabled = v; }, { renderWorkspace: false }),
      );
      const ospfStubSw = toggleSwitch("OSPF interfaces stub/passive by default", dr.ospf.stub_by_default, (v) =>
        mutateConfig((c) => { if (c.cluster_shared.dynamic_routing) c.cluster_shared.dynamic_routing.ospf.stub_by_default = v; }, { renderWorkspace: false }),
      );
      const ospfHaStubSw = toggleSwitch("OSPF HA standby max-metric stub router (RFC 6987)", dr.ospf.ha_standby_stub_router, (v) =>
        mutateConfig((c) => { if (c.cluster_shared.dynamic_routing) c.cluster_shared.dynamic_routing.ospf.ha_standby_stub_router = v; }, { renderWorkspace: false }),
      );
      const rpkiEnSw = toggleSwitch("Enable RPKI-RTR ROV (drop ROA_INVALID)", dr.rpki.enabled, (v) =>
        mutateConfig((c) => { if (c.cluster_shared.dynamic_routing) c.cluster_shared.dynamic_routing.rpki.enabled = v; }, { renderWorkspace: false }),
      );
      const rpkiStrictSw = toggleSwitch("Strict RPKI ROV (reject ROA_INVALID)", dr.rpki.rov_strict, (v) =>
        mutateConfig((c) => { if (c.cluster_shared.dynamic_routing) c.cluster_shared.dynamic_routing.rpki.rov_strict = v; }, { renderWorkspace: false }),
      );

      birdCard.appendChild(
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Router ID (IPv4) *", ridIn),
          fieldWrap("BGP Local AS *", localAsIn),
          fieldWrap("BGP HA Standby Mode", standbySel),
          fieldWrap("BGP Graceful Shutdown Drain (sec)", bgpDrainIn),
          fieldWrap("RTBH Blackhole Prefixes", rtbhIn),
          fieldWrap("Allowed Tenant VRFs (CSV)", allowedVrfsIn),
          fieldWrap("RPKI Stale Cache TTL (sec)", rpkiStaleIn),
        ),
      );
      birdCard.appendChild(
        el(
          "div",
          { className: "form-grid-2" },
          ecmpSw.root,
          bgpEnSw.root,
          ebgpPolicySw.root,
          bgpGrSw.root,
          ospfEnSw.root,
          ospfStubSw.root,
          ospfHaStubSw.root,
          rpkiEnSw.root,
          rpkiStrictSw.root,
        ),
      );
      birdCard.appendChild(
        el(
          "div",
          { className: "toolbar" },
          el(
            "button",
            {
              type: "button",
              className: "btn btn-sm btn-secondary mutating-btn",
              onClick: () => {
                mutateConfig((c) => {
                  const d = c.cluster_shared.dynamic_routing;
                  if (!d) return;
                  d.ecmp_l4_hash = ecmpSw.input.checked;
                  d.router_id = ridIn.value.trim();
                  d.allowed_tenant_vrfs = parseCsvList(allowedVrfsIn.value);
                  d.bgp.enabled = bgpEnSw.input.checked;
                  d.bgp.local_as = Number.parseInt(localAsIn.value, 10) || 65000;
                  d.bgp.ebgp_requires_policy = ebgpPolicySw.input.checked;
                  d.bgp.graceful_restart = bgpGrSw.input.checked;
                  d.bgp.graceful_shutdown_drain_sec = parseIntOr(bgpDrainIn.value, 15);
                  d.bgp.ha_standby_mode = standbySel.value as BgpHaStandbyMode;
                  d.bgp.rtbh_prefixes = parseCsvList(rtbhIn.value);
                  d.ospf.enabled = ospfEnSw.input.checked;
                  d.ospf.stub_by_default = ospfStubSw.input.checked;
                  d.ospf.ha_standby_stub_router = ospfHaStubSw.input.checked;
                  d.rpki.enabled = rpkiEnSw.input.checked;
                  d.rpki.rov_strict = rpkiStrictSw.input.checked;
                  d.rpki.stale_ttl_sec = parseIntOr(rpkiStaleIn.value, 3600);
                }, { renderWorkspace: false });
                showToast("BIRD 2 settings saved to candidate (unapplied)", "", "success");
              },
            },
            "Save BIRD 2 Settings",
          ),
          el("button", { type: "button", className: "btn btn-sm btn-primary mutating-btn", onClick: () => prOpenBgpNeighborModal(null, null) }, "+ BGP Neighbor"),
          el("button", { type: "button", className: "btn btn-sm btn-secondary mutating-btn", onClick: () => prOpenOspfAreaModal(null, null) }, "+ OSPF Area"),
          el("button", { type: "button", className: "btn btn-sm btn-secondary mutating-btn", onClick: () => prOpenBfdProfileModal(null, null) }, "+ BFD Profile"),
          el("button", { type: "button", className: "btn btn-sm btn-secondary mutating-btn", onClick: () => prOpenRpkiValidatorModal(null, null) }, "+ RPKI Validator"),
          el("button", { type: "button", className: "btn btn-sm btn-secondary mutating-btn", onClick: () => prOpenPrefixListModal(null, null) }, "+ Prefix List"),
        ),
      );

      // BGP Neighbors CRUD table
      birdCard.appendChild(
        el(
          "div",
          { className: "sub-section-head" },
          el("span", null, `BGP Neighbors (${dr.bgp.neighbors.length})`),
        ),
      );
      if (dr.bgp.neighbors.length === 0) {
        birdCard.appendChild(el("p", { className: "muted" }, "No BGP neighbors configured."));
      } else {
        birdCard.appendChild(
          el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", null, "Status"), el("th", null, "BGP Neighbor"), el("th", null, "Peer IP / AS"), el("th", null, "Interface / Role"), el("th", null, "Auth / BFD"), el("th", null, "Policy"), el("th", null, "Actions"))),
              el(
                "tbody",
                null,
                ...dr.bgp.neighbors.map((n, i) => {
                  const isOn = n.enabled !== false;
                  return el(
                    "tr",
                    { className: isOn ? undefined : "row-disabled" },
                    el(
                      "td",
                      null,
                      el(
                        "button",
                        {
                          type: "button",
                          className: isOn ? "btn btn-xs btn-secondary mutating-btn" : "btn btn-xs btn-ghost mutating-btn",
                          title: isOn ? "Disable BGP neighbor in BIRD 2" : "Enable BGP neighbor",
                          onClick: () =>
                            mutateConfig((c) => {
                              const target = c.cluster_shared.dynamic_routing?.bgp.neighbors[i];
                              if (target) target.enabled = !isOn;
                            }),
                        },
                        isOn ? "On" : "Off",
                      ),
                    ),
                    el("td", { className: "mono" }, el("strong", null, n.id)),
                    el("td", { className: "mono" }, `${n.peer_ip} (AS ${n.remote_as})`),
                    el("td", { className: "mono" }, `${n.interface} · ${n.bgp_role ?? "—"}`),
                    el("td", { className: "mono" }, `${n.auth?.mode ?? "none"} / ${n.bfd_profile ?? "—"}`),
                    el("td", { className: "mono" }, `in:${n.import_policy ?? "none"} out:${n.export_policy ?? "none"}`),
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
                            className: "icon-btn mutating-btn",
                            title: "Clone BGP neighbor",
                            onClick: () => {
                              const copyId = makeUniqueCopyId(n.id, dr.bgp.neighbors.map((x) => x.id));
                              const clone = JSON.parse(JSON.stringify(n)) as BgpNeighborConfig;
                              clone.id = copyId;
                              mutateConfig((c) => { c.cluster_shared.dynamic_routing?.bgp.neighbors.splice(i + 1, 0, clone); });
                              showToast(`BGP neighbor cloned as "${copyId}"`, "", "success");
                            },
                          },
                          svgIcon("copy"),
                        ),
                        el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit BGP neighbor", onClick: () => prOpenBgpNeighborModal(n, i) }, svgIcon("edit")),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "icon-btn icon-btn-danger mutating-btn",
                            title: "Delete BGP neighbor",
                            onClick: () =>
                              openConfirmModal(
                                `Delete BGP neighbor "${n.id}"?`,
                                `BGP peer "${n.id}" (${n.peer_ip}, AS ${n.remote_as}) will be removed from BIRD 2 candidate config.`,
                                "Delete Neighbor",
                                () => {
                                  mutateConfig((c) => { c.cluster_shared.dynamic_routing?.bgp.neighbors.splice(i, 1); });
                                  showToast(`BGP neighbor "${n.id}" deleted`, "", "info");
                                },
                              ),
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
      }

      // 1. OSPF Areas CRUD table
      birdCard.appendChild(
        el(
          "div",
          { className: "sub-section-head" },
          el("span", null, `OSPF Areas (${dr.ospf.areas.length})`),
        ),
      );
      if (dr.ospf.areas.length === 0) {
        birdCard.appendChild(el("p", { className: "muted" }, "No OSPF areas configured."));
      } else {
        birdCard.appendChild(
          el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", null, "Area ID"), el("th", null, "Interfaces"), el("th", null, "Actions"))),
              el(
                "tbody",
                null,
                ...dr.ospf.areas.map((area, i) =>
                  el(
                    "tr",
                    null,
                    el("td", { className: "mono" }, el("strong", null, area.id)),
                    el(
                      "td",
                      { className: "mono" },
                      area.interfaces.length === 0
                        ? "—"
                        : area.interfaces
                            .map((oi) => {
                              const flags = [
                                oi.passive ? "passive" : "",
                                oi.point_to_point ? "p2p" : "",
                                oi.bfd_profile ? `bfd:${oi.bfd_profile}` : "",
                                oi.auth_key_ref ? "auth" : "",
                              ].filter(Boolean);
                              return flags.length > 0 ? `${oi.name}(${flags.join(",")})` : oi.name;
                            })
                            .join(", "),
                    ),
                    el(
                      "td",
                      null,
                      el(
                        "div",
                        { className: "row-actions" },
                        el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit OSPF area", onClick: () => prOpenOspfAreaModal(area, i) }, svgIcon("edit")),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "icon-btn icon-btn-danger mutating-btn",
                            title: "Delete OSPF area",
                            onClick: () =>
                              openConfirmModal(
                                `Delete OSPF Area "${area.id}"?`,
                                `OSPF Area ${area.id} and its ${area.interfaces.length} interface binding(s) will be removed.`,
                                "Delete Area",
                                () => {
                                  mutateConfig((c) => { c.cluster_shared.dynamic_routing?.ospf.areas.splice(i, 1); });
                                  showToast(`OSPF area "${area.id}" deleted`, "", "info");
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
      }

      // 2. BFD Profiles CRUD table
      const bfdRefs = computeBfdProfileReferences(cfg);
      birdCard.appendChild(
        el(
          "div",
          { className: "sub-section-head" },
          el("span", null, `BFD Profiles (${dr.bfd_profiles.length})`),
        ),
      );
      if (dr.bfd_profiles.length === 0) {
        birdCard.appendChild(el("p", { className: "muted" }, "No BFD profiles configured."));
      } else {
        birdCard.appendChild(
          el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", null, "Profile"), el("th", null, "Min TX / RX (ms)"), el("th", null, "Multiplier / GTSM"), el("th", null, "References"), el("th", null, "Actions"))),
              el(
                "tbody",
                null,
                ...dr.bfd_profiles.map((b, i) => {
                  const refs = bfdRefs.get(b.name) ?? [];
                  return el(
                    "tr",
                    null,
                    el("td", { className: "mono" }, el("strong", null, b.name)),
                    el("td", { className: "mono" }, `${b.min_tx_ms} / ${b.min_rx_ms} ms`),
                    el("td", { className: "mono" }, `×${b.detect_multiplier} · ${b.gtsm_ttl_255 ? "GTSM TTL=255" : "No GTSM"}`),
                    el("td", { title: refs.length > 0 ? refs.join(", ") : "Not referenced" }, refs.length > 0 ? badge(`In use (${refs.length})`, "primary") : badge("Unused", "neutral")),
                    el(
                      "td",
                      null,
                      el(
                        "div",
                        { className: "row-actions" },
                        el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit BFD profile", onClick: () => prOpenBfdProfileModal(b, i) }, svgIcon("edit")),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "icon-btn icon-btn-danger mutating-btn",
                            title: refs.length > 0 ? `In use by: ${refs.join(", ")}` : "Delete BFD profile",
                            onClick: () => {
                              if (refs.length > 0) {
                                showToast(`Cannot delete BFD profile "${b.name}"`, `Referenced by: ${refs.join(", ")}`, "error");
                                return;
                              }
                              openConfirmModal(
                                `Delete BFD profile "${b.name}"?`,
                                `BFD profile "${b.name}" will be removed from BIRD 2 candidate config.`,
                                "Delete Profile",
                                () => {
                                  mutateConfig((c) => { c.cluster_shared.dynamic_routing?.bfd_profiles.splice(i, 1); });
                                  showToast(`BFD profile "${b.name}" deleted`, "", "info");
                                },
                              );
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
      }

      // 3. RPKI-RTR Validators CRUD table
      birdCard.appendChild(
        el(
          "div",
          { className: "sub-section-head" },
          el("span", null, `RPKI-RTR Validators (${dr.rpki.validators.length})`),
        ),
      );
      if (dr.rpki.validators.length === 0) {
        birdCard.appendChild(el("p", { className: "muted" }, "No RPKI-RTR validators configured."));
      } else {
        birdCard.appendChild(
          el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", null, "Validator"), el("th", null, "VRF"), el("th", null, "Actions"))),
              el(
                "tbody",
                null,
                ...dr.rpki.validators.map((v, i) =>
                  el(
                    "tr",
                    null,
                    el("td", { className: "mono" }, el("strong", null, `${v.address}:${v.port}`)),
                    el("td", null, badge(v.vrf, v.vrf === "vrf-mgmt" ? "success" : "warn")),
                    el(
                      "td",
                      null,
                      el(
                        "div",
                        { className: "row-actions" },
                        el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit RPKI validator", onClick: () => prOpenRpkiValidatorModal(v, i) }, svgIcon("edit")),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "icon-btn icon-btn-danger mutating-btn",
                            title: "Delete RPKI validator",
                            onClick: () =>
                              openConfirmModal(
                                `Delete RPKI validator ${v.address}:${v.port}?`,
                                "This RPKI-RTR validator endpoint will be removed from BIRD 2 ROV settings.",
                                "Delete Validator",
                                () => {
                                  mutateConfig((c) => { c.cluster_shared.dynamic_routing?.rpki.validators.splice(i, 1); });
                                  showToast(`RPKI validator ${v.address}:${v.port} deleted`, "", "info");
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
      }

      // 4. Prefix Lists CRUD table
      const plRefs = computePrefixListReferences(cfg);
      birdCard.appendChild(
        el(
          "div",
          { className: "sub-section-head" },
          el("span", null, `BGP Prefix Lists (${dr.prefix_lists.length})`),
        ),
      );
      if (dr.prefix_lists.length === 0) {
        birdCard.appendChild(el("p", { className: "muted" }, "No prefix lists configured."));
      } else {
        birdCard.appendChild(
          el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", null, "Name"), el("th", null, "Family"), el("th", null, "Entries"), el("th", null, "References"), el("th", null, "Actions"))),
              el(
                "tbody",
                null,
                ...dr.prefix_lists.map((pl, i) => {
                  const refs = plRefs.get(pl.name) ?? [];
                  return el(
                    "tr",
                    null,
                    el("td", { className: "mono" }, el("strong", null, pl.name)),
                    el("td", null, badge(pl.family.toUpperCase(), "mono")),
                    el(
                      "td",
                      { className: "mono" },
                      pl.entries
                        .map((e) => {
                          const bounds = [e.ge !== null ? `ge ${e.ge}` : "", e.le !== null ? `le ${e.le}` : ""].filter(Boolean).join(" ");
                          return `${e.seq}:${e.permit ? "permit" : "deny"} ${e.cidr}${bounds ? ` (${bounds})` : ""}`;
                        })
                        .join("; ") || "—",
                    ),
                    el("td", { title: refs.length > 0 ? refs.join(", ") : "Not referenced" }, refs.length > 0 ? badge(`In use (${refs.length})`, "primary") : badge("Unused", "neutral")),
                    el(
                      "td",
                      null,
                      el(
                        "div",
                        { className: "row-actions" },
                        el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit prefix list", onClick: () => prOpenPrefixListModal(pl, i) }, svgIcon("edit")),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "icon-btn icon-btn-danger mutating-btn",
                            title: refs.length > 0 ? `In use by: ${refs.join(", ")}` : "Delete prefix list",
                            onClick: () => {
                              if (refs.length > 0) {
                                showToast(`Cannot delete prefix list "${pl.name}"`, `Referenced by: ${refs.join(", ")}`, "error");
                                return;
                              }
                              openConfirmModal(
                                `Delete prefix list "${pl.name}"?`,
                                `Prefix list "${pl.name}" (${pl.entries.length} entries) will be removed.`,
                                "Delete Prefix List",
                                () => {
                                  mutateConfig((c) => { c.cluster_shared.dynamic_routing?.prefix_lists.splice(i, 1); });
                                  showToast(`Prefix list "${pl.name}" deleted`, "", "info");
                                },
                              );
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
      }
    }
    root.appendChild(birdCard);

    // P2 BGP FlowSpec RX Rules
    const fsCard = el(
      "section",
      { className: "card" },
      el(
        "div",
        { className: "card-head" },
        el("div", { className: "card-title" }, "BGP FlowSpec RX Rules (P2 Policy Guard)"),
        el(
          "button",
          {
            type: "button",
            className: "btn btn-sm btn-secondary mutating-btn",
            onClick: () => prOpenFlowSpecModal(null, null),
          },
          "+ FlowSpec Rule",
        ),
      ),
      cfg.cluster_shared.flowspec_rx_rules.length === 0
        ? el("p", { className: "muted" }, "No static FlowSpec RX rules defined.")
        : el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", null, "ID"), el("th", null, "Src → Dst"), el("th", null, "Protocol / Port"), el("th", null, "Action"), el("th", null, "Actions"))),
              el(
                "tbody",
                null,
                ...cfg.cluster_shared.flowspec_rx_rules.map((fs, i) =>
                  el(
                    "tr",
                    null,
                    el("td", { className: "mono" }, el("strong", null, fs.id)),
                    el("td", { className: "mono" }, `${fs.src_prefix ?? "any"} → ${fs.dst_prefix}`),
                    el("td", { className: "mono" }, `${fs.protocol ?? "any"}${fs.dst_port !== null ? `:${fs.dst_port}` : ""}`),
                    el("td", null, fs.action === "drop" ? badge("DROP", "danger") : badge(`LIMIT ${fs.action.rate_limit_bps} bps`, "warn")),
                    el(
                      "td",
                      null,
                      el(
                        "div",
                        { className: "row-actions" },
                        el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit FlowSpec rule", onClick: () => prOpenFlowSpecModal(fs, i) }, svgIcon("edit")),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "icon-btn icon-btn-danger mutating-btn",
                            title: "Delete FlowSpec rule",
                            onClick: () =>
                              openConfirmModal(
                                `Delete FlowSpec rule "${fs.id}"?`,
                                `Static BGP FlowSpec RX rule "${fs.id}" (${fs.dst_prefix}) will be removed.`,
                                "Delete Rule",
                                () => {
                                  mutateConfig((c) => { c.cluster_shared.flowspec_rx_rules.splice(i, 1); });
                                  showToast(`FlowSpec rule "${fs.id}" deleted`, "", "info");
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
    root.appendChild(fsCard);
  } else if (activeTab === "qos_mirror") {
    root.appendChild(
      el(
        "section",
        { className: "card" },
        el("div", { className: "card-head" }, el("div", { className: "card-title" }, "QoS Shaping (CAKE / HTB+fq_codel / eBPF EDT)"), el("button", { type: "button", className: "btn btn-sm btn-primary mutating-btn", onClick: () => prOpenQosModal(null, null) }, svgIcon("plus"), "Add QoS")),
        cfg.cluster_shared.qos.interfaces.length === 0
          ? emptyState("No QoS profiles configured", "Add CAKE Fair-AQM, HTB SLA, or high-speed eBPF EDT shaping to WAN/LAN interfaces.")
          : el(
              "div",
              { className: "table-wrap" },
              el(
                "table",
                { className: "data-table" },
                el("thead", null, el("tr", null, el("th", null, "Interface"), el("th", null, "Profile"), el("th", null, "Egress / Ingress"), el("th", null, "SLA Classes"), el("th", null, "Actions"))),
                el(
                  "tbody",
                  null,
                  ...cfg.cluster_shared.qos.interfaces.map((q, i) =>
                    el(
                      "tr",
                      null,
                      el(
                        "td",
                        { className: "mono" },
                        el("div", { className: "cell-stack" }, el("strong", null, q.interface), q.vrf_ct_zone > 0 ? badge(`ct_zone ${q.vrf_ct_zone}`, "mono") : null),
                      ),
                      el("td", null, badge(q.profile, q.profile === "high_speed_edt" ? "purple" : "primary")),
                      el("td", { className: "mono" }, `${q.egress_kbps} / ${q.ingress_kbps ?? "—"} kbps`),
                      el("td", { className: "mono" }, q.sla_classes.map((s) => `${s.name}(${s.cir_kbps}/${s.pir_kbps})`).join(", ") || "—"),
                      el(
                        "td",
                        null,
                        el(
                          "div",
                          { className: "row-actions" },
                          el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit QoS profile", onClick: () => prOpenQosModal(q, i) }, svgIcon("edit")),
                          el(
                            "button",
                            {
                              type: "button",
                              className: "icon-btn icon-btn-danger mutating-btn",
                              title: "Delete QoS profile",
                              onClick: () =>
                                openConfirmModal(
                                  `Delete QoS profile on "${q.interface}"?`,
                                  `Traffic shaping profile (${q.profile}) on interface "${q.interface}" will be removed.`,
                                  "Delete QoS",
                                  () => {
                                    mutateConfig((c) => { c.cluster_shared.qos.interfaces.splice(i, 1); });
                                    showToast(`QoS profile on "${q.interface}" deleted`, "", "info");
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
      ),
    );

    // Port Mirroring
    const openDest = (existing: MirrorDestinationConfig | null, idx: number | null) => {
      const idIn = textInput(existing?.id ?? `span_dest_${cfg.cluster_shared.mirroring.destinations.length + 1}`);
      const kindSel = selectInput(
        [
          { value: "mirror_port", label: "SPAN (Mirror Port TX-only)" },
          { value: "mirror_vlan", label: "RSPAN (Mirror VLAN)" },
          { value: "erspan", label: "ERSPAN (L3 GRE)" },
        ],
        existing?.kind ?? "mirror_port",
      );
      const ifIn = textInput(existing?.interface ?? "eth3", "Dedicated TX-only mirror NIC (no zone/IPs)");
      const parentIn = textInput(existing?.parent ?? cfg.node_local.interfaces[0]?.name ?? "eth0", "Parent trunk interface");
      const vlanIdIn = numberInput(existing?.vlan_id ?? 999, 1, 4094);
      const preserveInnerSw = toggleSwitch("Preserve inner 802.1Q VLAN tag", existing?.preserve_inner_vlan ?? true);
      const erspanVerSel = selectInput([{ value: "2", label: "ERSPAN v2" }, { value: "1", label: "ERSPAN v1" }], String(existing?.erspan?.version ?? 2));
      const erspanRemoteIn = textInput(existing?.erspan?.remote_ip ?? "", "10.251.0.10");
      const erspanEgressIn = textInput(existing?.erspan?.egress_interface ?? "vrf-telemetry", "Egress interface");
      const erspanSessIn = numberInput(existing?.erspan?.session_id ?? 1, 0, 1023);

      const spanBox = el("div", { className: "form-stack" }, fieldWrap("Dedicated Mirror Port Interface *", ifIn, "Must have no security zone, node IP addresses, or floating VIPs."));
      const rspanBox = el(
        "div",
        { className: "form-stack" },
        el("div", { className: "form-grid-2" }, fieldWrap("Parent Interface *", parentIn), fieldWrap("Mirror VLAN ID (1..4094) *", vlanIdIn)),
        preserveInnerSw.root,
      );
      const erspanBox = el(
        "div",
        { className: "form-grid-2" },
        fieldWrap("ERSPAN Version", erspanVerSel),
        fieldWrap("Remote Collector IP *", erspanRemoteIn),
        fieldWrap("Egress Interface *", erspanEgressIn),
        fieldWrap("ERSPAN Session ID (0..1023) *", erspanSessIn),
      );
      const syncKindVis = () => {
        const k = kindSel.value as MirrorDestinationKind;
        spanBox.classList.toggle("hidden", k !== "mirror_port");
        rspanBox.classList.toggle("hidden", k !== "mirror_vlan");
        erspanBox.classList.toggle("hidden", k !== "erspan");
      };
      kindSel.addEventListener("change", syncKindVis);
      syncKindVis();

      openDrawer({
        title: existing ? `Edit Mirror Destination "${existing.id}"` : "New Mirror Destination",
        wide: true,
        renderBody: (box) => {
          box.appendChild(
            el(
              "div",
              { className: "form-stack" },
              el("div", { className: "form-grid-2" }, fieldWrap("Destination ID *", idIn), fieldWrap("Destination Kind *", kindSel)),
              spanBox,
              rspanBox,
              erspanBox,
            ),
          );
        },
        onSubmit: () => {
          const id = idIn.value.trim();
          if (!id) {
            showModalError("Enter a Mirror Destination ID.");
            return false;
          }
          const dup = appState.workingConfig.cluster_shared.mirroring.destinations.some((d, i) => d.id === id && i !== idx);
          if (dup) {
            showModalError(`Mirror Destination "${id}" already exists.`);
            return false;
          }
          const kind = kindSel.value as MirrorDestinationKind;
          let dest: MirrorDestinationConfig;
          if (kind === "mirror_port") {
            const targetIf = ifIn.value.trim();
            if (!targetIf) {
              showModalError("Enter a dedicated mirror port interface.");
              return false;
            }
            const existingIf = appState.workingConfig.node_local.interfaces.find((i) => i.name === targetIf);
            if (existingIf && (existingIf.zone || existingIf.node_addresses.length > 0 || existingIf.floating_vips.length > 0)) {
              showModalError(`Interface "${targetIf}" has a zone or L3 addresses. SPAN mirror_port must be dedicated without zone, IP addresses, or VIPs.`);
              return false;
            }
            dest = {
              id,
              kind,
              interface: targetIf,
              parent: null,
              vlan_id: null,
              preserve_inner_vlan: true,
              erspan: null,
            };
          } else if (kind === "mirror_vlan") {
            const parent = parentIn.value.trim();
            const vid = parseIntOr(vlanIdIn.value, -1);
            if (!parent || vid < 1 || vid > 4094) {
              showModalError("RSPAN (mirror_vlan) requires a Parent Interface and a valid VLAN ID (1..4094).");
              return false;
            }
            dest = {
              id,
              kind,
              interface: null,
              parent,
              vlan_id: vid,
              preserve_inner_vlan: preserveInnerSw.input.checked,
              erspan: null,
            };
          } else {
            const remoteIp = erspanRemoteIn.value.trim();
            const egressIf = erspanEgressIn.value.trim();
            const sessId = parseIntOr(erspanSessIn.value, -1);
            if (!remoteIp || !egressIf || sessId < 0 || sessId > 1023) {
              showModalError("ERSPAN requires Remote Collector IP, Egress Interface, and Session ID (0..1023).");
              return false;
            }
            dest = {
              id,
              kind,
              interface: null,
              parent: null,
              vlan_id: null,
              preserve_inner_vlan: true,
              erspan: {
                version: parseIntOr(erspanVerSel.value, 2),
                remote_ip: remoteIp,
                egress_interface: egressIf,
                session_id: sessId,
              },
            };
          }
          mutateConfig((c) => {
            if (existing && idx !== null && existing.id !== id) {
              renameMirrorDestAcrossConfig(c, existing.id, id);
            }
            if (idx !== null) c.cluster_shared.mirroring.destinations[idx] = dest;
            else c.cluster_shared.mirroring.destinations.push(dest);
          });
          showToast(`Mirror destination "${id}" saved`, "", "success");
        },
      });
    };

    const openSess = (existing: MirrorSessionConfig | null, idx: number | null) => {
      if (cfg.cluster_shared.mirroring.destinations.length === 0) {
        showToast("No mirror destinations", "Create a Mirror Destination before adding a Mirroring Session.", "warn");
        return;
      }
      const idIn = textInput(existing?.id ?? `mirror_sess_${cfg.cluster_shared.mirroring.sessions.length + 1}`);
      const existingSrcStr = existing
        ? existing.sources.map((s) => `${s.interface}:${s.direction}`).join(", ")
        : "wan0:both";
      const srcIfIn = textInput(existingSrcStr, "wan0:both, lan0:ingress");
      const dirSel = selectInput([{ value: "both", label: "Both" }, { value: "ingress", label: "Ingress" }, { value: "egress", label: "Egress" }], existing?.sources[0]?.direction ?? "both");
      const destSel = selectInput(
        cfg.cluster_shared.mirroring.destinations.map((d) => ({ value: d.id, label: `${d.id} (${d.kind})` })),
        existing?.destination ?? cfg.cluster_shared.mirroring.destinations[0]?.id ?? "",
      );
      const rateIn = numberInput(existing?.rate_limit_mbps ?? 500, 10, 10000);
      const sampIn = numberInput(existing?.sampling_ratio ?? 1, 1, 10000);
      const ttlIn = numberInput(existing?.ttl_secs, 1, 86400, "unlimited (empty)");

      openDrawer({
        title: existing ? `Edit Mirroring Session "${existing.id}"` : "New Port Mirroring Session (TC clsact pref 200)",
        wide: true,
        renderBody: (box) => {
          box.appendChild(
            el(
              "div",
              { className: "form-grid" },
              fieldWrap("Session ID *", idIn),
              fieldWrap("Destination *", destSel),
              fieldWrap("Default Direction", dirSel, "Used when an interface omits :both/:ingress/:egress"),
              fieldWrap("Rate Limit (Mbps)", rateIn),
              fieldWrap("Sampling Ratio (1 = every pkt)", sampIn),
              fieldWrap("Session TTL (sec, opt.)", ttlIn),
            ),
          );
          box.appendChild(
            fieldWrap(
              "Sources (CSV: iface[:both|:ingress|:egress]) *",
              srcIfIn,
              "Example: wan0:both, lan0:ingress",
            ),
          );
        },
        onSubmit: () => {
          const id = idIn.value.trim();
          if (!id || !destSel.value) {
            showModalError("Enter Session ID and Target Destination.");
            return false;
          }
          const dup = appState.workingConfig.cluster_shared.mirroring.sessions.some((s, i) => s.id === id && i !== idx);
          if (dup) {
            showModalError(`Mirroring Session "${id}" already exists.`);
            return false;
          }
          const rawSources = parseCsvList(srcIfIn.value);
          const sources: MirrorSourceConfig[] = [];
          for (const token of rawSources) {
            const colon = token.lastIndexOf(":");
            let ifName = token;
            let dir = dirSel.value as MirrorDirection;
            if (colon > 0) {
              const suffix = token.slice(colon + 1).trim().toLowerCase();
              if (suffix === "both" || suffix === "ingress" || suffix === "egress") {
                ifName = token.slice(0, colon).trim();
                dir = suffix;
              }
            }
            if (ifName) sources.push({ interface: ifName, direction: dir });
          }
          if (sources.length === 0) {
            showModalError("Enter at least one source interface (e.g. wan0:both).");
            return false;
          }
          const sampling = parseIntOr(sampIn.value, 1);
          if (sampling < 1) {
            showModalError("Sampling ratio must be >= 1.");
            return false;
          }
          const ttlVal = ttlIn.value.trim() ? parseIntOr(ttlIn.value, -1) : null;
          if (ttlVal !== null && ttlVal < 1) {
            showModalError("Session TTL must be >= 1 second when specified.");
            return false;
          }
          const sess: MirrorSessionConfig = {
            id,
            sources,
            destination: destSel.value,
            rate_limit_mbps: parseIntOr(rateIn.value, 500),
            sampling_ratio: sampling,
            ttl_secs: ttlVal,
          };
          mutateConfig((c) => {
            if (idx !== null) c.cluster_shared.mirroring.sessions[idx] = sess;
            else c.cluster_shared.mirroring.sessions.push(sess);
          });
          showToast(`Mirroring session "${sess.id}" saved`, "", "success");
        },
      });
    };

    const destRefs = computeMirrorDestReferences(cfg);
    const dests = cfg.cluster_shared.mirroring.destinations;
    const sessions = cfg.cluster_shared.mirroring.sessions;

    root.appendChild(
      el(
        "section",
        { className: "card form-stack" },
        el(
          "div",
          { className: "card-head" },
          el("div", { className: "card-title" }, "Traffic Mirroring (TX-Only SPAN / RSPAN / ERSPAN)"),
          el(
            "div",
            { className: "row-actions" },
            el("button", { type: "button", className: "btn btn-xs btn-secondary mutating-btn", onClick: () => openDest(null, null) }, "+ Destination"),
            el("button", { type: "button", className: "btn btn-xs btn-primary mutating-btn", disabled: dests.length === 0, onClick: () => openSess(null, null) }, "+ Session"),
          ),
        ),
        el("div", { className: "sub-section-head" }, el("span", null, `Mirror Destinations (${dests.length})`)),
        dests.length === 0
          ? el("p", { className: "muted" }, "No mirror destinations configured.")
          : el(
              "div",
              { className: "table-wrap" },
              el(
                "table",
                { className: "data-table" },
                el("thead", null, el("tr", null, el("th", null, "ID"), el("th", null, "Kind"), el("th", null, "Target / Parameters"), el("th", null, "References"), el("th", null, "Actions"))),
                el(
                  "tbody",
                  null,
                  ...dests.map((d, i) => {
                    const refs = destRefs.get(d.id) ?? [];
                    const targetText =
                      d.kind === "mirror_port"
                        ? `port ${d.interface ?? "—"}`
                        : d.kind === "mirror_vlan"
                          ? `${d.parent ?? "—"} vlan ${d.vlan_id ?? "?"} (${d.preserve_inner_vlan ? "keep-inner" : "strip-inner"})`
                          : d.erspan
                            ? `v${d.erspan.version} → ${d.erspan.remote_ip} via ${d.erspan.egress_interface} (sid ${d.erspan.session_id})`
                            : "—";
                    return el(
                      "tr",
                      null,
                      el("td", { className: "mono" }, el("strong", null, d.id)),
                      el("td", null, badge(d.kind, d.kind === "erspan" ? "purple" : "primary")),
                      el("td", { className: "mono" }, targetText),
                      el("td", { title: refs.length > 0 ? refs.join(", ") : "Not referenced" }, refs.length > 0 ? badge(`In use (${refs.length})`, "primary") : badge("Unused", "neutral")),
                      el(
                        "td",
                        null,
                        el(
                          "div",
                          { className: "row-actions" },
                          el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit mirror destination", onClick: () => openDest(d, i) }, svgIcon("edit")),
                          el(
                            "button",
                            {
                              type: "button",
                              className: "icon-btn icon-btn-danger mutating-btn",
                              title: refs.length > 0 ? `In use by: ${refs.join(", ")}` : "Delete mirror destination",
                              onClick: () => {
                                if (refs.length > 0) {
                                  showToast(`Cannot delete mirror destination "${d.id}"`, `Referenced by: ${refs.join(", ")}`, "error");
                                  return;
                                }
                                openConfirmModal(
                                  `Delete mirror destination "${d.id}"?`,
                                  `Mirror destination "${d.id}" (${d.kind}) will be removed.`,
                                  "Delete Destination",
                                  () => {
                                    mutateConfig((c) => { c.cluster_shared.mirroring.destinations.splice(i, 1); });
                                    showToast(`Mirror destination "${d.id}" deleted`, "", "info");
                                  },
                                );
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
        el("div", { className: "sub-section-head" }, el("span", null, `Mirroring Sessions (${sessions.length})`)),
        sessions.length === 0
          ? el("p", { className: "muted" }, "No mirroring sessions configured.")
          : el(
              "div",
              { className: "table-wrap" },
              el(
                "table",
                { className: "data-table" },
                el("thead", null, el("tr", null, el("th", null, "Session ID"), el("th", null, "Sources"), el("th", null, "Destination"), el("th", null, "Rate / Sampling / TTL"), el("th", null, "Actions"))),
                el(
                  "tbody",
                  null,
                  ...sessions.map((s, i) =>
                    el(
                      "tr",
                      null,
                      el("td", { className: "mono" }, el("strong", null, s.id)),
                      el("td", { className: "mono" }, s.sources.map((src) => `${src.interface}:${src.direction}`).join(", ")),
                      el("td", null, badge(s.destination, "primary")),
                      el("td", { className: "mono" }, `${s.rate_limit_mbps} Mbps · 1:${s.sampling_ratio} · ${s.ttl_secs !== null ? `${s.ttl_secs}s` : "∞"}`),
                      el(
                        "td",
                        null,
                        el(
                          "div",
                          { className: "row-actions" },
                          el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit mirroring session", onClick: () => openSess(s, i) }, svgIcon("edit")),
                          el(
                            "button",
                            {
                              type: "button",
                              className: "icon-btn icon-btn-danger mutating-btn",
                              title: "Delete mirroring session",
                              onClick: () =>
                                openConfirmModal(
                                  `Delete mirroring session "${s.id}"?`,
                                  `Mirroring session "${s.id}" → "${s.destination}" will be removed.`,
                                  "Delete Session",
                                  () => {
                                    mutateConfig((c) => { c.cluster_shared.mirroring.sessions.splice(i, 1); });
                                    showToast(`Mirroring session "${s.id}" deleted`, "", "info");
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
      ),
    );
  }
}
