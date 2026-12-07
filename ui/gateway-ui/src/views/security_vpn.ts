import { apiFetch, performWebAuthnAssertion, sha256Hex, triggerDownload } from "../crypto_api.js";
import {
  badge,
  bindAsyncButton,
  clearEl,
  el,
  emptyState,
  enhanceInteractiveTable,
  fieldWrap,
  numberInput,
  openConfirmModal,
  openDrawer,
  openModal,
  openOneTimeSecretModal,
  parseCsvList,
  parseIntList,
  parseIntOr,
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
  computeIpsProfileReferences,
  makeDefaultInterface,
  renameInterfaceAcrossConfig,
  renameIpsProfileAcrossConfig,
} from "../presets.js";
import { renderQrCodeSvg } from "../qr_svg.js";
import {
  appState,
  canEmergencyPromoteHa,
  isUiReadOnly,
  mutateConfig,
  setSubTab,
  setWorkspaceLiveUpdater,
} from "../state.js";
import type {
  DnsProfileConfig,
  DnsRecursorEngine,
  DnssecTrustAnchorConfig,
  IpsEngine,
  IpsFailMode,
  IpsProfileConfig,
  IpsecSaRuntimeDto,
  IpsecTunnelConfig,
  PostureStaleAction,
  TiFeedConfig,
  TiFeedKind,
  WgDeviceRuntimeDto,
  WgGeneratedMaterialPayload,
  WireguardPeerConfig,
} from "../types.js";

const SV_TI_FEED_KINDS: Array<{ value: TiFeedKind; label: string }> = [
  { value: "edl_deny", label: "EDL Deny (IP/CIDR blocklist)" },
  { value: "edl_allow", label: "EDL Allow (allowlist)" },
  { value: "shadow_ai", label: "Shadow AI (LLM domains)" },
  { value: "ja4_sslbl", label: "JA4 / SSLBL TLS fingerprints" },
  { value: "rpz", label: "RPZ (DNS Response Policy)" },
  { value: "crowdsec", label: "CrowdSec reputation" },
  { value: "stix_taxii", label: "STIX / TAXII" },
  { value: "misp", label: "MISP" },
  { value: "nrd", label: "NRD (newly registered domains)" },
  { value: "abp", label: "AdBlock Plus (ABP)" },
  { value: "hosts", label: "Hosts file" },
];

function svBuildObjectPicker(
  allIds: string[],
  initial: string[] | undefined,
  emptyText: string,
): { root: HTMLElement; getSelected: () => string[] } {
  const selected = new Set<string>(initial ?? []);
  const orderedIds = [...allIds];
  for (const id of selected) {
    if (!orderedIds.includes(id)) orderedIds.push(id);
  }
  if (orderedIds.length === 0) {
    return {
      root: el("div", { className: "muted" }, emptyText),
      getSelected: () => [],
    };
  }
  const list = el("div", { className: "nic-picker-list" });
  for (const id of orderedIds) {
    const cb = el("input", {
      type: "checkbox",
      checked: selected.has(id),
      onChange: () => {
        if (cb.checked) selected.add(id);
        else selected.delete(id);
      },
    });
    list.appendChild(
      el("label", { className: "nic-chip" }, cb, el("strong", { className: "mono" }, `@${id}`)),
    );
  }
  return {
    root: list,
    getSelected: () => orderedIds.filter((id) => selected.has(id)),
  };
}

function svOpenIpsProfileModal(existing: IpsProfileConfig | null, idx: number | null): void {
  const idIn = textInput(existing?.id ?? "l7_strict", "l7_strict or deep_east_west");
  const engSel = selectInput(
    [
      { value: "l7_guard", label: "L7 Guard (built-in Rust, 0 caps, TLS/QUIC/JA4)" },
      { value: "suricata_deep", label: "Suricata 8+ Deep DPI (AD / SMB / Kerberos)" },
    ],
    existing?.engine ?? "l7_guard",
  );
  const failSel = selectInput(
    [
      { value: "closed", label: "Fail-Closed (drop if IPS is unavailable)" },
      { value: "open_with_alert", label: "Fail-Open with alert" },
    ],
    existing?.fail_mode ?? "closed",
  );
  const protoPortSw = toggleSwitch("Enforce protocol-to-port match (ALPN/SNI)", existing?.enforce_protocol_on_port ?? true);
  const echSw = toggleSwitch("Block TLS ECH (Encrypted Client Hello)", existing?.block_tls_ech ?? false);
  const noFpSw = toggleSwitch("Disable bypass/fastpath (IPS_NO_FASTPATH=0x2000)", existing?.force_no_fastpath ?? false);

  const objs = appState.workingConfig.cluster_shared.objects;
  const domainIds = objs.domains.map((d) => d.id);
  const urlIds = objs.urls.map((u) => u.id);
  const blkDomPicker = svBuildObjectPicker(domainIds, existing?.blocked_domain_objects, "No Domain objects defined under Objects -> Domains & URLs.");
  const alwDomPicker = svBuildObjectPicker(domainIds, existing?.allowed_domain_objects, "No Domain objects defined under Objects -> Domains & URLs.");
  const blkUrlPicker = svBuildObjectPicker(urlIds, existing?.blocked_url_objects, "No URL objects defined under Objects -> Domains & URLs.");
  const alwUrlPicker = svBuildObjectPicker(urlIds, existing?.allowed_url_objects, "No URL objects defined under Objects -> Domains & URLs.");

  const basicPane = el(
    "div",
    { className: "form-stack" },
    el("div", { className: "form-grid" }, fieldWrap("Profile ID *", idIn), fieldWrap("Inspection Engine", engSel), fieldWrap("Fail Mode (fail_mode)", failSel)),
    protoPortSw.root,
    echSw.root,
    noFpSw.root,
  );
  const advPane = el(
    "div",
    { className: "form-stack" },
    el("p", { className: "cell-sub" }, "Bind declarative Domain & URL objects for inline L7 Guard SNI / HTTP enforcement (allowlist overrides blocklist)."),
    fieldWrap("Blocked Domain Objects", blkDomPicker.root),
    fieldWrap("Allowed Domain Objects (Overrides Blocklist)", alwDomPicker.root),
    fieldWrap("Blocked URL Objects", blkUrlPicker.root),
    fieldWrap("Allowed URL Objects (Overrides Blocklist)", alwUrlPicker.root),
  );

  openDrawer({
    title: existing ? `IPS Profile "${existing.id}"` : "New IPS Profile",
    subtitle: "Inline L7 Guard / Suricata deep packet inspection and Domain/URL object enforcement",
    wide: true,
    sections: {
      basic: basicPane,
      advanced: advPane,
      basicLabel: "Basic",
      advancedLabel: "L7 Domain & URL Objects",
    },
    onSubmit: () => {
      const id = idIn.value.trim();
      if (!id) {
        showModalError("Enter an IPS Profile ID.");
        return false;
      }
      const dup = appState.workingConfig.cluster_shared.ips.profiles.some((p, i) => p.id === id && i !== idx);
      if (dup) {
        showModalError(`IPS Profile "${id}" already exists.`);
        return false;
      }
      const next: IpsProfileConfig = {
        id,
        engine: engSel.value as IpsEngine,
        fail_mode: failSel.value as IpsFailMode,
        enforce_protocol_on_port: protoPortSw.input.checked,
        block_tls_ech: echSw.input.checked,
        force_no_fastpath: noFpSw.input.checked,
        blocked_domain_objects: blkDomPicker.getSelected(),
        allowed_domain_objects: alwDomPicker.getSelected(),
        blocked_url_objects: blkUrlPicker.getSelected(),
        allowed_url_objects: alwUrlPicker.getSelected(),
      };
      mutateConfig((c) => {
        if (existing && idx !== null && existing.id !== id) {
          renameIpsProfileAcrossConfig(c, existing.id, id);
        }
        if (idx !== null) c.cluster_shared.ips.profiles[idx] = next;
        else c.cluster_shared.ips.profiles.push(next);
      });
      showToast(`IPS profile "${id}" saved`, "", "success");
    },
  });
}

function svOpenTiFeedModal(existing: TiFeedConfig | null, idx: number | null): void {
  const idIn = textInput(existing?.id ?? "edl_deny_1");
  const kindSel = selectInput(SV_TI_FEED_KINDS, existing?.kind ?? "edl_deny");
  const urlIn = textInput(existing?.url ?? "", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt");
  const pollIn = numberInput(existing?.poll_interval_sec ?? 900, 60, 86400);
  const deltaIn = numberInput(existing?.max_delta_percent ?? 35, 1, 100);
  const coldSw = toggleSwitch("Allow initial load without LKG (cold_start_bypass_delta)", existing?.cold_start_bypass_delta ?? true);

  openDrawer({
    title: existing ? `Threat Intel Feed "${existing.id}"` : "New Threat Intelligence Feed",
    subtitle: "Fetched strictly over HTTPS with per-hop Anti-SSRF protection and Never-Block Allowlist enforcement",
    wide: true,
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Feed ID *", idIn),
          fieldWrap("Feed Type *", kindSel),
          fieldWrap("Source HTTPS URL *", urlIn),
          fieldWrap("Poll Interval (sec)", pollIn),
          fieldWrap("Max Delta Threshold (%)", deltaIn),
        ),
      );
      box.appendChild(coldSw.root);
    },
    onSubmit: () => {
      if (!idIn.value.trim() || !urlIn.value.trim()) {
        showModalError("Enter both Feed ID and Source HTTPS URL.");
        return false;
      }
      const next: TiFeedConfig = {
        id: idIn.value.trim(),
        kind: kindSel.value as TiFeedKind,
        url: urlIn.value.trim(),
        poll_interval_sec: Number.parseInt(pollIn.value, 10) || 900,
        max_delta_percent: Number.parseInt(deltaIn.value, 10) || 35,
        cold_start_bypass_delta: coldSw.input.checked,
      };
      mutateConfig((c) => {
        if (idx !== null) c.cluster_shared.ti_and_dns.feeds[idx] = next;
        else c.cluster_shared.ti_and_dns.feeds.push(next);
      });
      showToast(`Feed "${next.id}" saved`, "", "success");
    },
  });
}

function svOpenDnsProfileModal(existing: DnsProfileConfig | null, idx: number | null): void {
  const idIn = textInput(existing?.id ?? "corp_dns");
  const srcIn = textInput((existing?.source_cidrs ?? []).join(", "), "10.0.10.0/24 (empty = catch-all)");
  const catIn = textInput((existing?.block_categories ?? ["malware", "phishing"]).join(", "), "malware, phishing, shadow_ai, nrd");
  const blkAnsIn = textInput((existing?.blocked_answer_cidrs ?? []).join(", "), "optional: RPZ-IP CIDR");
  const echSw = toggleSwitch("Strip ECH from HTTPS/SVCB records (AD=0)", existing?.strip_ech_svcb ?? false);
  const snoopSw = toggleSwitch("Enable synchronous @dns_snoop_ip (CDN ACL)", existing?.enable_dns_snoop_ip ?? true);

  const objs = appState.workingConfig.cluster_shared.objects;
  const domainIds = objs.domains.map((d) => d.id);
  const urlIds = objs.urls.map((u) => u.id);
  const blkDomPicker = svBuildObjectPicker(domainIds, existing?.blocked_domain_objects, "No Domain objects defined under Objects -> Domains & URLs.");
  const alwDomPicker = svBuildObjectPicker(domainIds, existing?.allowed_domain_objects, "No Domain objects defined under Objects -> Domains & URLs.");
  const blkUrlPicker = svBuildObjectPicker(urlIds, existing?.blocked_url_objects, "No URL objects defined under Objects -> Domains & URLs.");

  const basicPane = el(
    "div",
    { className: "form-stack" },
    fieldWrap("Profile ID *", idIn),
    fieldWrap("Client Source Subnets (empty = all)", srcIn),
    fieldWrap("Blocked Categories (NXDOMAIN + EDE 15)", catIn),
    fieldWrap("Blocked Answer IPs (blocked_answer_cidrs)", blkAnsIn),
    echSw.root,
    snoopSw.root,
  );
  const advPane = el(
    "div",
    { className: "form-stack" },
    el("p", { className: "cell-sub" }, "Custom Domain & URL objects are evaluated pre-resolution before Threat Intel feeds (Allowed overrides Blocked & TI)."),
    fieldWrap("Blocked Domain Objects (NXDOMAIN + EDE 15)", blkDomPicker.root),
    fieldWrap("Allowed Domain Objects (Bypass Blocklist & TI)", alwDomPicker.root),
    fieldWrap("Blocked URL Objects (Host Extraction -> NXDOMAIN)", blkUrlPicker.root),
  );

  openDrawer({
    title: existing ? `DNS Profile "${existing.id}"` : "New Protective DNS Profile",
    subtitle: "Per-subnet DNS policy, ECH stripping, synchronous @dns_snoop_ip, and Domain/URL object bindings",
    wide: true,
    sections: {
      basic: basicPane,
      advanced: advPane,
      basicLabel: "Basic",
      advancedLabel: "Domain & URL Objects",
    },
    onSubmit: () => {
      if (!idIn.value.trim()) {
        showModalError("Enter a DNS Profile ID.");
        return false;
      }
      const next: DnsProfileConfig = {
        id: idIn.value.trim(),
        source_cidrs: parseCsvList(srcIn.value),
        block_categories: parseCsvList(catIn.value),
        blocked_answer_cidrs: parseCsvList(blkAnsIn.value),
        strip_ech_svcb: echSw.input.checked,
        enable_dns_snoop_ip: snoopSw.input.checked,
        blocked_domain_objects: blkDomPicker.getSelected(),
        allowed_domain_objects: alwDomPicker.getSelected(),
        blocked_url_objects: blkUrlPicker.getSelected(),
      };
      mutateConfig((c) => {
        if (idx !== null) c.cluster_shared.ti_and_dns.dns_proxy.profiles[idx] = next;
        else c.cluster_shared.ti_and_dns.dns_proxy.profiles.push(next);
      });
    },
  });
}

function svOpenDsAnchorModal(existing: DnssecTrustAnchorConfig | null, idx: number | null): void {
  const zIn = textInput(existing?.zone ?? ".", "Root '.' or zone FQDN");
  const ktIn = numberInput(existing?.key_tag ?? 20326, 0, 65535);
  const algIn = numberInput(existing?.algorithm ?? 8, 1, 255);
  const dtIn = numberInput(existing?.digest_type ?? 2, 1, 4);
  const digIn = textInput(existing?.digest_hex ?? "", "HEX DS digest");
  openDrawer({
    title: existing ? `Edit DNSSEC DS Trust Anchor (${existing.zone} / ${existing.key_tag})` : "Add DNSSEC DS Trust Anchor",
    wide: true,
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Zone *", zIn),
          fieldWrap("Key Tag (0..65535) *", ktIn),
          fieldWrap("Algorithm (8/13/14/15) *", algIn),
          fieldWrap("Digest Type (2=SHA-256, 4=SHA-384) *", dtIn),
          fieldWrap("Digest Hex *", digIn),
        ),
      );
    },
    onSubmit: () => {
      const zone = zIn.value.trim().toLowerCase();
      const digestHex = digIn.value.trim().replace(/\s+/g, "");
      if (!zone || !digestHex) {
        showModalError("Enter both DNS Zone and DS Digest Hex.");
        return false;
      }
      if (!/^[0-9a-fA-F]+$/.test(digestHex) || digestHex.length % 2 !== 0) {
        showModalError("DS Digest Hex must be an even-length hexadecimal string.");
        return false;
      }
      const ta: DnssecTrustAnchorConfig = {
        zone,
        key_tag: parseIntOr(ktIn.value, 20326),
        algorithm: parseIntOr(algIn.value, 8),
        digest_type: parseIntOr(dtIn.value, 2),
        digest_hex: digestHex.toUpperCase(),
      };
      mutateConfig((c) => {
        const list = c.cluster_shared.ti_and_dns.dns_proxy.rust_recursor.trust_anchors_ds;
        if (idx !== null) list[idx] = ta;
        else list.push(ta);
      });
      showToast(`DNSSEC DS anchor (${zone}, tag ${ta.key_tag}) saved`, "", "success");
    },
  });
}

export function renderSecurityView(root: HTMLElement): void {
  clearEl(root);
  const cfg = appState.workingConfig;
  const dp = appState.runtime?.dataplane;
  const activeTab = appState.subTabs.security || "ips";

  root.appendChild(
    el(
      "div",
      { className: "page-header" },
      el(
        "div",
        null,
        el("h2", { className: "page-title" }, "Traffic Protection: IPS, Threat Intel, DNS, eBPF & Posture"),
        el("p", { className: "page-sub" }, "Dual-stage IPS (L7 Guard + Suricata), EDL/GeoIP/JA4, Protective DNS + Safe-Rust DNSSEC, XDP Early Filter, and OpenID SSF"),
      ),
    ),
  );

  root.appendChild(
    subtabBar(
      [
        { id: "ips", label: "Dual-Stage IPS", count: cfg.cluster_shared.ips.profiles.length },
        { id: "ti_geoip", label: "Threat Intel & GeoIP", count: cfg.cluster_shared.ti_and_dns.feeds.length },
        { id: "dns", label: "Protective DNS / DNSSEC", count: cfg.cluster_shared.ti_and_dns.dns_proxy.profiles.length },
        { id: "ebpf_posture", label: "eBPF XDP & XDR Posture" },
      ],
      activeTab,
      (id) => setSubTab("security", id),
    ),
  );

  if (activeTab === "ips") {
    const ips = cfg.cluster_shared.ips;
    const enSw = toggleSwitch("Enable Inline IPS pipeline (NFQUEUE SCM_RIGHTS)", ips.enabled, (v) =>
      mutateConfig((c) => { c.cluster_shared.ips.enabled = v; }, { renderWorkspace: false }),
    );
    const groSw = toggleSwitch("Disable GRO/LRO on inspected NICs (required for IPS-01)", ips.disable_gro_lro, (v) =>
      mutateConfig((c) => { c.cluster_shared.ips.disable_gro_lro = v; }, { renderWorkspace: false }),
    );
    const rssSw = toggleSwitch("Symmetric Toeplitz RSS", ips.symmetric_rss_toeplitz, (v) =>
      mutateConfig((c) => { c.cluster_shared.ips.symmetric_rss_toeplitz = v; }, { renderWorkspace: false }),
    );
    const smbSw = toggleSwitch("Block SMB-over-QUIC on WAN", ips.block_smb_over_quic_wan, (v) =>
      mutateConfig((c) => { c.cluster_shared.ips.block_smb_over_quic_wan = v; }, { renderWorkspace: false }),
    );
    const shaSw = toggleSwitch(
      "Suricata inline fileinfo SHA-256",
      false,
      undefined,
      "Disabled by PolicyIr security invariant (inline SHA-256 stalls SMB workers)",
      { disabled: true },
    );

    const l7Start = numberInput(ips.l7_guard_nfq_range[0], 0, 63);
    const l7End = numberInput(ips.l7_guard_nfq_range[1], 0, 63);
    const surStart = numberInput(ips.suricata_nfq_range[0], 0, 63);
    const surEnd = numberInput(ips.suricata_nfq_range[1], 0, 63);
    const hsBytes = numberInput(ips.handshake_reassembly_max_bytes, 2048, 65536);
    const hsPkts = numberInput(ips.handshake_max_packets, 4, 128);
    const minTtl = numberInput(ips.min_transit_ttl, 1, 64);
    const nbPorts = textInput(ips.never_bypass_ports.join(", "));
    const nbAlpn = textInput(ips.never_bypass_alpn.join(", "));

    const ipsKpiSlot = el("div");
    const renderIpsKpi = () => {
      clearEl(ipsKpiSlot);
      const liveDp = appState.runtime?.dataplane;
      const curIps = appState.workingConfig.cluster_shared.ips;
      ipsKpiSlot.appendChild(
        el(
          "div",
          { className: "kpi-grid" },
          el("div", { className: "kpi-card" }, el("div", { className: "kpi-label" }, "Kernel NFQUEUE"), el("div", { className: "kpi-value" }, liveDp?.ips_nfq_active ? "ACTIVE" : "STOPPED"), el("div", { className: "kpi-meta" }, `Open queues: ${liveDp?.ips_nfq_queues ?? 0}`)),
          el("div", { className: "kpi-card" }, el("div", { className: "kpi-label" }, "PQC Handshake Window"), el("div", { className: "kpi-value" }, `${curIps.handshake_reassembly_max_bytes} B`), el("div", { className: "kpi-meta" }, `Max packets: ${curIps.handshake_max_packets}`)),
          el("div", { className: "kpi-card" }, el("div", { className: "kpi-label" }, "IPS Profiles"), el("div", { className: "kpi-value" }, String(curIps.profiles.length)), el("div", { className: "kpi-meta" }, `Never-bypass ports: ${curIps.never_bypass_ports.length}`)),
        ),
      );
    };
    renderIpsKpi();
    setWorkspaceLiveUpdater((topics) => {
      if (topics.has("runtime")) renderIpsKpi();
    });
    root.appendChild(ipsKpiSlot);

    root.appendChild(
      el(
        "section",
        { className: "card form-stack" },
        el("div", { className: "card-title" }, "Global IPS Settings"),
        el("div", { className: "form-grid-2" }, enSw.root, groSw.root, rssSw.root, smbSw.root, shaSw.root),
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("L7 Guard Queues (start..end)", el("div", { className: "form-grid-2" }, l7Start, l7End)),
          fieldWrap("Suricata Queues (start..end)", el("div", { className: "form-grid-2" }, surStart, surEnd)),
          fieldWrap("Handshake Reassembly Buffer (bytes)", hsBytes, "12288 B for PQC X25519MLKEM768"),
          fieldWrap("Handshake Max Packets", hsPkts, "Default 16 packets per TLS/QUIC handshake"),
          fieldWrap("Min Transit TTL", minTtl),
          fieldWrap("Never-Bypass Ports", nbPorts),
          fieldWrap("Never-Bypass ALPN", nbAlpn),
        ),
        el(
          "div",
          null,
          el(
            "button",
            {
              type: "button",
              className: "btn btn-sm btn-secondary mutating-btn",
              onClick: () => {
                mutateConfig((c) => {
                  c.cluster_shared.ips.enabled = enSw.input.checked;
                  c.cluster_shared.ips.disable_gro_lro = groSw.input.checked;
                  c.cluster_shared.ips.symmetric_rss_toeplitz = rssSw.input.checked;
                  c.cluster_shared.ips.block_smb_over_quic_wan = smbSw.input.checked;
                  c.cluster_shared.ips.suricata_fileinfo_sha256_inline = false;
                  c.cluster_shared.ips.l7_guard_nfq_range = [parseIntOr(l7Start.value, 0), parseIntOr(l7End.value, 3)];
                  c.cluster_shared.ips.suricata_nfq_range = [parseIntOr(surStart.value, 4), parseIntOr(surEnd.value, 7)];
                  c.cluster_shared.ips.handshake_reassembly_max_bytes = parseIntOr(hsBytes.value, 12288);
                  c.cluster_shared.ips.handshake_max_packets = parseIntOr(hsPkts.value, 16);
                  c.cluster_shared.ips.min_transit_ttl = parseIntOr(minTtl.value, 4);
                  c.cluster_shared.ips.never_bypass_ports = parseIntList(nbPorts.value);
                  c.cluster_shared.ips.never_bypass_alpn = parseCsvList(nbAlpn.value);
                }, { renderWorkspace: false });
                renderIpsKpi();
                showToast("IPS settings saved to candidate (unapplied)", "", "success");
              },
            },
            "Save IPS Settings",
          ),
        ),
      ),
    );

    const ipsRefs = computeIpsProfileReferences(cfg);
    root.appendChild(
      el(
        "section",
        { className: "card" },
        el("div", { className: "card-head" }, el("div", { className: "card-title" }, "IPS Inspection Profiles"), el("button", { type: "button", className: "btn btn-sm btn-primary mutating-btn", onClick: () => svOpenIpsProfileModal(null, null) }, svgIcon("plus"), "Add Profile")),
        ips.profiles.length === 0
          ? emptyState("No IPS profiles created", "Create an l7_guard or suricata_deep profile and bind it to firewall rules.")
          : enhanceInteractiveTable(
              el(
                "div",
                { className: "table-wrap" },
                el(
                  "table",
                  { className: "data-table" },
                  el("thead", null, el("tr", null, el("th", null, "ID"), el("th", null, "Engine"), el("th", null, "Fail-Mode"), el("th", null, "Options / L7 Objects"), el("th", null, "References"), el("th", null, "Actions"))),
                  el(
                    "tbody",
                    null,
                    ...ips.profiles.map((p, i) => {
                      const refs = ipsRefs.get(p.id) ?? [];
                      const optsList = [
                        p.enforce_protocol_on_port ? "Proto-Port" : "",
                        p.block_tls_ech ? "Block-ECH" : "",
                        p.force_no_fastpath ? "No-Fastpath" : "",
                      ].filter(Boolean);
                      const domCnt = (p.blocked_domain_objects?.length ?? 0) + (p.allowed_domain_objects?.length ?? 0);
                      const urlCnt = (p.blocked_url_objects?.length ?? 0) + (p.allowed_url_objects?.length ?? 0);
                      if (domCnt > 0) optsList.push(`Domains: -${p.blocked_domain_objects?.length ?? 0}/+${p.allowed_domain_objects?.length ?? 0}`);
                      if (urlCnt > 0) optsList.push(`URLs: -${p.blocked_url_objects?.length ?? 0}/+${p.allowed_url_objects?.length ?? 0}`);
                      return el(
                        "tr",
                        null,
                        el("td", { className: "mono" }, el("strong", null, p.id)),
                        el("td", null, badge(p.engine, p.engine === "l7_guard" ? "primary" : "purple")),
                        el("td", null, badge(p.fail_mode, p.fail_mode === "closed" ? "danger" : "warn")),
                        el("td", { className: "cell-sub" }, optsList.join(" · ") || "—"),
                        el("td", { title: refs.length > 0 ? refs.join(", ") : "Not referenced" }, refs.length > 0 ? badge(`In use (${refs.length})`, "primary") : badge("Unused", "neutral")),
                        el(
                          "td",
                          null,
                          el(
                            "div",
                            { className: "row-actions" },
                            el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit IPS profile", onClick: () => svOpenIpsProfileModal(p, i) }, svgIcon("edit")),
                            el(
                              "button",
                              {
                                type: "button",
                                className: "icon-btn icon-btn-danger mutating-btn",
                                title: refs.length > 0 ? `In use by: ${refs.join(", ")}` : "Delete IPS profile",
                                onClick: () => {
                                  if (refs.length > 0) {
                                    showToast(`Cannot delete IPS profile "${p.id}"`, `Referenced by: ${refs.join(", ")}`, "error");
                                    return;
                                  }
                                  openConfirmModal(
                                    `Delete IPS profile "${p.id}"?`,
                                    `IPS inspection profile "${p.id}" (${p.engine}) will be removed from the candidate configuration.`,
                                    "Delete Profile",
                                    () => {
                                      mutateConfig((c) => { c.cluster_shared.ips.profiles.splice(i, 1); });
                                      showToast(`IPS profile "${p.id}" deleted`, "", "info");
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
              { searchPlaceholder: "Filter IPS profiles…" },
            ),
      ),
    );
  } else if (activeTab === "ti_geoip") {
    const ti = cfg.cluster_shared.ti_and_dns;
    const tiRuntimeSlot = el("div");
    const renderTiRuntime = () => {
      clearEl(tiRuntimeSlot);
      const ts = appState.runtime?.ti_status;
      const updatedStr =
        ts?.updated_at_unix && ts.updated_at_unix > 0
          ? `${new Date(ts.updated_at_unix * 1000).toISOString().replace("T", " ").slice(0, 19)} UTC`
          : "Not synced";
      tiRuntimeSlot.appendChild(
        el(
          "div",
          { className: "kpi-grid" },
          el(
            "div",
            { className: "kpi-card" },
            el("div", { className: "kpi-label" }, "TI Blocked CIDRs (Active)"),
            el("div", { className: "kpi-value" }, String(ts?.active_cidrs ?? 0)),
            el("div", { className: "kpi-meta mono" }, ts?.cidrs_path ?? "/run/firewall-ti/cidrs.json"),
          ),
          el(
            "div",
            { className: "kpi-card" },
            el("div", { className: "kpi-label" }, "Protective DNS Domains"),
            el("div", { className: "kpi-value" }, String(ts?.active_domains ?? 0)),
            el("div", { className: "kpi-meta mono" }, ts?.snapshot_path ?? "RPZ / snapshot"),
          ),
          el(
            "div",
            { className: "kpi-card" },
            el("div", { className: "kpi-label" }, "Malicious JA4 Hashes"),
            el("div", { className: "kpi-value" }, String(ts?.active_ja4 ?? 0)),
            el("div", { className: "kpi-meta mono" }, ts?.ja4_path ?? "/run/firewall-ti/ja4.json"),
          ),
          el(
            "div",
            { className: "kpi-card" },
            el("div", { className: "kpi-label" }, "Ingestor Last Sync"),
            el("div", { className: "kpi-value" }, ts ? "LIVE" : "IDLE"),
            el("div", { className: "kpi-meta mono" }, updatedStr),
          ),
        ),
      );
    };
    renderTiRuntime();
    setWorkspaceLiveUpdater((topics) => {
      if (topics.has("runtime")) renderTiRuntime();
    });
    root.appendChild(tiRuntimeSlot);

    const nbCidrs = textInput(ti.never_block_allowlist.join(", "), "127.0.0.0/8, 10.0.0.0/8");
    const nbDoms = textInput(ti.never_block_domains.join(", "), "corp.internal, updates.debian.org");
    const mmdbIn = textInput(ti.mmdb_path ?? "", "/var/lib/firewall/geoip/country.mmdb");
    const countriesIn = textInput(ti.blocked_countries.join(", "), "KP, IR (ISO-3166 alpha-2)");
    const maxCidrsIn = numberInput(ti.max_total_cidr_elements, 1000, 1000000);
    const maxRedirIn = numberInput(ti.max_https_redirects, 0, 5);

    root.appendChild(
      el(
        "section",
        { className: "card card-accent-warn form-stack" },
        el("div", { className: "card-title" }, svgIcon("shield"), "Protected Never-Block Allowlist & GeoIP (MMDB)"),
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Never-Block Subnets (CIDR)", nbCidrs, "No TI feed or FlowSpec rule can block these networks"),
          fieldWrap("Never-Block Domains", nbDoms),
          fieldWrap("GeoIP MMDB File Path", mmdbIn),
          fieldWrap("Blocked Countries (ISO)", countriesIn),
          fieldWrap("CIDR Element Budget (pipapo)", maxCidrsIn),
          fieldWrap("Max Anti-SSRF HTTPS Redirects", maxRedirIn),
        ),
        el(
          "div",
          null,
          el(
            "button",
            {
              type: "button",
              className: "btn btn-sm btn-secondary mutating-btn",
              onClick: () => {
                mutateConfig((c) => {
                  c.cluster_shared.ti_and_dns.never_block_allowlist = parseCsvList(nbCidrs.value);
                  c.cluster_shared.ti_and_dns.never_block_domains = parseCsvList(nbDoms.value);
                  c.cluster_shared.ti_and_dns.mmdb_path = mmdbIn.value.trim() || null;
                  c.cluster_shared.ti_and_dns.blocked_countries = parseCsvList(countriesIn.value).map((x) => x.toUpperCase());
                  c.cluster_shared.ti_and_dns.max_total_cidr_elements = parseIntOr(maxCidrsIn.value, 250000);
                  c.cluster_shared.ti_and_dns.max_https_redirects = parseIntOr(maxRedirIn.value, 3);
                });
                showToast("TI / GeoIP settings saved to candidate (unapplied)", "", "success");
              },
            },
            "Save TI / GeoIP",
          ),
        ),
      ),
    );

    root.appendChild(
      el(
        "section",
        { className: "card" },
        el("div", { className: "card-head" }, el("div", { className: "card-title" }, "Threat Intelligence Feeds (EDL / Shadow AI / JA4 / RPZ / CrowdSec)"), el("button", { type: "button", className: "btn btn-sm btn-primary mutating-btn", onClick: () => svOpenTiFeedModal(null, null) }, svgIcon("plus"), "Add Feed")),
        ti.feeds.length === 0
          ? emptyState("No Threat Intelligence feeds connected", "Add HTTPS feeds for IP/CIDR blocklists, Shadow AI domains, JA4 SSLBL, or CrowdSec.")
          : enhanceInteractiveTable(
              el(
                "div",
                { className: "table-wrap" },
                el(
                  "table",
                  { className: "data-table" },
                  el("thead", null, el("tr", null, el("th", null, "ID"), el("th", null, "Type"), el("th", null, "URL"), el("th", null, "Interval / Delta"), el("th", null, "Actions"))),
                  el(
                    "tbody",
                    null,
                    ...ti.feeds.map((f, i) =>
                      el(
                        "tr",
                        null,
                        el("td", { className: "mono" }, el("strong", null, f.id)),
                        el("td", null, badge(f.kind, f.kind === "edl_allow" ? "success" : f.kind === "shadow_ai" ? "purple" : "warn")),
                        el("td", { className: "mono" }, f.url),
                        el("td", { className: "mono" }, `${f.poll_interval_sec}s · <=${f.max_delta_percent}%`),
                        el(
                          "td",
                          null,
                          el(
                            "div",
                            { className: "row-actions" },
                            el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit TI feed", onClick: () => svOpenTiFeedModal(f, i) }, svgIcon("edit")),
                            el(
                              "button",
                              {
                                type: "button",
                                className: "icon-btn icon-btn-danger mutating-btn",
                                title: "Delete TI feed",
                                onClick: () =>
                                  openConfirmModal(
                                    `Delete Threat Intel feed "${f.id}"?`,
                                    `Feed "${f.id}" (${f.kind}) will be removed from the candidate configuration.`,
                                    "Delete Feed",
                                    () => {
                                      mutateConfig((c) => { c.cluster_shared.ti_and_dns.feeds.splice(i, 1); });
                                      showToast(`Feed "${f.id}" deleted`, "", "info");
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
              { searchPlaceholder: "Filter TI feeds…" },
            ),
      ),
    );
  } else if (activeTab === "dns") {
    const dns = cfg.cluster_shared.ti_and_dns.dns_proxy;
    const rr = dns.rust_recursor;
    const enSw = toggleSwitch("Enable Protective DNS Proxy (Raw L1 + NXDOMAIN EDE 15/17)", dns.enabled, (v) =>
      mutateConfig((c) => { c.cluster_shared.ti_and_dns.dns_proxy.enabled = v; }, { renderWorkspace: false }),
    );
    const engSel = selectInput(
      [
        { value: "unbound_loopback", label: "Unbound Loopback (127.0.0.1:5353, P1)" },
        { value: "hickory_recursor", label: "Safe-Rust DNSSEC Recursor (aws-lc-rs, 0 C code, P2)" },
      ],
      dns.recursor_engine,
    );
    const upIn = textInput(dns.unbound_upstream, "127.0.0.1:5353");
    const dotIn = numberInput(dns.dot_port, 1, 65535);
    const qminSw = toggleSwitch("QNAME Minimisation (RFC 9156)", rr.qname_minimisation, (v) =>
      mutateConfig((c) => { c.cluster_shared.ti_and_dns.dns_proxy.rust_recursor.qname_minimisation = v; }, { renderWorkspace: false }),
    );
    const x20Sw = toggleSwitch("Bit 0x20 Case Randomization", rr.use_0x20, (v) =>
      mutateConfig((c) => { c.cluster_shared.ti_and_dns.dns_proxy.rust_recursor.use_0x20 = v; }, { renderWorkspace: false }),
    );
    const dnssecSw = toggleSwitch("Strict DNSSEC Validation (NSEC/NSEC3 + aws-lc-rs)", rr.dnssec_validate, (v) =>
      mutateConfig((c) => { c.cluster_shared.ti_and_dns.dns_proxy.rust_recursor.dnssec_validate = v; }, { renderWorkspace: false }),
    );
    const hintsIn = textInput(rr.root_hints.join(", "), "198.41.0.4:53, 199.9.14.201:53 (empty = built-in)");
    const rpzNsIn = textInput(rr.rpz_ns_blocklist.join(", "), "ns1.bulletproof.example");
    const maxDelDepthIn = numberInput(rr.max_delegation_depth, 4, 32);
    const maxNsQIn = numberInput(rr.max_ns_queries_per_level, 1, 16);

    const dnsSnoopBadgeSlot = el("span");
    const renderDnsBadge = () => {
      clearEl(dnsSnoopBadgeSlot);
      dnsSnoopBadgeSlot.appendChild(badge(`@dns_snoop_ip: ${appState.runtime?.dataplane?.dns_snoop_ips_count ?? 0}`, "mono"));
    };
    renderDnsBadge();
    setWorkspaceLiveUpdater((topics) => {
      if (topics.has("runtime")) renderDnsBadge();
    });

    root.appendChild(
      el(
        "section",
        { className: "card form-stack" },
        el("div", { className: "card-head" }, el("div", { className: "card-title" }, "Protective DNS Proxy & Built-In DNSSEC Recursor"), dnsSnoopBadgeSlot),
        enSw.root,
        el("div", { className: "form-grid" }, fieldWrap("Recursor Engine", engSel), fieldWrap("Unbound Upstream", upIn), fieldWrap("DoT Port (TLS)", dotIn), fieldWrap("Max Delegation Depth (4..32)", maxDelDepthIn), fieldWrap("Max NS Queries / Level (1..16)", maxNsQIn)),
        el("div", { className: "form-grid-2" }, qminSw.root, x20Sw.root, dnssecSw.root),
        el("div", { className: "form-grid-2" }, fieldWrap("Root Hints (ip:port)", hintsIn), fieldWrap("NS Blocklist (rpz-nsdname/nsip)", rpzNsIn)),
        el(
          "div",
          { className: "row-actions" },
          el(
            "button",
            {
              type: "button",
              className: "btn btn-sm btn-secondary mutating-btn",
              onClick: () => {
                mutateConfig((c) => {
                  const d = c.cluster_shared.ti_and_dns.dns_proxy;
                  d.enabled = enSw.input.checked;
                  d.recursor_engine = engSel.value as DnsRecursorEngine;
                  d.unbound_upstream = upIn.value.trim() || "127.0.0.1:5353";
                  d.dot_port = Number.parseInt(dotIn.value, 10) || 853;
                  d.rust_recursor.qname_minimisation = qminSw.input.checked;
                  d.rust_recursor.use_0x20 = x20Sw.input.checked;
                  d.rust_recursor.dnssec_validate = dnssecSw.input.checked;
                  d.rust_recursor.max_delegation_depth = parseIntOr(maxDelDepthIn.value, 16);
                  d.rust_recursor.max_ns_queries_per_level = parseIntOr(maxNsQIn.value, 4);
                  d.rust_recursor.root_hints = parseCsvList(hintsIn.value);
                  d.rust_recursor.rpz_ns_blocklist = parseCsvList(rpzNsIn.value);
                }, { renderWorkspace: false });
                showToast("DNS Proxy / DNSSEC settings saved to candidate (unapplied)", "", "success");
              },
            },
            "Save DNS Settings",
          ),
          el(
            "button",
            {
              type: "button",
              className: "btn btn-sm btn-secondary mutating-btn",
              onClick: () => svOpenDsAnchorModal(null, null),
            },
            `+ DS Anchor (${rr.trust_anchors_ds.length})`,
          ),
        ),
      ),
    );

    // DNSSEC DS Trust Anchors CRUD card (Write-Only CRUD #6)
    root.appendChild(
      el(
        "section",
        { className: "card" },
        el(
          "div",
          { className: "card-head" },
          el("div", { className: "card-title" }, "DNSSEC DS Trust Anchors (trust_anchors_ds)"),
          el("button", { type: "button", className: "btn btn-sm btn-secondary mutating-btn", onClick: () => svOpenDsAnchorModal(null, null) }, svgIcon("plus"), "Add DS Anchor"),
        ),
        rr.trust_anchors_ds.length === 0
          ? el("p", { className: "muted" }, "No custom DNSSEC DS trust anchors configured (built-in IANA root KSK is used when DNSSEC validation is enabled).")
          : el(
              "div",
              { className: "table-wrap" },
              el(
                "table",
                { className: "data-table" },
                el("thead", null, el("tr", null, el("th", null, "Zone"), el("th", null, "Key Tag"), el("th", null, "Alg"), el("th", null, "Digest Type"), el("th", null, "Digest Hex"), el("th", null, "Actions"))),
                el(
                  "tbody",
                  null,
                  ...rr.trust_anchors_ds.map((ta, i) =>
                    el(
                      "tr",
                      null,
                      el("td", { className: "mono" }, el("strong", null, ta.zone)),
                      el("td", { className: "mono" }, String(ta.key_tag)),
                      el("td", { className: "mono" }, String(ta.algorithm)),
                      el("td", { className: "mono" }, String(ta.digest_type)),
                      el("td", { className: "mono cell-sub", title: ta.digest_hex }, ta.digest_hex.length > 28 ? `${ta.digest_hex.slice(0, 28)}…` : ta.digest_hex),
                      el(
                        "td",
                        null,
                        el(
                          "div",
                          { className: "row-actions" },
                          el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit DS anchor", onClick: () => svOpenDsAnchorModal(ta, i) }, svgIcon("edit")),
                          el(
                            "button",
                            {
                              type: "button",
                              className: "icon-btn icon-btn-danger mutating-btn",
                              title: "Delete DS anchor",
                              onClick: () =>
                                openConfirmModal(
                                  `Delete DNSSEC DS anchor (${ta.zone}, key tag ${ta.key_tag})?`,
                                  "This custom DNSSEC trust anchor will be removed from the Safe-Rust recursor configuration.",
                                  "Delete Anchor",
                                  () => {
                                    mutateConfig((c) => { c.cluster_shared.ti_and_dns.dns_proxy.rust_recursor.trust_anchors_ds.splice(i, 1); });
                                    showToast(`DNSSEC DS anchor (${ta.zone}) deleted`, "", "info");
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

    root.appendChild(
      el(
        "section",
        { className: "card" },
        el("div", { className: "card-head" }, el("div", { className: "card-title" }, "Per-VLAN / Per-Subnet DNS Filtering Profiles"), el("button", { type: "button", className: "btn btn-sm btn-primary mutating-btn", onClick: () => svOpenDnsProfileModal(null, null) }, svgIcon("plus"), "Add DNS Profile")),
        dns.profiles.length === 0
          ? emptyState("No DNS profiles defined", "Configure per-subnet domain filtering and ECH strip policies for LAN, Guest, and Servers.")
          : enhanceInteractiveTable(
              el(
                "div",
                { className: "table-wrap" },
                el(
                  "table",
                  { className: "data-table" },
                  el("thead", null, el("tr", null, el("th", null, "ID"), el("th", null, "Client Subnets"), el("th", null, "Blocked Categories"), el("th", null, "Options / Objects"), el("th", null, "Actions"))),
                  el(
                    "tbody",
                    null,
                    ...dns.profiles.map((p, i) => {
                      const optsList = [
                        p.strip_ech_svcb ? "ECH-Strip" : "",
                        p.enable_dns_snoop_ip ? "DNS-Snoop" : "",
                      ].filter(Boolean);
                      const domCnt = (p.blocked_domain_objects?.length ?? 0) + (p.allowed_domain_objects?.length ?? 0);
                      const urlCnt = p.blocked_url_objects?.length ?? 0;
                      if (domCnt > 0) optsList.push(`Domains: -${p.blocked_domain_objects?.length ?? 0}/+${p.allowed_domain_objects?.length ?? 0}`);
                      if (urlCnt > 0) optsList.push(`URLs: -${urlCnt}`);
                      return el(
                        "tr",
                        null,
                        el("td", { className: "mono" }, el("strong", null, p.id)),
                        el("td", { className: "mono" }, p.source_cidrs.join(", ") || "catch-all"),
                        el("td", { className: "mono" }, p.block_categories.join(", ") || "—"),
                        el("td", { className: "cell-sub" }, optsList.join(" · ") || "—"),
                        el(
                          "td",
                          null,
                          el(
                            "div",
                            { className: "row-actions" },
                            el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit DNS profile", onClick: () => svOpenDnsProfileModal(p, i) }, svgIcon("edit")),
                            el(
                              "button",
                              {
                                type: "button",
                                className: "icon-btn icon-btn-danger mutating-btn",
                                title: "Delete DNS profile",
                                onClick: () =>
                                  openConfirmModal(
                                    `Delete DNS filtering profile "${p.id}"?`,
                                    `Protective DNS profile "${p.id}" will be removed from the candidate configuration.`,
                                    "Delete Profile",
                                    () => {
                                      mutateConfig((c) => { c.cluster_shared.ti_and_dns.dns_proxy.profiles.splice(i, 1); });
                                      showToast(`DNS profile "${p.id}" deleted`, "", "info");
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
              { searchPlaceholder: "Filter DNS profiles…" },
            ),
      ),
    );
  } else if (activeTab === "ebpf_posture") {
    const eb = cfg.cluster_shared.ebpf;
    const xdpSw = toggleSwitch("Enable eBPF XDP Early Filter (2-generation atomic swap)", eb.xdp_enabled, (v) =>
      mutateConfig((c) => { c.cluster_shared.ebpf.xdp_enabled = v; }, { renderWorkspace: false }),
    );
    const synSw = toggleSwitch("XDP SYN Cookie line-rate SYN flood protection", eb.xdp_syn_cookie, (v) =>
      mutateConfig((c) => { c.cluster_shared.ebpf.xdp_syn_cookie = v; }, { renderWorkspace: false }),
    );
    const rttSw = toggleSwitch("TC-BPF passive TCP RTT telemetry (clsact pref 250)", eb.tc_rtt_telemetry_enabled, (v) =>
      mutateConfig((c) => { c.cluster_shared.ebpf.tc_rtt_telemetry_enabled = v; }, { renderWorkspace: false }),
    );
    const pwruSw = toggleSwitch("Allow diagnostic eBPF pwru tracer (<= 30s)", eb.pwru_tracer_enabled, (v) =>
      mutateConfig((c) => { c.cluster_shared.ebpf.pwru_tracer_enabled = v; }, { renderWorkspace: false }),
    );
    const xdpIfIn = textInput(eb.xdp_interfaces.join(", "), "wan0, wan1");
    const rttIfIn = textInput(eb.tc_rtt_interfaces.join(", "), "wan0, lan0");
    const pwruTtlIn = numberInput(eb.pwru_max_ttl_sec, 1, 30);

    const ebpfKpiSlot = el("div");
    const ebpfRttSlot = el("div");
    const renderEbpfLive = () => {
      clearEl(ebpfKpiSlot);
      clearEl(ebpfRttSlot);
      const liveDp = appState.runtime?.dataplane;
      const rttSamples = liveDp?.tc_rtt_samples ?? [];
      ebpfKpiSlot.appendChild(
        el(
          "div",
          { className: "kpi-grid" },
          el("div", { className: "kpi-card" }, el("div", { className: "kpi-label" }, "XDP Generation / NICs"), el("div", { className: "kpi-value" }, liveDp?.xdp_active_gen !== null && liveDp?.xdp_active_gen !== undefined ? `Gen #${liveDp.xdp_active_gen}` : "OFF"), el("div", { className: "kpi-meta" }, `Attached interfaces: ${liveDp?.xdp_attached_ifaces ?? 0}`)),
          el("div", { className: "kpi-card" }, el("div", { className: "kpi-label" }, "XDP Pass / Drop v4"), el("div", { className: "kpi-value" }, `${liveDp?.xdp_pass_packets ?? 0} / ${liveDp?.xdp_drop_v4_packets ?? 0}`), el("div", { className: "kpi-meta" }, `Drop v6: ${liveDp?.xdp_drop_v6_packets ?? 0} · Frag pass: ${liveDp?.xdp_frag_pass_packets ?? 0}`)),
          el("div", { className: "kpi-card" }, el("div", { className: "kpi-label" }, "TC-BPF Passive RTT"), el("div", { className: "kpi-value" }, `${rttSamples.length} flows`), el("div", { className: "kpi-meta" }, rttSamples.length > 0 ? `Avg ${(rttSamples.reduce((a, s) => a + s.rtt_us, 0) / rttSamples.length / 1000).toFixed(2)} ms` : "No samples yet")),
          el("div", { className: "kpi-card" }, el("div", { className: "kpi-label" }, "Posture Quarantine / SSF"), el("div", { className: "kpi-value" }, String(appState.runtime?.posture_quarantine_count ?? 0)), el("div", { className: "kpi-meta" }, `Processed SSF JTIs: ${appState.runtime?.ssf_seen_jtis_count ?? 0}`)),
        ),
      );
      const rttValues = rttSamples.map((s) => s.rtt_us).sort((a, b) => a - b);
      const minMs = rttValues.length > 0 ? (rttValues[0] / 1000).toFixed(2) : "—";
      const medMs = rttValues.length > 0 ? (rttValues[Math.floor(rttValues.length / 2)] / 1000).toFixed(2) : "—";
      const maxMs = rttValues.length > 0 ? (rttValues[rttValues.length - 1] / 1000).toFixed(2) : "—";
      ebpfRttSlot.appendChild(
        el(
          "section",
          { className: "card form-stack" },
          el(
            "div",
            { className: "card-head" },
            el("div", { className: "card-title" }, svgIcon("activity"), "Passive eBPF TCP Handshake RTT Telemetry (TC clsact)"),
            el(
              "div",
              { className: "inline-status-row" },
              badge(`Samples: ${rttSamples.length}`, "mono"),
              badge(`Min/Med/Max: ${minMs} / ${medMs} / ${maxMs} ms`, "primary"),
            ),
          ),
          rttSamples.length === 0
            ? el("p", { className: "muted" }, "No passive TC-BPF TCP RTT samples recorded yet. Enable TC-BPF passive TCP RTT telemetry on active interfaces.")
            : el(
                "div",
                { className: "table-wrap" },
                el(
                  "table",
                  { className: "data-table" },
                  el("thead", null, el("tr", null, el("th", null, "Client"), el("th", null, "Server"), el("th", null, "Handshake RTT"), el("th", null, "Health"))),
                  el(
                    "tbody",
                    null,
                    ...rttSamples.slice(-40).reverse().map((s) => {
                      const ms = s.rtt_us / 1000;
                      const variant = ms > 150 ? "danger" : ms > 50 ? "warn" : "success";
                      return el(
                        "tr",
                        null,
                        el("td", { className: "mono" }, `${s.client_ip}:${s.client_port}`),
                        el("td", { className: "mono" }, `${s.server_ip}:${s.server_port}`),
                        el("td", { className: "mono" }, `${ms.toFixed(2)} ms (${s.rtt_us} µs)`),
                        el("td", null, badge(ms > 150 ? "High" : ms > 50 ? "Elevated" : "Optimal", variant)),
                      );
                    }),
                  ),
                ),
              ),
        ),
      );
    };
    renderEbpfLive();
    setWorkspaceLiveUpdater((topics) => {
      if (topics.has("runtime")) renderEbpfLive();
    });
    root.appendChild(ebpfKpiSlot);
    root.appendChild(ebpfRttSlot);

    root.appendChild(
      el(
        "section",
        { className: "card form-stack" },
        el("div", { className: "card-title" }, "eBPF / XDP Acceleration (P2)"),
        el("div", { className: "form-grid-2" }, xdpSw.root, synSw.root, rttSw.root, pwruSw.root),
        el("div", { className: "form-grid" }, fieldWrap("XDP Interfaces", xdpIfIn), fieldWrap("TC RTT Interfaces", rttIfIn), fieldWrap("Max pwru TTL (1..30s)", pwruTtlIn)),
        el(
          "div",
          null,
          el(
            "button",
            {
              type: "button",
              className: "btn btn-sm btn-secondary mutating-btn",
              onClick: () => {
                mutateConfig((c) => {
                  c.cluster_shared.ebpf.xdp_enabled = xdpSw.input.checked;
                  c.cluster_shared.ebpf.xdp_syn_cookie = synSw.input.checked;
                  c.cluster_shared.ebpf.tc_rtt_telemetry_enabled = rttSw.input.checked;
                  c.cluster_shared.ebpf.pwru_tracer_enabled = pwruSw.input.checked;
                  c.cluster_shared.ebpf.xdp_interfaces = parseCsvList(xdpIfIn.value);
                  c.cluster_shared.ebpf.tc_rtt_interfaces = parseCsvList(rttIfIn.value);
                  c.cluster_shared.ebpf.pwru_max_ttl_sec = Math.max(1, Math.min(30, Number.parseInt(pwruTtlIn.value, 10) || 30));
                }, { renderWorkspace: false });
                showToast("eBPF / XDP settings saved to candidate (unapplied)", "", "success");
              },
            },
            "Save eBPF / XDP",
          ),
        ),
      ),
    );

    const xp = cfg.cluster_shared.xdr_posture;
    const xpEnSw = toggleSwitch("Enable Continuous Device Posture Gate & OpenID SSF / CAEP", xp.enabled, (v) =>
      mutateConfig((c) => { c.cluster_shared.xdr_posture.enabled = v; }, { renderWorkspace: false }),
    );
    const xpFeedIn = textInput(xp.feed_url, "https://idp.corp.internal/posture/feed.json");
    const xpPullVrfIn = textInput(xp.pull_vrf, "vrf-mgmt");
    const xpSsfUrl = textInput(xp.ssf_poll_url, "https://idp.corp.internal/ssf/poll");
    const xpIssIn = textInput(xp.ssf_issuer, "https://idp.corp.internal");
    const xpAudIn = textInput(xp.ssf_audience, "rust-ngfw-node");
    const xpStreamAIn = textInput(xp.ssf_stream_id_node_a ?? "", "optional stream ID (Node A)");
    const xpStreamBIn = textInput(xp.ssf_stream_id_node_b ?? "", "optional stream ID (Node B)");
    const xpPollIn = numberInput(xp.poll_interval_sec, 5, 3600);
    const xpMaxAgeIn = numberInput(xp.max_age_sec, 30, 86400);
    const xpEdIn = textInput(xp.ed25519_pubkey_b64, "Base64 Ed25519 pubkey");
    const xpMlIn = textInput(xp.mldsa65_pubkey_b64, "Base64 ML-DSA-65 pubkey");
    const xpBlastIn = numberInput(xp.blast_radius_max_quarantine_percent, 1, 50);
    const xpStaleSel = selectInput([{ value: "restricted", label: "Restricted" }, { value: "fail_closed", label: "Fail-Closed" }], xp.on_stale_new_sessions);
    const xpRemIn = textInput(xp.remediation_allowlist.join(", "), "10.0.50.10/32");

    root.appendChild(
      el(
        "section",
        { className: "card form-stack" },
        el("div", { className: "card-title" }, "XDR Device Posture & OpenID SSF / CAEP"),
        xpEnSw.root,
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Signed Posture Feed URL", xpFeedIn),
          fieldWrap("Pull VRF (egress)", xpPullVrfIn),
          fieldWrap("OpenID SSF Poll URL", xpSsfUrl),
          fieldWrap("SSF Issuer", xpIssIn),
          fieldWrap("SSF Audience", xpAudIn),
          fieldWrap("SSF Stream ID (Node A)", xpStreamAIn),
          fieldWrap("SSF Stream ID (Node B)", xpStreamBIn),
          fieldWrap("Poll Interval (sec)", xpPollIn),
          fieldWrap("Max Feed Age (sec)", xpMaxAgeIn),
          fieldWrap("Ed25519 Public Key (B64)", xpEdIn),
          fieldWrap("ML-DSA-65 Public Key (B64)", xpMlIn),
          fieldWrap("Blast-Radius Max Quarantine (%)", xpBlastIn),
          fieldWrap("On Stale Feed", xpStaleSel),
          fieldWrap("Remediation Allowlist (CIDR)", xpRemIn),
        ),
        el(
          "div",
          null,
          el(
            "button",
            {
              type: "button",
              className: "btn btn-sm btn-secondary mutating-btn",
              onClick: () => {
                mutateConfig((c) => {
                  const x = c.cluster_shared.xdr_posture;
                  x.enabled = xpEnSw.input.checked;
                  x.feed_url = xpFeedIn.value.trim();
                  x.pull_vrf = xpPullVrfIn.value.trim() || "vrf-mgmt";
                  x.ssf_poll_url = xpSsfUrl.value.trim();
                  x.ssf_issuer = xpIssIn.value.trim();
                  x.ssf_audience = xpAudIn.value.trim();
                  x.ssf_stream_id_node_a = xpStreamAIn.value.trim();
                  x.ssf_stream_id_node_b = xpStreamBIn.value.trim();
                  x.poll_interval_sec = parseIntOr(xpPollIn.value, 60);
                  x.max_age_sec = parseIntOr(xpMaxAgeIn.value, 600);
                  x.ed25519_pubkey_b64 = xpEdIn.value.trim();
                  x.mldsa65_pubkey_b64 = xpMlIn.value.trim();
                  x.blast_radius_max_quarantine_percent = Number.parseInt(xpBlastIn.value, 10) || 5;
                  x.on_stale_new_sessions = xpStaleSel.value as PostureStaleAction;
                  x.remediation_allowlist = parseCsvList(xpRemIn.value);
                }, { renderWorkspace: false });
                showToast("XDR Posture / SSF settings saved to candidate (unapplied)", "", "success");
              },
            },
            "Save XDR Posture",
          ),
        ),
      ),
    );
  }
}

// ==================== VPN & HA CLUSTER VIEW ====================

export interface VpnHaActions {
  refreshStatus: () => Promise<void>;
  refreshVpnRuntime: () => Promise<void>;
  refreshSecrets: () => Promise<void>;
}

function svFmtBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

function svFmtHandshakeAge(unixSec: number | null | undefined): { label: string; kind: "success" | "warn" | "neutral" } {
  if (!unixSec || unixSec <= 0) return { label: "Never", kind: "neutral" };
  const ageSec = Math.max(0, Math.floor(Date.now() / 1000) - unixSec);
  if (ageSec < 60) return { label: `${ageSec}s ago`, kind: "success" };
  if (ageSec < 180) return { label: `${Math.floor(ageSec / 60)}m ${ageSec % 60}s ago`, kind: "success" };
  if (ageSec < 3600) return { label: `${Math.floor(ageSec / 60)}m ago`, kind: "warn" };
  if (ageSec < 86400) return { label: `${Math.floor(ageSec / 3600)}h ago`, kind: "neutral" };
  return { label: `${Math.floor(ageSec / 86400)}d ago`, kind: "neutral" };
}

function svCopyText(text: string, label: string): void {
  if (!navigator.clipboard) {
    showToast("Clipboard unavailable", "Select and copy the text manually.", "warn");
    return;
  }
  void navigator.clipboard.writeText(text).then(
    () => showToast(`${label} copied`, "", "success"),
    () => showToast("Copy failed", "Select and copy the text manually.", "warn"),
  );
}

function svRenderSecretRefChips(targetInput: HTMLInputElement): HTMLElement | null {
  if (appState.secretsList.length === 0) return null;
  return el(
    "div",
    { className: "row-actions" },
    el("span", { className: "cell-sub" }, "Vault refs:"),
    ...appState.secretsList.slice(0, 8).map((sec) =>
      el(
        "button",
        {
          type: "button",
          className: "btn btn-xs btn-secondary mono",
          onClick: () => {
            targetInput.value = `secret:${sec.name}`;
          },
        },
        `secret:${sec.name}`,
      ),
    ),
  );
}

function svOpenSecretsVaultModal(actions: VpnHaActions): void {
  const nameIn = textInput("", "e.g. wg0_private_key or ipsec_hq_psk");
  const valIn = el("input", {
    type: "password",
    className: "input mono",
    autocomplete: "off",
    placeholder: "Write-only secret value (max 8 KiB, never displayed again)",
  });
  const tableHost = el("div", { className: "form-stack" });

  const renderList = () => {
    clearEl(tableHost);
    const items = appState.secretsList;
    if (items.length === 0) {
      tableHost.appendChild(emptyState("Secrets Vault is empty", "Store WireGuard private keys, IPsec PSKs, or BGP passwords as write-only secret:<name> entries."));
      return;
    }
    tableHost.appendChild(
      el(
        "div",
        { className: "table-wrap" },
        el(
          "table",
          { className: "data-table" },
          el(
            "thead",
            null,
            el("tr", null, el("th", null, "Secret Reference"), el("th", null, "Size"), el("th", null, "Modified (UTC)"), el("th", null, "Actions")),
          ),
          el(
            "tbody",
            null,
            ...items.map((item) => {
              const refStr = `secret:${item.name}`;
              const mtime =
                item.modified_unix > 0
                  ? new Date(item.modified_unix * 1000).toISOString().replace("T", " ").slice(0, 19)
                  : "—";
              return el(
                "tr",
                null,
                el("td", { className: "mono" }, el("strong", null, refStr)),
                el("td", { className: "mono" }, `${item.size_bytes} B`),
                el("td", { className: "mono cell-sub" }, mtime),
                el(
                  "td",
                  null,
                  el(
                    "div",
                    { className: "row-actions" },
                    el(
                      "button",
                      { type: "button", className: "btn btn-xs btn-secondary", onClick: () => svCopyText(refStr, refStr) },
                      "Copy Ref",
                    ),
                    bindAsyncButton(
                      el("button", { type: "button", className: "btn btn-xs btn-danger-outline mutating-btn" }, "Delete"),
                      async () => {
                        const res = await apiFetch("/api/v1/secrets/delete", "POST", { name: item.name });
                        const txt = await res.text();
                        if (!res.ok) {
                          showToast("Failed to delete secret", txt, "error");
                          return;
                        }
                        showToast(`Secret "${item.name}" deleted`, "", "info");
                        await actions.refreshSecrets();
                        renderList();
                      },
                    ),
                  ),
                ),
              );
            }),
          ),
        ),
      ),
    );
    syncMutatingControls(isUiReadOnly(), canEmergencyPromoteHa());
  };

  openModal({
    title: "Write-Only Secrets Vault (/run/firewall-secrets)",
    subtitle: "Secret values are stored with 0600 permissions and never returned over HTTP",
    wide: true,
    hideFooter: true,
    renderBody: (box) => {
      renderList();
      box.appendChild(
        el(
          "div",
          { className: "form-stack" },
          el(
            "div",
            { className: "form-grid-2" },
            fieldWrap("Secret Name ([A-Za-z0-9._-]) *", nameIn),
            fieldWrap("Secret Value (write-only) *", valIn),
          ),
          el(
            "div",
            { className: "row-actions" },
            bindAsyncButton(
              el("button", { type: "button", className: "btn btn-sm btn-primary mutating-btn" }, svgIcon("lock"), "Store / Update Secret"),
              async () => {
                const name = nameIn.value.trim();
                const value = valIn.value;
                if (!/^[A-Za-z0-9._-]{1,64}$/.test(name)) {
                  showModalError("Secret name must be 1..64 ASCII letters, digits, '.', '_' or '-'.");
                  return;
                }
                if (!value.trim()) {
                  showModalError("Enter a non-empty secret value.");
                  return;
                }
                const res = await apiFetch("/api/v1/secrets", "POST", { name, value });
                const txt = await res.text();
                if (!res.ok) {
                  showModalError(`Failed to store secret: ${txt}`);
                  return;
                }
                nameIn.value = "";
                valIn.value = "";
                showToast(`Stored secret:${name}`, "", "success");
                await actions.refreshSecrets();
                renderList();
              },
            ),
            bindAsyncButton(
              el("button", { type: "button", className: "btn btn-sm btn-secondary" }, svgIcon("refresh"), "Refresh"),
              async () => {
                await actions.refreshSecrets();
                renderList();
              },
            ),
          ),
          tableHost,
        ),
      );
    },
  });
}

export function renderVpnHaView(root: HTMLElement, actions: VpnHaActions): void {
  clearEl(root);
  const cfg = appState.workingConfig;
  const activeTab = appState.subTabs.vpn_ha || "wireguard";

  root.appendChild(
    el(
      "div",
      { className: "page-header" },
      el(
        "div",
        null,
        el("h2", { className: "page-title" }, "VPN (WireGuard / Rosenpass / IPsec) & HA Cluster"),
        el("p", { className: "page-sub" }, "Post-quantum WireGuard + Rosenpass VPN tunnels, Site-to-Site IPsec XFRM, live GENL/VICI telemetry, and Active/Passive HA"),
      ),
      el(
        "div",
        { className: "page-actions" },
        el(
          "button",
          {
            type: "button",
            className: "btn btn-sm btn-secondary",
            onClick: () => {
              void actions.refreshVpnRuntime();
              void actions.refreshSecrets();
            },
          },
          svgIcon("refresh"),
          "Refresh VPN Runtime",
        ),
        el(
          "button",
          {
            type: "button",
            className: "btn btn-sm btn-secondary",
            onClick: () => svOpenSecretsVaultModal(actions),
          },
          svgIcon("lock"),
          `Secrets Vault (${appState.secretsList.length})`,
        ),
      ),
    ),
  );

  const wgIfaces = cfg.node_local.interfaces
    .map((iface, idx) => ({ iface, idx }))
    .filter((x) => x.iface.kind === "wireguard");

  root.appendChild(
    subtabBar(
      [
        { id: "wireguard", label: "WireGuard + Rosenpass PQC", count: wgIfaces.length },
        { id: "ipsec", label: "IPsec (strongSwan XFRM)", count: cfg.cluster_shared.ipsec.tunnels.length },
        { id: "ha", label: "HA Cluster & Force-Promote" },
      ],
      activeTab,
      (id) => {
        setSubTab("vpn_ha", id);
        if (id === "wireguard" || id === "ipsec") {
          void actions.refreshVpnRuntime();
          void actions.refreshSecrets();
        }
      },
    ),
  );

  if (activeTab === "wireguard") {
    const openWgTunnelModal = (existingIdx: number | null) => {
      const existing = existingIdx !== null ? cfg.node_local.interfaces[existingIdx] : null;
      const wg = existing?.wireguard;
      const nameIn = textInput(existing?.name ?? `wg${wgIfaces.length}`, "wg0");
      const zoneSel = selectInput(
        [{ value: "", label: "— no zone —" }, ...cfg.cluster_shared.zones.map((z) => ({ value: z.name, label: z.name }))],
        existing?.zone ?? cfg.cluster_shared.zones[0]?.name ?? "",
      );
      const addrIn = textInput((existing?.node_addresses ?? ["10.200.0.1/24"]).join(", "));
      const portIn = numberInput(wg?.listen_port ?? 51820, 1, 65535);
      const fwmarkIn = numberInput(wg?.fwmark ?? 0, 0, 65535);
      const keyRefIn = textInput(wg?.private_key_ref ?? "", "secret:wg0_private_key");
      const snatVipIn = textInput(wg?.external_snat_vip ?? "", "Floating VIP in HA (opt.)");
      const egressIn = textInput(wg?.egress_wan_interface ?? "", "wan0 (opt.)");
      const rpSw = toggleSwitch("Enable post-quantum PSK rotation via Rosenpass", wg?.rosenpass_enabled ?? false);
      const keyGenNotice = el("div", { className: "cell-sub mono" });

      openDrawer({
        title: existing ? `WireGuard Tunnel ${existing.name}` : "New WireGuard Tunnel",
        wide: true,
        renderBody: (box) => {
          box.appendChild(
            el(
              "div",
              { className: "form-grid" },
              fieldWrap("Interface Name *", nameIn),
              fieldWrap("Security Zone", zoneSel),
              fieldWrap("Tunnel IP Addresses (CIDR)", addrIn),
              fieldWrap("UDP Listen Port *", portIn),
              fieldWrap("FWMark (Multi-WAN)", fwmarkIn),
              fieldWrap(
                "Private Key Reference (write-only)",
                keyRefIn,
                "Use secret:<name> from Secrets Vault or generate a fresh X25519 keypair below",
              ),
              fieldWrap("External SNAT VIP (for HA)", snatVipIn),
              fieldWrap("Egress WAN Interface", egressIn),
            ),
          );
          const chips = svRenderSecretRefChips(keyRefIn);
          if (chips) box.appendChild(chips);
          box.appendChild(
            el(
              "div",
              { className: "row-actions" },
              bindAsyncButton(
                el("button", { type: "button", className: "btn btn-xs btn-secondary mutating-btn" }, svgIcon("lock"), "Generate X25519 Server Key -> Vault"),
                async () => {
                  const ifName = (nameIn.value.trim() || "wg0").replace(/[^A-Za-z0-9._-]/g, "_");
                  const secretName = `${ifName}_private_key`;
                  const res = await apiFetch("/api/v1/vpn/wireguard/keygen", "POST", {
                    store_secret_name: secretName,
                  });
                  const txt = await res.text();
                  if (!res.ok) {
                    showModalError(`Keygen failed: ${txt}`);
                    return;
                  }
                  const mat = JSON.parse(txt) as WgGeneratedMaterialPayload;
                  if (mat.secret_ref) keyRefIn.value = mat.secret_ref;
                  keyGenNotice.textContent = `Stored ${mat.secret_ref ?? `secret:${secretName}`} · Server Public Key: ${mat.server_public_key_b64 ?? "—"}`;
                  showToast(`Generated WireGuard key -> ${mat.secret_ref ?? secretName}`, "", "success");
                  await actions.refreshSecrets();
                },
              ),
            ),
          );
          box.appendChild(keyGenNotice);
          box.appendChild(rpSw.root);
        },
        onSubmit: () => {
          const name = nameIn.value.trim();
          if (!name) {
            showModalError("Enter a WireGuard interface name (e.g. wg0).");
            return false;
          }
          const dupIface = appState.workingConfig.node_local.interfaces.some(
            (iface, i) => iface.name === name && i !== existingIdx,
          );
          if (dupIface) {
            showModalError(`Interface "${name}" already exists.`);
            return false;
          }
          if (!zoneSel.value) {
            showModalError("WireGuard interfaces require an assigned Security Zone (PolicyIr invariant).");
            return false;
          }
          if (rpSw.input.checked && (wg?.peers ?? []).some((p) => !p.rosenpass_peer_id || !/^[A-Za-z0-9_-]{1,64}$/.test(p.rosenpass_peer_id))) {
            showModalError("All existing peers must have a valid Rosenpass Peer ID (A-Za-z0-9_-) before enabling Rosenpass.");
            return false;
          }
          const next = existing ? JSON.parse(JSON.stringify(existing)) : makeDefaultInterface(name);
          next.name = name;
          next.kind = "wireguard";
          next.zone = zoneSel.value || null;
          next.node_addresses = parseCsvList(addrIn.value);
          next.mtu = existing?.mtu ?? 1420;
          next.wireguard = {
            listen_port: Number.parseInt(portIn.value, 10) || 51820,
            fwmark: Number.parseInt(fwmarkIn.value, 10) || 0,
            rosenpass_enabled: rpSw.input.checked,
            private_key_ref: keyRefIn.value.trim() || null,
            external_snat_vip: snatVipIn.value.trim() || null,
            egress_wan_interface: egressIn.value.trim() || null,
            peers: wg?.peers ?? [],
          };
          mutateConfig((c) => {
            if (existing && existingIdx !== null && existing.name !== name) {
              renameInterfaceAcrossConfig(c, existing.name, name);
            }
            if (existingIdx !== null) c.node_local.interfaces[existingIdx] = next;
            else c.node_local.interfaces.push(next);
          });
          showToast(`WireGuard tunnel ${name} saved`, "", "success");
        },
      });
    };

    const openPeerModal = (ifaceIdx: number, existingPeer: WireguardPeerConfig | null, peerIdx: number | null) => {
      const parentRpEnabled = Boolean(cfg.node_local.interfaces[ifaceIdx]?.wireguard?.rosenpass_enabled);
      const pubIn = textInput(existingPeer?.public_key_b64 ?? "", "Base64 Curve25519 Public Key (44 chars)");
      const epIn = textInput(existingPeer?.endpoint ?? "", "203.0.113.10:51820 (opt.)");
      const allowIn = textInput((existingPeer?.allowed_ips ?? ["10.200.0.2/32"]).join(", "));
      const kaIn = numberInput(existingPeer?.persistent_keepalive_sec ?? 25, 0, 600);
      const rpPeerIn = textInput(
        existingPeer?.rosenpass_peer_id ?? "",
        parentRpEnabled ? "Required when Rosenpass enabled (e.g. branch-01)" : "Rosenpass peer ID (opt.)",
      );
      openDrawer({
        title: existingPeer ? "Edit WireGuard Peer" : "Add WireGuard Peer",
        renderBody: (box) => {
          box.appendChild(
            el(
              "div",
              { className: "form-stack" },
              fieldWrap("Public Key (Base64) *", pubIn),
              fieldWrap("Endpoint (ip:port)", epIn),
              fieldWrap("Allowed IPs (comma-separated CIDR) *", allowIn),
              fieldWrap("Persistent Keepalive (sec)", kaIn),
              fieldWrap(
                parentRpEnabled ? "Rosenpass Peer ID (PQC) *" : "Rosenpass Peer ID (PQC)",
                rpPeerIn,
                parentRpEnabled ? "Mandatory (1..64 chars [A-Za-z0-9_-]) — fail-closed when Rosenpass is enabled" : undefined,
              ),
            ),
          );
        },
        onSubmit: () => {
          if (!pubIn.value.trim()) {
            showModalError("Enter a WireGuard peer Base64 Public Key.");
            return false;
          }
          const rpId = rpPeerIn.value.trim();
          if (parentRpEnabled && !rpId) {
            showModalError("Rosenpass Peer ID is mandatory when Rosenpass PQC rotation is enabled on this tunnel.");
            return false;
          }
          if (rpId && !/^[A-Za-z0-9_-]{1,64}$/.test(rpId)) {
            showModalError("Rosenpass Peer ID must be 1..64 ASCII letters, digits, '_' or '-'.");
            return false;
          }
          const peer: WireguardPeerConfig = {
            public_key_b64: pubIn.value.trim(),
            endpoint: epIn.value.trim() || null,
            allowed_ips: parseCsvList(allowIn.value),
            persistent_keepalive_sec: parseIntOr(kaIn.value, 0),
            rosenpass_peer_id: rpId || null,
          };
          mutateConfig((c) => {
            const wg = c.node_local.interfaces[ifaceIdx]?.wireguard;
            if (!wg) return;
            if (peerIdx !== null) wg.peers[peerIdx] = peer;
            else wg.peers.push(peer);
          });
        },
      });
    };

    const openProvisionClientModal = (ifaceIdx: number) => {
      const targetIface = cfg.node_local.interfaces[ifaceIdx];
      const wg = targetIface?.wireguard;
      if (!targetIface || !wg) return;
      const rtDev = appState.vpnRuntime?.wireguard.find((d) => d.ifname === targetIface.name);
      const nextPeerNum = wg.peers.length + 2;
      const baseSubnet = (targetIface.node_addresses[0] ?? "10.200.0.1/24").split("/")[0] ?? "10.200.0.1";
      const octets = baseSubnet.split(".");
      const defaultClientIp =
        octets.length === 4 ? `${octets[0]}.${octets[1]}.${octets[2]}.${Math.min(254, nextPeerNum)}/32` : "10.200.0.2/32";
      const defaultEndpoint = wg.external_snat_vip
        ? `${wg.external_snat_vip}:${wg.listen_port}`
        : `${window.location.hostname || "vpn.example.com"}:${wg.listen_port}`;

      const clientNameIn = textInput(`client-${wg.peers.length + 1}`, "laptop-alice");
      const clientAddrIn = textInput(defaultClientIp, "10.200.0.2/32");
      const endpointIn = textInput(defaultEndpoint, "vpn.example.com:51820");
      const clientAllowedIn = textInput("0.0.0.0/0, ::/0", "0.0.0.0/0, ::/0 or corporate CIDRs");
      const dnsIn = textInput(baseSubnet, "10.200.0.1 (opt.)");
      const kaIn = numberInput(25, 0, 600);
      const pskSw = toggleSwitch("Generate 256-bit PresharedKey (added to client .conf)", false);
      const rpPeerIn = textInput(
        wg.rosenpass_enabled ? `client-${wg.peers.length + 1}` : "",
        wg.rosenpass_enabled ? "Required Rosenpass Peer ID" : "Optional Rosenpass Peer ID",
      );

      openDrawer({
        title: `Provision WireGuard Client on ${targetIface.name}`,
        subtitle: "Generates an ephemeral X25519 client keypair on the appliance, adds the peer to candidate config, and displays a one-time .conf & Strict-CSP SVG QR code",
        wide: true,
        submitLabel: "Generate Client .conf & QR",
        renderBody: (box) => {
          box.appendChild(
            el(
              "div",
              { className: "form-grid" },
              fieldWrap("Client Profile Name *", clientNameIn),
              fieldWrap("Client Tunnel IP (CIDR) *", clientAddrIn),
              fieldWrap("Server Public Endpoint (host:port)", endpointIn),
              fieldWrap("Client AllowedIPs *", clientAllowedIn),
              fieldWrap("Client DNS Servers (opt.)", dnsIn),
              fieldWrap("Persistent Keepalive (sec)", kaIn),
              wg.rosenpass_enabled ? fieldWrap("Rosenpass Peer ID (PQC) *", rpPeerIn) : null,
            ),
          );
          box.appendChild(pskSw.root);
          if (!rtDev?.public_key_b64) {
            box.appendChild(
              el(
                "div",
                { className: "alert-row alert-row-info" },
                "If this tunnel does not yet have a stored server key in the Secrets Vault, the backend will attempt to derive it; otherwise <SERVER_PUBLIC_KEY> will be used as a placeholder.",
              ),
            );
          }
        },
        onSubmit: async () => {
          const clientName = clientNameIn.value.trim().replace(/[^A-Za-z0-9._-]/g, "-") || "wg-client";
          const clientAddr = clientAddrIn.value.trim();
          if (!clientAddr) {
            showModalError("Enter a client tunnel IP CIDR (e.g. 10.200.0.2/32).");
            return false;
          }
          const rpId = rpPeerIn.value.trim();
          if (wg.rosenpass_enabled && !/^[A-Za-z0-9_-]{1,64}$/.test(rpId)) {
            showModalError("Valid Rosenpass Peer ID (1..64 ASCII letters, digits, '_' or '-') is required.");
            return false;
          }
          const res = await apiFetch("/api/v1/vpn/wireguard/keygen", "POST", {
            generate_client_keypair: true,
            generate_psk: pskSw.input.checked,
            tunnel_interface: targetIface.name,
          });
          const txt = await res.text();
          if (!res.ok) {
            showModalError(`WireGuard client keygen failed: ${txt}`);
            return false;
          }
          const mat = JSON.parse(txt) as WgGeneratedMaterialPayload;
          if (!mat.client_private_key_b64 || !mat.client_public_key_b64) {
            showModalError("Backend did not return a client X25519 keypair.");
            return false;
          }
          const peer: WireguardPeerConfig = {
            public_key_b64: mat.client_public_key_b64,
            endpoint: null,
            allowed_ips: parseCsvList(clientAddr),
            persistent_keepalive_sec: parseIntOr(kaIn.value, 25),
            rosenpass_peer_id: rpId || null,
          };
          mutateConfig((c) => {
            c.node_local.interfaces[ifaceIdx]?.wireguard?.peers.push(peer);
          });

          const serverPub = mat.server_public_key_b64 || rtDev?.public_key_b64 || "<SERVER_PUBLIC_KEY>";
          const confLines = [
            "[Interface]",
            `PrivateKey = ${mat.client_private_key_b64}`,
            `Address = ${clientAddr}`,
          ];
          if (dnsIn.value.trim()) confLines.push(`DNS = ${dnsIn.value.trim()}`);
          confLines.push(
            "",
            "[Peer]",
            `PublicKey = ${serverPub}`,
          );
          if (mat.preshared_key_b64) confLines.push(`PresharedKey = ${mat.preshared_key_b64}`);
          if (endpointIn.value.trim()) confLines.push(`Endpoint = ${endpointIn.value.trim()}`);
          confLines.push(`AllowedIPs = ${clientAllowedIn.value.trim() || "0.0.0.0/0, ::/0"}`);
          const ka = parseIntOr(kaIn.value, 25);
          if (ka > 0) confLines.push(`PersistentKeepalive = ${ka}`);
          const confText = `${confLines.join("\n")}\n`;
          const qr = renderQrCodeSvg(confText);

          window.setTimeout(() => {
            openOneTimeSecretModal({
              title: `WireGuard Client Profile: ${clientName} (${targetIface.name})`,
              subtitle: "Peer added to candidate config — remember to apply policy with Commit-Confirm!",
              warning: "One-time view: the client PrivateKey is never stored on the firewall. Save the .conf file or scan the QR code now.",
              renderSecrets: (box) => {
                if (serverPub === "<SERVER_PUBLIC_KEY>") {
                  box.appendChild(
                    el(
                      "div",
                      { className: "alert-row alert-row-warn" },
                      "Server public key was unavailable (generate a server key into Secrets Vault first or replace <SERVER_PUBLIC_KEY> manually).",
                    ),
                  );
                }
                if (qr) {
                  box.appendChild(
                    el(
                      "div",
                      { className: "qr-wrap" },
                      qr.svg,
                    ),
                  );
                }
                box.appendChild(el("pre", { className: "code-block mono" }, confText));
                box.appendChild(
                  el(
                    "div",
                    { className: "row-actions" },
                    el(
                      "button",
                      { type: "button", className: "btn btn-sm btn-primary", onClick: () => svCopyText(confText, `${clientName}.conf`) },
                      "Copy .conf",
                    ),
                    el(
                      "button",
                      {
                        type: "button",
                        className: "btn btn-sm btn-secondary",
                        onClick: () => triggerDownload(`${clientName}-${targetIface.name}.conf`, confText, "text/plain"),
                      },
                      svgIcon("download"),
                      `Download ${clientName}.conf`,
                    ),
                    qr
                      ? el(
                          "button",
                          {
                            type: "button",
                            className: "btn btn-sm btn-secondary",
                            onClick: () => triggerDownload(`${clientName}-${targetIface.name}-qr.svg`, qr.svgMarkup, "image/svg+xml"),
                          },
                          svgIcon("download"),
                          "Download QR .svg",
                        )
                      : null,
                  ),
                );
              },
            });
          }, 0);
          showToast(`Client peer "${clientName}" added to ${targetIface.name}`, "", "success");
          return true;
        },
      });
    };

    const wgListSlot = el("div", { className: "form-stack" });

    const renderWgCards = () => {
      clearEl(wgListSlot);
      const rtDevices = appState.vpnRuntime?.wireguard ?? [];
      const rtByName = new Map<string, WgDeviceRuntimeDto>();
      for (const d of rtDevices) rtByName.set(d.ifname, d);

      const wgCard = el(
        "section",
        { className: "card form-stack" },
        el(
          "div",
          { className: "card-head" },
          el("div", { className: "card-title" }, "WireGuard & PQC Rosenpass Tunnels (Live GENL Runtime)"),
          el(
            "button",
            { type: "button", className: "btn btn-sm btn-primary mutating-btn", onClick: () => openWgTunnelModal(null) },
            svgIcon("plus"),
            "Create WireGuard Tunnel",
          ),
        ),
      );
      if (wgIfaces.length === 0) {
        wgCard.appendChild(emptyState("No WireGuard tunnels", "Create a kernel WireGuard interface with post-quantum PSK rotation via Rosenpass."));
      } else {
        for (const { iface, idx } of wgIfaces) {
          const wg = iface.wireguard;
          const rtDev = rtByName.get(iface.name);
          const rtPeerMap = new Map(rtDev?.peers.map((p) => [p.public_key_b64, p]) ?? []);
          const serverPub = rtDev?.public_key_b64 ?? null;

          wgCard.appendChild(
            el(
              "div",
              { className: "sub-panel form-stack" },
              el(
                "div",
                { className: "card-head" },
                el(
                  "div",
                  { className: "card-title" },
                  iface.name,
                  badge(`UDP :${rtDev?.listen_port || wg?.listen_port || 51820}`, "mono"),
                  badge(wg?.rosenpass_enabled ? "Rosenpass PQC" : "Classic WG", wg?.rosenpass_enabled ? "purple" : "neutral"),
                  badge(rtDev?.ifindex ? "LIVE KERNEL" : "CONFIGURED", rtDev?.ifindex ? "success" : "neutral"),
                ),
                el(
                  "div",
                  { className: "row-actions" },
                  bindAsyncButton(
                    el("button", { type: "button", className: "btn btn-xs btn-secondary mutating-btn" }, svgIcon("lock"), "Generate Server Key"),
                    async () => {
                      const secretName = `${iface.name.replace(/[^A-Za-z0-9._-]/g, "_")}_private_key`;
                      const res = await apiFetch("/api/v1/vpn/wireguard/keygen", "POST", {
                        store_secret_name: secretName,
                      });
                      const txt = await res.text();
                      if (!res.ok) {
                        showToast("WireGuard server keygen failed", txt, "error");
                        return;
                      }
                      const mat = JSON.parse(txt) as WgGeneratedMaterialPayload;
                      mutateConfig((c) => {
                        const target = c.node_local.interfaces[idx]?.wireguard;
                        if (target && mat.secret_ref) target.private_key_ref = mat.secret_ref;
                      }, { renderWorkspace: false });
                      showToast(
                        `Server key stored at ${mat.secret_ref ?? `secret:${secretName}`}`,
                        mat.server_public_key_b64 ? `PubKey: ${mat.server_public_key_b64}` : "",
                        "success",
                      );
                      await actions.refreshSecrets();
                      await actions.refreshVpnRuntime();
                    },
                  ),
                  el(
                    "button",
                    { type: "button", className: "btn btn-xs btn-primary mutating-btn", onClick: () => openProvisionClientModal(idx) },
                    "+ Provision Client (.conf & QR)",
                  ),
                  el("button", { type: "button", className: "btn btn-xs btn-secondary mutating-btn", onClick: () => openPeerModal(idx, null, null) }, "+ Peer"),
                  el("button", { type: "button", className: "btn btn-xs btn-secondary mutating-btn", onClick: () => openWgTunnelModal(idx) }, "Settings"),
                  el(
                    "button",
                    {
                      type: "button",
                      className: "btn btn-xs btn-danger-outline mutating-btn",
                      onClick: () =>
                        openConfirmModal(
                          `Delete WireGuard tunnel "${iface.name}"?`,
                          `WireGuard interface "${iface.name}" and its ${wg?.peers.length ?? 0} peer(s) will be removed from the candidate configuration.`,
                          "Delete Tunnel",
                          () => {
                            mutateConfig((c) => { c.node_local.interfaces.splice(idx, 1); });
                            showToast(`WireGuard tunnel "${iface.name}" deleted`, "", "info");
                          },
                        ),
                    },
                    "Delete",
                  ),
                ),
              ),
              el(
                "div",
                { className: "toolbar" },
                el(
                  "span",
                  { className: "cell-sub" },
                  `IP: ${iface.node_addresses.join(", ") || "—"} · Zone: ${iface.zone ?? "—"} · Key Ref: ${wg?.private_key_ref ?? "unset"} · Peers: ${wg?.peers.length ?? 0}`,
                ),
                serverPub
                  ? el(
                      "button",
                      {
                        type: "button",
                        className: "btn btn-xs btn-secondary mono",
                        onClick: () => svCopyText(serverPub, `${iface.name} Public Key`),
                      },
                      `PubKey: ${serverPub.slice(0, 20)}… (Copy)`,
                    )
                  : null,
              ),
              wg && wg.peers.length > 0
                ? el(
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
                          el("th", null, "Public Key"),
                          el("th", null, "Endpoint (Live / Config)"),
                          el("th", null, "Allowed IPs"),
                          el("th", null, "Last Handshake"),
                          el("th", null, "RX / TX"),
                          el("th", null, "Rosenpass / PSK"),
                          el("th", null, ""),
                        ),
                      ),
                      el(
                        "tbody",
                        null,
                        ...wg.peers.map((p, pIdx) => {
                          const rtPeer = rtPeerMap.get(p.public_key_b64);
                          const hs = svFmtHandshakeAge(rtPeer?.last_handshake_unix);
                          const epText = rtPeer?.endpoint ?? p.endpoint ?? "dynamic";
                          return el(
                            "tr",
                            null,
                            el("td", { className: "mono" }, `${p.public_key_b64.slice(0, 18)}…`),
                            el("td", { className: "mono" }, epText),
                            el("td", { className: "mono" }, p.allowed_ips.join(", ")),
                            el("td", null, badge(hs.label, hs.kind)),
                            el(
                              "td",
                              { className: "mono cell-sub" },
                              rtPeer ? `${svFmtBytes(rtPeer.rx_bytes)} / ${svFmtBytes(rtPeer.tx_bytes)}` : "—",
                            ),
                            el(
                              "td",
                              { className: "mono" },
                              p.rosenpass_peer_id ?? "—",
                              rtPeer?.has_preshared_key ? badge("PSK", "purple") : null,
                            ),
                            el(
                              "td",
                              null,
                              el(
                                "div",
                                { className: "row-actions" },
                                el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit peer", onClick: () => openPeerModal(idx, p, pIdx) }, svgIcon("edit")),
                                el(
                                  "button",
                                  {
                                    type: "button",
                                    className: "icon-btn icon-btn-danger mutating-btn",
                                    title: "Delete peer",
                                    onClick: () =>
                                      openConfirmModal(
                                        `Remove WireGuard peer from "${iface.name}"?`,
                                        `Peer ${p.public_key_b64.slice(0, 18)}… (${p.allowed_ips.join(", ") || "no AllowedIPs"}) will be removed.`,
                                        "Remove Peer",
                                        () => {
                                          mutateConfig((c) => { c.node_local.interfaces[idx]?.wireguard?.peers.splice(pIdx, 1); });
                                          showToast("WireGuard peer removed", "", "info");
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
                  )
                : null,
            ),
          );
        }
      }
      wgListSlot.appendChild(wgCard);
      syncMutatingControls(isUiReadOnly(), canEmergencyPromoteHa());
    };

    renderWgCards();
    root.appendChild(wgListSlot);
    setWorkspaceLiveUpdater((topics) => {
      if (topics.has("vpn_runtime") || topics.has("secrets")) renderWgCards();
    });
  } else if (activeTab === "ipsec") {
    const ipsec = cfg.cluster_shared.ipsec;
    const enSw = toggleSwitch("Enable Site-to-Site IPsec (strongSwan VICI + XFRM interfaces)", ipsec.enabled, (v) => mutateConfig((c) => { c.cluster_shared.ipsec.enabled = v; }));

    const openIpsecModal = (existing: IpsecTunnelConfig | null, idx: number | null) => {
      const idIn = textInput(existing?.id ?? `ipsec_hq_${ipsec.tunnels.length + 1}`);
      const xfrmIn = textInput(existing?.xfrm_interface ?? "xfrm0");
      const locA = textInput((existing?.local_addrs ?? []).join(", "), "198.51.100.2");
      const remA = textInput((existing?.remote_addrs ?? []).join(", "), "203.0.113.50");
      const locTs = textInput((existing?.local_ts ?? ["10.0.10.0/24"]).join(", "));
      const remTs = textInput((existing?.remote_ts ?? ["10.100.0.0/24"]).join(", "));
      const ikeIn = textInput(existing?.ike_proposals ?? "aes256gcm16-prfsha384-x25519");
      const espIn = textInput(existing?.esp_proposals ?? "aes256gcm16-x25519");
      const pskIn = textInput(existing?.psk_secret_ref ?? "", "secret:ipsec_hq_psk");
      const generatedPskBox = el("div", { className: "form-stack hidden" });

      openDrawer({
        title: existing ? `IPsec Tunnel "${existing.id}"` : "New Site-to-Site IPsec Tunnel",
        wide: true,
        renderBody: (box) => {
          box.appendChild(
            el(
              "div",
              { className: "form-grid" },
              fieldWrap("Tunnel ID *", idIn),
              fieldWrap("XFRM Interface *", xfrmIn),
              fieldWrap("Local Endpoint IP", locA),
              fieldWrap("Remote Endpoint IP", remA),
              fieldWrap("Local Traffic Selectors (CIDR)", locTs),
              fieldWrap("Remote Traffic Selectors (CIDR)", remTs),
              fieldWrap("IKE Proposals", ikeIn),
              fieldWrap("ESP Proposals", espIn),
              fieldWrap("PSK Secret Ref (write-only reference)", pskIn, "Use secret:<name> from Secrets Vault"),
            ),
          );
          const chips = svRenderSecretRefChips(pskIn);
          if (chips) box.appendChild(chips);
          box.appendChild(
            el(
              "div",
              { className: "row-actions" },
              bindAsyncButton(
                el("button", { type: "button", className: "btn btn-xs btn-secondary mutating-btn" }, svgIcon("lock"), "Generate Random PSK -> Vault"),
                async () => {
                  const cleanId = (idIn.value.trim() || "ipsec").replace(/[^A-Za-z0-9._-]/g, "_");
                  const secretName = `${cleanId}_psk`;
                  const kRes = await apiFetch("/api/v1/vpn/wireguard/keygen", "POST", { generate_psk: true });
                  const kTxt = await kRes.text();
                  if (!kRes.ok) {
                    showModalError(`PSK generation failed: ${kTxt}`);
                    return;
                  }
                  const mat = JSON.parse(kTxt) as WgGeneratedMaterialPayload;
                  if (!mat.preshared_key_b64) {
                    showModalError("Backend did not return a generated PSK.");
                    return;
                  }
                  const sRes = await apiFetch("/api/v1/secrets", "POST", {
                    name: secretName,
                    value: mat.preshared_key_b64,
                  });
                  const sTxt = await sRes.text();
                  if (!sRes.ok) {
                    showModalError(`Failed to store generated PSK in vault: ${sTxt}`);
                    return;
                  }
                  pskIn.value = `secret:${secretName}`;
                  clearEl(generatedPskBox);
                  generatedPskBox.classList.remove("hidden");
                  generatedPskBox.appendChild(
                    el(
                      "div",
                      { className: "alert-row alert-row-warn" },
                      el("strong", null, `One-time PSK stored in secret:${secretName} — copy for remote peer now: `),
                      el("span", { className: "mono" }, mat.preshared_key_b64),
                      el(
                        "button",
                        {
                          type: "button",
                          className: "btn btn-xs btn-secondary",
                          onClick: () => svCopyText(mat.preshared_key_b64 ?? "", "IPsec PSK"),
                        },
                        "Copy PSK",
                      ),
                    ),
                  );
                  showToast(`Generated PSK stored at secret:${secretName}`, "", "success");
                  await actions.refreshSecrets();
                },
              ),
            ),
          );
          box.appendChild(generatedPskBox);
        },
        onSubmit: () => {
          if (!idIn.value.trim() || !xfrmIn.value.trim()) {
            showModalError("Enter both Tunnel ID and XFRM Interface name.");
            return false;
          }
          const next: IpsecTunnelConfig = {
            id: idIn.value.trim(),
            xfrm_interface: xfrmIn.value.trim(),
            local_addrs: parseCsvList(locA.value),
            remote_addrs: parseCsvList(remA.value),
            local_ts: parseCsvList(locTs.value),
            remote_ts: parseCsvList(remTs.value),
            ike_proposals: ikeIn.value.trim() || "aes256gcm16-prfsha384-x25519",
            esp_proposals: espIn.value.trim() || "aes256gcm16-x25519",
            psk_secret_ref: pskIn.value.trim() || null,
          };
          mutateConfig((c) => {
            if (idx !== null) c.cluster_shared.ipsec.tunnels[idx] = next;
            else c.cluster_shared.ipsec.tunnels.push(next);
          });
        },
      });
    };

    const ipsecRuntimeSlot = el("div", { className: "form-stack" });
    const renderIpsecRuntime = () => {
      clearEl(ipsecRuntimeSlot);
      const rt = appState.vpnRuntime;
      const sas: IpsecSaRuntimeDto[] = rt?.ipsec_sas ?? [];
      ipsecRuntimeSlot.appendChild(
        el(
          "section",
          { className: "card form-stack" },
          el(
            "div",
            { className: "card-head" },
            el(
              "div",
              { className: "card-title" },
              "Live strongSwan VICI IKEv2 / Child SAs",
              badge(
                rt ? (rt.vici_reachable ? "VICI ONLINE" : "VICI OFFLINE") : "LOADING",
                rt?.vici_reachable ? "success" : "neutral",
              ),
              badge(`Active IKE SAs: ${sas.length}`, "mono"),
            ),
          ),
          sas.length === 0
            ? el(
                "p",
                { className: "muted" },
                rt?.vici_reachable
                  ? "strongSwan charon.vici is reachable — no established IKEv2 SAs."
                  : "strongSwan charon.vici socket not reachable (or running in dev_mock sandbox).",
              )
            : el(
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
                      el("th", null, "IKE SA"),
                      el("th", null, "State"),
                      el("th", null, "Local ↔ Remote"),
                      el("th", null, "SPIs (Init / Resp)"),
                      el("th", null, "Uptime"),
                      el("th", null, "Child SAs & Traffic Counters"),
                    ),
                  ),
                  el(
                    "tbody",
                    null,
                    ...sas.map((sa) =>
                      el(
                        "tr",
                        null,
                        el("td", { className: "mono" }, el("strong", null, sa.name), ` #${sa.unique_id}`),
                        el("td", null, badge(sa.state || "UNKNOWN", sa.state === "ESTABLISHED" ? "success" : "warn")),
                        el("td", { className: "mono" }, `${sa.local_host} ↔ ${sa.remote_host}`),
                        el("td", { className: "mono cell-sub" }, `${sa.initiator_spi.slice(0, 8)} / ${sa.responder_spi.slice(0, 8)}`),
                        el("td", { className: "mono" }, `${sa.established_sec}s`),
                        el(
                          "td",
                          { className: "mono cell-sub" },
                          sa.children.length === 0
                            ? "—"
                            : sa.children
                                .map(
                                  (ch) =>
                                    `${ch.name} [${ch.state}] (${ch.local_ts.join(",")}↔${ch.remote_ts.join(",")}) in=${svFmtBytes(ch.bytes_in)} out=${svFmtBytes(ch.bytes_out)}`,
                                )
                                .join(" · "),
                        ),
                      ),
                    ),
                  ),
                ),
              ),
        ),
      );
    };
    renderIpsecRuntime();
    setWorkspaceLiveUpdater((topics) => {
      if (topics.has("vpn_runtime") || topics.has("secrets")) renderIpsecRuntime();
    });

    root.appendChild(ipsecRuntimeSlot);

    root.appendChild(
      el(
        "section",
        { className: "card form-stack" },
        el("div", { className: "card-head" }, el("div", { className: "card-title" }, "IPsec Tunnels (strongSwan VICI + XFRM if_id)"), el("button", { type: "button", className: "btn btn-sm btn-primary mutating-btn", onClick: () => openIpsecModal(null, null) }, svgIcon("plus"), "Add Tunnel")),
        enSw.root,
        ipsec.tunnels.length === 0
          ? emptyState("No IPsec tunnels configured", "Add an XFRM interface under \"Network\" and bind it to an IPsec tunnel.")
          : enhanceInteractiveTable(
              el(
                "div",
                { className: "table-wrap" },
                el(
                  "table",
                  { className: "data-table" },
                  el("thead", null, el("tr", null, el("th", null, "ID"), el("th", null, "XFRM"), el("th", null, "Endpoints"), el("th", null, "Local ↔ Remote TS"), el("th", null, "Ciphers"), el("th", null, "PSK Ref"), el("th", null, "Actions"))),
                  el(
                    "tbody",
                    null,
                    ...ipsec.tunnels.map((t, i) =>
                      el(
                        "tr",
                        null,
                        el("td", { className: "mono" }, el("strong", null, t.id)),
                        el("td", { className: "mono" }, t.xfrm_interface),
                        el("td", { className: "mono" }, `${t.local_addrs.join(",")} → ${t.remote_addrs.join(",")}`),
                        el("td", { className: "mono" }, `${t.local_ts.join(",")} ↔ ${t.remote_ts.join(",")}`),
                        el("td", { className: "mono" }, t.esp_proposals),
                        el("td", { className: "mono cell-sub" }, t.psk_secret_ref ?? "—"),
                        el(
                          "td",
                          null,
                          el(
                            "div",
                            { className: "row-actions" },
                            el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit IPsec tunnel", onClick: () => openIpsecModal(t, i) }, svgIcon("edit")),
                            el(
                              "button",
                              {
                                type: "button",
                                className: "icon-btn icon-btn-danger mutating-btn",
                                title: "Delete IPsec tunnel",
                                onClick: () =>
                                  openConfirmModal(
                                    `Delete IPsec tunnel "${t.id}"?`,
                                    `Site-to-Site IPsec tunnel "${t.id}" (${t.xfrm_interface}) will be removed from the candidate configuration.`,
                                    "Delete Tunnel",
                                    () => {
                                      mutateConfig((c) => { c.cluster_shared.ipsec.tunnels.splice(i, 1); });
                                      showToast(`IPsec tunnel "${t.id}" deleted`, "", "info");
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
              { searchPlaceholder: "Filter IPsec tunnels…" },
            ),
      ),
    );
  } else if (activeTab === "ha") {
    const ha = cfg.cluster_shared.ha;
    const haKpiSlot = el("div");
    const haBondsSlot = el("div");

    const renderHaRuntimeSlots = () => {
      clearEl(haKpiSlot);
      clearEl(haBondsSlot);
      const haRt = appState.runtime?.ha_status;
      const haConfigured = appState.workingConfig.cluster_shared.ha.enabled || appState.workingConfig.node_local.ha_enabled;
      const roleText = haRt?.state
        ? haRt.state.toUpperCase()
        : appState.status?.ha_state
          ? appState.status.ha_state.toUpperCase()
          : haConfigured
            ? "DAEMON OFFLINE"
            : "DISABLED (STANDALONE)";
      const linkHealthText = !haRt
        ? haConfigured
          ? "No telemetry from firewall-ha"
          : "Standalone (HA disabled)"
        : haRt.links_healthy === false
          ? "DEGRADED"
          : "OK";
      haKpiSlot.appendChild(
        el(
          "div",
          { className: "kpi-grid" },
          el("div", { className: "kpi-card" }, el("div", { className: "kpi-label" }, "Current HA Role"), el("div", { className: "kpi-value" }, roleText), el("div", { className: "kpi-meta" }, haRt ? `Read-Only: ${haRt.read_only ? "Yes" : "No"}` : haConfigured ? "Start firewall-ha daemon" : "Single-node operation")),
          el("div", { className: "kpi-card" }, el("div", { className: "kpi-label" }, "Peer / Witness Reachability"), el("div", { className: "kpi-value" }, haRt ? (haRt.peer_reachable ? "PEER OK" : "PEER DOWN") : "—"), el("div", { className: "kpi-meta" }, `Witness: ${haRt?.witness_reachable ? "Online" : "Unreachable / not configured"}`)),
          el("div", { className: "kpi-card" }, el("div", { className: "kpi-label" }, "Userspace Conntrack Cache"), el("div", { className: "kpi-value" }, haRt ? String(haRt.standby_ct_entries ?? 0) : "—"), el("div", { className: "kpi-meta" }, `Link health: ${linkHealthText}`)),
        ),
      );
      const bonds = haRt?.bonds ?? [];
      haBondsSlot.appendChild(
        el(
          "section",
          { className: "card" },
          el("div", { className: "card-title" }, "LACP / 802.3ad Bond Monitoring (sysfs)"),
          bonds.length === 0
            ? el("p", { className: "muted" }, "No active LACP aggregates detected in runtime.")
            : el(
                "div",
                { className: "table-wrap" },
                el(
                  "table",
                  { className: "data-table" },
                  el("thead", null, el("tr", null, el("th", null, "Bond"), el("th", null, "Mode"), el("th", null, "Aggregator ID"), el("th", null, "Active / Total"), el("th", null, "Status"))),
                  el("tbody", null, ...bonds.map((b) => el("tr", null, el("td", { className: "mono" }, b.name), el("td", null, b.mode), el("td", { className: "mono" }, b.ad_aggregator_id !== null && b.ad_aggregator_id !== undefined ? String(b.ad_aggregator_id) : "—"), el("td", { className: "mono" }, `${b.active_slaves} / ${b.total_slaves}`), el("td", null, badge(b.healthy ? "HEALTHY" : "DEGRADED", b.healthy ? "success" : "danger"))))),
                ),
              ),
        ),
      );
    };
    renderHaRuntimeSlots();
    setWorkspaceLiveUpdater((topics) => {
      if (topics.has("runtime") || topics.has("status")) renderHaRuntimeSlots();
    });
    root.appendChild(haKpiSlot);

    const nodeHaSw = toggleSwitch("Enable HA mode on this node (node_local.ha_enabled)", cfg.node_local.ha_enabled, (v) =>
      mutateConfig((c) => { c.node_local.ha_enabled = v; c.cluster_shared.ha.enabled = v; }, { renderWorkspace: false }),
    );
    const preemptSw = toggleSwitch("Preempt (auto-reclaim Active role — recommended off)", ha.preempt, (v) =>
      mutateConfig((c) => { c.cluster_shared.ha.preempt = v; }, { renderWorkspace: false }),
    );
    const grpIn = textInput(ha.sync_group, "main-cluster");
    const ifIn = textInput(ha.sync_interface, "ha0");
    const peerIn = textInput(ha.peer_sync_ip ?? "", "169.254.250.2");
    const portIn = numberInput(ha.sync_port, 1024, 65535);
    const witIn = textInput(ha.witness_endpoint ?? "", "https://witness.vrf-mgmt:8444/vote");
    const hbIn = numberInput(ha.heartbeat_interval_ms, 50, 5000);
    const foIn = numberInput(ha.failover_timeout_ms, 200, 30000);
    const frameIn = numberInput(ha.max_sync_frame_bytes, 512, 1360);

    root.appendChild(
      el(
        "section",
        { className: "card form-stack" },
        el("div", { className: "card-title" }, "Active / Passive HA Cluster Settings (No VRRP/Keepalived)"),
        el("div", { className: "form-grid-2" }, nodeHaSw.root, preemptSw.root),
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Sync Group (All-or-Nothing)", grpIn),
          fieldWrap("Dedicated Sync Interface", ifIn),
          fieldWrap("Peer Sync IP", peerIn),
          fieldWrap("Sync UDP Port", portIn),
          fieldWrap("Witness Endpoint (vrf-mgmt)", witIn),
          fieldWrap("Heartbeat (ms)", hbIn),
          fieldWrap("Failover Timeout (ms)", foIn),
          fieldWrap("Max Frame Size (<= 1360 B)", frameIn),
        ),
        el(
          "div",
          null,
          el(
            "button",
            {
              type: "button",
              className: "btn btn-sm btn-secondary mutating-btn",
              onClick: () => {
                mutateConfig((c) => {
                  c.node_local.ha_enabled = nodeHaSw.input.checked;
                  c.cluster_shared.ha.enabled = nodeHaSw.input.checked;
                  c.cluster_shared.ha.preempt = preemptSw.input.checked;
                  c.cluster_shared.ha.sync_group = grpIn.value.trim() || "main-cluster";
                  c.cluster_shared.ha.sync_interface = ifIn.value.trim();
                  c.cluster_shared.ha.peer_sync_ip = peerIn.value.trim() || null;
                  c.cluster_shared.ha.sync_port = Number.parseInt(portIn.value, 10) || 51990;
                  c.cluster_shared.ha.witness_endpoint = witIn.value.trim() || null;
                  c.cluster_shared.ha.heartbeat_interval_ms = Number.parseInt(hbIn.value, 10) || 150;
                  c.cluster_shared.ha.failover_timeout_ms = Number.parseInt(foIn.value, 10) || 600;
                  c.cluster_shared.ha.max_sync_frame_bytes = Math.min(1360, Number.parseInt(frameIn.value, 10) || 1360);
                }, { renderWorkspace: false });
                showToast("HA cluster settings saved to candidate (unapplied)", "", "success");
              },
            },
            "Save HA Settings",
          ),
        ),
      ),
    );

    root.appendChild(haBondsSlot);

    // Emergency Force-Promote
    const reasonIn = textInput("", "Incident reason (min. 8 chars, e.g., DC-1 power failure)");
    const promoOut = el("pre", { className: appState.lastHaPromoteText ? "code-block" : "code-block hidden" }, appState.lastHaPromoteText);
    root.appendChild(
      el(
        "section",
        { className: "card card-accent-danger form-stack" },
        el("div", { className: "card-title" }, svgIcon("alert"), "Emergency HA Force-Promote (Superadmin / BreakGlass + Step-Up FIDO2)"),
        el("p", { className: "muted" }, "Use only during simultaneous Active + Witness failure. Requires hardware FIDO2 signature."),
        el(
          "div",
          { className: "toolbar" },
          el("div", { className: "toolbar-grow" }, reasonIn),
          el(
            "button",
            {
              type: "button",
              className: "btn btn-danger mutating-btn",
              dataset: { allowStandby: "1" },
              onClick: async () => {
                const reason = reasonIn.value.trim();
                if (reason.length < 8) {
                  showToast("Enter an incident reason (>= 8 characters)", "", "error");
                  return;
                }
                openConfirmModal("Confirm Emergency Force-Promote?", `This node will forcibly take the Active role and bring up floating_vips. Reason: "${reason}".`, "Sign with FIDO2 & Promote", async () => {
                  try {
                    const digest = await sha256Hex(`ha-force-promote:${reason}`);
                    const assertion = await performWebAuthnAssertion(appState.username, digest);
                    const res = await apiFetch("/api/v1/ha/force-promote", "POST", { incident_reason: reason, step_up_assertion: assertion });
                    const txt = await res.text();
                    appState.lastHaPromoteText = txt;
                    promoOut.classList.remove("hidden");
                    promoOut.textContent = txt;
                    showToast(res.ok ? "Force-Promote succeeded" : "Force-Promote rejected", txt, res.ok ? "success" : "error");
                    await actions.refreshStatus();
                  } catch (err) {
                    showToast("Step-Up FIDO2 error", String(err), "error");
                  }
                });
              },
            },
            "Emergency Force-Promote (FIDO2)",
          ),
        ),
        promoOut,
      ),
    );
  }
}
