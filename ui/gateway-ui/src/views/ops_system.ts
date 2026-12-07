import {
  apiFetch,
  completeDbscRegistration,
  performWebAuthnAssertion,
  registerWebAuthnKey,
  sha256Hex,
  triggerDownload,
  wrapB64AsPem,
} from "../crypto_api.js";
import {
  badge,
  bindAsyncButton,
  clearEl,
  collapsibleCode,
  el,
  emptyState,
  enhanceInteractiveTable,
  fieldWrap,
  meterBar,
  numberInput,
  openConfirmModal,
  openDrawer,
  openModal,
  openOneTimeSecretModal,
  parseCsvList,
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
import { diffConfigSections, makeDefaultRule, normalizeConfig } from "../presets.js";
import {
  appState,
  buildDecisionsFilterAst,
  canEmergencyPromoteHa,
  isCandidateDirty,
  isUiReadOnly,
  mutateConfig,
  notifyState,
  replaceWorkingConfig,
  setSubTab,
  setWorkspaceLiveUpdater,
} from "../state.js";
import type {
  AdminRole,
  AdminUserConfig,
  AdminUserSummary,
  AuthChannel,
  BirdLookingGlassDto,
  BootSlotsStatusPayload,
  ClientCaPemPayload,
  ConntrackSessionDto,
  DnsLookingGlassDto,
  DrBackupVerifyReportPayload,
  DrNicRemapSpecDto,
  DraftSemanticDiffReportDto,
  EvaluationTraceDto,
  FirewallConfig,
  HardwareProfile,
  IssuedMtlsCertPayload,
  KernelRoutingSnapshotDto,
  L4Proto,
  NamedDraftDto,
  NavSectionId,
  NftraceEventDto,
  NtpServerConfig,
  P2EnforcementMode,
  PcapFrameSummary,
  ProbeResultPayload,
  PwruDropRecordDto,
  SshMode,
  SupportBundleManifestDto,
  TracerouteReportDto,
  WebAuthProfile,
  WebAuthnCredentialSummaryDto,
  WebAuthnCredentialsPayload,
} from "../types.js";

const OS_SKB_DROP_REASONS: Record<number, string> = {
  0: "NOT_SPECIFIED",
  1: "NO_SOCKET",
  2: "PKT_TOO_SMALL",
  3: "TCP_CSUM",
  4: "SOCKET_FILTER",
  5: "UDP_CSUM",
  6: "NETFILTER_DROP",
  7: "OTHERHOST",
  8: "IP_CSUM",
  9: "IP_INHDR",
  10: "IP_RPFILTER",
  11: "UNICAST_IN_L2_MULTICAST",
  12: "XFRM_POLICY",
  13: "IP_NOPROTO",
  14: "SOCKET_RCVBUFF",
  15: "PROTO_MEM",
  16: "TCP_MD5NOTFOUND",
  17: "TCP_MD5UNEXPECTED",
  18: "TCP_MD5FAILURE",
  19: "SOCKET_BACKLOG",
  20: "TCP_FLAGS",
  21: "TCP_ZEROWINDOW",
  22: "TCP_OLD_DATA",
  23: "TCP_OVERWINDOW",
  24: "TCP_OFOMERGE",
  25: "TCP_RFC7323_PAWS",
  26: "TCP_INVALID_SEQUENCE",
  27: "TCP_RESET",
  28: "TCP_INVALID_SYN",
  29: "TCP_CLOSE",
  30: "TCP_FASTOPEN",
  31: "TCP_OLD_ACK",
  32: "TCP_TOO_OLD_ACK",
  33: "TCP_ACK_UNSENT_DATA",
  34: "TCP_OFO_QUEUE_PRUNE",
  35: "TCP_OFO_DROP",
  36: "IP_OUTNOROUTES",
  37: "BPF_CGROUP_EGRESS",
  38: "IPV6DISABLED",
  39: "NEIGH_CREATEFAIL",
  40: "NEIGH_FAILED",
  41: "NEIGH_QUEUEFULL",
  42: "NEIGH_DEAD",
  43: "TC_EGRESS",
  44: "QDISC_DROP",
  45: "CPU_BACKLOG",
  46: "XDP",
  47: "TC_INGRESS",
  48: "UNHANDLED_PROTO",
  49: "SKB_CSUM",
  50: "SKB_GSO_SEG",
  51: "SKB_UCOPY_FAULT",
  52: "DEV_HDR",
  53: "DEV_READY",
  54: "FULL_RING",
  55: "NOMEM",
  56: "FUNC_CONSUME",
  57: "VXLAN_INVALID_HDR",
  58: "VXLAN_VNI_NOT_FOUND",
  59: "QUEUE_PURGE",
  60: "TC_COOKIE_ERROR",
  61: "PACKET_SOCK_ERROR",
  62: "TC_CHAIN_NOTFOUND",
  63: "TC_RECLASSIFY_LOOP",
  64: "VXLAN_NO_REMOTE",
  65: "IP_INADDRERRORS",
  66: "IP_INNOROUTES",
  67: "IP_LOCAL_SOURCE",
  68: "IP_INVALID_SOURCE",
  69: "IP_LOCALNET",
  70: "IP_INVALID_DEST",
  71: "PKT_TOO_BIG",
  72: "DUP_FRAG",
  73: "FRAG_REASM_TIMEOUT",
  74: "FRAG_TOO_FAR",
  75: "TCP_MINTTL",
  76: "IPV6_BAD_EXTHDR",
  77: "IPV6_NDISC_FRAG",
  78: "IPV6_NDISC_HOP_LIMIT",
  79: "IPV6_NDISC_BAD_CODE",
  80: "IPV6_NDISC_BAD_OPTIONS",
  81: "IPV6_NDISC_NS_OTHERHOST",
};

function osSkbDropReasonLabel(code: number): string {
  const name = OS_SKB_DROP_REASONS[code];
  return name ? `SKB_DROP_REASON_${name} (${code})` : `REASON_${code}`;
}

function osFormatProtoLabel(proto: number | null | undefined): string {
  if (proto === null || proto === undefined) return "—";
  switch (proto) {
    case 1:
      return "ICMP";
    case 6:
      return "TCP";
    case 17:
      return "UDP";
    case 47:
      return "GRE";
    case 50:
      return "ESP";
    case 51:
      return "AH";
    case 58:
      return "ICMPv6";
    case 132:
      return "SCTP";
    default:
      return `PROTO ${proto}`;
  }
}

function osFormatUnixSecUtc(sec: number | null | undefined): string {
  if (!sec || !Number.isFinite(sec)) return "—";
  return `${new Date(sec * 1000).toISOString().replace("T", " ").slice(0, 19)} UTC`;
}

async function osOpenDraftDiffModal(draftId: string, proposalId?: string): Promise<void> {
  const [diffRes, draftRes] = await Promise.all([
    apiFetch("/api/v1/drafts/diff", "POST", { draft_id: draftId }),
    apiFetch(`/api/v1/drafts/${encodeURIComponent(draftId)}`, "GET"),
  ]);
  const diffTxt = await diffRes.text();
  const draftTxt = await draftRes.text();
  let diffReport: DraftSemanticDiffReportDto | null = null;
  let fullDraft: NamedDraftDto | null = null;
  if (diffRes.ok) {
    try {
      diffReport = JSON.parse(diffTxt) as DraftSemanticDiffReportDto;
    } catch {
      diffReport = null;
    }
  }
  if (draftRes.ok) {
    try {
      fullDraft = JSON.parse(draftTxt) as NamedDraftDto;
    } catch {
      fullDraft = null;
    }
  }
  const changedSections = fullDraft
    ? diffConfigSections(appState.activePolicy?.active_config ?? null, normalizeConfig(fullDraft.config))
    : [];

  openModal({
    title: proposalId ? `Four-Eyes Proposal Diff (${proposalId})` : `Draft Semantic Diff (${draftId})`,
    subtitle: fullDraft
      ? `Draft "${fullDraft.name}" by ${fullDraft.author} · Base Rev #${fullDraft.base_rev_id} · Hash ${fullDraft.action_hash_hex.slice(0, 16)}…`
      : `Draft ID: ${draftId}`,
    wide: true,
    hideFooter: true,
    renderBody: (box) => {
      if (!diffReport) {
        box.appendChild(
          el("div", { className: "alert-row alert-row-warn" }, `Semantic diff unavailable: ${diffTxt || "server error"}`),
        );
      } else {
        box.appendChild(
          el(
            "div",
            { className: diffReport.canary_ok ? "alert-row alert-row-ok" : "alert-row alert-row-danger" },
            el("strong", null, diffReport.canary_ok ? "Canary compilation PASSED" : "Canary compilation FAILED"),
            badge(`Rules compiled: ${diffReport.canary_rule_count}`, "mono"),
            diffReport.routing_changed ? badge("Routing Changed", "warn") : null,
            diffReport.ips_changed ? badge("IPS Changed", "warn") : null,
          ),
        );
        box.appendChild(
          el(
            "div",
            { className: "diff-grid" },
            el("div", { className: "diff-box" }, el("div", { className: "kpi-label" }, "Added Rules"), el("div", { className: "mono" }, diffReport.added_rules.join(", ") || "—")),
            el("div", { className: "diff-box" }, el("div", { className: "kpi-label" }, "Modified Rules"), el("div", { className: "mono" }, diffReport.modified_rules.join(", ") || "—")),
            el("div", { className: "diff-box" }, el("div", { className: "kpi-label" }, "Removed Rules"), el("div", { className: "mono" }, diffReport.removed_rules.join(", ") || "—")),
            el("div", { className: "diff-box" }, el("div", { className: "kpi-label" }, "Changed Interfaces"), el("div", { className: "mono" }, diffReport.changed_interfaces.join(", ") || "—")),
          ),
        );
      }
      if (changedSections.length > 0) {
        box.appendChild(
          el("div", { className: "alert-row alert-row-info" }, `Modified config sections vs active: ${changedSections.join(", ")}`),
        );
      }
      if (fullDraft) {
        box.appendChild(collapsibleCode("Inspect full candidate config JSON", JSON.stringify(fullDraft.config, null, 2)));
      }
    },
  });
}

async function osOpenRevisionDiffModal(revId: number): Promise<void> {
  const res = await apiFetch(`/api/v1/revisions/${revId}`, "GET");
  if (!res.ok) {
    showToast(`Failed to load Revision #${revId}`, await res.text(), "error");
    return;
  }
  const payload = (await res.json()) as { rev_id: number; config: FirewallConfig };
  const revCfg = normalizeConfig(payload.config);
  const activeCfg = appState.activePolicy?.active_config ? normalizeConfig(appState.activePolicy.active_config) : null;
  const changedSections = diffConfigSections(activeCfg, revCfg);

  const activeRuleIds = new Set((activeCfg?.cluster_shared.rules ?? []).map((r) => r.id));
  const revRuleIds = new Set(revCfg.cluster_shared.rules.map((r) => r.id));
  const onlyInRev = [...revRuleIds].filter((id) => !activeRuleIds.has(id));
  const onlyInActive = [...activeRuleIds].filter((id) => !revRuleIds.has(id));

  openModal({
    title: `Revision #${revId} Inspection & Diff vs Active`,
    subtitle: `Node ${revCfg.node_local.node_id} · Profile ${revCfg.profile}`,
    wide: true,
    hideFooter: true,
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: changedSections.length === 0 ? "alert-row alert-row-ok" : "alert-row alert-row-info" },
          changedSections.length === 0
            ? "Identical to currently active revision."
            : `Differences vs active policy in ${changedSections.length} section(s): ${changedSections.join(", ")}`,
        ),
      );
      box.appendChild(
        el(
          "div",
          { className: "diff-grid" },
          el("div", { className: "diff-box" }, el("div", { className: "kpi-label" }, "Interfaces / Zones"), el("div", { className: "mono" }, `${revCfg.node_local.interfaces.length} / ${revCfg.cluster_shared.zones.length}`)),
          el("div", { className: "diff-box" }, el("div", { className: "kpi-label" }, "ACL / DNAT / SNAT"), el("div", { className: "mono" }, `${revCfg.cluster_shared.rules.length} / ${revCfg.cluster_shared.nat.dnat.length} / ${revCfg.cluster_shared.nat.snat.length}`)),
          el("div", { className: "diff-box" }, el("div", { className: "kpi-label" }, "Rules only in Rev #" + revId), el("div", { className: "mono" }, onlyInRev.join(", ") || "—")),
          el("div", { className: "diff-box" }, el("div", { className: "kpi-label" }, "Rules only in Active"), el("div", { className: "mono" }, onlyInActive.join(", ") || "—")),
        ),
      );
      box.appendChild(collapsibleCode(`Revision #${revId} full JSON`, JSON.stringify(revCfg, null, 2)));
    },
  });
}

export interface OpsSystemActions {
  navigate: (section: NavSectionId, subTab?: string) => void;
  refreshStatus: () => Promise<boolean>;
  refreshMetrics: () => Promise<void>;
  refreshDrafts: () => Promise<void>;
  refreshUsers: () => Promise<void>;
  refreshAudit: () => Promise<void>;
  refreshRevisions: () => Promise<void>;
  refreshSelfCheck: () => Promise<void>;
  refreshDecisions: (filter?: unknown) => Promise<void>;
  refreshPcapBanner: () => Promise<void>;
  refreshConntrack: () => Promise<void>;
  refreshBootSlots: () => Promise<void>;
  refreshNftrace: () => Promise<void>;
  refreshHostInterfaces: () => Promise<void>;
  openSaveDraftModal: () => void;
  openEmergencyRevoke: (prefillCidr?: string) => void;
}

function osBytesToBase64(bytes: Uint8Array): string {
  const chunkSize = 0x8000;
  let binary = "";
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, Math.min(i + chunkSize, bytes.length));
    let part = "";
    for (let j = 0; j < slice.length; j += 1) {
      part += String.fromCharCode(slice[j]);
    }
    binary += part;
  }
  return btoa(binary);
}

function osFormatByteCount(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

function osTraceTypeName(traceType: number): string {
  if (traceType === 1) return "RULE";
  if (traceType === 2) return "RETURN";
  if (traceType === 3) return "POLICY";
  return `TYPE_${traceType}`;
}

function osDecodeNftraceHeader(bytes: number[]): string {
  if (!bytes || bytes.length === 0) return "—";
  const ver = (bytes[0] >> 4) & 0x0f;
  if (ver === 4 && bytes.length >= 20) {
    const ihl = (bytes[0] & 0x0f) * 4;
    const proto = bytes[9];
    const src = `${bytes[12]}.${bytes[13]}.${bytes[14]}.${bytes[15]}`;
    const dst = `${bytes[16]}.${bytes[17]}.${bytes[18]}.${bytes[19]}`;
    if ((proto === 6 || proto === 17) && bytes.length >= ihl + 4) {
      const sp = (bytes[ihl] << 8) | bytes[ihl + 1];
      const dp = (bytes[ihl + 2] << 8) | bytes[ihl + 3];
      return `${osProtoName(proto)} ${src}:${sp} → ${dst}:${dp}`;
    }
    return `${osProtoName(proto)} ${src} → ${dst}`;
  }
  if (ver === 6 && bytes.length >= 40) {
    const nh = bytes[6];
    const fmtV6 = (off: number): string => {
      const parts: string[] = [];
      for (let i = 0; i < 16; i += 2) {
        parts.push(((bytes[off + i] << 8) | bytes[off + i + 1]).toString(16));
      }
      return parts.join(":");
    };
    const src = fmtV6(8);
    const dst = fmtV6(24);
    if ((nh === 6 || nh === 17) && bytes.length >= 44) {
      const sp = (bytes[40] << 8) | bytes[41];
      const dp = (bytes[42] << 8) | bytes[43];
      return `${osProtoName(nh)} [${src}]:${sp} → [${dst}]:${dp}`;
    }
    return `${osProtoName(nh)} [${src}] → [${dst}]`;
  }
  return `${bytes.length} B L3/L4 header`;
}

function osExtractUkiVersion(filename: string): string | null {
  const m = /^firewall-(?:slot-[ab]-)?(.+)\.efi$/i.exec(filename.trim());
  return m && m[1] ? m[1] : null;
}

function osOpenCryptoShredModal(actions: OpsSystemActions): void {
  const reasonIn = textInput("", "Incident reason (min. 8 chars, e.g. physical compromise in remote branch)");
  const phraseIn = textInput("", "Type CRYPTO-SHRED exactly");
  const outEl = el("pre", { className: "code-block hidden" });

  openModal({
    title: "Emergency Hardware Crypto-Shred (TPM 2.0 + LUKS2 Wipe)",
    subtitle: "IRREVERSIBLE: destroys TPM2 NV sealed keys, wipes LUKS2 keyslots, and locks down the appliance.",
    danger: true,
    submitLabel: "Sign with FIDO2 & Execute Crypto-Shred",
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "alert-row alert-row-danger" },
          "CRITICAL WARNING: Crypto-Shred permanently erases all local cryptographic material and keys on this appliance. Recovery requires full bare-metal re-provisioning from an offline PQC DR backup.",
        ),
      );
      box.appendChild(
        el(
          "div",
          { className: "form-stack" },
          fieldWrap("Incident Reason (min. 8 characters) *", reasonIn),
          fieldWrap("Confirmation Phrase (must be CRYPTO-SHRED) *", phraseIn),
          outEl,
        ),
      );
    },
    onSubmit: async () => {
      const reason = reasonIn.value.trim();
      if (reason.length < 8) {
        showModalError("Enter an incident reason of at least 8 characters.");
        return false;
      }
      if (phraseIn.value.trim() !== "CRYPTO-SHRED") {
        showModalError('Confirmation phrase must match "CRYPTO-SHRED" exactly.');
        return false;
      }
      try {
        const digest = await sha256Hex(`crypto-shred:${reason}`);
        const assertion = await performWebAuthnAssertion(appState.username, digest);
        const res = await apiFetch("/api/v1/system/crypto-shred", "POST", {
          confirm_phrase: "CRYPTO-SHRED",
          incident_reason: reason,
          step_up_assertion: assertion,
        });
        const txt = await res.text();
        outEl.classList.remove("hidden");
        outEl.textContent = txt;
        if (!res.ok) {
          showModalError(`Crypto-Shred rejected: ${txt}`);
          return false;
        }
        showToast("Emergency Crypto-Shred executed", txt, "warn");
        await actions.refreshStatus();
        return true;
      } catch (err) {
        showModalError(`FIDO2 Step-Up error: ${String(err)}`);
        return false;
      }
    },
  });
}

const OS_ADMIN_ROLES: Array<{ value: AdminRole; label: string }> = [
  { value: "superadmin", label: "superadmin (Full access)" },
  { value: "security_admin", label: "security_admin (Policy, IPS, Revoke, 4-Eyes)" },
  { value: "net_ops", label: "net_ops (Network, Routing, QoS, Diagnostics)" },
  { value: "security_auditor", label: "security_auditor (Audit, Metrics, Read-Only)" },
  { value: "read_only", label: "read_only (View & simulator only)" },
  { value: "ci_gitops", label: "ci_gitops (CI/CD draft staging)" },
  { value: "break_glass", label: "break_glass (Emergency access)" },
];

function osReadCssVar(name: string, fallback: string): string {
  const val = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  return val || fallback;
}

function osSetupHiDpiCanvas(
  canvas: HTMLCanvasElement,
  logicalW: number,
  logicalH: number,
): CanvasRenderingContext2D | null {
  const dpr = Math.min(3, Math.max(1, window.devicePixelRatio || 1));
  canvas.width = Math.round(logicalW * dpr);
  canvas.height = Math.round(logicalH * dpr);
  const ctx = canvas.getContext("2d");
  if (!ctx) return null;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  return ctx;
}

function osDrawHeavyKeeperCanvas(canvas: HTMLCanvasElement): void {
  const w = 520;
  const h = 230;
  const ctx = osSetupHiDpiCanvas(canvas, w, h);
  if (!ctx) return;

  const bg = osReadCssVar("--canvas-bg", "#ffffff");
  const track = osReadCssVar("--canvas-grid", "#e2e8f0");
  const textInk = osReadCssVar("--canvas-text", "#0f172a");
  const mutedInk = osReadCssVar("--canvas-muted", "#475569");
  const cPrimary = osReadCssVar("--canvas-bar-primary", "#2563eb");

  ctx.clearRect(0, 0, w, h);
  ctx.fillStyle = bg;
  ctx.fillRect(0, 0, w, h);

  const talkers = (appState.liveTelemetry?.top_sources ?? []).slice(0, 7);
  ctx.font = "12px ui-monospace, SFMono-Regular, Menlo, monospace";

  if (talkers.length === 0) {
    ctx.fillStyle = mutedInk;
    ctx.textAlign = "center";
    ctx.fillText("No HeavyKeeper Top-K flows observed in current window", w / 2, h / 2 - 4);
    ctx.fillText("Top talkers appear automatically once telemetry events arrive", w / 2, h / 2 + 16);
    ctx.textAlign = "left";
    return;
  }

  const maxCount = Math.max(1, ...talkers.map((t) => (Number.isFinite(t.count) && t.count > 0 ? t.count : 0)));
  const rowH = Math.max(24, Math.floor((h - 24) / Math.max(1, talkers.length)));
  const labelW = 165;
  const valW = 72;
  const maxBarW = Math.max(80, w - labelW - valW - 28);

  talkers.forEach((item, idx) => {
    const y = 14 + idx * rowH;
    const barH = Math.max(12, rowH - 9);
    const barW = Math.max(4, Math.round((maxBarW * Math.max(0, item.count)) / maxCount));
    const lbl = item.key.length > 22 ? `${item.key.slice(0, 19)}...` : item.key;

    ctx.fillStyle = textInk;
    ctx.fillText(lbl, 12, y + 14, labelW - 10);
    ctx.fillStyle = track;
    ctx.fillRect(labelW, y + 3, maxBarW, barH);
    ctx.fillStyle = cPrimary;
    ctx.fillRect(labelW, y + 3, barW, barH);
    ctx.fillStyle = mutedInk;
    ctx.fillText(`${item.count} ev`, labelW + maxBarW + 8, y + 14, valW);
  });
}

function osDrawSoftIrqCanvas(canvas: HTMLCanvasElement): void {
  const w = 520;
  const h = 230;
  const ctx = osSetupHiDpiCanvas(canvas, w, h);
  if (!ctx) return;

  const bg = osReadCssVar("--canvas-bg", "#ffffff");
  const track = osReadCssVar("--canvas-grid", "#e2e8f0");
  const textInk = osReadCssVar("--canvas-text", "#0f172a");
  const mutedInk = osReadCssVar("--canvas-muted", "#475569");
  const cWarn = osReadCssVar("--canvas-bar-warn", "#d97706");
  const cDanger = osReadCssVar("--canvas-bar-danger", "#dc2626");
  const cSuccess = osReadCssVar("--success", "#059669");

  ctx.clearRect(0, 0, w, h);
  ctx.fillStyle = bg;
  ctx.fillRect(0, 0, w, h);

  const cores = [...(appState.liveTelemetry?.per_core_softirq_delta_x10 ?? [])]
    .sort((a, b) => a[0] - b[0])
    .slice(0, 8);
  ctx.font = "12px ui-monospace, SFMono-Regular, Menlo, monospace";

  if (cores.length === 0) {
    ctx.fillStyle = mutedInk;
    ctx.textAlign = "center";
    ctx.fillText("No /proc/stat per-core SoftIRQ delta samples available", w / 2, h / 2 - 4);
    ctx.fillText("Ensure firewall-agent --telemetry is running", w / 2, h / 2 + 16);
    ctx.textAlign = "left";
    return;
  }

  const labelW = 78;
  const valW = 58;
  const maxBarW = Math.max(100, w - labelW - valW - 24);
  const topPad = 22;
  const rowH = Math.max(20, Math.floor((h - topPad - 10) / Math.max(1, cores.length)));

  // Fixed 0%..100% reference gridlines so SoftIRQ percentages are never distorted by event counts
  ctx.strokeStyle = track;
  ctx.lineWidth = 1;
  ctx.fillStyle = mutedInk;
  for (const pctMark of [0, 25, 50, 75, 100]) {
    const gx = labelW + Math.round((maxBarW * pctMark) / 100);
    ctx.beginPath();
    ctx.moveTo(gx, topPad - 4);
    ctx.lineTo(gx, h - 8);
    ctx.stroke();
    ctx.fillText(`${pctMark}%`, gx - 10, 13);
  }

  cores.forEach(([cpu, pctX10], idx) => {
    const pct = Math.min(100, Math.max(0, pctX10 / 10));
    const y = topPad + idx * rowH;
    const barH = Math.max(10, rowH - 7);
    const barW = Math.max(2, Math.round((maxBarW * pct) / 100));
    const color = pct > 70 ? cDanger : pct > 40 ? cWarn : cSuccess;

    ctx.fillStyle = textInk;
    ctx.fillText(`CPU #${cpu}`, 12, y + 12, labelW - 14);
    ctx.fillStyle = track;
    ctx.fillRect(labelW, y + 2, maxBarW, barH);
    ctx.fillStyle = color;
    ctx.fillRect(labelW, y + 2, barW, barH);
    ctx.fillStyle = mutedInk;
    ctx.fillText(`${pct.toFixed(1)}%`, labelW + maxBarW + 8, y + 12, valW);
  });
}

function osIpProtoToL4(proto: number): L4Proto | null {
  if (proto === 6) return "tcp";
  if (proto === 17) return "udp";
  if (proto === 1) return "icmp";
  if (proto === 58) return "icmpv6";
  if (proto === 132) return "sctp";
  if (proto === 47) return "gre";
  if (proto === 50) return "esp";
  if (proto === 51) return "ah";
  return null;
}

function osIpv4ToU32(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let acc = 0;
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    const n = Number.parseInt(p, 10);
    if (n < 0 || n > 255) return null;
    acc = (acc * 256 + n) >>> 0;
  }
  return acc;
}

function osInferZoneForIp(cfg: FirewallConfig, ip: string, fallbackRole: "internal" | "external"): string {
  const ipNum = osIpv4ToU32(ip);
  if (ipNum !== null) {
    let bestZone: string | null = null;
    let bestPrefix = -1;
    for (const iface of cfg.node_local.interfaces) {
      if (!iface.zone) continue;
      for (const cidr of [...iface.node_addresses, ...iface.floating_vips.map((v) => v.address)]) {
        const [netIp, prefStr] = cidr.split("/");
        const netNum = osIpv4ToU32(netIp ?? "");
        const pref = Number.parseInt(prefStr ?? "", 10);
        if (netNum === null || !Number.isFinite(pref) || pref < 0 || pref > 32) continue;
        const mask = pref === 0 ? 0 : ((0xffffffff << (32 - pref)) >>> 0);
        if ((ipNum & mask) === (netNum & mask) && pref > bestPrefix) {
          bestPrefix = pref;
          bestZone = iface.zone;
        }
      }
    }
    if (bestZone) return bestZone;
  }
  const byRole = cfg.cluster_shared.zones.find((z) =>
    fallbackRole === "external"
      ? z.role === "external" || z.role === "external_dedicated"
      : z.role === "internal" || z.role === "dmz",
  );
  return byRole?.name ?? cfg.cluster_shared.zones[0]?.name ?? (fallbackRole === "external" ? "wan" : "lan");
}

function osShowOneTimeCredentialsModal(opts: {
  username: string;
  totpSecret?: string | null;
  otpauthUri?: string | null;
  cert?: IssuedMtlsCertPayload | null;
}): void {
  openOneTimeSecretModal({
    title: `One-Time Credentials for "${opts.username}"`,
    subtitle: "These ephemeral secrets are zeroized on the server after issuance and cannot be retrieved again.",
    warning: "Copy or download all credentials below before closing this dialog.",
    renderSecrets: (box) => {
      if (opts.totpSecret) {
        box.appendChild(
          el(
            "div",
            { className: "card form-stack" },
            el("div", { className: "card-title" }, "One-Time TOTP Authenticator Secret"),
            el("code", { className: "code-block" }, opts.totpSecret),
            opts.otpauthUri ? el("div", { className: "cell-sub mono" }, opts.otpauthUri) : null,
            el(
              "div",
              { className: "row-actions" },
              el(
                "button",
                {
                  type: "button",
                  className: "btn btn-sm btn-primary",
                  onClick: () => {
                    void navigator.clipboard?.writeText(opts.totpSecret ?? "");
                    showToast("TOTP Base32 secret copied", "", "success");
                  },
                },
                svgIcon("copy"),
                "Copy TOTP Secret",
              ),
              opts.otpauthUri
                ? el(
                    "button",
                    {
                      type: "button",
                      className: "btn btn-sm btn-secondary",
                      onClick: () => {
                        void navigator.clipboard?.writeText(opts.otpauthUri ?? "");
                        showToast("otpauth:// URI copied", "", "success");
                      },
                    },
                    svgIcon("copy"),
                    "Copy otpauth:// URI",
                  )
                : null,
            ),
          ),
        );
      }
      if (opts.cert) {
        const cert = opts.cert;
        const certPem = cert.cert_pem ?? (cert.cert_der_b64 ? wrapB64AsPem("CERTIFICATE", cert.cert_der_b64) : "");
        const keyPem = cert.private_key_pem ?? (cert.private_key_pkcs8_der_b64 ? wrapB64AsPem("PRIVATE KEY", cert.private_key_pkcs8_der_b64) : "");
        box.appendChild(
          el(
            "div",
            { className: "card form-stack" },
            el(
              "div",
              { className: "card-title" },
              `Client mTLS Certificate (${cert.common_name})`,
              badge(`x5t=${cert.x5t_s256.slice(0, 16)}…`, "mono"),
            ),
            el(
              "div",
              { className: "row-actions" },
              certPem
                ? el(
                    "button",
                    {
                      type: "button",
                      className: "btn btn-sm btn-primary",
                      onClick: () => triggerDownload(`${cert.common_name}-client.crt`, certPem, "application/x-pem-file"),
                    },
                    svgIcon("download"),
                    `Download ${cert.common_name}-client.crt`,
                  )
                : null,
              keyPem
                ? el(
                    "button",
                    {
                      type: "button",
                      className: "btn btn-sm btn-danger",
                      onClick: () => triggerDownload(`${cert.common_name}-client.key`, keyPem, "application/x-pem-file"),
                    },
                    svgIcon("download"),
                    `Download ${cert.common_name}-client.key`,
                  )
                : null,
            ),
            certPem ? collapsibleCode("Preview client certificate PEM", certPem) : null,
          ),
        );
      }
    },
  });
}

function osProtoName(proto: number): string {
  if (proto === 6) return "TCP";
  if (proto === 17) return "UDP";
  if (proto === 1) return "ICMP";
  if (proto === 58) return "ICMPv6";
  return `proto/${proto}`;
}

function osParsePrometheusRows(raw: string): Array<{ name: string; value: string; help: string }> {
  const helps = new Map<string, string>();
  const rows: Array<{ name: string; value: string; help: string }> = [];
  for (const line of raw.split("\n")) {
    const t = line.trim();
    if (!t) continue;
    if (t.startsWith("# HELP ")) {
      const rest = t.slice(7);
      const sp = rest.indexOf(" ");
      if (sp > 0) helps.set(rest.slice(0, sp), rest.slice(sp + 1));
    } else if (!t.startsWith("#")) {
      const parts = t.split(/\s+/);
      if (parts.length >= 2) {
        const key = parts[0];
        const baseName = key.includes("{") ? key.slice(0, key.indexOf("{")) : key;
        rows.push({ name: key, value: parts[1], help: helps.get(baseName) ?? "" });
      }
    }
  }
  return rows;
}

// ==================== SECTION 8: MONITOR & AUDIT ====================

export function renderMonitorView(root: HTMLElement, actions: OpsSystemActions): void {
  clearEl(root);
  const activeTab = appState.subTabs.monitor || "telemetry";

  root.appendChild(
    el(
      "div",
      { className: "page-header" },
      el(
        "div",
        null,
        el("h2", { className: "page-title" }, "Live Monitor, SSE & Cryptographic Audit"),
        el("p", { className: "page-sub" }, "RAM HeavyKeeper Top-K telemetry (<= 48 MB, Zero-Disk-Write), SSE event stream, and Hash-Chain audit trail"),
      ),
      el(
        "div",
        { className: "page-actions" },
        el("button", { type: "button", className: "btn btn-sm btn-secondary", onClick: () => void actions.refreshMetrics() }, svgIcon("refresh"), "Refresh Metrics"),
        el("button", { type: "button", className: "btn btn-sm btn-secondary", onClick: () => void actions.refreshAudit() }, "Refresh Audit"),
      ),
    ),
  );

  root.appendChild(
    subtabBar(
      [
        { id: "telemetry", label: "Telemetry & Top-K" },
        { id: "conntrack", label: "Active Sessions (Conntrack)", count: appState.conntrackTotal || undefined },
        { id: "decisions", label: "Firewall Decisions (Live)", count: appState.decisions.length },
        { id: "sse", label: "SSE Event Stream", count: appState.sseEvents.length },
        { id: "audit", label: "Audit Trail (Hash-Chain)", count: appState.auditTrail?.entries.length },
      ],
      activeTab,
      (id) => {
        setSubTab("monitor", id);
        if (id === "audit") void actions.refreshAudit();
        if (id === "telemetry") void actions.refreshMetrics();
        if (id === "decisions") void actions.refreshDecisions();
        if (id === "conntrack") void actions.refreshConntrack();
      },
    ),
  );

  if (activeTab === "telemetry") {
    setWorkspaceLiveUpdater((topics) => {
      if (topics.has("telemetry") || topics.has("iface_telemetry") || topics.has("status")) {
        renderMonitorView(root, actions);
      }
    });
    const live = appState.liveTelemetry;
    const ifaceTel = appState.interfaceTelemetry;
    const memTot = live && live.mem_total_kb > 0 ? Math.round(live.mem_total_kb / 1024) : 0;
    const memUsed = live && live.mem_total_kb > 0 ? Math.max(0, Math.round((live.mem_total_kb - live.mem_available_kb) / 1024)) : 0;
    const memPct = memTot > 0 ? Math.round((memUsed * 100) / memTot) : 0;
    const psiCpu = live ? live.psi_cpu_some_avg10_x100 / 100 : 0;
    const psiMem = live ? live.psi_mem_some_avg10_x100 / 100 : 0;
    const ctCount = ifaceTel?.conntrack_count ?? 0;
    const ctMax = ifaceTel?.conntrack_max ?? 0;
    const ctPct = ctMax > 0 ? Math.round((ctCount * 100) / ctMax) : 0;

    root.appendChild(
      el(
        "div",
        { className: "kpi-grid" },
        el("div", { className: "kpi-card" }, el("div", { className: "kpi-label" }, "RAM Usage"), el("div", { className: "kpi-value" }, memTot > 0 ? `${memPct}%` : "—"), meterBar(memPct, 100, memPct > 85 ? "danger" : memPct > 70 ? "warn" : "ok"), el("div", { className: "kpi-meta" }, `${memUsed} / ${memTot} MiB`)),
        el("div", { className: "kpi-card" }, el("div", { className: "kpi-label" }, "PSI CPU / Memory (avg10)"), el("div", { className: "kpi-value" }, `${psiCpu.toFixed(2)}%`), meterBar(Math.round(psiCpu), 100, psiCpu > 40 ? "warn" : "ok"), el("div", { className: "kpi-meta" }, `PSI Memory: ${psiMem.toFixed(2)}%`)),
        el("div", { className: "kpi-card" }, el("div", { className: "kpi-label" }, "Netfilter Conntrack"), el("div", { className: "kpi-value" }, String(ctCount)), meterBar(ctPct, 100, ctPct > 85 ? "danger" : ctPct > 70 ? "warn" : "ok"), el("div", { className: "kpi-meta" }, ctMax > 0 ? `${ctCount} / ${ctMax} (${ctPct}%)` : "Kernel table counter")),
        el("div", { className: "kpi-card" }, el("div", { className: "kpi-label" }, "Ring Events / RAM PCAP"), el("div", { className: "kpi-value" }, String(live?.ring_events ?? 0)), el("div", { className: "kpi-meta" }, `Dropped: ${live?.dropped_events_total ?? 0} · PCAP: ${live?.pcap_packets ?? 0} pkt · Audit: ${live?.audit_entries ?? 0}`)),
      ),
    );

    const hkCanvas = document.createElement("canvas");
    hkCanvas.className = "monitor-canvas-split";
    osDrawHeavyKeeperCanvas(hkCanvas);

    const sirqCanvas = document.createElement("canvas");
    sirqCanvas.className = "monitor-canvas-split";
    osDrawSoftIrqCanvas(sirqCanvas);

    root.appendChild(
      el(
        "div",
        { className: "grid-2" },
        el(
          "section",
          { className: "card" },
          el(
            "div",
            { className: "card-head" },
            el("div", { className: "card-title" }, svgIcon("activity"), "HeavyKeeper Top-K Talkers (RAM)"),
            badge(`${(live?.top_sources ?? []).length} active`, "primary"),
          ),
          el("div", { className: "canvas-wrap" }, hkCanvas),
        ),
        el(
          "section",
          { className: "card" },
          el(
            "div",
            { className: "card-head" },
            el("div", { className: "card-title" }, svgIcon("server"), "Per-Core SoftIRQ % (/proc/stat)"),
            badge("0–100% scale", "neutral"),
          ),
          el("div", { className: "canvas-wrap" }, sirqCanvas),
        ),
      ),
    );

    const promRows = osParsePrometheusRows(appState.metricsText);
    root.appendChild(
      el(
        "section",
        { className: "card form-stack" },
        el("div", { className: "card-head" }, el("div", { className: "card-title" }, "Prometheus Counters (/api/v1/metrics)"), badge(`${promRows.length} metrics`, "neutral")),
        promRows.length === 0
          ? emptyState("Metrics snapshot not loaded yet", "Click \"Refresh Metrics\" to fetch Control Plane and Data Plane counters.")
          : enhanceInteractiveTable(
              el(
                "div",
                { className: "table-wrap" },
                el(
                  "table",
                  { className: "data-table" },
                  el("thead", null, el("tr", null, el("th", null, "Metric"), el("th", null, "Value"), el("th", null, "Description"))),
                  el(
                    "tbody",
                    null,
                    ...promRows.map((r) =>
                      el("tr", null, el("td", { className: "mono" }, r.name), el("td", { className: "mono" }, el("strong", null, r.value)), el("td", { className: "cell-sub" }, r.help || "—")),
                    ),
                  ),
                ),
              ),
              { searchPlaceholder: "Search Prometheus metrics…" },
            ),
        appState.metricsText ? collapsibleCode("Show raw Prometheus text/plain format", appState.metricsText) : null,
      ),
    );
  } else if (activeTab === "decisions") {
    const astSrc = textInput(appState.decisionsFilter.srcCidr, "10.0.0.0/8 (opt.)");
    const astDst = textInput(appState.decisionsFilter.dstCidr, "198.51.100.0/24 (opt.)");
    const astPort = textInput(appState.decisionsFilter.dstPort, "443 (opt.)");
    const astSni = textInput(appState.decisionsFilter.sniSuffix, "example.com (opt.)");
    const astVerdict = selectInput(
      [
        { value: "", label: "Any Verdict" },
        { value: "allow", label: "Allow / Pass" },
        { value: "deny", label: "Deny / Drop / Block" },
      ],
      appState.decisionsFilter.verdict ?? "",
    );
    const astRuleId = textInput(appState.decisionsFilter.ruleId ?? "", "rule_id or reason (opt.)");

    const syncFilterState = () => {
      appState.decisionsFilter.srcCidr = astSrc.value;
      appState.decisionsFilter.dstCidr = astDst.value;
      appState.decisionsFilter.dstPort = astPort.value;
      appState.decisionsFilter.sniSuffix = astSni.value;
      appState.decisionsFilter.verdict = astVerdict.value;
      appState.decisionsFilter.ruleId = astRuleId.value;
    };
    astSrc.addEventListener("input", syncFilterState);
    astDst.addEventListener("input", syncFilterState);
    astPort.addEventListener("input", syncFilterState);
    astSni.addEventListener("input", syncFilterState);
    astVerdict.addEventListener("change", syncFilterState);
    astRuleId.addEventListener("input", syncFilterState);

    const escapeCsvCell = (raw: string): string => {
      const s = String(raw ?? "");
      const safe = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
      return `"${safe.replace(/"/g, '""')}"`;
    };
    const exportCsvBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-sm btn-secondary",
        onClick: () => {
          const header = ["timestamp_utc", "verdict", "src_ip", "src_port", "dst_ip", "dst_port", "proto", "rule_id", "reason", "sni", "ja4"];
          const rows = appState.decisions.map((ev) => [
            new Date(ev.timestamp_utc_ms).toISOString(),
            ev.verdict,
            ev.src_ip,
            ev.src_port !== null && ev.src_port !== undefined ? String(ev.src_port) : "",
            ev.dst_ip,
            ev.dst_port !== null && ev.dst_port !== undefined ? String(ev.dst_port) : "",
            osProtoName(ev.proto),
            ev.rule_id ?? "",
            ev.reason ?? "",
            ev.sni ?? "",
            ev.ja4 ?? "",
          ].map(escapeCsvCell).join(","));
          triggerDownload("firewall-decisions.csv", [header.join(","), ...rows].join("\n"), "text/csv");
          showToast(`Exported ${appState.decisions.length} event(s) to CSV`, "", "success");
        },
      },
      svgIcon("download"),
      "Export CSV",
    );
    const exportJsonBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-sm btn-secondary",
        onClick: () => {
          triggerDownload("firewall-decisions.json", JSON.stringify(appState.decisions, null, 2), "application/json");
          showToast(`Exported ${appState.decisions.length} event(s) to JSON`, "", "success");
        },
      },
      svgIcon("download"),
      "Export JSON",
    );

    const subtitleEl = el("div", { className: "card-sub" });
    const pauseBtn = el("button", {
      type: "button",
      className: appState.decisionsPaused ? "btn btn-sm btn-primary" : "btn btn-sm btn-secondary",
      onClick: () => {
        appState.decisionsPaused = !appState.decisionsPaused;
        pauseBtn.className = appState.decisionsPaused ? "btn btn-sm btn-primary" : "btn btn-sm btn-secondary";
        pauseBtn.textContent = appState.decisionsPaused ? "Resume Live Tail" : "Pause Live Tail";
      },
    }, appState.decisionsPaused ? "Resume Live Tail" : "Pause Live Tail");

    const applyFilterBtn = bindAsyncButton(
      el("button", { type: "button", className: "btn btn-sm btn-primary" }, svgIcon("search"), "Apply Filter AST"),
      async () => {
        syncFilterState();
        await actions.refreshDecisions(buildDecisionsFilterAst(appState.decisionsFilter));
      },
    );

    const clearFilterBtn = bindAsyncButton(
      el("button", { type: "button", className: "btn btn-sm btn-ghost" }, "Clear Filter"),
      async () => {
        astSrc.value = "";
        astDst.value = "";
        astPort.value = "";
        astSni.value = "";
        astVerdict.value = "";
        astRuleId.value = "";
        syncFilterState();
        await actions.refreshDecisions(null);
      },
    );

    const decisionsTableSlot = el("div");
    const renderDecisionsSlot = () => {
      subtitleEl.textContent = `In RAM ring: ${appState.decisionsTotal} · Matched: ${appState.decisionsMatched} · NFLOG (ACL/DAI) + IPS + DNS Live Tail`;
      clearEl(decisionsTableSlot);
      if (appState.decisions.length === 0) {
        decisionsTableSlot.appendChild(
          emptyState(
            "No decision events in RAM ring",
            "Start the `firewall-agent --telemetry` collector or trigger kernel NFLOG ACL/DAI, IPS, or DNS Proxy events, or relax Filter AST conditions.",
          ),
        );
        return;
      }
      decisionsTableSlot.appendChild(
        enhanceInteractiveTable(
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
                  el("th", null, "Time (UTC)"),
                  el("th", null, "Verdict"),
                  el("th", null, "Flow (Src → Dst)"),
                  el("th", null, "Protocol"),
                  el("th", null, "Rule / Reason / SNI"),
                  el("th", null, "Quick Actions"),
                ),
              ),
              el(
                "tbody",
                null,
                ...appState.decisions.map((ev) => {
                  const isAllow = ev.verdict.toLowerCase().includes("allow") || ev.verdict.toLowerCase().includes("pass");
                  const srcCidr = ev.src_ip.includes(":") ? `${ev.src_ip}/128` : `${ev.src_ip}/32`;
                  return el(
                    "tr",
                    null,
                    el("td", { className: "mono cell-sub" }, new Date(ev.timestamp_utc_ms).toISOString().replace("T", " ").slice(0, 19)),
                    el("td", null, badge(ev.verdict.toUpperCase(), isAllow ? "success" : "danger")),
                    el("td", { className: "mono" }, `${ev.src_ip}${ev.src_port ? `:${ev.src_port}` : ""} → ${ev.dst_ip}${ev.dst_port ? `:${ev.dst_port}` : ""}`),
                    el("td", null, badge(osProtoName(ev.proto), "neutral")),
                    el(
                      "td",
                      null,
                      el(
                        "div",
                        { className: "cell-stack" },
                        el("span", { className: "mono" }, ev.rule_id ?? ev.reason ?? "—"),
                        ev.sni || ev.ja4 ? el("span", { className: "cell-sub mono" }, [ev.sni ? `SNI: ${ev.sni}` : "", ev.ja4 ? `JA4: ${ev.ja4}` : ""].filter(Boolean).join(" · ")) : null,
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
                            className: "btn btn-xs btn-ghost",
                            title: `Filter live log tail by ${srcCidr}`,
                            onClick: () => {
                              astSrc.value = srcCidr;
                              syncFilterState();
                              void actions.refreshDecisions(buildDecisionsFilterAst(appState.decisionsFilter));
                            },
                          },
                          "Filter Src",
                        ),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "btn btn-xs btn-secondary",
                            onClick: () => {
                              appState.simulatorPrefill = {
                                src_ip: ev.src_ip,
                                dst_ip: ev.dst_ip,
                                dst_port: ev.dst_port ?? undefined,
                                proto: ev.proto === 17 ? "udp" : ev.proto === 1 ? "icmp" : ev.proto === 58 ? "icmpv6" : "tcp",
                              };
                              actions.navigate("diag", "simulator");
                            },
                          },
                          "Simulate",
                        ),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "btn btn-xs btn-secondary mutating-btn",
                            onClick: () => {
                              const cfgCur = appState.workingConfig;
                              const baseId = `staged_${ev.src_ip.replace(/[^a-zA-Z0-9]/g, "_")}_${ev.dst_port ?? "any"}`;
                              let ruleId = baseId;
                              let suffix = 2;
                              while (cfgCur.cluster_shared.rules.some((r) => r.id === ruleId)) {
                                ruleId = `${baseId}_${suffix}`;
                                suffix += 1;
                              }
                              const proto = osIpProtoToL4(ev.proto);
                              const inZone = osInferZoneForIp(cfgCur, ev.src_ip, "internal");
                              const outZone = osInferZoneForIp(cfgCur, ev.dst_ip, "external");
                              mutateConfig((c) => {
                                const rule = makeDefaultRule(ruleId);
                                rule.family = ev.src_ip.includes(":") ? "ipv6" : "ipv4";
                                rule.ingress_zone = inZone;
                                rule.egress_zone = outZone;
                                rule.source = { cidr: srcCidr };
                                rule.destination = { cidr: ev.dst_ip.includes(":") ? `${ev.dst_ip}/128` : `${ev.dst_ip}/32` };
                                rule.protocol = proto;
                                rule.destination_ports =
                                  ev.dst_port && (proto === "tcp" || proto === "udp" || proto === "sctp")
                                    ? [{ start: ev.dst_port, end: ev.dst_port }]
                                    : [];
                                rule.action = isAllow ? "deny" : "allow";
                                c.cluster_shared.rules.push(rule);
                              }, { renderWorkspace: false });
                              showToast(`Rule "${ruleId}" (${inZone} → ${outZone}) added to candidate (unapplied)`, "Review and apply via Staging → Commit-Confirm", "info");
                            },
                          },
                          "Rule → Draft",
                        ),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "btn btn-xs btn-danger-outline mutating-btn",
                            onClick: () => actions.openEmergencyRevoke(srcCidr),
                          },
                          "Revoke",
                        ),
                      ),
                    ),
                  );
                }),
              ),
            ),
          ),
          { searchPlaceholder: "Quick search loaded events…" },
        ),
      );
      syncMutatingControls(isUiReadOnly(), canEmergencyPromoteHa());
    };
    renderDecisionsSlot();
    setWorkspaceLiveUpdater((topics) => {
      if (topics.has("decisions")) renderDecisionsSlot();
    });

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
            el(
              "div",
              { className: "card-title" },
              svgIcon("filter"),
              "Unified Live Log Tail (ACL NFLOG · DAI · IPS · Protective DNS)",
              badge(appState.sseStatus === "connected" && !appState.decisionsPaused ? "LIVE SSE" : "PAUSED", appState.sseStatus === "connected" && !appState.decisionsPaused ? "success" : "neutral"),
            ),
            subtitleEl,
          ),
          el("div", { className: "row-actions" }, pauseBtn, exportCsvBtn, exportJsonBtn, clearFilterBtn, applyFilterBtn),
        ),
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Src CIDR", astSrc),
          fieldWrap("Dst CIDR", astDst),
          fieldWrap("Dst Port", astPort),
          fieldWrap("SNI Suffix", astSni),
          fieldWrap("Verdict", astVerdict),
          fieldWrap("Rule ID / Reason", astRuleId),
        ),
        decisionsTableSlot,
      ),
    );
  } else if (activeTab === "sse") {
    setWorkspaceLiveUpdater((topics) => {
      if (topics.has("sse")) renderMonitorView(root, actions);
    });
    root.appendChild(
      el(
        "section",
        { className: "card" },
        el(
          "div",
          { className: "card-head" },
          el("div", { className: "card-title" }, "Control Plane Event Stream (SSE + DPoP)", badge(appState.sseStatusText, appState.sseStatus === "connected" ? "success" : "warn")),
          el(
            "div",
            { className: "row-actions" },
            el(
              "button",
              {
                type: "button",
                className: "btn btn-xs btn-secondary",
                onClick: () => {
                  appState.ssePaused = !appState.ssePaused;
                  notifyState("sse");
                },
              },
              appState.ssePaused ? "Resume" : "Pause",
            ),
            el(
              "button",
              {
                type: "button",
                className: "btn btn-xs btn-ghost",
                onClick: () => {
                  appState.sseEvents = [];
                  notifyState("sse");
                },
              },
              "Clear",
            ),
          ),
        ),
        appState.sseEvents.length === 0
          ? emptyState("No SSE events yet", "Commits, rollbacks, SSF session revocations, and alerts appear here in real time.")
          : el(
              "div",
              { className: "table-wrap" },
              el(
                "table",
                { className: "data-table" },
                el("thead", null, el("tr", null, el("th", null, "Time"), el("th", null, "Event"))),
                el(
                  "tbody",
                  null,
                  ...[...appState.sseEvents].reverse().map((ev) =>
                    el("tr", null, el("td", { className: "mono" }, ev.ts), el("td", { className: "mono" }, ev.raw)),
                  ),
                ),
              ),
            ),
      ),
    );
  } else if (activeTab === "conntrack") {
    const f = appState.conntrackFilter;
    const srcIn = textInput(f.srcCidr, "10.0.10.0/24 or 10.0.10.5");
    const dstIn = textInput(f.dstCidr, "198.51.100.0/24");
    const protoSel = selectInput(
      [
        { value: "", label: "All protocols" },
        { value: "tcp", label: "TCP (6)" },
        { value: "udp", label: "UDP (17)" },
        { value: "icmp", label: "ICMP (1)" },
        { value: "icmpv6", label: "ICMPv6 (58)" },
      ],
      f.proto,
    );
    const spIn = textInput(f.srcPort, "e.g. 54321");
    const dpIn = textInput(f.dstPort, "e.g. 443");
    const markIn = textInput(f.mark, "e.g. 0x64 or 100");
    const limSel = selectInput(
      [
        { value: "100", label: "100 rows" },
        { value: "200", label: "200 rows" },
        { value: "500", label: "500 rows" },
        { value: "1000", label: "1000 rows" },
      ],
      String(f.limit || 200),
    );
    const syncFilter = () => {
      appState.conntrackFilter = {
        srcCidr: srcIn.value.trim(),
        dstCidr: dstIn.value.trim(),
        proto: protoSel.value,
        srcPort: spIn.value.trim(),
        dstPort: dpIn.value.trim(),
        mark: markIn.value.trim(),
        limit: Number.parseInt(limSel.value, 10) || 200,
      };
    };

    const pauseBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-sm btn-secondary",
        onClick: () => {
          appState.conntrackPaused = !appState.conntrackPaused;
          pauseBtn.textContent = appState.conntrackPaused ? "Resume Auto-Refresh" : "Pause Auto-Refresh";
          if (!appState.conntrackPaused) void actions.refreshConntrack();
        },
      },
      appState.conntrackPaused ? "Resume Auto-Refresh" : "Pause Auto-Refresh",
    );

    const sessionsHost = el("div", { className: "form-stack" });

    const killSingleSession = (s: ConntrackSessionDto) => {
      if (s.ct_id === null) {
        showToast("Conntrack entry has no ct_id", "Use the filter-based Kill Matching Sessions action instead.", "warn");
        return;
      }
      const ctId = s.ct_id;
      const tupleLabel = `${s.proto_name} ${s.src_ip ?? "?"}${s.src_port !== null ? `:${s.src_port}` : ""} → ${s.dst_ip ?? "?"}${s.dst_port !== null ? `:${s.dst_port}` : ""}`;
      openConfirmModal(
        `Kill Conntrack Session #${ctId}?`,
        `This immediately deletes kernel conntrack entry #${ctId} (${tupleLabel}). Active TCP/UDP flows will be terminated.`,
        "Kill Session",
        async () => {
          const res = await apiFetch("/api/v1/runtime/conntrack/kill", "POST", { ct_id: ctId });
          const txt = await res.text();
          if (!res.ok) {
            showToast("Failed to kill conntrack session", txt, "error");
            return;
          }
          showToast(`Conntrack session #${ctId} killed`, txt, "success");
          await actions.refreshConntrack();
        },
      );
    };

    const renderConntrackTable = () => {
      clearEl(sessionsHost);
      const sessions = appState.conntrackSessions;
      const total = appState.conntrackTotal;
      sessionsHost.appendChild(
        el(
          "section",
          { className: "card" },
          el(
            "div",
            { className: "card-head" },
            el(
              "div",
              { className: "card-title" },
              "Live Kernel Conntrack Table (NFNETLINK_SUBSYS_CTNETLINK)",
              badge(`Matched: ${total}`, "mono"),
              badge(`Showing: ${sessions.length}`, "neutral"),
              appState.conntrackPaused ? badge("PAUSED", "warn") : badge("LIVE 5s", "success"),
            ),
          ),
          sessions.length === 0
            ? emptyState(
                "No matching conntrack sessions",
                appState.runtime?.dataplane_mode === "dev_mock"
                  ? "Dev mock dataplane reports an empty conntrack table unless populated."
                  : "Adjust filters or click Apply Filter & Refresh to query active flows.",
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
                      el("th", null, "CT ID"),
                      el("th", null, "Proto / State"),
                      el("th", null, "Original (Src → Dst)"),
                      el("th", null, "Reply Tuple"),
                      el("th", null, "Orig Pkts / Bytes"),
                      el("th", null, "Reply Pkts / Bytes"),
                      el("th", null, "Mark / Zone / Rule"),
                      el("th", null, "TTL"),
                      el("th", null, "Action"),
                    ),
                  ),
                  el(
                    "tbody",
                    null,
                    ...sessions.map((s) => {
                      const origSrc = `${s.src_ip ?? "—"}${s.src_port !== null ? `:${s.src_port}` : ""}`;
                      const origDst = `${s.dst_ip ?? "—"}${s.dst_port !== null ? `:${s.dst_port}` : ""}`;
                      const repText = s.reply_src_ip || s.reply_dst_ip ? `${s.reply_src_ip ?? "—"} → ${s.reply_dst_ip ?? "—"}` : "—";
                      const ruleLbl =
                        s.rule_uid !== null && s.rule_gen !== null ? `u${s.rule_uid}:g${s.rule_gen}` : "—";
                      const stateBadge = s.tcp_state_name
                        ? badge(
                            s.tcp_state_name,
                            s.tcp_state_name === "ESTABLISHED"
                              ? "success"
                              : s.tcp_state_name.includes("SYN")
                                ? "warn"
                                : "neutral",
                          )
                        : null;
                      return el(
                        "tr",
                        null,
                        el("td", { className: "mono" }, s.ct_id !== null ? `#${s.ct_id}` : "—"),
                        el("td", null, badge(s.proto_name, "primary"), stateBadge),
                        el("td", { className: "mono" }, `${origSrc} → ${origDst}`),
                        el("td", { className: "mono cell-sub" }, repText),
                        el("td", { className: "mono" }, `${s.orig_packets} / ${osFormatByteCount(s.orig_bytes)}`),
                        el("td", { className: "mono" }, `${s.reply_packets} / ${osFormatByteCount(s.reply_bytes)}`),
                        el(
                          "td",
                          { className: "mono cell-sub" },
                          `m=0x${(s.mark ?? 0).toString(16)} · z=${s.zone_id ?? 0} · ${ruleLbl}`,
                        ),
                        el("td", { className: "mono" }, s.timeout_secs !== null ? `${s.timeout_secs}s` : "—"),
                        el(
                          "td",
                          null,
                          el(
                            "button",
                            {
                              type: "button",
                              className: "btn btn-xs btn-danger-outline mutating-btn",
                              disabled: s.ct_id === null,
                              onClick: () => killSingleSession(s),
                            },
                            "Kill",
                          ),
                        ),
                      );
                    }),
                  ),
                ),
              ),
        ),
      );
      syncMutatingControls(isUiReadOnly(), canEmergencyPromoteHa());
    };

    root.appendChild(
      el(
        "section",
        { className: "card form-stack" },
        el("div", { className: "card-title" }, "Conntrack Session Filter & Bulk Termination"),
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Source IP / CIDR", srcIn),
          fieldWrap("Destination IP / CIDR", dstIn),
          fieldWrap("L4 Protocol", protoSel),
          fieldWrap("Source Port", spIn),
          fieldWrap("Destination Port", dpIn),
          fieldWrap("CT Mark (dec or 0x hex)", markIn),
          fieldWrap("Display Limit", limSel),
        ),
        el(
          "div",
          { className: "row-actions" },
          bindAsyncButton(
            el("button", { type: "button", className: "btn btn-sm btn-primary" }, svgIcon("refresh"), "Apply Filter & Refresh"),
            async () => {
              syncFilter();
              await actions.refreshConntrack();
            },
          ),
          el(
            "button",
            {
              type: "button",
              className: "btn btn-sm btn-secondary",
              onClick: () => {
                srcIn.value = "";
                dstIn.value = "";
                protoSel.value = "";
                spIn.value = "";
                dpIn.value = "";
                markIn.value = "";
                limSel.value = "200";
                syncFilter();
                void actions.refreshConntrack();
              },
            },
            "Reset Filters",
          ),
          pauseBtn,
          el(
            "button",
            {
              type: "button",
              className: "btn btn-sm btn-danger mutating-btn",
              onClick: () => {
                syncFilter();
                const cur = appState.conntrackFilter;
                const payload: Record<string, unknown> = {};
                if (cur.srcCidr) payload.src_cidr = cur.srcCidr;
                if (cur.dstCidr) payload.dst_cidr = cur.dstCidr;
                if (cur.proto) payload.proto = cur.proto;
                if (cur.srcPort) {
                  const sp = Number.parseInt(cur.srcPort, 10);
                  if (Number.isFinite(sp)) payload.src_port = sp;
                }
                if (cur.dstPort) {
                  const dp = Number.parseInt(cur.dstPort, 10);
                  if (Number.isFinite(dp)) payload.dst_port = dp;
                }
                if (cur.mark) payload.mark = cur.mark;
                if (Object.keys(payload).length === 0) {
                  showToast(
                    "Filter required for bulk Kill",
                    "Specify at least one selector (Src/Dst CIDR, Protocol, Port, or Mark) before killing matching sessions.",
                    "warn",
                  );
                  return;
                }
                openConfirmModal(
                  "Kill All Matching Conntrack Sessions?",
                  `Every active kernel session matching ${JSON.stringify(payload)} will be immediately terminated via ctnetlink.`,
                  "Kill Matching Sessions",
                  async () => {
                    const res = await apiFetch("/api/v1/runtime/conntrack/kill", "POST", payload);
                    const txt = await res.text();
                    if (!res.ok) {
                      showToast("Bulk conntrack kill failed", txt, "error");
                      return;
                    }
                    showToast("Matching conntrack sessions terminated", txt, "success");
                    await actions.refreshConntrack();
                  },
                );
              },
            },
            "Kill Matching Sessions",
          ),
        ),
      ),
    );
    renderConntrackTable();
    root.appendChild(sessionsHost);
    setWorkspaceLiveUpdater((topics) => {
      if (topics.has("conntrack")) renderConntrackTable();
    });
  } else if (activeTab === "audit") {
    setWorkspaceLiveUpdater((topics) => {
      if (topics.has("audit")) renderMonitorView(root, actions);
    });
    const au = appState.auditTrail;
    root.appendChild(
      el(
        "section",
        { className: "card" },
        el(
          "div",
          { className: "card-head" },
          el(
            "div",
            { className: "card-title" },
            svgIcon("lock"),
            "Cryptographic Audit Log (Forward-Secure HMAC-SHA256 + CRC32C)",
            au ? badge(au.crc32c_valid ? "CRC32C VALID" : "CRC32C BROKEN", au.crc32c_valid ? "success" : "danger") : null,
            au ? badge(`Epoch #${au.anchor.boot_epoch} · Total: ${au.total_appended}${au.historical_loaded ? ` (+${au.historical_loaded} hist)` : ""}`, "mono") : null,
          ),
          el("button", { type: "button", className: "btn btn-sm btn-secondary", onClick: () => void actions.refreshAudit() }, svgIcon("refresh"), "Refresh"),
        ),
        !au
          ? emptyState("Audit log not loaded", "Requires superadmin / security_admin / security_auditor role (and an up-to-date firewall-api).")
          : au.entries.length === 0
            ? emptyState("No audit entries", "Events will appear after management actions are performed.")
            : enhanceInteractiveTable(
                el(
                  "div",
                  { className: "table-wrap" },
                  el(
                    "table",
                    { className: "data-table" },
                    el("thead", null, el("tr", null, el("th", null, "Epoch / Seq"), el("th", null, "Time (UTC)"), el("th", null, "Actor"), el("th", null, "Event"), el("th", null, "Hash"), el("th", null, "Details"))),
                    el(
                      "tbody",
                      null,
                      ...au.entries.map((entry) =>
                        el(
                          "tr",
                          null,
                          el("td", { className: "mono" }, `E${entry.boot_epoch} #${entry.seq}`),
                          el("td", { className: "mono" }, new Date(entry.timestamp_utc_ms).toISOString().replace("T", " ").slice(0, 19)),
                          el("td", null, badge(entry.actor, "primary")),
                          el("td", null, badge(entry.event_kind, entry.event_kind.includes("revoke") || entry.event_kind.includes("force") ? "danger" : "neutral")),
                          el("td", { className: "mono" }, entry.entry_hash_prefix),
                          el("td", { className: "mono" }, JSON.stringify(entry.payload)),
                        ),
                      ),
                    ),
                  ),
                ),
                { searchPlaceholder: "Search audit trail by actor, event, payload…" },
              ),
      ),
    );
  }
}

// ==================== SECTION 9: DIAGNOSTICS & SIMULATOR ====================

export function renderDiagView(root: HTMLElement, actions: OpsSystemActions): void {
  clearEl(root);
  const cfg = appState.workingConfig;
  const activeTab = appState.subTabs.diag || "simulator";

  root.appendChild(
    el(
      "div",
      { className: "page-header" },
      el(
        "div",
        null,
        el("h2", { className: "page-title" }, "Diagnostics (firewall-diag) & Packet Simulator"),
        el("p", { className: "page-sub" }, "What-If policy simulator, RAM PCAPNG with Filter AST (no regex/BPF), eBPF pwru, and sanitized Support Bundle"),
      ),
    ),
  );

  root.appendChild(
    subtabBar(
      [
        { id: "simulator", label: "Packet Simulator" },
        { id: "looking_glass", label: "Looking Glass (MTR / DNS / Routes / BIRD)" },
        { id: "probes_selfcheck", label: "Ping / TCPing Probes & Self-Check" },
        { id: "pcap", label: "RAM PCAPNG & Filter AST" },
        { id: "pwru_bundle", label: "nftrace, pwru & Support Bundle" },
      ],
      activeTab,
      (id) => {
        setSubTab("diag", id);
        if (id === "probes_selfcheck" && !appState.selfCheck) void actions.refreshSelfCheck();
        if (id === "pwru_bundle") void actions.refreshNftrace();
      },
    ),
  );

  if (activeTab === "simulator") {
    const pref = appState.simulatorPrefill;
    const srcIn = textInput(pref?.src_ip ?? "10.0.10.25", "10.0.10.25");
    const dstIn = textInput(pref?.dst_ip ?? "198.51.100.100", "198.51.100.100");
    const protoSel = selectInput(
      [
        { value: "tcp", label: "TCP" },
        { value: "udp", label: "UDP" },
        { value: "sctp", label: "SCTP" },
        { value: "icmp", label: "ICMP (IPv4)" },
        { value: "icmpv6", label: "ICMPv6" },
      ],
      pref?.proto ?? "tcp",
    );
    const sportIn = numberInput(45000, 1, 65535);
    const dportIn = numberInput(pref?.dst_port ?? 443, 1, 65535);
    const iifIn = textInput(cfg.node_local.interfaces.find((i) => i.zone === "lan")?.name ?? cfg.node_local.interfaces[0]?.name ?? "lan0");
    const vrfOpts = [
      { value: "", label: "— default main VRF —" },
      ...cfg.cluster_shared.tenant_vrfs.map((v) => ({ value: v.name, label: `${v.name} (table ${v.table_id})` })),
    ];
    const vrfSel = selectInput(vrfOpts, "");
    const targetOpts = [
      { value: "working", label: "Before / After: Active Policy vs Working Candidate" },
      { value: "active", label: "Active Policy Only" },
      ...appState.drafts.map((d) => ({
        value: `draft:${d.draft_id}`,
        label: `Before / After: Active vs Server Draft "${d.draft_id}" (${d.name})`,
      })),
    ];
    const targetSel = selectInput(targetOpts, "working");
    const evalTimeIn = textInput("", "Leave blank for now, or e.g. 2026-12-07T23:30:00Z");
    const traceHost = el("div", { className: "form-stack" });

    const renderTraceCard = (title: string, traceObj: EvaluationTraceDto | null): HTMLElement => {
      if (!traceObj) {
        return el("div", { className: "trace-card" }, el("strong", null, title), el("span", { className: "muted" }, "No active policy has been committed yet (Rev #0)."));
      }
      const decision = String(traceObj.verdict ?? "UNKNOWN");
      const isAllow = decision.toLowerCase().includes("allow") || decision.toLowerCase().includes("accept");
      const detailLines: Array<[string, string]> = [
        ["Decision Stage", traceObj.stage || "—"],
        ["Reason", traceObj.reason || "—"],
        ["Matched ACL Rule", traceObj.matched_rule_id ?? "—"],
        ["Zones", `${traceObj.ingress_zone ?? "—"} → ${traceObj.egress_zone ?? "—"}`],
        ["Egress Interface", traceObj.egress_interface ?? "—"],
        ["Original Flow", `${traceObj.original_src} → ${traceObj.original_dst}${traceObj.original_dst_port ? `:${traceObj.original_dst_port}` : ""}`],
        ["Translated Flow", `${traceObj.translated_src} → ${traceObj.translated_dst}${traceObj.translated_dst_port ? `:${traceObj.translated_dst_port}` : ""}`],
      ];
      if (traceObj.matched_dnat_id) detailLines.push(["Matched DNAT", traceObj.matched_dnat_id]);
      if (traceObj.hairpin_snat_applied) detailLines.push(["Hairpin SNAT", "Applied"]);
      if (traceObj.assigned_ct_label) {
        detailLines.push(["Conntrack Label", `uid=${traceObj.assigned_ct_label.rule_uid}, gen=${traceObj.assigned_ct_label.rule_gen}`]);
      }
      if (traceObj.assigned_wan_mark !== null && traceObj.assigned_wan_mark !== undefined) {
        detailLines.push(["Multi-WAN Mark", String(traceObj.assigned_wan_mark)]);
      }
      if (traceObj.assigned_ips_mark) {
        detailLines.push(["IPS ct mark", `0x${traceObj.assigned_ips_mark.toString(16)}`]);
      }
      if (traceObj.assigned_qos_class !== null && traceObj.assigned_qos_class !== undefined) {
        detailLines.push(["QoS Class", String(traceObj.assigned_qos_class)]);
      }
      if (traceObj.assigned_ct_zone) {
        detailLines.push(["VRF ct zone", String(traceObj.assigned_ct_zone)]);
      }
      if (traceObj.clamped_tcp_mss !== null && traceObj.clamped_tcp_mss !== undefined) {
        detailLines.push(["TCP MSS Clamp", `${traceObj.clamped_tcp_mss} bytes`]);
      }
      return el(
        "div",
        { className: "trace-card" },
        el(
          "div",
          { className: "card-head" },
          el("strong", null, title),
          badge(decision.toUpperCase(), isAllow ? "success" : "danger"),
        ),
        el(
          "div",
          { className: "trace-steps" },
          ...detailLines.map(([k, v]) => el("div", { className: "trace-step mono" }, `${k}: ${v}`)),
        ),
      );
    };

    root.appendChild(
      el(
        "section",
        { className: "card form-stack" },
        el("div", { className: "card-title" }, svgIcon("play"), "Packet Flow Simulator (Multi-WAN + NAT + Posture + Revocation + Before/After)"),
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Evaluation Target", targetSel),
          fieldWrap("Ingress Interface *", iifIn),
          fieldWrap("VRF (optional)", vrfSel),
          fieldWrap("Protocol", protoSel),
          fieldWrap("Src IP *", srcIn),
          fieldWrap("Src Port", sportIn),
          fieldWrap("Dst IP *", dstIn),
          fieldWrap("Dst Port", dportIn),
          fieldWrap("Evaluation Time (Schedules, UTC)", evalTimeIn, "ISO-8601 UTC timestamp or Unix seconds for time-window testing"),
        ),
        el(
          "div",
          null,
          bindAsyncButton(
            el("button", { type: "button", className: "btn btn-primary" }, svgIcon("play"), "Run Simulation"),
            async () => {
              clearEl(traceHost);
              appState.simulatorPrefill = null;
              const payload: Record<string, unknown> = {
                src_ip: srcIn.value.trim(),
                dst_ip: dstIn.value.trim(),
                ingress_iface: iifIn.value.trim(),
                proto: protoSel.value,
              };
              const rawTime = evalTimeIn.value.trim();
              if (rawTime) {
                if (/^\d+$/.test(rawTime)) {
                  payload.eval_unix_sec = Number.parseInt(rawTime, 10);
                } else {
                  const parsedMs = Date.parse(rawTime);
                  if (!Number.isFinite(parsedMs)) {
                    showToast("Invalid evaluation timestamp", "Use ISO-8601 UTC (e.g. 2026-12-07T14:00:00Z) or Unix seconds.", "error");
                    return;
                  }
                  payload.eval_unix_sec = Math.floor(parsedMs / 1000);
                }
              }
              if (protoSel.value === "tcp" || protoSel.value === "udp" || protoSel.value === "sctp") {
                if (sportIn.value.trim()) payload.src_port = parseIntOr(sportIn.value, 45000);
                if (dportIn.value.trim()) payload.dst_port = parseIntOr(dportIn.value, 443);
              }
              if (vrfSel.value) payload.vrf_name = vrfSel.value;
              const targetVal = targetSel.value;
              if (targetVal === "working") {
                payload.candidate_config = appState.workingConfig;
              } else if (targetVal.startsWith("draft:")) {
                payload.draft_id = targetVal.slice("draft:".length);
              }

              const res = await apiFetch("/api/v1/policy/simulate", "POST", payload);
              const raw = await res.text();
              if (!res.ok) {
                traceHost.appendChild(el("div", { className: "alert-row alert-row-danger" }, `Simulation error (${res.status}): ${raw}`));
                return;
              }
              try {
                const data = JSON.parse(raw) as Record<string, unknown>;
                if (data.compare_mode) {
                  const changed = Boolean(data.verdict_changed);
                  const afterLabel = targetVal.startsWith("draft:")
                    ? `AFTER: Server Draft (${targetVal.slice("draft:".length)})`
                    : "AFTER: Working Candidate";
                  traceHost.appendChild(
                    el(
                      "div",
                      { className: changed ? "alert-row alert-row-warn" : "alert-row alert-row-ok" },
                      el("strong", null, changed ? "Verdict WILL CHANGE after applying candidate" : "Verdict matches the active policy"),
                      badge(changed ? "DELTA DETECTED" : "EQUIVALENT", changed ? "warn" : "success"),
                    ),
                  );
                  traceHost.appendChild(
                    el(
                      "div",
                      { className: "compare-grid" },
                      renderTraceCard("BEFORE: Active Policy", (data.active_trace as EvaluationTraceDto | null) ?? null),
                      renderTraceCard(afterLabel, (data.candidate_trace as EvaluationTraceDto | null) ?? null),
                    ),
                  );
                } else {
                  traceHost.appendChild(renderTraceCard("Simulation Result (Active Policy)", data as unknown as EvaluationTraceDto));
                }
                traceHost.appendChild(collapsibleCode("Show detailed trace JSON", JSON.stringify(data, null, 2)));
              } catch {
                traceHost.appendChild(collapsibleCode("Simulator Response", raw));
              }
            },
          ),
        ),
        traceHost,
      ),
    );
  } else if (activeTab === "looking_glass") {
    // 1. 0-Shell Traceroute / MTR
    const trTargetIn = textInput("1.1.1.1", "Public IP or hostname (Anti-SSRF enforced)");
    const trHopsIn = numberInput(16, 1, 32);
    const trProbesIn = numberInput(3, 1, 5);
    const trTimeoutIn = numberInput(800, 100, 3000);
    const trOut = el("div", { className: "form-stack" });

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
            el("div", { className: "card-title" }, svgIcon("radar"), "0-Shell Traceroute / MTR (ICMP / ICMPv6)"),
            el("div", { className: "card-sub" }, "Pure-Rust socket probes with per-hop packet loss and Min / Avg / Max RTT under Anti-SSRF protection"),
          ),
        ),
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Target Host / IP *", trTargetIn),
          fieldWrap("Max Hops (1..32)", trHopsIn),
          fieldWrap("Probes per Hop (1..5)", trProbesIn),
          fieldWrap("Per-Probe Timeout (ms)", trTimeoutIn),
        ),
        el(
          "div",
          null,
          bindAsyncButton(
            el("button", { type: "button", className: "btn btn-sm btn-primary" }, svgIcon("play"), "Run Traceroute / MTR"),
            async () => {
              clearEl(trOut);
              const res = await apiFetch("/api/v1/diag/looking-glass/traceroute", "POST", {
                target: trTargetIn.value.trim(),
                max_hops: parseIntOr(trHopsIn.value, 16),
                probes_per_hop: parseIntOr(trProbesIn.value, 3),
                timeout_ms: parseIntOr(trTimeoutIn.value, 800),
              });
              const txt = await res.text();
              if (!res.ok) {
                trOut.appendChild(el("div", { className: "alert-row alert-row-danger" }, res.status === 403 ? `Blocked by Anti-SSRF: ${txt}` : txt));
                return;
              }
              const rep = JSON.parse(txt) as TracerouteReportDto;
              trOut.appendChild(
                el(
                  "div",
                  { className: rep.reached ? "alert-row alert-row-ok" : "alert-row alert-row-warn" },
                  el("strong", null, `Target ${rep.target} (${rep.resolved_ip}) — ${rep.reached ? "Reached" : "Max hops reached / partial path"}`),
                  badge(`Mode: ${rep.mode}`, "mono"),
                  badge(`${rep.hops.length} hops`, "primary"),
                ),
              );
              if (rep.hops.length > 0) {
                trOut.appendChild(
                  el(
                    "div",
                    { className: "table-wrap" },
                    el(
                      "table",
                      { className: "data-table" },
                      el("thead", null, el("tr", null, el("th", null, "TTL"), el("th", null, "Responder IP"), el("th", null, "Loss %"), el("th", null, "Sent / Recv"), el("th", null, "Min / Avg / Max RTT (ms)"))),
                      el(
                        "tbody",
                        null,
                        ...rep.hops.map((h) =>
                          el(
                            "tr",
                            null,
                            el("td", { className: "mono" }, String(h.ttl)),
                            el("td", { className: "mono" }, h.responder_ip ?? "* * *"),
                            el("td", null, badge(`${h.loss_percent.toFixed(0)}%`, h.loss_percent === 0 ? "success" : h.loss_percent >= 100 ? "danger" : "warn")),
                            el("td", { className: "mono" }, `${h.probes_sent} / ${h.probes_received}`),
                            el(
                              "td",
                              { className: "mono" },
                              h.avg_rtt_ms !== null
                                ? `${h.min_rtt_ms?.toFixed(2) ?? "—"} / ${h.avg_rtt_ms.toFixed(2)} / ${h.max_rtt_ms?.toFixed(2) ?? "—"}`
                                : "—",
                            ),
                          ),
                        ),
                      ),
                    ),
                  ),
                );
              }
            },
          ),
        ),
        trOut,
      ),
    );

    // 2. DNS & DNSSEC Recursor Probe
    const dnsNameIn = textInput("cloudflare.com", "FQDN (e.g. cloudflare.com)");
    const dnsTypeSel = selectInput(
      ["A", "AAAA", "TXT", "MX", "NS", "CAA", "HTTPS", "DNSKEY", "DS", "SOA"].map((t) => ({ value: t, label: t })),
      "A",
    );
    const dnsModeSel = selectInput(
      [
        { value: "recursor", label: "Built-In Safe-Rust DNSSEC Recursor" },
        { value: "proxy_upstream", label: "Upstream / Custom Resolver (UDP/TCP)" },
      ],
      "recursor",
    );
    const dnsServerIn = textInput("", "Optional public DNS server IP:port (for Upstream mode)");
    const dnsOut = el("div", { className: "form-stack" });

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
            el("div", { className: "card-title" }, svgIcon("search"), "DNS & DNSSEC Recursor Probe"),
            el("div", { className: "card-sub" }, "Inspects RCODE, DNSSEC validation status (AD/DO/EDE), iterative query stats, and returned RRsets"),
          ),
        ),
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Domain (QNAME) *", dnsNameIn),
          fieldWrap("Record Type", dnsTypeSel),
          fieldWrap("Resolver Mode", dnsModeSel),
          fieldWrap("Custom Server (opt.)", dnsServerIn),
        ),
        el(
          "div",
          null,
          bindAsyncButton(
            el("button", { type: "button", className: "btn btn-sm btn-primary" }, svgIcon("play"), "Run DNS Probe"),
            async () => {
              clearEl(dnsOut);
              const payload: Record<string, unknown> = {
                qname: dnsNameIn.value.trim(),
                qtype: dnsTypeSel.value,
                mode: dnsModeSel.value,
              };
              if (dnsServerIn.value.trim()) payload.server = dnsServerIn.value.trim();
              const res = await apiFetch("/api/v1/diag/looking-glass/dns", "POST", payload);
              const txt = await res.text();
              if (!res.ok) {
                dnsOut.appendChild(el("div", { className: "alert-row alert-row-danger" }, txt));
                return;
              }
              const rep = JSON.parse(txt) as DnsLookingGlassDto;
              const secTone = rep.dnssec_status.toLowerCase().includes("secure") && !rep.dnssec_status.toLowerCase().includes("insecure")
                ? "success"
                : rep.dnssec_status.toLowerCase().includes("bogus")
                  ? "danger"
                  : "neutral";
              dnsOut.appendChild(
                el(
                  "div",
                  { className: "alert-row alert-row-info" },
                  el("strong", { className: "mono" }, `${rep.qname} ${rep.qtype} → ${rep.rcode_name}`),
                  badge(`DNSSEC: ${rep.dnssec_status}`, secTone),
                  badge(`${rep.latency_ms} ms`, "mono"),
                  rep.flags.ad ? badge("AD=1", "success") : null,
                  rep.flags.do_dnssec_ok ? badge("DO=1", "primary") : null,
                  rep.ede ? badge(`EDE ${rep.ede.code}: ${rep.ede.text}`, "warn") : null,
                ),
              );
              const allRrs = [
                ...rep.answers.map((r) => ({ sec: "ANSWER", rr: r })),
                ...rep.authorities.map((r) => ({ sec: "AUTHORITY", rr: r })),
                ...rep.additionals.map((r) => ({ sec: "ADDITIONAL", rr: r })),
              ];
              if (allRrs.length > 0) {
                dnsOut.appendChild(
                  el(
                    "div",
                    { className: "table-wrap" },
                    el(
                      "table",
                      { className: "data-table" },
                      el("thead", null, el("tr", null, el("th", null, "Section"), el("th", null, "Name"), el("th", null, "Type"), el("th", null, "TTL"), el("th", null, "RDATA"))),
                      el(
                        "tbody",
                        null,
                        ...allRrs.map(({ sec, rr }) =>
                          el(
                            "tr",
                            null,
                            el("td", null, badge(sec, sec === "ANSWER" ? "primary" : "neutral")),
                            el("td", { className: "mono" }, rr.name),
                            el("td", { className: "mono" }, rr.type),
                            el("td", { className: "mono" }, `${rr.ttl}s`),
                            el("td", { className: "mono" }, rr.data),
                          ),
                        ),
                      ),
                    ),
                  ),
                );
              } else {
                dnsOut.appendChild(el("p", { className: "muted" }, "No resource records returned."));
              }
            },
          ),
        ),
        dnsOut,
      ),
    );

    // 3. Kernel Routes & RPDB Rules Viewer
    const routesOut = el("div", { className: "form-stack" }, el("p", { className: "muted" }, "Loading live kernel routes and RPDB policy rules…"));
    const loadKernelRoutes = async () => {
      clearEl(routesOut);
      const res = await apiFetch("/api/v1/diag/looking-glass/routes", "GET");
      const txt = await res.text();
      if (!res.ok) {
        routesOut.appendChild(el("div", { className: "alert-row alert-row-danger" }, txt));
        return;
      }
      const snap = JSON.parse(txt) as KernelRoutingSnapshotDto;
      routesOut.appendChild(
        el(
          "div",
          { className: "inline-status-row" },
          badge(`Kernel Routes: ${snap.routes.length}`, "primary"),
          badge(`RPDB Policy Rules: ${snap.rpdb_rules.length}`, "purple"),
        ),
      );
      if (snap.routes.length > 0) {
        routesOut.appendChild(
          enhanceInteractiveTable(
            el(
              "div",
              { className: "table-wrap" },
              el(
                "table",
                { className: "data-table" },
                el("thead", null, el("tr", null, el("th", null, "Table"), el("th", null, "Family"), el("th", null, "Destination"), el("th", null, "Gateway"), el("th", null, "Interface"), el("th", null, "Protocol / Metric"))),
                el(
                  "tbody",
                  null,
                  ...snap.routes.map((r) =>
                    el(
                      "tr",
                      null,
                      el("td", { className: "mono" }, String(r.table)),
                      el("td", null, badge(r.family, r.family === "ipv6" ? "purple" : "primary")),
                      el("td", { className: "mono" }, r.destination),
                      el("td", { className: "mono" }, r.gateway ?? "—"),
                      el("td", { className: "mono" }, r.interface ?? (r.oif_index !== null ? `if#${r.oif_index}` : "—")),
                      el("td", { className: "cell-sub mono" }, `${r.protocol} · ${r.scope}${r.priority !== null ? ` · metric ${r.priority}` : ""}`),
                    ),
                  ),
                ),
              ),
            ),
            { searchPlaceholder: "Filter kernel routes by prefix, table, gateway, interface…" },
          ),
        );
      }
      if (snap.rpdb_rules.length > 0) {
        routesOut.appendChild(
          enhanceInteractiveTable(
            el(
              "div",
              { className: "table-wrap" },
              el(
                "table",
                { className: "data-table" },
                el("thead", null, el("tr", null, el("th", null, "Priority"), el("th", null, "Family"), el("th", null, "Selectors"), el("th", null, "Action / Table"))),
                el(
                  "tbody",
                  null,
                  ...snap.rpdb_rules.map((pr) => {
                    const sels: string[] = [];
                    if (pr.src) sels.push(`from ${pr.src}`);
                    if (pr.dst) sels.push(`to ${pr.dst}`);
                    if (pr.iif) sels.push(`iif ${pr.iif}`);
                    if (pr.oif) sels.push(`oif ${pr.oif}`);
                    if (pr.fwmark !== null) sels.push(`fwmark 0x${pr.fwmark.toString(16)}${pr.fwmask !== null ? `/0x${pr.fwmask.toString(16)}` : ""}`);
                    return el(
                      "tr",
                      null,
                      el("td", { className: "mono" }, String(pr.priority)),
                      el("td", null, badge(pr.family, pr.family === "ipv6" ? "purple" : "primary")),
                      el("td", { className: "mono" }, sels.join(" ") || "from all"),
                      el("td", { className: "mono" }, `${pr.action} table ${pr.table}`),
                    );
                  }),
                ),
              ),
            ),
            { searchPlaceholder: "Filter RPDB policy rules…" },
          ),
        );
      }
    };
    const refreshRoutesBtn = bindAsyncButton(
      el("button", { type: "button", className: "btn btn-sm btn-secondary" }, svgIcon("refresh"), "Refresh Kernel Routes"),
      loadKernelRoutes,
    );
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
            el("div", { className: "card-title" }, svgIcon("route"), "Kernel Routing Tables & RPDB Policy Rules"),
            el("div", { className: "card-sub" }, "Direct rtnetlink RTM_GETROUTE and RTM_GETRULE dump across main, Multi-WAN, and VRF tables"),
          ),
          refreshRoutesBtn,
        ),
        routesOut,
      ),
    );
    void loadKernelRoutes();

    // 4. Safe Typed BIRD 2 Looking Glass
    const birdQuerySel = selectInput(
      [
        { value: "status", label: "Daemon Status (show status)" },
        { value: "protocols_all", label: "All Protocols & Sessions (show protocols all)" },
        { value: "routes_summary", label: "Route Count Summary (show route count)" },
        { value: "route_for_ip", label: "Best Route Lookup for IP (show route for <ip> all)" },
        { value: "bfd_sessions", label: "BFD Sessions (show bfd sessions)" },
      ],
      "status",
    );
    const birdTargetIn = textInput("", "e.g. 1.1.1.1 or 2606:4700::1111");
    const birdTableIn = textInput("", "master4 / master6 (opt., [A-Za-z0-9_])");
    const birdTargetWrap = fieldWrap("Target IP (for route_for_ip) *", birdTargetIn);
    const birdTableWrap = fieldWrap("BIRD Table (opt.)", birdTableIn);
    const syncBirdFields = () => {
      const showIp = birdQuerySel.value === "route_for_ip";
      birdTargetWrap.classList.toggle("hidden", !showIp);
      birdTableWrap.classList.toggle("hidden", !showIp);
    };
    birdQuerySel.addEventListener("change", syncBirdFields);
    syncBirdFields();
    const birdOut = el("div", { className: "form-stack" });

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
            el("div", { className: "card-title" }, svgIcon("terminal"), "Safe Typed BIRD 2 Looking Glass (Read-Only)"),
            el("div", { className: "card-sub" }, "Queries bird.ctl over Unix socket using strictly typed commands — zero shell or arbitrary CLI input"),
          ),
        ),
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Looking Glass Command", birdQuerySel),
          birdTargetWrap,
          birdTableWrap,
        ),
        el(
          "div",
          null,
          bindAsyncButton(
            el("button", { type: "button", className: "btn btn-sm btn-primary" }, svgIcon("play"), "Query BIRD 2"),
            async () => {
              clearEl(birdOut);
              const body: Record<string, unknown> = { query: birdQuerySel.value };
              if (birdQuerySel.value === "route_for_ip") {
                const ip = birdTargetIn.value.trim();
                if (!ip) {
                  showToast("Target IP required", "Enter an IPv4 or IPv6 address to look up in BIRD 2.", "error");
                  return;
                }
                body.target = ip;
                if (birdTableIn.value.trim()) body.table = birdTableIn.value.trim();
              }
              const res = await apiFetch("/api/v1/diag/looking-glass/bird", "POST", body);
              const txt = await res.text();
              if (!res.ok) {
                birdOut.appendChild(el("div", { className: "alert-row alert-row-danger" }, txt));
                return;
              }
              const rep = JSON.parse(txt) as BirdLookingGlassDto;
              birdOut.appendChild(
                el(
                  "div",
                  { className: rep.available ? "alert-row alert-row-ok" : "alert-row alert-row-warn" },
                  el("strong", { className: "mono" }, rep.command || birdQuerySel.value),
                  badge(rep.available ? `BIRD ONLINE (code ${rep.code})` : "BIRD OFFLINE", rep.available ? "success" : "warn"),
                  rep.detail ? el("span", { className: "cell-sub" }, rep.detail) : null,
                ),
              );
              if (rep.lines.length > 0) {
                birdOut.appendChild(el("pre", { className: "code-block mono" }, rep.lines.join("\n")));
              }
            },
          ),
        ),
        birdOut,
      ),
    );
  } else if (activeTab === "probes_selfcheck") {
    const kindSel = selectInput(
      [
        { value: "tcping", label: "TCPing (TCP Handshake, 0-cap)" },
        { value: "icmp", label: "ICMP Echo Ping (SOCK_DGRAM, 0-cap)" },
      ],
      "tcping",
    );
    const hostIn = textInput("1.1.1.1", "Public IP or domain (e.g. 1.1.1.1)");
    const portIn = numberInput(443, 1, 65535);
    const timeoutIn = numberInput(2000, 100, 5000);
    const probeOutHost = el("div", { className: "form-stack" });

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
            el("div", { className: "card-title" }, svgIcon("radar"), "0-Cap Network Probes (Ping / TCPing with Anti-SSRF)"),
            el("div", { className: "card-sub" }, "Blocks loopback, link-local/metadata (169.254.169.254), RFC 1918, local gateway IPs, and vrf-mgmt."),
          ),
        ),
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Probe Type", kindSel),
          fieldWrap("Target (IP / Hostname) *", hostIn),
          fieldWrap("Port (for TCPing)", portIn),
          fieldWrap("Timeout (100..5000 ms)", timeoutIn),
        ),
        el(
          "div",
          null,
          bindAsyncButton(
            el("button", { type: "button", className: "btn btn-primary" }, svgIcon("play"), "Run Probe"),
            async () => {
              clearEl(probeOutHost);
              const res = await apiFetch("/api/v1/diag/probe", "POST", {
                kind: kindSel.value,
                host: hostIn.value.trim(),
                port: kindSel.value === "tcping" ? Number.parseInt(portIn.value, 10) || 443 : null,
                timeout_ms: Number.parseInt(timeoutIn.value, 10) || 2000,
              });
              const txt = await res.text();
              if (!res.ok) {
                probeOutHost.appendChild(el("div", { className: "alert-row alert-row-danger" }, el("strong", null, res.status === 403 ? "Blocked by Anti-SSRF" : "Probe Error"), el("span", null, txt)));
                return;
              }
              const data = JSON.parse(txt) as ProbeResultPayload;
              probeOutHost.appendChild(
                el(
                  "div",
                  { className: data.reachable ? "alert-row alert-row-ok" : "alert-row alert-row-warn" },
                  el(
                    "div",
                    { className: "cell-stack" },
                    el("strong", null, data.reachable ? `Target reachable: ${data.target_ip}${data.target_port ? `:${data.target_port}` : ""}` : `Target unreachable: ${data.target_ip}`),
                    el("span", { className: "cell-sub" }, data.detail),
                  ),
                  badge(`RTT: ${data.rtt_ms} ms`, data.reachable ? "success" : "warn"),
                ),
              );
            },
          ),
        ),
        probeOutHost,
      ),
    );

    const selfCheckSlot = el("div");
    const renderSelfCheckSlot = () => {
      clearEl(selfCheckSlot);
      const sc = appState.selfCheck;
      selfCheckSlot.appendChild(
        el(
          "section",
          { className: "card form-stack" },
          el(
            "div",
            { className: "card-head" },
            el(
              "div",
              { className: "card-title" },
              svgIcon("check"),
              "Kernel Self-Check (sysctl baseline + br_netfilter)",
              sc ? badge(sc.overall_ok ? "ALL PASSED" : "DRIFT DETECTED", sc.overall_ok ? "success" : "warn") : null,
            ),
            bindAsyncButton(
              el("button", { type: "button", className: "btn btn-sm btn-secondary" }, svgIcon("refresh"), "Run Self-Check"),
              async () => { await actions.refreshSelfCheck(); },
            ),
          ),
          !sc
            ? emptyState("Self-Check has not been run yet", "Click \"Run Self-Check\" to verify /proc/sys parameters and br_netfilter isolation (IFACE-05).")
            : el(
                "div",
                { className: "table-wrap" },
                el(
                  "table",
                  { className: "data-table" },
                  el("thead", null, el("tr", null, el("th", null, "Parameter"), el("th", null, "Status"), el("th", null, "Actual State"))),
                  el(
                    "tbody",
                    null,
                    ...sc.checks.map((item) =>
                      el(
                        "tr",
                        null,
                        el("td", { className: "mono" }, item.name),
                        el("td", null, badge(item.passed ? "OK" : "DRIFT", item.passed ? "success" : "warn")),
                        el("td", { className: "cell-sub mono" }, item.detail),
                      ),
                    ),
                  ),
                ),
              ),
        ),
      );
    };
    renderSelfCheckSlot();
    setWorkspaceLiveUpdater((topics) => {
      if (topics.has("selfcheck")) renderSelfCheckSlot();
    });
    root.appendChild(selfCheckSlot);
  } else if (activeTab === "pcap") {
    const pcapBannerSlot = el("div");
    const renderPcapBannerSlot = () => {
      clearEl(pcapBannerSlot);
      const b = appState.pcapBanner;
      const usedKb = Math.round((b?.used_bytes ?? 0) / 1024);
      const maxKb = Math.max(1, Math.round((b?.max_bytes ?? 65536) / 1024));
      const pct = Math.min(100, Math.round((usedKb * 100) / maxKb));
      pcapBannerSlot.appendChild(
        el(
          "section",
          { className: "card form-stack" },
          el(
            "div",
            { className: "card-head" },
            el("div", { className: "card-title" }, "RAM PCAPNG Ring Buffer (Zero-Disk-Write)", badge(b?.full_payload_active ? "FULL-PAYLOAD" : "HEADERS-ONLY (L2-L4)", b?.full_payload_active ? "danger" : "success")),
            el(
              "div",
              { className: "row-actions" },
              bindAsyncButton(
                el("button", { type: "button", className: "btn btn-sm btn-secondary" }, svgIcon("refresh"), "Status"),
                async () => { await actions.refreshPcapBanner(); },
              ),
              bindAsyncButton(
                el("button", { type: "button", className: "btn btn-sm btn-primary" }, svgIcon("download"), "Download .pcapng"),
                async () => {
                  const res = await apiFetch("/api/v1/diag/pcap/export", "GET");
                  if (!res.ok) {
                    showToast("Failed to export .pcapng", await res.text(), "error");
                    return;
                  }
                  const blob = await res.blob();
                  triggerDownload("firewall-capture.pcapng", blob, "application/vnd.tcpdump.pcap");
                  showToast("Downloaded firewall-capture.pcapng", `${blob.size} bytes`, "success");
                },
              ),
            ),
          ),
          meterBar(pct, 100, pct > 80 ? "warn" : "ok"),
          el("div", { className: "cell-sub" }, `Used: ${usedKb} / ${maxKb} KiB · Packets in ring: ${b?.packet_count ?? 0}`),
        ),
      );
    };
    renderPcapBannerSlot();
    setWorkspaceLiveUpdater((topics) => {
      if (topics.has("pcap")) renderPcapBannerSlot();
    });
    root.appendChild(pcapBannerSlot);

    const srcCidrIn = textInput(appState.pcapFilter.srcCidr, "10.0.0.0/8 (opt.)");
    const dstCidrIn = textInput(appState.pcapFilter.dstCidr, "198.51.100.0/24 (opt.)");
    const protoFilterSel = selectInput(
      [
        { value: "", label: "Any protocol" },
        { value: "6", label: "TCP (6)" },
        { value: "17", label: "UDP (17)" },
        { value: "1", label: "ICMP (1)" },
        { value: "58", label: "ICMPv6 (58)" },
        { value: "132", label: "SCTP (132)" },
      ],
      appState.pcapFilter.l4Proto,
    );
    const srcPortIn = numberInput(appState.pcapFilter.srcPort ? Number.parseInt(appState.pcapFilter.srcPort, 10) : null, 1, 65535, "opt.");
    const dstPortIn = numberInput(appState.pcapFilter.dstPort ? Number.parseInt(appState.pcapFilter.dstPort, 10) : null, 1, 65535, "443 (opt.)");
    const sniIn = textInput(appState.pcapFilter.sniSuffix, "example.com (opt.)");
    const framesHost = el("div", { className: "form-stack" });

    const runPcapFilter = async () => {
      appState.pcapFilter.srcCidr = srcCidrIn.value;
      appState.pcapFilter.dstCidr = dstCidrIn.value;
      appState.pcapFilter.l4Proto = protoFilterSel.value;
      appState.pcapFilter.srcPort = srcPortIn.value;
      appState.pcapFilter.dstPort = dstPortIn.value;
      appState.pcapFilter.sniSuffix = sniIn.value;
      clearEl(framesHost);
      const items: Array<Record<string, unknown>> = [];
      if (srcCidrIn.value.trim()) items.push({ op: "src_cidr", cidr: srcCidrIn.value.trim() });
      if (dstCidrIn.value.trim()) items.push({ op: "dst_cidr", cidr: dstCidrIn.value.trim() });
      if (protoFilterSel.value) {
        const pr = Number.parseInt(protoFilterSel.value, 10);
        if (Number.isFinite(pr)) items.push({ op: "l4_proto", proto: pr });
      }
      if (srcPortIn.value.trim()) {
        const p = Number.parseInt(srcPortIn.value, 10);
        if (Number.isFinite(p) && p >= 1 && p <= 65535) items.push({ op: "src_port", min: p, max: p });
      }
      if (dstPortIn.value.trim()) {
        const p = Number.parseInt(dstPortIn.value, 10);
        if (Number.isFinite(p) && p >= 1 && p <= 65535) items.push({ op: "dst_port", min: p, max: p });
      }
      if (sniIn.value.trim()) items.push({ op: "sni_suffix", suffix: sniIn.value.trim() });
      const filter = items.length === 0 ? null : items.length === 1 ? items[0] : { op: "and", items };
      const res = await apiFetch("/api/v1/diag/pcap/frames", "POST", { filter, limit: 100 });
      if (!res.ok) {
        framesHost.appendChild(el("div", { className: "alert-row alert-row-danger" }, await res.text()));
        return;
      }
      const data = (await res.json()) as { total_ring_packets: number; matched: number; frames: PcapFrameSummary[] };
      framesHost.appendChild(el("div", { className: "cell-sub" }, `Total in buffer: ${data.total_ring_packets} · Matched: ${data.matched}`));
      if (data.frames.length === 0) {
        framesHost.appendChild(emptyState("No frames found", "No frames in the RAM ring matched the specified Filter AST."));
      } else {
        framesHost.appendChild(
          el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", null, "Timestamp (UTC)"), el("th", null, "Protocol"), el("th", null, "Source"), el("th", null, "Destination"), el("th", null, "SNI (TLS/QUIC)"), el("th", null, "Length (cap/wire)"))),
              el(
                "tbody",
                null,
                ...data.frames.map((f) =>
                  el(
                    "tr",
                    null,
                    el("td", { className: "mono" }, osFormatUnixSecUtc(f.timestamp_sec)),
                    el("td", null, badge(osFormatProtoLabel(f.l4_proto), "mono")),
                    el("td", { className: "mono" }, `${f.src_ip ?? "—"}${f.src_port ? `:${f.src_port}` : ""}`),
                    el("td", { className: "mono" }, `${f.dst_ip ?? "—"}${f.dst_port ? `:${f.dst_port}` : ""}`),
                    el("td", { className: "mono cell-sub" }, f.sni ?? "—"),
                    el("td", { className: "mono" }, `${f.captured_len} / ${f.wire_len} B`),
                  ),
                ),
              ),
            ),
          ),
        );
      }
    };

    root.appendChild(
      el(
        "section",
        { className: "card form-stack" },
        el("div", { className: "card-title" }, "Server-Side Filter AST (no user regex or raw BPF)"),
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Src CIDR", srcCidrIn),
          fieldWrap("Dst CIDR", dstCidrIn),
          fieldWrap("L4 Protocol", protoFilterSel),
          fieldWrap("Src Port", srcPortIn),
          fieldWrap("Dst Port", dstPortIn),
          fieldWrap("SNI Suffix (Full-Payload)", sniIn),
        ),
        el(
          "div",
          { className: "row-actions" },
          bindAsyncButton(
            el("button", { type: "button", className: "btn btn-sm btn-primary" }, "Filter PCAP Frames"),
            runPcapFilter,
          ),
          el(
            "button",
            {
              type: "button",
              className: "btn btn-sm btn-ghost",
              onClick: () => {
                srcCidrIn.value = "";
                dstCidrIn.value = "";
                protoFilterSel.value = "";
                srcPortIn.value = "";
                dstPortIn.value = "";
                sniIn.value = "";
                appState.pcapFilter = { srcCidr: "", dstCidr: "", l4Proto: "", srcPort: "", dstPort: "", sniSuffix: "" };
                void runPcapFilter();
              },
            },
            "Clear Filter",
          ),
        ),
        framesHost,
      ),
    );

    const incIn = textInput("", "INC-2026-042 (mandatory incident ticket)");
    const fpTtlIn = numberInput(300, 10, 600);
    const fpMibIn = numberInput(64, 1, 384);
    root.appendChild(
      el(
        "section",
        { className: "card card-accent-danger form-stack" },
        el("div", { className: "card-title" }, "Activate Full-Payload PCAP (DIAG-04, <= 384 MiB, TTL <= 600s, Step-Up FIDO2)"),
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Incident Ticket / Reason *", incIn),
          fieldWrap("Capture TTL (10..600s)", fpTtlIn),
          fieldWrap("Max Ring Buffer (1..384 MiB)", fpMibIn),
        ),
        el(
          "div",
          { className: "row-actions" },
          bindAsyncButton(
            el("button", { type: "button", className: "btn btn-sm btn-danger mutating-btn" }, "Enable Full-Payload (FIDO2)"),
            async () => {
              const reason = incIn.value.trim();
              if (reason.length < 4) {
                showToast("Enter an incident ticket / reason (>= 4 characters)", "", "error");
                return;
              }
              const ttl_secs = Math.max(10, Math.min(600, parseIntOr(fpTtlIn.value, 300)));
              const maxMib = Math.max(1, Math.min(384, parseIntOr(fpMibIn.value, 64)));
              const max_bytes = maxMib * 1024 * 1024;
              try {
                const digest = await sha256Hex(`pcap-full-payload:${ttl_secs}:${max_bytes}:${reason}`);
                const assertion = await performWebAuthnAssertion(appState.username, digest);
                const res = await apiFetch("/api/v1/diag/pcap/full-payload", "POST", {
                  incident_reason: reason,
                  step_up_assertion: assertion,
                  ttl_secs,
                  max_bytes,
                });
                showToast(res.ok ? "Full-Payload PCAP activated" : "Rejected", await res.text(), res.ok ? "warn" : "error");
                await actions.refreshPcapBanner();
              } catch (err) {
                showToast("FIDO2 hardware key required", String(err), "error");
              }
            },
          ),
        ),
      ),
    );
  } else if (activeTab === "pwru_bundle") {
    // Live nftrace (DIAG-02, <= 30s hard watchdog)
    const nfIifIn = textInput(appState.nftraceStatus?.filter?.iif ?? "", "lan0 (opt.)");
    const nfSrcIn = textInput(appState.nftraceStatus?.filter?.src_ip ?? "", "10.0.10.25 (opt.)");
    const nfDstIn = textInput(appState.nftraceStatus?.filter?.dst_ip ?? "", "198.51.100.100 (opt.)");
    const nfProtoSel = selectInput(
      [
        { value: "", label: "Any protocol" },
        { value: "6", label: "TCP (6)" },
        { value: "17", label: "UDP (17)" },
        { value: "1", label: "ICMP (1)" },
        { value: "58", label: "ICMPv6 (58)" },
      ],
      appState.nftraceStatus?.filter?.l4_proto !== null && appState.nftraceStatus?.filter?.l4_proto !== undefined
        ? String(appState.nftraceStatus.filter.l4_proto)
        : "",
    );
    const nfDportIn = numberInput(appState.nftraceStatus?.filter?.dst_port ?? null, 1, 65535, "443 (opt.)");
    const nfTtlIn = numberInput(15, 1, 30);
    const nftraceSlot = el("div", { className: "form-stack" });

    const renderNftraceSlot = () => {
      clearEl(nftraceSlot);
      const st = appState.nftraceStatus;
      const isActive = Boolean(st?.active || appState.runtime?.dataplane?.nftrace_active);
      const activeFilter = st?.filter ?? appState.runtime?.dataplane?.nftrace_filter ?? null;
      const events: NftraceEventDto[] = st?.events ?? [];
      nftraceSlot.appendChild(
        el(
          "div",
          { className: "toolbar" },
          badge(isActive ? "NFTRACE ACTIVE (<= 30s watchdog)" : "INACTIVE", isActive ? "warn" : "neutral"),
          activeFilter ? badge(`Filter: ${JSON.stringify(activeFilter)}`, "mono") : null,
          badge(`Captured events: ${events.length}`, "mono"),
        ),
      );
      if (events.length === 0) {
        nftraceSlot.appendChild(
          el("p", { className: "muted" }, isActive ? "Waiting for matching packets (click Drain Events or wait for 5s poll)…" : "Specify at least one narrow selector and click Start nftrace."),
        );
      } else {
        nftraceSlot.appendChild(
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
                  el("th", null, "Trace ID"),
                  el("th", null, "Type"),
                  el("th", null, "Table / Chain"),
                  el("th", null, "Rule Handle"),
                  el("th", null, "IIF / OIF"),
                  el("th", null, "Decoded L3/L4 Header (Zero-L7)"),
                ),
              ),
              el(
                "tbody",
                null,
                ...events.slice(-150).reverse().map((ev) =>
                  el(
                    "tr",
                    null,
                    el("td", { className: "mono" }, `0x${ev.trace_id.toString(16)}`),
                    el(
                      "td",
                      null,
                      badge(osTraceTypeName(ev.trace_type), ev.trace_type === 1 ? "primary" : ev.trace_type === 3 ? "warn" : "neutral"),
                    ),
                    el("td", { className: "mono" }, `${ev.table} / ${ev.chain}`),
                    el("td", { className: "mono" }, ev.rule_handle !== null ? String(ev.rule_handle) : "—"),
                    el(
                      "td",
                      { className: "mono" },
                      `${ev.iif_index !== null ? ev.iif_index : "—"} → ${ev.oif_index !== null ? ev.oif_index : "—"}`,
                    ),
                    el("td", { className: "mono" }, osDecodeNftraceHeader(ev.l3_l4_header_only)),
                  ),
                ),
              ),
            ),
          ),
        );
      }
    };
    renderNftraceSlot();
    setWorkspaceLiveUpdater((topics) => {
      if (topics.has("nftrace") || topics.has("runtime")) renderNftraceSlot();
    });

    root.appendChild(
      el(
        "section",
        { className: "card form-stack" },
        el("div", { className: "card-title" }, "Live nftrace Packet Rule Tracer (DIAG-02, Hard Watchdog <= 30s)"),
        el(
          "p",
          { className: "cell-sub" },
          "Enables temporary meta nftrace set 1 with a mandatory narrow filter and rate cap (<= 50 events/s, Zero-L7 headers only). Automatically disabled after TTL expiry.",
        ),
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Ingress Interface (iif)", nfIifIn),
          fieldWrap("Source IP", nfSrcIn),
          fieldWrap("Destination IP", nfDstIn),
          fieldWrap("L4 Protocol", nfProtoSel),
          fieldWrap("Destination Port", nfDportIn),
          fieldWrap("Watchdog TTL (1..30s)", nfTtlIn),
        ),
        el(
          "div",
          { className: "row-actions" },
          bindAsyncButton(
            el("button", { type: "button", className: "btn btn-sm btn-primary mutating-btn" }, "Start nftrace (<= 30s)"),
            async () => {
              const filter: Record<string, unknown> = {};
              if (nfIifIn.value.trim()) filter.iif = nfIifIn.value.trim();
              if (nfSrcIn.value.trim()) filter.src_ip = nfSrcIn.value.trim();
              if (nfDstIn.value.trim()) filter.dst_ip = nfDstIn.value.trim();
              if (nfProtoSel.value) filter.l4_proto = Number.parseInt(nfProtoSel.value, 10);
              if (nfDportIn.value.trim()) {
                const dp = Number.parseInt(nfDportIn.value, 10);
                if (Number.isFinite(dp) && dp >= 1 && dp <= 65535) filter.dst_port = dp;
              }
              if (Object.keys(filter).length === 0) {
                showToast("Narrow selector required", "Global nftrace is forbidden (DIAG-02). Set at least one filter field.", "error");
                return;
              }
              const ttl = Math.max(1, Math.min(30, Number.parseInt(nfTtlIn.value, 10) || 15));
              const res = await apiFetch("/api/v1/diag/nftrace", "POST", { enabled: true, ttl_secs: ttl, filter });
              const txt = await res.text();
              if (!res.ok) {
                showToast("Failed to start nftrace", txt, "error");
                return;
              }
              showToast(`nftrace started (${ttl}s watchdog)`, "", "success");
              await actions.refreshNftrace();
            },
          ),
          bindAsyncButton(
            el("button", { type: "button", className: "btn btn-sm btn-danger mutating-btn" }, "Stop nftrace"),
            async () => {
              const res = await apiFetch("/api/v1/diag/nftrace", "POST", { enabled: false });
              const txt = await res.text();
              if (!res.ok) {
                showToast("Failed to stop nftrace", txt, "error");
                return;
              }
              showToast("nftrace stopped", "", "info");
              await actions.refreshNftrace();
            },
          ),
          bindAsyncButton(
            el("button", { type: "button", className: "btn btn-sm btn-secondary" }, svgIcon("refresh"), "Drain Events"),
            async () => {
              await actions.refreshNftrace();
            },
          ),
        ),
        nftraceSlot,
      ),
    );

    const ttlIn = numberInput(15, 1, 30);
    const reasonIn = numberInput(0, 0, 10000);
    const pwruHost = el("div", { className: "form-stack" }, el("p", { className: "muted" }, "Click \"Fetch pwru Events\" or start a trace."));
    const bundleHost = el("div", { className: "form-stack" }, el("p", { className: "muted" }, "Click \"Generate & Download\" to export sanitized diagnostics (Crypto-PAn + Secret Redactor)."));

    root.appendChild(
      el(
        "section",
        { className: "card form-stack" },
        el("div", { className: "card-title" }, "eBPF pwru Kernel Drop Tracer (kfree_skb, TTL <= 30s)"),
        el("div", { className: "form-grid" }, fieldWrap("Capture TTL (1..30s)", ttlIn), fieldWrap("skb_drop_reason filter (0=all)", reasonIn)),
        el(
          "div",
          { className: "row-actions" },
          bindAsyncButton(
            el("button", { type: "button", className: "btn btn-sm btn-primary mutating-btn" }, "Start pwru"),
            async () => {
              const res = await apiFetch("/api/v1/diag/pwru", "POST", {
                enabled: true,
                ttl_secs: Math.max(1, Math.min(30, Number.parseInt(ttlIn.value, 10) || 15)),
                reason_filter: Math.max(0, Number.parseInt(reasonIn.value, 10) || 0),
              });
              const txt = await res.text();
              clearEl(pwruHost);
              pwruHost.appendChild(el("div", { className: res.ok ? "alert-row alert-row-ok" : "alert-row alert-row-danger" }, res.ok ? "pwru trace started" : `Error: ${txt}`));
            },
          ),
          bindAsyncButton(
            el("button", { type: "button", className: "btn btn-sm btn-danger mutating-btn" }, "Stop pwru"),
            async () => {
              const res = await apiFetch("/api/v1/diag/pwru", "POST", { enabled: false, ttl_secs: 1, reason_filter: 0 });
              const txt = await res.text();
              clearEl(pwruHost);
              pwruHost.appendChild(el("div", { className: res.ok ? "alert-row alert-row-info" : "alert-row alert-row-danger" }, res.ok ? "pwru trace stopped" : `Error: ${txt}`));
            },
          ),
          bindAsyncButton(
            el("button", { type: "button", className: "btn btn-sm btn-secondary" }, "Fetch pwru Events"),
            async () => {
              const res = await apiFetch("/api/v1/diag/pwru", "GET");
              const txt = await res.text();
              clearEl(pwruHost);
              if (!res.ok) {
                pwruHost.appendChild(el("div", { className: "alert-row alert-row-danger" }, txt));
                return;
              }
              const data = JSON.parse(txt) as {
                pwru_events?: PwruDropRecordDto[];
                xdp_pass_packets?: number;
                xdp_drop_v4_packets?: number;
                xdp_drop_v6_packets?: number;
              };
              const events = data.pwru_events ?? [];
              pwruHost.appendChild(
                el(
                  "div",
                  { className: "diff-grid" },
                  el("div", { className: "diff-box" }, el("div", { className: "kpi-label" }, "pwru Events"), el("strong", { className: "mono" }, String(events.length))),
                  el("div", { className: "diff-box" }, el("div", { className: "kpi-label" }, "XDP Pass"), el("strong", { className: "mono" }, String(data.xdp_pass_packets ?? 0))),
                  el("div", { className: "diff-box" }, el("div", { className: "kpi-label" }, "XDP Drop v4"), el("strong", { className: "mono" }, String(data.xdp_drop_v4_packets ?? 0))),
                  el("div", { className: "diff-box" }, el("div", { className: "kpi-label" }, "XDP Drop v6"), el("strong", { className: "mono" }, String(data.xdp_drop_v6_packets ?? 0))),
                ),
              );
              if (events.length > 0) {
                pwruHost.appendChild(
                  el(
                    "div",
                    { className: "table-wrap" },
                    el(
                      "table",
                      { className: "data-table" },
                      el("thead", null, el("tr", null, el("th", null, "Timestamp (ns)"), el("th", null, "Kernel Location"), el("th", null, "Drop Reason"))),
                      el(
                        "tbody",
                        null,
                        ...events.slice(0, 100).map((ev) => {
                          const loc = Number.isFinite(ev.location_ptr)
                            ? `0x${ev.location_ptr.toString(16).padStart(16, "0")}`
                            : "—";
                          return el(
                            "tr",
                            null,
                            el("td", { className: "mono" }, String(ev.tstamp_ns)),
                            el("td", { className: "mono" }, loc),
                            el("td", null, badge(osSkbDropReasonLabel(ev.drop_reason), "warn")),
                          );
                        }),
                      ),
                    ),
                  ),
                );
              }
              pwruHost.appendChild(collapsibleCode("Show raw pwru JSON", JSON.stringify(data, null, 2)));
            },
          ),
        ),
        pwruHost,
      ),
    );

    root.appendChild(
      el(
        "section",
        { className: "card form-stack" },
        el(
          "div",
          { className: "card-head" },
          el("div", { className: "card-title" }, "Sanitized Support Bundle (Crypto-PAn)"),
          bindAsyncButton(
            el("button", { type: "button", className: "btn btn-sm btn-primary" }, svgIcon("download"), "Generate & Download"),
            async () => {
              const res = await apiFetch("/api/v1/diag/bundle", "GET");
              const txt = await res.text();
              clearEl(bundleHost);
              if (!res.ok) {
                bundleHost.appendChild(el("div", { className: "alert-row alert-row-danger" }, txt));
                return;
              }
              triggerDownload("firewall-support-bundle.json", txt, "application/json");
              showToast("Support Bundle downloaded", "", "success");
              try {
                const data = JSON.parse(txt) as {
                  manifest?: SupportBundleManifestDto;
                };
                const mFiles = data.manifest?.files ?? [];
                bundleHost.appendChild(
                  el(
                    "div",
                    { className: "alert-row alert-row-ok" },
                    el(
                      "strong",
                      null,
                      `Support Bundle manifest generated (${mFiles.length} files · ${data.manifest?.generated_at_utc ?? "—"})`,
                    ),
                    badge(data.manifest?.privacy_anonymized ? "Crypto-PAn ON" : "Standard", "primary"),
                  ),
                );
                if (mFiles.length > 0) {
                  bundleHost.appendChild(
                    el(
                      "div",
                      { className: "table-wrap" },
                      el(
                        "table",
                        { className: "data-table" },
                        el("thead", null, el("tr", null, el("th", null, "File Path"), el("th", null, "Size"), el("th", null, "SHA-256"))),
                        el(
                          "tbody",
                          null,
                          ...mFiles.map((f) => el("tr", null, el("td", { className: "mono" }, f.path), el("td", { className: "mono" }, `${f.bytes} B`), el("td", { className: "mono cell-sub" }, f.sha256_hex))),
                        ),
                      ),
                    ),
                  );
                }
                bundleHost.appendChild(collapsibleCode("Show raw Support Bundle JSON", JSON.stringify(data, null, 2)));
              } catch {
                bundleHost.appendChild(collapsibleCode("Support Bundle", txt));
              }
            },
          ),
        ),
        bundleHost,
      ),
    );
  }
}

function osOpenNtpServerModal(
  existing: NtpServerConfig | null,
  idx: number | null,
  getVrf: () => string,
): void {
  const addrIn = textInput(existing?.address ?? "time.cloudflare.com", "FQDN or IP address");
  const ntsSw = toggleSwitch("Use NTS (Network Time Security)", existing?.nts ?? true);
  const ibSw = toggleSwitch("Enable iburst (fast initial sync)", existing?.iburst ?? true);
  openDrawer({
    title: existing ? `Edit NTP / NTS Server (${existing.address})` : "Add NTP / NTS Server",
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "form-stack" },
          fieldWrap("Server Address *", addrIn),
          ntsSw.root,
          ibSw.root,
        ),
      );
    },
    onSubmit: () => {
      const address = addrIn.value.trim();
      if (!address) {
        showModalError("Enter an NTP / NTS server hostname or IP address.");
        return false;
      }
      const srv: NtpServerConfig = {
        address,
        nts: ntsSw.input.checked,
        iburst: ibSw.input.checked,
      };
      mutateConfig((c) => {
        c.cluster_shared.ntp.vrf = getVrf() || "vrf-mgmt";
        if (idx !== null) c.cluster_shared.ntp.servers[idx] = srv;
        else c.cluster_shared.ntp.servers.push(srv);
      });
      showToast(`NTP server "${address}" saved`, "", "success");
    },
  });
}

function osOpenDeclarativeUserModal(existing: AdminUserConfig | null, idx: number | null): void {
  const idIn = textInput(existing?.id ?? "admin", "Must match live username in auth_store.json");
  const rSel = selectInput(OS_ADMIN_ROLES, existing?.role ?? "superadmin");
  const enSw = toggleSwitch("Account enabled in declarative policy", existing?.enabled ?? true);
  const chIn = textInput((existing?.allowed_channels ?? ["web", "api"]).join(", "), "web, api, ssh");
  const cIn = textInput((existing?.allowed_source_cidrs ?? []).join(", "), "10.0.0.0/8, 192.168.1.0/24 (empty = inherit portal CIDRs)");
  const sshKeysArea = el("textarea", {
    className: "textarea textarea-mono",
    rows: 4,
    value: (existing?.ssh_public_keys ?? []).join("\n"),
    placeholder: "One OpenSSH public key per line (e.g. sk-ssh-ed25519@openssh.com AAAAG...)",
  });

  openModal({
    title: existing ? `Edit Declarative Access Rule "${existing.id}"` : "Add Declarative Access Rule (management_auth.users)",
    wide: true,
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "form-stack" },
          el("div", { className: "form-grid-2" }, fieldWrap("Admin ID *", idIn), fieldWrap("RBAC Role *", rSel)),
          enSw.root,
          el(
            "div",
            { className: "form-grid-2" },
            fieldWrap("Allowed Channels (web, api, ssh)", chIn),
            fieldWrap("Allowed Source CIDRs (CSV)", cIn),
          ),
          fieldWrap("Authorized SSH Public Keys (one per line)", sshKeysArea),
        ),
      );
    },
    onSubmit: () => {
      const id = idIn.value.trim();
      if (!id) {
        showModalError("Enter an Admin ID for the declarative access rule.");
        return false;
      }
      const dup = appState.workingConfig.cluster_shared.management_auth.users.some(
        (u, i) => u.id === id && i !== idx,
      );
      if (dup) {
        showModalError(`Declarative access rule for "${id}" already exists.`);
        return false;
      }
      const channels = parseCsvList(chIn.value).filter(
        (x): x is AuthChannel => x === "web" || x === "api" || x === "ssh",
      );
      const sshKeys = sshKeysArea.value
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter((s) => s.length > 0);
      const u: AdminUserConfig = {
        id,
        role: rSel.value as AdminRole,
        enabled: enSw.input.checked,
        allowed_channels: channels.length > 0 ? channels : ["web", "api"],
        allowed_source_cidrs: parseCsvList(cIn.value),
        ssh_public_keys: sshKeys,
      };
      mutateConfig((c) => {
        if (idx !== null) c.cluster_shared.management_auth.users[idx] = u;
        else c.cluster_shared.management_auth.users.push(u);
      });
      showToast(`Declarative access rule "${id}" saved`, "", "success");
    },
  });
}

// ==================== SECTION 10: SYSTEM, DRAFTS, RBAC & BACKUP ====================

export function renderSystemView(root: HTMLElement, actions: OpsSystemActions): void {
  clearEl(root);
  const cfg = appState.workingConfig;
  const activeTab = appState.subTabs.system || "node";

  root.appendChild(
    el(
      "div",
      { className: "page-header" },
      el(
        "div",
        null,
        el("h2", { className: "page-title" }, "System, Drafts, RBAC & Backup"),
        el("p", { className: "page-sub" }, "Node profile, Guided Class C Sysctl, Chrony NTS, Multi-Draft Staging / Four-Eyes, RBAC + mTLS PKI, and PQC DR Backup"),
      ),
    ),
  );

  root.appendChild(
    subtabBar(
      [
        { id: "node", label: "Node, Sysctl & NTP" },
        { id: "revisions", label: "Revision Ring & LKG", count: appState.revisions?.revisions.length },
        { id: "drafts_json", label: "Drafts, Four-Eyes & JSON", count: appState.drafts.length + appState.proposals.length },
        { id: "rbac_auth", label: "RBAC Admins, mTLS & Portals", count: appState.users.length },
        { id: "backup", label: "PQC DR Backup (age1pq1)" },
      ],
      activeTab,
      (id) => {
        setSubTab("system", id);
        if (id === "node") void actions.refreshBootSlots();
        if (id === "revisions") void actions.refreshRevisions();
        if (id === "drafts_json") void actions.refreshDrafts();
        if (id === "rbac_auth") void actions.refreshUsers();
        if (id === "backup") void actions.refreshHostInterfaces();
      },
    ),
  );

  if (activeTab === "node") {
    const profSel = selectInput(
      [
        { value: "branch", label: "Branch (SLO 1.5 Gbps IMIX, 250k conntrack)" },
        { value: "enterprise", label: "Enterprise (SLO 5.5 Gbps IMIX, 1M conntrack)" },
        { value: "datacenter10g", label: "Datacenter 10G (SLO 12 Gbps IMIX, 4M conntrack)" },
      ],
      cfg.profile,
    );
    const nodeIdIn = textInput(cfg.node_local.node_id);
    const hostIn = textInput(cfg.node_local.hostname);
    const clusterIn = textInput(cfg.cluster_shared.cluster_id);
    const ttlIn = numberInput(cfg.cluster_shared.web_gui.commit_confirm_default_ttl_sec, 30, 3600);
    const webGuiEnSw = toggleSwitch("Enable embedded Web GUI (web_gui.enabled)", cfg.cluster_shared.web_gui.enabled);
    const airGappedSw = toggleSwitch(
      "Strict air-gapped mode (zero external CDN/font/telemetry requests)",
      cfg.cluster_shared.web_gui.air_gapped_zero_external_requests,
    );

    const sc = cfg.cluster_shared.sysctl_tuning;
    const ctMaxIn = numberInput(sc.nf_conntrack_max_override, 65536, 4194304, "Auto (<= 25% RAM)");
    const tcpEstIn = numberInput(sc.tcp_timeout_established_sec, 60, 86400);
    const tcpSynIn = numberInput(sc.tcp_timeout_syn_recv_sec, 5, 120);
    const udpIn = numberInput(sc.udp_timeout_sec, 10, 600);
    const finIn = numberInput(sc.tcp_timeout_fin_wait_sec, 10, 300, "default");
    const udpStrIn = numberInput(sc.udp_timeout_stream_sec, 30, 600, "default");
    const icmpIn = numberInput(sc.icmp_timeout_sec, 5, 120, "default");

    // Interactive A/B Signed UKI Firmware Update & Slot Manager
    const bootSlotsHost = el("div", { className: "form-stack" });
    let pendingUkiBytes: Uint8Array | null = null;
    let pendingUkiFileName = "";
    const ukiVersionIn = textInput("", "0.2.0");
    const ukiStageVerIn = textInput("", "0.2.0");
    const ukiManifestIn = el("textarea", {
      className: "input mono",
      rows: 3,
      placeholder: "Optional SignedUpdateManifest JSON (mandatory Ed25519 + ML-DSA-65 manifest in appliance-release)",
    });
    const ukiFileBadge = el("span", { className: "cell-sub" }, "No .efi file selected (max 3 MiB)");
    const ukiFileIn = el("input", {
      type: "file",
      className: "input",
      accept: ".efi,application/octet-stream",
    });
    ukiFileIn.addEventListener("change", () => {
      const file = ukiFileIn.files?.[0];
      if (!file) {
        pendingUkiBytes = null;
        pendingUkiFileName = "";
        ukiFileBadge.textContent = "No .efi file selected (max 3 MiB)";
        return;
      }
      if (file.size > 3 * 1024 * 1024) {
        pendingUkiBytes = null;
        pendingUkiFileName = "";
        ukiFileBadge.textContent = `File too large (${osFormatByteCount(file.size)} > 3 MiB limit)`;
        showToast("UKI file exceeds 3 MiB upload limit", "", "error");
        return;
      }
      void file.arrayBuffer().then((buf) => {
        pendingUkiBytes = new Uint8Array(buf);
        pendingUkiFileName = file.name;
        ukiFileBadge.textContent = `${file.name} (${osFormatByteCount(file.size)}) ready`;
        const inferred = osExtractUkiVersion(file.name);
        if (inferred && !ukiVersionIn.value.trim()) {
          ukiVersionIn.value = inferred;
        }
      });
    });

    const manifestFileIn = el("input", {
      type: "file",
      className: "input",
      accept: ".json,application/json",
    });
    manifestFileIn.addEventListener("change", () => {
      const file = manifestFileIn.files?.[0];
      if (!file) return;
      void file.text().then((txt) => {
        ukiManifestIn.value = txt;
        showToast(`Loaded manifest ${file.name}`, "", "info");
      });
    });

    const renderBootSlotsCard = () => {
      clearEl(bootSlotsHost);
      const bs: BootSlotsStatusPayload | null = appState.bootSlotsStatus;
      const slotState = bs?.slot_state ?? appState.status?.slot_state ?? null;
      const artifacts = bs?.installed_uki_artifacts ?? [];
      const activeIsA = (slotState?.active_slot ?? "slot-a").toLowerCase().includes("a");
      const slotAVersion = activeIsA ? (slotState?.active_version || "—") : (slotState?.fallback_version || "—");
      const slotBVersion = activeIsA ? (slotState?.fallback_version || "—") : (slotState?.active_version || "—");

      const stageVersionNow = async (ver: string) => {
        const clean = ver.trim();
        if (!clean) {
          showToast("Enter a firmware version to stage", "", "error");
          return;
        }
        const res = await apiFetch("/api/v1/system/update/stage", "POST", { version: clean });
        const txt = await res.text();
        if (!res.ok) {
          showToast("Failed to stage boot slot", txt, "error");
          return;
        }
        showToast(`Staged firmware ${clean} on inactive slot`, "Reboot to boot into the staged slot and confirm.", "success");
        await actions.refreshBootSlots();
        await actions.refreshStatus();
      };

      bootSlotsHost.appendChild(
        el(
          "section",
          { className: "card form-stack" },
          el(
            "div",
            { className: "card-head" },
            el(
              "div",
              { className: "card-title" },
              "Signed UKI A/B Firmware Update & Slot Manager",
              slotState
                ? badge(
                    slotState.pending_upgrade
                      ? `UPGRADE PENDING (${slotState.tries_remaining} tries left)`
                      : "HEALTHY / VERIFIED",
                    slotState.pending_upgrade ? "warn" : "success",
                  )
                : badge("LOADING", "neutral"),
              bs ? badge(`Security Epoch #${bs.current_security_epoch}`, "mono") : null,
            ),
            el(
              "button",
              { type: "button", className: "btn btn-xs btn-secondary", onClick: () => void actions.refreshBootSlots() },
              svgIcon("refresh"),
              "Refresh Slots",
            ),
          ),
          slotState
            ? el(
                "div",
                { className: "slot-grid" },
                el(
                  "div",
                  {
                    className: activeIsA
                      ? slotState.pending_upgrade
                        ? "slot-card slot-card-pending"
                        : "slot-card slot-card-active"
                      : "slot-card",
                  },
                  el(
                    "div",
                    { className: "card-head" },
                    el("strong", null, "Slot A (slot-a)"),
                    badge(activeIsA ? "ACTIVE" : "FALLBACK", activeIsA ? "success" : "neutral"),
                  ),
                  el("div", { className: "mono" }, `Version: ${slotAVersion}`),
                  el(
                    "div",
                    { className: "cell-sub" },
                    activeIsA && slotState.pending_upgrade
                      ? `Pending verification (${slotState.tries_remaining} boot tries remaining)`
                      : activeIsA
                        ? "Currently running boot slot"
                        : "Standby rollback / upgrade target slot",
                  ),
                ),
                el(
                  "div",
                  {
                    className: !activeIsA
                      ? slotState.pending_upgrade
                        ? "slot-card slot-card-pending"
                        : "slot-card slot-card-active"
                      : "slot-card",
                  },
                  el(
                    "div",
                    { className: "card-head" },
                    el("strong", null, "Slot B (slot-b)"),
                    badge(!activeIsA ? "ACTIVE" : "FALLBACK", !activeIsA ? "success" : "neutral"),
                  ),
                  el("div", { className: "mono" }, `Version: ${slotBVersion}`),
                  el(
                    "div",
                    { className: "cell-sub" },
                    !activeIsA && slotState.pending_upgrade
                      ? `Pending verification (${slotState.tries_remaining} boot tries remaining)`
                      : !activeIsA
                        ? "Currently running boot slot"
                        : "Standby rollback / upgrade target slot",
                  ),
                ),
              )
            : el("p", { className: "muted" }, "Boot slot metadata not loaded yet."),
          slotState?.state_sha256_hex
            ? el("div", { className: "cell-sub mono" }, `BootSlotState SHA-256: ${slotState.state_sha256_hex}`)
            : null,
          el(
            "div",
            { className: "row-actions" },
            bindAsyncButton(
              el(
                "button",
                {
                  type: "button",
                  className: "btn btn-sm btn-primary mutating-btn",
                  disabled: !slotState?.pending_upgrade,
                },
                "Confirm Healthy Boot",
              ),
              async () => {
                const res = await apiFetch("/api/v1/system/update/confirm", "POST", {});
                const txt = await res.text();
                if (!res.ok) {
                  showToast("Confirm boot slot failed", txt, "error");
                  return;
                }
                showToast("Active UKI boot slot confirmed healthy", "", "success");
                await actions.refreshBootSlots();
                await actions.refreshStatus();
              },
            ),
            el(
              "button",
              {
                type: "button",
                className: "btn btn-sm btn-danger-outline mutating-btn",
                disabled: !slotState?.pending_upgrade,
                onClick: () =>
                  openConfirmModal(
                    "Roll Back Pending Firmware Slot?",
                    `Switch next boot back to fallback slot (${slotState?.fallback_slot ?? "fallback"} · ${slotState?.fallback_version ?? "—"}) and clear pending upgrade state?`,
                    "Roll Back Slot",
                    async () => {
                      const res = await apiFetch("/api/v1/system/update/rollback", "POST", {});
                      const txt = await res.text();
                      if (!res.ok) {
                        showToast("Boot slot rollback failed", txt, "error");
                        return;
                      }
                      showToast("Pending firmware slot rolled back", "", "success");
                      await actions.refreshBootSlots();
                      await actions.refreshStatus();
                    },
                  ),
              },
              "Roll Back Pending Upgrade",
            ),
          ),
          artifacts.length > 0
            ? el(
                "div",
                { className: "table-wrap" },
                el(
                  "table",
                  { className: "data-table" },
                  el("thead", null, el("tr", null, el("th", null, "Installed UKI Artifact (ESP)"), el("th", null, "Size"), el("th", null, "Action"))),
                  el(
                    "tbody",
                    null,
                    ...artifacts.map((art) => {
                      const inferredVer = osExtractUkiVersion(art.filename);
                      return el(
                        "tr",
                        null,
                        el("td", { className: "mono" }, art.filename),
                        el("td", { className: "mono" }, osFormatByteCount(art.size_bytes)),
                        el(
                          "td",
                          null,
                          inferredVer
                            ? bindAsyncButton(
                                el("button", { type: "button", className: "btn btn-xs btn-secondary mutating-btn" }, `Stage ${inferredVer}`),
                                () => stageVersionNow(inferredVer),
                              )
                            : el("span", { className: "cell-sub" }, "—"),
                        ),
                      );
                    }),
                  ),
                ),
              )
            : el("p", { className: "cell-sub" }, "No .efi UKI artifacts found in ESP loader directory yet."),
          el("hr", { className: "section-divider" }),
          el("h4", null, "Upload Signed UKI Image (.efi) & Stage Next Boot Slot"),
          el(
            "div",
            { className: "form-grid" },
            fieldWrap("Firmware Version (SemVer) *", ukiVersionIn),
            fieldWrap("UKI .efi Binary (<= 3 MiB) *", ukiFileIn, pendingUkiFileName ? `${pendingUkiFileName} loaded` : undefined),
            fieldWrap("Load Manifest File (.json, opt.)", manifestFileIn),
          ),
          ukiFileBadge,
          fieldWrap(
            "Signed Update Manifest JSON (Ed25519 + ML-DSA-65, mandatory in appliance-release)",
            ukiManifestIn,
          ),
          el(
            "div",
            { className: "toolbar" },
            bindAsyncButton(
              el("button", { type: "button", className: "btn btn-sm btn-primary mutating-btn" }, svgIcon("upload"), "Upload UKI to Inactive Slot"),
              async () => {
                const version = ukiVersionIn.value.trim();
                if (!version) {
                  showToast("Enter a firmware version (e.g. 0.2.0)", "", "error");
                  return;
                }
                if (!pendingUkiBytes || pendingUkiBytes.length === 0) {
                  showToast("Select a .efi UKI file to upload", "", "error");
                  return;
                }
                const payload: Record<string, unknown> = {
                  version,
                  uki_b64: osBytesToBase64(pendingUkiBytes),
                };
                if (ukiManifestIn.value.trim()) {
                  payload.manifest_json = ukiManifestIn.value.trim();
                }
                const res = await apiFetch("/api/v1/system/update/uki", "POST", payload);
                const txt = await res.text();
                if (!res.ok) {
                  showToast("UKI installation rejected", txt, "error");
                  return;
                }
                ukiStageVerIn.value = version;
                showToast(`UKI firmware ${version} installed`, "You can now stage it for the next boot.", "success");
                await actions.refreshBootSlots();
              },
            ),
            el("div", { className: "toolbar-grow" }, ukiStageVerIn),
            bindAsyncButton(
              el("button", { type: "button", className: "btn btn-sm btn-secondary mutating-btn" }, "Stage Version for Next Boot"),
              () => stageVersionNow(ukiStageVerIn.value),
            ),
          ),
        ),
      );
      syncMutatingControls(isUiReadOnly(), canEmergencyPromoteHa());
    };
    renderBootSlotsCard();
    root.appendChild(bootSlotsHost);
    setWorkspaceLiveUpdater((topics) => {
      if (topics.has("boot_slots") || topics.has("status")) renderBootSlotsCard();
    });

    root.appendChild(
      el(
        "section",
        { className: "card form-stack" },
        el("div", { className: "card-title" }, "Node Identity & Guided Class C Sysctl (no raw key=value)"),
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Hardware Profile", profSel),
          fieldWrap("Node ID *", nodeIdIn),
          fieldWrap("Hostname (FQDN) *", hostIn),
          fieldWrap("Cluster ID *", clusterIn),
          fieldWrap("Default Commit-Confirm Window (sec)", ttlIn),
        ),
        el("div", { className: "form-grid-2" }, webGuiEnSw.root, airGappedSw.root),
        el("hr", { className: "section-divider" }),
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("nf_conntrack_max (empty = auto)", ctMaxIn),
          fieldWrap("TCP Established Timeout (s)", tcpEstIn),
          fieldWrap("TCP SYN_RECV Timeout (s)", tcpSynIn),
          fieldWrap("UDP Timeout (s)", udpIn),
          fieldWrap("TCP FIN_WAIT Timeout (s)", finIn),
          fieldWrap("UDP Stream Timeout (s)", udpStrIn),
          fieldWrap("ICMP Timeout (s)", icmpIn),
        ),
        el(
          "div",
          null,
          el(
            "button",
            {
              type: "button",
              className: "btn btn-sm btn-primary mutating-btn",
              onClick: () => {
                mutateConfig((c) => {
                  c.profile = profSel.value as HardwareProfile;
                  c.node_local.node_id = nodeIdIn.value.trim() || c.node_local.node_id;
                  c.node_local.hostname = hostIn.value.trim() || c.node_local.hostname;
                  c.cluster_shared.cluster_id = clusterIn.value.trim() || c.cluster_shared.cluster_id;
                  c.cluster_shared.web_gui.enabled = webGuiEnSw.input.checked;
                  c.cluster_shared.web_gui.air_gapped_zero_external_requests = airGappedSw.input.checked;
                  c.cluster_shared.web_gui.commit_confirm_default_ttl_sec = Number.parseInt(ttlIn.value, 10) || 180;
                  c.cluster_shared.sysctl_tuning = {
                    nf_conntrack_max_override: ctMaxIn.value.trim() ? Number.parseInt(ctMaxIn.value, 10) : null,
                    tcp_timeout_established_sec: Number.parseInt(tcpEstIn.value, 10) || 3600,
                    tcp_timeout_syn_recv_sec: Number.parseInt(tcpSynIn.value, 10) || 20,
                    udp_timeout_sec: Number.parseInt(udpIn.value, 10) || 30,
                    tcp_timeout_fin_wait_sec: finIn.value.trim() ? Number.parseInt(finIn.value, 10) : null,
                    udp_timeout_stream_sec: udpStrIn.value.trim() ? Number.parseInt(udpStrIn.value, 10) : null,
                    icmp_timeout_sec: icmpIn.value.trim() ? Number.parseInt(icmpIn.value, 10) : null,
                  };
                });
                showToast("Node & sysctl settings updated in candidate", "", "success");
              },
            },
            "Save Node Settings",
          ),
        ),
      ),
    );

    // Chrony NTP + Telemetry Push
    const ntp = cfg.cluster_shared.ntp;
    const ntpEnSw = toggleSwitch("Enable Chrony + NTS (Secure Time Floor)", ntp.enabled, (v) =>
      mutateConfig((c) => { c.cluster_shared.ntp.enabled = v; }, { renderWorkspace: false }),
    );
    const ntpVrfIn = textInput(ntp.vrf, "vrf-mgmt");
    const addNtpBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-xs btn-secondary mutating-btn",
        onClick: () => osOpenNtpServerModal(null, null, () => ntpVrfIn.value.trim()),
      },
      "+ NTP Server",
    );

    const tel = cfg.cluster_shared.telemetry;
    const telEnSw = toggleSwitch("Enable Split-Path L7 Telemetry (<= 48 MB RAM)", tel.enabled, (v) =>
      mutateConfig((c) => { c.cluster_shared.telemetry.enabled = v; }, { renderWorkspace: false }),
    );
    const pushEnSw = toggleSwitch("Push-Only export to Companion VM (HTTP/1.1 mTLS 204 Diode)", tel.push_export.enabled, (v) =>
      mutateConfig((c) => { c.cluster_shared.telemetry.push_export.enabled = v; }, { renderWorkspace: false }),
    );
    const pushEpIn = textInput(tel.push_export.endpoint, "https://companion.vrf-telemetry:8445/ingest");
    const pushVrfIn = textInput(tel.push_export.vrf, "vrf-telemetry");
    const tapPktsIn = numberInput(tel.first_packets_tap_limit, 1, 64);
    const tapBytesIn = numberInput(tel.first_bytes_tap_limit, 256, 65536);
    const ramTopkIn = numberInput(tel.local_ram_topk_max_mb, 4, 48);
    const batchSecIn = numberInput(tel.push_export.batch_interval_sec, 1, 300);
    const rotateSecIn = numberInput(tel.push_export.connection_rotate_sec, 30, 3600);
    const respHdrIn = numberInput(tel.push_export.response_header_max_bytes, 256, 16384);

    root.appendChild(
      el(
        "div",
        { className: "grid-2" },
        el(
          "section",
          { className: "card form-stack" },
          el("div", { className: "card-head" }, el("div", { className: "card-title" }, "Chrony + NTS Time Sync"), addNtpBtn),
          ntpEnSw.root,
          fieldWrap("VRF for NTP", ntpVrfIn),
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
                    c.cluster_shared.ntp.enabled = ntpEnSw.input.checked;
                    c.cluster_shared.ntp.vrf = ntpVrfIn.value.trim() || "vrf-mgmt";
                  }, { renderWorkspace: false });
                  showToast("NTP settings saved to candidate (unapplied)", "", "success");
                },
              },
              "Save NTP Settings",
            ),
          ),
          ntp.servers.length === 0
            ? el("p", { className: "muted" }, "No NTP servers configured.")
            : el(
                "div",
                { className: "table-wrap" },
                el(
                  "table",
                  { className: "data-table" },
                  el("thead", null, el("tr", null, el("th", null, "Server"), el("th", null, "NTS"), el("th", null, "iburst"), el("th", null, "Actions"))),
                  el(
                    "tbody",
                    null,
                    ...ntp.servers.map((s, i) =>
                      el(
                        "tr",
                        null,
                        el("td", { className: "mono" }, s.address),
                        el("td", null, badge(s.nts ? "NTS" : "Plain", s.nts ? "success" : "warn")),
                        el("td", null, badge(s.iburst ? "Yes" : "No", s.iburst ? "primary" : "neutral")),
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
                                title: "Edit NTP server",
                                onClick: () => osOpenNtpServerModal(s, i, () => ntpVrfIn.value.trim()),
                              },
                              svgIcon("edit"),
                            ),
                            el(
                              "button",
                              {
                                type: "button",
                                className: "icon-btn icon-btn-danger mutating-btn",
                                title: "Delete NTP server",
                                onClick: () =>
                                  openConfirmModal(
                                    `Delete NTP server "${s.address}"?`,
                                    `Chrony time server "${s.address}" will be removed from the candidate configuration.`,
                                    "Delete Server",
                                    () => {
                                      mutateConfig((c) => { c.cluster_shared.ntp.servers.splice(i, 1); });
                                      showToast(`NTP server "${s.address}" deleted`, "", "info");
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
        el(
          "section",
          { className: "card form-stack" },
          el("div", { className: "card-title" }, "Telemetry Export (Companion VM Push-Only)"),
          telEnSw.root,
          pushEnSw.root,
          el(
            "div",
            { className: "form-grid-2" },
            fieldWrap("Companion VM Endpoint", pushEpIn),
            fieldWrap("VRF (table 251)", pushVrfIn),
            fieldWrap("First-Packets Tap Limit (1..64)", tapPktsIn),
            fieldWrap("First-Bytes Tap Limit (B)", tapBytesIn),
            fieldWrap("Local RAM Top-K Max (MiB, <= 48)", ramTopkIn),
            fieldWrap("Push Batch Interval (sec)", batchSecIn),
            fieldWrap("Connection Rotate (sec)", rotateSecIn),
            fieldWrap("Max Response Header (bytes)", respHdrIn),
          ),
          el(
            "button",
            {
              type: "button",
              className: "btn btn-sm btn-secondary mutating-btn",
              onClick: () => {
                mutateConfig((c) => {
                  const t = c.cluster_shared.telemetry;
                  t.enabled = telEnSw.input.checked;
                  t.first_packets_tap_limit = parseIntOr(tapPktsIn.value, 16);
                  t.first_bytes_tap_limit = parseIntOr(tapBytesIn.value, 8192);
                  t.local_ram_topk_max_mb = Math.min(48, Math.max(4, parseIntOr(ramTopkIn.value, 48)));
                  t.push_export.enabled = pushEnSw.input.checked;
                  t.push_export.endpoint = pushEpIn.value.trim();
                  t.push_export.vrf = pushVrfIn.value.trim() || "vrf-telemetry";
                  t.push_export.batch_interval_sec = parseIntOr(batchSecIn.value, 10);
                  t.push_export.connection_rotate_sec = parseIntOr(rotateSecIn.value, 300);
                  t.push_export.response_header_max_bytes = parseIntOr(respHdrIn.value, 2048);
                }, { renderWorkspace: false });
                showToast("Telemetry settings saved to candidate (unapplied)", "", "success");
              },
            },
            "Save Telemetry",
          ),
        ),
      ),
    );

    // Emergency Hardware Crypto-Shred Danger Zone (Superadmin / BreakGlass + FIDO2 Step-Up)
    const canShred = appState.role === "superadmin" || appState.role === "break_glass";
    root.appendChild(
      el(
        "section",
        { className: "card card-accent-danger form-stack" },
        el(
          "div",
          { className: "card-head" },
          el("div", { className: "card-title" }, svgIcon("alert"), "Emergency Hardware Crypto-Shred (TPM 2.0 + LUKS2 Wipe)"),
          badge(canShred ? "FIDO2 STEP-UP REQUIRED" : "SUPERADMIN / BREAK_GLASS ONLY", "danger"),
        ),
        el(
          "p",
          { className: "muted" },
          "Irreversibly destroys TPM 2.0 NV sealing keys, wipes LUKS2 keyslots, and locks down the appliance in case of physical compromise or decommissioning.",
        ),
        el(
          "div",
          null,
          el(
            "button",
            {
              type: "button",
              className: "btn btn-sm btn-danger",
              disabled: !canShred,
              onClick: () => osOpenCryptoShredModal(actions),
            },
            svgIcon("alert"),
            "Emergency Crypto-Shred (FIDO2)",
          ),
        ),
      ),
    );
  } else if (activeTab === "revisions") {
    setWorkspaceLiveUpdater((topics) => {
      if (topics.has("revisions")) renderSystemView(root, actions);
    });
    const ring = appState.revisions;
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
            el("div", { className: "card-title" }, svgIcon("history"), "Signed Revision Ring (Ed25519 + ML-DSA-65, Zero-SQLite)"),
            el(
              "div",
              { className: "card-sub" },
              ring
                ? `Slot: ${ring.slot} · Active: ${ring.active_rev_id ? `#${ring.active_rev_id}` : "—"} · Golden: ${ring.golden_rev_id ? `#${ring.golden_rev_id}` : "not set"} · LKG: ${ring.lkg_rev_ids.map((id) => `#${id}`).join(", ") || "—"} · Epoch: ${ring.security_epoch}`
                : "Load the slot's signed revisions",
            ),
          ),
          el("button", { type: "button", className: "btn btn-sm btn-secondary", onClick: () => void actions.refreshRevisions() }, svgIcon("refresh"), "Refresh"),
        ),
        !ring || ring.revisions.length === 0
          ? emptyState("No signed revisions yet", "After confirming your first configuration, revisions, LKG-1..4, and Golden snapshots will appear here.")
          : el(
              "div",
              { className: "table-wrap" },
              el(
                "table",
                { className: "data-table" },
                el("thead", null, el("tr", null, el("th", null, "Revision"), el("th", null, "Tags"), el("th", null, "Author / Reason"), el("th", null, "Date (UTC)"), el("th", null, "Actions"))),
                el(
                  "tbody",
                  null,
                  ...ring.revisions.map((rev) =>
                    el(
                      "tr",
                      null,
                      el("td", { className: "mono" }, el("strong", null, `Rev #${rev.rev_id}`)),
                      el(
                        "td",
                        null,
                        el(
                          "div",
                          { className: "rev-badge-row" },
                          rev.is_active ? badge("ACTIVE", "success") : null,
                          rev.is_golden ? badge("GOLDEN", "purple") : null,
                          rev.is_lkg ? badge("LKG", "primary") : null,
                          !rev.is_active && !rev.is_golden && !rev.is_lkg ? badge("History", "neutral") : null,
                        ),
                      ),
                      el("td", null, el("div", { className: "cell-stack" }, el("span", null, rev.author || "control-plane"), el("span", { className: "cell-sub" }, rev.reason || "—"))),
                      el("td", { className: "mono cell-sub" }, rev.created_at_utc),
                      el(
                        "td",
                        null,
                        el(
                          "div",
                          { className: "row-actions" },
                          bindAsyncButton(
                            el("button", { type: "button", className: "btn btn-xs btn-secondary" }, "View / Diff"),
                            async () => { await osOpenRevisionDiffModal(rev.rev_id); },
                          ),
                          bindAsyncButton(
                            el("button", { type: "button", className: "btn btn-xs btn-secondary mutating-btn", disabled: rev.is_golden }, rev.is_golden ? "Golden" : "Mark Golden"),
                            async () => {
                              const res = await apiFetch(`/api/v1/revisions/${rev.rev_id}/mark-golden`, "POST", {});
                              if (!res.ok) {
                                showToast(`Failed to mark Rev #${rev.rev_id} as Golden`, await res.text(), "error");
                                return;
                              }
                              showToast(`Revision #${rev.rev_id} pinned as Golden`, "Protected from automatic ring eviction.", "success");
                              await actions.refreshRevisions();
                            },
                          ),
                          bindAsyncButton(
                            el("button", { type: "button", className: "btn btn-xs btn-secondary" }, "Load to Editor"),
                            async () => {
                              const doLoad = async () => {
                                const res = await apiFetch(`/api/v1/revisions/${rev.rev_id}`, "GET");
                                if (!res.ok) {
                                  showToast(`Failed to load Rev #${rev.rev_id}`, await res.text(), "error");
                                  return;
                                }
                                const payload = (await res.json()) as { config: FirewallConfig };
                                replaceWorkingConfig(normalizeConfig(payload.config), null, null);
                                showToast(`Revision #${rev.rev_id} loaded into visual editor (unapplied)`, "Edit or apply via Commit-Confirm", "success");
                              };
                              if (isCandidateDirty()) {
                                openConfirmModal(
                                  `Overwrite unsaved edits with Revision #${rev.rev_id}?`,
                                  "Your current unapplied candidate edits will be replaced by this historical revision.",
                                  "Load Revision",
                                  doLoad,
                                );
                              } else {
                                await doLoad();
                              }
                            },
                          ),
                          el(
                            "button",
                            {
                              type: "button",
                              className: "btn btn-xs btn-primary mutating-btn",
                              disabled: rev.is_active,
                              onClick: () => {
                                const needFourEyes =
                                  (appState.fourEyesActive || Boolean(appState.activePolicy?.four_eyes_required)) &&
                                  appState.role !== "break_glass";
                                openConfirmModal(
                                  needFourEyes
                                    ? `Propose Rollback to Revision #${rev.rev_id} (Four-Eyes)?`
                                    : `Roll back to Revision #${rev.rev_id}?`,
                                  needFourEyes
                                    ? "Four-Eyes is active: a restore draft and 2-of-N approval proposal will be queued for a second administrator."
                                    : "The revision configuration will be staged via Commit-Confirm (120s TTL) with automatic rollback if connectivity is lost.",
                                  needFourEyes ? "Propose Rollback (Four-Eyes)" : "Roll Back (Commit-Confirm)",
                                  async () => {
                                    if (needFourEyes) {
                                      const getRes = await apiFetch(`/api/v1/revisions/${rev.rev_id}`, "GET");
                                      if (!getRes.ok) {
                                        showToast(`Failed to load Rev #${rev.rev_id}`, await getRes.text(), "error");
                                        return;
                                      }
                                      const revPayload = (await getRes.json()) as { config: FirewallConfig };
                                      const draftId = `restore-rev-${rev.rev_id}-${Date.now().toString(36)}`;
                                      const baseRev = appState.status?.active_revision ?? ring.active_rev_id ?? 0;
                                      const upRes = await apiFetch("/api/v1/drafts", "POST", {
                                        draft_id: draftId,
                                        name: `Rollback to Rev #${rev.rev_id}`,
                                        base_rev_id: baseRev,
                                        config: revPayload.config,
                                      });
                                      if (!upRes.ok) {
                                        showToast("Failed to save rollback draft", await upRes.text(), "error");
                                        return;
                                      }
                                      const propRes = await apiFetch("/api/v1/drafts/propose", "POST", {
                                        draft_id: draftId,
                                        confirm_ttl_secs: 120,
                                      });
                                      if (!propRes.ok) {
                                        showToast("Failed to create Four-Eyes rollback proposal", await propRes.text(), "error");
                                        return;
                                      }
                                      showToast(`Four-Eyes rollback proposal created for Rev #${rev.rev_id}`, "Awaiting second administrator approval.", "success");
                                      await actions.refreshDrafts();
                                      actions.navigate("system", "drafts_json");
                                      return;
                                    }
                                    const res = await apiFetch(`/api/v1/revisions/${rev.rev_id}/stage-restore`, "POST", { confirm_ttl_secs: 120 });
                                    if (!res.ok) {
                                      showToast("Revision rollback failed", await res.text(), "error");
                                      return;
                                    }
                                    showToast(`Revision #${rev.rev_id} staged for Commit-Confirm`, "Click \"Confirm Commit\" in the top banner", "success");
                                    await actions.refreshStatus();
                                    await actions.refreshRevisions();
                                  },
                                );
                              },
                            },
                            "Roll Back",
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
  } else if (activeTab === "drafts_json") {
    const diffOut = el(
      "pre",
      { className: appState.lastDraftDiffText ? "code-block" : "code-block hidden" },
      appState.lastDraftDiffText,
    );
    const draftsTableSlot = el("div");
    const proposalsTableSlot = el("div");
    const proposalsCountBadge = el("span");

    const renderDraftsAndProposals = () => {
      clearEl(draftsTableSlot);
      if (appState.drafts.length === 0) {
        draftsTableSlot.appendChild(
          emptyState("No server drafts", "Save the current candidate to a named draft for collaboration and Four-Eyes approval."),
        );
      } else {
        draftsTableSlot.appendChild(
          el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", null, "Draft ID"), el("th", null, "Name / Author"), el("th", null, "Base Rev"), el("th", null, "Status"), el("th", null, "Actions"))),
              el(
                "tbody",
                null,
                ...appState.drafts.map((d) =>
                  el(
                    "tr",
                    null,
                    el("td", { className: "mono" }, el("strong", null, d.draft_id)),
                    el("td", null, el("div", { className: "cell-stack" }, el("span", null, d.name), el("span", { className: "cell-sub" }, `Author: ${d.author}`))),
                    el("td", { className: "mono" }, `Rev #${d.base_rev_id}`),
                    el("td", null, d.frozen_proposal_id ? badge(`Frozen (${d.frozen_proposal_id})`, "warn") : badge("Editable", "success")),
                    el(
                      "td",
                      null,
                      el(
                        "div",
                        { className: "row-actions" },
                        bindAsyncButton(
                          el("button", { type: "button", className: "btn btn-xs btn-secondary" }, "Load"),
                          async () => {
                            const res = await apiFetch(`/api/v1/drafts/${encodeURIComponent(d.draft_id)}`, "GET");
                            if (!res.ok) {
                              showToast("Failed to load draft", await res.text(), "error");
                              return;
                            }
                            const full = (await res.json()) as NamedDraftDto;
                            replaceWorkingConfig(normalizeConfig(full.config), full.draft_id, full.etag);
                            showToast(`Draft "${full.draft_id}" loaded into visual editor`, "", "success");
                          },
                        ),
                        bindAsyncButton(
                          el("button", { type: "button", className: "btn btn-xs btn-secondary" }, "Diff + Canary"),
                          async () => {
                            const res = await apiFetch("/api/v1/drafts/diff", "POST", { draft_id: d.draft_id });
                            const txt = await res.text();
                            appState.lastDraftDiffText = txt;
                            diffOut.classList.remove("hidden");
                            diffOut.textContent = txt;
                          },
                        ),
                        bindAsyncButton(
                          el("button", { type: "button", className: "btn btn-xs btn-primary mutating-btn", disabled: Boolean(d.frozen_proposal_id) }, "Propose Four-Eyes"),
                          async () => {
                            const res = await apiFetch("/api/v1/drafts/propose", "POST", { draft_id: d.draft_id, confirm_ttl_secs: 120 });
                            const txt = await res.text();
                            appState.lastDraftDiffText = txt;
                            diffOut.classList.remove("hidden");
                            diffOut.textContent = txt;
                            showToast(res.ok ? "Four-Eyes proposal created (24h)" : "Failed to create proposal", "", res.ok ? "success" : "error");
                            await actions.refreshDrafts();
                          },
                        ),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "icon-btn icon-btn-danger mutating-btn",
                            title: "Delete draft",
                            disabled: Boolean(d.frozen_proposal_id),
                            onClick: () =>
                              openConfirmModal(
                                `Delete draft "${d.draft_id}"?`,
                                "This unfrozen server draft will be permanently deleted.",
                                "Delete Draft",
                                async () => {
                                  const res = await apiFetch(`/api/v1/drafts/${encodeURIComponent(d.draft_id)}`, "DELETE");
                                  if (!res.ok) {
                                    showToast("Failed to delete draft", await res.text(), "error");
                                    return;
                                  }
                                  showToast(`Draft "${d.draft_id}" deleted`, "", "success");
                                  await actions.refreshDrafts();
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

      clearEl(proposalsCountBadge);
      proposalsCountBadge.appendChild(badge(`${appState.proposals.length}`, "mono"));
      clearEl(proposalsTableSlot);
      if (appState.proposals.length === 0) {
        proposalsTableSlot.appendChild(el("p", { className: "muted" }, "No pending Four-Eyes proposals."));
      } else {
        proposalsTableSlot.appendChild(
          el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", null, "Proposal ID"), el("th", null, "Draft / Proposer"), el("th", null, "Action Hash"), el("th", null, "Status"), el("th", null, "Action"))),
              el(
                "tbody",
                null,
                ...appState.proposals.map((p) =>
                  el(
                    "tr",
                    null,
                    el("td", { className: "mono" }, p.proposal_id),
                    el("td", null, `${p.draft_id} (${p.proposer})`),
                    el("td", { className: "mono" }, `${p.action_hash_hex.slice(0, 16)}…`),
                    el("td", null, p.invalidated_reason ? badge(`Invalidated: ${p.invalidated_reason}`, "danger") : p.approved_by ? badge(`Approved (${p.approved_by})`, "success") : badge("Awaiting 2nd admin", "warn")),
                    el(
                      "td",
                      null,
                      el(
                        "div",
                        { className: "row-actions" },
                        bindAsyncButton(
                          el("button", { type: "button", className: "btn btn-xs btn-secondary" }, "View Diff"),
                          async () => { await osOpenDraftDiffModal(p.draft_id, p.proposal_id); },
                        ),
                        bindAsyncButton(
                          el(
                            "button",
                            {
                              type: "button",
                              className: "btn btn-xs btn-primary mutating-btn",
                              disabled: Boolean(p.approved_by || p.invalidated_reason || p.proposer === appState.username),
                            },
                            "Approve (2nd Admin)",
                          ),
                          async () => {
                            const res = await apiFetch("/api/v1/drafts/approve", "POST", {
                              proposal_id: p.proposal_id,
                              action_hash_hex: p.action_hash_hex,
                            });
                            showToast(res.ok ? "Proposal approved and staged for Commit-Confirm" : "Approval failed", await res.text(), res.ok ? "success" : "error");
                            await actions.refreshStatus();
                            await actions.refreshDrafts();
                          },
                        ),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "btn btn-xs btn-danger-outline mutating-btn",
                            disabled: Boolean(p.approved_by || p.invalidated_reason),
                            onClick: () => {
                              const rejReasonIn = textInput("", "Optional rejection or cancellation reason");
                              openModal({
                                title: `Reject / Cancel Proposal ${p.proposal_id}`,
                                subtitle: `Draft "${p.draft_id}" will be unfrozen and editable again.`,
                                danger: true,
                                submitLabel: "Reject Proposal",
                                renderBody: (box) => {
                                  box.appendChild(fieldWrap("Reason", rejReasonIn));
                                },
                                onSubmit: async () => {
                                  const res = await apiFetch("/api/v1/drafts/reject", "POST", {
                                    proposal_id: p.proposal_id,
                                    reason: rejReasonIn.value.trim(),
                                  });
                                  if (!res.ok) {
                                    showModalError(`Failed to reject proposal: ${await res.text()}`);
                                    return false;
                                  }
                                  showToast(`Proposal "${p.proposal_id}" rejected`, `Draft "${p.draft_id}" is now unfrozen.`, "info");
                                  await actions.refreshDrafts();
                                },
                              });
                            },
                          },
                          "Reject / Cancel",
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
      syncMutatingControls(isUiReadOnly(), canEmergencyPromoteHa());
    };
    renderDraftsAndProposals();
    setWorkspaceLiveUpdater((topics) => {
      if (topics.has("drafts")) renderDraftsAndProposals();
    });

    // Server Multi-Drafts table
    root.appendChild(
      el(
        "section",
        { className: "card form-stack" },
        el(
          "div",
          { className: "card-head" },
          el("div", { className: "card-title" }, "Server Drafts (Multi-Draft Staging, up to 16 drafts)"),
          el(
            "div",
            { className: "row-actions" },
            bindAsyncButton(
              el("button", { type: "button", className: "btn btn-sm btn-secondary" }, svgIcon("refresh"), "Refresh"),
              async () => { await actions.refreshDrafts(); },
            ),
            el("button", { type: "button", className: "btn btn-sm btn-primary mutating-btn", onClick: () => actions.openSaveDraftModal() }, svgIcon("plus"), "Save Current Edits to Draft"),
          ),
        ),
        draftsTableSlot,
        diffOut,
      ),
    );

    // Four-Eyes Approvals Queue
    root.appendChild(
      el(
        "section",
        { className: "card" },
        el("div", { className: "card-head" }, el("div", { className: "card-title" }, "Async Four-Eyes Approval Queue (2-of-N, 24h TTL)"), proposalsCountBadge),
        proposalsTableSlot,
      ),
    );

    // Bidirectional Advanced JSON Editor / Import / Export
    const jsonArea = el("textarea", { className: "textarea textarea-mono", rows: 14, value: JSON.stringify(cfg, null, 2) });
    const fileIn = el("input", { type: "file", className: "hidden" });
    fileIn.accept = ".json,application/json";
    fileIn.addEventListener("change", async () => {
      const f = fileIn.files?.[0];
      if (!f) return;
      const text = await f.text();
      jsonArea.value = text;
      try {
        const parsed = JSON.parse(text) as Partial<typeof cfg>;
        replaceWorkingConfig(normalizeConfig(parsed));
        showToast(`Imported ${f.name}`, "Configuration loaded into visual editor", "success");
      } catch (err) {
        showToast("JSON parse error", String(err), "error");
      }
    });

    root.appendChild(
      el(
        "section",
        { className: "card form-stack" },
        el(
          "div",
          { className: "card-head" },
          el("div", { className: "card-title" }, "Advanced JSON Inspector & Config Import / Export"),
          el(
            "div",
            { className: "row-actions" },
            el("button", { type: "button", className: "btn btn-xs btn-secondary", onClick: () => fileIn.click() }, "Import .json"),
            el("button", { type: "button", className: "btn btn-xs btn-secondary", onClick: () => triggerDownload(`${cfg.node_local.node_id}-config.json`, JSON.stringify(cfg, null, 2), "application/json") }, svgIcon("download"), "Download .json"),
            el(
              "button",
              {
                type: "button",
                className: "btn btn-xs btn-primary mutating-btn",
                onClick: () => {
                  try {
                    const parsed = JSON.parse(jsonArea.value) as Partial<typeof cfg>;
                    replaceWorkingConfig(normalizeConfig(parsed), appState.loadedDraftId, appState.loadedDraftEtag);
                    showToast("JSON applied to visual editor", "", "success");
                  } catch (err) {
                    showToast("Invalid JSON", String(err), "error");
                  }
                },
              },
              "Apply JSON to Editor",
            ),
          ),
        ),
        fileIn,
        jsonArea,
      ),
    );
  } else if (activeTab === "rbac_auth") {
    // 1. Live Control Plane Users Table & Creation Form (FIXED AdminRole values!)
    const mtlsArea = el("div", { className: "toolbar" });
    const renderMtlsArea = (cert: IssuedMtlsCertPayload) => {
      clearEl(mtlsArea);
      const certPem = cert.cert_pem ?? (cert.cert_der_b64 ? wrapB64AsPem("CERTIFICATE", cert.cert_der_b64) : "");
      const keyPem = cert.private_key_pem ?? (cert.private_key_pkcs8_der_b64 ? wrapB64AsPem("PRIVATE KEY", cert.private_key_pkcs8_der_b64) : "");
      mtlsArea.appendChild(badge(`mTLS issued: ${cert.common_name} (x5t=${cert.x5t_s256.slice(0, 12)}…)`, "success"));
      if (certPem) {
        mtlsArea.appendChild(el("button", { type: "button", className: "btn btn-xs btn-primary", onClick: () => triggerDownload(`${cert.common_name}-client.crt`, certPem, "application/x-pem-file") }, svgIcon("download"), `${cert.common_name}-client.crt`));
      }
      if (keyPem) {
        mtlsArea.appendChild(el("button", { type: "button", className: "btn btn-xs btn-secondary", onClick: () => triggerDownload(`${cert.common_name}-client.key`, keyPem, "application/x-pem-file") }, svgIcon("download"), `${cert.common_name}-client.key`));
      }
    };

    const unameIn = textInput("", "username (a-z0-9_.-)");
    const roleSel = selectInput(OS_ADMIN_ROLES, "net_ops");
    const passIn = el("input", { type: "password", className: "input", placeholder: "Password (min. 12 chars)" });
    const certTtlIn = numberInput(365, 1, 825);
    const enSw = toggleSwitch("Enabled", true);
    const rotateTotpSw = toggleSwitch("Rotate TOTP authenticator secret (one-time reveal)", false);
    const mtlsSw = toggleSwitch("Issue client mTLS certificate immediately", false);
    const userOut = el("pre", { className: "code-block hidden" });

    const fourEyesBadgeSlot = el("span");
    const usersTableSlot = el("div");
    const declUsersSlot = el("div", { className: "form-stack" });
    const fidoStepUpSlot = el("div", { className: "form-stack" });
    const webauthnCredsSlot = el("div", { className: "form-stack" });
    const regPass = el("input", { type: "password", className: "input", placeholder: "Current password (for 1st key)" });
    const regTotp = textInput("", "TOTP (6 digits)");

    const openEditLiveAdminModal = (u: AdminUserSummary) => {
      const mRoleSel = selectInput(OS_ADMIN_ROLES, u.role);
      const mEnSw = toggleSwitch("Account enabled", u.enabled);
      const mPassIn = el("input", { type: "password", className: "input", placeholder: "Leave blank to keep existing password" });
      const mRotTotpSw = toggleSwitch("Rotate TOTP secret (generates new one-time Base32 secret)", false);
      const mIssueMtlsSw = toggleSwitch("Issue new client mTLS certificate", false);
      const mCertTtlIn = numberInput(365, 1, 825);

      openModal({
        title: `Edit Administrator "${u.username}"`,
        subtitle: "Updates live control-plane RBAC account in auth_store.json immediately.",
        wide: true,
        submitLabel: "Save Account",
        renderBody: (box) => {
          box.appendChild(
            el(
              "div",
              { className: "form-stack" },
              el("div", { className: "form-grid-2" }, fieldWrap("RBAC Role *", mRoleSel), fieldWrap("New Password (optional, >= 12 chars)", mPassIn)),
              el("div", { className: "form-grid-2" }, mEnSw.root, mRotTotpSw.root),
              el("div", { className: "form-grid-2" }, mIssueMtlsSw.root, fieldWrap("Client Cert TTL (days, 1..825)", mCertTtlIn)),
            ),
          );
        },
        onSubmit: async () => {
          const ttlDays = parseIntOr(mCertTtlIn.value, 365);
          if (ttlDays < 1 || ttlDays > 825) {
            showModalError("Client certificate TTL must be between 1 and 825 days.");
            return false;
          }
          const payload: Record<string, unknown> = {
            username: u.username,
            role: mRoleSel.value,
            enabled: mEnSw.input.checked,
            rotate_totp: mRotTotpSw.input.checked,
            issue_client_cert: mIssueMtlsSw.input.checked,
            cert_ttl_days: ttlDays,
          };
          if (mPassIn.value.length > 0) payload.password = mPassIn.value;
          const res = await apiFetch("/api/v1/auth/users", "POST", payload);
          const txt = await res.text();
          if (!res.ok) {
            showModalError(`Failed to update administrator: ${txt}`);
            return false;
          }
          try {
            const parsed = JSON.parse(txt) as {
              totp_secret_base32?: string | null;
              otpauth_uri?: string | null;
              client_cert?: IssuedMtlsCertPayload | null;
            };
            if (parsed.client_cert) renderMtlsArea(parsed.client_cert);
            if (parsed.totp_secret_base32 || parsed.client_cert) {
              osShowOneTimeCredentialsModal({
                username: u.username,
                totpSecret: parsed.totp_secret_base32,
                otpauthUri: parsed.otpauth_uri,
                cert: parsed.client_cert,
              });
            }
          } catch {
            // ignore non-JSON body
          }
          showToast(`Administrator "${u.username}" updated`, "", "success");
          await actions.refreshUsers();
        },
      });
    };

    const openIssueMtlsModal = (username: string) => {
      const ttlIn = numberInput(365, 1, 825);
      openModal({
        title: `Issue Client mTLS Certificate for "${username}"`,
        subtitle: "Signed by the local ManagementClientCa. Private key is shown once and never stored on the server.",
        submitLabel: "Issue mTLS Certificate",
        renderBody: (box) => {
          box.appendChild(fieldWrap("Certificate Validity TTL (days, 1..825) *", ttlIn));
        },
        onSubmit: async () => {
          const ttlDays = parseIntOr(ttlIn.value, 365);
          if (ttlDays < 1 || ttlDays > 825) {
            showModalError("Certificate TTL must be between 1 and 825 days.");
            return false;
          }
          const res = await apiFetch("/api/v1/auth/mtls/issue", "POST", { username, ttl_days: ttlDays });
          if (!res.ok) {
            showModalError(`mTLS issuance failed: ${await res.text()}`);
            return false;
          }
          const cert = (await res.json()) as IssuedMtlsCertPayload;
          renderMtlsArea(cert);
          osShowOneTimeCredentialsModal({ username, cert });
          showToast(`mTLS certificate issued for ${username} (${ttlDays}d)`, "", "success");
          await actions.refreshUsers();
        },
      });
    };

    const loadWebauthnCreds = async (): Promise<void> => {
      clearEl(webauthnCredsSlot);
      webauthnCredsSlot.appendChild(el("p", { className: "muted" }, "Loading registered FIDO2 / WebAuthn credentials…"));
      try {
        const res = await apiFetch("/api/v1/auth/webauthn/credentials", "GET");
        clearEl(webauthnCredsSlot);
        if (!res.ok) {
          webauthnCredsSlot.appendChild(el("p", { className: "muted" }, `Unable to load FIDO2 credentials: ${await res.text()}`));
          return;
        }
        const data = (await res.json()) as WebAuthnCredentialsPayload;
        const list: WebAuthnCredentialSummaryDto[] = data.all_credentials ?? data.self_credentials ?? [];
        if (list.length === 0) {
          webauthnCredsSlot.appendChild(el("p", { className: "muted" }, "No FIDO2 / WebAuthn hardware keys registered yet."));
          return;
        }
        webauthnCredsSlot.appendChild(
          el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", null, "User"), el("th", null, "Credential ID"), el("th", null, "Algorithm (COSE)"), el("th", null, "AAGUID"), el("th", null, "Sign Count"), el("th", null, "Actions"))),
              el(
                "tbody",
                null,
                ...list.map((cred) =>
                  el(
                    "tr",
                    null,
                    el("td", { className: "mono" }, el("strong", null, cred.username)),
                    el("td", { className: "mono cell-sub", title: cred.credential_id_b64 }, cred.credential_id_b64.length > 24 ? `${cred.credential_id_b64.slice(0, 24)}…` : cred.credential_id_b64),
                    el("td", null, badge(`${cred.algorithm} (${cred.cose_alg_id})`, cred.algorithm === "ml_dsa65" ? "purple" : "primary")),
                    el("td", { className: "mono cell-sub" }, cred.aaguid_hex || "—"),
                    el("td", { className: "mono" }, String(cred.sign_count)),
                    el(
                      "td",
                      null,
                      el(
                        "button",
                        {
                          type: "button",
                          className: "icon-btn icon-btn-danger mutating-btn",
                          title: "Revoke / delete FIDO2 key",
                          onClick: () =>
                            openConfirmModal(
                              `Delete FIDO2 key for "${cred.username}"?`,
                              `Hardware credential ${cred.credential_id_b64.slice(0, 20)}… (${cred.algorithm}) will be removed from auth_store.json.`,
                              "Delete FIDO2 Key",
                              async () => {
                                const delRes = await apiFetch("/api/v1/auth/webauthn/credentials/delete", "POST", {
                                  username: cred.username,
                                  credential_id_b64: cred.credential_id_b64,
                                });
                                if (!delRes.ok) {
                                  showToast("Failed to delete FIDO2 key", await delRes.text(), "error");
                                  return;
                                }
                                showToast(`FIDO2 key removed for "${cred.username}"`, "", "success");
                                await loadWebauthnCreds();
                                await actions.refreshUsers();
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
        );
        syncMutatingControls(isUiReadOnly(), canEmergencyPromoteHa());
      } catch (err) {
        clearEl(webauthnCredsSlot);
        webauthnCredsSlot.appendChild(el("p", { className: "muted" }, `Failed to load FIDO2 credentials: ${String(err)}`));
      }
    };

    const currentUserHasWebauthn = (): boolean =>
      Boolean(appState.users.find((u) => u.username === appState.username)?.has_webauthn);

    const renderFidoStepUpMode = () => {
      clearEl(fidoStepUpSlot);
      if (currentUserHasWebauthn()) {
        fidoStepUpSlot.appendChild(
          el(
            "div",
            { className: "alert-row alert-row-info" },
            "You already have a registered FIDO2 key. Adding another key requires touching your existing hardware key for Step-Up verification (password/TOTP is not accepted).",
          ),
        );
      } else {
        fidoStepUpSlot.appendChild(
          el("div", { className: "form-grid" }, fieldWrap("Current Password *", regPass), fieldWrap("TOTP Code (6 digits) *", regTotp)),
        );
      }
    };

    const renderDeclarativeUsersSlot = () => {
      clearEl(declUsersSlot);
      const declUsers = appState.workingConfig.cluster_shared.management_auth.users;
      const liveByName = new Map(appState.users.map((u) => [u.username, u]));
      const liveOnly = appState.users.filter((lu) => !declUsers.some((du) => du.id === lu.username));

      if (liveOnly.length > 0) {
        declUsersSlot.appendChild(
          el(
            "div",
            { className: "alert-row alert-row-warn" },
            el("span", null, `Live-only accounts missing from declarative management_auth.users: ${liveOnly.map((u) => u.username).join(", ")}`),
            el(
              "button",
              {
                type: "button",
                className: "btn btn-xs btn-secondary mutating-btn",
                onClick: () => {
                  mutateConfig((c) => {
                    for (const lu of liveOnly) {
                      if (!c.cluster_shared.management_auth.users.some((du) => du.id === lu.username)) {
                        c.cluster_shared.management_auth.users.push({
                          id: lu.username,
                          role: lu.role,
                          enabled: lu.enabled,
                          allowed_channels: ["web", "api"],
                          allowed_source_cidrs: [],
                          ssh_public_keys: [],
                        });
                      }
                    }
                  });
                  showToast(`Imported ${liveOnly.length} live administrator(s) into candidate management_auth.users`, "", "success");
                },
              },
              "Import Missing Live Admins to Candidate",
            ),
          ),
        );
      }

      if (declUsers.length === 0) {
        declUsersSlot.appendChild(
          el("p", { className: "muted" }, "No declarative access rules in management_auth.users yet."),
        );
      } else {
        declUsersSlot.appendChild(
          el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", null, "Admin ID"), el("th", null, "Role"), el("th", null, "Status"), el("th", null, "Channels / CIDRs"), el("th", null, "SSH Keys"), el("th", null, "Live Auth Sync"), el("th", null, "Actions"))),
              el(
                "tbody",
                null,
                ...declUsers.map((du, i) => {
                  const liveU = liveByName.get(du.id);
                  const syncBadge = !liveU
                    ? badge("Candidate Only", "warn")
                    : liveU.role === du.role && liveU.enabled === du.enabled
                      ? badge("Synced", "success")
                      : badge(`Role/Status Drift (live: ${liveU.role}${liveU.enabled ? "" : ", disabled"})`, "danger");
                  return el(
                    "tr",
                    { className: du.enabled ? undefined : "row-disabled" },
                    el("td", { className: "mono" }, el("strong", null, du.id)),
                    el("td", null, badge(du.role, du.role === "superadmin" ? "purple" : "primary")),
                    el("td", null, badge(du.enabled ? "Enabled" : "Disabled", du.enabled ? "success" : "danger")),
                    el("td", { className: "mono" }, `${du.allowed_channels.join(",") || "none"} · ${du.allowed_source_cidrs.join(", ") || "portal default"}`),
                    el("td", { className: "mono" }, du.ssh_public_keys.length > 0 ? `${du.ssh_public_keys.length} key(s)` : "—"),
                    el("td", null, syncBadge),
                    el(
                      "td",
                      null,
                      el(
                        "div",
                        { className: "row-actions" },
                        !liveU
                          ? el(
                              "button",
                              {
                                type: "button",
                                className: "btn btn-xs btn-secondary mutating-btn",
                                title: "Prefill live administrator provisioning form above",
                                onClick: () => {
                                  unameIn.value = du.id;
                                  roleSel.value = du.role;
                                  enSw.input.checked = du.enabled;
                                  unameIn.scrollIntoView({ behavior: "smooth", block: "center" });
                                  unameIn.focus();
                                  showToast(`Prefilled live account form for "${du.id}"`, "Enter a password and click Save Administrator to provision the live account.", "info");
                                },
                              },
                              "Prefill Live Account",
                            )
                          : null,
                        el("button", { type: "button", className: "icon-btn mutating-btn", title: "Edit declarative rule", onClick: () => osOpenDeclarativeUserModal(du, i) }, svgIcon("edit")),
                        el(
                          "button",
                          {
                            type: "button",
                            className: "icon-btn icon-btn-danger mutating-btn",
                            title: "Delete declarative rule",
                            onClick: () =>
                              openConfirmModal(
                                `Delete declarative access rule "${du.id}"?`,
                                `Declarative rule for "${du.id}" will be removed from candidate management_auth.users (live auth_store.json is unaffected).`,
                                "Delete Rule",
                                () => {
                                  mutateConfig((c) => { c.cluster_shared.management_auth.users.splice(i, 1); });
                                  showToast(`Declarative rule "${du.id}" deleted`, "", "info");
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
      syncMutatingControls(isUiReadOnly(), canEmergencyPromoteHa());
    };

    const renderUsersSlot = () => {
      clearEl(fourEyesBadgeSlot);
      fourEyesBadgeSlot.appendChild(
        badge(
          appState.fourEyesActive
            ? `Four-Eyes ACTIVE (approvers=${appState.fourEyesApprovers})`
            : `Four-Eyes inactive (approvers=${appState.fourEyesApprovers})`,
          appState.fourEyesActive ? "success" : "neutral",
        ),
      );
      clearEl(usersTableSlot);
      usersTableSlot.appendChild(
        el(
          "div",
          { className: "table-wrap" },
          el(
            "table",
            { className: "data-table" },
            el("thead", null, el("tr", null, el("th", null, "Username"), el("th", null, "RBAC Role"), el("th", null, "Status"), el("th", null, "FIDO2 Keys"), el("th", null, "mTLS"), el("th", null, "Actions"))),
            el(
              "tbody",
              null,
              ...appState.users.map((u) =>
                el(
                  "tr",
                  null,
                  el("td", { className: "mono" }, el("strong", null, u.username)),
                  el("td", null, badge(u.role, u.role === "superadmin" ? "purple" : "primary")),
                  el("td", null, badge(u.enabled ? "Active" : "Disabled", u.enabled ? "success" : "danger")),
                  el("td", null, u.has_webauthn ? badge(`Yes (${u.webauthn_count})`, "success") : badge("No", "neutral")),
                  el("td", null, u.has_client_cert ? badge("Issued", "success") : badge("None", "neutral")),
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
                          title: "Edit role, status, password, or rotate TOTP",
                          onClick: () => openEditLiveAdminModal(u),
                        },
                        svgIcon("edit"),
                      ),
                      el(
                        "button",
                        {
                          type: "button",
                          className: "btn btn-xs btn-secondary mutating-btn",
                          onClick: () => openIssueMtlsModal(u.username),
                        },
                        "Issue mTLS",
                      ),
                      el(
                        "button",
                        {
                          type: "button",
                          className: "icon-btn icon-btn-danger mutating-btn",
                          title: "Delete administrator",
                          disabled: u.username === appState.username,
                          onClick: () =>
                            openConfirmModal(`Delete administrator ${u.username}?`, "All active sessions for this user will be terminated immediately.", "Delete", async () => {
                              const res = await apiFetch(`/api/v1/auth/users/${encodeURIComponent(u.username)}`, "DELETE");
                              showToast(res.ok ? "User deleted" : "Error", await res.text(), res.ok ? "success" : "error");
                              await actions.refreshUsers();
                              void loadWebauthnCreds();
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
      renderFidoStepUpMode();
      renderDeclarativeUsersSlot();
      syncMutatingControls(isUiReadOnly(), canEmergencyPromoteHa());
    };
    renderUsersSlot();
    void loadWebauthnCreds();
    setWorkspaceLiveUpdater((topics) => {
      if (topics.has("users")) renderUsersSlot();
    });

    root.appendChild(
      el(
        "section",
        { className: "card form-stack" },
        el(
          "div",
          { className: "card-head" },
          el(
            "div",
            { className: "card-title" },
            svgIcon("key"),
            "Control Plane Administrators (7-Role RBAC + mTLS PKI)",
            fourEyesBadgeSlot,
          ),
          el(
            "div",
            { className: "row-actions" },
            bindAsyncButton(
              el("button", { type: "button", className: "btn btn-sm btn-secondary" }, svgIcon("download"), "Download Client CA PEM"),
              async () => {
                const res = await apiFetch("/api/v1/auth/mtls/ca.pem", "GET");
                if (!res.ok) {
                  showToast("Client CA PEM unavailable", await res.text(), "error");
                  return;
                }
                const payload = (await res.json()) as ClientCaPemPayload;
                triggerDownload("firewall-client-ca.pem", payload.ca_cert_pem, "application/x-pem-file");
                showToast("Client CA certificate downloaded", `SHA-256: ${payload.sha256_fingerprint_hex.slice(0, 24)}…`, "success");
              },
            ),
            bindAsyncButton(
              el("button", { type: "button", className: "btn btn-sm btn-secondary" }, svgIcon("refresh"), "Refresh"),
              async () => { await actions.refreshUsers(); },
            ),
          ),
        ),
        usersTableSlot,
        mtlsArea,
        el("hr", { className: "section-divider" }),
        el("h4", null, "Create / Update Administrator Account"),
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Username *", unameIn),
          fieldWrap("RBAC Role *", roleSel),
          fieldWrap("Password (>= 12 chars)", passIn),
          fieldWrap("Client Cert TTL (days, 1..825)", certTtlIn),
        ),
        el("div", { className: "form-grid-2" }, enSw.root, rotateTotpSw.root, mtlsSw.root),
        el(
          "div",
          null,
          bindAsyncButton(
            el("button", { type: "button", className: "btn btn-sm btn-primary mutating-btn" }, "Save Administrator"),
            async () => {
              const uname = unameIn.value.trim();
              if (!uname) {
                showToast("Enter an administrator username", "", "error");
                return;
              }
              const ttlDays = Math.max(1, Math.min(825, parseIntOr(certTtlIn.value, 365)));
              const payload: Record<string, unknown> = {
                username: uname,
                role: roleSel.value,
                enabled: enSw.input.checked,
                rotate_totp: rotateTotpSw.input.checked,
                issue_client_cert: mtlsSw.input.checked,
                cert_ttl_days: ttlDays,
              };
              if (passIn.value.length > 0) payload.password = passIn.value;
              const res = await apiFetch("/api/v1/auth/users", "POST", payload);
              const txt = await res.text();
              if (res.ok) {
                passIn.value = "";
                rotateTotpSw.input.checked = false;
                try {
                  const parsed = JSON.parse(txt) as {
                    totp_secret_base32?: string | null;
                    otpauth_uri?: string | null;
                    client_cert?: IssuedMtlsCertPayload | null;
                  };
                  if (parsed.client_cert) renderMtlsArea(parsed.client_cert);
                  if (parsed.totp_secret_base32 || parsed.client_cert) {
                    osShowOneTimeCredentialsModal({
                      username: uname,
                      totpSecret: parsed.totp_secret_base32,
                      otpauthUri: parsed.otpauth_uri,
                      cert: parsed.client_cert,
                    });
                  }
                } catch {
                  userOut.classList.remove("hidden");
                  userOut.textContent = txt;
                }
                showToast(`Administrator "${uname}" saved`, "", "success");
                await actions.refreshUsers();
              } else {
                userOut.classList.remove("hidden");
                userOut.textContent = txt;
                showToast("Failed to save user", txt, "error");
              }
            },
          ),
        ),
        userOut,
      ),
    );

    // 2. FIDO2 / WebAuthn & DBSC Enrollment
    root.appendChild(
      el(
        "section",
        { className: "card form-stack" },
        el(
          "div",
          { className: "card-head" },
          el("div", { className: "card-title" }, "FIDO2 / CTAP 2.3 Hardware Keys (ML-DSA-65) & W3C DBSC"),
          bindAsyncButton(
            el("button", { type: "button", className: "btn btn-xs btn-secondary" }, svgIcon("refresh"), "Refresh Keys"),
            async () => { await loadWebauthnCreds(); },
          ),
        ),
        fidoStepUpSlot,
        el(
          "div",
          { className: "row-actions" },
          bindAsyncButton(
            el("button", { type: "button", className: "btn btn-sm btn-primary" }, "Register FIDO2 Key"),
            async () => {
              try {
                const resTxt = await registerWebAuthnKey(appState.username, {
                  hasExistingKey: currentUserHasWebauthn(),
                  ctap23Mldsa65Enabled: Boolean(cfg.cluster_shared.management_auth.ctap23_mldsa65_enabled),
                  currentPassword: regPass.value,
                  totpCode: regTotp.value,
                });
                regPass.value = "";
                regTotp.value = "";
                showToast("FIDO2 key registered", resTxt, "success");
                await actions.refreshUsers();
                await loadWebauthnCreds();
              } catch (err) {
                showToast("FIDO2 registration failed", String(err), "error");
              }
            },
          ),
          bindAsyncButton(
            el("button", { type: "button", className: "btn btn-sm btn-secondary" }, "Bind Browser via W3C DBSC (ES256)"),
            async () => {
              try {
                const txt = await completeDbscRegistration();
                showToast("W3C DBSC binding completed", txt, "success");
                await actions.refreshStatus();
              } catch (err) {
                showToast("DBSC error", String(err), "error");
              }
            },
          ),
        ),
        el("div", { className: "sub-section-head" }, el("span", null, "Registered FIDO2 / WebAuthn Keys")),
        webauthnCredsSlot,
      ),
    );

    // 3. Declarative Management Auth (Web/SSH Portal & P2 Modes)
    const ma = cfg.cluster_shared.management_auth;
    const vrfIn = textInput(ma.listen_vrf, "in-band or vrf-mgmt");
    const webPortalEnSw = toggleSwitch("Enable Web Portal (web_portal.enabled)", ma.web_portal.enabled);
    const webPortIn = numberInput(ma.web_portal.port, 1, 65535);
    const profSel = selectInput(
      [
        { value: "standard_mfa_restricted_ip", label: "Standard MFA + Restricted IP (Password+TOTP / FIDO2)" },
        { value: "strict_mtls_fido2", label: "Strict mTLS + FIDO2 (requires client X.509 certificate!)" },
      ],
      ma.web_portal.auth_profile,
    );
    const forbiddenOpt = document.createElement("option");
    forbiddenOpt.value = "password_only_forbidden";
    forbiddenOpt.textContent = "Password Only — FORBIDDEN by PolicyIr (ErrSingleFactorForbidden)";
    forbiddenOpt.disabled = true;
    if (ma.web_portal.auth_profile === "password_only_forbidden") {
      forbiddenOpt.selected = true;
    }
    profSel.appendChild(forbiddenOpt);
    const webCidrsIn = textInput(ma.web_portal.allowed_cidrs.join(", "), "127.0.0.0/8, 10.0.0.0/8, 192.168.0.0/16");
    const originsIn = textInput(ma.web_portal.expected_origins.join(", "), "https://localhost:8443");
    const aaguidsIn = textInput(ma.web_portal.allowed_aaguids.join(", "), "optional: AAGUID UUID");
    const attRootsIn = el("textarea", {
      className: "textarea textarea-mono",
      rows: 3,
      value: ma.web_portal.trusted_attestation_roots.join("\n---\n"),
      placeholder: "Optional: PEM or Base64 DER of trusted FIDO MDS root CAs (separated by ---)",
    });
    const sshModeSel = selectInput(
      [
        { value: "disabled", label: "Disabled (sshd stopped)" },
        { value: "break_glass_only", label: "Break-Glass Only (sk-ed25519)" },
        { value: "cli_enabled", label: "CLI Enabled (_fwcli ForceCommand)" },
      ],
      ma.ssh.mode,
    );
    const sshPortIn = numberInput(ma.ssh.port, 1, 65535);
    const sshCidrsIn = textInput(ma.ssh.allowed_cidrs.join(", "));
    const sshClassicSw = toggleSwitch("Allow classic ssh-ed25519 pubkeys (instead of FIDO2 sk-ed25519 only)", ma.ssh.allow_classic_ed25519_pubkey);
    const sshPenaltiesSw = toggleSwitch("OpenSSH PerSourcePenalties (brute-force protection)", ma.ssh.per_source_penalties);
    const dbscSel = selectInput([{ value: "disabled", label: "Disabled" }, { value: "opportunistic", label: "Opportunistic" }, { value: "required", label: "Required" }], ma.dbsc_p2_mode);
    const dpopSel = selectInput([{ value: "disabled", label: "Disabled" }, { value: "opportunistic", label: "Opportunistic" }, { value: "required", label: "Required" }], ma.dpop_p2_mode);
    const dualSw = toggleSwitch("Dual-Bind on Web/SSH port change during Commit-Confirm", ma.dual_port_during_commit_confirm);
    const zeroPwdSw = toggleSwitch("Disable password after FIDO2 enrollment (zero_password_after_oobe)", ma.zero_password_after_oobe);
    const ctapSw = toggleSwitch("Post-quantum CTAP 2.3 ML-DSA-65 keys (-49)", ma.ctap23_mldsa65_enabled);

    const addDeclUserBtn = el(
      "button",
      {
        type: "button",
        className: "btn btn-xs btn-secondary mutating-btn",
        onClick: () => osOpenDeclarativeUserModal(null, null),
      },
      `+ Declarative User Rule (${ma.users.length})`,
    );

    root.appendChild(
      el(
        "section",
        { className: "card form-stack" },
        el("div", { className: "card-head" }, el("div", { className: "card-title" }, "Web / SSH Portal & P2 Auth Policy (management_auth)"), addDeclUserBtn),
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("Listen VRF (in-band / vrf-mgmt)", vrfIn),
          fieldWrap("Web Portal Port", webPortIn),
          fieldWrap("Web Auth Profile", profSel),
          fieldWrap("Web Allowed CIDRs", webCidrsIn, "Make sure to include your IP (ERR_SELF_LOCKOUT_CIDR guard)"),
          fieldWrap("Expected Origins (HTTPS)", originsIn),
          fieldWrap("FIDO2 AAGUID Allowlist", aaguidsIn),
          fieldWrap("OpenSSH Mode", sshModeSel),
          fieldWrap("SSH Port", sshPortIn),
          fieldWrap("SSH Allowed CIDRs", sshCidrsIn),
          fieldWrap("W3C DBSC Mode (P2)", dbscSel),
          fieldWrap("RFC 9449 DPoP Mode (P2)", dpopSel),
        ),
        fieldWrap("FIDO2 Trusted Attestation Root CA (PEM / Base64 DER)", attRootsIn, "Separate multiple root CAs with a line containing ---"),
        el("div", { className: "form-grid-2" }, webPortalEnSw.root, dualSw.root, zeroPwdSw.root, ctapSw.root, sshPenaltiesSw.root, sshClassicSw.root),
        el(
          "div",
          null,
          el(
            "button",
            {
              type: "button",
              className: "btn btn-sm btn-primary mutating-btn",
              onClick: () => {
                if (profSel.value === "password_only_forbidden") {
                  showToast("Single-factor Web Auth Profile is forbidden", "Select Standard MFA or Strict mTLS + FIDO2 before saving.", "error");
                  return;
                }
                mutateConfig((c) => {
                  const m = c.cluster_shared.management_auth;
                  m.listen_vrf = vrfIn.value.trim() || "in-band";
                  m.dual_port_during_commit_confirm = dualSw.input.checked;
                  m.zero_password_after_oobe = zeroPwdSw.input.checked;
                  m.ctap23_mldsa65_enabled = ctapSw.input.checked;
                  m.dbsc_p2_mode = dbscSel.value as P2EnforcementMode;
                  m.dpop_p2_mode = dpopSel.value as P2EnforcementMode;
                  m.web_portal.enabled = webPortalEnSw.input.checked;
                  m.web_portal.port = Number.parseInt(webPortIn.value, 10) || 8443;
                  m.web_portal.auth_profile = profSel.value as WebAuthProfile;
                  m.web_portal.allowed_cidrs = parseCsvList(webCidrsIn.value);
                  m.web_portal.expected_origins = parseCsvList(originsIn.value);
                  m.web_portal.allowed_aaguids = parseCsvList(aaguidsIn.value);
                  m.web_portal.trusted_attestation_roots = attRootsIn.value
                    .split(/\n---\n/)
                    .map((s) => s.trim())
                    .filter((s) => s.length > 0);
                  m.ssh.mode = sshModeSel.value as SshMode;
                  m.ssh.port = Number.parseInt(sshPortIn.value, 10) || 22;
                  m.ssh.allowed_cidrs = parseCsvList(sshCidrsIn.value);
                  m.ssh.allow_classic_ed25519_pubkey = sshClassicSw.input.checked;
                  m.ssh.per_source_penalties = sshPenaltiesSw.input.checked;
                });
                showToast("management_auth settings updated in candidate", "", "success");
              },
            },
            "Save Portal Policy",
          ),
        ),
        el("hr", { className: "section-divider" }),
        el(
          "div",
          { className: "sub-section-head" },
          el("span", null, `Declarative Access Rules (management_auth.users · ${ma.users.length})`),
          el("button", { type: "button", className: "btn btn-xs btn-secondary mutating-btn", onClick: () => osOpenDeclarativeUserModal(null, null) }, "+ Add Rule"),
        ),
        declUsersSlot,
      ),
    );
  } else if (activeTab === "backup") {
    const recIn = textInput(cfg.cluster_shared.backup.recipient_public_keys.join(", "), "age1pq1..., age1pq1...");
    const pqcOnlySw = toggleSwitch(
      "Allow only post-quantum age1pq1 recipient keys (ML-KEM-768 + X25519)",
      true,
      undefined,
      "Enforced by PolicyIr security invariant (pqc_recipients_only must remain true)",
      { disabled: true },
    );
    const expKeyIn = textInput(
      cfg.cluster_shared.backup.recipient_public_keys.join(", "),
      "age1pq1... (one or more comma-separated PQC recipient public keys)",
    );
    const expOut = el("pre", { className: "code-block hidden" });

    root.appendChild(
      el(
        "section",
        { className: "card form-stack" },
        el("div", { className: "card-title" }, "Post-Quantum DR Backup (Signed Restore Bundle + age1pq1)"),
        pqcOnlySw.root,
        fieldWrap("Policy Auto-Backup Recipients (comma-separated age1pq1)", recIn),
        el(
          "div",
          null,
          el(
            "button",
            {
              type: "button",
              className: "btn btn-sm btn-secondary mutating-btn",
              onClick: () => {
                const keys = parseCsvList(recIn.value);
                const invalid = keys.find((k) => !k.startsWith("age1pq1"));
                if (invalid) {
                  showToast("Invalid PQC recipient key", `Key "${invalid.slice(0, 24)}…" must start with age1pq1`, "error");
                  return;
                }
                mutateConfig((c) => {
                  c.cluster_shared.backup.pqc_recipients_only = true;
                  c.cluster_shared.backup.recipient_public_keys = keys;
                }, { renderWorkspace: false });
                if (keys.length > 0 && !expKeyIn.value.trim()) {
                  expKeyIn.value = keys.join(", ");
                }
                showToast("DR backup recipients saved to candidate (unapplied)", "", "success");
              },
            },
            "Save Recipients",
          ),
        ),
        el("hr", { className: "section-divider" }),
        el("h4", null, "Immediate Encrypted DR Archive Export"),
        el(
          "div",
          { className: "toolbar" },
          el("div", { className: "toolbar-grow" }, expKeyIn),
          bindAsyncButton(
            el("button", { type: "button", className: "btn btn-sm btn-primary" }, svgIcon("download"), "Export PQC DR Backup"),
            async () => {
              const recipients = parseCsvList(expKeyIn.value);
              if (recipients.length === 0) {
                showToast("Enter at least one age1pq1... public key", "", "error");
                return;
              }
              const invalid = recipients.find((k) => !k.startsWith("age1pq1"));
              if (invalid) {
                showToast("All recipients must be post-quantum age1pq1... keys", `Invalid key: ${invalid.slice(0, 28)}…`, "error");
                return;
              }
              const res = await apiFetch("/api/v1/backup/export", "POST", { recipients_age1pq: recipients });
              const txt = await res.text();
              expOut.classList.remove("hidden");
              expOut.textContent = txt;
              if (res.ok) {
                triggerDownload(`${cfg.node_local.node_id}-dr-backup.json`, txt, "application/json");
                showToast(`PQC DR backup exported (${recipients.length} recipient${recipients.length > 1 ? "s" : ""})`, "", "success");
              } else {
                showToast("DR backup export failed", txt, "error");
              }
            },
          ),
        ),
        expOut,
      ),
    );

    // DR Backup Verify & Restore Wizard (Ed25519 + ML-DSA-65 + RMA NIC Remap + FIDO2 Step-Up)
    let loadedInnerBundleJson: string | null = null;
    let loadedAgeCiphertextB64: string | null = null;
    let currentVerifyReport: DrBackupVerifyReportPayload | null = null;
    const renameMap: Record<string, string> = {};
    const macOverrideMap: Record<string, string> = {};

    const loadedFileStatus = el("span", { className: "cell-sub" }, "No DR backup file loaded yet (.json export or binary .age)");
    const drFileIn = el("input", {
      type: "file",
      className: "input",
      accept: ".json,.age,application/json,application/octet-stream",
    });
    const pqIdentityIn = el("input", {
      type: "password",
      className: "input mono",
      autocomplete: "off",
      placeholder: "AGE-SECRET-KEY-PQ-1... (required for encrypted .age / exported JSON backups)",
    });
    const rmaAllowSw = toggleSwitch(
      "Allow RMA hardware node remap (different node_id or physical NIC names)",
      false,
    );
    const overrideNodeIn = textInput("", "Optional new node_id for RMA replacement");
    const trustedPubIn = el("textarea", {
      className: "input mono",
      rows: 2,
      placeholder: "Optional Trusted Device Public Key JSON (for verifying backups signed by another RMA device)",
    });
    const restoreTtlSel = selectInput(
      [
        { value: "120", label: "120 seconds" },
        { value: "180", label: "180 seconds (recommended)" },
        { value: "300", label: "300 seconds" },
      ],
      "180",
    );
    const verifyHost = el("div", { className: "form-stack" });

    drFileIn.addEventListener("change", () => {
      const file = drFileIn.files?.[0];
      if (!file) {
        loadedInnerBundleJson = null;
        loadedAgeCiphertextB64 = null;
        loadedFileStatus.textContent = "No DR backup file loaded yet (.json export or binary .age)";
        return;
      }
      void file.arrayBuffer().then((buf) => {
        const bytes = new Uint8Array(buf);
        const textPreview = new TextDecoder("utf-8", { fatal: false }).decode(bytes).trim();
        loadedInnerBundleJson = null;
        loadedAgeCiphertextB64 = null;
        if (textPreview.startsWith("{")) {
          try {
            const parsed = JSON.parse(textPreview) as { age_pq_ciphertext_b64?: unknown };
            if (typeof parsed.age_pq_ciphertext_b64 === "string" && parsed.age_pq_ciphertext_b64.trim().length > 0) {
              loadedAgeCiphertextB64 = parsed.age_pq_ciphertext_b64.trim();
              loadedFileStatus.textContent = `Loaded exported PQC DR backup "${file.name}" (${osFormatByteCount(file.size)}) — encrypted age1pq1 ciphertext detected`;
            } else {
              loadedInnerBundleJson = textPreview;
              loadedFileStatus.textContent = `Loaded inner signed bundle JSON "${file.name}" (${osFormatByteCount(file.size)})`;
            }
          } catch {
            loadedInnerBundleJson = textPreview;
            loadedFileStatus.textContent = `Loaded JSON bundle "${file.name}" (${osFormatByteCount(file.size)})`;
          }
        } else {
          loadedAgeCiphertextB64 = osBytesToBase64(bytes);
          loadedFileStatus.textContent = `Loaded binary .age archive "${file.name}" (${osFormatByteCount(file.size)})`;
        }
        currentVerifyReport = null;
        clearEl(verifyHost);
      });
    });

    const buildNicRemapSpec = (): DrNicRemapSpecDto | null => {
      const rename_interfaces: Record<string, string> = {};
      const pci_or_mac_overrides: Record<string, string | null> = {};
      for (const [oldName, newName] of Object.entries(renameMap)) {
        const clean = newName.trim();
        if (clean && clean !== oldName) {
          rename_interfaces[oldName] = clean;
        }
      }
      for (const [ifaceName, macVal] of Object.entries(macOverrideMap)) {
        const clean = macVal.trim();
        if (clean) {
          pci_or_mac_overrides[ifaceName] = clean;
        }
      }
      const override_node_id = overrideNodeIn.value.trim() || null;
      if (
        Object.keys(rename_interfaces).length === 0 &&
        Object.keys(pci_or_mac_overrides).length === 0 &&
        !override_node_id
      ) {
        return null;
      }
      return { rename_interfaces, pci_or_mac_overrides, override_node_id };
    };

    const buildDrRequestPayload = (): Record<string, unknown> | null => {
      if (!loadedInnerBundleJson && !loadedAgeCiphertextB64) {
        showToast("Select a DR backup file first (.json or .age)", "", "error");
        return null;
      }
      const payload: Record<string, unknown> = {
        allow_rma_node_remap: rmaAllowSw.input.checked,
      };
      if (loadedInnerBundleJson) payload.inner_bundle_json = loadedInnerBundleJson;
      if (loadedAgeCiphertextB64) payload.age_ciphertext_b64 = loadedAgeCiphertextB64;
      if (pqIdentityIn.value.trim()) payload.pq_identity_secret = pqIdentityIn.value.trim();
      if (trustedPubIn.value.trim()) {
        try {
          payload.trusted_device_pubkey = JSON.parse(trustedPubIn.value.trim());
        } catch {
          showToast("Invalid Trusted Device Public Key JSON", "", "error");
          return null;
        }
      }
      const remap = buildNicRemapSpec();
      if (remap) payload.nic_remap = remap;
      return payload;
    };

    const renderVerifyReport = (rep: DrBackupVerifyReportPayload) => {
      clearEl(verifyHost);
      const hostIfaces = appState.hostInterfaces;
      const diff = rep.diff_report;
      verifyHost.appendChild(
        el(
          "div",
          { className: rep.requires_nic_remap ? "alert-row alert-row-warn" : "alert-row alert-row-ok" },
          el(
            "strong",
            null,
            rep.requires_nic_remap
              ? "Signature Verified — RMA NIC Remap Required (backup interfaces missing on this host)"
              : "Hybrid Ed25519 + ML-DSA-65 Signature Verified & Ready to Restore",
          ),
          badge(`Epoch #${rep.header.security_epoch} · Gen #${rep.header.backup_generation}`, "mono"),
        ),
      );
      verifyHost.appendChild(
        el(
          "div",
          { className: "diff-grid" },
          el("div", { className: "diff-box" }, el("div", { className: "kpi-label" }, "Cluster / Node"), el("div", { className: "mono" }, `${rep.header.cluster_id} / ${rep.header.node_id}`)),
          el("div", { className: "diff-box" }, el("div", { className: "kpi-label" }, "Created (UTC)"), el("div", { className: "mono" }, rep.header.created_at_utc)),
          el("div", { className: "diff-box" }, el("div", { className: "kpi-label" }, "Bundle SHA-256"), el("div", { className: "mono cell-sub" }, `${rep.bundle_sha256_hex.slice(0, 24)}…`)),
          el("div", { className: "diff-box" }, el("div", { className: "kpi-label" }, "Encrypted Secrets / Canary"), el("div", { className: "mono" }, `${rep.has_encrypted_secrets ? "Present" : "Sanitized"} · Canary ${diff.canary_ok ? "OK" : "FAIL"}`)),
        ),
      );
      verifyHost.appendChild(
        el(
          "div",
          { className: "diff-grid" },
          el("div", { className: "diff-box" }, el("div", { className: "kpi-label" }, "Added Rules"), el("div", { className: "mono" }, diff.added_rules.join(", ") || "—")),
          el("div", { className: "diff-box" }, el("div", { className: "kpi-label" }, "Modified Rules"), el("div", { className: "mono" }, diff.modified_rules.join(", ") || "—")),
          el("div", { className: "diff-box" }, el("div", { className: "kpi-label" }, "Removed Rules"), el("div", { className: "mono" }, diff.removed_rules.join(", ") || "—")),
          el("div", { className: "diff-box" }, el("div", { className: "kpi-label" }, "Changed Interfaces"), el("div", { className: "mono" }, diff.changed_interfaces.join(", ") || "—")),
        ),
      );

      if (rep.backup_interfaces.length > 0) {
        const hostOpts = [
          { value: "", label: "— keep original name —" },
          ...hostIfaces.map((h) => ({
            value: h.name,
            label: `${h.name} (${h.mac || "no mac"}${h.pci_address ? ` · ${h.pci_address}` : ""})`,
          })),
        ];
        verifyHost.appendChild(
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
                  el("th", null, "Backup NIC"),
                  el("th", null, "Kind / Zone"),
                  el("th", null, "Addresses"),
                  el("th", null, "Target Host NIC (RMA Remap)"),
                  el("th", null, "PCI / MAC Override"),
                ),
              ),
              el(
                "tbody",
                null,
                ...rep.backup_interfaces.map((bi) => {
                  const targetSel = selectInput(hostOpts, renameMap[bi.name] ?? "");
                  const macIn = textInput(macOverrideMap[bi.name] ?? "", bi.pci_or_mac_match ?? "keep existing");
                  targetSel.addEventListener("change", () => {
                    renameMap[bi.name] = targetSel.value;
                    const chosen = hostIfaces.find((h) => h.name === targetSel.value);
                    if (chosen && (chosen.pci_address || chosen.mac) && !macIn.value.trim()) {
                      const autoMatch = chosen.pci_address || chosen.mac;
                      macIn.value = autoMatch;
                      macOverrideMap[targetSel.value] = autoMatch;
                    }
                  });
                  macIn.addEventListener("input", () => {
                    const key = renameMap[bi.name]?.trim() || bi.name;
                    macOverrideMap[key] = macIn.value.trim();
                  });
                  return el(
                    "tr",
                    null,
                    el("td", { className: "mono" }, el("strong", null, bi.name)),
                    el("td", null, badge(bi.kind, "neutral"), bi.zone ? badge(bi.zone, "primary") : null),
                    el("td", { className: "mono cell-sub" }, bi.addresses.join(", ") || "—"),
                    el("td", null, targetSel),
                    el("td", null, macIn),
                  );
                }),
              ),
            ),
          ),
        );
      }

      verifyHost.appendChild(
        el(
          "div",
          { className: "toolbar" },
          fieldWrap("Restore Commit-Confirm Window", restoreTtlSel),
          bindAsyncButton(
            el("button", { type: "button", className: "btn btn-sm btn-secondary" }, "Re-Verify with NIC Remap"),
            () => runVerifyBackup(),
          ),
          bindAsyncButton(
            el("button", { type: "button", className: "btn btn-sm btn-danger mutating-btn" }, svgIcon("lock"), "FIDO2 Step-Up & Stage DR Restore"),
            async () => {
              if (!currentVerifyReport) return;
              const basePayload = buildDrRequestPayload();
              if (!basePayload) return;
              try {
                const digest = await sha256Hex(`dr-restore:${currentVerifyReport.bundle_sha256_hex}`);
                const assertion = await performWebAuthnAssertion(appState.username, digest);
                const res = await apiFetch("/api/v1/backup/restore", "POST", {
                  ...basePayload,
                  confirm_ttl_secs: Number.parseInt(restoreTtlSel.value, 10) || 180,
                  step_up_assertion: assertion,
                });
                const txt = await res.text();
                if (!res.ok) {
                  showToast("DR backup restore rejected", txt, "error");
                  return;
                }
                pqIdentityIn.value = "";
                showToast(
                  "DR Backup Restore Staged (Commit-Confirm)",
                  'Click "Confirm Commit" in the top banner to lock in the restored policy.',
                  "success",
                );
                await actions.refreshStatus();
              } catch (err) {
                showToast("FIDO2 Step-Up error", String(err), "error");
              }
            },
          ),
        ),
      );
      syncMutatingControls(isUiReadOnly(), canEmergencyPromoteHa());
    };

    const runVerifyBackup = async () => {
      const payload = buildDrRequestPayload();
      if (!payload) return;
      const res = await apiFetch("/api/v1/backup/verify", "POST", payload);
      const txt = await res.text();
      if (!res.ok) {
        currentVerifyReport = null;
        clearEl(verifyHost);
        verifyHost.appendChild(el("div", { className: "alert-row alert-row-danger" }, `DR verification failed: ${txt}`));
        showToast("DR verification failed", txt, "error");
        return;
      }
      const rep = JSON.parse(txt) as DrBackupVerifyReportPayload;
      currentVerifyReport = rep;
      renderVerifyReport(rep);
      showToast("DR backup cryptographically verified", `Bundle SHA-256: ${rep.bundle_sha256_hex.slice(0, 16)}…`, "success");
    };

    root.appendChild(
      el(
        "section",
        { className: "card form-stack" },
        el(
          "div",
          { className: "card-head" },
          el("div", { className: "card-title" }, "DR Backup Verify & Restore Wizard (Ed25519 + ML-DSA-65 + RMA NIC Remap)"),
          el(
            "button",
            { type: "button", className: "btn btn-xs btn-secondary", onClick: () => void actions.refreshHostInterfaces() },
            svgIcon("refresh"),
            "Refresh Host NICs",
          ),
        ),
        el(
          "p",
          { className: "cell-sub" },
          "Upload a PQC encrypted DR backup (.json export or raw .age) or inner signed bundle, verify signatures and anti-rollback epoch, remap RMA interfaces, and stage restore with FIDO2 Step-Up.",
        ),
        el(
          "div",
          { className: "form-grid" },
          fieldWrap("DR Backup Archive (.json or .age) *", drFileIn),
          fieldWrap("PQ Age Identity Key (not stored in browser)", pqIdentityIn),
          fieldWrap("Override Node ID (RMA, opt.)", overrideNodeIn),
        ),
        loadedFileStatus,
        rmaAllowSw.root,
        fieldWrap("Trusted Device Public Key JSON (cross-device RMA, opt.)", trustedPubIn),
        el(
          "div",
          { className: "row-actions" },
          bindAsyncButton(
            el("button", { type: "button", className: "btn btn-sm btn-primary" }, svgIcon("check"), "Verify Signature & Preview Diff"),
            () => runVerifyBackup(),
          ),
        ),
        verifyHost,
      ),
    );
  }
}
