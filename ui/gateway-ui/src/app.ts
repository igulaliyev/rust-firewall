import {
  apiFetch,
  closeEventStream,
  completeDbscRegistration,
  connectEventStream,
  getCsrfToken,
  getP2Modes,
  performWebAuthnAssertion,
  setSessionState,
} from "./crypto_api.js";
import {
  badge,
  bindAsyncButton,
  byId,
  clearEl,
  closeDrawer,
  closeModal,
  el,
  fieldWrap,
  numberInput,
  openModal,
  selectInput,
  setModalSubmitDisabled,
  showModalError,
  showToast,
  svgIcon,
  syncMutatingControls,
  textInput,
} from "./dom.js";
import { cloneConfig, createStarterBranchConfig, normalizeConfig } from "./presets.js";
import {
  appState,
  applyTheme,
  buildDecisionsFilterAst,
  canEmergencyPromoteHa,
  flushStateNow,
  getChangedSections,
  invokeWorkspaceLiveUpdater,
  isCandidateDirty,
  isStandbyReadOnly,
  isUiReadOnly,
  notifyState,
  resetWorkingConfigToServer,
  setWorkspaceLiveUpdater,
  subscribeState,
} from "./state.js";
import type { StateTopic } from "./state.js";
import type {
  ActivePolicyPayload,
  AdminUserSummary,
  AuditTrailPayload,
  BootSlotsStatusPayload,
  ConntrackQueryPayload,
  DecisionsQueryPayload,
  DraftSummaryDto,
  FourEyesProposalDto,
  HostInterfaceDto,
  InterfacesTelemetryPayload,
  LiveTelemetryPayload,
  NavSectionId,
  NeighborEntryDto,
  NftraceStatusPayload,
  P2EnforcementMode,
  PcapBannerPayload,
  RevisionRingSummaryPayload,
  RuleCountersResponseDto,
  RuntimeStatusPayload,
  SecretMetadataDto,
  SecurityDecisionEventDto,
  SelfCheckReportPayload,
  StatusPayload,
  ValidationReportPayload,
  VpnRuntimePayload,
} from "./types.js";
import { renderDashboardView } from "./views/dashboard.js";
import { renderNetworkView, renderObjectsView } from "./views/network_objects.js";
import { renderDiagView, renderMonitorView, renderSystemView } from "./views/ops_system.js";
import { renderPolicyView, renderRoutingView } from "./views/policy_routing.js";
import { renderSecurityView, renderVpnHaView } from "./views/security_vpn.js";
import type { IconName } from "./dom.js";

let monitorPollTimer: number | null = null;
let countdownTimer: number | null = null;

interface NavGroupSpec {
  title: string;
  items: Array<{ id: NavSectionId; label: string; icon: IconName; count?: () => number | null }>;
}

const NAV_GROUPS: NavGroupSpec[] = [
  {
    title: "Monitoring",
    items: [
      { id: "dashboard", label: "Overview & Health", icon: "shield" },
      { id: "monitor", label: "Live Monitor & Audit", icon: "activity" },
    ],
  },
  {
    title: "Network & Policy",
    items: [
      { id: "network", label: "Network & Interfaces", icon: "network", count: () => appState.workingConfig.node_local.interfaces.length },
      { id: "objects", label: "Objects & Groups", icon: "box", count: () => appState.workingConfig.cluster_shared.objects.addresses.length + appState.workingConfig.cluster_shared.objects.services.length + appState.workingConfig.cluster_shared.groups.length },
      { id: "policy", label: "Firewall Policy & NAT", icon: "filter", count: () => appState.workingConfig.cluster_shared.rules.length },
      { id: "routing", label: "Routing & QoS", icon: "route", count: () => appState.workingConfig.cluster_shared.routing.gateways.length + appState.workingConfig.cluster_shared.qos.interfaces.length },
    ],
  },
  {
    title: "Protection & Services",
    items: [
      { id: "security", label: "IPS, TI, DNS & eBPF", icon: "lock", count: () => appState.workingConfig.cluster_shared.ips.profiles.length + appState.workingConfig.cluster_shared.ti_and_dns.feeds.length },
      { id: "vpn_ha", label: "VPN & HA Cluster", icon: "vpn", count: () => appState.workingConfig.cluster_shared.ipsec.tunnels.length + appState.workingConfig.node_local.interfaces.filter((i) => i.kind === "wireguard").length },
    ],
  },
  {
    title: "Administration",
    items: [
      { id: "diag", label: "Diagnostics & Simulator", icon: "terminal" },
      { id: "system", label: "System, Drafts & RBAC", icon: "settings", count: () => appState.drafts.length || null },
    ],
  },
];

const PRODUCT_CREATED_YEAR = 2026;

function syncFooterYears(): void {
  const currentYear = Math.max(PRODUCT_CREATED_YEAR, new Date().getFullYear());
  const label =
    currentYear > PRODUCT_CREATED_YEAR
      ? `${PRODUCT_CREATED_YEAR}\u2013${currentYear}`
      : String(PRODUCT_CREATED_YEAR);
  for (const node of document.querySelectorAll<HTMLElement>(".js-copyright-years")) {
    node.textContent = label;
  }
}

function syncThemeButtons(): void {
  const isDark = appState.theme === "dark";
  const topBtn = byId("btn-theme-toggle");
  if (topBtn) {
    clearEl(topBtn);
    topBtn.appendChild(svgIcon(isDark ? "sun" : "moon"));
    topBtn.appendChild(el("span", null, isDark ? "Light" : "Dark"));
  }
  const authBtn = byId("btn-auth-theme");
  if (authBtn) {
    clearEl(authBtn);
    authBtn.appendChild(svgIcon(isDark ? "sun" : "moon"));
    authBtn.appendChild(el("span", null, isDark ? "Light theme" : "Dark theme"));
  }
}

function toggleUiTheme(): void {
  applyTheme(appState.theme === "dark" ? "light" : "dark");
  syncThemeButtons();
}

const APP_VALID_SECTIONS = new Set<NavSectionId>([
  "dashboard",
  "network",
  "objects",
  "policy",
  "routing",
  "security",
  "vpn_ha",
  "monitor",
  "diag",
  "system",
]);

function appParseHash(): { section: NavSectionId; subTab?: string } | null {
  const raw = window.location.hash.replace(/^#\/?/, "").trim();
  if (!raw) return null;
  const parts = raw.split("/").filter(Boolean);
  const sec = parts[0] as NavSectionId;
  if (!APP_VALID_SECTIONS.has(sec)) return null;
  const rawSub = parts[1] || undefined;
  const subTab = rawSub === "looking-glass" ? "looking_glass" : rawSub;
  return { section: sec, subTab };
}

function appSyncHash(): void {
  if (!appState.authenticated) return;
  const sub = appState.subTabs[appState.activeNav];
  const target = sub ? `#/${appState.activeNav}/${sub}` : `#/${appState.activeNav}`;
  if (window.location.hash !== target) {
    window.history.replaceState(null, "", target);
  }
}

function navigate(section: NavSectionId, subTab?: string, syncUrl = true): void {
  appState.activeNav = section;
  if (subTab) appState.subTabs[section] = subTab;
  if (syncUrl) appSyncHash();
  notifyState("workspace");
  flushStateNow();
  if (section === "dashboard") {
    void refreshHostInterfaces();
    void refreshInterfaceTelemetry();
    void refreshMetrics();
  } else if (section === "network") {
    void refreshHostInterfaces();
    void refreshRuntimeStatus();
    if (appState.subTabs.network === "neighbors") void refreshNeighbors();
  } else if (section === "policy") {
    void refreshRuleCounters();
  } else if (section === "monitor") {
    void refreshMetrics();
    void refreshInterfaceTelemetry();
    if (appState.subTabs.monitor === "audit") void refreshAudit();
    if (appState.subTabs.monitor === "decisions" && !appState.decisionsPaused) {
      void refreshDecisions(buildDecisionsFilterAst(appState.decisionsFilter));
    }
    if (appState.subTabs.monitor === "conntrack" && !appState.conntrackPaused) {
      void refreshConntrack();
    }
  } else if (section === "diag") {
    if (appState.subTabs.diag === "probes_selfcheck") void refreshSelfCheck();
    if (appState.subTabs.diag === "pwru_bundle") void refreshNftrace();
  } else if (section === "system") {
    void refreshDrafts();
    void refreshUsers();
    void refreshRevisions();
    if (appState.subTabs.system === "node") void refreshBootSlots();
    if (appState.subTabs.system === "backup") void refreshHostInterfaces();
  } else if (section === "routing" || section === "security") {
    void refreshRuntimeStatus();
    if (section === "routing" && appState.subTabs.routing === "pbr") {
      void refreshRuleCounters();
    }
  } else if (section === "vpn_ha") {
    void refreshRuntimeStatus();
    void refreshVpnRuntime();
    void refreshSecrets();
  }
}

// ==================== SERVER SYNC FUNCTIONS ====================

async function refreshActivePolicy(overwriteWorking = false): Promise<void> {
  const res = await apiFetch("/api/v1/policy/active", "GET");
  if (res.status === 404) {
    if (!appState.apiLegacyNoticeShown) {
      appState.apiLegacyNoticeShown = true;
      showToast(
        "firewall-api update available",
        "Restart the firewall-api daemon to enable reading the active policy, Dry-Run validation, and audit trail.",
        "warn",
      );
    }
    return;
  }
  if (!res.ok) return;
  const data = (await res.json()) as ActivePolicyPayload;
  appState.activePolicy = data;
  appState.role = data.session_role;
  appState.sessionHasMtls = data.session_has_mtls;
  const normalizedServer = data.active_config ? normalizeConfig(data.active_config) : null;
  const hadChanges = isCandidateDirty();
  const prevWorkingJson = JSON.stringify(appState.workingConfig);
  appState.serverBaseConfig = normalizedServer;

  let workingReplaced = false;
  if (overwriteWorking || !hadChanges) {
    const nextCfg = normalizedServer ? cloneConfig(normalizedServer) : createStarterBranchConfig();
    if (JSON.stringify(nextCfg) !== prevWorkingJson || overwriteWorking) {
      appState.workingConfig = nextCfg;
      appState.loadedDraftId = null;
      appState.loadedDraftEtag = null;
      workingReplaced = true;
    }
  }
  notifyState(workingReplaced ? "workspace" : "status");
}

async function refreshRuntimeStatus(): Promise<void> {
  const res = await apiFetch("/api/v1/runtime/status", "GET");
  if (!res.ok) return;
  appState.runtime = (await res.json()) as RuntimeStatusPayload;
  notifyState("runtime");
}

async function refreshPcapBanner(): Promise<void> {
  const res = await apiFetch("/api/v1/diag/pcap/banner", "GET");
  if (!res.ok) return;
  appState.pcapBanner = (await res.json()) as PcapBannerPayload;
  notifyState("pcap");
}

async function refreshMetrics(): Promise<void> {
  const [mRes, lRes] = await Promise.all([
    apiFetch("/api/v1/metrics", "GET"),
    apiFetch("/api/v1/telemetry/live", "GET"),
  ]);
  if (mRes.ok) appState.metricsText = await mRes.text();
  if (lRes.ok) appState.liveTelemetry = (await lRes.json()) as LiveTelemetryPayload;
  notifyState("telemetry");
}

async function refreshDrafts(): Promise<void> {
  const res = await apiFetch("/api/v1/drafts", "GET");
  if (!res.ok) return;
  const data = (await res.json()) as { drafts?: DraftSummaryDto[]; proposals?: FourEyesProposalDto[] };
  appState.drafts = data.drafts ?? [];
  appState.proposals = data.proposals ?? [];
  notifyState("drafts");
}

async function refreshUsers(): Promise<void> {
  const res = await apiFetch("/api/v1/auth/users", "GET");
  if (!res.ok) return;
  const data = (await res.json()) as {
    users: AdminUserSummary[];
    authenticatable_approvers: number;
    four_eyes_active: boolean;
  };
  appState.users = data.users ?? [];
  appState.fourEyesApprovers = data.authenticatable_approvers ?? 1;
  appState.fourEyesActive = Boolean(data.four_eyes_active);
  notifyState("users");
}

async function refreshAudit(): Promise<void> {
  const res = await apiFetch("/api/v1/audit", "GET");
  if (!res.ok) return;
  appState.auditTrail = (await res.json()) as AuditTrailPayload;
  notifyState("audit");
}

async function refreshRevisions(): Promise<void> {
  const res = await apiFetch("/api/v1/revisions", "GET");
  if (!res.ok) return;
  appState.revisions = (await res.json()) as RevisionRingSummaryPayload;
  notifyState("revisions");
}

async function refreshHostInterfaces(): Promise<void> {
  const res = await apiFetch("/api/v1/network/host-interfaces", "GET");
  if (!res.ok) return;
  const data = (await res.json()) as { interfaces?: HostInterfaceDto[] };
  appState.hostInterfaces = data.interfaces ?? [];
  notifyState("host_ifaces");
}

async function refreshInterfaceTelemetry(): Promise<void> {
  const res = await apiFetch("/api/v1/telemetry/interfaces", "GET");
  if (!res.ok) return;
  appState.interfaceTelemetry = (await res.json()) as InterfacesTelemetryPayload;
  notifyState("iface_telemetry");
}

async function refreshSelfCheck(): Promise<void> {
  const res = await apiFetch("/api/v1/diag/self-check", "GET");
  if (!res.ok) return;
  appState.selfCheck = (await res.json()) as SelfCheckReportPayload;
  notifyState("selfcheck");
}

async function refreshDecisions(filter?: unknown): Promise<void> {
  const res = await apiFetch("/api/v1/logs/decisions", "POST", {
    filter: filter !== undefined ? filter : buildDecisionsFilterAst(appState.decisionsFilter),
    verdict: appState.decisionsFilter.verdict?.trim() || null,
    rule_id: appState.decisionsFilter.ruleId?.trim() || null,
    limit: 150,
  });
  if (!res.ok) return;
  const data = (await res.json()) as DecisionsQueryPayload;
  appState.decisions = data.events ?? [];
  appState.decisionsTotal = data.total_events ?? 0;
  appState.decisionsMatched = data.matched ?? 0;
  notifyState("decisions");
}

async function refreshRuleCounters(): Promise<void> {
  const res = await apiFetch("/api/v1/runtime/rule-counters", "GET");
  if (!res.ok) return;
  appState.ruleCounters = (await res.json()) as RuleCountersResponseDto;
  notifyState("rule_counters");
}

async function refreshNeighbors(): Promise<void> {
  const res = await apiFetch("/api/v1/runtime/neighbors", "GET");
  if (!res.ok) return;
  const data = (await res.json()) as { neighbors?: NeighborEntryDto[] };
  appState.neighbors = data.neighbors ?? [];
  notifyState("neighbors");
}

async function refreshConntrack(): Promise<void> {
  const f = appState.conntrackFilter;
  const params = new URLSearchParams();
  if (f.srcCidr.trim()) params.set("src_cidr", f.srcCidr.trim());
  if (f.dstCidr.trim()) params.set("dst_cidr", f.dstCidr.trim());
  if (f.proto.trim()) params.set("proto", f.proto.trim());
  if (f.srcPort.trim()) params.set("src_port", f.srcPort.trim());
  if (f.dstPort.trim()) params.set("dst_port", f.dstPort.trim());
  if (f.mark.trim()) params.set("mark", f.mark.trim());
  params.set("limit", String(Math.max(1, Math.min(2000, f.limit || 200))));
  const qs = params.toString();
  const res = await apiFetch(`/api/v1/runtime/conntrack${qs ? `?${qs}` : ""}`, "GET");
  if (!res.ok) return;
  const data = (await res.json()) as ConntrackQueryPayload;
  appState.conntrackSessions = data.sessions ?? [];
  appState.conntrackTotal = data.total_matched ?? 0;
  notifyState("conntrack");
}

async function refreshBootSlots(): Promise<void> {
  const res = await apiFetch("/api/v1/system/update/status", "GET");
  if (!res.ok) return;
  appState.bootSlotsStatus = (await res.json()) as BootSlotsStatusPayload;
  notifyState("boot_slots");
}

async function refreshVpnRuntime(): Promise<void> {
  const res = await apiFetch("/api/v1/runtime/vpn", "GET");
  if (!res.ok) return;
  appState.vpnRuntime = (await res.json()) as VpnRuntimePayload;
  notifyState("vpn_runtime");
}

async function refreshSecrets(): Promise<void> {
  const res = await apiFetch("/api/v1/secrets", "GET");
  if (!res.ok) return;
  const data = (await res.json()) as { secrets?: SecretMetadataDto[] };
  appState.secretsList = data.secrets ?? [];
  notifyState("secrets");
}

async function refreshNftrace(): Promise<void> {
  const res = await apiFetch("/api/v1/diag/nftrace", "GET");
  if (!res.ok) return;
  appState.nftraceStatus = (await res.json()) as NftraceStatusPayload;
  notifyState("nftrace");
}

async function refreshStatus(syncPolicy = false): Promise<boolean> {
  const res = await apiFetch("/api/v1/status", "GET");
  if (res.status === 401) {
    hideConsole();
    return false;
  }
  if (!res.ok) return false;
  const data = (await res.json()) as StatusPayload;
  const prevRev = appState.status?.active_revision ?? -1;
  appState.status = data;
  appState.pendingCountdownSec = data.pending_ttl_sec ?? 0;
  if (data.username) appState.username = data.username;
  if (data.role) appState.role = data.role;
  if (data.session_mtls_bound !== undefined) appState.sessionHasMtls = data.session_mtls_bound;
  const modes = getP2Modes();
  setSessionState(
    data.csrf_token ?? getCsrfToken(),
    data.p2?.dpop_p2_mode ?? modes.dpop,
    data.p2?.dbsc_p2_mode ?? modes.dbsc,
  );

  await Promise.all([
    refreshRuntimeStatus(),
    refreshPcapBanner(),
    syncPolicy || prevRev !== data.active_revision ? refreshActivePolicy(syncPolicy) : Promise.resolve(),
  ]);
  notifyState("status");
  return true;
}

async function refreshAll(): Promise<void> {
  await refreshStatus(false);
  await Promise.all([
    refreshMetrics(),
    refreshInterfaceTelemetry(),
    refreshDrafts(),
    refreshUsers(),
    refreshHostInterfaces(),
    refreshRevisions(),
  ]);
}

// ==================== GLOBAL ACTION MODALS ====================

async function runValidateWorking(): Promise<ValidationReportPayload | null> {
  const res = await apiFetch("/api/v1/policy/validate", "POST", { config: appState.workingConfig });
  if (res.status === 404) {
    showToast("Dry-Run validation unavailable", "Restart firewall-api to support /api/v1/policy/validate", "warn");
    return null;
  }
  if (!res.ok) {
    showToast("Policy validation error", await res.text(), "error");
    return null;
  }
  const rep = (await res.json()) as ValidationReportPayload;
  appState.lastValidation = rep;
  notifyState("chrome");
  return rep;
}

function openSaveDraftModal(): void {
  const idIn = textInput(appState.loadedDraftId ?? `draft-${Date.now().toString(36).slice(-5)}`, "d-change-1");
  const nameIn = textInput("Configuration update from Web UI");
  openModal({
    title: "Save to Server Draft (Multi-Draft Staging)",
    subtitle: "Stored server-side with base_rev_id and ETag binding (zero data in localStorage)",
    renderBody: (box) => {
      box.appendChild(el("div", { className: "form-stack" }, fieldWrap("Draft ID *", idIn), fieldWrap("Draft Name *", nameIn)));
    },
    onSubmit: async () => {
      const draft_id = idIn.value.trim();
      const name = nameIn.value.trim();
      if (!draft_id || !name) {
        showModalError("Enter both Draft ID and Draft Name.");
        return false;
      }
      const extra: Record<string, string> = {};
      if (appState.loadedDraftId === draft_id && appState.loadedDraftEtag) {
        extra["If-Match"] = appState.loadedDraftEtag;
      }
      const res = await apiFetch(
        "/api/v1/drafts",
        "POST",
        {
          draft_id,
          name,
          base_rev_id: appState.status?.active_revision ?? 0,
          config: appState.workingConfig,
        },
        extra,
      );
      if (!res.ok) {
        showToast("Failed to save draft", await res.text(), "error");
        return false;
      }
      const summary = (await res.json()) as DraftSummaryDto;
      appState.loadedDraftId = summary.draft_id;
      appState.loadedDraftEtag = summary.etag;
      showToast(`Draft "${summary.draft_id}" saved`, `ETag: ${summary.etag}`, "success");
      await refreshDrafts();
    },
  });
}

function openReviewApplyModal(): void {
  const ttlSel = selectInput(
    [
      { value: "60", label: "60 seconds" },
      { value: "120", label: "120 seconds (recommended)" },
      { value: "180", label: "180 seconds" },
      { value: "300", label: "300 seconds" },
    ],
    String(appState.workingConfig.cluster_shared.web_gui.commit_confirm_default_ttl_sec || 120),
  );
  const reportHost = el("div", { className: "form-stack" }, el("p", { className: "muted" }, "Compiling PolicyIr and checking invariants…"));
  const needFourEyes =
    (appState.fourEyesActive || Boolean(appState.activePolicy?.four_eyes_required)) &&
    appState.role !== "break_glass";
  const proposalTitleIn = textInput(
    appState.loadedDraftId ? `proposal-${appState.loadedDraftId}` : `fe-proposal-${Date.now().toString(36)}`,
    "Draft ID for Four-Eyes proposal",
  );

  openModal({
    title: needFourEyes ? "Review & Submit for Four-Eyes (2-of-N)" : "Review & Apply (Commit-Confirm)",
    subtitle: "Changes undergo policy-ir compilation, self-lockout checks (ERR_SELF_LOCKOUT_CIDR), and automatic rollback protection",
    wide: true,
    submitLabel: needFourEyes ? "Submit for Four-Eyes Approval" : "Apply with Commit-Confirm",
    renderBody: (box) => {
      box.appendChild(fieldWrap("Commit-Confirm Window", ttlSel));
      if (needFourEyes) {
        box.appendChild(
          fieldWrap(
            "Four-Eyes Proposal Draft ID (MultiDraftStore)",
            proposalTitleIn,
            "Saved as a named server draft and frozen in the Four-Eyes approval queue for a second independent administrator.",
          ),
        );
      }
      box.appendChild(reportHost);
      void (async () => {
        setModalSubmitDisabled(true);
        const rep = await runValidateWorking();
        clearEl(reportHost);
        if (!rep) {
          setModalSubmitDisabled(false);
          reportHost.appendChild(el("div", { className: "alert-row alert-row-warn" }, "Pre-check unavailable (older firewall-api version). Validation will run directly during Stage."));
          return;
        }
        if (!rep.valid) {
          setModalSubmitDisabled(true);
          reportHost.appendChild(
            el(
              "div",
              { className: "alert-row alert-row-danger" },
              el("strong", null, rep.parse_error ? `JSON schema error: ${rep.parse_error}` : `Validation errors detected: ${rep.errors.length}`),
            ),
          );
          for (const err of rep.errors) {
            reportHost.appendChild(
              el(
                "div",
                { className: "trace-step" },
                `[${err.code}] (${err.path}): ${err.message}`,
              ),
            );
          }
          return;
        }
        setModalSubmitDisabled(false);
        reportHost.appendChild(
          el(
            "div",
            { className: "alert-row alert-row-ok" },
            el("strong", null, "PolicyIr validation succeeded (0 errors)"),
            rep.summary
              ? badge(
                  `IF: ${rep.summary.interfaces} · Zones: ${rep.summary.zones} · ACL: ${rep.summary.rules} · NAT: ${rep.summary.dnat_rules + rep.summary.snat_rules}`,
                  "mono",
                )
              : null,
          ),
        );
        if (rep.shadowed_warnings.length > 0) {
          reportHost.appendChild(
            el(
              "div",
              { className: "alert-row alert-row-warn" },
              `Warning: ${rep.shadowed_warnings.length} shadowed rule(s) (${rep.shadowed_warnings.map((w) => w.shadowed_rule_id).join(", ")})`,
            ),
          );
        }
        if (rep.host_warnings && rep.host_warnings.length > 0) {
          for (const hw of rep.host_warnings) {
            reportHost.appendChild(
              el(
                "div",
                { className: "alert-row alert-row-warn" },
                `Host NIC warning (${hw.interface}): ${hw.message}`,
              ),
            );
          }
        }
        if (appState.runtime?.dataplane_mode === "dev_mock") {
          reportHost.appendChild(
            el(
              "div",
              { className: "alert-row alert-row-info" },
              "Sandbox dataplane (FW_DEV_MOCK_DATAPLANE=1): Candidate will be validated, signed, and stored in the revision ring without modifying Linux kernel interfaces or routes.",
            ),
          );
        }
        if (rep.diff) {
          reportHost.appendChild(
            el(
              "div",
              { className: "diff-grid" },
              el("div", { className: "diff-box" }, el("div", { className: "kpi-label" }, "Added Rules"), el("div", { className: "mono" }, rep.diff.added_rules.join(", ") || "—")),
              el("div", { className: "diff-box" }, el("div", { className: "kpi-label" }, "Modified Rules"), el("div", { className: "mono" }, rep.diff.modified_rules.join(", ") || "—")),
              el("div", { className: "diff-box" }, el("div", { className: "kpi-label" }, "Removed Rules"), el("div", { className: "mono" }, rep.diff.removed_rules.join(", ") || "—")),
              el("div", { className: "diff-box" }, el("div", { className: "kpi-label" }, "Revoked ct labels"), el("div", { className: "mono" }, String(rep.diff.revoked_ct_labels_count))),
            ),
          );
        }
      })();
    },
    onSubmit: async () => {
      const confirm_ttl_secs = Number.parseInt(ttlSel.value, 10) || 120;
      if (needFourEyes) {
        const draftId = proposalTitleIn.value.trim() || `fe-proposal-${Date.now().toString(36)}`;
        const baseRev = appState.status?.active_revision ?? appState.activePolicy?.active_revision ?? 0;
        const upsertRes = await apiFetch("/api/v1/drafts", "POST", {
          draft_id: draftId,
          name: `Four-Eyes proposal by ${appState.username}`,
          base_rev_id: baseRev,
          config: appState.workingConfig,
        });
        if (!upsertRes.ok) {
          showModalError(`Failed to save Four-Eyes draft: ${await upsertRes.text()}`);
          return false;
        }
        const summary = (await upsertRes.json()) as DraftSummaryDto;
        appState.loadedDraftId = summary.draft_id;
        appState.loadedDraftEtag = summary.etag;
        const propRes = await apiFetch("/api/v1/drafts/propose", "POST", {
          draft_id: summary.draft_id,
          confirm_ttl_secs,
        });
        const propTxt = await propRes.text();
        if (!propRes.ok) {
          showModalError(`Failed to create Four-Eyes proposal: ${propTxt}`);
          return false;
        }
        showToast("Four-Eyes proposal created (24h queue)", `Draft "${summary.draft_id}" frozen for second-admin approval`, "success");
        await refreshDrafts();
        navigate("system", "drafts_json");
        return true;
      }
      const res = await apiFetch("/api/v1/policy/stage", "POST", {
        config: appState.workingConfig,
        expected_base_rev_id: appState.status?.active_revision ?? 0,
        confirm_ttl_secs,
      });
      const txt = await res.text();
      if (!res.ok) {
        showModalError(`Apply rejected by server: ${txt}`);
        return false;
      }
      showToast("Candidate applied (Commit-Confirm)", "Click \"Confirm Commit\" in the top banner to lock in changes", "success");
      await refreshStatus(false);
      return true;
    },
  });
}

function openEmergencyRevokeModal(prefillCidr?: string): void {
  const uidIn = numberInput(null, 0, 4294967295, "rule_uid (opt.)");
  const genIn = numberInput(null, 1, 4294967295, "rule_gen (opt.)");
  const cidrIn = textInput(prefillCidr ?? "", "203.0.113.5/32 (emergency IP block)");
  const ttlSel = selectInput(
    [
      { value: "0", label: "Permanent (no expiry)" },
      { value: "900", label: "15 minutes" },
      { value: "3600", label: "1 hour" },
      { value: "86400", label: "24 hours" },
      { value: "604800", label: "7 days" },
    ],
    "0",
  );
  const reasonIn = textInput("ui-emergency-revoke", "Revocation reason");
  const subjIn = textInput("", "Admin username / ZTNA subject");
  const certIn = textInput("", "Client cert x5t#S256 base64url thumbprint");
  const keyIdIn = textInput("", "SSH / FIDO2 key ID or fingerprint");

  const activeListHost = el("div", { className: "form-stack" });
  const renderActiveRevocations = () => {
    clearEl(activeListHost);
    const ov = appState.activePolicy?.revocation_overlay;
    if (!ov) return;
    const rows: HTMLElement[] = [];
    const doUnrevoke = async (label: string, payload: Record<string, unknown>) => {
      const res = await apiFetch("/api/v1/policy/unrevoke", "POST", payload);
      if (!res.ok) {
        showToast(`Failed to un-revoke ${label}`, await res.text(), "error");
        return;
      }
      showToast(`Removed revocation: ${label}`, "Overlay epoch incremented and dataplane updated.", "success");
      await refreshActivePolicy(false);
      await refreshStatus(false);
      renderActiveRevocations();
    };
    for (const c of ov.revoked_cidrs ?? []) {
      const expText = c.expires_at_unix
        ? `expires ${new Date(c.expires_at_unix * 1000).toISOString().replace("T", " ").slice(0, 19)} UTC`
        : "permanent";
      rows.push(
        el(
          "tr",
          null,
          el("td", null, badge("CIDR", "danger")),
          el("td", { className: "mono" }, c.cidr),
          el("td", { className: "cell-sub" }, `${c.reason || "—"} · ${expText}`),
          el(
            "td",
            null,
            bindAsyncButton(
              el("button", { type: "button", className: "btn btn-xs btn-secondary mutating-btn" }, "Un-Revoke"),
              () => doUnrevoke(c.cidr, { cidr: c.cidr }),
            ),
          ),
        ),
      );
    }
    for (const sub of ov.revoked_subjects ?? []) {
      rows.push(
        el(
          "tr",
          null,
          el("td", null, badge("SUBJECT", "warn")),
          el("td", { className: "mono" }, sub),
          el("td", { className: "cell-sub" }, "Admin / ZTNA subject"),
          el(
            "td",
            null,
            bindAsyncButton(
              el("button", { type: "button", className: "btn btn-xs btn-secondary mutating-btn" }, "Un-Revoke"),
              () => doUnrevoke(sub, { subject: sub }),
            ),
          ),
        ),
      );
    }
    for (const x5t of ov.revoked_cert_x5t_s256 ?? []) {
      rows.push(
        el(
          "tr",
          null,
          el("td", null, badge("CERT x5t", "purple")),
          el("td", { className: "mono" }, x5t),
          el("td", { className: "cell-sub" }, "mTLS client certificate"),
          el(
            "td",
            null,
            bindAsyncButton(
              el("button", { type: "button", className: "btn btn-xs btn-secondary mutating-btn" }, "Un-Revoke"),
              () => doUnrevoke(x5t, { cert_x5t_s256: x5t }),
            ),
          ),
        ),
      );
    }
    for (const kid of ov.revoked_key_ids ?? []) {
      rows.push(
        el(
          "tr",
          null,
          el("td", null, badge("KEY ID", "primary")),
          el("td", { className: "mono" }, kid),
          el("td", { className: "cell-sub" }, "SSH / credential key"),
          el(
            "td",
            null,
            bindAsyncButton(
              el("button", { type: "button", className: "btn btn-xs btn-secondary mutating-btn" }, "Un-Revoke"),
              () => doUnrevoke(kid, { key_id: kid }),
            ),
          ),
        ),
      );
    }
    for (const [ruid, rgen] of ov.revoked_ct_labels ?? []) {
      rows.push(
        el(
          "tr",
          null,
          el("td", null, badge("CT LABEL", "neutral")),
          el("td", { className: "mono" }, `uid=${ruid}, gen=${rgen}`),
          el("td", { className: "cell-sub" }, "Revoked conntrack rule label"),
          el(
            "td",
            null,
            bindAsyncButton(
              el("button", { type: "button", className: "btn btn-xs btn-secondary mutating-btn" }, "Un-Revoke"),
              () => doUnrevoke(`uid=${ruid}/gen=${rgen}`, { rule_uid: ruid, rule_gen: rgen }),
            ),
          ),
        ),
      );
    }
    activeListHost.appendChild(
      el(
        "div",
        { className: "card" },
        el("div", { className: "card-title" }, `Active RevocationOverlay Entries (Epoch #${ov.security_epoch ?? 0})`),
        rows.length === 0
          ? el("p", { className: "muted" }, "No active revocations in the overlay.")
          : el(
              "div",
              { className: "table-wrap" },
              el(
                "table",
                { className: "data-table" },
                el("thead", null, el("tr", null, el("th", null, "Type"), el("th", null, "Target"), el("th", null, "Details"), el("th", null, "Action"))),
                el("tbody", null, ...rows),
              ),
            ),
      ),
    );
    syncMutatingControls(isUiReadOnly(), canEmergencyPromoteHa());
  };

  openModal({
    title: "Emergency Revocation (RevocationOverlayV1)",
    subtitle: "Applied immediately on top of active policy and NOT rolled back if Commit-Confirm fails",
    wide: true,
    danger: true,
    submitLabel: "Revoke Immediately",
    renderBody: (box) => {
      box.appendChild(
        el(
          "div",
          { className: "form-grid-2" },
          fieldWrap("CIDR to Block", cidrIn),
          fieldWrap("CIDR Block TTL", ttlSel),
          fieldWrap("Reason (for audit)", reasonIn),
          fieldWrap("Revoke Subject (username)", subjIn),
          fieldWrap("Client Cert Thumbprint (x5t#S256)", certIn),
          fieldWrap("Key ID / SSH Fingerprint", keyIdIn),
          fieldWrap("CtRuleLabel (uid + gen)", el("div", { className: "form-grid-2" }, uidIn, genIn)),
        ),
      );
      renderActiveRevocations();
      box.appendChild(activeListHost);
    },
    onSubmit: async () => {
      const payload: Record<string, unknown> = {};
      if (uidIn.value.trim() || genIn.value.trim()) {
        const uid = Number.parseInt(uidIn.value, 10);
        const gen = Number.parseInt(genIn.value, 10);
        if (!Number.isFinite(uid) || !Number.isFinite(gen)) {
          showModalError("Enter both numeric rule_uid and rule_gen values.");
          return false;
        }
        payload.rule_uid = uid;
        payload.rule_gen = gen;
      }
      if (cidrIn.value.trim()) {
        const ttlSec = Number.parseInt(ttlSel.value, 10) || 0;
        const expiresAt = ttlSec > 0 ? Math.floor(Date.now() / 1000) + ttlSec : null;
        payload.cidr = {
          cidr: cidrIn.value.trim(),
          reason: reasonIn.value.trim() || "ui-emergency-revoke",
          expires_at_unix: expiresAt,
        };
      }
      if (subjIn.value.trim()) payload.subject = subjIn.value.trim();
      if (certIn.value.trim()) payload.cert_x5t_s256 = certIn.value.trim();
      if (keyIdIn.value.trim()) payload.key_id = keyIdIn.value.trim();
      if (Object.keys(payload).length === 0) {
        showModalError("Specify at least one revocation target (CIDR, Subject, Client Cert, Key ID, or CtRuleLabel).");
        return false;
      }
      const res = await apiFetch("/api/v1/policy/revoke", "POST", payload);
      const txt = await res.text();
      if (!res.ok) {
        showModalError(`Emergency revocation failed: ${txt}`);
        return false;
      }
      showToast("Emergency revocation applied", "Overlay epoch incremented and active dataplane updated.", "success");
      await refreshActivePolicy(false);
      await refreshStatus(false);
    },
  });
}

function openCommandPalette(): void {
  const searchIn = textInput("", "Jump to section, interface, rule, zone, object, or Looking Glass…");
  searchIn.setAttribute("aria-label", "Command palette search");
  const listEl = el("div", { className: "cmd-results" });
  listEl.setAttribute("role", "listbox");

  let activeIndex = 0;
  let currentMatches: Array<{ label: string; tag: string; run: () => void }> = [];
  let currentButtons: HTMLButtonElement[] = [];

  const syncActiveHighlight = () => {
    currentButtons.forEach((btn, i) => {
      const isActive = i === activeIndex;
      btn.classList.toggle("cmd-item-active", isActive);
      btn.setAttribute("aria-selected", isActive ? "true" : "false");
      if (isActive) btn.scrollIntoView({ block: "nearest" });
    });
  };

  const renderMatches = () => {
    clearEl(listEl);
    const q = searchIn.value.trim().toLowerCase();
    const cfg = appState.workingConfig;
    const items: Array<{ label: string; tag: string; run: () => void }> = [];

    for (const grp of NAV_GROUPS) {
      for (const it of grp.items) {
        items.push({ label: it.label, tag: "Section", run: () => navigate(it.id) });
      }
    }
    items.push({ label: "Validate & apply configuration (Commit-Confirm)", tag: "Action", run: () => openReviewApplyModal() });
    items.push({ label: "Emergency revocation (CIDR / Subject / CtRuleLabel)", tag: "Action", run: () => openEmergencyRevokeModal() });
    items.push({ label: "Save current edits to a server draft", tag: "Action", run: () => openSaveDraftModal() });
    items.push({ label: "Looking Glass (Traceroute/MTR, DNSSEC, Kernel Routes, BIRD 2)", tag: "Diagnostics", run: () => navigate("diag", "looking_glass") });
    items.push({ label: "Interactive Network & Security Zone Topology Map (SVG)", tag: "Network", run: () => navigate("network", "topology") });
    items.push({ label: "Live ARP / NDP Neighbors & Bridge FDB Table", tag: "Network", run: () => navigate("network", "neighbors") });
    items.push({ label: "Local Kea DHCPv4 / DHCPv6 Server & Leases", tag: "Network", run: () => navigate("network", "dhcp_leases") });
    items.push({ label: "Inter-Zone Policy Matrix, ACL Rules & Hit Counters", tag: "Policy", run: () => navigate("policy", "rules") });
    items.push({ label: "NAT Rules (DNAT, 1:1 NAT, SNAT) & Hit Counters", tag: "Policy", run: () => navigate("policy", "nat") });
    items.push({ label: "Multi-WAN Gateways & Failover Groups", tag: "Routing", run: () => navigate("routing", "multiwan") });
    items.push({ label: "Policy-Based Routing (PBR) & Hit Counters", tag: "Routing", run: () => navigate("routing", "pbr") });
    items.push({ label: "BIRD 2 Dynamic Routing (BGP / OSPF / BFD / RPKI)", tag: "Routing", run: () => navigate("routing", "bird2") });
    items.push({ label: "Unified Live Log Tail (ACL NFLOG / DAI / IPS / DNS)", tag: "Monitoring", run: () => navigate("monitor", "decisions") });
    items.push({ label: "Active sessions (Conntrack Explorer & Kill)", tag: "Monitoring", run: () => navigate("monitor", "conntrack") });
    items.push({ label: "Policy simulator (Before / After & Schedules)", tag: "Diagnostics", run: () => navigate("diag", "simulator") });
    items.push({ label: "Ping / TCPing probes & Sysctl Self-Check", tag: "Diagnostics", run: () => navigate("diag", "probes_selfcheck") });
    items.push({ label: "Live nftrace rule tracer, pwru & Support Bundle", tag: "Diagnostics", run: () => navigate("diag", "pwru_bundle") });
    items.push({ label: "WireGuard & IPsec VPN Tunnels", tag: "VPN", run: () => navigate("vpn_ha", "wireguard") });
    items.push({ label: "Revision ring, LKG & Golden", tag: "System", run: () => navigate("system", "revisions") });
    items.push({ label: "Firmware UKI A/B slots & Crypto-Shred", tag: "System", run: () => navigate("system", "node") });
    items.push({ label: "DR Backup verify, RMA NIC remap & restore", tag: "System", run: () => navigate("system", "backup") });
    items.push({ label: "Toggle theme (Light / Dark)", tag: "View", run: () => toggleUiTheme() });

    for (const iface of cfg.node_local.interfaces) {
      items.push({ label: `Interface ${iface.name} (${iface.kind})`, tag: "Network", run: () => navigate("network", "interfaces") });
    }
    for (const z of cfg.cluster_shared.zones) {
      items.push({ label: `Zone ${z.name} (${z.role})`, tag: "Zone", run: () => navigate("network", "zones") });
    }
    for (const r of cfg.cluster_shared.rules) {
      items.push({ label: `Rule ${r.id} (${r.ingress_zone} → ${r.egress_zone} ${r.action.toUpperCase()})`, tag: "ACL", run: () => navigate("policy", "rules") });
    }
    for (const d of cfg.cluster_shared.nat.dnat) {
      items.push({ label: `DNAT ${d.id} (${d.protocol}:${d.original_port} → ${d.translate_to}:${d.translate_port})`, tag: "NAT", run: () => navigate("policy", "nat") });
    }
    for (const gw of cfg.cluster_shared.routing.gateways) {
      items.push({ label: `WAN Gateway ${gw.id} (${gw.interface})`, tag: "Routing", run: () => navigate("routing", "multiwan") });
    }
    for (const a of cfg.cluster_shared.objects.addresses) {
      items.push({ label: `Address object @${a.id} (${a.cidrs.join(", ")})`, tag: "Object", run: () => navigate("objects", "addresses") });
    }
    for (const s of cfg.cluster_shared.objects.services) {
      items.push({ label: `Service @${s.id} (${s.protocol})`, tag: "Object", run: () => navigate("objects", "services") });
    }
    for (const dom of cfg.cluster_shared.objects.domains) {
      items.push({ label: `Domain object @${dom.id} (${dom.domains.slice(0, 2).join(", ")})`, tag: "Domain", run: () => navigate("objects", "domains_urls") });
    }
    for (const u of cfg.cluster_shared.objects.urls) {
      items.push({ label: `URL object @${u.id} (${u.patterns.slice(0, 2).join(", ")})`, tag: "URL", run: () => navigate("objects", "domains_urls") });
    }
    for (const sc of cfg.cluster_shared.objects.schedules) {
      items.push({ label: `Schedule @${sc.id} (${sc.active ? "active" : "disabled"})`, tag: "Schedule", run: () => navigate("objects", "identities_schedules") });
    }
    for (const grp of cfg.cluster_shared.groups) {
      items.push({ label: `Object Group @${grp.id} (${grp.kind})`, tag: "Group", run: () => navigate("objects", "groups") });
    }

    const filtered = q ? items.filter((it) => `${it.label} ${it.tag}`.toLowerCase().includes(q)) : items.slice(0, 16);
    currentMatches = filtered.slice(0, 24);
    activeIndex = 0;
    currentButtons = [];

    if (currentMatches.length === 0) {
      listEl.appendChild(el("div", { className: "muted" }, "No matching commands or objects."));
      return;
    }

    currentMatches.forEach((it, idx) => {
      const btn = el(
        "button",
        {
          type: "button",
          className: idx === 0 ? "cmd-item cmd-item-active" : "cmd-item",
          onClick: () => {
            closeModal();
            it.run();
          },
        },
        el("span", null, it.label),
        badge(it.tag, "neutral"),
      );
      btn.setAttribute("role", "option");
      btn.setAttribute("aria-selected", idx === 0 ? "true" : "false");
      btn.addEventListener("mouseenter", () => {
        activeIndex = idx;
        syncActiveHighlight();
      });
      currentButtons.push(btn);
      listEl.appendChild(btn);
    });
  };

  searchIn.addEventListener("input", renderMatches);
  searchIn.addEventListener("keydown", (ev) => {
    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      if (currentMatches.length > 0) {
        activeIndex = (activeIndex + 1) % currentMatches.length;
        syncActiveHighlight();
      }
    } else if (ev.key === "ArrowUp") {
      ev.preventDefault();
      if (currentMatches.length > 0) {
        activeIndex = (activeIndex - 1 + currentMatches.length) % currentMatches.length;
        syncActiveHighlight();
      }
    } else if (ev.key === "Enter") {
      const chosen = currentMatches[activeIndex];
      if (chosen) {
        ev.preventDefault();
        closeModal();
        chosen.run();
      }
    } else if (ev.key === "Escape") {
      ev.preventDefault();
      closeModal();
    }
  });
  renderMatches();

  openModal({
    title: "Quick Jump (Command Palette)",
    subtitle: "Use ↑/↓ to navigate, Enter to jump, Esc to close",
    hideFooter: true,
    renderBody: (box) => {
      box.appendChild(searchIn);
      box.appendChild(listEl);
      window.setTimeout(() => searchIn.focus(), 20);
    },
  });
}

// ==================== RENDER SHELL & WORKSPACE ====================

function renderShellChrome(): void {
  if (!appState.authenticated) return;

  const st = appState.status;
  const cfg = appState.workingConfig;
  const changed = getChangedSections();
  const standbyRo = isStandbyReadOnly();
  const uiReadOnly = isUiReadOnly();

  // Safety Chrome Banners
  byId("standby-ro-banner")?.classList.toggle("hidden", !standbyRo);
  const pcapBanner = byId("pcap-full-banner");
  if (pcapBanner) {
    const active = Boolean(appState.pcapBanner?.full_payload_active);
    pcapBanner.classList.toggle("hidden", !active);
    if (active && appState.pcapBanner) {
      const rEl = byId("pcap-banner-reason");
      const eEl = byId("pcap-banner-exp");
      if (rEl) rEl.textContent = appState.pcapBanner.incident_reason ?? "incident";
      if (eEl) {
        const exp = appState.pcapBanner.expires_at_unix;
        eEl.textContent = exp ? `${new Date(exp * 1000).toISOString().replace("T", " ").slice(0, 19)} UTC` : "—";
      }
    }
  }
  const ccBanner = byId("commit-confirm-banner");
  if (ccBanner) {
    const pending = Boolean(st?.pending_commit_id);
    ccBanner.classList.toggle("hidden", !pending);
    if (pending && st) {
      const pid = byId("pending-id");
      const pttl = byId("pending-ttl");
      if (pid) pid.textContent = st.pending_commit_id ?? "";
      if (pttl) pttl.textContent = String(Math.max(0, appState.pendingCountdownSec));
    }
  }

  // Topbar metadata (reflect committed active policy rather than unapplied starter template)
  const activeCfg = appState.activePolicy?.has_active_config ? appState.activePolicy.active_config : null;
  const sideNode = byId("sidebar-node-id");
  if (sideNode) sideNode.textContent = activeCfg?.node_local.node_id || st?.node_id || "unconfigured";
  const revEl = byId("top-rev-badge");
  if (revEl) revEl.textContent = `Rev #${st?.active_revision ?? 0}`;
  const slotEl = byId("top-slot-badge");
  if (slotEl) slotEl.textContent = String(st?.slot_state?.active_slot ?? "slot-a");
  const haEl = byId("top-ha-badge");
  if (haEl) {
    const haEnabled = Boolean(activeCfg?.node_local.ha_enabled || appState.runtime?.ha_status);
    const haState = haEnabled ? (appState.runtime?.ha_status?.state ?? st?.ha_state ?? "active") : "standalone";
    haEl.textContent = `HA: ${haState}`;
    haEl.className = standbyRo ? "pill pill-warn" : haEnabled ? "pill pill-success" : "pill pill-neutral";
  }
  const profEl = byId("top-profile-badge");
  if (profEl) profEl.textContent = activeCfg ? activeCfg.profile : `${cfg.profile} (draft)`;
  const mockEl = byId("top-mock-badge");
  if (mockEl) mockEl.classList.toggle("hidden", appState.runtime?.dataplane_mode !== "dev_mock");
  const uName = byId("top-user-name");
  if (uName) uName.textContent = appState.username;
  const uRole = byId("top-user-role");
  if (uRole) uRole.textContent = uiReadOnly && !standbyRo ? `${appState.role} (RO)` : appState.role;

  // Candidate Bar
  const candBar = byId("candidate-bar");
  const candStatus = byId("candidate-status");
  const resetBtn = byId("btn-top-reset");
  const isDirty = changed.length > 0;
  if (candBar) candBar.classList.toggle("is-dirty", isDirty);
  if (candStatus) {
    candStatus.textContent = appState.loadedDraftId
      ? `Draft: ${appState.loadedDraftId} (${changed.length} changed)`
      : isDirty
        ? appState.serverBaseConfig
          ? `Unsaved sections: ${changed.length}`
          : `Unapplied edits on Rev #0: ${changed.length}`
        : appState.serverBaseConfig
          ? `Synced with Rev #${st?.active_revision ?? 0}`
          : "Starter template (Rev #0, unapplied)";
  }
  if (resetBtn) resetBtn.classList.toggle("hidden", !isDirty);

  // SSE status in sidebar
  const sseDot = byId("sse-dot");
  const sseLbl = byId("sse-status-label");
  if (sseDot) {
    sseDot.className =
      appState.sseStatus === "connected"
        ? "status-dot dot-ok"
        : appState.sseStatus === "reconnecting"
          ? "status-dot dot-warn"
          : "status-dot dot-offline";
  }
  if (sseLbl) sseLbl.textContent = appState.lowBandwidth ? "Low-BW (SSE paused)" : appState.sseStatusText;
  const bwBtn = byId("btn-low-bw");
  if (bwBtn) bwBtn.textContent = `Low-BW Mode: ${appState.lowBandwidth ? "On" : "Off"}`;

  // Sidebar Navigation
  const navHost = byId("sidebar-nav");
  if (navHost) {
    clearEl(navHost);
    for (const grp of NAV_GROUPS) {
      const grpEl = el("div", { className: "nav-group" }, el("div", { className: "nav-group-label" }, grp.title));
      for (const item of grp.items) {
        const cnt = item.count ? item.count() : null;
        const dirty = changed.includes(item.id);
        grpEl.appendChild(
          el(
            "button",
            {
              type: "button",
              className: appState.activeNav === item.id ? "nav-item active" : "nav-item",
              onClick: () => navigate(item.id),
            },
            svgIcon(item.icon),
            el("span", { className: "nav-item-label" }, item.label),
            dirty ? el("span", { className: "nav-dirty-dot", title: "Has unapplied changes" }) : null,
            cnt !== null ? el("span", { className: "nav-badge" }, String(cnt)) : null,
          ),
        );
      }
      navHost.appendChild(grpEl);
    }
  }
}

function renderActiveWorkspace(): void {
  if (!appState.authenticated) return;
  const root = byId("workspace-root");
  if (!root) return;
  setWorkspaceLiveUpdater(null);

  if (!appState.initialSyncDone) {
    clearEl(root);
    root.appendChild(
      el(
        "section",
        { className: "card" },
        el("div", { className: "card-title" }, "Synchronizing appliance state…"),
        el("p", { className: "muted" }, "Loading active policy, runtime telemetry, and cluster status from control plane."),
      ),
    );
    return;
  }

  const opsActions = {
    navigate,
    refreshStatus: () => refreshStatus(false),
    refreshMetrics,
    refreshDrafts,
    refreshUsers,
    refreshAudit,
    refreshRevisions,
    refreshSelfCheck,
    refreshDecisions,
    refreshPcapBanner,
    refreshConntrack,
    refreshBootSlots,
    refreshNftrace,
    refreshHostInterfaces,
    openSaveDraftModal,
    openEmergencyRevoke: (prefillCidr?: string) => openEmergencyRevokeModal(prefillCidr),
  };
  switch (appState.activeNav) {
    case "dashboard":
      renderDashboardView(root, {
        navigate,
        refreshAll,
        openReviewApply: openReviewApplyModal,
        openEmergencyRevoke: openEmergencyRevokeModal,
      });
      break;
    case "network":
      renderNetworkView(root, {
        refreshHostInterfaces,
        refreshRuntimeStatus,
        refreshNeighbors,
        navigate,
      });
      break;
    case "objects":
      renderObjectsView(root);
      break;
    case "policy":
      renderPolicyView(root);
      break;
    case "routing":
      renderRoutingView(root);
      break;
    case "security":
      renderSecurityView(root);
      break;
    case "vpn_ha":
      renderVpnHaView(root, {
        refreshStatus: async () => {
          await refreshStatus(false);
        },
        refreshVpnRuntime,
        refreshSecrets,
      });
      break;
    case "monitor":
      renderMonitorView(root, opsActions);
      break;
    case "diag":
      renderDiagView(root, opsActions);
      break;
    case "system":
      renderSystemView(root, opsActions);
      break;
  }
}

function handleStateUpdate(topics: ReadonlySet<StateTopic>): void {
  if (!appState.authenticated) return;
  renderShellChrome();
  if (topics.has("workspace")) {
    renderActiveWorkspace();
  } else {
    invokeWorkspaceLiveUpdater(topics);
  }
  syncMutatingControls(isUiReadOnly(), canEmergencyPromoteHa());
}

// ==================== SESSION LIFECYCLE ====================

function stopTimers(): void {
  if (monitorPollTimer !== null) {
    window.clearInterval(monitorPollTimer);
    monitorPollTimer = null;
  }
  if (countdownTimer !== null) {
    window.clearInterval(countdownTimer);
    countdownTimer = null;
  }
}

function startLiveStreams(): void {
  closeEventStream();
  if (appState.lowBandwidth || !appState.authenticated) {
    appState.sseStatus = "offline";
    appState.sseStatusText = "Offline";
    notifyState("sse");
    return;
  }
  connectEventStream(
    (st, text) => {
      appState.sseStatus = st;
      appState.sseStatusText = text;
      notifyState("sse");
    },
    (payload) => {
      if (!appState.ssePaused) {
        appState.sseEvents.push({ ts: new Date().toLocaleTimeString("en-US", { hour12: false }), raw: payload });
        if (appState.sseEvents.length > 100) appState.sseEvents.shift();
        notifyState("sse");
      }
      let handledSecurityDecision = false;
      try {
        const parsed = JSON.parse(payload) as { event?: string; decision?: SecurityDecisionEventDto };
        if (parsed && parsed.event === "security_decision" && parsed.decision) {
          handledSecurityDecision = true;
          if (!appState.decisionsPaused) {
            const dec = parsed.decision;
            const dup = appState.decisions.some(
              (d) =>
                d.timestamp_utc_ms === dec.timestamp_utc_ms &&
                d.src_ip === dec.src_ip &&
                d.dst_ip === dec.dst_ip &&
                d.verdict === dec.verdict &&
                d.rule_id === dec.rule_id,
            );
            if (!dup) {
              appState.decisions.unshift(dec);
              if (appState.decisions.length > 200) appState.decisions.pop();
              appState.decisionsTotal += 1;
              appState.decisionsMatched += 1;
              notifyState("decisions");
            }
          }
        }
      } catch {
        // Non-JSON keepalive or control event
      }
      if (!handledSecurityDecision) {
        void refreshStatus(false);
      }
    },
    () => {
      void refreshStatus(false);
    },
  );
}

function startTimers(): void {
  stopTimers();
  monitorPollTimer = window.setInterval(() => {
    if (!appState.authenticated || appState.lowBandwidth) return;
    if (appState.activeNav === "monitor" || appState.activeNav === "dashboard") {
      void refreshMetrics();
      void refreshInterfaceTelemetry();
    }
    if (appState.activeNav === "dashboard") {
      void refreshHostInterfaces();
    }
    if (
      appState.activeNav === "monitor" &&
      appState.subTabs.monitor === "decisions" &&
      !appState.decisionsPaused
    ) {
      void refreshDecisions(buildDecisionsFilterAst(appState.decisionsFilter));
    }
    if (
      appState.activeNav === "monitor" &&
      appState.subTabs.monitor === "conntrack" &&
      !appState.conntrackPaused
    ) {
      void refreshConntrack();
    }
    if (
      appState.activeNav === "diag" &&
      appState.subTabs.diag === "pwru_bundle" &&
      appState.nftraceStatus?.active
    ) {
      void refreshNftrace();
    }
    if (appState.activeNav === "vpn_ha") {
      void refreshRuntimeStatus();
      void refreshVpnRuntime();
    }
    if (appState.activeNav === "policy" || (appState.activeNav === "routing" && appState.subTabs.routing === "pbr")) {
      void refreshRuleCounters();
    }
    if (appState.activeNav === "network" && appState.subTabs.network === "neighbors") {
      void refreshNeighbors();
    }
  }, 5000);
  countdownTimer = window.setInterval(() => {
    if (appState.status?.pending_commit_id && appState.pendingCountdownSec > 0) {
      appState.pendingCountdownSec -= 1;
      const pttl = byId("pending-ttl");
      if (pttl) pttl.textContent = String(appState.pendingCountdownSec);
      if (appState.pendingCountdownSec === 0) void refreshStatus(true);
    }
  }, 1000);
}

function resetAndHideOobeSection(): void {
  const details = byId<HTMLDetailsElement>("oobe-details");
  if (details) {
    details.open = false;
    details.classList.add("hidden");
  }
  const bootToken = byId<HTMLInputElement>("boot-token");
  if (bootToken) bootToken.value = "";
  const bootPass = byId<HTMLInputElement>("boot-pass");
  if (bootPass) bootPass.value = "";
  byId("bootstrap-form")?.classList.remove("hidden");
  byId("oobe-intro-hint")?.classList.remove("hidden");
  const box = byId("oobe-result");
  if (box) {
    clearEl(box);
    box.classList.add("hidden");
  }
}

async function syncOobeVisibility(): Promise<void> {
  try {
    const res = await apiFetch("/api/v1/auth/bootstrap/status", "GET");
    if (!res.ok || appState.authenticated) return;
    const data = (await res.json()) as { bootstrap_required?: boolean };
    if (appState.authenticated) return;
    if (data.bootstrap_required === true) {
      const details = byId<HTMLDetailsElement>("oobe-details");
      if (details) {
        details.classList.remove("hidden");
        details.open = true;
      }
      byId("bootstrap-form")?.classList.remove("hidden");
      byId("oobe-intro-hint")?.classList.remove("hidden");
    } else {
      resetAndHideOobeSection();
    }
  } catch {
    // Keep OOBE hidden on transient network errors
  }
}

function clearLoginFields(): void {
  const passEl = byId<HTMLInputElement>("login-pass");
  if (passEl) passEl.value = "";
  const totpEl = byId<HTMLInputElement>("login-totp");
  if (totpEl) totpEl.value = "";
  const msgEl = byId("auth-msg");
  if (msgEl) {
    msgEl.textContent = "";
    msgEl.className = "auth-notice";
  }
}

function showConsole(username: string): void {
  appState.authenticated = true;
  appState.username = username;
  appState.initialSyncDone = false;
  clearLoginFields();
  resetAndHideOobeSection();
  const parsedHash = appParseHash();
  if (parsedHash) {
    appState.activeNav = parsedHash.section;
    if (parsedHash.subTab) appState.subTabs[parsedHash.section] = parsedHash.subTab;
  }
  appSyncHash();
  byId("auth-screen")?.classList.add("hidden");
  byId("console-shell")?.classList.remove("hidden");
  notifyState("workspace");
  flushStateNow();
  void (async () => {
    const ok = await refreshStatus(true);
    if (!ok || !appState.authenticated) return;
    appState.initialSyncDone = true;
    notifyState("workspace");
    flushStateNow();
    void refreshDrafts();
    void refreshUsers();
    void refreshMetrics();
    void refreshInterfaceTelemetry();
    void refreshHostInterfaces();
    void refreshRevisions();
    if (appState.activeNav === "monitor" && appState.subTabs.monitor === "audit") {
      void refreshAudit();
    }
    if (appState.activeNav === "monitor" && appState.subTabs.monitor === "decisions" && !appState.decisionsPaused) {
      void refreshDecisions(buildDecisionsFilterAst(appState.decisionsFilter));
    }
    if (appState.activeNav === "monitor" && appState.subTabs.monitor === "conntrack" && !appState.conntrackPaused) {
      void refreshConntrack();
    }
    if (appState.activeNav === "diag" && appState.subTabs.diag === "probes_selfcheck") {
      void refreshSelfCheck();
    }
    if (appState.activeNav === "diag" && appState.subTabs.diag === "pwru_bundle") {
      void refreshNftrace();
    }
    if (appState.activeNav === "system" && appState.subTabs.system === "node") {
      void refreshBootSlots();
    }
    if (appState.activeNav === "vpn_ha") {
      void refreshVpnRuntime();
      void refreshSecrets();
    }
    if (appState.activeNav === "policy" || (appState.activeNav === "routing" && appState.subTabs.routing === "pbr")) {
      void refreshRuleCounters();
    }
    if (appState.activeNav === "network" && appState.subTabs.network === "neighbors") {
      void refreshNeighbors();
    }
  })();
  startLiveStreams();
  startTimers();
}

function hideConsole(): void {
  closeEventStream();
  stopTimers();
  closeModal();
  closeDrawer();
  setWorkspaceLiveUpdater(null);
  setSessionState("", "disabled", "disabled");
  appState.authenticated = false;
  appState.initialSyncDone = false;
  appState.status = null;
  appState.activePolicy = null;
  appState.interfaceTelemetry = null;
  appState.serverBaseConfig = null;
  appState.workingConfig = createStarterBranchConfig();
  appState.loadedDraftId = null;
  appState.loadedDraftEtag = null;
  appState.lastValidation = null;
  appState.drafts = [];
  appState.proposals = [];
  appState.users = [];
  appState.decisions = [];
  appState.decisionsTotal = 0;
  appState.decisionsMatched = 0;
  appState.conntrackSessions = [];
  appState.conntrackTotal = 0;
  appState.conntrackPaused = false;
  appState.bootSlotsStatus = null;
  appState.vpnRuntime = null;
  appState.secretsList = [];
  appState.nftraceStatus = null;
  appState.ruleCounters = null;
  appState.neighbors = [];
  appState.lastDraftDiffText = "";
  appState.lastHaPromoteText = "";
  clearLoginFields();
  resetAndHideOobeSection();
  byId("console-shell")?.classList.add("hidden");
  byId("auth-screen")?.classList.remove("hidden");
  void syncOobeVisibility();
}

function setAuthNotice(text: string, kind: "error" | "success" = "error"): void {
  const elMsg = byId("auth-msg");
  if (!elMsg) return;
  elMsg.textContent = text;
  elMsg.className = `auth-notice notice-${kind}`;
}

async function postLoginSetup(
  username: string,
  loginRes: Response,
  loginData: {
    csrf_token: string;
    username?: string;
    dpop_mode?: P2EnforcementMode;
    dbsc_mode?: P2EnforcementMode;
  },
): Promise<void> {
  setSessionState(
    loginData.csrf_token,
    loginData.dpop_mode ?? "disabled",
    loginData.dbsc_mode ?? "disabled",
  );
  const headerChallenge = loginRes.headers.get("Sec-Session-Challenge");
  if ((headerChallenge || getP2Modes().dbsc !== "disabled") && crypto?.subtle) {
    try {
      await completeDbscRegistration(headerChallenge);
    } catch (err) {
      showToast("DBSC binding warning", String(err), "warn");
    }
  }
  showConsole(loginData.username ?? username);
}

async function restoreSessionOnLoad(): Promise<void> {
  const res = await apiFetch("/api/v1/status", "GET");
  if (!res.ok) {
    await syncOobeVisibility();
    return;
  }
  const data = (await res.json()) as StatusPayload;
  const modes = getP2Modes();
  setSessionState(
    data.csrf_token ?? getCsrfToken(),
    data.p2?.dpop_p2_mode ?? modes.dpop,
    data.p2?.dbsc_p2_mode ?? modes.dbsc,
  );
  appState.status = data;
  if (data.role) appState.role = data.role;
  showConsole(data.username ?? "admin");
}

function extractServerError(rawText: string): string {
  const trimmed = rawText.trim();
  if (!trimmed) return "empty server response";
  try {
    const parsed = JSON.parse(trimmed) as { error?: unknown };
    if (typeof parsed.error === "string" && parsed.error.trim().length > 0) {
      return parsed.error.trim();
    }
  } catch {
    // Plain text response
  }
  return trimmed;
}

// ==================== BOOTSTRAP DOM WIRING ====================

let uiBooted = false;

function bootUi(): void {
  if (uiBooted) return;
  uiBooted = true;

  applyTheme(appState.theme);
  syncThemeButtons();
  syncFooterYears();
  subscribeState(handleStateUpdate);
  window.addEventListener("hashchange", () => {
    if (!appState.authenticated) return;
    const parsed = appParseHash();
    if (!parsed) return;
    if (
      parsed.section !== appState.activeNav ||
      (parsed.subTab && parsed.subTab !== appState.subTabs[parsed.section])
    ) {
      navigate(parsed.section, parsed.subTab, false);
    }
  });
  window.addEventListener("beforeunload", (ev) => {
    if (appState.authenticated && isCandidateDirty()) {
      ev.preventDefault();
      ev.returnValue = "";
    }
  });
  void restoreSessionOnLoad();

  byId("btn-theme-toggle")?.addEventListener("click", () => toggleUiTheme());
  byId("btn-auth-theme")?.addEventListener("click", () => toggleUiTheme());

  // Ctrl+K Command Palette
  document.addEventListener("keydown", (ev) => {
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k" && appState.authenticated) {
      ev.preventDefault();
      openCommandPalette();
    }
  });

  // OOBE Bootstrap Form (button click + Enter + submit — immune to CSP form-action 'none')
  let bootstrapInFlight = false;
  const handleBootstrapSubmit = async (): Promise<void> => {
    if (bootstrapInFlight) return;
    const token = (byId<HTMLInputElement>("boot-token")?.value ?? "").trim();
    const new_password = byId<HTMLInputElement>("boot-pass")?.value ?? "";
    if (!token) {
      setAuthNotice("Enter the one-time bootstrap token from bootstrap.token.", "error");
      return;
    }
    if (new_password.length < 12) {
      setAuthNotice("Administrator password must be at least 12 characters.", "error");
      return;
    }
    const submitBtn = byId<HTMLButtonElement>("btn-bootstrap-submit");
    bootstrapInFlight = true;
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = "Initializing…";
    }
    try {
      const res = await apiFetch("/api/v1/auth/bootstrap", "POST", { token, new_password });
      const box = byId("oobe-result");
      if (res.ok && box) {
        const data = (await res.json()) as { totp_secret_base32: string; otpauth_uri?: string };
        const bootTokenInput = byId<HTMLInputElement>("boot-token");
        if (bootTokenInput) bootTokenInput.value = "";
        const bootPassInput = byId<HTMLInputElement>("boot-pass");
        if (bootPassInput) bootPassInput.value = "";
        byId("bootstrap-form")?.classList.add("hidden");
        byId("oobe-intro-hint")?.classList.add("hidden");
        const details = byId<HTMLDetailsElement>("oobe-details");
        if (details) {
          details.classList.remove("hidden");
          details.open = true;
        }
        clearEl(box);
        box.classList.remove("hidden");
        box.appendChild(el("strong", null, "Node initialized successfully! Save your TOTP secret:"));
        box.appendChild(el("code", { className: "mono" }, data.totp_secret_base32));
        if (data.otpauth_uri) {
          box.appendChild(el("div", { className: "cell-sub mono" }, data.otpauth_uri));
        }
        box.appendChild(
          el(
            "button",
            {
              type: "button",
              className: "btn btn-xs btn-secondary",
              onClick: () => {
                void navigator.clipboard?.writeText(data.totp_secret_base32);
                showToast("TOTP secret copied", "", "success");
              },
            },
            "Copy Base32 Secret",
          ),
        );
        setAuthNotice("OOBE completed. Add the TOTP secret to your authenticator app and sign in above.", "success");
      } else {
        setAuthNotice(`OOBE error: ${extractServerError(await res.text())}`, "error");
      }
    } catch (err) {
      setAuthNotice(`OOBE network error: ${String(err)}`, "error");
    } finally {
      bootstrapInFlight = false;
      if (submitBtn) {
        submitBtn.disabled = false;
        submitBtn.textContent = "Initialize Node & Generate TOTP";
      }
    }
  };
  const bootstrapForm = byId<HTMLFormElement>("bootstrap-form");
  bootstrapForm?.addEventListener("submit", (e) => {
    e.preventDefault();
    void handleBootstrapSubmit();
  });
  bootstrapForm?.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      void handleBootstrapSubmit();
    }
  });
  byId("btn-bootstrap-submit")?.addEventListener("click", () => {
    void handleBootstrapSubmit();
  });

  // Login Form (button click + Enter + submit — immune to CSP form-action 'none')
  let loginInFlight = false;
  const handleLoginSubmit = async (): Promise<void> => {
    if (loginInFlight) return;
    const username = (byId<HTMLInputElement>("login-user")?.value ?? "").trim();
    const password = byId<HTMLInputElement>("login-pass")?.value ?? "";
    const totpRaw = byId<HTMLInputElement>("login-totp")?.value ?? "";
    const totp_code = totpRaw.replace(/[\s-]+/g, "");
    if (!username) {
      setAuthNotice("Enter administrator username.", "error");
      byId<HTMLInputElement>("login-user")?.focus();
      return;
    }
    if (!password) {
      setAuthNotice("Enter your password.", "error");
      byId<HTMLInputElement>("login-pass")?.focus();
      return;
    }
    if (!/^[0-9]{6}$/.test(totp_code)) {
      setAuthNotice("Enter a valid 6-digit TOTP code from your authenticator app.", "error");
      byId<HTMLInputElement>("login-totp")?.focus();
      return;
    }
    const submitBtn = byId<HTMLButtonElement>("btn-login-submit");
    loginInFlight = true;
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = "Signing in…";
    }
    try {
      const res = await apiFetch("/api/v1/auth/login", "POST", { username, password, totp_code });
      if (res.ok) {
        const data = (await res.json()) as {
          csrf_token: string;
          username?: string;
          dpop_mode?: P2EnforcementMode;
          dbsc_mode?: P2EnforcementMode;
        };
        await postLoginSetup(username, res, data);
      } else {
        setAuthNotice(`Sign-in rejected: ${extractServerError(await res.text())}`, "error");
      }
    } catch (err) {
      setAuthNotice(`Sign-in request failed: ${String(err)}`, "error");
    } finally {
      loginInFlight = false;
      if (submitBtn) {
        submitBtn.disabled = false;
        submitBtn.textContent = "Sign In";
      }
    }
  };
  const loginForm = byId<HTMLFormElement>("login-form");
  loginForm?.addEventListener("submit", (e) => {
    e.preventDefault();
    void handleLoginSubmit();
  });
  loginForm?.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      void handleLoginSubmit();
    }
  });
  byId("btn-login-submit")?.addEventListener("click", () => {
    void handleLoginSubmit();
  });

  // WebAuthn Login
  byId("btn-webauthn-login")?.addEventListener("click", async () => {
    const username = (byId<HTMLInputElement>("login-user")?.value ?? "admin").trim();
    try {
      const assertion = await performWebAuthnAssertion(username);
      const res = await apiFetch("/api/v1/auth/webauthn/login", "POST", assertion);
      if (res.ok) {
        const data = (await res.json()) as {
          csrf_token: string;
          username?: string;
          dpop_mode?: P2EnforcementMode;
          dbsc_mode?: P2EnforcementMode;
        };
        await postLoginSetup(username, res, data);
      } else {
        setAuthNotice(`FIDO2 sign-in rejected: ${await res.text()}`, "error");
      }
    } catch (err) {
      setAuthNotice(`WebAuthn error: ${String(err)}`, "error");
    }
  });

  // Topbar & Safety Banner Buttons
  const logoutBtn = byId<HTMLButtonElement>("btn-logout");
  if (logoutBtn) {
    bindAsyncButton(logoutBtn, async () => {
      try {
        await apiFetch("/api/v1/auth/logout", "POST", {});
      } finally {
        hideConsole();
      }
    });
  }

  byId("btn-jump-ha")?.addEventListener("click", () => navigate("vpn_ha", "ha"));
  byId("btn-cmd-palette")?.addEventListener("click", () => openCommandPalette());
  byId("btn-emergency-revoke")?.addEventListener("click", () => openEmergencyRevokeModal());
  byId("btn-top-save-draft")?.addEventListener("click", () => openSaveDraftModal());
  byId("btn-top-apply")?.addEventListener("click", () => openReviewApplyModal());
  byId("btn-top-reset")?.addEventListener("click", () => {
    resetWorkingConfigToServer();
    showToast("Unsaved edits discarded", "", "info");
  });
  const topValidateBtn = byId<HTMLButtonElement>("btn-top-validate");
  if (topValidateBtn) {
    bindAsyncButton(topValidateBtn, async () => {
      const rep = await runValidateWorking();
      if (!rep) return;
      if (rep.valid) {
        showToast(
          "Policy is valid (0 errors)",
          rep.shadowed_warnings.length > 0 ? `Shadowed rules: ${rep.shadowed_warnings.length}` : "Ready to save as draft or apply",
          "success",
        );
      } else {
        showToast(
          `Validation errors: ${rep.errors.length || 1}`,
          rep.parse_error ?? rep.errors[0]?.message ?? "",
          "error",
        );
      }
    });
  }

  byId("btn-low-bw")?.addEventListener("click", () => {
    appState.lowBandwidth = !appState.lowBandwidth;
    startLiveStreams();
    notifyState("chrome");
    showToast(
      appState.lowBandwidth ? "Low-Bandwidth mode enabled" : "Low-Bandwidth mode disabled",
      appState.lowBandwidth ? "SSE stream and automatic chart polling paused" : "Live streams resumed",
      "info",
    );
  });

  const confirmBtn = byId<HTMLButtonElement>("btn-confirm");
  if (confirmBtn) {
    bindAsyncButton(confirmBtn, async () => {
      const res = await apiFetch("/api/v1/policy/confirm", "POST", {});
      const txt = await res.text();
      showToast(res.ok ? "Commit confirmed and locked in!" : "Confirm failed", txt, res.ok ? "success" : "error");
      await refreshStatus(true);
      await refreshRevisions();
    });
  }

  const confirmGoldenBtn = byId<HTMLButtonElement>("btn-confirm-golden");
  if (confirmGoldenBtn) {
    bindAsyncButton(confirmGoldenBtn, async () => {
      const res = await apiFetch("/api/v1/policy/confirm", "POST", { mark_as_golden: true });
      const txt = await res.text();
      showToast(
        res.ok ? "Commit confirmed and pinned as Golden (LKG)!" : "Golden confirm failed",
        txt,
        res.ok ? "success" : "error",
      );
      await refreshStatus(true);
      await refreshRevisions();
    });
  }

  const rollbackBtn = byId<HTMLButtonElement>("btn-rollback");
  if (rollbackBtn) {
    bindAsyncButton(rollbackBtn, async () => {
      const res = await apiFetch("/api/v1/policy/rollback", "POST", {});
      const txt = await res.text();
      showToast(res.ok ? "Commit rolled back to previous revision" : "Rollback failed", txt, res.ok ? "warn" : "error");
      await refreshStatus(true);
      await refreshRevisions();
    });
  }

  const stopPcapBtn = byId<HTMLButtonElement>("btn-stop-full-pcap");
  if (stopPcapBtn) {
    bindAsyncButton(stopPcapBtn, async () => {
      const res = await apiFetch("/api/v1/diag/pcap/full-payload", "DELETE");
      showToast(res.ok ? "Full-Payload PCAP stopped" : "Error", await res.text(), res.ok ? "info" : "error");
      await refreshPcapBanner();
    });
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", bootUi, { once: true });
} else {
  bootUi();
}
