// Central reactive UI store for the working candidate `FirewallConfig`,
// live runtime/telemetry snapshots, navigation, and sub-tabs.

import { cloneConfig, createStarterBranchConfig, diffConfigSections } from "./presets.js";
import type {
  ActivePolicyPayload,
  AdminRole,
  AdminUserSummary,
  AuditTrailPayload,
  BootSlotsStatusPayload,
  ConntrackFilterState,
  ConntrackSessionDto,
  DraftSummaryDto,
  FirewallConfig,
  FourEyesProposalDto,
  HostInterfaceDto,
  InterfacesTelemetryPayload,
  LiveTelemetryPayload,
  NavSectionId,
  NeighborEntryDto,
  NftraceStatusPayload,
  PcapBannerPayload,
  RevisionRingSummaryPayload,
  RuleCountersResponseDto,
  RuntimeStatusPayload,
  SecretMetadataDto,
  SecurityDecisionEventDto,
  SelfCheckReportPayload,
  StatusPayload,
  UiTheme,
  ValidationReportPayload,
  VpnRuntimePayload,
} from "./types.js";

export type StateTopic =
  | "workspace"
  | "chrome"
  | "status"
  | "runtime"
  | "telemetry"
  | "decisions"
  | "sse"
  | "pcap"
  | "audit"
  | "selfcheck"
  | "revisions"
  | "drafts"
  | "users"
  | "host_ifaces"
  | "iface_telemetry"
  | "conntrack"
  | "boot_slots"
  | "vpn_runtime"
  | "secrets"
  | "nftrace"
  | "rule_counters"
  | "neighbors";

export interface DecisionsFilterState {
  srcCidr: string;
  dstCidr: string;
  dstPort: string;
  sniSuffix: string;
  verdict?: string;
  ruleId?: string;
}

export interface PcapFilterState {
  srcCidr: string;
  dstCidr: string;
  l4Proto: string;
  srcPort: string;
  dstPort: string;
  sniSuffix: string;
}

export interface SseEventRecord {
  ts: string;
  raw: string;
}

export interface AppState {
  authenticated: boolean;
  username: string;
  role: AdminRole;
  sessionHasMtls: boolean;
  activeNav: NavSectionId;
  subTabs: Record<string, string>;
  theme: UiTheme;
  lowBandwidth: boolean;
  ssePaused: boolean;
  sseStatus: "connected" | "reconnecting" | "offline";
  sseStatusText: string;
  sseEvents: SseEventRecord[];
  apiLegacyNoticeShown: boolean;
  // Server state
  status: StatusPayload | null;
  runtime: RuntimeStatusPayload | null;
  activePolicy: ActivePolicyPayload | null;
  pcapBanner: PcapBannerPayload | null;
  liveTelemetry: LiveTelemetryPayload | null;
  interfaceTelemetry: InterfacesTelemetryPayload | null;
  metricsText: string;
  auditTrail: AuditTrailPayload | null;
  revisions: RevisionRingSummaryPayload | null;
  hostInterfaces: HostInterfaceDto[];
  selfCheck: SelfCheckReportPayload | null;
  decisions: SecurityDecisionEventDto[];
  decisionsTotal: number;
  decisionsMatched: number;
  decisionsPaused: boolean;
  conntrackSessions: ConntrackSessionDto[];
  conntrackTotal: number;
  conntrackPaused: boolean;
  conntrackFilter: ConntrackFilterState;
  bootSlotsStatus: BootSlotsStatusPayload | null;
  vpnRuntime: VpnRuntimePayload | null;
  secretsList: SecretMetadataDto[];
  nftraceStatus: NftraceStatusPayload | null;
  ruleCounters: RuleCountersResponseDto | null;
  neighbors: NeighborEntryDto[];
  simulatorPrefill: { src_ip: string; dst_ip: string; src_port?: number; dst_port?: number; proto?: string; ingress_iface?: string } | null;
  drafts: DraftSummaryDto[];
  proposals: FourEyesProposalDto[];
  users: AdminUserSummary[];
  fourEyesApprovers: number;
  fourEyesActive: boolean;
  // Working candidate state
  serverBaseConfig: FirewallConfig | null;
  workingConfig: FirewallConfig;
  loadedDraftId: string | null;
  loadedDraftEtag: string | null;
  lastValidation: ValidationReportPayload | null;
  // Local UI filters & persistent inline outputs
  ruleFilterChain: string;
  ruleFilterFamily: string;
  ruleFilterQuery: string;
  ruleFilterIngressZone: string;
  ruleFilterEgressZone: string;
  ruleFilterUnusedOnly: boolean;
  decisionsFilter: DecisionsFilterState;
  pcapFilter: PcapFilterState;
  lastDraftDiffText: string;
  lastHaPromoteText: string;
  pendingCountdownSec: number;
  initialSyncDone: boolean;
}

function stateSafeSessionGet(key: string): string | null {
  try {
    return sessionStorage.getItem(key);
  } catch {
    return null;
  }
}

function stateSafeSessionSet(key: string, val: string): void {
  try {
    sessionStorage.setItem(key, val);
  } catch {
    // Ignore storage restrictions
  }
}

export const appState: AppState = {
  authenticated: false,
  username: "admin",
  role: "superadmin",
  sessionHasMtls: false,
  activeNav: "dashboard",
  subTabs: {
    network: "interfaces",
    objects: "addresses",
    policy: "rules",
    routing: "multiwan",
    security: "ips",
    vpn_ha: "wireguard",
    monitor: "telemetry",
    diag: "simulator",
    system: "node",
  },
  theme: stateSafeSessionGet("fw_ui_theme") === "dark" ? "dark" : "light",
  lowBandwidth: false,
  ssePaused: false,
  sseStatus: "offline",
  sseStatusText: "Offline",
  sseEvents: [],
  apiLegacyNoticeShown: false,
  status: null,
  runtime: null,
  activePolicy: null,
  pcapBanner: null,
  liveTelemetry: null,
  interfaceTelemetry: null,
  metricsText: "",
  auditTrail: null,
  revisions: null,
  hostInterfaces: [],
  selfCheck: null,
  decisions: [],
  decisionsTotal: 0,
  decisionsMatched: 0,
  decisionsPaused: false,
  conntrackSessions: [],
  conntrackTotal: 0,
  conntrackPaused: false,
  conntrackFilter: { srcCidr: "", dstCidr: "", proto: "", srcPort: "", dstPort: "", mark: "", limit: 200 },
  bootSlotsStatus: null,
  vpnRuntime: null,
  secretsList: [],
  nftraceStatus: null,
  ruleCounters: null,
  neighbors: [],
  simulatorPrefill: null,
  drafts: [],
  proposals: [],
  users: [],
  fourEyesApprovers: 1,
  fourEyesActive: false,
  serverBaseConfig: null,
  workingConfig: createStarterBranchConfig(),
  loadedDraftId: null,
  loadedDraftEtag: null,
  lastValidation: null,
  ruleFilterChain: "all",
  ruleFilterFamily: "all",
  ruleFilterQuery: "",
  ruleFilterIngressZone: "",
  ruleFilterEgressZone: "",
  ruleFilterUnusedOnly: false,
  decisionsFilter: { srcCidr: "", dstCidr: "", dstPort: "", sniSuffix: "", verdict: "", ruleId: "" },
  pcapFilter: { srcCidr: "", dstCidr: "", l4Proto: "", srcPort: "", dstPort: "", sniSuffix: "" },
  lastDraftDiffText: "",
  lastHaPromoteText: "",
  pendingCountdownSec: 0,
  initialSyncDone: false,
};

type StateListener = (topics: ReadonlySet<StateTopic>) => void;
const stateListeners = new Set<StateListener>();
const statePendingTopics = new Set<StateTopic>();
let stateFlushScheduled = false;
let stateWorkspaceLiveUpdater: ((topics: ReadonlySet<StateTopic>) => void) | null = null;

export function setWorkspaceLiveUpdater(fn: ((topics: ReadonlySet<StateTopic>) => void) | null): void {
  stateWorkspaceLiveUpdater = fn;
}

export function invokeWorkspaceLiveUpdater(topics: ReadonlySet<StateTopic>): void {
  if (stateWorkspaceLiveUpdater) {
    stateWorkspaceLiveUpdater(topics);
  }
}

export function subscribeState(fn: StateListener): () => void {
  stateListeners.add(fn);
  return () => stateListeners.delete(fn);
}

export function flushStateNow(): void {
  stateFlushScheduled = false;
  if (statePendingTopics.size === 0) return;
  const batch = new Set<StateTopic>(statePendingTopics);
  statePendingTopics.clear();
  for (const fn of stateListeners) fn(batch);
}

export function notifyState(topic: StateTopic = "workspace"): void {
  statePendingTopics.add(topic);
  if (stateFlushScheduled) return;
  stateFlushScheduled = true;
  queueMicrotask(() => {
    flushStateNow();
  });
}

export function isStandbyReadOnly(): boolean {
  const s = appState.status?.ha_state;
  return s === "standby" || s === "fenced_standby";
}

export function isUiReadOnly(): boolean {
  return isStandbyReadOnly() || appState.role === "read_only" || appState.role === "security_auditor";
}

export function canEmergencyPromoteHa(): boolean {
  return isStandbyReadOnly() && (appState.role === "superadmin" || appState.role === "break_glass");
}

export function getChangedSections(): string[] {
  return diffConfigSections(appState.serverBaseConfig, appState.workingConfig);
}

export function isCandidateDirty(): boolean {
  return getChangedSections().length > 0;
}

export function buildDecisionsFilterAst(f: DecisionsFilterState): unknown {
  const items: Array<Record<string, unknown>> = [];
  if (f.srcCidr.trim()) items.push({ op: "src_cidr", cidr: f.srcCidr.trim() });
  if (f.dstCidr.trim()) items.push({ op: "dst_cidr", cidr: f.dstCidr.trim() });
  const p = Number.parseInt(f.dstPort.trim(), 10);
  if (Number.isFinite(p) && p >= 1 && p <= 65535) items.push({ op: "dst_port", min: p, max: p });
  if (f.sniSuffix.trim()) items.push({ op: "sni_suffix", suffix: f.sniSuffix.trim() });
  return items.length === 0 ? null : items.length === 1 ? items[0] : { op: "and", items };
}

export function mutateConfig(
  mutator: (cfg: FirewallConfig) => void,
  opts?: { renderWorkspace?: boolean },
): void {
  mutator(appState.workingConfig);
  appState.lastValidation = null;
  notifyState(opts?.renderWorkspace === false ? "chrome" : "workspace");
}

export function replaceWorkingConfig(
  cfg: FirewallConfig,
  draftId: string | null = null,
  draftEtag: string | null = null,
): void {
  appState.workingConfig = cloneConfig(cfg);
  appState.loadedDraftId = draftId;
  appState.loadedDraftEtag = draftEtag;
  appState.lastValidation = null;
  notifyState("workspace");
}

export function resetWorkingConfigToServer(): void {
  appState.workingConfig = appState.serverBaseConfig
    ? cloneConfig(appState.serverBaseConfig)
    : createStarterBranchConfig();
  appState.loadedDraftId = null;
  appState.loadedDraftEtag = null;
  appState.lastValidation = null;
  notifyState("workspace");
}

export function setSubTab(section: NavSectionId, tabId: string): void {
  appState.subTabs[section] = tabId;
  if (appState.authenticated) {
    const targetHash = `#/${section}/${tabId}`;
    if (window.location.hash !== targetHash) {
      window.history.replaceState(null, "", targetHash);
    }
  }
  notifyState("workspace");
  flushStateNow();
}

export function applyTheme(theme: UiTheme): void {
  appState.theme = theme;
  stateSafeSessionSet("fw_ui_theme", theme);
  if (theme === "dark") {
    document.documentElement.dataset.theme = "dark";
  } else {
    delete document.documentElement.dataset.theme;
  }
  notifyState("chrome");
}
