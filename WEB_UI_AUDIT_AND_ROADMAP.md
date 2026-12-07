# Web UI (`gateway-ui`) Audit, Backend Parity Gaps, and Roadmap (`rust-firewall`)

Audit date: `2026-12-06`  
Scope: `ui/gateway-ui/` (`app.ts`, `state.ts`, `dom.ts`, `crypto_api.ts`, `presets.ts`, `types.ts`, `views/*`, `public/index.html`, `public/styles.css`) compared against `crates/firewall-api/`, `crates/firewall-config/`, `crates/firewall-netlink/`, `crates/firewall-services/`, `crates/firewall-update/`, `crates/firewall-diag/`, `crates/firewall-privileged/`, `crates/firewall-agent/`, and `crates/policy-core/`.

---

## Executive Verdict

The core engineering foundation of `rust-firewall` (data plane, cryptography, Netlink, eBPF, TPM 2.0, HA, DNSSEC, PQC backups) is well engineered, **while the Web UI layer (`ui/gateway-ui`) initially lagged behind the backend** across five systemic areas (Stages 1–6 below are already completed):

1. **Full DOM wipe on state refresh (`notifyState() -> clearEl(root)`):** Background updates (SSE, 5s polling, toggle clicks) destroyed the active tab, dropped input focus, erased unsaved inline fields, and wiped one-time secrets/download buttons (mTLS keys and new admin TOTP secrets).
2. **Global `disabled` overwrite & broken safety flows:** `btn.disabled = readOnly` re-enabled all `.mutating-btn` controls on an Active node (causing `TypeError` crashes when reordering edge rules and bypassing `in_use` object deletion guards), while Four-Eyes (2-of-N) was split across two incompatible stores.
3. **Write-only CRUD "black holes":** Several entities (`OSPF Areas`, `BFD`, `RPKI`, `Prefix Lists`, `DNSSEC DS Anchors`, `management_auth.users`, `Bridge static_bindings`) could be added with `+`, with no table to view, edit, or delete them.
4. **Placeholder UI, JSON DTO mismatches & draft shown instead of live kernel state:** The dashboard rendered `workingConfig` instead of live policy/runtime data, and several tables (`Support Bundle`, `pwru`, `Kea DHCP Leases`, `Packet Simulator`, `BootSlotState`) read mismatched Rust API field names.
5. **Unexposed backend capabilities:** `Conntrack dump/kill`, `A/B Firmware UKI SlotManager`, `DR Backup Verify/Restore`, `nftrace`, `CryptoShred`, `bird_protocols`, `tc_rtt_samples`, and `ti_status` were already implemented in Rust crates but not yet surfaced in the Web UI.

> **Project Rule (English-Only & Strict CSP):** All UI text, labels, toasts, placeholders, HTML attributes, and comments in `ui/gateway-ui/` **must remain strictly in English**, with zero `.innerHTML`, zero inline styles, and zero external URLs — automatically audited during `just ui-build` by [bundle_assets.mjs](ui/gateway-ui/scripts/bundle_assets.mjs).

---

## 1. Critical Control Bugs, Crashes, State Loss, and Guard Bypasses

### 1.1. Global `btn.disabled = readOnly` Overwrote Logical Locks
- **Source:** [app.ts](ui/gateway-ui/src/app.ts#L817-L819) forcibly set `btn.disabled = readOnly` on every `.mutating-btn` after rendering, clearing local `disabled` attributes on Active nodes:
  - **`TypeError` crash on first/last firewall rule:** `Move up` / `Move down` ([policy_routing.ts](ui/gateway-ui/src/views/policy_routing.ts#L590-L620)) lacked bounds checks and wrote `undefined` into the rules array.
  - **Bypass of `in_use` object deletion protection:** [network_objects.ts](ui/gateway-ui/src/views/network_objects.ts#L1598-L1606) allowed deleting addresses, services, and groups referenced by active rules.
  - **Port Mirroring `+ Session`:** Opened a modal with empty `destinations` that silently failed on save.
  - **Drafts / Four-Eyes / Users locks:** Re-enabled frozen drafts, self-approval, and self-deletion controls.
- **RBAC & Switches:** Ignored `read_only` / `security_auditor` roles and failed to disable `.mutating-switch` toggles in Standby Read-Only mode; `.icon-btn:disabled` lacked disabled styling in `styles.css`.

### 1.2. Full DOM Wipe on Re-Render (`notifyState() -> clearEl(root)`)
Every `mutateConfig()`, `refresh*()`, SSE message, and 5-second poll triggered `clearEl(root)` across the entire active tab:
1. Rule search (`searchIn`) lost focus after a single keystroke.
2. Newly issued client mTLS certificates/keys (`.crt`/`.key`) vanished within ~5 ms when `refreshUsers()` re-rendered the tab.
3. Newly created admin one-time `totp_secret_base32` / `otpauth_uri` output was immediately wiped by `refreshUsers()`.
4. `HA Force-Promote` and `Propose Four-Eyes` output banners vanished immediately on refresh.
5. `Live Decisions` Filter AST fields reset on submit and every 5 seconds when `monitorPollTimer` passed a `null` filter.
6. Inline toggle clicks and background polling erased unsaved form inputs across Network, Routing, Security, VPN, and System tabs.

### 1.3. Split Four-Eyes (2-of-N) Stores
- The backend exposed two disconnected stores: **Store A** (`AuthManager.four_eyes_proposals` in RAM via `/api/v1/policy/four-eyes/propose` & `/approve`, with no list endpoint) and **Store B** (`MultiDraftStore` in `firewall-agent` via `GET /api/v1/drafts`, `/drafts/propose`, `/drafts/approve`).
- The main `Apply (Commit-Confirm)` button submitted to Store A while the approval queue displayed only Store B; `needFourEyes` checked `activePolicy?.four_eyes_required` instead of `appState.fourEyesActive`.

### 1.4. Page Reload (`F5`) Broke DPoP/DBSC Sessions and Lost Unsaved Work
- `p2KeyPairPromise` lived only in JS memory (not `IndexedDB`), so refreshing generated a new P-256 key with a mismatched RFC 7638 `jkt` (`401` on `verify_dpop_proof`), and `POST /api/v1/auth/dbsc/refresh` was not wired.
- Missing `beforeunload` dirty-state warning, missing URL hash routing (`#/section/subtab`), and candidate overwrites on `Rev #0` before first commit.

### 1.5. Additional Control, Validation & Security Defects
- **Silent port widening (`parsePortRanges` -> `ANY`):** Invalid ranges (`8080-8000`, `70000`, `https`) silently returned `[]`, turning port restrictions into `ANY`.
- **False-positive DBSC toast:** `completeDbscRegistration()` ignored `!regRes.ok` and displayed a green success toast on `401`/`403`.
- **Inverted Step-Up logic in `registerWebAuthnKey()`:** Conflicted with password/TOTP vs FIDO2 Step-Up rules, unconditionally requested COSE `alg: -49` (`ML-DSA-65`), and omitted `allowCredentials` in assertions.
- **Unpersisted `ntp.vrf` field**, broken `Discard` on `Rev #0`, non-functional PCAP `sni_suffix` filter (missing L7 SNI extraction), blind `Pin Statically -> Draft` on `bridge_profiles[0]`, hardcoded `lan -> wan` / `"tcp"` in `Rule -> Draft`, hardcoded `age1pq1` check ignoring `pqc_recipients_only`, `parseInt(...) || fallback` corrupting `0` values (`max_https_redirects`, `nfqueue`, `key_tag`), 20+ silent `return false` modal validations, unclickable `Revocations & Quarantine` card, unblocked submit on `!rep.valid`, uncleared login fields on sign-out, missing double-submit guards on async buttons, and unconfirmed preset/revision overwrites.

### 1.6. `policy-ir` Validation Traps in UI Controls
- `"any"` zone option in ACL rules (rejected with `ErrZoneNotFound`).
- `mirror_vlan` (RSPAN) and `erspan` hardcoded `null` fields (rejected with `ErrMirrorLoopOrForbidden`).
- Editable switches on locked security invariants (`default_intra_zone_deny`, `drop_ipv6_fragments_in_bridge`, `fail_closed_unreachable`).
- Adding `tenant_vrfs` without matching `InterfaceConfig (vrf_tenant)` (`ErrInterfaceNotFound`).
- Missing `vrf_table_id` (`250`/`251`) auto-fill for `vrf_mgmt`/`vrf_telemetry`.
- `rosenpass_peer_id` labeled optional despite fail-closed requirement when `rosenpass_enabled: true`.

---

## 2. Write-Only CRUD Gaps, Missing Controls & Schema Parity

### 2.1. Write-Only Entities (No View/Edit/Delete Table)
1. `OSPF Areas` (`dynamic_routing.ospf.areas`)
2. `BFD Profiles` (`dynamic_routing.bfd_profiles`)
3. `RPKI Validators` (`dynamic_routing.rpki.validators`)
4. `Prefix Lists` (`dynamic_routing.prefix_lists`)
5. `DNSSEC Trust Anchors (DS)` (`rust_recursor.trust_anchors_ds`)
6. `Declarative Admin Rules` (`management_auth.users`)
7. `Bridge Static DAI / NDP Bindings` (`bridge_profiles[].static_bindings`)

### 2.2. Missing Edit / Delete / Un-Revoke / Reject Actions
- **Port Mirroring Destinations & Sessions:** Rendered as two summary text lines with no table/Edit/Delete.
- **Missing `Edit` button:** `1:1 NAT`, `Routed NAT Pools`, `Inter-VRF Route Leaks`, `L2 Storm Control`, `BGP FlowSpec RX`, `Chrony NTP Servers`.
- **Users, FIDO2 & PKI:** Missing admin edit (`rotate_totp`, `cert_ttl_days`), FIDO2 key list/delete, and Client CA PEM download.
- **Emergency Revocation Overlay:** Add-only (no `Un-Revoke`, no TTL `expires_at_unix`, no `revoked_cert_x5t_s256`, no `uid` column on ACL rules).
- **Four-Eyes Queue & Revisions:** Missing Diff view and Reject/Cancel button on approvals; missing Revision Diff, Mark Golden, and Four-Eyes-compatible Rollback.

### 2.3. Ordering, Cloning, Disabling & Confirmation Guards
- Missing `Move Up/Down` on `PBR`, `DNAT`, `SNAT`, `1:1 NAT`; broken ACL reorder under active filter; missing `Enable/Disable` and `Clone`; one-click deletes without `openConfirmModal` (including toggling `BIRD 2` off); incomplete `in_use` checks and cascade renames; heuristic `DNAT -> + ACL` zone selection.

### 2.4. Missing Rust Schema Fields (`schema.rs`, `p1_schema.rs`, `p2_schema.rs`)
| Schema Section | Rust Fields Missing or Hardcoded in UI |
|---|---|
| `InterfaceConfig` | `proxy_neighbors[].require_unicast_route`, `erspan.version`, WireGuard fields on `kind === "wireguard"` |
| `BridgePortSecurityConfig` | `unknown_unicast_flood`, `mcast_flood`, `bcast_flood`, `fast_leave`, `learning_locked` |
| `RuleConfig` | `uid`, `destination_ipv6_suffix`, `prefix_from_interface`, `ah` protocol |
| `DNAT` / `1:1 NAT` / `PBR` | `sctp` in DNAT; `hairpin` (`zones`, `cross_vlan_snat`) in 1:1 NAT; `sctp`/`icmp`/`icmpv6`/`gre`/`esp`/`ah` in PBR |
| `DynamicRoutingConfig` | Multi-rule `PrefixList` (`seq`, `permit`, `ge`/`le`), full `OSPF` / `BGP` / `RPKI` / `BFD` flags, `allowed_tenant_vrfs` |
| `Mirroring` / `QoS` / `FlowSpec` | `preserve_inner_vlan`, multi-source interfaces, `sampling_ratio`, `ttl_secs`, `vrf_ct_zone`, `protocol`, `dst_port` |
| `IPS` / `RustRecursor` / `XdrPosture` | `handshake_max_packets`, `max_delegation_depth`, `max_ns_queries_per_level`, `pull_vrf`, `ssf_stream_id_node_a/b`, `poll_interval_sec`, `max_age_sec` |
| `Telemetry` / `ManagementAuth` / `WebGui` | Tap limits, `local_ram_topk_max_mb`, batch/rotate/header caps, `WebPortalConfig.enabled`, `allow_classic_ed25519_pubkey`, `WebGuiConfig.enabled` |

### 2.5. Raw Colon-Delimited Strings vs Structured Selectors
- Colon-delimited manual inputs for Floating VIPs, Gateway Group members, and QoS HTB classes; free-text fields instead of `<select>` populated from `hostInterfaces` / zones / objects / secrets; missing search/sort across tables; limited keyboard support in `Command Palette`.

---

## 3. Placeholders, Preset Issues, and Backend JSON DTO Mismatches

### 3.1. Dashboard Draft vs Live Kernel State
- [dashboard.ts](ui/gateway-ui/src/views/dashboard.ts) rendered KPIs, port tiles, and Posture from `workingConfig` instead of `activePolicy` + `runtime`, showed fake `wan0`/`lan0`/`dmz0` on `Rev #0`, lit XDP/IPS green prior to commit, flashed starter config on login, lacked live RX/TX/conntrack/SoftIRQ metrics, and lacked `Adopt NIC` on port tiles.

### 3.2. Placeholder Objects & Preset Bugs (`presets.ts`)
- `URL Objects (L7)` had no backend consumer and triggered `ErrObjectOsiBoundary` in L3/L4 rules; `Schedules` had only a manual `active` toggle without day/time/timezone windows.
- `createEnterprisePerimeterPreset` omitted SNAT/QoS on `wan1` and hardcoded external TI URLs under air-gap mode; `createDatacenterP2Preset` left dangling `dmz` references and empty recursor roots; `diffConfigSections` depended on JSON key ordering.

### 3.3. Rust <-> TypeScript JSON DTO Mismatches
| Component | Rust Backend DTO | Former UI Expectation | Visible Defect |
|---|---|---|---|
| **Support Bundle** | `SupportBundleManifestEntry { path, bytes, sha256_hex }`, `generated_at_utc` | `f.name`, `generated_at` | Blank filenames (`undefined`); stubbed 4-field bundle |
| **`pwru` Drop Tracer** | `PwruDropRecordDto { tstamp_ns, location_ptr, drop_reason }` | `ev.location_hex` | Blank `Kernel Location`; raw numeric `drop_reason` |
| **Kea DHCP Leases** | `DhcpLeaseRecord { ..., valid_lft_sec, option55_fingerprint }` | `valid-lft` / `valid_lft` | Always showed `TTL —s`, ignored `option55_fingerprint` |
| **Packet Simulator** | Full `EvaluationTrace` struct | `traceObj.steps` / `trace` | Empty `steps`, missing `draft_id`, VRF, Src Port, SCTP |
| **A/B Boot Slots** | `BootSlotState { active_slot, fallback_slot, pending_upgrade, tries_remaining, active_version, fallback_version, state_sha256_hex }` | `{ active_slot, standby_slot, pending_slot, boot_verified }` | Hid versions, fallback slot, and retry count |
| **Revocation Overlay** | `revoked_cert_x5t_s256` (singular), `revoked_key_ids`, `revoked_ct_labels` | `revoked_certs_x5t_s256` (plural) | Typo hid revoked certs, keys, and `ct_labels` |
| **HeavyKeeper Canvas** | Event counts in thousands + `per_core_softirq_delta_x10` (`0..100%`) | Shared Y-axis + fake `Active Revision` bar | Squashed SoftIRQ bars; blurry non-HiDPI canvas |
| **HA & PCAP** | Omitted `ha_status` when disabled; raw Unix timestamps | Showed `"ACTIVE"` / `"OK"` when `haRt == null`; raw timestamps/proto numbers | Misleading HA state; hardcoded `ttl=300s`/`64MiB` |

### 3.4. Telemetry, Audit, SSE & Unused Runtime Data
- `GET /api/v1/runtime/status` already exposed `dataplane.bird_protocols`, `tc_rtt_samples`, `down_wan_marks`, and `ti_status` unused by the UI.
- `GET /api/v1/metrics` hardcoded `nftrace_active: false`; `POST /api/v1/logs/decisions` did not yet ingest kernel ACL NFLOG group 10 events; `GET /api/v1/audit` started empty in RAM without loading `audit-epoch-*.jsonl`; SSE emitted only 4 local HTTP events.

### 3.5. CSS, Layout & Accessibility (`public/styles.css`, `src/dom.ts`)
- Nested `.card` inside `.card` in WireGuard; missing `:focus-visible` outlines on switches/buttons/tabs/tiles; `fieldWrap()` lacked `<label htmlFor>`; icon buttons lacked `aria-label`; modals lacked `aria-labelledby`/focus-trap/Enter submit; unformatted `<pre>` JSON dumps; crowded topbar; hidden `.sidebar-footer` at `<= 980px`; `.grid-2` overflow `< 375px`.

---

## 4. Phased Remediation & Feature Roadmap (8 Stages)

> Each stage is atomic, maps directly to Sections `1.1–3.5`, and passes `just ui-build`, `just check`, and `just test-unit`.

### Stage 1 (P0) — Render Core, `disabled`/RBAC & Resilient DPoP/DBSC/FIDO2 Sessions
- [x] **Render refactor (eliminate render-wipe):** Split `renderShellChrome()` and `renderActiveWorkspace()` with typed `StateTopic` + `queueMicrotask` batching so SSE, 5s polling, inline toggles, and refreshes update targeted slots without `clearEl(root)`.
- [x] **Preserve search & `Live Decisions` filters:** Re-render rules table only on search; store filter in `appState.decisionsFilter` with `Clear Filter` and poll propagation.
- [x] **Fix `disabled`, RBAC & `:focus-visible`:** Replace `btn.disabled = readOnly` with `syncMutatingControls()` (`dataset.logicalDisabled`, `read_only`/`security_auditor` enforcement, `.mutating-switch` lock on Standby, `HA Force-Promote` gated to `superadmin`/`break_glass`), add `bindAsyncButton()`, `.icon-btn:disabled`, and `:focus-visible`.
- [x] **Persistent DPoP/DBSC & WebAuthn:** Store non-extractable P-256 keypair in `IndexedDB` (`fw_gateway_p2`), wire `POST /api/v1/auth/dbsc/refresh`, check `regRes.ok`, pass `allow_credentials`, fix `registerWebAuthnKey()` Step-Up logic, and gate COSE `alg: -49` on `ctap23_mldsa65_enabled`.
- [x] **Navigation & session lifecycle:** Hash routing (`#/<section>/<subtab>`), `beforeunload` warning, accurate `isCandidateDirty()` / `Discard` on `Rev #0`, eliminate login starter flash, clear login inputs on sign-in/sign-out.

### Stage 2 (P0) — One-Time Secret Modals, Strict Port/`policy-ir` Validation & Preset Fixes
- [x] **One-time secret modals (`mTLS` & `TOTP`):** `openOneTimeSecretModal()` with Copy/Download and explicit acknowledgment.
- [x] **Strict parsers & explicit modal errors:** `parsePortRangesStrict()`, `parseIntOr()` preserving `0`, `showModalError()` replacing all silent `return false` paths, block `Submit` on `!rep.valid`.
- [x] **Handler guards:** Bounds checks in `Move up`/`Move down`, `useCount > 0` check on delete, `destinations.length === 0` check on Port Mirroring.
- [x] **Remove `policy-ir` traps:** Drop `"any"` zone, complete RSPAN/ERSPAN fields, lock security-invariant toggles, auto-sync `InterfaceConfig (vrf_tenant)` with `Tenant VRF`, enforce `vrf_table_id` `250`/`251`, require `rosenpass_peer_id` when enabled.
- [x] **Form & preset fixes:** Persist `ntp.vrf`, multi-recipient `age1pq1...`, fix `Rule -> Draft` and `Pin Statically -> Draft`, clickable `Revocations & Quarantine` card, confirmation before preset/revision overwrite, fixed `presets.ts` and key-order-independent `diffConfigSections`.

### Stage 3 (P0) — Unified Four-Eyes (2-of-N), JSON DTO Parity & Real `Audit` / `Support Bundle` / `PCAP`
- [x] **Unified Four-Eyes (`MultiDraftStore`) & Revisions:** Route `Apply` under `fourEyesActive` to `POST /api/v1/drafts` + `/propose`; add `POST /api/v1/drafts/reject` + visual Diff; add `POST /api/v1/revisions/{id}/mark-golden`, Revision `View/Diff`, and Four-Eyes-compatible `Roll Back`.
- [x] **Full `RevocationOverlayV1` lifecycle:** Add `cert_x5t_s256`, `key_id`, `POST /api/v1/policy/unrevoke`, TTL `expires_at_unix`, active revocation list with `Un-Revoke`, and `uid` column on ACL rules.
- [x] **Sync all 8 JSON DTOs:** Align `SupportBundle`, `pwru` (`location_ptr` + `SKB_DROP_REASON_*`), `DhcpLeaseRecord`, `EvaluationTrace`, `BootSlotState`, `RevocationOverlayV1`, standalone HA status, and PCAP timestamps/protocols/limits.
- [x] **Real `Support Bundle`, `Audit` & PCAP SNI:** Populate sanitized `GET /api/v1/diag/bundle`, load historical `audit-epoch-*.jsonl` and log all mutating API endpoints, extract TLS/QUIC ClientHello SNI in `extract_meta_from_eth_frame`, and expose full `FilterAst` controls.

### Stage 4 (P0/P1) — Close All 8 Write-Only CRUD Gaps, `Edit`/`Confirm`/`in_use` & Full Schema Parity
- [x] **Close 8 write-only CRUD entities:** Full Add/Edit/Delete tables for `OSPF Areas`, `BFD Profiles`, `RPKI Validators`, `Prefix Lists`, `DNSSEC DS Anchors`, `management_auth.users`, `Bridge static_bindings`, and `Port Mirroring Destinations & Sessions`.
- [x] **Missing `Edit` & Admin/FIDO2/PKI controls:** Add `Edit` for `1:1 NAT`, `Routed NAT Pools`, `Inter-VRF Route Leaks`, `L2 Storm Control`, `BGP FlowSpec RX`, `Chrony NTP`, and live admins (`rotate_totp`, `cert_ttl_days`); FIDO2 key list/delete and Client CA PEM download.
- [x] **Delete confirmation, `in_use` graph & rule controls:** `openConfirmModal` on all deletions and `BIRD 2` disable; expanded `in_use` checks and cascade rename; fixed filtered ACL reorder; `Move Up/Down` on `PBR`/`DNAT`/`SNAT`/`1:1 NAT`; `Clone`; rule `enabled` toggle; smart `DNAT -> + ACL`.
- [x] **Full Rust schema parity (§2.4):** Surface all omitted schema fields across modals and forms.

### Stage 5 (P1) — Live Dashboard (`activePolicy` + `runtime`), RX/TX History & `Adopt NIC`
- [x] **Live Dashboard:** Bind KPIs, port tiles, and Posture strictly to `activePolicy` + `runtime` + `hostInterfaces`; display `Rev #0` and `dev_mock` accurately; clickable port tiles with **`Adopt NIC`**.
- [x] **Interface telemetry & HiDPI charts:** `GET /api/v1/telemetry/interfaces` ring buffer (RX/TX bps/pps, speed/duplex/carrier), real counters in `/api/v1/metrics`, traffic sparklines, and separate HiDPI `HeavyKeeper Top-K` and `Per-Core SoftIRQ %` canvases.

### Stage 6 (P1) — Exposing Existing Rust Backend Subsystems in Web UI
- [x] **Live Conntrack Explorer & Session Kill:** `GET /api/v1/runtime/conntrack` + `POST /api/v1/runtime/conntrack/kill` and `Active Sessions` tab.
- [x] **Signed UKI A/B Firmware Update UI:** Surface `SlotManager` (`/api/v1/system/update/uki`, `/stage`) with versions, `tries_remaining`, and slot switching.
- [x] **DR Backup Verify & Restore Wizard:** `/api/v1/backup/verify` and `/api/v1/backup/restore` with FIDO2 Step-Up, diff preview, and RMA NIC remapping.
- [x] **`nftrace` & Emergency `CryptoShred`:** Wire `EnableNftrace`/`DisableNftrace` in Diagnostics and `AgentRequest::CryptoShred` with FIDO2 Step-Up.
- [x] **Runtime visibility & live VPN (`WireGuard`/`IPsec`):** Surface `bird_protocols`, `tc_rtt_samples`, `down_wan_marks`, `ti_status`, and `GET /api/v1/runtime/vpn` (`WG_CMD_GET_DEVICE` + VICI `list-sas`), key generator, secret uploader, and client `.conf` / SVG QR export.

### Stage 7 (P2) — Commercial-Grade NGFW Product Features
- [ ] **Rule Hit Counters & Unused Rules:** `NftExpr::Counter` + userdata ID in `nft_compiler.rs`, `NFT_MSG_GETRULE` -> `GET /api/v1/runtime/rule-counters`, hit counters and unused-rule filter.
- [ ] **Unified Live Log Tail:** Route kernel ACL verdicts (`NFLOG` group 10) and DAI alerts into `SecurityEventRing`, expand SSE, add quick actions (`Filter`, `Revoke`, `Simulate`, `Export CSV/JSON`).
- [ ] **Local Kea DHCPv4/v6 Server + ARP/NDP/Bridge FDB:** Kea pools/reservations (`list_leases6`, `delete_lease4`) and live `RTM_GETNEIGH` (`AF_INET`/`AF_INET6`/`AF_BRIDGE`) tables.
- [ ] **Full `Schedules` & L7 Profiles:** Days-of-week/hours/timezone schedules; bind `Domain`/`URL Objects` to L7 Guard / Protective DNS.
- [ ] **Extended Diagnostics (Looking Glass):** Traceroute / MTR, DNS/DNSSEC recursor probe, kernel route/rule viewer (`RTM_GETROUTE`/`RTM_GETRULE`), and safe BIRD Looking Glass.

### Stage 8 (P2) — UX Redesign (Slide-Over Drawers), Zone Policy Matrix / SVG Topology & A11y
- [ ] **Slide-Over Drawers & Structured Builders:** `openDrawer()` with `Basic / Advanced` and focus-trap; structured editors replacing colon-delimited DSLs and `<select>` bound to real NICs/zones/objects.
- [ ] **Inter-Zone Policy Matrix & SVG Topology:** Interactive `Ingress x Egress Zone` matrix above the ACL table and pure SVG topology map compliant with Strict CSP.
- [ ] **Search, Keyboard Navigation & A11y:** Search/sort across all tables, keyboard `Command Palette`, `<label htmlFor>`, `aria-label`, `role="dialog"` + focus-trap, compact Topbar, and responsive `<= 980px` / `< 375px` layouts.
