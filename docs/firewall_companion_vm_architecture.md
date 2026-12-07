# Isolated Telemetry Relay Architecture (`Companion VM` in `vrf-telemetry`), Zero-Inbound / Push-Only Model, and External AAA/NAC Plane

**Status:** Architectural addendum (strict model, Revision 33) to [ARCHITECTURE.md](ARCHITECTURE.md)  
**Related Documents:** [CHANGELOG.md](CHANGELOG.md), [future_extensions_architecture.md](future_extensions_architecture.md)  
**Date:** December 2, 2026

---

## 1. Objective and Core Architectural Decision

The core firewall image is designed as a **minimal immutable appliance** (`Debian Stable 13 trixie`, `Linux 6.12 LTS`, `Rust`, pure-Rust Netlink/`nftables`, `UKI + dm-verity`, `Zero-Shell` invariant). Embedding heavy log collectors, columnar databases, `FreeRADIUS`, `net-snmp`, `zabbix-agent`, and web analytics directly on the gateway destroys the minimal Trusted Computing Base (`TCB`), violates `Zero-Disk-Write`, and couples packet-path security updates to auxiliary service CVEs.

At the same time, placing critical security systems (`PKI`/`OpenBao`, `802.1X FreeRADIUS/NAC`, revocation keys, or host auto-isolation credentials) inside an untrusted `Companion VM`—or exposing an inbound API from it to the firewall—would create a fatal privilege-escalation vector. Therefore, `rust-firewall` adopts a **strictly unidirectional telemetry relay architecture inside an isolated `vrf-telemetry` domain**.

### Adopted Pattern: Minimal Immutable Firewall + Telemetry-Only Companion VM (`vrf-telemetry`)

1. **Dedicated `vrf-telemetry` network plane (`Zero Inbound`, isolated from `vrf-mgmt`) and ban on hypervisor channels.**
   * `Companion VM` is separated from administrative `vrf-mgmt` into a dedicated isolated **`vrf-telemetry` (`table_telemetry = 251`, RPDB `pref 105`, `forwarding = 0`)** and a separate VLAN / `Isolated PVLAN`: compromising `Companion VM` provides zero network visibility into administrator workstations, `Management API`, `IdP`, `OpenBao`, or `NAC`.
   * On the firewall, **all inbound ports from `Companion VM` are closed** (`100% drop` in `filter_input` for `ct state new`). All telemetry connections are **strictly outbound** from the gateway (`Firewall-Initiated`).
   * When co-located on the same hypervisor, `AF_VSOCK`, shared filesystems (`virtio-fs`, `9p`), and shared memory (`ivshmem`) between the firewall VM and `Companion VM` are **strictly prohibited** — communication runs exclusively over standard `virtio-net` inside `vrf-telemetry`.
2. **Simplified unidirectional `Push-Only` transport (`HTTP/1.1 keep-alive mTLS`, `204 No Content`, no HTTP/2, no TLS Session Tickets).**
   * To avoid exposing a complex bidirectional `HTTP/2` frame multiplexer (`SETTINGS`/`PING`/`WINDOW_UPDATE`/`CONTINUATION`) on the gateway, `firewall-telemetry` sends batches every **`5` seconds** as single sequential requests over a persistent **`HTTP/1.1 keep-alive` connection over `mTLS` (`TLS 1.3`, hybrid `X25519MLKEM768`, `TLS Session Tickets` disabled)** with forced TCP/TLS session rotation every `15` minutes (re-checking CRL/certificates), or unidirectional `IPFIX` datagrams over `WireGuard`.
   * The sole permitted success response is **`HTTP/1.1 204 No Content` (`0` body bytes, no `Transfer-Encoding`, no non-zero `Content-Length`)**. The Rust client reads **at most `1024` bytes** of headers with a hard **`1–2` second** timeout; any other status, body payload, or header overflow immediately tears down the socket (`close`/`RST`) and reconnects on the next batch.
   * `Companion VM` runs only telemetry ingestion, indexing, and routing services: the Rust router **`Vector`** (pre-SIEM noise filtering + **Security Data Lake** `S3/Iceberg OCSF Parquet` sink), optional local storage (**`ClickHouse` / `DuckDB` + `VictoriaMetrics` / `VictoriaLogs`**), RAM-cached **`snmp-bridge` (`SNMPv3`)**, and **`notification-router`** (outbound operational alerts with short-lived webhook credentials — `0` secrets stored on the gateway).
3. **Externalizing `PKI / OpenBao`, `IdP / Posture Authority`, and `802.1X NAC` from the untrusted `Companion VM` to the protected security plane.**
   * Enterprise `IdP`, `PKI` (`step-ca`), secret store **`OpenBao`**, and **`802.1X NAC` (`RadSec + EAP-TLS`)** are **never hosted on the untrusted `Companion VM`** — they run on hardened security/management infrastructure nodes.
   * The firewall fetches `JWKS`, per-node **`OpenID SSF/CAEP`** streams, and the hybrid-signed **`Ed25519 + ML-DSA-65` `Signed Revocation & Posture Feed`** **directly** from the trusted `IdP / Posture Authority` over `vrf-mgmt` (never cached or mirrored on `Companion VM`), verifying the cryptographic envelope signature **before** invoking any JSON parser.
4. **Isolation of `Admin API` (`vrf-mgmt`) and `Split Web GUI`.** Inbound `Management API` is reachable exclusively in `vrf-mgmt` (`P0/P1` baseline: mandatory `mTLS` in `rustls` before HTTP routing, `Device-Bound FIDO2` `CTAP 2.1` `BE=0`/`BS=0`/`UV=1`, session/token binding to client certificate thumbprint `RFC 8705 x5t#S256`, `Step-Up FIDO2` + `Four-Eyes`, autonomous `Break-Glass` via serial console and `OpenSSH sk-ed25519` without DNS/`step-ca` dependency). Local `gateway-ui` and analytical `companion-ui` are isolated on separate origins with distinct OIDC `client_id`/`aud` (`0` reverse-proxy/`iframe`).
5. **No autonomous blocking feedback loop from `Companion VM` and separation of adjacent products.** `Companion VM` has zero write permissions to `MISP`/`Posture Authority`, cannot trigger EDR host isolation directly, and cannot inject firewall blocks (`edr-xdr-bridge` forwards enriched `OCSF` cards to external `SIEM / SOAR` strictly in `alert_and_enrich` / `propose_only` mode). Standalone adjacent products (`Mail Security Gateway + CDR/Sandbox`, DMZ `WAF & AI/MCP Gateway`, and external `AI-SOC`) are documented separately in [future_extensions_architecture.md](future_extensions_architecture.md).

---

## 2. Interaction Architecture (`vrf-telemetry` vs `vrf-mgmt`)

```mermaid
flowchart LR
    subgraph FW["Firewall Appliance (Immutable UKI + dm-verity, Zero-Disk-Write)"]
        DP["Data Plane<br/>nftables / conntrack / nf_flowtable + firewall-l7-guard"]
        CP["Rust Control Plane<br/>Policy Guard, Reconciler, Signed Revision Ring"]
        TEL["firewall-telemetry (Rust)<br/>Split-Path L7 Tap (<=12 pkt / <=12 KB, snaplen>=MTU)<br/>+ Suricata EVE (unix_stream) + HeavyKeeper Top-K"]
        PUSH["Outbound Push Exporter (vrf-telemetry, table 251)<br/>HTTP/1.1 keep-alive mTLS (15m rotate, no tickets)<br/>204 No Content (0 B body), hdr <= 1024 B, 5s"]
        AUTH["Direct Trust Client (vrf-mgmt, table 250)<br/>OIDC JWKS, per-node OpenID SSF/CAEP,<br/>Direct Ed25519+ML-DSA Posture/Revocation Pull"]
        ADMIN["Local Web UI (gateway-ui, 0 Node.js) + Admin API (vrf-mgmt)<br/>mTLS before HTTP + CTAP 2.1 FIDO2 + RFC 8705 x5t#S256<br/>Break-Glass Serial + SSH sk-ed25519"]

        DP <-->|"Pure-Rust Netlink"| CP
        DP -->|"nfnetlink_log + ctnetlink"| TEL
        TEL --> PUSH
        CP --> PUSH
        CP <--> AUTH
        CP <--> ADMIN
    end

    subgraph COMP["Companion VM (Untrusted Relay in vrf-telemetry / Isolated PVLAN, 0 PKI/CA Secrets)"]
        COL["telemetry-receiver + Vector (Rust)<br/>OCSF/OTLP Push, SIEM Noise Filtering,<br/>VictoriaLogs/VictoriaMetrics + S3/Iceberg Parquet"]
        NOTIF["notification-router<br/>Email / Webhook / PagerDuty / Chat<br/>(0 tokens on firewall)"]
        SNMP["snmp-bridge<br/>SNMPv3 from RAM Cache"]
        L7A["l7-flow-analytics (opt.)<br/>ClickHouse / DuckDB+Parquet,<br/>App-ID/ETA + deterministic UEBA-lite"]
        XDR["edr-xdr-bridge (Alert/Enrich Only)<br/>OCSF Enrichment for External SIEM/SOAR<br/>(0 auto-isolation or MISP/IdP write rights)"]
        CUI["companion-ui (Separate Origin & OIDC aud)<br/>Historical Log Explorer, Long-Term Metrics,<br/>L7/App-ID/UEBA Reports (0 iframe/proxy)"]
        COL --> SNMP
        COL --> NOTIF
        COL --> CUI
        COL --> L7A
        L7A --> XDR
        L7A --> CUI
    end

    subgraph TRUST["Protected Security & Management Plane (Outside Companion VM!)"]
        IDP["Trusted IdP / step-ca / OpenBao / Posture Authority<br/>HSM/TPM Ed25519 + ML-DSA-65 Keys,<br/>per-node SSF/CAEP streams"]
        NAC["Dedicated 802.1X NAC (RadSec TCP/2083 + EAP-TLS)<br/>PacketFence / FreeRADIUS / Kanidm"]
        SOAR["External SIEM / SOAR / EDR / S3 WORM<br/>Host Containment & IoC Publication Decisions"]
    end

    SW["Wi-Fi APs / 802.1X Switches"]
    NMS["Zabbix / Legacy NMS"]
    ADM["Administrator / Security Auditor (Mgmt VLAN)"]

    PUSH -->|"1. Unidirectional Push (vrf-telemetry, 5s)<br/>HTTP/1.1 mTLS, 204 No Content (hdr <= 1024 B, 0 inbound)"| COL
    AUTH -->|"2. Direct Pull (vrf-mgmt, bypassing Companion VM!)<br/>Verify Ed25519+ML-DSA BEFORE JSON parsing"| IDP
    COL -->|"3. OCSF Parquet + Hash-Chain Audit"| SOAR
    XDR -->|"4. Enriched OCSF Alerts (propose_only)"| SOAR
    NMS <-->|"SNMPv3 / Zabbix Cache Polling"| SNMP
    SW <-->|"802.1X / RadSec (direct, bypassing FW & Companion VM)"| NAC
    NAC <-->|"OIDC / PKI"| IDP
    SOAR -->|"Host Risk / Approved Quarantine"| IDP
    ADM -->|"Inbound Admin API / gateway-ui (vrf-mgmt)"| ADMIN
    ADM -->|"Separate Origin/OIDC aud (noopener)"| CUI
```

---

## 3. Why Push-Only in `vrf-telemetry` Beats an Inbound API (Threat Model)

### 3.1. Common Firewall Compromise Vectors and Mitigations

| Attack Vector | Risk Under Weak Isolation | Neutralization in Revision 33 |
|---|---|---|
| **PKI/NAC secret theft via log collector compromise** | Co-locating `OpenBao` or `FreeRADIUS` on the same VM as telemetry parsers and `ClickHouse` | **`OpenBao`, `PKI`, and `802.1X NAC` are physically externalized** from `Companion VM` into the protected security plane |
| **Lateral movement from `Companion VM` into `vrf-mgmt`** | Shared Mgmt VLAN lets a compromised VM probe `Admin API`, `IdP`, and admin workstations | `Companion VM` is confined to **`vrf-telemetry` (`table 251`) / `PVLAN`** with no route to `vrf-mgmt`; `AF_VSOCK`/`virtio-fs`/`ivshmem` are prohibited |
| **Malicious server attack on client HTTP/2 or TLS stack** | Rogue receiver sends infinite `HTTP/2 SETTINGS/CONTINUATION` frames or oversized `NewSessionTicket` | Uses **`HTTP/1.1 keep-alive` with `Session Tickets` disabled** (15m rotation), accepting strictly **`204 No Content` (`0` body bytes, headers `<= 1024 B`, `1–2s` timeout)**; any violation drops the socket |
| **Tampering / replay of cached revocation feed** | Caching `Posture/Revocation` on `Companion VM` or parsing JSON prior to signature verification | Gateway pulls directly from `IdP / Posture Authority` over `vrf-mgmt` and verifies **`Ed25519 + ML-DSA-65` before JSON parsing** |
| **Rogue auto-blocking via compromised XDR bridge** | Compromised `edr-xdr-bridge` isolates servers in EDR or pushes fake IoCs into `MISP -> Firewall` | `Companion VM` operates strictly in **`alert_and_enrich` (`propose_only`)** mode with zero EDR isolation keys and zero write access to live firewall feeds |

### 3.2. Read-Only (`view`) Inbound API vs. Push-Only (`Zero Inbound`)

| Criterion | Inbound Read-Only API (`view`) | **Push-Only in `vrf-telemetry` (Strict Model)** |
|---|---|---|
| Inbound ports on firewall from `Companion VM` | At least 1 open TCP port | **0 open ports** (`100% drop` in `filter_input`) |
| Reachability to `vrf-mgmt` admin network | Shared management plane | **Complete isolation** (`table 251` vs `table 250`) |
| Branch gateway behind NAT / CGNAT | Requires port forwarding or reverse tunnel | **Works out of the box** via outbound `WireGuard` + `HTTP/1.1 mTLS` |
| Impact of full `root` compromise of `Companion VM` | Reconnaissance, secret exposure, API attack surface | At worst, loss of external monitoring graphs with immediate local `TELEMETRY_CHANNEL_LOST` alert |

### 3.3. Software Data-Diode Invariants on the Firewall

1. **Strict `HTTP/1.1 204` + Response Header Cap (`<= 1024 B`, `0` body bytes):** The outbound Rust push client maintains a `keep-alive` `mTLS` connection (`TLS 1.3`, `X25519MLKEM768`, no `Session Tickets`, 15m reconnect), emits a batch every `5s`, accepts **strictly `HTTP/1.1 204 No Content`** with `0` body bytes inside a `<= 1024 B` header buffer (`1–2s` timeout), and immediately resets the socket on any body, `Transfer-Encoding`, or overflow. No HTTP/2 multiplexer or JSON/Protobuf response parser is exposed to `Companion VM`.
2. **Allowlisted Export Schema:** Exported metrics, service logs (`Storage=volatile` after `Secret Redactor` + `XSS/ANSI Sanitizer`), firewall decisions, `OCSF DNS Activity (4003)`, `L7-Enriched Flow` metadata (`<= 12` packets / `<= 12 KiB`, `Community ID v1`, `SNI`, `QUIC v1/v2 SNI`, `JA4+`, `SPLT`, `ctnetlink` counters), and `Suricata EVE` transactions (`unix_stream`) are statically typed. Rule configs, secrets, and full packet payloads are physically inaccessible to `firewall-telemetry`.
3. **Opaque Push-Only Relay for Encrypted Auto-Backups (Optional):** When relaying backups through `Companion VM`, the gateway transmits a **two-layer PQC container**: an inner canonical `Signed Restore Bundle` (`cluster_id`, `node_id`, `security_epoch`, `backup_generation`, hybrid `Ed25519 + ML-DSA-65` signature) wrapped in standard **`C2SP age v1.3+`** encrypted to an offline **`mlkem768x25519` (`age1pq1...`)** public key. Neither `Companion VM` nor the firewall holds the offline decryption key `AGE-SECRET-KEY-PQ-1...`.
4. **Direct Trust Plane Bypassing `Companion VM`:** All authentication, revocation, and quarantine streams (`JWKS`, per-node `OpenID SSF`, `Signed Posture & Quarantine Feed`, `TI/EDL`) flow directly into the gateway from trusted authorities over `vrf-mgmt` / protected `OUTPUT`.
5. **Forward-Secure Cryptographic Audit Chain (`Hash-Chain`):** Each audit record includes a monotonic `boot_epoch` (from `TPM NV`), length-prefixed canonical encoding, **`HMAC-SHA256`** key ratcheting ($M_n = \text{HMAC-SHA256}(K_n, \texttt{0x01} \parallel H_n)$, $K_{n+1} = \text{HMAC-SHA256}(K_n, \texttt{0x02} \parallel \text{be64}(n))$ with immediate `zeroize` of $K_n$ in RAM), and signed `dropped_count` checkpoints on ring overflow — preventing undetected tampering or deletion on `Companion VM`.

---

## 4. Authentication Plane (AAA / NAC) and Direct Revocation Delivery

Embedding **FreeRADIUS** on either the firewall or the untrusted `Companion VM` is **excluded**:

### Plane A: Administrators, ZTNA/WireGuard, and Non-Human Identities (`NHI`)

* **Management Portal Protection (`Web UI / Management API / CLI` in `vrf-mgmt`):** Mandatory **`mTLS`** in `rustls` before HTTP routing (from external corporate PKI or the built-in TPM-backed `Management Client CA`) or optional `standard_mfa_restricted_ip` with strict single-factor password prohibition (`ERR_SINGLE_FACTOR_FORBIDDEN`); `P0/P1` baseline **`Device-Bound FIDO2` (`WebAuthn` / `CTAP 2.1`, `BE=0, BS=0, UV=1`, `AAGUID allowlist`)** + session/token binding to client certificate thumbprint **`RFC 8705` (`x5t#S256`)** (plus optional `W3C DBSC`, `RFC 9449 DPoP`, and `CTAP 2.3 ML-DSA`); `Cryptographic Action Binding` (`Step-Up FIDO2` + `Four-Eyes 2-of-N`); configurable Web/SSH ports with **`Dual-Bind Commit-Confirm`**, separate `allowed_cidrs` allowlists, and per-channel `users[].allowed_channels`; hardened Debian 13 `OpenSSH 9.9+` (`disabled` / `break_glass_only` / `cli_enabled`, `_fwcli` + `ForceCommand firewall-cli`, `PerSourcePenalties on`, `OpenSSH CA` and `sk-ed25519`, zero passwords or `/bin/sh`) and autonomous `UART` console.
* **Symmetric Protection of `Companion VM` (Debian 13):** System `sshd` listens only on a configurable port in the admin allowlist (`allowed_cidrs`), with `PasswordAuthentication no`, `PerSourcePenalties on`, and `OpenSSH CA` or `sk-ed25519`/`ed25519` keys; `companion-ui` enforces configurable HTTPS port, `allowed_cidrs`, mandatory OIDC + MFA with explicit group allowlist (`net_ops`/`security_auditor`), and zero single-factor passwords.
* **Lean Local & Cloud `NHI`:** Intra-appliance IPC uses kernel `SO_PEERCRED` on UNIX sockets (no local `SPIRE` agent); cloud backup uploads to `S3 WORM` use `OIDC Workload Identity` / client `mTLS`. External integration secrets (`SIEM`/`SOAR`/`IdP`) are managed in centralized **`OpenBao`** inside the protected security plane (outside `Companion VM`).

### Plane B: L2 Wi-Fi and Switch Port Access (`802.1X / RadSec`)

| Deprecated Practice (Forbidden) | Target Standard | Rationale |
|---|---|---|
| RADIUS over `UDP/1812` (MD5 + shared secret) | **RadSec (RADIUS over TLS 1.3, `TCP/2083`)**; legacy UDP requires `require_message_authenticator = yes` + `limit_proxy_state = yes` | Mitigates **Blast-RADIUS (`CVE-2024-3596`)** and attribute interception |
| `PEAP / MSCHAPv2` (username + password) | **EAP-TLS** (short-lived client certificates via MDM / SCEP / EST) | Phishing-resistant, eliminates credential/hash theft |
| `FreeRADIUS` on firewall or `Companion VM` | Dedicated hardened **NAC** server (`PacketFence`, `FreeRADIUS`, `Kanidm`, `Cisco ISE`) in the security plane | APs and switches talk directly to NAC; telemetry compromise cannot affect network admission |

### Direct Forced Access Revocation (`OpenID SSF/CAEP` & `Signed Posture Feed`) Bypassing `Companion VM`

1. The trusted **`IdP / Posture Authority`** maintains an **independent `OpenID SSF` stream per HA node** (`stream_node_a`, `stream_node_b` — avoiding the `RFC 8936 ack` race where `Active` would dequeue events before `Standby` reads them) and publishes a **`Signed Revocation & Posture Feed`** signed with hybrid **`Ed25519 + ML-DSA-65`** (HSM/TPM backed).
2. Each firewall node **independently pulls over `vrf-mgmt`** (every `5–10s`, bypassing `Companion VM`), while `Active` also replicates `Revocation Overlay` updates to `Standby` via `HA Sync`.
3. The `Rust Control Plane` **verifies the binary `Ed25519 + ML-DSA-65` signature on the raw envelope first** (before JSON deserialization), validates `issued_at`/`max_age`, strictly increasing `monotonic_sequence`, `Never-Block Allowlist`, and `max_quarantine_percent`, then atomically updates `@revoked_*` / `@posture_*` and terminates active flows via `IPCTNL_MSG_CT_DELETE`.

---

## 5. Module Placement and Traffic Direction Matrix

| Module / Function | Hosting Plane | Connection Initiator | Inbound Ports on Firewall | Notes |
|---|---|---|---|---|
| **Packet filtering, NAT, WireGuard, `firewall-l7-guard` + opt. `Suricata 8+`, `BIRD 2`, `firewall-dns-proxy` -> `Unbound` (`127.0.0.1`), Kea, `firewall-telemetry`** | **Firewall Appliance** | Local pure-Rust Netlink / UNIX sockets (`SO_PEERCRED`) | Normal transit, local DNS (`UDP/TCP/DoT`), VPN | Autonomous `Data/Control Plane`, strict `Zero-Disk-Write` (`HeavyKeeper` `32–64 MiB` RAM, `Suricata EVE` over `unix_stream`, `Community ID v1`; `Unbound` on `127.0.0.1`) |
| **Telemetry relay, SIEM Router & Log Store (`Vector` + opt. `VictoriaLogs`/`VictoriaMetrics`/`ClickHouse`)** | **Companion VM** (isolated `vrf-telemetry` / `PVLAN`) | **Firewall -> Companion VM** (`HTTP/1.1 mTLS`, no session tickets, `5s` interval) | **0** | Response read capped at `<= 1024 B`; `Vector` filters SIEM noise, writes `OCSF Parquet` to `S3/Iceberg`, and feeds `Log Explorer` with `Hash-Chain` verification |
| **SNMP (`SNMPv3` MIBs) & Zabbix** | **Companion VM** (`snmp-bridge`) / Zabbix Server | **Firewall -> Companion VM** (`Push-Only`) | **0** | `UDP/161` open on `Companion VM` only; all `snmpbulkwalk` queries served from RAM cache |
| **Operational Alerts (`Alert & Notification Router`)** | **Companion VM** (`notification-router`, rootless) | **Firewall -> Companion VM** (`Active Alerts`); **Companion VM -> SMTP/Webhook/Chat** | **0** | Alert deduplication & routing (`PKI Expiry`, `LAG`, `conntrack`, `NVMe wear`, `SYSCTL_DRIFT`, `RUNTIME_TAMPER`); `0` notification tokens on firewall |
| **SIEM/SOAR Signal Enrichment (`edr-xdr-bridge`, `P1`)** | **Companion VM** (`alert_and_enrich` / `propose_only`) | **Firewall -> Companion VM** (`Push-Only OCSF`); **Companion VM -> external SIEM/SOAR** | **0** | Enriches events with host context; holds **zero** EDR auto-isolation keys, `Posture Authority` keys, or direct `MISP`/gateway write rights |
| **Enterprise `IdP`, `PKI` (`step-ca`), `OpenBao` & `Posture Authority`** | **Protected Security / Mgmt Plane** (outside `Companion VM`!) | **Firewall -> IdP/Posture Authority** (direct Pull over `vrf-mgmt`) | **0** | Per-node `OpenID SSF/CAEP` streams, `Ed25519 + ML-DSA-65` verified before JSON parsing, `0` trust in `Companion VM` |
| **`802.1X / RadSec NAC` Server** | **Protected Security Plane** (outside `Companion VM`!) | **AP/Switches <-> NAC** (`RadSec TCP/2083`) | **0** | Full separation of L2 network admission from telemetry collection |
| **Encrypted Auto-Backup Relay (opt.)** | **Companion VM** (`backup-relay`) or direct `OIDC Workload Identity -> S3 WORM` | **Firewall -> Relay / S3 WORM** (`Push-Only`) | **0** | Both nodes (`Active` & `Passive`) push two-layer containers: inner `Signed Restore Bundle` (`Ed25519 + ML-DSA-65`) + outer `C2SP age v1.3+` (`age1pq1...`); decryption key kept offline |
| **Analytical Web UI (`companion-ui`)** | **Companion VM** (separate Origin) | **Admin / Auditor -> Companion VM** (configurable HTTPS port, `allowed_cidrs`, separate OIDC `client_id`/`aud` + MFA) | **0** | Historical `Log Explorer`, long-term metrics, `L7`/`UEBA-lite` reports; OIDC group allowlist (`net_ops`/`security_auditor`), no single-factor passwords, no reverse-proxy/`iframe`/shared cookies; host `OpenSSH 9.9+` key/CA-only |
| **Local Web UI (`gateway-ui`), CLI (`Admin API`) & Diagnostics (`firewall-diag`)** | **Firewall Appliance** (read-only `dm-verity`, `0` bytes `Node.js`) | **Admin -> Firewall** (`vrf-mgmt`, separate `allowed_cidrs` & configurable ports) | `vrf-mgmt` only (`mTLS` before HTTP + `OpenSSH` `_fwcli` `disabled`/`break_glass_only`/`cli_enabled`) | `CTAP 2.1 FIDO2` + `RFC 8705 x5t#S256` (or built-in TPM `Management Client CA`), `Dual-Bind` port changes, `HSTS`/`COEP`/`CSP`, Multi-Draft `Staging` -> `Commit-Confirm`, per-channel `users[].allowed_channels`, `0` access from `vrf-telemetry` |
| **Adjacent External Products (`Mail VM`, `DMZ WAF & AI/MCP Gateway`, `AI-SOC`)** | **Dedicated External Nodes** | See [future_extensions_architecture.md](future_extensions_architecture.md) | **0** | Completely excluded from both the firewall image and base `Companion VM` |

### 5.1. L7 Flow Analytics on Companion VM (`l7-flow-analytics`)

Offloading historical L7 analytics to `Companion VM` preserves the firewall's minimal TCB and `Zero-Disk-Write` guarantee:

* **Two columnar storage profiles:** `ClickHouse` with `Materialized Views` for medium/large networks (`7–14` days raw flows, `6–12` months aggregates), or compact `DuckDB + Parquet` / `VictoriaLogs` + `VictoriaMetrics` for smaller deployments.
* **Host Entity Resolution:** Combines `pre-NAT src_ip`, `Kea DHCP` lease metadata (`hostname` + `Option 55`), `ARP/OUI`, and `ZTNA` roles received via the unidirectional Push stream (and optionally read-only external NAC logs from SIEM) with zero callbacks to the firewall.
* **Hybrid `App-ID`, Passive Crypto Audit (`TLS 1.0/1.1` & cleartext `TLS 1.2` certs), `ETA` (`SPLT` + `JA4+`), and Deterministic `UEBA-lite`:** Classifies traffic with explicit `app_confidence` and detects anomalies (`Shadow IT`/`Shadow AI`, `Exfiltration Ratio`, `New Server Egress`, `Internal Fan-Out`, `Periodic Beaconing`, `Sigma`/SQL rules over `Suricata EVE` correlated via `Community ID v1`), forwarding enriched alerts strictly to external `SIEM / SOAR`.
* **Privacy & RBAC (`GDPR` / local privacy compliance):** `net_ops` sees only anonymized VLAN/application/network-quality aggregates; per-user histories are restricted to **`security_auditor` (+ `WebAuthn MFA`)** with immutable remote audit logging.

### 5.2. Runtime Security Model and Strict `edr-xdr-bridge` Boundaries

* **Strict `alert_and_enrich` (`propose_only`) mode for `edr-xdr-bridge`:** Even under full `Companion VM` compromise, an attacker cannot trigger mass server isolation or poison firewall blocklists — `edr-xdr-bridge` holds zero credentials for EDR containment, `Posture Feed` signing, IdP `SSF/CAEP`, or `MISP` publication. Containment and IoC publication decisions occur strictly in external `SOAR / SOC` subject to `Endpoint Never-Isolate Allowlist`.
* **Split Runtime Protection (`Appliance` vs `Companion VM`):**
  * Immutable **Firewall Appliance**: `UKI + dm-verity`, TPM `LUKS2` on `/var`, `noexec,nosuid,nodev`, and `AppArmor`/`Landlock`/`seccomp` (`APPLIANCE_RUNTIME_TAMPER` alert).
  * Dynamic **Companion VM**: **`eBPF Runtime Security / CWPP`** (`Tetragon` / `Falco`) or enterprise **Linux EDR** shipping telemetry independently to central SIEM.

---

## 6. Performance, Resilience, HA, and Topologies

### 6.1. Overhead and Ring-Buffer Backpressure

* **Single 5-second batch cycle:** `firewall-telemetry` serializes buffered metrics and events into `Zstd`-compressed `Protobuf`/`OCSF` every `5s` and pushes a single `HTTP/1.1` request over `vrf-telemetry`.
* **Zero Data Plane interference:** The exporter runs unprivileged inside a strict `cgroup v2` quota. If `Companion VM` is unreachable, the RAM ring switches to **`drop-oldest`** (emitting a signed `dropped_count` checkpoint in the next `Hash-Chain` audit batch) without disk writes or traffic blocking.
* **Polling-storm absorption:** Heavy `snmpbulkwalk` and Zabbix polling terminate on `Companion VM`'s RAM cache.

### 6.2. Monitoring-Blindness Detection and Graceful Degradation

1. **Telemetry channel loss detection:** Missing `204 No Content` confirmation for `> 3` intervals (`15s`) raises a critical local `TELEMETRY_CHANNEL_LOST` alert, pins a non-dismissible banner in `gateway-ui`, and fails over audit delivery to a secondary SIEM collector if configured.
2. **Receiver-side stale alert:** If no push arrives from a node for `> 15s`, `telemetry-receiver` sets `firewall_node_stale = 1` for Zabbix/SNMP.
3. **100% Gateway Autonomy during `Companion VM` Outage:**
   * `Data Plane`, `vrf-mgmt` (`gateway-ui` + `Admin API`), direct `Posture / SSF / TI` pulls, and autonomous `Break-Glass` (`serial` + `SSH sk-ed25519`) continue operating normally.
   * Local RAM ring buffers (`System Health`, `Live Firewall Decisions`, `Service Logs`, `Active Alerts`, `HeavyKeeper Top-K`) remain directly accessible in `gateway-ui`.

### 6.3. Active/Passive HA Integration

* **Both nodes (`Active` and `Passive`)** independently push health snapshots, audit logs, and optional encrypted `node_local` auto-backups over their own `vrf-telemetry` interfaces using per-node client `mTLS` certificates (`node_a` / `node_b`).
* **Transit flow telemetry (`L7-Enriched Flow`)** is exported strictly by the current **`Active` node** to avoid duplicate flow accounting.

### 6.4. Deployment Topologies

| Scenario | Companion VM Placement | Key `vrf-telemetry` Advantage |
|---|---|---|
| **Data Center / HQ** | Dedicated VM in isolated VLAN / `PVLAN` (`vrf-telemetry`), zero `AF_VSOCK`/`virtio-fs` to firewall | `0` inbound ports on gateway; `0` routes to `vrf-mgmt`, `IdP`, `OpenBao`, or `NAC` |
| **Small Branch (Single Appliance, No Hypervisor)** | No local `Companion VM` needed: gateway pushes to central collector over a dedicated `WireGuard` tunnel inside `vrf-telemetry` | Works seamlessly behind **CGNAT / dynamic IP** with zero inbound port forwarding |

---

## 7. Security and Failure Acceptance Tests

| ID | Test Scenario | Acceptance Criteria |
|---|---|---|
| **COMP-01** | **`vrf-telemetry` isolation & hypervisor channel ban:** Scan all firewall ports, `vrf-mgmt`, `IdP`, `OpenBao`, and `NAC` from a compromised `Companion VM`; verify absence of `AF_VSOCK`, `virtio-fs`, `ivshmem` | `100% drop` to all firewall ports; no route from `vrf-telemetry` (`table 251`) to `vrf-mgmt` (`table 250`); zero paravirtual sockets or shared memory |
| **COMP-02** | **Malicious receiver attack against `HTTP/1.1 mTLS` Push client:** Attempt `ALPN=h2`, send `NewSessionTicket`, return `200 OK` with body, gigabyte headers, or slow-drip tarpit | `HTTP/2` and `TLS Session Tickets` rejected; only **`204 No Content`** (`0` body bytes) accepted; any body, headers `> 1024 B`, or `1–2s` timeout triggers immediate `RST`/`close` with zero RAM growth and zero Data Plane impact |
| **COMP-03** | **Direct `Signed Revocation & Posture Feed` & per-node `SSF`:** Feed malformed/unsigned JSON to gateway, confirm no mirror on `Companion VM`, and verify independent `Active`/`Passive` `SSF` streams | `Ed25519 + ML-DSA-65` rejects tampered packets **before** JSON parsing; `Active` reading `SSF` does not consume events from `Passive`'s stream |
| **COMP-04** | **`Companion VM` failure under load & `Hash-Chain` loss accounting:** Abruptly power off `Companion VM` until audit RAM ring overflows, then restore connectivity | `0%` Data Plane packet loss; first post-recovery `Hash-Chain` batch contains a cryptographically signed `dropped_count` verified via `HMAC-SHA256` (`0x01`/`0x02`) in SIEM |
| **COMP-05** | **Monitoring polling storm:** Parallel `snmpbulkwalk` and aggressive Zabbix polling against `Companion VM` | Load absorbed in `Companion VM` RAM cache; gateway Push interval stays fixed at `5s` with unchanged `p99` latency |
| **COMP-06** | **External `RadSec` hardening (`Blast-RADIUS`):** Send legacy RADIUS packet missing `Message-Authenticator` or with spoofed `Proxy-State` | Packets lacking TLS 1.3 (`RadSec`) or valid `Message-Authenticator` (`limit_proxy_state`) are deterministically dropped |
| **COMP-07** | **`Encrypted Auto-Backup Relay` compromise & RMA anti-rollback:** Attempt to decrypt intercepted backups on `Companion VM` or replay an older/modified archive bypassing `TPM NV` | Outer layer is strictly `C2SP age v1.3+` (`age1pq1...`, no classic-only downgrade) decryptable offline via `rage`/`firewall-cli`; tampered `security_epoch` / `backup_generation` in inner `Signed Restore Bundle` rejected via `Ed25519 + ML-DSA-65` and `TPM NV` prior to config parsing |
| **COMP-08** | **Privacy & RBAC in `l7-flow-analytics`:** Overload `ClickHouse`/`DuckDB` with heavy queries and attempt to export an employee's domain history as `net_ops` | DB overload has zero impact on firewall; `net_ops` denied by RBAC; `security_auditor + MFA` access logged to remote audit |
| **COMP-09** | **`edr-xdr-bridge` compromise on `Companion VM`:** Attempt direct EDR host isolation, rogue `MISP` IoC injection, or `IdP` `SSF/CAEP` push from compromised `Companion VM` | Blocked by absence of write/isolation credentials (`propose_only`); `Tetragon`/`Falco` raises independent SIEM alert |
| **COMP-10** | **`Split Web GUI` isolation (`UI-01..05`):** Attempt CSRF, Clickjacking, cookie-tossing, or OIDC token reuse from compromised `companion-ui` origin against `gateway-ui` | Blocked by `__Host-` `SameSite=Strict`, `Sec-Fetch-Site: same-origin`, `Origin` + `X-Firewall-CSRF`, `frame-ancestors 'none'`, and distinct OIDC `aud` |
