# Architecture of Out-of-TCB Adjacent Products and Specialized Extensions (`Future & External Extensions`)

**Status:** Architecture of standalone external nodes and specialized `P2+` profiles separated from the Trusted Computing Base (`Minimal TCB`) of the core firewall ([ARCHITECTURE.md](ARCHITECTURE.md)) and the baseline telemetry relay ([firewall_companion_vm_architecture.md](firewall_companion_vm_architecture.md)).  
**Last Updated:** December 1, 2026 (Revision 32 — following a full trust-boundary audit).

---

## 1. Principle of Strict Separation from the NGFW Core

Embedding a full mail security suite (`SMTP/MIME/CDR/Sandbox`), an L7 reverse proxy (`WAF + Go/WASM FFI + AI/MCP Gateway`), a multi-agent `AI-SOC`, and carrier/DC protocols into the perimeter packet gateway monorepo and OS image dilutes engineering focus, bloats the `TCB`, and introduces cross-plane compromise vectors (`Data Plane <-> Management Plane`).

All modules described below are bound by **four hard architectural prohibitions**:
1. **Zero presence in the `Firewall Appliance` image:** No binary, container, library (`libcoraza`, `clamd`, `rspamd`), or quarantine UI screen from these products is included in the firewall OS image.
2. **Complete traffic prohibition over `vrf-mgmt`:** Transit L7 nodes (`Mail VM`, `WAF / AI Gateway`) are deployed strictly in dedicated `DMZ` service zones and **physically have no route or interface in `vrf-mgmt`** (preventing DoS and pivoting from user traffic into the management plane).
3. **No autonomous rule or IoC write-back (`No Autonomous Block Loop`):** Neither `AI-SOC`, nor the mail sandbox, nor `edr-xdr-bridge` may modify `nftables` directly or inject partner network blocks bypassing human review (`Propose-Only` via GitOps PR + `Step-Up FIDO2`, or strict quarantine with manual approval for new public CIDRs).
4. **Independent lifecycle and repositories:** Each subsystem below is developed and released strictly after the core NGFW `P0–P1` stages are complete.

---

## 2. Dedicated Mail Security Gateway (`Mail Security Gateway Appliance` + `CDR / Sandbox`)

Mail filtering is deployed as a standalone DMZ node (built on an open-source stack such as `Rspamd` + `Postfix`/`Stalwart` + `ClamAV` + `YARA-X`, or a dedicated containerized profile), to which the perimeter firewall forwards `TCP/25` via standard `DNAT + FORWARD` rules with `conntrack_quota` limits.

### 2.1. Architecture & Inspection Pipeline

- **Privilege and network isolation:** Services run inside unprivileged `cgroup v2` sandboxes without `CAP_NET_ADMIN`/`CAP_BPF`, in an isolated DMZ VLAN with **0 inbound ports to the firewall `Control Plane`**. Communication with `clamd` (`INSTREAM`) and `rspamd` uses local sockets exclusively without `/bin/sh`.
- **Scope boundary vs. API-based `ICES`:** A perimeter MX gateway protects on-prem mail servers (`Exchange`/`Postfix`/`Stalwart`); for cloud `M365`/`Google Workspace`, it is complemented by API-based `ICES` solutions for internal mail visibility and post-delivery clawback.
- **Multi-layer filtering:**
  - *Transport & envelope:* `FCrDNS`, `SPF`, `DKIM`/`DMARC`/`ARC`, mandatory **`MTA-STS` + `TLS-RPT` (RFC 8461/8460)** and **`DANE` (`TLSA` + DNSSEC)**, `DNSBL`/`RHSBL`/`DBL`/`SURBL` via a dedicated local `Unbound`, Open Relay prevention, `recipient verification`, and strict `<CR><LF>.<CR><LF>` normalization against **SMTP Smuggling**.
  - *Content & attachments:* Fast `SHA-256` TI hashes, `ClamAV`, `Rspamd` scoring, linear `YARA-X`, IDN lookalike domain and QR-code (`Quishing`) checks, `magic bytes` validation against `Content-Type` spoofing, archive nesting/compression ratio limits (zip-bomb protection), and `Outbound DLP-lite` (or external `ICAP`/`gRPC` DLP).
  - *Lists & quarantine:* `Header From` allowlisting requires aligned `SPF`/`DKIM` verification and never overrides malware detection. **The quarantine Web UI is hosted exclusively on the mail node's own origin** (strictly forbidden inside the firewall's `gateway-ui`). If scanners are unavailable, the gateway returns `451 4.7.1 TempFail`.
- **Optional 0-day attachment pipeline (`CDR` + `Assemblyline 4` + `CAPEv2`):**
  - Networkless `cdr-worker` micro-containers strip macros/JS/OLE/external links from office documents and PDFs and reconstruct clean files.
  - Unknown executables undergo static/behavioral triage in `Assemblyline 4` and local detonation in `CAPEv2` (`Hold-for-Detonation`, strictly prohibiting uploads to public cloud sandboxes).

---

## 3. Dedicated `WAF, Clientless ZTNA & AI/MCP Gateway` Node (in DMZ)

For L7 web application publishing and securing enterprise LLM/RAG/MCP services, a **standalone DMZ Reverse-Proxy node** based on `Pingora` (or Envoy) is kept completely outside the perimeter firewall `TCB`:

- **Why keep it off the firewall:** `Coraza WAF` (`OWASP CRS`) is written in Go (requiring CGo FFI or a WASM runtime), and parsing complex `HTTP/2`, `SSE`, `JSON-RPC 2.0 (MCP)`, and `multipart` streams on the L3/L4 perimeter gateway introduces unacceptable risk to the networking core.
- **WAF protocol hardening:** Strict rejection of ambiguous `Content-Length`/`Transfer-Encoding` (**HTTP Request Smuggling** `CL.TE`/`TE.CL`/`H2.CL`), **HTTP/2 Rapid Reset (`CVE-2023-44487`)** / `CONTINUATION` flood quotas, `Slowloris`/`R.U.D.Y.` defense, `WebAuthn`/`mTLS`/`SPIFFE` pre-authentication, and automated `ACME ARI` certificate rotation.
- **`AI & MCP Gateway` profile:**
  - Deterministic identity checks (`OIDC`/`SPIFFE`), model allowlists, `Token / Cost Rate Limiting` (mitigating *wallet-exhaustion DoS*), `MCP Tool Allowlist` + strict JSON-Schema validation of `tools/call` arguments, and linear `PII / Secret Redaction` (`regex` + `YARA-X`).
  - **Semantic classifier network isolation:** Calling an external `Guardrail Classifier` (`Prompt Guard` / `Llama Firewall` / `NeMo Guardrails`) over `gRPC + mTLS` occurs **exclusively over a dedicated AI service VLAN in DMZ** (routing over the firewall's `vrf-mgmt` is strictly prohibited).

---

## 4. External `Out-of-Band AI-SOC` Analytics Plane (`Propose-Only`)

The AI incident triage broker (`firewall-ai-broker`) is deployed strictly inside an external analytics / SIEM zone with **0 inbound ports to the firewall** and **no autonomous blocking feedback loop**:

- **Vendor-neutral model adapters:** Uses standardized protocol adapters (`openai_compatible`, `anthropic_messages`, `vertex_gemini`, local `vLLM`) with verified provider model IDs and credentials fetched from an external secret manager.
- **Reversible pseudonymization and data sovereignty:** Before invoking external APIs, internal IPs, hostnames, and usernames are replaced with deterministic tokens; sensitive queues are processed exclusively by a local private model (`local_private`).
- **Mandatory `Evidence Grounding` and strict `Propose-Only` mode:**
  - A deterministic Rust validator cross-checks all `evidence_ids` in model outputs against actual log store records before presenting findings to an analyst.
  - **Automated ban publication via `MISP/TAXII -> firewall-ti-ingestor` is prohibited** (preventing *Log Prompt Injection -> targeted DoS against legitimate business partners*). Every AI recommendation is emitted solely as a verifiable draft (`GitOps PR` -> `policy-ir` validation -> manual `Step-Up FIDO2` + `commit-confirm` by a human administrator).

---

## 5. Specialized Carrier & Cloud `P2+` Profiles

The following technologies are excluded from the baseline `P0/P1` `policy-ir` schema and designed via separate RFCs only when required by target deployments:
- **`BGP EVPN Type-5` (L3 VNI):** For 95% of data centers, a standard Border Leaf handoff via `eBGP + VRF-Lite + 802.1Q` is preferred.
- **`NAT64 / DNS64` and `Deterministic NAT (CGNAT PBA)`:** Specialized carrier translation profiles.
- **`Multicast PIM-SM/SSM`, `IS-IS`, `BGP BMP`, `GENEVE` (AWS/Azure GWLB), and hardware `MACsec (802.1AE)`.**

---

## 6. Acceptance Test Matrix for External Extensions

When deploying any external profile above, dedicated verification tests apply (outside the core firewall release gate):

| ID | Test Scenario | Acceptance Criteria |
|---|---|---|
| **MAIL-01..05** | Verify `SPF/DKIM/DMARC/ARC`, `MTA-STS`/`DANE`, SMTP smuggling defense, `Rspamd`/`ClamAV`/`YARA-X`/anti-`Quishing`, `Outbound DLP-lite`, quarantine origin isolation on the mail node, `451 TempFail` on scanner outage, and networkless `CDR` + local `Assemblyline 4 / CAPEv2` | Malicious attachments, allowlist spoofing, and SMTP smuggling are blocked; `0` mail code or quarantine UI on the firewall itself; `0` inbound ports to the firewall Control Plane |
| **WAF-01** | Load and security testing of the dedicated DMZ `Pingora + Coraza` node: `OWASP CRS`, `CL.TE`/`TE.CL`/`H2.CL` Request Smuggling, `HTTP/2 Rapid Reset`, and `Slowloris` | Attacks are blocked on the DMZ node; WAF failure or restart has strictly zero impact on `Firewall Appliance` CPU/RAM or packet forwarding |
| **AISEC-02** | Verify the dedicated DMZ `AI & MCP Gateway`: blocking disallowed `MCP tools`, JSON-Schema argument validation, `PII/Secret Redaction`, token quotas, and external `Guardrail Classifier` calls strictly outside `vrf-mgmt` | Unauthorized tool calls and secret leaks are blocked; the node physically has no route into `vrf-mgmt`; classifier outage triggers `fail-closed` for the protected AI route |
| **AI-01..03** | Attempt `Log Prompt Injection` in network fields (`SNI`, `DNS`, `HTTP`), hallucinated `evidence_ids`, verify pseudonymization and LLM provider failover | Zero automated path to mutate firewall rules or inject IoCs (`Propose-Only` via Git PR); responses lacking valid `evidence_ids` are dropped; AI service outage has zero impact on network traffic |
