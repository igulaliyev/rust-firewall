# Architecture & Security Overview

This document summarizes the engineering architecture, security boundaries, data plane design, and P0/P1/P2 release gates of **`rust-firewall`**.

Related architectural documents:
- [Installation & Build Guide](INSTALLATION.md)
- [Configuration & Operations Guide](CONFIGURATION.md)
- [Isolated Telemetry Relay (`Companion VM` in `vrf-telemetry`)](firewall_companion_vm_architecture.md)
- [Future & External Extensions (Mail, DMZ WAF/AI Gateway, AI-SOC, Carrier P2+)](future_extensions_architecture.md)
- [Architectural Changelog](CHANGELOG.md)

---

## 1. Design Philosophy & Minimal TCB

`rust-firewall` is engineered as an **immutable, memory-safe, zero-shell Next-Generation Firewall appliance** targeting **Debian 13 (`trixie`)** and **Linux 6.12 LTS**:

1. **Memory Safety (`unsafe_code = "deny"`):** All 18 workspace crates forbid `unsafe`, `unwrap_used`, `expect_used`, and `todo`. Cryptography relies exclusively on `aws-lc-rs` and `rustls` (zero OpenSSL, zero `ring`, zero C-based `libnftables` / `libnftnl` / `libpcap` / `SQLite`).
2. **Zero-Shell / Zero-CLI-Subprocess:** Enforced statically by `scripts/check_zero_shell.py`. No runtime crate spawns `/bin/sh`, `nft`, `ip`, `iptables`, `conntrack`, `tcpdump`, or `ping`. All kernel configuration uses pure-Rust Netlink.
3. **Privilege Separation & Minimal Capabilities:** Only `firewall-privileged` holds kernel networking capabilities (`CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN`) behind an authenticated `SO_PEERCRED` Unix domain socket. All other daemons run unprivileged; inline IPS (`firewall-l7-guard`) runs with **0 capabilities**, receiving `NFQUEUE` file descriptors via `SCM_RIGHTS`.
4. **Immutable A/B OS & Zero-Disk-Write Telemetry:** The root filesystem is read-only (`dm-verity` + `systemd-boot` UKI), `/var` is encrypted via TPM 2.0 `LUKS2`, and high-rate telemetry/diagnostics run strictly in RAM (`HeavyKeeper Top-K <= 48 MiB`, `tmpfs` ring buffers).
5. **Strict Scope Boundaries:** Heavy L7 services (mail gateway, DMZ WAF / AI-MCP gateway, AI-SOC) and long-term telemetry storage (`Companion VM`) are strictly separated from the firewall's Trusted Computing Base (TCB).

---

## 2. OSI Layer Coverage Matrix (L1–L7)

| OSI Layer | Subsystem / Mechanism | Profile |
|---|---|---|
| **L1 / Physical** | Stable PCI/MAC NIC binding, `ETHTOOL_GENL` (speed/duplex/FEC/SFP DOM/DDM, symmetric RSS, GRO/LRO disable for IPS) | P0 / P1 |
| **L2 / Data Link** | `802.3ad` LACP LAG (`min_links`), `802.1Q` VLAN, `802.1ad` QinQ, TC Storm Control, SPAN/RSPAN/ERSPAN mirroring, VLAN-aware Bridge + SVI, DAI/DHCP Snooping, `mstpd` | P0 / P1 / P2 |
| **L3 / Network** | Pure-Rust `table inet firewall` (`nftables`), `vrf-mgmt` (`table 250`), `vrf-telemetry` (`table 251`), Multi-WAN 7-tier RPDB & PBR, BIRD 2 (BGP/OSPF/BFD/RPKI/RTBH), Multi-Tenant VRF-Lite (`1001..2000`), BGP FlowSpec RX, `XDP Early Filter` | P0 / P1 / P2 |
| **L4 / Transport** | Stateful `conntrack`, 128-bit `ct label` rule tagging & immediate session revocation, DNAT/SNAT/Hairpin/1:1 NAT, `nf_flowtable @fastpath`, `sch_cake` Fair-AQM / `HTB` / eBPF `TC EDT`, `TC RTT`, WireGuard + Rosenpass, strongSwan IKEv2/IPsec (`XFRM`) | P0 / P1 / P2 |
| **L5–L7 / Application (Metadata & Zero-MITM)** | Dual-stage inline IPS (`firewall-l7-guard` + Suricata EVE): TLS 1.2/1.3 & QUIC v1/v2 parsing, `JA4/JA4S/JA4X`, SNI FST, bilateral Stream Bypass; Protective DNS (`UDP/53`, `TCP/53`, `DoT/853`, EDE 15/17, ECH strip, safe-Rust DNSSEC recursor); Split-Path `SPLT` + `Community ID v1` metadata extraction | P1 / P2 |

> **Explicit Non-Goals on the Gateway:** Inline L3/L4 antivirus, inline network DLP, default MITM TLS decryption, embedded SQLite/ELK/ClickHouse, and carrier MPLS/SRv6/Full-View-BGP+IPS on CPU are intentionally excluded from the appliance TCB.

---

## 3. Data Plane & Netlink Pipeline

### Pure-Rust Netlink (`crates/firewall-netlink`)

- **`NFNL_SUBSYS_NFTABLES`:** Monolithic atomic batch commits to `table inet firewall` (and `table bridge firewall` in P2). Uses `vmap` / `pipapo` sets (`iif vmap -> oif vmap`), named zone/object sets (`@zone_*`, `@addr_<id8>_v4/v6`), and `@edl_deny_v4/v6` evaluated in `raw_prerouting`.
- **32-bit `ct mark` / `meta mark` Bit Layout:** Unified non-overlapping bitmask coordinating Multi-WAN PBR routing marks, QoS class marks (`0x00FF0000`, restored on WAN ingress via `tc act_ctinfo cpmark` to prevent routing loops), and inline IPS verdicts (`IPS_BYPASS`, `IPS_DEEP_DPI_REQ`, and sentinel `0x80000000` `IPS_VERDICT_PENDING` in `ips_mark_commit`).
- **Immediate Active Session Revocation (`ct label`):** Every forwarded flow is stamped with a 128-bit `ct label` (`rule_uid: u32, rule_gen: u32`). Revoking a rule adds it to `@revoked_rule_gens` (enforced in `filter_forward` and prior to `nf_flowtable` offload) and purges active entries via `ctnetlink` `IPCTNL_MSG_CT_DELETE` by `CTA_LABELS`.
- **Linux 6.12 3-Class `sysctl` Hardening (`firewall-privileged`):** Boot Lockdown starts with `forwarding = 0` until the verified policy loads; enforces `user.max_user_namespaces = 0`, `core_pattern = |/bin/false`, `arp_filter = 0`, `*_l3mdev_accept = 0`, and `nf_conntrack_acct = 1`.
- **Isolated eBPF Acceleration (`ebpf/firewall-ebpf` & `ebpf/firewall-bpf-sys`):** Optional P2 acceleration providing `#![no_std]` ELF64 programs for `XDP Early Filter`, `TC EDT` pacing, `TC RTT` measurement, and `pwru` (`kfree_skb_reason`) drop inspection, loaded via a minimal auditable `OwnedFd` + `AtomicU32(Ordering::Acquire)` `mmap RingBuf` wrapper.

---

## 4. Control Plane, Policy Compiler & Safe Commits

### Policy IR & Differential Oracle (`policy-ir` + `policy-core`)

1. **Strict Parsing (`firewall-config`):** Rejects unknown fields (`deny_unknown_fields`), duplicate YAML/JSON keys, oversized inputs (`MAX_CONFIG_BYTES`), symlinks, and special files.
2. **DAG & Cross-Domain Validation (`policy-ir`):** Validates interface dependency DAGs, cascading MTU constraints, typed object group DAGs (`max_depth <= 4`), DNAT/Routing/Zone/FORWARD consistency, self-lockout prevention (`ERR_SELF_LOCKOUT_CIDR`), and single-factor authentication bans (`ERR_SINGLE_FACTOR_FORBIDDEN`).
3. **Reference Evaluator (`policy-core`):** An independent Rust interpreter evaluates packets against the exact same `PolicyIr` for dry-run simulation (`firewall-cli simulate`), Canary checks, and differential `netns` oracle verification against the live Linux 6.12 kernel.

### Barrier-First Saga & Atomic Revision Ring (`firewall-agent`)

- **Signed Per-Slot Revision Rings (`slot-a` / `slot-b`):** Zero-SQLite atomic file-based revision rings sealed with TPM 2.0 and hybrid signatures, paired with an immutable **`RevocationOverlayV1`** that prevents security rollbacks from re-enabling revoked rules or blocked IoCs.
- **Commit-Confirm & Dual-Bind:** Every policy apply starts a rollback timer (`--ttl`, default `120s`). Changing management Web or SSH ports temporarily holds both old and new ports open (`Dual-Bind`) until confirmed.
- **Multi-Draft Staging & Async Four-Eyes (24h):** Supports up to 16 concurrent server-side drafts (`ETag` / `If-Match` optimistic concurrency, `409 Conflict`, Semantic Diff + Canary) and 2-of-N asynchronous approvals.

---

## 5. Cryptography, Authentication & Recovery

- **Hybrid Post-Quantum Signatures (`firewall-crypto`):** `Ed25519 + ML-DSA-65` over RFC 8785 JCS canonical JSON. External feeds (Posture Feed, updates, DR backups) verify the outer cryptographic envelope **before** invoking any JSON parser.
- **Forward-Secure Audit Hash-Chain:** `HMAC-SHA256` key-ratcheted hash chain (`0x01 || H_n`, `0x02 || be64(n)`) with `CRC32C` integrity framing.
- **Management Plane Authentication (`firewall-api`):**
  - Default **`strict_mtls_fido2`**: Mandatory client X.509 mTLS (verified strictly in `rustls` with canonical DER leaf SPKI checks) bound to sessions via `RFC 8705 x5t#S256` + hardware-backed `CTAP 2.1/2.3` WebAuthn/FIDO2 (`BE=0`/`BS=0`/`UV=1`), plus P2 `RFC 9449 DPoP` and `DBSC`.
  - Optional **`standard_mfa_restricted_ip`**: `Argon2id` + mandatory TOTP/FIDO2 2FA + explicit source CIDR allowlist (`0.0.0.0/0` and `::/0` prohibited).
  - Local **TPM-backed Management Client CA** issues operator `.p12`/`.pfx` bundles out of the box.
- **Hardened OpenSSH (`_fwcli`):** Renders ephemeral `sshd` config in `tmpfs`, restricts login to `_fwcli` with `ForceCommand firewall-cli --ssh-dispatch` (no `/bin/sh`, no passwords), enforces PQC KEX `mlkem768x25519-sha256` and `PerSourcePenalties on`.
- **DR Backups & Crypto-Shred:** Two-layer container: `Signed Restore Bundle` (`Ed25519 + ML-DSA-65`) encrypted inside standard `C2SP age v1.3+` (`age1pq1...` `X25519MLKEM768`) for offline break-glass recovery independent of a failed appliance's TPM. `crypto-shred` performs non-blocking key destruction (`< 2s`) without `TPM2_Clear`.

---

## 6. Inline IPS, Protective DNS & Threat Intelligence

- **Dual-Stage Inline IPS (`firewall-l7-guard`):** Runs with `0` capabilities using `SCM_RIGHTS` `NFQUEUE` sockets. Reassembles `TLS 1.2/1.3` and `QUIC v1/v2` handshakes (up to `12 KiB` to cover hybrid PQC `X25519MLKEM768` ClientHello), computes `JA4/JA4S/JA4X`, resists TTL/TCP-overlap evasion, applies bilateral `Stream Bypass` once classified, and streams alerts to Suricata EVE (`unix_stream`).
- **Protective DNS (`firewall-dns-proxy`):** Fronts loopback `Unbound` on `UDP/53`, `TCP/53`, and `DoT (TCP/853)` with per-VLAN/ZTNA isolated Raw L1 cache + Singleflight, blocks threats with `NXDOMAIN + RFC 8914 EDE 15/17` (avoiding sinkhole IP conflicts), strips `ECH` (`AD=0` + `RRSIG` strip) on managed zones, updates `dns_snoop_ip` sets synchronously, and includes a safe-Rust DNSSEC recursor.
- **Threat Intelligence & GeoIP (`firewall-ti-ingestor`):** Per-hop Anti-SSRF `TLS 1.3` fetcher (`<= 3` redirects), parses EDL, STIX 2.1, MISP, RPZ, ABP, Hosts, NRD, and binary GeoIP `MMDB` in 100% safe Rust; compiles `SuffixRadixSnapshot` swapped atomically via `ArcSwap`; protected by `Global Safety Guardrails` (`never_block_allowlist`, CIDR budgets, poisoned-delta rejection with `Last Known Good`).

---

## 7. Native Active/Passive HA, Telemetry & Diagnostics

- **Native Active/Passive HA (`firewall-ha`):** Eliminates Keepalived/VRRP in favor of native `rtnetlink` floating VIPs (`IFA_F_NODAD`), `preempt: false` (manual/deliberate failback), witness fencing, `<= 1360 B` WireGuard/mTLS sync frames for revisions/overlays/`dns_snoop`, and userspace `conntrack` external caching on Standby (filtered against `@revoked_*`/`@posture_*` and imported with per-entry `IP_CT_TCP_FLAG_BE_LIBERAL` and `IPS_BYPASS` cleared upon promote).
- **Split-Path Telemetry & Companion VM (`firewall-telemetry`):** Captures first packets before `nf_flowtable` offload, correlates exact byte/duration stats via `ctnetlink`, computes `SPLT` + `Community ID v1` + RAM-only `HeavyKeeper Top-K <= 48 MiB`, and pushes `zstd`-compressed OCSF batches over `vrf-telemetry` (`table 251`) using `HTTP/1.1 keep-alive mTLS` (`TLS 1.3`, `Resumption::disabled()`, 15m rotation) expecting strictly `204 No Content` (`0` response body bytes, `<= 1024 B` headers). See [firewall_companion_vm_architecture.md](firewall_companion_vm_architecture.md).
- **Safe Diagnostics (`firewall-diag`):** Structured `FilterAst` (zero regex or arbitrary BPF injection), Anti-SSRF single-target probes (`0` caps for standard probes), `HeadersOnly` (trimmed dynamically at end of L4 header, `0` bytes L7) and Step-Up FIDO2-gated `FullPayload` (`<= 384 MiB` RAM ring) PCAPNG capture, automatic `Secret Redactor`, and sanitized Support Bundles.

---

## 8. Hardware Profiles & Target SLOs

Defined in `crates/firewall-config/src/schema.rs` (`HardwareProfile`):

| Profile | Target P0 IMIX Throughput | Target `conntrack` Max (`<= 25%` RAM) |
|---|---|---|
| `branch` | `>= 1,500 Mbps` | `250,000` |
| `enterprise` | `>= 5,500 Mbps` | `1,000,000` |
| `datacenter10g` | `>= 12,000 Mbps` | `4,000,000` |

---

## 9. Release Gates (`Justfile`)

| Gate | Command | Scope |
|---|---|---|
| **Static & Supply Chain** | `just check` | `rustfmt`, `clippy -D warnings`, `appliance-release` feature compilation, `cargo-deny`, `check_zero_shell.py` |
| **P0 MVP Gate** | `just release-gate` | `check`, `test-unit` (18 crates), `ui-build`, `test-diff-netns`, `fuzz-smoke`, `image-summary` |
| **P1 Enterprise Gate** | `just release-gate-p1` | P0 Gate + `test-diff-netns-p1` (LAG, QinQ, VRF 251, RPDB, TC, NFQUEUE `SCM_RIGHTS`, HA) |
| **P2 Extensions Gate** | `just release-gate-p2` | P1 Gate + `test-ebpf` + `test-diff-netns-p2` (Bridge/DAI, VRF-Lite, XDP/TC EDT/RTT/pwru) + all 12 fuzz targets |
