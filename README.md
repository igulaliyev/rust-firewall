# rust-firewall

An open-source, memory-safe, zero-shell enterprise Next-Generation Firewall (**NGFW P1 Enterprise & P2 Extensions Appliance**) built on **Debian 13 (`trixie`)**, **Linux 6.12 LTS**, a **100% safe Rust Control Plane** (`unsafe_code = "deny"`), and **pure-Rust Netlink**.

Dual-licensed under **`AGPL-3.0-only`** ([LICENSE](LICENSE)) and a **Commercial / OEM License** ([LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md)).

---

## Key Capabilities

- **Pure-Rust Netlink Data Plane (`firewall-netlink`):** Direct `NFNL_SUBSYS_NFTABLES` (including `mangle`, `ips_forward`, `ips_mark_commit` with sentinel `0x80000000`, `nf_flowtable @fastpath`), 7-tier `RPDB`, LACP `bond`, `802.1ad` QinQ, `vrf-telemetry` (table `251`), `TC` (`clsact` / `sch_cake` / `HTB` / `act_mirred`), `NFQUEUE`, `WireGuard GENL`, `ETHTOOL_GENL`, `NETLINK_XFRM`, and `ctnetlink` — with zero `libnftnl` / `libnftables` and zero shell/CLI invocations.
- **Strict Memory Safety & Zero-Shell:** All 18 workspace crates enforce `unsafe_code = "deny"`, `unwrap_used = "deny"`, `expect_used = "deny"`, and `todo = "deny"`, with zero `ring`/OpenSSL dependencies (exclusively `aws-lc-rs` + `rustls`), enforced via `cargo-deny` ([deny.toml](deny.toml)) and the static Zero-Shell linter ([scripts/check_zero_shell.py](scripts/check_zero_shell.py)).
- **Enterprise Routing, VPN, QoS & Mirroring (`firewall-services`):** Typed Zero-Shell adapters for **BIRD 2** (AST generator + two-phase `bird.ctl`, RFC 8212/9234, OSPF passive-by-default, RTBH Policy Guard, RPKI ROV), **WireGuard / Rosenpass** post-quantum PSK broker, **strongSwan** binary VICI client, **Kea DHCP** UDS control, and **Multi-WAN SLA Prober** with deterministic backup `mark_id` reset on failback.
- **Dual-Stage Inline IPS (`firewall-l7-guard`) & Protective DNS (`firewall-dns-proxy`):** Zero-capability inline inspector via `SCM_RIGHTS` (`NFQUEUE`), `TLS 1.2/1.3` + `QUIC v1 (RFC 9001)` & `QUIC v2 (RFC 9369)`, `JA4/JA4S/JA4X`, anti-evasion `TTL` and TCP overlap reassembly, bilateral `Stream Bypass`, Raw L1 DNS cache + `Singleflight`, `NXDOMAIN + RFC 8914 EDE 15/17` (no conflicting Sinkhole IP), `ECH` stripping (`AD=0` + `RRSIG` strip), `DoT (TCP/853)`, and a safe-Rust DNSSEC recursor.
- **Threat Intelligence & Binary GeoIP (`firewall-ti-ingestor`):** Per-hop Anti-SSRF `TLS 1.3` client (`<= 3` redirects), parsers for EDL / STIX 2.1 / MISP / RPZ / ABP / Hosts / NRD, 100% safe-Rust binary `MMDB` parser, `SuffixRadixSnapshot` + `ArcSwap`, and `Global Safety Guardrails` (`never_block_allowlist`, CIDR budgets, poisoned-delta protection with `Last Known Good`).
- **Observability, Posture/SSF & Native Active/Passive HA (`firewall-telemetry`, `firewall-agent`, `firewall-ha`):** `Split-Path` correlation (`SPLT` + `Community ID v1`), RAM-only `HeavyKeeper Top-K` (`<= 48 MiB`, `Zero-Disk-Write`), strict `OCSF` push diode (`mTLS TLS 1.3`, `Resumption::disabled()`, 15-minute session rotation, `zstd`, strictly `HTTP/1.1 204 No Content`), hybrid-signed Posture Feed (`Ed25519 + ML-DSA-65` verified **before** JSON parsing, `<= 5%` blast radius), per-node `OpenID SSF Poll`, and native `Active/Passive` HA without Keepalived/VRRP (`preempt: false`, witness fencing, `<= 1360 B` sync frames, userspace `conntrack` external cache, per-entry `IP_CT_TCP_FLAG_BE_LIBERAL` on promote).
- **Multi-Draft Staging, Async Four-Eyes (24h), Safe Diagnostics & Air-Gapped Web UI:** Up to 16 server-side drafts (`ETag`/`If-Match`, `409 Conflict`, `Semantic Diff + Canary`), `FilterAst` (zero regex/BPF injection), `HeadersOnly` / `FullPayload PCAP <= 384 MiB` (`Step-Up FIDO2` + `incident_reason`), and a static air-gapped TypeScript Web UI (`ui/gateway-ui`, `Read-Only` Safety Chrome on Standby, Strict CSP with `trusted-types 'none'`, 0 external URLs, 0 bytes of Node.js on the appliance).
- **P2 Extensions & Isolated eBPF Acceleration (`ebpf/`):** VLAN-aware Bridge/SVI with DAI/DHCP Snooping & `mstpd`, Multi-Tenant VRF-Lite (`1001..2000`) & BGP FlowSpec RX, `RFC 9449 DPoP` / `DBSC` / `CTAP 2.3 ML-DSA-65`, and isolated `#![no_std]` eBPF ELF64 programs (`XDP Early Filter`, `TC EDT`, `TC RTT`, `pwru kfree_skb`).
- **Immutable A/B Appliance OS (`image/`):** Debian 13 (`trixie`) built via `mkosi` with `systemd-boot` UKI, `dm-verity`, TPM 2.0 `LUKS2` `/var`, custom Linux 6.12 kernel (`CONFIG_TCP_AO=y`), and hardened `systemd` units.

---

## Quick Start (Local Development Stack)

To run the Control Plane (`firewall-agent` + telemetry collector + `firewall-api`) and the Air-Gapped Web UI locally without root privileges (using a mock dataplane and mock HSM):

```bash
git clone https://github.com/igulaliyev/rust-firewall.git
cd rust-firewall

# Build the Web UI + Rust daemons and start the persistent local stack
just dev-up
```

Once started, open the Web UI in your browser:

- **Local URL:** `https://localhost:8443` (self-signed dev TLS certificate)
- **Check status & retrieve the first-boot OOBE bootstrap token:**
  ```bash
  just dev-status
  ```
- **Manage the local dev stack:**
  ```bash
  just dev-logs       # Show service logs
  just dev-restart    # Restart daemons
  just dev-rebuild    # Rebuild Web UI + binaries and restart
  just dev-down       # Stop all dev daemons
  ```

For full build instructions, Debian 13 `mkosi` appliance image builds, OOBE onboarding, authentication profiles, and CLI workflows, see the documentation below.

---

## Documentation

| Document | Description |
|---|---|
| [docs/INSTALLATION.md](docs/INSTALLATION.md) | Complete installation & build guide (prerequisites, local dev stack, source build, Debian 13 `mkosi` A/B UKI image, custom Linux 6.12 kernel, `netns` labs) |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | Configuration & operations guide (OOBE setup, mTLS/FIDO2/MFA auth profiles, declarative YAML/JSON schema, `firewall-cli` `commit-confirm`, Multi-Draft/Four-Eyes, PQC DR backups, recovery) |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System architecture, OSI L1–L7 matrix, Zero-Shell Netlink data plane, cryptography, IPS, DNS, HA, telemetry, and P0/P1/P2 release gates |
| [docs/firewall_companion_vm_architecture.md](docs/firewall_companion_vm_architecture.md) | Isolated Telemetry Relay (`Companion VM` in `vrf-telemetry`), Zero-Inbound / Push-Only `204 No Content` diode, and external AAA/NAC boundaries |
| [docs/future_extensions_architecture.md](docs/future_extensions_architecture.md) | Out-of-TCB adjacent products and P2+ profiles (Mail Security Gateway, DMZ WAF & AI/MCP Gateway, Propose-Only AI-SOC, Carrier/DC extensions) |
| [docs/CHANGELOG.md](docs/CHANGELOG.md) | Architectural revision history |
| [SECURITY.md](SECURITY.md) | Vulnerability reporting policy and security invariants |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Contributor guidelines, technical invariants, and CLA instructions |

---

## Repository Layout

### Workspace Crates (18 crates, `unsafe_code = "deny"`)

| Component | Responsibility |
|---|---|
| `crates/packet-core` | Shared network types, zero-panic L2–L4 header parsers, `Community ID v1`, and packet simulator structures |
| `crates/policy-ir` | Typed Policy IR, interface/object DAGs, P0+P1+P2 cross-validations (QinQ, Multi-WAN, BIRD 2, QoS, IPS, HA, Bridge, VRF-Lite), and 128-bit `ct label` |
| `crates/policy-core` | Independent reference evaluator for ACL / NAT / Multi-WAN PBR / `@posture_quarantine`, Canary tester, and differential oracle |
| `crates/firewall-crypto` | Hybrid signatures (`Ed25519 + ML-DSA-65`), RFC 8785 JCS, audit `Hash-Chain`, X.509 v3 PKI, `Crypto-PAn`, TPM 2.0 HSM, and `age1pq1` PQC DR backups |
| `crates/firewall-config` | Strict P0+P1+P2 declarative schema (`cluster_shared` / `node_local`), YAML/JSON guard, atomic revision ring, and `RevocationOverlayV1` |
| `crates/firewall-netlink` | Pure-Rust Netlink data plane (`nftables`, `rtnetlink`, `ctnetlink`, `TC`, `NFQUEUE`, `WireGuard/ETHTOOL GENL`, `XFRM`, `nflog`/`nftrace`) |
| `crates/firewall-privileged` | Isolated privileged system-boundary broker (`SO_PEERCRED`, `SCM_RIGHTS`, `PromoteHaNode`, Linux 6.12 3-class `sysctl`, `trace_watchdog`) |
| `crates/firewall-services` | Zero-Shell adapters for `BIRD 2` (`bird.ctl`), `WireGuard/Rosenpass`, `strongSwan` (`VICI`), `Kea DHCP`, Suricata EVE, and `Multi-WAN SLA Prober` |
| `crates/firewall-l7-guard` | Stage-1 inline IPS (`0` caps via `SCM_RIGHTS`): TLS 1.2/1.3, QUIC v1/v2, JA4/JA4S/JA4X, anti-evasion reassembly, bilateral Stream Bypass, Suricata EVE |
| `crates/firewall-ti-ingestor` | Anti-SSRF HTTPS TLS 1.3 TI/EDL/STIX/MISP/RPZ/NRD ingestor, safe-Rust binary `MMDB` parser, `SuffixRadixSnapshot`/`ArcSwap`, and Safety Guardrails |
| `crates/firewall-dns-proxy` | Protective DNS (`UDP/53`, `TCP/53`, `DoT TCP/853`): Raw L1 + Singleflight, Per-VLAN/ZTNA, `NXDOMAIN + EDE 15/17`, `ECH` strip, `dns_snoop_ip`, safe-Rust DNSSEC recursor |
| `crates/firewall-ha` | Native `Active/Passive` HA (no VRRP): `preempt: false`, witness fencing, `<= 1360 B` WireGuard/mTLS sync frames, userspace `conntrack` external cache + `conntrackd` |
| `crates/firewall-agent` | Control Plane orchestrator, `Barrier-First Saga`, `Multi-Draft` & `Async Four-Eyes (24h)`, `Signed Posture Feed`, and per-node `OpenID SSF` |
| `crates/firewall-api` | Management HTTPS/SSE API (`mTLS x5t#S256`, WebAuthn/FIDO2, MFA/TOTP, DPoP/DBSC, Double CSRF, Strict CSP, `Multi-Draft`, `DIAG-04`, static Web UI server) |
| `crates/firewall-cli` | Administrator CLI (`validate`/`diff`/`simulate`/`apply`/`confirm`/`rollback`/`backup`/`draft`/`ha`/`diag`/`ti`/`telemetry`/`bridge`/`vrf`/`ebpf`/`dpop`) & SSH `ForceCommand` dispatcher |
| `crates/firewall-telemetry` | Lock-free SPSC queues, `Split-Path` (`SPLT`), RAM-only `HeavyKeeper Top-K <= 48 MiB`, `SystemHealthSnapshot`, Prometheus `/metrics`, and `204 No Content` OCSF mTLS diode |
| `crates/firewall-diag` | `FilterAst` (no regex/BPF), `HeadersOnly`/`FullPayload` PCAPNG (`DIAG-01`/`DIAG-04`), Anti-SSRF probes, `Secret Redactor`, and Support Bundle |
| `crates/firewall-update` | Hybrid `Ed25519 + ML-DSA-65` update manifest verifier and `systemd-sysupdate` A/B slot manager |

### Supporting Components

| Component | Responsibility |
|---|---|
| `ui/gateway-ui` | Static air-gapped English-only Web UI (TypeScript, `Safety Chrome`, `<canvas>` Live Monitor, Strict CSP, 0 external URLs, 0 bytes Node.js on device) |
| `image/` | Immutable Debian 13 appliance image (`mkosi`, `repart.d`, `ukify.conf`, hardened `systemd` units, and Linux 6.12 custom kernel build with `CONFIG_TCP_AO=y`) |
| `fuzz/` | 12 `cargo-fuzz` targets (5 P0 + 4 P1 + 3 P2: `Bridge DHCP Snooping`, `DPoP/DBSC/CTAP 2.3`, `DNSSEC Recursor`) |
| `ebpf/firewall-ebpf` | Isolated `#![no_std]` (`MIT OR GPL-2.0-only`) typed eBPF ISA/ELF64 generator (`XDP Early Filter`, `TC EDT`, `TC RTT`, `pwru kfree_skb`) |
| `ebpf/firewall-bpf-sys` | Minimal auditable `OwnedFd` wrapper (`MIT OR Apache-2.0`) over `SYS_bpf (321)` and `mmap RingBuf` (excluded from `crates/*`) |

---

## Build & Verification

```bash
# Formatting, Clippy (-D warnings), appliance-release build check, cargo-deny, and Zero-Shell linter
just check

# Unit & swtpm tests across all 18 workspace crates
just test-unit

# Build the air-gapped Web UI (ui/gateway-ui/dist)
just ui-build

# Standalone tests for isolated eBPF crates
just test-ebpf

# Linux 6.12 isolated netns differential oracles (P0 + P1 Enterprise + P2 Extensions/eBPF; requires sudo)
just test-diff-netns
just test-diff-netns-p1
just test-diff-netns-p2

# Smoke tests for all 12 cargo-fuzz targets (ASan/UBSan; requires nightly + cargo-fuzz)
just fuzz-smoke

# Validate Debian 13 mkosi image profiles (dev and release)
just image-summary

# Full P2 Extensions Release Gate
just release-gate-p2
```

---

## Licensing

`rust-firewall` is **dual-licensed** under **`AGPL-3.0-only`** ([LICENSE](LICENSE)) and a **Commercial / OEM License** ([LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md)). The isolated kernel eBPF crate `ebpf/firewall-ebpf` is dual-licensed under **`MIT OR GPL-2.0-only`**.

- **Author / Copyright Holder:** Gulaliyev Ilkin Ilyar oglu ([igulaliyev@outlook.com](mailto:igulaliyev@outlook.com), [@igulaliyev](https://github.com/igulaliyev))
- **Contributing:** Please read [CONTRIBUTING.md](CONTRIBUTING.md) and [CLA.md](CLA.md) before submitting a Pull Request.
