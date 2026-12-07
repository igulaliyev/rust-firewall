# Architectural Revision History (CHANGELOG)

**Core NGFW Architecture:** [ARCHITECTURE.md](ARCHITECTURE.md)  
**Companion VM & Zero-Inbound Architecture:** [firewall_companion_vm_architecture.md](firewall_companion_vm_architecture.md)  
**Adjacent Products & Out-of-TCB Extensions (SEG, WAF/MCP, AI-SOC, Carrier P2+):** [future_extensions_architecture.md](future_extensions_architecture.md)

---

**Revision 33 — December 2, 2026 (Configurable Management Ports, Separate Network ACLs, Debian 13 `OpenSSH` Modes, and Web Portal Auth Profiles, `AUTH-01..05`).**
1. **Configurable Ports with `Dual-Bind Commit-Confirm` & Separate Network ACLs (`ERR_SELF_LOCKOUT_CIDR`):** Introduced separate kernel sets `@mgmt_web_allowed_v4/v6` + `@mgmt_web_ports` and `@mgmt_ssh_allowed_v4/v6` + `@mgmt_ssh_ports` with independent per-IP `meter` rate limiters. Changing the Web or SSH port holds both old and new ports open until `Confirm`; the compiler prevents port collisions and active-session self-lockout (`ERR_SELF_LOCKOUT_CIDR`).
2. **Built-in `TPM`-Backed `Management Client CA` & Ban on Single-Factor Passwords (`ERR_SINGLE_FACTOR_FORBIDDEN`):** Added a local TPM 2.0-backed `Management Client CA` (issuing `.p12`/`.pfx` client certificates out of the box), defined two Web portal profiles (`strict_mtls_fido2` by default and optional `standard_mfa_restricted_ip` with `Argon2id` + mandatory 2FA and rejection of `0.0.0.0/0`/`::/0`), and banned password-only login at the schema layer.
3. **Hardening Debian 13 `OpenSSH 9.9+` under `dm-verity`:** Isolated SSH from `/etc/passwd` (single unprivileged `_fwcli`, `AllowUsers _fwcli`, `ForceCommand firewall-cli --ssh-dispatch`, no `/bin/sh`, no passwords), rendered runtime config into `tmpfs` `/run/firewall/ssh/`, enabled `PerSourcePenalties on` and PQC KEX `mlkem768x25519-sha256`, and introduced three switchable modes (`disabled` / `break_glass_only` / `cli_enabled` with `OpenSSH CA` `TrustedUserCAKeys`, `sk-ed25519`, and optional `ssh-ed25519`).
4. **Per-Channel User Registry, Strict OIDC Group Mapping, `AUTH-05`, and `Companion VM` Symmetry:** Added `allowed_channels` (`web`/`api`/`ssh`), per-user `allowed_source_cidrs`, and strict OIDC group allowlisting (`oidc_access_control`) to `management_auth.users[]`; added acceptance test `AUTH-05` and aligned `OpenSSH` and `companion-ui` hardening on `Companion VM` (fixing `200/202` -> `204 No Content`).

**Revision 32 — December 1, 2026 (Resolution of 15 Independent Engineering Review Findings `F-01..F-15` & `P0 Core MVP` Tightening).**
1. **Immediate Active-Session Revocation (`F-01`, `RULE-08`):** Added 128-bit `ct label` (`rule_uid: u32, rule_gen: u32`) in `table inet firewall`, checked in Stage 3 `filter_forward` (`@revoked_rule_gens`/`@active_rule_gens`) and prior to `nf_flowtable` offload, combined with targeted `IPCTNL_MSG_CT_DELETE` by `CTA_LABELS`.
2. **Correct `conntrackd` State Import in HA (`F-02`, `HA-04`):** Fixed `DisableExternalCache Off` as a userspace external cache on Standby (no direct kernel injection); on promote, `firewall-privileged` filters entries against `@revoked_*`/`@posture_*`, clears `IPS_BYPASS` (`0x1000`) when `IPS_DEEP_DPI_REQ` (`0x0800`) is set, and applies `IP_CT_TCP_FLAG_BE_LIBERAL` selectively to imported `ESTABLISHED` TCP flows.
3. **Eliminating False `@fullbogons` Drops on WAN & `mangle_output` + WireGuard NAT Collisions (`F-03`, `F-07`, `L2-04`, `VPN-01`):** Moved WAN bogon + DHCP/SLAAC checks into non-terminating subchain `check_wan_bogons` (`fib daddr type { local, broadcast } ... return`) with `iifname @wan_bogon_strict_ifaces saddr @fullbogons_v4/v6 drop` in Stage 0 `filter_forward`; excluded `lo`/`vrf-mgmt`/`vrf-telemetry`/`@vrf_slave_ifaces` from `mangle_output` (`chrony` runs in `vrf-mgmt`); added explicit outer WireGuard UDP `SNAT` onto `floating_vip` and per-WAN `IFLA_WG_FWMARK`.
4. **Unified Cryptography, DR Backups & `P0` Reproducibility (`F-04..F-06`, `F-12..F-13`, `BCK-01..02`):** Standardized audit `Hash-Chain` on `HMAC-SHA256` (`0x01 || H_n` / `0x02 || be64(n)`, removing `BLAKE3`); split DR backups into a two-layer `Signed Restore Bundle` (`Ed25519 + ML-DSA-65`) inside standard `C2SP age v1.3+` (`age1pq1...`) with offline `firewall-cli backup decrypt`; compiled `CONFIG_TCP_AO=y` directly into Linux 6.12 LTS; added `Barrier-First Saga` (`BOOT_PHASE_LOCKDOWN` + `fsync` journal), per-slot revision rings (`slot-a`/`slot-b`) with `Revocation Overlay v1`, and native Netlink `NFT_RT_TCPMSS`.
5. **Process Isolation, `Companion VM` Contract & `Web GUI` Hardening (`F-08`, `F-10`, `F-14`, `SYS-05`, `OBS-01..03`):** Added `SCM_RIGHTS` `NFQUEUE` fd handoff (`0` caps) for IPS, `seccomp` `NETLINK_NETFILTER` denial for `BIRD 2`/`strongSwan`, `HTTP/1.1 keep-alive mTLS` (`15m` rotation, strictly `204 No Content`, `0` body bytes, headers `<= 1024 B`) to `Companion VM`, `<canvas>`/DOM chart rendering in `gateway-ui` under `trusted-types 'none'`, and removed duplicate session cookies and obsolete `optional_dbsc_p2` flags.
6. **Aligning `P0 Core MVP` vs `P1 Enterprise` Scope (`F-09`, `F-11`, `F-15`):** Scoped `P0` strictly to core guarantees (`table inet firewall`, `NIC`, `802.1Q VLAN`, `Loopback`, static routing, `vrf-mgmt`, `ct label`, A/B UKI + `LUKS2` + `TPM 2.0 PolicyAuthorize`, `Revocation Overlay v1`, `commit-confirm`, DR backup + `Crypto-Shred < 2s`, `mTLS + CTAP 2.1 + RFC 8705 + Action Binding + Break-Glass`, `Single-Draft` GUI, base `firewall-diag`); consolidated `nf_flowtable`, `LAG`, `PPPoE`, `TC Storm Control`, `firewall-l7-guard`, `vrf-telemetry` + `Companion VM`, `diag-pcap`, `Multi-Draft`, and `Four-Eyes` in `P1`, and removed `SPIRE` artifacts.

**Revision 31 — December 1, 2026 (Comprehensive Security, Packet-Path, Crypto & Scope Audit).**
1. **Scope Decomposition & `Minimal TCB`:** Moved revision history to `CHANGELOG.md` and standalone adjacent products (`Mail Security Gateway`, DMZ `WAF & AI/MCP Gateway`, external `AI-SOC`, carrier `P2+` protocols) to [future_extensions_architecture.md](future_extensions_architecture.md); replaced `firewall-deception` daemon with daemonless `nftables` `@dark_ips_v4/v6`; moved `firewall-ebpf` and `fuzz` to `workspace.exclude`; replaced `SQLite` (`Zero-SQLite`) with signed file-based revision rings on `LUKS2` `/var`; migrated dynamic routing from `FRR` to **`BIRD 2`** (`bird2 2.17+`, zero Python, atomic `configure check -> configure`, native `TCP-AO` RFC 5925, VRF-aware `RPKI-RTR`).
2. **Packet Path, Netfilter, VRF & Linux 6.12 Profile Fixes:** Raised `@edl_deny_v4/v6` above WAN bootstrap `accept` in `raw_prerouting`; added sentinel `0x80000000` (`IPS_VERDICT_PENDING`) in `ips_mark_commit` (`prio 10`); expanded `Split-Path` & handshake reassembly window to `12288 B` (`12 KiB` for hybrid PQC `X25519MLKEM768` and `QUIC v1/v2`); fixed `P2 VRF` (`ct zone` via slave maps, `pref 160 lookup local` before PBR, `act_ctinfo zone <vrf_id>`), `Multi-WAN PBR` (`@local_and_floating_vips` Hairpin NAT preservation, `mangle_output`, `flush_states_on_recover`, stateful IPv6 NAT), `P2 Bridge` (isolated `mstpd`, `ip6 nexthdr ipv6-frag drop`), `Port Mirroring` (`ERSPAN` in `vrf-telemetry`), pure-Rust Netlink (`NFNL_SUBSYS_NFTABLES` replacing C/GPL `libnftables`), and Linux 6.12 `sysctl` baseline.
3. **`Companion VM` & Native `Active/Passive` HA Trust Boundaries:** Isolated `Companion VM` in `vrf-telemetry` (`table 251`, `PVLAN`) with hypervisor channel bans (`AF_VSOCK`/`virtio-fs`/`ivshmem`); externalized `OpenBao`/`PKI`/`802.1X NAC`; replaced `Keepalived`/VRRP with native `rtnetlink floating_vips` (`IFA_F_NODAD`), `<= 1360 B` overlay sync, `ha force-promote`, and independent `node_local` backup.
4. **Auth, TPM 2.0, LUKS2, DNS, Diagnostics & Web GUI:** Standardized `P0/P1` on `CTAP 2.1` + `RFC 8705` (`x5t#S256`) and one-time `SameSite=Lax` `__Host-oidc_state`, decoupled `Break-Glass` from DNS/`step-ca`, added `TPM2_PolicyAuthorize` + encrypted TPM bus + `Secure Time Floor` + non-blocking `Crypto-Shred < 2s`, disabled `GRO/LRO` + enabled symmetric `RSS` for IPS, isolated Raw L1 DNS cache per VLAN with `NXDOMAIN + RFC 8914 EDE 15/17`, moved standard `firewall-diag` probes to `0` capabilities with dynamic L4-header-end `Headers-Only PCAPNG`, and introduced `Multi-Draft Staging`, async `Four-Eyes`, `CSP`/`Trusted Types 'none'`, `HSTS`, `COEP`, and hardware SLO profiles.

---

**Revision 30 — December 1, 2026 (Loopback, DHCP, IPv6 NDP/DAD/NUD, MLD Snooping & Early-Stage `table inet firewall` Fixes).**
Protected `lo` (`notrack accept`) ahead of bidirectional loopback anti-spoofing and `LAND` checks; placed narrow link-local/bootstrap exceptions (`DHCPv4/v6`, `ICMPv6 NDP`, `MLD`, `OSPFv3`/`BFD`) ahead of strict WAN `@fullbogons` while unconditionally dropping link-local transit in `filter_forward` Stage 0; separated transit vs. local multicast/`MLD`; placed `untracked` `NS/NA (135/136)` ahead of `@vip_input_drop_v6` and `ct state invalid` to preserve IPv6 NUD.

**Revision 29 — December 1, 2026 (Dual-Stage Inline IPS & Netfilter Pipeline Bypass Fixes).**
Introduced lightweight pure-Rust Stage-1 inline IPS **`firewall-l7-guard`** (`TLS 1.2/1.3`, `QUIC Initial`, `JA4+`, FST SNI, `ECH` ban) while making `Suricata 8+` an optional Stage-2 deep DPI profile; banned `synproxy` + IPS/QoS combinations in `FORWARD`; split `FORWARD` into `filter_forward` (`prio 0`), `ips_forward` (`prio 5`), and `ips_mark_commit` (`prio 10`) preserving `PBR`+`QoS` bits; tied quarantine/blocklist updates synchronously to `IPCTNL_MSG_CT_DELETE` (`nf_flowtable` immediate teardown) and restricted `IPS_BYPASS` to verified bilateral handshakes with allowlisted `ALPN`.

**Revision 28 — December 1, 2026 (Hybrid Protective DNS: `firewall-dns-proxy` -> Loopback `Unbound`).**
Replaced perimeter `Unbound` / `P2 dnsdist` with pure-Rust **`firewall-dns-proxy`** (`UDP`/`TCP`/`DoT`) fronting loopback `Unbound` (`127.0.0.1`), introducing immutable binary FST/suffix-radix domain snapshots swapped via `ArcSwap` (`1–5M` domains in `30–60 MiB` RAM), per-VLAN/ZTNA profiles, `CNAME`/`rpz-ip` post-resolve checks, synchronous `dns_snoop_ip` -> `nftables`, surgical `ECH` (`SvcParamKey=5`) stripping with `AD=0`/`RRSIG` clearing, `RFC 8914 EDE 15/17`, and `OCSF DNS Activity (4003)` telemetry.

**Revision 27 — December 1, 2026 (Real-Time Operational Observability, Volatile Logs & Live Monitor).**
Designed RAM-only `1–2s` `SystemHealthSnapshot` (per-core `softirq`, `conntrack`/`nf_flowtable`, `cgroup v2`, `SMART` wear, `Flash Write KB/s`, `Front-Panel Port Map`), `Live Firewall Decisions` (`nfnetlink_log` + `Filter AST` + bounded `SSE`), volatile per-service journal rings (`Storage=volatile`, `Secret Redactor` + `XSS/ANSI Sanitizer`), `Hash-Chain` Audit Trail viewer, `Active Alerts`, `PKI & CBOM Expiry Watch`, `Live States`, `HA Graceful Drain`, and `Safe Recovery Lockdown UI`.

**Revision 26 — December 1, 2026 (Linux 6.12 LTS `sysctl` Hardening Baseline & 3-Class Model).**
Replaced raw `key = value` editors with a 3-class `sysctl` model: Class A (`Locked Security Invariants` with `SYSCTL_DRIFT` alerts), Class B (`Auto-Derived`), and Class C (`Guided Tunables` bounded by RAM budgets and `commit-confirm` + `Step-Up FIDO2`), establishing concrete Linux 6.12 defaults and anti-footgun guards (`SYS-06`).

**Revision 25 — December 1, 2026 (Modular GeoIP `MMDB` & Protective DNS Hardening).**
Added modular GeoIP (`IPinfo Lite` default, BYO MaxMind/RIR/offline) parsed in safe Rust with `Never-Block Allowlist` subtraction, suffix-deduplicated RPZ precompilation, per-VLAN policies, CNAME cloaking defense, and zero-listener sinkhole protection (`TI-05`).

**Revision 24 — December 1, 2026 (`Suricata 8+` Rust NSM Mode & `Community ID v1`).**
Standardized `Suricata 8+` EVE export over RAM `unix_stream` (`Zero-Disk-Write`), selective `Stream Bypass` excluding East-West/AD protocols (`Kerberos`, `LDAP`, `DCE/RPC`, `SMB`), end-to-end **`Community ID v1`** correlation across `firewall-telemetry`/`Suricata`/`firewall-diag`, and deterministic East-West hunting rules (`IPS-04`).

**Revision 23 — December 1, 2026 (L2 First-Hop Security, Multicast, Transport DDoS & Physical Hardening).**
Added ARP/NDP/DAI/DHCP Snooping (`table arp firewall`, `Kea` limits), MAC Flooding & L2 Storm Control (`TC clsact`), IGMPv3/MLDv2 hardening, IPv6 RA Guard & RFC 6583 defense, STP `root_guard`/`loop_guard`, LAND/Smurf/Fragment/TTL-1/Fake-PMTUD defenses, per-host `LAN -> WAN` SNAT quotas, TLS/QUIC evasion caps, HTTP Request Smuggling & HTTP/2 Rapid Reset protection, and `IOMMU=force` + `USBGuard` physical hardening (`L2-01..05`).

**Revision 22 — December 1, 2026 (13 Modern Security Domains: NHI/ITDR, AI Security, Crypto-Agility, OCSF & DevSecOps).**
Defined `OIDC Workload Identity`, bidirectional `OpenID SSF/CAEP`, `Shadow AI Governance` & external `AI/MCP Gateway`, `ACME ARI` (RFC 9773), hybrid `Ed25519 + ML-DSA-65` + `CBOM`, unified `OCSF + OTLP` -> `Vector` -> `S3/Iceberg` + `Hash-Chain`, and the SDLC/SCA stack (`Semgrep`, `CodeQL`, `cargo-audit`, `cargo-deny`, `cargo-vet`, `CycloneDX`, `SLSA`).

**Revision 21 — December 1, 2026 (Air-Gapped `Split Web GUI` Architecture).**
Formalized separate-origin `gateway-ui` vs `companion-ui`, global `Safety Chrome` (Standby Read-Only, Four-Eyes queue, non-dismissible banners, Emergency Revoke), `Staging -> Diff/Simulator -> Commit-Confirm`, zero-Node.js static asset bundling with Strict CSP (`Trusted Types`, `COOP`/`CORP`, `__Host-` `SameSite=Strict`, `pnpm --ignore-scripts`), and bounded `SSE-first` streaming (`UI-01..04`).

**Revision 20 — December 1, 2026 (Six-Layer Management Authentication & Action Binding).**
Designed mandatory `mTLS` before HTTP parsing, `Device-Bound FIDO2` (`WebAuthn`/`CTAP 2.1/2.3`, `BE=0, BS=0, UV=1`, `AAGUID` allowlist, zero password after OOBE), `W3C DBSC`, sender-constrained tokens (`RFC 8705` & `RFC 9449 DPoP`), `Step-Up FIDO2` `Cryptographic Action Binding`, `Four-Eyes 2-of-N`, real-time `OpenID SSF/CAEP` revocation, and offline FIDO2 `Break-Glass` (`AUTH-01..04`).

**Revision 19 — December 1, 2026 (`Open XDR & Continuous Device Posture`, `CDR/Sandbox` & Gateway Runtime Allowlisting).**
Excluded inline L3/L4 NGAV/EPP agents from the appliance; introduced `edr-xdr-bridge` (`OCSF`/`ECS`), signed `Continuous Device Posture Gate` (`@posture_compliant`/`@posture_restricted`/`@posture_quarantine`), out-of-band `CDR + CAPEv2` for mail/file-store, and deterministic `Allowlist Execution` (`dm-verity` + `UKI` + `AppArmor`/`Landlock`/`seccomp`) (`XDR-01..02`, `SYS-05`).

**Revision 18 — December 1, 2026 (Zero-Shell Safe Diagnostics Subsystem `firewall-diag`).**
Designed 4-tier privilege separation, `Anti-SSRF` / `Anti-Pivot` single-target probes, `Zero-Disk-Write` RAM/tmpfs rings, structured `FilterAst` (zero regex/BPF), `Headers-Only` vs `Step-Up FIDO2` `FullPayload` PCAPNG, `Packet Flow Simulator`, semantic `nftrace`, `net_dm`/`pwru` drop inspection, `Secret Redactor`, sanitized Support Bundles, and `Appliance Self-Check` (`DIAG-01..05`).

**Revision 17 — December 1, 2026 (`Split-Path Zero-Impact Tap` & Passive L7 Flow Analytics).**
Introduced non-blocking `nfnetlink_log` + `ctnetlink` flow correlation (`P1`) and `eBPF TC` + `RingBuf` (`P2`), memory-safe Rust L7 metadata extraction (`SNI`, `QUIC Initial`, `JA4+`, `SPLT`), RAM-only `HeavyKeeper Top-K`, and Push-Only export to `Companion VM` (`ClickHouse`/`DuckDB`, `App-ID`/`ETA`, `UEBA-lite`, privacy RBAC) (`OBS-02..04`).

**Revision 16 — December 1, 2026 (Dynamic Routing, `vrf-mgmt` & `P2 Multi-Tenant VRF-Lite`).**
Introduced isolated **`vrf-mgmt` (`table 250`, `*_l3mdev_accept = 0`)**, BGP/OSPF/BFD/ECMP/FlowSpec/RTBH with full hardening baseline (RFC 8212, RPKI ROV, RFC 9234, GTSM, TCP-AO RFC 5925, Graceful Shutdown), CS6 control-plane QoS priority, HA routing contract, and `P2 Multi-Tenant VRF-Lite` (`VRF ID -> nftables ct zone`) (`ROUTE-01..05`).

**Revision 15 — December 1, 2026 (Configuration Lifecycle, DR Backups, Self-Healing & Safe Reset).**
Defined local revision history + TPM-sealed `LKG Ring`, full & selective domain restore with `Interface Remapping` for RMA, Push-Only encrypted backups (`S3 WORM`, `SFTP`, `GitOps`) with offline PQC public-key encryption and `Backup Verify`, deterministic self-healing (`Active -> LKG -> Golden -> Safe Recovery Lockdown`), non-revertible `Revocation Overlay`, and 3-tier reset (`Soft Reset`, `Factory Reset OOBE`, `Crypto-Shred`) (`BCK-01..05`).

**Revision 14 — December 1, 2026 (Typed Address Ownership & 3-Tier QoS Subsystem).**
Replaced flat "Virtual IPs" with typed `node_addresses`, `floating_vips` (`input_policy: drop`), `routed_nat_pools` (with blackhole anti-loop routes), `1:1 NAT`, and `Selective Proxy ARP/NDP` (`NTF_PROXY`). Designed 3-tier pure-Netlink QoS: `Fair-AQM` (`sch_cake` + `COBALT` + `IFB`), `SLA-Hierarchical` (`HTB` + `fq_codel`), and `P2 eBPF EDT`, using `tc act_ctinfo cpmark 0x00FF0000` (`IFACE-07`, `QOS-01..04`).

**Revision 13 — December 1, 2026 (Kernel `Port Mirroring` & `P2` Bridge/SVI Contract).**
Designed zero-userspace `TC clsact` + `act_mirred` mirroring (`SPAN`, `RSPAN`, `ERSPAN`) with `TX-only` enforcement, loop skip, cascading MTU checks, Self-DoS caps, RBAC + auto-expire TTL (`IFACE-06`), and `P2` `VLAN-aware Bridge + SVI` (`table bridge firewall`, `br_netfilter` disabled, `STP/RSTP` + `bpdu_guard`, Standby port block).

**Revision 12 — December 1, 2026 (Strictly Typed Policy Object Model).**
Replaced untyped aliases with 6 OSI object classes (`addresses`, `services`, `domains`, `urls`, `identities`, `schedules`), immutable `builtin:*` objects, nested group DAGs (`max_depth <= 4`), protocol-bound services, dual-stack IPv4/IPv6 isolation, referential integrity (`in_use`), and `Impact Preview` (`RULE-08`).

**Revision 11 — December 1, 2026 (Multi-WAN, Static Routing & Policy-Based Routing).**
Designed declarative gateways, failover/weighted load-balance gateway groups, PBR rules, unified 32-bit `ct mark`/`meta mark` layout, multi-tier RPDB (`suppress_prefixlength 0`), `mangle_output` symmetry, isolated `SO_BINDTODEVICE`+`SO_MARK` SLA probes, synchronous `conntrack`+`nf_flowtable` flushes on failover, and IPv6 Multi-WAN (`WAN-01..05`).

**Revision 10 — December 1, 2026 (Declarative Zones, NAT, Hairpin NAT & `O(1)` Dispatch).**
Formalized first-class `zones` (`default_intra_zone: deny`), separated `nat` and `rules` with `dnat_ref` dual-tuple verification in `FORWARD`, dynamic WAN `interface_ip` sets, DHCPv6-PD suffix matching, safe `opt-in Hairpin NAT`, `raw notrack + DNAT + synproxy` conflict resolution, and two-stage `iif vmap -> oif vmap` dispatch (`RULE-07`).

**Revision 9 — December 1, 2026 (Threat Intelligence, EDL & Global Safety Guardrails).**
Designed `firewall-ti-ingestor` (`P1`) supporting HTTPS EDL (`ETag`/mTLS/Anti-SSRF), `STIX 2.1`/`TAXII 2.1`, `MISP`, `DNS RPZ`, `NRD`/`NOD`, `ASN -> CIDR`, `Fullbogons`, `JA4`/`SSLBL`, and `Global Safety Guardrails` (`Never-Block Allowlist`, `Blast-Radius` delta checks, `Audit/Shadow Mode`, `Last-Known-Good` + `Stale TTL`) (`TI-01..04`).

**Revision 8 — December 1, 2026 (Declarative Interface DAG via `rtnetlink`).**
Designed physical NICs (PCI/MAC binding, FEC, Jumbo MTU), `LAG`/`Bonding` (`802.3ad LACP`, `min_links`), `802.1Q VLAN`, `802.1ad QinQ`, `Loopback`/`Dummy`, `PPPoE`, `VTI`/`XFRM`, cascading MTU validation, fail-closed `ifindex` reconciliation, and `IFACE-01..05`.

**Revisions 2–7 — October–November 2026 (Foundational Architecture & Iterative Design Reviews).**
Established the baseline Debian Stable + Rust + `nftables`/`conntrack` architecture with optional `XDP/eBPF` acceleration profile, transactional Netlink, Zero-Shell IPC, Boot Lockdown, Immutable A/B `dm-verity` image, OSI L1–L7 matrix, zero-MITM `JA4+`/`SNI` & WireGuard `ZTNA`, and initial out-of-band extension explorations (subsequently moved out of TCB in Revision 31).
