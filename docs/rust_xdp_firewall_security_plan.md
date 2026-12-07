# Enterprise Firewall Architecture & Security Plan (Index)

> **Note:** The original design-phase Russian specification draft has been superseded by the structured English documentation set below (the full original Russian draft remains preserved in Git history).

## Documentation Map

- **[Architecture & Security Overview](ARCHITECTURE.md)** — Core NGFW architecture (`Debian 13 trixie`, `Linux 6.12 LTS`, 100% safe Rust Control Plane with `unsafe_code = "deny"` and Zero-Shell, pure-Rust Netlink data plane, OSI L1–L7 matrix, cryptography & TPM 2.0 / A/B UKI, Multi-WAN / BIRD 2 / QoS, inline IPS & Protective DNS, Threat Intelligence Guardrails, Native Active/Passive HA, Telemetry, Diagnostics, Hardware SLOs, and P0/P1/P2 Release Gates).
- **[Installation & Build Guide](INSTALLATION.md)** — Prerequisites, zero-root local development stack (`just dev-up`), building release binaries and the air-gapped Web UI from source, building the immutable Debian 13 `mkosi` A/B UKI appliance image and custom Linux 6.12 `CONFIG_TCP_AO=y` kernel, and running isolated `netns` labs & fuzzers.
- **[Configuration & Operations Guide](CONFIGURATION.md)** — First-boot OOBE onboarding, `strict_mtls_fido2` vs `standard_mfa_restricted_ip` authentication profiles, hardened OpenSSH (`_fwcli`), declarative `cluster_shared` / `node_local` YAML schema, `firewall-cli` `commit-confirm` workflow, Multi-Draft Staging & Async Four-Eyes, hybrid PQC DR backups (`age1pq1` + `Ed25519 + ML-DSA-65`), A/B updates, Break-Glass, and `crypto-shred`.
- **[Isolated Telemetry Relay (`Companion VM` in `vrf-telemetry`)](firewall_companion_vm_architecture.md)** — Zero-Inbound / Push-Only `HTTP/1.1 mTLS 204 No Content` telemetry diode architecture, hypervisor channel bans, and external AAA/PKI/NAC separation.
- **[Future & External Extensions](future_extensions_architecture.md)** — Out-of-TCB adjacent DMZ and analytics nodes (Mail Security Gateway + CDR/Sandbox, DMZ WAF & AI/MCP Gateway, Propose-Only AI-SOC, Carrier/DC P2+ profiles).
- **[Architectural Revision History](CHANGELOG.md)** — Complete chronological log of architectural revisions and security hardening milestones.
