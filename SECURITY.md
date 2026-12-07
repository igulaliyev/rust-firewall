# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `rust-firewall` — including firewall rule bypasses, privilege escalation, authentication or session-binding flaws, cryptographic issues, Netlink parsing bugs, or Web UI CSP/XSS regressions — **please do not open a public GitHub issue**.

Instead, report it privately via email to the maintainer:

- **Contact:** Gulaliyev Ilkin Ilyar oglu — [igulaliyev@outlook.com](mailto:igulaliyev@outlook.com)
- **GitHub:** [@igulaliyev](https://github.com/igulaliyev)

Please include:
1. A clear description of the vulnerability and affected crate(s) or subsystem(s).
2. Minimal reproduction steps, proof-of-concept input, or packet/configuration sample.
3. Potential security impact and any suggested remediation.

You can expect an initial acknowledgment and triage update as quickly as possible. Please allow reasonable time for verification and a coordinated fix before any public disclosure.

---

## Supported Versions

| Branch / Release | Security Updates |
|---|---|
| `main` (current P0 / P1 / P2 development) | Supported |

---

## Core Security Invariants

All changes to `rust-firewall` are gated against the following non-negotiable security properties:

- **Memory safety (`unsafe_code = "deny"`):** Forbidden across all 18 workspace crates in `crates/`, alongside `unwrap_used = "deny"`, `expect_used = "deny"`, and `todo = "deny"`. The sole isolated `unsafe` boundary for `SYS_bpf` / `mmap RingBuf` lives in `ebpf/firewall-bpf-sys`.
- **Zero-Shell / Zero-CLI-Subprocess:** Enforced statically by `scripts/check_zero_shell.py` across all runtime crates and daemons. Kernel interaction uses pure-Rust Netlink only.
- **Permissive, Pure-Rust / `aws-lc-rs` Crypto Supply Chain:** Zero OpenSSL or `ring` dependencies; enforced by `cargo deny` ([deny.toml](deny.toml)).
- **Fail-Closed Management Access:** Default `strict_mtls_fido2` authentication binds sessions to client X.509 certificates (`RFC 8705 x5t#S256`) and hardware-backed FIDO2/WebAuthn; single-factor password login is rejected at schema validation.
- **Air-Gapped Strict CSP Web UI:** `ui/gateway-ui` enforces `trusted-types 'none'`, zero inline scripts/styles, zero `.innerHTML`, and zero external URLs (verified automatically by `just ui-build`).
- **Immutable Appliance Root (`dm-verity` + A/B UKI):** Production images lock down `/usr` via `dm-verity`, encrypt `/var` via TPM 2.0 `LUKS2`, and disable forwarding at boot (`Boot Lockdown`) until policy verification succeeds.
