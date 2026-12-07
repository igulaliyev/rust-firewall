# Contributing to `rust-firewall`

Thank you for your interest in contributing to **`rust-firewall`**! Before opening a Pull Request, please review the requirements below.

---

## 1. Contributor License Agreement (CLA)

`rust-firewall` uses a **dual-licensing model** (`AGPL-3.0-only` + Commercial / OEM License; see [LICENSE](LICENSE) and [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md)). To ensure the project can lawfully offer both open-source and commercial licenses, **all external Pull Requests require signing [CLA.md](CLA.md) before review or merge**.

To sign the CLA, post the following exact comment in your Pull Request thread:

```text
I have read the CLA Document (CLA.md) and I hereby sign the CLA.
```

Pull Requests without a signed CLA cannot be merged into `main`.

---

## 2. Project Technical Invariants

The `rust-firewall` codebase is engineered for critical network infrastructure and enforced by automated quality gates. Every contribution must uphold the following invariants:

- **Memory Safety (`unsafe_code = "deny"`):** The root workspace forbids `unsafe` code (`unsafe_code = "deny"`), as well as Clippy `unwrap_used`, `expect_used`, and `todo`.
- **Zero-Shell / Zero-CLI-Subprocess:** None of the 18 workspace crates in `crates/` may invoke `/bin/sh`, `nft`, `ip`, `iptables`, `conntrack`, or other external CLI tools. All kernel state management must use typed pure-Rust Netlink. Verified by `python3 scripts/check_zero_shell.py`.
- **Third-Party License Hygiene (`deny.toml`):** Adding third-party dependencies with copyleft licenses (`GPL`, `AGPL`, `LGPL`, `MPL`) or banned C libraries (`libnftables`/`nftnl`, `rusqlite`, `pcap`, `openssl-sys`) is prohibited. All third-party crates must use permissive licenses allowlisted in [deny.toml](deny.toml).
- **Air-Gapped, English-Only Web UI (`ui/gateway-ui`):** External URLs, CDN assets, `.innerHTML`, and inline scripts/styles are forbidden. All user-facing UI text, labels, modals, error messages, and comments in `ui/gateway-ui/` must be strictly in **English** (`<html lang="en">`, zero Cyrillic in built assets). Enforced automatically during `just ui-build` by `ui/gateway-ui/scripts/bundle_assets.mjs`.
- **Isolated eBPF Crates (`ebpf/`):** `ebpf/firewall-ebpf` (`MIT OR GPL-2.0-only` for Linux BPF verifier compatibility) and `ebpf/firewall-bpf-sys` (`MIT OR Apache-2.0`) are kept outside `crates/*` in `workspace.exclude`.

---

## 3. Pre-PR Verification Checks

Run the local quality gates before submitting a Pull Request (via `Justfile` or direct commands):

```bash
just check
just test-unit
just test-ebpf
just ui-build
just image-summary
```

Equivalent direct commands:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo check --workspace --bins --features firewall-crypto/appliance-release,firewall-agent/appliance-release,firewall-api/appliance-release,firewall-l7-guard/appliance-release,firewall-cli/appliance-release,firewall-dns-proxy/appliance-release,firewall-privileged/appliance-release
cargo deny check licenses bans sources
python3 scripts/check_zero_shell.py
cargo test --workspace
```

---

## 4. Reporting Security Vulnerabilities

If you discover a security issue (rule bypass, privilege escalation, authentication flaw, or cryptographic bug), **do not open a public issue**. Report it directly to the maintainer at [igulaliyev@outlook.com](mailto:igulaliyev@outlook.com) (see [SECURITY.md](SECURITY.md)).
