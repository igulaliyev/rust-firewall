# Configuration & Operations Guide

This guide explains how to initialize, configure, and operate **`rust-firewall`** via the Air-Gapped Web UI (`gateway-ui`) and the `firewall-cli` tool.

For build and installation instructions, see the [Installation & Build Guide](INSTALLATION.md).

---

## 1. Initial Setup (OOBE — Out-of-Box Experience)

`rust-firewall` ships with **zero default passwords**. On first boot (or first start of the local dev stack), `firewall-api` generates a single-use cryptographic `bootstrap.token` for initial Super-Admin provisioning.

### Step 1.1: Retrieve the Bootstrap Token

- **Local Development Stack (`just dev-up`):**
  ```bash
  just dev-status
  # or read directly:
  cat ~/.local/state/rust-firewall-dev/run/bootstrap.token
  ```
- **Production Appliance (console / UART):**
  ```bash
  cat /run/firewall/bootstrap.token
  ```

### Step 1.2: Complete the OOBE Wizard

1. Open the management portal in your browser:
   - Local dev stack: `https://localhost:8443`
   - Production appliance: `https://<mgmt-ip>:8443` (or your configured management port inside `vrf-mgmt`)
2. Enter the one-time `bootstrap.token`.
3. Create the initial **Super-Admin** account:
   - Enroll **TOTP** (RFC 6238 authenticator app) and/or a hardware **FIDO2 / WebAuthn** security key (`CTAP 2.1/2.3`).
   - Optionally generate and download a client **mTLS `.p12`/`.pfx` certificate** issued by the built-in TPM-backed `Management Client CA`, and import it into your browser/OS keychain.
4. Once OOBE completes, the bootstrap token is invalidated and persisted state is stored in `auth_store.json` (`~/.local/state/rust-firewall-dev/api-state/auth_store.json` in dev, `/var/lib/firewall-api/auth_store.json` on appliance).

---

## 2. Management Access & Authentication Profiles

Management access is configured under `cluster_shared.management_auth` and enforced across both kernel `nftables` sets (`@mgmt_web_allowed_v4/v6`, `@mgmt_web_ports`, `@mgmt_ssh_allowed_v4/v6`, `@mgmt_ssh_ports`) and `firewall-api`.

### Web Portal Authentication Profiles

Single-factor password-only authentication is **prohibited at schema validation** (`ERR_SINGLE_FACTOR_FORBIDDEN`). Two hardened profiles are supported:

1. **`strict_mtls_fido2` (Default / Recommended for Production):**
   - Requires a valid client X.509 certificate verified in `rustls` (canonical DER + leaf SPKI verification) before reaching API handlers.
   - Binds sessions and API tokens to the client certificate thumbprint (`RFC 8705 x5t#S256`) and hardware-backed FIDO2/WebAuthn (`BE=0`, `BS=0`, `UV=1`).
   - Supports P2 `RFC 9449 DPoP` (`Ed25519`), `DBSC`, and `CTAP 2.3 ML-DSA-65`.
2. **`standard_mfa_restricted_ip` (Optional):**
   - Uses `Argon2id` password verification **plus mandatory 2FA** (TOTP or FIDO2).
   - Requires explicit source CIDR allowlists (`0.0.0.0/0` and `::/0` are rejected by the policy validator).

### Safe Port & ACL Changes (Dual-Bind & Self-Lockout Guard)

- **Dual-Bind `commit-confirm`:** When changing the Web HTTPS port or SSH port, `firewall-agent` keeps **both the old and new ports open** until the change is explicitly confirmed (`firewall-cli confirm` or Web UI Confirm). If confirmation times out, the configuration automatically rolls back.
- **Self-Lockout Prevention (`ERR_SELF_LOCKOUT_CIDR`):** The policy compiler blocks any update to `@mgmt_web_allowed_*` or `@mgmt_ssh_allowed_*` that would exclude the IP address of the active administrator session.

### Hardened OpenSSH Access (`_fwcli`)

System `OpenSSH 9.9+` on Debian 13 (`trixie`) is rendered into `tmpfs` (`/run/firewall/ssh/`) with:
- Single unprivileged account `_fwcli` (`AllowUsers _fwcli`), `ForceCommand /usr/bin/firewall-cli --ssh-dispatch`, zero `/bin/sh` access, and password authentication disabled.
- Post-quantum key exchange (`mlkem768x25519-sha256`), `PerSourcePenalties on`, and `OpenSSH CA` (`TrustedUserCAKeys`), hardware `sk-ed25519`, or optional `ssh-ed25519` keys.
- Three switchable operational modes:
  - `disabled` — SSH daemon stopped
  - `break_glass_only` — Break-Glass hardware key access only (independent of DNS and external PKI)
  - `cli_enabled` — full RBAC-controlled CLI dispatch via `firewall-cli --ssh-dispatch`

---

## 3. Declarative Configuration Architecture

Every configuration document (`FirewallConfig`, version `1`) enforces strict schema validation (`deny_unknown_fields`, no duplicate keys) and separates node-specific settings from cluster-wide policy for Active/Passive HA compatibility:

```yaml
version: 1
profile: enterprise # branch | enterprise | datacenter10g

node_local:
  node_id: fw-node-a
  hostname: edge-fw-01
  ha_enabled: false
  interfaces:
    - name: wan0
      kind: physical
      # PCI/MAC binding, addresses, MTU, zone membership
    - name: lan0
      kind: physical
  static_routes: []

cluster_shared:
  cluster_id: corp-perimeter-01
  default_action: deny
  zones: []
  objects:
    addresses: []
    services: []
    domains: []
    urls: []
    identities: []
    schedules: []
  groups: []
  routed_nat_pools: []
  nat: {}
  rules: []
  management_auth: {}
  web_gui: {}
  backup: {}
  sysctl_tuning: {}
  # P1 Enterprise domains:
  routing: {}          # Multi-WAN gateways, gateway_groups, PBR rules
  dynamic_routing: ~   # BIRD 2 (BGP/OSPF/BFD/RPKI/RTBH)
  qos: {}              # sch_cake (Fair-AQM) / HTB / IFB
  mirroring: {}        # SPAN / RSPAN / ERSPAN (TX-only, vrf-telemetry)
  l2_storm_control: {} # Broadcast/multicast/unknown-unicast limits
  flowtable: {}        # Selective nf_flowtable @fastpath offload
  ips: {}              # firewall-l7-guard (TLS/QUIC/JA4+) & Suricata EVE
  ti_and_dns: {}       # Anti-SSRF TI feeds, MMDB GeoIP, Protective DNS / DoT / ECH strip
  telemetry: {}        # Split-Path Tap, HeavyKeeper Top-K, OCSF 204 Push Diode
  xdr_posture: {}      # Hybrid-signed Posture Feed & per-node OpenID SSF
  ha: {}               # Native Active/Passive floating VIPs & witness fencing
  ipsec: {}            # strongSwan IKEv2/IPsec (VICI)
  ntp: {}              # chrony (bound to vrf-mgmt)
  dhcp_relay: {}       # Kea DHCP / relay
  # P2 Extension domains:
  bridge_profiles: []  # VLAN-aware Bridge + SVI, DAI/DHCP Snooping, mstpd
  tenant_vrfs: []      # Multi-Tenant VRF-Lite (table 1000..1999)
  inter_vrf_leaks: []  # Controlled inter-VRF routing via FORWARD ACL
  flowspec_rx_rules: []
  ebpf: {}             # XDP Early Filter, TC EDT, TC RTT, pwru
```

### Core Configuration Domains

| Section | Key Capabilities |
|---|---|
| **`node_local.interfaces`** | `physical`, `bond` (802.3ad LACP / active-backup / balance-xor), `vlan_8021q`, `vlan_8021ad` (QinQ), `pppoe`, `wireguard` (with Rosenpass PQ PSK), `xfrm`, `loopback`, `vrf_mgmt` (table 250), `vrf_telemetry` (table 251), `erspan`, `bridge`, `bridge_svi`, `vrf_tenant` |
| **`cluster_shared.zones`** | First-class security zones (`default_intra_zone: deny`), optional ingress/egress interface narrowing |
| **`objects` & `groups`** | Typed OSI catalogs (`addresses`, `services`, `domains`, `urls`, `identities`, `schedules`), built-in immutable `builtin:*` objects, nested group DAGs (`max_depth <= 4`), referential integrity (`in_use`) |
| **`nat` & `rules`** | DNAT, SNAT, `1:1 NAT`, opt-in Hairpin NAT, `routed_nat_pools` (with automatic blackhole anti-loop routes), stateful `FORWARD` rules tagged with 128-bit `ct label` (`rule_uid`, `rule_gen`) for instant active-session revocation |
| **`routing` & `dynamic_routing`** | Multi-WAN gateways, failover / weighted load-balance gateway groups, PBR rules, SLA probing with backup `mark_id` cleanup, BIRD 2 BGP/OSPF/BFD/RPKI/RTBH (RFC 8212/9234, TCP-AO RFC 5925) |
| **`qos` & `flowtable`** | Default `sch_cake` Fair-AQM (COBALT + `diffserv4` + `act_ctinfo cpmark 0x00FF0000`), hierarchical `HTB` + `fq_codel`, P2 eBPF `TC EDT`, selective `nf_flowtable` |
| **`ips` & `ti_and_dns`** | Stage-1 zero-cap `firewall-l7-guard` (`TLS 1.2/1.3`, `QUIC v1/v2`, `JA4+`, bilateral Stream Bypass), Suricata EVE, Anti-SSRF TI feeds (EDL/STIX/MISP/RPZ/NRD) + binary MMDB GeoIP + `Global Safety Guardrails`, Protective DNS (`NXDOMAIN + EDE 15/17`, `ECH` strip, `DoT TCP/853`, safe-Rust DNSSEC recursor) |
| **`ha`** | Native Active/Passive HA without Keepalived/VRRP: `preempt: false`, `rtnetlink` floating VIPs (`IFA_F_NODAD`), witness fencing, `<= 1360 B` WireGuard/mTLS sync frames, userspace `conntrack` external cache |
| **`telemetry`** | Split-Path Tap + `ctnetlink` accounting + `HeavyKeeper Top-K <= 48 MiB` + OCSF `HTTP/1.1 keep-alive mTLS` (`204 No Content`) push diode to `Companion VM` via `vrf-telemetry` |

---

## 4. Safe Change Workflow (`firewall-cli` & Web UI)

### 4.1. CLI Workflow (`commit-confirm`)

All changes go through strict validation, dry-run diff/simulation, and transactional `commit-confirm`:

```bash
# 1. Strictly parse YAML/JSON and run full PolicyIr cross-validation
firewall-cli validate ./firewall.yaml

# 2. Compute a semantic diff between two configurations
firewall-cli diff ./old.yaml ./new.yaml

# 3. Dry-run packet trace through the reference policy-core evaluator
firewall-cli simulate ./new.yaml \
  --src 10.10.20.5 --dst 93.184.216.34 \
  --proto tcp --dport 443 --iif lan0

# 4. Apply with an automatic rollback timer (default 120 seconds)
firewall-cli apply ./new.yaml --ttl 120

# 5. Verify connectivity, then confirm (add --golden to pin as Golden Snapshot)
firewall-cli confirm
# or pin as Golden Snapshot:
firewall-cli confirm --golden

# Or immediately revert a pending unconfirmed commit:
firewall-cli rollback
```

### 4.2. Operational `firewall-cli` Subcommands

| Command | Purpose |
|---|---|
| `firewall-cli status` | Inspect `firewall-agent` orchestrator status (or broker status with `--direct-broker`) |
| `firewall-cli revoke --rule-uid <u32> --rule-gen <u32>` | Immediately revoke an active rule (`ct label`) and persist in `RevocationOverlayV1` |
| `firewall-cli draft list` | List active server-side drafts (up to 16) |
| `firewall-cli draft check <file.yaml> --base-rev <n>` | Run `Semantic Diff + Canary` against a base revision |
| `firewall-cli ha status` | Display Active/Passive HA node state and `preempt: false` status |
| `firewall-cli ha force-promote --reason "..." --fido2-verified` | Emergency manual HA promotion (requires Super-Admin / Break-Glass + Step-Up FIDO2) |
| `firewall-cli diag pcap-banner` / `looking-glass` | Inspect PCAP capture banner (`HeadersOnly` vs `FullPayload`) and read-only BIRD 2 Looking Glass |
| `firewall-cli ti --action status\|guardrails-check` | Inspect Threat Intelligence / MMDB snapshot status and Safety Guardrails |
| `firewall-cli telemetry --action status\|diode-check` | Check RAM telemetry status and verify the `204 No Content` OCSF diode |
| `firewall-cli bridge --action status` | Inspect P2 VLAN-aware Bridge/SVI, DAI/DHCP Snooping, and `mstpd` UDS status |
| `firewall-cli vrf --action status` | Inspect P2 Multi-Tenant VRF-Lite (`1001..2000`) and BGP FlowSpec RX rules |
| `firewall-cli ebpf --action status` | Inspect P2 eBPF acceleration status (`XDP`, `TC EDT`, `TC RTT`, `pwru`) |
| `firewall-cli dpop-proof --htm GET --htu <url>` | Generate a native `RFC 9449 DPoP` proof (`Ed25519`) for API/CLI calls |

> In the local dev stack, pass `--agent-sock ~/.local/state/rust-firewall-dev/run/agent.sock` to connect `firewall-cli` to the dev agent.

### 4.3. Web UI Multi-Draft Staging & Async Four-Eyes

In the Air-Gapped Web UI (`gateway-ui`):
- **Multi-Draft Staging:** Up to 16 concurrent named server-side drafts with optimistic concurrency (`ETag` / `If-Match`, `409 Conflict` detection) and live `Semantic Diff + Canary` previews.
- **Async Four-Eyes (2-of-N, 24h):** High-impact policy commits can require a second independent administrator's approval within 24 hours before activation.
- **Standby Safety Chrome:** When viewing a `Standby` HA node, the Web UI locks into **Read-Only** mode to prevent split-brain edits.

---

## 5. DR Backup, Restore, Updates & Emergency Recovery

### Post-Quantum DR Backups (`age1pq1` + `Ed25519 + ML-DSA-65`)

DR backups are sealed in a two-layer container (`Signed Restore Bundle` inside standard `C2SP age v1.3+` with hybrid `X25519MLKEM768`), removing any dependency on the failed appliance's TPM during disaster recovery:

```bash
# Create a signed & PQ-encrypted DR backup
firewall-cli backup encrypt \
  --in ./firewall.yaml \
  --out ./backup.fwdr \
  --recipient age1pq1... \
  --signing-key-file ./signing-key.json

# Offline break-glass verification and decryption (writes output with mode 0600)
firewall-cli backup decrypt \
  --in ./backup.fwdr \
  --out ./restored-firewall.yaml \
  --identity-file ./age-identity.txt \
  --pubkey-file ./signing-pub.json
```

### A/B Firmware Update Health Check

After booting into a newly updated A/B UKI slot, `firewall-update-health.service` runs:

```bash
firewall-cli update-health-check --state-dir /var/lib/firewall
```

If verification fails before the boot watchdog expires, `systemd-boot` automatically falls back to the previous known-good slot while preserving `RevocationOverlayV1` (preventing security rollback).

### Break-Glass & Crypto-Shred

- **Break-Glass Access:** Available via serial console (UART) and raw-IP `OpenSSH sk-ed25519` without any dependency on DNS, OIDC IdP, or external PKI.
- **Irreversible Decommissioning (`crypto-shred`):** Destroys TPM-bound keys and overwrites the `LUKS2` header in `< 2` seconds without blocking on `TPM2_Clear`:
  ```bash
  firewall-cli crypto-shred
  ```

---

## 6. Environment Variables & Runtime Paths Reference

| Variable | Appliance Default | Local Dev Stack Default | Purpose |
|---|---|---|---|
| `FW_STATE_DIR` | `/var/lib/firewall` | `~/.local/state/rust-firewall-dev/state` | Signed revision ring, keystore, `RevocationOverlayV1` |
| `FW_API_STATE_DIR` | `/var/lib/firewall-api` | `~/.local/state/rust-firewall-dev/api-state` | `auth_store.json`, dev TLS certs, OOBE state |
| `FW_AGENT_SOCK` | `/run/firewall/agent.sock` | `~/.local/state/rust-firewall-dev/run/agent.sock` | `firewall-agent` Control Plane UDS |
| `FW_PRIVILEGED_SOCK` | `/run/firewall/privileged.sock` | `~/.local/state/rust-firewall-dev/run/privileged.sock` | `firewall-privileged` Netlink broker UDS |
| `FW_API_MTLS_SOCK` | `/run/firewall/api-mtls.sock` | `~/.local/state/rust-firewall-dev/run/api-mtls.sock` | Internal mTLS socket |
| `FW_BOOTSTRAP_TOKEN_PATH` | `/run/firewall/bootstrap.token` | `~/.local/state/rust-firewall-dev/run/bootstrap.token` | First-boot OOBE one-time token |
| `FW_UI_DIST_DIR` | `/usr/share/firewall/gateway-ui/dist` | `<repo>/ui/gateway-ui/dist` | Air-gapped static Web UI bundle |
| `FW_API_LISTEN` | `[::]:8443` | `[::]:8443` (or `0.0.0.0:8443`) | Management HTTPS listen socket |
| `FW_DEV_MOCK_DATAPLANE` | *(unset / forbidden in `appliance-release`)* | `1` | Enables zero-root mock dataplane for local development |
