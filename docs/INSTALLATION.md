# Installation & Build Guide

This guide covers all ways to build, install, and run **`rust-firewall`**:

1. [Prerequisites](#1-prerequisites)
2. [Option 1: Local Development Stack (Zero-Root Mock Dataplane)](#2-option-1-local-development-stack-zero-root-mock-dataplane)
3. [Option 2: Building Binaries & Air-Gapped Web UI from Source](#3-option-2-building-binaries--air-gapped-web-ui-from-source)
4. [Option 3: Building the Immutable A/B Appliance Image (Debian 13 + `mkosi`)](#4-option-3-building-the-immutable-ab-appliance-image-debian-13--mkosi)
5. [Option 4: Running Linux 6.12 Isolated `netns` Labs & Fuzzers](#5-option-4-running-linux-612-isolated-netns-labs--fuzzers)

Once installed, proceed to the [Configuration & Operations Guide](CONFIGURATION.md) for Out-of-Box Experience (OOBE) onboarding, authentication profiles, and policy management.

---

## 1. Prerequisites

### Host & Target Platform

- **Target OS:** Debian 13 (`trixie`), `x86_64`, **Linux 6.12 LTS** kernel.
- **Rust Toolchain:** Rust `1.100.1` (pinned in [rust-toolchain.toml](../rust-toolchain.toml) with `rustfmt`, `clippy`, and `llvm-tools-preview`; `rust-version = "1.85"`, Rust Edition 2024).
- **Build & QA Tools:**
  - [`just`](https://github.com/casey/just) (task runner for [Justfile](../Justfile))
  - `cargo-deny` (dependency license and ban verification via [deny.toml](../deny.toml))
  - `python3` (for the static Zero-Shell linter [scripts/check_zero_shell.py](../scripts/check_zero_shell.py))
  - `pnpm` and Node.js (build-time only for compiling TypeScript in `ui/gateway-ui`; **zero bytes of Node.js are shipped on the appliance**)
- **Optional (OS Image Builds):**
  - `mkosi`, `systemd-ukify`, `systemd-boot`, `cryptsetup`, `erofs-utils` / `squashfs-tools`
  - `linux-source-6.12` (required only when rebuilding the custom Linux 6.12 `.deb` kernel with `CONFIG_TCP_AO=y`)
- **Optional (Fuzzing & Differential Oracles):**
  - Rust `nightly` toolchain + `cargo-fuzz` + `lld` (for `just fuzz-smoke`)
  - Root / `sudo` on Linux 6.12 LTS with `nf_conntrack` and `nftables` kernel support (for `just test-diff-netns*`)

### Installing Core Build Dependencies on Debian 13 (`trixie`)

```bash
sudo apt-get update
sudo apt-get install -y \
  build-essential pkg-config clang lld cmake git python3 curl \
  libtss2-dev swtpm swtpm-tools

# Install rustup & pinned toolchain (rust-toolchain.toml auto-selects 1.100.1)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"

# Install task runner and supply-chain linter
cargo install just cargo-deny

# Install pnpm (for building ui/gateway-ui)
corepack enable && corepack prepare pnpm@latest --activate
```

### Clone the Repository

```bash
git clone https://github.com/igulaliyev/rust-firewall.git
cd rust-firewall
```

> **Offline Builds (`CARGO_NET_OFFLINE`):** The repository [Justfile](../Justfile) defaults `CARGO_NET_OFFLINE=true` to support air-gapped environments. For a fresh clone without pre-populated Cargo caches, pass `CARGO_NET_OFFLINE=false` on the first build:
> ```bash
> CARGO_NET_OFFLINE=false cargo fetch
> ```

---

## 2. Option 1: Local Development Stack (Zero-Root Mock Dataplane)

The fastest way to evaluate the Control Plane (`firewall-agent` + RAM telemetry collector + `firewall-api`) and the Air-Gapped Web UI (`ui/gateway-ui`) on a workstation or VM is the local dev stack script ([scripts/dev_stack.sh](../scripts/dev_stack.sh)). It runs completely unprivileged using `FW_DEV_MOCK_DATAPLANE=1` and `--features firewall-agent/dev-mock-hsm`.

### Start the Stack

```bash
CARGO_NET_OFFLINE=false just dev-up
# or directly:
CARGO_NET_OFFLINE=false ./scripts/dev_stack.sh up
```

What `dev-up` does automatically:
1. Creates persistent state directories under `~/.local/state/rust-firewall-dev` (`chmod 700`).
2. Builds the static TypeScript Web UI (`just ui-build` -> `ui/gateway-ui/dist/`).
3. Builds `firewall-agent` and `firewall-api` with `firewall-agent/dev-mock-hsm`.
4. Starts three services (`firewall-agent`, `firewall-agent --telemetry`, and `firewall-api`) via `systemd --user` with autostart (`rust-firewall-dev.target`) if available, or as background processes with logs in `~/.local/state/rust-firewall-dev/logs/`.
5. Waits for `https://localhost:8443/index.html` to return `HTTP 200` and prints the access URLs and OOBE bootstrap token.

### Access the Web UI

- **Localhost:** `https://localhost:8443`
- **LAN / Network:** `https://<host-lan-ip>:8443` (detected automatically and added to `FW_DEV_EXTRA_ORIGINS`)

> Because the dev stack generates a local self-signed TLS certificate on first start, accept the browser warning on initial connection, then complete the OOBE wizard using the bootstrap token printed by `just dev-status`.

### Day-to-Day Dev Stack Management

```bash
just dev-status         # Service status, listen address, HTTPS check, OOBE status/token
just dev-logs           # Show recent logs (or ./scripts/dev_stack.sh logs -f to follow)
just dev-restart        # Restart all dev daemons
just dev-rebuild        # Rebuild Web UI + Rust binaries and restart
just dev-down           # Stop all dev daemons
just dev-autostart-off  # Stop daemons and remove systemd --user autostart units
```

### Customizing the Dev Stack

Environment variables recognized by `scripts/dev_stack.sh`:

| Variable | Default | Description |
|---|---|---|
| `FW_API_LISTEN` | `[::]:8443` (or `0.0.0.0:8443`) | HTTPS listen address and port for `firewall-api` |
| `FW_DEV_BASE_DIR` | `~/.local/state/rust-firewall-dev` | Persistent state, sockets, and log directory (custom paths use PID mode) |
| `FW_NO_SYSTEMD` | `0` | Set to `1` to force background PID mode instead of `systemd --user` |
| `CARGO_NET_OFFLINE` | `true` | Set to `false` if Cargo needs to download crates |

---

## 3. Option 2: Building Binaries & Air-Gapped Web UI from Source

### Build the Static Web UI (`ui/gateway-ui`)

```bash
just ui-build
```

This installs pinned Node dependencies (`pnpm install --frozen-lockfile --ignore-scripts`), runs strict TypeScript type-checking (`tsc --noEmit`), and bundles the static files into `ui/gateway-ui/dist/` (`index.html`, `styles.css`, `app.js`). The bundler (`ui/gateway-ui/scripts/bundle_assets.mjs`) enforces:
- Strict CSP (`trusted-types 'none'`, zero inline scripts/styles, zero `.innerHTML`)
- Air-Gap audit (zero external URLs or CDN references)
- English-Only UI audit (zero Cyrillic characters in built assets)

### Build Production Release Binaries

Production appliance binaries are compiled with the `appliance-release` feature flags (disabling dev mocks and enforcing hardware/TPM and strict authentication checks):

```bash
cargo build --release --workspace --bins --features \
  firewall-crypto/appliance-release,firewall-agent/appliance-release,firewall-api/appliance-release,firewall-l7-guard/appliance-release,firewall-cli/appliance-release,firewall-dns-proxy/appliance-release,firewall-privileged/appliance-release
```

Compiled binaries are placed in `target/release/`:

- `firewall-privileged` — privileged Netlink / sysctl / `SCM_RIGHTS` broker
- `firewall-agent` — policy orchestrator, Barrier-First Saga, revision ring, posture/SSF & telemetry mode (`--telemetry`)
- `firewall-api` — management HTTPS/SSE API and static Web UI server
- `firewall-cli` — administrator CLI and OpenSSH `ForceCommand` dispatcher
- `firewall-l7-guard` — zero-cap Stage-1 inline IPS (`NFQUEUE` via `SCM_RIGHTS`)
- `firewall-ti-ingestor` — Anti-SSRF threat intelligence & MMDB GeoIP ingestor
- `firewall-dns-proxy` — Protective DNS front-end (`UDP/53`, `TCP/53`, `DoT TCP/853`)
- `firewall-ha` — native Active/Passive HA daemon (`preempt: false`, witness fencing)

### Run Quality Gates & Unit Tests

```bash
# Format check, Clippy (-D warnings), appliance-release compile check, cargo-deny, Zero-Shell linter
just check

# Unit and swtpm tests across all 18 workspace crates
just test-unit

# Isolated eBPF crates (ebpf/firewall-ebpf and ebpf/firewall-bpf-sys)
just test-ebpf
```

---

## 4. Option 3: Building the Immutable A/B Appliance Image (Debian 13 + `mkosi`)

`rust-firewall` ships as an immutable, bootable **Debian 13 (`trixie`)** disk image (`image/mkosi.conf`) with:
- **Unified Kernel Images (UKI)** booted via `systemd-boot`
- **A/B root partitions with `dm-verity`** (`image/repart.d/10-root-a.conf`..`22-verity-sig-b.conf`)
- **First-boot TPM 2.0 encrypted `/var` (`LUKS2`)** provisioned via `systemd-repart`
- **Hardened kernel command line** (`ro`, `lsm=landlock,lockdown,yama,apparmor`, `lockdown=integrity`, `module.sig_enforce=1`, `iommu=force`, `usbcore.authorized_default=0`, `nf_conntrack.acct=1`)
- **Hardened `systemd` service units** (`image/systemd/`) with strict sandboxing (`ProtectSystem=strict`, `NoNewPrivileges=yes`, `SystemCallFilter`)

### Step 4.1: Validate `mkosi` Profiles

```bash
just image-summary
```

### Step 4.2: Build a Development Image (Optional)

Uses stock Debian `linux-image-amd64` with serial console (`console=ttyS0`) and debug utilities (`tcpdump`, `ethtool`):

```bash
just image-dev
```

### Step 4.3: Build the Custom Linux 6.12 Kernel with `CONFIG_TCP_AO=y`

Production BGP TCP-AO (RFC 5925) requires `CONFIG_TCP_AO=y` compiled into the kernel (`image/kernel/tcp_ao.config`). On a Debian 13 build host with `linux-source-6.12` installed:

```bash
sudo apt-get install -y linux-source-6.12 bc bison flex libssl-dev libelf-dev dwarves debhelper
./image/kernel/build_kernel_deb.sh
```

The resulting `.deb` packages are cached in `image/kernel/out/` and automatically picked up by `image/mkosi.profiles/release/mkosi.conf`.

### Step 4.4: Build the Production Release Image

```bash
just image-release
```

This runs `just ui-build`, compiles all workspace release binaries with `appliance-release` features, and invokes `mkosi --directory image --profile release build`, producing the bootable `rust-firewall-p2` disk image and split UKI/kernel/initrd artifacts.

### Step 4.5: Deploying & Service Startup Order

Write the generated disk image to your target appliance block device or attach it to a KVM/QEMU virtual machine with UEFI Secure Boot and a virtual/hardware TPM 2.0 device (`swtpm` for VM testing).

At boot, `systemd` brings up the Control Plane in strict dependency order (with IP forwarding disabled until policy verification succeeds — **Boot Lockdown**):

1. `firewall-privileged.service` (root broker with `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN`; conflicts with stock `nftables.service`)
2. `firewall-agent.service` (unprivileged `_fwagent`, loads verified policy revision ring and runs Barrier-First Saga)
3. `firewall-api.service` (unprivileged `_fwapi` with `CAP_NET_BIND_SERVICE` only, serves HTTPS API and static Web UI)
4. Auxiliary unprivileged daemons: `firewall-l7-guard.service`, `firewall-dns-proxy.service`, `firewall-ti-ingestor.service`, `firewall-ha.service`, `firewall-telemetry.service`, `firewall-rosenpass@.service`, and `firewall-update-health.service` (post-upgrade A/B slot verification).

---

## 5. Option 4: Running Linux 6.12 Isolated `netns` Labs & Fuzzers

### Differential Netlink & eBPF Oracles (Linux 6.12 + `sudo`)

These tests create isolated network namespaces (`lab/setup_netns_p0.sh`, `p1`, `p2`), apply compiled `nftables` / `rtnetlink` / `TC` / `NFQUEUE` / `eBPF` rules in the real kernel, and compare packet verdicts against the independent `policy-core` reference evaluator:

```bash
just test-diff-netns      # P0 Round-Trip Equivalence Oracle
just test-diff-netns-p1   # P1 Enterprise Netlink Oracle (bond, QinQ, VRF 251, RPDB, TC, NFQUEUE, HA)
just test-diff-netns-p2   # P2 Extensions Oracle (VLAN Bridge/DAI, VRF-Lite, XDP/TC EDT/RTT/pwru)
```

### Fuzzing Smoke Suite (12 `cargo-fuzz` Targets)

Requires the Rust `nightly` toolchain and `cargo-fuzz`:

```bash
rustup toolchain install nightly
cargo install cargo-fuzz
just fuzz-smoke
```

### Full P2 Release Gate

Runs every check, unit test, eBPF test, Web UI build, P0/P1/P2 netns oracle, all 12 fuzz smoke targets, and `mkosi` profile validation:

```bash
just release-gate-p2
```
