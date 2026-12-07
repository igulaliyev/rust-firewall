set shell := ["bash", "-euo", "pipefail", "-c"]

export PATH := env_var_or_default("HOME", "/root") + "/.cargo/bin:" + env_var("PATH")
export CARGO := env_var_or_default("CARGO", "cargo")
export CARGO_NET_OFFLINE := env_var_or_default("CARGO_NET_OFFLINE", "true")
export NIGHTLY_CARGO := env_var_or_default("NIGHTLY_CARGO", "/home/ilking/.rustup/toolchains/nightly-x86_64-unknown-linux-gnu/bin/cargo")

# Core quality gate: formatting, clippy, appliance-release build check, cargo-deny, and Zero-Shell linter
check:
    {{CARGO}} fmt --all -- --check
    {{CARGO}} clippy --workspace --all-targets -- -D warnings
    {{CARGO}} check --workspace --bins --features firewall-crypto/appliance-release,firewall-agent/appliance-release,firewall-api/appliance-release,firewall-l7-guard/appliance-release,firewall-cli/appliance-release,firewall-dns-proxy/appliance-release,firewall-privileged/appliance-release
    {{CARGO}} deny check licenses bans sources
    python3 scripts/check_zero_shell.py

# Static Zero-Shell linter forbidding shell calls and CLI subprocesses in core crates and daemons
lint-zero-shell:
    python3 scripts/check_zero_shell.py

# Unit and swtpm tests across the entire workspace (all 18 crates)
test-unit:
    {{CARGO}} test --workspace

# Standalone tests for isolated eBPF crates (`ebpf/firewall-ebpf` and `ebpf/firewall-bpf-sys`)
test-ebpf:
    {{CARGO}} test --manifest-path ebpf/firewall-ebpf/Cargo.toml
    {{CARGO}} test --manifest-path ebpf/firewall-bpf-sys/Cargo.toml

# P0 Round-Trip Equivalence Oracle differential test in isolated netns (Linux 6.12 + sudo)
test-diff-netns:
    FW_RUN_NETNS_TESTS=1 {{CARGO}} test -p firewall-privileged --test oracle_netns -- --nocapture

# P1 Enterprise Netlink Oracle differential test in isolated netns (bond, 802.1ad, VRF 251, RPDB, TC, NFQUEUE SCM_RIGHTS, HA)
test-diff-netns-p1:
    FW_RUN_NETNS_TESTS=1 {{CARGO}} test -p firewall-privileged --test oracle_p1_netns -- --nocapture

# P2 Extensions Oracle differential test in isolated netns (VLAN Bridge/DAI, VRF-Lite, XDP/TC EDT/RTT/pwru on Linux 6.12)
test-diff-netns-p2:
    FW_RUN_NETNS_TESTS=1 {{CARGO}} test -p firewall-privileged --test oracle_p2_netns -- --nocapture

# Smoke test for all 12 fuzzers (5 P0 + 4 P1 + 3 P2; requires nightly + cargo-fuzz)
fuzz-smoke:
    @echo "Running fuzz/ smoke tests (12 targets, ASan/UBSan, -runs=2000 -rss_limit_mb=512)"
    for target in fuzz_packet_core fuzz_yaml_guard fuzz_jcs_hybrid_sig fuzz_netlink_decoder fuzz_ssh_dispatch fuzz_tls_quic_ja4 fuzz_dns_wire_ede fuzz_mmdb_and_ti_feeds fuzz_ha_sync_frame fuzz_bridge_dhcp_snoop fuzz_dpop_dbsc_ctap23 fuzz_dns_recursor_dnssec; do \
        ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=0}" RUSTFLAGS="${RUSTFLAGS:--C link-arg=-fuse-ld=lld}" RUSTUP_TOOLCHAIN=nightly {{NIGHTLY_CARGO}} fuzz run --dev --codegen-units 16 -j 2 --fuzz-dir fuzz "$target" -- -runs=2000 -rss_limit_mb=512; \
    done

# Build air-gapped Web UI (0 bytes of Node.js on the appliance)
ui-build:
    test -x ui/gateway-ui/node_modules/.bin/tsc || pnpm --dir ui/gateway-ui install --frozen-lockfile --ignore-scripts
    pnpm --dir ui/gateway-ui run typecheck
    pnpm --dir ui/gateway-ui run build

# Validate and build Debian 13 mkosi dev/release OS image profiles
image-summary:
    mkosi --directory image --profile dev summary >/dev/null
    mkosi --directory image --profile release summary >/dev/null

image-dev:
    mkosi --directory image --profile dev build

# Build production immutable A/B OS image (custom Linux 6.12 kernel with CONFIG_TCP_AO=y)
image-release: ui-build
    {{CARGO}} build --release --workspace --bins --features firewall-crypto/appliance-release,firewall-agent/appliance-release,firewall-api/appliance-release,firewall-l7-guard/appliance-release,firewall-cli/appliance-release,firewall-dns-proxy/appliance-release,firewall-privileged/appliance-release
    mkosi --directory image --profile release build

# Full P0 MVP Release Gate
release-gate: check test-unit ui-build test-diff-netns fuzz-smoke image-summary

# Full P1 Enterprise Release Gate (all 18 crates, 9+ fuzzers, Linux 6.12 P0+P1 netns oracles)
release-gate-p1: check test-unit ui-build test-diff-netns test-diff-netns-p1 fuzz-smoke image-summary

# Full P2 Extensions Release Gate (all 18 crates + 2 eBPF crates, 12 fuzzers, Linux 6.12 P0+P1+P2 netns/eBPF oracles)
release-gate-p2: check test-unit test-ebpf ui-build test-diff-netns test-diff-netns-p1 test-diff-netns-p2 fuzz-smoke image-summary

# Local Web UI dev stack (background runner, persistent state, systemd --user autostart)
dev-up:
    ./scripts/dev_stack.sh up

dev-down:
    ./scripts/dev_stack.sh down

dev-restart:
    ./scripts/dev_stack.sh restart

dev-rebuild:
    ./scripts/dev_stack.sh rebuild

dev-status:
    ./scripts/dev_stack.sh status

dev-logs:
    ./scripts/dev_stack.sh logs

dev-autostart-off:
    ./scripts/dev_stack.sh autostart-disable
