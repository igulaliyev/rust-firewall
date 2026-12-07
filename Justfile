set shell := ["bash", "-euo", "pipefail", "-c"]

export PATH := env_var_or_default("HOME", "/root") + "/.cargo/bin:" + env_var("PATH")
export CARGO := env_var_or_default("CARGO", "cargo")
export CARGO_NET_OFFLINE := env_var_or_default("CARGO_NET_OFFLINE", "true")
export NIGHTLY_CARGO := env_var_or_default("NIGHTLY_CARGO", "/home/ilking/.rustup/toolchains/nightly-x86_64-unknown-linux-gnu/bin/cargo")

# Базовая проверка форматирования, компиляции, clippy, appliance-release, лицензий и Zero-Shell
check:
    {{CARGO}} fmt --all -- --check
    {{CARGO}} clippy --workspace --all-targets -- -D warnings
    {{CARGO}} check --workspace --bins --features firewall-crypto/appliance-release,firewall-agent/appliance-release,firewall-api/appliance-release,firewall-l7-guard/appliance-release,firewall-cli/appliance-release,firewall-dns-proxy/appliance-release,firewall-privileged/appliance-release
    {{CARGO}} deny check licenses bans sources
    python3 scripts/check_zero_shell.py

# Линтер запрета shell-вызовов и CLI-утилит в крейтах ядра и демонах
lint-zero-shell:
    python3 scripts/check_zero_shell.py

# Юнит-тесты и swtpm-тесты всего workspace (все 18 крейтов)
test-unit:
    {{CARGO}} test --workspace

# Автономные тесты eBPF-крейтов (`ebpf/firewall-ebpf` и `ebpf/firewall-bpf-sys`)
test-ebpf:
    {{CARGO}} test --manifest-path ebpf/firewall-ebpf/Cargo.toml
    {{CARGO}} test --manifest-path ebpf/firewall-bpf-sys/Cargo.toml

# Дифференциальный тест P0 Round-Trip Equivalence Oracle в изолированных netns (Linux 6.12 + sudo)
test-diff-netns:
    FW_RUN_NETNS_TESTS=1 {{CARGO}} test -p firewall-privileged --test oracle_netns -- --nocapture

# Дифференциальный тест P1 Enterprise Netlink Oracle в изолированных netns (bond, 802.1ad, VRF 251, RPDB, TC, NFQUEUE SCM_RIGHTS, HA)
test-diff-netns-p1:
    FW_RUN_NETNS_TESTS=1 {{CARGO}} test -p firewall-privileged --test oracle_p1_netns -- --nocapture

# Дифференциальный тест P2 Extensions Oracle в изолированных netns (VLAN Bridge/DAI, VRF-Lite, XDP/TC EDT/RTT/pwru на Linux 6.12)
test-diff-netns-p2:
    FW_RUN_NETNS_TESTS=1 {{CARGO}} test -p firewall-privileged --test oracle_p2_netns -- --nocapture

# Smoke-тест всех 12 фаззеров (5 P0 + 4 P1 + 3 P2, требует nightly + cargo-fuzz)
fuzz-smoke:
    @echo "Запуск smoke-тестов fuzz/ (12 целей, ASan/UBSan, -runs=2000 -rss_limit_mb=512)"
    for target in fuzz_packet_core fuzz_yaml_guard fuzz_jcs_hybrid_sig fuzz_netlink_decoder fuzz_ssh_dispatch fuzz_tls_quic_ja4 fuzz_dns_wire_ede fuzz_mmdb_and_ti_feeds fuzz_ha_sync_frame fuzz_bridge_dhcp_snoop fuzz_dpop_dbsc_ctap23 fuzz_dns_recursor_dnssec; do \
        ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=0}" RUSTFLAGS="${RUSTFLAGS:--C link-arg=-fuse-ld=lld}" RUSTUP_TOOLCHAIN=nightly {{NIGHTLY_CARGO}} fuzz run --dev --codegen-units 16 -j 2 --fuzz-dir fuzz "$target" -- -runs=2000 -rss_limit_mb=512; \
    done

# Сборка air-gapped Web UI (0 байт Node.js на устройстве)
ui-build:
    test -x ui/gateway-ui/node_modules/.bin/tsc || pnpm --dir ui/gateway-ui install --frozen-lockfile --ignore-scripts
    pnpm --dir ui/gateway-ui run typecheck
    pnpm --dir ui/gateway-ui run build

# Проверка и сборка dev/release профилей образа (Debian 13)
image-summary:
    mkosi --directory image --profile dev summary >/dev/null
    mkosi --directory image --profile release summary >/dev/null

image-dev:
    mkosi --directory image --profile dev build

# Сборка релизного неизменяемого A/B образа (кастомное ядро Linux 6.12 с CONFIG_TCP_AO=y)
image-release: ui-build
    {{CARGO}} build --release --workspace --bins --features firewall-crypto/appliance-release,firewall-agent/appliance-release,firewall-api/appliance-release,firewall-l7-guard/appliance-release,firewall-cli/appliance-release,firewall-dns-proxy/appliance-release,firewall-privileged/appliance-release
    mkosi --directory image --profile release build

# Полный P0 MVP Release Gate
release-gate: check test-unit ui-build test-diff-netns fuzz-smoke image-summary

# Полный P1 Enterprise Release Gate (включает все 18 крейтов, 9+ фаззеров и Linux 6.12 P0+P1 netns оракулы)
release-gate-p1: check test-unit ui-build test-diff-netns test-diff-netns-p1 fuzz-smoke image-summary

# Полный P2 Extensions Release Gate (включает все 18 крейтов + 2 eBPF-крейта, 12 фаззеров и Linux 6.12 P0+P1+P2 netns/eBPF оракулы)
release-gate-p2: check test-unit test-ebpf ui-build test-diff-netns test-diff-netns-p1 test-diff-netns-p2 fuzz-smoke image-summary

# Локальный dev-стек Web UI (фоновый запуск, постоянное состояние и автозапуск systemd --user)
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
