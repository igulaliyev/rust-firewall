set shell := ["bash", "-euo", "pipefail", "-c"]

export CARGO := env_var_or_default("CARGO", "cargo")

# Базовая проверка форматирования, компиляции, clippy, appliance-release, лицензий и Zero-Shell
check:
    {{CARGO}} fmt --all -- --check
    {{CARGO}} clippy --workspace --all-targets -- -D warnings
    {{CARGO}} check --workspace --bins --features firewall-crypto/appliance-release,firewall-agent/appliance-release,firewall-api/appliance-release
    {{CARGO}} deny check licenses bans sources
    python3 scripts/check_zero_shell.py

# Линтер запрета shell-вызовов и CLI-утилит в крейтах ядра и демонах
lint-zero-shell:
    python3 scripts/check_zero_shell.py

# Юнит-тесты и swtpm-тесты всего workspace
test-unit:
    {{CARGO}} test --workspace

# Дифференциальный тест Round-Trip Equivalence Oracle в изолированных netns (Linux 6.12 + sudo)
test-diff-netns:
    FW_RUN_NETNS_TESTS=1 {{CARGO}} test -p firewall-privileged --test oracle_netns -- --nocapture

# Smoke-тест всех 5 фаззеров (требует nightly + cargo-fuzz)
fuzz-smoke:
    @echo "Запуск smoke-тестов fuzz/ (ASan/UBSan, -runs=2000 -rss_limit_mb=512)"
    for target in fuzz_packet_core fuzz_yaml_guard fuzz_jcs_hybrid_sig fuzz_netlink_decoder fuzz_ssh_dispatch; do \
        {{CARGO}} +nightly fuzz run --fuzz-dir fuzz "$$target" -- -runs=2000 -rss_limit_mb=512; \
    done

# Сборка air-gapped Web UI (0 байт Node.js на устройстве)
ui-build:
    pnpm --dir ui/gateway-ui install --frozen-lockfile --ignore-scripts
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
    {{CARGO}} build --release --workspace --bins --features firewall-crypto/appliance-release,firewall-agent/appliance-release,firewall-api/appliance-release
    mkosi --directory image --profile release build

# Полный P0 MVP Release Gate
release-gate: check test-unit ui-build test-diff-netns fuzz-smoke image-summary
