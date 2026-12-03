set shell := ["bash", "-euo", "pipefail", "-c"]

export CARGO := env_var_or_default("CARGO", "cargo")

# Базовая проверка форматирования, компиляции, clippy и Zero-Shell
check:
    {{CARGO}} fmt --all -- --check
    {{CARGO}} check --workspace --lib
    {{CARGO}} clippy --workspace --all-targets --all-features -- -D warnings
    python3 scripts/check_zero_shell.py

# Линтер запрета shell-вызовов и CLI-утилит в крейтах ядра и демонах
lint-zero-shell:
    python3 scripts/check_zero_shell.py

# Юнит-тесты и property-тесты всего workspace
test-unit:
    {{CARGO}} test --workspace

# Дифференциальный тест Round-Trip Equivalence Oracle в изолированных netns (требует root/CAP_NET_ADMIN)
test-diff-netns:
    sudo -E {{CARGO}} test --manifest-path tests/differential/Cargo.toml

# 5-минутный smoke-тест всех фаззеров с лимитом RSS <= 512 МБ (требует nightly + cargo-fuzz)
fuzz-smoke:
    @echo "Запуск smoke-тестов fuzz/ (ASan/UBSan, rss_limit_mb=512, max_total_time=300)"
    cd fuzz && for target in fuzz_packet_core fuzz_config_and_jcs fuzz_policy_ir_and_nft_batch fuzz_crypto_envelopes fuzz_diag_ssrf_and_filter_ast; do \
        cargo +nightly fuzz run "$$target" -- -rss_limit_mb=512 -max_total_time=300; \
    done

# Сборка air-gapped Web UI (0 байт Node.js на устройстве)
ui-build:
    pnpm --dir ui/gateway-ui install --frozen-lockfile --ignore-scripts
    pnpm --dir ui/gateway-ui build

# E2E тесты Web UI (Playwright: CSP, Trusted Types, CSRF/EventSource, XSS)
ui-test:
    pnpm --dir ui/gateway-ui test:e2e

# Сборка dev-профиля образа в QEMU/OVMF/swtpm (поверх ядра Debian 13)
image-dev:
    mkosi --directory image --profile dev-stock-kernel build

# Сборка релизного неизменяемого A/B образа (кастомное ядро Linux 6.12 с CONFIG_TCP_AO=y)
image-release:
    mkosi --directory image build
