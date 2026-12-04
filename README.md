# rust-firewall

Корпоративный межсетевой экран (NGFW Appliance) с открытым исходным кодом на базе **Debian 13 (`trixie`)**, **Linux 6.12 LTS**, **100% безопасного Rust Control Plane** (`unsafe_code = "deny"`, Zero-Shell) и **pure-Rust Netlink (`NFNL_SUBSYS_NFTABLES`)**.

> **English summary:** `rust-firewall` is a memory-safe, zero-shell enterprise stateful firewall and network security appliance built in pure Rust over Linux `nftables`/Netlink, featuring hybrid post-quantum configuration/backup cryptography (`Ed25519 + ML-DSA-65`, `age`, TPM 2.0), an air-gapped local Web UI (`gateway-ui`), and an immutable A/B UKI OS image (`mkosi`). Dual-licensed under **`AGPL-3.0-only`** and a **Commercial / OEM License** (see [LICENSE](LICENSE) and [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md)).

---

## Ключевые особенности архитектуры

- **Pure-Rust Netlink Data Plane (`NFNL_SUBSYS_NFTABLES`):** атомарное применение таблиц, цепочек и сетов `nftables` напрямую через сокеты Netlink — без C-библиотек `libnftables`/`libnftnl` и без вызовов CLI (`nft`, `ip`, `/bin/sh`).
- **Строгая безопасность памяти и Zero-Shell:** во всём workspace действуют `unsafe_code = "deny"`, `unwrap_used = "deny"`, `expect_used = "deny"` и статический линтер `scripts/check_zero_shell.py`.
- **Разделение привилегий:** узкий привилегированный демон `firewall-privileged` принимает только типизированные IPC-команды, а оркестратор `firewall-agent`, API `firewall-api` и диагностика `firewall-diag` работают с минимальными правами.
- **Контролируемое применение изменений (`Commit-Confirm` + симулятор):** валидация, анализ затенения правил (`policy-ir`), пошаговый симулятор потоков (`policy-core`), автоматический откат при сбое и мгновенный отзыв активных соединений (`conntrack`).
- **Гибридная постквантовая криптография и TPM 2.0 (`firewall-crypto`):** подписанное кольцо ревизий конфигурации (`Ed25519 + ML-DSA-65`), криптографическая цепочка хэшей аудита (`Hash-Chain`), постквантовые DR-бэкапы (`age`) и интеграция с TPM 2.0 (`tss-esapi`).
- **Air-Gapped Web UI (`ui/gateway-ui`):** локальная консоль управления на TypeScript с нулём внешних URL и нулём `Node.js` на самом устройстве.
- **Неизменяемый A/B образ устройства (`image/`):** сборка загрузочного образа Debian 13 (`mkosi`, `dm-verity`, подписанный UKI, A/B слоты обновления, кастомный профиль ядра Linux 6.12 с `CONFIG_TCP_AO=y`).

---

## Структура репозитория

| Компонент | Назначение |
|---|---|
| `crates/packet-core` | Общие сетевые типы, разбор L2–L4 заголовков, `Community ID v1` и базовый симулятор |
| `crates/policy-ir` | Типизированное промежуточное представление политики, DAG интерфейсов/объектов, анализ затенения |
| `crates/policy-core` | Эталонный интерпретатор и валидатор правил доступа |
| `crates/firewall-crypto` | Гибридные подписи, JCS, `Hash-Chain` аудита, PKI, `Crypto-PAn`, TPM 2.0 и PQC DR-бэкапы |
| `crates/firewall-config` | Парсинг конфигурации, YAML guard, атомарное кольцо ревизий и оверлей отзывов |
| `crates/firewall-netlink` | Pure-Rust Netlink (`NFNL_SUBSYS_NFTABLES`, `rtnetlink`, `ctnetlink`, `nflog`/`nftrace`) |
| `crates/firewall-privileged` | Изолированный демон привилегированных транзакций Netlink, `sysctl` и `trace_watchdog` |
| `crates/firewall-agent` | Оркестратор Control Plane, `Barrier-First Saga`, `commit-confirm`, IPC-сервер и `time_floor` |
| `crates/firewall-api` | Management HTTP/SSE API (`mTLS`, MFA/TOTP, CSRF, rate-limit, 0 сетевых привилегий) |
| `crates/firewall-cli` | CLI-интерфейс и диспетчер защищённых SSH-команд |
| `crates/firewall-telemetry` | RAM ring-buffers, SPSC-очереди и `sd_notify` телеметрия |
| `crates/firewall-diag` | Zero-Shell диагностика: `Anti-SSRF` зонды, RAM PCAPNG, `Secret Redactor`, `Self-Check`, Support Bundle |
| `crates/firewall-update` | Проверка манифестов и управление A/B слотами обновлений |
| `ui/gateway-ui` | Статический air-gapped Web UI (TypeScript, собирается в CI/локально без Node.js в образе) |
| `image/` | Конфигурации `mkosi` (профили `dev`/`release`), `repart.d`, `ukify.conf`, `systemd` и ядро Linux 6.12 |
| `fuzz/` | Набор `cargo-fuzz` целей (парсеры пакетов, YAML, JCS/гибридные подписи, Netlink, SSH-диспетчер) |
| `ebpf/firewall-ebpf` | Изолированный `#![no_std]` крейт-заглушка под будущий профиль ускорения P2 (XDP/TC eBPF на Aya) |

### Архитектурная документация

- [docs/rust_xdp_firewall_security_plan.md](docs/rust_xdp_firewall_security_plan.md) — основной план архитектуры, модели безопасности и матрицы испытаний (P0–P2).
- [docs/firewall_companion_vm_architecture.md](docs/firewall_companion_vm_architecture.md) — архитектура изолированного телеметрического релея (`Companion VM`).
- [docs/future_extensions_architecture.md](docs/future_extensions_architecture.md) — смежные продукты, вынесенные за пределы TCB шлюза (`Mail Security Gateway`, `WAF & AI/MCP Gateway`, `Out-of-Band AI-SOC`).
- [docs/CHANGELOG.md](docs/CHANGELOG.md) — история архитектурных редакций.

---

## Сборка и проверка

В проекте настроен [Justfile](Justfile) для всех этапов проверки и сборки:

```bash
# Форматирование, Clippy, release-проверка, cargo-deny (лицензии и запреты) и Zero-Shell линтер
just check

# Юнит-тесты всего workspace
just test-unit

# Сборка air-gapped Web UI (ui/gateway-ui/dist)
just ui-build

# Проверка профилей образа mkosi (dev и release)
just image-summary

# Полный P0 MVP Release Gate (включает netns-оракул и fuzz smoke-тесты)
just release-gate
```

---

## Лицензирование и коммерческое использование / Licensing

Проект распространяется по модели **двойного лицензирования (Dual Licensing)**:

- **Открытая лицензия (`AGPL-3.0-only`):** весь собственный userspace-код, Web UI и инструменты сборки доступны свободно под [GNU Affero General Public License v3.0](LICENSE). Вы можете **бесплатно** разворачивать и использовать неизменённый `rust-firewall` в личной и корпоративной инфраструктуре.
- **Коммерческая / OEM-лицензия:** если вам требуется встраивание `rust-firewall` в закрытые продукты, выпуск OEM/white-label ПАК, запуск проприетарных управляемых сервисов (MSSP / Cloud NGFW) без раскрытия исходного кода, либо платная поддержка, внедрение и подписанные LTS-сборки — см. [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md).
- **Изолированный eBPF-крейт (`ebpf/firewall-ebpf`):** распространяется под двойной лицензией `MIT OR GPL-2.0-only` (`"Dual MIT/GPL"`) для совместимости с верификатором eBPF ядра Linux.
- **Сторонние компоненты образа (`image/`):** пакеты Debian, ядро Linux и системные службы внутри собираемых образов остаются под своими исходными лицензиями (GPL/LGPL/BSD/MIT/Apache).

### Контакты для коммерческого лицензирования и поддержки

- **Автор / Правообладатель:** Gulaliyev Ilkin Ilyar oglu
- **Email:** [igulaliyev@outlook.com](mailto:igulaliyev@outlook.com)
- **GitHub:** [@igulaliyev](https://github.com/igulaliyev)

### Вклад в проект (Contributions)

Pull Request'ы приветствуются! Перед отправкой PR ознакомьтесь с [CONTRIBUTING.md](CONTRIBUTING.md) и подпишите [CLA.md](CLA.md) (требуется для сохранения модели двойного лицензирования).
