# Руководство контрибьютора (`CONTRIBUTING.md`)

Спасибо за интерес к **`rust-firewall`**! Перед отправкой Pull Request, пожалуйста, ознакомьтесь с требованиями ниже.

---

## 1. Обязательное подписание CLA

Проект `rust-firewall` использует **двойное лицензирование** (`AGPL-3.0-only` + коммерческая лицензия, см. [LICENSE](LICENSE) и [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md)). Чтобы проект мог законно предоставлять как открытую, так и коммерческую лицензию, **все внешние Pull Request принимаются только после подписания [CLA.md](CLA.md)**.

Чтобы подписать CLA, оставьте в вашем Pull Request комментарий:

```text
I have read the CLA Document (CLA.md) and I hereby sign the CLA.
```

> **For English-speaking contributors:** Before a Pull Request can be reviewed or merged, please read [CLA.md](CLA.md) and post the exact comment above in your Pull Request thread.

Pull Request'ы без подписанного CLA не могут быть приняты в основную ветку.

---

## 2. Технические инварианты проекта

Кодовая база `rust-firewall` спроектирована для критической сетевой инфраструктуры и проверяется автоматическими воротами качества. Все изменения обязаны соблюдать следующие правила:

- **Безопасность памяти (`#![forbid/deny(unsafe_code)]`):** в корневом workspace запрещён `unsafe`-код (`unsafe_code = "deny"`), а также `unwrap_used`, `expect_used` и `todo` в Clippy.
- **Zero-Shell / Zero-CLI-Subprocess:** ни один из 13 боевых крейтов в `crates/` не имеет права вызывать `/bin/sh`, `nft`, `ip`, `iptables`, `conntrack` и другие внешние CLI-утилиты. Вся работа с ядром выполняется через типизированный pure-Rust Netlink. Проверяется скриптом `python3 scripts/check_zero_shell.py`.
- **Чистота лицензий зависимостей (`deny.toml`):** запрещено добавлять сторонние зависимости с copyleft-лицензиями (`GPL`, `AGPL`, `LGPL`, `MPL`) и запрещённые C-библиотеки (`libnftables`/`nftnl`, `rusqlite`, `pcap`, `openssl-sys`). Все сторонние крейты должны иметь строго пермиссивные лицензии из белого списка [deny.toml](deny.toml).
- **Air-Gapped Web UI (English-only):** в `ui/gateway-ui` запрещены внешние URL, CDN-ресурсы и inline-скрипты. Весь пользовательский интерфейс админ-панели (`ui/gateway-ui`) обязан оставаться строго на **английском языке** (`<html lang="en">`, без кириллицы в `index.html`/`styles.css`/`app.js`) — все новые фичи и изменения в Web UI должны добавляться только на английском. Проверяется автоматически при сборке в `ui/gateway-ui/scripts/bundle_assets.mjs` (`just ui-build`).
- **Изолированный eBPF-крейт (`ebpf/firewall-ebpf`):** вынесен в `workspace.exclude` и лицензируется под `MIT OR GPL-2.0-only` для совместимости с верификатором Linux eBPF.

---

## 3. Проверки перед отправкой Pull Request

Запустите базовый набор проверок локально (через `Justfile` или напрямую):

```bash
just check
just test-unit
just ui-build
just image-summary
```

Или эквивалентными командами:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo check --workspace --bins --features firewall-crypto/appliance-release,firewall-agent/appliance-release,firewall-api/appliance-release
cargo deny check licenses bans sources
python3 scripts/check_zero_shell.py
cargo test --workspace
```

---

## 4. Сообщение об уязвимостях

Если вы обнаружили проблему безопасности (обход правил фильтрации, утечку привилегий, ошибки в аутентификации или криптографии), пожалуйста, **не открывайте публичный Issue** — свяжитесь напрямую с автором по адресу [igulaliyev@outlook.com](mailto:igulaliyev@outlook.com).
