# Коммерческое лицензирование `rust-firewall` (Dual Licensing)

Copyright (C) 2026 Gulaliyev Ilkin Ilyar oglu (https://github.com/igulaliyev)

Проект **`rust-firewall`** распространяется по модели **двойного лицензирования (Dual Licensing)**:

1. **Открытая лицензия — `AGPL-3.0-only`** (полный текст см. в [LICENSE](LICENSE)).
2. **Коммерческая / OEM-лицензия** — предоставляется по индивидуальному соглашению с правообладателем.

---

## 1. Бесплатное использование по `AGPL-3.0-only`

Вы можете **полностью бесплатно** скачивать, собирать, разворачивать и эксплуатировать `rust-firewall` в личной или корпоративной сетевой инфраструктуре при соблюдении условий [LICENSE](LICENSE):

- **Использование неизменённого `rust-firewall` внутри вашей сети** (включая коммерческие компании и ЦОД) **не требует** открытия исходного кода ваших внутренних систем и приложений.
- **Модификация и распространение** разрешены при условии, что:
  - при распространении изменённых сборок или образов вы предоставляете полный соответствующий исходный код (`Corresponding Source`) под лицензией `AGPL-3.0-only`;
  - если вы модифицируете `rust-firewall` и предоставляете пользователям удалённый сетевой доступ к его интерфейсам (`firewall-api`, `gateway-ui` или производному сервису, включая модели MSSP / SaaS / Cloud NGFW), вы обязаны открыть полный исходный код вашей модифицированной версии под `AGPL-3.0-only` (раздел 13 AGPL-3.0).

---

## 2. Когда требуется коммерческая / OEM-лицензия

Коммерческая лицензия необходима, если вы хотите использовать код `rust-firewall` **без обязательств copyleft-раскрытия `AGPL-3.0-only`**, в том числе в следующих случаях:

- **Проприетарные и закрытые форки:** доработка `rust-firewall` или включение любого из его userspace-крейтов в закрытый коммерческий продукт без публикации исходного кода ваших изменений и связанных модулей.
- **OEM / White-label ПАК (Hardware & Virtual Appliances):** выпуск брендированных аппаратных или виртуальных межсетевых экранов на базе `rust-firewall` с проприетарными модулями, закрытым UI, централизованным управлением или интеграциями.
- **Управляемые сервисы безопасности (MSSP / Cloud NGFW / SaaS):** предоставление модифицированного `rust-firewall` клиентам как облачного или управляемого сервиса без раскрытия исходного кода платформы управления и доработок.
- **Корпоративное сопровождение:** официальные подписанные LTS-релизы, гарантированные обновления безопасности (A/B UKI / `dm-verity`), аудит конфигурации, внедрение, SLA-поддержка и договорные гарантии.

---

## 3. Границы действия и сторонние компоненты

- **Собственный код `rust-firewall`:** все userspace-крейты (`crates/*`), Web UI (`ui/gateway-ui`), фаззеры (`fuzz/`) и сценарии сборки образа распространяются по модели двойного лицензирования (`AGPL-3.0-only` / коммерческая лицензия). Все сторонние Rust-зависимости строго пермиссивные (`MIT`, `Apache-2.0`, `BSD`, `ISC` и др., контролируется через `deny.toml`).
- **Изолированный ядерный eBPF-крейт (`ebpf/firewall-ebpf`):** распространяется под двойной лицензией `MIT OR GPL-2.0-only` (`"Dual MIT/GPL"`) для совместимости с верификатором eBPF ядра Linux (см. `ebpf/firewall-ebpf/LICENSE-MIT` и `ebpf/firewall-ebpf/LICENSE-GPL-2.0`).
- **Сторонние пакеты ОС в загрузочных образах (`image/`):** при сборке или поставке готовых дисковых образов на базе Debian (`Linux` kernel, `nftables`, `systemd`, `openssh-server`, `cryptsetup`, `apparmor` и др.) эти компоненты остаются под их собственными открытыми лицензиями (GPL/LGPL/BSD/MIT/Apache). Коммерческая лицензия не делает стороннее ПО Debian проприетарным и покрывает исключительно код `rust-firewall`, право коммерческой интеграции, подписанные каналы обновлений и поддержку.

---

## 4. Как получить коммерческую лицензию

Для обсуждения коммерческого / OEM-лицензирования, заказной разработки или платного внедрения свяжитесь с автором:

- **Правообладатель:** Gulaliyev Ilkin Ilyar oglu
- **Email:** [igulaliyev@outlook.com](mailto:igulaliyev@outlook.com)
- **GitHub:** [@igulaliyev](https://github.com/igulaliyev)

---

## English Summary — Commercial Licensing

`rust-firewall` is dual-licensed under **GNU AGPL-3.0-only** (see [LICENSE](LICENSE)) and a **Commercial / OEM License**.

- **Free Open-Source Use:** You may freely deploy and operate unmodified `rust-firewall` in personal or enterprise networks under `AGPL-3.0-only`. If you modify and distribute it—or expose a modified version over a network (e.g., MSSP, SaaS, or Cloud NGFW)—you must provide the complete Corresponding Source under `AGPL-3.0-only` (AGPL-3.0 Section 13).
- **Commercial / OEM License:** Required if you wish to embed `rust-firewall` or its crates into proprietary software, ship white-label / OEM appliances with closed-source extensions, operate a proprietary managed firewall service without source disclosure, or obtain signed LTS builds, commercial support, and SLA warranties.
- **Scope:** The isolated kernel eBPF crate (`ebpf/firewall-ebpf`) is dual-licensed `MIT OR GPL-2.0-only` for Linux kernel BPF verifier compatibility. Upstream Debian OS packages included in appliance images (`image/`) remain governed by their respective upstream licenses.
- **Contact:** Gulaliyev Ilkin Ilyar oglu ([@igulaliyev](https://github.com/igulaliyev)) — [igulaliyev@outlook.com](mailto:igulaliyev@outlook.com)
