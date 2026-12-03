# Архитектура изолированного релея телеметрии (Companion VM в `vrf-telemetry`), модель Zero-Inbound / Push-Only и внешний контур AAA/NAC

**Статус:** Архитектурное дополнение (строгая модель, Редакция 33) к [rust_xdp_firewall_security_plan.md](rust_xdp_firewall_security_plan.md)  
**Связанные документы:** [CHANGELOG.md](CHANGELOG.md), [future_extensions_architecture.md](future_extensions_architecture.md)  
**Дата:** 2 декабря 2026 года  

---

## 1. Цель и ключевое архитектурное решение

Базовый образ фаервола проектируется как **минимальный неизменяемый appliance** (`Debian Stable 13 trixie`, `Linux 6.12 LTS`, `Rust`, pure-Rust Netlink/`nftables`, `UKI + dm-verity`, правило `Zero-Shell`). Встраивание прямо на шлюз тяжёлых коллекторов логов, колоночных СУБД, `FreeRADIUS`, `net-snmp`, `zabbix-agent` и веб-аналитики разрушает минимальную доверенную базу (`TCB`), нарушает `Zero-Disk-Write` и связывает обновления пакетного тракта с потоком CVE вспомогательных сервисов.

При этом размещение критичных систем безопасности (`PKI`/`OpenBao`, `802.1X FreeRADIUS/NAC`, ключей отзыва или авто-изоляции хостов) внутри недоверенной `Companion VM` либо открытие с неё входящего API на шлюз создавало бы фатальный вектор эскалации привилегий. Поэтому принята архитектура **строго однонаправленного релея телеметрии в выделенном `vrf-telemetry`**.

### Принятый паттерн: Minimal Immutable Firewall + Telemetry-Only Companion VM (`vrf-telemetry`)

1. **Выделенный сетевой контур `vrf-telemetry` (`Zero Inbound`, отсечение от `vrf-mgmt`) и запрет гипервизорных каналов.**
   * `Companion VM` вынесена из административного `vrf-mgmt` в отдельный изолированный **`vrf-telemetry` (`table_telemetry = 251`, RPDB `pref 105`, `forwarding = 0`)** и отдельный VLAN / `Isolated PVLAN`: компрометация `Companion VM` не даёт сетевой видимости рабочих станций администраторов, `Management API`, `IdP`, `OpenBao` и `NAC`.
   * На фаерволе **закрыты все входящие порты** со стороны `Companion VM` (`100% drop` в `filter_input` на `ct state new`). Все соединения телеметрии инициируются **строго исходящим потоком** от шлюза (`Firewall-Initiated`).
   * При совместном размещении на одном гипервизоре **категорически запрещены** `AF_VSOCK`, общие файловые системы (`virtio-fs`, `9p`) и разделяемая память (`ivshmem`) между VM шлюза и `Companion VM` — взаимодействие идёт исключительно через стандартный сетевой стек `virtio-net` внутри `vrf-telemetry`.
2. **Упрощённый однонаправленный транспорт `Push-Only` (`HTTP/1.1 keep-alive mTLS`, `204 No Content`, без HTTP/2 и без TLS Session Tickets).**
   * Чтобы исключить сложный двусторонний мультиплексор кадров `HTTP/2` (`SETTINGS`/`PING`/`WINDOW_UPDATE`/`CONTINUATION`) на стороне шлюза, экспортёр `firewall-telemetry` отправляет батчи раз в **`5` секунд** строго одиночными запросами по постоянному **`HTTP/1.1 keep-alive` соединению поверх `mTLS` (`TLS 1.3`, гибридный `X25519MLKEM768`, `TLS Session Tickets` отключены)** с принудительной ротацией TCP/TLS-сессии раз в `15` минут (перепроверка CRL/сертификата), либо односторонними датаграммами `IPFIX` поверх `WireGuard`.
   * Единственно допустимый успешный ответ приёмника — **`HTTP/1.1 204 No Content` (`0` байт тела, без `Transfer-Encoding` и ненулевого `Content-Length`)**. Клиент на Rust читает с сокета **не более `1024` байт** заголовков с жёстким таймаутом **`1–2` секунды**; при любом ином статусе, попытке передать тело или превышении `1024 Б` сокет немедленно закрывается (`close`/`RST`) и переустанавливается на следующем батче.
   * На `Companion VM` работают только сервисы приёма, индексации и маршрутизации телеметрии: Rust-роутер **`Vector`** (фильтрация шума перед SIEM + слив в **Security Data Lake** `S3/Iceberg OCSF Parquet`), опциональная локальная витрина **`ClickHouse` / `DuckDB` + `VictoriaMetrics` / `VictoriaLogs`**, кэш **`snmp-bridge` (`SNMPv3`)** и **`notification-router`** (отправка операционных уведомлений с короткими учётными данными только к внешним вебхукам, `0` секретов на шлюзе).
3. **Вынос `PKI / OpenBao`, `IdP / Posture Authority` и `802.1X NAC` из недоверенной `Companion VM` в защищённый контур управления.**
   * Корпоративный `IdP`, `PKI` (`step-ca`), хранилище секретов **`OpenBao`** и сервер **`802.1X NAC` (`RadSec + EAP-TLS`)** **никогда не размещаются на недоверенной `Companion VM`** — они работают на отдельных защищённых узлах инфраструктуры ИБ/управления.
   * Фаервол забирает ключи `JWKS`, индивидуальные на каждый узел кластера потоки **`OpenID SSF/CAEP`** и гибридно подписанный **`Ed25519 + ML-DSA-65` `Signed Revocation & Posture Feed`** **напрямую** из доверенного `IdP / Posture Authority` через `vrf-mgmt` (без кэширования и зеркалирования на `Companion VM`!), проверяя криптографическую подпись конверта **до** вызова JSON-парсера.
4. **Изоляция `Admin API` (`vrf-mgmt`) и `Split Web GUI`.** Входящий `Management API` доступен исключительно в `vrf-mgmt` (базовый контур `P0/P1`: обязательный `mTLS` в `Rustls` до `Axum`, `Device-Bound FIDO2` `CTAP 2.1` `BE=0`/`BS=0`/`UV=1`, привязка сессий и токенов к отпечатку клиентского сертификата `RFC 8705 x5t#S256`, `Step-Up FIDO2` + `Four-Eyes`, автономный `Break-Glass` по серийной консоли и `OpenSSH sk-ed25519` без зависимости от DNS/`step-ca` — подробно в разделе 18 [rust_xdp_firewall_security_plan.md](rust_xdp_firewall_security_plan.md)). Локальный `gateway-ui` и аналитический `companion-ui` изолированы на разных origins и независимых OIDC `client_id`/`aud` (`0` reverse-proxy/`iframe`).
5. **Отсутствие обратных петель авто-блокировки с `Companion VM` и вынос смежных продуктов.** `Companion VM` не имеет прав прямой записи в `MISP`/`Posture Authority`, не отправляет управляющие сигналы изоляции напрямую в EDR и не может инициировать блокировки на шлюзе (`edr-xdr-bridge` передаёт обогащённые `OCSF`-карточки во внешний `SIEM / SOAR` строго в режиме `alert_and_enrich` / `propose_only`). Самостоятельные внешние продукты — почтовый шлюз (`Mail Security Gateway + CDR/Sandbox`), DMZ `WAF & AI/MCP Gateway` и внешний `AI-SOC` — вынесены в [future_extensions_architecture.md](future_extensions_architecture.md).

---

## 2. Архитектурная схема взаимодействия (`vrf-telemetry` vs `vrf-mgmt`)

```mermaid
flowchart LR
    subgraph FW["Firewall Appliance (Immutable UKI + dm-verity, Zero-Disk-Write)"]
        DP["Data Plane<br/>nftables / conntrack / nf_flowtable + firewall-l7-guard"]
        CP["Rust Control Plane<br/>Policy Guard, Reconciler, Signed Revision Ring"]
        TEL["firewall-telemetry (Rust)<br/>Split-Path L7 Tap (<=12 pkt / <=12 KB, snaplen>=MTU)<br/>+ Suricata EVE (unix_stream) + HeavyKeeper Top-K"]
        PUSH["Outbound Push Exporter (vrf-telemetry, table 251)<br/>HTTP/1.1 keep-alive mTLS (15m rotate, no tickets)<br/>204 No Content (0 B body), hdr <= 1024 B, 5s"]
        AUTH["Direct Trust Client (vrf-mgmt, table 250)<br/>OIDC JWKS, per-node OpenID SSF/CAEP,<br/>Direct Ed25519+ML-DSA Posture/Revocation Pull"]
        ADMIN["Local Web UI (gateway-ui, 0 Node.js) + Admin API (vrf-mgmt)<br/>mTLS до HTTP + CTAP 2.1 FIDO2 + RFC 8705 x5t#S256<br/>Break-Glass Serial + SSH sk-ed25519"]

        DP <-->|"Pure-Rust Netlink"| CP
        DP -->|"nfnetlink_log + ctnetlink"| TEL
        TEL --> PUSH
        CP --> PUSH
        CP <--> AUTH
        CP <--> ADMIN
    end

    subgraph COMP["Companion VM (недоверенный релей в vrf-telemetry / Isolated PVLAN, 0 PKI/CA секретов)"]
        COL["telemetry-receiver + Vector (Rust)<br/>OCSF/OTLP Push, фильтрация SIEM,<br/>VictoriaLogs/VictoriaMetrics + S3/Iceberg Parquet"]
        NOTIF["notification-router<br/>Email / Webhook / PagerDuty / Chat<br/>(0 токенов на шлюзе)"]
        SNMP["snmp-bridge<br/>SNMPv3 из RAM-кэша"]
        L7A["l7-flow-analytics (опц.)<br/>ClickHouse / DuckDB+Parquet,<br/>App-ID/ETA + математический UEBA-lite"]
        XDR["edr-xdr-bridge (Alert/Enrich Only)<br/>Обогащение OCSF для внешнего SIEM/SOAR<br/>(0 прав авто-изоляции и записи в MISP/IdP)"]
        CUI["companion-ui (отдельный Origin и OIDC aud)<br/>Historical Log Explorer, Long-Term Metrics,<br/>L7/App-ID/UEBA отчёты (0 iframe/proxy)"]
        COL --> SNMP
        COL --> NOTIF
        COL --> CUI
        COL --> L7A
        L7A --> XDR
        L7A --> CUI
    end

    subgraph TRUST["Защищённый контур ИБ и управления (вне Companion VM!)"]
        IDP["Доверенный IdP / step-ca / OpenBao / Posture Authority<br/>HSM/TPM ключи Ed25519 + ML-DSA-65,<br/>per-node SSF/CAEP streams"]
        NAC["Выделенный 802.1X NAC (RadSec TCP/2083 + EAP-TLS)<br/>PacketFence / FreeRADIUS / Kanidm"]
        SOAR["Внешний SIEM / SOAR / EDR / S3 WORM<br/>Принятие решений об изоляции и выпуске IoC"]
    end

    SW["Wi-Fi AP / Коммутаторы 802.1X"]
    NMS["Zabbix / Legacy NMS"]
    ADM["Администратор / Аудитор ИБ (Mgmt VLAN)"]

    PUSH -->|"1. Однонаправленный Push (vrf-telemetry, 5s)<br/>HTTP/1.1 mTLS, 204 No Content (hdr <= 1024 B, 0 inbound)"| COL
    AUTH -->|"2. Прямой Pull (vrf-mgmt, в обход Companion VM!)<br/>Проверка Ed25519+ML-DSA ДО парсинга JSON"| IDP
    COL -->|"3. OCSF Parquet + Hash-Chain аудит"| SOAR
    XDR -->|"4. Обогащённые OCSF алерты (propose_only)"| SOAR
    NMS <-->|"SNMPv3 / Zabbix опрос кэша"| SNMP
    SW <-->|"802.1X / RadSec (напрямую, мимо FW и Companion VM)"| NAC
    NAC <-->|"OIDC / PKI"| IDP
    SOAR -->|"Host Risk / подтверждённый карантин"| IDP
    ADM -->|"Входящий Admin API / gateway-ui (vrf-mgmt)"| ADMIN
    ADM -->|"Отдельный Origin/OIDC aud (noopener)"| CUI
```

---

## 3. Почему Push-Only в `vrf-telemetry` превосходит входящий API (модель угроз)

### 3.1. Типовые векторы взлома фаервола и как они закрыты

| Вектор атаки | Как реализуется при слабой изоляции | Как нейтрализуется в Редакции 33 |
|---|---|---|
| **Утечка секретов PKI/NAC при взломе коллектора логов** | Размещение `OpenBao` или `FreeRADIUS` на одной VM с парсерами телеметрии и `ClickHouse` | **`OpenBao`, `PKI` и `802.1X NAC` физически вынесены** из `Companion VM` в защищённый контур ИБ |
| **Горизонтальная атака с `Companion VM` в `vrf-mgmt`** | Общий Mgmt VLAN позволяет взломанной VM атаковать `Admin API`, `IdP` и рабочие места админов | `Companion VM` заперта в отдельном **`vrf-telemetry` (`table 251`) / `PVLAN`** без маршрута в `vrf-mgmt`, а `AF_VSOCK`/`virtio-fs`/`ivshmem` запрещены |
| **Атака со стороны сервера на HTTP/2 и TLS-стек клиента** | Вредоносный приёмник шлёт бесконечные `HTTP/2 SETTINGS/CONTINUATION` или гигантские `NewSessionTicket` | Используется **`HTTP/1.1 keep-alive` без `Session Tickets`** (ротация раз в `15 мин`), допустим строго **`204 No Content` (`0` байт тела, заголовки `≤ 1024 Б`, таймаут `1–2 с`)**; при отклонении сокет рвётся |
| **Подмена / Replay кэшированного фида отзывов** | Кэширование `Posture/Revocation` на `Companion VM` или парсинг JSON до проверки подписи | Шлюз тянет фид **напрямую из `IdP / Posture Authority` через `vrf-mgmt`** и проверяет гибридную подпись **`Ed25519 + ML-DSA-65` до парсинга JSON** |
| **Ложная авто-блокировка через взломанный мост XDR** | Взломанный `edr-xdr-bridge` изолирует серверы в EDR или пушит фейковые IoC в `MISP → Firewall` | `Companion VM` работает строго в режиме **`alert_and_enrich` (`propose_only`)** без ключей изоляции EDR и без права записи в боевые фиды шлюза |

### 3.2. Сравнение Read-Only (`view`) API и Push-Only (`Zero Inbound`)

| Критерий | Входящий Read-Only API (`view`) | **Push-Only в `vrf-telemetry` (строгая модель)** |
|---|---|---|
| Входящие порты на фаерволе для `Companion VM` | Открыт минимум 1 TCP-порт | **0 открытых портов** (`100% drop` в `filter_input`) |
| Связность с административной сетью `vrf-mgmt` | Общий контур управления | **Полная изоляция** (`table 251` vs `table 250`) |
| Работа филиального шлюза за NAT / CGNAT | Требует проброса портов или обратного туннеля | **Работает из коробки** через исходящий `WireGuard` + `HTTP/1.1 mTLS` |
| Последствие полного `root`-взлома `Companion VM` | Риск разведки, кражи секретов и атак на API | Максимум — потеря внешнего графика мониторинга с немедленным локальным алертом `TELEMETRY_CHANNEL_LOST` |

### 3.3. Жёсткие инварианты «программного Data Diode» на фаерволе
1. **Strict `HTTP/1.1 204` + Response Header Cap (`<= 1024 B`, `0` байт тела):** исходящий Push-клиент на Rust держит `keep-alive` `mTLS` (`TLS 1.3`, `X25519MLKEM768`, без `Session Tickets`, реконнект раз в `15 мин`), отправляет батч раз в `5` секунд, принимает **строго `HTTP/1.1 204 No Content`** без тела (`0` байт) в буфере заголовков **`≤ 1024` байт** с таймаутом **1–2 секунды** и немедленно рвёт сокет при любом теле, `Transfer-Encoding` или превышении `1024 Б`. Никакой мультиплексор `HTTP/2` и никакой JSON/Protobuf-парсер к ответу `Companion VM` не применяются.
2. **Allowlisted Export Schema:** структура экспортируемых метрик, сервисных логов (`Storage=volatile` после `Secret Redactor` + `XSS/ANSI Sanitizer`), решений фаервола, `OCSF DNS Activity (4003)`, метаданных `L7-Enriched Flow` (окно `≤ 12` пакетов / `≤ 12 КБ`, `Community ID v1`, `SNI`, `QUIC v1/v2 SNI`, `JA4+`, `SPLT`, счётчики `ctnetlink`) и транзакций `Suricata EVE` (`unix_stream`) задана статически. Конфигурации правил, секреты и payload пакетов физически недоступны `firewall-telemetry`.
3. **Непрозрачный Push-Only Relay для зашифрованных автобэкапов (опционально):** при ретрансляции резервных копий через `Companion VM` шлюз отправляет **двухслойный PQC-контейнер**: внутренний канонический `Signed Restore Bundle` (заголовок с `cluster_id`, `node_id`, `security_epoch`, `backup_generation`, гибридная подпись `Ed25519 + ML-DSA-65`), обёрнутый снаружи в стандартный **`C2SP age v1.3+`** на гибридный публичный ключ **`mlkem768x25519` (`age1pq1...`, без нестандартного AAD)**; ни `Companion VM`, ни сам шлюз не владеют приватным ключом расшифровки `AGE-SECRET-KEY-PQ-1...`.
4. **Прямой контур доверия мимо `Companion VM`:** все потоки авторизации, отзыва и карантина (`JWKS`, per-node `OpenID SSF`, `Signed Posture & Quarantine Feed`, `TI/EDL`) идут в шлюз напрямую из доверенных источников через `vrf-mgmt` / защищённый `OUTPUT`, полностью минуя `Companion VM`.
5. **Защищённая криптографическая цепочка аудита (`Hash-Chain`):** каждая запись аудита включает монотонный `boot_epoch` (из `TPM NV`), каноническое кодирование полей с префиксами длины, эволюцию ключа **`HMAC-SHA256`** ($M_n = \text{HMAC-SHA256}(K_n, \texttt{0x01} \parallel H_n)$, $K_{n+1} = \text{HMAC-SHA256}(K_n, \texttt{0x02} \parallel \text{be64}(n))$ с `zeroize` старого $K_n$ в RAM) и подписанные контрольные записи `dropped_count` при переполнении буфера — взлом `Companion VM` не позволяет ни подделать задним числом, ни скрытно вырезать события.

---

## 4. Контур аутентификации (AAA / NAC) и прямая доставка отзывов

Встраивание **FreeRADIUS** на шлюз и на недоверенную `Companion VM` **исключено**:

### Контур A: Администраторы, ZTNA/WireGuard и машинные идентичности (`NHI`)
* **Защита портала управления (`Web UI / Management API / CLI` в `vrf-mgmt`):** обязательный **`mTLS`** в `Rustls` до HTTP-парсера `Axum` (от внешнего корпоративного PKI либо от встроенного `TPM`-backed `Management Client CA` шлюза) или опциональный профиль `standard_mfa_restricted_ip` с жёстким запретом однофакторных паролей (`ERR_SINGLE_FACTOR_FORBIDDEN`); базовый `P0/P1` стандарт **`Device-Bound FIDO2` (`WebAuthn` / `CTAP 2.1`, `BE=0, BS=0, UV=1`, `AAGUID allowlist`)** + жёсткая привязка сессионной cookie и токенов к отпечатку клиентского сертификата **`RFC 8705` (`x5t#S256`)** (с опциональным усилением `W3C DBSC`, `RFC 9449 DPoP` и `CTAP 2.3 ML-DSA`); `Cryptographic Action Binding` (`Step-Up FIDO2` + `Four-Eyes 2-of-N`); настраиваемые порты Web/SSH с **`Dual-Bind Commit-Confirm`**, раздельные белые списки `allowed_cidrs` и по-канальный реестр `users[].allowed_channels`; системный `OpenSSH 9.9+` в Debian 13 в трёх режимах (`disabled` / `break_glass_only` / `cli_enabled`, только `_fwcli` + `ForceCommand firewall-cli`, `PerSourcePenalties on`, `OpenSSH CA` и `sk-ed25519` без паролей и `/bin/sh`) и автономный `UART` (подробно в разделе 18 [rust_xdp_firewall_security_plan.md](rust_xdp_firewall_security_plan.md)).
* **Симметричная защита доступа к самой `Companion VM` (Debian 13):** системный `sshd` работает строго на настраиваемом порту в админ-подсети (`allowed_cidrs`), с отключёнными паролями (`PasswordAuthentication no`, `PerSourcePenalties on`) и входом исключительно по сертификатам `OpenSSH CA` или ключам `sk-ed25519`/`ed25519`; веб-портал `companion-ui` защищён настраиваемым HTTPS-портом, фильтром `allowed_cidrs`, обязательным OIDC + MFA с явным белым списком групп (`net_ops`/`security_auditor`) и полным запретом однофакторных паролей.
* **Локальный и облачный `NHI` без лишней инфраструктуры:** внутри шлюза межпроцессный IPC защищается ядерным `SO_PEERCRED` UNIX-сокетов (без локального `SPIRE`-агента), а облачная выгрузка бэкапов в `S3 WORM` использует `OIDC Workload Identity` / клиентский `mTLS`. Секреты внешних интеграций (`SIEM`/`SOAR`/`IdP`) управляются в централизованном **`OpenBao`** внутри защищённого контура ИБ (вне `Companion VM`).

### Контур B: L2-доступ к Wi-Fi и портам коммутаторов (`802.1X / RadSec`)

| Устаревшая практика (запрещена) | Целевой стандарт | Обоснование |
|---|---|---|
| RADIUS поверх `UDP/1812` (MD5 + общий секрет) | **RadSec (RADIUS over TLS 1.3, `TCP/2083`)**; для legacy UDP обязательны `require_message_authenticator = yes` + `limit_proxy_state = yes` | Закрывает **Blast-RADIUS (`CVE-2024-3596`)** и перехват атрибутов |
| `PEAP / MSCHAPv2` (логин + пароль) | **EAP-TLS** (краткоживущие клиентские сертификаты через MDM / SCEP / EST) | Полная устойчивость к фишингу и краже хешей |
| `FreeRADIUS` на шлюзе или на `Companion VM` | Выделенный защищённый сервер **NAC** (`PacketFence`, `FreeRADIUS`, `Kanidm`, `Cisco ISE`) в контуре ИБ | Точки доступа и коммутаторы общаются с NAC напрямую; компрометация телеметрии не затрагивает допуск в сеть |

### Прямой принудительный отзыв доступа (`OpenID SSF/CAEP` и `Signed Posture Feed`) в обход `Companion VM`
1. Доверенный **`IdP / Posture Authority`** формирует **индивидуальный поток `OpenID SSF` на каждый узел HA-кластера** (`stream_node_a`, `stream_node_b` — исключая гонку `RFC 8936 ack`, при которой `Active` удалял бы события из очереди до чтения `Standby`!) и публикует **`Signed Revocation & Posture Feed`**, подписанный гибридной связкой **`Ed25519 + ML-DSA-65`** (ключ в HSM/TPM `IdP`).
2. Каждый узел фаервола **сам напрямую через `vrf-mgmt`** (раз в `5–10` с, без участия `Companion VM`) забирает свой поток `SSF` и подписанный конверт фида, а `Active` дополнительно реплицирует `Revocation Overlay` на `Standby` по защищённому каналу `HA Sync`.
3. `Rust Control Plane` **сначала проверяет бинарную подпись `Ed25519 + ML-DSA-65` на внешнем конверте сырых байт** (до запуска JSON-десериализатора!), затем сверяет `issued_at`/`max_age`, строгое возрастание `monotonic_sequence`, `Never-Block Allowlist` и порог `max_quarantine_percent`, после чего атомарно обновляет `@revoked_*` / `@posture_*` и синхронно сбрасывает активные потоки через `IPCTNL_MSG_CT_DELETE`.

---

## 5. Матрица размещения модулей и направлений трафика

| Модуль / функция | Где работает | Инициатор соединения | Входящие порты на фаерволе | Примечание |
|---|---|---|---|---|
| **Пакетная фильтрация, NAT, WireGuard, `firewall-l7-guard` + опц. `Suricata 8+`, `BIRD 2`, `firewall-dns-proxy` → `Unbound` (`127.0.0.1`), Kea, `firewall-telemetry`** | **Firewall Appliance** | Локальный pure-Rust Netlink / UNIX-сокеты (`SO_PEERCRED`) | Только штатный транзит, локальный DNS (`UDP/TCP/DoT`) и VPN | Автономный `Data/Control Plane`, строгий `Zero-Disk-Write` (`HeavyKeeper` 32–64 МБ RAM, `Suricata EVE` по `unix_stream`, `Community ID v1`; `Unbound` на `127.0.0.1`) |
| **Релей телеметрии, SIEM Router и витрина логов (`Vector` + опц. `VictoriaLogs`/`VictoriaMetrics`/`ClickHouse`)** | **Companion VM** (изолированный `vrf-telemetry` / `PVLAN`) | **Firewall → Companion VM** (`HTTP/1.1 mTLS` без session tickets, интервал `5 с`) | **0** | Чтение ответа ограничено `≤ 1024 Б`; `Vector` фильтрует шум для SIEM, льёт `OCSF Parquet` в `S3/Iceberg` и наполняет исторический `Log Explorer` с проверкой `Hash-Chain` |
| **SNMP (`SNMPv3` MIBs) и Zabbix** | **Companion VM** (`snmp-bridge`) / Zabbix Server | **Firewall → Companion VM** (`Push-Only`) | **0** | `UDP/161` открыт только на `Companion VM`; все массовые `snmpbulkwalk` обслуживаются из RAM-кэша |
| **Операционные уведомления (`Alert & Notification Router`)** | **Companion VM** (`notification-router`, rootless) | **Firewall → Companion VM** (Push `Active Alerts`); **Companion VM → SMTP/Webhook/Chat** | **0** | Дедупликация и маршрутизация алертов (`PKI Expiry`, `LAG`, `conntrack`, `NVMe wear`, `SYSCTL_DRIFT`, `RUNTIME_TAMPER`); `0` токенов уведомлений на шлюзе |
| **Обогащение сигналов для внешнего SIEM/SOAR (`edr-xdr-bridge`, `P1`)** | **Companion VM** (`alert_and_enrich` / `propose_only`) | **Firewall → Companion VM** (`Push-Only OCSF`); **Companion VM → внешний SIEM/SOAR** | **0** | Обогащает события карточкой хоста; **не имеет** ключей авто-изоляции хостов в EDR, ключей `Posture Authority` и прав прямой записи IoC в `MISP`/шлюз |
| **Корпоративный `IdP`, `PKI` (`step-ca`), `OpenBao` и `Posture Authority`** | **Защищённый контур ИБ / управления** (вне `Companion VM`!) | **Firewall → IdP/Posture Authority** (прямой Pull по `vrf-mgmt`) | **0** | Per-node потоки `OpenID SSF/CAEP`, проверка `Ed25519 + ML-DSA-65` до JSON-парсера, `0` доверия к `Companion VM` |
| **Сервер `802.1X / RadSec NAC`** | **Защищённый контур ИБ** (вне `Companion VM`!) | **AP/Свитчи ↔ NAC** (`RadSec TCP/2083`) | **0** | Полная изоляция допуска в сеть от контура сбора телеметрии |
| **Encrypted Auto-Backup Relay (опц.)** | **Companion VM** (`backup-relay`) или прямое `OIDC Workload Identity → S3 WORM` | **Firewall → Relay / S3 WORM** (`Push-Only`) | **0** | Бэкап обеих нод (`Active` и `Passive`) имеет двухслойный конверт: внутренний `Signed Restore Bundle` (`Ed25519 + ML-DSA-65`, метаданные `security_epoch` + `backup_generation`) и внешний слой `C2SP age v1.3+` строго на `age1pq1...` (`mlkem768x25519`); ключ расшифровки оффлайн |
| **Аналитический Web UI (`companion-ui`)** | **Companion VM** (отдельный Origin) | **Администратор / Аудитор → Companion VM** (настраиваемый HTTPS-порт, `allowed_cidrs`, независимый OIDC `client_id`/`aud` + MFA) | **0** | Исторический `Log Explorer`, долгосрочные метрики и отчёты `L7`/`UEBA-lite`; белый список групп OIDC (`net_ops`/`security_auditor`), запрет однофакторных паролей, reverse-proxy/`iframe` и общих cookies со шлюзом; для администрирования самой VM — `OpenSSH 9.9+` без паролей (`PerSourcePenalties on`, `OpenSSH CA`/`sk-ed25519`/`ed25519`, настраиваемый порт и `allowed_cidrs`) |
| **Локальный Web UI (`gateway-ui`), CLI (`Admin API`) и диагностика (`firewall-diag`)** | **Firewall Appliance** (`rust-embed` / `dm-verity`, `0` байт `Node.js`) | **Администратор → Firewall** (`vrf-mgmt`, раздельные `allowed_cidrs` и настраиваемые порты) | Только `vrf-mgmt` (`mTLS` до HTTP + `OpenSSH` `_fwcli` в режиме `disabled`/`break_glass_only`/`cli_enabled`) | `CTAP 2.1 FIDO2` + `RFC 8705 x5t#S256` (или встроенный `TPM`-backed `Management Client CA`), `Dual-Bind` смена портов, `HSTS`/`COEP`/`CSP`, индивидуальные черновики `Staging (base_rev_id)` → `Commit-Confirm`, по-канальные права `users[].allowed_channels`, `0` доступа из `vrf-telemetry` |
| **Смежные внешние продукты (`Mail VM`, `DMZ WAF & AI/MCP Gateway`, `AI-SOC`)** | **Отдельные выделенные узлы** | См. [future_extensions_architecture.md](future_extensions_architecture.md) | **0** | Полностью исключены из образа шлюза и из базовой `Companion VM` |

### 5.1. Контур L7-аналитики потоков на Companion VM (`l7-flow-analytics`)

Вынос исторической L7-аналитики на `Companion VM` в `vrf-telemetry` сохраняет минимальную TCB и `Zero-Disk-Write` на самом шлюзе:

* **Два профиля колоночного хранения:** `ClickHouse` с `Materialized Views` для средних/крупных сетей (`7–14` дней сырых потоков, `6–12` месяцев агрегатов) либо компактный `DuckDB + Parquet` / `VictoriaLogs` + `VictoriaMetrics` для малых инсталляций.
* **Локальная склейка сущности хоста (`Host Entity Resolution`):** `l7-flow-analytics` объединяет `pre-NAT src_ip`, метаданные аренд `Kea DHCP` (`hostname` + `Option 55`), `ARP/OUI` и `ZTNA`-роли, полученные в одностороннем Push-потоке со шлюза (и при необходимости read-only логи внешнего NAC из SIEM), без обратных запросов к фаерволу.
* **Гибридный `App-ID`, пассивный крипто-аудит (`TLS 1.0/1.1` и открытые сертификаты `TLS 1.2`), `ETA` (`SPLT` + `JA4+`) и математический `UEBA-lite`:** классификация трафика с явной меткой `app_confidence` и детерминированный поиск аномалий (`Shadow IT`/`Shadow AI`, `Exfiltration Ratio`, `New Server Egress`, `Internal Fan-Out`, `Periodic Beaconing`, `Sigma`/SQL-правила по транзакциям `Suricata EVE` через `Community ID v1`) с отправкой обогащённых алертов исключительно во внешний `SIEM / SOAR`.
* **Контур приватности и RBAC (`152-ФЗ` / `GDPR`):** роль `net_ops` видит только обезличенные агрегаты по VLAN/приложениям и качеству сети; персональные разрезы доступны строго роли **`security_auditor` (+ `WebAuthn MFA`)** с записью в удалённый аудит-лог.

### 5.2. Модель Runtime-защиты и строгие границы `edr-xdr-bridge`

* **Строгий режим `alert_and_enrich` (`propose_only`) для `edr-xdr-bridge`:** даже при полном захвате `Companion VM` злоумышленник не может вызвать массовую изоляцию серверов или отравить блоклисты фаервола — `edr-xdr-bridge` лишён учётных данных на изоляцию хостов в EDR, подпись `Posture Feed`, отправку `SSF/CAEP` в IdP и публикацию боевых событий в `MISP`. Решения об изоляции и выпуске IoC принимает только внешний доверенный контур `SOAR / SOC` с проверкой `Endpoint Never-Isolate Allowlist`.
* **Разделение Runtime-защиты (`Appliance` vs `Companion VM`):**
  * на неизменяемом **Firewall Appliance** действуют `UKI + dm-verity`, `LUKS2` на `/var`, `noexec,nosuid,nodev` и `AppArmor`/`Landlock`/`seccomp` (алерт `APPLIANCE_RUNTIME_TAMPER`);
  * на динамической **Companion VM** разворачивается **`eBPF Runtime Security / CWPP`** (`Tetragon` / `Falco`) или штатный корпоративный **Linux EDR** с прямой независимой отправкой телеметрии в центральный SIEM.

---

## 6. Производительность, отказоустойчивость, HA и топологии

### 6.1. Накладные расходы и защита от переполнения буферов
* **Единый 5-секундный цикл батчинга:** `firewall-telemetry` раз в `5` секунд сериализует накопленные метрики и события в компактный `Protobuf`/`OCSF` (`Zstd`) и отправляет одиночным `HTTP/1.1` запросом через `vrf-telemetry`.
* **Нулевое влияние на `Data Plane`:** экспортёр работает в отдельном непривилегированном процессе с жёсткой квотой `cgroup v2`. При недоступности `Companion VM` кольцевой RAM-буфер работает в режиме **`drop-oldest`** (с подписанной фиксацией `dropped_count` в следующем пакете `Hash-Chain` аудита) без записи на накопитель и без блокировки трафика.
* **Поглощение polling-шторма:** любые массовые `snmpbulkwalk` и опросы Zabbix замыкаются на RAM-кэше `Companion VM`.

### 6.2. Обнаружение «ослепления» мониторинга и Graceful Degradation
1. **Детекция потери канала телеметрии:** при неполучении подтверждения `204 No Content` дольше `3` интервалов (`15 с`) шлюз поднимает локальный критический алерт `TELEMETRY_CHANNEL_LOST`, отображает несворачиваемый индикатор в `gateway-ui` и при наличии резервного коллектора дублирует поток аудита напрямую в центральный SIEM.
2. **Stale-алерт на стороне мониторинга:** при отсутствии Push от узла дольше `15 с` `telemetry-receiver` выставляет `firewall_node_stale = 1` для Zabbix/SNMP.
3. **Полная автономность шлюза при падении или изоляции `Companion VM`:**
   * `Data Plane`, `vrf-mgmt` (`gateway-ui` + `Admin API`), прямой Pull `Posture / SSF / TI` и автономный `Break-Glass` (`serial` + `SSH sk-ed25519`) продолжают работать штатно на 100%;
   * оперативные RAM-буферы на шлюзе (`System Health`, `Live Firewall Decisions`, `Service Logs`, `Active Alerts`, `HeavyKeeper Top-K`) доступны администратору напрямую в `gateway-ui`.

### 6.3. Интеграция с HA (Active/Passive)
* **Оба узла (`Active` и `Passive`)** независимо отправляют через свои интерфейсы `vrf-telemetry` снапшоты здоровья, аудит-лог и при необходимости зашифрованные `node_local` автобэкапы, удостоверяясь индивидуальными клиентскими `mTLS`-сертификатами (`node_a` / `node_b`).
* **Потоки транзитного трафика (`L7-Enriched Flow`)** экспортирует строго текущий **`Active`-узел**, исключая дублирование объёмов в аналитике.

### 6.4. Топологии развёртывания

| Сценарий | Развёртывание Companion VM | Ключевой плюс изоляции `vrf-telemetry` |
|---|---|---|
| **ЦОД / Головной офис** | Выделенная VM в изолированном VLAN / `PVLAN` (`vrf-telemetry`), без `AF_VSOCK`/`virtio-fs` к шлюзу | `0` входящих портов на шлюзе и `0` маршрутов к `vrf-mgmt`, `IdP`, `OpenBao` и `NAC` |
| **Малый филиал (1 устройство без гипервизора)** | Локальная `Companion VM` не нужна: шлюз пушит телеметрию в центральный коллектор через выделенный туннель `WireGuard` в `vrf-telemetry` | Работает за **CGNAT / динамическим IP** без проброса входящих портов |

---

## 7. Сценарии проверки безопасности и отказов (дополнение к разделу 19)

| Код | Сценарий испытания | Критерий приёмки |
|---|---|---|
| **COMP-01** | **Изоляция `vrf-telemetry` и запрет гипервизорных обходов:** сканирование всех портов фаервола, `vrf-mgmt`, `IdP`, `OpenBao` и `NAC` со взломанной `Companion VM`; проверка конфигурации VM на отсутствие `AF_VSOCK`, `virtio-fs`, `ivshmem` | `100% drop` ко всем портам шлюза и отсутствие маршрута из `vrf-telemetry` (`table 251`) в `vrf-mgmt` (`table 250`); паравиртуальные сокеты и общая память отсутствуют |
| **COMP-02** | **Атака со стороны вредоносного приёмника на `HTTP/1.1 mTLS` Push-клиент:** попытка навязать `ALPN=h2`, прислать `NewSessionTicket`, вернуть `200 OK` с непустым телом, гигабайтный HTTP-заголовок или устроить slow-drip tarpit | `HTTP/2` и `TLS Session Tickets` отклонены; принимается строго **`204 No Content`** (`0` байт тела); при наличии тела или заголовках `> 1024 Б` и таймауте `1–2 с` сокет немедленно закрывается (`RST`/`close`) без рассинхрона keep-alive, без роста RAM и без влияния на `Data Plane` |
| **COMP-03** | **Прямой контур `Signed Revocation & Posture Feed` и per-node `SSF`:** подача битого/неподписанного JSON на парсер шлюза, проверка отсутствия зеркала фида на `Companion VM` и проверка двух независимых потоков `SSF` для `Active` и `Passive` | Проверка подписи `Ed25519 + ML-DSA-65` отсекает пакет **до** запуска JSON-парсера; чтение `SSF` узлом `Active` не удаляет события из потока `Passive` |
| **COMP-04** | **Отказ `Companion VM` под нагрузкой и учёт потерь в `Hash-Chain`:** внезапное выключение `Companion VM` с переполнением RAM-кольца аудита и последующим восстановлением связи | Потери на `Data Plane` = `0%`; после восстановления первый пакет `Hash-Chain` содержит криптографически подписанную запись `dropped_count`, верифицируемую по единому `HMAC-SHA256` (`0x01`/`0x02`) в SIEM |
| **COMP-05** | **Шторм опроса мониторинга:** параллельный `snmpbulkwalk` и агрессивный опрос Zabbix по `Companion VM` | Нагрузка локализована в RAM-кэше `Companion VM`; интервал Push со шлюза строго константен (`5 с`), `p99` задержка шлюза неизменна |
| **COMP-06** | **Защита внешнего `RadSec` (`Blast-RADIUS`):** отправка legacy RADIUS-пакета без `Message-Authenticator` или с поддельным `Proxy-State` | Пакеты без TLS 1.3 (`RadSec`) или без валидного `Message-Authenticator` (`limit_proxy_state`) гарантированно отброшены |
| **COMP-07** | **Компрометация `Encrypted Auto-Backup Relay` и проверка RMA anti-rollback:** попытка расшифровать перехваченный бэкап на `Companion VM` или подсунуть старый/модифицированный архив в обход `TPM NV` | Внешний слой зашифрован строго по стандарту `C2SP age v1.3+` (`age1pq1...`, без classic-only даунгрейда) и расшифровывается штатным `rage`/`firewall-cli` офлайн; подмена `security_epoch` / `backup_generation` во внутреннем `Signed Restore Bundle` отвергается по `Ed25519 + ML-DSA-65` и `TPM NV` до парсинга конфига |
| **COMP-08** | **Приватность и RBAC в `l7-flow-analytics`:** перегрузка `ClickHouse`/`DuckDB` тяжёлыми запросами и попытка роли `net_ops` выгрузить персональную историю доменов сотрудника | Перегрузка БД не влияет на шлюз; роль `net_ops` получает отказ по RBAC, доступ `security_auditor + MFA` фиксируется в удалённом аудите |
| **COMP-09** | **Захват `edr-xdr-bridge` на `Companion VM`:** попытка со взломанной `Companion VM` напрямую изолировать хосты в EDR, записать ложный IoC в `MISP` или отправить `SSF/CAEP` в `IdP` | Попытки блокируются отсутствием соответствующих полномочий (`propose_only`); сенсор `Tetragon`/`Falco` на `Companion VM` поднимает независимый алерт в SIEM |
| **COMP-10** | **Изоляция `Split Web GUI` (`UI-01..05`):** попытка со взломанного origin `companion-ui` провести CSRF/Clickjacking/cookie-tossing или переиспользовать OIDC-токен против `gateway-ui` | Отклонено по `__Host-` `SameSite=Strict`, `Sec-Fetch-Site: same-origin`, `Origin` + `X-Firewall-CSRF`, `frame-ancestors 'none'` и раздельному OIDC `aud` |
