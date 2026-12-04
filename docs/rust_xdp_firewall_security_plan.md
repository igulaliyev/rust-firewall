# План архитектуры и проверки безопасности корпоративного Firewall на Debian Stable, Rust и nftables

**Назначение проекта.** Самостоятельный корпоративный межсетевой экран с открытым исходным кодом для защиты периметра и сегментации сетей. Администратор должен видеть, какое правило определило доступ, проверять последствия изменения до его применения и сохранять контроль над сетью при сбое или переключении узла.

**Цели безопасности.** Запрещённый поток должен оставаться закрытым на всех поддерживаемых путях, включая IPv6 и трафик из VPN. Подтверждённый отзыв доступа должен сохраняться после отката и переключения на резервный узел. Для каждого свойства план задаёт сценарий испытания и наблюдаемый результат.

**Актуальная редакция:** Редакция 33 от 2 декабря 2026 года (Debian Stable 13 `trixie`, Linux 6.12 LTS, Rust, pure-Rust Netlink/`nftables`, `BIRD 2`).  
**Связанные документы архитектуры:**
- [CHANGELOG.md](CHANGELOG.md) — полная история архитектурных редакций (Редакции 2–33).
- [firewall_companion_vm_architecture.md](firewall_companion_vm_architecture.md) — архитектура изолированного релея телеметрии (`Companion VM` в `vrf-telemetry`) и внешнего контура AAA/NAC.
- [future_extensions_architecture.md](future_extensions_architecture.md) — вынесенные за пределы Minimal TCB смежные продукты (Mail Security Gateway + CDR/Sandbox, DMZ WAF & AI/MCP Gateway, внешний AI-SOC, операторские профили P2+).

## 1. Архитектура системы

```mermaid
flowchart TD
    WAN["WAN / Интернет"] -->|Базовый профиль| KERNEL
    WAN -.->|Поздний профиль P2| XDP["Контур 1 (опц. P2): XDP/eBPF — Rust + Aya<br/>Ранний разбор L2–L4, блоклисты, anti-spoofing, rate limit"]
    XDP -->|XDP_DROP| DROP["Отбрасывание"]
    XDP -->|XDP_PASS| KERNEL["Контур 2: Linux conntrack + nftables (+ P1 firewall-l7-guard)<br/>Фильтрация L2–L7 handshake, stateful, NAT, routing, VPN"]
    KERNEL -->|Разрешено политикой| LAN["LAN / VLAN / DMZ"]
    KERNEL -->|Запрещено| DROP
    MGMT["Контур 4 (vrf-mgmt): Web UI / CLI / REST API<br/>mTLS, Device-Bound FIDO2, RFC 8705, Action Binding, RBAC"] --> CONTROL["Контур 3: Rust Control Plane<br/>Validator, policy-ir compiler, pure-Rust Netlink loader, Hash-Chain audit"]
    TI["Контур TI/EDL (P1): firewall-ti-ingestor<br/>Подписанные снапшоты EDL, GeoIP MMDB, FST доменов, Shadow AI, CrowdSec"] -.->|"Проверенные сеты (через Safety Guardrails)"| CONTROL
    CONTROL -.->|Карты и программа| XDP
    CONTROL -.->|Атомарный Netlink batch| KERNEL
    CONTROL -->|"Push-Only HTTP/1.1 mTLS (vrf-telemetry, 204 No Content, hdr<=1КБ)"| COMP["Изолированный релей Companion VM<br/>Vector OCSF/OTLP → внешний SIEM / Data Lake, SNMPv3 кэш"]
```

> Смежные прикладные продукты (`Mail Security Gateway + CDR/Sandbox`, выделенный DMZ-узел `WAF & AI/MCP Gateway`, внешний `Out-of-Band AI-SOC` и операторские `P2+` протоколы) вынесены из доверенной базы шлюза в [future_extensions_architecture.md](future_extensions_architecture.md).

### Обрабатываемые сетевые уровни модели OSI (L1–L7)

В отличие от внутренних контуров архитектуры (Контуры 1–6 и `TI/EDL` на схеме выше), в терминах сетевой модели OSI система охватывает уровни от **L1** до **L7** со строгим разделением полномочий между ядром Linux и изолированными userspace-демонами:

| Уровень OSI | Что обрабатывает и контролирует Firewall | Где выполняется и границы |
|---|---|---|
| **L1 (Физический и контур NIC)** | Стабильное именование портов (`PCI`/MAC), состояние линка (`carrier`/link state), скорость/дуплекс/auto-neg/FEC и оптика `SFP/SFP+`, Jumbo MTU, распределение очередей `RSS`/`RPS` и `CPU/IRQ affinity`, управление аппаратными offload-функциями (`GRO`/`GSO`/`TSO`/VLAN stripping), аппаратный Boot Watchdog и триггеры группового переключения HA (`All-or-Nothing Sync Group`) с учётом порогов `min_links` агрегатов портов | Драйверы NIC / `rtnetlink` / `systemd` |
| **L2 (Канальный)** | Декларативное создание и управление интерфейсами: агрегация портов `LAG/Bonding` (`802.3ad LACP`, `active-backup`, `balance-xor`), суб-интерфейсы `802.1Q VLAN` поверх NIC и `LAG`, вложенные суб-VLAN `802.1ad QinQ` (`S-TAG` + `C-TAG`, TPID `0x88a8`/`0x8100`) со строгой привязкой к зонам доверия (без доверия к нетегированному трафику и с отключением автогенерации IPv6 link-local `IN6_ADDR_GEN_MODE_NONE` на нетерминированных trunk/S-VLAN), MAC override, LLDP (только на доверенных портах, с отбросом `CDP`/`DTP`/`VTP`), фильтрация по `EtherType`/MAC, активная защита **ARP/NDP** (`table arp`/`netdev`, `sysctl` `arp_accept=0`/`arp_ignore=1`/`arp_announce=2`, статические IP↔MAC, пассивный детектор конфликтов и защита от **RFC 6583** IPv6 Neighbor Cache Exhaustion), защита `Kea` от **DHCP Starvation** и детекция Rogue DHCP, прямое управление `floating_vips` + GARP/Unsolicited NA через `rtnetlink` (`IFA_F_NODAD`, `ndisc_notify=1`, без `Keepalived`/VRRP), **L2 Storm Control** (`TC clsact pref 150..199`) и лимиты `LACPDU`/`LLDP`/`EAPOL`, терминация `PPPoE` (в том числе поверх `VLAN`/`LAG`, RFC 4638), ядерное полнокадровое зеркалирование трафика `Port Mirroring` (`SPAN` / L2 `RSPAN mirror_vlan` / L3 `ERSPAN`, профиль `P1`). В профиле **`P2` (`VLAN-aware Bridge + SVI` / `Transparent Bridge`)**: защита от **MAC Flooding / FDB Overflow** (`fdb_max_learned`, Port Security, `flood off`, `mac_move_detect`), **IGMP/MLD Snooping** (`multicast_snooping=1`, защита от Rogue Querier / MDB overflow / IGMPv2 Leave DoS), **DAI**, **DHCP/DHCPv6 Snooping**, **IPv6 RA Guard (`mitm6`)** с обязательным отбросом IPv6-фрагментов (`RFC 6980`/`7113`), **NDP Inspection/DAD DoS**, `STP/RSTP` (ядерный `bpdu_guard` + изолированный `mstpd` для `RSTP`/`root_guard`/`loop_guard`) и `port_isolation` | `rtnetlink` + `nftables` (`table arp`, `table netdev`, `table bridge` без `br_netfilter`) + `Linux TC` (`clsact`/`act_mirred`/`act_police`) (и уровень драйвера NIC в профиле `XDP`). `VLAN-aware Bridge + SVI` и прозрачный `bridge mode` вынесены в профиль `P2`; `MACsec` — в [future_extensions_architecture.md](future_extensions_architecture.md) |
| **L3 (Сетевой)** | Полноценная межзонная маршрутизация и фильтрация Dual-Stack (`IPv4`/`IPv6`), `Loopback`/`Dummy`, `floating_vips` и `routed_nat_pools` под 1:1 NAT/SNAT, anti-spoofing (согласованный RPF, защита от `LAND`, `Smurf`/`Fraggle`/directed broadcast), ядерная сборка фрагментов (`nf_defrag_ipv4`/`nf_defrag_ipv6`) с квотами против **Fragment Flood** (`ipfrag_*` и `nf_conntrack_frag6_*`), контроль цепочек IPv6 Extension Headers и запрет `RH0` через `meta l4proto`, гранулярная политика ICMP/ICMPv6 (RFC 4890: ND/RA/DAD, PMTUD с защитой от **Fake PMTUD** по минимальному MTU, rate-limit от **TTL-1 CPU DoS** и лимит payload ICMP Echo против **Covert Channels**), явный `drop` неиспользуемого `IGMP`/multicast и неучтённых туннелей (`IPIP`/`6in4`/`GRE`/`VXLAN`/`Teredo`), суффиксный матчинг `DHCPv6-PD`, SNAT/DNAT и stateful трансляция префиксов IPv6 (`snat/dnat ip6 prefix to`), PBR (Multi-WAN), изолированные `Management VRF` (`vrf-mgmt`, `table 250`) и `Telemetry VRF` (`vrf-telemetry`, `table 251`), динамическая маршрутизация **`BIRD 2`** (`BGP-4/MP-BGP` Default/Partial View, `OSPFv2/v3`, `BFD`, `ECMP` L4 hash, `BGP RTBH`/`FlowSpec` с нативным `TCP-AO` RFC 5925, `RPKI-RTR`, `RFC 9234 OTC`, `import limit`, `GTSM`), `SD-WAN-lite`, динамические `EDL` (Allow/Deny), `ASN → CIDR`, `Fullbogons`/`DROP`/`EDROP` и временные поведенческие баны в `nftables sets`, `Multi-Tenant VRF-Lite` + `ct zones` (`P2`), криптотуннели WireGuard, IPsec (`XFRM/VTI`) и `GRE`/`VXLAN` с обязательной фильтрацией inner-пакетов. Операторские профили `EVPN`/`NAT64`/`PIM`/`GENEVE`/`IS-IS` вынесены в [future_extensions_architecture.md](future_extensions_architecture.md); `MPLS`/`SRv6` и `Full View BGP` исключены как Out-of-Scope | Ядро Linux (`Netfilter`, `IP routing`, `l3mdev`, `XFRM`, `WireGuard`) + **`BIRD 2`** (`bird2` в изолированном `systemd`/`seccomp` sandbox, атомарный `configure check`/`configure` через `/run/bird/bird.ctl`, 0 Python) |
| **L4 (Транспортный)** | Полный stateful-анализ сессий (`Linux conntrack`), строгая валидация TCP-переходов, флагов и окон (`nf_conntrack_tcp_loose=0`, `be_liberal=0`, `tcp_rfc1337=1`), защита от SYN-флуда (`synproxy` + `syncookies` и `conntrack_quota`), молчаливый `drop` на `invalid` против **ACK/RST/FIN-флуда и TCP Middlebox Reflection**, динамический `rt mtu` TCP MSS clamping, защита от **Low-and-Slow / Sockstress** и **per-host `LAN → WAN` SNAT Port Exhaustion**, PAT / порт-форвардинг / Hairpin NAT, селективный fastpath (`nf_flowtable`), точный учёт потоков (`ctnetlink` с `nf_conntrack_acct=1` и `nf_conntrack_timestamp=1`; в `P2` также `eBPF TC` снятие `TCP RTT`/handshake latency/retransmissions), шейпинг и AQM (`sch_cake` / `fq_codel` / `P2 sch_fq EDT`), лимиты CPS и одновременных соединений (вкл. `QUIC v1/v2 Initial`/`IKEv2`/`WireGuard` handshake DoS) | `Linux conntrack` + `nftables` + `Linux TC` (в `P2` также `tc-bpf`) |
| **L5–L6 (Сеансовый и представления)** | Для транзитного трафика без расшифровки — inline-контроль рукопожатий и соответствия протокола порту (`Protocol-Port & ALPN Enforcement`) во встроенном **`firewall-l7-guard` (100% Rust, `P1`)**: инспекция открытых параметров `TLS 1.2/1.3` и `QUIC v1/v2 Initial` (RFC 9001 / RFC 9369, со сборкой `CRYPTO`-фреймов и защитой от TCP-перекрытий на окне handshake `≤ 12 пакетов / ≤ 12 КБ`), проверка версии, `SNI`, `ALPN`, семейства `JA4`/`JA4S`/`JA4T` (а для `TLS 1.2` открытых сертификатов — `JA4X`/`SSLBL`) и фидов `Shadow AI`, с выдачей `IPS_BYPASS` в `ct mark` (через цепочку `ips_mark_commit` с защитным битом `IPS_VERDICT_PENDING`) **строго после валидного двустороннего крипто-рукопожатия и белого списка `ALPN`** (без слепого порога по байтам и с запретом bypass для `LDAPS`/`SMB over QUIC`), **пассивный аудит слабой криптографии** (`TLS 1.0/1.1`, слабые шифры, открытые сертификаты `TLS 1.2` → `CBOM`/отчёт `Crypto Posture`), снятие вектора **`SPLT`** (длины и интервалы первых `12` пакетов для Encrypted Traffic Analytics) и опциональное (opt-in на профиль) подавление `TLS ECH` через вырезание параметра `ech` (`SvcParamKey=5`) из DNS-записей `HTTPS/SVCB` в `firewall-dns-proxy` (сохраняя `alpn=h3`/QUIC и корректно выставляя `AD=0` при мутации). В локальных демонах шлюза (`Management API` в `vrf-mgmt` и `DoT` в `firewall-dns-proxy`) — терминация TLS 1.3 через `Rustls` (`aws-lc-rs`, гибридный PQC `X25519MLKEM768`) | `firewall-l7-guard` (встроенный Rust inline-инспектор `P1`), `Suricata 8+` (опциональный профиль `Deep DPI` `P1/P2`), `firewall-telemetry` (пассивный memory-safe Rust-экстрактор без `NFQUEUE`), `firewall-dns-proxy` + `Rustls`. Базовая транзитная MITM TLS-инспекция, почтовый прокси и обратный веб-прокси/WAF на шлюзе исключены |
| **L7 (Прикладной)** | **1) Двухконтурный IPS и транзакционный NSM:** **(а) Контур 1 (`P1`, по умолчанию для интернет-периметра) — `firewall-l7-guard` (100% Rust):** легковесная inline-защита шифрованного интернет-периметра (`~32–64 МБ` RAM, `0` C-кода в TCB, `0` caps через `SCM_RIGHTS`) — `Protocol-Port & ALPN Enforcement`, фильтрация `SNI`/`QUIC SNI` по бинарному `FST`-снапшоту, `JA4+` (и `TLS 1.2 JA4X`/`SSLBL`), запрет `SMB over QUIC` (`ALPN=smb`) наружу и обходных C2-туннелей на `443`; **(б) Контур 2 (`P1/P2`, модульный подключаемый профиль) — `Suricata 8+` (`Deep DPI & Rust NSM`):** точечный потоковый анализ `East-West`/AD (`SMB`, `Kerberos`, `LDAP`, `DCE/RPC`, `NTLM`, `RDP`, `SSH`/`HASSH`, cleartext `HTTP`/OT) и сигнатурный комплаенс (`ET Open/Pro`, `FinCERT`) с экспортом `EVE JSON` по потоковому `unix_stream`-сокету (`Zero-Disk-Write`, запрет inline `fileinfo_sha256` под нагрузкой, ядерный запрет `IPS_BYPASS`/`nf_flowtable` через `IPS_NO_FASTPATH` на AD-протоколах) и сквозным **`Community ID v1`**.<br>**2) Пассивная L7-видимость и релей телеметрии (`Split-Path`):** независимый от IPS сбор `SNI`/`QUIC SNI`/`HTTP Host`/`DNS`/`SSH`/`JA4+`/`SPLT` + пассивный крипто-аудит TLS + склейка с объёмами `ctnetlink` (локальный `ct_id` + сквозной **`Community ID v1`** в `OCSF connection_info.uid`), оперативный RAM `Top-K` на шлюзе и однонаправленный `Push-Only` экспорт **`OCSF + OTLP`** (`HTTP/1.1 keep-alive mTLS`, `204 No Content`, `0` байт тела) в изолированном `vrf-telemetry` на `Companion VM` (`Vector` → внешний **SIEM / Security Data Lake** `S3/Iceberg` + опц. локальная витрина `ClickHouse`/`VictoriaMetrics`).<br>**3) Гибридный Protective DNS (`firewall-dns-proxy` на Rust → `127.0.0.1` → минимальный изолированный `Unbound`):** `firewall-dns-proxy` (`P1`, `UDP`/`TCP`/`DoT` без HTTP/3-стека на LAN) держит сырой `L1-кэш + Singleflight` ответов `Unbound` и иммутабельный бинарный **FST/Radix-снапшот** на `1–5M` доменов в `~30–60 МБ` RAM (атомарный `ArcSwap` из `firewall-ti-ingestor`), применяет **Per-VLAN и Per-Identity (ZTNA)** политики поверх кэша, анти-CNAME-клоакинг (`CNAME`-цепочки + `rpz-ip`), детерминированную блокировку **`NXDOMAIN + RFC 8914 EDE` (`15: Blocked` / `17: Filtered`)** без фальшивого Sinkhole IP, `NRD`/`NOD`, **`Decoy DNS`** (`@dark_ips_v4/v6`), `Shadow AI` EDL, блокировку обхода `DoH`/`DoT` и canary-домены, локальные зоны `Kea DHCP` в RAM, синхронный **`dns_snoop_ip` → Netlink `nftables set`**, opt-in вырезание `ECH` (`SvcParamKey=5`), throttle DNS-эксфильтрации, защиту от DNS rebinding и прямой экспорт `OCSF DNS Activity (4003)`; бэкенд `Unbound` (`127.0.0.1` sandbox) выполняет только рекурсивную DNSSEC-валидацию, `0x20`/`qname-minimisation`, RRL и компактный (`1–5k`) фид `rpz-nsdname`/`rpz-nsip`.<br>**4) Бездемонный Deception, TI/EDL и прямой приём `Posture / SSF`:** внутренние ловушки `@dark_ips_v4/v6` в `nftables` (`0` открытых сокетов), единый инжестор `EDL`/`STIX 2.1`/`TAXII 2.1`/`MISP`/`OpenCTI` (`firewall-ti-ingestor`), локальная поведенческая репутация и прямой исходящий Pull гибридно подписанного `Ed25519 + ML-DSA-65` `Signed Revocation & Posture Feed` / `OpenID SSF` непосредственно от доверенного корпоративного `IdP / Posture Authority` (в обход `Companion VM`) с синхронным `IPCTNL_MSG_CT_DELETE` | Изолированные непривилегированные демоны на шлюзе: `firewall-l7-guard` (100% Rust inline IPS `P1`), опциональная `Suricata 8+` (`P1/P2`), `firewall-telemetry`, `firewall-dns-proxy` + минимальный `Unbound` (`127.0.0.1`), `firewall-ti-ingestor`; на недоверенном релее `Companion VM` в `vrf-telemetry` работает `Vector` (+ опц. read-only `VictoriaMetrics`/`VictoriaLogs`/`ClickHouse` и кэш `SNMPv3`), без PKI/секретов и с `0` обратных каналов управления шлюзом. Смежные продукты (`Mail Security Gateway`, `WAF & AI/MCP Gateway`, внешний `AI-SOC`) вынесены в [future_extensions_architecture.md](future_extensions_architecture.md) |

### Почему я не рекомендую сразу писать весь Conntrack и NAT с нуля

XDP отлично подходит для ранней фильтрации пакетов, но возвращение `XDP_PASS` означает только передачу пакета следующему уровню сетевого стека, а не окончательное разрешение соединения.

Чтобы безопасно реализовать полноценный stateful firewall, дополнительно понадобятся:

- Состояния TCP и отслеживание переходов между ними.
- Таблицы UDP и ICMP с корректными тайм-аутами.
- Двусторонняя идентификация соединений.
- NAT, PAT, DNAT и обработка обратных пакетов.
- Обработка IPv4-фрагментации и IPv6 extension headers.
- Синхронизация состояния между потоками и CPU.
- Защита от переполнения таблиц и подмены состояния.

Для первой версии применять nftables и Linux conntrack. Допуск ранней фильтрации XDP рассматривать после замеров базового профиля. Авторитетная политика доступа должна целиком обеспечиваться nftables и обязательными последующими проверками. Критические ACL нельзя размещать только в XDP: иначе потеря attachment изменит защищённость. XDP уменьшает нагрузку ранним отбрасыванием; предел производительности без него измеряется отдельно.

Проект разрабатывает собственные модель политик, компилятор правил, интерфейс управления и средства диагностики. Фильтрацию соединений и NAT выполняют штатные механизмы ядра Linux.

## 2. Конкретный технический стек

| Компонент | Технология |
|--------|--------|
| ОС и Runtime-защита | [Debian Stable 13 (trixie)](https://www.debian.org/releases/trixie/), Immutable A/B образ (read-only `/usr` с `dm-verity`, подписанный UKI, Boot Watchdog с автооткатом слота), детерминированный `Allowlist Execution` (`noexec,nosuid,nodev`, `fs-verity`/`IMA`, `AppArmor` + `Landlock` + `seccomp-bpf` без стороннего `EPP`/`NGAV` на шлюзе); на `Companion VM` — `eBPF Runtime Security / CWPP` (`Tetragon`/`Falco` или штатный Linux EDR) |
| Опциональный XDP после испытаний | Rust `no_std` + `aya-ebpf` |
| Загрузка eBPF в профиле ускорения | `aya` |
| Control Plane | Rust + Tokio |
| Management API и NHI | Axum на Tokio, обязательный `mTLS` поверх TLS 1.3 через Rustls (`aws-lc-rs`, гибридный PQC `X25519MLKEM768`, `TLS-ALPN-01` / `step-ca` mTLS внутри `vrf-mgmt`), базовый `P0/P1` контур **Device-Bound FIDO2 (`WebAuthn` / `CTAP 2.1`, `BE=0`/`BS=0`/`UV=1`, `AAGUID allowlist`)** + привязка сессии и токенов к отпечатку клиентского сертификата **`RFC 8705` (`x5t#S256`)** (опциональное прогрессивное усиление `W3C DBSC`, `RFC 9449 DPoP` и `CTAP 2.3 ML-DSA`), `Cryptographic Action Binding` (`Step-Up FIDO2` + `Four-Eyes 2-of-N`), прямой приём **`OpenID SSF/CAEP`** (отдельный поток на каждый узел HA) + гибридно подписанный `Ed25519 + ML-DSA-65` `Signed Revocation Feed` от доверенного `IdP`; для локального IPC — `SO_PEERCRED` UNIX-сокеты, для облачного бэкапа — `OIDC Workload Identity` / `mTLS` (`OpenBao` и корпоративный PKI размещаются в защищённом контуре управления вне `Companion VM`) |
| Web UI | Защищённый **Split UI (`React + TypeScript`)**: локальный air-gapped SPA шлюза (`gateway-ui`, **0 байт `Node.js`/`npm` на устройстве**, воспроизводимая сборка в CI, статика в `rust-embed` / read-only `dm-verity` с `Brotli`/`Gzip`, статический CSS, строгий `CSP` с `trusted-types 'none'` и `form-action 'none'`, `HSTS` + `COEP: require-corp`, `__Host-` `SameSite=Strict` + `Sec-Fetch-Site` + `Origin`/`X-Firewall-CSRF` на мутациях, кодогенерация TS-типов из Rust OpenAPI, индивидуальные черновики `Staging` с оптимистичной блокировкой `base_rev_id` → `Diff/Simulator → Commit-Confirm` с `Step-Up FIDO2` и `Four-Eyes`, `SSE-first` стриминг с принудительным разрывом по `SSF/CAEP`, экраны `Dashboard & System Health`, `Logs & Live Monitor`, `Active Alerts`, `PKI Expiry Watch`, `Live States`, `Front-Panel Port Map`, `HA Graceful Drain`, `Command Palette`, `Low-Bandwidth` и `Safe Recovery Lockdown UI`) + изолированный аналитический UI (`companion-ui`) на `Companion VM` (отдельный origin/OIDC `aud`, 0 reverse-proxy/`iframe` со шлюза) |
| VPN и ZTNA | WireGuard (Netlink, PQC PSK/Rosenpass, динамический Identity-Aware ZTNA с `OIDC`/`WebAuthn`, device posture и ядерным TTL сессий), strongSwan для IPsec/IKEv2 (VICI socket, ML-KEM RFC 9370), `TPM 2.0` (`PolicyAuthorize` + encrypted parameter sessions) |
| Сетевые службы | **`BIRD 2` (`bird2 2.17+`)** (`BGP-4/MP-BGP`, `OSPFv2/v3`, `BFD`, нативный `TCP-AO` RFC 5925 на собственной сборке ядра UKI с `CONFIG_TCP_AO=y`, `RPKI-RTR`, `RFC 9234 OTC`, атомарный `configure check`/`configure` через `/run/bird/bird.ctl` без Python и shell, жёсткий `systemd`/`seccomp` sandbox без `NETLINK_NETFILTER`), гибридный контур Protective DNS: **`firewall-dns-proxy`** (`P1`, 100% Rust Front-End на `domain`/`hickory-proto` + `rustls`: `UDP`/`TCP`/`DoT`, сырой `L1-кэш + Singleflight` ответов `Unbound`, иммутабельный бинарный **FST/Radix-снапшот** `1–5M` доменов в `~30–60 МБ` RAM с атомарным `ArcSwap`, **Per-VLAN/ZTNA** политики поверх кэша, локальные зоны `Kea DHCP` в памяти, синхронный `dns_snoop_ip` → Netlink `nftables set`, opt-in `ECH strip` `SvcParamKey=5` с `AD=0`, пост-резолв `CNAME`/`rpz-ip`, детерминированный **`NXDOMAIN + RFC 8914 EDE 15/17`** без Sinkhole IP, `Decoy DNS`, `NRD`/`NOD`, `Shadow AI` EDL, `DoH` canary, DNS-exfil throttle и прямой `OCSF 4003`) → `127.0.0.1` → минимальный изолированный **`Unbound`** (`seccomp`/`AppArmor`/`chroot` sandbox, DNSSEC, `0x20`/`qname-minimisation`, RRL и компактный `1–5k` фид `rpz-nsdname`/`rpz-nsip`), Kea DHCP (Control Socket JSON API) |
| QoS и AQM | Linux TC: `sch_cake` (`dual-srchost`/`dsthost` до ~2 Gbps), упрощённый `HTB + fq_codel` и `P2` egress `mq + sch_fq` (`eBPF EDT` `BPF_SKB_TSTAMP_DELIVERY_MONO` для 10/25+ GbE), автонастройка RSS/RPS для PPPoE |
| Стенд устройства | QEMU/KVM для загрузки образа, обновлений, восстановления и многомашинных испытаний |
| Policy Engine | Собственный Rust |
| Stateful filtering, NAT v1 | pure-Rust Netlink (`NFNL_SUBSYS_NFTABLES`) + `nftables` + `Linux conntrack` |
| Routing | Linux networking / `rtnetlink` + `BIRD 2` |
| Конфигурация | Единое атомарное файловое кольцо канонических подписанных ревизий (`Ed25519 + ML-DSA-65`, `fsync` + atomic rename, `LUKS2` `/var`, `0` SQLite на шлюзе) |
| Observability, SIEM Pipeline и L7-аналитика | Счётчики `nftables` (вкл. live `Hit-Counters`), раздельные группы `nfnetlink_log` (`DROP`/`REJECT` отдельно от L7 tap и аудита → RAM `Live Decision Ring-Buffer` + `Server-Side Filter AST`), `System Health Telemetry` (Zero-Shell `/proc`/`sysfs`/`hwmon`/`cgroup v2`/`PSI`/`SMART` + живой страж `Flash Write KB/s` + per-core `softirq` в RAM-кольце), `Service & System Logs` (`systemd-journald Storage=volatile`, изолированные per-service RAM ring-buffers + `Secret Redactor` + `XSS/ANSI Sanitizer`), криптографическая цепочка хэшей (**`Hash-Chain`** с `boot_epoch`, эволюцией ключа `HMAC-SHA256` и подписанными счётчиками потерь) в аудит-логе шлюза, `Split-Path L7 Telemetry` в непривилегированном `firewall-telemetry` (окно `≤ 12 пакетов / ≤ 12 КБ` с `snaplen ≥ MTU` + `ctnetlink` accounting в `P1`; `eBPF TC` + `BPF RingBuf` в `P2`), memory-safe экстрактор `SNI`/`QUIC v1+v2 Initial`/`JA4+`/`SPLT` + пассивный крипто-аудит TLS + сквозной **`Community ID v1`** + приём `Suricata EVE` по потоковому `unix_stream`-сокету (`Zero-Disk-Write`), ограниченный RAM `HeavyKeeper Top-K`, строго однонаправленный `Push-Only` экспорт **`OCSF + OTLP`** по постоянному `HTTP/1.1 keep-alive mTLS` (ротация `15 мин`, без TLS session tickets, допустим строго ответ `204 No Content` с `0` байт тела и заголовками `≤ 1024 Б`) через выделенный **`vrf-telemetry`** на `Companion VM` (`Vector` → внешний SIEM / `S3/Iceberg` + опц. read-only витрина `ClickHouse` / `VictoriaMetrics` / `VictoriaLogs`) |
| Диагностика и Troubleshooting (P0/P1/P2) | Изолированный Zero-Shell сервис `firewall-diag` (Rust, разделение привилегий `diag-ro` / `diag-netlink` / `0-cap` песочница `diag-probe` на `SOCK_DGRAM IPPROTO_ICMP` и изолированный `P1` `diag-pcap` в `cgroup v2`, `MemoryMax=384M`, `Zero-Disk-Write`): `Policy & Route Simulator` (`P0`, Before/After + Canary), семантический `nftrace` (`P0`), `Kernel Drop Reason` (`net_dm` в `P1`, ограниченный `eBPF pwru` в `P2`), `Conntrack` инспектор (`P0`, `nf_flowtable` в `P1`, с rate-limit на фильтрованный flush), `P1` RAM streaming `Multi-Interface PCAPNG` (`AF_PACKET TPACKET_V3` с привязкой к `ifindex`, `AST→cBPF` и динамическим срезом ровно по концу `L2+L3+L4`-заголовка для `Headers-Only`), VRF/Multi-WAN `Ping`/`TCPing` (`P0`) и `PMTUD`/`MTR`/`Policy-Aware DNS`/`TLS-PQC` зонды (`P1`) под строгим `Anti-SSRF`, L1/L2 `ethtool` Netlink (`SFP DOM/DDM`, `NIC/FEC/RSS`, `TDR`, `LED Blink`, `LACP`/`LLDP`/`ARP`), профильные инспекторы (`BIRD 2`/`QoS CAKE`/`VPN xfrm_stat`/`HA Diff`/`TI Lookup`), `Guided Runbooks`, `Sanitized Support Bundle` (`P0`, с `Crypto-PAn` псевдонимизацией IP) и `Appliance Self-Check` (`P0`) |
| IDS/IPS и NSM | **Двухконтурный IPS (`P1/P2`):** **(1) `firewall-l7-guard` (`P1`, 100% Rust, включён по умолчанию для интернет-периметра):** легковесный inline-инспектор фазы рукопожатия в `seccomp`/`cgroup v2` (`~32–64 МБ` RAM, `0` C-кода в TCB, `0` caps через `SCM_RIGHTS`) на базе общих с `firewall-telemetry` парсеров (`Protocol-Port & ALPN Enforcement`, `TLS 1.2/1.3`, `QUIC Initial` RFC 9001, бинарный `FST` для `SNI`/`Shadow AI`/`NRD`, `JA4`/`JA4S`/`JA4X`, `SSLBL`, запрет `ECH` и `ALPN=smb` наружу, строгий `Stream Bypass` через `ips_mark_commit` только после валидного хендшейка); **(2) `Suricata 8+` (опциональный изолированный модуль `P1/P2` `Deep DPI & Rust NSM`):** точечный потоковый анализ `East-West`/AD (`krb5`, `smb`, `ldap`, `dcerpc`, `rdp`, `ssh`/`hassh`, `http`/`http2`, `fileinfo` `SHA-256`) и сигнатурный комплаенс (`ET Open/Pro`, `FinCERT`) с выводом `EVE JSON` строго по UNIX-сокету в RAM (`Zero-Disk-Write`) и сквозным `community-id: true` (`Community ID v1`) |
| EDL, TI/IoC и репутация (P1) | Изолированный непривилегированный демон `firewall-ti-ingestor` (Rust): `HTTPS EDL` (Allow/Deny, `Shadow AI` LLM-классы, `ETag`/mTLS, SSRF-контроль), модульный **`GeoIP`** (`IPinfo Lite` CC BY-SA 4.0 `Country+ASN` по умолчанию + BYO `MaxMind`/RIR/air-gap `MMDB` в Rust), компиляция доменных списков (`ABP`/`Hosts`/`Domains`/`RPZ` с суффиксной дедупликацией в компактный бинарный **FST/Radix-снапшот** `memfd`/`tmpfs` для атомарного `ArcSwap` в `firewall-dns-proxy` + опц. компактный `rpz-nsdname`/`rpz-nsip` для бэкенда `Unbound`), `STIX 2.1`/`TAXII 2.1`, `MISP`, **`OpenCTI`** (с обратной отправкой `STIX 2.1 Sightings` и CT-log мониторингом на `Companion VM`), `ASN → CIDR`, `Fullbogons`/`DROP`/`EDROP`, `NRD`/`NOD`, `DoH`/`DoT` bypass lists, `JA4`/`SSLBL`, `SHA-256` hash-фиды, категории анонимайзеров (`Tor`/`VPN`/`Proxy`), локальная поведенческая репутация (`CrowdSec LAPI/CAPI` или встроенный скоринг в `nftables` с `timeout`), глобальные `Safety Guardrails` (`Never-Block Allowlist`, `Blast-Radius`, `Audit Mode`, `Stale TTL`, линтер `GeoIP`) и кэшируемое `out-of-band` обогащение |
| Deception, Open XDR и EDR Posture (P1) | Бездемонные внутренние приманки `nftables` (`@dark_ips_v4/v6` → `nfnetlink_log` + `drop`, `0` слушающего userspace-кода) + `Decoy DNS` в `firewall-dns-proxy`, детектор DNS-туннелей/`NRD`, авто-сигнализация `BGP RTBH`/`FlowSpec` через `BIRD 2`; контур `Continuous Device Posture Gate` (исходящий Pull гибридно подписанного `Ed25519 + ML-DSA-65` `Signed Posture & Quarantine Feed` напрямую из доверенного `Posture Authority` в `@posture_*` с синхронным `IPCTNL_MSG_CT_DELETE`, `Remediation Allowlist` и `max_quarantine_percent`) |
| Вынесенные смежные продукты (`Out-of-Core`) | Самостоятельные внешние узлы `Mail Security Gateway + CDR/Sandbox`, DMZ `WAF & AI/MCP Gateway`, внешний `Out-of-Band AI-SOC` и операторские `P2+` протоколы (`EVPN`/`IS-IS`/`PIM`/`GENEVE`) исключены из образа и репозитория шлюза — см. [future_extensions_architecture.md](future_extensions_architecture.md) |
| Проверка безопасности и DevSecOps (CI/CD) | Property-based тесты (`proptest`), structure-aware `cargo-fuzz`, дифференциальные тесты (`policy-core` против реального `nftables` в `netns`), `Miri` (для `unsafe`), `ASan`/`UBSan` (C-службы), **`Semgrep` + `CodeQL`** (Rust + React/TS + `systemd-analyze security`), **`Schemathesis`** (OpenAPI DAST для `Axum`) + `OWASP ZAP`/`Nuclei` (Web UI), **`cargo-audit` + `cargo-deny` + `cargo-vet` + `cargo-auditable`**, **`Syft`/`Trivy`** (`CycloneDX 1.6` SBOM/CBOM + **`OpenVEX`**), **`SLSA v1.x` + `Sigstore Cosign`**, **`SARIF`**-агрегация (Reachability + EPSS + KEV), `Scapy`, `packetdrill`, `TRex` *(формальные доказательства `Kani`/`Loom` применяются точечно для изолированных алгоритмов и не являются блокирующими ночными воротами линейного компилятора)* |

Для XDP-кода потребуется учитывать ограничения eBPF: нет обычной кучи памяти, недоступна стандартная библиотека Rust, существуют ограничения стека и наборов операций. Поэтому сложную логику конфигурации и управления необходимо держать в userspace. 

### Границы компонентов и API-first

- **Data plane.** Netfilter применяет полный набор правил nftables, conntrack и NAT в ядре. Действующая политика продолжает работать при остановке API.
- **Control plane.** Rust-сервис проверяет конфигурацию, компилирует правила и ведёт атомарное файловое кольцо криптографически подписанных ревизий (`Ed25519 + ML-DSA-65`, `fsync` + atomic rename, без `SQLite`). Привилегированный исполнитель принимает только типизированные операции и получает минимальные права для своего сетевого пространства.
- **Management plane.** Версионированный контракт API определяет валидацию, просмотр изменений, применение, подтверждение и откат. CLI и React UI используют один API с общей авторизацией и аудитом. API работает без сетевых административных привилегий.
- **Zero-Shell и типизированный IPC.** Привилегированный исполнитель и адаптеры служб никогда не вызывают `/bin/sh` и не формируют конфиги строковой конкатенацией невалидированных полей. Настройка ядра (интерфейсы, маршруты, VRF, WireGuard, conntrack, `nftables` таблицы и sets через `NFNL_SUBSYS_NFTABLES`) выполняется исключительно через типизированный pure-Rust Netlink; управление службами — через бинарные или структурированные сокеты (`/run/bird/bird.ctl` для `BIRD 2` с предварительным `configure check`, VICI для strongSwan, Control Socket для Kea, потоковый `unix_stream` для Suricata, UNIX-сокеты для `firewall-dns-proxy` и Unbound).

### Лицензирование и публикация

Публиковать собственный userspace-код, Web UI и инструменты сборки по модели двойного лицензирования: открытая лицензия `AGPL-3.0-only` ([LICENSE](../LICENSE)) с опциональной коммерческой / OEM-лицензией ([LICENSE-COMMERCIAL.md](../LICENSE-COMMERCIAL.md)) и обязательным подписанием CLA ([CLA.md](../CLA.md)) для внешних Pull Request. Изолированный ядерный eBPF-крейт `ebpf/firewall-ebpf` распространять под двойной лицензией `MIT OR GPL-2.0-only` (`"Dual MIT/GPL"`) для совместимости с верификатором eBPF ядра Linux. Сторонние Rust-зависимости в `deny.toml` держать строго пермиссивными (без сторонних GPL/AGPL/LGPL-крейтов), чтобы сохранять 100% право на коммерческое перелицензирование. Для пакетов Debian, кастомного ядра Linux, библиотек, сетевых служб и наборов правил вести перечень версий и лицензий (SBOM); перед распространением исходников и образов проверять совместимость условий, включать требуемые тексты лицензий, уведомления и исходные материалы в соответствии с условиями каждого компонента.

### Структура репозитория

```text
rust-firewall/
├── crates/
│   ├── packet-core/        # Общие типы и разбор заголовков/протоколов (std в v1; условная no_std-совместимость только для будущих типов P2 XDP)
│   ├── policy-core/        # Эталонный интерпретатор и валидатор правил
│   ├── policy-ir/          # Типизированное промежуточное представление политики и анализ затенения
│   ├── firewall-privileged/# Узкий демон привилегированных транзакций (pure-Rust Netlink: rtnetlink, ctnetlink, NFNL_SUBSYS_NFTABLES)
│   ├── firewall-agent/     # Оркестратор Control Plane, Reconciler, атомарное хранилище ревизий и watchdog commit-confirm
│   ├── firewall-api/       # Management REST/SSE API (Axum + Rustls mTLS, 0 сетевых привилегий)
│   ├── firewall-config/    # Парсинг, миграция схем и криптопроверка снапшотов конфигурации
│   ├── firewall-telemetry/ # System Health, RAM Logs (Storage=volatile + Secret Redactor), Live Decisions, Split-Path L7 Extractor и Push-Only экспортёр
│   ├── firewall-l7-guard/  # P1 inline IPS (100% Rust): Protocol-Port/ALPN Guard, TLS/QUIC handshake reassembly, FST SNI, JA4+ и Stream Bypass (0 caps, SCM_RIGHTS)
│   ├── firewall-dns-proxy/ # P1 Protective DNS Front-End (UDP/TCP/DoT, FST/ArcSwap, Per-VLAN/ZTNA, ECH strip, EDE 15/17, dns_snoop_ip) перед Unbound
│   ├── firewall-ti-ingestor/# P1 приёмник подписанных EDL, GeoIP MMDB, компилятор FST-снапшотов доменов, Shadow AI и Safety Guardrails
│   ├── firewall-services/  # Типизированные адаптеры BIRD 2 (UNIX socket), WireGuard, strongSwan (VICI), Kea, Suricata, NTP/NTS
│   ├── firewall-ha/        # Оркестрация Active/Passive кластера, fencing, управление floating_vips и репликация состояний
│   ├── firewall-diag/      # Zero-Shell диагностика (Simulator, nftrace, net_dm, 0-cap VRF-зонды, L4-sliced RAM PCAPNG, Support Bundle, Self-Check)
│   ├── firewall-update/    # Проверка и атомарная установка подписанных A/B UKI-образов (SLSA/Cosign, Ed25519 + ML-DSA-65)
│   └── firewall-cli/       # CLI администратора поверх единого контракта Management API
├── ebpf/
│   └── firewall-ebpf/      # Опциональный профиль ускорения P2 (XDP/TC eBPF; вынесен в workspace.exclude корневого Cargo.toml!)
├── ui/
│   ├── gateway-ui/         # Air-gapped React + TypeScript SPA шлюза (сборка только в CI, в образ попадает статика без Node.js)
│   └── companion-ui/       # Отдельный аналитический SPA для Companion VM (Log Explorer, метрики VictoriaMetrics/VictoriaLogs)
├── tests/
│   ├── unit/
│   ├── policy/
│   ├── integration/
│   ├── differential/       # Сверка эталонного интерпретатора policy-core против реального тракта nftables в Linux netns
│   ├── network/
│   ├── security/
│   ├── ui/                 # Headless browser (Playwright) тесты UI-01..05: CSP/HSTS/air-gap, XSS/CSRF, Staging/MFA, SSE-отзыв
│   └── performance/
├── fuzz/                   # Выделенный workspace фаззинга (включён в workspace.exclude корневого Cargo.toml!)
├── lab/
└── docs/
```

Особенно важны два компонента:

- `packet-core` — переиспользуемая логика разбора заголовков для симулятора, телеметрии и `firewall-l7-guard`. В базовом профиле v1 (`nftables + conntrack`) работает как обычный `std` Rust без преждевременных ограничений `no_std`; при старте профиля `P2 XDP` в `no_std`-ядро выносятся только структуры L2–L4 заголовков фиксированного размера.
- `policy-core` — независимый эталонный интерпретатор правил, с которым в дифференциальных тестах сравнивается фактическое поведение ядерного `nftables` (и позднее `XDP`).

> **Инвариант Cargo Workspace:** директории `ebpf/firewall-ebpf` (требующая `nightly`, `-Z build-std=core` и `bpf-linker`) и `fuzz` (содержащая `#![no_main]` бинари `libfuzzer-sys`) вносятся строго в **`workspace.exclude`** (а не просто исключаются из `default-members`), чтобы команды `cargo test --workspace` и `cargo clippy --workspace --all-targets` гарантированно проходили на стабильном Rust без `nightly` и `CAP_BPF`.

## 3. Движок правил Firewall

Для корпоративного Firewall я рекомендую семантику правил сделать полностью детерминированной.

Пример политики:

```yaml
version: 1
default_action: deny

rules:
  - id: allow-lan-dns
    source: "192.168.10.0/24"
    destination: "192.168.20.53/32"
    protocol: udp
    destination_ports: [53]
    action: allow

  - id: deny-guest-to-internal
    source: "192.168.30.0/24"
    destination: "192.168.0.0/16"
    action: deny

  - id: allow-web
    source: "192.168.10.0/24"
    destination: any
    protocol: tcp
    destination_ports: [80, 443]
    action: allow
```

Это сокращённый пример входного формата для будущего компилятора, а не готовый синтаксис nftables. Корпоративная схема дополнительно требует zone/direction, адресного семейства, состояния, режима отзыва, IPS-профиля и аудита; см. разделы 14–15. Для DNS обычно нужны UDP и TCP: пример выше разрешает только UDP.

Правила должны проходить через следующую цепочку:

```mermaid
flowchart LR
    C["YAML / JSON"] --> V["Валидация"]
    V --> IR["Нормализация в Policy IR и анализ затенения"]
    IR --> R["Компиляция в nftables (vmap/pipapo/sets)<br/>+ опц. XDP в профиле ускорения"]
    R --> S["Staging и проверки"]
    S --> A["Активная версия политики"]
    A --> L["Аудит и контроль результата"]
    L -->|Ошибка| B["Откат"]
```

- **Механизм загрузки и алгоритмическая скорость базового профиля (`vmap` + `pipapo` + `Round-Trip Equivalence Oracle`).** Полная смена структуры правил применяется одной атомарной транзакцией **pure-Rust Netlink (`NFNL_SUBSYS_NFTABLES` batch)** — библиотека `libnftables` исключена из `firewall-privileged` (из-за несовместимости `GPL-2.0-only` с коммерческим перелицензированием и `Apache-2.0`/`AGPL-3.0` зависимостями, а также C-парсеров `flex/bison`/`jansson` в привилегированном демоне; для предотвращения тихих расхождений регистровой VM ядра в CI обязателен **Round-Trip Equivalence Oracle**: загрузка Netlink-батча во временный `netns`, дамп через `nft -j list ruleset`, структурная сверка с эталонным JSON AST и дифференциальный пакетный тест, включая `NFT_RT_TCPMSS` в обоих направлениях без увеличения меньшего клиентского MSS). Обновление динамических списков (Threat Feeds, GeoIP, баны, DNS-ответы) выполняется **инкрементально через `NETLINK_NETFILTER` только в именованных `nftables sets/maps`** за единицы миллисекунд без пересборки графа правил. Однотипные межзонные ACL сворачиваются компилятором в многомерные конкатенации и интервальные сеты `nftables` (ядерный бэкенд `nft_set_pipapo`: аппаратное ускорение SIMD `AVX2` на `x86_64` и скалярная C-реализация на `ARM64` в Linux 6.12), обеспечивая сублинейный поиск без деградации на тысячах правил даже без XDP.
- **Монопольное владение Netfilter.** Демон фаервола единолично управляет всем ruleset ядра. Пакет `iptables-nft` исключается из образа, сторонним службам (`updown`-скриптам strongSwan, `wg-quick` и т.д.) запрещено создавать свои таблицы, а Reconciler сверяет криптографический хэш **всего** ядерного ruleset.
- **Инвариант фрагментации для будущего профиля XDP.** Поскольку XDP выполняется до ядерной сборки фрагментов (`nf_defrag_ipv4`/`nf_defrag_ipv6` на хуке `PREROUTING -400`), XDP-программа никогда не выносит L4-решений по фрагментированным пакетам (`MF=1`, `frag_off > 0`, наличие `IPv6 Fragment Header`), всегда передавая их через `XDP_PASS` на штатную сборку и проверку в Netfilter с жёсткими квотами памяти реассемблирования.

Для XDP можно использовать LPM Trie для IP-подсетей, Hash Map для точных совпадений и отдельных блоклистов, Per-CPU Array для счётчиков, RingBuf для событий. Эти структуры доступны в экосистеме Aya. 

LPM lookup выбирает наиболее длинный префикс; это не эквивалент первого совпадения в упорядоченном списке правил. Компилятор обязан сохранять приоритет, исключения и остальные условия. XDP может рано отбросить пакет лишь при доказанной допустимости этого решения в общем контексте. Отсутствие IP в блоклисте означает продолжение проверки, а не окончательное разрешение.

**Критическое правило:** обновление конфигурации не должно создавать промежуточное состояние, в котором запрещённый трафик становится разрешённым. Для связанных XDP-карт и nftables нужна согласованная стратегия публикации новой версии и отката. Учитывай, что между двумя разными подсистемами нет единой автоматической транзакции.

Также нужно заранее определить, что делать при нехватке памяти, переполнении карты, ошибке BPF loader и падении Rust-демона. Для корпоративной системы это часть модели безопасности, а не просто обработка исключений.

---

## 4. Полноценный Security Testing: матрица атак

Я бы использовал три уровня проверки: отдельно логику фильтрации, затем реальные пакеты через Firewall и наконец поведение системы под нагрузкой.

Все активные атаки проводятся только в изолированной лаборатории с контролируемой интенсивностью трафика.

### A. Обход сетевых правил и парсера

| ID | Тест / имитация атаки | Ожидаемый результат |
|--------|--------|--------|
| NET-01 | IP spoofing — подмена адреса источника на WAN | Spoofed-пакеты блокируются согласно ingress-политике |
| NET-02 | IPv4 fragmentation — разделение IP-пакета на фрагменты | Нельзя обойти проверку портов через фрагменты |
| NET-03 | Tiny fragments — фрагменты с неполным TCP-заголовком | Пакет не получает разрешение из-за отсутствующих полей |
| NET-04 | IPv6 extension headers | Нельзя скрыть транспортный протокол от фильтра |
| NET-05 | TCP flags: SYN, FIN, RST, ACK и нестандартные комбинации | Обрабатываются по правилам состояния соединения |
| NET-06 | Некорректная длина IPv4, TCP или UDP | Нет panic, обхода правил и некорректного доступа к памяти |
| NET-07 | VLAN tagging, QinQ | Трафик не попадает в чужую зону безопасности |
| NET-08 | Неизвестный EtherType или IP protocol | Применяется явная политика для неизвестного протокола |
| NET-09 | TTL, MTU и граничные размеры пакетов | Корректная обработка без неожиданного разрешения |
| NET-10 | IPv6 включён, но правила заданы только для IPv4 | IPv6 не становится обходным каналом |
| NET-11 | LAND attack (`src == dst`), внешний спуфинг `127.0.0.0/8` / `::1`, Smurf/Fraggle (directed broadcast) и пакеты с `TTL = 1` (TTL Expiry DoS) | Локальный трафик `iif lo` (`127.0.0.1 ↔ 127.0.0.1`, `::1 ↔ ::1`) проходит без потерь (`notrack`), внешний `saddr`/`daddr` `127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/104` при `iif != lo` и `LAND` (вне `lo` и `vrf` master-устройств) отбрасываются в `raw_prerouting`, направленный broadcast блокируется ядром (`icmp_echo_ignore_broadcasts=1`, `bc_forwarding=0`); `ICMP Time Exceeded` жёстко ограничен `icmp_ratelimit` |
| NET-12 | Fake PMTUD (`ICMP Packet Too Big` с MTU `< 576`/`< 1280`), ICMP Blind Reset и ICMP Covert Channel (большой payload в Echo) | Поддельные PMTUD ниже минимального порога и ICMP вне состояния сессии отбрасываются; транзитный ICMP Echo сверх лимита длины payload (`> 128 Б` по умолчанию) блокируется |
| NET-13 | Tunnel Encapsulation Bypass (`IPIP` proto 4, `6in4` proto 41, `GRE` proto 47, `VXLAN`/`Teredo`) и неразрешённый транзитный `IGMP`/`MLD`/multicast | Необъявленные туннельные протоколы и весь транзитный мультикаст/`IGMP`/`MLD` в `filter_forward` вне профилей `P2 PIM` отбрасываются по default-deny при сохранении строго локального link-local `NDP`/`DAD`, `MLD (hoplimit=1)`, `DHCPv6 (ff02::1:2)` и объявленных `OSPF`/`VRRP` в `INPUT`/`OUTPUT` |
| NET-14 | TCP Middlebox Reflection (массовые out-of-state ACK/RST/FIN/SYN-ACK) и Fragment Flood (IPv4/IPv6) | `ct state invalid` отбрасывается **молча (`drop`, без `RST`)**, не превращая шлюз в отражатель; буфер дефрагментации ограничен `ipfrag_*` и `nf_conntrack_frag6_*` без деградации легитимных сессий |

При тестах фрагментации особенно важно учитывать, что ранние сетевые хуки обрабатывают пакеты до сборки фрагментов и не всегда могут видеть L4-порты. 

### B. Stateful Firewall и NAT

| ID | Тест | Ожидаемый результат |
|--------|--------|--------|
| STATE-01 | Входящий TCP ACK без ранее разрешённого соединения | Блокировка в строгом профиле; проверить TCP midstream pickup и запрет установления нового состояния без допустимого открытия |
| STATE-02 | TCP SYN для запрещённого направления | Блокировка |
| STATE-03 | Пакет после истечения времени соединения | Не принимается автоматически как established |
| STATE-04 | Переполнение conntrack | Новые соединения не обходят политику |
| STATE-05 | Неожиданный входящий UDP-пакет | Нет доступа без разрешённого состояния или правила |
| STATE-06 | Изменение/удаление правила, объекта или закрытие окна `schedule` во время активного соединения (вкл. потоки в `nf_flowtable`) | При `revoke_mode: immediate` установленный поток немедленно блокируется в `filter_forward` по `ct label` (`rule_uid`/`rule_gen`) и синхронно вычищается через `IPCTNL_MSG_CT_DELETE` (`<= 1 с`, `0` пакетов после барьера коммита) |
| NAT-01 | SNAT/DNAT и обратный трафик | Корректная трансляция и применение правил |
| NAT-02 | Несколько клиентов с одинаковыми портами | Нет смешения состояний соединений |
| NAT-03 | Hairpin NAT | Нет обхода межсетевой изоляции |
| NAT-04 | Истечение NAT mapping | Старые состояния не переиспользуются некорректно |

Для изменения политик задаётся режим сохранения соединений либо немедленного отзыва. При отзыве сначала устанавливается запрет или повторная авторизация перед established-разрешением, затем удаляются затронутые состояния и кэши ускорения на всех узлах. Одного удаления conntrack недостаточно: Linux допускает подбор уже установленных TCP-соединений при включённом `nf_conntrack_tcp_loose`. Строгий профиль должен отдельно ограничивать открытие TCP-состояний и проверять повторный допуск. [Документация ядра о conntrack](https://docs.kernel.org/networking/nf_conntrack-sysctl.html).

### C. DoS и устойчивость к перегрузкам

| Сценарий | Что измерять |
|--------|--------|
| Контролируемый SYN flood | Доступность разрешённых соединений, CPU, потери |
| UDP / QUIC Initial / IKEv2 / WireGuard handshake flood | PPS, загрузку CPU, устойчивость крипто-хэндшейков и эффективность раннего `drop` / `XDP_DROP` |
| Connection exhaustion и per-host `LAN → WAN` SNAT Port Exhaustion | Лимиты `conntrack`, изоляцию одного заражённого хоста LAN без исчерпания 60k портов SNAT для остальных клиентов, стабильность и восстановление |
| Low-and-Slow (`Slowloris`, `R.U.D.Y.`, `Sockstress`) и HTTP/2 Rapid Reset (`CVE-2023-44487`) | Высвобождение слотов по idle/handshake-таймаутам и `max_reset_streams_per_sec` в `Axum` (`Admin API` SSE) и локальном `DoT`-слушателе `firewall-dns-proxy` |
| L2 Storm, ARP/NDP Flood, MAC/FDB Overflow и RFC 6583 IPv6 Neighbor Exhaustion | Срабатывание `TC` Storm Control, `table arp` rate-limit, `fdb_max_learned`/Port Security в `P2 Bridge`, `unres_qlen`/`gc_thresh` и квот сканирования `/64` |
| DNS NXDOMAIN Water Torture и DNS Amplification | Срабатывание RRL/квот и сырого `L1+Singleflight` в `firewall-dns-proxy` + RRL (`ratelimit`/`ip-ratelimit`) в бэкенде `Unbound` и стабильность размера сетов `dns_snoop_ip` без вытеснения легитимных записей |
| Hash-map exhaustion | Поведение при исчерпании ёмкости карт |
| Логирование большого количества блокировок | Потерю событий, задержки, загрузку userspace |
| Rule-update storm | Корректность политик при частых изменениях |
| Падение Rust Agent | Продолжает ли Firewall выполнять действующую политику |
| Перезапуск/отказ NIC | Поведение политики после восстановления интерфейса |

Нагрузочные тесты должны проверять не только то, насколько быстро Firewall блокирует атаку, но и способность обслуживать легитимный трафик параллельно.

### D. Атаки на управление Firewall

Отдельно проверяй панель администратора, потому что компрометация control plane способна сделать бесполезной даже правильную XDP-фильтрацию.

| Проверка | Критерий |
|--------|--------|
| Pre-auth 0-day / неавторизованный доступ к Web UI/API | Соединение без валидного клиентского сертификата (`mTLS` в Rustls) сбрасывается на этапе TLS-хэндшейка до HTTP-парсера |
| Обход аутентификации и подмена типа аутентификатора | Для привилегированных ролей облачно-синхронизируемые passkeys (`BE=1`/`BS=1`), неразрешённый `AAGUID`, `UV=0` и слабые факторы (`SMS`/`TOTP`/пароль) отклоняются |
| Кража сессионной cookie / Bearer-токена (инфостилер, XSS) | Украденная `__Host-session` cookie (привязанная к `x5t#S256` клиентского сертификата + опц. `DBSC`) и украденный `RFC 8705`/`DPoP` токен не принимаются на чужом хосте без приватного ключа из `TPM/PIV` |
| RBAC / повышение привилегий | Оператор не может выполнять действия администратора; опасные операции требуют `Cryptographic Action Binding` (`Step-Up FIDO2`) и при политике — кворум `Four-Eyes` (`2-of-N`) |
| Подмена API-запросов и параметров критической операции | Сервер повторно проверяет права, входные данные и совпадение `SHA-256(action_payload \|\| rev_id \|\| nonce)` в подписанном WebAuthn `challenge` |
| CSRF, XSS, Clickjacking и DOM-инъекции из сетевых полей | Активны `HSTS`, `COEP: require-corp`, `CSP` (`script-src 'self'`, `style-src 'self'`, `form-action 'none'`, `trusted-types 'none'`), `frame-ancestors 'none'`, `__Host-` `SameSite=Strict` + `Sec-Fetch-Site: same-origin` (и `Origin` + `X-Firewall-CSRF` на всех мутирующих запросах); сетевые строки рендерятся строго как `textContent` (`UI-01`, `UI-02`) |
| `CSWSH` и «вечный» SSE/WebSocket-стрим после отзыва прав | Токены запрещены в URL query; при отзыве по `SSF/CAEP` или `Signed Revocation Feed` активные стримы принудительно закрываются сервером за `≤ 10 с` с освобождением `firewall-diag` (`UI-04`) |
| Утечка данных из браузера / компрометация npm supply-chain Web UI | На устройстве отсутствует `Node.js`/`npm`; бандл собирается air-gapped (`pnpm --ignore-scripts`, `SHA-512` lockfile, `CycloneDX` SBOM) в `dm-verity`/`rust-embed`; браузер делает `0` внешних запросов и не кэширует API (`Cache-Control: no-store`, `UI-01`) |
| Компрометация API-токена / учётной записи админа | Ограничение прав, короткий срок действия, привязка к ключу (`RFC 8705`/`DPoP`) и немедленный отзыв по per-node `SSF/CAEP` / `Signed Revocation Feed` |
| Загрузка вредоносной конфигурации | Нет произвольного выполнения команд или небезопасной смены правил |
| Повторная отправка административного запроса / replay | Нет неожиданного повторного применения операции (`nonce`/`jti`/монотонный `rev_id`) |
| Неподписанное обновление программы | Отклоняется |
| Обрыв соединения во время обновления | Сохраняется действующая политика или выполняется откат |

Для этого направления подойдут OWASP ZAP, ручной аудит авторизации и AI-аудит API-кода.

---

## 5. Автоматизированный Fuzz Testing

Это одна из самых важных частей всего проекта.

Нужно фаззить **не только входящие байты**, но и последовательности состояний, изменения конфигурации и взаимодействие разных компонентов Firewall.

| Цель | Вход и проверяемое свойство | Приоритет |
|---|---|---|
| ethernet_parser | Ethernet, VLAN/QinQ (`max_vlan_depth <= 2`), обрезанные заголовки, инвариант границ среза `payload.len() <= data.len()` | Критический |
| ipv4_ipv6_parser | Длины, фрагменты, цепочки IPv6 Extension Headers, отсутствие неограниченных аллокаций и циклов | Критический |
| l7_guard_tls_quic | Фрагментированные `TLS ClientHello`, перекрывающиеся TCP-сегменты и `QUIC v1/v2 CRYPTO`-фреймы (`<= 12 КБ`) | Критический |
| rule_evaluator | Приоритеты, CIDR, порты, default deny | Критический |
| policy_compiler | Эквивалентность исходной политики и результата компиляции `policy-ir` | Критический |
| config_parser | Некорректный YAML/JSON, лимиты размера и глубины вложенности, проверка подписи до парсинга | Высокий |
| state_sequences | Последовательности TCP/UDP, тайм-ауты и отзыв доступа | Высокий |
| policy_updates | Одновременный трафик, смена поколения, ошибки и откат | Критический |

### Пример фаззинга Rust-парсера с проверкой инвариантов

```rust
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(parsed) = packet_core::parse_ethernet_frame(data) {
        // Проверяем не только отсутствие panic, но и структурные инварианты границ:
        assert!(parsed.l3_offset <= data.len());
        assert!(parsed.vlan_depth <= 2);
        assert_eq!(parsed.l3_offset + parsed.l3_payload.len(), data.len());
    }
});
```

Такой тест проверяет не только отсутствие `panic!`/OOM, но и математическую корректность смещений заголовков на повреждённых кадрах.

Команды (с изоляцией `fuzz/` в отдельном workspace через `--fuzzing-workspace=true` и компонентом `llvm-tools-preview` для отчётов покрытия):

```bash
rustup component add --toolchain nightly llvm-tools-preview
cargo install --locked cargo-fuzz --version 0.12.0

cargo +nightly fuzz init --fuzzing-workspace=true
cargo +nightly fuzz add ethernet_parser
cargo +nightly fuzz add ipv4_ipv6_parser
cargo +nightly fuzz add l7_guard_tls_quic
cargo +nightly fuzz add rule_evaluator

# Пятиминутный smoke-test с жёстким лимитом памяти воркера (RSS <= 512 МБ)
cargo +nightly fuzz run ethernet_parser -- \
  -max_total_time=300 -rss_limit_mb=512

# Измерение покрытия (требует установленный llvm-tools-preview)
cargo +nightly fuzz coverage ethernet_parser
```

`cargo-fuzz` использует coverage-guided фаззинг, а также поддерживает минимизацию аварийного входа и работу с корпусом тестовых данных. 

Помимо полностью случайных байтов, используй **structure-aware fuzzing**: генерируй корректные Ethernet/IP/TCP-пакеты, а затем меняй одно или несколько важных полей. Это позволяет тестам проникать глубже в парсер и логику политик. 

### Особо важный тест — расхождение двух движков

Предположим, у тебя есть эталонная Rust-функция:

```rust
reference_policy.evaluate(packet, context)
```

И настоящая логика XDP:

```text
actual_xdp(packet, compiled_policy)
```

Нужно сравнивать их ответы на одних и тех же тестовых данных.

Условие безопасности:

```text
Если reference_policy возвращает DENY,
фактическая система не должна
пропускать пакет в защищённую зону.
```

Сопоставление `XDP_PASS` с `ALLOW` здесь некорректно: XDP может передавать пакет на дальнейшую проверку. Поэтому у тестового oracle должны быть разные результаты: `DROP`, `CONTINUE`, `REDIRECT`, `ERROR`, а проверка окончательного решения должна выполняться на полном тракте.

Такой **differential testing** я считаю обязательным. Он способен выявлять ошибки компиляции правил, которые не приводят к падению программы, но открывают запрещённый доступ.

## 6. Проверка безопасности Rust и eBPF

Одного фаззинга недостаточно. Для Rust Firewall я бы внедрил ещё четыре независимых механизма контроля.

| Инструмент | Что проверяем |
|--------|--------|
| **Kani** | Проверка заданных свойств и поиск контрпримеров в пределах harness, модели и настроенных границ |
| **Miri** | Undefined behavior в обычном Rust-коде, включая часть ошибок `unsafe` |
| **Loom** | Модели конкурентного выполнения и ошибки синхронизации в userspace |
| **eBPF Verifier** | Допустимость BPF-программы, корректность доступа к памяти и другие ограничения ядра |

Kani применяет model checking, но имеет ограничения, в том числе для конкурентного выполнения. Miri проверяет конкретные исполнения и не заменяет тестирование кода внутри ядра. eBPF Verifier проверяет безопасность исполняемой программы на уровне своих правил, но не может доказать, что Firewall корректно реализует сетевую политику. 

### Какие инварианты нужно доказать

1. Если итоговое решение эталонной политики с учётом приоритетов, состояния и направления — DENY, полный тракт не доставляет пакет защищённому получателю.
2. Более низкоприоритетное правило не отменяет решение более высокого при заданной семантике.
3. Некорректная длина заголовка никогда не приводит к выходу за границы буфера.
4. Отсутствие значения в карте не превращается в автоматическое разрешение трафика.
5. Переполнение числовых значений не создаёт обход rate limit.
6. Обновление политики не приводит к неразрешённому промежуточному состоянию.

Также проверяется доступность: поддерживаемый корректный поток, разрешённый политикой, проходит при отсутствии исчерпания ресурсов и дополнительных причин блокировки. Иначе реализация «блокировать всё» формально удовлетворит только запретительным свойствам. Эталонный интерпретатор не должен повторять алгоритм компилятора: общий дефект двух реализаций может остаться незамеченным.

Пример команд для userspace-компонентов:

```bash
# Проверка сборки и стиля
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# Unit и integration tests
cargo test --workspace

# Проверка unsafe Rust
rustup +nightly component add miri
cargo +nightly miri test -p packet-core

# Формальная верификация
cargo install --locked kani-verifier
cargo kani setup
cargo kani -p policy-core
```

Запуск Kani предполагает, что в `policy-core` уже написаны proof harnesses. Miri лучше использовать для чистой Rust-логики без зависимостей от системных вызовов Linux. 

## 7. Реальная тестовая лаборатория

Для первого этапа не обязательно покупать дорогое оборудование. Большую часть логических тестов можно провести через Linux Network Namespaces, используя виртуальные сетевые интерфейсы.

```mermaid
flowchart LR
    WAN["lab-wan<br/>wan0: 198.51.100.2/24<br/>2001:db8:18::2/64"] <-->|veth WAN| FW["lab-fw<br/>fw-wan: 198.51.100.1/24, 2001:db8:18::1/64<br/>fw-lan: 10.10.0.1/24, fd00:10::1/64<br/>nftables + conntrack (опц. XDP)"]
    FW <-->|veth LAN| LAN["lab-lan<br/>lan0: 10.10.0.2/24<br/>fd00:10::2/64"]
```

Изолированный трёхузловой dual-stack стенд (IPv4 + IPv6) для функционального тестирования *(в лабораторном профиле тестовые диапазоны RFC 5737 `198.51.100.0/24` и RFC 3849 `2001:db8::/32` явно исключаются из `@fullbogons_v4/v6`, чтобы фильтр bogons не блокировал стендовый WAN)*.

### Команды создания стенда

Запускай их только на выделенной тестовой Linux VM или машине.

```bash
# Предварительная загрузка nf_conntrack на хосте для корректной работы conntrack -L в netns
sudo modprobe nf_conntrack

# Создаём три изолированных пространства
for ns in lab-wan lab-fw lab-lan; do
    sudo ip netns add "$ns"
    sudo ip -n "$ns" link set lo up
done

# Две пары виртуальных интерфейсов
sudo ip link add wan0 type veth peer name fw-wan
sudo ip link add lan0 type veth peer name fw-lan

sudo ip link set wan0 netns lab-wan
sudo ip link set fw-wan netns lab-fw
sudo ip link set lan0 netns lab-lan
sudo ip link set fw-lan netns lab-fw

# Отключаем veth TX checksum offload (иначе CHECKSUM_PARTIAL искажает тесты XDP и сырых парсеров)
sudo ip netns exec lab-wan ethtool -K wan0 tx off
sudo ip netns exec lab-fw  ethtool -K fw-wan tx off
sudo ip netns exec lab-fw  ethtool -K fw-lan tx off
sudo ip netns exec lab-lan ethtool -K lan0 tx off

# IPv4-адреса
sudo ip -n lab-wan addr add 198.51.100.2/24 dev wan0
sudo ip -n lab-fw addr add 198.51.100.1/24 dev fw-wan
sudo ip -n lab-fw addr add 10.10.0.1/24 dev fw-lan
sudo ip -n lab-lan addr add 10.10.0.2/24 dev lan0

# IPv6-адреса (с флагом nodad, чтобы исключить 1.5–2 с гонку tentative-состояния в автотестах!)
sudo ip -6 -n lab-wan addr add 2001:db8:18::2/64 dev wan0 nodad
sudo ip -6 -n lab-fw addr add 2001:db8:18::1/64 dev fw-wan nodad
sudo ip -6 -n lab-fw addr add fd00:10::1/64 dev fw-lan nodad
sudo ip -6 -n lab-lan addr add fd00:10::2/64 dev lan0 nodad

# Включаем интерфейсы
sudo ip -n lab-wan link set wan0 up
sudo ip -n lab-fw link set fw-wan up
sudo ip -n lab-fw link set fw-lan up
sudo ip -n lab-lan link set lan0 up

# Настраиваем маршруты IPv4 и IPv6 (включая default route на самом lab-fw для проверок fib и OUTPUT!)
sudo ip -n lab-wan route add 10.10.0.0/24 via 198.51.100.1
sudo ip -n lab-fw  route add default via 198.51.100.2
sudo ip -n lab-lan route add default via 10.10.0.1

sudo ip -6 -n lab-wan route add fd00:10::/64 via 2001:db8:18::1
sudo ip -6 -n lab-fw  route add default via 2001:db8:18::2
sudo ip -6 -n lab-lan route add default via fd00:10::1

# Включаем forwarding только в namespace Firewall
# Примечание: в реальном образе устройства forwarding по умолчанию равен 0 (Boot Lockdown)
# и включается только агентом строго после верификации загруженной политики.
sudo ip netns exec lab-fw \
    sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
```

Это создаёт сетевую топологию, но ещё не устанавливает Firewall. На следующем шаге агент загружает политику nftables внутри `lab-fw` (а в профиле ускорения дополнительно прикрепляет XDP на `fw-wan` и `fw-lan`).

На стенде проверяются:

- Успешность разрешённых соединений.
- Отсутствие запрещённых пакетов на `lab-lan`.
- Корректность работы stateful-правил.
- Обработка неверных пакетов и фрагментов.
- Сохранение политики после перезапуска агента.

Для каждого теста сохраняются входной пакет, ожидаемое решение, фактические счётчики XDP/nftables, дамп на выходе и версия политики.

У Linux также есть механизм `BPF_PROG_RUN` для запуска eBPF-программы с заданными пакетами, не отправляя их обязательно через физический интерфейс. Это полезно для автоматизированного тестирования XDP, хотя не заменяет проверку полного сетевого тракта. 

## 8. Проверки на настоящем оборудовании

Виртуальный стенд хорошо находит логические ошибки, но не показывает реальную производительность сетевой карты.

Для финальной проверки используй:

```mermaid
flowchart LR
    GEN["TRex: генератор"] --> DUT["Firewall DUT<br/>Базовый тракт nftables / Опц. профиль XDP<br/>Физические WAN/LAN NIC 10/25 GbE"]
    DUT --> RX["Приёмник и измеритель"]
```

Используй TRex для проверки разных размеров пакетов, количества активных соединений, NAT и скорости изменения состояний. Он поддерживает как stateful, так и stateless-генерацию трафика. 

### Метрики производительности

| Метрика | Что измерять |
|--------|--------|
| Throughput | Gbps в обоих направлениях |
| PPS | Пакетов в секунду |
| Latency | p50, p95, p99, p99.9 |
| Working latency under load (Bufferbloat) | Задержка p95/p99 под 100% нагрузкой канала (с CAKE / `fq_codel` и без) |
| Packet loss | Потери разрешённого трафика |
| Concurrent connections | Максимальное число соединений |
| New connections/sec | Скорость установления соединений |
| CPU usage | Нагрузка по ядрам |
| Memory | RAM, память BPF maps, conntrack |
| Rule-update latency | Время безопасного применения конфигурации |
| Recovery time | Восстановление после сбоев |

Тестируй минимум три профиля пакетов: 64 байта, 1500 байт и IMIX, а также отдельный профиль с большим количеством коротких соединений и профиль с инкапсуляцией **PPPoE + VLAN** (типичное узкое место пропускной способности и распределения очередей).


Дополнительно проверяй native/driver XDP и generic XDP отдельно: результаты виртуального стенда нельзя переносить на физическую NIC без измерений. Фиксируй модель NIC, драйвер, прошивку, ядро, MTU, RSS/очереди, CPU affinity, NUMA, offload-настройки, режим XDP и версию политики.

Для каждого профиля проведи базовый замер без Firewall, замер с nftables и замер с XDP + nftables. Проверяй разрешённый трафик одновременно с блокируемым; увеличение скорости отбрасывания не считается успехом при деградации легитимных соединений. Фиксируй, включают ли размеры пакетов Ethernet FCS и учитывается ли служебный расход линии.

## 9. Семантика правил и безопасное применение

Этот раздел уточняет решения, которые нужно зафиксировать до реализации компилятора.

- Правила обрабатываются в порядке списка; первое совпадение определяет решение. Отсутствие совпадения означает `deny`.
- Зона и направление задаются явно либо однозначно выводятся из доверенной привязки интерфейса. Клиент не может выбрать зону полем собственного пакета.
- Правила IPv4 и IPv6 проверяются независимо. Отсутствие разрешающей политики для семейства означает запрет его маршрутизируемого трафика.
- L2-служебные протоколы, ARP и необходимые ICMPv6/ND получают отдельную явную политику. Запрет всего ICMP может нарушить диагностику и Path MTU Discovery.
- У правила с портами должен быть поддерживаемый транспортный протокол. Неизвестные поля, повторяющиеся ID и некорректные диапазоны отклоняются.
- Фрагменты и неподдерживаемые цепочки заголовков не получают окончательное разрешение только потому, что парсер не нашёл L4-поля. Они либо блокируются, либо передаются в предусмотренный и проверенный путь обработки.
- Политика определяет, относительно каких адресов выполняется проверка: до DNAT, после DNAT и для обратного направления. Это проверяется отдельными NAT-тестами.
- Для established-соединений выбирается режим: сохранение до завершения либо немедленный отзыв. Безусловное раннее разрешение established не должно отменять обещанный немедленный отзыв.
- **Отсутствие скрытых правил (Zero Hidden Rules):** все автогенерируемые системные правила (anti-lockout управления, DHCPv4/v6, обязательные типы ICMPv6 по RFC 4890, протоколы маршрутизации и VPN endpoints) явно отображаются в read-only секции `effective ruleset` со своими приоритетами и счётчиками.
- **Детерминированное отрицание (`!= alias` / `!= edl`), агрегация префиксов и глобальные Guardrails:** инвертированные условия компилируются через вычитание множеств (`set difference`) на этапе сборки политики; пустой или недоступный динамический источник блокирует публикацию (fail-closed), не превращая `!alias`/`!edl` в разрешение `any`. Для `EDL` разделяются политики отказа `allow-EDL` (сохранение `Last-Known-Good` с алертом), `deny-EDL` (сохранение `LKG` до `stale_ttl`) и `!EDL` (fail-closed). Все внешние списки подсетей (`GeoIP`, `EDL`, `Threat Feeds`, `ASN → CIDR`, `Fullbogons`) проходят дедупликацию, схлопывание смежных префиксов (`CIDR aggregation`), проверку аномальной дельты (`Blast-Radius`) и автоматическое вычитание глобального **`Never-Block Allowlist`** для запретительных списков.
- **Статический анализ правил до публикации:** компилятор проверяет `policy-ir` на затенённые (shadowed), избыточные и взаимно противоречащие правила и выводит предупреждения с номерами перекрывающих правил до применения.
- **Устойчивость к смене IPv6-префикса (DHCPv6-PD) и CDN FQDN:** поддерживается суффиксный матчинг хостовой части IPv6 по битовой маске (`ip6 daddr & ::ffff:ffff:ffff:ffff == ::suffix`), сохраняющий работоспособность правил при смене делегированного префикса провайдером. Для FQDN-алиасов используется нативный синхронный DNS-snooping в `firewall-dns-proxy` (перед бэкендом `Unbound`): полученные IP записываются через Netlink в `nftables set` с ядерным `timeout = TTL + grace` до отправки DNS-ответа клиенту.

### Протокол публикации

В базовом профиле сериализовать изменения по ожидаемой ревизии (`base_rev_id`), проверить кандидат и применить изменения по детерминированному двухфазному протоколу **`Barrier-First Saga`** (создание новых интерфейсов в `ADMIN DOWN` → `TC`/`sysctl` → единая атомарная транзакция pure-Rust Netlink `NFNL_SUBSYS_NFTABLES` → обновление RPDB/маршрутов/`BIRD 2` → перевод интерфейсов в `UP`; при сбое любого шага до `UP` — немедленный компенсирующий возврат предыдущего `nftables` batch под защитным `drop`-барьером и откат `rtnetlink`). Переходы состояний и активный указатель ревизии фиксировать в пер-слотовом атомарном файловом кольце подписанных снапшотов (`Ed25519 + ML-DSA-65`, `fsync` файла и каталога + `rename`). После проверки связности и подтверждения администратора снимать таймер `commit-confirm`. При ошибке, перезапуске или истечении срока подтверждения (в том числе при холодной загрузке **до** включения `forwarding = 1`) сверить фактическую политику с кольцом ревизий и восстановить безопасное состояние с сохранением межслотового `Revocation Overlay`.

Следующий протокол описывает будущий профиль ускорения. Между XDP и nftables нет общей транзакции. Транзакционное применение nftables само по себе не решает согласование двух уровней.

1. Проверить схему, ограничения ресурсов и компиляцию. Сохранить текущую конфигурацию, её хеш и поколения карт.
2. Подготовить новые карты и полный ruleset без активации. Не менять действующие карты по одному элементу, если это создаёт смешанную политику.
3. Перед переключением установить защитную политику на полном тракте, включая established-соединения: временно разрешать только пересечение старых и новых разрешений. Это сравнение полных контекстов, а не только адресов. Если меняются NAT, маршруты или зоны и пересечение нельзя безопасно выразить, временно закрыть затронутые направления.
4. Применить nftables и переключить поколение XDP под защитой промежуточной политики. Изменения выполняются одним управляющим процессом.
5. При немедленном отзыве обработать соответствующие conntrack-состояния под той же защитой.
6. Проверить активные версии и контрольные потоки; только после успеха убрать временные ограничения.
7. При ошибке выполнить откат по заранее выбранной политике восстановления. Для обычного изменения допустимо вернуть последнюю подтверждённую версию. Для экстренного отзыва доступа запрещено автоматически вернуть уязвимое разрешение: защитный запрет сохраняется до устранения сбоя.

Задать момент активации и политику для пакетов, уже находящихся в очередях. Проверять пакеты на контрольной точке после активации; для строгого отзыва приостанавливать/очищать затронутые очереди. Обещание «никакого окна» без границы наблюдения непроверяемо. На каждый пакет XDP считывает поколение один раз; карты старого поколения освобождаются только после прекращения их использования. Переключение одного индекса не делает все последующие чтения автоматически согласованными.

Временный отказ разрешённого соединения при обновлении допустим только в рамках согласованного SLO. Каждую точку сбоя нужно проверить fault injection, включая отказ самого отката.

### Поведение при отказах

| Отказ | Требуемое поведение |
|---|---|
| Невалидная конфигурация | Отклонение без изменения действующей политики |
| Нехватка памяти или заполнение карты | Явный отказ операции; отсутствие неявного разрешения |
| Падение агента | Сохранение уже установленной политики, если выбранная схема жизненного цикла BPF это обеспечивает |
| Потеря BPF attachment | nftables сохраняет обязательную защиту; событие обнаруживается |
| Перезагрузка машины | Базовый запрет до включения маршрутизации и готовности политики |
| Потеря телеметрии | Фильтрация продолжается; счётчик потерянных событий и сигнал мониторинга |
| Недоступность управления | Действующая политика сохраняется; предусмотрен локальный аварийный доступ |

Сохранение BPF после выхода процесса зависит от владения link/attachment и pinning. Это свойство нужно реализовать и проверить, а не предполагать.

**Boot Fail-Closed Lockdown.** В системном образе `net.ipv4.ip_forward=0` и `net.ipv6.conf.all.forwarding=0` зашиты по умолчанию, а ранний unit до `network-pre.target` загружает статический bootstrap ruleset `drop all` (кроме `lo` и явно разрешённого аварийного локального канала). Переключение `forwarding=1` выполняет исключительно `firewall-privileged` только после успешной загрузки и верификации полной рабочей политики.

## 10. Лабораторные проверки и воспроизводимость

Команды создания namespaces в разделе 7 выполняются один раз на чистом выделенном стенде. Они не устанавливают XDP, правила или тестовые сервисы автоматически.

### Базовая проверка связности

До установки фильтра можно проверить маршрутизацию IPv4 и IPv6:

```bash
sudo ip netns exec lab-wan ping -c 3 10.10.0.2
sudo ip netns exec lab-lan ping -c 3 198.51.100.2
sudo ip netns exec lab-wan ping -6 -c 3 fd00:10::2
```

После установки политики ожидаемый результат определяется её ICMP/ICMPv6-правилами; успешный ping не является доказательством работы TCP/UDP-фильтрации.

### Наблюдение на защищённой стороне

В отдельных терминалах:

```bash
# Наблюдение за пакетами, дошедшими до LAN
sudo ip netns exec lab-lan tcpdump -ni lan0 -w /tmp/rust-fw-lan.pcap

# Активные правила и состояния внутри Firewall
sudo ip netns exec lab-fw nft list ruleset
sudo ip netns exec lab-fw conntrack -L

# Инвентаризация BPF (только для профиля ускорения XDP; видимость объектов зависит от окружения и прав)
sudo ip netns exec lab-fw bpftool net
```

Требуются установленные `tcpdump`, `nft`, `conntrack` и `bpftool`. Остановить захват можно Ctrl+C.

Порядок функционального теста:

1. Запустить контролируемый сервис на LAN.
2. Проверить доступ с разрешённого источника.
3. Изменить только проверяемое условие: адрес, порт, семейство IP, состояние или зону.
4. Отправить ограниченное число тестовых пакетов из WAN.
5. Сопоставить ответ сервиса, счётчики и захват LAN с ожидаемым решением.
6. Повторить тест во время смены правил, перезапуска агента и контролируемой ошибки публикации.

Отсутствие ответа недостаточно для доказательства блокировки: причиной может быть отсутствие сервиса или маршрута. Нужны положительный контроль и наблюдение на выходе.

### Очистка стенда

Выполнять после остановки процессов в этих namespaces и сохранения артефактов. Удаляются только три пространства, созданные данным планом:

```bash
sudo ip netns del lab-wan
sudo ip netns del lab-fw
sudo ip netns del lab-lan
```

Не подключай лабораторные интерфейсы к производственным мостам. Стенд сразу настроен в режиме dual-stack (IPv4 + IPv6) для проверки P0-инвариантов, включая ICMPv6 ND/DAD и Path MTU Discovery (`Packet Too Big`). Для тестирования SLAAC/DHCPv6-PD и мультисегментных политик дополнительно разворачиваются тестовые серверы и VLAN-сегменты (раздел 19).

### Артефакты каждого теста

| Артефакт | Содержимое |
|---|---|
| Манифест | Commit, версии ядра/инструментов, NIC, режим XDP |
| Политика | Исходный файл, хеш, ID поколения, результат компиляции |
| Вход | PCAP либо seed и параметры генератора |
| Oracle | Ожидаемое решение и совпавшее правило |
| Наблюдение | Итоговый доступ, выходной PCAP, счётчики XDP/nftables |
| Отказ | Логи, момент fault injection, результат отката |
| Производительность | Профиль, длительность, исходные измерения и SLO |

Для fuzzing каждый найденный сбой минимизируется, исправляется и добавляется в regression corpus. Отдельно хранятся примеры логических обходов, даже если программа не падает.

## 11. CI/CD

### Проверки pull request

- Форматирование, Clippy и unit-тесты всех userspace-крейтов на стабильном Rust (`ebpf/firewall-ebpf` и `fuzz` изолированы в **`workspace.exclude`** корневого `Cargo.toml`).
- Валидация конфигураций, тесты приоритетов, анализа затенения и default deny.
- Статический контроль запрета shell-вызовов (`Zero-Shell lint`), **Round-Trip Equivalence Oracle** генерации `NFNL_SUBSYS_NFTABLES` (`Netlink batch → netns → nft -j list ruleset == эталонный JSON AST`, включая `NFT_RT_TCPMSS` в обоих направлениях), а также валидация базового профиля `sysctl` Linux 6.12.
- **SAST и IaC-проверки (SDLC):** **`Semgrep`** и **`CodeQL`** по кодовой базе `Rust` (контроль `unsafe`, границ авторизации/IDOR, запрет самописной криптографии), `React/TypeScript` (XSS/DOM sinks, обходы CSP) и инфраструктурным артефактам (`Dockerfile`, скрипты сборки образов, `Trivy config`, проверка `systemd`-юнитов через `systemd-analyze security`).
- Differential tests для парсера, компилятора `policy-ir` → `nftables` и полного сетевого тракта.
- Короткий fuzz smoke-test с сохранённым корпусом (`-rss_limit_mb=512`).
- **SCA и Supply Chain для Rust/Debian/контейнеров:** **`cargo-audit`** (RustSec), **`cargo-deny`** (политика лицензий: собственный код под `AGPL-3.0-only`, строгий запрет сторонних `GPL`/`AGPL` C- и Rust-библиотек вроде `libnftables` внутри зависимостей для сохранения права на коммерческую лицензию), **`cargo-vet`**, сборка бинарей с **`cargo-auditable`**, запрет незапланированного изменения `Cargo.lock` и сканирование образов через **`Trivy`/`Grype`**.
- Для `ui/gateway-ui` и `ui/companion-ui`: установка строго из offline vendored mirror с `pnpm --ignore-scripts` (запрет `postinstall`), проверка `SHA-512` integrity lockfile, release cooldown, кодогенерация и сверка TS-типов против Rust OpenAPI/JSON Schema, ESLint-запрет `dangerouslySetInnerHTML`/inline-стилей, проверка air-gapped сборки (0 внешних URL в бандле), генерация `CycloneDX` SBOM + `OSV-Scanner` и автотесты `UI-01..05` в headless-браузере.
- **Агрегация результатов (`SARIF` / легковесный ASPM):** все SAST/SCA/IaC-проверки выгружают результаты в единый стандарт **`SARIF`** с приоритизацией по **Reachability + EPSS + KEV**.
- `[Профиль ускорения XDP]` Сборка `ebpf/firewall-ebpf` отдельной задачей с закреплённым `nightly` toolchain и `bpf-linker`, загрузка eBPF и проверка verifier на выделенном Linux runner (не блокирует базовый профиль v1).

Команды `cargo test --workspace` и `cargo clippy --workspace --all-targets` из раздела 6 работают штатно на стабильном Rust, поскольку `ebpf/firewall-ebpf` и `fuzz` перечислены в **`workspace.exclude`** корневого `Cargo.toml`.

### Ночные задачи

- Длительный fuzzing, structure-aware и stateful targets.
- Kani для написанных proof harnesses; Miri для совместимых чистых Rust-модулей; **`ASan`/`UBSan`** на C/FFI-границах и при тестировании интеграционных адаптеров *(классический агентский Java/.NET **`IAST`** для компилируемого Rust осознанно исключён как избыточный — его роль с превосходством покрывают `Miri`, санитайзеры, `cargo-fuzz` + coverage и runtime-инварианты)*.
- **API & Web UI DAST:** автоматический property-based фаззинг живого `Axum Management API` по OpenAPI-спецификации через **`Schemathesis`** (поиск BOLA/IDOR, mass assignment, 5xx-крашей, нарушений схемы) и динамические проверки **`OWASP ZAP` / `Nuclei`** против тестового стенда `gateway-ui` / `companion-ui`.
- Loom для моделей конкурентной публикации и управления состоянием.
- Матрица поддерживаемых ядер, режимов XDP и версий nftables.
- Сетевые сценарии NET, STATE, NAT и management security.
- Fault injection: карта заполнена, процесс остановлен, интерфейс пересоздан, публикация прервана.

Успешный verifier не заменяет проверку сетевой политики. Отсутствие находок фаззинга не доказывает отсутствие ошибок.

### Релизный конвейер

```mermaid
flowchart LR
    SRC["Проверенный commit"] --> BUILD["Сборка, SAST/SCA, SARIF"]
    BUILD --> LAB["Лаборатория, DAST и нагрузка"]
    LAB --> SIGN["SBOM/CBOM, OpenVEX, SLSA, Cosign"]
    SIGN --> STAGE["Staging"]
    STAGE --> CANARY["Ограниченное внедрение"]
    CANARY --> PROD["Production"]
    CANARY -->|Ошибка| ROLLBACK["Проверенный откат"]
```

- Закрепить версии Rust, Aya, ядра и инструментов в матрице совместимости; стремиться к воспроизводимым сборкам (`Reproducible Builds`).
- Формировать **`CycloneDX 1.6` SBOM + `CBOM`** (Cryptography Bill of Materials) для Rust, UI, Debian-образа и контейнеров `Companion VM`, прикладывать машиночитаемый документ **`OpenVEX`**, **`SLSA v1.x` provenance**, тикет `TPM2_PolicyAuthorize` и подписывать артефакты/образы гибридной схемой **`Ed25519 + ML-DSA-65`**.
- Проверять подпись до установки; секреты подписи не выдавать заданиям недоверенных pull request (использовать короткоживущие **`OIDC Workload Identity`** токены CI без статических ключей).
- Привилегированные сетевые тесты выполнять на изолированных одноразовых runners без доступа к production.
- Проверять обновление с предыдущей поддерживаемой версии и обратную совместимость схем кольца ревизий и межслотового `Revocation Overlay`.
- Доставлять сначала на staging, затем на ограниченный набор устройств с контрольными потоками и автоматическим обнаружением отказа.
- Проверить откат бинарного файла (`A/B`), политики и сохранения `Revocation Overlay` (монотонный `security_epoch`).

## 12. Критерии готовности к production

### Функциональная безопасность

- [ ] Описана модель угроз, доверенные зоны и границы полномочий.
- [ ] Детерминированная семантика правил документирована и проверена.
- [ ] Default deny работает для IPv4, IPv6 и неподдерживаемых направлений.
- [ ] Нет подтверждённых обходов в матрицах NET, STATE и NAT.
- [ ] NAT и обратный трафик проверены на полном тракте.
- [ ] Поведение established-соединений при отзыве доступа соответствует политике.
- [ ] Обновления и откат не создают неразрешённое промежуточное состояние.
- [ ] Безопасное поведение при заполнении `conntrack` подтверждено (`[Профиль XDP]` дополнительно — при заполнении BPF-карт).
- [ ] Проверен Boot Lockdown (`ip_forward=0` и `drop all` до готовности политики) и автоматический откат A/B образа по Boot Watchdog.
- [ ] Подтверждены валидация графа интерфейсов (`Interface DAG`: `NIC`, `LAG/LACP`, `VLAN 802.1Q`, `QinQ 802.1ad`, `PPPoE`, `Loopback`), каскадный контроль MTU и fail-closed синхронизация `rtnetlink` ↔ `nftables` при пересоздании виртуальных интерфейсов и смене `ifindex`.
- [ ] Подтверждены глобальные `Safety Guardrails` для динамических списков (`EDL`/`TI`/`RPZ`/`CrowdSec`): вычитание `Never-Block Allowlist`, отклонение отравленного фида (`0.0.0.0/0`, аномальная дельта), `fail-closed` для `!EDL` и отсутствие синхронных inline облачных запросов на `L3/L4`.
- [ ] Подтверждён профиль `sysctl` ядра и отсутствие ядерного логирования пакетов в `printk`/`dmesg` (используется только `nfnetlink_log` с RAM-буферизацией).

### Код и управление

- [ ] Критические parser/policy/compiler targets прошли согласованный бюджет фаззинга.
- [ ] Найденные сбои исправлены и включены в regression corpus.
- [ ] `unsafe` участки разобраны и имеют проверяемые инварианты.
- [ ] `[Профиль XDP]` BPF verifier принимает сборку на всех поддерживаемых ядрах.
- [ ] Проверены шестислойная модель доступа к порталу (`mTLS` до HTTP от внешнего или встроенного `TPM`-backed `Management Client CA`, базовый `CTAP 2.1 Device-Bound FIDO2` `BE=0`/`BS=0`/`UV=1`/`AAGUID`, запрет однофакторного пароля, привязка сессии и JWT к `RFC 8705 x5t#S256`, `Cryptographic Action Binding` + `Four-Eyes`, per-node потоки `OpenID SSF/CAEP`, `Dual-Bind Commit-Confirm` портов, раздельные `allowed_cidrs` и харденинг Debian `sshd` `_fwcli` + `OpenSSH CA` / `sk-ed25519` + `UART`), защита `TPM 2.0` (`PolicyAuthorize` + шифрованная шина), `LUKS2` на `/var`, вынос `OpenBao`/`PKI`/`NAC` за пределы `Companion VM`, канонический RBAC (`users[].allowed_channels`) и forward-secure `Hash-Chain` аудит (`AUTH-01..05`, `NHI-01`).
- [ ] API и адаптеры служб соблюдают Zero-Shell / типизированный IPC и не передают непроверенный ввод в shell.
- [ ] Привилегии исполнителя отделены от API и веб-панели.
- [ ] Управление ограничено доверенной сетью и защищённым каналом.
- [ ] Обновления и артефакты подписаны (`SLSA v1.x` + `Cosign` / гибрид `Ed25519 + ML-DSA-65`); пройдены SAST (`Semgrep`/`CodeQL`), DAST (`Schemathesis`/`ZAP`), SCA (`cargo-audit`/`cargo-deny`/`cargo-vet`/`Trivy`) с `CycloneDX 1.6` SBOM/CBOM + `OpenVEX` и `SARIF`-гейтом (Reachability + EPSS + KEV).

### Эксплуатация, эталонные профили оборудования и целевые SLO

- [ ] Утверждены численные SLO для целевого аппаратного профиля (`branch` / `enterprise` / `datacenter_10g`) и набора правил.
- [ ] Измерены throughput, PPS, `p99`/`p99.9` latency, bufferbloat под нагрузкой (`sch_cake`), потери, CPS и одновременные соединения.
- [ ] Легитимный трафик укладывается в SLO при параллельной контролируемой перегрузке и активной диагностике (`DIAG-04`).
- [ ] Выполнен `72 ч` soak-test; нет необъяснимого роста RSS (`< 2%` дрейфа) и утечек состояний.
- [ ] Проверены перезапуск агента, холодный ребут при активном `pending_commit`, отказ NIC (`[Профиль XDP]` — восстановление BPF attachment).
- [ ] Базовая защита (`Boot Fail-Closed Lockdown`, `forwarding=0`) действует до загрузки политики и `Revocation Overlay`.
- [ ] Работают мониторинг, ограничение частоты логов (`Storage=volatile`), steady-state `Zero-Disk-Write` и учёт потерь событий.
- [ ] Проверены зашифрованный DR-бэкап (`X25519MLKEM768`), полное восстановление с `Interface Remapping` и автономный `Break-Glass` по сырому IP / `UART`.
- [ ] Есть эксплуатационная инструкция и порядок реагирования на уязвимости.

Базовые целевые ориентиры SLO по эталонным аппаратным профилям (подлежат обязательному стендовому подтверждению в графе «Измерено» до снятия блокировки `production-ready`):

| Критерий / Метрика | `branch` (`4c / 8 ГБ / 2.5G`) | `enterprise` (`8c / 16 ГБ / 10G`) | `datacenter_10g` (`16c+ / 32 ГБ+ / 2×10–25G`) | Статус проверки |
|---|---|---|---|---|
| **Throughput IMIX (simplex, с `4B FCS + 20B` framing)** (`P0` чистый `nftables` / `P1` `nf_flowtable` после `12 КБ`, `1 000` правил) | `≥ 1.5 / ≥ 2.3 Гбит/с` | `≥ 5.5 / ≥ 9.4 Гбит/с` | `≥ 12.0 / ≥ 22.0 Гбит/с` | Не проверено на стенде |
| **PPS `64B` (simplex, без XDP)** (`P0` чистый `nftables` / `P1` `nf_flowtable`; физ. предел `IMIX` simplex: `≤ 0.80` / `≤ 3.34` / `≤ 8.36 Mpps`) | `≥ 0.6 / ≥ 1.1 Mpps` | `≥ 2.5 / ≥ 4.5 Mpps` | `≥ 6.0 / ≥ 11.0 Mpps` | Не проверено на стенде |
| **Задержка транзита (`p99` / `p99.9`)** при загрузке `≤ 70%` (без шейпинга) | `< 350 мкс / < 1.0 мс` | `< 250 мкс / < 800 мкс` | `< 180 мкс / < 500 мкс` | Не проверено на стенде |
| **Bufferbloat (`VoIP CS6/EF` прирост RTT)** при `95%` насыщении WAN под `sch_cake` (`P1`) | `< +8 мс` | `< +5 мс` | `< +3 мс` (`P2 eBPF EDT`) | Не проверено на стенде |
| **Потери разрешённого трафика** (в штатном режиме `≤ 80%` / при активном `PCAPNG+nftrace` `≤ 95%` мощности; бюджет `softirq` диагностики `≤ 3–5%`) | `0%` | `0%` | `0%` | Не проверено на стенде |
| **Одновременные сессии (`conntrack` ≤ 25% RAM) / новые `CPS`** (`P0` L3/L4 `nftables` / `P1` `firewall-l7-guard on`) | `250 тыс. / ≥ 25k / ≥ 15k CPS` | `1.0 млн / ≥ 75k / ≥ 45k CPS` | `4.0 млн / ≥ 180k / ≥ 110k CPS` | Не проверено на стенде |
| **Атомарное применение политики** (до `10 000` правил, `pure-Rust Netlink batch`) | `< 400 мс` (`0` разрывов) | `< 250 мс` (`0` разрывов) | `< 200 мс` (`0` разрывов) | Не проверено на стенде |
| **HA Failover RTO** (отказ питания / обрыв линка под `BFD 100/100/3`) и **SLA отзыва доступа (`SSF` / `Posture`)** | RTO `< 1 с` (`< 300 мс` BFD); отзыв `≤ 10 с` | RTO `< 1 с` (`< 300 мс` BFD); отзыв `≤ 10 с` | RTO `< 1 с` (`< 300 мс` BFD); отзыв `≤ 10 с` | Не проверено на стенде |
| **Steady-State запись на накопитель (`Flash Write KB/s`)** вне коммитов ревизий, `Revocation Overlay` и A/B обновлений | `0 КБ/с` | `0 КБ/с` | `0 КБ/с` | Не проверено на стенде |
| **Обязательный бюджет `cargo-fuzz` (`ASan`/`UBSan`) и длительность `Soak-Test`** | `≥ 24 ч` на парсер; `≥ 72 ч` soak | `≥ 24 ч` на парсер; `≥ 72 ч` soak | `≥ 24 ч` на парсер; `≥ 72 ч` soak | Не проверено на стенде |

**Статус документа:** проект архитектуры и план испытаний (Редакция 33). Наличие чеклиста и целевых ориентиров SLO не заменяет инструментальных замеров на целевом оборудовании перед вводом в production.

## 13. Архитектурные решения с учётом опыта открытых межсетевых экранов

### Что было учтено и что исправлено

| Область | Оценка исходного плана | Принятое проектное решение |
|---|---|---|
| Rust + XDP + nftables | Разумная основа | В редакции 32 основа — Rust и чистый Netlink `nftables` (без C `libnftables`). XDP вынесен в опциональный профиль `P2` |
| Парсер, fuzzing, differential tests | Хорошее начало | Добавлены положительный oracle и независимость эталона |
| First-match и запретительные инварианты | Противоречие формулировок | Инвариант проверяет итоговое решение политики |
| LPM и порядок правил | Не определена корректная компиляция | Longest-prefix не подменяет first-match |
| Состояния TCP и отзыв | Необеспеченная гарантия | Явная авторизация, запрет повторного допуска, удаление кэшей |
| Полный сетевой тракт | Только упрощённый WAN → LAN | Input/output/forward, IPv6 и VPN inner traffic обязательны |
| HA | Отсутствовал | Active/passive, fencing, согласование политики и состояний |
| IPS | Только название компонента | Inline NFQUEUE, обязательная инспекция и модель отказа |
| Корпоративные сервисы | VPN/routing лишь упомянуты | Матрица возможностей и этапов |
| Защита устройства и обновления | Частично | Минимальные полномочия, изоляция, проверяемая загрузка и восстановление |
| Эксплуатационные характеристики | Отсутствовали критерии приёмки | Измерять задержку, сохранение политики и время восстановления в заданном профиле нагрузки |

### Эксплуатационные риски и критерии приёмки

Документация открытых межсетевых экранов описывает условия работы HA, порядок применения правил, маршрутизацию и ограничения инспекции. Для нашего проекта из каждого наблюдения следует конкретное требование.

| Риск | Решение в проекте | Как принять работу |
|---|---|---|
| Резервный узел примет состояние соединения из недоверенного источника | Изолировать канал репликации, проверять подлинность узлов и актуальность сообщений | HA-04. Сообщение от постороннего узла и повтор старого сообщения оставляют таблицу состояний без изменений. [Синхронизация состояний](https://docs.netgate.com/pfsense/en/latest/highavailability/pfsync.html) |
| После переключения начнёт действовать устаревшее разрешение | Перед передачей роли проверять версию политики и журнал отзывов | HA-03, RULE-05. Стенд с отставшим резервным узлом подтверждает, что отозванный доступ остаётся закрытым. [Резервирование](https://docs.opnsense.org/manual/hacarp.html) |
| Пересекающиеся и автоматически созданные правила затрудняют диагностику | Показывать порядок правил и причину решения. Блокировать импорт, если порядок нельзя сохранить | RULE-01/02, MIG-01. Для контрольных потоков совпадают ожидаемое решение и идентификатор правила. Неоднозначность видна до применения. [Порядок правил](https://docs.opnsense.org/manual/firewall.html) |
| При смене WAN ответ уйдёт через неверный интерфейс или внутренний трафик попадёт во внешнюю сеть | Проверять зону выхода, обратный маршрут и исключения для локальных служб и VPN | WAN-01/02. До и после переключения стенд фиксирует интерфейс выхода и обратный путь для внутренних и внешних назначений. [Правила интерфейсов](https://docs.netgate.com/pfsense/en/latest/firewall/rule-methodology.html) · [Multi-WAN](https://docs.opnsense.org/manual/how-tos/multiwan.html) |
| Интерфейс покажет работающую IPS, хотя часть трафика минует инспекцию | Для каждого поддерживаемого тракта и режима offload проверять прохождение через инспектор и поведение при его отказе | PATH-03/05, IPS-01/02. Контрольный поток блокируется по сигнатуре, разрешённый проходит. При остановке инспектора действует заданный режим. [Инспекция трафика](https://docs.opnsense.org/manual/ips.html) |
| Залипание NAT/UDP-состояний (SIP/VoIP, WireGuard) при переключении и возврате Multi-WAN | Селективная очистка `conntrack` по старому SNAT IP / `connmark` и симметричная маршрутизация ответов через `ct mark` + `ip rule fwmark` | WAN-01/02/03. При падении и восстановлении основного WAN старые UDP-сессии с прежним SNAT сбрасываются и переустанавливаются через актуальный канал без зависания. |
| Сброс кэша DNS при выдаче DHCP и промахи FQDN-правил на CDN | Обновление локальных записей `Kea DHCP` прямо в RAM `firewall-dns-proxy` (0 рестартов кэша `Unbound`) и нативный синхронный `dns_snoop_ip` → Netlink `nftables set` с `timeout = TTL + grace` до отдачи ответа клиенту (без C/Python-модулей в `Unbound`) | RULE-06. При обновлении аренды DHCP кэш `firewall-dns-proxy`/`Unbound` сохраняется; клиент соединяется с выданным CDN IP с первого пакета без ожидания фонового опроса. |
| Деградация CPU и износ eMMC/SSD из-за пакетных логов | Запрет ядерного `nft log` в `dmesg`, приём событий через `nfnetlink_log` (`log group`), агрегация в RAM и режим Zero-Disk-Write steady state | OBS-01, SYS-01. При flood-блокировке не растёт запись на локальный диск и не переполняется журнал ядра. |

### Какие требования следуют из опубликованных уязвимостей

| Опубликованный случай | Требование к нашему firewall | Критерий приёмки |
|---|---|---|
| В pfSense CE 2.8.0 исправлена сохраняемая XSS в расписаниях правил (pfSense-SA-25_05.webgui). [Описание выпуска](https://docs.netgate.com/pfsense/en/latest/releases/2-8-0.html) | Имена и описания из конфигурации выводить как текст на страницах управления, включая просмотр импортированных правил | SYS-03. Сохранённое значение с символами HTML отображается буквально после повторного открытия страницы. DOM содержит текст в ожидаемом поле. |
| Исторический класс RCE / Command Injection в webgui/configd обёртках открытых межсетевых экранов при генерации CLI-команд и шаблонов конфигов | Строгий режим Zero-Shell и типизированный IPC (Netlink, VICI, JSON sockets) без вызова `/bin/sh` и текстовой конкатенации команд | SYS-03. Любые инъекции метасимволов оболочки в именах интерфейсов, алиасов, правил и VPN-параметрах отклоняются на границе парсера и не попадают в exec. |
| В сервисе сборки образов OpenWrt Attended SysUpgrade была подтверждена возможность подмены артефакта сборки (CVE-2024-54143). [Бюллетень OpenWrt](https://openwrt.org/advisory/2024-12-06) | Связывать образ с утверждёнными входными данными сборки и проверять эту связь до подписания. Изолировать полномочия сборки от полномочий публикации | SYS-02. Образ от другого задания сборки не получает релизную подпись. На устройстве изменение опубликованного образа обнаруживается до установки. |

При подготовке каждого выпуска проверять новые бюллетени для используемых компонентов и сходных архитектур. Для применимого случая фиксировать затронутую версию или функцию, решение, идентификатор проверки и результат для конкретной сборки. Для принятого остаточного риска указывать затронутый профиль и условия пересмотра.

## 14. Границы продукта и обязательные корпоративные возможности

### Область первой корпоративной версии

Начальная поддерживаемая модель — маршрутизируемый L3 firewall для периметра и межсетевой сегментации, IPv4/IPv6, один узел либо active/passive пара. Управление находится в выделенной management-сети. Несколько сетей не получают взаимного доверия только из-за принадлежности к LAN.

Устройство контролирует только проходящий через него трафик. Обмен двух хостов в одном VLAN может обходить его; защита от такого lateral movement требует сегментации на коммутаторах, host policies или отдельного распределённого решения. Фильтр не устраняет DDoS, уже заполнивший канал провайдера: предусмотреть взаимодействие с провайдером/scrubbing, локально защищать ресурсы устройства.

Злоумышленники в модели угроз: внешний отправитель пакетов; заражённый внутренний узел; пользователь VPN; оператор с ограниченной ролью; атакующий канал обновления/feeds; атакующий HA-сегмент. Полностью скомпрометированный root/kernel выходит за гарантии локального policy engine, но ущерб ограничивается изоляцией, обнаружением и переустановкой из доверенного образа.

### Матрица объёма

P0 охватывает требования к корпоративному пилоту. P1 определяет готовность к эксплуатации в выбранном корпоративном сценарии. P2 включает расширения с отдельными критериями приёмки. При внедрении указывается, какие профили прошли испытания.

| Область | Минимум | Приоритет и подтверждение |
|---|---|---|
| ACL/stateful/NAT | IPv4/IPv6, зоны, default deny, SNAT/DNAT/PAT, `1:1 NAT` (`binat`), `routed_nat_pools` (без `local`/`INPUT` + `blackhole`), hairpin, лимиты | P0: матрицы NET/STATE/NAT, `RULE-07`, `IFACE-07` и обратные потоки |
| Интерфейсы, L2-агрегация и First-Hop Security | Физические NIC (стабильное именование PCI/MAC, отключение `GRO`/`LRO` на IPS-портах, симметричный `Toeplitz RSS`), суб-интерфейсы `802.1Q VLAN` (`IN6_ADDR_GEN_MODE_NONE` на нетерминированных транках), `Loopback`/`Dummy` (вкл. Anycast/BGP VIP), типизированное владение адресами (`node_addresses`, кластерные `floating_vips` через `rtnetlink IFA_F_NODAD` без VRRP, `routed_nat_pools`), `DHCP`/`DHCPv6-PD` client WAN, базовый ARP/NDP (`table arp`, `sysctl` `arp_accept=0`/`arp_filter=0`/`arp_ignore=1`/`arp_announce=2`, статические IP↔MAC, RFC 6583, `drop` неиспользуемого `IGMP`/multicast); в **`P1`**: `LAG/Bonding` (`802.3ad LACP`, `active-backup`, `balance-xor`, `min_links`), `PPPoE` (RFC 4638), L2 **Storm Control** (`TC pref 150..199`), `Selective Proxy ARP/NDP` (`rtnetlink NTF_PROXY`), защита `Kea` от **DHCP Starvation**, детекция Rogue DHCP/ARP-конфликтов, защита `LACP`/`LLDP`/`EAPOL`, запрет межвлановой ретрансляции `LLMNR`/`mDNS`/`NBT-NS` | P0: физические NIC, `802.1Q VLAN`, `Loopback`, `Interface DAG`/MTU, fail-closed `rtnetlink` ↔ `nftables`, `node_addresses`/`floating_vips`, `table arp` (`IFACE-01..03`, `IFACE-07`, `L2-01`, `L2-04`); P1: `LAG/LACP`, `PPPoE`, `TC Storm Control` (`IFACE-04`, `L2-05`) |
| Суб-VLAN (`QinQ`) и туннельные интерфейсы | Вложенные суб-VLAN `802.1ad QinQ` и `802.1Q-in-802.1Q` (`S-TAG` + `C-TAG`, выбор TPID `0x88a8`/`0x8100`), `VTI`/`XFRM`, `GRE`/`VXLAN` (по отдельному профилю с фильтрацией inner-трафика), `LLDP` на доверенных портах | P1: глубина тегов, `MTU` overhead, VLAN stripping offload и межзонная изоляция (`PATH-05`, `IFACE-01..03`) |
| Зеркалирование трафика (`Port Mirroring`) | Ядерное полнокадровое зеркалирование через `rtnetlink` (`TC clsact` + `act_mirred`): локальный `SPAN` (`mirror_port`), удалённый L2 `RSPAN` (`mirror_vlan` поверх trunk/`LAG`), удалённый L3 `ERSPAN` (`Type II/III` через незеркалируемый `vrf-telemetry` + `TC skip` внешних UDP/GRE); TX-only (`No-RX`), `rate_limit_mbps`/`sampling_ratio`, `security_admin` + `Step-Up FIDO2` и `auto-expire TTL` | P1: отсутствие приёма RX-пакетов с зеркального порта, отсутствие петель `RSPAN`/`ERSPAN`, сохранение стабильности тракта и видимость `nf_flowtable` (`IFACE-06`) |
| Сегментация | LAN/DMZ/Guest/`vrf-mgmt` (`250`)/[`P1`: `vrf-telemetry` (`251`)]/VPN, межзонные ACL | P0: запрет межзонных утечек, включая IPv6 |
| Управление | CLI/API/UI через общую модель, единый RBAC, `CTAP 2.1 + RFC 8705`, `Action Binding`, аудит, история ревизий (`diff`/`rollback` + `commit-confirm`), в `P0` — серверный черновик (`ETag`), в `P1` — `Multi-Draft (<=16)` и асинхронный `Four-Eyes (2-of-N)` | P0: одинаковое поведение всех интерфейсов управления |
| Бэкапы, самовосстановление и сброс | Пер-слотовое атомарное файловое кольцо подписанных ревизий на `/var` `LUKS2` (`slot-a`/`slot-b`: `40` шт. + `Golden` + `4` LKG без `SQLite`, `TPM2_PolicyAuthorize` + `Ed25519 + ML-DSA-65`), межслотовый `Revocation Overlay`, двухслойный PQC DR-бэкап (`Signed Restore Bundle` + `C2SP age v1.3+` `age1pq1...`) + `Interface Remapping` (RMA), независимые `Push-Only` автобэкапы с обеих нод (`Active` + `Passive`), двухфазный `Backup Verify`, самовосстановление (`max_recovery_attempts = 5`, проверка `pending_commit` на старте) + `Safe Recovery Lockdown`, 3-уровневый сброс с мгновенным неблокирующим `Crypto-Shred` (`< 2 с`, без `TPM2_Clear`) | P0: пер-слотовое кольцо ревизий на `LUKS2`, двухслойный PQC DR-бэкап, `Revocation Overlay` и 3-уровневый сброс; P1: `Push-Only` автобэкапы (`S3 WORM`/`SFTP`/`GitOps` через `OIDC Workload Identity`) и `Interface Remapping` (`BCK-01..05`) |
| HA | Два узла active/passive (`firewall-ha` без `Keepalived`/VRRP), `floating_vips` (`IFA_F_NODAD`), репликация `Revocation`/`Posture`/`dns_snoop_ip`/`commit-confirm` и безопасный импорт `conntrackd` (внешний кэш + фильтр `firewall-privileged`), fencing + аварийный `ha force-promote` | P1 для корпоративного пилота с HA (схемы `cluster_shared`/`node_local` заложены в `P0`); одиночный пилот не выдавать за HA |
| IPS | Двухконтурный IPS (`P1`): базовый **`firewall-l7-guard` (`100% Rust`, `P1` по умолчанию)** для шифрованного периметра (`0` caps через `SCM_RIGHTS`, `Protocol-Port/ALPN Guard`, `TLS`/`QUIC v1+v2` `≤ 12 КБ`, `FST SNI`, `JA4+`, строгий handshake `Stream Bypass` через `ips_mark_commit` со сторожевым битом `0x80000000`) + модульная изолированная **`Suricata 8+` (`P1/P2` `Deep DPI & Rust NSM`, `unix_stream`)** для `East-West`/AD и комплаенса | P1 для `firewall-l7-guard` и селективного `nf_flowtable`; P1/P2 для профиля `Suricata Deep DPI & NSM` (`IPS-01..05`) |
| VPN site-to-site | IPsec/IKEv2 и WireGuard через зрелые реализации | P1: interoperability, rekey, MTU, отзыв ключей |
| Remote access, ZTNA, NHI и Continuous Posture | Ролевой доступ поверх WireGuard (`OIDC`/`WebAuthn`) + прямой Pull гибридного конверта `Ed25519 + ML-DSA-65` `Signed Posture & Quarantine Feed` / per-node `OpenID SSF` из доверенного `IdP` через `vrf-mgmt` (проверка подписи до парсинга JSON → `@posture_*` + `IPCTNL_MSG_CT_DELETE`), `TPM 2.0` (`LDevID`/`PolicyAuthorize`), локальный IPC через `SO_PEERCRED` и `OpenBao` в защищённом контуре ИБ (вне `Companion VM`); `edr-xdr-bridge` на `Companion VM` строго `alert_and_enrich` | P1: мгновенный отзыв роли и перевод в карантин в ядре, отсутствие обратных каналов управления с `Companion VM` и защита от подделки/сбоя фида (`ZTNA-01`, `XDR-01..02`, `NHI-01`) |
| JA4/SNI без MITM и Protective DNS | Правила по `JA4`/`JA4S`/`JA4T` (и `TLS 1.2 JA4X`/`SSLBL`) и `SNI` (`TCP` + `QUIC v1/v2`), связка **`firewall-dns-proxy` (Rust) → `127.0.0.1` → `Unbound`**: приём `UDP`/`TCP`/`DoT` из LAN (без `DoH/DoQ`), сырой `L1-кэш + Singleflight` ответов `Unbound`, иммутабельный **FST/Radix-снапшот** `1–5M` доменов (`ArcSwap`), **Per-VLAN/ZTNA** политики поверх кэша, `CNAME`/`rpz-ip`, детерминированный **`NXDOMAIN + RFC 8914 EDE 15/17`** (без Sinkhole IP), opt-in `ECH strip` (`AD=0`), синхронный `dns_snoop_ip`, `Decoy DNS`, `NRD`/`NOD`, `Shadow AI` и `OCSF 4003` | P1: отсутствие кросс-вланового отравления L1-кэша, отсутствие обхода через `QUIC v1/v2`/`DoH`/`DoT`/CNAME, атомарный `FST`/`ArcSwap` и детерминированный `NXDOMAIN + EDE 15/17` (`TLS-01`, `TI-03`, `TI-05`, `AISEC-01`) |
| EDL, GeoIP, TI/IoC-фиды и репутация | Непривилегированный `firewall-ti-ingestor`: `HTTPS EDL` (до `<= 3` редиректов с по-хоповой проверкой IP `Anti-SSRF`, M365 `?clientrequestid`, `cold_start_bypass_delta`), модульный **`GeoIP`** (`IPinfo Lite` + BYO `MMDB`), компилятор FST-снапшотов доменов, `STIX 2.1`/`TAXII 2.1`, `MISP`/`OpenCTI`, `ASN → CIDR`, `Fullbogons`, локальная репутация (`@crowdsec_ban` без смешивания `auto-merge` и `timeout`) и глобальный бюджет ядерных элементов `max_total_cidr_elements` | P1: защита от отравленного фида и ядерного OOM при смене `pipapo` сетов, по-хоповый SSRF-контроль редиректов и `Never-Block Allowlist` (`TI-01..05`) |
| Deception, Learning Mode, RTBH и FlowSpec | Бездемонные ядерные приманки `nftables @dark_ips_v4/v6` (`0` открытых сокетов) + `Decoy DNS`, генератор YAML-политик из `conntrack` (`Dry-Run Learning`), авто-сигнализация `BGP RTBH` и `BGP FlowSpec` через `BIRD 2` с защитой `Never-Block Allowlist` | P1: срабатывание `@dark_ips`/`Decoy DNS` без слушающего демона, безопасная сигнализация RTBH/FlowSpec (`DECEP-01`, `ROUTE-03`) |
| Multi-WAN и PBR | Декларативные `gateways`, `gateway_groups` (`failover` и `load_balance`), выделенные WAN-зоны (`on_all_down: blackhole`), `pbr_rules` (с исключением `@local_and_floating_vips`), 7-уровневая RPDB (`pref 100 vrf-mgmt`, `pref 105 vrf-telemetry`, `pref 160 local` в `P2 VRF`), симметрия `FORWARD`/`OUTPUT`, точный сброс резервных шлюзов на `recover`, IPv6 `SADR` / stateful `snat ip6 prefix to` | P1: сохранение `Hairpin NAT`, возврат UDP/SIP/WG на основной WAN и отсутствие конфликтов `ct mark` с IPS (`WAN-01..05`) |
| DNS/DHCP/NTP | Resolver/forwarder, split DNS, relay/server, DHCPv6/RA по профилю, `Secure Time Floor` + криптозащищённое время (`chrony` + `NTS` RFC 8915) | P1: отсутствие тупика при сбросе CMOS RTC, backup и HA состояния |
| Routing, `vrf-mgmt` и `vrf-telemetry` | Декларативные `static_routes` (`rtnetlink`, `RTPROT_FIREWALL`); изолированные **`vrf-mgmt` (`table 250`, `P0`)** и **`vrf-telemetry` (`table 251`, `P1`)**; компактный стек **`BIRD 2`** (`BGP-4/MP-BGP` Default/Partial View, `OSPFv2/v3` строго на транзитных P2P VLAN, `BFD` `< 300 мс`, `ECMP` L4 hash) с нативным `TCP-AO` RFC 5925, `RPKI-RTR`, `RFC 9234 OTC`, `import limit`, `GTSM` и атомарным `configure check`/`configure` через `/run/bird/bird.ctl` (`0` Python) | Static + `vrf-mgmt` P0; `vrf-telemetry` + dynamic `BIRD 2` P1, защита от route leak / hijack / OOM и асимметрии HA (`ROUTE-01..04`, `TI-04`, `WAN-04`) |
| QoS | Декларативный `Linux TC` через `rtnetlink`: `Fair-AQM` (`sch_cake` + `IFB`), `SLA-Hierarchical` (`HTB + fq_codel`), обязательный `act_ctinfo cpmark 0x00FF0000` (+ `zone <vrf_id>` в `P2 VRF`) и лестница `TC clsact`; в `P2` — egress `eBPF EDT` (`BPF_SKB_TSTAMP_DELIVERY_MONO` + `mq` + `sch_fq`) | P1 (`CAKE` / `HTB+fq_codel`); P2 (`eBPF EDT` на физических TX-очередях, `QOS-01..04`) |
| Корпоративная идентификация и NHI | `OIDC` (белый список групп) / `CTAP 2.1 Device-Bound FIDO2` / встроенный `TPM`-backed `Management Client CA` / внешний `RadSec`, per-node `OpenID SSF/CAEP`, `SO_PEERCRED` локально + `OIDC Workload Identity` / `mTLS` наружу, `OpenBao` в защищённом контуре ИБ | P0/P1: настраиваемые порты (`Dual-Bind Commit-Confirm`), раздельные `allowed_cidrs`, харденинг Debian `sshd` (`_fwcli`, `OpenSSH CA`, `sk-ed25519`), автономный `Break-Glass` (`UART` + `SSH sk-ed25519` по IP), ротация ключей (`AUTH-01..05`, `NHI-01`) |
| Эксплуатация, Live-мониторинг и SIEM/Data Lake | `P0`: локальная RAM-телеметрия (`per-core softirq`, `conntrack`, `cgroup v2`, `PSI`, `SMART` + `Flash Write KB/s`), раздельные группы `nfnetlink_log`, `Service & System Logs` (`Storage=volatile`, `Secret Redactor`), `Forward-Secure Hash-Chain` аудит (`HMAC-SHA256`, `boot_epoch` + `dropped_count`); `P1`: однонаправленный экспорт **`HTTP/1.1 keep-alive mTLS`** (`204 No Content`) через **`vrf-telemetry`** на `Companion VM` (`Vector` → SIEM / `S3/Iceberg` + `VictoriaLogs`/`VictoriaMetrics`) | P0: `Zero-Disk-Write`, локальный `Audit/Live Decisions` и `Hash-Chain`; P1: `vrf-telemetry` `Push-Only` и `Companion VM` (`OBS-01`, `OBS-05`, `UI-05`) |
| Диагностика и Troubleshooting (`firewall-diag`) | Zero-Shell подсистема на Rust (`diag-ro`, `diag-netlink`, **`0-cap` `diag-probe` на `SOCK_DGRAM IPPROTO_ICMP`**, в `P1` — `diag-pcap` с привязкой к `ifindex` в `cgroup v2` `MemoryMax=384M`, `Zero-Disk-Write`), полный `Anti-SSRF` (вкл. `::ffff:0:0/96` и собственные IP/VIP шлюза), единый RBAC + `Step-Up FIDO2`: `Simulator`, `nftrace`, `Conntrack` (с rate-limit на flush), `0-cap` `Ping`/`TCPing`, `Sanitized Support Bundle` (`Crypto-PAn`) и `Self-Check` (`P0`); **динамический срез `Headers-Only PCAPNG` (`L2–L4`)**, `PMTUD`/`MTR`/`DNS`/`TLS-PQC`, `ETHTOOL_GENL`, инспектор `BIRD 2` (`P1`) | P0: `Simulator`, `nftrace`, `Conntrack`, `0-cap Ping/TCPing`, `Self-Check`, `Support Bundle`; P1: `diag-pcap` (`0` байт L7 в `Headers-Only PCAPNG`), `MTR`/`PMTUD`/`ETHTOOL_GENL` (`DIAG-01..05`) |
| L7-видимость, `App-ID`, Crypto-Audit и `UEBA-lite` | Пассивный `Split-Path` сбор метаданных без `NFQUEUE`: в `P1` — `nftables` tap (`ct packets <= 12`, **`ct bytes <= 12288`**, **`snaplen >= MTU`**) до `nf_flowtable` + `ctnetlink` accounting, Rust-экстрактор (`SNI`, `QUIC v1+v2`, `HTTP Host`, `DNS`, `JA4+`, `SPLT` + пассивный крипто-аудит TLS), RAM `HeavyKeeper Top-K` и `HTTP/1.1 mTLS` Push через **`vrf-telemetry`** на `Companion VM` (`ClickHouse`/`DuckDB`, `App-ID`/`ETA`, `UEBA-lite` + `Suricata EVE` через `unix_stream`); в `P2` — `eBPF TC` + `BPF RingBuf` | P1: нулевое влияние на `Data Plane`, отсутствие срезки PQC-рукопожатий и изоляция релея в `vrf-telemetry` (`OBS-02..04`) |
| Централизованное управление | Инвентаризация, шаблоны, rollout по группам, drift detection | P1 для нескольких площадок, недоступность центра не останавливает фильтрацию |
| Миграция | Импорт правил/NAT/aliases, отчёт несовместимости и сравнение поведения | P1: отсутствие молча пропущенных правил |
| VRF/tenant isolation (`VRF-Lite`) | Раздельные таблицы маршрутизации (`l3mdev` + `unreachable default`), жёсткая привязка **slave-интерфейсов VRF → `nftables ct zone`** в `raw_prerouting` (overlapping IP без коллизий в `zone 0`), размещение `lookup local` строго на `pref 160` (между `l3mdev` и `pref 200..500`), запрет меж-VRF route leaking мимо `FORWARD` ACL | P2; обязательный gate до заявления multi-tenant (`ROUTE-05`); базовый `vrf-mgmt` (`pref 100`) и `vrf-telemetry` (`pref 105`) вынесены в `P0/P1` (`ROUTE-04`) |
| L2 Bridge / SVI и transparent mode | Объединение портов в L2-свитч (`VLAN-aware Bridge` + `SVI`, `bridge_vlan_filtering=1`, демон `mstpd` в sandbox для `RSTP` + `bpdu_guard`/`root_guard`, `port isolation`), **Port Security / защита от MAC Flooding** (`fdb_max_learned`, `flood off`, `mac_move_detect`), **IGMP/MLD Snooping** (`mcast_router=0`, `fast_leave=0`, `mcast_max_groups`), **DHCP/DHCPv6 Snooping**, **DAI**, **IPv6 RA Guard** (с обязательным сбросом `ip6 nexthdr ipv6-frag` и неизвестных Extension Headers против обхода RFC 6980); выделенная `table bridge firewall` без `br_netfilter`, блокировка slave-портов на `Standby` | P2; не включать до собственной матрицы тестов (`PATH-04`, `IFACE-05`, `L2-01..05`) |
| Вынесенные смежные продукты и `P2+` стыки | `Mail Security Gateway + CDR/Sandbox`, выделенный DMZ-узел `WAF & AI/MCP Gateway`, внешний `Out-of-Band AI-SOC` (`Propose-Only`), `Explicit TLS SWG`, а также операторские протоколы (`BGP EVPN Type-5`, `IS-IS`, `PIM-SM/SSM`, `GENEVE`, `MACsec`, `NAT64/DNS64`) | Вынесены за пределы ядра NGFW в [future_extensions_architecture.md](future_extensions_architecture.md); `MPLS`/`SRv6`/`Full View BGP`/`BRAS` запрещены как Out-of-Scope |
| Active-active, SmartNIC/offload | Отдельный дизайн состояния и обходов | P2+ после доказательства корректности базового тракта |

VPN-ключ сам по себе не означает наличие пользовательской MFA. Для WireGuard нужен отдельный процесс выдачи/отзыва доступа, связанный с корпоративной идентификацией. Он должен удалять фактический доступ peer, а не только сессию веб-портала.

Для базовых сетевых и криптографических движков предпочесть сопровождение зрелых реализаций, а не писать с нуля рекурсивный DNSSEC-итератор, DHCP-сервер или криптографические протоколы (поэтому рекурсию и DNSSEC-валидацию от корня выполняет изолированный бэкенд `Unbound`, маршрутизацию BGP/OSPF/BFD — компактный C-демон `BIRD 2` без Python, а собственным Rust-компонентом `firewall-dns-proxy` реализуется тонкий Protective DNS Front-End поверх `domain`/`hickory-proto` и `rustls`).

### Целевая структура тестовых наборов (дополнение к разделу 2)

Дерево `crates/` едино и полностью приведено в разделе 2 (`firewall-mail-proxy`, `firewall-waf-proxy`, `firewall-ai-broker` и демон `firewall-deception` исключены из ядра шлюза). Наборы интеграционных испытаний расширяют `tests/`:

```text
tests/
├── ha/                     # Partition, fencing, failover (IFA_F_NODAD + ndisc_notify), conntrackd mark mask, rejoin, upgrade
├── appliance/              # Boot Lockdown, Secure Time Floor, LUKS2 Crypto-Shred, TPM2_PolicyAuthorize, NHI (mTLS/OIDC/SO_PEERCRED), Hash-Chain
├── migration/              # Совместимость импортированных политик
├── ti-edl/                 # Подписанные снапшоты EDL, GeoIP MMDB, SSRF редиректы, FST ArcSwap, NXDOMAIN+EDE, RPKI
├── ztna-deception/         # ZTNA TTL/отзыв, TPM quote, Continuous Posture Gate (XDR-01), JA4/QUIC v1+v2/ECH, @dark_ips и Decoy DNS
├── l7-telemetry/           # Split-Path L7 tap (12 пакетов / 12 КБ), ct_id + Community ID v1, HeavyKeeper RAM, Push-Only HTTP/1.1 mTLS
├── diagnostics/            # firewall-diag: 0-cap зонды, L4-sliced PCAPNG, Anti-SSRF (вкл. ::ffff:0:0/96 и self-IP), watchdog (DIAG-01..05)
└── interoperability/       # VPN, IPv6, BIRD 2 (BGP TCP-AO / OSPF / BFD), NIC (GRO/LRO off + symmetric RSS)
```

Не требуется создавать каждый модуль отдельным процессом или crate немедленно. Отделение по привилегиям обязательно; количество библиотек определяется реальными границами реализации.

## 15. Полный тракт пакета и модель политики

### Поддерживаемый путь

```mermaid
flowchart TD
    NIC["WAN / LAN / VLAN NIC"] -->|Базовый профиль| PRE
    NIC -.->|Поздний профиль| XDP["XDP: ранние безопасные запреты"]
    XDP -->|CONTINUE| PRE["PREROUTING<br/>conntrack и DNAT в заданном порядке"]
    PRE --> ROUTE["Решение маршрутизации"]
    ROUTE -->|Самому устройству| INPUT["INPUT: политика локальных сервисов"]
    ROUTE -->|Транзит| ACL["filter_forward (prio 0): зоны, отзыв, состояние, ACL"]
    INPUT --> LOCAL["Сервисы устройства"]
    ACL -->|Требуется IPS (new + established)| IPS["ips_forward (prio 5): NFQUEUE<br/>firewall-l7-guard (Rust) | Suricata 8+"]
    ACL -->|Явно без IPS / подтверждён IPS_BYPASS| POST["POSTROUTING / SNAT"]
    IPS -->|NF_ACCEPT + NFQ_VERDICT_MARK| MARKCOMMIT["ips_mark_commit (prio 10)<br/>meta mark & 0xFC00 → ct mark"]
    MARKCOMMIT --> POST
    POST --> OUT["Выходной интерфейс"]
    LOCAL --> OUTPUT["OUTPUT: исходящая политика устройства"]
    OUTPUT --> POST
    DECAP["VPN: внутренний пакет после расшифровки"] --> INNER["Отдельный путь с доверенной VPN-зоной"]
    INNER --> INPUT
    INNER --> ACL
```

Это логическая схема: реальные hooks для XFRM/IPsec, WireGuard и локальных маршрутов фиксируются отдельной трассировкой. Нельзя предполагать, что расшифрованный пакет заново проходит XDP физической NIC. Пакет VPN должен получить доверенную зону и обязательную фильтрацию inner addresses. Основные input/output/forward пути описаны в [nftables Netfilter hooks](https://wiki.nftables.org/wiki-nftables/index.php/Netfilter_hooks).

1. **INPUT:** доступ к API/SSH/DNS/VPN endpoint, только необходимые источники и порты; management по умолчанию недоступен из WAN и Guest.
2. **OUTPUT:** DNS, NTP, обновления, telemetry и исходящие VPN-соединения устройства по явным назначениям/назначению сервиса.
3. **FORWARD:** весь межзонный и интернет-трафик, оба направления и оба семейства адресов. Локальные сервисы не защищаются одним FORWARD.
4. **L2 и туннели:** разрешены только заявленные encapsulations. GRE/VXLAN/PPPoE/bridge и другие пути требуют собственного профиля; неподдерживаемый режим нельзя автоматически трактовать как обычный доверенный IP.
5. **Отсутствие терминации транзитного L7-трафика на шлюзе:** внешние почтовые шлюзы (`SMTP`), веб-прокси (`WAF`) и `AI/MCP Gateway` размещаются на выделенных узлах в `DMZ` (см. [future_extensions_architecture.md](future_extensions_architecture.md)) и обслуживаются штатным трактом `DNAT + FORWARD` с `conntrack_quota`, не открывая локальных слушающих `INPUT`-сокетов на самом межсетевом экране.

Flowtable/hardware offload, `XDP_TX` и `XDP_REDIRECT` в базовом профиле P0 по умолчанию выключены. Поскольку ядерный хук `nf_flow_offload_ip_hook` / `nf_flow_offload_ipv6_hook` перехватывает пакеты на ранней стадии **`NF_NETDEV_INGRESS`** в обход `filter_forward` и всех `nftables sets`, простое добавление адреса в запретительный или карантинный сет или удаление ACL-правила не останавливает уже выгруженные в fastpath потоки. Поэтому в высокопроизводительном профиле `P1+` `nf_flowtable` разрешается **селективно** (`flow add @fastpath`) строго при одновременном соблюдении четырёх инвариантов: (1) поток не имеет флага `IPS_NO_FASTPATH` (`0x00002000`) и либо не требует IPS, либо получил подтверждённый `IPS_BYPASS` (`0x00001000`) в `ct mark` через цепочку `ips_mark_commit` строго после валидированного крипто-рукопожатия; (2) завершено окно пассивного L7 handshake-тапа (`ct packets > 12` или `ct bytes > 12288`, рассчитанное на гибридные PQC-сертификаты `X25519MLKEM768`) при `net.netfilter.nf_conntrack_acct = 1`; (3) **обязательный синхронный `ctnetlink` teardown в `firewall-privileged`:** при любом добавлении IP/CIDR в `@revoked_*`, `@posture_quarantine`, `@posture_restricted`, `@crowdsec_ban`, инкрементальном обновлении `@edl_deny_v4/v6`, **а также при удалении/сужении ACL-правила, изменении связанных `objects` или закрытии окна `schedule` с `revoke_mode: immediate`** привилегированный агент сначала атомарно обновляет `nftables set`/ruleset (переводя поколение правила в `@revoked_rule_gens` по 128-битному **`ct label`**), а затем немедленно вызывает **`IPCTNL_MSG_CT_DELETE`** по затронутым записям (для одиночных IP — прямым фильтром оригинального и ответного кортежей; для пачек CIDR из EDL и отозванных `rule_uid`/`rule_gen` — однопроходной сверкой дампа `ctnetlink` по LPM/Radix-дереву дельты либо по **`CTA_LABELS`** и батчевым удалением): в Linux 6.12 это выставляет `IPS_DYING_BIT`, на первом же следующем пакете срабатывает `nf_ct_is_dying(flow->ct) → flow_offload_teardown()` (`NF_FLOW_TEARDOWN`) на `NF_NETDEV_INGRESS` и соединение мгновенно обрывается; (4) доказана эквивалентность с обычным трактом на стенде. [Документация Linux flowtable](https://docs.kernel.org/networking/nf_flowtable.html).

### Контракт компилятора

Единый pipeline: входная схема → нормализованная policy IR → независимый эталонный интерпретатор и backend-компиляторы. У IR есть версия; backend отклоняет неподдерживаемые условия.

| Поле/свойство | Требование |
|---|---|
| Идентичность | ID правила, версия политики, автор, основание, время действия |
| Идентичность и обучение | Привязка ZTNA-ролей/групп к динамическим sets с ядерным TTL; режим `Policy Learning` (`Dry-Run`) для автоматической генерации минимальных YAML-правил по фактическим потокам `conntrack`/IPFIX |
| Область | `ingress_zone`/`egress_zone` (`default_intra_zone: deny`), опциональное сужение `ingress_interface`/`egress_interface` в пределах зоны, `input`/`output`/`forward`, `IPv4`/`IPv6`, original/reply direction |
| Адреса | Явные `pre/post NAT` tuples (`nat_mode: routed` с `ct status != dnat` либо `nat_mode: dnat` + `dnat_ref` с двойной проверкой `ct status dnat` + `ct original` + post-NAT); динамические селекторы `interface_ip` (`DHCP`/`PPPoE`) и `destination_ipv6_suffix` (`DHCPv6-PD`); правила не угадывают, какой адрес имел в виду администратор |
| Объекты и группы | Типизированная модель (`addresses`, `services`, `domains`, `urls`, `identities`, `schedules`), `builtin:*`, DAG-группы (`max_depth <= 4`) и `tags` вместо плоских алиасов; строгий контроль уровня OSI (запрет `urls` в L3/L4, привязка протокола к портам в `services`, запрет wildcard в `dns_snoop_ip ALLOW`), dual-stack разделение `v4/v6`, стабильные внутренние ID ядерных сетов (`@addr_<id8>_v4/v6`), защита от удаления (`in_use`) и `Impact Preview` |
| Действие | deny/drop/reject либо allow с обязательным профилем инспекции |
| Состояние | Допустимое создание потока, продолжение, related-трафик, режим отзыва |
| Приоритеты | Порядок явен; системные запреты и пользовательские ACL показываются в общем effective ruleset |
| Динамические объекты | `EDL` (Allow/Deny/`!EDL`), `TI/IoC` (`STIX/TAXII`, `MISP`), `ASN`/`Fullbogons`, `RPZ`/`NRD`: snapshot, `Stale TTL`, `max_entries`, `max_delta_percent`, `Audit Mode`, глобальный `Never-Block Allowlist` и раздельный `fail-mode` при недоступности |
| Ограничения | Максимум правил, глубина вложенности, число раскрытых CIDR/портов, время компиляции |
| Публикация | compare-and-swap по версии, сериализация изменений, idempotency key, журнал переходов |

Ниже пример сложного first-match случая для обязательного regression test:

```text
1. allow source 10.0.0.0/8   destination 192.0.2.10 TCP/443
2. deny  source 10.1.0.0/16  destination any

10.1.2.3 -> 192.0.2.10 TCP/443: ALLOW по правилу 1.
10.1.2.3 -> 192.0.2.10 TCP/22:  DENY по правилу 2.
```

Если просто сохранить оба префикса в LPM, более длинный префикс не сохранит эту семантику. [LPM Trie: longest-prefix lookup](https://www.kernel.org/doc/html/v6.2/bpf/map_lpm_trie.html).

Политика просмотра должна объяснять: исходные и преобразованные адреса, зону, совпавшее правило, состояние, маршрут, IPS verdict и активное поколение. Симуляция показывает гипотезу по входному контексту; `runtime trace` показывает фактическое решение. Для безопасного Live Packet Tracer в `nftables` разрешается включать `meta nftrace set 1` строго для узкого фильтра (например, 5-tuple) с жёстким лимитом числа пакетов и принудительным автоотключением по таймеру (10 с, watchdog внутри `firewall-privileged`). Симуляция и трассировка не выдаются друг за друга (полная архитектура, модель угроз и RBAC-квоты диагностики зафиксированы в разделе 18, подсистема `firewall-diag`).

### Особые требования безопасности

- VLAN ID получать из проверенного источника: тег в пакете, поддерживаемая metadata NIC либо принудительно отключённое stripping (`rx-vlan-hw-parse off` через `ETHTOOL_GENL` до `bpf_xdp_attach`, если драйвер не прошёл стартовую самопроверку `bpf_xdp_metadata_rx_vlan_tag`). Отсутствие тега не означает доверенную native VLAN. [Linux XDP RX Metadata](https://docs.kernel.org/networking/xdp-rx-metadata.html).
- Задать пределы VLAN depth, IPv6 extension chain, reassembly memory/time. Не запрещать все ICMPv6: проверить ND, RA по доверенным интерфейсам и Packet Too Big.
- Проверять endian, alignment, переполнение offset + length, общие ABI-структуры карт и совместимость их версий.
- Per-CPU счётчик удобен для метрик; per-CPU rate limit без координации не является общим лимитом. Проверить CPU/RSS migration и смену числа очередей.
- Ограничить ресурсы по зоне/источнику/профилю с общим верхним пределом; новый spoofed IP не должен бесконечно выделять память.
- Массовые журналы сэмплировать отдельно от счётчиков; management, HA и разрешённый трафик получают ограниченные резервируемые ресурсы.
- Conntrack helpers/ALG включать только явно для нужного протокола; проверить related expectations и их квоты.
- Anti-spoofing согласовать с Multi-WAN, асимметрией и VPN; не включать строгий reverse-path режим вслепую.
- Динамический DNS alias не доказывает идентичность приложения. Проверить TTL, rebinding, DNS failures и переиспользование адресов.

### Модель управления сетевыми интерфейсами, VLAN, QinQ и агрегацией портов (LAG)

Все сетевые интерфейсы описываются декларативно в единой версионируемой конфигурации и применяются `firewall-privileged` исключительно через типизированный **`rtnetlink`** (Zero-Shell, без вызовов `ip`, `brctl`, `ifupdown` или скриптов оболочки). Конфигурация формирует ациклический граф зависимостей (**Interface DAG**):

```mermaid
flowchart LR
    NIC["Физические NIC (PCI/MAC)"] --> BOND["LAG / Bonding (802.3ad LACP / active-backup)"]
    NIC --> VLAN["Суб-интерфейсы 802.1Q VLAN"]
    BOND --> VLAN
    VLAN --> QINQ["Суб-VLAN QinQ (802.1ad S-TAG + C-TAG)"]
    NIC --> L3["L3 / Overlay (PPPoE, VTI, WG, GRE/VXLAN, Bridge+SVI P2, VRF P2)"]
    BOND --> L3
    VLAN --> L3
    QINQ --> L3
    LOOP["Loopback / Dummy"] --> ADDR["IPv4/IPv6 + Secondary IP + Зона доверия"]
    L3 --> ADDR
    VLAN --> ADDR
    QINQ --> ADDR
    ADDR --> CONSUMERS["nftables ACL/NAT, BIRD 2, Kea DHCP, firewall-dns-proxy, HA Sync Group"]
```

#### Поддерживаемые типы интерфейсов и правила создания

| Тип интерфейса | Профиль | Поддерживаемые параметры и ограничения безопасности |
|---|---|---|
| **Физический порт (`physical`)** | `P0` | Стабильная привязка по PCI-адресу / MAC (`systemd.link`) против смещения имён после обновления ядра; скорость, дуплекс, auto-neg, FEC/SFP, `MTU` (включая Jumbo frames `9000`), `MAC override`, симметричный ключ `Toeplitz RSS` (`ETHTOOL_GENL`), явный контроль offload (`rx/tx-vlan-offload`, отключение `GRO`/`LRO` на портах с inline IPS). |
| **Объединение портов (`bond` / LAG)** | `P0` | Режимы **`802.3ad` (LACP)**, **`active-backup`** и **`balance-xor`**; параметры `xmit_hash_policy` (`layer2`, `layer2+3`, `layer3+4`), `lacp_rate` (`fast`/`slow`), `miimon`, `updelay`/`downdelay` и порог **`min_links`**. На физические slave-порты внутри `bond` **технически запрещено** назначать IP-адреса, зоны безопасности и отдельные VLAN; кадры `LACPDU` (`0x8809`) разрешаются на slave-портах с ingress rate-limit. |
| **VLAN / суб-интерфейс (`vlan`, `802.1Q`)** | `P0` | Создание суб-интерфейсов поверх физического NIC (`eth0.100`) или поверх агрегата (`bond0.100`), допустимый VID `1..4094`. На trunk-порту родительский интерфейс по умолчанию не получает IP, переводится в **`IFLA_INET6_ADDR_GEN_MODE = IN6_ADDR_GEN_MODE_NONE`** (запрет автогенерации `fe80::` link-local IPv6 на голом транке) и не входит в доверенную зону — нетегированные кадры отбрасываются (`fail-closed`), если не задан явный профиль `native_vlan`. |
| **Суб-VLAN / двойной тег (`qinq`, `802.1ad`)** | `P1` | Создание вложенного стека `S-VLAN` (`protocol: 802.1ad` `0x88a8` либо `802.1q` `0x8100`, также с `IN6_ADDR_GEN_MODE_NONE`) → дочерний `C-VLAN` (`bond0.100.200`) поверх NIC или `LAG`. Максимальная глубина тегирования жёстко ограничена (`max_vlan_depth = 2`); при несовместимости TPID `0x88a8` с аппаратным `rx-vlan-stag-hw-parse` драйвера NIC Reconciler принудительно отключает конфликтующий VLAN offload. |
| **`Loopback` / `Dummy`, `Floating VIP`, `Routed NAT Pool` и `Proxy Neighbor`** | `P0` (`Loopback`/`Floating VIP`/`Routed Pool`), `P1` (`Selective Proxy ARP/NDP`) | Виртуальные `loopback`/`dummy`-интерфейсы для стабильного `Router-ID` (`BGP`/`OSPF`), iBGP peering, management endpoint и **L3 Anycast/BGP VIP** (`/32`, `/128` в ЦОД). На L3-интерфейсах вводится строгое разделение **`node_addresses`** (адреса конкретного узла), **`floating_vips`** (кластерные плавающие VIP в `HA Sync Group`, управляемые напрямую `firewall-ha` через `rtnetlink` с `IFA_F_NODAD` + `ndisc_notify = 1`, без `Keepalived`/VRRP, и с явным `input_policy: drop \| allow_local_services`), **`routed_nat_pools`** (маршрутизируемые провайдером блоки `/29`–`/24` для `DNAT`/`SNAT`/`1:1 NAT` **без добавления в `local`/`INPUT`** и с авто-`blackhole` для неиспользуемых IP) и адресный **`Selective Proxy ARP/NDP`** строго через `rtnetlink` (`NTF_PROXY`). |
| **`PPPoE` и туннельные интерфейсы** | `P0` (`PPPoE`/`WG`), `P1` (`VTI`/`GRE`/`VXLAN`) | Терминация `PPPoE` поверх физического NIC, `VLAN` или `LAG` с поддержкой RFC 4638 (`MTU 1500` при родительском `MTU >= 1508` либо `1492` + динамический `rt mtu` TCP MSS clamping в `nftables`). Туннели `WireGuard`, `XFRM/VTI`, а также `GRE`/`VXLAN` (по отдельному профилю) обязаны привязываться к явной зоне доверия с фильтрацией декапсулированных inner-пакетов. |
| **Порты зеркалирования (`mirror_port`, `mirror_vlan`, `erspan`)** | `P1` | Односторонний (`TX-only`, `No-RX`) вывод полнокадровой копии трафика через `Linux TC` (`clsact` + `act_mirred`): локальный физический `SPAN` (`mirror_port`), удалённый L2 `RSPAN` (`mirror_vlan` поверх trunk/`LAG` на другой L2-коммутатор) и удалённый L3 `ERSPAN` (`Type II/III` поверх GRE/WireGuard через незеркалируемый выходной интерфейс). На `mirror_port` и `mirror_vlan` запрещены IP-адреса, зоны, `bond`/`bridge`, ARP/NDP/LLDP (`IN6_ADDR_GEN_MODE_NONE`), а на `ingress` ставится жёсткий `drop all`. |
| **L2-коммутация (`bridge` + `SVI`) и `VRF`** | `P2` | Чёткое разграничение между агрегацией каналов (`LAG/LACP`, `P0` — единый логический линк к коммутатору) и объединением портов устройства в L2-свитч (`VLAN-aware Bridge` с `bridge_vlan_filtering=1`, `SVI`, ядерный `bpdu_guard` + изолированный `mstpd` для `RSTP`/`root_guard`/`loop_guard`, `port isolation`) или прозрачный L2-мост (`Transparent Bridge`). Внутримостовой L2-трафик контролируется отдельной `table bridge firewall` **без `br_netfilter`** (с обязательным отбросом IPv6-фрагментов), а на `Standby`-узле HA slave-порты моста удерживаются заблокированными. Привязка интерфейсов/суб-интерфейсов к `VRF` и `conntrack zones` выделена в multi-tenant профиль `P2`. |

Пример декларативного описания стека интерфейсов (`physical` → `bond` → `vlan` → `qinq`, `loopback` и `floating_vips`):

```yaml
interfaces:
  - name: enp1s0f0
    kind: physical
    match: { pci: "0000:01:00.0" }
    mtu: 9000
  - name: enp1s0f1
    kind: physical
    match: { pci: "0000:01:00.1" }
    mtu: 9000
  - name: bond0
    kind: bond
    mode: 802.3ad # 802.3ad | active-backup | balance-xor
    slaves: [enp1s0f0, enp1s0f1]
    xmit_hash_policy: layer3+4
    lacp_rate: fast
    miimon_ms: 100
    min_links: 1
    mtu: 9000
    untagged_policy: drop                     # + IFLA_INET6_ADDR_GEN_MODE = NONE (без fe80:: на транке)
  - name: bond0.100
    kind: vlan
    parent: bond0
    protocol: 802.1q
    vlan_id: 100
    mtu: 1500
    zone: corp-lan
    node_addresses:                           # постоянные адреса узлов HA (mgmt/sync/outbound узла)
      node_a: ["10.100.0.2/24", "fd00:100::2/64"]
      node_b: ["10.100.0.3/24", "fd00:100::3/64"]
    floating_vips:                            # плавающие VIP (держатся только Active в HA Sync Group)
      - address: "10.100.0.1/24"
        ha_sync_group: main-cluster
        input_policy: allow_local_services    # шлюз VLAN (DNS/DHCP/NTP по INPUT ACL)
      - address: "fd00:100::1/64"
        ha_sync_group: main-cluster
        input_policy: allow_local_services
  - name: wan0
    kind: physical
    match: { pci: "0000:02:00.0" }
    mtu: 1500
    zone: wan-inet
    node_addresses:
      node_a: ["198.51.100.2/29"]
      node_b: ["198.51.100.3/29"]
    floating_vips:
      - address: "198.51.100.4/29"            # основной плавающий WAN IP (on-link, IFA_F_NODAD + GARP/NA)
        ha_sync_group: main-cluster
        input_policy: allow_local_services    # напр. WireGuard/IPsec по INPUT ACL
      - address: "198.51.100.5/32"            # доп. on-link IP только для DNAT/1:1 NAT
        ha_sync_group: main-cluster
        input_policy: drop                    # запрет терминации INPUT-сервисов шлюза на этом VIP
    routed_nat_pools:                         # маршрутизируемый провайдером блок -> НЕ попадает в local/INPUT
      - id: pool-wan0-dmz
        cidr: "203.0.113.0/29"
        unused_ips_action: blackhole          # авто-blackhole неиспользуемых IP против TTL routing loop
    proxy_neighbors:                          # опционально (P1): адресный Proxy ARP/NDP только для on-link routed хостов
      - ip: "198.51.100.6"                    # rtnetlink RTM_NEWNEIGH + NTF_PROXY (при proxy_arp = 0)
        require_unicast_route: true
  - name: bond0.500
    kind: vlan
    parent: bond0
    protocol: 802.1ad # внешний S-VLAN (TPID 0x88a8, IFLA_INET6_ADDR_GEN_MODE = NONE)
    vlan_id: 500
    mtu: 1504
  - name: bond0.500.20
    kind: vlan
    parent: bond0.500
    protocol: 802.1q # внутренний C-VLAN (суб-VLAN)
    vlan_id: 20
    mtu: 1500
    zone: tenant-dmz
    addresses: ["10.20.0.1/24"]               # в одиночном (standalone) профиле без HA
  - name: lo1
    kind: loopback
    zone: mgmt-routing
    addresses: ["10.255.0.1/32", "fd00:255::1/128"]
    bgp_vip_advertise:                        # опционально: L3 Anycast/Active-Passive VIP через BIRD 2
      enabled: true
      prefixes: ["203.0.113.250/32"]
```

#### Типизированное владение адресами вместо плоских «Virtual IPs» (`Floating VIP`, `Routed NAT Pool`, `Proxy Neighbor`)

В отличие от устаревшей схемы «Virtual IPs» (где в один список свалены `IP Alias`, `CARP`, `Proxy ARP` и `Other`, а в ряде NGFW термином VIP называют `DNAT`), архитектура жёстко разделяет четыре сетевые роли:

| Сущность | Когда использовать | Ядерный механизм и гарантии безопасности |
|---|---|---|
| **`floating_vips` (`P0`)** | Плавающий шлюз VLAN, основной WAN IP, on-link доп. IP для NAT/VPN в кластере HA | Назначаются `firewall-ha` напрямую через `rtnetlink` атомарно только на `Active`-узле в рамках `HA Sync Group` с флагом **`IFA_F_NODAD`** (исключая `1–2 с` задержку IPv6 DAD при failover), `ndisc_notify = 1` и явной рассылкой GARP / Unsolicited NA (без `Keepalived`/VRRP). Флаг `input_policy: drop` запрещает терминацию любых `INPUT`-сервисов самого фаервола на выделенном NAT-адресе (`@vip_input_drop_*`). В HA-профиле валидатор **запрещает** привязывать `DNAT`, `1:1 NAT`, `SNAT` и `WireGuard`/`IPsec` endpoints к `node_addresses`. Поскольку ядерный сокет WireGuard при инициации исходящего handshake выбирает первичный адрес интерфейса, компилятор `nat_postrouting` привязывает явный `SNAT` внешнего UDP-порта локального сокета WireGuard к назначенному `floating_vip` (а в Multi-WAN поднимается отдельный `wg`-интерфейс с индивидуальным `IFLA_WG_FWMARK` на каждый WAN). |
| **`routed_nat_pools` (`P0`)** | Дополнительная подсеть (`/29`–`/24`), **маршрутизируемая** провайдером на ваш WAN IP | Адреса **не назначаются** на интерфейс и **не попадают** в таблицу `local` ядра → нулевая поверхность атаки на `INPUT` фаервола. Используются напрямую в `nat.dnat`, `nat.snat` (`static_pool`) и `nat.one_to_one` (`1:1 NAT`). Для всех неиспользуемых IP пула Reconciler автоматически устанавливает `blackhole`-маршрут (`RTPROT_FIREWALL`), исключая TTL routing loop между шлюзом и роутером провайдера. |
| **`proxy_neighbors` (`P1`)** | Редкий on-link сценарий: адрес из WAN-подсети маршрутизируется в DMZ без NAT и требует ответа на ARP/NDP | Управляется исключительно адресно через `rtnetlink` (`RTM_NEWNEIGH` + `NTF_PROXY` — таблица `pneigh`). Для IPv4 глобальный и интерфейсный `proxy_arp` **всегда остаётся `0`** (`arp_process` обслуживает статические `pneigh`-записи независимо от `proxy_arp` при наличии `RTN_UNICAST`-маршрута в другой интерфейс). Для IPv6 Reconciler включает `proxy_ndp = 1` точечно на целевом интерфейсе только при наличии явных записей `NTF_PROXY` (в IPv6 `proxy_ndp = 1` отвечает строго по таблице `pneigh`). В HA записи `NTF_PROXY` активны только на `Active`-узле. |
| **`Loopback VIP + BGP/OSPF` (`P1`)** | ЦОД / L3-фабрика с ToR-коммутаторами (современная альтернатива L2 VIP) | Адрес `/32` (`/128`) живёт на `loopback` и анонсируется через **`BIRD 2`** (`BGP`/`OSPF`) с приоритетом `local-pref` / `Graceful Shutdown (65535:0)` + `AS-PATH prepend` для Active/Passive (или `ECMP` в рамках одного Active). Устраняет зависимость от L2 GARP, `Port Security` и `DAI`. |

#### Инварианты безопасности и отказоустойчивости интерфейсов

- **Строгая проверка DAG и ссылочной целостности:** валидатор до публикации отклоняет циклы, пересекающиеся `VID` на одном родителе, попытку назначить L3-адрес на slave-порт `bond`/`bridge`, а также удаление родительского интерфейса (`NIC`, `bond`, `S-VLAN`) при наличии зависимых суб-интерфейсов, зон, правил ACL/NAT, маршрутов, пулов DHCP или групп HA. На всех нетерминированных родительских trunk-интерфейсах и `S-VLAN` принудительно выставляется `IFLA_INET6_ADDR_GEN_MODE = IN6_ADDR_GEN_MODE_NONE`.
- **Каскадный контроль MTU и overhead инкапсуляции:** для стандартного одиночного тега `802.1Q` (`eth0.100`, где сетевой драйвер обрабатывает 4-байтный VLAN-заголовок аппаратно сверх L3 MTU `1500`) валидатор проверяет `MTU(parent) >= MTU(child)`; для внешнего `802.1ad QinQ` `S-VLAN` требуется `MTU(S-VLAN) >= MTU(C-VLAN) + 4` (`1504` на `S-VLAN`, `>= 1508` на физическом родителе без stag-offload), а для `PPPoE` по RFC 4638 — `MTU(parent) >= 1508` при `MTU(pppoe) = 1500` (иначе `MTU(pppoe) = 1492` с обязательным динамическим `rt mtu` TCP MSS clamping для IPv4 и IPv6).
- **Fail-closed синхронизация `rtnetlink` ↔ `nftables` (`Barrier-First Saga`) при смене `ifindex` и переподключении `PPPoE`/`DHCP`:** при пересоздании виртуального интерфейса (`pppoe*` при реконнекте сессии, `vlan`, `wg`) ядро выдаёт новый `ifindex`. Применение любых изменений идёт по порядку `Barrier-First Saga` (`ADMIN DOWN` для новых портов → `TC`/`sysctl` → атомарный `nftables` batch → `RPDB`/маршруты/`BIRD 2` → перевод в `UP`; при сбое шага до `UP` — немедленный компенсирующий возврат `nftables` под защитным `drop`-барьером и откат `rtnetlink`). Чтобы исключить «зависание» правил по старому `ifindex` и утечку пакетов без `SNAT`:
  1. новые и пересоздаваемые интерфейсы поднимаются в состоянии `ADMIN DOWN` до привязки к зоне в `nftables`;
  2. для статических `physical`/`bond`/`vlan` используется атомарная пересборка с актуальным `ifindex`, а для динамически пересоздаваемых `pppoe*` компилятор **принудительно генерирует `iifname`/`oifname`** под монопольным контролем имён в Reconciler;
  3. для любых динамических WAN (`PPPoE`/`DHCP` с `mode: interface_ip`) компилятор добавляет в `filter_forward` блокировку исходящих `ct state new` при пустом сете `@iface_addr_<wan>` (`ip saddr != @iface_addr_<wan>` / guard-флаг готовности адреса), физически исключая выход пакетов с ненатранслированным `RFC1918`-источником и «отравление» `conntrack` не-NAT записью в момент переподключения канала;
  4. при сбое или истечении таймера `commit-confirm` откат синхронно восстанавливает и `nftables` ruleset, и топологию `rtnetlink`, сохраняя активный `Revocation Overlay`.
- **Ограничения будущего профиля ускорения `XDP`:** native/driver XDP на `bonding`, `QinQ` и составных виртуальных стеках зависит от драйвера конкретной NIC. Перед прикреплением `XDP` на trunk/`VLAN`-порт `firewall-privileged` отключает аппаратный `rx-vlan-hw-parse` через `ETHTOOL_GENL` (если драйвер не подтвердил `bpf_xdp_metadata_rx_vlan_tag` при старте). Для `LAG` в профиле ускорения XDP прикрепляется к физическим slave-портам с проверкой статуса LACP и VLAN-metadata; при неподдерживаемой комбинации драйвера и стека интерфейсов компилятор явно запрещает включение native XDP на этом порту и сохраняет полную фильтрацию в базовом тракте `nftables`.

#### Зеркалирование трафика (`Port Mirroring`: `SPAN`, `RSPAN`, `ERSPAN`, профиль `P1`)

Для подключения внешних out-of-band NDR/IDS-сенсоров (`Zeek` с парсерами `Spicy`, `Arkime`, `Security Onion`, пассивной `Suricata 8+`), диагностики сети/VoIP в обход `Zero-Disk-Write` на самом устройстве и выполнения требований комплаенса предусматривается ядерная подсистема зеркалирования, управляемая `firewall-privileged` через `rtnetlink` (`Linux TC clsact` + `act_mirred`, без копирования пакетов в userspace). События внешних сенсоров коррелируются `1-в-1` с потоками `firewall-telemetry` и транзакциями `Suricata EVE` шлюза в SIEM/Data Lake через общий стандартный хэш потока **`Community ID v1`** (вычисляемый от `pre-NAT` 5-tuple):

| Режим | Назначение и точка вывода | Механизм ядра Linux 6.12 | Типовой сценарий |
|---|---|---|---|
| **`SPAN` (`mirror_port`)** | Выделенный физический порт самого фаервола (`enp4s0`) | `TC clsact` (`ingress`/`egress`, опц. `tc flower`) → `act_mirred egress mirror` → `mirror_port` | Прямое подключение NDR-сенсора или анализатора Wireshark кабелем к фаерволу |
| **`RSPAN` (`mirror_vlan`)** | Выделенный виртуальный VLAN (`bond0.999`) поверх trunk/`LAG` → **любой порт другого L2-коммутатора** | `TC clsact` → прямая отправка в `mirror_vlan` (или `action vlan push id <vid>` на нетегированном источнике при `preserve_inner_vlan: false`) → `act_mirred` | Вывод зеркала на порт анализатора на удалённом L2-коммутаторе в том же L2-домене без отдельного кабеля |
| **`ERSPAN` (`erspan`)** | Удалённый IP-приёмник через выделенный L3-канал (`ERSPAN Type II/III` поверх GRE, опц. внутри `WireGuard`) | `TC clsact` → `act_mirred` → нативный интерфейс `erspan`/`ip6erspan` через **незеркалируемый** выходной интерфейс (`vrf-telemetry` / выделенный порт) | Сенсор/VM находится в другой L3-подсети/ЦОД, либо L2-коммутаторы не поддерживают `remote-span` |

**Обязательные инварианты безопасности и эксплуатации `Port Mirroring`:**

1. **Строгий односторонний режим (`TX-only` / `No-RX`):** на `mirror_port` и `mirror_vlan` технически запрещено назначать IP-адреса (`IN6_ADDR_GEN_MODE_NONE`), зоны доверия, участие в `bond`/`bridge`, приём ARP/NDP/LLDP/RA; на их `ingress`-хуке устанавливается безусловный **`drop all`**, исключающий инъекцию пакетов со стороны порта анализатора или удалённого L2-свитча в ядро фаервола.
2. **Защита от L2- и L3/ERSPAN-петель самозеркалирования:** валидатор `Interface DAG` запрещает указывать `mirror_port`/`mirror_vlan` или выходной интерфейс `erspan` (включая underlay-интерфейс внешнего туннеля `WireGuard`/`GRE`!) в качестве источника зеркалирования. Если `erspan` отправляется в SOC через `wg-soc`, то underlay-маршрут `wg-soc` обязан выходить через отдельный незеркалируемый интерфейс (например, `vrf-telemetry` / `mgmt`), а компилятор `TC` дополнительно ставит на `pref 100..149` безусловный **`skip` для `vlan_id == <rspan_vid>`, `ip proto gre` и внешнего `UDP`-порта `wg-soc`**, исключая экспоненциальную петлю амплификации. При зеркалировании уже тегированного суб-интерфейса (`bond0.300`) в `mirror_vlan` валидатор требует `MTU >= 1508` (QinQ-инкапсуляция) либо `preserve_inner_vlan: false`.
3. **Честная семантика `TC act_mirred`, контроль `MTU` и защита от Self-DoS:** штатный ядерный `act_mirred` в Linux 6.12 клонирует `sk_buff` целиком (без усечения `snaplen`); для защиты CPU и рабочих транков (например, при зеркалировании `10G → 1G` или `RSPAN` поверх `LAG`) применяются ядерный policer **`rate_limit_mbps`** (`act_police`) и статистическое сэмплирование **`sampling_ratio`** (`act_sample` / `psample`; усечение до заголовков доступно в локальном `firewall-diag PCAPNG` либо через `tc-bpf` в `P2`). Валидатор проверяет запас `MTU` (`+4/+8` байт для `RSPAN`, `+50..110` байт GRE/ERSPAN/WireGuard overhead для `ERSPAN`).
4. **Совместимость с `nf_flowtable`, `QoS (TC clsact)` и аппаратным offload:** `TC clsact` перехватывает потоки, идущие через программный `nf_flowtable` (в отличие от `nft dup`). Компилятор жёстко фиксирует единую лестницу приоритетов (`pref 100..149` — RSPAN/ERSPAN loop-skip → `pref 150..199` — опц. L2 Storm Control `tc flower` + `act_police` → `pref 200..249` — Port Mirroring до QoS-дропов и `IFB`-редиректа → `pref 250..299` — опц. `P2` read-only `eBPF L7/RTT Telemetry` → `pref 300..399` — QoS `act_ctinfo`/`IFB`/`EDT`), а виртуальные интерфейсы `ifb*` запрещено указывать как источник зеркалирования. Если на зеркалируемом NIC включён аппаратный flow offload, валидатор отклоняет конфликт.
5. **HA, RBAC и `auto-expire TTL`:** создание и изменение сессий требует роли `security_admin` со `Step-Up FIDO2` и неизменяемой записью в аудит-лог; для временной диагностики поддерживается **`ttl`** (автоматическое отключение сессии по таймеру). В кластере HA сессии `RSPAN`/`ERSPAN` активны строго на текущем `Active`-узле.

Пример декларативного описания `SPAN`, `RSPAN` (`mirror_vlan` на другой L2-коммутатор) и `ERSPAN`:

```yaml
mirroring:
  destinations:
    - id: dst-local-ndr
      kind: mirror_port
      interface: enp4s0                       # выделенный физический порт (TX-only, No-RX)
    - id: dst-rspan-switch2
      kind: mirror_vlan
      parent: bond0                           # trunk/LAG к коммутаторам (MTU >= 1508 при QinQ)
      vlan_id: 999                            # RSPAN VLAN на L2-свитчах (без MAC-learning)
      preserve_inner_vlan: false              # отправка кадра в VID 999 + TC skip на vid 999
    - id: dst-erspan-soc
      kind: erspan
      version: 2                              # ERSPAN Type II | Type III
      remote_ip: "10.251.0.50"                # достижим через wg-soc в незеркалируемом vrf-telemetry!
      egress_interface: wg-soc                # underlay wg-soc НЕ входит в sources + TC skip outer UDP/GRE
      session_id: 42

  sessions:
    - id: mirror-voice-diag
      sources:
        - { interface: bond0.300, direction: both } # Voice WAN
        - { interface: bond0.50,  direction: both } # локальный Voice VLAN
      destination: dst-rspan-switch2          # вывод на порт анализатора на другом L2-свитче
      rate_limit_mbps: 200
      sampling_ratio: 1                       # 1 = 100% кадров (полный кадр для анализа RTP/SIP)
      ttl: "4h"                               # автоотключение диагностического зеркала

    - id: mirror-wan-ndr
      sources:
        - { interface: wan0, direction: both }
      destination: dst-erspan-soc
      rate_limit_mbps: 500
      sampling_ratio: 1                       # полнокадровый клон act_mirred под policer 500 Мбит/с
      ttl: null                               # постоянная сессия SOC (требует security_admin + Step-Up FIDO2)
```

#### Архитектурный контракт `L2 Bridge / SVI` и `Transparent Mode` (профиль `P2`)

Объединение физических портов фаервола в программный L2-мост выделено в отдельный профиль `P2` со строгими ограничениями безопасности и эксплуатации:

- **Два раздельных сценария и граница производительности:**
  1. **`VLAN-aware Bridge + SVI`** (`bridge_vlan_filtering = 1`, IP-адреса и зоны назначаются только на `SVI`-интерфейсы `br0.<vid>`) — программный L2-свитч для филиалов и компактных DMZ без внешнего управляемого коммутатора;
  2. **`Transparent Bridge` (`Bump-in-the-Wire`)** — установка фаервола в разрыв L2-канала без смены IP-адресации.
  Внутрисегментная L2-коммутация на программном мосту обрабатывается CPU фаервола (а не ASIC коммутатора), поэтому для магистральных и высоконагруженных офисных подключений базовым решением остаётся `LAG/LACP` (`P0`) к внешнему коммутатору.
- **Разделение трактов Netfilter, запрет `br_netfilter` и блокировка фрагментов IPv6 на L2:** маршрутизируемый межвлановый трафик через `SVI` (`br0.100 → wan0`) проходит штатный тракт `table inet firewall`, а L2-трафик между slave-портами внутри одного моста контролируется **отдельной монопольной таблицей `table bridge firewall`** и ядерной изоляцией портов (`port_isolation: true` → `bridge link set dev <port> isolated on`). Ядерный модуль **`br_netfilter` (`bridge-nf-call-iptables`/`ip6tables`) строго запрещён**, чтобы исключить скрытое смешивание L2-кадров с L3 `conntrack`/`NAT` и обход межзонной политики. Поскольку без `br_netfilter` на уровне `table bridge` не работает L3-сборка фрагментов `nf_defrag_ipv6`, компилятор `table bridge firewall` **первым правилом отбрасывает любые IPv6-фрагменты и неизвестные цепочки Extension Headers (`ip6 nexthdr ipv6-frag drop`, проверка с учётом `vlan id`)**, полностью закрывая обход `RA Guard` и `DHCPv6 Guard` фрагментированными пакетами по **RFC 6980 / RFC 7113**.
- **Защита от L2-петель, FDB/Multicast-атак и поведение в HA:** в ядре Linux мост нативно реализует только `802.1D STP` и `bpdu_guard`, поэтому для поддержки **`RSTP` (`802.1w`)**, **`root_guard`** и **`loop_guard`** в профиль `P2 Bridge` включается изолированный userspace-демон **`mstpd`** под жёстким `systemd`/`seccomp` sandbox. Обязательны `bridge_vlan_filtering = 1`, лимиты таблицы FDB (**`fdb_max_learned`**, Port Security и `flood off` против MAC Flooding), **`multicast_snooping = 1`** (IGMPv3/MLDv2 snooping с защитой от Rogue Querier, MDB overflow и IGMPv2 Leave DoS), **DHCP/DHCPv6 Snooping**, **DAI**, **IPv6 RA Guard** и запрет L3-адресации на slave-портах. В кластере active/passive HA `Standby`-узел удерживает slave-порты моста в состоянии `ADMIN DOWN` до подтверждённого fencing/failover, исключая образование L2-петли между внешними коммутаторами.

#### Защита канального уровня (`L2` / First-Hop Security): ARP/NDP, MAC/FDB, IGMP/MLD Snooping, DHCP/RA и STP

Базовый профиль (`P0`/`P1`) работает как L3-маршрутизирующий шлюз, но его собственные L3-интерфейсы напрямую подвержены атакам на канальном уровне (ARP/NDP poisoning, ARP storm, DHCP starvation, RFC 6583 IPv6 Neighbor Cache Exhaustion, L2 control-plane flood и мультикаст-флуд), а в профиле **`P2 Bridge/SVI`** на устройство дополнительно ложатся угрозы программного L2-коммутатора (MAC Flooding, Rogue DHCP, Rogue RA/`mitm6`, Rogue IGMP Querier, STP Root Hijack). Все меры применяются декларативно через `rtnetlink`, `nftables` (`table arp`, `table netdev`, `table bridge`) и `TC clsact` (Zero-Shell):

| Вектор атаки | Профиль | Механизм защиты в Linux 6.12 / Rust Control Plane |
|---|---|---|
| **ARP Spoofing / Poisoning, Unsolicited GARP и ARP Storm** | `P0`/`P1` (L3) + `P2` (Bridge DAI) | 1) В `sysctl` на всех L3-интерфейсах: `arp_accept = 0`, `arp_filter = 0` (`arp_filter = 1` намеренно выключен, чтобы не ломать Multi-WAN PBR роутинг-проверкой ARP), `arp_ignore = 1`, `arp_announce = 2`, и `drop_gratuitous_arp = 1` на недоверенных клиентских VLAN без HA-пиров (на HA-сегментах GARP принимается строго от узла кластера).<br>2) Монопольная **`table arp firewall`** (`hook input`, дополняемая `table netdev` при необходимости): проверка соответствия `arp saddr ether == ether saddr` (отброс поддельных ARP-кадров), отброс ARP из чужих подсетей, per-interface rate-limit ARP-запросов/ответов против ARP-штормов.<br>3) Декларативные **статические IP↔MAC-привязки** (`permanent` через `rtnetlink RTM_NEWNEIGH`) для критичных шлюзов/серверов и пассивный детектор ARP-конфликтов (`firewall-diag` → SIEM).<br>4) В **`P2 Bridge/SVI`**: **DAI (Dynamic ARP Inspection)** и **IP Source Guard** в `table bridge firewall` на базе динамических сетов `(iif, ether saddr, ip saddr)`, пополняемых из таблицы аренд `Kea DHCP` / DHCP Snooping (с `trusted_ports` для аплинков). |
| **MAC Flooding (FDB/CAM Overflow), MAC Spoofing / Flapping и L2 Storm** | `P2` (Bridge) + `P0`/`P1` (Storm Control) | 1) В **`P2 Bridge/SVI`** через `rtnetlink`: обязательный лимит таблицы FDB на мост (**`IFLA_BR_FDB_MAX_LEARNED` / `fdb_max_learned`**) и **Port Security** на access-портах — режим 802.1X/MAB port-lock (`IFLA_BRPORT_LOCKED` + `IFLA_BRPORT_MAB`) либо `learning off` со статическими/контролируемыми Reconciler-ом FDB-записями до `mac_limit` в `table bridge`, отключение рассылки неизвестного unicast (**`flood off`**) и нежелательного broadcast/multicast (**`bcast_flood`/`mcast_flood`** под контролем политики), чтобы переполнение FDB не превращало мост в хаб и не перегружало CPU.<br>2) Мониторинг **MAC Flapping (`mac_move_detect`)** через подписку `rtnetlink RTM_NEWNEIGH` (алерт `L2_MAC_FLAP` + опциональный временный карантин порта при превышении порога перемещений/сек).<br>3) **L2 Storm Control (`P0`/`P1`/`P2`):** опциональные ingress-ограничители broadcast / multicast / unknown-unicast PPS в **`TC clsact` (`pref 150..199`**, строго после RSPAN/ERSPAN loop-skip `pref 100..149` и до `Port Mirroring` `pref 200..249`), отсекающие шторм до копирования на зеркало и до Netfilter. |
| **Атаки на IGMP/MLD и Multicast (отсутствие Snooping, Rogue Querier, MDB Overflow, IGMPv2 Leave DoS)** | `P0`/`P1` (Default-Deny) + `P2` (Bridge Snooping) | 1) В **`P0`/`P1`**: строгий **раздельный контроль транзита и локального link-local стека** — в **`filter_forward`** безусловный `drop` для `ip proto igmp` (`proto 2`), `MLD` (`icmpv6 type { 130, 131, 132, 143 }`) и всех multicast-адресов (`224.0.0.0/4`, `ff00::/8`); на локальном тракте **`raw_prerouting` / `filter_input` / `filter_output`** сохраняются строго типизированные служебные группы: link-local `ICMPv6 ND/DAD` (`ff02::1:ff00:0/104`, `ff02::1`, `ff02::2` с `ip6 hoplimit == 255` и `icmpv6 code == 0`), link-local **`MLDv1/v2` membership** (`icmpv6 type { mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report }`, `ff02::1`, `ff02::16` с `ip6 hoplimit == 1` и `ip6 saddr { ::, fe80::/10 }` по **RFC 3590** для DAD — исключает старение MDB-записи порта через ~260 с и потерю `NDP` на внешних управляемых коммутаторах с `MLD Snooping`), **`DHCPv6`** (`ff02::1:2` `UDP/547` на интерфейсах `Kea DHCPv6`/Relay, а site-local `ff05::1:3` — **только** при явно включённом `DHCPv6 Relay` и никогда на WAN), а также явно объявленные транзитные интерфейсы **`OSPFv2/v3`** (`224.0.0.5/6`, `ff02::5/6` с `ttl`/`hoplimit == 1`), при явном `drop` всего остального мультикаста и неиспользуемого `IGMP`.<br>2) В **`P2 Bridge/SVI`**: обязательный **`multicast_snooping = 1`** (`IGMPv3` / `MLDv2` snooping), защита от **Rogue IGMP/MLD Querier** (`mcast_router = 0` на клиентских портах), **`fast_leave = 0`** на многопользовательских портах (закрывает **IGMPv2 Leave DoS**), лимиты таблицы MDB (**`mcast_max_groups`**, `mcast_hash_max`) и `mcast_flood = 0` против переполнения памяти ядра, плюс rate-limit IGMP/MLD Report в `table bridge`. *(Профиль L3 Multicast `PIM-SM/SSM` вынесен в [future_extensions_architecture.md](future_extensions_architecture.md)).* |
| **DHCP Starvation и Rogue DHCP / DHCPv6 Server** | `P0`/`P1` (`Kea`) + `P2` (Bridge Snooping) | 1) В **`P0`/`P1`**: встроенный `Kea` `limits` hook (per-client-id/per-interface rate-limit и потолок аренд на подсеть) + проверка соответствия `chaddr == ether saddr` (отсекает классический **DHCP Starvation** с подменой MAC внутри payload) + пассивный детектор **Rogue DHCP** в `firewall-diag`/`firewall-telemetry` (`DHCP Offer/Ack` от неразрешённого MAC → критический алерт `L2_ROGUE_DHCP`).<br>2) В **`P2 Bridge/SVI`**: **DHCP Snooping / DHCPv6 Guard** в `table bridge firewall` (с предварительным отбросом `ip6 nexthdr ipv6-frag drop` и учётом VLAN-инкапсуляции) — жёсткий `drop` всех серверных ответов (`UDP 67 → 68` и `UDP 547 → 546`) со всех портов, кроме явно объявленных `trusted_dhcp_ports`, с автоматической подпиткой таблицы привязок для **DAI** и **IP Source Guard**. |
| **IPv6 First-Hop Security: Rogue RA (`mitm6`), NDP Spoofing, DAD DoS и RFC 6583 Neighbor Cache Exhaustion** | `P0`/`P1` (L3) + `P2` (Bridge) | 1) В **`P0`/`P1`**: глобальный `accept_ra = 0` (защищает сам шлюз), ограниченные `neigh/default/unres_qlen` + `unres_qlen_bytes` + `gc_thresh1..3`, плюс защита от **RFC 6583** (сканирование пустых адресов в `/64` с WAN): per-prefix rate-limit на входящие `ct state new` к неизвестным адресам внутри `/64` и опциональное ограничение входящей маршрутизации к явно опубликованным хостам/суффиксам (`routed_ipv6_allowlist`).<br>2) В **`P2 Bridge/SVI`**: **IPv6 RA Guard** (`table bridge` блокирует `ip6 nexthdr ipv6-frag` и `icmpv6 type { nd-router-advert, nd-redirect }` со всех untrusted-портов с учётом `802.1Q` тегов — закрывает `mitm6` и обход фрагментацией по RFC 6980/7113 без `br_netfilter`), **NDP Inspection** (проверка `nd-neighbor-advert` против привязок порта) и per-port rate-limit `NS`/`NA` против **DAD DoS**. |
| **STP Root Hijack / TCN Flood, L2 Control Plane Flood (`LACP`/`LLDP`/`EAPOL`) и `LLMNR`/`mDNS`/`NBT-NS`** | `P0`/`P1` (L3/LAG) + `P2` (Bridge) | 1) В **`P2 Bridge/SVI`**: ядерный `bpdu_guard` на клиентских edge-портах + изолированный демон **`mstpd`** для `RSTP (802.1w)`, **`root_guard`** (отклонение superior BPDU на downlink-портах против **STP Root Hijack**), **`loop_guard`** и rate-limit на **TCN-шторм**.<br>2) В **`P0`/`P1`**: на недоверенных/WAN/клиентских портах безусловный `drop` `CDP`/`DTP`/`VTP` (`01:00:0c:cc:cc:cc`) и `LLDP` (`0x88cc`, включается только точечно на доверенных портах), ingress rate-limit на `LACPDU` (`0x8809`) и `EAPOL` (`0x888e`, чтобы флуд не разваливал `bond0` и не вызывал ложный HA failover).<br>3) Запрет межвлановой маршрутизации/ретрансляции **`LLMNR` (`UDP/5355`)**, **`mDNS` (`UDP/5353`)** и **`NBT-NS` (`UDP/137-138`)** (сдерживание атак класса `Responder`). |

Пример декларативной политики `l2_security` (применяется через `rtnetlink`, `table arp`, `table bridge` и `TC clsact pref 150..199`):

```yaml
l2_security:
  arp_ndp_hardening:
    enforce_arp_sha_matches_l2_src: true        # table arp firewall
    arp_rate_limit_per_iface: "100/second"
    drop_gratuitous_arp_on_untrusted_vlans: true # выключено на HA транзитных сегментах
    static_neighbors:                           # rtnetlink RTM_NEWNEIGH (NUD_PERMANENT)
      - { interface: bond0.100, ip: "10.100.0.10", mac: "52:54:00:11:22:33" }
    ipv6_rfc6583_scan_rate_limit: "50/second"   # защита от исчерпания NDP-кэша на /64
  multicast_default_policy: drop                # P0/P1: drop транзитного multicast/IGMP/MLD в FORWARD; в INPUT/OUTPUT сохранены ND/DAD, MLD (hoplimit=1), DHCPv6 (ff02::1:2) и объявленные OSPF
  dhcp_hardening:
    kea_enforce_chaddr_matches_l2_src: true     # против DHCP Starvation
    kea_max_packets_per_client_per_sec: 10
    rogue_dhcp_passive_detect: true             # алерт L2_ROGUE_DHCP в SIEM
  control_plane_l2:
    drop_cdp_dtp_vtp: true
    lldp_allowed_interfaces: ["enp1s0f0", "enp1s0f1"]
    block_inter_vlan_llmnr_mdns_nbtns: true
  storm_control:                                # TC clsact pref 150..199 (до Port Mirroring)
    - interface: enp1s0f0
      broadcast_pps: 500
      multicast_pps: 500
      l2_control_pps: 100                       # LACPDU/LLDP/EAPOL
  bridge_profiles:                              # только для профиля P2 Bridge/SVI (+ изолированный mstpd)
    - bridge: br0
      fdb_max_learned: 2048                     # защита от MAC Flooding / FDB Overflow
      mac_move_alert_threshold_per_sec: 20      # детекция MAC Flapping
      multicast_snooping: true                  # IGMPv3/MLDv2 snooping
      mcast_max_groups: 256                     # защита от MDB overflow
      igmp_version: 3
      mld_version: 2
      drop_ipv6_fragments_in_bridge: true       # обязательно (RFC 6980/7113) без br_netfilter!
      stp: { mode: rstp, daemon: mstpd, tcn_rate_limit: "5/second" }
      ports:
        - { name: enp3s0, role: uplink, trusted_dhcp: true, trusted_ra: true, mcast_router: auto, root_guard: false }
        - { name: enp3s1, role: access, mac_limit: 4, unknown_unicast_flood: false, mcast_flood: false, mcast_router: never, fast_leave: false, bpdu_guard: true, port_isolation: true, dai: true, dhcp_snooping: true, ra_guard: true, ndp_inspection: true }
```

### Типизированная объектная модель политики (`objects`, `groups`, `tags`) вместо плоских «алиасов»

Для переиспользования адресов, сервисов, доменов, ролей и расписаний в правилах `FORWARD`/`INPUT`/`OUTPUT`, `NAT`, `PBR` и L7-профилях принимается **строго типизированная объектная модель** (`objects` + `groups` + `tags`), а не единая нетипизированная таблица «алиасов» (как в классических открытых экранах `pfSense`/`OPNsense`). Отказ от плоских алиасов устраняет четыре типовых класса ошибок эксплуатации и безопасности:

- **Подмена понятий вокруг «URL-алиасов»:** в плоской модели под «URL» смешивают списки IP по HTTPS-ссылке (`URL Table` / `EDL`), доменные имена (`FQDN` на уровне DNS/SNI) и полные HTTP-пути (`https://site/admin` на уровне L7). Поскольку в нашей архитектуре осознанно исключена базовая транзитная `MITM TLS`-расшифровка, путь URL внутри HTTPS физически невидим на тракте `L3/L4`, а значит разрешение `URL`-объектов в обычных правилах `FORWARD` создавало бы ложное чувство безопасности.
- **«Голые алиасы портов» без протокола:** список портов `[53, 80, 443, 123]` теряет привязку к `TCP`/`UDP`/`ICMP`, из-за чего администратор при выборе `tcp+udp` случайно открывает лишние поверхности (`UDP/80`, `TCP/123`).
- **Неявная утечка между IPv4/IPv6 и shared-IP CDN:** смешивание статических CIDR и динамических FQDN скрывает коллизии общих IP на CDN и риск молчаливого ослабления правил IPv6.
- **Потеря точности компиляции:** без строгих типов компилятор не может заранее разграничить статическое схлопывание префиксов (`CIDR aggregation`), инкрементальные `nftables sets` и контуры L7 (`firewall-dns-proxy` FST/RPZ, `firewall-l7-guard`, опц. `Suricata`).

#### Матрица шести классов типизированных объектов

| Класс объекта | Поддерживаемые источники и формат | Целевой контур и компиляция | Жёсткие ограничения валидатора |
|---|---|---|---|
| **`addresses`** (+ `groups[kind=address]`) | **Статика:** IPv4/IPv6 host, CIDR, диапазон.<br>**Динамика (локальная):** `interface_ip` (`rtnetlink`), `ipv6_suffix` (`DHCPv6-PD`), `mac` (только L2-сегмент).<br>**Динамика (внешняя):** `edl_ref` (`firewall-ti-ingestor`), `geoip:<CC>` (`IPinfo Lite` / BYO `MMDB`), `asn:<AS#>`, явный адаптер `fqdn_snoop` (`domain_ref` → `dns_snoop_ip`). | Статика → выравнивание DAG + `CIDR aggregation` в `nftables interval set` (`pipapo`).<br>Динамика → стабильный именованный `nftables set` (`@addr_<uid8>_v4/v6`) с инкрементальным Netlink-обновлением. | Поддерживается **dual-stack** (`ipv4` + `ipv6`), но компилятор строго разделяет семейства: объект только с `ipv4` отклоняется в правиле `family: ipv6` и не порождает IPv6-ветку. Для `mac` выводится предупреждение об уязвимости к спуфингу без 802.1X/NAC. Для `geoip:<CC>` в `DENY` на egress линтер предупреждает о рисках Anycast/CDN/VPN и рекомендует WAN-allowlist с вычитанием `Never-Block Allowlist` (раздел 17). |
| **`services`** (+ `groups[kind=service]`) | Строгий кортеж `(protocol, dst_ports, [src_ports], [icmp_types], [alg_helper], [session_timeout])` для `tcp`, `udp`, `sctp`, `icmp`, `icmpv6`, `esp`, `ah`, `gre`. | Многомерная конкатенация `nftables` (`meta l4proto . th dport` / интервальный `pipapo` set). | Запрещены «голые» порты без явного транспортного протокола. `alg_helper` по умолчанию `none` (строгий opt-in). |
| **`domains`** (+ `groups[kind=domain]`) | Точные (`api.stripe.com`) и wildcard (`*.office.com`) домены с обязательным указанием режима `enforcement`: `dns_rpz`, `sni_inspect` или `dns_snoop_ip`. | `dns_rpz` → `firewall-dns-proxy` (FST/Radix + `NXDOMAIN` с `EDE 15`);<br>`sni_inspect` → **`firewall-l7-guard`** (бинарный `FST` для `TLS SNI` + `QUIC v1/v2 Initial`) и опц. `Suricata`;<br>`dns_snoop_ip` → синхронный Netlink DNS-snooping из `firewall-dns-proxy` в `nftables set` связанного `addresses[kind=fqdn_snoop]` с ядерным `timeout = TTL + grace`. | Wildcard-домены (`*.example.com`) **запрещены** в режиме `dns_snoop_ip` для `ALLOW`-правил (разрешены только для `dns_rpz`/`sni_inspect`). Для `dns_snoop_ip` на общих CDN-доменах валидатор выводит предупреждение о риске `co-tenancy` (shared-IP) и требует обязательного `ips_profile` со проверкой `SNI`. |
| **`urls`** (+ `groups[kind=url]`) | Полные URI, `host + path` префиксы и ограниченные паттерны URL. | Исключительно явно открытый `HTTP` в профиле `Suricata Deep DPI` (либо экспорт во внешний DMZ `WAF`, см. [future_extensions_architecture.md](future_extensions_architecture.md)). | **Безусловно запрещены валидатором** в транзитных L3/L4-правилах (`filter_forward`, `nat`, `pbr_rules`), так как транзитный HTTPS не расшифровывается. |
| **`identities`** (+ `groups[kind=identity]`) | Группы/роли пользователей и устройств из ZTNA (`OIDC`/`WebAuthn`/WireGuard), внешнего контура AAA/NAC и опциональные машинные идентичности `SPIFFE ID` (`P2`). | Динамический `nftables set` (`@ident_<uid8>_v4/v6`) с ядерным `timeout` сессии и немедленным удалением при отзыве (`IPCTNL_MSG_CT_DELETE`). | Заменяет хрупкую привязку к плавающим клиентским IP и статическим M2M-подсетям; при истечении/отзыве сессии срабатывает `revoke_mode: immediate`. |
| **`schedules`** | Окна времени (`days`, `time_ranges`, `timezone`, опц. `valid_until` для временного доступа) и политика закрытия окна (`on_expire: keep_established \| revoke_immediate`). | Хранение и нормализация в UTC; компиляция в `nftables` (`meta day`/`meta hour`) либо детерминированное переключение расписания агентом; при `revoke_immediate` — синхронная очистка `conntrack`/`nf_flowtable` по закрытии окна. | Единая модель `Who / What / When / Action` для всех сетевых и ZTNA-правил. |

#### Архитектурные инварианты объектной модели

1. **Строгий контроль уровня OSI и типов на этапе `policy-ir`:** каждое поле правила принимает только объекты своего класса (`source`/`destination` → `addresses` или `identities`; `service` → `services`; `schedule` → `schedules`; `domain_policy` → `domains`; `l7_url_match` → только в L7-профилях). Попытка подставить `url`-объект в L3/L4 `FORWARD` или смешать разные `kind` (например, `addresses` и `domains` напрямую без явного адаптера `addresses[kind=fqdn_snoop]`) в одной группе отклоняется на валидации.
2. **Группы как ациклический граф (`Object DAG`) и статическое выравнивание:** группы (`groups`) строго типизированы по `kind` (`address`, `service`, `domain`, `url`, `identity`), поддерживают вложенность до **`max_depth: 4`** и проверяются на отсутствие циклов. Перед компиляцией статические ветки DAG полностью выравниваются (**flatten**) и сжимаются через дедупликацию и `CIDR aggregation` в плоский `pipapo` set — нулевой оверхед в рантайме и точный статический анализ затенённых/перекрывающихся правил (shadowed rules) до публикации.
3. **Разделение статического и динамического бэкенда + стабильные ID ядерных сетов:**
   - Статические объекты и группы компилируются в оптимизированные интервальные сеты или конкатенации в рамках транзакции `table inet firewall`.
   - Динамические объекты (`edl_ref`, `fqdn_snoop`, `interface_ip`, `identity`, `geoip`, `asn`) всегда закрепляются за стабильными именованными `nftables sets`, обновляемыми инкрементально через `NETLINK_NETFILTER` (**без** смешивания флага `interval` `auto-merge` с поэлементным `timeout` в одном сете).
   - В ядре имена сетов формируются строго из неизменяемого внутреннего короткого идентификатора объекта (`@addr_<uid8>_v4`, `@addr_<uid8>_v6`, `@svc_<uid8>`), а человекочитаемое имя `id` (`^[a-z0-9][a-z0-9_-]{1,62}$`) и описание хранятся в метаданных control plane и комментариях. Это исключает конфликт с лимитом длины имени сета ядра (`NFT_SET_MAXNAMELEN`), позволяет переименовывать объекты в UI/CLI без пересоздания ядерных сетов и обрыва трафика, а также соблюдает требование `SYS-03` (Zero-Shell).
4. **Детерминированное отрицание (`negate: true` / `!obj`):** полностью подчиняется инвариантам раздела 9 (`RULE-06`) и `Safety Guardrails` раздела 17 — для статических объектов выполняется вычитание множеств (`set difference`) на этапе компиляции, а для динамических (`!edl`, `!fqdn`, `!identity`) пустой или непроверенный источник **блокирует публикацию (fail-closed)** и никогда не раскрывается в `any`.
5. **Ссылочная целостность (`Referential Integrity`), `Impact Preview` и встроенные `builtin:*`:**
   - Удаление любого объекта или группы блокируется, если счётчик ссылок `in_use > 0` (правила `rules`, `nat.dnat`/`snat`, `routing.pbr_rules`, родительские `groups`, L7-профили).
   - При изменении содержимого объекта до выполнения `commit-confirm` система обязана сформировать **Impact Preview**: точный перечень всех затронутых правил `FORWARD`/`INPUT`/`OUTPUT`, `NAT`, `PBR` и разницу раскрытых префиксов/портов.
   - Поставляется неизменяемая библиотека встроенных объектов `builtin:*` (`builtin:rfc1918`, `builtin:ula`, `builtin:https`, `builtin:dns`, `builtin:ntp`, `builtin:ssh`, `builtin:icmp-safe`, `builtin:icmpv6-rfc4890`), защищённая от случайного редактирования и удаления.
6. **Эргономика (`Inline` + `Quick-Promote`) и теговые группы (`tags` / `tag_selector`):**
   - В базовом профиле правила допускают как ссылки `{ ref: <object_id> }`, так и валидированные inline-литералы (например, в лабораторных и миграционных сценариях); в корпоративном режиме доступен переключаемый линтер `policy_lint.require_named_objects: warn | enforce`, а в Web UI/CLI — действие **Quick-Promote** (превращение введённого IP/сервиса в именованный объект за один шаг).
   - Объектам можно назначать структурированные метки `tags: ["env:prod", "role:web", "pci:true"]`. В профиле `P1/P2` поддерживаются динамические группы по предикату тегов (`tag_selector: "env:prod AND role:web"`, аналог Dynamic Address Groups для синхронизации с CMDB/ZTNA) с детерминированным разрешением в именованный `nftables set` и жёстким лимитом `max_entries`.

#### Канонический пример декларативной схемы (`objects` + `groups` + привязка в `rules`)

```yaml
objects:
  addresses:
    - id: srv-dmz-web
      uid: "a1b2c3d4"                 # иммутабельный ID -> ядро использует @addr_a1b2c3d4_v4/v6
      kind: static
      ipv4: ["10.20.0.15/32"]
      ipv6: ["2001:db8:20::15/128"]
      tags: ["env:prod", "zone:dmz", "role:web"]
    - id: net-corp-lan
      uid: "b2c3d4e5"
      kind: static
      ipv4: ["10.100.0.0/24"]
      tags: ["env:prod", "zone:lan"]
    - id: wan-pppoe-ip
      uid: "c3d4e5f6"
      kind: interface_ip
      interface: pppoe0               # rtnetlink -> @iface_addr_pppoe0 (fail-closed при пустом)
    - id: cloud-ms365
      uid: "d4e5f6a7"
      kind: edl_ref
      edl_id: ms365-endpoints         # firewall-ti-ingestor + Guardrails (раздел 17)
    - id: block-threat-edl
      uid: "e5f6a7b8"
      kind: edl_ref
      edl_id: spamhaus-drop
    - id: addr-partner-api
      uid: "f6a7b8c9"
      kind: fqdn_snoop                # явный адаптер domain -> address (без смешивания типов в groups!)
      domain_ref: dom-partner-api     # синхронный Netlink set с timeout = TTL + grace (без auto-merge!)

  services:
    - id: svc-web-modern
      uid: "11223344"
      entries:
        - { protocol: tcp, dst_ports: [443] }
        - { protocol: udp, dst_ports: [443] } # QUIC
      alg_helper: none
    - id: svc-dns-corp
      uid: "22334455"
      entries:
        - { protocol: udp, dst_ports: [53] }
        - { protocol: tcp, dst_ports: [53] }
      alg_helper: none

  domains:
    - id: dom-partner-api
      uid: "33445566"
      match: exact
      values: ["api.partner.example"]
      enforcement: [dns_snoop_ip, sni_inspect] # IP-snooping + обязательная сверка SNI в firewall-l7-guard
    - id: dom-blocked-doh
      uid: "44556677"
      match: wildcard
      values: ["*.dns.example"]
      enforcement: [dns_rpz, sni_inspect] # wildcard допустим только для RPZ/SNI, не dns_snoop_ip ALLOW

  urls:
    - id: url-admin-paths
      uid: "55667788"
      scope: l7_only                  # валидатор отклонит в L3/L4 filter_forward / nat / pbr
      patterns: ["https://portal.corp.example/admin/*"]

  identities:
    - id: role-devops-ztna
      uid: "66778899"
      source: ztna_oidc_group
      group: "devops"

  schedules:
    - id: sched-work-hours
      uid: "77889900"
      timezone: "UTC"
      windows:
        - { days: ["mon", "tue", "wed", "thu", "fri"], start: "06:00", end: "18:00" }
      on_expire: revoke_immediate     # keep_established | revoke_immediate

groups:
  - id: grp-approved-saas
    uid: "88990011"
    kind: address
    members: ["cloud-ms365", "addr-partner-api"] # строго однородные элементы objects.addresses
  - id: grp-prod-web-by-tag           # [P1/P2] динамическая выборка по тегам
    uid: "99001122"
    kind: address
    tag_selector: "env:prod AND role:web"
    max_entries: 1024

rules:
  - id: allow-devops-to-saas-workhours
    chain: forward
    family: ipv4
    ingress_zone: corp-lan
    egress_zone: wan-inet
    nat_mode: routed
    source: { ref: role-devops-ztna }             # identity -> динамический set с TTL сессии
    destination: { ref: grp-approved-saas }       # EDL + fqdn_snoop адаптер
    service: { ref: svc-web-modern }              # meta l4proto . th dport (TCP+UDP/443)
    schedule: { ref: sched-work-hours }           # on_expire: revoke_immediate
    action: allow
    ips_profile: wan-encrypted-strict             # firewall-l7-guard (100% Rust, P0/P1)
    revoke_mode: immediate
```

#### Обязательная кросс-валидация (`Objects ↔ Groups ↔ Rules ↔ NAT ↔ PBR ↔ L7`)

До компиляции в `nftables`/`firewall-dns-proxy`/`Suricata` валидатор отклоняет конфигурацию при любом из нарушений:
- **Нарушение границ OSI:** ссылка на объект `urls` в L3/L4 `rules`/`nat`/`pbr_rules`; ссылка на wildcard-домен в режиме `dns_snoop_ip` для `ALLOW`; ссылка на `services` без валидного транспортного протокола.
- **Нарушение `Object DAG` и лимитов:** циклы между группами, глубина вложенности `> 4`, смешивание разных `kind` в одной группе, превышение лимита раскрытых CIDR/портов или `max_entries` в `tag_selector`.
- **Несовместимость адресных семейств:** объект `addresses`, содержащий только IPv4, указан в правиле/NAT/PBR с `family: ipv6` (и наоборот) — ошибка валидации вместо молчаливого превращения условия в пустое/непредсказуемое.
- **Висячие ссылки и небезопасное удаление:** удаление объекта с `in_use > 0` или ссылка на несуществующий `edl_id`/`interface`/`uid`; попытка изменить или удалить `builtin:*`.
- **Отрицание пустого динамического источника:** правило с `negate: true` (`!obj`) для `edl_ref`/`fqdn_ref`/`interface_ip`/`identity` при пустом или протухшем источнике отклоняет публикацию (`fail-closed`).

### Декларативная схема правил `WAN → локальные интерфейсы / VLAN`, NAT и раскладка `nftables`

Публикация сервисов и разрешение входящего трафика с `WAN` в созданные локальные интерфейсы, `802.1Q VLAN` и суб-VLAN `QinQ` строятся через единую трёхуровневую модель **`Interface DAG → Zones → NAT + Policy IR`** с компиляцией в монопольную таблицу **`table inet firewall`**:

#### Архитектурные инварианты схемы

1. **Первоклассный слой `zones` с `default_intra_zone: deny` и опциональным сужением до интерфейса.** Каждый L3-интерфейс (`physical`, `vlan`, `qinq`, `pppoe`, `wg`, `vti`) входит не более чем в одну зону доверия. Даже если в одну зону сведены несколько VLAN или несколько `WAN`-аплинков, внутризонный транзит по умолчанию **запрещён** (`default_intra_zone: deny`). В правилах `ingress_zone` и `egress_zone` обязательны, а опциональные `ingress_interface` / `egress_interface` позволяют привязать правило к конкретному `WAN` (Multi-WAN) или конкретному `VLAN` внутри зоны (валидатор проверяет, что интерфейс принадлежит указанной зоне).
2. **Разделение `nat` и `rules` + явная привязка `dnat_ref` (Anti-Drift + Zero Hidden Rules + Anti-Spoof).**
   - Запись `nat.dnat` (а также `nat.one_to_one` / `binat`) отвечает только за трансляцию адреса/порта и **никогда не открывает доступ сама по себе** (`default deny`, отсутствие скрытых автоправил). Объект **`nat.one_to_one`** компилируется в симметричную пару `PREROUTING DNAT` + приоритетный `POSTROUTING SNAT` (привязанный к `floating_vip` или адресу из `routed_nat_pools` без попадания в `local`/`INPUT`), а любой входящий/исходящий доступ к внутреннему хосту по-прежнему требует явных межзонных правил `FORWARD` (`nat_mode: dnat` + `dnat_ref`).
   - Правило `FORWARD` явно задаёт режим `nat_mode`:
     - **`nat_mode: dnat` + `dnat_ref: <id>`** — компилятор связывает правило с конкретным объектом `DNAT`, автоматически проверяет согласованность параметров и генерирует в `nftables` проверку **всех четырёх условий**: принадлежность `iif`/`oif` зонам, флаг **`ct status dnat`**, исходный внешний кортеж **`ct original ip daddr` + `ct original proto-dst`** (pre-NAT) и внутренний кортеж **`ip daddr` + `dport`** (post-NAT). Это одновременно исключает дрейф портов/IP, обход через спуфинг прямого пакета на внутренний RFC1918-адрес со стороны WAN и «прицепление» чужой DNAT-записи к существующему ACL. В `effective ruleset` отображаются оба кортежа (`pre_dnat` и `post_dnat`).
     - **`nat_mode: routed`** (по умолчанию для публичного IPv4 и IPv6 без NAT) — компилятор добавляет проверку **`ct status & dnat == 0`**, не позволяя DNAT-пакетам случайно совпасть с маршрутизируемым правилом.
3. **Динамические адреса WAN (`DHCP` / `PPPoE`) и префиксы `DHCPv6-PD`.** Вместо жёстко зашитого внешнего IP допускается селектор `interface_ip: <iface>` (например, `pppoe0`), который компилируется в именованный `nftables set` `@iface_addr_<iface>`: `firewall-privileged` инкрементально обновляет его по событиям `rtnetlink` (`RTM_NEWADDR`/`RTM_DELADDR`) без пересборки ruleset (при отсутствии адреса сет пуст → fail-closed). Для IPv6 с динамическим префиксом используется `destination_ipv6_suffix` в паре с `prefix_from_interface` (актуальный `/64`-префикс VLAN поддерживается через `rtnetlink` или битовую маску `ip6 daddr & ::ffff:ffff:ffff:ffff == ::suffix`).
4. **Безопасный `Hairpin NAT` (NAT Reflection) без обхода изоляции (`NAT-03`).** По умолчанию выключен (`hairpin.zones: []`). При явном включении `PREROUTING DNAT` срабатывает для перечисленных внутренних зон, но пакет **не** попадает в ветку `wan → <target_zone>`: в `FORWARD` он проверяется по фактической межзонной/внутризонной политике (например, `corp-lan → tenant-dmz`), требуя явного разрешающего правила и IPS-профиля. В `POSTROUTING` обратный `SNAT` на адрес шлюза VLAN применяется **только для односегментного hairpin** (когда входной и выходной VLAN совпадают — `iif` и `oif` равны одному суб-интерфейсу, чтобы ответ не ушёл напрямую по L2 в обход шлюза); для межвланового hairpin по умолчанию сохраняется реальный IP клиента (`cross_vlan_snat: preserve_client_ip`, опционально `gateway_ip`).
5. **Строгое разграничение `synproxy` и защита от обхода Stage 5 (`ACL / IPS / QoS`) в ядре Linux.**
   - `raw prerouting notrack` отключает `conntrack` до хука `nat prerouting (-100)`, ломая `PREROUTING DNAT`. Кроме того, в Linux Netfilter модуль `nf_synproxy_core` при получении 3-го пакета (`ACK`) от клиента перехватывает его на стадии `ct state invalid,untracked` с вердиктом `NF_STOLEN` (пока `skb->_nfct == NULL` и любая запись в `ct mark` невозможна), сам завершает 3-way handshake с сервером и переводит запись `conntrack` **сразу в `ESTABLISHED`**, полностью минуя стадию `ct state new` в `filter_forward`! Поэтому действуют два жёстких инварианта компилятора:
   - **Запрет `synproxy` на транзитных правилах с `DNAT`, `IPS` или `QoS`:** для всех правил `chain: forward` с `nat_mode: dnat`, либо с активным `ips_profile` (`!= none`), либо с назначением `qos` / динамических `identities` валидатор `policy-ir` **отклоняет `syn_protection.mode: synproxy`** и требует **`syn_protection.mode: conntrack_quota`** (по-источниковый и по-сервисный лимит `SYN` через динамический `nftables meter`, квота одновременных соединений `ct count`, укороченный `nf_conntrack_tcp_timeout_syn_recv = 20`), либо stateless **`XDP` SYN-cookie** (`bpf_tcp_raw_gen_syncookie` в профиле `P2`, после которого прошедшее соединение штатно создаёт `ct state new` в `conntrack` и проходит все стадии IPS/QoS/ACL);
   - **`synproxy` строго для `ips_profile: none` (`nat_mode: routed`) и локального `INPUT` с дублированием полного ACL:** там, где транзитный `synproxy` разрешён (`nat_mode: routed` и `ips_profile: none`), компилятор никогда не генерирует «широкий» `synproxy` по порту — и в `raw_prerouting notrack`, и в правило Стадии 1 `filter_forward` **дословно подставляется полный предикат этого ACL-правила** (`iif`, `oif`/зона маршрута, `saddr` с вычетом `@revoked_*`/`@edl_deny_*`/`@posture_quarantine`/`@crowdsec_ban`, `daddr`/IPv6-суффикс, `tcp dport`, `schedule` и per-src meter), исключая открытие TCP-сессии в обход политик доступа.

#### Канонический пример декларативной схемы (`zones` + `nat` + `rules`)

```yaml
zones:
  - name: wan-inet
    role: external
    default_intra_zone: deny
    # Интерфейсы в зоне: wan0 (static + floating_vips + pool-wan0-dmz), pppoe0 (dynamic)
  - name: corp-lan
    role: internal
    default_intra_zone: deny
    # Интерфейсы в зоне: bond0.100 (10.100.0.1/24, DHCPv6-PD)
  - name: tenant-dmz
    role: dmz
    default_intra_zone: deny
    # Интерфейсы в зоне: bond0.500.20 (10.20.0.1/24)

nat:
  dnat:
    - id: dnat-wan-https-to-dmz
      ingress_zone: wan-inet
      ingress_interface: wan0                 # опц.: привязка к конкретному WAN (Multi-WAN)
      family: ipv4
      original_destination:
        cidr: "203.0.113.3/32"                # адрес из routed_nat_pools (pool-wan0-dmz: 203.0.113.0/29)
      protocol: tcp
      original_port: 443
      translate_to: "10.20.0.15"              # целевой хост в VLAN bond0.500.20
      translate_port: 8443
      hairpin:
        zones: [corp-lan, tenant-dmz]         # строгий opt-in; по умолчанию []
        cross_vlan_snat: preserve_client_ip   # preserve_client_ip | gateway_ip

    - id: dnat-pppoe-bastion
      ingress_zone: wan-inet
      ingress_interface: pppoe0               # для pppoe* компилируется в iifname "pppoe0"
      family: ipv4
      original_destination:
        interface_ip: pppoe0                  # динамический set @iface_addr_pppoe0 из rtnetlink
      protocol: tcp
      original_port: 2222
      translate_to: "10.100.0.20"
      translate_port: 22
      hairpin: { zones: [] }

  one_to_one:                                 # 1:1 NAT (binat): симметричный DNAT + SNAT без открытия ACL
    - id: binat-mail-gw
      external_interface: wan0
      external_ip: "203.0.113.2"              # адрес из routed_nat_pools (pool-wan0-dmz, отсутствует в local/INPUT)
      internal_ip: "10.20.0.25"               # внешний почтовый узел в tenant-dmz (см. future_extensions_architecture.md)
      hairpin: { zones: [] }

  snat:
    - id: snat-internal-to-wan
      ingress_zones: [corp-lan, tenant-dmz]
      egress_zone: wan-inet
      # egress_interface: wan0                # опц.: привязка к конкретному WAN-каналу
      family: ipv4
      mode: interface_ip                      # none | interface_ip | static_ip | static_pool (из routed_nat_pools/floating_vips)

rules:
  # 1) Входящий IPv4 с WAN в конкретный суб-VLAN через DNAT (двойной кортеж pre/post NAT)
  - id: allow-wan-to-dmz-https-v4
    chain: forward
    family: ipv4
    ingress_zone: wan-inet
    ingress_interface: wan0
    egress_zone: tenant-dmz
    egress_interface: bond0.500.20            # опц.: сужение до конкретного VLAN зоны
    nat_mode: dnat
    dnat_ref: dnat-wan-https-to-dmz           # pre/post NAT IP, протокол и порт сверяются из DNAT
    source: "!edl:block-threat-edl"           # set difference + fail-closed + Never-Block Allowlist
    syn_protection:
      mode: conntrack_quota                   # synproxy запрещён компилятором для nat_mode: dnat
      per_src_syn_rate: "30/second"
      max_concurrent_conns: 2000
    action: allow
    ips_profile: wan-encrypted-strict         # ips_forward (prio 5) -> firewall-l7-guard (Rust) -> ips_mark_commit (prio 10)
    revoke_mode: immediate
    log: summary                              # nfnetlink_log (Zero-Disk-Write)

  # 2) Явное разрешение Hairpin NAT из corp-lan в tenant-dmz (без обхода межзонных ACL)
  - id: allow-lan-hairpin-dmz-https-v4
    chain: forward
    family: ipv4
    ingress_zone: corp-lan
    egress_zone: tenant-dmz
    nat_mode: dnat
    dnat_ref: dnat-wan-https-to-dmz
    source: "10.100.0.0/24"
    action: allow
    ips_profile: internal-l7-guard            # базовый Rust L7-Guard (или suricata-east-west для cleartext/AD)
    revoke_mode: immediate

  # 3) Прямой маршрутизируемый IPv6 с WAN в VLAN с обязательным IPS (synproxy запрещён при ips_profile != none -> conntrack_quota)
  - id: allow-wan-to-lan-app-v6
    chain: forward
    family: ipv6
    ingress_zone: wan-inet
    egress_zone: corp-lan
    egress_interface: bond0.100
    nat_mode: routed                          # компилируется с ct status & dnat == 0
    source: "!edl:block-threat-edl"
    destination_ipv6_suffix: "::10:443"
    prefix_from_interface: bond0.100
    protocol: tcp
    destination_ports: [443]
    syn_protection:
      mode: conntrack_quota                   # сохраняет прохождение ct state new -> IPS_L7_GUARD_REQ + QoS + квоты
      per_src_syn_rate: "50/second"
      max_concurrent_conns: 4000
    action: allow
    ips_profile: wan-encrypted-strict         # firewall-l7-guard (100% Rust): TLS/QUIC SNI + JA4+ + ALPN Guard
    revoke_mode: immediate
```

#### Обязательная кросс-валидация (`DNAT ↔ Routing ↔ Zone ↔ FORWARD`)

До компиляции в `nftables` валидатор отклоняет конфигурацию при любом из нарушений:
- **Несовпадение маршрута и зоны выхода:** адрес `translate_to` в `nat.dnat` обязан маршрутизироваться через интерфейс, принадлежащий `egress_zone` (и точно совпадать с `egress_interface`, если он задан в связанном `FORWARD`-правиле).
- **Чужой внешний адрес и HA-владение:** статический `original_destination.cidr` (в `dnat`), `external_ip` (в `one_to_one`) или `translate_to` (в `snat`) обязан принадлежать адресу/`floating_vip` интерфейса в `ingress_zone`/`egress_zone` либо объявленному `routed_nat_pool` этого WAN. В кластерном профиле HA привязка NAT или VPN endpoint к `node_addresses` вместо `floating_vips` / `routed_nat_pools` **отклоняется** на валидации; неиспользуемые адреса активных `routed_nat_pools` автоматически закрываются `blackhole`-маршрутом.
- **Несовместимый интерфейс и зона:** `ingress_interface` или `egress_interface` не принадлежит указанной зоне либо является `slave`-портом `bond`/нетерминированным `trunk`.
- **«Мёртвый DNAT»:** объект `nat.dnat`, на который не ссылается ни одно `FORWARD allow`-правило, формирует предупреждение (или ошибку в `strict`-режиме), но **никогда** не порождает скрытого разрешения.
- **Конфликт `synproxy` с `DNAT`, `IPS`/`QoS` и L7-профилями:** `syn_protection.mode: synproxy` на правиле `chain: forward` с `nat_mode: dnat`, либо с `ips_profile != none`, либо с привязкой к `qos.policies`/`identities` отклоняется компилятором (исключая обход стадии `ct state new`).

#### Целевая раскладка скомпилированной таблицы `table inet firewall`

Для Linux 6.12 (`Debian Stable 13`) компилятор формирует единую монопольную таблицу `table inet firewall` (применяется атомарно одной транзакцией **pure-Rust Netlink `NFNL_SUBSYS_NFTABLES`**, без `libnftables`; для всех транспортных проверок используется строго **`meta l4proto`**, а не `ip6 nexthdr`) со следующей иерархией хуков и приоритетов:

| Цепочка (`hook`, `priority`) | Назначение и ключевые механизмы |
|---|---|
| `raw_prerouting` (`prerouting`, `-300`, `accept`) | Строгий порядок ранних стадий:<br>**1)** **`iif lo notrack accept`** (пропускает `127.0.0.1 ↔ 127.0.0.1`, `::1 ↔ ::1` и локальный IPC `firewall-dns-proxy → Unbound 127.0.0.1:5353`, не расходуя `nf_conntrack_max`) + немедленный двусторонний анти-спуфинг loopback на всех остальных интерфейсах (`ip saddr 127.0.0.0/8 drop`, `ip daddr 127.0.0.0/8 drop`, `ip6 saddr { ::1, ::ffff:127.0.0.0/104 } drop`, `ip6 daddr { ::1, ::ffff:127.0.0.0/104 } drop`);<br>**2)** в профиле `P2 Multi-Tenant VRF` — **`ct zone set iif map @vrf_iface_to_zone`**, покрывающая **как slave-интерфейсы VRF (Pass 1), так и само VRF master-устройство `l3mdev` (Pass 2)**;<br>**3)** отсев **LAND-атак** с исключением `vrf` master-устройств (`meta iifkind != "vrf" ip saddr == ip daddr drop`, `meta iifkind != "vrf" ip6 saddr == ip6 daddr drop`);<br>**4)** **глобальные аварийные `@edl_deny_v4/v6` СТРОГО ДО любых WAN bootstrap-исключений** (`ip saddr @edl_deny_v4 drop`, `ip6 saddr @edl_deny_v6 drop` — исключает обход аварийного блоклиста внешним атакующим путём подделки портов `sport 67 dport 68`);<br>**5)** **нетерминирующая проверка `@fullbogons_v4/v6` (`jump check_wan_bogons`) строго на внешних зонах с `bogons_filter: strict` (`iifname @wan_bogon_strict_ifaces`)**: внутри `check_wan_bogons` узкие локальные bootstrap-исключения (`DHCPv4` на `@dhcp4_client_ifaces` только с **`fib daddr type { local, broadcast }`** — чтобы транзитный пакет со спуфингом `sport 67 dport 68` не получил ранний `accept` и не обошёл дальнейшие правила!; `DHCPv6` `fe80::/10` → `{ fe80::/10, ff02::1:2 }`; `ICMPv6 NDP` `133..136` с `hoplimit == 255` и `nd-router-advert` строго на `@wan_slaac_ifaces`; link-local `MLD` `hoplimit == 1`) делают **`return`** (не завершая `raw_prerouting`), после чего выполняется `ip saddr @fullbogons_v4 drop` / `ip6 saddr @fullbogons_v6 drop`;<br>**6)** отсев неразрешённого мультикаста/`IGMP` и неучтённых туннелей (`IPIP` proto 4, `6in4` proto 41, `GRE` proto 47, `VXLAN`/`Teredo` вне объявленных пиров) и `notrack` **исключительно** для локальных `INPUT`-сервисов с `synproxy` и транзитных `nat_mode: routed` правил с `ips_profile: none` (с полным предикатом ACL и вычетом deny/quarantine-сетов). Параллельно на L2 работает монопольная **`table arp firewall`**. |
| `raw_output` (`output`, `-300`, `accept`) | Симметричный **`oif lo notrack accept`** для локального loopback-стека (`127.0.0.1` / `::1`) и выставление `ct zone set oif map @vrf_iface_to_zone` в профиле `P2 Multi-Tenant VRF`. |
| `mangle_prerouting` (`prerouting`, `-150`, `accept`) | **Multi-WAN симметрия и исходящий PBR** (строго по битовой маске `0x000003FF`, не затрагивая биты IPS `0x0000FC00` и QoS `0x00FF0000`): на `ct state new` со стороны WAN записывается `wan_mark_id \| FLOW_ORIGIN_WAN \| ROUTE_STRICT_OVERRIDE` в `ct mark` (без выставления `meta mark`, чтобы не зациклить входящий трафик), а со стороны LAN/VLAN **за исключением обращений к локальным адресам и VIP шлюза (`daddr != @local_and_floating_vips_v4/v6`, чтобы PBR не утаскивал `Hairpin NAT` и `INPUT` в WAN!)** выполняется first-match цепочка `pbr_prerouting` (`failover` / `load_balance` через `jhash` и динамическую карту `@pbr_group_targets`). Восстановление `meta mark` из `ct mark` выполняется **строго по направлению**: только на `ct direction reply` для входящих WAN-потоков и только на `ct direction original` для исходящих PBR-потоков. |
| `nat_prerouting` (`prerouting`, `-100`, `accept`) | `iif`/`iifname vmap` диспетчеризация по входным зонам → `dnat_from_wan` (с динамическими `@iface_addr_<wan>` и статическими VIP/`routed_nat_pools`) и `dnat_hairpin` (строго для зон из `hairpin.zones`). |
| `filter_input` (`input`, `0`, `drop`) | Строгий порядок стадий *(при работе с `vrf-mgmt` / `vrf-telemetry` / `P2 VRF` учитывается особенность ядра Linux `l3mdev`: на `hook input` поле `meta iif` равно VRF master-устройству `"vrf-mgmt"`, а исходный физический/VLAN порт проверяется через **`meta sdif` / `meta sdifname`**)*:<br>**1)** **`iif lo accept`**;<br>**2)** **Ролевой допуск `untracked` `ICMPv6 NDP` и `MLD` строго ДО `@vip_input_drop_v4/v6` и ДО `ct state invalid`** (`nd-neighbor-solicit (135)` и `nd-neighbor-advert (136)` с `ip6 hoplimit == 255` и `icmpv6 code == 0`; `nd-router-solicit (133)` только на `@ipv6_ra_server_ifaces`; `nd-router-advert (134)` **исключительно** на `@wan_slaac_ifaces` с `accept_ra = 2`; безусловный `drop` `nd-redirect (137)` и допуск link-local `MLD` с `hoplimit == 1`, `saddr { ::, fe80::/10 }`);<br>**3)** ранний отсев `@vip_input_drop_v4/v6` (`floating_vips` с `input_policy: drop`);<br>**4)** локальный `INPUT synproxy` (`ct state invalid,untracked` с полным предикатом сервиса) → молчаливый `drop` на `ct state invalid`;<br>**5)** pre-established баны (`@edl_deny_v4/v6`, `@crowdsec_ban`, `@revoked_*`) → `ct state established,related accept` (включая обязательные ошибки ICMP/ICMPv6 по RFC 4890 с полом MTU `>= 576`/`>= 1280`);<br>**6)** bootstrap и локальные сервисы шлюза (`DHCPv4` `67/68`, `DHCPv6` `546/547`, `Management API / Web UI` и `OpenSSH` строго при `iif "vrf-mgmt" meta sdif @mgmt_slave_ifaces` по **раздельным** ядерным сетам источников и портов `@mgmt_web_allowed_v4/v6` + `@mgmt_web_ports` и `@mgmt_ssh_allowed_v4/v6` + `@mgmt_ssh_ports` [пустой при `ssh.mode == disabled`] с независимыми per-src-IP лимитерами `meter` и временным удержанием пары `{ old_port, new_port }` в окне `Dual-Bind Commit-Confirm`, `DNS/VPN` с rate-limit на крипто-хэндшейки `IKEv2` `UDP/500,4500` и `WireGuard`, `BIRD 2` `BGP`/`OSPF`/`BFD` с `GTSM TTL == 255` и внутренние приманки `@dark_ips_v4/v6` → `log + drop`) → `default drop`. |
| `filter_forward` (`forward`, `0`, `drop`) | Строгий порядок стадий (разрешённые пакеты завершают `filter_forward` с `accept`, динамический TCP MSS clamping выполняется через **`tcp flags syn / syn,rst tcp option maxseg size set rt mtu`** (`NFT_RT_TCPMSS` в обоих направлениях `SYN` и `SYN,ACK` без увеличения меньшего клиентского MSS, корректно для IPv4 и IPv6), затем пакет переходит в `ips_forward` на `priority 5`):<br>**0)** **Безусловный запрет транзита link-local, broadcast/anycast, bogons на входе/выходе, неготовых динамических WAN и немаршрутизируемых адресов:** мгновенный `drop` для **`fib daddr type { broadcast, anycast }`** (защита от направленного Smurf/Fraggle), `saddr`/`daddr` из `0.0.0.0/8`, `169.254.0.0/16`, `::/128`, `fe80::/10` (RFC 4291 §2.5.6), всего мультикаста/`IGMP`/`MLD` (`224.0.0.0/4`, `ff00::/8`), **`iifname @wan_bogon_strict_ifaces saddr @fullbogons_v4/v6 drop`** и `oifname @wan_bogon_strict_ifaces daddr @fullbogons_v4/v6 drop`, **`@dark_ips_v4/v6` (`log + drop`)**, а также блокировка исходящих `ct state new` на динамических `PPPoE`/`DHCP` WAN при пустом `@iface_addr_<wan>` (предотвращает утечку сырых `RFC1918`-пакетов и создание не-NAT записей в `conntrack` во время переподключения);<br>**1)** Non-NAT routed `synproxy` (`ct state invalid,untracked`, **строго для правил с `ips_profile: none`** и полным совпадением ACL/зон/расписаний/вычета `@revoked_*` и карантинных сетов);<br>**2)** `ct state invalid` → счётчик + сэмплированный `nfnetlink_log` + **молчаливый `drop`** (запрет `reject with tcp reset`, исключающий **TCP Middlebox Reflection**);<br>**3)** **Pre-established security (`revoke` / quarantine / bans / ACL epoch):** `@revoked_*`, `@posture_quarantine` (за вычетом `Remediation Allowlist`), `@crowdsec_ban`, аварийные `@edl_deny_v4/v6`, отозванные ZTNA-пиры, а также проверка **`ct label`** (`(rule_uid, rule_gen) ∈ @revoked_rule_gens` → `drop` или несовпадение с `@active_rule_gens` для правил `revoke_mode: immediate`) проверяются **строго до `established`** (с синхронным `IPCTNL_MSG_CT_DELETE` в `firewall-privileged`);<br>**4)** `ct state established,related` → проверка `ICMP`/`ICMPv6` (пол минимального MTU `>= 576`/`>= 1280` против **Fake PMTUD**, лимит payload транзитного `ICMP Echo <= 128 Б`) → при включённой `P1` L7-телеметрии неблокирующий `nfnetlink_log` tap (`group <L7_TAP>`, **`snaplen` по MTU интерфейса `>= 1514`**, **`ct packets <= 12` и `ct bytes <= 12288`**) → селективный `flow add @fastpath` (`P1+`, **строго** при **`ct packets > 12` или `ct bytes > 12288`**, отсутствии `IPS_NO_FASTPATH` `0x2000` и при `(ct mark & 0x0C00) == 0` либо подтверждённом `IPS_BYPASS` `0x1000`) → `accept` (переход к `ips_forward`);<br>**5)** **`ct state new` — per-host квоты, двухступенчатая диспетчеризация по зонам и инициализация `ct mark` + `ct label`:** обязательные **per-src-IP квоты `ct count` и CPS (`meter`)** на `WAN → DMZ` и **`LAN/Guest → WAN`** (вкл. rate-limit `QUIC v1/v2 Initial`), затем `iif`/`iifname vmap` → `oif`/`oifname vmap` в межзонную цепочку (`pipapo`, `meta l4proto`, двойной кортеж `dnat_ref`). При `allow` атомарно выставляются биты IPS (`IPS_L7_GUARD_REQ = 0x0400` или `IPS_DEEP_DPI_REQ = 0x0800`, для `East-West`/AD — `IPS_NO_FASTPATH = 0x2000`) и `qos_class_id` (`0x00FF0000`) в `ct mark`, а в 128-битный **`ct label`** записывается пара `(rule_uid, rule_gen)` → `accept` (переход к `ips_forward`);<br>**6)** `default drop` + сэмплированный `nfnetlink_log`. |
| `ips_forward` (`forward`, `5`, `accept`) | **Обязательная inline-инспекция IPS (`new` и `established` обоих направлений):**<br>**1)** Если `(ct mark & 0x0C00) == 0` (правило без IPS) либо `((ct mark & 0x1000) != 0 && (ct mark & 0x2000) == 0)` (подтверждён валидный `IPS_BYPASS` при отсутствии запрета `IPS_NO_FASTPATH`) → мгновенный `accept` без копирования в userspace *(при этом бит `0x80000000` в `meta mark` равен `0`, поэтому `ips_mark_commit` не трогает `ct mark`!)*;<br>**2)** Строго перед отправкой пакета в `NFQUEUE` копирует текущие биты IPS из `ct mark` в `meta mark` **и взводит пакетный сторожевой бит `IPS_VERDICT_PENDING` (`0x80000000`)**: `meta mark set (meta mark & 0x7fff03ff) \| (ct mark & 0x0000fc00) \| 0x80000000`;<br>**3)** По флагу `IPS_L7_GUARD_REQ` (`0x0400`) направляет пакет в `queue flags fanout to <Q_L7_GUARD>` (**`firewall-l7-guard`**, 100% Rust), а по флагу `IPS_DEEP_DPI_REQ` (`0x0800`) — в `queue flags fanout to <Q_SURICATA>` (**`Suricata 8+`**); `firewall-l7-guard` и `Suricata` сохраняют бит `0x80000000` в маске вердикта `nfq_set_verdict2`; опция `bypass` в строгом профиле **выключена** (`fail-closed`). |
| `ips_mark_commit` (`forward`, `10`, `accept`) | **Защищённая фиксация вердикта `NFQ_VERDICT_MARK` из `skb->mark` в `ct->mark` без затирания bypass-потоков:**<br>**1)** **Защита от сброса `IPS_BYPASS`:** первым правилом проверяется сторожевой бит **`meta mark & 0x80000000 == 0 accept`** — пакеты потоков без IPS или уже получивших `IPS_BYPASS` (пропущенные на шаге 1 `ips_forward` с нулевым `meta mark & 0x0000fc00`) мгновенно выходят из цепочки и **никогда не перезаписывают `ct mark` нулями**;<br>**2)** Если пакет вернулся из `NFQUEUE` (`meta mark & 0x80000000 != 0`) и в `ct mark` установлен `IPS_NO_FASTPATH` (`0x2000`), бит `IPS_BYPASS` (`0x1000`) принудительно очищается (`meta mark & 0x0000ec00`);<br>**3)** Выполняется `ct mark set (ct mark & 0xffff03ff) \| (meta mark & 0x0000fc00)` (сохраняя биты `Multi-WAN PBR` `0x03FF`, `QoS` `0x00FF0000` и `0x7F000000`) и очищается пакетный `meta mark` от битов IPS и сторожевого флага (`meta mark set ct mark & 0x00ff03ff`). |
| `mangle_output` (`type route`, `output`, `-150`, `accept`) | **Симметрия локальных ответов и исходящий Multi-WAN PBR шлюза:** цепочка `type route` (вызывает `ip_route_me_harder`/`ip6_route_me_harder`). **Первым правилом исключает `lo`, `vrf-mgmt`, `vrf-telemetry` и `@vrf_slave_ifaces`** (чтобы двойной проход `l3mdev` никогда не переназначал метки сокетов `vrf-mgmt`/`vrf-telemetry`). Для `ct direction reply` с флагом `FLOW_ORIGIN_WAN` восстанавливает `meta mark` (`wan_mark_id \| ROUTE_STRICT_OVERRIDE`), а для локально инициируемых соединений шлюза в `default` VRF (`Unbound`, `WireGuard` с `IFLA_WG_FWMARK`, `ct state new` / `ct direction original`; `chrony + NTS` работает в изолированном `vrf-mgmt`) назначает и восстанавливает `wan_mark_id` активной WAN-группы. |
| `nat_postrouting` (`postrouting`, `100`, `accept`) | Исходящий Multi-WAN `SNAT` через `oif`/`oifname vmap` (`interface_ip` → `@iface_addr_<wan>`, `static_ip`, `static_pool`, stateful IPv6 `snat ip6 prefix to` или явный `none`), **явный `SNAT` внешнего UDP-порта локального сокета `WireGuard` на `floating_vip` выходного WAN** (исключает отправку handshake с первичного `node_address` в HA) и **односегментный Hairpin `SNAT`**: явные по-влановые правила для пар `(iif = V, oif = V)` с `ct status dnat` → `snat ip to <vlan_gateway_ip>`. |
| `filter_output` (`output`, `0`, `drop`) | Строгий порядок стадий:<br>**1)** **`oif lo accept`**;<br>**2)** **Ролевой допуск `untracked` `ICMPv6 NDP` и `MLD`/`IGMP` ДО `ct state invalid`** (`nd-neighbor-solicit (135)` и `nd-neighbor-advert (136)` с `hoplimit == 255`, `code == 0`; `nd-router-solicit (133)` только на WAN; `nd-router-advert (134)` **строго** на внутренних `@ipv6_ra_server_ifaces`; `drop` `nd-redirect (137)` и отчёты `MLDv2`/`IGMP` с `hoplimit`/`ttl == 1`);<br>**3)** молчаливый `drop` на `ct state invalid` → `ct state established,related accept`;<br>**4)** исходящая политика самого устройства (`DHCPv4/v6`, `Unbound DNS`, `chrony NTS`, `firewall-ti-ingestor`, `firewall-update`, `Push-Only` релей в `vrf-telemetry`, `VPN`, `BIRD 2` `BGP`/`OSPF`/`BFD` и изолированные health-check пробы `firewall-wan-monitor`) → `default drop`. |

Эталонный пролог компилятора для `raw_prerouting`, `raw_output`, `filter_input`, `filter_output`, а также связки `ips_forward` + `ips_mark_commit`:

```nft
chain raw_prerouting {
    type filter hook prerouting priority raw; policy accept;

    # 1. Loopback без нагрузки на conntrack + двусторонний анти-спуфинг loopback
    iif lo notrack accept
    ip saddr 127.0.0.0/8 drop
    ip daddr 127.0.0.0/8 drop
    ip6 saddr { ::1, ::ffff:127.0.0.0/104 } drop
    ip6 daddr { ::1, ::ffff:127.0.0.0/104 } drop

    # 2. [Профиль P2 VRF] Привязка ct zone и по slave-портам (Pass 1), и по VRF master (Pass 2)
    # ct zone set iif map @vrf_iface_to_zone

    # 3. Защита от LAND-атак (исключая master-устройства VRF l3mdev)
    meta iifkind != "vrf" ip saddr == ip daddr drop
    meta iifkind != "vrf" ip6 saddr == ip6 daddr drop

    # 4. Аварийный глобальный EDL deny СТРОГО ДО любых WAN bootstrap-исключений!
    ip saddr @edl_deny_v4 drop
    ip6 saddr @edl_deny_v6 drop

    # 5. Нетерминирующие локальные bootstrap-исключения ДО Fullbogons (через subchain без обхода дальнейших правил raw_prerouting!)
    iifname @wan_bogon_strict_ifaces jump check_wan_bogons
}

chain check_wan_bogons {
    # Разрешаем локально адресованные DHCP/NDP/MLD, но НЕ пропускаем транзитный спуфинг с sport 67 dport 68!
    iif @dhcp4_client_ifaces fib daddr type { local, broadcast } udp sport 67 udp dport 68 return
    iifname @wan_slaac_ifaces ip6 hoplimit 255 icmpv6 type nd-router-advert icmpv6 code 0 return
    ip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } icmpv6 code 0 return
    ip6 saddr { ::, fe80::/10 } ip6 hoplimit 1 icmpv6 type { mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report } return
    iif @dhcp6_ifaces ip6 saddr fe80::/10 ip6 daddr { fe80::/10, ff02::1:2 } udp dport { 546, 547 } return
    ip saddr @fullbogons_v4 drop
    ip6 saddr @fullbogons_v6 drop
}

chain raw_output {
    type filter hook output priority raw; policy accept;
    oif lo notrack accept
    # [Профиль P2 VRF]: ct zone set oif map @vrf_iface_to_zone
}

chain filter_input {
    type filter hook input priority filter; policy drop;

    iif lo accept
    ip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } icmpv6 code 0 accept
    iif @ipv6_ra_server_ifaces ip6 hoplimit 255 icmpv6 type nd-router-solicit icmpv6 code 0 accept
    iifname @wan_slaac_ifaces ip6 hoplimit 255 icmpv6 type nd-router-advert icmpv6 code 0 accept
    icmpv6 type { nd-router-advert, nd-redirect } drop
    ip6 saddr { ::, fe80::/10 } ip6 hoplimit 1 icmpv6 type { mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report } accept

    ip daddr @vip_input_drop_v4 drop
    ip6 daddr @vip_input_drop_v6 drop
    # Раздельный допуск и защита контура управления в vrf-mgmt (включая пару {old_port, new_port} при Dual-Bind Commit-Confirm):
    # iif "vrf-mgmt" meta sdif @mgmt_slave_ifaces ip saddr @mgmt_web_allowed_v4 tcp dport @mgmt_web_ports tcp flags & (fin|syn|rst|ack) == syn ct state new meter mgmt_web_rl_v4 { ip saddr limit rate 20/minute burst 10 packets } accept
    # iif "vrf-mgmt" meta sdif @mgmt_slave_ifaces ip6 saddr @mgmt_web_allowed_v6 tcp dport @mgmt_web_ports tcp flags & (fin|syn|rst|ack) == syn ct state new meter mgmt_web_rl_v6 { ip6 saddr limit rate 20/minute burst 10 packets } accept
    # iif "vrf-mgmt" meta sdif @mgmt_slave_ifaces ip saddr @mgmt_ssh_allowed_v4 tcp dport @mgmt_ssh_ports tcp flags & (fin|syn|rst|ack) == syn ct state new meter mgmt_ssh_rl_v4 { ip saddr limit rate 6/minute burst 4 packets } accept
    # iif "vrf-mgmt" meta sdif @mgmt_slave_ifaces ip6 saddr @mgmt_ssh_allowed_v6 tcp dport @mgmt_ssh_ports tcp flags & (fin|syn|rst|ack) == syn ct state new meter mgmt_ssh_rl_v6 { ip6 saddr limit rate 6/minute burst 4 packets } accept
    # (@mgmt_web_ports по умолчанию { 8443 }; @mgmt_ssh_ports пуст при ssh.mode == disabled, иначе настраиваемый порт [по умолчанию 22])
    # далее: INPUT synproxy -> ct state invalid drop -> pre-established bans -> ct state established,related accept -> остальные сервисы
}

chain ips_forward {
    type filter hook forward priority 5; policy accept;

    # Потоки без IPS или с подтверждённым IPS_BYPASS (без IPS_NO_FASTPATH) выходят сразу (бит 0x80000000 = 0!)
    ct mark & 0x00000c00 == 0 accept
    ct mark & 0x00003000 == 0x00001000 accept

    # Копируем биты IPS в meta mark и взводим сторожевой бит IPS_VERDICT_PENDING (0x80000000)
    meta mark set (meta mark & 0x7fff03ff) | (ct mark & 0x0000fc00) | 0x80000000
    ct mark & 0x00000400 != 0 queue flags fanout to 0-3
    ct mark & 0x00000800 != 0 queue flags fanout to 4-7
}

chain ips_mark_commit {
    type filter hook forward priority 10; policy accept;

    # Критично: пакеты, не проходившие NFQUEUE в этом цикле, НЕ затирают ct mark!
    meta mark & 0x80000000 == 0 accept

    # Запрет выдачи IPS_BYPASS (0x1000) для потоков с ядерным флагом IPS_NO_FASTPATH (0x2000)
    ct mark & 0x00002000 != 0 meta mark set meta mark & 0xffffefff

    ct mark set (ct mark & 0xffff03ff) | (meta mark & 0x0000fc00)
    meta mark set ct mark & 0x00ff03ff
}

chain filter_output {
    type filter hook output priority filter; policy drop;

    oif lo accept
    ip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } icmpv6 code 0 accept
    oifname @wan_ipv6_ifaces ip6 hoplimit 255 icmpv6 type nd-router-solicit icmpv6 code 0 accept
    oif @ipv6_ra_server_ifaces ip6 hoplimit 255 icmpv6 type nd-router-advert icmpv6 code 0 accept
    icmpv6 type { nd-router-advert, nd-redirect } drop
    ip6 hoplimit 1 icmpv6 type { mld-listener-report, mld-listener-done, mld2-listener-report } accept
    ip ttl 1 ip protocol igmp accept
    # далее: ct state invalid drop -> ct state established,related accept -> исходящая политика шлюза
}
```

### Модель Multi-WAN, ручной маршрутизации и Policy-Based Routing (PBR)

Для корпоративных сетей с несколькими внешними каналами (например, 1–2 интернет-аплинка в режиме `Active/Standby` или `Load Sharing` и 1 выделенный канал `Voice/SIP` или `MPLS/VPN`, привязанный к конкретной внутренней подсети/VLAN) вводится единый декларативный слой **`routing`** (`gateways`, `gateway_groups`, `static_routes`, `pbr_rules`), управляемый `firewall-privileged` исключительно через **`rtnetlink`** (Zero-Shell) и синхронизируемый с `table inet firewall`.

#### Архитектурные инварианты Multi-WAN и PBR

1. **Зоны и Defense in Depth (`PBR ≠ ACL`).** Интернет-каналы (`wan0`, `pppoe0`) объединяются в зону `wan-inet` (`role: external`, `bogons_filter: strict`), а специализированные каналы (`Voice/SIP`, `MPLS`, партнёрские стыки) выносятся в отдельную зону (`role: external_dedicated`, например `wan-voice`) с индивидуальным `bogons_filter: none` (так как операторские SIP-каналы часто используют `RFC1918` или `CGNAT 100.64.0.0/10`). PBR определяет *маршрут выхода*, но **никогда не открывает доступ**: межзонный `FORWARD` ACL (`voice-lan → wan-voice`) физически блокирует утечку голоса в `wan-inet` даже при сбое таблиц маршрутизации.
2. **Active/Standby vs Load Sharing (честная сетевая семантика).**
   - `mode: failover` — приоритетный выбор по `tier` (`tier 1 → tier 2`) с настраиваемой политикой возврата (`failback: auto | manual`).
   - `mode: load_balance` — взвешенное (`weight`) per-flow распределение по всем активным каналам группы с автоматическим failover при отказе любого из них. Суммарная пропускная способность сети складывается (например, `100 + 100 ≈ 200 Мбит/с` на множестве параллельных потоков), но **одно отдельное TCP/UDP-соединение** ограничено полосой одного WAN из-за разных публичных IP-адресов (`SNAT`).
   - **Режим `sticky`:** по умолчанию `sticky: src_dst` (`jhash(saddr, daddr)` — клиент стабильно выходит с одного WAN на конкретный сайт/банк/OAuth, не ломая сессию, но распределяется между WAN при обращении к разным назначениям); опциональный `sticky: five_tuple` максимизирует утилизацию на многопоточных загрузках за счёт риска для IP-привязанных сессий.
3. **Защита выделенных каналов от утечки (`on_all_down: blackhole`).** Для выделенных каналов (`Voice/SIP`, банк-клиент, MPLS) при отказе шлюза группа обязана переводиться в **`blackhole`**, а не проваливаться в `default` таблицы `main`. Кроме обновления динамической карты `@pbr_group_targets` → `0xFE` (`table_blackhole`), агент через `rtnetlink` заменяет `default` в персональной таблице упавшего шлюза (`table_<N>`) на `blackhole default`, чтобы уже установленные сессии со старым `ct mark` не утекли через интернет-WAN с неверным `SNAT`.
4. **Единая 32-битная битовая раскладка `ct mark` / `meta mark`.** Чтобы `Multi-WAN PBR`, двухконтурный `IPS` (`firewall-l7-guard` + `Suricata`) и `QoS (Linux TC)` не перезатирали метки друг друга, все подсистемы обязаны работать строго через непересекающиеся битовые маски (а перенос вердикта `NFQ_VERDICT_MARK` из `skb->mark` в `ct->mark` выполняется исключительно в отдельной цепочке `ips_mark_commit` на `priority 10` при взведённом пакетном бите `0x80000000` `IPS_VERDICT_PENDING`):

| Биты | Маска | Назначение |
|---|---|---|
| `0..7` | `0x000000FF` | `wan_mark_id` (`1..250` — ID шлюза; `0xFE` — `BLACKHOLE`; `0x00` — не задан) |
| `8` | `0x00000100` | `FLOW_ORIGIN_WAN` (`1` = входящий поток с WAN; `0` = исходящий PBR-поток изнутри) |
| `9` | `0x00000200` | `ROUTE_STRICT_OVERRIDE` (`1` = обход `main suppress_prefixlength 0` для симметрии WAN-ответов и override-PBR) |
| `10..15` | `0x0000FC00` | Флаги двухконтурного `IPS` (`mark-mask: 0x0000FC00`): `0x0400` — `IPS_L7_GUARD_REQ` (`firewall-l7-guard`), `0x0800` — `IPS_DEEP_DPI_REQ` (`Suricata 8+`), `0x1000` — `IPS_BYPASS` (подтверждён валидный крипто-хендшейк + `ALPN`), `0x2000` — `IPS_NO_FASTPATH` (ядерный запрет bypass и `@fastpath` для `East-West`/AD), `0xC000` — селектор подпрофиля (`0..3`) |
| `16..23` | `0x00FF0000` | `qos_class_id` (классификация `Linux TC` / приоритет VoIP и control-plane `BGP`/`OSPF`/`BFD`) |
| `24..30` | `0x7F000000` | Зарезервировано (`revoke`, трассировка, теги меж-VRF политик; сама изоляция состояний `P2 VRF` использует нативное 16-битное поле `ct zone` ядра Linux, не расходуя биты `ct mark`) |
| `31` | `0x80000000` | **`IPS_VERDICT_PENDING` (только в пакетном `meta mark`!)** — сторожевой бит прохождения через `NFQUEUE` в текущем пакете; блокирует ложное затирание `ct mark` нулями в `ips_mark_commit` для bypass-потоков и очищается сразу после коммита |

   **Контракт 128-битного `ct label` (`CTA_LABELS`) для немедленного отзыва ACL и расписаний (`F-01`):** помимо `ct mark`, при `ct state new` компилятор записывает в `ct label` (неконфликтное 128-битное поле `nf_conntrack`) пару **`(rule_uid: u32, rule_gen: u32)`** (биты `0..63`; `64..127` зарезервированы). При удалении/сужении ACL-правила, изменении состава связанных `objects` или закрытии окна `schedule` с `revoke_mode: immediate` инкрементируется `rule_gen` (либо `rule_uid/rule_gen` попадает в сет `@revoked_rule_gens`, проверяемый в Стадии 3 `filter_forward` до `established`), а `firewall-privileged` синхронно выполняет `IPCTNL_MSG_CT_DELETE` по совпадению `CTA_LABELS`, немедленно разрывая в том числе выгруженные в `nf_flowtable` сессии.

5. **Семиуровневая таблица `ip rule` (RPDB через `rtnetlink`) с раздельной изоляцией `vrf-mgmt`, `vrf-telemetry` и защитой `local`:**

| Приоритет | Правило `rtnetlink` (`ip rule`) | Назначение и гарантии |
|---|---|---|
| `0` *(или `160` в `P2 VRF`)* | `from all lookup local` | Локальные адреса самого устройства (`INPUT`). В базовом профиле `P0/P1` стоит на `pref 0`. В профиле `P2 Multi-Tenant VRF` с перекрывающимися адресами переносится строго на **`pref 160`** — сразу после `pref 150 l3mdev`, но **строго ДО правил Multi-WAN PBR (`pref 200..500`)**, чтобы локальный `INPUT`-трафик `default` VRF никогда не утаскивался PBR-правилами обратно в WAN! |
| `100` | `iif vrf-mgmt lookup 250` / `oif vrf-mgmt lookup 250` (`l3mdev`) | Изолированный **`Management VRF` (`vrf-mgmt`, `table_mgmt = 250`)** для `Admin API`, `Break-Glass SSH`, `OIDC/SSF/Posture Pull`, `chrony NTS` и `firewall-update`. В `table 250` обязателен замыкающий `unreachable default metric 4278198272`. |
| `105` | `iif vrf-telemetry lookup 251` / `oif vrf-telemetry lookup 251` (`l3mdev`) | Выделенный **`Telemetry VRF` (`vrf-telemetry`, `table_telemetry = 251`)** исключительно для исходящего `Push-Only` экспорта телеметрии на недоверенный релей `Companion VM` (и `ERSPAN`), физически отделённый от `vrf-mgmt` (`table 250`) и транзитного `main`. В `table 251` также обязателен `unreachable default metric 4278198272`. |
| `110..150` | `[Профиль P2 VRF]` per-VRF local/connected (`suppress_prefixlength 0`) → scoped per-VRF PBR → `pref 150: from all l3mdev` | Изолированная маршрутизация тенантных VRF (`tables 1000..1999`); connected/local-маршруты внутри VRF всегда проверяются до per-VRF PBR, а каждый VRF заканчивается `unreachable default metric 4278198272`. |
| `200` | `fwmark (0x200 \| N) / 0x2FF lookup table_<N>` | Высший приоритет `default` VRF: симметрия ответов на входящие соединения с WAN (`FORWARD DNAT` и `OUTPUT` через `mangle_output type route`) и явные PBR-правила с `bypass_local_routes: false`. |
| `300` | `from all lookup main suppress_prefixlength 0` | Все connected VLAN, ручные `static_routes` (`/24`, `/32`), VPN-подсети и динамические маршруты `BIRD 2` (`OSPF`/`BGP`) в `default` VRF, **кроме `0.0.0.0/0` / `::/0`**, срабатывают здесь. Обычный PBR (`bypass_local_routes: true`) физически не способен утащить межвлановый трафик в WAN. |
| `400` | `fwmark N / 0x0FF lookup table_<N>`<br>`fwmark 0xFE / 0x0FF lookup table_blackhole` | Основной исходящий PBR (`bypass_local_routes: true`) в `default` VRF. Таблица `table_blackhole` содержит только `blackhole default`. |
| `500` | `from all lookup main` | Системный `default` для трафика `default` VRF, не совпавшего ни с одним PBR (либо `blackhole` в строгом fail-closed режиме). |

6. **Изоляция health-check, владение `main`/`BIRD 2`, `conntrack`/`nf_flowtable`, `HA` и `IPv6`:**
   - **Изолированные пробы:** health-check демон открывает сокеты строго с **`SO_BINDTODEVICE` + `SO_MARK = (wan_id | ROUTE_STRICT_OVERRIDE)`**. Это позволяет проверять одинаковые внешние цели (`1.1.1.1`) независимо по каждому WAN без засорения таблицы `main` `/32`-маршрутами и без ложноположительного прохождения пробы через соседний WAN.
   - **Монопольное управление маршрутами и защита RPDB:** `DHCP`- и `PPPoE`-клиентам запрещено напрямую писать `default route` в `main` — они передают параметры шлюза в `firewall-privileged`, который атомарно обновляет `table_<N>` через `rtnetlink`. Все маршруты агента помечаются выделенным протоколом `RTPROT_FIREWALL` (`186`); **`BIRD 2`** работает только в `main` (и в явно разрешённых тенантных VRF в `P2`) со своим `RTPROT_BIRD` и технически лишён возможности модифицировать `ip rule` (`RTM_NEWRULE`/`RTM_DELRULE` заблокированы/откатываются Reconciler-ом), `table_mgmt (250)`, `table_telemetry (251)` и таблицы `100..199`.
   - **Точный сброс состояний при падении и возврате WAN (`flush_states_on_down` / `flush_states_on_recover`):** при падении канала (`down`) агент синхронно удаляет записи с `ct mark & 0xFF == dead_wan_id` одновременно из `conntrack` и `nf_flowtable`; при **восстановлении** основного канала (`recover` в группе с `failback: auto`) агент удаляет долгоживущие `UDP`/`SIP`/`WireGuard` состояния, несущие **`mark_id` нижестоящих резервных шлюзов этой же `gateway_group`** (а не `recovered_wan_id`, на котором во время аварии было `0` сессий!), гарантируя немедленный возврат голосовых и туннельных потоков на основной канал. Для VoIP все ядерные SIP ALG helpers отключены (`alg_helper: none` в объектах сервисов, модули `nf_conntrack_sip`/`nf_nat_sip` выгружены).
   - **IPv6 Multi-WAN:** поддерживаются два явных профиля: `SADR` (маршрутизация по source-префиксу провайдера без NAT) либо внутренний `ULA` + **stateful трансляция префиксов IPv6 в `nftables`** (`snat ip6 prefix to` / `dnat ip6 prefix to`, опирающаяся на `conntrack`) на границе каждого WAN по той же `ct mark` / `oif` схеме.

#### Канонический пример декларативной схемы (`routing` + `wan-inet` + выделенный `wan-voice`)

```yaml
zones:
  - name: wan-inet
    role: external
    default_intra_zone: deny
    bogons_filter: strict
  - name: wan-voice
    role: external_dedicated
    default_intra_zone: deny
    bogons_filter: none                       # операторский SIP может быть в RFC1918 / CGNAT
  - name: corp-lan
    role: internal
    default_intra_zone: deny
  - name: voice-lan
    role: internal
    default_intra_zone: deny

routing:
  gateways:
    - id: gw-isp1
      interface: wan0                         # в зоне wan-inet
      family: ipv4
      nexthop: "203.0.113.1"
      table_id: 101
      mark_id: 1
      health_check:
        targets: ["1.1.1.1", "9.9.9.9"]
        method: icmp_and_tcp                  # SO_BINDTODEVICE + SO_MARK
        interval_ms: 1000
        down_threshold: 3
        up_threshold: 5
        flush_states_on_down: all
        flush_states_on_recover: udp

    - id: gw-isp2
      interface: pppoe0                       # в зоне wan-inet
      family: ipv4
      nexthop: dynamic                        # обновляется через rtnetlink, не трогая main
      table_id: 102
      mark_id: 2
      health_check:
        targets: ["1.1.1.1", "8.8.8.8"]
        method: icmp_and_tcp
        interval_ms: 1000
        down_threshold: 3
        up_threshold: 5
        flush_states_on_down: all

    - id: gw-voice
      interface: bond0.300                    # выделенный провайдерский VLAN в зоне wan-voice
      family: ipv4
      nexthop: "100.64.10.1"
      table_id: 103
      mark_id: 3
      health_check:
        targets: ["198.51.100.10"]            # SIP-шлюз оператора
        method: icmp_or_sip_options
        interval_ms: 500
        down_threshold: 3
        up_threshold: 5
        flush_states_on_down: all

  gateway_groups:
    - id: grp-inet-failover                   # Active/Standby (корпоративный трафик)
      mode: failover
      failback: auto
      members:
        - { gateway: gw-isp1, tier: 1 }
        - { gateway: gw-isp2, tier: 2 }
      on_all_down: blackhole

    - id: grp-inet-lb                         # Load Sharing 100+100 (per-flow) + авто-failover
      mode: load_balance
      sticky: src_dst                         # src_dst | five_tuple
      members:
        - { gateway: gw-isp1, tier: 1, weight: 50 }
        - { gateway: gw-isp2, tier: 1, weight: 50 }
      on_all_down: blackhole

    - id: grp-voice-strict                    # Выделенный Voice: строгий fail-closed
      mode: failover
      members:
        - { gateway: gw-voice, tier: 1 }
      on_all_down: blackhole

  static_routes:
    - id: route-sip-operator
      family: ipv4
      destination: "198.51.100.0/24"
      gateway: gw-voice
      metric: 100
      on_gateway_down: blackhole

  pbr_rules:                                  # строгий first-match
    - id: pbr-voice-vlan-to-voice-wan
      family: ipv4
      ingress_zone: voice-lan
      source: "10.50.0.0/24"
      destination: any
      bypass_local_routes: true               # доступ к локальному PBX/DNS/AD остаётся в main
      target_group: grp-voice-strict
      dscp_set: ef

    - id: pbr-pbx-sip-to-voice-wan
      family: ipv4
      ingress_zone: corp-lan
      source: "10.100.0.50/32"
      protocol: udp
      destination_ports: [5060, "10000-20000"]
      bypass_local_routes: true
      target_group: grp-voice-strict

    - id: pbr-corp-inet-failover
      family: ipv4
      ingress_zone: corp-lan
      source: "10.100.0.0/24"
      bypass_local_routes: true
      target_group: grp-inet-failover

nat:
  snat:
    - id: snat-voice-sip
      ingress_zones: [voice-lan, corp-lan]
      egress_zone: wan-voice
      egress_interface: bond0.300
      family: ipv4
      mode: static_ip                         # или mode: none для маршрутизируемого MPLS/SIP
      translate_to: "100.64.10.2"

    - id: snat-inet-all
      ingress_zones: [corp-lan, tenant-dmz]
      egress_zone: wan-inet
      family: ipv4
      mode: interface_ip                      # oif vmap -> @iface_addr_<wan>
```

#### Обязательная кросс-валидация (`PBR ↔ Routing ↔ Zone ↔ ACL ↔ SNAT`)

До публикации валидатор отклоняет (или блокирует в `strict`-режиме) конфигурацию при следующих нарушениях:
- **Конфликт ресурсов ядра:** дублирующиеся `table_id` (вне разрешённого диапазона `100..199`) или `mark_id` (`1..250`, за исключением зарезервированного `0xFE` под `blackhole`), а также привязка `gateway.interface` к `slave`-порту `bond` или несуществующему интерфейсу `Interface DAG`.
- **Затенение `pbr_rules`:** полностью перекрытое предыдущим правилом PBR-правило выявляется до компиляции (аналогично анализу затенения ACL).
- **Разрыв `PBR ↔ ACL ↔ SNAT`:** если `pbr_rule` направляет `source` из `ingress_zone` в `target_group`, валидатор проверяет наличие согласованного `FORWARD`-правила для целевых `egress_zone`/`egress_interface` (предупреждение о «недостижимом PBR») и наличие явной `nat.snat`-политики (`interface_ip` / `static_ip` / `static_pool` / `none`) для каждого шлюза группы.
- **Утечка выделенной зоны:** попытка включить шлюз зоны `role: external_dedicated` и интернет-шлюз `role: external` в одну `gateway_group` без явного флага `allow_cross_zone_failover: true` отклоняется.
- **Атомарный откат:** при сбое применения или истечении таймера `commit-confirm` откат синхронно восстанавливает `nftables`, `ip rule` (RPDB), таблицы `table_<N>` и `static_routes` через `rtnetlink`.

### Модель динамической маршрутизации (`BIRD 2`: `BGP`, `OSPF`, `BFD`), `BGP Hardening`, `vrf-mgmt` / `vrf-telemetry` и контракт `P2 VRF-Lite`

Корпоративный и ЦОД-фаервол обязан полноценно интегрироваться в L3-инфраструктуру (стыки с 2+ ISP при собственной AS, L3 Spine-Leaf фабрики с ToR-коммутаторами, гибридные облака, маршрутизируемые VPN и сегменты с перекрывающимися `RFC1918`-адресами), **не превращаясь при этом в операторский PE/P/BNG-маршрутизатор**.

#### Границы продукта (Enterprise/DC Firewall vs ISP Core Router) и выбор движка (`BIRD 2`)

В качестве движка динамической маршрутизации вместо тяжёлого пакета `FRR` выбран **`BIRD 2` (`bird2 2.17+` в Debian 13 `trixie`)**, скрытый за типизированным адаптером в `crates/firewall-services`:
1. **Минимальный TCB и `0` Python на шлюзе:** кодовая база `BIRD 2` примерно в `8×` компактнее `FRR`, не требует интерпретатора Python 3 для атомарного применения изменений (в отличие от `frr-reload.py`) и не зависит от незавершённого YANG/gRPC-покрытия `bgpd`;
2. **Атомарное `Zero-Shell` управление через UNIX-сокет:** `firewall-services` компилирует типизированный Rust AST в канонический конфиг в памяти/tmpfs и выполняет двухфазную транзакцию напрямую через локальный сокет `/run/bird/bird.ctl`: сначала **`configure check`**, и только при `0` синтаксических/семантических ошибок — бесшовный **`configure`** без рестарта сессий и без `/bin/sh`;
3. **Нативный `TCP-AO` (RFC 5925) и VRF-aware `RPKI-RTR`:** `BIRD 2` в связке со своей воспроизводимой сборкой ядра Linux 6.12 LTS в UKI (собранной с **`CONFIG_TCP_AO=y`**, так как в стоковом пакете Debian 13 эта `bool`-опция может быть отключена) поддерживает криптографическую аутентификацию сессий **`authentication ao`** (`algorithm hmac sha256`), роли **`local role customer` (RFC 9234 OTC)** и прямой протокол `rpki` с привязкой к `vrf "vrf-mgmt"`;
4. **Жёсткая песочница и защита RPDB:** `bird` работает под непривилегированным пользователем в `systemd` + `seccomp-bpf` + `AppArmor` sandbox (`NoNewPrivileges=yes`, `ProtectSystem=strict`, только `CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE`, `CAP_NET_RAW`, причём `seccomp-bpf` фильтрует `socket(AF_NETLINK, *, protocol)` и разрешает **строго `NETLINK_ROUTE`**, блокируя `NETLINK_NETFILTER` с `EPERM`; аналогично для `strongSwan` разрешён только `NETLINK_XFRM`), пишет маршруты исключительно со своим `RTPROT_BIRD` в таблицу `main` (и явно разрешённые `P2` VRF) и лишён права менять `nftables`, `ip rule` (`RTM_NEWRULE`/`RTM_DELRULE` контролируются Reconciler-ом), `table 250` (`vrf-mgmt`), `table 251` (`vrf-telemetry`) и таблицы `100..199`.

| Категория | Протокол / технология | Статус | Назначение и границы на Firewall |
|---|---|---|---|
| **Базовые системные VRF** | **`Management VRF` (`vrf-mgmt`, `table 250`)** и **`Telemetry VRF` (`vrf-telemetry`, `table 251`)** | `P0/P1` | Раздельная изоляция управления (`Admin API`, `Break-Glass SSH`, `IdP/SSF/Posture Pull`, `chrony NTS`) и одностороннего релея телеметрии (`Companion VM`, `ERSPAN`) друг от друга и от транзитного `main`. |
| **Базовый Dynamic Routing** | **`BGP-4 / MP-BGP`** (IPv4 + IPv6, Default + Partial View) | `P1` | Стык с 2+ ISP, динамический VPN (`WireGuard`/`VTI`), L3 HA (`Loopback /32, /128 VIP`), строгий `BGP Hardening Baseline` (`authentication ao`, `OTC`, `RPKI-RTR`). |
| **Базовый Dynamic Routing** | **`OSPFv2` / `OSPFv3`** | `P1` | Транзитные L3-стыки с ядром кампуса/ЦОД и маршрутизируемые туннели (`VTI`/`GRE`), режим `stub yes` по умолчанию для всех остальных подсетей. |
| **Базовый Dynamic Routing** | **`BFD`** (RFC 5880/5881) | `P1` | Детектор «тихих» отказов линка за L2-транспортом (`150–300 мс`) для `BGP`, `OSPF` и `static_routes`. |
| **Базовый Dynamic Routing** | **`ECMP` (L4 hash)** и **`SD-WAN-lite`** | `P1` | `fib_multipath_hash_policy = 1` в рамках одного `Active`-узла; маршрутизируемый VPN (`WG`/`VTI`) + `BGP`/`BFD` + SLA-пробы поверх PBR. |
| **Security Routing** | **`BGP RTBH`** (RFC 5635) и **`BGP FlowSpec`** (RFC 8955/8956) | `P1` (originator) / `P2` (receiver) | Авто-сигнализация провайдеру/скрабберу при DDoS: `RTBH` (`/32` blackhole) и `FlowSpec` строго под контролем `Policy Guard` + `Never-Block Allowlist`. |
| **Мультитенантность** | **`Multi-Tenant VRF-Lite`** (`l3mdev` + `ct zones`) | `P2` | Перекрывающиеся подсети (`M&A`, MSSP, `OT/SCADA`) с привязкой `iif/oif map @vrf_iface_to_zone`, `pref 160 local` и контролируемым inter-VRF route leaking. |
| **Операторские расширения (`Out-of-Core`)** | `BGP EVPN Type-5`, `NAT64`/`DNS64`, `PIM-SM/SSM`, `MACsec`, `GENEVE`, `IS-IS` | Вынесены | Описаны в [future_extensions_architecture.md](future_extensions_architecture.md); не входят в базовый образ шлюза. |
| **Явный Out-of-Scope (запрещено)** | **`MPLS`** (`LDP`/`RSVP-TE`/`L3VPN`), **`SR-MPLS`/`SRv6`**, **`Full View BGP`** (1M+ маршрутов), **`PPPoE BRAS/BNG`**, **`RIP`/`EIGRP`** | **Запрещено** | Задача специализированных PE/P/BNG-маршрутизаторов (ASIC / DPDK); несовместимо с профилем памяти stateful NGFW + IPS. |

#### Обязательные инварианты безопасности и эксплуатации (`BIRD 2` Hardening)

1. **BGP Default-Deny и защита от Route Leaks / Hijacks / OOM:**
   - **RFC 8212 (`default-deny` фильтров импорта/экспорта):** любой eBGP-протокол в `BIRD 2` без явных `import where ...` и `export where ...` компилируется с `import none; export none;`.
   - **`RPKI ROV` (RFC 6811 / `protocol rpki`):** входящие eBGP-префиксы проверяются функцией `roa_check()` против таблицы ROA (получаемой по `SSH` или через локальный mTLS-прокси `rtrtr` в `vrf "vrf-mgmt"`); маршруты `ROA_INVALID` отбрасываются (`rov_mode: strict`), при потере связи с валидатором кэш удерживается до `expire` (`stale_ttl`).
   - **RFC 9234 (`local role customer` / `OTC`):** для каждого eBGP-соседа задаётся явная роль (`customer` / `provider` / `peer`), физически блокирующая превращение корпоративного шлюза в транзитную AS между ISP1 и ISP2.
   - **Жёсткий `import limit`:** каждый BGP-канал обязан иметь лимит принимаемых префиксов (по умолчанию `import limit 10000 action restart` для IPv4 и `5000` для IPv6), защищающий ядро и `bird` от OOM при случайном сливе Full View провайдером.
2. **Защита транспортной сессии `BGP`, `OSPF` и `BFD`:**
   - Для single-hop `eBGP` и `BFD` обязателен **`GTSM` / TTL Security (RFC 5082)** (`ttl security on`, проверка `TTL / hoplimit == 255` в сокете и `filter_input`).
   - Для `BGP` используется нативный ядерный **`TCP-AO` (RFC 5925)** (`authentication ao`, `algorithm hmac sha256`, с плавной ротацией ключей по `RecvID`/`SendID`; legacy `TCP-MD5` допустим только по явному opt-in для старого оборудования ISP).
   - Для **`OSPFv2`/`OSPFv3`** по умолчанию все клиентские/серверные интерфейсы объявляются **`stub yes` (passive)** — активный обмен `Hello` разрешается **строго на выделенных транзитных L3 point-to-point VLAN/линках к ядру сети** (запуск активного OSPF в пользовательском VLAN вроде `corp-lan` отклоняется линтером!), с криптоаутентификацией `HMAC-SHA256` (OSPFv2) / IPsec-ESP (OSPFv3) и контролем совпадения `MTU`.
3. **Узкие правила `INPUT`/`OUTPUT` и приоритет Control-Plane в `QoS`:**
   - Компилятор автоматически создаёт узкие правила в `filter_input` и `filter_output` для `BGP` (`TCP/179`), `OSPF` (`meta l4proto 89`), `BFD` (`UDP/3784, 4784, 3785`) и `RPKI-RTR` строго для объявленных пиров/интерфейсов, маркируя пакеты наивысшим классом `QoS` (`qos_class_id = 4` / `CS6`).
4. **Контракт `ECMP` и `HA Active/Passive ↔ BIRD 2`:**
   - В L2-профиле `floating_vips` транзитные сессии `BIRD 2`, привязанные к `floating_vips`, активны на `Active`-узле (с `graceful restart on`, RFC 4724).
   - В L3-профиле ЦОД (`Loopback VIP` на `node_addresses`) оба узла держат сессии поднятыми для `RTO < 1 с`, но `Standby` анонсирует маршруты с `bgp_large_community` / **`Graceful Shutdown (65535:0)`** RFC 8326 + `bgp_path.prepend` (и `stub router yes` в OSPF), обеспечивая 100% симметрию `conntrack`.
5. **Безопасность `BGP RTBH` и `BGP FlowSpec`:** анонсы проходят через `Policy Guard` с принудительным вычитанием `Never-Block Allowlist`, `vrf-mgmt`, `vrf-telemetry`, `HA sync` и адресов самих BGP-пиров.

#### Контракт `vrf-mgmt` (`250`), `vrf-telemetry` (`251`) и `Multi-Tenant VRF-Lite` (`P2`)

1. **Системные VRF (`P0/P1`):**
   - **`vrf-mgmt` (`table_id: 250`, RPDB `pref 100`):** обслуживает исключительно `Management API`, `Break-Glass SSH`, прямой Pull из `IdP / Posture Authority`, `chrony + NTS`, `RPKI-RTR` и `S3 WORM` бэкапы (`forwarding = 0`, замыкающий `unreachable default metric 4278198272`).
   - **`vrf-telemetry` (`table_id: 251`, RPDB `pref 105`):** обслуживает исключительно однонаправленный `Push-Only` экспорт в недоверенный релей `Companion VM` и `ERSPAN` (`forwarding = 0`, замыкающий `unreachable default metric 4278198272`), полностью изолируя `Companion VM` от сети управления.
   - Параметры `tcp_l3mdev_accept = 0`, `udp_l3mdev_accept = 0`, `raw_l3mdev_accept = 0` блокируют пересечение сокетов между VRF.
2. **Инварианты `P2 Multi-Tenant VRF-Lite`:**
   - Каждому тенантному VRF (`vrf_id: 1..4095`, `table_id: 1000..1999`) в `raw_prerouting` и `raw_output` назначается `ct zone set iif/oif map @vrf_iface_to_zone` с обязательным покрытием **всех slave-интерфейсов VRF** (так как на Pass 1 `iif` указывает на физический/VLAN slave-порт!).
   - Правило `from all lookup local` ставится строго на **`pref 160`** (после `pref 150 l3mdev`, но **до** `pref 200..500` Multi-WAN PBR!), а внутри каждого VRF connected/local-маршруты проверяются до per-VRF PBR. Меж-VRF route leaking допускается только через явные правила `filter_forward`.

#### Канонический пример декларативной схемы (`vrfs` + `routing.dynamic` на `BIRD 2`)

```yaml
vrfs:
  - name: vrf-mgmt                            # P0/P1: изолированный контур управления
    role: management
    vrf_id: 250
    table_id: 250                             # RPDB pref 100 + forwarding=0 + unreachable default
    interfaces: ["mgmt0"]
    default_gateway: "192.168.250.1"
    fail_closed_unreachable: true

  - name: vrf-telemetry                       # P0/P1: изолированный контур Push-Only к Companion VM
    role: telemetry
    vrf_id: 251
    table_id: 251                             # RPDB pref 105 + forwarding=0 + unreachable default
    interfaces: ["tel0"]
    default_gateway: "10.251.0.1"
    fail_closed_unreachable: true

routing:
  dynamic:
    engine: bird2                             # /run/bird/bird.ctl (configure check -> configure), 0 Python
    vrf: default
    router_id: "10.255.0.1"                   # из lo1 (node_addresses)
    ecmp_l4_hash: true                        # fib_multipath_hash_policy=1 (IPv4/IPv6)

    bfd:
      profiles:
        - name: bfd-fast
          min_tx_ms: 100
          min_rx_ms: 100
          detect_multiplier: 3                # обнаружение отказа ~300 мс
          gtsm_ttl_255: true                  # авто-приоритет в QoS (CS6)

    rpki:
      enabled: true
      rov_mode: strict                        # drop ROA_INVALID
      stale_ttl_sec: 3600
      validators:
        - { address: "192.168.250.50", port: 8282, vrf: vrf-mgmt, transport: ssh_or_local_rtrtr_tls }

    route_policies:
      prefix_lists:
        - name: pl-our-prefixes-v4
          family: ipv4
          entries:
            - { seq: 10, action: permit, cidr: "203.0.113.0/24" }
        - name: pl-default-only-v4
          family: ipv4
          entries:
            - { seq: 10, action: permit, cidr: "0.0.0.0/0" }

    bgp:
      enabled: true
      local_as: 65100
      ebgp_requires_policy: true              # RFC 8212: import none / export none по умолчанию
      graceful_restart: true                  # RFC 4724
      graceful_shutdown_drain_sec: 15         # RFC 8326 (65535:0) перед обслуживанием
      ha_standby_mode: degraded_announce      # none | degraded_announce (65535:0 + prepend + MED)
      neighbors:
        - id: isp1-v4
          peer_ip: "203.0.113.1"
          remote_as: 64501
          interface: wan0
          bgp_role: customer                  # BIRD 2: local role customer (RFC 9234 OTC)
          gtsm_hops: 1                        # BIRD 2: ttl security on (TTL == 255)
          auth: { mode: tcp_ao, algorithm: hmac_sha256, key_ref: "secret:bgp-isp1-ao" }
          bfd_profile: bfd-fast
          max_prefix: { limit: 10000, warning_percent: 80, action: restart }
          import_policy: pl-default-only-v4
          export_policy: pl-our-prefixes-v4
          rtbh_community: "64501:666"         # RFC 5635 (P1)
          flowspec_tx: true                   # RFC 8955/8956 originator (P1), под Policy Guard

    ospf:
      enabled: true
      stub_by_default: true                   # все клиентские VLAN (напр. bond0.100) пассивны!
      ha_standby_stub_router: true            # stub router yes (max-metric) на Standby в L3 ЦОД
      areas:
        - id: "0.0.0.0"
          interfaces:
            - name: bond0.400                 # выделенный транзитный P2P VLAN к L3-ядру ЦОД (НЕ клиентский LAN!)
              network_type: point_to_point
              auth: { mode: hmac_sha256, key_ref: "secret:ospf-core-hmac" }
              bfd_profile: bfd-fast
              mtu_strict_match: true          # строгий контроль совпадения MTU
```

#### Обязательная кросс-валидация (`BIRD 2 ↔ VRF ↔ Multi-WAN PBR ↔ QoS ↔ HA ↔ ACL`)

- **Запрет незащищённого eBGP, активного OSPF в клиентских VLAN и OOM-рисков:** валидатор отклоняет любого eBGP-пира без `import_policy`/`export_policy`, `max_prefix` и `bgp_role` (RFC 9234), а также отклоняет включение активного OSPF-соседства на интерфейсах с пользовательскими рабочими станциями/DHCP-пулами.
- **Разграничение таблиц маршрутизации:** непересекающиеся диапазоны `table_id`: `100..199` — Multi-WAN PBR, `250` — `vrf-mgmt`, `251` — `vrf-telemetry`, `254` — `main` (`default` VRF + `BIRD 2`), `1000..1999` — `P2` тенантные VRF.
- **Защита системных VRF и `Never-Block Allowlist`:** валидатор проверяет наличие `unreachable default` и `forwarding = 0` в `vrf-mgmt` и `vrf-telemetry`; в `RTBH`/`FlowSpec` технически невозможно сгенерировать анонс на адреса из `Never-Block Allowlist`, `vrf-mgmt`, `vrf-telemetry`, `HA sync` или IP самих BGP-пиров.
- **Атомарный откат:** при сбое применения или истечении таймера `commit-confirm` откат синхронно восстанавливает проверенный конфиг `BIRD 2` через `/run/bird/bird.ctl` (`configure check` → `configure`), таблицы `VRF`/`l3mdev`, `ip rule`, `QoS` и `nftables`.

### Современная подсистема QoS и управления пропускной способностью (`CAKE`, `SLA HTB+fq_codel` и `eBPF EDT`)

Вместо устаревшего «конструктора Traffic Shaper» (`ALTQ` / громоздких ручных деревьев `HTB`/`HFSC` на десятки очередей с глобальной блокировкой qdisc и без защиты от bufferbloat) подсистема QoS строится на **трёх чётко разделённых профилях ядра Linux 6.12+**, управляемых `firewall-privileged` исключительно через **`rtnetlink`** (Zero-Shell, без запуска утилиты `tc`).

#### Матрица профилей QoS и границ применения

| Профиль | Статус | Механизм ядра Linux 6.12 | Область применения и преимущества | Ограничения |
|---|---|---|---|---|
| **`fair_aqm` (по умолчанию)** | `P1` | **`sch_cake`** (`COBALT` AQM + `nat` + `dual-srchost`/`dual-dsthost` + `diffserv4` по `fwmark 0x00FF0000` + `ECN` + `overhead` + `ack-filter`; для WAN download — `IFB`) | **85% корпоративных WAN до ~1–2.5 Гбит/с.** Убивает bufferbloat (задержка VoIP/RDP < 5–10 мс при 100% загрузке), заглядывает в `conntrack` (`nat`) и честно делит канал **по внутренним хостам** (один торрент/бэкап не «кладёт» офис), автоматически приоритизирует 4 тира (`Bulk`/`Best Effort`/`Video`/`Voice`) и учитывает L2/PPPoE/VLAN/WireGuard overhead. | Однопоточный qdisc lock на интерфейс (эффективен до ~1–2.5 Гбит/с); нет жёстких per-VLAN потолков внутри одного экземпляра. |
| **`sla_hierarchical` (опционально)** | `P1` | **Упрощённый `HTB`** (строго 4–8 фиксированных классов `CIR`/`PIR`) + **`fq_codel`** на каждом листе | Строгий корпоративный SLA по VLAN/арендаторам на каналах до ~1–2 Гбит/с (например: гарантировать `Voice >= 10M`, `Corp >= 60M`, жёстко ограничить `Guest <= 20M`). | Глобальный qdisc lock на интерфейс; требует валидации `sum(CIR) <= link_rate`. |
| **`high_speed_edt` (ускорение)** | `P2` | **eBPF `EDT` строго на `egress` физических/slave NIC** (`tc-bpf` вычисляет время отправки и вызывает `bpf_skb_set_tstamp(skb, tstamp, BPF_SKB_TSTAMP_DELIVERY_MONO)` + multi-queue `mq` + **`sch_fq`**) | **5–40+ Гбит/с** исходящий pacing и динамические per-IP / per-ZTNA-role / per-tenant потолки без дерева очередей (подход Google/Cloudflare/Cilium). Полностью **lockless**, масштабируется по всем ядрам и TX-очередям NIC; реализуется в профиле Rust/`Aya`. | Работает строго на `egress` физических очередей с монотонным `BPF_SKB_TSTAMP_DELIVERY_MONO` (не на `ingress`/`IFB`), без классического иерархического «заимствования» полосы (borrowing). |
| **Policing (`nftables` `limit`/`meter`)** | `P0` | `nftables` динамические `meter` / `limit rate` | Жёсткое отсечение аномального трафика (SYN/UDP/ICMP flood, грубый потолок гостевого сегмента) до маршрутизации. Не является полноценной заменой shaping+AQM для пользовательского TCP. | Отбрасывает пакеты без буферизации и управления задержкой. |

#### Архитектурные инварианты QoS и стыковка с трактом фаервола

1. **Обязательное использование `tc act_ctinfo cpmark` вместо legacy `act_connmark` (защита от петель Multi-WAN и учёт `ct zone`).**
   - В единой 32-битной маске `ct mark` (раздел Multi-WAN выше) под `qos_class_id` выделены биты `16..23` (`0x00FF0000`).
   - Старый `tc act_connmark` копирует в `skb->mark` **все 32 бита** `ct->mark` целиком. На `WAN ingress` (перед `IFB` и до `mangle_prerouting`) это привело бы к попаданию битов `wan_mark_id | ROUTE_STRICT_OVERRIDE` (`0x000003FF`) в `skb->mark` входящего пакета и **зацикливанию входящего трафика обратно в WAN** через RPDB (`ip rule`).
   - Поэтому на `WAN ingress` (перед редиректом на `IFB`) и на `egress` применяется **исключительно `tc act_ctinfo cpmark mask 0x00FF0000`** (а в профиле `P2 Multi-Tenant VRF` обязательно передаётся атрибут **`zone <vrf_id>`**, чтобы `act_ctinfo` читал запись `conntrack` нужного тенанта!), выполняющий `skb->mark = ct->mark & 0x00FF0000` и оставляющий биты Multi-WAN (`0x000003FF`), IPS (`0x0000FC00`) и `0x80000000` строго нулевыми до маршрутизации.
   - В `sch_cake` включается нативный параметр **`fwmark 0x00FF0000`** (правый сдвиг `fwmark_shft = 16` отображает `qos_class_id` напрямую в тиры `diffserv4`: `0` = fallback по политике `trust_dscp`, `1` = `Bulk`, `2` = `Best Effort`, `3` = `Video`, `4` = `Voice`).
2. **Единая лестница приоритетов `TC clsact` (`RSPAN` ↔ `L2 Storm Control` ↔ `Port Mirroring` ↔ `eBPF Telemetry` ↔ `QoS`).**
   - Поскольку `Port Mirroring`, L2 Storm Control, опциональный `P2` `eBPF L7/RTT Telemetry` и `QoS` (`act_ctinfo`, `IFB redirect`, `tc-bpf EDT`) делят хук `clsact`, компилятор жёстко закрепляет непересекающиеся диапазоны приоритетов:
     - **`pref 100..149`:** защита от самозеркалирования `RSPAN` (`skip` по `mirror_vlan`);
     - **`pref 150..199`:** опциональный **L2 Storm Control** (`tc flower` + `act_police` на broadcast/multicast/unknown-unicast/`LACPDU`/`LLDP`/`EAPOL`) — отсекает штормы до копирования на зеркало и до Netfilter;
     - **`pref 200..249`:** `Port Mirroring` (`SPAN`/`RSPAN`/`ERSPAN` через `act_mirred mirror`) — NDR-сенсор видит исходный трафик **до** QoS-дропов и `IFB`-редиректа;
     - **`pref 250..299`:** `[Профиль P2]` пассивный `eBPF L7/RTT Telemetry` (`tc-bpf` → `BPF RingBuf` + per-CPU карты `TCP RTT`/retransmissions, строго read-only `TC_ACT_UNSPEC` без модификации и задержки пакета);
     - **`pref 300..399`:** `QoS` (`act_ctinfo cpmark 0x00FF0000` → `IFB redirect` на WAN ingress; `act_ctinfo` / `tc-bpf EDT` на egress).
   - Виртуальные интерфейсы `ifb*` запрещено указывать в зонах, правилах `nftables` и источниках `Port Mirroring`.
3. **Совместимость с `nf_flowtable` и аппаратным offload.**
   - Программный `nf_flowtable` в Linux 6.12 пропускает `nftables FORWARD/POSTROUTING`, но отправляет пакеты через `dev_queue_xmit` (попадая в `TC clsact egress` + root qdisc `CAKE`/`HTB`/`fq`). Поэтому `qos_class_id` записывается один раз в `ct mark` (биты `16..23`) при классификации потока, а `act_ctinfo cpmark 0x00FF0000` на `clsact egress` гарантирует сохранение класса QoS даже для fastpath-потоков. Потоки, требующие перезаписи DSCP на каждом пакете или динамической переклассификации после L7/Suricata, исключаются из `@fastpath`.
   - **Аппаратный flow offload** на NIC полностью обходит `Linux TC`; валидатор отклоняет включение `hw_offload` на интерфейсе с активным профилем QoS (либо явно отключает hw-offload для этого порта).
4. **Разделение абстрактных политик (`qos.policies`) и профилей скорости интерфейсов (`qos.interfaces`) для Multi-WAN и HA.**
   - Правила `qos.policies` не привязаны к мегабитам — они назначают только абстрактный класс (`voice`/`video`/`default`/`bulk` → `qos_class_id` в `ct mark`, опционально нормализацию `DSCP` для доверенных сегментов и `wash_inbound_dscp` на WAN, чтобы внешний злоумышленник не мог подделать `DSCP EF` и захватить очередь `Voice`).
   - Фактические полосы (`egress_mbps`/`ingress_mbps`), инкапсуляция (`overhead_profile`: `ethernet` / `vlan` / `qinq` / `pppoe_ptm` / `wireguard`) и профиль (`fair_aqm`/`sla_hierarchical`/`high_speed_edt`) задаются **per-WAN** в `qos.interfaces`. При Multi-WAN failover с `1 Гбит/с` на резервный `50 Мбит/с` LTE приоритезация сохраняется автоматически без смены правил.
   - В HA `qos_class_id` в `ct mark` реплицируется через `conntrackd`, а дерево `TC` синхронно поддерживается `rtnetlink` на обоих узлах.
5. **Гарантированный приоритет Control-Plane маршрутизации (`BGP`/`OSPF`/`BFD`).** Весь локально генерируемый (`OUTPUT`) и подтверждённый входящий (WAN `IFB`) control-plane трафик (`BGP`, `OSPF`, `BFD`, `RPKI`) автоматически получает наивысший класс (`qos_class_id = 4`, тир `Voice/Control` в `sch_cake diffserv4`, `DSCP CS6` в `OUTPUT`, либо высший приоритет в `sla_hierarchical`) независимо от `wash_inbound_dscp`. Это гарантирует, что 100% загрузка канала не вызовет потерю `BFD`-пакетов и флаппинг маршрутов.

#### Канонический пример декларативной схемы (`qos`)

```yaml
qos:
  classes:                                    # маппинг на биты 16..23 ct mark (CAKE fwmark 0x00FF0000)
    bulk:        { qos_class_id: 1, dscp_out: le }   # tin 0 (бэкапы, обновления, массовые загрузки)
    default:     { qos_class_id: 2, dscp_out: cs0 }  # tin 1 (Best Effort)
    video:       { qos_class_id: 3, dscp_out: af41 } # tin 2 (ВКС, RDP/Citrix, интерактивный трафик)
    voice:       { qos_class_id: 4, dscp_out: ef }   # tin 3 (SIP/RTP, критичная телеметрия)

  interfaces:
    - interface: wan0                         # 1 Гбит/с оптика -> Fair-AQM (CAKE)
      profile: fair_aqm
      egress_mbps: 940                        # ~94-95% от канала, чтобы узкое место было на шлюзе
      ingress_mbps: 940                       # через IFB + act_ctinfo cpmark 0x00FF0000
      overhead_profile: ethernet_vlan         # точный расчёт L2/802.1Q overhead
      isolation: dual_host_nat                # egress: dual-srchost nat | ingress: dual-dsthost nat
      diffserv_mode: diffserv4
      ecn: true                               # RFC 3168 ECN в COBALT AQM
      ack_filter: false                       # симметричный канал
      wash_inbound_dscp: true                 # сброс недоверенных входящих DSCP от ISP

    - interface: pppoe0                       # асимметричный резерв 300/30 Мбит/с -> Fair-AQM + ack-filter
      profile: fair_aqm
      egress_mbps: 28
      ingress_mbps: 285
      overhead_profile: pppoe_vlan            # учёт +8 байт PPPoE и +4 байта VLAN
      isolation: dual_host_nat
      diffserv_mode: diffserv4
      ecn: true
      ack_filter: true                        # прореживание TCP ACK на узком upload
      wash_inbound_dscp: true

    - interface: bond0.300                    # выделенный Voice WAN 100 Мбит/с -> опц. SLA-Hierarchical
      profile: sla_hierarchical               # HTB (4 класса) + fq_codel на листьях
      egress_mbps: 95
      sla_classes:
        - { class: voice,   cir_mbps: 40, pir_mbps: 95, prio: 1 }
        - { class: default, cir_mbps: 45, pir_mbps: 95, prio: 2 }
        - { class: bulk,    cir_mbps: 10, pir_mbps: 30, prio: 3 }

  policies:                                   # first-match -> запись qos_class_id (0x00FF0000) в ct mark
    - id: qos-voice-sip-rtp
      ingress_zone: voice-lan
      services: ["svc:sip-tls", "svc:rtp-media"]
      target_class: voice
      trust_client_dscp: true                 # доверяем DSCP EF только из выделенного Voice VLAN

    - id: qos-corp-vks-rdp
      ingress_zone: corp-lan
      services: ["svc:rdp", "svc:webrtc-udp"]
      target_class: video
      trust_client_dscp: false

    - id: qos-backups-bulk
      ingress_zone: corp-lan
      source: "addr:backup-servers"
      target_class: bulk
      trust_client_dscp: false
```

#### Обязательная кросс-валидация (`QoS ↔ Multi-WAN ↔ TC clsact ↔ nf_flowtable ↔ HA`)

- **Защита от перегрузки и невалидных SLA:** для `sla_hierarchical` валидатор проверяет `sum(cir_mbps) <= egress_mbps` и `cir_mbps <= pir_mbps <= egress_mbps` (максимум 8 классов); для `fair_aqm` на 10G+ интерфейсах выдаётся предупреждение о потолке однопоточного `sch_cake` с рекомендацией профиля `P2 high_speed_edt`.
- **Запрет конфликта `clsact` и `hw_offload`:** проверяется отсутствие пересечения приоритетов `TC clsact` с `Port Mirroring`, запрет включения `hw_offload` на шейпируемом интерфейсе и обязательное использование `act_ctinfo cpmark 0x00FF0000` (использование полного `act_connmark` на `WAN ingress` технически невозможно в компиляторе).
- **Защита от DSCP-спуфинга:** на внешних интерфейсах (`role: external`) `wash_inbound_dscp` по умолчанию равен `true`, а `trust_client_dscp` по умолчанию `false` (кроме явно доверенных сегментов вроде `voice-lan`).
- **Атомарный откат:** при ошибке применения или истечении `commit-confirm` откат синхронно восстанавливает qdisc, `IFB`, `TC clsact` фильтры и `nftables` через `rtnetlink`.

### Базовый профиль параметров ядра (Kernel `sysctl` Hardening & Tuning Baseline, Linux 6.12 LTS)

Все параметры ядра Linux контролируются `Reconciler`-ом (`firewall-privileged`) наряду с ruleset и разделены на **три жёстких класса владения**, исключающих случайный или злонамеренный слом инвариантов безопасности.

#### 1. Трёхуровневая модель управления `sysctl` (запрет сырого редактора `key = value` в Web UI)

Встраивание произвольного редактора `sysctl` (паттерн «System Tunables» `key = value`) **строго запрещено**: запись в `kernel.core_pattern = |...` или `kernel.modprobe` обходит `Zero-Shell` и `Allowlist Execution`, изменение `nf_conntrack_tcp_loose = 1` ломает отзыв сессий (`STATE-01..03`), `*_l3mdev_accept = 1` разрушает изоляцию `vrf-mgmt` / `vrf-telemetry`, а ручные правки `rp_filter`/`accept_ra`/`ip_forward` создают гонку с `Reconciler`.

| Класс | Владелец и политика изменений | Примеры параметров | Представление в `gateway-ui` |
|---|---|---|---|
| **Класс A: `Locked Security Invariants`** | Зашиты в подписанном образе и принудительно поддерживаются `Reconciler`-ом; переопределение **технически заблокировано** в `policy-ir` и `firewall-privileged` | `ip_forward` (Boot Lockdown + `forwarding=0` на `vrf-mgmt`/`vrf-telemetry`), `*_l3mdev_accept=0`, `nf_conntrack_tcp_loose/be_liberal=0`, `nf_conntrack_acct/timestamp=1`, `kexec_load_disabled`, `core_pattern=\|/bin/false`, `user.max_user_namespaces=0`, `unprivileged_bpf_disabled`, `bpf_jit_harden`, `kptr_restrict`, `yama.ptrace_scope`, `fs.protected_*`, `route_localnet=0`, `log_martians=0`, `accept_redirects=0`, `arp_accept=0`, `arp_filter=0`, `proxy_arp=0` | Только **`Read-Only`** на экране `7. System → Kernel Baseline Status` и в `Appliance Self-Check` (сверка фактических `/proc/sys` против эталона → немедленный алерт **`SYSCTL_DRIFT`** + автокоррекция `Reconciler`-ом) |
| **Класс B: `Auto-Derived` (выводятся из топологии)** | Вычисляются компилятором из декларативной схемы интерфейсов, `Multi-WAN`, `HA`, `L2 Security` и `BIRD 2`; ручной ввод запрещён | `conf.<iface>.rp_filter` (`1` только на симметричных stub LAN, `0` + `nftables fib` на всех Multi-WAN/ECMP), `conf.<wan>.accept_ra=2` + `autoconf=1` + `router_solicitations=3` (строго на WAN со SLAAC/DHCPv6-PD), `conf.<vlan>.drop_gratuitous_arp=1` (на untrusted VLAN без HA), `conf.<iface>.proxy_ndp=1` (только при наличии `proxy_neighbors`), `conf.<iface>.ndisc_notify=1` и `arp_notify=1` (на интерфейсах с `floating_vips`), `fib_multipath_hash_policy=1` | Не отображаются как `sysctl`; управляются предметными настройками в разделах `2. Network & Interfaces`, `HA` и `L2 Security` |
| **Класс C: `Guided Tunables` (узкий типизированный allowlist)** | ~15–20 эксплуатационных параметров с жёсткими границами `min/max`, контролем RAM-бюджета и преднастроенными аппаратными профилями (`auto` / `branch` / `enterprise` / `datacenter_10g`) | `nf_conntrack_max` (+ авторасчёт `buckets = max / 4`), таймауты `conntrack` (`established`, `syn_recv`, `fin_wait`, `udp_stream` и др.), пороги `ARP`/`NDP` (`gc_thresh1..3`), квоты `ipfrag_*` и `nf_conntrack_frag6_*`, `icmp_msgs_per_sec`, `tcp_mtu_probing`, `tcp_ecn`, `netdev_max_backlog` / буферы сокетов (в `Advanced`) | Типизированная форма на экране `7. System → Performance & State Limits`; применяется строго через **`Staging → Diff → Commit-Confirm` + `Step-Up FIDO2`** с откатом при обрыве `vrf-mgmt` |

#### 2. Стартовый числовой профиль ядра (`Default Baseline`)

Ниже приведены обязательные начальные значения для Linux 6.12 LTS (по умолчанию активен профиль `hardware_profile: auto`, автоматически масштабирующий лимиты таблиц от доступной ОЗУ; все удалённые в Linux 6.x ключи исключены):

```ini
# --- 1. Boot Lockdown, VRF и маршрутизация (Классы A/B) ---
net.ipv4.ip_forward = 0                              # Boot Lockdown; firewall-privileged ставит 1 после загрузки политики (но держит forwarding=0 на vrf-mgmt и vrf-telemetry!)
net.ipv6.conf.all.forwarding = 0                     # выставляется ОДИН РАЗ при переходе из Lockdown (повторная запись сбрасывает per-iface настройки в Linux!)
net.ipv4.tcp_l3mdev_accept = 0                       # строгая изоляция сокетов vrf-mgmt, vrf-telemetry и P2 VRF-Lite
net.ipv4.udp_l3mdev_accept = 0
net.ipv4.raw_l3mdev_accept = 0
net.ipv4.fib_multipath_hash_policy = 1               # L4 5-tuple ECMP (без переупорядочивания потоков BGP/OSPF)
net.ipv6.fib_multipath_hash_policy = 1
net.ipv4.conf.all.rp_filter = 0                      # all=0 обязательно (ядро берёт max(all, iface)); на Multi-WAN rp_filter=0 + nftables fib
net.ipv4.conf.default.rp_filter = 0
net.ipv4.conf.all.route_localnet = 0                 # запрет маршрутизации 127.0.0.0/8 извне
net.ipv4.conf.default.route_localnet = 0
net.ipv4.conf.all.promote_secondaries = 1            # сохранение secondary IP / VIP при удалении primary IP
net.ipv4.conf.default.promote_secondaries = 1
net.ipv4.ip_nonlocal_bind = 0                        # Rust-демоны используют точечный per-socket IP_FREEBIND / IPV6_FREEBIND для HA VIP
net.ipv6.ip_nonlocal_bind = 0

# --- 2. Conntrack: инварианты (Класс A), авторасчёт и таймауты (Класс C) ---
net.netfilter.nf_conntrack_tcp_loose = 0             # запрет подхвата чужих TCP-сессий и обхода отзыва (STATE-01..03)
net.netfilter.nf_conntrack_tcp_be_liberal = 0        # запрет обхода IPS пакетами вне TCP-окна (для HA failover снимается точечно на реплицированных записях)
# Примечание: sysctl nf_conntrack_helper удалён в Linux 6.0; авто-ALG отключён в ядре по умолчанию, а модули nf_conntrack_sip/ftp заблокированы вне явного alg_helper в nftables
net.netfilter.nf_conntrack_acct = 1                  # точный учёт байт/пакетов для Split-Path L7 Telemetry и nf_flowtable
net.netfilter.nf_conntrack_timestamp = 1
net.netfilter.nf_conntrack_expect_max = 4096
# Профиль auto (RAM-guard <= 20-25% ОЗУ, ~320-384 Б/запись):
#   nf_conntrack_max     = clamp(RAM_MB * 64, 65536, 4194304)
#     (2 ГБ -> 131072, 4 ГБ -> 262144, 8 ГБ -> 524288, 16 ГБ -> 1048576, 32 ГБ -> 2097152)
#   nf_conntrack_buckets = nf_conntrack_max / 4      # соотношение 1:4 для O(1) lookup без длинных цепочек коллизий
net.netfilter.nf_conntrack_tcp_timeout_established = 3600    # 1 ч вместо дефолта Linux 432000 с (5 дней); длинные БД/SSH — через per-rule ct timeout
net.netfilter.nf_conntrack_tcp_timeout_syn_sent = 30
net.netfilter.nf_conntrack_tcp_timeout_syn_recv = 20         # защита DNAT от исчерпания conntrack при SYN-флуде
net.netfilter.nf_conntrack_tcp_timeout_fin_wait = 30
net.netfilter.nf_conntrack_tcp_timeout_time_wait = 30
net.netfilter.nf_conntrack_tcp_timeout_close_wait = 30
net.netfilter.nf_conntrack_tcp_timeout_last_ack = 20
net.netfilter.nf_conntrack_tcp_timeout_unacknowledged = 60
net.netfilter.nf_conntrack_udp_timeout = 30
net.netfilter.nf_conntrack_udp_timeout_stream = 120          # сбалансировано для WireGuard/QUIC/VoIP
net.netfilter.nf_conntrack_icmp_timeout = 30
net.netfilter.nf_conntrack_icmpv6_timeout = 30
net.netfilter.nf_conntrack_generic_timeout = 120

# --- 3. L2/L3, ARP/NDP, ICMP, Fragment Flood и IPv6 First-Hop (Классы A/B/C) ---
net.ipv4.conf.all.arp_accept = 0                     # запрет unsolicited GARP в ARP-таблице (дублируем all + default)
net.ipv4.conf.default.arp_accept = 0
net.ipv4.conf.all.arp_filter = 0                     # 0! arp_filter=1 делает route lookup и ломает Multi-WAN PBR; за привязку отвечают arp_ignore=1 + arp_announce=2 + table arp
net.ipv4.conf.default.arp_filter = 0
net.ipv4.conf.all.arp_ignore = 1
net.ipv4.conf.default.arp_ignore = 1
net.ipv4.conf.all.arp_announce = 2
net.ipv4.conf.default.arp_announce = 2
net.ipv4.conf.all.proxy_arp = 0                      # Selective Proxy ARP работает строго через RTM_NEWNEIGH + NTF_PROXY
net.ipv4.conf.default.proxy_arp = 0
net.ipv6.conf.all.proxy_ndp = 0                      # точечное <iface>.proxy_ndp=1 только при наличии proxy_neighbors
net.ipv6.conf.default.proxy_ndp = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.shared_media = 0
net.ipv4.conf.default.shared_media = 0
net.ipv4.conf.all.bc_forwarding = 0                  # защита от Smurf/Fraggle
net.ipv4.conf.default.bc_forwarding = 0
net.ipv4.conf.all.log_martians = 0                   # 0! Запрет printk/dmesg Self-DoS (логи спуфинга — только через nfnetlink_log)
net.ipv4.conf.default.log_martians = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.icmp_ratelimit = 100                        # защита от TTL-1 CPU DoS и SAD DNS
net.ipv4.icmp_msgs_per_sec = 1000                    # достаточный бюджет для легитимных PMTUD Fragmentation Needed под фоновым шумом
net.ipv4.icmp_msgs_burst = 200
net.ipv6.icmp.ratelimit = 100
net.ipv6.icmp.echo_ignore_multicast = 1
net.ipv6.icmp.echo_ignore_anycast = 1
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_ra = 0                      # ставится ДО per-iface настроек; на WAN со SLAAC Reconciler точечно ставит accept_ra=2 + autoconf=1 + router_solicitations=3
net.ipv6.conf.default.accept_ra = 0
net.ipv6.conf.all.autoconf = 0
net.ipv6.conf.default.autoconf = 0
net.ipv6.conf.all.router_solicitations = 0
net.ipv6.conf.default.router_solicitations = 0
net.ipv6.conf.all.use_tempaddr = 0                   # детерминированные адреса интерфейсов шлюза
net.ipv6.conf.default.use_tempaddr = 0
net.ipv4.ipfrag_high_thresh = 4194304                # Fragment Flood IPv4/IPv6 (rhashtable Linux 6.12: без удалённых *_low_thresh)
net.ipv4.ipfrag_time = 15
net.ipv6.ip6frag_high_thresh = 4194304               # стек хоста IPv6
net.ipv6.ip6frag_time = 15
net.netfilter.nf_conntrack_frag6_high_thresh = 4194304 # критично: квота ядерного реассемблера nf_defrag_ipv6 при активном conntrack!
net.netfilter.nf_conntrack_frag6_timeout = 15
net.ipv4.neigh.default.gc_thresh1 = 1024             # защита от ARP/NDP overflow и RFC 6583 (IPv6 /64 scan)
net.ipv4.neigh.default.gc_thresh2 = 4096
net.ipv4.neigh.default.gc_thresh3 = 8192
net.ipv4.neigh.default.unres_qlen = 16
net.ipv4.neigh.default.unres_qlen_bytes = 65536
net.ipv4.neigh.default.base_reachable_time_ms = 30000
net.ipv6.neigh.default.gc_thresh1 = 1024
net.ipv6.neigh.default.gc_thresh2 = 4096
net.ipv6.neigh.default.gc_thresh3 = 8192
net.ipv6.neigh.default.unres_qlen = 16
net.ipv6.neigh.default.unres_qlen_bytes = 65536
net.ipv6.neigh.default.base_reachable_time_ms = 30000

# --- 4. Очереди, Netlink/WireGuard буферы и локальный TCP-стек (Классы A/C) ---
net.core.default_qdisc = fq_codel                    # базовый AQM (если на интерфейсе не навешен sch_cake / P2 sch_fq)
net.core.somaxconn = 4096
net.core.netdev_max_backlog = 16384                  # запас на 1G/10G всплески (дефолт 1000 мал)
net.core.netdev_budget = 600
net.core.rmem_max = 16777216                         # критично для nfnetlink_log/ctnetlink (0 потерь событий) и WireGuard UDP
net.core.wmem_max = 16777216
net.core.rmem_default = 262144
net.core.wmem_default = 262144
net.core.optmem_max = 65536
net.ipv4.tcp_rmem = 4096 131072 16777216             # локальный стек (Management API, firewall-dns-proxy/Unbound, BIRD 2)
net.ipv4.tcp_wmem = 4096 65536 16777216
net.ipv4.tcp_syncookies = 1                          # в паре с INPUT/routed synproxy (для DNAT — conntrack_quota / XDP)
net.ipv4.tcp_rfc1337 = 1                             # защита от TIME-WAIT assassination
net.ipv4.tcp_timestamps = 1                          # НЕ выключать! Обязателен для synproxy/syncookies WScale+SACK и PAWS
net.ipv4.tcp_mtu_probing = 1                         # защита от PMTUD blackhole за PPPoE/WireGuard/IPsec
net.ipv4.tcp_ecn = 2                                 # принимать входящий ECN, не ломать старые middlebox на исходящем
net.ipv4.tcp_synack_retries = 3
net.ipv4.tcp_orphan_retries = 2
net.ipv4.tcp_max_syn_backlog = 4096
net.ipv4.tcp_invalid_ratelimit = 500                 # защита от TCP off-path side-channel
net.ipv4.tcp_challenge_ack_limit = 1000
net.ipv4.tcp_slow_start_after_idle = 0               # стабильная пропускная способность постоянных mTLS Push-Only сессий
net.ipv4.ip_local_port_range = 10240 65535

# --- 5. Харденинг ядра и ОС для Immutable Appliance (Класс A) ---
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.kexec_load_disabled = 1                       # запрет горячей подмены ядра в обход Secure Boot / UKI
kernel.yama.ptrace_scope = 2                         # (или 3 — полный запрет ptrace до перезагрузки)
user.max_user_namespaces = 0                         # кросс-ядерный запрет userns LPE (upstream Linux 6.12); Debian-ключ kernel.unprivileged_userns_clone=0 применяется условно при наличии в /proc/sys
kernel.perf_event_paranoid = 2                       # (3 — при сборке на патченом ядре Debian; Reconciler проверяет максимум поддерживаемого ядром уровня без ложного SYSCTL_DRIFT)
kernel.sysrq = 0                                     # отключение Magic SysRq на физической консоли
kernel.randomize_va_space = 2                        # полный ASLR
kernel.core_pattern = |/bin/false                    # Zero-Disk-Write + 0 утечки ключей в паре с systemd DefaultLimitCORE=0 (без попытки O_CREAT поверх /dev/null)
fs.suid_dumpable = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
vm.mmap_min_addr = 65536
```

*Опциональный жёсткий профиль (после финальной инициализации `firewall-privileged`): `kernel.modules_disabled = 1` либо полная монолитная компиляция сетевого тракта (`=y`) в подписанный UKI. Воспроизводимое ядро Linux 6.12 LTS для UKI собирается с явным **`CONFIG_TCP_AO=y`** (встроенная `bool`-опция ядра без отдельного `.ko`; проверяется в CI до подписи UKI). При модульном ядре список предзагрузки генерируется автоматически на этапе сборки образа (`modprobe --show-depends`) по точным именам модулей Linux 6.12 (`nf_tables`, `nf_conntrack`, `nf_defrag_ipv4`, `nf_defrag_ipv6`, `nft_ct`, `nft_nat`, `nft_masq`, `nft_redir`, `nft_queue`, `nft_log`, `nft_limit`, `nft_quota`, `nft_fib_inet`, `nft_synproxy`, `nf_synproxy_core`, `nf_flow_table`, `nf_flow_table_inet`, `nft_flow_offload`, `wireguard`, `xfrm_user`, `xfrm_interface`, `sch_cake`, `sch_fq`, `sch_htb`, `sch_fq_codel`, `cls_flower`, `cls_bpf`, `act_ctinfo`, `act_mirred`, `act_police`, `ifb`, `vrf`, `bonding`, `8021q`, `pppoe`, `erspan` и криптомодули).*

#### 3. Критичные инварианты Linux 6.12 (типовые ошибки, заблокированные архитектурой)

- **`tcp_timestamps = 1` обязателен:** современные ядра рандомизируют смещение на каждое соединение (RFC 7323, uptime не утекает), тогда как отключение `tcp_timestamps = 0` лишает `nftables synproxy` и `tcp_syncookies` опций Window Scale/SACK и ломает PAWS на 10G+ каналах.
- **`log_martians = 0` обязателен:** на пограничном шлюзе `log_martians = 1` под спуфинг-атакой вызывает `printk`/`dmesg` Self-DoS и нарушает требование отсутствия пакетного логирования в ядре (логи спуфинга идут исключительно через rate-limited `nftables fib ... log group` → `nfnetlink_log`).
- **Строгий порядок `accept_ra = 2` и `forwarding` на WAN со SLAAC/DHCPv6-PD:** в Linux повторная запись в `net.ipv6.conf.all.accept_ra` или `net.ipv6.conf.all.forwarding` сбрасывает индивидуальные флаги интерфейсов. Поэтому `Reconciler` устанавливает `all` ровно один раз при выходе из Boot Lockdown, на интерфейсах `vrf-mgmt` и `vrf-telemetry` принудительно держит `conf.<iface>.forwarding = 0`, а на WAN-интерфейсах со SLAAC выставляет атомарную тройку **`conf.<wan>.accept_ra = 2`, `conf.<wan>.autoconf = 1`, `conf.<wan>.router_solicitations = 3`**.
- **`conf.all.rp_filter = 0` и `arp_filter = 0` обязательны:** ядро применяет `max(all, iface)` для `rp_filter`, поэтому глобальная `1` ломает Multi-WAN PBR и ECMP; аналогично `arp_filter = 1` делает ARP-ответы зависимыми от текущей таблицы маршрутизации и нарушает Multi-WAN (строгая изоляция ARP обеспечивается `arp_ignore = 1`, `arp_announce = 2` и `table arp firewall`).
- **Per-socket `IP_FREEBIND` / `IPV6_FREEBIND` вместо `ip_nonlocal_bind = 1`:** исключает случайный bind неавторизованных сервисов к чужим адресам при сохранении штатного старта демонов на `floating_vips` до получения роли `Active` в HA.
- **Чистота ключей Linux 6.12 LTS:** удалённые в ядрах 5.x–6.x ключи (`nf_conntrack_helper`, `ipv6.route.max_size`, `ipfrag_low_thresh`, `ip6frag_low_thresh`, `tcp_tw_recycle`) исключены из профиля, а для защиты IPv6-реассемблера Netfilter явно задаются **`nf_conntrack_frag6_high_thresh`** и **`nf_conntrack_frag6_timeout`**.

#### 4. Декларативная схема настраиваемых параметров (`system.kernel_tuning`, Класс C)

```yaml
system:
  kernel_tuning:
    hardware_profile: auto                  # auto | branch | enterprise | datacenter_10g | custom
    conntrack:
      max_entries: auto                     # при custom: min 65536, max <= 25% RAM (buckets = max / 4)
      timeouts:
        tcp_established_sec: 3600           # допустимый диапазон: 300..86400
        tcp_syn_recv_sec: 20                # 10..60
        tcp_fin_wait_sec: 30                # 15..120
        tcp_time_wait_sec: 30               # 15..120
        udp_sec: 30                         # 10..120
        udp_stream_sec: 120                 # 30..600
        icmp_sec: 30                        # 10..60
    neighbors:
      gc_thresh1: 1024                      # 256..8192
      gc_thresh2: 4096                      # >= gc_thresh1 * 2
      gc_thresh3: 8192                      # >= gc_thresh2 * 2, потолок по RAM
    fragments:
      high_thresh_mb: 4                     # 2..32 (синхронно для ipfrag_high_thresh, ip6frag_high_thresh и nf_conntrack_frag6_high_thresh)
      timeout_sec: 15                       # 5..30
    network_compat:
      tcp_mtu_probing: 1                    # 0 | 1 | 2
      tcp_ecn: 2                            # 0 | 1 | 2
      icmp_msgs_per_sec: 1000               # 100..5000 (burst = 20% автоматически)
    advanced_buffers:                       # редактируется только при hardware_profile: custom (superadmin + Step-Up FIDO2)
      netdev_max_backlog: 16384             # 4096..65536
      socket_rmem_wmem_max_mb: 16           # 4..64
```

## 16. Отказоустойчивость и согласованность кластера

### Архитектура active/passive (`firewall-ha` без `Keepalived`/VRRP)

В базовом профиле кластера `Active/Passive` демоны `Keepalived` и протокол `VRRP` (`IP proto 112`) **исключены** из образа (сокращение C-кода в TCB и отказ от неаутентифицированного мультикаста VRRPv3 RFC 5798 в клиентских VLAN). Взаимный heartbeat, контроль `security_epoch`, арбитраж witness/fencing и атомарное переключение `floating_vips` выполняются встроенным сервисом **`firewall-ha` (100% Rust)** поверх выделенного p2p-интерфейса с шифрованием **`WireGuard`** (`MTU` батчей синхронизации жёстко ограничен **`≤ 1360 Б`** для исключения IP-фрагментации), а репликация таблиц состояний L3/L4 выполняется изолированным `conntrackd` во внешний userspace-кэш внутри того же туннеля с контролируемой фильтрацией при промоушене через `firewall-privileged` ([руководство conntrack-tools](https://conntrack-tools.netfilter.org/manual.html)).

```mermaid
flowchart LR
    NET["WAN / LAN<br/>floating_vips группы интерфейсов"] <--> A["Узел A<br/>Active"]
    NET <-.-> B["Узел B<br/>Standby"]
    A <-->|"Выделенный WireGuard HA Sync (<= 1360 B)<br/>mTLS RPC: ревизии, Revocation/Posture/DNS-snoop, commit-confirm<br/>+ conntrackd FTFW (external cache)"| B
    W["Независимый witness / fencing (vrf-mgmt)<br/>+ аварийный операторский Force-Promote (FIDO2)"] --> A
    W --> B
```

**Обязательные инварианты арбитража, владения VIP и синхронизации состояний:**

- **Строгий Fencing + защита от двойного отказа (`Node A + Witness Down`):** два узла при разрыве sync-линка не могут без арбитра отличить падение соседа от обрыва кабеля. По умолчанию `Standby` не захватывает `floating_vips` без подтверждения `witness`-узла (либо аппаратного STONITH/BMC fencing). Если одновременно погибли и `Active`, и внешний `witness`, `Standby` остаётся в безопасном состоянии `fenced_standby` (исключая автоматический split-brain), но предоставляет администратору на локальной консоли и в `vrf-mgmt` явную аварийную команду **`ha force-promote`** (требует `superadmin` / `break_glass` + аппаратный **`Step-Up FIDO2`** и запись в `Hash-Chain` аудит).
- **Прямое управление `floating_vips` через `rtnetlink` (`IFA_F_NODAD`) и L3 `Loopback VIP` (`BIRD 2`):**
  - В L2-сегментах `firewall-ha` назначает `floating_vips` напрямую на физический MAC интерфейса через `rtnetlink` с флагом **`IFA_F_NODAD`** (устраняет `1–2 с` задержку IPv6 DAD, укладываясь в целевой `RTO < 1 с`), включает `arp_notify = 1` / `ndisc_notify = 1` и рассылает серию `GARP` и `Unsolicited ICMPv6 NA` (проверяется на стеке `bond → 802.1Q → 802.1ad QinQ` с сохранением `@vip_input_drop_*`, записей `NTF_PROXY` и `blackhole`-маршрутов `routed_nat_pools`).
  - В L3-фабриках ЦОД (ToR-коммутаторы с `BGP`/`OSPF`+`BFD`) используется **`Loopback /32, /128 VIP` с анонсом через `BIRD 2`**: оба узла держат сессии поднятыми на постоянных `node_addresses`, но `Standby` анонсирует префиксы строго в деградированном режиме (`BGP Graceful Shutdown 65535:0` RFC 8326 + `AS-PATH prepend` + высокий `MED` / `OSPF stub router max-metric`), исключая асимметрию `conntrack`, а перед плановым выводом `Active` выдерживает `drain_delay`.
- **Атомарная группа владения интерфейсами (`All-or-Nothing Sync Group`) и учёт `LAG min_links`:** все транзитные логические интерфейсы переключаются единой группой (исключая split-ownership между WAN и LAN). Потеря одного slave-линка в `bond` при `active_slaves >= min_links` переводит агрегат в `degraded` с алертом без ложного failover.
- **Индивидуальные потоки `OpenID SSF` на узел и полная репликация динамических сетов:**
  - Поскольку протокол `OpenID SSF Poll` (`RFC 8936`) удаляет события на сервере после `ack`, общий поток для двух узлов привёл бы к «краже» событий отзыва активным узлом у резервного! Поэтому в `IdP` регистрируются **два независимых приёмника (`stream_node_a`, `stream_node_b`)**, и параллельно `firewall-ha` синхронно реплицирует по каналу `HA Sync` весь **`Revocation Overlay`** (`@revoked_*`, `security_epoch`).
  - По тому же каналу `HA Sync` (`mTLS` поверх `WireGuard`) в реальном времени реплицируются: карантинные сеты **`@posture_compliant`/`@posture_restricted`/`@posture_quarantine`**, временные баны **`@crowdsec_ban`**, динамически наслушанные ответы **`dns_snoop_ip` (`@addr_<uid8>_v4/v6` с остаточным `TTL`)** (чтобы разрешённые по FQDN соединения не обрывались при failover!), а также активный таймер и ревизия-кандидат **`commit-confirm`** (если failover произошёл во время неподтверждённого изменения, новый `Active` гарантированно завершит автооткат по дедлайну).
- **Контролируемый импорт состояний HA (`DisableExternalCache Off` + фильтр `firewall-privileged` вместо прямой инжекции в ядро):**
  - На `Standby` репликация `conntrackd` работает в режиме `FTFW` **строго во внешний userspace-кэш (`DisableExternalCache Off` без авто-коммита в ядро)** через интерфейс `WireGuard HA Sync` (`UDP payload <= 1360 Б`) — состояния **не** попадают в ядерный `conntrack` резервного узла до прохождения проверки `Revocation Overlay`.
  - Поскольку штатный бинарь `conntrackd` переносит `CTA_MARK` дословно без условной битовой очистки, при переключении `Standby → Active` (до назначения `floating_vips`) выгрузку состояний из внешнего кэша в ядро по `ctnetlink` выполняет фильтр `firewall-privileged`: (1) отбрасывает кортежи, попадающие под `@revoked_*`, `@posture_quarantine`, `@crowdsec_ban`, `@edl_deny_*` или устаревший `ct label`; (2) принудительно обнуляет бит **`IPS_BYPASS` (`0x00001000`)** на всех потоках с **`IPS_DEEP_DPI_REQ` (`0x00000800`)** (`Suricata Deep DPI`, так как состояние TCP-реассемблера userspace не реплицируется), сохраняя `wan_mark_id` (`0x03FF`) и `qos_class_id` (`0x00FF0000`).
  - Чтобы отставание асинхронной репликации на `1–3` пакета не вызывало массовый сброс живых TCP-сессий по `ct state invalid` при глобальном `nf_conntrack_tcp_be_liberal = 0`, флаг ослабленной проверки TCP-окна (`IP_CT_TCP_FLAG_BE_LIBERAL`) выставляется **`firewall-privileged` адресно только на импортируемые при failover уже установленные (`ESTABLISHED`) записи**, тогда как глобальный `net.netfilter.nf_conntrack_tcp_be_liberal = 0` остаётся неизменно включённым для всех новых и нереплицированных соединений!
- **Раздельные автобэкапы обеих нод (`Active` + `Passive`):** оба узла кластера независимо выгружают зашифрованные резервные копии своей секции `node_local` (`node_addresses`, привязки PCI/MAC, ключи узла) вместе с актуальным `cluster_shared` и `security_epoch`, обеспечивая быструю RMA-замену любого из двух шлюзов.

### Какие состояния учитывать

| Состояние | Требование |
|---|---|
| Политика, `commit-confirm` и `Revocation Overlay` | Единый монотонный `security_epoch`, хеш `effective ruleset`, синхронная репликация `@revoked_*` и активного таймера `commit-confirm` |
| Conntrack/NAT, TCP window и `ct mark` | Оригинальные/обратные tuples, `ct zone`, `wan_mark_id` (`0x03FF`) и `qos_class_id` (`0x00FF0000`), принудительный сброс `IPS_BYPASS` для Deep DPI и per-entry `IP_CT_TCP_FLAG_BE_LIBERAL` только для реплицированных `ESTABLISHED` потоков |
| Динамические списки (`Posture`, `TI`, `dns_snoop_ip`) | Полная репликация `@posture_*`, `@crowdsec_ban` и FQDN-сетов `dns_snoop_ip` (с остаточным `TTL`) + независимые per-node потоки `OpenID SSF` |
| Rate limit | Определить, сохраняются ли токены; failover не должен бесконечно обновлять атакующему квоту |
| VPN | Отдельная поддержка состояний или измеренный reconnect (`WireGuard` переезжает за `1` handshake / keepalive на `floating_vip`); `conntrack` не заменяет ключи IKEv2 |
| IPS | Без восстановленного stream state `Suricata` соединение перепроверяется или пересоздаётся (`fail-closed`); отсутствие состояния инспекции никогда не означает `IPS_BYPASS` |
| DHCP | Синхронизация аренд `Kea DHCP HA` (`hot-standby`) по внутреннему sync-каналу |
| Маршрутизация и `BIRD 2` | Перенос `floating_vips` (`IFA_F_NODAD` + GARP/NA), `NTF_PROXY`, `routed_nat_pools` и переключение роли `BIRD 2`/`BFD` (`Graceful Shutdown 65535:0`/`max-metric` ↔ рабочий анонс) без асимметрии `conntrack` |
| Журнал и бэкапы | Индивидуальный `boot_epoch` и `Hash-Chain` каждого узла + независимая выгрузка зашифрованных `node_local` бэкапов с обеих нод (`Active` и `Passive`) |

Для v1 допустимо заявить бесшовное сохранение протестированных TCP/UDP/NAT потоков (включая потоки с завершённым `firewall-l7-guard` handshake) и контролируемое пересоздание сессий `Suricata Deep DPI` / `IPsec`. Эти эксплуатационные границы явно отображаются администратору до включения HA.

### Переключение и обновление

1. Резервный узел подтвердил совместимую версию ПО, `security_epoch`, ресурсы и готовность критических сервисов.
2. Кластер обнаружил отказ и подтвердил право нового владельца через `witness` / fencing (либо оператор выполнил `ha force-promote` со `Step-Up FIDO2` при двойном отказе `Active + witness`).
3. Проверяется актуальность `Revocation Overlay`, `@posture_*` и поколений `ct label`.
4. `firewall-privileged` фильтрует и переносит состояния из внешнего userspace-кэша `conntrackd` в ядро (со сброшенным `IPS_BYPASS` на Deep DPI и отсевом отозванных кортежей), затем атомарно назначаются `floating_vips` (`IFA_F_NODAD` + серия GARP/NA) и переключается профиль анонсов `BIRD 2`.
5. Вернувшийся старый узел стартует строго как `fenced_standby` (`preempt: false` по умолчанию), синхронизирует таблицы и не перехватывает роль без команды оператора.

Для планового A/B-обновления сначала обновляется `Standby`, проходит `Appliance Self-Check`, получает роль через `HA Graceful Drain` (`Graceful Shutdown 65535:0`), после чего обновляется бывший `Active`. Потеря одного только sync-канала при живом `Active` оставляет трафик на `Active` и переводит `Standby` в статус `sync_degraded` с критическим алертом.

## 17. IPS, EDL/TI-фиды, Protective DNS, ZTNA, Deception и границы прикладной фильтрации

### Двухконтурная архитектура IPS (`firewall-l7-guard` на Rust + модульная `Suricata 8+`)

Поскольку транзитная MITM TLS-расшифровка исключена по архитектуре, пропускать `85–95%` шифрованного интернет-трафика (`TLS 1.3`, `QUIC`) через монолитный C-движок глубокого сигнатурного анализа нерационально (расход `2–4 ГБ` RAM и рост `p99` задержки ради чтения открытого рукопожатия), тогда как писать с нуля собственный потоковый TCP-реассемблер и интерпретатор `50 000+` правил `ET/Snort` для `East-West`/legacy-протоколов нецелесообразно. Поэтому подсистема IPS разделена на **два изолированных контура**, работающих поверх единого трёхуровневого конвейера цепочек `FORWARD` (`filter_forward` `prio 0` → `ips_forward` `prio 5` → `ips_mark_commit` `prio 10`, раздел 15):

1. **Гарантии конвейера Netfilter (отсутствие обходов `established`, `synproxy` и перезаписи `ct mark`):**
   - `ct state established,related accept` в `filter_forward` (`priority 0`) завершает только базовую цепочку ACL; пакеты обоих направлений (`original` и `reply`) как для `new`, так и для `established` обязательно проходят `ips_forward` (`priority 5`). IPv6 и внутренний трафик из VPN входят в ту же матрицу покрытия; комбинация `synproxy` с `ips_profile != none` на `FORWARD` заблокирована валидатором.
   - В `NFQUEUE` опция `bypass` для обязательных профилей **выключена** (`fail-closed`). Переполнение очереди, зависший воркер, `memcap`, лимит сборки и `exception-policy` проверяются отдельно.
   - Поскольку ядерный `nfq_set_verdict2` (`NFQ_VERDICT_MARK`) записывает вердикт в пакетный `skb->mark` (`meta mark`), а не в `ct->mark`, воркер IPS при выдаче вердикта выставляет старший **бит-сентинел `0x80000000` (`IPS_VERDICT_PENDING`)** вместе с полем `0x0000FC00`. Следующая цепочка **`ips_mark_commit` (`priority 10`)** переносит биты в `ct mark` **только при наличии `meta mark & 0x80000000 != 0`** (`ct mark set (ct mark & 0xffff03ff) | (meta mark & 0x0000fc00)`) и сразу очищает сентинел — поэтому последующие пакеты, уже обошедшие `NFQUEUE` по `IPS_BYPASS`, никогда не затирают `ct mark` нулями и не конфликтуют с `Multi-WAN PBR` (`0x03FF`) и `QoS` (`0x00FF0000`).

2. **Контур 1 (`P1`, по умолчанию для интернет-периметра): встроенный `firewall-l7-guard` (`100% Rust`):**
   - **Изоляция и TCB:** компактный демон `crates/firewall-l7-guard` (`~32–64 МБ` RAM, `0` строк C в TCB) работает в жёстком `seccomp`/`AppArmor`/`Landlock` sandbox и выделенной `cgroup v2` с **`0` Linux capabilities** (преднастроенные сокеты `NFQUEUE <Q_L7_GUARD>` открываются в `firewall-privileged` и передаются через **`SCM_RIGHTS`**, а `socket(AF_NETLINK, ...)` запрещён в `seccomp-bpf` — аналогично для обёртки `Suricata`; это исключает доступ инспекторов к модификации `nftables`), без доступа к ФС, ключам и сокетам управления и переиспользуя фаззинг-проверенные парсеры `firewall-telemetry`.
   - **Что блокирует inline без запуска `Suricata`:**
     - **`Protocol-Port & ALPN Enforcement`:** запрет маскировки нецелевых протоколов и C2-туннелей (`SOCKS`, `SSH`, сырой TCP/UDP, WireGuard) поверх открытых портов `443`/`8443` — если первый клиентский payload не является валидным `TLS ClientHello` или `QUIC Initial (v1/v2)` с разрешённым `ALPN`, поток немедленно блокируется (`NF_DROP`, `L7_PROTO_MISMATCH`); исходящий **`SMB over QUIC` (`ALPN = "smb"` на `UDP/443`)** в `WAN` блокируется по умолчанию;
     - **Ограниченная анти-evasion сборка рукопожатия (`≤ 12 КБ` / `≤ 12` пакетов на `ct_id`) и контроль `TTL`:** сборка мелких TCP-сегментов `ClientHello`/`ServerHello` (с запасом `12288 Б` под гибридный PQC `X25519MLKEM768`, синхронизированным с окном `ct bytes <= 12288`) и внеочередных `QUIC CRYPTO`-фреймов (`QUIC v1` RFC 9001 и `QUIC v2` RFC 9369) в фиксированном LRU-пуле памяти; **перекрывающиеся TCP-сегменты с различающимся payload (`TCP overlap mismatch`) и пакеты рукопожатия с аномально низким `IP TTL / IPv6 Hop Limit < min_transit_ttl` (защита от insertion/TTL-evasion) немедленно отбрасываются (`NF_DROP`)**;
     - **Инспекция открытых крипто-метаданных:** мгновенная проверка `TLS SNI` / `QUIC SNI` по иммутабельному бинарному `FST/Radix`-снапшоту из `firewall-ti-ingestor` (`ArcSwap`: `Malware/C2`, `NRD`, `Shadow AI`, корпоративные политики для хостов за AD DNS), блокировка вредоносных отпечатков `JA4`/`JA4S` (а для открытых сессий `TLS 1.2` — также `JA4X` и `SSLBL` `SHA-256`), опциональный по профилю запрет обходного `TLS ECH` (`0xfe0d`) и устаревших `SSLv3`/`TLS 1.0/1.1`.

3. **Контур 2 (`P1/P2`, модульный профиль глубокого DPI и NSM): изолированная `Suricata 8+`:**
   - Подключается **точечно** (`IPS_DEEP_DPI_REQ = 0x0800`) только на правилах межсегментной фильтрации **`East-West` / Active Directory / серверных и OT VLAN** (`SMB2/3`, `DCE/RPC`, `Kerberos`, `LDAP`, `NTLM`, `RDP`, открытый `HTTP`/`SQL`/промышленные протоколы) и в сегментах с нормативным требованием сигнатурных баз (`ET Open/Pro`, `PT ESC`, `НКЦКИ`/`FinCERT`), не расходуя ресурсы на обычный HTTPS-периметр (терминирующие DMZ-прокси `WAF` и `Mail Gateway` вынесены на отдельные узлы, см. [future_extensions_architecture.md](future_extensions_architecture.md)).
   - **Обязательная подготовка NIC под inline IPS (`ETHTOOL_GENL`):** на всех транзитных интерфейсах с активными профилями `l7_guard` / `suricata_deep` демон `firewall-agent` принудительно отключает аппаратно-программную склейку супер-пакетов **`GRO` / `LRO` (`generic-receive-offload off`, `large-receive-offload off`)** и программирует **симметричный ключ Toeplitz RSS (`ETHTOOL_SRSSH`)**, чтобы оба направления одного 5-tuple попадали в одну очередь NIC/`NFQUEUE` без латентных сбоев сборки потока. [Suricata 8.0.1: Linux inline/NFQUEUE](https://docs.suricata.io/en/suricata-8.0.1/ips/setting-up-ipsinline-for-linux.html) — источник механизма `NFQUEUE`.

4. **Строгий контракт `Stream Bypass` (запрет «порога по байтам» и туннельных обходов):**
   - **Полный запрет слепого bypass по объёму:** автоматическая выдача bypass «после первых `N КБ` потока» (`stream.inline` byte-depth bypass) **запрещена** и в `firewall-l7-guard`, и в `Suricata` — набивка трафика мусором никогда не освобождает соединение от инспекции.
   - **Только валидированное двустороннее крипто-рукопожатие + белый список `ALPN`:** бит `IPS_BYPASS` (`0x00001000` в маске `0x0000FC00`) выставляется **исключительно** после успешной проверки обоих направлений: для `TLS 1.2/1.3` — валидные `ClientHello` + `ServerHello` и переход к `Application Data`; для `QUIC v1/v2` — проверенные `Initial`/`Handshake` обоих пиров и переход к `1-RTT`; для `SSH` — валидный обмен `KEXINIT`/`HASSH` и переход после `NEWKEYS`, **при условии**, что порт и `ALPN` входят в явный белый список профиля (по умолчанию `["h2", "http/1.1", "h3"]` на `443`).
   - **Ядерная блокировка bypass для корпоративных протоколов (`IPS_NO_FASTPATH = 0x2000`):** для межсегментных правил `East-West`/AD компилятор принудительно выставляет в `ct mark` флаг `IPS_NO_FASTPATH` (`0x2000`), при котором `ips_mark_commit` на уровне ядра подавляет `IPS_BYPASS` и запрещает уход в `nf_flowtable`. Туннелируемые и директивные протоколы — **`LDAPS` (`636`/`3269`)**, **`SMB over QUIC` (`ALPN = "smb"`)**, `Kerberos`, `LDAP`, `DCE/RPC`, `SMB2/3`, `NTLM`, `WinRM` (`5986`), `RDP/TLS` (`3389`) и потоки без валидного `ALPN` — **никогда не получают `IPS_BYPASS`**.

#### `Suricata 8+ Rust NSM Mode` (для модульного профиля `East-West`) и сквозной `Community ID v1`

В сегментах, где активирован Контур 2 (`Suricata 8+`), задача глубокого транзакционного NSM (то, что недоступно из первых `≤ 12` пакетов / `≤ 12 КБ` `Split-Path` в `firewall-telemetry`) закрывается без встраивания C++ `Zeek` за счёт memory-safe **Rust-парсеров Suricata 8+** (`nom`/Rusticata):

* **Протокольное покрытие `EVE NSM` (Rust):** структурированные журналы транзакций **`krb5`** (типы тикетов/шифрования, ошибки AS/TGS), **`smb`** (шары, пути файлов, операции, статус), **`ldap`** (bind/search-фильтры), **`dcerpc`** (интерфейсы/opnum), **`rdp`**, **`ssh`** (`HASSH` клиента и сервера), **`http`/`http2`**, **`dns`**, **`tls`/`x509`**, **`quic`** и метаданные **`fileinfo`** *(потоковый расчёт `fileinfo_sha256` на inline `NFQUEUE` по умолчанию **выключен** (`false`), чтобы передача крупных файлов по `SMB`/`HTTP` не задерживала пакетные воркеры; расчёт хэшей файлов включается только на пассивной копии трафика `Port Mirroring`)*.
* **Строгий `Zero-Disk-Write` (`SOCK_STREAM` UNIX-сокет в RAM):** запись `eve.json` на накопитель шлюза **запрещена**. `firewall-l7-guard` и `Suricata` пишут структурированные события исключительно в потоковые локальные сокеты **`unix_stream`** в `tmpfs` (`/run/firewall-telemetry/*.sock` с framing по строкам и жёстким лимитом длины сообщения, что исключает обрезку длинных `EVE JSON` с цепочками `X.509`/`DNS`, присущую `unix_dgram`), откуда `firewall-telemetry` вычитывает поток в неблокирующий кольцевой буфер RAM (`drop-oldest` — **никогда не блокирует `NFQUEUE`-воркеры**), маппит в **`OCSF`** и отправляет `Push-Only` по `HTTP/1.1 mTLS` через изолированный **`vrf-telemetry`** (`table 251`) на `Companion VM`.
* **Сквозной корреляционный ключ `Community ID v1`:** расчёт SHA-1 от `pre-NAT` 5-tuple (`seed: 0`, формат `1:<base64>`) синхронно включён в `firewall-l7-guard`, `Suricata` (`community-id: true`), `firewall-telemetry` (`Split-Path`), `firewall-diag` (`PCAPNG`) и на внешних NDR-сенсорах (`Port Mirroring`), обеспечивая `1-в-1` склейку объёмов, алертов IPS и L7-транзакций даже после `Stream Bypass` и HA failover.

Пример декларативной схемы двухконтурного `ips`:

```yaml
ips:
  community_id_v1:
    enabled: true
    seed: 0                                     # синхронизировано с firewall-telemetry и внешним NDR
    tuple_scope: pre_nat
  nic_offload_guard:
    disable_gro_lro: true                       # ETHTOOL_GENL: исключает склейку супер-пакетов перед NFQUEUE
    symmetric_rss_toeplitz: true                # ETHTOOL_SRSSH: оба направления 5-tuple на один воркер
  connmark_contract:
    verdict_pending_bit: "0x80000000"           # сентинел в meta mark: защита ct mark от затирания нулями
    mask: "0x0000FC00"                          # фиксация в ct mark строго в цепочке ips_mark_commit (prio 10)
    l7_guard_req_bit: "0x00000400"
    deep_dpi_req_bit: "0x00000800"
    bypass_bit: "0x00001000"
    no_fastpath_bit: "0x00002000"               # ядерный запрет IPS_BYPASS и nf_flowtable

  l7_guard:                                     # Контур 1 (P1, 100% Rust, 0 caps через SCM_RIGHTS)
    enabled: true
    nfq_range: [0, 3]
    memory_max_mb: 64                           # строгий cgroup v2 + seccomp sandbox
    handshake_reassembly_max_bytes: 12288       # 12 КБ под гибридный PQC X25519MLKEM768 (== tap window)
    handshake_max_packets: 12
    min_transit_ttl: 4                          # NF_DROP на низкий TTL/HopLimit в фазе рукопожатия (anti-evasion)
    reject_tcp_segment_overlap: true            # NF_DROP при коллизии байт в перекрывающихся TCP-сегментах
    block_smb_over_quic_wan: true               # запрет ALPN="smb" на внешнем периметре

  suricata_deep_dpi:                            # Контур 2 (P1/P2, опциональный модуль для East-West / комплаенса)
    enabled: false                              # включается при наличии правил с engine: suricata_deep
    nfq_range: [4, 7]
    nsm_eve_export:
      disk_logging_allowed: false               # строгий Zero-Disk-Write на шлюзе
      transport: unix_stream                    # /run/firewall-telemetry/suricata-eve.sock (без обрезки >64 КБ)
      max_record_bytes: 262144
      non_blocking_on_full: true
      rust_loggers: [alert, krb5, smb, ldap, dcerpc, rdp, ssh, dns, http, tls, quic, fileinfo]
      fileinfo_sha256: false                    # выключено в inline NFQUEUE против стагнации SMB-воркеров

  stream_bypass:
    mode: strict_validated_handshake_only       # byte-depth / volume bypass жёстко запрещён!
    allowed_protocols: [tls_12_13, quic_v1_v2, ssh_v2]
    allowed_alpn_on_443: ["h2", "http/1.1", "h3"]
    never_bypass_ports: [389, 636, 445, 135, 88, 3268, 3269, 3389, 5985, 5986]
    never_bypass_alpn: ["smb", "ldap", "msrpc"]

  profiles:
    - id: wan-encrypted-strict
      engine: l7_guard
      fail_mode: closed
      enforce_protocol_on_port: true
      block_tls_ech: false                      # включается явно в управляемых корпоративных сегментах
    - id: internal-ad-nsm
      engine: suricata_deep
      fail_mode: closed
      force_no_fastpath: true                   # выставляет IPS_NO_FASTPATH (0x2000) в ct mark
```

| Событие | Строгий профиль | Профиль доступности |
|---|---|---|
| Демон IPS (`firewall-l7-guard` / `Suricata`) остановлен | Требующие этот контур потоки блокируются | Обход допустим только как заранее согласованный режим с сигналом тревоги |
| Очередь/память исчерпана | Нет скрытого перехода в allow | Ограниченный и наблюдаемый режим деградации по политике |
| Сигнатуры не обновились | Последний проверенный набор, сигнал об устаревании | То же; срок допустимого отставания согласован |
| Новые сигнатуры ошибочны | Атомарная публикация либо откат до подтверждённого набора | Сначала проверка на PCAP и ограниченное внедрение |
| Failover без stream state | Пересоздание защищаемых соединений | Исключение только в объявленном профиле с измеренным риском |

Устройство должно показывать разницу между «IPS запущена», «есть активные сигнатуры» и «этот поток реально проверяется и может блокироваться». Приёмка включает безопасный тестовый payload с сигнатурой, positive control и подтверждение отсутствия его доставки.

Обновление feeds проверяет происхождение, подпись при наличии механизма подписи, размер, срок и формат. При отсутствии подписи не заявлять криптографическую подлинность feed. Ошибочный feed не должен массово отключить сеть без предусмотренного staged rollout.

### Подсистема EDL, TI/IoC-фидов, Protective DNS и репутации (`firewall-ti-ingestor`)

Для централизованной и безопасной работы с внешними динамическими списками, индикаторами компрометации и репутацией выделяется непривилегированный Rust-демон **`firewall-ti-ingestor`** (профиль `P1`). Он не имеет `CAP_NET_ADMIN`, `CAP_BPF` и прямого доступа к ядру: демон скачивает, валидирует, агрегирует и прогоняет списки через глобальные защитные фильтры (**Safety Guardrails**), передавая проверенные артефакты по типизированному IPC в `Control Plane` для инкрементальной публикации по целевым контурам (**Multi-Layer IoC Fan-Out**).

- **Сетевая и ресурсная изоляция инжестора:** все исходящие HTTP(S)/TAXII/MISP-запросы выполняются через строгую `OUTPUT`-политику, с TLS 1.3 (поддержка `mTLS`, `Bearer`/API-ключей из `TPM`/хранилища секретов и опционального certificate pinning), заголовками `ETag` / `If-Modified-Since`, жёстким лимитом размера ответа, времени и памяти (`cgroup v2`), а также **похоповым `Anti-SSRF`-контролем**: допускается не более **`max_https_redirects: 3`** строго по `HTTPS` (для совместимости с облачными CDN `GitHub`/`Cloudflare`/`IPinfo`/`MaxMind`), но **на каждом хопе редиректа** заново выполняется независимый DNS-резолв и проверка целевого IP против запрещённых диапазонов (`0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/4`, `255.255.255.255/32`, `::/128`, `::1`, `::ffff:0:0/96`, `fe80::/10`, `ff00::/8`, `vrf-mgmt`, `vrf-telemetry`, `ha-sync`, локальных `node_addresses`/`floating_vips` и внутренних RFC1918/ULA-адресов, кроме явно объявленных локальных серверов CMDB/MISP).

```mermaid
flowchart LR
    SRC["Внешние и локальные источники<br/>HTTPS EDL (Allow/Deny), GeoIP MMDB (IPinfo Lite/BYO),<br/>STIX 2.1/TAXII 2.1, MISP/OpenCTI, ASN/Fullbogons,<br/>ABP/Hosts/NRD/RPZ, DoH lists, JA4/SSLBL, CrowdSec"] --> ING["firewall-ti-ingestor (Rust, unprivileged)<br/>Per-Hop Anti-SSRF, парсер MMDB, CIDR aggregation,<br/>суффиксная дедупликация → бинарный FST/Radix, TTL/Aging"]
    ING --> GRD["Global Safety Guardrails<br/>Never-Block Allowlist, Blast-Radius/Delta + Cold-Start,<br/>Global CIDR & FST RAM Budget, GeoIP Linter, Audit, LKG"]
    GRD -->|"IP / CIDR / GeoIP / ASN / Fullbogons / Баны (+ sync IPCTNL_MSG_CT_DELETE)"| NFT["nftables sets (pipapo) + ctnetlink teardown + опц. XDP"]
    GRD -->|"Бинарный FST/Radix (memfd + ArcSwap) + NRD/DoH/Shadow AI"| DNS["firewall-dns-proxy (100% Rust Front-End)<br/>UDP/TCP/DoT, Raw L1+Singleflight, Per-VLAN/ZTNA,<br/>CNAME/rpz-ip, opt-in ECH strip, NXDOMAIN+EDE 15/17, dns_snoop_ip"]
    DNS -->|"127.0.0.1 (промахи L1-кэша)"| UNB["Unbound (loopback-only sandbox)<br/>Статичный DNSSEC-рекурсор, 0x20/QNAME-min,<br/>RRL + мини-фид rpz-nsdname/nsip (<=5k)"]
    GRD -->|"FST SNI / JA4 / JA4X (TLS 1.2) / SSLBL"| IPS["firewall-l7-guard (Rust, P0/P1) + опц. Suricata"]
    GRD -.->|"Out-of-Band Enrichment (GreyNoise/AbuseIPDB/RDAP)"| SOC["Companion VM / SIEM (vrf-telemetry Push)"]
```

#### Матрица поддерживаемых классов списков, TI/IoC и репутации

| Класс / механизм | Источники и протоколы | Целевой контур и способ применения |
|---|---|---|
| **EDL (`External Dynamic Lists`) — `ALLOW`, `DENY` и `Shadow AI`** | HTTPS (`ETag`/`If-Modified-Since`, `mTLS`/Bearer), NetSet/CSV/JSON: облачные диапазоны (`Microsoft 365` с обязательным `clientrequestid`, `Google Workspace`, `AWS`/`Cloudflare`, корпоративные CMDB/партнёры), категории **AI & LLM Endpoints** (*Approved Corporate AI* vs *Consumer/Shadow AI*) и блоклисты (`Spamhaus DROP/EDROP`, `FireHOL`, `DShield`, `Abuse.ch Feodo`) | `nftables` interval sets (`pipapo`, **строго без per-element kernel `timeout`** — ротация выполняется атомарным diff из userspace) с синхронным батчевым сбросом `conntrack`+`nf_flowtable` (`IPCTNL_MSG_CT_DELETE`) по добавленной дельте `DENY`, `firewall-dns-proxy` + `firewall-l7-guard` (общий бинарный FST-снапшот `Shadow AI`/доменов) + привязка `edl:<id>` прямо в правилах `policy-ir` (включая `ALLOW`, `DENY`, `!EDL`) |
| **Модульный `GeoIP` (`Country + ASN`)** | **По умолчанию:** **`IPinfo Lite`** (`CC BY-SA 4.0`, разрешено коммерческое встраивание, ежедневные обновления `Country + ASN` в `MMDB`/`CSV` без лицензионных ограничений MaxMind); **BYO / альтернативы:** `MaxMind GeoLite2/GeoIP2`, `DB-IP`, RIR Delegated Stats или оффлайн-пакет `MMDB` для air-gap (ключ источника хранится в `TPM`/секретах) | Memory-safe парсинг `MMDB`/`CSV` в непривилегированном `firewall-ti-ingestor` (Rust `maxminddb`) → `CIDR aggregation` IPv4/IPv6 → стабильные `nftables sets` (`@addr_<uid8>_v4/v6`) для объектов `geoip:<CC>`. Из-за Anycast/CDN и тривиального обхода через VPN линтер `policy-ir` рекомендует применять `GeoIP` преимущественно как **allowlist на входящих WAN-публикациях** (а не тотальный `DENY` на egress) с принудительным вычитанием `Never-Block Allowlist` (ACME, CDN, мониторинг) |
| **TI / IoC-фиды (`MISP`, `OpenCTI`) и `Sightings`** | **STIX 2.1 / TAXII 2.1**, **`OpenCTI`** (граф знаний ATT&CK + автоматический decay), **MISP** API/feeds, CERT/FinCERT/НКЦКИ: `IP/CIDR`, `Domain/FQDN`, `URL`, `JA4`/`JA4X`, `TLS Cert SHA-256`, `File SHA-256` с полями `confidence`, `severity`, `ttl`; мониторинг **Certificate Transparency (CT logs)** на `Companion VM` для выявления фишинговых сертификатов на брендовые домены | Multi-Layer Fan-Out: `IP` → `nftables` (+ `IPCTNL_MSG_CT_DELETE`); `Domain` → `firewall-dns-proxy` + `firewall-l7-guard` (FST) + опц. `Suricata`; `JA4`/`SSLBL` → `firewall-l7-guard` + опц. `Suricata`; `URL`/`File SHA-256` → опц. `Suricata` (в сегментах с открытым HTTP/SMB). При срабатывании IoC по `feed_id` `Companion VM` асинхронно возвращает в TIP объект **`STIX 2.1 Sighting`**, замыкая цикл приоритезации SOC |
| **Гибридный Protective DNS: `firewall-dns-proxy` (100% Rust) → `127.0.0.1` → минимальный `Unbound`** | Разноформатные фиды (`RPZ` HTTPS/`AXFR`/`IXFR`, `Adblock/ABP`, `Hosts`, списки доменов `HaGeZi`/`OISD`/`Abuse.ch`), ежедневные фиды свежезарегистрированных доменов **`NRD`** (TLD/CZDS-зоны, порог 7–30 дней), локальный кэш **`NOD`** (впервые увиденные домены), внутренние **`Decoy DNS`** (на `Dark-IP`), списки `DoH`/`DoT`-резолверов и canary-домены | **1) Memory-safe периметр и изолированный `Raw L1 + Singleflight` (`firewall-dns-proxy`, Rust):** на базе zero-copy парсера **`domain`** (NLnet Labs) / `hickory-proto` + `rustls` принимает из LAN/VLAN/VPN запросы строго по **`UDP/53`, `TCP/53` и `DoT (TCP/853)`** (приём `DoH/DoQ` из клиентских VLAN отключён для минимизации HTTP/2 и HTTP/3 поверхности атаки на шлюзе), полностью убирая C-парсер `Unbound` с недоверенных сокетов. **Инвариант отсутствия межсегментного отравления кэша (`L1 Cache Isolation`):** общий `L1-кэш + Singleflight` хранит **исключительно сырые немутированные ответы `Unbound`** (с результатами валидации `DNSSEC`), а профильные политики `Per-VLAN / ZTNA`, анти-CNAME-клоакинг (`rpz-ip`), `SafeSearch`, opt-in `ECH strip` и синхронный `dns_snoop_ip` применяются строго **после** чтения из `L1` индивидуально для профиля клиента.<br>**2) Компактный бинарный `FST/Radix` + атомарный `ArcSwap` (1–5M доменов без `IXFR` и скачка RAM ×2):** `firewall-ti-ingestor` нормализует фиды, выполняет **суффиксную дедупликацию** (сжатие на `40–70%`), вычитает `Never-Block Allowlist` и собирает иммутабельный бинарный `FST`/обратное суффиксное дерево (`memfd`/`tmpfs`, `~30–60 МБ` RAM на `1–5M` записей), которое прокси переключает атомарно за микросекунды.<br>**3) Отказ от подставного Sinkhole IP в пользу `NXDOMAIN + RFC 8914 EDE`:** вместо возврата синтетических `192.0.2.x`/`2001:db8::` (которые конфликтуют с `@fullbogons` и провоцируют заражённые хосты на бесполезный TCP SYN-шторм в `conntrack`) заблокированные домены и `NRD` детерминированно получают **`NXDOMAIN` с расширенным кодом `RFC 8914 EDE` (`15: Blocked` / `17: Filtered` + `feed_id`/`rule_id`)**, а полная атрибуция заражённого клиента (`src_ip`, `VLAN`, `ZTNA sub`, `qname`, `feed_id`, `Community ID v1`) мгновенно фиксируется самим `firewall-dns-proxy` в **`OCSF DNS Activity (4003)`**. Вырезание **`ech` (`SvcParamKey=5`) из `HTTPS`/`SVCB` (type 65)** (с сохранением `alpn=h3` и обязательным сбросом `AD=0`/`RRSIG` при любой мутации ответа) по умолчанию **выключено (`opt-in`)** и активируется явно только для управляемых корпоративных профилей.<br>**4) Минимальный бэкенд-рекурсор (`Unbound` строго на `127.0.0.1` + путь `P2+`):** в жёстком `seccomp`/`AppArmor`/`chroot` sandbox со статичным конфигом выполняет рекурсивную итерацию от корня и валидацию **`DNSSEC`** (`0x20`, `harden-glue`, `harden-below-nxdomain`, `qname-minimisation`, RRL) + опциональный крошечный (`≤ 5k` записей) фид **`rpz-nsdname`/`rpz-nsip`** против bulletproof NS делегаций. В `P0` MVP допускается стартовый `Unbound`, в `P1` перед ним ставится `firewall-dns-proxy`, а в `P2+` бэкенд за `127.0.0.1` может быть бесшовно заменён на чистый Rust `hickory-recursor` |
| **Доменные репутационные списки (`DBL` / `SURBL` / `URIBL`)** | Предзагруженные фиды доменной репутации в `firewall-ti-ingestor` (опционально локальный асинхронный `Unbound` для обогащения) | Компилируются в общий бинарный `FST` для `firewall-dns-proxy` и `firewall-l7-guard`. Синхронные live DNSBL-запросы на транзитном `L3/L4` тракте запрещены по архитектуре |
| **`ASN → CIDR`, `Fullbogons` и `RPKI`** | Базы `ASN → Prefix` (включая единую MMDB `IPinfo Lite`), динамические `Fullbogons` (Team Cymru IPv4/IPv6), `Spamhaus DROP/EDROP`, валидатор **`RPKI RTR`** (ROA) | Автокомпиляция правил по `ASN` и `Fullbogons` в агрегированные `nftables sets` (`@fullbogons_v4/v6`, применяемые **исключительно** на интерфейсах внешних зон с `bogons_filter: strict` и в опциональном `XDP`-контуре строго **после** узких протокольных правил `DHCPv4/v6`, `NDP hoplimit=255` и `MLD hoplimit=1`, без «слепого» вычитания `0.0.0.0/8` или `::/128`); валидация BGP-анонсов через нативный `RPKI-RTR` в **`BIRD 2`** против route hijacking / route leaks |
| **`JA4`/`JA4X` и `SSLBL`** | Фиды вредоносных TLS-отпечатков (`JA4+` malware DB) и скомпрометированных/C2-сертификатов (`Abuse.ch SSLBL` SHA-1/SHA-256) | Атомарные in-memory таблицы (`ArcSwap`) во встроенном **`firewall-l7-guard`** (`JA4` для `TCP TLS 1.2/1.3` + `QUIC v1/v2 Initial`; `JA4X`/`SSLBL` для открытых сертификатов `TLS 1.2`) + инкрементальные datasets в опциональной `Suricata` (`P1/P2`) |
| **Анонимайзеры и сканеры** | Категоризированные EDL: `Tor Exit Nodes`, `Commercial VPN`, `Residential Proxies`, `Known Internet Scanners` | Точечные политики на входе в `ZTNA/VPN` и публичные `DNAT`-сервисы (например, запрет подключения к корпоративному VPN с Tor и ботнет-прокси без тотальной блокировки обычного трафика) |
| **Локальная поведенческая репутация и `Out-of-Band` Enrichment** | Локальный скоринг сигналов из `firewall-l7-guard`, `Suricata`, `Deception`, ошибок SSH/VPN/API + опциональная интеграция **`CrowdSec` (`LAPI`/`CAPI`)**; асинхронное кэшируемое обогащение (`GreyNoise`, `AbuseIPDB`, `RDAP`, `ASN`) | Пороговые действия по локальной репутации (`score >= 85` → временный бан в точечном host-set `@crowdsec_ban_v4/v6` без `auto-merge`, с ядерным `flags timeout` **и обязательным синхронным вызовом `IPCTNL_MSG_CT_DELETE` в `firewall-privileged` для мгновенного сброса `nf_flowtable`**; `50..84` → усиленный IPS / rate-limit / alert). Внешние Reputation API вызываются строго **out-of-band** на `Companion VM` |

#### Глобальные `Safety Guardrails` (защита от отравленного фида, `Cold-Start` deadlock и ядерного OOM)

Все динамические источники (`EDL`, `GeoIP`, `TI/IoC`, `RPZ`/доменные фиды, `ASN`, `CrowdSec`, `Deception`) проходят через единый слой детерминированной защиты перед публикацией в ядро или `firewall-dns-proxy`/`Unbound`:

1. **Единый глобальный `Never-Block Allowlist`:** неприкасаемые IP/CIDR и домены (WAN-шлюзы, локальные подсети/RFC1918/ULA, серверы DNS/NTP, `vrf-mgmt`, `vrf-telemetry`, `ha-sync`, VPN-пиры, корпоративный IdP, ACME/Let's Encrypt, критичные SaaS и домены обновлений) принудительно вычитаются из любых запретительных фидов, `GeoIP`, доменных списков `firewall-dns-proxy` и автобанов.
2. **Blast-Radius, контроль аномальной дельты и безопасный `Cold-Start`:** валидатор отклоняет обновление фида целиком (с алертом оператору), если оно содержит `0.0.0.0/0` или `::/0`, префиксы шире допустимого порога (по умолчанию `< /8` для IPv4 и `< /20` для IPv6), превышает `max_entries` либо демонстрирует аномальный скачок/обнуление (`max_delta_percent`, например резкий рост более чем в 3× или падение на >80% относительно предыдущего снимка). **При первичной загрузке нового фида, когда локальный снимок `LKG` ещё отсутствует (`cold_start_bypass_delta: true`), проверка `max_delta_percent` однократно пропускается**, но жёсткие инварианты `Never-Block Allowlist`, `min_prefix_len_v4/v6` и `max_entries` применяются в полном объёме.
3. **Глобальный потолок памяти ядерных `nftables sets` и запрет смешения `interval + timeout`:** суммарное число CIDR-элементов во всех одновременно активных наборах `EDL`/`GeoIP`/`ASN`/`TI` ограничено **глобальным бюджетом `max_total_cidr_elements` (по умолчанию `500 000`, масштабируется по профилю RAM)**, что гарантирует отсутствие ядерного OOM в момент пикового удвоения памяти (`2×`) при атомарной транзакции `pipapo`. Кроме того, компилятор жёстко разделяет два типа наборов Linux `nftables`: **интервальные наборы (`flags interval; auto-merge`) никогда не используют ядерный `flags timeout`** (устаревание ведётся в userspace через атомарные дельты), а **динамические баны и `dns_snoop_ip` используют строго точные host-ключи (`ipv4_addr` / `ipv6_addr`, без `interval`) с ядерным `flags timeout`**.
4. **Раздельный `fail-mode`, `Last-Known-Good` (LKG) и `Stale TTL`:**
   - для **`allow-EDL`** и **`GeoIP`** при сбое источника сохраняется `LKG` с алертом (исключает случайное отключение доступа к Microsoft 365 / партнёрам / разрешённым странам);
   - для **`deny-EDL` / TI-фидов** `LKG` удерживается не дольше `stale_ttl`, после чего устаревшие IoC истекают (предотвращает вечную блокировку переехавших IP), с обязательным алертом;
   - для инвертированного **`!EDL`** и **`!geoip`** пустой или непроверенный источник при публикации политики всегда даёт **fail-closed** (раздел 9).
5. **`Audit / Shadow Mode`, контроль ОЗУ доменных списков (`Suffix Dedup` + бинарный `FST`/`ArcSwap`) и линтер `GeoIP`:** каждый новый фид поддерживает режим `audit` с фиксацией `feed_id`, `ioc_type`, `confidence` и `rule_id`. Предкомпиляция доменных фидов в `firewall-ti-ingestor` с суффиксной дедупликацией в компактный иммутабельный `FST`/Radix-снапшот (`memfd`/`tmpfs`, жёсткий лимит `max_domain_entries` и `cgroup v2` квота RAM) и атомарная замена указателя в `firewall-dns-proxy` исключают OOM и сброс кэша даже на `1–5M` доменах. Линтер `policy-ir` выдаёт предупреждение при использовании `geoip:<CC>` в `DENY`-правилах на исходящем тракте.

Пример декларативного описания `EDL`, `GeoIP`, `TI`-фидов, гибридного **`firewall-dns-proxy → Unbound`** и глобальных `Guardrails`:

```yaml
threat_intel:
  global_guardrails:
    max_total_cidr_elements: 500000             # глобальный бюджет pipapo sets (защита от OOM при 2x atomic swap)
    forbid_interval_set_kernel_timeout: true    # interval sets управляются диффами userspace; timeout — только на host sets
    cold_start_bypass_delta: true               # при первом старте без LKG проверяются лимиты/маски, но не delta%
    max_https_redirects: 3                      # с обязательной per-hop DNS + IP Anti-SSRF валидацией каждого редиректа
  never_block_allowlist:
    cidrs: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "198.51.100.1/32"]
    domains: ["idp.corp.example", "updates.firewall.example", "acme-v02.api.letsencrypt.org"]
  geoip:
    provider: ipinfo_lite                       # ipinfo_lite (CC BY-SA 4.0) | maxmind_byo | rir | airgap_mmdb
    format: mmdb
    refresh_interval: 24h
    on_fetch_error: keep_lkg_alert
    warn_on_egress_deny: true                   # предупреждение о Anycast/CDN при DENY на egress
    subtract_never_block: true
  dns_protection:
    frontend:
      engine: firewall_dns_proxy                # 100% Rust (domain/hickory-proto + rustls); в P0 допустим unbound_only
      client_transports: [udp, tcp, dot]        # DoH/DoQ на клиентских VLAN отключены для минимизации TCB
      l1_cache_max_mb: 64
      l1_cache_mode: raw_upstream_only          # кэшируются строго сырые ответы Unbound; политики — после L1!
      block_response_mode: nxdomain_ede15       # детерминированный NXDOMAIN + RFC 8914 EDE 15/17 (без Sinkhole IP!)
      ech_strip_default: false                  # opt-in только на выбранных управляемых профилях
      clear_ad_rrsig_on_mutation: true          # инвариант DNSSEC при любой мутации ответа (ECH strip / SafeSearch)
      sync_dns_snoop_netlink: true              # нативный синхронный dns_snoop_ip -> nftables host-set до отдачи ответа
      kea_local_zones_in_memory: true           # мгновенные DHCP-записи в RAM без рестарта кэша
      ocsf_export: direct_telemetry_unix        # прямой OCSF DNS Activity (4003) -> firewall-telemetry
    snapshot_compiler:
      format: fst_reverse_radix                 # иммутабельный бинарный снапшот в memfd/tmpfs (~30-60 МБ на 1-5M доменов)
      reload_mode: atomic_arcswap               # 0 мс простоя, без сброса кэша и без IXFR
      suffix_deduplication: true                # сжатие поддоменов (экономия 40-70% записей)
      max_domain_entries: 5000000               # строгий лимит под cgroup v2
      post_resolve_checks: [qname, cname_chain, rpz_ip] # анти-CNAME-клоакинг и блокировка по итоговым A/AAAA
    backend_recursor:
      engine: unbound_loopback                  # unbound_loopback (127.0.0.1 sandbox) | hickory_recursor (опц. P2+)
      listen: "127.0.0.1:5353"                  # нулевое прослушивание LAN/WAN; конфиг статичен
      dnssec_validate: true
      ns_rpz_bulletproof_only: true             # опц. только компактный фид rpz-nsdname/rpz-nsip (bulletproof NS)
      ns_rpz_max_entries: 5000
    block_doh_dot_bypass: true
    doh_canary_domains: ["use-application-dns.net", "mask.icloud.com"]
    nrd_min_age_days: 14
    nrd_action: nxdomain_ede15                  # alert | nxdomain_ede15
    nod_cache_max_entries: 250000               # локальный кэш впервые увиденных доменов (в RAM)
    exfil_detector:
      shannon_entropy_threshold: 4.1
      max_label_len: 52
      txt_null_rate_limit_per_min: 60
    policy_profiles:                            # Per-VLAN и Per-Identity (ZTNA) политики поверх сырого L1-кэша
      - tag: servers
        subnets: ["10.20.0.0/24"]
        feeds: [malware-c2, nrd-14d]
        ech_strip: false
      - tag: corp
        subnets: ["10.100.0.0/24"]
        ztna_groups: ["corp-users"]
        feeds: [malware-c2, nrd-14d, shadow-ai-deny, trackers]
        blocked_tlds: ["zip", "mov"]
        ech_strip: true                         # явный opt-in для корпоративных рабочих станций
      - tag: guest
        subnets: ["10.200.0.0/24"]
        feeds: [malware-c2, nrd-14d, ads-trackers]
        enforce_safesearch: true
  edl_feeds:
    - id: ms365-endpoints
      purpose: allow
      url: "https://endpoints.office.com/endpoints/worldwide?clientrequestid=b10c5ed1-bad1-445f-b386-b919946339a7"
      refresh_interval: 1h
      max_entries: 5000
      on_fetch_error: keep_lkg_alert
    - id: spamhaus-drop
      purpose: deny
      mode: enforce # audit | enforce
      url: "https://www.spamhaus.org/drop/drop_v4.json"
      refresh_interval: 6h
      stale_ttl: 72h
      max_entries: 50000
      max_delta_percent: 50
      min_prefix_len_v4: 8
  ti_feeds:
    - id: corp-misp-taxii
      protocol: taxii21 # taxii21 | misp
      url: "https://ti.internal.corp/taxii2/"
      auth_ref: "tpm://ti/taxii-mtls"
      min_confidence: 75
      ioc_ttl_default: 7d
      fanout: [nftables, dns_proxy_fst, l7_guard_fst_ja4_sslbl, suricata_optional]
  behavioral_reputation:
    provider: crowdsec_lapi # local_scoring | crowdsec_lapi
    drop_score_threshold: 85
    inspect_score_threshold: 50
    ban_timeout: 4h
```

### JA4/SNI без MITM, ZTNA, ядерные приманки `Dark-IP`, `Shadow AI Governance` и `BGP RTBH/FlowSpec`

- **Контроль шифрованного трафика без MITM (`JA4` + `SNI` + `QUIC`/`ECH` + гибридный контур `firewall-dns-proxy → Unbound`):** используется устойчивое к рандомизации расширений семейство **`JA4`/`JA4S`/`JA4T`** с подключаемыми фидами вредоносных отпечатков (`JA4+` malware DB). *(Важное криптографическое ограничение: отпечаток сертификата **`JA4X`** и списки **`SSLBL`**, а также пассивная проверка сроков сертификатов без MITM технически применимы только к `TLS 1.2` и стартовым открытым сессиям, так как в **`TLS 1.3` (RFC 8446)** и **`QUIC` (RFC 9001 / `QUIC v2` RFC 9369)** сообщения `Certificate` зашифрованы).* Инспекция `SNI` и `JA4` выполняется как в TCP TLS, так и в пакетах `QUIC Initial (v1/v2)` с ограниченной сборкой фрагментированных `CRYPTO`-фреймов (`≤ 12 КБ` под гибридный PQC `X25519MLKEM768`) и жёстким per-source rate-limit на крипто-дешифровку `Initial`. Для управляемых корпоративных сегментов (где клиенты не требуют end-to-end `AD=1` DNSSEC на конечном хосте) `firewall-dns-proxy` по политике профиля вырезает параметр `ech` (`SvcParamKey=5`) из `HTTPS`/`SVCB (type 65)` (сохраняя `alpn=h3` и сбрасывая `AD`/`RRSIG`) с одновременной блокировкой обхода через публичные `DoH`/`DoT`/`DoQ` и возвратом `NXDOMAIN` на canary-домены (`use-application-dns.net`, `mask.icloud.com`). Клиентские запросы из LAN принимаются по `UDP/53`, `TCP/53` и `DoT (TCP/853)` (приём `DoH/DoQ` из клиентских VLAN исключён для минимизации HTTP/2 и HTTP/3 поверхности атаки на шлюзе), а бэкенд-рекурсор **`Unbound`** изолирован строго на `127.0.0.1` в `seccomp`/`AppArmor`/`chroot` с обязательными `DNSSEC`, `use-caps-for-id: yes`, `harden-glue: yes`, `harden-below-nxdomain: yes`, `qname-minimisation: yes` и `RRL`.
- **ZTNA поверх WireGuard и аппаратная аттестация филиалов (`TPM 2.0`):** доступ строится от подтверждённой идентичности (`OIDC + WebAuthn` + оценка `device posture`), а не статической подсети VPN. Control Plane мапит пир пользователя в ролевой `nftables set` со строгим ядерным `timeout` сессии и мгновенным отзывом (`IPCTNL_MSG_CT_DELETE`). Для филиальных шлюзов перед подъёмом `Site-to-Site` туннеля выполняется проверка **TPM 2.0 Remote Attestation (`PCR Quote` / `LDevID`)**, подтверждающая загрузку подлинного подписанного образа (`UKI + dm-verity`).
- **Бездемонные сетевые приманки (`nftables @dark_ips` + `Decoy DNS`) и автоматические `BGP RTBH` / `FlowSpec`:** вместо запуска отдельного слушающего сокеты userspace-демона на шлюзе детекция внутреннего сканирования и горизонтального перемещения реализуется в **0 строк слушающего кода** ядерным правилом `nftables` (`ip daddr @dark_ips_v4` / `ip6 daddr @dark_ips_v6` → `nfnetlink_log` + мгновенный `drop`, с исключением адресов сканеров ИБ) в сочетании с `Decoy DNS`-записями в памяти `firewall-dns-proxy` (при необходимости интерактивные ловушки `OpenCanary` выносятся на отдельные микро-VM в VLAN). При внешнем DDoS агент через **`BIRD 2`** отправляет апстриму/скрабберу `/32` blackhole-анонс (**`BGP RTBH`**, RFC 5635) либо правило **`BGP FlowSpec`** (RFC 8955/8956, строго под защитой `Policy Guard`, `Never-Block Allowlist` и `max_active_announcements`).
- **Контур `Shadow AI Governance` (`P1`, без MITM и без ML на шлюзе):** `firewall-ti-ingestor` поддерживает обновляемый класс списков **`AI & LLM Endpoints`** (*Approved Corporate AI* vs *Consumer / Shadow AI*); `firewall-dns-proxy` и `firewall-l7-guard` блокируют или переводят в `audit` несанкционированные LLM-домены по `DNS` и `TLS/QUIC SNI`, а телеметрия потоков фиксирует аномальные объёмы выгрузки (`upload`) на внешние ИИ-сервисы.
- **Граница вынесенных L7-продуктов:** почтовый шлюз (`Mail Security Gateway + CDR/Sandbox`), обратный прокси `WAF + AI & MCP Gateway` (`Pingora + Coraza`) и аналитический `AI-SOC` полностью исключены из образа и репозитория шлюза — их архитектура в виде отдельных внешних DMZ/SOC-узлов зафиксирована в [future_extensions_architecture.md](future_extensions_architecture.md).

### Пассивная L7-видимость, гибридный App-ID и поведенческая аналитика трафика (`L7 Flow Analytics`)

Для эксплуатационной и ИБ-видимости («какой локальный хост или пользователь куда, как часто и в каком объёме обращается», выявление `Shadow IT`, аномальных выгрузок и деградации конкретных сервисов) проектируется **двухуровневая пассивная подсистема L7-аналитики**, полностью совместимая с инвариантами `Minimal TCB`, `Zero-Disk-Write` на шлюзе, `Zero-Inbound / Push-Only` и отказом от транзитной `MITM TLS`-расшифровки.

```mermaid
flowchart LR
    subgraph FW["Firewall Appliance (Immutable, Zero-Disk-Write)"]
        DP["Data Plane<br/>nftables + conntrack + nf_flowtable"]
        TAP1["P1: Split-Path Tap<br/>nfnetlink_log (ct packets <= 12 / <= 12288 B, snaplen >= MTU)<br/>+ ctnetlink (nf_conntrack_acct=1)"]
        TAP2["P2 (10-40G): eBPF TC (pref 250)<br/>BPF RingBuf + per-CPU TCP RTT / retrans"]
        SUR["firewall-l7-guard (Rust P0/P1) +<br/>опц. Suricata 8+ Rust NSM (East-West)<br/>unix_stream (RAM) + Community ID v1"]
        EXT["firewall-telemetry (Rust, unprivileged)<br/>TLS SNI, QUIC v1/v2, HTTP, DNS, JA4+, SPLT<br/>+ ct_id & Community ID v1 (pre-NAT)"]
        TOPK["RAM HeavyKeeper / Space-Saving Top-K<br/>32-64 МБ, окно 15-60 мин (Live UI)"]
        PUSH["Push-Only Exporter (vrf-telemetry, HTTP/1.1 keep-alive mTLS)<br/>OCSF + OTLP / Zstd Protobuf / IPFIX<br/>15m rotate, no tickets, 204 No Content (hdr <= 1024 B)"]

        DP --> TAP1
        DP -.-> TAP2
        DP -.->|"ips_forward (prio 5) -> NFQUEUE -> ips_mark_commit (prio 10)"| SUR
        TAP1 --> EXT
        TAP2 -.-> EXT
        SUR -.->|"unix_stream (drop-oldest)"| EXT
        EXT --> TOPK
        EXT --> PUSH
    end

    subgraph COMP["Companion VM (vrf-telemetry / Isolated PVLAN, 0 входящих портов на FW)"]
        ENT["Host Entity Resolution<br/>Kea DHCP (Opt 55 OS) + ARP/OUI<br/>+ ZTNA роли из Push-потока"]
        APP["Hybrid App-ID & ETA Engine<br/>SNI + JA4db + ASN + Categories<br/>+ SPLT классификатор (трафик без SNI)"]
        DB["Колоночное хранилище<br/>ClickHouse (Materialized Views)<br/>или DuckDB + Zstd-Parquet"]
        UEBA["UEBA-lite + Clear NDR Rules (0 токенов)<br/>Shadow IT/AI, Exfil, Beaconing,<br/>AD/East-West Hunting (krb5/ldap/smb)"]

        ENT --> APP
        APP --> DB
        DB --> UEBA
    end

    UI["companion-ui / RBAC Отчёты<br/>net_ops (агрегаты) / security_auditor (аудит)"]
    SOC["Внешний SIEM / SOAR (OCSF/IPFIX)"]

    PUSH -->|"Однонаправленный HTTP/1.1 mTLS (vrf-telemetry, 5s)"| ENT
    DB --> UI
    UEBA -->|"Обогащённые карточки аномалий (propose_only)"| SOC
```

#### 1. `Split-Path Zero-Impact Tap`: сбор L7 без `NFQUEUE` и без слепоты при `Stream Bypass` / `nf_flowtable`

Опора аналитики на inline `Suricata NFQUEUE` архитектурно неверна: при отключении IPS на доверенных VLAN аналитика «слепнет», а при срабатывании `Stream Bypass` IPS видит `SNI`, но перестаёт видеть итоговый объём потока (ГБ). Вместо этого извлечение L7-заголовков и учёт объёмов разделены по двум неблокирующим путям и склеиваются локально по ядерному `ct_id`, а для сквозной межузловой корреляции каждому потоку присваивается единый **`Community ID v1`** (`1:<base64(sha1)>` от `pre-NAT` 5-tuple, `seed=0`):

| Профиль | Механизм сбора в ядре | Извлекаемые данные | Влияние на `Data Plane` и совместимость |
|---|---|---|---|
| **`P1` (`Split-Path`, базовый без eBPF)** | Неблокирующий `nfnetlink_log` (отдельная группа `<L7_TAP>`, изолированная от шумовых `DROP`-логов, **`snaplen` по MTU интерфейса `>= 1514 Б`**, rate-limit) строго на начало потока (**`ct packets <= 12` и `ct bytes <= 12288`**, вмещает фрагментированные гибридные PQC-рукопожатия `X25519MLKEM768`) в `filter_forward` + потоковый `ctnetlink` (`NFNLGRP_CONNTRACK_DESTROY` + periodic flush `30–60 с` для elephant flows) при `nf_conntrack_acct=1` и `nf_conntrack_timestamp=1` | `SNI`/`QUIC v1+v2 Initial`/`HTTP Host`/`DNS`/`JA4+`/`SPLT` из первых пакетов (с ограниченной сборкой TCP/QUIC handshake `<= 12 КБ` на `ct_id` в Rust, проверкой `TTL` против low-TTL инъекций и детекцией `TLS_HANDSHAKE_EVASION`) + точные `bytes_orig`/`bytes_reply`, длительность, `pre-NAT src_ip`, `post-NAT`, `rule_id`, `verdict` | **Нулевая блокировка тракта:** падение `firewall-telemetry` не останавливает трафик. `nf_flowtable` (`flow add @fastpath`) активируется строго после завершения tap-окна (`ct packets > 12` либо `ct bytes > 12288`), поэтому полный PQC handshake попадает в tap, а 99,9% bulk-объёма летят через fastpath с сохранением учёта байт в `conntrack` |
| **`P2` (`High-Speed eBPF`, 10–40 Гбит/с)** | Read-only `tc-bpf` на `TC clsact` (`pref 250..299`, между `Port Mirroring` `pref 200` и `QoS` `pref 300`, строгий `TC_ACT_UNSPEC`) → `BPF_MAP_TYPE_RINGBUF` (только пакеты начала L7-диалога) + per-CPU BPF LRU/Hash карты | Всё из `P1` + **L4-качество сети по каждому домену и хосту:** `TCP RTT` (SYN/ACK и data/ACK), время TLS handshake, `retransmissions`, `RST`/zero-window | Без копирования bulk-трафика и без конфликта с `Port Mirroring`/`QoS`. Позволяет отличать «тормозит канал» от «тормозит DNS или удалённый сервер CRM» |

* **Решение проблемы внутреннего AD DNS:** даже если все рабочие станции резолвят имена через корпоративный контроллер домена (и `firewall-dns-proxy` видит только IP AD DNS), пассивный `Split-Path Tap` снимает `TLS SNI`, `QUIC Initial SNI` и `HTTP Host` прямо на транзите `FORWARD` с **реальным `pre-NAT src_ip` клиентского хоста**.

#### 2. Memory-safe Rust L7 Metadata Extractor, `JA4+`, `SPLT` и RAM `HeavyKeeper Top-K`

* **Изолированный Rust-экстрактор (`firewall-telemetry`):** работает непривилегированно (`seccomp`, AppArmor, `cgroup v2`, без записи на диск и без `CAP_NET_ADMIN`/`CAP_BPF`), фаззится через `cargo-fuzz`. На чистом безопасном Rust извлекает:
  * `TLS` (`ClientHello`/`ServerHello`: `SNI`, `ALPN`, версия, шифронабор, `JA4`/`JA4S`, а для `TLS 1.2` также открытые сертификаты и `JA4X`) и TCP-отпечаток `JA4T` — что позволяет вести **пассивный аудит слабой криптографии во внутренней сети** (`TLS 1.0/1.1`, устаревшие cipher suites, открытые сертификаты `TLS 1.2` → сводка сетевого `Crypto Posture` / `CBOM`);
  * **`QUIC v1 (RFC 9001) + QUIC v2 (RFC 9369) Initial`** — детерминированная деривация Initial-ключа по `DCID` (с отдельными HKDF-метками `quicv2 key/iv/hp` и per-source rate-limit на крипто-распаковку против UDP CPU DoS) для извлечения открытого `SNI` из `HTTP/3` (`UDP/443`);
  * `HTTP/1.x Host`, `DNS` query/rcode, баннеры `SSH`, преамбулы `SMB`/`RDP`/VPN;
  * вектор **`SPLT`** (*Sequence of Packet Lengths & Inter-Arrival Times* первых `12` пакетов потока, `~60 Б`) для последующей классификации зашифрованного трафика без `SNI`;
  * **сквозной `Community ID v1` (`OCSF connection_info.uid`)** от `pre-NAT` 5-tuple и неблокирующий приём транзакционного потока **`Suricata 8+ Rust NSM EVE`** с локального потокового `unix_stream`-сокета в RAM (маппинг `krb5`/`smb`/`ldap`/`dcerpc`/`rdp`/`ssh` в `OCSF`, без записи на диск).
* **Оперативный реалтайм на шлюзе (`Zero-Disk-Write`):** встроенный вероятностно-ограниченный агрегатор **`HeavyKeeper` / `Space-Saving Top-K`** с жёсткой квотой **`32–64 МБ` RAM** и скользящим окном **`15–60` минут** обеспечивает мгновенные дашборды *Live Top Local Hosts / Top Domains / Top Apps* в `gateway-ui` даже при полном отключении `Companion VM`.

#### 3. Контур обогащения, гибридного `App-ID`, `Vector` → Security Data Lake и `UEBA-lite` на `Companion VM`

Шлюз отправляет на `Companion VM` строго через выделенный **`vrf-telemetry` (`table 251`)** одиночными запросами по постоянному **`HTTP/1.1 keep-alive` поверх `mTLS`** (`TLS 1.3`, `X25519MLKEM768`, `TLS Session Tickets` отключены, принудительная ротация соединения раз в `15` минут, допустим строго ответ **`204 No Content`** без тела при лимите заголовков **`<= 1024 Б`** и немедленным `close`/`RST` при любом теле или неверном статусе, интервал `5 с`, `0` входящих портов) сжатые `Zstd` батчи в унифицированном формате **`OCSF` + `OTLP`** (`Protobuf` и/или `IPFIX` RFC 7011; в HA транзитные потоки пушит только `Active`-узел). Унификация в **`OCSF`** охватывает все базовые классы телеметрии шлюза (*Network Activity `4001`*, *DNS Activity `4003`*, *Authentication `3002`*, *Security Finding `2001`*). На `Companion VM` (`l7-flow-analytics` + Rust-роутер **`Vector`**) выполняются пять этапов:

1. **Маршрутизация телеметрии (`Vector` → SIEM + Security Data Lake):** легковесный Rust-пайплайн **`Vector`** фильтрует шумовые дропы перед коммерческим SIEM и параллельно сохраняет 100% сырых `OCSF`-событий в **Security Data Lake (`S3 / Apache Iceberg` `OCSF Parquet`)**.
2. **Профилирование хостов (`Host Entity Resolution`):** склейка `pre-NAT src_ip` с метаданными `Kea DHCP` (`hostname` + `DHCP Option 55`), `ARP/NDP` (`MAC` + `OUI`), `VLAN`/`Zone` и ролями `ZTNA` из одностороннего Push-потока.
3. **Гибридный `App-ID`, категории доменов и `Encrypted Traffic Analytics (ETA)`:** сопоставление `(SNI + JA4/JA4S/JA4T + ASN + Port + DNS)` + лёгкий CPU-классификатор по `SPLT` для трафика без открытого `SNI`, с явной меткой достоверности **`app_confidence`** (`0.0..1.0`).
4. **Колоночное хранение в двух профилях ресурсов:** `ClickHouse` (`Materialized Views`) для средних/крупных инсталляций либо `DuckDB + Zstd-Parquet` / `VictoriaLogs` + `VictoriaMetrics` для компактных инсталляций.
5. **Детерминированный `UEBA-lite` (0 токенов LLM):** математический поиск аномалий (`Shadow IT & Shadow AI Discovery`, `Exfiltration Ratio`, `New Server Egress`, `Internal Fan-Out`, `Admin / ZTNA Behavioral Anomalies`, `Periodic Beaconing`, а также `Sigma`/SQL-правила **`AD & East-West Protocol Hunting`** по транзакциям `Suricata EVE` через `Community ID v1`) с передачей обогащённых карточек аномалий исключительно во внешний `SIEM / SOAR`.

#### 4. Границы видимости, приватность и RBAC (`152-ФЗ` / `GDPR`)

* **Честная граница без MITM:** система видит домен (`SNI`/`QUIC`/`DNS`/`HTTP Host`), приложение/категорию, объём, частоту, время, `JA4+` и L4-качество (`RTT`/потери), но **не видит URL-пути внутри HTTPS**, поисковые запросы и содержимое страниц.
* **Разделение прав доступа к истории посещений:** роль **`net_ops`** получает доступ только к обезличенным агрегированным витринам; детализация *«конкретный пользователь/хост → история посещённых доменов»* доступна строго роли **`security_auditor` (+ `WebAuthn MFA`)** с записью каждого запроса в удалённый аудит-лог.

Пример декларативной конфигурации пассивной L7-аналитики:

```yaml
telemetry:
  l7_analytics:
    enabled: true
    collector_profile: split_path_p1          # split_path_p1 (nft+ctnetlink) | ebpf_tc_p2
    first_packets_tap_limit: 12               # ct packets <= 12 и ct bytes <= 12288 до ухода в nf_flowtable
    first_bytes_tap_limit: 12288              # вмещает фрагментированные PQC-рукопожатия X25519MLKEM768
    handshake_reassembly_cap_bytes: 12288     # ограниченный буфер сборки handshake на ct_id + TLS_HANDSHAKE_EVASION
    tap_snaplen_mode: interface_mtu           # >= 1514 Б (без обрезки конца TCP-сегмента на MTU 1500!)
    active_flow_flush_sec: 30                 # промежуточный сброс elephant flows
    extractors: [tls_sni, quic_v1_v2_initial, http_host, dns, ssh_smb_rdp, ja4_plus, splt]
    splt_packet_count: 12
    community_id_v1: true                     # pre-NAT 5-tuple SHA-1 -> OCSF connection_info.uid
    suricata_nsm_eve_unix_socket: "/run/firewall-telemetry/suricata-eve.sock" # unix_stream, Zero-Disk-Write
    local_ram_topk:
      algorithm: heavy_keeper
      max_memory_mb: 48                       # строгий Zero-Disk-Write на шлюзе
      window_minutes: 60
    push_export:
      vrf: vrf-telemetry                      # table 251, полностью изолирована от vrf-mgmt (table 250)!
      transport: http11_keepalive_mtls_no_tickets # ротация 15m, запрет HTTP/2 и TLS Session Tickets
      format: protobuf_zstd                   # protobuf_zstd | ipfix_rfc7011
      endpoint: "https://companion.telemetry.internal:8443/v1/l7-flows"
      auth_ref: "tpm://telemetry/mtls-client"
      batch_interval_sec: 5
      ring_buffer_mb: 32                      # drop-oldest (+ учёт dropped_count в Hash-Chain аудита)
      expected_status: 204                    # строго 204 No Content (0 B тела; close/RST при теле или > 1024 B)
      response_header_max_bytes: 1024
    companion_analytics:                      # декларативный профиль для Companion VM
      storage_backend: clickhouse             # clickhouse | duckdb_parquet
      raw_retention_days: 14
      rollup_retention_days: 180
      app_id_eta_enabled: true
      ueba_lite:
        shadow_it_categories: ["unauthorized_ai", "remote_admin", "personal_cloud", "anon_vpn"]
        exfiltration_upload_ratio_threshold: 5.0
        alert_new_server_egress_zones: ["dmz-db", "infra-core"]
        ad_east_west_eve_hunting: true        # Sigma/SQL правила поверх Suricata Rust NSM EVE
      privacy:
        net_ops_mode: aggregated_only         # без персональной истории доменов
        require_auditor_mfa_and_audit_log: true
        pseudonymize_general_dashboards: true
```

### Контур интеграции `Open XDR & Continuous Device Posture` (`NGFW ↔ IdP / Posture Authority / SIEM / SOAR`)

Интеграция с существующими корпоративными **`EDR`/`MDM`/`SOAR`/`IdP`** (`CrowdStrike`, `Defender`, `SentinelOne`, `KES/KSC`, `Wazuh`, `Fleet + osquery`, `Intune`/`Jamf`) строится без установки стороннего `EPP`/`NGAV` на сам шлюз, со строгим соблюдением **`Zero-Inbound`** и **полным запретом обратных петель управления через недоверенную `Companion VM`**.

```mermaid
flowchart LR
    subgraph FW["Firewall Appliance (0 Inbound от Companion / EDR)"]
        DET["Сигналы высокой достоверности<br/>nftables @dark_ips_v4/v6, Decoy DNS / EDE 15,<br/>firewall-l7-guard, Suricata High/Crit"]
        PUSHX["Outbound Push (vrf-telemetry, HTTP/1.1 mTLS)<br/>OCSF батчи (header read <= 1024 B)"]
        PULLP["Direct Outbound Pull (vrf-mgmt, mTLS, 5-10s)<br/>Проверка Ed25519 + ML-DSA-65 ДО парсинга JSON!"]
        NFTQ["nftables Posture Sets (ядро)<br/>@posture_compliant | @posture_restricted<br/>@posture_quarantine (+ sync IPCTNL_MSG_CT_DELETE)"]
        TI["firewall-ti-ingestor<br/>Safety Guardrails + Never-Block Allowlist"]

        DET --> PUSHX
        PULLP --> NFTQ
    end

    subgraph COMP["Companion VM (недоверенный релей в vrf-telemetry, Propose/Enrich Only)"]
        L7E["l7-flow-analytics<br/>Host Entity Resolution + UEBA-lite"]
        XDR["edr-xdr-bridge (Alert & Enrich Only)<br/>0 ключей изоляции EDR и 0 записи в MISP/IdP"]
        L7E --> XDR
    end

    subgraph TRUST["Защищённый контур ИБ (вне Companion VM!)"]
        AUTH["Posture Authority / IdP (HSM/TPM)<br/>Гибридная подпись Ed25519 + ML-DSA-65<br/>+ per-node потоки OpenID SSF"]
        EDR["Корпоративный EDR / MDM / SOAR / SIEM<br/>Принятие решений о Host Contain и выпуске IoC"]
        MISP["Корпоративный MISP / OpenCTI / TAXII 2.1"]
    end

    PUSHX -->|"1. Однонаправленный Push (vrf-telemetry)"| XDR
    XDR -->|"2. Обогащённый OCSF алерт (alert_and_enrich)"| EDR
    EDR -->|"3. Подтверждённый Host Risk / EDR Health"| AUTH
    PULLP -->|"4. Прямой Pull по vrf-mgmt (мимо Companion VM!)"| AUTH
    EDR -->|"5. Проверенные SOC/EDR индикаторы"| MISP
    TI -->|"6. Outbound Pull IoC под Guardrails"| MISP
```

#### 1. Поток `Firewall → Companion VM → SIEM / SOAR` (обогащение без делегирования прав изоляции `Companion VM`)

- **Нормализация `OCSF` и склейка сущности хоста:** сигналы высокой достоверности (касание ядерных приманок `@dark_ips_v4/v6`, срабатывания `Decoy DNS` / `EDE 15`, критические события `firewall-l7-guard` и `Suricata`, аномалии `UEBA-lite`) отправляются по `vrf-telemetry` на `Companion VM` (`edr-xdr-bridge`), обогащаются карточкой хоста (`Host Entity Resolution`) и пересылаются в схеме **`OCSF`** во внешний корпоративный `SIEM / SOAR`.
- **Запрет автономной изоляции хостов со стороны `Companion VM`:** поскольку `Companion VM` классифицируется как недоверенный релей телеметрии, `edr-xdr-bridge` работает **исключительно в режиме `alert_and_enrich` (`propose_only`)** и не хранит ключей вызова `Network Contain` в EDR, ключей отправки `SSF/CAEP` в `IdP` или записи боевых событий в `MISP`. Локальную изоляцию скомпрометированной рабочей станции внутри VLAN (`Network Contain`, закрывающую intra-VLAN lateral movement) выполняет сам внешний доверенный **EDR / корпоративный SOAR** с проверкой `Endpoint Never-Isolate Allowlist` (контроллеры домена, гипервизоры, шлюзы, серверы ИБ/БД) и квоты `max_isolations_per_hour`.

#### 2. Прямой поток `Posture Authority / IdP → Firewall` (`Continuous Device Posture Gate`, `P1`)

- **Прямой канал в обход `Companion VM` и гибридная проверка подписи ДО парсинга JSON:** статус конечных точек из EDR/MDM оценивается доверенным **`Posture Authority` / `IdP`** (ключи в HSM/TPM вне `Companion VM`), который публикует компактный бинарно-конвертный **`Signed Posture & Quarantine Feed`** (без какого-либо кэширования/зеркалирования на `Companion VM`):
  - внешний конверт фида несёт фиксированный заголовок и **гибридную подпись `Ed25519 + ML-DSA-65`** (требуется валидность обеих подписей);
  - `Rust Control Plane` забирает конверт исходящим `mTLS`-запросом строго через **`vrf-mgmt`** (`5–10` с) и **проверяет обе криптографические подписи на сыром буфере байт ДО вызова JSON/CBOR-парсера** (исключая эксплуатацию парсера при подмене ответа);
  - после проверки подписи сверяются `monotonic_sequence` (защита от replay/rollback), `issued_at`/`max_age_sec`, `Never-Block Allowlist` и порог `max_quarantine_percent`, а в кластере HA каждый узел читает свой выделенный поток `OpenID SSF` (`stream_node_a` / `stream_node_b`) с дублирующей репликацией по `HA Sync`.
- **Исполнение в ядре (`nftables` + `ctnetlink`):** проверенные записи атомарно раскладываются по трём ядерным сетам (`@posture_compliant`, `@posture_restricted`, `@posture_quarantine`), а для переведённых в карантин адресов `firewall-privileged` немедленно вызывает **`IPCTNL_MSG_CT_DELETE`** по обоим направлениям `orig`/`reply` (мгновенный сброс `conntrack` и `nf_flowtable`), оставляя открытым только строгий `Remediation Allowlist` (консоль EDR, IdP, DNS/DHCP, сервер патчей).
- **Blast-Radius & Fail-Mode:** если обновление пытается перевести в `quarantined` больше **`max_quarantine_percent`** парка одновременно (например, `> 5%` из-за сбоя облака EDR), расширение карантина блокируется с алертом `POSTURE_BLAST_RADIUS_EXCEEDED` при сохранении ранее активного `Revocation Overlay`.

#### 3. Контракт внешнего `SOAR` без прямого API на шлюз

Сам фаервол остаётся точкой исполнения политики (`PEP`) с `0` входящих портов для автоматизации: любые обратные действия внешнего доверенного `SOAR` проходят строго через проверенные контуры — временный карантин хоста или отзыв сессии через подписанный конверт `Posture Authority / IdP` (`Ed25519 + ML-DSA-65`), индикаторы компрометации через корпоративный `MISP`/`OpenCTI` под глобальными `Safety Guardrails`, а изменение постоянных правил — исключительно через **GitOps Pull Request** с проверкой `policy-ir`, ревью и интерактивным `commit-confirm` (`Step-Up FIDO2`).

Пример декларативной конфигурации контура `Open XDR & Continuous Device Posture`:

```yaml
xdr_posture:
  enabled: true
  outbound_ocsf_push:
    vrf: vrf-telemetry                        # изолированный релей телеметрии (table 251)
    transport: http11_mtls_no_tickets
    endpoint: "https://companion.telemetry.internal:8443/v1/xdr-ocsf"
    auth_ref: "tpm://telemetry/mtls-client"
    sources: [dark_ip_trap, decoy_dns_ede15, l7_guard_block, suricata_high_crit]
    response_header_max_bytes: 1024
  signed_posture_pull:
    vrf: vrf-mgmt                             # прямой доступ к доверенному IdP мимо Companion VM!
    feed_url: "https://idp.corp.internal/posture/signed-feed.env"
    verify_signature_before_parse: true       # гибридный конверт Ed25519 + ML-DSA-65 проверяется ДО парсинга!
    ed25519_pubkey_pin: "ed25519:BASE64_POSTURE_AUTHORITY_KEY"
    mldsa65_pubkey_pin: "mldsa65:BASE64_POSTURE_AUTHORITY_PQC_KEY"
    ssf_stream_id_node_a: "stream_fw_node_a"  # раздельные потоки RFC 8936 для Active и Passive!
    ssf_stream_id_node_b: "stream_fw_node_b"
    poll_interval_sec: 10
    max_age_sec: 60
    stale_ttl_sec: 900
    on_stale_new_sessions: restricted         # restricted | fail_closed
    blast_radius_max_quarantine_percent: 5
    remediation_allowlist:
      addr_objects: ["obj:edr-consoles", "obj:corp-idp", "obj:internal-dns-dhcp", "obj:patch-servers"]
    on_quarantine: revoke_immediate           # синхронный IPCTNL_MSG_CT_DELETE
  companion_edr_bridge:                       # профиль обогащения на Companion VM
    mode: alert_and_enrich_only               # без ключей авто-изоляции EDR и без записи в MISP/IdP
```

### Что XDP/IPS не решают автоматически и почему исключены «комбайновые» антипаттерны

- **Отказ от встраивания собственного или стороннего `EPP`/`NGAV` в Firewall Appliance и разработки собственного endpoint-агента:** на самом неизменяемом образе фаервола сторонний привилегированный агент `EPP`/`NGAV` разрушает `Minimal TCB`, добавляет уязвимую поверхность ядра/root и создаёт риск ложной остановки `nftables`/`Suricata`/Control Plane — для шлюза объективно надёжнее детерминированный `Allowlist Execution` (`dm-verity` + `UKI` + `noexec` + `AppArmor`/`Landlock`/`seccomp`, раздел 18). Защита конечных точек и закрытие intra-VLAN lateral movement решаются связкой с внешним корпоративным **`EDR`/`MDM`** (`Continuous Device Posture Gate`), а смежные файловые и почтовые контуры вынесены в [future_extensions_architecture.md](future_extensions_architecture.md).

- **Отказ от встраивания C-комбайнов DPI/аналитики (`ntopng`/`nDPI`/`Zeek`/`ELK`) прямо на Firewall Appliance:** десятки C/C++ диссекторов протоколов прямо на периметре расширяют поверхность атаки (`TCB`), создают неконтролируемую запись на SSD/eMMC (ломая `Zero-Disk-Write`) и конкурируют за CPU с пакетным трактом. На шлюзе работают только memory-safe Rust-экстрактор заголовков (`firewall-telemetry`) с фиксированным RAM-бюджетом и **Rust NSM-парсеры `Suricata 8+`** (`EVE` строго через UNIX-сокет в RAM, без раннего `Stream Bypass` на AD/East-West протоколах и со сквозным **`Community ID v1`**), а `App-ID`/`ETA`, колоночное хранилище (`ClickHouse`/`DuckDB`) и `UEBA-lite` (+ `Sigma`/SQL-правила `AD & East-West Hunting` по паттерну `Clear NDR`) полностью вынесены на `Zero-Inbound Companion VM`. Внешние NDR-сенсоры (включая **`Zeek 8/9` с парсерами `Spicy`** и `Arkime`, если они уже используются SOC заказчика) подключаются строго out-of-band через `Port Mirroring` (`TX-only`) с корреляцией `1-в-1` по `Community ID v1`; для шифрованного East-West трафика, недоступного сетевому DPI без MITM, применяется хостовая `eBPF`-наблюдаемость (`Tetragon`/`Cilium Hubble`/EDR в контуре `Open XDR`).

- **Отказ от ролей операторского Core/PE/BNG-маршрутизатора (`MPLS`/`SR`/`Full View BGP`/`PPPoE BRAS`):** попытка совместить stateful NGFW (`conntrack` + `NAT` + `Suricata IPS`) с софтовым MPLS label-switching (`LDP`/`RSVP-TE`/`L3VPN`), `SR-MPLS`/`SRv6`, полной таблицей Интернета (1M+ маршрутов) на CPU или `PPPoE BRAS` на десятки тысяч абонентов приводит к деградации памяти/производительности, несовместимости с `nf_flowtable`/Netfilter и размытию модели угроз. Операторский MPLS и Full View BGP терминируются на выделенных CE/PE/border-маршрутизаторах; в фаервол трафик подаётся как чистый `L3`/`VLAN`/`VRF-Lite` в режиме Default/Partial View (подробнее в разделе 15).

- **Отказ от синхронных (inline) облачных запросов репутации, live-WHOIS и live-DNSBL на пакетном тракте `L3/L4`:** обращение к внешним Reputation API или DNSBL на каждый новый пакет/соединение создаёт недопустимую задержку, внешнюю точку отказа (SPOF), риск DoS самого шлюза и утечку метаданных корпоративной сети наружу; все пакетные проверки репутации, `EDL`, `GeoIP`, `NRD` и IoC выполняются исключительно по локально синхронизируемым и кэшируемым базам (`firewall-ti-ingestor`), а внешнее обогащение (`GreyNoise`, `AbuseIPDB`, `RDAP`) выполняется строго `out-of-band` по эскалированным инцидентам.
- **Отказ от встраивания `pfBlockerNG`, `Pi-hole`, `AdGuard Home`, C/Python-модулей в `Unbound`, отдельного C++/Lua `dnsdist`, `Knot Resolver` (LuaJIT/Python) и веб-заглушек на Sinkhole IP (`lighttpd`):** `pfBlockerNG` (PHP + Python-хуки в Unbound + shell + `lighttpd` VIP с историей pre-auth RCE уровня `CVE-2022-31814`) и потребительские DNS-блокеры нарушают `Minimal TCB`, `Zero-Shell` и `Zero-Disk-Write`, а подставной Sinkhole IP создаёт ложный SYN-флуд в `conntrack`. Вся функциональность Protective DNS закрывается связкой: непривилегированный **`firewall-ti-ingestor`** (суффиксная дедупликация → бинарный `FST/Radix`-снапшот в `memfd`/`tmpfs`) → 100% Rust **`firewall-dns-proxy`** (`UDP`/`TCP`/`DoT` без HTTP/3-стека на LAN, сырой `L1+Singleflight` кэш ответов `Unbound`, `Per-VLAN`/ZTNA политики поверх кэша, `CNAME`/`rpz-ip`, синхронный `dns_snoop_ip`, opt-in `ECH strip` с `AD=0`, детерминированный `NXDOMAIN + RFC 8914 EDE 15/17` без Sinkhole IP, `Decoy DNS`, прямой `OCSF 4003`) → `127.0.0.1` → минимальный изолированный **`Unbound`** (рекурсия + DNSSEC + мини-фид `rpz-nsdname`/`rpz-nsip` `≤ 5k`).
- **Отказ от потокового антивируса и транзитного сетевого DLP на тракте `L3/L4`:** бесполезен на `>95%` шифрованного трафика (`TLS 1.3`/`QUIC`), требует буферизации файлов на шлюзе и кратно снижает пропускную способность; проверка файлов и DLP выполняются в `EDR`/`Endpoint DLP` на конечных узлах и на выделенных внешних шлюзах (см. [future_extensions_architecture.md](future_extensions_architecture.md)), а на самом фаерволе работают контроль `DNS Exfiltration` и `UEBA-lite Exfiltration Ratio`.
- **Отказ от транзитной SSL/TLS MITM-расшифровки в базовом продукте:** хранение приватного ключа корпоративного CA на пограничном устройстве создаёт критическую точку компрометации, ломает `Certificate Pinning` и `QUIC` и несёт правовые риски.
- **Отказ от встраивания монолитных платформ `SIEM`, `SOAR`, `TIP`, `ITDR`, `ASPM` и тяжёлых ML-моделей в `Firewall Appliance`:** шлюз и релей `Companion VM` (`vrf-telemetry`) интегрируются с внешними системами по открытым стандартам (`OCSF`/`OTLP`/`Vector` → Data Lake & SIEM; `STIX 2.1`/`TAXII 2.1` → `MISP`/`OpenCTI`; прямой Pull `OpenID SSF` и `Signed Posture Feed` из `IdP`).
- TLS, QUIC и зашифрованный DNS ограничивают видимое содержимое. Нельзя обещать обнаружение всех атак в HTTPS по одному L3/L4-фильтру.
- Application control должен показывать степень уверенности (`app_confidence`) и поведение при неизвестном приложении. Порт 443 не доказывает, что это разрешённый веб-сервис.
- VPN защищает канал, но внутренний пакет всё равно проверяется по пользователю/устройству/зоне и адресам. Общий `allow VPN to LAN any` не является корпоративной сегментацией.

Проверки VPN: межпроизводительная совместимость, rekey, отзыв ключа/сертификата, expiry, split/full tunnel, DNS leakage, IPv6, MTU/PMTUD, потеря WAN, перезапуск и восстановление времени. Временные ошибки могут влиять на установление туннелей; для WireGuard эта зависимость отдельно описана в [Known Limitations](https://www.wireguard.com/known-limitations/).

## 18. Защита устройства, управления и цепочки поставки

### Разделение полномочий

Веб-панель и API работают без root и не получают общий shell-доступ. Привилегированный агент принимает узкие типизированные команды: загрузить проверенную политику, прочитать ограниченную диагностику, настроить заранее разрешённый интерфейс. Аутентификация peer (`SO_PEERCRED`), версия протокола, валидация и права проверяются на границе агента повторно.

Выделить отдельные сервисные учётные записи; ограничить capabilities, filesystem и IPC, применять `seccomp-bpf`, `Landlock` и `AppArmor`. Инспекторы `NFQUEUE` (`firewall-l7-guard` и `Suricata`) получают преднастроенные сокеты от `firewall-privileged` через `SCM_RIGHTS` и работают с `0` capabilities и запретом `AF_NETLINK`, а `BIRD 2` и `strongSwan` ограничены по `seccomp-bpf` (`NETLINK_ROUTE` и `NETLINK_XFRM` соответственно, без `NETLINK_NETFILTER`). Точные разрешения BPF loader в профиле `P2` проверяются экспериментально: нельзя обещать загрузку BPF совсем без привилегий.

- Management доступен только на заданных интерфейсах (`vrf-mgmt`, с проверкой `iif "vrf-mgmt" meta sdif @mgmt_slave_ifaces`), а внутри `vrf-mgmt` дополнительно фильтруется **раздельными белыми списками источников** (`web_portal.allowed_cidrs` и `ssh.allowed_cidrs`); WAN и `vrf-telemetry` (`Companion VM`) полностью закрыты. Порты Web-портала и SSH настраиваются декларативно с механизмом **`Dual-Bind Commit-Confirm`** (удержание старого и нового порта до `Confirm` против самоблокировки), а для простого внедрения `mTLS` без внешнего корпоративного PKI шлюз включает опциональный **встроенный локальный `Management Client CA`** с неизвлекаемым корневым ключом в `TPM 2.0`.
- RBAC использует единый канонический реестр ролей во всех подсистемах (`API`, `CLI`, `Web UI`, `firewall-diag`): **`superadmin`**, **`security_admin`**, **`security_auditor`**, **`net_ops`**, **`read_only`**, **`ci_gitops`**, **`break_glass`**. Для критических операций применяются `Cryptographic Action Binding` (`Step-Up FIDO2`) и опциональный кворум `Four-Eyes` (`2-of-N`).
- Первичный вход и защита сессий портала (`Web UI / Management API / CLI`) строятся на **шестислойной модели** с надёжным базовым профилем **`P0/P1` (`mTLS` до HTTP-парсера + `CTAP 2.1 Device-Bound FIDO2` + привязка сессии и JWT к отпечатку клиентского сертификата `RFC 8705 x5t#S256`)** и опциональными прогрессивными расширениями `P2` (`W3C DBSC`, `RFC 9449 DPoP`, `CTAP 2.3 ML-DSA`). Отказ внешнего IdP никогда не включает обход аутентификации.
- **Управляемый и автономный `OpenSSH` на Debian 13 (`disabled` / `break_glass_only` / `cli_enabled`):** системный `OpenSSH 9.9+` в `vrf-mgmt` изолирован от `/etc/passwd` (единственный бесправный аккаунт `_fwcli` + `ForceCommand firewall-cli`, без `/bin/sh` и паролей) и поддерживает три режима: `disabled` (сокет полностью погашен, аварийный вход только по физическому `UART`), `break_glass_only` *(по умолчанию)* и `cli_enabled` (штатный доступ в `firewall-cli` по краткоживущим сертификатам `OpenSSH CA` и/или ключам `sk-ed25519` / опц. `ssh-ed25519`). Поскольку браузерный `WebAuthn` жёстко требует совпадения доменного имени `rp_id` (и отказывает при обращении по прямому IP при падении DNS), а корпоративный PKI может истечь, аварийный вход `break_glass` работает через физическую serial-консоль (`UART`) и выделенный профиль `OpenSSH` в `vrf-mgmt` по предзарегистрированным оффлайн-ключам `sk-ed25519@openssh.com` (`verify-required` из сейфа) напрямую по IP-адресу без DNS, `rp_id` и `step-ca`, с мгновенным критическим алертом `BREAK_GLASS_AUTH_USED`.
- Сессии защищены от угона (`__Host-` `SameSite=Strict` + привязка `x5t#S256` + CSRF-защита); API-токены имеют криптографическую привязку к ключу отправителя (`RFC 8705`), минимальный `scope`, короткий `expiry` и немедленный отзыв.

### Шестислойная модель аутентификации, защиты сессий и критических операций портала (Management AuthN/AuthZ)

Классическая связка «пароль + TOTP» и облачно-синхронизируемые (`synced`) Passkeys недостаточны для портала управления корпоративным межсетевым экраном: компрометация личного облака синхронизации ключей даёт доступ к шлюзу, а обычный `WebAuthn` не останавливает `pre-auth 0-day` в HTTP-парсере и кражу уже выданной сессии. Поэтому контур управления (`Axum` + `Rustls` + `Web UI / CLI`) защищается шестью слоями с чётким разделением обязательного промышленного стандарта **`P0/P1`** и опциональных расширений **`P2`**:

```mermaid
flowchart LR
    ADM["Администратор / CLI / CI"] --> L0["Слой 0 (P0): vrf-mgmt + Rustls mTLS (TLS 1.3 + X25519MLKEM768) до HTTP-парсера"]
    L0 --> L1["Слой 1 (P0): Device-Bound FIDO2 (CTAP 2.1: BE=0, BS=0, UV=1, AAGUID)"]
    L1 --> L2["Слой 2 (P0 Web UI): __Host- cookie с привязкой к mTLS x5t#S256 (+ опц. P2 DBSC)"]
    L1 --> L3["Слой 3 (P0 API / CLI): RFC 8705 mTLS-bound JWT (+ опц. P2 RFC 9449 DPoP)"]
    L2 --> L4["Слой 4 (P0/P1): Cryptographic Action Binding (Step-Up FIDO2 SHA-256) + Four-Eyes 2-of-N"]
    L3 --> L4
    L4 --> CP["Rust Control Plane / Policy Guard / Audit"]
    REV["Слой 5: per-node OpenID SSF + Ed25519+ML-DSA Revocation Feed"] -.->|"Мгновенный отзыв сессий и токенов"| L2
    REV -.->|"Мгновенный отзыв сессий и токенов"| L3
    BG["Автономный Break-Glass: Serial + OpenSSH sk-ed25519 (по прямому IP без DNS/CA)"] -.->|"При отказе IdP/DNS/PKI + критический алерт"| CP
```

#### 1. Описание слоёв и обязательных криптографических инвариантов

| Слой | Механизм | Технические инварианты на шлюзе | Закрываемый класс атак |
|---|---|---|---|
| **Слой 0. До HTTP (`Transport Gate`, `P0`)** | **Обязательный `mTLS`** на уровне `Rustls` (`TLS 1.3`, гибридный PQC `X25519MLKEM768`) в `vrf-mgmt` | Клиентский X.509 (приватный ключ в `TPM 2.0` / `Secure Enclave` / `YubiKey PIV`). Публичный бандл доверенных CA хранится в неизменяемом `/usr` (`dm-verity`) или подписанной ревизии конфига (не в мелком `TPM NV`!). Проверка цепочки CA, `EKU=clientAuth` и локального `Signed CRL` выполняется **до запуска HTTP-парсера `Axum`** | **`Pre-auth 0-day` в Web UI / Axum / OIDC-роутах**, несанкционированное сканирование и доступ с неуправляемых машин |
| **Слой 1. Первичный вход (`AuthN`, `P0`)** | **Device-Bound FIDO2** (базовый стандарт **`WebAuthn Level 2/3` / `CTAP 2.1`**; опционально `CTAP 2.3` / `ML-DSA` в `P2`) | Проверка `authenticatorData` на сервере: `UP=1`, `UV=1` (обязательный PIN/биометрия), а для привилегированных ролей — **запрет облачной синхронизации `BE=0` и `BS=0`** + проверка **`AAGUID allowlist`** по встроенному кэшу `FIDO MDS`. Для OIDC code-flow редиректа обратно с корпоративного IdP допускается **строго одноразовая короткоживущая (`TTL ≤ 120 с`) cookie состояния `__Host-oidc_state` с `SameSite=Lax`** (`PKCE S256` + `nonce`), немедленно обмениваемая после callback на основную `__Host-session` (`SameSite=Strict`) | Фишинг, `AiTM`-прокси, компрометация облачных `synced passkeys`, поломка OIDC-редиректа на `SameSite=Strict` |
| **Слой 2. Web-сессия (`Anti-Cookie-Theft`, `P0` + опц. `P2`)** | **Привязка `__Host-session` к отпечатку клиентского сертификата `mTLS` (`cnf.x5t#S256`, `P0`)** + опциональный `W3C DBSC` (`P2`) | В базовом профиле `P0/P1` каждая сессионная cookie (`__Host-session`, `HttpOnly`, `Secure`, `SameSite=Strict`, `idle_ttl ≤ 300 с`, `abs_ttl ≤ 3600 с`) криптографически связана с **`SHA-256` отпечатком предъявленного клиентского сертификата `mTLS` (`x5t#S256`)** — это позволяет браузеру штатно переоткрывать параллельные соединения и TLS 1.3 resumption с тем же сертификатом, но делает украденную cookie полностью бесполезной на любом другом хосте без приватного ключа из `TPM/PIV`! Опциональный `W3C DBSC` включается поверх при поддержке браузером | **Кража сессионных cookie инфостилерами** и расширениями браузера без ложных разрывов TLS 1.3 сессий |
| **Слой 3. API / CLI / CI (`Anti-Token-Replay`, `P0` + опц. `P2`)** | **Sender-Constrained Tokens**: базовый **`RFC 8705` (`mTLS-bound JWT`, `P0`)** + опциональный `RFC 9449` (`DPoP`, `P2`) | Каждый access-токен содержит привязку `cnf.x5t#S256` к клиентскому X.509 сертификату соединения `mTLS` (при включённом `DPoP` — дополнительно `cnf.jkt`, проверка `htm`, `htu`, `ath`, `iat ± 30 с` и anti-replay кэш `jti`). «Голые» `Bearer`-токены без привязки отклоняются | **Переиспользование украденных API/CI/CLI-токенов**, replay-атаки |
| **Слой 4. Критические действия (`Action Integrity`, `P0/P1`)** | **`Cryptographic Action Binding` (`Step-Up FIDO2`)** + опциональный **`Four-Eyes` (`2-of-N`)** | Для опасных операций сервер формирует WebAuthn `challenge = SHA-256(canonical_action_payload \|\| rev_id \|\| nonce \|\| expires_at)` (`TTL ≤ 60` с). При включённом `Four-Eyes` `Admin 1` создаёт подписанную заявку, второй независимый `security_admin` (`Admin 2`) утверждает тот же `action_hash` своим FIDO2-ключом (окно одобрения до `24 ч`), после чего оператор в живой интерактивной сессии выполняет `Apply + Confirm`. При физической недоступности второго администратора в момент аварии оффлайн-ключ `break_glass` из сейфа позволяет выполнить аварийный обход с немедленным критическим событием `FOUR_EYES_BREAK_GLASS_OVERRIDE` | Подмена параметров операции из браузера (XSS/MITB), злоупотребление правами одного инсайдера и зависание при ночной аварии |
| **Слой 5. Непрерывный отзыв и автономный `Break-Glass`** | **Per-node `OpenID SSF / CAEP`** + **`Ed25519 + ML-DSA-65 Signed Revocation Feed`** + **`Serial / SSH sk-ed25519 Break-Glass`** | Прямой `Pull` из доверенного `IdP` по `vrf-mgmt` (с раздельными потоками `SSF` на каждый узел HA и проверкой подписи конверта до парсинга JSON) аннулирует активные сессии, API-токены и `SSE`-стримы за `≤ 10` с. При полном отказе `IdP`, `DNS` или `step-ca` работает оффлайн **`Break-Glass`** по `UART` и выделенному `OpenSSH` (`sk-ed25519` аппаратные ключи из сейфа с `verify-required`, вход по прямому IP без `rp_id` и без CA) | Мгновенная блокировка скомпрометированного админа и гарантированное отсутствие самоблокировки шлюза при падении инфраструктуры |

#### 2. Матрица политик аутентификации по ролям RBAC и профили Web-портала

- **Два разрешённых профиля аутентификации Веб-портала (`web_portal.auth_profile`):**
  1. **`strict_mtls_fido2` *(по умолчанию, обязательный корпоративный стандарт)*:** действует правило `Zero-Password` после `OOBE` (парольный вход отключён полностью). Слой `mTLS` перед `Axum` работает либо от корпоративного CA, либо от **встроенного локального `Management Client CA`** с неизвлекаемым ключом в `TPM 2.0` (выдача клиентского `.p12`/`.pfx` при `OOBE` или создании администратора).
  2. **`standard_mfa_restricted_ip` *(опциональный профиль для малых площадок и стендов без клиентского PKI)*:** однофакторный вход «только по паролю» **жёстко запрещён схемой компилятора (`ERR_SINGLE_FACTOR_FORBIDDEN`)**. При использовании пароля (`Argon2id`: `m >= 64 MiB`, `t >= 3`, длина `>= 16` символов, оффлайн-фильтр утёкших паролей) обязателен второй фактор (`Device-Bound FIDO2` для `superadmin`/`security_admin`, `FIDO2` или `TOTP` для остальных ролей), в `web_portal.allowed_cidrs` запрещены широкие маски `0.0.0.0/0` и `::/0` (допускаются только явные IP/подсети администраторов), а в `gateway-ui` отображается несворачиваемое предупреждение `AUTH_MTLS_DISABLED`.

| Роль RBAC | Слой 0 (`mTLS`) | Слой 1 (`FIDO2 / SSH-SK`) | Слой 2/3 (Сессия / Токен) | Слой 4 (`Action Binding` / `Four-Eyes`) |
|---|---|---|---|---|
| **`superadmin` / `security_admin`** | Обязателен в `strict_mtls_fido2` (`TPM`/`PIV`/встроенный CA) | **Строго аппаратный Device-Bound FIDO2** (`CTAP 2.1+`, `BE=0`, `BS=0`, `UV=1`, `AAGUID allowlist`, ≥ 2 ключа); `synced passkeys` и `TOTP` **запрещены** | `__Host-session` + `x5t#S256` (`idle ≤ 5` мин, опц. `DBSC`) / `RFC 8705` | Обязательный `Action Binding` на все опасные операции; `Four-Eyes (2-of-N)` для сброса, прошивки, смены PKI/админов и снятия `Never-Block` |
| **`net_ops` / `security_auditor`** | Обязателен в `strict_mtls_fido2` (`TPM`/`PIV`/встроенный CA) | Аппаратный FIDO2 либо MDM-управляемый платформенный ключ (`TPM`/`Secure Enclave`, `BE=0`, `UV=1`) | `__Host-session` + `x5t#S256` (`idle ≤ 15` мин) / `RFC 8705` | Обязательный `Action Binding` для `commit-confirm` (`net_ops`) и выгрузки персональных отчётов L7 (`security_auditor`) |
| **`read_only`** | Обязателен в `strict_mtls_fido2` | Платформенный/аппаратный FIDO2 (`UV=1`) | `__Host-session` + `x5t#S256` (`idle ≤ 15` мин) / `RFC 8705` | Не применимо (нет прав записи) |
| **`ci_gitops`** | Обязателен (`mTLS` workload cert) | Нет интерактивного входа | Строго `RFC 8705` (`mTLS-bound JWT`) + узкий `scope` (`dry-run` / `propose`) | Прямой `commit` без интерактивного одобрения админа запрещён |
| **`break_glass`** | Выделенный профиль `OpenSSH` (`vrf-mgmt` по IP) или локальный `UART` | **Предзарегистрированные оффлайн аппаратные ключи `sk-ed25519` (`verify-required`)** (минимум 2 шт. в сейфе, не зависят от DNS/`rp_id`/`step-ca`) | Одиночная короткая сессия `firewall-cli` (`TTL ≤ 15` мин), авто-отзыв | Подтверждение операции касанием FIDO2-ключа (`verify-required`) + критический алерт `BREAK_GLASS_AUTH_USED` |

#### 3. Системная защита `OpenSSH` (`sshd`) в Debian 13 (`trixie`), смена портов и реестр разрешённых пользователей

- **Изоляция от `/etc/passwd` и `Zero-Shell`:** у `root` и всех системных учётных записей Debian пароль заблокирован (`passwd -l`, shell `/usr/sbin/nologin`). В ОС существует **ровно один** бесправный шлюзовой пользователь `_fwcli` (`AllowUsers _fwcli`, `0` capabilities, read-only ФС); персональные Linux-аккаунты через `useradd` не создаются.
- **Атомарная генерация конфигурации под `dm-verity`:** поскольку `/usr` смонтирован в режиме только для чтения, `firewall-agent` атомарно рендерит `/run/firewall/ssh/sshd_config`, `/run/firewall/ssh/authorized_keys` и `/run/firewall/ssh/principals/` в `tmpfs` (`0600`), проверяет синтаксис через `sshd -t -f` и запускает `sshd` строго в сетевом пространстве `vrf-mgmt` под профилями `AppArmor` + `systemd` sandbox.
- **Жёсткие инварианты `sshd_config` (`OpenSSH 9.9+` в Debian 13):** `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `PermitEmptyPasswords no`, `PermitRootLogin no`, `AllowTcpForwarding no`, `AllowStreamLocalForwarding no`, `GatewayPorts no`, `PermitTunnel no`, `X11Forwarding no`, `AllowAgentForwarding no`, `PermitUserRC no`, **`PerSourcePenalties on`** (нативная защита OpenSSH 9.8+ от перебора и pre-auth сбоев `sshd-session`), `MaxAuthTries 2`, `LoginGraceTime 15`, `MaxStartups 5:50:10`, гибридный PQC KEX `mlkem768x25519-sha256`, шифры `chacha20-poly1305@openssh.com,aes256-gcm@openssh.com`, MAC `hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com`.
- **Авторизация пользователей, каналов и сертификатов:** поддерживаются (1) аппаратные ключи `sk-ssh-ed25519@openssh.com` (`verify-required`), (2) корпоративные сертификаты **`OpenSSH User CA`** (`TrustedUserCAKeys`: `ssh-ed25519-cert-v01@openssh.com`, `sk-ssh-ed25519-cert-v01@openssh.com` с `TTL <= 12` ч) и (3) опционально классические `ssh-ed25519` (устаревшие `ssh-rsa`/`dsa`/`ecdsa` запрещены). Обработчик `ForceCommand /usr/bin/firewall-cli --ssh-dispatch` получает идентификатор администратора (`FW_ADMIN_ID` / principal сертификата) и повторно проверяет в памяти: `enabled == true`, наличие `ssh` в `allowed_channels` (или роль `break_glass` при `mode: break_glass_only`), отсутствие в `Revocation Overlay`/`SSF` и вхождение клиентского IP из `SSH_CONNECTION` в персональный `allowed_source_cidrs` администратора.
- **Безопасная смена портов и защита от самоблокировки:** при изменении `web_portal.port` или `ssh.port` активируется **`Dual-Bind Commit-Confirm`** — на время таймера подтверждения (`120–300` с) оба порта (старый и новый) открыты в `sshd`/`Axum` и в ядерных сетах `nftables`, после `Confirm` старый порт атомарно закрывается, а при таймауте выполняется автооткат. Компилятор `policy-ir` блокирует коллизии портов в `vrf-mgmt` и отклоняет коммит (`ERR_SELF_LOCKOUT_CIDR`), если активная сессия администратора отрезает собственный исходный IP-адрес из `allowed_cidrs` без явного флага миграции.

#### 4. Декларативная схема политики доступа к порталу и SSH (`management_auth`)

```yaml
management_auth:
  listen_vrf: vrf-mgmt
  dual_port_during_commit_confirm: true # держит старый + новый порт до Confirm при смене порта Web/SSH
  zero_password_after_oobe: true
  web_portal:
    enabled: true
    port: 8443                         # настраиваемый порт (валидатор проверяет коллизии в vrf-mgmt)
    allowed_cidrs: ["10.250.10.0/24", "fd00:250:10::/64"] # раздельный whitelist IP для Web/API
    syn_rate_limit_per_ip: "20/minute" # per-IP meter в nftables filter_input
    auth_profile: strict_mtls_fido2    # strict_mtls_fido2 (рек.) | standard_mfa_restricted_ip (голый пароль запрещён!)
  ssh:
    mode: break_glass_only             # disabled | break_glass_only (рек.) | cli_enabled
    port: 22                           # настраиваемый порт (напр. 2222)
    allowed_cidrs: ["10.250.10.5/32", "10.250.10.6/32"] # отдельные Jump/PAW-хосты для SSH
    syn_rate_limit_per_ip: "6/minute"
    password_auth: false               # константа false (пароли в sshd технически заблокированы)
    shell_mode: firewall_cli_only      # константа: AllowUsers _fwcli + ForceCommand firewall-cli, /bin/sh запрещён
    per_source_penalties: true         # OpenSSH 9.8+ PerSourcePenalties on в Debian 13
    allowed_auth_methods:
      - sk_ed25519_hardware            # аппаратные FIDO2 SSH-ключи (verify-required)
      - openssh_ca_certificates        # краткоживущие сертификаты TrustedUserCAKeys (TTL <= 12h)
    allow_classic_ed25519_pubkey: false # опционально true только для площадок без токенов; RSA/ECDSA запрещены
    trusted_user_ca_keys_path: "/etc/firewall/pki/ssh-user-ca.pub"
  transport_mtls:
    required: true                     # проверка клиентского X.509 в Rustls до HTTP-парсера Axum
    ca_mode: builtin_or_external       # встроенный TPM-backed CA шлюза (.p12 в 1 клик) и/или внешний CA
    builtin_tpm_ca_enabled: true
    pqc_hybrid_kex: X25519MLKEM768
    client_ca_bundle_path: "/usr/share/firewall/pki/mgmt-client-ca.pem" # под защитой dm-verity (либо в подписанной ревизии)
    require_revocation_check: true     # локальный Ed25519 + ML-DSA-65 Signed CRL
    allow_oobe_bootstrap_once: true    # автоматически отключается после регистрации >= 2 аппаратных ключей
  webauthn:
    baseline_spec: "ctap21"            # обязательный совместимый базовый контур P0/P1
    optional_ctap23_pqc: true          # опциональное расширение P2 (ML-DSA FIPS 204)
    rp_id: "fw-mgmt.corp.internal"
    user_verification: required        # UV=1 обязательно
    oidc_redirect_state_cookie:
      name: "__Host-oidc_state"
      same_site: lax                   # строго одноразовая (TTL <= 120с) только для /auth/oidc/callback!
      ttl_sec: 120
    forbid_weak_factors: [sms, email_otp, push_no_match, password]
    privileged_roles: [superadmin, security_admin]
    privileged_policy:
      require_device_bound: true       # проверка флагов BE=0 и BS=0
      forbid_synced_passkeys: true
      forbid_totp: true
      min_registered_keys_per_admin: 2
      attestation: enterprise_or_direct
      aaguid_allowlist_source: "fido-mds-pinned"
  oidc_access_control:
    require_explicit_group_mapping: true # доступ только по белому списку групп IdP
    allowed_group_mappings:
      - { idp_group: "fw-superadmins", role: superadmin, allowed_channels: [web, api] }
      - { idp_group: "fw-netops", role: net_ops, allowed_channels: [web, api, ssh] }
      - { idp_group: "fw-auditors", role: security_auditor, allowed_channels: [web] }
    local_disable_overrides_idp: true
  web_session:
    cookie_name: "__Host-session"
    same_site: strict
    bind_to_mtls_x5t_s256: true        # P0/P1: строгая привязка к отпечатку клиентского X.509 (совместимо с TLS 1.3 resumption!)
    idle_ttl_sec: 300
    absolute_ttl_sec: 3600
    optional_dbsc_p2: false            # прогрессивное усиление W3C DBSC при поддержке парком браузеров
  api_tokens:
    forbid_bare_bearer: true
    baseline_binding: rfc8705_mtls     # P0/P1 обязательный стандарт
    optional_dpop_p2: true             # RFC 9449 DPoP как опция P2
    max_ttl_sec: 900
  action_binding:
    enabled: true                      # challenge = SHA-256(action_payload || rev_id || nonce || expires_at)
    challenge_ttl_sec: 60
    required_actions:
      - policy_commit
      - firewall_diag_full_pcap
      - support_bundle_export
      - backup_restore
      - admin_or_pki_modify
      - firmware_upgrade_or_rollback
      - appliance_reset
    four_eyes_quorum:
      enabled: true                    # Admin 1 предлагает -> Admin 2 одобряет (TTL <= 24h) -> живой Apply + Confirm
      min_approvals: 2
      approval_ttl_sec: 86400
      allow_break_glass_emergency_override: true # при физической недоступности второго админа + критический SIEM-алерт
      actions: [admin_or_pki_modify, firmware_upgrade_or_rollback, appliance_reset, never_block_modify]
  continuous_revocation:
    openid_ssf_per_node_stream: true   # раздельные потоки RFC 8936 для Active и Passive
    signed_revocation_feed_poll_sec: 5 # прямая доставка из IdP (проверка Ed25519 + ML-DSA-65 ДО парсинга JSON)
  break_glass:
    channels: [serial_uart, ssh_vrf_mgmt_raw_ip] # работает по прямому IP без DNS, без rp_id и без step-ca!
    ssh_allowed_key_types: ["sk-ed25519@openssh.com"]
    ssh_require_verify_pin: true       # verify-required на аппаратном токене из сейфа
    min_offline_keys: 2
    max_session_sec: 900
    siem_alert_severity: critical
  users:
    - username: "secadmin_1"
      enabled: true
      role: superadmin
      allowed_channels: [web, api, ssh] # по-канальный допуск поверх RBAC
      allowed_source_cidrs: ["10.250.10.5/32"] # опциональное сужение IP конкретного админа
      mtls_cert_sha256: ["sha256:..."]
      fido2_credential_ids: ["..."]
      ssh_principals: ["secadmin_1"]
      ssh_public_keys: ["sk-ssh-ed25519@openssh.com AAAAGn..."]
    - username: "auditor_ro"
      enabled: true
      role: security_auditor
      allowed_channels: [web]          # вход по SSH и API закрыт даже при наличии ключа
      mtls_cert_sha256: ["sha256:..."]
      fido2_credential_ids: ["..."]
```

### Защита `TPM 2.0` (`PolicyAuthorize` + шифрование шины), `NHI`, `Secure Time Floor` и `Tamper-Evident` аудит

- **Безопасная архитектура `TPM 2.0` без поломки при обновлениях `A/B` и без перехвата по шине `SPI/LPC`:**
  - **Отказ от хрупкой прямой привязки к хешам PCR:** прямое запечатывание ключей (`LUKS2` `/var`, ключей узла) на сырые значения `PCR 4/7/11` приводит к невозможности `TPM2_Unseal` сразу после штатного обновления ядра/UKI в слоте `B`! Вместо этого используется стандарт **`TPM2_PolicyAuthorize`**: секреты запечатываются под публичный ключ авторизации политики поставщика/заказчика, а к каждому подписанному образу `UKI` прилагается подписанный тикет разрешённых значений PCR. Легитимное A/B-обновление прозрачно распечатывает `/var`, а любой неподписанный или модифицированный загрузчик/ядро блокируется аппаратно.
  - **Защита от пассивного сниффинга шины `SPI / LPC / eSPI`:** все обращения `firewall-privileged` к дискретному или фирмварному `TPM 2.0` (`TPM2_Unseal`, `TPM2_Sign`, чтение/инкремент `NV`) обязаны выполняться строго внутри **солёной сессии с шифрованием параметров (`Salted & Parameter-Encrypted Session`, `CFB` AES-128)** с верификацией публичного ключа `EK` чипа при `OOBE`.
  - **Аппаратная идентичность устройства (`IDevID` / `LDevID`):** при наличии заводского сертификата используется `IDevID`; на стандартных серверных платформах `x86_64` без заводского сертификата при `OOBE`-вводе в эксплуатацию внутри `TPM 2.0` генерируется неизвлекаемый ключ **`LDevID` (`Local Device Identity`)**, подписываемый корпоративным PKI.
- **Прагматичная модель `NHI` (`SO_PEERCRED` локально, `OIDC Workload Identity` / `mTLS` наружу, `OpenBao` вне `Companion VM`):**
  - Внутри самого шлюза межпроцессное взаимодействие демонов (`firewall-api ↔ firewall-agent ↔ firewall-privileged`) аутентифицируется напрямую ядром Linux через **`SO_PEERCRED` UNIX domain sockets** (без усложнения TCB локальным агентом `SPIRE`).
  - Для внешних машинных соединений (`Push` в `vrf-telemetry`, `Pull` из `IdP`/`TAXII`, выгрузка бэкапов в `S3 WORM`) используются клиентские сертификаты **`mTLS`** (с неэкспортируемым ключом в `TPM 2.0`) и **`OIDC Workload Identity Federation`** — без статических `access_key`/`secret_key` на диске. Хранилище секретов **`OpenBao`** размещается в защищённом контуре ИБ (вне недоверенной `Companion VM`).
  - **Ротация сертификата `Management API` в изолированном `vrf-mgmt`:** поскольку `vrf-mgmt` не имеет доступа из публичного Интернета, обновление серверного сертификата выполняется у внутреннего корпоративного CA (`step-ca` / `OpenBao PKI`) по `ACME TLS-ALPN-01` (либо `mTLS`-продлению) за `14–30` дней до истечения с мягким окном деградации (`PKI_EXPIRY_WARNING` без блокировки входа админа при временной недоступности внутреннего CA).
- **Защита от тупика холодного старта с севшей батарейкой CMOS (`Secure Time Floor`):**
  - Если устройство загружается со сброшенными часами RTC (`1970-01-01`), возникает взаимная блокировка: `chrony + NTS` не может проверить TLS-сертификат сервера времени, `Unbound` отвергает `DNSSEC` `RRSIG`, а `mTLS` считает все сертификаты «ещё не вступившими в силу».
  - На раннем этапе старта (до запуска сетевых демонов) `firewall-privileged` принудительно поднимает системные часы до монотонного пола **`max(UKI_BUILD_TIMESTAMP, last_persisted_epoch)`**, позволяя `chrony + NTS` безопасно установить TLS-сессию и довести время до точного UTC (до подтверждения `NTS`-синхронизации в UI горит предупреждение `TIME_UNSYNCHRONIZED`).
- **Усиленный криптографический журнал аудита (`Forward-Secure Tamper-Evident Hash-Chain`):**
  - Каждая запись аудита включает монотонный счётчик перезагрузок **`boot_epoch`** (инкрементируется ровно один раз за старт в энергонезависимом монотонном счётчике `TPM 2.0 NV`, исключая повтор `seq` после внезапной потери питания) и кодируется строго с **префиксами длины каждого поля** (защита от коллизий конкатенации).
  - Для защиты записей, ещё находящихся в RAM-буфере до отправки, применяется **прямая секретность с эволюцией ключа (`Forward-Secure Key Ratchet` на `HMAC-SHA256` из `aws-lc-rs`)**: каждая запись заверяется текущим ключом $M_n = \text{HMAC-SHA256}(K_n, \texttt{0x01} \parallel H_n)$, после чего ключ немедленно необратимо прокручивается $K_{n+1} = \text{HMAC-SHA256}(K_n, \texttt{0x02} \parallel \text{be64}(n))$, а старый $K_n$ затирается в памяти через `zeroize` (периодические якоря подписываются ключом `TPM 2.0`). Даже полный захват RAM шлюза не позволяет подделать более ранние события!
  - При переполнении RAM-буфера в режиме `drop-oldest` (при длительном обрыве `Companion VM`) формируется криптографически подписанный чекпоинт **`AUDIT_RING_OVERFLOW` с точным счётчиком `dropped_count`**, а ядерные каналы `nfnetlink_log` физически разнесены по отдельным группам (`group 10` — сэмплированные `DROP`, `group 20` — `L7 Tap`, аудит — отдельный IPC), чтобы сетевой флуд никогда не вытеснял записи безопасности.

### Appliance и секреты

Минимальный образ ОС, минимум открытых служб, воспроизводимая процедура сборки. Обязательный стандарт appliance-поставки: **Immutable A/B разметка диска, read-only `/usr` с проверкой `dm-verity`, шифрованный раздел данных `/var` на базе `LUKS2` (инициализируемый строго на этапе `OOBE` с привязкой ключа к `TPM 2.0` через `TPM2_PolicyAuthorize`), подписанный Unified Kernel Image (UKI) + Secure Boot и аппаратный Boot Watchdog** с автоматическим откатом загрузчика в рабочий слот A при непрохождении самопроверки.

**Физическая защита и противодействие `DMA` / `Evil Maid`-атакам на аппаратном appliance:**
- принудительная изоляция DMA-памяти через **`IOMMU=force`** (`intel_iommu=on` / `amd_iommu=force_isolation` + `iommu.strict=1`);
- политика **`USBGuard`** / `usbcore.authorized_default=0` — запрет любых USB-накопителей, сетевых карт и `BadUSB` HID-устройств (узкий allowlist только для аппаратных FIDO2/PIV-токенов при локальном `OOBE` / `Break-Glass`);
- заблокированный паролем UEFI/BIOS и аутентифицированный локальный консольный `UART`.

**Runtime-защита самого устройства без установки стороннего `EPP`/`NGAV`:**
- все изменяемые разделы (`/var`, `/tmp`, `/run`) монтируются с **`noexec,nosuid,nodev`**, исполняемые файлы существуют исключительно в read-only `/usr` под `dm-verity`;
- каждый демон изолирован профилем **`AppArmor` + `Landlock` + `seccomp-bpf`** с запретом `execve` вне allowlist, запретом `memfd_create(MFD_EXEC)`/`execveat`, `userfaultfd`, `ptrace`, `CAP_SYS_MODULE` и `kexec_load` (нарушение генерирует критический `APPLIANCE_RUNTIME_TAMPER`);
- на динамической **`Companion VM`** (`vrf-telemetry`) работает независимый сенсор **`Tetragon` / `Falco`** или корпоративный Linux EDR с прямой отправкой алертов в SIEM.

Конфигурация версионируется в **едином атомарном файловом кольце подписанных ревизий** на разделе `/var` (`LUKS2`) без использования `SQLite`. Reconciler непрерывно сверяет желаемую конфигурацию с фактическими `nftables`/maps/routes/RPDB и базовым профилем `sysctl` Linux 6.12.

### Безопасное изменение

В дополнение к протоколу раздела 9 действует `commit-confirm`: изменение должно быть подтверждено из рабочей сессии до истечения серверного дедлайна, иначе `firewall-agent` автоматически возвращает предыдущую подтверждённую ревизию (включая проверку незавершённого `pending_commit` при старте ОС **до** перевода `forwarding = 1`, а в кластере HA — с репликацией таймера на `Standby`). Исключение — `Revocation Overlay`: его запреты сохраняются при любом откате правил и обновлении прошивки.

### Обновления и сопровождение

- Подписывать артефакт, manifest, `SLSA v1.x` provenance, тикет `TPM2_PolicyAuthorize` и метаданные версии гибридной подписью **`Ed25519 + ML-DSA-65`**; защищаться от произвольного downgrade через монотонный `security_epoch` в `TPM 2.0 NV`.
- Проверять отключение питания на каждом этапе обновления, заполненный диск, повреждённый снапшот, сброшенные часы RTC (`Secure Time Floor`) и восстановление из резервной копии на заменённом железе (RMA).
- Публиковать поддерживаемые версии ОС/ядра/библиотек, **`CycloneDX 1.6` SBOM + `CBOM`** и машиночитаемый **`OpenVEX`** с приоритизацией **Reachability + EPSS + KEV** (`SARIF`). Сторонние плагины отключены.

### Жизненный цикл конфигурации: единое кольцо подписанных ревизий, защищённые PQC-бэкапы и мгновенный `Crypto-Shred`

Подсистема управления жизненным циклом конфигурации обеспечивает детерминированный локальный откат без C-зависимости `SQLite`, катастрофоустойчивое восстановление на заменённом оборудовании (RMA) с защитой от отката эпохи безопасности (`Signed Restore Bundle` с `security_epoch` + `TPM NV`, обёрнутый в `C2SP age v1.3+`), автоматическую отправку резервных копий обеих нод кластера и необратимый `Crypto-Shred` за `< 2 с`.

```mermaid
flowchart TD
    COMMIT["Успешный commit-confirm"] --> RING["Единое файловое кольцо ревизий (/var на LUKS2)<br/>30–50 подписанных снапшотов (Ed25519 + ML-DSA-65)<br/>+ Golden + 4 LKG (write -> fsync -> rename -> fsync dir)"]
    COMMIT -->|"Валидация policy-ir + nft -c ДО шифрования!"| EXP["Backup Exporter (Active + Passive)<br/>1) Внутренний Signed Restore Bundle (Ed25519 + ML-DSA-65)<br/>2) Внешний C2SP age v1.3+ (age1pq1... mlkem768x25519)"]
    EXP -->|"Outbound Push-Only (OIDC Workload Identity / mTLS)"| EXT["S3/MinIO (Object Lock WORM)<br/>SFTP / GitOps / Companion Relay"]

    BOOT["Старт ОС: Boot Fail-Closed Lockdown<br/>(forwarding=0, Secure Time Floor)"] --> PEND{"Остался неподтверждённый<br/>pending_commit до сбоя?"}
    PEND -->|"Да"| ROLL["Немедленный возврат к предыдущей<br/>подтверждённой ревизии"]
    PEND -->|"Нет"| CHK
    ROLL --> CHK{"Проверка подписи Ed25519+ML-DSA-65<br/>+ компиляции policy-ir"}
    CHK -->|"OK"| MERGE["Наложение общего Revocation Overlay<br/>(межслотовый монотонный security_epoch)"]
    CHK -->|"Коррупция / Ошибка"| FB["Перебор LKG-1 -> LKG-4 -> Golden<br/>(max_recovery_attempts = 5)"]
    FB -->|"Найден валидный снапшот"| MERGE
    FB -->|"Все 5 кандидатов повреждены"| SAFE["Safe Recovery Lockdown<br/>forwarding=0, транзит DROP,<br/>только vrf-mgmt / Break-Glass SSH + алерт"]
    MERGE --> READY["Активация pure-Rust Netlink (nftables/rtnetlink)<br/>и однократное включение forwarding=1"]
```

#### 1. Единое атомарное файловое хранилище ревизий (`Zero-SQLite` на `/var` `LUKS2`)

Отказ от параллельного ведения `SQLite Revision Store` и отдельного `LKG Ring` устраняет C-парсер SQLite из TCB, исключает рассинхрон двух локальных баз и упрощает модель crash-consistency:

- **Пер-слотовые кольца подписанных снапшотов (`/var/lib/firewall/revisions/slot-a` и `slot-b` поверх `LUKS2`):** каждый слот A/B хранит собственное кольцо до `40` последних подтверждённых ревизий (канонический детерминированный JSON/YAML + запечатанный под `TPM2_PolicyAuthorize` блок секретов), закреплённый **`Golden Snapshot`** и выделенные симлинки `LKG-1..LKG-4` для аварийного старта (при обновлении `slot-a → slot-b` кольцо `slot-a` остаётся нетронутым как `Pre-Upgrade Slot-A LKG` под схемой `v1`, что гарантирует безопасный откат по `Boot Watchdog` даже после коммитов новой схемы `v2` в слоте `B`). Каждая ревизия заверяется гибридной подписью устройства **`Ed25519 + ML-DSA-65`**, содержит монотонный `rev_id`, `security_epoch`, `schema_version`, автора, причину и записывается строго по протоколу `write temp → fsync(fd) → rename → fsync(dir)`.
- **Межслотовый инвариант `Revocation Overlay`:** при `A/B`-обновлении конфигурация клонируется в кольцо нового слота (`/var/lib/firewall/revisions/slot-b`), тогда как **`Revocation Overlay v1` (`@revoked_*`, `security_epoch`) хранится в едином обратно-совместимом межслотовом разделе `/var/lib/firewall/revocations/`** (формат с обратной совместимостью чтения для версии `N-1`, дополнительно сверяемый с монотонным счётчиком `TPM 2.0 NV`). Даже если слот `B` откатится по `Boot Watchdog` обратно в слот `A`, ни один отзыв доступа, принятый во время работы слота `B`, не будет потерян!

#### 2. Полный атомарный бэкап и безопасное восстановление при RMA (`Interface Remapping`)

Поскольку сущности `policy-ir` связаны единым графом зависимостей (`Interface DAG → Zones → Objects → ACL/NAT/PBR/QoS`), и снятие бэкапа, и аварийное DR-восстановление выполняются **строго атомарным полным срезом** (сложный и склонный к рассинхрону механизм частичного `Selective Restore` из архива исключён — точечный перенос отдельных правил между площадками выполняется штатным импортом YAML-фрагмента в `Staging` с полной проверкой `Diff/Canary`):

| Профиль (Scope) при бэкапе | По умолчанию | Содержимое и назначение |
|---|---|---|
| **`Core Config`** | **Всегда включён (атомарно)** | Полный согласованный срез `cluster_shared` и `node_local` (`Interface DAG`, `vrf-mgmt`/`vrf-telemetry`, `floating_vips`/`routed_nat_pools`, `zones`, `objects`/`groups`, `ACL`/`NAT`, `Multi-WAN`/`PBR`, `BIRD 2`, `QoS`, `Port Mirroring`, `IPS`/`VPN`/`ZTNA`/`TI-EDL`/`DNS`/`DHCP`, RBAC и `Revocation Overlay`). |
| **`Secrets & PKI Bundle`** | **Вкл (строго зашифровано)** | Приватные ключи WireGuard/IPsec, ключи `TCP-AO`/OSPF, клиентские сертификаты интеграций и публичные анкеты `sk-ed25519` `break_glass`. Экспорт без PQC-шифрования технически заблокирован. |
| **`Sanitized / Redacted Export`** | **Отдельный режим** | Полный `Core Config` с детерминированным удалением всех секретов и ключей для аудита и GitOps-ревью. |
| **Исключено по архитектуре** | **Никогда не включается** | Сырые логи и загружаемые внешние базы (`GeoIP MMDB`, `FST` доменов, сигнатуры `Suricata`). |

- **Перепривязка интерфейсов при RMA (`Interface Remapping`):** при развёртывании резервной копии на заменённом оборудовании с другими PCI-адресами/MAC мастер восстановления (UI/CLI) позволяет сопоставить логические роли (`WAN1`, `WAN2`, `LAN_TRUNK`, `MGMT`, `TELEMETRY`, `HA_SYNC`) с новыми физическими NIC **до** компиляции `Interface DAG` и активации `nftables`.

#### 3. Криптография внешних автобэкапов (двухслойный конверт `Signed Restore Bundle + C2SP age1pq1`, Anti-Rollback и обе ноды HA)

- **Только постквантовые гибридные получатели (`mlkem768x25519`, `age1pq1...` без classic-only даунгрейда!):** в схеме Envelope Encryption с несколькими получателями добавление хотя бы одного классического `X25519`-ключа (`age1...`) полностью обесценивает постквантовую защиту от атаки *Harvest Now, Decrypt Later*. Поэтому валидатор **принимает исключительно гибридные PQC-ключи получателей (`age1pq1...`)**, приватные ключи `AGE-SECRET-KEY-PQ-1...` хранятся строго оффлайн (в HSM / сейфе администраторов; на самом фаерволе приватного ключа расшифровки бэкапов нет).
- **Двухслойный формат контейнера (полная совместимость со стандартом `C2SP age v1.3+`) и церемония восстановления (`DR/RMA`):**
  - Поскольку стандартные чанки `ChaCha20-Poly1305` в спецификации `C2SP age` всегда используют пустой `AAD` (связывая заголовок и данные через HKDF), метаданные защиты от отката вынесены во **внутренний подписанный конверт `Signed Restore Bundle`**, а поверх него накладывается стандартный **внешний слой `C2SP age v1.3+`** (`mlkem768x25519`):
    1. **Внутренний слой (`Signed Restore Bundle`):** канонический заголовок `{ cluster_id, node_id, security_epoch, backup_generation, schema_version, created_at_utc }` + `Core Config + Secrets`, заверенный гибридной подписью **`Ed25519 + ML-DSA-65`** (при запечатывании локальных секретов дополнительно используется `ChaCha20-Poly1305` с указанным `AAD`).
    2. **Внешний слой (`C2SP age`):** стандартное потоковое шифрование на оффлайн `age1pq1...` без нестандартного `AAD` — архив открывается штатным `rage`/`age v1.3+`.
  - **Церемония восстановления без утечки оффлайн-ключа на шлюз:** при DR/RMA администратор расшифровывает внешний `age`-слой локально на доверенной рабочей станции командой `firewall-cli backup decrypt` (ключ `AGE-SECRET-KEY-PQ-1...` никогда не передаётся на шлюз) и загружает по `mTLS` в `vrf-mgmt` внутренний `Signed Restore Bundle`. Шлюз проверяет подпись **`Ed25519 + ML-DSA-65` до парсинга конфига**, а при восстановлении на том же устройстве сверяет `security_epoch` и `backup_generation` заголовка с монотонным счётчиком в **`TPM 2.0 NV`**, блокируя откат на устаревший архив без отдельной процедуры `Break-Glass` с наложением свежего `Revocation Overlay` (при RMA на чистом железе мастер требует свежий `Signed Revocation Feed` либо явный минимальный `security_epoch`).
- **Честная двухфазная верификация (`Backup Verify`):** поскольку шлюз не владеет оффлайн-ключом расшифровки, проверка `policy-ir` и офлайн `nft --check` выполняется в sandbox **непосредственно над каноническим слепком перед его шифрованием**, а над готовым внешним архивом проверяются целостность заголовка `C2SP age` и внешняя подпись контейнера `Ed25519 + ML-DSA-65`.
- **Независимая отправка с обеих нод HA (`Active` + `Passive`):** в кластере HA автобэкапы выгружают **оба узла независимо** (`ha_sender: both_nodes_independent`), сохраняя индивидуальные секции `node_local` каждой ноды; аутентификация в `S3 Object Lock (WORM)` выполняется по `OIDC Workload Identity` / `mTLS` (без статических ключей S3).

```yaml
backup:
  local_revision_ring:
    path_template: "/var/lib/firewall/revisions/{slot}" # per-slot (slot-a | slot-b) на LUKS2 (TPM2_PolicyAuthorize)
    max_revisions: 40
    lkg_candidates: 4                   # + 1 закреплённый Golden Snapshot (max_recovery_attempts = 5)
  encryption:
    format: signed_bundle_inside_c2sp_age_v13 # внутренний Signed Restore Bundle + внешний C2SP age (mlkem768x25519)
    pqc_recipients_only: true           # классические age1... без ML-KEM-768 отклоняются валидатором!
    recipient_public_keys:
      - id: corp-dr-hsm-pqc-2026
        pubkey: "age1pq1..."            # строго mlkem768x25519, приватный ключ оффлайн на рабочей станции/HSM
    sign_with_device_hybrid_key: true   # Ed25519 + ML-DSA-65 поверх заголовка (cluster_id, node_id, security_epoch, gen)
  auto_backup:
    on_commit: true
    pre_upgrade: true
    validate_ir_before_encrypt: true    # проверка policy-ir до запечатывания конверта
    ha_sender: both_nodes_independent   # и Active, и Passive сохраняют свой node_local!
  targets:
    - id: corp-s3-worm
      type: s3
      vrf: vrf-mgmt
      endpoint: "https://s3.corp.internal:9000"
      bucket: "fw-backups-immutable"
      object_lock_expected: true        # WORM / Immutability
      auth_mode: oidc_workload_or_mtls  # 0 статических S3 secret_key на шлюзе
      timeout_sec: 15
```

#### 4. Управляемое самовосстановление (`Tiered Self-Healing`) и защита при старте

- **Жёсткий запрет авто-отката в steady-state:** авария провайдера/WAN, потеря связи с `IdP`/`Companion VM` или DDoS при валидной конфигурации **никогда** не откатывают политику.
- **Ровно 3 разрешённых триггера автоматического отката:**
  1. **Истечение таймера `commit-confirm` (включая ребут по питанию!):** при старте ОС в режиме `Boot Fail-Closed Lockdown` (`forwarding=0`) `firewall-agent` первым шагом проверяет маркер `pending_commit` — если узел перезагрузился до подтверждения коммита, немедленно восстанавливается предыдущая подтверждённая ревизия.
  2. **Сбой обновления ОС (`A/B Boot Watchdog`):** возврат загрузчика в слот `A` с сохранением межслотового `Revocation Overlay`.
  3. **Коррупция активной ревизии при старте:** последовательный перебор `LKG-1 → LKG-2 → LKG-3 → LKG-4 → Golden Snapshot` со счётчиком **`max_recovery_attempts = 5`** (покрывающим все 4 кандидата `LKG` и `Golden` без преждевременного срыва). При повреждении всех 5 кандидатов узел остаётся в **`Safe Recovery Lockdown`** (`forwarding = 0`, транзит `DROP`, доступны только `vrf-mgmt` и `Break-Glass`).

#### 5. Трёхуровневый сброс устройства (`3-Level Reset` с мгновенным неблокирующим `Crypto-Shred`)

Каждый уровень требует `superadmin` (или `break_glass`) + `Step-Up FIDO2` + подтверждение `hostname` (+ `Four-Eyes` в штатном режиме):

| Уровень сброса | Что очищается и что сохраняется | Состояние после сброса и гарантии безопасности |
|---|---|---|
| **1. `Soft Config Reset` (`Keep Mgmt`)** | Сбрасываются транзитные правила, NAT, маршруты/PBR, VPN и сервисы к `default-deny`. **Сохраняются** `vrf-mgmt`, ключи админов/`Break-Glass` и `Revocation Overlay`. | Создаётся `Pre-Reset Snapshot`; безопасен для удалённых площадок без потери управления. |
| **2. `Factory Reset` (`OOBE` с опцией предзаказанного ключа)** | Полная очистка пользовательских ревизий и ключей сервисов с переформатированием `/var` в новый том **`LUKS2`**. | Загружается в `Boot Fail-Closed` (`forwarding=0`, паролей по умолчанию нет). Для удалённых ЦОД без физического IP-KVM администратор перед запуском `Factory Reset` может приложить **одноразовый подписанный `OOBE Enrollment Bundle`** (публичный ключ `sk-ed25519` / клиентский CA для `vrf-mgmt`), исключая потерю удалённого доступа. |
| **3. `Crypto-Shred` (`Instant RMA / Decommission Wipe < 2 с`)** | **Мгновенное уничтожение мастер-ключей тома `/var` `LUKS2`** (`cryptsetup erase` по всем keyslots + уничтожение конкретного sealing-объекта в `TPM 2.0` **без вызова `TPM2_Clear`**, чтобы не разрушить заводской `IDevID` оборудования!) + `blkdiscard` / `nvme sanitize`. | **Строго неблокирующий запуск:** отправка финального события в удалённый SIEM ограничена жёстким `best-effort` таймаутом **`≤ 2 с`** — обрыв сети или недоступность SIEM **никогда не блокирует и не откладывает экстренное криптографическое уничтожение данных**! |

### Безопасная подсистема диагностики и устранения неисправностей (`firewall-diag`)

В классических открытых и коммерческих межсетевых экранах раздел «Диагностика» исторически является одним из главных источников критических уязвимостей (`RCE` через shell-обёртки над `ping`/`traceroute`/`tcpdump`/`dig`, обход сегментации и внутренняя разведка через `SSRF`/сканеры, утечка приватных ключей через `Support Bundle`, прослушивание L7-данных через завышенный `snaplen` и деградация/износ SSD из-за записи `.pcap` на диск). В проекте диагностика выделяется в самостоятельную защищённую подсистему **`firewall-diag`** (Rust), построенную по принципам **`Zero-Shell` / `Zero-CLI-Subprocess`**, **`0-Cap Active Probes`**, **`Dynamic L2+L3+L4 Header Truncation`**, **`Zero-Disk-Write`** и **`Non-Interference`** с пакетным трактом.

```mermaid
flowchart LR
    ADM["Admin Web UI / CLI<br/>vrf-mgmt, mTLS (x5t#S256) + Step-Up FIDO2"] -->|"HTTPS / SSE (TLS 1.3 + PQC)"| API["firewall-api (0 caps)<br/>RBAC, аудит, валидация AST"]
    API -->|"Типизированный IPC (enum DiagRequest)"| COORD["firewall-diag Coordinator<br/>Anti-SSRF Guard, квоты, AST->cBPF,<br/>Output/Secret Sanitizer, cgroup v2 (384M)"]

    COORD --> RO["1. diag-ro (0 caps, no net)<br/>Policy & Route Simulator, Before/After,<br/>Object/TI Lookup, Policy Hygiene"]
    COORD --> NL["2. diag-netlink (read-only IPC)<br/>rtnetlink, ctnetlink, ETHTOOL_GENL,<br/>net_dm, nftrace rx, BIRD 2/VICI/DNS/Kea"]
    COORD --> PRB["3. diag-probe (эфемерный, 0 caps!)<br/>SOCK_DGRAM ICMPv4/v6, PMTUD, TCPing, DNS, TLS<br/>seccomp, 0 доступа к ФС/ключам, hard TTL"]
    COORD --> PCAP["4. diag-pcap (pre-bound AF_PACKET sll_ifindex!=0 + cBPF)<br/>0 caps, RAM ring-buffer <= 64 МБ,<br/>Dynamic L2+L3+L4 Header Truncation (0 байт L7)"]
    COORD -->|"Узкий типизированный IPC"| PRIV["5. firewall-privileged (Kernel Watchdog)<br/>nftrace (<=30с), pre-bound MTR/PCAP fd,<br/>rate-limited Conntrack Flush, LED Blink, TDR"]

    COORD -.->|"P2 опц. Outbound Push-Only (vrf-telemetry)<br/>обезличенный JSON Runbook"| COMP["Companion VM<br/>(0 входящих портов на FW)"]
```

#### 1. Модель угроз диагностики и архитектурные барьеры против взлома через инструменты

| Вектор атаки через диагностику | Типичный способ взлома в классических фаерволах | Жёсткий барьер в архитектуре `firewall-diag` |
|---|---|---|
| **Command / Argument Injection и баги C `libpcap` (RCE)** | Инъекция метасимволов оболочки или опасных флагов (`tcpdump -z / -w`, `ping`, `dig`, `tar`) в CLI-обёртку; переполнение буфера в C-парсере BPF-фильтров `libpcap` | Полный **`Zero-Shell` и `Zero-CLI-Subprocess`**: системные утилиты не вызываются даже через `execve`. Все операции реализованы на memory-safe Rust через Netlink и сокеты. Вместо сырой строки BPF принимается строго типизированный **`Filter AST`** (`interfaces`, `proto`, `src/dst CIDR`, `ports`, `vlan`), компилируемый на Rust в короткий линейный cBPF без циклов (`SO_ATTACH_FILTER`). Произвольные пути ФС запрещены |
| **Эскалация привилегий и спуфинг через `CAP_NET_RAW`** | Атакующий эксплуатирует баг парсера зонда с `CAP_NET_RAW`, открывает `AF_PACKET` (`ETH_P_ALL`) для сниффинга всех интерфейсов или шлёт спуфинг-пакеты с `IP_HDRINCL` | **Полный отказ от `CAP_NET_RAW` в штатных зондах (`0 caps`):** воркеры `diag-probe` используют непривилегированные ядерные сокеты `socket(AF_INET/AF_INET6, SOCK_DGRAM, IPPROTO_ICMP/IPPROTO_ICMPV6)` (разрешённые через `net.ipv4.ping_group_range` строго для выделенного GID `firewall-diag`) и обычные `SOCK_STREAM`/`SOCK_DGRAM` для `PMTUD`, `TCPing`, `DNS` и `TLS` с **`0` Linux capabilities**. Только для `P1 MTR` (где требуется приём транзитных `ICMP Time Exceeded`) `firewall-privileged` передаёт по `SCM_RIGHTS` преднастроенный IP-сокет под жёстким `seccomp`-фильтром, **блокирующим `AF_PACKET` и `IP_HDRINCL`**. Воркер `diag-pcap` получает от `firewall-privileged` уже привязанный к **явному `sll_ifindex != 0`** (никогда ко всем интерфейсам сразу!) дескриптор `AF_PACKET` с навешенным `cBPF` и работает с `0` capabilities |
| **SSRF, внутренняя разведка (`Pivoting`) и DDoS-усиление** | Скомпрометированный оператор сканирует внутренние VLAN/порты с позиции фаервола, бьёт в `0.0.0.0`, `::ffff:127.0.0.1`, `169.254.169.254`, `vrf-telemetry`, `HA sync` или собственные VIP шлюза | **Полный `Anti-SSRF` / `Anti-Pivot`:** каждый активный зонд принимает **строго 1 цель** (1 IP или 1 hostname — запрет CIDR, списков и диапазонов портов); жёсткий блоклист целей: **`0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/4`, `255.255.255.255/32`, `::/128`, `::1/128`, `::ffff:0:0/96` (IPv4-mapped IPv6), `fe80::/10`, `ff00::/8`, подсети `vrf-telemetry` (`table 251`), `ha-sync`, все собственные `node_addresses` и `floating_vips` самого шлюза**, а также (для всех ролей кроме `superadmin` со `Step-Up FIDO2`) подсеть `vrf-mgmt`; защита от `DNS Rebinding` (единократный резолв → проверка IP → подключение строго к проверенному IP, `allow_http_redirects: false`); лимиты параллельности (`<= 4` зонда), PPS и длительности |
| **Утечка L7-данных через фиксированный `snaplen 128 Б` и утечка секретов в `Support Bundle`** | При наивном фиксированном `snaplen = 128 Б` после заголовков `Eth+IP+TCP/UDP` (`42–66 Б`) в дамп утекают первые `62–86` байт L7-payload (DNS-имена, HTTP URL/`Authorization`, команды протоколов); либо из `Support Bundle` утекают ключи и реальная топология IP | **Динамическая обрезка `Headers-Only` строго по границе `L2+L3+L4` (`0` байт L7-payload!):** в режиме по умолчанию воркер `diag-pcap` на Rust разбирает смещения заголовков `Ethernet + VLAN/QinQ/PPPoE + IPv4/IPv6 ext + TCP/UDP/ICMP` и **обрезает каждый пакет ровно по концу заголовка `L4`** (при жёстком потолке `<= 128 Б`), гарантируя попадание в буфер **`0` байт прикладных данных**. Режим **`Full Payload`** требует роли `security_admin` + **`Step-Up FIDO2`** + обязательной `incident_reason`, запрещён на `lo`/`vrf-mgmt`/`vrf-telemetry`/`ha-sync` (кроме `superadmin` под `Four-Eyes`), выводит красный баннер всем админам и синхронно логируется до старта. У `firewall-diag` **нет прав чтения** ключей/TPM; `Support Bundle` применяет скраббер секретов и **сохраняющую префиксы криптографическую псевдонимизацию IP (`Crypto-PAn` с одноразовым ключом)** + `manifest.json` (`SHA-256`) |
| **Self-DoS, OOM `cgroup`, деградация `Data Plane` и «забытые» ядерные хуки** | Запуск двух дампов по `64 МБ` + `Support Bundle 64 МБ` роняет зажатую `cgroup` в OOM; брошенный `nftrace` или `net_dm` вечно грузит ядро после закрытия вкладки | Строгий **`Zero-Disk-Write`** (все буферы `PCAPNG`, `nftrace`, `net_dm` и `Support Bundle` в RAM/`tmpfs` ≤ `64 МБ` каждый) и согласованный бюджет отдельной низкоприоритетной **`cgroup v2`** (`CPUWeight=10`, `CPUQuota=15%`, **`MemoryMax=384M`** — покрывает `2 × 64 МБ PCAP + 64 МБ Support Bundle + накладные расходы` без ложного OOM, политика `drop-oldest` со счётчиком потерь диагностики); **ядерные watchdog-таймеры внутри `firewall-privileged`** гарантированно снимают `nftrace`, `net_dm`/`pwru` и `LED blink` даже при `SIGKILL` процесса `firewall-diag` |
| **XSS в Web UI и ANSI-инъекция в CLI из сетевых данных** | Злоумышленник передаёт `<script>` или управляющие ANSI-последовательности в `LLDP Chassis`, `DNS PTR/TXT`, `TLS CN/SAN`, `DHCP hostname` или `PCAP` | Все внешние сетевые строки на границе `firewall-diag` проходят строгую нормализацию (lossy UTF-8, вырезание управляющих/ANSI-символов, ограничение длины) и отображаются в Web UI исключительно как буквальный текст (`textContent`), а в CLI — с безопасным экранированием |
| **Случайный самоблок (`Self-Lockout`) и флуд `Conntrack Flush`** | Массовый или частый `conntrack flush` обрывает сессию админа/HA/BGP или вызывает скачок CPU на таблице в миллионы записей | `Conntrack Flush` требует узкого фильтра, ограничен **квотой `max_flush_entries: 10000` за вызов и rate-limit `2/мин`** (`flush all` доступен только `superadmin` под `Step-Up FIDO2`), а `firewall-privileged` на уровне фильтрации ядра **не позволяет сбросить** сессии `vrf-mgmt`, `vrf-telemetry`, `ha-sync`, `BIRD 2` (`BGP`/`OSPF`/`BFD`) и `Break-Glass` |

#### 2. Каталог диагностических инструментов по уровням и профилям (`P0` / `P1` / `P2`)

| Категория | Инструмент | Профиль | Механизм реализации (Zero-Shell) и ключевые гарантии |
|---|---|---|---|
| **Тракт и политика («Где пропал пакет?»)** | **Packet Flow Simulator (What-If + Before/After + Canary)** | `P0` | Офлайн-прогон кортежа `(vrf, iif, src/dst, proto/port, [sni/domain, ztna_role, time])` через `policy-ir` + актуальную RPDB/FIB (`rtnetlink` `RTM_GETROUTE` с `RTA_IIF`/`RTA_MARK`), NAT/PBR/EDL/FST. Режим **Before vs After** на черновике `Staging` и прогон эталонных *canary-потоков* до `commit-confirm` |
| **Тракт и политика** | **Семантический Live Packet Trace (`nftrace`)** | `P0` | Слушатель `NETLINK_NETFILTER` (`NFNL_SUBSYS_NFTABLES`) переводит хэндлы цепочек и hex-метки в читаемый конвейер: `rule_id`/имя правила, `dnat_ref`, расшифровка 32-битной `ct mark` (PBR + IPS state + QoS class). Строго 1 активная сессия, обязательный узкий 5-tuple фильтр, лимит пакетов (`<= 500`) и аппаратный таймер (`10 с`, макс. `30 с`) в `firewall-privileged` |
| **Тракт и политика** | **Kernel Drop Reason Inspector (`net_dm` / `eBPF pwru`)** | `P1` / `P2` | Диагностика «тихих» ядерных дропов вне `nftables` (`SKB_DROP_REASON_IP_RPFILTER`, `TCP_OLD_SEQUENCE`, `XFRM_POLICY`, `QDISC_DROP`, `NEIGH_DEAD` в Linux 6.12). В **`P1`** (без eBPF) — `NETLINK_GENERIC` `net_dm` + ядерные MIB-счётчики; в **`P2`** — ограниченный по 5-tuple и таймеру (`<= 30 с`) трассировщик `kfree_skb_reason` |
| **Тракт и политика** | **Conntrack & `nf_flowtable` Session Inspector** | `P0` | Поиск по `ctnetlink` (`pre/post NAT`, `ct zone`/VRF, расшифрованная `ct mark`, статус `offloaded` в `nf_flowtable`, `TCP state`, `TTL`, байты/пакеты) + защищённый точечный `Flush` (`<= 10 000` записей, `<= 2/мин`) с защитой Mgmt/Telemetry/HA/BGP-сессий |
| **Захват пакетов** | **Safe Streaming `PCAPNG` (Dynamic `L2–L4` Slice + Multi-Interface)** | `P0` / `P1` | Нативный Rust `AF_PACKET` (`sll_ifindex != 0`) + `TPACKET_V3` + компилятор `Filter AST → cBPF` (без C `libpcap`), строго в RAM ring-buffer (`<= 64 МБ`, `Zero-Disk-Write`). В `P0` — **динамическая обрезка ровно по концу заголовка `L4` (`0` байт L7-payload)**; в `P1` — **Multi-Interface Capture** (например, `lan0.10` до NAT и `wan0` после NAT в одном `.pcapng`), контролируемый `Full Payload` (`Step-Up FIDO2` + `incident_reason`) и `firewall-cli capture \| wireshark -k -i -` |
| **Активная сеть (VRF / Multi-WAN)** | **0-Cap VRF-Aware Ping / TCPing / UDP / HTTP-Probe** | `P0` | Непривилегированные сокеты Rust (`SOCK_DGRAM IPPROTO_ICMP/ICMPV6` + `SOCK_STREAM`, `0 caps`) с выбором `VRF`, `Source IP / Interface` или `WAN Gateway` (`SO_BINDTODEVICE` + `SO_MARK`). Одиночная цель, без редиректов, полный блоклист `Anti-SSRF` |
| **Активная сеть** | **PMTUD / DF-Sweep Probe** | `P1` | Автоматический бинарный поиск реального Path MTU (`IP_PMTUDISC_DO` / `IPV6_DONTFRAG`, `0 caps`) для отладки `PPPoE`, `QinQ`, `WireGuard`, `IPsec/XFRM interface`, `GRE/VXLAN` |
| **Активная сеть** | **Улучшенный MTR (`Trippy`-стиль + ECMP)** | `P1` | Непрерывные пробы по хопам (`loss%`, `min/avg/p95/jitter`) через переданный из `firewall-privileged` `seccomp`-изолированный ICMP-дескриптор (запрет `AF_PACKET`/`IP_HDRINCL`), **визуализация ветвления ECMP** и локальное обогащение `ASN` из кэша `firewall-ti-ingestor` |
| **Активная сеть** | **Policy-Aware DNS Trace (`firewall-dns-proxy` → `Unbound`)** | `P0` / `P1` | Типизированный запрос к локальному `firewall-dns-proxy` (и бэкенду `Unbound`) с указанием симулируемого клиентского профиля VLAN/ZTNA: записи `A`/`AAAA`/`HTTPS`, статус `DNSSEC`/`AD`, вердикт `FST`/`NXDOMAIN + EDE 15/17`/`NRD`/`NOD`, статус opt-in вырезания `ECH` (`SvcParamKey=5`) и **снимок IP в `nftables` host-set от синхронного `dns_snoop_ip`** |
| **Активная сеть** | **TLS / Cert / PQC Handshake Probe** | `P1` | Проверка исходящего `TLS 1.3` (`SNI`, цепочка/сроки/SAN, `ALPN`, `QUIC v1/v2`, гибридный PQC `X25519MLKEM768`) для отладки подключений к `IdP`, `EDL/TAXII`, `S3 WORM` и `Companion Push` (`0 caps`, строго под `Anti-SSRF`) |
| **L1 / L2 / Железо** | **NIC & Optics Inspector (`ETHTOOL_GENL`)** | `P1` | Чтение по Netlink без бинарника `ethtool`: оптика **`SFP/SFP+/QSFP DOM/DDM`**, статус запрета `GRO/LRO` и симметричного `RSS` на inline IPS-портах, ошибки `CRC`/`rx_missed`/`FEC`, **`TDR Cable Test`** (RJ45) и **`Port Identify` (LED Blink `<= 30 с`)** через `firewall-privileged` |
| **L1 / L2 / Железо** | **L2 Neighbors, `LACP`, `LLDP` и детектор дубликатов IP** | `P0` / `P1` | Таблица `ARP/NDP` (`P0`, вкл. `Selective Proxy ARP/NDP` и `floating_vips`), детальный статус `LACP 802.3ad` (`Actor/Partner` флаги и `min_links`), соседи `LLDP` и пассивный детектор дубликатов IP / ARP-конфликтов (`P1`) |
| **Профильные подсистемы** | **BIRD 2 Looking Glass, Multi-WAN, QoS CAKE, VPN/ZTNA, HA Diff, TI Lookup** | `P1` | Read-only срезы через типизированные IPC: **`BIRD 2` Looking Glass** (`BGP/OSPF/BFD`, `TCP-AO`, `RPKI-RTR`, `OTC`, `RTBH`/`FlowSpec`), таймлайн `Multi-WAN`, live-очереди `sch_cake`/`HTB`, `WireGuard` (`Rosenpass`/ZTNA TTL/`TPM Quote`) + `IPsec` (`VICI` + **`xfrm_stat`**), **`HA Cluster Diff`** (`Active` vs `Passive`: `policy_epoch`, `security_epoch`, `Revocation Overlay`, `conntrack`), **`Unified Object & TI/EDL Lookup`** и **`Policy Hygiene`** |
| **Эксплуатация** | **Guided Diagnostic Runbooks, `Sanitized Support Bundle` и `Appliance Self-Check`** | `P0` / `P1` | **`Self-Check` (`P0`):** целостность `dm-verity`/`TPM 2.0`, статус тома `LUKS2`, SMART/wear-level SSD и `Zero-Disk-Write`, точность **`chrony + NTS`** и `Secure Time Floor`, валидность подписанного кольца ревизий, **Reconciler Drift Check** и **`Kernel sysctl Baseline Status`** (`SYSCTL_DRIFT`), состояние `Push-Only` каналов в `vrf-telemetry`. **`Sanitized Support Bundle` (`P0`):** архив в `tmpfs <= 64 МБ` со скраббером секретов, **`Crypto-PAn`** псевдонимизацией IP и `SHA-256` манифестом. **`Guided Runbooks` (`P1`):** композитные сценарии одной кнопкой |

#### 3. Матрица RBAC (канонические роли раздела 18), приватности, `Step-Up FIDO2` и квот

| Каноническая роль | Разрешённые инструменты | `Step-Up FIDO2` и причина | Обязательный аудит и ограничения |
|---|---|---|---|
| **`read_only` / `security_auditor`** | `Policy Simulator`, `Self-Check`, read-only `Route`/`ARP`/`LACP`/`LLDP`/`BIRD 2`/`QoS`/`HA Diff`/`Object & TI Lookup`/`Policy Hygiene` (`security_auditor` дополнительно видит аудит диагностики) | Не требуется | Базовый лог доступа; **нет** активных зондов, `PCAP`, `Conntrack Flush` и `Support Bundle` |
| **`net_ops`** | Всё выше + `0-cap` активные зонды (`Ping`/`TCPing`/`PMTUD`/`MTR`/`DNS`/`TLS`), `Conntrack` view, `nftrace`, `net_dm`, **`PCAPNG` строго `Headers-Only` (динамическая обрезка по концу `L4`, `0` байт L7)**, `Guided Runbooks`, `Port LED Blink`, `TDR` | Не требуется (кроме `TDR`, если тест прерывает линк) | Полный блоклист `Anti-SSRF` (запрет `vrf-mgmt`/`vrf-telemetry`/`ha-sync`/локальных VIP), лимит параллельности, аудит параметров каждой пробы |
| **`security_admin`** | Всё выше + **`PCAPNG Full Payload`** (исключая `lo`/`vrf-mgmt`/`vrf-telemetry`/`ha-sync`), защищённый точечный **`Conntrack Flush`** (`<= 10 000` записей, `<= 2/мин`), **`Sanitized Support Bundle`**, `P2 eBPF pwru`, `Port Mirroring` | **Обязательны** `Step-Up FIDO2` + `incident_reason` | **Pre-execution** запись в неизменяемый аудит, красный баннер активного захвата для всех админов, жёсткие лимиты (`<= 120 с` / `<= 64 МБ`) |
| **`superadmin`** | Всё выше + диагностика внутри `vrf-mgmt`, захват служебных сегментов (строго под `Four-Eyes 2-of-N`), экстренный `Conntrack Flush` | **Обязательны** `Step-Up FIDO2` + `incident_reason` (+ `Four-Eyes` для `PCAP` в `vrf-mgmt`) | Критическое событие аудита с синхронной фиксацией в `Hash-Chain` и экспортом в SIEM до запуска |

#### 4. Канонический пример декларативной политики ограничений диагностики (`diagnostics`)

```yaml
diagnostics:
  enabled: true
  zero_disk_write: true
  resource_limits:
    cgroup_cpu_quota_percent: 15
    cgroup_memory_max_mb: 384                 # покрывает 2x64 МБ PCAP + 64 МБ Support Bundle + запас без OOM
    max_concurrent_active_probes: 4
    max_concurrent_captures: 2
    max_concurrent_nftrace: 1
  anti_ssrf:
    single_target_only: true                  # запрет CIDR, списков и диапазонов портов
    blocked_cidrs:
      - "0.0.0.0/8"
      - "127.0.0.0/8"
      - "169.254.0.0/16"
      - "224.0.0.0/4"
      - "255.255.255.255/32"
      - "::/128"
      - "::1/128"
      - "::ffff:0:0/96"                       # защита от IPv4-mapped IPv6 bypass
      - "fe80::/10"
      - "ff00::/8"
    block_local_gateway_ips_and_vips: true    # запрет зондирования всех node_addresses и floating_vips шлюза
    block_vrf_telemetry_and_ha_sync: true
    allow_vrf_mgmt_probes_roles: [superadmin]
    prevent_dns_rebinding: true               # resolve once -> validate IP -> pinned connect
    allow_http_redirects: false
  active_probes:
    unprivileged_icmp_dgram: true             # 0 capabilities (SOCK_DGRAM IPPROTO_ICMP/ICMPV6)
    mtr_seccomp_forbid_af_packet: true        # запрет AF_PACKET и IP_HDRINCL в MTR-воркере
    ping_max_pps: 10
    ping_max_count: 100
    mtr_max_pps: 20
    mtr_max_duration_sec: 60
    tcp_tls_connect_timeout_ms: 3000
  packet_capture:
    format: pcapng
    storage: ram_ring_buffer                  # строго без записи на локальный SSD/eMMC
    require_explicit_ifindex: true            # запрет sll_ifindex == 0 (all-interfaces capture)
    max_buffer_mb: 64
    max_packets: 50000
    max_duration_sec: 120
    default_mode: headers_only_dynamic_l4     # обрезка ровно по концу заголовка L4 (0 байт L7-payload!)
    headers_only_hard_cap_bytes: 128
    full_payload_require_fido2_and_reason: true
    forbid_capture_interfaces: ["lo", "vrf-mgmt", "vrf-telemetry", "ha-sync0"]
    show_active_capture_banner: true
  kernel_tracers:
    nftrace_default_ttl_sec: 10
    nftrace_max_ttl_sec: 30
    nftrace_max_packets: 500
    drop_monitor_max_ttl_sec: 30
    pwru_ebpf_p2_enabled: false               # только профиль P2, с обязательным 5-tuple фильтром
  conntrack_flush:
    require_explicit_filter: true
    max_entries_per_call: 10000
    rate_limit_per_min: 2
    protect_sessions: [vrf_mgmt, vrf_telemetry, ha_sync, bird2_bgp_ospf_bfd, break_glass]
  support_bundle:
    storage: tmpfs
    max_size_mb: 64
    scrub_secrets_and_pii: true
    ip_pseudonymization: crypto_pan_ephemeral_key # сохраняет структуру подсетей без раскрытия реальных IP
    include_sha256_manifest: true
```

#### 5. Явно исключённые диагностические антипаттерны

- **Отказ от встроенных сетевых сканеров (`nmap`, `masscan`, сканеры подсетей и диапазонов портов):** при компрометации учётной записи оператора превращают периметровый фаервол в готовый плацдарм для разведки внутренних VLAN и латерального перемещения.
- **Отказ от постоянно слушающего `iperf3`-сервера на боевых интерфейсах:** создаёт вектор DoS/amplification и искажает методологию бенчмаркинга (пропускная способность фаервола измеряется *на транзите* внешними генераторами, а не нагрузкой на CPU самого шлюза; при необходимости калибровки `CAKE` допускается только короткий клиентский latency-probe к контрольной точке под лимитом времени).
- **Отказ от длительной записи `.pcap` на локальный накопитель:** разрушает `Zero-Disk-Write` и ускоряет износ eMMC/SSD; для длительного захвата и внешнего анализа используется ядерный **`Port Mirroring` (`SPAN`/`RSPAN`/`ERSPAN`, раздел 15)**.
- **Отказ от диагностического web-терминала / `root shell` в Web UI и входящих диагностических вызовов с `Companion VM`:** несовместимы с `Zero-Shell`, RBAC и моделью `Zero-Inbound / Push-Only`.

### Внешний аналитический контур `Out-of-Band AI-SOC` (вынесен из ядра NGFW)

> **Архитектурная граница:** мультиагентный триаж инцидентов (`firewall-ai-broker`) полностью вынесен из репозитория и доверенной базы шлюза во внешний аналитический контур (см. [future_extensions_architecture.md](future_extensions_architecture.md#4-внешний-аналитический-контур-out-of-band-ai-soc-propose-only)). На `Firewall Appliance` отсутствуют любые LLM/ML-клиенты, а для внешнего `AI-SOC` действует строгий режим **`Propose-Only`** (только черновики в GitOps PR с валидацией `policy-ir` и ручным `Step-Up FIDO2` без автоматической обратной публикации банов через `MISP/TAXII`).

### Архитектура защищённого Web GUI (`React + TypeScript`, Split UI, Staging и браузерная защита)

Веб-интерфейс управления — самая частая точка компрометации и операторских ошибок в классических межсетевых экранах (XSS в сетевых полях, CSRF/CSWSH, утечка через сторонние npm-пакеты и CDN, смешение правки политики с тяжёлой аналитикой, блокировка командной работы одним черновиком или случайный самоблок при применении правил). В проекте Web GUI строится как **защищённый Split UI (`React + TypeScript`)**, который строго подчиняется инвариантам **`Minimal TCB`**, **`Zero-Inbound / Push-Only`**, **`Zero-Disk-Write`**, **`dm-verity`** и **шестислойной модели `Management AuthN/AuthZ`**.

```mermaid
flowchart LR
    ADM["Браузер администратора<br/>(vrf-mgmt, Client X.509 в TPM/PIV,<br/>аппаратный FIDO2 CTAP 2.1, x5t#S256 + опц. DBSC)"]

    subgraph FW["Firewall Appliance (Origin A: https://fw-mgmt.corp.internal, 0 байт Node.js)"]
        TLS["Rustls mTLS Gate (TLS 1.3 + PQC)<br/>проверка X.509 + Signed CRL до HTTP"]
        AXUM["firewall-api (Axum, 0 caps)<br/>CSP + Trusted Types ('none') + HSTS + COOP/COEP<br/>__Host-session (x5t#S256) + Tiered CSRF Guard"]
        STAT["Static SPA Bundle (gateway-ui)<br/>rust-embed / read-only dm-verity<br/>Brotli/Gzip, локальные шрифты/SVG"]
        STG["Server-Side Multi-Draft Staging<br/>per-admin draft_id + base_rev_id / ETag<br/>Diff / Canary / Async Four-Eyes Queue"]
        SSE["SSE-First Stream Hub (HTTP/2)<br/>реестр session_id + Server-Side Filter AST<br/>batch 100-250ms, drop-oldest, обрыв <= 10с"]
        CP["Control Plane / Policy Guard / firewall-diag<br/>System Health (15-60m RAM), Per-Service Logs (volatile),<br/>Live Firewall Decisions (RAM), HeavyKeeper Top-K"]
        TLS --> AXUM
        AXUM --> STAT
        AXUM <--> STG
        AXUM <--> SSE
        STG <--> CP
        CP --> SSE
    end

    subgraph COMP["Companion VM (Origin B: https://fw-analytics.corp.internal — недоверенная зона в vrf-telemetry)"]
        CUI["Analytical SPA (companion-ui)<br/>Отдельный OIDC client_id / aud<br/>Historical Log Explorer (VictoriaLogs/ClickHouse),<br/>VictoriaMetrics, L7/App-ID/UEBA, XDR (alert_and_enrich)"]
        NOTIF["Notification Router (локальные секреты VM)<br/>Email / Webhook / PagerDuty / Chat<br/>(дедупликация, 0 токенов на шлюзе)"]
        GIT["Экспорт YAML / PR в GitOps<br/>(0 входящих вызовов в FW Admin API)"]
        CUI --> GIT
        CUI -.-> NOTIF
    end

    ADM <-->|"HTTPS / SSE (mTLS x5t#S256 + FIDO2)<br/>0 reverse-proxy и 0 iframe на Companion"| TLS
    ADM <-->|"Отдельная вкладка (noopener noreferrer)<br/>независимая OIDC-сессия, без токенов в URL"| CUI
    CP -->|"Push-Only HTTP/1.1 keep-alive mTLS (vrf-telemetry)<br/>204 No Content (0 B body, hdr <= 1024 B)"| CUI
```

#### 1. Разделение контуров (`Split UI`): локальный UI шлюза vs аналитический UI `Companion VM`

В модели `Zero-Inbound / Push-Only` ([firewall_companion_vm_architecture.md](firewall_companion_vm_architecture.md)) `Companion VM` изолирована в отдельном `vrf-telemetry` (`table 251`) и рассматривается как потенциально компрометируемая сервисная зона. Поэтому интерфейсы жёстко разделяются на два независимых SPA-приложения:

| Критерий | Локальный UI шлюза (`gateway-ui`) | Аналитический UI (`companion-ui`) |
|---|---|---|
| **Расположение и Origin** | На самом `Firewall Appliance` в `vrf-mgmt` (напр. `https://fw-mgmt.corp.internal`) | На `Companion VM` на **отдельном Origin** (напр. `https://fw-analytics.corp.internal`; без общего cookie-домена) |
| **Назначение и функции** | Конфигурация, политика, именованные черновики `Staging → Commit-Confirm`, асинхронная очередь `Four-Eyes`, живые `System Health & Data-Plane Telemetry` (`15–60` мин RAM), `Logs & Live Monitor` (`Live Firewall Decisions` с серверным `Filter AST` + per-service `Service & System Logs` из RAM + `Audit Trail`/`Hash-Chain`), `Active Alerts`, `PKI Expiry Watch`, `Live States` (VPN/ZTNA/DHCP/WAN), `HeavyKeeper Top-K`, `firewall-diag`, `HA Graceful Drain` / `Force-Promote`, `Self-Check`, `Break-Glass`, `Safe Recovery Lockdown UI`, `3-Level Reset` | Исторический **`Log Explorer`** (`VictoriaLogs`/`ClickHouse` по `Community ID v1`), долгосрочные графики CPU/RAM/дисков/интерфейсов/conntrack (`VictoriaMetrics` по обоим узлам HA), исторические отчёты `L7` (`ClickHouse`/`DuckDB`), `Host Entity Resolution`, `App-ID`/`ETA`, `UEBA-lite`, карточки `Open XDR` (`alert_and_enrich` с де-псевдонимизацией под `security_auditor`), **`Notification Router`** (Email/Webhook/PagerDuty/Chat) и просмотр `SNMP`/`Zabbix` |
| **Аутентификация и сессии** | Шестислойная модель (`mTLS` до HTTP + `Device-Bound FIDO2 CTAP 2.1` + **`RFC 8705 x5t#S256`-bound `__Host-session`** + опц. `DBSC` (`P2`) + `Action Binding`/`Four-Eyes`) | **Независимый OIDC `client_id` / `audience` (`aud`)** и собственный `RP ID` / сессия; артефакты сессии `companion-ui` технически не принимаются шлюзом |
| **Сетевая граница и изоляция** | **0** reverse-proxy маршрутов и **0** `<iframe>` к `Companion VM` (исключает нарушение контракта `204 No Content / 0 B body`, утечку `SameSite`/`mTLS` и парсинг чужого HTML шлюзом) | **0** входящих портов на фаервол (`100% drop` в `nftables INPUT` шлюза на `vrf-telemetry`); черновики правил уходят только в GitOps PR или скачиваются как YAML для явного импорта админом |
| **Навигация между UI** | Однонаправленная внешняя ссылка (`target="_blank" rel="noopener noreferrer"`) с безопасным контекстом (`?host=...&window=...`, строго **без токенов и секретов в URL**) | Однонаправленная ссылка на нужный раздел шлюза (открывается в браузере админа, который сам проходит `mTLS` + `FIDO2` шлюза в `vrf-mgmt`) |
| **Автономность при отказах** | **100% работоспособность** при полном падении `Companion VM` и внешнего `IdP` (живые `System Health`, `Live Firewall Decisions`, per-service `Service Logs`, `Active Alerts`, `HeavyKeeper Top-K` из RAM и автономный `Break-Glass` по сырому IP); выводит несворачиваемый баннер `TELEMETRY_CHANNEL_LOST` | При падении шлюза продолжает отдавать исторические логи, графики и отчёты из `VictoriaLogs`/`VictoriaMetrics`/`ClickHouse`/`DuckDB` с явным флагом `firewall_node_stale = 1` |

#### 2. Карта разделов (Information Architecture) и глобальный `Safety Chrome`

Структура разделов проектируется так, чтобы визуально и функционально отделять **наблюдение (`Read-Only`)**, **редактирование персонального/задачного черновика (`Staged Draft`)** и **привилегированные операции (`Step-Up FIDO2` / `Four-Eyes`)**:

- **Глобальная верхняя панель (`Safety Chrome`, видна на каждом экране):**
  - идентификатор узла, слот `A/B` и роль HA — **на узле `Standby` весь UI конфигурации принудительно работает в режиме `Read-Only`** с явным баннером (за исключением экстренной кнопки `HA Force-Promote` под `Step-Up FIDO2` при двойном отказе `Active + witness`);
  - селектор активного черновика `Staged Draft (draft_id, N изменений)` с индикатором актуальности `base_rev_id` и быстрым переходом в `Review & Commit`;
  - несворачиваемые красные баннеры безопасности: активный обратный отсчёт `Commit-Confirm`, активный **`Full Payload PCAP`** (кто запустил, цель, причина, остаток времени), активная **`Break-Glass`** сессия, **`TELEMETRY_CHANNEL_LOST`**, режим **`HA Maintenance / Drain`** и бейдж ожидающих заявок **`Four-Eyes Approvals`**;
  - индикатор **`Active Alerts`** (счётчик `Critical/Warn` с быстрым переходом в центр предупреждений и `Ack` под аудитом), глобальный быстрый поиск **`Command Palette (Ctrl+K)`** (переход по IP, домену, `rule_id`, `Community ID v1` или объекту в правила/`Conntrack`/`TI Lookup`/`Simulator`) и переключатель **`Low-Bandwidth / Emergency Mode`** (отключает все живые `SSE`-графики и ленты логов для работы по медленному OOB/4G-каналу);
  - отдельная кнопка быстрого реагирования **`Emergency Revoke`** (экстренный отзыв пользователя/пира/сессии или временная блокировка внешнего IP поверх `Revocation Overlay` со `Step-Up FIDO2` — **не блокируется незавершёнными черновиками `Staging` и не откатывается** при таймауте обычного `commit-confirm`).

| Раздел (`gateway-ui`) | Подразделы и ключевые экраны | Обязательные UX- и security-инварианты |
|---|---|---|
| **1. Dashboard & System Health** | Сводка узла/HA + кнопки **`HA Graceful Drain`** / **`Force-Promote`** (`Step-Up FIDO2`: `BGP 65535:0` / `OSPF stub-router` / снятие `floating_vips`), `A/B` слот, статус `dm-verity`/`TPM`/`LUKS2`/`chrony+NTS`/`Push-Only`; **ресурсы и ядро (15–60 мин RAM sparklines):** per-core CPU (`softirq`/`ksoftirqd` / `user` / `sys` / `iowait`), `conntrack`/`nf_flowtable` gauges & `CPS`, RAM по **`cgroup v2`** демонов + заполнение RAM ring-buffers + `PSI`, разделы/NVMe **SMART wear-level** + живой страж **`Flash Write KB/s`**, датчики **`hwmon`/PSU/SFP DOM**; **`Front-Panel Port Map`** (линк/1G–25G/LAG/SFP + `LED Blink`); центр **`Active Alerts`**; виджеты `HeavyKeeper Top-K` | `Zero-Disk-Write` и `Zero-Shell`; данные читаются из `1–2 с` предрасчитанного снапшота без опроса железа по клику; живые обновления через bounded `SSE` с отключением в `Low-Bandwidth Mode`; клик по аномалии ведёт в `Logs & Live Monitor`, `firewall-diag` или внешней ссылкой в `companion-ui` |
| **2. Network & Interfaces** | Декларативный `Interface DAG` (`NIC → LAG/LACP → VLAN → QinQ → PPPoE → Bridge/SVI`), `node_addresses` vs `floating_vips` vs `routed_nat_pools`, `vrf-mgmt`/`vrf-telemetry`/`VRF-Lite`, `Multi-WAN` + `PBR` (+ **24h RAM-таймлайн `Multi-WAN`/`BGP` health-проб**: `RTT`/`jitter`/`loss`/failover), **`BIRD 2`** (`BGP`/`OSPF`/`BFD`/`TCP-AO`/`RPKI-RTR`), `QoS` (`CAKE`/`HTB`), `Port Mirroring` | Граф зависимостей и точный расчёт каскадного MTU (`802.1Q` vs `QinQ +4` vs `PPPoE 1508`) до сохранения; блокировка привязки NAT/VPN к `node_addresses` в HA на уровне схемы; 24h RAM-таймлайн health-проб ограничен квотой (`≤ 4 МБ` RAM) |
| **3. Objects & Feeds** | Типизированные `objects` (6 классов OSI, строгая однородность `groups`), `tags`, `schedules`, фиды `TI/EDL/GeoIP/FST/CrowdSec` (с контролем бюджета `max_total_cidr_elements`), глобальный **`Never-Block Allowlist`** | Отображение счётчика ссылок `in_use` и `Impact Preview` при правке/удалении; `Never-Block Allowlist` выделен в защищённую зону (`Four-Eyes` на изменение) |
| **4. Policy & NAT** | Единая матрица правил `FORWARD`/`INPUT`/`OUTPUT`, связка `DNAT (dnat_ref) ↔ ACL`, `1:1 NAT`, `SNAT`/`NPTv6`/stateful IPv6 NAT/`Hairpin`, профили `IPS` (`l7_guard` / `suricata_deep`) | Явная нумерация **`first-match`**, live **`Hit-Counters`** (`hits/s`, `bytes/s`, `last_hit_at` батчем из `nftables` без записи на диск), визуальная подсветка **затенённых** и **`0 hits`** правил, серверная фильтрация + виртуализация таблиц (`10k+` правил без зависаний), безопасный reorder |
| **5. VPN, ZTNA, Services & Live States** | `WireGuard` (`Rosenpass`)/`IPsec` (`XFRM interfaces`) + **Active VPN/ZTNA Sessions** (пользователь, роль, `Device Posture`, трафик, остаток TTL, кнопка `Emergency Revoke`), `firewall-dns-proxy` / `Unbound` (Protective DNS, `Raw L1`, FST-снапшоты, `NXDOMAIN + EDE 15/17`, Per-VLAN/ZTNA профили), `Kea DHCP` + **Live DHCP Leases & ARP/NDP** (`Option 55` OS, конфликты IP, кнопка *«Закрепить статически → `Staging`»*), ядерные приманки `Deception Dark-IP` | Скрытие всех секретов после ввода (write-only поля, без возврата в API); статическое закрепление аренды идёт строго в выбранный черновик `Staging` |
| **6. Diagnostics (`firewall-diag`)** | `Packet Flow Simulator` (What-If / Before-After / Canary), `Live nftrace`, `net_dm`/`pwru`, `Conntrack`, `RAM PCAPNG` (`AST`-конструктор фильтра, динамический срез `L2–L4`), `0-cap` VRF-зонды (`Ping`/`MTR`/`PMTUD`/`DNS`/`TLS`), `L1/L2` (`SFP DOM`/`LACP`/`LLDP`/`TDR`), `BIRD 2 Looking Glass`, `Guided Runbooks`, `Sanitized Support Bundle`, `Self-Check` | Строгий визуальный конструктор **`Filter AST`** (без сырых shell/BPF-строк); одиночная цель для зондов (`Anti-SSRF`); явный переключатель `Full Payload` под `Step-Up FIDO2` + обязательный `incident_reason` |
| **7. System, Revisions & Security** | Единое файловое **подписанное кольцо ревизий** (`/var/lib/firewall/revisions` на `LUKS2`: `30–50` коммитов + `LKG 1..4` + `Golden`, `Zero-SQLite`), **`Certificates, PKI & CBOM Expiry Watch`** (вкл. встроенный `TPM`-backed `Management Client CA`: выпуск/отзыв клиентских `.p12`), **`Performance & State Limits`** (`Guided sysctl` Класса C + профили `auto`/`branch`/`enterprise`/`datacenter_10g`) и read-only **`Kernel Baseline Status`** (Класс A + `SYSCTL_DRIFT`), полный верифицированный **`Encrypted DR Backup / Restore`** (`X25519MLKEM768` + `Interface Remapping`), `A/B Firmware Upgrade`, канонический `RBAC`/`FIDO2 Keys`/`Management Auth` (смена портов Web/SSH через `Dual-Bind`, раздельные `allowed_cidrs`, режимы `sshd` и по-канальные права `users[].allowed_channels`: `web`/`api`/`ssh`), асинхронная очередь **`Approvals (Four-Eyes 2-of-N)`**, автономный **`Safe Recovery Lockdown UI`** (`forwarding=0`), `3-Level Reset` (`Soft`/`Factory + OOBE Bundle`/`Crypto-Shred < 2 с`) | **Строгий запрет сырого `key=value` редактора `sysctl`** и отказа от частичного `Selective Restore` в пользу целостного DR-снимка; для Класса C — типизированные поля с жёсткими `min/max`, контролем RAM-бюджета и циклом `Staging → Diff → Commit-Confirm + Step-Up FIDO2`; запрет `0.0.0.0/0` без `mTLS` и защита от самоблокировки IP (`ERR_SELF_LOCKOUT_CIDR`); подтверждение `hostname` + `Step-Up FIDO2` на сбросе |
| **8. Logs & Live Monitor** | 3 вкладки в одном окне (строго RAM + `SSE`): **(a) `Live Firewall Decisions`** (поток `ALLOW`/`DENY`/`REJECT`/`IPS`/`DNS-EDE`/`GeoIP`/`Posture` с `Server-Side Filter AST`, `Pause/Resume`, инспектором причины и `Community ID v1`); **(b) `Service & System Logs`** (структурированные логи по сервисам `control-plane`/`auth`/`bird2`/`dns-proxy`/`unbound`/`kea`/`vpn`/`l7-guard`/`suricata`/`ha`/`system` из `Storage=volatile` per-service RAM-буферов); **(c) `Audit Trail`** (коммиты, `Four-Eyes`, `Break-Glass`, `Emergency Revoke` + визуальный статус **`Hash-Chain` с ротацией ключа / `TPM`-якоря**) | **`Zero-Shell`** (без `journalctl`), **`Zero-Disk-Write`** (`Storage=volatile`), **без пользовательских regex** (`Filter AST` против ReDoS), `Secret Redactor` + `XSS/ANSI Sanitizer`, **`RBAC` по каналам логов** (`net_ops` vs `security_auditor`), `SSE` batching `100–250 мс` (`≤ 200` эв./с + `dropped_events`), виртуализация DOM (`2–5k` строк); *«Создать правило»* создаёт только черновик в **`Staging`**, а *«Блокировать IP»* идёт через **`Emergency Revoke`** |

*Аналитический **`companion-ui`** содержит разделы: **`Historical Log Explorer`** (`VictoriaLogs`/`ClickHouse` — поиск по сервисным логам, решениям фаервола и аудиту `Hash-Chain` за дни/месяцы по `Community ID v1`), **`Cluster Resources & Telemetry`** (`VictoriaMetrics` — долгосрочные графики CPU/softirq/RAM/SMART/conntrack/интерфейсов по обоим узлам HA, `SNMP`/`Zabbix`/`Stale Nodes`), **`Alert & Notification Router`** (политики дедупликации и доставки в Email/Webhook/PagerDuty/Mattermost/Telegram с локальными секретами VM), `L7 Traffic & Top Hosts/Users` (разделение `net_ops` агрегатов vs персональных отчётов `security_auditor + MFA`), `App-ID & Encrypted Traffic Analytics (ETA)`, `UEBA-lite Anomalies` и `Open XDR Insights` (`alert_and_enrich`, экспорт YAML-черновиков в GitOps PR без сетевого входа в шлюз).*

#### 3. Многопользовательский `Staging → Diff/Simulator → Async Four-Eyes → Commit-Confirm`

Ни одно изменение в Web UI не применяется напрямую к ядру (`nftables`/`rtnetlink`). Все правки проходят детерминированный серверный конвейер, единый для Web UI и `firewall-cli`:

```mermaid
sequenceDiagram
    actor A1 as Admin 1 (Инициатор)
    actor A2 as Admin 2 (Four-Eyes, асинхр.)
    participant API as firewall-api (Multi-Draft + Auth)
    participant DIAG as policy-ir / diag-ro Simulator
    participant AGENT as firewall-agent + Watchdog

    A1->>API: 1. Правки в именованный черновик draft_id (base_rev_id + If-Match: ETag)
    API-->>A1: Обновлённый draft_id + новый ETag (не блокирует работу других админов!)
    A1->>API: 2. Запрос Review & Pre-Flight Check(draft_id)
    API->>DIAG: policy-ir validate + dry-run Netlink + Shadow/Impact + Before/After Canary
    DIAG-->>API: Semantic Diff + Canary PASS/FAIL + canonical action_hash (SHA-256)
    API-->>A1: Экран Diff + Simulator + action_hash
    alt Операция требует Four-Eyes (2-of-N, асинхронное согласование до старта таймера!)
        A1->>API: 3а. Propose(draft_id, base_rev_id, action_hash) + подпись FIDO2 (UV=1)
        API-->>A2: Замороженная заявка в Approvals Queue (TTL <= 24ч; авто-инвалидация при смене base_rev_id)
        A2->>API: 3б. Вторая независимая подпись FIDO2 (sub_2 != sub_1) по (base_rev_id, action_hash)
    end
    A1->>API: 4. Apply(approved_proposal / draft_id, commit-confirm TTL 120–300с) + live FIDO2
    API->>AGENT: Атомарное применение (rtnetlink + nftables) + pending_commit + старт Watchdog
    AGENT-->>API: pending_commit_id + server expires_at
    API-->>A1: Активный баннер Commit-Confirm (синхронный серверный таймер)
    alt Связь сохранена или переустановлена в валидной mTLS (x5t#S256) сессии
        A1->>API: 5. Confirm(pending_commit_id)
        API->>AGENT: Запись подписанного файла ревизии на LUKS2 + репликация HA + Push Backup
    else Таймаут истёк / ребут питания до Confirm / отмена
        AGENT->>AGENT: Автоматический атомарный откат (с сохранением Revocation Overlay)
        API-->>A1: Статус Rolled Back после переподключения
    end
```

Обязательные инварианты цикла изменений:
1. **Именованные серверные черновики (`Multi-Draft Staging`) и Optimistic Locking:** вместо единственного глобального черновика (где незавершённая работа одного инженера блокирует остальных) сервер хранит **независимые именованные черновики `draft_id`** (привязанные к автору/тикету, `base_rev_id` и `If-Match: <ETag>`, лимит `≤ 16` активных черновиков в RAM/`LUKS2`, `0` данных в `localStorage` браузера). Если пока готовился `draft_id`, в прод коммитнули новую ревизию (`base_rev_id` сдвинулся), сервер возвращает `409 Conflict (Base Revision Advanced)` и требует явного rebase с повторным прогоном `Canary` — «молчаливое перезатирание» исключено.
2. **Асинхронный двухэтапный `Four-Eyes` (`Propose → Approve → Live Apply`):** для операций из перечня `Four-Eyes` (`2-of-N`) таймер `commit-confirm` **не запускается в момент первой подписи**. `Admin 1` подписывает замороженную заявку `Propose(base_rev_id, action_hash)` с `TTL ≤ 24 ч`; `Admin 2` (`sub_2 != sub_1`) может проверить `Semantic Diff` и приложить вторую аппаратную подпись `FIDO2` асинхронно (любое изменение активной `base_rev_id` автоматически аннулирует ожидающую заявку со статусом `Stale Base Revision`); само применение в ядро и отсчёт `commit-confirm` (`120–300 с`) запускаются только тогда, когда оператор находится онлайн и готов подтвердить связность `Confirm(pending_commit_id)`.
3. **Семантический Diff + `Before/After Simulator` до подписи:** экран Review показывает *Semantic Diff* (`first-match`, затенённые правила, `Interface DAG`/`dnat_ref`), результаты автопрогона эталонных **`Canary`-потоков** (регрессия критического canary блокирует `Apply`) и криптографически привязываемый к `WebAuthn challenge` хэш `action_hash`.
4. **Устойчивость `Commit-Confirm` к переустановке TLS и ребуту:** таймер отката и маркер `pending_commit` контролируются `firewall-agent` / kernel watchdog; поскольку сессия `__Host-session` привязана к сертификату клиента **`x5t#S256` (RFC 8705)**, а не к одноразовому TLS-соединению, при кратковременном разрыве TCP/HTTP2 на маршрутизации администратор прозрачно выполняет `Confirm(pending_commit_id)` в новом соединении с тем же клиентским сертификатом.
5. **Независимость `Emergency Revoke`:** отзыв учётной записи, ZTNA-пира, активных сессий или срочная блокировка внешнего IP идут напрямую в `Revocation Overlay` (со `Step-Up FIDO2`), не затрагивают черновики `Staging` и **не откатываются** при срабатывании `commit-confirm`.

#### 4. Браузерная защита, air-gapped сборка без `Node.js`, XSS/CSRF и Frontend Supply-Chain

| Класс угроз | Жёсткий инженерный барьер в архитектуре Web GUI |
|---|---|
| **Расширение TCB и CVE рантайма `Node.js` на шлюзе** | **0 байт `Node.js`, `npm`, `pnpm` и сборщиков в образе фаервола.** React + TypeScript компилируется исключительно в изолированном воспроизводимом CI (`SOURCE_DATE_EPOCH`). На устройство попадают только статические файлы (`index.html`, хэшированные `.js`/`.css`, локальные `woff2`-шрифты и SVG) с предварительным сжатием `Brotli`/`Gzip`, встроенные через **`rust-embed`** в подписанный бинарь `firewall-api` либо размещённые в read-only `/usr/share/firewall-ui` под `dm-verity` |
| **Утечка метаданных, CDN-атаки и работа в закрытых сетях (Air-Gap)** | Браузер выполняет **0 внешних сетевых запросов**: никаких CDN, Google Fonts, внешних карт GeoIP, телеметрии или внешних иконок. Политика принудительно закреплена на уровне `CSP` (`default-src 'none'; connect-src 'self'`) и проверяется автотестом `UI-01` |
| **XSS (Stored / Reflected / DOM) и инъекции из сетевых полей** | 1) Жёсткий **`CSP` без единого исключения**: `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; frame-src 'none'` — **полный запрет `'unsafe-inline'`, `'unsafe-eval'` и HTML `<form>` навигации** (используются только статический CSS и `fetch`).<br/>2) **`Trusted Types` в максимальном режиме (`require-trusted-types-for 'script'; trusted-types 'none'`)**: создание любых TrustedHTML/TrustedScript политик полностью запрещено на уровне движка браузера, что аппаратно блокирует `innerHTML`/`eval`/DOM-инъекции; графики и sparklines рендерятся строго через нативный `<canvas>` или React SVG DOM без сторонних библиотек, использующих `innerHTML`/`DOMParser`/`Blob:` Workers (проверяется в `UI-01` с первого коммита каркаса UI).<br/>3) ESLint + CI запрет `dangerouslySetInnerHTML`, строгий allowlist схем `href` (запрет `javascript:`/`data:`), двойная санитизация сетевых строк (`LLDP`/`DNS`/`TLS CN`/`SNI`/`DHCP`) на границе `firewall-diag` + рендер строго как `textContent` |
| **CSRF, Clickjacking, авто-подстановка `mTLS` и совместимость с нативным `EventSource` (`SSE`)** | Браузер может автоматически переиспользовать клиентский `mTLS`-сертификат, при этом стандартный браузерный `EventSource` (`SSE`) **не позволяет задавать кастомные HTTP-заголовки** и не обязан слать `Origin` на same-origin `GET`. Поэтому в `Axum` реализована точная **двухуровневая матрица проверки (`CORS = off`)** поверх `mTLS`-привязанной cookie `__Host-session` (`HttpOnly; Secure; SameSite=Strict; Path=/`):<br/>• **Чтение (`GET / HEAD`) и потоки `SSE` (`EventSource`):** обязательны валидный `mTLS` (`x5t#S256`) + `__Host-session` + **`Sec-Fetch-Site: same-origin`** (а для `SSE` — `Accept: text/event-stream` и `Sec-Fetch-Mode: cors`), **без** требования `Origin` и `X-Firewall-CSRF` (нативный `EventSource` работает штатно и защищён от кросс-сайтового чтения!).<br/>• **Все мутирующие запросы (`POST / PUT / PATCH / DELETE`) и `WSS` Upgrade:** строго обязательны `mTLS` (`x5t#S256`) + `__Host-session` + **`Origin == exact configured origin`** + **`Sec-Fetch-Site: same-origin`** + кастомный заголовок **`X-Firewall-CSRF: 1`** (для HTTP-мутаций) + **`Step-Up FIDO2 Action Binding`** на привилегированных действиях |
| **Утечка данных через кэш браузера, `HSTS` и полная Cross-Origin изоляция вкладки** | `Strict-Transport-Security: max-age=63072000; includeSubDomains` (**`HSTS`**), `Cache-Control: no-store, max-age=0` и `Pragma: no-cache` на **всех** API-ответах; иммутабельный кэш (`public, max-age=31536000, immutable`) только для контент-хэшированной статики `/assets/*`. Полная триада изоляции окна: **`Cross-Origin-Opener-Policy: same-origin` (`COOP`)**, **`Cross-Origin-Embedder-Policy: require-corp` (`COEP`)** и **`Cross-Origin-Resource-Policy: same-origin` (`CORP`)**, плюс `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), publickey-credentials-get=(self), publickey-credentials-create=(self)` |
| **Компрометация npm supply-chain и рассинхрон контракта `API ↔ UI`** | Жёсткий **Dependency Budget** (минимальный allowlist npm-пакетов без тяжёлых UI-комбайнов); сборка через `pnpm` с **`ignore-scripts=true`** (полный запрет `postinstall`), проверкой **`SHA-512`** integrity в lockfile, правилом **release cooldown (`7–14` дней)** и внутренним offline vendored mirror; **`CycloneDX` SBOM** + `OSV-Scanner` + верификация хэша бандла до подписания UKI; **кодогенерация TS-типов и схем валидации напрямую из Rust** (`utoipa` OpenAPI → `openapi-typescript` / `ts-rs`); запрет сторонних UI-плагинов |

#### 5. Стриминг в реальном времени (`SSE-first` / WebSocket) и принудительный отзыв стримов

- **`SSE` (`text/event-stream` поверх HTTP/2) — основной и предпочтительный транспорт:** живые метрики, `HeavyKeeper Top-K`, статус `HA`/`BIRD 2`/`Multi-WAN`, таймер `commit-confirm`, `Live nftrace`, `net_dm`, `MTR`/`Ping`, прогресс `A/B` обновления и live-таблица заголовков `RAM PCAPNG` являются **однонаправленными** потоками от шлюза к браузеру. Использование `SSE` вместо WebSocket устраняет класс атак **`CSWSH`**, нативно совместимо с `mTLS` (`x5t#S256`), `Sec-Fetch-Site: same-origin`, опциональным `DBSC` и авто-реконнектом по `Last-Event-ID` в одном HTTP/2-соединении.
- **Строгие ограничения опционального `WebSocket (WSS)`:** допускается исключительно при доказанной необходимости двустороннего бинарного протокола; **Web-терминал / PTY поверх WS запрещён** (`Zero-Shell`). На HTTP Upgrade обязательны `Origin == exact configured origin` + `Sec-Fetch-Site: same-origin` и **полный запрет передачи токенов в URL query (`?token=...`)** — аутентификация выполняется строго через `mTLS` (`x5t#S256`) + `__Host-session`.
- **Принудительный обрыв стримов при отзыве прав (`SSF/CAEP` и `Signed Revocation Feed`):** каждый открытый `SSE`/`WS`-поток регистрируется в in-memory реестре `firewall-api` по `session_id`, `x5t#S256` и `sub`. При получении события на персональном потоке узла **`OpenID SSF/CAEP`**, обновлении прямого **`Signed Revocation Feed` (`Ed25519 + ML-DSA-65`)**, истечении сессии либо понижении роли RBAC сервер **принудительно закрывает все активные стримы пользователя за `≤ 10 с`** и передаёт сигнал отмены в `firewall-diag` (немедленно освобождая `nftrace`/`diag-pcap`).
- **Защита шлюза и браузера от Stream DoS (`Non-Interference`):**
  - жёсткие квоты: `max_streams_per_session = 4`, `max_total_streams = 16` (при превышении — `429 Too Many Requests`);
  - ограниченный буфер на каждый стрим в Rust (`bounded mpsc/broadcast`) с политикой **`drop-oldest`** и явным полем `dropped_events` в следующем событии — медленная или фоновая вкладка браузера не может раздуть RAM `firewall-api`;
  - серверный coalescing/throttling (`250–1000 мс` для счётчиков/метрик, `100–250 мс` батчинг и потолок `≤ 200` событий/с для `Live Firewall Decisions` и `Service Logs`), heartbeat (`15 с`) и немедленное снятие подписки при обрыве TCP (синхронизировано с kernel watchdogs `firewall-privileged` из `DIAG-04`).

#### 5а. Контракт безопасности `System Health Telemetry`, `Service Logs (Storage=volatile)`, `Live Firewall Decisions` и `Alerts`

Чтобы живые графики ресурсов, просмотр логов служб и real-time поток решений фаервола в Web UI не превратились в источник DoS, утечки секретов или износа флеш-накопителя, фиксируются четыре архитектурных контракта (единых для `gateway-ui` и `Push-Only` экспорта в `vrf-telemetry` на `Companion VM`):

1. **`System Health & Data-Plane Telemetry` (Zero-Shell + RAM-окно 15–60 мин):**
   - `firewall-telemetry` (непривилегированный Rust) раз в `1–2 с` предрасчитывает in-memory снапшот напрямую из `/proc/stat` (per-core `softirq`/`ksoftirqd`, `user`, `sys`, `iowait` для обнаружения перекоса `RSS`), `/proc/meminfo`, `/proc/pressure/*` (**PSI**), счётчиков **`cgroup v2`** ключевых демонов (`firewall-l7-guard`, `Suricata`, `firewall-dns-proxy`, `Unbound`, `BIRD 2`, `firewall-telemetry`, `firewall-api`, `firewall-diag`), заполнения RAM ring-buffers, `ctnetlink` (`conntrack` count/max, `CPS`, `insert_failed`, `early_drop`), `nf_flowtable`, `ETHTOOL_GENL` (`rx_missed`/FEC/`SFP DOM`), `hwmon`/PSU и read-only `SMART`/NVMe wear-level + живого счётчика **`Flash Write KB/s`** (визуальный контроль инварианта `Zero-Disk-Write` в steady-state).
   - В `gateway-ui` хранится скользящее RAM-кольцо `15–60` минут (`≤ 4 МБ` RAM) для мгновенных sparklines; HTTP-клиенты читают только готовый снапшот (`O(1)`), не провоцируя повторный опрос железа. Долгосрочная история за недели/месяцы по обоим узлам HA хранится в **`VictoriaMetrics`** / `ClickHouse` на `Companion VM`.
2. **`Service & System Logs` (`Storage=volatile` + изолированные per-service RAM ring-buffers):**
   - Системный `systemd-journald` переводится строго в **`Storage=volatile`** (`RuntimeMaxUse=64M`, `RateLimitIntervalSec`/`Burst`) — запись логов служб на локальный SSD/eMMC запрещена.
   - Запрещён вызов `journalctl` или shell-команд (`Zero-Shell`). Непривилегированный Rust-коллектор читает структурированные события служб по **строгому allowlist сервисов** (`control-plane`, `auth/audit`, `bird2`, `dns/ti`, `kea/l2`, `vpn/ztna`, `l7-guard`, `suricata`, `ha`, `system/kernel`) и раскладывает их в **изолированные per-service RAM ring-buffers** (по `2 000–5 000` записей на сервис, суммарно `≤ 24 МБ` RAM), чтобы всплеск шумных записей `firewall-dns-proxy` или `Kea` не вытеснял критические события `HA`, `BIRD 2` или `APPLIANCE_RUNTIME_TAMPER`.
   - Каждая запись до выдачи в UI и до `Push-Only` экспорта проходит через детерминированный **`Secret Redactor`** и **`XSS/ANSI Sanitizer`** (рендер строго как `textContent`).
   - Действует **RBAC по каналам логов:** роль `net_ops` видит `bird2`, `kea`, `dns` (системный статус без персональной истории доменов), `vpn` (статус туннелей), `ha`, `system`; каналы `auth/audit` (вкл. `Hash-Chain` + статус `TPM`-якоря), `APPLIANCE_RUNTIME_TAMPER` и персональные связки `ZTNA`/`DNS` доступны строго ролям `security_auditor` / `security_admin` / `superadmin`.
3. **`Live Firewall Decisions` (реалтайм «что блокирует и что пропускает» без убийства 10G-тракта):**
   - **Никакого пакетного логирования `established` `ALLOW`:** правила `nftables` отправляют события в `nfnetlink_log` (`log group`) исключительно для `DROP`/`REJECT` (с per-rule и глобальным rate-limit против лог-флуда) и для **`ct state new` на `ALLOW`** (только факт открытия новой сессии; объём и скорость учитываются счётчиками `counter` и `ctnetlink`).
   - В `log prefix` передаётся компактный фиксированный тег (`rule_uid | action_code | reason_code`), который `firewall-telemetry` обогащает в RAM до структурированной записи со сквозным **`Community ID v1`**. В то же единое RAM-кольцо (`10 000–50 000` записей, `≤ 32 МБ` RAM, `drop-oldest`) сливаются блокировки `firewall-l7-guard`, `Suricata`, `firewall-dns-proxy` (`NXDOMAIN + EDE 15/17`), `@dark_ips` и `@posture_quarantine`.
   - **Строго серверная фильтрация (`Server-Side Filter AST`, без regex/ReDoS):** произвольные регулярные выражения запрещены на схеме API. Сервер выдаёт совпадения батчами по `SSE` каждые `100–250 мс` (`≤ 200` событий/с на стрим + `dropped_events`); в React таблица виртуализирована (`2 000–5 000` строк) с кнопкой `Pause/Resume`.
   - **Безопасные действия из строки Live Log:** (1) *«Открыть в Packet Simulator»*; (2) *«Создать правило (Allow/Deny)»* — формирует черновик строго в серверном **`Staging`** (`draft_id`); (3) *«Экстренно заблокировать IP»* — строго через **`Emergency Revoke`** (`Revocation Overlay` + `Never-Block Allowlist` + TTL + `Step-Up FIDO2`); (4) *«Открыть историю в `companion-ui`»* — внешняя ссылка `noopener` по `Community ID v1` без токенов в URL.
4. **`Alerts & Notification Center` (`Active Alerts` на шлюзе + `Notification Router` на `Companion VM`):**
   - Шлюз генерирует и отображает в `gateway-ui` локальный список **`Active Alerts`** (`Critical`/`Warn`/`Info` с `Ack` в аудит-логе): `TELEMETRY_CHANNEL_LOST`, `APPLIANCE_RUNTIME_TAMPER`, `SYSCTL_DRIFT`, `LAG degraded`, `conntrack > 80%`, `NVMe wear > 80%`, `Flash Write anomaly`, `SFP DOM warning/alarm`, `PKI Expiry Watch` (`30/14/7/1` дн.), `L2_ROGUE_DHCP`/`L2_MAC_FLAP`, `HA split/sync loss`. Критические события параллельно дублируются на резервный SIEM/Syslog.
   - Маршрутизация операционных уведомлений (Email/SMTP, Webhook, PagerDuty, Mattermost, Telegram, дедупликация и окна тишины) выполняется **на `Companion VM` (`Notification Router`)** по `Push-Only` потоку в `vrf-telemetry` — токены мессенджеров и SMTP-учётки на неизменяемом шлюзе не хранятся.

#### 6. Канонический пример декларативной политики безопасности Web GUI (`web_gui`)

```yaml
web_gui:
  enabled: true
  listen_vrf: vrf-mgmt
  bundle_source: "rust_embed_or_dm_verity"     # 0 байт Node.js/npm на устройстве
  air_gapped_zero_external_requests: true
  cors_enabled: false                          # cross-origin запросы к Admin API запрещены
  allow_companion_reverse_proxy: false         # строгий запрет проксирования/iframe к Companion VM
  companion_ui_link:
    enabled: true
    external_origin: "https://fw-analytics.corp.internal" # отдельный origin и OIDC audience
    pass_tokens_in_url: false
  security_headers:
    hsts: "max-age=63072000; includeSubDomains"
    csp: "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; frame-src 'none'; require-trusted-types-for 'script'; trusted-types 'none'"
    coop: "same-origin"
    coep: "require-corp"                       # полная Cross-Origin изоляция окна вместе с COOP и CORP
    corp: "same-origin"
    x_frame_options: "DENY"
    x_content_type_options: "nosniff"
    referrer_policy: "no-referrer"
    api_cache_control: "no-store, max-age=0"
    permissions_policy: "camera=(), microphone=(), geolocation=(), payment=(), usb=(), publickey-credentials-get=(self), publickey-credentials-create=(self)"
  csrf_and_session_guard:
    # Параметры cookies (__Host-session, __Host-oidc_state) и optional_dbsc_p2: false задаются единообразно в management_auth.web_session
    read_and_sse_guard:                        # GET / HEAD / EventSource (SSE) — без кастомных заголовков!
      require_mtls_x5t_s256: true
      require_sec_fetch_site_same_origin: true
    mutation_and_ws_guard:                     # POST / PUT / PATCH / DELETE (+ WSS Upgrade)
      require_mtls_x5t_s256: true
      require_exact_origin: true
      require_sec_fetch_site_same_origin: true
      require_custom_header: "X-Firewall-CSRF"
  staging_workflow:
    storage: server_side_multi_draft           # именованные per-admin draft_id (<= 16), 0 данных в localStorage
    max_active_drafts: 16
    optimistic_locking_etag: true
    async_four_eyes_proposal_ttl_hours: 24     # Propose -> Approve -> Live Apply (инвалидация при смене base_rev_id)
    require_simulator_and_canary_pass: true
    commit_confirm_default_ttl_sec: 180
    standby_ha_mode: read_only_except_force_promote
    allow_direct_rule_apply_from_live_log: false
  streaming:
    preferred_transport: sse_http2             # SSE-first вместо WS
    allow_web_pty_shell: false                 # строгий Zero-Shell
    forbid_tokens_in_query_string: true
    max_streams_per_session: 4
    max_total_streams: 16
    http2_hardening:                           # защита от Rapid Reset (CVE-2023-44487) и SETTINGS/CONTINUATION flood
      max_concurrent_streams_per_conn: 32
      max_reset_streams_per_sec: 10
      max_header_list_size_bytes: 16384
      max_continuation_frames: 4
      disconnect_on_protocol_abuse: true
    backpressure_policy: drop_oldest_with_counter
    terminate_on_session_revocation_sec: 10    # связка с per-node OpenID SSF/CAEP и Signed Revocation Feed
  live_observability:
    system_telemetry:
      snapshot_interval_sec: 2                 # Zero-Shell предрасчёт (/proc, sysfs/hwmon, cgroup v2, PSI, SMART)
      local_ram_history_minutes: 60            # sparklines в RAM без записи на диск (<= 4 МБ)
      flash_write_guard_alert_kbps: 256        # алерт нарушения steady-state Zero-Disk-Write
      wan_bgp_timeline_ram_hours: 24           # локальный RAM-таймлайн health-проб WAN/BIRD 2
    service_logs:
      journald_storage: volatile               # строгий запрет записи journald на диск
      journald_runtime_max_mb: 64
      forbid_journalctl_subprocess: true       # Zero-Shell
      per_service_ring_entries: 3000           # изолированные кольца на каждый сервис (<= 24 МБ суммарно)
      allowed_services: [control_plane, auth_audit, bird2, dns_proxy_unbound_ti, kea_l2, vpn_ztna, l7_guard, suricata, ha, system_kernel]
      secret_redactor_enabled: true
      xss_ansi_sanitizer_enabled: true
      rbac_restricted_channels: [auth_audit, runtime_tamper] # строго security_auditor / security_admin / superadmin
    live_firewall_log:
      log_allow_mode: ct_state_new_only        # запрет логирования каждого established-пакета
      drop_reject_rate_limit_per_sec: 2000
      ram_ring_buffer_entries: 25000           # единое кольцо nft + IPS + DNS EDE + Dark-IP + Posture (<= 32 МБ)
      filter_mode: server_side_ast_only        # строгий Filter AST, запрет пользовательских regex (ReDoS)
      sse_batch_interval_ms: 200
      max_events_per_sec_per_stream: 200
      ui_virtual_dom_max_rows: 5000
    alerts:
      pki_expiry_warn_days: [30, 14, 7, 1]
      external_notification_router: companion_vm_only # 0 токенов SMTP/Telegram/Webhook на шлюзе
  ui_ergonomics:
    command_palette_ctrl_k: true
    low_bandwidth_emergency_mode: true         # отключение SSE-стримов для OOB/4G
    safe_recovery_lockdown_ui: true            # автономный UI восстановления при forwarding=0
    ha_graceful_drain_require_fido2: true
```

#### 7. Явно исключённые антипаттерны Web GUI

- **Отказ от `Node.js`, SSR-серверов (`Next.js`/`Express`) и сборки фронтенда на самом устройстве:** разрушает `Minimal TCB`, `dm-verity` и `Allowlist Execution`.
- **Отказ от Reverse Proxy и `<iframe>`-встраивания `Companion VM` внутрь локального UI шлюза:** нарушает `Zero-Inbound`, контракт `204 No Content (0 B body)` и создаёт канал компрометации origin/сессий управления.
- **Отказ от общих cookies/токенов между шлюзом и `Companion VM`, а также от хранения `Staging`/токенов в `localStorage`:** повышает радиус поражения при XSS или взломе сервисной VM.
- **Отказ от `CSP` с `'unsafe-inline'`/`'unsafe-eval'`, любых исключений в `Trusted Types` (`trusted-types 'none'`), внешних CDN/шрифтов/карт/телеметрии и сторонних UI-плагинов.**
- **Отказ от Web-терминала (`xterm.js` / PTY поверх WS), передачи токенов в URL query и требования `X-Firewall-CSRF` на `GET/SSE` (ломающего нативный `EventSource`).**
- **Отказ от вызова `journalctl`/shell, записи `journald`/пакетных логов на локальный диск (`Storage=persistent`) и клиентской фильтрации сырого потока / пользовательских regex (`ReDoS`) в `Live Firewall Log`.**
- **Отказ от логирования каждого `established` `ALLOW`-пакета, прямого применения правил из кнопки Live Log минуя `Staging → Diff → Commit-Confirm` и хранения токенов Telegram/Slack/SMTP/Webhook на самом шлюзе.**

## 19. Матрицы испытаний и подтверждение характеристик

### Обязательные сценарии сверх NET/STATE/NAT

| ID | Испытание | Критерий приёмки |
|---|---|---|
| PATH-01 | WAN/LAN → само устройство и локальный стек `lo` (`127.0.0.1:5353` `firewall-dns-proxy → Unbound`, `::1`, VRF self-traffic) | Доступны только разрешённые локальные сервисы; `lo` проходит без потерь (`notrack`) при активной защите от `LAND`-атак, а внешние пакеты с `saddr`/`daddr` `127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/104` отбрасываются в `raw_prerouting`; `untracked` `ICMPv6 NDP` (`hoplimit=255`, `code=0`) проходит до `ct state invalid` |
| PATH-02 | Исходящий трафик устройства (включая `lo`, ролевой `NDP`/`MLD` и запрет отправки Rogue RA на WAN) | Соблюдается `OUTPUT`-политика (`DNS/NTP/update/DHCP/BGP/OSPF`), `nd-router-advert (134)` блокируется в сторону WAN и разрешён только в объявленные LAN/VLAN |
| PATH-03 | VPN inner traffic, IPv4/IPv6 | Проходит нужные зоны/ACL/IPS; нет доверия по факту шифрования |
| PATH-04 | Flowtable/redirect/bridge включены ошибочно | Конфигурация отклонена либо отдельный профиль доказал эквивалентность |
| PATH-05 | VLAN stripping, QinQ, offload on/off и запрет `IN6_ADDR_GEN_MODE_NONE` на untagged-транках | Один логический пакет получает одну доверенную зону; на нетегированном родителе VLAN/S-VLAN отсутствует link-local `fe80::/64` |
| IFACE-01 | Создание/изменение/удаление стека `NIC -> bond (802.3ad LACP / active-backup) -> VLAN (802.1Q) -> QinQ (802.1ad)` через `rtnetlink` без shell | Валидатор блокирует циклы, удаление используемого родителя и L3-адресацию на slave-портах; трафик попадает строго в зону целевого суб-интерфейса |
| IFACE-02 | Пересоздание виртуальных интерфейсов (`VLAN`/`PPPoE`/`WireGuard`/`XFRM`/`bond`), смена `ifindex`, пустой `@iface_addr_<wan>` на `PPPoE` и откат `commit-confirm` | Новые интерфейсы не пропускают трафик до привязки правил; при пустом `@iface_addr_<wan>` исходящие `ct state new` на динамическом WAN блокируются без утечки не-транслированных пакетов; откат синхронно восстанавливает `rtnetlink` и `nftables` |
| IFACE-03 | Граничные проверки MTU и инкапсуляции (Jumbo frames, `802.1Q` vs `QinQ +4` байт, `PPPoE` поверх `VLAN`/`LAG` RFC 4638 `1500/1508`, динамический `rt mtu` TCP MSS clamp и PMTUD IPv4/IPv6) | Нарушение каскадного бюджета MTU отклоняется на валидации; на рабочих стеках нет молчаливой потери пакетов и поломки PMTUD |
| IFACE-04 | Частичный и полный отказ портов в `LAG` (`active_slaves >= min_links` vs `< min_links`) в кластере HA | При обрыве 1 из 2 портов трафик продолжает идти с алертом `degraded` без ложного failover; при падении ниже `min_links` переключается вся `Sync Group` с атомарным назначением `floating_vips` (`IFA_F_NODAD` + GARP/NA) поверх `bond`/`VLAN` |
| IFACE-05 | `[Профиль P2 Bridge/SVI]` Объединение портов в `VLAN-aware Bridge + SVI` (`table bridge firewall` без `br_netfilter`, изолированный `mstpd` для `RSTP`/`root_guard`/`loop_guard`) и прозрачный L2-мост в HA | Работает защита от L2-петель (`mstpd` + ядерный `bpdu_guard`), отброс `ip6 nexthdr ipv6-frag drop` против фрагментированного обхода `RA/DHCPv6 Guard` (RFC 6980/7113), изоляция портов (`port_isolation`), лимиты FDB (`fdb_max_learned`/`mac_limit`), `multicast_snooping` и First-Hop Security (`L2-01..05`); `br_netfilter` выключен; на `Standby`-узле HA slave-порты моста заблокированы без L2-петли |
| IFACE-06 | `[Профиль P1 Port Mirroring]` Локальный `SPAN` (`mirror_port`), удалённый L2 `RSPAN` (`mirror_vlan` поверх `bond0`) и L3 `ERSPAN` через `vrf-telemetry` (`TC clsact` + `act_mirred`) | Порты `mirror_port`/`mirror_vlan` работают строго TX-only (`ingress drop all`); `RSPAN` и `ERSPAN` не создают петли самозеркалирования (туннель `wg-soc` вынесен в незеркалируемый `vrf-telemetry` + `TC skip` внешнего UDP/GRE); соблюдаются `MTU` (`+4`/`+38`), ядерный полисер `rate_limit`, `auto-expire TTL` и видимость первых `12 КБ` до `nf_flowtable`; в HA `RSPAN`/`ERSPAN` активны только на `Active`-узле |
| IFACE-07 | Типизированное владение адресами (`node_addresses` vs нативные `rtnetlink` `floating_vips` с `input_policy: drop`), `routed_nat_pools` + `1:1 NAT` (`binat`), `Selective Proxy ARP/NDP` (`P1`) и `Loopback VIP + BGP` (`P1`) | В HA попытка привязать NAT/VPN к `node_addresses` отклоняется валидатором; `floating_vip` с `input_policy: drop` не принимает локальный L4-трафик в `INPUT`, но **сохраняет приём unicast `ICMPv6 NS/NA` (`hoplimit=255`) выше `@vip_input_drop_v6`**, не обрывая `IPv6 DNAT` при проверке соседа **NUD**; адреса `routed_nat_pools` отсутствуют в `local`/`INPUT`, неиспользуемые IP закрыты `blackhole`, `1:1 NAT` не открывает `FORWARD` без явного ACL; `Selective Proxy ARP` (`NTF_PROXY`) работает при `proxy_arp = 0`; при HA failover `floating_vips`, `NTF_PROXY` и анонсы `BIRD 2` переключаются атомарно |
| L2-01 | ARP Spoofing / Poisoning (`arp saddr ether != ether saddr`), Unsolicited GARP, ARP Storm и статические IP↔MAC / `DAI` (`P2 Bridge`) | `sysctl` (`arp_accept=0`, **`arp_filter=0`** для совместимости с VRF/Multi-WAN, `arp_ignore=1`, `arp_announce=2`, `drop_gratuitous_arp=1` на untrusted VLAN) и `table arp firewall` блокируют подмену кэша шлюза и ограничивают ARP-шторм; статические `permanent`-привязки не перезаписываются; в `P2 Bridge` `DAI` и `IP Source Guard` отбрасывают поддельные ARP-ответы не из таблицы аренд `Kea` |
| L2-02 | `[Профиль P2 Bridge/SVI & Storm Control]` MAC Flooding (генерация 10 000+ случайных src MAC для переполнения FDB), MAC Spoofing/Flapping и L2 Broadcast/Multicast Storm | `fdb_max_learned`, per-port `mac_limit` и `unknown_unicast_flood: false` предотвращают переполнение FDB и переход моста в режим хаба; перенос MAC между портами вызывает алерт `L2_MAC_FLAP`; `TC clsact pref 150..199` ограничивает broadcast/multicast шторм до `Port Mirroring` и Netfilter |
| L2-03 | IGMP/MLD и Multicast Security: разделение транзитного и локального мультикаста в `P0`/`P1` (`DHCPv6 ff02::1:2`, `MLD Snooping` > 260 с, `OSPF`); в `P2 Bridge` — `multicast_snooping`, Rogue IGMP/MLD Querier, MDB overflow, IGMPv2 Leave DoS | В `P0`/`P1` весь транзитный `IGMP`/`MLD` и `224.0.0.0/4`/`ff00::/8` отбрасываются в `filter_forward`, но в `INPUT`/`OUTPUT` работают `ND/DAD` (`hoplimit=255`), link-local `MLD` (`hoplimit=1`, `saddr ::`/`fe80::/10` по RFC 3590), `Kea DHCPv6` (`ff02::1:2`, а `ff05::1:3` только при Relay) и объявленный `OSPF` (`BIRD 2`); в `P2 Bridge` порт с `mcast_router=never` не перехватывает роль Querier, `fast_leave=false` закрывает IGMPv2 Leave DoS, `mcast_max_groups` предотвращает MDB overflow |
| L2-04 | DHCP Starvation (`chaddr != ether saddr` / шторм `DISCOVER`), `DHCPv4/v6` и `IPv6 DAD/NDP` при активном `Fullbogons` (`bogons_filter: strict` через subchain `check_wan_bogons`), спуфинг `sport 67 dport 68` с WAN, Rogue DHCP/DHCPv6 Server, IPv6 **RA Guard** (`mitm6`), NDP Spoofing (`hoplimit < 255`) и **RFC 6583** IPv6 Neighbor Cache Exhaustion | Заблокированный в `@edl_deny_v4/v6` адрес отбрасывается в `raw_prerouting` **до** правил WAN bootstrap; транзитный пакет со спуфингом `saddr ∈ RFC1918, sport 67, dport 68` не получает досрочный `accept` и отбрасывается в `check_wan_bogons`/`filter_forward`, тогда как легитимный `DHCPv4 DISCOVER`, relay из `10.0.0.0/8`/`100.64.0.0/10` (`fib daddr type { local, broadcast }`), `IPv6 DAD` (`saddr ::`) и `DHCPv6-PD`/`OSPFv3` (`fe80::/10`) проходят при включённом `Fullbogons`, а spoofed `0.0.0.0/8`/`::` TCP/UDP с WAN и транзит `fe80::/10` блокируются; `Kea` (`limits` + `chaddr == ether saddr`) отражает Starvation, а на скане `/64` с WAN `unres_qlen`/`gc_thresh` сохраняют доступность |
| L2-05 | STP Root Hijack (инъекция superior BPDU), STP TCN Flood, флуд `LACPDU`/`LLDP`/`EAPOL`, инъекция `CDP`/`DTP`/`VTP` и межвлановая ретрансляция `LLMNR`/`mDNS`/`NBT-NS` | В `P2 Bridge` `mstpd` (`root_guard`/`loop_guard`) + ядерный `bpdu_guard` предотвращают перехват корня и сброс FDB; в `P0`/`P1` `CDP`/`DTP`/`VTP` и неавторизованный `LLDP` отбрасываются, флуд `LACPDU`/`EAPOL` не разваливает `bond0` и не вызывает ложный HA failover, а `LLMNR`/`mDNS`/`NBT-NS` не выходят за пределы VLAN |
| RULE-01 | Пересечение CIDR, портов и приоритетов | Backend совпадает с независимой таблицей ожидаемых решений |
| RULE-02 | Совпадение allow и последующего deny | Сохранена first-match семантика |
| RULE-03 | Новый/отозванный TCP, ACK после удаления conntrack | Нельзя восстановить доступ без новой допустимой авторизации |
| RULE-04 | Обрыв в каждой фазе публикации | Нет новых неразрешённых доставок после установленного cutover |
| RULE-05 | Rollback после экстренного отзыва | Запрет (`Revocation Overlay`) остаётся и на Active, и на Passive |
| RULE-06 | Отрицание `!alias` при пустом источнике, затенённые правила и синхронный DNS-snooping для CDN | Пустой динамический источник блокирует публикацию (fail-closed); затенение выявляется до применения; клиент соединяется с CDN IP с первого пакета |
| RULE-07 | Публикация `WAN → VLAN/QinQ`: `dnat_ref` с двойным кортежем (`ct status dnat` + pre/post NAT), кросс-валидация `DNAT ↔ Routing ↔ Zone`, динамический WAN `interface_ip`, `Hairpin NAT` (с исключением `@local_and_floating_vips` из `Multi-WAN PBR`) и запрет `synproxy` на `FORWARD` с `DNAT`/`IPS`/`QoS` | Прямой spoofed-пакет с WAN на внутренний RFC1918-адрес не обходит `dnat_ref`-правило; `Hairpin NAT` не перехватывается правилом `Multi-WAN PBR` и делает `SNAT` только при `iif == oif`; несогласованный `translate_to`/`egress_zone` и `synproxy` на `nat_mode: dnat` либо при `ips_profile != none` / `qos` отклоняются валидатором |
| RULE-08 | Типизированная объектная модель (`objects`, однородные `groups`, `tags`): границы OSI, `Object DAG`, dual-stack изоляция, стабильные ID сетов, `in_use`/`Impact Preview`, отзыв установленных сессий через `ct label` и `schedules` (`on_expire: revoke_immediate`) | Смешение `addresses` и `domains` внутри `groups[kind=address]` отклоняется (`fqdn_snoop` входит как подвид `addresses`); ссылка на `urls` в L3/L4 `FORWARD`, порт без протокола, цикл/глубина `> 4` в `groups`, IPv4-объект в `family: ipv6` и удаление объекта с `in_use > 0` блокируются валидатором; удаление/сужение ACL-правила или закрытие окна `schedule` с `revoke_immediate` разрывает активные сессии (в т.ч. в `nf_flowtable`) по `ct label` + `IPCTNL_MSG_CT_DELETE` за `≤ 1 с` |
| HA-01 | Питание Active отключено и двойной отказ `Active + witness` | Один владелец (`RTO < 1 с`); при потере `Active + witness` оператор выполняет `ha force-promote` со `Step-Up FIDO2` без вечной блокировки площадки |
| HA-02 | Только sync-link потерян, затем partition | Нет двух активных узлов; состояние `sync_degraded` видимо |
| HA-03 | Standby со старой политикой, `security_epoch` или `Revocation Overlay` | Не получает роль без синхронизации `Revocation Overlay`, `@posture_*` и `@dns_snoop_*` |
| HA-04 | State sync (`<= 1360 Б` поверх WireGuard, внешний userspace-кэш `DisableExternalCache Off`): replay, spoof, flood, повреждение, фильтрация `firewall-privileged` (сброс `IPS_BYPASS` на Deep DPI, отсев `@revoked_*` и `IP_CT_TCP_FLAG_BE_LIBERAL` только на импортированных сессиях) | Импорт неподтверждённых состояний невозможен; до промоушена в ядре `Standby` нет реплицированных записей; при промоушене перенесённые `ESTABLISHED` TCP-потоки получают `BE_LIBERAL` точечно при глобальном `nf_conntrack_tcp_be_liberal = 0`, а потоки Deep DPI теряют `IPS_BYPASS` (`0x1000`) и перепроверяются `Suricata` |
| HA-05 | Failover NAT/VPN/IPS/DHCP и независимый бэкап `node_local` обоих узлов | Для каждого сервиса соблюдён контракт сохранения/перезапуска; каждый узел HA независимо выгружает свой зашифрованный `node_local` архив |
| HA-06 | Rolling upgrade (`Graceful Drain`) и rejoin старого узла (`fenced_standby`) | Нет отката `security_epoch` и появления старых разрешений |
| HA-07 | Инъекция поддельных `GARP`/`ICMPv6 NA` из LAN/Guest и обрыв одного линка в Sync Group (без протокола VRRP на транзите!) | На транзитных VLAN отсутствует слушатель VRRP; поддельные `GARP`/`NA` отсекаются `arp_accept=0`/`drop_gratuitous_arp=1`; при отказе одного линка переезжает вся Sync Group целиком (`All-or-Nothing`) |
| IPS-01 | Встроенный `firewall-l7-guard` (`100% Rust`, `P0/P1`) и модульная `Suricata 8+` (`P1/P2`): блокировка вредоносного `SNI`/`QUIC v1/v2 SNI`/`JA4+`/`SSLBL (TLS 1.2)`, `Protocol-Port & ALPN Enforcement` (`ALPN=smb` на `443`), контроль запрета `GRO/LRO` + симметричного Toeplitz `RSS` на NIC | Блокировка на полном тракте (`filter_forward` `prio 0` → `ips_forward` `prio 5` → `ips_mark_commit` `prio 10`), включая `established` обоих направлений и IPv6; `firewall-l7-guard` укладывается в `<= 64 МБ` RAM без запуска `Suricata` |
| IPS-02 | Crash, queue full, memcap, зависание (`firewall-l7-guard` и `Suricata`) | Поведение соответствует `fail-mode` (без опции `NFQUEUE bypass` в строгом профиле и без скрытого пропуска) |
| IPS-03 | Поток разбит/переставлен/retransmit, перекрывающиеся TCP-сегменты (`TCP overlap mismatch`), пакеты с низким `TTL < min_transit_ttl` и внеочередные `QUIC v1/v2 CRYPTO`-фреймы на рукопожатии | Сборка handshake (`<= 12 КБ` / `12288 Б` под гибридный PQC `X25519MLKEM768`) восстанавливает `ClientHello`/`QUIC Initial`; коллизия байт в `TCP overlap` и низкий `TTL` отбрасываются (`NF_DROP`), исключая insertion/TTL-evasion |
| IPS-04 | `[Профиль P1/P2 Suricata 8+ Deep DPI & Rust NSM Mode]` Экспорт транзакций `EVE JSON` (`krb5`, `smb`, `ldap`, `dcerpc`, `rdp`, `ssh`/`hassh`, метаданные `fileinfo` при `fileinfo_sha256: false` inline) по потоковому сокету **`unix_stream`** в RAM (`Zero-Disk-Write`), ядерный запрет bypass/`fastpath` (`IPS_NO_FASTPATH = 0x2000`) на AD/East-West и сквозной **`Community ID v1`** | `0` байт записи `eve.json` на диск; записи `> 64 КБ` передаются по `unix_stream` без обрезки, а переполнение кольца уходит в `drop-oldest` без блокировки `NFQUEUE` и без стагнации SMB-воркеров; `Community ID v1` совпадает `1-в-1` между `firewall-l7-guard`, `Suricata EVE`, `firewall-telemetry` и `Port Mirroring` |
| IPS-05 | Проверка защиты от 4 векторов обхода конвейера (`synproxy`, сентинел `0x80000000` в `ips_mark_commit`, слепой `Stream Bypass`, `nf_flowtable` карантин) | **1)** `synproxy` с `ips_profile != none` отклонён на валидации; **2)** `ips_mark_commit` (`prio 10`) обновляет `ct mark` только при наличии сентинела `0x80000000` в `meta mark` — пакеты после `IPS_BYPASS` не затирают `ct mark` нулями и не портят `PBR` (`0x03FF`) / `QoS` (`0x00FF0000`); **3)** набивка потока шумом без двустороннего handshake и `LDAPS`/`ALPN=smb` не получают `IPS_BYPASS`; **4)** добавление IP в карантин/бан синхронно вызывает `IPCTNL_MSG_CT_DELETE` (`NF_FLOW_TEARDOWN`) |
| VPN-01 | Отзыв пользователя/ключа, `Rosenpass` PQC rekey, исходящий `SNAT` WireGuard на `floating_vip` (HA + Multi-WAN `IFLA_WG_FWMARK`) и IPsec `XFRM interfaces` (`if_id`) | Реальный сетевой доступ прекращается за `≤ 10 с`; внешние UDP-пакеты WireGuard в HA уходят строго с `floating_vip` (а не `node_address`) и через верный WAN по `IFLA_WG_FWMARK`; трафик `XFRM` проходит строгие зонные правила без обхода через глобальные `xfrm policy` |
| WAN-01 | Link up, но провайдер не передаёт трафик | Health check (`SO_BINDTODEVICE` + `SO_MARK`) выявляет отказ без ложного прохождения через соседний WAN; PBR/DNS/обратный путь корректны |
| WAN-02 | Возврат основного WAN при NAT-сессиях (`flush_states_on_recover`) | При возврате `WAN1` синхронно сбрасываются залипшие UDP/WG/SIP сессии резервного `wan2_mark_id` из `conntrack` и `nf_flowtable`; `DHCP`/`PPPoE` не перетирают `main` |
| WAN-03 | Смена делегированного префикса IPv6 (`DHCPv6-PD`) и stateful IPv6 NAT на неравных префиксах (`/56` ↔ `/64`) | При равных префиксах работает stateless `NPTv6`, а при неравных или динамическом `/128` — stateful `snat/dnat ip6 prefix to`; старые состояния очищаются синхронно |
| WAN-04 | Ручной PBR для выделенного канала (`voice-lan → wan-voice` с `on_all_down: blackhole`), `Load Sharing` и локальный исходящий PBR самого шлюза (`mangle_output`) | При падении `wan-voice` трафик уходит в `blackhole` без утечки в интернет-WAN; доступ к локальным VLAN/VIP сохраняется через `@local_and_floating_vips` и `suppress_prefixlength 0`; ответы и исходящие сессии самого шлюза уходят строго через назначенный WAN (`mangle_output`) |
| WAN-05 | Совместная работа битовых масок `ct mark` (`Multi-WAN PBR` + сентинел `0x80000000` в `ips_mark_commit` + `QoS/TC` с `zone <vrf_id>`) и HA failover (`conntrackd`) | Биты `wan_mark_id` (`0x00FF`), направления (`0x0300`), `IPS` (`0xFC00`) и `qos_class_id` (`0x00FF0000`) не затирают друг друга ни в `default`, ни в `P2 VRF` (`ct zone`), и сохраняются после HA failover |
| ROUTE-01 | `[Профиль P1 Dynamic Routing — BIRD 2]` `BGP`/`OSPF` + `BFD` failover при «тихом» обрыве за L2-коммутатором и 100% перегрузке канала с активным `QoS` | Изолированный демон **`BIRD 2`** (`configure check` → `configure` через `/run/bird/bird.ctl`, `0` строк Python) с `BFD` (`100/100/3`) переключает маршруты быстрее `300 мс`; приоритет `CS6` защищает сессии от флаппинга; `ECMP` (`fib_multipath_hash_policy=1`) не переупорядочивает потоки |
| ROUTE-02 | `BIRD 2 BGP/OSPF Hardening Baseline`: RFC 8212 (`import none; export none;` по умолчанию), нативный VRF-aware `RPKI-RTR`, `RFC 9234 OTC`, `import limit action disable`, `GTSM ttl security`, нативный **`TCP-AO` (RFC 5925)** на ядре UKI с `CONFIG_TCP_AO=y` и `OSPF stub` (passive default) | eBGP-пир без явных фильтров закрыт; в UKI подтверждено `CONFIG_TCP_AO=y`; `RPKI ROA_INVALID` и route leak (`OTC`) отбрасываются; превышение `import limit` гасит сессию до OOM; пакеты с `TTL < 255` или неверным `TCP-AO` отбрасываются ядром; rogue `OSPF Hello` из LAN игнорируется |
| ROUTE-03 | `BGP RTBH` (RFC 5635) + `BGP FlowSpec` (RFC 8955/8956, originator `P1` / receiver `P2`), защита `Never-Block Allowlist` и симметрия `HA Active/Passive ↔ BIRD 2` | Попытка анонсировать через `RTBH`/`FlowSpec` адрес из `Never-Block Allowlist`, `vrf-mgmt`, `vrf-telemetry`, `ha-sync` или IP пира блокируется `Policy Guard`; на `Standby` активен профиль `Graceful Shutdown (65535:0)` + `AS-PATH prepend` / `OSPF stub router` без асимметрии `conntrack` |
| ROUTE-04 | Двойная VRF-изоляция служебных контуров: `vrf-mgmt` (`pref 100`, `table 250`) и **`vrf-telemetry` (`pref 105`, `table 251`, `Companion VM`)** с `unreachable default` и `*_l3mdev_accept=0` | Инъекция `0.0.0.0/0` в `main` (`BIRD 2`) и отказ всех WAN не затрагивают `vrf-mgmt` и `vrf-telemetry`; скомпрометированная `Companion VM` в `vrf-telemetry` (`PVLAN`) имеет `0` открытых портов на шлюзе и `0` маршрутов в `vrf-mgmt`/LAN |
| ROUTE-05 | `[Профиль P2 Multi-Tenant VRF-Lite]` Пересекающиеся подсети (`10.0.0.0/24` в `vrf-a` и `vrf-b`) с `iif/oif map @vrf_iface_to_zone` (покрывающим slave-порты!), правилом `pref 160 lookup local` до PBR `pref 200..500`, `unreachable default` и контролируемым inter-VRF route leaking | Параллельные сессии с одинаковыми IP в `vrf-a` и `vrf-b` изолированы в своих `ct zone` на всех slave-интерфейсах; трафик к локальным IP шлюза внутри VRF попадает в `local` (`pref 160`) без перехвата правилами PBR; `act_ctinfo zone <vrf_id>` восстанавливает `QoS`-метку из правильной зоны |
| QOS-01 | `[Профиль P1 Fair-AQM]` `sch_cake` (`COBALT`, `nat` + `dual-srchost`/`dual-dsthost`, `diffserv4` по `fwmark 0x00FF0000`, `wash_inbound_dscp` и `IFB` на WAN download) | При `95%` насыщении канала прирост RTT VoIP `CS6/EF` удерживается в пределах целевого SLO (`< +5..8 мс`), один клиент не вытесняет остальных за SNAT, поддельные внешние `DSCP EF` сбрасываются |
| QOS-02 | Совместная работа `tc act_ctinfo zone <vrf_id> cpmark 0x00FF0000`, L2 Storm Control (`pref 150`) и `Port Mirroring` (`pref 200`) в едином `TC clsact`, программного `nf_flowtable` и HA failover | Восстановление `qos_class_id` не задевает биты PBR (`0x03FF`); `Port Mirroring` снимает копию до QoS-дропов и не зацикливается на `ifb*`; `hw_offload` на шейпируемом порту отклонён валидатором |
| QOS-03 | `[Профиль P1 SLA-Hierarchical]` Упрощённый `HTB` (4–8 классов) + `fq_codel` на листьях | Критичный VLAN гарантированно получает свой `CIR`, `Guest` ограничен по `PIR`, неконсистентный SLA (`sum(CIR) > link_rate` или `> 8` классов) отклоняется на валидации |
| QOS-04 | `[Профиль P2 High-Speed eBPF EDT]` Lockless egress-only `tc-bpf` (`BPF_SKB_TSTAMP_DELIVERY_MONO`) + `mq` + `sch_fq` на многоядерном 10G+ тракте | Линейное масштабирование по TX-очередям NIC без глобального qdisc lock; на WAN ingress применяется неблокирующий `BPF token-bucket` полисер |
| SYS-01 | Disk full, OOM, read-only FS, reboot | Обязательная фильтрация сохраняется либо затронутый путь закрыт (`fail-closed`) |
| SYS-02 | Проверка происхождения образа до подписания (`SLSA v1.x` + гибрид `Ed25519 + ML-DSA-65`), повреждённое/неподписанное/старое обновление и верификация `CycloneDX 1.6` SBOM/`CBOM` + `OpenVEX` | Отказ установки повреждённого/неподписанного/откаченного образа; boot/recovery остаётся работоспособным; артефакты релиза проходят проверку `SLSA` и `SARIF`-гейта |
| SYS-03 | API token (`x5t#S256`), IDOR, CSRF, импорт, write-only поля секретов в UI, command injection | Права не расширяются; отрицательные тесты воспроизводимы |
| SYS-04 | Сбой запуска новой версии в слоте B (после коммита новой схемы `v2`) и проверка `Boot Fail-Closed Lockdown` при холодном ребуте во время `commit-confirm` | До загрузки политики `forwarding=0` и действует bootstrap `drop all`; обнаружение незавершённого `pending_commit` при старте немедленно откатывает ревизию к предыдущей подтверждённой; откат загрузчика `slot-b (v2) → slot-a (v1)` штатно загружает последнюю совместимую ревизию из `/var/lib/firewall/revisions/slot-a` с сохранением межслотового `Revocation Overlay v1` |
| SYS-05 | `Appliance Runtime Allowlist Enforcement`, `seccomp`-изоляция Netlink/`SCM_RIGHTS`, `LUKS2` на `/var` и физическая защита `DMA`/`USB`: попытка запуска стороннего бинаря, `memfd_create + execveat`, `ptrace`, загрузки модуля (`modules_disabled=1`), вызова `socket(AF_NETLINK, *, NETLINK_NETFILTER)` из песочниц `bird2`/`strongswan`/`firewall-l7-guard`/`suricata`, подключение rogue USB и проверка `IOMMU=force` | Все попытки блокируются ядром (`noexec`/`dm-verity`/`AppArmor`/`Landlock`/`seccomp` возвращает `EPERM`/`SIGSYS` на `NETLINK_NETFILTER`, воркеры IPS работают с `0` capabilities поверх переданных по `SCM_RIGHTS` сокетов) с алертом `APPLIANCE_RUNTIME_TAMPER`; `/var` зашифрован `LUKS2` (`TPM 2.0 PolicyAuthorize` + шифрованная шина); активны `IOMMU=force` и `USBGuard` |
| SYS-06 | `Kernel sysctl Hardening & 3-Class Governance` Linux 6.12 LTS: попытка переопределить Класс A (`nf_conntrack_tcp_loose=1`, `tcp_l3mdev_accept=1`, `core_pattern != \|/bin/false`, `user.max_user_namespaces != 0`, `kexec_load_disabled=0`), превысить RAM-бюджет `conntrack` (`> 25%`), проверить `nf_conntrack_frag6_*`, `icmp_msgs_per_sec=1000`, `arp_filter=0` и правильный порядок `accept_ra=2` + `autoconf=1` + `router_solicitations=3` на WAN SLAAC | Произвольные и удалённые из Linux 6.12 ключи (`nf_conntrack_helper`, `ipv6.route.max_size`, `ipfrag_low_thresh`) отсутствуют; переопределение Класса A и OOM-лимиты отклоняются; дрейф `/proc/sys` вызывает алерт `SYSCTL_DRIFT` и устраняется `Reconciler`-ом; SLAAC на WAN получает префикс сразу после подъёма линка |
| BCK-01 | Полный зашифрованный автобэкап (`On-Commit`, `Pre-Upgrade`, cron; `Push-Only` на `S3 WORM` / `SFTP` / `GitOps`), `Sanitized Export` и `Backup Verify` | Двухслойный контейнер: внутренний `Signed Restore Bundle` (`Ed25519 + ML-DSA-65`, метаданные `{cluster_id, node_id, security_epoch, backup_generation}`), запечатанный внешним слоем `C2SP age v1.3+` строго на оффлайн ключ **`age1pq1...` (`mlkem768x25519`)** и нечитаемый со шлюза; `Backup Verify` валидирует подпись, `policy-ir` и Netlink dry-run в sandbox, а `rage`/`firewall-cli backup decrypt` штатно расшифровывает внешний слой офлайн |
| BCK-02 | Полный верифицированный DR-импорт (церемония `Signed Restore Bundle` без передачи приватного `age`-ключа на шлюз), защита от даунгрейда (`security_epoch`) и `Interface Remapping` на новом оборудовании (с разделением `cluster_shared` и `node_local` в HA) | Внешний `age`-слой снимается оффлайн на рабочей станции админа (`AGE-SECRET-KEY-PQ-1...` не покидает HSM/станцию); шлюз проверяет подпись `Ed25519 + ML-DSA-65` до парсинга, архив со старым или подменённым `security_epoch` блокируется `TPM NV` без явного `Step-Up FIDO2 + Four-Eyes`; перепривязка PCI/MAC портов целостно компилирует `Interface DAG` без частичных неконсистентных правок |
| BCK-03 | Коррупция активной ревизии (симуляция обрыва питания / bit-rot на `LUKS2`) и повреждение всех 5 локальных кандидатов (`LKG-1..4` + `Golden`, `Zero-SQLite`) | В `Boot Fail-Closed Lockdown` агент перебирает `LKG-1 → LKG-2 → LKG-3 → LKG-4 → Golden` со счётчиком **`max_recovery_attempts = 5`**; при повреждении всех 5 узел остаётся в `Safe Recovery Lockdown` (`forwarding=0`, транзит `DROP`, доступен только `vrf-mgmt` / `Break-Glass`) |
| BCK-04 | Защита от `Security Rollback` (межслотовый `Revocation Overlay`) и отсутствие ложного авто-отката при падении WAN/IdP/Companion VM в steady-state | Откат к старому `LKG`, слоту `A` или внешнему бэкапу сохраняет все экстренные отзывы доступа на Active и Passive; сетевые аварии в steady-state никогда не откатывают конфиг |
| BCK-05 | Трёхуровневый сброс (`Soft Reset Keep-Mgmt`, `Factory Reset + OOBE Bundle`, неблокирующий `Crypto-Shred < 2 с`) | `Soft Reset` сохраняет `vrf-mgmt` и `Revocation Overlay`; `Factory Reset` поддерживает предзаказанный подписанный `OOBE Enrollment Bundle` для удалённых ЦОД без IP-KVM; **`Crypto-Shred` уничтожает ключи `LUKS2` (`cryptsetup erase`) и sealing-объект `TPM` за `< 2 с` (без вызова `TPM2_Clear`, сохраняя `IDevID`) и не блокируется при обрыве связи с SIEM** |
| TI-01 | Загрузка подписанных `HTTPS EDL` (`ALLOW`/`DENY`/`Shadow AI`, вкл. `ms365-endpoints` с `clientrequestid`), `ASN → CIDR`, зонных `Fullbogons` и похоповый `Anti-SSRF` (`max_https_redirects: 3`) | Легитимные HTTPS-редиректы CDN (`<= 3` хопов) проходят повторный DNS+IP `Anti-SSRF` контроль на каждом хопе, а редирект на `0.0.0.0/8`, `127.0.0.0/8`, `::ffff:0:0/96`, локальные VIP шлюза, RFC1918 или `HTTP` блокируется |
| TI-02 | Отравленный фид (`0.0.0.0/0`, `< /8`, адрес из `Never-Block Allowlist`, превышение глобального бюджета `max_total_cidr_elements: 500000`), безопасный `Cold-Start` (`cold_start_bypass_delta: true`) и разделение `interval` vs `timeout` сетов | Первичная загрузка нового фида без локального `LKG` не блокируется проверкой `max_delta_percent`, но соблюдает `Never-Block`, маски и `max_total_cidr_elements` (исключая OOM ядра при `2×` atomic swap `pipapo`); наборы `interval auto-merge` не смешиваются с ядерным `timeout` |
| TI-03 | Гибридный `firewall-dns-proxy → 127.0.0.1 → Unbound`: изоляция сырого кэша `Raw L1` между VLAN, ответ **`NXDOMAIN + RFC 8914 EDE 15/17`** (без подставного Sinkhole IP!), блокировка обхода `DoH`/`DoT`/`DoQ`, `NXDOMAIN Water Torture` и квоты `dns_snoop_ip` | Запрос `Guest` (`SafeSearch`) или `Corp` (`opt-in ECH strip`, `AD=0`) **не отравляет** общий `Raw L1`-кэш для `Servers` VLAN; заблокированные домены и `NRD` получают `NXDOMAIN + EDE 15/17` без генерации TCP SYN-шторма на `@fullbogons` и с полной атрибуцией клиента в `OCSF 4003`; приём из LAN открыт только по `UDP/TCP/DoT` |
| TI-04 | Локальная поведенческая репутация (`CrowdSec`/скоринг в точечный host-set `@crowdsec_ban_v4/v6`), синхронный разрыв `nf_flowtable` (`IPCTNL_MSG_CT_DELETE`) и валидация `RPKI-RTR` в **`BIRD 2`** | Серия атак добавляет IP в host-set с ядерным `flags timeout` и мгновенно рвёт активные потоки в `nf_flowtable`; `ROA_INVALID` маршруты отклоняются в `BIRD 2`; внешние Reputation API не вызываются в пакетном тракте |
| TI-05 | Модульный **`GeoIP`** (`IPinfo Lite`/BYO `MMDB` в Rust + линтер `policy-ir`), суффиксная дедупликация → бинарный **`FST/Radix`-снапшот (`memfd` + `ArcSwap`)** на `1–5M` доменов и анти-CNAME-клоакинг (`CNAME`/`rpz-ip` + мини-фид `rpz-nsdname`/`rpz-nsip` `≤ 5k` в `Unbound`) | Переключение `FST`-снапшота (`~30–60 МБ` RAM) через `ArcSwap` занимает микросекунды без сброса кэша; `Unbound` слушает строго `127.0.0.1:5353`; CNAME-клоакинг и bulletproof NS блокируются |
| TLS-01 | Фильтрация по `JA4`/`SNI` в `TCP TLS` и `QUIC v1/v2` (`<= 12 КБ`), opt-in вырезание `ECH` (`SvcParamKey=5`) и детекция DNS-эксфильтрации | В профилях с `ech_strip: true` вырезается только `SvcParamKey=5` (сохраняя `alpn=h3` и сбрасывая `AD=0`), тогда как в профилях `Servers` (`ech_strip: false`) DNSSEC-ответы остаются нетронутыми (`AD=1`); высокоэнтропийный DNS-туннель ограничивается |
| ZTNA-01 | Ролевой доступ `OIDC` + `WebAuthn` поверх WireGuard, истечение TTL/отзыв и `TPM 2.0` аттестация филиала | Доступ открыт строго к сервису роли; отзыв в IdP или невалидный `TPM PCR Quote` филиала прекращает трафик в `nftables` за `≤ 10 с` |
| NHI-01 | Авторотация клиентских `mTLS`-сертификатов (`TPM 2.0 IDevID/LDevID` + `ACME TLS-ALPN-01` в `vrf-mgmt`), локальный IPC через `SO_PEERCRED`, `OIDC Workload Identity Federation` для `S3`/CI, вынос `OpenBao`/`PKI`/`NAC` во внешний доверенный контур ИБ, `ACME ARI` (RFC 9773) и персональные потоки узлов `OpenID SSF/CAEP` | На шлюзе и на недоверенной `Companion VM` отсутствуют корневые CA, `OpenBao`, локальный `SPIRE`-агент и долгоживущие API-ключи; межпроцессный IPC проверен по `SO_PEERCRED`; просроченный/отозванный сертификат отклоняется (`fail-closed`); оба узла HA получают события `SSF` по собственным потокам `stream_node_a`/`stream_node_b` |
| XDR-01 | `[Профиль P1 Direct IdP Posture Gate]` Понижение статуса хоста в MDM/IdP (при наличии у хоста активного потока в `nf_flowtable`) → прямой Pull шлюзом `Signed Revocation & Posture Feed` (`Ed25519 + ML-DSA-65`) из `IdP` через `vrf-mgmt` + проверка подписи конверта до парсинга JSON | Скомпрометированный хост за `≤ 10 с` переводится в `@posture_quarantine` на обоих узлах HA с синхронным `IPCTNL_MSG_CT_DELETE` и доступом строго к `Remediation Allowlist`; битый/неподписанный конверт, replay `monotonic_sequence` (после `Secure Time Floor`) и скачок сверх `max_quarantine_percent` блокируются до парсера полезной нагрузки |
| XDR-02 | `[Профиль P1 Companion Alert & Enrich]` Срабатывание `@dark_ips` / `Decoy DNS` / `IPS` → `Push-Only` `OCSF` по `HTTP/1.1 mTLS` в `vrf-telemetry` на `Companion VM` → обогащение карточки в SIEM/SOAR в режиме **`alert_and_enrich` (`propose_only`)** | Скомпрометированная `Companion VM` не способна вызвать автоматическую изоляцию хостов через EDR или авто-бан на фаерволе (`0` входящих портов и `0` привилегий `contain`); реакция на хосте или в GitOps выполняется строго внешней доверенной системой SOAR/аналитиком |
| DECEP-01 | Обращение к внутренней `Dark-IP` ловушке (`nftables @dark_ips_v4/v6`, `0` слушающих демонов на шлюзе), DNS-запрос к **`Decoy DNS`** и `BGP RTBH` / `FlowSpec` (`BIRD 2`) | Запрос к `Decoy DNS` или пакет на `@dark_ips` вызывает мгновенный `nfnetlink_log` алерт + `drop` (с исключением сканеров ИБ); при DDoS `BIRD 2` анонсирует `/32` RTBH / `FlowSpec` под защитой `Never-Block Allowlist` |
| AISEC-01 | `[Профиль P1 Shadow AI Governance]` Блокировка и аудит несанкционированных внешних LLM-сервисов по списку `Shadow AI` EDL (`firewall-dns-proxy` FST + `firewall-l7-guard` `TLS/QUIC SNI`) без MITM и без ML на шлюзе | Несанкционированные LLM-домены блокируются/переводятся в `audit` по DNS (`NXDOMAIN + EDE 15`) и `TLS/QUIC SNI`, аномальные выгрузки фиксируются в телеметрии потоков; на самом шлюзе `0` ML/Python-процессов |
| MIG-01 | Импорт поддерживаемого формата с пересекающимися правилами и неподдерживаемыми параметрами | Поведение контрольных потоков сохранено. При неоднозначном результате применение блокируется с указанием затронутого правила |
| OBS-01 | SIEM отключён, буфер переполнен + имитация компрометации узла и попытки переписать прошлые записи аудита (`Forward-Secure Key-Ratcheting Hash-Chain`) | Фильтрация не останавливается; верификатор forward-secure `Hash-Chain` (единый `HMAC-SHA256` с разделением доменов: $M_n = \text{HMAC}(K_n, \texttt{0x01} \parallel H_n)$, $K_{n+1} = \text{HMAC}(K_n, \texttt{0x02} \parallel \text{be64}(n))$ с затиранием $K_n$, монотонным `boot_epoch` из `TPM NV` и явным `dropped_count`) выявляет любую модификацию или усечение прошлых записей |
| OBS-02 | `[Профиль P1 Split-Path L7 Telemetry]` Пассивный tap начала потока (`ct packets <= 12` и **`ct bytes <= 12288`** под PQC `X25519MLKEM768`: `TLS SNI`, `QUIC v1/v2 Initial`, `HTTP Host`, `JA4+`, `SPLT`) + сегментация `ClientHello` + `ctnetlink` склейка по `ct_id` и сквозной **`Community ID v1`** при активном `nf_flowtable` | 100% тестовых `TLS`/`QUIC`/`HTTP`-потоков (включая гибридный PQC `ClientHello` до `12 КБ`) получают корректный `SNI`/`JA4`, точный объём байт из `ctnetlink` и единый `Community ID v1` до ухода elephant-потока в `nf_flowtable`; падение `firewall-telemetry` даёт `0%` потерь на `Data Plane` |
| OBS-03 | `[Профиль P1 Companion L7 Analytics, Vector Data Lake & UEBA-lite]` `Push-Only` по постоянному **`HTTP/1.1 keep-alive mTLS`** в **`vrf-telemetry`** (ротация `15 мин`, без TLS session tickets, допустим строго ответ **`204 No Content`** с `0` байт тела и заголовками `<= 1024 Б`, интервал `5 с`), маршрутизация через `Vector` → `S3/Iceberg` + SIEM, `App-ID`/`ETA` и `UEBA-lite` (`AD & East-West Protocol Hunting`) | Входящих портов на шлюзе `0`; при штатном `204 No Content` соединение переиспользуется без лишних хендшейков `15 мин`, а попытка скомпрометированной `Companion VM` прислать `200 OK` с `10 Б` тела, `Transfer-Encoding` или гигантские HTTP-заголовки (`> 1024 Б`) мгновенно рвёт сокет (`close`/`RST`) без рассинхрона фрейминга; `UEBA-lite` детектирует `Shadow AI`, `Exfiltration`, `Beaconing`, `Kerberoasting` и `SMB`/`LDAP` lateral movement по `Community ID v1`; роль `net_ops` изолирована от персональных отчётов |
| OBS-04 | `[Профиль P2 High-Speed eBPF L7/RTT Telemetry]` Read-only `tc-bpf` (`pref 250` в `TC clsact`) + `BPF RingBuf` на 10G+ тракте | Точное измерение `TCP RTT`, времени handshake и `retransmissions` без конфликтов с `Port Mirroring` (`pref 200`) и `QoS` (`pref 300`); переполнение `BPF RingBuf` не вызывает дропов на `Data Plane` |
| OBS-05 | `System Health Telemetry`, `Service & System Logs (Storage=volatile)`, `Live Firewall Decisions` и `Companion Notification Router` | Steady-state `Flash Write KB/s = 0`, `0` вызовов `journalctl`; изолированные per-service RAM ring-buffers сохраняют события `HA`/`BIRD 2`/`Audit` при шторме `DNS`/`Kea`; `Secret Redactor` и `XSS/ANSI Sanitizer` очищают вывод; токены уведомлений отсутствуют на шлюзе |
| DIAG-01 | Безопасность `firewall-diag`: попытка Command/Argument Injection, подача невалидного `Filter AST`, проверка **`0` capabilities** у `diag-probe` (`SOCK_DGRAM IPPROTO_ICMP/ICMPV6`) и запрета `AF_PACKET`/`IP_HDRINCL` в `seccomp`-профиле `MTR`, проверка `sll_ifindex != 0` в `diag-pcap`, XSS/ANSI в `LLDP`/`DNS`/`TLS CN` | `Zero-Shell` подтверждён; штатные зонды работают с `0 caps` без `CAP_NET_RAW`; попытка открыть `AF_PACKET` из `MTR`-воркера убивается `seccomp`; `diag-pcap` не может слушать все интерфейсы сразу (`sll_ifindex == 0` отклонён) |
| DIAG-02 | Полный блоклист `Anti-SSRF` / `Anti-Pivot` и квоты зондов: подача CIDR/диапазона портов, попытка зондирования `0.0.0.0`, `127.0.0.1`, `::1`, **`::ffff:127.0.0.1`**, `169.254.169.254`, `vrf-telemetry`, `ha-sync`, `vrf-mgmt` и **собственных `node_addresses`/`floating_vips` шлюза**, `DNS Rebinding` + редирект | Все запрещённые цели (включая IPv4-mapped IPv6 и локальные VIP шлюза), `DNS Rebinding` и HTTP-редиректы блокируются до отправки пакета |
| DIAG-03 | Динамическая обрезка `Headers-Only` строго по границе `L2+L3+L4` (`0` байт L7!), RBAC (канонические роли) и `Crypto-PAn` в `Sanitized Support Bundle` | В дампе `net_ops` для пакетов `DNS`/`HTTP`/`TLS` с заголовками `42–66 Б` записано **ровно `0` байт L7-payload**; `Full Payload` и `Support Bundle` требуют `security_admin + Step-Up FIDO2 + incident_reason`; в `Support Bundle` секреты вырезаны, а IP псевдонимизированы алгоритмом `Crypto-PAn` с сохранением масок подсетей |
| DIAG-04 | `Non-Interference`, согласованная `cgroup v2` (`384 МБ`), `Zero-Disk-Write`, rate-limited `Conntrack Flush` (`<= 10 000`, `<= 2/мин`) и kernel watchdogs при `SIGKILL` | Одновременный запуск `2 × 64 МБ PCAPNG + 64 МБ Support Bundle` укладывается в `MemoryMax=384M` без OOM; на нагрузке до `95%` номинала профиля потери `Data Plane` равны `0%` (прирост `softirq` `≤ 3–5%`); после `SIGKILL` `firewall-privileged` снимает `nftrace`/`net_dm`/`LED blink` по таймеру; сессии `vrf-mgmt`/`vrf-telemetry`/`ha-sync`/`BIRD 2` защищены от `Conntrack Flush` |
| DIAG-05 | Функциональная точность диагностики: `Policy & Route Simulator` (Before/After + Canary), семантический `nftrace`, `net_dm` (`P1`) / `eBPF pwru` (`P2`), `PMTUD`, `Policy-Aware DNS` (`NXDOMAIN + EDE 15/17` / `Raw L1` / `dns_snoop_ip`), `BIRD 2 Looking Glass` и `Guided Runbooks` | Симулятор совпадает с реальным трактом; `nftrace` расшифровывает `rule_id`, `dnat_ref` и биты `ct mark` (вкл. сентинел/IPS); `Policy-Aware DNS` точно воспроизводит профиль выбранного VLAN |
| AUTH-01 | `Transport Gate` (`mTLS` до HTTP) и базовый `CTAP 2.1 Device-Bound FIDO2` (`BE=0`/`BS=0`/`UV=1`/`AAGUID` + одноразовая `SameSite=Lax` cookie `__Host-oidc_state` `<= 120 с`) | Без клиентского сертификата соединение обрывается в `Rustls` до `Axum`; облачные passkeys (`BE=1`), `UV=0`, `TOTP`/пароль и повторное использование `__Host-oidc_state` отклоняются; OIDC top-level redirect работает без сбоя `SameSite=Strict` |
| AUTH-02 | Привязка сессии и токенов к сертификату клиента **`RFC 8705` (`cnf.x5t#S256`)** (база `P0/P1`, устойчивая к реконнекту TLS!) + опциональные `DBSC` / `DPoP` (`P2`) | Перехваченная cookie `__Host-session` или JWT без приватного ключа соответствующего клиентского сертификата `x5t#S256` отклоняется (`401`); при этом легитимное переоткрытие TCP/TLS-соединения тем же браузером/CLI прозрачно сохраняет сессию и право выполнить `Confirm(pending_commit_id)` |
| AUTH-03 | `Cryptographic Action Binding` и асинхронный `Four-Eyes` (`2-of-N`: `Propose → Approve → Live Apply`) | Несовпадение `action_hash` или replay отклоняются; заявка `Four-Eyes` ждёт 2-ю независимую подпись `FIDO2` (`sub_2 != sub_1`) без преждевременного запуска таймера отката и автоматически инвалидируется (`409 Stale Base Revision`), если `base_rev_id` изменился до `Apply` |
| AUTH-04 | Мгновенный отзыв (персональные потоки `OpenID SSF/CAEP` на каждом узле HA + прямой `Signed Revocation Feed` `Ed25519 + ML-DSA-65`) и полностью автономный `Break-Glass` (`UART` + выделенный `OpenSSH` по сырому IP с `sk-ed25519`) | Отзыв аннулирует сессии и стримы на **обоих** узлах HA за `≤ 10 с`; при полном отказе `IdP`, корпоративного DNS и `step-ca` администратор успешно входит по сырому IP `vrf-mgmt` / `UART` по ключу `sk-ed25519` (`verify-required`, `no-resident-key` не препятствует аппаратному токену) на `≤ 15` мин с записью `BREAK_GLASS_AUTH_USED` |
| AUTH-05 | Настраиваемые порты Web/SSH (`Dual-Bind Commit-Confirm`), защита от самоблокировки (`ERR_SELF_LOCKOUT_CIDR` / `ERR_SINGLE_FACTOR_FORBIDDEN`), встроенный `TPM`-backed `Management Client CA` и системный харденинг `OpenSSH 9.9+` в Debian 13 | При смене порта Web или SSH на время окна `commit-confirm` работают **оба** порта (`old_port` + `new_port`), после `Confirm` старый порт закрывается (а при таймауте откатывается); однофакторный пароль и коммит, отрезающий IP текущей сессии из `allowed_cidrs`, отклоняются до применения; раздельные сеты `@mgmt_web_allowed` / `@mgmt_ssh_allowed` и клиентский `.p12` встроенного CA работают штатно; `sshd` разрешает только `_fwcli` (`ForceCommand firewall-cli`, `PasswordAuthentication no`, `AllowTcpForwarding no`, `PerSourcePenalties on`), принимает `OpenSSH CA` / `sk-ed25519` и отклоняет вход пользователю с `allowed_channels: [web]` |
| UI-01 | `Air-Gap`, Frontend Supply-Chain, жёсткий `CSP` (`form-action 'none'`), **`trusted-types 'none'`**, **`HSTS`** и полная изоляция окна (`COOP` + **`COEP: require-corp`** + `CORP`) | `0` байт `Node.js` на шлюзе; `0` внешних запросов; `0` нарушений `CSP` и `Trusted Types` (без единого исключения!); присутствуют заголовки `HSTS`, `COOP`, `COEP`, `CORP`, `X-Frame-Options: DENY` и `Cache-Control: no-store` на API |
| UI-02 | XSS из сетевых полей, двухуровневая защита от CSRF поверх `mTLS` (**совместимая с нативным `EventSource` `SSE`!**) и изоляция `Split UI` (`vrf-mgmt` vs `Companion VM` в `vrf-telemetry`) | Нативный браузерный `EventSource` (`SSE`) и `GET` штатно работают по `mTLS (x5t#S256) + __Host-session + Sec-Fetch-Site: same-origin` без кастомных заголовков, тогда как все мутации (`POST/PUT/PATCH/DELETE`) без `Origin == exact origin` и `X-Firewall-CSRF: 1` блокируются (`403`); XSS-векторы рендерятся строго как `textContent` |
| UI-03 | Именованные черновики `Multi-Draft Staging` (`draft_id` + `base_rev_id`), асинхронный `Four-Eyes`, устойчивый `Commit-Confirm`, `Emergency Revoke` и `Standby` Read-Only (кроме `Force-Promote`) | Два администратора параллельно редактируют свои независимые `draft_id` без взаимной блокировки; при сдвиге `base_rev_id` второй коммит требует явного rebase (`409`); `Emergency Revoke` применяется мгновенно поверх `Revocation Overlay` |
| UI-04 | Безопасность стриминга (`SSE-first`), защита `Axum` от HTTP/2 Rapid Reset (`CVE-2023-44487`) / `CONTINUATION` flood и принудительное закрытие стримов за `≤ 10 с` при отзыве | Атакующее HTTP/2-соединение разрывается без деградации других сессий; сигнал `SSF` или `Signed Revocation Feed` закрывает активные стримы пользователя за `≤ 10 с` и снимает задачи в `firewall-diag` |
| UI-05 | Экран `8. Logs & Live Monitor`, `System Health`, `Live States`, `PKI Expiry`, `HA Graceful Drain` и `Safe Recovery Lockdown UI` | Пользовательские regex отклонены схемой (`Filter AST` only); `SSE` ограничен `≤ 200` эв./с с `dropped_events`; *«Создать правило»* пишет только в `Staging` (`draft_id`); `Safe Recovery Lockdown UI` работает автономно при `forwarding=0` |
| PERF-01 | Легитимный трафик + контролируемый флуд + атомарное обновление политики (`10 000` правил) + `72 ч` soak-test | Подтверждены целевые показатели таблицы SLO раздела 6 для выбранного аппаратного профиля (`branch` / `enterprise` / `datacenter_10g`) |

Лабораторный стенд из раздела 7 (`198.51.100.0/24` WAN) расширяется в CI: IPv6 (`nodad`), `VLAN/QinQ`, `bond` (`LACP`/`active-backup`), нативными `floating_vips`, `routed_nat_pools` + `1:1 NAT`, `Selective Proxy ARP/NDP`, `PPPoE over VLAN`, тремя WAN (`Load Sharing` и `wan-voice` с `blackhole`), парой эмулируемых ISP/ToR на **`BIRD 2`** (`BGP`/`OSPF`/`BFD`/`TCP-AO`/`RPKI-RTR`/инъекторами `OTC` route leak и префиксов сверх `import limit`), двойной изоляцией `vrf-mgmt` (`250`) и `vrf-telemetry` (`251`) (и в `P2` — парой тенантных VRF с пересекающимися `10.0.0.0/24`), профилями `QoS` (`CAKE`+`IFB`+`act_ctinfo` и `HTB`+`fq_codel`), стендом зеркалирования (`SPAN`/`RSPAN`/`ERSPAN` через `vrf-telemetry`), VPN-клиентом и кластером `FW-A`/`FW-B` с `witness`. Проверки физики NIC, аппаратного отказа LACP, отключения `GRO/LRO` + симметричного `RSS` на inline IPS и lockless `eBPF EDT` (`QOS-04`) выполняются на целевом оборудовании.

Обязательные цели `cargo-fuzz` (`--fuzzing-workspace=true`, бюджет `≥ 24 ч` на парсер перед релизом): компилятор и сериализатор чистых Rust Netlink-батчей `NFNL_SUBSYS_NFTABLES` и `policy-ir`, `Interface DAG`/MTU/`rtnetlink`, однородный `Object DAG` и агрегатор CIDR, генератор конфигов и парсер ответов **`BIRD 2`** (`bird.ctl`), встроенный **`firewall-l7-guard`** (реассемблер рукопожатий `TLS 1.2/1.3` и `QUIC v1/v2 CRYPTO`-фреймов `<= 12288 Б`, детектор `TCP overlap mismatch` и `min_transit_ttl`, логика `IPS_BYPASS`), экстрактор `firewall-telemetry` (`Split-Path` `<= 12288 Б`, потоковый приёмник `Suricata EVE` по `unix_stream`, парсер HTTP-ответов `Companion Push <= 1024 Б`, `Server-Side Filter AST`, `Secret Redactor`/`XSS+ANSI Sanitizer`), подсистема `firewall-diag` (`Filter AST → cBPF`, динамический срез заголовков `L2+L3+L4` для `PCAPNG`, `Anti-SSRF` валидатор IPv4/IPv6/`::ffff:0:0/96`, скраббер и `Crypto-PAn`), `firewall-ti-ingestor` (`MMDB`, `STIX/TAXII`, компилятор `FST/Radix`, `Safety Guardrails`), **`firewall-dns-proxy`** (`UDP/TCP/DoT` wire-парсер, мутатор `HTTPS/SVCB` `ech_strip`, `NXDOMAIN + EDE 15/17`, `dns_snoop_ip`), верификатор конвертов `Ed25519 + ML-DSA-65` (`Signed Revocation & Posture Feed`, ревизий и `Signed Restore Bundle`), криптопарсеры `WebAuthn CTAP 2.1`, `RFC 8705 x5t#S256`, `OpenID SSF/CAEP`, forward-secure `Hash-Chain` (`HMAC-SHA256`) и парсеры двухслойных DR-архивов (`Signed Restore Bundle` + `C2SP age1pq1`).

### Воспроизводимые измерения по профилям

Для каждого поддерживаемого профиля фиксировать политику, активные функции и нагрузку. При оценке эффекта ускорения `P2` повторять тот же сценарий с включённым и выключенным `XDP` / `eBPF EDT`.

| Профиль | Что измерять |
|---|---|
| `P0` Stateful + NAT (`table inet firewall`) | Throughput, PPS (`64B` / `IMIX`), `p99`/`p99.9` latency, потери, CPS, время атомарного Netlink-коммита (`10k` правил) и RAM |
| `P1` Stateful + NAT + `nf_flowtable` + двухконтурный IPS (`firewall-l7-guard` / `Suricata 8+`) | Те же метрики с offload и с включённым L7 при отключённом `GRO/LRO` и симметричном `RSS`, потребление RAM (`<= 64 МБ` для `l7-guard`), detection/block rate и `0` ложных срабатываний на эталонном корпусе |
| `P1` Protective DNS & Threat Intel (`firewall-dns-proxy` + `ti-ingestor`) | QPS/p99 latency на `Raw L1` и промахах в `Unbound`, время `ArcSwap` на `1–5M` доменов (`FST`), пик памяти ядра при обновлении `pipapo` в пределах `max_total_cidr_elements` |
| `P1/P2` L7-видимость и аналитика (`Split-Path` + `Companion Push`) | Накладные расходы CPU/RAM `firewall-telemetry` (`<= 12288 Б` окно), точность `Community ID v1`, `0 КБ/с` steady-state записи на флеш и пропускная способность `HTTP/1.1 mTLS Push` в `vrf-telemetry` |
| `P1` Direct Posture Gate & Revocation (`IdP → FW`) | Сквозное время от сигнала отзыва/компрометации в `IdP` до применения `@posture_quarantine` / `Revocation Overlay` и `IPCTNL_MSG_CT_DELETE` на обоих узлах HA (**SLA `≤ 10 с`**) |
| `P1` Dynamic Routing (`BIRD 2`), Multi-WAN & QoS (`CAKE`/`HTB`) | Время сходимости `BFD` (`< 300 мс`), прирост RTT VoIP под `95%` загрузкой WAN, линейность `P2 eBPF EDT` на 10G+ |
| `P1` VPN (`WireGuard + Rosenpass` / `IPsec XFRM`) & HA (`Active/Passive`) | Пропускная способность туннелей, CPU на PQC rekey, HA RTO (`< 1 с`), точность репликации `conntrackd` (без переноса `IPS_BYPASS` на Deep DPI) и защита от split-brain |
| Управление и диагностика (`firewall-api` + `firewall-diag`) | Прирост `softirq` (`≤ 3–5%`) и `0%` потерь при `95%` нагрузке во время активного `PCAPNG` (`L2–L4` slice) + `nftrace`, время `< 2 с` на `Crypto-Shred` |

Фиксировать версии пакетов, ядра Linux 6.12 LTS, микрокод, модель NIC/драйвер/прошивку, настройки `ETHTOOL_GENL` offload/RSS, NUMA и сырые распределения задержек.

### Предварительные параметры площадки перед пилотом

| Параметр | Что зафиксировать в паспорте внедрения |
|---|---|
| Целевая площадка | Число пользователей, VLAN/VRF, WAN-каналов, VPN-пиров, правил и размер таблиц `EDL`/`FST` |
| Аппаратный профиль | Привязка к `branch`, `enterprise` или `datacenter_10g` (CPU, RAM, модель NIC, наличие `TPM 2.0` и `IOMMU`) |
| Критичные SLA | Допустимый RTO переключения HA (`< 1 с`), SLA отзыва прав (`≤ 10 с`), окно планового A/B обновления |
| Инфраструктура ИБ | Готовность внешнего `IdP` (`OIDC`/`FIDO2`/`SSF`/подписанный фид карантина), `PKI`/`OpenBao` в контуре ИБ и WORM-бакета для DR-бэкапов |

## 20. Этапы реализации и окончательные release gates

### Последовательность этапов (HA-ready схемы данных с первого дня)

1. **Этап 1 — Спецификация, модель данных и модель угроз (`P0 Foundation`).** Зафиксировать целевые профили оборудования (`branch` / `enterprise` / `datacenter_10g`), таблицу SLO (раздел 6) и единую схему `policy-ir`, в которой **с самого начала заложены инварианты кластера HA** (`cluster_shared` vs `node_local`, `node_addresses` vs `floating_vips`, `security_epoch`, `rule_uid`/`rule_gen` на `ct label`, межслотовый `Revocation Overlay v1`) и послотовые подписанные кольца ревизий (`slot-a`/`slot-b`) на `LUKS2` `/var` (`Zero-SQLite`), чтобы при переходе к UI и HA не переписывать API и хранилище.
2. **Этап 2 — Базовый пакетный тракт и привилегированный исполнитель (`P0 Core Data Plane`).** Чистый Rust Netlink-транслятор `NFNL_SUBSYS_NFTABLES` (без C/GPL `libnftables`, с `NFT_RT_TCPMSS` без внешней обёртки), `firewall-privileged` + `firewall-agent`, декларативный `Interface DAG` через `rtnetlink` (`NIC`, `802.1Q VLAN` с запретом `IN6_ADDR_GEN_MODE_NONE` на untagged-транках, `Loopback`, `vrf-mgmt` `table 250`, `routed_nat_pools` + `1:1 NAT`, `static_routes`), `ct label` (`rule_uid`/`rule_gen`) + `@revoked_rule_gens`/`@active_rule_gens` для мгновенного отзыва активных сессий (`IPCTNL_MSG_CT_DELETE` по `CTA_LABELS`), базовый `L2 / First-Hop Security` (`table arp`, Linux 6.12 `sysctl` baseline с `arp_filter=0` и `nf_conntrack_frag6_*`, `check_wan_bogons` + строгий входной фильтр `@wan_bogon_strict_ifaces`), `commit-confirm` (переживающий холодный ребут через `Barrier-First Saga`), `firewall-cli` и воспроизводимый namespace-стенд (`198.51.100.0/24` + IPv6 `nodad`). Закрыть базовые матрицы `RULE-01..08`, `PATH-01..05`, `IFACE-01..03`, `IFACE-07`, `ROUTE-04`, `NET-11..14`, `L2-01`, `L2-04`, `L2-05`.
3. **Этап 3 — Защищённое устройство, AuthN/AuthZ, диагностика и Web GUI (`P0 Appliance & Control Plane`).** Неизменяемый образ `UKI + dm-verity` (`A/B` слоты, воспроизводимая сборка ядра с `CONFIG_TCP_AO=y`), шифрование `/var` через **`LUKS2` + `TPM 2.0 PolicyAuthorize`** (с шифрованной шиной параметров), `IOMMU=force` + `USBGuard`, `Secure Time Floor` + `chrony + NTS`, базовый контур доступа к порталу (`Rustls mTLS` до `Axum` со встроенным `TPM`-backed `Management Client CA`, базовый `CTAP 2.1 Device-Bound FIDO2`, привязка сессии и JWT к **`RFC 8705 x5t#S256`**, одноразовая `__Host-oidc_state`, `Cryptographic Action Binding`, настраиваемые порты Web/SSH с `Dual-Bind Commit-Confirm`, раздельные `allowed_cidrs`, харденинг Debian `sshd` `_fwcli` + `OpenSSH CA` / `sk-ed25519` + `UART` и по-канальный реестр `users[]`, `AUTH-01..05`), единый forward-secure `HMAC-SHA256` `Hash-Chain` (`0x01`/`0x02`) с затиранием прошлых ключей, `0-cap` базовая диагностика **`firewall-diag`** (`Simulator`, `nftrace`, `Conntrack`, `Ping/TCPing` с `0` `CAP_NET_RAW` через `ICMP_PROTO`, `Self-Check`, `Support Bundle` с `Crypto-PAn`, полный `Anti-SSRF`), двухслойные DR-бэкапы (**`Signed Restore Bundle`** с `Ed25519 + ML-DSA-65` внутри стандартного **`C2SP age v1.3+`** `age1pq1...`, офлайн `firewall-cli backup decrypt`, `max_recovery_attempts = 5`, неблокирующий `Crypto-Shred < 2 с`, `BCK-01..05`), минимальный **`gateway-ui`** (`Single-Draft Staging`, совместимый с `EventSource` CSRF-фильтр, `CSP/Trusted Types 'none'`, `<canvas>`/React SVG DOM без `HTML`-шаблонов, `HSTS`, `COOP/COEP/CORP`, `UI-01..05`) и конвейер `SLSA v1.x` + `CycloneDX 1.6`. **Прохождение `P0 MVP Release Gate`.**
4. **Этап 4 — Корпоративный сетевой стек, IPS, Protective DNS и HA (`P1 Enterprise`).**
   - **Маршрутизация, ускорение, Multi-WAN и QoS:** `nf_flowtable` после окна `12 КБ` с проверкой `ct label` и `NF_FLOW_HW` только при поддержке драйвера, `LAG/LACP`, `QinQ` (`802.1ad`), `PPPoE`, `L2 Storm Control` (`TC pref 150..199`), `WireGuard + Rosenpass` (с `SNAT` внешнего UDP на `floating_vip` и `IFLA_WG_FWMARK`) и IPsec **`XFRM interfaces` (`if_id`)**, `Selective Proxy ARP/NDP`, **`vrf-telemetry` (`table 251`)**, изолированный демон **`BIRD 2`** с `seccomp` (блокирующим `NETLINK_NETFILTER`) через `/run/bird/bird.ctl` (`BGP`/`OSPF`/`BFD < 300 мс`, вкомпилированный `CONFIG_TCP_AO=y`, VRF-aware `RPKI-RTR`, `OTC`, `RTBH`/`FlowSpec`, `ROUTE-01..03`), `Multi-WAN` + 7-уровневая RPDB (`mangle_output` с исключением `lo`/`vrf-mgmt`/`vrf-telemetry`/`@vrf_slave_ifaces` и `@local_and_floating_vips` для `Hairpin NAT`, `flush_states_on_recover`, `WAN-01..05`), `QoS` (`sch_cake` + `IFB` + `act_ctinfo zone <vrf_id>`, `HTB+fq_codel`, `QOS-01..03`) и `Port Mirroring` (`SPAN`/`RSPAN`/`ERSPAN` в `vrf-telemetry`, `IFACE-06`).
   - **IPS, Protective DNS и расширенный UI/Diag:** двухконтурный IPS (**`firewall-l7-guard` `100% Rust`** + модульная **`Suricata 8+ Rust NSM`**, передача `NFQUEUE` fd через **`SCM_RIGHTS`** с **`0` `CAP_NET_ADMIN`/`CAP_NET_RAW`**, отключение `GRO/LRO` + симметричный `RSS` на NIC, сентинел `0x80000000` в `ips_mark_commit`, окно `12288 Б`, `unix_stream`, `fileinfo_sha256: false` inline, `IPS-01..05`); **`firewall-ti-ingestor`** + **`firewall-dns-proxy → 127.0.0.1 → Unbound`** (`UDP/TCP/DoT`, изоляция `Raw L1` кэша, ответ `NXDOMAIN + RFC 8914 EDE 15/17` без Sinkhole IP, `FST/ArcSwap`, бюджет `max_total_cidr_elements`, `cold_start_bypass_delta`, похоповый `Anti-SSRF`, `TI-01..05`); динамический срез `diag-pcap` (`L2+L3+L4`, `384 МБ` `cgroup`, `DIAG-01..04`), `Multi-Draft` (до `16` черновиков) и асинхронный `Four-Eyes`.
   - **Телеметрия, Posture Gate и HA:** пассивный `Split-Path` (`<= 12288 Б`) + однонаправленный **`HTTP/1.1 keep-alive mTLS Push`** (`15m` ротация клиентского сертификата) в `vrf-telemetry` на `Companion VM` (ответ строго **`204 No Content`** с `0` байт тела, заголовки `<= 1024 Б`, `alert_and_enrich`, `OBS-01..03`, `OBS-05`); прямой Pull `Signed Revocation & Posture Feed` (`Ed25519 + ML-DSA-65`) и персональные потоки `OpenID SSF` из `IdP` через `vrf-mgmt` (`XDR-01..02`); нативный кластер **`HA Active/Passive`** без `Keepalived`/VRRP (`rtnetlink floating_vips` с `IFA_F_NODAD`, `conntrackd` в **`DisableExternalCache Off`** с userspace-кэшем и фильтрацией на promote силами `firewall-privileged`: очистка `IPS_BYPASS` при `IPS_DEEP_DPI_REQ`, точечный `BE_LIBERAL`, репликация `Revocation Overlay`/`@posture_*`/`@dns_snoop_*`/`commit-confirm` в `<= 1360 Б` поверх WireGuard, `ha force-promote`, `HA-01..07`). **Прохождение `P1 Enterprise Release Gate`.**
5. **Этап 5 — Опциональные расширения `P2` и аппаратная приёмка.** Подключаются строго изолированно после закрытия `P1`: `VLAN-aware Bridge + SVI` (`table bridge firewall` без `br_netfilter`, изолированный `mstpd`, `ip6 nexthdr ipv6-frag drop`, `IFACE-05`, `L2-02..03`), `Multi-Tenant VRF-Lite` (`iif/oif map @vrf_iface_to_zone`, `pref 160 local`, `ROUTE-05`), опциональные браузерные `DBSC`/`DPoP`/`CTAP 2.3`, замена loopback `Unbound` на Rust `hickory-recursor`, а при доказанном упоре базового тракта в CPU на 10G–25G NIC — ускорение на `Rust Aya` (`XDP`, egress-only `eBPF EDT` `QOS-04`, `eBPF RTT Telemetry` `OBS-04`, `eBPF pwru`). Смежные продукты (`Mail Security Gateway`, DMZ `WAF & AI/MCP Gateway`, внешний `AI-SOC` и операторские протоколы `EVPN/IS-IS/PIM/MACsec/NAT64`) развиваются как отдельные проекты согласно [future_extensions_architecture.md](future_extensions_architecture.md).

### Раздельные чеклисты готовности релиза (`Release Gates`)

#### A. Обязательный гейт `P0 MVP Release Gate` (базовый защищённый межсетевой экран)
- [ ] Весь транзитный, VPN и локальный трафик IPv4/IPv6 проходит `table inet firewall` без обходов; активен чистый Rust Netlink-бэкенд `nftables` (без C `libnftables` и с нативным `NFT_RT_TCPMSS`), отзыв активных сессий через `ct label` (`rule_uid`/`rule_gen`) + `@revoked_rule_gens`/`IPCTNL_MSG_CT_DELETE`, `Boot Fail-Closed Lockdown` (`forwarding=0` + `Barrier-First Saga` при холодном старте) и Linux 6.12 `sysctl` baseline Класса A (`SYS-04..06`, `PATH-01..05`, `RULE-01..08`).
- [ ] Подтверждена изоляция `vrf-mgmt` (`250`), `LUKS2` на `/var` (`TPM 2.0 PolicyAuthorize` + шифрованная шина), послотовые подписанные кольца ревизий (`slot-a`/`slot-b`) и межслотовый `Revocation Overlay v1` (`Zero-SQLite`, `max_recovery_attempts = 5`), двухслойный DR-бэкап (`Signed Restore Bundle` с `Ed25519 + ML-DSA-65` внутри стандартного `C2SP age v1.3+` `age1pq1...` + офлайн `firewall-cli backup decrypt`) и неблокирующий `Crypto-Shred < 2 с` без `TPM2_Clear` (`ROUTE-04`, `BCK-01..05`).
- [ ] Подтверждены базовый контур доступа (`Rustls mTLS` до `Axum` со встроенным `TPM`-backed `Management Client CA`, `CTAP 2.1 FIDO2`, `RFC 8705 x5t#S256`, `Action Binding`, `Dual-Bind` смена портов, раздельные `allowed_cidrs`, харденинг Debian `sshd` `_fwcli` + `OpenSSH CA` / `sk-ed25519` и автономный `Break-Glass` по сырому IP / `UART`), единый `HMAC-SHA256` `Hash-Chain` (`0x01`/`0x02`), `0-cap` базовая диагностика `firewall-diag` (`Simulator`, `nftrace`, `Conntrack`, `ICMP_PROTO` Ping/TCPing, `Self-Check`, `Support Bundle` с `Crypto-PAn`, полный `Anti-SSRF`) и минимальный `gateway-ui` (`Single-Draft Staging`, совместимый с `EventSource` CSRF-фильтр, `CSP/Trusted Types 'none'`, `<canvas>`/SVG без `HTML`-шаблонов, `0` байт `Node.js`, steady-state `Flash Write = 0 КБ/с`) (`AUTH-01..05`, `DIAG-01..03`, `UI-01..05`, `OBS-01`, `OBS-05`).
- [ ] Все парсеры `P0` прошли бюджет `cargo-fuzz` (`≥ 24 ч` без сбоев `ASan`/`UBSan`), а целевые метрики SLO (раздел 6) и `72 ч` soak-test подтверждены на референсном стенде (`PERF-01`, `SYS-02`).

#### B. Обязательный гейт `P1 Enterprise Release Gate` (корпоративный кластер NGFW)
- [ ] Подтверждены `nf_flowtable` (окно `12 КБ` + проверка `ct label` при вставке), `LAG/LACP`, `QinQ`, `PPPoE`, `TC Storm Control`, `vrf-telemetry` (`251`), `BIRD 2` (`BGP`/`OSPF`/`BFD < 300 мс`, `CONFIG_TCP_AO=y`, `seccomp` с блокировкой `NETLINK_NETFILTER`, `RPKI-RTR`, `OTC`, `RTBH`/`FlowSpec`), `WireGuard + Rosenpass` (с `SNAT` на `floating_vip` и `IFLA_WG_FWMARK`), 7-уровневая RPDB `Multi-WAN` (`Hairpin NAT` не перехватывается PBR, `mangle_output` без `lo`/`vrf-*`, `flush_states_on_recover`), `QoS` (`sch_cake`/`HTB` + `act_ctinfo zone <vrf_id>`) и `Port Mirroring` без петли самозеркалирования `ERSPAN` (`ROUTE-01..03`, `WAN-01..05`, `QOS-01..03`, `IFACE-06`).
- [ ] Подтверждены двухконтурный IPS (`firewall-l7-guard` + опц. `Suricata 8+`: передача `NFQUEUE` fd через `SCM_RIGHTS` с `0` caps, сентинел `0x80000000` в `ips_mark_commit`, запрет `GRO/LRO` + симметричный `RSS`, сборка `12288 Б`, `unix_stream`, `fileinfo_sha256: false` inline), гибридный Protective DNS (`firewall-dns-proxy → Unbound`: изоляция `Raw L1`, `NXDOMAIN + EDE 15/17`, `max_total_cidr_elements`, `cold_start_bypass_delta`), `diag-pcap` (`L2+L3+L4`, `384 МБ` `cgroup`), `Multi-Draft` (`<= 16`) и асинхронный `Four-Eyes` (`IPS-01..05`, `TI-01..05`, `TLS-01`, `DIAG-04`).
- [ ] Подтверждены нативный `HA Active/Passive` без VRRP (`RTO < 1 с`, репликация `Revocation Overlay`/`@posture_*`/`@dns_snoop_*`/`commit-confirm` в `<= 1360 Б`, `conntrackd` в `DisableExternalCache Off` с userspace-кэшем и фильтрацией на promote в `firewall-privileged`, маскирование `IPS_BYPASS`, точечный `BE_LIBERAL`, `ha force-promote`), прямой контур отзыва/карантина из `IdP` (`SLA ≤ 10 с` на обоих узлах HA) и однонаправленный `HTTP/1.1 keep-alive mTLS Push` в `vrf-telemetry` (`<= 1024 Б` заголовков, ответ строго `204 No Content`, `alert_and_enrich`) (`HA-01..07`, `ZTNA-01`, `NHI-01`, `XDR-01..02`, `OBS-02..03`).

#### C. Опциональные профили `P2` (подключаются с отдельными матрицами приёмки)
- [ ] Для каждого активируемого модуля `P2` (`VLAN-aware Bridge + SVI` с `mstpd` и `ip6 nexthdr ipv6-frag drop`, `Multi-Tenant VRF-Lite`, `Rust Aya XDP`, egress-only `eBPF EDT`, `eBPF RTT`, `eBPF pwru`, `DBSC`/`DPoP`, `hickory-recursor`) пройдена собственная матрица приёмки и доказана эквивалентность безопасности базовому тракту (`IFACE-05`, `L2-02..03`, `ROUTE-05`, `QOS-04`, `OBS-04`).

**Итог редакции 33:** сфокусированная, внутренне непротиворечивая архитектура корпоративного межсетевого экрана (NGFW) на Debian 13 (`trixie`, Linux 6.12 LTS), memory-safe Rust и чистом Netlink-бэкенде `nftables` / `rtnetlink` (`Minimal TCB`, `Zero-Shell`, `Zero-SQLite`, steady-state `Zero-Disk-Write`). Устранены все замечания независимого инженерного ревью (`F-01..F-15`): добавлен немедленный отзыв активных сессий через 128-битный `ct label` (`rule_uid`/`rule_gen`), исправлен userspace-контракт `conntrackd` (`DisableExternalCache Off` + фильтрация при promote), приведена в порядок логика WAN-bogon vs DHCP/SLAAC и `mangle_output` + WireGuard `SNAT`, унифицированы криптографические контуры (`HMAC-SHA256` `Hash-Chain` + двухслойный DR-бэкап `Signed Restore Bundle + C2SP age1pq1...`), закреплён kernel-профиль `CONFIG_TCP_AO=y`, передача `NFQUEUE` fd через `SCM_RIGHTS` (`0` caps) и `seccomp` для `BIRD 2`/`strongSwan`, перекрёстно согласован контракт `204 No Content` для `Companion VM` и оптимизирован минимальный скоуп `P0 Core MVP` без ослабления базовых гарантий безопасности. Дополнительно введена гибкая и защищённая модель доступа к Web-порталу и системному SSH на Debian 13: настраиваемые порты с `Dual-Bind Commit-Confirm`, раздельные сетевые списки `allowed_cidrs`, встроенный `TPM`-backed `Management Client CA` (и запрет однофакторных паролей), харденинг `OpenSSH 9.9+` (`_fwcli`, `ForceCommand firewall-cli`, `PerSourcePenalties`, режимы `disabled`/`break_glass_only`/`cli_enabled`, `OpenSSH CA`/`sk-ed25519` без паролей) и по-канальный реестр разрешённых пользователей `users[]` (`AUTH-01..05`).

## Примечание для разработчиков — использование ИИ-инструментов

Выбор языковых моделей для написания кода и рецензирования относится исключительно к инструментарию разработки в CI/IDE — на самом межсетевом экране любые ML/LLM-компоненты отсутствуют по архитектуре. Весь сгенерированный или отрефакторенный с участием ИИ код на Rust и TypeScript в обязательном порядке проходит полный цикл статического анализа, `cargo-fuzz`, дифференциальных тестов с независимым эталонным интерпретатором и ручного security-ревью наравне с кодом, написанным вручную.
