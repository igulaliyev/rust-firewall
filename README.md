# rust-firewall

Корпоративный межсетевой экран нового поколения (**NGFW P1 Enterprise Appliance**) с открытым исходным кодом на базе **Debian 13 (`trixie`)**, **Linux 6.12 LTS**, **100% безопасного Rust Control Plane** (`unsafe_code = "deny"`, Zero-Shell) и **pure-Rust Netlink**.

> **English summary:** `rust-firewall` is a memory-safe, zero-shell enterprise NGFW & network security appliance (P1 Enterprise) built in 100% safe Rust over Linux 6.12 Netlink (`nftables`, `rtnetlink`, `ctnetlink`, `TC`, `NFQUEUE`, `WireGuard GENL`, `XFRM`), featuring Multi-WAN PBR, BIRD 2 / Rosenpass / strongSwan / Kea typed Zero-Shell adapters, dual-stage inline IPS (`TLS 1.2/1.3`, `QUIC v1/v2`, `JA4+`, `0`-cap `SCM_RIGHTS`), Anti-SSRF Threat Intelligence & binary MMDB GeoIP, Protective DNS (`RFC 8914 EDE 15/17`, `ECH` strip, `DoT`), strict `204 No Content` OCSF telemetry diode, native Active/Passive HA (no Keepalived/VRRP), hybrid post-quantum cryptography (`Ed25519 + ML-DSA-65`, `age`, TPM 2.0), an air-gapped Web UI (`gateway-ui`), and an immutable A/B UKI OS image (`mkosi`). Dual-licensed under **`AGPL-3.0-only`** and a **Commercial / OEM License** (see [LICENSE](LICENSE) and [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md)).

---

## Ключевые возможности P1 Enterprise

- **Pure-Rust Netlink Data Plane:** `NFNL_SUBSYS_NFTABLES` (включая `mangle`, `ips_forward`, `ips_mark_commit` со сентинелом `0x80000000`, `nf_flowtable @fastpath`), 7-уровневая `RPDB`, `bond` (LACP), `802.1ad` QinQ, `vrf-telemetry` (table `251`), `TC` (`clsact`/`sch_cake`/`HTB`/`act_mirred`), `NFQUEUE`, `WireGuard GENL`, `ETHTOOL_GENL`, `NETLINK_XFRM` и `ctnetlink` — без `libnftnl` и без shell/CLI.
- **Строгая безопасность памяти и Zero-Shell:** во всех 18 крейтах действуют `unsafe_code = "deny"`, `unwrap_used = "deny"`, `expect_used = "deny"`, ZERO `ring`/OpenSSL (исключительно `aws-lc-rs` + `rustls`), `cargo-deny` и статический линтер `scripts/check_zero_shell.py`.
- **Enterprise Routing, VPN, QoS и Mirroring (`firewall-services`):** AST-генератор и двухфазный `bird.ctl` клиент BIRD 2 (RFC 8212/9234, OSPF passive-by-default, RTBH Policy Guard), брокер PQ PSK Rosenpass/WireGuard, бинарный VICI клиент strongSwan, Kea DHCP UDS и Multi-WAN SLA Prober с точным сбросом резервных `mark_id` при failback.
- **Двухконтурный IPS (`firewall-l7-guard`) и Protective DNS (`firewall-dns-proxy`):** 0-cap инспектор через `SCM_RIGHTS` (`NFQUEUE`), `TLS 1.2/1.3` + `QUIC v1 (RFC 9001)` & `QUIC v2 (RFC 9369)`, `JA4/JA4S/JA4X`, защита от `TTL` и `TCP overlap` evasion, строгий двусторонний `Stream Bypass`, Raw L1 DNS кэш + `Singleflight`, `NXDOMAIN + RFC 8914 EDE 15/17` (без Sinkhole IP), `ECH` strip (`AD=0` + без `RRSIG`), `DoT (TCP/853)`.
- **Threat Intelligence & GeoIP (`firewall-ti-ingestor`):** per-hop Anti-SSRF `TLS 1.3` клиент (`<= 3` редиректа), парсеры EDL/STIX 2.1/MISP/RPZ/ABP/Hosts/NRD, 100% safe-Rust бинарный парсер `MMDB`, `SuffixRadixSnapshot` + `ArcSwap` и `Global Safety Guardrails` (`never_block_allowlist`, бюджет CIDR, защита от poisoned delta с `Last Known Good`).
- **Наблюдаемость, Posture/SSF и Native HA (`firewall-telemetry`, `firewall-agent`, `firewall-ha`):** `Split-Path` корреляция (`SPLT` + `Community ID v1`), `HeavyKeeper Top-K` в RAM (`<= 48 МиБ`, `Zero-Disk-Write`), строгий push-диод `OCSF` (`mTLS TLS 1.3`, `Resumption::disabled()`, 15m ротация, `zstd`, строго `HTTP/1.1 204 No Content`), гибридно-подписанный Posture Feed (`Ed25519 + ML-DSA-65` ДО JSON-парсинга, blast radius `<= 5%`), per-node `OpenID SSF Poll`, нативный `Active/Passive` HA без Keepalived/VRRP (`preempt: false`, witness fencing, кадры `<= 1360 Б`, внешний userspace-кэш `conntrack`, per-entry `IP_CT_TCP_FLAG_BE_LIBERAL` при promote).
- **Multi-Draft, Async Four-Eyes (24ч), DIAG-04 и Air-Gapped Web UI:** до 16 серверных черновиков (`ETag`/`If-Match`, `409 Conflict`, `Semantic Diff + Canary`), `FilterAst` (без regex/BPF), `FullPayload PCAP <= 384 МиБ` с `Step-Up FIDO2` + `incident_reason`, `Safety Chrome` (`Read-Only` на `Standby`, `trusted-types 'none'`, 0 внешних URL).

---

## Структура репозитория (18 крейтов)

| Компонент | Назначение |
|---|---|
| `crates/packet-core` | Общие сетевые типы, L2–L4 заголовки, `Community ID v1` и базовый симулятор |
| `crates/policy-ir` | Типизированный IR, DAG интерфейсов/объектов, кросс-валидации P0+P1 (QinQ, Multi-WAN, BIRD 2, QoS, IPS, HA) |
| `crates/policy-core` | Эталонный интерпретатор ACL/NAT/Multi-WAN PBR/`@posture_quarantine` |
| `crates/firewall-crypto` | Гибридные подписи (`Ed25519 + ML-DSA-65`), JCS, `Hash-Chain` аудита, PKI (client+server X.509 v3), `Crypto-PAn`, TPM 2.0, PQC DR-бэкапы |
| `crates/firewall-config` | Строгая P0+P1 схема конфигурации, YAML guard, атомарное кольцо ревизий и `RevocationOverlayV1` |
| `crates/firewall-netlink` | Pure-Rust Netlink (`nftables`, `rtnetlink`, `ctnetlink`, `TC`, `NFQUEUE`, `WireGuard/ETHTOOL GENL`, `XFRM`, `nflog`/`nftrace`) |
| `crates/firewall-privileged` | Изолированный брокер системных границ (`SO_PEERCRED`, `SCM_RIGHTS`, `PromoteHaNode`, Linux 6.12 `sysctl`, `trace_watchdog`) |
| `crates/firewall-services` | Zero-Shell адаптеры `BIRD 2` (`bird.ctl`), `WireGuard/Rosenpass`, `strongSwan` (`VICI`), `Kea DHCP` и `Multi-WAN SLA Prober` |
| `crates/firewall-l7-guard` | Контур 1 inline IPS (`0` caps): TLS 1.2/1.3, QUIC v1/v2, JA4/JA4S/JA4X, reassembly anti-evasion, bilateral Stream Bypass, Suricata EVE |
| `crates/firewall-ti-ingestor` | Anti-SSRF HTTPS TLS 1.3 загрузчик TI/EDL/STIX/MISP/RPZ/NRD, safe-Rust бинарный `MMDB`, `SuffixRadixSnapshot`/`ArcSwap`, Guardrails |
| `crates/firewall-dns-proxy` | Protective DNS (`UDP/53`, `TCP/53`, `DoT TCP/853`): Raw L1 + Singleflight, Per-VLAN/ZTNA, `NXDOMAIN + EDE 15/17`, `ECH` strip, `dns_snoop_ip` |
| `crates/firewall-ha` | Нативный `Active/Passive` HA (без VRRP): `preempt: false`, witness fencing, кадры `<= 1360 Б`, внешний кэш `conntrack` + `conntrackd` |
| `crates/firewall-agent` | Оркестратор Control Plane, `Barrier-First Saga`, `Multi-Draft` & `Async Four-Eyes (24ч)`, `Signed Posture Feed` & per-node `OpenID SSF` |
| `crates/firewall-api` | Management HTTP/SSE API (`mTLS`, WebAuthn/FIDO2, MFA/TOTP, CSRF, Strict CSP, `Multi-Draft`, `DIAG-04`) |
| `crates/firewall-cli` | CLI-интерфейс (включая P1 `draft`/`ha`/`diag`/`ti`/`telemetry`) и SSH `ForceCommand` диспетчер |
| `crates/firewall-telemetry` | SPSC-очереди, `Split-Path` (`SPLT`), `HeavyKeeper Top-K <= 48 МБ`, `SystemHealthSnapshot`, `204 No Content` OCSF mTLS диод |
| `crates/firewall-diag` | `FilterAst` (без regex/BPF), `HeadersOnly`/`FullPayload` PCAPNG (`DIAG-01`/`DIAG-04`), Anti-SSRF зонды, `Secret Redactor`, Support Bundle |
| `crates/firewall-update` | Проверка манифестов и управление A/B слотами обновлений |
| `ui/gateway-ui` | Статический air-gapped Web UI (TypeScript, `Safety Chrome`, `<canvas>` Live Monitor, 0 внешних URL, 0 Node.js на устройстве) |
| `image/` | Образ Debian 13 (`mkosi`, `repart.d`, `ukify.conf`, hardened `systemd` юниты всех демонов и ядро Linux 6.12 `CONFIG_TCP_AO=y`) |
| `fuzz/` | 12 `cargo-fuzz` целей (5 P0 + 4 P1 + 3 P2: `Bridge DHCP Snooping`, `DPoP/DBSC/CTAP 2.3`, `DNSSEC Recursor`) |
| `ebpf/firewall-ebpf` | Изолированный `#![no_std]` (`MIT OR GPL-2.0-only`) типизированный генератор eBPF ISA/ELF64 (`XDP Early Filter`, `TC EDT`, `TC RTT`, `pwru kfree_skb`) |
| `ebpf/firewall-bpf-sys` | Минимальная аудируемая обёртка (`MIT OR Apache-2.0`) `OwnedFd` над `SYS_bpf (321)` и `mmap RingBuf` (вне `crates/*`) |

---

## Сборка и проверка

```bash
# Форматирование, Clippy (-D warnings), appliance-release, cargo-deny и Zero-Shell линтер
just check

# Юнит-тесты всех 18 крейтов
just test-unit

# Сборка air-gapped Web UI (ui/gateway-ui/dist)
just ui-build

# Linux 6.12 netns оракулы (P0 + P1 Enterprise + P2 Extensions/eBPF)
just test-diff-netns
just test-diff-netns-p1
just test-diff-netns-p2

# Автономные тесты eBPF-крейтов
just test-ebpf

# Все 12 cargo-fuzz smoke-целей (ASan/UBSan)
just fuzz-smoke

# Проверка профилей образа mkosi (dev и release)
just image-summary

# Полный P2 Extensions Release Gate
just release-gate-p2
```

---

## Лицензирование / Licensing

Проект распространяется по модели **двойного лицензирования (Dual Licensing)**: **`AGPL-3.0-only`** ([LICENSE](LICENSE)) и **Commercial / OEM License** ([LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md)). Изолированный eBPF-крейт `ebpf/firewall-ebpf` — двойная лицензия `MIT OR GPL-2.0-only`.

- **Автор / Правообладатель:** Gulaliyev Ilkin Ilyar oglu ([igulaliyev@outlook.com](mailto:igulaliyev@outlook.com), [@igulaliyev](https://github.com/igulaliyev))
- См. [CONTRIBUTING.md](CONTRIBUTING.md) и [CLA.md](CLA.md).
