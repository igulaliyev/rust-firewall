# Оставшиеся задачи, повторный аудит и запуск Web UI (`rust-firewall`)

Дата проверки: `2026-12-06`  
Сравнение текущего рабочего дерева `/home/ilking/rust-firewall` с исходным отчётом [AUDIT_REPORT.md](AUDIT_REPORT.md). **Все 11 критических замечаний приоритета P0 (раздел 2.1–2.4) и все 5 групп приоритета P1/P2 (раздел 2.5) закрыты и покрыты регрессионными тестами.**

---

## 1. Текущее состояние сборки, тестов и Git

### Проверки качества (все пройдены без ошибок)
- `just check` — **OK** (`cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, проверка `appliance-release`, `cargo deny check licenses bans sources`, Zero-Shell линтер [check_zero_shell.py](scripts/check_zero_shell.py)).
- `just test-unit` — **OK** (юнит-тесты всех 18 крейтов workspace).
- `just test-ebpf` — **OK** (`ebpf/firewall-ebpf` и `ebpf/firewall-bpf-sys`, включая тесты `Acquire`-барьеров RingBuf и проверки FD).
- `just ui-build` — **OK** (`tsc --noEmit` + сборка статического бандла `ui/gateway-ui/dist`).
- `just image-summary` — **OK** (`mkosi` профили `dev` и `release`).

### Рабочее дерево Git
- Крупный пакет исправлений по [AUDIT_REPORT.md](AUDIT_REPORT.md) находится в **незакоммиченном состоянии** (`100+` изменённых файлов, новые [webauthn_cbor.rs](crates/firewall-api/src/webauthn_cbor.rs) и [witness.rs](crates/firewall-ha/src/witness.rs), удалён `image/repart.d/30-var.conf`, а также сгенерированный корпус в `fuzz/corpus/`).
- Около **80–85%** исходных замечаний уже закрыто, в том числе:
  - все **5 блокеров образа ОС** (`mkosi.conf`, `SystemCallFilter` с `bpf` и `CAP_SYS_ADMIN`, перенос `30-var.conf` на первый запуск `Encrypt=tpm2`, `/efi` Type #2 UKI слоты, единая схема событий IPS ↔ Telemetry);
  - строгая каноничность внешнего X.509 DER (`x5t#S256` без маллеабельности + проверка leaf SPKI в [pki.rs](crates/firewall-crypto/src/pki.rs));
  - удаление клиентского `fallback_flag` в Step-Up FIDO2 и жёсткая привязка `expected_action_digest`;
  - `AtomicU32` + `Ordering::Acquire` в `RingBufConsumer::drain_records` и fail-closed размеры `PERCPU`-карт в [firewall-bpf-sys/src/lib.rs](ebpf/firewall-bpf-sys/src/lib.rs);
  - дедупликация HTTP-роутера [http_server.rs](crates/firewall-api/src/http_server.rs) через единый `trait ControlPlaneBackend`;
  - оптимизации горячего пути и масштабируемости (zero-alloc разбор `nfqueue`, стековый буфер вердикта, выделенный неблокирующий поток телеметрии, `Vec<u64>` битовая маска `DirectionStream`, 4-поточный `firewall-agent` с `RwLock<CachedAgentSnapshot>` и `spawn_blocking`, именованные сеты зон `@zone_*`, `IpIntervalSet`, батчинг Netlink / `BPF_MAP_*_BATCH`, CSPRNG `SipHash-1-3` + min-heap в `HeavyKeeperTopK`).

---

## 2. Что ещё осталось исправить и доделать

### Приоритет P0 — Безопасность, криптография, Data Plane и изоляция демонов *(все 11/11 закрыты ✅)*

#### 2.1. Аутентификация и Management API (`firewall-api`)
1. ✅ **Выполнено — Полная проверка цепочки `x5c` (`allowed_aaguids`), поддержка `ML-DSA-65` (`-49`) и вынос PBKDF2 из `Mutex`:**
   - В [pki.rs](crates/firewall-crypto/src/pki.rs) реализованы `parse_pem_or_der_cert_bundle`, `verify_x509_cert_validity`, `verify_x509_cert_signed_by_issuer` и `verify_x509_chain_to_trusted_roots` (ECDSA P-256/P-384, Ed25519, RSA SHA-256/384, ML-DSA-65, проверка `BasicConstraints CA`/`pathlen`, `KeyUsage::keyCertSign`, `notBefore`/`notAfter` и запрет самоподписанного leaf `issuer == subject`).
   - В [schema.rs](crates/firewall-config/src/schema.rs) добавлено поле `WebPortalConfig.trusted_attestation_roots`, а в [webauthn_cbor.rs](crates/firewall-api/src/webauthn_cbor.rs) и [auth.rs](crates/firewall-api/src/auth.rs) `verify_packed_x5c_attestation` проверяет полную цепочку `x5c` до доверенных корневых CA (`trusted_attestation_roots` + `/etc/firewall/fido_mds_roots.pem`), требует расширение `id-fido-gen-ce-aaguid` при непустом `allowed_aaguids` и поддерживает постквантовый `ML-DSA-65` (`-49`).
   - В [http_server.rs](crates/firewall-api/src/http_server.rs) `handle_webauthn_register` переведён в `async`, проверяет `rate_limiter.is_blocked` (`429`), выносит 210 000 итераций PBKDF2 в `tokio::task::spawn_blocking` вне `Mutex<ApiServerState>` (`finish_password_totp_reauth_preverified`) и фиксирует неудачи в `rate_limiter`.
2. ✅ **Выполнено — Fail-Closed (`503 Service Unavailable`) на pre-auth маршрутах при сбое `agent.sock`:**
   - В [http_server.rs](crates/firewall-api/src/http_server.rs) маршруты `/api/v1/auth/login`, `/api/v1/auth/webauthn/login` и `/api/v1/auth/webauthn/challenge` возвращают `503 Service Unavailable` при ошибке `backend.fetch_policy_view()` вместо отката к `(None, None)`.
3. ✅ **Выполнено — Изоляция пулов WebAuthn challenge, устранение глобальной блокировки rate-limiter и строгий `Host` allowlist:**
   - В [auth.rs](crates/firewall-api/src/auth.rs) и [http_server.rs](crates/firewall-api/src/http_server.rs) `issue_webauthn_challenge_ext` разделяет аутентифицированный Step-Up пул (`MAX_STEP_UP_CHALLENGES_PER_USER = 16`) и pre-auth пул (`MAX_PREAUTH_CHALLENGES_PER_USER = 64`, `per_bucket_limit = 2`, `per_v6_site_limit = 4`, вытеснение старейшего pre-auth вместо 120-секундной блокировки); неаутентифицированный `action_digest_hex` отклоняется с `403`, а `has_valid_session` сверяет mTLS `bound_x5t_s256`.
   - В [csrf_and_ratelimit.rs](crates/firewall-api/src/csrf_and_ratelimit.rs) удалён глобальный `overflow_lockout_until_sec`, добавлены укрупнённые бакеты `coarse_buckets` (`/24` v4, `/32` v6) и локальное вытеснение ближайшего к истечению бакета без блокировки чистых админских подсетей.
   - В [http_server.rs](crates/firewall-api/src/http_server.rs) при явно заданном `web_portal.expected_origins` исключаются встроенные `firewall.local`/`localhost`/`127.0.0.1`, а отсутствие заголовка `Host` отклоняется (`400`) при явных `expected_origins` или `appliance-release` (и гарантируется в `read_http1_request` для HTTP/1.1).

#### 2.2. DNSSEC-рекурсор (`firewall-dns-proxy`)
4. ✅ **Выполнено — Защита подписанного `NODATA` от реплея соседней записи зоны, защита от циклов `CNAME` и изоляция `@dns_snoop_ip`:**
   - В [recursor.rs](crates/firewall-dns-proxy/src/recursor.rs) `trace_relevant_answer_chain` очищает `clean_answers` от посторонних записей, требует подписанного `NSEC`/`NSEC3` `NODATA`-доказательства при отсутствии релевантного ответа для `(target_qname, qtype)` и возвращает `SERVFAIL` (`EDE 6`, `AD=0`) при циклах или переполнении цепочки `CNAME`.
   - В [dns_wire.rs](crates/firewall-dns-proxy/src/dns_wire.rs) и [proxy_engine.rs](crates/firewall-dns-proxy/src/proxy_engine.rs) добавлена `extract_ips_with_ttl_for_qname`, ограничивающая `rpz-ip` и `@dns_snoop_ip` строго цепочкой `q.qname -> CNAME* -> A/AAAA`.

#### 2.3. Inline IPS (`firewall-l7-guard`)
5. ✅ **Выполнено — Квота Tier 2 (`<= 25%` RAM) и ленивый TTL для `dropped_permanently`:**
   - В [reassembly.rs](crates/firewall-l7-guard/src/reassembly.rs) введён учёт `dropped_bytes` с жёстким порогом `25%` бюджета RAM (`max_dropped_bytes`) на Tier 2, исключающим вытеснение живых Tier 1 рукопожатий, а также `O(log N)` ленивая очистка по TTL (`30с` для Tier 1, `60с` для Tier 0/Tier 2) по `last_seen_unix`.
6. ✅ **Выполнено — Валидация QUIC `Retry` (RFC 9001/9369) и лимит односторонних C2S-пакетов до `ServerHello`:**
   - В [tls_quic_ja4.rs](crates/firewall-l7-guard/src/tls_quic_ja4.rs) и [firewall-l7-guard/src/lib.rs](crates/firewall-l7-guard/src/lib.rs) реализована проверка тега целостности `QUIC Retry` (`parse_and_verify_quic_retry` для v1/v2) с обновлением `quic_initial_dcid` на новый `SCID` и сбросом C2S под повторный `Initial`.
   - До прихода `ServerHello` для C2S UDP-потоков действуют жёсткие лимиты `MAX_PRE_SH_QUIC_C2S_PACKETS = 16`, `MAX_PRE_SH_QUIC_C2S_BYTES = 24_576` и проверка фиксированного бита QUIC.

#### 2.4. Изоляция демонов, TPM 2.0, HA и `sshd`
7. ✅ **Выполнено — Порядок запуска `firewall-privileged.service` после `systemd-tmpfiles-setup.service`:**
   - В [firewall-privileged.service](image/systemd/firewall-privileged.service) добавлены `Wants=systemd-tmpfiles-setup.service`, `After=local-fs.target systemd-tmpfiles-setup.service` и `Before=... firewall-ha.service firewall-dns-proxy.service`.
8. ✅ **Выполнено — Авторизация `floating_vips` по активному `PolicyIr` и строгая валидация `ifname` перед `arp_notify`:**
   - В [p1_ops.rs](crates/firewall-privileged/src/p1_ops.rs) добавлены `is_safe_linux_ifname` и запрет симлинков перед записью `/proc/sys/net/ipv4/conf/{ifname}/arp_notify`.
   - В [ipc.rs](crates/firewall-privileged/src/ipc.rs) `PromoteHaNode`/`DemoteHaNode` при загруженном `st.last_ir` принимают только `floating_vips`, совпадающие с `ir.ha_floating_vips`, и отклоняют произвольные VIP от `_fwha` (`HaRestricted`) при `st.last_ir.is_none()`.
9. ✅ **Выполнено — Верификация TPM 2.0 EK NVRAM-сертификата по корневым CA производителя (`tpm_ek_roots.pem`):**
   - В [hsm.rs](crates/firewall-crypto/src/hsm.rs) и [firewall-agent/src/main.rs](crates/firewall-agent/src/main.rs) добавлены `verify_tpm_ek_cert_against_roots` и `Tpm2Hsm::connect_with_ek_trust`; `open_hsm` загружает `/etc/firewall/tpm_ek_roots.pem` (`FW_TPM_EK_CA_BUNDLE`) и блокирует неподписанный TOFU EK без валидного сертификата, подписанного доверенным CA производителя TPM.
10. ✅ **Выполнено — Закрытие границ привилегий `firewall-dns-proxy`, `_fwcli` и `sshd`:**
    - В [firewall-dns-proxy/Cargo.toml](crates/firewall-dns-proxy/Cargo.toml), [firewall-dns-proxy/src/main.rs](crates/firewall-dns-proxy/src/main.rs) и [Justfile](Justfile) добавлена фича `appliance-release`, закрывающая `FW_ALLOW_CURRENT_EUID` через `#[cfg(not(feature = "appliance-release"))]`.
    - В [ipc_server.rs](crates/firewall-agent/src/ipc_server.rs) удалено `AgentRequest::HaForcePromote` из белого списка `_fwcli`.
    - В [firewall-agent/src/main.rs](crates/firewall-agent/src/main.rs), [saga.rs](crates/firewall-agent/src/saga.rs) и [ipc.rs](crates/firewall-privileged/src/ipc.rs) при холодном OOBE-старте, ошибке загрузки и откате первого кандидата записывается `sshd_config` в режиме `SshMode::Disabled` (`DenyUsers *`), а `reload_master_sshd_safe` останавливает мастер-процесс `sshd` (`SIGTERM`) и завершает активные сессии `sshd`/`sshd-session`/`sshd-auth` при `DenyUsers *`.
11. ✅ **Выполнено — Эксклюзивный `OwnedFd` в `RingBufConsumer::attach` и точный `cpumask_weight` в `firewall-bpf-sys`:**
    - В [ebpf/firewall-bpf-sys/src/lib.rs](ebpf/firewall-bpf-sys/src/lib.rs), [trace_watchdog.rs](crates/firewall-privileged/src/trace_watchdog.rs) и [firewall-privileged/src/main.rs](crates/firewall-privileged/src/main.rs) `RingBufConsumer::attach` принимает эксклюзивный `OwnedFd`, а `parse_cpu_possible_str` вычисляет точное число уникальных возможных CPU (`cpumask_weight <= 65_536`) для разреженных топологий CPU.

---

### Приоритет P1 / P2 — Функциональные баги, сквозная склейка демонов и Web UI *(все 5/5 закрыты ✅)*

1. ✅ **Выполнено — Изоляция событий `pwru`, сквозной `FullPayload` PCAP (`DIAG-04`), выгрузка `.pcapng` и серверный `FilterAst`:**
   - В [trace_watchdog.rs](crates/firewall-privileged/src/trace_watchdog.rs), [ipc.rs](crates/firewall-privileged/src/ipc.rs), [saga.rs](crates/firewall-agent/src/saga.rs), [ipc_server.rs](crates/firewall-agent/src/ipc_server.rs), [firewall-api/src/main.rs](crates/firewall-api/src/main.rs) и [http_server.rs](crates/firewall-api/src/http_server.rs) разделены RPC `DrainPcapFrames` и `DrainDiagTelemetry`: 5-секундный тикер, `GET /api/v1/diag/bundle` и `GET /api/v1/diag/pcap/banner` дренируют только кадры PCAP, не теряя буфер `pwru_events` для `GET /api/v1/diag/pwru`.
   - В [nflog_trace.rs](crates/firewall-netlink/src/nflog_trace.rs) и [ipc.rs](crates/firewall-privileged/src/ipc.rs) поток `fw-nflog-pcap` динамически переключает `NFULA_CFG_MODE` (`copy_range` `128 <-> 16_384` байт) по RPC `SetPcapFullPayload` (подключён к `POST`/`DELETE /api/v1/diag/pcap/full-payload`) с автоматическим возвратом на `128` Б и очисткой буфера по истечении TTL.
   - В [http_server.rs](crates/firewall-api/src/http_server.rs) добавлены `GET /api/v1/diag/pcap/export` (бинарный `.pcapng`) и `POST /api/v1/diag/pcap/frames` (валидация и фильтрация кадров через `FilterAst` и `packet_core::parse_frame`).
2. ✅ **Выполнено — Kea DHCP → DAI в `nftables`, пассивный `NFLOG` group 21 snooper и `kea4-limits.json`:**
   - В [dhcp_snooper.rs](crates/firewall-services/src/dhcp_snooper.rs), [p1_ops.rs](crates/firewall-privileged/src/p1_ops.rs) и [ipc.rs](crates/firewall-privileged/src/ipc.rs) таблица `BridgeBindingTable` вынесена в `SharedDataplaneState.bridge_bindings`, реализована синхронизация дельт `sync_binding_diff_to_nft` и полная ресинхронизация `resync_full_bridge_bindings_to_nft` в `@dai_bindings_v4`/`@ndp_bindings_v6` после `apply_atomic`.
   - Запущен фоновый поток `fw-nflog-dhcp-snoop` на `NFLOG` группе `21` (`BRIDGE_DHCP_SNOOP_NFLOG_GROUP`), принимающий строго `fw-dhcp4-snoop`/`fw-dhcp6-snoop` с доверенных портов `trusted_dhcp` (отбрасывающий `L2_ROGUE_DHCP` и определяющий целевой порт по FDB `/sys/class/net/<bridge>/brforward`), добавлен 10-секундный таймер `prune_expired` и загрузка `/run/firewall-config/kea4-limits.json` в Kea (`apply_kea4_limits_from_file`).
3. ✅ **Выполнено — HA failover (`bird.conf`, sysfs/LACP мониторинг), смена порта без Dual-Bind и `ab_slot_state.json`:**
   - При `PromoteHaNode`/`DemoteHaNode` в [ipc.rs](crates/firewall-privileged/src/ipc.rs) обновляется `ha_standby` и перегенерируется `/run/firewall-config/bird.conf` (`reload_bird_with_ha_role` + `Bird2ControlClient::configure_two_phase`), а в [ipc_server.rs](crates/firewall-agent/src/ipc_server.rs) добавлен 1-секундный вотчер `poll_ha_role_transition` для сквозной синхронизации политик и служб.
   - В [firewall-ha/src/lib.rs](crates/firewall-ha/src/lib.rs) и [firewall-ha/src/main.rs](crates/firewall-ha/src/main.rs) реализована pure-sysfs проверка критичных интерфейсов (`IFF_UP` + `carrier`) и 802.3ad LACP-агрегатов (`ad_aggregator` == `ad_aggregator_id`) в `evaluate_local_node_health`, список интерфейсов и бондов экспортируется агентом в `ha-config.json`.
   - В [saga.rs](crates/firewall-agent/src/saga.rs), [ipc_server.rs](crates/firewall-agent/src/ipc_server.rs) и [http_server.rs](crates/firewall-api/src/http_server.rs) реализована перепривязка основного порта `rebind_primary_for_state` при `dual_port_during_commit_confirm: false` во всех путях (`stage`, `drafts/approve`, `four-eyes/approve`, `confirm`, `rollback`, CLI `apply`).
   - В [slot_manager.rs](crates/firewall-update/src/slot_manager.rs) права `ab_slot_state.json` изменены на `0644`, а `AgentSnapshot` и `GET /api/v1/status` пробрасывают актуальный `BootSlotState` напрямую из `firewall-agent`.
4. ✅ **Выполнено — Сквозная интеграция сервисов P1/P2:**
   - **WireGuard / Rosenpass:** добавлены in-place ротация `WgDeviceNetlinkSpec.replace_peers = false` ([genl_wireguard_ethtool.rs](crates/firewall-netlink/src/genl_wireguard_ethtool.rs)), генератор `rosenpass-<ifname>.toml` ([wireguard_rosenpass.rs](crates/firewall-services/src/wireguard_rosenpass.rs)), 10-секундный SHA-256 вотчер `poll_rosenpass_psk_rotations` в [ipc_server.rs](crates/firewall-agent/src/ipc_server.rs), пакет `rosenpass` и юнит [firewall-rosenpass@.service](image/systemd/firewall-rosenpass@.service).
   - **TC QoS / RTT / Mirroring:** реализованы IFB (`IFF_UP`) + `cake`/`htb` + `load_tc_ingress_policer_prog` для `ingress_kbps`, фоновый `RingBufConsumer` для `fw_tc_rtt` (дренаж в `EbpfRttTracker` каждую секунду) и уникальные приоритеты `200..=249` для множественных `MirrorSessionConfig` ([tc_netlink.rs](crates/firewall-netlink/src/tc_netlink.rs), [p1_ops.rs](crates/firewall-privileged/src/p1_ops.rs), [ipc.rs](crates/firewall-privileged/src/ipc.rs)).
   - **Threat Intelligence:** добавлены `mmdb_path`/`blocked_countries` в [p1_schema.rs](crates/firewall-config/src/p1_schema.rs), поддержка `EdlAllow`, `Ja4Sslbl` (`/run/firewall-ti/ja4.json` + hot-reload в `firewall-l7-guard`) и `.rpz-ip`, индивидуальные per-feed пороги `max_delta_percent`/`cold_start_bypass_delta` и `update_global_config` с сохранением `lkg_by_feed` ([firewall-ti-ingestor](crates/firewall-ti-ingestor/src/main.rs)).
   - **DNS Proxy:** в [proxy_engine.rs](crates/firewall-dns-proxy/src/proxy_engine.rs) и [firewall-dns-proxy/src/main.rs](crates/firewall-dns-proxy/src/main.rs) реализованы hot-reload catch-all профилей (`source_cidrs: []`), `recursor_engine` и `/run/firewall-ti/cidrs.json` (`IpIntervalSet` в `rpz-ip`), wildcard-сопоставление `@dns_snoop_ip` (`domain_matches_snoop_pattern`) и полностью асинхронный `SnoopSink` поверх `tokio::net::UnixStream`.
   - **Подключённые клиенты и фиксы:** `StrongSwanViciClient` + схема `IpsecConfig` + `filter_input` UDP 500/4500 & ESP 50 + [strongswan-starter hardening](image/systemd/strongswan-starter.service.d/hardening.conf); OpenID SSF HTTPS poll (`post_json_https_anti_ssrf`) и push-приёмник `POST /api/v1/ssf/events` с немедленным отзывом сессий и SSE; Multi-WAN изолированный ICMP-зонд (`probe_wan_icmp_isolated`) и индивидуальные `interval_ms`; адаптеры [chrony.rs](crates/firewall-services/src/chrony.rs) (+ [chrony hardening](image/systemd/chrony.service.d/hardening.conf)), [ipv6_ra.rs](crates/firewall-services/src/ipv6_ra.rs) и [dhcp_relay.rs](crates/firewall-services/src/dhcp_relay.rs); асинхронный `icmp_ping_unprivileged_async` ([probe.rs](crates/firewall-diag/src/probe.rs)); корректное освобождение NFQUEUE FD при сужении диапазона или отключении IPS (`send_nfqueue_desired_sync` + `recv_packet_interruptible`/`unbind_queue` в [nfqueue.rs](crates/firewall-netlink/src/nfqueue.rs) и [firewall-l7-guard/src/main.rs](crates/firewall-l7-guard/src/main.rs)).
5. ✅ **Выполнено — Web UI ([app.ts](ui/gateway-ui/src/app.ts), [index.html](ui/gateway-ui/public/index.html), [styles.css](ui/gateway-ui/public/styles.css)) и лаб-скрипт:**
   - Добавлен эндпоинт `GET /api/v1/runtime/status` (недеструктивный снимок Multi-WAN, BIRD 2, Kea/DAI, XDP, TC RTT, IPS, Posture/SSF, TI `status.json`, HA `status.json`) и `POST /api/v1/auth/mtls/issue` (`Permission::ManageAuth`, защита от Standby Read-Only, выдача PEM и обновление `has_client_cert`).
   - В Web UI (строго без `.innerHTML` и inline `style=`) добавлены вкладка управления администраторами и выпуска/скачивания клиентских mTLS-сертификатов, управление `pwru`, скачивание `.pcapng`, серверная фильтрация `Filter AST` (`POST /api/v1/diag/pcap/frames`) и живые таблицы состояния на вкладках `routing`, `security`, `ha` и `p2`.
   - Реализованы WebCrypto `ES256` RFC 9449 `DPoP` (`Authorization: DPoP <csrf_token>` + постоянное по времени сравнение в `enforce_p2_dbsc_and_dpop`), W3C `DBSC` регистрация и `fetch`+`ReadableStream` SSE-клиент (вместо `EventSource`), полностью совместимые с `dpop_p2_mode: "required"`.
   - Исправлены имена veth-интерфейсов в функции `cleanup()` скрипта [lab/setup_netns_p0.sh](lab/setup_netns_p0.sh).

---

## 3. Как запустить проект и открыть веб-страницу (`gateway-ui`)

Фронтенд ([ui/gateway-ui](ui/gateway-ui/package.json)) собирается в статический бандл `ui/gateway-ui/dist` (0 байт Node.js в рантайме) и раздаётся напрямую демоном `firewall-api`. Для работы `firewall-api` требуется запущенный `firewall-agent`.

> **Важно:** открывайте консоль по HTTPS:
> - напрямую по локальной сети без SSH-туннеля: **`https://<IP_СЕРВЕРА>:8443`** (например, `https://192.168.1.71:8443` — работает при запуске через `just dev-up`, где `firewall-api` слушает `[::]:8443` и автоматически добавляет LAN IP в `FW_DEV_EXTRA_ORIGINS`), **либо**
> - локально / через SSH-туннель (`ssh -L 8443:127.0.0.1:8443 ...`): **`https://localhost:8443`** (нужен для WebAuthn/FIDO2 по доменному имени `localhost`);
> - не используйте `http://` — сессионная кука `__Host-session; Secure` и браузерный WebCrypto (`crypto.subtle`) работают только по HTTPS.

### Автоматический запуск в 1 команду + автозапуск при входе/перезагрузке (рекомендуется)

Скрипт [scripts/dev_stack.sh](scripts/dev_stack.sh) сам собирает Web UI и dev-бинари (если отсутствуют), хранит состояние постоянно в `~/.local/state/rust-firewall-dev` (переживает перезагрузку и мигрирует OOBE/TOTP/TLS из `/tmp/fw-dev`), поднимает все 3 демона (`firewall-agent`, `firewall-agent --telemetry`, `firewall-api`) и при наличии `systemd --user` включает автозапуск (`rust-firewall-dev.target`):

```bash
cd /home/ilking/rust-firewall
just dev-up            # запустить стек и включить автозапуск systemd --user
just dev-status        # проверить статус сервисов, HTTPS и OOBE-токен
just dev-rebuild       # пересобрать UI + бинарники и перезапустить стек
just dev-logs          # посмотреть логи демонов
just dev-down          # остановить стек
just dev-autostart-off # отключить автозапуск и удалить user-юниты
```

---

### Ручной запуск (справочно)

#### Шаг 1. Сборка Web UI и бинарников (с программной эмуляцией TPM `dev-mock-hsm`)

```bash
cd /home/ilking/rust-firewall
just ui-build
CARGO_NET_OFFLINE=true cargo build -p firewall-agent -p firewall-api --features firewall-agent/dev-mock-hsm
```

*(Если на машине есть аппаратный `/dev/tpmrm0` и права на него, `--features firewall-agent/dev-mock-hsm` не обязателен; при наличии доступа к сети флаг `CARGO_NET_OFFLINE=true` можно убрать.)*

### Шаг 2. Подготовка каталогов и запуск демонов (без `root`)

**Терминал 1 — `firewall-agent`:**
```bash
mkdir -p /tmp/fw-dev/state /tmp/fw-dev/api-state /tmp/fw-dev/run

FW_DEV_MOCK_DATAPLANE=1 \
FW_STATE_DIR=/tmp/fw-dev/state \
FW_AGENT_SOCK=/tmp/fw-dev/run/agent.sock \
FW_PRIVILEGED_SOCK=/tmp/fw-dev/run/privileged.sock \
FW_SSHD_RUNTIME_DIR=/tmp/fw-dev/run/sshd \
/home/ilking/rust-firewall/target/debug/firewall-agent
```

*(Переменная `FW_DEV_MOCK_DATAPLANE=1` работает только при сборке с `--features firewall-agent/dev-mock-hsm`, полностью вырезана из `appliance-release` и позволяет тестировать Commit-Confirm, откат и визуальные правки политики локально без `root` и `firewall-privileged`.)*

**Терминал 2 — `firewall-api` (API + статика Web UI):**
```bash
FW_STATE_DIR=/tmp/fw-dev/state \
FW_API_STATE_DIR=/tmp/fw-dev/api-state \
FW_AGENT_SOCK=/tmp/fw-dev/run/agent.sock \
FW_API_MTLS_SOCK=/tmp/fw-dev/run/api-mtls.sock \
FW_BOOTSTRAP_TOKEN_PATH=/tmp/fw-dev/run/bootstrap.token \
FW_TELEMETRY_METRICS=/tmp/fw-dev/run/metrics.json \
FW_UI_DIST_DIR=/home/ilking/rust-firewall/ui/gateway-ui/dist \
FW_API_LISTEN=127.0.0.1:8443 \
/home/ilking/rust-firewall/target/debug/firewall-api
```

**Терминал 3 *(опционально)* — RAM-коллектор телеметрии для живого графика Live Monitor:**
```bash
FW_TELEMETRY_SOCK=/tmp/fw-dev/run/l7-guard.sock \
FW_TELEMETRY_METRICS=/tmp/fw-dev/run/metrics.json \
/home/ilking/rust-firewall/target/debug/firewall-agent --telemetry
```

### Шаг 3. Открытие веб-страницы и первичный вход (OOBE Bootstrap + TOTP)

1. Прочитайте одноразовый токен инициализации:
   ```bash
   cat /tmp/fw-dev/run/bootstrap.token
   ```
2. Откройте в браузере **`https://localhost:8443`** и примите исключение для локального самоподписанного TLS-сертификата.
   - Если проект запущен на удалённом сервере/ВМ, пробросьте порт с локального компьютера по SSH:
     ```bash
     ssh -L 8443:127.0.0.1:8443 ilking@<IP_СЕРВЕРА>
     ```
     и откройте **`https://localhost:8443`** в своём браузере.
3. В левой форме **«OOBE Bootstrap»** введите токен из `bootstrap.token`, задайте пароль администратора (минимум **12 символов**) и нажмите **«Инициализировать узел»**.
4. Под формой отобразится `TOTP секрет` (в формате Base32). Добавьте его в приложение-аутентификатор (Google Authenticator, Aegis, KeePassXC и т.п. — либо сгенерируйте код командой `oathtool --totp -b <SECRET>`) и войдите в правой форме под `admin`, вашим паролем и 6-значным TOTP-кодом.
