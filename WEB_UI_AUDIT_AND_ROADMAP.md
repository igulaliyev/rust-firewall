# Аудит Web UI (`gateway-ui`), разрыв с бэкендом и дорожная карта развития (`rust-firewall`)

Дата аудита: `2026-12-06`  
Охват: `ui/gateway-ui/` (`app.ts`, `state.ts`, `dom.ts`, `crypto_api.ts`, `presets.ts`, `types.ts`, `views/*`, `public/index.html`, `public/styles.css`) в сопоставлении с `crates/firewall-api/`, `crates/firewall-config/`, `crates/firewall-netlink/`, `crates/firewall-services/`, `crates/firewall-update/`, `crates/firewall-diag/`, `crates/firewall-privileged/`, `crates/firewall-agent/` и `crates/policy-core/`.

---

## Краткий вердикт

Инженерная база `rust-firewall` (ядро данных, криптография, Netlink, eBPF, TPM 2.0, HA, DNSSEC, PQC-бэкапы) проработана на высоком уровне, **но слой веб-интерфейса (`ui/gateway-ui`) сейчас значительно отстаёт от бэкенда** и местами откровенно не доведён до боевого состояния. Ощущение «сырости», заглушек и неработающих кнопок вызвано пятью системными причинами:

1. **Архитектурный баг полного пересоздания DOM (`notifyState() -> clearEl(root)`)**: любое фоновое обновление (SSE, 5-секундный поллинг, клик по тумблеру) уничтожает активную вкладку, сбрасывает фокус ввода, стирает несохранённые поля форм и **мгновенно удаляет одноразовые секреты и кнопки скачивания** (mTLS-ключи и TOTP новых админов).
2. **Глобальный сброс `disabled` и сломанные защитные сценарии**: строка `btn.disabled = readOnly` принудительно разблокирует все кнопки `.mutating-btn` на активном узле (вызывая `TypeError`-краш при сортировке правил и ломая запрет удаления используемых объектов), а Four-Eyes (2-of-N) разделён на два несовместимых хранилища.
3. **«Чёрные дыры» CRUD (Write-Only)**: ряд сущностей (`OSPF Areas`, `BFD`, `RPKI`, `Prefix Lists`, `DNSSEC DS Anchors`, `management_auth.users`, `Bridge static_bindings`) можно только добавить кнопкой `+`, но **нигде нельзя просмотреть, отредактировать или удалить**.
4. **Заглушки, рассинхрон JSON-DTO и показ черновика вместо живого состояния**: дашборд рисует локальный шаблон `workingConfig` вместо реальной политики ядра, а ряд таблиц (`Support Bundle`, `pwru`, `Kea DHCP Leases`, `Packet Simulator`, `BootSlotState`) читает несуществующие поля ответов Rust API.
5. **Нераскрытый потенциал готового бэкенда**: `Conntrack dump/kill`, `A/B Firmware UKI SlotManager`, `DR Backup Verify/Restore`, `nftrace`, `CryptoShred`, `bird_protocols`, `tc_rtt_samples` и `ti_status` уже реализованы в Rust-крейтах, но не выведены или не доподключены в UI.

> **Важное правило проекта (English-Only & Strict CSP):** сам веб-интерфейс в `ui/gateway-ui/` (весь UI-текст, метки, тосты, плейсхолдеры, атрибуты HTML, комментарии) **должен оставаться строго на английском языке**, без `.innerHTML`, inline-стилей и внешних URL — инварианты автоматически проверяются при сборке `just ui-build` скриптом [bundle_assets.mjs](ui/gateway-ui/scripts/bundle_assets.mjs).

---

## 1. Критические баги кнопок, падения UI, потеря состояния и обходы защит

### 1.1. Глобальный `btn.disabled = readOnly` ломает все логические блокировки и роняет UI
- **Источник:** [app.ts](ui/gateway-ui/src/app.ts#L817-L819) после рендера активной вкладки выполняет:
  ```ts
  document.querySelectorAll<HTMLButtonElement>(".mutating-btn").forEach((btn) => {
    btn.disabled = readOnly;
  });
  ```
- Когда узел находится в состоянии `Active` (`readOnly === false`), **все кнопки `.mutating-btn` принудительно разблокируются**, полностью затирая локальные атрибуты `disabled`:
  - **Краш (`TypeError`) на 1-м и последнем правиле фаервола:** в [policy_routing.ts](ui/gateway-ui/src/views/policy_routing.ts#L590-L620) кнопки `Move up` (`disabled: realIdx === 0`) и `Move down` (`disabled: realIdx === rules.length - 1`) разблокируются; обработчики `onClick` не проверяют границы массива, записывая `undefined` (`rules[-1]` или `rules[len]`) в массив правил и мгновенно роняя `renderPolicyView` (`TypeError: Cannot read properties of undefined`).
  - **Обход защиты удаления используемых объектов (`in_use`):** в [network_objects.ts](ui/gateway-ui/src/views/network_objects.ts#L1598-L1606), [network_objects.ts](ui/gateway-ui/src/views/network_objects.ts#L1655) и [network_objects.ts](ui/gateway-ui/src/views/network_objects.ts#L1870) защита `disabled: useCount > 0` обнуляется, а в `onClick` нет проверки `if (useCount > 0) return;` — клик по корзине удаляет адреса, сервисы и группы, на которые ссылаются правила.
  - **Обход защиты на Port Mirroring `+ Session`:** [policy_routing.ts](ui/gateway-ui/src/views/policy_routing.ts#L1801) разблокирует кнопку при `destinations.length === 0`, открывая модалку с пустым `destSel`, где Save молча возвращает `false` без тоста.
  - **Обход блокировок в Drafts / Four-Eyes / Users:** в [ops_system.ts](ui/gateway-ui/src/views/ops_system.ts#L1611), [ops_system.ts](ui/gateway-ui/src/views/ops_system.ts#L1629), [ops_system.ts](ui/gateway-ui/src/views/ops_system.ts#L1693) и [ops_system.ts](ui/gateway-ui/src/views/ops_system.ts#L1863) снимаются блокировки на замороженные черновики, самоаппрув и удаление собственной учётной записи.
- **Игнорирование ролей RBAC (`read_only` / `security_auditor`) и тумблеров:** [app.ts](ui/gateway-ui/src/app.ts#L651) проверяет только `isStandbyReadOnly()`, оставляя все мутирующие кнопки доступными для `read_only` и `security_auditor` ([types.ts](ui/gateway-ui/src/types.ts#L296-L297)), а тумблеры (`toggleSwitch`) вообще не отключаются в режиме Standby Read-Only.
- **Нет стиля `.icon-btn:disabled`:** в [styles.css](ui/gateway-ui/public/styles.css#L1173-L1197) (в отличие от `.btn:disabled` на строках `1084-1087`) отключённые иконки-кнопки визуально выглядят полностью активными (`opacity: 1; cursor: pointer`).

### 1.2. Архитектурный баг полного ререндера (`notifyState() -> clearEl(root)`)
Каждый вызов `mutateConfig()` ([state.ts](ui/gateway-ui/src/state.ts#L171-L175)) и каждого `refresh*()` ([app.ts](ui/gateway-ui/src/app.ts#L164-L311)), включая события SSE ([app.ts](ui/gateway-ui/src/app.ts#L849-L858), где один ивент запускает 3 вызова `notifyState()`) и 5-секундный таймер ([app.ts](ui/gateway-ui/src/app.ts#L864-L879)), вызывает `renderChromeAndWorkspace()` ([app.ts](ui/gateway-ui/src/app.ts#L645-L820)), который делает `clearEl(root)` всей активной вкладки. Последствия:

1. **Поиск по правилам сбрасывает фокус после 1 символа:** в [policy_routing.ts](ui/gateway-ui/src/views/policy_routing.ts#L520-L524) `searchIn` на каждый `input` вызывает `notifyState()` -> `clearEl(root)`, уничтожая сам `<input>` и теряя фокус и позицию курсора.
2. **Невозможно скачать выпущенный mTLS-сертификат и приватный ключ (`.crt`/`.key`):** в [ops_system.ts](ui/gateway-ui/src/views/ops_system.ts#L1844-L1855) нажатие `Issue mTLS` рендерит кнопки скачивания в локальный `mtlsArea` (строка `1848`), а на строке `1850` сразу вызывает `await actions.refreshUsers()` -> `notifyState()` -> `clearEl(root)` (~5 мс). Поскольку сервер не хранит эфемерный приватный ключ (`Zeroizing<String>`), ключ теряется навсегда.
3. **Мгновенно уничтожается одноразовый TOTP-секрет нового администратора:** в [ops_system.ts](ui/gateway-ui/src/views/ops_system.ts#L1893-L1922) `POST /api/v1/auth/users` возвращает `totp_secret_base32`, `otpauth_uri` и `client_cert` ([http_server.rs](crates/firewall-api/src/http_server.rs#L6359-L6369)). UI складывает сырой JSON в `userOut` (игнорируя поля TOTP при разборе) и сразу вызывает `await actions.refreshUsers()` на строке `1913`, стирая и `userOut`, и `mtlsArea`. Новый админ не может получить свой TOTP-секрет и войти в систему.
4. **Мгновенно стираются результаты `HA Force-Promote` и `Propose Four-Eyes`:** в [security_vpn.ts](ui/gateway-ui/src/views/security_vpn.ts#L1047-L1050) `promoOut` стирается через `await onAfterAction()`, а в [ops_system.ts](ui/gateway-ui/src/views/ops_system.ts#L1612-L1619) `diffOut` стирается через `await actions.refreshDrafts()`.
5. **Фильтр `Live Decisions` очищается при применении и сбрасывается каждые 5 секунд:** в [ops_system.ts](ui/gateway-ui/src/views/ops_system.ts#L292-L354) поля `astSrc`/`astDst`/`astPort`/`astSni` локальны и обнуляются на каждом рендере (при клике `Apply Filter AST` все 4 поля очищаются, кнопки `Clear Filter` нет). Раз в 5 секунд `monitorPollTimer` ([app.ts](ui/gateway-ui/src/app.ts#L872-L878)) вызывает `refreshDecisions()` с фильтром `null`, стирая вводимый фильтр и перезаписывая таблицу нефильтрованными событиями.
6. **Переключение тумблеров и фоновый SSE/поллинг стирают несохранённый ввод в инлайн-формах:**
   - [network_objects.ts](ui/gateway-ui/src/views/network_objects.ts#L1041-L1085) (`nf_flowtable`, `DHCP Relay`);
   - [policy_routing.ts](ui/gateway-ui/src/views/policy_routing.ts#L1451-L1494) (`BIRD 2`);
   - [security_vpn.ts](ui/gateway-ui/src/views/security_vpn.ts#L217-L221) (`IPS`), [security_vpn.ts](ui/gateway-ui/src/views/security_vpn.ts#L403) (`DNS Proxy`, при этом `qminSw`/`x20Sw`/`dnssecSw` на строках `413-415` работают иначе и не автосохраняют), [security_vpn.ts](ui/gateway-ui/src/views/security_vpn.ts#L524-L527) (`eBPF`), [security_vpn.ts](ui/gateway-ui/src/views/security_vpn.ts#L573) (`XDR Posture`), [security_vpn.ts](ui/gateway-ui/src/views/security_vpn.ts#L835) (`IPsec`), [security_vpn.ts](ui/gateway-ui/src/views/security_vpn.ts#L938-L939) (`HA`);
   - [ops_system.ts](ui/gateway-ui/src/views/ops_system.ts#L1334) (`NTP`), [ops_system.ts](ui/gateway-ui/src/views/ops_system.ts#L1365-L1366) (`Telemetry`), [ops_system.ts](ui/gateway-ui/src/views/ops_system.ts#L2110) (`Backup`).

### 1.3. Разорванный механизм Four-Eyes (2-of-N) — заявки уходят в «чёрную дыру»
- Бэкенд поддерживает **два несовместимых хранилища** заявок Four-Eyes:
  - **Store A** (`AuthManager.four_eyes_proposals` в RAM, [auth.rs](crates/firewall-api/src/auth.rs#L351)): принимает `POST /api/v1/policy/four-eyes/propose` ([http_server.rs](crates/firewall-api/src/http_server.rs#L5318-L5349)), подтверждается через `POST /api/v1/policy/four-eyes/approve` ([http_server.rs](crates/firewall-api/src/http_server.rs#L5350-L5429)) и **не имеет `GET`-эндпоинта списка**.
  - **Store B** (`MultiDraftStore` в `firewall-agent`): отдаётся по `GET /api/v1/drafts` ([http_server.rs](crates/firewall-api/src/http_server.rs#L5058-L5071)), создаётся через `POST /api/v1/drafts/propose` (`5115`), подтверждается через `POST /api/v1/drafts/approve` (`5137`).
- При включённом Four-Eyes главная кнопка `Apply (Commit-Confirm)` ([app.ts](ui/gateway-ui/src/app.ts#L468-L481)) отправляет заявку в **Store A** (`/api/v1/policy/four-eyes/propose`), а затем обновляет **Store B** (`refreshDrafts()`). Очередь утверждения в [ops_system.ts](ui/gateway-ui/src/views/ops_system.ts#L1660-L1713) показывает только Store B и никогда не вызывает `/api/v1/policy/four-eyes/approve` — **второй администратор никогда не увидит и не сможет одобрить такую заявку**.
- Дополнительно `needFourEyes` ([app.ts](ui/gateway-ui/src/app.ts#L394)) проверяет `appState.activePolicy?.four_eyes_required` вместо `appState.fourEyesActive` ([app.ts](ui/gateway-ui/src/app.ts#L237)): сразу после создания второго админа попытка `Apply` бьёт в `/api/v1/policy/stage` и получает `403`.

### 1.4. Перезагрузка страницы (`F5`) убивает сессию DPoP/DBSC и стирает работу
- **Разрыв сессии DPoP/DBSC после `F5`:** `csrfToken`, `dpopMode` и `dbscMode` сохраняются в `sessionStorage`, но ключевая пара `p2KeyPairPromise` ([crypto_api.ts](ui/gateway-ui/src/crypto_api.ts#L30-L35), [crypto_api.ts](ui/gateway-ui/src/crypto_api.ts#L109-L131)) живёт только в оперативной памяти JS (не в `IndexedDB`). После обновления страницы генерируется новая пара P-256 с другим RFC 7638 `jkt`, и `verify_dpop_proof` ([p2_auth.rs](crates/firewall-api/src/p2_auth.rs#L325-L329)) отвечает `401`, выбрасывая администратора на экран входа. Эндпоинт `POST /api/v1/auth/dbsc/refresh` ([http_server.rs](crates/firewall-api/src/http_server.rs#L3250-L3291)) в `crypto_api.ts` вообще не реализован.
- **Потеря черновика без предупреждения:** `workingConfig` и привязка `loadedDraftId`/`loadedDraftEtag` хранятся только в памяти; обработчика `beforeunload` при `getChangedSections().length > 0` нет ([app.ts](ui/gateway-ui/src/app.ts#L992-L1008)).
- **Сброс навигации:** отсутствует URL hash-роутинг (`#/policy/rules`) — `F5` всегда перебрасывает на `dashboard` ([app.ts](ui/gateway-ui/src/app.ts#L135-L138)).
- **Затирание правок на `Rev #0`:** в [app.ts](ui/gateway-ui/src/app.ts#L183-L190) флаг `hadChanges` требует `appState.serverBaseConfig !== null`; до первого коммита любой вызов `refreshActivePolicy(false)` перезаписывает правки пользователя шаблоном `createStarterBranchConfig()`.

### 1.5. Другие сломанные элементы управления и риски безопасности/валидации
- **ОПАСНЫЙ БАГ ПОРТОВ (`parsePortRanges` -> «разрешить ВСЕ порты»):** в [dom.ts](ui/gateway-ui/src/dom.ts#L509-L527) ввод некорректного диапазона (`8080-8000`, `70000`, `https`) в Service или Rule ([network_objects.ts](ui/gateway-ui/src/views/network_objects.ts#L1459-L1460), [policy_routing.ts](ui/gateway-ui/src/views/policy_routing.ts#L290)) молча возвращает `[]` без ошибки, превращая ограничение TCP/UDP-портов в **`ANY` (все порты)**.
- **Фальшивый зелёный «Успех» при сбое DBSC:** `completeDbscRegistration()` ([crypto_api.ts](ui/gateway-ui/src/crypto_api.ts#L180-L200)) не проверяет `regRes.ok` и возвращает текст ошибки как обычную строку, а [ops_system.ts](ui/gateway-ui/src/views/ops_system.ts#L1960-L1968) всегда показывает зелёный тост `"W3C DBSC binding completed"` даже при `401`/`403`.
- **Инвертированная логика Step-Up в `registerWebAuthnKey()`:** в [crypto_api.ts](ui/gateway-ui/src/crypto_api.ts#L253-L317) и [ops_system.ts](ui/gateway-ui/src/views/ops_system.ts#L1927-L1954) всегда показаны поля пароля/TOTP: если админ с уже привязанным FIDO2-ключом заполнит их для добавления 2-го ключа, клиент пропустит `step_up_assertion` и получит `403` от [http_server.rs](crates/firewall-api/src/http_server.rs#L6043-L6068); при 0 ключах и пустых полях запускается обречённый WebAuthn-попап. Также безусловно запрашивается COSE `alg: -49` (`ML-DSA-65`) на строке `287` даже при выключенном `ctap23_mldsa65_enabled`, а в `performWebAuthnAssertion` (`232-239`) отсутствует `allowCredentials` (ломает non-discoverable ключи).
- **Поле `VRF for NTP` нельзя сохранить:** `ntpVrfIn` ([ops_system.ts](ui/gateway-ui/src/views/ops_system.ts#L1335), [ops_system.ts](ui/gateway-ui/src/views/ops_system.ts#L1379)) не имеет ни `onChange`, ни кнопки Save — его значение читается только как побочный эффект добавления нового NTP-сервера (`line 1354`).
- **Кнопка `Discard` на `Rev #0` не работает:** `diffConfigSections` ([presets.ts](ui/gateway-ui/src/presets.ts#L699)) при `serverBaseConfig === null` всегда возвращает `["initial_policy"]`, поэтому `Discard` ([app.ts](ui/gateway-ui/src/app.ts#L702), [app.ts](ui/gateway-ui/src/app.ts#L713), [app.ts](ui/gateway-ui/src/app.ts#L1235-L1238)) висит постоянно и ничего не сбрасывает.
- **Мёртвый фильтр PCAP `SNI Suffix`:** [ops_system.ts](ui/gateway-ui/src/views/ops_system.ts#L878), [ops_system.ts](ui/gateway-ui/src/views/ops_system.ts#L941) отправляет `{ op: "sni_suffix", suffix }`, но бэкенд `extract_meta_from_eth_frame` ([http_server.rs](crates/firewall-api/src/http_server.rs#L2508-L2546)) парсит только L3/L4 и всегда оставляет `meta.sni = None` — фильтр всегда возвращает `0` кадров, а реально работающие `dst_cidr`, `l4_proto`, `src_port` в форме отсутствуют.
- **Сломанная кнопка `Pin Statically -> Draft` в Kea DHCP Leases:** [network_objects.ts](ui/gateway-ui/src/views/network_objects.ts#L1335-L1366) вслепую привязывает MAC/IP к `bridge_profiles[0]` и `bp.ports[0]?.name ?? bp.bridge` (даже к uplink-порту; при пустых `ports` падает на валидации `p2_validation.rs:182`) и **не создаёт** DHCP-резервацию Kea, несмотря на описание в Command Palette ([app.ts](ui/gateway-ui/src/app.ts#L589)).
- **Ошибки генератора `Rule -> Draft` из Live Decisions:** [ops_system.ts](ui/gateway-ui/src/views/ops_system.ts#L426-L447) хардкодит зоны `lan -> wan`, создаёт дублирующиеся `ruleId` при повторном клике и мапит все протоколы кроме `17/1/58` (включая `SCTP/GRE/ESP/AH`) в `"tcp"`.
- **Хардкод префикса `age1pq1` в экспорте бэкапа:** [ops_system.ts](ui/gateway-ui/src/views/ops_system.ts#L2150) блокирует ключи без `age1pq1` даже при выключенном тумблере `pqc_recipients_only` (`line 2110`) и принимает только одного получателя.
- **Порча нулевых значений через `Number.parseInt(...) || fallback`:**
  - `max_https_redirects = 0` молча сохраняется как `3` ([security_vpn.ts](ui/gateway-ui/src/views/security_vpn.ts#L356));
  - `nfqueue` `0` молча превращается в `3`/`4`/`7` ([security_vpn.ts](ui/gateway-ui/src/views/security_vpn.ts#L268-L269));
  - `key_tag = 0` молча сохраняется как `20326` ([security_vpn.ts](ui/gateway-ui/src/views/security_vpn.ts#L473)).
- **Молчаливый `return false` без объяснения ошибок в 20+ модалках:** [app.ts](ui/gateway-ui/src/app.ts#L354), [network_objects.ts](ui/gateway-ui/src/views/network_objects.ts#L454) (`537`, `591`, `1118`, `1336`, `1409`, `1455`, `1508`, `1675`, `1693`, `1754`, `1777`), [policy_routing.ts](ui/gateway-ui/src/views/policy_routing.ts#L374) (`441`, `814`, `839`, `943`, `1002`, `1066`, `1141`, `1541`, `1565`, `1593`, `1662`, `1762`, `1779`).
- **Другие дефекты управления:**
  - `openEmergencyRevoke` прокинут в [dashboard.ts](ui/gateway-ui/src/views/dashboard.ts#L14), но нигде не вызывается (карточка `"Revocations & Quarantine"` на `243-249` некликабельна).
  - `openReviewApplyModal` ([app.ts](ui/gateway-ui/src/app.ts#L404-L465)) позволяет нажать `Submit` даже при `!rep.valid`.
  - Пароль `#login-pass`, `#login-totp` и `#auth-msg` не очищаются при входе и при `Sign Out` ([app.ts](ui/gateway-ui/src/app.ts#L931-L961), [app.ts](ui/gateway-ui/src/app.ts#L1137-L1186)).
  - Асинхронные кнопки в [ops_system.ts](ui/gateway-ui/src/views/ops_system.ts#L682) (`786`, `894`, `929`, `1000`, `1049`, `1067`, `1081`, `1149`, `1580`, `1594`, `1607`, `1689`, `1840`, `1889`, `1939`, `1956`, `2144`) не блокируются на время запроса (возможны двойные отправки).
  - Кнопки загрузки пресетов на дашборде ([dashboard.ts](ui/gateway-ui/src/views/dashboard.ts#L109-L148)) и `"Load to Editor"` в ревизиях ([ops_system.ts](ui/gateway-ui/src/views/ops_system.ts#L1483)) перезаписывают текущую работу без подтверждения; локальные правки `mutateConfig()` показывают вводящий в заблуждение тост `"saved"` вместо `"saved to candidate (unapplied)"`.

### 1.6. «Ловушки валидации» — настройки UI, которые всегда валят компиляцию `policy-ir`
- **Зона `"any"` в правилах ACL:** [policy_routing.ts](ui/gateway-ui/src/views/policy_routing.ts#L95-L98) и `149-150` предлагают `"any"` для Ingress/Egress Zone — компилятор `nat_and_rules.rs:150-163` не поддерживает wildcard и всегда падает с `ErrZoneNotFound`.
- **`mirror_vlan` (RSPAN) и `erspan` в Port Mirroring:** [policy_routing.ts](ui/gateway-ui/src/views/policy_routing.ts#L1745-L1763) позволяет выбрать эти типы, но хардкодит `parent: null, vlan_id: null, erspan: null` — всегда падает с `ErrMirrorLoopOrForbidden` (`routing_and_qos.rs:571-592`).
- **Интерактивные тумблеры на инвариантах безопасности:** снятие `default_intra_zone_deny` ([network_objects.ts](ui/gateway-ui/src/views/network_objects.ts#L329-L332)), `drop_ipv6_fragments_in_bridge` ([network_objects.ts](ui/gateway-ui/src/views/network_objects.ts#L430)) и `fail_closed_unreachable` ([network_objects.ts](ui/gateway-ui/src/views/network_objects.ts#L573)) всегда отклоняется бэкендом (`ErrIntraZoneAllowForbidden`, `ErrBridgeConfigInvalid`, `ErrTenantVrfInvalid`).
- **Tenant VRF без интерфейса:** [network_objects.ts](ui/gateway-ui/src/views/network_objects.ts#L568-L607) добавляет `tenant_vrfs` без создания связанного `InterfaceConfig` (`kind: "vrf_tenant"`) в `node_local.interfaces` — всегда падает с `ErrInterfaceNotFound` (`p2_validation.rs:263-292`).
- **`vrf_mgmt` / `vrf_telemetry` без автозаполнения `vrf_table_id` (`250` / `251`):** [network_objects.ts](ui/gateway-ui/src/views/network_objects.ts#L64-L65), `261` падает на `iface_dag.rs:403-417`.
- **WireGuard + Rosenpass:** [security_vpn.ts](ui/gateway-ui/src/views/security_vpn.ts#L740) помечает `rosenpass_peer_id` как `(opt.)`, хотя при `rosenpass_enabled: true` бэкенд (`wireguard_rosenpass.rs:55-65`) работает fail-closed.

---

## 2. «Чёрные дыры» CRUD, неполные редакторы и отсутствие управления правилами

### 2.1. Сущности только на добавление (Write-Only) — добавленные элементы нигде не отображаются
После нажатия `+ ...` запись попадает в `workingConfig`, но **в интерфейсе нет ни таблицы, ни списка, чтобы её увидеть, отредактировать или удалить**:
1. **OSPF Areas** (`dynamic_routing.ospf.areas`) — [policy_routing.ts](ui/gateway-ui/src/views/policy_routing.ts#L1497-L1523) (на строках `1604-1633` рендерятся только `bgp.neighbors`).
2. **BFD Profiles** (`dynamic_routing.bfd_profiles`) — [policy_routing.ts](ui/gateway-ui/src/views/policy_routing.ts#L1525-L1548).
3. **RPKI Validators** (`dynamic_routing.rpki.validators`) — [policy_routing.ts](ui/gateway-ui/src/views/policy_routing.ts#L1550-L1572).
4. **Prefix Lists** (`dynamic_routing.prefix_lists`) — [policy_routing.ts](ui/gateway-ui/src/views/policy_routing.ts#L1574-L1600).
5. **DNSSEC Trust Anchors (DS)** (`rust_recursor.trust_anchors_ds`) — [security_vpn.ts](ui/gateway-ui/src/views/security_vpn.ts#L453-L485).
6. **Declarative Admin Rules** (`management_auth.users`) — [ops_system.ts](ui/gateway-ui/src/views/ops_system.ts#L2013-L2045).
7. **Bridge Static DAI / NDP Bindings** (`bridge_profiles[].static_bindings`) — [network_objects.ts](ui/gateway-ui/src/views/network_objects.ts#L471), [network_objects.ts](ui/gateway-ui/src/views/network_objects.ts#L1348).

### 2.2. Отсутствие `Edit` / `Delete` / `Un-Revoke` / `Reject`
- **Port Mirroring Destinations & Sessions:** [policy_routing.ts](ui/gateway-ui/src/views/policy_routing.ts#L1743-L1811) выводит только две строчки текста (`1808-1809`) — **нет таблицы, нет Edit, нет Delete**.
- **Забыта кнопка `Edit` (только удаление):**
  - `1:1 NAT (BINAT)` — [policy_routing.ts](ui/gateway-ui/src/views/policy_routing.ts#L866) (хотя `open11` поддерживает редактирование!);
  - `Routed NAT Pools` — [policy_routing.ts](ui/gateway-ui/src/views/policy_routing.ts#L883) (хотя `openPool` поддерживает редактирование!);
  - `Inter-VRF Route Leaks` — [network_objects.ts](ui/gateway-ui/src/views/network_objects.ts#L1259) (хотя `openVrfLeakModal` поддерживает редактирование!);
  - `L2 Storm Control` — [network_objects.ts](ui/gateway-ui/src/views/network_objects.ts#L1095-L1151);
  - `BGP FlowSpec RX` — [policy_routing.ts](ui/gateway-ui/src/views/policy_routing.ts#L1645-L1701);
  - `Chrony NTP Servers` — [ops_system.ts](ui/gateway-ui/src/views/ops_system.ts#L1389) (таблица также скрывает `iburst`).
- **Пользователи, FIDO2 и PKI:** в таблице живых админов ([ops_system.ts](ui/gateway-ui/src/views/ops_system.ts#L1820-L1879)) нет кнопки `Edit`, полей `rotate_totp` и `cert_ttl_days`; нельзя просмотреть список зарегистрированных FIDO2-ключей (`credential_id`, `algorithm`, `aaguid`, `sign_count`) и удалить конкретный ключ ([ops_system.ts](ui/gateway-ui/src/views/ops_system.ts#L1926-L1954)); нельзя скачать корневой Client CA и увидеть список/сроки выданных mTLS-сертификатов.
- **Emergency Revocation Overlay:** [app.ts](ui/gateway-ui/src/app.ts#L499-L565) работает только на добавление — нельзя снять блокировку с CIDR/субъекта, задать `expires_at_unix` (хардкод `null`) или отозвать `revoked_cert_x5t_s256`; от админа требуют вручную ввести `rule_uid`/`rule_gen`, которые нигде не показаны в таблице правил.
- **Очередь Four-Eyes и Ревизии:** в очереди Four-Eyes ([ops_system.ts](ui/gateway-ui/src/views/ops_system.ts#L1673-L1709)) **нет просмотра Diff/конфига и нет кнопки Reject/Cancel** (второй админ одобряет вслепую по обрезанному хэшу); в ревизиях ([ops_system.ts](ui/gateway-ui/src/views/ops_system.ts#L1449-L1525)) нет `View/Diff`, нельзя закрепить существующую ревизию как Golden, а кнопка `Roll Back` на строке `1500` при активном Four-Eyes всегда получает `403`.

### 2.3. Отсутствие сортировки, клонирования, выключения и защиты от случайного удаления
- **Нет перестановки порядка (Move Up / Down):** `PBR Rules` ([policy_routing.ts](ui/gateway-ui/src/views/policy_routing.ts#L1374-L1408) — критично, так как бэкенд отклоняет затенённые правила), `DNAT`, `SNAT`, `1:1 NAT` ([policy_routing.ts](ui/gateway-ui/src/views/policy_routing.ts#L676-L889) — критично для исключений `mode: "none"` перед `interface_ip`).
- **Сломана сортировка правил ACL при активном фильтре:** [policy_routing.ts](ui/gateway-ui/src/views/policy_routing.ts#L526-L618) меняет местами `realIdx` и `realIdx ± 1` в неотфильтрованном массиве, перекидывая правило через скрытые цепочки/семейства.
- **Нет `Enable/Disable` и `Clone`** у правил ACL, DNAT, SNAT, PBR и BGP Neighbors.
- **Удаление в один клик без `openConfirmModal`:** Static Routes, Bridge Ports/Profiles, Storm Control, Tenant VRFs, VRF Leaks, все 6 типов объектов (`network_objects.ts`), DNAT, SNAT, 1:1 NAT, NAT Pools, WAN Gateways, Gateway Groups, PBR, BGP Neighbors, FlowSpec, QoS (`policy_routing.ts`), выключение тумблера `BIRD 2` ([policy_routing.ts](ui/gateway-ui/src/views/policy_routing.ts#L1411-L1436) в один клик уничтожает весь `dynamic_routing`), IPS Profiles, TI Feeds, DNS Profiles, WireGuard Tunnels/Peers, IPsec Tunnels (`security_vpn.ts`), NTP Servers (`ops_system.ts`).
- **Нет проверок `in_use` и каскадного переименования:** можно удалить используемые Zones, Domains, Identities, Schedules, DNAT, WAN Gateways, Gateway Groups; переименование ID ломает ссылки в других разделах.
- **Умный помощник DNAT `+ ACL`:** [policy_routing.ts](ui/gateway-ui/src/views/policy_routing.ts#L720-L740) угадывает `egress_zone` (`dmz -> internal -> lan`) вместо сопоставления `translate_to` с подсетями интерфейсов и плодит дубли ID при повторном клике.

### 2.4. Пропущенные поля схемы конфигурации (`schema.rs`, `p1_schema.rs`, `p2_schema.rs`)
| Раздел схемы | Поля в Rust, отсутствующие или захардкоженные в UI |
|---|---|
| `InterfaceConfig` ([schema.rs](crates/firewall-config/src/schema.rs#L202-L258)) | `proxy_neighbors[].require_unicast_route` (хардкод `true` на [network_objects.ts:275](ui/gateway-ui/src/views/network_objects.ts#L275)), `erspan.version` (хардкод `2`), отсутствие полей WireGuard при `kind === "wireguard"` |
| `BridgePortSecurityConfig` ([p2_schema.rs](crates/firewall-config/src/p2_schema.rs#L68-L113)) | `unknown_unicast_flood`, `mcast_flood`, `bcast_flood`, `fast_leave`, `learning_locked` |
| `RuleConfig` ([schema.rs](crates/firewall-config/src/schema.rs#L662-L705)) | `uid`, `destination_ipv6_suffix`, `prefix_from_interface`, протокол `ah` ([policy_routing.ts:179-190](ui/gateway-ui/src/views/policy_routing.ts#L179-L190)) |
| `DNAT` / `1:1 NAT` / `PBR` | `sctp` в DNAT; `hairpin` (`zones`, `cross_vlan_snat`) в 1:1 NAT; `sctp`/`icmp`/`icmpv6`/`gre`/`esp`/`ah` в PBR |
| `DynamicRoutingConfig` ([p1_schema.rs](crates/firewall-config/src/p1_schema.rs#L322-L572)) | `PrefixList` хардкодит 1 правило `seq: 10, permit: true, ge/le: null`; `OSPF` теряет `stub_by_default`, `ha_standby_stub_router`, мульти-интерфейсы, `point_to_point`, `auth_key_ref`, `bfd_profile`, `mtu_strict_match`; `BGP` теряет `ebgp_requires_policy`, `graceful_restart`, `graceful_shutdown_drain_sec`, `rtbh_community`, `max_prefix.warning_percent`; `RPKI` теряет `rov_strict`, `stale_ttl_sec`; `BFD` хардкодит `gtsm_ttl_255`; отсутствует `allowed_tenant_vrfs` |
| `MirroringConfig` / `QoS` / `FlowSpec` | `preserve_inner_vlan`, несколько source-интерфейсов, `sampling_ratio`, `ttl_secs` в Mirroring; `vrf_ct_zone` в QoS; `protocol` и `dst_port` в FlowSpec |
| `IpsConfig` / `RustRecursorConfig` / `XdrPostureConfig` | `handshake_max_packets` в IPS; `max_delegation_depth`, `max_ns_queries_per_level` в DNSSEC; `pull_vrf`, `ssf_stream_id_node_a/b`, `poll_interval_sec`, `max_age_sec` в XDR Posture |
| `Telemetry*` / `ManagementAuth` / `WebGui` | `first_packets_tap_limit`, `first_bytes_tap_limit`, `local_ram_topk_max_mb`, `batch_interval_sec`, `connection_rotate_sec`, `response_header_max_bytes`; `WebAuthProfile::PasswordOnlyForbidden`; `WebPortalConfig.enabled`; `SshPortalConfig.allow_classic_ed25519_pubkey`; `WebGuiConfig.enabled`, `air_gapped_zero_external_requests` |

### 2.5. Сырые строковые мини-DSL вместо структурных контролов и селекторов
- **Ручной ввод сложных строк через двоеточие:** Floating VIPs (`198.51.100.10/24:drop, 10.0.10.254/24:allow_service` — [network_objects.ts:110-113](ui/gateway-ui/src/views/network_objects.ts#L110-L113)), участники Gateway Group (`gw_isp1:1:100, gw_isp2:2:50` — [policy_routing.ts:977-980](ui/gateway-ui/src/views/policy_routing.ts#L977-L980)), классы QoS HTB (`1:voip:50000:100000` — [policy_routing.ts:1184-1187](ui/gateway-ui/src/views/policy_routing.ts#L1184-L1187)).
- **Свободные текстовые поля вместо выпадающих списков (`<select>` / мультиселектов):** имена родительских интерфейсов, VRF, мостов, MAC-адресов хоста (`hostInterfaces` нигде не подставляются в `network_objects.ts`), участников bond/group, ссылок `@object_ref` в правилах и NAT, `xfrm_interface`, `bfd_profile`, `import/export_policy`, `private_key_ref` / `psk_secret_ref` (сырые пути в `/run/secrets/...` без загрузчика секретов).
- **Отсутствие поиска/фильтрации/сортировки** в таблицах `Network`, `Objects`, `DNAT`/`SNAT`/`1:1 NAT`, `Routing`; ограниченный `Command Palette` ([app.ts](ui/gateway-ui/src/app.ts#L567-L641)) без клавиатурной навигации, без NAT/Routing/VPN/Users и без перехода к конкретному элементу; неполные счётчики бейджей в боковом меню ([app.ts](ui/gateway-ui/src/app.ts#L79-L97)).

---

## 3. Заглушки, фейковые метрики, ошибки пресетов и рассинхрон с бэкендом

### 3.1. Дашборд показывает черновик и шаблоны вместо реального ядра
- [dashboard.ts](ui/gateway-ui/src/views/dashboard.ts#L27), `46`, `198-341`, `472-508` строит KPI, плитки портов и таблицу Posture из **`appState.workingConfig`** вместо `appState.activePolicy?.active_config` + `appState.runtime`:
  - На пустом узле (`Rev #0`) рядом с предупреждением «Политика не применена» рисуются несуществующие порты `wan0 (198.51.100.2/24)`, `lan0`, `dmz0`, узел `gw-branch-01.corp.internal` и `3 ACL`.
  - Включение XDP или IPS в черновике мгновенно зажигает зелёный статус `Active` на дашборде до коммита, игнорируя реальные поля `rt?.dataplane?.xdp_attached_ifaces` и `rt?.dataplane?.ips_nfq_active`.
  - При входе ([state.ts](ui/gateway-ui/src/state.ts#L140), [app.ts](ui/gateway-ui/src/app.ts#L937-L938)) проскакивает «вспышка» стартового шаблона до прихода `/api/v1/policy/active`.
  - На дашборде отсутствуют реальные метрики трафика (RX/TX, conntrack, drop/accept, CPU/uptime, SoftIRQ), а в локальном запуске `just dev-up` по умолчанию включён `FW_DEV_MOCK_DATAPLANE=1` ([dev_stack.sh](scripts/dev_stack.sh#L130)).
  - Плитки портов ([dashboard.ts](ui/gateway-ui/src/views/dashboard.ts#L319), `355`) не открывают редактирование и не позволяют в 1 клик принять обнаруженный физический NIC (`Adopt NIC`).

### 3.2. Заглушки в объектах и ошибки пресетов (`presets.ts`)
- **`URL Objects (L7)` — тупиковая заглушка:** [network_objects.ts](ui/gateway-ui/src/views/network_objects.ts#L1684-L1740) даёт CRUD для `cluster_shared.objects.urls`, но ни один модуль бэкенда их не использует, а ссылка в `RuleConfig` отклоняется с `ErrObjectOsiBoundary` (`nat_and_rules.rs:925`).
- **`Schedules` — заглушка без расписания:** [network_objects.ts](ui/gateway-ui/src/views/network_objects.ts#L1767-L1789) не имеет дней недели, часов и часового пояса — только ручной флаг `active: boolean`.
- **Ошибки пресетов в [presets.ts](ui/gateway-ui/src/presets.ts):**
  - `createEnterprisePerimeterPreset` (`326-335`, `405-489`): добавляет `wan1` в `wan_failover`, но забывает добавить SNAT и QoS для `wan1` (при failover на `wan1` пропадает маскарадинг LAN), и хардкодит внешние URL TI-фидов (`510`, `518`) при `air_gapped_zero_external_requests: true`.
  - `createDatacenterP2Preset` (`539-612`): удаляет `dmz0`, оставляя висячую зону `dmz`, объект `dmz_servers` и `"dmz"` в `snat_lan_to_wan`; включает `hickory_recursor` (`600`) с пустыми `root_hints: []`, `trust_anchors_ds: []`, `profiles: []`.
  - `normalizeConfig` (`618-696`) не нормализует вложенные `dynamic_routing`, элементы `bridge_profiles`/`rules`/`dnat`; `diffConfigSections` (`701-711`) чувствителен к порядку ключей в `JSON.stringify` и пропускает `version` и `default_action`.

### 3.3. Точные несовпадения JSON-DTO между Rust и `ui/gateway-ui`
| Компонент | Что отдаёт Rust-бэкенд | Что ожидает UI | Видимый баг |
|---|---|---|---|
| **Support Bundle** | `SupportBundleManifestEntry { path, bytes, sha256_hex }`, `generated_at_utc` ([support_bundle.rs:14-26](crates/firewall-diag/src/support_bundle.rs#L14-L26)) | `f.name`, `generated_at` ([ops_system.ts:1165, 1188](ui/gateway-ui/src/views/ops_system.ts#L1165)) | Пустые имена файлов (`undefined`); плюс бэкенд [http_server.rs:6801-6820](crates/firewall-api/src/http_server.rs#L6801-L6820) пакует заглушку из 4 полей и `&[]` логов |
| **`pwru` Drop Tracer** | `PwruDropRecordDto { tstamp_ns, location_ptr, drop_reason }` ([trace_watchdog.rs:40-44](crates/firewall-privileged/src/trace_watchdog.rs#L40-L44)) | `ev.location_hex` ([ops_system.ts:1094, 1123](ui/gateway-ui/src/views/ops_system.ts#L1094)) | Колонка `Kernel Location` всегда пуста; `drop_reason` — сырое число без имени `SKB_DROP_REASON_*` |
| **Kea DHCP Leases** | `DhcpLeaseRecord { ..., valid_lft_sec, option55_fingerprint }` ([kea_ctrl.rs:18-25](crates/firewall-services/src/kea_ctrl.rs#L18-L25)) | `lease["valid-lft"] ?? lease.valid_lft` ([network_objects.ts:1319](ui/gateway-ui/src/views/network_objects.ts#L1319)) | Везде `TTL —s`, игнорируется `option55_fingerprint`; в [types.ts:1092](ui/gateway-ui/src/types.ts#L1092) нетипизировано |
| **Packet Simulator** | `EvaluationTrace` со всеми полями stage/NAT/zones/marks ([evaluator.rs:171-201](crates/policy-core/src/evaluator.rs#L171-L201)) | `traceObj.steps` / `traceObj.trace` ([ops_system.ts:633-660](ui/gateway-ui/src/views/ops_system.ts#L633-L660)) | `steps` всегда `[]`, теряется 90% трассировки; симулятор также игнорирует `draft_id`, L2 Bridge и живые сеты `@posture_quarantine`/TI |
| **A/B Boot Slots** | `BootSlotState { active_slot, fallback_slot, pending_upgrade, tries_remaining, active_version, fallback_version, state_sha256_hex }` ([slot_manager.rs:53-62](crates/firewall-update/src/slot_manager.rs#L53-L62)) | `{ active_slot, standby_slot, pending_slot, boot_verified }` ([types.ts:964-970](ui/gateway-ui/src/types.ts#L964-L970)) | Скрыты реальные поля версий, откатного слота и счётчика попыток |
| **Revocation Overlay** | `revoked_cert_x5t_s256` (ед. ч.), `revoked_key_ids`, `revoked_ct_labels` ([revocation_overlay.rs:40-57](crates/firewall-config/src/revocation_overlay.rs#L40-L57)) | `revoked_certs_x5t_s256` (мн. ч.) ([types.ts:984](ui/gateway-ui/src/types.ts#L984)) | Опечатка в имени поля, не видны отозванные ключи и `ct_labels` |
| **HeavyKeeper Canvas** | События в тысячах + `per_core_softirq_delta_x10` (`0..100%`) | Единая ось `maxVal` + фейковый столбец `Active Revision` ([ops_system.ts:79-155](ui/gateway-ui/src/views/ops_system.ts#L79-L155)) | 80% SoftIRQ сжимаются в 6px; при отсутствии телеметрии рисуется фейк; мыльный 840×240 без `devicePixelRatio` |
| **HA & PCAP** | `ha_status` отсутствует при выключенном демоне; `expires_at_unix`/`timestamp_sec` — Unix-секунды | `"ACTIVE"` и `"Link health: OK"` при `haRt == null` ([security_vpn.ts:932-935](ui/gateway-ui/src/views/security_vpn.ts#L932-L935)); сырые числа в PCAP ([ops_system.ts:968-969](ui/gateway-ui/src/views/ops_system.ts#L968-L969), [app.ts:663](ui/gateway-ui/src/app.ts#L663)) | Вводящий в заблуждение статус HA; сырые Unix-числа и номера протоколов (`6`/`17`); захардкоженные `ttl=300s`/`max=64MiB` в Full-Payload PCAP (`1011-1012`) |

### 3.4. Пробелы телеметрии, аудита, SSE и неиспользуемые данные бэкенда
- **Данные, которые `GET /api/v1/runtime/status` УЖЕ возвращает, но UI их игнорирует:**
  - `dataplane.bird_protocols` ([policy_routing.ts:1446](ui/gateway-ui/src/views/policy_routing.ts#L1446) выводит только `.length`, выбрасывая сами строки протоколов);
  - `dataplane.tc_rtt_samples` (пассивный eBPF замер TCP RTT — не выводится нигде);
  - `dataplane.down_wan_marks` (не выводится);
  - `ti_status` (размеры и свежесть баз Threat Intel из `/run/firewall-ti/status.json` — не выводится).
- **Пробелы в `firewall-api`:**
  - `GET /api/v1/metrics` ([http_server.rs:6601](crates/firewall-api/src/http_server.rs#L6601)) хардкодит `nftrace_active: false` и не отдаёт счётчики интерфейсов, conntrack, XDP, правил или IPS.
  - `POST /api/v1/logs/decisions` читает только файл `/run/firewall-telemetry/metrics.json` (128 последних событий от `l7-guard.sock` раз в 5с) — **логи ACL-правил ядра (`log_enabled: true`, NFLOG group 10) попадают в `pcap_ring` и никогда не появляются в `Live Decisions`**.
  - `GET /api/v1/audit` ([http_server.rs:4505-4568](crates/firewall-api/src/http_server.rs#L4505-L4568)): буфер в RAM стартует пустым (не загружает `audit-epoch-*.jsonl` с диска через `load_verified_audit_jsonl`), пропускает события CLI/агента и **не пишет записи аудита** при `stage`, `confirm`, `rollback`, `revoke`, `drafts*` и `backup/export`.
  - `GET /api/v1/events/stream` (SSE) отправляет только 4 локальных HTTP-события (`policy_staged`/`confirmed`/`rolled_back`/`emergency_revocation`), не транслируя автооткаты таймера агента, SSF-отзывы, падения WAN и переключения HA.
  - Двойной стор пользователей: Web UI аутентифицируется по `auth_state.json`, а SSH RBAC и валидация — по `cluster_shared.management_auth.users`.

### 3.5. Проблемы CSS, вёрстки и доступности (`public/styles.css`, `src/dom.ts`)
- Вложенные `.card` внутри `.card` без отступа в WireGuard ([security_vpn.ts:775-830](ui/gateway-ui/src/views/security_vpn.ts#L775-L830)).
- Полное отсутствие `:focus-visible` у тумблеров (`.switch-input` скрыт `opacity: 0; width: 0; height: 0` без стилизации `.switch-track`), кнопок, пунктов меню, вкладок и плиток портов ([styles.css:1022-1394](ui/gateway-ui/public/styles.css#L1022-L1394)).
- `fieldWrap()` ([dom.ts:428-436](ui/gateway-ui/src/dom.ts#L428-L436)) не связывает `<label>` с контролом через `htmlFor`; у иконок-кнопок нет `title`/`aria-label`; у модалок (`#modal-backdrop`) `role="dialog"` висит на подложке, нет `aria-labelledby`, focus-trap и сабмита по `Enter`.
- Сырые дампы JSON в `<pre>` и `<td>` без форматирования и переноса (`diffOut`, `userOut`, `expOut`, `promoOut`, SSE/Audit таблицы, `<textarea rows="14">` полного конфига).
- Перегруженный Topbar (13 бейджей и кнопок переносятся в 2–3 липкие строки на ноутбуках); громоздкие формы по 10–15 полей без сворачиваемого блока `Advanced`; на ширине `<= 980px` ([styles.css:1923-1925](ui/gateway-ui/public/styles.css#L1923-L1925)) `.sidebar-footer { display: none; }` полностью прячет статус SSE и кнопку `Low-BW Mode`, а `.grid-2` (`minmax(340px, 1fr)`) ломается на экранах `< 375px`.

---

## 4. Дорожная карта улучшений и новых фич (Поэтапный план — 8 этапов)

> Каждый этап атомарен, имеет чёткую трассировку к замечаниям разделов `1.1–3.5` и завершается зелёными проверками `just ui-build`, `just check` и `just test-unit`.

### Этап 1 (P0) — Ядро рендера, `disabled`/RBAC и устойчивость сессий DPoP/DBSC/FIDO2
*Затронутые слои: `ui/gateway-ui` (`state.ts`, `dom.ts`, `crypto_api.ts`, `presets.ts`, `app.ts`, `views/*`, `public/styles.css`), `crates/firewall-api/src/http_server.rs`. Закрывает: **1.1**, **1.2**, **1.4**, **1.5**, **3.5** (`:focus-visible`).*
- [x] **Рефакторинг рендера (устранение render-wipe):** разделить `renderShellChrome()` и `renderActiveWorkspace()` с типизированными темами `StateTopic` + `queueMicrotask`-батчингом, чтобы SSE, 5-секундный поллинг, клики по инлайн-тумблерам и фоновые `refresh*()` обновляли только целевые live-слоты без вызова `clearEl(root)` всей вкладки.
- [x] **Сохранение фокуса поиска и фильтра `Live Decisions`:** перерисовывать только таблицу правил при вводе в `ruleFilterQuery`; вынести фильтр `Live Decisions` в `appState.decisionsFilter`, добавить кнопку `Clear Filter` и передавать активный фильтр из `monitorPollTimer`.
- [x] **Починка `disabled`, RBAC и `:focus-visible`:** заменить `btn.disabled = readOnly` на `syncMutatingControls()` с сохранением `dataset.logicalDisabled`, блокировкой ролей `read_only`/`security_auditor`, блокировкой `.mutating-switch` в Standby и разрешением `HA Force-Promote` для `superadmin`/`break_glass`; добавить `bindAsyncButton()`, `.icon-btn:disabled` и `:focus-visible` в `styles.css`.
- [x] **Устойчивые сессии DPoP/DBSC и WebAuthn:** хранить неэкспортируемую ключевую пару P-256 в `IndexedDB` (`fw_gateway_p2`), подключить `POST /api/v1/auth/dbsc/refresh`, проверять `regRes.ok` в `completeDbscRegistration()`, возвращать `allow_credentials` в `POST /api/v1/auth/webauthn/challenge` при активной сессии, исправить Step-Up логику `registerWebAuthnKey()` и включать COSE `alg: -49` только при `ctap23_mldsa65_enabled`.
- [x] **Навигация и жизненный цикл сессии:** добавить hash-роутинг `#/<section>/<subtab>`, предупреждение `beforeunload` при несохранённых правках, корректную работу `isCandidateDirty()` / `Discard` на `Rev #0`, устранить вспышку стартового шаблона при входе и очищать `#login-pass`/`#login-totp`/`#auth-msg` при входе/выходе.
- *DoD:* `just ui-build && just check && just test-unit` проходят без ошибок; поиск и формы не теряют фокус; `F5` сохраняет DPoP/DBSC-сессию и активный hash-маршрут.

### Этап 2 (P0) — Защищённые модалки секретов, строгая валидация портов/`policy-ir` и починка пресетов
*Затронутые слои: `ui/gateway-ui` (`dom.ts`, `presets.ts`, `app.ts`, `views/*`). Закрывает: **1.1** (границы/`useCount`), **1.2** (секреты), **1.5**, **1.6**, **3.2** (пресеты).*
- [x] **Защищённые модалки одноразовых секретов (`mTLS` и `TOTP`):** добавить `openOneTimeSecretModal()` с запретом случайного закрытия, кнопками `Copy` / `Download` и подтверждением сохранения для `Issue mTLS` и `Save Administrator`.
- [x] **Строгий парсер портов и целых чисел + явные ошибки в модалках:** добавить `parsePortRangesStrict()` (запрещает молчаливое превращение невалидных портов в `ANY`) и `parseIntOr()` (сохраняет `0` в NFQUEUE, `max_https_redirects`, `key_tag`, `gtsm_hops`); заменить все 35 молчаливых `return false` / отсутствующих проверок на явный баннер ошибок `showModalError()`; блокировать `Submit` в `openReviewApplyModal` при `!rep.valid`.
- [x] **Защитные проверки в обработчиках:** добавить проверку границ в `Move up`/`Move down`, `useCount > 0` в `onClick` удаления объектов и проверку `destinations.length === 0` в Port Mirroring.
- [x] **Устранение всех «ловушек компиляции» `policy-ir`:** удалить зону `"any"` в правилах ACL; добавить полные поля `mirror_vlan` (RSPAN) и `erspan`; заблокировать инвариантные тумблеры (`default_intra_zone_deny`, `drop_ipv6_fragments_in_bridge`, `fail_closed_unreachable`, `pqc_recipients_only`, `suricata_fileinfo_sha256_inline`); автосоздавать/синхронизировать `InterfaceConfig (vrf_tenant)` при создании `Tenant VRF`; жёстко фиксировать `vrf_table_id` `250`/`251` для `vrf_mgmt`/`vrf_telemetry`; требовать валидный `rosenpass_peer_id` при `rosenpass_enabled: true`.
- [x] **Починка локальных форм и `presets.ts`:** добавить сохранение `ntp.vrf`; поддержать мульти-получателей `age1pq1...` и сохранение политики бэкапа; исправить `Rule -> Draft` (уникальный ID, вывод зон, все протоколы) и `Pin Statically -> Draft` (модалка выбора моста/порта); сделать кликабельной карточку `Revocations & Quarantine`; добавить `openConfirmModal` перед перезаписью пресетов и ревизий; починить `createEnterprisePerimeterPreset`, `createDatacenterP2Preset`, `normalizeConfig` и `diffConfigSections`.
- *DoD:* `just ui-build && just check && just test-unit` проходят без ошибок; ни одна настройка UI не создаёт заведомо невалидный `PolicyIr`.

### Этап 3 (P0) — Единый Four-Eyes (2-of-N), синхронизация всех JSON-DTO и бэкенд `Audit` / `Support Bundle` / `PCAP`
*Затронутые слои: `crates/firewall-agent`, `crates/firewall-api`, `crates/firewall-telemetry`, `crates/firewall-diag`, `ui/gateway-ui`. Закрывает: **1.3**, **1.5** (`SNI`), **2.2** (Four-Eyes/Revisions/Revoke), **3.3**, **3.4**.*
- [x] **Унификация Four-Eyes (`MultiDraftStore`) и ревизий:** свести `Apply` при `fourEyesActive` в `POST /api/v1/drafts` + `POST /api/v1/drafts/propose`; добавить `POST /api/v1/drafts/reject` + визуальный Diff заявки в очереди; добавить `POST /api/v1/revisions/{id}/mark-golden`, `View/Diff` ревизии и Four-Eyes-совместимый `Roll Back`.
- [x] **Полный цикл `RevocationOverlayV1`:** расширить `POST /api/v1/policy/revoke` полями `cert_x5t_s256` и `key_id`, добавить `POST /api/v1/policy/unrevoke`, поддержать TTL (`expires_at_unix`), список всех активных записей с кнопками `Un-Revoke` и отображение `uid` в таблице правил ACL.
- [x] **Синхронизация всех 8 JSON-DTO:** выровнять `types.ts` и рендереры для `SupportBundle` (`path`/`generated_at_utc`), `pwru` (`location_ptr` + имена `SKB_DROP_REASON_*`), `DhcpLeaseRecord` (`valid_lft_sec` + `option55_fingerprint`), `EvaluationTrace` (+ `draft_id`, VRF, Src Port, SCTP), `BootSlotState`, `RevocationOverlayV1`, честного статуса HA (`DISABLED (Standalone)`) и форматирования PCAP (UTC-даты, имена протоколов, настраиваемые `TTL`/`Max MiB`).
- [x] **Реальный `Support Bundle`, `Audit` и PCAP `FilterAst` (SNI):** наполнить `GET /api/v1/diag/bundle` санитизированными конфигом, оверлеем, ревизиями, runtime, self-check, PCAP и аудитом; загружать исторические `audit-epoch-*.jsonl` при старте `firewall-api` и писать аудит на всех мутирующих эндпоинтах; извлекать TLS/QUIC ClientHello SNI в `extract_meta_from_eth_frame` и вывести в UI полные фильтры `dst_cidr`, `l4_proto`, `src_port`, `sni_suffix` + колонку `SNI`.
- *DoD:* `just ui-build && just check && just test-unit` (включая новые интеграционные тесты Four-Eyes reject, mark-golden, unrevoke, bundle, audit и PCAP SNI) проходят без ошибок.

### Этап 4 (P0/P1) — Закрытие всех 8 Write-Only CRUD, `Edit`/`Confirm`/`in_use` и полнота схемы Rust
*Затронутые слои: `ui/gateway-ui`, точечно `crates/firewall-config`, `crates/policy-ir`, `crates/firewall-api`. Закрывает: **2.1**, **2.2**, **2.3**, **2.4**.*
- [x] **Закрытие 8 Write-Only CRUD сущностей:** реализовать таблицы с `Add`/`Edit`/`Delete` для `OSPF Areas`, `BFD Profiles`, `RPKI Validators`, `Prefix Lists`, `DNSSEC DS Anchors`, `management_auth.users` (с индикацией синхронизации с `auth_store.json`), `Bridge static_bindings` и `Port Mirroring Destinations & Sessions`.
- [x] **Забытые кнопки `Edit` и управление админами/FIDO2/PKI:** добавить `Edit` для `1:1 NAT`, `Routed NAT Pools`, `Inter-VRF Route Leaks`, `L2 Storm Control`, `BGP FlowSpec RX`, `Chrony NTP Servers` и таблицы живых админов (`rotate_totp`, `cert_ttl_days`); добавить эндпоинты и UI для списка/удаления FIDO2-ключей и скачивания корневого Client CA PEM.
- [x] **Защита от случайного удаления, граф `in_use` и управление правилами:** добавить `openConfirmModal` на все удаления и выключение `BIRD 2`; расширить проверки `in_use` и каскадный ренейм на зоны, объекты, шлюзы, группы, BFD, Prefix Lists, IPS и Mirroring; починить сортировку ACL при активном фильтре; добавить `Move Up/Down` для `PBR`/`DNAT`/`SNAT`/`1:1 NAT`, `Clone`, переключатель `enabled` (с поддержкой в `firewall-config`/`policy-ir`) и умный `DNAT -> + ACL`.
- [x] **Полнота схемы Rust (§2.4):** вывести все пропущенные поля из таблицы `2.4` в соответствующие модалки и формы.
- *DoD:* `just ui-build && just check && just test-unit` (и `just test-ebpf`) проходят без ошибок; в UI нет ни одной write-only сущности.

### Этап 5 (P1) — Живой Дашборд (`activePolicy` + `runtime`), история скоростей RX/TX и `Adopt NIC`
*Затронутые слои: `crates/firewall-telemetry`, `crates/firewall-api`, `ui/gateway-ui` (`dashboard.ts`, `ops_system.ts`). Закрывает: **3.1**, **3.3** (Canvas), **3.4** (`/api/v1/metrics`).*
- [x] **Реальный Дашборд:** перевести KPI, плитки портов и Posture строго на `activePolicy` + `runtime` + `hostInterfaces`; честно отображать `Rev #0` и режим `dev_mock`; сделать плитки портов кликабельными с кнопкой **`Adopt NIC`**.
- [x] **Телеметрия интерфейсов и HiDPI-графики:** добавить `GET /api/v1/telemetry/interfaces` (кольцевой буфер RX/TX bps/pps, speed/duplex/carrier) и реальные счётчики в `/api/v1/metrics`; отрисовать спарклайны трафика и раздельные HiDPI-графики `HeavyKeeper Top-K` и `Per-Core SoftIRQ %` с `devicePixelRatio`.
- *DoD:* `just ui-build && just check && just test-unit` зелёные; дашборд отражает реальное состояние ядра.

### Этап 6 (P1) — Раскрытие готовых Rust-подсистем бэкенда в Web UI
*Затронутые слои: `firewall-netlink`, `firewall-privileged`, `firewall-agent`, `firewall-services`, `firewall-crypto`, `firewall-update`, `firewall-api`, `ui/gateway-ui`. Закрывает: **3.4** (неиспользованные runtime-данные).*
- [x] **Live Conntrack Explorer & Session Kill:** `GET /api/v1/runtime/conntrack` + `POST /api/v1/runtime/conntrack/kill` и вкладка `Active Sessions`.
- [x] **Signed UKI A/B Firmware Update UI:** вывод `SlotManager` (`/api/v1/system/update/uki`, `/stage`) с версиями, `tries_remaining` и переключением слотов.
- [x] **Мастер проверки и восстановления DR-бэкапа:** `/api/v1/backup/verify` и `/api/v1/backup/restore` с FIDO2 Step-Up, предпросмотром diff и ремапом NIC при RMA.
- [x] **`nftrace` и Emergency `CryptoShred`:** проброс `EnableNftrace`/`DisableNftrace` в `Diagnostics` (убрать хардкод `nftrace_active: false`) и `AgentRequest::CryptoShred` с FIDO2 Step-Up.
- [x] **Визуализация `bird_protocols`, `tc_rtt_samples`, `down_wan_marks`, `ti_status` и живой мониторинг VPN (`WireGuard`/`IPsec`):** `WG_CMD_GET_DEVICE` + VICI `list-sas` -> `GET /api/v1/runtime/vpn`, генератор ключей, загрузчик секретов и экспорт клиентского `.conf` / SVG QR.
- *DoD:* `just ui-build && just check && just test-unit` зелёные; все готовые Rust-подсистемы доступны из UI.

### Этап 7 (P2) — Новые продуктовые фичи уровня коммерческого NGFW
*Затронутые слои: `firewall-netlink`, `firewall-services`, `firewall-diag`, `firewall-agent`, `firewall-api`, `ui/gateway-ui`. Закрывает: **3.2** (`Schedules`/`URL`), **3.4** (ACL NFLOG / SSE).*
- [ ] **Rule Hit Counters & Unused Rules:** `NftExpr::Counter` + userdata ID в `nft_compiler.rs`, чтение `NFT_MSG_GETRULE` -> `GET /api/v1/runtime/rule-counters`, отображение счётчиков и фильтра неиспользуемых правил.
- [ ] **Unified Live Log Tail:** проброс ядерных ACL-вердиктов (`NFLOG` group 10) и DAI-алертов в `SecurityEventRing`, расширенный SSE и быстрые действия (`Filter`, `Revoke`, `Simulate`, `Export CSV/JSON`).
- [ ] **Локальный Kea DHCPv4/v6 сервер + ARP/NDP/Bridge FDB:** пулы/резервации Kea (`list_leases6`, `delete_lease4`) и живые таблицы `RTM_GETNEIGH` (`AF_INET`/`AF_INET6`/`AF_BRIDGE`).
- [ ] **Полноценные `Schedules` и L7-профили:** дни недели/часы/таймзона в `Schedules`; связка `Domain`/`URL Objects` с L7 Guard / Protective DNS.
- [ ] **Расширенная диагностика (Looking Glass):** Traceroute / MTR, проверка DNS/DNSSEC через рекурсор, просмотр маршрутов ядра (`RTM_GETROUTE`/`RTM_GETRULE`) и безопасный BIRD Looking Glass.
- *DoD:* `just ui-build && just check && just test-unit` зелёные.

### Этап 8 (P2) — UX-редизайн (Slide-Over Drawers), матрица зон / SVG-топология и A11y
*Затронутые слои: `ui/gateway-ui` (`dom.ts`, `public/styles.css`, `app.ts`, `views/*`). Закрывает: **2.5**, **3.5**.*
- [ ] **Slide-Over Drawers и отказ от строковых мини-DSL:** компонент `openDrawer()` с `Basic / Advanced` и focus-trap; структурные конструкторы строк вместо `ip:drop`, `gw:1:100`, `1:voip:50000:100000` и `<select>` реальных NIC/зон/объектов.
- [ ] **Матрица межзоновых политик и SVG-топология:** интерактивная матрица `Ingress × Egress Zone` над ACL-таблицей и чистая SVG-карта топологии под Strict CSP.
- [ ] **Поиск, клавиатурная навигация и A11y:** поиск/сортировка во всех таблицах, клавиатурный `Command Palette`, автосвязывание `<label htmlFor>`, `aria-label`, `role="dialog"` + focus-trap, компактный Topbar и адаптивность `<= 980px` / `< 375px`.
- *DoD:* `just ui-build && just check && just test-unit` зелёные; полное соответствие Strict CSP и A11y.
