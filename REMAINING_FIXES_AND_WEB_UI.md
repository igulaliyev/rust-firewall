# Remediation Status, Re-Audit, and Running the Web UI (`rust-firewall`)

Verification date: `2026-12-06`  
Comparison of the working tree against the original audit report ([AUDIT_REPORT.md](AUDIT_REPORT.md)). **All 11 P0 critical security findings (Sections 2.1–2.4) and all 5 P1/P2 functional & integration groups (Section 2.5) have been closed and covered by regression tests.**

---

## 1. Build, Test, and Quality Gate Status

### Quality Gates (All Passing)
- `just check` — **OK** (`cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `appliance-release` feature check, `cargo deny check licenses bans sources`, Zero-Shell linter [check_zero_shell.py](scripts/check_zero_shell.py)).
- `just test-unit` — **OK** (unit and `swtpm` tests across all 18 workspace crates).
- `just test-ebpf` — **OK** (`ebpf/firewall-ebpf` and `ebpf/firewall-bpf-sys`, including `RingBuf` `Acquire` barrier and FD validation tests).
- `just ui-build` — **OK** (`tsc --noEmit` + air-gapped static bundle `ui/gateway-ui/dist`).
- `just image-summary` — **OK** (`mkosi` `dev` and `release` profiles).

### Completed Baseline Hardening
- All **5 OS image blockers** resolved (`mkosi.conf`, `SystemCallFilter` with `bpf` and `CAP_SYS_ADMIN`, moving `/var` creation to first-boot `Encrypt=tpm2`, `/efi` Type #2 UKI slots, unified IPS <-> Telemetry event schema).
- Strict outer X.509 DER canonicalization (non-malleable `x5t#S256` + leaf SPKI verification in [pki.rs](crates/firewall-crypto/src/pki.rs)).
- Removed client-supplied `fallback_flag` in Step-Up FIDO2 and enforced `expected_action_digest` binding.
- `AtomicU32` + `Ordering::Acquire` in `RingBufConsumer::drain_records` and fail-closed `PERCPU` map buffer sizing in [firewall-bpf-sys/src/lib.rs](ebpf/firewall-bpf-sys/src/lib.rs).
- Deduplicated [http_server.rs](crates/firewall-api/src/http_server.rs) via a single `trait ControlPlaneBackend`.
- Hot-path and scalability optimizations: zero-alloc `nfqueue` parsing, stack-allocated verdict buffer, dedicated non-blocking telemetry channel, `Vec<u64>` bitmask in `DirectionStream`, 4-thread `firewall-agent` with `RwLock<CachedAgentSnapshot>` + `spawn_blocking`, named zone sets `@zone_*`, `IpIntervalSet`, Netlink / `BPF_MAP_*_BATCH` batching, and CSPRNG `SipHash-1-3` + min-heap in `HeavyKeeperTopK`.

---

## 2. Closed Audit Items

### Priority P0 — Security, Cryptography, Data Plane & Daemon Isolation *(11/11 Closed)*

#### 2.1. Authentication & Management API (`firewall-api`)
1. **Full `x5c` attestation chain verification (`allowed_aaguids`), `ML-DSA-65` (`-49`) support, and PBKDF2 off `Mutex`:**
   - Implemented `parse_pem_or_der_cert_bundle`, `verify_x509_cert_validity`, `verify_x509_cert_signed_by_issuer`, and `verify_x509_chain_to_trusted_roots` in [pki.rs](crates/firewall-crypto/src/pki.rs) (ECDSA P-256/P-384, Ed25519, RSA SHA-256/384, ML-DSA-65, `BasicConstraints CA`/`pathlen`, `KeyUsage::keyCertSign`, validity windows, rejecting self-signed leaf certs).
   - Added `WebPortalConfig.trusted_attestation_roots` in [schema.rs](crates/firewall-config/src/schema.rs); `verify_packed_x5c_attestation` in [webauthn_cbor.rs](crates/firewall-api/src/webauthn_cbor.rs) and [auth.rs](crates/firewall-api/src/auth.rs) validates full `x5c` chains up to trusted roots (`trusted_attestation_roots` + `/etc/firewall/fido_mds_roots.pem`), enforces `id-fido-gen-ce-aaguid` when `allowed_aaguids` is non-empty, and supports post-quantum `ML-DSA-65` (`-49`).
   - Made `handle_webauthn_register` `async` in [http_server.rs](crates/firewall-api/src/http_server.rs), checking `rate_limiter.is_blocked` (`429`) and offloading 210,000-iteration PBKDF2 to `tokio::task::spawn_blocking` outside `Mutex<ApiServerState>`.
2. **Fail-Closed (`503 Service Unavailable`) on pre-auth routes when `agent.sock` is unavailable:**
   - `/api/v1/auth/login`, `/api/v1/auth/webauthn/login`, and `/api/v1/auth/webauthn/challenge` return `503 Service Unavailable` when `backend.fetch_policy_view()` fails.
3. **Isolated WebAuthn challenge pools, rate-limiter global-lockout removal & strict `Host` allowlist:**
   - `issue_webauthn_challenge_ext` separates authenticated Step-Up (`MAX_STEP_UP_CHALLENGES_PER_USER = 16`) from pre-auth challenges (`MAX_PREAUTH_CHALLENGES_PER_USER = 64`, `per_bucket_limit = 2`, `per_v6_site_limit = 4`), rejects unauthenticated `action_digest_hex` with `403`, and verifies mTLS `bound_x5t_s256`.
   - Removed global `overflow_lockout_until_sec` in [csrf_and_ratelimit.rs](crates/firewall-api/src/csrf_and_ratelimit.rs) in favor of coarse buckets (`/24` v4, `/32` v6) and local expiry-based eviction.
   - Excluded built-in `firewall.local`/`localhost`/`127.0.0.1` whenever explicit `web_portal.expected_origins` is configured, rejecting missing `Host` headers with `400`.

#### 2.2. DNSSEC Recursor (`firewall-dns-proxy`)
4. **Signed `NODATA` replay defense, `CNAME` loop protection & `@dns_snoop_ip` isolation:**
   - `trace_relevant_answer_chain` in [recursor.rs](crates/firewall-dns-proxy/src/recursor.rs) strips unrelated answers, requires signed `NSEC`/`NSEC3` `NODATA` proofs when no relevant answer matches `(target_qname, qtype)`, and returns `SERVFAIL` (`EDE 6`, `AD=0`) on `CNAME` loops/overflows.
   - `extract_ips_with_ttl_for_qname` in [dns_wire.rs](crates/firewall-dns-proxy/src/dns_wire.rs) and [proxy_engine.rs](crates/firewall-dns-proxy/src/proxy_engine.rs) scopes `rpz-ip` and `@dns_snoop_ip` strictly to the `q.qname -> CNAME* -> A/AAAA` chain.

#### 2.3. Inline IPS (`firewall-l7-guard`)
5. **Tier 2 RAM quota (`<= 25%`) and lazy TTL eviction for `dropped_permanently`:**
   - Added `dropped_bytes` tracking capped at `25%` of RAM budget (`max_dropped_bytes`) in [reassembly.rs](crates/firewall-l7-guard/src/reassembly.rs) to prevent evicting active Tier 1 handshakes, plus `O(log N)` lazy TTL pruning (`30s` Tier 1, `60s` Tier 0/2).
6. **QUIC `Retry` integrity tag validation (RFC 9001/9369) & pre-`ServerHello` C2S limits:**
   - Implemented `parse_and_verify_quic_retry` (v1/v2) in [tls_quic_ja4.rs](crates/firewall-l7-guard/src/tls_quic_ja4.rs) and [firewall-l7-guard/src/lib.rs](crates/firewall-l7-guard/src/lib.rs), updating `quic_initial_dcid` to the new `SCID` and resetting C2S state for retry.
   - Enforced `MAX_PRE_SH_QUIC_C2S_PACKETS = 16`, `MAX_PRE_SH_QUIC_C2S_BYTES = 24_576`, and the QUIC fixed bit prior to `ServerHello`.

#### 2.4. Daemon Isolation, TPM 2.0, HA & `sshd`
7. **Service ordering for `firewall-privileged.service`:** Added `Wants=systemd-tmpfiles-setup.service`, `After=local-fs.target systemd-tmpfiles-setup.service`, and `Before=... firewall-ha.service firewall-dns-proxy.service`.
8. **`floating_vips` authorization against active `PolicyIr` & strict `ifname` checks:** Added `is_safe_linux_ifname` + symlink checks before writing `arp_notify` in [p1_ops.rs](crates/firewall-privileged/src/p1_ops.rs); `PromoteHaNode`/`DemoteHaNode` accept only VIPs present in `ir.ha_floating_vips` and reject arbitrary VIPs from `_fwha` when `last_ir.is_none()`.
9. **TPM 2.0 EK NVRAM certificate verification against vendor CA roots (`tpm_ek_roots.pem`):** Added `verify_tpm_ek_cert_against_roots` and `Tpm2Hsm::connect_with_ek_trust` in [hsm.rs](crates/firewall-crypto/src/hsm.rs), rejecting unsigned TOFU EKs in production.
10. **Privilege boundaries for `firewall-dns-proxy`, `_fwcli`, and `sshd`:** Added `appliance-release` feature gating `FW_ALLOW_CURRENT_EUID` in `firewall-dns-proxy`; removed `AgentRequest::HaForcePromote` from `_fwcli`'s allowlist; ensured cold OOBE boot and rollback render `sshd_config` in `SshMode::Disabled` (`DenyUsers *`) and cleanly terminate master/session `sshd` processes.
11. **Exclusive `OwnedFd` in `RingBufConsumer::attach` & accurate `cpumask_weight`:** `RingBufConsumer::attach` now takes an owned `OwnedFd`, and `parse_cpu_possible_str` computes exact unique possible CPU count (`<= 65_536`) for sparse CPU topologies.

---

### Priority P1 / P2 — Functional Fixes, End-to-End Daemon Wiring & Web UI *(5/5 Closed)*

1. **Isolated `pwru` events, end-to-end `FullPayload` PCAP (`DIAG-04`), `.pcapng` export & server `FilterAst`:** Split `DrainPcapFrames` and `DrainDiagTelemetry` so periodic PCAP drains never lose `pwru_events`; wired dynamic `NFULA_CFG_MODE` (`128 <-> 16_384 B`) switching via `SetPcapFullPayload` with TTL auto-revert; added `GET /api/v1/diag/pcap/export` and `POST /api/v1/diag/pcap/frames`.
2. **Kea DHCP -> `nftables` DAI, passive `NFLOG` group 21 snooper & `kea4-limits.json`:** Moved `BridgeBindingTable` into `SharedDataplaneState.bridge_bindings` with delta sync + full resync after `apply_atomic`; added `fw-nflog-dhcp-snoop` thread on `NFLOG` group 21, 10s lease expiry pruning, and `apply_kea4_limits_from_file`.
3. **HA failover (`bird.conf`, sysfs/LACP health), non-Dual-Bind port rebind & `ab_slot_state.json`:** `PromoteHaNode`/`DemoteHaNode` regenerate `/run/firewall-config/bird.conf` via two-phase BIRD 2 reload; added pure-sysfs carrier + 802.3ad LACP aggregator health checks in `firewall-ha`; wired `rebind_primary_for_state` when `dual_port_during_commit_confirm: false`; exposed `BootSlotState` via `GET /api/v1/status`.
4. **End-to-end P1/P2 service integration:** Wired WireGuard/Rosenpass in-place PSK rotation (`replace_peers = false`, `firewall-rosenpass@.service`), TC QoS IFB + `load_tc_ingress_policer_prog` + `fw_tc_rtt` RingBuf + multi-session mirror priorities, TI GeoIP `mmdb_path`/`blocked_countries`/`EdlAllow`/`Ja4Sslbl`/`.rpz-ip`, DNS Proxy hot-reload + async `SnoopSink`, `StrongSwanViciClient` + `IpsecConfig`, OpenID SSF HTTPS poll + `POST /api/v1/ssf/events`, Multi-WAN isolated ICMP prober, `chrony`/`ipv6_ra`/`dhcp_relay` adapters, async unprivileged ICMP ping, and clean NFQUEUE FD teardown.
5. **Web UI & Lab Script:** Added `GET /api/v1/runtime/status` and `POST /api/v1/auth/mtls/issue`; expanded `ui/gateway-ui` with admin/mTLS management, `pwru` controls, `.pcapng` download, server-side `FilterAst`, live state tables, WebCrypto `ES256` `RFC 9449 DPoP`, `W3C DBSC`, and `fetch`+`ReadableStream` SSE; fixed veth cleanup names in [lab/setup_netns_p0.sh](lab/setup_netns_p0.sh).

---

## 3. Running the Local Stack and Opening the Web UI (`gateway-ui`)

See the full guides in [docs/INSTALLATION.md](docs/INSTALLATION.md) and [docs/CONFIGURATION.md](docs/CONFIGURATION.md).

Quick one-command startup (builds Web UI + dev binaries, persists state in `~/.local/state/rust-firewall-dev`, enables `systemd --user` autostart when available):

```bash
just dev-up            # Start local dev stack (https://localhost:8443)
just dev-status        # Show service status, HTTPS check, and OOBE bootstrap token
just dev-rebuild       # Rebuild Web UI + binaries and restart
just dev-logs          # View daemon logs
just dev-down          # Stop all local dev daemons
just dev-autostart-off # Disable systemd --user autostart and remove user units
```
