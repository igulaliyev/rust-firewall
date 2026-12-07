# `rust-firewall` Engineering & Security Audit Report

Audit date: `2026-12-05`  
Scope: ~68.7k LOC — 18 workspace crates, 2 isolated eBPF crates, 12 `cargo-fuzz` targets, TypeScript Web UI, and OS image packaging (`mkosi` / `systemd`).

> **Status update:** Subsequent remediation and verification of these findings are tracked in [REMAINING_FIXES_AND_WEB_UI.md](REMAINING_FIXES_AND_WEB_UI.md) (all 11 P0 items and all 5 P1/P2 groups closed with regression tests).

---

## Executive Verdict

The engineering foundation of the project is very strong: `just check`, `just test-unit`, and `just test-ebpf` pass with zero warnings; [Cargo.toml](Cargo.toml#L81-L88) enforces `unsafe_code = "deny"`, `unwrap_used = "deny"`, and `expect_used = "deny"` workspace-wide; OpenSSL/`ring` are completely excluded in favor of `aws-lc-rs` + `rustls`; hybrid `Ed25519 + ML-DSA-65` pre-parse verification in [hybrid_sig.rs](crates/firewall-crypto/src/hybrid_sig.rs#L239-L409), `age1pq1` PQC backups in [backup_envelope.rs](crates/firewall-crypto/src/backup_envelope.rs#L182-L203), Zero-Shell enforcement ([check_zero_shell.py](scripts/check_zero_shell.py)), and Strict CSP without DOM XSS in the frontend ([app.ts](ui/gateway-ui/src/app.ts)) are soundly designed.

Deep review identified **two major classes of defects** requiring remediation prior to production deployment:

1. **Critical security vulnerabilities and UB** across the FFI/`unsafe` boundary (`firewall-bpf-sys`), API authentication (`StrictMtlsFido2`, WebAuthn, Step-Up FIDO2), X.509/TPM, local IPC (`/run/firewall`), and network inspection engines (QUIC/TLS DPI, DNSSEC recursor, HA sync, L2 Bridge).
2. **Library-vs-Daemon integration gaps and OS packaging bugs (`mkosi`/`systemd`):** Several mechanisms implemented and unit-tested inside library modules were not yet wired into `main.rs`/`saga.rs`, and the OS image had blockers in `mkosi` and `systemd` seccomp filters.

---

## 1. Security Findings (Critical & High)

### 1.1. Memory Safety / UB in the Sole `unsafe` Crate (`firewall-bpf-sys`)

* **Data Race UB & missing `Acquire` barrier in `RingBufConsumer`:** In [lib.rs](ebpf/firewall-bpf-sys/src/lib.rs#L538-L553), `drain_records` read `hdr->len` from the kernel-shared `mmap` page via four raw `*const u8` dereferences while the kernel concurrently updates that word (`bpf_ringbuf_commit()` / `smp_store_release`), then called `ptr::copy_nonoverlapping` without `AtomicU32::from_ptr(...).load(Ordering::Acquire)`.
* **Safe API over shared `BorrowedFd` and arbitrary FDs:** `RingBufConsumer::attach` ([lib.rs](ebpf/firewall-bpf-sys/src/lib.rs#L467-L524)) was not `unsafe`, accepted `BorrowedFd<'_>` without checking `BPF_OBJ_GET_INFO_BY_FD` (`map_type == BPF_MAP_TYPE_RINGBUF`), and allowed two consumers on the same FD (aliasing the `MAP_SHARED` consumer page) or mapping an arbitrary short file (`SIGBUS`/OOB read).
* **Heap buffer overflow on `PERCPU` map lookups:** `map_lookup_elem` / `map_update_elem` ([lib.rs](ebpf/firewall-bpf-sys/src/lib.rs#L211-L267)) did not validate `value_out.len()` against the kernel's actual `value_size * num_possible_cpus`, and `num_possible_cpus()` fell back to `available_parallelism()` when `/sys/devices/system/cpu/possible` was unavailable (causing undersized heap buffers on multi-core hosts under cgroup CPU affinity).

### 1.2. Management API Authentication Bypasses (`firewall-api` + `gateway-ui`)

* **`StrictMtlsFido2` and `x5t#S256` certificate-binding bypass:** The TLS server in [http_server.rs](crates/firewall-api/src/http_server.rs#L247-L261) configured `WebPkiClientVerifier` with `.allow_unauthenticated()`. Login handlers (`/api/v1/auth/login`, `/api/v1/auth/webauthn/login`) did not invoke `check_strict_mtls_policy`, and `check_mtls_cn_match(None, _)` returned `true` with no client certificate — creating sessions with `bound_x5t_s256 = None` that could read `/api/v1/events/stream` without mTLS/DBSC/DPoP or pass subsequent checks with any other CA-signed client cert.
* **Unattested WebAuthn key registration & lockout:** `/api/v1/auth/webauthn/register` accepted raw `public_key_bytes` and `aaguid` directly from JSON without verifying `attestationObject`, `clientDataJSON`, one-time `challenge`, `rpIdHash`, `UP`/`UV` flags, or Step-Up re-auth; additionally `app.ts` requested `alg: -49` (`ML-DSA-65`) first while the SPKI parser only accepted `P-256`.
* **Client-supplied JSON flag bypassing Step-Up FIDO2 in `appliance-release`:** `verify_step_up_fido2` trusted `"fido2_step_up_verified": true` (`fallback_flag`) when a user had no registered key under `StandardPasswordWebauthn`, and passed `expected_action_digest = None` even with an assertion.
* **`Host` header spoofing and anti-replay / rate-limit cache eviction:** `request_rp_id_and_origin` and `extract_dpop` trusted the raw `Host` header instead of `expected_origins`; rotating `16,385` `/64` subnets inside a single IPv6 `/48` evicted blocked buckets in `SubnetRateLimiter`; `dpop_jti_cache` evicted lexicographically smallest `jti` entries; unauthenticated `/api/v1/auth/webauthn/challenge` could evict legitimate login challenges.

### 1.3. PKI and TPM 2.0 Cryptography (`firewall-crypto`)

* **X.509 DER malleability bypassing `x5t#S256` revocation:** `picky_asn1_der::from_bytes::<PickyCert>(cert_der)` ignored trailing bytes/fields outside `tbsCertificate`, accepted non-canonical outer BER lengths, and did not verify `unused_bits == 0` on signature `BIT STRING`, enabling an attacker to alter `SHA-256(cert_der)` while keeping the CA signature valid and bypassing `RevocationOverlayV1::is_cert_revoked`. `verify_x509_chain` also skipped parsing/validating leaf `SubjectPublicKeyInfo`.
* **Unauthenticated TPM session & persistent-key PCR 7 bypass:** Without a pinned EK, parameter encryption salted sessions with an unverified `srk_handle` (vulnerable to LPC/SPI interposer); `TpmDeviceHardware::open_default` did not verify the EK certificate against vendor roots; reusing persistent handle `0x8100_0003` did not validate `auth_policy` or absence of `user_with_auth` via `TPM2_ReadPublic`.

### 1.4. Local Privilege Escalation and Daemon Isolation Boundaries

* **Control socket hijacking in `/run/firewall` (missing sticky bit + shared `_fwctrl` group):** `/run/firewall` was created `0770 root:_fwctrl` instead of `1770`, while network parsers (`_fwl7`, `_fwdns`, `_fwti`, `_fwha`, `_fwcli`) shared `_fwctrl`, allowing socket unlinking/replacement without client-side server `SO_PEERCRED` verification.
* **Missing per-UID authorization on `agent.sock`, audit root-key leak, and arbitrary `/dev/*` shred:** Any `_fwctrl` member could invoke any `AgentRequest`:
  1. `DeriveBootAuditKey` permanently cached and returned initial boot audit key `K_0`, breaking `AuditRing` forward secrecy.
  2. `CryptoShred` / `validate_luks2_shred_path` checked only `/dev/` block-device status without verifying the `LUKS\xba\xbe` magic header or `/var` partition binding.
  3. `FW_ALLOW_CURRENT_EUID` in `firewall-l7-guard/src/main.rs` bypassed non-root UID checks even in `appliance-release`.
* **NLA smuggling bypassing `PromoteHaNode` filtering:** `parse_tuple_fields` in `ct_client.rs` ignored `entry.family` and overwrote `src_ip` with the last seen attribute (`CTA_IP_V6_SRC`) while Linux for `AF_INET` used `CTA_IP_V4_SRC`.
* **SSH dispatcher & key revocation gaps:** `FORBIDDEN_SSH_FLAGS` omitted `--bird-sock`; `overlay.is_key_revoked` matched full `authorized_keys` lines instead of key fingerprints; `sshd` was not reloaded/stopped on port changes or `SshMode::Disabled`.

### 1.5. Network Security Engine Bypasses (IPS, DNSSEC, HA, Rosenpass, L2 Bridge, Redactor)

* **Multi-packet QUIC Initial & UDP/443 DPI bypass (`firewall-l7-guard`):** `st.quic_client_buf` was appended to but never read, and UDP `packets_seen()` was never incremented — letting fragmented QUIC Initial handshakes (including PQC `X25519MLKEM768`) and arbitrary UDP/443 payloads bypass SNI/ALPN/JA4 checks.
* **TLS inspection bypass & flow table eviction:** Non-standard TLS record lengths/versions returned `None` (treated as non-TLS `Accept`), and FIFO eviction in `HandshakeReassemblyTable` could evict `dropped_permanently` and `allow_no_bypass` flows.
* **DNSSEC strip-downgrade, permanent `NXDOMAIN` blackhole & KeyTrap (`CVE-2023-50387`):** `recursor.rs` skipped `NSEC`/`NSEC3` validation (stripping `DS` silently downgraded zones to unsigned), cached unsigned `NXDOMAIN` entries forever without TTL, lacked `O(S * K)` RSA verification budgets (KeyTrap CPU DoS), did not verify `signer_name`/`labels` or bailiwick boundaries, and `proxy_engine.rs` used non-CSPRNG TXIDs and omitted the `DO` bit from cache keys.
* **HA sync reflection, replay & split-brain (`firewall-ha`):** Shared PSK sync frames lacked sender `node_id`, direction, `boot_epoch`, and encryption; restarting a sender reset `tx_seq` to `1`, causing permanent replay drops on the peer.
* **Silent PQ PSK fallback in Rosenpass & Base64 bug:** Missing PSK files silently fell back to classical `X25519` (`preshared_key = None`), and `base64_decode_32` accepted early `'='` padding leaving zeroed trailing key bytes.
* **L2 Bridge filter offsets, `ct_label` shadowing & secret redaction order:** Hardcoded header offsets in `nft_bridge.rs` could be bypassed via IPv6 Extension Headers / IP options; NDP inspection checked `ip6.saddr` instead of ICMPv6 NA Target Address; inserting a new `Deny` rule above an unchanged `Allow` did not invalidate the old `Allow`'s `ct_label`; `redactor.rs` ran before ANSI escape stripping (`password\x1b[0m=secret`) and missed `psk`/`seed`/BIRD `password "..."`; `anti_ssrf.rs` missed IPv6 `%zone_id` and ISATAP (`::5efe:...`).

---

## 2. Functional Bugs and OS Image Packaging Defects (`mkosi` / `systemd`)

### 2.1. Five OS Image Blockers (`image/`)

1. **Broken `just image-release`:** `mkosi.conf` referenced a non-existent `../target/release/firewall-telemetry` binary (telemetry runs via `firewall-agent --telemetry`).
2. **Immediate `SIGSYS` on eBPF load in `firewall-privileged`:** `SystemCallFilter=@system-service @network-io` omitted `bpf` and `CAP_SYS_ADMIN`; `apply_baseline_sysctls(..., false)` silently swallowed `EPERM` on `/proc/sys/kernel/*`.
3. **Unencrypted `/var` bypassing `Encrypt=tpm2`:** Pre-creating `30-var.conf` at `mkosi` build time prevented first-boot `10-var-luks.conf` from creating a TPM2-encrypted `/var`.
4. **Broken A/B slot switching:** `firewall-update-health.service` requested `ReadWritePaths=/boot/loader/entries` on read-only squashfs while ESP was mounted at `/efi`, and `slot_manager.rs` wrote `.conf` `options` ignored under Secure Boot UKI.
5. **100% IPS telemetry loss:** `firewall-telemetry.service` lacked `RuntimeDirectory=firewall-telemetry`, and `firewall-l7-guard` emitted `L7GuardEvent` while `firewall-agent --telemetry` deserialized `SecurityEvent` with `#[serde(deny_unknown_fields)]`.

### 2.2. Control Plane & Data Plane Functional Bugs

* **Four-Eyes deadlock with `>= 2` admins in config:** `AuthManager` only created the bootstrap `admin`, while `requires_four_eyes_for_stage` counted users in `FirewallConfig.management.users`.
* **Plaintext HTTP & self-lockout during Dual-Bind port changes:** The secondary socket served plaintext HTTP without TLS, bound the old port on `drafts/approve`, and dropped the new port on `confirm`.
* **HTTPS NAT drops at 12 KiB & IPS exit on `ENOBUFS`:** `NFT_QUEUE_FLAG_CPU_FANOUT` split NAT'd `C2S`/`S2C` flows across separate `L7GuardEngine` workers, tripping `HandshakeSizeOverflow` at 12 KiB; `ENOBUFS` exited with `ExitCode::SUCCESS` (not restarted by `Restart=on-failure`).
* **Medium/large policy apply failures (`EMSGSIZE` / `ENOBUFS` in Netlink):** Missing `SO_SNDBUFFORCE` and per-message `NLM_F_ACK` inside atomic batches overflowed socket buffers on ~600+ rules.
* **Standby VIP conflict, bridge VLAN drop, and MSS clamp bug:** `RtNetlinkReconciler` added `floating_vips` on HA Standby, enabled `IFLA_BR_VLAN_FILTERING = 1` without `IFLA_BRIDGE_VLAN_INFO`, and clamped `tcp option maxseg` at `> 1460` without VRF chains.
* **`bird2` prefix filter & `policy-core` parity gaps:** `if net = 10.0.0.0/8` omitted `+` subnet matching and `&desc[..64]` panicked on multi-byte UTF-8; nested `ObjectGroupConfig` dropped child `tag_selector`; `@posture_quarantine` bypassed zone ACLs.

---

## 3. Architecture: Unwired Subsystems ("Library vs Daemon Gap")

| Subsystem | Implemented in Library | Previous Daemon Behavior |
|---|---|---|
| **XDP / NFQUEUE / WireGuard IPC** | Handlers in `p1_ops.rs` & `p2_ops.rs` | `UdsBrokerExecutor` in `saga.rs` never invoked `AttachXdpInterface`, `OpenNfqueueSockets`, or `ConfigureWireguardDevice`. |
| **TC Storm Control / EDT / FQ-CoDel** | Plan generator in `tc_qos.rs` | `_tc_plan` discarded in `p1_ops.rs`; repeat `matchall` returned `-EEXIST`. |
| **Threat Intelligence (`firewall-ti-ingestor`)** | HTTPS feeds, STIX, MMDB, `FeedGuardrails` | `main.rs` read local files only without Guardrails; `saga.rs` overwrote `ti-config.json` with `feeds: []`. |
| **DNS Proxy (`firewall-dns-proxy`)** | DoT `:853`, per-VLAN policies, `@dns_snoop_ip`, `SafeRustRecursor` | `main.rs` listened on `:53` with global policy only and did not push `@dns_snoop_ip`; recursor failed on glueless/compressed `NS`. |
| **HA Failover (`firewall-ha` + API)** | State machine, VIP/GARP, Witness, `/api/v1/ha/force-promote` | `main.rs` omitted conntrack deltas and `DemoteToStandby`; `probe_witness` used bare TCP connect; API mutated local stack state. |
| **Services, Posture SSF, PCAP Ring, Live UI** | `firewall-services`, `posture_ssf.rs`, `pcap_ring.rs`, `pwru` RingBuf | Binaries did not wire `firewall-services`, `posture_ssf`, or `State.pcap_ring`; Live Monitor plotted hardcoded data. |
| **Duplicated API Router** | `http_server.rs` (4,534 lines) | Router duplicated between `InProcess` and `AgentRpc` instead of a single `trait ControlPlaneBackend`. |

---

## 4. Performance & Scalability Findings

1. **Per-packet hot-path allocations & syscalls (`firewall-l7-guard` / `firewall-netlink`):** `NfqSocket::recv_packet` + verdict serialization performed 10–12+ heap allocations per packet; `try_emit_event_nonblocking` opened/closed a socket per event with blocking fallback; `DirectionStream` used `Vec<bool>` and copied contiguous prefixes per segment.
2. **Blocking the 2-thread Tokio runtime under a global mutex (`firewall-agent`):** Synchronous broker IPC, TPM calls, `ML-DSA-65` signing, and `fsync` held `Arc<Mutex<AgentState>>`, risking `WatchdogSec=30` kills; `anti_ssrf.rs` called blocking `to_socket_addrs()`.
3. **Algorithmic bottlenecks (`O(N^2)` / `O(N)`):** Cartesian `iifs x oifs` rule expansion instead of named `@zone_*` sets; quadratic `detect_shadowed_rules`; linear CIDR/EDL scans in `policy-core`; single-entry syscalls instead of Netlink / `BPF_MAP_*_BATCH`; unkeyed `crc32c`/FNV-1a and linear `O(K)` scans in `HeavyKeeperTopK`.

---

## 5. Remediation Roadmap Summary

- **Priority P0 — Security, UB & OS Image Boot:** Fix `firewall-bpf-sys` atomics/ownership/per-CPU sizes; close `StrictMtlsFido2`/WebAuthn/Step-Up/X.509-DER/TPM-EK gaps; harden `/run/firewall` (`1770`) and per-UID `agent.sock` ACLs; resolve all 5 OS image blockers.
- **Priority P1 — Data Plane & Control Plane Correctness:** Fix multi-packet QUIC Initial, NFQUEUE `SCM_RIGHTS` & `ENOBUFS`; add DNSSEC `NSEC`/`NSEC3`, CSPRNG TXID & KeyTrap limits; fix Four-Eyes deadlock, Dual-Bind TLS/port swap, Netlink batch buffers, HA Standby VIPs, Bridge VLAN filtering, `nft_bridge.rs`/`bird2.rs`, and HA sync epochs.
- **Priority P2 — End-to-End Wiring & Performance:** Wire all P1/P2 subsystems in `saga.rs` and daemon `main.rs`; unify `http_server.rs` via `trait ControlPlaneBackend`; eliminate hot-path allocations, move blocking I/O off the global mutex, switch to named zone sets, and batch Netlink/eBPF operations.
