//! `firewall-l7-guard` — Контур 1 P1 inline IPS (100% safe Rust, `0` Linux capabilities через `SCM_RIGHTS`):
//! - `Protocol-Port & ALPN Enforcement` (сброс SSH/HTTP/SOCKS/C2 на портах 443/8443, блокировка `SMB over QUIC` к WAN,
//!   опциональный блок `TLS ECH` и устаревших SSLv3/TLS 1.0/1.1);
//! - `TLS 1.2/1.3` + `QUIC v1/v2` handshake ресборка с защитой от `TTL evasion` и `TCP overlap mismatch`;
//! - `JA4 / JA4S / JA4X` + суффиксный `SNI` (`ArcSwap<SuffixRadixSnapshot>`);
//! - строгий двусторонний `Stream Bypass` (запрещён byte-depth bypass; запрещён на `never_bypass_ports` и `never_bypass_alpn`);
//! - неблокирующий `unix_stream` вывод событий с `Community ID v1` + адаптер `Suricata 8+ EVE`.

pub mod reassembly;
pub mod tls_quic_ja4;

use std::cell::RefCell;
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::BuildHasher as _;
use std::net::IpAddr;
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use firewall_config::{IpsConfig, IpsEngine, IpsFailMode, IpsProfileConfig};
use firewall_netlink::NfqVerdict;
use firewall_netlink::uapi::{
    MARK_IPS_BYPASS, MARK_IPS_DEEP_DPI_REQ, MARK_IPS_NO_FASTPATH, META_IPS_VERDICT_PENDING,
};
use firewall_ti_ingestor::HotDomainFilter;
use packet_core::{DEFAULT_COMMUNITY_ID_SEED, PROTO_TCP, PROTO_UDP, community_id_v1};
use serde::{Deserialize, Serialize};

pub use reassembly::{
    DirectionStream, EvasionViolation, FlowHandshakeState, FlowTrackKey, HandshakeReassemblyTable,
    MAX_HANDSHAKE_BYTES, MAX_HANDSHAKE_PACKETS, MAX_REASSEMBLY_RAM_BYTES, QuicInitialRateLimiter,
    STALE_HANDSHAKE_TTL_SECS, TERMINAL_FLOW_TTL_SECS,
};
pub use tls_quic_ja4::{
    CleartextAnomaly, DecryptedQuicInitial, HandshakeTransport, ParsedClientHello,
    ParsedServerHello, QUIC_VERSION_1, QUIC_VERSION_2, QuicInitialInspection, TlsStreamParseResult,
    build_test_quic_initial_packet, build_test_quic_initial_packet_at_offset,
    build_test_quic_retry_packet, build_test_quic_server_initial_packet,
    compute_ja4x_from_tls12_certificate_record, decrypt_and_parse_quic_initial,
    decrypt_quic_initial_frames, decrypt_quic_server_initial_frames, detect_non_tls_cleartext,
    inspect_tls_record_client_hello, inspect_tls_record_server_hello, parse_and_verify_quic_retry,
    parse_tls_client_hello_body, parse_tls_record_client_hello, parse_tls_record_server_hello,
    parse_tls_server_hello_body,
};

/// Максимальное число C2S UDP-пакетов после валидации `QUIC ClientHello`, пропускаемых в ожидании `ServerHello`.
const MAX_PRE_SH_QUIC_C2S_PACKETS: u16 = 16;
/// Максимальный объём C2S UDP-байт после валидации `QUIC ClientHello`, пропускаемых до прихода `ServerHello`.
const MAX_PRE_SH_QUIC_C2S_BYTES: u32 = 24_576;

/// Входной мета-пакет для движка `L7GuardEngine` (извлекается из `NFQUEUE` payload + metadata).
#[derive(Clone, Debug)]
pub struct InspectionPacket<'a> {
    pub ct_id: u32,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub l4_proto: u8,
    pub ttl: u8,
    pub tcp_seq: u32,
    pub is_reply_dir: bool,
    pub is_egress_wan: bool,
    pub current_mark: u32,
    pub payload: &'a [u8],
    pub now_unix: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct L7GuardEvent {
    pub timestamp_unix: u64,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub proto: u8,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub community_id: String,
    pub action: String,
    pub reason: String,
    pub sni: Option<String>,
    pub alpn: Option<String>,
    pub ja4: Option<String>,
    pub ja4s: Option<String>,
    pub ja4x: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L7VerdictDecision {
    pub verdict: NfqVerdict,
    /// Новая метка (если нужно обновить `ct mark`; `NfqSocket` добавит `META_IPS_VERDICT_PENDING`).
    pub set_mark: Option<u32>,
    pub event: Option<L7GuardEvent>,
}

/// Инлайн-движок Контура 1 (`firewall-l7-guard`).
pub struct L7GuardEngine {
    cfg: IpsConfig,
    reassembly: HandshakeReassemblyTable,
    quic_limiter: QuicInitialRateLimiter,
    domain_filter: Arc<HotDomainFilter>,
    blocked_ja4: BTreeSet<String>,
    bypass_allowed_alpns: BTreeSet<String>,
    domain_objects: BTreeMap<String, Vec<String>>,
    url_objects: BTreeMap<String, Vec<String>>,
}

impl L7GuardEngine {
    #[must_use]
    pub fn new(cfg: IpsConfig, domain_filter: Arc<HotDomainFilter>) -> Self {
        Self::with_ram_budget(cfg, domain_filter, MAX_REASSEMBLY_RAM_BYTES)
    }

    #[must_use]
    pub fn with_ram_budget(
        cfg: IpsConfig,
        domain_filter: Arc<HotDomainFilter>,
        max_ram_bytes: usize,
    ) -> Self {
        let reassembly = HandshakeReassemblyTable::new(max_ram_bytes, cfg.min_transit_ttl);
        let mut bypass_allowed_alpns = BTreeSet::new();
        for a in ["h2", "http/1.1", "h3"] {
            bypass_allowed_alpns.insert(a.to_owned());
        }
        Self {
            cfg,
            reassembly,
            quic_limiter: QuicInitialRateLimiter::new(250, 8192),
            domain_filter,
            blocked_ja4: BTreeSet::new(),
            bypass_allowed_alpns,
            domain_objects: BTreeMap::new(),
            url_objects: BTreeMap::new(),
        }
    }

    pub fn update_config(&mut self, cfg: IpsConfig) {
        self.cfg = cfg;
    }

    /// Обновляет скомпилированные объекты `Domain` и `URL` для привязки к `IpsProfileConfig`.
    pub fn update_l7_objects(
        &mut self,
        domains: BTreeMap<String, Vec<String>>,
        urls: BTreeMap<String, Vec<String>>,
    ) {
        self.domain_objects = domains;
        self.url_objects = urls;
    }

    pub fn add_blocked_ja4(&mut self, ja4: impl Into<String>) {
        self.blocked_ja4.insert(ja4.into());
    }

    pub fn set_blocked_ja4(&mut self, blocked: BTreeSet<String>) {
        self.blocked_ja4 = blocked;
    }

    #[must_use]
    pub fn reassembly_active_flows(&self) -> usize {
        self.reassembly.active_flows()
    }

    /// Инспектирует пакет и возвращает решение `NFQUEUE` + опциональный `L7GuardEvent` (с `Community ID v1`).
    pub fn inspect_packet(
        &mut self,
        pkt: &InspectionPacket<'_>,
        profile: &IpsProfileConfig,
    ) -> L7VerdictDecision {
        self.inspect_packet_with_wire_server_port(pkt, profile, None)
    }

    /// Обработчик пакета из `NFQUEUE` с явным пост-DNAT серверным портом `wire_server_port`
    /// (сохраняет канонический `FlowTrackKey` по `CTA_TUPLE_ORIG`, но применяет `never_bypass_ports`
    /// и `enforce_protocol_on_port` к обоим портам — внешнему VIP и реальному пост-DNAT порту сервера).
    pub fn inspect_packet_with_wire_server_port(
        &mut self,
        pkt: &InspectionPacket<'_>,
        profile: &IpsProfileConfig,
        wire_server_port: Option<u16>,
    ) -> L7VerdictDecision {
        // 1. Защита от TTL-evasion во время рукопожатия
        if let Err(ev) = self.reassembly.check_transit_ttl(pkt.ttl) {
            return self.drop_with_event(
                pkt,
                &format!("evasion:{ev:?}"),
                None,
                None,
                None,
                None,
                None,
            );
        }

        let canonical_key = if pkt.is_reply_dir {
            FlowTrackKey {
                ct_id: pkt.ct_id,
                src_ip: pkt.dst_ip,
                dst_ip: pkt.src_ip,
                src_port: pkt.dst_port,
                dst_port: pkt.src_port,
                proto: pkt.l4_proto,
            }
        } else {
            FlowTrackKey {
                ct_id: pkt.ct_id,
                src_ip: pkt.src_ip,
                dst_ip: pkt.dst_ip,
                src_port: pkt.src_port,
                dst_port: pkt.dst_port,
                proto: pkt.l4_proto,
            }
        };

        // 2. UDP/QUIC инспекция (RFC 9001 v1 + RFC 9369 v2)
        if pkt.l4_proto == PROTO_UDP {
            return self.inspect_udp_quic(pkt, profile, canonical_key, wire_server_port);
        }

        // 3. TCP/TLS инспекция с ресборкой и защитой от TCP overlap mismatch
        if pkt.l4_proto == PROTO_TCP {
            return self.inspect_tcp_tls(pkt, profile, canonical_key, wire_server_port);
        }

        L7VerdictDecision {
            verdict: NfqVerdict::Accept,
            set_mark: None,
            event: None,
        }
    }

    fn inspect_udp_quic(
        &mut self,
        pkt: &InspectionPacket<'_>,
        profile: &IpsProfileConfig,
        key: FlowTrackKey,
        wire_server_port: Option<u16>,
    ) -> L7VerdictDecision {
        // 0. Проверяем терминальные состояния потока ДО любых разборов (как для C2S, так и для S2C)
        let mut dropped_ctx: Option<(Option<String>, Option<String>, Option<String>)> = None;
        let mut already_done = false;
        let mut c2s_already_validated = false;
        let mut retry_already_processed = false;
        let mut cached_dcid: Option<Vec<u8>> = None;
        {
            let st = self.reassembly.get_or_insert(key, pkt.now_unix);
            if st.dropped_permanently {
                dropped_ctx = Some((st.sni.clone(), st.negotiated_alpn.clone(), st.ja4.clone()));
            } else if st.inspection_completed {
                already_done = true;
            } else {
                c2s_already_validated = st.client_hello_validated;
                retry_already_processed = st.quic_retry_processed;
                cached_dcid = st.quic_initial_dcid.clone();
            }
        }
        if let Some((drop_sni, drop_alpn, drop_ja4)) = dropped_ctx {
            return self.drop_with_event(
                pkt,
                "flow_previously_dropped",
                drop_sni,
                drop_alpn,
                drop_ja4,
                None,
                None,
            );
        }
        if already_done {
            return L7VerdictDecision {
                verdict: NfqVerdict::Accept,
                set_mark: None,
                event: None,
            };
        }

        let is_enforced_port = matches!(key.dst_port, 443 | 8443)
            || wire_server_port.is_some_and(|wp| matches!(wp, 443 | 8443));

        if pkt.is_reply_dir {
            // Ответный QUIC-пакет от сервера (S2C):
            // 1. Всегда считаем S2C пакеты в `st.s2c` (не допускаем бесконечный S2C UDP Accept при неполном C2S!).
            // 2. Валидируем подлинный AEAD-зашифрованный QUIC Server Initial (`"server in"` от `st.quic_initial_dcid`)
            //    и разбираем TLS `ServerHello` (+ `JA4S` и `is_legacy_tls`), прежде чем выдать `MARK_IPS_BYPASS`!
            let is_vn = pkt.payload.len() >= 7
                && (pkt.payload[0] & 0x80) != 0
                && u32::from_be_bytes([
                    pkt.payload[1],
                    pkt.payload[2],
                    pkt.payload[3],
                    pkt.payload[4],
                ]) == 0;
            let is_retry = pkt.payload.len() >= 23 && (pkt.payload[0] & 0xC0) == 0xC0 && {
                let ver = u32::from_be_bytes([
                    pkt.payload[1],
                    pkt.payload[2],
                    pkt.payload[3],
                    pkt.payload[4],
                ]);
                let ptype = (pkt.payload[0] & 0x30) >> 4;
                (ver == QUIC_VERSION_1 && ptype == 0x03) || (ver == QUIC_VERSION_2 && ptype == 0x00)
            };

            if is_retry {
                let verified_new_scid = if retry_already_processed {
                    None
                } else {
                    cached_dcid
                        .as_deref()
                        .and_then(|odcid| parse_and_verify_quic_retry(pkt.payload, odcid))
                };
                if let Some(new_scid) = verified_new_scid {
                    let (over_budget, ob, nb) = {
                        let st = self.reassembly.get_or_insert(key, pkt.now_unix);
                        let ob = st.accounted_bytes();
                        let err = st.s2c.push_crypto_frame(0, &[]).err();
                        if err.is_some() {
                            st.dropped_permanently = true;
                            st.compact_for_terminal();
                        } else {
                            // Обновляем DCID на серверный Retry SCID (RFC 9001 §5.2) и переводим поток
                            // в ожидание повторного Client Initial с Retry Token и последующего Server Initial.
                            st.quic_initial_dcid = Some(new_scid);
                            st.quic_retry_processed = true;
                            st.client_hello_validated = false;
                            st.post_ch_c2s_packets = 0;
                            st.post_ch_c2s_bytes = 0;
                            st.c2s = DirectionStream::default();
                        }
                        (err, ob, st.accounted_bytes())
                    };
                    self.reassembly.account_delta_and_evict(&key, ob, nb);
                    if let Some(ev) = over_budget {
                        return self.drop_with_event(
                            pkt,
                            &format!("quic_s2c_handshake_budget_exceeded:{ev:?}"),
                            None,
                            None,
                            None,
                            None,
                            None,
                        );
                    }
                    return L7VerdictDecision {
                        verdict: NfqVerdict::Accept,
                        set_mark: None,
                        event: None,
                    };
                }
                if profile.enforce_protocol_on_port && is_enforced_port {
                    let (ob, nb) = {
                        let st = self.reassembly.get_or_insert(key, pkt.now_unix);
                        let ob = st.accounted_bytes();
                        st.dropped_permanently = true;
                        st.compact_for_terminal();
                        (ob, st.accounted_bytes())
                    };
                    self.reassembly.account_delta_and_evict(&key, ob, nb);
                    return self.drop_with_event(
                        pkt,
                        "invalid_or_duplicate_quic_retry_on_443",
                        None,
                        None,
                        None,
                        None,
                        None,
                    );
                }
                let (over_budget, ob, nb) = {
                    let st = self.reassembly.get_or_insert(key, pkt.now_unix);
                    let ob = st.accounted_bytes();
                    let err = st.s2c.push_crypto_frame(0, &[]).err();
                    if err.is_some() {
                        st.dropped_permanently = true;
                        st.compact_for_terminal();
                    }
                    (err, ob, st.accounted_bytes())
                };
                self.reassembly.account_delta_and_evict(&key, ob, nb);
                if let Some(ev) = over_budget {
                    return self.drop_with_event(
                        pkt,
                        &format!("quic_s2c_handshake_budget_exceeded:{ev:?}"),
                        None,
                        None,
                        None,
                        None,
                        None,
                    );
                }
                return L7VerdictDecision {
                    verdict: NfqVerdict::Accept,
                    set_mark: None,
                    event: None,
                };
            }

            if is_vn {
                let (over_budget, ob, nb) = {
                    let st = self.reassembly.get_or_insert(key, pkt.now_unix);
                    let ob = st.accounted_bytes();
                    let err = st.s2c.push_crypto_frame(0, &[]).err();
                    if err.is_some() {
                        st.dropped_permanently = true;
                        st.compact_for_terminal();
                    }
                    (err, ob, st.accounted_bytes())
                };
                self.reassembly.account_delta_and_evict(&key, ob, nb);
                if let Some(ev) = over_budget {
                    return self.drop_with_event(
                        pkt,
                        &format!("quic_s2c_handshake_budget_exceeded:{ev:?}"),
                        None,
                        None,
                        None,
                        None,
                        None,
                    );
                }
                return L7VerdictDecision {
                    verdict: NfqVerdict::Accept,
                    set_mark: None,
                    event: None,
                };
            }

            let dec_server = cached_dcid
                .as_deref()
                .and_then(|dcid| decrypt_quic_server_initial_frames(pkt.payload, dcid));

            let Some(dec_srv) = dec_server else {
                // Поддельный/неаутентифицированный S2C UDP-пакет на 443/8443:
                // немедленно дропаем при `enforce_protocol_on_port`, а на других портах учитываем в лимите S2C!
                if profile.enforce_protocol_on_port && is_enforced_port {
                    let (ob, nb) = {
                        let st = self.reassembly.get_or_insert(key, pkt.now_unix);
                        let ob = st.accounted_bytes();
                        st.dropped_permanently = true;
                        st.compact_for_terminal();
                        (ob, st.accounted_bytes())
                    };
                    self.reassembly.account_delta_and_evict(&key, ob, nb);
                    return self.drop_with_event(
                        pkt,
                        "unauthenticated_quic_server_initial_on_443",
                        None,
                        None,
                        None,
                        None,
                        None,
                    );
                }
                let (over_budget, ob, nb) = {
                    let st = self.reassembly.get_or_insert(key, pkt.now_unix);
                    let ob = st.accounted_bytes();
                    let err = st.s2c.push_crypto_frame(0, &[]).err();
                    if err.is_some() {
                        st.dropped_permanently = true;
                        st.compact_for_terminal();
                    }
                    (err, ob, st.accounted_bytes())
                };
                self.reassembly.account_delta_and_evict(&key, ob, nb);
                if let Some(ev) = over_budget {
                    return self.drop_with_event(
                        pkt,
                        &format!("quic_s2c_handshake_budget_exceeded:{ev:?}"),
                        None,
                        None,
                        None,
                        None,
                        None,
                    );
                }
                return L7VerdictDecision {
                    verdict: NfqVerdict::Accept,
                    set_mark: None,
                    event: None,
                };
            };

            enum QuicS2cOutcome {
                NeedMore,
                Drop(&'static str, Option<String>, Option<String>, Option<String>),
                DropEvasion(EvasionViolation),
                Validated {
                    validated: bool,
                    alpn: Option<String>,
                    offered_alpns: Vec<String>,
                    sni: Option<String>,
                    ja4: Option<String>,
                    ja4s: Option<String>,
                    server_alpn_encrypted: bool,
                },
            }

            let (s2c_outcome, ob, nb) = {
                let st = self.reassembly.get_or_insert(key, pkt.now_unix);
                let ob = st.accounted_bytes();
                let mut push_res: Result<(), EvasionViolation> = Ok(());
                if dec_srv.crypto_chunks.is_empty() {
                    if let Err(e) = st.s2c.push_crypto_frame(0, &[]) {
                        push_res = Err(e);
                    }
                } else {
                    for (off, data) in &dec_srv.crypto_chunks {
                        if let Err(e) = st.s2c.push_crypto_frame(*off, data) {
                            push_res = Err(e);
                            break;
                        }
                    }
                }
                let out = match push_res {
                    Err(ev) => {
                        st.dropped_permanently = true;
                        st.compact_for_terminal();
                        QuicS2cOutcome::DropEvasion(ev)
                    }
                    Ok(()) => {
                        let prefix = st.s2c.contiguous_prefix();
                        if prefix.is_empty() {
                            QuicS2cOutcome::NeedMore
                        } else if prefix[0] != 0x02 {
                            st.dropped_permanently = true;
                            st.compact_for_terminal();
                            QuicS2cOutcome::Drop(
                                "quic_server_initial_crypto_not_server_hello",
                                None,
                                None,
                                None,
                            )
                        } else if prefix.len() < 4 {
                            QuicS2cOutcome::NeedMore
                        } else {
                            let sh_len = (usize::from(prefix[1]) << 16)
                                | (usize::from(prefix[2]) << 8)
                                | usize::from(prefix[3]);
                            if 4 + sh_len > MAX_HANDSHAKE_BYTES {
                                st.dropped_permanently = true;
                                st.compact_for_terminal();
                                QuicS2cOutcome::Drop(
                                    "quic_server_hello_oversized",
                                    None,
                                    None,
                                    None,
                                )
                            } else if prefix.len() < 4 + sh_len {
                                QuicS2cOutcome::NeedMore
                            } else if let Some(sh) = parse_tls_server_hello_body(
                                &prefix[4..4 + sh_len],
                                HandshakeTransport::Quic,
                            ) {
                                if sh.is_legacy_tls && profile.enforce_protocol_on_port {
                                    st.dropped_permanently = true;
                                    st.compact_for_terminal();
                                    QuicS2cOutcome::Drop(
                                        "legacy_tls_quic_server_hello_blocked",
                                        sh.chosen_alpn,
                                        Some(sh.ja4s),
                                        None,
                                    )
                                } else {
                                    let server_alpn_encrypted = sh.chosen_alpn.is_none();
                                    st.server_hello_validated = true;
                                    st.ja4s = Some(sh.ja4s);
                                    if let Some(chosen) = sh.chosen_alpn {
                                        st.negotiated_alpn = Some(chosen);
                                    }
                                    QuicS2cOutcome::Validated {
                                        validated: st.client_hello_validated
                                            && st.server_hello_validated,
                                        alpn: st.negotiated_alpn.clone(),
                                        offered_alpns: st.client_offered_alpns.clone(),
                                        sni: st.sni.clone(),
                                        ja4: st.ja4.clone(),
                                        ja4s: st.ja4s.clone(),
                                        server_alpn_encrypted,
                                    }
                                }
                            } else {
                                st.dropped_permanently = true;
                                st.compact_for_terminal();
                                QuicS2cOutcome::Drop(
                                    "malformed_quic_server_hello",
                                    None,
                                    None,
                                    None,
                                )
                            }
                        }
                    }
                };
                (out, ob, st.accounted_bytes())
            };
            self.reassembly.account_delta_and_evict(&key, ob, nb);

            let (validated, alpn, offered_alpns, sni, ja4, ja4s_out, server_alpn_encrypted) =
                match s2c_outcome {
                    QuicS2cOutcome::NeedMore => {
                        return L7VerdictDecision {
                            verdict: NfqVerdict::Accept,
                            set_mark: None,
                            event: None,
                        };
                    }
                    QuicS2cOutcome::DropEvasion(ev) => {
                        return self.drop_with_event(
                            pkt,
                            &format!("quic_s2c_crypto_reassembly_evasion:{ev:?}"),
                            None,
                            None,
                            None,
                            None,
                            None,
                        );
                    }
                    QuicS2cOutcome::Drop(reason, alpn, ja4s, ja4x) => {
                        return self.drop_with_event(pkt, reason, None, alpn, None, ja4s, ja4x);
                    }
                    QuicS2cOutcome::Validated {
                        validated,
                        alpn,
                        offered_alpns,
                        sni,
                        ja4,
                        ja4s,
                        server_alpn_encrypted,
                    } => (
                        validated,
                        alpn,
                        offered_alpns,
                        sni,
                        ja4,
                        ja4s,
                        server_alpn_encrypted,
                    ),
                };

            if validated {
                let dec = self.finalize_bilateral_verdict(
                    pkt,
                    profile,
                    key.dst_port,
                    wire_server_port,
                    alpn,
                    &offered_alpns,
                    server_alpn_encrypted,
                    sni,
                    ja4,
                    ja4s_out,
                    None,
                );
                let bypass = dec.set_mark.is_some();
                let (old_b, new_b) = {
                    let st = self.reassembly.get_or_insert(key, pkt.now_unix);
                    let ob = st.accounted_bytes();
                    st.inspection_completed = true;
                    st.bypass_granted = bypass;
                    st.compact_for_terminal();
                    (ob, st.accounted_bytes())
                };
                self.reassembly.account_delta_and_evict(&key, old_b, new_b);
                return dec;
            }
            return L7VerdictDecision {
                verdict: NfqVerdict::Accept,
                set_mark: None,
                event: None,
            };
        }

        // C2S: если ClientHello уже провалидирован, пропускаем ограниченный бюджет пакетов/байт
        // (`<= 16` пакетов и `<= 24 КиБ`) до получения подлинного `Server Initial` (`ServerHello`),
        // блокируя одностороннюю эксфильтрацию по UDP/443 без ответа сервера!
        if c2s_already_validated {
            if profile.enforce_protocol_on_port
                && is_enforced_port
                && pkt.payload.first().is_none_or(|&b| (b & 0x40) == 0)
            {
                let (ob, nb) = {
                    let st = self.reassembly.get_or_insert(key, pkt.now_unix);
                    let ob = st.accounted_bytes();
                    st.dropped_permanently = true;
                    st.compact_for_terminal();
                    (ob, st.accounted_bytes())
                };
                self.reassembly.account_delta_and_evict(&key, ob, nb);
                return self.drop_with_event(
                    pkt,
                    "protocol_port_mismatch_non_quic_post_ch_on_443",
                    None,
                    None,
                    None,
                    None,
                    None,
                );
            }
            let (over_budget, ob, nb) = {
                let st = self.reassembly.get_or_insert(key, pkt.now_unix);
                let ob = st.accounted_bytes();
                st.post_ch_c2s_packets = st.post_ch_c2s_packets.saturating_add(1);
                st.post_ch_c2s_bytes = st
                    .post_ch_c2s_bytes
                    .saturating_add(u32::try_from(pkt.payload.len()).unwrap_or(u32::MAX));
                let exceeded = st.post_ch_c2s_packets > MAX_PRE_SH_QUIC_C2S_PACKETS
                    || st.post_ch_c2s_bytes > MAX_PRE_SH_QUIC_C2S_BYTES;
                if exceeded {
                    st.dropped_permanently = true;
                    st.compact_for_terminal();
                }
                (exceeded, ob, st.accounted_bytes())
            };
            self.reassembly.account_delta_and_evict(&key, ob, nb);
            if over_budget {
                return self.drop_with_event(
                    pkt,
                    "quic_unilateral_c2s_without_server_hello_budget_exceeded",
                    None,
                    None,
                    None,
                    None,
                    None,
                );
            }
            return L7VerdictDecision {
                verdict: NfqVerdict::Accept,
                set_mark: None,
                event: None,
            };
        }

        // Защита от QUIC Initial UDP CPU DoS
        if !self.quic_limiter.allow(pkt.src_ip, pkt.now_unix) {
            return self.drop_with_event(
                pkt,
                "quic_initial_cpu_dos_ratelimit",
                None,
                None,
                None,
                None,
                None,
            );
        }

        // Расшифровываем QUIC v1/v2 Initial пакеты (с проверкой AES-128-GCM тега!) и извлекаем CRYPTO-чанки.
        // Произвольный C2-мусор по UDP/443 с первым байтом 0xC0..0xFF не проходит AEAD и НЕМЕДЛЕННО дропается на пакете #1!
        let Some(dec_quic) = decrypt_quic_initial_frames(pkt.payload, cached_dcid.as_deref())
        else {
            if profile.enforce_protocol_on_port && is_enforced_port {
                let (ob, nb) = {
                    let st = self.reassembly.get_or_insert(key, pkt.now_unix);
                    let ob = st.accounted_bytes();
                    st.dropped_permanently = true;
                    st.compact_for_terminal();
                    (ob, st.accounted_bytes())
                };
                self.reassembly.account_delta_and_evict(&key, ob, nb);
                return self.drop_with_event(
                    pkt,
                    "protocol_port_mismatch_non_quic_on_443",
                    None,
                    None,
                    None,
                    None,
                    None,
                );
            }
            return L7VerdictDecision {
                verdict: NfqVerdict::Accept,
                set_mark: None,
                event: None,
            };
        };

        // Собираем расшифрованные CRYPTO-чанки в `st.c2s` без `.to_vec()` копий (поддерживает 2+ пакетные PQC Initial!)
        enum QuicC2sOutcome {
            NeedMore,
            DropEvasion(EvasionViolation),
            DropStatic(&'static str),
            Parsed(ParsedClientHello),
        }

        let (c2s_outcome, ob, nb) = {
            let st = self.reassembly.get_or_insert(key, pkt.now_unix);
            let ob = st.accounted_bytes();
            if st.quic_initial_dcid.is_none() {
                st.quic_initial_dcid = Some(dec_quic.dcid);
            }
            let mut push_res: Result<(), EvasionViolation> = Ok(());
            if dec_quic.crypto_chunks.is_empty() {
                if let Err(e) = st.c2s.push_crypto_frame(0, &[]) {
                    push_res = Err(e);
                }
            } else {
                for (off, data) in &dec_quic.crypto_chunks {
                    if let Err(e) = st.c2s.push_crypto_frame(*off, data) {
                        push_res = Err(e);
                        break;
                    }
                }
            }
            let out = match push_res {
                Err(ev) => {
                    st.dropped_permanently = true;
                    st.compact_for_terminal();
                    QuicC2sOutcome::DropEvasion(ev)
                }
                Ok(()) => {
                    let prefix = st.c2s.contiguous_prefix();
                    if prefix.is_empty() {
                        QuicC2sOutcome::NeedMore
                    } else if prefix[0] != 0x01 {
                        st.dropped_permanently = true;
                        st.compact_for_terminal();
                        QuicC2sOutcome::DropStatic("quic_initial_crypto_not_client_hello")
                    } else if prefix.len() < 4 {
                        QuicC2sOutcome::NeedMore
                    } else {
                        let ch_len = (usize::from(prefix[1]) << 16)
                            | (usize::from(prefix[2]) << 8)
                            | usize::from(prefix[3]);
                        if 4 + ch_len > MAX_HANDSHAKE_BYTES {
                            st.dropped_permanently = true;
                            st.compact_for_terminal();
                            QuicC2sOutcome::DropStatic("quic_client_hello_oversized")
                        } else if prefix.len() < 4 + ch_len {
                            QuicC2sOutcome::NeedMore
                        } else if let Some(ch) = parse_tls_client_hello_body(
                            &prefix[4..4 + ch_len],
                            HandshakeTransport::Quic,
                        ) {
                            QuicC2sOutcome::Parsed(ch)
                        } else {
                            st.dropped_permanently = true;
                            st.compact_for_terminal();
                            QuicC2sOutcome::DropStatic("malformed_quic_client_hello")
                        }
                    }
                }
            };
            (out, ob, st.accounted_bytes())
        };
        self.reassembly.account_delta_and_evict(&key, ob, nb);

        let ch = match c2s_outcome {
            QuicC2sOutcome::NeedMore => {
                // Внеочередной пакет #2 (offset > 0) или ACK-only Initial — ждём оставшиеся фрагменты.
                return L7VerdictDecision {
                    verdict: NfqVerdict::Accept,
                    set_mark: None,
                    event: None,
                };
            }
            QuicC2sOutcome::DropEvasion(ev) => {
                return self.drop_with_event(
                    pkt,
                    &format!("quic_crypto_reassembly_evasion:{ev:?}"),
                    None,
                    None,
                    None,
                    None,
                    None,
                );
            }
            QuicC2sOutcome::DropStatic(reason) => {
                return self.drop_with_event(pkt, reason, None, None, None, None, None);
            }
            QuicC2sOutcome::Parsed(ch) => ch,
        };

        // КРИТИЧНО: блокируем исходящий SMB over QUIC (ALPN "smb") на WAN!
        if pkt.is_egress_wan && ch.alpns.iter().any(|a| a.eq_ignore_ascii_case("smb")) {
            let (ob2, nb2) = {
                let st = self.reassembly.get_or_insert(key, pkt.now_unix);
                let ob = st.accounted_bytes();
                st.dropped_permanently = true;
                st.compact_for_terminal();
                (ob, st.accounted_bytes())
            };
            self.reassembly.account_delta_and_evict(&key, ob2, nb2);
            return self.drop_with_event(
                pkt,
                "smb_over_quic_to_wan_blocked",
                ch.sni.clone(),
                Some("smb".to_owned()),
                Some(ch.ja4.clone()),
                None,
                None,
            );
        }

        if let Some(drop_dec) = self.check_client_hello_policy(pkt, profile, &ch) {
            let (ob2, nb2) = {
                let st = self.reassembly.get_or_insert(key, pkt.now_unix);
                let ob = st.accounted_bytes();
                st.dropped_permanently = true;
                st.compact_for_terminal();
                (ob, st.accounted_bytes())
            };
            self.reassembly.account_delta_and_evict(&key, ob2, nb2);
            return drop_dec;
        }

        let (server_already_ok, old_b, new_b, alpn, offered_alpns, sni, ja4, ja4s_opt) = {
            let st = self.reassembly.get_or_insert(key, pkt.now_unix);
            let ob = st.accounted_bytes();
            st.client_hello_validated = true;
            st.sni = ch.sni;
            st.ja4 = Some(ch.ja4);
            st.client_offered_alpns = ch.alpns.clone();
            if st.negotiated_alpn.is_none() {
                st.negotiated_alpn = ch.alpns.first().cloned();
            }
            st.c2s.clear_buffers();
            (
                st.server_hello_validated,
                ob,
                st.accounted_bytes(),
                st.negotiated_alpn.clone(),
                st.client_offered_alpns.clone(),
                st.sni.clone(),
                st.ja4.clone(),
                st.ja4s.clone(),
            )
        };
        self.reassembly.account_delta_and_evict(&key, old_b, new_b);

        if server_already_ok {
            let dec = self.finalize_bilateral_verdict(
                pkt,
                profile,
                key.dst_port,
                wire_server_port,
                alpn,
                &offered_alpns,
                true,
                sni,
                ja4,
                ja4s_opt,
                None,
            );
            let bypass = dec.set_mark.is_some();
            let (ob2, nb2) = {
                let st = self.reassembly.get_or_insert(key, pkt.now_unix);
                let ob = st.accounted_bytes();
                st.inspection_completed = true;
                st.bypass_granted = bypass;
                st.compact_for_terminal();
                (ob, st.accounted_bytes())
            };
            self.reassembly.account_delta_and_evict(&key, ob2, nb2);
            return dec;
        }

        // Никогда не выдаём Stream Bypass на одностороннем ClientHello! Ждём ответ сервера.
        L7VerdictDecision {
            verdict: NfqVerdict::Accept,
            set_mark: None,
            event: None,
        }
    }

    fn inspect_tcp_tls(
        &mut self,
        pkt: &InspectionPacket<'_>,
        profile: &IpsProfileConfig,
        key: FlowTrackKey,
        wire_server_port: Option<u16>,
    ) -> L7VerdictDecision {
        // Проверяем терминальные состояния потока ДО ресборки (защита от обрыва `allow_no_bypass` на 12 КиБ
        // и защита от обхода gap-insertion после `HandshakeSizeOverflow`!)
        let mut dropped_ctx = None;
        let mut already_done = false;
        {
            let st = self.reassembly.get_or_insert(key, pkt.now_unix);
            if st.dropped_permanently {
                dropped_ctx = Some((
                    st.sni.clone(),
                    st.negotiated_alpn.clone(),
                    st.ja4.clone(),
                    st.ja4s.clone(),
                    st.ja4x.clone(),
                ));
            } else if st.inspection_completed {
                already_done = true;
            }
        }
        if let Some((drop_sni, drop_alpn, drop_ja4, drop_ja4s, drop_ja4x)) = dropped_ctx {
            return self.drop_with_event(
                pkt,
                "tcp_flow_permanently_dropped",
                drop_sni,
                drop_alpn,
                drop_ja4,
                drop_ja4s,
                drop_ja4x,
            );
        }
        if already_done {
            return L7VerdictDecision {
                verdict: NfqVerdict::Accept,
                set_mark: None,
                event: None,
            };
        }

        if pkt.payload.is_empty() {
            return L7VerdictDecision {
                verdict: NfqVerdict::Accept,
                set_mark: None,
                event: None,
            };
        }

        let is_enforced_port = matches!(key.dst_port, 443 | 8443)
            || wire_server_port.is_some_and(|wp| matches!(wp, 443 | 8443));

        enum TcpStepOutcome {
            AcceptNoMark,
            DropEvasion(EvasionViolation),
            DropReason {
                reason: String,
                alpn: Option<String>,
                ja4s: Option<String>,
                ja4x: Option<String>,
            },
            CheckClientHello(ParsedClientHello),
            BilateralServerHello {
                alpn: Option<String>,
                offered_alpns: Vec<String>,
                server_alpn_encrypted: bool,
                sni: Option<String>,
                ja4: Option<String>,
                ja4s: String,
                ja4x: Option<String>,
            },
        }

        // Парсим `contiguous_prefix()` прямо in-place без `.to_vec()` копий и повторных lookup'ов!
        let (step, old_bytes, new_bytes) = {
            let st = self.reassembly.get_or_insert(key, pkt.now_unix);
            let ob = st.accounted_bytes();
            let outcome = if !pkt.is_reply_dir {
                match st.c2s.push_tcp_segment(pkt.tcp_seq, pkt.payload) {
                    Err(ev) => {
                        st.dropped_permanently = true;
                        st.c2s.clear_buffers();
                        st.s2c.clear_buffers();
                        TcpStepOutcome::DropEvasion(ev)
                    }
                    Ok(_) => {
                        let assembled = st.c2s.contiguous_prefix();
                        if profile.enforce_protocol_on_port
                            && is_enforced_port
                            && let Some(anom) = detect_non_tls_cleartext(assembled)
                        {
                            st.dropped_permanently = true;
                            st.compact_for_terminal();
                            TcpStepOutcome::DropReason {
                                reason: format!("protocol_port_mismatch:{anom:?}"),
                                alpn: None,
                                ja4s: None,
                                ja4x: None,
                            }
                        } else if assembled.first() == Some(&0x16) {
                            match inspect_tls_record_client_hello(assembled) {
                                TlsStreamParseResult::Parsed(ch) => {
                                    TcpStepOutcome::CheckClientHello(ch)
                                }
                                TlsStreamParseResult::Malformed(reason) => {
                                    st.dropped_permanently = true;
                                    st.compact_for_terminal();
                                    TcpStepOutcome::DropReason {
                                        reason: format!("tls_record_evasion:{reason}"),
                                        alpn: None,
                                        ja4s: None,
                                        ja4x: None,
                                    }
                                }
                                TlsStreamParseResult::NeedMoreData => {
                                    if st.c2s.packets_seen() >= 3 && assembled.len() < 6 {
                                        st.dropped_permanently = true;
                                        st.compact_for_terminal();
                                        TcpStepOutcome::DropReason {
                                            reason: "tls_tiny_fragment_evasion".to_owned(),
                                            alpn: None,
                                            ja4s: None,
                                            ja4x: None,
                                        }
                                    } else {
                                        TcpStepOutcome::AcceptNoMark
                                    }
                                }
                            }
                        } else if (!profile.blocked_url_objects.is_empty()
                            || !profile.blocked_domain_objects.is_empty())
                            && let Some((http_host, http_path)) =
                                extract_cleartext_http_host_and_path(assembled)
                        {
                            if let Some(reason) = Self::check_l7_host_path_policy_maps(
                                &self.domain_objects,
                                &self.url_objects,
                                profile,
                                &http_host,
                                Some(&http_path),
                            ) {
                                st.dropped_permanently = true;
                                st.sni = Some(http_host);
                                st.compact_for_terminal();
                                TcpStepOutcome::DropReason {
                                    reason,
                                    alpn: Some("http/1.1".to_owned()),
                                    ja4s: None,
                                    ja4x: None,
                                }
                            } else {
                                TcpStepOutcome::AcceptNoMark
                            }
                        } else {
                            TcpStepOutcome::AcceptNoMark
                        }
                    }
                }
            } else {
                match st.s2c.push_tcp_segment(pkt.tcp_seq, pkt.payload) {
                    Err(ev) => {
                        st.dropped_permanently = true;
                        st.c2s.clear_buffers();
                        st.s2c.clear_buffers();
                        TcpStepOutcome::DropEvasion(ev)
                    }
                    Ok(_) => {
                        let assembled = st.s2c.contiguous_prefix();
                        let ja4x = compute_ja4x_from_tls12_certificate_record(assembled);
                        if assembled.first() == Some(&0x16) {
                            match inspect_tls_record_server_hello(assembled) {
                                TlsStreamParseResult::Parsed(sh) => {
                                    if sh.is_legacy_tls && profile.enforce_protocol_on_port {
                                        st.dropped_permanently = true;
                                        st.compact_for_terminal();
                                        TcpStepOutcome::DropReason {
                                            reason: "legacy_tls_server_hello_blocked".to_owned(),
                                            alpn: sh.chosen_alpn,
                                            ja4s: Some(sh.ja4s),
                                            ja4x,
                                        }
                                    } else {
                                        let server_alpn_encrypted = sh.chosen_alpn.is_none();
                                        st.server_hello_validated = true;
                                        st.ja4s = Some(sh.ja4s.clone());
                                        if ja4x.is_some() {
                                            st.ja4x = ja4x.clone();
                                        }
                                        if let Some(chosen) = sh.chosen_alpn {
                                            st.negotiated_alpn = Some(chosen);
                                        }
                                        if st.client_hello_validated {
                                            TcpStepOutcome::BilateralServerHello {
                                                alpn: st.negotiated_alpn.clone(),
                                                offered_alpns: st.client_offered_alpns.clone(),
                                                server_alpn_encrypted,
                                                sni: st.sni.clone(),
                                                ja4: st.ja4.clone(),
                                                ja4s: sh.ja4s,
                                                ja4x,
                                            }
                                        } else {
                                            TcpStepOutcome::AcceptNoMark
                                        }
                                    }
                                }
                                TlsStreamParseResult::Malformed(reason) => {
                                    st.dropped_permanently = true;
                                    st.compact_for_terminal();
                                    TcpStepOutcome::DropReason {
                                        reason: format!("tls_server_record_evasion:{reason}"),
                                        alpn: None,
                                        ja4s: None,
                                        ja4x: None,
                                    }
                                }
                                TlsStreamParseResult::NeedMoreData => TcpStepOutcome::AcceptNoMark,
                            }
                        } else if (!profile.blocked_url_objects.is_empty()
                            || !profile.blocked_domain_objects.is_empty())
                            && let Some((http_host, http_path)) =
                                extract_cleartext_http_host_and_path(assembled)
                        {
                            if let Some(reason) = Self::check_l7_host_path_policy_maps(
                                &self.domain_objects,
                                &self.url_objects,
                                profile,
                                &http_host,
                                Some(&http_path),
                            ) {
                                st.dropped_permanently = true;
                                st.sni = Some(http_host);
                                st.compact_for_terminal();
                                TcpStepOutcome::DropReason {
                                    reason,
                                    alpn: Some("http/1.1".to_owned()),
                                    ja4s: None,
                                    ja4x: None,
                                }
                            } else {
                                TcpStepOutcome::AcceptNoMark
                            }
                        } else {
                            TcpStepOutcome::AcceptNoMark
                        }
                    }
                }
            };
            (outcome, ob, st.accounted_bytes())
        };
        self.reassembly
            .account_delta_and_evict(&key, old_bytes, new_bytes);

        match step {
            TcpStepOutcome::AcceptNoMark => L7VerdictDecision {
                verdict: NfqVerdict::Accept,
                set_mark: None,
                event: None,
            },
            TcpStepOutcome::DropEvasion(ev) => self.drop_with_event(
                pkt,
                &format!("tcp_reassembly_evasion:{ev:?}"),
                None,
                None,
                None,
                None,
                None,
            ),
            TcpStepOutcome::DropReason {
                reason,
                alpn,
                ja4s,
                ja4x,
            } => self.drop_with_event(pkt, &reason, None, alpn, None, ja4s, ja4x),
            TcpStepOutcome::CheckClientHello(ch) => {
                if let Some(drop_dec) = self.check_client_hello_policy(pkt, profile, &ch) {
                    let (ob, nb) = {
                        let st = self.reassembly.get_or_insert(key, pkt.now_unix);
                        let ob = st.accounted_bytes();
                        st.dropped_permanently = true;
                        st.compact_for_terminal();
                        (ob, st.accounted_bytes())
                    };
                    self.reassembly.account_delta_and_evict(&key, ob, nb);
                    return drop_dec;
                }
                let (ob, nb) = {
                    let st = self.reassembly.get_or_insert(key, pkt.now_unix);
                    let ob = st.accounted_bytes();
                    st.client_hello_validated = true;
                    st.sni = ch.sni;
                    st.ja4 = Some(ch.ja4);
                    st.client_offered_alpns = ch.alpns.clone();
                    if st.negotiated_alpn.is_none() {
                        st.negotiated_alpn = ch.alpns.first().cloned();
                    }
                    (ob, st.accounted_bytes())
                };
                self.reassembly.account_delta_and_evict(&key, ob, nb);
                L7VerdictDecision {
                    verdict: NfqVerdict::Accept,
                    set_mark: None,
                    event: None,
                }
            }
            TcpStepOutcome::BilateralServerHello {
                alpn,
                offered_alpns,
                server_alpn_encrypted,
                sni,
                ja4,
                ja4s,
                ja4x,
            } => {
                let dec = self.finalize_bilateral_verdict(
                    pkt,
                    profile,
                    key.dst_port,
                    wire_server_port,
                    alpn,
                    &offered_alpns,
                    server_alpn_encrypted,
                    sni,
                    ja4,
                    Some(ja4s),
                    ja4x,
                );
                let bypass = dec.set_mark.is_some();
                let (ob, nb) = {
                    let st = self.reassembly.get_or_insert(key, pkt.now_unix);
                    let ob = st.accounted_bytes();
                    st.inspection_completed = true;
                    st.bypass_granted = bypass;
                    st.compact_for_terminal();
                    (ob, st.accounted_bytes())
                };
                self.reassembly.account_delta_and_evict(&key, ob, nb);
                dec
            }
        }
    }

    fn check_client_hello_policy(
        &self,
        pkt: &InspectionPacket<'_>,
        profile: &IpsProfileConfig,
        ch: &ParsedClientHello,
    ) -> Option<L7VerdictDecision> {
        if ch.is_legacy_tls && profile.enforce_protocol_on_port {
            return Some(self.drop_with_event(
                pkt,
                "legacy_tls_client_hello_blocked",
                ch.sni.clone(),
                ch.alpns.first().cloned(),
                Some(ch.ja4.clone()),
                None,
                None,
            ));
        }
        if profile.block_tls_ech && ch.has_ech_extension {
            return Some(self.drop_with_event(
                pkt,
                "tls_ech_blocked_by_policy",
                ch.sni.clone(),
                ch.alpns.first().cloned(),
                Some(ch.ja4.clone()),
                None,
                None,
            ));
        }
        if self.blocked_ja4.contains(&ch.ja4) {
            return Some(self.drop_with_event(
                pkt,
                "ja4_blocklist_match",
                ch.sni.clone(),
                ch.alpns.first().cloned(),
                Some(ch.ja4.clone()),
                None,
                None,
            ));
        }
        if let Some(sni) = &ch.sni {
            if self.is_l7_host_path_allowed(profile, sni, None) {
                return None;
            }
            if let Some(reason) = self.check_l7_host_path_policy(profile, sni, None) {
                return Some(self.drop_with_event(
                    pkt,
                    &reason,
                    Some(sni.clone()),
                    ch.alpns.first().cloned(),
                    Some(ch.ja4.clone()),
                    None,
                    None,
                ));
            }
            if let Some(m) = self.domain_filter.lookup(sni) {
                return Some(self.drop_with_event(
                    pkt,
                    &format!("sni_ti_blocked:{}:{}", m.feed_id, m.matched_suffix),
                    Some(sni.clone()),
                    ch.alpns.first().cloned(),
                    Some(ch.ja4.clone()),
                    None,
                    None,
                ));
            }
        }
        None
    }

    fn is_l7_host_path_allowed(
        &self,
        profile: &IpsProfileConfig,
        host: &str,
        path: Option<&str>,
    ) -> bool {
        Self::is_l7_host_path_allowed_maps(
            &self.domain_objects,
            &self.url_objects,
            profile,
            host,
            path,
        )
    }

    fn is_l7_host_path_allowed_maps(
        domain_objects: &BTreeMap<String, Vec<String>>,
        url_objects: &BTreeMap<String, Vec<String>>,
        profile: &IpsProfileConfig,
        host: &str,
        path: Option<&str>,
    ) -> bool {
        for obj_id in &profile.allowed_domain_objects {
            if let Some(doms) = domain_objects.get(obj_id)
                && doms.iter().any(|p| domain_matches_pattern(host, p))
            {
                return true;
            }
        }
        for obj_id in &profile.allowed_url_objects {
            if let Some(urls) = url_objects.get(obj_id)
                && urls.iter().any(|p| url_pattern_matches(p, host, path))
            {
                return true;
            }
        }
        false
    }

    fn check_l7_host_path_policy(
        &self,
        profile: &IpsProfileConfig,
        host: &str,
        path: Option<&str>,
    ) -> Option<String> {
        Self::check_l7_host_path_policy_maps(
            &self.domain_objects,
            &self.url_objects,
            profile,
            host,
            path,
        )
    }

    fn check_l7_host_path_policy_maps(
        domain_objects: &BTreeMap<String, Vec<String>>,
        url_objects: &BTreeMap<String, Vec<String>>,
        profile: &IpsProfileConfig,
        host: &str,
        path: Option<&str>,
    ) -> Option<String> {
        for obj_id in &profile.allowed_domain_objects {
            if let Some(doms) = domain_objects.get(obj_id)
                && doms.iter().any(|p| domain_matches_pattern(host, p))
            {
                return None;
            }
        }
        for obj_id in &profile.allowed_url_objects {
            if let Some(urls) = url_objects.get(obj_id)
                && urls.iter().any(|p| url_pattern_matches(p, host, path))
            {
                return None;
            }
        }
        for obj_id in &profile.blocked_domain_objects {
            if let Some(doms) = domain_objects.get(obj_id)
                && doms.iter().any(|p| domain_matches_pattern(host, p))
            {
                let kind = if path.is_some() { "http" } else { "sni" };
                return Some(format!("{kind}_domain_object_blocked:{obj_id}"));
            }
        }
        for obj_id in &profile.blocked_url_objects {
            if let Some(urls) = url_objects.get(obj_id)
                && urls.iter().any(|p| url_pattern_matches(p, host, path))
            {
                let kind = if path.is_some() { "http" } else { "sni" };
                return Some(format!("{kind}_url_object_blocked:{obj_id}"));
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_bilateral_verdict(
        &self,
        pkt: &InspectionPacket<'_>,
        profile: &IpsProfileConfig,
        server_port: u16,
        wire_server_port: Option<u16>,
        alpn: Option<String>,
        client_offered_alpns: &[String],
        server_alpn_encrypted: bool,
        sni: Option<String>,
        ja4: Option<String>,
        ja4s: Option<String>,
        ja4x: Option<String>,
    ) -> L7VerdictDecision {
        // Строгий двусторонний Stream Bypass:
        // НИКОГДА не выдаётся на never_bypass_ports (включая реальный пост-DNAT порт сервера!),
        // never_bypass_alpn (включая ЛЮБОЙ предложенный клиентом запрещённый ALPN при зашифрованном TLS 1.3 EncryptedExtensions!),
        // при force_no_fastpath, MARK_IPS_NO_FASTPATH или MARK_IPS_DEEP_DPI_REQ!
        let port_forbidden = self.cfg.never_bypass_ports.contains(&server_port)
            || wire_server_port.is_some_and(|wp| self.cfg.never_bypass_ports.contains(&wp));
        let chosen_alpn_forbidden = alpn.as_ref().is_some_and(|a| {
            self.cfg
                .never_bypass_alpn
                .iter()
                .any(|f| f.eq_ignore_ascii_case(a))
        });
        let offered_alpn_forbidden = server_alpn_encrypted
            && client_offered_alpns.iter().any(|a| {
                self.cfg
                    .never_bypass_alpn
                    .iter()
                    .any(|f| f.eq_ignore_ascii_case(a))
            });
        let alpn_forbidden = chosen_alpn_forbidden || offered_alpn_forbidden;
        let alpn_allowed = alpn
            .as_ref()
            .is_some_and(|a| self.bypass_allowed_alpns.contains(a));
        let dpi_or_nofp = profile.force_no_fastpath
            || (pkt.current_mark & (MARK_IPS_NO_FASTPATH | MARK_IPS_DEEP_DPI_REQ)) != 0;

        let new_mark = if !port_forbidden && !alpn_forbidden && alpn_allowed && !dpi_or_nofp {
            Some((pkt.current_mark & !META_IPS_VERDICT_PENDING) | MARK_IPS_BYPASS)
        } else {
            None
        };

        let cid = community_id_v1(
            DEFAULT_COMMUNITY_ID_SEED,
            pkt.src_ip,
            pkt.dst_ip,
            pkt.l4_proto,
            Some(pkt.src_port),
            Some(pkt.dst_port),
        );
        L7VerdictDecision {
            verdict: NfqVerdict::Accept,
            set_mark: new_mark,
            event: Some(L7GuardEvent {
                timestamp_unix: pkt.now_unix,
                src_ip: pkt.src_ip,
                dst_ip: pkt.dst_ip,
                proto: pkt.l4_proto,
                src_port: Some(pkt.src_port),
                dst_port: Some(pkt.dst_port),
                community_id: cid,
                action: if new_mark.is_some() {
                    "bypass_granted".to_owned()
                } else {
                    "allow_no_bypass".to_owned()
                },
                reason: "bilateral_handshake_validated".to_owned(),
                sni,
                alpn,
                ja4,
                ja4s,
                ja4x,
            }),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn drop_with_event(
        &self,
        pkt: &InspectionPacket<'_>,
        reason: &str,
        sni: Option<String>,
        alpn: Option<String>,
        ja4: Option<String>,
        ja4s: Option<String>,
        ja4x: Option<String>,
    ) -> L7VerdictDecision {
        let cid = community_id_v1(
            DEFAULT_COMMUNITY_ID_SEED,
            pkt.src_ip,
            pkt.dst_ip,
            pkt.l4_proto,
            Some(pkt.src_port),
            Some(pkt.dst_port),
        );
        L7VerdictDecision {
            verdict: NfqVerdict::Drop,
            set_mark: None,
            event: Some(L7GuardEvent {
                timestamp_unix: pkt.now_unix,
                src_ip: pkt.src_ip,
                dst_ip: pkt.dst_ip,
                proto: pkt.l4_proto,
                src_port: Some(pkt.src_port),
                dst_port: Some(pkt.dst_port),
                community_id: cid,
                action: "drop".to_owned(),
                reason: reason.to_owned(),
                sni,
                alpn,
                ja4,
                ja4s,
                ja4x,
            }),
        }
    }
}

/// Число шардов общего потокобезопасного движка `ShardedL7Guard` (суммарный бюджет ресборки = 64 МиБ).
pub const L7_GUARD_SHARDS: usize = 32;

/// Потокобезопасный шардированный движок `firewall-l7-guard`, разделяемый между ВСЕМИ воркерами NFQUEUE:
/// гарантирует, что пакеты `C2S` и `S2C` одного NAT-соединения (даже при попадании в разные очереди)
/// всегда попадают в один и тот же шард по каноническому `FlowTrackKey` и укладываются в общий бюджет `64 МиБ`.
pub struct ShardedL7Guard {
    shards: Vec<Mutex<L7GuardEngine>>,
    hash_state: RandomState,
    config: ArcSwap<IpsConfig>,
}

impl ShardedL7Guard {
    #[must_use]
    pub fn new(cfg: IpsConfig, domain_filter: Arc<HotDomainFilter>) -> Self {
        let per_shard_budget = (MAX_REASSEMBLY_RAM_BYTES / L7_GUARD_SHARDS).max(64 * 1024);
        let mut shards = Vec::with_capacity(L7_GUARD_SHARDS);
        for _ in 0..L7_GUARD_SHARDS {
            shards.push(Mutex::new(L7GuardEngine::with_ram_budget(
                cfg.clone(),
                Arc::clone(&domain_filter),
                per_shard_budget,
            )));
        }
        Self {
            shards,
            hash_state: RandomState::new(),
            config: ArcSwap::from_pointee(cfg),
        }
    }

    /// Атомарно обновляет `IpsConfig` во всех шардах (hot-reload `/run/firewall-config/l7-guard-config.json`).
    pub fn reload_config(&self, cfg: IpsConfig) {
        self.config.store(Arc::new(cfg.clone()));
        for shard in &self.shards {
            let mut guard = shard
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.update_config(cfg.clone());
        }
    }

    /// Атомарно обновляет блок-лист JA4 (`Ja4Sslbl`, `/run/firewall-ti/ja4.json`) во всех шардах.
    pub fn reload_blocked_ja4(&self, blocked: BTreeSet<String>) {
        for shard in &self.shards {
            let mut guard = shard
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.set_blocked_ja4(blocked.clone());
        }
    }

    /// Атомарно обновляет скомпилированные объекты `Domain` и `URL` во всех шардах (`l7-objects.json`).
    pub fn reload_l7_objects(
        &self,
        domains: BTreeMap<String, Vec<String>>,
        urls: BTreeMap<String, Vec<String>>,
    ) {
        for shard in &self.shards {
            let mut guard = shard
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.update_l7_objects(domains.clone(), urls.clone());
        }
    }

    #[must_use]
    pub fn default_profile(&self) -> IpsProfileConfig {
        let cfg = self.config.load();
        cfg.profiles
            .first()
            .cloned()
            .unwrap_or_else(|| IpsProfileConfig {
                id: "default-l7".to_owned(),
                engine: IpsEngine::L7Guard,
                fail_mode: IpsFailMode::Closed,
                enforce_protocol_on_port: true,
                block_tls_ech: false,
                force_no_fastpath: false,
                ..Default::default()
            })
    }

    pub fn inspect_packet(
        &self,
        pkt: &InspectionPacket<'_>,
        profile: &IpsProfileConfig,
    ) -> L7VerdictDecision {
        self.inspect_packet_with_wire_server_port(pkt, profile, None)
    }

    pub fn inspect_packet_with_wire_server_port(
        &self,
        pkt: &InspectionPacket<'_>,
        profile: &IpsProfileConfig,
        wire_server_port: Option<u16>,
    ) -> L7VerdictDecision {
        let canonical = if pkt.is_reply_dir {
            FlowTrackKey {
                ct_id: pkt.ct_id,
                src_ip: pkt.dst_ip,
                dst_ip: pkt.src_ip,
                src_port: pkt.dst_port,
                dst_port: pkt.src_port,
                proto: pkt.l4_proto,
            }
        } else {
            FlowTrackKey {
                ct_id: pkt.ct_id,
                src_ip: pkt.src_ip,
                dst_ip: pkt.dst_ip,
                src_port: pkt.src_port,
                dst_port: pkt.dst_port,
                proto: pkt.l4_proto,
            }
        };
        let shard_idx = (self.hash_state.hash_one(canonical) as usize) % self.shards.len();
        let mut guard = self.shards[shard_idx]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.inspect_packet_with_wire_server_port(pkt, profile, wire_server_port)
    }
}

/// Единый формат datagram-события IPS, строго совместимый с `firewall_telemetry::SecurityEvent`.
#[derive(Serialize)]
struct TelemetrySecurityEventWire<'a> {
    timestamp_utc_ms: u64,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    proto: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    src_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dst_port: Option<u16>,
    community_id: &'a str,
    verdict: &'a str,
    rule_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sni: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    alpn: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ja4: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ja4s: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ja4x: Option<&'a str>,
}

thread_local! {
    static TELEMETRY_DGRAM_CACHE: RefCell<(Option<UnixDatagram>, Vec<u8>)> =
        const { RefCell::new((None, Vec::new())) };
}

/// Неблокирующий writer событий `L7GuardEvent` в `/run/firewall-telemetry/l7-guard.sock`
/// в унифицированной схеме `SecurityEvent`.
/// Переиспользует один постоянный неблокирующий `UnixDatagram` и буфер на поток (0 open/close FD на событие,
/// никогда не вызывает блокирующий `UnixStream::connect` на горячем пути NFQUEUE).
pub fn try_emit_event_nonblocking(sock_path: &Path, event: &L7GuardEvent) -> bool {
    let wire = TelemetrySecurityEventWire {
        timestamp_utc_ms: event.timestamp_unix.saturating_mul(1000),
        src_ip: event.src_ip,
        dst_ip: event.dst_ip,
        proto: event.proto,
        src_port: event.src_port,
        dst_port: event.dst_port,
        community_id: &event.community_id,
        verdict: &event.action,
        rule_id: Some("l7-guard"),
        reason: Some(&event.reason),
        sni: event.sni.as_deref(),
        alpn: event.alpn.as_deref(),
        ja4: event.ja4.as_deref(),
        ja4s: event.ja4s.as_deref(),
        ja4x: event.ja4x.as_deref(),
    };
    TELEMETRY_DGRAM_CACHE.with(|cell| {
        let mut guard = cell.borrow_mut();
        let (sock_slot, buf) = &mut *guard;
        buf.clear();
        if serde_json::to_writer(&mut *buf, &wire).is_err() {
            return false;
        }
        buf.push(b'\n');

        if sock_slot.is_none() {
            let Ok(dgram) = UnixDatagram::unbound() else {
                return false;
            };
            if dgram.set_nonblocking(true).is_err() {
                return false;
            }
            *sock_slot = Some(dgram);
        }
        if let Some(dgram) = sock_slot.as_ref() {
            match dgram.send_to(buf, sock_path) {
                Ok(_) => return true,
                Err(e) if e.raw_os_error() == Some(9 /* EBADF */) => {
                    *sock_slot = None;
                }
                Err(_) => return false,
            }
        }
        // Однократное пересоздание при EBADF
        let Ok(dgram) = UnixDatagram::unbound() else {
            return false;
        };
        if dgram.set_nonblocking(true).is_err() {
            return false;
        }
        let ok = dgram.send_to(buf, sock_path).is_ok();
        *sock_slot = Some(dgram);
        ok
    })
}

/// Нормализованная запись `Suricata 8+ Rust NSM` EVE JSON (`unix_stream`, `fileinfo_sha256: false` inline).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuricataEveRecord {
    pub event_type: String,
    pub community_id: Option<String>,
    pub src_ip: Option<String>,
    pub dest_ip: Option<String>,
    pub signature: Option<String>,
    pub severity: Option<u8>,
}

/// Разбирает строку Suricata 8+ EVE JSON и отклоняет конфигурации с inline SHA-256 fileinfo.
pub fn parse_suricata_eve_line(line: &str) -> Result<SuricataEveRecord, String> {
    let v: serde_json::Value =
        serde_json::from_str(line).map_err(|e| format!("невалидный EVE JSON: {e}"))?;
    let event_type = v
        .get("event_type")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let community_id = v
        .get("community_id")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let src_ip = v
        .get("src_ip")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let dest_ip = v
        .get("dest_ip")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let signature = v
        .get("alert")
        .and_then(|a| a.get("signature"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let severity = v
        .get("alert")
        .and_then(|a| a.get("severity"))
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u8::try_from(n).ok());

    Ok(SuricataEveRecord {
        event_type,
        community_id,
        src_ip,
        dest_ip,
        signature,
        severity,
    })
}

/// Проверяет совпадение доменного имени `host` с шаблоном (`example.com` или `*.example.com`).
#[must_use]
pub fn domain_matches_pattern(host: &str, pattern: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let p = pattern
        .trim()
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if h.is_empty() || p.is_empty() {
        return false;
    }
    h == p || (h.len() > p.len() && h.ends_with(&p) && h.as_bytes()[h.len() - p.len() - 1] == b'.')
}

/// Проверяет совпадение пары `(host, path)` с URL-шаблоном (например `https://corp.example/admin/*` или `evil.test`).
#[must_use]
pub fn url_pattern_matches(pattern: &str, host: &str, path: Option<&str>) -> bool {
    let trimmed = pattern.trim();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let (pat_host_raw, pat_path_raw) = match without_scheme.find('/') {
        Some(idx) => (&without_scheme[..idx], &without_scheme[idx..]),
        None => (without_scheme, ""),
    };
    let pat_host = pat_host_raw
        .split(':')
        .next()
        .unwrap_or(pat_host_raw)
        .trim();
    if !domain_matches_pattern(host, pat_host) {
        return false;
    }
    if pat_path_raw.is_empty() || pat_path_raw == "/" || pat_path_raw == "/*" {
        return true;
    }
    let Some(req_path) = path else {
        return false;
    };
    if let Some(prefix) = pat_path_raw.strip_suffix('*') {
        req_path.starts_with(prefix)
    } else {
        req_path == pat_path_raw
    }
}

/// Безопасно извлекает `(Host, Path)` из начального фрагмента cleartext HTTP/1.x запроса (до 4096 байт).
#[must_use]
pub fn extract_cleartext_http_host_and_path(payload: &[u8]) -> Option<(String, String)> {
    let slice = &payload[..payload.len().min(4096)];
    let text = std::str::from_utf8(slice).ok()?;
    let mut lines = text.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?;
    if !matches!(
        method,
        "GET" | "POST" | "PUT" | "DELETE" | "HEAD" | "OPTIONS" | "PATCH"
    ) {
        return None;
    }
    let raw_target = parts.next()?;
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    let path = if let Some(rest) = raw_target
        .strip_prefix("http://")
        .or_else(|| raw_target.strip_prefix("https://"))
    {
        rest.find('/').map_or("/", |i| &rest[i..]).to_owned()
    } else if raw_target.starts_with('/') {
        raw_target.to_owned()
    } else {
        format!("/{raw_target}")
    };
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("host")
        {
            let v = val.trim();
            let host_only = if v.starts_with('[') {
                v.split(']').next().unwrap_or(v).trim_start_matches('[')
            } else {
                v.split(':').next().unwrap_or(v)
            };
            if !host_only.is_empty() {
                return Some((host_only.to_ascii_lowercase(), path));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use firewall_config::{IpsEngine, IpsFailMode};
    use firewall_ti_ingestor::{DomainEntry, SuffixRadixSnapshot};

    use super::*;

    fn build_tls_client_hello_handshake(sni: &str, alpns: &[&str], with_ech: bool) -> Vec<u8> {
        let mut exts = Vec::new();
        // SNI (0x0000)
        if !sni.is_empty() {
            let sb = sni.as_bytes();
            let mut sni_data = Vec::new();
            let list_len = (sb.len() + 3) as u16;
            sni_data.extend_from_slice(&list_len.to_be_bytes());
            sni_data.push(0x00);
            sni_data.extend_from_slice(&(sb.len() as u16).to_be_bytes());
            sni_data.extend_from_slice(sb);
            exts.extend_from_slice(&0x0000u16.to_be_bytes());
            exts.extend_from_slice(&(sni_data.len() as u16).to_be_bytes());
            exts.extend_from_slice(&sni_data);
        }
        // ALPN (0x0010)
        if !alpns.is_empty() {
            let mut alpn_list = Vec::new();
            for a in alpns {
                alpn_list.push(a.len() as u8);
                alpn_list.extend_from_slice(a.as_bytes());
            }
            let mut alpn_data = Vec::new();
            alpn_data.extend_from_slice(&(alpn_list.len() as u16).to_be_bytes());
            alpn_data.extend_from_slice(&alpn_list);
            exts.extend_from_slice(&0x0010u16.to_be_bytes());
            exts.extend_from_slice(&(alpn_data.len() as u16).to_be_bytes());
            exts.extend_from_slice(&alpn_data);
        }
        // supported_versions (0x002b): TLS 1.3 (0x0304)
        exts.extend_from_slice(&0x002bu16.to_be_bytes());
        exts.extend_from_slice(&3u16.to_be_bytes());
        exts.push(2);
        exts.extend_from_slice(&0x0304u16.to_be_bytes());

        if with_ech {
            exts.extend_from_slice(&0xfe0du16.to_be_bytes());
            exts.extend_from_slice(&4u16.to_be_bytes());
            exts.extend_from_slice(&[0, 1, 2, 3]);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy version
        body.extend_from_slice(&[0x11u8; 32]); // random
        body.push(0); // session id len
        // ciphers: TLS_AES_128_GCM_SHA256 (0x1301) + TLS_AES_256_GCM_SHA384 (0x1302)
        body.extend_from_slice(&4u16.to_be_bytes());
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.extend_from_slice(&0x1302u16.to_be_bytes());
        body.push(1); // comp len
        body.push(0); // null comp
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let blen = body.len();
        hs.push(((blen >> 16) & 0xFF) as u8);
        hs.push(((blen >> 8) & 0xFF) as u8);
        hs.push((blen & 0xFF) as u8);
        hs.extend_from_slice(&body);
        hs
    }

    fn wrap_tls_record(handshake: &[u8]) -> Vec<u8> {
        let mut rec = Vec::with_capacity(5 + handshake.len());
        rec.push(0x16);
        rec.extend_from_slice(&0x0303u16.to_be_bytes());
        rec.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        rec.extend_from_slice(handshake);
        rec
    }

    fn build_tls_server_hello_record(alpn: &str) -> Vec<u8> {
        let mut exts = Vec::new();
        // supported_versions TLS 1.3
        exts.extend_from_slice(&0x002bu16.to_be_bytes());
        exts.extend_from_slice(&2u16.to_be_bytes());
        exts.extend_from_slice(&0x0304u16.to_be_bytes());
        // ALPN
        let mut alpn_list = Vec::new();
        alpn_list.push(alpn.len() as u8);
        alpn_list.extend_from_slice(alpn.as_bytes());
        let mut alpn_data = Vec::new();
        alpn_data.extend_from_slice(&(alpn_list.len() as u16).to_be_bytes());
        alpn_data.extend_from_slice(&alpn_list);
        exts.extend_from_slice(&0x0010u16.to_be_bytes());
        exts.extend_from_slice(&(alpn_data.len() as u16).to_be_bytes());
        exts.extend_from_slice(&alpn_data);

        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes());
        body.extend_from_slice(&[0x22u8; 32]);
        body.push(0);
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.push(0);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x02);
        let blen = body.len();
        hs.push(((blen >> 16) & 0xFF) as u8);
        hs.push(((blen >> 8) & 0xFF) as u8);
        hs.push((blen & 0xFF) as u8);
        hs.extend_from_slice(&body);
        wrap_tls_record(&hs)
    }

    #[test]
    fn enforces_protocol_port_ttl_overlap_quic_v1_v2_smb_and_strict_bilateral_bypass() {
        let snap = SuffixRadixSnapshot::compile(
            &[DomainEntry {
                domain: "c2.evil.test".to_owned(),
                feed_id: "ti-c2".to_owned(),
                category: "malware".to_owned(),
            }],
            &[],
        );
        let filter = Arc::new(HotDomainFilter::new(snap));
        let mut engine = L7GuardEngine::new(IpsConfig::default(), filter);
        let profile = IpsProfileConfig {
            id: "strict".to_owned(),
            engine: IpsEngine::L7Guard,
            fail_mode: IpsFailMode::Closed,
            enforce_protocol_on_port: true,
            block_tls_ech: true,
            force_no_fastpath: false,
            ..Default::default()
        };
        let src = IpAddr::V4(Ipv4Addr::new(10, 10, 0, 5));
        let dst = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));

        // 1. SSH на TCP/443 -> немедленный DROP (Protocol-Port Enforcement)
        let ssh_dec = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 1,
                src_ip: src,
                dst_ip: dst,
                src_port: 50000,
                dst_port: 443,
                l4_proto: PROTO_TCP,
                ttl: 64,
                tcp_seq: 1000,
                is_reply_dir: false,
                is_egress_wan: true,
                current_mark: 0,
                payload: b"SSH-2.0-OpenSSH_9.9\r\n",
                now_unix: 100,
            },
            &profile,
        );
        assert_eq!(ssh_dec.verdict, NfqVerdict::Drop);

        // 2. Низкий TTL (< 4) -> немедленный DROP (evasion)
        let ttl_dec = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 2,
                src_ip: src,
                dst_ip: dst,
                src_port: 50001,
                dst_port: 443,
                l4_proto: PROTO_TCP,
                ttl: 2,
                tcp_seq: 1000,
                is_reply_dir: false,
                is_egress_wan: true,
                current_mark: 0,
                payload: b"hello",
                now_unix: 100,
            },
            &profile,
        );
        assert_eq!(ttl_dec.verdict, NfqVerdict::Drop);

        // 3. TCP overlap mismatch на фрагментированном ClientHello -> DROP!
        let ch_good = wrap_tls_record(&build_tls_client_hello_handshake(
            "ok.example.com",
            &["h2"],
            false,
        ));
        let _ = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 3,
                src_ip: src,
                dst_ip: dst,
                src_port: 50002,
                dst_port: 443,
                l4_proto: PROTO_TCP,
                ttl: 64,
                tcp_seq: 100,
                is_reply_dir: false,
                is_egress_wan: true,
                current_mark: 0,
                payload: &ch_good[..20],
                now_unix: 100,
            },
            &profile,
        );
        let mut tampered = ch_good[10..30].to_vec();
        tampered[2] ^= 0xFF;
        let overlap_dec = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 3,
                src_ip: src,
                dst_ip: dst,
                src_port: 50002,
                dst_port: 443,
                l4_proto: PROTO_TCP,
                ttl: 64,
                tcp_seq: 110,
                is_reply_dir: false,
                is_egress_wan: true,
                current_mark: 0,
                payload: &tampered,
                now_unix: 100,
            },
            &profile,
        );
        assert_eq!(overlap_dec.verdict, NfqVerdict::Drop);

        // 4. QUIC v1 (RFC 9001) с ALPN="smb" к WAN -> DROP (SMB over QUIC blocked)!
        let smb_ch = build_tls_client_hello_handshake("files.evil.org", &["smb"], false);
        let quic_v1_smb = match build_test_quic_initial_packet(
            QUIC_VERSION_1,
            b"\x01\x02\x03\x04\x05\x06\x07\x08",
            &smb_ch,
        ) {
            Some(p) => p,
            None => panic!("build quic v1 failed"),
        };
        let smb_dec = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 4,
                src_ip: src,
                dst_ip: dst,
                src_port: 50003,
                dst_port: 443,
                l4_proto: PROTO_UDP,
                ttl: 64,
                tcp_seq: 0,
                is_reply_dir: false,
                is_egress_wan: true,
                current_mark: 0,
                payload: &quic_v1_smb,
                now_unix: 100,
            },
            &profile,
        );
        assert_eq!(smb_dec.verdict, NfqVerdict::Drop);

        // 5. QUIC v2 (RFC 9369) с заблокированным SNI `sub.c2.evil.test` -> DROP!
        let c2_ch = build_tls_client_hello_handshake("sub.c2.evil.test", &["h3"], false);
        let quic_v2_c2 = match build_test_quic_initial_packet(
            QUIC_VERSION_2,
            b"\xaa\xbb\xcc\xdd\xee\xff\x01\x02",
            &c2_ch,
        ) {
            Some(p) => p,
            None => panic!("build quic v2 failed"),
        };
        let q2_dec = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 5,
                src_ip: src,
                dst_ip: dst,
                src_port: 50004,
                dst_port: 443,
                l4_proto: PROTO_UDP,
                ttl: 64,
                tcp_seq: 0,
                is_reply_dir: false,
                is_egress_wan: true,
                current_mark: 0,
                payload: &quic_v2_c2,
                now_unix: 100,
            },
            &profile,
        );
        assert_eq!(q2_dec.verdict, NfqVerdict::Drop);

        // 6. Двусторонний TLS 1.3 handshake на 443 (ALPN h2):
        //    - ClientHello НЕ получает Stream Bypass;
        //    - ServerHello ПОСЛЕ валидации получает MARK_IPS_BYPASS!
        let dec_ch = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 6,
                src_ip: src,
                dst_ip: dst,
                src_port: 50005,
                dst_port: 443,
                l4_proto: PROTO_TCP,
                ttl: 64,
                tcp_seq: 500,
                is_reply_dir: false,
                is_egress_wan: true,
                current_mark: 0x0401,
                payload: &ch_good,
                now_unix: 101,
            },
            &profile,
        );
        assert_eq!(dec_ch.verdict, NfqVerdict::Accept);
        assert!(dec_ch.set_mark.is_none());

        let sh_h2 = build_tls_server_hello_record("h2");
        let dec_sh = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 6,
                src_ip: dst,
                dst_ip: src,
                src_port: 443,
                dst_port: 50005,
                l4_proto: PROTO_TCP,
                ttl: 64,
                tcp_seq: 900,
                is_reply_dir: true,
                is_egress_wan: false,
                current_mark: 0x0401,
                payload: &sh_h2,
                now_unix: 101,
            },
            &profile,
        );
        assert_eq!(dec_sh.verdict, NfqVerdict::Accept);
        assert_eq!(dec_sh.set_mark, Some(0x0401 | MARK_IPS_BYPASS));

        // 7. Never-bypass port (636 LDAPS): даже после двустороннего TLS handshake Stream Bypass ЗАПРЕЩЁН!
        let _ = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 7,
                src_ip: src,
                dst_ip: dst,
                src_port: 50006,
                dst_port: 636,
                l4_proto: PROTO_TCP,
                ttl: 64,
                tcp_seq: 500,
                is_reply_dir: false,
                is_egress_wan: false,
                current_mark: 0x0401,
                payload: &ch_good,
                now_unix: 102,
            },
            &profile,
        );
        let ldaps_sh = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 7,
                src_ip: dst,
                dst_ip: src,
                src_port: 636,
                dst_port: 50006,
                l4_proto: PROTO_TCP,
                ttl: 64,
                tcp_seq: 900,
                is_reply_dir: true,
                is_egress_wan: false,
                current_mark: 0x0401,
                payload: &sh_h2,
                now_unix: 102,
            },
            &profile,
        );
        assert_eq!(ldaps_sh.verdict, NfqVerdict::Accept);
        assert!(ldaps_sh.set_mark.is_none());

        // 8. Suricata 8+ EVE JSON разбор
        let eve = match parse_suricata_eve_line(
            r#"{"event_type":"alert","community_id":"1:abc","src_ip":"10.0.0.1","dest_ip":"1.1.1.1","alert":{"signature":"ET MALWARE","severity":1}}"#,
        ) {
            Ok(r) => r,
            Err(e) => panic!("eve parse: {e}"),
        };
        assert_eq!(eve.event_type, "alert");
        assert_eq!(eve.severity, Some(1));

        // 9. P0 End-to-End: L7GuardEvent -> UnixDatagram -> parse_telemetry_datagram -> SecurityEventRing (Anonymized)
        let dir = match tempfile::tempdir() {
            Ok(d) => d,
            Err(e) => panic!("tempdir: {e}"),
        };
        let dgram_sock_path = dir.path().join("l7-guard.sock");
        let receiver = match std::os::unix::net::UnixDatagram::bind(&dgram_sock_path) {
            Ok(s) => s,
            Err(e) => panic!("bind dgram: {e}"),
        };
        let emitted_ev = match ssh_dec.event.as_ref() {
            Some(ev) => ev,
            None => panic!("expected L7GuardEvent on SSH drop"),
        };
        assert!(try_emit_event_nonblocking(&dgram_sock_path, emitted_ev));

        let mut buf = [0u8; 4096];
        let n = match receiver.recv(&mut buf) {
            Ok(n) => n,
            Err(e) => panic!("recv dgram: {e}"),
        };
        let parsed = match firewall_telemetry::parse_telemetry_datagram(&buf[..n]) {
            Ok(ev) => ev,
            Err(e) => panic!("parse_telemetry_datagram failed: {e}"),
        };
        assert_eq!(parsed.verdict, "drop");
        assert_eq!(parsed.src_ip, src);
        assert_eq!(parsed.dst_ip, dst);
        assert_eq!(parsed.proto, PROTO_TCP);
        assert_eq!(parsed.dst_port, Some(443));
        assert_eq!(parsed.rule_id.as_deref(), Some("l7-guard"));
        assert!(parsed.reason.is_some());

        let mut sec_ring = match firewall_telemetry::SecurityEventRing::new(
            32,
            firewall_telemetry::PrivacyMode::Anonymized,
        ) {
            Ok(r) => r,
            Err(e) => panic!("SecurityEventRing: {e}"),
        };
        if let Err(e) = sec_ring.record(parsed) {
            panic!("ring record: {e}");
        }
        assert_eq!(sec_ring.len(), 1);
        assert_ne!(sec_ring.latest_src_ip(), Some(src));
    }

    #[test]
    fn p1_multipacket_quic_initial_tls_record_evasion_tier2_protection_and_sharded_nat() {
        let filter = Arc::new(HotDomainFilter::new(SuffixRadixSnapshot::compile(
            &[DomainEntry {
                domain: "evil-pqc.example".to_owned(),
                feed_id: "ti-p1".to_owned(),
                category: "c2".to_owned(),
            }],
            &[],
        )));
        let cfg = IpsConfig {
            enabled: true,
            never_bypass_ports: vec![636],
            ..Default::default()
        };
        let profile = IpsProfileConfig {
            id: "p1-strict".to_owned(),
            engine: IpsEngine::L7Guard,
            fail_mode: IpsFailMode::Closed,
            enforce_protocol_on_port: true,
            block_tls_ech: false,
            force_no_fastpath: false,
            ..Default::default()
        };
        let src = IpAddr::V4(Ipv4Addr::new(10, 10, 0, 50));
        let dst = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));

        // 1. Многопакетный PQC QUIC Initial (ClientHello разрезан на 2 зашифрованных UDP-пакета!)
        let mut engine = L7GuardEngine::new(cfg.clone(), Arc::clone(&filter));
        let ch_hs = build_tls_client_hello_handshake("evil-pqc.example", &["h3"], false);
        let split_at = ch_hs.len() / 2;
        let dcid = b"\x01\x02\x03\x04\x05\x06\x07\x08";
        let q_pkt1 = build_test_quic_initial_packet_at_offset(
            QUIC_VERSION_1,
            dcid,
            1,
            0,
            &ch_hs[..split_at],
        )
        .unwrap_or_else(|| panic!("build quic frag 1"));
        let q_pkt2 = build_test_quic_initial_packet_at_offset(
            QUIC_VERSION_1,
            dcid,
            2,
            split_at as u64,
            &ch_hs[split_at..],
        )
        .unwrap_or_else(|| panic!("build quic frag 2"));

        let d1 = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 1001,
                src_ip: src,
                dst_ip: dst,
                src_port: 51000,
                dst_port: 443,
                l4_proto: PROTO_UDP,
                ttl: 64,
                tcp_seq: 0,
                is_reply_dir: false,
                is_egress_wan: true,
                current_mark: 0x0400,
                payload: &q_pkt1,
                now_unix: 200,
            },
            &profile,
        );
        assert_eq!(d1.verdict, NfqVerdict::Accept);
        assert!(d1.set_mark.is_none());

        let d2 = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 1001,
                src_ip: src,
                dst_ip: dst,
                src_port: 51000,
                dst_port: 443,
                l4_proto: PROTO_UDP,
                ttl: 64,
                tcp_seq: 0,
                is_reply_dir: false,
                is_egress_wan: true,
                current_mark: 0x0400,
                payload: &q_pkt2,
                now_unix: 200,
            },
            &profile,
        );
        assert_eq!(
            d2.verdict,
            NfqVerdict::Drop,
            "многопакетный QUIC Initial с заблокированным SNI обязан дропаться!"
        );

        // 2. Произвольный C2-мусор по UDP/443 с первым байтом 0xC0 и длиной >= 128 дропается на ПАКЕТЕ #1!
        let mut fake_quic = vec![0xC0u8; 256];
        fake_quic[1..5].copy_from_slice(&QUIC_VERSION_1.to_be_bytes());
        let d_c2 = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 1002,
                src_ip: src,
                dst_ip: dst,
                src_port: 51001,
                dst_port: 443,
                l4_proto: PROTO_UDP,
                ttl: 64,
                tcp_seq: 0,
                is_reply_dir: false,
                is_egress_wan: true,
                current_mark: 0x0400,
                payload: &fake_quic,
                now_unix: 200,
            },
            &profile,
        );
        assert_eq!(d_c2.verdict, NfqVerdict::Drop);

        // 3. Обход TLS-инспекции через `rec_len == 0`, `rec_len > 16384` и версию `0x0305` дропается на ЛЮБОМ порту!
        for (idx, bad_tls) in [
            vec![0x16u8, 0x03, 0x03, 0x00, 0x00, 0x01, 0x00, 0x00, 0x20], // rec_len == 0
            vec![0x16u8, 0x03, 0x03, 0x50, 0x00, 0x01, 0x00, 0x00, 0x20], // rec_len > 16384
            vec![0x16u8, 0x03, 0x05, 0x00, 0x04, 0x01, 0x00, 0x00, 0x20], // version 0x0305
        ]
        .into_iter()
        .enumerate()
        {
            let dec = engine.inspect_packet(
                &InspectionPacket {
                    ct_id: 1010 + idx as u32,
                    src_ip: src,
                    dst_ip: dst,
                    src_port: 52000 + idx as u16,
                    dst_port: 9443, // даже НЕ 443/8443!
                    l4_proto: PROTO_TCP,
                    ttl: 64,
                    tcp_seq: 1,
                    is_reply_dir: false,
                    is_egress_wan: true,
                    current_mark: 0x0400,
                    payload: &bad_tls,
                    now_unix: 201,
                },
                &profile,
            );
            assert_eq!(
                dec.verdict,
                NfqVerdict::Drop,
                "битый TLS-заголовок #{idx} не должен пропускаться как не-TLS!"
            );
        }

        // 4. Защита Tier 2 (`dropped_permanently` и `allow_no_bypass`) от вымывания флудом незавершённых потоков!
        let mut small_engine =
            L7GuardEngine::with_ram_budget(cfg.clone(), Arc::clone(&filter), 64 * 1024);
        let ch_ok = wrap_tls_record(&build_tls_client_hello_handshake(
            "ok.example",
            &["h2"],
            false,
        ));
        let sh_ok = build_tls_server_hello_record("h2");
        // Создаём `dropped_permanently` поток (ct_id=2001) и `allow_no_bypass` поток на LDAPS:636 (ct_id=2002)
        let _ = small_engine.inspect_packet(
            &InspectionPacket {
                ct_id: 2001,
                src_ip: src,
                dst_ip: dst,
                src_port: 40001,
                dst_port: 443,
                l4_proto: PROTO_TCP,
                ttl: 64,
                tcp_seq: 1,
                is_reply_dir: false,
                is_egress_wan: true,
                current_mark: 0x0400,
                payload: b"SSH-2.0-DropMe\r\n",
                now_unix: 300,
            },
            &profile,
        );
        let _ = small_engine.inspect_packet(
            &InspectionPacket {
                ct_id: 2002,
                src_ip: src,
                dst_ip: dst,
                src_port: 40002,
                dst_port: 636,
                l4_proto: PROTO_TCP,
                ttl: 64,
                tcp_seq: 1,
                is_reply_dir: false,
                is_egress_wan: false,
                current_mark: 0x0400,
                payload: &ch_ok,
                now_unix: 300,
            },
            &profile,
        );
        let ldaps_fin = small_engine.inspect_packet(
            &InspectionPacket {
                ct_id: 2002,
                src_ip: dst,
                dst_ip: src,
                src_port: 636,
                dst_port: 40002,
                l4_proto: PROTO_TCP,
                ttl: 64,
                tcp_seq: 1,
                is_reply_dir: true,
                is_egress_wan: false,
                current_mark: 0x0400,
                payload: &sh_ok,
                now_unix: 300,
            },
            &profile,
        );
        assert_eq!(ldaps_fin.verdict, NfqVerdict::Accept);
        assert!(ldaps_fin.set_mark.is_none());

        // Заливаем 500 незавершённых рукопожатий, гарантированно превышающих 64 КиБ бюджет
        let partial_ch = &ch_ok[..16];
        for i in 0u32..500 {
            let _ = small_engine.inspect_packet(
                &InspectionPacket {
                    ct_id: 3000 + i,
                    src_ip: src,
                    dst_ip: dst,
                    src_port: 10000 + (i as u16),
                    dst_port: 443,
                    l4_proto: PROTO_TCP,
                    ttl: 64,
                    tcp_seq: 1,
                    is_reply_dir: false,
                    is_egress_wan: true,
                    current_mark: 0x0400,
                    payload: partial_ch,
                    now_unix: 301,
                },
                &profile,
            );
        }
        // После флуда: ct_id=2001 всё ещё `dropped_permanently`, а ct_id=2002 всё ещё `allow_no_bypass`!
        let still_dropped = small_engine.inspect_packet(
            &InspectionPacket {
                ct_id: 2001,
                src_ip: src,
                dst_ip: dst,
                src_port: 40001,
                dst_port: 443,
                l4_proto: PROTO_TCP,
                ttl: 64,
                tcp_seq: 100,
                is_reply_dir: false,
                is_egress_wan: true,
                current_mark: 0x0400,
                payload: &ch_ok,
                now_unix: 302,
            },
            &profile,
        );
        assert_eq!(still_dropped.verdict, NfqVerdict::Drop);
        let still_allowed_app_data = small_engine.inspect_packet(
            &InspectionPacket {
                ct_id: 2002,
                src_ip: src,
                dst_ip: dst,
                src_port: 40002,
                dst_port: 636,
                l4_proto: PROTO_TCP,
                ttl: 64,
                tcp_seq: 50000,
                is_reply_dir: false,
                is_egress_wan: false,
                current_mark: 0x0400,
                payload: &[0x17, 0x03, 0x03, 0x00, 0x10, 1, 2, 3, 4],
                now_unix: 302,
            },
            &profile,
        );
        assert_eq!(still_allowed_app_data.verdict, NfqVerdict::Accept);

        // 5. ShardedL7Guard: C2S и S2C с разных потоков-воркеров видят общее состояние и выдают MARK_IPS_BYPASS!
        let sharded = Arc::new(ShardedL7Guard::new(cfg, filter));
        let sh1 = Arc::clone(&sharded);
        let sh2 = Arc::clone(&sharded);
        let prof1 = profile.clone();
        let prof2 = profile;
        let t1 = std::thread::spawn(move || {
            sh1.inspect_packet(
                &InspectionPacket {
                    ct_id: 7777,
                    src_ip: src,
                    dst_ip: dst,
                    src_port: 60123,
                    dst_port: 443,
                    l4_proto: PROTO_TCP,
                    ttl: 64,
                    tcp_seq: 10,
                    is_reply_dir: false,
                    is_egress_wan: true,
                    current_mark: 0x0401,
                    payload: &ch_ok,
                    now_unix: 400,
                },
                &prof1,
            )
        });
        let r1 = t1.join().unwrap_or_else(|_| panic!("worker 1 panic"));
        assert_eq!(r1.verdict, NfqVerdict::Accept);

        let t2 = std::thread::spawn(move || {
            sh2.inspect_packet(
                &InspectionPacket {
                    ct_id: 7777,
                    src_ip: dst,
                    dst_ip: src,
                    src_port: 443,
                    dst_port: 60123,
                    l4_proto: PROTO_TCP,
                    ttl: 64,
                    tcp_seq: 20,
                    is_reply_dir: true,
                    is_egress_wan: true,
                    current_mark: 0x0401,
                    payload: &sh_ok,
                    now_unix: 400,
                },
                &prof2,
            )
        });
        let r2 = t2.join().unwrap_or_else(|_| panic!("worker 2 panic"));
        assert_eq!(r2.verdict, NfqVerdict::Accept);
        let mark = r2.set_mark.unwrap_or(0);
        assert_ne!(mark & MARK_IPS_BYPASS, 0);
        assert_eq!(mark & 0x0401, 0x0401, "ct.mark биты должны сохраняться!");
    }

    #[test]
    fn p1_audit_quic_server_initial_4tier_eviction_legacy_ver_and_dnat_port() {
        use firewall_config::IpsConfig;

        let filter = Arc::new(HotDomainFilter::new(SuffixRadixSnapshot::compile(&[], &[])));
        let cfg = IpsConfig {
            enabled: true,
            never_bypass_ports: vec![636],
            ..IpsConfig::default()
        };
        let profile = IpsProfileConfig {
            id: "p1-audit".to_owned(),
            engine: IpsEngine::L7Guard,
            fail_mode: IpsFailMode::Closed,
            enforce_protocol_on_port: true,
            block_tls_ech: false,
            force_no_fastpath: false,
            ..Default::default()
        };
        let src = IpAddr::V4(Ipv4Addr::new(10, 10, 0, 20));
        let dst = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));

        // 1. QUIC S2C Server Initial: spoofed unauthenticated UDP/443 -> Drop;
        //    валидный RFC 9001 "server in" AEAD + ServerHello -> JA4S + MARK_IPS_BYPASS;
        //    превышение бюджета S2C Initial (>12 без ServerHello) -> Drop!
        let mut engine = L7GuardEngine::new(cfg.clone(), Arc::clone(&filter));
        let dcid_ok = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let ch_h = build_tls_client_hello_handshake("quic-ok.example", &["h3"], false);
        let q_c2s = build_test_quic_initial_packet(QUIC_VERSION_1, &dcid_ok, &ch_h)
            .unwrap_or_else(|| panic!("build client quic initial"));

        let d_c2s = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 9001,
                src_ip: src,
                dst_ip: dst,
                src_port: 54001,
                dst_port: 443,
                l4_proto: PROTO_UDP,
                ttl: 64,
                tcp_seq: 0,
                is_reply_dir: false,
                is_egress_wan: true,
                current_mark: 0x0400,
                payload: &q_c2s,
                now_unix: 500,
            },
            &profile,
        );
        assert_eq!(d_c2s.verdict, NfqVerdict::Accept);
        assert!(d_c2s.set_mark.is_none());

        // Поддельный неаутентифицированный S2C-пакет обязан быть отклонён (Drop)
        let spoof_s2c = vec![
            0xC0u8, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x20, 0xAA, 0xBB,
        ];
        let d_spoof = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 9001,
                src_ip: dst,
                dst_ip: src,
                src_port: 443,
                dst_port: 54001,
                l4_proto: PROTO_UDP,
                ttl: 64,
                tcp_seq: 0,
                is_reply_dir: true,
                is_egress_wan: true,
                current_mark: 0x0400,
                payload: &spoof_s2c,
                now_unix: 500,
            },
            &profile,
        );
        assert_eq!(d_spoof.verdict, NfqVerdict::Drop);

        // Валидный RFC 9001 "server in" AEAD Server Initial + TLS 1.3 ServerHello на новом потоке -> BYPASS + JA4S!
        let sh_rec = build_tls_server_hello_record("h3");
        let sh_hs = &sh_rec[5..]; // снимаем 5-байтовый TLS record header -> чистый Handshake ServerHello
        let q_s2c_ok = build_test_quic_server_initial_packet(QUIC_VERSION_1, &dcid_ok, 1, 0, sh_hs)
            .unwrap_or_else(|| panic!("build server quic initial"));
        let _ = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 9002,
                src_ip: src,
                dst_ip: dst,
                src_port: 54002,
                dst_port: 443,
                l4_proto: PROTO_UDP,
                ttl: 64,
                tcp_seq: 0,
                is_reply_dir: false,
                is_egress_wan: true,
                current_mark: 0x0400,
                payload: &q_c2s,
                now_unix: 501,
            },
            &profile,
        );
        let d_s2c_ok = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 9002,
                src_ip: dst,
                dst_ip: src,
                src_port: 443,
                dst_port: 54002,
                l4_proto: PROTO_UDP,
                ttl: 64,
                tcp_seq: 0,
                is_reply_dir: true,
                is_egress_wan: true,
                current_mark: 0x0400,
                payload: &q_s2c_ok,
                now_unix: 501,
            },
            &profile,
        );
        assert_eq!(d_s2c_ok.verdict, NfqVerdict::Accept);
        assert_ne!(d_s2c_ok.set_mark.unwrap_or(0) & MARK_IPS_BYPASS, 0);

        // Бюджет S2C QUIC без ServerHello (> 12 пакетов) -> Drop!
        let _ = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 9003,
                src_ip: src,
                dst_ip: dst,
                src_port: 54003,
                dst_port: 443,
                l4_proto: PROTO_UDP,
                ttl: 64,
                tcp_seq: 0,
                is_reply_dir: false,
                is_egress_wan: true,
                current_mark: 0x0400,
                payload: &q_c2s,
                now_unix: 502,
            },
            &profile,
        );
        let mut s2c_budget_dropped = false;
        for pn in 1u16..=15 {
            // Зашифрованный валидный Server Initial с неполным 2-байтовым CRYPTO-фрагментом (не ServerHello!)
            let partial_s2c = build_test_quic_server_initial_packet(
                QUIC_VERSION_1,
                &dcid_ok,
                pn,
                0,
                &[0x02, 0x00],
            )
            .unwrap_or_else(|| panic!("build partial s2c"));
            let d = engine.inspect_packet(
                &InspectionPacket {
                    ct_id: 9003,
                    src_ip: dst,
                    dst_ip: src,
                    src_port: 443,
                    dst_port: 54003,
                    l4_proto: PROTO_UDP,
                    ttl: 64,
                    tcp_seq: 0,
                    is_reply_dir: true,
                    is_egress_wan: true,
                    current_mark: 0x0400,
                    payload: &partial_s2c,
                    now_unix: 502,
                },
                &profile,
            );
            if d.verdict == NfqVerdict::Drop {
                s2c_budget_dropped = true;
                break;
            }
        }
        assert!(
            s2c_budget_dropped,
            "S2C QUIC handshake budget must drop after >12 non-SH packets"
        );

        // 2. ClientHello с legacy_version = 0x0305 в теле (без supported_versions) отклоняется!
        let mut bad_ver_ch = build_tls_client_hello_handshake("badver.example", &["h2"], false);
        // Handshake header = 4 байта (0x01, len24), затем 2 байта client_version: ставим 0x0305
        bad_ver_ch[4] = 0x03;
        bad_ver_ch[5] = 0x05;
        // Убираем supported_versions: создадим минимальный ClientHello с legacy_version = 0x0305 и пустыми extensions
        let mut raw_body = Vec::new();
        raw_body.extend_from_slice(&[0x03, 0x05]); // bogus legacy_version 0x0305
        raw_body.extend_from_slice(&[0u8; 32]); // random
        raw_body.push(0); // session_id_len
        raw_body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        raw_body.extend_from_slice(&[0x01, 0x00]); // compression
        raw_body.extend_from_slice(&[0x00, 0x00]); // extensions_len = 0
        let mut raw_hs = vec![
            0x01,
            0x00,
            ((raw_body.len() >> 8) & 0xFF) as u8,
            (raw_body.len() & 0xFF) as u8,
        ];
        raw_hs.extend_from_slice(&raw_body);
        let raw_rec = wrap_tls_record(&raw_hs);
        let d_badver = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 9010,
                src_ip: src,
                dst_ip: dst,
                src_port: 54010,
                dst_port: 443,
                l4_proto: PROTO_TCP,
                ttl: 64,
                tcp_seq: 1,
                is_reply_dir: false,
                is_egress_wan: true,
                current_mark: 0x0400,
                payload: &raw_rec,
                now_unix: 503,
            },
            &profile,
        );
        assert_eq!(d_badver.verdict, NfqVerdict::Drop);

        // 3. DNAT :443 -> :636: inspect_packet_with_wire_server_port(..., Some(636)) запрещает MARK_IPS_BYPASS!
        let ch_ok = wrap_tls_record(&build_tls_client_hello_handshake(
            "dnat-ldaps.example",
            &["h2"],
            false,
        ));
        let sh_ok = build_tls_server_hello_record("h2");
        let _ = engine.inspect_packet_with_wire_server_port(
            &InspectionPacket {
                ct_id: 9020,
                src_ip: src,
                dst_ip: dst,
                src_port: 54020,
                dst_port: 443, // pre-DNAT port
                l4_proto: PROTO_TCP,
                ttl: 64,
                tcp_seq: 1,
                is_reply_dir: false,
                is_egress_wan: false,
                current_mark: 0x0400,
                payload: &ch_ok,
                now_unix: 504,
            },
            &profile,
            Some(636), // post-DNAT wire server port -> never_bypass_ports!
        );
        let d_dnat = engine.inspect_packet_with_wire_server_port(
            &InspectionPacket {
                ct_id: 9020,
                src_ip: dst,
                dst_ip: src,
                src_port: 443,
                dst_port: 54020,
                l4_proto: PROTO_TCP,
                ttl: 64,
                tcp_seq: 1,
                is_reply_dir: true,
                is_egress_wan: false,
                current_mark: 0x0400,
                payload: &sh_ok,
                now_unix: 504,
            },
            &profile,
            Some(636),
        );
        assert_eq!(d_dnat.verdict, NfqVerdict::Accept);
        assert!(
            d_dnat.set_mark.is_none(),
            "post-DNAT never_bypass_port 636 must NOT receive MARK_IPS_BYPASS"
        );

        // 4. 4-уровневое вытеснение: Tier 3 (`allow_no_bypass` LDAPS:636) переживает флуд Tier 2 (`dropped_permanently`),
        //    а `estimated_bytes()` остаётся строго в пределах бюджета 64 КиБ (без underflow/leak)!
        let mut small = L7GuardEngine::with_ram_budget(cfg, filter, 64 * 1024);
        let _ = small.inspect_packet(
            &InspectionPacket {
                ct_id: 9100,
                src_ip: src,
                dst_ip: dst,
                src_port: 45100,
                dst_port: 636,
                l4_proto: PROTO_TCP,
                ttl: 64,
                tcp_seq: 1,
                is_reply_dir: false,
                is_egress_wan: false,
                current_mark: 0x0400,
                payload: &ch_ok,
                now_unix: 600,
            },
            &profile,
        );
        let fin_ldaps = small.inspect_packet(
            &InspectionPacket {
                ct_id: 9100,
                src_ip: dst,
                dst_ip: src,
                src_port: 636,
                dst_port: 45100,
                l4_proto: PROTO_TCP,
                ttl: 64,
                tcp_seq: 1,
                is_reply_dir: true,
                is_egress_wan: false,
                current_mark: 0x0400,
                payload: &sh_ok,
                now_unix: 600,
            },
            &profile,
        );
        assert_eq!(fin_ldaps.verdict, NfqVerdict::Accept);
        assert!(fin_ldaps.set_mark.is_none());

        // Заливаем 400 `dropped_permanently` потоков (Tier 2), переполняя 64 КиБ бюджет
        for i in 0u32..400 {
            let d = small.inspect_packet(
                &InspectionPacket {
                    ct_id: 9200 + i,
                    src_ip: src,
                    dst_ip: dst,
                    src_port: 20000 + (i as u16),
                    dst_port: 443,
                    l4_proto: PROTO_TCP,
                    ttl: 64,
                    tcp_seq: 1,
                    is_reply_dir: false,
                    is_egress_wan: true,
                    current_mark: 0x0400,
                    payload: b"SSH-2.0-FloodTier2\r\n",
                    now_unix: 601,
                },
                &profile,
            );
            assert_eq!(d.verdict, NfqVerdict::Drop);
        }
        assert!(
            small.reassembly.estimated_bytes() <= 64 * 1024,
            "estimated_bytes overflow/leak: {}",
            small.reassembly.estimated_bytes()
        );
        // Tier 3 LDAPS-поток (ct_id = 9100) обязан выжить и пропустить AppData (0x17) без ложного обрыва!
        let ldaps_data = small.inspect_packet(
            &InspectionPacket {
                ct_id: 9100,
                src_ip: src,
                dst_ip: dst,
                src_port: 45100,
                dst_port: 636,
                l4_proto: PROTO_TCP,
                ttl: 64,
                tcp_seq: 90_000,
                is_reply_dir: false,
                is_egress_wan: false,
                current_mark: 0x0400,
                payload: &[0x17, 0x03, 0x03, 0x00, 0x10, 9, 8, 7, 6],
                now_unix: 602,
            },
            &profile,
        );
        assert_eq!(ldaps_data.verdict, NfqVerdict::Accept);
    }

    #[test]
    fn p0_tier2_quota_ttl_quic_retry_dcid_and_unilateral_c2s_budget() {
        let cfg = IpsConfig::default();
        let profile = IpsProfileConfig {
            id: "p0-test".to_owned(),
            engine: IpsEngine::L7Guard,
            fail_mode: IpsFailMode::Closed,
            enforce_protocol_on_port: true,
            block_tls_ech: false,
            force_no_fastpath: false,
            ..Default::default()
        };
        let filter = Arc::new(HotDomainFilter::new(SuffixRadixSnapshot::compile(&[], &[])));
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 50));
        let dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44));

        // 1. Tier 2 `dropped_permanently` квота (<= 25% RAM) НЕ вытесняет живое Tier 1 рукопожатие!
        let mut small = L7GuardEngine::with_ram_budget(cfg.clone(), Arc::clone(&filter), 64 * 1024);
        let ch_rec = wrap_tls_record(&build_tls_client_hello_handshake(
            "live-tier1.example",
            &["h2"],
            false,
        ));
        let sh_rec = build_tls_server_hello_record("h2");
        let ch_dec = small.inspect_packet(
            &InspectionPacket {
                ct_id: 7001,
                src_ip: src,
                dst_ip: dst,
                src_port: 49001,
                dst_port: 443,
                l4_proto: PROTO_TCP,
                ttl: 64,
                tcp_seq: 1,
                is_reply_dir: false,
                is_egress_wan: true,
                current_mark: 0x0400,
                payload: &ch_rec,
                now_unix: 1000,
            },
            &profile,
        );
        assert_eq!(ch_dec.verdict, NfqVerdict::Accept);
        assert!(ch_dec.set_mark.is_none());

        for i in 0u32..500 {
            let d = small.inspect_packet(
                &InspectionPacket {
                    ct_id: 7100 + i,
                    src_ip: src,
                    dst_ip: dst,
                    src_port: 30000 + (i as u16),
                    dst_port: 443,
                    l4_proto: PROTO_TCP,
                    ttl: 64,
                    tcp_seq: 1,
                    is_reply_dir: false,
                    is_egress_wan: true,
                    current_mark: 0x0400,
                    payload: b"SSH-2.0-Tier2DosFlood\r\n",
                    now_unix: 1001,
                },
                &profile,
            );
            assert_eq!(d.verdict, NfqVerdict::Drop);
        }
        assert!(
            small.reassembly.dropped_tier_bytes() <= 16 * 1024 + 512,
            "Tier 2 dropped bytes exceeded 25% quota: {}",
            small.reassembly.dropped_tier_bytes()
        );
        // Живой Tier 1 поток (ct_id=7001) пережил флуд Tier 2 и завершает двусторонний handshake с MARK_IPS_BYPASS!
        let sh_dec = small.inspect_packet(
            &InspectionPacket {
                ct_id: 7001,
                src_ip: dst,
                dst_ip: src,
                src_port: 443,
                dst_port: 49001,
                l4_proto: PROTO_TCP,
                ttl: 64,
                tcp_seq: 1,
                is_reply_dir: true,
                is_egress_wan: false,
                current_mark: 0x0400,
                payload: &sh_rec,
                now_unix: 1002,
            },
            &profile,
        );
        assert_eq!(sh_dec.verdict, NfqVerdict::Accept);
        assert_ne!(
            sh_dec.set_mark.unwrap_or(0) & MARK_IPS_BYPASS,
            0,
            "live Tier 1 flow must survive Tier 2 dropped_permanently flood and receive MARK_IPS_BYPASS"
        );

        // 2. Полное рукопожатие QUIC v1 через серверный Retry (обновление DCID на Retry SCID)
        let mut engine = L7GuardEngine::new(cfg, filter);
        let odcid = [0x11u8; 8];
        let new_scid = [0x22u8; 8];
        let ch_hs = build_tls_client_hello_handshake("quic-retry.example", &["h3"], false);
        let sh_rec_h3 = build_tls_server_hello_record("h3");
        let sh_hs = &sh_rec_h3[5..];

        let init1 = build_test_quic_initial_packet(QUIC_VERSION_1, &odcid, &ch_hs)
            .unwrap_or_else(|| panic!("init1"));
        let retry_pkt = build_test_quic_retry_packet(
            QUIC_VERSION_1,
            &odcid,
            b"\xAA\xBB\xCC\xDD",
            &new_scid,
            b"retry-token-opaque-2026",
        )
        .unwrap_or_else(|| panic!("retry"));
        let init2 = build_test_quic_initial_packet(QUIC_VERSION_1, &new_scid, &ch_hs)
            .unwrap_or_else(|| panic!("init2"));
        let srv_init =
            build_test_quic_server_initial_packet(QUIC_VERSION_1, &new_scid, 1, 0, sh_hs)
                .unwrap_or_else(|| panic!("srv_init"));

        let d1 = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 8001,
                src_ip: src,
                dst_ip: dst,
                src_port: 55001,
                dst_port: 443,
                l4_proto: PROTO_UDP,
                ttl: 64,
                tcp_seq: 0,
                is_reply_dir: false,
                is_egress_wan: true,
                current_mark: 0x0400,
                payload: &init1,
                now_unix: 2000,
            },
            &profile,
        );
        assert_eq!(d1.verdict, NfqVerdict::Accept);
        assert!(d1.set_mark.is_none());

        let d_retry = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 8001,
                src_ip: dst,
                dst_ip: src,
                src_port: 443,
                dst_port: 55001,
                l4_proto: PROTO_UDP,
                ttl: 64,
                tcp_seq: 0,
                is_reply_dir: true,
                is_egress_wan: false,
                current_mark: 0x0400,
                payload: &retry_pkt,
                now_unix: 2000,
            },
            &profile,
        );
        assert_eq!(d_retry.verdict, NfqVerdict::Accept);

        let d2 = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 8001,
                src_ip: src,
                dst_ip: dst,
                src_port: 55001,
                dst_port: 443,
                l4_proto: PROTO_UDP,
                ttl: 64,
                tcp_seq: 0,
                is_reply_dir: false,
                is_egress_wan: true,
                current_mark: 0x0400,
                payload: &init2,
                now_unix: 2001,
            },
            &profile,
        );
        assert_eq!(d2.verdict, NfqVerdict::Accept);

        let d_srv = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 8001,
                src_ip: dst,
                dst_ip: src,
                src_port: 443,
                dst_port: 55001,
                l4_proto: PROTO_UDP,
                ttl: 64,
                tcp_seq: 0,
                is_reply_dir: true,
                is_egress_wan: false,
                current_mark: 0x0400,
                payload: &srv_init,
                now_unix: 2001,
            },
            &profile,
        );
        assert_eq!(d_srv.verdict, NfqVerdict::Accept);
        assert_ne!(
            d_srv.set_mark.unwrap_or(0) & MARK_IPS_BYPASS,
            0,
            "QUIC Retry handshake with updated SCID must decrypt Server Initial and grant MARK_IPS_BYPASS"
        );

        // 3. Поддельный Retry с испорченным тегом целостности на UDP/443 дропается
        let mut forged_retry = retry_pkt;
        if let Some(last) = forged_retry.last_mut() {
            *last ^= 0xFF;
        }
        let _ = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 8002,
                src_ip: src,
                dst_ip: dst,
                src_port: 55002,
                dst_port: 443,
                l4_proto: PROTO_UDP,
                ttl: 64,
                tcp_seq: 0,
                is_reply_dir: false,
                is_egress_wan: true,
                current_mark: 0x0400,
                payload: &init1,
                now_unix: 2005,
            },
            &profile,
        );
        let d_forged = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 8002,
                src_ip: dst,
                dst_ip: src,
                src_port: 443,
                dst_port: 55002,
                l4_proto: PROTO_UDP,
                ttl: 64,
                tcp_seq: 0,
                is_reply_dir: true,
                is_egress_wan: false,
                current_mark: 0x0400,
                payload: &forged_retry,
                now_unix: 2005,
            },
            &profile,
        );
        assert_eq!(d_forged.verdict, NfqVerdict::Drop);

        // 4. Односторонняя C2S эксфильтрация по UDP/443 без ServerHello обрывается по бюджету пакетов/байт
        let _ = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 8003,
                src_ip: src,
                dst_ip: dst,
                src_port: 55003,
                dst_port: 443,
                l4_proto: PROTO_UDP,
                ttl: 64,
                tcp_seq: 0,
                is_reply_dir: false,
                is_egress_wan: true,
                current_mark: 0x0400,
                payload: &init1,
                now_unix: 2010,
            },
            &profile,
        );
        let fake_short_hdr = vec![0x40u8; 1200];
        let mut dropped_unilateral = false;
        for i in 0u32..25 {
            let dec = engine.inspect_packet(
                &InspectionPacket {
                    ct_id: 8003,
                    src_ip: src,
                    dst_ip: dst,
                    src_port: 55003,
                    dst_port: 443,
                    l4_proto: PROTO_UDP,
                    ttl: 64,
                    tcp_seq: 0,
                    is_reply_dir: false,
                    is_egress_wan: true,
                    current_mark: 0x0400,
                    payload: &fake_short_hdr,
                    now_unix: 2010 + u64::from(i),
                },
                &profile,
            );
            if dec.verdict == NfqVerdict::Drop {
                dropped_unilateral = true;
                break;
            }
        }
        assert!(
            dropped_unilateral,
            "unilateral C2S UDP/443 flood after ClientHello without ServerHello must be dropped"
        );
    }

    #[test]
    fn enforces_bound_domain_and_url_objects_on_tls_sni_and_cleartext_http() {
        let filter = Arc::new(HotDomainFilter::new(SuffixRadixSnapshot::compile(&[], &[])));
        let mut engine = L7GuardEngine::new(IpsConfig::default(), filter);
        let mut domains = BTreeMap::new();
        domains.insert(
            "dom-blocked".to_owned(),
            vec!["*.shadow-ai.example".to_owned()],
        );
        domains.insert(
            "dom-allowed".to_owned(),
            vec!["approved.shadow-ai.example".to_owned()],
        );
        let mut urls = BTreeMap::new();
        urls.insert(
            "url-admin".to_owned(),
            vec!["https://corp.example/admin/*".to_owned()],
        );
        engine.update_l7_objects(domains, urls);

        let profile = IpsProfileConfig {
            id: "l7-obj-profile".to_owned(),
            engine: IpsEngine::L7Guard,
            fail_mode: IpsFailMode::Closed,
            enforce_protocol_on_port: true,
            blocked_domain_objects: vec!["dom-blocked".to_owned()],
            allowed_domain_objects: vec!["dom-allowed".to_owned()],
            blocked_url_objects: vec!["url-admin".to_owned()],
            ..Default::default()
        };
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 5, 10));
        let dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 80));

        // 1. Blocked SNI via Domain object -> Drop
        let ch_blocked = wrap_tls_record(&build_tls_client_hello_handshake(
            "chat.shadow-ai.example",
            &["h2"],
            false,
        ));
        let dec1 = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 901,
                src_ip: src,
                dst_ip: dst,
                src_port: 41001,
                dst_port: 443,
                l4_proto: PROTO_TCP,
                ttl: 64,
                tcp_seq: 1,
                is_reply_dir: false,
                is_egress_wan: true,
                current_mark: 0x0400,
                payload: &ch_blocked,
                now_unix: 3000,
            },
            &profile,
        );
        assert_eq!(dec1.verdict, NfqVerdict::Drop);
        assert!(
            dec1.event
                .as_ref()
                .is_some_and(|e| e.reason.contains("dom-blocked"))
        );

        // 2. Allowlisted subdomain overrides Domain block -> Accept
        let ch_allowed = wrap_tls_record(&build_tls_client_hello_handshake(
            "approved.shadow-ai.example",
            &["h2"],
            false,
        ));
        let dec2 = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 902,
                src_ip: src,
                dst_ip: dst,
                src_port: 41002,
                dst_port: 443,
                l4_proto: PROTO_TCP,
                ttl: 64,
                tcp_seq: 1,
                is_reply_dir: false,
                is_egress_wan: true,
                current_mark: 0x0400,
                payload: &ch_allowed,
                now_unix: 3001,
            },
            &profile,
        );
        assert_eq!(dec2.verdict, NfqVerdict::Accept);

        // 3. Cleartext HTTP matching URL object path prefix -> Drop
        let http_blocked = b"GET /admin/secrets HTTP/1.1\r\nHost: corp.example\r\n\r\n";
        let dec3 = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 903,
                src_ip: src,
                dst_ip: dst,
                src_port: 41003,
                dst_port: 80,
                l4_proto: PROTO_TCP,
                ttl: 64,
                tcp_seq: 1,
                is_reply_dir: false,
                is_egress_wan: true,
                current_mark: 0x0400,
                payload: http_blocked,
                now_unix: 3002,
            },
            &profile,
        );
        assert_eq!(dec3.verdict, NfqVerdict::Drop);
        assert!(
            dec3.event
                .as_ref()
                .is_some_and(|e| e.reason.contains("url-admin"))
        );

        // 4. Cleartext HTTP on non-blocked path -> Accept
        let http_ok = b"GET /public/index.html HTTP/1.1\r\nHost: corp.example\r\n\r\n";
        let dec4 = engine.inspect_packet(
            &InspectionPacket {
                ct_id: 904,
                src_ip: src,
                dst_ip: dst,
                src_port: 41004,
                dst_port: 80,
                l4_proto: PROTO_TCP,
                ttl: 64,
                tcp_seq: 1,
                is_reply_dir: false,
                is_egress_wan: true,
                current_mark: 0x0400,
                payload: http_ok,
                now_unix: 3003,
            },
            &profile,
        );
        assert_eq!(dec4.verdict, NfqVerdict::Accept);
    }
}
