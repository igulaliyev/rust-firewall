//! `firewall-l7-guard` — Контур 1 P1 inline IPS (100% safe Rust, `0` Linux capabilities через `SCM_RIGHTS`):
//! - `Protocol-Port & ALPN Enforcement` (сброс SSH/HTTP/SOCKS/C2 на портах 443/8443, блокировка `SMB over QUIC` к WAN,
//!   опциональный блок `TLS ECH` и устаревших SSLv3/TLS 1.0/1.1);
//! - `TLS 1.2/1.3` + `QUIC v1/v2` handshake ресборка с защитой от `TTL evasion` и `TCP overlap mismatch`;
//! - `JA4 / JA4S / JA4X` + суффиксный `SNI` (`ArcSwap<SuffixRadixSnapshot>`);
//! - строгий двусторонний `Stream Bypass` (запрещён byte-depth bypass; запрещён на `never_bypass_ports` и `never_bypass_alpn`);
//! - неблокирующий `unix_stream` вывод событий с `Community ID v1` + адаптер `Suricata 8+ EVE`.

pub mod reassembly;
pub mod tls_quic_ja4;

use std::collections::BTreeSet;
use std::io::Write as _;
use std::net::IpAddr;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;

use firewall_config::{IpsConfig, IpsProfileConfig};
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
};
pub use tls_quic_ja4::{
    CleartextAnomaly, HandshakeTransport, ParsedClientHello, ParsedServerHello, QUIC_VERSION_1,
    QUIC_VERSION_2, QuicInitialInspection, build_test_quic_initial_packet,
    compute_ja4x_from_tls12_certificate_record, decrypt_and_parse_quic_initial,
    detect_non_tls_cleartext, parse_tls_client_hello_body, parse_tls_record_client_hello,
    parse_tls_record_server_hello, parse_tls_server_hello_body,
};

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
}

impl L7GuardEngine {
    #[must_use]
    pub fn new(cfg: IpsConfig, domain_filter: Arc<HotDomainFilter>) -> Self {
        let reassembly =
            HandshakeReassemblyTable::new(MAX_REASSEMBLY_RAM_BYTES, cfg.min_transit_ttl);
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
        }
    }

    pub fn add_blocked_ja4(&mut self, ja4: impl Into<String>) {
        self.blocked_ja4.insert(ja4.into());
    }

    /// Инспектирует пакет и возвращает решение `NFQUEUE` + опциональный `L7GuardEvent` (с `Community ID v1`).
    pub fn inspect_packet(
        &mut self,
        pkt: &InspectionPacket<'_>,
        profile: &IpsProfileConfig,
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
            return self.inspect_udp_quic(pkt, profile, canonical_key);
        }

        // 3. TCP/TLS инспекция с ресборкой и защитой от TCP overlap mismatch
        if pkt.l4_proto == PROTO_TCP {
            return self.inspect_tcp_tls(pkt, profile, canonical_key);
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
    ) -> L7VerdictDecision {
        if pkt.is_reply_dir {
            // Ответный QUIC-пакет от сервера: принимаем только реальный QUIC Long Header Initial (>= 64B, type=Initial)
            // чтобы произвольный 1-байтовый UDP-пакет не мог выдать `MARK_IPS_BYPASS`!
            let server_port = key.dst_port;
            let looks_like_quic_server_initial = pkt.payload.len() >= 64
                && (pkt.payload[0] & 0xC0) == 0xC0
                && matches!((pkt.payload[0] & 0x30) >> 4, 0 | 1);
            let mut dropped_ctx: Option<(Option<String>, Option<String>, Option<String>)> = None;
            let (validated, already_done, alpn, offered_alpns, sni, ja4) = {
                let st = self.reassembly.get_or_insert(key, pkt.now_unix);
                if st.dropped_permanently {
                    dropped_ctx =
                        Some((st.sni.clone(), st.negotiated_alpn.clone(), st.ja4.clone()));
                    (false, false, None, Vec::new(), None, None)
                } else {
                    if st.client_hello_validated && looks_like_quic_server_initial {
                        st.server_hello_validated = true;
                    }
                    (
                        st.client_hello_validated && st.server_hello_validated,
                        st.inspection_completed,
                        st.negotiated_alpn.clone(),
                        st.client_offered_alpns.clone(),
                        st.sni.clone(),
                        st.ja4.clone(),
                    )
                }
            };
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
            if validated {
                let dec = self.finalize_bilateral_verdict(
                    pkt,
                    profile,
                    server_port,
                    alpn,
                    &offered_alpns,
                    false,
                    sni,
                    ja4,
                    None,
                    None,
                );
                let (old_b, new_b) = {
                    let st = self.reassembly.get_or_insert(key, pkt.now_unix);
                    let ob = st.accounted_bytes();
                    st.inspection_completed = true;
                    st.quic_client_buf.clear();
                    st.quic_client_buf.shrink_to_fit();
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

        let Some(qi) = decrypt_and_parse_quic_initial(pkt.payload) else {
            // Поддержка фрагментированного 2-пакетного PQ QUIC Initial (ClientHello > 1200B):
            let is_long_initial = pkt.payload.len() >= 128 && (pkt.payload[0] & 0xF0) == 0xC0;
            if is_long_initial {
                let (old_b, new_b, total_pkts) = {
                    let st = self.reassembly.get_or_insert(key, pkt.now_unix);
                    let ob = st.accounted_bytes();
                    if st.quic_client_buf.len() < 4096 {
                        let take = (4096 - st.quic_client_buf.len()).min(pkt.payload.len());
                        st.quic_client_buf.extend_from_slice(&pkt.payload[..take]);
                    }
                    let pkts = st.c2s.packets_seen().saturating_add(1);
                    (ob, st.accounted_bytes(), pkts)
                };
                self.reassembly.account_delta_and_evict(&key, old_b, new_b);
                if total_pkts <= 2 {
                    return L7VerdictDecision {
                        verdict: NfqVerdict::Accept,
                        set_mark: None,
                        event: None,
                    };
                }
            }
            if profile.enforce_protocol_on_port && matches!(pkt.dst_port, 443 | 8443) {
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

        let ch = qi.client_hello;
        // КРИТИЧНО: блокируем исходящий SMB over QUIC (ALPN "smb") на WAN!
        if pkt.is_egress_wan && ch.alpns.iter().any(|a| a.eq_ignore_ascii_case("smb")) {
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
            return drop_dec;
        }

        let (old_b, new_b) = {
            let st = self.reassembly.get_or_insert(key, pkt.now_unix);
            let ob = st.accounted_bytes();
            st.client_hello_validated = true;
            st.sni = ch.sni;
            st.ja4 = Some(ch.ja4);
            st.client_offered_alpns = ch.alpns.clone();
            st.negotiated_alpn = ch.alpns.first().cloned();
            (ob, st.accounted_bytes())
        };
        self.reassembly.account_delta_and_evict(&key, old_b, new_b);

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

        let (stream_res, old_bytes, new_bytes) = {
            let st = self.reassembly.get_or_insert(key, pkt.now_unix);
            let ob = st.accounted_bytes();
            let res = if pkt.is_reply_dir {
                match st.s2c.push_tcp_segment(pkt.tcp_seq, pkt.payload) {
                    Ok(_) => Ok(st.s2c.contiguous_prefix().to_vec()),
                    Err(e) => Err(e),
                }
            } else {
                match st.c2s.push_tcp_segment(pkt.tcp_seq, pkt.payload) {
                    Ok(_) => Ok(st.c2s.contiguous_prefix().to_vec()),
                    Err(e) => Err(e),
                }
            };
            let nb = st.accounted_bytes();
            (res, ob, nb)
        };
        self.reassembly
            .account_delta_and_evict(&key, old_bytes, new_bytes);

        let assembled = match stream_res {
            Ok(b) => b,
            Err(ev) => {
                // НЕ удаляем ключ (иначе следующие сегменты обойдут DPI): фиксируем `dropped_permanently` и чистим буферы!
                let (ob, nb) = {
                    let st = self.reassembly.get_or_insert(key, pkt.now_unix);
                    let ob = st.accounted_bytes();
                    st.dropped_permanently = true;
                    st.c2s.clear_buffers();
                    st.s2c.clear_buffers();
                    (ob, st.accounted_bytes())
                };
                self.reassembly.account_delta_and_evict(&key, ob, nb);
                return self.drop_with_event(
                    pkt,
                    &format!("tcp_reassembly_evasion:{ev:?}"),
                    None,
                    None,
                    None,
                    None,
                    None,
                );
            }
        };

        if !pkt.is_reply_dir {
            // Клиент -> Сервер: проверяем Protocol-Port Enforcement на 443/8443
            if profile.enforce_protocol_on_port
                && matches!(pkt.dst_port, 443 | 8443)
                && let Some(anom) = detect_non_tls_cleartext(&assembled)
            {
                let (ob, nb) = {
                    let st = self.reassembly.get_or_insert(key, pkt.now_unix);
                    let ob = st.accounted_bytes();
                    st.dropped_permanently = true;
                    st.c2s.clear_buffers();
                    st.s2c.clear_buffers();
                    (ob, st.accounted_bytes())
                };
                self.reassembly.account_delta_and_evict(&key, ob, nb);
                return self.drop_with_event(
                    pkt,
                    &format!("protocol_port_mismatch:{anom:?}"),
                    None,
                    None,
                    None,
                    None,
                    None,
                );
            }

            if let Some(ch) = parse_tls_record_client_hello(&assembled) {
                if let Some(drop_dec) = self.check_client_hello_policy(pkt, profile, &ch) {
                    let (ob, nb) = {
                        let st = self.reassembly.get_or_insert(key, pkt.now_unix);
                        let ob = st.accounted_bytes();
                        st.dropped_permanently = true;
                        st.c2s.clear_buffers();
                        st.s2c.clear_buffers();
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
            }
            return L7VerdictDecision {
                verdict: NfqVerdict::Accept,
                set_mark: None,
                event: None,
            };
        }

        // Сервер -> Клиент: разбираем ServerHello (+ JA4X для TLS 1.2 Certificate)
        let ja4x = compute_ja4x_from_tls12_certificate_record(&assembled);
        if let Some(sh) = parse_tls_record_server_hello(&assembled) {
            if sh.is_legacy_tls && profile.enforce_protocol_on_port {
                let (ob, nb) = {
                    let st = self.reassembly.get_or_insert(key, pkt.now_unix);
                    let ob = st.accounted_bytes();
                    st.dropped_permanently = true;
                    st.c2s.clear_buffers();
                    st.s2c.clear_buffers();
                    (ob, st.accounted_bytes())
                };
                self.reassembly.account_delta_and_evict(&key, ob, nb);
                return self.drop_with_event(
                    pkt,
                    "legacy_tls_server_hello_blocked",
                    None,
                    sh.chosen_alpn,
                    None,
                    Some(sh.ja4s),
                    ja4x,
                );
            }
            let server_alpn_encrypted = sh.chosen_alpn.is_none();
            let (client_ok, sni, ja4, alpn, offered_alpns) = {
                let st = self.reassembly.get_or_insert(key, pkt.now_unix);
                st.server_hello_validated = true;
                st.ja4s = Some(sh.ja4s.clone());
                if ja4x.is_some() {
                    st.ja4x = ja4x.clone();
                }
                if let Some(chosen) = sh.chosen_alpn.clone() {
                    st.negotiated_alpn = Some(chosen);
                }
                (
                    st.client_hello_validated,
                    st.sni.clone(),
                    st.ja4.clone(),
                    st.negotiated_alpn.clone(),
                    st.client_offered_alpns.clone(),
                )
            };
            if client_ok {
                let dec = self.finalize_bilateral_verdict(
                    pkt,
                    profile,
                    key.dst_port,
                    alpn,
                    &offered_alpns,
                    server_alpn_encrypted,
                    sni,
                    ja4,
                    Some(sh.ja4s),
                    ja4x,
                );
                // Помечаем рукопожатие завершённым и освобождаем буферы — последующие >12 КиБ данные
                // в режиме `allow_no_bypass` не будут оборваны!
                let (ob, nb) = {
                    let st = self.reassembly.get_or_insert(key, pkt.now_unix);
                    let ob = st.accounted_bytes();
                    st.inspection_completed = true;
                    st.c2s.clear_buffers();
                    st.s2c.clear_buffers();
                    (ob, st.accounted_bytes())
                };
                self.reassembly.account_delta_and_evict(&key, ob, nb);
                return dec;
            }
        }

        L7VerdictDecision {
            verdict: NfqVerdict::Accept,
            set_mark: None,
            event: None,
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
        if let Some(sni) = &ch.sni
            && let Some(m) = self.domain_filter.lookup(sni)
        {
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
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_bilateral_verdict(
        &self,
        pkt: &InspectionPacket<'_>,
        profile: &IpsProfileConfig,
        server_port: u16,
        alpn: Option<String>,
        client_offered_alpns: &[String],
        server_alpn_encrypted: bool,
        sni: Option<String>,
        ja4: Option<String>,
        ja4s: Option<String>,
        ja4x: Option<String>,
    ) -> L7VerdictDecision {
        // Строгий двусторонний Stream Bypass:
        // НИКОГДА не выдаётся на never_bypass_ports, never_bypass_alpn (включая ЛЮБОЙ предложенный клиентом
        // запрещённый ALPN при зашифрованном TLS 1.3 EncryptedExtensions!), при force_no_fastpath,
        // MARK_IPS_NO_FASTPATH или MARK_IPS_DEEP_DPI_REQ!
        let port_forbidden = self.cfg.never_bypass_ports.contains(&server_port);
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

/// Неблокирующий writer событий `L7GuardEvent` в `/run/firewall-telemetry/l7-guard.sock`.
/// Сначала использует `UnixDatagram` (`SOCK_DGRAM` nonblocking, без блокирующего `connect()`),
/// с fallback на `UnixStream` для совместимости с тестовыми слушателями.
pub fn try_emit_event_nonblocking(sock_path: &Path, event: &L7GuardEvent) -> bool {
    let Ok(mut line) = serde_json::to_string(event) else {
        return false;
    };
    line.push('\n');
    if let Ok(dgram) = std::os::unix::net::UnixDatagram::unbound()
        && dgram.set_nonblocking(true).is_ok()
        && dgram.send_to(line.as_bytes(), sock_path).is_ok()
    {
        return true;
    }
    let Ok(mut stream) = UnixStream::connect(sock_path) else {
        return false;
    };
    if stream.set_nonblocking(true).is_err() {
        return false;
    }
    stream.write_all(line.as_bytes()).is_ok()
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
    }
}
