//! Независимый сторожевой таймер `nftrace` (`DIAG-02`) в процессе `firewall-privileged`:
//! гарантирует автоотключение отладочного `meta nftrace set 1` не позднее 30 с
//! и запрещает глобальный trace без узкого `NftraceFilter`.

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use firewall_bpf_sys::RingBufConsumer;
use firewall_diag::TracerouteReportDto;
use firewall_netlink::{
    CompiledNftTable, KernelRouteEntryDto, KernelRpdbRuleDto, NeighborEntryDto, NetlinkProto,
    NetlinkSocket, NftCompileEnv, NftNetlinkClient, NftraceEvent, NftraceFilter, RuleHitCounterDto,
    WgDeviceRuntimeStatus, compile_policy_to_nft, decode_nftrace_event, iter_nlmsgs_lazy,
    uapi::{NFNL_SUBSYS_NFTABLES, NFNLGRP_NFTRACE, NFT_MSG_TRACE, nfnl_msg_type},
};
use firewall_services::{
    BridgeBindingTable, DhcpLeaseRecord, IpsecSaRuntimeStatus, WanGatewayRuntimeStatus,
};
use firewall_telemetry::{EbpfRttSample, EbpfRttTracker, SecurityEvent};
use policy_ir::PolicyIr;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::error::PrivilegedError;
use crate::p2_ops::{XdpLoadedState, load_and_attach_pwru_kfree_skb};

/// Жёсткий потолок времени жизни `nftrace` и `pwru` в секундах (`DIAG-02`, `DIAG-05`).
pub const MAX_TRACE_TTL_SECS: u64 = 30;
/// Максимальное число хранимых событий `pwru` в RAM.
pub const MAX_PWRU_RING_EVENTS: usize = 1024;
/// Максимальное число хранимых событий `nftrace` (`NFT_MSG_TRACE`) в RAM.
pub const MAX_NFTRACE_RING_EVENTS: usize = 512;
/// Максимальный rate-limit приёма `nftrace` событий (событий/сек, защита от лог-флуда).
const MAX_NFTRACE_EVENTS_PER_SEC: usize = 50;
/// Максимальное число буферизованных диагностических кадров `NFLOG` для `pcap_ring`.
pub const MAX_DIAG_PCAP_FRAMES: usize = 512;
/// Максимальное число кэшированных `@dns_snoop_ip` адресов в брокере.
pub const MAX_DNS_SNOOP_IPS: usize = 16_384;
/// Жёсткий потолок TTL для режима `FullPayload` PCAP (`DIAG-04`, 10 минут).
pub const MAX_FULL_PAYLOAD_PCAP_TTL_SECS: u64 = 600;
/// Максимальный размер среза пакета `NFLOG` в режиме `FullPayload` PCAP (`16 KiB`).
pub const FULL_PAYLOAD_PCAP_COPY_RANGE: u32 = 16_384;

/// Декодированная 24-байтная запись `pwru` (`kfree_skb` RingBuf).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PwruDropRecordDto {
    pub tstamp_ns: u64,
    pub location_ptr: u64,
    pub drop_reason: u32,
}

/// Диагностическая сводка `firewall-privileged`: события `pwru`, кадры `NFLOG` и счётчики XDP.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagTelemetryDto {
    #[serde(default)]
    pub pwru_events: Vec<PwruDropRecordDto>,
    #[serde(default)]
    pub captured_frames: Vec<(u64, Vec<u8>)>,
    #[serde(default)]
    pub xdp_pass_packets: u64,
    #[serde(default)]
    pub xdp_drop_v4_packets: u64,
    #[serde(default)]
    pub xdp_drop_v6_packets: u64,
}

/// Живой недеструктивный снимок runtime-состояния датаплейна и служб (`GET /api/v1/runtime/status`).
/// Никогда не дренирует `pwru_events` и не очищает `diag_pcap_frames`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivilegedRuntimeStatusDto {
    #[serde(default)]
    pub wan_gateways: Vec<WanGatewayRuntimeStatus>,
    #[serde(default)]
    pub down_wan_marks: Vec<u8>,
    #[serde(default)]
    pub bird_reachable: bool,
    #[serde(default)]
    pub bird_protocols: Vec<String>,
    #[serde(default)]
    pub kea_leases: Vec<DhcpLeaseRecord>,
    #[serde(default)]
    pub kea6_leases: Vec<DhcpLeaseRecord>,
    #[serde(default)]
    pub recent_security_events: Vec<SecurityEvent>,
    #[serde(default)]
    pub dai_bindings_v4_count: usize,
    #[serde(default)]
    pub ndp_bindings_v6_count: usize,
    #[serde(default)]
    pub xdp_active_gen: Option<u32>,
    #[serde(default)]
    pub xdp_attached_ifaces: usize,
    #[serde(default)]
    pub xdp_pass_packets: u64,
    #[serde(default)]
    pub xdp_drop_v4_packets: u64,
    #[serde(default)]
    pub xdp_drop_v6_packets: u64,
    #[serde(default)]
    pub xdp_frag_pass_packets: u64,
    #[serde(default)]
    pub tc_rtt_samples: Vec<EbpfRttSample>,
    #[serde(default)]
    pub ips_nfq_active: bool,
    #[serde(default)]
    pub ips_nfq_queues: usize,
    #[serde(default)]
    pub dns_snoop_ips_count: usize,
    #[serde(default)]
    pub nftrace_active: bool,
    #[serde(default)]
    pub nftrace_filter: Option<NftraceFilter>,
}

/// Живой снимок состояния VPN-туннелей (`WireGuard` через `GENL` и `IPsec` через `strongSwan VICI`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnRuntimeStatusDto {
    #[serde(default)]
    pub wireguard: Vec<WgDeviceRuntimeStatus>,
    #[serde(default)]
    pub ipsec_sas: Vec<IpsecSaRuntimeStatus>,
    #[serde(default)]
    pub vici_reachable: bool,
}

/// Типизированная полезная нагрузка Stage 7 (`Rule Counters`, `Neighbors/FDB`, `Looking Glass`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Stage7PrivilegedData {
    RuleCounters {
        counters: Vec<RuleHitCounterDto>,
    },
    Neighbors {
        neighbors: Vec<NeighborEntryDto>,
    },
    KernelRouting {
        routes: Vec<KernelRouteEntryDto>,
        rpdb_rules: Vec<KernelRpdbRuleDto>,
    },
    Traceroute {
        report: TracerouteReportDto,
    },
    BirdLookingGlass {
        available: bool,
        command: String,
        code: u16,
        lines: Vec<String>,
        detail: String,
    },
}

/// Максимальное число хранимых событий ядра (`NFLOG` group 10 ACL + group 21 DAI) в RAM.
pub const MAX_KERNEL_SECURITY_EVENTS: usize = 1024;

/// Максимальное число хранимых образцов пассивного `TC RTT` (`OBS-04`) в RAM.
pub const MAX_TC_RTT_SAMPLES: usize = 256;

/// Активные хендлы `TC clsact pref 250` eBPF `TCP RTT`: `(ifname, prog_fd, RingBufConsumer)`.
pub type TcRttActiveConsumers = Arc<std::sync::Mutex<Vec<(String, OwnedFd, RingBufConsumer)>>>;
/// Хендлы активного eBPF-трассировщика `pwru` (`raw_tracepoint kfree_skb`: prog, link, filter_map;
/// `ringbuf_fd` передаётся в эксклюзивное владение `RingBufConsumer`).
pub type PwruHandles = (OwnedFd, OwnedFd, OwnedFd);
/// Кольцевая очередь диагностических кадров `NFLOG` (`(timestamp_us, frame_bytes)`).
pub type DiagPcapFrameQueue = Arc<std::sync::Mutex<VecDeque<(u64, Vec<u8>)>>>;

/// Конфигурация активной передачи NFQUEUE FD в `firewall-l7-guard` (для автоповтора при старте/перезапуске).
#[derive(Clone, Debug)]
pub struct ActiveNfqHandoffConfig {
    pub queue_ids: Vec<u16>,
    pub copy_range: u32,
    pub queue_maxlen: u32,
    pub handoff_socket: String,
    pub allowed_uids: Vec<u32>,
}

#[derive(Clone)]
pub struct SharedDataplaneState {
    pub last_ir: Option<PolicyIr>,
    pub last_env: Option<NftCompileEnv>,
    pub nftrace_active: bool,
    pub nftrace_filter: Option<NftraceFilter>,
    pub nftrace_events: Arc<std::sync::Mutex<VecDeque<NftraceEvent>>>,
    pub nftrace_stop_flag: Arc<AtomicBool>,
    pub pwru_active: bool,
    pub pwru_handles: Arc<std::sync::Mutex<Option<PwruHandles>>>,
    pub pwru_events: Arc<std::sync::Mutex<VecDeque<PwruDropRecordDto>>>,
    pub tc_rtt_consumers: TcRttActiveConsumers,
    pub tc_rtt_tracker: Arc<std::sync::Mutex<EbpfRttTracker>>,
    pub tc_rtt_samples: Arc<std::sync::Mutex<VecDeque<EbpfRttSample>>>,
    pub diag_pcap_frames: DiagPcapFrameQueue,
    /// Кольцевая очередь событий безопасности ядра (`NFLOG` group 10 ACL + group 21 DAI/Rogue DHCP).
    pub kernel_security_events: Arc<std::sync::Mutex<VecDeque<SecurityEvent>>>,
    /// Карта `rule_id -> action ("ALLOW"|"DENY"|"DROP"|"REJECT")` активной политики для тегирования `NFLOG` group 10.
    pub active_rule_verdicts: Arc<std::sync::Mutex<BTreeMap<String, String>>>,
    /// Дедлайн авторизованного режима `FullPayload` PCAP (`DIAG-04`); при `None` или истечении собираются строго `<= 128`B L3/L4 заголовки.
    pub pcap_full_payload_until: Arc<std::sync::Mutex<Option<Instant>>>,
    /// Общая таблица L2-привязок DAI/NDP (из Kea DHCP UDS и пассивного `NFLOG` group 21 snooping).
    pub bridge_bindings: Arc<std::sync::Mutex<BridgeBindingTable>>,
    /// Снимок профилей мостов и имени таблицы для фонового OS-потока `fw-nflog-dhcp-snoop` (без блокировки Tokio Mutex).
    pub bridge_snoop_ctx:
        Arc<std::sync::Mutex<(String, Vec<firewall_config::BridgeProfileConfig>)>>,
    /// Живой снимок состояния всех WAN-шлюзов от фонового Multi-WAN SLA prober.
    pub wan_gateway_status: Arc<std::sync::Mutex<Vec<WanGatewayRuntimeStatus>>>,
    pub dns_snoop_ips: BTreeMap<IpAddr, u64>,
    pub xdp_state: Arc<std::sync::Mutex<Option<XdpLoadedState>>>,
    pub boot_lockdown_active: bool,
    pub table_name: String,
    pub last_flush_at: Option<Instant>,
    /// Единый мьютекс сериализации всех блокирующих Netlink / sysctl транзакций.
    pub netlink_lock: Arc<std::sync::Mutex<()>>,
    /// Целевая конфигурация `NFQUEUE` очередей IPS для автоматической повторной передачи при старте/рестарте `firewall-l7-guard`.
    pub active_nfq_handoff: Option<ActiveNfqHandoffConfig>,
    /// `(st_dev, st_ino)` сокета `nfq-handoff.sock`, на который уже успешно переданы очереди (меняется при рестарте `firewall-l7-guard`).
    pub last_nfq_handoff_ino: Option<(u64, u64)>,
}

impl Default for SharedDataplaneState {
    fn default() -> Self {
        Self {
            last_ir: None,
            last_env: None,
            nftrace_active: false,
            nftrace_filter: None,
            nftrace_events: Arc::new(std::sync::Mutex::new(VecDeque::new())),
            nftrace_stop_flag: Arc::new(AtomicBool::new(true)),
            pwru_active: false,
            pwru_handles: Arc::new(std::sync::Mutex::new(None)),
            pwru_events: Arc::new(std::sync::Mutex::new(VecDeque::new())),
            tc_rtt_consumers: Arc::new(std::sync::Mutex::new(Vec::new())),
            tc_rtt_tracker: Arc::new(std::sync::Mutex::new(EbpfRttTracker::default())),
            tc_rtt_samples: Arc::new(std::sync::Mutex::new(VecDeque::new())),
            diag_pcap_frames: Arc::new(std::sync::Mutex::new(VecDeque::new())),
            kernel_security_events: Arc::new(std::sync::Mutex::new(VecDeque::new())),
            active_rule_verdicts: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
            pcap_full_payload_until: Arc::new(std::sync::Mutex::new(None)),
            bridge_bindings: Arc::new(std::sync::Mutex::new(BridgeBindingTable::new())),
            bridge_snoop_ctx: Arc::new(std::sync::Mutex::new(("firewall".to_owned(), Vec::new()))),
            wan_gateway_status: Arc::new(std::sync::Mutex::new(Vec::new())),
            dns_snoop_ips: BTreeMap::new(),
            xdp_state: Arc::new(std::sync::Mutex::new(None)),
            boot_lockdown_active: true,
            table_name: "firewall".to_owned(),
            last_flush_at: None,
            netlink_lock: Arc::new(std::sync::Mutex::new(())),
            active_nfq_handoff: None,
            last_nfq_handoff_ino: None,
        }
    }
}

/// Управляет жизненным циклом `nftrace` и P2 `pwru` с жёстким автосбросом в ядре (`<= 30с`).
pub struct TraceWatchdog {
    state: Arc<Mutex<SharedDataplaneState>>,
    timer_handle: Option<JoinHandle<()>>,
    pwru_timer_handle: Option<JoinHandle<()>>,
}

impl TraceWatchdog {
    #[must_use]
    pub fn new(state: Arc<Mutex<SharedDataplaneState>>) -> Self {
        Self {
            state,
            timer_handle: None,
            pwru_timer_handle: None,
        }
    }

    /// Активирует `nftrace` с обязательным непустым `NftraceFilter` и таймером автосброса (`<= 30s`).
    pub async fn enable(
        &mut self,
        requested_ttl_secs: u64,
        filter: NftraceFilter,
    ) -> Result<u64, PrivilegedError> {
        if !filter.has_any_selector() {
            return Err(PrivilegedError::InvalidRequest(
                "nftrace требует минимум один сужающий предикат (iif/src_ip/dst_ip/l4_proto/dst_port)"
                    .to_owned(),
            ));
        }
        let clamped_ttl = requested_ttl_secs.clamp(1, MAX_TRACE_TTL_SECS);
        if let Some(prev) = self.timer_handle.take() {
            prev.abort();
        }

        // Удерживаем lock состояния на всё время перекомпиляции и apply_atomic (без TOCTOU-гонок).
        let (events_arc, stop_flag) = {
            let mut st = self.state.lock().await;
            let prev_active = st.nftrace_active;
            let prev_filter = st.nftrace_filter.clone();
            // Останавливаем возможный предыдущий reader и сбрасываем буфер под новую сессию.
            st.nftrace_stop_flag.store(true, Ordering::SeqCst);
            st.nftrace_active = true;
            st.nftrace_filter = Some(filter);
            let plan_opt = match build_recompiled_plan(&st, true) {
                Ok(p) => p,
                Err(e) => {
                    st.nftrace_active = prev_active;
                    st.nftrace_filter = prev_filter;
                    return Err(e);
                }
            };
            if let Some(plan) = plan_opt {
                let nl_lock = Arc::clone(&st.netlink_lock);
                if let Err(e) = apply_plan_blocking(plan, nl_lock).await {
                    st.nftrace_active = prev_active;
                    st.nftrace_filter = prev_filter;
                    return Err(e);
                }
            }
            {
                let mut q = st
                    .nftrace_events
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                q.clear();
            }
            let new_stop = Arc::new(AtomicBool::new(false));
            st.nftrace_stop_flag = Arc::clone(&new_stop);
            (Arc::clone(&st.nftrace_events), new_stop)
        };

        // Запускаем ограниченный фоновый подписчик `NFNLGRP_NFTRACE` (<= 50 событий/с, <= 512 в кольце, автостоп по TTL/stop_flag).
        let reader_deadline = Instant::now() + Duration::from_secs(clamped_ttl);
        let reader_stop = Arc::clone(&stop_flag);
        tokio::task::spawn_blocking(move || {
            let group_mask = 1u32 << (NFNLGRP_NFTRACE.saturating_sub(1));
            let Ok(sock) = NetlinkSocket::open(NetlinkProto::Netfilter, group_mask) else {
                return;
            };
            let _ = sock.set_recv_timeout(Some(Duration::from_millis(250)));
            let mut rx = vec![0u8; 65_536];
            let trace_type = nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_TRACE);
            let mut win_start = Instant::now();
            let mut win_count = 0usize;
            while !reader_stop.load(Ordering::Relaxed) && Instant::now() < reader_deadline {
                if win_start.elapsed() >= Duration::from_secs(1) {
                    win_start = Instant::now();
                    win_count = 0;
                }
                match sock.recv_raw(&mut rx) {
                    Ok(n) if n > 0 => {
                        if let Ok(msgs) = iter_nlmsgs_lazy(&rx[..n]) {
                            for msg in msgs {
                                if msg.nlmsg_type == trace_type && msg.payload.len() >= 4 {
                                    if win_count >= MAX_NFTRACE_EVENTS_PER_SEC {
                                        continue;
                                    }
                                    if let Some(ev) = decode_nftrace_event(&msg.payload[4..]) {
                                        win_count += 1;
                                        let mut q = events_arc
                                            .lock()
                                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                                        while q.len() >= MAX_NFTRACE_RING_EVENTS {
                                            q.pop_front();
                                        }
                                        q.push_back(ev);
                                    }
                                }
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(firewall_netlink::NetlinkError::Io(ref io_e))
                        if matches!(
                            io_e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(100));
                    }
                }
            }
        });

        let state_clone = Arc::clone(&self.state);
        self.timer_handle = Some(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(clamped_ttl)).await;
            let mut st = state_clone.lock().await;
            stop_flag.store(true, Ordering::SeqCst);
            if !st.nftrace_active {
                return;
            }
            st.nftrace_stop_flag.store(true, Ordering::SeqCst);
            st.nftrace_active = false;
            st.nftrace_filter = None;
            if let Ok(Some(plan)) = build_recompiled_plan(&st, false) {
                let nl_lock = Arc::clone(&st.netlink_lock);
                let _ = apply_plan_blocking(plan, nl_lock).await;
            }
        }));

        Ok(clamped_ttl)
    }

    /// Немедленно отключает `nftrace` и снимает таймер.
    pub async fn disable(&mut self) -> Result<(), PrivilegedError> {
        if let Some(prev) = self.timer_handle.take() {
            prev.abort();
        }
        let mut st = self.state.lock().await;
        st.nftrace_stop_flag.store(true, Ordering::SeqCst);
        if !st.nftrace_active {
            return Ok(());
        }
        st.nftrace_active = false;
        st.nftrace_filter = None;
        if let Some(plan) = build_recompiled_plan(&st, false)? {
            let nl_lock = Arc::clone(&st.netlink_lock);
            apply_plan_blocking(plan, nl_lock).await?;
        }
        Ok(())
    }

    /// P2 `DIAG-05`: активирует eBPF-трассировщик `raw_tracepoint "kfree_skb"` (pwru)
    /// строго на `<= 30` секунд с автоматическим закрытием `OwnedFd` и откреплением в ядре.
    pub async fn enable_pwru(
        &mut self,
        requested_ttl_secs: u64,
        reason_filter: u32,
    ) -> Result<u64, PrivilegedError> {
        let clamped_ttl = requested_ttl_secs.clamp(1, MAX_TRACE_TTL_SECS);
        if let Some(prev) = self.pwru_timer_handle.take() {
            prev.abort();
        }
        let (handles, mut rb_consumer) = tokio::task::spawn_blocking(move || {
            let (prog_fd, link_fd, flt_fd, rb_fd) =
                load_and_attach_pwru_kfree_skb(reason_filter, 64 * 1024)?;
            let consumer = RingBufConsumer::attach(rb_fd, 64 * 1024).ok();
            Ok::<_, PrivilegedError>(((prog_fd, link_fd, flt_fd), consumer))
        })
        .await
        .map_err(|e| PrivilegedError::Io(std::io::Error::other(e.to_string())))??;

        let events_arc = {
            let mut st = self.state.lock().await;
            {
                let mut guard = st
                    .pwru_handles
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *guard = Some(handles);
            }
            st.pwru_active = true;
            Arc::clone(&st.pwru_events)
        };

        let state_clone = Arc::clone(&self.state);
        self.pwru_timer_handle = Some(tokio::spawn(async move {
            let deadline = Instant::now() + Duration::from_secs(clamped_ttl);
            let mut drain_tick = tokio::time::interval(Duration::from_millis(250));
            drain_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                drain_tick.tick().await;
                if let Some(ref mut consumer) = rb_consumer {
                    let raw_records = consumer.drain_records(128);
                    if !raw_records.is_empty() {
                        let mut q = events_arc
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        for rec in raw_records {
                            if rec.len() >= 20 {
                                let tstamp_ns = u64::from_ne_bytes([
                                    rec[0], rec[1], rec[2], rec[3], rec[4], rec[5], rec[6], rec[7],
                                ]);
                                let location_ptr = u64::from_ne_bytes([
                                    rec[8], rec[9], rec[10], rec[11], rec[12], rec[13], rec[14],
                                    rec[15],
                                ]);
                                let drop_reason =
                                    u32::from_ne_bytes([rec[16], rec[17], rec[18], rec[19]]);
                                while q.len() >= MAX_PWRU_RING_EVENTS {
                                    q.pop_front();
                                }
                                q.push_back(PwruDropRecordDto {
                                    tstamp_ns,
                                    location_ptr,
                                    drop_reason,
                                });
                            }
                        }
                    }
                }
                if Instant::now() >= deadline {
                    break;
                }
            }
            drop(rb_consumer);
            let mut st = state_clone.lock().await;
            {
                let mut guard = st
                    .pwru_handles
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *guard = None;
            }
            st.pwru_active = false;
        }));
        Ok(clamped_ttl)
    }

    /// Немедленно отключает `pwru` и освобождает `OwnedFd` tracepoint-ссылки.
    pub async fn disable_pwru(&mut self) {
        if let Some(prev) = self.pwru_timer_handle.take() {
            prev.abort();
        }
        let mut st = self.state.lock().await;
        {
            let mut guard = st
                .pwru_handles
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = None;
        }
        st.pwru_active = false;
    }
}

fn build_recompiled_plan(
    st: &SharedDataplaneState,
    enable_trace: bool,
) -> Result<Option<CompiledNftTable>, PrivilegedError> {
    let (Some(ir), Some(env)) = (&st.last_ir, &st.last_env) else {
        return Ok(None);
    };
    let mut env_mod = env.clone();
    env_mod.enable_nftrace = enable_trace;
    env_mod.nftrace_filter = if enable_trace {
        st.nftrace_filter.clone()
    } else {
        None
    };
    env_mod.now_unix = Some(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
    );
    let plan = compile_policy_to_nft(ir, &env_mod, &st.table_name)?;
    Ok(Some(plan))
}

async fn apply_plan_blocking(
    plan: CompiledNftTable,
    nl_lock: Arc<std::sync::Mutex<()>>,
) -> Result<(), PrivilegedError> {
    tokio::task::spawn_blocking(move || {
        let _guard = nl_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut client = NftNetlinkClient::open()?;
        client.apply_atomic(&plan)?;
        Ok::<(), PrivilegedError>(())
    })
    .await
    .map_err(|e| PrivilegedError::Io(std::io::Error::other(e.to_string())))?
}
