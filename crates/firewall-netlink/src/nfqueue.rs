//! 100% Pure-Rust клиент `NFNL_SUBSYS_QUEUE` (`NFQUEUE`) для inline IPS (`firewall-l7-guard`):
//! - привязка очереди (`NFQNL_CFG_CMD_BIND`, `NFQNL_COPY_PACKET`, `NFQA_CFG_F_CONNTRACK | NFQA_CFG_F_GSO`);
//! - передача готового `OwnedFd` по `SCM_RIGHTS` непривилегированному процессу с `0` capabilities;
//! - разбор `NFQNL_MSG_PACKET` (включая `NFQA_PACKET_HDR`, `NFQA_MARK`, `NFQA_IFINDEX_INDEV`, `NFQA_CT`, `NFQA_PAYLOAD`);
//! - отправка вердикта `NFQNL_MSG_VERDICT` с выставлением бита-сентинела `META_IPS_VERDICT_PENDING (0x80000000)`.

use std::collections::VecDeque;
use std::io::ErrorKind;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::ct_client::{ConntrackEntrySummary, parse_nfq_ct_summary};
use crate::error::NetlinkError;
use crate::nl_wire::{NetlinkProto, NetlinkSocket, NlBuf, iter_nlas_lazy, iter_nlmsgs_lazy};
use crate::uapi::{
    AF_UNSPEC, META_IPS_VERDICT_PENDING, NF_ACCEPT, NF_DROP, NFNETLINK_V0, NFNL_SUBSYS_QUEUE,
    NFQA_CFG_CMD, NFQA_CFG_F_CONNTRACK, NFQA_CFG_F_GSO, NFQA_CFG_FLAGS, NFQA_CFG_MASK,
    NFQA_CFG_PARAMS, NFQA_CFG_QUEUE_MAXLEN, NFQA_CT, NFQA_CT_INFO, NFQA_IFINDEX_INDEV,
    NFQA_IFINDEX_OUTDEV, NFQA_MARK, NFQA_PACKET_HDR, NFQA_PAYLOAD, NFQA_VERDICT_HDR,
    NFQNL_CFG_CMD_BIND, NFQNL_CFG_CMD_UNBIND, NFQNL_COPY_PACKET, NFQNL_MSG_CONFIG,
    NFQNL_MSG_PACKET, NFQNL_MSG_VERDICT, NLM_F_ACK, NLM_F_REQUEST, nfnl_msg_type,
};

/// Linux `NF_REPEAT` (повторный проход цепочки).
pub const NF_REPEAT: u32 = 4;

/// Максимальный `copy_range` для `NFQUEUE` handshake-инспекции (достаточно для L3+L4+ClientHello/QUIC Initial).
pub const DEFAULT_NFQ_COPY_RANGE: u32 = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NfqVerdict {
    Drop,
    Accept,
    Repeat,
}

impl NfqVerdict {
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::Drop => NF_DROP,
            Self::Accept => NF_ACCEPT,
            Self::Repeat => NF_REPEAT,
        }
    }
}

/// Декодированный пакет из ядра `NFQUEUE` (`NFQNL_MSG_PACKET`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NfqPacket {
    pub queue_id: u16,
    pub packet_id: u32,
    pub hw_protocol: u16,
    pub hook: u8,
    pub mark: u32,
    pub indev: u32,
    pub outdev: u32,
    pub ct: Option<ConntrackEntrySummary>,
    /// Значение `NFQA_CT_INFO` (`enum ip_conntrack_info`: `>= 3` означает `IP_CT_IS_REPLY`).
    pub ct_info: Option<u32>,
    pub payload: Vec<u8>,
}

/// Сокет `NFQUEUE` (может быть создан в `firewall-privileged` и передан через `OwnedFd` + `SCM_RIGHTS`).
/// Хранит переиспользуемый буфер 64 КиБ (без аллокаций на пакет) и очередь декодированных пакетов
/// из многосообщенческих Netlink-датаграмм.
pub struct NfqSocket {
    sock: NetlinkSocket,
    queue_id: u16,
    recv_buf: Vec<u8>,
    pending_packets: VecDeque<NfqPacket>,
    enobufs_count: u64,
}

impl NfqSocket {
    /// Открывает и привязывает очередь `queue_id` (требует `CAP_NET_ADMIN` — вызывается в `firewall-privileged`).
    pub fn open_and_bind(
        queue_id: u16,
        copy_range: u32,
        queue_maxlen: u32,
    ) -> Result<Self, NetlinkError> {
        let mut sock = NetlinkSocket::open(NetlinkProto::Netfilter, 0)?;

        // 1. Bind queue
        let seq_bind = sock.next_seq();
        let bind_msg = encode_nfq_config_bind_msg(queue_id, seq_bind);
        sock.transact_ack(&bind_msg, &[seq_bind])?;

        // 2. Copy mode (NFQNL_COPY_PACKET) + queue_maxlen + flags (CONNTRACK | GSO)
        let seq_cfg = sock.next_seq();
        let cfg_msg = encode_nfq_config_params_msg(
            queue_id,
            copy_range.clamp(256, 65_535),
            queue_maxlen.clamp(64, 65_535),
            NFQA_CFG_F_CONNTRACK | NFQA_CFG_F_GSO,
            seq_cfg,
        );
        // На некоторых урезанных ядрах NFQA_CFG_F_GSO может не поддерживаться — пробуем fallback без GSO
        if sock.transact_ack(&cfg_msg, &[seq_cfg]).is_err() {
            let seq_fb = sock.next_seq();
            let fb_msg = encode_nfq_config_params_msg(
                queue_id,
                copy_range.clamp(256, 65_535),
                queue_maxlen.clamp(64, 65_535),
                NFQA_CFG_F_CONNTRACK,
                seq_fb,
            );
            sock.transact_ack(&fb_msg, &[seq_fb])?;
        }
        // Снимаем 5-секундный таймаут приёма для бесконечного ожидания пакетов без ложного падения на простое
        let _ = sock.set_recv_timeout(None);

        Ok(Self {
            sock,
            queue_id,
            recv_buf: vec![0u8; 65_536],
            pending_packets: VecDeque::with_capacity(32),
            enobufs_count: 0,
        })
    }

    /// Оборачивает `OwnedFd`, полученный непривилегированным процессом по `SCM_RIGHTS`.
    /// Выставляет `SO_RCVTIMEO = 200ms`, чтобы воркер мог штатно завершаться и освобождать очередь при сужении диапазона IPS.
    #[must_use]
    pub fn from_owned_fd(fd: OwnedFd, queue_id: u16) -> Self {
        let sock = NetlinkSocket::from_owned_fd(fd);
        let _ = sock.set_recv_timeout(Some(Duration::from_millis(200)));
        Self {
            sock,
            queue_id,
            recv_buf: vec![0u8; 65_536],
            pending_packets: VecDeque::with_capacity(32),
            enobufs_count: 0,
        }
    }

    /// Извлекает `OwnedFd` для передачи через `SCM_RIGHTS`.
    #[must_use]
    pub fn into_owned_fd(self) -> OwnedFd {
        self.sock.into_owned_fd()
    }

    #[must_use]
    pub const fn queue_id(&self) -> u16 {
        self.queue_id
    }

    /// Число пережитых событий переполнения приёмного буфера Netlink (`ENOBUFS`) на этом сокете.
    #[must_use]
    pub const fn enobufs_count(&self) -> u64 {
        self.enobufs_count
    }

    /// Читает очередной пакет из `NFQUEUE`, сохраняя ВСЕ сообщения многосообщенческой Netlink-датаграммы
    /// и переживая всплески `ENOBUFS`/`EAGAIN`/`EINTR` без обрыва очереди и blackhole трафика.
    pub fn recv_packet(&mut self) -> Result<NfqPacket, NetlinkError> {
        if let Some(pkt) = self.pending_packets.pop_front() {
            return Ok(pkt);
        }
        loop {
            let n = match self.sock.recv_raw(&mut self.recv_buf) {
                Ok(n) => n,
                Err(NetlinkError::Io(ref e))
                    if rustix::io::Errno::from_io_error(e) == Some(rustix::io::Errno::NOBUFS) =>
                {
                    // В Linux `af_netlink` ошибка `-ENOBUFS` сбрасывает флаг перегрузки сокета
                    // и оставляет очередь полностью рабочей — увеличиваем счётчик и продолжаем чтение!
                    self.enobufs_count = self.enobufs_count.saturating_add(1);
                    continue;
                }
                Err(NetlinkError::Io(ref e))
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            };
            if n == 0 {
                return Err(NetlinkError::InvalidWire("пустой ответ от NFQUEUE сокета"));
            }
            let Ok(msgs) = iter_nlmsgs_lazy(&self.recv_buf[..n]) else {
                continue;
            };
            for msg in msgs {
                if msg.nlmsg_type == nfnl_msg_type(NFNL_SUBSYS_QUEUE, NFQNL_MSG_PACKET)
                    && let Some(pkt) = decode_nfq_packet_msg(msg.payload)
                {
                    self.pending_packets.push_back(pkt);
                }
            }
            if let Some(pkt) = self.pending_packets.pop_front() {
                return Ok(pkt);
            }
        }
    }

    /// Читает очередной пакет из `NFQUEUE`, позволяя прервать ожидание по флагу `stop`
    /// (для штатного освобождения FD при сужении `l7_guard_nfq_range` или отключении IPS).
    pub fn recv_packet_interruptible(
        &mut self,
        stop: &AtomicBool,
    ) -> Result<Option<NfqPacket>, NetlinkError> {
        if stop.load(Ordering::Acquire) {
            return Ok(None);
        }
        if let Some(pkt) = self.pending_packets.pop_front() {
            return Ok(Some(pkt));
        }
        loop {
            if stop.load(Ordering::Acquire) {
                return Ok(None);
            }
            let n = match self.sock.recv_raw(&mut self.recv_buf) {
                Ok(n) => n,
                Err(NetlinkError::Io(ref e))
                    if rustix::io::Errno::from_io_error(e) == Some(rustix::io::Errno::NOBUFS) =>
                {
                    self.enobufs_count = self.enobufs_count.saturating_add(1);
                    continue;
                }
                Err(NetlinkError::Io(ref e))
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            };
            if n == 0 {
                return Err(NetlinkError::InvalidWire("пустой ответ от NFQUEUE сокета"));
            }
            let Ok(msgs) = iter_nlmsgs_lazy(&self.recv_buf[..n]) else {
                continue;
            };
            for msg in msgs {
                if msg.nlmsg_type == nfnl_msg_type(NFNL_SUBSYS_QUEUE, NFQNL_MSG_PACKET)
                    && let Some(pkt) = decode_nfq_packet_msg(msg.payload)
                {
                    self.pending_packets.push_back(pkt);
                }
            }
            if let Some(pkt) = self.pending_packets.pop_front() {
                return Ok(Some(pkt));
            }
        }
    }

    /// Отвязывает очередь (`NFQNL_CFG_CMD_UNBIND`) перед закрытием сокета (best-effort, без ожидания ACK).
    pub fn unbind_queue(&mut self) -> Result<(), NetlinkError> {
        let seq = self.sock.next_seq();
        let msg = encode_nfq_config_unbind_msg(self.queue_id, seq);
        self.sock.send_bytes(&msg)
    }

    /// Отправляет вердикт по `packet_id`. Если задан `new_mark`, автоматически выставляет
    /// сентинел-бит `META_IPS_VERDICT_PENDING (0x80000000)` для синхронизации `ips_mark_commit`.
    pub fn send_verdict_with_mark(
        &mut self,
        packet_id: u32,
        verdict: NfqVerdict,
        new_mark: Option<u32>,
    ) -> Result<(), NetlinkError> {
        let seq = self.sock.next_seq();
        let mark_with_sentinel = new_mark.map(|m| m | META_IPS_VERDICT_PENDING);
        let (buf, len) =
            encode_nfq_verdict_stack(self.queue_id, packet_id, verdict, mark_with_sentinel, seq);
        self.sock.send_bytes(&buf[..len])
    }
}

/// Кодирует Netlink-сообщение `NFQNL_MSG_CONFIG` с командой `NFQNL_CFG_CMD_BIND`.
#[must_use]
pub fn encode_nfq_config_bind_msg(queue_id: u16, seq: u32) -> Vec<u8> {
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(
        nfnl_msg_type(NFNL_SUBSYS_QUEUE, NFQNL_MSG_CONFIG),
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
    );
    buf.push_nfgenmsg(AF_UNSPEC, NFNETLINK_V0, queue_id);
    // struct nfqnl_msg_config_cmd { u8 command; u8 _pad; __be16 pf; }
    let cmd = [NFQNL_CFG_CMD_BIND, 0, 0, 0];
    buf.attr(NFQA_CFG_CMD, &cmd);
    buf.end_nlmsg(m);
    buf.into_vec()
}

/// Кодирует Netlink-сообщение `NFQNL_MSG_CONFIG` с командой `NFQNL_CFG_CMD_UNBIND`.
#[must_use]
pub fn encode_nfq_config_unbind_msg(queue_id: u16, seq: u32) -> Vec<u8> {
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(
        nfnl_msg_type(NFNL_SUBSYS_QUEUE, NFQNL_MSG_CONFIG),
        NLM_F_REQUEST,
        seq,
    );
    buf.push_nfgenmsg(AF_UNSPEC, NFNETLINK_V0, queue_id);
    let cmd = [NFQNL_CFG_CMD_UNBIND, 0, 0, 0];
    buf.attr(NFQA_CFG_CMD, &cmd);
    buf.end_nlmsg(m);
    buf.into_vec()
}

/// Кодирует Netlink-сообщение `NFQNL_MSG_CONFIG` с параметрами `NFQNL_COPY_PACKET`,
/// `NFQA_CFG_QUEUE_MAXLEN` и флагами (`NFQA_CFG_F_CONNTRACK | NFQA_CFG_F_GSO`).
#[must_use]
pub fn encode_nfq_config_params_msg(
    queue_id: u16,
    copy_range: u32,
    queue_maxlen: u32,
    flags: u32,
    seq: u32,
) -> Vec<u8> {
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(
        nfnl_msg_type(NFNL_SUBSYS_QUEUE, NFQNL_MSG_CONFIG),
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
    );
    buf.push_nfgenmsg(AF_UNSPEC, NFNETLINK_V0, queue_id);
    // struct nfqnl_msg_config_params { __be32 copy_range; u8 copy_mode; }
    let mut params = [0u8; 5];
    params[0..4].copy_from_slice(&copy_range.to_be_bytes());
    params[4] = NFQNL_COPY_PACKET;
    buf.attr(NFQA_CFG_PARAMS, &params);
    buf.attr_be32(NFQA_CFG_QUEUE_MAXLEN, queue_maxlen);
    if flags != 0 {
        buf.attr_be32(NFQA_CFG_MASK, flags);
        buf.attr_be32(NFQA_CFG_FLAGS, flags);
    }
    buf.end_nlmsg(m);
    buf.into_vec()
}

/// Кодирует Netlink-сообщение `NFQNL_MSG_VERDICT` прямо в стековый массив `[u8; 40]` (0 аллокаций в куче).
#[must_use]
pub fn encode_nfq_verdict_stack(
    queue_id: u16,
    packet_id: u32,
    verdict: NfqVerdict,
    mark: Option<u32>,
    seq: u32,
) -> ([u8; 40], usize) {
    let mut out = [0u8; 40];
    let total_len: usize = if mark.is_some() { 40 } else { 32 };
    let msg_type = nfnl_msg_type(NFNL_SUBSYS_QUEUE, NFQNL_MSG_VERDICT);

    // nlmsghdr (16 B)
    out[0..4].copy_from_slice(&(total_len as u32).to_ne_bytes());
    out[4..6].copy_from_slice(&msg_type.to_ne_bytes());
    out[6..8].copy_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    out[8..12].copy_from_slice(&seq.to_ne_bytes());
    // nlmsg_pid = 0 (bytes 12..16 already 0)

    // nfgenmsg (4 B)
    out[16] = AF_UNSPEC;
    out[17] = NFNETLINK_V0;
    out[18..20].copy_from_slice(&queue_id.to_be_bytes());

    // NFQA_VERDICT_HDR (4 B hdr + 8 B payload = 12 B)
    out[20..22].copy_from_slice(&12u16.to_ne_bytes());
    out[22..24].copy_from_slice(&NFQA_VERDICT_HDR.to_ne_bytes());
    out[24..28].copy_from_slice(&verdict.as_u32().to_be_bytes());
    out[28..32].copy_from_slice(&packet_id.to_be_bytes());

    // Optional NFQA_MARK (4 B hdr + 4 B payload = 8 B)
    if let Some(mval) = mark {
        out[32..34].copy_from_slice(&8u16.to_ne_bytes());
        out[34..36].copy_from_slice(&NFQA_MARK.to_ne_bytes());
        out[36..40].copy_from_slice(&mval.to_be_bytes());
    }
    (out, total_len)
}

/// Кодирует Netlink-сообщение `NFQNL_MSG_VERDICT` с `NFQA_VERDICT_HDR` и опциональным `NFQA_MARK`.
#[must_use]
pub fn encode_nfq_verdict_msg(
    queue_id: u16,
    packet_id: u32,
    verdict: NfqVerdict,
    mark: Option<u32>,
    seq: u32,
) -> Vec<u8> {
    let (buf, len) = encode_nfq_verdict_stack(queue_id, packet_id, verdict, mark, seq);
    buf[..len].to_vec()
}

/// Декодирует тело `NFQNL_MSG_PACKET` (начиная с 4-байтного `nfgenmsg`).
#[must_use]
pub fn decode_nfq_packet_msg(payload_with_nfgenmsg: &[u8]) -> Option<NfqPacket> {
    if payload_with_nfgenmsg.len() < 4 {
        return None;
    }
    let nf_family = payload_with_nfgenmsg[0];
    let queue_id = u16::from_be_bytes([payload_with_nfgenmsg[2], payload_with_nfgenmsg[3]]);
    let nlas = iter_nlas_lazy(&payload_with_nfgenmsg[4..]).ok()?;

    let mut packet_id = None;
    let mut hw_protocol = 0u16;
    let mut hook = 0u8;
    let mut mark = 0u32;
    let mut indev = 0u32;
    let mut outdev = 0u32;
    let mut ct = None;
    let mut ct_info = None;
    let mut payload = Vec::new();

    for attr in nlas {
        match attr.attr_type {
            NFQA_PACKET_HDR if attr.payload.len() >= 7 => {
                // struct nfqnl_msg_packet_hdr { __be32 packet_id; __be16 hw_protocol; u8 hook; }
                packet_id = Some(u32::from_be_bytes([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                ]));
                hw_protocol = u16::from_be_bytes([attr.payload[4], attr.payload[5]]);
                hook = attr.payload[6];
            }
            NFQA_MARK if attr.payload.len() == 4 => {
                mark = u32::from_be_bytes([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                ]);
            }
            NFQA_IFINDEX_INDEV if attr.payload.len() == 4 => {
                indev = u32::from_be_bytes([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                ]);
            }
            NFQA_IFINDEX_OUTDEV if attr.payload.len() == 4 => {
                outdev = u32::from_be_bytes([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                ]);
            }
            NFQA_CT => {
                // Zero-alloc разбор CTA_ID/CTA_MARK/CTA_TUPLE_ORIG напрямую из среза NFQA_CT
                ct = parse_nfq_ct_summary(nf_family, attr.payload);
            }
            NFQA_CT_INFO if attr.payload.len() == 4 => {
                ct_info = Some(u32::from_be_bytes([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                ]));
            }
            NFQA_PAYLOAD => {
                payload = attr.payload.to_vec();
            }
            _ => {}
        }
    }

    Some(NfqPacket {
        queue_id,
        packet_id: packet_id?,
        hw_protocol,
        hook,
        mark,
        indev,
        outdev,
        ct,
        ct_info,
        payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nl_wire::{iter_nlas, iter_nlmsgs};
    use crate::uapi::{AF_INET, MARK_IPS_BYPASS};

    #[test]
    fn encodes_and_decodes_nfqueue_bind_params_packet_and_verdict() {
        let bind = encode_nfq_config_bind_msg(100, 1);
        let parsed_bind = match iter_nlmsgs(&bind) {
            Ok(v) => v,
            Err(e) => panic!("bind wire error: {e}"),
        };
        assert_eq!(parsed_bind.len(), 1);
        assert_eq!(
            parsed_bind[0].nlmsg_type,
            nfnl_msg_type(NFNL_SUBSYS_QUEUE, NFQNL_MSG_CONFIG)
        );

        let params = encode_nfq_config_params_msg(100, 4096, 1024, NFQA_CFG_F_CONNTRACK, 2);
        assert!(iter_nlmsgs(&params).is_ok());

        let verdict = encode_nfq_verdict_msg(
            100,
            777,
            NfqVerdict::Accept,
            Some(MARK_IPS_BYPASS | META_IPS_VERDICT_PENDING),
            3,
        );
        let parsed_v = match iter_nlmsgs(&verdict) {
            Ok(v) => v,
            Err(e) => panic!("verdict wire error: {e}"),
        };
        let nlas = match iter_nlas(&parsed_v[0].payload[4..]) {
            Ok(v) => v,
            Err(e) => panic!("verdict nlas: {e}"),
        };
        assert!(
            nlas.iter()
                .any(|a| a.attr_type == NFQA_MARK && a.payload == 0x8000_1000u32.to_be_bytes())
        );

        // Синтезируем NFQNL_MSG_PACKET и проверяем декодирование
        let mut pbuf = NlBuf::new();
        pbuf.push_nfgenmsg(AF_INET, NFNETLINK_V0, 100);
        let mut hdr = [0u8; 7];
        hdr[0..4].copy_from_slice(&42u32.to_be_bytes());
        hdr[4..6].copy_from_slice(&0x0800u16.to_be_bytes());
        hdr[6] = 2; // FORWARD
        pbuf.attr(NFQA_PACKET_HDR, &hdr);
        pbuf.attr_be32(NFQA_MARK, 0x0000_0401);
        pbuf.attr_be32(NFQA_IFINDEX_INDEV, 5);
        pbuf.attr(NFQA_PAYLOAD, &[0x45, 0x00, 0x00, 0x28]);

        let raw_p = pbuf.into_vec();
        let decoded = match decode_nfq_packet_msg(&raw_p) {
            Some(p) => p,
            None => panic!("must decode NFQ packet"),
        };
        assert_eq!(decoded.queue_id, 100);
        assert_eq!(decoded.packet_id, 42);
        assert_eq!(decoded.mark, 0x0000_0401);
        assert_eq!(decoded.indev, 5);
        assert_eq!(decoded.payload, vec![0x45, 0x00, 0x00, 0x28]);
    }
}
