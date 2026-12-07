//! Безопасный Netlink wire-кодировщик, декодер ACK/TLV и обёртка сокетов на базе `rustix` (без `unsafe`).

use std::os::fd::OwnedFd;
use std::time::Duration;

use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::sockopt::{
    Timeout, set_socket_recv_buffer_size, set_socket_recv_buffer_size_force,
    set_socket_send_buffer_size, set_socket_send_buffer_size_force, set_socket_timeout,
};
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, bind, recv, sendto, socket_with,
};

use crate::error::NetlinkError;
use crate::uapi::{
    NFNL_SUBSYS_NFTABLES, NLA_F_NESTED, NLA_TYPE_MASK, NLM_F_ACK, NLM_F_ACK_TLVS, NLM_F_REQUEST,
    NLMSG_DONE, NLMSG_ERROR, NLMSG_NOOP, NLMSGERR_ATTR_MSG,
};

pub const NLMSG_HDRLEN: usize = 16;
pub const NLA_HDRLEN: usize = 4;

#[inline]
pub const fn align4(len: usize) -> usize {
    (len + 3) & !3
}

/// Буфер сериализации Netlink-сообщений и вложенных `nlattr`.
#[derive(Clone, Debug, Default)]
pub struct NlBuf {
    buf: Vec<u8>,
}

impl NlBuf {
    #[must_use]
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    /// Начинает новое Netlink-сообщение (`nlmsghdr` 16 байт LE) и возвращает индекс его начала.
    pub fn begin_nlmsg(&mut self, nlmsg_type: u16, nlmsg_flags: u16, nlmsg_seq: u32) -> usize {
        let start = self.buf.len();
        self.buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_len
        self.buf.extend_from_slice(&nlmsg_type.to_ne_bytes());
        self.buf.extend_from_slice(&nlmsg_flags.to_ne_bytes());
        self.buf.extend_from_slice(&nlmsg_seq.to_ne_bytes());
        self.buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid (0 = ядро/auto)
        start
    }

    pub fn end_nlmsg(&mut self, start: usize) {
        let raw_len = self.buf.len() - start;
        let padded = align4(raw_len);
        self.buf.resize(start + padded, 0);
        let len_u32 = u32::try_from(raw_len).unwrap_or(u32::MAX);
        self.buf[start..start + 4].copy_from_slice(&len_u32.to_ne_bytes());
    }

    /// Выставляет флаг `NLM_F_ACK` на уже сформированном сообщении по смещению `start`
    /// (для единственного финального ACK на последнем внутреннем сообщении батча `nf_tables`).
    pub fn enable_ack_on_nlmsg(&mut self, start: usize) {
        if start + 8 <= self.buf.len() {
            let mut flags = u16::from_ne_bytes([self.buf[start + 6], self.buf[start + 7]]);
            flags |= NLM_F_ACK;
            self.buf[start + 6..start + 8].copy_from_slice(&flags.to_ne_bytes());
        }
    }

    /// Записывает 4-байтный `nfgenmsg` (`res_id` в Network Byte Order!).
    pub fn push_nfgenmsg(&mut self, family: u8, version: u8, res_id: u16) {
        self.buf.push(family);
        self.buf.push(version);
        self.buf.extend_from_slice(&res_id.to_be_bytes());
    }

    /// Записывает `struct ifinfomsg` (16 байт host endian).
    pub fn push_ifinfomsg(&mut self, family: u8, ifindex: i32, flags: u32, change: u32) {
        self.buf.push(family);
        self.buf.push(0); // pad
        self.buf.extend_from_slice(&0u16.to_ne_bytes()); // ifi_type
        self.buf.extend_from_slice(&ifindex.to_ne_bytes());
        self.buf.extend_from_slice(&flags.to_ne_bytes());
        self.buf.extend_from_slice(&change.to_ne_bytes());
    }

    /// Записывает `struct ifaddrmsg` (8 байт host endian).
    pub fn push_ifaddrmsg(
        &mut self,
        family: u8,
        prefixlen: u8,
        flags: u8,
        scope: u8,
        ifindex: u32,
    ) {
        self.buf.push(family);
        self.buf.push(prefixlen);
        self.buf.push(flags);
        self.buf.push(scope);
        self.buf.extend_from_slice(&ifindex.to_ne_bytes());
    }

    /// Записывает `struct rtmsg` (12 байт host endian).
    #[allow(clippy::too_many_arguments)]
    pub fn push_rtmsg(
        &mut self,
        family: u8,
        dst_len: u8,
        src_len: u8,
        table: u8,
        protocol: u8,
        scope: u8,
        rtm_type: u8,
        flags: u32,
    ) {
        self.buf.push(family);
        self.buf.push(dst_len);
        self.buf.push(src_len);
        self.buf.push(0); // tos
        self.buf.push(table);
        self.buf.push(protocol);
        self.buf.push(scope);
        self.buf.push(rtm_type);
        self.buf.extend_from_slice(&flags.to_ne_bytes());
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Добавляет `nlattr` с произвольной полезной нагрузкой и 4-байтным выравниванием.
    pub fn attr(&mut self, attr_type: u16, payload: &[u8]) {
        let start = self.buf.len();
        let total_len = NLA_HDRLEN + payload.len();
        let len_u16 = u16::try_from(total_len).unwrap_or(u16::MAX);
        self.buf.extend_from_slice(&len_u16.to_ne_bytes());
        self.buf.extend_from_slice(&attr_type.to_ne_bytes());
        self.buf.extend_from_slice(payload);
        let padded = align4(total_len);
        self.buf.resize(start + padded, 0);
    }

    pub fn attr_str(&mut self, attr_type: u16, s: &str) {
        let mut bytes = Vec::with_capacity(s.len() + 1);
        bytes.extend_from_slice(s.as_bytes());
        bytes.push(0);
        self.attr(attr_type, &bytes);
    }

    pub fn attr_u8(&mut self, attr_type: u16, v: u8) {
        self.attr(attr_type, &[v]);
    }

    pub fn attr_be16(&mut self, attr_type: u16, v: u16) {
        self.attr(attr_type, &v.to_be_bytes());
    }

    pub fn attr_be32(&mut self, attr_type: u16, v: u32) {
        self.attr(attr_type, &v.to_be_bytes());
    }

    pub fn attr_be32_signed(&mut self, attr_type: u16, v: i32) {
        self.attr(attr_type, &v.to_be_bytes());
    }

    pub fn attr_ne32(&mut self, attr_type: u16, v: u32) {
        self.attr(attr_type, &v.to_ne_bytes());
    }

    pub fn attr_ne64(&mut self, attr_type: u16, v: u64) {
        self.attr(attr_type, &v.to_ne_bytes());
    }

    pub fn attr_be64(&mut self, attr_type: u16, v: u64) {
        self.attr(attr_type, &v.to_be_bytes());
    }

    pub fn attr_ne16(&mut self, attr_type: u16, v: u16) {
        self.attr(attr_type, &v.to_ne_bytes());
    }

    /// Записывает `struct ndmsg` (12 байт host endian) для `RTM_NEWNEIGH` (`NTF_PROXY` / `NUD_PERMANENT`).
    pub fn push_ndmsg(&mut self, family: u8, ifindex: i32, state: u16, flags: u8, ndm_type: u8) {
        self.buf.push(family);
        self.buf.push(0); // pad1
        self.buf.extend_from_slice(&0u16.to_ne_bytes()); // pad2
        self.buf.extend_from_slice(&ifindex.to_ne_bytes());
        self.buf.extend_from_slice(&state.to_ne_bytes());
        self.buf.push(flags);
        self.buf.push(ndm_type);
    }

    /// Записывает `struct fib_rule_hdr` (12 байт host endian) для `RTM_NEWRULE` / `RTM_DELRULE`.
    pub fn push_fib_rule_hdr(&mut self, family: u8, table: u8, action: u8, flags: u32) {
        self.buf.push(family);
        self.buf.push(0); // dst_len
        self.buf.push(0); // src_len
        self.buf.push(0); // tos
        self.buf.push(table);
        self.buf.push(0); // res1
        self.buf.push(0); // res2
        self.buf.push(action);
        self.buf.extend_from_slice(&flags.to_ne_bytes());
    }

    /// Записывает `struct tcmsg` (20 байт host endian) для `RTM_NEWQDISC` / `RTM_NEWTCLASS` / `RTM_NEWTFILTER`.
    pub fn push_tcmsg(&mut self, family: u8, ifindex: i32, handle: u32, parent: u32, info: u32) {
        self.buf.push(family);
        self.buf.push(0);
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
        self.buf.extend_from_slice(&ifindex.to_ne_bytes());
        self.buf.extend_from_slice(&handle.to_ne_bytes());
        self.buf.extend_from_slice(&parent.to_ne_bytes());
        self.buf.extend_from_slice(&info.to_ne_bytes());
    }

    /// Записывает `struct genlmsghdr` (4 байта) для `NETLINK_GENERIC`.
    pub fn push_genlmsghdr(&mut self, cmd: u8, version: u8) {
        self.buf.push(cmd);
        self.buf.push(version);
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
    }

    /// Вложенный атрибут (`attr_type | NLA_F_NESTED`).
    pub fn nested(&mut self, attr_type: u16, f: impl FnOnce(&mut Self)) {
        let start = self.buf.len();
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
        self.buf
            .extend_from_slice(&(attr_type | NLA_F_NESTED).to_ne_bytes());
        f(self);
        let total = self.buf.len() - start;
        let len_u16 = u16::try_from(total).unwrap_or(u16::MAX);
        self.buf[start..start + 2].copy_from_slice(&len_u16.to_ne_bytes());
        let padded = align4(total);
        self.buf.resize(start + padded, 0);
    }
}

/// Прочитанный Netlink-заголовок и тело одного сообщения.
#[derive(Clone, Debug)]
pub struct ParsedNlMsg<'a> {
    pub nlmsg_len: u32,
    pub nlmsg_type: u16,
    pub nlmsg_flags: u16,
    pub nlmsg_seq: u32,
    pub payload: &'a [u8],
}

/// Проверяет корректность всех заголовков `nlmsghdr` в буфере за один проход без аллокаций.
pub fn validate_nlmsgs_wire(mut bytes: &[u8]) -> Result<usize, NetlinkError> {
    let mut count = 0usize;
    while bytes.len() >= NLMSG_HDRLEN {
        let nlmsg_len = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let len = nlmsg_len as usize;
        if len < NLMSG_HDRLEN || len > bytes.len() {
            return Err(NetlinkError::InvalidWire("некорректная длина nlmsghdr"));
        }
        count += 1;
        let step = align4(len).min(bytes.len());
        bytes = &bytes[step..];
    }
    Ok(count)
}

/// Ленивый итератор Netlink-сообщений поверх уже провалидированного среза (0 аллокаций в куче).
#[derive(Clone, Debug)]
pub struct NlMsgIter<'a> {
    bytes: &'a [u8],
}

impl<'a> Iterator for NlMsgIter<'a> {
    type Item = ParsedNlMsg<'a>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.bytes.len() < NLMSG_HDRLEN {
            return None;
        }
        let nlmsg_len =
            u32::from_ne_bytes([self.bytes[0], self.bytes[1], self.bytes[2], self.bytes[3]]);
        let len = nlmsg_len as usize;
        if len < NLMSG_HDRLEN || len > self.bytes.len() {
            self.bytes = &[];
            return None;
        }
        let nlmsg_type = u16::from_ne_bytes([self.bytes[4], self.bytes[5]]);
        let nlmsg_flags = u16::from_ne_bytes([self.bytes[6], self.bytes[7]]);
        let nlmsg_seq =
            u32::from_ne_bytes([self.bytes[8], self.bytes[9], self.bytes[10], self.bytes[11]]);
        let payload = &self.bytes[NLMSG_HDRLEN..len];
        let step = align4(len).min(self.bytes.len());
        self.bytes = &self.bytes[step..];
        Some(ParsedNlMsg {
            nlmsg_len,
            nlmsg_type,
            nlmsg_flags,
            nlmsg_seq,
            payload,
        })
    }
}

/// Валидирует wire-формат Netlink-датаграммы и возвращает ленивый итератор без аллокаций.
pub fn iter_nlmsgs_lazy(bytes: &[u8]) -> Result<NlMsgIter<'_>, NetlinkError> {
    validate_nlmsgs_wire(bytes)?;
    Ok(NlMsgIter { bytes })
}

pub fn iter_nlmsgs(bytes: &[u8]) -> Result<Vec<ParsedNlMsg<'_>>, NetlinkError> {
    let count = validate_nlmsgs_wire(bytes)?;
    let mut out = Vec::with_capacity(count);
    out.extend(NlMsgIter { bytes });
    Ok(out)
}

#[derive(Clone, Debug)]
pub struct ParsedNla<'a> {
    pub raw_type: u16,
    pub attr_type: u16,
    pub is_nested: bool,
    pub payload: &'a [u8],
}

/// Проверяет корректность всех заголовков `nlattr` в буфере за один проход без аллокаций.
pub fn validate_nlas_wire(mut bytes: &[u8]) -> Result<usize, NetlinkError> {
    let mut count = 0usize;
    while bytes.len() >= NLA_HDRLEN {
        let nla_len = u16::from_ne_bytes([bytes[0], bytes[1]]) as usize;
        if nla_len < NLA_HDRLEN || nla_len > bytes.len() {
            return Err(NetlinkError::InvalidWire("некорректная длина nlattr"));
        }
        count += 1;
        let step = align4(nla_len).min(bytes.len());
        bytes = &bytes[step..];
    }
    Ok(count)
}

/// Ленивый итератор NLA-атрибутов поверх провалидированного среза (0 аллокаций в куче).
#[derive(Clone, Debug)]
pub struct NlaIter<'a> {
    bytes: &'a [u8],
}

impl<'a> Iterator for NlaIter<'a> {
    type Item = ParsedNla<'a>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.bytes.len() < NLA_HDRLEN {
            return None;
        }
        let nla_len = u16::from_ne_bytes([self.bytes[0], self.bytes[1]]) as usize;
        let raw_type = u16::from_ne_bytes([self.bytes[2], self.bytes[3]]);
        if nla_len < NLA_HDRLEN || nla_len > self.bytes.len() {
            self.bytes = &[];
            return None;
        }
        let payload = &self.bytes[NLA_HDRLEN..nla_len];
        let step = align4(nla_len).min(self.bytes.len());
        self.bytes = &self.bytes[step..];
        Some(ParsedNla {
            raw_type,
            attr_type: raw_type & NLA_TYPE_MASK,
            is_nested: (raw_type & NLA_F_NESTED) != 0,
            payload,
        })
    }
}

/// Валидирует wire-формат NLA-блока и возвращает ленивый итератор без аллокаций.
pub fn iter_nlas_lazy(bytes: &[u8]) -> Result<NlaIter<'_>, NetlinkError> {
    validate_nlas_wire(bytes)?;
    Ok(NlaIter { bytes })
}

pub fn iter_nlas(bytes: &[u8]) -> Result<Vec<ParsedNla<'_>>, NetlinkError> {
    let count = validate_nlas_wire(bytes)?;
    let mut out = Vec::with_capacity(count);
    out.extend(NlaIter { bytes });
    Ok(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetlinkProto {
    Route,
    Netfilter,
    Generic,
    Xfrm,
}

/// Безопасный синхронный сокет `AF_NETLINK` на `rustix` (100% без `unsafe`).
pub struct NetlinkSocket {
    fd: OwnedFd,
    next_seq: u32,
}

impl NetlinkSocket {
    pub fn open(proto: NetlinkProto, multicast_groups: u32) -> Result<Self, NetlinkError> {
        let raw_proto = match proto {
            // `NETLINK_ROUTE` имеет номер 0, а `rustix` использует NonZeroU32 => передаём None.
            NetlinkProto::Route => None,
            NetlinkProto::Netfilter => Some(rustix::net::netlink::NETFILTER),
            NetlinkProto::Generic => Some(rustix::net::netlink::GENERIC),
            NetlinkProto::Xfrm => Some(rustix::net::netlink::XFRM),
        };
        let fd = socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC,
            raw_proto,
        )
        .map_err(std::io::Error::from)?;
        set_socket_timeout(&fd, Timeout::Recv, Some(Duration::from_secs(5)))
            .map_err(std::io::Error::from)?;
        // Увеличиваем буферы сокета Netlink до 16 МиБ через SO_*BUFFORCE (обходит ~208 КиБ wmem_max/rmem_max
        // в привилегированном брокере для крупных транзакций `nf_tables`, предотвращая EMSGSIZE/ENOBUFS),
        // с откатом на обычные SO_SNDBUF/SO_RCVBUF при запуске без CAP_NET_ADMIN (unit-тесты).
        const NL_SOCK_BUF_BYTES: usize = 16 * 1024 * 1024;
        if set_socket_send_buffer_size_force(&fd, NL_SOCK_BUF_BYTES).is_err() {
            let _ = set_socket_send_buffer_size(&fd, NL_SOCK_BUF_BYTES);
        }
        if set_socket_recv_buffer_size_force(&fd, NL_SOCK_BUF_BYTES).is_err() {
            let _ = set_socket_recv_buffer_size(&fd, NL_SOCK_BUF_BYTES);
        }
        let addr = SocketAddrNetlink::new(0, multicast_groups);
        bind(&fd, &addr).map_err(std::io::Error::from)?;
        Ok(Self { fd, next_seq: 1 })
    }

    /// Оборачивает уже настроенный `OwnedFd` (например, переданный по `SCM_RIGHTS` для `NFQUEUE`).
    #[must_use]
    pub fn from_owned_fd(fd: OwnedFd) -> Self {
        Self { fd, next_seq: 1 }
    }

    /// Извлекает владение `OwnedFd` (для передачи через `SCM_RIGHTS`).
    #[must_use]
    pub fn into_owned_fd(self) -> OwnedFd {
        self.fd
    }

    /// Устанавливает или снимает таймаут чтения `SO_RCVTIMEO` на Netlink-сокете.
    pub fn set_recv_timeout(&self, timeout: Option<Duration>) -> Result<(), NetlinkError> {
        set_socket_timeout(&self.fd, Timeout::Recv, timeout).map_err(std::io::Error::from)?;
        Ok(())
    }

    /// Читает один сырой Netlink-пакет из сокета.
    pub fn recv_raw(&self, buf: &mut [u8]) -> Result<usize, NetlinkError> {
        let (read_bytes, _) =
            recv(&self.fd, buf, RecvFlags::empty()).map_err(std::io::Error::from)?;
        Ok(read_bytes)
    }

    pub fn next_seq(&mut self) -> u32 {
        let s = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        s
    }

    pub fn send_bytes(&self, data: &[u8]) -> Result<(), NetlinkError> {
        let kernel_addr = SocketAddrNetlink::new(0, 0);
        let mut offset = 0usize;
        while offset < data.len() {
            let sent = sendto(&self.fd, &data[offset..], SendFlags::empty(), &kernel_addr)
                .map_err(std::io::Error::from)?;
            if sent == 0 {
                return Err(NetlinkError::InvalidWire("sendto записал 0 байт"));
            }
            offset += sent;
        }
        Ok(())
    }

    /// Отправляет одиночное сообщение и ожидает ACK / extack до тех пор, пока `target_seq` не подтверждён.
    pub fn transact_ack(&mut self, msg: &[u8], expected_seqs: &[u32]) -> Result<(), NetlinkError> {
        self.send_bytes(msg)?;
        self.read_acks_until(expected_seqs)
    }

    /// Читает `NLMSG_ERROR` ответы на все ожидаемые `seq` и возвращает первый отказ ядра (с extack-сообщением).
    pub fn read_acks_until(&self, expected_seqs: &[u32]) -> Result<(), NetlinkError> {
        let mut remaining: std::collections::BTreeSet<u32> =
            expected_seqs.iter().copied().collect();
        let mut recv_buf = vec![0u8; 65536];
        let mut first_err: Option<NetlinkError> = None;

        while !remaining.is_empty() {
            let (n, _) = match recv(&self.fd, &mut recv_buf, RecvFlags::empty()) {
                Ok(v) => v,
                Err(e) => {
                    // Если ядро уже вернуло NLMSG_ERROR на одном из сообщений батча (например, nf_tables),
                    // оно прерывает обработку остальных seq > k и не шлёт на них ACK — возвращаем реальный extack!
                    if let Some(real_err) = first_err {
                        return Err(real_err);
                    }
                    let io_err = std::io::Error::from(e);
                    let first_missing = remaining.iter().next().copied().unwrap_or(0);
                    return Err(NetlinkError::KernelAck {
                        code: io_err.raw_os_error().unwrap_or(-11),
                        extack_msg: Some(format!(
                            "ошибка/таймаут recv ({io_err}); неподтверждённые seq={remaining:?}"
                        )),
                        seq: first_missing,
                    });
                }
            };
            if n == 0 {
                break;
            }
            for m in iter_nlmsgs_lazy(&recv_buf[..n])? {
                if m.nlmsg_type == NLMSG_NOOP {
                    continue;
                }
                if m.nlmsg_type == NLMSG_ERROR && m.payload.len() >= 4 {
                    let errno = i32::from_ne_bytes([
                        m.payload[0],
                        m.payload[1],
                        m.payload[2],
                        m.payload[3],
                    ]);
                    if errno != 0 && first_err.is_none() {
                        let extack = extract_extack_msg(m.payload);
                        first_err = Some(NetlinkError::KernelAck {
                            code: errno,
                            extack_msg: extack,
                            seq: m.nlmsg_seq,
                        });
                    }
                    remaining.remove(&m.nlmsg_seq);
                } else if m.nlmsg_type == NLMSG_DONE {
                    remaining.remove(&m.nlmsg_seq);
                }
            }
            // При получении фатальной ошибки в батче ядро прекращает слать ACK на хвост — не ждём 5 с таймаута,
            // но дренируем все уже поставленные в сокет NLMSG_ERROR (DONTWAIT), чтобы не отравить следующий запрос.
            if first_err.is_some() {
                break;
            }
        }

        // Неблокирующий дренаж любых хвостовых NLMSG_ERROR из буфера сокета (защита от рассинхронизации seq).
        loop {
            match recv(&self.fd, &mut recv_buf, RecvFlags::DONTWAIT) {
                Ok((n, _)) if n > 0 => {
                    if let Ok(msgs) = iter_nlmsgs_lazy(&recv_buf[..n]) {
                        for m in msgs {
                            if m.nlmsg_type == NLMSG_ERROR && m.payload.len() >= 4 {
                                let errno = i32::from_ne_bytes([
                                    m.payload[0],
                                    m.payload[1],
                                    m.payload[2],
                                    m.payload[3],
                                ]);
                                if errno != 0 && first_err.is_none() {
                                    let extack = extract_extack_msg(m.payload);
                                    first_err = Some(NetlinkError::KernelAck {
                                        code: errno,
                                        extack_msg: extack,
                                        seq: m.nlmsg_seq,
                                    });
                                }
                            }
                        }
                    }
                }
                _ => break,
            }
        }

        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Отправляет конкатенированный пакет из нескольких независимых `nlmsghdr` (где `NLM_F_ACK`
    /// стоит на последнем сообщении `last_seq`), дренирует все `NLMSG_ERROR` до `last_seq`
    /// включительно и возвращает количество сообщений с ожидаемо игнорируемым `ignored_errno`
    /// (например, `-ENOENT` при массовом удалении conntrack или `-EEXIST` при HA promote).
    pub fn transact_multi_msg_ack(
        &mut self,
        batch_bytes: &[u8],
        last_seq: u32,
        ignored_errno: Option<i32>,
    ) -> Result<usize, NetlinkError> {
        self.send_bytes(batch_bytes)?;
        let mut recv_buf = vec![0u8; 65_536];
        let mut seen_last = false;
        let mut ignored_count = 0usize;
        let mut first_err: Option<NetlinkError> = None;

        while !seen_last {
            let (n, _) = match recv(&self.fd, &mut recv_buf, RecvFlags::empty()) {
                Ok(v) => v,
                Err(e) => {
                    if let Some(real_err) = first_err {
                        return Err(real_err);
                    }
                    let io_err = std::io::Error::from(e);
                    return Err(NetlinkError::KernelAck {
                        code: io_err.raw_os_error().unwrap_or(-11),
                        extack_msg: Some(format!(
                            "ошибка/таймаут recv при multi-msg ACK ({io_err}); last_seq={last_seq}"
                        )),
                        seq: last_seq,
                    });
                }
            };
            if n == 0 {
                break;
            }
            for m in iter_nlmsgs_lazy(&recv_buf[..n])? {
                if m.nlmsg_type == NLMSG_NOOP {
                    continue;
                }
                if m.nlmsg_type == NLMSG_ERROR && m.payload.len() >= 4 {
                    let errno = i32::from_ne_bytes([
                        m.payload[0],
                        m.payload[1],
                        m.payload[2],
                        m.payload[3],
                    ]);
                    if errno == 0 {
                        if m.nlmsg_seq == last_seq {
                            seen_last = true;
                        }
                    } else if ignored_errno == Some(errno) {
                        ignored_count += 1;
                        if m.nlmsg_seq == last_seq {
                            seen_last = true;
                        }
                    } else {
                        if first_err.is_none() {
                            first_err = Some(NetlinkError::KernelAck {
                                code: errno,
                                extack_msg: extract_extack_msg(m.payload),
                                seq: m.nlmsg_seq,
                            });
                        }
                        if m.nlmsg_seq == last_seq {
                            seen_last = true;
                        }
                    }
                } else if m.nlmsg_type == NLMSG_DONE && m.nlmsg_seq == last_seq {
                    seen_last = true;
                }
            }
        }

        loop {
            match recv(&self.fd, &mut recv_buf, RecvFlags::DONTWAIT) {
                Ok((n, _)) if n > 0 => {
                    if let Ok(msgs) = iter_nlmsgs_lazy(&recv_buf[..n]) {
                        for m in msgs {
                            if m.nlmsg_type == NLMSG_ERROR && m.payload.len() >= 4 {
                                let errno = i32::from_ne_bytes([
                                    m.payload[0],
                                    m.payload[1],
                                    m.payload[2],
                                    m.payload[3],
                                ]);
                                if errno != 0 {
                                    if ignored_errno == Some(errno) {
                                        ignored_count += 1;
                                    } else if first_err.is_none() {
                                        first_err = Some(NetlinkError::KernelAck {
                                            code: errno,
                                            extack_msg: extract_extack_msg(m.payload),
                                            seq: m.nlmsg_seq,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                _ => break,
            }
        }

        match first_err {
            Some(e) => Err(e),
            None => Ok(ignored_count),
        }
    }

    /// Выполняет Netlink `NLM_F_DUMP` запрос и возвращает все полезные ответы (до `NLMSG_DONE`).
    pub fn dump(&mut self, req_msg: &[u8], seq: u32) -> Result<Vec<(u16, Vec<u8>)>, NetlinkError> {
        self.send_bytes(req_msg)?;
        let mut out = Vec::new();
        let mut recv_buf = vec![0u8; 131_072];
        loop {
            let (n, _) =
                recv(&self.fd, &mut recv_buf, RecvFlags::empty()).map_err(std::io::Error::from)?;
            if n == 0 {
                break;
            }
            let mut done = false;
            for m in iter_nlmsgs_lazy(&recv_buf[..n])? {
                if m.nlmsg_seq != seq {
                    continue;
                }
                match m.nlmsg_type {
                    NLMSG_DONE => {
                        done = true;
                        break;
                    }
                    NLMSG_ERROR if m.payload.len() >= 4 => {
                        let errno = i32::from_ne_bytes([
                            m.payload[0],
                            m.payload[1],
                            m.payload[2],
                            m.payload[3],
                        ]);
                        if errno != 0 {
                            return Err(NetlinkError::KernelAck {
                                code: errno,
                                extack_msg: extract_extack_msg(m.payload),
                                seq: m.nlmsg_seq,
                            });
                        }
                        done = true;
                    }
                    _ => {
                        out.push((m.nlmsg_type, m.payload.to_vec()));
                    }
                }
            }
            if done {
                break;
            }
        }
        Ok(out)
    }
}

fn extract_extack_msg(err_payload: &[u8]) -> Option<String> {
    if err_payload.len() < 4 + NLMSG_HDRLEN {
        return None;
    }
    let orig_len = u32::from_ne_bytes([
        err_payload[4],
        err_payload[5],
        err_payload[6],
        err_payload[7],
    ]) as usize;
    let tlv_offset = 4 + align4(orig_len.max(NLMSG_HDRLEN));
    if err_payload.len() <= tlv_offset {
        return None;
    }
    let nlas = iter_nlas_lazy(&err_payload[tlv_offset..]).ok()?;
    for attr in nlas {
        if attr.attr_type == NLMSGERR_ATTR_MSG {
            let s = String::from_utf8_lossy(attr.payload)
                .trim_end_matches('\0')
                .to_owned();
            return Some(s);
        }
    }
    None
}

/// Helper: флаги запроса внутри транзакции `nf_tables` без поштучного `NLM_F_ACK`
/// (ядро всё равно возвращает `NLMSG_ERROR(errno < 0)` при ошибке любого сообщения,
/// а успешный коммит подтверждается одним ACK на `NFNL_MSG_BATCH_END`, предотвращая `ENOBUFS`).
#[inline]
pub const fn batch_req_flags(extra: u16) -> u16 {
    NLM_F_REQUEST | extra
}

/// Helper: флаги стандартного запроса `nf_tables` с расширенным ACK.
#[inline]
pub const fn ack_flags(extra: u16) -> u16 {
    NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | extra
}

/// Начало батча `NFNL_MSG_BATCH_BEGIN`.
pub fn push_batch_begin(buf: &mut NlBuf, seq: u32) {
    let s = buf.begin_nlmsg(crate::uapi::NFNL_MSG_BATCH_BEGIN, NLM_F_REQUEST, seq);
    buf.push_nfgenmsg(
        crate::uapi::NFPROTO_UNSPEC,
        crate::uapi::NFNETLINK_V0,
        NFNL_SUBSYS_NFTABLES,
    );
    buf.end_nlmsg(s);
}

/// Конец батча `NFNL_MSG_BATCH_END` без ACK (для мелких батчей с явным ACK на внутреннем сообщении).
pub fn push_batch_end(buf: &mut NlBuf, seq: u32) {
    let s = buf.begin_nlmsg(crate::uapi::NFNL_MSG_BATCH_END, NLM_F_REQUEST, seq);
    buf.push_nfgenmsg(
        crate::uapi::NFPROTO_UNSPEC,
        crate::uapi::NFNETLINK_V0,
        NFNL_SUBSYS_NFTABLES,
    );
    buf.end_nlmsg(s);
}

/// Конец батча `NFNL_MSG_BATCH_END` с единственным `NLM_F_ACK` на финальном коммите транзакции
/// (`nf_tables_commit`): ядро возвращает `NLMSG_ERROR(0, seq)` только после успешного `ss->commit()`,
/// а при ошибке любого внутреннего сообщения или самого коммита возвращает `NLMSG_ERROR(errno < 0)`.
pub fn push_batch_end_ack(buf: &mut NlBuf, seq: u32) {
    let s = buf.begin_nlmsg(
        crate::uapi::NFNL_MSG_BATCH_END,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
    );
    buf.push_nfgenmsg(
        crate::uapi::NFPROTO_UNSPEC,
        crate::uapi::NFNETLINK_V0,
        NFNL_SUBSYS_NFTABLES,
    );
    buf.end_nlmsg(s);
}
