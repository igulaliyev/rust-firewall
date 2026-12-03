//! Ошибки безопасного разбора сетевых заголовков L2-L4.

use core::fmt;

/// Ошибка синтаксического разбора сетевого кадра или пакета без паники.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// Буфер короче минимальной длины заголовка или смещения поля.
    Truncated { expected: usize, actual: usize },
    /// Некорректная глубина цепочки VLAN-тегов (более двух тегов 802.1Q / 802.1ad).
    TooManyVlanTags,
    /// Версия IP-заголовка не соответствует ожидаемой (4 или 6).
    UnsupportedIpVersion(u8),
    /// Некорректное поле IHL в IPv4 (< 5 или выходит за границы буфера).
    InvalidIpv4Ihl(u8),
    /// Поле Total Length в IPv4 меньше длины заголовка либо больше доступного буфера.
    InvalidIpv4TotalLength {
        total_len: u16,
        header_len: usize,
        available: usize,
    },
    /// Поле Payload Length в IPv6 больше доступного остатка буфера.
    InvalidIpv6PayloadLength { payload_len: u16, available: usize },
    /// Превышен предел вложенности IPv6 Extension Headers (`> MAX_EXT_HEADERS`).
    Ipv6TooManyExtHeaders(usize),
    /// Обнаружен запрещённый IPv6 Routing Header Type 0 (RH0).
    Ipv6RoutingHeaderType0,
    /// Некорректный или обрезанный заголовок расширения IPv6.
    InvalidIpv6ExtHeader(u8),
    /// Некорректная длина ARP-адресов для IPv4 over Ethernet.
    InvalidArpFormat,
    /// Некорректное поле Data Offset в TCP (< 5 или выходит за границы буфера).
    InvalidTcpDataOffset(u8),
    /// Некорректный формат TCP-опции (длина < 2 для опций переменной длины или выход за границу).
    InvalidTcpOption,
    /// Некорректная длина UDP-датаграммы (< 8 или превышает доступный буфер).
    InvalidUdpLength { length: u16, available: usize },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { expected, actual } => {
                write!(
                    f,
                    "обрезанный пакет: ожидалось >= {expected} байт, получено {actual}"
                )
            }
            Self::TooManyVlanTags => {
                write!(f, "превышена допустимая глубина стека VLAN-тегов (> 2)")
            }
            Self::UnsupportedIpVersion(v) => write!(f, "неподдерживаемая версия IP: {v}"),
            Self::InvalidIpv4Ihl(ihl) => write!(f, "некорректный IPv4 IHL: {ihl}"),
            Self::InvalidIpv4TotalLength {
                total_len,
                header_len,
                available,
            } => write!(
                f,
                "некорректный IPv4 total_length={total_len} (header={header_len}, available={available})"
            ),
            Self::InvalidIpv6PayloadLength {
                payload_len,
                available,
            } => {
                write!(
                    f,
                    "некорректный IPv6 payload_length={payload_len} (available={available})"
                )
            }
            Self::Ipv6TooManyExtHeaders(n) => {
                write!(f, "превышен лимит IPv6 Extension Headers: {n}")
            }
            Self::Ipv6RoutingHeaderType0 => {
                write!(f, "обнаружен запрещённый IPv6 Routing Header Type 0 (RH0)")
            }
            Self::InvalidIpv6ExtHeader(nh) => {
                write!(
                    f,
                    "некорректный заголовок расширения IPv6 (next_header={nh})"
                )
            }
            Self::InvalidArpFormat => write!(f, "неподдерживаемый формат ARP-кадра"),
            Self::InvalidTcpDataOffset(doff) => write!(f, "некорректный TCP data offset: {doff}"),
            Self::InvalidTcpOption => write!(f, "некорректная TCP-опция"),
            Self::InvalidUdpLength { length, available } => {
                write!(
                    f,
                    "некорректная длина UDP: {length} (available={available})"
                )
            }
        }
    }
}

impl std::error::Error for ParseError {}
