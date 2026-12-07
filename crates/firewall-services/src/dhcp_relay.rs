//! Pure-Rust утилиты `DHCPv4 Relay Agent` (RFC 2131 + RFC 3046 Option 82 Relay Agent Information).

use std::net::Ipv4Addr;

const DHCP_MIN_HEADER_LEN: usize = 240;
const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
const DHCP_OPT_PAD: u8 = 0;
const DHCP_OPT_RELAY_INFO: u8 = 82;
const DHCP_OPT_END: u8 = 255;

/// Проверяет базовую валидность BOOTP/DHCPv4 пакета (минимум 240 байт + magic cookie `99.130.83.99`).
#[must_use]
pub fn is_valid_dhcpv4_packet(pkt: &[u8]) -> bool {
    pkt.len() >= DHCP_MIN_HEADER_LEN && pkt[236..240] == DHCP_MAGIC_COOKIE
}

/// Извлекает поле `giaddr` (`bytes[24..28]`) из DHCPv4 пакета.
#[must_use]
pub fn extract_dhcpv4_giaddr(pkt: &[u8]) -> Option<Ipv4Addr> {
    if !is_valid_dhcpv4_packet(pkt) {
        return None;
    }
    Some(Ipv4Addr::new(pkt[24], pkt[25], pkt[26], pkt[27]))
}

/// Готовит клиентский `BOOTREQUEST` (`op = 1`) к ретрансляции на upstream DHCP-сервер:
/// - инкрементирует `hops` (отклоняет пакет при `hops >= 16` против петель);
/// - записывает `giaddr` (если он был `0.0.0.0`);
/// - опционально вставляет `RFC 3046 Option 82` (Sub-option 1 = `Agent Circuit ID`), удаляя любую
///   поддельную клиентскую Option 82.
#[must_use]
pub fn inject_dhcpv4_option82(
    pkt: &[u8],
    giaddr: Ipv4Addr,
    circuit_id: Option<&[u8]>,
) -> Option<Vec<u8>> {
    if !is_valid_dhcpv4_packet(pkt) || pkt[0] != 1 {
        return None;
    }
    let hops = pkt[3];
    if hops >= 16 {
        return None;
    }

    let mut out = strip_options_and_rebuild_header(pkt)?;
    out[3] = hops.saturating_add(1);
    if out[24..28] == [0, 0, 0, 0] {
        out[24..28].copy_from_slice(&giaddr.octets());
    }

    if let Some(cid) = circuit_id
        && !cid.is_empty()
    {
        let cid_len = cid.len().min(128);
        let sub_len = u8::try_from(cid_len).ok()?;
        let opt82_len = sub_len.checked_add(2)?;
        out.push(DHCP_OPT_RELAY_INFO);
        out.push(opt82_len);
        out.push(1); // Sub-option 1: Agent Circuit ID
        out.push(sub_len);
        out.extend_from_slice(&cid[..cid_len]);
    }
    out.push(DHCP_OPT_END);
    Some(out)
}

/// Удаляет `RFC 3046 Option 82` из ответа `BOOTREPLY` (`op = 2`) перед пересылкой клиенту.
#[must_use]
pub fn strip_dhcpv4_option82(pkt: &[u8]) -> Option<Vec<u8>> {
    if !is_valid_dhcpv4_packet(pkt) || pkt[0] != 2 {
        return None;
    }
    let mut out = strip_options_and_rebuild_header(pkt)?;
    out.push(DHCP_OPT_END);
    Some(out)
}

fn strip_options_and_rebuild_header(pkt: &[u8]) -> Option<Vec<u8>> {
    if !is_valid_dhcpv4_packet(pkt) {
        return None;
    }
    let mut out = Vec::with_capacity(pkt.len() + 64);
    out.extend_from_slice(&pkt[..DHCP_MIN_HEADER_LEN]);
    let mut i = DHCP_MIN_HEADER_LEN;
    while i < pkt.len() {
        let opt = pkt[i];
        i += 1;
        if opt == DHCP_OPT_PAD {
            continue;
        }
        if opt == DHCP_OPT_END {
            break;
        }
        if i >= pkt.len() {
            return None;
        }
        let len = usize::from(pkt[i]);
        i += 1;
        if i.saturating_add(len) > pkt.len() {
            return None;
        }
        if opt != DHCP_OPT_RELAY_INFO {
            out.push(opt);
            out.push(pkt[i - 1]);
            out.extend_from_slice(&pkt[i..i + len]);
        }
        i += len;
    }
    Some(out)
}
