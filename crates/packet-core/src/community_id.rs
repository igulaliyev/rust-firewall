//! Чистая Rust-реализация сквозного идентификатора потока Community ID v1 (Corelight spec).
//!
//! Формат: `"1:<base64(sha1)>"` для согласованности между `policy-core`, `firewall-telemetry`,
//! `firewall-diag`, `firewall-l7-guard` и `Suricata EVE`.

use std::net::IpAddr;

use crate::l4::{PROTO_ICMP, PROTO_ICMPV6, PROTO_SCTP, PROTO_TCP, PROTO_UDP};

/// Значение seed по умолчанию согласно спецификации Community ID v1.
pub const DEFAULT_COMMUNITY_ID_SEED: u16 = 0;

/// Вычисляет идентификатор потока **Community ID v1**.
#[must_use]
pub fn community_id_v1(
    seed: u16,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    proto: u8,
    src_port_or_type: Option<u16>,
    dst_port_or_code: Option<u16>,
) -> String {
    let mut sha = Sha1::new();
    sha.update(&seed.to_be_bytes());

    let (ordered_src, ordered_dst, p1, p2) =
        canonicalize_endpoints(src_ip, dst_ip, proto, src_port_or_type, dst_port_or_code);

    match (ordered_src, ordered_dst) {
        (IpAddr::V4(s4), IpAddr::V4(d4)) => {
            sha.update(&s4.octets());
            sha.update(&d4.octets());
        }
        (IpAddr::V6(s6), IpAddr::V6(d6)) => {
            sha.update(&s6.octets());
            sha.update(&d6.octets());
        }
        (s, d) => {
            // Смешанные семейства адресов в корректном пакете не встречаются, но кодируются детерминированно.
            write_ip_bytes(&mut sha, s);
            write_ip_bytes(&mut sha, d);
        }
    }

    sha.update(&[proto, 0u8]);

    if let (Some(a), Some(b)) = (p1, p2) {
        if matches!(proto, PROTO_ICMP | PROTO_ICMPV6) {
            // Спецификация Corelight Community ID v1: ICMP/ICMPv6 type и code кодируются по 1 байту (u8)
            sha.update(&[(a & 0xFF) as u8, (b & 0xFF) as u8]);
        } else {
            sha.update(&a.to_be_bytes());
            sha.update(&b.to_be_bytes());
        }
    }

    let digest = sha.finalize();
    let encoded = base64_encode(&digest);
    format!("1:{encoded}")
}

fn write_ip_bytes(sha: &mut Sha1, ip: IpAddr) {
    match ip {
        IpAddr::V4(v4) => sha.update(&v4.octets()),
        IpAddr::V6(v6) => sha.update(&v6.octets()),
    }
}

fn canonicalize_endpoints(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    proto: u8,
    p1: Option<u16>,
    p2: Option<u16>,
) -> (IpAddr, IpAddr, Option<u16>, Option<u16>) {
    match proto {
        PROTO_TCP | PROTO_UDP | PROTO_SCTP => {
            let a = p1.unwrap_or(0);
            let b = p2.unwrap_or(0);
            if should_swap(src_ip, dst_ip, a, b) {
                (dst_ip, src_ip, Some(b), Some(a))
            } else {
                (src_ip, dst_ip, Some(a), Some(b))
            }
        }
        PROTO_ICMP => {
            let icmp_type = p1.unwrap_or(0);
            let icmp_code = p2.unwrap_or(0);
            if let Some(peer_type) = icmp4_bidirectional_counterpart(icmp_type) {
                if should_swap(src_ip, dst_ip, icmp_type, peer_type) {
                    (dst_ip, src_ip, Some(peer_type), Some(icmp_type))
                } else {
                    (src_ip, dst_ip, Some(icmp_type), Some(peer_type))
                }
            } else {
                (src_ip, dst_ip, Some(icmp_type), Some(icmp_code))
            }
        }
        PROTO_ICMPV6 => {
            let icmp_type = p1.unwrap_or(0);
            let icmp_code = p2.unwrap_or(0);
            if let Some(peer_type) = icmp6_bidirectional_counterpart(icmp_type) {
                if should_swap(src_ip, dst_ip, icmp_type, peer_type) {
                    (dst_ip, src_ip, Some(peer_type), Some(icmp_type))
                } else {
                    (src_ip, dst_ip, Some(icmp_type), Some(peer_type))
                }
            } else {
                (src_ip, dst_ip, Some(icmp_type), Some(icmp_code))
            }
        }
        _ => {
            if src_ip > dst_ip {
                (dst_ip, src_ip, None, None)
            } else {
                (src_ip, dst_ip, None, None)
            }
        }
    }
}

fn should_swap(src_ip: IpAddr, dst_ip: IpAddr, a: u16, b: u16) -> bool {
    src_ip > dst_ip || (src_ip == dst_ip && a > b)
}

const fn icmp4_bidirectional_counterpart(icmp_type: u16) -> Option<u16> {
    match icmp_type {
        0 => Some(8),
        8 => Some(0),
        9 => Some(10),
        10 => Some(9),
        13 => Some(14),
        14 => Some(13),
        15 => Some(16),
        16 => Some(15),
        17 => Some(18),
        18 => Some(17),
        _ => None,
    }
}

const fn icmp6_bidirectional_counterpart(icmp_type: u16) -> Option<u16> {
    match icmp_type {
        128 => Some(129),
        129 => Some(128),
        130 => Some(131),
        131 => Some(130),
        132 => Some(130),
        133 => Some(134),
        134 => Some(133),
        135 => Some(136),
        136 => Some(135),
        139 => Some(140),
        140 => Some(139),
        144 => Some(145),
        145 => Some(144),
        _ => None,
    }
}

/// Компактная чистая реализация SHA-1 (RFC 3174) исключительно для идентификатора Community ID v1.
struct Sha1 {
    state: [u32; 5],
    len_bits: u64,
    buf: [u8; 64],
    buf_len: usize,
}

impl Sha1 {
    const fn new() -> Self {
        Self {
            state: [
                0x6745_2301,
                0xEFCD_AB89,
                0x98BA_DCFE,
                0x1032_5476,
                0xC3D2_E1F0,
            ],
            len_bits: 0,
            buf: [0u8; 64],
            buf_len: 0,
        }
    }

    fn update(&mut self, data: &[u8]) {
        self.len_bits = self
            .len_bits
            .wrapping_add((data.len() as u64).wrapping_mul(8));
        let mut offset = 0;

        if self.buf_len > 0 {
            let space = 64 - self.buf_len;
            let take = data.len().min(space);
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            offset += take;
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }

        while offset + 64 <= data.len() {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[offset..offset + 64]);
            self.compress(&block);
            offset += 64;
        }

        if offset < data.len() {
            let rem = data.len() - offset;
            self.buf[..rem].copy_from_slice(&data[offset..]);
            self.buf_len = rem;
        }
    }

    fn finalize(mut self) -> [u8; 20] {
        let total_bits = self.len_bits;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }

        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&total_bits.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 20];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 80];
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = self.state;

        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
    }
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);

    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };

        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(char::from(TABLE[((n >> 18) & 0x3F) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 0x3F) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[((n >> 6) & 0x3F) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[(n & 0x3F) as usize]));
        } else {
            out.push('=');
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn community_id_symmetric_for_bidirectional_tcp() {
        let a = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 52));
        let b = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        let fwd = community_id_v1(
            DEFAULT_COMMUNITY_ID_SEED,
            a,
            b,
            PROTO_TCP,
            Some(54585),
            Some(443),
        );
        let rev = community_id_v1(
            DEFAULT_COMMUNITY_ID_SEED,
            b,
            a,
            PROTO_TCP,
            Some(443),
            Some(54585),
        );
        assert_eq!(fwd, rev);
        assert!(fwd.starts_with("1:"));
        assert_eq!(fwd.len(), 30);
    }

    #[test]
    fn community_id_matches_corelight_test_vector() {
        // Известный тестовый вектор спецификации Community ID v1:
        // 128.232.110.120:34855 -> 66.35.250.204:80 (TCP, seed=0) => "1:LQU9qZlK+B5F3KDmev6m5PMibrg="
        let src = IpAddr::V4(Ipv4Addr::new(128, 232, 110, 120));
        let dst = IpAddr::V4(Ipv4Addr::new(66, 35, 250, 204));
        let cid = community_id_v1(0, src, dst, PROTO_TCP, Some(34855), Some(80));
        assert_eq!(cid, "1:LQU9qZlK+B5F3KDmev6m5PMibrg=");
    }
}
