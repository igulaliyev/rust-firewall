//! Сохраняющая префиксы криптографическая псевдонимизация IPv4 и IPv6 адресов (Crypto-PAn).
//!
//! Гарантирует инвариант `DIAG-03`: для любых двух адресов с общим префиксом длины `k`
//! их псевдонимизированные образы также имеют общий префикс длины `>= k`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use aws_lc_rs::cipher::{AES_128, EncryptingKey, UnboundCipherKey};
use zeroize::Zeroizing;

use crate::error::CryptoError;

/// Контекст псевдонимизации Crypto-PAn на одноразовом ключе AES-128.
pub struct CryptoPan {
    aes_key: EncryptingKey,
    pad: [u8; 16],
}

impl CryptoPan {
    /// Создаёт контекст из 32-байтного секретного зерна (16 байт ключ AES-128 + 16 байт pad).
    pub fn from_seed(seed: Zeroizing<[u8; 32]>) -> Result<Self, CryptoError> {
        let unbound = UnboundCipherKey::new(&AES_128, &seed[0..16]).map_err(|_| {
            CryptoError::HsmError("ошибка инициализации ключа Crypto-PAn".to_owned())
        })?;
        let aes_key = EncryptingKey::ecb(unbound)
            .map_err(|_| CryptoError::HsmError("ошибка AES-128 ECB Crypto-PAn".to_owned()))?;

        let mut pad = [0u8; 16];
        pad.copy_from_slice(&seed[16..32]);
        aes_key
            .encrypt(&mut pad)
            .map_err(|_| CryptoError::HsmError("ошибка шифрования pad Crypto-PAn".to_owned()))?;

        Ok(Self { aes_key, pad })
    }

    /// Создаёт контекст с новым одноразовым криптостойким ключом.
    pub fn random() -> Result<Self, CryptoError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        aws_lc_rs::rand::fill(&mut seed[..])
            .map_err(|_| CryptoError::HsmError("сбой RNG при создании Crypto-PAn".to_owned()))?;
        Self::from_seed(seed)
    }

    /// Псевдонимизирует IPv4 или IPv6 адрес, сохраняя иерархию префиксов подсетей.
    pub fn anonymize_ip(&self, ip: IpAddr) -> Result<IpAddr, CryptoError> {
        match ip {
            IpAddr::V4(v4) => Ok(IpAddr::V4(self.anonymize_v4(v4)?)),
            IpAddr::V6(v6) => Ok(IpAddr::V6(self.anonymize_v6(v6)?)),
        }
    }

    /// Псевдонимизирует IPv4-адрес (32 раунда по 1 биту с сохранением префиксов).
    pub fn anonymize_v4(&self, ip: Ipv4Addr) -> Result<Ipv4Addr, CryptoError> {
        let orig = u32::from(ip);
        let mut result: u32 = 0;

        for bit_pos in 0..32u32 {
            let mut block = self.pad;
            // Маска старших `bit_pos` бит (для bit_pos=0 маска равна 0)
            let prefix_mask: u32 = if bit_pos == 0 {
                0
            } else {
                u32::MAX << (32 - bit_pos)
            };
            let prefix_bits = orig & prefix_mask;
            // Записываем префикс в первые 4 байта поверх pad для этой длины префикса
            let pad_first =
                u32::from_be_bytes([self.pad[0], self.pad[1], self.pad[2], self.pad[3]]);
            let mixed = prefix_bits | (pad_first & !prefix_mask);
            block[0..4].copy_from_slice(&mixed.to_be_bytes());
            block[15] ^= bit_pos as u8;

            self.aes_key
                .encrypt(&mut block)
                .map_err(|_| CryptoError::HsmError("сбой AES в Crypto-PAn v4".to_owned()))?;

            let f_bit = (u32::from(block[0]) >> 7) & 1;
            let orig_bit = (orig >> (31 - bit_pos)) & 1;
            let out_bit = orig_bit ^ f_bit;
            result |= out_bit << (31 - bit_pos);
        }

        Ok(Ipv4Addr::from(result))
    }

    /// Псевдонимизирует IPv6-адрес (128 раундов с сохранением префиксов).
    pub fn anonymize_v6(&self, ip: Ipv6Addr) -> Result<Ipv6Addr, CryptoError> {
        let orig = u128::from(ip);
        let pad_u128 = u128::from_be_bytes(self.pad);
        let mut result: u128 = 0;

        for bit_pos in 0..128u32 {
            let prefix_mask: u128 = if bit_pos == 0 {
                0
            } else {
                u128::MAX << (128 - bit_pos)
            };
            let mixed = (orig & prefix_mask) | (pad_u128 & !prefix_mask);
            let mut block = mixed.to_be_bytes();
            block[15] ^= bit_pos as u8;

            self.aes_key
                .encrypt(&mut block)
                .map_err(|_| CryptoError::HsmError("сбой AES в Crypto-PAn v6".to_owned()))?;

            let f_bit = (u128::from(block[0]) >> 7) & 1;
            let orig_bit = (orig >> (127 - bit_pos)) & 1;
            let out_bit = orig_bit ^ f_bit;
            result |= out_bit << (127 - bit_pos);
        }

        Ok(Ipv6Addr::from(result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_ipv4_and_ipv6_prefix_hierarchy() -> Result<(), CryptoError> {
        let cp = CryptoPan::from_seed(Zeroizing::new([0x42u8; 32]))?;

        let a1 = Ipv4Addr::new(10, 20, 30, 5);
        let a2 = Ipv4Addr::new(10, 20, 30, 200);
        let b = Ipv4Addr::new(10, 99, 1, 1);

        let p_a1 = u32::from(cp.anonymize_v4(a1)?);
        let p_a2 = u32::from(cp.anonymize_v4(a2)?);
        let p_b = u32::from(cp.anonymize_v4(b)?);

        assert_eq!(p_a1 >> 8, p_a2 >> 8); // общий /24 сохранён
        assert_eq!(p_a1 >> 24, p_b >> 24); // общий /8 сохранён
        assert_ne!(p_a1 >> 16, p_b >> 16); // различие во 2-м октете сохранено

        let v6_1: Ipv6Addr = "2001:db8:1234:5600::1"
            .parse()
            .map_err(|_| CryptoError::HsmError("bad v6".to_owned()))?;
        let v6_2: Ipv6Addr = "2001:db8:1234:5600::dead:beef"
            .parse()
            .map_err(|_| CryptoError::HsmError("bad v6".to_owned()))?;
        let av6_1 = u128::from(cp.anonymize_v6(v6_1)?);
        let av6_2 = u128::from(cp.anonymize_v6(v6_2)?);
        assert_eq!(av6_1 >> 64, av6_2 >> 64); // общий /64 сохранён
        Ok(())
    }
}
