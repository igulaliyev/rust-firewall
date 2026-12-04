//! Сохраняющая префиксы криптографическая псевдонимизация IPv4 и IPv6 адресов (Crypto-PAn).
//!
//! Гарантирует инвариант `DIAG-03`: для любых двух адресов с общим префиксом длины `k`
//! их псевдонимизированные образы также имеют общий префикс длины `>= k`.
//!
//! Ключи и pad-векторы для IPv4 и IPv6 разделены через `HKDF-SHA256`, а IPv4-mapped
//! адреса `::ffff:a.b.c.d` псевдонимизируются консистентно с `a.b.c.d`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

use aws_lc_rs::cipher::{AES_128, EncryptingKey, UnboundCipherKey};
use aws_lc_rs::hkdf;
use zeroize::Zeroizing;

use crate::error::CryptoError;

/// Максимальное число кешированных IPv4/IPv6 отображений в быстром потоковом кэше Crypto-PAn.
const CRYPTOPAN_CACHE_CAPACITY: usize = 4096;

/// Контекст псевдонимизации Crypto-PAn на разделённых по HKDF одноразовых ключах AES-128
/// с ограниченным потоковым кэшем (исключает повторные 128 вызовов AES-128 для горячих IPv6-потоков).
pub struct CryptoPan {
    aes_v4: EncryptingKey,
    pad_v4: Zeroizing<[u8; 16]>,
    aes_v6: EncryptingKey,
    pad_v6: Zeroizing<[u8; 16]>,
    cache_v4: Mutex<HashMap<u32, u32>>,
    cache_v6: Mutex<HashMap<u128, u128>>,
}

struct KeyLen16;

impl hkdf::KeyType for KeyLen16 {
    fn len(&self) -> usize {
        16
    }
}

fn hkdf_derive_16(prk: &hkdf::Prk, info: &[u8]) -> Result<Zeroizing<[u8; 16]>, CryptoError> {
    let info_slices = [info];
    let okm = prk
        .expand(&info_slices, KeyLen16)
        .map_err(|_| CryptoError::HsmError("сбой HKDF expand для Crypto-PAn".to_owned()))?;
    let mut out = Zeroizing::new([0u8; 16]);
    okm.fill(&mut out[..])
        .map_err(|_| CryptoError::HsmError("сбой HKDF fill для Crypto-PAn".to_owned()))?;
    Ok(out)
}

impl CryptoPan {
    /// Создаёт контекст из 32-байтного секретного зерна, выводя независимые ключи и pad для IPv4/IPv6.
    pub fn from_seed(seed: Zeroizing<[u8; 32]>) -> Result<Self, CryptoError> {
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"FW-CRYPTOPAN-V2");
        let prk = salt.extract(&seed[..]);

        let key_v4 = hkdf_derive_16(&prk, b"v4-key")?;
        let mut pad_v4 = hkdf_derive_16(&prk, b"v4-pad")?;
        let key_v6 = hkdf_derive_16(&prk, b"v6-key")?;
        let mut pad_v6 = hkdf_derive_16(&prk, b"v6-pad")?;

        let unbound_v4 = UnboundCipherKey::new(&AES_128, &key_v4[..]).map_err(|_| {
            CryptoError::HsmError("ошибка инициализации ключа Crypto-PAn v4".to_owned())
        })?;
        let aes_v4 = EncryptingKey::ecb(unbound_v4)
            .map_err(|_| CryptoError::HsmError("ошибка AES-128 ECB Crypto-PAn v4".to_owned()))?;
        aes_v4
            .encrypt(&mut pad_v4[..])
            .map_err(|_| CryptoError::HsmError("ошибка шифрования pad Crypto-PAn v4".to_owned()))?;

        let unbound_v6 = UnboundCipherKey::new(&AES_128, &key_v6[..]).map_err(|_| {
            CryptoError::HsmError("ошибка инициализации ключа Crypto-PAn v6".to_owned())
        })?;
        let aes_v6 = EncryptingKey::ecb(unbound_v6)
            .map_err(|_| CryptoError::HsmError("ошибка AES-128 ECB Crypto-PAn v6".to_owned()))?;
        aes_v6
            .encrypt(&mut pad_v6[..])
            .map_err(|_| CryptoError::HsmError("ошибка шифрования pad Crypto-PAn v6".to_owned()))?;

        Ok(Self {
            aes_v4,
            pad_v4,
            aes_v6,
            pad_v6,
            cache_v4: Mutex::new(HashMap::with_capacity(256)),
            cache_v6: Mutex::new(HashMap::with_capacity(256)),
        })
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

    /// Псевдонимизирует IPv4-адрес (32 раунда по 1 биту с сохранением префиксов, стандарт Fan et al.).
    pub fn anonymize_v4(&self, ip: Ipv4Addr) -> Result<Ipv4Addr, CryptoError> {
        let orig = u32::from(ip);
        if let Ok(guard) = self.cache_v4.lock()
            && let Some(&cached) = guard.get(&orig)
        {
            return Ok(Ipv4Addr::from(cached));
        }

        let pad_first = u32::from_be_bytes([
            self.pad_v4[0],
            self.pad_v4[1],
            self.pad_v4[2],
            self.pad_v4[3],
        ]);
        let mut result: u32 = 0;

        for bit_pos in 0..32u32 {
            let mut block = *self.pad_v4;
            let prefix_mask: u32 = if bit_pos == 0 {
                0
            } else {
                u32::MAX << (32 - bit_pos)
            };
            let mixed = (orig & prefix_mask) | (pad_first & !prefix_mask);
            block[0..4].copy_from_slice(&mixed.to_be_bytes());

            self.aes_v4
                .encrypt(&mut block)
                .map_err(|_| CryptoError::HsmError("сбой AES в Crypto-PAn v4".to_owned()))?;

            let f_bit = (u32::from(block[0]) >> 7) & 1;
            let orig_bit = (orig >> (31 - bit_pos)) & 1;
            let out_bit = orig_bit ^ f_bit;
            result |= out_bit << (31 - bit_pos);
        }

        if let Ok(mut guard) = self.cache_v4.lock() {
            if guard.len() >= CRYPTOPAN_CACHE_CAPACITY {
                guard.clear();
            }
            guard.insert(orig, result);
        }

        Ok(Ipv4Addr::from(result))
    }

    /// Псевдонимизирует IPv6-адрес (128 раундов с сохранением префиксов).
    /// Для IPv4-mapped адресов (`::ffff:a.b.c.d`) сохраняется соответствие с `anonymize_v4(a.b.c.d)`.
    pub fn anonymize_v6(&self, ip: Ipv6Addr) -> Result<Ipv6Addr, CryptoError> {
        if let Some(v4) = ip.to_ipv4_mapped() {
            return Ok(self.anonymize_v4(v4)?.to_ipv6_mapped());
        }

        let orig = u128::from(ip);
        if let Ok(guard) = self.cache_v6.lock()
            && let Some(&cached) = guard.get(&orig)
        {
            return Ok(Ipv6Addr::from(cached));
        }

        let pad_u128 = u128::from_be_bytes(*self.pad_v6);
        let mut result: u128 = 0;

        for bit_pos in 0..128u32 {
            let prefix_mask: u128 = if bit_pos == 0 {
                0
            } else {
                u128::MAX << (128 - bit_pos)
            };
            let mixed = (orig & prefix_mask) | (pad_u128 & !prefix_mask);
            let mut block = mixed.to_be_bytes();

            self.aes_v6
                .encrypt(&mut block)
                .map_err(|_| CryptoError::HsmError("сбой AES в Crypto-PAn v6".to_owned()))?;

            let f_bit = (u128::from(block[0]) >> 7) & 1;
            let orig_bit = (orig >> (127 - bit_pos)) & 1;
            let out_bit = orig_bit ^ f_bit;
            result |= out_bit << (127 - bit_pos);
        }

        if let Ok(mut guard) = self.cache_v6.lock() {
            if guard.len() >= CRYPTOPAN_CACHE_CAPACITY {
                guard.clear();
            }
            guard.insert(orig, result);
        }

        Ok(Ipv6Addr::from(result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_ipv4_ipv6_and_v4_mapped_prefix_hierarchy() -> Result<(), CryptoError> {
        let cp = CryptoPan::from_seed(Zeroizing::new([0x42u8; 32]))?;

        let a1 = Ipv4Addr::new(10, 20, 30, 5);
        let a2 = Ipv4Addr::new(10, 20, 30, 200);
        let b = Ipv4Addr::new(10, 99, 1, 1);

        let p_a1 = u32::from(cp.anonymize_v4(a1)?);
        let p_a2 = u32::from(cp.anonymize_v4(a2)?);
        let p_b = u32::from(cp.anonymize_v4(b)?);

        assert_eq!(p_a1 >> 8, p_a2 >> 8);
        assert_eq!(p_a1 >> 24, p_b >> 24);
        assert_ne!(p_a1 >> 16, p_b >> 16);

        // IPv4-mapped IPv6 согласован с IPv4
        let mapped_a1 = a1.to_ipv6_mapped();
        assert_eq!(
            cp.anonymize_v6(mapped_a1)?,
            Ipv4Addr::from(p_a1).to_ipv6_mapped()
        );

        let v6_1: Ipv6Addr = "2001:db8:1234:5600::1"
            .parse()
            .map_err(|_| CryptoError::HsmError("bad v6".to_owned()))?;
        let v6_2: Ipv6Addr = "2001:db8:1234:5600::dead:beef"
            .parse()
            .map_err(|_| CryptoError::HsmError("bad v6".to_owned()))?;
        let av6_1 = u128::from(cp.anonymize_v6(v6_1)?);
        let av6_2 = u128::from(cp.anonymize_v6(v6_2)?);
        assert_eq!(av6_1 >> 64, av6_2 >> 64);
        Ok(())
    }
}
