//! Адаптер `WireGuard + Rosenpass` (`Zero-Shell`): сборка `WgDeviceNetlinkSpec`
//! с чтением постквантового 32-байтного PSK из `tmpfs` в `Zeroizing<[u8; 32]>`.

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;

use firewall_config::WireguardConfig;
use firewall_netlink::{WgDeviceNetlinkSpec, WgPeerNetlinkSpec};
use zeroize::Zeroizing;

use crate::ServiceError;

/// Декодирует стандартный 32-байтный ключ WireGuard/Rosenpass из base64 (`44` символа).
pub fn decode_wg_key_b64(b64: &str) -> Result<Zeroizing<[u8; 32]>, ServiceError> {
    let trimmed = b64.trim();
    let raw = base64_decode_32(trimmed)?;
    Ok(Zeroizing::new(raw))
}

/// Читает эфемерный постквантовый PSK, сгенерированный демоном `Rosenpass` в `tmpfs`.
pub fn read_rosenpass_psk(path: &Path) -> Result<Zeroizing<[u8; 32]>, ServiceError> {
    let data = fs::read(path)?;
    if data.len() == 32 {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&data);
        return Ok(out);
    }
    let text = String::from_utf8(data)
        .map_err(|_| ServiceError::InvalidConfig("некорректный формат Rosenpass PSK".to_owned()))?;
    decode_wg_key_b64(&text)
}

/// Строит типизированный `WgDeviceNetlinkSpec` для передачи в `firewall-privileged` (`WG_CMD_SET_DEVICE`).
pub fn build_wg_netlink_spec(
    ifname: &str,
    cfg: &WireguardConfig,
    private_key: Option<Zeroizing<[u8; 32]>>,
    rosenpass_psks: &BTreeMap<String, Zeroizing<[u8; 32]>>,
) -> Result<WgDeviceNetlinkSpec, ServiceError> {
    let mut peers = Vec::with_capacity(cfg.peers.len());
    for peer in &cfg.peers {
        let pub_key = decode_wg_key_b64(&peer.public_key_b64)?;
        let psk = if cfg.rosenpass_enabled {
            peer.rosenpass_peer_id
                .as_deref()
                .and_then(|id| rosenpass_psks.get(id))
                .map(|z| **z)
        } else {
            None
        };
        let endpoint: Option<SocketAddr> = match &peer.endpoint {
            Some(ep) => Some(ep.parse().map_err(|_| {
                ServiceError::InvalidConfig(format!("некорректный endpoint WireGuard '{ep}'"))
            })?),
            None => None,
        };
        peers.push(WgPeerNetlinkSpec {
            public_key: *pub_key,
            preshared_key: psk,
            endpoint,
            allowed_ips: peer.allowed_ips.clone(),
            persistent_keepalive_sec: peer.persistent_keepalive_sec,
        });
    }
    Ok(WgDeviceNetlinkSpec {
        ifname: ifname.to_owned(),
        private_key,
        listen_port: cfg.listen_port,
        fwmark: cfg.fwmark,
        peers,
    })
}

fn base64_decode_32(input: &str) -> Result<[u8; 32], ServiceError> {
    let bytes = input.as_bytes();
    if bytes.len() != 44 || bytes[43] != b'=' {
        return Err(ServiceError::InvalidConfig(
            "ожидался 32-байтный ключ WireGuard в base64 (44 символа)".to_owned(),
        ));
    }
    let val = |c: u8| -> Result<u8, ServiceError> {
        match c {
            b'A'..=b'Z' => Ok(c - b'A'),
            b'a'..=b'z' => Ok(c - b'a' + 26),
            b'0'..=b'9' => Ok(c - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(ServiceError::InvalidConfig(
                "недопустимый символ base64 в ключе WireGuard".to_owned(),
            )),
        }
    };
    let mut out = [0u8; 32];
    let mut o = 0usize;
    for chunk in bytes.chunks_exact(4) {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let c = val(chunk[2])?;
        out[o] = (a << 2) | (b >> 4);
        o += 1;
        if o < 32 {
            out[o] = (b << 4) | (c >> 2);
            o += 1;
        }
        if chunk[3] != b'=' && o < 32 {
            let d = val(chunk[3])?;
            out[o] = (c << 6) | d;
            o += 1;
        }
    }
    Ok(out)
}
