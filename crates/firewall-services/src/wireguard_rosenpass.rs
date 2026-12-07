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
    let key = if data.len() == 32 {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&data);
        out
    } else {
        let text = String::from_utf8(data).map_err(|_| {
            ServiceError::InvalidConfig("некорректный формат Rosenpass PSK".to_owned())
        })?;
        decode_wg_key_b64(&text)?
    };
    if *key == [0u8; 32] {
        return Err(ServiceError::InvalidConfig(
            "нулевой Rosenpass PSK запрещён (ядро WireGuard трактует 32 нуля как отсутствие PSK)"
                .to_owned(),
        ));
    }
    Ok(key)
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
            // Fail-closed: при включённом `rosenpass_enabled` никогда не деградируем на классический X25519!
            let rp_id = peer
                .rosenpass_peer_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ServiceError::InvalidConfig(format!(
                        "rosenpass_enabled=true на '{ifname}', но у пира отсутствует rosenpass_peer_id"
                    ))
                })?;
            let raw_psk = rosenpass_psks.get(rp_id).ok_or_else(|| {
                ServiceError::InvalidConfig(format!(
                    "rosenpass_enabled=true на '{ifname}', но постквантовый PSK для пира '{rp_id}' отсутствует"
                ))
            })?;
            if **raw_psk == [0u8; 32] {
                return Err(ServiceError::InvalidConfig(format!(
                    "rosenpass_enabled=true на '{ifname}', но PSK для пира '{rp_id}' состоит из нулей"
                )));
            }
            Some(**raw_psk)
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
        replace_peers: true,
        peers,
    })
}

/// Строит инкрементальное обновление постквантовых PSK для `WG_CMD_SET_DEVICE` (`replace_peers = false`),
/// чтобы фоновая ~2-минутная ротация `Rosenpass` обновляла `peer->handshake.preshared_key` in-place
/// без сброса активных туннелей и без перезаписи `allowed_ips`.
pub fn build_wg_psk_rotation_spec(
    ifname: &str,
    peer_updates: &[(String, Zeroizing<[u8; 32]>)],
) -> Result<WgDeviceNetlinkSpec, ServiceError> {
    let mut peers = Vec::with_capacity(peer_updates.len());
    for (pub_b64, psk) in peer_updates {
        if **psk == [0u8; 32] {
            return Err(ServiceError::InvalidConfig(format!(
                "нулевой Rosenpass PSK при ротации на '{ifname}' запрещён"
            )));
        }
        let pub_key = decode_wg_key_b64(pub_b64)?;
        peers.push(WgPeerNetlinkSpec {
            public_key: *pub_key,
            preshared_key: Some(**psk),
            endpoint: None,
            allowed_ips: Vec::new(),
            persistent_keepalive_sec: 0,
        });
    }
    Ok(WgDeviceNetlinkSpec {
        ifname: ifname.to_owned(),
        private_key: None,
        listen_port: 0,
        fwmark: 0,
        replace_peers: false,
        peers,
    })
}

/// Рендерит детерминированный `Zero-Shell` конфиг `rosenpass-<ifname>.toml` в режиме записи PSK в `tmpfs`
/// (`/run/rosenpass/<peer_id>.psk`, без вызова внешнего `wg set` / `exchange-command`).
#[must_use]
pub fn render_rosenpass_config(ifname: &str, cfg: &WireguardConfig) -> String {
    let listen_port = cfg.listen_port.saturating_add(1000);
    let mut out = format!(
        "# Auto-generated by rust-firewall (Zero-Shell tmpfs PSK mode)\n\
         public_key = \"/run/firewall-secrets/rosenpass-{ifname}.pk\"\n\
         secret_key = \"/run/firewall-secrets/rosenpass-{ifname}.sk\"\n\
         listen = [\"0.0.0.0:{listen_port}\"]\n\
         verbosity = \"Quiet\"\n"
    );
    for peer in &cfg.peers {
        let Some(rp_id) = peer
            .rosenpass_peer_id
            .as_deref()
            .map(str::trim)
            .filter(|s| {
                !s.is_empty()
                    && s.len() <= 64
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            })
        else {
            continue;
        };
        out.push_str("\n[[peers]]\n");
        out.push_str(&format!(
            "public_key = \"/run/firewall-secrets/rosenpass-peer-{rp_id}.pk\"\n"
        ));
        out.push_str(&format!("key_out = \"/run/rosenpass/{rp_id}.psk\"\n"));
        if let Some(ep) = peer.endpoint.as_deref()
            && let Ok(mut sa) = ep.parse::<SocketAddr>()
        {
            sa.set_port(sa.port().saturating_add(1000));
            out.push_str(&format!("endpoint = \"{sa}\"\n"));
        }
    }
    out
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
    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let c = val(chunk[2])?;
        if idx < 10 {
            // В первых 10 квадриплетах '=' СТРОГО запрещён (иначе хвост ключа остался бы нулевым!)
            let d = val(chunk[3])?;
            out[o] = (a << 2) | (b >> 4);
            out[o + 1] = (b << 4) | (c >> 2);
            out[o + 2] = (c << 6) | d;
            o += 3;
        } else {
            // В последнем квадриплете (индекс 10) chunk[3] == '=' и 2 младших бита `c` обязаны быть 0 (каноничный RFC 4648)
            if chunk[3] != b'=' || (c & 0x03) != 0 {
                return Err(ServiceError::InvalidConfig(
                    "неканоничное дополнение base64 в 32-байтном ключе WireGuard".to_owned(),
                ));
            }
            out[o] = (a << 2) | (b >> 4);
            out[o + 1] = (b << 4) | (c >> 2);
            o += 2;
        }
    }
    if o != 32 {
        return Err(ServiceError::InvalidConfig(
            "декодированная длина ключа WireGuard != 32 байт".to_owned(),
        ));
    }
    Ok(out)
}
