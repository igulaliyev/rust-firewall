//! Аутентифицированный протокол эксклюзивного лизинга `Witness` (`HA-01..07`):
//! гарантирует, что при разрыве sync-линка между Active и Standby не более ОДНОГО узла
//! получает `witness_grants_lease = true` (полностью исключает `(true, true)` split-brain).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::hmac;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};

/// Разделитель домена для HMAC-SHA256 подписи запросов и ответов Witness Lease.
pub const WITNESS_MAC_DOMAIN: &[u8] = b"rust-firewall:ha-witness-v1";
/// Максимальный допуск расхождения часов между узлом и Witness (сек).
pub const WITNESS_MAX_CLOCK_SKEW_SECS: u64 = 120;
/// Максимальный размер JSON-строки протокола Witness.
pub const MAX_WITNESS_FRAME_BYTES: usize = 4096;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WitnessLeaseRequest {
    pub cluster_id: String,
    pub node_id: String,
    pub is_currently_active: bool,
    pub timestamp_unix: u64,
    pub lease_ttl_secs: u64,
    pub mac_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WitnessLeaseResponse {
    pub ok: bool,
    pub granted: bool,
    pub holder_node_id: Option<String>,
    pub expires_at_unix: u64,
    pub timestamp_unix: u64,
    pub mac_hex: String,
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn compute_req_mac(
    psk: &[u8; 32],
    cluster_id: &str,
    node_id: &str,
    is_currently_active: bool,
    timestamp_unix: u64,
    lease_ttl_secs: u64,
) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, psk);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(WITNESS_MAC_DOMAIN);
    ctx.update(b":req:");
    ctx.update(cluster_id.as_bytes());
    ctx.update(b"|");
    ctx.update(node_id.as_bytes());
    ctx.update(b"|");
    ctx.update(&[u8::from(is_currently_active)]);
    ctx.update(&timestamp_unix.to_be_bytes());
    ctx.update(&lease_ttl_secs.to_be_bytes());
    hex::encode(ctx.sign().as_ref())
}

fn verify_req_mac(psk: &[u8; 32], req: &WitnessLeaseRequest) -> bool {
    let Ok(provided) = hex::decode(req.mac_hex.trim()) else {
        return false;
    };
    let key = hmac::Key::new(hmac::HMAC_SHA256, psk);
    let mut msg = Vec::with_capacity(128);
    msg.extend_from_slice(WITNESS_MAC_DOMAIN);
    msg.extend_from_slice(b":req:");
    msg.extend_from_slice(req.cluster_id.as_bytes());
    msg.push(b'|');
    msg.extend_from_slice(req.node_id.as_bytes());
    msg.push(b'|');
    msg.push(u8::from(req.is_currently_active));
    msg.extend_from_slice(&req.timestamp_unix.to_be_bytes());
    msg.extend_from_slice(&req.lease_ttl_secs.to_be_bytes());
    hmac::verify(&key, &msg, &provided).is_ok()
}

fn compute_resp_mac(
    psk: &[u8; 32],
    cluster_id: &str,
    ok: bool,
    granted: bool,
    holder_node_id: Option<&str>,
    expires_at_unix: u64,
    timestamp_unix: u64,
) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, psk);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(WITNESS_MAC_DOMAIN);
    ctx.update(b":resp:");
    ctx.update(cluster_id.as_bytes());
    ctx.update(b"|");
    ctx.update(&[u8::from(ok), u8::from(granted)]);
    ctx.update(holder_node_id.unwrap_or("").as_bytes());
    ctx.update(&expires_at_unix.to_be_bytes());
    ctx.update(&timestamp_unix.to_be_bytes());
    hex::encode(ctx.sign().as_ref())
}

fn verify_resp_mac(psk: &[u8; 32], cluster_id: &str, resp: &WitnessLeaseResponse) -> bool {
    let Ok(provided) = hex::decode(resp.mac_hex.trim()) else {
        return false;
    };
    let key = hmac::Key::new(hmac::HMAC_SHA256, psk);
    let mut msg = Vec::with_capacity(128);
    msg.extend_from_slice(WITNESS_MAC_DOMAIN);
    msg.extend_from_slice(b":resp:");
    msg.extend_from_slice(cluster_id.as_bytes());
    msg.push(b'|');
    msg.push(u8::from(resp.ok));
    msg.push(u8::from(resp.granted));
    msg.extend_from_slice(resp.holder_node_id.as_deref().unwrap_or("").as_bytes());
    msg.extend_from_slice(&resp.expires_at_unix.to_be_bytes());
    msg.extend_from_slice(&resp.timestamp_unix.to_be_bytes());
    hmac::verify(&key, &msg, &provided).is_ok()
}

#[derive(Clone, Debug)]
struct ClusterLease {
    holder_node_id: String,
    expires_at_unix: u64,
}

/// Эксклюзивный сервер кворума `Witness` (выдаёт временный lease строго ОДНОМУ `node_id` на кластер).
#[derive(Clone)]
pub struct WitnessLeaseServer {
    psk: [u8; 32],
    leases: Arc<Mutex<BTreeMap<String, ClusterLease>>>,
}

impl WitnessLeaseServer {
    #[must_use]
    pub fn new(psk: [u8; 32]) -> Self {
        Self {
            psk,
            leases: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// Атомарно обрабатывает один запрос на lease с проверкой HMAC-SHA256 и окна времени.
    #[must_use]
    pub fn handle_request(&self, req: &WitnessLeaseRequest, now_unix: u64) -> WitnessLeaseResponse {
        if req.cluster_id.is_empty()
            || req.node_id.is_empty()
            || req.timestamp_unix.abs_diff(now_unix) > WITNESS_MAX_CLOCK_SKEW_SECS
            || !verify_req_mac(&self.psk, req)
        {
            return WitnessLeaseResponse {
                ok: false,
                granted: false,
                holder_node_id: None,
                expires_at_unix: 0,
                timestamp_unix: now_unix,
                mac_hex: compute_resp_mac(
                    &self.psk,
                    &req.cluster_id,
                    false,
                    false,
                    None,
                    0,
                    now_unix,
                ),
            };
        }

        let ttl = req.lease_ttl_secs.clamp(3, 60);
        let mut guard = self
            .leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (granted, holder, expires) = match guard.get(&req.cluster_id).cloned() {
            Some(cur) if cur.expires_at_unix > now_unix && cur.holder_node_id != req.node_id => {
                // Другой узел удерживает действующий lease -> строго ОТКАЗ (защита от split-brain!)
                (false, cur.holder_node_id, cur.expires_at_unix)
            }
            _ => {
                // Свободно, истекло или продление текущим владельцем -> выдаём/продлеваем эксклюзивный lease
                let exp = now_unix.saturating_add(ttl);
                guard.insert(
                    req.cluster_id.clone(),
                    ClusterLease {
                        holder_node_id: req.node_id.clone(),
                        expires_at_unix: exp,
                    },
                );
                (true, req.node_id.clone(), exp)
            }
        };

        WitnessLeaseResponse {
            ok: true,
            granted,
            holder_node_id: Some(holder.clone()),
            expires_at_unix: expires,
            timestamp_unix: now_unix,
            mac_hex: compute_resp_mac(
                &self.psk,
                &req.cluster_id,
                true,
                granted,
                Some(&holder),
                expires,
                now_unix,
            ),
        }
    }

    /// Запускает асинхронный TCP-слушатель Witness Lease.
    pub async fn serve(&self, listener: TcpListener) -> std::io::Result<()> {
        loop {
            let (stream, _) = listener.accept().await?;
            let server = self.clone();
            tokio::spawn(async move {
                let (rd, mut wr) = stream.into_split();
                let mut reader = BufReader::new(rd);
                let mut line = String::new();
                if tokio::time::timeout(Duration::from_millis(800), reader.read_line(&mut line))
                    .await
                    .is_ok_and(|r| {
                        r.is_ok() && !line.is_empty() && line.len() <= MAX_WITNESS_FRAME_BYTES
                    })
                    && let Ok(req) = serde_json::from_str::<WitnessLeaseRequest>(line.trim())
                {
                    let resp = server.handle_request(&req, now_unix_secs());
                    if let Ok(mut out) = serde_json::to_string(&resp) {
                        out.push('\n');
                        let _ = tokio::time::timeout(
                            Duration::from_millis(800),
                            wr.write_all(out.as_bytes()),
                        )
                        .await;
                    }
                }
            });
        }
    }
}

/// Клиентский запрос к `WitnessLeaseServer`: возвращает `(witness_reachable, witness_grants_lease)`.
/// - При `peer_configured == false` (standalone): `(true, true)`.
/// - При `peer_configured == true` и `witness_addr == None` или отсутствии PSK: строго `(false, false)` (fail-closed!).
/// - При ответе Witness: `(true, true)` ТОЛЬКО владельцу эксклюзивного lease, `(true, false)` — второму узлу!
pub async fn probe_witness_lease(
    peer_configured: bool,
    witness_addr: Option<SocketAddr>,
    cluster_id: &str,
    node_id: &str,
    is_currently_active: bool,
    lease_ttl_secs: u64,
    psk: Option<&[u8; 32]>,
) -> (bool, bool) {
    if !peer_configured {
        return (true, true);
    }
    let (Some(target), Some(key)) = (witness_addr, psk) else {
        return (false, false);
    };
    let now = now_unix_secs();
    let ttl = lease_ttl_secs.clamp(3, 60);
    let req = WitnessLeaseRequest {
        cluster_id: cluster_id.to_owned(),
        node_id: node_id.to_owned(),
        is_currently_active,
        timestamp_unix: now,
        lease_ttl_secs: ttl,
        mac_hex: compute_req_mac(key, cluster_id, node_id, is_currently_active, now, ttl),
    };
    let Ok(mut payload) = serde_json::to_string(&req) else {
        return (false, false);
    };
    payload.push('\n');

    let Ok(Ok(stream)) =
        tokio::time::timeout(Duration::from_millis(800), TcpStream::connect(target)).await
    else {
        return (false, false);
    };
    let (rd, mut wr) = stream.into_split();
    if tokio::time::timeout(Duration::from_millis(800), wr.write_all(payload.as_bytes()))
        .await
        .is_err()
    {
        return (false, false);
    }
    let _ = wr.flush().await;
    let mut reader = BufReader::new(rd);
    let mut resp_line = String::new();
    let Ok(Ok(n)) =
        tokio::time::timeout(Duration::from_millis(800), reader.read_line(&mut resp_line)).await
    else {
        return (false, false);
    };
    if n == 0 || n > MAX_WITNESS_FRAME_BYTES {
        return (false, false);
    }
    let Ok(resp) = serde_json::from_str::<WitnessLeaseResponse>(resp_line.trim()) else {
        return (false, false);
    };
    if !resp.ok
        || resp.timestamp_unix.abs_diff(now_unix_secs()) > WITNESS_MAX_CLOCK_SKEW_SECS
        || !verify_resp_mac(key, cluster_id, &resp)
    {
        return (false, false);
    }
    let holds_lease = resp.granted && resp.holder_node_id.as_deref() == Some(node_id);
    (true, holds_lease)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn exclusive_witness_lease_prevents_split_brain_active_active() {
        let psk = [0x42u8; 32];
        let server = WitnessLeaseServer::new(psk);
        let listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) => panic!("bind witness: {e}"),
        };
        let addr = match listener.local_addr() {
            Ok(a) => a,
            Err(e) => panic!("local_addr: {e}"),
        };
        let srv = server.clone();
        let handle = tokio::spawn(async move {
            let _ = srv.serve(listener).await;
        });

        // Узел A получает эксклюзивный lease -> (true, true)
        let (reach_a, grant_a) =
            probe_witness_lease(true, Some(addr), "cl-ha", "node-a", true, 5, Some(&psk)).await;
        assert_eq!((reach_a, grant_a), (true, true));

        // При разрыве sync-линка узел B видит Witness, но НЕ получает lease -> (true, false)!
        let (reach_b, grant_b) =
            probe_witness_lease(true, Some(addr), "cl-ha", "node-b", false, 5, Some(&psk)).await;
        assert_eq!((reach_b, grant_b), (true, false));

        // Без сконфигурированного Witness при наличии пира -> строго (false, false) (FencedStandby)!
        let (reach_none, grant_none) =
            probe_witness_lease(true, None, "cl-ha", "node-b", false, 5, Some(&psk)).await;
        assert_eq!((reach_none, grant_none), (false, false));

        // Поддельный PSK отклоняется
        let bad_psk = [0x99u8; 32];
        let (reach_bad, grant_bad) =
            probe_witness_lease(true, Some(addr), "cl-ha", "node-a", true, 5, Some(&bad_psk)).await;
        assert_eq!((reach_bad, grant_bad), (false, false));

        handle.abort();
    }
}
