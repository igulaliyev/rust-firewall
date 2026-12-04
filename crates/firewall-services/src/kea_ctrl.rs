//! Типизированный JSON-RPC клиент `Kea DHCPv4/v6` (`/run/kea/kea4-ctrl-socket`, `Zero-Shell`):
//! двухфазное `config-test` -> `config-set`, лимиты против `DHCP Starvation` и чтение живых аренд (`Option 55`).

use std::io::{Read as _, Write as _};
use std::net::IpAddr;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::ServiceError;

const MAX_KEA_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhcpLeaseRecord {
    pub ip_address: IpAddr,
    pub hw_address: String,
    pub hostname: String,
    pub subnet_id: u32,
    pub valid_lft_sec: u32,
    pub option55_fingerprint: Option<String>,
}

/// Генерирует защищённый JSON-фрагмент `Kea DHCPv4` с `limits` hook (против `DHCP Starvation`).
#[must_use]
pub fn build_kea4_hardening_limits(
    max_packets_per_client_per_sec: u32,
    max_leases_per_subnet: u32,
) -> Value {
    json!({
        "hooks-libraries": [
            {
                "library": "/usr/lib/x86_64-linux-gnu/kea/hooks/libdhcp_limits.so",
                "parameters": {
                    "rate-limit": format!("{max_packets_per_client_per_sec} packets per 1 second"),
                    "address-limit": max_leases_per_subnet
                }
            }
        ],
        "match-client-id": true,
        "authoritative": true
    })
}

/// Клиент контрольного UNIX-сокета `Kea DHCP`.
pub struct KeaControlClient {
    socket_path: PathBuf,
    timeout: Duration,
}

impl KeaControlClient {
    #[must_use]
    pub fn new(socket_path: impl AsRef<Path>) -> Self {
        Self {
            socket_path: socket_path.as_ref().to_path_buf(),
            timeout: Duration::from_secs(5),
        }
    }

    pub fn send_command(
        &self,
        command: &str,
        arguments: Option<Value>,
    ) -> Result<Value, ServiceError> {
        let req = match arguments {
            Some(args) => json!({ "command": command, "arguments": args }),
            None => json!({ "command": command }),
        };
        let body = serde_json::to_vec(&req)
            .map_err(|e| ServiceError::Protocol(format!("ошибка сериализации Kea JSON: {e}")))?;

        let mut stream = UnixStream::connect(&self.socket_path)?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;
        stream.write_all(&body)?;
        stream.flush()?;
        let _ = stream.shutdown(std::net::Shutdown::Write);

        let mut resp_bytes = Vec::new();
        stream
            .take(MAX_KEA_RESPONSE_BYTES as u64)
            .read_to_end(&mut resp_bytes)?;
        let parsed: Value = serde_json::from_slice(&resp_bytes)
            .map_err(|e| ServiceError::Protocol(format!("невалидный JSON от Kea UDS: {e}")))?;
        let result_code = parsed.get("result").and_then(Value::as_i64).unwrap_or(-1);
        if result_code != 0 && result_code != 3 {
            let text = parsed
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or("unknown Kea error");
            return Err(ServiceError::Protocol(format!(
                "Kea '{command}' failed (result={result_code}): {text}"
            )));
        }
        Ok(parsed)
    }

    /// Двухфазное применение конфигурации `config-test` -> `config-set`.
    pub fn apply_config_two_phase(&self, dhcp4_cfg: Value) -> Result<(), ServiceError> {
        let _ = self.send_command("config-test", Some(dhcp4_cfg.clone()))?;
        let _ = self.send_command("config-set", Some(dhcp4_cfg))?;
        Ok(())
    }

    /// Возвращает список активных DHCPv4 аренд (включая `Option 55` для Host Entity Resolution).
    pub fn list_leases4(&self) -> Result<Vec<DhcpLeaseRecord>, ServiceError> {
        let resp = self.send_command("lease4-get-all", None)?;
        let mut out = Vec::new();
        if let Some(leases) = resp
            .get("arguments")
            .and_then(|a| a.get("leases"))
            .and_then(Value::as_array)
        {
            for item in leases {
                let Some(ip_str) = item.get("ip-address").and_then(Value::as_str) else {
                    continue;
                };
                let Ok(ip_address) = ip_str.parse::<IpAddr>() else {
                    continue;
                };
                out.push(DhcpLeaseRecord {
                    ip_address,
                    hw_address: item
                        .get("hw-address")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    hostname: item
                        .get("hostname")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    subnet_id: u32::try_from(
                        item.get("subnet-id").and_then(Value::as_u64).unwrap_or(0),
                    )
                    .unwrap_or(0),
                    valid_lft_sec: u32::try_from(
                        item.get("valid-lft").and_then(Value::as_u64).unwrap_or(0),
                    )
                    .unwrap_or(0),
                    option55_fingerprint: item
                        .get("option55")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                });
            }
        }
        Ok(out)
    }
}
