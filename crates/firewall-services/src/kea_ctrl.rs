//! Типизированный JSON-RPC клиент `Kea DHCPv4/v6` (`/run/kea/kea4-ctrl-socket`, `Zero-Shell`):
//! двухфазное `config-test` -> `config-set`, лимиты против `DHCP Starvation` и чтение живых аренд (`Option 55`).

use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use firewall_config::DhcpServerConfig;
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

/// Строит полную декларативную конфигурацию локального сервера `Kea DHCPv4` (`Dhcp4`)
/// с защитными лимитами `libdhcp_limits.so`, пулами и статическими резервациями.
#[must_use]
pub fn build_kea_dhcp4_server_config(cfg: &DhcpServerConfig) -> Value {
    let mut ifaces: Vec<String> = cfg.subnets4.iter().map(|s| s.interface.clone()).collect();
    ifaces.sort();
    ifaces.dedup();

    let subnets: Vec<Value> = cfg
        .subnets4
        .iter()
        .map(|s| {
            let mut options = Vec::new();
            if let Some(gw) = s.gateway {
                options.push(json!({ "name": "routers", "data": gw.to_string() }));
            }
            if !s.dns_servers.is_empty() {
                let dns_csv: Vec<String> = s.dns_servers.iter().map(ToString::to_string).collect();
                options.push(json!({
                    "name": "domain-name-servers",
                    "data": dns_csv.join(", ")
                }));
            }
            if let Some(ref dom) = s.domain_name
                && !dom.trim().is_empty()
            {
                options.push(json!({ "name": "domain-name", "data": dom.trim() }));
            }
            let reservations: Vec<Value> = s
                .reservations
                .iter()
                .map(|r| {
                    let mut obj = json!({
                        "hw-address": r.mac,
                        "ip-address": r.ip.to_string(),
                    });
                    if let Some(ref hn) = r.hostname
                        && !hn.trim().is_empty()
                        && let Some(map) = obj.as_object_mut()
                    {
                        map.insert("hostname".to_owned(), Value::String(hn.trim().to_owned()));
                    }
                    obj
                })
                .collect();
            json!({
                "id": s.id,
                "interface": s.interface,
                "subnet": s.subnet.to_string(),
                "valid-lifetime": s.valid_lifetime_sec,
                "pools": [{ "pool": format!("{} - {}", s.pool_start, s.pool_end) }],
                "option-data": options,
                "reservations": reservations,
            })
        })
        .collect();

    json!({
        "Dhcp4": {
            "interfaces-config": { "interfaces": ifaces },
            "control-socket": {
                "socket-type": "unix",
                "socket-name": "/run/kea/kea4-ctrl-socket"
            },
            "lease-database": {
                "type": "memfile",
                "persist": true,
                "name": "/var/lib/kea/dhcp4.leases"
            },
            "authoritative": cfg.authoritative,
            "match-client-id": true,
            "hooks-libraries": [
                {
                    "library": "/usr/lib/x86_64-linux-gnu/kea/hooks/libdhcp_limits.so",
                    "parameters": {
                        "rate-limit": format!("{} packets per 1 second", cfg.max_packets_per_client_per_sec.max(1)),
                        "address-limit": cfg.max_leases_per_subnet.max(1)
                    }
                }
            ],
            "subnet4": subnets
        }
    })
}

/// Строит полную декларативную конфигурацию локального сервера `Kea DHCPv6` (`Dhcp6`).
#[must_use]
pub fn build_kea_dhcp6_server_config(cfg: &DhcpServerConfig) -> Value {
    let mut ifaces: Vec<String> = cfg.subnets6.iter().map(|s| s.interface.clone()).collect();
    ifaces.sort();
    ifaces.dedup();

    let subnets: Vec<Value> = cfg
        .subnets6
        .iter()
        .map(|s| {
            let mut options = Vec::new();
            if !s.dns_servers.is_empty() {
                let dns_csv: Vec<String> = s.dns_servers.iter().map(ToString::to_string).collect();
                options.push(json!({
                    "name": "dns-servers",
                    "data": dns_csv.join(", ")
                }));
            }
            let reservations: Vec<Value> = s
                .reservations
                .iter()
                .map(|r| {
                    let key_field =
                        if r.duid_or_mac.len() == 17 && r.duid_or_mac.matches(':').count() == 5 {
                            "hw-address"
                        } else {
                            "duid"
                        };
                    let mut obj = json!({
                        key_field: r.duid_or_mac,
                        "ip-addresses": [r.ip.to_string()],
                    });
                    if let Some(ref hn) = r.hostname
                        && !hn.trim().is_empty()
                        && let Some(map) = obj.as_object_mut()
                    {
                        map.insert("hostname".to_owned(), Value::String(hn.trim().to_owned()));
                    }
                    obj
                })
                .collect();
            json!({
                "id": s.id,
                "interface": s.interface,
                "subnet": s.subnet.to_string(),
                "valid-lifetime": s.valid_lifetime_sec,
                "pools": [{ "pool": format!("{} - {}", s.pool_start, s.pool_end) }],
                "option-data": options,
                "reservations": reservations,
            })
        })
        .collect();

    json!({
        "Dhcp6": {
            "interfaces-config": { "interfaces": ifaces },
            "control-socket": {
                "socket-type": "unix",
                "socket-name": "/run/kea/kea6-ctrl-socket"
            },
            "lease-database": {
                "type": "memfile",
                "persist": true,
                "name": "/var/lib/kea/dhcp6.leases"
            },
            "subnet6": subnets
        }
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

    /// Возвращает список активных DHCPv6 аренд (`lease6-get-all`).
    pub fn list_leases6(&self) -> Result<Vec<DhcpLeaseRecord>, ServiceError> {
        let resp = self.send_command("lease6-get-all", None)?;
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
                let hw_or_duid = item
                    .get("hw-address")
                    .and_then(Value::as_str)
                    .or_else(|| item.get("duid").and_then(Value::as_str))
                    .unwrap_or_default()
                    .to_owned();
                out.push(DhcpLeaseRecord {
                    ip_address,
                    hw_address: hw_or_duid,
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
                    option55_fingerprint: None,
                });
            }
        }
        Ok(out)
    }

    /// Немедленно удаляет активную DHCPv4 аренду по IP (`lease4-del`).
    pub fn delete_lease4(&self, ip: Ipv4Addr) -> Result<(), ServiceError> {
        let _ = self.send_command("lease4-del", Some(json!({ "ip-address": ip.to_string() })))?;
        Ok(())
    }

    /// Немедленно удаляет активную DHCPv6 аренду по IP (`lease6-del`).
    pub fn delete_lease6(&self, ip: Ipv6Addr) -> Result<(), ServiceError> {
        let _ = self.send_command("lease6-del", Some(json!({ "ip-address": ip.to_string() })))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;

    use firewall_config::{
        DhcpServerConfig, Dhcpv4ReservationConfig, Dhcpv4SubnetConfig, Dhcpv6SubnetConfig,
    };

    use super::*;

    #[test]
    fn builds_kea_dhcp4_dhcp6_configs_and_handles_lease6_and_delete_over_uds() {
        let cfg = DhcpServerConfig {
            enabled: true,
            authoritative: true,
            max_packets_per_client_per_sec: 12,
            max_leases_per_subnet: 2048,
            subnets4: vec![Dhcpv4SubnetConfig {
                id: 1,
                interface: "lan0".to_owned(),
                subnet: "10.0.10.0/24".parse().unwrap_or_else(|e| panic!("{e}")),
                pool_start: Ipv4Addr::new(10, 0, 10, 100),
                pool_end: Ipv4Addr::new(10, 0, 10, 200),
                gateway: Some(Ipv4Addr::new(10, 0, 10, 1)),
                dns_servers: vec![Ipv4Addr::new(10, 0, 10, 1)],
                domain_name: Some("lan.local".to_owned()),
                valid_lifetime_sec: 3600,
                reservations: vec![Dhcpv4ReservationConfig {
                    mac: "aa:bb:cc:dd:ee:01".to_owned(),
                    ip: Ipv4Addr::new(10, 0, 10, 50),
                    hostname: Some("printer".to_owned()),
                }],
            }],
            subnets6: vec![Dhcpv6SubnetConfig {
                id: 2,
                interface: "lan0".to_owned(),
                subnet: "fd00:10::/64".parse().unwrap_or_else(|e| panic!("{e}")),
                pool_start: "fd00:10::100".parse().unwrap_or_else(|e| panic!("{e}")),
                pool_end: "fd00:10::200".parse().unwrap_or_else(|e| panic!("{e}")),
                dns_servers: vec!["fd00:10::1".parse().unwrap_or_else(|e| panic!("{e}"))],
                valid_lifetime_sec: 3600,
                reservations: vec![],
            }],
        };
        let v4 = build_kea_dhcp4_server_config(&cfg);
        assert_eq!(v4["Dhcp4"]["subnet4"][0]["id"], 1);
        assert_eq!(
            v4["Dhcp4"]["subnet4"][0]["pools"][0]["pool"],
            "10.0.10.100 - 10.0.10.200"
        );
        let v6 = build_kea_dhcp6_server_config(&cfg);
        assert_eq!(v6["Dhcp6"]["subnet6"][0]["id"], 2);

        // Mock Kea UDS server handling lease6-get-all and lease4-del
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let sock_path = dir.path().join("kea-mock.sock");
        let listener = UnixListener::bind(&sock_path).unwrap_or_else(|e| panic!("{e}"));
        let handle = std::thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut req_bytes = Vec::new();
                    let _ = stream.read_to_end(&mut req_bytes);
                    let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
                    let cmd = req.get("command").and_then(Value::as_str).unwrap_or("");
                    let reply = if cmd == "lease6-get-all" {
                        json!({
                            "result": 0,
                            "arguments": {
                                "leases": [{
                                    "ip-address": "fd00:10::105",
                                    "duid": "00:01:00:01:ab:cd:ef:01",
                                    "hostname": "workstation6",
                                    "subnet-id": 2,
                                    "valid-lft": 1800
                                }]
                            }
                        })
                    } else if cmd == "lease4-del" {
                        json!({ "result": 0, "text": "IPv4 lease deleted." })
                    } else {
                        json!({ "result": 1, "text": "unexpected command" })
                    };
                    let _ = stream.write_all(&serde_json::to_vec(&reply).unwrap_or_default());
                }
            }
        });
        let client = KeaControlClient::new(&sock_path);
        let leases6 = client.list_leases6().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(leases6.len(), 1);
        assert_eq!(leases6[0].hostname, "workstation6");
        assert_eq!(leases6[0].hw_address, "00:01:00:01:ab:cd:ef:01");
        client
            .delete_lease4(Ipv4Addr::new(10, 0, 10, 120))
            .unwrap_or_else(|e| panic!("{e}"));
        let _ = handle.join();
    }
}
