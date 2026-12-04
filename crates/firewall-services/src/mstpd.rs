//! Типизированный `Zero-Shell` UDS-клиент для изолированного демона `mstpd` (`/var/run/mstpd.sock`, `IFACE-05`, `L2-05`).
//!
//! Управляет `RSTP (802.1w)`, `bpdu_guard`, `root_guard` (`restrictedrole`), `loop_guard` и `tcn_guard`
//! напрямую по UNIX-сокету без вызова оболочки или внешней CLI-утилиты `mstpctl`.

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use firewall_config::BridgeProfileConfig;

use crate::ServiceError;

/// Максимальная длина ответа `mstpd` по управляющему сокету (64 КиБ).
const MAX_MSTPD_REPLY_BYTES: usize = 64 * 1024;

/// Сформированная команда управления `mstpd` (проверена на отсутствие инъекций).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MstpdCommand {
    pub verb: String,
    pub args: Vec<String>,
}

impl MstpdCommand {
    #[must_use]
    pub fn to_wire_line(&self) -> String {
        if self.args.is_empty() {
            format!("{}\n", self.verb)
        } else {
            format!("{} {}\n", self.verb, self.args.join(" "))
        }
    }
}

fn validate_ifname(name: &str) -> Result<(), ServiceError> {
    if name.is_empty()
        || name.len() > 15
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(ServiceError::InvalidConfig(format!(
            "недопустимое имя интерфейса для mstpd: '{name}'"
        )));
    }
    Ok(())
}

/// Строит детерминированную последовательность Zero-Shell команд `mstpd` для профиля моста `P2`.
pub fn build_mstpd_commands(
    profile: &BridgeProfileConfig,
) -> Result<Vec<MstpdCommand>, ServiceError> {
    validate_ifname(&profile.bridge)?;
    let mut cmds = Vec::new();
    if !profile.stp.enabled {
        return Ok(cmds);
    }

    let mode = match profile.stp.mode.as_str() {
        "rstp" | "mstp" | "stp" => profile.stp.mode.as_str(),
        other => {
            return Err(ServiceError::InvalidConfig(format!(
                "неподдерживаемый режим STP для mstpd: '{other}'"
            )));
        }
    };
    cmds.push(MstpdCommand {
        verb: "addbridge".to_owned(),
        args: vec![profile.bridge.clone()],
    });
    cmds.push(MstpdCommand {
        verb: "setforcevers".to_owned(),
        args: vec![profile.bridge.clone(), mode.to_owned()],
    });

    for port in &profile.ports {
        validate_ifname(&port.name)?;
        cmds.push(MstpdCommand {
            verb: "setportbpduguard".to_owned(),
            args: vec![
                profile.bridge.clone(),
                port.name.clone(),
                if port.bpdu_guard { "yes" } else { "no" }.to_owned(),
            ],
        });
        // `restrictedrole` в IEEE 802.1Q / mstpd реализует `Root Guard` против STP Root Hijack (`L2-05`)
        cmds.push(MstpdCommand {
            verb: "setportrestrrole".to_owned(),
            args: vec![
                profile.bridge.clone(),
                port.name.clone(),
                if port.root_guard { "yes" } else { "no" }.to_owned(),
            ],
        });
        // `restrictedtcn` сдерживает TCN-штормы на клиентских портах
        cmds.push(MstpdCommand {
            verb: "setportrestrtcn".to_owned(),
            args: vec![
                profile.bridge.clone(),
                port.name.clone(),
                if port.bpdu_guard || port.loop_guard {
                    "yes"
                } else {
                    "no"
                }
                .to_owned(),
            ],
        });
    }

    Ok(cmds)
}

/// Типизированный UDS-клиент `mstpd` (`/var/run/mstpd.sock`).
#[derive(Clone, Debug)]
pub struct MstpdControlClient {
    socket_path: PathBuf,
    timeout: Duration,
}

impl MstpdControlClient {
    #[must_use]
    pub fn new(socket_path: impl AsRef<Path>) -> Self {
        Self {
            socket_path: socket_path.as_ref().to_path_buf(),
            timeout: Duration::from_secs(3),
        }
    }

    /// Отправляет одну проверенную команду в `mstpd` по UNIX-сокету.
    pub fn send_command(&self, cmd: &MstpdCommand) -> Result<String, ServiceError> {
        let wire = cmd.to_wire_line();
        if wire.bytes().any(|b| b == b'\r' || b == 0) {
            return Err(ServiceError::Protocol(
                "недопустимые управляющие байты в команде mstpd".to_owned(),
            ));
        }
        let mut stream = UnixStream::connect(&self.socket_path)?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;
        stream.write_all(wire.as_bytes())?;
        stream.flush()?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 || line.len() > MAX_MSTPD_REPLY_BYTES {
            return Err(ServiceError::Protocol(
                "пустой или чрезмерно длинный ответ mstpd".to_owned(),
            ));
        }
        let trimmed = line.trim().to_owned();
        if trimmed.starts_with("ERR") {
            return Err(ServiceError::Protocol(format!("ошибка mstpd: {trimmed}")));
        }
        Ok(trimmed)
    }

    /// Применяет полный профиль `BridgeProfileConfig` к `mstpd`.
    pub fn apply_bridge_profile(
        &self,
        profile: &BridgeProfileConfig,
    ) -> Result<usize, ServiceError> {
        let cmds = build_mstpd_commands(profile)?;
        for cmd in &cmds {
            let _ = self.send_command(cmd)?;
        }
        Ok(cmds.len())
    }
}
