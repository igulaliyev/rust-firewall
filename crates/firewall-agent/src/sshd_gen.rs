//! Детерминированный генератор hardened-конфигурации OpenSSH (`/run/firewall/ssh/sshd_config`).

use firewall_config::{ManagementAuthConfig, SshMode};

/// Генерирует безопасный `sshd_config` с гибридным PQ KEX `mlkem768x25519-sha256` и
/// принудительным `ForceCommand /usr/bin/firewall-cli --ssh-dispatch` для ролевой учётной записи `_fwcli`.
#[must_use]
pub fn render_hardened_sshd_config(
    mgmt: &ManagementAuthConfig,
    dual_bind_port: Option<u16>,
) -> String {
    let mut ports = vec![mgmt.ssh.port];
    if let Some(extra) = dual_bind_port
        && extra != mgmt.ssh.port
    {
        ports.push(extra);
    }

    let mut out = String::new();
    out.push_str("# Сгенерировано firewall-agent. Ручное редактирование запрещено.\n");
    for p in ports {
        out.push_str(&format!("Port {p}\n"));
    }
    out.push_str("Protocol 2\n");
    out.push_str("KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com\n");
    out.push_str("Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com\n");
    out.push_str("MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com\n");
    out.push_str("PubkeyAcceptedAlgorithms ssh-ed25519,sk-ssh-ed25519@openssh.com\n");
    out.push_str("PasswordAuthentication no\n");
    out.push_str("KbdInteractiveAuthentication no\n");
    out.push_str("PermitRootLogin no\n");
    out.push_str("PermitEmptyPasswords no\n");
    out.push_str("AllowTcpForwarding no\n");
    out.push_str("AllowAgentForwarding no\n");
    out.push_str("PermitTunnel no\n");
    out.push_str("X11Forwarding no\n");
    out.push_str("ClientAliveInterval 300\n");
    out.push_str("ClientAliveCountMax 2\n");
    out.push_str("MaxAuthTries 3\n");
    out.push_str("AllowUsers _fwcli\n");

    if mgmt.ssh.mode == SshMode::Disabled {
        out.push_str("# SSH портал отключён политикой; локальные подключения запрещены.\n");
        out.push_str("DenyUsers *\n");
    } else {
        out.push_str("Match User _fwcli\n");
        out.push_str("    ForceCommand /usr/bin/firewall-cli --ssh-dispatch\n");
        out.push_str("    PermitTTY no\n");
    }

    out
}
