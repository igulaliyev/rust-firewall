//! Детерминированный генератор hardened-конфигурации OpenSSH (`/run/firewall/sshd/sshd_config`)
//! и отфильтрованного по `RevocationOverlayV1` файла `authorized_keys`.

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;

use firewall_config::{AdminRole, AuthChannel, ManagementAuthConfig, RevocationOverlayV1, SshMode};

use crate::error::AgentError;

/// Генерирует безопасный `sshd_config` для OpenSSH 9.9+/10.x (Debian 13) с гибридным PQ KEX
/// `mlkem768x25519-sha256`, `PerSourcePenalties`, строгими лимитами FIDO2/SK-ключей и
/// принудительным `ForceCommand /usr/bin/firewall-cli --ssh-dispatch` для `_fwcli`.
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

    let require_sk_only =
        !mgmt.ssh.allow_classic_ed25519_pubkey || mgmt.ssh.mode == SshMode::BreakGlassOnly;

    let mut out = String::new();
    out.push_str("# Сгенерировано firewall-agent. Ручное редактирование запрещено.\n");
    for p in ports {
        out.push_str(&format!("Port {p}\n"));
    }
    out.push_str("KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com\n");
    out.push_str("Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com\n");
    out.push_str("MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com\n");
    if require_sk_only {
        out.push_str("PubkeyAcceptedAlgorithms sk-ssh-ed25519@openssh.com\n");
        out.push_str("PubkeyAuthOptions verify-required\n");
    } else {
        out.push_str("PubkeyAcceptedAlgorithms sk-ssh-ed25519@openssh.com,ssh-ed25519\n");
    }
    out.push_str("AuthorizedKeysFile /run/firewall/sshd/authorized_keys\n");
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
    out.push_str("MaxAuthTries 2\n");
    out.push_str("LoginGraceTime 15\n");
    out.push_str("PerSourcePenalties on\n");
    out.push_str("PermitUserEnvironment no\n");
    out.push_str("AllowUsers _fwcli\n");

    if mgmt.ssh.mode == SshMode::Disabled {
        out.push_str("# SSH портал отключён политикой; локальные подключения запрещены.\n");
        out.push_str("DenyUsers *\n");
    } else {
        out.push_str("Match User _fwcli\n");
        out.push_str("    ForceCommand /usr/bin/firewall-cli --ssh-dispatch\n");
        out.push_str("    PermitTTY no\n");
        out.push_str("    AllowStreamLocalForwarding no\n");
        out.push_str("    DisableForwarding yes\n");
    }

    out
}

/// Генерирует `/run/firewall/sshd/authorized_keys`, исключая отозванных субъектов/ключи
/// из `RevocationOverlayV1`, пользователей без канала `AuthChannel::Ssh` и ключи,
/// не удовлетворяющие требованиям `sk-ssh-ed25519@openssh.com` / `BreakGlassOnly`.
#[must_use]
pub fn render_authorized_keys(
    mgmt: &ManagementAuthConfig,
    overlay: &RevocationOverlayV1,
) -> String {
    if mgmt.ssh.mode == SshMode::Disabled {
        return String::new();
    }
    let require_sk_only =
        !mgmt.ssh.allow_classic_ed25519_pubkey || mgmt.ssh.mode == SshMode::BreakGlassOnly;

    let mut out = String::new();
    for user in &mgmt.users {
        if !user.enabled {
            continue;
        }
        if !user.allowed_channels.contains(&AuthChannel::Ssh) {
            continue;
        }
        if overlay.revoked_subjects.iter().any(|s| s == &user.id) {
            continue;
        }
        if mgmt.ssh.mode == SshMode::BreakGlassOnly && user.role != AdminRole::BreakGlass {
            continue;
        }
        if !is_safe_admin_id(&user.id) {
            continue;
        }
        for key in &user.ssh_public_keys {
            let trimmed = key.trim();
            if trimmed.is_empty()
                || trimmed
                    .chars()
                    .any(|c| c == '\n' || c == '\r' || c.is_control())
            {
                continue;
            }
            if overlay.is_key_revoked(trimmed) {
                continue;
            }
            let key_type = trimmed.split_whitespace().next().unwrap_or("");
            if require_sk_only && key_type != "sk-ssh-ed25519@openssh.com" {
                continue;
            }
            if key_type != "sk-ssh-ed25519@openssh.com" && key_type != "ssh-ed25519" {
                continue;
            }
            out.push_str(&format!(
                "restrict,command=\"/usr/bin/firewall-cli --ssh-dispatch\",environment=\"FW_ADMIN_ID={}\" {}\n",
                user.id, trimmed
            ));
        }
    }
    out
}

fn is_safe_admin_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'@'))
}

/// Атомарно синхронизирует `/run/firewall/sshd/{sshd_config,authorized_keys}` без симлинков.
pub fn sync_sshd_runtime_files(
    dir: &Path,
    mgmt: &ManagementAuthConfig,
    overlay: &RevocationOverlayV1,
    dual_bind_port: Option<u16>,
) -> Result<(), AgentError> {
    fs::create_dir_all(dir)?;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o750));

    let cfg_text = render_hardened_sshd_config(mgmt, dual_bind_port);
    let keys_text = render_authorized_keys(mgmt, overlay);

    write_atomic_no_symlink(dir, "sshd_config", cfg_text.as_bytes(), 0o640)?;
    write_atomic_no_symlink(dir, "authorized_keys", keys_text.as_bytes(), 0o640)?;

    let dir_fd = fs::File::open(dir)?;
    dir_fd.sync_all()?;
    Ok(())
}

fn write_atomic_no_symlink(
    dir: &Path,
    file_name: &str,
    content: &[u8],
    mode: u32,
) -> Result<(), AgentError> {
    let target = dir.join(file_name);
    let tmp = dir.join(format!(".{file_name}.tmp"));
    for p in [&tmp, &target] {
        if let Ok(meta) = fs::symlink_metadata(p)
            && meta.file_type().is_symlink()
        {
            return Err(AgentError::SagaState(format!(
                "запрещена запись sshd runtime поверх симлинка {}",
                p.display()
            )));
        }
    }
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(mode)
        .open(&tmp)?;
    f.set_permissions(fs::Permissions::from_mode(mode))?;
    f.write_all(content)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, &target)?;
    Ok(())
}
