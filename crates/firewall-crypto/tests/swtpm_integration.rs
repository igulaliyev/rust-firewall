//! Интеграционный тест реального TPM 2.0 протокола поверх эмулятора `swtpm` (`tss-esapi`).

#![cfg(feature = "tpm2")]

use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use firewall_crypto::{CryptoError, HardwareSecurityModule, Tpm2Endpoint, Tpm2Hsm};

struct SwtpmGuard {
    child: Child,
    state_dir: std::path::PathBuf,
}

impl Drop for SwtpmGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.state_dir);
    }
}

fn free_swtpm_port_pair() -> Result<(u16, u16), CryptoError> {
    for _ in 0..32 {
        let l_tpm = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| CryptoError::HsmError(format!("bind ephemeral tpm port: {e}")))?;
        let tpm_port = l_tpm
            .local_addr()
            .map_err(|e| CryptoError::HsmError(format!("local_addr: {e}")))?
            .port();
        if let Some(ctrl_port) = tpm_port.checked_add(1)
            && TcpListener::bind(("127.0.0.1", ctrl_port)).is_ok()
        {
            return Ok((tpm_port, ctrl_port));
        }
    }
    Err(CryptoError::HsmError(
        "не удалось подобрать пару смежных TCP-портов для swtpm".to_owned(),
    ))
}

#[test]
fn swtpm_encrypted_session_nv_counter_seal_unseal_and_crypto_shred() -> Result<(), CryptoError> {
    // Проверяем, установлен ли бинарь swtpm на машине
    let has_swtpm = Command::new("swtpm")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !has_swtpm {
        return Err(CryptoError::HsmError(
            "swtpm не найден в PATH: установите пакет swtpm".to_owned(),
        ));
    }

    let (tpm_port, ctrl_port) = free_swtpm_port_pair()?;
    let state_dir = std::env::temp_dir().join(format!("fw-swtpm-test-{tpm_port}"));
    let _ = std::fs::remove_dir_all(&state_dir);
    std::fs::create_dir_all(&state_dir)
        .map_err(|e| CryptoError::HsmError(format!("create swtpm dir: {e}")))?;

    let child = Command::new("swtpm")
        .args([
            "socket",
            "--tpm2",
            "--tpmstate",
            &format!("dir={}", state_dir.display()),
            "--server",
            &format!("type=tcp,port={tpm_port}"),
            "--ctrl",
            &format!("type=tcp,port={ctrl_port}"),
            "--flags",
            "startup-clear",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| CryptoError::HsmError(format!("spawn swtpm: {e}")))?;

    let _guard = SwtpmGuard {
        child,
        state_dir: state_dir.clone(),
    };

    // Ждём открытия TCP-порта эмулятора (до 3 с)
    let mut ready = false;
    for _ in 0..30 {
        if std::net::TcpStream::connect(("127.0.0.1", tpm_port)).is_ok() {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    if !ready {
        return Err(CryptoError::HsmError(
            "swtpm не поднял TCP порт вовремя".to_owned(),
        ));
    }

    let mut hsm = Tpm2Hsm::connect(&Tpm2Endpoint::Swtpm {
        host: "127.0.0.1".to_owned(),
        port: tpm_port,
    })?;

    // 1. Монотонный NV-счётчик (0x01800010)
    let nv_idx = 0x0180_0010u32;
    let c1 = hsm.read_or_init_nv_counter(nv_idx)?;
    let c2 = hsm.increment_nv_counter(nv_idx)?;
    assert_eq!(c2, c1 + 1);

    // 2. Seal & Unseal в шифрованной CFB AES-128 сессии
    let secret = b"luks2-var-master-key-32-bytes!!";
    let mut blob = hsm.seal_secret("var-luks2", secret)?;
    let unsealed = hsm.unseal_secret(&blob)?;
    assert_eq!(unsealed.as_slice(), secret);

    // 3. Crypto-Shred < 2 с без вызова TPM2_Clear (NV-счётчик остаётся читаемым!)
    let t0 = Instant::now();
    hsm.crypto_shred_object(&mut blob)?;
    assert!(t0.elapsed() < Duration::from_secs(2));
    assert!(hsm.unseal_secret(&blob).is_err());

    let c3 = hsm.read_or_init_nv_counter(nv_idx)?;
    assert_eq!(c3, c2);
    Ok(())
}
