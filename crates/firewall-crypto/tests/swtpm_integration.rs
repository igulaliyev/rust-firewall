//! Интеграционный тест реального TPM 2.0 протокола поверх эмулятора `swtpm` (`tss-esapi`).

#![cfg(all(feature = "tpm2", not(feature = "appliance-release")))]

use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use firewall_crypto::{
    CryptoError, HardwareSecurityModule, NV_INDEX_SHRED_GENERATION, Tpm2Endpoint, Tpm2Hsm,
    wipe_luks2_header_area,
};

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
fn swtpm_encrypted_session_policy_authorize_ek_pin_and_hardware_crypto_shred()
-> Result<(), CryptoError> {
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

    let endpoint = Tpm2Endpoint::Swtpm {
        host: "127.0.0.1".to_owned(),
        port: tpm_port,
    };

    // 0. Проверяем EK pinning: получение EK, отказ на чужой пин, успех на верный пин
    let ek_pin = {
        let hsm0 = Tpm2Hsm::connect(&endpoint)?;
        hsm0.ek_public_sha256()
    };
    assert_ne!(ek_pin, [0u8; 32]);
    let mut bad_pin = ek_pin;
    bad_pin[0] ^= 0xFF;
    assert!(Tpm2Hsm::connect_with_ek_pin(&endpoint, Some(bad_pin)).is_err());

    let mut hsm = Tpm2Hsm::connect_with_ek_pin(&endpoint, Some(ek_pin))?;

    // 1. Монотонный NV-счётчик (0x01800010)
    let nv_idx = 0x0180_0010u32;
    let c1 = hsm.read_or_init_nv_counter(nv_idx)?;
    let c2 = hsm.increment_nv_counter(nv_idx)?;
    assert_eq!(c2, c1 + 1);

    // 2. Seal & Unseal в шифрованной CFB AES-128 сессии с реальным TPM2_PolicyAuthorize
    let secret = b"luks2-var-master-key-32-bytes!!";
    let mut blob = hsm.seal_secret("var-luks2", secret)?;
    assert_ne!(blob.policy_digest, [0u8; 32]);
    let disk_copy = blob.clone();

    let unsealed = hsm.unseal_secret(&blob)?;
    assert_eq!(unsealed.as_slice(), secret);

    let gen_before = hsm.read_or_init_nv_counter(NV_INDEX_SHRED_GENERATION)?;

    // 3. Аппаратный Crypto-Shred < 2 с без TPM2_Clear: уничтожает персистентные ключи в NVRAM TPM!
    let t0 = Instant::now();
    hsm.crypto_shred_object(&mut blob)?;
    assert!(t0.elapsed() < Duration::from_secs(2));

    let gen_after = hsm.read_or_init_nv_counter(NV_INDEX_SHRED_GENERATION)?;
    assert_eq!(gen_after, gen_before + 1);

    // И обнулённый блоб, и сохранённая злоумышленником копия с диска (disk_copy) НЕ распечатываются!
    assert!(hsm.unseal_secret(&blob).is_err());
    assert!(hsm.unseal_secret(&disk_copy).is_err());

    // Даже если злоумышленник подправит поле shred_generation в disk_copy на новое поколение,
    // сам TPM аппаратно отклонит TPM2_Load / PolicyAuthorize из-за уничтоженного 0x8100_0002!
    let mut forged_copy = disk_copy;
    forged_copy.shred_generation = gen_after;
    assert!(hsm.unseal_secret(&forged_copy).is_err());

    // 4. После Crypto-Shred новые секреты успешно запечатываются, а NV-счётчики (без TPM2_Clear) живы!
    let post_shred_blob = hsm.seal_secret("post-rma-key", b"fresh-post-rma-secret")?;
    let post_unsealed = hsm.unseal_secret(&post_shred_blob)?;
    assert_eq!(post_unsealed.as_slice(), b"fresh-post-rma-secret");

    // 5. Имитация модификации Secure Boot (PCR 7 extend): распечатывание ДОЛЖНО отказать аппаратно!
    // Даже подделка `approved_pcr7_sha256` на диске не поможет, т.к. подпись `policy_signature_marshall`
    // не пройдёт `TPM2_VerifySignature` / `TPM2_PolicyAuthorize`.
    hsm.extend_pcr7_for_testing(b"evil-bootloader-stage")?;
    assert!(hsm.unseal_secret(&post_shred_blob).is_err());
    let mut forged_pcr_blob = post_shred_blob.clone();
    forged_pcr_blob.approved_pcr7_sha256[0] ^= 0xAA;
    assert!(hsm.unseal_secret(&forged_pcr_blob).is_err());

    // 6. Проверяем Zero-Shell перезапись области заголовка LUKS2 (1 МиБ mock-файла)
    let mock_luks = state_dir.join("mock_luks2.img");
    let mut initial_img = vec![0x42u8; 1024 * 1024];
    initial_img[..8].copy_from_slice(b"LUKS\xba\xbe\x00\x02");
    std::fs::write(&mock_luks, &initial_img)
        .map_err(|e| CryptoError::HsmError(format!("write mock luks2: {e}")))?;
    wipe_luks2_header_area(&mock_luks)?;
    let after_img = std::fs::read(&mock_luks)
        .map_err(|e| CryptoError::HsmError(format!("read mock luks2: {e}")))?;
    assert!(after_img[..4096].iter().all(|&b| b == 0));
    assert_ne!(&after_img[4096..8192], &initial_img[4096..8192]);

    let c3 = hsm.read_or_init_nv_counter(nv_idx)?;
    assert_eq!(c3, c2);
    Ok(())
}
