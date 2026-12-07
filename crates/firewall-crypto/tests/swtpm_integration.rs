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
    // и отказ на не-LUKS2 файле без повреждения данных
    let non_luks = state_dir.join("not_luks.img");
    let non_luks_bytes = b"EXT4-OR-ESP-DATA-MUST-NOT-BE-WIPED".to_vec();
    std::fs::write(&non_luks, &non_luks_bytes)
        .map_err(|e| CryptoError::HsmError(format!("write non-luks: {e}")))?;
    assert!(wipe_luks2_header_area(&non_luks).is_err());
    assert_eq!(
        std::fs::read(&non_luks)
            .map_err(|e| CryptoError::HsmError(format!("read non-luks: {e}")))?,
        non_luks_bytes
    );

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
    drop(hsm);

    // 7. Повторное подключение при изменённом PCR 7 обязано отклонить 0x8100_0003 из-за несовпадения auth_policy!
    assert!(Tpm2Hsm::connect_with_ek_pin(&endpoint, Some(ek_pin)).is_err());

    // 8. Подмена 0x8100_0003 ключом с user_with_auth = true (обход PCR 7) обязана отклоняться в TPM2_ReadPublic!
    {
        use std::str::FromStr as _;
        use tss_esapi::Context;
        use tss_esapi::attributes::ObjectAttributesBuilder;
        use tss_esapi::handles::{ObjectHandle, PersistentTpmHandle, TpmHandle};
        use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
        use tss_esapi::interface_types::dynamic_handles::Persistent;
        use tss_esapi::interface_types::ecc::EccCurve;
        use tss_esapi::interface_types::resource_handles::{Hierarchy, Provision};
        use tss_esapi::structures::{
            EccPoint, EccScheme, HashScheme, PublicBuilder, PublicEccParametersBuilder,
            SymmetricDefinitionObject,
        };
        use tss_esapi::tcti_ldr::{NetworkTPMConfig, TctiNameConf};

        let spec = format!("host=127.0.0.1,port={tpm_port}");
        let tcti = TctiNameConf::Swtpm(
            NetworkTPMConfig::from_str(&spec)
                .map_err(|e| CryptoError::HsmError(format!("raw swtpm tcti: {e}")))?,
        );
        let mut raw_ctx = Context::new(tcti)
            .map_err(|e| CryptoError::HsmError(format!("raw Context::new: {e}")))?;
        let ptpm = PersistentTpmHandle::new(firewall_crypto::PERSISTENT_POLICY_AUTH_KEY)
            .map_err(|e| CryptoError::HsmError(format!("ptpm: {e}")))?;
        if let Ok(existing) = raw_ctx.tr_from_tpm_public(TpmHandle::Persistent(ptpm)) {
            let _ = raw_ctx.execute_with_nullauth_session(|c| {
                c.evict_control(Provision::Owner, existing, Persistent::Persistent(ptpm))
            });
        }
        let srk_attrs = ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_sensitive_data_origin(true)
            .with_user_with_auth(true)
            .with_no_da(true)
            .with_restricted(true)
            .with_decrypt(true)
            .build()
            .map_err(|e| CryptoError::HsmError(format!("srk attrs: {e}")))?;
        let srk_params = PublicEccParametersBuilder::new_restricted_decryption_key(
            SymmetricDefinitionObject::AES_128_CFB,
            EccCurve::NistP256,
        )
        .build()
        .map_err(|e| CryptoError::HsmError(format!("srk params: {e}")))?;
        let srk_pub = PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Ecc)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(srk_attrs)
            .with_ecc_parameters(srk_params)
            .with_ecc_unique_identifier(EccPoint::default())
            .build()
            .map_err(|e| CryptoError::HsmError(format!("srk pub: {e}")))?;
        let srk = raw_ctx
            .execute_with_nullauth_session(|c| {
                c.create_primary(Hierarchy::Owner, srk_pub, None, None, None, None)
            })
            .map_err(|e| CryptoError::HsmError(format!("raw srk: {e}")))?;
        let rogue_attrs = ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_sensitive_data_origin(true)
            .with_user_with_auth(true) // УЯЗВИМОСТЬ: позволяет TPM2_Sign без PolicyPCR(PCR 7)!
            .with_admin_with_policy(true)
            .with_no_da(true)
            .with_sign_encrypt(true)
            .build()
            .map_err(|e| CryptoError::HsmError(format!("rogue attrs: {e}")))?;
        let rogue_params = PublicEccParametersBuilder::new_unrestricted_signing_key(
            EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha256)),
            EccCurve::NistP256,
        )
        .build()
        .map_err(|e| CryptoError::HsmError(format!("rogue params: {e}")))?;
        let rogue_pub = PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Ecc)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(rogue_attrs)
            .with_ecc_parameters(rogue_params)
            .with_ecc_unique_identifier(EccPoint::default())
            .build()
            .map_err(|e| CryptoError::HsmError(format!("rogue pub: {e}")))?;
        let created = raw_ctx
            .execute_with_nullauth_session(|c| {
                c.create(srk.key_handle, rogue_pub, None, None, None, None)
            })
            .map_err(|e| CryptoError::HsmError(format!("rogue create: {e}")))?;
        let loaded = raw_ctx
            .execute_with_nullauth_session(|c| {
                c.load(srk.key_handle, created.out_private, created.out_public)
            })
            .map_err(|e| CryptoError::HsmError(format!("rogue load: {e}")))?;
        let _ = raw_ctx
            .execute_with_nullauth_session(|c| {
                c.evict_control(
                    Provision::Owner,
                    ObjectHandle::from(loaded),
                    Persistent::Persistent(ptpm),
                )
            })
            .map_err(|e| CryptoError::HsmError(format!("rogue evict_control: {e}")))?;
        let _ = raw_ctx.execute_without_session(|c| {
            let _ = c.flush_context(ObjectHandle::from(loaded));
            let _ = c.flush_context(ObjectHandle::from(srk.key_handle));
            Ok::<(), tss_esapi::Error>(())
        });
    }
    assert!(Tpm2Hsm::connect_with_ek_pin(&endpoint, Some(ek_pin)).is_err());
    Ok(())
}
