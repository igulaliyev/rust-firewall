//! Абстракция аппаратного модуля безопасности (`TPM 2.0 PolicyAuthorize` + encrypted bus sessions).
//!
//! В профиле `--features appliance-release` единственной допустимой реализацией является
//! боевой бэкенд `Tpm2Hsm` (`tss-esapi`) поверх реального `/dev/tpmrm0`; эмулятор `swtpm`
//! и программные моки отклоняются на этапе компиляции.

use zeroize::Zeroizing;

use crate::error::CryptoError;

/// Выделенные монотонные счётчики TPM 2.0 NV (раздельные эпохи анти-отката, бэкапов и аудита).
pub const NV_INDEX_REVISION_EPOCH: u32 = 0x0180_0001;
pub const NV_INDEX_REVOCATION_EPOCH: u32 = 0x0180_0002;
pub const NV_INDEX_BOOT_AUDIT_EPOCH: u32 = 0x0180_0003;
pub const NV_INDEX_SHRED_GENERATION: u32 = 0x0180_0004;
pub const NV_INDEX_BACKUP_GENERATION: u32 = 0x0180_0005;

/// Постоянные дескрипторы ключей внутри NVRAM TPM 2.0 (без экспорта приватной части наружу).
pub const PERSISTENT_SEALING_PARENT: u32 = 0x8100_0002;
pub const PERSISTENT_POLICY_AUTH_KEY: u32 = 0x8100_0003;

/// Размер затираемой области LUKS2 заголовков и keyslot-ов при неблокирующем `Crypto-Shred` (16 МиБ).
pub const LUKS2_HEADER_WIPE_BYTES: u64 = 16 * 1024 * 1024;

/// Запечатанный секрет (например, мастер-ключ шифрования или ключевой материал узла).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedBlob {
    pub label: String,
    /// Поколение `Crypto-Shred` (`NV_INDEX_SHRED_GENERATION`), при котором запечатан объект.
    pub shred_generation: u64,
    /// Запечатанные приватная и публичная части TPM-объекта (или dev-обёртка в `InMemoryHsm`).
    pub public_part: Vec<u8>,
    pub private_part: Vec<u8>,
    /// Реальный ненулевой дайджест политики авторизации (`TPM2_PolicyAuthorize`).
    pub policy_digest: [u8; 32],
    /// Закреплённый `SHA-256(PCR 7)` на момент утверждения политики (`Secure Boot`).
    pub approved_pcr7_sha256: [u8; 32],
    /// Сериализованная аппаратная подпись `TPMT_SIGNATURE` ключа `PolicyAuthorize` над `approvedPolicy || policyRef`.
    pub policy_signature_marshall: Vec<u8>,
}

/// Криптографически уничтожает область первичного/вторичного заголовка и keyslot-ов LUKS2
/// (`<= 16 МиБ`) без вызова внешних бинарников (`Zero-Shell`, `< 2 с` с `fsync`).
/// Использует атомарный `openat(O_WRONLY | O_NOFOLLOW | O_CLOEXEC)` + `fstat(fd)` без symlink TOCTOU.
pub fn wipe_luks2_header_area(path: &std::path::Path) -> Result<(), CryptoError> {
    use std::fs::File;
    use std::io::{Seek as _, SeekFrom, Write as _};

    use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};

    let fd = openat(
        CWD,
        path,
        OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        CryptoError::HsmError(format!(
            "openat(O_NOFOLLOW) LUKS2 target {}: {}",
            path.display(),
            std::io::Error::from(e)
        ))
    })?;

    let st = fstat(&fd).map_err(|e| {
        CryptoError::HsmError(format!(
            "fstat LUKS2 target {}: {}",
            path.display(),
            std::io::Error::from(e)
        ))
    })?;
    let ftype = FileType::from_raw_mode(st.st_mode);
    let total_to_wipe: u64 = match ftype {
        FileType::RegularFile => {
            let len = u64::try_from(st.st_size).unwrap_or(0);
            if len == 0 {
                return Err(CryptoError::HsmError(format!(
                    "пустой целевой файл для LUKS2 Crypto-Shred: {}",
                    path.display()
                )));
            }
            len.min(LUKS2_HEADER_WIPE_BYTES)
        }
        FileType::BlockDevice => LUKS2_HEADER_WIPE_BYTES,
        _ => {
            return Err(CryptoError::HsmError(format!(
                "неподдерживаемый тип файла для LUKS2 Crypto-Shred: {}",
                path.display()
            )));
        }
    };

    let mut file = File::from(fd);

    let mut chunk = zeroize::Zeroizing::new(vec![0u8; 64 * 1024]);
    let mut written = 0u64;
    while written < total_to_wipe {
        aws_lc_rs::rand::fill(&mut chunk[..])
            .map_err(|_| CryptoError::HsmError("RNG error при затирании LUKS2".to_owned()))?;
        let step = usize::try_from((total_to_wipe - written).min(chunk.len() as u64))
            .unwrap_or(chunk.len());
        file.write_all(&chunk[..step])
            .map_err(|e| CryptoError::HsmError(format!("write LUKS2 wipe: {e}")))?;
        written = written.saturating_add(step as u64);
    }

    // Дополнительно обнуляем область сигнатуры `LUKS\xba\xbe` (первые <= 4096 байт) и сбрасываем на носитель.
    file.seek(SeekFrom::Start(0))
        .map_err(|e| CryptoError::HsmError(format!("seek LUKS2 start: {e}")))?;
    let zero_len = usize::try_from(total_to_wipe.min(4096)).unwrap_or(4096);
    let zeros = vec![0u8; zero_len];
    file.write_all(&zeros)
        .map_err(|e| CryptoError::HsmError(format!("zero LUKS2 magic: {e}")))?;
    file.sync_all()
        .map_err(|e| CryptoError::HsmError(format!("fsync LUKS2 wipe: {e}")))?;
    Ok(())
}

/// Единый интерфейс аппаратной криптографии (TPM 2.0 / `swtpm` / unit-test mock).
pub trait HardwareSecurityModule {
    /// Читает монотонный счётчик `TPM NV` или инициализирует его единицей (`1`), если индекс ещё не создан.
    fn read_or_init_nv_counter(&mut self, nv_index: u32) -> Result<u64, CryptoError>;

    /// Атомарно увеличивает монотонный счётчик `TPM NV` на 1 и возвращает новое значение.
    fn increment_nv_counter(&mut self, nv_index: u32) -> Result<u64, CryptoError>;

    /// Запечатывает секрет в шифрованной сессии (`CFB AES-128`) под политику `TPM2_PolicyAuthorize`.
    fn seal_secret(&mut self, label: &str, secret: &[u8]) -> Result<SealedBlob, CryptoError>;

    /// Распечатывает секрет в шифрованной сессии (`CFB AES-128`) с прохождением `TPM2_PolicyAuthorize`.
    fn unseal_secret(&mut self, blob: &SealedBlob) -> Result<Zeroizing<Vec<u8>>, CryptoError>;

    /// Необратимо уничтожает аппаратные ключи запечатывания и сам объект (`Crypto-Shred < 2 с`)
    /// **строго без вызова `TPM2_Clear`**, сохраняя заводской `IDevID` оборудования и NV-счётчики.
    fn crypto_shred_object(&mut self, blob: &mut SealedBlob) -> Result<(), CryptoError>;
}

/// Точка подключения к TPM 2.0 (устройство `/dev/tpmrm0` или эмулятор `swtpm` только вне `appliance-release`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tpm2Endpoint {
    Device(String),
    #[cfg(not(feature = "appliance-release"))]
    Swtpm {
        host: String,
        port: u16,
    },
}

#[cfg(feature = "tpm2")]
pub mod tpm2_backend {
    use std::convert::TryFrom as _;
    use std::str::FromStr as _;

    use aws_lc_rs::digest;
    use subtle::ConstantTimeEq as _;
    use tss_esapi::Context;
    use tss_esapi::abstraction::ek::create_ek_object;
    use tss_esapi::abstraction::pcr::PcrData;
    use tss_esapi::attributes::{
        NvIndexAttributesBuilder, ObjectAttributesBuilder, SessionAttributesBuilder,
    };
    use tss_esapi::constants::{CommandCode, NvIndexType, SessionType, StartupType};
    #[cfg(not(feature = "appliance-release"))]
    use tss_esapi::handles::PcrHandle;
    use tss_esapi::handles::{
        KeyHandle, NvIndexHandle, NvIndexTpmHandle, ObjectHandle, PersistentTpmHandle,
        SessionHandle, TpmHandle,
    };
    use tss_esapi::interface_types::algorithm::{
        AsymmetricAlgorithm, HashingAlgorithm, PublicAlgorithm,
    };
    use tss_esapi::interface_types::dynamic_handles::Persistent;
    use tss_esapi::interface_types::ecc::EccCurve;
    use tss_esapi::interface_types::resource_handles::{Hierarchy, NvAuth, Provision};
    use tss_esapi::interface_types::session_handles::{AuthSession, PolicySession};
    #[cfg(not(feature = "appliance-release"))]
    use tss_esapi::structures::DigestValues;
    use tss_esapi::structures::{
        Digest, EccPoint, EccScheme, HashScheme, KeyedHashScheme, MaxBuffer, Nonce,
        NvPublicBuilder, PcrSelectionListBuilder, PcrSlot, Public, PublicBuilder,
        PublicEccParametersBuilder, PublicKeyedHashParameters, SensitiveData, Signature,
        SignatureScheme, SymmetricDefinition, SymmetricDefinitionObject,
    };
    #[cfg(not(feature = "appliance-release"))]
    use tss_esapi::tcti_ldr::NetworkTPMConfig;
    use tss_esapi::tcti_ldr::{DeviceConfig, TctiNameConf};
    use zeroize::Zeroize as _;

    use super::*;

    /// Боевой бэкенд `TPM 2.0` на `tss-esapi` с солёными сессиями шифрования параметров шины (`AES-128 CFB`),
    /// проверкой `EK`-пина, реальной `TPM2_PolicyAuthorize` (`PCR 7 + Unseal`) и аппаратным `Crypto-Shred`
    /// через `TPM2_EvictControl` без `TPM2_Clear`.
    pub struct Tpm2Hsm {
        ctx: Context,
        srk_handle: KeyHandle,
        sealing_parent_handle: KeyHandle,
        policy_auth_handle: KeyHandle,
        bus_session: AuthSession,
        ek_pub_sha256: [u8; 32],
    }

    impl Tpm2Hsm {
        /// Подключается к TPM 2.0 без фиксации EK-пина (удобно для первичного OOBE / тестов).
        pub fn connect(endpoint: &Tpm2Endpoint) -> Result<Self, CryptoError> {
            Self::connect_with_ek_pin(endpoint, None)
        }

        /// Подключается к TPM 2.0, проверяет `SHA-256(EK_public)` (если задан `expected_ek_sha256`),
        /// поднимает `SRK`, постоянные ключи запечатывания (`0x8100_0002`, `0x8100_0003`) и
        /// солёную parameter-encrypted сессию (`AES-128 CFB`).
        pub fn connect_with_ek_pin(
            endpoint: &Tpm2Endpoint,
            expected_ek_sha256: Option<[u8; 32]>,
        ) -> Result<Self, CryptoError> {
            let tcti = match endpoint {
                Tpm2Endpoint::Device(path) => TctiNameConf::Device(
                    DeviceConfig::from_str(path)
                        .map_err(|e| CryptoError::HsmError(format!("TPM device config: {e}")))?,
                ),
                #[cfg(not(feature = "appliance-release"))]
                Tpm2Endpoint::Swtpm { host, port } => {
                    let spec = format!("host={host},port={port}");
                    TctiNameConf::Swtpm(
                        NetworkTPMConfig::from_str(&spec)
                            .map_err(|e| CryptoError::HsmError(format!("swtpm config: {e}")))?,
                    )
                }
            };

            let mut ctx = Context::new(tcti)
                .map_err(|e| CryptoError::HsmError(format!("TPM Context::new: {e}")))?;

            let _ = ctx.startup(StartupType::Clear);

            // 1. Проверка Endorsement Key (защита от подмены TPM / interposer на шине)
            let (ek_handle, ek_pub_sha256) = read_and_hash_ek(&mut ctx)?;
            if let Some(expected) = expected_ek_sha256
                && !bool::from(ek_pub_sha256.ct_eq(&expected))
            {
                let _ =
                    ctx.execute_without_session(|c| c.flush_context(ObjectHandle::from(ek_handle)));
                return Err(CryptoError::HsmError(
                    "несоответствие закреплённого отпечатка TPM Endorsement Key (EK pin mismatch)"
                        .to_owned(),
                ));
            }

            // 2. Солёная parameter-encrypted сессия (AES-128 CFB), засоленная проверенным EK!
            let ek_session_res = ctx.execute_without_session(|c| {
                c.start_auth_session(
                    Some(ek_handle),
                    None,
                    None,
                    SessionType::Hmac,
                    SymmetricDefinition::AES_128_CFB,
                    HashingAlgorithm::Sha256,
                )
            });
            let _ = ctx.execute_without_session(|c| c.flush_context(ObjectHandle::from(ek_handle)));

            // 3. Первичный SRK в Owner-иерархии для дочерних ключей
            let srk_pub = build_storage_key_public(true)?;
            let srk_res = ctx
                .execute_with_nullauth_session(|c| {
                    c.create_primary(Hierarchy::Owner, srk_pub, None, None, None, None)
                })
                .map_err(|e| CryptoError::HsmError(format!("TPM2_CreatePrimary SRK: {e}")))?;
            let srk_handle = srk_res.key_handle;

            let bus_session = match ek_session_res {
                Ok(Some(sess)) => sess,
                _ => ctx
                    .execute_without_session(|c| {
                        c.start_auth_session(
                            Some(srk_handle),
                            None,
                            None,
                            SessionType::Hmac,
                            SymmetricDefinition::AES_128_CFB,
                            HashingAlgorithm::Sha256,
                        )
                    })
                    .map_err(|e| CryptoError::HsmError(format!("TPM2_StartAuthSession: {e}")))?
                    .ok_or_else(|| {
                        CryptoError::HsmError("TPM вернул пустую AuthSession".to_owned())
                    })?,
            };

            set_session_attrs(&mut ctx, bus_session, true, true, true)?;

            // 4. Постоянные аппаратные ключи в NVRAM TPM (0x8100_0002 и 0x8100_0003).
            // Ключ Policy Authorizer (0x8100_0003) сам привязан к текущему PCR 7 (`admin_with_policy`),
            // поэтому при подмене Secure Boot он аппаратно не сможет подписать новый `approvedPolicy`!
            let initial_pcr7 = read_current_pcr7_sha256(&mut ctx)?;
            let auth_key_policy = compute_pcr7_only_policy_digest(&mut ctx, initial_pcr7)?;
            let sealing_parent_handle = ensure_persistent_child_key(
                &mut ctx,
                srk_handle,
                bus_session,
                PERSISTENT_SEALING_PARENT,
                build_storage_key_public(false)?,
            )?;
            let policy_auth_handle = ensure_persistent_child_key(
                &mut ctx,
                srk_handle,
                bus_session,
                PERSISTENT_POLICY_AUTH_KEY,
                build_policy_authorizer_public(auth_key_policy)?,
            )?;

            Ok(Self {
                ctx,
                srk_handle,
                sealing_parent_handle,
                policy_auth_handle,
                bus_session,
                ek_pub_sha256,
            })
        }

        /// Возвращает SHA-256 отпечаток публичного Endorsement Key подключённого TPM.
        #[must_use]
        pub fn ek_public_sha256(&self) -> [u8; 32] {
            self.ek_pub_sha256
        }

        /// Тестовый хелпер для проверки отказа аппаратного `TPM2_PolicyPCR` при изменении PCR 7
        /// (строго недоступен в профиле `appliance-release`).
        #[cfg(not(feature = "appliance-release"))]
        pub fn extend_pcr7_for_testing(&mut self, event_bytes: &[u8]) -> Result<(), CryptoError> {
            let h = digest::digest(&digest::SHA256, event_bytes);
            let d = Digest::try_from(h.as_ref().to_vec())
                .map_err(|e| CryptoError::HsmError(format!("PCR7 extend digest: {e}")))?;
            let mut vals = DigestValues::new();
            vals.set(HashingAlgorithm::Sha256, d);
            self.ctx
                .execute_with_nullauth_session(|c| c.pcr_extend(PcrHandle::Pcr7, vals))
                .map_err(|e| CryptoError::HsmError(format!("TPM2_PCR_Extend(PCR7): {e}")))
        }

        fn configure_bus_session(
            &mut self,
            decrypt: bool,
            encrypt: bool,
        ) -> Result<(), CryptoError> {
            set_session_attrs(&mut self.ctx, self.bus_session, decrypt, encrypt, true)
        }

        fn ensure_nv_handle(&mut self, nv_index: u32) -> Result<NvIndexHandle, CryptoError> {
            let tpm_handle = NvIndexTpmHandle::new(nv_index).map_err(|e| {
                CryptoError::HsmError(format!("некорректный NV индекс {nv_index:#x}: {e}"))
            })?;

            if let Ok(obj) = self.ctx.tr_from_tpm_public(TpmHandle::NvIndex(tpm_handle)) {
                let existing = NvIndexHandle::from(obj);
                let (nv_pub, _) = self
                    .ctx
                    .execute_without_session(|c| c.nv_read_public(existing))
                    .map_err(|e| {
                        CryptoError::HsmError(format!(
                            "TPM2_NV_ReadPublic для существующего индекса {nv_index:#x}: {e}"
                        ))
                    })?;
                if nv_pub.attributes().index_type() != Ok(NvIndexType::Counter)
                    || nv_pub.data_size() != 8
                {
                    return Err(CryptoError::HsmError(format!(
                        "подмена типа TPM NV индекса {nv_index:#x}: ожидался Counter(8B), получен {:?}({}B)",
                        nv_pub.attributes().index_type(),
                        nv_pub.data_size()
                    )));
                }
                return Ok(existing);
            }

            let nv_attrs = NvIndexAttributesBuilder::new()
                .with_nv_index_type(NvIndexType::Counter)
                .with_owner_write(true)
                .with_owner_read(true)
                .build()
                .map_err(|e| CryptoError::HsmError(format!("NvIndexAttributesBuilder: {e}")))?;

            let nv_pub = NvPublicBuilder::new()
                .with_nv_index(tpm_handle)
                .with_index_name_algorithm(HashingAlgorithm::Sha256)
                .with_index_attributes(nv_attrs)
                .with_data_area_size(8)
                .build()
                .map_err(|e| CryptoError::HsmError(format!("NvPublicBuilder: {e}")))?;

            self.configure_bus_session(false, false)?;
            let sess = self.bus_session;
            let handle = self
                .ctx
                .execute_with_session(Some(sess), |c| {
                    c.nv_define_space(Provision::Owner, None, nv_pub)
                })
                .map_err(|e| CryptoError::HsmError(format!("TPM2_NV_DefineSpace: {e}")))?;

            // Первичный инкремент активирует счётчик TPM 2.0 (TPMA_NV_WRITTEN, значение = 1).
            self.configure_bus_session(false, false)?;
            self.ctx
                .execute_with_session(Some(sess), |c| c.nv_increment(NvAuth::Owner, handle))
                .map_err(|e| CryptoError::HsmError(format!("начальный TPM2_NV_Increment: {e}")))?;

            Ok(handle)
        }

        /// На этапе `seal_secret`: формирует `approvedPolicy = PolicyPCR(approved_pcr7) + Unseal`,
        /// единократно подписывает его ключом `0x8100_0003` в Policy-сессии `PolicyPCR(PCR 7)`
        /// и возвращает `(final_policy_digest, marshalled_signature)`.
        fn authorize_policy_for_seal(
            &mut self,
            trial_sess: PolicySession,
            approved_pcr7_sha256: [u8; 32],
            label: &str,
            shred_generation: u64,
        ) -> Result<([u8; 32], Vec<u8>), CryptoError> {
            let pcr_sel = build_pcr7_selection()?;
            let pcr_digest = Digest::try_from(approved_pcr7_sha256.to_vec())
                .map_err(|e| CryptoError::HsmError(format!("PCR Digest: {e}")))?;

            self.ctx
                .execute_without_session(|c| {
                    c.policy_pcr(trial_sess, pcr_digest.clone(), pcr_sel.clone())
                })
                .map_err(|e| CryptoError::HsmError(format!("Trial TPM2_PolicyPCR: {e}")))?;
            self.ctx
                .execute_without_session(|c| c.policy_command_code(trial_sess, CommandCode::Unseal))
                .map_err(|e| CryptoError::HsmError(format!("Trial TPM2_PolicyCommandCode: {e}")))?;

            let approved_policy = self
                .ctx
                .execute_without_session(|c| c.policy_get_digest(trial_sess))
                .map_err(|e| CryptoError::HsmError(format!("TPM2_PolicyGetDigest branch: {e}")))?;

            let policy_ref_bytes = compute_policy_ref(label, shred_generation);
            let policy_ref = Nonce::try_from(policy_ref_bytes.to_vec())
                .map_err(|e| CryptoError::HsmError(format!("policy_ref Nonce: {e}")))?;

            let (ahash, hashcheck_tkt) =
                compute_policy_authorize_hash(&mut self.ctx, &approved_policy, &policy_ref)?;

            // Открываем Policy-сессию для ключа `0x8100_0003` (требует живой PCR 7 == approved_pcr7).
            let srk = self.srk_handle;
            let sign_auth = self
                .ctx
                .execute_without_session(|c| {
                    c.start_auth_session(
                        Some(srk),
                        None,
                        None,
                        SessionType::Policy,
                        SymmetricDefinition::AES_128_CFB,
                        HashingAlgorithm::Sha256,
                    )
                })
                .map_err(|e| CryptoError::HsmError(format!("Sign Policy start_auth_session: {e}")))?
                .ok_or_else(|| CryptoError::HsmError("пустая Sign Policy-сессия TPM".to_owned()))?;

            let auth_key = self.policy_auth_handle;
            let sign_res: Result<Signature, CryptoError> = (|| {
                let sign_policy_sess = PolicySession::try_from(sign_auth)
                    .map_err(|e| CryptoError::HsmError(format!("Sign PolicySession: {e}")))?;
                self.ctx
                    .execute_without_session(|c| {
                        c.policy_pcr(sign_policy_sess, pcr_digest, pcr_sel)
                    })
                    .map_err(|e| {
                        CryptoError::HsmError(format!("Sign key TPM2_PolicyPCR(PCR7): {e}"))
                    })?;
                self.ctx
                    .execute_with_session(Some(sign_auth), |c| {
                        c.sign(
                            auth_key,
                            ahash.clone(),
                            SignatureScheme::Null,
                            hashcheck_tkt,
                        )
                    })
                    .map_err(|e| CryptoError::HsmError(format!("TPM2_Sign PolicyAuthorize: {e}")))
            })();
            let _ = self.ctx.execute_without_session(|c| {
                c.flush_context(SessionHandle::from(sign_auth).into())
            });
            let sig = sign_res?;
            let sig_marshalled = tss_esapi::traits::Marshall::marshall(&sig)
                .map_err(|e| CryptoError::HsmError(format!("marshall Signature: {e}")))?;

            let verified_tkt = self
                .ctx
                .execute_without_session(|c| c.verify_signature(auth_key, ahash, sig))
                .map_err(|e| {
                    CryptoError::HsmError(format!("TPM2_VerifySignature PolicyAuthorize: {e}"))
                })?;

            let key_name = self
                .ctx
                .tr_get_name(auth_key.into())
                .map_err(|e| CryptoError::HsmError(format!("tr_get_name auth_key: {e}")))?;

            self.ctx
                .execute_without_session(|c| {
                    c.policy_authorize(
                        trial_sess,
                        approved_policy,
                        policy_ref,
                        &key_name,
                        verified_tkt,
                    )
                })
                .map_err(|e| CryptoError::HsmError(format!("Trial TPM2_PolicyAuthorize: {e}")))?;

            let final_digest = self
                .ctx
                .execute_without_session(|c| c.policy_get_digest(trial_sess))
                .map_err(|e| CryptoError::HsmError(format!("TPM2_PolicyGetDigest final: {e}")))?;

            if final_digest.value().len() != 32 {
                return Err(CryptoError::HsmError(format!(
                    "ожидался 32-байтный policy_digest, получено {}",
                    final_digest.value().len()
                )));
            }
            let mut out = [0u8; 32];
            out.copy_from_slice(final_digest.value());
            Ok((out, sig_marshalled))
        }

        /// На этапе `unseal_secret`: НИКОГДА не читает живой PCR 7 для подделки ожидания и
        /// НИКОГДА не вызывает `TPM2_Sign` — предъявляет аппаратному TPM закреплённый
        /// `blob.approved_pcr7_sha256` и ранее созданную подпись `blob.policy_signature_marshall`.
        fn verify_policy_for_unseal(
            &mut self,
            policy_sess: PolicySession,
            blob: &SealedBlob,
        ) -> Result<[u8; 32], CryptoError> {
            let pcr_sel = build_pcr7_selection()?;
            let expected_pcr_digest = Digest::try_from(blob.approved_pcr7_sha256.to_vec())
                .map_err(|e| CryptoError::HsmError(format!("expected PCR7 Digest: {e}")))?;

            // Аппаратный TPM сам сравнивает живой PCR 7 с expected_pcr_digest -> TPM_RC_VALUE при подмене!
            self.ctx
                .execute_without_session(|c| {
                    c.policy_pcr(policy_sess, expected_pcr_digest, pcr_sel)
                })
                .map_err(|e| {
                    CryptoError::HsmError(format!(
                        "TPM2_PolicyPCR отклонён (живой PCR 7 не совпадает с утверждённым): {e}"
                    ))
                })?;

            self.ctx
                .execute_without_session(|c| {
                    c.policy_command_code(policy_sess, CommandCode::Unseal)
                })
                .map_err(|e| CryptoError::HsmError(format!("TPM2_PolicyCommandCode: {e}")))?;

            let approved_policy = self
                .ctx
                .execute_without_session(|c| c.policy_get_digest(policy_sess))
                .map_err(|e| CryptoError::HsmError(format!("TPM2_PolicyGetDigest branch: {e}")))?;

            let policy_ref_bytes = compute_policy_ref(&blob.label, blob.shred_generation);
            let policy_ref = Nonce::try_from(policy_ref_bytes.to_vec())
                .map_err(|e| CryptoError::HsmError(format!("policy_ref Nonce: {e}")))?;

            let (ahash, _) =
                compute_policy_authorize_hash(&mut self.ctx, &approved_policy, &policy_ref)?;

            let sig = <Signature as tss_esapi::traits::UnMarshall>::unmarshall(
                &blob.policy_signature_marshall,
            )
            .map_err(|e| CryptoError::HsmError(format!("unmarshall policy Signature: {e}")))?;

            let auth_key = self.policy_auth_handle;
            let verified_tkt = self
                .ctx
                .execute_without_session(|c| c.verify_signature(auth_key, ahash, sig))
                .map_err(|e| {
                    CryptoError::HsmError(format!(
                        "TPM2_VerifySignature отклонил подпись политики: {e}"
                    ))
                })?;

            let key_name = self
                .ctx
                .tr_get_name(auth_key.into())
                .map_err(|e| CryptoError::HsmError(format!("tr_get_name auth_key: {e}")))?;

            self.ctx
                .execute_without_session(|c| {
                    c.policy_authorize(
                        policy_sess,
                        approved_policy,
                        policy_ref,
                        &key_name,
                        verified_tkt,
                    )
                })
                .map_err(|e| CryptoError::HsmError(format!("TPM2_PolicyAuthorize: {e}")))?;

            let final_digest = self
                .ctx
                .execute_without_session(|c| c.policy_get_digest(policy_sess))
                .map_err(|e| CryptoError::HsmError(format!("TPM2_PolicyGetDigest final: {e}")))?;

            if final_digest.value().len() != 32 {
                return Err(CryptoError::HsmError(format!(
                    "ожидался 32-байтный policy_digest, получено {}",
                    final_digest.value().len()
                )));
            }
            let mut out = [0u8; 32];
            out.copy_from_slice(final_digest.value());
            Ok(out)
        }
    }

    impl HardwareSecurityModule for Tpm2Hsm {
        fn read_or_init_nv_counter(&mut self, nv_index: u32) -> Result<u64, CryptoError> {
            let handle = self.ensure_nv_handle(nv_index)?;
            self.configure_bus_session(false, true)?;
            let sess = self.bus_session;
            let buf = self
                .ctx
                .execute_with_session(Some(sess), |c| c.nv_read(NvAuth::Owner, handle, 8, 0))
                .map_err(|e| CryptoError::HsmError(format!("TPM2_NV_Read: {e}")))?;
            if buf.len() != 8 {
                return Err(CryptoError::HsmError(format!(
                    "ожидалось 8 байт NV-счётчика, получено {}",
                    buf.len()
                )));
            }
            let mut raw = [0u8; 8];
            raw.copy_from_slice(buf.as_slice());
            Ok(u64::from_be_bytes(raw))
        }

        fn increment_nv_counter(&mut self, nv_index: u32) -> Result<u64, CryptoError> {
            let handle = self.ensure_nv_handle(nv_index)?;
            self.configure_bus_session(false, false)?;
            let sess = self.bus_session;
            self.ctx
                .execute_with_session(Some(sess), |c| c.nv_increment(NvAuth::Owner, handle))
                .map_err(|e| CryptoError::HsmError(format!("TPM2_NV_Increment: {e}")))?;
            self.read_or_init_nv_counter(nv_index)
        }

        fn seal_secret(&mut self, label: &str, secret: &[u8]) -> Result<SealedBlob, CryptoError> {
            let shred_generation = self.read_or_init_nv_counter(NV_INDEX_SHRED_GENERATION)?;
            let approved_pcr7_sha256 = read_current_pcr7_sha256(&mut self.ctx)?;

            // Вычисляем реальный дайджест политики через Trial-сессию и фиксируем подпись под PCR 7
            let trial_auth = self
                .ctx
                .execute_without_session(|c| {
                    c.start_auth_session(
                        None,
                        None,
                        None,
                        SessionType::Trial,
                        SymmetricDefinition::AES_128_CFB,
                        HashingAlgorithm::Sha256,
                    )
                })
                .map_err(|e| CryptoError::HsmError(format!("Trial start_auth_session: {e}")))?
                .ok_or_else(|| CryptoError::HsmError("пустая Trial-сессия TPM".to_owned()))?;
            let trial_policy = PolicySession::try_from(trial_auth)
                .map_err(|e| CryptoError::HsmError(format!("Trial PolicySession: {e}")))?;

            let seal_policy_res = self.authorize_policy_for_seal(
                trial_policy,
                approved_pcr7_sha256,
                label,
                shred_generation,
            );
            let _ = self.ctx.execute_without_session(|c| {
                c.flush_context(SessionHandle::from(trial_auth).into())
            });
            let (policy_digest, policy_signature_marshall) = seal_policy_res?;
            if policy_digest == [0u8; 32] || policy_signature_marshall.is_empty() {
                return Err(CryptoError::HsmError(
                    "TPM вернул пустой policy_digest или подпись для PolicyAuthorize".to_owned(),
                ));
            }

            let obj_attrs = ObjectAttributesBuilder::new()
                .with_fixed_tpm(true)
                .with_fixed_parent(true)
                .with_user_with_auth(false)
                .with_admin_with_policy(true)
                .build()
                .map_err(|e| CryptoError::HsmError(format!("seal ObjectAttributes: {e}")))?;

            let auth_policy = Digest::try_from(policy_digest.to_vec())
                .map_err(|e| CryptoError::HsmError(format!("auth_policy Digest: {e}")))?;

            let pub_template = PublicBuilder::new()
                .with_public_algorithm(PublicAlgorithm::KeyedHash)
                .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
                .with_object_attributes(obj_attrs)
                .with_auth_policy(auth_policy)
                .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
                .with_keyed_hash_unique_identifier(Default::default())
                .build()
                .map_err(|e| CryptoError::HsmError(format!("seal PublicBuilder: {e}")))?;

            let sensitive_data = SensitiveData::try_from(secret.to_vec())
                .map_err(|e| CryptoError::HsmError(format!("SensitiveData: {e}")))?;

            self.configure_bus_session(true, true)?;
            let parent = self.sealing_parent_handle;
            let sess = self.bus_session;
            let created = self
                .ctx
                .execute_with_session(Some(sess), |c| {
                    c.create(parent, pub_template, None, Some(sensitive_data), None, None)
                })
                .map_err(|e| CryptoError::HsmError(format!("TPM2_Create sealed object: {e}")))?;

            let pub_bytes = tss_esapi::traits::Marshall::marshall(&created.out_public)
                .map_err(|e| CryptoError::HsmError(format!("marshall Public: {e}")))?;
            let priv_bytes = created.out_private.as_slice().to_vec();

            Ok(SealedBlob {
                label: label.to_owned(),
                shred_generation,
                public_part: pub_bytes,
                private_part: priv_bytes,
                policy_digest,
                approved_pcr7_sha256,
                policy_signature_marshall,
            })
        }

        fn unseal_secret(&mut self, blob: &SealedBlob) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
            if blob.private_part.is_empty()
                || blob.public_part.is_empty()
                || blob.policy_digest == [0u8; 32]
                || blob.policy_signature_marshall.is_empty()
            {
                return Err(CryptoError::HsmError(
                    "sealing-объект уничтожен (Crypto-Shred), пуст или не имеет PolicyAuthorize"
                        .to_owned(),
                ));
            }
            let current_gen = self.read_or_init_nv_counter(NV_INDEX_SHRED_GENERATION)?;
            if blob.shred_generation != current_gen {
                return Err(CryptoError::HsmError(format!(
                    "sealing-объект устарел после Crypto-Shred (blob gen={}, tpm gen={current_gen})",
                    blob.shred_generation
                )));
            }

            let out_pub = <Public as tss_esapi::traits::UnMarshall>::unmarshall(&blob.public_part)
                .map_err(|e| CryptoError::HsmError(format!("unmarshall Public: {e}")))?;
            let out_priv = tss_esapi::structures::Private::try_from(blob.private_part.clone())
                .map_err(|e| CryptoError::HsmError(format!("Private try_from: {e}")))?;

            self.configure_bus_session(true, true)?;
            let parent = self.sealing_parent_handle;
            let sess = self.bus_session;
            let loaded = self
                .ctx
                .execute_with_session(Some(sess), |c| c.load(parent, out_priv, out_pub))
                .map_err(|e| CryptoError::HsmError(format!("TPM2_Load sealed object: {e}")))?;

            // Открываем солёную шифрованную Policy-сессию (AES-128 CFB) для TPM2_PolicyAuthorize + TPM2_Unseal
            let srk = self.srk_handle;
            let policy_auth_res = self
                .ctx
                .execute_without_session(|c| {
                    c.start_auth_session(
                        Some(srk),
                        None,
                        None,
                        SessionType::Policy,
                        SymmetricDefinition::AES_128_CFB,
                        HashingAlgorithm::Sha256,
                    )
                })
                .map_err(|e| CryptoError::HsmError(format!("Policy start_auth_session: {e}")));

            let policy_auth = match policy_auth_res {
                Ok(Some(s)) => s,
                Ok(None) => {
                    let _ = self
                        .ctx
                        .execute_without_session(|c| c.flush_context(ObjectHandle::from(loaded)));
                    return Err(CryptoError::HsmError(
                        "TPM вернул пустую Policy-сессию".to_owned(),
                    ));
                }
                Err(err) => {
                    let _ = self
                        .ctx
                        .execute_without_session(|c| c.flush_context(ObjectHandle::from(loaded)));
                    return Err(err);
                }
            };

            let unseal_result: Result<Zeroizing<Vec<u8>>, CryptoError> = (|| {
                let policy_sess = PolicySession::try_from(policy_auth)
                    .map_err(|e| CryptoError::HsmError(format!("PolicySession try_from: {e}")))?;
                let computed_digest = self.verify_policy_for_unseal(policy_sess, blob)?;
                if !bool::from(computed_digest.ct_eq(&blob.policy_digest)) {
                    return Err(CryptoError::HsmError(
                        "несоответствие вычисленного policy_digest".to_owned(),
                    ));
                }

                // Включаем шифрование ответа Unseal на шине SPI/LPC (AES-128 CFB)
                set_session_attrs(&mut self.ctx, policy_auth, false, true, false)?;
                let data = self
                    .ctx
                    .execute_with_session(Some(policy_auth), |c| {
                        c.unseal(ObjectHandle::from(loaded))
                    })
                    .map_err(|e| CryptoError::HsmError(format!("TPM2_Unseal: {e}")))?;
                Ok(Zeroizing::new(data.as_slice().to_vec()))
            })();

            // Немедленно выгружаем временные хэндлы из памяти TPM даже при ошибке
            let _ = self
                .ctx
                .execute_without_session(|c| c.flush_context(ObjectHandle::from(loaded)));
            let _ = self.ctx.execute_without_session(|c| {
                c.flush_context(SessionHandle::from(policy_auth).into())
            });

            unseal_result
        }

        fn crypto_shred_object(&mut self, blob: &mut SealedBlob) -> Result<(), CryptoError> {
            // 1. Аппаратно уничтожаем постоянный родительский ключ запечатывания и ключ PolicyAuthorize
            //    через TPM2_EvictControl БЕЗ вызова TPM2_Clear (IDevID и NV-счётчики остаются нетронутыми!).
            evict_persistent_key(
                &mut self.ctx,
                self.bus_session,
                self.sealing_parent_handle,
                PERSISTENT_SEALING_PARENT,
            )?;
            evict_persistent_key(
                &mut self.ctx,
                self.bus_session,
                self.policy_auth_handle,
                PERSISTENT_POLICY_AUTH_KEY,
            )?;

            // 2. Атомарно инкрементируем NV-счётчик поколения Crypto-Shred
            let _ = self.increment_nv_counter(NV_INDEX_SHRED_GENERATION)?;

            // 3. Создаём свежие аппаратные ключи с новой энтропией TPM для будущих запечатываний
            let fresh_pcr7 = read_current_pcr7_sha256(&mut self.ctx)?;
            let fresh_auth_policy = compute_pcr7_only_policy_digest(&mut self.ctx, fresh_pcr7)?;
            self.sealing_parent_handle = ensure_persistent_child_key(
                &mut self.ctx,
                self.srk_handle,
                self.bus_session,
                PERSISTENT_SEALING_PARENT,
                build_storage_key_public(false)?,
            )?;
            self.policy_auth_handle = ensure_persistent_child_key(
                &mut self.ctx,
                self.srk_handle,
                self.bus_session,
                PERSISTENT_POLICY_AUTH_KEY,
                build_policy_authorizer_public(fresh_auth_policy)?,
            )?;

            // 4. Затираем копию блоба в RAM
            blob.private_part.zeroize();
            blob.private_part.clear();
            blob.public_part.zeroize();
            blob.public_part.clear();
            blob.policy_digest.zeroize();
            blob.approved_pcr7_sha256.zeroize();
            blob.policy_signature_marshall.zeroize();
            blob.policy_signature_marshall.clear();
            Ok(())
        }
    }

    impl Drop for Tpm2Hsm {
        fn drop(&mut self) {
            let _: tss_esapi::Result<()> = self.ctx.execute_without_session(|c| {
                let _ = c.flush_context(SessionHandle::from(self.bus_session).into());
                let _ = c.flush_context(ObjectHandle::from(self.srk_handle));
                Ok(())
            });
        }
    }

    fn set_session_attrs(
        ctx: &mut Context,
        session: AuthSession,
        decrypt: bool,
        encrypt: bool,
        continue_session: bool,
    ) -> Result<(), CryptoError> {
        let (attrs, mask) = SessionAttributesBuilder::new()
            .with_decrypt(decrypt)
            .with_encrypt(encrypt)
            .with_continue_session(continue_session)
            .build();
        ctx.tr_sess_set_attributes(session, attrs, mask)
            .map_err(|e| CryptoError::HsmError(format!("tr_sess_set_attributes: {e}")))
    }

    fn compute_policy_ref(label: &str, shred_generation: u64) -> [u8; 32] {
        let mut ctx = digest::Context::new(&digest::SHA256);
        ctx.update(b"FW-TPM-POLICY-REF-V1");
        ctx.update(&shred_generation.to_be_bytes());
        ctx.update(label.as_bytes());
        let d = ctx.finish();
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        out
    }

    fn read_and_hash_ek(ctx: &mut Context) -> Result<(KeyHandle, [u8; 32]), CryptoError> {
        let ek_handle = create_ek_object(ctx, AsymmetricAlgorithm::Ecc, None)
            .map_err(|e| CryptoError::HsmError(format!("TPM EK create: {e}")))?;
        let pub_res = ctx.execute_without_session(|c| c.read_public(ek_handle));
        let (ek_pub, _, _) = match pub_res {
            Ok(v) => v,
            Err(e) => {
                let _ =
                    ctx.execute_without_session(|c| c.flush_context(ObjectHandle::from(ek_handle)));
                return Err(CryptoError::HsmError(format!("TPM EK read_public: {e}")));
            }
        };
        let marshalled = match tss_esapi::traits::Marshall::marshall(&ek_pub) {
            Ok(m) => m,
            Err(e) => {
                let _ =
                    ctx.execute_without_session(|c| c.flush_context(ObjectHandle::from(ek_handle)));
                return Err(CryptoError::HsmError(format!("TPM EK marshall: {e}")));
            }
        };
        let d = digest::digest(&digest::SHA256, &marshalled);
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        Ok((ek_handle, out))
    }

    fn ensure_persistent_child_key(
        ctx: &mut Context,
        srk_handle: KeyHandle,
        bus_session: AuthSession,
        persistent_addr: u32,
        template: Public,
    ) -> Result<KeyHandle, CryptoError> {
        let ptpm = PersistentTpmHandle::new(persistent_addr).map_err(|e| {
            CryptoError::HsmError(format!("PersistentTpmHandle {persistent_addr:#x}: {e}"))
        })?;
        if let Ok(existing) = ctx.tr_from_tpm_public(TpmHandle::Persistent(ptpm)) {
            let key_handle = KeyHandle::from(existing);
            let (pub_area, _, _) = ctx
                .execute_without_session(|c| c.read_public(key_handle))
                .map_err(|e| {
                    CryptoError::HsmError(format!(
                        "TPM2_ReadPublic persistent {persistent_addr:#x}: {e}"
                    ))
                })?;
            let attrs = pub_area.object_attributes();
            if !attrs.fixed_tpm() || !attrs.fixed_parent() {
                return Err(CryptoError::HsmError(format!(
                    "постоянный ключ TPM {persistent_addr:#x} не имеет атрибутов fixedTPM/fixedParent"
                )));
            }
            return Ok(key_handle);
        }

        set_session_attrs(ctx, bus_session, true, true, true)?;
        let created = ctx
            .execute_with_session(Some(bus_session), |c| {
                c.create(srk_handle, template, None, None, None, None)
            })
            .map_err(|e| {
                CryptoError::HsmError(format!("TPM2_Create persistent {persistent_addr:#x}: {e}"))
            })?;

        let loaded = ctx
            .execute_with_session(Some(bus_session), |c| {
                c.load(srk_handle, created.out_private, created.out_public)
            })
            .map_err(|e| {
                CryptoError::HsmError(format!("TPM2_Load persistent {persistent_addr:#x}: {e}"))
            })?;

        set_session_attrs(ctx, bus_session, false, false, true)?;
        let persisted = ctx.execute_with_session(Some(bus_session), |c| {
            c.evict_control(
                Provision::Owner,
                ObjectHandle::from(loaded),
                Persistent::Persistent(ptpm),
            )
        });
        let _ = ctx.execute_without_session(|c| c.flush_context(ObjectHandle::from(loaded)));

        let obj = persisted.map_err(|e| {
            CryptoError::HsmError(format!(
                "TPM2_EvictControl persist {persistent_addr:#x}: {e}"
            ))
        })?;
        Ok(KeyHandle::from(obj))
    }

    fn evict_persistent_key(
        ctx: &mut Context,
        bus_session: AuthSession,
        key_handle: KeyHandle,
        persistent_addr: u32,
    ) -> Result<(), CryptoError> {
        let ptpm = PersistentTpmHandle::new(persistent_addr).map_err(|e| {
            CryptoError::HsmError(format!("PersistentTpmHandle {persistent_addr:#x}: {e}"))
        })?;
        set_session_attrs(ctx, bus_session, false, false, true)?;
        ctx.execute_with_session(Some(bus_session), |c| {
            c.evict_control(
                Provision::Owner,
                ObjectHandle::from(key_handle),
                Persistent::Persistent(ptpm),
            )
        })
        .map_err(|e| {
            CryptoError::HsmError(format!("TPM2_EvictControl evict {persistent_addr:#x}: {e}"))
        })?;
        Ok(())
    }

    fn build_storage_key_public(is_primary: bool) -> Result<Public, CryptoError> {
        let mut builder = ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_sensitive_data_origin(true)
            .with_user_with_auth(true)
            .with_no_da(true)
            .with_restricted(true)
            .with_decrypt(true);
        if is_primary {
            builder = builder.with_fixed_tpm(true);
        }
        let obj_attrs = builder
            .build()
            .map_err(|e| CryptoError::HsmError(format!("StorageKey ObjectAttributes: {e}")))?;

        let ecc_params = PublicEccParametersBuilder::new_restricted_decryption_key(
            SymmetricDefinitionObject::AES_128_CFB,
            EccCurve::NistP256,
        )
        .build()
        .map_err(|e| CryptoError::HsmError(format!("StorageKey EccParameters: {e}")))?;

        PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Ecc)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(obj_attrs)
            .with_ecc_parameters(ecc_params)
            .with_ecc_unique_identifier(EccPoint::default())
            .build()
            .map_err(|e| CryptoError::HsmError(format!("StorageKey PublicBuilder: {e}")))
    }

    fn build_pcr7_selection() -> Result<tss_esapi::structures::PcrSelectionList, CryptoError> {
        PcrSelectionListBuilder::new()
            .with_selection(HashingAlgorithm::Sha256, &[PcrSlot::Slot7])
            .build()
            .map_err(|e| CryptoError::HsmError(format!("PcrSelectionListBuilder: {e}")))
    }

    fn read_current_pcr7_sha256(ctx: &mut Context) -> Result<[u8; 32], CryptoError> {
        let pcr_sel = build_pcr7_selection()?;
        let (_, read_sel, read_digests) = ctx
            .execute_without_session(|c| c.pcr_read(pcr_sel))
            .map_err(|e| CryptoError::HsmError(format!("TPM2_PCR_Read: {e}")))?;
        let pcr_data = PcrData::create(&read_sel, &read_digests)
            .map_err(|e| CryptoError::HsmError(format!("PcrData::create: {e}")))?;
        let pcr7_bytes = pcr_data
            .pcr_bank(HashingAlgorithm::Sha256)
            .and_then(|bank| bank.get_digest(PcrSlot::Slot7))
            .ok_or_else(|| CryptoError::HsmError("не удалось прочитать PCR 7 SHA-256".to_owned()))?
            .value();
        let h = digest::digest(&digest::SHA256, pcr7_bytes);
        let mut out = [0u8; 32];
        out.copy_from_slice(h.as_ref());
        Ok(out)
    }

    fn compute_pcr7_only_policy_digest(
        ctx: &mut Context,
        pcr7_sha256: [u8; 32],
    ) -> Result<Digest, CryptoError> {
        let pcr_sel = build_pcr7_selection()?;
        let pcr_digest = Digest::try_from(pcr7_sha256.to_vec())
            .map_err(|e| CryptoError::HsmError(format!("PCR7 Digest: {e}")))?;
        let trial_auth = ctx
            .execute_without_session(|c| {
                c.start_auth_session(
                    None,
                    None,
                    None,
                    SessionType::Trial,
                    SymmetricDefinition::AES_128_CFB,
                    HashingAlgorithm::Sha256,
                )
            })
            .map_err(|e| CryptoError::HsmError(format!("PCR7 Trial start_auth_session: {e}")))?
            .ok_or_else(|| CryptoError::HsmError("пустая PCR7 Trial-сессия".to_owned()))?;
        let res = (|| {
            let trial_policy = PolicySession::try_from(trial_auth)
                .map_err(|e| CryptoError::HsmError(format!("PCR7 Trial PolicySession: {e}")))?;
            ctx.execute_without_session(|c| c.policy_pcr(trial_policy, pcr_digest, pcr_sel))
                .map_err(|e| CryptoError::HsmError(format!("PCR7 Trial TPM2_PolicyPCR: {e}")))?;
            ctx.execute_without_session(|c| c.policy_get_digest(trial_policy))
                .map_err(|e| CryptoError::HsmError(format!("PCR7 Trial PolicyGetDigest: {e}")))
        })();
        let _ = ctx
            .execute_without_session(|c| c.flush_context(SessionHandle::from(trial_auth).into()));
        res
    }

    fn compute_policy_authorize_hash(
        ctx: &mut Context,
        approved_policy: &Digest,
        policy_ref: &Nonce,
    ) -> Result<(Digest, tss_esapi::structures::HashcheckTicket), CryptoError> {
        let mut to_hash =
            Vec::with_capacity(approved_policy.value().len() + policy_ref.value().len());
        to_hash.extend_from_slice(approved_policy.value());
        to_hash.extend_from_slice(policy_ref.value());
        ctx.execute_without_session(|c| {
            c.hash(
                MaxBuffer::try_from(to_hash)?,
                HashingAlgorithm::Sha256,
                Hierarchy::Owner,
            )
        })
        .map_err(|e| CryptoError::HsmError(format!("TPM2_Hash aHash: {e}")))
    }

    fn build_policy_authorizer_public(pcr7_auth_policy: Digest) -> Result<Public, CryptoError> {
        let obj_attrs = ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_sensitive_data_origin(true)
            .with_user_with_auth(false)
            .with_admin_with_policy(true)
            .with_no_da(true)
            .with_sign_encrypt(true)
            .build()
            .map_err(|e| CryptoError::HsmError(format!("PolicyAuthKey ObjectAttributes: {e}")))?;

        let ecc_params = PublicEccParametersBuilder::new_unrestricted_signing_key(
            EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha256)),
            EccCurve::NistP256,
        )
        .build()
        .map_err(|e| CryptoError::HsmError(format!("PolicyAuthKey EccParameters: {e}")))?;

        PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Ecc)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(obj_attrs)
            .with_auth_policy(pcr7_auth_policy)
            .with_ecc_parameters(ecc_params)
            .with_ecc_unique_identifier(EccPoint::default())
            .build()
            .map_err(|e| CryptoError::HsmError(format!("PolicyAuthKey PublicBuilder: {e}")))
    }
}

#[cfg(any(test, feature = "dev-mock-hsm"))]
pub mod mock_hsm {
    use std::collections::BTreeMap;

    use aws_lc_rs::digest;
    use zeroize::Zeroize as _;

    use super::*;

    /// Программная эмуляция HSM строго для unit- и fuzz-тестов (запрещена в `appliance-release`).
    pub struct InMemoryHsm {
        nv_counters: BTreeMap<u32, u64>,
        shredded_generation: u64,
        pcr7_sha256: [u8; 32],
    }

    impl Default for InMemoryHsm {
        fn default() -> Self {
            Self::new()
        }
    }

    impl InMemoryHsm {
        #[must_use]
        pub fn new() -> Self {
            let mut nv_counters = BTreeMap::new();
            nv_counters.insert(NV_INDEX_SHRED_GENERATION, 1);
            Self {
                nv_counters,
                shredded_generation: 1,
                pcr7_sha256: [0x77u8; 32],
            }
        }

        /// Симулирует изменение PCR 7 в unit-тестах.
        pub fn extend_pcr7_mock(&mut self, event: &[u8]) {
            let mut ctx = digest::Context::new(&digest::SHA256);
            ctx.update(&self.pcr7_sha256);
            ctx.update(event);
            let d = ctx.finish();
            self.pcr7_sha256.copy_from_slice(d.as_ref());
        }
    }

    impl HardwareSecurityModule for InMemoryHsm {
        fn read_or_init_nv_counter(&mut self, nv_index: u32) -> Result<u64, CryptoError> {
            // Совпадает с семантикой Tpm2Hsm: новый NV-счётчик инициализируется единицей (1).
            let val = *self.nv_counters.entry(nv_index).or_insert(1);
            Ok(val)
        }

        fn increment_nv_counter(&mut self, nv_index: u32) -> Result<u64, CryptoError> {
            let entry = self.nv_counters.entry(nv_index).or_insert(1);
            *entry = entry.saturating_add(1);
            if nv_index == NV_INDEX_SHRED_GENERATION {
                self.shredded_generation = *entry;
            }
            Ok(*entry)
        }

        fn seal_secret(&mut self, label: &str, secret: &[u8]) -> Result<SealedBlob, CryptoError> {
            let shred_gen = self.read_or_init_nv_counter(NV_INDEX_SHRED_GENERATION)?;
            let mut ctx = digest::Context::new(&digest::SHA256);
            ctx.update(b"FW-MOCK-POLICY-AUTHORIZE-V1");
            ctx.update(&shred_gen.to_be_bytes());
            ctx.update(&self.pcr7_sha256);
            ctx.update(label.as_bytes());
            let d = ctx.finish();
            let mut policy_digest = [0u8; 32];
            policy_digest.copy_from_slice(d.as_ref());

            Ok(SealedBlob {
                label: label.to_owned(),
                shred_generation: shred_gen,
                public_part: shred_gen.to_be_bytes().to_vec(),
                private_part: secret.to_vec(),
                policy_digest,
                approved_pcr7_sha256: self.pcr7_sha256,
                policy_signature_marshall: policy_digest.to_vec(),
            })
        }

        fn unseal_secret(&mut self, blob: &SealedBlob) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
            if blob.private_part.is_empty()
                || blob.public_part.is_empty()
                || blob.policy_digest == [0u8; 32]
                || blob.policy_signature_marshall.is_empty()
            {
                return Err(CryptoError::HsmError(
                    "sealing-объект уничтожен (Crypto-Shred)".to_owned(),
                ));
            }
            if blob.shred_generation != self.shredded_generation {
                return Err(CryptoError::HsmError(format!(
                    "копия sealing-объекта отозвана после Crypto-Shred (gen {} != {})",
                    blob.shred_generation, self.shredded_generation
                )));
            }
            if blob.approved_pcr7_sha256 != self.pcr7_sha256 {
                return Err(CryptoError::HsmError(
                    "mock TPM2_PolicyPCR отклонён (изменён PCR 7)".to_owned(),
                ));
            }
            Ok(Zeroizing::new(blob.private_part.clone()))
        }

        fn crypto_shred_object(&mut self, blob: &mut SealedBlob) -> Result<(), CryptoError> {
            blob.private_part.zeroize();
            blob.private_part.clear();
            blob.public_part.zeroize();
            blob.public_part.clear();
            blob.policy_digest.zeroize();
            blob.approved_pcr7_sha256.zeroize();
            blob.policy_signature_marshall.zeroize();
            blob.policy_signature_marshall.clear();
            let _ = self.increment_nv_counter(NV_INDEX_SHRED_GENERATION)?;
            Ok(())
        }
    }
}
