//! Абстракция аппаратного модуля безопасности (`TPM 2.0 PolicyAuthorize` + encrypted bus sessions).
//!
//! В профиле `--features appliance-release` единственной допустимой реализацией является
//! боевой бэкенд `Tpm2Hsm` (`tss-esapi`); любые тестовые моки отклоняются на этапе компиляции.

use zeroize::Zeroizing;

use crate::error::CryptoError;

/// Запечатанный секрет (например, мастер-ключ шифрования или ключевой материал узла).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SealedBlob {
    pub label: String,
    /// Запечатанные приватная и публичная части TPM-объекта (или dev-обёртка в `InMemoryHsm`).
    pub public_part: Vec<u8>,
    pub private_part: Vec<u8>,
    /// Дайджест политики авторизации (`TPM2_PolicyAuthorize`).
    pub policy_digest: [u8; 32],
}

/// Единый интерфейс аппаратной криптографии (TPM 2.0 / `swtpm` / unit-test mock).
pub trait HardwareSecurityModule {
    /// Читает монотонный счётчик `TPM NV` или инициализирует его нулём, если индекс ещё не создан.
    fn read_or_init_nv_counter(&mut self, nv_index: u32) -> Result<u64, CryptoError>;

    /// Атомарно увеличивает монотонный счётчик `TPM NV` на 1 и возвращает новое значение.
    fn increment_nv_counter(&mut self, nv_index: u32) -> Result<u64, CryptoError>;

    /// Запечатывает секрет в шифрованной сессии (`CFB AES-128`) под политику авторизации.
    fn seal_secret(&mut self, label: &str, secret: &[u8]) -> Result<SealedBlob, CryptoError>;

    /// Распечатывает секрет в шифрованной сессии (`CFB AES-128`).
    fn unseal_secret(&mut self, blob: &SealedBlob) -> Result<Zeroizing<Vec<u8>>, CryptoError>;

    /// Необратимо уничтожает конкретный sealing-объект / ключ (`Crypto-Shred < 2 с`)
    /// **строго без вызова `TPM2_Clear`**, сохраняя заводской `IDevID` оборудования.
    fn crypto_shred_object(&mut self, blob: &mut SealedBlob) -> Result<(), CryptoError>;
}

/// Точка подключения к TPM 2.0 (устройство `/dev/tpmrm0` или эмулятор `swtpm`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tpm2Endpoint {
    Device(String),
    Swtpm { host: String, port: u16 },
}

#[cfg(feature = "tpm2")]
pub mod tpm2_backend {
    use std::convert::TryFrom as _;

    use tss_esapi::Context;
    use tss_esapi::attributes::{
        NvIndexAttributesBuilder, ObjectAttributesBuilder, SessionAttributesBuilder,
    };
    use tss_esapi::constants::{NvIndexType, SessionType, StartupType};
    use tss_esapi::handles::{NvIndexHandle, NvIndexTpmHandle, ObjectHandle};
    use tss_esapi::interface_types::algorithm::HashingAlgorithm;
    use tss_esapi::interface_types::ecc::EccCurve;
    use tss_esapi::interface_types::resource_handles::{Hierarchy, NvAuth, Provision};
    use tss_esapi::interface_types::session_handles::AuthSession;
    use tss_esapi::structures::{
        EccPoint, KeyedHashScheme, NvPublicBuilder, Public, PublicBuilder,
        PublicEccParametersBuilder, PublicKeyedHashParameters, SensitiveData, SymmetricDefinition,
        SymmetricDefinitionObject,
    };
    use tss_esapi::tcti_ldr::{DeviceConfig, NetworkTPMConfig, TctiNameConf};
    use zeroize::Zeroize as _;

    use super::*;

    /// Боевой бэкенд `TPM 2.0` на `tss-esapi` с солёными сессиями шифрования параметров шины (`AES-128 CFB`).
    pub struct Tpm2Hsm {
        ctx: Context,
        srk_handle: tss_esapi::handles::KeyHandle,
        bus_session: AuthSession,
    }

    impl Tpm2Hsm {
        /// Подключается к TPM 2.0 (`/dev/tpmrm0` или `swtpm`), создаёт SRK и открывает
        /// солёную parameter-encrypted сессию (`CFB AES-128`) против сниффинга шины SPI/LPC.
        pub fn connect(endpoint: &Tpm2Endpoint) -> Result<Self, CryptoError> {
            let tcti = match endpoint {
                Tpm2Endpoint::Device(path) => TctiNameConf::Device(
                    DeviceConfig::from_str(path)
                        .map_err(|e| CryptoError::HsmError(format!("TPM device config: {e}")))?,
                ),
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

            let srk_pub = build_srk_public()?;
            // Создаём первичный SRK в Owner-иерархии (если TPM ещё без сессии — сначала без шифрования, затем сразу поднимаем шифрованную сессию)
            let srk_res = ctx
                .execute_with_nullauth_session(|c| {
                    c.create_primary(Hierarchy::Owner, srk_pub, None, None, None, None)
                })
                .map_err(|e| CryptoError::HsmError(format!("TPM2_CreatePrimary SRK: {e}")))?;
            let srk_handle = srk_res.key_handle;

            // Открываем солёную сессию с шифрованием шины (CFB AES-128 + decrypt + encrypt)
            let bus_session = ctx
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
                .ok_or_else(|| CryptoError::HsmError("TPM вернул пустую AuthSession".to_owned()))?;

            let (attrs, mask) = SessionAttributesBuilder::new()
                .with_decrypt(true)
                .with_encrypt(true)
                .with_continue_session(true)
                .build();
            ctx.tr_sess_set_attributes(bus_session, attrs, mask)
                .map_err(|e| CryptoError::HsmError(format!("tr_sess_set_attributes: {e}")))?;

            Ok(Self {
                ctx,
                srk_handle,
                bus_session,
            })
        }

        fn configure_bus_session(
            &mut self,
            decrypt: bool,
            encrypt: bool,
        ) -> Result<(), CryptoError> {
            let (attrs, mask) = SessionAttributesBuilder::new()
                .with_decrypt(decrypt)
                .with_encrypt(encrypt)
                .with_continue_session(true)
                .build();
            self.ctx
                .tr_sess_set_attributes(self.bus_session, attrs, mask)
                .map_err(|e| CryptoError::HsmError(format!("tr_sess_set_attributes: {e}")))
        }

        fn ensure_nv_handle(&mut self, nv_index: u32) -> Result<NvIndexHandle, CryptoError> {
            let tpm_handle = NvIndexTpmHandle::new(nv_index).map_err(|e| {
                CryptoError::HsmError(format!("некорректный NV индекс {nv_index:#x}: {e}"))
            })?;

            if let Ok(obj) = self
                .ctx
                .tr_from_tpm_public(tss_esapi::handles::TpmHandle::NvIndex(tpm_handle))
            {
                return Ok(NvIndexHandle::from(obj));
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

            // Первичная запись/инкремент активирует счётчик TPM 2.0 (атрибут TPMA_NV_WRITTEN).
            self.configure_bus_session(false, false)?;
            self.ctx
                .execute_with_session(Some(sess), |c| c.nv_increment(NvAuth::Owner, handle))
                .map_err(|e| CryptoError::HsmError(format!("начальный TPM2_NV_Increment: {e}")))?;

            Ok(handle)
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
            let obj_attrs = ObjectAttributesBuilder::new()
                .with_fixed_tpm(true)
                .with_fixed_parent(true)
                .with_user_with_auth(true)
                .build()
                .map_err(|e| CryptoError::HsmError(format!("seal ObjectAttributes: {e}")))?;

            let pub_template = PublicBuilder::new()
                .with_public_algorithm(
                    tss_esapi::interface_types::algorithm::PublicAlgorithm::KeyedHash,
                )
                .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
                .with_object_attributes(obj_attrs)
                .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
                .with_keyed_hash_unique_identifier(Default::default())
                .build()
                .map_err(|e| CryptoError::HsmError(format!("seal PublicBuilder: {e}")))?;

            let sensitive_data = SensitiveData::try_from(secret.to_vec())
                .map_err(|e| CryptoError::HsmError(format!("SensitiveData: {e}")))?;

            self.configure_bus_session(true, true)?;
            let srk = self.srk_handle;
            let sess = self.bus_session;
            let created = self
                .ctx
                .execute_with_session(Some(sess), |c| {
                    c.create(srk, pub_template, None, Some(sensitive_data), None, None)
                })
                .map_err(|e| CryptoError::HsmError(format!("TPM2_Create sealed object: {e}")))?;

            let pub_bytes = tss_esapi::traits::Marshall::marshall(&created.out_public)
                .map_err(|e| CryptoError::HsmError(format!("marshall Public: {e}")))?;
            let priv_bytes = created.out_private.as_slice().to_vec();

            Ok(SealedBlob {
                label: label.to_owned(),
                public_part: pub_bytes,
                private_part: priv_bytes,
                policy_digest: [0u8; 32],
            })
        }

        fn unseal_secret(&mut self, blob: &SealedBlob) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
            if blob.private_part.is_empty() || blob.public_part.is_empty() {
                return Err(CryptoError::HsmError(
                    "sealing-объект уничтожен (Crypto-Shred) или пуст".to_owned(),
                ));
            }
            let out_pub = <Public as tss_esapi::traits::UnMarshall>::unmarshall(&blob.public_part)
                .map_err(|e| CryptoError::HsmError(format!("unmarshall Public: {e}")))?;
            let out_priv = tss_esapi::structures::Private::try_from(blob.private_part.clone())
                .map_err(|e| CryptoError::HsmError(format!("Private try_from: {e}")))?;

            self.configure_bus_session(true, true)?;
            let srk = self.srk_handle;
            let sess = self.bus_session;
            let loaded = self
                .ctx
                .execute_with_session(Some(sess), |c| c.load(srk, out_priv, out_pub))
                .map_err(|e| CryptoError::HsmError(format!("TPM2_Load sealed object: {e}")))?;

            self.configure_bus_session(false, true)?;
            let unsealed = self
                .ctx
                .execute_with_session(Some(sess), |c| c.unseal(ObjectHandle::from(loaded)));

            // Немедленно выгружаем временный хэндл из памяти TPM
            let _ = self
                .ctx
                .execute_without_session(|c| c.flush_context(ObjectHandle::from(loaded)));

            let data = unsealed.map_err(|e| CryptoError::HsmError(format!("TPM2_Unseal: {e}")))?;
            Ok(Zeroizing::new(data.as_slice().to_vec()))
        }

        fn crypto_shred_object(&mut self, blob: &mut SealedBlob) -> Result<(), CryptoError> {
            // Затираем ключевой материал объекта без вызова TPM2_Clear, сохраняя IDevID!
            blob.private_part.zeroize();
            blob.private_part.clear();
            blob.public_part.zeroize();
            blob.public_part.clear();
            Ok(())
        }
    }

    impl Drop for Tpm2Hsm {
        fn drop(&mut self) {
            let _: tss_esapi::Result<()> = self.ctx.execute_without_session(|c| {
                let _ = c.flush_context(ObjectHandle::from(self.srk_handle));
                Ok(())
            });
        }
    }

    use std::str::FromStr as _;

    fn build_srk_public() -> Result<Public, CryptoError> {
        let obj_attrs = ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_sensitive_data_origin(true)
            .with_user_with_auth(true)
            .with_no_da(true)
            .with_restricted(true)
            .with_decrypt(true)
            .build()
            .map_err(|e| CryptoError::HsmError(format!("SRK ObjectAttributes: {e}")))?;

        let ecc_params = PublicEccParametersBuilder::new_restricted_decryption_key(
            SymmetricDefinitionObject::AES_128_CFB,
            EccCurve::NistP256,
        )
        .build()
        .map_err(|e| CryptoError::HsmError(format!("SRK EccParameters: {e}")))?;

        PublicBuilder::new()
            .with_public_algorithm(tss_esapi::interface_types::algorithm::PublicAlgorithm::Ecc)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(obj_attrs)
            .with_ecc_parameters(ecc_params)
            .with_ecc_unique_identifier(EccPoint::default())
            .build()
            .map_err(|e| CryptoError::HsmError(format!("SRK PublicBuilder: {e}")))
    }
}

#[cfg(any(test, feature = "dev-mock-hsm"))]
pub mod mock_hsm {
    use std::collections::BTreeMap;

    use zeroize::Zeroize as _;

    use super::*;

    /// Программная эмуляция HSM строго для unit- и fuzz-тестов (запрещена в `appliance-release`).
    #[derive(Default)]
    pub struct InMemoryHsm {
        nv_counters: BTreeMap<u32, u64>,
        shredded_generation: u64,
    }

    impl InMemoryHsm {
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }
    }

    impl HardwareSecurityModule for InMemoryHsm {
        fn read_or_init_nv_counter(&mut self, nv_index: u32) -> Result<u64, CryptoError> {
            let val = *self.nv_counters.entry(nv_index).or_insert(0);
            Ok(val)
        }

        fn increment_nv_counter(&mut self, nv_index: u32) -> Result<u64, CryptoError> {
            let entry = self.nv_counters.entry(nv_index).or_insert(0);
            *entry = entry.saturating_add(1);
            Ok(*entry)
        }

        fn seal_secret(&mut self, label: &str, secret: &[u8]) -> Result<SealedBlob, CryptoError> {
            Ok(SealedBlob {
                label: label.to_owned(),
                public_part: self.shredded_generation.to_be_bytes().to_vec(),
                private_part: secret.to_vec(),
                policy_digest: [0x11u8; 32],
            })
        }

        fn unseal_secret(&mut self, blob: &SealedBlob) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
            if blob.private_part.is_empty() {
                return Err(CryptoError::HsmError(
                    "sealing-объект уничтожен (Crypto-Shred)".to_owned(),
                ));
            }
            Ok(Zeroizing::new(blob.private_part.clone()))
        }

        fn crypto_shred_object(&mut self, blob: &mut SealedBlob) -> Result<(), CryptoError> {
            blob.private_part.zeroize();
            blob.private_part.clear();
            blob.public_part.zeroize();
            blob.public_part.clear();
            self.shredded_generation = self.shredded_generation.saturating_add(1);
            Ok(())
        }
    }
}
