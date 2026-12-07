//! Встроенный TPM-backed `Management Client CA` (X.509 v3 на ECDSA P-256 + RFC 8705 `x5t#S256`)
//! и персистентное запечатанное хранилище ключей устройства (`DeviceKeyStore`).

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use aws_lc_rs::agreement;
use aws_lc_rs::digest;
use aws_lc_rs::hkdf;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1, ED25519,
    EcdsaKeyPair, KeyPair as _, ML_DSA_65, ML_DSA_65_SIGNING, RSA_PKCS1_2048_8192_SHA256,
    RSA_PKCS1_2048_8192_SHA384, UnparsedPublicKey,
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD};
use picky_asn1::bit_string::BitString;
use picky_asn1::date::UTCTime;
use picky_asn1::restricted_string::Ia5String;
use picky_asn1::wrapper::{BitStringAsn1, ExplicitContextTag0, ExplicitContextTag3, IntegerAsn1};
use picky_asn1_x509::{
    AlgorithmIdentifier, Certificate, ExtendedKeyUsage, Extension, ExtensionView, Extensions,
    GeneralName, KeyUsage, Name, PublicKey, SubjectPublicKeyInfo, TbsCertificate, Time, Validity,
    Version, oids,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::hsm::{HardwareSecurityModule, NV_INDEX_BOOT_AUDIT_EPOCH, SealedBlob};
use crate::hybrid_sig::{HybridKeyMaterial, HybridKeyPair};

/// Максимально допустимый размер DER-сертификата клиента (32 КиБ).
pub const MAX_CLIENT_CERT_DER_BYTES: usize = 32 * 1024;

/// Запечатанное представление встроенного `Management Client CA`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedClientCa {
    pub ca_cert_der: Vec<u8>,
    pub ca_private_pkcs8_sealed: SealedBlob,
}

/// Выпущенный клиентский сертификат управления (mTLS) с отпечатком `RFC 8705 x5t#S256`.
#[derive(Clone)]
pub struct IssuedClientCert {
    pub common_name: String,
    pub serial_hex: String,
    pub cert_der: Vec<u8>,
    pub private_key_pkcs8_der: Zeroizing<Vec<u8>>,
    pub x5t_s256: String,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
}

/// Результат успешной криптографической верификации клиентского X.509 v3 сертификата.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedClientCert {
    pub common_name: String,
    pub serial_hex: String,
    pub x5t_s256: String,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
}

/// Генерирует самоподписанный X.509 v3 TLS-сертификат сервера (`ECDSA P-256`, `serverAuth`, SAN DNS + `127.0.0.1`).
/// Возвращает `(cert_der, private_key_pkcs8_der)`.
pub fn generate_self_signed_tls_server_cert(
    common_name: &str,
    san_dns_names: &[&str],
    now_unix: u64,
    ttl_secs: u64,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
    if common_name.trim().is_empty() || ttl_secs == 0 {
        return Err(CryptoError::SigningFailed(
            "некорректные параметры генерации TLS-сертификата сервера".to_owned(),
        ));
    }
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|e| CryptoError::SigningFailed(format!("TLS server P-256 keygen: {e}")))?;
    let pkcs8_der = Zeroizing::new(pkcs8.as_ref().to_vec());
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8_der)
        .map_err(|e| CryptoError::SigningFailed(format!("TLS server P-256 load: {e}")))?;

    let subject = Name::new_common_name(common_name);
    let not_after = now_unix.saturating_add(ttl_secs);
    let mut ku = KeyUsage::new(1);
    ku.set_digital_signature(true);

    let mut san_entries: Vec<GeneralName> = Vec::new();
    for &dns in san_dns_names {
        if let Ok(ia5) = Ia5String::from_string(dns.to_owned()) {
            san_entries.push(GeneralName::DnsName(ia5.into()));
        }
    }
    if san_entries.is_empty()
        && let Ok(ia5) = Ia5String::from_string(common_name.to_owned())
    {
        san_entries.push(GeneralName::DnsName(ia5.into()));
    }
    san_entries.push(GeneralName::IpAddress(vec![127, 0, 0, 1].into()));

    let tbs = TbsCertificate {
        version: ExplicitContextTag0(Version::V3),
        serial_number: random_positive_serial()?,
        signature: AlgorithmIdentifier::new_ecdsa_with_sha256(),
        issuer: subject.clone(),
        validity: Validity {
            not_before: unix_to_asn1_time(now_unix)?,
            not_after: unix_to_asn1_time(not_after)?,
        },
        subject,
        subject_public_key_info: SubjectPublicKeyInfo::new_ec_key(
            oids::secp256r1(),
            BitString::with_bytes(key.public_key().as_ref().to_vec()),
        ),
        extensions: ExplicitContextTag3(Extensions(vec![
            Extension::new_basic_constraints(false, None),
            Extension::new_key_usage(ku),
            Extension::new_extended_key_usage(ExtendedKeyUsage::new(vec![oids::kp_server_auth()])),
            Extension::new_subject_alt_name(san_entries),
        ])),
    };

    let cert = sign_tbs_certificate(tbs, &key)?;
    let cert_der = picky_asn1_der::to_vec(&cert)
        .map_err(|e| CryptoError::SigningFailed(format!("TLS server cert DER encode: {e}")))?;
    Ok((cert_der, pkcs8_der))
}

/// Встроенный корневой удостоверяющий центр клиентских mTLS-сертификатов (`ECDSA P-256 + SHA-256`).
pub struct ManagementClientCa {
    ca_key: EcdsaKeyPair,
    ca_pkcs8_der: Zeroizing<Vec<u8>>,
    ca_cert_der: Vec<u8>,
    ca_cert: Certificate,
}

impl ManagementClientCa {
    /// Генерирует новый самоподписанный X.509 v3 корневой CA (`CA=true`, `pathLenConstraint=0`).
    pub fn generate(common_name: &str, now_unix: u64, ttl_secs: u64) -> Result<Self, CryptoError> {
        if common_name.trim().is_empty() || ttl_secs == 0 {
            return Err(CryptoError::HsmError(
                "некорректные параметры генерации ManagementClientCa".to_owned(),
            ));
        }
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|e| CryptoError::SigningFailed(format!("CA P-256 keygen: {e}")))?;
        let ca_pkcs8_der = Zeroizing::new(pkcs8.as_ref().to_vec());
        let ca_key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &ca_pkcs8_der)
            .map_err(|e| CryptoError::SigningFailed(format!("CA P-256 load: {e}")))?;

        let subject = Name::new_common_name(common_name);
        let not_after = now_unix.saturating_add(ttl_secs);
        let mut ku = KeyUsage::new(7);
        ku.set_key_cert_sign(true);
        ku.set_crl_sign(true);

        let tbs = TbsCertificate {
            version: ExplicitContextTag0(Version::V3),
            serial_number: random_positive_serial()?,
            signature: AlgorithmIdentifier::new_ecdsa_with_sha256(),
            issuer: subject.clone(),
            validity: Validity {
                not_before: unix_to_asn1_time(now_unix)?,
                not_after: unix_to_asn1_time(not_after)?,
            },
            subject,
            subject_public_key_info: SubjectPublicKeyInfo::new_ec_key(
                oids::secp256r1(),
                BitString::with_bytes(ca_key.public_key().as_ref().to_vec()),
            ),
            extensions: ExplicitContextTag3(Extensions(vec![
                Extension::new_basic_constraints(true, 0),
                Extension::new_key_usage(ku),
            ])),
        };

        let cert = sign_tbs_certificate(tbs, &ca_key)?;
        let ca_cert_der = picky_asn1_der::to_vec(&cert)
            .map_err(|e| CryptoError::SigningFailed(format!("CA cert DER encode: {e}")))?;

        Ok(Self {
            ca_key,
            ca_pkcs8_der,
            ca_cert_der,
            ca_cert: cert,
        })
    }

    /// Возвращает DER-представление корневого сертификата CA.
    #[must_use]
    pub fn ca_cert_der(&self) -> &[u8] {
        &self.ca_cert_der
    }

    /// Запечатывает приватный ключ CA внутри TPM 2.0 / HSM.
    pub fn seal_to_hsm(
        &self,
        hsm: &mut dyn HardwareSecurityModule,
    ) -> Result<SealedClientCa, CryptoError> {
        let sealed = hsm.seal_secret("mgmt-client-ca-p256", self.ca_pkcs8_der.as_slice())?;
        Ok(SealedClientCa {
            ca_cert_der: self.ca_cert_der.clone(),
            ca_private_pkcs8_sealed: sealed,
        })
    }

    /// Распечатывает CA из TPM 2.0 / HSM и криптографически проверяет привязку сертификата к ключу.
    pub fn unseal_from_hsm(
        sealed: &SealedClientCa,
        hsm: &mut dyn HardwareSecurityModule,
    ) -> Result<Self, CryptoError> {
        let ca_pkcs8_der = hsm.unseal_secret(&sealed.ca_private_pkcs8_sealed)?;
        let ca_key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &ca_pkcs8_der)
            .map_err(|e| CryptoError::HsmError(format!("unseal CA P-256 key: {e}")))?;
        let (ca_tbs_raw, ca_sig_bytes) =
            validate_canonical_x509_ecdsa_p256_envelope(&sealed.ca_cert_der)?;
        let ca_cert: Certificate = picky_asn1_der::from_bytes(&sealed.ca_cert_der)
            .map_err(|e| CryptoError::HsmError(format!("parse CA cert DER: {e}")))?;
        if ca_cert.tbs_certificate.version.0 != Version::V3
            || ca_cert.signature_algorithm != AlgorithmIdentifier::new_ecdsa_with_sha256()
            || ca_cert.tbs_certificate.signature != AlgorithmIdentifier::new_ecdsa_with_sha256()
            || ca_cert.basic_constraints().and_then(|bc| bc.ca()) != Some(true)
        {
            return Err(CryptoError::HsmError(
                "невалидные метаданные корневого сертификата Management Client CA".to_owned(),
            ));
        }
        let ca_spki_pub =
            extract_p256_spki_uncompressed_point(&ca_cert.tbs_certificate.subject_public_key_info)?;
        if ca_spki_pub != ca_key.public_key().as_ref() {
            return Err(CryptoError::HsmError(
                "SubjectPublicKeyInfo корневого CA не совпадает с ключом из TPM".to_owned(),
            ));
        }
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, ca_key.public_key().as_ref())
            .verify(ca_tbs_raw, ca_sig_bytes)
            .map_err(|_| {
                CryptoError::HsmError(
                    "подпись ca_cert_der не соответствует распечатанному ключу CA из TPM"
                        .to_owned(),
                )
            })?;
        Ok(Self {
            ca_key,
            ca_pkcs8_der,
            ca_cert_der: sealed.ca_cert_der.clone(),
            ca_cert,
        })
    }

    /// Выпускает клиентский X.509 v3 сертификат (`CA=false`) с подписью этого CA.
    pub fn issue_client_cert(
        &self,
        client_cn: &str,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<IssuedClientCert, CryptoError> {
        if client_cn.trim().is_empty() || ttl_secs == 0 {
            return Err(CryptoError::SigningFailed(
                "некорректные параметры выпуска клиентского сертификата".to_owned(),
            ));
        }
        let rng = SystemRandom::new();
        let client_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|e| CryptoError::SigningFailed(format!("client P-256 keygen: {e}")))?;
        let client_key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, client_pkcs8.as_ref())
                .map_err(|e| CryptoError::SigningFailed(format!("client P-256 load: {e}")))?;

        let serial = random_positive_serial()?;
        let serial_hex = bytes_to_hex(serial.as_unsigned_bytes_be());
        let not_after = now_unix.saturating_add(ttl_secs);
        let mut ku = KeyUsage::new(1);
        ku.set_digital_signature(true);

        let tbs = TbsCertificate {
            version: ExplicitContextTag0(Version::V3),
            serial_number: serial,
            signature: AlgorithmIdentifier::new_ecdsa_with_sha256(),
            issuer: self.ca_cert.tbs_certificate.subject.clone(),
            validity: Validity {
                not_before: unix_to_asn1_time(now_unix)?,
                not_after: unix_to_asn1_time(not_after)?,
            },
            subject: Name::new_common_name(client_cn),
            subject_public_key_info: SubjectPublicKeyInfo::new_ec_key(
                oids::secp256r1(),
                BitString::with_bytes(client_key.public_key().as_ref().to_vec()),
            ),
            extensions: ExplicitContextTag3(Extensions(vec![
                Extension::new_basic_constraints(false, None),
                Extension::new_key_usage(ku),
                Extension::new_extended_key_usage(ExtendedKeyUsage::new(vec![
                    oids::kp_client_auth(),
                ])),
            ])),
        };

        let cert = sign_tbs_certificate(tbs, &self.ca_key)?;
        let cert_der = picky_asn1_der::to_vec(&cert)
            .map_err(|e| CryptoError::SigningFailed(format!("client cert DER encode: {e}")))?;
        let x5t_s256 = compute_rfc8705_x5t_s256(&cert_der);

        Ok(IssuedClientCert {
            common_name: client_cn.to_owned(),
            serial_hex,
            cert_der,
            private_key_pkcs8_der: Zeroizing::new(client_pkcs8.as_ref().to_vec()),
            x5t_s256,
            not_before_unix: now_unix,
            not_after_unix: not_after,
        })
    }

    /// Выпускает серверный X.509 v3 сертификат (`CA=false`, `EKU=serverAuth`, `SAN=DNS:<dns_name>`)
    /// для `DoT`, `HA mTLS` и `Companion VM` диода телеметрии.
    pub fn issue_server_cert(
        &self,
        dns_name: &str,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<IssuedClientCert, CryptoError> {
        if dns_name.trim().is_empty() || ttl_secs == 0 {
            return Err(CryptoError::SigningFailed(
                "некорректные параметры выпуска серверного сертификата".to_owned(),
            ));
        }
        let rng = SystemRandom::new();
        let srv_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|e| CryptoError::SigningFailed(format!("server P-256 keygen: {e}")))?;
        let srv_key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, srv_pkcs8.as_ref())
            .map_err(|e| CryptoError::SigningFailed(format!("server P-256 load: {e}")))?;

        let serial = random_positive_serial()?;
        let serial_hex = bytes_to_hex(serial.as_unsigned_bytes_be());
        let not_after = now_unix.saturating_add(ttl_secs);
        let mut ku = KeyUsage::new(1);
        ku.set_digital_signature(true);

        let ia5 = Ia5String::from_string(dns_name.to_owned())
            .map_err(|e| CryptoError::SigningFailed(format!("SAN DNS Ia5String: {e}")))?;
        let san_ext = Extension::new_subject_alt_name(vec![GeneralName::DnsName(ia5.into())]);

        let tbs = TbsCertificate {
            version: ExplicitContextTag0(Version::V3),
            serial_number: serial,
            signature: AlgorithmIdentifier::new_ecdsa_with_sha256(),
            issuer: self.ca_cert.tbs_certificate.subject.clone(),
            validity: Validity {
                not_before: unix_to_asn1_time(now_unix)?,
                not_after: unix_to_asn1_time(not_after)?,
            },
            subject: Name::new_common_name(dns_name),
            subject_public_key_info: SubjectPublicKeyInfo::new_ec_key(
                oids::secp256r1(),
                BitString::with_bytes(srv_key.public_key().as_ref().to_vec()),
            ),
            extensions: ExplicitContextTag3(Extensions(vec![
                Extension::new_basic_constraints(false, None),
                Extension::new_key_usage(ku),
                Extension::new_extended_key_usage(ExtendedKeyUsage::new(vec![
                    oids::kp_server_auth(),
                ])),
                san_ext,
            ])),
        };

        let cert = sign_tbs_certificate(tbs, &self.ca_key)?;
        let cert_der = picky_asn1_der::to_vec(&cert)
            .map_err(|e| CryptoError::SigningFailed(format!("server cert DER encode: {e}")))?;
        let x5t_s256 = compute_rfc8705_x5t_s256(&cert_der);

        Ok(IssuedClientCert {
            common_name: dns_name.to_owned(),
            serial_hex,
            cert_der,
            private_key_pkcs8_der: Zeroizing::new(srv_pkcs8.as_ref().to_vec()),
            x5t_s256,
            not_before_unix: now_unix,
            not_after_unix: not_after,
        })
    }

    /// Проверяет DER-сертификат клиента: X.509 v3, `CA=false`, издатель = этот CA, срок действия
    /// `notBefore <= now_unix <= notAfter` и реальная подпись `ECDSA P-256 SHA-256` над исходным `TBSCertificate` DER.
    pub fn verify_client_cert_der(
        &self,
        cert_der: &[u8],
        now_unix: u64,
    ) -> Result<VerifiedClientCert, CryptoError> {
        if cert_der.is_empty() || cert_der.len() > MAX_CLIENT_CERT_DER_BYTES {
            return Err(CryptoError::MalformedEnvelope(
                "недопустимый размер DER клиентского сертификата".to_owned(),
            ));
        }
        // Строгая побайтовая проверка каноничности внешнего конверта DER (SEQUENCE, signatureAlgorithm,
        // signatureValue BIT STRING с unused_bits == 0, без хвостовых полей и без пустого BIT STRING)
        // выполняется ДО десериализации и криптографической проверки.
        let (tbs_raw, sig_bytes) = validate_canonical_x509_ecdsa_p256_envelope(cert_der)?;
        let cert: Certificate = picky_asn1_der::from_bytes(cert_der)
            .map_err(|e| CryptoError::MalformedEnvelope(format!("X.509 DER parse: {e}")))?;

        if cert.tbs_certificate.version.0 != Version::V3 {
            return Err(CryptoError::MalformedEnvelope(
                "требуется сертификат X.509 v3".to_owned(),
            ));
        }
        if cert.signature_algorithm != AlgorithmIdentifier::new_ecdsa_with_sha256()
            || cert.tbs_certificate.signature != AlgorithmIdentifier::new_ecdsa_with_sha256()
        {
            return Err(CryptoError::MalformedEnvelope(
                "поддерживается только подпись ECDSA P-256 SHA-256".to_owned(),
            ));
        }
        let Some(bc) = cert.basic_constraints() else {
            return Err(CryptoError::MalformedEnvelope(
                "у клиентского сертификата отсутствует расширение BasicConstraints".to_owned(),
            ));
        };
        if bc.ca() == Some(true) {
            return Err(CryptoError::MalformedEnvelope(
                "CA-сертификат не может использоваться как клиентский mTLS-сертификат".to_owned(),
            ));
        }

        // Проверяем срок действия самого корневого CA на момент now_unix.
        let ca_not_before = asn1_time_to_unix(&self.ca_cert.tbs_certificate.validity.not_before)?;
        let ca_not_after = asn1_time_to_unix(&self.ca_cert.tbs_certificate.validity.not_after)?;
        if now_unix < ca_not_before || now_unix > ca_not_after {
            return Err(CryptoError::MalformedEnvelope(format!(
                "корневой Management Client CA вне срока действия (now={now_unix}, valid={ca_not_before}..={ca_not_after})"
            )));
        }

        let mut seen_ext_oids = std::collections::BTreeSet::new();
        let mut has_digital_signature_ku = false;
        let mut has_client_auth_eku = false;
        for ext in &cert.tbs_certificate.extensions.0.0 {
            let oid_str = format!("{:?}", ext.extn_id().0);
            if !seen_ext_oids.insert(oid_str) {
                return Err(CryptoError::MalformedEnvelope(
                    "обнаружено дублирующееся расширение X.509 в клиентском сертификате".to_owned(),
                ));
            }
            match ext.extn_value() {
                ExtensionView::BasicConstraints(_)
                | ExtensionView::SubjectAltName(_)
                | ExtensionView::SubjectKeyIdentifier(_)
                | ExtensionView::AuthorityKeyIdentifier(_) => {}
                ExtensionView::KeyUsage(ku) => {
                    if ku.digital_signature() {
                        has_digital_signature_ku = true;
                    }
                }
                ExtensionView::ExtendedKeyUsage(eku) => {
                    if eku.contains(oids::kp_client_auth()) {
                        has_client_auth_eku = true;
                    }
                }
                _ => {
                    if ext.critical() {
                        return Err(CryptoError::MalformedEnvelope(
                            "неизвестное критическое расширение X.509 в клиентском сертификате"
                                .to_owned(),
                        ));
                    }
                }
            }
        }
        if !has_digital_signature_ku {
            return Err(CryptoError::MalformedEnvelope(
                "клиентский сертификат должен иметь KeyUsage::digitalSignature".to_owned(),
            ));
        }
        if !has_client_auth_eku {
            return Err(CryptoError::MalformedEnvelope(
                "клиентский сертификат должен иметь ExtendedKeyUsage::id-kp-clientAuth".to_owned(),
            ));
        }
        if cert.tbs_certificate.issuer != self.ca_cert.tbs_certificate.subject {
            return Err(CryptoError::MalformedEnvelope(
                "издатель клиентского сертификата не совпадает с Management Client CA".to_owned(),
            ));
        }

        let not_before_unix = asn1_time_to_unix(&cert.tbs_certificate.validity.not_before)?;
        let not_after_unix = asn1_time_to_unix(&cert.tbs_certificate.validity.not_after)?;
        if now_unix < not_before_unix || now_unix > not_after_unix {
            return Err(CryptoError::MalformedEnvelope(format!(
                "сертификат вне срока действия (now={now_unix}, valid={not_before_unix}..={not_after_unix})"
            )));
        }

        // Обязательная проверка SubjectPublicKeyInfo конечного сертификата (EC P-256 на кривой, unused_bits == 0).
        let _leaf_pub_point =
            extract_p256_spki_uncompressed_point(&cert.tbs_certificate.subject_public_key_info)?;

        // Проверяем подпись CA над точными DER-байтами TBSCertificate (каноничность и low-S уже проверены).
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, self.ca_key.public_key().as_ref())
            .verify(tbs_raw, sig_bytes)
            .map_err(|_| {
                CryptoError::MalformedEnvelope(
                    "подпись клиентского сертификата не прошла проверку Management Client CA"
                        .to_owned(),
                )
            })?;

        let common_name = cert
            .tbs_certificate
            .subject
            .find_common_name()
            .ok_or_else(|| {
                CryptoError::MalformedEnvelope(
                    "у клиентского сертификата отсутствует CN".to_owned(),
                )
            })?
            .to_utf8_lossy()
            .into_owned();

        let serial_hex = bytes_to_hex(cert.tbs_certificate.serial_number.as_unsigned_bytes_be());
        let x5t_s256 = compute_rfc8705_x5t_s256(cert_der);

        Ok(VerifiedClientCert {
            common_name,
            serial_hex,
            x5t_s256,
            not_before_unix,
            not_after_unix,
        })
    }
}

/// Вычисляет отпечаток клиентского сертификата по RFC 8705 (`x5t#S256` = `base64url(SHA-256(cert_der))`).
#[must_use]
pub fn compute_rfc8705_x5t_s256(cert_der: &[u8]) -> String {
    let d = digest::digest(&digest::SHA256, cert_der);
    URL_SAFE_NO_PAD.encode(d.as_ref())
}

/// Персистентное хранилище TPM-запечатанных ключей устройства (`/var/lib/firewall/keystore`).
pub struct DeviceKeyStore {
    dir: PathBuf,
    device_signer: HybridKeyPair,
    client_ca: ManagementClientCa,
    audit_master_secret: Zeroizing<[u8; 32]>,
}

struct KeyLen32;
impl hkdf::KeyType for KeyLen32 {
    fn len(&self) -> usize {
        32
    }
}

impl DeviceKeyStore {
    /// Загружает существующие запечатанные ключи из `dir` либо инициализирует и запечатывает их через HSM.
    pub fn load_or_init(
        dir: &Path,
        hsm: &mut dyn HardwareSecurityModule,
        now_unix: u64,
    ) -> Result<Self, CryptoError> {
        fs::create_dir_all(dir)
            .map_err(|e| CryptoError::HsmError(format!("create keystore dir: {e}")))?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| CryptoError::HsmError(format!("chmod 0700 keystore dir: {e}")))?;

        let signer_path = dir.join("device_hybrid_key.sealed.json");
        let ca_path = dir.join("mgmt_client_ca.sealed.json");
        let audit_path = dir.join("audit_master_secret.sealed.json");

        let device_signer = if signer_path.exists() {
            let blob: SealedBlob = read_json_no_symlink(&signer_path)?;
            let mat_bytes = hsm.unseal_secret(&blob)?;
            let mat: HybridKeyMaterial = serde_json::from_slice(&mat_bytes)
                .map_err(|e| CryptoError::HsmError(format!("parse unsealed hybrid key: {e}")))?;
            HybridKeyPair::from_material(&mat)?
        } else {
            let kp = HybridKeyPair::generate()?;
            let mat = kp.export_material()?;
            let mat_bytes = Zeroizing::new(
                serde_json::to_vec(&mat)
                    .map_err(|e| CryptoError::HsmError(format!("encode hybrid key: {e}")))?,
            );
            let blob = hsm.seal_secret("device-hybrid-signer", mat_bytes.as_slice())?;
            write_json_0600_atomic(&signer_path, &blob)?;
            kp
        };

        let client_ca = if ca_path.exists() {
            let sealed: SealedClientCa = read_json_no_symlink(&ca_path)?;
            ManagementClientCa::unseal_from_hsm(&sealed, hsm)?
        } else {
            // Корневой CA управления на 10 лет
            let ca = ManagementClientCa::generate(
                "Rust-Firewall-Management-Client-CA",
                now_unix,
                10 * 365 * 86_400,
            )?;
            let sealed = ca.seal_to_hsm(hsm)?;
            write_json_0600_atomic(&ca_path, &sealed)?;
            ca
        };

        let audit_master_secret = if audit_path.exists() {
            let blob: SealedBlob = read_json_no_symlink(&audit_path)?;
            let raw = hsm.unseal_secret(&blob)?;
            if raw.len() != 32 {
                return Err(CryptoError::HsmError(
                    "неверная длина audit_master_secret".to_owned(),
                ));
            }
            let mut key = Zeroizing::new([0u8; 32]);
            key.copy_from_slice(&raw);
            key
        } else {
            let mut key = Zeroizing::new([0u8; 32]);
            aws_lc_rs::rand::fill(&mut key[..]).map_err(|_| {
                CryptoError::HsmError("RNG error для audit_master_secret".to_owned())
            })?;
            let blob = hsm.seal_secret("audit-master-secret", &key[..])?;
            write_json_0600_atomic(&audit_path, &blob)?;
            key
        };

        Ok(Self {
            dir: dir.to_path_buf(),
            device_signer,
            client_ca,
            audit_master_secret,
        })
    }

    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    #[must_use]
    pub fn device_signer(&self) -> &HybridKeyPair {
        &self.device_signer
    }

    #[must_use]
    pub fn client_ca(&self) -> &ManagementClientCa {
        &self.client_ca
    }

    /// Атомарно увеличивает `NV_INDEX_BOOT_AUDIT_EPOCH` в HSM и выводит уникальный начальный
    /// HMAC-ключ `AuditRatchet` для новой эпохи перезагрузки через `HKDF-SHA256`.
    pub fn derive_boot_audit_key(
        &self,
        hsm: &mut dyn HardwareSecurityModule,
    ) -> Result<(u64, Zeroizing<[u8; 32]>), CryptoError> {
        let boot_epoch = hsm.increment_nv_counter(NV_INDEX_BOOT_AUDIT_EPOCH)?;
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"FW-AUDIT-BOOT-KEY-V1");
        let prk = salt.extract(&self.audit_master_secret[..]);
        let epoch_be = boot_epoch.to_be_bytes();
        let info = [&epoch_be[..]];
        let okm = prk
            .expand(&info, KeyLen32)
            .map_err(|_| CryptoError::HsmError("HKDF expand для boot audit key".to_owned()))?;
        let mut initial_key = Zeroizing::new([0u8; 32]);
        okm.fill(&mut initial_key[..])
            .map_err(|_| CryptoError::HsmError("HKDF fill для boot audit key".to_owned()))?;
        Ok((boot_epoch, initial_key))
    }
}

fn sign_tbs_certificate(
    tbs: TbsCertificate,
    ca_key: &EcdsaKeyPair,
) -> Result<Certificate, CryptoError> {
    let tbs_der = picky_asn1_der::to_vec(&tbs)
        .map_err(|e| CryptoError::SigningFailed(format!("TBS DER encode: {e}")))?;
    let rng = SystemRandom::new();
    let sig = ca_key
        .sign(&rng, &tbs_der)
        .map_err(|e| CryptoError::SigningFailed(format!("ECDSA P-256 sign TBS: {e}")))?;
    let canonical_sig = normalize_p256_der_sig_low_s(sig.as_ref())?;
    Ok(Certificate {
        tbs_certificate: tbs,
        signature_algorithm: AlgorithmIdentifier::new_ecdsa_with_sha256(),
        signature_value: BitStringAsn1(BitString::with_bytes(canonical_sig)),
    })
}

/// Порядок группы NIST P-256 (`n`).
const P256_ORDER_N: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

/// Половина порядка группы NIST P-256 (`floor(n / 2)`).
const P256_HALF_ORDER_N: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42, 0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8,
];

fn sub_be_32(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow: u16 = 0;
    for i in (0..32).rev() {
        let av = u16::from(a[i]);
        let bv = u16::from(b[i]) + borrow;
        if av >= bv {
            out[i] = (av - bv) as u8;
            borrow = 0;
        } else {
            out[i] = (av + 256 - bv) as u8;
            borrow = 1;
        }
    }
    out
}

fn parse_canonical_der_uint32_be(der: &[u8]) -> Result<([u8; 32], usize), CryptoError> {
    if der.first().copied() != Some(0x02) {
        return Err(CryptoError::MalformedEnvelope(
            "ECDSA DER элемент должен иметь тег INTEGER (0x02)".to_owned(),
        ));
    }
    let (val_len, hdr_len) = parse_der_tlv_len(&der[1..])?;
    let val_start = 1 + hdr_len;
    let val_end = val_start.checked_add(val_len).ok_or_else(|| {
        CryptoError::MalformedEnvelope("переполнение длины DER INTEGER".to_owned())
    })?;
    if val_len == 0 || val_end > der.len() {
        return Err(CryptoError::MalformedEnvelope(
            "некорректная длина DER INTEGER в ECDSA подписи".to_owned(),
        ));
    }
    let raw = &der[val_start..val_end];
    // Строго положительное минимальное DER целое:
    if (raw[0] & 0x80) != 0 {
        return Err(CryptoError::MalformedEnvelope(
            "отрицательный DER INTEGER в ECDSA подписи".to_owned(),
        ));
    }
    if raw.len() > 1 && raw[0] == 0x00 && (raw[1] & 0x80) == 0 {
        return Err(CryptoError::MalformedEnvelope(
            "неканонический ведущий 0x00 в DER INTEGER ECDSA подписи".to_owned(),
        ));
    }
    let trimmed = if raw[0] == 0x00 { &raw[1..] } else { raw };
    if trimmed.is_empty() || trimmed.len() > 32 {
        return Err(CryptoError::MalformedEnvelope(
            "размер координаты P-256 вне диапазона 1..=32 байт".to_owned(),
        ));
    }
    let mut out = [0u8; 32];
    out[32 - trimmed.len()..].copy_from_slice(trimmed);
    Ok((out, val_end))
}

fn encode_canonical_der_uint32(val: &[u8; 32]) -> Vec<u8> {
    let first_nz = val.iter().position(|&b| b != 0).unwrap_or(31);
    let slice = &val[first_nz..];
    let needs_pad = (slice[0] & 0x80) != 0;
    let len = slice.len() + usize::from(needs_pad);
    let mut out = Vec::with_capacity(2 + len);
    out.push(0x02);
    out.push(len as u8);
    if needs_pad {
        out.push(0x00);
    }
    out.extend_from_slice(slice);
    out
}

fn parse_p256_der_rs(sig_bytes: &[u8]) -> Result<([u8; 32], [u8; 32]), CryptoError> {
    if sig_bytes.first().copied() != Some(0x30) {
        return Err(CryptoError::MalformedEnvelope(
            "ECDSA DER подпись должна начинаться с SEQUENCE (0x30)".to_owned(),
        ));
    }
    let (seq_len, hdr_len) = parse_der_tlv_len(&sig_bytes[1..])?;
    let seq_start = 1 + hdr_len;
    if seq_start.checked_add(seq_len) != Some(sig_bytes.len()) {
        return Err(CryptoError::MalformedEnvelope(
            "неканоническая длина или хвостовые байты в ECDSA DER подписи".to_owned(),
        ));
    }
    let body = &sig_bytes[seq_start..];
    let (r, r_consumed) = parse_canonical_der_uint32_be(body)?;
    let (s, s_consumed) = parse_canonical_der_uint32_be(&body[r_consumed..])?;
    if r_consumed + s_consumed != body.len() {
        return Err(CryptoError::MalformedEnvelope(
            "лишние байты внутри SEQUENCE ECDSA DER подписи".to_owned(),
        ));
    }
    if r == [0u8; 32] || r >= P256_ORDER_N || s == [0u8; 32] || s >= P256_ORDER_N {
        return Err(CryptoError::MalformedEnvelope(
            "компоненты (r, s) ECDSA P-256 вне диапазона (0, n)".to_owned(),
        ));
    }
    Ok((r, s))
}

fn normalize_p256_der_sig_low_s(sig_bytes: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let (r, mut s) = parse_p256_der_rs(sig_bytes)?;
    if s > P256_HALF_ORDER_N {
        s = sub_be_32(&P256_ORDER_N, &s);
    }
    let r_der = encode_canonical_der_uint32(&r);
    let s_der = encode_canonical_der_uint32(&s);
    let total_len = r_der.len() + s_der.len();
    let mut out = Vec::with_capacity(2 + total_len);
    out.push(0x30);
    out.push(total_len as u8);
    out.extend_from_slice(&r_der);
    out.extend_from_slice(&s_der);
    Ok(out)
}

fn validate_canonical_p256_low_s_der_sig(sig_bytes: &[u8]) -> Result<(), CryptoError> {
    let (_r, s) = parse_p256_der_rs(sig_bytes)?;
    if s > P256_HALF_ORDER_N {
        return Err(CryptoError::MalformedEnvelope(
            "обнаружена high-S пластичная ECDSA P-256 подпись (запрещено для x5t#S256)".to_owned(),
        ));
    }
    Ok(())
}

fn random_positive_serial() -> Result<IntegerAsn1, CryptoError> {
    let mut bytes = [0u8; 16];
    aws_lc_rs::rand::fill(&mut bytes)
        .map_err(|_| CryptoError::SigningFailed("RNG error для serialNumber".to_owned()))?;
    // Гарантируем строго положительное ASN.1 целое (старший бит = 0, не все нули).
    bytes[0] &= 0x7F;
    if bytes.iter().all(|&b| b == 0) {
        bytes[15] = 1;
    }
    Ok(IntegerAsn1::from_bytes_be_unsigned(bytes.to_vec()))
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use core::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Канонический DER `AlgorithmIdentifier` для `ecdsa-with-SHA256` (`1.2.840.10045.4.3.2`, RFC 5758 §3.2 — без NULL).
const CANONICAL_ECDSA_WITH_SHA256_ALG_DER: &[u8] = &[
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
];

/// Максимально допустимый размер одного PEM/DER бандла корневых сертификатов (1 МиБ).
const MAX_CERT_BUNDLE_BYTES: usize = 1024 * 1024;
/// Максимальная глубина проверяемой цепочки X.509 (leaf + до 4 промежуточных/корневых CA).
const MAX_X509_CHAIN_LEN: usize = 5;

/// Разбирает PEM-бандл (один или несколько блоков `-----BEGIN CERTIFICATE-----`) либо одиночный DER-сертификат.
pub fn parse_pem_or_der_cert_bundle(raw: &[u8]) -> Result<Vec<Vec<u8>>, CryptoError> {
    if raw.is_empty() || raw.len() > MAX_CERT_BUNDLE_BYTES {
        return Err(CryptoError::MalformedEnvelope(
            "недопустимый размер PEM/DER бандла сертификатов".to_owned(),
        ));
    }
    if let Ok(text) = std::str::from_utf8(raw)
        && text.contains("-----BEGIN CERTIFICATE-----")
    {
        let mut out = Vec::new();
        let mut inside = false;
        let mut b64_buf = String::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed == "-----BEGIN CERTIFICATE-----" {
                if inside {
                    return Err(CryptoError::MalformedEnvelope(
                        "вложенный блок BEGIN CERTIFICATE в PEM".to_owned(),
                    ));
                }
                inside = true;
                b64_buf.clear();
            } else if trimmed == "-----END CERTIFICATE-----" {
                if !inside {
                    return Err(CryptoError::MalformedEnvelope(
                        "неожиданный END CERTIFICATE в PEM".to_owned(),
                    ));
                }
                let der = BASE64_STD.decode(b64_buf.as_bytes()).map_err(|e| {
                    CryptoError::MalformedEnvelope(format!(
                        "невалидный base64 в PEM сертификате: {e}"
                    ))
                })?;
                if der.is_empty() || der.len() > MAX_CLIENT_CERT_DER_BYTES || der[0] != 0x30 {
                    return Err(CryptoError::MalformedEnvelope(
                        "некорректный DER внутри PEM блока сертификата".to_owned(),
                    ));
                }
                out.push(der);
                inside = false;
                b64_buf.clear();
            } else if inside {
                b64_buf.push_str(trimmed);
            }
        }
        if inside || out.is_empty() {
            return Err(CryptoError::MalformedEnvelope(
                "незавершённый или пустой PEM-бандл сертификатов".to_owned(),
            ));
        }
        return Ok(out);
    }

    if raw.len() > MAX_CLIENT_CERT_DER_BYTES || raw[0] != 0x30 {
        return Err(CryptoError::MalformedEnvelope(
            "некорректный одиночный DER сертификат".to_owned(),
        ));
    }
    Ok(vec![raw.to_vec()])
}

/// Проверяет срок действия сертификата X.509 (`notBefore <= now_unix <= notAfter`) и возвращает `(not_before, not_after)`.
pub fn verify_x509_cert_validity(
    cert: &Certificate,
    now_unix: u64,
) -> Result<(u64, u64), CryptoError> {
    let not_before = asn1_time_to_unix(&cert.tbs_certificate.validity.not_before)?;
    let not_after = asn1_time_to_unix(&cert.tbs_certificate.validity.not_after)?;
    if now_unix < not_before || now_unix > not_after {
        return Err(CryptoError::MalformedEnvelope(format!(
            "сертификат X.509 вне срока действия (now={now_unix}, valid={not_before}..={not_after})"
        )));
    }
    Ok((not_before, not_after))
}

/// Строго извлекает `(tbs_raw, signature_bytes)` из канонического DER-конверта `Certificate`
/// для любого алгоритма подписи (ECDSA P-256/P-384, Ed25519, RSA, ML-DSA-65), без хвостовых байт и с `unused_bits == 0`.
fn extract_x509_tbs_and_sig_raw(der: &[u8]) -> Result<(&[u8], &[u8]), CryptoError> {
    if der.first().copied() != Some(0x30) {
        return Err(CryptoError::MalformedEnvelope(
            "X.509 DER должен начинаться с тега SEQUENCE (0x30)".to_owned(),
        ));
    }
    let (outer_val_len, outer_hdr_len) = parse_der_tlv_len(&der[1..])?;
    let c1_start = 1 + outer_hdr_len;
    if c1_start.checked_add(outer_val_len) != Some(der.len()) {
        return Err(CryptoError::MalformedEnvelope(
            "несовпадение длины внешнего SEQUENCE X.509 DER (обнаружены хвостовые байты)"
                .to_owned(),
        ));
    }

    // 1. tbsCertificate (SEQUENCE)
    if c1_start >= der.len() || der[c1_start] != 0x30 {
        return Err(CryptoError::MalformedEnvelope(
            "TBSCertificate внутри X.509 должен начинаться с SEQUENCE (0x30)".to_owned(),
        ));
    }
    let (c1_val_len, c1_hdr_len) = parse_der_tlv_len(&der[c1_start + 1..])?;
    let c1_end = c1_start
        .checked_add(1)
        .and_then(|v| v.checked_add(c1_hdr_len))
        .and_then(|v| v.checked_add(c1_val_len))
        .ok_or_else(|| {
            CryptoError::MalformedEnvelope("переполнение длины TBSCertificate".to_owned())
        })?;
    if c1_end > der.len() {
        return Err(CryptoError::MalformedEnvelope(
            "усечённый TBSCertificate DER".to_owned(),
        ));
    }
    let tbs_raw = &der[c1_start..c1_end];

    // 2. signatureAlgorithm (SEQUENCE)
    let c2_start = c1_end;
    if c2_start >= der.len() || der[c2_start] != 0x30 {
        return Err(CryptoError::MalformedEnvelope(
            "signatureAlgorithm внутри X.509 должен начинаться с SEQUENCE (0x30)".to_owned(),
        ));
    }
    let (c2_val_len, c2_hdr_len) = parse_der_tlv_len(&der[c2_start + 1..])?;
    let c2_end = c2_start
        .checked_add(1)
        .and_then(|v| v.checked_add(c2_hdr_len))
        .and_then(|v| v.checked_add(c2_val_len))
        .ok_or_else(|| {
            CryptoError::MalformedEnvelope("переполнение длины signatureAlgorithm".to_owned())
        })?;
    if c2_end > der.len() {
        return Err(CryptoError::MalformedEnvelope(
            "усечённый signatureAlgorithm DER".to_owned(),
        ));
    }

    // 3. signatureValue (BIT STRING, unused_bits == 0, без лишних хвостовых полей)
    let c3_start = c2_end;
    if c3_start >= der.len() || der[c3_start] != 0x03 {
        return Err(CryptoError::MalformedEnvelope(
            "signatureValue внутри X.509 должен начинаться с BIT STRING (0x03)".to_owned(),
        ));
    }
    let (c3_val_len, c3_hdr_len) = parse_der_tlv_len(&der[c3_start + 1..])?;
    let c3_val_start = c3_start
        .checked_add(1)
        .and_then(|v| v.checked_add(c3_hdr_len))
        .ok_or_else(|| {
            CryptoError::MalformedEnvelope("переполнение заголовка signatureValue".to_owned())
        })?;
    let c3_end = c3_val_start.checked_add(c3_val_len).ok_or_else(|| {
        CryptoError::MalformedEnvelope("переполнение длины signatureValue".to_owned())
    })?;
    if c3_end != der.len() {
        return Err(CryptoError::MalformedEnvelope(
            "обнаружены лишние поля/байты после signatureValue внутри X.509 SEQUENCE".to_owned(),
        ));
    }
    if c3_val_len < 2 || der[c3_val_start] != 0x00 {
        return Err(CryptoError::MalformedEnvelope(
            "некорректный BIT STRING в signatureValue X.509 (пустой или unused_bits != 0)"
                .to_owned(),
        ));
    }
    Ok((tbs_raw, &der[c3_val_start + 1..c3_end]))
}

/// Проверяет, что `child_cert` криптографически подписан `issuer_cert` (`CA=true`, `keyCertSign`, совпадение `issuer`/`subject`).
pub fn verify_x509_cert_signed_by_issuer(
    child_der: &[u8],
    child_cert: &Certificate,
    issuer_cert: &Certificate,
) -> Result<(), CryptoError> {
    if child_cert.tbs_certificate.issuer != issuer_cert.tbs_certificate.subject {
        return Err(CryptoError::MalformedEnvelope(
            "issuer дочернего сертификата X.509 не совпадает с subject издателя".to_owned(),
        ));
    }
    if issuer_cert.tbs_certificate.version.0 != Version::V3
        || issuer_cert.basic_constraints().and_then(|bc| bc.ca()) != Some(true)
    {
        return Err(CryptoError::MalformedEnvelope(
            "сертификат издателя X.509 обязан быть X.509 v3 с BasicConstraints CA=true".to_owned(),
        ));
    }
    for ext in &issuer_cert.tbs_certificate.extensions.0.0 {
        if let ExtensionView::KeyUsage(ku) = ext.extn_value()
            && !ku.key_cert_sign()
        {
            return Err(CryptoError::MalformedEnvelope(
                "сертификат издателя X.509 не имеет флага KeyUsage::keyCertSign".to_owned(),
            ));
        }
    }
    if child_cert.signature_algorithm != child_cert.tbs_certificate.signature {
        return Err(CryptoError::MalformedEnvelope(
            "несовпадение signatureAlgorithm и tbsCertificate.signature в X.509".to_owned(),
        ));
    }

    let (tbs_raw, sig_bytes) = extract_x509_tbs_and_sig_raw(child_der)?;
    let sig_alg = &child_cert.signature_algorithm;
    let spki = &issuer_cert.tbs_certificate.subject_public_key_info;

    let verified = if sig_alg.is_a(oids::ecdsa_with_sha256()) {
        let pub_pt = extract_p256_spki_uncompressed_point(spki)?;
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, pub_pt).verify(tbs_raw, sig_bytes)
    } else if sig_alg.is_a(oids::ecdsa_with_sha384()) {
        if spki.algorithm != AlgorithmIdentifier::new_elliptic_curve(oids::secp384r1().into()) {
            return Err(CryptoError::MalformedEnvelope(
                "ecdsa-with-SHA384 требует SPKI кривой secp384r1 (P-384)".to_owned(),
            ));
        }
        let PublicKey::Ec(bs) = &spki.subject_public_key else {
            return Err(CryptoError::MalformedEnvelope(
                "отсутствует EC BIT STRING для P-384".to_owned(),
            ));
        };
        if bs.0.get_num_bits() != 97 * 8 || bs.0.get_num_unused_bits() != 0 {
            return Err(CryptoError::MalformedEnvelope(
                "некорректный BIT STRING открытого ключа P-384 в SPKI".to_owned(),
            ));
        }
        let raw = bs.0.payload_view();
        if raw.len() != 97 || raw[0] != 0x04 {
            return Err(CryptoError::MalformedEnvelope(
                "открытый ключ P-384 должен быть 97-байтовой несжатой точкой SEC1".to_owned(),
            ));
        }
        UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, raw).verify(tbs_raw, sig_bytes)
    } else if sig_alg.is_a(oids::ed25519()) {
        if !spki.algorithm.is_a(oids::ed25519()) {
            return Err(CryptoError::MalformedEnvelope(
                "подпись Ed25519 требует SPKI Ed25519".to_owned(),
            ));
        }
        let PublicKey::Ed(bs) = &spki.subject_public_key else {
            return Err(CryptoError::MalformedEnvelope(
                "отсутствует Ed25519 BIT STRING в SPKI".to_owned(),
            ));
        };
        if bs.0.get_num_bits() != 32 * 8 || bs.0.get_num_unused_bits() != 0 {
            return Err(CryptoError::MalformedEnvelope(
                "некорректный Ed25519 BIT STRING в SPKI".to_owned(),
            ));
        }
        UnparsedPublicKey::new(&ED25519, bs.0.payload_view()).verify(tbs_raw, sig_bytes)
    } else if sig_alg.is_a(oids::sha256_with_rsa_encryption())
        || sig_alg.is_a(oids::sha384_with_rsa_encryption())
    {
        let PublicKey::Rsa(rsa) = &spki.subject_public_key else {
            return Err(CryptoError::MalformedEnvelope(
                "подпись RSA требует RSA SubjectPublicKeyInfo".to_owned(),
            ));
        };
        let rsa_der = picky_asn1_der::to_vec(&rsa.0).map_err(|e| {
            CryptoError::MalformedEnvelope(format!("кодирование RSAPublicKey DER: {e}"))
        })?;
        let alg = if sig_alg.is_a(oids::sha256_with_rsa_encryption()) {
            &RSA_PKCS1_2048_8192_SHA256
        } else {
            &RSA_PKCS1_2048_8192_SHA384
        };
        UnparsedPublicKey::new(alg, &rsa_der).verify(tbs_raw, sig_bytes)
    } else if sig_alg.is_a(oids::id_mldsa_65()) {
        if !spki.algorithm.is_a(oids::id_mldsa_65()) {
            return Err(CryptoError::MalformedEnvelope(
                "подпись ML-DSA-65 требует SPKI id-ml-dsa-65".to_owned(),
            ));
        }
        let PublicKey::Mldsa(bs) = &spki.subject_public_key else {
            return Err(CryptoError::MalformedEnvelope(
                "отсутствует ML-DSA BIT STRING в SPKI".to_owned(),
            ));
        };
        if bs.0.get_num_unused_bits() != 0
            || bs.0.payload_view().len() != ML_DSA_65_SIGNING.public_key_len()
            || sig_bytes.len() != ML_DSA_65_SIGNING.signature_len()
        {
            return Err(CryptoError::MalformedEnvelope(
                "некорректный размер ключа или подписи ML-DSA-65 в X.509".to_owned(),
            ));
        }
        UnparsedPublicKey::new(&ML_DSA_65, bs.0.payload_view()).verify(tbs_raw, sig_bytes)
    } else {
        return Err(CryptoError::MalformedEnvelope(format!(
            "неподдерживаемый алгоритм подписи X.509: {}",
            Into::<String>::into(sig_alg.oid())
        )));
    };

    verified.map_err(|_| {
        CryptoError::MalformedEnvelope(
            "криптографическая подпись X.509 не прошла проверку ключом издателя".to_owned(),
        )
    })
}

/// Проверяет цепочку X.509 v3 `[leaf, intermediate_1, ...]` (длиной `1..=5`):
/// - отклоняет самоподписанный `leaf` (`issuer == subject`) и `leaf` с `CA=true`;
/// - при заданном `now_unix` проверяет `notBefore <= now_unix <= notAfter` на каждом звене и на корневом CA;
/// - проверяет криптографическую подпись каждого звена и `BasicConstraints pathLenConstraint`;
/// - если `trusted_roots_der` непуст, требует восхождение цепочки к одному из доверенных корневых CA.
pub fn verify_x509_chain_to_trusted_roots(
    chain_der: &[&[u8]],
    trusted_roots_der: &[Vec<u8>],
    now_unix: Option<u64>,
) -> Result<(), CryptoError> {
    if chain_der.is_empty() || chain_der.len() > MAX_X509_CHAIN_LEN {
        return Err(CryptoError::MalformedEnvelope(
            "недопустимая длина цепочки сертификатов X.509 (требуется 1..=5)".to_owned(),
        ));
    }
    let mut certs = Vec::with_capacity(chain_der.len());
    for der in chain_der {
        if der.is_empty() || der.len() > MAX_CLIENT_CERT_DER_BYTES {
            return Err(CryptoError::MalformedEnvelope(
                "недопустимый размер DER сертификата в цепочке X.509".to_owned(),
            ));
        }
        let cert: Certificate = picky_asn1_der::from_bytes(der)
            .map_err(|e| CryptoError::MalformedEnvelope(format!("X.509 chain DER parse: {e}")))?;
        certs.push(cert);
    }

    if certs[0].basic_constraints().and_then(|bc| bc.ca()) == Some(true) {
        return Err(CryptoError::MalformedEnvelope(
            "конечный сертификат цепочки X.509 не может иметь BasicConstraints CA=true".to_owned(),
        ));
    }
    if certs[0].tbs_certificate.issuer == certs[0].tbs_certificate.subject {
        return Err(CryptoError::MalformedEnvelope(
            "самоподписанный конечный сертификат X.509 (issuer == subject) запрещён".to_owned(),
        ));
    }

    if let Some(now) = now_unix {
        for cert in &certs {
            verify_x509_cert_validity(cert, now)?;
        }
    }

    for i in 0..(certs.len() - 1) {
        verify_x509_cert_signed_by_issuer(chain_der[i], &certs[i], &certs[i + 1])?;
        if let Some(max_len) = certs[i + 1].basic_constraints().and_then(|bc| bc.pathlen())
            && i > usize::from(max_len)
        {
            return Err(CryptoError::MalformedEnvelope(format!(
                "нарушен pathLenConstraint={max_len} промежуточного CA (глубина={i})"
            )));
        }
    }

    if !trusted_roots_der.is_empty() {
        let top_idx = certs.len() - 1;
        let top_der = chain_der[top_idx];
        let top_cert = &certs[top_idx];
        let mut matched_root = false;

        for root_der in trusted_roots_der {
            if root_der.is_empty() || root_der.len() > MAX_CLIENT_CERT_DER_BYTES {
                continue;
            }
            let Ok(root_cert) = picky_asn1_der::from_bytes::<Certificate>(root_der) else {
                continue;
            };
            if root_cert.basic_constraints().and_then(|bc| bc.ca()) != Some(true) {
                continue;
            }
            if let Some(now) = now_unix
                && verify_x509_cert_validity(&root_cert, now).is_err()
            {
                continue;
            }
            let path_ok_for_included = root_cert
                .basic_constraints()
                .and_then(|bc| bc.pathlen())
                .is_none_or(|m| top_idx.saturating_sub(1) <= usize::from(m));
            if top_idx >= 1
                && top_der == root_der.as_slice()
                && path_ok_for_included
                && verify_x509_cert_signed_by_issuer(root_der, &root_cert, &root_cert).is_ok()
            {
                matched_root = true;
                break;
            }
            let path_ok_for_parent = root_cert
                .basic_constraints()
                .and_then(|bc| bc.pathlen())
                .is_none_or(|m| top_idx <= usize::from(m));
            if path_ok_for_parent
                && verify_x509_cert_signed_by_issuer(top_der, top_cert, &root_cert).is_ok()
            {
                matched_root = true;
                break;
            }
        }
        if !matched_root {
            return Err(CryptoError::MalformedEnvelope(
                "цепочка X.509 не восходит ни к одному доверенному корневому CA".to_owned(),
            ));
        }
    }

    Ok(())
}

/// Проверяет, что 65-байтовый несжатый SEC1-ключ (`0x04 || X || Y`) является валидной точкой кривой NIST P-256.
pub fn validate_sec1_uncompressed_p256_point(bytes: &[u8]) -> Result<(), CryptoError> {
    if bytes.len() != 65 || bytes[0] != 0x04 {
        return Err(CryptoError::MalformedEnvelope(
            "открытый ключ P-256 должен быть 65-байтовой несжатой точкой SEC1 (0x04 || X || Y)"
                .to_owned(),
        ));
    }
    let rng = SystemRandom::new();
    let ephem =
        agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng).map_err(|_| {
            CryptoError::MalformedEnvelope("сбой RNG при проверке точки P-256".to_owned())
        })?;
    let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, bytes);
    agreement::agree_ephemeral(
        ephem,
        peer,
        CryptoError::MalformedEnvelope(
            "открытый ключ не является валидной точкой кривой NIST P-256".to_owned(),
        ),
        |_shared| Ok(()),
    )
}

/// Проверяет `SubjectPublicKeyInfo` на соответствие `id-ecPublicKey (secp256r1)` с валидной точкой на кривой
/// и возвращает 65-байтовый срез несжатой точки `0x04 || X || Y`.
pub fn extract_p256_spki_uncompressed_point(
    spki: &SubjectPublicKeyInfo,
) -> Result<&[u8], CryptoError> {
    if spki.algorithm != AlgorithmIdentifier::new_elliptic_curve(oids::secp256r1().into()) {
        return Err(CryptoError::MalformedEnvelope(
            "поддерживается только SubjectPublicKeyInfo ECDSA NIST P-256 (secp256r1)".to_owned(),
        ));
    }
    let PublicKey::Ec(bs) = &spki.subject_public_key else {
        return Err(CryptoError::MalformedEnvelope(
            "SubjectPublicKeyInfo не содержит EC BIT STRING".to_owned(),
        ));
    };
    if bs.0.get_num_bits() != 65 * 8 || bs.0.get_num_unused_bits() != 0 {
        return Err(CryptoError::MalformedEnvelope(
            "некорректный BIT STRING открытого ключа P-256 в SPKI (размер или unused_bits != 0)"
                .to_owned(),
        ));
    }
    let raw = bs.0.payload_view();
    validate_sec1_uncompressed_p256_point(raw)?;
    Ok(raw)
}

/// Строго разбирает внешний DER-конверт `Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }`,
/// отклоняя неканонические BER-длины, любые лишние поля/байты после `signatureValue`, пустой `BIT STRING`,
/// `unused_bits != 0` и high-S/неканонический DER подписи. Возвращает `(tbs_raw, sig_bytes)`.
fn validate_canonical_x509_ecdsa_p256_envelope(der: &[u8]) -> Result<(&[u8], &[u8]), CryptoError> {
    if der.first().copied() != Some(0x30) {
        return Err(CryptoError::MalformedEnvelope(
            "X.509 DER должен начинаться с тега SEQUENCE (0x30)".to_owned(),
        ));
    }
    let (outer_val_len, outer_hdr_len) = parse_der_tlv_len(&der[1..])?;
    let c1_start = 1 + outer_hdr_len;
    if c1_start.checked_add(outer_val_len) != Some(der.len()) {
        return Err(CryptoError::MalformedEnvelope(
            "несовпадение длины внешнего SEQUENCE X.509 DER (обнаружены лишние хвостовые байты)"
                .to_owned(),
        ));
    }

    // 1. tbsCertificate (SEQUENCE)
    if c1_start >= der.len() || der[c1_start] != 0x30 {
        return Err(CryptoError::MalformedEnvelope(
            "TBSCertificate внутри X.509 должен начинаться с SEQUENCE (0x30)".to_owned(),
        ));
    }
    let (c1_val_len, c1_hdr_len) = parse_der_tlv_len(&der[c1_start + 1..])?;
    let c1_end = c1_start
        .checked_add(1)
        .and_then(|v| v.checked_add(c1_hdr_len))
        .and_then(|v| v.checked_add(c1_val_len))
        .ok_or_else(|| {
            CryptoError::MalformedEnvelope("переполнение длины TBSCertificate".to_owned())
        })?;
    if c1_end > der.len() {
        return Err(CryptoError::MalformedEnvelope(
            "усечённый TBSCertificate DER".to_owned(),
        ));
    }
    let tbs_raw = &der[c1_start..c1_end];

    // 2. signatureAlgorithm (канонический SEQUENCE для ecdsa-with-SHA256)
    let c2_start = c1_end;
    if c2_start >= der.len() || der[c2_start] != 0x30 {
        return Err(CryptoError::MalformedEnvelope(
            "signatureAlgorithm внутри X.509 должен начинаться с SEQUENCE (0x30)".to_owned(),
        ));
    }
    let (c2_val_len, c2_hdr_len) = parse_der_tlv_len(&der[c2_start + 1..])?;
    let c2_end = c2_start
        .checked_add(1)
        .and_then(|v| v.checked_add(c2_hdr_len))
        .and_then(|v| v.checked_add(c2_val_len))
        .ok_or_else(|| {
            CryptoError::MalformedEnvelope("переполнение длины signatureAlgorithm".to_owned())
        })?;
    if c2_end > der.len() {
        return Err(CryptoError::MalformedEnvelope(
            "усечённый signatureAlgorithm DER".to_owned(),
        ));
    }
    if &der[c2_start..c2_end] != CANONICAL_ECDSA_WITH_SHA256_ALG_DER {
        return Err(CryptoError::MalformedEnvelope(
            "неканонический или неподдерживаемый DER signatureAlgorithm (требуется ecdsa-with-SHA256 без параметров)"
                .to_owned(),
        ));
    }

    // 3. signatureValue (BIT STRING с канонической длиной, unused_bits == 0 и без хвостовых элементов внутри SEQUENCE)
    let c3_start = c2_end;
    if c3_start >= der.len() || der[c3_start] != 0x03 {
        return Err(CryptoError::MalformedEnvelope(
            "signatureValue внутри X.509 должен начинаться с BIT STRING (0x03)".to_owned(),
        ));
    }
    let (c3_val_len, c3_hdr_len) = parse_der_tlv_len(&der[c3_start + 1..])?;
    let c3_val_start = c3_start
        .checked_add(1)
        .and_then(|v| v.checked_add(c3_hdr_len))
        .ok_or_else(|| {
            CryptoError::MalformedEnvelope("переполнение заголовка signatureValue".to_owned())
        })?;
    let c3_end = c3_val_start.checked_add(c3_val_len).ok_or_else(|| {
        CryptoError::MalformedEnvelope("переполнение длины signatureValue".to_owned())
    })?;
    if c3_end != der.len() {
        return Err(CryptoError::MalformedEnvelope(
            "обнаружены лишние поля/байты после signatureValue внутри внешнего SEQUENCE X.509"
                .to_owned(),
        ));
    }
    if c3_val_len < 2 {
        return Err(CryptoError::MalformedEnvelope(
            "пустой или усечённый BIT STRING в signatureValue X.509".to_owned(),
        ));
    }
    if der[c3_val_start] != 0x00 {
        return Err(CryptoError::MalformedEnvelope(
            "ненулевое поле unused_bits в signatureValue BIT STRING X.509".to_owned(),
        ));
    }
    let sig_bytes = &der[c3_val_start + 1..c3_end];
    validate_canonical_p256_low_s_der_sig(sig_bytes)?;
    Ok((tbs_raw, sig_bytes))
}

fn parse_der_tlv_len(rest: &[u8]) -> Result<(usize, usize), CryptoError> {
    let first = *rest
        .first()
        .ok_or_else(|| CryptoError::MalformedEnvelope("усечённая длина DER".to_owned()))?;
    if first & 0x80 == 0 {
        return Ok((usize::from(first), 1));
    }
    let num_octets = usize::from(first & 0x7F);
    if num_octets == 0 || num_octets > 4 || rest.len() < 1 + num_octets {
        return Err(CryptoError::MalformedEnvelope(
            "некорректная длинная форма длины DER".to_owned(),
        ));
    }
    if rest[1] == 0x00 {
        return Err(CryptoError::MalformedEnvelope(
            "неканонический ведущий 0x00 в длине DER".to_owned(),
        ));
    }
    let mut len: usize = 0;
    for &b in &rest[1..=num_octets] {
        len = (len << 8) | usize::from(b);
    }
    if len < 128 {
        return Err(CryptoError::MalformedEnvelope(
            "неканоническая длинная форма длины DER для значения < 128".to_owned(),
        ));
    }
    Ok((len, 1 + num_octets))
}

fn unix_to_asn1_time(unix_secs: u64) -> Result<Time, CryptoError> {
    let (year, month, day, hour, minute, second) = unix_to_utc_ymdhms(unix_secs)?;
    if (1950..=2049).contains(&year) {
        let utc = UTCTime::new(year, month, day, hour, minute, second).ok_or_else(|| {
            CryptoError::SigningFailed("некорректная дата UTCTime для сертификата".to_owned())
        })?;
        Ok(Time::from(utc))
    } else {
        let gen_time =
            picky_asn1::date::GeneralizedTime::new(year, month, day, hour, minute, second)
                .ok_or_else(|| {
                    CryptoError::SigningFailed(
                        "некорректная дата GeneralizedTime для сертификата".to_owned(),
                    )
                })?;
        Ok(Time::from(gen_time))
    }
}

fn asn1_time_to_unix(time: &Time) -> Result<u64, CryptoError> {
    let (year, month, day, hour, minute, second) = match time {
        Time::Utc(t) => (
            t.0.year(),
            t.0.month(),
            t.0.day(),
            t.0.hour(),
            t.0.minute(),
            t.0.second(),
        ),
        Time::Generalized(t) => (
            t.0.year(),
            t.0.month(),
            t.0.day(),
            t.0.hour(),
            t.0.minute(),
            t.0.second(),
        ),
    };
    utc_ymdhms_to_unix(year, month, day, hour, minute, second)
}

/// Алгоритм Howard Hinnant `civil_from_days` для точного преобразования Unix seconds -> UTC Y-M-D H:M:S.
fn unix_to_utc_ymdhms(unix_secs: u64) -> Result<(u16, u8, u8, u8, u8, u8), CryptoError> {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = (rem / 3600) as u8;
    let minute = ((rem % 3600) / 60) as u8;
    let second = (rem % 60) as u8;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    let year_u16 = u16::try_from(year)
        .map_err(|_| CryptoError::SigningFailed("год вне диапазона X.509".to_owned()))?;
    Ok((year_u16, m as u8, d as u8, hour, minute, second))
}

/// Алгоритм Howard Hinnant `days_from_civil` для точного преобразования UTC Y-M-D H:M:S -> Unix seconds.
fn utc_ymdhms_to_unix(
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
) -> Result<u64, CryptoError> {
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour >= 24
        || minute >= 60
        || second >= 60
    {
        return Err(CryptoError::MalformedEnvelope(
            "некорректная дата в сертификате X.509".to_owned(),
        ));
    }
    let y = i64::from(year) - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days < 0 {
        return Err(CryptoError::MalformedEnvelope(
            "дата сертификата до Unix Epoch (1970)".to_owned(),
        ));
    }
    let secs = (days as u64)
        .saturating_mul(86_400)
        .saturating_add(u64::from(hour) * 3600)
        .saturating_add(u64::from(minute) * 60)
        .saturating_add(u64::from(second));
    Ok(secs)
}

fn read_json_no_symlink<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, CryptoError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| CryptoError::HsmError(format!("symlink_metadata {}: {e}", path.display())))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(CryptoError::HsmError(format!(
            "запрещён симлинк или нерегулярный файл keystore: {}",
            path.display()
        )));
    }
    let raw = fs::read(path)
        .map_err(|e| CryptoError::HsmError(format!("чтение {}: {e}", path.display())))?;
    serde_json::from_slice(&raw)
        .map_err(|e| CryptoError::HsmError(format!("парсинг {}: {e}", path.display())))
}

fn write_json_0600_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), CryptoError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(CryptoError::HsmError(format!(
            "запрещена запись поверх симлинка: {}",
            path.display()
        )));
    }
    let tmp = path.with_extension("tmp");
    if let Ok(meta) = fs::symlink_metadata(&tmp)
        && meta.file_type().is_symlink()
    {
        return Err(CryptoError::HsmError(format!(
            "запрещена запись поверх временного симлинка: {}",
            tmp.display()
        )));
    }
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| CryptoError::HsmError(format!("сериализация keystore: {e}")))?;
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| CryptoError::HsmError(format!("создание {}: {e}", tmp.display())))?;
    f.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| CryptoError::HsmError(format!("chmod 0600 {}: {e}", tmp.display())))?;
    f.write_all(&bytes)
        .map_err(|e| CryptoError::HsmError(format!("запись {}: {e}", tmp.display())))?;
    f.sync_all()
        .map_err(|e| CryptoError::HsmError(format!("fsync {}: {e}", tmp.display())))?;
    drop(f);
    fs::rename(&tmp, path)
        .map_err(|e| CryptoError::HsmError(format!("rename {}: {e}", path.display())))?;
    if let Some(parent) = path.parent() {
        let dir_fd = fs::File::open(parent)
            .map_err(|e| CryptoError::HsmError(format!("open parent {}: {e}", parent.display())))?;
        dir_fd.sync_all().map_err(|e| {
            CryptoError::HsmError(format!("fsync parent {}: {e}", parent.display()))
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hsm::mock_hsm::InMemoryHsm;

    #[test]
    fn management_client_ca_issues_verifies_and_computes_x5t_s256() -> Result<(), CryptoError> {
        let now = 1_765_000_000u64;
        let ca = ManagementClientCa::generate("fw-test-ca", now, 86_400 * 365)?;
        let issued = ca.issue_client_cert("admin-alice", now, 3600)?;

        assert_eq!(issued.x5t_s256, compute_rfc8705_x5t_s256(&issued.cert_der));
        let verified = ca.verify_client_cert_der(&issued.cert_der, now + 60)?;
        assert_eq!(verified.common_name, "admin-alice");
        assert_eq!(verified.x5t_s256, issued.x5t_s256);

        // Просроченный сертификат отклоняется
        assert!(
            ca.verify_client_cert_der(&issued.cert_der, now + 7200)
                .is_err()
        );

        // CA-сертификат нельзя предъявить как клиентский (BasicConstraints CA=true)
        assert!(
            ca.verify_client_cert_der(ca.ca_cert_der(), now + 60)
                .is_err()
        );

        // Подпись чужого CA отклоняется
        let other_ca = ManagementClientCa::generate("other-ca", now, 86_400)?;
        assert!(
            other_ca
                .verify_client_cert_der(&issued.cert_der, now + 60)
                .is_err()
        );

        // Защита от подмены x5t#S256: хвостовые байты за пределами внешнего SEQUENCE отклоняются
        let mut with_trailing = issued.cert_der.clone();
        with_trailing.push(0x00);
        assert!(ca.verify_client_cert_der(&with_trailing, now + 60).is_err());

        // Просроченный CA не может валидировать клиентские сертификаты
        assert!(
            ca.verify_client_cert_der(&issued.cert_der, now + 86_400 * 400)
                .is_err()
        );

        // Запечатывание и загрузка через DeviceKeyStore + вывод ключей аудита по boot_epoch
        let tmp_dir = std::env::temp_dir().join(format!("fw-keystore-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        let mut hsm = InMemoryHsm::new();
        let ks1 = DeviceKeyStore::load_or_init(&tmp_dir, &mut hsm, now)?;
        let (ep1, k1) = ks1.derive_boot_audit_key(&mut hsm)?;
        let (ep2, k2) = ks1.derive_boot_audit_key(&mut hsm)?;
        assert_eq!(ep2, ep1 + 1);
        assert_ne!(*k1, *k2);

        let ks2 = DeviceKeyStore::load_or_init(&tmp_dir, &mut hsm, now)?;
        assert_eq!(
            ks1.device_signer().public_key(),
            ks2.device_signer().public_key()
        );
        assert_eq!(ks1.client_ca().ca_cert_der(), ks2.client_ca().ca_cert_der());
        let _ = fs::remove_dir_all(&tmp_dir);
        Ok(())
    }

    fn encode_der_len_canonical(len: usize) -> Vec<u8> {
        if len < 128 {
            vec![len as u8]
        } else if len <= 0xFF {
            vec![0x81, len as u8]
        } else {
            vec![0x82, (len >> 8) as u8, (len & 0xFF) as u8]
        }
    }

    #[test]
    fn x509_der_malleability_empty_bitstring_and_invalid_spki_are_rejected()
    -> Result<(), CryptoError> {
        let now = 1_765_000_000u64;
        let ca = ManagementClientCa::generate("fw-strict-ca", now, 86_400 * 365)?;
        let issued = ca.issue_client_cert("admin-bob", now, 3600)?;

        // Извлекаем исходные части валидного сертификата
        let (tbs_raw, sig_bytes) = validate_canonical_x509_ecdsa_p256_envelope(&issued.cert_der)?;

        // 1. Хвостовое поле ВНУТРИ внешнего SEQUENCE после signatureValue -> отказ (не позволяет сменить x5t#S256!)
        let mut inner_trailing = Vec::new();
        inner_trailing.extend_from_slice(tbs_raw);
        inner_trailing.extend_from_slice(CANONICAL_ECDSA_WITH_SHA256_ALG_DER);
        inner_trailing.push(0x03);
        inner_trailing.extend_from_slice(&encode_der_len_canonical(1 + sig_bytes.len()));
        inner_trailing.push(0x00);
        inner_trailing.extend_from_slice(sig_bytes);
        inner_trailing.extend_from_slice(&[0x05, 0x00]); // лишний NULL внутри outer SEQUENCE
        let mut cert_inner_trailing = vec![0x30];
        cert_inner_trailing.extend_from_slice(&encode_der_len_canonical(inner_trailing.len()));
        cert_inner_trailing.extend_from_slice(&inner_trailing);
        assert!(
            ca.verify_client_cert_der(&cert_inner_trailing, now + 60)
                .is_err()
        );

        // 2. Неканоническая BER-длина (0x81 <len> для длины < 128) на signatureValue -> отказ
        let mut inner_ber = Vec::new();
        inner_ber.extend_from_slice(tbs_raw);
        inner_ber.extend_from_slice(CANONICAL_ECDSA_WITH_SHA256_ALG_DER);
        inner_ber.push(0x03);
        inner_ber.push(0x81); // неканоническая длинная форма
        inner_ber.push((1 + sig_bytes.len()) as u8);
        inner_ber.push(0x00);
        inner_ber.extend_from_slice(sig_bytes);
        let mut cert_ber = vec![0x30];
        cert_ber.extend_from_slice(&encode_der_len_canonical(inner_ber.len()));
        cert_ber.extend_from_slice(&inner_ber);
        assert!(ca.verify_client_cert_der(&cert_ber, now + 60).is_err());

        // 3. Ненулевой unused_bits в signatureValue BIT STRING -> отказ
        let mut inner_unused = Vec::new();
        inner_unused.extend_from_slice(tbs_raw);
        inner_unused.extend_from_slice(CANONICAL_ECDSA_WITH_SHA256_ALG_DER);
        inner_unused.push(0x03);
        inner_unused.extend_from_slice(&encode_der_len_canonical(1 + sig_bytes.len()));
        inner_unused.push(0x01); // unused_bits = 1
        inner_unused.extend_from_slice(sig_bytes);
        let mut cert_unused = vec![0x30];
        cert_unused.extend_from_slice(&encode_der_len_canonical(inner_unused.len()));
        cert_unused.extend_from_slice(&inner_unused);
        assert!(ca.verify_client_cert_der(&cert_unused, now + 60).is_err());

        // 4. Пустой signatureValue BIT STRING (0x03 0x00) -> безопасный Err без паники!
        let mut inner_empty_bs = Vec::new();
        inner_empty_bs.extend_from_slice(tbs_raw);
        inner_empty_bs.extend_from_slice(CANONICAL_ECDSA_WITH_SHA256_ALG_DER);
        inner_empty_bs.extend_from_slice(&[0x03, 0x00]);
        let mut cert_empty_bs = vec![0x30];
        cert_empty_bs.extend_from_slice(&encode_der_len_canonical(inner_empty_bs.len()));
        cert_empty_bs.extend_from_slice(&inner_empty_bs);
        assert!(ca.verify_client_cert_der(&cert_empty_bs, now + 60).is_err());

        // 5. Невалидная (вне кривой P-256) точка в SubjectPublicKeyInfo -> отказ!
        let mut off_curve_pt = vec![0x04u8];
        off_curve_pt.extend_from_slice(&[0x11u8; 32]);
        off_curve_pt.extend_from_slice(&[0x22u8; 32]);
        assert!(validate_sec1_uncompressed_p256_point(&off_curve_pt).is_err());

        let mut ku = KeyUsage::new(1);
        ku.set_digital_signature(true);
        let bad_tbs = TbsCertificate {
            version: ExplicitContextTag0(Version::V3),
            serial_number: random_positive_serial()?,
            signature: AlgorithmIdentifier::new_ecdsa_with_sha256(),
            issuer: ca.ca_cert.tbs_certificate.subject.clone(),
            validity: Validity {
                not_before: unix_to_asn1_time(now)?,
                not_after: unix_to_asn1_time(now + 3600)?,
            },
            subject: Name::new_common_name("bad-spki-user"),
            subject_public_key_info: SubjectPublicKeyInfo::new_ec_key(
                oids::secp256r1(),
                BitString::with_bytes(off_curve_pt),
            ),
            extensions: ExplicitContextTag3(Extensions(vec![
                Extension::new_basic_constraints(false, None),
                Extension::new_key_usage(ku),
                Extension::new_extended_key_usage(ExtendedKeyUsage::new(vec![
                    oids::kp_client_auth(),
                ])),
            ])),
        };
        let bad_cert = sign_tbs_certificate(bad_tbs, &ca.ca_key)?;
        let bad_cert_der = picky_asn1_der::to_vec(&bad_cert)
            .map_err(|e| CryptoError::SigningFailed(format!("bad cert encode: {e}")))?;
        assert!(ca.verify_client_cert_der(&bad_cert_der, now + 60).is_err());
        Ok(())
    }

    #[test]
    fn x509_chain_verification_mldsa65_and_tpm_ek_vendor_ca_trust() -> Result<(), CryptoError> {
        use aws_lc_rs::signature::{Ed25519KeyPair, PqdsaKeyPair};

        let now = 1_765_000_000u64;
        let rng = SystemRandom::new();

        // 1. Root CA (ECDSA P-256, CA=true, pathlen=1)
        let root_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|e| CryptoError::SigningFailed(format!("root keygen: {e}")))?;
        let root_key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, root_pkcs8.as_ref())
                .map_err(|e| CryptoError::SigningFailed(format!("root load: {e}")))?;
        let mut ca_ku = KeyUsage::new(7);
        ca_ku.set_key_cert_sign(true);
        ca_ku.set_crl_sign(true);

        let root_tbs = TbsCertificate {
            version: ExplicitContextTag0(Version::V3),
            serial_number: random_positive_serial()?,
            signature: AlgorithmIdentifier::new_ecdsa_with_sha256(),
            issuer: Name::new_common_name("Vendor-Root-CA"),
            validity: Validity {
                not_before: unix_to_asn1_time(now - 60)?,
                not_after: unix_to_asn1_time(now + 86_400)?,
            },
            subject: Name::new_common_name("Vendor-Root-CA"),
            subject_public_key_info: SubjectPublicKeyInfo::new_ec_key(
                oids::secp256r1(),
                BitString::with_bytes(root_key.public_key().as_ref().to_vec()),
            ),
            extensions: ExplicitContextTag3(Extensions(vec![
                Extension::new_basic_constraints(true, 1),
                Extension::new_key_usage(ca_ku.clone()),
            ])),
        };
        let root_cert = sign_tbs_certificate(root_tbs, &root_key)?;
        let root_der = picky_asn1_der::to_vec(&root_cert)
            .map_err(|e| CryptoError::SigningFailed(format!("root encode: {e}")))?;

        // Проверяем PEM-бандл парсер
        let root_pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            BASE64_STD.encode(&root_der)
        );
        let parsed_bundle = parse_pem_or_der_cert_bundle(root_pem.as_bytes())?;
        assert_eq!(parsed_bundle, vec![root_der.clone()]);

        // 2. Intermediate CA (CA=true, pathlen=0)
        let int_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|e| CryptoError::SigningFailed(format!("int keygen: {e}")))?;
        let int_key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, int_pkcs8.as_ref())
            .map_err(|e| CryptoError::SigningFailed(format!("int load: {e}")))?;
        let int_tbs = TbsCertificate {
            version: ExplicitContextTag0(Version::V3),
            serial_number: random_positive_serial()?,
            signature: AlgorithmIdentifier::new_ecdsa_with_sha256(),
            issuer: Name::new_common_name("Vendor-Root-CA"),
            validity: Validity {
                not_before: unix_to_asn1_time(now - 60)?,
                not_after: unix_to_asn1_time(now + 86_400)?,
            },
            subject: Name::new_common_name("Vendor-Intermediate-CA"),
            subject_public_key_info: SubjectPublicKeyInfo::new_ec_key(
                oids::secp256r1(),
                BitString::with_bytes(int_key.public_key().as_ref().to_vec()),
            ),
            extensions: ExplicitContextTag3(Extensions(vec![
                Extension::new_basic_constraints(true, 0),
                Extension::new_key_usage(ca_ku),
            ])),
        };
        let int_cert = sign_tbs_certificate(int_tbs, &root_key)?;
        let int_der = picky_asn1_der::to_vec(&int_cert)
            .map_err(|e| CryptoError::SigningFailed(format!("int encode: {e}")))?;

        // 3. Leaf (ECDSA P-256) подписанный Intermediate -> валидная цепочка Root -> Int -> Leaf
        let leaf_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|e| CryptoError::SigningFailed(format!("leaf keygen: {e}")))?;
        let leaf_key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, leaf_pkcs8.as_ref())
                .map_err(|e| CryptoError::SigningFailed(format!("leaf load: {e}")))?;
        let leaf_tbs = TbsCertificate {
            version: ExplicitContextTag0(Version::V3),
            serial_number: random_positive_serial()?,
            signature: AlgorithmIdentifier::new_ecdsa_with_sha256(),
            issuer: Name::new_common_name("Vendor-Intermediate-CA"),
            validity: Validity {
                not_before: unix_to_asn1_time(now - 30)?,
                not_after: unix_to_asn1_time(now + 3600)?,
            },
            subject: Name::new_common_name("TPM-EK-Leaf"),
            subject_public_key_info: SubjectPublicKeyInfo::new_ec_key(
                oids::secp256r1(),
                BitString::with_bytes(leaf_key.public_key().as_ref().to_vec()),
            ),
            extensions: ExplicitContextTag3(Extensions(vec![Extension::new_basic_constraints(
                false, None,
            )])),
        };
        let leaf_cert = sign_tbs_certificate(leaf_tbs, &int_key)?;
        let leaf_der = picky_asn1_der::to_vec(&leaf_cert)
            .map_err(|e| CryptoError::SigningFailed(format!("leaf encode: {e}")))?;

        assert!(
            verify_x509_chain_to_trusted_roots(
                &[&leaf_der, &int_der],
                std::slice::from_ref(&root_der),
                Some(now)
            )
            .is_ok()
        );
        // Просроченный момент времени отклоняется
        assert!(
            verify_x509_chain_to_trusted_roots(
                &[&leaf_der, &int_der],
                std::slice::from_ref(&root_der),
                Some(now + 7200)
            )
            .is_err()
        );
        // Чужой корневой CA отклоняется
        let other_ca = ManagementClientCa::generate("Untrusted-Root", now, 86_400)?;
        assert!(
            verify_x509_chain_to_trusted_roots(
                &[&leaf_der, &int_der],
                &[other_ca.ca_cert_der().to_vec()],
                Some(now)
            )
            .is_err()
        );

        // 4. Самоподписанный leaf (имитация SPI/LPC interposer EK!) с совпадающим ключом строго отклоняется!
        let self_leaf_tbs = TbsCertificate {
            version: ExplicitContextTag0(Version::V3),
            serial_number: random_positive_serial()?,
            signature: AlgorithmIdentifier::new_ecdsa_with_sha256(),
            issuer: Name::new_common_name("Interposer-Fake-EK"),
            validity: Validity {
                not_before: unix_to_asn1_time(now - 30)?,
                not_after: unix_to_asn1_time(now + 3600)?,
            },
            subject: Name::new_common_name("Interposer-Fake-EK"),
            subject_public_key_info: SubjectPublicKeyInfo::new_ec_key(
                oids::secp256r1(),
                BitString::with_bytes(leaf_key.public_key().as_ref().to_vec()),
            ),
            extensions: ExplicitContextTag3(Extensions(vec![Extension::new_basic_constraints(
                false, None,
            )])),
        };
        let self_leaf = sign_tbs_certificate(self_leaf_tbs, &leaf_key)?;
        let self_leaf_der = picky_asn1_der::to_vec(&self_leaf)
            .map_err(|e| CryptoError::SigningFailed(format!("self leaf encode: {e}")))?;

        let mut ek_x = [0u8; 32];
        let mut ek_y = [0u8; 32];
        ek_x.copy_from_slice(&leaf_key.public_key().as_ref()[1..33]);
        ek_y.copy_from_slice(&leaf_key.public_key().as_ref()[33..65]);
        assert!(
            crate::hsm::verify_tpm_ek_cert_against_roots(
                &ek_x,
                &ek_y,
                &self_leaf_der,
                std::slice::from_ref(&root_der),
                now
            )
            .is_err()
        );
        // Пустой список Root CA при TOFU также отклоняется
        assert!(
            crate::hsm::verify_tpm_ek_cert_against_roots(&ek_x, &ek_y, &leaf_der, &[], now)
                .is_err()
        );
        // Валидный EK-сертификат, подписанный напрямую доверенным CA производителя, проходит проверку
        assert!(
            crate::hsm::verify_tpm_ek_cert_against_roots(
                &ek_x,
                &ek_y,
                &leaf_der,
                std::slice::from_ref(&int_der),
                now
            )
            .is_ok()
        );

        // 5. Проверка подписи Ed25519 и постквантового ML-DSA-65 CA в X.509 цепочке
        let ed_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|e| CryptoError::SigningFailed(format!("ed keygen: {e}")))?;
        let ed_kp = Ed25519KeyPair::from_pkcs8(ed_pkcs8.as_ref())
            .map_err(|e| CryptoError::SigningFailed(format!("ed load: {e}")))?;
        let ed_ca_tbs = TbsCertificate {
            version: ExplicitContextTag0(Version::V3),
            serial_number: random_positive_serial()?,
            signature: AlgorithmIdentifier::new_ed25519(),
            issuer: Name::new_common_name("Ed25519-Root-CA"),
            validity: Validity {
                not_before: unix_to_asn1_time(now - 30)?,
                not_after: unix_to_asn1_time(now + 3600)?,
            },
            subject: Name::new_common_name("Ed25519-Root-CA"),
            subject_public_key_info: SubjectPublicKeyInfo::new_ed_key(
                oids::ed25519(),
                BitString::with_bytes(ed_kp.public_key().as_ref().to_vec()),
            ),
            extensions: ExplicitContextTag3(Extensions(vec![Extension::new_basic_constraints(
                true, 0,
            )])),
        };
        let ed_ca_tbs_der = picky_asn1_der::to_vec(&ed_ca_tbs)
            .map_err(|e| CryptoError::SigningFailed(format!("ed ca tbs: {e}")))?;
        let ed_ca_cert = Certificate {
            tbs_certificate: ed_ca_tbs,
            signature_algorithm: AlgorithmIdentifier::new_ed25519(),
            signature_value: BitStringAsn1(BitString::with_bytes(
                ed_kp.sign(&ed_ca_tbs_der).as_ref().to_vec(),
            )),
        };
        let ed_ca_der = picky_asn1_der::to_vec(&ed_ca_cert)
            .map_err(|e| CryptoError::SigningFailed(format!("ed ca encode: {e}")))?;

        let pq_kp = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
            .map_err(|e| CryptoError::SigningFailed(format!("mldsa keygen: {e}")))?;
        let pq_leaf_tbs = TbsCertificate {
            version: ExplicitContextTag0(Version::V3),
            serial_number: random_positive_serial()?,
            signature: AlgorithmIdentifier::new_ed25519(),
            issuer: Name::new_common_name("Ed25519-Root-CA"),
            validity: Validity {
                not_before: unix_to_asn1_time(now - 30)?,
                not_after: unix_to_asn1_time(now + 3600)?,
            },
            subject: Name::new_common_name("PQ-Leaf"),
            subject_public_key_info: SubjectPublicKeyInfo {
                algorithm: AlgorithmIdentifier::new_mldsa_65(),
                subject_public_key: PublicKey::Mldsa(
                    BitString::with_bytes(pq_kp.public_key().as_ref().to_vec()).into(),
                ),
            },
            extensions: ExplicitContextTag3(Extensions(vec![Extension::new_basic_constraints(
                false, None,
            )])),
        };
        let pq_leaf_tbs_der = picky_asn1_der::to_vec(&pq_leaf_tbs)
            .map_err(|e| CryptoError::SigningFailed(format!("pq leaf tbs: {e}")))?;
        let pq_leaf_cert = Certificate {
            tbs_certificate: pq_leaf_tbs,
            signature_algorithm: AlgorithmIdentifier::new_ed25519(),
            signature_value: BitStringAsn1(BitString::with_bytes(
                ed_kp.sign(&pq_leaf_tbs_der).as_ref().to_vec(),
            )),
        };
        let pq_leaf_der = picky_asn1_der::to_vec(&pq_leaf_cert)
            .map_err(|e| CryptoError::SigningFailed(format!("pq leaf encode: {e}")))?;

        assert!(
            verify_x509_chain_to_trusted_roots(&[&pq_leaf_der], &[ed_ca_der], Some(now)).is_ok()
        );
        Ok(())
    }
}
