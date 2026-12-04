//! Встроенный TPM-backed `Management Client CA` (X.509 v3 на ECDSA P-256 + RFC 8705 `x5t#S256`)
//! и персистентное запечатанное хранилище ключей устройства (`DeviceKeyStore`).

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use aws_lc_rs::digest;
use aws_lc_rs::hkdf;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _,
    UnparsedPublicKey,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use picky_asn1::bit_string::BitString;
use picky_asn1::date::UTCTime;
use picky_asn1::restricted_string::Ia5String;
use picky_asn1::wrapper::{BitStringAsn1, ExplicitContextTag0, ExplicitContextTag3, IntegerAsn1};
use picky_asn1_x509::{
    AlgorithmIdentifier, Certificate, ExtendedKeyUsage, Extension, ExtensionView, Extensions,
    GeneralName, KeyUsage, Name, SubjectPublicKeyInfo, TbsCertificate, Time, Validity, Version,
    oids,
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
        let ca_tbs_raw = extract_first_sequence_element_der(&sealed.ca_cert_der)?;
        let ca_sig_bytes = ca_cert.signature_value.0.payload_view();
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

        // Извлекаем исходные DER-байты TBSCertificate напрямую из внешнего SEQUENCE с проверкой точной длины
        // (отклоняет лишние хвостовые байты, способные изменить x5t#S256).
        let tbs_raw = extract_first_sequence_element_der(cert_der)?;
        let sig_bytes = cert.signature_value.0.payload_view();
        // Защита от пластичности ECDSA P-256 (s vs n - s) и неканонического DER, меняющих x5t#S256:
        validate_canonical_p256_low_s_der_sig(sig_bytes)?;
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

/// Извлекает сырые DER-байты первого дочернего TLV (TBSCertificate) внутри корневого `SEQUENCE`,
/// строго проверяя отсутствие хвостовых байтов после внешней `SEQUENCE`.
fn extract_first_sequence_element_der(der: &[u8]) -> Result<&[u8], CryptoError> {
    if der.first().copied() != Some(0x30) {
        return Err(CryptoError::MalformedEnvelope(
            "X.509 DER должен начинаться с тега SEQUENCE (0x30)".to_owned(),
        ));
    }
    let (outer_val_len, outer_hdr_len) = parse_der_tlv_len(&der[1..])?;
    let child_start = 1 + outer_hdr_len;
    if child_start.checked_add(outer_val_len) != Some(der.len()) {
        return Err(CryptoError::MalformedEnvelope(
            "несовпадение длины внешнего SEQUENCE X.509 DER (обнаружены лишние хвостовые байты)"
                .to_owned(),
        ));
    }
    if child_start >= der.len() || der[child_start] != 0x30 {
        return Err(CryptoError::MalformedEnvelope(
            "TBSCertificate внутри X.509 должен начинаться с SEQUENCE (0x30)".to_owned(),
        ));
    }
    let (child_val_len, child_len_bytes) = parse_der_tlv_len(&der[child_start + 1..])?;
    let child_end = child_start
        .checked_add(1)
        .and_then(|v| v.checked_add(child_len_bytes))
        .and_then(|v| v.checked_add(child_val_len))
        .ok_or_else(|| {
            CryptoError::MalformedEnvelope("переполнение длины TBSCertificate".to_owned())
        })?;
    if child_end > der.len() {
        return Err(CryptoError::MalformedEnvelope(
            "усечённый TBSCertificate DER".to_owned(),
        ));
    }
    Ok(&der[child_start..child_end])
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
}
