//! Однонаправленный диод телеметрии (`OcsfPushExporter`, `OBS-02..03`):
//! - `HTTP/1.1 keep-alive` поверх `tokio-rustls` `mTLS` (строго `TLS 1.3`, `aws_lc_rs`,
//!   `Resumption::disabled()`, принудительная ротация соединения каждые 15 мин);
//! - привязка сокета к `vrf-telemetry` через `SO_BINDTODEVICE` (`socket2`, 100% без `unsafe`);
//! - сжатие пакетов `OCSF` (`4001/4003/3002/2001`) алгоритмом `zstd`;
//! - жёсткий приём СТРОГО `HTTP/1.1 204 No Content` с телом `0 Б`, без `Transfer-Encoding`
//!   и ненулевого `Content-Length`, с лимитом заголовков `<= 1024 Б` и таймаутом `2 с`;
//! - при малейшем нарушении (`200 OK`, тело > 0 Б, > 1024 Б, таймаут) соединение немедленно
//!   разрывается и выставляется тревога `TELEMETRY_CHANNEL_LOST`!

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

/// Максимальный допустимый размер заголовков ответа от Companion VM (`1024 Б`).
pub const MAX_DIODE_RESPONSE_HEADER_BYTES: usize = 1024;
/// Жёсткий таймаут чтения `204 No Content` (`2 с`).
pub const DEFAULT_DIODE_IO_TIMEOUT_SECS: u64 = 2;
/// Принудительная ротация persistent TLS 1.3 соединения каждые 15 минут (`900 с`).
pub const DEFAULT_DIODE_FORCE_ROTATE_SECS: u64 = 900;

/// Коды классов `OCSF` (Open Cybersecurity Schema Framework).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u16)]
pub enum OcsfClassUid {
    SecurityFinding = 2001,
    Authentication = 3002,
    NetworkActivity = 4001,
    DnsActivity = 4003,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OcsfEventEnvelope {
    pub class_uid: u16,
    pub time_ms: u64,
    pub node_id: String,
    pub payload: serde_json::Value,
}

#[derive(Clone, Debug)]
pub struct OcsfDiodeConfig {
    pub endpoint_addr: SocketAddr,
    pub server_name: String,
    pub bind_vrf_device: Option<String>,
    pub force_rotate_secs: u64,
    pub io_timeout: Duration,
}

impl OcsfDiodeConfig {
    #[must_use]
    pub fn new(endpoint_addr: SocketAddr, server_name: impl Into<String>) -> Self {
        Self {
            endpoint_addr,
            server_name: server_name.into(),
            bind_vrf_device: Some("vrf-telemetry".to_owned()),
            force_rotate_secs: DEFAULT_DIODE_FORCE_ROTATE_SECS,
            io_timeout: Duration::from_secs(DEFAULT_DIODE_IO_TIMEOUT_SECS),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TelemetryDiodeError {
    Non204Status(String),
    ForbiddenHeaderOrBody(String),
    HeadersTooLarge(usize),
    Timeout,
    Tls(String),
    Io(String),
    Encode(String),
}

impl std::fmt::Display for TelemetryDiodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Non204Status(s) => write!(
                f,
                "TELEMETRY_CHANNEL_LOST: ожидался строго 204 No Content, получено: {s}"
            ),
            Self::ForbiddenHeaderOrBody(m) => {
                write!(
                    f,
                    "TELEMETRY_CHANNEL_LOST: запрещённый заголовок или непустое тело ответа: {m}"
                )
            }
            Self::HeadersTooLarge(n) => {
                write!(
                    f,
                    "TELEMETRY_CHANNEL_LOST: заголовки ответа превысили {MAX_DIODE_RESPONSE_HEADER_BYTES} Б ({n})"
                )
            }
            Self::Timeout => write!(f, "TELEMETRY_CHANNEL_LOST: таймаут ответа диода"),
            Self::Tls(m) => write!(f, "TELEMETRY_CHANNEL_LOST: ошибка mTLS: {m}"),
            Self::Io(m) => write!(f, "TELEMETRY_CHANNEL_LOST: ошибка I/O: {m}"),
            Self::Encode(m) => write!(f, "ошибка кодирования OCSF zstd: {m}"),
        }
    }
}

impl std::error::Error for TelemetryDiodeError {}

/// Собирает `rustls::ClientConfig` для диода телеметрии:
/// строго `TLS 1.3`, криптопровайдер `aws_lc_rs`, `Resumption::disabled()` (без session tickets)
/// и опциональный клиентский сертификат `mTLS`.
pub fn build_diode_mtls_client_config(
    roots: RootCertStore,
    client_auth: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
) -> Result<Arc<ClientConfig>, TelemetryDiodeError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TelemetryDiodeError::Tls(format!("TLS 1.3 init: {e}")))?
        .with_root_certificates(roots);
    let mut cfg = match client_auth {
        Some((chain, key)) => builder
            .with_client_auth_cert(chain, key)
            .map_err(|e| TelemetryDiodeError::Tls(format!("mTLS client cert: {e}")))?,
        None => builder.with_no_client_auth(),
    };
    cfg.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(cfg))
}

/// Строгий валидатор ответа однонаправленного диода `OBS-02..03`:
/// допускает ИСКЛЮЧИТЕЛЬНО `HTTP/1.1 204 No Content`, заголовки `<= 1024 Б`, `0 Б` тела,
/// без `Transfer-Encoding` и без ненулевого `Content-Length`.
pub fn validate_diode_204_response(raw: &[u8]) -> Result<(), TelemetryDiodeError> {
    if raw.len() > MAX_DIODE_RESPONSE_HEADER_BYTES {
        return Err(TelemetryDiodeError::HeadersTooLarge(raw.len()));
    }
    let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(TelemetryDiodeError::ForbiddenHeaderOrBody(
            "неполный HTTP-ответ без \\r\\n\\r\\n".to_owned(),
        ));
    };
    let head = std::str::from_utf8(&raw[..hdr_end]).map_err(|_| {
        TelemetryDiodeError::ForbiddenHeaderOrBody("заголовки не являются UTF-8".to_owned())
    })?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    if !status_line.starts_with("HTTP/1.1 204") {
        return Err(TelemetryDiodeError::Non204Status(status_line.to_owned()));
    }
    let trailing = &raw[hdr_end + 4..];
    if !trailing.is_empty() {
        return Err(TelemetryDiodeError::ForbiddenHeaderOrBody(format!(
            "обнаружено ненулевое тело ({} Б) в ответе диода",
            trailing.len()
        )));
    }
    for line in lines {
        let Some((k, v)) = line.split_once(':') else {
            return Err(TelemetryDiodeError::ForbiddenHeaderOrBody(format!(
                "некорректный заголовок: {line}"
            )));
        };
        let kl = k.trim().to_ascii_lowercase();
        let vl = v.trim();
        if kl == "transfer-encoding" {
            return Err(TelemetryDiodeError::ForbiddenHeaderOrBody(
                "запрещён Transfer-Encoding в 204-диоде".to_owned(),
            ));
        }
        if kl == "content-length" && vl != "0" {
            return Err(TelemetryDiodeError::ForbiddenHeaderOrBody(format!(
                "запрещён ненулевой Content-Length: {vl}"
            )));
        }
    }
    Ok(())
}

/// Упаковывает пакет `OCSF` событий в `NDJSON` + `zstd` (уровень 3).
pub fn compress_ocsf_batch_zstd(
    events: &[OcsfEventEnvelope],
) -> Result<Vec<u8>, TelemetryDiodeError> {
    let mut ndjson = Vec::new();
    for ev in events {
        let line =
            serde_json::to_vec(ev).map_err(|e| TelemetryDiodeError::Encode(e.to_string()))?;
        ndjson.extend_from_slice(&line);
        ndjson.push(b'\n');
    }
    zstd::encode_all(ndjson.as_slice(), 3)
        .map_err(|e| TelemetryDiodeError::Encode(format!("zstd: {e}")))
}

struct ActiveDiodeConn {
    stream: TlsStream<TcpStream>,
    established_at: Instant,
}

/// Клиент однонаправленного push-диода телеметрии к внешней Companion VM.
pub struct OcsfPushExporter {
    cfg: OcsfDiodeConfig,
    tls_cfg: Arc<ClientConfig>,
    conn: Option<ActiveDiodeConn>,
    channel_lost_alert: bool,
    batches_sent: u64,
    rotations_count: u64,
}

impl OcsfPushExporter {
    #[must_use]
    pub fn new(cfg: OcsfDiodeConfig, tls_cfg: Arc<ClientConfig>) -> Self {
        Self {
            cfg,
            tls_cfg,
            conn: None,
            channel_lost_alert: false,
            batches_sent: 0,
            rotations_count: 0,
        }
    }

    #[must_use]
    pub const fn is_channel_lost(&self) -> bool {
        self.channel_lost_alert
    }

    #[must_use]
    pub const fn batches_sent(&self) -> u64 {
        self.batches_sent
    }

    #[must_use]
    pub const fn rotations_count(&self) -> u64 {
        self.rotations_count
    }

    /// Отправляет пакет событий `OCSF` по `HTTP/1.1 keep-alive` + `zstd` и жёстко валидирует `204 No Content`.
    pub async fn push_batch(
        &mut self,
        events: &[OcsfEventEnvelope],
    ) -> Result<(), TelemetryDiodeError> {
        if events.is_empty() {
            return Ok(());
        }
        let body = compress_ocsf_batch_zstd(events)?;

        // Принудительная ротация соединения по истечении 15 минут (TLS 1.3 PFS без session tickets)
        let must_rotate = self.conn.as_ref().is_some_and(|c| {
            c.established_at.elapsed() >= Duration::from_secs(self.cfg.force_rotate_secs.max(1))
        });
        if must_rotate {
            self.conn = None;
            self.rotations_count += 1;
        }

        if self.conn.is_none() {
            let stream = self.connect_mtls().await.inspect_err(|_| {
                self.channel_lost_alert = true;
            })?;
            self.conn = Some(ActiveDiodeConn {
                stream,
                established_at: Instant::now(),
            });
        }

        let req_head = format!(
            "POST /ocsf/v1/ingest HTTP/1.1\r\n\
             Host: {}\r\n\
             Content-Type: application/x-ndjson\r\n\
             Content-Encoding: zstd\r\n\
             Content-Length: {}\r\n\
             Connection: keep-alive\r\n\r\n",
            self.cfg.server_name,
            body.len()
        );

        let timeout = self.cfg.io_timeout;
        let send_res = async {
            let Some(active) = self.conn.as_mut() else {
                return Err(TelemetryDiodeError::Io("отсутствует соединение".to_owned()));
            };
            tokio::time::timeout(timeout, async {
                active.stream.write_all(req_head.as_bytes()).await?;
                active.stream.write_all(&body).await?;
                active.stream.flush().await
            })
            .await
            .map_err(|_| TelemetryDiodeError::Timeout)?
            .map_err(|e| TelemetryDiodeError::Io(e.to_string()))?;

            // Читаем ответ строго в пределах `<= 1024 Б` и `2 с`
            let mut resp_buf = Vec::with_capacity(256);
            let mut chunk = [0u8; 512];
            loop {
                let n = tokio::time::timeout(timeout, active.stream.read(&mut chunk))
                    .await
                    .map_err(|_| TelemetryDiodeError::Timeout)?
                    .map_err(|e| TelemetryDiodeError::Io(e.to_string()))?;
                if n == 0 {
                    return Err(TelemetryDiodeError::Io(
                        "Companion VM закрыла соединение до получения 204".to_owned(),
                    ));
                }
                resp_buf.extend_from_slice(&chunk[..n]);
                if resp_buf.len() > MAX_DIODE_RESPONSE_HEADER_BYTES {
                    return Err(TelemetryDiodeError::HeadersTooLarge(resp_buf.len()));
                }
                if resp_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            validate_diode_204_response(&resp_buf)?;
            Ok(())
        }
        .await;

        match send_res {
            Ok(()) => {
                self.channel_lost_alert = false;
                self.batches_sent += 1;
                Ok(())
            }
            Err(e) => {
                // КРИТИЧНО (`OBS-03`): немедленный разрыв соединения + тревога `TELEMETRY_CHANNEL_LOST`!
                self.conn = None;
                self.channel_lost_alert = true;
                Err(e)
            }
        }
    }

    async fn connect_mtls(&self) -> Result<TlsStream<TcpStream>, TelemetryDiodeError> {
        let addr = self.cfg.endpoint_addr;
        let vrf_dev = self.cfg.bind_vrf_device.clone();
        let timeout = self.cfg.io_timeout;

        let std_stream = tokio::time::timeout(
            timeout,
            tokio::task::spawn_blocking(move || -> std::io::Result<std::net::TcpStream> {
                let domain = match addr {
                    SocketAddr::V4(_) => Domain::IPV4,
                    SocketAddr::V6(_) => Domain::IPV6,
                };
                let sock = Socket::new(domain, Type::STREAM.cloexec(), Some(Protocol::TCP))?;
                if let Some(dev) = &vrf_dev
                    && !dev.is_empty()
                {
                    sock.bind_device(Some(dev.as_bytes()))?;
                }
                sock.connect_timeout(&addr.into(), timeout)?;
                sock.set_nonblocking(true)?;
                Ok(std::net::TcpStream::from(sock))
            }),
        )
        .await
        .map_err(|_| TelemetryDiodeError::Timeout)?
        .map_err(|e| TelemetryDiodeError::Io(e.to_string()))?
        .map_err(|e| TelemetryDiodeError::Io(e.to_string()))?;

        let tcp =
            TcpStream::from_std(std_stream).map_err(|e| TelemetryDiodeError::Io(e.to_string()))?;
        let sni = ServerName::try_from(self.cfg.server_name.clone())
            .map_err(|e| TelemetryDiodeError::Tls(format!("SNI: {e}")))?;
        let connector = TlsConnector::from(Arc::clone(&self.tls_cfg));
        tokio::time::timeout(timeout, connector.connect(sni, tcp))
            .await
            .map_err(|_| TelemetryDiodeError::Timeout)?
            .map_err(|e| TelemetryDiodeError::Tls(e.to_string()))
    }
}

/// Режим поведения лёгкого `MockCompanion204Server` для позитивных и негативных тестов `OBS-02..03`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MockCompanionBehavior {
    Strict204,
    Status200Ok,
    Status204WithBody,
    Status204WithTransferEncoding,
    OversizedHeaders,
}
