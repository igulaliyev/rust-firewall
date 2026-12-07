//! Per-hop Anti-SSRF HTTPS/1.1 клиент на базе `tokio-rustls` (строго `TLS 1.3`, `aws_lc_rs`):
//! - запрещены не-HTTPS схемы, `userinfo`, CRLF-инъекции;
//! - каждый редирект (`max_redirects <= 3`) повторно разрешается и проверяется через `firewall_diag::SsrfPolicy`
//!   (перенаправление с публичного CDN на `127.0.0.1` / `169.254.169.254` / `vrf-mgmt` немедленно блокируется);
//! - поддерживает условную загрузку `ETag` / `If-Modified-Since` (`304 Not Modified`) и жёсткий лимит тела.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use firewall_diag::{SsrfPolicy, resolve_and_pin_target_async};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::TiError;

/// Максимально допустимое число HTTPS-редиректов по спецификации (`TI-01`).
pub const MAX_TI_HTTPS_REDIRECTS: u8 = 3;
/// Максимальный размер HTTP-заголовков ответа фида (16 КиБ).
pub const MAX_HTTP_HEADERS_BYTES: usize = 16 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedHttpsUrl {
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

#[derive(Clone, Debug)]
pub struct HttpsFetchRequest {
    pub url: String,
    pub etag: Option<String>,
    pub if_modified_since: Option<String>,
    pub max_redirects: u8,
    pub max_body_bytes: usize,
    pub timeout: Duration,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HttpsFetchOutcome {
    NotModified,
    Modified {
        final_url: String,
        etag: Option<String>,
        last_modified: Option<String>,
        body: Vec<u8>,
    },
}

/// Строгий разбор `https://` URL (запрещает `http://`, `@` userinfo, пробелы/табы/управляющие байты и пустой хост).
pub fn parse_https_url(raw: &str) -> Result<ParsedHttpsUrl, TiError> {
    if raw.bytes().any(|b| b <= 0x20 || b == 0x7F || b == b'#') {
        return Err(TiError::InvalidUrl(
            "URL содержит недопустимые пробельные, управляющие символы или фрагмент".to_owned(),
        ));
    }
    let Some(rest) = raw.strip_prefix("https://") else {
        return Err(TiError::InvalidUrl(format!(
            "разрешена строго схема https://, получено: {raw}"
        )));
    };
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_owned()),
        None => (rest, "/".to_owned()),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(TiError::InvalidUrl(
            "недопустимый authority или userinfo в URL фида".to_owned(),
        ));
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let Some(end_bracket) = stripped.find(']') else {
            return Err(TiError::InvalidUrl(
                "незакрытая скобка IPv6 в URL".to_owned(),
            ));
        };
        let ip_host = &stripped[..end_bracket];
        let after = &stripped[end_bracket + 1..];
        let port = if after.is_empty() {
            443
        } else if let Some(p_str) = after.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| TiError::InvalidUrl("некорректный порт в URL".to_owned()))?
        } else {
            return Err(TiError::InvalidUrl(
                "лишние символы после IPv6 хоста".to_owned(),
            ));
        };
        (ip_host.to_owned(), port)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .map_err(|_| TiError::InvalidUrl("некорректный порт в URL".to_owned()))?;
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), 443)
    };
    if host.is_empty() {
        return Err(TiError::InvalidUrl("пустой хост в URL фида".to_owned()));
    }
    Ok(ParsedHttpsUrl {
        host,
        port,
        path_and_query,
    })
}

/// Разрешает заголовок `Location` относительно текущего `ParsedHttpsUrl`, требуя строго `https://`.
pub fn resolve_redirect_url(current: &ParsedHttpsUrl, location: &str) -> Result<String, TiError> {
    let loc = location.trim();
    if loc.starts_with("https://") {
        let _ = parse_https_url(loc)?;
        Ok(loc.to_owned())
    } else if loc.starts_with('/') && !loc.starts_with("//") {
        let host_part = if current.host.contains(':') {
            format!("[{}]", current.host)
        } else {
            current.host.clone()
        };
        let next = if current.port == 443 {
            format!("https://{host_part}{loc}")
        } else {
            format!("https://{host_part}:{}{loc}", current.port)
        };
        let _ = parse_https_url(&next)?;
        Ok(next)
    } else {
        Err(TiError::SsrfBlocked(format!(
            "запрещён редирект на не-HTTPS/относительный URL: {loc}"
        )))
    }
}

/// Загружает системный PEM-пучок корневых сертификатов (`/etc/ssl/certs/ca-certificates.crt`)
/// в `rustls::RootCertStore` на чистом Rust (без дополнительных крейтов).
#[must_use]
pub fn load_system_root_cert_store() -> RootCertStore {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;

    let mut store = RootCertStore::empty();
    let candidates = [
        std::env::var_os("SSL_CERT_FILE").map(std::path::PathBuf::from),
        Some(std::path::PathBuf::from(
            "/etc/ssl/certs/ca-certificates.crt",
        )),
        Some(std::path::PathBuf::from("/etc/ssl/certs/ca-bundle.crt")),
        Some(std::path::PathBuf::from("/etc/pki/tls/certs/ca-bundle.crt")),
    ];
    for path in candidates.into_iter().flatten() {
        let Ok(pem) = std::fs::read_to_string(&path) else {
            continue;
        };
        let mut in_cert = false;
        let mut b64_buf = String::new();
        let mut loaded_any = false;
        for line in pem.lines() {
            let trimmed = line.trim();
            if trimmed == "-----BEGIN CERTIFICATE-----" {
                in_cert = true;
                b64_buf.clear();
            } else if trimmed == "-----END CERTIFICATE-----" && in_cert {
                in_cert = false;
                if let Ok(der) = B64.decode(b64_buf.as_bytes())
                    && store
                        .add(rustls::pki_types::CertificateDer::from(der))
                        .is_ok()
                {
                    loaded_any = true;
                }
                b64_buf.clear();
            } else if in_cert {
                b64_buf.push_str(trimmed);
            }
        }
        if loaded_any {
            break;
        }
    }
    store
}

/// Создаёт `rustls::ClientConfig` строго с `TLS 1.3` поверх `aws_lc_rs` (без `ring`).
pub fn build_tls13_client_config(roots: RootCertStore) -> Result<Arc<ClientConfig>, TiError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TiError::Tls(format!("TLS 1.3 config: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Выполняет защищённую загрузку TI-фида по HTTPS с проверкой `SsrfPolicy` на каждом шаге редиректа.
pub async fn fetch_feed_https_anti_ssrf(
    req: &HttpsFetchRequest,
    ssrf_policy: &SsrfPolicy,
    tls_config: Arc<ClientConfig>,
) -> Result<HttpsFetchOutcome, TiError> {
    let max_hops = req.max_redirects.min(MAX_TI_HTTPS_REDIRECTS);
    let mut current_url = req.url.clone();

    for hop in 0..=max_hops {
        let parsed = parse_https_url(&current_url)?;
        let pinned = resolve_and_pin_target_async(&parsed.host, parsed.port, ssrf_policy)
            .await
            .map_err(TiError::SsrfBlocked)?;

        let (status, headers, body) = tokio::time::timeout(
            req.timeout,
            fetch_single_hop(&parsed, pinned, req, Arc::clone(&tls_config)),
        )
        .await
        .map_err(|_| TiError::Io("таймаут загрузки TI-фида по HTTPS".to_owned()))??;

        match status {
            200 => {
                return Ok(HttpsFetchOutcome::Modified {
                    final_url: current_url,
                    etag: headers.get("etag").cloned(),
                    last_modified: headers.get("last-modified").cloned(),
                    body,
                });
            }
            304 => return Ok(HttpsFetchOutcome::NotModified),
            301 | 302 | 303 | 307 | 308 => {
                if hop == max_hops {
                    return Err(TiError::SsrfBlocked(format!(
                        "превышен лимит HTTPS-редиректов ({max_hops})"
                    )));
                }
                let Some(loc) = headers.get("location") else {
                    return Err(TiError::Protocol(format!(
                        "HTTP {status} без заголовка Location"
                    )));
                };
                current_url = resolve_redirect_url(&parsed, loc)?;
            }
            other => {
                return Err(TiError::Protocol(format!(
                    "неожиданный HTTP статус TI-фида: {other}"
                )));
            }
        }
    }

    Err(TiError::SsrfBlocked("превышен лимит редиректов".to_owned()))
}

/// Выполняет защищённый Anti-SSRF `POST` с JSON-телом строго по TLS 1.3 (`aws_lc_rs`)
/// без следования редиректам (для OpenID SSF polling `RFC 8936`).
pub async fn post_json_https_anti_ssrf(
    url: &str,
    json_body: &[u8],
    timeout: Duration,
    max_body_bytes: usize,
    ssrf_policy: &SsrfPolicy,
    tls_config: Arc<ClientConfig>,
) -> Result<Vec<u8>, TiError> {
    let parsed = parse_https_url(url)?;
    let pinned = resolve_and_pin_target_async(&parsed.host, parsed.port, ssrf_policy)
        .await
        .map_err(TiError::SsrfBlocked)?;
    let body_owned = json_body.to_vec();
    let (status, _headers, body) = tokio::time::timeout(timeout, async move {
        let tcp = TcpStream::connect(pinned)
            .await
            .map_err(|e| TiError::Io(e.to_string()))?;
        let server_name = ServerName::try_from(parsed.host.clone())
            .map_err(|e| TiError::Tls(format!("некорректный SNI {}: {e}", parsed.host)))?;
        let connector = TlsConnector::from(tls_config);
        let mut tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| TiError::Tls(format!("TLS handshake failed: {e}")))?;

        let host_hdr = if parsed.port == 443 {
            parsed.host.clone()
        } else {
            format!("{}:{}", parsed.host, parsed.port)
        };
        let http_head = format!(
            "POST {} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: rust-firewall-ssf/1.0\r\nContent-Type: application/json\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            parsed.path_and_query,
            body_owned.len()
        );
        tls.write_all(http_head.as_bytes())
            .await
            .map_err(|e| TiError::Io(e.to_string()))?;
        tls.write_all(&body_owned)
            .await
            .map_err(|e| TiError::Io(e.to_string()))?;
        tls.flush().await.map_err(|e| TiError::Io(e.to_string()))?;

        let cap = max_body_bytes
            .saturating_add(MAX_HTTP_HEADERS_BYTES)
            .min(16 * 1024 * 1024);
        let mut raw = Vec::new();
        let mut limited = tls.take((cap + 1) as u64);
        limited
            .read_to_end(&mut raw)
            .await
            .map_err(|e| TiError::Io(e.to_string()))?;
        if raw.len() > cap {
            return Err(TiError::Protocol(format!(
                "ответ SSF превысил лимит {max_body_bytes} Б"
            )));
        }
        parse_http1_response(&raw, max_body_bytes)
    })
    .await
    .map_err(|_| TiError::Io("таймаут HTTPS POST SSF".to_owned()))??;

    if (200..300).contains(&status) {
        Ok(body)
    } else {
        Err(TiError::Protocol(format!(
            "неожиданный HTTP статус SSF POST: {status}"
        )))
    }
}

async fn fetch_single_hop(
    parsed: &ParsedHttpsUrl,
    pinned: std::net::SocketAddr,
    req: &HttpsFetchRequest,
    tls_config: Arc<ClientConfig>,
) -> Result<(u16, BTreeMap<String, String>, Vec<u8>), TiError> {
    let tcp = TcpStream::connect(pinned)
        .await
        .map_err(|e| TiError::Io(e.to_string()))?;
    let server_name = ServerName::try_from(parsed.host.clone())
        .map_err(|e| TiError::Tls(format!("некорректный SNI {}: {e}", parsed.host)))?;
    let connector = TlsConnector::from(tls_config);
    let mut tls = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| TiError::Tls(format!("TLS handshake failed: {e}")))?;

    let host_hdr = if parsed.port == 443 {
        parsed.host.clone()
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };
    let mut http_req = format!(
        "GET {} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: rust-firewall-ti/1.0\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        parsed.path_and_query
    );
    if let Some(etag) = &req.etag
        && !etag.contains(['\r', '\n'])
    {
        http_req.push_str(&format!("If-None-Match: {etag}\r\n"));
    }
    if let Some(ims) = &req.if_modified_since
        && !ims.contains(['\r', '\n'])
    {
        http_req.push_str(&format!("If-Modified-Since: {ims}\r\n"));
    }
    http_req.push_str("\r\n");

    tls.write_all(http_req.as_bytes())
        .await
        .map_err(|e| TiError::Io(e.to_string()))?;
    tls.flush().await.map_err(|e| TiError::Io(e.to_string()))?;

    let cap = req
        .max_body_bytes
        .saturating_add(MAX_HTTP_HEADERS_BYTES)
        .min(64 * 1024 * 1024);
    let mut raw = Vec::new();
    let mut limited = tls.take((cap + 1) as u64);
    limited
        .read_to_end(&mut raw)
        .await
        .map_err(|e| TiError::Io(e.to_string()))?;
    if raw.len() > cap {
        return Err(TiError::Protocol(format!(
            "ответ TI-фида превысил лимит {} Б",
            req.max_body_bytes
        )));
    }

    parse_http1_response(&raw, req.max_body_bytes)
}

pub type ParsedHttp1Response = (u16, BTreeMap<String, String>, Vec<u8>);

/// Разбирает ответ `HTTP/1.1` (включая `Transfer-Encoding: chunked`).
pub fn parse_http1_response(
    raw: &[u8],
    max_body_bytes: usize,
) -> Result<ParsedHttp1Response, TiError> {
    let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(TiError::Protocol(
            "неполные HTTP-заголовки ответа фида".to_owned(),
        ));
    };
    if hdr_end > MAX_HTTP_HEADERS_BYTES {
        return Err(TiError::Protocol(
            "размер HTTP-заголовков превысил лимит".to_owned(),
        ));
    }
    let head_str = std::str::from_utf8(&raw[..hdr_end])
        .map_err(|_| TiError::Protocol("HTTP-заголовки не валидный UTF-8".to_owned()))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| TiError::Protocol("пустая статусная строка HTTP".to_owned()))?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| TiError::Protocol(format!("некорректный HTTP статус: {status_line}")))?;

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    let raw_body = &raw[hdr_end + 4..];
    let body = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        decode_chunked_body(raw_body, max_body_bytes)?
    } else {
        if raw_body.len() > max_body_bytes {
            return Err(TiError::Protocol(
                "тело ответа фида превысило лимит".to_owned(),
            ));
        }
        raw_body.to_vec()
    };

    Ok((status_code, headers, body))
}

fn decode_chunked_body(mut input: &[u8], max_body_bytes: usize) -> Result<Vec<u8>, TiError> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = input.windows(2).position(|w| w == b"\r\n") else {
            return Err(TiError::Protocol("повреждённый chunked-размер".to_owned()));
        };
        let size_str = std::str::from_utf8(&input[..crlf])
            .map_err(|_| TiError::Protocol("некорректный chunked размер".to_owned()))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(size_str, 16)
            .map_err(|_| TiError::Protocol("неверный hex размер чанка".to_owned()))?;
        input = &input[crlf + 2..];
        if chunk_len == 0 {
            break;
        }
        if out.len().saturating_add(chunk_len) > max_body_bytes {
            return Err(TiError::Protocol(
                "chunked-тело фида превысило лимит".to_owned(),
            ));
        }
        if input.len() < chunk_len + 2 || &input[chunk_len..chunk_len + 2] != b"\r\n" {
            return Err(TiError::Protocol("усечённый чанк в ответе фида".to_owned()));
        }
        out.extend_from_slice(&input[..chunk_len]);
        input = &input[chunk_len + 2..];
    }
    Ok(out)
}
