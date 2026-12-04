//! REST Control Plane (`firewall-api`): OOBE Bootstrap Token, PBKDF2 + TOTP MFA,
//! WebAuthn/CTAP 2.1, mTLS `x5t#S256`, Asynchronous Four-Eyes, 7-role RBAC, Double CSRF,
//! Rate-Limit `/32`/`/64`, Strict CSP, SSE с мгновенным обрывом и раздача `gateway-ui`.

pub mod auth;
pub mod csrf_and_ratelimit;
pub mod http_server;
pub mod p2_auth;

pub use auth::{
    ActiveSession, AdminAccount, AuthManager, CHALLENGE_TTL_SECS, COSE_ALG_ML_DSA_65,
    FOUR_EYES_PROPOSAL_TTL_SECS, FourEyesProposal, MAX_AUTH_MAP_ENTRIES, MAX_CHALLENGES_PER_USER,
    MAX_WEBAUTHN_CREDS_PER_USER, PBKDF2_ITERATIONS, PendingWebAuthnChallenge, Permission,
    SESSION_ABS_TTL_SECS, SESSION_IDLE_TTL_SECS, WebAuthnAlgorithm, WebAuthnAssertionInput,
    WebAuthnCredential, WebAuthnPolicy, base32_decode, base32_encode, check_rbac_and_access,
    compute_totp_code, role_has_permission, verify_totp, verify_totp_step,
};
pub use csrf_and_ratelimit::{
    MAX_RATE_LIMIT_BUCKETS, SubnetRateLimiter, rate_limit_bucket_prefix, validate_double_csrf,
    validate_preauth_same_origin, validate_read_sec_fetch,
};
pub use http_server::{
    ApiServerState, ControlPlaneBackend, DualBindListenerManager, HTTP_IO_TIMEOUT_SECS,
    HttpRequest, HttpResponse, MAX_CONCURRENT_HTTP_CONNS, MAX_CONCURRENT_SSE_CONNS,
    MAX_HTTP_BODY_BYTES, MAX_HTTP_HEADER_BYTES, NoopDataplaneExecutor, PresentedMtlsIdentity,
    SSE_WRITE_TIMEOUT_SECS, STRICT_CSP_HEADER, StreamRevocationRegistry, UnreachableHsm,
    bind_mtls_uds, build_api_tls_acceptor, handle_http_request, handle_http_request_with_mtls,
    load_or_generate_tls_identity, parse_http1_request, read_http1_request, serve_http,
    serve_http_with_listener, serve_mtls_uds, serve_mtls_uds_with_listener,
    serve_tls_with_listener,
};
pub use p2_auth::{
    DBSC_CHALLENGE_TTL_SECS, DPOP_IAT_SKEW_SECS, DPOP_JTI_TTL_SECS, DbscBoundSession, DbscKeyAlg,
    DpopVerificationResult, MAX_DPOP_PROOF_BYTES, MAX_P2_AUTH_ENTRIES, P2AuthState,
    PendingDbscChallenge, compute_dpop_ath, normalize_dpop_htu, parse_jwk_and_thumbprint,
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;
    use std::time::Duration;

    use age::secrecy::ExposeSecret as _;
    use aws_lc_rs::digest;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
    use firewall_agent::{
        AgentDaemonState, AgentRequest, AgentResponse, AgentServerConfig, DataplaneExecutor,
        PolicyOrchestrator, current_unix_sec, run_agent_server, send_agent_rpc_async,
    };
    use firewall_config::{AdminRole, SystemSlot, empty_test_config};
    use firewall_crypto::{
        CryptoError, CryptoPan, DeviceKeyStore, HardwareSecurityModule, HybridKeyPair, InMemoryHsm,
        ManagementClientCa,
    };
    use firewall_diag::HeadersOnlyPcapRing;
    use firewall_netlink::NftCompileEnv;
    use firewall_telemetry::AuditRing;
    use firewall_update::SlotManager;
    use policy_ir::{CtRuleLabel, PolicyIr};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpStream, UnixStream};
    use tokio::sync::{Mutex, broadcast};
    use zeroize::Zeroizing;

    use super::*;

    struct DummyExec;
    impl DataplaneExecutor for DummyExec {
        fn apply_policy(
            &mut self,
            _ir: &PolicyIr,
            _env: &NftCompileEnv,
        ) -> Result<(), firewall_agent::AgentError> {
            Ok(())
        }
        fn revoke_immediate(
            &mut self,
            _labels: &[CtRuleLabel],
        ) -> Result<usize, firewall_agent::AgentError> {
            Ok(0)
        }
        fn enforce_boot_lockdown(&mut self) -> Result<(), firewall_agent::AgentError> {
            Ok(())
        }
    }

    #[test]
    fn bootstrap_mfa_totp_replay_mtls_x5t_csrf_four_eyes_and_strict_headers_enforced()
    -> Result<(), CryptoError> {
        let dir = tempfile::tempdir().map_err(|e| CryptoError::HsmError(e.to_string()))?;
        let token_path = dir.path().join("bootstrap.token");
        let auth_store = dir.path().join("auth_store.json");
        let (auth, boot_tok) = match AuthManager::initialize_with_bootstrap(Some(&token_path)) {
            Ok(v) => v,
            Err(e) => panic!("bootstrap init: {e}"),
        };
        assert!(token_path.exists());

        let ca = ManagementClientCa::generate("Test-CA", 1000, 86_400)?;
        let client_cert = ca.issue_client_cert("admin", 1000, 3600)?;
        let (sse_tx, _) = broadcast::channel(32);

        let signer = HybridKeyPair::generate()?;
        let mut orchestrator = PolicyOrchestrator::new(dir.path(), SystemSlot::SlotA);
        let cfg = empty_test_config("gw-p0", "cl-p0");
        let mut orch_exec = DummyExec;
        let _ =
            orchestrator.stage_commit_confirm(&cfg, None, None, 120, &[], &signer, &mut orch_exec);

        let mut st = ApiServerState {
            backend: ControlPlaneBackend::InProcess {
                orchestrator: Box::new(orchestrator),
                executor: DummyExec,
                hsm: InMemoryHsm::new(),
                signer: Box::new(signer),
                client_ca: Some(Box::new(ca)),
            },
            auth,
            auth_store_path: Some(auth_store.clone()),
            rate_limiter: SubnetRateLimiter::new(60, 3),
            audit: AuditRing::new(64, 1, Zeroizing::new([0x11u8; 32]), None),
            pcap_ring: HeadersOnlyPcapRing::new(4096, 60),
            crypto_pan: Some(CryptoPan::from_seed(Zeroizing::new([0x42u8; 32]))?),
            slot_manager: SlotManager::new(dir.path()),
            ui_dist_dir: dir.path().to_path_buf(),
            bootstrap_token_file: Some(token_path.clone()),
            dropped_events_total: 0,
            stream_registry: StreamRevocationRegistry::default(),
            sse_tx,
            dual_bind: DualBindListenerManager::default(),
        };

        let admin_ip = IpAddr::V4(Ipv4Addr::new(10, 99, 0, 50));
        let attacker_v6_1 = IpAddr::V6(
            "2001:db8:dead:beef::1"
                .parse::<Ipv6Addr>()
                .unwrap_or(Ipv6Addr::LOCALHOST),
        );
        let attacker_v6_2 = IpAddr::V6(
            "2001:db8:dead:beef::99"
                .parse::<Ipv6Addr>()
                .unwrap_or(Ipv6Addr::LOCALHOST),
        );

        // 0. Cross-site pre-auth POST отклоняется (403) БЕЗ инкремента rate-limiter (защита от DoS-блокировки!)
        for _ in 0..5 {
            let mut h_cross_pre = BTreeMap::new();
            h_cross_pre.insert("sec-fetch-site".to_owned(), "cross-site".to_owned());
            let r = handle_http_request(
                &mut st,
                &HttpRequest {
                    method: "POST".to_owned(),
                    path: "/api/v1/auth/login".to_owned(),
                    headers: h_cross_pre,
                    body: b"{}".to_vec(),
                },
                admin_ip,
                999,
            );
            assert_eq!(r.status, 403);
        }
        assert!(!st.rate_limiter.is_blocked(admin_ip, 999));

        // 1. OOBE Bootstrap одноразовый (`AUTH-01/02`) + сохранение на диск `0o600`
        let boot_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/bootstrap".to_owned(),
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "token": boot_tok.as_str(),
                    "new_password": "Correct-Horse-Battery-Staple-2026!"
                }))
                .unwrap_or_default(),
            },
            admin_ip,
            1000,
        );
        assert_eq!(boot_resp.status, 200);
        assert!(!token_path.exists());
        assert!(auth_store.exists());

        let boot_json: serde_json::Value =
            serde_json::from_slice(&boot_resp.body).unwrap_or_default();
        let totp_b32 = boot_json["totp_secret_base32"].as_str().unwrap_or("");
        let totp_raw = base32_decode(totp_b32).unwrap_or_default();
        let code = compute_totp_code(&totp_raw, 1000);

        // 2. /64 Rate-limit изолирован от admin_ip (`AUTH-04`)
        for ip in [attacker_v6_1, attacker_v6_2, attacker_v6_1] {
            let fail = handle_http_request(
                &mut st,
                &HttpRequest {
                    method: "POST".to_owned(),
                    path: "/api/v1/auth/login".to_owned(),
                    headers: BTreeMap::new(),
                    body: serde_json::to_vec(&serde_json::json!({
                        "username": "admin",
                        "password": "Correct-Horse-Battery-Staple-2026!",
                        "totp_code": "000000"
                    }))
                    .unwrap_or_default(),
                },
                ip,
                1000,
            );
            assert_eq!(fail.status, 401);
        }
        let blocked = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/login".to_owned(),
                headers: BTreeMap::new(),
                body: b"{}".to_vec(),
            },
            attacker_v6_2,
            1001,
        );
        assert_eq!(blocked.status, 429);

        // 3. Вход с привязкой к mTLS `x5t#S256` + проверка строгих заголовков Edition 33
        let login_ok = handle_http_request_with_mtls(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/login".to_owned(),
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "admin",
                    "password": "Correct-Horse-Battery-Staple-2026!",
                    "totp_code": code
                }))
                .unwrap_or_default(),
            },
            admin_ip,
            Some(&client_cert.x5t_s256),
            1002,
        );
        assert_eq!(login_ok.status, 200);
        let raw_http = String::from_utf8_lossy(&login_ok.to_http_bytes()).to_string();
        assert!(raw_http.contains("__Host-session="));
        assert!(raw_http.contains("HttpOnly; Secure; SameSite=Strict"));
        assert!(raw_http.contains("require-trusted-types-for 'script'; trusted-types 'none'"));
        assert!(raw_http.contains("Strict-Transport-Security:"));
        assert!(raw_http.contains("Cross-Origin-Opener-Policy: same-origin"));

        // Replay того же самого TOTP-кода должен быть отклонён (`401`)!
        let totp_replay = handle_http_request_with_mtls(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/login".to_owned(),
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "admin",
                    "password": "Correct-Horse-Battery-Staple-2026!",
                    "totp_code": code
                }))
                .unwrap_or_default(),
            },
            admin_ip,
            Some(&client_cert.x5t_s256),
            1003,
        );
        assert_eq!(totp_replay.status, 401);

        let cookie_hdr = login_ok
            .extra_headers
            .iter()
            .find(|(k, _)| k == "Set-Cookie")
            .map(|(_, v)| v.split(';').next().unwrap_or("").to_owned())
            .unwrap_or_default();
        let csrf = serde_json::from_slice::<serde_json::Value>(&login_ok.body).unwrap_or_default()
            ["csrf_token"]
            .as_str()
            .unwrap_or("")
            .to_owned();

        // Использование чужой сессии без совпадающего `x5t#S256` -> 401!
        let mut h_stolen = BTreeMap::new();
        h_stolen.insert("cookie".to_owned(), cookie_hdr.clone());
        let stolen_resp = handle_http_request_with_mtls(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/status".to_owned(),
                headers: h_stolen,
                body: Vec::new(),
            },
            admin_ip,
            Some("wrong-x5t-fingerprint"),
            1004,
        );
        assert_eq!(stolen_resp.status, 401);

        // 4. Двойной CSRF-барьер (`AUTH-03`): cross-site -> 403
        let mut h_cross = BTreeMap::new();
        h_cross.insert("cookie".to_owned(), cookie_hdr.clone());
        h_cross.insert("sec-fetch-site".to_owned(), "cross-site".to_owned());
        h_cross.insert("x-firewall-csrf".to_owned(), csrf.clone());
        let csrf_bad = handle_http_request_with_mtls(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/confirm".to_owned(),
                headers: h_cross,
                body: b"{}".to_vec(),
            },
            admin_ip,
            Some(&client_cert.x5t_s256),
            1005,
        );
        assert_eq!(csrf_bad.status, 403);

        // Валидный same-origin + X-Firewall-CSRF -> 200 OK
        let mut h_ok = BTreeMap::new();
        h_ok.insert("cookie".to_owned(), cookie_hdr.clone());
        h_ok.insert("sec-fetch-site".to_owned(), "same-origin".to_owned());
        h_ok.insert("x-firewall-csrf".to_owned(), csrf.clone());
        let confirm_ok = handle_http_request_with_mtls(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/confirm".to_owned(),
                headers: h_ok.clone(),
                body: b"{}".to_vec(),
            },
            admin_ip,
            Some(&client_cert.x5t_s256),
            1006,
        );
        assert_eq!(confirm_ok.status, 200);

        // 5. Four-Eyes: самоутверждение запрещено, устаревшая ревизия -> CONFLICT, одноразовость (replay -> Err)!
        let prop = match st
            .auth
            .propose_four_eyes("admin", 1, cfg.clone(), 120, 1007)
        {
            Ok(p) => p,
            Err(e) => panic!("propose failed: {e}"),
        };
        assert!(
            st.auth
                .approve_four_eyes(&prop.proposal_id, "admin", 1, &prop.action_digest_hex, 1008)
                .is_err()
        );
        assert!(
            st.auth
                .approve_four_eyes(
                    &prop.proposal_id,
                    "admin2",
                    2,
                    &prop.action_digest_hex,
                    1008
                )
                .is_err_and(|e| e.starts_with("CONFLICT:"))
        );
        assert!(
            st.auth
                .approve_four_eyes(
                    &prop.proposal_id,
                    "admin2",
                    1,
                    &prop.action_digest_hex,
                    1008
                )
                .is_ok()
        );
        // Повторное воспроизведение того же proposal_id обязано отклоняться!
        assert!(
            st.auth
                .approve_four_eyes(
                    &prop.proposal_id,
                    "admin2",
                    1,
                    &prop.action_digest_hex,
                    1009
                )
                .is_err()
        );

        // 6. WebAuthn/CTAP 2.1: регистрация, zero_password_after_oobe, ECDSA P-256, BE=0, crossOrigin=false
        let rng = SystemRandom::new();
        let pkcs8 = match EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng) {
            Ok(p) => p,
            Err(e) => panic!("ecdsa keygen: {e}"),
        };
        let kp = match EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()) {
            Ok(k) => k,
            Err(e) => panic!("ecdsa load: {e}"),
        };
        let aaguid = [0xAAu8; 16];
        st.auth.webauthn_policy.allowed_aaguids = vec![aaguid];
        assert!(
            st.auth
                .register_webauthn_credential(
                    "admin",
                    WebAuthnCredential {
                        credential_id_b64: "cred-1".to_owned(),
                        algorithm: WebAuthnAlgorithm::Es256,
                        public_key_bytes: kp.public_key().as_ref().to_vec(),
                        aaguid,
                        sign_count: 5,
                    }
                )
                .is_ok()
        );

        // После регистрации аппаратного FIDO2-ключа при zero_password_after_oobe + StrictMtlsFido2 парольный вход отклонён (403)!
        let next_code = compute_totp_code(&totp_raw, 1060);
        let pwd_disabled = handle_http_request_with_mtls(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/login".to_owned(),
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "admin",
                    "password": "Correct-Horse-Battery-Staple-2026!",
                    "totp_code": next_code
                }))
                .unwrap_or_default(),
            },
            admin_ip,
            Some(&client_cert.x5t_s256),
            1060,
        );
        assert_eq!(pwd_disabled.status, 403);

        let challenge = match st.auth.issue_webauthn_challenge("admin", None, 1010) {
            Ok(c) => c,
            Err(e) => panic!("challenge: {e}"),
        };
        let cdata = serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": "https://firewall.local",
            "crossOrigin": false,
        })
        .to_string();
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(digest::digest(&digest::SHA256, b"firewall.local").as_ref());
        auth_data.push(0x05); // UP=1, UV=1, BE=0, BS=0 (hardware-bound!)
        auth_data.extend_from_slice(&6u32.to_be_bytes()); // signCount=6 > 5
        let mut signed = auth_data.clone();
        signed.extend_from_slice(digest::digest(&digest::SHA256, cdata.as_bytes()).as_ref());
        let sig = match kp.sign(&rng, &signed) {
            Ok(s) => s,
            Err(e) => panic!("sign: {e}"),
        };
        let assertion = WebAuthnAssertionInput {
            username: "admin".to_owned(),
            credential_id_b64: "cred-1".to_owned(),
            authenticator_data_b64: URL_SAFE_NO_PAD.encode(&auth_data),
            client_data_json_b64: URL_SAFE_NO_PAD.encode(cdata.as_bytes()),
            signature_b64: URL_SAFE_NO_PAD.encode(sig.as_ref()),
        };
        let wa_sess = match st
            .auth
            .verify_webauthn_assertion(&assertion, None, None, 1011)
        {
            Ok(s) => s,
            Err(e) => panic!("webauthn verify failed: {e}"),
        };
        assert_eq!(wa_sess.role, AdminRole::Superadmin);

        // crossOrigin == true обязан отклоняться!
        let challenge_xo = match st.auth.issue_webauthn_challenge("admin", None, 1011) {
            Ok(c) => c,
            Err(e) => panic!("challenge_xo: {e}"),
        };
        let cdata_xo = serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge_xo,
            "origin": "https://firewall.local",
            "crossOrigin": true,
        })
        .to_string();
        let mut auth_data_xo = Vec::new();
        auth_data_xo.extend_from_slice(digest::digest(&digest::SHA256, b"firewall.local").as_ref());
        auth_data_xo.push(0x05);
        auth_data_xo.extend_from_slice(&7u32.to_be_bytes());
        let mut signed_xo = auth_data_xo.clone();
        signed_xo.extend_from_slice(digest::digest(&digest::SHA256, cdata_xo.as_bytes()).as_ref());
        let sig_xo = match kp.sign(&rng, &signed_xo) {
            Ok(s) => s,
            Err(e) => panic!("sign_xo: {e}"),
        };
        assert!(
            st.auth
                .verify_webauthn_assertion(
                    &WebAuthnAssertionInput {
                        username: "admin".to_owned(),
                        credential_id_b64: "cred-1".to_owned(),
                        authenticator_data_b64: URL_SAFE_NO_PAD.encode(&auth_data_xo),
                        client_data_json_b64: URL_SAFE_NO_PAD.encode(cdata_xo.as_bytes()),
                        signature_b64: URL_SAFE_NO_PAD.encode(sig_xo.as_ref()),
                    },
                    None,
                    None,
                    1012
                )
                .is_err()
        );

        // Synced passkey (BE=1) обязан отклоняться!
        let challenge2 = match st.auth.issue_webauthn_challenge("admin", None, 1012) {
            Ok(c) => c,
            Err(e) => panic!("challenge2: {e}"),
        };
        let cdata2 = serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge2,
            "origin": "https://firewall.local",
        })
        .to_string();
        let mut auth_data2 = Vec::new();
        auth_data2.extend_from_slice(digest::digest(&digest::SHA256, b"firewall.local").as_ref());
        auth_data2.push(0x0D); // UP=1, UV=1, BE=1 (synced — FORBIDDEN!)
        auth_data2.extend_from_slice(&8u32.to_be_bytes());
        let mut signed2 = auth_data2.clone();
        signed2.extend_from_slice(digest::digest(&digest::SHA256, cdata2.as_bytes()).as_ref());
        let sig2 = match kp.sign(&rng, &signed2) {
            Ok(s) => s,
            Err(e) => panic!("sign2: {e}"),
        };
        assert!(
            st.auth
                .verify_webauthn_assertion(
                    &WebAuthnAssertionInput {
                        username: "admin".to_owned(),
                        credential_id_b64: "cred-1".to_owned(),
                        authenticator_data_b64: URL_SAFE_NO_PAD.encode(&auth_data2),
                        client_data_json_b64: URL_SAFE_NO_PAD.encode(cdata2.as_bytes()),
                        signature_b64: URL_SAFE_NO_PAD.encode(sig2.as_ref()),
                    },
                    None,
                    None,
                    1013
                )
                .is_err()
        );

        // 7. Diag bundle редактирует секреты и строит SHA-256 манифест (`DIAG-03`)
        let mut h_get = BTreeMap::new();
        h_get.insert("cookie".to_owned(), cookie_hdr);
        h_get.insert("sec-fetch-site".to_owned(), "same-origin".to_owned());
        let diag_resp = handle_http_request_with_mtls(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/diag/bundle".to_owned(),
                headers: h_get,
                body: Vec::new(),
            },
            admin_ip,
            Some(&client_cert.x5t_s256),
            1014,
        );
        assert_eq!(diag_resp.status, 200);
        assert!(String::from_utf8_lossy(&diag_resp.body).contains("sha256_hex"));
        Ok(())
    }

    async fn send_raw_http_over_tcp(addr: std::net::SocketAddr, req_bytes: &[u8]) -> String {
        let mut stream = match TcpStream::connect(addr).await {
            Ok(s) => s,
            Err(e) => panic!("tcp connect: {e}"),
        };
        if let Err(e) = stream.write_all(req_bytes).await {
            panic!("tcp write: {e}");
        }
        let mut out = Vec::new();
        let _ = stream.read_to_end(&mut out).await;
        String::from_utf8_lossy(&out).to_string()
    }

    async fn send_raw_http_over_uds(path: &std::path::Path, req_bytes: &[u8]) -> String {
        let mut stream = match UnixStream::connect(path).await {
            Ok(s) => s,
            Err(e) => panic!("uds connect: {e}"),
        };
        if let Err(e) = stream.write_all(req_bytes).await {
            panic!("uds write: {e}");
        }
        let mut out = Vec::new();
        let _ = stream.read_to_end(&mut out).await;
        String::from_utf8_lossy(&out).to_string()
    }

    #[tokio::test]
    async fn agent_rpc_uds_roundtrip_mtls_cn_enforcement_and_tcp_header_spoof_rejection() {
        let dir = match tempfile::tempdir() {
            Ok(d) => d,
            Err(e) => panic!("tempdir: {e}"),
        };
        let agent_sock = dir.path().join("agent.sock");
        let mtls_sock = dir.path().join("api-mtls.sock");
        let uid = rustix::process::getuid().as_raw();
        let now = current_unix_sec();

        let mut hsm_box: Box<dyn HardwareSecurityModule + Send> = Box::new(InMemoryHsm::new());
        let keystore =
            match DeviceKeyStore::load_or_init(&dir.path().join("keystore"), hsm_box.as_mut(), now)
            {
                Ok(k) => k,
                Err(e) => panic!("keystore init: {e}"),
            };
        let cert_admin = match keystore.client_ca().issue_client_cert("admin", now, 3600) {
            Ok(c) => c,
            Err(e) => panic!("issue admin cert: {e}"),
        };
        let cert_other = match keystore.client_ca().issue_client_cert("bob", now, 3600) {
            Ok(c) => c,
            Err(e) => panic!("issue bob cert: {e}"),
        };

        let agent_state = Arc::new(Mutex::new(AgentDaemonState {
            orchestrator: PolicyOrchestrator::new(dir.path().join("agent"), SystemSlot::SlotA),
            keystore,
            hsm: hsm_box,
            executor: DummyExec,
            cached_boot_audit_key: None,
        }));
        let agent_sock_srv = agent_sock.clone();
        let agent_task = tokio::spawn(async move {
            let _ = run_agent_server(
                AgentServerConfig {
                    socket_path: agent_sock_srv,
                    allowed_uids: vec![uid],
                },
                agent_state,
            )
            .await;
        });

        // Ждём готовности agent.sock и запрашиваем DeriveBootAuditKey через AgentRpc
        let mut boot_key_dto = None;
        for _ in 0..30 {
            if let Ok(AgentResponse::Ok {
                boot_audit_key: Some(dto),
                ..
            }) = send_agent_rpc_async(&agent_sock, &AgentRequest::DeriveBootAuditKey).await
            {
                boot_key_dto = Some(dto);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let dto = match boot_key_dto {
            Some(d) => d,
            None => panic!("failed to derive boot audit key via agent.sock"),
        };
        assert!(dto.boot_epoch >= 1);

        let (auth, boot_tok) = match AuthManager::initialize_with_bootstrap(None) {
            Ok(v) => v,
            Err(e) => panic!("auth init: {e}"),
        };
        let (sse_tx, _) = broadcast::channel(32);
        let api_state: Arc<Mutex<ApiServerState<NoopDataplaneExecutor, UnreachableHsm>>> =
            Arc::new(Mutex::new(ApiServerState {
                backend: ControlPlaneBackend::AgentRpc {
                    agent_sock: agent_sock.clone(),
                },
                auth,
                auth_store_path: Some(dir.path().join("auth_store.json")),
                rate_limiter: SubnetRateLimiter::new(60, 10),
                audit: AuditRing::new(64, dto.boot_epoch, Zeroizing::new([0x33u8; 32]), None),
                pcap_ring: HeadersOnlyPcapRing::new(4096, 60),
                crypto_pan: CryptoPan::from_seed(Zeroizing::new([0x55u8; 32])).ok(),
                slot_manager: SlotManager::new(dir.path().join("agent")),
                ui_dist_dir: dir.path().to_path_buf(),
                bootstrap_token_file: None,
                dropped_events_total: 0,
                stream_registry: StreamRevocationRegistry::default(),
                sse_tx,
                dual_bind: DualBindListenerManager::default(),
            }));

        let tcp_listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) => panic!("tcp bind: {e}"),
        };
        let tcp_addr = match tcp_listener.local_addr() {
            Ok(a) => a,
            Err(e) => panic!("local_addr: {e}"),
        };
        let uds_listener = match bind_mtls_uds(&mtls_sock) {
            Ok(l) => l,
            Err(e) => panic!("uds bind: {e}"),
        };

        let tcp_task = tokio::spawn(serve_http_with_listener(
            tcp_listener,
            Arc::clone(&api_state),
        ));
        let uds_task = tokio::spawn(serve_mtls_uds_with_listener(
            uds_listener,
            vec![uid],
            Arc::clone(&api_state),
        ));

        // 1. TCP-запрос с поддельным X-Client-Cert-Der-B64 обязан возвращать 400 Bad Request!
        let spoof_req = format!(
            "GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Client-Cert-Der-B64: {}\r\n\r\n",
            B64.encode(&cert_admin.cert_der)
        );
        let spoof_resp = send_raw_http_over_tcp(tcp_addr, spoof_req.as_bytes()).await;
        assert!(
            spoof_resp.starts_with("HTTP/1.1 400 Bad Request"),
            "expected 400 on TCP spoof, got: {spoof_resp}"
        );

        // 2. OOBE Bootstrap по mTLS UDS
        let boot_body = serde_json::json!({
            "token": boot_tok.as_str(),
            "new_password": "Correct-Horse-Battery-Staple-2026!"
        })
        .to_string();
        let boot_req = format!(
            "POST /api/v1/auth/bootstrap HTTP/1.1\r\nHost: localhost\r\nX-Client-Cert-Der-B64: {}\r\nContent-Length: {}\r\n\r\n{}",
            B64.encode(&cert_admin.cert_der),
            boot_body.len(),
            boot_body
        );
        let boot_resp = send_raw_http_over_uds(&mtls_sock, boot_req.as_bytes()).await;
        assert!(
            boot_resp.starts_with("HTTP/1.1 200 OK"),
            "bootstrap failed: {boot_resp}"
        );
        let boot_json_str = boot_resp.split("\r\n\r\n").nth(1).unwrap_or("{}");
        let boot_val: serde_json::Value = serde_json::from_str(boot_json_str).unwrap_or_default();
        let totp_raw = base32_decode(boot_val["totp_secret_base32"].as_str().unwrap_or(""))
            .unwrap_or_default();
        let totp_code = compute_totp_code(&totp_raw, current_unix_sec());

        // 3. mTLS CN mismatch (`bob` cert trying to login as `admin`) -> 401!
        let login_body = serde_json::json!({
            "username": "admin",
            "password": "Correct-Horse-Battery-Staple-2026!",
            "totp_code": totp_code,
        })
        .to_string();
        let bad_cn_req = format!(
            "POST /api/v1/auth/login HTTP/1.1\r\nHost: localhost\r\nX-Client-Cert-Der-B64: {}\r\nContent-Length: {}\r\n\r\n{}",
            B64.encode(&cert_other.cert_der),
            login_body.len(),
            login_body
        );
        let bad_cn_resp = send_raw_http_over_uds(&mtls_sock, bad_cn_req.as_bytes()).await;
        assert!(
            bad_cn_resp.starts_with("HTTP/1.1 401 Unauthorized"),
            "expected 401 on CN mismatch, got: {bad_cn_resp}"
        );

        // 4. mTLS CN match (`admin` cert) -> 200 OK!
        let ok_login_req = format!(
            "POST /api/v1/auth/login HTTP/1.1\r\nHost: localhost\r\nX-Client-Cert-Der-B64: {}\r\nContent-Length: {}\r\n\r\n{}",
            B64.encode(&cert_admin.cert_der),
            login_body.len(),
            login_body
        );
        let ok_login_resp = send_raw_http_over_uds(&mtls_sock, ok_login_req.as_bytes()).await;
        assert!(
            ok_login_resp.starts_with("HTTP/1.1 200 OK"),
            "login via mTLS UDS failed: {ok_login_resp}"
        );
        let cookie_pair = ok_login_resp
            .lines()
            .find_map(|l| l.strip_prefix("Set-Cookie: "))
            .and_then(|v| v.split(';').next())
            .unwrap_or("")
            .to_owned();
        let login_json_str = ok_login_resp.split("\r\n\r\n").nth(1).unwrap_or("{}");
        let login_val: serde_json::Value = serde_json::from_str(login_json_str).unwrap_or_default();
        let csrf = login_val["csrf_token"].as_str().unwrap_or("").to_owned();

        // 5. Stage + Confirm + Backup Export сквозным путём через firewall-agent UDS!
        let cfg = empty_test_config("gw-rpc", "cl-rpc");
        let stage_body = serde_json::json!({ "config": cfg, "confirm_ttl_secs": 120 }).to_string();
        let stage_req = format!(
            "POST /api/v1/policy/stage HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie_pair}\r\nSec-Fetch-Site: same-origin\r\nX-Firewall-CSRF: {csrf}\r\nX-Client-Cert-Der-B64: {}\r\nContent-Length: {}\r\n\r\n{}",
            B64.encode(&cert_admin.cert_der),
            stage_body.len(),
            stage_body
        );
        let stage_resp = send_raw_http_over_uds(&mtls_sock, stage_req.as_bytes()).await;
        assert!(
            stage_resp.starts_with("HTTP/1.1 200 OK"),
            "stage via AgentRpc failed: {stage_resp}"
        );

        let confirm_req = format!(
            "POST /api/v1/policy/confirm HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie_pair}\r\nSec-Fetch-Site: same-origin\r\nX-Firewall-CSRF: {csrf}\r\nX-Client-Cert-Der-B64: {}\r\nContent-Length: 2\r\n\r\n{{}}",
            B64.encode(&cert_admin.cert_der)
        );
        let confirm_resp = send_raw_http_over_uds(&mtls_sock, confirm_req.as_bytes()).await;
        assert!(
            confirm_resp.starts_with("HTTP/1.1 200 OK"),
            "confirm via AgentRpc failed: {confirm_resp}"
        );

        let status_req = format!(
            "GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie_pair}\r\nSec-Fetch-Site: same-origin\r\nX-Client-Cert-Der-B64: {}\r\n\r\n",
            B64.encode(&cert_admin.cert_der)
        );
        let status_resp = send_raw_http_over_uds(&mtls_sock, status_req.as_bytes()).await;
        assert!(
            status_resp.starts_with("HTTP/1.1 200 OK") && status_resp.contains("\"gw-rpc\""),
            "status via AgentRpc failed: {status_resp}"
        );

        let pq_id = age::pq::Identity::generate();
        let _keep_secret = pq_id.to_string().expose_secret().len();
        let backup_body =
            serde_json::json!({ "recipients_age1pq": [pq_id.to_public().to_string()] }).to_string();
        let backup_req = format!(
            "POST /api/v1/backup/export HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie_pair}\r\nSec-Fetch-Site: same-origin\r\nX-Firewall-CSRF: {csrf}\r\nX-Client-Cert-Der-B64: {}\r\nContent-Length: {}\r\n\r\n{}",
            B64.encode(&cert_admin.cert_der),
            backup_body.len(),
            backup_body
        );
        let backup_resp = send_raw_http_over_uds(&mtls_sock, backup_req.as_bytes()).await;
        assert!(
            backup_resp.starts_with("HTTP/1.1 200 OK")
                && backup_resp.contains("age_pq_ciphertext_b64"),
            "backup export via AgentRpc failed: {backup_resp}"
        );

        tcp_task.abort();
        uds_task.abort();
        agent_task.abort();
    }

    #[test]
    fn p2_ctap23_mldsa65_w3c_dbsc_and_rfc9449_dpop_enforcement() -> Result<(), CryptoError> {
        use aws_lc_rs::signature::{Ed25519KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
        use firewall_config::P2EnforcementMode;

        let dir = tempfile::tempdir().map_err(|e| CryptoError::HsmError(e.to_string()))?;
        let (auth, boot_tok) = match AuthManager::initialize_with_bootstrap(None) {
            Ok(v) => v,
            Err(e) => panic!("init auth: {e}"),
        };
        let ca = ManagementClientCa::generate("P2-CA", 1000, 86_400)?;
        let client_cert = ca.issue_client_cert("admin", 1000, 3600)?;
        let (sse_tx, _) = broadcast::channel(16);

        let signer = HybridKeyPair::generate()?;
        let mut hsm = InMemoryHsm::new();
        let mut orchestrator = PolicyOrchestrator::new(dir.path(), SystemSlot::SlotA);
        let mut cfg = empty_test_config("gw-p2", "cl-p2");
        cfg.cluster_shared.management_auth.dbsc_p2_mode = P2EnforcementMode::Required;
        cfg.cluster_shared.management_auth.dpop_p2_mode = P2EnforcementMode::Required;
        cfg.cluster_shared.management_auth.ctap23_mldsa65_enabled = true;
        let mut orch_exec = DummyExec;
        let _ =
            orchestrator.stage_commit_confirm(&cfg, None, None, 120, &[], &signer, &mut orch_exec);
        let _ = orchestrator.confirm_pending(&signer, &mut hsm, &mut orch_exec, false);

        let mut st = ApiServerState {
            backend: ControlPlaneBackend::InProcess {
                orchestrator: Box::new(orchestrator),
                executor: DummyExec,
                hsm,
                signer: Box::new(signer),
                client_ca: Some(Box::new(ca)),
            },
            auth,
            auth_store_path: None,
            rate_limiter: SubnetRateLimiter::new(60, 10),
            audit: AuditRing::new(64, 1, Zeroizing::new([0x12u8; 32]), None),
            pcap_ring: HeadersOnlyPcapRing::new(4096, 60),
            crypto_pan: None,
            slot_manager: SlotManager::new(dir.path()),
            ui_dist_dir: dir.path().to_path_buf(),
            bootstrap_token_file: None,
            dropped_events_total: 0,
            stream_registry: StreamRevocationRegistry::default(),
            sse_tx,
            dual_bind: DualBindListenerManager::default(),
        };

        let admin_ip = IpAddr::V4(Ipv4Addr::new(10, 99, 0, 50));
        let boot_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/bootstrap".to_owned(),
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "token": boot_tok.as_str(),
                    "new_password": "Post-Quantum-Admin-Pass-2026!"
                }))
                .unwrap_or_default(),
            },
            admin_ip,
            1000,
        );
        assert_eq!(boot_resp.status, 200);

        // 1. CTAP 2.3 ML-DSA-65 (COSE alg = -49): регистрация и криптографическая проверка подписи
        let pq_kp = match PqdsaKeyPair::generate(&ML_DSA_65_SIGNING) {
            Ok(k) => k,
            Err(e) => panic!("mldsa65 keygen: {e}"),
        };
        let aaguid = [0x55u8; 16];
        assert_eq!(WebAuthnAlgorithm::MlDsa65.cose_alg_id(), COSE_ALG_ML_DSA_65);
        assert!(
            st.auth
                .register_webauthn_credential(
                    "admin",
                    WebAuthnCredential {
                        credential_id_b64: "ctap23-pq-1".to_owned(),
                        algorithm: WebAuthnAlgorithm::MlDsa65,
                        public_key_bytes: pq_kp.public_key().as_ref().to_vec(),
                        aaguid,
                        sign_count: 1,
                    },
                )
                .is_ok()
        );

        let challenge = match st.auth.issue_webauthn_challenge("admin", None, 1010) {
            Ok(c) => c,
            Err(e) => panic!("challenge: {e}"),
        };
        let cdata = serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": "https://firewall.local",
            "crossOrigin": false,
        })
        .to_string();
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(digest::digest(&digest::SHA256, b"firewall.local").as_ref());
        auth_data.push(0x05); // UP=1, UV=1, BE=0, BS=0
        auth_data.extend_from_slice(&2u32.to_be_bytes());
        let mut signed = auth_data.clone();
        signed.extend_from_slice(digest::digest(&digest::SHA256, cdata.as_bytes()).as_ref());
        let mut pq_sig = vec![0u8; ML_DSA_65_SIGNING.signature_len()];
        let sig_len = match pq_kp.sign(&signed, &mut pq_sig) {
            Ok(n) => n,
            Err(e) => panic!("mldsa65 sign: {e}"),
        };
        pq_sig.truncate(sig_len);

        let wa_login = handle_http_request_with_mtls(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/webauthn/login".to_owned(),
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&WebAuthnAssertionInput {
                    username: "admin".to_owned(),
                    credential_id_b64: "ctap23-pq-1".to_owned(),
                    authenticator_data_b64: URL_SAFE_NO_PAD.encode(&auth_data),
                    client_data_json_b64: URL_SAFE_NO_PAD.encode(cdata.as_bytes()),
                    signature_b64: URL_SAFE_NO_PAD.encode(&pq_sig),
                })
                .unwrap_or_default(),
            },
            admin_ip,
            Some(&client_cert.x5t_s256),
            1011,
        );
        assert_eq!(wa_login.status, 200);
        // При dbsc_p2_mode=Required сервер выдаёт Sec-Session-Registration и Sec-Session-Challenge
        let dbsc_challenge = wa_login
            .extra_headers
            .iter()
            .find(|(k, _)| k == "Sec-Session-Challenge")
            .map(|(_, v)| v.trim_matches('"').to_owned())
            .unwrap_or_default();
        assert!(!dbsc_challenge.is_empty());

        let cookie_hdr = wa_login
            .extra_headers
            .iter()
            .find(|(k, _)| k == "Set-Cookie")
            .map(|(_, v)| v.split(';').next().unwrap_or("").to_owned())
            .unwrap_or_default();
        let session_id = cookie_hdr
            .strip_prefix("__Host-session=")
            .unwrap_or("")
            .to_owned();
        let csrf = serde_json::from_slice::<serde_json::Value>(&wa_login.body).unwrap_or_default()
            ["csrf_token"]
            .as_str()
            .unwrap_or("")
            .to_owned();

        // 2. Без DBSC-регистрации и DPoP запрос /api/v1/status обязан вернуть 401 + Sec-Session-Challenge
        let mut h_unbound = BTreeMap::new();
        h_unbound.insert("cookie".to_owned(), cookie_hdr.clone());
        h_unbound.insert("sec-fetch-site".to_owned(), "same-origin".to_owned());
        let unbound_resp = handle_http_request_with_mtls(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/status".to_owned(),
                headers: h_unbound,
                body: Vec::new(),
            },
            admin_ip,
            Some(&client_cert.x5t_s256),
            1012,
        );
        assert_eq!(unbound_resp.status, 401);
        assert!(
            unbound_resp
                .extra_headers
                .iter()
                .any(|(k, _)| k == "Sec-Session-Challenge")
        );

        // 3. Собираем Ed25519 DPoP proof helper (RFC 9449) + DBSC JWS proof (ML-DSA-65)
        let rng = SystemRandom::new();
        let ed_pkcs8 = match Ed25519KeyPair::generate_pkcs8(&rng) {
            Ok(p) => p,
            Err(e) => panic!("ed25519 keygen: {e}"),
        };
        let ed_kp = match Ed25519KeyPair::from_pkcs8(ed_pkcs8.as_ref()) {
            Ok(k) => k,
            Err(e) => panic!("ed25519 load: {e}"),
        };
        let make_dpop = |htm: &str, htu: &str, jti: &str, iat: u64, tok: &str| -> String {
            let hdr_json = serde_json::json!({
                "typ": "dpop+jwt",
                "alg": "EdDSA",
                "jwk": {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": URL_SAFE_NO_PAD.encode(ed_kp.public_key().as_ref()),
                }
            })
            .to_string();
            let pay_json = serde_json::json!({
                "jti": jti,
                "htm": htm,
                "htu": htu,
                "iat": iat,
                "ath": compute_dpop_ath(tok),
            })
            .to_string();
            let h_b64 = URL_SAFE_NO_PAD.encode(hdr_json.as_bytes());
            let p_b64 = URL_SAFE_NO_PAD.encode(pay_json.as_bytes());
            let input = format!("{h_b64}.{p_b64}");
            let sig = ed_kp.sign(input.as_bytes());
            format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
        };

        // Регистрируем DBSC-сессию постквантовым ML-DSA-65 proof + DPoP
        let dbsc_hdr = serde_json::json!({
            "typ": "dbsc+jwt",
            "alg": "ML-DSA-65",
            "jwk": {
                "kty": "AKP",
                "alg": "ML-DSA-65",
                "pub": URL_SAFE_NO_PAD.encode(pq_kp.public_key().as_ref()),
            }
        })
        .to_string();
        let dbsc_pay = serde_json::json!({
            "jti": dbsc_challenge,
            "iat": 1012u64,
        })
        .to_string();
        let dbsc_in = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(dbsc_hdr.as_bytes()),
            URL_SAFE_NO_PAD.encode(dbsc_pay.as_bytes())
        );
        let mut dbsc_sig = vec![0u8; ML_DSA_65_SIGNING.signature_len()];
        let dbsc_sig_len = match pq_kp.sign(dbsc_in.as_bytes(), &mut dbsc_sig) {
            Ok(n) => n,
            Err(e) => panic!("dbsc sign: {e}"),
        };
        dbsc_sig.truncate(dbsc_sig_len);
        let dbsc_jws = format!("{dbsc_in}.{}", URL_SAFE_NO_PAD.encode(&dbsc_sig));

        let mut h_reg = BTreeMap::new();
        h_reg.insert("host".to_owned(), "firewall.local".to_owned());
        h_reg.insert("cookie".to_owned(), cookie_hdr.clone());
        h_reg.insert("sec-fetch-site".to_owned(), "same-origin".to_owned());
        h_reg.insert("x-firewall-csrf".to_owned(), csrf.clone());
        h_reg.insert(
            "dpop".to_owned(),
            make_dpop(
                "POST",
                "https://firewall.local/api/v1/auth/dbsc/register",
                "jti-reg-1",
                1012,
                &session_id,
            ),
        );
        let reg_resp = handle_http_request_with_mtls(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/dbsc/register".to_owned(),
                headers: h_reg,
                body: serde_json::to_vec(&serde_json::json!({ "proof_jwt": dbsc_jws }))
                    .unwrap_or_default(),
            },
            admin_ip,
            Some(&client_cert.x5t_s256),
            1012,
        );
        assert_eq!(reg_resp.status, 200);

        // 4. Теперь /api/v1/status с DBSC + DPoP (включая query в htu) + mTLS x5t#S256 -> 200 OK!
        let dpop_status = make_dpop(
            "GET",
            "https://firewall.local/api/v1/status?verbose=1#top",
            "jti-status-1",
            1013,
            &session_id,
        );
        let mut h_ok = BTreeMap::new();
        h_ok.insert("host".to_owned(), "firewall.local".to_owned());
        h_ok.insert("cookie".to_owned(), cookie_hdr.clone());
        h_ok.insert("sec-fetch-site".to_owned(), "same-origin".to_owned());
        h_ok.insert("dpop".to_owned(), dpop_status.clone());
        let ok_resp = handle_http_request_with_mtls(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/status".to_owned(),
                headers: h_ok.clone(),
                body: Vec::new(),
            },
            admin_ip,
            Some(&client_cert.x5t_s256),
            1013,
        );
        assert_eq!(ok_resp.status, 200);
        let ok_body = String::from_utf8_lossy(&ok_resp.body);
        assert!(ok_body.contains("\"session_dbsc_bound\":true"));
        assert!(ok_body.contains("\"session_dpop_bound\":true"));

        // 5. Replay того же DPoP `jti` обязан отклоняться (401)!
        let replay_resp = handle_http_request_with_mtls(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/status".to_owned(),
                headers: h_ok,
                body: Vec::new(),
            },
            admin_ip,
            Some(&client_cert.x5t_s256),
            1014,
        );
        assert_eq!(replay_resp.status, 401);

        // 6. Несовпадающий htm или просроченный iat -> 401!
        let mut h_bad_iat = BTreeMap::new();
        h_bad_iat.insert("host".to_owned(), "firewall.local".to_owned());
        h_bad_iat.insert("cookie".to_owned(), cookie_hdr);
        h_bad_iat.insert("sec-fetch-site".to_owned(), "same-origin".to_owned());
        h_bad_iat.insert(
            "dpop".to_owned(),
            make_dpop(
                "GET",
                "https://firewall.local/api/v1/status",
                "jti-old-1",
                900, // > 30s skew
                &session_id,
            ),
        );
        let skew_resp = handle_http_request_with_mtls(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/status".to_owned(),
                headers: h_bad_iat,
                body: Vec::new(),
            },
            admin_ip,
            Some(&client_cert.x5t_s256),
            1015,
        );
        assert_eq!(skew_resp.status, 401);
        Ok(())
    }
}
