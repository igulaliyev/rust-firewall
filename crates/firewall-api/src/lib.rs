//! REST Control Plane (`firewall-api`): OOBE Bootstrap Token, PBKDF2 + TOTP MFA,
//! WebAuthn/CTAP 2.1, mTLS `x5t#S256`, Asynchronous Four-Eyes, 7-role RBAC, Double CSRF,
//! Rate-Limit `/32`/`/64`, Strict CSP, SSE с мгновенным обрывом и раздача `gateway-ui`.

pub mod auth;
pub mod csrf_and_ratelimit;
pub mod http_server;
pub mod p2_auth;
pub mod webauthn_cbor;

pub use auth::{
    ActiveSession, AdminAccount, AdminAccountSummary, AuthManager, CHALLENGE_TTL_SECS,
    COSE_ALG_ML_DSA_65, FOUR_EYES_PROPOSAL_TTL_SECS, FourEyesProposal, MAX_AUTH_MAP_ENTRIES,
    MAX_CHALLENGES_PER_USER, MAX_PREAUTH_CHALLENGES_PER_USER, MAX_STEP_UP_CHALLENGES_PER_USER,
    MAX_WEBAUTHN_CREDS_PER_USER, PBKDF2_ITERATIONS, PendingWebAuthnChallenge, Permission,
    SESSION_ABS_TTL_SECS, SESSION_IDLE_TTL_SECS, WebAuthnAlgorithm, WebAuthnAssertionInput,
    WebAuthnCredential, WebAuthnCredentialSummaryDto, WebAuthnPolicy, base32_decode, base32_encode,
    check_rbac_and_access, compute_totp_code, role_has_permission, verify_totp, verify_totp_step,
};
pub use csrf_and_ratelimit::{
    MAX_RATE_LIMIT_BUCKETS, SubnetRateLimiter, rate_limit_bucket_prefix, rate_limit_coarse_prefix,
    rate_limit_v6_site_prefix, validate_double_csrf, validate_double_csrf_with_origins,
    validate_preauth_same_origin, validate_preauth_same_origin_with_origins,
    validate_read_sec_fetch,
};
pub use http_server::{
    AgentRpcBackend, ApiServerState, BackendError, ControlPlaneBackend, DrBackupExportDto,
    DualBindListenerManager, HTTP_IO_TIMEOUT_SECS, HaForcePromoteDto, HttpRequest, HttpResponse,
    InProcessBackend, MAX_CONCURRENT_HTTP_CONNS, MAX_CONCURRENT_SSE_CONNS, MAX_HTTP_BODY_BYTES,
    MAX_HTTP_HEADER_BYTES, NoopDataplaneExecutor, PolicyView, PresentedMtlsIdentity,
    SSE_WRITE_TIMEOUT_SECS, STRICT_CSP_HEADER, StreamRevocationRegistry, UnreachableHsm,
    bind_mtls_uds, build_api_tls_acceptor, ensure_secondary_for_state, handle_http_request,
    handle_http_request_with_mtls, handle_http_request_with_mtls_identity,
    ingest_captured_diag_frame, load_or_generate_tls_identity, parse_http1_request,
    read_http1_request, rebind_primary_for_state, serve_http, serve_http_with_listener,
    serve_managed_listener, serve_mtls_uds, serve_mtls_uds_with_listener, serve_tls_with_listener,
    start_managed_listener,
};
pub use p2_auth::{
    DBSC_CHALLENGE_TTL_SECS, DPOP_IAT_SKEW_SECS, DPOP_JTI_TTL_SECS, DbscBoundSession, DbscKeyAlg,
    DpopVerificationResult, MAX_DPOP_PROOF_BYTES, MAX_P2_AUTH_ENTRIES, P2AuthState,
    PendingDbscChallenge, compute_dpop_ath, normalize_dpop_htu, parse_jwk_and_thumbprint,
};
pub use webauthn_cbor::{
    MAX_ATTESTATION_OBJECT_BYTES, ParsedAttestation, parse_and_verify_attestation,
    parse_and_verify_attestation_with_roots,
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
    use firewall_telemetry::{AuditRing, InterfaceRateTracker};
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
            backend: InProcessBackend::new(
                Box::new(orchestrator),
                DummyExec,
                InMemoryHsm::new(),
                Box::new(signer),
                Some(Box::new(ca)),
            ),
            auth,
            auth_store_path: Some(auth_store.clone()),
            rate_limiter: SubnetRateLimiter::new(60, 3),
            challenge_limiter: SubnetRateLimiter::new(60, 16),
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
            iface_rates: InterfaceRateTracker::new(),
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
            last_audit_key_derivation: None,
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
        let api_state: Arc<Mutex<ApiServerState<AgentRpcBackend>>> =
            Arc::new(Mutex::new(ApiServerState {
                backend: AgentRpcBackend::new(agent_sock.clone()),
                auth,
                auth_store_path: Some(dir.path().join("auth_store.json")),
                rate_limiter: SubnetRateLimiter::new(60, 10),
                challenge_limiter: SubnetRateLimiter::new(60, 16),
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
                iface_rates: InterfaceRateTracker::new(),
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
            backend: InProcessBackend::new(
                Box::new(orchestrator),
                DummyExec,
                hsm,
                Box::new(signer),
                Some(Box::new(ca)),
            ),
            auth,
            auth_store_path: None,
            rate_limiter: SubnetRateLimiter::new(60, 10),
            challenge_limiter: SubnetRateLimiter::new(60, 16),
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
            iface_rates: InterfaceRateTracker::new(),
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

    #[test]
    fn p0_auth_hardening_mtls_webauthn_attestation_step_up_host_and_cache_eviction()
    -> Result<(), CryptoError> {
        use aws_lc_rs::signature::{Ed25519KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
        use firewall_config::{P2EnforcementMode, WebAuthProfile};

        use crate::webauthn_cbor::test_cbor_enc::{
            encode_bytes, encode_head, encode_int, encode_text,
        };

        let dir = match tempfile::tempdir() {
            Ok(d) => d,
            Err(e) => panic!("tempdir: {e}"),
        };
        let (auth, boot_tok) = match AuthManager::initialize_with_bootstrap(None) {
            Ok(v) => v,
            Err(e) => panic!("auth init: {e}"),
        };
        let ca = ManagementClientCa::generate("fw-p0-sec-ca", 900, 86_400)?;
        let alice_cert = ca.issue_client_cert("admin", 950, 3600)?;
        let bob_cert = ca.issue_client_cert("bob", 950, 3600)?;
        let signer = HybridKeyPair::generate()?;
        let mut hsm = InMemoryHsm::new();
        let mut orchestrator = PolicyOrchestrator::new(dir.path(), SystemSlot::SlotA);
        let mut cfg = empty_test_config("gw-sec", "cl-sec");
        cfg.cluster_shared.management_auth.web_portal.auth_profile =
            WebAuthProfile::StrictMtlsFido2;
        cfg.cluster_shared.management_auth.ctap23_mldsa65_enabled = true;
        let mut orch_exec = DummyExec;
        let _ =
            orchestrator.stage_commit_confirm(&cfg, None, None, 120, &[], &signer, &mut orch_exec);
        let _ = orchestrator.confirm_pending(&signer, &mut hsm, &mut orch_exec, false);
        let (sse_tx, _) = broadcast::channel(16);

        let mut st = ApiServerState {
            backend: InProcessBackend::new(
                Box::new(orchestrator),
                DummyExec,
                hsm,
                Box::new(signer),
                Some(Box::new(ca)),
            ),
            auth,
            auth_store_path: None,
            rate_limiter: SubnetRateLimiter::new(60, 10),
            challenge_limiter: SubnetRateLimiter::new(60, 16),
            audit: AuditRing::new(64, 1, Zeroizing::new([0x22u8; 32]), None),
            pcap_ring: HeadersOnlyPcapRing::new(4096, 60),
            crypto_pan: None,
            slot_manager: SlotManager::new(dir.path()),
            ui_dist_dir: dir.path().to_path_buf(),
            bootstrap_token_file: None,
            dropped_events_total: 0,
            stream_registry: StreamRevocationRegistry::default(),
            sse_tx,
            dual_bind: DualBindListenerManager::default(),
            iface_rates: InterfaceRateTracker::new(),
        };

        let admin_ip = IpAddr::V4(Ipv4Addr::new(10, 99, 0, 50));
        let attacker_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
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
        let boot_json: serde_json::Value =
            serde_json::from_slice(&boot_resp.body).unwrap_or_default();
        let totp_raw = base32_decode(boot_json["totp_secret_base32"].as_str().unwrap_or(""))
            .unwrap_or_default();
        let totp_1 = compute_totp_code(&totp_raw, 1000);

        // 1. StrictMtlsFido2: вход БЕЗ клиентского сертификата строго отклонён (401)!
        let login_no_mtls = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/login".to_owned(),
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "admin",
                    "password": "Correct-Horse-Battery-Staple-2026!",
                    "totp_code": totp_1
                }))
                .unwrap_or_default(),
            },
            admin_ip,
            1000,
        );
        assert_eq!(login_no_mtls.status, 401);

        // Вход С валидным сертификатом CN=admin -> 200
        let admin_mtls = PresentedMtlsIdentity {
            common_name: Some("admin".to_owned()),
            x5t_s256: alice_cert.x5t_s256.clone(),
        };
        let bob_mtls = PresentedMtlsIdentity {
            common_name: Some("bob".to_owned()),
            x5t_s256: bob_cert.x5t_s256.clone(),
        };
        let login_ok = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/login".to_owned(),
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "admin",
                    "password": "Correct-Horse-Battery-Staple-2026!",
                    "totp_code": totp_1
                }))
                .unwrap_or_default(),
            },
            admin_ip,
            Some(&admin_mtls),
            1000,
        );
        assert_eq!(login_ok.status, 200);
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

        // Попытка предъявить чужой сертификат CN=bob с сессией admin -> 401!
        let mut h_auth = BTreeMap::new();
        h_auth.insert("cookie".to_owned(), cookie_hdr.clone());
        h_auth.insert("sec-fetch-site".to_owned(), "same-origin".to_owned());
        h_auth.insert("x-firewall-csrf".to_owned(), csrf.clone());
        let bob_hijack = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/status".to_owned(),
                headers: h_auth.clone(),
                body: Vec::new(),
            },
            admin_ip,
            Some(&bob_mtls),
            1005,
        );
        assert_eq!(bob_hijack.status, 401);

        // 2. Недоверенный заголовок Host отклоняется на WebAuthn challenge (400)
        let mut h_evil_host = BTreeMap::new();
        h_evil_host.insert("host".to_owned(), "evil.attacker.invalid".to_owned());
        let bad_host = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/webauthn/challenge".to_owned(),
                headers: h_evil_host,
                body: serde_json::to_vec(&serde_json::json!({"username": "admin"}))
                    .unwrap_or_default(),
            },
            admin_ip,
            Some(&admin_mtls),
            1010,
        );
        assert_eq!(bad_host.status, 400);

        // 3. WebAuthn register отклоняет старый "сырой JSON" без attestationObject (400)
        let raw_reg_rejected = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/webauthn/register".to_owned(),
                headers: h_auth.clone(),
                body: serde_json::to_vec(&serde_json::json!({
                    "credential": {
                        "credential_id_b64": "fake-cred",
                        "algorithm": "es256",
                        "public_key_bytes": vec![4u8; 65],
                        "aaguid": vec![1u8; 16],
                        "sign_count": 0
                    }
                }))
                .unwrap_or_default(),
            },
            admin_ip,
            Some(&admin_mtls),
            1015,
        );
        assert_eq!(raw_reg_rejected.status, 400);

        // 4. Реальная криптографическая регистрация WebAuthn с CBOR packed self-attestation (ML-DSA-65, alg=-49) + Step-Up Пароль+TOTP
        let pq_kp = match PqdsaKeyPair::generate(&ML_DSA_65_SIGNING) {
            Ok(k) => k,
            Err(e) => panic!("mldsa65 keygen: {e}"),
        };
        let create_digest =
            hex::encode(digest::digest(&digest::SHA256, b"webauthn-create:admin").as_ref());
        let ch_reg_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/webauthn/challenge".to_owned(),
                headers: h_auth.clone(),
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "admin",
                    "action_digest_hex": create_digest
                }))
                .unwrap_or_default(),
            },
            admin_ip,
            Some(&admin_mtls),
            1035,
        );
        assert_eq!(ch_reg_resp.status, 200);
        let create_ch = serde_json::from_slice::<serde_json::Value>(&ch_reg_resp.body)
            .unwrap_or_default()["challenge"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        let create_cdata = serde_json::json!({
            "type": "webauthn.create",
            "challenge": create_ch,
            "origin": "https://firewall.local",
            "crossOrigin": false
        })
        .to_string();

        // Собираем authData + COSE_Key (AKP kty=7, alg=-49, pub=-1)
        let mut cose_pq = Vec::new();
        encode_head(&mut cose_pq, 5, 3);
        encode_int(&mut cose_pq, 1);
        encode_int(&mut cose_pq, 7);
        encode_int(&mut cose_pq, 3);
        encode_int(&mut cose_pq, -49);
        encode_int(&mut cose_pq, -1);
        encode_bytes(&mut cose_pq, pq_kp.public_key().as_ref());

        let cred_id_raw = b"pq-hw-token-01";
        let mut reg_auth_data = Vec::new();
        reg_auth_data
            .extend_from_slice(digest::digest(&digest::SHA256, b"firewall.local").as_ref());
        reg_auth_data.push(0x45); // UP=1, UV=1, AT=1, BE=0, BS=0
        reg_auth_data.extend_from_slice(&0u32.to_be_bytes());
        reg_auth_data.extend_from_slice(&[0u8; 16]); // self-attestation AAGUID = 0
        reg_auth_data.extend_from_slice(&(cred_id_raw.len() as u16).to_be_bytes());
        reg_auth_data.extend_from_slice(cred_id_raw);
        reg_auth_data.extend_from_slice(&cose_pq);

        let mut att_signed = reg_auth_data.clone();
        att_signed
            .extend_from_slice(digest::digest(&digest::SHA256, create_cdata.as_bytes()).as_ref());
        let mut att_sig = vec![0u8; ML_DSA_65_SIGNING.signature_len()];
        let att_sig_len = match pq_kp.sign(&att_signed, &mut att_sig) {
            Ok(n) => n,
            Err(e) => panic!("pq att sign: {e}"),
        };
        att_sig.truncate(att_sig_len);

        let mut att_obj = Vec::new();
        encode_head(&mut att_obj, 5, 3);
        encode_text(&mut att_obj, "fmt");
        encode_text(&mut att_obj, "packed");
        encode_text(&mut att_obj, "authData");
        encode_bytes(&mut att_obj, &reg_auth_data);
        encode_text(&mut att_obj, "attStmt");
        encode_head(&mut att_obj, 5, 2);
        encode_text(&mut att_obj, "alg");
        encode_int(&mut att_obj, -49);
        encode_text(&mut att_obj, "sig");
        encode_bytes(&mut att_obj, &att_sig);

        // Без Step-Up re-auth (current_password + totp_code) -> 403!
        let reg_no_stepup = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/webauthn/register".to_owned(),
                headers: h_auth.clone(),
                body: serde_json::to_vec(&serde_json::json!({
                    "attestation_object_b64": URL_SAFE_NO_PAD.encode(&att_obj),
                    "client_data_json_b64": URL_SAFE_NO_PAD.encode(create_cdata.as_bytes()),
                }))
                .unwrap_or_default(),
            },
            admin_ip,
            Some(&admin_mtls),
            1035,
        );
        assert_eq!(reg_no_stepup.status, 403);

        // С валидным Step-Up (пароль + свежий TOTP шаг 1035) -> 200!
        let totp_2 = compute_totp_code(&totp_raw, 1035);
        let reg_ok = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/webauthn/register".to_owned(),
                headers: h_auth.clone(),
                body: serde_json::to_vec(&serde_json::json!({
                    "attestation_object_b64": URL_SAFE_NO_PAD.encode(&att_obj),
                    "client_data_json_b64": URL_SAFE_NO_PAD.encode(create_cdata.as_bytes()),
                    "current_password": "Correct-Horse-Battery-Staple-2026!",
                    "totp_code": totp_2,
                }))
                .unwrap_or_default(),
            },
            admin_ip,
            Some(&admin_mtls),
            1035,
        );
        assert_eq!(reg_ok.status, 200);
        assert!(st.auth.user_has_webauthn("admin"));

        // 5. Step-Up FIDO2 bypass ("fido2_step_up_verified": true без assertion) ВСЕГДА отклонён (403),
        // а подпись с неправильным action_digest тоже отклонена (403), и с правильным -> 200!
        let pcap_bypass = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/diag/pcap/full-payload".to_owned(),
                headers: h_auth.clone(),
                body: serde_json::to_vec(&serde_json::json!({
                    "incident_reason": "INC-2026-999",
                    "fido2_step_up_verified": true,
                    "ttl_secs": 300
                }))
                .unwrap_or_default(),
            },
            admin_ip,
            Some(&admin_mtls),
            1040,
        );
        assert_eq!(pcap_bypass.status, 403);

        // Валидный Step-Up с привязкой к параметрам операции (ttl=300, max_bytes=64MiB, reason="INC-2026-999")
        let want_pcap_digest = hex::encode(
            digest::digest(
                &digest::SHA256,
                format!("pcap-full-payload:300:{}:INC-2026-999", 64 * 1024 * 1024).as_bytes(),
            )
            .as_ref(),
        );
        let step_ch = match st
            .auth
            .issue_webauthn_challenge("admin", Some(want_pcap_digest), 1041)
        {
            Ok(c) => c,
            Err(e) => panic!("step_ch: {e}"),
        };
        let step_cdata = serde_json::json!({
            "type": "webauthn.get",
            "challenge": step_ch,
            "origin": "https://firewall.local",
            "crossOrigin": false
        })
        .to_string();
        let mut step_ad = Vec::new();
        step_ad.extend_from_slice(digest::digest(&digest::SHA256, b"firewall.local").as_ref());
        step_ad.push(0x05);
        step_ad.extend_from_slice(&1u32.to_be_bytes());
        let mut step_msg = step_ad.clone();
        step_msg.extend_from_slice(digest::digest(&digest::SHA256, step_cdata.as_bytes()).as_ref());
        let mut step_sig = vec![0u8; ML_DSA_65_SIGNING.signature_len()];
        let step_sig_len = match pq_kp.sign(&step_msg, &mut step_sig) {
            Ok(n) => n,
            Err(e) => panic!("step sign: {e}"),
        };
        step_sig.truncate(step_sig_len);
        let step_inp = WebAuthnAssertionInput {
            username: "admin".to_owned(),
            credential_id_b64: URL_SAFE_NO_PAD.encode(cred_id_raw),
            authenticator_data_b64: URL_SAFE_NO_PAD.encode(&step_ad),
            client_data_json_b64: URL_SAFE_NO_PAD.encode(step_cdata.as_bytes()),
            signature_b64: URL_SAFE_NO_PAD.encode(&step_sig),
        };
        // Попытка подменить ttl_secs с 300 на 600 с тем же step_up_assertion -> 403 (и сжигает challenge)!
        let pcap_tampered = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/diag/pcap/full-payload".to_owned(),
                headers: h_auth.clone(),
                body: serde_json::to_vec(&serde_json::json!({
                    "incident_reason": "INC-2026-999",
                    "step_up_assertion": step_inp,
                    "ttl_secs": 600
                }))
                .unwrap_or_default(),
            },
            admin_ip,
            Some(&admin_mtls),
            1042,
        );
        assert_eq!(pcap_tampered.status, 403);

        // 6. RateLimiter: ротация /64 внутри IPv6 /48 блокирует весь /48 и не вытесняет заблокированные бакеты
        let mut rl = SubnetRateLimiter::new(60, 3);
        for sub in 0u16..15 {
            let ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xabcd, sub, 0, 0, 0, 1));
            rl.record_failure(ip, 2000);
        }
        // На 12+ провалах (threshold 3*4=12) новый /64 внутри того же /48 уже заблокирован!
        let fresh_sub_in_same_48 =
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xabcd, 0x9999, 0, 0, 0, 1));
        assert!(rl.is_blocked(fresh_sub_in_same_48, 2001));

        // 7. DPoP JTI кэш: заполнение до MAX_P2_AUTH_ENTRIES с "z..." НЕ вытесняет активный "A..." (fail-closed)
        let mut p2 = P2AuthState::default();
        p2.dpop_jti_cache.insert("A-legit-jti".to_owned(), 5120);
        for i in 1..MAX_P2_AUTH_ENTRIES {
            p2.dpop_jti_cache.insert(format!("z-flood-{i:06}"), 5120);
        }
        let rng = SystemRandom::new();
        let ed_pkcs8 = match Ed25519KeyPair::generate_pkcs8(&rng) {
            Ok(p) => p,
            Err(e) => panic!("ed keygen: {e}"),
        };
        let ed_kp = match Ed25519KeyPair::from_pkcs8(ed_pkcs8.as_ref()) {
            Ok(k) => k,
            Err(e) => panic!("ed load: {e}"),
        };
        let x_b64 = URL_SAFE_NO_PAD.encode(ed_kp.public_key().as_ref());
        let hdr_b64 = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({
                "typ": "dpop+jwt",
                "alg": "EdDSA",
                "jwk": { "kty": "OKP", "crv": "Ed25519", "x": x_b64 }
            }))
            .unwrap_or_default(),
        );
        let pay_b64 = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({
                "jti": "z-extra-overflow",
                "htm": "GET",
                "htu": "https://firewall.local/api/v1/status",
                "iat": 5000
            }))
            .unwrap_or_default(),
        );
        let sig_input = format!("{hdr_b64}.{pay_b64}");
        let sig_b64 = URL_SAFE_NO_PAD.encode(ed_kp.sign(sig_input.as_bytes()).as_ref());
        let jws = format!("{sig_input}.{sig_b64}");
        // Переполненный кэш обязан отказать fail-closed, а "A-legit-jti" обязан остаться в кэше!
        assert!(
            p2.verify_dpop_proof(
                &jws,
                "GET",
                "https://firewall.local/api/v1/status",
                None,
                None,
                5000
            )
            .is_err()
        );
        assert!(p2.dpop_jti_cache.contains_key("A-legit-jti"));

        // 8. WebAuthn challenge flood с другого IP не вытесняет легитимный challenge admin
        let admin_ch =
            match st
                .auth
                .issue_webauthn_challenge_for_client("admin", None, Some(admin_ip), 3000)
            {
                Ok(c) => c,
                Err(e) => panic!("admin_ch: {e}"),
            };
        for _ in 0..10 {
            let _ =
                st.auth
                    .issue_webauthn_challenge_for_client("admin", None, Some(attacker_ip), 3001);
        }
        assert!(st.auth.webauthn_challenges.contains_key(&admin_ch));
        // Неизвестный username не добавляется в webauthn_challenges
        let before_len = st.auth.webauthn_challenges.len();
        let _ = st.auth.issue_webauthn_challenge_for_client(
            "nonexistent-flood-user",
            None,
            Some(attacker_ip),
            3002,
        );
        assert_eq!(st.auth.webauthn_challenges.len(), before_len);
        let _ = P2EnforcementMode::Required;
        Ok(())
    }

    #[test]
    fn p1_four_eyes_provisioning_and_no_yaml_deadlock() -> Result<(), Box<dyn std::error::Error>> {
        use firewall_config::{AdminUserConfig, AuthChannel};
        use ipnet::IpNet;

        let dir = tempfile::tempdir()?;
        let tok_file = dir.path().join("bootstrap.token");
        let auth_store = dir.path().join("auth_store.json");
        let (auth, token) = AuthManager::initialize_with_bootstrap(Some(&tok_file))?;

        let ca = ManagementClientCa::generate("fw-p1-ca", 1000, 86_400)?;
        let admin_cert = ca.issue_client_cert("admin", 1000, 86_400)?;
        let admin_mtls = PresentedMtlsIdentity {
            common_name: Some("admin".to_owned()),
            x5t_s256: admin_cert.x5t_s256.clone(),
        };

        let signer = HybridKeyPair::generate()?;
        let (sse_tx, _) = broadcast::channel(16);
        let mut st = ApiServerState {
            backend: InProcessBackend::new(
                Box::new(PolicyOrchestrator::new(dir.path(), SystemSlot::SlotA)),
                DummyExec,
                InMemoryHsm::new(),
                Box::new(signer),
                Some(Box::new(ca)),
            ),
            auth,
            auth_store_path: Some(auth_store),
            rate_limiter: SubnetRateLimiter::new(60, 10),
            challenge_limiter: SubnetRateLimiter::new(60, 16),
            audit: AuditRing::new(128, 1, Zeroizing::new([0x33u8; 32]), None),
            pcap_ring: HeadersOnlyPcapRing::new_anonymized(
                1024 * 1024,
                60,
                CryptoPan::from_seed(Zeroizing::new([0x44u8; 32]))?,
            ),
            crypto_pan: None,
            slot_manager: SlotManager::new(dir.path()),
            ui_dist_dir: dir.path().to_path_buf(),
            bootstrap_token_file: Some(tok_file),
            dropped_events_total: 0,
            stream_registry: StreamRevocationRegistry::default(),
            sse_tx,
            dual_bind: DualBindListenerManager::default(),
            iface_rates: InterfaceRateTracker::new(),
        };

        let admin_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10));
        let denied_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 99, 99));

        // 1. OOBE bootstrap + вход admin
        let mut pre_hdrs = BTreeMap::new();
        pre_hdrs.insert("sec-fetch-site".to_owned(), "same-origin".to_owned());
        pre_hdrs.insert("origin".to_owned(), "https://firewall.local".to_owned());
        pre_hdrs.insert("host".to_owned(), "firewall.local".to_owned());
        let bs = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/bootstrap".to_owned(),
                headers: pre_hdrs.clone(),
                body: serde_json::to_vec(&serde_json::json!({
                    "token": token.as_str(),
                    "new_password": "SuperStrongAdminPassword!123"
                }))?,
            },
            admin_ip,
            Some(&admin_mtls),
            2000,
        );
        assert_eq!(bs.status, 200);
        let bs_val: serde_json::Value = serde_json::from_slice(&bs.body)?;
        let totp_b32 = bs_val["totp_secret_base32"]
            .as_str()
            .ok_or("missing totp")?;
        let totp_raw = base32_decode(totp_b32).ok_or("bad base32")?;
        let admin_code = compute_totp_code(&totp_raw, 2001);

        let login = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/login".to_owned(),
                headers: pre_hdrs.clone(),
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "admin",
                    "password": "SuperStrongAdminPassword!123",
                    "totp_code": admin_code
                }))?,
            },
            admin_ip,
            Some(&admin_mtls),
            2001,
        );
        assert_eq!(login.status, 200);
        let admin_csrf = serde_json::from_slice::<serde_json::Value>(&login.body)?["csrf_token"]
            .as_str()
            .ok_or("csrf")?
            .to_owned();
        let admin_cookie = login
            .extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .and_then(|(_, v)| v.split(';').next())
            .ok_or("cookie")?
            .to_owned();

        let mk_auth_hdrs = |cookie: &str, csrf: &str| {
            let mut h = pre_hdrs.clone();
            h.insert("cookie".to_owned(), cookie.to_owned());
            h.insert("x-firewall-csrf".to_owned(), csrf.to_owned());
            h
        };
        let admin_hdrs = mk_auth_hdrs(&admin_cookie, &admin_csrf);

        // 2. Политика содержит 2 декларативных пользователя в YAML (`admin` + `secadmin`),
        //    НО `secadmin` ещё НЕ создан в AuthManager -> Four-Eyes НЕ блокирует одиночного admin!
        let mut cfg = empty_test_config("fw-p1", "cl-p1");
        cfg.cluster_shared.management_auth.users = vec![
            AdminUserConfig {
                id: "admin".to_owned(),
                role: AdminRole::Superadmin,
                enabled: true,
                allowed_channels: vec![AuthChannel::Web, AuthChannel::Api],
                allowed_source_cidrs: vec!["10.0.0.0/24".parse::<IpNet>()?],
                ssh_public_keys: vec![],
            },
            AdminUserConfig {
                id: "secadmin".to_owned(),
                role: AdminRole::SecurityAdmin,
                enabled: true,
                allowed_channels: vec![AuthChannel::Web, AuthChannel::Api],
                allowed_source_cidrs: vec!["10.0.0.0/24".parse::<IpNet>()?],
                ssh_public_keys: vec![],
            },
        ];
        let st1 = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/stage".to_owned(),
                headers: admin_hdrs.clone(),
                body: serde_json::to_vec(&serde_json::json!({ "config": cfg }))?,
            },
            admin_ip,
            Some(&admin_mtls),
            2005,
        );
        assert_eq!(
            st1.status,
            200,
            "stage 1 must succeed: {}",
            String::from_utf8_lossy(&st1.body)
        );
        let cf1 = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/confirm".to_owned(),
                headers: admin_hdrs.clone(),
                body: b"{}".to_vec(),
            },
            admin_ip,
            Some(&admin_mtls),
            2006,
        );
        assert_eq!(cf1.status, 200);

        // Повторный stage одним admin всё ещё проходит (2-й approver ещё не провижирован в AuthManager!)
        let st_still_single = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/stage".to_owned(),
                headers: admin_hdrs.clone(),
                body: serde_json::to_vec(&serde_json::json!({ "config": cfg }))?,
            },
            admin_ip,
            Some(&admin_mtls),
            2007,
        );
        assert_eq!(
            st_still_single.status, 200,
            "no YAML-only Four-Eyes deadlock!"
        );
        let _ = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/confirm".to_owned(),
                headers: admin_hdrs.clone(),
                body: b"{}".to_vec(),
            },
            admin_ip,
            Some(&admin_mtls),
            2008,
        );

        // 3. Создаём второго администратора `secadmin` (SecurityAdmin) с выпуском mTLS-сертификата!
        let prov = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/users".to_owned(),
                headers: admin_hdrs.clone(),
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "secadmin",
                    "role": "security_admin",
                    "enabled": true,
                    "password": "SecondAdminPassword!456",
                    "issue_client_cert": true,
                    "cert_ttl_days": 30
                }))?,
            },
            admin_ip,
            Some(&admin_mtls),
            2010,
        );
        assert_eq!(
            prov.status,
            200,
            "provision secadmin failed: {}",
            String::from_utf8_lossy(&prov.body)
        );
        let prov_val: serde_json::Value = serde_json::from_slice(&prov.body)?;
        let sec_totp_b32 = prov_val["totp_secret_base32"]
            .as_str()
            .ok_or("missing secadmin totp")?;
        let sec_x5t = prov_val["client_cert"]["x5t_s256"]
            .as_str()
            .ok_or("missing secadmin client_cert")?
            .to_owned();
        let sec_mtls = PresentedMtlsIdentity {
            common_name: Some("secadmin".to_owned()),
            x5t_s256: sec_x5t,
        };

        // Теперь GET /api/v1/auth/users подтверждает four_eyes_active == true, а прямой /stage возвращает 403!
        let list_r = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/auth/users".to_owned(),
                headers: admin_hdrs.clone(),
                body: Vec::new(),
            },
            admin_ip,
            Some(&admin_mtls),
            2011,
        );
        assert_eq!(list_r.status, 200);
        let list_val: serde_json::Value = serde_json::from_slice(&list_r.body)?;
        assert_eq!(list_val["four_eyes_active"], serde_json::json!(true));

        let blocked_stage = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/stage".to_owned(),
                headers: admin_hdrs.clone(),
                body: serde_json::to_vec(&serde_json::json!({ "config": cfg }))?,
            },
            admin_ip,
            Some(&admin_mtls),
            2012,
        );
        assert_eq!(blocked_stage.status, 403);

        // 4. `secadmin` не может войти с запрещённого IP (`allowed_source_cidrs`), но входит с `10.0.0.10`
        let sec_totp_raw = base32_decode(sec_totp_b32).ok_or("bad sec base32")?;
        let sec_code = compute_totp_code(&sec_totp_raw, 2015);
        let denied_login = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/login".to_owned(),
                headers: pre_hdrs.clone(),
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "secadmin",
                    "password": "SecondAdminPassword!456",
                    "totp_code": sec_code
                }))?,
            },
            denied_ip,
            Some(&sec_mtls),
            2015,
        );
        assert_eq!(denied_login.status, 401);

        let sec_login = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/login".to_owned(),
                headers: pre_hdrs.clone(),
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "secadmin",
                    "password": "SecondAdminPassword!456",
                    "totp_code": sec_code
                }))?,
            },
            admin_ip,
            Some(&sec_mtls),
            2015,
        );
        assert_eq!(sec_login.status, 200);
        let sec_csrf = serde_json::from_slice::<serde_json::Value>(&sec_login.body)?["csrf_token"]
            .as_str()
            .ok_or("sec csrf")?
            .to_owned();
        let sec_cookie = sec_login
            .extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .and_then(|(_, v)| v.split(';').next())
            .ok_or("sec cookie")?
            .to_owned();
        let sec_hdrs = mk_auth_hdrs(&sec_cookie, &sec_csrf);

        // 5. Полный Four-Eyes: `admin` -> propose, `secadmin` -> approve -> 200 OK!
        let prop_r = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/four-eyes/propose".to_owned(),
                headers: admin_hdrs.clone(),
                body: serde_json::to_vec(&serde_json::json!({ "config": cfg }))?,
            },
            admin_ip,
            Some(&admin_mtls),
            2016,
        );
        assert_eq!(prop_r.status, 200);
        let prop_val: serde_json::Value = serde_json::from_slice(&prop_r.body)?;
        let app_r = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/four-eyes/approve".to_owned(),
                headers: sec_hdrs,
                body: serde_json::to_vec(&serde_json::json!({
                    "proposal_id": prop_val["proposal_id"],
                    "action_digest_hex": prop_val["action_digest_hex"]
                }))?,
            },
            admin_ip,
            Some(&sec_mtls),
            2017,
        );
        assert_eq!(
            app_r.status,
            200,
            "four-eyes approve failed: {}",
            String::from_utf8_lossy(&app_r.body)
        );

        // 6. Нельзя удалить самого себя/последнего Superadmin (400), а одностороннее удаление
        // второго approver `secadmin` при активном Four-Eyes блокируется (409 Conflict)!
        // При этом удаление не-approver (`read_only`) разрешено (200 OK).
        let del_super = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/users/delete".to_owned(),
                headers: admin_hdrs.clone(),
                body: serde_json::to_vec(&serde_json::json!({ "username": "admin" }))?,
            },
            admin_ip,
            Some(&admin_mtls),
            2018,
        );
        assert_eq!(del_super.status, 400);

        let del_sec = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "DELETE".to_owned(),
                path: "/api/v1/auth/users/secadmin".to_owned(),
                headers: admin_hdrs.clone(),
                body: Vec::new(),
            },
            admin_ip,
            Some(&admin_mtls),
            2019,
        );
        assert_eq!(del_sec.status, 409);

        let prov_ro = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/users".to_owned(),
                headers: admin_hdrs.clone(),
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "viewer1",
                    "role": "read_only",
                    "enabled": true,
                    "password": "ViewerPassword!789"
                }))?,
            },
            admin_ip,
            Some(&admin_mtls),
            2020,
        );
        assert_eq!(prov_ro.status, 200);
        let del_ro = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "DELETE".to_owned(),
                path: "/api/v1/auth/users/viewer1".to_owned(),
                headers: admin_hdrs,
                body: Vec::new(),
            },
            admin_ip,
            Some(&admin_mtls),
            2021,
        );
        assert_eq!(del_ro.status, 200);
        Ok(())
    }

    #[tokio::test]
    async fn p1_dual_bind_tls_port_transition_confirm_promotes_and_rollback_closes()
    -> Result<(), Box<dyn std::error::Error>> {
        use firewall_crypto::generate_self_signed_tls_server_cert;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
        use rustls::{ClientConfig, RootCertStore};
        use tokio_rustls::TlsConnector;

        let dir = tempfile::tempdir()?;
        let now = current_unix_sec();
        let (srv_cert_der, srv_key_der) = generate_self_signed_tls_server_cert(
            "127.0.0.1",
            &["localhost", "firewall.local"],
            now.saturating_sub(60),
            86_400,
        )?;
        let ca = ManagementClientCa::generate("fw-dual-ca", now.saturating_sub(60), 86_400)?;
        let admin_cert = ca.issue_client_cert("admin", now.saturating_sub(60), 86_400)?;
        let acceptor = build_api_tls_acceptor(
            srv_cert_der.clone(),
            srv_key_der.as_slice(),
            Some(ca.ca_cert_der()),
        )?;

        // Клиентский TLS-коннектор (проверяет серверный сертификат + предъявляет mTLS-сертификат admin)
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(srv_cert_der))?;
        let client_cfg = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_client_auth_cert(
                vec![CertificateDer::from(admin_cert.cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    admin_cert.private_key_pkcs8_der.to_vec(),
                )),
            )?;
        let connector = TlsConnector::from(Arc::new(client_cfg));

        let send_tls_req = |port: u16, raw_http: String, conn: TlsConnector| async move {
            let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
            let sni = ServerName::try_from("localhost")?;
            let mut tls = conn.connect(sni, tcp).await?;
            tls.write_all(raw_http.as_bytes()).await?;
            tls.flush().await?;
            let mut resp = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(3), tls.read_to_end(&mut resp)).await;
            Ok::<String, Box<dyn std::error::Error>>(String::from_utf8_lossy(&resp).into_owned())
        };

        let pick_free_port = || async {
            let l = TcpListener::bind("127.0.0.1:0").await?;
            let p = l.local_addr()?.port();
            drop(l);
            Ok::<u16, std::io::Error>(p)
        };

        let listener1 = TcpListener::bind("127.0.0.1:0").await?;
        let p1 = listener1.local_addr()?.port();
        let p2 = pick_free_port().await?;
        let p3 = pick_free_port().await?;

        let (mut auth, token) = AuthManager::initialize_with_bootstrap(None)?;
        let totp_b32 = auth.complete_bootstrap(&token, "StrongDualBindPassword!1", None)?;
        let totp_raw = base32_decode(&totp_b32).ok_or("bad totp")?;
        let sess = auth.login_mfa(
            "admin",
            "StrongDualBindPassword!1",
            &compute_totp_code(&totp_raw, now),
            Some(admin_cert.x5t_s256.clone()),
            now,
        )?;
        let cookie_hdr = format!("__Host-session={}", sess.session_id);
        let csrf = sess.csrf_token;

        let signer = HybridKeyPair::generate()?;
        let (sse_tx, _) = broadcast::channel(16);
        let state = Arc::new(Mutex::new(ApiServerState {
            backend: InProcessBackend::new(
                Box::new(PolicyOrchestrator::new(dir.path(), SystemSlot::SlotA)),
                DummyExec,
                InMemoryHsm::new(),
                Box::new(signer),
                Some(Box::new(ca)),
            ),
            auth,
            auth_store_path: None,
            rate_limiter: SubnetRateLimiter::new(60, 20),
            challenge_limiter: SubnetRateLimiter::new(60, 20),
            audit: AuditRing::new(128, 1, Zeroizing::new([0x55u8; 32]), None),
            pcap_ring: HeadersOnlyPcapRing::new_anonymized(
                1024 * 1024,
                60,
                CryptoPan::from_seed(Zeroizing::new([0x66u8; 32]))?,
            ),
            crypto_pan: None,
            slot_manager: SlotManager::new(dir.path()),
            ui_dist_dir: dir.path().to_path_buf(),
            bootstrap_token_file: None,
            dropped_events_total: 0,
            stream_registry: StreamRevocationRegistry::default(),
            sse_tx,
            dual_bind: DualBindListenerManager::new(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            iface_rates: InterfaceRateTracker::new(),
        }));

        let bound_p1 =
            start_managed_listener(listener1, Some(acceptor), Arc::clone(&state)).await?;
        assert_eq!(bound_p1, p1);

        let build_post = |port: u16, path: &str, body: &str| {
            format!(
                "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nCookie: {cookie_hdr}\r\nX-Firewall-CSRF: {csrf}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        };
        let build_get = |port: u16, path: &str| {
            format!(
                "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nCookie: {cookie_hdr}\r\nConnection: close\r\n\r\n"
            )
        };

        // 1. Первичная фиксация политики с портом P1
        let mut cfg1 = empty_test_config("fw-dual", "cl-dual");
        cfg1.cluster_shared.management_auth.web_portal.port = p1;
        cfg1.cluster_shared
            .management_auth
            .dual_port_during_commit_confirm = true;
        let b1 = serde_json::to_string(&serde_json::json!({ "config": cfg1 }))?;
        let r_s1 = send_tls_req(
            p1,
            build_post(p1, "/api/v1/policy/stage", &b1),
            connector.clone(),
        )
        .await?;
        assert!(r_s1.starts_with("HTTP/1.1 200"), "stage P1 failed: {r_s1}");
        let r_c1 = send_tls_req(
            p1,
            build_post(p1, "/api/v1/policy/confirm", "{}"),
            connector.clone(),
        )
        .await?;
        assert!(
            r_c1.starts_with("HTTP/1.1 200"),
            "confirm P1 failed: {r_c1}"
        );

        // 2. Переход P1 -> P2: stage на P1 открывает REAL TLS Dual-Bind слушатель на P2!
        let mut cfg2 = cfg1.clone();
        cfg2.cluster_shared.management_auth.web_portal.port = p2;
        let b2 = serde_json::to_string(&serde_json::json!({ "config": cfg2 }))?;
        let r_s2 = send_tls_req(
            p1,
            build_post(p1, "/api/v1/policy/stage", &b2),
            connector.clone(),
        )
        .await?;
        assert!(r_s2.starts_with("HTTP/1.1 200"), "stage P2 failed: {r_s2}");

        // Подключаемся по REAL TLS к НОВОМУ порту P2 и подтверждаем (`confirm`)!
        let r_c2 = send_tls_req(
            p2,
            build_post(p2, "/api/v1/policy/confirm", "{}"),
            connector.clone(),
        )
        .await?;
        assert!(
            r_c2.starts_with("HTTP/1.1 200"),
            "TLS confirm on P2 failed: {r_c2}"
        );

        // После confirm: P2 повышен до primary (жив!), а старый P1 закрыт!
        tokio::time::sleep(Duration::from_millis(50)).await;
        let r_st2 = send_tls_req(p2, build_get(p2, "/api/v1/status"), connector.clone()).await?;
        assert!(
            r_st2.starts_with("HTTP/1.1 200"),
            "P2 must remain alive after confirm: {r_st2}"
        );
        assert!(
            TcpStream::connect(("127.0.0.1", p1)).await.is_err(),
            "старый порт P1 должен быть закрыт после promote P2!"
        );

        // 3. Переход P2 -> P3 + rollback: stage открывает TLS на P3, rollback закрывает P3 и сохраняет P2!
        let mut cfg3 = cfg2.clone();
        cfg3.cluster_shared.management_auth.web_portal.port = p3;
        let b3 = serde_json::to_string(&serde_json::json!({ "config": cfg3 }))?;
        let r_s3 = send_tls_req(
            p2,
            build_post(p2, "/api/v1/policy/stage", &b3),
            connector.clone(),
        )
        .await?;
        assert!(r_s3.starts_with("HTTP/1.1 200"), "stage P3 failed: {r_s3}");

        let r_rb = send_tls_req(
            p3,
            build_post(p3, "/api/v1/policy/rollback", "{}"),
            connector.clone(),
        )
        .await?;
        assert!(
            r_rb.starts_with("HTTP/1.1 200"),
            "TLS rollback on P3 failed: {r_rb}"
        );

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            TcpStream::connect(("127.0.0.1", p3)).await.is_err(),
            "временный порт P3 обязан быть закрыт после rollback!"
        );
        let r_st2_after = send_tls_req(p2, build_get(p2, "/api/v1/status"), connector).await?;
        assert!(
            r_st2_after.starts_with("HTTP/1.1 200"),
            "P2 must remain alive after rollback!"
        );

        state.lock().await.dual_bind.stop_all();
        Ok(())
    }

    #[tokio::test]
    async fn p1_audit_strict_mtls_auto_cert_provision_guard_and_dual_bind_rollback_on_port_conflict()
    -> Result<(), Box<dyn std::error::Error>> {
        use firewall_crypto::generate_self_signed_tls_server_cert;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
        use rustls::{ClientConfig, RootCertStore};
        use tokio_rustls::TlsConnector;

        // Часть 1: StrictMtlsFido2 авто-выпуск клиентского сертификата при `issue_client_cert: None`
        //          и запрет одностороннего создания незадекларированного approver при активном Four-Eyes (409)!
        let dir = tempfile::tempdir()?;
        let now = current_unix_sec();
        let ca = ManagementClientCa::generate("fw-p1-audit-ca", now.saturating_sub(60), 86_400)?;
        let admin_cert = ca.issue_client_cert("admin", now.saturating_sub(60), 86_400)?;
        let admin_mtls = PresentedMtlsIdentity {
            common_name: Some("admin".to_owned()),
            x5t_s256: admin_cert.x5t_s256.clone(),
        };
        let (mut auth, token) = AuthManager::initialize_with_bootstrap(None)?;
        let totp_b32 = auth.complete_bootstrap(&token, "StrongAuditPass!123", None)?;
        let totp_raw = base32_decode(&totp_b32).ok_or("bad totp")?;
        let sess = auth.login_mfa(
            "admin",
            "StrongAuditPass!123",
            &compute_totp_code(&totp_raw, now),
            Some(admin_cert.x5t_s256.clone()),
            now,
        )?;
        let admin_cookie = format!("__Host-session={}", sess.session_id);
        let admin_csrf = sess.csrf_token.clone();

        let signer = HybridKeyPair::generate()?;
        let (sse_tx, _) = broadcast::channel(16);
        let mut st = ApiServerState {
            backend: InProcessBackend::new(
                Box::new(PolicyOrchestrator::new(
                    dir.path().join("s1"),
                    SystemSlot::SlotA,
                )),
                DummyExec,
                InMemoryHsm::new(),
                Box::new(signer),
                Some(Box::new(ca)),
            ),
            auth,
            auth_store_path: None,
            rate_limiter: SubnetRateLimiter::new(60, 50),
            challenge_limiter: SubnetRateLimiter::new(60, 50),
            audit: AuditRing::new(128, 1, Zeroizing::new([0x22u8; 32]), None),
            pcap_ring: HeadersOnlyPcapRing::new_anonymized(
                1024 * 1024,
                60,
                CryptoPan::from_seed(Zeroizing::new([0x33u8; 32]))?,
            ),
            crypto_pan: None,
            slot_manager: SlotManager::new(dir.path().join("s1")),
            ui_dist_dir: dir.path().to_path_buf(),
            bootstrap_token_file: None,
            dropped_events_total: 0,
            stream_registry: StreamRevocationRegistry::default(),
            sse_tx,
            dual_bind: DualBindListenerManager::new(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            iface_rates: InterfaceRateTracker::new(),
        };

        let mut hdrs = BTreeMap::new();
        hdrs.insert("host".to_owned(), "firewall.local:8443".to_owned());
        hdrs.insert(
            "origin".to_owned(),
            "https://firewall.local:8443".to_owned(),
        );
        hdrs.insert("sec-fetch-site".to_owned(), "same-origin".to_owned());
        hdrs.insert("cookie".to_owned(), admin_cookie.clone());
        hdrs.insert("x-firewall-csrf".to_owned(), admin_csrf.clone());
        let admin_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10));

        // Активируем StrictMtlsFido2 (1 approver -> single-admin commit работает)
        let mut strict_cfg = empty_test_config("fw-p1-audit", "cl-p1");
        strict_cfg
            .cluster_shared
            .management_auth
            .web_portal
            .auth_profile = firewall_config::WebAuthProfile::StrictMtlsFido2;
        let st_r = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/stage".to_owned(),
                headers: hdrs.clone(),
                body: serde_json::to_vec(&serde_json::json!({ "config": strict_cfg }))?,
            },
            admin_ip,
            Some(&admin_mtls),
            now,
        );
        assert_eq!(st_r.status, 200);
        let cf_r = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/confirm".to_owned(),
                headers: hdrs.clone(),
                body: b"{}".to_vec(),
            },
            admin_ip,
            Some(&admin_mtls),
            now,
        );
        assert_eq!(cf_r.status, 200);

        // Создаём 2-го approver `sec2` БЕЗ поля `issue_client_cert` -> под StrictMtlsFido2 сертификат выпускается автоматически!
        let prov_auto = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/users".to_owned(),
                headers: hdrs.clone(),
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "sec2",
                    "role": "security_admin",
                    "enabled": true,
                    "password": "SecondAutoCertPass!456"
                }))?,
            },
            admin_ip,
            Some(&admin_mtls),
            now,
        );
        assert_eq!(
            prov_auto.status,
            200,
            "auto-cert provision failed: {}",
            String::from_utf8_lossy(&prov_auto.body)
        );
        let prov_val: serde_json::Value = serde_json::from_slice(&prov_auto.body)?;
        assert!(
            prov_val["client_cert"]["x5t_s256"]
                .as_str()
                .is_some_and(|s| !s.is_empty()),
            "StrictMtlsFido2 must auto-issue client cert when issue_client_cert is omitted"
        );
        // Проверяем, что Four-Eyes активировался
        let list_r = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/auth/users".to_owned(),
                headers: hdrs.clone(),
                body: Vec::new(),
            },
            admin_ip,
            Some(&admin_mtls),
            now,
        );
        let list_val: serde_json::Value = serde_json::from_slice(&list_r.body)?;
        assert_eq!(list_val["four_eyes_active"], serde_json::json!(true));

        // При активном Four-Eyes одностороннее создание незадекларированного 3-го approver блокируется (409 Conflict)!
        let rogue_prov = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/users".to_owned(),
                headers: hdrs,
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "rogue_approver",
                    "role": "security_admin",
                    "enabled": true,
                    "password": "RogueApproverPass!789"
                }))?,
            },
            admin_ip,
            Some(&admin_mtls),
            now,
        );
        assert_eq!(
            rogue_prov.status,
            409,
            "unilateral creation of undeclared approver under Four-Eyes must return 409, got: {}",
            String::from_utf8_lossy(&rogue_prov.body)
        );

        // Часть 2: Live Dual-Bind при занятом новом порту (`occupied_port`) откатывает pending-коммит и возвращает 500!
        let (srv_cert_der, srv_key_der) = generate_self_signed_tls_server_cert(
            "127.0.0.1",
            &["localhost", "firewall.local"],
            now.saturating_sub(60),
            86_400,
        )?;
        let ca2 = ManagementClientCa::generate("fw-dual-err-ca", now.saturating_sub(60), 86_400)?;
        let admin_cert2 = ca2.issue_client_cert("admin", now.saturating_sub(60), 86_400)?;
        let acceptor = build_api_tls_acceptor(
            srv_cert_der.clone(),
            srv_key_der.as_slice(),
            Some(ca2.ca_cert_der()),
        )?;
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(srv_cert_der))?;
        let client_cfg = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_client_auth_cert(
                vec![CertificateDer::from(admin_cert2.cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    admin_cert2.private_key_pkcs8_der.to_vec(),
                )),
            )?;
        let connector = TlsConnector::from(Arc::new(client_cfg));

        let send_tls_req = |port: u16, raw_http: String, conn: TlsConnector| async move {
            let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
            let sni = ServerName::try_from("localhost")?;
            let mut tls = conn.connect(sni, tcp).await?;
            tls.write_all(raw_http.as_bytes()).await?;
            tls.flush().await?;
            let mut resp = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(3), tls.read_to_end(&mut resp)).await;
            Ok::<String, Box<dyn std::error::Error>>(String::from_utf8_lossy(&resp).into_owned())
        };

        let listener1 = TcpListener::bind("127.0.0.1:0").await?;
        let p1 = listener1.local_addr()?.port();
        // Занимаем целевой порт `occupied_port` сторонним слушателем!
        let blocker_listener = TcpListener::bind("127.0.0.1:0").await?;
        let occupied_port = blocker_listener.local_addr()?.port();

        let (mut auth2, tok2) = AuthManager::initialize_with_bootstrap(None)?;
        let tb2 = auth2.complete_bootstrap(&tok2, "StrongDualFailPass!1", None)?;
        let tr2 = base32_decode(&tb2).ok_or("bad totp 2")?;
        let sess2 = auth2.login_mfa(
            "admin",
            "StrongDualFailPass!1",
            &compute_totp_code(&tr2, now),
            Some(admin_cert2.x5t_s256.clone()),
            now,
        )?;
        let c2 = format!("__Host-session={}", sess2.session_id);
        let csrf2 = sess2.csrf_token;

        let signer2 = HybridKeyPair::generate()?;
        let (sse_tx2, _) = broadcast::channel(16);
        let live_state = Arc::new(Mutex::new(ApiServerState {
            backend: InProcessBackend::new(
                Box::new(PolicyOrchestrator::new(
                    dir.path().join("s2"),
                    SystemSlot::SlotA,
                )),
                DummyExec,
                InMemoryHsm::new(),
                Box::new(signer2),
                Some(Box::new(ca2)),
            ),
            auth: auth2,
            auth_store_path: None,
            rate_limiter: SubnetRateLimiter::new(60, 50),
            challenge_limiter: SubnetRateLimiter::new(60, 50),
            audit: AuditRing::new(128, 1, Zeroizing::new([0x77u8; 32]), None),
            pcap_ring: HeadersOnlyPcapRing::new_anonymized(
                1024 * 1024,
                60,
                CryptoPan::from_seed(Zeroizing::new([0x88u8; 32]))?,
            ),
            crypto_pan: None,
            slot_manager: SlotManager::new(dir.path().join("s2")),
            ui_dist_dir: dir.path().to_path_buf(),
            bootstrap_token_file: None,
            dropped_events_total: 0,
            stream_registry: StreamRevocationRegistry::default(),
            sse_tx: sse_tx2,
            dual_bind: DualBindListenerManager::new(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            iface_rates: InterfaceRateTracker::new(),
        }));

        start_managed_listener(listener1, Some(acceptor), Arc::clone(&live_state)).await?;

        let build_post = |port: u16, path: &str, body: &str| {
            format!(
                "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nCookie: {c2}\r\nX-Firewall-CSRF: {csrf2}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        };
        let build_get = |port: u16, path: &str| {
            format!(
                "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nCookie: {c2}\r\nConnection: close\r\n\r\n"
            )
        };

        // Первичная политика на p1
        let mut cfg_p1 = empty_test_config("fw-dual-err", "cl-dual");
        cfg_p1.cluster_shared.management_auth.web_portal.port = p1;
        let b1 = serde_json::to_string(&serde_json::json!({ "config": cfg_p1 }))?;
        let r1 = send_tls_req(
            p1,
            build_post(p1, "/api/v1/policy/stage", &b1),
            connector.clone(),
        )
        .await?;
        assert!(r1.starts_with("HTTP/1.1 200"), "stage p1: {r1}");
        let rc1 = send_tls_req(
            p1,
            build_post(p1, "/api/v1/policy/confirm", "{}"),
            connector.clone(),
        )
        .await?;
        assert!(rc1.starts_with("HTTP/1.1 200"), "confirm p1: {rc1}");

        // Пытаемся перевести web_portal.port на занятый порт `occupied_port` -> обязан вернуть 500 и откатить pending!
        let mut cfg_bad_port = cfg_p1.clone();
        cfg_bad_port.cluster_shared.management_auth.web_portal.port = occupied_port;
        let b_bad = serde_json::to_string(&serde_json::json!({ "config": cfg_bad_port }))?;
        let r_bad = send_tls_req(
            p1,
            build_post(p1, "/api/v1/policy/stage", &b_bad),
            connector.clone(),
        )
        .await?;
        assert!(
            r_bad.starts_with("HTTP/1.1 500"),
            "occupied Dual-Bind port must fail with 500 and rollback, got: {r_bad}"
        );
        assert!(
            r_bad.contains("\"rollback_ok\":true"),
            "response must confirm rollback_ok=true: {r_bad}"
        );

        // Проверяем, что pending-коммит откачен, а p1 всё ещё жив!
        {
            let backend = live_state.lock().await.backend.clone();
            assert!(
                !backend.has_pending_commit().await,
                "pending commit must be rolled back after Dual-Bind bind failure"
            );
        }
        let r_alive = send_tls_req(p1, build_get(p1, "/api/v1/status"), connector).await?;
        assert!(
            r_alive.starts_with("HTTP/1.1 200"),
            "primary listener p1 must remain alive after Dual-Bind failure: {r_alive}"
        );

        drop(blocker_listener);
        live_state.lock().await.dual_bind.stop_all();
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn p2_unified_router_telemetry_pwru_pcap_ha_and_backup_epoch()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use aws_lc_rs::signature::Ed25519KeyPair;
        use firewall_crypto::{NV_INDEX_BACKUP_GENERATION, NV_INDEX_REVISION_EPOCH};
        use firewall_privileged::{DiagTelemetryDto, PwruDropRecordDto};

        type PendingFrameBuf = Arc<std::sync::Mutex<Vec<(u64, Vec<u8>)>>>;

        struct P2MockExec {
            pwru_enabled_calls: Arc<AtomicUsize>,
            pwru_disabled_calls: Arc<AtomicUsize>,
            promote_calls: Arc<AtomicUsize>,
            pending_frames: PendingFrameBuf,
        }

        impl DataplaneExecutor for P2MockExec {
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
            fn enable_pwru_trace(
                &mut self,
                ttl_secs: u64,
                _reason_filter: u32,
            ) -> Result<String, firewall_agent::AgentError> {
                assert!(ttl_secs <= 30, "pwru TTL must be clamped to <= 30s");
                self.pwru_enabled_calls.fetch_add(1, Ordering::SeqCst);
                Ok(format!("pwru enabled ttl={ttl_secs}s"))
            }
            fn disable_pwru_trace(&mut self) -> Result<(), firewall_agent::AgentError> {
                self.pwru_disabled_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            fn drain_diag_telemetry(
                &mut self,
            ) -> Result<DiagTelemetryDto, firewall_agent::AgentError> {
                let frames = {
                    let mut guard = self
                        .pending_frames
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    std::mem::take(&mut *guard)
                };
                Ok(DiagTelemetryDto {
                    pwru_events: vec![PwruDropRecordDto {
                        tstamp_ns: 123_456_789,
                        location_ptr: 0xffff_8880_0000_1234,
                        drop_reason: 42,
                    }],
                    captured_frames: frames,
                    xdp_pass_packets: 9001,
                    xdp_drop_v4_packets: 17,
                    xdp_drop_v6_packets: 3,
                })
            }
            fn promote_ha_node(
                &mut self,
                _floating_vips: &[(String, ipnet::IpNet)],
            ) -> Result<String, firewall_agent::AgentError> {
                self.promote_calls.fetch_add(1, Ordering::SeqCst);
                Ok("mock promoted".to_owned())
            }
        }

        let dir = tempfile::tempdir()?;
        let agent_sock = dir.path().join("agent.sock");
        let my_uid = rustix::process::geteuid().as_raw();

        let mut hsm = InMemoryHsm::new();
        // Поднимаем security_epoch на +7 выше backup_generation, чтобы проверить, что API возвращает именно security_epoch, а не backup_generation
        for _ in 0..7 {
            let _ = hsm.increment_nv_counter(NV_INDEX_REVISION_EPOCH)?;
        }
        let initial_backup_gen = hsm.read_or_init_nv_counter(NV_INDEX_BACKUP_GENERATION)?;

        let now = current_unix_sec();
        let keystore = DeviceKeyStore::load_or_init(&dir.path().join("ks"), &mut hsm, now)?;
        let admin_cert = keystore.client_ca().issue_client_cert("admin", now, 3600)?;
        let admin_mtls = PresentedMtlsIdentity {
            common_name: Some("admin".to_owned()),
            x5t_s256: admin_cert.x5t_s256.clone(),
        };
        let mut orchestrator = PolicyOrchestrator::new(dir.path().join("agent"), SystemSlot::SlotA);
        let cfg = empty_test_config("gw-p2", "cl-p2");
        let pwru_enabled_calls = Arc::new(AtomicUsize::new(0));
        let pwru_disabled_calls = Arc::new(AtomicUsize::new(0));
        let promote_calls = Arc::new(AtomicUsize::new(0));
        // Синтетический 40-байтный IPv4/TCP пакет для проверки инъекции в `HeadersOnlyPcapRing`
        let mut ipv4_tcp = vec![0u8; 40];
        ipv4_tcp[0] = 0x45; // IPv4, IHL=5 (20B)
        ipv4_tcp[2..4].copy_from_slice(&40u16.to_be_bytes());
        ipv4_tcp[8] = 64;
        ipv4_tcp[9] = 6; // TCP
        ipv4_tcp[12..16].copy_from_slice(&[192, 0, 2, 10]);
        ipv4_tcp[16..20].copy_from_slice(&[198, 51, 100, 20]);
        ipv4_tcp[20..22].copy_from_slice(&50000u16.to_be_bytes());
        ipv4_tcp[22..24].copy_from_slice(&443u16.to_be_bytes());
        ipv4_tcp[32] = 0x50; // TCP data offset 20B

        let pending_frames = Arc::new(std::sync::Mutex::new(vec![(
            now.saturating_mul(1_000_000),
            ipv4_tcp,
        )]));
        let mut exec = P2MockExec {
            pwru_enabled_calls: Arc::clone(&pwru_enabled_calls),
            pwru_disabled_calls: Arc::clone(&pwru_disabled_calls),
            promote_calls: Arc::clone(&promote_calls),
            pending_frames: Arc::clone(&pending_frames),
        };
        let _ = orchestrator.stage_commit_confirm(
            &cfg,
            None,
            None,
            120,
            &[],
            keystore.device_signer(),
            &mut exec,
        )?;
        let _ =
            orchestrator.confirm_pending(keystore.device_signer(), &mut hsm, &mut exec, false)?;
        let expected_security_epoch = hsm.read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)?;
        let expected_backup_gen = initial_backup_gen + 1;
        assert_ne!(expected_security_epoch, expected_backup_gen);

        let daemon_state = Arc::new(Mutex::new(AgentDaemonState {
            orchestrator,
            keystore,
            hsm: Box::new(hsm),
            executor: exec,
            last_audit_key_derivation: None,
        }));
        let agent_cfg = AgentServerConfig {
            socket_path: agent_sock.clone(),
            allowed_uids: vec![my_uid],
        };
        let agent_task = tokio::spawn(run_agent_server(agent_cfg, daemon_state));
        for _ in 0..40 {
            if agent_sock.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(agent_sock.exists(), "agent.sock did not appear");

        let (mut auth, boot_tok) = AuthManager::initialize_with_bootstrap(None)?;
        let totp_b32 = auth.complete_bootstrap(&boot_tok, "P2UnifiedRouter!999", None)?;
        let totp_raw = base32_decode(&totp_b32).ok_or("invalid totp base32")?;
        let sess = auth.login_mfa(
            "admin",
            "P2UnifiedRouter!999",
            &compute_totp_code(&totp_raw, now),
            Some(admin_cert.x5t_s256.clone()),
            now,
        )?;
        // Регистрируем Ed25519 FIDO2-ключ для криптографического Step-Up `/api/v1/ha/force-promote`
        let ed_pkcs8 =
            Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_| "ed25519 keygen")?;
        let ed_kp = Ed25519KeyPair::from_pkcs8(ed_pkcs8.as_ref()).map_err(|_| "ed25519 pkcs8")?;
        let cred_id_b64 = URL_SAFE_NO_PAD.encode(b"p2-ha-cred-1");
        auth.register_webauthn_credential(
            "admin",
            WebAuthnCredential {
                credential_id_b64: cred_id_b64.clone(),
                algorithm: WebAuthnAlgorithm::EdDsa,
                public_key_bytes: ed_kp.public_key().as_ref().to_vec(),
                aaguid: [0x22u8; 16],
                sign_count: 0,
            },
        )?;

        let (sse_tx, _) = broadcast::channel(16);
        let mut st = ApiServerState {
            backend: AgentRpcBackend::new(agent_sock.clone()),
            auth,
            auth_store_path: None,
            rate_limiter: SubnetRateLimiter::new(60, 20),
            challenge_limiter: SubnetRateLimiter::new(60, 20),
            audit: AuditRing::new(64, 1, Zeroizing::new([0x19u8; 32]), None),
            pcap_ring: HeadersOnlyPcapRing::new(65536, 900),
            crypto_pan: None,
            slot_manager: SlotManager::new(dir.path().join("agent")),
            ui_dist_dir: dir.path().to_path_buf(),
            bootstrap_token_file: None,
            dropped_events_total: 12,
            stream_registry: StreamRevocationRegistry::default(),
            sse_tx,
            dual_bind: DualBindListenerManager::default(),
            iface_rates: InterfaceRateTracker::new(),
        };

        let mut hdrs = BTreeMap::new();
        hdrs.insert("host".to_owned(), "firewall.local:8443".to_owned());
        hdrs.insert(
            "origin".to_owned(),
            "https://firewall.local:8443".to_owned(),
        );
        hdrs.insert("sec-fetch-site".to_owned(), "same-origin".to_owned());
        hdrs.insert(
            "cookie".to_owned(),
            format!("__Host-session={}", sess.session_id),
        );
        hdrs.insert("x-firewall-csrf".to_owned(), sess.csrf_token.clone());
        let admin_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));

        // 1. `POST /api/v1/diag/pwru` (вкл с clamping >30s -> 30s и выкл)
        let pwru_on = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/diag/pwru".to_owned(),
                headers: hdrs.clone(),
                body: serde_json::to_vec(&serde_json::json!({
                    "enabled": true,
                    "ttl_secs": 999,
                    "reason_filter": 42
                }))?,
            },
            admin_ip,
            Some(&admin_mtls),
            now,
        );
        assert_eq!(
            pwru_on.status,
            200,
            "pwru_on failed: {}",
            String::from_utf8_lossy(&pwru_on.body)
        );
        let pwru_on_val: serde_json::Value = serde_json::from_slice(&pwru_on.body)?;
        assert_eq!(pwru_on_val["ttl_secs"], serde_json::json!(30));
        assert_eq!(pwru_enabled_calls.load(Ordering::SeqCst), 1);

        let pwru_off = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/diag/pwru".to_owned(),
                headers: hdrs.clone(),
                body: serde_json::to_vec(&serde_json::json!({ "enabled": false }))?,
            },
            admin_ip,
            Some(&admin_mtls),
            now,
        );
        assert_eq!(pwru_off.status, 200);
        assert_eq!(pwru_disabled_calls.load(Ordering::SeqCst), 1);

        // 2. `GET /api/v1/diag/pwru` + `GET /api/v1/diag/pcap/banner` (инъекция кадра в pcap_ring!)
        let pwru_get = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/diag/pwru".to_owned(),
                headers: hdrs.clone(),
                body: Vec::new(),
            },
            admin_ip,
            Some(&admin_mtls),
            now,
        );
        assert_eq!(pwru_get.status, 200);
        let pwru_val: serde_json::Value = serde_json::from_slice(&pwru_get.body)?;
        assert_eq!(pwru_val["captured_frames_ingested"], serde_json::json!(1));
        assert_eq!(pwru_val["xdp_pass_packets"], serde_json::json!(9001));
        assert_eq!(
            pwru_val["pwru_events"][0]["drop_reason"],
            serde_json::json!(42)
        );

        let banner_get = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/diag/pcap/banner".to_owned(),
                headers: hdrs.clone(),
                body: Vec::new(),
            },
            admin_ip,
            Some(&admin_mtls),
            now,
        );
        assert_eq!(banner_get.status, 200);
        let banner_val: serde_json::Value = serde_json::from_slice(&banner_get.body)?;
        assert_eq!(banner_val["packet_count"], serde_json::json!(1));

        // 3. `GET /api/v1/telemetry/live` + `GET /api/v1/metrics`
        let live_get = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/telemetry/live".to_owned(),
                headers: hdrs.clone(),
                body: Vec::new(),
            },
            admin_ip,
            Some(&admin_mtls),
            now,
        );
        assert_eq!(live_get.status, 200);
        let live_val: serde_json::Value = serde_json::from_slice(&live_get.body)?;
        assert!(live_val["active_revision"].as_u64().unwrap_or(0) >= 1);
        assert_eq!(live_val["pcap_packets"], serde_json::json!(1));
        assert!(live_val["dropped_events_total"].as_u64().unwrap_or(0) >= 12);
        assert!(live_val["mem_total_kb"].as_u64().unwrap_or(0) > 0);

        let metrics_get = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/metrics".to_owned(),
                headers: hdrs.clone(),
                body: Vec::new(),
            },
            admin_ip,
            Some(&admin_mtls),
            now,
        );
        assert_eq!(metrics_get.status, 200);
        let metrics_txt = String::from_utf8_lossy(&metrics_get.body);
        assert!(metrics_txt.contains("firewall_telemetry_dropped_events_total"));

        // 4. `POST /api/v1/backup/export` over AgentRpcBackend returns TRUE `security_epoch` (7) != `backup_generation` (1)
        let age_id = age::pq::Identity::generate();
        let age_recipient = age_id.to_public().to_string();
        let backup_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/backup/export".to_owned(),
                headers: hdrs.clone(),
                body: serde_json::to_vec(&serde_json::json!({
                    "recipients_age1pq": [age_recipient]
                }))?,
            },
            admin_ip,
            Some(&admin_mtls),
            now,
        );
        assert_eq!(
            backup_resp.status,
            200,
            "backup export failed: {}",
            String::from_utf8_lossy(&backup_resp.body)
        );
        let backup_val: serde_json::Value = serde_json::from_slice(&backup_resp.body)?;
        assert_eq!(
            backup_val["epoch"],
            serde_json::json!(expected_security_epoch)
        );
        assert_eq!(
            backup_val["backup_generation"],
            serde_json::json!(expected_backup_gen)
        );

        // 5. `POST /api/v1/ha/force-promote`: короткая причина -> 400; с FIDO2 Step-Up -> 200 и реальный вызов `promote_ha_node`!
        let short_ha = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/ha/force-promote".to_owned(),
                headers: hdrs.clone(),
                body: serde_json::to_vec(&serde_json::json!({
                    "incident_reason": "short"
                }))?,
            },
            admin_ip,
            Some(&admin_mtls),
            now,
        );
        assert_eq!(short_ha.status, 400);

        let reason = "INC-2026-PRIMARY-NIC-FAILURE";
        let ha_digest = hex::encode(
            digest::digest(
                &digest::SHA256,
                format!("ha-force-promote:{reason}").as_bytes(),
            )
            .as_ref(),
        );
        let ch = st
            .auth
            .issue_webauthn_challenge("admin", Some(ha_digest), now)?;
        let cdata = serde_json::json!({
            "type": "webauthn.get",
            "challenge": ch,
            "origin": "https://firewall.local:8443",
            "crossOrigin": false
        })
        .to_string();
        let mut ad = Vec::new();
        ad.extend_from_slice(digest::digest(&digest::SHA256, b"firewall.local").as_ref());
        ad.push(0x05);
        ad.extend_from_slice(&1u32.to_be_bytes());
        let mut msg = ad.clone();
        msg.extend_from_slice(digest::digest(&digest::SHA256, cdata.as_bytes()).as_ref());
        let sig = ed_kp.sign(&msg);
        let ha_ok = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/ha/force-promote".to_owned(),
                headers: hdrs,
                body: serde_json::to_vec(&serde_json::json!({
                    "incident_reason": reason,
                    "step_up_assertion": {
                        "username": "admin",
                        "credential_id_b64": cred_id_b64,
                        "authenticator_data_b64": URL_SAFE_NO_PAD.encode(&ad),
                        "client_data_json_b64": URL_SAFE_NO_PAD.encode(cdata.as_bytes()),
                        "signature_b64": URL_SAFE_NO_PAD.encode(sig.as_ref()),
                    }
                }))?,
            },
            admin_ip,
            Some(&admin_mtls),
            now,
        );
        assert_eq!(
            ha_ok.status,
            200,
            "ha force-promote failed: {}",
            String::from_utf8_lossy(&ha_ok.body)
        );
        let ha_val: serde_json::Value = serde_json::from_slice(&ha_ok.body)?;
        assert_eq!(ha_val["promoted"], serde_json::json!(true));
        assert_eq!(promote_calls.load(Ordering::SeqCst), 1);

        agent_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn p0_attestation_x5c_roots_mldsa65_fail_closed_503_challenge_dos_and_host_allowlist()
    -> Result<(), Box<dyn std::error::Error>> {
        use aws_lc_rs::signature::{
            ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _,
            ML_DSA_65_SIGNING, PqdsaKeyPair,
        };
        use picky_asn1::bit_string::BitString;
        use picky_asn1::date::UTCTime;
        use picky_asn1::wrapper::{
            BitStringAsn1, ExplicitContextTag0, ExplicitContextTag3, IntegerAsn1,
        };
        use picky_asn1_x509::{
            AlgorithmIdentifier, Certificate, Extension, Extensions, Name, PublicKey,
            SubjectPublicKeyInfo, TbsCertificate, Validity, Version, oids,
        };

        use crate::webauthn_cbor::parse_and_verify_attestation_with_roots;
        use crate::webauthn_cbor::test_cbor_enc::{
            encode_bytes, encode_head, encode_int, encode_text,
        };

        let rng = SystemRandom::new();
        let now = 1_767_225_600u64; // 2026-01-01T00:00:00Z
        let expired_now = 1_830_297_600u64; // 2028-01-01T00:00:00Z
        let not_before = match UTCTime::new(2025, 1, 1, 0, 0, 0) {
            Some(t) => picky_asn1_x509::validity::Time::from(t),
            None => panic!("not_before UTCTime"),
        };
        let not_after = match UTCTime::new(2027, 1, 1, 0, 0, 0) {
            Some(t) => picky_asn1_x509::validity::Time::from(t),
            None => panic!("not_after UTCTime"),
        };
        let aaguid: [u8; 16] = [
            0x2f, 0xc0, 0x57, 0x9f, 0x81, 0x13, 0x47, 0xea, 0xb1, 0x16, 0xbb, 0x5a, 0x8d, 0xb9,
            0x20, 0x2a,
        ];

        let mk_ed_kp = || -> Ed25519KeyPair {
            let pkcs8 = match Ed25519KeyPair::generate_pkcs8(&rng) {
                Ok(p) => p,
                Err(e) => panic!("ed25519 keygen: {e}"),
            };
            match Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()) {
                Ok(k) => k,
                Err(e) => panic!("ed25519 load: {e}"),
            }
        };

        let mk_ed_ca = |cn: &str, kp: &Ed25519KeyPair, serial: u8| -> Vec<u8> {
            let tbs = TbsCertificate {
                version: ExplicitContextTag0(Version::V3),
                serial_number: IntegerAsn1::from_bytes_be_unsigned(vec![serial]),
                signature: AlgorithmIdentifier::new_ed25519(),
                issuer: Name::new_common_name(cn),
                validity: Validity {
                    not_before: not_before.clone(),
                    not_after: not_after.clone(),
                },
                subject: Name::new_common_name(cn),
                subject_public_key_info: SubjectPublicKeyInfo::new_ed_key(
                    oids::ed25519(),
                    BitString::with_bytes(kp.public_key().as_ref().to_vec()),
                ),
                extensions: ExplicitContextTag3(Extensions(vec![
                    Extension::new_basic_constraints(true, 1),
                ])),
            };
            let tbs_der = match picky_asn1_der::to_vec(&tbs) {
                Ok(v) => v,
                Err(e) => panic!("ca tbs encode: {e}"),
            };
            let cert = Certificate {
                tbs_certificate: tbs,
                signature_algorithm: AlgorithmIdentifier::new_ed25519(),
                signature_value: BitStringAsn1(BitString::with_bytes(
                    kp.sign(&tbs_der).as_ref().to_vec(),
                )),
            };
            match picky_asn1_der::to_vec(&cert) {
                Ok(v) => v,
                Err(e) => panic!("ca cert encode: {e}"),
            }
        };

        let mut fido_ext_der = Vec::with_capacity(35);
        fido_ext_der.extend_from_slice(&[
            0x30, 0x21, 0x06, 0x0b, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xe5, 0x1c, 0x01, 0x01,
            0x04, 0x04, 0x12, 0x04, 0x10,
        ]);
        fido_ext_der.extend_from_slice(&aaguid);
        let fido_aaguid_ext: Extension = match picky_asn1_der::from_bytes(&fido_ext_der) {
            Ok(e) => e,
            Err(e) => panic!("fido aaguid ext der: {e}"),
        };

        // 1a. Trusted Root CA + Untrusted Root CA
        let trusted_ca_kp = mk_ed_kp();
        let trusted_ca_der = mk_ed_ca("FIDO-Vendor-Root-CA", &trusted_ca_kp, 1);
        let trusted_ca_pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            B64.encode(&trusted_ca_der)
        );
        let untrusted_ca_kp = mk_ed_kp();
        let untrusted_ca_der = mk_ed_ca("Attacker-Untrusted-CA", &untrusted_ca_kp, 2);

        let build_packed_x5c = |cose_key_bytes: &[u8],
                                att_alg: i64,
                                att_sig: &[u8],
                                x5c_leaf_der: &[u8],
                                cred_id: &[u8],
                                rp_id: &str|
         -> (Vec<u8>, Vec<u8>) {
            let mut auth_data = Vec::new();
            auth_data.extend_from_slice(digest::digest(&digest::SHA256, rp_id.as_bytes()).as_ref());
            auth_data.push(0x45); // UP=1, UV=1, AT=1, BE=0, BS=0
            auth_data.extend_from_slice(&0u32.to_be_bytes());
            auth_data.extend_from_slice(&aaguid);
            auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
            auth_data.extend_from_slice(cred_id);
            auth_data.extend_from_slice(cose_key_bytes);

            let mut att_obj = Vec::new();
            encode_head(&mut att_obj, 5, 3);
            encode_text(&mut att_obj, "fmt");
            encode_text(&mut att_obj, "packed");
            encode_text(&mut att_obj, "authData");
            encode_bytes(&mut att_obj, &auth_data);
            encode_text(&mut att_obj, "attStmt");
            encode_head(&mut att_obj, 5, 3);
            encode_text(&mut att_obj, "alg");
            encode_int(&mut att_obj, att_alg);
            encode_text(&mut att_obj, "sig");
            encode_bytes(&mut att_obj, att_sig);
            encode_text(&mut att_obj, "x5c");
            encode_head(&mut att_obj, 4, 1);
            encode_bytes(&mut att_obj, x5c_leaf_der);
            (auth_data, att_obj)
        };

        let make_signed_payload = |auth_data: &[u8], cdata: &[u8]| -> Vec<u8> {
            let mut m = auth_data.to_vec();
            m.extend_from_slice(digest::digest(&digest::SHA256, cdata).as_ref());
            m
        };

        // ES256 (-7) credential + x5c leaf
        let es_pkcs8 = match EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng) {
            Ok(p) => p,
            Err(e) => panic!("es256 keygen: {e}"),
        };
        let es_kp =
            match EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, es_pkcs8.as_ref()) {
                Ok(k) => k,
                Err(e) => panic!("es256 load: {e}"),
            };
        let es_pub = es_kp.public_key().as_ref();
        let mut cose_es256 = Vec::new();
        encode_head(&mut cose_es256, 5, 5);
        encode_int(&mut cose_es256, 1);
        encode_int(&mut cose_es256, 2); // EC2
        encode_int(&mut cose_es256, 3);
        encode_int(&mut cose_es256, -7); // ES256
        encode_int(&mut cose_es256, -1);
        encode_int(&mut cose_es256, 1); // P-256
        encode_int(&mut cose_es256, -2);
        encode_bytes(&mut cose_es256, &es_pub[1..33]);
        encode_int(&mut cose_es256, -3);
        encode_bytes(&mut cose_es256, &es_pub[33..65]);

        let cdata_raw = br#"{"type":"webauthn.create","challenge":"unit","origin":"https://gw.corp.example:8443"}"#;
        let mut es_auth_data = Vec::new();
        es_auth_data
            .extend_from_slice(digest::digest(&digest::SHA256, b"gw.corp.example").as_ref());
        es_auth_data.push(0x45);
        es_auth_data.extend_from_slice(&0u32.to_be_bytes());
        es_auth_data.extend_from_slice(&aaguid);
        es_auth_data.extend_from_slice(&8u16.to_be_bytes());
        es_auth_data.extend_from_slice(b"es-cred1");
        es_auth_data.extend_from_slice(&cose_es256);
        let es_sig_msg = make_signed_payload(&es_auth_data, cdata_raw);
        let es_att_sig = match es_kp.sign(&rng, &es_sig_msg) {
            Ok(s) => s,
            Err(e) => panic!("es256 sign: {e}"),
        };

        // 1) Self-signed x5c[0] with matching id-fido-gen-ce-aaguid -> MUST be rejected!
        let self_es_tbs = TbsCertificate {
            version: ExplicitContextTag0(Version::V3),
            serial_number: IntegerAsn1::from_bytes_be_unsigned(vec![10]),
            signature: AlgorithmIdentifier::new_ecdsa_with_sha256(),
            issuer: Name::new_common_name("SelfSigned-Attacker-Token"),
            validity: Validity {
                not_before: not_before.clone(),
                not_after: not_after.clone(),
            },
            subject: Name::new_common_name("SelfSigned-Attacker-Token"),
            subject_public_key_info: SubjectPublicKeyInfo::new_ec_key(
                oids::secp256r1(),
                BitString::with_bytes(es_pub.to_vec()),
            ),
            extensions: ExplicitContextTag3(Extensions(vec![
                Extension::new_basic_constraints(false, None),
                fido_aaguid_ext.clone(),
            ])),
        };
        let self_es_tbs_der = picky_asn1_der::to_vec(&self_es_tbs)?;
        let self_es_sig = match es_kp.sign(&rng, &self_es_tbs_der) {
            Ok(s) => s,
            Err(e) => panic!("self es sign: {e}"),
        };
        let self_es_cert = Certificate {
            tbs_certificate: self_es_tbs,
            signature_algorithm: AlgorithmIdentifier::new_ecdsa_with_sha256(),
            signature_value: BitStringAsn1(BitString::with_bytes(self_es_sig.as_ref().to_vec())),
        };
        let self_es_der = picky_asn1_der::to_vec(&self_es_cert)?;
        let (_, self_att_obj) = build_packed_x5c(
            &cose_es256,
            -7,
            es_att_sig.as_ref(),
            &self_es_der,
            b"es-cred1",
            "gw.corp.example",
        );
        assert!(
            parse_and_verify_attestation_with_roots(
                &self_att_obj,
                cdata_raw,
                &[aaguid],
                std::slice::from_ref(&trusted_ca_der),
                true,
                Some(now),
            )
            .is_err(),
            "self-signed x5c[0] must NOT bypass allowed_aaguids"
        );

        // 2) ES256 x5c[0] signed by Trusted Root CA vs Untrusted Root CA vs Expired time
        let trusted_es_tbs = TbsCertificate {
            version: ExplicitContextTag0(Version::V3),
            serial_number: IntegerAsn1::from_bytes_be_unsigned(vec![11]),
            signature: AlgorithmIdentifier::new_ed25519(),
            issuer: Name::new_common_name("FIDO-Vendor-Root-CA"),
            validity: Validity {
                not_before: not_before.clone(),
                not_after: not_after.clone(),
            },
            subject: Name::new_common_name("YubiKey-ES256-Batch"),
            subject_public_key_info: SubjectPublicKeyInfo::new_ec_key(
                oids::secp256r1(),
                BitString::with_bytes(es_pub.to_vec()),
            ),
            extensions: ExplicitContextTag3(Extensions(vec![
                Extension::new_basic_constraints(false, None),
                fido_aaguid_ext.clone(),
            ])),
        };
        let trusted_es_tbs_der = picky_asn1_der::to_vec(&trusted_es_tbs)?;
        let trusted_es_cert = Certificate {
            tbs_certificate: trusted_es_tbs,
            signature_algorithm: AlgorithmIdentifier::new_ed25519(),
            signature_value: BitStringAsn1(BitString::with_bytes(
                trusted_ca_kp.sign(&trusted_es_tbs_der).as_ref().to_vec(),
            )),
        };
        let trusted_es_der = picky_asn1_der::to_vec(&trusted_es_cert)?;
        let (_, trusted_es_att_obj) = build_packed_x5c(
            &cose_es256,
            -7,
            es_att_sig.as_ref(),
            &trusted_es_der,
            b"es-cred1",
            "gw.corp.example",
        );
        // Untrusted root -> Err
        assert!(
            parse_and_verify_attestation_with_roots(
                &trusted_es_att_obj,
                cdata_raw,
                &[aaguid],
                std::slice::from_ref(&untrusted_ca_der),
                true,
                Some(now),
            )
            .is_err()
        );
        // Expired timestamp -> Err
        assert!(
            parse_and_verify_attestation_with_roots(
                &trusted_es_att_obj,
                cdata_raw,
                &[aaguid],
                std::slice::from_ref(&trusted_ca_der),
                true,
                Some(expired_now),
            )
            .is_err()
        );
        // Valid Trusted Root CA + in-range timestamp -> Ok!
        assert!(
            parse_and_verify_attestation_with_roots(
                &trusted_es_att_obj,
                cdata_raw,
                &[aaguid],
                std::slice::from_ref(&trusted_ca_der),
                true,
                Some(now),
            )
            .is_ok()
        );

        // 3) Post-quantum ML-DSA-65 (-49) packed x5c leaf signed by Trusted Root CA
        let pq_kp = match PqdsaKeyPair::generate(&ML_DSA_65_SIGNING) {
            Ok(k) => k,
            Err(e) => panic!("mldsa65 keygen: {e}"),
        };
        let mut cose_pq = Vec::new();
        encode_head(&mut cose_pq, 5, 3);
        encode_int(&mut cose_pq, 1);
        encode_int(&mut cose_pq, 7); // AKP
        encode_int(&mut cose_pq, 3);
        encode_int(&mut cose_pq, -49); // ML-DSA-65
        encode_int(&mut cose_pq, -1);
        encode_bytes(&mut cose_pq, pq_kp.public_key().as_ref());

        let trusted_pq_tbs = TbsCertificate {
            version: ExplicitContextTag0(Version::V3),
            serial_number: IntegerAsn1::from_bytes_be_unsigned(vec![12]),
            signature: AlgorithmIdentifier::new_ed25519(),
            issuer: Name::new_common_name("FIDO-Vendor-Root-CA"),
            validity: Validity {
                not_before,
                not_after,
            },
            subject: Name::new_common_name("CTAP23-MLDSA65-Token"),
            subject_public_key_info: SubjectPublicKeyInfo {
                algorithm: AlgorithmIdentifier::new_mldsa_65(),
                subject_public_key: PublicKey::Mldsa(
                    BitString::with_bytes(pq_kp.public_key().as_ref().to_vec()).into(),
                ),
            },
            extensions: ExplicitContextTag3(Extensions(vec![
                Extension::new_basic_constraints(false, None),
                fido_aaguid_ext,
            ])),
        };
        let trusted_pq_tbs_der = picky_asn1_der::to_vec(&trusted_pq_tbs)?;
        let trusted_pq_cert = Certificate {
            tbs_certificate: trusted_pq_tbs,
            signature_algorithm: AlgorithmIdentifier::new_ed25519(),
            signature_value: BitStringAsn1(BitString::with_bytes(
                trusted_ca_kp.sign(&trusted_pq_tbs_der).as_ref().to_vec(),
            )),
        };
        let trusted_pq_der = picky_asn1_der::to_vec(&trusted_pq_cert)?;

        let mut pq_unit_ad = Vec::new();
        pq_unit_ad.extend_from_slice(digest::digest(&digest::SHA256, b"gw.corp.example").as_ref());
        pq_unit_ad.push(0x45);
        pq_unit_ad.extend_from_slice(&0u32.to_be_bytes());
        pq_unit_ad.extend_from_slice(&aaguid);
        pq_unit_ad.extend_from_slice(&8u16.to_be_bytes());
        pq_unit_ad.extend_from_slice(b"pq-cred1");
        pq_unit_ad.extend_from_slice(&cose_pq);
        let pq_unit_msg = make_signed_payload(&pq_unit_ad, cdata_raw);
        let mut pq_unit_sig = vec![0u8; ML_DSA_65_SIGNING.signature_len()];
        let pq_unit_sig_len = match pq_kp.sign(&pq_unit_msg, &mut pq_unit_sig) {
            Ok(n) => n,
            Err(e) => panic!("mldsa65 unit sign: {e}"),
        };
        pq_unit_sig.truncate(pq_unit_sig_len);
        let (_, trusted_pq_unit_att) = build_packed_x5c(
            &cose_pq,
            -49,
            &pq_unit_sig,
            &trusted_pq_der,
            b"pq-cred1",
            "gw.corp.example",
        );
        // allow_ml_dsa65=false -> Err
        assert!(
            parse_and_verify_attestation_with_roots(
                &trusted_pq_unit_att,
                cdata_raw,
                &[aaguid],
                std::slice::from_ref(&trusted_ca_der),
                false,
                Some(now),
            )
            .is_err()
        );
        // allow_ml_dsa65=true -> Ok!
        assert!(
            parse_and_verify_attestation_with_roots(
                &trusted_pq_unit_att,
                cdata_raw,
                &[aaguid],
                std::slice::from_ref(&trusted_ca_der),
                true,
                Some(now),
            )
            .is_ok()
        );

        // 1b. Pre-auth fail-closed 503 when AgentRpcBackend cannot reach agent.sock
        let dir = tempfile::tempdir()?;
        let (auth_503, _) = AuthManager::initialize_with_bootstrap(None)?;
        let (sse_tx_503, _) = broadcast::channel(8);
        let mut st_503 = ApiServerState {
            backend: AgentRpcBackend::new(dir.path().join("nonexistent-agent.sock")),
            auth: auth_503,
            auth_store_path: None,
            rate_limiter: SubnetRateLimiter::new(60, 10),
            challenge_limiter: SubnetRateLimiter::new(60, 16),
            audit: AuditRing::new(16, 1, Zeroizing::new([0x11u8; 32]), None),
            pcap_ring: HeadersOnlyPcapRing::new(4096, 60),
            crypto_pan: None,
            slot_manager: SlotManager::new(dir.path()),
            ui_dist_dir: dir.path().to_path_buf(),
            bootstrap_token_file: None,
            dropped_events_total: 0,
            stream_registry: StreamRevocationRegistry::default(),
            sse_tx: sse_tx_503,
            dual_bind: DualBindListenerManager::default(),
            iface_rates: InterfaceRateTracker::new(),
        };
        let admin_ip = IpAddr::V4(Ipv4Addr::new(10, 99, 0, 50));
        for path in [
            "/api/v1/auth/login",
            "/api/v1/auth/webauthn/login",
            "/api/v1/auth/webauthn/challenge",
        ] {
            let resp = handle_http_request(
                &mut st_503,
                &HttpRequest {
                    method: "POST".to_owned(),
                    path: path.to_owned(),
                    headers: BTreeMap::new(),
                    body: b"{}".to_vec(),
                },
                admin_ip,
                now,
            );
            assert_eq!(
                resp.status, 503,
                "pre-auth {path} must fail-closed with 503 when agent.sock is unreachable"
            );
        }

        // 1c & 1e & end-to-end HTTP registration with trusted_attestation_roots + explicit expected_origins
        let (auth, boot_tok) = AuthManager::initialize_with_bootstrap(None)?;
        let ca = ManagementClientCa::generate("fw-p0-full-ca", now - 60, 86_400)?;
        let admin_cert = ca.issue_client_cert("admin", now - 60, 86_400)?;
        let admin_mtls = PresentedMtlsIdentity {
            common_name: Some("admin".to_owned()),
            x5t_s256: admin_cert.x5t_s256.clone(),
        };
        let signer = HybridKeyPair::generate()?;
        let mut hsm = InMemoryHsm::new();
        let mut orchestrator = PolicyOrchestrator::new(dir.path().join("orch"), SystemSlot::SlotA);
        let mut cfg = empty_test_config("gw-corp", "cl-corp");
        cfg.cluster_shared.management_auth.ctap23_mldsa65_enabled = true;
        cfg.cluster_shared
            .management_auth
            .web_portal
            .expected_origins = vec!["https://gw.corp.example:8443".to_owned()];
        cfg.cluster_shared
            .management_auth
            .web_portal
            .allowed_aaguids = vec![hex::encode(aaguid)];
        cfg.cluster_shared
            .management_auth
            .web_portal
            .trusted_attestation_roots = vec![trusted_ca_pem];
        let mut orch_exec = DummyExec;
        let _ =
            orchestrator.stage_commit_confirm(&cfg, None, None, 120, &[], &signer, &mut orch_exec);
        let _ = orchestrator.confirm_pending(&signer, &mut hsm, &mut orch_exec, false);
        let (sse_tx, _) = broadcast::channel(16);
        let mut st = ApiServerState {
            backend: InProcessBackend::new(
                Box::new(orchestrator),
                DummyExec,
                hsm,
                Box::new(signer),
                Some(Box::new(ca)),
            ),
            auth,
            auth_store_path: None,
            rate_limiter: SubnetRateLimiter::new(60, 2),
            challenge_limiter: SubnetRateLimiter::new(60, 16),
            audit: AuditRing::new(64, 1, Zeroizing::new([0x44u8; 32]), None),
            pcap_ring: HeadersOnlyPcapRing::new(4096, 60),
            crypto_pan: None,
            slot_manager: SlotManager::new(dir.path()),
            ui_dist_dir: dir.path().to_path_buf(),
            bootstrap_token_file: None,
            dropped_events_total: 0,
            stream_registry: StreamRevocationRegistry::default(),
            sse_tx,
            dual_bind: DualBindListenerManager::default(),
            iface_rates: InterfaceRateTracker::new(),
        };

        // Bootstrap & Login
        let boot_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/bootstrap".to_owned(),
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "token": boot_tok.as_str(),
                    "new_password": "Correct-Horse-Battery-Staple-2026!"
                }))?,
            },
            admin_ip,
            Some(&admin_mtls),
            now,
        );
        assert_eq!(boot_resp.status, 200);
        let boot_val: serde_json::Value = serde_json::from_slice(&boot_resp.body)?;
        let totp_raw = base32_decode(boot_val["totp_secret_base32"].as_str().unwrap_or(""))
            .unwrap_or_default();

        // Explicit expected_origins: Host: localhost:8443 -> 400; missing Host -> 400; Host: gw.corp.example:8443 -> 200
        let mut h_localhost = BTreeMap::new();
        h_localhost.insert("host".to_owned(), "localhost:8443".to_owned());
        h_localhost.insert("sec-fetch-site".to_owned(), "same-origin".to_owned());
        let resp_localhost = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/webauthn/challenge".to_owned(),
                headers: h_localhost,
                body: serde_json::to_vec(&serde_json::json!({"username": "admin"}))?,
            },
            admin_ip,
            Some(&admin_mtls),
            now,
        );
        assert_eq!(
            resp_localhost.status, 400,
            "built-in localhost must be excluded when expected_origins is explicitly configured"
        );

        let mut h_no_host = BTreeMap::new();
        h_no_host.insert("sec-fetch-site".to_owned(), "same-origin".to_owned());
        let resp_no_host = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/webauthn/challenge".to_owned(),
                headers: h_no_host,
                body: serde_json::to_vec(&serde_json::json!({"username": "admin"}))?,
            },
            admin_ip,
            Some(&admin_mtls),
            now,
        );
        assert_eq!(
            resp_no_host.status, 400,
            "missing Host header must be rejected when expected_origins is explicitly configured"
        );

        let mut h_corp = BTreeMap::new();
        h_corp.insert("host".to_owned(), "gw.corp.example:8443".to_owned());
        h_corp.insert(
            "origin".to_owned(),
            "https://gw.corp.example:8443".to_owned(),
        );
        h_corp.insert("sec-fetch-site".to_owned(), "same-origin".to_owned());
        let resp_corp_ok = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/webauthn/challenge".to_owned(),
                headers: h_corp.clone(),
                body: serde_json::to_vec(&serde_json::json!({"username": "admin"}))?,
            },
            admin_ip,
            Some(&admin_mtls),
            now,
        );
        assert_eq!(resp_corp_ok.status, 200);

        // Unauthenticated challenge with action_digest_hex -> 403
        let resp_unauth_stepup = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/webauthn/challenge".to_owned(),
                headers: h_corp.clone(),
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "admin",
                    "action_digest_hex": "deadbeef"
                }))?,
            },
            admin_ip,
            Some(&admin_mtls),
            now,
        );
        assert_eq!(resp_unauth_stepup.status, 403);

        // Login admin
        let login_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/login".to_owned(),
                headers: h_corp.clone(),
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "admin",
                    "password": "Correct-Horse-Battery-Staple-2026!",
                    "totp_code": compute_totp_code(&totp_raw, now),
                }))?,
            },
            admin_ip,
            Some(&admin_mtls),
            now,
        );
        assert_eq!(login_resp.status, 200);
        let cookie_hdr = login_resp
            .extra_headers
            .iter()
            .find(|(k, _)| k == "Set-Cookie")
            .map(|(_, v)| v.split(';').next().unwrap_or("").to_owned())
            .unwrap_or_default();
        let csrf = serde_json::from_slice::<serde_json::Value>(&login_resp.body)?["csrf_token"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        let mut h_auth = h_corp.clone();
        h_auth.insert("cookie".to_owned(), cookie_hdr);
        h_auth.insert("x-firewall-csrf".to_owned(), csrf);

        // Rate-limit on handle_webauthn_register: 2 bad current_password attempts -> 3rd returns 429!
        let brute_ip = IpAddr::V4(Ipv4Addr::new(10, 99, 0, 77));
        let bad_reg_body = serde_json::to_vec(&serde_json::json!({
            "attestation_object_b64": URL_SAFE_NO_PAD.encode(&trusted_pq_unit_att),
            "client_data_json_b64": URL_SAFE_NO_PAD.encode(cdata_raw),
            "current_password": "Wrong-Password-Attempt-123!",
            "totp_code": "000000"
        }))?;
        for _ in 0..2 {
            let r = handle_http_request_with_mtls_identity(
                &mut st,
                &HttpRequest {
                    method: "POST".to_owned(),
                    path: "/api/v1/auth/webauthn/register".to_owned(),
                    headers: h_auth.clone(),
                    body: bad_reg_body.clone(),
                },
                brute_ip,
                Some(&admin_mtls),
                now + 35,
            );
            assert_eq!(r.status, 403);
        }
        let r_429 = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/webauthn/register".to_owned(),
                headers: h_auth.clone(),
                body: bad_reg_body,
            },
            brute_ip,
            Some(&admin_mtls),
            now + 35,
        );
        assert_eq!(r_429.status, 429);

        // End-to-end HTTP registration with packed x5c ML-DSA-65 (-49) + trusted_attestation_roots -> 200 OK!
        let create_digest =
            hex::encode(digest::digest(&digest::SHA256, b"webauthn-create:admin").as_ref());
        let ch_http = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/webauthn/challenge".to_owned(),
                headers: h_auth.clone(),
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "admin",
                    "action_digest_hex": create_digest
                }))?,
            },
            admin_ip,
            Some(&admin_mtls),
            now + 40,
        );
        assert_eq!(ch_http.status, 200);
        let reg_ch = serde_json::from_slice::<serde_json::Value>(&ch_http.body)?["challenge"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        let reg_cdata = serde_json::json!({
            "type": "webauthn.create",
            "challenge": reg_ch,
            "origin": "https://gw.corp.example:8443",
            "crossOrigin": false
        })
        .to_string();
        let pq_http_msg = make_signed_payload(&pq_unit_ad, reg_cdata.as_bytes());
        let mut pq_http_sig = vec![0u8; ML_DSA_65_SIGNING.signature_len()];
        let pq_http_sig_len = match pq_kp.sign(&pq_http_msg, &mut pq_http_sig) {
            Ok(n) => n,
            Err(e) => panic!("mldsa65 http sign: {e}"),
        };
        pq_http_sig.truncate(pq_http_sig_len);
        let (_, pq_http_att) = build_packed_x5c(
            &cose_pq,
            -49,
            &pq_http_sig,
            &trusted_pq_der,
            b"pq-cred1",
            "gw.corp.example",
        );
        let reg_ok = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/webauthn/register".to_owned(),
                headers: h_auth,
                body: serde_json::to_vec(&serde_json::json!({
                    "attestation_object_b64": URL_SAFE_NO_PAD.encode(&pq_http_att),
                    "client_data_json_b64": URL_SAFE_NO_PAD.encode(reg_cdata.as_bytes()),
                    "current_password": "Correct-Horse-Battery-Staple-2026!",
                    "totp_code": compute_totp_code(&totp_raw, now + 40),
                }))?,
            },
            admin_ip,
            Some(&admin_mtls),
            now + 40,
        );
        assert_eq!(
            reg_ok.status,
            200,
            "packed x5c ML-DSA-65 registration failed: {}",
            String::from_utf8_lossy(&reg_ok.body)
        );

        // 1c. WebAuthn challenge pool isolation: 16 unauthenticated challenges across /64s in one IPv6 /48
        //     must NOT block authenticated Step-Up OR a legitimate pre-auth challenge from admin_ip!
        for sub in 0u16..16 {
            let ip6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xdead, sub, 0, 0, 0, 1));
            let _ = st
                .auth
                .issue_webauthn_challenge_ext("admin", None, Some(ip6), false, now + 50);
        }
        assert!(
            st.auth
                .issue_webauthn_challenge_ext(
                    "admin",
                    Some(create_digest),
                    Some(admin_ip),
                    true,
                    now + 50
                )
                .is_ok(),
            "authenticated Step-Up pool must stay isolated from pre-auth challenge flood"
        );
        assert!(
            st.auth
                .issue_webauthn_challenge_ext("admin", None, Some(admin_ip), false, now + 50)
                .is_ok(),
            "clean admin subnet must still obtain pre-auth login challenge under attacker /48 flood"
        );

        // 1d. SubnetRateLimiter bucket overflow must NOT globally lock out clean admin subnet!
        let mut rl = SubnetRateLimiter::new(60, 1);
        for i in 0usize..(MAX_RATE_LIMIT_BUCKETS + 10) {
            let b1 = ((i >> 8) & 0xFF) as u8;
            let b2 = (i & 0xFF) as u8;
            let ip = IpAddr::V4(Ipv4Addr::new(100, b1, b2, 1));
            rl.record_failure(ip, 5000);
        }
        assert!(
            !rl.is_blocked(IpAddr::V4(Ipv4Addr::new(172, 16, 99, 5)), 5000),
            "clean admin IP must NEVER be globally locked out on rate-limiter bucket overflow"
        );

        Ok(())
    }

    #[tokio::test]
    async fn p1_p2_diag_pcapng_ast_mtls_issue_cookie_dpop_ssf_push_and_runtime_status()
    -> Result<(), Box<dyn std::error::Error>> {
        use aws_lc_rs::signature::{
            ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _,
        };
        use firewall_agent::DataplaneExecutor;
        use firewall_config::P2EnforcementMode;
        use firewall_privileged::{
            DiagTelemetryDto, PrivilegedRuntimeStatusDto, PwruDropRecordDto,
        };

        struct RichDiagExecutor {
            pwru_drained: std::sync::atomic::AtomicBool,
            pcap_drained: std::sync::atomic::AtomicBool,
            full_payload_calls: Arc<std::sync::Mutex<Vec<(bool, u64)>>>,
            now_us: u64,
        }
        impl DataplaneExecutor for RichDiagExecutor {
            fn apply_policy(
                &mut self,
                _ir: &policy_ir::PolicyIr,
                _env: &firewall_netlink::NftCompileEnv,
            ) -> Result<(), firewall_agent::AgentError> {
                Ok(())
            }
            fn revoke_immediate(
                &mut self,
                _labels: &[policy_ir::CtRuleLabel],
            ) -> Result<usize, firewall_agent::AgentError> {
                Ok(0)
            }
            fn enforce_boot_lockdown(&mut self) -> Result<(), firewall_agent::AgentError> {
                Ok(())
            }
            fn drain_diag_telemetry(
                &mut self,
            ) -> Result<DiagTelemetryDto, firewall_agent::AgentError> {
                let first = !self
                    .pwru_drained
                    .swap(true, std::sync::atomic::Ordering::SeqCst);
                Ok(DiagTelemetryDto {
                    pwru_events: if first {
                        vec![PwruDropRecordDto {
                            tstamp_ns: 999,
                            location_ptr: 0x1234,
                            drop_reason: 42,
                        }]
                    } else {
                        vec![]
                    },
                    captured_frames: vec![],
                    xdp_pass_packets: 100,
                    xdp_drop_v4_packets: 3,
                    xdp_drop_v6_packets: 1,
                })
            }
            fn drain_pcap_frames(
                &mut self,
            ) -> Result<DiagTelemetryDto, firewall_agent::AgentError> {
                // Builds a valid IPv4 TCP/443 packet from 10.10.0.5 -> 93.184.216.34
                let mut pkt = vec![0u8; 40];
                pkt[0] = 0x45;
                pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
                pkt[9] = 6; // TCP
                pkt[12..16].copy_from_slice(&[10, 10, 0, 5]);
                pkt[16..20].copy_from_slice(&[93, 184, 216, 34]);
                pkt[20..22].copy_from_slice(&55555u16.to_be_bytes());
                pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
                pkt[32] = 0x50;
                let first = !self
                    .pcap_drained
                    .swap(true, std::sync::atomic::Ordering::SeqCst);
                Ok(DiagTelemetryDto {
                    pwru_events: vec![],
                    captured_frames: if first {
                        vec![(self.now_us, pkt)]
                    } else {
                        vec![]
                    },
                    xdp_pass_packets: 100,
                    xdp_drop_v4_packets: 3,
                    xdp_drop_v6_packets: 1,
                })
            }
            fn set_pcap_full_payload(
                &mut self,
                enabled: bool,
                ttl_secs: u64,
            ) -> Result<(), firewall_agent::AgentError> {
                if let Ok(mut g) = self.full_payload_calls.lock() {
                    g.push((enabled, ttl_secs));
                }
                Ok(())
            }
            fn get_runtime_status(
                &mut self,
            ) -> Result<PrivilegedRuntimeStatusDto, firewall_agent::AgentError> {
                Ok(PrivilegedRuntimeStatusDto {
                    bird_reachable: true,
                    bird_protocols: vec!["bgp_isp1 BGP up".to_owned()],
                    dai_bindings_v4_count: 5,
                    dns_snoop_ips_count: 2,
                    ips_nfq_active: true,
                    ips_nfq_queues: 4,
                    ..Default::default()
                })
            }
        }

        let dir = tempfile::tempdir()?;
        let now = firewall_agent::current_unix_sec().max(1_750_000_000);
        let rng = SystemRandom::new();
        let ssf_pkcs8 =
            Ed25519KeyPair::generate_pkcs8(&rng).map_err(|e| format!("ssf keygen: {e}"))?;
        let ssf_kp =
            Ed25519KeyPair::from_pkcs8(ssf_pkcs8.as_ref()).map_err(|e| format!("ssf load: {e}"))?;
        let ssf_pub_b64 =
            base64::engine::general_purpose::STANDARD.encode(ssf_kp.public_key().as_ref());

        let mut cfg = empty_test_config("fw-p12-1", "cl-p12");
        cfg.cluster_shared.management_auth.web_portal.port = 8443;
        cfg.cluster_shared.management_auth.web_portal.auth_profile =
            firewall_config::WebAuthProfile::StandardMfaRestrictedIp;
        cfg.cluster_shared.management_auth.web_portal.allowed_cidrs = vec!["10.0.0.0/24".parse()?];
        cfg.cluster_shared
            .management_auth
            .web_portal
            .expected_origins = vec!["https://firewall.local:8443".to_owned()];
        cfg.cluster_shared.management_auth.dpop_p2_mode = P2EnforcementMode::Required;
        cfg.cluster_shared.xdr_posture.enabled = true;
        cfg.cluster_shared.xdr_posture.ssf_stream_id_node_a = "stream-a".to_owned();
        cfg.cluster_shared.xdr_posture.ed25519_pubkey_b64 = ssf_pub_b64;

        let signer = HybridKeyPair::generate().map_err(|e| format!("hybrid keygen: {e:?}"))?;
        let mut hsm = InMemoryHsm::new();
        let mut orch = PolicyOrchestrator::new(dir.path().join("orch"), SystemSlot::SlotA);
        let full_calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut exec = RichDiagExecutor {
            pwru_drained: std::sync::atomic::AtomicBool::new(false),
            pcap_drained: std::sync::atomic::AtomicBool::new(false),
            full_payload_calls: Arc::clone(&full_calls),
            now_us: now.saturating_mul(1_000_000),
        };
        orch.stage_commit_confirm(&cfg, None, None, 120, &[], &signer, &mut exec)?;
        orch.confirm_pending(&signer, &mut hsm, &mut exec, false)?;

        let (auth, boot_token) = AuthManager::initialize_with_bootstrap(None)?;
        let client_ca = ManagementClientCa::generate("RustFW-Test-CA", now - 60, 86_400 * 365)
            .map_err(|e| format!("ca: {e:?}"))?;
        let backend = InProcessBackend::new(
            Box::new(orch),
            exec,
            hsm,
            Box::new(signer),
            Some(Box::new(client_ca)),
        );
        let (sse_tx, _) = broadcast::channel(16);
        let mut st = ApiServerState {
            backend,
            auth,
            auth_store_path: None,
            rate_limiter: SubnetRateLimiter::new(60, 10),
            challenge_limiter: SubnetRateLimiter::new(60, 16),
            audit: AuditRing::new(64, 1, Zeroizing::new([0x44u8; 32]), None),
            pcap_ring: HeadersOnlyPcapRing::new(65_536, 60),
            crypto_pan: None,
            slot_manager: SlotManager::new(dir.path()),
            ui_dist_dir: dir.path().join("ui"),
            bootstrap_token_file: None,
            dropped_events_total: 0,
            stream_registry: StreamRevocationRegistry::default(),
            sse_tx,
            dual_bind: DualBindListenerManager::default(),
            iface_rates: InterfaceRateTracker::new(),
        };
        let admin_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10));
        let boot_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/bootstrap".to_owned(),
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "token": boot_token.as_str(),
                    "new_password": "Correct-Horse-Battery-Staple-2026!"
                }))?,
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(boot_resp.status, 200);
        let boot_val: serde_json::Value = serde_json::from_slice(&boot_resp.body)?;
        let totp_raw = base32_decode(boot_val["totp_secret_base32"].as_str().unwrap_or(""))
            .unwrap_or_default();

        // Login returns dpop_mode == "required"
        let mut login_headers = BTreeMap::new();
        login_headers.insert("host".to_owned(), "firewall.local:8443".to_owned());
        login_headers.insert(
            "origin".to_owned(),
            "https://firewall.local:8443".to_owned(),
        );
        login_headers.insert("sec-fetch-site".to_owned(), "same-origin".to_owned());
        let login_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/login".to_owned(),
                headers: login_headers,
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "admin",
                    "password": "Correct-Horse-Battery-Staple-2026!",
                    "totp_code": compute_totp_code(&totp_raw, now),
                }))?,
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(login_resp.status, 200);
        let login_val: serde_json::Value = serde_json::from_slice(&login_resp.body)?;
        assert_eq!(login_val["dpop_mode"], serde_json::json!("required"));
        let csrf = login_val["csrf_token"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let cookie = login_resp
            .extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .and_then(|(_, v)| v.split(';').next())
            .unwrap_or_default()
            .to_owned();

        // Build ES256 DPoP keypair & helper bound to `csrf_token` (browser-accessible cookie-bound DPoP!)
        let ec_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|e| format!("ec keygen: {e}"))?;
        let ec_kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, ec_pkcs8.as_ref())
            .map_err(|e| format!("ec load: {e}"))?;
        let pub_uncomp = ec_kp.public_key().as_ref();
        assert_eq!(pub_uncomp.len(), 65);
        let jwk = serde_json::json!({
            "crv": "P-256",
            "kty": "EC",
            "x": URL_SAFE_NO_PAD.encode(&pub_uncomp[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&pub_uncomp[33..65]),
        });
        let mut jti_seq = 0u64;
        let mut make_dpop_headers =
            |method: &str, path: &str, token: &str| -> BTreeMap<String, String> {
                jti_seq += 1;
                let hdr_b64 = URL_SAFE_NO_PAD.encode(
                    serde_json::json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk})
                        .to_string()
                        .as_bytes(),
                );
                let ath = URL_SAFE_NO_PAD
                    .encode(digest::digest(&digest::SHA256, token.as_bytes()).as_ref());
                let pay_b64 = URL_SAFE_NO_PAD.encode(
                    serde_json::json!({
                        "htm": method,
                        "htu": format!("https://firewall.local:8443{path}"),
                        "jti": format!("jti-{jti_seq}"),
                        "iat": now,
                        "ath": ath,
                    })
                    .to_string()
                    .as_bytes(),
                );
                let signing = format!("{hdr_b64}.{pay_b64}");
                let sig = ec_kp
                    .sign(&rng, signing.as_bytes())
                    .unwrap_or_else(|e| panic!("dpop sign: {e}"));
                let dpop = format!("{signing}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()));
                let mut h = BTreeMap::new();
                h.insert("host".to_owned(), "firewall.local:8443".to_owned());
                h.insert(
                    "origin".to_owned(),
                    "https://firewall.local:8443".to_owned(),
                );
                h.insert("sec-fetch-site".to_owned(), "same-origin".to_owned());
                h.insert("cookie".to_owned(), cookie.clone());
                h.insert("x-firewall-csrf".to_owned(), csrf.clone());
                h.insert("authorization".to_owned(), format!("DPoP {token}"));
                h.insert("dpop".to_owned(), dpop);
                h
            };

        // 1. Cookie-bound DPoP with forged Authorization token MUST fail (401)!
        let bad_dpop_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/status".to_owned(),
                headers: make_dpop_headers("GET", "/api/v1/status", "forged-token-123"),
                body: vec![],
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(bad_dpop_resp.status, 401);

        // 2. Cookie-bound DPoP with `csrf_token` succeeds AND `GET /api/v1/runtime/status` returns live runtime data!
        let rt_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/runtime/status".to_owned(),
                headers: make_dpop_headers("GET", "/api/v1/runtime/status", &csrf),
                body: vec![],
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(
            rt_resp.status,
            200,
            "runtime status failed: {}",
            String::from_utf8_lossy(&rt_resp.body)
        );
        let rt_val: serde_json::Value = serde_json::from_slice(&rt_resp.body)?;
        assert_eq!(
            rt_val["dataplane"]["bird_reachable"],
            serde_json::json!(true)
        );
        assert_eq!(
            rt_val["dataplane"]["dai_bindings_v4_count"],
            serde_json::json!(5)
        );

        // 3. `GET /api/v1/diag/pcap/banner` drains ONLY PCAP (NOT pwru), then `GET /api/v1/diag/pwru` still gets event!
        let banner = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/diag/pcap/banner".to_owned(),
                headers: make_dpop_headers("GET", "/api/v1/diag/pcap/banner", &csrf),
                body: vec![],
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(banner.status, 200);

        let pwru = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/diag/pwru".to_owned(),
                headers: make_dpop_headers("GET", "/api/v1/diag/pwru", &csrf),
                body: vec![],
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(pwru.status, 200);
        let pwru_val: serde_json::Value = serde_json::from_slice(&pwru.body)?;
        assert_eq!(
            pwru_val["pwru_events"][0]["drop_reason"],
            serde_json::json!(42)
        );

        // 4. `GET /api/v1/diag/pcap/export` returns valid PCAPNG magic `0x0A0D0D0A`, and `POST /api/v1/diag/pcap/frames` evaluates `FilterAst`!
        let pcap_exp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/diag/pcap/export".to_owned(),
                headers: make_dpop_headers("GET", "/api/v1/diag/pcap/export", &csrf),
                body: vec![],
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(pcap_exp.status, 200);
        assert!(pcap_exp.body.len() >= 12);
        assert_eq!(&pcap_exp.body[0..4], &0x0A0D_0D0Au32.to_le_bytes());

        let ast_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/diag/pcap/frames".to_owned(),
                headers: make_dpop_headers("POST", "/api/v1/diag/pcap/frames", &csrf),
                body: serde_json::to_vec(&serde_json::json!({
                    "filter": { "op": "dst_port", "min": 443, "max": 443 },
                    "limit": 50
                }))?,
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(ast_resp.status, 200);
        let ast_val: serde_json::Value = serde_json::from_slice(&ast_resp.body)?;
        assert_eq!(ast_val["matched"], serde_json::json!(1));

        // 5. `POST /api/v1/auth/mtls/issue` issues client cert with PEM and marks `has_client_cert: true`!
        let mtls_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/mtls/issue".to_owned(),
                headers: make_dpop_headers("POST", "/api/v1/auth/mtls/issue", &csrf),
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "admin",
                    "ttl_days": 90
                }))?,
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(
            mtls_resp.status,
            200,
            "mtls issue failed: {}",
            String::from_utf8_lossy(&mtls_resp.body)
        );
        let mtls_val: serde_json::Value = serde_json::from_slice(&mtls_resp.body)?;
        assert!(
            mtls_val["cert_pem"]
                .as_str()
                .unwrap_or("")
                .contains("-----BEGIN CERTIFICATE-----")
        );
        assert!(
            mtls_val["private_key_pem"]
                .as_str()
                .unwrap_or("")
                .contains("-----BEGIN PRIVATE KEY-----")
        );
        let users_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/auth/users".to_owned(),
                headers: make_dpop_headers("GET", "/api/v1/auth/users", &csrf),
                body: vec![],
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(users_resp.status, 200);
        let users_val: serde_json::Value = serde_json::from_slice(&users_resp.body)?;
        assert_eq!(
            users_val["users"][0]["has_client_cert"],
            serde_json::json!(true)
        );

        // 5b. `GET /api/v1/status` exposes `slot_state` from agent + staging port change with `dual_port_during_commit_confirm: false`
        let status_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/status".to_owned(),
                headers: make_dpop_headers("GET", "/api/v1/status", &csrf),
                body: vec![],
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(status_resp.status, 200);
        let status_val: serde_json::Value = serde_json::from_slice(&status_resp.body)?;
        assert!(status_val["slot_state"].is_object());

        let mut single_port_cfg = cfg.clone();
        single_port_cfg
            .cluster_shared
            .management_auth
            .web_portal
            .port = 9443;
        single_port_cfg
            .cluster_shared
            .management_auth
            .dual_port_during_commit_confirm = false;
        let stage_single = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/stage".to_owned(),
                headers: make_dpop_headers("POST", "/api/v1/policy/stage", &csrf),
                body: serde_json::to_vec(&serde_json::json!({
                    "config": single_port_cfg,
                    "expected_base_rev_id": 1,
                    "confirm_ttl_secs": 60,
                }))?,
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(
            stage_single.status,
            200,
            "single-port stage failed: {}",
            String::from_utf8_lossy(&stage_single.body)
        );
        let pv = st
            .backend
            .fetch_policy_view()
            .await
            .map_err(|e| format!("{e:?}"))?;
        assert!(!pv.pending_dual_bind);
        assert_eq!(pv.pending_web_port, Some(9443));
        let rollback_single = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/rollback".to_owned(),
                headers: make_dpop_headers("POST", "/api/v1/policy/rollback", &csrf),
                body: b"{}".to_vec(),
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(rollback_single.status, 200);

        // 6. `POST /api/v1/ssf/events` (signed Ed25519 SET) immediately revokes active admin session!
        let set_hdr = URL_SAFE_NO_PAD.encode(b"{\"alg\":\"EdDSA\",\"typ\":\"secevent+jwt\"}");
        let set_pay = URL_SAFE_NO_PAD.encode(
            serde_json::json!({
                "jti": "ssf-evt-1",
                "iat": now,
                "exp": now + 300,
                "events": {
                    "https://schemas.openid.net/secevent/caep/event-type/session-revoked": {
                        "subject": { "sub": "admin" }
                    }
                }
            })
            .to_string()
            .as_bytes(),
        );
        let set_signing = format!("{set_hdr}.{set_pay}");
        let set_sig = ssf_kp.sign(set_signing.as_bytes());
        let set_jwt = format!("{set_signing}.{}", URL_SAFE_NO_PAD.encode(set_sig.as_ref()));
        let mut ssf_headers = BTreeMap::new();
        ssf_headers.insert("host".to_owned(), "firewall.local:8443".to_owned());
        let ssf_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/ssf/events".to_owned(),
                headers: ssf_headers,
                body: set_jwt.into_bytes(),
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(
            ssf_resp.status,
            202,
            "ssf push failed: {}",
            String::from_utf8_lossy(&ssf_resp.body)
        );
        let ssf_val: serde_json::Value = serde_json::from_slice(&ssf_resp.body)?;
        assert_eq!(ssf_val["sessions_killed"], serde_json::json!(1));

        // Subsequent request with old session cookie is immediately rejected (401)!
        let after_ssf = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/status".to_owned(),
                headers: make_dpop_headers("GET", "/api/v1/status", &csrf),
                body: vec![],
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(after_ssf.status, 401);
        Ok(())
    }

    #[test]
    fn policy_active_validate_draft_get_audit_rbac_and_simulate_extended()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let (auth, boot_token) = AuthManager::initialize_with_bootstrap(None)?;
        let signer = HybridKeyPair::generate()?;
        let hsm = InMemoryHsm::new();
        let orchestrator = PolicyOrchestrator::new(dir.path(), SystemSlot::SlotA);
        let backend = InProcessBackend::new(
            Box::new(orchestrator),
            DummyExec,
            hsm,
            Box::new(signer),
            None,
        );
        let (sse_tx, _) = tokio::sync::broadcast::channel(16);
        let mut st = ApiServerState {
            backend,
            auth,
            auth_store_path: None,
            rate_limiter: SubnetRateLimiter::new(60, 10),
            challenge_limiter: SubnetRateLimiter::new(60, 16),
            audit: AuditRing::new(64, 1, Zeroizing::new([0x55u8; 32]), None),
            pcap_ring: HeadersOnlyPcapRing::new(65_536, 60),
            crypto_pan: None,
            slot_manager: SlotManager::new(dir.path()),
            ui_dist_dir: dir.path().join("ui"),
            bootstrap_token_file: None,
            dropped_events_total: 0,
            stream_registry: StreamRevocationRegistry::default(),
            sse_tx,
            dual_bind: DualBindListenerManager::default(),
            iface_rates: InterfaceRateTracker::new(),
        };
        let now = 1_770_000_000u64;
        let admin_ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));

        let boot_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/bootstrap".to_owned(),
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "token": boot_token.as_str(),
                    "new_password": "Correct-Horse-Battery-Staple-2026!"
                }))?,
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(boot_resp.status, 200);
        let boot_val: serde_json::Value = serde_json::from_slice(&boot_resp.body)?;
        let totp_raw = base32_decode(boot_val["totp_secret_base32"].as_str().unwrap_or(""))
            .unwrap_or_default();

        let mut base_headers = BTreeMap::new();
        base_headers.insert("host".to_owned(), "localhost:8443".to_owned());
        base_headers.insert("origin".to_owned(), "https://localhost:8443".to_owned());
        base_headers.insert("sec-fetch-site".to_owned(), "same-origin".to_owned());

        let login_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/login".to_owned(),
                headers: base_headers.clone(),
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "admin",
                    "password": "Correct-Horse-Battery-Staple-2026!",
                    "totp_code": compute_totp_code(&totp_raw, now),
                }))?,
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(login_resp.status, 200);
        let login_val: serde_json::Value = serde_json::from_slice(&login_resp.body)?;
        let csrf = login_val["csrf_token"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let cookie = login_resp
            .extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .and_then(|(_, v)| v.split(';').next())
            .unwrap_or_default()
            .to_owned();

        let make_headers = |cookie_str: &str, csrf_str: &str| {
            let mut h = base_headers.clone();
            h.insert("cookie".to_owned(), cookie_str.to_owned());
            h.insert("x-firewall-csrf".to_owned(), csrf_str.to_owned());
            h
        };

        // 1. GET /api/v1/policy/active on fresh OOBE node (active_config == null)
        let active_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/policy/active".to_owned(),
                headers: make_headers(&cookie, &csrf),
                body: vec![],
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(active_resp.status, 200);
        let active_val: serde_json::Value = serde_json::from_slice(&active_resp.body)?;
        assert_eq!(active_val["active_revision"], serde_json::json!(0));
        assert_eq!(active_val["has_active_config"], serde_json::json!(false));

        // 2. POST /api/v1/policy/validate with a valid branch gateway config
        let mut valid_cfg = empty_test_config("gw-branch-1", "corp-main");
        valid_cfg
            .cluster_shared
            .management_auth
            .web_portal
            .auth_profile = firewall_config::WebAuthProfile::StandardMfaRestrictedIp;
        valid_cfg
            .cluster_shared
            .management_auth
            .zero_password_after_oobe = false;
        valid_cfg
            .cluster_shared
            .management_auth
            .web_portal
            .allowed_cidrs = vec!["127.0.0.0/8".parse()?, "10.0.0.0/8".parse()?];
        valid_cfg.cluster_shared.zones = vec![
            firewall_config::ZoneConfig {
                name: "wan".to_owned(),
                role: firewall_config::ZoneRole::External,
                default_intra_zone_deny: true,
                bogons_filter: firewall_config::BogonsFilterMode::Strict,
            },
            firewall_config::ZoneConfig {
                name: "lan".to_owned(),
                role: firewall_config::ZoneRole::Internal,
                default_intra_zone_deny: true,
                bogons_filter: firewall_config::BogonsFilterMode::None,
            },
        ];
        valid_cfg.node_local.interfaces = vec![
            firewall_config::InterfaceConfig {
                name: "wan0".to_owned(),
                kind: firewall_config::InterfaceKind::Physical,
                zone: Some("wan".to_owned()),
                node_addresses: vec!["198.51.100.2/24".parse()?],
                ..firewall_config::InterfaceConfig::default()
            },
            firewall_config::InterfaceConfig {
                name: "lan0".to_owned(),
                kind: firewall_config::InterfaceKind::Physical,
                zone: Some("lan".to_owned()),
                node_addresses: vec!["10.0.10.1/24".parse()?],
                ..firewall_config::InterfaceConfig::default()
            },
        ];
        valid_cfg.cluster_shared.rules = vec![firewall_config::RuleConfig {
            id: "allow_lan_dns".to_owned(),
            enabled: true,
            uid: None,
            chain: firewall_config::RuleChain::Forward,
            family: firewall_config::AddressFamily::Ipv4,
            ingress_zone: "lan".to_owned(),
            ingress_interface: None,
            egress_zone: "wan".to_owned(),
            egress_interface: None,
            nat_mode: firewall_config::NatMode::Routed,
            dnat_ref: None,
            source: firewall_config::EndpointMatch::Cidr("10.0.10.0/24".parse()?),
            destination: firewall_config::EndpointMatch::Any,
            destination_ipv6_suffix: None,
            prefix_from_interface: None,
            service_ref: None,
            protocol: Some(firewall_config::L4Proto::Udp),
            destination_ports: vec![firewall_config::PortRange::single(53)],
            syn_protection: firewall_config::SynProtectionConfig::default(),
            action: firewall_config::RuleAction::Allow,
            ips_profile: None,
            schedule_ref: None,
            revoke_mode: firewall_config::RevokeMode::Immediate,
            log_enabled: true,
        }];

        let val_ok = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/validate".to_owned(),
                headers: make_headers(&cookie, &csrf),
                body: serde_json::to_vec(&serde_json::json!({ "config": valid_cfg }))?,
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(val_ok.status, 200);
        let val_ok_json: serde_json::Value = serde_json::from_slice(&val_ok.body)?;
        assert_eq!(val_ok_json["valid"], serde_json::json!(true));
        assert_eq!(val_ok_json["summary"]["interfaces"], serde_json::json!(2));
        assert_eq!(val_ok_json["summary"]["rules"], serde_json::json!(1));

        // Invalid config (self-lockout CIDR) returns structured ValidationCode
        let mut bad_cfg = valid_cfg.clone();
        bad_cfg
            .cluster_shared
            .management_auth
            .web_portal
            .allowed_cidrs = vec!["10.99.0.0/24".parse()?];
        let val_bad = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/validate".to_owned(),
                headers: make_headers(&cookie, &csrf),
                body: serde_json::to_vec(&serde_json::json!({ "config": bad_cfg }))?,
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(val_bad.status, 200);
        let val_bad_json: serde_json::Value = serde_json::from_slice(&val_bad.body)?;
        assert_eq!(val_bad_json["valid"], serde_json::json!(false));
        assert_eq!(
            val_bad_json["errors"][0]["code"],
            serde_json::json!("ERR_SELF_LOCKOUT_CIDR")
        );

        // 3. Upsert & GET /api/v1/drafts/<id>
        let upsert_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/drafts".to_owned(),
                headers: make_headers(&cookie, &csrf),
                body: serde_json::to_vec(&serde_json::json!({
                    "draft_id": "d-ui-1",
                    "name": "Branch Init",
                    "base_rev_id": 0,
                    "config": valid_cfg,
                }))?,
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(upsert_resp.status, 200);
        let get_draft_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/drafts/d-ui-1".to_owned(),
                headers: make_headers(&cookie, &csrf),
                body: vec![],
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(get_draft_resp.status, 200);
        let draft_val: serde_json::Value = serde_json::from_slice(&get_draft_resp.body)?;
        assert_eq!(draft_val["draft_id"], serde_json::json!("d-ui-1"));
        assert_eq!(
            draft_val["config"]["node_local"]["node_id"],
            serde_json::json!("gw-branch-1")
        );

        let missing_draft = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/drafts/no-such-draft".to_owned(),
                headers: make_headers(&cookie, &csrf),
                body: vec![],
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(missing_draft.status, 404);

        // 4. Stage & Confirm valid_cfg, then test POST /api/v1/policy/simulate with UDP proto
        let stage_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/stage".to_owned(),
                headers: make_headers(&cookie, &csrf),
                body: serde_json::to_vec(&serde_json::json!({
                    "config": valid_cfg,
                    "expected_base_rev_id": 0,
                    "confirm_ttl_secs": 120,
                }))?,
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(stage_resp.status, 200);
        let confirm_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/confirm".to_owned(),
                headers: make_headers(&cookie, &csrf),
                body: b"{}".to_vec(),
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(confirm_resp.status, 200);

        let sim_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/simulate".to_owned(),
                headers: make_headers(&cookie, &csrf),
                body: serde_json::to_vec(&serde_json::json!({
                    "src_ip": "10.0.10.25",
                    "dst_ip": "1.1.1.1",
                    "proto": "udp",
                    "src_port": 51234,
                    "dst_port": 53,
                    "ingress_iface": "lan0",
                }))?,
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(sim_resp.status, 200);

        // 5. GET /api/v1/audit: Superadmin -> 200 with crc32c_valid, NetOps -> 403
        let audit_admin = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/audit".to_owned(),
                headers: make_headers(&cookie, &csrf),
                body: vec![],
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(audit_admin.status, 200);
        let audit_val: serde_json::Value = serde_json::from_slice(&audit_admin.body)?;
        assert_eq!(audit_val["crc32c_valid"], serde_json::json!(true));
        assert!(!audit_val["entries"].as_array().is_none_or(Vec::is_empty));

        // Provision a net_ops user and verify /api/v1/audit is 403
        let prov_netops = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/users".to_owned(),
                headers: make_headers(&cookie, &csrf),
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "netop1",
                    "role": "net_ops",
                    "password": "NetOps-Password-Long-Enough-2026!",
                    "enabled": true,
                }))?,
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(prov_netops.status, 200);
        let netops_val: serde_json::Value = serde_json::from_slice(&prov_netops.body)?;
        let netops_totp = base32_decode(netops_val["totp_secret_base32"].as_str().unwrap_or(""))
            .unwrap_or_default();
        let netops_login = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/login".to_owned(),
                headers: base_headers.clone(),
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "netop1",
                    "password": "NetOps-Password-Long-Enough-2026!",
                    "totp_code": compute_totp_code(&netops_totp, now),
                }))?,
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(netops_login.status, 200);
        let netops_csrf =
            serde_json::from_slice::<serde_json::Value>(&netops_login.body)?["csrf_token"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
        let netops_cookie = netops_login
            .extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .and_then(|(_, v)| v.split(';').next())
            .unwrap_or_default()
            .to_owned();
        let audit_netops = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/audit".to_owned(),
                headers: make_headers(&netops_cookie, &netops_csrf),
                body: vec![],
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(audit_netops.status, 403);

        // 6. New endpoints: DELETE /api/v1/drafts/{id}, mark_as_golden, GET /api/v1/revisions,
        // GET /api/v1/revisions/{id}, POST /api/v1/revisions/{id}/stage-restore,
        // POST /api/v1/policy/simulate (Before/After), POST /api/v1/diag/probe (Anti-SSRF),
        // GET /api/v1/diag/self-check, GET /api/v1/network/host-interfaces, POST /api/v1/logs/decisions
        let del_draft = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "DELETE".to_owned(),
                path: "/api/v1/drafts/d-ui-1".to_owned(),
                headers: make_headers(&cookie, &csrf),
                body: vec![],
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(del_draft.status, 200);
        let after_del = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/drafts/d-ui-1".to_owned(),
                headers: make_headers(&cookie, &csrf),
                body: vec![],
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(after_del.status, 404);

        // Stage rev 2 and confirm with mark_as_golden=true
        let mut cfg_v2 = valid_cfg.clone();
        cfg_v2
            .cluster_shared
            .rules
            .push(firewall_config::RuleConfig {
                id: "allow_lan_https".to_owned(),
                enabled: true,
                uid: None,
                chain: firewall_config::RuleChain::Forward,
                family: firewall_config::AddressFamily::Ipv4,
                ingress_zone: "lan".to_owned(),
                ingress_interface: None,
                egress_zone: "wan".to_owned(),
                egress_interface: None,
                nat_mode: firewall_config::NatMode::Routed,
                dnat_ref: None,
                source: firewall_config::EndpointMatch::Cidr("10.0.10.0/24".parse()?),
                destination: firewall_config::EndpointMatch::Any,
                destination_ipv6_suffix: None,
                prefix_from_interface: None,
                service_ref: None,
                protocol: Some(firewall_config::L4Proto::Tcp),
                destination_ports: vec![firewall_config::PortRange::single(443)],
                syn_protection: firewall_config::SynProtectionConfig::default(),
                action: firewall_config::RuleAction::Allow,
                ips_profile: None,
                schedule_ref: None,
                revoke_mode: firewall_config::RevokeMode::Immediate,
                log_enabled: true,
            });

        // Before/After simulation: TCP 443 to wan0 subnet is denied in active rev 1, allowed in candidate cfg_v2
        let sim_ba = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/simulate".to_owned(),
                headers: make_headers(&cookie, &csrf),
                body: serde_json::to_vec(&serde_json::json!({
                    "src_ip": "10.0.10.25",
                    "dst_ip": "198.51.100.100",
                    "proto": "tcp",
                    "src_port": 50000,
                    "dst_port": 443,
                    "ingress_iface": "lan0",
                    "candidate_config": cfg_v2,
                }))?,
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(sim_ba.status, 200);
        let sim_ba_json: serde_json::Value = serde_json::from_slice(&sim_ba.body)?;
        assert_eq!(sim_ba_json["compare_mode"], serde_json::json!(true));
        assert_eq!(sim_ba_json["verdict_changed"], serde_json::json!(true));

        let stage_v2 = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/stage".to_owned(),
                headers: make_headers(&cookie, &csrf),
                body: serde_json::to_vec(&serde_json::json!({
                    "config": cfg_v2,
                    "expected_base_rev_id": 1,
                    "confirm_ttl_secs": 120,
                }))?,
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(stage_v2.status, 200);
        let confirm_golden = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/confirm".to_owned(),
                headers: make_headers(&cookie, &csrf),
                body: serde_json::to_vec(&serde_json::json!({ "mark_as_golden": true }))?,
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(confirm_golden.status, 200);
        let cg_json: serde_json::Value = serde_json::from_slice(&confirm_golden.body)?;
        assert_eq!(cg_json["confirmed_revision"], serde_json::json!(2));
        assert_eq!(cg_json["marked_as_golden"], serde_json::json!(true));

        // GET /api/v1/revisions lists rev 2 (active + golden) and rev 1
        let revs_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/revisions".to_owned(),
                headers: make_headers(&cookie, &csrf),
                body: vec![],
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(revs_resp.status, 200);
        let revs_json: serde_json::Value = serde_json::from_slice(&revs_resp.body)?;
        assert_eq!(revs_json["active_rev_id"], serde_json::json!(2));
        assert_eq!(revs_json["golden_rev_id"], serde_json::json!(2));
        assert!(
            revs_json["revisions"]
                .as_array()
                .is_some_and(|arr| arr.len() >= 2)
        );

        // GET /api/v1/revisions/1 returns revision 1 config
        let rev1_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/revisions/1".to_owned(),
                headers: make_headers(&cookie, &csrf),
                body: vec![],
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(rev1_resp.status, 200);
        let rev1_json: serde_json::Value = serde_json::from_slice(&rev1_resp.body)?;
        assert_eq!(
            rev1_json["config"]["cluster_shared"]["rules"]
                .as_array()
                .map(Vec::len),
            Some(1)
        );

        // POST /api/v1/revisions/1/stage-restore stages rev 1 for Commit-Confirm
        let restore_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/revisions/1/stage-restore".to_owned(),
                headers: make_headers(&cookie, &csrf),
                body: serde_json::to_vec(&serde_json::json!({ "confirm_ttl_secs": 90 }))?,
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(restore_resp.status, 200);
        // Rollback staged restore so rev 2 remains active
        let rb_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/rollback".to_owned(),
                headers: make_headers(&cookie, &csrf),
                body: b"{}".to_vec(),
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(rb_resp.status, 200);

        // POST /api/v1/diag/probe blocks loopback / metadata via Anti-SSRF (403)
        let probe_ssrf = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/diag/probe".to_owned(),
                headers: make_headers(&cookie, &csrf),
                body: serde_json::to_vec(&serde_json::json!({
                    "kind": "tcping",
                    "host": "169.254.169.254",
                    "port": 80,
                    "timeout_ms": 500,
                }))?,
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(probe_ssrf.status, 403);

        // GET /api/v1/diag/self-check returns structured SelfCheckReport
        let sc_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/diag/self-check".to_owned(),
                headers: make_headers(&cookie, &csrf),
                body: vec![],
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(sc_resp.status, 200);
        let sc_json: serde_json::Value = serde_json::from_slice(&sc_resp.body)?;
        assert!(sc_json["checks"].as_array().is_some_and(|c| !c.is_empty()));

        // GET /api/v1/network/host-interfaces returns enriched sysfs + rtnetlink host NIC list
        let hi_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/network/host-interfaces".to_owned(),
                headers: make_headers(&cookie, &csrf),
                body: vec![],
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(hi_resp.status, 200);
        let hi_json: serde_json::Value = serde_json::from_slice(&hi_resp.body)?;
        let Some(hi_arr) = hi_json["interfaces"].as_array() else {
            panic!("expected interfaces array in host-interfaces response");
        };
        assert!(
            hi_arr
                .iter()
                .all(|item| item["link_kind"].is_string() && item["addresses"].is_array())
        );

        // GET /api/v1/runtime/status exposes dataplane_mode
        let rt_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/runtime/status".to_owned(),
                headers: make_headers(&cookie, &csrf),
                body: vec![],
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(rt_resp.status, 200);
        let rt_json: serde_json::Value = serde_json::from_slice(&rt_resp.body)?;
        assert_eq!(rt_json["dataplane_mode"], serde_json::json!("mock"));

        // POST /api/v1/policy/validate emits host_warnings when a physical NIC is missing on host
        let mut cfg_ghost = cfg_v2.clone();
        cfg_ghost
            .node_local
            .interfaces
            .push(firewall_config::InterfaceConfig {
                name: "ghostnic99".to_owned(),
                kind: firewall_config::InterfaceKind::Physical,
                ..Default::default()
            });
        let val_ghost = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/validate".to_owned(),
                headers: make_headers(&cookie, &csrf),
                body: serde_json::to_vec(&serde_json::json!({ "config": cfg_ghost }))?,
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(val_ghost.status, 200);
        let val_ghost_json: serde_json::Value = serde_json::from_slice(&val_ghost.body)?;
        assert_eq!(val_ghost_json["valid"], serde_json::json!(true));
        assert!(
            val_ghost_json["host_warnings"]
                .as_array()
                .is_some_and(|w| w.iter().any(|item| item["interface"] == "ghostnic99"))
        );

        // POST /api/v1/logs/decisions returns FilterAst-filtered live decisions
        let dec_resp = handle_http_request_with_mtls_identity(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/logs/decisions".to_owned(),
                headers: make_headers(&cookie, &csrf),
                body: serde_json::to_vec(&serde_json::json!({
                    "filter": { "op": "dst_port", "min": 443, "max": 443 },
                    "limit": 50,
                }))?,
            },
            admin_ip,
            None,
            now,
        );
        assert_eq!(dec_resp.status, 200);
        let dec_json: serde_json::Value = serde_json::from_slice(&dec_resp.body)?;
        assert!(dec_json["events"].is_array());

        // RFC 6238 Appendix B SHA-1 test vector (Google Authenticator compatibility):
        // secret = "12345678901234567890", t = 59 -> 8-digit 94287082 -> 6-digit 287082
        assert_eq!(
            crate::auth::compute_totp_code_sha1(b"12345678901234567890", 59),
            "287082"
        );
        assert!(verify_totp(b"12345678901234567890", "287082", 59));
        Ok(())
    }

    #[test]
    fn oobe_bootstrap_status_reflects_provisioning_and_persisted_store()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let token_path = dir.path().join("bootstrap.token");
        let auth_store = dir.path().join("auth_store.json");
        let (auth, boot_tok) = AuthManager::initialize_with_bootstrap(Some(&token_path))?;

        let make_state = |auth_mgr: AuthManager| -> Result<
            ApiServerState<InProcessBackend<DummyExec, InMemoryHsm>>,
            CryptoError,
        > {
            let (sse_tx, _) = broadcast::channel(8);
            let signer = HybridKeyPair::generate()?;
            let orchestrator = PolicyOrchestrator::new(dir.path(), SystemSlot::SlotA);
            Ok(ApiServerState {
                backend: InProcessBackend::new(
                    Box::new(orchestrator),
                    DummyExec,
                    InMemoryHsm::new(),
                    Box::new(signer),
                    None,
                ),
                auth: auth_mgr,
                auth_store_path: Some(auth_store.clone()),
                rate_limiter: SubnetRateLimiter::new(60, 3),
                challenge_limiter: SubnetRateLimiter::new(60, 16),
                audit: AuditRing::new(64, 1, Zeroizing::new([0x11u8; 32]), None),
                pcap_ring: HeadersOnlyPcapRing::new(4096, 60),
                crypto_pan: None,
                slot_manager: SlotManager::new(dir.path()),
                ui_dist_dir: dir.path().to_path_buf(),
                bootstrap_token_file: Some(token_path.clone()),
                dropped_events_total: 0,
                stream_registry: StreamRevocationRegistry::default(),
                sse_tx,
                dual_bind: DualBindListenerManager::default(),
                iface_rates: InterfaceRateTracker::new(),
            })
        };

        let mut st = make_state(auth)?;
        let admin_ip = IpAddr::V4(Ipv4Addr::new(10, 99, 0, 50));

        // 1. Fresh uninitialized node -> bootstrap_required == true
        let status_before = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/auth/bootstrap/status".to_owned(),
                headers: BTreeMap::new(),
                body: Vec::new(),
            },
            admin_ip,
            1000,
        );
        assert_eq!(status_before.status, 200);
        let before_json: serde_json::Value = serde_json::from_slice(&status_before.body)?;
        assert_eq!(before_json["bootstrap_required"], serde_json::json!(true));
        let wire_before = String::from_utf8_lossy(&status_before.to_http_bytes()).into_owned();
        assert!(wire_before.contains("Cache-Control: no-store"));

        // 2. Cross-site read is denied (403)
        let mut cross_headers = BTreeMap::new();
        cross_headers.insert("sec-fetch-site".to_owned(), "cross-site".to_owned());
        let cross_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/auth/bootstrap/status".to_owned(),
                headers: cross_headers,
                body: Vec::new(),
            },
            admin_ip,
            1000,
        );
        assert_eq!(cross_resp.status, 403);

        // 3. Complete OOBE bootstrap -> bootstrap_required becomes false
        let boot_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/bootstrap".to_owned(),
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "token": boot_tok.as_str(),
                    "new_password": "Correct-Horse-Battery-Staple-2026!"
                }))?,
            },
            admin_ip,
            1000,
        );
        assert_eq!(boot_resp.status, 200);
        assert!(auth_store.exists());

        let status_after = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/auth/bootstrap/status".to_owned(),
                headers: BTreeMap::new(),
                body: Vec::new(),
            },
            admin_ip,
            1001,
        );
        assert_eq!(status_after.status, 200);
        let after_json: serde_json::Value = serde_json::from_slice(&status_after.body)?;
        assert_eq!(after_json["bootstrap_required"], serde_json::json!(false));

        // 4. Restart with persisted auth_store.json -> bootstrap_required stays false
        let (mut reloaded_auth, _) = AuthManager::initialize_with_bootstrap(None)?;
        assert!(reloaded_auth.load_from_disk(&auth_store)?);
        let mut st_reloaded = make_state(reloaded_auth)?;
        let status_reloaded = handle_http_request(
            &mut st_reloaded,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/auth/bootstrap/status".to_owned(),
                headers: BTreeMap::new(),
                body: Vec::new(),
            },
            admin_ip,
            1002,
        );
        assert_eq!(status_reloaded.status, 200);
        let reloaded_json: serde_json::Value = serde_json::from_slice(&status_reloaded.body)?;
        assert_eq!(
            reloaded_json["bootstrap_required"],
            serde_json::json!(false)
        );

        Ok(())
    }

    #[test]
    fn webauthn_challenge_returns_allow_credentials_only_for_active_session()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let (auth, boot_tok) = AuthManager::initialize_with_bootstrap(None)?;
        let (sse_tx, _) = broadcast::channel(8);
        let signer = HybridKeyPair::generate()?;
        let orchestrator = PolicyOrchestrator::new(dir.path(), SystemSlot::SlotA);
        let mut st = ApiServerState {
            backend: InProcessBackend::new(
                Box::new(orchestrator),
                DummyExec,
                InMemoryHsm::new(),
                Box::new(signer),
                None,
            ),
            auth,
            auth_store_path: None,
            rate_limiter: SubnetRateLimiter::new(60, 10),
            challenge_limiter: SubnetRateLimiter::new(60, 16),
            audit: AuditRing::new(64, 1, Zeroizing::new([0x22u8; 32]), None),
            pcap_ring: HeadersOnlyPcapRing::new(4096, 60),
            crypto_pan: None,
            slot_manager: SlotManager::new(dir.path()),
            ui_dist_dir: dir.path().to_path_buf(),
            bootstrap_token_file: None,
            dropped_events_total: 0,
            stream_registry: StreamRevocationRegistry::default(),
            sse_tx,
            dual_bind: DualBindListenerManager::default(),
            iface_rates: InterfaceRateTracker::new(),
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
                    "new_password": "Correct-Horse-Battery-Staple-2026!"
                }))?,
            },
            admin_ip,
            1000,
        );
        assert_eq!(boot_resp.status, 200);
        let boot_json: serde_json::Value = serde_json::from_slice(&boot_resp.body)?;
        let totp_raw = base32_decode(boot_json["totp_secret_base32"].as_str().unwrap_or(""))
            .unwrap_or_default();
        let code = compute_totp_code(&totp_raw, 1000);

        let login_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/login".to_owned(),
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "admin",
                    "password": "Correct-Horse-Battery-Staple-2026!",
                    "totp_code": code
                }))?,
            },
            admin_ip,
            1000,
        );
        assert_eq!(login_resp.status, 200);
        let cookie_hdr = login_resp
            .extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .and_then(|(_, v)| v.split(';').next())
            .ok_or("missing Set-Cookie header")?
            .to_owned();

        if let Some(acc) = st.auth.accounts.get_mut("admin") {
            acc.webauthn_credentials
                .push(crate::auth::WebAuthnCredential {
                    credential_id_b64: "dGVzdC1jcmVkLWlkLTE".to_owned(),
                    algorithm: crate::auth::WebAuthnAlgorithm::Es256,
                    public_key_bytes: vec![0x04; 65],
                    aaguid: [0u8; 16],
                    sign_count: 1,
                });
        }

        // 1. Pre-auth request without session cookie -> empty allow_credentials (no user enumeration)
        let preauth_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/webauthn/challenge".to_owned(),
                headers: BTreeMap::from([("host".to_owned(), "localhost:8443".to_owned())]),
                body: serde_json::to_vec(&serde_json::json!({ "username": "admin" }))?,
            },
            admin_ip,
            1001,
        );
        assert_eq!(preauth_resp.status, 200);
        let preauth_json: serde_json::Value = serde_json::from_slice(&preauth_resp.body)?;
        assert_eq!(preauth_json["allow_credentials"], serde_json::json!([]));

        // 2. Authenticated session request -> returns registered credential_id_b64 list
        let auth_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/webauthn/challenge".to_owned(),
                headers: BTreeMap::from([
                    ("host".to_owned(), "localhost:8443".to_owned()),
                    ("cookie".to_owned(), cookie_hdr),
                ]),
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "admin",
                    "action_digest_hex": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                }))?,
            },
            admin_ip,
            1002,
        );
        assert_eq!(auth_resp.status, 200);
        let auth_json: serde_json::Value = serde_json::from_slice(&auth_resp.body)?;
        assert_eq!(
            auth_json["allow_credentials"],
            serde_json::json!(["dGVzdC1jcmVkLWlkLTE"])
        );
        Ok(())
    }

    fn build_test_tls_sni_eth_frame(sni: &str) -> Vec<u8> {
        let host = sni.as_bytes();
        let host_len = u16::try_from(host.len()).unwrap_or(0);
        let sni_list_len = 3u16 + host_len;
        let sni_ext_len = 2u16 + sni_list_len;
        let mut exts = Vec::new();
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&sni_ext_len.to_be_bytes());
        exts.extend_from_slice(&sni_list_len.to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&host_len.to_be_bytes());
        exts.extend_from_slice(host);

        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&[0x03, 0x03]);
        ch_body.extend_from_slice(&[0x42u8; 32]);
        ch_body.push(0x00); // session_id_len
        ch_body.extend_from_slice(&2u16.to_be_bytes());
        ch_body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        ch_body.extend_from_slice(&[0x01, 0x00]); // compression
        ch_body.extend_from_slice(&u16::try_from(exts.len()).unwrap_or(0).to_be_bytes());
        ch_body.extend_from_slice(&exts);

        let mut hs = Vec::with_capacity(4 + ch_body.len());
        let ch_len = ch_body.len();
        hs.push(0x01);
        hs.push(((ch_len >> 16) & 0xff) as u8);
        hs.push(((ch_len >> 8) & 0xff) as u8);
        hs.push((ch_len & 0xff) as u8);
        hs.extend_from_slice(&ch_body);

        let mut tls_rec = Vec::with_capacity(5 + hs.len());
        tls_rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        tls_rec.extend_from_slice(&u16::try_from(hs.len()).unwrap_or(0).to_be_bytes());
        tls_rec.extend_from_slice(&hs);

        let ip_total_len = u16::try_from(20 + 20 + tls_rec.len()).unwrap_or(40);
        let mut frame = Vec::with_capacity(14 + usize::from(ip_total_len));
        // Ethernet header
        frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        frame.extend_from_slice(&[0x08, 0x00]);
        // IPv4 header
        frame.extend_from_slice(&[0x45, 0x00]);
        frame.extend_from_slice(&ip_total_len.to_be_bytes());
        frame.extend_from_slice(&[0x00, 0x01, 0x40, 0x00, 64, 6, 0x00, 0x00]);
        frame.extend_from_slice(&[10, 0, 10, 25]);
        frame.extend_from_slice(&[198, 51, 100, 100]);
        // TCP header
        frame.extend_from_slice(&54321u16.to_be_bytes());
        frame.extend_from_slice(&443u16.to_be_bytes());
        frame.extend_from_slice(&1u32.to_be_bytes());
        frame.extend_from_slice(&0u32.to_be_bytes());
        frame.extend_from_slice(&[0x50, 0x18, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00]);
        frame.extend_from_slice(&tls_rec);
        frame
    }

    #[test]
    fn stage3_four_eyes_reject_mark_golden_unrevoke_bundle_audit_and_pcap_sni()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        // Seed a historical audit log from boot epoch 1 on disk
        let hist_path = dir.path().join("audit-epoch-00000001.jsonl");
        let mut hist_ring = AuditRing::new(16, 1, Zeroizing::new([0x11u8; 32]), Some(hist_path));
        hist_ring.append_event(
            900_000,
            0,
            "historical_boot_event",
            "system",
            &serde_json::json!({ "prev_boot": 1 }),
        )?;

        let (auth, boot_tok) = AuthManager::initialize_with_bootstrap(None)?;
        let (sse_tx, _) = broadcast::channel(16);
        let signer = HybridKeyPair::generate()?;
        let orchestrator = PolicyOrchestrator::new(dir.path(), SystemSlot::SlotA);
        let cur_key = Zeroizing::new([0x33u8; 32]);
        let mut audit = AuditRing::new(128, 2, cur_key.clone(), None);
        let loaded_hist = audit.load_historical_dir(dir.path(), 2);
        assert_eq!(loaded_hist, 1);

        let mut st = ApiServerState {
            backend: InProcessBackend::new(
                Box::new(orchestrator),
                DummyExec,
                InMemoryHsm::new(),
                Box::new(signer),
                None,
            ),
            auth,
            auth_store_path: None,
            rate_limiter: SubnetRateLimiter::new(60, 50),
            challenge_limiter: SubnetRateLimiter::new(60, 50),
            audit,
            pcap_ring: HeadersOnlyPcapRing::new(1024 * 1024, 600),
            crypto_pan: None,
            slot_manager: SlotManager::new(dir.path()),
            ui_dist_dir: dir.path().to_path_buf(),
            bootstrap_token_file: None,
            dropped_events_total: 0,
            stream_registry: StreamRevocationRegistry::default(),
            sse_tx,
            dual_bind: DualBindListenerManager::default(),
            iface_rates: InterfaceRateTracker::new(),
        };

        let admin_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 10, 5));
        let now = 2000u64;
        let boot_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/bootstrap".to_owned(),
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "token": boot_tok.as_str(),
                    "new_password": "Stage3-Strong-Password-2026!"
                }))?,
            },
            admin_ip,
            now,
        );
        assert_eq!(boot_resp.status, 200);
        let boot_json: serde_json::Value = serde_json::from_slice(&boot_resp.body)?;
        let totp_raw = base32_decode(boot_json["totp_secret_base32"].as_str().unwrap_or(""))
            .unwrap_or_default();
        let code = compute_totp_code(&totp_raw, now);
        let login_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/login".to_owned(),
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "admin",
                    "password": "Stage3-Strong-Password-2026!",
                    "totp_code": code
                }))?,
            },
            admin_ip,
            now,
        );
        assert_eq!(login_resp.status, 200);
        let login_json: serde_json::Value = serde_json::from_slice(&login_resp.body)?;
        let csrf = login_json["csrf_token"]
            .as_str()
            .ok_or("missing csrf")?
            .to_owned();
        let cookie = login_resp
            .extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .and_then(|(_, v)| v.split(';').next())
            .ok_or("missing Set-Cookie")?
            .to_owned();
        let make_hdrs = || {
            BTreeMap::from([
                ("cookie".to_owned(), cookie.clone()),
                ("x-firewall-csrf".to_owned(), csrf.clone()),
                ("origin".to_owned(), "https://firewall.local".to_owned()),
                ("host".to_owned(), "firewall.local".to_owned()),
                ("sec-fetch-site".to_owned(), "same-origin".to_owned()),
            ])
        };

        let mut cfg1 = empty_test_config("gw-stage3", "corp-s3");
        cfg1.cluster_shared.management_auth.web_portal.auth_profile =
            firewall_config::WebAuthProfile::StandardMfaRestrictedIp;
        cfg1.cluster_shared.management_auth.zero_password_after_oobe = false;
        cfg1.cluster_shared.management_auth.web_portal.allowed_cidrs = vec!["10.0.0.0/8".parse()?];
        cfg1.cluster_shared.zones = vec![
            firewall_config::ZoneConfig {
                name: "wan".to_owned(),
                role: firewall_config::ZoneRole::External,
                default_intra_zone_deny: true,
                bogons_filter: firewall_config::BogonsFilterMode::Strict,
            },
            firewall_config::ZoneConfig {
                name: "lan".to_owned(),
                role: firewall_config::ZoneRole::Internal,
                default_intra_zone_deny: true,
                bogons_filter: firewall_config::BogonsFilterMode::None,
            },
        ];
        cfg1.node_local.interfaces = vec![
            firewall_config::InterfaceConfig {
                name: "wan0".to_owned(),
                kind: firewall_config::InterfaceKind::Physical,
                zone: Some("wan".to_owned()),
                node_addresses: vec!["198.51.100.2/24".parse()?],
                ..firewall_config::InterfaceConfig::default()
            },
            firewall_config::InterfaceConfig {
                name: "lan0".to_owned(),
                kind: firewall_config::InterfaceKind::Physical,
                zone: Some("lan".to_owned()),
                node_addresses: vec!["10.0.10.1/24".parse()?],
                ..firewall_config::InterfaceConfig::default()
            },
        ];

        // 1. Stage + Confirm Rev #1 (initial golden) and Rev #2, then mark Rev #1 as Golden explicitly
        let st1 = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/stage".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({ "config": cfg1 }))?,
            },
            admin_ip,
            now + 1,
        );
        assert_eq!(st1.status, 200);
        let cf1 = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/confirm".to_owned(),
                headers: make_hdrs(),
                body: b"{}".to_vec(),
            },
            admin_ip,
            now + 2,
        );
        assert_eq!(cf1.status, 200);

        let mut cfg2 = cfg1.clone();
        cfg2.node_local.hostname = "gw-stage3-rev2.internal".to_owned();
        let st2 = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/stage".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({
                    "config": cfg2,
                    "expected_base_rev_id": 1
                }))?,
            },
            admin_ip,
            now + 3,
        );
        assert_eq!(st2.status, 200);
        let cf2 = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/confirm".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({ "mark_as_golden": true }))?,
            },
            admin_ip,
            now + 4,
        );
        assert_eq!(cf2.status, 200);

        let mg = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/revisions/1/mark-golden".to_owned(),
                headers: make_hdrs(),
                body: b"{}".to_vec(),
            },
            admin_ip,
            now + 5,
        );
        assert_eq!(mg.status, 200);
        let revs = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/revisions".to_owned(),
                headers: make_hdrs(),
                body: vec![],
            },
            admin_ip,
            now + 6,
        );
        assert_eq!(revs.status, 200);
        let revs_json: serde_json::Value = serde_json::from_slice(&revs.body)?;
        assert_eq!(revs_json["golden_rev_id"], serde_json::json!(1));

        // 2. MultiDraftStore Four-Eyes Propose + Reject unfreezes draft
        let up = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/drafts".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({
                    "draft_id": "d-fe-reject",
                    "name": "Rejectable Draft",
                    "base_rev_id": 2,
                    "config": cfg2
                }))?,
            },
            admin_ip,
            now + 7,
        );
        assert_eq!(up.status, 200);
        let pr = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/drafts/propose".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({
                    "draft_id": "d-fe-reject",
                    "confirm_ttl_secs": 120
                }))?,
            },
            admin_ip,
            now + 8,
        );
        assert_eq!(pr.status, 200);
        let pr_json: serde_json::Value = serde_json::from_slice(&pr.body)?;
        let prop_id = pr_json["proposal_id"]
            .as_str()
            .ok_or("missing proposal_id")?
            .to_owned();
        let rj = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/drafts/reject".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({
                    "proposal_id": prop_id,
                    "reason": "superseded by change request"
                }))?,
            },
            admin_ip,
            now + 9,
        );
        assert_eq!(rj.status, 200);
        let rj_json: serde_json::Value = serde_json::from_slice(&rj.body)?;
        assert!(
            rj_json["invalidated_reason"]
                .as_str()
                .is_some_and(|s| s.contains("superseded"))
        );
        // Draft must now be unfrozen and deletable
        let del_d = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "DELETE".to_owned(),
                path: "/api/v1/drafts/d-fe-reject".to_owned(),
                headers: make_hdrs(),
                body: vec![],
            },
            admin_ip,
            now + 10,
        );
        assert_eq!(del_d.status, 200);

        // 3. Full RevocationOverlayV1 revoke (CIDR + TTL, cert_x5t_s256, key_id) + unrevoke
        let rev_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/revoke".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({
                    "cidr": { "cidr": "203.0.113.77/32", "reason": "c2-host", "expires_at_unix": now + 3600 },
                    "cert_x5t_s256": "deadbeef_x5t_thumbprint",
                    "key_id": "SHA256:test-ssh-key-id"
                }))?,
            },
            admin_ip,
            now + 11,
        );
        assert_eq!(rev_resp.status, 200);

        let act1 = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/policy/active".to_owned(),
                headers: make_hdrs(),
                body: vec![],
            },
            admin_ip,
            now + 12,
        );
        assert_eq!(act1.status, 200);
        let act1_json: serde_json::Value = serde_json::from_slice(&act1.body)?;
        assert_eq!(
            act1_json["revocation_overlay"]["revoked_cert_x5t_s256"],
            serde_json::json!(["deadbeef_x5t_thumbprint"])
        );
        assert_eq!(
            act1_json["revocation_overlay"]["revoked_key_ids"],
            serde_json::json!(["SHA256:test-ssh-key-id"])
        );

        let unrev = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/unrevoke".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({
                    "cidr": "203.0.113.77/32",
                    "cert_x5t_s256": "deadbeef_x5t_thumbprint",
                    "key_id": "SHA256:test-ssh-key-id"
                }))?,
            },
            admin_ip,
            now + 13,
        );
        assert_eq!(unrev.status, 200);
        let unrev_json: serde_json::Value = serde_json::from_slice(&unrev.body)?;
        assert_eq!(unrev_json["removed"], serde_json::json!(true));

        let act2 = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/policy/active".to_owned(),
                headers: make_hdrs(),
                body: vec![],
            },
            admin_ip,
            now + 14,
        );
        let act2_json: serde_json::Value = serde_json::from_slice(&act2.body)?;
        assert_eq!(
            act2_json["revocation_overlay"]["revoked_cidrs"],
            serde_json::json!([])
        );
        assert_eq!(
            act2_json["revocation_overlay"]["revoked_cert_x5t_s256"],
            serde_json::json!([])
        );
        assert_eq!(
            act2_json["revocation_overlay"]["revoked_key_ids"],
            serde_json::json!([])
        );

        // 4. Enriched GET /api/v1/diag/bundle manifest paths
        let bnd = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/diag/bundle".to_owned(),
                headers: make_hdrs(),
                body: vec![],
            },
            admin_ip,
            now + 15,
        );
        assert_eq!(bnd.status, 200);
        let bnd_json: serde_json::Value = serde_json::from_slice(&bnd.body)?;
        let paths: Vec<&str> = bnd_json["manifest"]["files"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|f| f["path"].as_str())
            .collect();
        for expected in [
            "status.json",
            "active_policy.json",
            "revocation_overlay.json",
            "revisions.json",
            "runtime_status.json",
            "self_check.json",
            "pcap_banner.json",
            "audit_recent.json",
        ] {
            assert!(paths.contains(&expected), "missing bundle file {expected}");
        }

        // 5. Audit trail contains historical boot epoch + new mutating events, and active chain stays valid
        assert!(st.audit.verify_ring_chain(&cur_key).is_ok());
        let aud = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/audit".to_owned(),
                headers: make_hdrs(),
                body: vec![],
            },
            admin_ip,
            now + 16,
        );
        assert_eq!(aud.status, 200);
        let aud_json: serde_json::Value = serde_json::from_slice(&aud.body)?;
        assert_eq!(aud_json["historical_loaded"], serde_json::json!(1));
        let kinds: Vec<&str> = aud_json["entries"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|e| e["event_kind"].as_str())
            .collect();
        for ev_kind in [
            "historical_boot_event",
            "policy_staged",
            "policy_confirmed",
            "revision_marked_golden",
            "draft_four_eyes_rejected",
            "emergency_revoke_applied",
            "emergency_revoke_removed",
        ] {
            assert!(kinds.contains(&ev_kind), "missing audit event {ev_kind}");
        }

        // 6. PCAP TLS ClientHello SNI extraction & FilterAst::SniSuffix
        st.pcap_ring.enable_full_payload_capture(
            firewall_diag::FullPayloadCaptureGrant {
                incident_reason: "INC-STAGE3-SNI".to_owned(),
                fido2_step_up_verified: true,
                authorized_by: "admin".to_owned(),
                ttl_secs: 300,
                max_bytes: 1024 * 1024,
            },
            now + 17,
        )?;
        let tls_frame = build_test_tls_sni_eth_frame("api.corp.example");
        st.pcap_ring.push_frame(&tls_frame, now + 18)?;

        let pcap_q = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/diag/pcap/frames".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({
                    "filter": { "op": "sni_suffix", "suffix": "corp.example" },
                    "limit": 10
                }))?,
            },
            admin_ip,
            now + 19,
        );
        assert_eq!(pcap_q.status, 200);
        let pcap_json: serde_json::Value = serde_json::from_slice(&pcap_q.body)?;
        assert_eq!(pcap_json["matched"], serde_json::json!(1));
        assert_eq!(
            pcap_json["frames"][0]["sni"],
            serde_json::json!("api.corp.example")
        );

        Ok(())
    }

    #[test]
    fn stage4_webauthn_credentials_list_delete_and_client_ca_pem()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let now = 2000u64;
        let ca = ManagementClientCa::generate("Stage4-Test-CA", now - 60, 86_400 * 365)?;
        let (auth, boot_tok) = AuthManager::initialize_with_bootstrap(None)?;
        let (sse_tx, _) = broadcast::channel(16);
        let signer = HybridKeyPair::generate()?;
        let orchestrator = PolicyOrchestrator::new(dir.path(), SystemSlot::SlotA);
        let audit = AuditRing::new(64, 1, Zeroizing::new([0x44u8; 32]), None);

        let mut st = ApiServerState {
            backend: InProcessBackend::new(
                Box::new(orchestrator),
                DummyExec,
                InMemoryHsm::new(),
                Box::new(signer),
                Some(Box::new(ca)),
            ),
            auth,
            auth_store_path: None,
            rate_limiter: SubnetRateLimiter::new(60, 50),
            challenge_limiter: SubnetRateLimiter::new(60, 50),
            audit,
            pcap_ring: HeadersOnlyPcapRing::new(1024 * 1024, 600),
            crypto_pan: None,
            slot_manager: SlotManager::new(dir.path()),
            ui_dist_dir: dir.path().to_path_buf(),
            bootstrap_token_file: None,
            dropped_events_total: 0,
            stream_registry: StreamRevocationRegistry::default(),
            sse_tx,
            dual_bind: DualBindListenerManager::default(),
            iface_rates: InterfaceRateTracker::new(),
        };

        let admin_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 10, 5));
        let boot_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/bootstrap".to_owned(),
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "token": boot_tok.as_str(),
                    "new_password": "Stage4-Strong-Password-2026!"
                }))?,
            },
            admin_ip,
            now,
        );
        assert_eq!(boot_resp.status, 200);
        let boot_json: serde_json::Value = serde_json::from_slice(&boot_resp.body)?;
        let totp_raw = base32_decode(boot_json["totp_secret_base32"].as_str().unwrap_or(""))
            .unwrap_or_default();
        let login_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/login".to_owned(),
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "admin",
                    "password": "Stage4-Strong-Password-2026!",
                    "totp_code": compute_totp_code(&totp_raw, now)
                }))?,
            },
            admin_ip,
            now,
        );
        assert_eq!(login_resp.status, 200);
        let login_json: serde_json::Value = serde_json::from_slice(&login_resp.body)?;
        let csrf = login_json["csrf_token"]
            .as_str()
            .ok_or("missing csrf")?
            .to_owned();
        let cookie = login_resp
            .extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .and_then(|(_, v)| v.split(';').next())
            .ok_or("missing Set-Cookie")?
            .to_owned();
        let make_hdrs = || {
            BTreeMap::from([
                ("cookie".to_owned(), cookie.clone()),
                ("x-firewall-csrf".to_owned(), csrf.clone()),
                ("origin".to_owned(), "https://firewall.local".to_owned()),
                ("host".to_owned(), "firewall.local".to_owned()),
                ("sec-fetch-site".to_owned(), "same-origin".to_owned()),
            ])
        };

        // Seed a WebAuthn credential on admin
        if let Some(acc) = st.auth.accounts.get_mut("admin") {
            acc.webauthn_credentials.push(WebAuthnCredential {
                credential_id_b64: "cred-stage4-key1".to_owned(),
                algorithm: WebAuthnAlgorithm::Es256,
                public_key_bytes: vec![0x04; 65],
                aaguid: [0xaa; 16],
                sign_count: 7,
            });
        }

        // 1. GET /api/v1/auth/mtls/ca.pem returns PEM & SHA-256 fingerprint
        let ca_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/auth/mtls/ca.pem".to_owned(),
                headers: make_hdrs(),
                body: vec![],
            },
            admin_ip,
            now + 1,
        );
        assert_eq!(ca_resp.status, 200);
        let ca_json: serde_json::Value = serde_json::from_slice(&ca_resp.body)?;
        assert!(
            ca_json["ca_cert_pem"]
                .as_str()
                .is_some_and(|p| p.contains("-----BEGIN CERTIFICATE-----"))
        );
        assert_eq!(
            ca_json["sha256_fingerprint_hex"].as_str().map(str::len),
            Some(64)
        );

        // 2. GET /api/v1/auth/webauthn/credentials lists the seeded key
        let list_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/auth/webauthn/credentials".to_owned(),
                headers: make_hdrs(),
                body: vec![],
            },
            admin_ip,
            now + 2,
        );
        assert_eq!(list_resp.status, 200);
        let list_json: serde_json::Value = serde_json::from_slice(&list_resp.body)?;
        assert_eq!(
            list_json["self_credentials"][0]["credential_id_b64"],
            serde_json::json!("cred-stage4-key1")
        );
        assert_eq!(
            list_json["self_credentials"][0]["aaguid_hex"],
            serde_json::json!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(
            list_json["self_credentials"][0]["sign_count"],
            serde_json::json!(7)
        );

        // 3. POST /api/v1/auth/webauthn/credentials/delete removes it and emits audit event
        let del_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/webauthn/credentials/delete".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({
                    "credential_id_b64": "cred-stage4-key1"
                }))?,
            },
            admin_ip,
            now + 3,
        );
        assert_eq!(del_resp.status, 200);
        let list2 = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/auth/webauthn/credentials".to_owned(),
                headers: make_hdrs(),
                body: vec![],
            },
            admin_ip,
            now + 4,
        );
        let list2_json: serde_json::Value = serde_json::from_slice(&list2.body)?;
        assert_eq!(list2_json["self_credentials"], serde_json::json!([]));

        Ok(())
    }

    #[test]
    fn stage5_stage6_telemetry_conntrack_uki_dr_restore_nftrace_vpn_secrets_and_crypto_shred()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::atomic::{AtomicBool, Ordering};

        use aws_lc_rs::signature::Ed25519KeyPair;
        use firewall_config::{
            AddressFamily, BogonsFilterMode, EndpointMatch, InterfaceConfig, InterfaceKind,
            L4Proto, NatMode, PortRange, RevokeMode, RuleAction, RuleChain, RuleConfig,
            SynProtectionConfig, WireguardConfig, ZoneConfig, ZoneRole,
        };
        use firewall_netlink::{
            ConntrackEntrySummary, ConntrackFilterSpec, NftraceEvent, NftraceFilter,
        };
        use firewall_privileged::VpnRuntimeStatusDto;

        struct Stage6MockExec {
            sessions: Vec<ConntrackEntrySummary>,
            nftrace_active: bool,
            nftrace_filter: Option<NftraceFilter>,
            nftrace_events: Vec<NftraceEvent>,
            luks_wiped: Arc<AtomicBool>,
        }

        impl DataplaneExecutor for Stage6MockExec {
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

            fn crypto_shred_luks2(
                &mut self,
                _luks2_header_path: Option<&str>,
            ) -> Result<(), firewall_agent::AgentError> {
                self.luks_wiped.store(true, Ordering::SeqCst);
                Ok(())
            }

            fn query_conntrack(
                &mut self,
                filter: &ConntrackFilterSpec,
                limit: usize,
            ) -> Result<(usize, Vec<ConntrackEntrySummary>), firewall_agent::AgentError>
            {
                let matched: Vec<ConntrackEntrySummary> = self
                    .sessions
                    .iter()
                    .filter(|e| filter.matches_entry(e))
                    .cloned()
                    .collect();
                let total = matched.len();
                Ok((total, matched.into_iter().take(limit).collect()))
            }

            fn kill_conntrack(
                &mut self,
                filter: &ConntrackFilterSpec,
            ) -> Result<usize, firewall_agent::AgentError> {
                let before = self.sessions.len();
                self.sessions.retain(|e| !filter.matches_entry(e));
                Ok(before.saturating_sub(self.sessions.len()))
            }

            fn enable_nftrace(
                &mut self,
                ttl_secs: u64,
                filter: &NftraceFilter,
            ) -> Result<String, firewall_agent::AgentError> {
                self.nftrace_active = true;
                self.nftrace_filter = Some(filter.clone());
                self.nftrace_events.push(NftraceEvent {
                    trace_id: 0x0a0b_0c0d,
                    table: "inet firewall_main".to_owned(),
                    chain: "forward".to_owned(),
                    rule_handle: Some(42),
                    trace_type: 1,
                    iif_index: Some(2),
                    oif_index: Some(3),
                    l3_l4_header_only: vec![
                        0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x00, 0x00, 0x40, 0x06, 0x00, 0x00, 10,
                        0, 10, 25, 198, 51, 100, 100, 0xc3, 0x50, 0x01, 0xbb,
                    ],
                });
                Ok(format!("mock nftrace enabled for {ttl_secs}s"))
            }

            fn disable_nftrace(&mut self) -> Result<(), firewall_agent::AgentError> {
                self.nftrace_active = false;
                self.nftrace_filter = None;
                Ok(())
            }

            fn drain_nftrace_events(
                &mut self,
            ) -> Result<(bool, Option<NftraceFilter>, Vec<NftraceEvent>), firewall_agent::AgentError>
            {
                let drained = std::mem::take(&mut self.nftrace_events);
                Ok((self.nftrace_active, self.nftrace_filter.clone(), drained))
            }

            fn get_vpn_runtime_status(
                &mut self,
            ) -> Result<VpnRuntimeStatusDto, firewall_agent::AgentError> {
                let dto: VpnRuntimeStatusDto = serde_json::from_value(serde_json::json!({
                    "wireguard": [],
                    "vici_reachable": true,
                    "ipsec_sas": [{
                        "name": "ipsec_hq_1",
                        "unique_id": "1",
                        "state": "ESTABLISHED",
                        "local_host": "198.51.100.2",
                        "remote_host": "203.0.113.50",
                        "initiator_spi": "1122334455667788",
                        "responder_spi": "8877665544332211",
                        "established_sec": 320,
                        "children": [{
                            "name": "ipsec_hq_1_child",
                            "state": "INSTALLED",
                            "mode": "TUNNEL",
                            "bytes_in": 4096,
                            "bytes_out": 8192,
                            "packets_in": 40,
                            "packets_out": 50,
                            "local_ts": ["10.0.10.0/24"],
                            "remote_ts": ["10.100.0.0/24"]
                        }]
                    }]
                }))
                .map_err(|e| firewall_agent::AgentError::Broker(e.to_string()))?;
                Ok(dto)
            }
        }

        let dir = tempfile::tempdir()?;
        let now = 20_000u64;
        let ca = ManagementClientCa::generate("Stage6-Test-CA", now - 60, 86_400 * 365)?;
        let (auth, boot_tok) = AuthManager::initialize_with_bootstrap(None)?;
        let (sse_tx, _) = broadcast::channel(16);
        let signer = HybridKeyPair::generate()?;
        let orchestrator = PolicyOrchestrator::new(dir.path(), SystemSlot::SlotA);
        let audit = AuditRing::new(128, 1, Zeroizing::new([0x55u8; 32]), None);
        let luks_wiped = Arc::new(AtomicBool::new(false));

        let mut ct_label = [0u8; 16];
        ct_label[..4].copy_from_slice(&77u32.to_be_bytes());
        ct_label[4..8].copy_from_slice(&3u32.to_be_bytes());
        let mock_exec = Stage6MockExec {
            sessions: vec![ConntrackEntrySummary {
                family: firewall_netlink::uapi::AF_INET,
                l4_proto: Some(6),
                src_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 10, 25))),
                dst_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 100))),
                src_port: Some(50000),
                dst_port: Some(443),
                reply_src_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 100))),
                reply_dst_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))),
                tcp_state: Some(3),
                mark: Some(0x0003_0001),
                labels: Some(ct_label),
                ct_id: Some(9001),
                timeout_secs: Some(3500),
                status: Some(0x18e),
                orig_packets: 120,
                orig_bytes: 18_432,
                reply_packets: 110,
                reply_bytes: 96_000,
                tuple_orig_raw: Vec::new(),
                tuple_reply_raw: Vec::new(),
                zone_raw: Some(3u16.to_be_bytes().to_vec()),
            }],
            nftrace_active: false,
            nftrace_filter: None,
            nftrace_events: Vec::new(),
            luks_wiped: Arc::clone(&luks_wiped),
        };

        let mut st = ApiServerState {
            backend: InProcessBackend::new(
                Box::new(orchestrator),
                mock_exec,
                InMemoryHsm::new(),
                Box::new(signer),
                Some(Box::new(ca)),
            ),
            auth,
            auth_store_path: None,
            rate_limiter: SubnetRateLimiter::new(60, 200),
            challenge_limiter: SubnetRateLimiter::new(60, 200),
            audit,
            pcap_ring: HeadersOnlyPcapRing::new(1024 * 1024, 600),
            crypto_pan: None,
            slot_manager: SlotManager::new(dir.path()),
            ui_dist_dir: dir.path().to_path_buf(),
            bootstrap_token_file: None,
            dropped_events_total: 0,
            stream_registry: StreamRevocationRegistry::default(),
            sse_tx,
            dual_bind: DualBindListenerManager::default(),
            iface_rates: InterfaceRateTracker::new(),
        };

        let admin_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 10, 5));
        let boot_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/bootstrap".to_owned(),
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "token": boot_tok.as_str(),
                    "new_password": "Stage6-Strong-Password-2026!"
                }))?,
            },
            admin_ip,
            now,
        );
        assert_eq!(boot_resp.status, 200);
        let boot_json: serde_json::Value = serde_json::from_slice(&boot_resp.body)?;
        let totp_raw = base32_decode(boot_json["totp_secret_base32"].as_str().unwrap_or(""))
            .ok_or("missing totp")?;
        let login_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/login".to_owned(),
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "admin",
                    "password": "Stage6-Strong-Password-2026!",
                    "totp_code": compute_totp_code(&totp_raw, now)
                }))?,
            },
            admin_ip,
            now,
        );
        assert_eq!(login_resp.status, 200);
        let login_json: serde_json::Value = serde_json::from_slice(&login_resp.body)?;
        let csrf = login_json["csrf_token"]
            .as_str()
            .ok_or("missing csrf")?
            .to_owned();
        let cookie = login_resp
            .extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .and_then(|(_, v)| v.split(';').next())
            .ok_or("missing Set-Cookie")?
            .to_owned();
        let make_hdrs = || {
            BTreeMap::from([
                ("cookie".to_owned(), cookie.clone()),
                ("x-firewall-csrf".to_owned(), csrf.clone()),
                ("origin".to_owned(), "https://firewall.local".to_owned()),
                ("host".to_owned(), "firewall.local".to_owned()),
                ("sec-fetch-site".to_owned(), "same-origin".to_owned()),
            ])
        };

        // Register hardware Ed25519 WebAuthn credential for FIDO2 Step-Up tests
        let ed_pkcs8 =
            Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_| "ed25519 keygen")?;
        let ed_kp = Ed25519KeyPair::from_pkcs8(ed_pkcs8.as_ref()).map_err(|_| "ed25519 pkcs8")?;
        let cred_id_b64 = URL_SAFE_NO_PAD.encode(b"stage6-fido2-cred-1");
        st.auth.register_webauthn_credential(
            "admin",
            WebAuthnCredential {
                credential_id_b64: cred_id_b64.clone(),
                algorithm: WebAuthnAlgorithm::EdDsa,
                public_key_bytes: ed_kp.public_key().as_ref().to_vec(),
                aaguid: [0x66u8; 16],
                sign_count: 0,
            },
        )?;
        let mut sign_counter = 0u32;
        let mut build_step_up = |st_ref: &mut ApiServerState<
            InProcessBackend<Stage6MockExec, InMemoryHsm>,
        >,
                                 action_digest_hex: String,
                                 ts: u64|
         -> Result<serde_json::Value, Box<dyn std::error::Error>> {
            sign_counter += 1;
            let ch = st_ref
                .auth
                .issue_webauthn_challenge("admin", Some(action_digest_hex), ts)?;
            let cdata = serde_json::json!({
                "type": "webauthn.get",
                "challenge": ch,
                "origin": "https://firewall.local",
                "crossOrigin": false
            })
            .to_string();
            let mut ad = Vec::new();
            ad.extend_from_slice(digest::digest(&digest::SHA256, b"firewall.local").as_ref());
            ad.push(0x05); // UP=1, UV=1, BE=0
            ad.extend_from_slice(&sign_counter.to_be_bytes());
            let mut msg = ad.clone();
            msg.extend_from_slice(digest::digest(&digest::SHA256, cdata.as_bytes()).as_ref());
            let sig = ed_kp.sign(&msg);
            Ok(serde_json::json!({
                "username": "admin",
                "credential_id_b64": cred_id_b64,
                "authenticator_data_b64": URL_SAFE_NO_PAD.encode(&ad),
                "client_data_json_b64": URL_SAFE_NO_PAD.encode(cdata.as_bytes()),
                "signature_b64": URL_SAFE_NO_PAD.encode(sig.as_ref()),
            }))
        };

        // 1. Stage 5: GET /api/v1/telemetry/interfaces?include_loopback=1 and GET /api/v1/metrics
        let if_tel_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/telemetry/interfaces?include_loopback=1".to_owned(),
                headers: make_hdrs(),
                body: vec![],
            },
            admin_ip,
            now + 1,
        );
        assert_eq!(if_tel_resp.status, 200);
        let if_tel_json: serde_json::Value = serde_json::from_slice(&if_tel_resp.body)?;
        assert!(
            if_tel_json["interfaces"]
                .as_array()
                .is_some_and(|arr| !arr.is_empty())
        );

        let metrics_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/metrics".to_owned(),
                headers: make_hdrs(),
                body: vec![],
            },
            admin_ip,
            now + 2,
        );
        assert_eq!(metrics_resp.status, 200);
        let metrics_txt = String::from_utf8_lossy(&metrics_resp.body);
        assert!(metrics_txt.contains("firewall_conntrack_entries"));
        assert!(metrics_txt.contains("firewall_active_revision"));

        // 2. Stage 6 Conntrack Explorer & Kill
        let ct_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/runtime/conntrack?proto=tcp&dst_port=443".to_owned(),
                headers: make_hdrs(),
                body: vec![],
            },
            admin_ip,
            now + 3,
        );
        assert_eq!(ct_resp.status, 200);
        let ct_json: serde_json::Value = serde_json::from_slice(&ct_resp.body)?;
        assert_eq!(ct_json["total_matched"], serde_json::json!(1));
        assert_eq!(ct_json["sessions"][0]["ct_id"], serde_json::json!(9001));
        assert_eq!(ct_json["sessions"][0]["rule_uid"], serde_json::json!(77));
        assert_eq!(ct_json["sessions"][0]["rule_gen"], serde_json::json!(3));
        assert_eq!(ct_json["sessions"][0]["zone_id"], serde_json::json!(3));

        let ct_kill_empty = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/runtime/conntrack/kill".to_owned(),
                headers: make_hdrs(),
                body: b"{}".to_vec(),
            },
            admin_ip,
            now + 4,
        );
        assert_eq!(ct_kill_empty.status, 400);

        let ct_kill_ok = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/runtime/conntrack/kill".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({ "ct_id": 9001 }))?,
            },
            admin_ip,
            now + 5,
        );
        assert_eq!(ct_kill_ok.status, 200);
        let ct_kill_json: serde_json::Value = serde_json::from_slice(&ct_kill_ok.body)?;
        assert_eq!(ct_kill_json["killed"], serde_json::json!(1));

        // 3. Stage 6 Signed UKI A/B Firmware Update & Slot Manager
        let upd_st = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/system/update/status".to_owned(),
                headers: make_hdrs(),
                body: vec![],
            },
            admin_ip,
            now + 6,
        );
        assert_eq!(upd_st.status, 200);

        #[cfg(not(feature = "appliance-release"))]
        {
            let mut uki_stub = vec![0u8; 128];
            uki_stub[0] = b'M';
            uki_stub[1] = b'Z';
            let uki_inst = handle_http_request(
                &mut st,
                &HttpRequest {
                    method: "POST".to_owned(),
                    path: "/api/v1/system/update/uki".to_owned(),
                    headers: make_hdrs(),
                    body: serde_json::to_vec(&serde_json::json!({
                        "version": "0.2.0",
                        "uki_b64": B64.encode(&uki_stub),
                    }))?,
                },
                admin_ip,
                now + 7,
            );
            assert_eq!(
                uki_inst.status,
                200,
                "uki install failed: {}",
                String::from_utf8_lossy(&uki_inst.body)
            );
            let uki_inst_json: serde_json::Value = serde_json::from_slice(&uki_inst.body)?;
            assert_eq!(uki_inst_json["installed"], serde_json::json!(true));
            assert!(
                uki_inst_json["status"]["installed_uki_files"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|v| v == "firewall-slot-b-0.2.0.efi"))
            );

            let stage_slot = handle_http_request(
                &mut st,
                &HttpRequest {
                    method: "POST".to_owned(),
                    path: "/api/v1/system/update/stage".to_owned(),
                    headers: make_hdrs(),
                    body: serde_json::to_vec(&serde_json::json!({ "version": "0.2.0" }))?,
                },
                admin_ip,
                now + 8,
            );
            assert_eq!(stage_slot.status, 200);
            let stage_slot_json: serde_json::Value = serde_json::from_slice(&stage_slot.body)?;
            assert_eq!(
                stage_slot_json["status"]["slot_state"]["pending_upgrade"],
                serde_json::json!(true)
            );

            let rb_slot = handle_http_request(
                &mut st,
                &HttpRequest {
                    method: "POST".to_owned(),
                    path: "/api/v1/system/update/rollback".to_owned(),
                    headers: make_hdrs(),
                    body: b"{}".to_vec(),
                },
                admin_ip,
                now + 9,
            );
            assert_eq!(rb_slot.status, 200);
            let rb_slot_json: serde_json::Value = serde_json::from_slice(&rb_slot.body)?;
            assert_eq!(
                rb_slot_json["status"]["slot_state"]["pending_upgrade"],
                serde_json::json!(false)
            );

            // After rollback purges the rejected 0.2.0 UKI from ESP, install 0.2.1, stage, and confirm
            let uki_inst2 = handle_http_request(
                &mut st,
                &HttpRequest {
                    method: "POST".to_owned(),
                    path: "/api/v1/system/update/uki".to_owned(),
                    headers: make_hdrs(),
                    body: serde_json::to_vec(&serde_json::json!({
                        "version": "0.2.1",
                        "uki_b64": B64.encode(&uki_stub),
                    }))?,
                },
                admin_ip,
                now + 10,
            );
            assert_eq!(
                uki_inst2.status,
                200,
                "uki install 0.2.1 failed: {}",
                String::from_utf8_lossy(&uki_inst2.body)
            );

            let stage_slot2 = handle_http_request(
                &mut st,
                &HttpRequest {
                    method: "POST".to_owned(),
                    path: "/api/v1/system/update/stage".to_owned(),
                    headers: make_hdrs(),
                    body: serde_json::to_vec(&serde_json::json!({ "version": "0.2.1" }))?,
                },
                admin_ip,
                now + 10,
            );
            assert_eq!(
                stage_slot2.status,
                200,
                "stage_slot2 failed: {}",
                String::from_utf8_lossy(&stage_slot2.body)
            );

            let conf_slot = handle_http_request(
                &mut st,
                &HttpRequest {
                    method: "POST".to_owned(),
                    path: "/api/v1/system/update/confirm".to_owned(),
                    headers: make_hdrs(),
                    body: b"{}".to_vec(),
                },
                admin_ip,
                now + 11,
            );
            assert_eq!(conf_slot.status, 200);
            let conf_slot_json: serde_json::Value = serde_json::from_slice(&conf_slot.body)?;
            assert_eq!(
                conf_slot_json["status"]["slot_state"]["pending_upgrade"],
                serde_json::json!(false)
            );
            assert_eq!(
                conf_slot_json["status"]["slot_state"]["active_version"],
                serde_json::json!("0.2.1")
            );
        }

        // 4. Stage 6 Secrets Vault + WireGuard X25519 Keygen + Live VPN Runtime
        let put_sec = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/secrets".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({
                    "name": "ipsec_hq_psk",
                    "value": "super-secret-ipsec-psk-value"
                }))?,
            },
            admin_ip,
            now + 12,
        );
        assert_eq!(put_sec.status, 200);
        let list_sec = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/secrets".to_owned(),
                headers: make_hdrs(),
                body: vec![],
            },
            admin_ip,
            now + 13,
        );
        assert_eq!(list_sec.status, 200);
        let list_sec_txt = String::from_utf8_lossy(&list_sec.body);
        assert!(list_sec_txt.contains("ipsec_hq_psk"));
        assert!(!list_sec_txt.contains("super-secret-ipsec-psk-value"));

        let wg_kg = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/vpn/wireguard/keygen".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({
                    "store_secret_name": "wg0_private_key",
                    "generate_client_keypair": true,
                    "generate_psk": true
                }))?,
            },
            admin_ip,
            now + 14,
        );
        assert_eq!(wg_kg.status, 200);
        let wg_kg_json: serde_json::Value = serde_json::from_slice(&wg_kg.body)?;
        assert_eq!(
            wg_kg_json["secret_ref"],
            serde_json::json!("secret:wg0_private_key")
        );
        let expected_wg_pub = wg_kg_json["server_public_key_b64"]
            .as_str()
            .ok_or("missing server_public_key_b64")?
            .to_owned();
        assert!(wg_kg_json["client_private_key_b64"].is_string());
        assert!(wg_kg_json["client_public_key_b64"].is_string());
        assert!(wg_kg_json["preshared_key_b64"].is_string());

        // Stage & confirm a valid config with lan0, wan0, and wg0 referencing secret:wg0_private_key
        let mut valid_cfg = empty_test_config("gw-stage6", "cl-stage6");
        valid_cfg
            .cluster_shared
            .management_auth
            .web_portal
            .auth_profile = firewall_config::WebAuthProfile::StandardMfaRestrictedIp;
        valid_cfg
            .cluster_shared
            .management_auth
            .zero_password_after_oobe = false;
        valid_cfg
            .cluster_shared
            .management_auth
            .web_portal
            .allowed_cidrs = vec!["10.0.10.0/24".parse()?];
        valid_cfg.cluster_shared.zones = vec![
            ZoneConfig {
                name: "lan".to_owned(),
                role: ZoneRole::Internal,
                default_intra_zone_deny: true,
                bogons_filter: BogonsFilterMode::None,
            },
            ZoneConfig {
                name: "wan".to_owned(),
                role: ZoneRole::External,
                default_intra_zone_deny: true,
                bogons_filter: BogonsFilterMode::Strict,
            },
            ZoneConfig {
                name: "vpn".to_owned(),
                role: ZoneRole::Internal,
                default_intra_zone_deny: true,
                bogons_filter: BogonsFilterMode::None,
            },
        ];
        valid_cfg.node_local.interfaces = vec![
            InterfaceConfig {
                name: "lan0".to_owned(),
                kind: InterfaceKind::Physical,
                zone: Some("lan".to_owned()),
                node_addresses: vec!["10.0.10.1/24".parse()?],
                mtu: 1500,
                ..InterfaceConfig::default()
            },
            InterfaceConfig {
                name: "wan0".to_owned(),
                kind: InterfaceKind::Physical,
                zone: Some("wan".to_owned()),
                node_addresses: vec!["198.51.100.2/24".parse()?],
                mtu: 1500,
                ..InterfaceConfig::default()
            },
            InterfaceConfig {
                name: "wg0".to_owned(),
                kind: InterfaceKind::Wireguard,
                zone: Some("vpn".to_owned()),
                node_addresses: vec!["10.200.0.1/24".parse()?],
                mtu: 1420,
                wireguard: Some(WireguardConfig {
                    listen_port: 51820,
                    fwmark: 0,
                    rosenpass_enabled: false,
                    private_key_ref: Some("secret:wg0_private_key".to_owned()),
                    external_snat_vip: None,
                    egress_wan_interface: None,
                    peers: Vec::new(),
                }),
                ..InterfaceConfig::default()
            },
        ];
        valid_cfg.cluster_shared.rules = vec![RuleConfig {
            id: "allow_lan_https".to_owned(),
            enabled: true,
            uid: None,
            chain: RuleChain::Forward,
            family: AddressFamily::Ipv4,
            ingress_zone: "lan".to_owned(),
            ingress_interface: None,
            egress_zone: "wan".to_owned(),
            egress_interface: None,
            nat_mode: NatMode::Routed,
            dnat_ref: None,
            source: EndpointMatch::Cidr("10.0.10.0/24".parse()?),
            destination: EndpointMatch::Any,
            destination_ipv6_suffix: None,
            prefix_from_interface: None,
            service_ref: None,
            protocol: Some(L4Proto::Tcp),
            destination_ports: vec![PortRange::single(443)],
            syn_protection: SynProtectionConfig::default(),
            action: RuleAction::Allow,
            ips_profile: None,
            schedule_ref: None,
            revoke_mode: RevokeMode::Immediate,
            log_enabled: false,
        }];

        let stage_cfg = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/stage".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({
                    "config": valid_cfg,
                    "expected_base_rev_id": 0,
                    "confirm_ttl_secs": 120
                }))?,
            },
            admin_ip,
            now + 15,
        );
        assert_eq!(
            stage_cfg.status,
            200,
            "stage_cfg failed: {}",
            String::from_utf8_lossy(&stage_cfg.body)
        );
        let conf_cfg = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/confirm".to_owned(),
                headers: make_hdrs(),
                body: b"{}".to_vec(),
            },
            admin_ip,
            now + 16,
        );
        assert_eq!(conf_cfg.status, 200);

        let vpn_rt = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/runtime/vpn".to_owned(),
                headers: make_hdrs(),
                body: vec![],
            },
            admin_ip,
            now + 17,
        );
        assert_eq!(vpn_rt.status, 200);
        let vpn_rt_json: serde_json::Value = serde_json::from_slice(&vpn_rt.body)?;
        assert_eq!(vpn_rt_json["vici_reachable"], serde_json::json!(true));
        assert_eq!(
            vpn_rt_json["ipsec_sas"][0]["name"],
            serde_json::json!("ipsec_hq_1")
        );
        assert_eq!(
            vpn_rt_json["wireguard"][0]["ifname"],
            serde_json::json!("wg0")
        );
        assert_eq!(
            vpn_rt_json["wireguard"][0]["public_key_b64"],
            serde_json::json!(expected_wg_pub)
        );

        let del_sec = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/secrets/delete".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({ "name": "ipsec_hq_psk" }))?,
            },
            admin_ip,
            now + 18,
        );
        assert_eq!(del_sec.status, 200);
        let del_sec_json: serde_json::Value = serde_json::from_slice(&del_sec.body)?;
        assert_eq!(del_sec_json["deleted"], serde_json::json!(true));

        // 5. Stage 6 DR Backup Export -> Verify (with DrNicRemapSpec) -> Restore (with FIDO2 Step-Up)
        let age_id = age::pq::Identity::generate();
        let age_pub = age_id.to_public().to_string();
        let age_sec_str = age_id.to_string().expose_secret().to_owned();
        let exp_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/backup/export".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({
                    "recipients_age1pq": [age_pub]
                }))?,
            },
            admin_ip,
            now + 19,
        );
        assert_eq!(exp_resp.status, 200);
        let exp_json: serde_json::Value = serde_json::from_slice(&exp_resp.body)?;
        let age_ct_b64 = exp_json["age_pq_ciphertext_b64"]
            .as_str()
            .ok_or("missing age_pq_ciphertext_b64")?
            .to_owned();

        let ver_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/backup/verify".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({
                    "age_ciphertext_b64": age_ct_b64,
                    "pq_identity_secret": age_sec_str,
                    "allow_rma_node_remap": true,
                    "nic_remap": {
                        "rename_interfaces": {},
                        "pci_or_mac_overrides": {},
                        "override_node_id": "gw-rma-2"
                    }
                }))?,
            },
            admin_ip,
            now + 20,
        );
        assert_eq!(
            ver_resp.status,
            200,
            "backup verify failed: {}",
            String::from_utf8_lossy(&ver_resp.body)
        );
        let ver_json: serde_json::Value = serde_json::from_slice(&ver_resp.body)?;
        let bundle_sha = ver_json["bundle_sha256_hex"]
            .as_str()
            .ok_or("missing bundle_sha256_hex")?
            .to_owned();
        assert_eq!(
            ver_json["diff_report"]["canary_ok"],
            serde_json::json!(true)
        );

        // Restore without Step-Up assertion -> 403
        let rest_no_su = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/backup/restore".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({
                    "age_ciphertext_b64": age_ct_b64,
                    "pq_identity_secret": age_sec_str,
                    "allow_rma_node_remap": true,
                    "nic_remap": {
                        "rename_interfaces": {},
                        "pci_or_mac_overrides": {},
                        "override_node_id": "gw-rma-2"
                    },
                    "confirm_ttl_secs": 120
                }))?,
            },
            admin_ip,
            now + 21,
        );
        assert_eq!(rest_no_su.status, 403);

        // Restore with valid FIDO2 Step-Up assertion -> 200
        let dr_digest = hex::encode(
            digest::digest(
                &digest::SHA256,
                format!("dr-restore:{bundle_sha}").as_bytes(),
            )
            .as_ref(),
        );
        let dr_assertion = build_step_up(&mut st, dr_digest, now + 22)?;
        let rest_ok = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/backup/restore".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({
                    "age_ciphertext_b64": age_ct_b64,
                    "pq_identity_secret": age_sec_str,
                    "allow_rma_node_remap": true,
                    "nic_remap": {
                        "rename_interfaces": {},
                        "pci_or_mac_overrides": {},
                        "override_node_id": "gw-rma-2"
                    },
                    "confirm_ttl_secs": 120,
                    "step_up_assertion": dr_assertion
                }))?,
            },
            admin_ip,
            now + 22,
        );
        assert_eq!(
            rest_ok.status,
            200,
            "backup restore failed: {}",
            String::from_utf8_lossy(&rest_ok.body)
        );
        let rest_ok_json: serde_json::Value = serde_json::from_slice(&rest_ok.body)?;
        assert_eq!(rest_ok_json["staged"], serde_json::json!(true));
        let conf_rest = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/confirm".to_owned(),
                headers: make_hdrs(),
                body: b"{}".to_vec(),
            },
            admin_ip,
            now + 23,
        );
        assert_eq!(conf_rest.status, 200);

        // 6. Stage 6 Live nftrace (DIAG-02)
        let nf_bad = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/diag/nftrace".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({
                    "enabled": true,
                    "ttl_secs": 15,
                    "filter": {}
                }))?,
            },
            admin_ip,
            now + 24,
        );
        assert_eq!(nf_bad.status, 400);

        let nf_on = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/diag/nftrace".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({
                    "enabled": true,
                    "ttl_secs": 15,
                    "filter": { "dst_port": 443 }
                }))?,
            },
            admin_ip,
            now + 25,
        );
        assert_eq!(nf_on.status, 200);

        let nf_drain = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/diag/nftrace".to_owned(),
                headers: make_hdrs(),
                body: vec![],
            },
            admin_ip,
            now + 26,
        );
        assert_eq!(nf_drain.status, 200);
        let nf_drain_json: serde_json::Value = serde_json::from_slice(&nf_drain.body)?;
        assert_eq!(nf_drain_json["active"], serde_json::json!(true));
        assert_eq!(
            nf_drain_json["events"][0]["rule_handle"],
            serde_json::json!(42)
        );

        let nf_off = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/diag/nftrace".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({ "enabled": false }))?,
            },
            admin_ip,
            now + 27,
        );
        assert_eq!(nf_off.status, 200);

        // 7. Stage 6 Emergency Crypto-Shred (FIDO2 Step-Up)
        let shred_bad_phrase = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/system/crypto-shred".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({
                    "confirm_phrase": "WRONG",
                    "incident_reason": "INC-2026-PHYSICAL-THEFT"
                }))?,
            },
            admin_ip,
            now + 28,
        );
        assert_eq!(shred_bad_phrase.status, 400);

        let shred_reason = "INC-2026-PHYSICAL-THEFT";
        let shred_no_su = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/system/crypto-shred".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({
                    "confirm_phrase": "CRYPTO-SHRED",
                    "incident_reason": shred_reason
                }))?,
            },
            admin_ip,
            now + 29,
        );
        assert_eq!(shred_no_su.status, 403);

        let shred_digest = hex::encode(
            digest::digest(
                &digest::SHA256,
                format!("crypto-shred:{shred_reason}").as_bytes(),
            )
            .as_ref(),
        );
        let shred_assertion = build_step_up(&mut st, shred_digest, now + 30)?;
        let shred_ok = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/system/crypto-shred".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({
                    "confirm_phrase": "CRYPTO-SHRED",
                    "incident_reason": shred_reason,
                    "step_up_assertion": shred_assertion
                }))?,
            },
            admin_ip,
            now + 30,
        );
        assert_eq!(
            shred_ok.status,
            200,
            "crypto-shred failed: {}",
            String::from_utf8_lossy(&shred_ok.body)
        );
        let shred_ok_json: serde_json::Value = serde_json::from_slice(&shred_ok.body)?;
        assert_eq!(shred_ok_json["shredded"], serde_json::json!(true));
        assert!(luks_wiped.load(Ordering::SeqCst));

        Ok(())
    }

    #[test]
    fn dynamic_dhcp_interface_ips_and_hostname_trusted_without_restart()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            http_server::format_ip_origin_host(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 70))),
            Some("192.168.1.70".to_owned())
        );
        assert_eq!(
            http_server::format_ip_origin_host(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            None
        );
        assert_eq!(
            http_server::format_ip_origin_host(IpAddr::V4(Ipv4Addr::BROADCAST)),
            None
        );
        assert_eq!(
            http_server::format_ip_origin_host(IpAddr::V6("fd00::70".parse()?)),
            Some("[fd00::70]".to_owned())
        );
        assert_eq!(
            http_server::format_ip_origin_host(IpAddr::V6("fe80::1".parse()?)),
            None
        );
        assert_eq!(
            http_server::format_ip_origin_host(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
            None
        );

        let dir = tempfile::tempdir()?;
        let now = 1_796_580_000u64;
        let admin_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let password = "Correct-Horse-Battery-Staple-2026!";

        type TestState = ApiServerState<InProcessBackend<DummyExec, InMemoryHsm>>;

        let make_state = |sub: &str,
                          expected_origins: Vec<String>|
         -> Result<(TestState, Vec<u8>), Box<dyn std::error::Error>> {
            let signer = HybridKeyPair::generate()?;
            let (auth, boot_tok) = AuthManager::initialize_with_bootstrap(None)?;
            let mut hsm = InMemoryHsm::new();
            let mut orchestrator = PolicyOrchestrator::new(dir.path().join(sub), SystemSlot::SlotA);
            let mut cfg = empty_test_config("gw-dhcp-test", "cl-dhcp-test");
            cfg.cluster_shared.management_auth.web_portal.auth_profile =
                firewall_config::WebAuthProfile::StandardMfaRestrictedIp;
            cfg.cluster_shared
                .management_auth
                .web_portal
                .expected_origins = expected_origins;
            let mut orch_exec = DummyExec;
            let _ = orchestrator.stage_commit_confirm(
                &cfg,
                None,
                None,
                120,
                &[],
                &signer,
                &mut orch_exec,
            )?;
            let _ = orchestrator.confirm_pending(&signer, &mut hsm, &mut orch_exec, false)?;
            let (sse_tx, _) = broadcast::channel(16);
            let mut st = ApiServerState {
                backend: InProcessBackend::new(
                    Box::new(orchestrator),
                    DummyExec,
                    hsm,
                    Box::new(signer),
                    None,
                ),
                auth,
                auth_store_path: None,
                rate_limiter: SubnetRateLimiter::new(60, 10),
                challenge_limiter: SubnetRateLimiter::new(60, 16),
                audit: AuditRing::new(64, 1, Zeroizing::new([0x55u8; 32]), None),
                pcap_ring: HeadersOnlyPcapRing::new(4096, 60),
                crypto_pan: None,
                slot_manager: SlotManager::new(dir.path()),
                ui_dist_dir: dir.path().to_path_buf(),
                bootstrap_token_file: None,
                dropped_events_total: 0,
                stream_registry: StreamRevocationRegistry::default(),
                sse_tx,
                dual_bind: DualBindListenerManager::default(),
                iface_rates: InterfaceRateTracker::new(),
            };
            let boot_resp = handle_http_request(
                &mut st,
                &HttpRequest {
                    method: "POST".to_owned(),
                    path: "/api/v1/auth/bootstrap".to_owned(),
                    headers: BTreeMap::new(),
                    body: serde_json::to_vec(&serde_json::json!({
                        "token": boot_tok.as_str(),
                        "new_password": password,
                    }))?,
                },
                admin_ip,
                now,
            );
            assert_eq!(boot_resp.status, 200);
            let boot_val: serde_json::Value = serde_json::from_slice(&boot_resp.body)?;
            let totp_raw = base32_decode(boot_val["totp_secret_base32"].as_str().unwrap_or(""))
                .unwrap_or_default();
            Ok((st, totp_raw))
        };

        let (mut st, totp_raw) = make_state("orch-auto", Vec::new())?;

        // 1. Внешний/непривязанный IP всегда отклоняется с 403 cross-site auth denied
        let unassigned_ip = "203.0.113.254";
        assert!(
            !http_server::collect_dynamic_local_hosts()
                .iter()
                .any(|h| h == unassigned_ip)
        );
        let mut h_unassigned = BTreeMap::new();
        h_unassigned.insert("host".to_owned(), format!("{unassigned_ip}:8443"));
        h_unassigned.insert("origin".to_owned(), format!("https://{unassigned_ip}:8443"));
        h_unassigned.insert("sec-fetch-site".to_owned(), "same-origin".to_owned());
        let resp_unassigned = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/login".to_owned(),
                headers: h_unassigned,
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "admin",
                    "password": password,
                    "totp_code": compute_totp_code(&totp_raw, now),
                }))?,
            },
            admin_ip,
            now,
        );
        assert_eq!(resp_unassigned.status, 403);
        assert!(
            String::from_utf8_lossy(&resp_unassigned.body).contains("cross-site auth denied"),
            "unexpected body: {}",
            String::from_utf8_lossy(&resp_unassigned.body)
        );

        // 2. Актуальный не-loopback IPv4-адрес интерфейса ядра (DHCP/LAN) автоматически принимается без FW_DEV_EXTRA_ORIGINS
        let local_lan_v4 = firewall_netlink::RtNetlinkClient::open()
            .ok()
            .and_then(|mut rt| rt.list_addresses().ok())
            .and_then(|addrs| {
                addrs.into_iter().find_map(|a| {
                    if a.scope != firewall_netlink::uapi::RT_SCOPE_UNIVERSE {
                        return None;
                    }
                    match a.address.addr() {
                        IpAddr::V4(v4)
                            if !v4.is_loopback()
                                && !v4.is_unspecified()
                                && !v4.is_multicast()
                                && !v4.is_broadcast() =>
                        {
                            Some(v4.to_string())
                        }
                        _ => None,
                    }
                })
            });

        if let Some(lan_ip) = local_lan_v4 {
            let mut h_lan = BTreeMap::new();
            h_lan.insert("host".to_owned(), format!("{lan_ip}:8443"));
            h_lan.insert("origin".to_owned(), format!("https://{lan_ip}:8443"));
            h_lan.insert("sec-fetch-site".to_owned(), "same-origin".to_owned());
            let resp_lan = handle_http_request(
                &mut st,
                &HttpRequest {
                    method: "POST".to_owned(),
                    path: "/api/v1/auth/login".to_owned(),
                    headers: h_lan.clone(),
                    body: serde_json::to_vec(&serde_json::json!({
                        "username": "admin",
                        "password": password,
                        "totp_code": compute_totp_code(&totp_raw, now + 30),
                    }))?,
                },
                admin_ip,
                now + 30,
            );
            assert_eq!(
                resp_lan.status,
                200,
                "active interface IP {lan_ip} should be trusted automatically: {}",
                String::from_utf8_lossy(&resp_lan.body)
            );

            // 3. При явно заданном web_portal.expected_origins динамические IP интерфейса строго исключаются
            let (mut st_pinned, totp_pinned) = make_state(
                "orch-pinned",
                vec!["https://gw.corp.example:8443".to_owned()],
            )?;
            let resp_pinned_login = handle_http_request(
                &mut st_pinned,
                &HttpRequest {
                    method: "POST".to_owned(),
                    path: "/api/v1/auth/login".to_owned(),
                    headers: h_lan,
                    body: serde_json::to_vec(&serde_json::json!({
                        "username": "admin",
                        "password": password,
                        "totp_code": compute_totp_code(&totp_pinned, now + 60),
                    }))?,
                },
                admin_ip,
                now + 60,
            );
            assert_eq!(
                resp_pinned_login.status, 403,
                "explicit expected_origins must exclude dynamic local interface IP"
            );

            let mut h_pinned_host_only = BTreeMap::new();
            h_pinned_host_only.insert("host".to_owned(), format!("{lan_ip}:8443"));
            h_pinned_host_only.insert("sec-fetch-site".to_owned(), "same-origin".to_owned());
            let resp_pinned_ch = handle_http_request(
                &mut st_pinned,
                &HttpRequest {
                    method: "POST".to_owned(),
                    path: "/api/v1/auth/webauthn/challenge".to_owned(),
                    headers: h_pinned_host_only,
                    body: serde_json::to_vec(&serde_json::json!({ "username": "admin" }))?,
                },
                admin_ip,
                now + 60,
            );
            assert_eq!(
                resp_pinned_ch.status, 400,
                "explicit expected_origins must reject dynamic local interface Host header"
            );
        }

        Ok(())
    }

    #[test]
    fn stage7_rule_counters_neighbors_dhcp_lease_and_looking_glass_endpoints()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let now = 1_767_607_200u64; // Monday 2026-01-05 10:00:00 UTC
        let signer = HybridKeyPair::generate()?;
        let ca = ManagementClientCa::generate("Stage7-Test-CA", now - 60, 86_400 * 365)?;
        let mut cfg = empty_test_config("gw-s7", "cl-s7");
        cfg.cluster_shared.management_auth.web_portal.auth_profile =
            firewall_config::WebAuthProfile::StandardMfaRestrictedIp;
        cfg.cluster_shared.management_auth.web_portal.allowed_cidrs = vec!["10.0.10.0/24".parse()?];
        cfg.cluster_shared.zones = vec![
            firewall_config::ZoneConfig {
                name: "wan".to_owned(),
                role: firewall_config::ZoneRole::External,
                default_intra_zone_deny: true,
                bogons_filter: firewall_config::BogonsFilterMode::Strict,
            },
            firewall_config::ZoneConfig {
                name: "lan".to_owned(),
                role: firewall_config::ZoneRole::Internal,
                default_intra_zone_deny: true,
                bogons_filter: firewall_config::BogonsFilterMode::None,
            },
        ];
        cfg.node_local.interfaces = vec![
            firewall_config::InterfaceConfig {
                name: "wan0".to_owned(),
                kind: firewall_config::InterfaceKind::Physical,
                zone: Some("wan".to_owned()),
                node_addresses: vec!["198.51.100.2/24".parse()?],
                ..Default::default()
            },
            firewall_config::InterfaceConfig {
                name: "eth0".to_owned(),
                kind: firewall_config::InterfaceKind::Physical,
                zone: Some("lan".to_owned()),
                node_addresses: vec!["10.0.10.1/24".parse()?],
                ..Default::default()
            },
        ];
        cfg.node_local
            .static_routes
            .push(firewall_config::StaticRouteConfig {
                destination: "0.0.0.0/0".parse()?,
                gateway: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
                interface: "wan0".to_owned(),
                table_id: None,
                metric: 100,
            });
        cfg.cluster_shared.rules.push(firewall_config::RuleConfig {
            id: "allow-lan-https".to_owned(),
            enabled: true,
            uid: None,
            chain: firewall_config::RuleChain::Forward,
            family: firewall_config::AddressFamily::Ipv4,
            ingress_zone: "lan".to_owned(),
            ingress_interface: None,
            egress_zone: "wan".to_owned(),
            egress_interface: None,
            nat_mode: firewall_config::NatMode::Routed,
            dnat_ref: None,
            source: firewall_config::EndpointMatch::Any,
            destination: firewall_config::EndpointMatch::Any,
            destination_ipv6_suffix: None,
            prefix_from_interface: None,
            service_ref: None,
            protocol: Some(firewall_config::L4Proto::Tcp),
            destination_ports: vec![firewall_config::PortRange {
                start: 443,
                end: 443,
            }],
            syn_protection: Default::default(),
            action: firewall_config::RuleAction::Allow,
            ips_profile: None,
            schedule_ref: Some("monday-day".to_owned()),
            revoke_mode: firewall_config::RevokeMode::Immediate,
            log_enabled: false,
        });
        cfg.cluster_shared
            .objects
            .schedules
            .push(firewall_config::ScheduleObjectConfig {
                id: "monday-day".to_owned(),
                active: true,
                days_of_week: vec![firewall_config::Weekday::Mon],
                start_time: Some("09:00".to_owned()),
                end_time: Some("17:00".to_owned()),
                utc_offset_minutes: 0,
                timezone_label: Some("UTC".to_owned()),
                ..Default::default()
            });

        let mut orch = PolicyOrchestrator::new(dir.path(), SystemSlot::SlotA);
        let mut exec = DummyExec;
        let mut hsm = InMemoryHsm::new();
        let _ = orch.stage_commit_confirm(&cfg, None, None, 120, &[], &signer, &mut exec)?;
        let _ = orch.confirm_pending(&signer, &mut hsm, &mut exec, true)?;

        let (auth, boot_tok) = AuthManager::initialize_with_bootstrap(None)?;
        let mut audit = AuditRing::new(128, 1, Zeroizing::new([0x42u8; 32]), None);
        let _ = audit.append_event(
            1_767_607_200_000,
            0,
            "boot",
            "system",
            &serde_json::json!({}),
        );
        let (sse_tx, _) = broadcast::channel(16);

        let mut st = ApiServerState {
            backend: InProcessBackend::new(
                Box::new(orch),
                DummyExec,
                hsm,
                Box::new(signer),
                Some(Box::new(ca)),
            ),
            auth,
            auth_store_path: None,
            rate_limiter: SubnetRateLimiter::new(60, 200),
            challenge_limiter: SubnetRateLimiter::new(60, 200),
            audit,
            pcap_ring: HeadersOnlyPcapRing::new(1024 * 1024, 600),
            crypto_pan: None,
            slot_manager: SlotManager::new(dir.path()),
            ui_dist_dir: dir.path().to_path_buf(),
            bootstrap_token_file: None,
            dropped_events_total: 0,
            stream_registry: StreamRevocationRegistry::default(),
            sse_tx,
            dual_bind: DualBindListenerManager::default(),
            iface_rates: InterfaceRateTracker::new(),
        };

        let admin_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 10, 5));
        let boot_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/bootstrap".to_owned(),
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "token": boot_tok.as_str(),
                    "new_password": "Stage7-Strong-Password-2026!"
                }))?,
            },
            admin_ip,
            now,
        );
        assert_eq!(boot_resp.status, 200);
        let boot_json: serde_json::Value = serde_json::from_slice(&boot_resp.body)?;
        let totp_raw = base32_decode(boot_json["totp_secret_base32"].as_str().unwrap_or(""))
            .ok_or("missing totp")?;
        let login_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/auth/login".to_owned(),
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "username": "admin",
                    "password": "Stage7-Strong-Password-2026!",
                    "totp_code": compute_totp_code(&totp_raw, now)
                }))?,
            },
            admin_ip,
            now,
        );
        assert_eq!(login_resp.status, 200);
        let login_json: serde_json::Value = serde_json::from_slice(&login_resp.body)?;
        let csrf = login_json["csrf_token"]
            .as_str()
            .ok_or("missing csrf")?
            .to_owned();
        let cookie = login_resp
            .extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .and_then(|(_, v)| v.split(';').next())
            .ok_or("missing Set-Cookie")?
            .to_owned();
        let make_hdrs = || {
            BTreeMap::from([
                ("cookie".to_owned(), cookie.clone()),
                ("x-firewall-csrf".to_owned(), csrf.clone()),
                ("origin".to_owned(), "https://firewall.local".to_owned()),
                ("host".to_owned(), "firewall.local".to_owned()),
                ("sec-fetch-site".to_owned(), "same-origin".to_owned()),
            ])
        };

        // 1. GET /api/v1/runtime/rule-counters -> reports unused enabled ACL rule IDs
        let rc_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/runtime/rule-counters".to_owned(),
                headers: make_hdrs(),
                body: Vec::new(),
            },
            admin_ip,
            now,
        );
        assert_eq!(rc_resp.status, 200);
        let rc_json: serde_json::Value = serde_json::from_slice(&rc_resp.body)?;
        assert!(rc_json["unused_acl_rule_ids"].is_array());
        assert!(
            !rc_json["unused_acl_rule_ids"]
                .as_array()
                .is_none_or(Vec::is_empty)
        );

        // 2. GET /api/v1/runtime/neighbors?table=arp -> 200 + invalid table -> 400
        let nb_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/runtime/neighbors?table=arp".to_owned(),
                headers: make_hdrs(),
                body: Vec::new(),
            },
            admin_ip,
            now,
        );
        assert_eq!(nb_resp.status, 200);
        let nb_bad = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/runtime/neighbors?table=invalid".to_owned(),
                headers: make_hdrs(),
                body: Vec::new(),
            },
            admin_ip,
            now,
        );
        assert_eq!(nb_bad.status, 400);

        // 3. POST /api/v1/runtime/dhcp/lease/delete -> 200
        let del_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/runtime/dhcp/lease/delete".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({ "ip": "10.0.10.123" }))?,
            },
            admin_ip,
            now,
        );
        assert_eq!(del_resp.status, 200);

        // 4. GET /api/v1/diag/looking-glass/routes -> 200
        let rt_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/diag/looking-glass/routes".to_owned(),
                headers: make_hdrs(),
                body: Vec::new(),
            },
            admin_ip,
            now,
        );
        assert_eq!(rt_resp.status, 200);
        let rt_json: serde_json::Value = serde_json::from_slice(&rt_resp.body)?;
        assert!(rt_json["routes"].is_array());
        assert!(rt_json["rpdb_rules"].is_array());

        // 5. POST /api/v1/diag/looking-glass/bird -> graceful unavailable & injection rejected
        let bird_ok = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/diag/looking-glass/bird".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({ "query": "status" }))?,
            },
            admin_ip,
            now,
        );
        assert_eq!(bird_ok.status, 200);
        let bird_bad = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/diag/looking-glass/bird".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({
                    "query": "route_for_ip",
                    "target": "198.51.100.1",
                    "table": "master4; shutdown"
                }))?,
            },
            admin_ip,
            now,
        );
        assert_eq!(bird_bad.status, 400);

        // 6. SSRF rejection on Traceroute & DNS Looking Glass targeting loopback
        let tr_ssrf = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/diag/looking-glass/traceroute".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({ "target": "127.0.0.1" }))?,
            },
            admin_ip,
            now,
        );
        assert_eq!(tr_ssrf.status, 403);

        let dns_ssrf = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/diag/looking-glass/dns".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({
                    "qname": "example.com",
                    "qtype": "A",
                    "mode": "upstream",
                    "server": "127.0.0.1:53"
                }))?,
            },
            admin_ip,
            now,
        );
        assert_eq!(dns_ssrf.status, 403);

        // 7. POST /api/v1/logs/decisions with verdict & rule_id filter -> 200
        let dec_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/logs/decisions".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({
                    "verdict": "drop",
                    "rule_id": "acl-1",
                    "limit": 50
                }))?,
            },
            admin_ip,
            now,
        );
        assert_eq!(dec_resp.status, 200);

        // 8. Schedule-aware candidate simulation: inside vs outside Monday 09:00..17:00 UTC window
        let sim_in = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/simulate".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({
                    "src_ip": "10.0.10.20",
                    "dst_ip": "198.51.100.50",
                    "dst_port": 443,
                    "proto": "tcp",
                    "ingress_iface": "eth0",
                    "candidate_config": cfg,
                    "eval_unix_sec": 1_767_607_200u64
                }))?,
            },
            admin_ip,
            now,
        );
        assert_eq!(sim_in.status, 200);
        let sim_in_json: serde_json::Value = serde_json::from_slice(&sim_in.body)?;
        assert_eq!(sim_in_json["verdict"], "Allow");

        let sim_out = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/simulate".to_owned(),
                headers: make_hdrs(),
                body: serde_json::to_vec(&serde_json::json!({
                    "src_ip": "10.0.10.20",
                    "dst_ip": "198.51.100.50",
                    "dst_port": 443,
                    "proto": "tcp",
                    "ingress_iface": "eth0",
                    "candidate_config": cfg,
                    "eval_unix_sec": 1_767_639_600u64
                }))?,
            },
            admin_ip,
            now,
        );
        assert_eq!(sim_out.status, 200);
        let sim_out_json: serde_json::Value = serde_json::from_slice(&sim_out.body)?;
        assert_eq!(sim_out_json["verdict"], "Drop");

        Ok(())
    }
}
