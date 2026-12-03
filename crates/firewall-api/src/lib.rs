//! REST Control Plane (`firewall-api`): OOBE Bootstrap Token, PBKDF2 + TOTP MFA,
//! Double CSRF, Rate-Limit `/32`/`/64`, Strict CSP и раздача `gateway-ui`.

pub mod auth;
pub mod csrf_and_ratelimit;
pub mod http_server;

pub use auth::{
    ActiveSession, AdminAccount, AuthManager, PBKDF2_ITERATIONS, base32_decode, base32_encode,
    compute_totp_code, verify_totp,
};
pub use csrf_and_ratelimit::{SubnetRateLimiter, rate_limit_bucket_prefix, validate_double_csrf};
pub use http_server::{
    ApiServerState, HttpRequest, HttpResponse, STRICT_CSP_HEADER, handle_http_request,
    parse_http1_request, serve_http,
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use firewall_agent::{DataplaneExecutor, PolicyOrchestrator};
    use firewall_config::{SystemSlot, empty_test_config};
    use firewall_crypto::{CryptoError, HybridKeyPair, InMemoryHsm};
    use firewall_diag::HeadersOnlyPcapRing;
    use firewall_netlink::NftCompileEnv;
    use firewall_telemetry::AuditRing;
    use firewall_update::SlotManager;
    use policy_ir::{CtRuleLabel, PolicyIr};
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
    }

    #[test]
    fn bootstrap_mfa_csrf_rate_limit_and_strict_csp_enforced() -> Result<(), CryptoError> {
        let dir = tempfile::tempdir().map_err(|e| CryptoError::HsmError(e.to_string()))?;
        let token_path = dir.path().join("bootstrap.token");
        let (auth, boot_tok) = match AuthManager::initialize_with_bootstrap(Some(&token_path)) {
            Ok(v) => v,
            Err(e) => panic!("bootstrap init: {e}"),
        };
        assert!(token_path.exists());

        let signer = HybridKeyPair::generate()?;
        let mut st = ApiServerState {
            orchestrator: PolicyOrchestrator::new(dir.path(), SystemSlot::SlotA),
            executor: DummyExec,
            hsm: InMemoryHsm::new(),
            signer,
            auth,
            rate_limiter: SubnetRateLimiter::new(60, 3),
            audit: AuditRing::new(64, 1, Zeroizing::new([0x11u8; 32]), None),
            pcap_ring: HeadersOnlyPcapRing::new(4096, 60),
            slot_manager: SlotManager::new(dir.path()),
            ui_dist_dir: dir.path().to_path_buf(),
            bootstrap_token_file: Some(token_path.clone()),
            dropped_events_total: 0,
        };
        let cfg = empty_test_config("gw-p0", "cl-p0");
        let mut orch_exec = DummyExec;
        let _ =
            st.orchestrator
                .stage_commit_confirm(&cfg, None, 120, &[], &st.signer, &mut orch_exec);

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

        // 1. OOBE Bootstrap одноразовый (`AUTH-01/02`)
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
        assert!(!token_path.exists()); // Одноразовый токен сожжён!

        let boot_json: serde_json::Value =
            serde_json::from_slice(&boot_resp.body).unwrap_or_default();
        let totp_b32 = boot_json["totp_secret_base32"].as_str().unwrap_or("");
        let totp_raw = base32_decode(totp_b32).unwrap_or_default();
        let code = compute_totp_code(&totp_raw, 1000);

        // 2. Однофакторный логин (неверный TOTP) отвергается + /64 rate-limit изолирован от admin_ip (`AUTH-04`)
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
        // 4-я попытка с той же /64 подсети атакующего -> 429 Too Many Requests!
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

        // Администратор с другого IP успешно входит по Пароль + TOTP (нет глобальной блокировки!)
        let login_ok = handle_http_request(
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
            1002,
        );
        assert_eq!(login_ok.status, 200);
        let raw_http = String::from_utf8_lossy(&login_ok.to_http_bytes()).to_string();
        assert!(raw_http.contains("HttpOnly; Secure; SameSite=Strict"));
        assert!(raw_http.contains("Content-Security-Policy: default-src 'self'"));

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

        // 3. Двойной CSRF-барьер (`AUTH-03`): cross-site или без X-CSRF-Token -> 403
        let mut h_cross = BTreeMap::new();
        h_cross.insert("Cookie".to_owned(), cookie_hdr.clone());
        h_cross.insert("Sec-Fetch-Site".to_owned(), "cross-site".to_owned());
        h_cross.insert("X-CSRF-Token".to_owned(), csrf.clone());
        let csrf_bad = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/confirm".to_owned(),
                headers: h_cross,
                body: b"{}".to_vec(),
            },
            admin_ip,
            1003,
        );
        assert_eq!(csrf_bad.status, 403);

        // Валидный same-origin + X-CSRF-Token -> 200 OK
        let mut h_ok = BTreeMap::new();
        h_ok.insert("Cookie".to_owned(), cookie_hdr.clone());
        h_ok.insert("Sec-Fetch-Site".to_owned(), "same-origin".to_owned());
        h_ok.insert("X-CSRF-Token".to_owned(), csrf);
        let confirm_ok = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "POST".to_owned(),
                path: "/api/v1/policy/confirm".to_owned(),
                headers: h_ok,
                body: b"{}".to_vec(),
            },
            admin_ip,
            1004,
        );
        assert_eq!(confirm_ok.status, 200);

        // 4. Diag bundle редактирует секреты (`DIAG-03`)
        let mut h_get = BTreeMap::new();
        h_get.insert("Cookie".to_owned(), cookie_hdr);
        let diag_resp = handle_http_request(
            &mut st,
            &HttpRequest {
                method: "GET".to_owned(),
                path: "/api/v1/diag/bundle".to_owned(),
                headers: h_get,
                body: Vec::new(),
            },
            admin_ip,
            1005,
        );
        assert_eq!(diag_resp.status, 200);
        assert!(!String::from_utf8_lossy(&diag_resp.body).contains("MUST_BE_REDACTED"));
        Ok(())
    }
}
