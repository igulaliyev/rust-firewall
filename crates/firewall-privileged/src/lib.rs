//! Привилегированный брокер системных границ (`firewall-privileged`).

pub mod dhcp4_runtime;
pub mod error;
pub mod ipc;
pub mod p1_ops;
pub mod p2_ops;
pub mod sysctl;
pub mod trace_watchdog;

pub use dhcp4_runtime::{
    exchange_dhcp4_handshake_on_socket, spawn_dhcp4_client_loop,
    sync_and_recompile_dynamic_ips_if_changed,
};
pub use error::PrivilegedError;
pub use ipc::{
    BrokerConfig, FLUSH_CONNTRACK_COOLDOWN_SECS, IPC_IO_TIMEOUT_SECS, MAX_CONCURRENT_IPC_CONNS,
    MAX_IPC_FRAME_BYTES, PrivilegedRequest, PrivilegedResponse, process_request,
    process_request_for_peer, reload_bird_with_ha_role, resolve_allowed_uids, run_broker_server,
    verify_peer_uid,
};
pub use p1_ops::{
    HaPromoteFilterReport, MAX_SCM_RIGHTS_FDS, SanitizedHaPromoteItem, TcRttAttachHandle,
    apply_kea4_limits_from_file, broadcast_vip_gratuitous_announcements,
    exec_apply_tc_and_rpdb_ext, exec_reconcile_services_with_state,
    filter_and_sanitize_ha_promote_entries, is_safe_linux_ifname, process_trusted_dhcp_nflog_event,
    recv_scm_rights_fds, resolve_ifname_by_index, resync_full_bridge_bindings_to_nft,
    send_nfqueue_desired_sync, send_scm_rights_fds, sync_binding_diff_to_nft,
};
pub use p2_ops::{
    XdpLoadedState, attach_tc_edt_and_rtt, check_br_netfilter_disabled,
    exec_apply_p2_bridge_and_vrf, insns_to_le_bytes, load_and_attach_pwru_kfree_skb,
    load_tc_egress_edt_prog, load_tc_ingress_policer_prog, load_tc_rtt_telemetry_prog,
};
pub use sysctl::{
    SysctlDrift, SysctlPlan, apply_sysctl_plan, detect_sysctl_drift, plan_boot_lockdown,
    plan_policy_sysctls, read_total_ram_mb,
};
pub use trace_watchdog::{
    DiagTelemetryDto, FULL_PAYLOAD_PCAP_COPY_RANGE, MAX_FULL_PAYLOAD_PCAP_TTL_SECS,
    MAX_KERNEL_SECURITY_EVENTS, MAX_NFTRACE_RING_EVENTS, MAX_TC_RTT_SAMPLES, MAX_TRACE_TTL_SECS,
    PrivilegedRuntimeStatusDto, PwruDropRecordDto, PwruHandles, SharedDataplaneState,
    Stage7PrivilegedData, TcRttActiveConsumers, TraceWatchdog, VpnRuntimeStatusDto,
};

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Arc;

    use firewall_config::empty_test_config;
    use firewall_netlink::NftraceFilter;
    use policy_ir::{CompileContext, compile_policy};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::Mutex;

    use super::*;

    #[test]
    fn boot_lockdown_and_ordered_linux_612_sysctl_matrix_with_drift_detection()
    -> Result<(), PrivilegedError> {
        let dir = std::env::temp_dir().join(format!("fw-sysctl-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("net/ipv4/conf/all"))?;
        fs::create_dir_all(dir.join("net/ipv4/conf/default"))?;
        fs::create_dir_all(dir.join("net/ipv6/conf/all"))?;
        fs::create_dir_all(dir.join("net/ipv6/conf/default"))?;
        fs::create_dir_all(dir.join("net/netfilter"))?;
        fs::create_dir_all(dir.join("kernel/yama"))?;
        fs::create_dir_all(dir.join("net/core"))?;

        for (rel, init) in [
            ("net/ipv4/ip_forward", "1\n"),
            ("net/ipv4/tcp_syncookies", "1\n"),
            ("net/ipv4/conf/all/rp_filter", "1\n"),
            ("net/ipv6/conf/all/forwarding", "1\n"),
            ("net/ipv6/conf/default/forwarding", "1\n"),
            ("net/netfilter/nf_conntrack_tcp_be_liberal", "1\n"),
            ("net/netfilter/nf_conntrack_tcp_loose", "1\n"),
            ("net/netfilter/nf_conntrack_max", "65536\n"),
            (
                "net/netfilter/nf_conntrack_tcp_timeout_established",
                "432000\n",
            ),
            ("net/netfilter/nf_conntrack_tcp_timeout_syn_recv", "60\n"),
            ("net/netfilter/nf_conntrack_tcp_timeout_fin_wait", "120\n"),
            ("net/netfilter/nf_conntrack_udp_timeout", "30\n"),
            ("net/netfilter/nf_conntrack_udp_timeout_stream", "180\n"),
            ("net/netfilter/nf_conntrack_icmp_timeout", "30\n"),
            ("kernel/kptr_restrict", "0\n"),
            ("kernel/dmesg_restrict", "0\n"),
            ("kernel/yama/ptrace_scope", "0\n"),
            ("kernel/unprivileged_bpf_disabled", "0\n"),
            ("net/core/bpf_jit_harden", "0\n"),
        ] {
            fs::write(dir.join(rel), init.as_bytes())?;
        }

        // 1. Boot Lockdown
        apply_sysctl_plan(&dir, &plan_boot_lockdown(), true)?;
        assert_eq!(fs::read_to_string(dir.join("net/ipv4/ip_forward"))?, "0");
        assert_eq!(
            fs::read_to_string(dir.join("net/ipv6/conf/all/forwarding"))?,
            "0"
        );
        assert_eq!(
            fs::read_to_string(dir.join("net/netfilter/nf_conntrack_tcp_be_liberal"))?,
            "0"
        );
        assert_eq!(
            fs::read_to_string(dir.join("net/netfilter/nf_conntrack_tcp_loose"))?,
            "0"
        );
        assert_eq!(fs::read_to_string(dir.join("kernel/kptr_restrict"))?, "2");

        // 2. После валидной политики
        let cfg = empty_test_config("fw-1", "cl-1");
        let ir = match compile_policy(&cfg, &CompileContext::default()) {
            Ok(ir) => ir,
            Err(e) => panic!("unexpected compile error: {e:?}"),
        };
        let plan = plan_policy_sysctls(&ir, 4096);
        // Проверяем, что conf/all/rp_filter = 0 и nf_conntrack_tcp_loose = 0
        assert!(
            plan.entries
                .iter()
                .any(|(k, v)| k == "net/ipv4/conf/all/rp_filter" && v == "0")
        );
        assert!(
            plan.entries
                .iter()
                .any(|(k, v)| k == "net/netfilter/nf_conntrack_tcp_loose" && v == "0")
        );

        apply_sysctl_plan(&dir, &plan, false)?;
        assert_eq!(fs::read_to_string(dir.join("net/ipv4/ip_forward"))?, "1");
        assert_eq!(
            fs::read_to_string(dir.join("net/netfilter/nf_conntrack_max"))?,
            "262144"
        );
        assert!(detect_sysctl_drift(&dir, &plan).is_empty());

        // Симулируем дрейф
        fs::write(dir.join("net/netfilter/nf_conntrack_tcp_loose"), b"1")?;
        let drift = detect_sysctl_drift(&dir, &plan);
        assert_eq!(drift.len(), 1);
        assert_eq!(drift[0].key, "net/netfilter/nf_conntrack_tcp_loose");

        // P0: Ошибка PermissionDenied на расходящемся read-only (0444) sysctl НЕ должна глотаться,
        // а совпадение значения (one-way latch вроде unprivileged_bpf_disabled=1) проходит идемпотентно!
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let ro_node = dir.join("kernel/unprivileged_bpf_disabled");
            fs::write(&ro_node, b"1\n")?;
            fs::set_permissions(&ro_node, fs::Permissions::from_mode(0o444))?;
            let latch_ok = SysctlPlan {
                entries: vec![(
                    "kernel/unprivileged_bpf_disabled".to_owned(),
                    "1".to_owned(),
                )],
            };
            assert_eq!(apply_sysctl_plan(&dir, &latch_ok, false)?, 1);

            let latch_mismatch = SysctlPlan {
                entries: vec![(
                    "kernel/unprivileged_bpf_disabled".to_owned(),
                    "2".to_owned(),
                )],
            };
            if rustix::process::geteuid().as_raw() != 0 {
                assert!(apply_sysctl_plan(&dir, &latch_mismatch, false).is_err());
            }
            let _ = fs::set_permissions(&ro_node, fs::Permissions::from_mode(0o644));
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn so_peercred_multi_uid_and_nftrace_empty_filter_rejected() -> Result<(), PrivilegedError>
    {
        let sock_path: PathBuf =
            std::env::temp_dir().join(format!("fw-peercred-test-{}.sock", std::process::id()));
        let _ = fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path)?;

        let client_fut = UnixStream::connect(&sock_path);
        let accept_fut = listener.accept();
        let (client_res, accept_res) = tokio::join!(client_fut, accept_fut);
        let _client = client_res?;
        let (server_stream, _) = accept_res?;

        let current_uid = rustix::process::getuid().as_raw();
        let uid = verify_peer_uid(&server_stream, &[current_uid.wrapping_add(5), current_uid])?;
        assert_eq!(uid, current_uid);

        let bogus_uid = current_uid.wrapping_add(1);
        match verify_peer_uid(&server_stream, &[bogus_uid]) {
            Err(PrivilegedError::UnauthorizedPeer { .. }) => {}
            other => panic!("must reject wrong uid, got {other:?}"),
        }

        // Пустой NftraceFilter обязан отклоняться, а валидный — ограничиваться MAX_TRACE_TTL_SECS (30с)
        let dp = Arc::new(Mutex::new(SharedDataplaneState::default()));
        let mut wd = TraceWatchdog::new(Arc::clone(&dp));
        assert!(wd.enable(10, NftraceFilter::default()).await.is_err());
        let actual_ttl = wd
            .enable(
                999,
                NftraceFilter {
                    iif: Some("wan0".to_owned()),
                    ..Default::default()
                },
            )
            .await?;
        assert_eq!(actual_ttl, MAX_TRACE_TTL_SECS);
        wd.disable().await?;

        let _ = fs::remove_file(&sock_path);
        Ok(())
    }

    #[test]
    fn scm_rights_fd_handoff_and_ha_promote_sanitization_work() -> Result<(), PrivilegedError> {
        use std::io::{Read as _, Write as _};
        use std::net::{IpAddr, Ipv4Addr};
        use std::os::fd::AsFd as _;
        use std::os::unix::net::UnixStream as StdUnixStream;

        use firewall_netlink::uapi::{
            AF_INET, CTA_IP_V4_DST, CTA_IP_V4_SRC, CTA_IP_V6_SRC, CTA_PROTO_DST_PORT,
            CTA_PROTO_NUM, CTA_PROTO_SRC_PORT, CTA_TUPLE_IP, CTA_TUPLE_PROTO, MARK_IPS_BYPASS,
            MARK_IPS_DEEP_DPI_REQ, META_IPS_VERDICT_PENDING, TCP_CONNTRACK_ESTABLISHED,
        };
        use firewall_netlink::{
            ConntrackEntrySummary, NlBuf, ValidatedCtTuple, build_ha_promote_ct_new_msg,
            encode_canonical_ct_tuple, parse_tuple_strict,
        };
        use ipnet::IpNet;
        use policy_ir::CtRuleLabel;

        // 1. Safe SCM_RIGHTS: передаём pipe/socket FD через UnixStream pair без единого unsafe!
        let (tx, rx) = StdUnixStream::pair()?;
        let (mut payload_w, payload_r) = StdUnixStream::pair()?;
        payload_w.write_all(b"nfq-ok")?;
        send_scm_rights_fds(&tx, b"Q100", &[payload_r.as_fd()])?;

        let (tag, mut fds) = recv_scm_rights_fds(&rx, 64)?;
        assert_eq!(tag, b"Q100");
        assert_eq!(fds.len(), 1);
        let mut received_sock = StdUnixStream::from(fds.remove(0));
        let mut got = [0u8; 6];
        received_sock.read_exact(&mut got)?;
        assert_eq!(&got, b"nfq-ok");

        // 2. HA Promote санитарный фильтр:
        let revoked_lbl = CtRuleLabel::new(42, 7);
        let revoked_cidr: IpNet = "198.51.100.50/32"
            .parse()
            .unwrap_or_else(|e| panic!("bad ipnet: {e}"));
        let quarantine_cidr: IpNet = "10.10.0.99/32"
            .parse()
            .unwrap_or_else(|e| panic!("bad ipnet: {e}"));

        let mk =
            |src: Ipv4Addr, proto: u8, tcp_st: Option<u8>, mark: u32, lbl: Option<[u8; 16]>| {
                let dst = Ipv4Addr::new(93, 184, 216, 34);
                let orig = encode_canonical_ct_tuple(&ValidatedCtTuple {
                    src_ip: IpAddr::V4(src),
                    dst_ip: IpAddr::V4(dst),
                    l4_proto: proto,
                    src_port: 40000,
                    dst_port: 443,
                });
                let reply = encode_canonical_ct_tuple(&ValidatedCtTuple {
                    src_ip: IpAddr::V4(dst),
                    dst_ip: IpAddr::V4(src),
                    l4_proto: proto,
                    src_port: 443,
                    dst_port: 40000,
                });
                ConntrackEntrySummary {
                    family: AF_INET,
                    ct_id: Some(1),
                    labels: lbl,
                    mark: Some(mark),
                    status: None,
                    timeout_secs: Some(120),
                    l4_proto: Some(proto),
                    src_ip: Some(IpAddr::V4(src)),
                    dst_ip: Some(IpAddr::V4(dst)),
                    reply_src_ip: Some(IpAddr::V4(dst)),
                    reply_dst_ip: Some(IpAddr::V4(src)),
                    src_port: Some(40000),
                    dst_port: Some(443),
                    tcp_state: tcp_st,
                    orig_packets: 0,
                    orig_bytes: 0,
                    reply_packets: 0,
                    reply_bytes: 0,
                    tuple_orig_raw: orig,
                    tuple_reply_raw: reply,
                    zone_raw: None,
                }
            };

        let entries = vec![
            // Отозван по label
            mk(
                Ipv4Addr::new(10, 10, 0, 10),
                6,
                Some(TCP_CONNTRACK_ESTABLISHED),
                0,
                Some(revoked_lbl.to_be_bytes()),
            ),
            // Отозван по CIDR
            mk(
                Ipv4Addr::new(198, 51, 100, 50),
                6,
                Some(TCP_CONNTRACK_ESTABLISHED),
                0,
                None,
            ),
            // В карантине @posture_quarantine
            mk(
                Ipv4Addr::new(10, 10, 0, 99),
                6,
                Some(TCP_CONNTRACK_ESTABLISHED),
                0,
                None,
            ),
            // Легитимный TCP ESTABLISHED с DEEP_DPI_REQ | BYPASS | SENTINEL -> BYPASS обязан сняться!
            mk(
                Ipv4Addr::new(10, 10, 0, 20),
                6,
                Some(TCP_CONNTRACK_ESTABLISHED),
                MARK_IPS_DEEP_DPI_REQ | MARK_IPS_BYPASS | META_IPS_VERDICT_PENDING,
                None,
            ),
            // Легитимный TCP SYN_SENT (state=1) -> BE_LIBERAL НЕ должен выставляться!
            mk(Ipv4Addr::new(10, 10, 0, 21), 6, Some(1), 0x01, None),
        ];

        let rep = filter_and_sanitize_ha_promote_entries(
            &entries,
            &[revoked_cidr],
            &[quarantine_cidr],
            &[revoked_lbl],
        );
        assert_eq!(rep.dropped_revoked, 2);
        assert_eq!(rep.dropped_quarantined, 1);
        assert_eq!(rep.dropped_malformed, 0);
        assert_eq!(rep.cleared_bypass_for_dpi, 1);
        assert_eq!(rep.accepted.len(), 2);
        assert_eq!(rep.accepted[0].sanitized_mark, MARK_IPS_DEEP_DPI_REQ);
        assert!(rep.accepted[0].set_tcp_be_liberal);
        assert!(!rep.accepted[1].set_tcp_be_liberal);

        // 3. Регрессия P0 NLA-smuggling: AF_INET запись, где внутри CTA_TUPLE_IP за отозванным
        //    CTA_IP_V4_SRC (198.51.100.50) спрятан CTA_IP_V6_SRC (benign), ОБЯЗАНА быть отклонена!
        let mut smuggled_orig = NlBuf::new();
        smuggled_orig.nested(CTA_TUPLE_IP, |ip| {
            ip.attr(CTA_IP_V4_SRC, &[198, 51, 100, 50]);
            ip.attr(CTA_IP_V4_DST, &[93, 184, 216, 34]);
            ip.attr(
                CTA_IP_V6_SRC,
                &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            );
        });
        smuggled_orig.nested(CTA_TUPLE_PROTO, |pr| {
            pr.attr_u8(CTA_PROTO_NUM, 6);
            pr.attr_be16(CTA_PROTO_SRC_PORT, 40000);
            pr.attr_be16(CTA_PROTO_DST_PORT, 443);
        });
        let smuggled_orig_bytes = smuggled_orig.into_vec();
        assert!(parse_tuple_strict(AF_INET, &smuggled_orig_bytes).is_err());

        let mut smuggled_entry = mk(
            Ipv4Addr::new(10, 10, 0, 22),
            6,
            Some(TCP_CONNTRACK_ESTABLISHED),
            0,
            None,
        );
        smuggled_entry.tuple_orig_raw = smuggled_orig_bytes;
        assert!(build_ha_promote_ct_new_msg(&smuggled_entry, 0, true, 1).is_err());
        let smuggled_rep = filter_and_sanitize_ha_promote_entries(
            &[smuggled_entry],
            &[revoked_cidr],
            &[quarantine_cidr],
            &[revoked_lbl],
        );
        assert_eq!(smuggled_rep.accepted.len(), 0);
        assert_eq!(smuggled_rep.dropped_malformed, 1);
        Ok(())
    }

    #[tokio::test]
    async fn p1_audit_deferred_nfqueue_handoff_and_64_queue_bounds() -> Result<(), PrivilegedError>
    {
        let dp = Arc::new(Mutex::new(SharedDataplaneState::default()));
        let wd = Arc::new(Mutex::new(TraceWatchdog::new(Arc::clone(&dp))));
        let missing_sock = std::env::temp_dir()
            .join(format!("fw-nfq-missing-{}.sock", std::process::id()))
            .display()
            .to_string();
        let _ = fs::remove_file(&missing_sock);

        // 1. defer_if_missing: true при отсутствующем сокете сохраняет конфиг и возвращает Ok (без fail-on-boot race!)
        let proc_root = std::path::Path::new("/proc/sys");
        let resp_def = process_request(
            PrivilegedRequest::OpenNfqueueSockets {
                queue_ids: vec![100, 101],
                copy_range: 4096,
                queue_maxlen: 4096,
                handoff_socket: missing_sock.clone(),
                defer_if_missing: true,
            },
            &dp,
            &wd,
            proc_root,
            &[],
        )
        .await;
        assert!(
            matches!(resp_def, PrivilegedResponse::Ok { .. }),
            "expected deferred Ok, got {resp_def:?}"
        );
        {
            let guard = dp.lock().await;
            let active = guard
                .active_nfq_handoff
                .as_ref()
                .unwrap_or_else(|| panic!("active_nfq_handoff must be saved"));
            assert_eq!(active.queue_ids, vec![100, 101]);
            assert_eq!(active.handoff_socket, missing_sock);
        }

        // 2. 64 очереди принимаются (поддержка 64-ядерных серверов), а 65 очередей отклоняются (и НЕ портят active_nfq_handoff)!
        let q64: Vec<u16> = (100..164).collect();
        let resp_64 = process_request(
            PrivilegedRequest::OpenNfqueueSockets {
                queue_ids: q64.clone(),
                copy_range: 4096,
                queue_maxlen: 4096,
                handoff_socket: missing_sock.clone(),
                defer_if_missing: true,
            },
            &dp,
            &wd,
            proc_root,
            &[],
        )
        .await;
        assert!(
            matches!(resp_64, PrivilegedResponse::Ok { .. }),
            "64 queues must be accepted, got {resp_64:?}"
        );
        assert_eq!(
            dp.lock()
                .await
                .active_nfq_handoff
                .as_ref()
                .map(|c| c.queue_ids.len()),
            Some(64)
        );

        let q65: Vec<u16> = (100..165).collect();
        let resp_65 = process_request(
            PrivilegedRequest::OpenNfqueueSockets {
                queue_ids: q65,
                copy_range: 4096,
                queue_maxlen: 4096,
                handoff_socket: missing_sock.clone(),
                defer_if_missing: true,
            },
            &dp,
            &wd,
            proc_root,
            &[],
        )
        .await;
        assert!(
            matches!(resp_65, PrivilegedResponse::Error { .. }),
            "65 queues must be rejected, got {resp_65:?}"
        );
        assert_eq!(
            dp.lock()
                .await
                .active_nfq_handoff
                .as_ref()
                .map(|c| c.queue_ids.len()),
            Some(64),
            "invalid 65-queue request must not overwrite active_nfq_handoff"
        );

        // 3. Пустой список очередей очищает отложенную передачу NFQUEUE (IPS выключен)
        let resp_clear = process_request(
            PrivilegedRequest::OpenNfqueueSockets {
                queue_ids: vec![],
                copy_range: 4096,
                queue_maxlen: 4096,
                handoff_socket: missing_sock,
                defer_if_missing: true,
            },
            &dp,
            &wd,
            proc_root,
            &[],
        )
        .await;
        assert!(matches!(resp_clear, PrivilegedResponse::Ok { .. }));
        assert!(dp.lock().await.active_nfq_handoff.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn p0_ha_floating_vips_authorization_and_ifname_validation()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. Валидация безопасных имён Linux-интерфейсов (защита от path traversal в arp_notify)
        assert!(is_safe_linux_ifname("wan0"));
        assert!(is_safe_linux_ifname("eth0.100"));
        assert!(is_safe_linux_ifname("bond-wan_1"));
        assert!(!is_safe_linux_ifname(""));
        assert!(!is_safe_linux_ifname("all"));
        assert!(!is_safe_linux_ifname("default"));
        assert!(!is_safe_linux_ifname(".."));
        assert!(!is_safe_linux_ifname("../ip_forward"));
        assert!(!is_safe_linux_ifname("eth0/../../x"));
        assert!(!is_safe_linux_ifname("very-long-interface-name-16"));

        let dp = Arc::new(Mutex::new(SharedDataplaneState::default()));
        let wd = Arc::new(Mutex::new(TraceWatchdog::new(Arc::clone(&dp))));
        let proc_root = std::path::Path::new("/proc/sys");

        // 2. Без загруженной IR: _fwha (UID 946) НЕ может назначать или удалять произвольные floating_vips!
        let fwha_uid = ipc::resolve_allowed_uids(&["_fwha"], &[946])
            .into_iter()
            .next()
            .unwrap_or(946);
        let promote_unauth = process_request_for_peer(
            PrivilegedRequest::PromoteHaNode {
                entries: vec![],
                revoked_cidrs: vec![],
                quarantine_cidrs: vec![],
                revoked_labels: vec![],
                floating_vips: vec![("wan0".to_owned(), "198.51.100.10/32".parse()?)],
            },
            Some(fwha_uid),
            &dp,
            &wd,
            proc_root,
            &[],
        )
        .await;
        assert!(
            matches!(promote_unauth, PrivilegedResponse::Error { .. }),
            "_fwha must be rejected from arbitrary floating_vips without IR: {promote_unauth:?}"
        );

        let demote_traversal = process_request_for_peer(
            PrivilegedRequest::DemoteHaNode {
                floating_vips: vec![("../ip_forward".to_owned(), "198.51.100.10/32".parse()?)],
            },
            Some(0),
            &dp,
            &wd,
            proc_root,
            &[],
        )
        .await;
        assert!(
            matches!(demote_traversal, PrivilegedResponse::Error { .. }),
            "path-traversal ifname must be rejected: {demote_traversal:?}"
        );

        // 3. При загруженной IR: попытка подсунуть VIP, отсутствующий в active IR, строго отклоняется (403)!
        let cfg = empty_test_config("gw-ha-p0", "cl-ha-p0");
        let ir = compile_policy(&cfg, &CompileContext::default())
            .map_err(|e| format!("compile_policy: {e:?}"))?;
        dp.lock().await.last_ir = Some(ir);

        let promote_rogue_vip = process_request_for_peer(
            PrivilegedRequest::PromoteHaNode {
                entries: vec![],
                revoked_cidrs: vec![],
                quarantine_cidrs: vec![],
                revoked_labels: vec![],
                floating_vips: vec![("wan0".to_owned(), "203.0.113.99/32".parse()?)],
            },
            Some(fwha_uid),
            &dp,
            &wd,
            proc_root,
            &[],
        )
        .await;
        assert!(
            matches!(promote_rogue_vip, PrivilegedResponse::Error { .. }),
            "VIP absent from active IR must be rejected: {promote_rogue_vip:?}"
        );

        let demote_rogue_vip = process_request_for_peer(
            PrivilegedRequest::DemoteHaNode {
                floating_vips: vec![("wan0".to_owned(), "203.0.113.99/32".parse()?)],
            },
            Some(fwha_uid),
            &dp,
            &wd,
            proc_root,
            &[],
        )
        .await;
        assert!(
            matches!(demote_rogue_vip, PrivilegedResponse::Error { .. }),
            "Demote VIP absent from active IR must be rejected: {demote_rogue_vip:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn p1_dhcp_nflog_snooper_filter_nfq_sync_and_non_destructive_runtime_status()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::net::{IpAddr, Ipv4Addr};
        use std::os::unix::net::UnixListener as StdUnixListener;

        use firewall_config::{BridgePortSecurityConfig, BridgeProfileConfig};
        use firewall_netlink::NflogRawEvent;
        use firewall_services::BridgeBindingTable;

        // 1. Passive NFLOG group 21 DHCP snooping: accepts `"fw-dhcp4-snoop"` on trusted port and rejects `"L2_ROGUE_DHCP"`
        let mut dhcp_ack = vec![0u8; 20 + 8 + 256];
        // IPv4 header (20B, proto=UDP=17)
        dhcp_ack[0] = 0x45;
        let total_len = u16::try_from(dhcp_ack.len()).unwrap_or(0);
        dhcp_ack[2..4].copy_from_slice(&total_len.to_be_bytes());
        dhcp_ack[9] = 17;
        // UDP header (8B, sport=67, dport=68)
        dhcp_ack[20..22].copy_from_slice(&67u16.to_be_bytes());
        dhcp_ack[22..24].copy_from_slice(&68u16.to_be_bytes());
        let udp_len = u16::try_from(dhcp_ack.len() - 20).unwrap_or(0);
        dhcp_ack[24..26].copy_from_slice(&udp_len.to_be_bytes());
        // BOOTP/DHCPv4 ACK payload at offset 28
        let b = 28usize;
        dhcp_ack[b] = 2; // BOOTREPLY
        dhcp_ack[b + 1] = 1; // htype ethernet
        dhcp_ack[b + 2] = 6; // hlen 6
        dhcp_ack[b + 16..b + 20].copy_from_slice(&[10, 50, 0, 42]); // yiaddr
        dhcp_ack[b + 28..b + 34].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]); // chaddr
        dhcp_ack[b + 236..b + 240].copy_from_slice(&[99, 130, 83, 99]); // magic cookie
        dhcp_ack[b + 240..b + 243].copy_from_slice(&[53, 1, 5]); // DHCPACK
        dhcp_ack[b + 243..b + 249].copy_from_slice(&[51, 4, 0, 0, 0x0e, 0x10]); // lease 3600s
        dhcp_ack[b + 249] = 255;

        let profiles = vec![BridgeProfileConfig {
            bridge: "br0".to_owned(),
            ports: vec![
                BridgePortSecurityConfig {
                    name: "uplink0".to_owned(),
                    trusted_dhcp: true,
                    ..Default::default()
                },
                BridgePortSecurityConfig {
                    name: "access0".to_owned(),
                    trusted_dhcp: false,
                    dai: true,
                    dhcp_snooping: true,
                    ..Default::default()
                },
            ],
            ..Default::default()
        }];

        let sysfs_dir = std::env::temp_dir().join(format!("fw-dai-sysfs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&sysfs_dir);
        fs::create_dir_all(sysfs_dir.join("uplink0"))?;
        fs::write(sysfs_dir.join("uplink0/ifindex"), "11\n")?;
        fs::create_dir_all(sysfs_dir.join("access0"))?;
        fs::write(sysfs_dir.join("access0/ifindex"), "12\n")?;

        let mut table = BridgeBindingTable::new();
        // Rogue DHCP log MUST be ignored!
        let rogue_ev = NflogRawEvent {
            prefix: "L2_ROGUE_DHCP".to_owned(),
            indev_ifindex: 12,
            physindev_ifindex: 12,
            hw_header: Vec::new(),
            raw_l3_packet: dhcp_ack.clone(),
        };
        let rogue_diff = process_trusted_dhcp_nflog_event(
            &rogue_ev,
            &profiles,
            &mut table,
            1_750_000_000,
            &sysfs_dir,
        );
        assert!(
            rogue_diff.is_empty(),
            "L2_ROGUE_DHCP must never populate DAI"
        );

        // Trusted port `"fw-dhcp4-snoop"` populates DAI binding for access0!
        let trusted_ev = NflogRawEvent {
            prefix: "fw-dhcp4-snoop".to_owned(),
            indev_ifindex: 11,
            physindev_ifindex: 11,
            hw_header: Vec::new(),
            raw_l3_packet: dhcp_ack,
        };
        let ok_diff = process_trusted_dhcp_nflog_event(
            &trusted_ev,
            &profiles,
            &mut table,
            1_750_000_000,
            &sysfs_dir,
        );
        let _ = fs::remove_dir_all(&sysfs_dir);
        assert_eq!(ok_diff.added_v4.len(), 1);
        assert_eq!(
            ok_diff.added_v4[0],
            (
                "access0".to_owned(),
                [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
                Ipv4Addr::new(10, 50, 0, 42)
            )
        );
        assert_eq!(table.counts_v4_v6(), (1, 0));

        // 2. `send_nfqueue_desired_sync` delivers `b"SYNC" || desired_qids_be16...` with 0 FDs
        let sock_dir = std::env::temp_dir().join(format!("fw-nfq-sync-{}", std::process::id()));
        let _ = fs::remove_dir_all(&sock_dir);
        fs::create_dir_all(&sock_dir)?;
        let handoff_path = sock_dir.join("nfq-handoff.sock");
        let listener = StdUnixListener::bind(&handoff_path)?;
        let my_uid = rustix::process::geteuid().as_raw();
        let handoff_str = handoff_path.display().to_string();
        let sender =
            std::thread::spawn(move || send_nfqueue_desired_sync(&[0, 1], &handoff_str, &[my_uid]));
        let (srv_stream, _) = listener.accept()?;
        let (tag, fds) = recv_scm_rights_fds(&srv_stream, 64)?;
        sender.join().map_err(|_| "sender thread panic")??;
        let _ = fs::remove_dir_all(&sock_dir);
        assert!(fds.is_empty());
        assert_eq!(tag, vec![b'S', b'Y', b'N', b'C', 0, 0, 0, 1]);

        // 3. `GetRuntimeStatus` is non-destructive (preserves `pwru_events` and reports DAI/DNS counts)
        let dp = Arc::new(Mutex::new(SharedDataplaneState::default()));
        {
            let mut st = dp.lock().await;
            st.pwru_events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push_back(PwruDropRecordDto {
                    tstamp_ns: 123,
                    location_ptr: 0xdead,
                    drop_reason: 7,
                });
            st.dns_snoop_ips
                .insert(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 2_000_000_000);
            *st.bridge_bindings
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = table;
        }
        let wd = Arc::new(Mutex::new(TraceWatchdog::new(Arc::clone(&dp))));
        let rt_resp = process_request(
            PrivilegedRequest::GetRuntimeStatus,
            &dp,
            &wd,
            std::path::Path::new("/proc/sys"),
            &[],
        )
        .await;
        match rt_resp {
            PrivilegedResponse::Ok {
                runtime_status: Some(dto),
                ..
            } => {
                assert_eq!(dto.dai_bindings_v4_count, 1);
                assert_eq!(dto.dns_snoop_ips_count, 1);
            }
            other => panic!("unexpected GetRuntimeStatus response: {other:?}"),
        }
        assert_eq!(
            dp.lock()
                .await
                .pwru_events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len(),
            1,
            "GetRuntimeStatus must NEVER drain pwru_events"
        );
        Ok(())
    }
}
