//! 100% Pure-Rust Netlink Data Plane (`NFNL_SUBSYS_NFTABLES`, `ctnetlink`, `rtnetlink`, `nflog/nftrace`).
//! Запрещены любые вызовы `nft`/`ip`/`conntrack` CLI и любые GPL C-библиотеки (`libnftables`/`libnftnl`).

pub mod ct_client;
pub mod error;
pub mod nflog_trace;
pub mod nft_batch;
pub mod nft_compiler;
pub mod nft_expr;
pub mod nl_wire;
pub mod rt_reconciler;
pub mod uapi;

pub use ct_client::{ConntrackEntrySummary, CtNetlinkClient, parse_conntrack_entry};
pub use error::NetlinkError;
pub use nflog_trace::{NflogEvent, NftraceEvent, decode_nflog_packet, decode_nftrace_event};
pub use nft_batch::NftNetlinkClient;
pub use nft_compiler::{
    CompiledNftTable, NftChainSpec, NftCompileEnv, NftRuleSpec, NftSetSpec, SetElemSpec,
    compile_policy_to_nft,
};
pub use nl_wire::{NetlinkProto, NetlinkSocket, NlBuf, iter_nlas, iter_nlmsgs};
pub use rt_reconciler::{ReconcilePlan, RtNetlinkClient, build_reconcile_plan};

#[cfg(test)]
mod tests {
    use firewall_config::{
        AddressFamily, BogonsFilterMode, EndpointMatch, InterfaceConfig, InterfaceKind, L4Proto,
        NatMode, PortRange, RevokeMode, RuleAction, RuleChain, RuleConfig, SynProtectionConfig,
        ZoneConfig, ZoneRole, empty_test_config,
    };
    use ipnet::IpNet;
    use policy_ir::{CompileContext, compile_policy};

    use super::*;
    use crate::uapi::{NFNL_MSG_BATCH_BEGIN, NFNL_MSG_BATCH_END};

    fn net(s: &str) -> IpNet {
        match s.parse() {
            Ok(n) => n,
            Err(e) => panic!("bad ipnet {s}: {e}"),
        }
    }

    #[test]
    fn compiles_canonical_chains_and_builds_valid_netlink_batch() {
        let mut cfg = empty_test_config("gw-1", "cl-1");
        cfg.cluster_shared.zones = vec![
            ZoneConfig {
                name: "wan".to_owned(),
                role: ZoneRole::External,
                default_intra_zone_deny: true,
                bogons_filter: BogonsFilterMode::Strict,
            },
            ZoneConfig {
                name: "lan".to_owned(),
                role: ZoneRole::Internal,
                default_intra_zone_deny: true,
                bogons_filter: BogonsFilterMode::None,
            },
        ];
        cfg.node_local.interfaces = vec![
            InterfaceConfig {
                name: "wan0".to_owned(),
                kind: InterfaceKind::Physical,
                parent: None,
                vlan_id: None,
                vrf_table_id: None,
                zone: Some("wan".to_owned()),
                untagged_trunk: false,
                mtu: 1500,
                pci_or_mac_match: None,
                node_addresses: vec![net("198.51.100.2/24")],
                floating_vips: vec![],
                dhcp4_client: false,
                wan_slaac: false,
                ipv6_ra_server: false,
                master_vrf: None,
            },
            InterfaceConfig {
                name: "lan0".to_owned(),
                kind: InterfaceKind::Physical,
                parent: None,
                vlan_id: None,
                vrf_table_id: None,
                zone: Some("lan".to_owned()),
                untagged_trunk: false,
                mtu: 1500,
                pci_or_mac_match: None,
                node_addresses: vec![net("10.0.0.1/24")],
                floating_vips: vec![],
                dhcp4_client: false,
                wan_slaac: false,
                ipv6_ra_server: false,
                master_vrf: None,
            },
        ];
        cfg.cluster_shared.rules.push(RuleConfig {
            id: "lan-web".to_owned(),
            uid: None,
            chain: RuleChain::Forward,
            family: AddressFamily::Ipv4,
            ingress_zone: "lan".to_owned(),
            ingress_interface: None,
            egress_zone: "wan".to_owned(),
            egress_interface: None,
            nat_mode: NatMode::Routed,
            dnat_ref: None,
            source: EndpointMatch::Cidr(net("10.0.0.0/24")),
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
        });

        let ir = match compile_policy(&cfg, &CompileContext::default()) {
            Ok(ir) => ir,
            Err(e) => panic!("compile failed: {e:?}"),
        };
        let compiled = match compile_policy_to_nft(&ir, &NftCompileEnv::default(), "firewall") {
            Ok(c) => c,
            Err(e) => panic!("nft compile failed: {e}"),
        };

        assert_eq!(compiled.chains.len(), 6);
        let fwd_comments: Vec<&str> = compiled
            .rules
            .iter()
            .filter(|r| r.chain == "filter_forward")
            .map(|r| r.comment.as_str())
            .collect();
        let rev_pos = fwd_comments
            .iter()
            .position(|c| *c == "fwd-revoked-ct-label-drop");
        let est_pos = fwd_comments
            .iter()
            .position(|c| *c == "fwd-ct-estab-accept");
        assert!(rev_pos < est_pos);

        let Ok(mut client) = NftNetlinkClient::open() else {
            return;
        };
        let (bytes, acks) = client.build_apply_batch(&compiled, false, true);
        let parsed = match iter_nlmsgs(&bytes) {
            Ok(p) => p,
            Err(e) => panic!("bad wire: {e}"),
        };
        assert!(!acks.is_empty());
        assert_eq!(
            parsed.first().map(|m| m.nlmsg_type),
            Some(NFNL_MSG_BATCH_BEGIN)
        );
        assert_eq!(
            parsed.last().map(|m| m.nlmsg_type),
            Some(NFNL_MSG_BATCH_END)
        );
    }
}
