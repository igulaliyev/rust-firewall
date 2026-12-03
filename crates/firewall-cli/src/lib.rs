//! Консольный интерфейс администратора `firewall-cli` (`validate`/`diff`/`simulate`/`apply`/`confirm`/`rollback`/`revoke`/`backup`/`--ssh-dispatch`).

pub mod ssh_dispatch;

use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use firewall_agent::send_broker_rpc;
use firewall_config::{FirewallConfig, parse_strict_yaml};
use firewall_crypto::{
    HybridKeyPair, HybridPublicKey, RestoreBundleHeader, RestoreBundlePayload,
    decrypt_age_layer_offline, seal_dr_backup, verify_and_open_restore_bundle,
};
use firewall_privileged::PrivilegedRequest;
use packet_core::{
    FlowDirection, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP, SimulatedConnState,
    SimulatedPacket, TcpFlags,
};
use policy_core::{RuntimeEvaluationEnv, evaluate_packet};
use policy_ir::{CompileContext, CtRuleLabel, compile_policy, compute_semantic_diff};

use crate::ssh_dispatch::parse_ssh_dispatch_args;

#[derive(Parser, Debug)]
#[command(
    name = "firewall-cli",
    version,
    about = "Консольное управление Rust XDP/NFT Firewall"
)]
pub struct Cli {
    /// Диспетчер принудительного выполнения для OpenSSH ForceCommand (`_fwcli`), без /bin/sh.
    #[arg(long = "ssh-dispatch")]
    pub ssh_dispatch: bool,

    #[arg(long = "broker-sock", default_value = "/run/firewall/privileged.sock")]
    pub broker_sock: PathBuf,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Строгая проверка YAML/JSON и кросс-валидация PolicyIr без применения.
    Validate { file: PathBuf },
    /// Семантический diff двух конфигураций.
    Diff {
        old_file: PathBuf,
        new_file: PathBuf,
    },
    /// Packet Flow Simulator (dry-run трассировка через эталонный `policy-core`).
    Simulate {
        file: PathBuf,
        #[arg(long)]
        src: IpAddr,
        #[arg(long)]
        dst: IpAddr,
        #[arg(long, default_value = "tcp")]
        proto: String,
        #[arg(long)]
        sport: Option<u16>,
        #[arg(long)]
        dport: Option<u16>,
        #[arg(long = "iif", default_value = "lan0")]
        ingress_iface: String,
    },
    /// Применение конфигурации через `firewall-privileged`.
    Apply {
        file: PathBuf,
        #[arg(long = "table", default_value = "firewall")]
        table_name: String,
    },
    /// Статус брокера / активного датаплейна.
    Status,
    /// Отзыв активного правила по 128-бит CtRuleLabel.
    Revoke {
        #[arg(long = "rule-uid")]
        rule_uid: u32,
        #[arg(long = "rule-gen")]
        rule_gen: u32,
        #[arg(long = "table", default_value = "firewall")]
        table_name: String,
    },
    /// Офлайн зашифрованный DR-бэкап (`age1pq1...`).
    Backup {
        #[command(subcommand)]
        action: BackupCommands,
    },
}

#[derive(Subcommand, Debug)]
pub enum BackupCommands {
    /// Создаёт PQ age1pq1 DR-архив конфигурации.
    Encrypt {
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long = "out")]
        output: PathBuf,
        #[arg(long = "recipient")]
        recipient_age1pq: String,
        #[arg(long = "epoch", default_value_t = 1)]
        epoch: u64,
    },
    /// Расшифровывает и проверяет подпись DR-архива (offline break-glass).
    Decrypt {
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long = "out")]
        output: PathBuf,
        #[arg(long = "identity-file")]
        identity_file: PathBuf,
        #[arg(long = "pubkey-file")]
        pubkey_file: PathBuf,
        #[arg(long = "min-epoch", default_value_t = 0)]
        min_epoch: u64,
    },
}

pub fn load_config_from_file(path: &PathBuf) -> Result<FirewallConfig, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    if path.extension().and_then(|s| s.to_str()) == Some("json") {
        serde_json::from_str(&raw).map_err(|e| format!("json parse: {e}"))
    } else {
        parse_strict_yaml(&raw).map_err(|e| e.to_string())
    }
}

pub async fn execute_cli(cli: Cli) -> Result<String, String> {
    if cli.ssh_dispatch {
        let orig = std::env::var("SSH_ORIGINAL_COMMAND")
            .map_err(|_| "SSH_ORIGINAL_COMMAND не задана".to_owned())?;
        let args = parse_ssh_dispatch_args(&orig).map_err(|e| e.to_string())?;
        let mut full_argv = vec!["firewall-cli".to_owned()];
        full_argv.extend(args);
        let parsed = Cli::try_parse_from(full_argv).map_err(|e| e.to_string())?;
        return Box::pin(execute_cli_command(parsed)).await;
    }
    execute_cli_command(cli).await
}

async fn execute_cli_command(cli: Cli) -> Result<String, String> {
    let Some(cmd) = cli.command else {
        return Err("не указана подкоманда (используйте --help)".to_owned());
    };

    match cmd {
        Commands::Validate { file } => {
            let cfg = load_config_from_file(&file)?;
            let ir = compile_policy(&cfg, &CompileContext::default())
                .map_err(|errs| format!("ошибки валидации ({}): {:?}", errs.len(), errs))?;
            Ok(format!(
                "VALID: rules={} zones={} interfaces={}",
                ir.rules.len(),
                ir.zones.len(),
                ir.network.ordered_interfaces.len()
            ))
        }
        Commands::Diff { old_file, new_file } => {
            let old_ir = compile_policy(
                &load_config_from_file(&old_file)?,
                &CompileContext::default(),
            )
            .map_err(|e| format!("{e:?}"))?;
            let new_ir = compile_policy(
                &load_config_from_file(&new_file)?,
                &CompileContext::default(),
            )
            .map_err(|e| format!("{e:?}"))?;
            let diff = compute_semantic_diff(&old_ir.rules, &new_ir.rules, &new_ir.objects);
            serde_json::to_string_pretty(&diff).map_err(|e| e.to_string())
        }
        Commands::Simulate {
            file,
            src,
            dst,
            proto,
            sport,
            dport,
            ingress_iface,
        } => {
            let cfg = load_config_from_file(&file)?;
            let ir =
                compile_policy(&cfg, &CompileContext::default()).map_err(|e| format!("{e:?}"))?;
            let proto_num = match proto.to_ascii_lowercase().as_str() {
                "tcp" => PROTO_TCP,
                "udp" => PROTO_UDP,
                "icmp" => PROTO_ICMP,
                "icmpv6" => PROTO_ICMPV6,
                other => return Err(format!("неподдерживаемый протокол: {other}")),
            };
            let pkt = SimulatedPacket {
                ingress_iface,
                vrf_name: None,
                src_ip: src,
                dst_ip: dst,
                proto: proto_num,
                src_port: sport,
                dst_port: dport,
                tcp_flags: if proto_num == PROTO_TCP {
                    Some(TcpFlags(TcpFlags::SYN))
                } else {
                    None
                },
                tcp_mss: Some(1460),
                icmp_type: None,
                icmp_code: None,
                icmp_payload_len: 0,
                pmtud_mtu: None,
                hoplimit_or_ttl: 64,
                is_fragment: false,
                conn_state: SimulatedConnState::New,
                direction: FlowDirection::Original,
                is_dnat_marked: false,
                ct_rule_uid: None,
                ct_rule_gen: None,
            };
            let trace = evaluate_packet(&ir, &RuntimeEvaluationEnv::default(), &pkt);
            serde_json::to_string_pretty(&trace).map_err(|e| e.to_string())
        }
        Commands::Apply { file, table_name } => {
            let cfg = load_config_from_file(&file)?;
            let ir =
                compile_policy(&cfg, &CompileContext::default()).map_err(|e| format!("{e:?}"))?;
            let req = PrivilegedRequest::ApplyDataplane {
                ir: Box::new(ir),
                env: Box::default(),
                table_name,
                reconcile_routes: true,
                apply_sysctls: true,
            };
            let resp = send_broker_rpc(&cli.broker_sock, &req)
                .await
                .map_err(|e| e.to_string())?;
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())
        }
        Commands::Status => {
            let resp = send_broker_rpc(&cli.broker_sock, &PrivilegedRequest::Ping)
                .await
                .map_err(|e| e.to_string())?;
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())
        }
        Commands::Revoke {
            rule_uid,
            rule_gen,
            table_name,
        } => {
            let req = PrivilegedRequest::RevokeImmediate {
                table_name,
                labels: vec![CtRuleLabel::new(rule_uid, rule_gen)],
            };
            let resp = send_broker_rpc(&cli.broker_sock, &req)
                .await
                .map_err(|e| e.to_string())?;
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())
        }
        Commands::Backup { action } => match action {
            BackupCommands::Encrypt {
                input,
                output,
                recipient_age1pq,
                epoch,
            } => {
                let cfg = load_config_from_file(&input)?;
                let kp = HybridKeyPair::generate().map_err(|e| e.to_string())?;
                let header = RestoreBundleHeader {
                    cluster_id: cfg.cluster_shared.cluster_id.clone(),
                    node_id: cfg.node_local.node_id.clone(),
                    security_epoch: epoch,
                    backup_generation: epoch,
                    schema_version: cfg.version,
                    created_at_utc: "unix:0".to_owned(),
                };
                let payload = RestoreBundlePayload {
                    core_config_json: serde_json::to_value(&cfg).map_err(|e| e.to_string())?,
                    secrets_bundle: None,
                };
                let ciphertext = seal_dr_backup(&kp, &header, &payload, &[recipient_age1pq])
                    .map_err(|e| e.to_string())?;
                fs::write(&output, ciphertext).map_err(|e| e.to_string())?;
                Ok(format!(
                    "DR backup encrypted -> {} (epoch={epoch})",
                    output.display()
                ))
            }
            BackupCommands::Decrypt {
                input,
                output,
                identity_file,
                pubkey_file,
                min_epoch,
            } => {
                let ciphertext = fs::read(&input).map_err(|e| e.to_string())?;
                let id_str = fs::read_to_string(&identity_file).map_err(|e| e.to_string())?;
                let pk_bytes = fs::read(&pubkey_file).map_err(|e| e.to_string())?;
                let pubkey: HybridPublicKey =
                    serde_json::from_slice(&pk_bytes).map_err(|e| e.to_string())?;
                let inner_json =
                    decrypt_age_layer_offline(&ciphertext, &id_str).map_err(|e| e.to_string())?;
                let (hdr, payload) =
                    verify_and_open_restore_bundle(&inner_json, &pubkey, min_epoch)
                        .map_err(|e| e.to_string())?;
                let out_json = serde_json::to_vec_pretty(&payload.core_config_json)
                    .map_err(|e| e.to_string())?;
                fs::write(&output, &out_json).map_err(|e| e.to_string())?;
                Ok(format!(
                    "DR backup decrypted -> {} (epoch={})",
                    output.display(),
                    hdr.security_epoch
                ))
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh_dispatch::SshDispatchError;

    #[test]
    fn ssh_dispatch_rejects_shell_injections_and_allows_whitelisted_commands() {
        assert_eq!(
            parse_ssh_dispatch_args("status; rm -rf /"),
            Err(SshDispatchError::ForbiddenMetacharacter(';'))
        );
        assert_eq!(
            parse_ssh_dispatch_args("validate foo.yaml | cat"),
            Err(SshDispatchError::ForbiddenMetacharacter('|'))
        );
        assert_eq!(
            parse_ssh_dispatch_args("bash -i"),
            Err(SshDispatchError::SubcommandNotAllowed("bash".to_owned()))
        );
        let ok = parse_ssh_dispatch_args("revoke --rule-uid 10 --rule-gen 2");
        assert_eq!(
            ok,
            Ok(vec![
                "revoke".to_owned(),
                "--rule-uid".to_owned(),
                "10".to_owned(),
                "--rule-gen".to_owned(),
                "2".to_owned()
            ])
        );
    }
}
