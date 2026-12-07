//! Консольный интерфейс администратора `firewall-cli`
//! (`validate`/`diff`/`simulate`/`apply`/`confirm`/`rollback`/`revoke`/`crypto-shred`/`backup`/`update-health-check`/`--ssh-dispatch`).

pub mod ssh_dispatch;

use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::net::IpAddr;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use aws_lc_rs::digest;
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use clap::{Parser, Subcommand};
use firewall_agent::{
    AgentRequest, AgentResponse, current_unix_sec, send_agent_rpc_blocking, send_broker_rpc,
};
use firewall_config::{FirewallConfig, MAX_CONFIG_BYTES, parse_strict_json, parse_strict_yaml};
use firewall_crypto::{
    HybridKeyMaterial, HybridKeyPair, HybridPublicKey, RestoreBundleHeader, RestoreBundlePayload,
    RestoreVerifyPolicy, decrypt_age_layer_offline, seal_dr_backup,
    verify_and_open_restore_bundle_with_policy,
};
use firewall_privileged::{PrivilegedRequest, PrivilegedResponse};
use firewall_update::SlotManager;
use packet_core::{
    FlowDirection, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP, SimulatedConnState,
    SimulatedPacket, TcpFlags,
};
use policy_core::{RuntimeEvaluationEnv, evaluate_packet};
use policy_ir::{CompileContext, CtRuleLabel, compile_policy, compute_semantic_diff};
use zeroize::Zeroizing;

use crate::ssh_dispatch::{parse_ssh_dispatch_args, tokenize_no_shell};

/// Максимальный размер считываемого ключа / бэкапа в CLI (16 МиБ).
const MAX_CLI_FILE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Parser, Debug)]
#[command(
    name = "firewall-cli",
    version,
    about = "Консольное управление Rust NGFW (NFT / L7 IPS)"
)]
pub struct Cli {
    /// Диспетчер принудительного выполнения для OpenSSH (`_fwcli`), без /bin/sh.
    #[arg(long = "ssh-dispatch")]
    pub ssh_dispatch: bool,

    /// Идентификатор администратора, передаваемый через `authorized_keys` (`command="... --admin-id <id>"`).
    #[arg(long = "admin-id")]
    pub admin_id: Option<String>,

    /// Обёртка `-c "<forced-command>"`, передаваемая OpenSSH при login shell `_fwcli` (`/usr/bin/firewall-cli`).
    #[arg(short = 'c', hide = true)]
    pub login_shell_cmd: Option<String>,

    /// Явный break-glass/lab режим прямого обращения к `firewall-privileged` (запрещён в `--ssh-dispatch`!).
    #[arg(long = "direct-broker", default_value_t = false)]
    pub direct_broker: bool,

    #[arg(long = "broker-sock", default_value = "/run/firewall/privileged.sock")]
    pub broker_sock: PathBuf,

    #[arg(long = "agent-sock", default_value = "/run/firewall/agent.sock")]
    pub agent_sock: PathBuf,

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
    /// Применение конфигурации через `firewall-agent` (commit-confirm) или напрямую через брокер при `--direct-broker`.
    Apply {
        file: PathBuf,
        #[arg(long = "table", default_value = "firewall")]
        table_name: String,
        #[arg(long = "ttl", default_value_t = 120)]
        confirm_ttl_secs: u64,
        #[arg(long = "base-rev")]
        expected_base_rev_id: Option<u64>,
    },
    /// Подтверждение ожидающего commit-confirm коммита.
    Confirm {
        #[arg(long = "golden", default_value_t = false)]
        golden: bool,
    },
    /// Немедленный откат ожидающего commit-confirm коммита.
    Rollback,
    /// Проверка здоровья после A/B обновления (`firewall-update-health.service`) и фиксация слота.
    UpdateHealthCheck {
        #[arg(long = "state-dir", default_value = "/var/lib/firewall")]
        state_dir: PathBuf,
        #[arg(long = "esp-loader-dir")]
        esp_loader_dir: Option<PathBuf>,
    },
    /// Статус оркестратора (или брокера при `--direct-broker`).
    Status,
    /// Отзыв активного правила по 128-бит CtRuleLabel (с сохранением в RevocationOverlayV1 через agent).
    Revoke {
        #[arg(long = "rule-uid")]
        rule_uid: u32,
        #[arg(long = "rule-gen")]
        rule_gen: u32,
        #[arg(long = "table", default_value = "firewall")]
        table_name: String,
    },
    /// Необратимое аппаратное криптографическое уничтожение (`TPM Crypto-Shred` + затирание LUKS2 header).
    CryptoShred {
        #[arg(long = "luks2-header")]
        luks2_header_path: Option<PathBuf>,
    },
    /// Офлайн зашифрованный DR-бэкап (`age1pq1...`).
    Backup {
        #[command(subcommand)]
        action: BackupCommands,
    },
    /// P1: Серверные черновики (`Multi-Draft`) и асинхронный `Four-Eyes` (24ч).
    Draft {
        #[command(subcommand)]
        action: DraftCommands,
    },
    /// P1: Управление Active/Passive кластером HA (`status`, `force-promote`).
    Ha {
        #[command(subcommand)]
        action: HaCommands,
    },
    /// P1: Безопасная диагностика (`Filter AST`, `pcap-banner`, `looking-glass`).
    Diag {
        #[command(subcommand)]
        action: DiagCommands,
    },
    /// P1: Threat Intelligence & GeoIP (`status`, `guardrails-check`).
    Ti {
        #[arg(long = "action", default_value = "status")]
        action: String,
    },
    /// P1: Телеметрия (`status`, `diode-check`).
    Telemetry {
        #[arg(long = "action", default_value = "status")]
        action: String,
    },
    /// P2: Диагностика VLAN-aware Bridge/SVI, DAI и `mstpd` UDS.
    Bridge {
        #[arg(long = "action", default_value = "status")]
        action: String,
        #[arg(long = "mstpd-sock", default_value = "/var/run/mstpd.sock")]
        mstpd_sock: PathBuf,
    },
    /// P2: Инспекция Multi-Tenant VRF-Lite (`1001..2000`) и BGP FlowSpec RX.
    Vrf {
        #[arg(long = "action", default_value = "status")]
        action: String,
    },
    /// P2: Статус eBPF-ускорения (`XDP`, `TC EDT`, `TC RTT`, `pwru`).
    Ebpf {
        #[arg(long = "action", default_value = "status")]
        action: String,
    },
    /// P2: Генерация нативного `RFC 9449 DPoP` proof (`Ed25519`, `Zeroizing`) для CLI/API.
    DpopProof {
        #[arg(long = "htm", default_value = "GET")]
        htm: String,
        #[arg(long = "htu")]
        htu: String,
        #[arg(long = "access-token")]
        access_token: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum DraftCommands {
    /// Показать список активных черновиков (макс. 16).
    List,
    /// Проверить `Semantic Diff + Canary` файла конфигурации против базового.
    Check {
        file: PathBuf,
        #[arg(long = "base-rev", default_value_t = 0)]
        base_rev: u64,
    },
}

#[derive(Subcommand, Debug)]
pub enum HaCommands {
    /// Показать состояние узла HA и `preempt: false`.
    Status,
    /// Аварийный `ha force-promote` (требует `Superadmin`/`BreakGlass` + `Step-Up FIDO2`).
    ForcePromote {
        #[arg(long = "reason")]
        reason: String,
        #[arg(long = "fido2-verified", default_value_t = false)]
        fido2_verified: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum DiagCommands {
    /// Статус баннера захвата PCAP (`HeadersOnly` vs `FullPayload`).
    PcapBanner,
    /// Read-only BIRD 2 Looking Glass (`show protocols all`).
    LookingGlass {
        #[arg(long = "bird-sock", default_value = "/run/bird/bird.ctl")]
        bird_sock: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
pub enum BackupCommands {
    /// Создаёт PQ age1pq1 DR-архив провалидированной конфигурации.
    Encrypt {
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long = "out")]
        output: PathBuf,
        #[arg(long = "recipient")]
        recipient_age1pq: String,
        #[arg(long = "epoch", default_value_t = 1)]
        epoch: u64,
        /// Путь к JSON-файлу гибридного ключа подписи (`HybridKeyMaterial`).
        #[arg(long = "signing-key-file")]
        signing_key_file: Option<PathBuf>,
        /// Если `--signing-key-file` не задан, сгенерировать ключ и сохранить публичную часть (`HybridPublicKey`) сюда.
        #[arg(long = "keygen-out")]
        keygen_out: Option<PathBuf>,
    },
    /// Расшифровывает и проверяет подпись DR-архива (offline break-glass), сохраняя результат с правами `0o600`.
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
        #[arg(long = "cluster-id")]
        expected_cluster_id: Option<String>,
        #[arg(long = "node-id")]
        expected_node_id: Option<String>,
    },
}

/// Читает и строго парсит конфигурацию (с защитой от симлинков, спецфайлов, OOM и дубликатов JSON/YAML ключей).
pub fn load_config_from_file(path: &Path) -> Result<FirewallConfig, String> {
    let raw_bytes = read_bounded_no_symlink(path, MAX_CONFIG_BYTES as u64)?;
    let raw = String::from_utf8(raw_bytes)
        .map_err(|e| format!("некорректный UTF-8 в {}: {e}", path.display()))?;
    if path.extension().and_then(|s| s.to_str()) == Some("json") {
        parse_strict_json(raw.as_bytes()).map_err(|e| e.to_string())
    } else {
        parse_strict_yaml(&raw).map_err(|e| e.to_string())
    }
}

pub async fn execute_cli(cli: Cli) -> Result<String, String> {
    // OpenSSH при login shell `_fwcli` (`/usr/bin/firewall-cli`) вызывает:
    // `/usr/bin/firewall-cli -c "/usr/bin/firewall-cli --ssh-dispatch --admin-id <id>"`
    if let Some(raw_forced) = cli.login_shell_cmd {
        let mut tokens = tokenize_no_shell(&raw_forced).map_err(|e| e.to_string())?;
        if tokens
            .first()
            .is_some_and(|t| t == "/usr/bin/firewall-cli" || t == "firewall-cli")
        {
            tokens[0] = "firewall-cli".to_owned();
        } else {
            return Err(
                "login-shell обёртка `-c` разрешает запуск строго /usr/bin/firewall-cli --ssh-dispatch"
                    .to_owned(),
            );
        }
        let inner = Cli::try_parse_from(tokens).map_err(|e| e.to_string())?;
        if !inner.ssh_dispatch {
            return Err("login-shell обёртка `-c` требует флага --ssh-dispatch".to_owned());
        }
        return Box::pin(execute_cli(inner)).await;
    }
    if cli.ssh_dispatch {
        let admin_id = cli
            .admin_id
            .or_else(|| std::env::var("FW_ADMIN_ID").ok())
            .ok_or_else(|| {
                "SSH dispatch требует --admin-id <id> (из authorized_keys) или FW_ADMIN_ID"
                    .to_owned()
            })?;
        if admin_id.trim().is_empty() {
            return Err("пустой admin_id в --ssh-dispatch".to_owned());
        }
        let orig = std::env::var("SSH_ORIGINAL_COMMAND")
            .map_err(|_| "SSH_ORIGINAL_COMMAND не задана".to_owned())?;
        let args = parse_ssh_dispatch_args(&orig).map_err(|e| e.to_string())?;
        let mut full_argv = vec!["firewall-cli".to_owned()];
        full_argv.extend(args);
        let mut parsed = Cli::try_parse_from(full_argv).map_err(|e| e.to_string())?;
        // Принудительно фиксируем доверенные пути сокетов и отключаем --direct-broker!
        parsed.broker_sock = cli.broker_sock;
        parsed.agent_sock = cli.agent_sock;
        parsed.ssh_dispatch = true;
        parsed.admin_id = Some(admin_id.clone());
        parsed.login_shell_cmd = None;
        parsed.direct_broker = false;

        let ssh_conn = std::env::var("SSH_CONNECTION").map_err(|_| {
            "SSH ForceCommand требует установленной переменной SSH_CONNECTION (fail-closed)"
                .to_owned()
        })?;
        enforce_ssh_dispatch_policy(
            &parsed.agent_sock,
            &admin_id,
            &ssh_conn,
            parsed.command.as_ref(),
        )?;
        return Box::pin(execute_cli_command(parsed)).await;
    }
    execute_cli_command(cli).await
}

/// Fail-closed авторизация SSH ForceCommand строго через `firewall-agent` (`AgentRequest::AuthorizeSshCommand`)
/// с обязательным `SSH_CONNECTION` и белым списком директорий (`/etc/firewall`, `/var/lib/firewall/staging`).
pub fn enforce_ssh_dispatch_policy(
    agent_sock: &Path,
    admin_id: &str,
    ssh_connection: &str,
    cmd: Option<&Commands>,
) -> Result<(), String> {
    let Some(cmd) = cmd else {
        return Err("не указана подкоманда".to_owned());
    };

    let peer_ip = ssh_connection
        .split_whitespace()
        .next()
        .ok_or_else(|| "пустая переменная SSH_CONNECTION".to_owned())?
        .parse::<IpAddr>()
        .map_err(|e| format!("некорректный IP клиента в SSH_CONNECTION: {e}"))?;

    // В режиме --ssh-dispatch запрещаем чтение файлов вне белых директорий конфигурации
    let check_ssh_path = |p: &Path| -> Result<(), String> {
        let canonical =
            fs::canonicalize(p).map_err(|e| format!("недоступный путь {}: {e}", p.display()))?;
        let allowed = canonical.starts_with("/etc/firewall")
            || canonical.starts_with("/var/lib/firewall/staging");
        if !allowed {
            return Err(format!(
                "SSH ForceCommand запрещает чтение произвольных путей ОС: {}",
                p.display()
            ));
        }
        Ok(())
    };

    let (subcommand, is_emergency_revoke) = match cmd {
        Commands::Validate { file } => {
            check_ssh_path(file)?;
            ("validate", false)
        }
        Commands::Simulate { file, .. } => {
            check_ssh_path(file)?;
            ("simulate", false)
        }
        Commands::Diff { old_file, new_file } => {
            check_ssh_path(old_file)?;
            check_ssh_path(new_file)?;
            ("diff", false)
        }
        Commands::Status => ("status", false),
        Commands::Confirm { .. } => ("confirm", false),
        Commands::Rollback => ("rollback", false),
        Commands::Revoke { .. } => ("revoke", true),
        Commands::CryptoShred { .. }
        | Commands::Apply { .. }
        | Commands::Backup { .. }
        | Commands::UpdateHealthCheck { .. }
        | Commands::Ha {
            action: HaCommands::ForcePromote { .. },
        } => {
            return Err("подкоманда запрещена в режиме --ssh-dispatch".to_owned());
        }
        Commands::Draft { action } => {
            if let DraftCommands::Check { file, .. } = action {
                check_ssh_path(file)?;
            }
            ("draft", false)
        }
        Commands::Ha {
            action: HaCommands::Status,
        } => ("ha-status", false),
        Commands::Diag { .. } => ("diag", false),
        Commands::Ti { .. } => ("ti", false),
        Commands::Telemetry { .. } => ("telemetry", false),
        Commands::Bridge { .. } => ("bridge", false),
        Commands::Vrf { .. } => ("vrf", false),
        Commands::Ebpf { .. } => ("ebpf", false),
        Commands::DpopProof { .. } => {
            return Err("подкоманда dpop-proof запрещена в режиме --ssh-dispatch".to_owned());
        }
    };

    // Fail-closed RPC к единому владельцу активной политики и RevocationOverlayV1 (`firewall-agent`)
    let auth_req = AgentRequest::AuthorizeSshCommand {
        peer_ip,
        username: admin_id.to_owned(),
        subcommand: subcommand.to_owned(),
        is_emergency_revoke,
    };
    match send_agent_rpc_blocking(agent_sock, &auth_req) {
        Ok(AgentResponse::Ok { .. }) => Ok(()),
        Ok(AgentResponse::Error { message }) => Err(message),
        Err(e) => Err(format!(
            "авторизация SSH ForceCommand отклонена (fail-closed, agent.sock недоступен): {e}"
        )),
    }
}

fn format_agent_response(resp: AgentResponse) -> Result<String, String> {
    match resp {
        AgentResponse::Ok { .. } => serde_json::to_string_pretty(&resp).map_err(|e| e.to_string()),
        AgentResponse::Error { message } => Err(message),
    }
}

fn format_broker_response(resp: PrivilegedResponse) -> Result<String, String> {
    match resp {
        PrivilegedResponse::Ok { .. } => {
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())
        }
        PrivilegedResponse::Error { message } => Err(message),
    }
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
        Commands::Apply {
            file,
            table_name,
            confirm_ttl_secs,
            expected_base_rev_id,
        } => {
            let cfg = load_config_from_file(&file)?;
            // Без явного `--direct-broker` всегда идём строго через `firewall-agent` (никакого тихого fallback!)
            if !cli.direct_broker {
                let req = AgentRequest::StageCommitConfirm {
                    config: Box::new(cfg),
                    expected_base_rev_id,
                    admin_source_ip: None,
                    confirm_ttl_secs,
                    four_eyes_verified: false,
                };
                let resp =
                    send_agent_rpc_blocking(&cli.agent_sock, &req).map_err(|e| e.to_string())?;
                return format_agent_response(resp);
            }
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
            format_broker_response(resp)
        }
        Commands::Confirm { golden } => {
            let resp = send_agent_rpc_blocking(
                &cli.agent_sock,
                &AgentRequest::ConfirmPending {
                    mark_as_golden: golden,
                },
            )
            .map_err(|e| e.to_string())?;
            format_agent_response(resp)
        }
        Commands::Rollback => {
            let resp = send_agent_rpc_blocking(&cli.agent_sock, &AgentRequest::RollbackPending)
                .map_err(|e| e.to_string())?;
            format_agent_response(resp)
        }
        Commands::UpdateHealthCheck {
            state_dir,
            esp_loader_dir,
        } => {
            let mgr = match esp_loader_dir {
                Some(esp) => SlotManager::with_esp_loader_dir(&state_dir, esp),
                None => SlotManager::new(&state_dir),
            };
            let agent_ok = matches!(
                send_agent_rpc_blocking(&cli.agent_sock, &AgentRequest::HealthCheck),
                Ok(AgentResponse::Ok { .. })
            );
            // Различаем настроенный узел (есть revisions/slot-{a,b}/index.json -> политика обязана быть активна без Boot Lockdown)
            // и первичный OOBE-запуск (политик нет -> брокер обязан держать Boot Lockdown активным).
            let has_configured_revisions = state_dir.join("revisions/slot-a/index.json").exists()
                || state_dir.join("revisions/slot-b/index.json").exists()
                || state_dir.join("revisions/index.json").exists();
            let broker_ok =
                match send_broker_rpc(&cli.broker_sock, &PrivilegedRequest::GetStatus).await {
                    Ok(PrivilegedResponse::Ok {
                        boot_lockdown,
                        has_active_policy,
                        ..
                    }) => {
                        if has_configured_revisions {
                            !boot_lockdown && has_active_policy
                        } else {
                            boot_lockdown
                        }
                    }
                    _ => false,
                };
            let healthy = agent_ok && broker_ok;
            let action = mgr
                .evaluate_boot_attempt(healthy)
                .map_err(|e| e.to_string())?;
            if !healthy {
                return Err(format!(
                    "health check failed (agent_ok={agent_ok}, broker_ok={broker_ok}, configured={has_configured_revisions}): action={action:?}"
                ));
            }
            let st = mgr.load().map_err(|e| e.to_string())?;
            serde_json::to_string_pretty(&serde_json::json!({
                "action": format!("{action:?}"),
                "slot_state": st,
            }))
            .map_err(|e| e.to_string())
        }
        Commands::Status => {
            if !cli.direct_broker {
                let resp = send_agent_rpc_blocking(&cli.agent_sock, &AgentRequest::GetStatus)
                    .map_err(|e| e.to_string())?;
                return format_agent_response(resp);
            }
            let resp = send_broker_rpc(&cli.broker_sock, &PrivilegedRequest::GetStatus)
                .await
                .map_err(|e| e.to_string())?;
            format_broker_response(resp)
        }
        Commands::Revoke {
            rule_uid,
            rule_gen,
            table_name,
        } => {
            let label = CtRuleLabel::new(rule_uid, rule_gen);
            if !cli.direct_broker {
                let req = AgentRequest::EmergencyRevoke {
                    cidr: None,
                    label: Some(label),
                    subject: None,
                    cert_x5t_s256: None,
                    key_id: None,
                };
                let resp =
                    send_agent_rpc_blocking(&cli.agent_sock, &req).map_err(|e| e.to_string())?;
                return format_agent_response(resp);
            }
            let req = PrivilegedRequest::RevokeImmediate {
                table_name,
                labels: vec![label],
            };
            let resp = send_broker_rpc(&cli.broker_sock, &req)
                .await
                .map_err(|e| e.to_string())?;
            format_broker_response(resp)
        }
        Commands::CryptoShred { luks2_header_path } => {
            let path_str = luks2_header_path.map(|p| p.to_string_lossy().into_owned());
            if !cli.direct_broker {
                let req = AgentRequest::CryptoShred {
                    luks2_header_path: path_str,
                };
                let resp =
                    send_agent_rpc_blocking(&cli.agent_sock, &req).map_err(|e| e.to_string())?;
                return format_agent_response(resp);
            }
            let req = PrivilegedRequest::CryptoShred {
                luks2_header_path: path_str,
            };
            let resp = send_broker_rpc(&cli.broker_sock, &req)
                .await
                .map_err(|e| e.to_string())?;
            format_broker_response(resp)
        }
        Commands::Backup { action } => match action {
            BackupCommands::Encrypt {
                input,
                output,
                recipient_age1pq,
                epoch,
                signing_key_file,
                keygen_out,
            } => {
                let cfg = load_config_from_file(&input)?;
                // Обязательная кросс-валидация политики ДО создания DR-архива!
                compile_policy(&cfg, &CompileContext::default())
                    .map_err(|errs| format!("конфигурация невалидна для бэкапа: {errs:?}"))?;

                let kp = if let Some(key_path) = signing_key_file {
                    let raw = Zeroizing::new(read_bounded_no_symlink(&key_path, 1024 * 1024)?);
                    let mat: HybridKeyMaterial = serde_json::from_slice(&raw)
                        .map_err(|e| format!("signing key JSON: {e}"))?;
                    HybridKeyPair::from_material(&mat).map_err(|e| e.to_string())?
                } else if let Some(pub_out) = keygen_out {
                    let generated = HybridKeyPair::generate().map_err(|e| e.to_string())?;
                    let pub_bytes = serde_json::to_vec_pretty(&generated.public_key())
                        .map_err(|e| e.to_string())?;
                    write_file_0600_no_symlink(&pub_out, &pub_bytes)?;
                    generated
                } else {
                    return Err(
                        "укажите --signing-key-file <path> или --keygen-out <pubkey.json> (эфемерный ключ без сохранения публичной части запрещён)"
                            .to_owned(),
                    );
                };

                let header = RestoreBundleHeader {
                    cluster_id: cfg.cluster_shared.cluster_id.clone(),
                    node_id: cfg.node_local.node_id.clone(),
                    security_epoch: epoch,
                    backup_generation: epoch,
                    schema_version: cfg.version,
                    created_at_utc: format!("unix:{}", current_unix_sec()),
                };
                let payload = RestoreBundlePayload {
                    core_config_json: serde_json::to_value(&cfg).map_err(|e| e.to_string())?,
                    secrets_bundle: None,
                };
                let ciphertext = seal_dr_backup(&kp, &header, &payload, &[recipient_age1pq])
                    .map_err(|e| e.to_string())?;
                write_file_0600_no_symlink(&output, &ciphertext)?;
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
                expected_cluster_id,
                expected_node_id,
            } => {
                let ciphertext = read_bounded_no_symlink(&input, MAX_CLI_FILE_BYTES)?;
                let id_bytes =
                    Zeroizing::new(read_bounded_no_symlink(&identity_file, 1024 * 1024)?);
                let id_str = Zeroizing::new(
                    String::from_utf8(id_bytes.to_vec()).map_err(|e| e.to_string())?,
                );
                let pk_bytes = read_bounded_no_symlink(&pubkey_file, 1024 * 1024)?;
                let pubkey: HybridPublicKey =
                    serde_json::from_slice(&pk_bytes).map_err(|e| e.to_string())?;
                let inner_json =
                    decrypt_age_layer_offline(&ciphertext, &id_str).map_err(|e| e.to_string())?;
                let mut policy = RestoreVerifyPolicy::with_min_epoch(min_epoch);
                policy.expected_cluster_id = expected_cluster_id;
                policy.expected_node_id = expected_node_id;
                let (hdr, payload) =
                    verify_and_open_restore_bundle_with_policy(&inner_json, &pubkey, &policy)
                        .map_err(|e| e.to_string())?;
                let out_json = serde_json::to_vec_pretty(&payload.core_config_json)
                    .map_err(|e| e.to_string())?;
                write_file_0600_no_symlink(&output, &out_json)?;
                Ok(format!(
                    "DR backup decrypted -> {} (epoch={})",
                    output.display(),
                    hdr.security_epoch
                ))
            }
        },
        Commands::Draft { action } => match action {
            DraftCommands::List => {
                let resp = send_agent_rpc_blocking(&cli.agent_sock, &AgentRequest::ListDrafts)
                    .map_err(|e| e.to_string())?;
                format_agent_response(resp)
            }
            DraftCommands::Check { file, base_rev } => {
                let cfg = load_config_from_file(&file)?;
                let ir = compile_policy(&cfg, &CompileContext::default())
                    .map_err(|e| format!("canary compile failed: {e:?}"))?;
                let hash = firewall_agent::compute_draft_action_hash(base_rev, &cfg)
                    .map_err(|e| e.to_string())?;
                Ok(serde_json::json!({
                    "canary_ok": true,
                    "base_rev_id": base_rev,
                    "rules": ir.rules.len(),
                    "action_hash_hex": hash,
                })
                .to_string())
            }
        },
        Commands::Ha { action } => match action {
            HaCommands::Status => {
                let status_path = std::env::var_os("FIREWALL_HA_STATUS")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("/run/firewall-ha/status.json"));
                if let Ok(raw) = fs::read_to_string(&status_path) {
                    Ok(raw)
                } else {
                    Ok(serde_json::json!({
                        "mode": "active_passive_native",
                        "preempt": false,
                        "vrrp_keepalived": false,
                        "sync_frame_max_bytes": 1360,
                        "runtime_status_file": status_path.display().to_string(),
                        "state": "not_running",
                    })
                    .to_string())
                }
            }
            HaCommands::ForcePromote {
                reason,
                fido2_verified,
            } => {
                if !fido2_verified {
                    return Err(
                        "ha force-promote отклонён: требуется подтверждение Step-Up FIDO2 (--fido2-verified)"
                            .to_owned(),
                    );
                }
                if reason.trim().len() < 8 {
                    return Err(
                        "укажите непустую причину инцидента (--reason, минимум 8 символов)"
                            .to_owned(),
                    );
                }
                let req = AgentRequest::HaForcePromote {
                    incident_reason: reason,
                };
                let resp =
                    send_agent_rpc_blocking(&cli.agent_sock, &req).map_err(|e| e.to_string())?;
                format_agent_response(resp)
            }
        },
        Commands::Diag { action } => match action {
            DiagCommands::PcapBanner => Ok(serde_json::json!({
                "default_mode": "headers_only",
                "headers_only_max_mb": 32,
                "full_payload_max_mb": 384,
                "full_payload_requires_fido2_and_reason": true,
            })
            .to_string()),
            DiagCommands::LookingGlass { bird_sock } => {
                let client = firewall_services::Bird2ControlClient::new(&bird_sock);
                let reply = client
                    .show_protocols_all()
                    .map_err(|e| format!("BIRD 2 looking glass ({}): {e}", bird_sock.display()))?;
                serde_json::to_string_pretty(&reply).map_err(|e| e.to_string())
            }
        },
        Commands::Ti { action } => {
            let status_path = std::env::var_os("FIREWALL_TI_STATUS")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/run/firewall-ti/status.json"));
            if action == "status"
                && let Ok(raw) = fs::read_to_string(&status_path)
            {
                return Ok(raw);
            }
            Ok(serde_json::json!({
                "subsystem": "firewall-ti-ingestor",
                "action": action,
                "max_https_redirects": 3,
                "domain_index": "SuffixRadixSnapshot+ArcSwap",
                "status_file": status_path.display().to_string(),
            })
            .to_string())
        }
        Commands::Telemetry { action } => {
            let metrics_path = std::env::var_os("FW_TELEMETRY_METRICS")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/run/firewall-telemetry/metrics.json"));
            if action == "status"
                && let Ok(raw) = fs::read_to_string(&metrics_path)
            {
                return Ok(raw);
            }
            Ok(serde_json::json!({
                "subsystem": "firewall-telemetry",
                "action": action,
                "diode_expected_status": 204,
                "zero_disk_write": true,
                "heavy_keeper_max_mb": 48,
                "metrics_file": metrics_path.display().to_string(),
            })
            .to_string())
        }
        Commands::Bridge { action, mstpd_sock } => Ok(serde_json::json!({
            "subsystem": "p2-bridge-dai-mstpd",
            "action": action,
            "mstpd_socket": mstpd_sock.display().to_string(),
            "nft_family": "bridge",
            "br_netfilter_required_zero": true,
            "dai_sources": ["static_config", "kea_uds", "nflog_group_21_passive_dhcp"],
        })
        .to_string()),
        Commands::Vrf { action } => Ok(serde_json::json!({
            "subsystem": "p2-multi-tenant-vrf-lite",
            "action": action,
            "tenant_table_range": [1001, 2000],
            "rpdb_l3mdev_pref": 150,
            "rpdb_local_pref": 160,
            "inter_vrf_leaks": "explicit_forward_acl_required",
            "bird2_protocol_pipe": false,
        })
        .to_string()),
        Commands::Ebpf { action } => Ok(serde_json::json!({
            "subsystem": "p2-ebpf-xdp-tc-pwru",
            "action": action,
            "xdp_fragments_policy": "mandatory_xdp_pass_for_l3_reassembly",
            "xdp_generation_switch": "atomic_2gen_percpu_lpm",
            "tc_rtt_priority": 250,
            "pwru_max_ttl_secs": 30,
        })
        .to_string()),
        Commands::DpopProof {
            htm,
            htu,
            access_token,
        } => {
            let key = DpopClientKey::generate()?;
            let proof = key.sign_proof(&htm, &htu, access_token.as_deref(), current_unix_sec())?;
            Ok(serde_json::json!({
                "alg": "EdDSA",
                "typ": "dpop+jwt",
                "jkt": key.jwk_thumbprint(),
                "dpop": proof,
            })
            .to_string())
        }
    }
}

/// Клиентский эфемерный/постоянный Ed25519 ключ для генерации `RFC 9449 DPoP` proof (`Zeroizing`).
pub struct DpopClientKey {
    pkcs8_der: Zeroizing<Vec<u8>>,
    pub_bytes: [u8; 32],
    jkt: String,
}

impl DpopClientKey {
    /// Генерирует новый Ed25519 ключ и вычисляет RFC 7638 JWK thumbprint (`jkt`).
    pub fn generate() -> Result<Self, String> {
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| "сбой генерации Ed25519 ключа для DPoP".to_owned())?;
        let pkcs8_der = Zeroizing::new(doc.as_ref().to_vec());
        let kp = Ed25519KeyPair::from_pkcs8(&pkcs8_der)
            .map_err(|_| "сбой загрузки Ed25519 ключа для DPoP".to_owned())?;
        let mut pub_bytes = [0u8; 32];
        if kp.public_key().as_ref().len() != 32 {
            return Err("неверная длина открытого ключа Ed25519".to_owned());
        }
        pub_bytes.copy_from_slice(kp.public_key().as_ref());
        let x_b64 = URL_SAFE_NO_PAD.encode(pub_bytes);
        let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x_b64}"}}"#);
        let jkt =
            URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, canonical.as_bytes()).as_ref());
        Ok(Self {
            pkcs8_der,
            pub_bytes,
            jkt,
        })
    }

    #[must_use]
    pub fn jwk_thumbprint(&self) -> &str {
        &self.jkt
    }

    /// Подписывает `RFC 9449 DPoP` compact JWS (`typ="dpop+jwt"`, `alg="EdDSA"`).
    pub fn sign_proof(
        &self,
        htm: &str,
        htu: &str,
        access_token: Option<&str>,
        now_unix: u64,
    ) -> Result<String, String> {
        let kp = Ed25519KeyPair::from_pkcs8(&self.pkcs8_der)
            .map_err(|_| "сбой восстановления Ed25519 ключа DPoP".to_owned())?;
        let mut jti_raw = [0u8; 16];
        SystemRandom::new()
            .fill(&mut jti_raw)
            .map_err(|_| "сбой RNG jti для DPoP".to_owned())?;
        let jti = URL_SAFE_NO_PAD.encode(jti_raw);

        let norm_htu = htu
            .split('#')
            .next()
            .unwrap_or(htu)
            .split('?')
            .next()
            .unwrap_or(htu);
        let hdr_json = serde_json::json!({
            "typ": "dpop+jwt",
            "alg": "EdDSA",
            "jwk": {
                "kty": "OKP",
                "crv": "Ed25519",
                "x": URL_SAFE_NO_PAD.encode(self.pub_bytes),
            }
        })
        .to_string();
        let mut pay_obj = serde_json::json!({
            "jti": jti,
            "htm": htm.to_ascii_uppercase(),
            "htu": norm_htu,
            "iat": now_unix,
        });
        if let Some(tok) = access_token
            && let Some(map) = pay_obj.as_object_mut()
        {
            let ath =
                URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, tok.as_bytes()).as_ref());
            map.insert("ath".to_owned(), serde_json::Value::String(ath));
        }
        let h_b64 = URL_SAFE_NO_PAD.encode(hdr_json.as_bytes());
        let p_b64 = URL_SAFE_NO_PAD.encode(pay_obj.to_string().as_bytes());
        let input = format!("{h_b64}.{p_b64}");
        let sig = kp.sign(input.as_bytes());
        Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref())))
    }
}

fn read_bounded_no_symlink(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "запрещено чтение симлинка или не-обычного файла {}",
            path.display()
        ));
    }
    let f = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    f.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "файл {} превышает допустимый лимит {max_bytes} байт",
            path.display()
        ));
    }
    Ok(buf)
}

fn write_file_0600_no_symlink(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;

    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("некорректное имя файла {}", path.display()))?;
    let tmp = parent.join(format!(".{file_name}.tmp"));

    for p in [&tmp, path] {
        if let Ok(meta) = fs::symlink_metadata(p)
            && meta.file_type().is_symlink()
        {
            return Err(format!("запрещена запись через симлинк {}", p.display()));
        }
    }

    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("open {} for write: {e}", tmp.display()))?;
        f.write_all(bytes)
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
    }
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| format!("rename -> {}: {e}", path.display()))?;
    let dir_fd = File::open(parent).map_err(|e| e.to_string())?;
    dir_fd.sync_all().map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use age::secrecy::ExposeSecret as _;
    use firewall_config::empty_test_config;

    use super::*;
    use crate::ssh_dispatch::SshDispatchError;

    #[test]
    fn ssh_dispatch_rejects_shell_injections_socket_overrides_direct_broker_and_traversal() {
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
        assert_eq!(
            parse_ssh_dispatch_args("status --broker-sock /tmp/evil.sock"),
            Err(SshDispatchError::ForbiddenArgument(
                "--broker-sock".to_owned()
            ))
        );
        assert_eq!(
            parse_ssh_dispatch_args("status --direct-broker"),
            Err(SshDispatchError::ForbiddenArgument(
                "--direct-broker".to_owned()
            ))
        );
        assert_eq!(
            parse_ssh_dispatch_args("crypto-shred --luks2-header=/dev/sda"),
            Err(SshDispatchError::SubcommandNotAllowed(
                "crypto-shred".to_owned()
            ))
        );
        assert_eq!(
            parse_ssh_dispatch_args("status --admin-id root"),
            Err(SshDispatchError::ForbiddenArgument("--admin-id".to_owned()))
        );
        assert_eq!(
            parse_ssh_dispatch_args("-c \"status\""),
            Ok(vec!["status".to_owned()])
        );
        assert_eq!(
            parse_ssh_dispatch_args("confirm --agent-sock=/tmp/evil.sock"),
            Err(SshDispatchError::ForbiddenArgument(
                "--agent-sock=/tmp/evil.sock".to_owned()
            ))
        );
        assert_eq!(
            parse_ssh_dispatch_args("validate ../etc/shadow"),
            Err(SshDispatchError::ForbiddenArgument(
                "../etc/shadow".to_owned()
            ))
        );
        assert_eq!(
            parse_ssh_dispatch_args("diag looking-glass --bird-sock /run/firewall/agent.sock"),
            Err(SshDispatchError::ForbiddenArgument(
                "--bird-sock".to_owned()
            ))
        );
        assert_eq!(
            parse_ssh_dispatch_args("diag --mstpd-sock=/run/firewall/agent.sock"),
            Err(SshDispatchError::ForbiddenArgument(
                "--mstpd-sock=/run/firewall/agent.sock".to_owned()
            ))
        );
        assert_eq!(
            parse_ssh_dispatch_args("ti \"0  i \" f t --bird-sockk1iIf!0"),
            Err(SshDispatchError::ForbiddenArgument(
                "--bird-sockk1iIf!0".to_owned()
            ))
        );
        assert_eq!(
            parse_ssh_dispatch_args("status -cstatus"),
            Err(SshDispatchError::ForbiddenArgument("-cstatus".to_owned()))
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

    #[test]
    fn ssh_dispatch_policy_is_fail_closed_and_agent_error_returns_err() {
        // Невалидный SSH_CONNECTION обязан отклоняться fail-closed
        assert!(
            enforce_ssh_dispatch_policy(
                Path::new("/nonexistent/agent.sock"),
                "admin",
                "not-an-ip 1234 10.0.0.1 22",
                Some(&Commands::Status),
            )
            .is_err()
        );
        // При недоступном agent.sock авторизация обязана быть fail-closed!
        assert!(
            enforce_ssh_dispatch_policy(
                Path::new("/nonexistent/agent.sock"),
                "admin",
                "10.99.0.50 51234 10.99.0.1 22",
                Some(&Commands::Status),
            )
            .is_err()
        );
        // Draft Check поверх недоверенного пути /etc/passwd обязан отклоняться ещё до RPC
        let draft_err = enforce_ssh_dispatch_policy(
            Path::new("/nonexistent/agent.sock"),
            "admin",
            "10.99.0.50 51234 10.99.0.1 22",
            Some(&Commands::Draft {
                action: DraftCommands::Check {
                    file: PathBuf::from("/etc/passwd"),
                    base_rev: 0,
                },
            }),
        );
        assert!(draft_err.is_err());
        assert!(
            draft_err
                .as_ref()
                .err()
                .is_some_and(|e| e.contains("произвольных путей") || e.contains("/etc/firewall"))
        );
        // AgentResponse::Error обязан возвращать Err (код возврата процесса != 0)!
        assert!(
            format_agent_response(AgentResponse::Error {
                message: "denied".to_owned()
            })
            .is_err()
        );
        assert!(
            format_broker_response(PrivilegedResponse::Error {
                message: "denied".to_owned()
            })
            .is_err()
        );
    }

    #[tokio::test]
    async fn cli_rejects_duplicate_json_keys_and_roundtrips_pq_backup_0600() {
        let dir = match tempfile::tempdir() {
            Ok(d) => d,
            Err(e) => panic!("tempdir: {e}"),
        };

        // Дубликат ключа в .json обязан отклоняться parse_strict_json!
        let dup_json = dir.path().join("dup.json");
        let _ = fs::write(&dup_json, r#"{"version": 1, "version": 2}"#);
        assert!(load_config_from_file(&dup_json).is_err());

        // Валидный DR-бэкап encrypt -> decrypt round-trip с --keygen-out и правами 0o600
        let cfg = empty_test_config("fw-cli-1", "cl-cli-1");
        let cfg_path = dir.path().join("cfg.json");
        let _ = fs::write(&cfg_path, serde_json::to_vec(&cfg).unwrap_or_default());

        let pq_id = age::pq::Identity::generate();
        let recip_str = pq_id.to_public().to_string();
        let id_path = dir.path().join("id.txt");
        let _ = fs::write(&id_path, pq_id.to_string().expose_secret().as_bytes());
        let enc_path = dir.path().join("backup.age");
        let pub_path = dir.path().join("backup.pub.json");
        let dec_path = dir.path().join("restored.json");

        let enc_res = execute_cli(Cli {
            ssh_dispatch: false,
            admin_id: None,
            login_shell_cmd: None,
            direct_broker: false,
            broker_sock: PathBuf::from("/nonexistent/broker.sock"),
            agent_sock: PathBuf::from("/nonexistent/agent.sock"),
            command: Some(Commands::Backup {
                action: BackupCommands::Encrypt {
                    input: cfg_path,
                    output: enc_path.clone(),
                    recipient_age1pq: recip_str,
                    epoch: 5,
                    signing_key_file: None,
                    keygen_out: Some(pub_path.clone()),
                },
            }),
        })
        .await;
        assert!(enc_res.is_ok(), "encrypt failed: {enc_res:?}");

        let dec_res = execute_cli(Cli {
            ssh_dispatch: false,
            admin_id: None,
            login_shell_cmd: None,
            direct_broker: false,
            broker_sock: PathBuf::from("/nonexistent/broker.sock"),
            agent_sock: PathBuf::from("/nonexistent/agent.sock"),
            command: Some(Commands::Backup {
                action: BackupCommands::Decrypt {
                    input: enc_path,
                    output: dec_path.clone(),
                    identity_file: id_path,
                    pubkey_file: pub_path,
                    min_epoch: 5,
                    expected_cluster_id: Some("cl-cli-1".to_owned()),
                    expected_node_id: Some("fw-cli-1".to_owned()),
                },
            }),
        })
        .await;
        assert!(dec_res.is_ok(), "decrypt failed: {dec_res:?}");
        let mode = match fs::metadata(&dec_path) {
            Ok(m) => m.permissions().mode() & 0o777,
            Err(e) => panic!("stat restored: {e}"),
        };
        assert_eq!(mode, 0o600);

        // P2: Проверка нативного генератора RFC 9449 DPoP proof
        let dpop_key = match DpopClientKey::generate() {
            Ok(k) => k,
            Err(e) => panic!("dpop keygen: {e}"),
        };
        let proof = match dpop_key.sign_proof(
            "POST",
            "https://firewall.local/api/v1/policy/stage?dry=1",
            Some("tok-123"),
            1_750_000_000,
        ) {
            Ok(p) => p,
            Err(e) => panic!("dpop sign: {e}"),
        };
        assert_eq!(proof.split('.').count(), 3);
        assert_eq!(dpop_key.jwk_thumbprint().len(), 43);
    }
}
