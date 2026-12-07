//! Демон `firewall-ti-ingestor` (непривилегированный загрузчик EDL/STIX/MISP/GeoIP/RPZ).
//! Загружает локальные и `https://` фиды (Anti-SSRF + TLS 1.3 + `ETag`/`If-Modified-Since`),
//! применяет `TiGuardrailEngine` (`never_block_allowlist`, `max_total_cidr_elements`, `max_delta_percent` + LKG)
//! и атомарно публикует `/run/firewall-ti/domains.fwds`, `/run/firewall-ti/cidrs.json` (`0644`) и `status.json`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use firewall_config::{TiFeedConfig, TiFeedKind};
use firewall_diag::SsrfPolicy;
use firewall_ti_ingestor::{
    DomainEntry, HotDomainFilter, HttpsFetchOutcome, HttpsFetchRequest, MmdbReader,
    SuffixRadixSnapshot, TiGuardrailEngine, TiGuardrailsConfig, build_tls13_client_config,
    fetch_feed_https_anti_ssrf, load_system_root_cert_store, parse_domain_feed, parse_edl_json,
    parse_edl_netset_cidr, parse_ja4_sslbl_feed, parse_rpz_ip_cidrs, parse_stix_or_misp_json,
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

const MAX_TI_FEED_BODY_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Debug, Default, Deserialize)]
struct TiRuntimeConfig {
    #[serde(default)]
    local_domain_feed_files: Vec<PathBuf>,
    #[serde(default)]
    local_cidr_feed_files: Vec<PathBuf>,
    #[serde(default)]
    mmdb_path: Option<PathBuf>,
    #[serde(default)]
    blocked_countries: Vec<String>,
    #[serde(default)]
    feeds: Vec<TiFeedConfig>,
    #[serde(default)]
    never_block_allowlist: Vec<IpNet>,
    #[serde(default)]
    never_block_domains: Vec<String>,
    #[serde(default)]
    protected_interface_cidrs: Vec<IpNet>,
    #[serde(default = "default_max_cidrs")]
    max_total_cidr_elements: u32,
    #[serde(default = "default_max_redirects")]
    max_https_redirects: u8,
    #[serde(default = "default_refresh_secs")]
    refresh_interval_secs: u64,
}

const fn default_max_cidrs() -> u32 {
    250_000
}

const fn default_max_redirects() -> u8 {
    3
}

const fn default_refresh_secs() -> u64 {
    60
}

#[derive(Serialize)]
struct TiStatusSnapshot {
    updated_at_unix: u64,
    active_domains: usize,
    active_cidrs: usize,
    active_ja4: usize,
    snapshot_path: String,
    cidrs_path: String,
    ja4_path: String,
}

#[derive(Default)]
struct FeedPollState {
    etag: Option<String>,
    last_modified: Option<String>,
    last_polled_at: Option<Instant>,
    cached_domains: Vec<DomainEntry>,
    cached_cidrs: Vec<IpNet>,
    cached_ja4: Vec<String>,
}

struct IngestorRuntime {
    tls_config: Option<Arc<rustls::ClientConfig>>,
    ssrf_policy: SsrfPolicy,
    feed_states: BTreeMap<String, FeedPollState>,
    guardrails: Option<TiGuardrailEngine>,
    guardrail_cfg_sig: Option<TiGuardrailsConfig>,
}

impl IngestorRuntime {
    fn new() -> Self {
        let roots = load_system_root_cert_store();
        let tls_config = build_tls13_client_config(roots).ok();
        Self {
            tls_config,
            ssrf_policy: SsrfPolicy::default(),
            feed_states: BTreeMap::new(),
            guardrails: None,
            guardrail_cfg_sig: None,
        }
    }
}

fn atomic_write_0644_no_symlink(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    for p in [&tmp, path] {
        if let Ok(meta) = std::fs::symlink_metadata(p)
            && meta.file_type().is_symlink()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "запрещена запись TI-снапшота поверх симлинка {}",
                    p.display()
                ),
            ));
        }
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o644)
        .open(&tmp)?;
    f.set_permissions(std::fs::Permissions::from_mode(0o644))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)
}

fn parse_feed_payload(
    feed: &TiFeedConfig,
    body: &[u8],
    max_entries: usize,
) -> (Vec<IpNet>, Vec<DomainEntry>, Vec<String>) {
    let category = match feed.kind {
        TiFeedKind::ShadowAi => "shadow_ai",
        TiFeedKind::Nrd => "nrd",
        TiFeedKind::Rpz | TiFeedKind::Abp | TiFeedKind::Hosts => "content",
        _ => "malware",
    };
    match feed.kind {
        TiFeedKind::EdlDeny | TiFeedKind::Crowdsec => {
            if let Ok(cidrs) = parse_edl_json(body, max_entries)
                && !cidrs.is_empty()
            {
                return (cidrs, Vec::new(), Vec::new());
            }
            let text = String::from_utf8_lossy(body);
            (
                parse_edl_netset_cidr(&text, max_entries),
                Vec::new(),
                Vec::new(),
            )
        }
        TiFeedKind::EdlAllow => {
            let text = String::from_utf8_lossy(body);
            let cidrs = match parse_edl_json(body, max_entries) {
                Ok(c) if !c.is_empty() => c,
                _ => parse_edl_netset_cidr(&text, max_entries),
            };
            let doms = parse_domain_feed(&text, &feed.id, "allowlist", max_entries);
            (cidrs, doms, Vec::new())
        }
        TiFeedKind::Ja4Sslbl => {
            let text = String::from_utf8_lossy(body);
            (
                Vec::new(),
                Vec::new(),
                parse_ja4_sslbl_feed(&text, max_entries.min(65_536)),
            )
        }
        TiFeedKind::StixTaxii | TiFeedKind::Misp => {
            let (cidrs, doms) =
                parse_stix_or_misp_json(body, &feed.id, category, max_entries).unwrap_or_default();
            (cidrs, doms, Vec::new())
        }
        TiFeedKind::Rpz => {
            let text = String::from_utf8_lossy(body);
            let rpz_cidrs = parse_rpz_ip_cidrs(&text, max_entries);
            let doms = parse_domain_feed(&text, &feed.id, category, max_entries);
            (rpz_cidrs, doms, Vec::new())
        }
        TiFeedKind::Abp | TiFeedKind::Hosts | TiFeedKind::Nrd | TiFeedKind::ShadowAi => {
            let text = String::from_utf8_lossy(body);
            (
                Vec::new(),
                parse_domain_feed(&text, &feed.id, category, max_entries),
                Vec::new(),
            )
        }
    }
}

async fn run_ingestion_cycle(
    cfg_path: &Path,
    snapshot_path: &Path,
    cidrs_path: &Path,
    ja4_path: &Path,
    status_path: &Path,
    filter: &HotDomainFilter,
    runtime: &mut IngestorRuntime,
) -> u64 {
    let cfg: TiRuntimeConfig = std::fs::read(cfg_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();

    let max_cidrs = usize::try_from(cfg.max_total_cidr_elements).unwrap_or(250_000);
    let mut combined_allowlist = cfg.never_block_allowlist.clone();
    combined_allowlist.extend(cfg.protected_interface_cidrs.iter().copied());
    let mut combined_never_block_domains = cfg.never_block_domains.clone();

    let mut domain_entries: Vec<DomainEntry> = Vec::new();
    // (feed_id, cidrs, max_delta_percent, cold_start_bypass_delta)
    let mut cidr_feeds: Vec<(String, Vec<IpNet>, u8, bool)> = Vec::new();
    let mut active_ja4_set: BTreeSet<String> = BTreeSet::new();

    // 1. Локальные доменные и CIDR-фиды (air-gapped режим / операторские списки)
    for feed_file in &cfg.local_domain_feed_files {
        if let Ok(text) = std::fs::read_to_string(feed_file) {
            let fid = feed_file
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("local-domain-feed");
            domain_entries.extend(parse_domain_feed(&text, fid, "ti", 200_000));
            let rpz_ips = parse_rpz_ip_cidrs(&text, max_cidrs);
            if !rpz_ips.is_empty() {
                cidr_feeds.push((format!("local-rpz:{fid}"), rpz_ips, 35, true));
            }
        }
    }
    for cidr_file in &cfg.local_cidr_feed_files {
        if let Ok(text) = std::fs::read_to_string(cidr_file) {
            let fid = cidr_file
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("local-cidr-feed")
                .to_owned();
            let parsed = parse_edl_netset_cidr(&text, max_cidrs);
            if !parsed.is_empty() {
                cidr_feeds.push((format!("local:{fid}"), parsed, 35, true));
            }
        }
    }

    // 2. GeoIP MMDB извлечение CIDR заблокированных стран (`blocked_countries`)
    if let Some(mmdb_path) = &cfg.mmdb_path
        && !cfg.blocked_countries.is_empty()
        && let Ok(raw_mmdb) = std::fs::read(mmdb_path)
        && let Ok(reader) = MmdbReader::parse(&raw_mmdb)
    {
        let isos: BTreeSet<String> = cfg
            .blocked_countries
            .iter()
            .map(|c| c.trim().to_ascii_uppercase())
            .filter(|c| c.len() == 2)
            .collect();
        if let Ok(geo_cidrs) = reader.extract_country_cidrs(&isos, max_cidrs)
            && !geo_cidrs.is_empty()
        {
            cidr_feeds.push(("geoip-mmdb".to_owned(), geo_cidrs, 35, true));
        }
    }

    // 3. Живая загрузка `https://` TI-фидов (Anti-SSRF + TLS 1.3 + ETag/Last-Modified + per-feed guardrails)
    if let Some(ref tls_cfg) = runtime.tls_config {
        for feed in &cfg.feeds {
            if !feed.url.starts_with("https://") {
                continue;
            }
            let state = runtime.feed_states.entry(feed.id.clone()).or_default();
            let poll_every = Duration::from_secs(u64::from(feed.poll_interval_sec.max(30)));
            let due = state
                .last_polled_at
                .is_none_or(|last| last.elapsed() >= poll_every);
            if due {
                state.last_polled_at = Some(Instant::now());
                let req = HttpsFetchRequest {
                    url: feed.url.clone(),
                    etag: state.etag.clone(),
                    if_modified_since: state.last_modified.clone(),
                    max_redirects: cfg.max_https_redirects,
                    max_body_bytes: MAX_TI_FEED_BODY_BYTES,
                    timeout: Duration::from_secs(15),
                };
                match fetch_feed_https_anti_ssrf(&req, &runtime.ssrf_policy, Arc::clone(tls_cfg))
                    .await
                {
                    Ok(HttpsFetchOutcome::Modified {
                        etag,
                        last_modified,
                        body,
                        ..
                    }) => {
                        state.etag = etag;
                        state.last_modified = last_modified;
                        let (cidrs, doms, ja4s) = parse_feed_payload(feed, &body, max_cidrs);
                        state.cached_cidrs = cidrs;
                        state.cached_domains = doms;
                        state.cached_ja4 = ja4s;
                    }
                    Ok(HttpsFetchOutcome::NotModified) => {}
                    Err(e) => {
                        eprintln!("firewall-ti-ingestor: feed '{}' fetch failed: {e}", feed.id);
                    }
                }
            }
            match feed.kind {
                TiFeedKind::EdlAllow => {
                    combined_allowlist.extend(state.cached_cidrs.iter().copied());
                    for d in &state.cached_domains {
                        combined_never_block_domains.push(d.domain.clone());
                    }
                }
                TiFeedKind::Ja4Sslbl => {
                    for fp in &state.cached_ja4 {
                        active_ja4_set.insert(fp.clone());
                    }
                }
                _ => {
                    if !state.cached_domains.is_empty() {
                        domain_entries.extend(state.cached_domains.iter().cloned());
                    }
                    if !state.cached_cidrs.is_empty() {
                        cidr_feeds.push((
                            feed.id.clone(),
                            state.cached_cidrs.clone(),
                            feed.max_delta_percent,
                            feed.cold_start_bypass_delta,
                        ));
                    }
                }
            }
        }
    }

    // Обновляем глобальный allowlist в TiGuardrailEngine БЕЗ сброса накопленного LKG!
    let guard_cfg = TiGuardrailsConfig {
        max_total_cidr_elements: cfg.max_total_cidr_elements,
        max_delta_percent: 35,
        cold_start_bypass_delta: true,
        never_block_allowlist: combined_allowlist,
        never_block_domains: combined_never_block_domains.clone(),
    };
    if let Some(eng) = runtime.guardrails.as_mut() {
        if runtime.guardrail_cfg_sig.as_ref() != Some(&guard_cfg) {
            eng.update_global_config(guard_cfg.clone());
            runtime.guardrail_cfg_sig = Some(guard_cfg);
        }
    } else {
        runtime.guardrails = Some(TiGuardrailEngine::new(guard_cfg.clone()));
        runtime.guardrail_cfg_sig = Some(guard_cfg);
    }

    // 4. Компиляция суффиксного снапшота доменов (`domains.fwds`)
    if !domain_entries.is_empty() {
        let snap = SuffixRadixSnapshot::compile(&domain_entries, &combined_never_block_domains);
        let raw = snap.to_bytes();
        let _ = atomic_write_0644_no_symlink(snapshot_path, &raw);
        filter.swap_snapshot(snap);
    } else if let Ok(bytes) = std::fs::read(snapshot_path)
        && let Some(snap) = SuffixRadixSnapshot::from_bytes(&bytes)
    {
        filter.swap_snapshot(snap);
    }

    // 5. Применение `TiGuardrailEngine` с индивидуальными per-feed порогами и публикация `cidrs.json` + `ja4.json`
    let mut active_cidrs: Vec<IpNet> = Vec::new();
    if let Some(eng) = runtime.guardrails.as_mut() {
        for (fid, list, feed_max_delta, feed_cold_bypass) in cidr_feeds {
            let _ = eng.evaluate_and_commit_feed_with_policy(
                &fid,
                &list,
                feed_max_delta,
                feed_cold_bypass,
            );
        }
        active_cidrs = eng.merged_active_cidrs();
    }
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let cidrs_doc = serde_json::json!({
        "updated_at_unix": now_unix,
        "cidrs": active_cidrs,
    });
    if let Ok(cidrs_raw) = serde_json::to_vec_pretty(&cidrs_doc) {
        let _ = atomic_write_0644_no_symlink(cidrs_path, &cidrs_raw);
    }
    let ja4_vec: Vec<String> = active_ja4_set.into_iter().collect();
    let ja4_doc = serde_json::json!({
        "updated_at_unix": now_unix,
        "ja4": ja4_vec,
    });
    if let Ok(ja4_raw) = serde_json::to_vec_pretty(&ja4_doc) {
        let _ = atomic_write_0644_no_symlink(ja4_path, &ja4_raw);
    }

    let status = TiStatusSnapshot {
        updated_at_unix: now_unix,
        active_domains: filter.domain_count(),
        active_cidrs: active_cidrs.len(),
        active_ja4: ja4_vec.len(),
        snapshot_path: snapshot_path.display().to_string(),
        cidrs_path: cidrs_path.display().to_string(),
        ja4_path: ja4_path.display().to_string(),
    };
    if let Ok(status_json) = serde_json::to_vec_pretty(&status) {
        let _ = atomic_write_0644_no_symlink(status_path, &status_json);
    }
    cfg.refresh_interval_secs.clamp(10, 3600)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let snapshot_path = std::env::var_os("FIREWALL_TI_SNAPSHOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall-ti/domains.fwds"));
    let cidrs_path = std::env::var_os("FIREWALL_TI_CIDRS_SNAPSHOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            snapshot_path.parent().map_or_else(
                || PathBuf::from("/run/firewall-ti/cidrs.json"),
                |p| p.join("cidrs.json"),
            )
        });
    let ja4_path = std::env::var_os("FIREWALL_TI_JA4_SNAPSHOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            snapshot_path.parent().map_or_else(
                || PathBuf::from("/run/firewall-ti/ja4.json"),
                |p| p.join("ja4.json"),
            )
        });
    let status_path = snapshot_path.parent().map_or_else(
        || PathBuf::from("/run/firewall-ti/status.json"),
        |p| p.join("status.json"),
    );
    let cfg_path = std::env::var_os("FIREWALL_TI_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall-config/ti-config.json"));

    let filter = HotDomainFilter::default();
    let mut runtime = IngestorRuntime::new();
    let interval_secs = run_ingestion_cycle(
        &cfg_path,
        &snapshot_path,
        &cidrs_path,
        &ja4_path,
        &status_path,
        &filter,
        &mut runtime,
    )
    .await;
    eprintln!(
        "firewall-ti-ingestor ready (active_domains={}, refresh={}s)",
        filter.domain_count(),
        interval_secs
    );

    let mut tick = tokio::time::interval(Duration::from_secs(interval_secs));
    tick.tick().await;
    loop {
        tokio::select! {
            _ = tick.tick() => {
                let _ = run_ingestion_cycle(
                    &cfg_path,
                    &snapshot_path,
                    &cidrs_path,
                    &ja4_path,
                    &status_path,
                    &filter,
                    &mut runtime,
                )
                .await;
            }
            _ = tokio::signal::ctrl_c() => {
                break;
            }
        }
    }
    ExitCode::SUCCESS
}
