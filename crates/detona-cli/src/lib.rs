//! Application command execution and formatting for the `detona` CLI/TUI binary.

pub mod cli;
pub mod dashboard;
pub mod tui;
pub mod wizard;

use crate::cli::{Cli, Commands, DpiCommands, FeedsCommands, VpnCommands, WebCommands};
use crate::dashboard::EdgeDashboard;
use crate::tui::InterfaceSelector;
use crate::wizard::SetupWizard;
use color_eyre::Result;
use detona_backend::{EnforcementBackend, NftablesBackend, NftablesCompiler};
use detona_capture::{observe_live, observe_pcap_file};
use detona_core::{
    Action, AuthPolicyConfig, ConfigError, Decision, Engine, FirewallConfig, IpMatch, PacketInfo,
    TunnelRole, WireGuardTunnelConfig, ZoneName,
};
use detona_dpi::{DpiInspector, InspectProfile};
use detona_intel::FeedPresetsCatalog;
use detona_net::{list_interfaces, read_sysctl_status};
use detona_obs::{MetricsRegistry, RevisionManager, render_line_diff};
use detona_vpn::{
    IpsecSiteToSiteCompiler, PeerProvisionRequest, VpnProvider, WireGuardProvider,
    generate_ipsec_psk, generate_x25519_keypair,
};
use detona_web::{Authenticator, WebState, resolve_bind_addrs, serve as serve_web_ui};
use std::net::IpAddr;
use std::sync::Arc;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};

const BPF_ENV_VAR: &str = "DETONA_BPF";
const EXIT_VALIDATION_ERROR: u8 = 3;
const EXIT_APPLY_ERROR: u8 = 5;

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_sigint(_: i32) {
    STOP_REQUESTED.store(true, Ordering::Relaxed);
}

struct SigintGuard {
    previous: usize,
}

impl SigintGuard {
    fn install() -> std::io::Result<Self> {
        STOP_REQUESTED.store(false, Ordering::Relaxed);
        let handler = handle_sigint as *const () as usize;
        // SAFETY: `handle_sigint` only touches an `AtomicBool` with `Relaxed` ordering,
        // which is async-signal-safe, and we restore the previous handler on drop.
        let previous = unsafe { libc::signal(libc::SIGINT, handler) };
        if previous == libc::SIG_ERR {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self { previous })
    }
}

impl Drop for SigintGuard {
    fn drop(&mut self) {
        // SAFETY: Restores the signal handler returned by `libc::signal` in `install()`.
        unsafe {
            libc::signal(libc::SIGINT, self.previous);
        }
    }
}

/// Dispatches the parsed CLI command and returns a Spec 00 exit code.
///
/// # Errors
/// Returns unrecoverable runtime or I/O errors.
pub fn run(cli: Cli) -> Result<ExitCode> {
    let command = cli.command.unwrap_or(Commands::Tui);

    match command {
        Commands::Setup { output_dir } => run_setup(&output_dir),
        Commands::Validate { path } => {
            let target = path
                .or(cli.config)
                .unwrap_or_else(|| "configs/detona.edge.example.toml".into());
            run_validate(&target, cli.json)
        }
        Commands::Apply {
            dry_run,
            revisions_dir,
        } => {
            let target = cli
                .config
                .unwrap_or_else(|| "configs/detona.edge.example.toml".into());
            run_apply(&target, dry_run, &revisions_dir, cli.json)
        }
        Commands::Diff { revisions_dir } => {
            let target = cli
                .config
                .unwrap_or_else(|| "configs/detona.edge.example.toml".into());
            run_diff(&target, &revisions_dir)
        }
        Commands::Revisions { revisions_dir } => run_revisions(&revisions_dir, cli.json),
        Commands::Rollback {
            revision_id,
            revisions_dir,
        } => run_rollback(revision_id.as_deref(), &revisions_dir),
        Commands::Vpn { action } => run_vpn(action, cli.config.as_deref(), cli.json),
        Commands::Interfaces => run_interfaces(cli.json),
        Commands::Observe { interface, bpf } => {
            let Some(engine) = load_engine(cli.config.as_deref())? else {
                return Ok(ExitCode::from(EXIT_VALIDATION_ERROR));
            };
            let iface = match interface {
                Some(name) => name,
                None => match select_interface_tui()? {
                    Some(name) => name,
                    None => {
                        println!("Selection cancelled.");
                        return Ok(ExitCode::SUCCESS);
                    }
                },
            };
            run_observe(&iface, bpf.as_deref(), &engine)
        }
        Commands::Replay { pcap, quiet } => {
            let Some(engine) = load_engine(cli.config.as_deref())? else {
                return Ok(ExitCode::from(EXIT_VALIDATION_ERROR));
            };
            run_replay(&pcap, &engine, quiet, cli.json)
        }
        Commands::Tui => {
            let Some(engine) = load_engine(cli.config.as_deref())? else {
                return Ok(ExitCode::from(EXIT_VALIDATION_ERROR));
            };
            let Some(iface) = select_interface_tui()? else {
                println!("Selection cancelled.");
                return Ok(ExitCode::SUCCESS);
            };
            run_observe(&iface, None, &engine)
        }
        Commands::Dashboard { presets } => run_dashboard(cli.config.as_deref(), &presets),
        Commands::Feeds { action } => run_feeds(action, cli.json),
        Commands::Dpi { action } => run_dpi(action, cli.json),
        Commands::Web { action } => run_web(cli.config.as_deref(), action),
    }
}

fn run_dashboard(config_path: Option<&Path>, presets_path: &Path) -> Result<ExitCode> {
    let cfg = match config_path {
        Some(path) => match FirewallConfig::from_file(path) {
            Ok(cfg) => cfg,
            Err(err @ (ConfigError::Parse(_) | ConfigError::Validation(_))) => {
                eprintln!("{err}");
                return Ok(ExitCode::from(EXIT_VALIDATION_ERROR));
            }
            Err(err) => return Err(err.into()),
        },
        None => FirewallConfig::built_in_example(),
    };
    let interfaces = list_interfaces()?;
    let feeds = FeedPresetsCatalog::from_file(presets_path)
        .map(|c| c.threat_feeds)
        .unwrap_or_default();

    let mut terminal = ratatui::init();
    let res = EdgeDashboard::new(cfg, interfaces, feeds, Vec::new()).run(&mut terminal);
    ratatui::restore();
    res?;
    Ok(ExitCode::SUCCESS)
}

fn run_feeds(action: FeedsCommands, json: bool) -> Result<ExitCode> {
    match action {
        FeedsCommands::List { profile, presets } => {
            let catalog = FeedPresetsCatalog::from_file(&presets)?;
            let selected = match profile.as_deref() {
                None => catalog.threat_feeds,
                Some(p) => catalog
                    .feeds_for_profile(p)
                    .into_iter()
                    .cloned()
                    .collect(),
            };

            if json {
                println!("{}", serde_json::to_string_pretty(&selected)?);
                return Ok(ExitCode::SUCCESS);
            }

            println!(
                "Loaded {} free threat feed preset(s) from `{}`:",
                selected.len(),
                presets.display()
            );
            for feed in &selected {
                println!(
                    "  - {:<24} profile={:<16} format={:<12?} dir={:<13?} refresh={}s action={}",
                    feed.name,
                    feed.profile,
                    feed.format,
                    feed.direction,
                    feed.refresh_interval_secs,
                    feed.action
                );
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn run_dpi(action: DpiCommands, json: bool) -> Result<ExitCode> {
    match action {
        DpiCommands::Test {
            domain,
            block_patterns,
        } => {
            let patterns: Vec<String> = if block_patterns.is_empty() {
                vec![
                    "*.ads.example.com".to_owned(),
                    "*.telemetry.invalid".to_owned(),
                    "malware.test".to_owned(),
                ]
            } else {
                block_patterns
            };

            let profile = InspectProfile {
                name: "cli-test".to_owned(),
                max_packets_to_inspect: 5,
                block_domains: patterns.clone(),
                domain_feeds: Vec::new(),
                ja3_feeds: Vec::new(),
                block_apps: Vec::new(),
                block_ja3: Vec::new(),
                block_plaintext_http: false,
                dns_sinkhole_ip: None,
                log_all_l7: false,
            };
            let inspector = DpiInspector::new(profile, &[], &[]);
            let blocked = inspector.is_domain_blocked(&domain);
            let verdict = if blocked { "block" } else { "allow_and_offload" };

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "domain": domain,
                        "patterns": patterns,
                        "blocked": blocked,
                        "verdict": verdict,
                    }))?
                );
            } else {
                println!(
                    "DPI test for `{domain}` against {} pattern(s) => {verdict}",
                    patterns.len()
                );
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn run_web(config_path: Option<&Path>, action: WebCommands) -> Result<ExitCode> {
    match action {
        WebCommands::Serve {
            bind,
            port,
            allow_local_dev,
            presets,
        } => {
            let mut cfg = match config_path {
                Some(path) => FirewallConfig::from_file(path)?,
                None => FirewallConfig::built_in_example(),
            };
            if let Some(p) = port {
                cfg.web_ui.port = p;
            }

            let bind_ip: IpAddr = match bind {
                Some(raw) => raw.parse()?,
                None if allow_local_dev => IpAddr::from([127, 0, 0, 1]),
                None => {
                    eprintln!(
                        "Refusing to start Web UI without an explicit WireGuard management IP (use `--bind <wg-ip>` or `--allow-local-dev` for 127.0.0.1)."
                    );
                    return Ok(ExitCode::from(EXIT_VALIDATION_ERROR));
                }
            };

            let addrs = resolve_bind_addrs(&cfg.web_ui, Some(bind_ip), None)?;
            let target = addrs[0];
            let feeds = FeedPresetsCatalog::from_file(&presets)
                .map(|c| c.threat_feeds)
                .unwrap_or_default();

            let auth = Authenticator::new(AuthPolicyConfig::default(), 900, 28_800, None);
            let metrics = Arc::new(MetricsRegistry::new());
            let state = WebState::with_telemetry(auth, cfg, metrics, feeds);

            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::bind(target).await?;
                eprintln!(
                    "Detona Web UI listening on http://{target} (CSP: default-src 'self', /metrics enabled)"
                );
                serve_web_ui(listener, state).await
            })?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn run_setup(output_dir: &Path) -> Result<ExitCode> {
    let interfaces = list_interfaces()?;
    let mut terminal = ratatui::init();
    let result = SetupWizard::new(&interfaces, output_dir.to_path_buf()).run(&mut terminal);
    ratatui::restore();

    let Some(out) = result? else {
        println!("Setup cancelled.");
        return Ok(ExitCode::SUCCESS);
    };

    println!("Detona bootstrap completed successfully!");
    println!("  Config : {}", out.config_path.display());
    println!("  AuthDB : {} (mode 0600)", out.auth_db_path.display());
    println!("  WG Key : {} (mode 0600)", out.wg_key_path.display());
    println!("\n=== WireGuard Admin Client Profile (shown ONCE — private key not stored) ===");
    println!("{}", out.peer_bundle.client_config_text);
    println!("{}", out.peer_bundle.qr_code_unicode);
    println!(
        "=== MFA Recovery Codes (store offline) ===\n{}",
        out.recovery_codes.join("  ")
    );
    Ok(ExitCode::SUCCESS)
}

fn run_apply(path: &Path, dry_run: bool, revisions_dir: &Path, json: bool) -> Result<ExitCode> {
    let raw = fs::read_to_string(path)?;
    let cfg = match FirewallConfig::from_toml_str(&raw) {
        Ok(cfg) => cfg,
        Err(err @ (ConfigError::Parse(_) | ConfigError::Validation(_))) => {
            eprintln!("{err}");
            return Ok(ExitCode::from(EXIT_VALIDATION_ERROR));
        }
        Err(err) => return Err(err.into()),
    };

    if dry_run {
        let script = NftablesCompiler::render(&cfg)?;
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "dry_run": true,
                    "table": "inet detona",
                    "script": script,
                }))?
            );
        } else {
            print!("{script}");
        }
        return Ok(ExitCode::SUCCESS);
    }

    let mut backend = NftablesBackend::new();
    match backend.apply(&cfg) {
        Ok(report) => {
            let rev = RevisionManager::new(revisions_dir, 50).save_revision(&raw)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "applied": true,
                        "revision_id": rev.id,
                        "report": report,
                    }))?
                );
            } else {
                println!(
                    "Applied atomically to `table inet detona` (revision={}, policies={}, nat={}, {}ms)",
                    rev.id,
                    report.rules_installed,
                    report.nat_rules_installed,
                    report.duration_ms
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(err) => {
            eprintln!("Apply failed: {err}");
            Ok(ExitCode::from(EXIT_APPLY_ERROR))
        }
    }
}

fn run_diff(path: &Path, revisions_dir: &Path) -> Result<ExitCode> {
    let current = fs::read_to_string(path)?;
    let mgr = RevisionManager::new(revisions_dir, 50);
    let Some(latest) = mgr.latest()? else {
        println!(
            "No previous revision found in `{}`; entire file would be new.",
            revisions_dir.display()
        );
        return Ok(ExitCode::SUCCESS);
    };
    let previous = mgr.load_content(&latest.id)?;
    let diff = render_line_diff(&latest.id, &previous, &path.display().to_string(), &current);
    print!("{diff}");
    Ok(ExitCode::SUCCESS)
}

fn run_revisions(revisions_dir: &Path, json: bool) -> Result<ExitCode> {
    let mgr = RevisionManager::new(revisions_dir, 50);
    let list = mgr.list()?;
    if json {
        println!("{}", serde_json::to_string_pretty(&list)?);
        return Ok(ExitCode::SUCCESS);
    }
    if list.is_empty() {
        println!("No revisions saved in `{}`.", revisions_dir.display());
        return Ok(ExitCode::SUCCESS);
    }
    for (i, rev) in list.iter().enumerate() {
        println!("{:>2}. {}  ({})", i + 1, rev.id, rev.path.display());
    }
    Ok(ExitCode::SUCCESS)
}

fn run_rollback(revision_id: Option<&str>, revisions_dir: &Path) -> Result<ExitCode> {
    let mgr = RevisionManager::new(revisions_dir, 50);
    let target_id = match revision_id {
        Some(id) => id.to_owned(),
        None => {
            let list = mgr.list()?;
            let Some(prev) = list.get(1) else {
                eprintln!("No previous revision available to roll back to.");
                return Ok(ExitCode::from(EXIT_APPLY_ERROR));
            };
            prev.id.clone()
        }
    };
    let content = mgr.load_content(&target_id)?;
    let cfg = FirewallConfig::from_toml_str(&content)?;
    let mut backend = NftablesBackend::new();
    match backend.apply(&cfg) {
        Ok(report) => {
            println!(
                "Rolled back `table inet detona` to revision `{target_id}` ({}ms)",
                report.duration_ms
            );
            Ok(ExitCode::SUCCESS)
        }
        Err(err) => {
            eprintln!("Rollback failed: {err}");
            Ok(ExitCode::from(EXIT_APPLY_ERROR))
        }
    }
}

fn run_vpn(action: VpnCommands, config_path: Option<&Path>, json: bool) -> Result<ExitCode> {
    match action {
        VpnCommands::Keygen => {
            let kp = generate_x25519_keypair();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "private_key": kp.private_key_b64(),
                        "public_key": kp.public_key_b64(),
                    }))?
                );
            } else {
                println!("PrivateKey = {}", kp.private_key_b64());
                println!("PublicKey  = {}", kp.public_key_b64());
            }
            Ok(ExitCode::SUCCESS)
        }
        VpnCommands::Psk => {
            let psk = generate_ipsec_psk();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "psk_256bit_base64": psk.as_str(),
                    }))?
                );
            } else {
                println!("{}", psk.as_str());
            }
            Ok(ExitCode::SUCCESS)
        }
        VpnCommands::IpsecRender => {
            let target = config_path.unwrap_or_else(|| Path::new("configs/detona.edge.example.toml"));
            let cfg = match FirewallConfig::from_file(target) {
                Ok(cfg) => cfg,
                Err(err @ (ConfigError::Parse(_) | ConfigError::Validation(_))) => {
                    eprintln!("{err}");
                    return Ok(ExitCode::from(EXIT_VALIDATION_ERROR));
                }
                Err(err) => return Err(err.into()),
            };
            let plan = IpsecSiteToSiteCompiler::render(&cfg.vpn.ipsec);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "tunnels": cfg.vpn.ipsec.len(),
                        "swanctl_conf": plan.swanctl_conf,
                        "xfrm_setup_commands": plan.xfrm_setup_commands,
                    }))?
                );
            } else {
                print!("{}", plan.swanctl_conf);
                if !plan.xfrm_setup_commands.is_empty() {
                    println!("\n# Linux XFRM VTI setup commands:");
                    for cmd in &plan.xfrm_setup_commands {
                        println!("{cmd}");
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        VpnCommands::PeerAdd {
            name,
            endpoint,
            address,
            port,
        } => {
            let addr: IpMatch = address.parse()?;
            let server_keys = generate_x25519_keypair();
            let tunnel = WireGuardTunnelConfig {
                iface: "wg-mgmt".to_owned(),
                role: TunnelRole::Management,
                zone: ZoneName::new("VPN_MGMT")?,
                listen_port: port,
                address: addr,
                external_endpoint: endpoint,
                mtu: 1420,
                dns_servers: Vec::new(),
                private_key_path: "/var/lib/detona/secrets/wg-mgmt.key".to_owned(),
                peers: Vec::new(),
            };
            let mut provider = WireGuardProvider::new();
            provider.sync_tunnel(&tunnel, server_keys.public_key_b64().to_owned())?;
            let bundle = provider.add_peer(
                "wg-mgmt",
                &PeerProvisionRequest {
                    id: format!("peer-{}", name.replace(' ', "-")),
                    name,
                    client_ip: None,
                    persistent_keepalive: Some(25),
                },
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "peer": bundle.peer_config,
                        "client_config": bundle.client_config_text,
                    }))?
                );
            } else {
                println!("{}", bundle.client_config_text);
                println!("{}", bundle.qr_code_unicode);
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn run_validate(path: &Path, json: bool) -> Result<ExitCode> {
    match FirewallConfig::from_file(path) {
        Ok(cfg) => {
            let report = cfg.validate_with_warnings()?;
            if json {
                let payload = serde_json::json!({
                    "valid": true,
                    "path": path.display().to_string(),
                    "schema_version": cfg.schema_version,
                    "zones": cfg.zones.len(),
                    "policies": cfg.policies.len(),
                    "nat_rules": cfg.nat.len(),
                    "vpn_tunnels": cfg.vpn.wireguard.len(),
                    "web_ui_enabled": cfg.web_ui.enabled,
                    "conntrack_enabled": cfg.conntrack.enabled,
                    "default_action": cfg.defaults.action,
                    "warnings": report.warnings,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                println!(
                    "OK: `{}` is valid (schema v{}, {} zones, {} policies, {} nat, {} wg tunnels, conntrack={}, default={})",
                    path.display(),
                    cfg.schema_version,
                    cfg.zones.len(),
                    cfg.policies.len(),
                    cfg.nat.len(),
                    cfg.vpn.wireguard.len(),
                    cfg.conntrack.enabled,
                    cfg.defaults.action
                );
                for warn in &report.warnings {
                    eprintln!("WARN: {warn}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(err @ (ConfigError::Parse(_) | ConfigError::Validation(_))) => {
            if json {
                let payload = serde_json::json!({
                    "valid": false,
                    "path": path.display().to_string(),
                    "error": err.to_string(),
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                eprintln!("{err}");
            }
            Ok(ExitCode::from(EXIT_VALIDATION_ERROR))
        }
        Err(err) => Err(err.into()),
    }
}

fn run_interfaces(json: bool) -> Result<ExitCode> {
    let interfaces = list_interfaces()?;
    let sysctl = read_sysctl_status();

    if json {
        let payload = serde_json::json!({
            "sysctl": sysctl,
            "interfaces": interfaces,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(ExitCode::SUCCESS);
    }

    let mut out = io::stdout().lock();
    if let Err(err) = writeln!(
        out,
        "Host forwarding: ipv4={} ipv6={}",
        fmt_opt_bool(sysctl.ipv4_forwarding),
        fmt_opt_bool(sysctl.ipv6_forwarding)
    ) {
        if err.kind() == io::ErrorKind::BrokenPipe {
            return Ok(ExitCode::SUCCESS);
        }
        return Err(err.into());
    }
    for iface in interfaces {
        let state = if iface.is_up { "UP" } else { "DOWN" };
        let mtu = iface.mtu.map_or_else(|| "-".to_owned(), |m| m.to_string());
        let mac = iface.mac.as_deref().unwrap_or("-");
        let rpf = iface
            .rp_filter
            .map_or_else(|| "-".to_owned(), |v| v.to_string());
        let ips: Vec<String> = iface
            .ipv4
            .iter()
            .map(ToString::to_string)
            .chain(iface.ipv6.iter().map(ToString::to_string))
            .collect();
        let ip_display = if ips.is_empty() {
            "-".to_owned()
        } else {
            ips.join(", ")
        };
        if let Err(err) = writeln!(
            out,
            "{:>2}: {:<14} kind={:<9} state={:<4} mtu={:<5} rpf={rpf} mac={:<17} addrs={ip_display}",
            iface.index, iface.name, iface.kind, state, mtu, mac
        ) {
            if err.kind() == io::ErrorKind::BrokenPipe {
                return Ok(ExitCode::SUCCESS);
            }
            return Err(err.into());
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn fmt_opt_bool(val: Option<bool>) -> &'static str {
    match val {
        Some(true) => "on",
        Some(false) => "off",
        None => "unknown",
    }
}

fn select_interface_tui() -> Result<Option<String>> {
    let interfaces = list_interfaces()?;
    let mut terminal = ratatui::init();
    let selection = InterfaceSelector::new(interfaces).run(&mut terminal);
    ratatui::restore();
    selection
}

fn load_engine(config_path: Option<&Path>) -> Result<Option<Engine>> {
    let cfg = match config_path {
        Some(path) => match FirewallConfig::from_file(path) {
            Ok(cfg) => cfg,
            Err(err @ (ConfigError::Parse(_) | ConfigError::Validation(_))) => {
                eprintln!("{err}");
                return Ok(None);
            }
            Err(err) => return Err(err.into()),
        },
        None => {
            eprintln!("No --config specified; using built-in safe example policy (SSH/HTTPS).");
            FirewallConfig::built_in_example()
        }
    };
    Ok(Some(Engine::from_config(&cfg)))
}

fn run_observe(iface: &str, cli_bpf: Option<&str>, engine: &Engine) -> Result<ExitCode> {
    let _sigint = SigintGuard::install()?;
    let env_bpf = std::env::var(BPF_ENV_VAR).ok();
    let effective_bpf = cli_bpf.or(env_bpf.as_deref());

    eprintln!(
        "Observing {iface} in dry-run mode ({} active rules, default={}); press Ctrl+C to stop.",
        engine.active_rule_count(),
        engine.default_action()
    );
    if let Some(bpf) = effective_bpf.filter(|f| !f.trim().is_empty()) {
        eprintln!("BPF filter: {bpf}");
    }

    observe_live(iface, effective_bpf, engine, &STOP_REQUESTED, print_decision)?;
    Ok(ExitCode::SUCCESS)
}

fn run_replay(path: &Path, engine: &Engine, quiet: bool, json: bool) -> Result<ExitCode> {
    let summary = observe_pcap_file(path, engine, |info, decision| {
        if !quiet && !json {
            print_decision(info, decision);
        }
    })?;

    if json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!(
            "Replay summary: total={} parsed={} accept={} drop={} reject={} conntrack={} anomalies={} logged={}",
            summary.total_packets,
            summary.parsed_packets,
            summary.accepted,
            summary.dropped,
            summary.rejected,
            summary.conntrack_hits,
            summary.anomalies,
            summary.logged,
        );
    }

    Ok(ExitCode::SUCCESS)
}

fn print_decision(info: &PacketInfo, decision: &Decision) {
    let label = match decision.action {
        Action::Accept => "WOULD ACCEPT",
        Action::Drop => "WOULD DROP",
        Action::Reject { .. } => "WOULD REJECT",
    };
    let iface = info.interface.as_deref().unwrap_or("offline");
    let rule = decision
        .matched_rule_id
        .map_or_else(|| "default".to_owned(), |id| format!("rule#{id}"));
    let log_tag = if decision.should_log { " [LOG]" } else { "" };
    let anomaly_tag = info
        .anomaly
        .map_or_else(String::new, |a| format!(" anomaly={a}"));
    let src_port = format_port(info.origin_port);
    let dst_port = format_port(info.destination_port);

    println!(
        "{label:<12} ({rule:<8} {}){log_tag} iface={iface} proto={} {}:{src_port} -> {}:{dst_port} ttl={} size={}B{anomaly_tag}",
        decision.reason, info.protocol, info.origin_ip, info.destination_ip, info.ttl, info.size
    );
}

fn format_port(port: Option<u16>) -> String {
    port.map_or_else(|| "-".to_owned(), |p| p.to_string())
}
