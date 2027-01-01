//! Application command execution and formatting for the `detona` CLI/TUI binary.

mod apply;
pub mod cli;
pub mod dashboard;
mod serve;
mod signals;
pub mod tui;
pub mod wizard;

use crate::cli::{
    Cli, Commands, DpiCommands, FeedsCommands, OpenVpnCommands, VpnCommands, WebCommands,
};
use crate::dashboard::EdgeDashboard;
use crate::signals::{STOP_REQUESTED, StopSignals};
use crate::tui::InterfaceSelector;
use crate::wizard::SetupWizard;
use color_eyre::Result;
use color_eyre::eyre::eyre;
use detona_capture::{observe_live, observe_pcap_file};
use detona_core::{
    Action, ConfigError, Decision, Engine, FirewallConfig, IpMatch, PacketInfo, TunnelRole,
    WireGuardTunnelConfig, ZoneName,
};
use detona_dpi::{DpiInspector, InspectProfile};
use detona_intel::{FeedGuardrails, FeedPresetsCatalog};
use detona_net::{list_interfaces, read_sysctl_status};
use detona_obs::{RevisionManager, render_line_diff, write_atomic};
use detona_vpn::{
    IpsecSiteToSiteCompiler, OpenVpnPki, PeerProvisionRequest, WireGuardProvider,
    generate_ipsec_psk, generate_x25519_keypair, read_psk_secret, render_openvpn_server,
};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

const DEFAULT_CONFIG: &str = "configs/detona.edge.example.toml";
const BPF_ENV_VAR: &str = "DETONA_BPF";
const EXIT_VALIDATION_ERROR: u8 = 3;
const EXIT_APPLY_ERROR: u8 = 5;

/// Dispatches the parsed CLI command and returns a Spec 00 exit code.
///
/// # Errors
/// Returns unrecoverable runtime or I/O errors.
pub fn run(cli: Cli) -> Result<ExitCode> {
    match dispatch(cli) {
        // One place decides how an invalid configuration is reported, for every command.
        Err(err) => match err.downcast_ref::<ConfigError>() {
            Some(invalid @ (ConfigError::Parse(_) | ConfigError::Validation(_))) => {
                eprintln!("{invalid}");
                Ok(ExitCode::from(EXIT_VALIDATION_ERROR))
            }
            _ => Err(err),
        },
        done => done,
    }
}

/// Loads `path`, or the built-in example when none was given.
fn load_config(path: Option<&Path>) -> Result<FirewallConfig> {
    match path {
        Some(path) => Ok(FirewallConfig::from_file(path)?),
        None => {
            eprintln!("No --config specified; using the built-in example policy (SSH/HTTPS).");
            Ok(FirewallConfig::built_in_example())
        }
    }
}

/// Loads `path` keeping its original text, comments included.
fn load_config_text(path: &Path) -> Result<(String, FirewallConfig)> {
    let raw = fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.display().to_string(),
        source,
    })?;
    let cfg = FirewallConfig::from_toml_str(&raw)?;
    Ok((raw, cfg))
}

/// Loads the feed catalog. Feeds are optional, but their absence must be visible.
fn load_presets(path: &Path) -> FeedPresetsCatalog {
    FeedPresetsCatalog::from_file(path).unwrap_or_else(|err| {
        eprintln!(
            "WARN: no threat feeds loaded: {:#}",
            color_eyre::Report::from(err)
        );
        FeedPresetsCatalog {
            schema_version: 1,
            feed_guardrails: FeedGuardrails::default(),
            threat_feeds: Vec::new(),
            geoip: Default::default(),
        }
    })
}

fn dispatch(cli: Cli) -> Result<ExitCode> {
    let command = cli.command.unwrap_or(Commands::Tui);
    let config = cli.config;
    let config_or_default = || {
        config
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG))
    };

    match command {
        Commands::Setup { output_dir } => run_setup(&output_dir),
        Commands::Validate { path } => {
            run_validate(&path.unwrap_or_else(config_or_default), cli.json)
        }
        Commands::Apply { dry_run: true, .. } => apply::dry_run(&config_or_default(), cli.json),
        Commands::Apply {
            confirm_timeout,
            no_confirm,
            revisions_dir,
            ipc_socket,
            ..
        } => {
            let timeout = (!no_confirm).then(|| Duration::from_secs(confirm_timeout));
            apply::apply(
                &config_or_default(),
                timeout,
                &revisions_dir,
                &ipc_socket,
                cli.json,
            )
        }
        Commands::Confirm { ipc_socket } => apply::confirm(&ipc_socket),
        Commands::Events { limit, ipc_socket } => apply::events(limit, &ipc_socket, cli.json),
        Commands::Bans { unban, ipc_socket } => apply::bans(unban, &ipc_socket),
        Commands::Diff { revisions_dir } => run_diff(&config_or_default(), &revisions_dir),
        Commands::Revisions { revisions_dir } => run_revisions(&revisions_dir, cli.json),
        Commands::Rollback {
            revision_id,
            revisions_dir,
            ipc_socket,
        } => apply::rollback(revision_id.as_deref(), &revisions_dir, &ipc_socket),
        Commands::Vpn { action } => run_vpn(action, &config_or_default(), cli.json),
        Commands::Interfaces => run_interfaces(cli.json),
        Commands::Observe { interface, bpf } => {
            let engine = Engine::from_config(&load_config(config.as_deref())?);
            match interface {
                Some(iface) => run_observe(&iface, bpf.as_deref(), &engine),
                None => select_and_observe(bpf.as_deref(), &engine),
            }
        }
        Commands::Replay { pcap, quiet } => {
            let engine = Engine::from_config(&load_config(config.as_deref())?);
            run_replay(&pcap, &engine, quiet, cli.json)
        }
        Commands::Tui => {
            select_and_observe(None, &Engine::from_config(&load_config(config.as_deref())?))
        }
        Commands::Dashboard { presets } => run_dashboard(config.as_deref(), &presets),
        Commands::Feeds { action } => run_feeds(action, cli.json),
        Commands::Dpi { action } => run_dpi(action, cli.json),
        Commands::Web {
            action: WebCommands::Serve(args),
        } => serve::web(config.as_deref(), &args),
        Commands::Daemon(args) => serve::daemon(config.as_deref(), args),
    }
}

fn select_and_observe(bpf: Option<&str>, engine: &Engine) -> Result<ExitCode> {
    match select_interface_tui()? {
        Some(iface) => run_observe(&iface, bpf, engine),
        None => {
            println!("Selection cancelled.");
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn run_dashboard(config_path: Option<&Path>, presets_path: &Path) -> Result<ExitCode> {
    let cfg = load_config(config_path)?;
    let feeds = load_presets(presets_path).threat_feeds;
    let interfaces = list_interfaces()?;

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
                Some(p) => catalog.feeds_for_profile(p).into_iter().cloned().collect(),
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
            let verdict = if blocked {
                "block"
            } else {
                "allow_and_offload"
            };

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
    println!("  TLS    : {} (self-signed)", out.tls_cert_path.display());
    println!("  SHA-256: {}", out.tls_fingerprint);
    println!("  Compare the fingerprint above with the one your browser shows on first access.");
    println!("\n=== WireGuard Admin Client Profile (shown ONCE — private key not stored) ===");
    println!("{}", out.peer_bundle.client_config_text);
    println!("{}", out.peer_bundle.qr_code_unicode);
    println!(
        "=== MFA Recovery Codes (store offline) ===\n{}",
        out.recovery_codes.join("  ")
    );
    Ok(ExitCode::SUCCESS)
}

fn run_diff(path: &Path, revisions_dir: &Path) -> Result<ExitCode> {
    let current = fs::read_to_string(path)?;
    let mgr = RevisionManager::new(revisions_dir, apply::MAX_REVISIONS);
    let Some(latest) = mgr.confirmed()? else {
        println!(
            "No confirmed revision in `{}`; the entire file would be new.",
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
    let mgr = RevisionManager::new(revisions_dir, apply::MAX_REVISIONS);
    let list = mgr.list()?;
    if json {
        println!("{}", serde_json::to_string_pretty(&list)?);
        return Ok(ExitCode::SUCCESS);
    }
    if list.is_empty() {
        println!("No revisions saved in `{}`.", revisions_dir.display());
        return Ok(ExitCode::SUCCESS);
    }
    let active = mgr.confirmed()?.map(|r| r.id);
    for (i, rev) in list.iter().enumerate() {
        let mark = if active.as_ref() == Some(&rev.id) {
            "  active"
        } else {
            ""
        };
        println!("{:>2}. {}  ({}){mark}", i + 1, rev.id, rev.path.display());
    }
    Ok(ExitCode::SUCCESS)
}

fn run_openvpn(
    config_path: &Path,
    tunnel: &str,
    action: OpenVpnCommands,
    json: bool,
) -> Result<ExitCode> {
    let cfg = FirewallConfig::from_file(config_path)?;
    let Some(tunnel) = cfg.vpn.openvpn.iter().find(|t| t.name == tunnel) else {
        return Err(eyre!("no [[vpn.openvpn]] tunnel is named `{tunnel}`"));
    };
    match action {
        OpenVpnCommands::Init => {
            OpenVpnPki::init(tunnel)?;
            println!(
                "Created the certificate authority in {}.",
                tunnel.pki_path().display()
            );
        }
        OpenVpnCommands::Server => print!("{}", render_openvpn_server(tunnel)?),
        OpenVpnCommands::AddClient { name, output } => {
            if output.exists() {
                return Err(eyre!("`{}` already exists", output.display()));
            }
            let pki = OpenVpnPki::open(tunnel)?;
            let profile = pki.add_client(tunnel, &name)?;
            if let Err(err) = write_atomic(&output, profile.as_bytes(), 0o600) {
                // Nobody holds the key of a profile that was not saved.
                pki.revoke_client(&name)?;
                return Err(err.into());
            }
            println!("Wrote {} (mode 0600).", output.display());
        }
        OpenVpnCommands::RevokeClient { name } => {
            OpenVpnPki::open(tunnel)?.revoke_client(&name)?;
            println!("Revoked `{name}`. New connections are refused.");
        }
        OpenVpnCommands::Clients => {
            let clients = OpenVpnPki::open(tunnel)?.clients()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&clients)?);
            } else {
                for c in clients {
                    let state = if c.revoked_unix.is_some() {
                        "revoked"
                    } else {
                        "valid"
                    };
                    println!("{:<8} {}  ({})", state, c.name, c.serial);
                }
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_vpn(action: VpnCommands, config_path: &Path, json: bool) -> Result<ExitCode> {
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
        VpnCommands::Openvpn { tunnel, action } => run_openvpn(config_path, &tunnel, action, json),
        VpnCommands::IpsecRender { output } => {
            let cfg = FirewallConfig::from_file(config_path)?;
            if let Some(path) = output {
                let plan = IpsecSiteToSiteCompiler::render(&cfg.vpn.ipsec, read_psk_secret)?;
                write_atomic(&path, plan.swanctl_conf.as_bytes(), 0o600)?;
                println!("Wrote {} (mode 0600).", path.display());
                for cmd in &plan.xfrm_setup_commands {
                    println!("{cmd}");
                }
                for note in &plan.notes {
                    let _ = writeln!(io::stderr(), "NOTE: {note}");
                }
                return Ok(ExitCode::SUCCESS);
            }
            let plan = IpsecSiteToSiteCompiler::render(&cfg.vpn.ipsec, |_| {
                Ok("HIDDEN_use_--output".to_owned().into())
            })?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "tunnels": cfg.vpn.ipsec.len(),
                        "swanctl_conf": plan.swanctl_conf,
                        "xfrm_setup_commands": plan.xfrm_setup_commands,
                        "notes": plan.notes,
                    }))?
                );
            } else {
                print!("{}", plan.swanctl_conf);
                for note in &plan.notes {
                    println!("\n# {note}");
                }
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
            provider.sync_tunnel(&tunnel, server_keys.public_key_b64().to_owned());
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

fn run_observe(iface: &str, cli_bpf: Option<&str>, engine: &Engine) -> Result<ExitCode> {
    let _signals = StopSignals::install()?;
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

    observe_live(
        iface,
        effective_bpf,
        engine,
        &STOP_REQUESTED,
        print_decision,
    )?;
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
