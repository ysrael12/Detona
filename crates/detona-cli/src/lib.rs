//! Application command execution and formatting for the `detona` CLI/TUI binary.

pub mod cli;
pub mod tui;

use crate::cli::{Cli, Commands};
use crate::tui::InterfaceSelector;
use color_eyre::Result;
use detona_capture::{observe_live, observe_pcap_file};
use detona_core::{Action, ConfigError, Decision, Engine, FirewallConfig, PacketInfo};
use detona_net::{list_interfaces, read_sysctl_status};
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};

const BPF_ENV_VAR: &str = "DETONA_BPF";
const EXIT_VALIDATION_ERROR: u8 = 3;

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
        Commands::Validate { path } => {
            let target = path
                .or(cli.config)
                .unwrap_or_else(|| "configs/detona.edge.example.toml".into());
            run_validate(&target, cli.json)
        }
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
                    "conntrack_enabled": cfg.conntrack.enabled,
                    "default_action": cfg.defaults.action,
                    "warnings": report.warnings,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                println!(
                    "OK: `{}` is valid (schema v{}, {} zones, {} policies, conntrack={}, default={})",
                    path.display(),
                    cfg.schema_version,
                    cfg.zones.len(),
                    cfg.policies.len(),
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
