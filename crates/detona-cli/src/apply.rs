//! `apply`, `confirm`, and `rollback` through Safe Apply, using the daemon when it is running.

use crate::signals::{StopSignals, stop_requested};
use crate::{EXIT_APPLY_ERROR, load_config_text};
use color_eyre::Result;
use color_eyre::eyre::{WrapErr, eyre};
use detona_backend::{ApplyReport, NftablesBackend, NftablesCompiler};
use detona_core::FirewallConfig;
use detona_daemon::{IpcRequest, ipc};
use detona_obs::{
    ApplyStatus, EventRecord, RevisionManager, SafeApplyController, SafeApplyOptions, SecurityEvent,
};
use std::io::{self, BufRead, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc::{self, TryRecvError};
use std::thread;
use std::time::Duration;

pub(crate) const MAX_REVISIONS: usize = 50;
const POLL: Duration = Duration::from_millis(250);

/// Prints without panicking: after an SSH drop the terminal is gone but the rollback must still run.
fn say(text: &str) {
    let _ = writeln!(io::stdout(), "{text}");
}

/// Whoever owns the enforcement backend.
enum Control {
    Daemon(PathBuf),
    Local(Box<SafeApplyController>),
}

impl Control {
    fn connect(socket: &Path, revisions_dir: &Path) -> Result<Self> {
        match ipc::call(socket, &IpcRequest::Status) {
            Ok(_) => Ok(Self::Daemon(socket.to_owned())),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) =>
            {
                Ok(Self::Local(Box::new(SafeApplyController::new(
                    Box::new(NftablesBackend::new()),
                    RevisionManager::new(revisions_dir, MAX_REVISIONS),
                    SafeApplyOptions::default(),
                ))))
            }
            // Applying locally would fight with a daemon that is there but not answering.
            Err(e) => Err(e).wrap_err_with(|| {
                format!(
                    "cannot talk to the daemon at `{}` (are you root?)",
                    socket.display()
                )
            }),
        }
    }

    fn apply(&self, toml: &str, timeout: Option<Duration>) -> Result<(String, ApplyReport, bool)> {
        match self {
            Self::Local(control) => {
                let receipt = control.apply(toml, "cli", timeout)?;
                let daemon_only = control
                    .active()
                    .is_some_and(|c| c.routing.enabled || c.qos.enabled);
                if daemon_only {
                    let _ = writeln!(
                        io::stderr(),
                        "WARN: [routing] and [qos] only take effect while `detona daemon` is running"
                    );
                }
                Ok((receipt.revision_id, receipt.report, false))
            }
            Self::Daemon(socket) => {
                let data = request(
                    socket,
                    &IpcRequest::Apply {
                        toml: toml.to_owned(),
                        confirm_timeout_secs: timeout.map(|t| t.as_secs()),
                    },
                )?;
                let id = data["revision_id"].as_str().unwrap_or_default().to_owned();
                let report = serde_json::from_value(data["report"].clone())?;
                Ok((id, report, data["simulation"] == true))
            }
        }
    }

    fn status(&self) -> Result<ApplyStatus> {
        match self {
            Self::Local(control) => Ok(control.status()),
            Self::Daemon(socket) => Ok(serde_json::from_value(request(
                socket,
                &IpcRequest::ApplyStatus,
            )?)?),
        }
    }

    fn confirm(&self) -> Result<()> {
        match self {
            Self::Local(control) => control.confirm("cli").map(|_| ()).map_err(Into::into),
            Self::Daemon(socket) => request(socket, &IpcRequest::Confirm).map(|_| ()),
        }
    }

    fn revert(&self) -> Result<()> {
        match self {
            Self::Local(control) => control.revert("cli").map_err(Into::into),
            Self::Daemon(socket) => request(socket, &IpcRequest::Revert).map(|_| ()),
        }
    }
}

fn request(socket: &Path, request: &IpcRequest) -> Result<serde_json::Value> {
    ipc::call(socket, request)?
        .into_result()
        .map_err(|e| eyre!(e))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Confirmed,
    Reverted,
}

pub(crate) fn dry_run(path: &Path, json: bool) -> Result<ExitCode> {
    let (_, cfg) = load_config_text(path)?;
    let script = NftablesCompiler::render(&cfg)?;
    if json {
        let payload =
            serde_json::json!({ "dry_run": true, "table": "inet detona", "script": script });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        print!("{script}");
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn apply(
    path: &Path,
    timeout: Option<Duration>,
    revisions_dir: &Path,
    socket: &Path,
    json: bool,
) -> Result<ExitCode> {
    let (raw, _) = load_config_text(path)?;
    let control = Control::connect(socket, revisions_dir)?;
    // Installed before the kernel changes, so no signal can skip the rollback.
    let _signals = StopSignals::install()?;
    let (revision, report, simulation) = match control.apply(&raw, timeout) {
        Ok(applied) => applied,
        Err(err) => {
            eprintln!("Nothing changed: {err:#}");
            return Ok(ExitCode::from(EXIT_APPLY_ERROR));
        }
    };
    if !json {
        for warning in &report.warnings {
            let _ = writeln!(io::stderr(), "WARN: {warning}");
        }
        say(&format!(
            "Applied revision {revision} ({} policies, {} NAT rules, {} ms){}",
            report.rules_installed,
            report.nat_rules_installed,
            report.duration_ms,
            if simulation {
                ". The daemon is in simulation: the kernel was not changed."
            } else {
                ""
            },
        ));
    }
    let outcome = match timeout {
        None => Outcome::Confirmed,
        Some(timeout) => await_confirmation(&control, timeout, json)?,
    };
    if json {
        say(&serde_json::to_string_pretty(&serde_json::json!({
            "revision_id": revision,
            "confirmed": outcome == Outcome::Confirmed,
            "simulation": simulation,
            "report": report,
        }))?);
    } else if timeout.is_some() {
        say(match outcome {
            Outcome::Confirmed => "Confirmed. The new rules are permanent.",
            Outcome::Reverted => "Not confirmed. The previous rules were restored.",
        });
    }
    Ok(match outcome {
        Outcome::Confirmed => ExitCode::SUCCESS,
        Outcome::Reverted => ExitCode::from(EXIT_APPLY_ERROR),
    })
}

/// Waits for `yes` on standard input, a confirmation from elsewhere, a signal, or the deadline.
fn await_confirmation(control: &Control, timeout: Duration, quiet: bool) -> Result<Outcome> {
    if !quiet {
        say(&format!(
            "Check that you still have access. Type `yes` within {} s to keep the new rules, or `no` to go back now.",
            timeout.as_secs()
        ));
    }
    let answers = read_lines();
    let mut asked_to_revert = false;
    loop {
        match control.status()? {
            ApplyStatus::Idle => return Ok(settled(control, asked_to_revert)),
            ApplyStatus::RollingBack { .. } => {}
            ApplyStatus::Confirming { .. } => {
                let answer = match answers.try_recv() {
                    Ok(line) => line.trim().to_ascii_lowercase(),
                    // A closed terminal is not consent: keep waiting for the deadline.
                    Err(TryRecvError::Empty | TryRecvError::Disconnected) => String::new(),
                };
                if matches!(answer.as_str(), "yes" | "y" | "sim" | "s") {
                    control.confirm()?;
                    return Ok(Outcome::Confirmed);
                }
                if stop_requested() || matches!(answer.as_str(), "no" | "n" | "nao" | "não") {
                    asked_to_revert = true;
                    if let Err(err) = control.revert() {
                        let _ = writeln!(io::stderr(), "WARN: {err:#}");
                    }
                    continue;
                }
            }
        }
        thread::sleep(POLL);
    }
}

/// Tells a confirmation made elsewhere (`detona confirm`, Web UI) from a rollback.
fn settled(control: &Control, asked_to_revert: bool) -> Outcome {
    let confirmed = match control {
        Control::Local(_) => false,
        Control::Daemon(socket) => request(socket, &IpcRequest::LastOutcome)
            .is_ok_and(|outcome| outcome["action"] == "confirm"),
    };
    if confirmed && !asked_to_revert {
        Outcome::Confirmed
    } else {
        Outcome::Reverted
    }
}

/// Reads standard input on its own thread, since a blocking read cannot watch the deadline.
fn read_lines() -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for line in io::stdin().lock().lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    rx
}

pub(crate) fn confirm(socket: &Path) -> Result<ExitCode> {
    match request(socket, &IpcRequest::Confirm) {
        Ok(data) => {
            println!(
                "Confirmed revision {}.",
                data["revision_id"].as_str().unwrap_or("?")
            );
            Ok(ExitCode::SUCCESS)
        }
        Err(err) => {
            eprintln!("Not confirmed: {err:#}");
            Ok(ExitCode::from(EXIT_APPLY_ERROR))
        }
    }
}

pub(crate) fn rollback(
    revision_id: Option<&str>,
    revisions_dir: &Path,
    socket: &Path,
) -> Result<ExitCode> {
    let revisions = RevisionManager::new(revisions_dir, MAX_REVISIONS);
    let target = match revision_id {
        Some(id) => id.to_owned(),
        None => match revisions.previous_confirmed()? {
            Some(previous) => previous.id,
            None => {
                eprintln!("No previous revision available to roll back to.");
                return Ok(ExitCode::from(EXIT_APPLY_ERROR));
            }
        },
    };
    let content = revisions.load_content(&target)?;
    FirewallConfig::from_toml_str(&content)?;
    match Control::connect(socket, revisions_dir)?.apply(&content, None) {
        Ok((id, report, _)) => {
            println!(
                "Restored revision {target} as {id} ({} ms)",
                report.duration_ms
            );
            Ok(ExitCode::SUCCESS)
        }
        Err(err) => {
            eprintln!("Nothing changed: {err:#}");
            Ok(ExitCode::from(EXIT_APPLY_ERROR))
        }
    }
}

pub(crate) fn bans(unban: Option<IpAddr>, socket: &Path) -> Result<ExitCode> {
    if let Some(ip) = unban {
        let removed = request(socket, &IpcRequest::Unban { ip })?["removed"] == true;
        println!(
            "{ip} {}",
            if removed {
                "is no longer blocked."
            } else {
                "was not blocked."
            }
        );
        return Ok(ExitCode::SUCCESS);
    }
    let data = request(socket, &IpcRequest::Bans)?;
    match data["banned"].as_array() {
        Some(list) if !list.is_empty() => {
            for ip in list.iter().filter_map(serde_json::Value::as_str) {
                println!("{ip}");
            }
        }
        _ => println!("No address is blocked."),
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn events(limit: usize, socket: &Path, json: bool) -> Result<ExitCode> {
    let data = request(socket, &IpcRequest::Events { limit })?;
    if json {
        println!("{}", serde_json::to_string_pretty(&data)?);
        return Ok(ExitCode::SUCCESS);
    }
    let events: Vec<EventRecord> = serde_json::from_value(data)?;
    if events.is_empty() {
        println!("No events yet.");
    }
    for record in &events {
        // Not `println!`: the output is often piped to `head` or `grep -q`.
        say(&describe(record));
    }
    Ok(ExitCode::SUCCESS)
}

fn describe(record: &EventRecord) -> String {
    let time = record
        .timestamp
        .with_timezone(&chrono::Local)
        .format("%H:%M:%S");
    let text = match &record.event {
        SecurityEvent::Traffic {
            src_ip,
            dst_ip,
            protocol,
            src_port,
            dst_port,
            action,
            reason,
            in_iface,
            out_iface,
            packets,
            ..
        } => {
            let end = |ip: &IpAddr, port: &Option<u16>| match port {
                Some(port) => std::net::SocketAddr::new(*ip, *port).to_string(),
                None => ip.to_string(),
            };
            let path = match (in_iface, out_iface) {
                (Some(i), Some(o)) => format!(" {i}>{o}"),
                (Some(i), None) => format!(" {i}"),
                (None, Some(o)) => format!(" >{o}"),
                (None, None) => String::new(),
            };
            let count = if *packets > 1 {
                format!(" x{packets}")
            } else {
                String::new()
            };
            format!(
                "{:<6} {protocol} {} -> {}{path} [{reason}]{count}",
                action.to_uppercase(),
                end(src_ip, src_port),
                end(dst_ip, dst_port),
            )
        }
        SecurityEvent::TrafficSuppressed { packets } => {
            format!("{packets} more logged packets were not listed")
        }
        other => serde_json::to_string(other).unwrap_or_default(),
    };
    format!("{time} {:<8} {text}", record.msg_id())
}
