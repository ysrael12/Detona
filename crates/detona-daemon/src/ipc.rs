//! Control socket: one JSON request and one JSON response per connection (Spec 00).

use crate::{DaemonError, DaemonSupervisor, stop_signal};
use detona_obs::{AuditAction, ObsError};
use detona_web::VpnTopologyGraph;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, BufRead, Write};
use std::net::IpAddr;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;

const MAX_REQUEST_BYTES: u64 = 4 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Longer than any operation the daemon performs before answering.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(60);

/// Control-plane request accepted over the Unix domain socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    Status,
    Metrics,
    VpnTopology,
    /// State of the confirmation window.
    ApplyStatus,
    /// The most recent confirmation or rollback.
    LastOutcome,
    /// Applies a configuration. Without `confirm_timeout_secs` it is confirmed at once.
    Apply {
        toml: String,
        confirm_timeout_secs: Option<u64>,
    },
    Confirm,
    Revert,
    /// The last `limit` events, oldest first.
    Events {
        limit: usize,
    },
    /// Sources blocked by a DoS or port-scan limit.
    Bans,
    Unban {
        ip: IpAddr,
    },
}

impl IpcRequest {
    const fn changes_firewall(&self) -> bool {
        matches!(
            self,
            Self::Apply { .. } | Self::Confirm | Self::Revert | Self::Unban { .. }
        )
    }
}

/// Structured JSON response returned over the Unix domain socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcResponse {
    pub ok: bool,
    pub data: serde_json::Value,
}

impl IpcResponse {
    fn from_result(result: Result<serde_json::Value, String>) -> Self {
        match result {
            Ok(data) => Self { ok: true, data },
            Err(error) => Self {
                ok: false,
                data: serde_json::json!({ "error": error }),
            },
        }
    }

    /// Returns the payload, or the daemon's error message.
    ///
    /// # Errors
    /// Returns the message when the request was refused.
    pub fn into_result(self) -> Result<serde_json::Value, String> {
        if self.ok {
            return Ok(self.data);
        }
        Err(self.data["error"]
            .as_str()
            .unwrap_or("unknown daemon error")
            .to_owned())
    }
}

/// Sends `request` to the daemon at `path` and waits for its answer.
///
/// # Errors
/// Returns `NotFound` or `ConnectionRefused` when no daemon is running, or another I/O error.
pub fn call(path: &Path, request: &IpcRequest) -> io::Result<IpcResponse> {
    let mut stream = std::os::unix::net::UnixStream::connect(path)?;
    stream.set_read_timeout(Some(CLIENT_TIMEOUT))?;
    stream.set_write_timeout(Some(CLIENT_TIMEOUT))?;
    let mut line = serde_json::to_vec(request)?;
    line.push(b'\n');
    stream.write_all(&line)?;
    let mut reply = String::new();
    io::BufReader::new(stream).read_line(&mut reply)?;
    Ok(serde_json::from_str(&reply)?)
}

/// Opens the control socket, replacing only a socket that nobody answers.
pub(crate) fn bind(path: &Path) -> Result<UnixListener, DaemonError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let display = || path.display().to_string();
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_socket() => {
            return Err(DaemonError::NotASocket { path: display() });
        }
        Ok(_) => match std::os::unix::net::UnixStream::connect(path) {
            Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => fs::remove_file(path)?,
            Err(err) => return Err(err.into()),
            Ok(_) => return Err(DaemonError::AlreadyRunning { path: display() }),
        },
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
    Ok(listener)
}

pub(crate) async fn serve(
    listener: UnixListener,
    sup: Arc<DaemonSupervisor>,
    stop: watch::Receiver<bool>,
) -> (&'static str, Result<(), String>) {
    loop {
        tokio::select! {
            () = stop_signal(stop.clone()) => return ("control socket", Ok(())),
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    let sup = Arc::clone(&sup);
                    tokio::spawn(async move {
                        let _ = handle_client(stream, sup).await;
                    });
                }
                // Usually file descriptor exhaustion: wait instead of spinning.
                Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
            },
        }
    }
}

async fn handle_client(stream: UnixStream, sup: Arc<DaemonSupervisor>) -> io::Result<()> {
    let uid = stream.peer_cred()?.uid();
    let (reader, mut writer) = stream.into_split();
    let mut line = String::new();
    let mut reader = BufReader::new(reader.take(MAX_REQUEST_BYTES));
    tokio::time::timeout(REQUEST_TIMEOUT, reader.read_line(&mut line))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    let result = match serde_json::from_str::<IpcRequest>(&line) {
        // The socket is readable by the service group, but changes bypass the console's MFA.
        // SAFETY: `geteuid` has no preconditions and cannot fail.
        Ok(req) if req.changes_firewall() && uid != 0 && uid != unsafe { libc::geteuid() } => {
            Err("only root or the daemon's user can change the firewall".to_owned())
        }
        Ok(req) => tokio::task::spawn_blocking(move || dispatch(&sup, req, uid))
            .await
            .unwrap_or_else(|e| Err(e.to_string())),
        Err(err) => Err(err.to_string()),
    };
    let mut encoded = serde_json::to_vec(&IpcResponse::from_result(result))?;
    encoded.push(b'\n');
    writer.write_all(&encoded).await
}

fn dispatch(
    sup: &DaemonSupervisor,
    req: IpcRequest,
    uid: u32,
) -> Result<serde_json::Value, String> {
    let control = &sup.state.control;
    let actor = format!("cli:uid={uid}");
    let text = |e: ObsError| e.to_string();
    match req {
        IpcRequest::Status => {
            let cfg = sup.state.active();
            Ok(serde_json::json!({
                "service": "detonad",
                "hostname": sup.config.hostname,
                "simulation": sup.state.simulation,
                "schema_version": cfg.schema_version,
                "zones": cfg.zones.len(),
                "policies": cfg.policies.len(),
                "wireguard_tunnels": cfg.vpn.wireguard.len(),
                "ipsec_tunnels": cfg.vpn.ipsec.len(),
                "threat_feeds": sup.state.metrics.feeds().len(),
                "buffered_events": sup.events.len(),
            }))
        }
        IpcRequest::Metrics => {
            Ok(serde_json::json!({ "prometheus": sup.state.metrics.render_prometheus() }))
        }
        IpcRequest::VpnTopology => {
            serde_json::to_value(VpnTopologyGraph::from_config(&sup.state.active()))
                .map_err(|e| e.to_string())
        }
        IpcRequest::ApplyStatus => {
            serde_json::to_value(control.status()).map_err(|e| e.to_string())
        }
        IpcRequest::LastOutcome => {
            let last =
                control.audit_events().into_iter().rev().find(|e| {
                    !matches!(e.action, AuditAction::Apply | AuditAction::RollbackFailed)
                });
            serde_json::to_value(last).map_err(|e| e.to_string())
        }
        IpcRequest::Apply {
            toml,
            confirm_timeout_secs,
        } => {
            let timeout = confirm_timeout_secs.map(Duration::from_secs);
            let receipt = control.apply(&toml, &actor, timeout).map_err(text)?;
            Ok(serde_json::json!({
                "revision_id": receipt.revision_id,
                "report": receipt.report,
                "simulation": sup.state.simulation,
            }))
        }
        IpcRequest::Confirm => control
            .confirm(&actor)
            .map(|id| serde_json::json!({ "revision_id": id }))
            .map_err(text),
        IpcRequest::Events { limit } => {
            serde_json::to_value(sup.events.recent(limit)).map_err(|e| e.to_string())
        }
        IpcRequest::Bans => {
            let counters = control
                .with_backend(|b| b.read_counters())
                .map_err(|e| e.to_string())?;
            Ok(serde_json::json!({ "banned": counters.unwrap_or_default().banned }))
        }
        IpcRequest::Unban { ip } => control
            .with_backend(|b| b.unban(ip))
            .map(|removed| serde_json::json!({ "removed": removed }))
            .map_err(|e| e.to_string()),
        IpcRequest::Revert => control
            .revert(&actor)
            .map(|()| serde_json::json!({}))
            .map_err(text),
    }
}
