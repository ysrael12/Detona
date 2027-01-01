//! Reads packet counters and the connection table size from the kernel.

use crate::{DaemonSupervisor, pause};
use detona_obs::{EventRecord, SecurityEvent, Severity};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

const INTERVAL: Duration = Duration::from_secs(5);
const CONNTRACK_COUNT: &str = "/proc/sys/net/netfilter/nf_conntrack_count";

pub(crate) async fn run(
    sup: Arc<DaemonSupervisor>,
    stop: watch::Receiver<bool>,
) -> (&'static str, Result<(), String>) {
    let mut failing = false;
    let mut banned = BTreeSet::new();
    loop {
        let state = Arc::clone(&sup.state);
        let sample = tokio::task::spawn_blocking(move || {
            if state.simulation {
                return Ok(BTreeSet::new());
            }
            let sessions = std::fs::read_to_string(CONNTRACK_COUNT).ok();
            state
                .metrics
                .set_conntrack_active(sessions.and_then(|s| s.trim().parse().ok()));
            let counters = state
                .control
                .with_backend(|backend| backend.read_counters())?;
            Ok::<_, detona_backend::BackendError>(counters.map_or_else(BTreeSet::new, |c| {
                state.metrics.observe_counters(&c);
                c.banned
            }))
        })
        .await;
        match sample {
            Ok(Ok(now)) => {
                failing = false;
                for &src_ip in now.difference(&banned) {
                    sup.events.emit(EventRecord::now(
                        sup.config.hostname.clone(),
                        Severity::Alert,
                        SecurityEvent::DosAlert {
                            src_ip,
                            reason: "limit exceeded".to_owned(),
                            auto_banned: true,
                        },
                    ));
                }
                banned = now;
            }
            Ok(Err(err)) => {
                if !failing {
                    eprintln!("detonad: cannot read packet counters, will keep trying: {err}");
                }
                failing = true;
            }
            Err(err) => return ("telemetry", Err(err.to_string())),
        }
        if !pause(&stop, INTERVAL).await {
            return ("telemetry", Ok(()));
        }
    }
}
