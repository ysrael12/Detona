//! Keeps the `tc` queues in line with the active `[qos]` section, including after a rollback.

use crate::{DaemonSupervisor, pause, stop_signal};
use detona_core::QosConfig;
use detona_net::install_qos;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

const RECONCILE: Duration = Duration::from_secs(2);
/// Wait after a failure, for example when an interface does not exist yet.
const RETRY: Duration = Duration::from_secs(30);

pub(crate) async fn run(
    sup: Arc<DaemonSupervisor>,
    stop: watch::Receiver<bool>,
) -> (&'static str, Result<(), String>) {
    if sup.state.simulation {
        stop_signal(stop).await;
        return ("QoS", Ok(()));
    }
    let mut installed: Option<QosConfig> = None;
    loop {
        let wanted = sup.state.active().qos.clone();
        let mut delay = RECONCILE;
        if installed.as_ref() != Some(&wanted) {
            let cfg = wanted.clone();
            match tokio::task::spawn_blocking(move || install_qos(&cfg)).await {
                Ok(Ok(())) => installed = Some(wanted),
                Ok(Err(errors)) => {
                    for err in errors {
                        eprintln!("detonad: traffic shaping is incomplete, will retry: {err}");
                    }
                    delay = RETRY;
                }
                Err(err) => return ("QoS", Err(err.to_string())),
            }
        }
        if !pause(&stop, delay).await {
            return ("QoS", Ok(()));
        }
    }
}
