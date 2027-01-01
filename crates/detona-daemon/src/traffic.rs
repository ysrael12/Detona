//! Turns packets logged by the ruleset into events (Spec 13).

use crate::{DaemonSupervisor, pause, stop_signal};
use detona_backend::{NFLOG_GROUP, parse_log_prefix};
use detona_net::{LoggedPacket, NflogReader, interface_name};
use detona_obs::{EventRecord, SecurityEvent, Severity};
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::watch;

const WINDOW: Duration = Duration::from_secs(1);
/// Distinct flows reported per window, so a scan or a flood cannot fill the disk.
const MAX_FLOWS: usize = 200;
/// Packets read before other tasks get a chance to run.
const BATCH: usize = 256;
/// Wait after a failure, for example when another program reads the same group.
const RETRY: Duration = Duration::from_secs(30);

/// Packets that differ only in the source port count as one flow.
#[derive(Debug, PartialEq, Eq, Hash)]
struct Flow {
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: String,
    dst_port: Option<u16>,
    prefix: String,
    in_iface: Option<u32>,
    out_iface: Option<u32>,
}

#[derive(Debug, Default)]
struct Window {
    /// First source port and number of packets of each flow.
    flows: HashMap<Flow, (Option<u16>, u64)>,
    suppressed: u64,
}

impl Window {
    fn add(&mut self, packet: LoggedPacket) {
        let full = self.flows.len() >= MAX_FLOWS;
        let flow = Flow {
            src_ip: packet.src_ip,
            dst_ip: packet.dst_ip,
            protocol: packet.protocol,
            dst_port: packet.dst_port,
            prefix: packet.prefix,
            in_iface: packet.in_iface,
            out_iface: packet.out_iface,
        };
        match self.flows.entry(flow) {
            Entry::Occupied(mut seen) => seen.get_mut().1 += 1,
            Entry::Vacant(_) if full => self.suppressed += 1,
            Entry::Vacant(new) => {
                new.insert((packet.src_port, 1));
            }
        }
    }

    /// Empties the window, returning its events.
    fn take(&mut self) -> Vec<(Severity, SecurityEvent)> {
        let mut events: Vec<_> = self
            .flows
            .drain()
            .filter_map(|(flow, (src_port, packets))| {
                let (reason, action) = parse_log_prefix(&flow.prefix)?;
                let severity = match (reason, action) {
                    ("threat", _) => Severity::Warning,
                    (_, "accept") => Severity::Info,
                    _ => Severity::Notice,
                };
                let event = SecurityEvent::Traffic {
                    src_ip: flow.src_ip,
                    dst_ip: flow.dst_ip,
                    protocol: flow.protocol,
                    src_port,
                    dst_port: flow.dst_port,
                    action: action.to_owned(),
                    rule_id: reason.strip_prefix("id=").and_then(|id| id.parse().ok()),
                    reason: reason.to_owned(),
                    in_iface: flow.in_iface.and_then(interface_name),
                    out_iface: flow.out_iface.and_then(interface_name),
                    packets,
                };
                Some((severity, event))
            })
            .collect();
        let packets = std::mem::take(&mut self.suppressed);
        if packets > 0 {
            events.push((
                Severity::Warning,
                SecurityEvent::TrafficSuppressed { packets },
            ));
        }
        events
    }
}

pub(crate) async fn run(
    sup: Arc<DaemonSupervisor>,
    stop: watch::Receiver<bool>,
) -> (&'static str, Result<(), String>) {
    const NAME: &str = "traffic log";
    if sup.state.simulation {
        stop_signal(stop).await;
        return (NAME, Ok(()));
    }
    let mut failing = false;
    loop {
        let opened = NflogReader::open(NFLOG_GROUP)
            .map_err(|e| e.to_string())
            .and_then(|reader| {
                // SAFETY: `reader` owns one socket and keeps it open until it is
                // dropped, which happens after `AsyncFd` lets go of it.
                unsafe { AsyncFd::register_with_interest(reader, Interest::READABLE) }
                    .map_err(|e| e.to_string())
            });
        let result = match opened {
            Ok(reader) => {
                failing = false;
                read(reader, &sup, &stop).await
            }
            Err(err) => Err(err),
        };
        match result {
            Ok(()) => return (NAME, Ok(())),
            Err(err) if !failing => {
                eprintln!("detonad: cannot read packet logs, will keep trying: {err}");
                failing = true;
            }
            Err(_) => {}
        }
        if !pause(&stop, RETRY).await {
            return (NAME, Ok(()));
        }
    }
}

/// Reads until the daemon stops, or returns an error if the subscription broke.
async fn read(
    mut reader: AsyncFd<NflogReader>,
    sup: &DaemonSupervisor,
    stop: &watch::Receiver<bool>,
) -> Result<(), String> {
    let mut window = Window::default();
    let mut tick = tokio::time::interval(WINDOW);
    let stopping = stop_signal(stop.clone());
    tokio::pin!(stopping);
    loop {
        let result = tokio::select! {
            () = &mut stopping => Some(Ok(())),
            _ = tick.tick() => None,
            ready = reader.readable_mut() => match ready {
                Ok(mut ready) => {
                    let mut failure = None;
                    for _ in 0..BATCH {
                        match ready.get_inner_mut().next_logged() {
                            Ok(Some(packet)) => window.add(packet),
                            Ok(None) => {
                                ready.clear_ready();
                                break;
                            }
                            Err(err) => {
                                failure = Some(Err(err.to_string()));
                                break;
                            }
                        }
                    }
                    // At least one packet was lost each time.
                    window.suppressed += reader.get_mut().take_overruns();
                    if failure.is_none() {
                        continue;
                    }
                    failure
                }
                Err(err) => Some(Err(err.to_string())),
            },
        };
        for (severity, event) in window.take() {
            let host = sup.config.hostname.clone();
            sup.events.emit(EventRecord::now(host, severity, event));
        }
        if let Some(result) = result {
            return result;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(src_port: u16, dst_port: u16) -> LoggedPacket {
        LoggedPacket {
            prefix: "detona:id=7:reject".to_owned(),
            src_ip: "192.0.2.1".parse().unwrap(),
            dst_ip: "192.0.2.2".parse().unwrap(),
            protocol: "tcp".to_owned(),
            src_port: Some(src_port),
            dst_port: Some(dst_port),
            in_iface: None,
            out_iface: None,
        }
    }

    #[test]
    fn repeated_packets_are_grouped_and_a_scan_is_capped() {
        let mut window = Window::default();
        for src_port in 1000..1005 {
            window.add(packet(src_port, 22));
        }
        let events = window.take();
        let [
            (
                Severity::Notice,
                SecurityEvent::Traffic {
                    src_port,
                    action,
                    rule_id,
                    packets,
                    ..
                },
            ),
        ] = events.as_slice()
        else {
            panic!("{events:?}");
        };
        assert_eq!(
            (*src_port, action.as_str(), *rule_id, *packets),
            (Some(1000), "reject", Some(7), 5)
        );

        for dst_port in 0..1000 {
            window.add(packet(1, dst_port));
        }
        // A flow already in the window still counts when the window is full.
        window.add(packet(1, 0));
        let events = window.take();
        assert_eq!(events.len(), MAX_FLOWS + 1);
        assert_eq!(
            events.last().unwrap().1,
            SecurityEvent::TrafficSuppressed { packets: 800 }
        );
        assert!(window.take().is_empty());
    }
}
