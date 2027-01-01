//! Installs `[qos]` egress queues with Linux `tc` (Spec 11).

use crate::interfaces::NetError;
use crate::tool::run_tool;
use detona_core::{QosConfig, QueueDiscipline, ShapedInterface};
use std::fmt::Write;

/// Class for traffic that matches no QoS rule.
const DEFAULT_MINOR: u32 = 0xff;

/// Replaces the root queue of every interface in `cfg` and removes Detona's queues elsewhere.
///
/// # Errors
/// Returns every interface that could not be shaped; the others are still configured.
pub fn install_qos(cfg: &QosConfig) -> Result<(), Vec<NetError>> {
    let wanted: &[ShapedInterface] = if cfg.enabled { &cfg.interfaces } else { &[] };
    let mut errors = Vec::new();
    match owned_interfaces() {
        Ok(owned) => {
            for dev in owned {
                if let Err(e) = run_tool("tc", &["qdisc", "del", "dev", &dev, "root"], "") {
                    errors.push(e);
                }
            }
        }
        Err(e) => errors.push(e),
    }
    for iface in wanted {
        if let Err(e) = run_tool("tc", &["-batch", "-"], &tc_batch(cfg, iface)) {
            errors.push(e);
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Interfaces whose root queue carries Detona's handle.
fn owned_interfaces() -> Result<Vec<String>, NetError> {
    let handle = format!("{}:", QosConfig::HANDLE);
    let listing = run_tool("tc", &["qdisc", "show"], "")?;
    // Example line: `qdisc htb de70: dev eth0 root refcnt 2 r2q 10 ...`
    Ok(listing
        .lines()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            match words.as_slice() {
                ["qdisc", _, h, "dev", dev, "root", ..] if *h == handle => Some((*dev).to_owned()),
                _ => None,
            }
        })
        .collect())
}

fn tc_batch(cfg: &QosConfig, iface: &ShapedInterface) -> String {
    let (dev, total) = (&iface.interface, iface.bandwidth_kbps);
    let handle = QosConfig::HANDLE;
    let mut out = String::new();
    if iface.qdisc == QueueDiscipline::Cake {
        writeln!(
            out,
            "qdisc replace dev {dev} root handle {handle}: cake bandwidth {total}kbit diffserv4 nat dual-srchost"
        )
        .ok();
        return out;
    }
    writeln!(
        out,
        "qdisc replace dev {dev} root handle {handle}: htb default {DEFAULT_MINOR:x}"
    )
    .ok();
    writeln!(
        out,
        "class add dev {dev} parent {handle}: classid {handle}:1 htb rate {total}kbit ceil {total}kbit"
    )
    .ok();
    let mut class = |minor: u32, rate: u64, ceil: u64, priority: u8| {
        writeln!(
            out,
            "class add dev {dev} parent {handle}:1 classid {handle}:{minor:x} htb rate {rate}kbit ceil {ceil}kbit prio {priority}"
        )
        .ok();
        writeln!(
            out,
            "qdisc add dev {dev} parent {handle}:{minor:x} fq_codel"
        )
        .ok();
    };
    let mut guaranteed = 0;
    for (i, p) in cfg.profiles.iter().enumerate() {
        guaranteed += p.guaranteed_kbps;
        let minor = u32::try_from(QosConfig::class_minor(i)).unwrap_or(DEFAULT_MINOR);
        class(minor, p.guaranteed_kbps, p.max_kbps.min(total), p.priority);
    }
    // Unclassified traffic gets whatever is not guaranteed to a profile.
    class(
        DEFAULT_MINOR,
        total.saturating_sub(guaranteed).max(8),
        total,
        6,
    );
    out
}
