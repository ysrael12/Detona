//! DoS rate-limiting (`nftables` meters) and heuristic Port Scan detector with allowlist-safe auto-ban (Spec 09).

use dashmap::DashMap;
use detona_core::{IpMatch, ZoneName};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt::Write;
use std::net::IpAddr;

/// Action taken when a DoS or port-scan threshold is violated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DosAction {
    LogOnly,
    DropExcess,
    AutoBan,
}

/// Per-IP packet rate threshold compiled to `nftables` meters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateThreshold {
    pub packets_per_sec: u32,
    pub burst: u32,
    pub action: DosAction,
}

/// Sliding-window port-scan detection thresholds (Spec 09).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortScanConfig {
    pub window_secs: u64,
    pub distinct_ports_threshold: u16,
    pub distinct_hosts_threshold: u16,
    pub action: DosAction,
}

/// Zone-scoped DoS & anomaly protection policy (Spec 09).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DosPolicy {
    pub name: String,
    pub zone: ZoneName,
    #[serde(default)]
    pub syn_flood: Option<RateThreshold>,
    #[serde(default)]
    pub udp_flood: Option<RateThreshold>,
    #[serde(default)]
    pub icmp_flood: Option<RateThreshold>,
    #[serde(default)]
    pub max_conns_per_ip: Option<u32>,
    #[serde(default)]
    pub enable_synproxy: bool,
    #[serde(default)]
    pub port_scan: Option<PortScanConfig>,
    #[serde(default = "default_autoban_secs")]
    pub auto_ban_secs: u64,
    #[serde(default)]
    pub allowlist: Vec<IpMatch>,
}

const fn default_autoban_secs() -> u64 {
    900
}

/// Kind of port scan detected by [`PortScanDetector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanKind {
    VerticalPortScan,
    HorizontalHostSweep,
}

/// Alert emitted when a source IP crosses a port-scan threshold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanAlert {
    pub src_ip: IpAddr,
    pub kind: ScanKind,
    pub distinct_count: usize,
    pub action: DosAction,
    pub banned_until_unix: Option<u64>,
}

/// Currently active dynamic ban entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveBan {
    pub ip: IpAddr,
    pub reason: String,
    pub expires_at_unix: u64,
}

struct WindowBucket {
    window_start_secs: u64,
    dst_ports: HashSet<u16>,
    dst_hosts: HashSet<IpAddr>,
}

/// Concurrent sliding-window detector for vertical port scans and horizontal sweeps (Spec 09).
pub struct PortScanDetector {
    config: PortScanConfig,
    auto_ban_secs: u64,
    allowlist: Vec<IpMatch>,
    windows: DashMap<IpAddr, WindowBucket>,
    bans: DashMap<IpAddr, ActiveBan>,
}

impl PortScanDetector {
    /// Builds a detector honoring `allowlist` (protected CIDRs are never banned).
    #[must_use]
    pub fn new(config: PortScanConfig, auto_ban_secs: u64, allowlist: Vec<IpMatch>) -> Self {
        Self {
            config,
            auto_ban_secs,
            allowlist,
            windows: DashMap::new(),
            bans: DashMap::new(),
        }
    }

    /// Observes a dropped/probed packet from `src_ip` targeting `(dst_ip, dst_port)` at `now_secs`.
    ///
    /// Returns `Some(ScanAlert)` when a vertical or horizontal scan threshold is crossed.
    pub fn observe_probe(
        &self,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        dst_port: u16,
        now_secs: u64,
    ) -> Option<ScanAlert> {
        // Guardrail: allowlisted IPs (LAN, MGMT, gateways, DNS) are never banned.
        if self.allowlist.iter().any(|net| net.contains(src_ip)) {
            return None;
        }

        let mut bucket = self.windows.entry(src_ip).or_insert_with(|| WindowBucket {
            window_start_secs: now_secs,
            dst_ports: HashSet::new(),
            dst_hosts: HashSet::new(),
        });

        if now_secs.saturating_sub(bucket.window_start_secs) >= self.config.window_secs {
            bucket.window_start_secs = now_secs;
            bucket.dst_ports.clear();
            bucket.dst_hosts.clear();
        }

        bucket.dst_ports.insert(dst_port);
        bucket.dst_hosts.insert(dst_ip);

        let port_count = bucket.dst_ports.len();
        let host_count = bucket.dst_hosts.len();
        drop(bucket);

        let detected = if port_count >= usize::from(self.config.distinct_ports_threshold) {
            Some((ScanKind::VerticalPortScan, port_count))
        } else if host_count >= usize::from(self.config.distinct_hosts_threshold) {
            Some((ScanKind::HorizontalHostSweep, host_count))
        } else {
            None
        }?;

        let banned_until_unix = if self.config.action == DosAction::AutoBan {
            let expires = now_secs.saturating_add(self.auto_ban_secs);
            let reason = match detected.0 {
                ScanKind::VerticalPortScan => format!("vertical_port_scan ({} ports)", detected.1),
                ScanKind::HorizontalHostSweep => {
                    format!("horizontal_host_sweep ({} hosts)", detected.1)
                }
            };
            self.bans.insert(
                src_ip,
                ActiveBan {
                    ip: src_ip,
                    reason,
                    expires_at_unix: expires,
                },
            );
            Some(expires)
        } else {
            None
        };

        Some(ScanAlert {
            src_ip,
            kind: detected.0,
            distinct_count: detected.1,
            action: self.config.action,
            banned_until_unix,
        })
    }

    /// Manually removes `ip` from the dynamic ban table (`detona dos unban <ip>`).
    pub fn unban(&self, ip: IpAddr) -> bool {
        self.bans.remove(&ip).is_some()
    }

    /// Returns all currently active (unexpired) bans as of `now_secs`.
    #[must_use]
    pub fn active_bans(&self, now_secs: u64) -> Vec<ActiveBan> {
        let mut out: Vec<ActiveBan> = self
            .bans
            .iter()
            .filter(|entry| entry.value().expires_at_unix > now_secs)
            .map(|entry| entry.value().clone())
            .collect();
        out.sort_by_key(|b| b.ip);
        out
    }
}

/// Compiles [`DosPolicy`] rate thresholds into `nftables` meter statements (Spec 09).
pub struct DosNftCompiler;

impl DosNftCompiler {
    /// Renders `nftables` rules for DoS flood meters, `ct count` limits, and `synproxy`.
    #[must_use]
    pub fn render_rules(policies: &[DosPolicy]) -> Vec<String> {
        let mut rules = Vec::new();
        let mut seen: HashMap<&str, usize> = HashMap::new();

        for policy in policies {
            let idx = *seen.entry(policy.name.as_str()).and_modify(|c| *c += 1).or_insert(0);
            let zone_set = format!("@zone_{}", policy.zone.as_str());
            let ban_secs = policy.auto_ban_secs;

            if let Some(syn) = policy.syn_flood {
                let mut line = String::new();
                let action_expr = meter_action(syn.action, ban_secs);
                write!(
                    line,
                    "iifname {zone_set} tcp flags & (fin|syn|rst|ack) == syn meter syn_flood_{}_{idx} {{ ip saddr limit rate over {}/second burst {} packets }} {action_expr} comment \"detona:dos={}\"",
                    policy.name, syn.packets_per_sec, syn.burst, policy.name
                )
                .ok();
                rules.push(line);
            }

            if let Some(udp) = policy.udp_flood {
                let action_expr = meter_action(udp.action, ban_secs);
                rules.push(format!(
                    "iifname {zone_set} meta l4proto udp meter udp_flood_{}_{idx} {{ ip saddr limit rate over {}/second burst {} packets }} {action_expr} comment \"detona:dos={}\"",
                    policy.name, udp.packets_per_sec, udp.burst, policy.name
                ));
            }

            if let Some(icmp) = policy.icmp_flood {
                let action_expr = meter_action(icmp.action, ban_secs);
                rules.push(format!(
                    "iifname {zone_set} meta l4proto icmp meter icmp_flood_{}_{idx} {{ ip saddr limit rate over {}/second burst {} packets }} {action_expr} comment \"detona:dos={}\"",
                    policy.name, icmp.packets_per_sec, icmp.burst, policy.name
                ));
            }

            if let Some(max_conns) = policy.max_conns_per_ip {
                rules.push(format!(
                    "iifname {zone_set} ct state new meter conn_limit_{}_{idx} {{ ip saddr ct count over {max_conns} }} counter drop comment \"detona:dos={}\"",
                    policy.name, policy.name
                ));
            }

            if policy.enable_synproxy {
                rules.push(format!(
                    "iifname {zone_set} tcp flags syn ct state invalid,untracked synproxy mss 1460 wscale 7 sack-perm timestamp comment \"detona:synproxy={}\"",
                    policy.name
                ));
            }
        }

        rules
    }
}

fn meter_action(action: DosAction, ban_secs: u64) -> String {
    match action {
        DosAction::LogOnly => "counter log group 10 prefix \"detona:dos_audit \"".to_owned(),
        DosAction::DropExcess => "counter drop".to_owned(),
        DosAction::AutoBan => {
            format!("add @autobanned_v4 {{ ip saddr timeout {ban_secs}s }} counter drop")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_vertical_port_scan_and_respects_allowlist() {
        let cfg = PortScanConfig {
            window_secs: 10,
            distinct_ports_threshold: 20,
            distinct_hosts_threshold: 15,
            action: DosAction::AutoBan,
        };
        let detector =
            PortScanDetector::new(cfg, 900, vec!["192.168.10.0/24".parse().unwrap()]);

        let attacker: IpAddr = "203.0.113.55".parse().unwrap();
        let target: IpAddr = "203.0.113.1".parse().unwrap();

        let mut alert = None;
        for port in 1..=25 {
            if let Some(a) = detector.observe_probe(attacker, target, port, 1000) {
                alert = Some(a);
                break;
            }
        }
        let alert = alert.expect("should trigger vertical port scan at port 20");
        assert_eq!(alert.kind, ScanKind::VerticalPortScan);
        assert_eq!(alert.banned_until_unix, Some(1900));
        assert_eq!(detector.active_bans(1005).len(), 1);

        // Manual unban works
        assert!(detector.unban(attacker));
        assert!(detector.active_bans(1005).is_empty());

        // Allowlisted LAN IP scanning 25 ports is NEVER banned!
        let admin_lan: IpAddr = "192.168.10.5".parse().unwrap();
        for port in 1..=25 {
            assert!(detector.observe_probe(admin_lan, target, port, 1000).is_none());
        }
        assert!(detector.active_bans(1005).is_empty());
    }

    #[test]
    fn compiles_dos_policy_to_nftables_meters_and_synproxy() {
        let policy = DosPolicy {
            name: "wan_edge".to_owned(),
            zone: ZoneName::new("WAN").unwrap(),
            syn_flood: Some(RateThreshold {
                packets_per_sec: 50,
                burst: 100,
                action: DosAction::AutoBan,
            }),
            udp_flood: None,
            icmp_flood: Some(RateThreshold {
                packets_per_sec: 10,
                burst: 20,
                action: DosAction::DropExcess,
            }),
            max_conns_per_ip: Some(150),
            enable_synproxy: true,
            port_scan: None,
            auto_ban_secs: 900,
            allowlist: vec![],
        };
        let rules = DosNftCompiler::render_rules(&[policy]);
        assert!(rules
            .iter()
            .any(|r| r.contains("add @autobanned_v4 { ip saddr timeout 900s }")));
        assert!(rules.iter().any(|r| r.contains("ct count over 150")));
        assert!(rules.iter().any(|r| r.contains("synproxy mss 1460")));
    }
}
