//! Traffic Shaping & QoS configuration, validation, and Linux `tc` + `nftables` compiler (Spec 11).

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write;
use thiserror::Error;

/// Errors raised during QoS configuration validation.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum QosError {
    #[error("duplicate QoS interface `{0}`")]
    DuplicateInterface(String),

    #[error("duplicate QoS profile `{0}`")]
    DuplicateProfile(String),

    #[error("duplicate QoS fwmark `0x{0:x}` across profiles")]
    DuplicateFwmark(u32),

    #[error("QoS profile `{name}` has invalid priority {priority} (expected 1..=7)")]
    InvalidPriority { name: String, priority: u8 },

    #[error("QoS profile `{name}` has zero fwmark (must be non-zero)")]
    ZeroFwmark { name: String },

    #[error("QoS profile `{name}` max_kbps ({max_kbps}) must be >= guaranteed_kbps ({guaranteed_kbps})")]
    MaxBelowGuaranteed {
        name: String,
        guaranteed_kbps: u64,
        max_kbps: u64,
    },

    #[error("interface `{interface}` bandwidth must be > 0 kbps")]
    ZeroBandwidth { interface: String },

    #[error("sum of guaranteed_kbps ({guaranteed_sum}) exceeds smallest interface upload bandwidth ({limit})")]
    GuaranteedExceedsBandwidth { guaranteed_sum: u64, limit: u64 },

    #[error("QoS rule `{rule}` references unknown profile `{profile}`")]
    UnknownProfile { rule: String, profile: String },

    #[error("QoS profile `{name}` has invalid DSCP value {dscp} (expected 0..=63)")]
    InvalidDscp { name: String, dscp: u8 },
}

/// Queue discipline backend used on shaped WAN/LAN interfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueueDiscipline {
    /// Hierarchical Token Bucket (`htb`) with `fq_codel` leaf queues for low bufferbloat.
    #[default]
    HtbFqCodel,
    /// Common Applications Kept Enhanced (`cake`) with DiffServ tinning.
    Cake,
}

/// Bandwidth sharing semantics for a traffic class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShaperMode {
    /// All flows matching the profile share the configured guaranteed/ceiling bandwidth.
    #[default]
    Shared,
    /// Fair per-host/per-client isolation (`fq_codel` / `cake dual-srchost`/`dual-dsthost`).
    PerClient,
}

/// Physical or logical interface bandwidth limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceBandwidth {
    pub interface: String,
    pub download_kbps: u64,
    pub upload_kbps: u64,
    #[serde(default)]
    pub qdisc: QueueDiscipline,
}

/// Traffic shaping class (guaranteed rate, ceiling, priority, optional DSCP marking).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShaperProfile {
    pub name: String,
    #[serde(default)]
    pub mode: ShaperMode,
    /// HTB class priority (`1` = highest/VoIP, `7` = bulk/background).
    pub priority: u8,
    pub guaranteed_kbps: u64,
    pub max_kbps: u64,
    /// Optional DSCP codepoint (`0..=63`, e.g., `46` = EF for VoIP, `34` = AF41 for video).
    #[serde(default)]
    pub dscp: Option<u8>,
    /// Unique non-zero Linux `fwmark` (`meta mark`) used to classify packets into this TC class.
    pub fwmark: u32,
}

/// Rule mapping traffic selectors to a [`ShaperProfile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QosRule {
    pub name: String,
    pub profile: String,
    /// Transport protocol (`tcp`, `udp`, or `any`).
    #[serde(default = "default_proto")]
    pub protocol: String,
    /// Destination ports matched by this QoS classifier.
    #[serde(default)]
    pub dst_ports: Vec<u16>,
    /// Optional incoming DSCP value to match.
    #[serde(default)]
    pub match_dscp: Option<u8>,
}

fn default_proto() -> String {
    "any".to_owned()
}

/// Top-level QoS & Traffic Shaping configuration block (Spec 11).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct QosConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub interfaces: Vec<InterfaceBandwidth>,
    #[serde(default)]
    pub profiles: Vec<ShaperProfile>,
    #[serde(default)]
    pub rules: Vec<QosRule>,
}

impl QosConfig {
    /// Validates semantic invariants before emitting Linux `tc` or `nftables` commands.
    ///
    /// # Errors
    /// Returns a [`QosError`] describing the first broken invariant.
    pub fn validate(&self) -> Result<(), QosError> {
        let mut iface_names = HashSet::new();
        let mut min_upload_kbps: Option<u64> = None;
        for iface in &self.interfaces {
            if !iface_names.insert(iface.interface.as_str()) {
                return Err(QosError::DuplicateInterface(iface.interface.clone()));
            }
            if iface.download_kbps == 0 || iface.upload_kbps == 0 {
                return Err(QosError::ZeroBandwidth {
                    interface: iface.interface.clone(),
                });
            }
            min_upload_kbps = Some(min_upload_kbps.map_or(iface.upload_kbps, |m| m.min(iface.upload_kbps)));
        }

        let mut profile_names = HashSet::new();
        let mut marks = HashSet::new();
        let mut guaranteed_sum: u64 = 0;

        for p in &self.profiles {
            if !profile_names.insert(p.name.as_str()) {
                return Err(QosError::DuplicateProfile(p.name.clone()));
            }
            if !(1..=7).contains(&p.priority) {
                return Err(QosError::InvalidPriority {
                    name: p.name.clone(),
                    priority: p.priority,
                });
            }
            if p.fwmark == 0 {
                return Err(QosError::ZeroFwmark {
                    name: p.name.clone(),
                });
            }
            if !marks.insert(p.fwmark) {
                return Err(QosError::DuplicateFwmark(p.fwmark));
            }
            if p.max_kbps < p.guaranteed_kbps {
                return Err(QosError::MaxBelowGuaranteed {
                    name: p.name.clone(),
                    guaranteed_kbps: p.guaranteed_kbps,
                    max_kbps: p.max_kbps,
                });
            }
            if let Some(dscp) = p.dscp
                && dscp > 63
            {
                return Err(QosError::InvalidDscp {
                    name: p.name.clone(),
                    dscp,
                });
            }
            guaranteed_sum = guaranteed_sum.saturating_add(p.guaranteed_kbps);
        }

        if let Some(limit) = min_upload_kbps
            && guaranteed_sum > limit
        {
            return Err(QosError::GuaranteedExceedsBandwidth {
                guaranteed_sum,
                limit,
            });
        }

        for rule in &self.rules {
            if !profile_names.contains(rule.profile.as_str()) {
                return Err(QosError::UnknownProfile {
                    rule: rule.name.clone(),
                    profile: rule.profile.clone(),
                });
            }
        }

        Ok(())
    }

    /// Returns a sensible edge-firewall QoS preset (VoIP EF, Interactive, Default, Bulk).
    #[must_use]
    pub fn built_in_edge_preset(wan_iface: &str, download_kbps: u64, upload_kbps: u64) -> Self {
        let voip = (upload_kbps / 10).max(128);
        let interactive = (upload_kbps * 3 / 10).max(256);
        let bulk = (upload_kbps / 10).max(128);

        Self {
            enabled: true,
            interfaces: vec![InterfaceBandwidth {
                interface: wan_iface.to_owned(),
                download_kbps,
                upload_kbps,
                qdisc: QueueDiscipline::HtbFqCodel,
            }],
            profiles: vec![
                ShaperProfile {
                    name: "voip_realtime".to_owned(),
                    mode: ShaperMode::Shared,
                    priority: 1,
                    guaranteed_kbps: voip,
                    max_kbps: upload_kbps / 2,
                    dscp: Some(46),
                    fwmark: 0x10,
                },
                ShaperProfile {
                    name: "interactive".to_owned(),
                    mode: ShaperMode::PerClient,
                    priority: 2,
                    guaranteed_kbps: interactive,
                    max_kbps: upload_kbps,
                    dscp: Some(34),
                    fwmark: 0x20,
                },
                ShaperProfile {
                    name: "bulk_background".to_owned(),
                    mode: ShaperMode::PerClient,
                    priority: 7,
                    guaranteed_kbps: bulk,
                    max_kbps: (upload_kbps * 7 / 10).max(bulk),
                    dscp: Some(8),
                    fwmark: 0x30,
                },
            ],
            rules: vec![
                QosRule {
                    name: "sip-rtp-voip".to_owned(),
                    profile: "voip_realtime".to_owned(),
                    protocol: "udp".to_owned(),
                    dst_ports: vec![5060, 5061],
                    match_dscp: Some(46),
                },
                QosRule {
                    name: "web-ssh-interactive".to_owned(),
                    profile: "interactive".to_owned(),
                    protocol: "tcp".to_owned(),
                    dst_ports: vec![22, 80, 443],
                    match_dscp: None,
                },
            ],
        }
    }
}

/// Output of [`TcCompiler::compile`]: Linux `tc` commands and `nftables` packet-marking rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledQosPlan {
    pub tc_commands: Vec<String>,
    pub nft_mangle_rules: Vec<String>,
}

/// Compiles [`QosConfig`] into deterministic Linux `tc` (HTB + FQ_CoDel / CAKE) and `nftables` rules.
pub struct TcCompiler;

impl TcCompiler {
    /// Validates and compiles a [`QosConfig`] into `tc` commands and `nftables` mangle rules.
    ///
    /// # Errors
    /// Propagates [`QosError`] from [`QosConfig::validate`].
    pub fn compile(cfg: &QosConfig) -> Result<CompiledQosPlan, QosError> {
        cfg.validate()?;
        if !cfg.enabled {
            return Ok(CompiledQosPlan {
                tc_commands: Vec::new(),
                nft_mangle_rules: Vec::new(),
            });
        }

        let mut tc_commands = Vec::new();
        let mut nft_mangle_rules = Vec::new();
        let profiles_by_name: BTreeMap<&str, &ShaperProfile> = cfg
            .profiles
            .iter()
            .map(|p| (p.name.as_str(), p))
            .collect();

        for iface in &cfg.interfaces {
            let dev = &iface.interface;
            tc_commands.push(format!("tc qdisc del dev {dev} root 2>/dev/null || true"));

            match iface.qdisc {
                QueueDiscipline::Cake => {
                    let per_client = cfg.profiles.iter().any(|p| p.mode == ShaperMode::PerClient);
                    let flow_mode = if per_client { "dual-srchost" } else { "flows" };
                    tc_commands.push(format!(
                        "tc qdisc add dev {dev} root cake bandwidth {}kbit diffserv4 nat {flow_mode}",
                        iface.upload_kbps
                    ));
                }
                QueueDiscipline::HtbFqCodel => {
                    let default_minor = 10 + cfg.profiles.len();
                    tc_commands.push(format!(
                        "tc qdisc add dev {dev} root handle 1: htb default {default_minor}"
                    ));
                    tc_commands.push(format!(
                        "tc class add dev {dev} parent 1: classid 1:1 htb rate {}kbit ceil {}kbit",
                        iface.upload_kbps, iface.upload_kbps
                    ));

                    for (idx, profile) in cfg.profiles.iter().enumerate() {
                        let minor = 10 + idx;
                        let cap_ceil = profile.max_kbps.min(iface.upload_kbps);
                        tc_commands.push(format!(
                            "tc class add dev {dev} parent 1:1 classid 1:{minor} htb rate {}kbit ceil {}kbit prio {}",
                            profile.guaranteed_kbps, cap_ceil, profile.priority
                        ));
                        let fq_extra = if profile.mode == ShaperMode::PerClient {
                            " flows 1024"
                        } else {
                            ""
                        };
                        tc_commands.push(format!(
                            "tc qdisc add dev {dev} parent 1:{minor} handle {minor}: fq_codel{fq_extra}"
                        ));
                        tc_commands.push(format!(
                            "tc filter add dev {dev} parent 1: protocol all prio {} handle 0x{:x} fw flowid 1:{minor}",
                            profile.priority, profile.fwmark
                        ));
                    }

                    // Fallback default class so unclassified packets are still shaped with fq_codel.
                    let default_rate = (iface.upload_kbps / 10).max(64);
                    tc_commands.push(format!(
                        "tc class add dev {dev} parent 1:1 classid 1:{default_minor} htb rate {default_rate}kbit ceil {}kbit prio 6",
                        iface.upload_kbps
                    ));
                    tc_commands.push(format!(
                        "tc qdisc add dev {dev} parent 1:{default_minor} handle {default_minor}: fq_codel"
                    ));
                }
            }
        }

        for rule in &cfg.rules {
            if let Some(profile) = profiles_by_name.get(rule.profile.as_str()) {
                let mut expr = String::new();
                if let Some(dscp) = rule.match_dscp {
                    let _ = write!(expr, "ip dscp {dscp} ");
                }
                if !rule.dst_ports.is_empty() && matches!(rule.protocol.as_str(), "tcp" | "udp") {
                    let ports = rule
                        .dst_ports
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ");
                    let _ = write!(expr, "{} dport {{ {ports} }} ", rule.protocol);
                }
                if let Some(set_dscp) = profile.dscp {
                    let _ = write!(expr, "ip dscp set {set_dscp} ");
                }
                let _ = write!(
                    expr,
                    "meta mark set 0x{:x} ct mark set meta mark comment \"qos:{}:{}\"",
                    profile.fwmark, rule.name, profile.name
                );
                nft_mangle_rules.push(expr);
            }
        }

        Ok(CompiledQosPlan {
            tc_commands,
            nft_mangle_rules,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edge_preset_validates_and_compiles_htb_fq_codel_and_nft_marks() {
        let cfg = QosConfig::built_in_edge_preset("eth0", 500_000, 100_000);
        let plan = TcCompiler::compile(&cfg).unwrap();

        assert!(plan.tc_commands.iter().any(|c| c.contains("htb default")));
        assert!(plan.tc_commands.iter().any(|c| c.contains("fq_codel")));
        assert!(plan.tc_commands.iter().any(|c| c.contains("handle 0x10 fw flowid 1:10")));
        assert!(plan
            .nft_mangle_rules
            .iter()
            .any(|r| r.contains("ip dscp set 46") && r.contains("meta mark set 0x10")));
    }

    #[test]
    fn rejects_guaranteed_sum_exceeding_interface_bandwidth() {
        let mut cfg = QosConfig::built_in_edge_preset("eth0", 10_000, 1_000);
        cfg.profiles[0].max_kbps = 1_000;
        cfg.profiles[0].guaranteed_kbps = 700;
        cfg.profiles[1].max_kbps = 1_000;
        cfg.profiles[1].guaranteed_kbps = 500;
        let err = cfg.validate().unwrap_err();
        assert!(matches!(err, QosError::GuaranteedExceedsBandwidth { .. }));
    }

    #[test]
    fn rejects_invalid_priority_and_max_below_guaranteed() {
        let mut cfg = QosConfig::built_in_edge_preset("eth0", 50_000, 50_000);
        cfg.profiles[0].priority = 9;
        assert!(matches!(cfg.validate(), Err(QosError::InvalidPriority { .. })));

        cfg.profiles[0].priority = 1;
        cfg.profiles[0].max_kbps = 10;
        cfg.profiles[0].guaranteed_kbps = 200;
        assert!(matches!(cfg.validate(), Err(QosError::MaxBelowGuaranteed { .. })));
    }

    #[test]
    fn cake_qdisc_emits_diffserv4_dual_srchost() {
        let mut cfg = QosConfig::built_in_edge_preset("wan0", 300_000, 50_000);
        cfg.interfaces[0].qdisc = QueueDiscipline::Cake;
        let plan = TcCompiler::compile(&cfg).unwrap();
        assert!(plan
            .tc_commands
            .iter()
            .any(|c| c.contains("cake bandwidth 50000kbit diffserv4 nat dual-srchost")));
    }
}
