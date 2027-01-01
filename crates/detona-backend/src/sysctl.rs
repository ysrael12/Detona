//! Kernel tunables behind `[system]`, `[conntrack]`, and `zones.rpf_mode` that `nft` cannot express.

use detona_core::{FirewallConfig, RpfMode};
use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

const IPV6_FORWARDING: &str = "ipv6/conf/all/forwarding";

/// Writes `/proc/sys/net` and remembers what was there before the first change.
#[derive(Debug)]
pub(crate) struct Sysctls {
    root: PathBuf,
    original: BTreeMap<String, String>,
}

impl Default for Sysctls {
    fn default() -> Self {
        Self::at("/proc/sys/net")
    }
}

impl Sysctls {
    fn at(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            original: BTreeMap::new(),
        }
    }

    /// Brings the kernel in line with `config`, returning one warning per value it could not set.
    pub(crate) fn apply(&mut self, config: &FirewallConfig) -> Vec<String> {
        let mut wanted = self.reverse_path(config);
        let flag = |on: bool| if on { "1" } else { "0" }.to_owned();
        wanted.insert(
            "ipv4/ip_forward".to_owned(),
            flag(config.system.enable_ipv4_forwarding),
        );
        wanted.insert(
            IPV6_FORWARDING.to_owned(),
            flag(config.system.enable_ipv6_forwarding),
        );
        let ct = &config.conntrack;
        if ct.enabled {
            for (key, value) in [
                ("max", ct.max_sessions.to_string()),
                ("tcp_timeout_syn_sent", ct.tcp_syn_sent_secs.to_string()),
                (
                    "tcp_timeout_established",
                    ct.tcp_established_secs.to_string(),
                ),
                ("tcp_timeout_fin_wait", ct.tcp_fin_wait_secs.to_string()),
                ("tcp_timeout_time_wait", ct.tcp_time_wait_secs.to_string()),
                ("udp_timeout", ct.udp_unreplied_secs.to_string()),
                ("udp_timeout_stream", ct.udp_assured_secs.to_string()),
                ("icmp_timeout", ct.icmp_secs.to_string()),
                ("icmpv6_timeout", ct.icmp_secs.to_string()),
            ] {
                wanted.insert(format!("netfilter/nf_conntrack_{key}"), value);
            }
        }
        self.set(&wanted)
    }

    /// Puts back every value changed since this process started.
    pub(crate) fn restore(&mut self) -> Vec<String> {
        self.set(&BTreeMap::new())
    }

    /// Relaxes the kernel's own IPv4 filter where it is stricter than the zone asks for.
    ///
    /// The ruleset enforces `rpf_mode` itself, but it cannot bring back what the kernel drops.
    fn reverse_path(&self, config: &FirewallConfig) -> BTreeMap<String, String> {
        let read = |name: &str| self.read(&rp_filter(name));
        let all = read("all").unwrap_or_default();
        let mut wanted = BTreeMap::new();
        for zone in config
            .zones
            .iter()
            .filter(|z| z.rpf_mode != RpfMode::Strict)
        {
            for iface in &zone.members {
                let Some(own) = read(iface) else { continue };
                // The kernel uses the higher of both values: 0 is off, 1 is strict, 2 is loose.
                let strict = all.as_str().max(own.as_str()) == "1";
                let key = rp_filter(iface);
                if strict || self.original.contains_key(&key) {
                    let off = zone.rpf_mode == RpfMode::Disabled && all == "0";
                    wanted.insert(key, if off { "0" } else { "2" }.to_owned());
                }
            }
        }
        wanted
    }

    fn set(&mut self, wanted: &BTreeMap<String, String>) -> Vec<String> {
        let mut warnings = Vec::new();
        // Settings no longer managed go back to what the host had.
        let unmanaged: Vec<String> = self
            .original
            .keys()
            .filter(|key| !wanted.contains_key(*key))
            .cloned()
            .collect();
        for key in unmanaged {
            if let Some(value) = self.original.remove(&key) {
                warnings.extend(self.write(&key, &value));
            }
        }
        for (key, value) in wanted {
            let current = self.read(key);
            if current.as_ref() == Some(value)
                // A kernel without IPv6 does not forward it.
                || (current.is_none() && key == IPV6_FORWARDING && value == "0")
            {
                continue;
            }
            if let Some(warning) = self.write(key, value) {
                warnings.push(warning);
                continue;
            }
            if let Some(current) = current {
                self.original.entry(key.clone()).or_insert(current);
            }
            if key == IPV6_FORWARDING && value == "1" {
                warnings.push(
                    "IPv6 forwarding was turned on: interfaces that get their default route from router advertisements need net.ipv6.conf.<interface>.accept_ra=2"
                        .to_owned(),
                );
            }
        }
        warnings
    }

    fn read(&self, key: &str) -> Option<String> {
        std::fs::read_to_string(self.root.join(key))
            .ok()
            .map(|v| v.trim().to_owned())
    }

    fn write(&self, key: &str, value: &str) -> Option<String> {
        let path = self.root.join(key);
        match write_existing(&path, value) {
            Ok(()) => None,
            // An interface that is gone took its settings with it.
            Err(e) if e.kind() == ErrorKind::NotFound && key.ends_with("/rp_filter") => None,
            Err(e) => Some(format!("cannot set `{}` to {value}: {e}", path.display())),
        }
    }
}

fn rp_filter(iface: &str) -> String {
    format!("ipv4/conf/{iface}/rp_filter")
}

fn write_existing(path: &Path, value: &str) -> std::io::Result<()> {
    use std::io::Write;
    std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)?
        .write_all(value.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn applies_follow_the_config_and_restore_returns_the_host_values() {
        let root = std::env::temp_dir().join(format!("detona-sysctl-{}", std::process::id()));
        let files = [
            ("ipv4/ip_forward", "0"),
            ("ipv6/conf/all/forwarding", "0"),
            ("ipv4/conf/all/rp_filter", "1"),
            ("ipv4/conf/eth0/rp_filter", "0"),
            ("ipv4/conf/eth1/rp_filter", "0"),
            ("netfilter/nf_conntrack_max", "262144"),
            ("netfilter/nf_conntrack_tcp_timeout_established", "432000"),
        ];
        for (key, value) in files {
            let path = root.join(key);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, format!("{value}\n")).unwrap();
        }
        let mut cfg = FirewallConfig::from_toml_str(
            r#"
schema_version = 1
[system]
enable_ipv4_forwarding = true
[conntrack]
max_sessions = 5000
[[zones]]
name = "WAN"
members = ["eth0", "missing"]
rpf_mode = "loose"
[[zones]]
name = "LAN"
members = ["eth1"]
"#,
        )
        .unwrap();
        let mut sysctls = Sysctls::at(&root);
        // Applying twice must not mistake Detona's own values for the host's.
        for _ in 0..2 {
            let warnings = sysctls.apply(&cfg);
            assert_eq!(sysctls.read("ipv4/ip_forward").unwrap(), "1");
            assert_eq!(sysctls.read("ipv4/conf/eth0/rp_filter").unwrap(), "2");
            assert_eq!(sysctls.read("ipv4/conf/eth1/rp_filter").unwrap(), "0");
            assert_eq!(sysctls.read("netfilter/nf_conntrack_max").unwrap(), "5000");
            // The tunables absent from this fake tree are reported, not ignored.
            assert!(warnings.iter().any(|w| w.contains("udp_timeout_stream")));
        }

        cfg.conntrack.enabled = false;
        sysctls.apply(&cfg);
        assert_eq!(
            sysctls.read("netfilter/nf_conntrack_max").unwrap(),
            "262144"
        );

        assert!(sysctls.restore().is_empty());
        for (key, value) in files {
            assert_eq!(sysctls.read(key).unwrap(), value, "{key}");
        }
        std::fs::remove_dir_all(root).unwrap();
    }
}
