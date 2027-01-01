//! Threat Feeds, DNSBL, JA3 CSV & GeoIP parsers with CIDR aggregation and anti-lockout guardrails (Spec 08).

use detona_core::{Action, IpMatch};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use thiserror::Error;

/// Errors raised when loading or parsing threat feeds or preset catalogs.
#[derive(Debug, Error)]
pub enum FeedError {
    /// Failed reading a feed or preset catalog file.
    #[error("failed to read `{path}`")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    /// Failed parsing TOML preset catalog.
    #[error("failed to parse feed catalog TOML: {0}")]
    Toml(#[from] toml::de::Error),

    /// Feed exceeded configured `max_entries` guardrail (protects against corrupted feeds).
    #[error("feed `{name}` exceeded max_entries limit ({limit})")]
    MaxEntriesExceeded { name: String, limit: usize },
}

/// Supported external threat feed payload formats (Spec 08).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedFormat {
    PlainIpCidr,
    Domains,
    HostsFile,
    Ja3Csv,
}

/// Enforcement direction for a threat feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedDirection {
    InboundOnly,
    OutboundOnly,
    Both,
}

/// Safety guardrails applied to every external threat feed (Spec 08).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedGuardrails {
    #[serde(default)]
    pub always_exclude: Vec<IpMatch>,
    #[serde(default = "default_max_download_mb")]
    pub max_download_mb: u32,
    #[serde(default = "default_http_timeout")]
    pub http_timeout_secs: u64,
}

const fn default_max_download_mb() -> u32 {
    50
}
const fn default_http_timeout() -> u64 {
    30
}

impl Default for FeedGuardrails {
    fn default() -> Self {
        Self {
            always_exclude: vec![
                "127.0.0.0/8".parse().unwrap(),
                "::1/128".parse().unwrap(),
                "10.0.0.0/8".parse().unwrap(),
                "172.16.0.0/12".parse().unwrap(),
                "192.168.0.0/16".parse().unwrap(),
            ],
            max_download_mb: default_max_download_mb(),
            http_timeout_secs: default_http_timeout(),
        }
    }
}

/// Declarative definition of one external threat feed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreatFeedConfig {
    pub name: String,
    #[serde(default = "default_profile")]
    pub profile: String,
    pub url: String,
    pub format: FeedFormat,
    pub direction: FeedDirection,
    pub refresh_interval_secs: u64,
    pub action: Action,
    #[serde(default)]
    pub log: bool,
    pub max_entries: usize,
}

fn default_profile() -> String {
    "security_core".to_owned()
}

/// Free GeoIP configuration (IPdeny direct country CIDR zones or local DB-IP Lite / MaxMind `.mmdb`).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeoIpPresetConfig {
    #[serde(default)]
    pub ipdeny_v4_template: Option<String>,
    #[serde(default)]
    pub ipdeny_v6_template: Option<String>,
    #[serde(default)]
    pub mmdb_path: Option<String>,
    #[serde(default)]
    pub blocked_countries_inbound: Vec<String>,
}

/// Root structure of `configs/feeds.presets.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedPresetsCatalog {
    pub schema_version: u32,
    #[serde(default)]
    pub feed_guardrails: FeedGuardrails,
    #[serde(default)]
    pub threat_feeds: Vec<ThreatFeedConfig>,
    #[serde(default)]
    pub geoip: GeoIpPresetConfig,
}

impl FeedPresetsCatalog {
    /// Parses a preset catalog from TOML text.
    ///
    /// # Errors
    /// Returns [`FeedError::Toml`] on syntax or schema mismatch.
    pub fn from_toml_str(input: &str) -> Result<Self, FeedError> {
        Ok(toml::from_str(input)?)
    }

    /// Loads a preset catalog from disk.
    ///
    /// # Errors
    /// Returns [`FeedError::Io`] or [`FeedError::Toml`].
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, FeedError> {
        let path_ref = path.as_ref();
        let raw = fs::read_to_string(path_ref).map_err(|source| FeedError::Io {
            path: path_ref.display().to_string(),
            source,
        })?;
        Self::from_toml_str(&raw)
    }

    /// Filters feeds by profile name (e.g., `"security_core"`, `"privacy_and_ads"`, `"aggressive"`).
    #[must_use]
    pub fn feeds_for_profile(&self, profile: &str) -> Vec<&ThreatFeedConfig> {
        self.threat_feeds
            .iter()
            .filter(|f| f.profile == profile)
            .collect()
    }
}

/// Aggregated, guardrail-filtered IPv4/IPv6 CIDR feed ready to load into `nftables` sets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledIpFeed {
    pub name: String,
    pub ipv4_cidrs: Vec<Ipv4Net>,
    pub ipv6_cidrs: Vec<Ipv6Net>,
    pub skipped_lines: usize,
    pub excluded_by_guardrail: usize,
    pub sha256_hex: String,
}

/// Parses a plain IP/CIDR feed (Spamhaus DROP `; SBL`, FireHOL `#`, Feodo, Cymru), applies
/// `always_exclude` anti-lockout subtraction, rejects `/0` wildcards, and aggregates CIDRs.
///
/// # Errors
/// Returns [`FeedError::MaxEntriesExceeded`] if parsed entries exceed `max_entries`.
pub fn parse_ip_cidr_feed(
    name: &str,
    raw: &str,
    max_entries: usize,
    always_exclude: &[IpMatch],
) -> Result<CompiledIpFeed, FeedError> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    let mut skipped_lines = 0usize;
    let mut excluded_by_guardrail = 0usize;
    let mut total_parsed = 0usize;

    let excluded_nets: Vec<IpNet> = always_exclude.iter().map(|m| m.net()).collect();

    for line in raw.lines() {
        // Strip `#` and Spamhaus `;` inline comments
        let clean = line
            .split('#')
            .next()
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if clean.is_empty() {
            continue;
        }

        let net = if let Ok(parsed_net) = clean.parse::<IpNet>() {
            parsed_net.trunc()
        } else if let Ok(addr) = clean.parse::<IpAddr>() {
            IpNet::from(addr)
        } else {
            skipped_lines += 1;
            continue;
        };

        // Guardrail: reject global catch-all `/0` entries from corrupted feeds!
        if net.prefix_len() == 0 {
            excluded_by_guardrail += 1;
            continue;
        }

        // Guardrail: reject any CIDR overlapping protected private/MGMT/allowlist networks!
        if overlaps_any(net, &excluded_nets) {
            excluded_by_guardrail += 1;
            continue;
        }

        total_parsed += 1;
        if total_parsed > max_entries {
            return Err(FeedError::MaxEntriesExceeded {
                name: name.to_owned(),
                limit: max_entries,
            });
        }

        match net {
            IpNet::V4(n4) => v4.push(n4),
            IpNet::V6(n6) => v6.push(n6),
        }
    }

    let ipv4_cidrs = Ipv4Net::aggregate(&v4);
    let ipv6_cidrs = Ipv6Net::aggregate(&v6);

    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    let digest = hasher.finalize();
    let sha256_hex = digest.iter().map(|b| format!("{b:02x}")).collect();

    Ok(CompiledIpFeed {
        name: name.to_owned(),
        ipv4_cidrs,
        ipv6_cidrs,
        skipped_lines,
        excluded_by_guardrail,
        sha256_hex,
    })
}

fn overlaps_any(candidate: IpNet, protected: &[IpNet]) -> bool {
    protected.iter().any(|excl| match (candidate, *excl) {
        (IpNet::V4(a), IpNet::V4(b)) => a.contains(&b.network()) || b.contains(&a.network()),
        (IpNet::V6(a), IpNet::V6(b)) => a.contains(&b.network()) || b.contains(&a.network()),
        _ => false,
    })
}

/// Parses DNSBL domain lists (`Domains` or `HostsFile` format) returning deduplicated lowercase domains.
///
/// # Errors
/// Returns [`FeedError::MaxEntriesExceeded`] if parsed entries exceed `max_entries`.
pub fn parse_domain_feed(
    name: &str,
    raw: &str,
    format: FeedFormat,
    max_entries: usize,
) -> Result<Vec<String>, FeedError> {
    let mut domains = BTreeSet::new();

    for line in raw.lines() {
        let clean = line.split('#').next().unwrap_or("").trim();
        if clean.is_empty() {
            continue;
        }
        let candidate = match format {
            FeedFormat::HostsFile => {
                let mut parts = clean.split_whitespace();
                let first = parts.next().unwrap_or("");
                if first == "0.0.0.0" || first == "127.0.0.1" || first == "::1" {
                    parts.next().unwrap_or("")
                } else {
                    continue;
                }
            }
            FeedFormat::Domains => clean.split_whitespace().next().unwrap_or(""),
            _ => continue,
        };

        let normalized = candidate.trim_matches('.').to_ascii_lowercase();
        if normalized.is_empty()
            || normalized == "localhost"
            || normalized == "localhost.localdomain"
            || !normalized.contains('.')
        {
            continue;
        }
        domains.insert(normalized);
        if domains.len() > max_entries {
            return Err(FeedError::MaxEntriesExceeded {
                name: name.to_owned(),
                limit: max_entries,
            });
        }
    }

    Ok(domains.into_iter().collect())
}

/// Parses Abuse.ch SSLBL `ja3_fingerprints.csv`, returning valid 32-hex MD5 JA3 hashes.
///
/// # Errors
/// Returns [`FeedError::MaxEntriesExceeded`] if parsed hashes exceed `max_entries`.
pub fn parse_ja3_csv_feed(
    name: &str,
    raw: &str,
    max_entries: usize,
) -> Result<Vec<String>, FeedError> {
    let mut hashes = BTreeSet::new();

    for line in raw.lines() {
        let clean = line.trim();
        if clean.is_empty() || clean.starts_with('#') {
            continue;
        }
        let first_col = clean
            .split(',')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if first_col.len() == 32 && first_col.bytes().all(|b| b.is_ascii_hexdigit()) {
            hashes.insert(first_col);
            if hashes.len() > max_entries {
                return Err(FeedError::MaxEntriesExceeded {
                    name: name.to_owned(),
                    limit: max_entries,
                });
            }
        }
    }

    Ok(hashes.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_repository_free_feeds_presets_catalog() {
        let raw = include_str!("../../../configs/feeds.presets.toml");
        let catalog = FeedPresetsCatalog::from_toml_str(raw).unwrap();
        assert_eq!(catalog.schema_version, 1);
        assert_eq!(catalog.threat_feeds.len(), 21);
        assert_eq!(catalog.feeds_for_profile("security_core").len(), 13);
        assert_eq!(catalog.feeds_for_profile("privacy_and_ads").len(), 4);
        assert_eq!(catalog.feeds_for_profile("aggressive").len(), 4);
    }

    #[test]
    fn parses_spamhaus_aggregates_cidrs_and_blocks_lockout_entries() {
        let sample = r#"
; Spamhaus DROP List
198.51.100.0/25 ; SBL1001
198.51.100.128/25 ; SBL1002
0.0.0.0/0 ; corrupted catch-all MUST be excluded!
192.168.10.5 ; private LAN IP MUST be excluded!
not-an-ip-line
203.0.113.7
"#;
        let guard = FeedGuardrails::default();
        let compiled = parse_ip_cidr_feed("spamhaus", sample, 1000, &guard.always_exclude).unwrap();

        // Two adjacent /25s aggregate into one /24!
        assert_eq!(
            compiled.ipv4_cidrs,
            vec![
                "198.51.100.0/24".parse().unwrap(),
                "203.0.113.7/32".parse().unwrap(),
            ]
        );
        assert_eq!(compiled.excluded_by_guardrail, 2);
        assert_eq!(compiled.skipped_lines, 1);
    }

    #[test]
    fn parses_hosts_domains_and_ja3_csv() {
        let hosts = "# URLhaus\n127.0.0.1 localhost\n0.0.0.0 evil.example.com\n0.0.0.0 BAD.TEST.\n";
        let domains = parse_domain_feed("urlhaus", hosts, FeedFormat::HostsFile, 100).unwrap();
        assert_eq!(domains, vec!["bad.test", "evil.example.com"]);

        let ja3_csv =
            "# SSLBL JA3\ne7d705a3286e19ea42f587b344ee6865,2026-01-01,Dridex\ninvalid,foo\n";
        let hashes = parse_ja3_csv_feed("sslbl", ja3_csv, 100).unwrap();
        assert_eq!(hashes, vec!["e7d705a3286e19ea42f587b344ee6865"]);
    }
}
