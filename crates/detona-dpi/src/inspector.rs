//! Inspect-once DPI coordinator returning `AllowAndOffload` (`ct mark`) or `Block` verdicts (Spec 10 / ADR-0004).

use crate::domain_trie::DomainSuffixTrie;
use crate::parsers::{L7Observation, parse_l7_payload};
use arc_swap::ArcSwap;
use detona_core::Protocol;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;

const fn default_max_packets() -> u8 {
    5
}

/// Declarative L7 inspection profile attached to firewall policies (Spec 10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectProfile {
    pub name: String,
    #[serde(default = "default_max_packets")]
    pub max_packets_to_inspect: u8,
    #[serde(default)]
    pub block_domains: Vec<String>,
    #[serde(default)]
    pub domain_feeds: Vec<String>,
    #[serde(default)]
    pub ja3_feeds: Vec<String>,
    #[serde(default)]
    pub block_apps: Vec<String>,
    #[serde(default)]
    pub block_ja3: Vec<String>,
    #[serde(default)]
    pub block_plaintext_http: bool,
    #[serde(default)]
    pub dns_sinkhole_ip: Option<IpAddr>,
    #[serde(default)]
    pub log_all_l7: bool,
}

/// Verdict returned to `NfqueueBackend` or `DryRunBackend` after L7 inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DpiVerdict {
    /// Flow classified and permitted; kernel should set `ct mark = 0x100` to offload remaining packets!
    AllowAndOffload { observation: L7Observation },
    /// Payload not yet observed (e.g., empty TCP handshake ACK); keep inspecting up to `max_packets_to_inspect`.
    NeedMorePackets,
    /// Flow violates domain, app, JA3, or plaintext HTTP policy; drop immediately.
    Block {
        reason: String,
        observation: L7Observation,
    },
}

struct CompiledDpiData {
    domains: DomainSuffixTrie,
    blocked_apps: HashSet<String>,
    blocked_ja3: HashSet<String>,
}

/// Thread-safe L7 inspector supporting lock-free atomic DNSBL/JA3 feed updates via `ArcSwap`.
pub struct DpiInspector {
    profile: InspectProfile,
    data: ArcSwap<CompiledDpiData>,
}

impl DpiInspector {
    /// Builds an inspector from `profile` and optional pre-loaded external DNSBL domains & JA3 hashes.
    #[must_use]
    pub fn new(
        profile: InspectProfile,
        external_domains: &[String],
        external_ja3: &[String],
    ) -> Self {
        let compiled = compile_data(&profile, external_domains, external_ja3);
        Self {
            profile,
            data: ArcSwap::from_pointee(compiled),
        }
    }

    /// Atomically reloads external DNSBL domains and JA3 hashes without blocking packet workers.
    pub fn reload_feeds(&self, external_domains: &[String], external_ja3: &[String]) {
        let compiled = compile_data(&self.profile, external_domains, external_ja3);
        self.data.store(Arc::new(compiled));
    }

    /// Checks whether a domain/SNI string is blocked by this inspector.
    #[must_use]
    pub fn is_domain_blocked(&self, host: &str) -> bool {
        self.data.load().domains.is_blocked(host)
    }

    /// Inspects packet #`flow_packet_index` (1-indexed) of a flow and returns a [`DpiVerdict`].
    #[must_use]
    pub fn inspect(
        &self,
        protocol: Protocol,
        dst_port: Option<u16>,
        payload: &[u8],
        flow_packet_index: u8,
    ) -> DpiVerdict {
        let obs = parse_l7_payload(protocol, dst_port, payload);
        if obs == L7Observation::Unknown {
            if flow_packet_index >= self.profile.max_packets_to_inspect {
                return DpiVerdict::AllowAndOffload { observation: obs };
            }
            return DpiVerdict::NeedMorePackets;
        }

        let data = self.data.load();

        // 1. Domain / DNSBL / SNI check
        if let Some(domain) = obs.domain()
            && data.domains.is_blocked(domain)
        {
            return DpiVerdict::Block {
                reason: format!("blocked domain `{domain}`"),
                observation: obs,
            };
        }

        // 2. JA3 malware fingerprint check
        if let L7Observation::TlsClientHello {
            ja3_hash: Some(hash),
            ..
        } = &obs
            && data.blocked_ja3.contains(hash)
        {
            return DpiVerdict::Block {
                reason: format!("blocked TLS JA3 `{hash}`"),
                observation: obs,
            };
        }

        // 3. Plaintext HTTP block
        if self.profile.block_plaintext_http && matches!(obs, L7Observation::HttpRequest { .. }) {
            return DpiVerdict::Block {
                reason: "plaintext HTTP forbidden by inspect_profile".to_owned(),
                observation: obs,
            };
        }

        // 4. App Control signature check
        let app_tag = match &obs {
            L7Observation::BitTorrentHandshake => Some("bittorrent"),
            L7Observation::SshBanner { .. } => Some("ssh"),
            _ => None,
        };
        if let Some(app) = app_tag
            && data.blocked_apps.contains(app)
        {
            return DpiVerdict::Block {
                reason: format!("blocked application `{app}`"),
                observation: obs,
            };
        }

        // Classified and allowed -> tell kernel to set `ct mark` and offload the rest of the flow!
        DpiVerdict::AllowAndOffload { observation: obs }
    }
}

fn compile_data(
    profile: &InspectProfile,
    external_domains: &[String],
    external_ja3: &[String],
) -> CompiledDpiData {
    let mut domains = DomainSuffixTrie::new();
    for pat in &profile.block_domains {
        domains.insert(pat);
    }
    for pat in external_domains {
        domains.insert(pat);
    }

    let blocked_apps = profile
        .block_apps
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    let mut blocked_ja3: HashSet<String> = profile
        .block_ja3
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    for hash in external_ja3 {
        blocked_ja3.insert(hash.trim().to_ascii_lowercase());
    }

    CompiledDpiData {
        domains,
        blocked_apps,
        blocked_ja3,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspector_blocks_domain_and_bittorrent_and_offloads_allowed_flows() {
        let profile = InspectProfile {
            name: "corp".to_owned(),
            max_packets_to_inspect: 3,
            block_domains: vec!["*.ads.example.com".to_owned()],
            domain_feeds: vec![],
            ja3_feeds: vec![],
            block_apps: vec!["bittorrent".to_owned()],
            block_ja3: vec![],
            block_plaintext_http: false,
            dns_sinkhole_ip: None,
            log_all_l7: true,
        };
        let inspector = DpiInspector::new(profile, &["malware.bad".to_owned()], &[]);

        // Empty handshake ACK -> NeedMorePackets until max_packets_to_inspect
        assert_eq!(
            inspector.inspect(Protocol::Tcp, Some(443), &[], 1),
            DpiVerdict::NeedMorePackets
        );
        assert!(matches!(
            inspector.inspect(Protocol::Tcp, Some(443), &[], 3),
            DpiVerdict::AllowAndOffload { .. }
        ));

        // BitTorrent blocked
        assert!(matches!(
            inspector.inspect(Protocol::Tcp, Some(6881), b"\x13BitTorrent protocol\x00", 1),
            DpiVerdict::Block { .. }
        ));

        // HTTP to blocked wildcard domain blocked; allowed host offloaded!
        let bad_http = b"GET / HTTP/1.1\r\nHost: track.ads.example.com\r\n\r\n";
        assert!(matches!(
            inspector.inspect(Protocol::Tcp, Some(80), bad_http, 1),
            DpiVerdict::Block { .. }
        ));

        let good_http = b"GET / HTTP/1.1\r\nHost: docs.rust-lang.org\r\n\r\n";
        assert!(matches!(
            inspector.inspect(Protocol::Tcp, Some(80), good_http, 1),
            DpiVerdict::AllowAndOffload { .. }
        ));
    }
}
