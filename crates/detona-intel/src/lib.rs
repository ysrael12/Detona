//! Threat Intelligence (IP/CIDR/DNSBL/JA3 feeds & GeoIP) and DoS/Port-Scan mitigation (Specs 08 & 09).

pub mod dos;
pub mod feeds;

pub use dos::{
    ActiveBan, DosAction, DosNftCompiler, DosPolicy, PortScanConfig, PortScanDetector,
    RateThreshold, ScanAlert, ScanKind,
};
pub use feeds::{
    CompiledIpFeed, FeedDirection, FeedError, FeedFormat, FeedGuardrails, FeedPresetsCatalog,
    GeoIpPresetConfig, ThreatFeedConfig, parse_domain_feed, parse_ip_cidr_feed,
    parse_ja3_csv_feed,
};
