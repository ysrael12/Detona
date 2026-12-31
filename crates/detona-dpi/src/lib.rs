//! Safe Rust L7 metadata inspection (DNS, TLS SNI/ALPN/JA3, HTTP Host, SSH/BitTorrent) with `ct mark` offload (Spec 10 / ADR-0004).

pub mod domain_trie;
pub mod inspector;
pub mod parsers;

pub use domain_trie::DomainSuffixTrie;
pub use inspector::{DpiInspector, DpiVerdict, InspectProfile};
pub use parsers::{
    L7Observation, parse_app_signature, parse_dns_query, parse_http_request, parse_l7_payload,
    parse_tls_client_hello,
};
