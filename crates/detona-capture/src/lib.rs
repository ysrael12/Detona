//! Passive live capture and offline `.pcap` replay backend powered by `libpcap`.

pub mod capture;

pub use capture::{
    CaptureError, ReplaySummary, observe_live, observe_pcap_file, parse_captured_packet,
    parse_packet,
};
