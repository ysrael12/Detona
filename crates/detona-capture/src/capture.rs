//! Live `AF_PACKET`/`libpcap` observation and deterministic `.pcap` offline replay.

use detona_core::{Action, Decision, DecisionReason, Engine, PacketInfo, parse_ethernet, parse_ip};
use pcap::{Capture, Error as PcapError, Linktype};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use thiserror::Error;

const SLL_HEADER_LEN: usize = 16;
const SLL2_HEADER_LEN: usize = 20;

/// Errors raised while opening or reading from a live interface or `.pcap` file.
#[derive(Debug, Error)]
pub enum CaptureError {
    /// Underlying `libpcap` error.
    #[error("packet capture error: {0}")]
    Pcap(#[from] PcapError),
}

/// Aggregated statistics produced by replaying a `.pcap` file against an [`Engine`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct ReplaySummary {
    pub total_packets: u64,
    pub parsed_packets: u64,
    pub accepted: u64,
    pub dropped: u64,
    pub rejected: u64,
    pub logged: u64,
    pub conntrack_hits: u64,
    pub anomalies: u64,
    pub by_rule: BTreeMap<u32, u64>,
}

impl ReplaySummary {
    fn record(&mut self, decision: &Decision) {
        self.parsed_packets += 1;
        match decision.action {
            Action::Accept => self.accepted += 1,
            Action::Drop => self.dropped += 1,
            Action::Reject { .. } => self.rejected += 1,
        }
        if decision.should_log {
            self.logged += 1;
        }
        match decision.reason {
            DecisionReason::ConntrackEstablished => self.conntrack_hits += 1,
            DecisionReason::PacketAnomaly => self.anomalies += 1,
            _ => {}
        }
        if let Some(rule_id) = decision.matched_rule_id {
            *self.by_rule.entry(rule_id).or_insert(0) += 1;
        }
    }
}

/// Captures live packets from `iface` in dry-run mode until `stop` becomes `true` or an error occurs.
///
/// # Errors
/// Returns [`CaptureError::Pcap`] if opening the device, applying `bpf_filter`, or reading fails.
pub fn observe_live(
    iface: &str,
    bpf_filter: Option<&str>,
    engine: &Engine,
    stop: &AtomicBool,
    mut on_decision: impl FnMut(&PacketInfo, &Decision),
) -> Result<(), CaptureError> {
    let mut capture = Capture::from_device(iface)?
        .promisc(false)
        .timeout(500)
        .open()?;

    if let Some(filter) = bpf_filter.map(str::trim).filter(|f| !f.is_empty()) {
        capture.filter(filter, true)?;
    }

    let linktype = capture.get_datalink();

    while !stop.load(Ordering::Relaxed) {
        match capture.next_packet() {
            Ok(packet) => {
                if let Some(mut info) = parse_captured_packet(packet.data, linktype) {
                    info.timestamp_ns = ts_to_ns(packet.header.ts.tv_sec, packet.header.ts.tv_usec);
                    info.interface = Some(iface.to_owned());
                    let decision = engine.decide(&info);
                    on_decision(&info, &decision);
                }
            }
            Err(PcapError::TimeoutExpired) => continue,
            Err(error) => return Err(CaptureError::Pcap(error)),
        }
    }

    Ok(())
}

/// Replays a `.pcap` file offline without requiring capture privileges, returning a [`ReplaySummary`].
///
/// # Errors
/// Returns [`CaptureError::Pcap`] if opening or reading the `.pcap` file fails.
pub fn observe_pcap_file(
    path: impl AsRef<Path>,
    engine: &Engine,
    mut on_decision: impl FnMut(&PacketInfo, &Decision),
) -> Result<ReplaySummary, CaptureError> {
    let mut capture = Capture::from_file(path.as_ref())?;
    let linktype = capture.get_datalink();
    let mut summary = ReplaySummary::default();

    loop {
        match capture.next_packet() {
            Ok(packet) => {
                summary.total_packets += 1;
                if let Some(mut info) = parse_captured_packet(packet.data, linktype) {
                    info.timestamp_ns = ts_to_ns(packet.header.ts.tv_sec, packet.header.ts.tv_usec);
                    let decision = engine.decide(&info);
                    summary.record(&decision);
                    on_decision(&info, &decision);
                }
            }
            Err(PcapError::TimeoutExpired) => continue,
            Err(PcapError::NoMorePackets) => break,
            Err(error) => return Err(CaptureError::Pcap(error)),
        }
    }

    Ok(summary)
}

fn ts_to_ns(secs: i64, usecs: i64) -> u64 {
    let s = u64::try_from(secs).unwrap_or(0);
    let us = u64::try_from(usecs).unwrap_or(0);
    s.saturating_mul(1_000_000_000)
        .saturating_add(us.saturating_mul(1_000))
}

/// Tries Ethernet framing first, then falls back to raw IPv4/IPv6 packet parsing.
#[must_use]
pub fn parse_packet(data: &[u8]) -> Option<PacketInfo> {
    parse_ethernet(data).or_else(|| parse_ip(data))
}

/// Parses raw captured packet bytes using the datalink [`Linktype`] reported by `libpcap`.
#[must_use]
pub fn parse_captured_packet(data: &[u8], linktype: Linktype) -> Option<PacketInfo> {
    match linktype {
        Linktype::LINUX_SLL => parse_cooked_ip(data, SLL_HEADER_LEN, 14),
        Linktype::LINUX_SLL2 => parse_cooked_ip(data, SLL2_HEADER_LEN, 0),
        Linktype::IPV4 | Linktype::IPV6 | Linktype::RAW => parse_ip(data),
        _ => parse_packet(data),
    }
}

fn parse_cooked_ip(data: &[u8], header_len: usize, protocol_offset: usize) -> Option<PacketInfo> {
    let protocol_end = protocol_offset.checked_add(2)?;
    let protocol_bytes: [u8; 2] = data.get(protocol_offset..protocol_end)?.try_into().ok()?;
    let network_protocol = u16::from_be_bytes(protocol_bytes);

    if !matches!(network_protocol, 0x0800 | 0x86dd) {
        return None;
    }

    parse_ip(data.get(header_len..)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use detona_core::Protocol;

    const RAW_UDP_PACKET: &[u8] = &[
        0x45, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00, 0x0a, 0x00, 0x00,
        0x01, 0x0a, 0x00, 0x00, 0x02, 0x30, 0x39, 0x00, 0x35, 0x00, 0x08, 0x00, 0x00,
    ];

    #[test]
    fn parse_packet_accepts_raw_ip_and_ethernet() {
        let raw_info = parse_packet(RAW_UDP_PACKET).expect("raw IPv4 packet should parse");
        assert_eq!(raw_info.protocol, Protocol::Udp);
        assert_eq!(raw_info.origin_port, Some(12345));
        assert_eq!(raw_info.destination_port, Some(53));

        let mut ethernet_frame = vec![0; 14];
        ethernet_frame[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
        ethernet_frame.extend_from_slice(RAW_UDP_PACKET);
        let ethernet_info = parse_packet(&ethernet_frame).expect("Ethernet frame should parse");
        assert_eq!(ethernet_info.protocol, Protocol::Udp);
        assert_eq!(ethernet_info.size, ethernet_frame.len());
    }

    #[test]
    fn parse_linux_cooked_v1_and_v2_frames() {
        let mut sll_frame = vec![0; SLL_HEADER_LEN];
        sll_frame[14..16].copy_from_slice(&0x0800_u16.to_be_bytes());
        sll_frame.extend_from_slice(RAW_UDP_PACKET);
        assert_eq!(
            parse_captured_packet(&sll_frame, Linktype::LINUX_SLL)
                .expect("SLL frame should parse")
                .protocol,
            Protocol::Udp
        );

        let mut sll2_frame = vec![0; SLL2_HEADER_LEN];
        sll2_frame[0..2].copy_from_slice(&0x0800_u16.to_be_bytes());
        sll2_frame.extend_from_slice(RAW_UDP_PACKET);
        assert_eq!(
            parse_captured_packet(&sll2_frame, Linktype::LINUX_SLL2)
                .expect("SLL2 frame should parse")
                .protocol,
            Protocol::Udp
        );
    }

    #[test]
    fn replay_summary_accumulates_decisions_conntrack_and_anomalies() {
        let mut summary = ReplaySummary::default();
        summary.record(&Decision {
            action: Action::Accept,
            matched_rule_id: Some(10),
            should_log: true,
            reason: DecisionReason::ConntrackEstablished,
        });
        summary.record(&Decision {
            action: Action::Drop,
            matched_rule_id: None,
            should_log: true,
            reason: DecisionReason::PacketAnomaly,
        });

        assert_eq!(summary.parsed_packets, 2);
        assert_eq!(summary.accepted, 1);
        assert_eq!(summary.dropped, 1);
        assert_eq!(summary.conntrack_hits, 1);
        assert_eq!(summary.anomalies, 1);
        assert_eq!(summary.by_rule.get(&10), Some(&1));
    }
}
