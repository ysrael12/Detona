use crate::engine::Engine;
use crate::package::{PackageInfo, parse_ethernet, parse_ip};
use crate::rules::Action;
use pcap::{Capture, Error as PcapError, Linktype};
use std::error::Error;

const BPF_ENV_VAR: &str = "DETONA_BPF";
const SLL_HEADER_LEN: usize = 16;
const SLL2_HEADER_LEN: usize = 20;

/// Captures live packets from an interface and logs the engine's dry-run decision.
///
/// Set `DETONA_BPF` to a libpcap filter expression, such as `tcp port 443`.
/// Promiscuous mode is disabled, so this observes traffic delivered to the host.
pub fn observe_live(iface: &str, engine: &Engine) -> Result<(), Box<dyn Error>> {
    let mut capture = Capture::from_device(iface)?
        .promisc(false)
        .timeout(1_000)
        .open()?;

    if let Some(filter) = std::env::var(BPF_ENV_VAR)
        .ok()
        .filter(|filter| !filter.trim().is_empty())
    {
        capture.filter(&filter, true)?;
        eprintln!("BPF filter: {filter}");
    }

    let linktype = capture.get_datalink();
    eprintln!("Observing {iface} (link type: {linktype:?}); press Ctrl+C to stop.");

    loop {
        match capture.next_packet() {
            Ok(packet) => {
                if let Some(mut info) = parse_captured_packet(packet.data, linktype) {
                    info.interface = Some(iface.to_owned());
                    log_decision(&info, engine.decide(&info));
                }
            }
            Err(PcapError::TimeoutExpired) => continue,
            Err(error) => return Err(Box::new(error)),
        }
    }
}

/// Reads a pcap file without opening a live interface or requiring capture privileges.
pub fn observe_pcap_file(path: &str, engine: &Engine) -> Result<(), Box<dyn Error>> {
    let mut capture = Capture::from_file(path)?;
    let linktype = capture.get_datalink();
    eprintln!("Reading {path} (link type: {linktype:?}).");

    loop {
        match capture.next_packet() {
            Ok(packet) => {
                if let Some(info) = parse_captured_packet(packet.data, linktype) {
                    log_decision(&info, engine.decide(&info));
                }
            }
            Err(PcapError::TimeoutExpired) => continue,
            Err(PcapError::NoMorePackets) => break,
            Err(error) => return Err(Box::new(error)),
        }
    }

    Ok(())
}

/// Tries Ethernet framing first, then treats the bytes as a raw IPv4/IPv6 packet.
pub fn parse_packet(data: &[u8]) -> Option<PackageInfo> {
    parse_ethernet(data).or_else(|| parse_ip(data))
}

fn parse_captured_packet(data: &[u8], linktype: Linktype) -> Option<PackageInfo> {
    match linktype {
        Linktype::LINUX_SLL => parse_cooked_ip(data, SLL_HEADER_LEN, 14),
        Linktype::LINUX_SLL2 => parse_cooked_ip(data, SLL2_HEADER_LEN, 0),
        Linktype::IPV4 | Linktype::IPV6 | Linktype::RAW => parse_ip(data),
        _ => parse_packet(data),
    }
}

fn parse_cooked_ip(data: &[u8], header_len: usize, protocol_offset: usize) -> Option<PackageInfo> {
    let protocol_end = protocol_offset.checked_add(2)?;
    let protocol_bytes: [u8; 2] = data.get(protocol_offset..protocol_end)?.try_into().ok()?;
    let network_protocol = u16::from_be_bytes(protocol_bytes);

    // Linux cooked headers carry an Ethernet protocol field before the IP payload.
    if !matches!(network_protocol, 0x0800 | 0x86dd) {
        return None;
    }

    parse_ip(data.get(header_len..)?)
}

fn log_decision(info: &PackageInfo, action: Action) {
    let decision = match action {
        Action::Accept => "WOULD ACCEPT",
        Action::Discard => "WOULD BLOCK",
        Action::Log => "WOULD LOG",
    };
    let interface = info.interface.as_deref().unwrap_or("offline");
    let origin_port = format_port(info.origin_port);
    let destination_port = format_port(info.destination_port);

    println!(
        "{decision:<12} interface={interface} protocol={:?} {}:{origin_port} -> {}:{destination_port} size={} bytes",
        info.protocol, info.origin_ip, info.destination_ip, info.size,
    );
}

fn format_port(port: Option<u16>) -> String {
    port.map_or_else(|| "-".to_owned(), |port| port.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils_types::Protocol;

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
}
