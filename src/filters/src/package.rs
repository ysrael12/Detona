use crate::utils_types::Protocol;
use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq)]
pub struct PackageInfo {
    pub protocol: Protocol,
    pub origin_port: Option<u16>,
    pub destination_port: Option<u16>,
    pub origin_ip: IpAddr,
    pub destination_ip: IpAddr,
    pub interface: Option<String>,
    pub size: usize,
}

/// Parse a raw Ethernet frame (14-byte Ethernet header + payload).
pub fn parse_ethernet(frame: &[u8]) -> Option<PackageInfo> {
    let sliced = SlicedPacket::from_ethernet(frame).ok()?;
    extract_info(&sliced, frame.len())
}

/// Parse a raw IP packet (IPv4 or IPv6), no link layer.
/// Use this for captures made with `tcpdump -i any`, which strips Ethernet.
pub fn parse_ip(packet: &[u8]) -> Option<PackageInfo> {
    let sliced = SlicedPacket::from_ip(packet).ok()?;
    extract_info(&sliced, packet.len())
}

fn extract_info(sliced: &SlicedPacket, size: usize) -> Option<PackageInfo> {
    let net = sliced.net.as_ref()?;

    let (origin_ip, destination_ip) = match net {
        NetSlice::Ipv4(ip) => {
            let hdr = ip.header();
            (
                IpAddr::from(hdr.source_addr()),
                IpAddr::from(hdr.destination_addr()),
            )
        }
        NetSlice::Ipv6(ip) => {
            let hdr = ip.header();
            (
                IpAddr::from(hdr.source_addr()),
                IpAddr::from(hdr.destination_addr()),
            )
        }
        NetSlice::Arp(_) => return None,
    };

    let transport = sliced.transport.as_ref()?;

    let (protocol, origin_port, destination_port) = match transport {
        TransportSlice::Tcp(tcp) => (
            Protocol::Tcp,
            Some(tcp.source_port()),
            Some(tcp.destination_port()),
        ),
        TransportSlice::Udp(udp) => (
            Protocol::Udp,
            Some(udp.source_port()),
            Some(udp.destination_port()),
        ),
        TransportSlice::Icmpv4(_) | TransportSlice::Icmpv6(_) => (Protocol::Icmp, None, None),
        _ => return None,
    };

    Some(PackageInfo {
        protocol,
        origin_port,
        destination_port,
        origin_ip,
        destination_ip,
        interface: None,
        size,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Real TCP SYN captured with:
    //   sudo tcpdump -i any -c 1 -x 'tcp and port 4443'
    //
    // Starts at the IP layer (no Ethernet header) — typical of `-i any`
    // on Linux, which uses "cooked" capture. 60 bytes total:
    // IPv4 (20) + TCP with options (40).
    const IP_PACKET: &[u8] = &[
        0x45, 0x00, 0x00, 0x3c, // IPv4: ver+IHL, DSCP, total len 60
        0x17, 0x68, 0x40, 0x00, // ID, flags DF
        0x3f, 0x06, 0xec, 0x81, // TTL 63, proto TCP, checksum
        0xac, 0x10, 0x96, 0x9b, // src 172.16.150.155
        0x26, 0x34, 0xce, 0xf2, // dst 38.52.206.242
        0xbb, 0x0e, 0x11, 0x5b, // TCP: src 47886, dst 4443
        0xbb, 0xcd, 0xd2, 0xde, // seq
        0x00, 0x00, 0x00, 0x00, // ack
        0xa0, 0x02, 0xfa, 0xf0, // data offset 10 (40B), SYN, window 64240
        0x03, 0xfb, 0x00, 0x00, // checksum, urgent
        0x02, 0x04, 0x05, 0xb4, // TCP option: MSS 1460
        0x04, 0x02, // TCP option: SACK permitted
        0x08, 0x0a, // TCP option: Timestamp
        0x97, 0xf7, 0x1e, 0x34, //   tsval
        0x00, 0x00, 0x00, 0x00, //   tsecr
        0x01, 0x03, 0x03, 0x07, // NOP, Window Scale 7
    ];

    // Synthetic Ethernet header (14 bytes), used only to feed parse_ethernet.
    // MACs are fake and irrelevant — parse_ethernet doesn't expose them.
    const ETH_HEADER: &[u8] = &[
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // dst MAC (fake)
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // src MAC (fake)
        0x08, 0x00, // EtherType = IPv4
    ];

    #[test]
    fn parse_ip_real_tcp_syn() {
        let info = parse_ip(IP_PACKET).expect("IP packet should parse");
        assert_eq!(info.protocol, Protocol::Tcp);
        assert_eq!(info.origin_port, Some(47886));
        assert_eq!(info.destination_port, Some(4443));
        assert_eq!(info.origin_ip, "172.16.150.155".parse::<IpAddr>().unwrap());
        assert_eq!(
            info.destination_ip,
            "38.52.206.242".parse::<IpAddr>().unwrap()
        );
        assert_eq!(info.size, 60);
        assert!(info.interface.is_none());
    }

    #[test]
    fn parse_ethernet_with_synthetic_header() {
        let mut frame = Vec::with_capacity(ETH_HEADER.len() + IP_PACKET.len());
        frame.extend_from_slice(ETH_HEADER);
        frame.extend_from_slice(IP_PACKET);

        let info = parse_ethernet(&frame).expect("frame should parse");
        assert_eq!(info.protocol, Protocol::Tcp);
        assert_eq!(info.origin_port, Some(47886));
        assert_eq!(info.destination_port, Some(4443));
        assert_eq!(info.origin_ip, "172.16.150.155".parse::<IpAddr>().unwrap());
        assert_eq!(
            info.destination_ip,
            "38.52.206.242".parse::<IpAddr>().unwrap()
        );
        assert_eq!(info.size, frame.len());
    }

    #[test]
    fn truncated_ip_packet_returns_none() {
        // Header IP ok, but only 10 bytes total — no room for TCP.
        assert!(parse_ip(&IP_PACKET[..10]).is_none());
    }

    #[test]
    fn empty_input_returns_none() {
        assert!(parse_ip(&[]).is_none());
        assert!(parse_ethernet(&[]).is_none());
    }

    #[test]
    fn garbage_bytes_returns_none() {
        // Version nibble 0xf isn't 4 or 6 — etherparse should reject.
        let garbage = [0xff; 60];
        assert!(parse_ip(&garbage).is_none());
    }

    #[test]
    fn ethernet_wrong_ethertype_is_ignored() {
        // Change EtherType to ARP (0x0806) — parse_ethernet should not
        // produce an IP packet from the payload.
        let mut frame = Vec::new();
        frame.extend_from_slice(ETH_HEADER);
        frame[12] = 0x08;
        frame[13] = 0x06;
        frame.extend_from_slice(IP_PACKET);
        assert!(parse_ethernet(&frame).is_none());
    }
}
