//! L2–L4 packet dissection, zero-copy payload slicing, and anomaly scrubbing (Spec 03).

use crate::types::{Direction, Protocol};
use bitflags::bitflags;
use etherparse::{LinkSlice, NetSlice, SlicedPacket, TransportSlice, VlanSlice};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;

bitflags! {
    /// TCP header control flags extracted for stateful tracking and scan detection.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub struct TcpFlags: u8 {
        const FIN = 0x01;
        const SYN = 0x02;
        const RST = 0x04;
        const PSH = 0x08;
        const ACK = 0x10;
        const URG = 0x20;
        const ECE = 0x40;
        const CWR = 0x80;
    }
}

/// Malformed or suspicious packet anomalies detected during scrubbing (Spec 03).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PacketAnomaly {
    TcpNullScan,
    TcpXmasScan,
    TcpSynFin,
    TcpSynRst,
    TinyFragment,
    LandAttack,
    ZeroTtl,
}

impl fmt::Display for PacketAnomaly {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::TcpNullScan => "tcp_null_scan",
            Self::TcpXmasScan => "tcp_xmas_scan",
            Self::TcpSynFin => "tcp_syn_fin",
            Self::TcpSynRst => "tcp_syn_rst",
            Self::TinyFragment => "tiny_fragment",
            Self::LandAttack => "land_attack",
            Self::ZeroTtl => "zero_ttl",
        };
        f.write_str(s)
    }
}

/// Owned L2–L4 packet metadata evaluated by the policy engine and conntrack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketInfo {
    pub timestamp_ns: u64,
    pub direction: Option<Direction>,
    pub interface: Option<String>,
    pub out_interface: Option<String>,
    pub src_mac: Option<[u8; 6]>,
    pub dst_mac: Option<[u8; 6]>,
    pub vlan_id: Option<u16>,
    pub protocol: Protocol,
    pub origin_port: Option<u16>,
    pub destination_port: Option<u16>,
    pub origin_ip: IpAddr,
    pub destination_ip: IpAddr,
    pub ttl: u8,
    pub dscp: u8,
    pub is_fragment: bool,
    pub tcp_flags: Option<TcpFlags>,
    pub icmp_type_code: Option<(u8, u8)>,
    pub anomaly: Option<PacketAnomaly>,
    pub size: usize,
}

/// Zero-copy packet view borrowing the L7 payload slice directly from the capture buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketMeta<'a> {
    pub info: PacketInfo,
    pub payload: &'a [u8],
}

/// Parses a raw Ethernet frame (with optional 802.1Q VLAN tag) returning owned [`PacketInfo`].
#[must_use]
pub fn parse_ethernet(frame: &[u8]) -> Option<PacketInfo> {
    parse_ethernet_meta(frame).map(|meta| meta.info)
}

/// Parses a raw Ethernet frame returning zero-copy [`PacketMeta`] including L7 `payload`.
#[must_use]
pub fn parse_ethernet_meta(frame: &[u8]) -> Option<PacketMeta<'_>> {
    let sliced = SlicedPacket::from_ethernet(frame).ok()?;
    extract_meta(&sliced, frame.len())
}

/// Parses a raw IP packet (IPv4 or IPv6, no link layer) returning owned [`PacketInfo`].
#[must_use]
pub fn parse_ip(packet: &[u8]) -> Option<PacketInfo> {
    parse_ip_meta(packet).map(|meta| meta.info)
}

/// Parses a raw IP packet returning zero-copy [`PacketMeta`] including L7 `payload`.
#[must_use]
pub fn parse_ip_meta(packet: &[u8]) -> Option<PacketMeta<'_>> {
    let sliced = SlicedPacket::from_ip(packet).ok()?;
    extract_meta(&sliced, packet.len())
}

fn extract_meta<'a>(sliced: &SlicedPacket<'a>, size: usize) -> Option<PacketMeta<'a>> {
    let (src_mac, dst_mac) = match &sliced.link {
        Some(LinkSlice::Ethernet2(eth)) => (Some(eth.source()), Some(eth.destination())),
        _ => (None, None),
    };

    let vlan_id = match sliced.vlan() {
        Some(VlanSlice::SingleVlan(v)) => Some(v.vlan_identifier().value()),
        Some(VlanSlice::DoubleVlan(v)) => Some(v.outer.vlan_identifier().value()),
        None => None,
    };

    let net = sliced.net.as_ref()?;

    let (origin_ip, destination_ip, ttl, dscp, is_fragment, ip_payload_len) = match net {
        NetSlice::Ipv4(ip) => {
            let hdr = ip.header();
            (
                IpAddr::from(hdr.source_addr()),
                IpAddr::from(hdr.destination_addr()),
                hdr.ttl(),
                hdr.dcp().value(),
                hdr.is_fragmenting_payload(),
                ip.payload().payload.len(),
            )
        }
        NetSlice::Ipv6(ip) => {
            let hdr = ip.header();
            let frag = ip.extensions().is_fragmenting_payload();
            (
                IpAddr::from(hdr.source_addr()),
                IpAddr::from(hdr.destination_addr()),
                hdr.hop_limit(),
                hdr.traffic_class() >> 2,
                frag,
                ip.payload().payload.len(),
            )
        }
        NetSlice::Arp(_) => return None,
    };

    let transport = sliced.transport.as_ref()?;

    let (protocol, origin_port, destination_port, tcp_flags, icmp_type_code, payload) =
        match transport {
            TransportSlice::Tcp(tcp) => {
                let mut flags = TcpFlags::empty();
                if tcp.fin() {
                    flags |= TcpFlags::FIN;
                }
                if tcp.syn() {
                    flags |= TcpFlags::SYN;
                }
                if tcp.rst() {
                    flags |= TcpFlags::RST;
                }
                if tcp.psh() {
                    flags |= TcpFlags::PSH;
                }
                if tcp.ack() {
                    flags |= TcpFlags::ACK;
                }
                if tcp.urg() {
                    flags |= TcpFlags::URG;
                }
                if tcp.ece() {
                    flags |= TcpFlags::ECE;
                }
                if tcp.cwr() {
                    flags |= TcpFlags::CWR;
                }
                (
                    Protocol::Tcp,
                    Some(tcp.source_port()),
                    Some(tcp.destination_port()),
                    Some(flags),
                    None,
                    tcp.payload(),
                )
            }
            TransportSlice::Udp(udp) => (
                Protocol::Udp,
                Some(udp.source_port()),
                Some(udp.destination_port()),
                None,
                None,
                udp.payload(),
            ),
            TransportSlice::Icmpv4(icmp) => {
                let type_code = icmp.slice().get(..2).map(|b| (b[0], b[1]));
                (Protocol::Icmp, None, None, None, type_code, icmp.payload())
            }
            TransportSlice::Icmpv6(icmp) => {
                let type_code = icmp.slice().get(..2).map(|b| (b[0], b[1]));
                (
                    Protocol::Icmpv6,
                    None,
                    None,
                    None,
                    type_code,
                    icmp.payload(),
                )
            }
            TransportSlice::Igmp(_) => return None,
        };

    let anomaly = detect_anomaly(
        origin_ip,
        destination_ip,
        origin_port,
        destination_port,
        ttl,
        is_fragment,
        ip_payload_len,
        tcp_flags,
    );

    Some(PacketMeta {
        info: PacketInfo {
            timestamp_ns: 0,
            direction: None,
            interface: None,
            out_interface: None,
            src_mac,
            dst_mac,
            vlan_id,
            protocol,
            origin_port,
            destination_port,
            origin_ip,
            destination_ip,
            ttl,
            dscp,
            is_fragment,
            tcp_flags,
            icmp_type_code,
            anomaly,
            size,
        },
        payload,
    })
}

#[allow(clippy::too_many_arguments)]
fn detect_anomaly(
    origin_ip: IpAddr,
    destination_ip: IpAddr,
    origin_port: Option<u16>,
    destination_port: Option<u16>,
    ttl: u8,
    is_fragment: bool,
    ip_payload_len: usize,
    tcp_flags: Option<TcpFlags>,
) -> Option<PacketAnomaly> {
    if ttl == 0 {
        return Some(PacketAnomaly::ZeroTtl);
    }
    if is_fragment && ip_payload_len < 20 {
        return Some(PacketAnomaly::TinyFragment);
    }
    if origin_ip == destination_ip && origin_port.is_some() && origin_port == destination_port {
        return Some(PacketAnomaly::LandAttack);
    }
    if let Some(flags) = tcp_flags {
        if flags.is_empty() {
            return Some(PacketAnomaly::TcpNullScan);
        }
        if flags.contains(TcpFlags::SYN | TcpFlags::FIN) {
            return Some(PacketAnomaly::TcpSynFin);
        }
        if flags.contains(TcpFlags::SYN | TcpFlags::RST) {
            return Some(PacketAnomaly::TcpSynRst);
        }
        if flags.contains(TcpFlags::FIN | TcpFlags::PSH | TcpFlags::URG) {
            return Some(PacketAnomaly::TcpXmasScan);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    // Real TCP SYN captured with:
    //   sudo tcpdump -i any -c 1 -x 'tcp and port 4443'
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
        0x97, 0xf7, 0x1e, 0x34, // tsval
        0x00, 0x00, 0x00, 0x00, // tsecr
        0x01, 0x03, 0x03, 0x07, // NOP, Window Scale 7
    ];

    const ETH_HEADER: &[u8] = &[
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // dst MAC
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // src MAC
        0x08, 0x00, // EtherType = IPv4
    ];

    #[test]
    fn parse_ip_real_tcp_syn_extracts_flags_and_ttl() {
        let info = parse_ip(IP_PACKET).expect("IP packet should parse");
        assert_eq!(info.protocol, Protocol::Tcp);
        assert_eq!(info.origin_port, Some(47886));
        assert_eq!(info.destination_port, Some(4443));
        assert_eq!(info.origin_ip, "172.16.150.155".parse::<IpAddr>().unwrap());
        assert_eq!(
            info.destination_ip,
            "38.52.206.242".parse::<IpAddr>().unwrap()
        );
        assert_eq!(info.ttl, 63);
        assert_eq!(info.tcp_flags, Some(TcpFlags::SYN));
        assert_eq!(info.anomaly, None);
        assert_eq!(info.size, 60);
    }

    #[test]
    fn parse_ethernet_with_vlan_8021q_and_macs() {
        let mut frame = Vec::with_capacity(18 + IP_PACKET.len());
        frame.extend_from_slice(&[
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // dst MAC
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // src MAC
            0x81, 0x00, // EtherType = 802.1Q VLAN
            0x00, 0x14, // VLAN ID = 20
            0x08, 0x00, // Inner EtherType = IPv4
        ]);
        frame.extend_from_slice(IP_PACKET);

        let info = parse_ethernet(&frame).expect("VLAN frame should parse");
        assert_eq!(info.vlan_id, Some(20));
        assert_eq!(info.src_mac, Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]));
        assert_eq!(info.dst_mac, Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]));
        assert_eq!(info.protocol, Protocol::Tcp);
    }

    #[test]
    fn detects_tcp_scan_and_land_anomalies() {
        let mut pkt = IP_PACKET.to_vec();

        // NULL scan (flags byte at offset 33 = 0x00)
        pkt[33] = 0x00;
        assert_eq!(
            parse_ip(&pkt).unwrap().anomaly,
            Some(PacketAnomaly::TcpNullScan)
        );

        // XMAS scan (FIN | PSH | URG = 0x29)
        pkt[33] = 0x29;
        assert_eq!(
            parse_ip(&pkt).unwrap().anomaly,
            Some(PacketAnomaly::TcpXmasScan)
        );

        // SYN+FIN (0x03)
        pkt[33] = 0x03;
        assert_eq!(
            parse_ip(&pkt).unwrap().anomaly,
            Some(PacketAnomaly::TcpSynFin)
        );

        // SYN+RST (0x06)
        pkt[33] = 0x06;
        assert_eq!(
            parse_ip(&pkt).unwrap().anomaly,
            Some(PacketAnomaly::TcpSynRst)
        );

        // LAND attack: src == dst IP and src == dst port
        let mut land = IP_PACKET.to_vec();
        land[16..20].copy_from_slice(&[172, 16, 150, 155]);
        land[22..24].copy_from_slice(&[0xbb, 0x0e]);
        assert_eq!(
            parse_ip(&land).unwrap().anomaly,
            Some(PacketAnomaly::LandAttack)
        );
    }

    #[test]
    fn zero_copy_payload_exposes_udp_body() {
        // IPv4 (20B) + UDP (8B) + payload b"HELLO" (5B) = 33B
        let packet: &[u8] = &[
            0x45, 0x00, 0x00, 0x21, 0x00, 0x00, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00, 0x0a, 0x00,
            0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x30, 0x39, 0x00, 0x35, 0x00, 0x0d, 0x00, 0x00,
            b'H', b'E', b'L', b'L', b'O',
        ];
        let meta = parse_ip_meta(packet).expect("UDP packet should parse");
        assert_eq!(meta.payload, b"HELLO");
        assert_eq!(meta.info.origin_port, Some(12345));
        assert_eq!(meta.info.destination_port, Some(53));
    }

    #[test]
    fn truncated_empty_garbage_and_arp_return_none() {
        assert!(parse_ip(&IP_PACKET[..10]).is_none());
        assert!(parse_ip(&[]).is_none());
        assert!(parse_ethernet(&[]).is_none());
        assert!(parse_ip(&[0xff; 60]).is_none());

        let mut arp_frame = Vec::new();
        arp_frame.extend_from_slice(ETH_HEADER);
        arp_frame[12] = 0x08;
        arp_frame[13] = 0x06;
        arp_frame.extend_from_slice(IP_PACKET);
        assert!(parse_ethernet(&arp_frame).is_none());
    }
}
