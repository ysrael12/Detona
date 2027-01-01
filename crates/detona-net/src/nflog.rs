//! Reads packets logged by `nft ... log group N` from the kernel's `nfnetlink_log` socket.

use etherparse::{LaxNetSlice, LaxSlicedPacket, TransportSlice};
use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, ErrorKind, Read, Write};
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// Bytes copied from each packet: enough for the IP and transport headers, not for the payload.
const COPY_RANGE: u32 = 128;
/// Larger than any batch the kernel sends, which is at most 8 KiB by default.
const BUFFER: usize = 64 * 1024;

// From `linux/netlink.h` and `linux/netfilter/nfnetlink_log.h`.
const NLMSG_HEADER: usize = 16;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NFULNL_MSG_PACKET: u16 = 4 << 8;
const NFULNL_MSG_CONFIG: u16 = 4 << 8 | 1;
const NFULA_CFG_CMD: u16 = 1;
const NFULA_CFG_MODE: u16 = 2;
const NFULNL_CFG_CMD_BIND: u8 = 1;
const NFULNL_COPY_PACKET: u8 = 2;
const NFULA_IFINDEX_INDEV: u16 = 4;
const NFULA_IFINDEX_OUTDEV: u16 = 5;
const NFULA_PAYLOAD: u16 = 9;
const NFULA_PREFIX: u16 = 10;

/// Headers of one logged packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoggedPacket {
    /// Text set by the rule with `log prefix`.
    pub prefix: String,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    /// Lowercase name, or the protocol number when it has no common name.
    pub protocol: String,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    /// Kernel interface indexes.
    pub in_iface: Option<u32>,
    pub out_iface: Option<u32>,
}

/// Non-blocking reader of one NFLOG group in the current network namespace.
pub struct NflogReader {
    socket: File,
    buffer: Vec<u8>,
    pending: VecDeque<LoggedPacket>,
    overruns: u64,
}

impl NflogReader {
    /// Subscribes to `group`. Needs `CAP_NET_ADMIN`, and only one program can read each group.
    ///
    /// # Errors
    /// Returns an error without privileges, or when the group is taken.
    pub fn open(group: u16) -> io::Result<Self> {
        let kind = libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
        // SAFETY: `socket` takes no pointers.
        let fd = unsafe { libc::socket(libc::AF_NETLINK, kind, libc::NETLINK_NETFILTER) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was just created and nothing else owns it.
        let socket = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        let mut reader = Self {
            socket,
            buffer: vec![0; BUFFER],
            pending: VecDeque::new(),
            overruns: 0,
        };
        reader.socket.write_all(&subscription(group))?;
        // The kernel answers before `write` returns, possibly after the first logged packets.
        loop {
            let n = reader.socket.read(&mut reader.buffer)?;
            let answer = messages(&reader.buffer[..n])
                .find(|(kind, _)| *kind == NLMSG_ERROR)
                .map(|(_, body)| acknowledged(body));
            if let Some(answer) = answer {
                return answer.map(|()| reader);
            }
        }
    }

    /// Returns the next packet, or `None` when the kernel has nothing else for now.
    ///
    /// # Errors
    /// Returns an error if the subscription broke.
    pub fn next_logged(&mut self) -> io::Result<Option<LoggedPacket>> {
        loop {
            if let Some(packet) = self.pending.pop_front() {
                return Ok(Some(packet));
            }
            let n = match self.socket.read(&mut self.buffer) {
                Ok(n) => n,
                Err(err) if err.kind() == ErrorKind::WouldBlock => return Ok(None),
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) if err.raw_os_error() == Some(libc::ENOBUFS) => {
                    self.overruns += 1;
                    continue;
                }
                Err(err) => return Err(err),
            };
            for (kind, body) in messages(&self.buffer[..n]) {
                match kind {
                    NFULNL_MSG_PACKET => self.pending.extend(parse_nflog(body)),
                    NLMSG_ERROR => acknowledged(body)?,
                    _ => {}
                }
            }
        }
    }

    /// Returns how many times the kernel dropped logs since the last call because the socket was
    /// full. It does not say how many packets each time.
    pub fn take_overruns(&mut self) -> u64 {
        std::mem::take(&mut self.overruns)
    }
}

impl AsRawFd for NflogReader {
    fn as_raw_fd(&self) -> RawFd {
        self.socket.as_raw_fd()
    }
}

/// Builds the request that binds this socket to `group`.
fn subscription(group: u16) -> Vec<u8> {
    let mut body = vec![0, 0];
    body.extend(group.to_be_bytes());
    body.extend(attribute(NFULA_CFG_CMD, &[NFULNL_CFG_CMD_BIND]));
    let mut mode = COPY_RANGE.to_be_bytes().to_vec();
    mode.extend([NFULNL_COPY_PACKET, 0]);
    body.extend(attribute(NFULA_CFG_MODE, &mode));
    message(NFULNL_MSG_CONFIG, &body)
}

fn message(kind: u16, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(NLMSG_HEADER + body.len()).unwrap_or(u32::MAX);
    let mut out = len.to_ne_bytes().to_vec();
    out.extend(kind.to_ne_bytes());
    out.extend((NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
    // Sequence and port numbers: one request at a time, and the kernel fills in the port.
    out.extend([0; 8]);
    out.extend(body);
    out
}

fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
    let len = u16::try_from(value.len() + 4).unwrap_or(u16::MAX);
    let mut out = [len.to_ne_bytes(), kind.to_ne_bytes()].concat();
    out.extend(value);
    out.resize(out.len().next_multiple_of(4), 0);
    out
}

/// Splits a netlink datagram into `(type, body)`, stopping at the first malformed message.
fn messages(mut data: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let header = data.first_chunk::<NLMSG_HEADER>()?;
        let len = u32::from_ne_bytes([header[0], header[1], header[2], header[3]]);
        let len = usize::try_from(len).ok()?;
        let body = data.get(NLMSG_HEADER..len)?;
        let kind = u16::from_ne_bytes([header[4], header[5]]);
        data = data.get(len.next_multiple_of(4)..).unwrap_or_default();
        Some((kind, body))
    })
}

/// Reads the error code of an `NLMSG_ERROR` message, where zero means success.
fn acknowledged(body: &[u8]) -> io::Result<()> {
    match body.first_chunk().map(|code| i32::from_ne_bytes(*code)) {
        Some(0) => Ok(()),
        Some(code) => Err(io::Error::from_raw_os_error(code.saturating_neg())),
        None => Err(ErrorKind::InvalidData.into()),
    }
}

/// Decodes the body of a packet message: a 4-byte header, then attributes padded to 4 bytes.
fn parse_nflog(data: &[u8]) -> Option<LoggedPacket> {
    let mut rest = data.get(4..)?;
    let (mut prefix, mut payload) = (String::new(), None);
    let (mut in_iface, mut out_iface) = (None, None);
    while let Some((header, _)) = rest.split_first_chunk::<4>() {
        let len = usize::from(u16::from_ne_bytes([header[0], header[1]]));
        let value = rest.get(4..len)?;
        let index = || value.try_into().ok().map(u32::from_be_bytes);
        match u16::from_ne_bytes([header[2], header[3]]) {
            NFULA_IFINDEX_INDEV => in_iface = index(),
            NFULA_IFINDEX_OUTDEV => out_iface = index(),
            NFULA_PAYLOAD => payload = Some(value),
            NFULA_PREFIX => {
                let text = value.split(|b| *b == 0).next().unwrap_or_default();
                prefix = String::from_utf8_lossy(text).into_owned();
            }
            _ => {}
        }
        rest = rest.get(len.next_multiple_of(4)..).unwrap_or_default();
    }

    // Lax, because the payload was cut at `COPY_RANGE`.
    let packet = LaxSlicedPacket::from_ip(payload?).ok()?;
    let net = packet.net?;
    let (src_ip, dst_ip) = match &net {
        LaxNetSlice::Ipv4(ip) => (
            ip.header().source_addr().into(),
            ip.header().destination_addr().into(),
        ),
        LaxNetSlice::Ipv6(ip) => (
            ip.header().source_addr().into(),
            ip.header().destination_addr().into(),
        ),
        LaxNetSlice::Arp(_) => return None,
    };
    let ports = match &packet.transport {
        Some(TransportSlice::Tcp(t)) => Some((t.source_port(), t.destination_port())),
        Some(TransportSlice::Udp(u)) => Some((u.source_port(), u.destination_port())),
        _ => None,
    };
    let protocol = match net.ip_payload_ref()?.ip_number.0 {
        1 => "icmp".to_owned(),
        2 => "igmp".to_owned(),
        6 => "tcp".to_owned(),
        17 => "udp".to_owned(),
        47 => "gre".to_owned(),
        50 => "esp".to_owned(),
        58 => "icmpv6".to_owned(),
        other => other.to_string(),
    };
    Some(LoggedPacket {
        prefix,
        src_ip,
        dst_ip,
        protocol,
        src_port: ports.map(|p| p.0),
        dst_port: ports.map(|p| p.1),
        in_iface,
        out_iface,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_a_truncated_packet_and_survives_malformed_records() {
        let mut ip = Vec::new();
        etherparse::PacketBuilder::ipv4([10, 0, 0, 2], [192, 0, 2, 1], 64)
            .udp(5353, 53)
            .write(&mut ip, &[0; 900])
            .unwrap();
        ip.truncate(60);
        let mut record = vec![2, 0, 0, 10];
        record.extend(attribute(NFULA_PREFIX, b"detona:id=7:drop\0"));
        record.extend(attribute(NFULA_IFINDEX_INDEV, &3u32.to_be_bytes()));
        record.extend(attribute(NFULA_PAYLOAD, &ip));

        let packet = parse_nflog(&record).unwrap();
        assert_eq!(packet.prefix, "detona:id=7:drop");
        assert_eq!((packet.src_port, packet.dst_port), (Some(5353), Some(53)));
        assert_eq!((packet.in_iface, packet.out_iface), (Some(3), None));
        assert_eq!(packet.protocol, "udp");
        assert_eq!(packet.src_ip.to_string(), "10.0.0.2");

        let datagram = [message(NFULNL_MSG_PACKET, &record), message(3, &[])].concat();
        let kinds: Vec<u16> = messages(&datagram).map(|(kind, _)| kind).collect();
        assert_eq!(kinds, [NFULNL_MSG_PACKET, 3]);
        for cut in 0..datagram.len() {
            assert!(messages(&datagram[..cut]).count() <= 2);
        }

        // No length, including zero, may loop forever or panic.
        for cut in 0..record.len() {
            let _ = parse_nflog(&record[..cut]);
        }
        for len in 0u8..4 {
            assert_eq!(parse_nflog(&[2, 0, 0, 10, len, 0, 9, 0]), None);
        }
    }
}
