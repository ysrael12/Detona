//! Panic-free, zero-`unsafe` L7 metadata parsers: DNS (RFC 1035), TLS ClientHello (SNI/ALPN/JA3), HTTP/1.x, SSH & BitTorrent (Spec 10).

use detona_core::Protocol;
use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};
use std::fmt::Write;

const MAX_DNS_POINTER_JUMPS: usize = 8;
const MAX_HTTP_INSPECT_BYTES: usize = 2048;

/// Structured L7 metadata extracted from initial packet payloads without TLS MITM (ADR-0004).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum L7Observation {
    DnsQuery {
        tx_id: u16,
        qname: String,
        qtype: u16,
    },
    TlsClientHello {
        sni: Option<String>,
        alpn: Vec<String>,
        tls_version: u16,
        ja3_hash: Option<String>,
    },
    HttpRequest {
        method: String,
        host: Option<String>,
        path: String,
        user_agent: Option<String>,
    },
    SshBanner {
        banner: String,
    },
    BitTorrentHandshake,
    Unknown,
}

impl L7Observation {
    /// Extracts the primary hostname/domain (DNS qname, TLS SNI, or HTTP Host) if present.
    #[must_use]
    pub fn domain(&self) -> Option<&str> {
        match self {
            Self::DnsQuery { qname, .. } => Some(qname.as_str()),
            Self::TlsClientHello { sni, .. } => sni.as_deref(),
            Self::HttpRequest { host, .. } => host.as_deref(),
            _ => None,
        }
    }

    /// Returns a compact human-readable label for logs/TUI (e.g., `"TLS:github.com"`).
    #[must_use]
    pub fn summary_label(&self) -> String {
        match self {
            Self::DnsQuery { qname, .. } => format!("DNS:{qname}"),
            Self::TlsClientHello { sni: Some(s), .. } => format!("TLS:{s}"),
            Self::TlsClientHello { sni: None, .. } => "TLS:no-sni".to_owned(),
            Self::HttpRequest { host: Some(h), .. } => format!("HTTP:{h}"),
            Self::HttpRequest { host: None, .. } => "HTTP".to_owned(),
            Self::SshBanner { .. } => "SSH".to_owned(),
            Self::BitTorrentHandshake => "BitTorrent".to_owned(),
            Self::Unknown => "Unknown".to_owned(),
        }
    }
}

/// Dispatches L7 metadata parsing based on transport protocol, port hints, and payload magic bytes.
#[must_use]
pub fn parse_l7_payload(
    protocol: Protocol,
    dst_port: Option<u16>,
    payload: &[u8],
) -> L7Observation {
    if payload.is_empty() {
        return L7Observation::Unknown;
    }

    if protocol == Protocol::Udp
        && dst_port == Some(53)
        && let Some(dns) = parse_dns_query(payload)
    {
        return dns;
    }

    if protocol == Protocol::Tcp {
        if let Some(tls) = parse_tls_client_hello(payload) {
            return tls;
        }
        if let Some(http) = parse_http_request(payload) {
            return http;
        }
        if let Some(sig) = parse_app_signature(payload) {
            return sig;
        }
    }

    if let Some(dns) = parse_dns_query(payload) {
        return dns;
    }

    L7Observation::Unknown
}

/// Safely parses an RFC 1035 DNS query, guarding against truncated packets and compression pointer loops.
#[must_use]
pub fn parse_dns_query(payload: &[u8]) -> Option<L7Observation> {
    if payload.len() < 12 {
        return None;
    }
    let tx_id = u16::from_be_bytes([payload[0], payload[1]]);
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    let qr_is_response = (flags & 0x8000) != 0;
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
    if qr_is_response || qdcount == 0 {
        return None;
    }

    let (qname, next_offset) = decode_dns_name(payload, 12)?;
    if qname.is_empty() {
        return None;
    }
    let qtype_bytes: [u8; 2] = payload
        .get(next_offset..next_offset.checked_add(2)?)?
        .try_into()
        .ok()?;
    let qtype = u16::from_be_bytes(qtype_bytes);

    Some(L7Observation::DnsQuery {
        tx_id,
        qname,
        qtype,
    })
}

fn decode_dns_name(buf: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut end_pos = None;
    let mut jumps = 0usize;

    loop {
        let len = usize::from(*buf.get(pos)?);
        if len == 0 {
            if end_pos.is_none() {
                end_pos = Some(pos + 1);
            }
            break;
        }
        if (len & 0xc0) == 0xc0 {
            jumps += 1;
            if jumps > MAX_DNS_POINTER_JUMPS {
                return None; // Defend against cyclic DNS compression pointer attacks!
            }
            let next_byte = usize::from(*buf.get(pos + 1)?);
            let ptr = ((len & 0x3f) << 8) | next_byte;
            if ptr >= buf.len() {
                return None;
            }
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            pos = ptr;
            continue;
        }
        if (len & 0xc0) != 0 {
            return None;
        }
        let label_start = pos.checked_add(1)?;
        let label_end = label_start.checked_add(len)?;
        let label_bytes = buf.get(label_start..label_end)?;
        let label = std::str::from_utf8(label_bytes).ok()?;
        labels.push(label.to_ascii_lowercase());
        pos = label_end;
        if labels.len() > 127 {
            return None;
        }
    }

    Some((labels.join("."), end_pos?))
}

/// Safely parses a TLS ClientHello record (`0x16` / handshake `0x01`), extracting SNI, ALPN, and JA3 MD5.
#[must_use]
pub fn parse_tls_client_hello(payload: &[u8]) -> Option<L7Observation> {
    // TLS record header: [content_type=0x16, ver_hi, ver_lo, len_hi, len_lo]
    if payload.len() < 43 || payload[0] != 0x16 || payload[1] != 0x03 {
        return None;
    }
    let rec_len = usize::from(u16::from_be_bytes([payload[3], payload[4]]));
    let hs = payload.get(5..5usize.checked_add(rec_len)?.min(payload.len()))?;

    // Handshake header: [msg_type=0x01 (ClientHello), len(3 bytes), client_version(2), random(32)]
    if hs.len() < 38 || hs[0] != 0x01 {
        return None;
    }
    let tls_version = u16::from_be_bytes([hs[4], hs[5]]);
    let mut pos = 38usize; // skip msg_type(1) + len(3) + version(2) + random(32)

    // Session ID
    let sid_len = usize::from(*hs.get(pos)?);
    pos = pos.checked_add(1)?.checked_add(sid_len)?;

    // Cipher suites
    let cs_len = usize::from(read_u16(hs, pos)?);
    pos = pos.checked_add(2)?;
    let cs_slice = hs.get(pos..pos.checked_add(cs_len)?)?;
    if cs_slice.len() % 2 != 0 {
        return None;
    }
    let mut ciphers = Vec::with_capacity(cs_slice.len() / 2);
    for chunk in cs_slice.as_chunks::<2>().0 {
        let code = u16::from_be_bytes(*chunk);
        if !is_grease(code) {
            ciphers.push(code);
        }
    }
    pos = pos.checked_add(cs_len)?;

    // Compression methods
    let comp_len = usize::from(*hs.get(pos)?);
    pos = pos.checked_add(1)?.checked_add(comp_len)?;

    let mut sni: Option<String> = None;
    let mut alpn: Vec<String> = Vec::new();
    let mut ext_ids: Vec<u16> = Vec::new();
    let mut elliptic_curves: Vec<u16> = Vec::new();
    let mut ec_point_formats: Vec<u8> = Vec::new();

    if pos < hs.len() {
        let exts_len = usize::from(read_u16(hs, pos)?);
        pos = pos.checked_add(2)?;
        let exts = hs.get(pos..pos.checked_add(exts_len)?.min(hs.len()))?;
        let mut epos = 0usize;

        while epos.checked_add(4).is_some_and(|end| end <= exts.len()) {
            let ext_type = read_u16(exts, epos)?;
            let ext_len = usize::from(read_u16(exts, epos + 2)?);
            let data_start = epos + 4;
            let data_end = data_start.checked_add(ext_len)?;
            let data = exts.get(data_start..data_end)?;
            epos = data_end;

            if !is_grease(ext_type) {
                ext_ids.push(ext_type);
            }

            match ext_type {
                0x0000 => {
                    // Server Name Indication (SNI)
                    if let Some(name) = parse_sni_extension(data) {
                        sni = Some(name);
                    }
                }
                0x0010 => {
                    // ALPN
                    parse_alpn_extension(data, &mut alpn);
                }
                0x000a => {
                    // Supported Groups / Elliptic Curves
                    if let Some(list_len) = read_u16(data, 0).map(usize::from)
                        && let Some(slice) = data.get(2..2 + list_len)
                    {
                        for c in slice.as_chunks::<2>().0 {
                            let group = u16::from_be_bytes(*c);
                            if !is_grease(group) {
                                elliptic_curves.push(group);
                            }
                        }
                    }
                }
                0x000b => {
                    // EC Point Formats
                    if let Some(&fmt_len) = data.first()
                        && let Some(slice) = data.get(1..1 + usize::from(fmt_len))
                    {
                        ec_point_formats.extend_from_slice(slice);
                    }
                }
                _ => {}
            }
        }
    }

    let ja3_raw = format!(
        "{tls_version},{},{},{},{}",
        join_u16(&ciphers),
        join_u16(&ext_ids),
        join_u16(&elliptic_curves),
        join_u8(&ec_point_formats)
    );
    let mut hasher = Md5::new();
    hasher.update(ja3_raw.as_bytes());
    let digest = hasher.finalize();
    let mut ja3_hex = String::with_capacity(32);
    for b in digest {
        write!(ja3_hex, "{b:02x}").ok();
    }

    Some(L7Observation::TlsClientHello {
        sni,
        alpn,
        tls_version,
        ja3_hash: Some(ja3_hex),
    })
}

fn parse_sni_extension(data: &[u8]) -> Option<String> {
    let list_len = usize::from(read_u16(data, 0)?);
    let list = data.get(2..2usize.checked_add(list_len)?)?;
    let mut pos = 0usize;
    while pos.checked_add(3).is_some_and(|end| end <= list.len()) {
        let name_type = list[pos];
        let name_len = usize::from(read_u16(list, pos + 1)?);
        let start = pos + 3;
        let end = start.checked_add(name_len)?;
        let bytes = list.get(start..end)?;
        if name_type == 0x00 {
            return std::str::from_utf8(bytes).ok().map(str::to_ascii_lowercase);
        }
        pos = end;
    }
    None
}

fn parse_alpn_extension(data: &[u8], out: &mut Vec<String>) {
    let Some(list_len) = read_u16(data, 0).map(usize::from) else {
        return;
    };
    let Some(list) = data.get(2..2 + list_len) else {
        return;
    };
    let mut pos = 0usize;
    while pos < list.len() {
        let len = usize::from(list[pos]);
        let start = pos + 1;
        let Some(end) = start.checked_add(len) else {
            break;
        };
        let Some(proto) = list.get(start..end) else {
            break;
        };
        if let Ok(s) = std::str::from_utf8(proto) {
            out.push(s.to_owned());
        }
        pos = end;
    }
}

/// Safely extracts HTTP/1.x request method, path, `Host`, and `User-Agent` within the first 2 KB.
#[must_use]
pub fn parse_http_request(payload: &[u8]) -> Option<L7Observation> {
    let slice = &payload[..payload.len().min(MAX_HTTP_INSPECT_BYTES)];
    let text = std::str::from_utf8(slice).ok()?;
    let mut lines = text.lines();
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?;
    if !matches!(
        method,
        "GET" | "POST" | "PUT" | "DELETE" | "HEAD" | "OPTIONS" | "PATCH" | "CONNECT"
    ) {
        return None;
    }
    let path = parts.next()?.to_owned();
    let version = parts.next()?;
    if !version.starts_with("HTTP/1.") {
        return None;
    }

    let mut host = None;
    let mut user_agent = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                host = Some(
                    v.trim()
                        .split(':')
                        .next()
                        .unwrap_or("")
                        .to_ascii_lowercase(),
                );
            } else if k.eq_ignore_ascii_case("user-agent") {
                user_agent = Some(v.trim().to_owned());
            }
        }
    }

    Some(L7Observation::HttpRequest {
        method: method.to_owned(),
        host,
        path,
        user_agent,
    })
}

/// Detects common application handshakes/banners (SSH, BitTorrent).
#[must_use]
pub fn parse_app_signature(payload: &[u8]) -> Option<L7Observation> {
    if payload.starts_with(b"\x13BitTorrent protocol") {
        return Some(L7Observation::BitTorrentHandshake);
    }
    if payload.starts_with(b"SSH-2.0-") || payload.starts_with(b"SSH-1.") {
        let end = payload
            .iter()
            .position(|&b| b == b'\r' || b == b'\n')
            .unwrap_or(payload.len().min(128));
        if let Ok(banner) = std::str::from_utf8(&payload[..end]) {
            return Some(L7Observation::SshBanner {
                banner: banner.to_owned(),
            });
        }
    }
    None
}

fn read_u16(buf: &[u8], offset: usize) -> Option<u16> {
    let bytes: [u8; 2] = buf.get(offset..offset.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_be_bytes(bytes))
}

const fn is_grease(val: u16) -> bool {
    (val & 0x0f0f) == 0x0a0a && (val >> 8) == (val & 0xff)
}

fn join_u16(items: &[u16]) -> String {
    items
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("-")
}

fn join_u8(items: &[u8]) -> String {
    items
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dns_query_and_rejects_cyclic_compression_pointer() {
        // Valid DNS query for "api.github.com" (A record = 1)
        let dns_pkt: &[u8] = &[
            0x12, 0x34, // tx_id
            0x01, 0x00, // standard query
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // qdcount=1
            3, b'a', b'p', b'i', 6, b'g', b'i', b't', b'h', b'u', b'b', 3, b'c', b'o', b'm', 0,
            0x00, 0x01, 0x00, 0x01, // QTYPE=A, QCLASS=IN
        ];
        assert_eq!(
            parse_dns_query(dns_pkt),
            Some(L7Observation::DnsQuery {
                tx_id: 0x1234,
                qname: "api.github.com".to_owned(),
                qtype: 1,
            })
        );

        // Malicious self-pointing compression loop at offset 12 -> 0xc0 0x0c (must NOT infinite loop!)
        let cyclic: &[u8] = &[
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x0c,
            0x00, 0x01, 0x00, 0x01,
        ];
        assert!(parse_dns_query(cyclic).is_none());
    }

    #[test]
    fn parses_tls_client_hello_sni_alpn_and_ja3() {
        // Build a valid minimal TLS 1.2 ClientHello with SNI="github.com" and ALPN="h2"
        let host = b"github.com";
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&0x0000_u16.to_be_bytes()); // ext type SNI
        let sni_list_len = (1 + 2 + host.len()) as u16;
        let sni_ext_len = 2 + sni_list_len;
        sni_ext.extend_from_slice(&sni_ext_len.to_be_bytes());
        sni_ext.extend_from_slice(&sni_list_len.to_be_bytes());
        sni_ext.push(0x00); // host_name
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);

        let mut alpn_ext = Vec::new();
        alpn_ext.extend_from_slice(&0x0010_u16.to_be_bytes()); // ext type ALPN
        alpn_ext.extend_from_slice(&5_u16.to_be_bytes());
        alpn_ext.extend_from_slice(&3_u16.to_be_bytes());
        alpn_ext.push(2);
        alpn_ext.extend_from_slice(b"h2");

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0xaa; 32]); // random
        body.push(0); // session_id len 0
        body.extend_from_slice(&4_u16.to_be_bytes()); // cipher suites len (2 suites)
        body.extend_from_slice(&[0x13, 0x01, 0xc0, 0x2f]);
        body.push(1);
        body.push(0); // compression null
        let exts_len = (sni_ext.len() + alpn_ext.len()) as u16;
        body.extend_from_slice(&exts_len.to_be_bytes());
        body.extend_from_slice(&sni_ext);
        body.extend_from_slice(&alpn_ext);

        let mut hs = vec![0x01, 0x00];
        hs.extend_from_slice(&(body.len() as u16).to_be_bytes());
        hs.extend_from_slice(&body);

        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);

        let obs = parse_tls_client_hello(&rec).expect("ClientHello should parse");
        match obs {
            L7Observation::TlsClientHello {
                sni,
                alpn,
                tls_version,
                ja3_hash,
            } => {
                assert_eq!(sni.as_deref(), Some("github.com"));
                assert_eq!(alpn, vec!["h2"]);
                assert_eq!(tls_version, 0x0303);
                assert_eq!(ja3_hash.as_deref().map(str::len), Some(32));
            }
            other => panic!("unexpected observation: {other:?}"),
        }
    }

    #[test]
    fn parses_http_host_ssh_and_bittorrent_and_survives_garbage() {
        let http = b"GET /login HTTP/1.1\r\nHost: Portal.Empresa.Local:8080\r\nUser-Agent: curl/8.0\r\n\r\n";
        assert_eq!(
            parse_http_request(http),
            Some(L7Observation::HttpRequest {
                method: "GET".to_owned(),
                host: Some("portal.empresa.local".to_owned()),
                path: "/login".to_owned(),
                user_agent: Some("curl/8.0".to_owned()),
            })
        );

        assert_eq!(
            parse_app_signature(b"\x13BitTorrent protocol\x00\x00"),
            Some(L7Observation::BitTorrentHandshake)
        );
        assert_eq!(
            parse_app_signature(b"SSH-2.0-OpenSSH_9.6\r\n"),
            Some(L7Observation::SshBanner {
                banner: "SSH-2.0-OpenSSH_9.6".to_owned()
            })
        );

        // Truncated/garbage inputs never panic
        for len in 0..20 {
            let garbage = vec![0x16; len];
            let _ = parse_l7_payload(Protocol::Tcp, Some(443), &garbage);
            let _ = parse_dns_query(&garbage);
        }
    }
}
