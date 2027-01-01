//! Stateful connection tracking (Session Table) with TCP/UDP/ICMP state machines (Spec 04).

use crate::packet::{PacketInfo, TcpFlags};
use crate::types::{Protocol, ZoneName};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Monotonic/injectable clock abstraction enabling deterministic timeout tests without `sleep`.
pub trait Clock: Send + Sync {
    /// Returns the current timestamp in seconds (monotonic or mocked).
    fn now_secs(&self) -> u64;
}

/// Default wall-clock implementation backed by [`SystemTime`].
#[derive(Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_secs(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
}

const fn default_true() -> bool {
    true
}
const fn default_max_sessions() -> usize {
    100_000
}
const fn default_max_per_src() -> usize {
    2_000
}
const fn default_tcp_syn_sent() -> u64 {
    30
}
const fn default_tcp_established() -> u64 {
    3_600
}
const fn default_tcp_fin_wait() -> u64 {
    60
}
const fn default_tcp_time_wait() -> u64 {
    30
}
const fn default_udp_unreplied() -> u64 {
    30
}
const fn default_udp_assured() -> u64 {
    120
}
const fn default_icmp() -> u64 {
    15
}

/// Declarative configuration for stateful connection tracking (Spec 04).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConntrackConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_max_sessions")]
    pub max_sessions: usize,
    #[serde(default = "default_max_per_src")]
    pub max_sessions_per_src_ip: usize,
    #[serde(default = "default_true")]
    pub strict_tcp: bool,
    #[serde(default = "default_tcp_syn_sent")]
    pub tcp_syn_sent_secs: u64,
    #[serde(default = "default_tcp_established")]
    pub tcp_established_secs: u64,
    #[serde(default = "default_tcp_fin_wait")]
    pub tcp_fin_wait_secs: u64,
    #[serde(default = "default_tcp_time_wait")]
    pub tcp_time_wait_secs: u64,
    #[serde(default = "default_udp_unreplied")]
    pub udp_unreplied_secs: u64,
    #[serde(default = "default_udp_assured")]
    pub udp_assured_secs: u64,
    #[serde(default = "default_icmp")]
    pub icmp_secs: u64,
}

impl Default for ConntrackConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_sessions: default_max_sessions(),
            max_sessions_per_src_ip: default_max_per_src(),
            strict_tcp: true,
            tcp_syn_sent_secs: default_tcp_syn_sent(),
            tcp_established_secs: default_tcp_established(),
            tcp_fin_wait_secs: default_tcp_fin_wait(),
            tcp_time_wait_secs: default_tcp_time_wait(),
            udp_unreplied_secs: default_udp_unreplied(),
            udp_assured_secs: default_udp_assured(),
            icmp_secs: default_icmp(),
        }
    }
}

impl ConntrackConfig {
    /// Returns one message per limit the kernel would reject or read as "no limit".
    #[must_use]
    pub fn validate(&self) -> Vec<String> {
        /// The kernel stores timeouts as clock ticks in 32 bits.
        const MAX_TIMEOUT: u64 = i32::MAX as u64 / 1000;
        let max_sessions = i32::MAX as usize;
        let mut errors = Vec::new();
        for (name, value) in [
            ("max_sessions", self.max_sessions),
            ("max_sessions_per_src_ip", self.max_sessions_per_src_ip),
        ] {
            if !(1..=max_sessions).contains(&value) {
                errors.push(format!(
                    "conntrack.{name} must be between 1 and {max_sessions}"
                ));
            }
        }
        for (name, value) in [
            ("tcp_syn_sent_secs", self.tcp_syn_sent_secs),
            ("tcp_established_secs", self.tcp_established_secs),
            ("tcp_fin_wait_secs", self.tcp_fin_wait_secs),
            ("tcp_time_wait_secs", self.tcp_time_wait_secs),
            ("udp_unreplied_secs", self.udp_unreplied_secs),
            ("udp_assured_secs", self.udp_assured_secs),
            ("icmp_secs", self.icmp_secs),
        ] {
            if !(1..=MAX_TIMEOUT).contains(&value) {
                errors.push(format!(
                    "conntrack.{name} must be between 1 and {MAX_TIMEOUT}"
                ));
            }
        }
        errors
    }
}

/// 5-tuple identifying one direction of a tracked network flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FlowKey {
    pub proto: Protocol,
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
}

impl FlowKey {
    /// Extracts the directional 5-tuple from `pkt` (ports default to 0 for ICMP).
    #[must_use]
    pub fn from_packet(pkt: &PacketInfo) -> Self {
        Self {
            proto: pkt.protocol,
            src_ip: pkt.origin_ip,
            src_port: pkt.origin_port.unwrap_or(0),
            dst_ip: pkt.destination_ip,
            dst_port: pkt.destination_port.unwrap_or(0),
        }
    }

    /// Returns the reverse-direction 5-tuple for reply packets.
    #[must_use]
    pub const fn reversed(&self) -> Self {
        Self {
            proto: self.proto,
            src_ip: self.dst_ip,
            src_port: self.dst_port,
            dst_ip: self.src_ip,
            dst_port: self.src_port,
        }
    }
}

/// Tracked TCP lifecycle states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpState {
    SynSent,
    SynReceived,
    Established,
    FinWait,
    CloseWait,
    TimeWait,
    Closed,
}

/// Protocol-specific session state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "proto", rename_all = "snake_case")]
pub enum SessionState {
    Tcp { state: TcpState },
    Udp { assured: bool },
    Icmp,
}

/// Tracked stateful session entry (original + reply tuples, counters, and lifecycle).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionEntry {
    pub id: u64,
    pub original: FlowKey,
    pub reply: FlowKey,
    pub state: SessionState,
    pub matched_rule_id: Option<u32>,
    pub src_zone: Option<ZoneName>,
    pub dst_zone: Option<ZoneName>,
    pub packets_orig: u64,
    pub packets_reply: u64,
    pub bytes_orig: u64,
    pub bytes_reply: u64,
    pub created_at_secs: u64,
    pub last_seen_secs: u64,
    pub l7_classified: bool,
    pub l7_label: Option<String>,
}

/// Outcome of consulting the [`SessionTable`] on a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupResult {
    /// Existing session matched (either original or reply direction).
    Established {
        session_id: u64,
        rule_id: Option<u32>,
        l7_classified: bool,
    },
    /// No active session exists; packet is eligible for slow-path policy evaluation.
    New,
    /// Packet violates stateful protocol invariants (e.g., orphan TCP ACK with `strict_tcp`).
    Invalid(&'static str),
    /// Global or per-source-IP session table limit reached.
    TableFull,
}

/// Concurrent stateful session table with O(1) bidirectional flow lookup.
pub struct SessionTable {
    config: ConntrackConfig,
    next_id: AtomicU64,
    sessions: DashMap<u64, SessionEntry>,
    flow_index: DashMap<FlowKey, (u64, bool)>, // (session_id, is_original_direction)
    per_src_count: DashMap<IpAddr, usize>,
}

impl SessionTable {
    /// Creates an empty session table configured with `config`.
    #[must_use]
    pub fn new(config: ConntrackConfig) -> Self {
        Self {
            config,
            next_id: AtomicU64::new(1),
            sessions: DashMap::new(),
            flow_index: DashMap::new(),
            per_src_count: DashMap::new(),
        }
    }

    /// Returns the active [`ConntrackConfig`].
    #[must_use]
    pub const fn config(&self) -> &ConntrackConfig {
        &self.config
    }

    /// Returns the number of currently tracked sessions.
    #[must_use]
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// Returns `true` when no sessions are tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    /// Looks up `pkt` in the table, updating state and counters if found, or validating new-flow rules.
    #[must_use]
    pub fn lookup_and_update(&self, pkt: &PacketInfo, now_secs: u64) -> LookupResult {
        let key = FlowKey::from_packet(pkt);

        if let Some(entry_ref) = self.flow_index.get(&key) {
            let (session_id, is_original) = *entry_ref;
            drop(entry_ref);

            if let Some(mut session) = self.sessions.get_mut(&session_id) {
                if self.is_expired(&session, now_secs) {
                    drop(session);
                    let _ = self.kill_session(session_id);
                } else {
                    session.last_seen_secs = now_secs;
                    if is_original {
                        session.packets_orig = session.packets_orig.saturating_add(1);
                        session.bytes_orig = session.bytes_orig.saturating_add(pkt.size as u64);
                    } else {
                        session.packets_reply = session.packets_reply.saturating_add(1);
                        session.bytes_reply = session.bytes_reply.saturating_add(pkt.size as u64);
                    }
                    session.state = transition_state(session.state, is_original, pkt.tcp_flags);
                    return LookupResult::Established {
                        session_id: session.id,
                        rule_id: session.matched_rule_id,
                        l7_classified: session.l7_classified,
                    };
                }
            }
        }

        // Strict TCP validation: a brand-new TCP flow must begin with SYN (and no ACK/FIN/RST).
        if self.config.strict_tcp && pkt.protocol == Protocol::Tcp {
            match pkt.tcp_flags {
                Some(flags)
                    if flags.contains(TcpFlags::SYN)
                        && !flags.intersects(TcpFlags::ACK | TcpFlags::FIN | TcpFlags::RST) => {}
                _ => return LookupResult::Invalid("non-SYN packet for unknown TCP session"),
            }
        }

        // Check global and per-source-IP session limits before authorizing slow-path insertion.
        if self.sessions.len() >= self.config.max_sessions {
            return LookupResult::TableFull;
        }
        if let Some(count) = self.per_src_count.get(&pkt.origin_ip)
            && *count >= self.config.max_sessions_per_src_ip
        {
            return LookupResult::TableFull;
        }

        LookupResult::New
    }

    /// Inserts a newly authorized session into the table, returning its assigned session ID.
    ///
    /// Returns `None` if global or per-source limits were exceeded concurrently.
    pub fn insert(
        &self,
        pkt: &PacketInfo,
        matched_rule_id: Option<u32>,
        src_zone: Option<ZoneName>,
        dst_zone: Option<ZoneName>,
        now_secs: u64,
    ) -> Option<u64> {
        if self.sessions.len() >= self.config.max_sessions {
            return None;
        }

        {
            let mut count = self.per_src_count.entry(pkt.origin_ip).or_insert(0);
            if *count >= self.config.max_sessions_per_src_ip {
                return None;
            }
            *count += 1;
        }

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let original = FlowKey::from_packet(pkt);
        let reply = original.reversed();
        let initial_state = match pkt.protocol {
            Protocol::Tcp => SessionState::Tcp {
                state: TcpState::SynSent,
            },
            Protocol::Udp => SessionState::Udp { assured: false },
            Protocol::Icmp | Protocol::Icmpv6 => SessionState::Icmp,
        };

        let entry = SessionEntry {
            id,
            original,
            reply,
            state: initial_state,
            matched_rule_id,
            src_zone,
            dst_zone,
            packets_orig: 1,
            packets_reply: 0,
            bytes_orig: pkt.size as u64,
            bytes_reply: 0,
            created_at_secs: now_secs,
            last_seen_secs: now_secs,
            l7_classified: false,
            l7_label: None,
        };

        self.flow_index.insert(original, (id, true));
        self.flow_index.insert(reply, (id, false));
        self.sessions.insert(id, entry);
        Some(id)
    }

    /// Removes all sessions whose idle duration exceeds the configured timeout for their state.
    pub fn sweep_expired(&self, now_secs: u64) -> usize {
        let expired_ids: Vec<u64> = self
            .sessions
            .iter()
            .filter(|entry| self.is_expired(entry.value(), now_secs))
            .map(|entry| *entry.key())
            .collect();

        let mut removed = 0;
        for id in expired_ids {
            if self.kill_session(id) {
                removed += 1;
            }
        }
        removed
    }

    /// Terminates a single session by ID and cleans up its reverse indexes.
    pub fn kill_session(&self, session_id: u64) -> bool {
        let Some((_, entry)) = self.sessions.remove(&session_id) else {
            return false;
        };
        self.flow_index.remove(&entry.original);
        self.flow_index.remove(&entry.reply);

        let mut remove_src = false;
        if let Some(mut count) = self.per_src_count.get_mut(&entry.original.src_ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                remove_src = true;
            }
        }
        if remove_src {
            self.per_src_count
                .remove_if(&entry.original.src_ip, |_, v| *v == 0);
        }
        true
    }

    /// Returns a snapshot of all currently active sessions.
    #[must_use]
    pub fn active_sessions(&self) -> Vec<SessionEntry> {
        let mut list: Vec<SessionEntry> = self
            .sessions
            .iter()
            .map(|entry| entry.value().clone())
            .collect();
        list.sort_by_key(|s| s.id);
        list
    }

    fn timeout_for(&self, state: SessionState) -> Duration {
        let secs = match state {
            SessionState::Tcp {
                state: TcpState::SynSent | TcpState::SynReceived,
            } => self.config.tcp_syn_sent_secs,
            SessionState::Tcp {
                state: TcpState::Established,
            } => self.config.tcp_established_secs,
            SessionState::Tcp {
                state: TcpState::FinWait | TcpState::CloseWait,
            } => self.config.tcp_fin_wait_secs,
            SessionState::Tcp {
                state: TcpState::TimeWait | TcpState::Closed,
            } => self.config.tcp_time_wait_secs,
            SessionState::Udp { assured: false } => self.config.udp_unreplied_secs,
            SessionState::Udp { assured: true } => self.config.udp_assured_secs,
            SessionState::Icmp => self.config.icmp_secs,
        };
        Duration::from_secs(secs)
    }

    fn is_expired(&self, entry: &SessionEntry, now_secs: u64) -> bool {
        let elapsed = now_secs.saturating_sub(entry.last_seen_secs);
        elapsed >= self.timeout_for(entry.state).as_secs()
    }
}

fn transition_state(
    current: SessionState,
    is_original: bool,
    tcp_flags: Option<TcpFlags>,
) -> SessionState {
    match current {
        SessionState::Tcp { state } => {
            let flags = tcp_flags.unwrap_or_else(TcpFlags::empty);
            if flags.contains(TcpFlags::RST) {
                return SessionState::Tcp {
                    state: TcpState::Closed,
                };
            }
            let next = match (state, is_original) {
                (TcpState::SynSent, false) if flags.contains(TcpFlags::SYN | TcpFlags::ACK) => {
                    TcpState::SynReceived
                }
                (TcpState::SynReceived, true) if flags.contains(TcpFlags::ACK) => {
                    TcpState::Established
                }
                (TcpState::Established, true) if flags.contains(TcpFlags::FIN) => TcpState::FinWait,
                (TcpState::Established, false) if flags.contains(TcpFlags::FIN) => {
                    TcpState::CloseWait
                }
                (TcpState::FinWait, false) | (TcpState::CloseWait, true)
                    if flags.contains(TcpFlags::FIN) =>
                {
                    TcpState::TimeWait
                }
                _ => state,
            };
            SessionState::Tcp { state: next }
        }
        SessionState::Udp { assured } => SessionState::Udp {
            assured: assured || !is_original,
        },
        SessionState::Icmp => SessionState::Icmp,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockClock(AtomicU64);

    impl MockClock {
        fn new(t: u64) -> Self {
            Self(AtomicU64::new(t))
        }
        fn advance(&self, secs: u64) {
            self.0.fetch_add(secs, Ordering::Relaxed);
        }
    }

    impl Clock for MockClock {
        fn now_secs(&self) -> u64 {
            self.0.load(Ordering::Relaxed)
        }
    }

    fn tcp_pkt(src: (&str, u16), dst: (&str, u16), flags: TcpFlags) -> PacketInfo {
        PacketInfo {
            timestamp_ns: 0,
            direction: None,
            interface: None,
            out_interface: None,
            src_mac: None,
            dst_mac: None,
            vlan_id: None,
            protocol: Protocol::Tcp,
            origin_port: Some(src.1),
            destination_port: Some(dst.1),
            origin_ip: src.0.parse().unwrap(),
            destination_ip: dst.0.parse().unwrap(),
            ttl: 64,
            dscp: 0,
            is_fragment: false,
            tcp_flags: Some(flags),
            icmp_type_code: None,
            anomaly: None,
            size: 60,
        }
    }

    #[test]
    fn tcp_handshake_transitions_and_allows_return_traffic() {
        let clock = MockClock::new(1_000);
        let table = SessionTable::new(ConntrackConfig::default());

        let syn = tcp_pkt(("192.168.10.5", 50000), ("1.1.1.1", 443), TcpFlags::SYN);
        assert_eq!(
            table.lookup_and_update(&syn, clock.now_secs()),
            LookupResult::New
        );
        let sid = table
            .insert(&syn, Some(10), None, None, clock.now_secs())
            .unwrap();

        // Reply SYN+ACK from WAN -> LAN matches automatically!
        let syn_ack = tcp_pkt(
            ("1.1.1.1", 443),
            ("192.168.10.5", 50000),
            TcpFlags::SYN | TcpFlags::ACK,
        );
        assert_eq!(
            table.lookup_and_update(&syn_ack, clock.now_secs()),
            LookupResult::Established {
                session_id: sid,
                rule_id: Some(10),
                l7_classified: false,
            }
        );

        // Final ACK -> Established
        let ack = tcp_pkt(("192.168.10.5", 50000), ("1.1.1.1", 443), TcpFlags::ACK);
        let _ = table.lookup_and_update(&ack, clock.now_secs());
        let sess = table.active_sessions().pop().unwrap();
        assert_eq!(
            sess.state,
            SessionState::Tcp {
                state: TcpState::Established
            }
        );
        assert_eq!(sess.packets_orig, 2);
        assert_eq!(sess.packets_reply, 1);

        // FIN -> FinWait -> FIN reply -> TimeWait
        let fin1 = tcp_pkt(
            ("192.168.10.5", 50000),
            ("1.1.1.1", 443),
            TcpFlags::FIN | TcpFlags::ACK,
        );
        let _ = table.lookup_and_update(&fin1, clock.now_secs());
        let fin2 = tcp_pkt(
            ("1.1.1.1", 443),
            ("192.168.10.5", 50000),
            TcpFlags::FIN | TcpFlags::ACK,
        );
        let _ = table.lookup_and_update(&fin2, clock.now_secs());
        let sess = table.active_sessions().pop().unwrap();
        assert_eq!(
            sess.state,
            SessionState::Tcp {
                state: TcpState::TimeWait
            }
        );
    }

    #[test]
    fn strict_tcp_rejects_orphan_ack() {
        let table = SessionTable::new(ConntrackConfig::default());
        let orphan_ack = tcp_pkt(("10.0.0.1", 12345), ("10.0.0.2", 443), TcpFlags::ACK);
        assert!(matches!(
            table.lookup_and_update(&orphan_ack, 100),
            LookupResult::Invalid(_)
        ));
    }

    #[test]
    fn sweeper_expires_idle_sessions_using_mock_clock() {
        let clock = MockClock::new(100);
        let cfg = ConntrackConfig {
            tcp_syn_sent_secs: 30,
            ..ConntrackConfig::default()
        };
        let table = SessionTable::new(cfg);

        let syn = tcp_pkt(("10.0.0.1", 40000), ("10.0.0.2", 443), TcpFlags::SYN);
        table
            .insert(&syn, Some(1), None, None, clock.now_secs())
            .unwrap();
        assert_eq!(table.len(), 1);

        clock.advance(29);
        assert_eq!(table.sweep_expired(clock.now_secs()), 0);

        clock.advance(1);
        assert_eq!(table.sweep_expired(clock.now_secs()), 1);
        assert!(table.is_empty());
    }

    #[test]
    fn per_src_ip_limit_isolates_abusive_client() {
        let cfg = ConntrackConfig {
            max_sessions_per_src_ip: 2,
            ..ConntrackConfig::default()
        };
        let table = SessionTable::new(cfg);

        for port in 40000..40002 {
            let p = tcp_pkt(("192.168.10.99", port), ("1.1.1.1", 443), TcpFlags::SYN);
            assert_eq!(table.lookup_and_update(&p, 100), LookupResult::New);
            table.insert(&p, Some(1), None, None, 100).unwrap();
        }

        // 3rd connection from same abuser -> TableFull
        let p3 = tcp_pkt(("192.168.10.99", 40002), ("1.1.1.1", 443), TcpFlags::SYN);
        assert_eq!(table.lookup_and_update(&p3, 100), LookupResult::TableFull);

        // Different LAN client is unaffected -> New
        let other = tcp_pkt(("192.168.10.50", 40000), ("1.1.1.1", 443), TcpFlags::SYN);
        assert_eq!(table.lookup_and_update(&other, 100), LookupResult::New);
    }
}
