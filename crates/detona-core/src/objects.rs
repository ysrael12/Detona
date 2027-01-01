//! Reusable Address, Service, and Schedule objects with cycle-safe group compilation (Spec 02).

use crate::packet::PacketInfo;
use crate::types::{IpMatch, IpRange, PortRange, ProtocolSpec};
use chrono::{DateTime, Datelike, NaiveDateTime, NaiveTime, Utc, Weekday};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

/// Reusable address object definition (Spec 02).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum AddressObject {
    Cidr { value: IpMatch },
    Range { start: IpAddr, end: IpAddr },
    Fqdn { hostname: String, min_ttl_secs: u64 },
    GeoCountry { iso_code: String },
    InterfaceNet { iface: String },
    Group { members: Vec<String> },
}

/// Reusable transport/port service definition (Spec 02).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceObject {
    pub protocol: ProtocolSpec,
    #[serde(default)]
    pub src_ports: Vec<PortRange>,
    #[serde(default)]
    pub dst_ports: Vec<PortRange>,
    #[serde(default)]
    pub icmp_types: Vec<u8>,
}

/// Reusable time-window schedule definition (Spec 02).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ScheduleObject {
    /// Recurring weekly window; supports overnight ranges (`start > end`, e.g., `22:00` to `06:00`).
    Recurring {
        days: Vec<Weekday>,
        start: NaiveTime,
        end: NaiveTime,
    },
    /// Fixed UTC date/time range `[start, end]`.
    OneTime {
        start: NaiveDateTime,
        end: NaiveDateTime,
    },
}

impl ScheduleObject {
    /// Evaluates whether this schedule is active at the given UTC timestamp.
    #[must_use]
    pub fn is_active_at(&self, now: DateTime<Utc>) -> bool {
        match self {
            Self::Recurring { days, start, end } => {
                let time = now.time();
                let today = now.weekday();
                if start <= end {
                    days.contains(&today) && time >= *start && time <= *end
                } else {
                    // Overnight window (e.g., 22:00..06:00):
                    // active on `today` from `start..24:00`, OR if `yesterday` is in `days` from `00:00..end`.
                    let yesterday = today.pred();
                    (days.contains(&today) && time >= *start)
                        || (days.contains(&yesterday) && time <= *end)
                }
            }
            Self::OneTime { start, end } => {
                let naive = now.naive_utc();
                naive >= *start && naive <= *end
            }
        }
    }
}

/// Declarative container for all named objects under `[objects]`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectsConfig {
    #[serde(default)]
    pub addresses: BTreeMap<String, AddressObject>,
    #[serde(default)]
    pub services: BTreeMap<String, ServiceObject>,
    #[serde(default)]
    pub schedules: BTreeMap<String, ScheduleObject>,
}

/// Compiled, flattened IP address matcher (zero group indirection at evaluation time).
#[derive(Debug, Clone, Default)]
pub struct CompiledAddress {
    pub cidrs: Vec<IpNet>,
    pub ranges: Vec<IpRange>,
}

impl CompiledAddress {
    /// Returns `true` if `addr` matches any CIDR or range in this compiled object.
    #[must_use]
    pub fn contains(&self, addr: IpAddr) -> bool {
        self.cidrs.iter().any(|net| net.contains(&addr))
            || self.ranges.iter().any(|range| range.contains(addr))
    }

    fn extend_from(&mut self, other: &Self) {
        self.cidrs.extend_from_slice(&other.cidrs);
        self.ranges.extend_from_slice(&other.ranges);
    }
}

/// Compiled service matcher for fast packet evaluation.
#[derive(Debug, Clone)]
pub struct CompiledService {
    pub protocol: ProtocolSpec,
    pub src_ports: Vec<PortRange>,
    pub dst_ports: Vec<PortRange>,
    pub icmp_types: Vec<u8>,
}

impl CompiledService {
    /// Returns `true` if `pkt` satisfies protocol, port ranges, and ICMP type predicates.
    #[must_use]
    pub fn matches(&self, pkt: &PacketInfo) -> bool {
        if !self.protocol.matches(pkt.protocol) {
            return false;
        }
        if !self.src_ports.is_empty() {
            match pkt.origin_port {
                Some(p) if self.src_ports.iter().any(|r| r.contains(p)) => {}
                _ => return false,
            }
        }
        if !self.dst_ports.is_empty() {
            match pkt.destination_port {
                Some(p) if self.dst_ports.iter().any(|r| r.contains(p)) => {}
                _ => return false,
            }
        }
        if !self.icmp_types.is_empty() {
            match pkt.icmp_type_code {
                Some((icmp_type, _)) if self.icmp_types.contains(&icmp_type) => {}
                _ => return false,
            }
        }
        true
    }
}

/// Pre-compiled registry of all validated Address, Service, and Schedule objects.
#[derive(Debug, Clone, Default)]
pub struct CompiledObjects {
    pub addresses: HashMap<String, CompiledAddress>,
    pub services: HashMap<String, CompiledService>,
    pub schedules: HashMap<String, ScheduleObject>,
}

impl CompiledObjects {
    /// Compiles and validates all objects, detecting cycles in `AddressObject::Group` via DFS.
    ///
    /// Returns `(compiled, errors, warnings)`.
    #[must_use]
    pub fn compile(cfg: &ObjectsConfig) -> (Self, Vec<String>, Vec<String>) {
        let mut errors = Vec::new();
        let mut warnings = Vec::new();
        let mut compiled_addresses: HashMap<String, CompiledAddress> =
            HashMap::with_capacity(cfg.addresses.len());
        let mut visiting: HashSet<&str> = HashSet::new();

        for name in cfg.addresses.keys() {
            let _ = resolve_address(
                name,
                &cfg.addresses,
                &mut visiting,
                &mut compiled_addresses,
                &mut errors,
                &mut warnings,
            );
        }

        let mut compiled_services = HashMap::with_capacity(cfg.services.len());
        for (name, svc) in &cfg.services {
            if matches!(svc.protocol, ProtocolSpec::Icmp | ProtocolSpec::Icmpv6)
                && (!svc.src_ports.is_empty() || !svc.dst_ports.is_empty())
            {
                errors.push(format!(
                    "service `{name}` specifies ports with protocol {:?}",
                    svc.protocol
                ));
                continue;
            }
            compiled_services.insert(
                name.clone(),
                CompiledService {
                    protocol: svc.protocol,
                    src_ports: svc.src_ports.clone(),
                    dst_ports: svc.dst_ports.clone(),
                    icmp_types: svc.icmp_types.clone(),
                },
            );
        }

        let mut compiled_schedules = HashMap::with_capacity(cfg.schedules.len());
        for (name, sched) in &cfg.schedules {
            match sched {
                ScheduleObject::Recurring { days, .. } if days.is_empty() => {
                    errors.push(format!("schedule `{name}` must specify at least one day"));
                }
                ScheduleObject::OneTime { start, end } if start > end => {
                    errors.push(format!(
                        "schedule `{name}` has start ({start}) after end ({end})"
                    ));
                }
                _ => {
                    compiled_schedules.insert(name.clone(), sched.clone());
                }
            }
        }

        (
            Self {
                addresses: compiled_addresses,
                services: compiled_services,
                schedules: compiled_schedules,
            },
            errors,
            warnings,
        )
    }

    /// Resolves either a named address object or an inline IP/CIDR string.
    #[must_use]
    pub fn resolve_addr_ref(&self, item: &str) -> Option<CompiledAddress> {
        if let Some(obj) = self.addresses.get(item) {
            return Some(obj.clone());
        }
        item.parse::<IpMatch>().ok().map(|m| CompiledAddress {
            cidrs: vec![m.net()],
            ranges: Vec::new(),
        })
    }
}

fn resolve_address<'a>(
    name: &'a str,
    raw: &'a BTreeMap<String, AddressObject>,
    visiting: &mut HashSet<&'a str>,
    resolved: &mut HashMap<String, CompiledAddress>,
    errors: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Option<CompiledAddress> {
    if let Some(cached) = resolved.get(name) {
        return Some(cached.clone());
    }
    if !visiting.insert(name) {
        errors.push(format!(
            "cyclic reference detected in address group `{name}`"
        ));
        return None;
    }

    let obj = raw.get(name)?;
    let mut acc = CompiledAddress::default();

    match obj {
        AddressObject::Cidr { value } => {
            acc.cidrs.push(value.net());
        }
        AddressObject::Range { start, end } => match IpRange::new(*start, *end) {
            Ok(range) => acc.ranges.push(range),
            Err(e) => errors.push(format!("address `{name}`: {e}")),
        },
        AddressObject::Fqdn { hostname, .. } => {
            if hostname.trim().is_empty() {
                errors.push(format!("address `{name}` has empty fqdn hostname"));
            } else {
                warnings.push(format!(
                    "address `{name}` (fqdn `{hostname}`) requires background DNS resolution (Phase 2+); matches no IPs offline"
                ));
            }
        }
        AddressObject::GeoCountry { iso_code } => {
            if iso_code.len() != 2 || !iso_code.chars().all(|c| c.is_ascii_alphabetic()) {
                errors.push(format!(
                    "address `{name}` has invalid ISO-3166 country code `{iso_code}`"
                ));
            } else {
                warnings.push(format!(
                    "address `{name}` (geo_country `{iso_code}`) requires GeoIP MMDB loader (Phase 3); matches no IPs offline"
                ));
            }
        }
        AddressObject::InterfaceNet { iface } => {
            if iface.trim().is_empty() {
                errors.push(format!("address `{name}` has empty interface name"));
            } else {
                warnings.push(format!(
                    "address `{name}` (interface_net `{iface}`) is not resolved yet; matches no IPs"
                ));
            }
        }
        AddressObject::Group { members } => {
            for member in members {
                if let Some((key, _)) = raw.get_key_value(member.as_str()) {
                    if let Some(sub) =
                        resolve_address(key, raw, visiting, resolved, errors, warnings)
                    {
                        acc.extend_from(&sub);
                    }
                } else if let Ok(inline) = member.parse::<IpMatch>() {
                    acc.cidrs.push(inline.net());
                } else {
                    errors.push(format!(
                        "address group `{name}` references unknown member `{member}`"
                    ));
                }
            }
        }
    }

    visiting.remove(name);
    resolved.insert(name.to_owned(), acc.clone());
    Some(acc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn detects_two_and_three_level_group_cycles() {
        let mut cfg = ObjectsConfig::default();
        cfg.addresses.insert(
            "a".into(),
            AddressObject::Group {
                members: vec!["b".into()],
            },
        );
        cfg.addresses.insert(
            "b".into(),
            AddressObject::Group {
                members: vec!["c".into()],
            },
        );
        cfg.addresses.insert(
            "c".into(),
            AddressObject::Group {
                members: vec!["a".into()],
            },
        );

        let (_compiled, errors, _warnings) = CompiledObjects::compile(&cfg);
        assert!(
            errors.iter().any(|e| e.contains("cyclic reference")),
            "expected cycle error, got: {errors:?}"
        );
    }

    #[test]
    fn flattens_nested_groups_and_ranges() {
        let mut cfg = ObjectsConfig::default();
        cfg.addresses.insert(
            "lan".into(),
            AddressObject::Cidr {
                value: "192.168.10.0/24".parse().unwrap(),
            },
        );
        cfg.addresses.insert(
            "admins_range".into(),
            AddressObject::Range {
                start: "10.0.0.10".parse().unwrap(),
                end: "10.0.0.20".parse().unwrap(),
            },
        );
        cfg.addresses.insert(
            "all_trusted".into(),
            AddressObject::Group {
                members: vec!["lan".into(), "admins_range".into(), "172.16.0.1".into()],
            },
        );

        let (compiled, errors, _) = CompiledObjects::compile(&cfg);
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
        let trusted = compiled.addresses.get("all_trusted").unwrap();
        assert!(trusted.contains("192.168.10.55".parse().unwrap()));
        assert!(trusted.contains("10.0.0.15".parse().unwrap()));
        assert!(trusted.contains("172.16.0.1".parse().unwrap()));
        assert!(!trusted.contains("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn overnight_recurring_schedule_handles_midnight_crossing() {
        let sched = ScheduleObject::Recurring {
            days: vec![Weekday::Fri],
            start: NaiveTime::from_hms_opt(22, 0, 0).unwrap(),
            end: NaiveTime::from_hms_opt(6, 0, 0).unwrap(),
        };

        // Friday 2026-01-02 23:30 UTC -> active
        let fri_late = Utc.with_ymd_and_hms(2026, 1, 2, 23, 30, 0).unwrap();
        assert!(sched.is_active_at(fri_late));

        // Saturday 2026-01-03 03:00 UTC -> active (continuation of Friday night)
        let sat_early = Utc.with_ymd_and_hms(2026, 1, 3, 3, 0, 0).unwrap();
        assert!(sched.is_active_at(sat_early));

        // Saturday 2026-01-03 07:00 UTC -> inactive
        let sat_morning = Utc.with_ymd_and_hms(2026, 1, 3, 7, 0, 0).unwrap();
        assert!(!sched.is_active_at(sat_morning));

        // Friday 2026-01-02 12:00 UTC -> inactive
        let fri_noon = Utc.with_ymd_and_hms(2026, 1, 2, 12, 0, 0).unwrap();
        assert!(!sched.is_active_at(fri_noon));
    }
}
