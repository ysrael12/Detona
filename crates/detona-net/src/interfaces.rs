//! Native Linux network interface discovery via `/sys/class/net`, `/proc/sys/net`, and `getifaddrs(3)`.

use ipnet::{Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::CStr;
use std::fmt;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use thiserror::Error;

/// Errors raised while enumerating Linux network interfaces.
#[derive(Debug, Error)]
pub enum NetError {
    /// Failed reading `/sys/class/net`.
    #[error("failed to read sysfs network directory `{path}`")]
    Sysfs {
        path: String,
        #[source]
        source: std::io::Error,
    },

    /// `getifaddrs(3)` system call failed.
    #[error("getifaddrs failed")]
    GetIfAddrs(#[source] std::io::Error),

    /// `ip` or `tc` failed.
    #[error("`{cmd}` failed: {detail}")]
    Tool { cmd: String, detail: String },
}

/// High-level classification of a Linux network interface (Spec 01).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceKind {
    Physical,
    Vlan,
    Bridge,
    WireGuard,
    Loopback,
    Other,
}

impl fmt::Display for InterfaceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Physical => "physical",
            Self::Vlan => "vlan",
            Self::Bridge => "bridge",
            Self::WireGuard => "wireguard",
            Self::Loopback => "loopback",
            Self::Other => "other",
        };
        f.write_str(s)
    }
}

/// Host-level Linux forwarding sysctl snapshot (Spec 01).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysctlStatus {
    pub ipv4_forwarding: Option<bool>,
    pub ipv6_forwarding: Option<bool>,
}

/// Reads current IPv4 and IPv6 forwarding flags from `/proc/sys/net`.
#[must_use]
pub fn read_sysctl_status() -> SysctlStatus {
    let ipv4_forwarding =
        read_trimmed(Path::new("/proc/sys/net/ipv4/ip_forward")).map(|v| v == "1");
    let ipv6_forwarding =
        read_trimmed(Path::new("/proc/sys/net/ipv6/conf/all/forwarding")).map(|v| v == "1");
    SysctlStatus {
        ipv4_forwarding,
        ipv6_forwarding,
    }
}

/// Snapshot of a Linux network interface discovered without external CLI binaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInterface {
    pub index: u32,
    pub name: String,
    pub kind: InterfaceKind,
    pub mac: Option<String>,
    pub ipv4: Vec<Ipv4Net>,
    pub ipv6: Vec<Ipv6Net>,
    pub mtu: Option<u32>,
    pub is_up: bool,
    pub is_loopback: bool,
    pub rp_filter: Option<u8>,
}

/// Lists all network interfaces present on the Linux host, sorted by interface index.
///
/// # Errors
/// Returns [`NetError::Sysfs`] or [`NetError::GetIfAddrs`] if OS queries fail.
pub fn list_interfaces() -> Result<Vec<NetworkInterface>, NetError> {
    let sys_net = Path::new("/sys/class/net");
    let entries = fs::read_dir(sys_net).map_err(|source| NetError::Sysfs {
        path: sys_net.display().to_string(),
        source,
    })?;

    let addrs_by_iface = collect_interface_addresses()?;
    let mut interfaces = Vec::new();

    for entry in entries {
        let entry = entry.map_err(|source| NetError::Sysfs {
            path: sys_net.display().to_string(),
            source,
        })?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let iface_dir = entry.path();

        let index = read_trimmed(&iface_dir.join("ifindex"))
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0);
        let mtu = read_trimmed(&iface_dir.join("mtu")).and_then(|v| v.parse::<u32>().ok());
        let mac =
            read_trimmed(&iface_dir.join("address")).filter(|addr| addr != "00:00:00:00:00:00");
        let flags = read_trimmed(&iface_dir.join("flags"))
            .and_then(|hex| u32::from_str_radix(hex.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0);
        let operstate = read_trimmed(&iface_dir.join("operstate")).unwrap_or_default();

        let is_loopback = (flags & (libc::IFF_LOOPBACK as u32)) != 0;
        let is_up = operstate == "up" || (is_loopback && (flags & (libc::IFF_UP as u32)) != 0);
        let kind = detect_kind(&iface_dir, &name, is_loopback);
        let rp_filter = read_trimmed(Path::new(&format!(
            "/proc/sys/net/ipv4/conf/{name}/rp_filter"
        )))
        .and_then(|v| v.parse::<u8>().ok());

        let (ipv4, ipv6) = addrs_by_iface
            .get(&name)
            .cloned()
            .unwrap_or_else(|| (Vec::new(), Vec::new()));

        interfaces.push(NetworkInterface {
            index,
            name,
            kind,
            mac,
            ipv4,
            ipv6,
            mtu,
            is_up,
            is_loopback,
            rp_filter,
        });
    }

    interfaces.sort_by(|a, b| a.index.cmp(&b.index).then_with(|| a.name.cmp(&b.name)));
    Ok(interfaces)
}

fn detect_kind(iface_dir: &Path, name: &str, is_loopback: bool) -> InterfaceKind {
    if is_loopback {
        return InterfaceKind::Loopback;
    }
    if iface_dir.join("bridge").is_dir() {
        return InterfaceKind::Bridge;
    }
    if let Some(uevent) = read_trimmed(&iface_dir.join("uevent")) {
        for line in uevent.lines() {
            if let Some(devtype) = line.strip_prefix("DEVTYPE=") {
                match devtype {
                    "vlan" => return InterfaceKind::Vlan,
                    "bridge" => return InterfaceKind::Bridge,
                    "wireguard" => return InterfaceKind::WireGuard,
                    _ => {}
                }
            }
        }
    }
    if Path::new(&format!("/proc/net/vlan/{name}")).exists() {
        return InterfaceKind::Vlan;
    }
    if iface_dir.join("device").exists() {
        return InterfaceKind::Physical;
    }
    InterfaceKind::Other
}

fn read_trimmed(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Returns the name of the interface with kernel index `index`, if it still exists.
#[must_use]
pub fn interface_name(index: u32) -> Option<String> {
    let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
    // SAFETY: the buffer has the `IF_NAMESIZE` bytes the function may write.
    let found = unsafe { libc::if_indextoname(index, name.as_mut_ptr()) };
    if found.is_null() {
        return None;
    }
    // SAFETY: on success the buffer holds a NUL-terminated name.
    let name = unsafe { CStr::from_ptr(name.as_ptr()) };
    Some(name.to_string_lossy().into_owned())
}

struct IfAddrsGuard(*mut libc::ifaddrs);

impl Drop for IfAddrsGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was successfully allocated by `libc::getifaddrs` and is freed once.
            unsafe {
                libc::freeifaddrs(self.0);
            }
        }
    }
}

type IfaceAddrMap = BTreeMap<String, (Vec<Ipv4Net>, Vec<Ipv6Net>)>;

fn collect_interface_addresses() -> Result<IfaceAddrMap, NetError> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `head` is a valid out-pointer for `getifaddrs(3)`.
    let rc = unsafe { libc::getifaddrs(&raw mut head) };
    if rc != 0 {
        return Err(NetError::GetIfAddrs(std::io::Error::last_os_error()));
    }
    let _guard = IfAddrsGuard(head);

    let mut map: IfaceAddrMap = BTreeMap::new();
    let mut cur = head;

    while !cur.is_null() {
        // SAFETY: `cur` is a non-null node in the linked list owned by `_guard`.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;

        if ifa.ifa_name.is_null() || ifa.ifa_addr.is_null() {
            continue;
        }

        // SAFETY: `ifa_name` is a valid NUL-terminated C string provided by `getifaddrs(3)`.
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
            .to_string_lossy()
            .into_owned();

        // SAFETY: `ifa_addr` is non-null and points to a `sockaddr` header.
        let family = i32::from(unsafe { (*ifa.ifa_addr).sa_family });

        match family {
            libc::AF_INET => {
                // SAFETY: `sa_family == AF_INET`, so `ifa_addr` points to a `sockaddr_in`.
                let addr_in = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in>()) };
                let ip = Ipv4Addr::from(u32::from_be(addr_in.sin_addr.s_addr));
                let prefix = if ifa.ifa_netmask.is_null() {
                    32
                } else {
                    // SAFETY: `ifa_netmask` for an `AF_INET` entry is a `sockaddr_in`.
                    let mask_in = unsafe { &*(ifa.ifa_netmask.cast::<libc::sockaddr_in>()) };
                    mask_in.sin_addr.s_addr.count_ones() as u8
                };
                if let Ok(net) = Ipv4Net::new(ip, prefix) {
                    map.entry(name).or_default().0.push(net);
                }
            }
            libc::AF_INET6 => {
                // SAFETY: `sa_family == AF_INET6`, so `ifa_addr` points to a `sockaddr_in6`.
                let addr_in6 = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in6>()) };
                let ip = Ipv6Addr::from(addr_in6.sin6_addr.s6_addr);
                let prefix = if ifa.ifa_netmask.is_null() {
                    128
                } else {
                    // SAFETY: `ifa_netmask` for an `AF_INET6` entry is a `sockaddr_in6`.
                    let mask_in6 = unsafe { &*(ifa.ifa_netmask.cast::<libc::sockaddr_in6>()) };
                    mask_in6
                        .sin6_addr
                        .s6_addr
                        .iter()
                        .map(|byte| byte.count_ones() as u8)
                        .sum()
                };
                if let Ok(net) = Ipv6Net::new(ip, prefix) {
                    map.entry(name).or_default().1.push(net);
                }
            }
            _ => {}
        }
    }

    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_at_least_loopback_interface_on_linux() {
        let interfaces = list_interfaces().expect("sysfs + getifaddrs should succeed on Linux");
        let lo = interfaces
            .iter()
            .find(|iface| iface.is_loopback)
            .expect("expected loopback interface");
        assert_eq!(lo.kind, InterfaceKind::Loopback);
    }

    #[test]
    fn reads_host_sysctl_forwarding_without_error() {
        let status = read_sysctl_status();
        assert!(status.ipv4_forwarding.is_some());
    }
}
