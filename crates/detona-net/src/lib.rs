//! Native Linux networking primitives (interface discovery, kinds, and forwarding/uRPF sysctls).

pub mod interfaces;

pub use interfaces::{
    InterfaceKind, NetError, NetworkInterface, SysctlStatus, list_interfaces, read_sysctl_status,
};
