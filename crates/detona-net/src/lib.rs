//! Native Linux networking primitives (interface discovery, metadata, and future Netlink/NAT/QoS).

pub mod interfaces;

pub use interfaces::{NetError, NetworkInterface, list_interfaces};
