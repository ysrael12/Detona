//! Native Linux networking primitives: interface discovery, QoS (`tc`), and Multi-WAN routing.

pub mod interfaces;
pub mod nflog;
pub mod qos;
pub mod routing;
mod tool;

pub use interfaces::{
    InterfaceKind, NetError, NetworkInterface, SysctlStatus, interface_name, list_interfaces,
    read_sysctl_status,
};
pub use nflog::{LoggedPacket, NflogReader};
pub use qos::install_qos;
pub use routing::{
    GatewayHealthTracker, GatewayState, GatewayStatus, GatewayTransition, ProbeSample,
    install_policy_routing, refresh_routes, strict_rp_filter,
};
