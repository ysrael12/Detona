//! Native Linux networking primitives: interface discovery, QoS (`tc`), and Multi-WAN routing.

pub mod interfaces;
pub mod qos;
pub mod routing;
mod tool;

pub use interfaces::{
    InterfaceKind, NetError, NetworkInterface, SysctlStatus, list_interfaces, read_sysctl_status,
};
pub use qos::install_qos;
pub use routing::{
    GatewayHealthTracker, GatewayState, GatewayStatus, GatewayTransition, ProbeSample,
    install_policy_routing, refresh_routes, strict_rp_filter,
};
