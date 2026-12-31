//! Native Linux networking primitives: interface discovery, QoS (`tc`), and Multi-WAN/SD-WAN routing.

pub mod interfaces;
pub mod qos;
pub mod routing;

pub use interfaces::{
    InterfaceKind, NetError, NetworkInterface, SysctlStatus, list_interfaces, read_sysctl_status,
};
pub use qos::{
    CompiledQosPlan, InterfaceBandwidth, QosConfig, QosError, QosRule, QueueDiscipline,
    ShaperMode, ShaperProfile, TcCompiler,
};
pub use routing::{
    GatewayHealthTracker, GatewayState, GatewayStatus, GatewayTransition, MultiWanPlan,
    MultiWanPlanner, ProbeSample, RoutingConfig, RoutingError, SdWanRule, SlaProbeConfig,
    SteeringStrategy, WanGateway,
};
