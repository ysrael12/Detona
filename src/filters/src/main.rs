use filters::capture::{observe_live, observe_pcap_file};
use filters::engine::Engine;
use filters::rules::{Action, Rule};
use filters::utils_types::{PortRange, Protocol};
use std::error::Error;
use std::io::{Error as IoError, ErrorKind};

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let target = args.next().ok_or_else(usage_error)?;

    let engine = example_engine();

    if target == "--pcap" {
        let path = args.next().ok_or_else(usage_error)?;
        if args.next().is_some() {
            return Err(usage_error().into());
        }
        observe_pcap_file(&path, &engine)
    } else {
        if args.next().is_some() {
            return Err(usage_error().into());
        }
        observe_live(&target, &engine)
    }
}

fn example_engine() -> Engine {
    let rules = vec![
        Rule {
            action: Action::Accept,
            protocol: Some(Protocol::Tcp),
            origin_port: None,
            destination_port: Some(PortRange { start: 22, end: 22 }),
            origin_ip: None,
            destination_ip: None,
            interface: None,
        },
        Rule {
            action: Action::Accept,
            protocol: Some(Protocol::Tcp),
            origin_port: None,
            destination_port: Some(PortRange {
                start: 443,
                end: 443,
            }),
            origin_ip: None,
            destination_ip: None,
            interface: None,
        },
    ];

    Engine::new(rules)
}

fn usage_error() -> IoError {
    IoError::new(
        ErrorKind::InvalidInput,
        "usage: filters <interface> | filters --pcap <capture.pcap>",
    )
}
