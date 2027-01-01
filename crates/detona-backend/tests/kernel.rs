//! Runs the compiled ruleset in the real kernel, inside unprivileged throwaway namespaces.
//!
//! The host ruleset is never touched. Tests are skipped where user namespaces, `nft`, or `ip` are missing.

use detona_backend::{EnforcementBackend, NftablesBackend};
use detona_core::{Action, Direction, Engine, FirewallConfig, PacketInfo, Protocol, TcpFlags};
use std::env;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

const SANDBOX_ENV: &str = "DETONA_TEST_SANDBOX";
const CASES_ENV: &str = "DETONA_TEST_CASES";
const SERVER_ENV: &str = "DETONA_TEST_SERVER";
const PORTS: std::ops::RangeInclusive<u16> = 2000..=2030;

/// Re-runs the calling test inside fresh user, network, and mount namespaces.
/// Returns `true` in the sandboxed copy, `false` in the outer process once the copy has passed.
fn enter_sandbox(test: &str) -> bool {
    if env::var(SANDBOX_ENV).as_deref() == Ok(test) {
        return true;
    }
    let usable = Command::new("unshare")
        .args(["-rnm", "sh", "-c", "nft list tables && ip link"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !usable {
        eprintln!("skipping {test}: unprivileged namespaces, nft, or ip unavailable");
        return false;
    }
    let out = Command::new("unshare")
        .arg("-rnm")
        .arg(env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .env(SANDBOX_ENV, test)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    false
}

fn sh(script: &str) {
    let out = Command::new("sh").args(["-ec", script]).output().unwrap();
    assert!(
        out.status.success(),
        "{script}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

const CONFIG: &str = r#"
schema_version = 1
[system]
enable_ipv4_forwarding = true
enable_ipv6_forwarding = true
anti_lockout_ports = [2030]
[defaults]
action = { type = "drop" }
log_default_deny = false
[[zones]]
name = "LAN"
members = ["g0"]
allow_mgmt_input = true
[[zones]]
name = "WAN"
members = ["g1"]
[objects.addresses]
pool = { type = "range", start = "10.0.0.2", end = "10.0.0.6" }
others = { type = "range", start = "10.0.0.3", end = "10.0.0.6" }
partner = { type = "fqdn", hostname = "partner.example.com", min_ttl_secs = 60 }
[objects.services]
low = { protocol = "tcp", dst_ports = [{ start = 2010, end = 2012 }] }
from_low = { protocol = "udp", src_ports = [{ start = 1024, end = 1100 }] }
[objects.schedules]
always = { kind = "recurring", days = ["Mon","Tue","Wed","Thu","Fri","Sat","Sun"], start = "00:00:00", end = "23:59:59" }
past = { kind = "one_time", start = "2020-01-01T00:00:00", end = "2020-01-02T00:00:00" }
"#;

/// Rule bodies; IDs follow the array order starting at 1.
const RULES: &[(&str, &str)] = &[
    // No rule allows ICMPv6: the IPv6 cases only work if neighbor discovery is always accepted.
    ("accept", "protocol = \"icmp\""),
    (
        "drop",
        "floating = true\nprotocol = \"tcp\"\ndestination_port = { start = 2000, end = 2000 }",
    ),
    (
        "accept",
        "protocol = \"tcp\"\ndestination_port = { start = 2000, end = 2000 }",
    ),
    ("accept", "destination_port = { start = 2001, end = 2001 }"),
    (
        "accept",
        "origin_ip = \"2001:db8:1::2\"\ndestination_port = { start = 2002, end = 2002 }",
    ),
    (
        "accept",
        "src_addr = { items = [\"pool\"] }\ndestination_port = { start = 2003, end = 2003 }",
    ),
    (
        "accept",
        "src_addr = { items = [\"partner\"] }\ndestination_port = { start = 2004, end = 2004 }",
    ),
    (
        "accept",
        "src_addr = { items = [\"others\"], invert = true }\ndestination_port = { start = 2005, end = 2005 }",
    ),
    (
        "accept",
        "schedule = \"always\"\ndestination_port = { start = 2006, end = 2006 }",
    ),
    (
        "accept",
        "schedule = \"past\"\ndestination_port = { start = 2007, end = 2007 }",
    ),
    (
        "accept",
        "direction = \"input\"\ndestination_port = { start = 2008, end = 2008 }",
    ),
    (
        "accept",
        "src_zone = \"LAN\"\ndst_zone = \"WAN\"\ndestination_port = { start = 2009, end = 2009 }",
    ),
    (
        "accept",
        "protocol = \"tcp\"\ndestination_port = { start = 2010, end = 2014 }\nservices = { items = [\"low\"], invert = true }",
    ),
    (
        "accept",
        "services = { items = [\"from_low\"] }\ndestination_port = { start = 2015, end = 2015 }",
    ),
    (
        "accept",
        "origin_ip = \"10.0.0.9\"\nsrc_addr = { items = [\"10.0.0.0/8\"] }\ndestination_port = { start = 2016, end = 2016 }",
    ),
];

fn config() -> FirewallConfig {
    let mut raw = CONFIG.to_owned();
    for (i, (action, body)) in RULES.iter().enumerate() {
        let id = i + 1;
        raw.push_str(&format!(
            "[[policies]]\nid = {id}\nname = \"r{id}\"\naction = {{ type = \"{action}\" }}\n{body}\n"
        ));
    }
    FirewallConfig::from_toml_str(&raw).unwrap()
}

#[derive(Debug, Clone, Copy)]
struct Case {
    protocol: Protocol,
    source_port: u16,
    target: SocketAddr,
    direction: Direction,
}

fn cases() -> Vec<Case> {
    let targets: [(&str, Direction); 4] = [
        ("10.0.0.1", Direction::Input),
        ("10.9.0.2", Direction::Forward),
        ("2001:db8:1::1", Direction::Input),
        ("2001:db8:9::2", Direction::Forward),
    ];
    let mut out = Vec::new();
    for (ip, direction) in targets {
        let ip: IpAddr = ip.parse().unwrap();
        for port in PORTS {
            for (protocol, source_port) in [
                (Protocol::Tcp, 0),
                (Protocol::Udp, 0),
                (Protocol::Udp, 1024 + port - PORTS.start()),
            ] {
                out.push(Case {
                    protocol,
                    source_port,
                    target: SocketAddr::new(ip, port),
                    direction,
                });
            }
        }
    }
    out
}

fn packet(case: &Case, seq: usize) -> PacketInfo {
    let source_port = match case.source_port {
        0 => 40_000 + u16::try_from(seq).unwrap(),
        fixed => fixed,
    };
    PacketInfo {
        timestamp_ns: 0,
        direction: Some(case.direction),
        interface: Some("g0".to_owned()),
        out_interface: (case.direction == Direction::Forward).then(|| "g1".to_owned()),
        src_mac: None,
        dst_mac: None,
        vlan_id: None,
        protocol: case.protocol,
        origin_port: Some(source_port),
        destination_port: Some(case.target.port()),
        origin_ip: if case.target.is_ipv4() {
            "10.0.0.2"
        } else {
            "2001:db8:1::2"
        }
        .parse()
        .unwrap(),
        destination_ip: case.target.ip(),
        ttl: 64,
        dscp: 0,
        is_fragment: false,
        tcp_flags: (case.protocol == Protocol::Tcp).then_some(TcpFlags::SYN),
        icmp_type_code: None,
        anomaly: None,
        size: 60,
    }
}

fn serve() {
    let mut threads = Vec::new();
    for port in PORTS {
        let tcp = TcpListener::bind(("::", port)).unwrap();
        threads.push(thread::spawn(move || while tcp.accept().is_ok() {}));
        let udp = UdpSocket::bind(("::", port)).unwrap();
        threads.push(thread::spawn(move || {
            let mut buf = [0u8; 16];
            while let Ok((n, from)) = udp.recv_from(&mut buf) {
                let _ = udp.send_to(&buf[..n], from);
            }
        }));
    }
    println!("ready");
    std::io::stdout().flush().unwrap();
    // Exits with the parent, which holds the other end of stdin.
    let _ = std::io::stdin().read(&mut [0u8; 1]);
}

fn reachable(case: &Case) -> bool {
    let timeout = Duration::from_millis(1500);
    if case.protocol == Protocol::Tcp {
        return TcpStream::connect_timeout(&case.target, timeout).is_ok();
    }
    let any = if case.target.is_ipv4() {
        "0.0.0.0"
    } else {
        "::"
    };
    let Ok(sock) = UdpSocket::bind(format!(
        "{}:{}",
        if any == "::" { "[::]" } else { any },
        case.source_port
    )) else {
        panic!("cannot bind source port {}", case.source_port);
    };
    sock.set_read_timeout(Some(timeout)).unwrap();
    sock.connect(case.target).unwrap();
    sock.send(b"x").is_ok() && sock.recv(&mut [0u8; 4]).is_ok()
}

/// Helper process: runs the echo server when asked to by [`Lab`]. A no-op otherwise.
#[test]
fn helper_server() {
    if env::var_os(SERVER_ENV).is_some() {
        serve();
    }
}

/// Helper process: tries every case from the client namespace. A no-op otherwise.
#[test]
fn helper_client() {
    if env::var_os(CASES_ENV).is_none() {
        return;
    }
    // Fixed source ports repeat across targets, so targets run one after the other.
    for group in cases().chunks(cases().len() / 4) {
        let results: Vec<bool> = thread::scope(|s| {
            let handles: Vec<_> = group
                .iter()
                .map(|c| s.spawn(move || reachable(c)))
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for ok in results {
            println!("result {ok}");
        }
    }
}

struct Server(Child);

impl Server {
    fn start(prefix: &[&str]) -> Self {
        let exe = env::current_exe().unwrap();
        let mut cmd = match prefix.split_first() {
            Some((bin, args)) => {
                let mut cmd = Command::new(bin);
                cmd.args(args).arg(exe);
                cmd
            }
            None => Command::new(exe),
        };
        let mut child = cmd
            .args(["--exact", "helper_server", "--nocapture"])
            .env(SERVER_ENV, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        assert!(
            lines.any(|l| l.unwrap().contains("ready")),
            "server did not start"
        );
        Self(child)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn build_lab() {
    sh("mount -t tmpfs t /run
        ip netns add lan; ip netns add wan
        ip link add g0 type veth peer name e0 netns lan
        ip link add g1 type veth peer name e1 netns wan
        ip addr add 10.0.0.1/24 dev g0; ip addr add 2001:db8:1::1/64 dev g0 nodad
        ip addr add 10.9.0.1/24 dev g1; ip addr add 2001:db8:9::1/64 dev g1 nodad
        ip link set lo up; ip link set g0 up; ip link set g1 up
        ip -n lan addr add 10.0.0.2/24 dev e0; ip -n lan addr add 2001:db8:1::2/64 dev e0 nodad
        ip -n wan addr add 10.9.0.2/24 dev e1; ip -n wan addr add 2001:db8:9::2/64 dev e1 nodad
        ip -n lan link set lo up; ip -n lan link set e0 up; ip -n wan link set e1 up
        ip -n lan route add default via 10.0.0.1; ip -n lan route add default via 2001:db8:1::1
        ip -n wan route add default via 10.9.0.1; ip -n wan route add default via 2001:db8:9::1
        echo 0 > /proc/sys/net/ipv4/ip_forward
        echo 0 > /proc/sys/net/ipv6/conf/all/forwarding");
}

#[test]
fn kernel_and_engine_reach_the_same_verdict() {
    if !enter_sandbox("kernel_and_engine_reach_the_same_verdict") {
        return;
    }
    build_lab();
    let cfg = config();
    let mut backend = NftablesBackend::new();
    backend.apply(&cfg).unwrap();
    let _gateway = Server::start(&[]);
    let _wan = Server::start(&["ip", "netns", "exec", "wan"]);

    let client = Command::new("ip")
        .args(["netns", "exec", "lan"])
        .arg(env::current_exe().unwrap())
        .args(["--exact", "helper_client", "--nocapture"])
        .env(CASES_ENV, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&client.stdout);
    let kernel: Vec<bool> = stdout
        .lines()
        .filter_map(|l| l.trim().rsplit_once("result ").map(|(_, v)| v == "true"))
        .collect();
    let cases = cases();
    assert_eq!(
        kernel.len(),
        cases.len(),
        "{stdout}{}",
        String::from_utf8_lossy(&client.stderr)
    );

    let mut mismatches = Vec::new();
    for (seq, (case, &accepted)) in cases.iter().zip(&kernel).enumerate() {
        // A fresh engine per case: conntrack state from one flow must not affect the next.
        let decision = Engine::try_from_config(&cfg)
            .unwrap()
            .decide(&packet(case, seq));
        if (decision.action == Action::Accept) != accepted {
            mismatches.push(format!(
                "kernel accepted={accepted}, engine={decision:?}, {case:?}"
            ));
        }
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
    assert!(
        kernel.iter().any(|a| *a) && kernel.iter().any(|a| !*a),
        "cases must cover both verdicts"
    );

    let counters = backend.read_counters().unwrap().unwrap();
    assert!(
        counters.accepted > 0 && counters.dropped > 0,
        "{counters:?}"
    );
    assert!(
        counters.rules[&2].0 > 0,
        "floating rule was hit: {counters:?}"
    );
}

#[test]
fn applying_again_keeps_blocklists_and_remaining_ban_time() {
    if !enter_sandbox("applying_again_keeps_blocklists_and_remaining_ban_time") {
        return;
    }
    let mut backend = NftablesBackend::new();
    assert_eq!(backend.read_counters().unwrap(), None);
    backend.apply(&config()).unwrap();
    let nets = ["198.51.100.0/24", "198.51.100.7/32", "203.0.113.9/32"].map(|n| n.parse().unwrap());
    backend.sync_dynamic_set("threat_v4", &nets).unwrap();
    backend
        .sync_dynamic_set("threat_out_v6", &["2001:db8:bad::/48".parse().unwrap()])
        .unwrap();
    assert!(backend.sync_dynamic_set("zone_LAN", &nets).is_err());
    sh("nft add element inet detona autobanned_v4 '{ 192.0.2.66 timeout 1h }'");

    backend.apply(&config()).unwrap();

    let list = |set: &str| {
        let out = Command::new("nft")
            .args(["list", "set", "inet", "detona", set])
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    let threats = list("threat_v4");
    assert!(
        threats.contains("198.51.100.0/24") && threats.contains("203.0.113.9"),
        "{threats}"
    );
    assert!(list("threat_out_v6").contains("2001:db8:bad::/48"));
    let bans = list("autobanned_v4");
    assert!(
        bans.contains("192.0.2.66 timeout") && bans.contains("expires"),
        "{bans}"
    );

    backend.teardown().unwrap();
    assert_eq!(backend.read_counters().unwrap(), None);
}

#[test]
fn kernel_loads_the_edge_example() {
    if !enter_sandbox("kernel_loads_the_edge_example") {
        return;
    }
    let example = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../configs/detona.edge.example.toml"
    );
    let cfg = FirewallConfig::from_file(std::path::Path::new(example)).unwrap();
    assert!(!cfg.vpn.ipsec.is_empty(), "the example must cover IPsec");
    NftablesBackend::new().apply(&cfg).unwrap();
}

#[test]
fn kernel_enforces_zone_and_conntrack_settings() {
    if !enter_sandbox("kernel_enforces_zone_and_conntrack_settings") {
        return;
    }
    build_lab();
    let sysctl = |key: &str| {
        let raw = std::fs::read_to_string(format!("/proc/sys/net/{key}")).unwrap();
        raw.trim().to_owned()
    };
    let _gateway = Server::start(&[]);
    // Opened before connection tracking starts, so the kernel never sees its SYN.
    let mut client = Command::new("ip")
        .args(["netns", "exec", "lan", "bash", "-c"])
        .arg("exec 3<>/dev/tcp/10.0.0.1/2001; echo open; read -r _; echo late >&3; sleep 1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(client.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line.trim(), "open");

    let mut cfg = config();
    cfg.conntrack.max_sessions_per_src_ip = 3;
    cfg.conntrack.udp_unreplied_secs = 17;
    let mut backend = NftablesBackend::new();
    let established = sysctl("netfilter/nf_conntrack_tcp_timeout_established");
    backend.apply(&cfg).unwrap();

    assert_eq!(sysctl("ipv4/ip_forward"), "1");
    assert_eq!(sysctl("ipv6/conf/all/forwarding"), "1");
    assert_eq!(sysctl("netfilter/nf_conntrack_udp_timeout"), "17");
    assert_eq!(
        sysctl("netfilter/nf_conntrack_tcp_timeout_established"),
        "3600"
    );

    let hits = |comment: &str| -> u64 {
        let out = Command::new("nft")
            .args(["list", "table", "inet", "detona"])
            .output()
            .unwrap();
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .filter(|l| l.contains(&format!("\"{comment}\"")))
            .filter_map(|l| {
                l.split("packets ")
                    .nth(1)?
                    .split(' ')
                    .next()?
                    .parse::<u64>()
                    .ok()
            })
            .sum()
    };
    client.stdin.take().unwrap().write_all(b"go\n").unwrap();
    client.wait().unwrap();
    assert!(hits("detona:strict_tcp") > 0);

    // The fourth concurrent session of one source is refused, the first three are not.
    sh("ip netns exec lan bash -c '
          for i in 1 2 3; do exec {fd}<>/dev/tcp/10.0.0.1/2001; done
          ! timeout 1 bash -c \"exec 9<>/dev/tcp/10.0.0.1/2001\" 2>/dev/null'");
    assert!(hits("detona:max_per_src") > 0);

    // The address lives behind g1, so strict mode refuses it on g0. A route makes it legitimate.
    let spoof = "ip -n lan addr replace 10.9.0.77/32 dev e0
        ip netns exec lan ping -c1 -W1 -I 10.9.0.77 10.0.0.1 >/dev/null";
    assert_eq!(hits("detona:rpf=zone_LAN"), 0);
    sh(&format!("! ( {spoof} )"));
    assert!(hits("detona:rpf=zone_LAN") > 0);
    sh(&format!("ip route add 10.9.0.77/32 dev g0; {spoof}"));

    backend.teardown().unwrap();
    assert_eq!(sysctl("ipv4/ip_forward"), "0");
    assert_eq!(
        sysctl("netfilter/nf_conntrack_tcp_timeout_established"),
        established
    );
}
