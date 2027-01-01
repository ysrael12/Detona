//! Command-line argument definitions (`clap`) following Spec 00, 13, 15, and 16.

use clap::{Args, Parser, Subcommand};
use std::net::IpAddr;
use std::path::PathBuf;

/// Detona — Linux Edge Firewall CLI & TUI.
#[derive(Debug, Parser)]
#[command(name = "detona", version, about = "Detona Linux Edge Firewall")]
pub struct Cli {
    /// Path to a declarative `detona.toml` configuration file.
    #[arg(short, long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Emit machine-readable JSON output where supported.
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

/// Top-level CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Launch the 5-step TUI Setup Wizard (interfaces, Web UI port, Admin, MFA TOTP, WireGuard).
    Setup {
        /// Output directory where generated `detona.toml`, secrets (`0600`), and `auth.db` are written.
        #[arg(long, default_value = "./detona-bootstrap")]
        output_dir: PathBuf,
    },

    /// Validate syntax and semantic invariants of a `detona.toml` file (exit code 3 on error).
    Validate {
        /// Optional path overriding `--config`.
        #[arg(value_name = "PATH")]
        path: Option<PathBuf>,
    },

    /// Compile and apply `detona.toml` atomically to `table inet detona` (or print ruleset with `--dry-run`).
    Apply {
        /// Compile and print the atomic `nftables` ruleset without touching the kernel (no root needed).
        #[arg(long)]
        dry_run: bool,

        /// Seconds to confirm the new rules before the previous ones return automatically.
        #[arg(long, value_name = "SECONDS", default_value_t = 60, value_parser = clap::value_parser!(u64).range(5..=3600))]
        confirm_timeout: u64,

        /// Keep the new rules at once, without the automatic rollback.
        #[arg(long)]
        no_confirm: bool,

        /// Directory storing versioned configuration snapshots for rollback.
        #[arg(long, default_value = "/var/lib/detona/revisions")]
        revisions_dir: PathBuf,

        /// Control socket of the daemon, which performs the apply when it is running.
        #[arg(long, default_value = "/run/detona/detonad.sock")]
        ipc_socket: PathBuf,
    },

    /// Keep the rules awaiting confirmation in the daemon, for example from a new SSH session.
    Confirm {
        /// Control socket of the daemon.
        #[arg(long, default_value = "/run/detona/detonad.sock")]
        ipc_socket: PathBuf,
    },

    /// Show line diff between `detona.toml` and the latest saved revision.
    Diff {
        /// Directory storing versioned configuration snapshots.
        #[arg(long, default_value = "/var/lib/detona/revisions")]
        revisions_dir: PathBuf,
    },

    /// List stored configuration revisions.
    Revisions {
        /// Directory storing versioned configuration snapshots.
        #[arg(long, default_value = "/var/lib/detona/revisions")]
        revisions_dir: PathBuf,
    },

    /// Roll back `table inet detona` to the previous or a specific revision ID.
    Rollback {
        /// Optional specific revision ID (defaults to the last confirmed one that differs from the active rules).
        revision_id: Option<String>,

        /// Directory storing versioned configuration snapshots.
        #[arg(long, default_value = "/var/lib/detona/revisions")]
        revisions_dir: PathBuf,

        /// Control socket of the daemon, which performs the rollback when it is running.
        #[arg(long, default_value = "/run/detona/detonad.sock")]
        ipc_socket: PathBuf,
    },

    /// Native WireGuard VPN utilities (X25519 keygen and client peer QR/`.conf` provisioning).
    Vpn {
        #[command(subcommand)]
        action: VpnCommands,
    },

    /// List Linux network interfaces natively without external CLI binaries.
    Interfaces,

    /// Observe live packets in dry-run mode against the configured policy engine.
    Observe {
        /// Target network interface (opens the TUI selector if omitted).
        interface: Option<String>,

        /// Optional libpcap BPF filter expression (also reads `DETONA_BPF`).
        #[arg(long, value_name = "EXPR")]
        bpf: Option<String>,
    },

    /// Replay a `.pcap` file offline against the policy engine without requiring root.
    Replay {
        /// Path to the `.pcap` capture file.
        #[arg(long, value_name = "FILE")]
        pcap: PathBuf,

        /// Suppress per-packet output and print only the final summary.
        #[arg(short, long)]
        quiet: bool,
    },

    /// Launch the interactive `ratatui` TUI interface selector & live observer.
    Tui,

    /// Launch the 6-tab `ratatui` NGFW Edge Dashboard (Overview, Live Traffic, Policies, Sessions, Security, Capture).
    Dashboard {
        /// Optional path to `feeds.presets.toml` to populate the Security tab.
        #[arg(long, default_value = "configs/feeds.presets.toml")]
        presets: PathBuf,
    },

    /// Inspect and filter the curated free threat-intelligence feed presets (Spec 08).
    Feeds {
        #[command(subcommand)]
        action: FeedsCommands,
    },

    /// Offline DPI & Domain Suffix Trie inspection tester (Spec 10).
    Dpi {
        #[command(subcommand)]
        action: DpiCommands,
    },

    /// Embedded Web UI (HTMX + Three.js 3D VPN Topology) & Prometheus `/metrics` server (Spec 16 / ADR-0007).
    Web {
        #[command(subcommand)]
        action: WebCommands,
    },

    /// Show the latest events, including packets logged by the rules. Needs the running daemon.
    Events {
        /// How many events to show, up to the 1000 kept in memory.
        #[arg(long, default_value_t = 50)]
        limit: usize,

        /// Control socket of the daemon.
        #[arg(long, default_value = "/run/detona/detonad.sock")]
        ipc_socket: PathBuf,
    },

    /// Show or lift automatic bans (DoS and port-scan limits). Needs the running daemon.
    Bans {
        /// Address to unblock. Without it, the blocked addresses are listed.
        #[arg(long, value_name = "IP")]
        unban: Option<IpAddr>,

        /// Control socket of the daemon.
        #[arg(long, default_value = "/run/detona/detonad.sock")]
        ipc_socket: PathBuf,
    },

    /// Start the Detona daemon: enforces the rules and serves the control socket, probes, feeds, and Web UI.
    Daemon(DaemonArgs),
}

/// Options of `detona daemon`.
#[derive(Debug, Args)]
pub struct DaemonArgs {
    /// Path to the control-plane Unix socket [default: /run/detona/detonad.sock].
    #[arg(long)]
    pub ipc_socket: Option<PathBuf>,

    /// Path to the rotating JSONL security event log; packets go to `traffic.jsonl` beside it [default: /var/log/detona/events.jsonl].
    #[arg(long)]
    pub event_log: Option<PathBuf>,

    /// Directory storing versioned configuration snapshots.
    #[arg(long, default_value = "/var/lib/detona/revisions")]
    pub revisions_dir: PathBuf,

    /// Address of the Web UI [default: address of the WireGuard tunnel with role `management`].
    #[arg(long, value_name = "IP")]
    pub web_bind: Option<IpAddr>,

    /// Credential store created by `detona setup`.
    #[arg(long, default_value = "/var/lib/detona/auth.db")]
    pub auth_db: PathBuf,

    /// Simulate on loopback with demo accounts. Never touches the kernel, the config, or the network.
    #[arg(long)]
    pub allow_local_dev: bool,

    /// Path to `feeds.presets.toml`.
    #[arg(long, default_value = "configs/feeds.presets.toml")]
    pub presets: PathBuf,

    /// Feed profile to download and enforce (`none` downloads nothing).
    #[arg(long, default_value = "security_core")]
    pub feed_profile: String,

    /// Directory keeping the last good copy of each feed.
    #[arg(long, default_value = "/var/lib/detona/feeds")]
    pub feeds_dir: PathBuf,
}

/// Threat Intelligence Feed CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum FeedsCommands {
    /// List curated free IP, Domain, JA3, and GeoIP feeds from `feeds.presets.toml`.
    List {
        /// Filter by profile (`security_core`, `privacy_and_ads`, `aggressive`).
        #[arg(long)]
        profile: Option<String>,

        /// Path to the feed presets TOML catalog.
        #[arg(long, default_value = "configs/feeds.presets.toml")]
        presets: PathBuf,
    },
}

/// DPI inspection CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum DpiCommands {
    /// Evaluate a domain against wildcard block patterns via `DomainSuffixTrie` + `DpiInspector`.
    Test {
        /// Domain name to inspect (e.g., `ads.tracker.example.com`).
        #[arg(long)]
        domain: String,

        /// Wildcard or exact domain patterns to block (can be passed multiple times).
        #[arg(long = "block")]
        block_patterns: Vec<String>,
    },
}

/// Embedded Web UI server subcommands.
#[derive(Debug, Subcommand)]
pub enum WebCommands {
    /// Preview the Web UI in simulation: rules are never applied. Use `detona daemon` to enforce them.
    Serve(WebServeArgs),
}

/// Options of `detona web serve`.
#[derive(Debug, Args)]
pub struct WebServeArgs {
    /// Address to listen on [default: address of the WireGuard tunnel with role `management`].
    #[arg(long, value_name = "IP")]
    pub bind: Option<IpAddr>,

    /// TCP port to listen on (defaults to `web_ui.port` from config or 8443).
    #[arg(long)]
    pub port: Option<u16>,

    /// Credential store created by `detona setup`.
    #[arg(long, default_value = "/var/lib/detona/auth.db")]
    pub auth_db: PathBuf,

    /// Use demo accounts without MFA. Only allowed on loopback.
    #[arg(long)]
    pub allow_local_dev: bool,

    /// Path to `feeds.presets.toml`.
    #[arg(long, default_value = "configs/feeds.presets.toml")]
    pub presets: PathBuf,
}

/// WireGuard & IPsec Site-to-Site VPN management subcommands.
#[derive(Debug, Subcommand)]
pub enum VpnCommands {
    /// Generate a native X25519 WireGuard keypair without external `wg` binaries.
    Keygen,

    /// Generate a 256-bit random Pre-Shared Key (PSK) for IPsec Site-to-Site IKEv2 tunnels.
    Psk,

    /// Manage OpenVPN certificates and client profiles.
    Openvpn {
        /// Tunnel name, from `[[vpn.openvpn]]`.
        tunnel: String,

        #[command(subcommand)]
        action: OpenVpnCommands,
    },

    /// Compile IPsec Site-to-Site tunnels from `detona.toml` into `swanctl.conf` and XFRM VTI commands.
    IpsecRender {
        /// Write a usable `swanctl.conf` with the real keys, mode 0600. Without it, keys are hidden.
        #[arg(long, value_name = "FILE")]
        output: Option<PathBuf>,
    },

    /// Provision a WireGuard management peer and render its split-tunnel `.conf` + terminal QR code.
    PeerAdd {
        /// Peer display name (e.g., `admin-laptop`).
        name: String,

        /// Public endpoint of the gateway (e.g., `203.0.113.10:51820`).
        #[arg(long, default_value = "203.0.113.10:51820")]
        endpoint: String,

        /// Tunnel server subnet (e.g., `10.250.0.1/24`).
        #[arg(long, default_value = "10.250.0.1/24")]
        address: String,

        /// UDP listen port.
        #[arg(long, default_value_t = 51820)]
        port: u16,
    },
}

/// Operations on one OpenVPN tunnel.
#[derive(Debug, Subcommand)]
pub enum OpenVpnCommands {
    /// Create the certificate authority and the server certificate.
    Init,
    /// Print the server configuration.
    Server,
    /// Issue a client certificate and write its `.ovpn` profile, mode 0600.
    AddClient {
        name: String,
        /// Profile to create. It holds the only copy of the client's private key.
        #[arg(long, value_name = "FILE")]
        output: PathBuf,
    },
    /// Revoke a client certificate.
    RevokeClient { name: String },
    /// List issued certificates.
    Clients,
}
