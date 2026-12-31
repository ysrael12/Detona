//! Command-line argument definitions (`clap`) following Spec 00, 13, 15, and 16.

use clap::{Parser, Subcommand};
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

        /// Directory storing versioned configuration snapshots for rollback.
        #[arg(long, default_value = "/var/lib/detona/revisions")]
        revisions_dir: PathBuf,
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
        /// Optional specific revision ID (defaults to second-newest revision).
        revision_id: Option<String>,

        /// Directory storing versioned configuration snapshots.
        #[arg(long, default_value = "/var/lib/detona/revisions")]
        revisions_dir: PathBuf,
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

    /// Embedded Web UI & Prometheus `/metrics` server (Spec 16 / ADR-0007).
    Web {
        #[command(subcommand)]
        action: WebCommands,
    },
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
    /// Serve the embedded Web UI SPA, Management API, and `/metrics`.
    Serve {
        /// Explicit bind IP address (wildcard `0.0.0.0`/`::` is forbidden under `vpn_only`).
        #[arg(long)]
        bind: Option<String>,

        /// TCP port to listen on (defaults to `web_ui.port` from config or 8443).
        #[arg(long)]
        port: Option<u16>,

        /// Allow binding `127.0.0.1` for local development/testing without a WireGuard interface.
        #[arg(long)]
        allow_local_dev: bool,

        /// Path to `feeds.presets.toml` for `/api/v1/feeds`.
        #[arg(long, default_value = "configs/feeds.presets.toml")]
        presets: PathBuf,
    },
}

/// WireGuard & IPsec Site-to-Site VPN management subcommands.
#[derive(Debug, Subcommand)]
pub enum VpnCommands {
    /// Generate a native X25519 WireGuard keypair without external `wg` binaries.
    Keygen,

    /// Generate a 256-bit random Pre-Shared Key (PSK) for IPsec Site-to-Site IKEv2 tunnels.
    Psk,

    /// Compile IPsec Site-to-Site tunnels from `detona.toml` into `swanctl.conf` and XFRM VTI commands.
    IpsecRender,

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
