//! Command-line argument definitions (`clap`) following Spec 00.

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
    /// Validate syntax and semantic invariants of a `detona.toml` file (exit code 3 on error).
    Validate {
        /// Optional path overriding `--config`.
        #[arg(value_name = "PATH")]
        path: Option<PathBuf>,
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
}
