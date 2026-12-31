use clap::Parser;
use color_eyre::Result;
use detona_cli::cli::Cli;
use std::process::ExitCode;

fn main() -> Result<ExitCode> {
    color_eyre::install()?;
    let cli = Cli::parse();
    detona_cli::run(cli)
}
