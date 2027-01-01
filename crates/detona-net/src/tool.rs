//! Runs `ip` and `tc` without a shell.

use crate::interfaces::NetError;
use std::io::Write;
use std::process::{Command, Stdio};

/// Runs `program`, feeding it `input`, and returns its standard output.
pub(crate) fn run_tool(program: &str, args: &[&str], input: &str) -> Result<String, NetError> {
    let failed = |detail: String| NetError::Tool {
        cmd: format!("{program} {}", args.join(" ")),
        detail,
    };
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| failed(e.to_string()))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input.as_bytes())
            .map_err(|e| failed(e.to_string()))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| failed(e.to_string()))?;
    if !out.status.success() {
        return Err(failed(
            String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
