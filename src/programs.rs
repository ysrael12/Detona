use color_eyre::{Result, eyre::eyre};
use regex::Regex;
use std::process::Command;

pub fn list_interfaces() -> Result<Vec<String>> {
    let link_output = Command::new("ip").args(["-o", "link", "show"]).output()?;

    if !link_output.status.success() {
        let error = String::from_utf8_lossy(&link_output.stderr);
        return Err(eyre!("ip command failed: {error}"));
    }

    let links = String::from_utf8_lossy(&link_output.stdout);
    let re = Regex::new(r"^\d+:\s+([^:@\s]+)")?;

    let interfaces: Vec<String> = links
        .lines()
        .filter_map(|line| re.captures(line).map(|capture| capture[1].to_string()))
        .collect();

    Ok(interfaces)
}
