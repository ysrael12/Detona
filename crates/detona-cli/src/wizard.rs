//! 5-step interactive `ratatui` Bootstrap Setup Wizard (Spec 16 / ADR-0007).
//!
//! Configures: (1) Interfaces & Zones, (2) Web UI port & bind policy, (3) Admin Argon2id account,
//! (4) Mandatory MFA TOTP (QR Code + 6-digit verification + recovery codes), and (5) WireGuard
//! `wg-mgmt` tunnel + first peer QR Code / `.conf`.

use chrono::{Datelike, Utc};
use color_eyre::Result;
use detona_core::{
    Action, AuthPolicyConfig, ConntrackConfig, DefaultsConfig, Direction, FirewallConfig, IpMatch,
    MatchList, NatRule, ObjectsConfig, PolicyRule, QosConfig, RoutingConfig, RpfMode,
    SUPPORTED_SCHEMA_VERSION, SecurityZoneConfig, SystemConfig, TunnelRole, UiBindPolicy,
    VpnConfig, WebUiConfig, WireGuardTunnelConfig, ZoneName,
};
use detona_net::NetworkInterface;
use detona_obs::write_atomic;
use detona_vpn::{
    ClientProfileBundle, PeerProvisionRequest, WireGuardProvider, generate_x25519_keypair,
    write_secret_file_0600,
};
use detona_web::{AdminEnrollment, Authenticator, verify_totp_at};
use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEventKind};
use ratatui::prelude::*;
use ratatui::widgets::{Block, BorderType, Borders, Paragraph, Wrap};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Final persisted artifacts produced by completing [`SetupWizard`].
#[derive(Debug, Clone)]
pub struct SetupOutput {
    pub config_path: PathBuf,
    pub auth_db_path: PathBuf,
    pub wg_key_path: PathBuf,
    pub tls_cert_path: PathBuf,
    /// SHA-256 of the certificate, as browsers display it.
    pub tls_fingerprint: String,
    pub peer_bundle: ClientProfileBundle,
    pub recovery_codes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WizardStep {
    Interfaces,
    WebUi,
    AdminAccount,
    MfaVerify,
    WireGuard,
    Complete,
}

/// Interactive 5-step TUI bootstrap wizard.
pub struct SetupWizard {
    step: WizardStep,
    output_dir: PathBuf,
    available_ifaces: Vec<String>,
    // Step 1: Interfaces
    wan_iface: String,
    lan_iface: String,
    dmz_iface: String,
    // Step 2: Web UI
    ui_port: String,
    bind_vpn_only: bool,
    // Step 3: Admin
    admin_user: String,
    admin_pass: String,
    admin_pass_confirm: String,
    // Step 4: MFA
    enrollment: Option<AdminEnrollment>,
    totp_input: String,
    // Step 5: WireGuard
    wg_port: String,
    wg_subnet: String,
    wg_endpoint: String,
    wg_peer_name: String,
    // UI state
    active_field: usize,
    error_banner: Option<String>,
    cancelled: bool,
    output: Option<SetupOutput>,
}

impl SetupWizard {
    /// Initializes the wizard with sensible defaults derived from discovered Linux interfaces.
    #[must_use]
    pub fn new(interfaces: &[NetworkInterface], output_dir: PathBuf) -> Self {
        let names: Vec<String> = interfaces
            .iter()
            .filter(|i| !i.is_loopback)
            .map(|i| i.name.clone())
            .collect();
        let wan_iface = names.first().cloned().unwrap_or_else(|| "eth0".to_owned());
        let lan_iface = names.get(1).cloned().unwrap_or_else(|| "eth1".to_owned());
        let dmz_iface = names.get(2).cloned().unwrap_or_default();

        Self {
            step: WizardStep::Interfaces,
            output_dir,
            available_ifaces: names,
            wan_iface,
            lan_iface,
            dmz_iface,
            ui_port: "8443".to_owned(),
            bind_vpn_only: true,
            admin_user: "netadmin".to_owned(),
            admin_pass: String::new(),
            admin_pass_confirm: String::new(),
            enrollment: None,
            totp_input: String::new(),
            wg_port: "51820".to_owned(),
            wg_subnet: "10.250.0.1/24".to_owned(),
            wg_endpoint: "203.0.113.10:51820".to_owned(),
            wg_peer_name: "admin-laptop".to_owned(),
            active_field: 0,
            error_banner: None,
            cancelled: false,
            output: None,
        }
    }

    /// Runs the interactive TUI loop until completed or cancelled (`Esc`).
    ///
    /// # Errors
    /// Propagates terminal I/O or filesystem errors.
    pub fn run(mut self, terminal: &mut DefaultTerminal) -> Result<Option<SetupOutput>> {
        loop {
            terminal.draw(|frame| self.draw(frame))?;

            if self.cancelled {
                return Ok(None);
            }
            if self.step == WizardStep::Complete {
                return Ok(self.output);
            }

            if let Event::Key(key) = event::read()?
                && key.kind == KeyEventKind::Press
            {
                self.handle_key(key.code);
            }
        }
    }

    fn handle_key(&mut self, code: KeyCode) {
        self.error_banner = None;
        match code {
            KeyCode::Esc => {
                self.cancelled = true;
            }
            KeyCode::Tab | KeyCode::Down => {
                let count = self.field_count();
                if count > 0 {
                    self.active_field = (self.active_field + 1) % count;
                }
            }
            KeyCode::BackTab | KeyCode::Up => {
                let count = self.field_count();
                if count > 0 {
                    self.active_field = if self.active_field == 0 {
                        count - 1
                    } else {
                        self.active_field - 1
                    };
                }
            }
            KeyCode::Enter => self.advance_step(),
            KeyCode::Backspace => {
                if let Some(buf) = self.current_field_mut() {
                    buf.pop();
                }
            }
            KeyCode::Char(' ') if self.step == WizardStep::WebUi && self.active_field == 1 => {
                self.bind_vpn_only = !self.bind_vpn_only;
            }
            KeyCode::Char(c) => {
                if let Some(buf) = self.current_field_mut() {
                    buf.push(c);
                }
            }
            _ => {}
        }
    }

    const fn field_count(&self) -> usize {
        match self.step {
            WizardStep::Interfaces | WizardStep::AdminAccount => 3,
            WizardStep::WebUi => 2,
            WizardStep::MfaVerify => 1,
            WizardStep::WireGuard => 4,
            WizardStep::Complete => 0,
        }
    }

    fn current_field_mut(&mut self) -> Option<&mut String> {
        match (self.step, self.active_field) {
            (WizardStep::Interfaces, 0) => Some(&mut self.wan_iface),
            (WizardStep::Interfaces, 1) => Some(&mut self.lan_iface),
            (WizardStep::Interfaces, 2) => Some(&mut self.dmz_iface),
            (WizardStep::WebUi, 0) => Some(&mut self.ui_port),
            (WizardStep::AdminAccount, 0) => Some(&mut self.admin_user),
            (WizardStep::AdminAccount, 1) => Some(&mut self.admin_pass),
            (WizardStep::AdminAccount, 2) => Some(&mut self.admin_pass_confirm),
            (WizardStep::MfaVerify, 0) => Some(&mut self.totp_input),
            (WizardStep::WireGuard, 0) => Some(&mut self.wg_port),
            (WizardStep::WireGuard, 1) => Some(&mut self.wg_subnet),
            (WizardStep::WireGuard, 2) => Some(&mut self.wg_endpoint),
            (WizardStep::WireGuard, 3) => Some(&mut self.wg_peer_name),
            _ => None,
        }
    }

    fn advance_step(&mut self) {
        match self.step {
            WizardStep::Interfaces => {
                if self.wan_iface.trim().is_empty() || self.lan_iface.trim().is_empty() {
                    self.error_banner =
                        Some("WAN and LAN interface names are required.".to_owned());
                    return;
                }
                if self.wan_iface.trim() == self.lan_iface.trim() {
                    self.error_banner =
                        Some("WAN and LAN must use distinct interfaces (ADR-0006).".to_owned());
                    return;
                }
                self.step = WizardStep::WebUi;
                self.active_field = 0;
            }
            WizardStep::WebUi => {
                match self.ui_port.trim().parse::<u16>() {
                    Ok(p) if p > 0 => {}
                    _ => {
                        self.error_banner =
                            Some("Web UI port must be a valid TCP port (1..=65535).".to_owned());
                        return;
                    }
                }
                self.step = WizardStep::AdminAccount;
                self.active_field = 0;
            }
            WizardStep::AdminAccount => {
                if self.admin_pass != self.admin_pass_confirm {
                    self.error_banner = Some("Passwords do not match.".to_owned());
                    return;
                }
                let now = u64::try_from(Utc::now().timestamp()).unwrap_or(0);
                match Authenticator::enroll_admin(
                    &self.admin_user,
                    &self.admin_pass,
                    "Detona Firewall",
                    now,
                ) {
                    Ok(enrolled) => {
                        self.enrollment = Some(enrolled);
                        self.step = WizardStep::MfaVerify;
                        self.active_field = 0;
                    }
                    Err(e) => self.error_banner = Some(e.to_string()),
                }
            }
            WizardStep::MfaVerify => {
                let Some(enrolled) = &self.enrollment else {
                    self.error_banner = Some("MFA enrollment missing.".to_owned());
                    return;
                };
                let now = u64::try_from(Utc::now().timestamp()).unwrap_or(0);
                let code = self.totp_input.trim();
                if verify_totp_at(&enrolled.record.totp_secret_base32, code, now).is_none() {
                    self.error_banner = Some(
                        "Invalid 6-digit TOTP code. Scan the QR code and verify before continuing."
                            .to_owned(),
                    );
                    return;
                }
                self.step = WizardStep::WireGuard;
                self.active_field = 0;
            }
            WizardStep::WireGuard => match self.finalize_bootstrap() {
                Ok(out) => {
                    self.output = Some(out);
                    self.step = WizardStep::Complete;
                }
                Err(msg) => self.error_banner = Some(msg),
            },
            WizardStep::Complete => {}
        }
    }

    fn finalize_bootstrap(&self) -> Result<SetupOutput, String> {
        let ui_port: u16 = self
            .ui_port
            .trim()
            .parse()
            .map_err(|_| "invalid Web UI port".to_owned())?;
        let wg_port: u16 = self
            .wg_port
            .trim()
            .parse()
            .map_err(|_| "invalid WireGuard UDP port".to_owned())?;
        let wg_addr: IpMatch = self
            .wg_subnet
            .trim()
            .parse()
            .map_err(|_| "invalid WireGuard subnet CIDR (e.g. 10.250.0.1/24)".to_owned())?;
        let enrolled = self
            .enrollment
            .as_ref()
            .ok_or_else(|| "missing MFA enrollment".to_owned())?;

        // The generated config names these files, and the daemon runs from another directory.
        let output_dir = std::path::absolute(&self.output_dir).map_err(|e| e.to_string())?;
        let secrets_dir = output_dir.join("secrets");
        let wg_key_path = secrets_dir.join("wg-mgmt.key");
        let auth_db_path = output_dir.join("auth.db");
        let config_path = output_dir.join("detona.toml");
        let tls_cert_path = output_dir.join("certs/ui.crt");
        let tls_key_path = output_dir.join("certs/ui.key");

        let server_keys = generate_x25519_keypair();
        write_secret_file_0600(&wg_key_path, server_keys.private_key_b64())
            .map_err(|e| e.to_string())?;
        Authenticator::save_users(&auth_db_path, std::slice::from_ref(&enrolled.record))
            .map_err(|e| e.to_string())?;

        let tls_fingerprint = write_self_signed_cert(&tls_cert_path, &tls_key_path, wg_addr)?;

        let mut wg_tunnel = WireGuardTunnelConfig {
            iface: "wg-mgmt".to_owned(),
            role: TunnelRole::Management,
            zone: ZoneName::new("VPN_MGMT").map_err(|e| e.to_string())?,
            listen_port: wg_port,
            address: wg_addr,
            external_endpoint: self.wg_endpoint.trim().to_owned(),
            mtu: 1420,
            dns_servers: Vec::new(),
            private_key_path: wg_key_path.display().to_string(),
            peers: Vec::new(),
        };

        let mut provider = WireGuardProvider::new();
        provider.sync_tunnel(&wg_tunnel, server_keys.public_key_b64().to_owned());
        let peer_bundle = provider
            .add_peer(
                "wg-mgmt",
                &PeerProvisionRequest {
                    id: "peer-admin-01".to_owned(),
                    name: self.wg_peer_name.trim().to_owned(),
                    client_ip: None,
                    persistent_keepalive: Some(25),
                },
            )
            .map_err(|e| e.to_string())?;
        wg_tunnel.peers.push(peer_bundle.peer_config.clone());

        let mut zones = vec![
            SecurityZoneConfig {
                name: ZoneName::new("WAN").map_err(|e| e.to_string())?,
                members: vec![self.wan_iface.trim().to_owned()],
                intra_zone_action: Action::Drop,
                block_bogons: true,
                rpf_mode: RpfMode::Strict,
                allow_mgmt_input: false,
            },
            SecurityZoneConfig {
                name: ZoneName::new("LAN").map_err(|e| e.to_string())?,
                members: vec![self.lan_iface.trim().to_owned()],
                intra_zone_action: Action::Accept,
                block_bogons: false,
                rpf_mode: RpfMode::Strict,
                allow_mgmt_input: !self.bind_vpn_only,
            },
            SecurityZoneConfig {
                name: ZoneName::new("VPN_MGMT").map_err(|e| e.to_string())?,
                members: vec!["wg-mgmt".to_owned()],
                intra_zone_action: Action::Drop,
                block_bogons: false,
                rpf_mode: RpfMode::Strict,
                allow_mgmt_input: true,
            },
        ];
        if !self.dmz_iface.trim().is_empty() {
            zones.push(SecurityZoneConfig {
                name: ZoneName::new("DMZ").map_err(|e| e.to_string())?,
                members: vec![self.dmz_iface.trim().to_owned()],
                intra_zone_action: Action::Drop,
                block_bogons: false,
                rpf_mode: RpfMode::Strict,
                allow_mgmt_input: false,
            });
        }

        let mut lan_out = PolicyRule::minimal(100, "LAN to WAN Internet", Action::Accept);
        lan_out.direction = Some(Direction::Forward);
        lan_out.src_zone = Some(ZoneName::new("LAN").map_err(|e| e.to_string())?);
        lan_out.dst_zone = Some(ZoneName::new("WAN").map_err(|e| e.to_string())?);
        lan_out.log = true;
        lan_out.src_addr = MatchList::any();

        let cfg = FirewallConfig {
            schema_version: SUPPORTED_SCHEMA_VERSION,
            system: SystemConfig {
                enable_ipv4_forwarding: true,
                enable_ipv6_forwarding: false,
                drop_anomalies: true,
                anti_lockout_ports: vec![22, ui_port],
            },
            defaults: DefaultsConfig::default(),
            zones,
            objects: ObjectsConfig::default(),
            conntrack: ConntrackConfig::default(),
            policies: vec![lan_out],
            nat: vec![NatRule::Masquerade {
                id: 1,
                name: "LAN Outbound Masquerade".to_owned(),
                enabled: true,
                out_zone: ZoneName::new("WAN").map_err(|e| e.to_string())?,
                src_cidr: "192.168.10.0/24".parse().map_err(|_| "cidr".to_owned())?,
            }],
            web_ui: WebUiConfig {
                enabled: true,
                port: ui_port,
                bind_policy: if self.bind_vpn_only {
                    UiBindPolicy::VpnOnly
                } else {
                    UiBindPolicy::VpnAndMgmt
                },
                tls_cert_path: tls_cert_path.display().to_string(),
                tls_key_path: tls_key_path.display().to_string(),
                ..WebUiConfig::default()
            },
            auth: AuthPolicyConfig::default(),
            vpn: VpnConfig {
                wireguard: vec![wg_tunnel],
                ipsec: Vec::new(),
                openvpn: Vec::new(),
            },
            routing: RoutingConfig::default(),
            dos: Vec::new(),
            qos: QosConfig::default(),
        };

        cfg.validate().map_err(|e| e.to_string())?;
        let rendered = toml::to_string_pretty(&cfg).map_err(|e| e.to_string())?;
        write_atomic(&config_path, rendered.as_bytes(), 0o640).map_err(|e| e.to_string())?;

        Ok(SetupOutput {
            config_path,
            auth_db_path,
            wg_key_path,
            tls_cert_path,
            tls_fingerprint,
            peer_bundle,
            recovery_codes: enrolled.recovery_codes_plain.clone(),
        })
    }

    pub(crate) fn draw(&self, frame: &mut Frame<'_>) {
        let area = frame.area();
        let layout = Layout::vertical([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(3),
            Constraint::Length(3),
        ])
        .split(area);

        let step_num = match self.step {
            WizardStep::Interfaces => "1/5 — Interfaces & Security Zones",
            WizardStep::WebUi => "2/5 — Web UI Port & Bind Policy",
            WizardStep::AdminAccount => "3/5 — Administrator Account (Argon2id)",
            WizardStep::MfaVerify => "4/5 — Mandatory MFA TOTP (Scan QR & Verify)",
            WizardStep::WireGuard => "5/5 — WireGuard Management VPN (wg-mgmt)",
            WizardStep::Complete => "Complete",
        };
        let header = Paragraph::new(format!("Detona Setup Wizard  |  Step {step_num}"))
            .style(
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            )
            .alignment(Alignment::Center)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_type(BorderType::Rounded)
                    .border_style(Style::default().fg(Color::Cyan)),
            );
        frame.render_widget(header, layout[0]);

        let body_text = self.render_step_body();
        let body = Paragraph::new(body_text).wrap(Wrap { trim: false }).block(
            Block::default()
                .title(" Configuration ")
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(Color::Rgb(135, 75, 253))),
        );
        frame.render_widget(body, layout[1]);

        let banner_text = self
            .error_banner
            .as_deref()
            .unwrap_or("All fields validated against Spec 15 / Spec 16 (Zero Trust Management)");
        let banner_color = if self.error_banner.is_some() {
            Color::Red
        } else {
            Color::Green
        };
        let banner = Paragraph::new(banner_text)
            .style(Style::default().fg(banner_color))
            .alignment(Alignment::Center)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_type(BorderType::Rounded)
                    .border_style(Style::default().fg(banner_color)),
            );
        frame.render_widget(banner, layout[2]);

        let footer =
            Paragraph::new("Tab / ↑↓  Switch Field   Space  Toggle   ⏎  Next/Finish   Esc  Cancel")
                .style(Style::default().fg(Color::DarkGray))
                .alignment(Alignment::Center)
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .border_type(BorderType::Rounded)
                        .border_style(Style::default().fg(Color::DarkGray)),
                );
        frame.render_widget(footer, layout[3]);
    }

    fn render_step_body(&self) -> String {
        let marker = |idx: usize| if self.active_field == idx { "▶" } else { " " };
        match self.step {
            WizardStep::Interfaces => {
                let detected = if self.available_ifaces.is_empty() {
                    "(none detected)".to_owned()
                } else {
                    self.available_ifaces.join(", ")
                };
                format!(
                    "Detected interfaces: {detected}\n\n\
                     {} WAN interface (required) : {}\n\
                     {} LAN interface (required) : {}\n\
                     {} DMZ interface (optional) : {}\n",
                    marker(0),
                    self.wan_iface,
                    marker(1),
                    self.lan_iface,
                    marker(2),
                    self.dmz_iface
                )
            }
            WizardStep::WebUi => {
                let policy = if self.bind_vpn_only {
                    "[x] vpn_only (recommended — bind ONLY on wg-mgmt)"
                } else {
                    "[ ] vpn_and_mgmt (bind on wg-mgmt + LAN/MGMT)"
                };
                format!(
                    "Web UI HTTPS Listener (ADR-0007 — never exposed on WAN):\n\n\
                     {} Web UI TCP Port : {}\n\
                     {} Bind Policy     : {policy}  (press Space to toggle)\n",
                    marker(0),
                    self.ui_port,
                    marker(1),
                )
            }
            WizardStep::AdminAccount => {
                let mask1 = "*".repeat(self.admin_pass.len());
                let mask2 = "*".repeat(self.admin_pass_confirm.len());
                format!(
                    "Administrator Credentials (Argon2id, min 12 chars):\n\n\
                     {} Username         : {}\n\
                     {} Password         : {mask1}\n\
                     {} Confirm Password : {mask2}\n",
                    marker(0),
                    self.admin_user,
                    marker(1),
                    marker(2),
                )
            }
            WizardStep::MfaVerify => {
                if let Some(enrolled) = &self.enrollment {
                    format!(
                        "Scan this TOTP QR code (or enter secret: {})\n{}\n\
                         Recovery codes (save offline!): {}\n\n\
                         {} Enter 6-digit TOTP code to verify: {}",
                        enrolled.record.totp_secret_base32,
                        enrolled.totp_qr_unicode,
                        enrolled.recovery_codes_plain.join("  "),
                        marker(0),
                        self.totp_input
                    )
                } else {
                    "Enrollment unavailable.".to_owned()
                }
            }
            WizardStep::WireGuard => {
                format!(
                    "WireGuard Management Tunnel (`wg-mgmt` -> zone `VPN_MGMT`):\n\n\
                     {} UDP Listen Port  : {}\n\
                     {} Tunnel Subnet    : {}\n\
                     {} Public Endpoint  : {}\n\
                     {} First Peer Name  : {}\n",
                    marker(0),
                    self.wg_port,
                    marker(1),
                    self.wg_subnet,
                    marker(2),
                    self.wg_endpoint,
                    marker(3),
                    self.wg_peer_name
                )
            }
            WizardStep::Complete => "Setup complete!".to_owned(),
        }
    }
}

/// Creates a certificate for the console's tunnel address and returns its SHA-256 fingerprint.
fn write_self_signed_cert(cert: &Path, key: &Path, address: IpMatch) -> Result<String, String> {
    const VALID_YEARS: i32 = 10;
    let build = || {
        let names = vec![address.net().addr().to_string(), "detona".to_owned()];
        let mut params = rcgen::CertificateParams::new(names)?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Detona Firewall");
        let year = Utc::now().year();
        params.not_before = rcgen::date_time_ymd(year, 1, 1);
        params.not_after = rcgen::date_time_ymd(year + VALID_YEARS, 1, 1);
        let key = rcgen::KeyPair::generate()?;
        Ok::<_, rcgen::Error>((params.self_signed(&key)?, key))
    };
    let (certificate, key_pair) = build().map_err(|e| e.to_string())?;
    write_atomic(key, key_pair.serialize_pem().as_bytes(), 0o600).map_err(|e| e.to_string())?;
    write_atomic(cert, certificate.pem().as_bytes(), 0o644).map_err(|e| e.to_string())?;
    let digest = Sha256::digest(certificate.der());
    Ok(digest
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use detona_web::generate_totp_code;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use std::fs;

    #[test]
    fn setup_wizard_completes_all_5_steps_and_generates_valid_config() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "detona-wizard-test-{}",
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let mut wizard = SetupWizard::new(&[], tmp_dir.clone());

        // Render step 1 on 100x30 terminal without panic
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        terminal.draw(|f| wizard.draw(f)).unwrap();

        // Step 1 -> Step 2 (default eth0 / eth1)
        wizard.handle_key(KeyCode::Enter);
        assert_eq!(wizard.step, WizardStep::WebUi);

        // Step 2 -> Step 3 (default port 8443, vpn_only)
        wizard.handle_key(KeyCode::Enter);
        assert_eq!(wizard.step, WizardStep::AdminAccount);

        // Step 3: enter strong password + confirm
        wizard.admin_pass = "Sup3rStr0ng!Edge2026".to_owned();
        wizard.admin_pass_confirm = "Sup3rStr0ng!Edge2026".to_owned();
        wizard.handle_key(KeyCode::Enter);
        assert_eq!(wizard.step, WizardStep::MfaVerify);

        // Step 4: invalid TOTP stays on MfaVerify
        wizard.totp_input = "000000".to_owned();
        wizard.handle_key(KeyCode::Enter);
        assert_eq!(wizard.step, WizardStep::MfaVerify);
        assert!(wizard.error_banner.is_some());

        // Step 4: valid TOTP advances to WireGuard
        let secret = wizard
            .enrollment
            .as_ref()
            .unwrap()
            .record
            .totp_secret_base32
            .clone();
        let now = u64::try_from(Utc::now().timestamp()).unwrap_or(0);
        wizard.totp_input = generate_totp_code(&secret, now).unwrap();
        wizard.handle_key(KeyCode::Enter);
        assert_eq!(wizard.step, WizardStep::WireGuard);

        // Step 5: finalize writes detona.toml, auth.db (0600), wg-mgmt.key (0600)
        wizard.handle_key(KeyCode::Enter);
        assert_eq!(wizard.step, WizardStep::Complete);

        let out = wizard.output.expect("wizard output must exist");
        assert!(out.config_path.exists());
        assert!(out.auth_db_path.exists());
        assert!(out.wg_key_path.exists());
        assert_eq!(out.recovery_codes.len(), 8);
        assert!(
            out.peer_bundle
                .client_config_text
                .contains("AllowedIPs = 10.250.0.1/32")
        );

        // Generated detona.toml must parse and validate cleanly!
        let parsed = FirewallConfig::from_file(&out.config_path).unwrap();
        assert!(parsed.web_ui.enabled);
        assert_eq!(parsed.web_ui.port, 8443);
        assert_eq!(parsed.vpn.wireguard.len(), 1);

        // The daemon must accept this output as is: certificate, account, and second factor.
        let mgmt = detona_daemon::management_ip(&parsed).unwrap();
        assert!(
            detona_web::load_tls(&parsed.web_ui, mgmt)
                .unwrap()
                .is_some()
        );
        let auth =
            Authenticator::open(&out.auth_db_path, parsed.auth.clone(), 900, 28_800).unwrap();
        let login = auth
            .login_step1("netadmin", "Sup3rStr0ng!Edge2026", now)
            .unwrap();
        let code = generate_totp_code(&secret, now).unwrap();
        auth.verify_mfa(&login.mfa_challenge_token.unwrap(), &code, now)
            .unwrap();

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
