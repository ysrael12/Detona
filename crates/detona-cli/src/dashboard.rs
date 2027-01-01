//! 6-tab `ratatui` Edge Firewall Dashboard (Spec 13).

use color_eyre::Result;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use detona_core::FirewallConfig;
use detona_intel::ThreatFeedConfig;
use detona_net::NetworkInterface;
use detona_obs::EventRecord;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, Tabs, Wrap};
use ratatui::{DefaultTerminal, Frame};
use std::time::Duration;

const TAB_TITLES: [&str; 6] = [
    "[1] Overview",
    "[2] Live Traffic",
    "[3] Policies",
    "[4] Sessions",
    "[5] Security",
    "[6] Capture",
];

/// Interactive 6-tab Edge Dashboard TUI model.
pub struct EdgeDashboard {
    active_tab: usize,
    paused: bool,
    scroll: usize,
    config: FirewallConfig,
    interfaces: Vec<NetworkInterface>,
    feeds: Vec<ThreatFeedConfig>,
    events: Vec<EventRecord>,
}

impl EdgeDashboard {
    /// Constructs a new dashboard snapshot from the active config, host interfaces, feeds, and recent events.
    #[must_use]
    pub fn new(
        config: FirewallConfig,
        interfaces: Vec<NetworkInterface>,
        feeds: Vec<ThreatFeedConfig>,
        events: Vec<EventRecord>,
    ) -> Self {
        Self {
            active_tab: 0,
            paused: false,
            scroll: 0,
            config,
            interfaces,
            feeds,
            events,
        }
    }

    /// Runs the interactive terminal event loop until the user presses `q` or `Esc`.
    ///
    /// # Errors
    /// Propagates terminal rendering or crossterm I/O errors.
    pub fn run(&mut self, terminal: &mut DefaultTerminal) -> Result<()> {
        loop {
            terminal.draw(|frame| self.render(frame))?;

            if event::poll(Duration::from_millis(200))?
                && let Event::Key(key) = event::read()?
                && key.kind == KeyEventKind::Press
            {
                match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => return Ok(()),
                    KeyCode::Char('1') => self.select_tab(0),
                    KeyCode::Char('2') => self.select_tab(1),
                    KeyCode::Char('3') => self.select_tab(2),
                    KeyCode::Char('4') => self.select_tab(3),
                    KeyCode::Char('5') => self.select_tab(4),
                    KeyCode::Char('6') => self.select_tab(5),
                    KeyCode::Tab | KeyCode::Right => {
                        self.select_tab((self.active_tab + 1) % TAB_TITLES.len());
                    }
                    KeyCode::BackTab | KeyCode::Left => {
                        self.select_tab(
                            (self.active_tab + TAB_TITLES.len() - 1) % TAB_TITLES.len(),
                        );
                    }
                    KeyCode::Char(' ') => self.paused = !self.paused,
                    KeyCode::Down | KeyCode::Char('j') => {
                        self.scroll = self.scroll.saturating_add(1);
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        self.scroll = self.scroll.saturating_sub(1);
                    }
                    _ => {}
                }
            }
        }
    }

    /// Switches the active tab (`0..6`) and resets the vertical scroll offset.
    pub fn select_tab(&mut self, index: usize) {
        self.active_tab = index % TAB_TITLES.len();
        self.scroll = 0;
    }

    /// Renders the complete 6-tab dashboard frame (also used by `TestBackend` unit tests).
    pub fn render(&self, frame: &mut Frame<'_>) {
        let layout = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(8),
                Constraint::Length(2),
            ])
            .split(frame.area());

        self.render_header(frame, layout[0]);
        match self.active_tab {
            0 => self.render_overview(frame, layout[1]),
            1 => self.render_live_traffic(frame, layout[1]),
            2 => self.render_policies(frame, layout[1]),
            3 => self.render_sessions(frame, layout[1]),
            4 => self.render_security(frame, layout[1]),
            _ => self.render_capture(frame, layout[1]),
        }
        self.render_footer(frame, layout[2]);
    }

    fn render_header(&self, frame: &mut Frame<'_>, area: Rect) {
        let titles: Vec<Line<'_>> = TAB_TITLES.iter().map(|t| Line::from(*t)).collect();
        let pause_tag = if self.paused { " [PAUSED]" } else { " [LIVE]" };
        let tabs = Tabs::new(titles)
            .select(self.active_tab)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(format!(" Detona NGFW Edge Dashboard{pause_tag} ")),
            )
            .highlight_style(
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            );
        frame.render_widget(tabs, area);
    }

    fn render_overview(&self, frame: &mut Frame<'_>, area: Rect) {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(area);

        let left_text = vec![
            Line::from(vec![
                Span::styled("Schema Version : ", Style::default().fg(Color::Gray)),
                Span::styled(
                    format!("v{}", self.config.schema_version),
                    Style::default().fg(Color::Cyan),
                ),
            ]),
            Line::from(vec![
                Span::styled("Default Policy : ", Style::default().fg(Color::Gray)),
                Span::styled(
                    self.config.defaults.action.to_string(),
                    Style::default().fg(Color::Yellow),
                ),
            ]),
            Line::from(format!("Security Zones : {}", self.config.zones.len())),
            Line::from(format!("Policy Rules   : {}", self.config.policies.len())),
            Line::from(format!("NAT Rules      : {}", self.config.nat.len())),
            Line::from(format!(
                "WireGuard VPNs : {}",
                self.config.vpn.wireguard.len()
            )),
            Line::from(format!(
                "Web UI Bind    : {:?} (port {})",
                self.config.web_ui.bind_policy, self.config.web_ui.port
            )),
        ];
        frame.render_widget(
            Paragraph::new(left_text)
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(" Firewall Posture "),
                )
                .wrap(Wrap { trim: true }),
            cols[0],
        );

        let up_ifaces = self.interfaces.iter().filter(|i| i.is_up).count();
        let right_text = vec![
            Line::from(format!(
                "Host Interfaces: {} total ({} UP)",
                self.interfaces.len(),
                up_ifaces
            )),
            Line::from(format!(
                "Threat Feeds   : {} free presets",
                self.feeds.len()
            )),
            Line::from(format!(
                "Conntrack      : {} (max {} sessions)",
                if self.config.conntrack.enabled {
                    "enabled"
                } else {
                    "disabled"
                },
                self.config.conntrack.max_sessions
            )),
            Line::from(format!("Buffered Events: {}", self.events.len())),
            Line::from(""),
            Line::from(Span::styled(
                "Dataplane: nftables",
                Style::default().fg(Color::Green),
            )),
        ];
        frame.render_widget(
            Paragraph::new(right_text)
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(" NGFW & Telemetry Status "),
                )
                .wrap(Wrap { trim: true }),
            cols[1],
        );
    }

    fn render_live_traffic(&self, frame: &mut Frame<'_>, area: Rect) {
        let rows: Vec<Row<'_>> = self
            .events
            .iter()
            .skip(self.scroll)
            .map(|ev| {
                let ts = ev.timestamp.format("%H:%M:%S").to_string();
                let summary = serde_json::to_string(&ev.event).unwrap_or_default();
                Row::new(vec![
                    Cell::from(ts),
                    Cell::from(ev.msg_id()),
                    Cell::from(format!("{:?}", ev.severity)),
                    Cell::from(summary),
                ])
            })
            .collect();

        let table = Table::new(
            rows,
            [
                Constraint::Length(10),
                Constraint::Length(10),
                Constraint::Length(9),
                Constraint::Min(20),
            ],
        )
        .header(
            Row::new(["Time", "Module", "Severity", "Event Payload"]).style(
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
        )
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" Live Security Events ({}) ", self.events.len())),
        );
        frame.render_widget(table, area);
    }

    fn render_policies(&self, frame: &mut Frame<'_>, area: Rect) {
        let rows: Vec<Row<'_>> = self
            .config
            .policies
            .iter()
            .skip(self.scroll)
            .map(|p| {
                Row::new(vec![
                    Cell::from(p.id.to_string()),
                    Cell::from(p.name.clone()),
                    Cell::from(
                        p.src_zone
                            .as_ref()
                            .map_or_else(|| "*".to_owned(), ToString::to_string),
                    ),
                    Cell::from(
                        p.dst_zone
                            .as_ref()
                            .map_or_else(|| "*".to_owned(), ToString::to_string),
                    ),
                    Cell::from(p.action.to_string()),
                    Cell::from(if p.log { "yes" } else { "no" }),
                ])
            })
            .collect();

        let table = Table::new(
            rows,
            [
                Constraint::Length(6),
                Constraint::Min(16),
                Constraint::Length(12),
                Constraint::Length(12),
                Constraint::Length(10),
                Constraint::Length(5),
            ],
        )
        .header(
            Row::new(["ID", "Rule Name", "From Zone", "To Zone", "Action", "Log"]).style(
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
        )
        .block(Block::default().borders(Borders::ALL).title(format!(
            " Active Policies ({}) ",
            self.config.policies.len()
        )));
        frame.render_widget(table, area);
    }

    fn render_sessions(&self, frame: &mut Frame<'_>, area: Rect) {
        let lines = vec![
            Line::from(format!(
                "Stateful Conntrack Enabled : {}",
                self.config.conntrack.enabled
            )),
            Line::from(format!(
                "Max Tracked Sessions       : {}",
                self.config.conntrack.max_sessions
            )),
            Line::from(format!(
                "TCP Established Timeout    : {}s",
                self.config.conntrack.tcp_established_secs
            )),
            Line::from(format!(
                "UDP Assured Timeout        : {}s",
                self.config.conntrack.udp_assured_secs
            )),
            Line::from(""),
            Line::from(
                "Tip: Run `detona observe <iface>` or `detona replay --pcap <file>` to populate live flows.",
            ),
        ];
        frame.render_widget(
            Paragraph::new(lines)
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(" Stateful Conntrack Table "),
                )
                .wrap(Wrap { trim: true }),
            area,
        );
    }

    fn render_security(&self, frame: &mut Frame<'_>, area: Rect) {
        let rows: Vec<Row<'_>> = self
            .feeds
            .iter()
            .skip(self.scroll)
            .map(|f| {
                Row::new(vec![
                    Cell::from(f.name.clone()),
                    Cell::from(f.profile.clone()),
                    Cell::from(format!("{:?}", f.format)),
                    Cell::from(format!("{:?}", f.direction)),
                    Cell::from(format!("{}s", f.refresh_interval_secs)),
                ])
            })
            .collect();

        let table = Table::new(
            rows,
            [
                Constraint::Min(18),
                Constraint::Length(14),
                Constraint::Length(12),
                Constraint::Length(12),
                Constraint::Length(9),
            ],
        )
        .header(
            Row::new(["Feed Name", "Profile", "Format", "Direction", "Refresh"]).style(
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
        )
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" Threat Intelligence ({}) ", self.feeds.len())),
        );
        frame.render_widget(table, area);
    }

    fn render_capture(&self, frame: &mut Frame<'_>, area: Rect) {
        let rows: Vec<Row<'_>> = self
            .interfaces
            .iter()
            .skip(self.scroll)
            .map(|i| {
                let state = if i.is_up { "UP" } else { "DOWN" };
                let ips = i
                    .ipv4
                    .iter()
                    .map(ToString::to_string)
                    .chain(i.ipv6.iter().map(ToString::to_string))
                    .collect::<Vec<_>>()
                    .join(", ");
                Row::new(vec![
                    Cell::from(i.name.clone()),
                    Cell::from(i.kind.to_string()),
                    Cell::from(state),
                    Cell::from(if ips.is_empty() { "-".to_owned() } else { ips }),
                ])
            })
            .collect();

        let table = Table::new(
            rows,
            [
                Constraint::Length(14),
                Constraint::Length(10),
                Constraint::Length(6),
                Constraint::Min(20),
            ],
        )
        .header(
            Row::new(["Interface", "Kind", "State", "Addresses"]).style(
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
        )
        .block(Block::default().borders(Borders::ALL).title(format!(
            " Packet Capture Interfaces ({}) ",
            self.interfaces.len()
        )));
        frame.render_widget(table, area);
    }

    fn render_footer(&self, frame: &mut Frame<'_>, area: Rect) {
        let help = Paragraph::new(
            "Keys: [1-6] Switch Tab | [Tab/←/→] Cycle | [↑/↓/j/k] Scroll | [Space] Pause | [q/Esc] Quit",
        )
        .style(Style::default().fg(Color::DarkGray));
        frame.render_widget(help, area);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use detona_intel::FeedPresetsCatalog;
    use detona_obs::{SecurityEvent, Severity};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    #[test]
    fn renders_all_six_tabs_cleanly_at_80x24_and_120x40() {
        let catalog =
            FeedPresetsCatalog::from_toml_str(include_str!("../../../configs/feeds.presets.toml"))
                .unwrap();
        let events = vec![EventRecord::now(
            "detona-test",
            Severity::Warning,
            SecurityEvent::DpiAlert {
                src_ip: "192.168.10.5".parse().unwrap(),
                domain: Some("track.ads.example".to_owned()),
                ja3: None,
                category: "ads".to_owned(),
                action: "block".to_owned(),
            },
        )];
        let mut dash = EdgeDashboard::new(
            FirewallConfig::built_in_example(),
            Vec::new(),
            catalog.threat_feeds,
            events,
        );

        for (w, h) in [(80, 24), (120, 40)] {
            let backend = TestBackend::new(w, h);
            let mut terminal = Terminal::new(backend).unwrap();
            for tab in 0..6 {
                dash.select_tab(tab);
                terminal.draw(|f| dash.render(f)).unwrap();
                let buf = terminal.backend().buffer();
                assert_eq!(buf.area.width, w);
                assert_eq!(buf.area.height, h);
            }
        }
    }
}
