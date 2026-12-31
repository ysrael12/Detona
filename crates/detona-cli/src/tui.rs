//! Interactive `ratatui` interface selector displaying rich interface metadata.

use color_eyre::Result;
use detona_net::NetworkInterface;
use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEventKind};
use ratatui::prelude::*;
use ratatui::widgets::{Block, BorderType, Borders, List, ListItem, ListState, Paragraph};

/// TUI selector allowing the operator to choose a network interface to observe.
pub struct InterfaceSelector {
    interfaces: Vec<NetworkInterface>,
    state: ListState,
    confirmed: bool,
    cancelled: bool,
}

impl InterfaceSelector {
    /// Builds a new selector pre-selecting the first available interface, if any.
    #[must_use]
    pub fn new(interfaces: Vec<NetworkInterface>) -> Self {
        let mut state = ListState::default();
        if !interfaces.is_empty() {
            state.select(Some(0));
        }
        Self {
            interfaces,
            state,
            confirmed: false,
            cancelled: false,
        }
    }

    /// Runs the TUI event loop, returning `Some(interface_name)` on Enter or `None` on cancel.
    ///
    /// # Errors
    /// Propagates terminal drawing or input reading errors.
    pub fn run(mut self, terminal: &mut DefaultTerminal) -> Result<Option<String>> {
        loop {
            terminal.draw(|frame| self.draw(frame))?;

            if self.confirmed {
                return Ok(self
                    .state
                    .selected()
                    .and_then(|i| self.interfaces.get(i).map(|iface| iface.name.clone())));
            }
            if self.cancelled {
                return Ok(None);
            }

            if let Event::Key(key) = event::read()?
                && key.kind == KeyEventKind::Press
            {
                self.update(key.code);
            }
        }
    }

    fn update(&mut self, key: KeyCode) {
        match key {
            KeyCode::Down | KeyCode::Char('j') => self.next(),
            KeyCode::Up | KeyCode::Char('k') => self.previous(),
            KeyCode::Enter => {
                if !self.interfaces.is_empty() {
                    self.confirmed = true;
                }
            }
            KeyCode::Esc | KeyCode::Char('q') => self.cancelled = true,
            _ => {}
        }
    }

    fn next(&mut self) {
        if self.interfaces.is_empty() {
            return;
        }
        let i = match self.state.selected() {
            Some(i) => (i + 1) % self.interfaces.len(),
            None => 0,
        };
        self.state.select(Some(i));
    }

    fn previous(&mut self) {
        if self.interfaces.is_empty() {
            return;
        }
        let i = match self.state.selected() {
            Some(0) => self.interfaces.len() - 1,
            Some(i) => i - 1,
            None => 0,
        };
        self.state.select(Some(i));
    }

    pub(crate) fn draw(&mut self, frame: &mut Frame<'_>) {
        let area = frame.area();
        let layout = Layout::vertical([
            Constraint::Length(3),
            Constraint::Min(0),
            Constraint::Length(3),
        ])
        .split(area);

        let title = Paragraph::new("Detona Firewall — Select a network interface")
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
        frame.render_widget(title, layout[0]);

        if self.interfaces.is_empty() {
            let empty_message = Paragraph::new("No network interfaces found")
                .style(Style::default().fg(Color::Red))
                .alignment(Alignment::Center)
                .block(
                    Block::default()
                        .title(" Interfaces ")
                        .borders(Borders::ALL)
                        .border_type(BorderType::Rounded)
                        .border_style(Style::default().fg(Color::DarkGray)),
                );
            frame.render_widget(empty_message, layout[1]);
        } else {
            let items: Vec<ListItem<'_>> = self
                .interfaces
                .iter()
                .enumerate()
                .map(|(i, iface)| {
                    let state = if iface.is_up { "UP  " } else { "DOWN" };
                    let mtu = iface
                        .mtu
                        .map_or_else(|| "-".to_owned(), |m| format!("mtu {m}"));
                    let addr = iface
                        .ipv4
                        .first()
                        .map(ToString::to_string)
                        .or_else(|| iface.ipv6.first().map(ToString::to_string))
                        .unwrap_or_else(|| "no-ip".to_owned());
                    ListItem::new(format!(
                        "{:>2}. {:<14} [{state}]  {:<18}  ({mtu})",
                        i + 1,
                        iface.name,
                        addr
                    ))
                })
                .collect();

            let list = List::new(items)
                .block(
                    Block::default()
                        .title(" Interfaces ")
                        .borders(Borders::ALL)
                        .border_type(BorderType::Rounded)
                        .border_style(Style::default().fg(Color::Rgb(135, 75, 253))),
                )
                .highlight_style(
                    Style::default()
                        .bg(Color::Rgb(135, 75, 253))
                        .fg(Color::Black)
                        .add_modifier(Modifier::BOLD),
                )
                .highlight_symbol("▶ ");

            frame.render_stateful_widget(list, layout[1], &mut self.state);
        }

        let footer = Paragraph::new("↑↓ / j k  Navigate   ⏎  Select   Esc / q  Cancel")
            .style(Style::default().fg(Color::DarkGray))
            .alignment(Alignment::Center)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_type(BorderType::Rounded)
                    .border_style(Style::default().fg(Color::DarkGray)),
            );
        frame.render_widget(footer, layout[2]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use detona_net::InterfaceKind;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    #[test]
    fn renders_interface_selector_on_80x24_terminal() {
        let ifaces = vec![NetworkInterface {
            index: 1,
            name: "lo".to_owned(),
            kind: InterfaceKind::Loopback,
            mac: None,
            ipv4: vec!["127.0.0.1/8".parse().unwrap()],
            ipv6: vec!["::1/128".parse().unwrap()],
            mtu: Some(65536),
            is_up: true,
            is_loopback: true,
            rp_filter: Some(0),
        }];
        let mut selector = InterfaceSelector::new(ifaces);
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();

        terminal.draw(|frame| selector.draw(frame)).unwrap();
        let buffer_text: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect();
        assert!(buffer_text.contains("Detona Firewall"));
        assert!(buffer_text.contains("127.0.0.1/8"));
    }
}
