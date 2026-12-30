use color_eyre::Result;
use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEventKind};
use ratatui::prelude::*;
use ratatui::widgets::{Block, BorderType, Borders, List, ListItem, ListState, Paragraph};

pub struct InterfaceSelector {
    interfaces: Vec<String>,
    state: ListState,
    confirmed: bool,
    cancelled: bool,
}

impl InterfaceSelector {
    pub fn new(interfaces: Vec<String>) -> Self {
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

    // The main loop returns Some(interface) when confirmed and None when cancelled.
    pub fn run(mut self, terminal: &mut DefaultTerminal) -> Result<Option<String>> {
        loop {
            terminal.draw(|frame| self.draw(frame))?;

            if self.confirmed {
                return Ok(self
                    .state
                    .selected()
                    .and_then(|i| self.interfaces.get(i).cloned()));
            }
            if self.cancelled {
                return Ok(None);
            }

            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    self.update(key.code);
                }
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
            Some(i) if i == 0 => self.interfaces.len() - 1,
            Some(i) => i - 1,
            None => 0,
        };
        self.state.select(Some(i));
    }

    fn draw(&mut self, frame: &mut Frame) {
        let area = frame.area();
        let layout = Layout::vertical([
            Constraint::Length(3), // Header
            Constraint::Min(0),    // List
            Constraint::Length(3), // Footer
        ])
        .split(area);

        // ── Header ───────────────────────────────────────────────
        let title = Paragraph::new("Select a network interface")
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

        // ── List ─────────────────────────────────────────────────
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
            let items: Vec<ListItem> = self
                .interfaces
                .iter()
                .enumerate()
                .map(|(i, name)| ListItem::new(format!("{:>2}. {}", i + 1, name)))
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

        // ── Footer ────────────────────────────────────────────────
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
