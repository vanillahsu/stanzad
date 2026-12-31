//! Read-only CLI status summary and interactive `ratatui` terminal dashboard
//! polling `/livez`, `/readyz`, and `/metrics`.

use std::io::{self, Read, Stdout, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Frame;
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Row, Table};

/// Default polling interval for `stanzad status --tui`.
pub const DEFAULT_POLL_INTERVAL_MS: u64 = 1000;
/// Default read/write/connect timeout for polling observability endpoints.
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(2);
/// Maximum HTTP response body accepted from `/metrics`.
const MAX_RESPONSE_BYTES: usize = 512 * 1024;

/// Structured snapshot parsed from `/livez`, `/readyz`, and `/metrics`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StatusSnapshot {
    pub endpoint: String,
    pub live: bool,
    pub ready: bool,
    pub active_connections: Option<u64>,
    pub metrics: Vec<(String, f64)>,
    pub last_updated_epoch_ms: Option<i64>,
    pub error: Option<String>,
}

/// Parses Prometheus text exposition lines into a [`StatusSnapshot`], ignoring
/// comment (`# ...`) and blank lines without panicking on malformed entries.
pub fn parse_prometheus_metrics(text: &str) -> StatusSnapshot {
    let mut snap = StatusSnapshot::default();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(raw_key), Some(raw_val)) = (parts.next(), parts.next()) else {
            continue;
        };
        let Ok(value) = raw_val.parse::<f64>() else {
            continue;
        };
        if !value.is_finite() {
            continue;
        }
        let name = raw_key
            .split_once('{')
            .map_or(raw_key, |(prefix, _)| prefix);
        if name == "stanzad_ready" {
            snap.ready = value >= 1.0;
        } else if (name == "stanzad_obs_http_active_connections"
            || name == "stanzad_active_connections")
            && value >= 0.0
        {
            snap.active_connections = Some(value as u64);
        }
        snap.metrics.push((raw_key.to_owned(), value));
    }
    snap
}

/// Normalizes a user-supplied URL or `host:port` into `(host_port, host_header)`.
fn normalize_endpoint(input: &str) -> String {
    let trimmed = input.trim().trim_end_matches('/');
    let without_scheme = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed);
    without_scheme
        .split_once('/')
        .map_or(without_scheme, |(hp, _)| hp)
        .to_owned()
}

/// Minimal zero-dependency HTTP/1.1 GET client using `std::net::TcpStream`.
pub fn http_get(host_port: &str, path: &str, timeout: Duration) -> Result<(u16, String), String> {
    let addr = host_port
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve {host_port}: {e}"))?
        .next()
        .ok_or_else(|| format!("no socket address found for {host_port}"))?;

    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("failed to connect to {host_port}: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let req = format!("GET {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("failed to send request to {host_port}: {e}"))?;
    let _ = stream.flush();

    let mut buf = Vec::new();
    let mut limited = stream.take(MAX_RESPONSE_BYTES as u64);
    limited
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read response from {host_port}: {e}"))?;

    let raw = String::from_utf8_lossy(&buf);
    let Some((head, body)) = raw
        .split_once("\r\n\r\n")
        .or_else(|| raw.split_once("\n\n"))
    else {
        return Err(format!("malformed HTTP response from {host_port}"));
    };
    let status_line = head.lines().next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((code, body.to_owned()))
}

/// Polls `/livez`, `/readyz`, and `/metrics` on `endpoint` and returns a
/// populated [`StatusSnapshot`]. Connection failures populate `error` cleanly
/// instead of panicking.
pub fn poll_status(endpoint: &str, timeout: Duration) -> StatusSnapshot {
    let host_port = normalize_endpoint(endpoint);
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok());

    let live_res = http_get(&host_port, "/livez", timeout);
    let ready_res = http_get(&host_port, "/readyz", timeout);
    let metrics_res = http_get(&host_port, "/metrics", timeout);

    let mut snap = match metrics_res {
        Ok((200, body)) => parse_prometheus_metrics(&body),
        Ok((code, _)) => StatusSnapshot {
            error: Some(format!("/metrics returned HTTP {code}")),
            ..StatusSnapshot::default()
        },
        Err(err) => StatusSnapshot {
            error: Some(err),
            ..StatusSnapshot::default()
        },
    };

    snap.endpoint = host_port;
    snap.last_updated_epoch_ms = now_ms;
    match live_res {
        Ok((200, _)) => snap.live = true,
        Ok((code, _)) => {
            snap.live = false;
            if snap.error.is_none() {
                snap.error = Some(format!("/livez returned HTTP {code}"));
            }
        }
        Err(err) => {
            snap.live = false;
            if snap.error.is_none() {
                snap.error = Some(err);
            }
        }
    }
    match ready_res {
        Ok((200, _)) => snap.ready = true,
        Ok(_) => snap.ready = false,
        Err(err) => {
            snap.ready = false;
            if snap.error.is_none() {
                snap.error = Some(err);
            }
        }
    }
    snap
}

/// Formats a concise plain-text status summary for non-TTY `stanzad status`.
pub fn format_plain_summary(snap: &StatusSnapshot) -> String {
    let live_str = if snap.live { "LIVE" } else { "DOWN" };
    let ready_str = if snap.ready { "READY" } else { "NOT_READY" };
    let mut out = format!(
        "stanzad status endpoint={} live={live_str} ready={ready_str}\n",
        snap.endpoint
    );
    if let Some(active) = snap.active_connections {
        out.push_str(&format!("active_connections={active}\n"));
    }
    if let Some(ref err) = snap.error {
        out.push_str(&format!("error={err}\n"));
    }
    for (name, val) in &snap.metrics {
        out.push_str(&format!("{name} {val}\n"));
    }
    out
}

/// Renders the read-only `stanzad` status dashboard into a `ratatui::Frame`.
///
/// Separated from terminal I/O so it can be verified headlessly with
/// `ratatui::backend::TestBackend`.
pub fn render_dashboard(frame: &mut Frame, snapshot: &StatusSnapshot) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(5),
            Constraint::Length(3),
        ])
        .split(frame.area());

    let live_span = if snapshot.live {
        Span::styled(
            "LIVE",
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            "DOWN",
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        )
    };
    let ready_span = if snapshot.ready {
        Span::styled(
            "READY",
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            "NOT_READY",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )
    };

    let mut header_spans = vec![
        Span::styled(" stanzad ", Style::default().add_modifier(Modifier::BOLD)),
        Span::raw(format!("({})  ", snapshot.endpoint)),
        live_span,
        Span::raw(" / "),
        ready_span,
    ];
    if let Some(active) = snapshot.active_connections {
        header_spans.push(Span::raw(format!("  active={active}")));
    }

    let header = Paragraph::new(Line::from(header_spans))
        .block(Block::default().borders(Borders::ALL).title("Status"));
    frame.render_widget(header, chunks[0]);

    if let Some(ref err) = snapshot.error {
        let err_widget = Paragraph::new(format!("Error: {err}"))
            .style(Style::default().fg(Color::Red))
            .block(Block::default().borders(Borders::ALL).title("Metrics"));
        frame.render_widget(err_widget, chunks[1]);
    } else {
        let rows: Vec<Row> = snapshot
            .metrics
            .iter()
            .map(|(k, v)| Row::new(vec![k.clone(), format_metric_value(*v)]))
            .collect();
        let table = Table::new(
            rows,
            [Constraint::Percentage(70), Constraint::Percentage(30)],
        )
        .header(
            Row::new(vec!["Metric", "Value"]).style(Style::default().add_modifier(Modifier::BOLD)),
        )
        .block(Block::default().borders(Borders::ALL).title("Metrics"));
        frame.render_widget(table, chunks[1]);
    }

    let updated = snapshot
        .last_updated_epoch_ms
        .map_or_else(|| "never".to_owned(), |ms| format!("{ms} ms"));
    let footer = Paragraph::new(format!(" r: refresh   q: quit   last_update: {updated}"))
        .block(Block::default().borders(Borders::ALL));
    frame.render_widget(footer, chunks[2]);
}

fn format_metric_value(val: f64) -> String {
    if val.fract() == 0.0 {
        format!("{val:.0}")
    } else {
        format!("{val:.3}")
    }
}

/// RAII guard owning raw mode and alternate screen lifecycle so normal exit,
/// errors, and panics always restore the operator's terminal cleanly.
pub struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl TerminalGuard {
    /// Enables raw mode, enters the alternate screen, and builds the backend.
    pub fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        if let Err(err) = execute!(stdout, EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(err);
        }
        let backend = CrosstermBackend::new(stdout);
        match Terminal::new(backend) {
            Ok(terminal) => Ok(Self { terminal }),
            Err(err) => {
                let _ = execute!(io::stdout(), LeaveAlternateScreen);
                let _ = disable_raw_mode();
                Err(err)
            }
        }
    }

    /// Returns a mutable reference to the underlying `ratatui::Terminal`.
    pub fn terminal_mut(&mut self) -> &mut Terminal<CrosstermBackend<Stdout>> {
        &mut self.terminal
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
    }
}

/// Runs the interactive `stanzad status --tui` polling loop.
///
/// Polling runs on a dedicated background thread so keyboard input (`q`, `Esc`,
/// `r`) remains immediately responsive even when endpoints are unreachable.
pub fn run_tui(endpoint: &str, interval: Duration) -> Result<(), String> {
    let mut guard = TerminalGuard::enter().map_err(|e| format!("failed to enter TUI: {e}"))?;
    let poll_interval = interval.max(Duration::from_millis(100));
    let mut snapshot = StatusSnapshot {
        endpoint: normalize_endpoint(endpoint),
        ..StatusSnapshot::default()
    };

    let (snap_tx, snap_rx) = std::sync::mpsc::channel::<StatusSnapshot>();
    let (cmd_tx, cmd_rx) = std::sync::mpsc::channel::<bool>(); // true = refresh, false = stop
    let ep_owned = endpoint.to_owned();
    let poller = std::thread::spawn(move || {
        loop {
            let next = poll_status(&ep_owned, DEFAULT_HTTP_TIMEOUT);
            if snap_tx.send(next).is_err() {
                break;
            }
            match cmd_rx.recv_timeout(poll_interval) {
                Ok(true) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                Ok(false) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
    });

    let result = (|| -> Result<(), String> {
        loop {
            while let Ok(latest) = snap_rx.try_recv() {
                snapshot = latest;
            }
            guard
                .terminal_mut()
                .draw(|frame| render_dashboard(frame, &snapshot))
                .map_err(|e| format!("TUI draw failed: {e}"))?;

            match event::poll(Duration::from_millis(100)) {
                Ok(true) => match event::read() {
                    Ok(Event::Key(key)) if key.kind == KeyEventKind::Press => match key.code {
                        KeyCode::Char('q') | KeyCode::Esc => return Ok(()),
                        KeyCode::Char('r') => {
                            let _ = cmd_tx.send(true);
                        }
                        _ => {}
                    },
                    Ok(_) => {}
                    Err(err) => return Err(format!("TUI input error: {err}")),
                },
                Ok(false) => {}
                Err(err) => return Err(format!("TUI poll error: {err}")),
            }
        }
    })();

    let _ = cmd_tx.send(false);
    drop(snap_rx);
    drop(poller);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::Must;
    use ratatui::backend::TestBackend;

    fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                if let Some(cell) = buf.cell((x, y)) {
                    out.push_str(cell.symbol());
                }
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn parse_prometheus_metrics_skips_comments_and_extracts_values() {
        let sample = "\
# HELP stanzad_ready Whether stanzad is ready to accept traffic.
# TYPE stanzad_ready gauge
stanzad_ready 1

# HELP stanzad_obs_http_active_connections Active observability HTTP connections.
# TYPE stanzad_obs_http_active_connections gauge
stanzad_obs_http_active_connections 4
stanzad_obs_http_requests_total 42
malformed_line_without_value
bad_value not_a_number
";
        let snap = parse_prometheus_metrics(sample);
        assert!(snap.ready);
        assert_eq!(snap.active_connections, Some(4));
        assert_eq!(snap.metrics.len(), 3);
        assert_eq!(snap.metrics[0], ("stanzad_ready".to_owned(), 1.0));
        assert_eq!(
            snap.metrics[1],
            ("stanzad_obs_http_active_connections".to_owned(), 4.0)
        );
        assert_eq!(
            snap.metrics[2],
            ("stanzad_obs_http_requests_total".to_owned(), 42.0)
        );
    }

    #[test]
    fn parse_prometheus_metrics_ignores_nan_and_inf() {
        let sample = "\
stanzad_ready NaN
stanzad_obs_http_active_connections inf
stanzad_active_connections -inf
stanzad_obs_http_requests_total 7
";
        let snap = parse_prometheus_metrics(sample);
        assert!(!snap.ready);
        assert_eq!(snap.active_connections, None);
        assert_eq!(snap.metrics.len(), 1);
        assert_eq!(
            snap.metrics[0],
            ("stanzad_obs_http_requests_total".to_owned(), 7.0)
        );
    }

    #[test]
    fn render_dashboard_draws_title_readiness_and_metrics_on_test_backend() -> Result<(), String> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).must()?;
        let snap = StatusSnapshot {
            endpoint: "127.0.0.1:9100".to_owned(),
            live: true,
            ready: true,
            active_connections: Some(7),
            metrics: vec![
                ("stanzad_ready".to_owned(), 1.0),
                ("stanzad_obs_http_requests_total".to_owned(), 123.0),
            ],
            last_updated_epoch_ms: Some(1_700_000_000_000),
            error: None,
        };

        terminal
            .draw(|frame| render_dashboard(frame, &snap))
            .must()?;
        let text = buffer_text(&terminal);
        assert!(text.contains("stanzad"));
        assert!(text.contains("LIVE"));
        assert!(text.contains("READY"));
        assert!(text.contains("stanzad_obs_http_requests_total"));
        assert!(text.contains("123"));
        Ok(())
    }

    #[test]
    fn render_dashboard_shows_error_when_unreachable() -> Result<(), String> {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).must()?;
        let snap = StatusSnapshot {
            endpoint: "127.0.0.1:9999".to_owned(),
            live: false,
            ready: false,
            error: Some("connection refused".to_owned()),
            ..StatusSnapshot::default()
        };

        terminal
            .draw(|frame| render_dashboard(frame, &snap))
            .must()?;
        let text = buffer_text(&terminal);
        assert!(text.contains("DOWN"));
        assert!(text.contains("NOT_READY"));
        assert!(text.contains("connection refused"));
        Ok(())
    }

    #[test]
    fn plain_summary_includes_status_and_metrics() {
        let snap = StatusSnapshot {
            endpoint: "127.0.0.1:9100".to_owned(),
            live: true,
            ready: true,
            active_connections: Some(2),
            metrics: vec![("stanzad_ready".to_owned(), 1.0)],
            last_updated_epoch_ms: None,
            error: None,
        };
        let summary = format_plain_summary(&snap);
        assert!(summary.contains("live=LIVE"));
        assert!(summary.contains("ready=READY"));
        assert!(summary.contains("stanzad_ready 1"));
    }
}
