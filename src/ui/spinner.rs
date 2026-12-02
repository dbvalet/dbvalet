//! Transient braille spinner on stderr for interactive terminal runs.

use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anstyle::{AnsiColor, Color, Style};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const FRAMES: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const INITIAL_DELAY: Duration = Duration::from_millis(60);
const FRAME_INTERVAL: Duration = Duration::from_millis(80);
const MAX_MESSAGE_CHARS: usize = 72;
const MIN_MESSAGE_CHARS: usize = 12;
const SPINNER_PREFIX_COLS: usize = 2;
const CLEAR_LINE: &str = "\r\x1b[2K";

/// An animated stderr spinner that clears itself cleanly when finished or dropped.
pub(crate) struct Spinner {
    active: Option<ActiveSpinner>,
}

struct ActiveSpinner {
    cancel: CancellationToken,
    drawn: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

impl Spinner {
    /// Returns a no-op spinner that writes nothing.
    pub(crate) fn inert() -> Self {
        Self { active: None }
    }

    /// Starts an emerald braille spinner on stderr when `enabled` is true.
    pub(crate) fn start(message: impl Into<String>, enabled: bool) -> Self {
        if !enabled {
            return Self::inert();
        }
        let limit = spinner_message_limit();
        let message = truncate_single_line(&message.into(), limit);
        let cancel = CancellationToken::new();
        let child_cancel = cancel.clone();
        let drawn = Arc::new(AtomicBool::new(false));
        let child_drawn = Arc::clone(&drawn);
        let task = tokio::spawn(async move {
            let emerald = Style::new().fg_color(Some(Color::Ansi(AnsiColor::Green)));
            let muted = Style::new().fg_color(Some(Color::Ansi(AnsiColor::BrightBlack)));
            let start_at = tokio::time::Instant::now() + INITIAL_DELAY;
            let mut interval = tokio::time::interval_at(start_at, FRAME_INTERVAL);
            let mut index = 0usize;
            loop {
                tokio::select! {
                    () = child_cancel.cancelled() => break,
                    _ = interval.tick() => {
                        let frame = FRAMES[index % FRAMES.len()];
                        index = index.wrapping_add(1);
                        let mut stderr = io::stderr().lock();
                        if write!(
                            stderr,
                            "{CLEAR_LINE}{emerald}{frame}{emerald:#} {muted}{message}{muted:#}"
                        )
                        .is_ok()
                        {
                            let _ = stderr.flush();
                            child_drawn.store(true, Ordering::Release);
                        }
                    }
                }
            }
            clear_if_drawn(&child_drawn);
        });
        Self {
            active: Some(ActiveSpinner {
                cancel,
                drawn,
                task,
            }),
        }
    }

    /// Stops the spinner and waits for its line to be cleared before returning.
    pub(crate) async fn finish(mut self) {
        if let Some(active) = self.active.take() {
            active.cancel.cancel();
            let _ = active.task.await;
            clear_if_drawn(&active.drawn);
        }
    }
}

impl Drop for Spinner {
    fn drop(&mut self) {
        if let Some(active) = self.active.take() {
            active.cancel.cancel();
            active.task.abort();
            clear_if_drawn(&active.drawn);
        }
    }
}

fn clear_if_drawn(drawn: &AtomicBool) {
    if drawn.swap(false, Ordering::AcqRel) {
        let mut stderr = io::stderr().lock();
        let _ = stderr.write_all(CLEAR_LINE.as_bytes());
        let _ = stderr.flush();
    }
}

fn spinner_message_limit() -> usize {
    let cols = std::env::var("COLUMNS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok());
    match cols {
        Some(width) => width
            .saturating_sub(SPINNER_PREFIX_COLS)
            .clamp(MIN_MESSAGE_CHARS, MAX_MESSAGE_CHARS),
        None => MAX_MESSAGE_CHARS,
    }
}

/// Keeps spinner text to a single line within `max_chars` so cleanup never leaves wrapped rows.
fn truncate_single_line(text: &str, max_chars: usize) -> String {
    let single_line: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if single_line.chars().count() <= max_chars {
        return single_line;
    }
    let mut out: String = single_line
        .chars()
        .take(max_chars.saturating_sub(1))
        .collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_single_line_caps_long_messages_and_flattens_newlines() {
        let long = format!("Checking `{}`…", "a".repeat(120));
        let truncated = truncate_single_line(&long, MAX_MESSAGE_CHARS);
        assert_eq!(truncated.chars().count(), MAX_MESSAGE_CHARS);
        assert!(truncated.ends_with('…'));

        assert_eq!(truncate_single_line("line1\nline2", 40), "line1 line2");
    }
}
