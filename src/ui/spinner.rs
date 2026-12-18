//! Transient spinners on stderr for interactive terminal runs: braille dots, or a key being cut.

use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anstyle::{AnsiColor, Color, Style};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::runlog::needs_terminal_escape;

const FRAMES: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
/// A key blank whose teeth are cut one by one, held for a beat once it is done.
const KEY_FRAMES: &[&str] = &["o━━━━━", "o┳━━━━", "o┳┳━━━", "o┳┳━┳━", "o┳┳━┳┳", "o┳┳━┳┳"];
const INITIAL_DELAY: Duration = Duration::from_millis(60);
const FRAME_INTERVAL: Duration = Duration::from_millis(80);
const KEY_FRAME_INTERVAL: Duration = Duration::from_millis(140);
const EMERALD: Style = Style::new().fg_color(Some(Color::Ansi(AnsiColor::Green)));
const BRASS: Style = Style::new().fg_color(Some(Color::Ansi(AnsiColor::Yellow)));
const MAX_MESSAGE_CHARS: usize = 72;
const MIN_MESSAGE_CHARS: usize = 12;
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
        Self::start_with(message.into(), enabled, FRAMES, FRAME_INTERVAL, EMERALD)
    }

    /// Starts a brass key-cutting spinner on stderr when `enabled` is true. Like any spinner it
    /// draws nothing for work that finishes within its first frame's delay.
    pub(crate) fn start_key(message: impl Into<String>, enabled: bool) -> Self {
        Self::start_with(
            message.into(),
            enabled,
            KEY_FRAMES,
            KEY_FRAME_INTERVAL,
            BRASS,
        )
    }

    fn start_with(
        message: String,
        enabled: bool,
        frames: &'static [&'static str],
        frame_interval: Duration,
        frame_style: Style,
    ) -> Self {
        if !enabled {
            return Self::inert();
        }
        let terminal_columns = console::Term::stderr()
            .size_checked()
            .map(|(_, columns)| usize::from(columns));
        // The frame, then a space.
        let Some(limit) = message_limit(terminal_columns, frames[0].chars().count() + 1) else {
            return Self::inert();
        };
        let message = truncate_single_line(&message, limit);
        let cancel = CancellationToken::new();
        let child_cancel = cancel.clone();
        let drawn = Arc::new(AtomicBool::new(false));
        let child_drawn = Arc::clone(&drawn);
        let task = tokio::spawn(async move {
            let muted = Style::new().fg_color(Some(Color::Ansi(AnsiColor::BrightBlack)));
            let start_at = tokio::time::Instant::now() + INITIAL_DELAY;
            let mut interval = tokio::time::interval_at(start_at, frame_interval);
            let mut index = 0usize;
            loop {
                tokio::select! {
                    () = child_cancel.cancelled() => break,
                    _ = interval.tick() => {
                        let frame = frames[index % frames.len()];
                        index = index.wrapping_add(1);
                        let mut stderr = io::stderr().lock();
                        if write!(
                            stderr,
                            "{CLEAR_LINE}{frame_style}{frame}{frame_style:#} {muted}{message}{muted:#}"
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

/// How many characters of message fit beside a `prefix_columns` wide frame on a stderr
/// `terminal_columns` wide, or `None` when too few do and the spinner stays off. The last
/// column stays free: a full row can wrap, and clearing it would leave the wrapped part behind.
fn message_limit(terminal_columns: Option<usize>, prefix_columns: usize) -> Option<usize> {
    let Some(columns) = terminal_columns else {
        return Some(MAX_MESSAGE_CHARS);
    };
    let room = columns.saturating_sub(prefix_columns + 1);
    (room >= MIN_MESSAGE_CHARS).then_some(room.min(MAX_MESSAGE_CHARS))
}

/// Keeps spinner text to a single line within `max_columns` so cleanup never leaves wrapped
/// rows. Controls become spaces first, so none can move the cursor.
fn truncate_single_line(text: &str, max_columns: usize) -> String {
    let single_line: String = text
        .chars()
        .map(|c| if needs_terminal_escape(c) { ' ' } else { c })
        .collect();
    console::truncate_str(&single_line, max_columns, "…").into_owned()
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

    #[test]
    fn a_message_of_wide_glyphs_is_cut_by_the_columns_they_take() {
        assert_eq!(truncate_single_line("鍵鍵鍵鍵鍵", 7), "鍵鍵鍵…");
        assert_eq!(truncate_single_line("a\x1b[2Jb", 40), "a [2Jb");
    }

    #[test]
    fn the_message_fits_beside_the_frame_with_the_last_column_free() {
        assert_eq!(message_limit(Some(44), 7), Some(36));
        assert_eq!(message_limit(Some(200), 7), Some(MAX_MESSAGE_CHARS));
        assert_eq!(message_limit(None, 7), Some(MAX_MESSAGE_CHARS));
    }

    #[test]
    fn a_terminal_too_narrow_for_a_short_message_gets_no_spinner() {
        assert_eq!(message_limit(Some(20), 7), Some(12));
        assert_eq!(message_limit(Some(19), 7), None);
    }
}
