//! Transient braille spinner on stderr for interactive terminal runs.

use std::io::{self, Write};
use std::time::Duration;

use anstyle::{AnsiColor, Style};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const FRAMES: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const FRAME_INTERVAL: Duration = Duration::from_millis(80);
const CLEAR_LINE: &str = "\r\x1b[2K";

/// An animated stderr spinner that clears itself cleanly when finished or dropped.
pub struct Spinner {
    active: Option<ActiveSpinner>,
}

struct ActiveSpinner {
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl Spinner {
    /// Returns a no-op spinner that writes nothing.
    pub fn inert() -> Self {
        Self { active: None }
    }

    /// Starts an emerald braille spinner on stderr when `enabled` is true.
    pub fn start(message: impl Into<String>, enabled: bool) -> Self {
        if !enabled {
            return Self::inert();
        }
        let message = message.into();
        let cancel = CancellationToken::new();
        let child_cancel = cancel.clone();
        let task = tokio::spawn(async move {
            let emerald = Style::new().fg_color(Some(AnsiColor::Green.into()));
            let muted = Style::new().fg_color(Some(AnsiColor::BrightBlack.into()));
            let mut interval = tokio::time::interval(FRAME_INTERVAL);
            let mut index = 0usize;
            loop {
                tokio::select! {
                    () = child_cancel.cancelled() => break,
                    _ = interval.tick() => {
                        let frame = FRAMES[index % FRAMES.len()];
                        index = index.wrapping_add(1);
                        let mut stderr = io::stderr().lock();
                        let _ = write!(
                            stderr,
                            "{CLEAR_LINE}{emerald}{frame}{emerald:#} {muted}{message}{muted:#}"
                        );
                        let _ = stderr.flush();
                    }
                }
            }
            clear_stderr_line();
        });
        Self {
            active: Some(ActiveSpinner { cancel, task }),
        }
    }

    /// Stops the spinner and waits for its line to be cleared before returning.
    pub async fn finish(mut self) {
        if let Some(active) = self.active.take() {
            active.cancel.cancel();
            let _ = active.task.await;
        }
    }
}

impl Drop for Spinner {
    fn drop(&mut self) {
        if let Some(active) = self.active.take() {
            active.cancel.cancel();
            active.task.abort();
            clear_stderr_line();
        }
    }
}

fn clear_stderr_line() {
    let mut stderr = io::stderr().lock();
    let _ = stderr.write_all(CLEAR_LINE.as_bytes());
    let _ = stderr.flush();
}
