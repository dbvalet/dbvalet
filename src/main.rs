use std::io::{self, Write};
use std::process::ExitCode;

use clap::{CommandFactory, FromArgMatches};
use dbvalet::cli::{self, Cli};
use dbvalet::ui::{self, StyleMode};

fn main() -> anyhow::Result<ExitCode> {
    let raw_color = ui::pre_parse_color_choice(std::env::args_os());
    let help_mode = ui::help_mode(raw_color);
    let mut command = Cli::command().color(ui::clap_color_choice(raw_color));
    if let Some(header) = ui::format_help_header(help_mode) {
        command = command.before_help(header);
    }
    let matches = match command.try_get_matches() {
        Ok(matches) => matches,
        Err(err) => {
            if let Some(help) = ui::wrapped_terminal_help(&err, help_mode) {
                let _ = write!(io::stdout(), "{help}");
                return Ok(ExitCode::SUCCESS);
            }
            err.exit();
        }
    };
    let cli = Cli::from_arg_matches(&matches)?;
    let stderr_mode = StyleMode::for_stderr(cli.color);

    // Keep the single-threaded runtime so child spawns stay on the main thread; Linux
    // delivers PR_SET_PDEATHSIG when the spawning thread exits, not when the process does.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    match runtime.block_on(cli::run(cli)) {
        Ok(code) => Ok(code),
        Err(err) => {
            if stderr_mode.is_styled() {
                let _ = write!(io::stderr(), "{}", ui::format_styled_error_chain(&err));
                Ok(ExitCode::FAILURE)
            } else {
                // Preserve plain v0.1.0 `Error:` + `Caused by:` formatting for pipes and scripts.
                Err(anyhow::Error::from(err))
            }
        }
    }
}
