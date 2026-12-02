use std::io::{self, Write};
use std::process::ExitCode;

use clap::{CommandFactory, FromArgMatches};
use dbvalet::cli::{self, Cli};
use dbvalet::ui::{self, StyleMode};

fn main() -> anyhow::Result<ExitCode> {
    let raw_color = ui::pre_parse_color_choice(std::env::args_os());
    let matches = Cli::command()
        .color(ui::clap_color_choice(raw_color))
        .get_matches();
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
            let err = anyhow::Error::from(err);
            if stderr_mode.is_styled() {
                let _ = write!(io::stderr(), "{}", ui::format_styled_error_chain(&err));
                Ok(ExitCode::FAILURE)
            } else {
                // Preserve plain v0.1.0 `Error:` + `Caused by:` formatting for pipes and scripts.
                Err(err)
            }
        }
    }
}
