use std::io::{self, Write};
use std::process::ExitCode;

use clap::Parser;
use dbvalet::cli::{self, Cli};
use dbvalet::ui::{self, StyleMode};

fn main() -> anyhow::Result<ExitCode> {
    let cli = Cli::parse();
    let stderr_mode = StyleMode::for_stderr(cli.color);
    // Keep the single-threaded runtime so child spawns stay on the main thread; Linux
    // delivers PR_SET_PDEATHSIG when the spawning thread exits, not when the process does.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    match runtime.block_on(cli::run(cli)) {
        Ok(code) => Ok(code),
        Err(err) => {
            let _ = write!(io::stderr(), "{}", ui::format_error(&err, stderr_mode));
            Ok(ExitCode::FAILURE)
        }
    }
}
