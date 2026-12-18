//! The command line, mapped onto library calls.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt;
use std::io::{self, IsTerminal, Read, Write};
use std::os::unix::process::ExitStatusExt;
use std::process::ExitCode;
use std::time::{Instant, SystemTime};

use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox, SecretString};

use crate::DatabaseAlias;
use crate::config::{self, ConfigError};
use crate::keychain::{self, KeychainError};
use crate::ledger;
use crate::ledger::LedgerError;
use crate::policy::{self, PolicyError};
use crate::run::{self, RunError, RunOptions};
use crate::runlog::{self, RunLogError};
use crate::setup::{self, SetupError};
use crate::signals::WaitOutcome;
use crate::source::CredentialSource;
use crate::source::direct::{self, DirectSource};
use crate::status;
use crate::ui::{self, ColorChoice, GcDatabaseOutcome, InitConfigOutcome, Spinner, StyleMode};

const INITIAL_STDIN_CAPACITY: usize = 256;

/// The top help: the two commands to start with, then every command once.
const HELP_TEMPLATE: &str = "\
{before-help}{about-with-newline}
\x1b[1m\x1b[4mQuick start:\x1b[0m
  1. \x1b[1mdbvalet setup\x1b[0m
  2. \x1b[1mdbvalet run -- claude\x1b[0m

{usage-heading}\n  {usage}

{all-args}{after-help}";

#[derive(Debug, Parser)]
#[command(version, about, help_template = HELP_TEMPLATE, arg_required_else_help = true)]
pub struct Cli {
    /// Color and styling: auto, always or never.
    #[arg(
        long,
        global = true,
        value_enum,
        default_value_t = ColorChoice::Auto,
        hide_possible_values = true
    )]
    pub color: ColorChoice,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Store a database's admin connection string in the OS keychain.
    ///
    /// Reads it from a hidden prompt, or from stdin when stdin isn't a terminal.
    #[command(display_order = 7)]
    Login { alias: DatabaseAlias },
    /// Check that dbvalet can use a database's stored admin login.
    #[command(display_order = 5)]
    Doctor {
        alias: DatabaseAlias,
        /// Connect without TLS. Allowed only for a database on localhost.
        #[arg(long)]
        allow_plaintext: bool,
        /// Output results as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Create dbvalet_reader and let it read a database's tables.
    ///
    /// Safe to run again, for example with another schema. Creates dbvalet.toml when there's
    /// none, and otherwise prints the entry to add to it.
    #[command(display_order = 8)]
    Init {
        alias: DatabaseAlias,
        /// A schema whose tables dbvalet_reader may read. Repeat it for more than one.
        #[arg(long = "schema", value_name = "NAME", default_value = "public")]
        schemas: Vec<String>,
        /// Connect without TLS. Allowed only for a database on localhost.
        #[arg(long)]
        allow_plaintext: bool,
    },
    /// Run a command with a temporary login, dropped when it exits.
    ///
    /// The command connects through a local proxy and never sees the login's password.
    #[command(display_order = 2)]
    Run {
        /// The database from dbvalet.toml. When the file lists more than one, dbvalet asks on a
        /// terminal and needs this flag otherwise.
        #[arg(long)]
        db: Option<DatabaseAlias>,
        /// A role dbvalet.toml lists for the database.
        #[arg(long, default_value = "reader")]
        role: String,
        /// Connect without TLS. Allowed only for a database on localhost.
        #[arg(long)]
        allow_plaintext: bool,
        /// Record only the run header, without command arguments or SQL statements.
        #[arg(long)]
        no_sql_log: bool,
        /// Don't print the start and end lines on a terminal. Errors still print.
        #[arg(long, short)]
        quiet: bool,
        /// The command and its arguments, after `--`.
        #[arg(last = true, required = true)]
        command: Vec<OsString>,
    },
    /// List recent runs (newest first), or print one run's log.
    ///
    /// The run token and temporary login password are always scrubbed. SQL password redaction
    /// (such as `ALTER ROLE ... PASSWORD '[REDACTED]'`) is lexical and best-effort; use
    /// `dbvalet run --no-sql-log` when query text must stay off disk.
    /// Statements over the 64 KiB capture limit are recorded as a truncation marker.
    #[command(display_order = 4)]
    Log {
        /// The run ID to print. Omit to list recent runs.
        run_id: Option<String>,
        /// Print the newest run's log.
        #[arg(long, conflicts_with = "run_id")]
        last: bool,
        /// Output as JSON: the list of runs, or one run with its statements.
        #[arg(long)]
        json: bool,
    },
    /// Show live runs and the orphaned logins waiting for `dbvalet gc`.
    #[command(display_order = 3)]
    Status {
        /// Output as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Print a shell completion script to stdout.
    #[command(display_order = 9)]
    Completions {
        #[arg(value_parser = CompletionShellParser)]
        shell: CompletionShell,
    },
    /// Store a database's admin login, grant read access, and check it.
    ///
    /// Walks through login, init and doctor with questions on the terminal. Safe to run again:
    /// it offers to reuse the stored login and leaves an entry already in dbvalet.toml as it is.
    #[command(display_order = 1)]
    Setup {
        /// The database's alias. Asked for when omitted.
        alias: Option<DatabaseAlias>,
        /// Connect without TLS. Allowed only for a database on localhost.
        #[arg(long)]
        allow_plaintext: bool,
    },
    /// Drop the temporary logins that killed runs left behind.
    ///
    /// Sweeps every database in this machine's ledger and in dbvalet.toml.
    #[command(display_order = 6)]
    Gc {
        /// Connect without TLS. Allowed only for a database on localhost.
        #[arg(long)]
        allow_plaintext: bool,
        /// Output results as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CompletionShell {
    Bash,
    Zsh,
    Fish,
}

/// Parses the shell like clap's own enum parser, but leaves the rejected value out of its
/// error, since it may be anything pasted in its place.
#[derive(Debug, Clone)]
struct CompletionShellParser;

impl clap::builder::TypedValueParser for CompletionShellParser {
    type Value = CompletionShell;

    fn parse_ref(
        &self,
        command: &clap::Command,
        _arg: Option<&clap::Arg>,
        value: &std::ffi::OsStr,
    ) -> Result<CompletionShell, clap::Error> {
        value
            .to_str()
            .and_then(|value| CompletionShell::from_str(value, false).ok())
            .ok_or_else(|| {
                clap::Error::raw(
                    clap::error::ErrorKind::InvalidValue,
                    "the shell must be one of bash, zsh or fish\n",
                )
                .with_cmd(command)
            })
    }

    fn possible_values(
        &self,
    ) -> Option<Box<dyn Iterator<Item = clap::builder::PossibleValue> + '_>> {
        Some(Box::new(
            CompletionShell::value_variants()
                .iter()
                .filter_map(ValueEnum::to_possible_value),
        ))
    }
}

impl From<CompletionShell> for clap_complete::Shell {
    fn from(shell: CompletionShell) -> Self {
        match shell {
            CompletionShell::Bash => Self::Bash,
            CompletionShell::Zsh => Self::Zsh,
            CompletionShell::Fish => Self::Fish,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error("couldn't read the connection string")]
    ReadConnectionString(#[source] io::Error),
    #[error("the connection string must be a single line")]
    MultipleLines,
    #[error("the connection string didn't contain valid UTF-8")]
    InvalidUtf8,
    #[error(transparent)]
    Keychain(#[from] KeychainError),
    #[error("couldn't read the current directory")]
    CurrentDirectory(#[source] io::Error),
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Init(#[from] direct::InitError),
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error(transparent)]
    Run(#[from] RunError),
    #[error(transparent)]
    RunLog(#[from] RunLogError),
    #[error(transparent)]
    Ledger(#[from] LedgerError),
    #[error("couldn't write to stdout")]
    WriteStdout(#[source] io::Error),
    #[error("couldn't format JSON output")]
    SerializeJson(#[from] serde_json::Error),
    #[error("no database chosen")]
    PickDatabase(#[source] io::Error),
    #[error(transparent)]
    Setup(#[from] SetupError),
}

pub async fn run(cli: Cli) -> Result<ExitCode, CliError> {
    let stdout_mode = StyleMode::for_stdout(cli.color);
    let stderr_mode = StyleMode::for_stderr(cli.color);
    let animate_stderr = io::stderr().is_terminal() && stderr_mode.is_styled();

    match cli.command {
        Command::Login { alias } => {
            let connection_string = read_connection_string(&alias, stderr_mode)?;
            let started = Instant::now();
            keychain::check_replaceable(&alias, &connection_string)?;
            keychain::store(&alias, connection_string)?;
            let elapsed = started.elapsed();
            let mut stdout = io::stdout().lock();
            write_stdout(
                &mut stdout,
                ui::format_login_stored(&alias, elapsed, stdout_mode).as_bytes(),
            )?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Doctor {
            alias,
            allow_plaintext,
            json,
        } => {
            let started = Instant::now();
            let cwd = match std::env::current_dir().map_err(CliError::CurrentDirectory) {
                Ok(cwd) => cwd,
                Err(err) if json => {
                    return write_doctor_json_error(&alias, started.elapsed(), &err);
                }
                Err(err) => return Err(err),
            };
            let roles = match config::find_and_load(&cwd) {
                Ok(config) => config
                    .databases
                    .get(&alias)
                    .map(|policy| policy.roles.clone())
                    .unwrap_or_default(),
                Err(ConfigError::NotFound { .. }) => BTreeMap::new(),
                Err(err) if json => {
                    return write_doctor_json_error(&alias, started.elapsed(), &err);
                }
                Err(err) => return Err(err.into()),
            };
            let spinner = Spinner::start(format!("Checking `{alias}`…"), animate_stderr && !json);
            let checks = direct::doctor(&alias, allow_plaintext, &roles).await;
            spinner.finish().await;
            let elapsed = started.elapsed();

            let rendered = if json {
                ui::format_doctor_json(&alias, &checks, elapsed, None)?
            } else {
                ui::format_doctor(&alias, &checks, elapsed, stdout_mode)
            };
            let mut stdout = io::stdout().lock();
            write_stdout(&mut stdout, rendered.as_bytes())?;
            let all_passed = checks.iter().all(|check| check.passed);
            Ok(if all_passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        Command::Init {
            alias,
            schemas,
            allow_plaintext,
        } => {
            let cwd = std::env::current_dir().map_err(CliError::CurrentDirectory)?;
            let admin = keychain::load(&alias, allow_plaintext)?;
            let started = Instant::now();
            let spinner = Spinner::start(
                format!("Preparing `dbvalet_reader` on `{alias}`…"),
                animate_stderr,
            );
            let report = direct::init(&alias, &admin, &schemas).await;
            spinner.finish().await;
            let report = report?;
            let elapsed = started.elapsed();

            let entry = config::reader_entry(&alias);
            let existing = config::find(&cwd);
            let (outcome, exit) = match existing.as_deref() {
                Some(path) => (
                    InitConfigOutcome::AlreadyExists {
                        path,
                        entry: &entry,
                    },
                    ExitCode::SUCCESS,
                ),
                None => {
                    let path = cwd.join(config::FILE_NAME);
                    match config::create(&path, &entry) {
                        Ok(()) => {
                            let rendered = ui::format_init(
                                &alias,
                                admin.user(),
                                &schemas,
                                &report,
                                &InitConfigOutcome::Created(&path),
                                elapsed,
                                stdout_mode,
                            );
                            let mut stdout = io::stdout().lock();
                            write_stdout(&mut stdout, rendered.as_bytes())?;
                            return Ok(ExitCode::SUCCESS);
                        }
                        // Another init in this directory created it first.
                        Err(err)
                            if err.kind() == io::ErrorKind::AlreadyExists && path.is_file() =>
                        {
                            let rendered = ui::format_init(
                                &alias,
                                admin.user(),
                                &schemas,
                                &report,
                                &InitConfigOutcome::AlreadyExists {
                                    path: &path,
                                    entry: &entry,
                                },
                                elapsed,
                                stdout_mode,
                            );
                            let mut stdout = io::stdout().lock();
                            write_stdout(&mut stdout, rendered.as_bytes())?;
                            return Ok(ExitCode::SUCCESS);
                        }
                        // The grants are in place, so the entry is still worth having.
                        Err(err) => {
                            let _ = write!(
                                io::stderr(),
                                "{}",
                                ui::format_error(
                                    &format_args!(
                                        "couldn't create {}: {err}",
                                        runlog::name_label(path)
                                    ),
                                    stderr_mode
                                )
                            );
                            (
                                InitConfigOutcome::CreateFailed { entry: &entry },
                                ExitCode::FAILURE,
                            )
                        }
                    }
                }
            };
            let rendered = ui::format_init(
                &alias,
                admin.user(),
                &schemas,
                &report,
                &outcome,
                elapsed,
                stdout_mode,
            );
            let mut stdout = io::stdout().lock();
            write_stdout(&mut stdout, rendered.as_bytes())?;
            Ok(exit)
        }
        Command::Run {
            db,
            role,
            allow_plaintext,
            no_sql_log,
            quiet,
            command,
        } => {
            let cwd = std::env::current_dir().map_err(CliError::CurrentDirectory)?;
            let config = config::find_and_load(&cwd)?;
            let db = if offers_database_picker(
                config.databases.len(),
                db.as_ref(),
                io::stdin().is_terminal(),
                io::stderr().is_terminal(),
            ) {
                Some(pick_database(&config, stderr_mode)?)
            } else {
                db
            };
            let (alias, database) = policy::choose_database(&config, db.as_ref())?;
            let grant = policy::choose_role(alias, database, &role)?;
            let max_ttl = policy::max_ttl(database);
            let admin = keychain::load(alias, allow_plaintext)?;
            let upstream = admin.endpoint().clone();
            let source = DirectSource::new(alias.clone(), admin);
            let options = RunOptions {
                database: alias,
                role: &role,
                grant,
                max_ttl,
                sql_log: !no_sql_log,
                chrome: (!quiet && io::stderr().is_terminal()).then_some(stderr_mode),
            };
            let outcome = run::run(&source, &options, upstream, &command).await?;
            Ok(exit_code(outcome))
        }
        Command::Log { run_id, last, json } => show_log(run_id, last, json, stdout_mode),
        Command::Status { json } => show_status(json, stdout_mode, stderr_mode),
        Command::Completions { shell } => {
            let mut script = Vec::new();
            clap_complete::generate(
                clap_complete::Shell::from(shell),
                &mut Cli::command(),
                "dbvalet",
                &mut script,
            );
            write_stdout(&mut io::stdout().lock(), &script)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Setup {
            alias,
            allow_plaintext,
        } => Ok(setup::run(alias, allow_plaintext, stdout_mode, stderr_mode).await?),
        Command::Gc {
            allow_plaintext,
            json,
        } => {
            run_gc(
                allow_plaintext,
                json,
                stdout_mode,
                stderr_mode,
                animate_stderr,
            )
            .await
        }
    }
}

/// Lists recent runs, or prints one: the run `run_id`, or the newest with `last`.
fn show_log(
    run_id: Option<String>,
    last: bool,
    json: bool,
    stdout_mode: StyleMode,
) -> Result<ExitCode, CliError> {
    let mut stdout = io::stdout().lock();
    match (run_id, last, json) {
        (_, true, true) => match runlog::read_newest()? {
            Some(run) => write_stdout(&mut stdout, ui::format_json(&run)?.as_bytes())?,
            None => write_stdout(&mut stdout, b"null\n")?,
        },
        (Some(run_id), false, true) => {
            write_stdout(
                &mut stdout,
                ui::format_json(&runlog::read(&run_id)?)?.as_bytes(),
            )?;
        }
        (None, false, true) => {
            write_stdout(
                &mut stdout,
                ui::format_json(&runlog::list_counted()?)?.as_bytes(),
            )?;
        }
        (None, false, false) if stdout.is_terminal() => {
            let runs = runlog::list_counted()?;
            if runs.is_empty() {
                write_stdout(&mut stdout, b"No runs logged yet.\n")?;
            } else {
                let (_, columns) = console::Term::stdout().size();
                let table = ui::format_run_table(
                    &runs,
                    SystemTime::now(),
                    usize::from(columns),
                    stdout_mode,
                );
                write_stdout(&mut stdout, table.as_bytes())?;
            }
        }
        (None, false, false) => {
            let runs = runlog::list()?;
            if runs.is_empty() {
                write_stdout(&mut stdout, b"No runs logged yet.\n")?;
            }
            for summary in &runs {
                write_stdout(&mut stdout, format!("{summary}\n").as_bytes())?;
            }
        }
        (run_id, last, false) => {
            let run_id = run_id.filter(|_| !last);
            let copied = if stdout.is_terminal() && stdout_mode.is_styled() {
                let mut styler = ui::RunLogStyler::new(&mut stdout);
                copy_run_log(run_id, &mut styler).and_then(|found| {
                    styler.finish().map_err(RunLogError::WriteOutput)?;
                    Ok(found)
                })
            } else {
                copy_run_log(run_id, &mut stdout)
            };
            match copied {
                Ok(true) => {}
                Ok(false) => write_stdout(&mut stdout, b"No runs logged yet.\n")?,
                Err(RunLogError::WriteOutput(err)) if err.kind() == io::ErrorKind::BrokenPipe => {}
                Err(err) => return Err(err.into()),
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Copies the run `run_id`'s log, or the newest with none, to `writer`. False when no run is
/// logged yet.
fn copy_run_log(run_id: Option<String>, writer: &mut impl Write) -> Result<bool, RunLogError> {
    match run_id {
        Some(run_id) => runlog::copy_to(&run_id, writer).map(|()| true),
        None => runlog::copy_newest_to(writer),
    }
}

/// Shows each ledger entry's state. Fails when an entry couldn't be read.
fn show_status(
    json: bool,
    stdout_mode: StyleMode,
    stderr_mode: StyleMode,
) -> Result<ExitCode, CliError> {
    let entries = status::entries()?;
    let rendered = if json {
        ui::format_json(&entries)?
    } else {
        let columns = console::Term::stdout()
            .size_checked()
            .map(|(_, columns)| usize::from(columns));
        ui::format_status(&entries, SystemTime::now(), columns, stdout_mode)
    };
    write_stdout(&mut io::stdout().lock(), rendered.as_bytes())?;
    let mut all_read = true;
    for entry in &entries {
        if let Some(error) = &entry.error {
            all_read = false;
            if !json {
                let _ = write!(io::stderr(), "{}", ui::format_error(error, stderr_mode));
            }
        }
    }
    Ok(if all_read {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// Whether `dbvalet run` asks which database to use instead of refusing: only when there's
/// a choice to make and someone at a terminal to make it.
fn offers_database_picker(
    databases: usize,
    requested: Option<&DatabaseAlias>,
    stdin_is_terminal: bool,
    stderr_is_terminal: bool,
) -> bool {
    databases > 1 && requested.is_none() && stdin_is_terminal && stderr_is_terminal
}

/// Asks on the terminal which of dbvalet.toml's databases to use. Esc or Ctrl-C cancels.
fn pick_database(config: &config::Config, mode: StyleMode) -> Result<DatabaseAlias, CliError> {
    // cliclack colours through `console`, which reads the environment itself, so it gets
    // dbvalet's own --color and NO_COLOR decision instead.
    console::set_colors_enabled(mode.is_styled());
    console::set_colors_enabled_stderr(mode.is_styled());
    let mut select = cliclack::select("Which database?");
    for alias in config.databases.keys() {
        select = select.item(alias.clone(), alias, "");
    }
    select.interact().map_err(CliError::PickDatabase)
}

/// Writes to stdout, treating a closed downstream pipe (`head`, `less`) as a clean stop.
fn write_stdout(stdout: &mut impl Write, bytes: &[u8]) -> Result<(), CliError> {
    match stdout.write_all(bytes) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(err) => Err(CliError::WriteStdout(err)),
    }
}

fn write_doctor_json_error(
    alias: &DatabaseAlias,
    elapsed: std::time::Duration,
    err: &dyn fmt::Display,
) -> Result<ExitCode, CliError> {
    let rendered = ui::format_doctor_json(alias, &[], elapsed, Some(&err.to_string()))?;
    let mut stdout = io::stdout().lock();
    write_stdout(&mut stdout, rendered.as_bytes())?;
    Ok(ExitCode::FAILURE)
}

fn write_gc_json_error(err: &dyn fmt::Display) -> Result<ExitCode, CliError> {
    let rendered = ui::format_gc_json(&[], false, Some(&err.to_string()))?;
    let mut stdout = io::stdout().lock();
    write_stdout(&mut stdout, rendered.as_bytes())?;
    Ok(ExitCode::FAILURE)
}

async fn run_gc(
    allow_plaintext: bool,
    json: bool,
    stdout_mode: StyleMode,
    stderr_mode: StyleMode,
    animate_stderr: bool,
) -> Result<ExitCode, CliError> {
    let cwd = match std::env::current_dir().map_err(CliError::CurrentDirectory) {
        Ok(cwd) => cwd,
        Err(err) if json => return write_gc_json_error(&err),
        Err(err) => return Err(err),
    };
    // Without the ledger no database can be swept safely, so none is tried.
    let mut aliases = match ledger::aliases() {
        Ok(aliases) => aliases,
        Err(err) => {
            if json {
                return write_gc_json_error(&err);
            }
            let _ = write!(io::stderr(), "{}", ui::format_error(&err, stderr_mode));
            return Ok(ExitCode::FAILURE);
        }
    };
    match config::find_and_load(&cwd) {
        Ok(config) => aliases.extend(config.databases.into_keys()),
        Err(ConfigError::NotFound { .. }) => {}
        Err(err) if json => return write_gc_json_error(&err),
        Err(err) => return Err(err.into()),
    }

    if !json && !stdout_mode.is_styled() {
        if aliases.is_empty() {
            print_line(format_args!(
                "nothing to clean up: no database in the ledger or in {}",
                config::FILE_NAME
            ));
        }
        let mut all_swept = true;
        for alias in &aliases {
            all_swept &= gc_plain(alias, allow_plaintext).await;
        }
        return Ok(if all_swept {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }

    let started = Instant::now();
    let spinner = Spinner::start("Sweeping leftover logins…", animate_stderr && !json);
    let mut outcomes = Vec::with_capacity(aliases.len());
    for alias in &aliases {
        outcomes.push(gc_collect(alias, allow_plaintext).await);
    }
    spinner.finish().await;
    let elapsed = started.elapsed();

    let all_swept = outcomes.iter().all(|outcome| outcome.errors.is_empty());
    let rendered = if json {
        ui::format_gc_json(&outcomes, all_swept, None)?
    } else {
        ui::format_gc_styled(&outcomes, !aliases.is_empty(), elapsed)
    };
    let mut stdout = io::stdout().lock();
    write_stdout(&mut stdout, rendered.as_bytes())?;
    Ok(if all_swept {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// Sweeps one database and collects its structured outcome for styled or JSON rendering.
async fn gc_collect(alias: &DatabaseAlias, allow_plaintext: bool) -> GcDatabaseOutcome {
    let admin = match keychain::load(alias, allow_plaintext) {
        Ok(admin) => admin,
        Err(err) => {
            return GcDatabaseOutcome {
                alias: alias.as_str().to_owned(),
                dropped: Vec::new(),
                already_gone: Vec::new(),
                errors: vec![err.to_string()],
            };
        }
    };
    match DirectSource::new(alias.clone(), admin).sweep().await {
        Ok(report) => GcDatabaseOutcome {
            alias: alias.as_str().to_owned(),
            dropped: report.dropped,
            already_gone: report.already_gone,
            errors: report
                .failures
                .into_iter()
                .map(|err| err.to_string())
                .collect(),
        },
        Err(err) => GcDatabaseOutcome {
            alias: alias.as_str().to_owned(),
            dropped: Vec::new(),
            already_gone: Vec::new(),
            errors: vec![err.to_string()],
        },
    }
}

/// Sweeps one database and prints plain v0.1.0 lines. Returns whether nothing failed.
async fn gc_plain(alias: &DatabaseAlias, allow_plaintext: bool) -> bool {
    let outcome = gc_collect(alias, allow_plaintext).await;
    for login in &outcome.dropped {
        print_line(format_args!(
            "`{alias}`: dropped the leftover login `{login}`"
        ));
    }
    for login in &outcome.already_gone {
        print_line(format_args!(
            "`{alias}`: removed the ledger entry for `{login}`, whose login was already gone"
        ));
    }
    for err in &outcome.errors {
        let _ = writeln!(io::stderr(), "dbvalet: `{alias}`: {err}");
    }
    if outcome.dropped.is_empty() && outcome.already_gone.is_empty() && outcome.errors.is_empty() {
        print_line(format_args!("`{alias}`: nothing to clean up"));
    }
    outcome.errors.is_empty()
}

/// Prints a line of `gc`'s report. A closed stdout mustn't stop the sweep of the next database.
fn print_line(line: fmt::Arguments<'_>) {
    let _ = writeln!(io::stdout(), "{line}");
}

/// The child's exit code, or 128 plus the signal that ended the run, as a shell reports it.
fn exit_code(outcome: WaitOutcome) -> ExitCode {
    let code = match outcome {
        WaitOutcome::Exited(status) => status
            .code()
            .or_else(|| status.signal().map(|signal| 128 + signal))
            .unwrap_or(1),
        WaitOutcome::SignalledBeforeSpawn(signal) => 128 + signal,
        WaitOutcome::TimedOut(signal) => 128 + signal.number(),
    };
    ExitCode::from(u8::try_from(code).unwrap_or(u8::MAX))
}

fn read_connection_string(
    alias: &DatabaseAlias,
    stderr_mode: StyleMode,
) -> Result<SecretString, CliError> {
    if io::stdin().is_terminal() {
        let prompt = ui::format_login_prompt(alias, stderr_mode);
        return read_prompt_secret(prompt, rpassword::ConfigBuilder::new().build());
    }
    read_secret_line(io::stdin())
}

fn read_prompt_secret(prompt: String, config: rpassword::Config) -> Result<SecretString, CliError> {
    let secret = rpassword::prompt_password_with_config(prompt, config)
        .map(SecretString::from)
        .map_err(CliError::ReadConnectionString)?;
    // rpassword turns invalid UTF-8 bytes into U+FFFD rather than returning an error.
    if secret.expose_secret().contains('\u{FFFD}') {
        return Err(CliError::InvalidUtf8);
    }
    Ok(secret)
}

fn read_secret_line(mut reader: impl Read) -> Result<SecretString, CliError> {
    // Inputs past INITIAL_STDIN_CAPACITY reallocate, and the old buffer isn't zeroed.
    let mut buffer = SecretBox::new(Box::new(String::with_capacity(INITIAL_STDIN_CAPACITY)));
    reader
        .read_to_string(buffer.expose_secret_mut())
        .map_err(|err| {
            if err.kind() == io::ErrorKind::InvalidData {
                CliError::InvalidUtf8
            } else {
                CliError::ReadConnectionString(err)
            }
        })?;
    let mut non_empty_lines = buffer
        .expose_secret()
        .split(['\n', '\r'])
        .filter(|line| !line.trim().is_empty());
    let first = non_empty_lines.next().unwrap_or("");
    if non_empty_lines.next().is_some() {
        return Err(CliError::MultipleLines);
    }
    Ok(SecretString::from(first.trim_end()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reading_a_piped_secret_trims_trailing_newlines() {
        let secret =
            read_secret_line(b"postgresql://admin:pw@localhost/db\r\n".as_slice()).unwrap();
        assert_eq!(secret.expose_secret(), "postgresql://admin:pw@localhost/db");
    }

    #[test]
    fn reading_a_piped_secret_rejects_invalid_utf8() {
        let err = read_secret_line(b"postgresql://admin:pw@\xff".as_slice()).unwrap_err();
        assert!(matches!(err, CliError::InvalidUtf8));
    }

    #[test]
    fn reading_a_piped_secret_rejects_more_than_one_non_empty_line() {
        let err = read_secret_line(
            b"postgresql://admin:pw1@localhost/db\npostgresql://other:pw2@localhost/db\n"
                .as_slice(),
        )
        .unwrap_err();
        assert!(matches!(err, CliError::MultipleLines));
    }

    #[test]
    fn reading_a_prompt_secret_rejects_invalid_utf8() {
        let config = rpassword::ConfigBuilder::new()
            .input_data(b"postgresql://admin:pw-prompt-9c1\xff@localhost/db\n".to_vec())
            .output_discard()
            .build();
        let err = read_prompt_secret("Prompt: ".to_owned(), config).unwrap_err();
        assert!(matches!(err, CliError::InvalidUtf8));
        assert!(!format!("{err}").contains("pw-prompt-9c1"));
        assert!(!format!("{err:?}").contains("pw-prompt-9c1"));
    }

    #[test]
    fn the_database_picker_is_offered_only_for_several_databases_no_db_and_two_terminals() {
        let app: DatabaseAlias = "app".parse().unwrap();
        assert!(offers_database_picker(2, None, true, true));
        assert!(!offers_database_picker(1, None, true, true));
        assert!(!offers_database_picker(2, Some(&app), true, true));
        assert!(!offers_database_picker(2, None, false, true));
        assert!(!offers_database_picker(2, None, true, false));
    }

    #[test]
    fn exit_code_reports_128_plus_signal_for_signal_ended_runs() {
        use crate::signals::TerminationSignal;

        assert_eq!(
            exit_code(WaitOutcome::TimedOut(TerminationSignal::Interrupt)),
            ExitCode::from(130)
        );
        assert_eq!(
            exit_code(WaitOutcome::TimedOut(TerminationSignal::Terminate)),
            ExitCode::from(143)
        );
        assert_eq!(
            exit_code(WaitOutcome::TimedOut(TerminationSignal::Hangup)),
            ExitCode::from(129)
        );
        assert_eq!(
            exit_code(WaitOutcome::SignalledBeforeSpawn(2)),
            ExitCode::from(130)
        );
    }

    #[tokio::test]
    async fn doctor_and_gc_json_never_expose_a_stored_credential() {
        let alias: DatabaseAlias = "cli-json-secret-test".parse().unwrap();
        let secret_pw = "pw-json-redact-88f1a";
        let conn = format!("postgresql://test_admin:{secret_pw}@127.0.0.1:1/testdb");
        keychain::store(&alias, SecretString::from(conn.clone())).unwrap();

        let checks = direct::doctor(&alias, true, &BTreeMap::new()).await;
        let doctor_json =
            ui::format_doctor_json(&alias, &checks, std::time::Duration::from_millis(12), None)
                .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&doctor_json).unwrap();
        assert_eq!(parsed["alias"], "cli-json-secret-test");
        assert_eq!(parsed["checks"][0]["passed"], true);
        assert!(
            !doctor_json.contains(secret_pw),
            "doctor json leaked password"
        );
        assert!(
            !doctor_json.contains(&conn),
            "doctor json leaked connection string"
        );

        let gc_outcome = gc_collect(&alias, true).await;
        let gc_json = ui::format_gc_json(&[gc_outcome], false, None).unwrap();
        let _: serde_json::Value = serde_json::from_str(&gc_json).unwrap();
        assert!(!gc_json.contains(secret_pw), "gc json leaked password");
        assert!(!gc_json.contains(&conn), "gc json leaked connection string");
    }
}
