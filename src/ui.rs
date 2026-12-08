//! Restrained emerald & slate terminal styling, plain non-TTY fallbacks, and JSON reports.

use std::ffi::OsString;
use std::fmt::{self, Write as _};
use std::io::{self, IsTerminal};
use std::path::Path;
use std::time::{Duration, SystemTime};

use anstyle::{AnsiColor, Color, Effects, Style};
use clap::ValueEnum;
use serde::Serialize;

use crate::DatabaseAlias;
use crate::config;
use crate::runlog::name_label;
use crate::runlog::{self, RunSummary};
use crate::source::direct::{Check, InitReport};
use crate::status::{EntryState, StatusEntry};

mod spinner;
pub(crate) use spinner::Spinner;

const EMERALD: Style = Style::new().fg_color(Some(Color::Ansi(AnsiColor::Green)));
const EMERALD_BOLD: Style = Style::new()
    .fg_color(Some(Color::Ansi(AnsiColor::Green)))
    .effects(Effects::BOLD);
const CORAL: Style = Style::new().fg_color(Some(Color::Ansi(AnsiColor::Red)));
const CORAL_BOLD: Style = Style::new()
    .fg_color(Some(Color::Ansi(AnsiColor::Red)))
    .effects(Effects::BOLD);
const AMBER: Style = Style::new().fg_color(Some(Color::Ansi(AnsiColor::Yellow)));
const MUTED: Style = Style::new().fg_color(Some(Color::Ansi(AnsiColor::BrightBlack)));
const BOLD: Style = Style::new().effects(Effects::BOLD);

const MILLIS_PER_SECOND: u128 = 1_000;
const SECONDS_PER_MINUTE: u64 = 60;
const SECONDS_PER_HOUR: u64 = 3_600;
const SECONDS_PER_DAY: u64 = 86_400;
/// The most a free-text column other than the command takes, so the command keeps its room.
const NAME_COLUMN_WIDTH: usize = 12;
/// The least a table's last column keeps when the terminal is too narrow for every column.
const MIN_LAST_COLUMN_WIDTH: usize = 12;
const COLUMN_GAP: &str = "  ";

/// When to emit ANSI color and box-drawing styling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum ColorChoice {
    #[default]
    Auto,
    Always,
    Never,
}

/// Resolved rendering mode for a single stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StyleMode {
    Styled,
    Plain,
}

impl StyleMode {
    /// Resolves `choice` against stream TTY status, `NO_COLOR`, and `TERM=dumb`.
    pub fn resolve(choice: ColorChoice, is_tty: bool, no_color: bool, dumb_term: bool) -> Self {
        match choice {
            ColorChoice::Always => Self::Styled,
            ColorChoice::Never => Self::Plain,
            ColorChoice::Auto => {
                if is_tty && !no_color && !dumb_term {
                    Self::Styled
                } else {
                    Self::Plain
                }
            }
        }
    }

    pub fn for_stdout(choice: ColorChoice) -> Self {
        resolve_stream(
            choice,
            io::stdout().is_terminal(),
            anstream::AutoStream::choice(&io::stdout()),
        )
    }

    pub fn for_stderr(choice: ColorChoice) -> Self {
        resolve_stream(
            choice,
            io::stderr().is_terminal(),
            anstream::AutoStream::choice(&io::stderr()),
        )
    }

    pub fn is_styled(self) -> bool {
        matches!(self, Self::Styled)
    }
}

fn resolve_stream(choice: ColorChoice, is_tty: bool, detected: anstream::ColorChoice) -> StyleMode {
    match choice {
        ColorChoice::Always => StyleMode::Styled,
        ColorChoice::Never => StyleMode::Plain,
        ColorChoice::Auto => {
            if !is_tty || dumb_term_env() || no_color_env() {
                return StyleMode::Plain;
            }
            match detected {
                anstream::ColorChoice::Always | anstream::ColorChoice::AlwaysAnsi => {
                    StyleMode::Styled
                }
                anstream::ColorChoice::Never | anstream::ColorChoice::Auto => StyleMode::Plain,
            }
        }
    }
}

fn no_color_env() -> bool {
    std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty())
}

fn dumb_term_env() -> bool {
    std::env::var_os("TERM").is_some_and(|value| value == "dumb")
}

/// Pre-scans CLI arguments for `--color` (stopping at `--`) so Clap's `--help` and parse errors
/// honor the same color policy as subcommands.
pub fn pre_parse_color_choice(args: impl IntoIterator<Item = OsString>) -> ColorChoice {
    let mut choice = ColorChoice::Auto;
    let mut iter = args.into_iter().skip(1);
    while let Some(arg) = iter.next() {
        if arg == "--" {
            break;
        }
        let Some(text) = arg.to_str() else {
            continue;
        };
        if text == "--color" {
            if let Some(next) = iter.next()
                && let Some(parsed) = next.to_str().and_then(parse_color_value)
            {
                choice = parsed;
            }
        } else if let Some(rest) = text.strip_prefix("--color=")
            && let Some(parsed) = parse_color_value(rest)
        {
            choice = parsed;
        }
    }
    choice
}

fn parse_color_value(value: &str) -> Option<ColorChoice> {
    match value {
        "auto" => Some(ColorChoice::Auto),
        "always" => Some(ColorChoice::Always),
        "never" => Some(ColorChoice::Never),
        _ => None,
    }
}

/// Maps `choice` + TTY status + environment (`NO_COLOR`, `TERM=dumb`) to Clap's `ColorChoice`.
pub fn clap_color_choice(choice: ColorChoice) -> clap::ColorChoice {
    match choice {
        ColorChoice::Always => clap::ColorChoice::Always,
        ColorChoice::Never => clap::ColorChoice::Never,
        ColorChoice::Auto => {
            if !io::stdout().is_terminal()
                || !io::stderr().is_terminal()
                || no_color_env()
                || dumb_term_env()
            {
                clap::ColorChoice::Never
            } else {
                clap::ColorChoice::Auto
            }
        }
    }
}

/// Formats `duration` compactly for terminal footers (`142ms`, `1.4s`, `4m 12s`, `1h 04m`).
pub fn format_duration(duration: Duration) -> String {
    let millis = duration.as_millis();
    if millis < MILLIS_PER_SECOND {
        return format!("{millis}ms");
    }
    let secs = duration.as_secs();
    if secs < SECONDS_PER_MINUTE {
        let tenths = (duration.subsec_millis() / 100) % 10;
        return format!("{secs}.{tenths}s");
    }
    if secs < SECONDS_PER_HOUR {
        let mins = secs / SECONDS_PER_MINUTE;
        let rem_secs = secs % SECONDS_PER_MINUTE;
        return format!("{mins}m {rem_secs:02}s");
    }
    let hours = secs / SECONDS_PER_HOUR;
    let mins = (secs % SECONDS_PER_HOUR) / SECONDS_PER_MINUTE;
    format!("{hours}h {mins:02}m")
}

/// Prompt prefix for `dbvalet login <alias>`.
pub fn format_login_prompt(alias: &DatabaseAlias, mode: StyleMode) -> String {
    match mode {
        StyleMode::Plain => format!("Admin connection string for `{alias}`: "),
        StyleMode::Styled => {
            format!("{EMERALD}◆{EMERALD:#} Admin connection string for {BOLD}{alias}{BOLD:#}: ")
        }
    }
}

/// Confirmation message after storing an admin login.
pub fn format_login_stored(alias: &DatabaseAlias, elapsed: Duration, mode: StyleMode) -> String {
    match mode {
        StyleMode::Plain => format!("Stored the admin login for `{alias}` in the OS keychain.\n"),
        StyleMode::Styled => format!(
            "{EMERALD_BOLD}✓{EMERALD_BOLD:#} Stored the admin login for {BOLD}{alias}{BOLD:#} in the OS keychain {MUTED}in {}{MUTED:#}\n\
             {MUTED}  next  dbvalet init {alias}   ·   dbvalet doctor {alias}{MUTED:#}\n",
            format_duration(elapsed)
        ),
    }
}

/// Formats `dbvalet doctor`'s check report.
pub fn format_doctor(
    alias: &DatabaseAlias,
    checks: &[Check],
    elapsed: Duration,
    mode: StyleMode,
) -> String {
    if !mode.is_styled() {
        let mut out = String::new();
        for check in checks {
            let _ = writeln!(out, "{check}");
        }
        return out;
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "{MUTED}╭{MUTED:#} {BOLD}dbvalet doctor{BOLD:#} {MUTED}·{MUTED:#} {BOLD}{alias}{BOLD:#}"
    );
    let _ = writeln!(out, "{MUTED}│{MUTED:#}");
    for check in checks {
        if check.passed {
            let _ = writeln!(
                out,
                "{MUTED}│{MUTED:#}  {EMERALD_BOLD}✓{EMERALD_BOLD:#}  {}",
                check.message
            );
        } else {
            let (headline, hint) = split_failure_hint(&check.message);
            let _ = writeln!(
                out,
                "{MUTED}│{MUTED:#}  {CORAL_BOLD}✗{CORAL_BOLD:#}  {CORAL}{headline}{CORAL:#}"
            );
            if let Some(hint) = hint {
                let _ = writeln!(out, "{MUTED}│{MUTED:#}     {MUTED}hint:{MUTED:#} {hint}");
            }
        }
    }
    let _ = writeln!(out, "{MUTED}│{MUTED:#}");

    let failed = checks.iter().filter(|check| !check.passed).count();
    let total = checks.len();
    let timing = format_duration(elapsed);
    if failed == 0 {
        let noun = if total == 1 { "check" } else { "checks" };
        let _ = writeln!(
            out,
            "{MUTED}╰{MUTED:#} {EMERALD_BOLD}{total} {noun} passed{EMERALD_BOLD:#} {MUTED}in {timing}{MUTED:#}"
        );
    } else {
        let noun = if total == 1 { "check" } else { "checks" };
        let _ = writeln!(
            out,
            "{MUTED}╰{MUTED:#} {CORAL_BOLD}{failed} of {total} {noun} failed{CORAL_BOLD:#} {MUTED}in {timing}{MUTED:#}"
        );
    }
    out
}

/// Splits `<failure>: <remediation>` when a failed doctor check carries fix advice after `: `.
fn split_failure_hint(message: &str) -> (&str, Option<&str>) {
    match message.split_once(": ") {
        Some((head, tail)) if !tail.is_empty() => (head, Some(tail)),
        _ => (message, None),
    }
}

#[derive(Serialize)]
struct DoctorJsonReport<'a> {
    alias: &'a str,
    passed: bool,
    duration_ms: u64,
    checks: Vec<DoctorJsonCheck<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'a str>,
}

#[derive(Serialize)]
struct DoctorJsonCheck<'a> {
    passed: bool,
    message: &'a str,
}

/// Serializes `dbvalet doctor`'s report as pretty JSON.
pub fn format_doctor_json(
    alias: &DatabaseAlias,
    checks: &[Check],
    elapsed: Duration,
    error: Option<&str>,
) -> Result<String, serde_json::Error> {
    let report = DoctorJsonReport {
        alias: alias.as_str(),
        passed: error.is_none() && checks.iter().all(|check| check.passed),
        duration_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        checks: checks
            .iter()
            .map(|check| DoctorJsonCheck {
                passed: check.passed,
                message: &check.message,
            })
            .collect(),
        error,
    };
    let mut json = serde_json::to_string_pretty(&report)?;
    json.push('\n');
    Ok(json)
}

/// What `dbvalet init` did with `dbvalet.toml`.
pub enum InitConfigOutcome<'a> {
    Created(&'a Path),
    AlreadyExists { path: &'a Path, entry: &'a str },
    CreateFailed { entry: &'a str },
}

/// Formats `dbvalet init`'s summary output.
pub fn format_init(
    alias: &DatabaseAlias,
    admin_user: &str,
    schemas: &[String],
    report: &InitReport,
    config_outcome: &InitConfigOutcome<'_>,
    elapsed: Duration,
    mode: StyleMode,
) -> String {
    let schema_list = schemas
        .iter()
        .map(|schema| format!("`{}`", name_label(schema)))
        .collect::<Vec<_>>()
        .join(", ");
    let database = name_label(&report.database);
    let admin_user = name_label(admin_user);
    let unreadable_tables: Vec<(String, i64)> = report
        .unreadable_tables
        .iter()
        .map(|(schema, count)| (name_label(schema), *count))
        .collect();

    if !mode.is_styled() {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "dbvalet_reader can read the tables in {schema_list} of database `{}`.",
            database
        );
        for (schema, count) in &unreadable_tables {
            let _ = writeln!(
                out,
                "{count} existing tables in `{schema}` stay unreadable because another role \
                 owns them: their owner must GRANT SELECT on them TO dbvalet_reader."
            );
        }
        let _ = writeln!(
            out,
            "Tables that `{admin_user}` creates later in {schema_list} will be readable too. \
             Tables another role creates need their own GRANT SELECT ... TO dbvalet_reader."
        );
        match config_outcome {
            InitConfigOutcome::Created(path) => {
                let _ = writeln!(out, "\nCreated {} with a `reader` role.", name_label(path));
            }
            InitConfigOutcome::AlreadyExists { path, entry } => {
                let _ = writeln!(
                    out,
                    "\n{} already exists, so dbvalet left it unchanged. \
                     Add this entry to it if it's missing:\n\n{entry}",
                    name_label(path)
                );
            }
            InitConfigOutcome::CreateFailed { entry } => {
                let _ = writeln!(
                    out,
                    "\nAdd this entry to a {}:\n\n{entry}",
                    config::FILE_NAME
                );
            }
        }
        return out;
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "{MUTED}╭{MUTED:#} {BOLD}dbvalet init{BOLD:#} {MUTED}·{MUTED:#} {BOLD}{alias}{BOLD:#}"
    );
    let _ = writeln!(out, "{MUTED}│{MUTED:#}");
    let _ = writeln!(
        out,
        "{MUTED}│{MUTED:#}  {EMERALD_BOLD}✓{EMERALD_BOLD:#}  dbvalet_reader can read the tables in {schema_list} of database `{}`.",
        database
    );
    for (schema, count) in &unreadable_tables {
        let _ = writeln!(
            out,
            "{MUTED}│{MUTED:#}  {AMBER}!{AMBER:#}  {count} existing tables in `{schema}` stay unreadable because another role owns them"
        );
        let _ = writeln!(
            out,
            "{MUTED}│{MUTED:#}     {MUTED}hint:{MUTED:#} their owner must GRANT SELECT on them TO dbvalet_reader."
        );
    }
    let _ = writeln!(
        out,
        "{MUTED}│{MUTED:#}  {MUTED}·{MUTED:#}  Tables that `{admin_user}` creates later in {schema_list} will be readable too."
    );
    match config_outcome {
        InitConfigOutcome::Created(path) => {
            let _ = writeln!(
                out,
                "{MUTED}│{MUTED:#}  {EMERALD_BOLD}✓{EMERALD_BOLD:#}  Created {} with a `reader` role.",
                name_label(path)
            );
            let _ = writeln!(out, "{MUTED}│{MUTED:#}");
            let _ = writeln!(
                out,
                "{MUTED}╰{MUTED:#} {EMERALD_BOLD}ready{EMERALD_BOLD:#} {MUTED}in {}  ·  next: dbvalet doctor {alias}{MUTED:#}",
                format_duration(elapsed)
            );
        }
        InitConfigOutcome::AlreadyExists { path, entry } => {
            let _ = writeln!(
                out,
                "{MUTED}│{MUTED:#}  {MUTED}·{MUTED:#}  {} already exists, left unchanged. Add if missing:",
                name_label(path)
            );
            let _ = writeln!(out, "{MUTED}│{MUTED:#}");
            for line in entry.lines() {
                let _ = writeln!(out, "{MUTED}│{MUTED:#}     {line}");
            }
            let _ = writeln!(out, "{MUTED}│{MUTED:#}");
            let _ = writeln!(
                out,
                "{MUTED}╰{MUTED:#} {EMERALD_BOLD}grants applied{EMERALD_BOLD:#} {MUTED}in {}{MUTED:#}",
                format_duration(elapsed)
            );
        }
        InitConfigOutcome::CreateFailed { entry } => {
            let _ = writeln!(
                out,
                "{MUTED}│{MUTED:#}  {AMBER}!{AMBER:#}  Add this entry to a {}:",
                config::FILE_NAME
            );
            let _ = writeln!(out, "{MUTED}│{MUTED:#}");
            for line in entry.lines() {
                let _ = writeln!(out, "{MUTED}│{MUTED:#}     {line}");
            }
            let _ = writeln!(out, "{MUTED}│{MUTED:#}");
            let _ = writeln!(
                out,
                "{MUTED}╰{MUTED:#} {AMBER}grants applied, config not written{AMBER:#} {MUTED}in {}{MUTED:#}",
                format_duration(elapsed)
            );
        }
    }
    out
}

/// Result of sweeping one database alias in `dbvalet gc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GcDatabaseOutcome {
    pub alias: String,
    pub dropped: Vec<String>,
    pub already_gone: Vec<String>,
    pub errors: Vec<String>,
}

/// Formats `dbvalet gc`'s TTY styled summary. Plain mode streams per database in `cli.rs`.
pub fn format_gc_styled(
    outcomes: &[GcDatabaseOutcome],
    has_targets: bool,
    elapsed: Duration,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{MUTED}╭{MUTED:#} {BOLD}dbvalet gc{BOLD:#}");
    let _ = writeln!(out, "{MUTED}│{MUTED:#}");
    if !has_targets {
        let _ = writeln!(
            out,
            "{MUTED}│{MUTED:#}  {MUTED}·{MUTED:#}  nothing to clean up: no database in the ledger or in {}",
            config::FILE_NAME
        );
        let _ = writeln!(out, "{MUTED}│{MUTED:#}");
        let _ = writeln!(
            out,
            "{MUTED}╰{MUTED:#} {EMERALD_BOLD}clean{EMERALD_BOLD:#} {MUTED}in {}{MUTED:#}",
            format_duration(elapsed)
        );
        return out;
    }

    let mut total_dropped = 0usize;
    let mut total_errors = 0usize;
    for outcome in outcomes {
        total_dropped += outcome.dropped.len();
        total_errors += outcome.errors.len();
        for login in &outcome.dropped {
            let _ = writeln!(
                out,
                "{MUTED}│{MUTED:#}  {EMERALD_BOLD}✓{EMERALD_BOLD:#}  {BOLD}{}{BOLD:#}  dropped leftover login `{login}`",
                outcome.alias
            );
        }
        for login in &outcome.already_gone {
            let _ = writeln!(
                out,
                "{MUTED}│{MUTED:#}  {MUTED}·{MUTED:#}  {BOLD}{}{BOLD:#}  removed ledger entry for `{login}` (already gone)",
                outcome.alias
            );
        }
        for err in &outcome.errors {
            let _ = writeln!(
                out,
                "{MUTED}│{MUTED:#}  {CORAL_BOLD}✗{CORAL_BOLD:#}  {BOLD}{}{BOLD:#}  {CORAL}{err}{CORAL:#}",
                outcome.alias
            );
        }
        if outcome.dropped.is_empty()
            && outcome.already_gone.is_empty()
            && outcome.errors.is_empty()
        {
            let _ = writeln!(
                out,
                "{MUTED}│{MUTED:#}  {MUTED}·{MUTED:#}  {BOLD}{}{BOLD:#}  {MUTED}nothing to clean up{MUTED:#}",
                outcome.alias
            );
        }
    }

    let _ = writeln!(out, "{MUTED}│{MUTED:#}");
    let timing = format_duration(elapsed);
    if total_errors > 0 {
        let noun = if total_errors == 1 { "error" } else { "errors" };
        let _ = writeln!(
            out,
            "{MUTED}╰{MUTED:#} {CORAL_BOLD}{total_errors} {noun}{CORAL_BOLD:#} {MUTED}in {timing}{MUTED:#}"
        );
    } else if total_dropped > 0 {
        let noun = if total_dropped == 1 {
            "login"
        } else {
            "logins"
        };
        let _ = writeln!(
            out,
            "{MUTED}╰{MUTED:#} {EMERALD_BOLD}{total_dropped} {noun} dropped{EMERALD_BOLD:#} {MUTED}in {timing}{MUTED:#}"
        );
    } else {
        let _ = writeln!(
            out,
            "{MUTED}╰{MUTED:#} {EMERALD_BOLD}clean{EMERALD_BOLD:#} {MUTED}in {timing}{MUTED:#}"
        );
    }
    out
}

#[derive(Serialize)]
struct GcJsonReport<'a> {
    ok: bool,
    databases: &'a [GcDatabaseOutcome],
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'a str>,
}

/// Serializes `dbvalet gc`'s report as pretty JSON.
pub fn format_gc_json(
    outcomes: &[GcDatabaseOutcome],
    ok: bool,
    error: Option<&str>,
) -> Result<String, serde_json::Error> {
    let report = GcJsonReport {
        ok,
        databases: outcomes,
        error,
    };
    let mut json = serde_json::to_string_pretty(&report)?;
    json.push('\n');
    Ok(json)
}

/// What `dbvalet run`'s start frame shows. Nothing here is secret.
pub struct RunFrame<'a> {
    pub alias: &'a DatabaseAlias,
    pub role: &'a str,
    pub read_only: bool,
    pub port: u16,
    /// How far ahead the login's `VALID UNTIL` is kept.
    pub ttl: Duration,
    pub max_ttl: Duration,
}

/// Formats `dbvalet run`'s one-line start frame for stderr.
pub fn format_run_start(frame: &RunFrame<'_>, mode: StyleMode) -> String {
    let RunFrame {
        alias,
        role,
        read_only,
        port,
        ttl,
        max_ttl,
    } = frame;
    let access = if *read_only {
        "read-only"
    } else {
        "read-write"
    };
    let role = crate::runlog::role_label(role);
    let ttl = format_ttl(*ttl);
    let max_ttl = format_ttl(*max_ttl);
    match mode {
        StyleMode::Plain => format!(
            "╭ dbvalet  {alias} · {role} ({access}) · 127.0.0.1:{port} · ttl {ttl} (max {max_ttl})\n"
        ),
        StyleMode::Styled => {
            let role_style = if *read_only { EMERALD } else { AMBER };
            format!(
                "{MUTED}╭{MUTED:#} {BOLD}dbvalet{BOLD:#}  {BOLD}{alias}{BOLD:#} {MUTED}·{MUTED:#} \
                 {role_style}{role} ({access}){role_style:#} {MUTED}· 127.0.0.1:{port} · \
                 ttl {ttl} (max {max_ttl}){MUTED:#}\n"
            )
        }
    }
}

/// Formats `dbvalet run`'s one-line receipt, printed once the login is dropped.
/// `queries` is `None` when the run kept no SQL log.
pub fn format_run_receipt(
    login: &str,
    queries: Option<u64>,
    elapsed: Duration,
    mode: StyleMode,
) -> String {
    let queries = match queries {
        Some(1) => " · 1 query".to_owned(),
        Some(count) => format!(" · {count} queries"),
        None => String::new(),
    };
    let elapsed = format_duration(elapsed);
    match mode {
        StyleMode::Plain => {
            format!("╰ dbvalet  dropped {login}{queries} · {elapsed}  (dbvalet log --last)\n")
        }
        StyleMode::Styled => format!(
            "{MUTED}╰{MUTED:#} {BOLD}dbvalet{BOLD:#}  {EMERALD}dropped{EMERALD:#} {login}\
             {MUTED}{queries} · {elapsed}  (dbvalet log --last){MUTED:#}\n"
        ),
    }
}

/// How long ago a run started, in its largest whole unit (`12s ago`, `4m ago`, `3h ago`,
/// `2d ago`). Blank when `started_at` isn't a timestamp dbvalet wrote.
pub fn format_age(started_at: &str, now: SystemTime) -> String {
    let Some(started) = runlog::parse_started_at(started_at) else {
        return String::new();
    };
    // A clock set back since the run started reads as just started.
    let secs = now.duration_since(started).unwrap_or_default().as_secs();
    if secs < SECONDS_PER_MINUTE {
        format!("{secs}s ago")
    } else if secs < SECONDS_PER_HOUR {
        format!("{}m ago", secs / SECONDS_PER_MINUTE)
    } else if secs < SECONDS_PER_DAY {
        format!("{}h ago", secs / SECONDS_PER_HOUR)
    } else {
        format!("{}d ago", secs / SECONDS_PER_DAY)
    }
}

/// Formats `dbvalet log`'s run list as an aligned table for a terminal `columns` wide, cutting
/// each command short to keep its row on one line.
pub fn format_run_table(
    runs: &[RunSummary],
    now: SystemTime,
    columns: usize,
    mode: StyleMode,
) -> String {
    let rows: Vec<Vec<Cell>> = runs
        .iter()
        .map(|run| {
            vec![
                Cell::new(format_age(&run.started_at, now), MUTED),
                Cell::new(run.run_id.clone(), BOLD),
                Cell::new(cut_to_name_width(&run.database), Style::new()),
                Cell::new(cut_to_name_width(&run.role_shown()), BOLD),
                Cell::new(
                    run.queries
                        .map(|count| count.to_string())
                        .unwrap_or_default(),
                    Style::new(),
                ),
                Cell::new(run.command.clone(), MUTED),
            ]
        })
        .collect();
    format_table(
        &["AGE", "RUN ID", "DB", "ROLE", "QUERIES", "COMMAND"],
        &rows,
        Some(columns),
        mode,
    )
}

fn cut_to_name_width(text: &str) -> String {
    console::truncate_str(text, NAME_COLUMN_WIDTH, "…").into_owned()
}

/// Formats `dbvalet status`: one row per ledger entry, and a hint when any wait for `gc`.
pub fn format_status(entries: &[StatusEntry], now: SystemTime, mode: StyleMode) -> String {
    if entries.is_empty() {
        return "No active runs or orphaned logins.\n".to_owned();
    }
    let rows: Vec<Vec<Cell>> = entries
        .iter()
        .map(|entry| {
            let (state, state_style) = match entry.state {
                EntryState::Active => ("active", EMERALD),
                EntryState::Orphaned => ("orphaned", AMBER),
                EntryState::Unreadable => ("unreadable", CORAL),
            };
            let role_style = if entry.read_only == Some(false) {
                AMBER
            } else {
                BOLD
            };
            let run = entry.run.as_ref();
            vec![
                Cell::new(state.to_owned(), state_style),
                Cell::new(entry.database.clone(), Style::new()),
                Cell::new(entry.login.clone(), BOLD),
                Cell::new(
                    run.map(RunSummary::role_shown).unwrap_or_default(),
                    role_style,
                ),
                Cell::new(
                    run.and_then(|run| run.proxy_port)
                        .map(|port| format!("127.0.0.1:{port}"))
                        .unwrap_or_default(),
                    MUTED,
                ),
                Cell::new(
                    run.and_then(|run| run.pid)
                        .map(|pid| pid.to_string())
                        .unwrap_or_default(),
                    MUTED,
                ),
                Cell::new(
                    run.map(|run| format_age(&run.started_at, now))
                        .unwrap_or_default(),
                    MUTED,
                ),
            ]
        })
        .collect();
    let mut out = format_table(
        &["STATE", "DB", "LOGIN", "ROLE", "PROXY", "PID", "AGE"],
        &rows,
        None,
        mode,
    );
    let orphans = entries
        .iter()
        .filter(|entry| entry.state == EntryState::Orphaned)
        .count();
    let waiting = match orphans {
        0 => return out,
        1 => "1 orphaned login waits".to_owned(),
        count => format!("{count} orphaned logins wait"),
    };
    let _ = match mode {
        StyleMode::Plain => writeln!(out, "hint: {waiting} for `dbvalet gc`"),
        StyleMode::Styled => writeln!(
            out,
            "{AMBER}hint:{AMBER:#} {waiting} for {BOLD}dbvalet gc{BOLD:#}"
        ),
    };
    out
}

/// Pretty JSON with a trailing newline, never styled.
pub fn format_json(value: &impl Serialize) -> Result<String, serde_json::Error> {
    let mut json = serde_json::to_string_pretty(value)?;
    json.push('\n');
    Ok(json)
}

/// One table cell and how a terminal styles it.
struct Cell {
    text: String,
    style: Style,
}

impl Cell {
    fn new(text: String, style: Style) -> Self {
        Self { text, style }
    }
}

/// Lines up `rows` under `headings`, each column as wide as its widest cell. With
/// `max_width`, the last column is cut short with `…` so each row fits.
fn format_table(
    headings: &[&str],
    rows: &[Vec<Cell>],
    max_width: Option<usize>,
    mode: StyleMode,
) -> String {
    let heading_row: Vec<Cell> = headings
        .iter()
        .map(|heading| Cell::new((*heading).to_owned(), MUTED))
        .collect();
    let widths: Vec<usize> = (0..headings.len())
        .map(|column| {
            std::iter::once(&heading_row)
                .chain(rows)
                .map(|row| console::measure_text_width(&row[column].text))
                .max()
                .unwrap_or(0)
        })
        .collect();
    let last = headings.len() - 1;
    let before_last: usize = widths[..last].iter().sum::<usize>() + COLUMN_GAP.len() * last;
    let last_width = max_width.map_or(usize::MAX, |max| {
        max.saturating_sub(before_last).max(MIN_LAST_COLUMN_WIDTH)
    });
    let mut out = String::new();
    for row in std::iter::once(&heading_row).chain(rows) {
        for (column, cell) in row.iter().enumerate() {
            if column > 0 {
                out.push_str(COLUMN_GAP);
            }
            let text = if column == last {
                console::truncate_str(&cell.text, last_width, "…")
            } else {
                console::pad_str(&cell.text, widths[column], console::Alignment::Left, None)
            };
            let style = cell.style;
            match mode {
                // An empty cell stays unstyled, so a row's trailing blanks can be trimmed.
                StyleMode::Styled if !cell.text.is_empty() => {
                    let _ = write!(out, "{style}{text}{style:#}");
                }
                StyleMode::Styled | StyleMode::Plain => out.push_str(&text),
            }
        }
        out.truncate(out.trim_end_matches(' ').len());
        out.push('\n');
    }
    out
}

/// Formats a lease length in its largest whole unit: `8h`, `15m`, or `90s`.
fn format_ttl(duration: Duration) -> String {
    let secs = duration.as_secs();
    if secs > 0 && secs.is_multiple_of(SECONDS_PER_HOUR) {
        format!("{}h", secs / SECONDS_PER_HOUR)
    } else if secs > 0 && secs.is_multiple_of(SECONDS_PER_MINUTE) {
        format!("{}m", secs / SECONDS_PER_MINUTE)
    } else {
        format!("{secs}s")
    }
}

/// Formats an inline diagnostic error line for stderr.
pub fn format_error(err: &dyn fmt::Display, mode: StyleMode) -> String {
    match mode {
        StyleMode::Plain => format!("dbvalet: {err}\n"),
        StyleMode::Styled => format!("{CORAL_BOLD}✗ dbvalet:{CORAL_BOLD:#} {err}\n"),
    }
}

/// Formats a styled top-level error including its underlying cause chain.
pub fn format_styled_error_chain(err: &dyn std::error::Error) -> String {
    let mut out = format!("{CORAL_BOLD}✗ dbvalet:{CORAL_BOLD:#} {err}\n");
    for cause in std::iter::successors(err.source(), |current| current.source()) {
        let _ = writeln!(out, "  {MUTED}caused by:{MUTED:#} {cause}");
    }
    out
}

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;

    use super::*;
    use crate::runlog::{LoggedStatement, RunDetail};
    use crate::status::EntryState;

    fn has_ansi(text: &str) -> bool {
        text.contains('\x1b')
    }

    #[test]
    fn color_auto_disables_styling_for_non_tty_no_color_or_dumb_term() {
        assert_eq!(
            StyleMode::resolve(ColorChoice::Auto, true, false, false),
            StyleMode::Styled
        );
        assert_eq!(
            StyleMode::resolve(ColorChoice::Auto, false, false, false),
            StyleMode::Plain
        );
        assert_eq!(
            StyleMode::resolve(ColorChoice::Auto, true, true, false),
            StyleMode::Plain
        );
        assert_eq!(
            StyleMode::resolve(ColorChoice::Auto, true, false, true),
            StyleMode::Plain
        );
    }

    #[test]
    fn color_always_and_never_override_environment_signals() {
        assert_eq!(
            StyleMode::resolve(ColorChoice::Always, false, true, true),
            StyleMode::Styled
        );
        assert_eq!(
            StyleMode::resolve(ColorChoice::Never, true, false, false),
            StyleMode::Plain
        );
    }

    #[test]
    fn pre_parse_color_choice_reads_flag_and_stops_at_double_dash() {
        let args = |items: &[&str]| items.iter().map(OsString::from).collect::<Vec<_>>();
        assert_eq!(
            pre_parse_color_choice(args(&["dbvalet", "--color=never", "--help"])),
            ColorChoice::Never
        );
        assert_eq!(
            pre_parse_color_choice(args(&["dbvalet", "doctor", "--color", "always"])),
            ColorChoice::Always
        );
        assert_eq!(
            pre_parse_color_choice(args(&["dbvalet", "run", "--", "ls", "--color=always"])),
            ColorChoice::Auto
        );
    }

    #[test]
    fn format_duration_picks_readable_units_across_scales() {
        assert_eq!(format_duration(Duration::from_millis(42)), "42ms");
        assert_eq!(format_duration(Duration::from_millis(1_450)), "1.4s");
        assert_eq!(format_duration(Duration::from_secs(252)), "4m 12s");
        assert_eq!(format_duration(Duration::from_secs(3_840)), "1h 04m");
    }

    #[test]
    fn login_styled_confirmation_includes_elapsed_duration() {
        let alias: DatabaseAlias = "app".parse().unwrap();
        let plain = format_login_stored(&alias, Duration::from_millis(24), StyleMode::Plain);
        assert_eq!(
            plain,
            "Stored the admin login for `app` in the OS keychain.\n"
        );
        assert!(!has_ansi(&plain));

        let styled = format_login_stored(&alias, Duration::from_millis(24), StyleMode::Styled);
        assert!(has_ansi(&styled));
        assert!(styled.contains("in 24ms"));
    }

    #[test]
    fn doctor_plain_mode_preserves_v0_1_0_lines_without_ansi() {
        let alias: DatabaseAlias = "app".parse().unwrap();
        let checks = vec![
            Check {
                passed: true,
                message: "the keychain holds an admin login for `app`".to_owned(),
            },
            Check {
                passed: false,
                message: "admin lacks CREATEROLE: grant CREATEROLE".to_owned(),
            },
        ];

        let plain = format_doctor(&alias, &checks, Duration::from_millis(85), StyleMode::Plain);
        assert!(!has_ansi(&plain));
        assert_eq!(
            plain,
            "ok   the keychain holds an admin login for `app`\n\
             FAIL admin lacks CREATEROLE: grant CREATEROLE\n"
        );
    }

    #[test]
    fn doctor_styled_mode_renders_emerald_checks_coral_hints_and_timing() {
        let alias: DatabaseAlias = "app".parse().unwrap();
        let checks = vec![
            Check {
                passed: true,
                message: "the keychain holds an admin login for `app`".to_owned(),
            },
            Check {
                passed: false,
                message: "admin lacks CREATEROLE: run ALTER ROLE app_admin CREATEROLE".to_owned(),
            },
        ];

        let styled = format_doctor(
            &alias,
            &checks,
            Duration::from_millis(142),
            StyleMode::Styled,
        );
        assert!(has_ansi(&styled));
        assert!(styled.contains("✓"));
        assert!(styled.contains("✗"));
        assert!(styled.contains("hint:"));
        assert!(styled.contains("1 of 2 checks failed"));
        assert!(styled.contains("142ms"));
    }

    #[test]
    fn doctor_json_output_is_valid_json_without_ansi_including_config_error() {
        let alias: DatabaseAlias = "app".parse().unwrap();
        let checks = vec![Check {
            passed: true,
            message: "TLS verify-full using the OS trust store".to_owned(),
        }];

        let json = format_doctor_json(&alias, &checks, Duration::from_millis(99), None).unwrap();
        assert!(!has_ansi(&json));
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["alias"], "app");
        assert_eq!(parsed["passed"], true);
        assert_eq!(parsed["duration_ms"], 99);
        assert!(parsed.get("error").is_none());

        let err_json =
            format_doctor_json(&alias, &[], Duration::from_millis(5), Some("bad toml")).unwrap();
        let err_parsed: serde_json::Value = serde_json::from_str(&err_json).unwrap();
        assert_eq!(err_parsed["passed"], false);
        assert_eq!(err_parsed["error"], "bad toml");
    }

    #[test]
    fn gc_json_output_reports_dropped_and_errors_cleanly() {
        let outcomes = vec![GcDatabaseOutcome {
            alias: "app".to_owned(),
            dropped: vec!["dbvalet_abcdefghijklmnop".to_owned()],
            already_gone: vec![],
            errors: vec![],
        }];
        let json = format_gc_json(&outcomes, true, None).unwrap();
        assert!(!has_ansi(&json));
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["databases"][0]["alias"], "app");
        assert_eq!(
            parsed["databases"][0]["dropped"][0],
            "dbvalet_abcdefghijklmnop"
        );
    }

    #[test]
    fn the_plain_run_start_frame_names_the_session_without_ansi() {
        let alias: DatabaseAlias = "app".parse().unwrap();
        let frame = RunFrame {
            alias: &alias,
            role: "reader",
            read_only: true,
            port: 54321,
            ttl: Duration::from_secs(15 * 60),
            max_ttl: Duration::from_secs(8 * 60 * 60),
        };

        assert_eq!(
            format_run_start(&frame, StyleMode::Plain),
            "╭ dbvalet  app · reader (read-only) · 127.0.0.1:54321 · ttl 15m (max 8h)\n"
        );
    }

    #[test]
    fn the_styled_run_start_frame_marks_a_writer_in_amber() {
        let alias: DatabaseAlias = "app".parse().unwrap();
        let frame = RunFrame {
            alias: &alias,
            role: "writer",
            read_only: false,
            port: 54321,
            ttl: Duration::from_secs(90),
            max_ttl: Duration::from_secs(90),
        };

        let styled = format_run_start(&frame, StyleMode::Styled);
        assert!(styled.contains(&format!("{AMBER}writer (read-write){AMBER:#}")));
        assert!(styled.contains("ttl 90s (max 90s)"));
    }

    #[test]
    fn the_run_start_frame_escapes_control_characters_in_a_role_name() {
        let alias: DatabaseAlias = "app".parse().unwrap();
        let frame = RunFrame {
            alias: &alias,
            role: "ops\x1b[31m\nforged",
            read_only: true,
            port: 54321,
            ttl: Duration::from_secs(15 * 60),
            max_ttl: Duration::from_secs(8 * 60 * 60),
        };

        assert_eq!(
            format_run_start(&frame, StyleMode::Plain),
            "╭ dbvalet  app · ops\\u{1b}[31m forged (read-only) · 127.0.0.1:54321 · ttl 15m (max 8h)\n"
        );
    }

    #[test]
    fn the_plain_run_receipt_counts_queries_and_points_at_the_run_log() {
        assert_eq!(
            format_run_receipt(
                "dbvalet_aaaaaaaaaaaaaaaa",
                Some(3),
                Duration::from_secs(252),
                StyleMode::Plain
            ),
            "╰ dbvalet  dropped dbvalet_aaaaaaaaaaaaaaaa · 3 queries · 4m 12s  (dbvalet log --last)\n"
        );
        assert_eq!(
            format_run_receipt(
                "dbvalet_aaaaaaaaaaaaaaaa",
                Some(1),
                Duration::from_millis(1_400),
                StyleMode::Plain
            ),
            "╰ dbvalet  dropped dbvalet_aaaaaaaaaaaaaaaa · 1 query · 1.4s  (dbvalet log --last)\n"
        );
    }

    #[test]
    fn the_run_receipt_leaves_out_the_count_without_a_sql_log() {
        assert_eq!(
            format_run_receipt(
                "dbvalet_aaaaaaaaaaaaaaaa",
                None,
                Duration::from_millis(1_400),
                StyleMode::Plain
            ),
            "╰ dbvalet  dropped dbvalet_aaaaaaaaaaaaaaaa · 1.4s  (dbvalet log --last)\n"
        );
    }

    fn run(run_id: &str, started_at: &str, role: &str, queries: Option<u64>) -> RunSummary {
        RunSummary {
            run_id: run_id.to_owned(),
            started_at: started_at.to_owned(),
            database: "app".to_owned(),
            role: role.to_owned(),
            role_unreadable: false,
            command: "psql -c 'select 1'".to_owned(),
            pid: Some(4242),
            proxy_port: Some(54321),
            queries,
        }
    }

    /// 2026-11-26T10:15:30Z
    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_795_688_130)
    }

    #[test]
    fn a_runs_age_is_shown_in_its_largest_whole_unit() {
        assert_eq!(format_age("2026-11-26T10:15:18Z", now()), "12s ago");
        assert_eq!(format_age("2026-11-26T10:11:00Z", now()), "4m ago");
        assert_eq!(format_age("2026-11-26T07:00:00Z", now()), "3h ago");
        assert_eq!(format_age("2026-11-24T10:15:30Z", now()), "2d ago");
    }

    #[test]
    fn a_start_time_after_now_shows_as_zero_seconds_and_a_malformed_one_as_blank() {
        assert_eq!(format_age("2026-11-26T10:20:00Z", now()), "0s ago");
        assert_eq!(format_age("", now()), "");
        assert_eq!(format_age("2026-11-26T10:15", now()), "");
    }

    #[test]
    fn the_run_table_lines_up_age_run_id_database_role_queries_and_command() {
        let runs = [
            run(
                "bbbbbbbbbbbbbbbb",
                "2026-11-26T10:11:00Z",
                "writer",
                Some(12),
            ),
            run("aaaaaaaaaaaaaaaa", "2026-11-24T10:15:30Z", "reader", None),
        ];

        assert_eq!(
            format_run_table(&runs, now(), 80, StyleMode::Plain),
            "AGE     RUN ID            DB   ROLE    QUERIES  COMMAND\n\
             4m ago  bbbbbbbbbbbbbbbb  app  writer  12       psql -c 'select 1'\n\
             2d ago  aaaaaaaaaaaaaaaa  app  reader           psql -c 'select 1'\n"
        );
    }

    #[test]
    fn a_long_command_is_cut_with_an_ellipsis_to_fit_an_80_column_terminal() {
        let mut long = run(
            "aaaaaaaaaaaaaaaa",
            "2026-11-26T10:15:18Z",
            "reader",
            Some(1),
        );
        long.command = format!("psql -c '{}'", "x".repeat(80));

        let table = format_run_table(&[long], now(), 80, StyleMode::Plain);
        let row = table.lines().nth(1).unwrap();

        assert_eq!(
            row,
            "12s ago  aaaaaaaaaaaaaaaa  app  reader  1        psql -c 'xxxxxxxxxxxxxxxxxxxxx…"
        );
    }

    #[test]
    fn a_long_database_alias_and_role_are_cut_so_the_row_fits_an_80_column_terminal() {
        let mut long = run(
            "aaaaaaaaaaaaaaaa",
            "2026-11-26T10:15:18Z",
            "a_role_name_that_goes_on",
            Some(1),
        );
        long.database = "analytics-warehouse-eu-west-replica-number-two".to_owned();

        let table = format_run_table(&[long], now(), 80, StyleMode::Plain);

        assert_eq!(
            table,
            "AGE      RUN ID            DB            ROLE          QUERIES  COMMAND\n\
             12s ago  aaaaaaaaaaaaaaaa  analytics-w…  a_role_name…  1        psql -c 'select…\n"
        );
    }

    #[test]
    fn a_role_name_holding_a_pasted_password_is_redacted_in_the_table_and_the_json() {
        let pasted = run(
            "aaaaaaaaaaaaaaaa",
            "2026-11-26T10:15:18Z",
            "postgresql://admin:pw-role-table-62@db/app",
            Some(1),
        );

        let table = format_run_table(std::slice::from_ref(&pasted), now(), 80, StyleMode::Styled);
        let json = format_json(&[pasted]).unwrap();

        assert!(!table.contains("pw-role-table-62"), "{table}");
        assert!(!json.contains("pw-role-table-62"), "{json}");
        assert!(json.contains(r#""role": "[REDACTED]""#), "{json}");
    }

    #[test]
    fn a_styled_run_table_shows_the_role_as_a_bold_badge_and_mutes_the_age() {
        let table = format_run_table(
            &[run(
                "aaaaaaaaaaaaaaaa",
                "2026-11-26T10:15:18Z",
                "writer",
                Some(1),
            )],
            now(),
            80,
            StyleMode::Styled,
        );

        assert!(
            table.contains(&format!("{BOLD}writer{BOLD:#}")),
            "{table:?}"
        );
        assert!(
            table.contains(&format!("{MUTED}12s ago{MUTED:#}")),
            "{table:?}"
        );
    }

    #[test]
    fn the_run_list_json_names_every_field_in_snake_case() {
        let json = format_json(&[run(
            "aaaaaaaaaaaaaaaa",
            "2026-11-26T10:15:18Z",
            "reader",
            Some(3),
        )])
        .unwrap();

        assert_eq!(
            json,
            r#"[
  {
    "run_id": "aaaaaaaaaaaaaaaa",
    "started_at": "2026-11-26T10:15:18Z",
    "database": "app",
    "role": "reader",
    "command": "psql -c 'select 1'",
    "pid": 4242,
    "proxy_port": 54321,
    "queries": 3
  }
]
"#
        );
    }

    #[test]
    fn one_runs_json_adds_its_statements_to_the_summary_fields() {
        let detail = RunDetail {
            summary: run(
                "aaaaaaaaaaaaaaaa",
                "2026-11-26T10:15:18Z",
                "reader",
                Some(1),
            ),
            statements: vec![LoggedStatement {
                at: "2026-11-26T10:15:19Z".to_owned(),
                kind: "query",
                sql: "select 1".to_owned(),
            }],
        };

        let parsed: serde_json::Value =
            serde_json::from_str(&format_json(&detail).unwrap()).unwrap();

        assert_eq!(parsed["run_id"], "aaaaaaaaaaaaaaaa");
        assert_eq!(parsed["queries"], 1);
        assert_eq!(
            parsed["statements"],
            serde_json::json!([{"at": "2026-11-26T10:15:19Z", "kind": "query", "sql": "select 1"}])
        );
    }

    fn entry(state: EntryState, read_only: Option<bool>, run: Option<RunSummary>) -> StatusEntry {
        StatusEntry {
            database: "app".to_owned(),
            login: "dbvalet_aaaaaaaaaaaaaaaa".to_owned(),
            state,
            read_only,
            error: None,
            run,
        }
    }

    #[test]
    fn status_lists_an_active_run_with_its_port_and_pid_and_an_orphan_with_the_gc_hint() {
        let entries = [
            entry(
                EntryState::Active,
                None,
                Some(run(
                    "aaaaaaaaaaaaaaaa",
                    "2026-11-26T10:11:00Z",
                    "reader",
                    Some(2),
                )),
            ),
            entry(EntryState::Orphaned, Some(true), None),
        ];

        assert_eq!(
            format_status(&entries, now(), StyleMode::Plain),
            "STATE     DB   LOGIN                     ROLE    PROXY            PID   AGE\n\
             active    app  dbvalet_aaaaaaaaaaaaaaaa  reader  127.0.0.1:54321  4242  4m ago\n\
             orphaned  app  dbvalet_aaaaaaaaaaaaaaaa\n\
             hint: 1 orphaned login waits for `dbvalet gc`\n"
        );
    }

    #[test]
    fn status_with_an_empty_ledger_says_nothing_is_running() {
        assert_eq!(
            format_status(&[], now(), StyleMode::Plain),
            "No active runs or orphaned logins.\n"
        );
    }

    #[test]
    fn a_writable_orphans_role_is_amber_and_a_held_entrys_role_is_neutral() {
        let writable = entry(
            EntryState::Orphaned,
            Some(false),
            Some(run(
                "aaaaaaaaaaaaaaaa",
                "2026-11-26T10:11:00Z",
                "writer",
                Some(2),
            )),
        );
        let held = entry(
            EntryState::Active,
            None,
            Some(run(
                "aaaaaaaaaaaaaaaa",
                "2026-11-26T10:11:00Z",
                "owner",
                Some(2),
            )),
        );

        let shown = format_status(&[writable, held], now(), StyleMode::Styled);

        assert!(
            shown.contains(&format!("{AMBER}writer{AMBER:#}")),
            "{shown:?}"
        );
        assert!(
            shown.contains(&format!("{BOLD}owner {BOLD:#}")),
            "{shown:?}"
        );
    }

    #[test]
    fn the_status_json_names_the_state_and_nests_the_run_log_summary() {
        let json = format_json(&[entry(EntryState::Orphaned, Some(false), None)]).unwrap();

        assert_eq!(
            json,
            r#"[
  {
    "database": "app",
    "login": "dbvalet_aaaaaaaaaaaaaaaa",
    "state": "orphaned",
    "read_only": false,
    "error": null,
    "run": null
  }
]
"#
        );
    }

    #[test]
    fn styled_error_chain_preserves_underlying_causes() {
        let root = io::Error::new(io::ErrorKind::PermissionDenied, "permission denied");
        let err = crate::cli::CliError::CurrentDirectory(root);
        let rendered = format_styled_error_chain(&err);
        assert!(rendered.contains("couldn't read the current directory"));
        assert!(rendered.contains("caused by:"));
        assert!(rendered.contains("permission denied"));
    }

    #[test]
    fn init_summary_shows_names_and_paths_with_terminal_controls_escaped() {
        let alias: DatabaseAlias = "app".parse().unwrap();
        let report = InitReport {
            database: "d\x1b[2Jb".to_owned(),
            unreadable_tables: vec![("s\nch".to_owned(), 2)],
        };
        let path = Path::new("/work/p\tj/dbvalet.toml");

        let out = format_init(
            &alias,
            "ad\x1b[2J\n\tmin",
            &["s\nch".to_owned()],
            &report,
            &InitConfigOutcome::Created(path),
            Duration::from_millis(5),
            StyleMode::Plain,
        );

        assert_eq!(
            out,
            "dbvalet_reader can read the tables in `s\\u{a}ch` of database `d\\u{1b}[2Jb`.\n\
             2 existing tables in `s\\u{a}ch` stay unreadable because another role owns them: \
             their owner must GRANT SELECT on them TO dbvalet_reader.\n\
             Tables that `ad\\u{1b}[2J\\u{a}\\u{9}min` creates later in `s\\u{a}ch` will be readable \
             too. Tables another role creates need their own GRANT SELECT ... TO dbvalet_reader.\n\
             \nCreated /work/p\\u{9}j/dbvalet.toml with a `reader` role.\n"
        );
    }
}
