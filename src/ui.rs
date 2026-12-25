//! The key-counter terminal styling (brass keys and roles, bold names, muted metadata, green
//! confirmed outcomes, red errors), plain non-TTY fallbacks, and JSON reports.

use std::ffi::OsString;
use std::fmt::{self, Write as _};
use std::io::{self, IsTerminal, Write};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::ExitStatus;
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
const AMBER_BOLD: Style = Style::new()
    .fg_color(Some(Color::Ansi(AnsiColor::Yellow)))
    .effects(Effects::BOLD);
/// The cut copy: keys and roles. The theme's own yellow, so it follows the terminal's palette.
const BRASS: Style = Style::new().fg_color(Some(Color::Ansi(AnsiColor::Yellow)));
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
/// The narrowest stderr on which `dbvalet setup` draws its key header.
const SETUP_HEADER_MIN_COLUMNS: usize = 40;
/// `dbvalet setup`'s header key, three rows of block pixels.
const SETUP_KEY: [&str; 3] = [" ▄████▄", "██    █████████████▌", " ▀████▀    ▀▀  ▀██"];
/// The width of [`SETUP_KEY`]'s widest row.
const SETUP_KEY_COLUMNS: usize = 20;
/// Between [`SETUP_KEY`] and the text beside it.
const SETUP_KEY_GAP: &str = "   ";
/// `dbvalet setup`'s prompt for the admin connection string, on one line when it fits.
const CONNECTION_STRING_PROMPT: &str = "Admin connection string (hidden, saved in the OS keychain)";
const NARROW_CONNECTION_STRING_PROMPT: &str = "Admin connection string\nHidden. Saved to keychain.";
/// The prompt's symbol and the gap after it, before its text.
const PROMPT_SYMBOL_COLUMNS: usize = 3;
/// The help's miniature key, two rows of half blocks.
const MINI_KEY: [&str; 2] = ["▄▀▀▄▄▄▄▄▄▄▄", "▀▄▄▀  ▀▀ ▀▀"];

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

/// How clap's help and errors are shown: styled only when both streams are, since clap
/// decides once for whichever stream it writes to.
pub fn help_mode(choice: ColorChoice) -> StyleMode {
    if StyleMode::for_stdout(choice).is_styled() && StyleMode::for_stderr(choice).is_styled() {
        StyleMode::Styled
    } else {
        StyleMode::Plain
    }
}

/// The top help's heading on a styled terminal: a miniature brass key beside the name.
pub fn format_help_header(mode: StyleMode) -> Option<String> {
    mode.is_styled().then(|| {
        let [top, bottom] = MINI_KEY;
        format!("{BRASS}{top}{BRASS:#}  {BOLD}dbvalet{BOLD:#}\n{BRASS}{bottom}{BRASS:#}")
    })
}

/// Wraps only the usage line of a help request shown on stdout. Overriding usage on
/// the command itself would also replace clap's argument-specific parse diagnostics.
pub fn wrapped_terminal_help(err: &clap::Error, mode: StyleMode) -> Option<String> {
    if err.kind() != clap::error::ErrorKind::DisplayHelp || !io::stdout().is_terminal() {
        return None;
    }
    // The width clap wraps the rest of the help to: the terminal's, else `COLUMNS`.
    let columns = console::Term::stdout()
        .size_checked()
        .map(|(_, columns)| usize::from(columns))
        .or_else(|| std::env::var("COLUMNS").ok()?.parse().ok())?;
    let help = match mode {
        StyleMode::Plain => err.to_string(),
        StyleMode::Styled => err.render().ansi().to_string(),
    };
    let line = help
        .lines()
        .find(|line| console::strip_ansi_codes(line).starts_with("Usage: "))?;
    let wrapped = wrap_usage(line, columns)?;
    Some(help.replacen(line, &wrapped, 1))
}

/// Where clap continues a usage on its next line: under the text after `Usage: `.
const USAGE_INDENT: &str = "       ";

/// How clap's styles end: an ANSI reset.
const SGR_RESET: &str = "\x1b[0m";

/// Keep `--` with the command it introduces and preserve clap's styled heading.
fn wrap_usage(rendered: &str, columns: usize) -> Option<String> {
    if console::measure_text_width(rendered) <= columns {
        return None;
    }
    let (heading, usage) = rendered.split_once(' ')?;
    let mut words: Vec<String> = Vec::new();
    for word in usage.split(' ') {
        match words.last_mut() {
            Some(last) if console::strip_ansi_codes(last) == "--" => {
                last.push(' ');
                last.push_str(word);
            }
            _ => words.push(word.to_owned()),
        }
    }
    let mut wrapped = String::new();
    let mut line_width = USAGE_INDENT.len();
    // The style codes still on at this point, so a break can close and reopen them.
    let mut open_style = String::new();
    for word in words {
        let word_width = console::measure_text_width(&word);
        if line_width + 1 + word_width > columns && !wrapped.is_empty() {
            if !open_style.is_empty() {
                wrapped.push_str(SGR_RESET);
            }
            wrapped.push('\n');
            wrapped.push_str(USAGE_INDENT);
            wrapped.push_str(&open_style);
            line_width = USAGE_INDENT.len();
        } else if !wrapped.is_empty() {
            wrapped.push(' ');
            line_width += 1;
        }
        wrapped.push_str(&word);
        line_width += word_width;
        for (start, _) in word.match_indices("\x1b[") {
            let Some(end) = word[start..].find('m') else {
                continue;
            };
            match &word[start..=start + end] {
                SGR_RESET => open_style.clear(),
                code => open_style.push_str(code),
            }
        }
    }
    Some(format!("{heading} {wrapped}"))
}

/// `dbvalet setup`'s header: the brass key with the command and alias beside it. `None` on a
/// plain stderr, or one too narrow for it, where setup shows a one-line title instead.
pub fn format_setup_header(
    alias: Option<&DatabaseAlias>,
    columns: usize,
    mode: StyleMode,
) -> Option<String> {
    if !mode.is_styled() || columns < SETUP_HEADER_MIN_COLUMNS {
        return None;
    }
    let beside = [
        String::new(),
        format!("{BOLD}dbvalet setup{BOLD:#}"),
        alias
            .map(|alias| format!("{MUTED}database{MUTED:#} {BOLD}{alias}{BOLD:#}"))
            .unwrap_or_default(),
    ];
    // A row the terminal wraps would break the key apart.
    let widest_text = beside.iter().map(|text| console::measure_text_width(text));
    if SETUP_KEY_COLUMNS + SETUP_KEY_GAP.len() + widest_text.max().unwrap_or(0) > columns {
        return None;
    }
    let mut out = String::new();
    for (row, text) in SETUP_KEY.iter().zip(beside) {
        let _ = write!(out, "{BRASS}{row}{BRASS:#}");
        if !text.is_empty() {
            let pad = SETUP_KEY_COLUMNS - console::measure_text_width(row);
            let _ = write!(out, "{:pad$}{SETUP_KEY_GAP}{text}", "");
        }
        out.push('\n');
    }
    out.push('\n');
    Some(out)
}

/// `dbvalet setup`'s prompt for the admin connection string on a stderr `columns` wide: its
/// guidance moves to a line of its own when the whole prompt wouldn't fit on one.
pub fn format_connection_string_prompt(columns: usize) -> &'static str {
    // A full last column leaves the cursor waiting to wrap, which throws off the redraw.
    if PROMPT_SYMBOL_COLUMNS + CONNECTION_STRING_PROMPT.len() < columns {
        CONNECTION_STRING_PROMPT
    } else {
        NARROW_CONNECTION_STRING_PROMPT
    }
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
                short_success(&check.headline)
            );
        } else {
            let headline = &check.headline;
            let _ = writeln!(
                out,
                "{MUTED}│{MUTED:#}  {CORAL_BOLD}✗{CORAL_BOLD:#}  {CORAL}{headline}{CORAL:#}"
            );
            if let Some(hint) = &check.hint {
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

/// A passed doctor check without the explanation after its verdict, for the styled report.
/// The plain and JSON reports keep the whole message.
fn short_success(message: &str) -> &str {
    const EXPLANATIONS: [&str; 3] = [", as a superuser", ", through ", ", because "];
    let message = message.strip_suffix(" is 15 or later").unwrap_or(message);
    // Only text after the last quoted name is dbvalet's own, so a name is never cut.
    let own_text_from = message.rfind('`').map_or(0, |at| at + 1);
    EXPLANATIONS
        .iter()
        .filter_map(|explanation| message[own_text_from..].find(explanation))
        .min()
        .map_or(message, |at| &message[..own_text_from + at])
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
    message: std::borrow::Cow<'a, str>,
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
                message: check.message(),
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
    let _ = writeln!(
        out,
        "{MUTED}│{MUTED:#}  {MUTED}·{MUTED:#}  Tables another role creates need their own GRANT SELECT ... TO dbvalet_reader."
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

/// Formats `dbvalet run`'s start frame for a stderr `columns` wide. The proxy address and the
/// rolling expiry join it only when they fit on one line; `dbvalet status` shows them too.
/// A read-only role is called `read-only default`: it turns on `default_transaction_read_only`,
/// which a session can turn off, so only the role's grants are a limit.
pub fn format_run_start(frame: &RunFrame<'_>, columns: usize, mode: StyleMode) -> String {
    let access = if frame.read_only {
        Cell::new("read-only default".to_owned(), Style::new())
    } else {
        Cell::new("read-write".to_owned(), AMBER_BOLD)
    };
    let mut parts = vec![
        Cell::new(frame.alias.to_string(), BOLD),
        Cell::new(runlog::role_label(frame.role), BRASS),
        access,
        Cell::new(format!("{} max", format_ttl(frame.max_ttl)), MUTED),
    ];
    let detail = [
        Cell::new(format!("proxy 127.0.0.1:{}", frame.port), MUTED),
        Cell::new(format!("ttl {} rolling", format_ttl(frame.ttl)), MUTED),
    ];
    if frame_width(parts.iter().chain(&detail)) <= columns {
        parts.extend(detail);
    }
    frame_lines('╭', &parts, columns, mode)
}

/// Formats `dbvalet run`'s receipt for a stderr `columns` wide, printed once the login is
/// dropped: the outcome, telling a failed command apart from the drop, then the command that
/// opens the run's log. `queries` is `None` when the run kept no SQL log.
pub fn format_run_receipt(
    run_id: &str,
    status: ExitStatus,
    queries: Option<u64>,
    elapsed: Duration,
    columns: usize,
    mode: StyleMode,
) -> String {
    let mut parts = vec![Cell::new("Login dropped".to_owned(), EMERALD_BOLD)];
    if let Some(failure) = command_failure(status) {
        parts.push(Cell::new(failure, CORAL_BOLD));
    }
    match queries {
        Some(1) => parts.push(Cell::new("1 query".to_owned(), MUTED)),
        Some(count) => parts.push(Cell::new(format!("{count} queries"), MUTED)),
        None => {}
    }
    parts.push(Cell::new(format_duration(elapsed), MUTED));
    let mut out = frame_lines('╰', &parts, columns, mode);
    let _ = match mode {
        StyleMode::Plain => writeln!(out, "{FRAME_INDENT}dbvalet log {run_id}"),
        StyleMode::Styled => writeln!(out, "{FRAME_INDENT}{MUTED}dbvalet log {run_id}{MUTED:#}"),
    };
    out
}

/// How the child ended, when it didn't succeed: `command exited 7` or `command ended by SIGKILL`.
fn command_failure(status: ExitStatus) -> Option<String> {
    if status.success() {
        return None;
    }
    Some(match (status.code(), status.signal()) {
        (Some(code), _) => format!("command exited {code}"),
        (None, Some(signal)) => match nix::sys::signal::Signal::try_from(signal) {
            Ok(signal) => format!("command ended by {}", signal.as_str()),
            Err(_) => format!("command ended by signal {signal}"),
        },
        (None, None) => "command failed".to_owned(),
    })
}

/// What to do after a run couldn't drop its login. Its ledger entry stays, so gc can retry.
pub fn format_drop_recovery(allow_plaintext: bool, mode: StyleMode) -> String {
    let command = if allow_plaintext {
        "dbvalet gc --allow-plaintext"
    } else {
        "dbvalet gc"
    };
    match mode {
        StyleMode::Plain => format!("dbvalet: run `{command}` to retry the cleanup\n"),
        StyleMode::Styled => format!(
            "{FRAME_INDENT}{MUTED}recover:{MUTED:#} run {BOLD}{command}{BOLD:#} \
             {MUTED}to retry the cleanup{MUTED:#}\n"
        ),
    }
}

/// Where a frame's text starts: `╭ dbvalet  `.
const FRAME_PREFIX_COLUMNS: usize = 11;
/// Under the frame's corner: where its continued lines and the receipt's log command start.
const FRAME_INDENT: &str = "  ";
const FRAME_SEPARATOR: &str = " · ";
const FRAME_SEPARATOR_COLUMNS: usize = 3;

/// How wide `parts` are as one frame line.
fn frame_width<'a>(parts: impl Iterator<Item = &'a Cell>) -> usize {
    let mut width = FRAME_PREFIX_COLUMNS - FRAME_SEPARATOR_COLUMNS;
    for part in parts {
        width += FRAME_SEPARATOR_COLUMNS + console::measure_text_width(&part.text);
    }
    width
}

/// `dbvalet run`'s frame, `╭ dbvalet  a · b · c`, its parts joined by muted dots. A part that
/// would run past `columns` starts a new line under the corner instead of a separator.
fn frame_lines(corner: char, parts: &[Cell], columns: usize, mode: StyleMode) -> String {
    let mut out = match mode {
        StyleMode::Plain => format!("{corner} dbvalet  "),
        StyleMode::Styled => format!("{MUTED}{corner}{MUTED:#} {BOLD}dbvalet{BOLD:#}  "),
    };
    let mut width = FRAME_PREFIX_COLUMNS;
    for (index, part) in parts.iter().enumerate() {
        let part_width = console::measure_text_width(&part.text);
        if index > 0 && width + FRAME_SEPARATOR_COLUMNS + part_width > columns {
            let _ = write!(out, "\n{FRAME_INDENT}");
            width = FRAME_INDENT.len();
        } else if index > 0 {
            let _ = match mode {
                StyleMode::Plain => write!(out, "{FRAME_SEPARATOR}"),
                StyleMode::Styled => write!(out, "{MUTED}{FRAME_SEPARATOR}{MUTED:#}"),
            };
            width += FRAME_SEPARATOR_COLUMNS;
        }
        let style = part.style;
        let _ = match mode {
            StyleMode::Plain => write!(out, "{}", part.text),
            StyleMode::Styled => write!(out, "{style}{}{style:#}", part.text),
        };
        width += part_width;
    }
    out.push('\n');
    out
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

/// The run list's columns left out, first to last, on a terminal too narrow for them: queries,
/// database, then age. The run ID, role and some of the command always stay.
const RUN_TABLE_DROP_ORDER: [usize; 3] = [4, 2, 0];
/// The status table's columns left out, first to last, on a terminal too narrow for them:
/// proxy, PID, age, then database. The state, login and role always stay.
const STATUS_TABLE_DROP_ORDER: [usize; 4] = [4, 5, 6, 1];
/// Putting the database beside the run ID leaves room for the command under long names.
const RUN_STACK: Stack = Stack {
    key: 1,
    beside: Some(2),
    details: &[3, 5],
};
/// The status table on a terminal too narrow for it: the login, then state, role and database.
const STATUS_STACK: Stack = Stack {
    key: 2,
    beside: None,
    details: &[0, 3, 1],
};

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
                Cell::new(cut_to_name_width(&run.role_shown()), BRASS),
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
        &RUN_TABLE_DROP_ORDER,
        &RUN_STACK,
        mode,
    )
}

fn cut_to_name_width(text: &str) -> String {
    console::truncate_str(text, NAME_COLUMN_WIDTH, "…").into_owned()
}

/// The longest run log line styled whole. A longer one, which only a damaged log holds since
/// statements are capped at 64 KiB, streams through unstyled so memory stays bounded.
const MAX_STYLED_LOG_LINE_BYTES: usize = 128 * 1024;

/// Styles one run's log for a terminal as `dbvalet log <run id>` streams it through: header
/// names and statement times muted, statement kinds in brass. Every byte written reaches `out`.
/// [`RunLogStyler::finish`] writes a last line that has no newline.
pub struct RunLogStyler<W: Write> {
    out: W,
    line: Vec<u8>,
    in_header: bool,
    /// The current line outgrew [`MAX_STYLED_LOG_LINE_BYTES`] and streams through unstyled.
    unstyled: bool,
}

impl<W: Write> RunLogStyler<W> {
    pub fn new(out: W) -> Self {
        Self {
            out,
            line: Vec::new(),
            in_header: true,
            unstyled: false,
        }
    }

    /// Writes what is left of the last line and flushes.
    pub fn finish(mut self) -> io::Result<()> {
        if !self.line.is_empty() {
            self.write_line()?;
        }
        self.out.flush()
    }

    fn write_line(&mut self) -> io::Result<()> {
        let styled = std::str::from_utf8(&self.line)
            .ok()
            .and_then(|line| style_log_line(line, &mut self.in_header));
        match styled {
            Some(styled) => self.out.write_all(styled.as_bytes())?,
            None => self.out.write_all(&self.line)?,
        }
        self.line.clear();
        Ok(())
    }
}

impl<W: Write> Write for RunLogStyler<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let taken = buf
            .iter()
            .position(|&byte| byte == b'\n')
            .map_or(buf.len(), |at| at + 1);
        let chunk = &buf[..taken];
        let ends_line = chunk.ends_with(b"\n");
        if self.unstyled {
            self.out.write_all(chunk)?;
        } else {
            self.line.extend_from_slice(chunk);
            if ends_line {
                self.write_line()?;
            } else if self.line.len() > MAX_STYLED_LOG_LINE_BYTES {
                self.out.write_all(&self.line)?;
                self.line.clear();
                self.unstyled = true;
            }
        }
        if ends_line {
            self.unstyled = false;
        }
        Ok(taken)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// One run log line, with or without its newline, styled; `None` leaves it as it is. A blank
/// line ends the header.
fn style_log_line(line: &str, in_header: &mut bool) -> Option<String> {
    let (body, end) = line
        .strip_suffix('\n')
        .map_or((line, ""), |body| (body, "\n"));
    if body.is_empty() {
        *in_header = false;
        return None;
    }
    let styled = if *in_header {
        let (name, value) = body.split_once(": ")?;
        format!("{MUTED}{name}:{MUTED:#} {value}")
    } else {
        let (at, rest) = body.split_once(' ')?;
        let (kind, sql) = rest.split_at_checked(4)?;
        if runlog::parse_started_at(at).is_none() || (kind != "[Q] " && kind != "[P] ") {
            return None;
        }
        format!("{MUTED}{at}{MUTED:#} {BRASS}{kind}{BRASS:#}{sql}")
    };
    Some(styled + end)
}

/// Formats `dbvalet status`: one row per ledger entry, and a hint when any wait for `gc`.
/// `columns` is the terminal's width, or `None` for output that isn't shown on a terminal.
pub fn format_status(
    entries: &[StatusEntry],
    now: SystemTime,
    columns: Option<usize>,
    mode: StyleMode,
) -> String {
    if entries.is_empty() {
        let message = "No active runs or orphaned logins.";
        return if columns.is_some_and(|width| message.len() > width) {
            "No active or orphaned logins.\n".to_owned()
        } else {
            format!("{message}\n")
        };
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
                AMBER_BOLD
            } else {
                BRASS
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
        columns,
        &STATUS_TABLE_DROP_ORDER,
        &STATUS_STACK,
        mode,
    );
    let orphans = entries
        .iter()
        .filter(|entry| entry.state == EntryState::Orphaned)
        .count();
    let (logins, verb) = match orphans {
        0 => return out,
        1 => ("1 orphaned login".to_owned(), "waits"),
        count => (format!("{count} orphaned logins"), "wait"),
    };
    let (hint, command) = match mode {
        StyleMode::Plain => ("hint:".to_owned(), "`dbvalet gc`".to_owned()),
        StyleMode::Styled => (
            format!("{AMBER}hint:{AMBER:#}"),
            format!("{BOLD}dbvalet gc{BOLD:#}"),
        ),
    };
    let line = format!("{hint} {logins} {verb} for {command}");
    if columns.is_some_and(|width| console::measure_text_width(&line) > width) {
        let _ = writeln!(out, "{hint} {logins}\n      run {command}");
    } else {
        let _ = writeln!(out, "{line}");
    }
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

/// How a table shows a row on a terminal too narrow for it: the `key` cell whole on one line,
/// with the `beside` cell after it cut short to fit, then the `details` cells that aren't
/// blank, indented on the next and cut short to fit.
struct Stack {
    key: usize,
    beside: Option<usize>,
    details: &'static [usize],
}

/// Lines up `rows` under `headings`, each column as wide as its widest cell. With `max_width`,
/// the columns in `drop_order` are left out, first to last, until the table fits, and the last
/// column is cut short with `…` so each row fits. When even that is too wide, each row is
/// stacked as `stack` says, without headings.
fn format_table(
    headings: &[&str],
    rows: &[Vec<Cell>],
    max_width: Option<usize>,
    drop_order: &[usize],
    stack: &Stack,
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
    let width_before_last = |shown: &[usize]| {
        let (_, before) = shown.split_last().expect("a table keeps a column");
        before.iter().map(|&column| widths[column]).sum::<usize>() + COLUMN_GAP.len() * before.len()
    };
    let mut shown: Vec<usize> = (0..headings.len()).collect();
    let fits = |shown: &[usize], max: usize| {
        let last = shown[shown.len() - 1];
        width_before_last(shown) + widths[last].min(MIN_LAST_COLUMN_WIDTH) <= max
    };
    if let Some(max) = max_width {
        for dropped in drop_order {
            if fits(&shown, max) {
                break;
            }
            shown.retain(|column| column != dropped);
        }
        if !fits(&shown, max) {
            return format_stacked(rows, stack, max, mode);
        }
    }
    let last = shown[shown.len() - 1];
    let last_width = max_width.map_or(usize::MAX, |max| {
        max.saturating_sub(width_before_last(&shown))
            .max(MIN_LAST_COLUMN_WIDTH)
    });
    let mut out = String::new();
    for row in std::iter::once(&heading_row).chain(rows) {
        for (index, &column) in shown.iter().enumerate() {
            if index > 0 {
                out.push_str(COLUMN_GAP);
            }
            let cell = &row[column];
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

fn format_stacked(rows: &[Vec<Cell>], stack: &Stack, max_width: usize, mode: StyleMode) -> String {
    let styled = |cell: &Cell| match mode {
        StyleMode::Plain => cell.text.clone(),
        StyleMode::Styled => format!("{}{}{:#}", cell.style, cell.text, cell.style),
    };
    let separator = match mode {
        StyleMode::Plain => FRAME_SEPARATOR.to_owned(),
        StyleMode::Styled => format!("{MUTED}{FRAME_SEPARATOR}{MUTED:#}"),
    };
    let mut out = String::new();
    for row in rows {
        let key = &row[stack.key];
        out.push_str(&styled(key));
        if let Some(column) = stack.beside {
            let beside = &row[column];
            let width = console::measure_text_width(&beside.text);
            let room = max_width
                .saturating_sub(console::measure_text_width(&key.text) + FRAME_SEPARATOR_COLUMNS);
            // Cut short rather than left out, unless not even one character fits before `…`.
            if width > 0 && (width <= room || room >= 2) {
                out.push_str(&separator);
                out.push_str(&console::truncate_str(&styled(beside), room, "…"));
            }
        }
        out.push('\n');
        let details: Vec<String> = stack
            .details
            .iter()
            .map(|&column| &row[column])
            .filter(|cell| !cell.text.is_empty())
            .map(styled)
            .collect();
        if !details.is_empty() {
            let details = details.join(&separator);
            let room = max_width.saturating_sub(FRAME_INDENT.len());
            let _ = writeln!(
                out,
                "{FRAME_INDENT}{}",
                console::truncate_str(&details, room, "…")
            );
        }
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
                hint: None,
                headline: "the keychain holds an admin login for `app`".to_owned(),
            },
            Check {
                passed: false,
                hint: None,
                headline: "admin lacks CREATEROLE: grant CREATEROLE".to_owned(),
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
                hint: None,
                headline: "the keychain holds an admin login for `app`".to_owned(),
            },
            Check {
                passed: false,
                hint: Some("run ALTER ROLE app_admin CREATEROLE".to_owned()),
                headline: "admin lacks CREATEROLE".to_owned(),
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
    fn styled_doctor_success_lines_drop_their_explanation_and_plain_ones_keep_it() {
        let alias: DatabaseAlias = "app".parse().unwrap();
        let checks = vec![
            Check {
                passed: true,
                hint: None,
                headline: "`admin` can end other roles' sessions, as a superuser".to_owned(),
            },
            Check {
                passed: true,
                hint: None,
                headline: "`admin` can end the sessions of logins it creates, because dbvalet \
                          sets createrole_self_grant on PostgreSQL 16 and later"
                    .to_owned(),
            },
            Check {
                passed: true,
                hint: None,
                headline: "PostgreSQL 17.2 is 15 or later".to_owned(),
            },
            Check {
                passed: true,
                hint: None,
                headline: "role `a, because b` (`dbvalet_reader`) has no dangerous attributes \
                          or memberships"
                    .to_owned(),
            },
        ];

        let styled = format_doctor(&alias, &checks, Duration::ZERO, StyleMode::Styled);
        let plain = format_doctor(&alias, &checks, Duration::ZERO, StyleMode::Plain);

        let shown = console::strip_ansi_codes(&styled);
        assert!(
            shown.contains("✓  `admin` can end other roles' sessions\n"),
            "{shown}"
        );
        assert!(
            shown.contains("✓  `admin` can end the sessions of logins it creates\n"),
            "{shown}"
        );
        assert!(shown.contains("✓  PostgreSQL 17.2\n"), "{shown}");
        assert!(
            shown.contains(
                "✓  role `a, because b` (`dbvalet_reader`) has no dangerous attributes or \
                 memberships\n"
            ),
            "{shown}"
        );
        assert!(plain.contains("ok   `admin` can end other roles' sessions, as a superuser\n"));
        assert!(plain.contains("ok   PostgreSQL 17.2 is 15 or later\n"));
    }

    #[test]
    fn doctor_json_output_is_valid_json_without_ansi_including_config_error() {
        let alias: DatabaseAlias = "app".parse().unwrap();
        let checks = vec![Check {
            passed: true,
            hint: None,
            headline: "TLS verify-full using the OS trust store".to_owned(),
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

    fn frame<'a>(alias: &'a DatabaseAlias, role: &'a str, read_only: bool) -> RunFrame<'a> {
        RunFrame {
            alias,
            role,
            read_only,
            port: 54321,
            ttl: Duration::from_secs(15 * 60),
            max_ttl: Duration::from_secs(8 * 60 * 60),
        }
    }

    #[test]
    fn on_an_80_column_terminal_the_start_frame_names_database_role_access_and_max_ttl() {
        let alias: DatabaseAlias = "app".parse().unwrap();

        assert_eq!(
            format_run_start(&frame(&alias, "reader", true), 80, StyleMode::Plain),
            "╭ dbvalet  app · reader · read-only default · 8h max\n"
        );
    }

    #[test]
    fn a_wide_terminal_adds_the_proxy_address_and_rolling_ttl_to_the_start_frame() {
        let alias: DatabaseAlias = "app".parse().unwrap();

        assert_eq!(
            format_run_start(&frame(&alias, "reader", true), 120, StyleMode::Plain),
            "╭ dbvalet  app · reader · read-only default · 8h max · proxy 127.0.0.1:54321 · \
             ttl 15m rolling\n"
        );
    }

    #[test]
    fn the_proxy_joins_the_start_frame_only_from_the_width_that_fits_it() {
        let alias: DatabaseAlias = "app".parse().unwrap();
        // The full line is 94 columns wide.
        let fits = format_run_start(&frame(&alias, "reader", true), 94, StyleMode::Plain);
        let one_short = format_run_start(&frame(&alias, "reader", true), 93, StyleMode::Plain);

        assert!(fits.contains("proxy"), "{fits}");
        assert!(!one_short.contains("proxy"), "{one_short}");
    }

    #[test]
    fn every_read_only_role_is_called_read_only_by_default_not_only_reader() {
        let alias: DatabaseAlias = "app".parse().unwrap();

        assert_eq!(
            format_run_start(&frame(&alias, "analyst", true), 80, StyleMode::Plain),
            "╭ dbvalet  app · analyst · read-only default · 8h max\n"
        );
    }

    #[test]
    fn a_44_column_terminal_continues_the_start_frame_on_a_second_line() {
        let app: DatabaseAlias = "app".parse().unwrap();
        let baseline: DatabaseAlias = "baseline".parse().unwrap();

        assert_eq!(
            format_run_start(&frame(&app, "reader", true), 44, StyleMode::Plain),
            "╭ dbvalet  app · reader · read-only default\n  8h max\n"
        );
        assert_eq!(
            format_run_start(&frame(&baseline, "reader", true), 44, StyleMode::Plain),
            "╭ dbvalet  baseline · reader\n  read-only default · 8h max\n"
        );
    }

    #[test]
    fn the_styled_start_frame_shows_the_role_in_brass_and_read_write_in_bold_amber() {
        let alias: DatabaseAlias = "app".parse().unwrap();

        let styled = format_run_start(&frame(&alias, "writer", false), 80, StyleMode::Styled);

        assert!(
            styled.contains(&format!("{BRASS}writer{BRASS:#}")),
            "{styled:?}"
        );
        assert!(
            styled.contains(&format!("{AMBER_BOLD}read-write{AMBER_BOLD:#}")),
            "{styled:?}"
        );
        assert!(styled.contains(&format!("{BOLD}app{BOLD:#}")), "{styled:?}");
    }

    #[test]
    fn the_run_start_frame_escapes_control_characters_in_a_role_name() {
        let alias: DatabaseAlias = "app".parse().unwrap();

        assert_eq!(
            format_run_start(
                &frame(&alias, "ops\x1b[31m\nforged", true),
                80,
                StyleMode::Plain
            ),
            "╭ dbvalet  app · ops\\u{1b}[31m forged · read-only default · 8h max\n"
        );
    }

    fn exited(code: i32) -> ExitStatus {
        ExitStatus::from_raw(code << 8)
    }

    #[test]
    fn the_plain_run_receipt_confirms_the_drop_and_names_the_runs_log_command() {
        assert_eq!(
            format_run_receipt(
                "aaaaaaaaaaaaaaaa",
                exited(0),
                Some(1),
                Duration::from_millis(247),
                80,
                StyleMode::Plain
            ),
            "╰ dbvalet  Login dropped · 1 query · 247ms\n  dbvalet log aaaaaaaaaaaaaaaa\n"
        );
        assert_eq!(
            format_run_receipt(
                "aaaaaaaaaaaaaaaa",
                exited(0),
                Some(3),
                Duration::from_secs(252),
                80,
                StyleMode::Plain
            ),
            "╰ dbvalet  Login dropped · 3 queries · 4m 12s\n  dbvalet log aaaaaaaaaaaaaaaa\n"
        );
    }

    #[test]
    fn the_run_receipt_leaves_out_the_count_without_a_sql_log() {
        assert_eq!(
            format_run_receipt(
                "aaaaaaaaaaaaaaaa",
                exited(0),
                None,
                Duration::from_millis(1_400),
                80,
                StyleMode::Plain
            ),
            "╰ dbvalet  Login dropped · 1.4s\n  dbvalet log aaaaaaaaaaaaaaaa\n"
        );
    }

    #[test]
    fn the_run_receipt_tells_a_failed_command_apart_from_the_dropped_login() {
        assert_eq!(
            format_run_receipt(
                "aaaaaaaaaaaaaaaa",
                exited(7),
                Some(2),
                Duration::from_millis(1_400),
                80,
                StyleMode::Plain
            ),
            "╰ dbvalet  Login dropped · command exited 7 · 2 queries · 1.4s\n  \
             dbvalet log aaaaaaaaaaaaaaaa\n"
        );
        assert_eq!(
            format_run_receipt(
                "aaaaaaaaaaaaaaaa",
                ExitStatus::from_raw(9),
                None,
                Duration::from_millis(1_400),
                80,
                StyleMode::Plain
            ),
            "╰ dbvalet  Login dropped · command ended by SIGKILL · 1.4s\n  \
             dbvalet log aaaaaaaaaaaaaaaa\n"
        );
    }

    #[test]
    fn the_styled_receipt_shows_the_drop_in_green_the_failure_in_red_and_mutes_the_log_command() {
        let styled = format_run_receipt(
            "aaaaaaaaaaaaaaaa",
            exited(7),
            Some(1),
            Duration::from_millis(247),
            80,
            StyleMode::Styled,
        );

        assert!(
            styled.contains(&format!("{EMERALD_BOLD}Login dropped{EMERALD_BOLD:#}")),
            "{styled:?}"
        );
        assert!(
            styled.contains(&format!("{CORAL_BOLD}command exited 7{CORAL_BOLD:#}")),
            "{styled:?}"
        );
        assert!(
            styled.ends_with(&format!("  {MUTED}dbvalet log aaaaaaaaaaaaaaaa{MUTED:#}\n")),
            "{styled:?}"
        );
    }

    #[test]
    fn a_failed_plaintext_drop_keeps_the_loopback_opt_in_in_the_retry_command() {
        assert_eq!(
            format_drop_recovery(true, StyleMode::Plain),
            "dbvalet: run `dbvalet gc --allow-plaintext` to retry the cleanup\n"
        );
        let styled = format_drop_recovery(true, StyleMode::Styled);
        assert!(styled.contains("dbvalet gc --allow-plaintext"));
    }

    #[test]
    fn a_failed_drop_points_at_gc_for_recovery() {
        assert_eq!(
            format_drop_recovery(false, StyleMode::Plain),
            "dbvalet: run `dbvalet gc` to retry the cleanup\n"
        );
    }

    #[test]
    fn a_44_column_terminal_continues_the_receipt_on_a_second_line() {
        assert_eq!(
            format_run_receipt(
                "aaaaaaaaaaaaaaaa",
                exited(7),
                Some(2),
                Duration::from_millis(1_400),
                44,
                StyleMode::Plain
            ),
            "╰ dbvalet  Login dropped · command exited 7\n  2 queries · 1.4s\n  \
             dbvalet log aaaaaaaaaaaaaaaa\n"
        );
    }

    #[test]
    fn the_setup_header_draws_the_key_with_the_command_and_alias_beside_it() {
        let alias: DatabaseAlias = "app".parse().unwrap();

        let header = format_setup_header(Some(&alias), 80, StyleMode::Styled).unwrap();
        let shown = console::strip_ansi_codes(&header);

        assert_eq!(
            shown,
            " ▄████▄\n\
             ██    █████████████▌   dbvalet setup\n \
             ▀████▀    ▀▀  ▀██     database app\n\n"
        );
    }

    #[test]
    fn the_setup_header_falls_back_to_a_plain_title_without_color_or_room() {
        assert_eq!(format_setup_header(None, 80, StyleMode::Plain), None);
        assert_eq!(format_setup_header(None, 39, StyleMode::Styled), None);
    }

    #[test]
    fn an_alias_too_long_to_sit_beside_the_key_gets_the_plain_title() {
        let alias: DatabaseAlias = "analytics-replica-eu".parse().unwrap();

        assert_eq!(
            format_setup_header(Some(&alias), 44, StyleMode::Styled),
            None
        );
        assert!(format_setup_header(Some(&alias), 80, StyleMode::Styled).is_some());
    }

    #[test]
    fn the_connection_string_prompt_moves_its_guidance_to_a_second_line_when_narrow() {
        assert_eq!(
            format_connection_string_prompt(80),
            "Admin connection string (hidden, saved in the OS keychain)"
        );
        assert_eq!(
            format_connection_string_prompt(32),
            "Admin connection string\nHidden. Saved to keychain."
        );
    }

    #[test]
    fn a_usage_too_wide_continues_under_its_first_word_and_keeps_the_double_dash_with_the_command()
    {
        assert_eq!(
            wrap_usage("Usage: dbvalet run [OPTIONS] -- <COMMAND>...", 32).as_deref(),
            Some("Usage: dbvalet run [OPTIONS]\n       -- <COMMAND>...")
        );
        assert_eq!(
            wrap_usage("Usage: dbvalet completions [OPTIONS] <SHELL>", 32).as_deref(),
            Some("Usage: dbvalet completions\n       [OPTIONS] <SHELL>")
        );
        assert_eq!(
            wrap_usage("Usage: dbvalet run [OPTIONS] -- <COMMAND>...", 80),
            None
        );
    }

    #[test]
    fn a_style_open_where_a_usage_wraps_is_closed_before_the_break_and_reopened_after_it() {
        assert_eq!(
            wrap_usage(
                "\x1b[1m\x1b[4mUsage:\x1b[0m \x1b[1mdbvalet completions\x1b[0m [OPTIONS] <SHELL>",
                25
            )
            .as_deref(),
            Some(
                "\x1b[1m\x1b[4mUsage:\x1b[0m \x1b[1mdbvalet\x1b[0m\n       \
                 \x1b[1mcompletions\x1b[0m\n       [OPTIONS] <SHELL>"
            )
        );
    }

    #[test]
    fn the_help_header_shows_the_miniature_key_only_when_styled() {
        assert_eq!(format_help_header(StyleMode::Plain), None);
        let header = format_help_header(StyleMode::Styled).unwrap();
        assert_eq!(
            console::strip_ansi_codes(&header),
            "▄▀▀▄▄▄▄▄▄▄▄  dbvalet\n▀▄▄▀  ▀▀ ▀▀"
        );
    }

    #[test]
    fn a_styled_run_log_keeps_every_character_and_styles_names_times_and_kinds() {
        let log = "run_id: aaaaaaaaaaaaaaaa\n\
                   role: reader\n\
                   \n\
                   2026-11-26T10:00:01Z [Q] select 1\n\
                   not a statement\n";

        let mut out = Vec::new();
        let mut styler = RunLogStyler::new(&mut out);
        for chunk in log.as_bytes().chunks(3) {
            styler.write_all(chunk).unwrap();
        }
        styler.finish().unwrap();
        let styled = String::from_utf8(out).unwrap();

        assert_eq!(console::strip_ansi_codes(&styled), log);
        assert!(
            styled.contains(&format!("{MUTED}role:{MUTED:#} reader\n")),
            "{styled:?}"
        );
        assert!(
            styled.contains(&format!(
                "{MUTED}2026-11-26T10:00:01Z{MUTED:#} {BRASS}[Q] {BRASS:#}select 1\n"
            )),
            "{styled:?}"
        );
        assert!(styled.ends_with("not a statement\n"), "{styled:?}");
    }

    #[test]
    fn a_styled_run_logs_last_line_without_a_newline_is_still_written() {
        let mut out = Vec::new();
        let mut styler = RunLogStyler::new(&mut out);
        styler
            .write_all(b"run_id: aaaaaaaaaaaaaaaa\n\n2026-11-26T10:00:01Z [Q] select 1")
            .unwrap();
        styler.finish().unwrap();

        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!(
                "{MUTED}run_id:{MUTED:#} aaaaaaaaaaaaaaaa\n\n\
                 {MUTED}2026-11-26T10:00:01Z{MUTED:#} {BRASS}[Q] {BRASS:#}select 1"
            )
        );
    }

    #[test]
    fn a_run_log_line_over_the_styling_limit_streams_through_unstyled() {
        let long = format!("2026-11-26T10:00:01Z [Q] {}\n", "x".repeat(200 * 1024));
        let log = format!("run_id: a\n\n{long}2026-11-26T10:00:02Z [Q] select 2\n");
        let mut out = Vec::new();
        let mut styler = RunLogStyler::new(&mut out);
        for chunk in log.as_bytes().chunks(8 * 1024) {
            styler.write_all(chunk).unwrap();
        }
        styler.finish().unwrap();
        let styled = String::from_utf8(out).unwrap();

        assert_eq!(console::strip_ansi_codes(&styled), log);
        assert!(
            styled.contains(&format!("\n\n{long}")),
            "the long line stays plain"
        );
        assert!(
            styled.ends_with(&format!(
                "{MUTED}2026-11-26T10:00:02Z{MUTED:#} {BRASS}[Q] {BRASS:#}select 2\n"
            )),
            "the next line is styled again"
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
    fn a_44_column_run_table_keeps_the_run_id_role_and_command() {
        let runs = [
            RunSummary {
                database: "baseline".to_owned(),
                ..run(
                    "bbbbbbbbbbbbbbbb",
                    "2026-11-26T10:11:00Z",
                    "writer",
                    Some(12),
                )
            },
            RunSummary {
                database: "baseline".to_owned(),
                ..run("aaaaaaaaaaaaaaaa", "2026-11-24T10:15:30Z", "reader", None)
            },
        ];

        assert_eq!(
            format_run_table(&runs, now(), 44, StyleMode::Plain),
            "RUN ID            ROLE    COMMAND\n\
             bbbbbbbbbbbbbbbb  writer  psql -c 'select 1'\n\
             aaaaaaaaaaaaaaaa  reader  psql -c 'select 1'\n"
        );
    }

    #[test]
    fn a_32_column_run_list_keeps_a_command_preview_even_with_long_names() {
        let runs = [RunSummary {
            database: "production01".to_owned(),
            ..run(
                "aaaaaaaaaaaaaaaa",
                "2026-11-24T10:15:30Z",
                "analytics_ro",
                None,
            )
        }];

        let plain = format_run_table(&runs, now(), 32, StyleMode::Plain);
        let styled = format_run_table(&runs, now(), 32, StyleMode::Styled);

        assert_eq!(
            plain,
            "aaaaaaaaaaaaaaaa · production01\n  \
             analytics_ro · psql -c 'selec…\n"
        );
        assert_eq!(console::strip_ansi_codes(&styled), plain);
    }

    #[test]
    fn a_run_list_too_narrow_for_the_whole_database_cuts_it_short_beside_the_run_id() {
        let runs = [RunSummary {
            database: "production-eu-west-replica".to_owned(),
            ..run(
                "aaaaaaaaaaaaaaaa",
                "2026-11-24T10:15:30Z",
                "analytics_ro",
                None,
            )
        }];

        let plain = format_run_table(&runs, now(), 30, StyleMode::Plain);
        let styled = format_run_table(&runs, now(), 30, StyleMode::Styled);

        assert_eq!(
            plain,
            "aaaaaaaaaaaaaaaa · production…\n  \
             analytics_ro · psql -c 'sel…\n"
        );
        assert_eq!(console::strip_ansi_codes(&styled), plain);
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
    fn a_styled_run_table_shows_the_role_in_brass_and_mutes_the_age() {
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
            table.contains(&format!("{BRASS}writer{BRASS:#}")),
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
    fn a_44_column_status_keeps_the_state_login_and_role_and_leaves_out_the_rest() {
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
            format_status(&entries, now(), Some(44), StyleMode::Plain),
            "STATE     LOGIN                     ROLE\n\
             active    dbvalet_aaaaaaaaaaaaaaaa  reader\n\
             orphaned  dbvalet_aaaaaaaaaaaaaaaa\n\
             hint: 1 orphaned login\n      \
             run `dbvalet gc`\n"
        );
    }

    #[test]
    fn the_styled_cleanup_hint_fits_in_44_columns_without_backticks() {
        let entries = [entry(EntryState::Orphaned, Some(true), None)];
        let styled = format_status(&entries, now(), Some(44), StyleMode::Styled);
        assert!(
            console::strip_ansi_codes(&styled)
                .ends_with("hint: 1 orphaned login waits for dbvalet gc\n")
        );
    }

    #[test]
    fn a_32_column_status_stacks_each_login_over_its_state_role_and_database() {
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

        let plain = format_status(&entries, now(), Some(32), StyleMode::Plain);
        let styled = format_status(&entries, now(), Some(32), StyleMode::Styled);

        assert_eq!(
            plain,
            "dbvalet_aaaaaaaaaaaaaaaa\n  \
             active · reader · app\n\
             dbvalet_aaaaaaaaaaaaaaaa\n  \
             orphaned · app\n\
             hint: 1 orphaned login\n      \
             run `dbvalet gc`\n"
        );
        assert_eq!(console::strip_ansi_codes(&styled), plain.replace('`', ""));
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
            format_status(&entries, now(), None, StyleMode::Plain),
            "STATE     DB   LOGIN                     ROLE    PROXY            PID   AGE\n\
             active    app  dbvalet_aaaaaaaaaaaaaaaa  reader  127.0.0.1:54321  4242  4m ago\n\
             orphaned  app  dbvalet_aaaaaaaaaaaaaaaa\n\
             hint: 1 orphaned login waits for `dbvalet gc`\n"
        );
    }

    #[test]
    fn status_with_an_empty_ledger_says_nothing_is_running() {
        assert_eq!(
            format_status(&[], now(), Some(32), StyleMode::Plain),
            "No active or orphaned logins.\n"
        );
        assert_eq!(
            format_status(&[], now(), None, StyleMode::Plain),
            "No active runs or orphaned logins.\n"
        );
    }

    #[test]
    fn a_writable_orphans_role_is_bold_amber_and_a_held_entrys_role_is_brass() {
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

        let shown = format_status(&[writable, held], now(), None, StyleMode::Styled);

        assert!(
            shown.contains(&format!("{AMBER_BOLD}writer{AMBER_BOLD:#}")),
            "{shown:?}"
        );
        assert!(
            shown.contains(&format!("{BRASS}owner {BRASS:#}")),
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

    #[test]
    fn the_styled_init_summary_gives_the_same_access_information_as_the_plain_one() {
        let alias: DatabaseAlias = "app".parse().unwrap();
        let schemas = ["public".to_owned()];
        let report = InitReport {
            database: "shop".to_owned(),
            unreadable_tables: vec![("public".to_owned(), 2)],
        };
        let outcome = InitConfigOutcome::Created(Path::new("/work/dbvalet.toml"));
        let elapsed = Duration::from_millis(5);

        let plain = format_init(
            &alias,
            "app_admin",
            &schemas,
            &report,
            &outcome,
            elapsed,
            StyleMode::Plain,
        );
        let styled = format_init(
            &alias,
            "app_admin",
            &schemas,
            &report,
            &outcome,
            elapsed,
            StyleMode::Styled,
        );
        let styled = console::strip_ansi_codes(&styled);

        let readable = "dbvalet_reader can read the tables in `public` of database `shop`.";
        assert!(plain.contains(readable), "{plain}");
        assert!(styled.contains(readable), "{styled}");

        let unreadable =
            "2 existing tables in `public` stay unreadable because another role owns them";
        assert!(plain.contains(unreadable), "{plain}");
        assert!(styled.contains(unreadable), "{styled}");

        let owner_grant = "their owner must GRANT SELECT on them TO dbvalet_reader.";
        assert!(plain.contains(owner_grant), "{plain}");
        assert!(styled.contains(owner_grant), "{styled}");

        let admins_later_tables =
            "Tables that `app_admin` creates later in `public` will be readable too.";
        assert!(plain.contains(admins_later_tables), "{plain}");
        assert!(styled.contains(admins_later_tables), "{styled}");

        let other_roles_later_tables =
            "Tables another role creates need their own GRANT SELECT ... TO dbvalet_reader.";
        assert!(plain.contains(other_roles_later_tables), "{plain}");
        assert!(styled.contains(other_roles_later_tables), "{styled}");
    }
}
