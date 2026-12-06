//! Local per-run plain-text log files under `$XDG_STATE_HOME/dbvalet/runs/` (or
//! `~/.local/state/dbvalet/runs/`).
//!
//! ## How passwords and secrets are shown
//!
//! - **Runtime secrets (guaranteed):** Every occurrence of the per-run token and the temporary
//!   login's password is scrubbed verbatim and replaced with `[REDACTED]` before truncation and
//!   before writing to disk, in both the `command:` header and every statement line. Extended
//!   protocol `B` (Bind) frames are never logged.
//! - **SQL password redaction (lexical, best-effort):**
//!   - Any SQL string literal following a keyword ending in `password` (`PASSWORD`, `sslpassword`,
//!     etc.) or `CONNECTION` — including single-quoted, `E'...'`, `U&'...'`, `N'...'`, dollar-quoted
//!     (`$$...$$`, `$tag$...$tag$`), backslash-escaped (`standard_conforming_strings = off`),
//!     newline-continued, and unterminated literals — is replaced with `'[REDACTED]'`.
//!     Non-literal forms (`ALTER ROLE ... PASSWORD NULL`) and column references
//!     (`SELECT password FROM users`) are preserved.
//!   - Dollar-quoted bodies (such as `DO $$ ... $$`) and embedded single-quoted SQL statements
//!     (such as `EXECUTE 'ALTER ROLE ... PASSWORD ''...'''`) are redacted recursively, failing
//!     closed if nesting exceeds the recursion limit. When string literals in a statement form an
//!     `ALTER`/`CREATE` credential template (even split across concatenated literals), remaining
//!     string literals in that statement are replaced with `'[REDACTED]'`.
//!   - Inside string literals, URI userinfo secrets (`scheme://user:SECRET@`), URI query parameters
//!     whose decoded key ends in `password`, and libpq conninfo `password=` / `*password=` values
//!     (such as in `dblink`) are replaced with `[REDACTED]`.
//!   - Statements that are truncated, invalid UTF-8, or non-ASCII under a non-UTF-8
//!     `client_encoding` are omitted from the log rather than partially decoded.
//!   - Because SQL redaction is lexical, it cannot catch passwords constructed dynamically at
//!     runtime (such as `chr()`, `decode()`, or PL/pgSQL variables). Use `--no-sql-log` whenever
//!     query text must never be written to disk.
//! - **`command:` header redaction:** CLI arguments are never parsed as SQL (so `--long-flag` or
//!   `/*` globs cannot hide credentials). Non-UTF-8 arguments are omitted, URI userinfo and query
//!   password parameters are redacted, and on the first case-insensitive `password` or `connection`
//!   in an argument, everything after it (or the following argument when it ends with that keyword)
//!   is replaced with `[REDACTED]`.
//! - **Terminal safety:** Control characters, Unicode line/paragraph separators (`U+2028`,
//!   `U+2029`), and bidirectional control characters are escaped both when written and when shown
//!   by `dbvalet log`.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use secrecy::{ExposeSecret, SecretString};

use crate::{DatabaseAlias, is_run_id, state_dir};

mod redact;
use redact::{redact_command_argument, redact_sql};

const RUNS_SUBDIR: &str = "runs";
const LOG_EXTENSION: &str = ".log";
const DIR_MODE_OWNER_ONLY: u32 = 0o700;
const FILE_MODE_OWNER_ONLY: u32 = 0o600;
const MAX_RECENT_RUNS: usize = 50;
const MAX_HEADER_LINES: usize = 32;
const SECONDS_PER_DAY: u64 = 86_400;
const SECONDS_PER_HOUR: u64 = 3_600;
const SECONDS_PER_MINUTE: u64 = 60;
const REDACTED_SECRET: &str = "[REDACTED]";
const OMITTED_ARG: &str = "[omitted]";
const TRUNCATED_MARKER: &str = "/* truncated */";

/// Maximum byte length of a single logged statement line before the truncation marker.
pub(crate) const MAX_LOGGED_QUERY_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatementKind {
    Query,
    Parse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedSql<'a> {
    Text(&'a str),
    Truncated,
    Omitted(&'static str),
}

impl StatementKind {
    fn tag(self) -> &'static str {
        match self {
            Self::Query => "Q",
            Self::Parse => "P",
        }
    }
}

#[derive(Clone)]
pub struct RunHeader {
    pub run_id: String,
    pub started_at: SystemTime,
    pub database: DatabaseAlias,
    pub role: String,
    pub valid_until: String,
    pub max_ttl: Option<Duration>,
    /// dbvalet's own process, so a reader can tell whether the run is still alive.
    pub pid: u32,
    /// `None` when the proxy never started listening.
    pub proxy_port: Option<u16>,
    pub command: Vec<OsString>,
    pub sql_log: bool,
}

impl fmt::Debug for RunHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunHeader")
            .field("run_id", &self.run_id)
            .field("started_at", &self.started_at)
            .field("database", &self.database)
            .field("role", &self.role)
            .field("valid_until", &self.valid_until)
            .field("max_ttl", &self.max_ttl)
            .field("pid", &self.pid)
            .field("proxy_port", &self.proxy_port)
            .field("command", &REDACTED_SECRET)
            .field("sql_log", &self.sql_log)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct RunSecrets {
    token: SecretString,
    login_password: SecretString,
}

impl RunSecrets {
    pub fn new(token: SecretString, login_password: SecretString) -> Self {
        Self {
            token,
            login_password,
        }
    }

    fn scrub(&self, text: &str) -> String {
        let mut out = text.to_owned();
        for secret in [
            self.token.expose_secret(),
            self.login_password.expose_secret(),
        ] {
            if !secret.is_empty() {
                out = out.replace(secret, REDACTED_SECRET);
            }
        }
        out
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct RunSummary {
    pub run_id: String,
    pub started_at: String,
    pub database: String,
    /// As the log holds it, which a log written before roles were redacted may hold
    /// unredacted. Anything but the v0.1.0 list shows [`RunSummary::role_shown`] instead.
    pub role: String,
    /// Whether the role line was cut short by a crash, or isn't valid UTF-8.
    pub(crate) role_unreadable: bool,
    pub command: String,
    /// Absent from logs written before dbvalet recorded it.
    pub pid: Option<u32>,
    /// Absent from logs written before dbvalet recorded it.
    pub proxy_port: Option<u16>,
    /// How many statements the log holds. `None` when it wasn't counted, the run kept no
    /// SQL log, or its header was cut short.
    pub queries: Option<u64>,
}

impl RunSummary {
    /// The role as [`shown_role`] shows it, or blank when its line can't be read whole, since
    /// a URI cut short or garbled no longer looks like one to the redactor.
    pub fn role_shown(&self) -> String {
        if self.role_unreadable {
            String::new()
        } else {
            shown_role(&self.role)
        }
    }
}

impl fmt::Debug for RunSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunSummary")
            .field("run_id", &self.run_id)
            .field("started_at", &self.started_at)
            .field("database", &self.database)
            .field("role", &self.role_shown())
            .field("command", &self.command)
            .field("pid", &self.pid)
            .field("proxy_port", &self.proxy_port)
            .field("queries", &self.queries)
            .finish()
    }
}

impl serde::Serialize for RunSummary {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(serde::Serialize)]
        struct Shown<'a> {
            run_id: &'a str,
            started_at: &'a str,
            database: &'a str,
            role: String,
            command: &'a str,
            pid: Option<u32>,
            proxy_port: Option<u16>,
            queries: Option<u64>,
        }
        Shown {
            run_id: &self.run_id,
            started_at: &self.started_at,
            database: &self.database,
            role: self.role_shown(),
            command: &self.command,
            pid: self.pid,
            proxy_port: self.proxy_port,
            queries: self.queries,
        }
        .serialize(serializer)
    }
}

/// One run's header and the statements its log holds, already redacted when written.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RunDetail {
    #[serde(flatten)]
    pub summary: RunSummary,
    pub statements: Vec<LoggedStatement>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LoggedStatement {
    pub at: String,
    /// `query` for a simple-protocol query, `parse` for an extended-protocol Parse.
    pub kind: &'static str,
    pub sql: String,
}

impl fmt::Display for RunSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}  {}  {}  {}  {}",
            self.started_at, self.run_id, self.database, self.role, self.command
        )
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RunLogError {
    #[error("can't find the state directory: set HOME or XDG_STATE_HOME")]
    NoStateDir,
    #[error("couldn't create the run log directory {}", name_label(.path))]
    CreateDir {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("couldn't create the run log {}", name_label(.path))]
    CreateFile {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("couldn't write the run log header to {}", name_label(.path))]
    WriteHeader {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("couldn't read the run log directory {}", name_label(.path))]
    ReadDir {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("couldn't read the run log {}", name_label(.path))]
    ReadFile {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("couldn't write the run log output")]
    WriteOutput(#[source] io::Error),
    #[error("no run log found for `{run_id}`")]
    NotFound { run_id: String },
    /// Leaves out what was given, since that may be anything pasted in its place.
    #[error("that isn't a run ID: `dbvalet log` lists them")]
    InvalidRunId,
}

#[derive(Clone)]
pub struct RunLog {
    inner: Arc<RunLogInner>,
}

struct RunLogInner {
    path: PathBuf,
    file: Mutex<File>,
    secrets: RunSecrets,
    write_error_reported: AtomicBool,
    statements_written: AtomicU64,
}

impl fmt::Debug for RunLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunLog").finish_non_exhaustive()
    }
}

/// Creates the run's owner-only log file. [`RunLog::write_header`] fills in its header.
pub fn create(
    run_id: &str,
    started_at: SystemTime,
    secrets: RunSecrets,
) -> Result<RunLog, RunLogError> {
    let dir = default_runs_dir()?;
    create_in(&dir, run_id, started_at, secrets)
}

/// Recent runs from their headers alone, so without a statement count.
pub fn list() -> Result<Vec<RunSummary>, RunLogError> {
    let dir = default_runs_dir()?;
    list_in(&dir, false)
}

/// Recent runs, each with the number of statements its log holds.
pub fn list_counted() -> Result<Vec<RunSummary>, RunLogError> {
    list_in(&default_runs_dir()?, true)
}

/// The summary of the run `run_id` from its header alone, or `None` when it has no log.
pub fn find(run_id: &str) -> Result<Option<RunSummary>, RunLogError> {
    find_in(&default_runs_dir()?, run_id)
}

/// Reads one run's header and statements.
pub fn read(run_id: &str) -> Result<RunDetail, RunLogError> {
    read_in(&default_runs_dir()?, run_id)
}

/// Reads the newest run's header and statements, or `None` when no run is logged.
pub fn read_newest() -> Result<Option<RunDetail>, RunLogError> {
    read_newest_in(&default_runs_dir()?)
}

/// Streams the newest run's log into `writer`, as [`copy_to`] does. Returns false when no
/// run is logged.
pub fn copy_newest_to(writer: &mut impl Write) -> Result<bool, RunLogError> {
    copy_newest_to_in(&default_runs_dir()?, writer)
}

/// Streams the run log for `run_id` into `writer`, with its role line shown as
/// [`RunSummary::role_shown`] shows it, and nothing past a header cut short.
pub fn copy_to(run_id: &str, writer: &mut impl Write) -> Result<(), RunLogError> {
    let dir = default_runs_dir()?;
    copy_to_in(&dir, run_id, writer)
}

impl RunLog {
    /// Writes the header, which must come before any statement.
    pub fn write_header(&self, header: &RunHeader) -> Result<(), RunLogError> {
        let header_text = format_header(header, &self.inner.secrets);
        self.inner
            .file
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .write_all(header_text.as_bytes())
            .map_err(|source| RunLogError::WriteHeader {
                path: self.inner.path.clone(),
                source,
            })
    }

    /// How many statements this run's log holds, as `dbvalet log` shows them.
    pub fn statements_written(&self) -> u64 {
        self.inner.statements_written.load(Ordering::Relaxed)
    }

    /// Redacts passwords and runtime secrets from `sql`, normalizes it onto one line,
    /// truncates if needed, and writes it to the run log file.
    pub fn statement(&self, kind: StatementKind, sql: ObservedSql<'_>) {
        let single_line = match sql {
            ObservedSql::Truncated => {
                // An incomplete statement can omit the context needed to identify a credential.
                TRUNCATED_MARKER.to_owned()
            }
            ObservedSql::Omitted(reason) => format!("/* omitted: {reason} */"),
            ObservedSql::Text(sql) => {
                if sql.trim().is_empty() {
                    return;
                }
                let scrubbed = self.inner.secrets.scrub(sql);
                let redacted = redact_sql(&scrubbed);
                let scrubbed = self.inner.secrets.scrub(&redacted);
                let mut line = sanitize_single_line(&scrubbed);
                if line.trim().is_empty() {
                    return;
                }
                if line.len() > MAX_LOGGED_QUERY_BYTES {
                    truncate_utf8(&mut line, MAX_LOGGED_QUERY_BYTES);
                    line.push(' ');
                    line.push_str(TRUNCATED_MARKER);
                }
                line
            }
        };
        let line = format!(
            "{} [{}] {single_line}\n",
            format_utc_rfc3339(SystemTime::now()),
            kind.tag()
        );
        let mut file = self
            .inner
            .file
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match file.write_all(line.as_bytes()) {
            Ok(()) => {
                self.inner
                    .statements_written
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(err)
                if !self
                    .inner
                    .write_error_reported
                    .swap(true, Ordering::Relaxed) =>
            {
                // Logging failures must never break or block the database relay (ADR-0002).
                let _ = writeln!(
                    io::stderr(),
                    "dbvalet: couldn't write to the run log: {err}"
                );
            }
            Err(_) => {}
        }
    }
}

fn truncate_utf8(text: &mut String, max_bytes: usize) {
    if text.len() <= max_bytes {
        return;
    }
    let mut boundary = max_bytes;
    while !text.is_char_boundary(boundary) {
        boundary -= 1;
    }
    text.truncate(boundary);
}

fn default_runs_dir() -> Result<PathBuf, RunLogError> {
    state_dir()
        .map(|dir| dir.join(RUNS_SUBDIR))
        .ok_or(RunLogError::NoStateDir)
}

fn create_in(
    dir: &Path,
    run_id: &str,
    started_at: SystemTime,
    secrets: RunSecrets,
) -> Result<RunLog, RunLogError> {
    DirBuilder::new()
        .recursive(true)
        .mode(DIR_MODE_OWNER_ONLY)
        .create(dir)
        .map_err(|source| RunLogError::CreateDir {
            path: dir.to_owned(),
            source,
        })?;
    let file_name = format!(
        "{}-{}{LOG_EXTENSION}",
        format_utc_filename_prefix(started_at),
        run_id
    );
    let path = dir.join(file_name);
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(FILE_MODE_OWNER_ONLY)
        .open(&path)
        .map_err(|source| RunLogError::CreateFile {
            path: path.clone(),
            source,
        })?;

    Ok(RunLog {
        inner: Arc::new(RunLogInner {
            path,
            file: Mutex::new(file),
            secrets,
            write_error_reported: AtomicBool::new(false),
            statements_written: AtomicU64::new(0),
        }),
    })
}

fn format_header(header: &RunHeader, secrets: &RunSecrets) -> String {
    let max_ttl = match header.max_ttl {
        Some(duration) => format_duration(duration),
        None => "not set".to_owned(),
    };
    let sql_log = if header.sql_log {
        "enabled"
    } else {
        "disabled (--no-sql-log)"
    };
    let command = if header.sql_log {
        header.command.as_slice()
    } else {
        &header.command[..header.command.len().min(1)]
    };
    let command = format_command(command, secrets);
    let proxy_port = header
        .proxy_port
        .map(|port| format!("proxy_port: {port}\n"))
        .unwrap_or_default();
    format!(
        "run_id: {}\n\
         started_at: {}\n\
         database: {}\n\
         role: {}\n\
         valid_until: {}\n\
         max_ttl: {max_ttl}\n\
         sql_log: {sql_log}\n\
         pid: {}\n\
         {proxy_port}\
         command: {command}\n\
         \n",
        sanitize_single_line(&header.run_id),
        format_utc_rfc3339(header.started_at),
        sanitize_single_line(header.database.as_str()),
        role_label(&header.role),
        sanitize_single_line(&header.valid_until),
        header.pid,
    )
}

fn format_duration(duration: Duration) -> String {
    let secs = duration.as_secs();
    if secs > 0 && secs.is_multiple_of(SECONDS_PER_MINUTE) {
        format!("{}m", secs / SECONDS_PER_MINUTE)
    } else {
        format!("{secs}s")
    }
}

/// Formats CLI arguments for the `command:` header without parsing shell text as SQL.
fn format_command(command: &[OsString], secrets: &RunSecrets) -> String {
    let mut out = Vec::with_capacity(command.len());
    let mut redact_next = false;
    for arg in command {
        if redact_next {
            out.push(REDACTED_SECRET.to_owned());
            redact_next = false;
            continue;
        }
        let Some(text) = arg.to_str() else {
            out.push(OMITTED_ARG.to_owned());
            continue;
        };
        let (redacted, needs_next) = redact_command_argument(text);
        redact_next = needs_next;
        let scrubbed = secrets.scrub(&redacted);
        let single_line = sanitize_single_line(&scrubbed);
        out.push(quote_command_arg(&single_line));
    }
    out.join(" ")
}

fn quote_command_arg(arg: &str) -> String {
    if arg.is_empty() {
        return "''".to_owned();
    }
    let needs_quoting = arg.bytes().any(|b| {
        !(b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'_' | b'.' | b'/' | b':' | b'=' | b'+' | b'@' | b'[' | b']'
            ))
    });
    if !needs_quoting {
        return arg.to_owned();
    }
    if !arg.contains('\'') {
        return format!("'{arg}'");
    }
    let escaped = arg.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn list_in(dir: &Path, counted: bool) -> Result<Vec<RunSummary>, RunLogError> {
    let entries = sorted_run_files(dir)?;
    let mut summaries = Vec::new();
    for (file_name, run_id, path) in entries.into_iter().take(MAX_RECENT_RUNS) {
        let body = if counted { Body::Count } else { Body::Skip };
        match File::open(&path).and_then(|file| read_run(file, &run_id, body)) {
            Ok(summary) => summaries.push(summary),
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(RunLogError::ReadFile {
                    path: dir.join(file_name),
                    source,
                });
            }
        }
    }
    Ok(summaries)
}

fn find_in(dir: &Path, run_id: &str) -> Result<Option<RunSummary>, RunLogError> {
    let Some(path) = run_file(dir, run_id)? else {
        return Ok(None);
    };
    match File::open(&path).and_then(|file| read_run(file, run_id, Body::Skip)) {
        Ok(summary) => Ok(Some(summary)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(RunLogError::ReadFile { path, source }),
    }
}

fn read_in(dir: &Path, requested_run_id: &str) -> Result<RunDetail, RunLogError> {
    let path = existing_run_file(dir, requested_run_id)?;
    let file = File::open(&path).map_err(|source| RunLogError::ReadFile {
        path: path.clone(),
        source,
    })?;
    read_detail(file, &path, requested_run_id)
}

fn read_newest_in(dir: &Path) -> Result<Option<RunDetail>, RunLogError> {
    let Some((run_id, path, file)) = open_newest(dir)? else {
        return Ok(None);
    };
    read_detail(file, &path, &run_id).map(Some)
}

fn read_detail(file: File, path: &Path, run_id: &str) -> Result<RunDetail, RunLogError> {
    let mut statements = Vec::new();
    let summary = read_run(file, run_id, Body::Collect(&mut statements)).map_err(|source| {
        RunLogError::ReadFile {
            path: path.to_owned(),
            source,
        }
    })?;
    Ok(RunDetail {
        summary,
        statements,
    })
}

/// Opens the newest run's log from one listing of `dir`, passing over any log removed after
/// the listing, so a run pruned meanwhile never hides the one before it.
fn open_newest(dir: &Path) -> Result<Option<(String, PathBuf, File)>, RunLogError> {
    for (_, run_id, path) in sorted_run_files(dir)? {
        match File::open(&path) {
            Ok(file) => return Ok(Some((run_id, path, file))),
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(source) => return Err(RunLogError::ReadFile { path, source }),
        }
    }
    Ok(None)
}

/// The log file of `requested_run_id`, given with or without the login prefix.
fn run_file(dir: &Path, requested_run_id: &str) -> Result<Option<PathBuf>, RunLogError> {
    let normalized = requested_run_id
        .strip_prefix(crate::LOGIN_PREFIX)
        .unwrap_or(requested_run_id);
    if !is_run_id(normalized) {
        return Ok(None);
    }
    Ok(sorted_run_files(dir)?
        .into_iter()
        .find(|(_, id, _)| id == normalized)
        .map(|(_, _, path)| path))
}

fn existing_run_file(dir: &Path, requested_run_id: &str) -> Result<PathBuf, RunLogError> {
    let normalized = requested_run_id
        .strip_prefix(crate::LOGIN_PREFIX)
        .unwrap_or(requested_run_id);
    if !is_run_id(normalized) {
        return Err(RunLogError::InvalidRunId);
    }
    run_file(dir, requested_run_id)?.ok_or_else(|| RunLogError::NotFound {
        run_id: requested_run_id.to_owned(),
    })
}

fn copy_to_in(
    dir: &Path,
    requested_run_id: &str,
    writer: &mut impl Write,
) -> Result<(), RunLogError> {
    let path = existing_run_file(dir, requested_run_id)?;
    let file = File::open(&path).map_err(|source| RunLogError::ReadFile {
        path: path.clone(),
        source,
    })?;
    copy_with_role_label(BufReader::new(file), &path, writer)
}

fn copy_newest_to_in(dir: &Path, writer: &mut impl Write) -> Result<bool, RunLogError> {
    let Some((_, path, file)) = open_newest(dir)? else {
        return Ok(false);
    };
    copy_with_role_label(BufReader::new(file), &path, writer)?;
    Ok(true)
}

fn copy_with_role_label(
    mut reader: impl BufRead,
    path: &Path,
    writer: &mut impl Write,
) -> Result<(), RunLogError> {
    let (header, complete) =
        header_with_role_label(&mut reader).map_err(|source| RunLogError::ReadFile {
            path: path.to_owned(),
            source,
        })?;
    // After a header cut short, the body is left unread: its next bytes may finish the role.
    let body = reader.take(if complete { u64::MAX } else { 0 });
    stream_terminal_safe(io::Cursor::new(header).chain(body), path, writer)
}

/// How a role read back from a run log is shown, outside the v0.1.0 list: a role holding
/// `://`, or a `:` before an `@` as in `user:password@host` even with its `://` damaged, is a
/// pasted connection string, hidden whole because the redactor can miss a password in it; any
/// other through [`role_label`].
fn shown_role(role: &str) -> String {
    let userinfo = role
        .find(':')
        .is_some_and(|colon| role[colon..].contains('@'));
    if role.contains("://") || userinfo {
        REDACTED_SECRET.to_owned()
    } else {
        role_label(role)
    }
}

/// Every header key but `role` that `format_header` writes or has written. Add a key when the
/// writer gains one, and never drop one: older logs still hold it.
const HEADER_KEYS: [&str; 9] = [
    "run_id",
    "started_at",
    "database",
    "valid_until",
    "max_ttl",
    "sql_log",
    "pid",
    "proxy_port",
    "command",
];

/// The header's raw bytes, with its role line shown as [`RunSummary::role_shown`] shows it
/// (a log written before roles were redacted may hold a pasted password there), and whether
/// it ended at its blank line. Any other line not starting `<key>: ` for a key in [`HEADER_KEYS`] is
/// hidden whole. It stops at a line cut short, or at the line cap.
fn header_with_role_label(reader: &mut impl BufRead) -> io::Result<(Vec<u8>, bool)> {
    let mut header = Vec::new();
    let mut line = Vec::new();
    for _ in 0..MAX_HEADER_LINES {
        line.clear();
        if reader.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        if line == b"\n" || line == b"\r\n" {
            header.extend_from_slice(&line);
            return Ok((header, true));
        }
        let cut_short = !line.ends_with(b"\n");
        if let Some(value) = line.strip_prefix(b"role: ") {
            let shown = match value.strip_suffix(b"\n").map(std::str::from_utf8) {
                Some(Ok(role)) => shown_role(role.strip_suffix('\r').unwrap_or(role)),
                // Cut short or garbled, it may no longer look like the URI it holds.
                _ => String::new(),
            };
            line = format!("role: {shown}\n").into_bytes();
        } else if !written_by_dbvalet(&line) {
            // It may be a role line whose key or the newline before it was damaged.
            line = format!("{REDACTED_SECRET}\n").into_bytes();
        }
        header.extend_from_slice(&line);
        if cut_short {
            break;
        }
    }
    Ok((header, false))
}

/// Whether a header line other than `role` starts `<key>: ` for a key in [`HEADER_KEYS`],
/// and, for `database`, holds an alias: the role line follows it in every writer, so a lost
/// newline would join the role to it.
fn written_by_dbvalet(line: &[u8]) -> bool {
    let Some(value) = HEADER_KEYS
        .iter()
        .find_map(|key| line.strip_prefix(key.as_bytes())?.strip_prefix(b": "))
    else {
        return false;
    };
    !line.starts_with(b"database: ")
        || std::str::from_utf8(value).is_ok_and(|value| {
            let alias = value.strip_suffix('\n').unwrap_or(value);
            let alias = alias.strip_suffix('\r').unwrap_or(alias);
            alias.parse::<DatabaseAlias>().is_ok()
        })
}

/// Copies `reader` to `writer` with terminal controls and invalid UTF-8 escaped.
fn stream_terminal_safe(
    mut reader: impl io::Read,
    path: &Path,
    writer: &mut impl Write,
) -> Result<(), RunLogError> {
    let mut buf = [0u8; 8 * 1024];
    let mut pending = 0usize;
    loop {
        let n = reader
            .read(&mut buf[pending..])
            .map_err(|source| RunLogError::ReadFile {
                path: path.to_owned(),
                source,
            })?;
        if n == 0 {
            if pending > 0 {
                write_escaped_invalid_bytes(&buf[..pending], writer)
                    .map_err(RunLogError::WriteOutput)?;
            }
            return Ok(());
        }
        let total = pending + n;
        let mut offset = 0;
        pending = 0;
        while offset < total {
            match std::str::from_utf8(&buf[offset..total]) {
                Ok(valid) => {
                    write_terminal_safe(valid, writer).map_err(RunLogError::WriteOutput)?;
                    offset = total;
                }
                Err(err) => {
                    let valid_len = err.valid_up_to();
                    if valid_len > 0 {
                        let valid = std::str::from_utf8(&buf[offset..offset + valid_len])
                            .expect("valid_up_to guarantees valid UTF-8");
                        write_terminal_safe(valid, writer).map_err(RunLogError::WriteOutput)?;
                        offset += valid_len;
                    }
                    if let Some(bad_len) = err.error_len() {
                        write_escaped_invalid_bytes(&buf[offset..offset + bad_len], writer)
                            .map_err(RunLogError::WriteOutput)?;
                        offset += bad_len;
                    } else {
                        let rem = total - offset;
                        buf.copy_within(offset..total, 0);
                        pending = rem;
                        break;
                    }
                }
            }
        }
    }
}

fn write_terminal_safe(text: &str, writer: &mut impl Write) -> io::Result<()> {
    if !text.chars().any(|c| c != '\n' && needs_terminal_escape(c)) {
        return writer.write_all(text.as_bytes());
    }
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch != '\n' && needs_terminal_escape(ch) {
            for escaped in ch.escape_unicode() {
                out.push(escaped);
            }
        } else {
            out.push(ch);
        }
    }
    writer.write_all(out.as_bytes())
}

fn write_escaped_invalid_bytes(bytes: &[u8], writer: &mut impl Write) -> io::Result<()> {
    for &byte in bytes {
        write!(writer, "\\x{byte:02x}")?;
    }
    Ok(())
}

/// Returns `(file_name, run_id, full_path)` for every valid run log file in `dir`,
/// sorted newest first by filename.
fn sorted_run_files(dir: &Path) -> Result<Vec<(String, String, PathBuf)>, RunLogError> {
    let read_dir = match fs::read_dir(dir) {
        Ok(read_dir) => read_dir,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(RunLogError::ReadDir {
                path: dir.to_owned(),
                source,
            });
        }
    };
    let mut files = Vec::new();
    for entry in read_dir {
        let entry = entry.map_err(|source| RunLogError::ReadDir {
            path: dir.to_owned(),
            source,
        })?;
        let Ok(file_name) = entry.file_name().into_string() else {
            continue;
        };
        let Some(run_id) = parse_run_id_from_file_name(&file_name).map(str::to_owned) else {
            continue;
        };
        files.push((file_name, run_id, entry.path()));
    }
    files.sort_by(|a, b| b.0.cmp(&a.0));
    Ok(files)
}

fn parse_run_id_from_file_name(file_name: &str) -> Option<&str> {
    let stem = file_name.strip_suffix(LOG_EXTENSION)?;
    let (prefix, run_id) = stem.rsplit_once('-')?;
    if !is_valid_timestamp_prefix(prefix) || !is_run_id(run_id) {
        return None;
    }
    Some(run_id)
}

fn is_valid_timestamp_prefix(prefix: &str) -> bool {
    !prefix.is_empty()
        && prefix.ends_with('Z')
        && prefix
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'T' | b'.' | b'Z'))
}

/// How much of a run log's body [`read_run`] reads.
enum Body<'a> {
    /// The header alone, as the plain `dbvalet log` list needs.
    Skip,
    /// The statements are counted. A body that can't be read leaves the count unknown.
    Count,
    /// The statements are collected. A body that can't be read is an error.
    Collect(&'a mut Vec<LoggedStatement>),
}

/// Reads a run's header, and as much of its body as `body` asks for.
fn read_run(file: File, fallback_run_id: &str, body: Body<'_>) -> io::Result<RunSummary> {
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    let mut run_id = fallback_run_id.to_owned();
    let mut started_at = String::new();
    let mut database = String::new();
    let mut role = String::new();
    let mut role_unreadable = false;
    let mut command = String::new();
    let mut pid = None;
    let mut proxy_port = None;
    let mut sql_logged = true;
    let mut header_complete = false;

    for _ in 0..MAX_HEADER_LINES {
        line.clear();
        if reader.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        // A header a crash cut short, even mid-character, still lists.
        let text = String::from_utf8_lossy(&line);
        let text = text.strip_suffix('\n').unwrap_or(&text);
        let text = text.strip_suffix('\r').unwrap_or(text);
        if text.is_empty() {
            header_complete = true;
            break;
        }
        if let Some((key, value)) = text.split_once(": ") {
            match key {
                "run_id" => run_id = sanitize_single_line(value),
                "started_at" => started_at = sanitize_single_line(value),
                "database" => database = sanitize_single_line(value),
                "role" => {
                    role = sanitize_single_line(value);
                    role_unreadable = !line.ends_with(b"\n") || std::str::from_utf8(&line).is_err();
                }
                "command" => command = sanitize_single_line(value),
                "pid" => pid = value.parse().ok(),
                "proxy_port" => proxy_port = value.parse().ok(),
                "sql_log" => sql_logged = value == "enabled",
                _ => {}
            }
        }
    }

    let queries = match body {
        _ if !header_complete || !sql_logged => None,
        Body::Skip => None,
        Body::Count => read_statements(&mut reader, None).ok(),
        Body::Collect(statements) => Some(read_statements(&mut reader, Some(statements))?),
    };
    Ok(RunSummary {
        run_id,
        started_at,
        database,
        role,
        role_unreadable,
        command,
        pid,
        proxy_port,
        queries,
    })
}

/// Counts the statement lines left in `reader`, collecting them into `statements` when given.
fn read_statements(
    reader: &mut impl BufRead,
    mut statements: Option<&mut Vec<LoggedStatement>>,
) -> io::Result<u64> {
    let mut line = Vec::new();
    let mut count = 0;
    loop {
        line.clear();
        if reader.read_until(b'\n', &mut line)? == 0 {
            return Ok(count);
        }
        // A last line without its newline is a write a crash cut short, which its run never
        // counted either.
        let Some(complete) = line.strip_suffix(b"\n") else {
            return Ok(count);
        };
        let Some(statement) = parse_statement(&String::from_utf8_lossy(complete)) else {
            continue;
        };
        count += 1;
        if let Some(statements) = statements.as_deref_mut() {
            statements.push(statement);
        }
    }
}

/// Reads a `<timestamp> [Q|P] <sql>` line, as [`RunLog::statement`] writes it.
fn parse_statement(line: &str) -> Option<LoggedStatement> {
    let (at, rest) = line.split_once(' ')?;
    parse_started_at(at)?;
    let (kind, sql) = if let Some(sql) = rest.strip_prefix("[Q] ") {
        ("query", sql)
    } else {
        ("parse", rest.strip_prefix("[P] ")?)
    };
    // The run never writes a blank statement, nor counts one.
    if sql.trim().is_empty() {
        return None;
    }
    Some(LoggedStatement {
        at: at.to_owned(),
        kind,
        sql: sanitize_single_line(sql),
    })
}

/// How a role name is shown: on one safe line, with a pasted password redacted, since
/// dbvalet.toml names roles freely. Policy and PostgreSQL still get the exact name.
pub(crate) fn role_label(role: &str) -> String {
    let (redacted, _) = redact_command_argument(&sanitize_single_line(role));
    redacted
}

/// How a role key from dbvalet.toml is shown in reports and errors: a pasted password redacted,
/// as [`role_label`] does, then escaped as [`name_label`] escapes any name.
pub(crate) fn role_key_label(role: &str) -> String {
    let (redacted, _) = redact_command_argument(role);
    name_label(redacted)
}

/// A name from a database, the keychain or a config file, or a path, on one line with its
/// control characters escaped. Backslashes and line breaks are escaped too, so two different
/// names never look the same. A path that isn't UTF-8 reads as [`Path::display`] shows it.
pub(crate) fn name_label(name: impl AsRef<OsStr>) -> String {
    let name = name.as_ref().to_string_lossy();
    let mut visible = String::with_capacity(name.len());
    for ch in name.chars() {
        match ch {
            '\\' => visible.push_str("\\\\"),
            '\n' | '\r' | '\t' => visible.extend(ch.escape_unicode()),
            ch => visible.push(ch),
        }
    }
    sanitize_single_line(&visible)
}

/// Returns whether a character can forge lines, inject terminal escapes, or reorder
/// displayed text in a terminal or editor.
pub(crate) fn needs_terminal_escape(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

/// Replaces newlines and tabs with spaces and escapes control, Unicode line-separator, and
/// bidirectional formatting characters so an entry stays on one safe terminal line.
pub(crate) fn sanitize_single_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut prev_space = false;
    while let Some(ch) = chars.next() {
        match ch {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                if !prev_space {
                    out.push(' ');
                    prev_space = true;
                }
            }
            '\n' | '\t' => {
                if !prev_space {
                    out.push(' ');
                    prev_space = true;
                }
            }
            ' ' => {
                out.push(' ');
                prev_space = true;
            }
            c if needs_terminal_escape(c) => {
                for escaped in c.escape_unicode() {
                    out.push(escaped);
                }
                prev_space = false;
            }
            c => {
                out.push(c);
                prev_space = false;
            }
        }
    }
    out
}

struct UtcDateTime {
    year: i64,
    month: u64,
    day: u64,
    hour: u64,
    minute: u64,
    second: u64,
    nanos: u32,
}

/// Converts a `SystemTime` into a UTC calendar timestamp using Howard Hinnant's
/// proleptic Gregorian `civil_from_days` algorithm.
fn utc_date_time(time: SystemTime) -> UtcDateTime {
    let duration = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let total_secs = duration.as_secs();
    let days = (total_secs / SECONDS_PER_DAY) as i64;
    let secs_of_day = total_secs % SECONDS_PER_DAY;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    UtcDateTime {
        year,
        month,
        day,
        hour: secs_of_day / SECONDS_PER_HOUR,
        minute: (secs_of_day % SECONDS_PER_HOUR) / SECONDS_PER_MINUTE,
        second: secs_of_day % SECONDS_PER_MINUTE,
        nanos: duration.subsec_nanos(),
    }
}

fn format_utc_rfc3339(time: SystemTime) -> String {
    let dt = utc_date_time(time);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second
    )
}

/// Reads back a `started_at` written by [`format_utc_rfc3339`]. Anything else is `None`.
pub fn parse_started_at(text: &str) -> Option<SystemTime> {
    let bytes = text.as_bytes();
    let shape_matches = bytes.len() == "YYYY-MM-DDTHH:MM:SSZ".len()
        && bytes.iter().enumerate().all(|(at, &byte)| match at {
            4 | 7 => byte == b'-',
            10 => byte == b'T',
            13 | 16 => byte == b':',
            19 => byte == b'Z',
            _ => byte.is_ascii_digit(),
        });
    if !shape_matches {
        return None;
    }
    let number = |range: std::ops::Range<usize>| text[range].parse::<u64>().ok();
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (hour, minute, second) = (number(11..13)?, number(14..16)?, number(17..19)?);
    if year < 1970
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour >= 24
        || minute >= 60
        || second >= 60
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let secs =
        days * SECONDS_PER_DAY + hour * SECONDS_PER_HOUR + minute * SECONDS_PER_MINUTE + second;
    let time = UNIX_EPOCH + Duration::from_secs(secs);
    // A day past its month's end, such as 31 February, rolls over and so reads back changed.
    (format_utc_rfc3339(time) == text).then_some(time)
}

/// Days since 1970-01-01 for a date from 1970 on: the inverse of [`utc_date_time`]'s
/// `civil_from_days`, from the same Howard Hinnant algorithms.
fn days_from_civil(year: u64, month: u64, day: u64) -> u64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year / 400;
    let year_of_era = year % 400;
    let month_from_march = (month + 9) % 12;
    let day_of_year = (153 * month_from_march + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn format_utc_filename_prefix(time: SystemTime) -> String {
    let dt = utc_date_time(time);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}.{:09}Z",
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second, dt.nanos
    )
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn temp_runs_dir(name: &str) -> PathBuf {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test-runlog")
            .join(format!("{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn open_in(dir: &Path, header: &RunHeader, secrets: RunSecrets) -> Result<RunLog, RunLogError> {
        let log = create_in(dir, &header.run_id, header.started_at, secrets)?;
        log.write_header(header)?;
        Ok(log)
    }

    fn read_to_string(dir: &Path, run_id: &str) -> Result<String, RunLogError> {
        let mut buf = Vec::new();
        copy_to_in(dir, run_id, &mut buf)?;
        Ok(String::from_utf8(buf).unwrap())
    }

    fn sample_header(
        run_id: &str,
        started_secs: u64,
        command: &[&str],
        sql_log: bool,
    ) -> RunHeader {
        RunHeader {
            run_id: run_id.to_owned(),
            started_at: UNIX_EPOCH + Duration::from_secs(started_secs),
            database: "app".parse().unwrap(),
            role: "reader".to_owned(),
            valid_until: "2026-11-26T10:30:00Z".to_owned(),
            max_ttl: Some(Duration::from_secs(480 * 60)),
            pid: 4242,
            proxy_port: Some(54321),
            command: command.iter().map(OsString::from).collect(),
            sql_log,
        }
    }

    fn sample_secrets() -> RunSecrets {
        RunSecrets::new(
            SecretString::from("toksecret1234567890abcdef1234567"),
            SecretString::from("pwloginsecret1234567890abcdef123"),
        )
    }

    #[test]
    fn utc_timestamps_format_known_dates_including_leap_days() {
        assert_eq!(format_utc_rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        // 2024-02-29T23:59:59Z = 1709251199
        assert_eq!(
            format_utc_rfc3339(UNIX_EPOCH + Duration::from_secs(1_709_251_199)),
            "2024-02-29T23:59:59Z"
        );
        // 2026-11-26T10:15:30Z = 1795688130
        assert_eq!(
            format_utc_rfc3339(UNIX_EPOCH + Duration::from_secs(1_795_688_130)),
            "2026-11-26T10:15:30Z"
        );
        assert_eq!(
            format_utc_filename_prefix(UNIX_EPOCH + Duration::new(1_795_688_130, 42_000_005)),
            "20261126T101530.042000005Z"
        );
    }

    #[test]
    fn command_header_redacts_passwords_after_long_flags_and_globs() {
        let secrets = sample_secrets();
        for (args, leaked) in [
            (
                vec!["psql", "--command=ALTER ROLE a PASSWORD 'pw-long-35'"],
                "pw-long-35",
            ),
            (
                vec![
                    "sh",
                    "-c",
                    "psql --no-psqlrc -c \"ALTER ROLE a PASSWORD 'pw-dashdash-37'\"",
                ],
                "pw-dashdash-37",
            ),
            (
                vec![
                    "sh",
                    "-c",
                    "ls /*.txt; psql -c \"ALTER ROLE a PASSWORD 'pw-glob-38'\"",
                ],
                "pw-glob-38",
            ),
            (
                vec!["mytool", "--password", "pw-next-arg-39"],
                "pw-next-arg-39",
            ),
        ] {
            let cmd: Vec<OsString> = args.into_iter().map(OsString::from).collect();
            let formatted = format_command(&cmd, &secrets);
            assert!(!formatted.contains(leaked), "{formatted}");
            assert!(formatted.contains("[REDACTED]"), "{formatted}");
        }
    }

    #[test]
    fn command_header_redacts_uri_env_and_conninfo_passwords() {
        let secrets = sample_secrets();
        for (args, leaked) in [
            (
                vec![
                    "pg_dump",
                    "postgresql://admin:pw-url-31@prod.example.com/db",
                ],
                "pw-url-31",
            ),
            (vec!["env", "PGPASSWORD=pw-env-32", "psql"], "pw-env-32"),
            (
                vec!["psql", "host=h password=pw-conninfo-33"],
                "pw-conninfo-33",
            ),
        ] {
            let cmd: Vec<OsString> = args.into_iter().map(OsString::from).collect();
            let formatted = format_command(&cmd, &secrets);
            assert!(!formatted.contains(leaked), "{formatted}");
            assert!(formatted.contains("[REDACTED]"), "{formatted}");
        }
    }

    #[test]
    fn opening_a_run_log_writes_the_header_with_owner_only_permissions() {
        let dir = temp_runs_dir("open-header");
        let header = sample_header(
            "aaaaaaaaaaaaaaaa",
            1_795_688_130,
            &["psql", "-c", "select 1"],
            true,
        );
        let _log = open_in(&dir, &header, sample_secrets()).unwrap();

        let content = read_to_string(&dir, "aaaaaaaaaaaaaaaa").unwrap();
        assert!(content.contains("run_id: aaaaaaaaaaaaaaaa\n"), "{content}");
        assert!(
            content.contains("started_at: 2026-11-26T10:15:30Z\n"),
            "{content}"
        );
        assert!(content.contains("database: app\n"), "{content}");
        assert!(content.contains("role: reader\n"), "{content}");
        assert!(
            content.contains("valid_until: 2026-11-26T10:30:00Z\n"),
            "{content}"
        );
        assert!(content.contains("max_ttl: 480m\n"), "{content}");
        assert!(content.contains("sql_log: enabled\n"), "{content}");
        assert!(
            content.contains("command: psql -c 'select 1'\n"),
            "{content}"
        );

        let path = dir.join("20261126T101530.000000000Z-aaaaaaaaaaaaaaaa.log");
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn logged_statements_redact_sql_passwords_and_runtime_secrets() {
        let dir = temp_runs_dir("log-statements");
        let header = sample_header(
            "aaaaaaaaaaaaaaaa",
            1_795_688_130,
            &["psql", "-c", "ALTER ROLE x PASSWORD 'cli-secret-99'"],
            true,
        );
        let log = open_in(&dir, &header, sample_secrets()).unwrap();
        log.statement(StatementKind::Query, ObservedSql::Text("select 1"));
        log.statement(
            StatementKind::Query,
            ObservedSql::Text(
                "SELECT 'toksecret1234567890abcdef1234567', 'pwloginsecret1234567890abcdef123'",
            ),
        );
        log.statement(
            StatementKind::Parse,
            ObservedSql::Text("SELECT $1::int\nFROM items"),
        );

        let content = read_to_string(&dir, "aaaaaaaaaaaaaaaa").unwrap();
        assert!(content.contains("[Q] select 1\n"), "{content}");
        assert!(
            content.contains("[P] SELECT $1::int FROM items\n"),
            "{content}"
        );
        assert!(!content.contains("cli-secret-99"), "{content}");
        assert!(
            !content.contains("toksecret1234567890abcdef1234567"),
            "{content}"
        );
        assert!(
            !content.contains("pwloginsecret1234567890abcdef123"),
            "{content}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_incomplete_statement_records_only_the_truncation_marker() {
        let dir = temp_runs_dir("omit-incomplete-statement");
        let header = sample_header("aaaaaaaaaaaaaaaa", 1_795_688_130, &["psql"], true);
        let log = open_in(&dir, &header, sample_secrets()).unwrap();

        log.statement(StatementKind::Query, ObservedSql::Truncated);

        let content = read_to_string(&dir, "aaaaaaaaaaaaaaaa").unwrap();
        assert!(content.ends_with("[Q] /* truncated */\n"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_header_with_sql_logging_disabled_records_only_the_executable() {
        let header = sample_header(
            "aaaaaaaaaaaaaaaa",
            1_795_688_130,
            &["psql", "-c", "SELECT 'private note'"],
            false,
        );
        let text = format_header(&header, &sample_secrets());

        assert!(text.ends_with("command: psql\n\n"));
    }

    #[test]
    fn list_returns_runs_newest_first_and_ignores_unrelated_files() {
        let dir = temp_runs_dir("list-order");
        let older = sample_header(
            "aaaaaaaaaaaaaaaa",
            1_795_688_100,
            &["psql", "-c", "select 1"],
            true,
        );
        let newer = sample_header(
            "bbbbbbbbbbbbbbbb",
            1_795_688_200,
            &["psql", "-c", "select 2"],
            true,
        );
        let _ = open_in(&dir, &older, sample_secrets()).unwrap();
        let _ = open_in(&dir, &newer, sample_secrets()).unwrap();
        fs::write(dir.join(".DS_Store"), b"junk").unwrap();
        fs::write(dir.join("notes.txt"), b"not a run log").unwrap();

        let summaries = list_in(&dir, true).unwrap();
        assert_eq!(summaries.len(), 2);
        assert_eq!(summaries[0].run_id, "bbbbbbbbbbbbbbbb");
        assert_eq!(summaries[1].run_id, "aaaaaaaaaaaaaaaa");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_rejects_unknown_and_path_traversal_run_ids() {
        let dir = temp_runs_dir("read-not-found");
        fs::create_dir_all(&dir).unwrap();
        assert!(matches!(
            read_to_string(&dir, "zzzzzzzzzzzzzzzz"),
            Err(RunLogError::NotFound { .. })
        ));
        assert!(matches!(
            read_to_string(&dir, "../Cargo.toml"),
            Err(RunLogError::InvalidRunId)
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn secrets_header_and_run_log_debug_output_never_contain_passwords_or_tokens() {
        let dir = temp_runs_dir("debug-redaction");
        let secrets = sample_secrets();
        let header = sample_header(
            "aaaaaaaaaaaaaaaa",
            1_795_688_130,
            &["psql", "--command=ALTER ROLE a PASSWORD 'pw-dbg-99'"],
            true,
        );
        let log = open_in(&dir, &header, secrets.clone()).unwrap();

        let combined = format!("{secrets:?}\n{header:?}\n{log:?}");
        assert!(
            !combined.contains("toksecret1234567890abcdef1234567"),
            "{combined}"
        );
        assert!(
            !combined.contains("pwloginsecret1234567890abcdef123"),
            "{combined}"
        );
        assert!(!combined.contains("pw-dbg-99"), "{combined}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_second_uri_without_whitespace_in_a_command_argument_is_redacted() {
        let secrets = sample_secrets();
        let cmd = vec![
            OsString::from("psql"),
            OsString::from("-c"),
            OsString::from("SELECT dblink('postgresql://a','postgresql://u:pw-r2-20@h/db')"),
        ];
        let formatted = format_command(&cmd, &secrets);
        assert_eq!(
            formatted,
            "psql -c \"SELECT dblink('postgresql://a','postgresql://u:[REDACTED]@h/db')\""
        );
    }

    #[test]
    fn a_percent_encoded_password_query_parameter_is_redacted_in_headers_and_sql() {
        let secrets = sample_secrets();
        let cmd = vec![
            OsString::from("psql"),
            OsString::from("postgresql://u@db.example/app?pass%77ord=synthetic-pw-pct1"),
        ];
        let header = format_command(&cmd, &secrets);
        assert!(!header.contains("synthetic-pw-pct1"), "{header}");
        assert!(header.contains("[REDACTED]"), "{header}");

        let sql = redact_sql(
            "SELECT dblink('postgresql://u@db.example/app?pass%77ord=synthetic-pw-pct2', 'SELECT 1')",
        );
        assert!(!sql.contains("synthetic-pw-pct2"), "{sql}");
        assert!(sql.contains("[REDACTED]"), "{sql}");
    }

    #[test]
    fn a_uri_password_value_with_libpq_value_characters_is_redacted_whole_in_headers() {
        let secrets = sample_secrets();
        let cases = [
            (
                "postgresql://u@h/db?password=abc,synthetic-tail-h1",
                "psql 'postgresql://u@h/db?password=[REDACTED]'",
            ),
            (
                "SELECT dblink('postgresql://u@h/db?password=abc,synthetic-tail-h2', 'SELECT 1')",
                "psql \"SELECT dblink('postgresql://u@h/db?password=[REDACTED]\"",
            ),
            (
                "postgresql://u@h/db?password=abc;synthetic-tail-h1",
                "psql 'postgresql://u@h/db?password=[REDACTED]'",
            ),
            (
                "SELECT dblink('postgresql://u@h/db?password=abc;synthetic-tail-h2', 'SELECT 1')",
                "psql \"SELECT dblink('postgresql://u@h/db?password=[REDACTED]\"",
            ),
            (
                "postgresql://u@h/db?password=abc)synthetic-tail-h1",
                "psql 'postgresql://u@h/db?password=[REDACTED]'",
            ),
            (
                "SELECT dblink('postgresql://u@h/db?password=abc)synthetic-tail-h2', 'SELECT 1')",
                "psql \"SELECT dblink('postgresql://u@h/db?password=[REDACTED]\"",
            ),
            (
                "postgresql://u@h/db?password=abc\"synthetic-tail-h1",
                "psql 'postgresql://u@h/db?password=[REDACTED]'",
            ),
            (
                "SELECT dblink('postgresql://u@h/db?password=abc\"synthetic-tail-h2', 'SELECT 1')",
                "psql \"SELECT dblink('postgresql://u@h/db?password=[REDACTED]\"",
            ),
            (
                "postgresql://u@h/db?password=abc#synthetic-tail-h1",
                "psql 'postgresql://u@h/db?password=[REDACTED]'",
            ),
            (
                "SELECT dblink('postgresql://u@h/db?password=abc#synthetic-tail-h2', 'SELECT 1')",
                "psql \"SELECT dblink('postgresql://u@h/db?password=[REDACTED]\"",
            ),
            (
                "postgresql://u@h/db?password=ab synthetic-tail-ws",
                "psql 'postgresql://u@h/db?password=[REDACTED]'",
            ),
            (
                "postgresql://u@h/db?pass%77ord=abc,synthetic-tail-h1",
                "psql 'postgresql://u@h/db?pass%77ord=[REDACTED]'",
            ),
            (
                "SELECT dblink('postgresql://u@h/db?pass%77ord=abc,synthetic-tail-h2', 'SELECT 1')",
                "psql \"SELECT dblink('postgresql://u@h/db?pass%77ord=[REDACTED]\"",
            ),
            (
                "postgresql://u@h/db?pass%77ord=abc;synthetic-tail-h1",
                "psql 'postgresql://u@h/db?pass%77ord=[REDACTED]'",
            ),
            (
                "SELECT dblink('postgresql://u@h/db?pass%77ord=abc;synthetic-tail-h2', 'SELECT 1')",
                "psql \"SELECT dblink('postgresql://u@h/db?pass%77ord=[REDACTED]\"",
            ),
            (
                "postgresql://u@h/db?pass%77ord=abc)synthetic-tail-h1",
                "psql 'postgresql://u@h/db?pass%77ord=[REDACTED]'",
            ),
            (
                "SELECT dblink('postgresql://u@h/db?pass%77ord=abc)synthetic-tail-h2', 'SELECT 1')",
                "psql \"SELECT dblink('postgresql://u@h/db?pass%77ord=[REDACTED]\"",
            ),
            (
                "postgresql://u@h/db?pass%77ord=abc\"synthetic-tail-h1",
                "psql 'postgresql://u@h/db?pass%77ord=[REDACTED]'",
            ),
            (
                "SELECT dblink('postgresql://u@h/db?pass%77ord=abc\"synthetic-tail-h2', 'SELECT 1')",
                "psql \"SELECT dblink('postgresql://u@h/db?pass%77ord=[REDACTED]\"",
            ),
            (
                "postgresql://u@h/db?pass%77ord=abc#synthetic-tail-h1",
                "psql 'postgresql://u@h/db?pass%77ord=[REDACTED]'",
            ),
            (
                "SELECT dblink('postgresql://u@h/db?pass%77ord=abc#synthetic-tail-h2', 'SELECT 1')",
                "psql \"SELECT dblink('postgresql://u@h/db?pass%77ord=[REDACTED]\"",
            ),
            (
                "postgresql://u@h/db?pass%77ord=ab synthetic-tail-ws",
                "psql 'postgresql://u@h/db?pass%77ord=[REDACTED]'",
            ),
            (
                "postgresql://u@h/db?pass%77ord=abc''synthetic-tail-h3",
                "psql 'postgresql://u@h/db?pass%77ord=[REDACTED]'",
            ),
            (
                "SELECT dblink('postgresql://u@h/db?pass%77ord=abc''synthetic-tail-h4', 'SELECT 1')",
                "psql \"SELECT dblink('postgresql://u@h/db?pass%77ord=[REDACTED]\"",
            ),
            (
                "postgresql://u@h:5432?pass%77ord=abc@synthetic-tail",
                "psql postgresql://u@h:[REDACTED]",
            ),
            (
                "postgresql://u@h:5432?password=abc@synthetic-tail",
                "psql postgresql://u@h:[REDACTED]",
            ),
            (
                "postgresql://u:p@synthetic-tail?x@h/db",
                "psql postgresql://u:[REDACTED]@h/db",
            ),
            (
                "postgresql://u:pw?pass%77ord=x@synthetic-tail/db",
                "psql postgresql://u:[REDACTED]",
            ),
            (
                "postgresql://u@h/db?pass%77ord =abc,synthetic-tail&sslmode=require",
                "psql 'postgresql://u@h/db?pass%77ord =[REDACTED]&sslmode=require'",
            ),
            (
                "postgresql://u@h/db? pass%77ord=abc,synthetic-tail",
                "psql 'postgresql://u@h/db? pass%77ord=[REDACTED]'",
            ),
        ];
        for (arg, expected) in cases {
            let cmd = vec![OsString::from("psql"), OsString::from(arg)];
            assert_eq!(format_command(&cmd, &secrets), expected, "input: {arg}");
        }
    }

    #[test]
    fn a_password_hidden_by_escapes_continuations_or_userinfo_whitespace_is_redacted_in_headers() {
        let secrets = sample_secrets();
        let cases = [
            (
                "SELECT dblink(E'postgresql://u@h/db?pass\\x77ord=synthetic-pw', 'SELECT 1')",
                "psql -c [REDACTED]",
            ),
            (
                "SELECT dblink(E'host=h pass\\x77ord=synthetic-pw', 'SELECT 1')",
                "psql -c [REDACTED]",
            ),
            (
                "SELECT dblink(E'postgresql\\x3a//u:synthetic-pw@h', 'SELECT 1')",
                "psql -c [REDACTED]",
            ),
            (
                "SELECT dblink(E'host=h pass\\167ord=synthetic-pw', 'SELECT 1')",
                "psql -c [REDACTED]",
            ),
            (
                "SELECT dblink('host=h pass'\n'word=synthetic-pw', 'SELECT 1')",
                "psql -c [REDACTED]",
            ),
            (
                "SELECT dblink(E'host=h pass'\n'\\x77ord=synthetic-pw', 'SELECT 1')",
                "psql -c [REDACTED]",
            ),
            (
                "SELECT dblink(E'host=h pass\\x77ord=synthetic-pw', 'x'); -- password",
                "psql -c [REDACTED]",
            ),
            (
                "SELECT dblink(U&'host=h pass\\0077ord=synthetic-pw', 'SELECT 1')",
                "psql -c [REDACTED]",
            ),
            (
                "SELECT dblink(U&'host=h pass\\0077ord=synthetic-pw', E'\\n')",
                "psql -c [REDACTED]",
            ),
            (
                "SELECT dblink(U&'host=h pass\\0077ord=synthetic-pw', E'SELECT\\x201')",
                "psql -c [REDACTED]",
            ),
            ("SELECT U&'\\x41 synthetic-invalid'", "psql -c [REDACTED]"),
            (
                "SELECT dblink(U&'host=h pass!0077ord=synthetic-pw' UESCAPE '!', 'SELECT 1')",
                "psql -c [REDACTED]",
            ),
            (
                "SELECT dblink(E'postgresql:/\\57'\n'0user:synthetic-pw@h/db', 'SELECT 1')",
                "psql -c [REDACTED]",
            ),
            (
                "SELECT dblink(E'postgresql\\x3a//u:synthetic-password-tail@h/db', 'SELECT 1')",
                "psql -c [REDACTED]",
            ),
            ("SELECT 'uescape'", "psql -c \"SELECT 'uescape'\""),
            (
                "SELECT 'name', 'C:\\users'",
                "psql -c \"SELECT 'name', 'C:\\\\users'\"",
            ),
            (
                "SELECT dblink(E'application_name=x://u:a\\x20pass\\x77ord=synthetic-head@synthetic-tail', 'SELECT 1')",
                "psql -c [REDACTED]",
            ),
            (
                "SELECT dblink('application_name=x://u:a password=synthetic-head@synthetic-tail', 'SELECT 1')",
                "psql -c \"SELECT dblink('application_name=x://u:[REDACTED]\"",
            ),
            (
                "SELECT dblink('application_name=''x://u:a''password=synthetic-head@synthetic-tail', 'SELECT 1')",
                "psql -c \"SELECT dblink('application_name=''x://u:[REDACTED]\"",
            ),
            (
                "SELECT dblink('application_name=''x://u:a'' password=synthetic-head@synthetic-tail', 'SELECT 1')",
                "psql -c \"SELECT dblink('application_name=''x://u:[REDACTED]\"",
            ),
            (
                "DO $$ BEGIN EXECUTE U&'ALTER ROLE x PASS!0057ORD ' UESCAPE '!' || quote_literal('synthetic-template'); END $$",
                "psql -c [REDACTED]",
            ),
            (
                "SELECT dblink('postgresql://u@h/db?pass%77ord=abc,'\n'synthetic-tail', 'SELECT 1')",
                "psql -c \"SELECT dblink('postgresql://u@h/db?pass%77ord=[REDACTED]\"",
            ),
            (
                "SELECT dblink('postgresql://u:abc synthetic-tail@h/db', 'SELECT 1')",
                "psql -c \"SELECT dblink('postgresql://u:[REDACTED]@h/db', 'SELECT 1')\"",
            ),
            (
                "SELECT dblink('postgresql://u:abc\u{a0}synthetic-tail@h/db', 'SELECT 1')",
                "psql -c \"SELECT dblink('postgresql://u:[REDACTED]@h/db', 'SELECT 1')\"",
            ),
            (
                "SELECT 'http://x' AS a, 'b@c'",
                "psql -c \"SELECT 'http://x' AS a, 'b@c'\"",
            ),
            (
                "SELECT E'tab\\there', 'http://x:1' AS a, 'b@c'",
                "psql -c \"SELECT E'tab\\\\there', 'http://x:[REDACTED]@c'\"",
            ),
        ];
        for (arg, expected) in cases {
            let cmd = vec![
                OsString::from("psql"),
                OsString::from("-c"),
                OsString::from(arg),
            ];
            assert_eq!(format_command(&cmd, &secrets), expected, "input: {arg}");
        }
        for (uri, expected) in [
            (
                "postgresql://u:abc synthetic-tail@h/db",
                "psql postgresql://u:[REDACTED]@h/db",
            ),
            (
                "postgresql://u:abc\u{a0}synthetic-tail@h/db",
                "psql postgresql://u:[REDACTED]@h/db",
            ),
        ] {
            let cmd = vec![OsString::from("psql"), OsString::from(uri)];
            assert_eq!(format_command(&cmd, &secrets), expected, "input: {uri}");
        }
    }

    #[test]
    fn unicode_line_separators_and_direction_overrides_are_escaped_in_logs_and_output() {
        let dir = temp_runs_dir("unicode-display");
        let header = sample_header(
            "aaaaaaaaaaaaaaaa",
            1_795_688_130,
            &[
                "psql",
                "-c",
                "SELECT 'a\u{2028}b\u{2029}c\u{202e}d\u{2066}e'",
            ],
            true,
        );
        let log = open_in(&dir, &header, sample_secrets()).unwrap();
        log.statement(
            StatementKind::Query,
            ObservedSql::Text(
                "SELECT 'ls:\u{2028}ps:\u{2029}rlo:\u{202e}lri:\u{2066}alm:\u{061c}'",
            ),
        );

        let displayed = read_to_string(&dir, "aaaaaaaaaaaaaaaa").unwrap();
        for forbidden in ['\u{2028}', '\u{2029}', '\u{202e}', '\u{2066}', '\u{061c}'] {
            assert!(
                !displayed.contains(forbidden),
                "raw {forbidden:?} in: {displayed}"
            );
        }
        assert!(displayed.contains("\\u{2028}"), "{displayed}");
        assert!(displayed.contains("\\u{2029}"), "{displayed}");
        assert!(displayed.contains("\\u{202e}"), "{displayed}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_utf8_command_arguments_are_omitted_from_the_header() {
        use std::os::unix::ffi::OsStringExt;

        let secrets = sample_secrets();
        let cmd = vec![
            OsString::from("psql"),
            OsString::from("-c"),
            OsString::from_vec(b"SELECT '\xff'; ALTER ROLE a PASSWORD 'synthetic-pw-raw'".to_vec()),
        ];
        let formatted = format_command(&cmd, &secrets);
        assert!(!formatted.contains("synthetic-pw-raw"), "{formatted}");
        assert!(!formatted.contains('\u{fffd}'), "{formatted}");
        assert!(formatted.contains("[omitted]"), "{formatted}");
    }

    #[test]
    fn copy_to_and_list_escape_unicode_separators_and_direction_overrides_already_in_a_log_file() {
        let dir = temp_runs_dir("unicode-preexisting");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("20261127T120000.000Z-bbbbbbbbbbbbbbbb.log");
        fs::write(
            &path,
            "run_id: bbbbbbbbbbbbbbbb\n\
             started_at: 2026-11-27T12:00:00Z\n\
             database: app\n\
             role: reader\n\
             valid_until: 2026-11-27T13:00:00Z\n\
             max_ttl: 60m\n\
             sql_log: enabled\n\
             command: psql -c 'hdr\u{202e}x\u{2028}y'\n\
             \n\
             2026-11-27T12:00:01Z [Q] SELECT 'body\u{2029}z\u{2066}w'\n",
        )
        .unwrap();

        let summaries = list_in(&dir, true).unwrap();
        assert_eq!(summaries.len(), 1);
        assert!(!summaries[0].command.contains('\u{202e}'));
        assert!(!summaries[0].command.contains('\u{2028}'));
        assert!(summaries[0].command.contains("\\u{202e}"));
        assert!(summaries[0].command.contains("\\u{2028}"));

        let displayed = read_to_string(&dir, "bbbbbbbbbbbbbbbb").unwrap();
        for forbidden in ['\u{2028}', '\u{2029}', '\u{202e}', '\u{2066}'] {
            assert!(
                !displayed.contains(forbidden),
                "raw {forbidden:?} in: {displayed}"
            );
        }
        assert!(displayed.contains("\\u{2029}"), "{displayed}");
        assert!(displayed.contains("\\u{2066}"), "{displayed}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_header_records_dbvalets_pid_and_the_proxy_port_and_list_reads_them_back() {
        let dir = temp_runs_dir("pid-port");
        let header = sample_header("aaaaaaaaaaaaaaaa", 1_795_688_130, &["psql"], true);
        let _log = open_in(&dir, &header, sample_secrets()).unwrap();

        let content = read_to_string(&dir, "aaaaaaaaaaaaaaaa").unwrap();
        assert!(
            content.contains("sql_log: enabled\npid: 4242\nproxy_port: 54321\ncommand: psql\n"),
            "{content}"
        );
        let summaries = list_in(&dir, true).unwrap();
        assert_eq!(summaries[0].pid, Some(4242));
        assert_eq!(summaries[0].proxy_port, Some(54321));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_v0_1_0_run_log_without_pid_or_proxy_port_lists_and_prints_unchanged() {
        let dir = temp_runs_dir("v0-1-0-fixture");
        fs::create_dir_all(&dir).unwrap();
        let fixture = include_str!("../tests/fixtures/v0.1.0-run.log");
        fs::write(
            dir.join("20261202T150837.911779553Z-rmkbybgm3i4tlpln.log"),
            fixture,
        )
        .unwrap();

        let summaries = list_in(&dir, true).unwrap();
        assert_eq!(
            summaries,
            vec![RunSummary {
                run_id: "rmkbybgm3i4tlpln".to_owned(),
                started_at: "2026-12-02T15:08:37Z".to_owned(),
                database: "baseline".to_owned(),
                role: "reader".to_owned(),
                role_unreadable: false,
                command: "psql -AtX -c 'SELECT 1'".to_owned(),
                pid: None,
                proxy_port: None,
                queries: Some(1),
            }]
        );
        assert_eq!(read_to_string(&dir, "rmkbybgm3i4tlpln").unwrap(), fixture);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_run_log_left_without_its_header_lists_with_empty_fields_and_prints_nothing() {
        let dir = temp_runs_dir("headerless");
        let _log = create_in(
            &dir,
            "aaaaaaaaaaaaaaaa",
            UNIX_EPOCH + Duration::from_secs(1_795_688_130),
            sample_secrets(),
        )
        .unwrap();

        let summaries = list_in(&dir, true).unwrap();
        assert_eq!(
            summaries,
            vec![RunSummary {
                run_id: "aaaaaaaaaaaaaaaa".to_owned(),
                started_at: String::new(),
                database: String::new(),
                role: String::new(),
                role_unreadable: false,
                command: String::new(),
                pid: None,
                proxy_port: None,
                queries: None,
            }]
        );
        assert_eq!(read_to_string(&dir, "aaaaaaaaaaaaaaaa").unwrap(), "");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_uri_shaped_role_name_is_redacted_in_the_header_and_the_start_frame() {
        let mut header = sample_header("aaaaaaaaaaaaaaaa", 1_795_688_130, &["psql"], true);
        header.role = "postgresql://admin:pw-role-key-71@db.example/app".to_owned();
        let frame = crate::ui::RunFrame {
            alias: &header.database,
            role: &header.role,
            read_only: true,
            port: 54321,
            ttl: Duration::from_secs(15 * 60),
            max_ttl: Duration::from_secs(8 * 60 * 60),
        };

        let text = format_header(&header, &sample_secrets());
        let shown = crate::ui::format_run_start(&frame, crate::ui::StyleMode::Plain);

        assert!(
            text.contains("role: postgresql://admin:[REDACTED]@db.example/app\n"),
            "{text}"
        );
        assert!(
            shown.contains(" · postgresql://admin:[REDACTED]@db.example/app (read-only) · "),
            "{shown}"
        );
        assert!(!text.contains("pw-role-key-71") && !shown.contains("pw-role-key-71"));
    }

    #[test]
    fn a_plain_role_name_leaves_the_header_exactly_as_before() {
        let header = sample_header("aaaaaaaaaaaaaaaa", 1_795_688_130, &["psql"], true);

        assert_eq!(
            format_header(&header, &sample_secrets()),
            "run_id: aaaaaaaaaaaaaaaa\n\
             started_at: 2026-11-26T10:15:30Z\n\
             database: app\n\
             role: reader\n\
             valid_until: 2026-11-26T10:30:00Z\n\
             max_ttl: 480m\n\
             sql_log: enabled\n\
             pid: 4242\n\
             proxy_port: 54321\n\
             command: psql\n\
             \n"
        );
    }

    #[test]
    fn a_header_cut_short_inside_a_character_still_lists_beside_a_complete_run() {
        let dir = temp_runs_dir("torn-header");
        let complete = sample_header("aaaaaaaaaaaaaaaa", 1_795_688_100, &["psql"], true);
        let _log = open_in(&dir, &complete, sample_secrets()).unwrap();
        // The first byte of a two-byte character, as a crash mid-write can leave it.
        fs::write(
            dir.join("20261126T101600.000000000Z-bbbbbbbbbbbbbbbb.log"),
            b"run_id: bbbbbbbbbbbbbbbb\ncommand: psql -c '\xc3",
        )
        .unwrap();

        let summaries = list_in(&dir, true).unwrap();
        assert_eq!(summaries.len(), 2);
        assert_eq!(summaries[0].run_id, "bbbbbbbbbbbbbbbb");
        assert_eq!(summaries[0].command, "psql -c '\u{fffd}");
        assert_eq!(summaries[1].run_id, "aaaaaaaaaaaaaaaa");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_created_run_log_is_owner_only_before_its_header_is_written() {
        let dir = temp_runs_dir("create-mode");
        let _log = create_in(
            &dir,
            "aaaaaaaaaaaaaaaa",
            UNIX_EPOCH + Duration::from_secs(1_795_688_130),
            sample_secrets(),
        )
        .unwrap();

        let path = dir.join("20261126T101530.000000000Z-aaaaaaaaaaaaaaaa.log");
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn each_written_statement_is_counted_and_a_blank_one_is_not() {
        let dir = temp_runs_dir("count");
        let header = sample_header("aaaaaaaaaaaaaaaa", 1_795_688_130, &["psql"], true);
        let log = open_in(&dir, &header, sample_secrets()).unwrap();

        log.statement(StatementKind::Query, ObservedSql::Text("select 1"));
        log.statement(StatementKind::Query, ObservedSql::Text("   "));
        log.statement(StatementKind::Parse, ObservedSql::Truncated);

        assert_eq!(log.statements_written(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_listed_run_counts_the_statements_its_log_holds() {
        let dir = temp_runs_dir("list-count");
        let header = sample_header("aaaaaaaaaaaaaaaa", 1_795_688_130, &["psql"], true);
        let log = open_in(&dir, &header, sample_secrets()).unwrap();
        log.statement(StatementKind::Query, ObservedSql::Text("select 1"));
        log.statement(StatementKind::Parse, ObservedSql::Truncated);
        log.statement(StatementKind::Query, ObservedSql::Omitted("invalid UTF-8"));

        let summaries = list_in(&dir, true).unwrap();

        assert_eq!(summaries[0].queries, Some(3));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_run_without_a_sql_log_has_no_statement_count() {
        let dir = temp_runs_dir("list-count-no-sql-log");
        let header = sample_header("aaaaaaaaaaaaaaaa", 1_795_688_130, &["psql"], false);
        let _log = open_in(&dir, &header, sample_secrets()).unwrap();

        let summaries = list_in(&dir, true).unwrap();

        assert_eq!(summaries[0].queries, None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_header_cut_short_has_no_statement_count() {
        let dir = temp_runs_dir("list-count-torn");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("20261126T101600.000000000Z-bbbbbbbbbbbbbbbb.log"),
            b"run_id: bbbbbbbbbbbbbbbb\nsql_log: enabled\ncommand: psql -c '\xc3",
        )
        .unwrap();

        let summaries = list_in(&dir, true).unwrap();

        assert_eq!(summaries[0].queries, None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_v0_1_0_fixture_counts_its_one_statement() {
        let dir = temp_runs_dir("v0-1-0-count");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("20261202T150837.911779553Z-rmkbybgm3i4tlpln.log"),
            include_str!("../tests/fixtures/v0.1.0-run.log"),
        )
        .unwrap();

        let summaries = list_in(&dir, true).unwrap();

        assert_eq!(summaries[0].queries, Some(1));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_newest_run_is_the_one_started_last() {
        let dir = temp_runs_dir("newest");
        let older = sample_header("aaaaaaaaaaaaaaaa", 1_795_688_100, &["psql"], true);
        let newer = sample_header("bbbbbbbbbbbbbbbb", 1_795_688_130, &["psql"], true);
        let _newer = open_in(&dir, &newer, sample_secrets()).unwrap();
        let _older = open_in(&dir, &older, sample_secrets()).unwrap();

        let newest = read_newest_in(&dir).unwrap().unwrap();
        assert_eq!(newest.summary.run_id, "bbbbbbbbbbbbbbbb");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn with_no_runs_there_is_no_newest_run() {
        let dir = temp_runs_dir("newest-none");

        assert_eq!(read_newest_in(&dir).unwrap(), None);
        assert!(!copy_newest_to_in(&dir, &mut Vec::new()).unwrap());
    }

    #[test]
    fn finding_a_run_by_id_returns_its_summary_or_nothing() {
        let dir = temp_runs_dir("find");
        let header = sample_header("aaaaaaaaaaaaaaaa", 1_795_688_130, &["psql"], true);
        let _log = open_in(&dir, &header, sample_secrets()).unwrap();

        let found = find_in(&dir, "aaaaaaaaaaaaaaaa").unwrap().unwrap();
        assert_eq!(found.pid, Some(4242));
        assert_eq!(found.proxy_port, Some(54321));
        assert_eq!(find_in(&dir, "bbbbbbbbbbbbbbbb").unwrap(), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reading_one_run_returns_its_statements_as_the_log_holds_them() {
        let dir = temp_runs_dir("read-detail");
        let header = sample_header("aaaaaaaaaaaaaaaa", 1_795_688_130, &["psql"], true);
        let log = open_in(&dir, &header, sample_secrets()).unwrap();
        log.statement(
            StatementKind::Query,
            ObservedSql::Text("ALTER ROLE a PASSWORD 'pw-detail-81'"),
        );
        log.statement(StatementKind::Parse, ObservedSql::Truncated);

        let detail = read_in(&dir, "aaaaaaaaaaaaaaaa").unwrap();

        assert_eq!(detail.summary.run_id, "aaaaaaaaaaaaaaaa");
        assert_eq!(detail.summary.queries, Some(2));
        assert_eq!(detail.statements.len(), 2);
        assert_eq!(detail.statements[0].kind, "query");
        assert_eq!(
            detail.statements[0].sql,
            "ALTER ROLE a PASSWORD '[REDACTED]'"
        );
        assert_eq!(detail.statements[1].kind, "parse");
        assert_eq!(detail.statements[1].sql, "/* truncated */");
        assert_eq!(detail.statements[0].at.len(), "2026-11-26T10:15:30Z".len());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reading_a_missing_run_says_no_run_log_was_found() {
        let dir = temp_runs_dir("read-missing");

        let err = read_in(&dir, "aaaaaaaaaaaaaaaa").unwrap_err();

        assert!(matches!(err, RunLogError::NotFound { .. }), "{err:?}");
    }

    #[test]
    fn a_body_line_that_isnt_a_whole_statement_is_neither_counted_nor_returned() {
        let dir = temp_runs_dir("read-garbage");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("20261126T101530.000000000Z-aaaaaaaaaaaaaaaa.log"),
            "run_id: aaaaaaaaaaaaaaaa\n\
             sql_log: enabled\n\
             command: psql\n\
             \n\
             2026-11-26T10:15:31Z [Q] select 1\n\
             not a statement\n\
             invalid [Q] select 2\n\
             2026-11-26T10:15:31Z [Q]    \n\
             2026-11-26T10:15:32Z [X] select 2\n\
             2026-11-26T10:15:33Z [P] select\u{202e}3\n\
             2026-11-26T10:15:34Z [Q] select 4",
        )
        .unwrap();

        let detail = read_in(&dir, "aaaaaaaaaaaaaaaa").unwrap();

        assert_eq!(detail.summary.queries, Some(2));
        assert_eq!(detail.statements[0].at, "2026-11-26T10:15:31Z");
        assert_eq!(detail.statements[0].sql, "select 1");
        assert_eq!(detail.statements[1].sql, "select\\u{202e}3");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_started_at_timestamp_reads_back_as_the_time_it_was_written_from() {
        assert_eq!(parse_started_at("1970-01-01T00:00:00Z"), Some(UNIX_EPOCH));
        assert_eq!(
            parse_started_at("2024-02-29T23:59:59Z"),
            Some(UNIX_EPOCH + Duration::from_secs(1_709_251_199))
        );
        assert_eq!(
            parse_started_at("2026-11-26T10:15:30Z"),
            Some(UNIX_EPOCH + Duration::from_secs(1_795_688_130))
        );
        assert_eq!(
            parse_started_at("2100-01-01T00:00:00Z"),
            Some(UNIX_EPOCH + Duration::from_secs(4_102_444_800))
        );
    }

    #[test]
    fn a_malformed_started_at_reads_as_no_time() {
        for text in [
            "",
            "garbage",
            "2026-11-26T10:15:30",
            "2026-11-26 10:15:30Z",
            "2026-13-26T10:15:30Z",
            "2026-11-00T10:15:30Z",
            "2026-11-26T24:15:30Z",
            "2026-11-26T10:60:30Z",
            "+026-11-26T10:15:30Z",
            "1969-12-31T23:59:59Z",
            "2026-11-26T10:15:30Z ",
            "2026-02-31T15:08:37Z",
            "2025-02-29T00:00:00Z",
            "２026-11-26T10:15:30Z",
        ] {
            assert_eq!(parse_started_at(text), None, "{text:?}");
        }
    }

    #[test]
    fn the_plain_list_reads_only_headers_so_it_has_no_statement_count() {
        let dir = temp_runs_dir("list-uncounted");
        let header = sample_header("aaaaaaaaaaaaaaaa", 1_795_688_130, &["psql"], true);
        let log = open_in(&dir, &header, sample_secrets()).unwrap();
        log.statement(StatementKind::Query, ObservedSql::Text("select 1"));

        let summaries = list_in(&dir, false).unwrap();

        assert_eq!(summaries[0].queries, None);
        assert_eq!(summaries[0].pid, Some(4242));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_newest_log_shows_a_pasted_password_in_a_v0_1_0_role_redacted() {
        let dir = temp_runs_dir("newest-legacy-role");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("20261202T150837.000000000Z-aaaaaaaaaaaaaaaa.log"),
            "run_id: aaaaaaaaaaaaaaaa\n\
             started_at: 2026-12-02T15:08:37Z\n\
             database: app\n\
             role: postgresql://admin:pw-legacy-role-93@db/app\n\
             sql_log: enabled\n\
             command: psql\n\
             \n\
             2026-12-02T15:08:38Z [Q] select 1\n",
        )
        .unwrap();

        let mut shown = Vec::new();
        assert!(copy_newest_to_in(&dir, &mut shown).unwrap());

        assert_eq!(
            String::from_utf8(shown).unwrap(),
            "run_id: aaaaaaaaaaaaaaaa\n\
             started_at: 2026-12-02T15:08:37Z\n\
             database: app\n\
             role: [REDACTED]\n\
             sql_log: enabled\n\
             command: psql\n\
             \n\
             2026-12-02T15:08:38Z [Q] select 1\n"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_newest_log_of_a_current_run_is_streamed_exactly_as_log_with_its_id_shows_it() {
        let dir = temp_runs_dir("newest-unchanged");
        let header = sample_header("aaaaaaaaaaaaaaaa", 1_795_688_130, &["psql"], true);
        let log = open_in(&dir, &header, sample_secrets()).unwrap();
        log.statement(StatementKind::Query, ObservedSql::Text("select '\u{202e}'"));

        let mut newest = Vec::new();
        copy_newest_to_in(&dir, &mut newest).unwrap();

        assert_eq!(
            String::from_utf8(newest).unwrap(),
            read_to_string(&dir, "aaaaaaaaaaaaaaaa").unwrap()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_log_shown_by_its_id_shows_a_pasted_password_in_a_v0_1_0_role_redacted() {
        let dir = temp_runs_dir("by-id-legacy-role");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("20261202T150837.000000000Z-aaaaaaaaaaaaaaaa.log"),
            "run_id: aaaaaaaaaaaaaaaa\n\
             role: postgresql://admin:pw-by-id-role-47@db/app\n\
             sql_log: enabled\n\
             \n\
             2026-12-02T15:08:38Z [Q] select 1\n",
        )
        .unwrap();

        let mut shown = Vec::new();
        copy_to_in(&dir, "aaaaaaaaaaaaaaaa", &mut shown).unwrap();

        assert_eq!(
            String::from_utf8(shown).unwrap(),
            "run_id: aaaaaaaaaaaaaaaa\n\
             role: [REDACTED]\n\
             sql_log: enabled\n\
             \n\
             2026-12-02T15:08:38Z [Q] select 1\n"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_run_id_that_isnt_one_is_refused_without_repeating_it() {
        let dir = temp_runs_dir("invalid-id");
        fs::create_dir_all(&dir).unwrap();

        let err = read_in(&dir, "postgresql://admin:pw-pasted-id-17@db/app").unwrap_err();

        assert!(matches!(err, RunLogError::InvalidRunId), "{err:?}");
        assert!(!err.to_string().contains("pw-pasted-id-17"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_v0_1_0_role_cut_short_before_its_at_sign_is_shown_blank_by_last_and_json() {
        let dir = temp_runs_dir("torn-legacy-role");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("20261202T150837.000000000Z-aaaaaaaaaaaaaaaa.log"),
            "run_id: aaaaaaaaaaaaaaaa\n\
             started_at: 2026-12-02T15:08:37Z\n\
             role: postgresql://admin:pw-torn-role-44",
        )
        .unwrap();

        let mut shown = Vec::new();
        copy_newest_to_in(&dir, &mut shown).unwrap();
        let newest = read_newest_in(&dir).unwrap().unwrap();

        assert_eq!(
            String::from_utf8(shown).unwrap(),
            "run_id: aaaaaaaaaaaaaaaa\nstarted_at: 2026-12-02T15:08:37Z\nrole: \n"
        );
        assert_eq!(newest.summary.role_shown(), "");
        assert!(!format!("{newest:?}").contains("pw-torn-role-44"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn debug_output_shows_a_v0_1_0_role_redacted() {
        let summary = RunSummary {
            run_id: "aaaaaaaaaaaaaaaa".to_owned(),
            started_at: String::new(),
            database: "app".to_owned(),
            role: "postgresql://admin:pw-debug-role-12@db/app".to_owned(),
            role_unreadable: false,
            command: String::new(),
            pid: None,
            proxy_port: None,
            queries: None,
        };

        let debug = format!("{summary:?}");

        assert!(!debug.contains("pw-debug-role-12"), "{debug}");
        assert!(debug.contains(r#"role: "[REDACTED]""#), "{debug}");
    }

    #[test]
    fn a_v0_1_0_role_holding_a_uri_whose_query_hides_a_password_is_hidden_whole() {
        let dir = temp_runs_dir("legacy-role-uri-query");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("20261202T150837.000000000Z-aaaaaaaaaaaaaaaa.log"),
            "run_id: aaaaaaaaaaaaaaaa\n\
             role: postgresql://u@db/app?application_name=a,b&%70assword=pw-query-role-25\n\
             sql_log: enabled\n\
             \n",
        )
        .unwrap();

        let mut shown = Vec::new();
        copy_newest_to_in(&dir, &mut shown).unwrap();
        let newest = read_newest_in(&dir).unwrap().unwrap();

        assert_eq!(
            String::from_utf8(shown).unwrap(),
            "run_id: aaaaaaaaaaaaaaaa\nrole: [REDACTED]\nsql_log: enabled\n\n"
        );
        assert_eq!(newest.summary.role_shown(), "[REDACTED]");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_header_without_its_blank_line_by_the_line_cap_is_shown_no_further() {
        let dir = temp_runs_dir("header-past-line-cap");
        fs::create_dir_all(&dir).unwrap();
        let mut log = "database: app\n".repeat(MAX_HEADER_LINES);
        log.push_str("role: postgresql://u:pw-line-cap-81@db/app\n\n");
        fs::write(
            dir.join("20261202T150837.000000000Z-aaaaaaaaaaaaaaaa.log"),
            log,
        )
        .unwrap();

        let mut shown = Vec::new();
        copy_newest_to_in(&dir, &mut shown).unwrap();

        assert_eq!(
            String::from_utf8(shown).unwrap(),
            "database: app\n".repeat(MAX_HEADER_LINES)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// Hands out its chunks in turn, with an empty one read as end of file, the way a log
    /// still being written can end mid-line and then grow.
    struct GrowingFile(std::collections::VecDeque<&'static [u8]>);

    impl io::Read for GrowingFile {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let Some(chunk) = self.0.pop_front() else {
                return Ok(0);
            };
            buf[..chunk.len()].copy_from_slice(chunk);
            Ok(chunk.len())
        }
    }

    #[test]
    fn a_header_that_ends_mid_line_is_shown_no_further_even_if_its_file_grows() {
        let file = GrowingFile(
            [
                &b"run_id: aaaaaaaaaaaaaaaa\nrole: postgresql://u:prefix"[..],
                b"",
                b"-pw-appended-58@db/app\nsql_log: enabled\n\n",
            ]
            .into(),
        );

        let mut shown = Vec::new();
        copy_with_role_label(BufReader::new(file), Path::new("run.log"), &mut shown).unwrap();

        assert_eq!(
            String::from_utf8(shown).unwrap(),
            "run_id: aaaaaaaaaaaaaaaa\nrole: \n"
        );
    }

    #[test]
    fn a_header_line_no_dbvalet_writer_wrote_is_hidden_by_last_and_by_its_id() {
        let prefixes: [&[u8]; 13] = [
            b"database: approle: ",
            b"database: ",
            b"role ",
            b"ro\0e: ",
            b"role= ",
            "role\u{a0}: ".as_bytes(),
            b"role:\xff",
            b"role:\t",
            b"role:",
            b"role : ",
            b" role: ",
            b"\trole\t: ",
            b"ROLE: ",
        ];
        for prefix in prefixes {
            let dir = temp_runs_dir("header-line-no-writer-wrote");
            fs::create_dir_all(&dir).unwrap();
            let log = [
                &b"run_id: aaaaaaaaaaaaaaaa\n"[..],
                prefix,
                b"postgres://u:pw-damaged-key-29@db/app\nsql_log: enabled\n\nbody\n",
            ]
            .concat();
            fs::write(
                dir.join("20261202T150837.000000000Z-aaaaaaaaaaaaaaaa.log"),
                log,
            )
            .unwrap();

            let mut last = Vec::new();
            copy_newest_to_in(&dir, &mut last).unwrap();
            let mut by_id = Vec::new();
            copy_to_in(&dir, "aaaaaaaaaaaaaaaa", &mut by_id).unwrap();

            let expected = "run_id: aaaaaaaaaaaaaaaa\n[REDACTED]\nsql_log: enabled\n\nbody\n";
            assert_eq!(String::from_utf8(last).unwrap(), expected, "{prefix:?}");
            assert_eq!(String::from_utf8(by_id).unwrap(), expected, "{prefix:?}");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn a_v0_1_0_role_holding_a_uri_whose_separator_is_damaged_is_hidden_whole() {
        for role in [
            "postgresql:\0//u:pw-uri-separator-31@db/app",
            "postgresql:\u{a0}//u:pw-uri-separator-31@db/app",
        ] {
            let dir = temp_runs_dir("legacy-role-damaged-uri");
            fs::create_dir_all(&dir).unwrap();
            fs::write(
                dir.join("20261202T150837.000000000Z-aaaaaaaaaaaaaaaa.log"),
                format!("run_id: aaaaaaaaaaaaaaaa\nrole: {role}\n\n"),
            )
            .unwrap();

            let mut last = Vec::new();
            copy_newest_to_in(&dir, &mut last).unwrap();
            let mut by_id = Vec::new();
            copy_to_in(&dir, "aaaaaaaaaaaaaaaa", &mut by_id).unwrap();
            let newest = read_newest_in(&dir).unwrap().unwrap();

            let expected = "run_id: aaaaaaaaaaaaaaaa\nrole: [REDACTED]\n\n";
            assert_eq!(String::from_utf8(last).unwrap(), expected, "{role:?}");
            assert_eq!(String::from_utf8(by_id).unwrap(), expected, "{role:?}");
            assert_eq!(newest.summary.role_shown(), "[REDACTED]", "{role:?}");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn a_role_with_an_at_sign_or_slashes_but_no_password_and_a_crlf_alias_are_shown_as_written() {
        for role in ["reader@example.test", "ops//reader"] {
            let dir = temp_runs_dir("role-at-sign-or-slashes");
            fs::create_dir_all(&dir).unwrap();
            let log = format!(
                "run_id: aaaaaaaaaaaaaaaa\ndatabase: app\r\nrole: {role}\nsql_log: enabled\n\n"
            );
            fs::write(
                dir.join("20261202T150837.000000000Z-aaaaaaaaaaaaaaaa.log"),
                &log,
            )
            .unwrap();

            let mut last = Vec::new();
            copy_newest_to_in(&dir, &mut last).unwrap();
            let mut by_id = Vec::new();
            copy_to_in(&dir, "aaaaaaaaaaaaaaaa", &mut by_id).unwrap();
            let newest = read_newest_in(&dir).unwrap().unwrap();

            let expected = log.replace('\r', "\\u{d}");
            assert_eq!(String::from_utf8(last).unwrap(), expected, "{role:?}");
            assert_eq!(String::from_utf8(by_id).unwrap(), expected, "{role:?}");
            assert_eq!(newest.summary.role_shown(), role);
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn a_v0_1_0_role_that_isnt_valid_utf8_is_shown_blank_by_last_and_json() {
        let dir = temp_runs_dir("legacy-role-invalid-utf8");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("20261202T150837.000000000Z-aaaaaaaaaaaaaaaa.log"),
            b"run_id: aaaaaaaaaaaaaaaa\nrole: postgresql://admin:pw-garbled-role-63\xffdb/app\n\n",
        )
        .unwrap();

        let mut shown = Vec::new();
        copy_newest_to_in(&dir, &mut shown).unwrap();
        let newest = read_newest_in(&dir).unwrap().unwrap();

        assert_eq!(
            String::from_utf8(shown).unwrap(),
            "run_id: aaaaaaaaaaaaaaaa\nrole: \n\n"
        );
        assert_eq!(newest.summary.role_shown(), "");
        let _ = fs::remove_dir_all(&dir);
    }
}
