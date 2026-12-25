//! `dbvalet setup`: a guided walk through login, init and doctor on a terminal.
//!
//! Nothing is written until every question about the database is answered. Then the keychain,
//! the grants and `dbvalet.toml` are written in turn, each safe to write again, so running
//! `setup` once more picks up where a failed or cancelled run stopped.

use std::collections::BTreeMap;
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use nix::sys::signal::Signal;
use nix::sys::termios::{self, FlushArg, LocalFlags, SetArg, SpecialCharacterIndices, Termios};
use secrecy::{ExposeSecret, SecretString};
use tokio::signal::unix::{self, SignalKind};

use crate::config::{self, ConfigError, RoleGrant};
use crate::endpoint::{Endpoint, EndpointError, Tls, TrustRoot};
use crate::keychain::{self, AdminLogin, KeychainError};
use crate::runlog;
use crate::source::direct::{self, InitError};
use crate::ui::{self, StyleMode};
use crate::{DatabaseAlias, InvalidAlias};

const DEFAULT_ALIAS: &str = "app";
/// How long a prompt gets, after a stop signal, to finish the key it is handling.
const PROMPT_SETTLE: Duration = Duration::from_millis(100);

#[derive(Debug, thiserror::Error)]
pub enum SetupError {
    #[error(
        "dbvalet setup needs a terminal for its questions. Without one, run \
         `dbvalet login {alias}`, then `dbvalet init {alias}`, then `dbvalet doctor {alias}`"
    )]
    NotATerminal { alias: String },
    #[error("setup cancelled")]
    Cancelled,
    #[error(transparent)]
    Alias(#[from] InvalidAlias),
    #[error("couldn't ask on the terminal")]
    Prompt(#[source] io::Error),
    #[error(transparent)]
    Keychain(#[from] KeychainError),
    #[error(transparent)]
    Init(#[from] InitError),
    #[error("database `{database}` has no schema of its own to read: create one first")]
    NoSchemas { database: String },
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(
        "an admin login for `{alias}` was stored while setup asked its questions: run \
         `dbvalet setup {alias}` again to reuse or replace it"
    )]
    StoredMeanwhile { alias: DatabaseAlias },
    #[error("couldn't watch for signals")]
    WatchSignals(#[source] io::Error),
    #[error("couldn't read the current directory")]
    CurrentDirectory(#[source] io::Error),
    #[error("couldn't write to stdout")]
    WriteStdout(#[source] io::Error),
}

/// Walks through choosing an alias and admin login, granting `dbvalet_reader`, listing the
/// database in `dbvalet.toml` and checking it all with doctor.
pub async fn run(
    alias: Option<DatabaseAlias>,
    allow_plaintext: bool,
    stdout_mode: StyleMode,
    stderr_mode: StyleMode,
) -> Result<ExitCode, SetupError> {
    // cliclack asks on stderr, and doctor's report goes to stdout.
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() || !io::stderr().is_terminal() {
        return Err(SetupError::NotATerminal {
            alias: alias.map_or_else(|| "<alias>".to_owned(), |alias| alias.to_string()),
        });
    }
    let cwd = std::env::current_dir().map_err(SetupError::CurrentDirectory)?;
    let saved = termios::tcgetattr(io::stdin()).map_err(|err| SetupError::Prompt(err.into()))?;
    let watch = |kind| unix::signal(kind).map_err(SetupError::WatchSignals);
    let mut terminate = watch(SignalKind::terminate())?;
    let mut hangup = watch(SignalKind::hangup())?;
    let mut interrupt = watch(SignalKind::interrupt())?;
    // cliclack draws what each prompt takes, so the terminal itself never needs to echo. Off for
    // the whole walk, a paste meant for a later prompt is never shown, and whatever is still
    // unread when setup returns is dropped rather than left for the shell. Ctrl-C stays a signal,
    // so it still stops setup while it talks to the database.
    let _quiet =
        EchoOff::start(LocalFlags::ECHO | LocalFlags::ICANON).map_err(SetupError::Prompt)?;
    // Prompts run off this thread, so a signal is seen while one waits for a key.
    let signal = tokio::select! {
        result = walk(&cwd, alias, allow_plaintext, stdout_mode, stderr_mode) => return result,
        _ = terminate.recv() => Signal::SIGTERM,
        _ = hangup.recv() => Signal::SIGHUP,
        _ = interrupt.recv() => Signal::SIGINT,
    };
    // A prompt may have left echo off or the cursor hidden. Its thread still sets the terminal's
    // mode around each key it reads, so drop the keys it hasn't read (they would otherwise reach
    // the shell) and let it settle back into waiting for one before restoring. That thread also
    // keeps the runtime from shutting down, so exit from here.
    // shortcut: a prompt thread that sets its mode after this restore wins, which happens when
    // it is descheduled for the whole settle or blocked on paused output (Ctrl-S); a key loop
    // setup owns, stopped before restoring, would close that (#136).
    let _ = termios::tcflush(io::stdin(), FlushArg::TCIFLUSH);
    tokio::time::sleep(PROMPT_SETTLE).await;
    let _ = console::Term::stderr().show_cursor();
    restore_dropping_input(&saved);
    std::process::exit(128 + signal as i32);
}

async fn walk(
    cwd: &Path,
    alias: Option<DatabaseAlias>,
    allow_plaintext: bool,
    stdout_mode: StyleMode,
    stderr_mode: StyleMode,
) -> Result<ExitCode, SetupError> {
    // cliclack colours through `console`, which reads the environment itself, so it gets
    // dbvalet's own --color and NO_COLOR decision instead.
    console::set_colors_enabled(stderr_mode.is_styled());
    console::set_colors_enabled_stderr(stderr_mode.is_styled());
    let (_, columns) = console::Term::stderr().size();
    match ui::format_setup_header(alias.as_ref(), usize::from(columns), stderr_mode) {
        Some(header) => io::stderr()
            .write_all(header.as_bytes())
            .map_err(prompt_failed)?,
        None => cliclack::intro("dbvalet setup").map_err(prompt_failed)?,
    }

    let alias = match alias {
        Some(alias) => alias,
        None => ask(ask_alias).await?,
    };
    let stored_before = keychain::contains(&alias)?;
    let replace = {
        let alias = alias.clone();
        move || ask_replace(&alias)
    };
    let new_login = if stored_before && !ask(replace).await? {
        None
    } else {
        let asked = alias.clone();
        let typed = ask(move || ask_connection_string(&asked, allow_plaintext)).await?;
        let kept = |why: String| {
            cliclack::log::warning(format!(
                "Keeping the stored admin login: the new one is for another database, and {why}"
            ))
            .map_err(prompt_failed)
        };
        match keychain::check_replaceable(&alias, &typed) {
            Ok(()) => Some(typed),
            Err(KeychainError::Orphaned { login, .. }) => {
                kept(format!(
                    "the login `{login}` a killed run left is still on the stored one's, for \
                     `dbvalet gc` to drop"
                ))?;
                None
            }
            Err(KeychainError::InUse { login, .. }) => {
                kept(format!(
                    "a run is still using the stored one (its login `{login}`)"
                ))?;
                None
            }
            Err(err) => return Err(err.into()),
        }
    };
    let admin = match &new_login {
        Some(connection_string) => keychain::check(&alias, connection_string, allow_plaintext)?,
        None => keychain::load(&alias, allow_plaintext)?,
    };
    if let Some(hint) = tls_hint(detect_provider(admin.endpoint()), admin.endpoint().tls()) {
        cliclack::log::remark(hint).map_err(prompt_failed)?;
    }
    let schemas = ask_schemas(&alias, &admin).await?;

    if let Some(connection_string) = new_login {
        // Only a login the user chose to replace may be overwritten.
        if !stored_before && keychain::contains(&alias)? {
            return Err(SetupError::StoredMeanwhile { alias });
        }
        keychain::check_replaceable(&alias, &connection_string)?;
        keychain::store(&alias, connection_string)?;
        cliclack::log::success(format!(
            "Stored the admin login for `{alias}` in the keychain"
        ))
        .map_err(prompt_failed)?;
    }
    grant_reader(&alias, &admin, &schemas).await?;
    write_config(cwd, &alias).await?;
    cliclack::outro(format!("Checking `{alias}`")).map_err(prompt_failed)?;

    check_and_print(cwd, &alias, allow_plaintext, stdout_mode).await
}

/// Runs a prompt on a blocking thread, so `run` can still act on a signal while it waits.
async fn ask<T: Send + 'static>(
    prompt: impl FnOnce() -> Result<T, SetupError> + Send + 'static,
) -> Result<T, SetupError> {
    tokio::task::spawn_blocking(prompt)
        .await
        .unwrap_or_else(|err| std::panic::resume_unwind(err.into_panic()))
}

fn prompt_failed(err: io::Error) -> SetupError {
    // cliclack reports Esc and Ctrl-C as an interrupted read.
    if err.kind() == io::ErrorKind::Interrupted {
        SetupError::Cancelled
    } else {
        SetupError::Prompt(err)
    }
}

/// Masked, because a connection string pasted one question early would otherwise be drawn.
fn ask_alias() -> Result<DatabaseAlias, SetupError> {
    let answer = cliclack::password(format!(
        "Alias for this database (Enter for `{DEFAULT_ALIAS}`)"
    ))
    .allow_empty()
    .validate(|input: &String| alias_or_default(input).map(drop))
    .interact()
    .map(SecretString::from)
    .map_err(prompt_failed)?;
    let alias = alias_or_default(answer.expose_secret())?;
    cliclack::log::remark(format!("alias: {alias}")).map_err(prompt_failed)?;
    Ok(alias)
}

fn alias_or_default(input: &str) -> Result<DatabaseAlias, InvalidAlias> {
    (if input.is_empty() {
        DEFAULT_ALIAS
    } else {
        input
    })
    .parse()
}

/// Whether to overwrite the stored login: only the typed word `replace` does. A yes/no confirm
/// would take a connection string pasted here as a string of answers, and an input would show
/// it, so the answer is masked and anything else keeps the stored login.
fn ask_replace(alias: &DatabaseAlias) -> Result<bool, SetupError> {
    let answer = cliclack::password(format!(
        "The keychain already holds an admin login for `{alias}`. \
         Type `replace` to replace it, or press Enter to keep it"
    ))
    .allow_empty()
    .interact()
    .map(SecretString::from)
    .map_err(prompt_failed)?;
    Ok(is_replace(answer.expose_secret()))
}

fn is_replace(answer: &str) -> bool {
    answer.trim().eq_ignore_ascii_case("replace")
}

fn ask_connection_string(
    alias: &DatabaseAlias,
    allow_plaintext: bool,
) -> Result<SecretString, SetupError> {
    let checked_alias = alias.clone();
    // Ctrl-C between key reads arrives as a key, so it cancels instead of killing setup here.
    let _keys_only = EchoOff::start(LocalFlags::ISIG).map_err(SetupError::Prompt)?;
    let (_, columns) = console::Term::stderr().size();
    cliclack::password(ui::format_connection_string_prompt(usize::from(columns)))
        .validate(move |input: &String| {
            keychain::check(
                &checked_alias,
                &SecretString::from(input.as_str()),
                allow_plaintext,
            )
            .map(drop)
            .map_err(|err| connection_string_problem(&err))
        })
        .interact()
        .map(SecretString::from)
        .map_err(prompt_failed)
}

/// What's wrong with a typed connection string, in fixed words that never quote any of it.
fn connection_string_problem(err: &KeychainError) -> String {
    match err {
        KeychainError::BadConnectionString { problem, .. } => {
            format!("this can't be used: {problem}")
        }
        KeychainError::Endpoint(EndpointError::PlaintextNotLoopback { .. }) => {
            "--allow-plaintext works only for a database on localhost".to_owned()
        }
        KeychainError::TrustRoot(_) => "its sslrootcert file can't be used".to_owned(),
        _ => "this connection string can't be used".to_owned(),
    }
}

/// Clears `flags` (echo, line buffering, Ctrl-C as a signal) on stdin until dropped. Between
/// cliclack's key reads the terminal is back in this mode, so a paste landing then is neither
/// shown nor held back a line at a time.
struct EchoOff(Termios);

impl EchoOff {
    fn start(flags: LocalFlags) -> io::Result<Self> {
        let saved = termios::tcgetattr(io::stdin())?;
        let mut quiet = saved.clone();
        quiet.local_flags.remove(flags);
        quiet.control_chars[SpecialCharacterIndices::VMIN as usize] = 1;
        quiet.control_chars[SpecialCharacterIndices::VTIME as usize] = 0;
        termios::tcsetattr(io::stdin(), SetArg::TCSANOW, &quiet)?;
        Ok(Self(saved))
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        // Keys typed after the prompt stopped reading, such as the rest of a paste after Ctrl-C,
        // would reach the shell and be echoed there.
        restore_dropping_input(&self.0);
    }
}

/// Restores stdin's mode, dropping unread input. TCSAFLUSH drops it in the same step as the
/// restore, so no key lands in between. On Linux it skips the PTY's staging buffer, which only an
/// explicit flush empties, so flush first.
/// shortcut: Linux still flushes and sets the mode under separate locks, so a key its input
/// worker delivers in that instant survives; only a key loop setup owns would close it (#136).
fn restore_dropping_input(saved: &Termios) {
    let _ = termios::tcflush(io::stdin(), FlushArg::TCIFLUSH);
    let _ = termios::tcsetattr(io::stdin(), SetArg::TCSAFLUSH, saved);
}

async fn ask_schemas(alias: &DatabaseAlias, admin: &AdminLogin) -> Result<Vec<String>, SetupError> {
    cliclack::log::step(format!(
        "Connecting to {}",
        runlog::name_label(admin.endpoint().to_string())
    ))
    .map_err(prompt_failed)?;
    let schemas = direct::list_schemas(alias, admin).await?;
    if schemas.is_empty() {
        return Err(SetupError::NoSchemas {
            database: runlog::name_label(admin.endpoint().database()),
        });
    }
    ask(move || {
        let public = schemas.iter().filter(|schema| *schema == "public").cloned();
        let mut select = cliclack::multiselect("Schemas dbvalet_reader may read")
            .initial_values(public.collect())
            .required(true);
        // Any role that can create a schema names it, so it is shown escaped and granted as is.
        for schema in &schemas {
            select = select.item(schema.clone(), runlog::name_label(schema), "");
        }
        select.interact().map_err(prompt_failed)
    })
    .await
}

async fn grant_reader(
    alias: &DatabaseAlias,
    admin: &AdminLogin,
    schemas: &[String],
) -> Result<(), SetupError> {
    let report = direct::init(alias, admin, schemas).await?;
    cliclack::log::success(format!(
        "dbvalet_reader can read the tables in {} of database `{}`",
        schemas
            .iter()
            .map(runlog::name_label)
            .collect::<Vec<_>>()
            .join(", "),
        runlog::name_label(&report.database)
    ))
    .map_err(prompt_failed)?;
    for (schema, count) in &report.unreadable_tables {
        cliclack::log::warning(format!(
            "{count} existing tables in `{}` stay unreadable because another role \
             owns them: their owner must GRANT SELECT on them TO dbvalet_reader",
            runlog::name_label(schema)
        ))
        .map_err(prompt_failed)?;
    }
    cliclack::log::info(
        "Tables another role creates later need their own GRANT SELECT ... TO dbvalet_reader",
    )
    .map_err(prompt_failed)
}

/// Creates `dbvalet.toml`, or appends this alias's entry to the nearest one after a yes. A file
/// that already lists the alias is left as it is.
async fn write_config(cwd: &Path, alias: &DatabaseAlias) -> Result<(), SetupError> {
    let entry = config::reader_entry(alias);
    let Some(path) = config::find(cwd) else {
        let path = cwd.join(config::FILE_NAME);
        config::create(&path, &entry).map_err(|source| ConfigError::Write {
            path: path.clone(),
            source,
        })?;
        return cliclack::log::success(format!("Created {}", runlog::name_label(&path)))
            .map_err(prompt_failed);
    };
    let existing = std::fs::read_to_string(&path).map_err(|source| ConfigError::Read {
        path: path.clone(),
        source,
    })?;
    let appended = config::text_to_append(&existing, alias, &entry).map_err(|message| {
        ConfigError::Invalid {
            path: path.clone(),
            message,
        }
    })?;
    if appended.is_none() {
        return cliclack::log::info(format!(
            "{} already lists `{alias}`, so setup leaves it as it is",
            runlog::name_label(&path)
        ))
        .map_err(prompt_failed);
    };
    cliclack::note(
        format!("New entry for {}", runlog::name_label(&path)),
        entry.trim_end(),
    )
    .map_err(prompt_failed)?;
    let question = format!("Append it to {}?", runlog::name_label(&path));
    let append = ask(move || {
        cliclack::confirm(question)
            .initial_value(true)
            .interact()
            .map_err(prompt_failed)
    })
    .await?;
    if !append {
        return cliclack::log::warning(format!(
            "Left {} unchanged: add the entry above before `dbvalet run`",
            runlog::name_label(&path)
        ))
        .map_err(prompt_failed);
    }
    if !config::append_entry(&path, alias, &entry)? {
        return cliclack::log::info(format!(
            "{} gained an entry for `{alias}` meanwhile, so setup leaves it as it is",
            runlog::name_label(&path)
        ))
        .map_err(prompt_failed);
    }
    cliclack::log::success(format!("Added `{alias}` to {}", runlog::name_label(&path)))
        .map_err(prompt_failed)
}

/// Prints doctor's report, and the command to run when every check passes.
async fn check_and_print(
    cwd: &Path,
    alias: &DatabaseAlias,
    allow_plaintext: bool,
    stdout_mode: StyleMode,
) -> Result<ExitCode, SetupError> {
    let config = config::find_and_load(cwd)?;
    let policy = config.databases.get(alias);
    let roles = policy
        .map(|policy| policy.roles.clone())
        .unwrap_or_default();
    let started = Instant::now();
    let checks = direct::doctor(alias, allow_plaintext, &roles).await;
    let mut out = ui::format_doctor(alias, &checks, started.elapsed(), stdout_mode);
    let all_passed = checks.iter().all(|check| check.passed);
    match role_to_name(&roles) {
        Some(role) if all_passed => out.push_str(&format!(
            "\nReady. Start an agent with:\n  {}\n",
            run_command(alias, config.databases.len(), role, allow_plaintext)
        )),
        None if policy.is_some() => out.push_str(&format!(
            "\n{} gives `{alias}` no read-only role named with only letters, digits, `_` or `-`: \
             add one before `dbvalet run`.\n",
            config::FILE_NAME
        )),
        _ => {}
    }
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(out.as_bytes())
        .map_err(SetupError::WriteStdout)?;
    Ok(if all_passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// The role the run line should name: `Some(None)` when `reader` exists, since `dbvalet run`
/// uses it unless told otherwise, else the first other read-only role. The name comes from a
/// repository's file and is printed as a command to copy, so only plain names qualify.
fn role_to_name(roles: &BTreeMap<String, RoleGrant>) -> Option<Option<&str>> {
    if roles.get("reader").is_some_and(|grant| grant.read_only) {
        return Some(None);
    }
    roles
        .iter()
        .find(|(name, grant)| {
            grant.read_only
                && !name.is_empty()
                && name
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
        })
        .map(|(name, _)| Some(name.as_str()))
}

/// The `dbvalet run` line for `alias`, naming it only when `dbvalet.toml` lists others too.
fn run_command(
    alias: &DatabaseAlias,
    databases: usize,
    role: Option<&str>,
    allow_plaintext: bool,
) -> String {
    let db = if databases > 1 {
        format!(" --db {alias}")
    } else {
        String::new()
    };
    let role = role
        // `=`, so a name starting with `-` still parses as the value.
        .map(|role| format!(" --role={role}"))
        .unwrap_or_default();
    let plaintext = if allow_plaintext {
        " --allow-plaintext"
    } else {
        ""
    };
    format!("dbvalet run{db}{role}{plaintext} -- claude")
}

/// What to tell the user about TLS for this kind of host, if anything.
fn tls_hint(provider: Option<Provider>, tls: &Tls) -> Option<&'static str> {
    match (provider?, tls) {
        (Provider::Localhost, Tls::VerifyFull(_)) => Some(
            "This database is on this machine. If it has no TLS, \
             run `dbvalet setup` again with --allow-plaintext.",
        ),
        (Provider::AwsRds, Tls::VerifyFull(TrustRoot::System)) => Some(
            "RDS and Aurora certificates come from Amazon's own CA. If the connection fails, \
             download Amazon's global-bundle.pem and add \
             ?sslrootcert=/path/to/global-bundle.pem to the connection string.",
        ),
        (Provider::Supabase, Tls::VerifyFull(TrustRoot::System)) => Some(
            "Supabase signs its certificates with its own CA. If the connection fails, \
             download the CA certificate from your project's database settings and add \
             ?sslrootcert=/path/to/the-certificate.crt to the connection string.",
        ),
        (Provider::Neon, Tls::VerifyFull(TrustRoot::System)) => Some(
            "Neon's certificates come from a public CA, so the system trust store checks them.",
        ),
        _ => None,
    }
}

/// Where the database runs, judged from its host only, to choose which TLS hint to show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Provider {
    Neon,
    AwsRds,
    Supabase,
    Localhost,
}

fn detect_provider(endpoint: &Endpoint) -> Option<Provider> {
    if endpoint.is_loopback() {
        return Some(Provider::Localhost);
    }
    let host = endpoint.host().to_ascii_lowercase();
    let under = |domain: &str| host.ends_with(domain);
    if under(".neon.tech") {
        Some(Provider::Neon)
    } else if under(".rds.amazonaws.com") {
        Some(Provider::AwsRds)
    } else if under(".supabase.co") || under(".pooler.supabase.com") {
        Some(Provider::Supabase)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider_of(host: &str) -> Option<Provider> {
        let endpoint = Endpoint::new(host.to_owned(), 5432, "app".to_owned(), false).unwrap();
        detect_provider(&endpoint)
    }

    #[test]
    fn neon_rds_and_supabase_hosts_are_recognised_by_their_domain() {
        assert_eq!(
            provider_of("ep-cool-darkness-123456.us-east-2.aws.neon.tech"),
            Some(Provider::Neon)
        );
        assert_eq!(
            provider_of("mydb.c9akciq32.eu-west-1.rds.amazonaws.com"),
            Some(Provider::AwsRds)
        );
        assert_eq!(
            provider_of("cluster.cluster-c9akciq32.eu-west-1.rds.amazonaws.com"),
            Some(Provider::AwsRds)
        );
        assert_eq!(
            provider_of("db.abcdefghijklmnop.supabase.co"),
            Some(Provider::Supabase)
        );
        assert_eq!(
            provider_of("aws-0-eu-central-1.pooler.supabase.com"),
            Some(Provider::Supabase)
        );
    }

    #[test]
    fn provider_domains_match_whatever_their_letter_case() {
        assert_eq!(
            provider_of("EP-X.US-EAST-2.AWS.NEON.TECH"),
            Some(Provider::Neon)
        );
    }

    #[test]
    fn localhost_and_loopback_addresses_are_recognised_as_localhost() {
        assert_eq!(provider_of("localhost"), Some(Provider::Localhost));
        assert_eq!(provider_of("127.0.0.1"), Some(Provider::Localhost));
        assert_eq!(provider_of("::1"), Some(Provider::Localhost));
    }

    #[test]
    fn rds_and_supabase_get_a_ca_hint_only_without_an_sslrootcert() {
        let pem = Tls::VerifyFull(TrustRoot::PemFile("/ca.pem".into()));
        let system = Tls::VerifyFull(TrustRoot::System);
        assert!(
            tls_hint(Some(Provider::AwsRds), &system)
                .unwrap()
                .contains("sslrootcert")
        );
        assert!(
            tls_hint(Some(Provider::Supabase), &system)
                .unwrap()
                .contains("sslrootcert")
        );
        assert_eq!(tls_hint(Some(Provider::AwsRds), &pem), None);
        assert_eq!(tls_hint(Some(Provider::Supabase), &pem), None);
    }

    #[test]
    fn localhost_gets_the_plaintext_hint_only_without_allow_plaintext() {
        let system = Tls::VerifyFull(TrustRoot::System);
        assert!(
            tls_hint(Some(Provider::Localhost), &system)
                .unwrap()
                .contains("--allow-plaintext")
        );
        assert_eq!(tls_hint(Some(Provider::Localhost), &Tls::Plaintext), None);
        assert_eq!(tls_hint(None, &system), None);
    }

    #[test]
    fn the_run_command_names_the_database_only_when_the_file_lists_others() {
        let app: DatabaseAlias = "app".parse().unwrap();
        assert_eq!(run_command(&app, 1, None, false), "dbvalet run -- claude");
        assert_eq!(
            run_command(&app, 2, None, false),
            "dbvalet run --db app -- claude"
        );
        assert_eq!(
            run_command(&app, 1, None, true),
            "dbvalet run --allow-plaintext -- claude"
        );
    }

    #[test]
    fn the_run_command_names_the_role_only_when_it_isnt_reader() {
        let app: DatabaseAlias = "app".parse().unwrap();
        assert_eq!(
            run_command(&app, 1, Some("readonly"), false),
            "dbvalet run --role=readonly -- claude"
        );
    }

    #[test]
    fn the_printed_run_command_parses_even_for_a_role_named_like_a_flag() {
        use clap::Parser;
        let app: DatabaseAlias = "app".parse().unwrap();
        let command = run_command(&app, 2, Some("-ro"), true);

        let cli = crate::cli::Cli::try_parse_from(command.split(' '));

        assert!(cli.is_ok(), "{command}: {}", cli.unwrap_err());
    }

    #[test]
    fn only_the_typed_word_replace_replaces_the_stored_login() {
        assert!(is_replace("replace"));
        assert!(is_replace("  Replace \t"));
        assert!(!is_replace(""));
        assert!(!is_replace("y"));
        assert!(!is_replace("yes"));
        assert!(!is_replace("postgresql://admin:pw@localhost:5432/app"));
    }

    #[test]
    fn names_that_differ_only_in_control_whitespace_or_backslashes_are_shown_differently() {
        let names = ["two\nlines", "two lines", "two\tlines", "a\\u{1b}", "a\x1b"];

        let shown: std::collections::BTreeSet<_> = names.iter().map(runlog::name_label).collect();

        assert_eq!(shown.len(), names.len(), "{shown:?}");
    }

    #[test]
    fn a_name_from_the_database_is_shown_without_its_control_characters() {
        let name = "evil\x1b]0;PWNED\x07wipe\x1b[2Jtwo\nlines";

        let shown = runlog::name_label(name);

        assert!(!shown.chars().any(char::is_control), "{shown:?}");
        assert!(
            shown.contains("evil") && shown.contains("lines"),
            "{shown:?}"
        );
    }

    #[test]
    fn only_a_plain_read_only_role_name_reaches_the_run_command() {
        let grant = |read_only| RoleGrant {
            member_of: "dbvalet_reader".to_owned(),
            read_only,
        };
        let roles = |names: &[(&str, bool)]| {
            names
                .iter()
                .map(|&(name, read_only)| (name.to_owned(), grant(read_only)))
                .collect::<BTreeMap<_, _>>()
        };

        assert_eq!(role_to_name(&roles(&[("reader", true)])), Some(None));
        assert_eq!(
            role_to_name(&roles(&[("writer", false), ("ro_2-x", true)])),
            Some(Some("ro_2-x"))
        );
        assert_eq!(role_to_name(&roles(&[("x\x1b]0;owned\x07", true)])), None);
        assert_eq!(role_to_name(&roles(&[("x; rm -rf ~", true)])), None);
        assert_eq!(role_to_name(&roles(&[("", true)])), None);
        assert_eq!(role_to_name(&roles(&[("writer", false)])), None);
    }

    #[test]
    fn a_host_that_only_contains_a_provider_domain_is_not_that_provider() {
        assert_eq!(provider_of("evilneon.tech"), None);
        assert_eq!(provider_of("neon.tech.example.com"), None);
        assert_eq!(provider_of("notsupabase.co"), None);
        assert_eq!(provider_of("rds.amazonaws.com.example.net"), None);
        assert_eq!(provider_of("db.example.com"), None);
    }
}
