//! One run: a temporary login, the proxy in front of it, and the child behind the proxy.

use std::ffi::OsString;
use std::io::{self, Write};
use std::time::{Duration, Instant, SystemTime};

use secrecy::{ExposeSecret, SecretString};

use crate::DatabaseAlias;
use crate::config::RoleGrant;
use crate::endpoint::{Endpoint, Tls};
use crate::proxy::{self, ProxyError};
use crate::random_base32;
use crate::runlog::{self, RunHeader, RunLog, RunLogError, RunSecrets};
use crate::signals::{self, RunSignals, SIGNAL_WAIT_TIMEOUT, WaitOutcome};
use crate::source::{CredentialSource, LEASE_AHEAD, Lease, MintOutcome, Released, SourceError};
use crate::ui::{self, RunFrame, Spinner, StyleMode};

const RUN_TOKEN_BYTES: usize = 20;
const PROXY_HOST: &str = "127.0.0.1";

/// Policy and logging inputs for one run.
#[derive(Debug)]
pub struct RunOptions<'a> {
    pub database: &'a DatabaseAlias,
    pub role: &'a str,
    pub grant: &'a RoleGrant,
    pub max_ttl: Duration,
    pub sql_log: bool,
    /// How stderr shows the start frame and closing receipt; `None` shows neither.
    pub chrome: Option<StyleMode>,
}

#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error(transparent)]
    Source(#[from] SourceError),
    #[error(transparent)]
    Proxy(#[from] ProxyError),
    #[error(transparent)]
    RunLog(#[from] RunLogError),
    #[error("couldn't install signal handlers")]
    Signals(#[source] io::Error),
    #[error("couldn't start `{}`", runlog::name_label(.program))]
    Spawn {
        program: String,
        #[source]
        source: io::Error,
    },
    #[error("couldn't wait for the command to exit")]
    Wait(#[source] io::Error),
    #[error("the OS random number generator failed")]
    Random(#[source] getrandom::Error),
}

/// Sweeps what earlier runs left, runs `command` against a new temporary login through the
/// proxy, then drops the login. At `max_ttl` the lease drops it while `command` keeps running.
/// A failure to drop it is printed, and the command's exit status is still returned.
pub async fn run<S: CredentialSource>(
    source: &S,
    options: &RunOptions<'_>,
    upstream: Endpoint,
    command: &[OsString],
) -> Result<WaitOutcome, RunError> {
    assert!(!command.is_empty(), "run needs a command");
    let started = Instant::now();
    let spin = options.chrome.is_some_and(StyleMode::is_styled);
    let progress = format!("Cutting a temporary login for `{}`…", options.database);
    let mut spinner = Spinner::start_key(progress.clone(), spin);
    let swept = source.sweep().await?;
    if !swept.failures.is_empty() {
        // A warning needs the line the spinner draws on.
        spinner.finish().await;
        for err in swept.failures {
            let _ = writeln!(io::stderr(), "dbvalet: {err}");
        }
        spinner = Spinner::start_key(progress, spin);
    }
    // Install signal handlers before minting so SIGINT, SIGTERM or SIGHUP can't kill
    // dbvalet while CREATE ROLE is in flight and release the ledger lock early.
    let mut signals = RunSignals::install().map_err(RunError::Signals)?;
    if let Some(signal) = signals.poll_pending().await {
        return Ok(WaitOutcome::SignalledBeforeSpawn(signal));
    }
    let lease = match source
        .mint(options.grant, options.max_ttl, signals.next_signal())
        .await?
    {
        MintOutcome::Created(lease) => lease,
        MintOutcome::Interrupted(signal) => return Ok(WaitOutcome::SignalledBeforeSpawn(signal)),
    };
    let run_id = lease.run_id().to_owned();
    let allow_plaintext = matches!(upstream.tls(), Tls::Plaintext);
    let finished = match signals.poll_pending().await {
        Some(signal) => {
            drop(spinner);
            Ok((WaitOutcome::SignalledBeforeSpawn(signal), None))
        }
        None => run_child(&mut signals, &lease, options, upstream, command, spinner).await,
    };
    let released = lease.release().await;
    if let Err(err) = &released {
        let _ = writeln!(io::stderr(), "dbvalet: {err}");
        let recovery =
            ui::format_drop_recovery(allow_plaintext, options.chrome.unwrap_or(StyleMode::Plain));
        let _ = write!(io::stderr(), "{recovery}");
    }
    // Only a drop this release made, after the child was seen to exit, earns the receipt.
    if let (Some(mode), Ok(Released::Dropped), Ok((WaitOutcome::Exited(status), sql_log))) =
        (options.chrome, &released, &finished)
    {
        let queries = sql_log.as_ref().map(RunLog::statements_written);
        let (_, columns) = console::Term::stderr().size();
        let receipt = ui::format_run_receipt(
            &run_id,
            *status,
            queries,
            started.elapsed(),
            usize::from(columns),
            mode,
        );
        let _ = write!(io::stderr(), "{receipt}");
    }
    finished.map(|(outcome, _)| outcome)
}

/// Leaves the proxy to the lease, whose teardown stops it. Hands back the SQL log, if
/// any, so the receipt can count its statements once teardown has finished.
async fn run_child(
    signals: &mut RunSignals,
    lease: &Lease,
    options: &RunOptions<'_>,
    upstream: Endpoint,
    command: &[OsString],
    spinner: Spinner,
) -> Result<(WaitOutcome, Option<RunLog>), RunError> {
    let login = lease.login();
    let token = random_base32(RUN_TOKEN_BYTES).map_err(RunError::Random)?;
    let mut header = RunHeader {
        run_id: lease.run_id().to_owned(),
        started_at: SystemTime::now(),
        database: options.database.clone(),
        role: options.role.to_owned(),
        valid_until: lease.valid_until().to_owned(),
        max_ttl: Some(options.max_ttl),
        pid: std::process::id(),
        proxy_port: None,
        command: command.to_vec(),
        sql_log: options.sql_log,
    };
    let run_log = runlog::create(
        &header.run_id,
        header.started_at,
        RunSecrets::new(token.clone(), login.password().clone()),
    )?;
    let database = upstream.database().to_owned();
    // The proxy binds its own port, so the header waits for it. No statement can arrive
    // first: only the child, spawned below, has the token.
    let proxy = match proxy::start(
        upstream,
        login.clone(),
        token.clone(),
        options.sql_log.then(|| run_log.clone()),
        lease.access_deadline(),
    )
    .await
    {
        Ok(proxy) => proxy,
        Err(err) => {
            // A header that can't be written stays the error to report, as before the split.
            run_log.write_header(&header)?;
            return Err(err.into());
        }
    };
    let port = proxy.port();
    lease.attach_proxy(proxy).await;
    header.proxy_port = Some(port);
    run_log.write_header(&header)?;
    let sql_log = options.sql_log.then_some(run_log);
    // The child owns the terminal from its spawn on, so the spinner is gone before then.
    spinner.finish().await;
    if let Some(mode) = options.chrome {
        let frame = RunFrame {
            alias: options.database,
            role: options.role,
            read_only: options.grant.read_only,
            port,
            ttl: LEASE_AHEAD.min(options.max_ttl),
            max_ttl: options.max_ttl,
        };
        let (_, columns) = console::Term::stderr().size();
        let start = ui::format_run_start(&frame, usize::from(columns), mode);
        let _ = write!(io::stderr(), "{start}");
    }
    let finished = spawn_and_wait(signals, command, login.user(), &token, port, &database).await;
    if let Ok(WaitOutcome::TimedOut(signal)) = finished {
        let _ = writeln!(
            io::stderr(),
            "dbvalet: child didn't exit within {}s after {}; tearing down the temporary login",
            SIGNAL_WAIT_TIMEOUT.as_secs(),
            signal.name()
        );
    }
    finished.map(|outcome| (outcome, sql_log))
}

async fn spawn_and_wait(
    signals: &mut RunSignals,
    command: &[OsString],
    user: &str,
    token: &SecretString,
    port: u16,
    database: &str,
) -> Result<WaitOutcome, RunError> {
    if let Some(signal) = signals.poll_pending().await {
        return Ok(WaitOutcome::SignalledBeforeSpawn(signal));
    }
    let program = command[0].to_string_lossy().into_owned();
    let child = child_command(command, user, token, port, database);
    // Spawn on the current-thread runtime's main thread so PR_SET_PDEATHSIG fires only when dbvalet exits.
    let mut running =
        signals::spawn_child(child).map_err(|source| RunError::Spawn { program, source })?;
    signals
        .wait(&mut running, SIGNAL_WAIT_TIMEOUT)
        .await
        .map_err(RunError::Wait)
}

/// The child inherits dbvalet's environment minus every `PG*` variable and `DATABASE_URL`,
/// then gets the proxy's address and the run token, never the login's password.
fn child_command(
    command: &[OsString],
    user: &str,
    token: &SecretString,
    port: u16,
    database: &str,
) -> tokio::process::Command {
    let (program, args) = command.split_first().expect("run needs a command");
    let mut child = tokio::process::Command::new(program);
    child.args(args);
    for (name, _) in std::env::vars_os() {
        if name.as_encoded_bytes().starts_with(b"PG") || name == "DATABASE_URL" {
            child.env_remove(name);
        }
    }
    let token = token.expose_secret();
    let port = port.to_string();
    child
        .env("PGHOST", PROXY_HOST)
        .env("PGPORT", &port)
        .env("PGUSER", user)
        .env("PGPASSWORD", token)
        .env("PGDATABASE", database)
        .env("PGSSLMODE", "disable")
        .env(
            "DATABASE_URL",
            format!(
                "postgresql://{}:{token}@{PROXY_HOST}:{port}/{}?sslmode=disable",
                url_encoded(user),
                url_encoded(database)
            ),
        );
    child
}

/// Percent-encodes everything but RFC 3986's unreserved characters.
fn url_encoded(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(byte).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_database_name_is_percent_encoded_for_the_url() {
        assert_eq!(url_encoded("app_db-1.x~"), "app_db-1.x~");
        assert_eq!(url_encoded("a%b:c&d"), "a%25b%3Ac%26d");
    }

    #[test]
    fn a_program_that_cant_start_is_named_escaped() {
        let err = RunError::Spawn {
            program: "./odd\x1b[2J\n\tprog".to_owned(),
            source: io::Error::from(io::ErrorKind::NotFound),
        };
        assert_eq!(
            err.to_string(),
            r"couldn't start `./odd\u{1b}[2J\u{a}\u{9}prog`"
        );
    }
}
