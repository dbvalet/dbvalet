//! Temporary logins created with the admin login, over admin SQL.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox, SecretString};
use tokio::sync::watch;
use tokio_postgres::error::SqlState;
use tokio_postgres::{CancelToken, Client, NoTls};

use super::{
    CredentialSource, Lease, LeaseClock, LiveLease, MintOutcome, SourceError, SweepReport,
    UpstreamLogin,
};
use crate::config::RoleGrant;
use crate::keychain::AdminLogin;
use crate::ledger::{self, State};
use crate::runlog::name_label;
use crate::tls;
use crate::{DatabaseAlias, LOGIN_PREFIX, RUN_ID_BYTES, is_login_name, random_base32};

mod connect;
mod doctor;
mod group_role;
mod init;
mod teardown;
use connect::{connect, connect_with_cancel_tls};
pub use doctor::{Check, doctor};
use group_role::{AdminGrants, GroupRoleStatus, inspect_group_role, read_admin_grants};
pub use init::{InitError, InitReport, init, list_schemas};
use teardown::DropFailure;

/// For the whole admin connection: TCP, startup, authentication and its first setting.
const ADMIN_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const ADMIN_MINT_TIMEOUT: Duration = Duration::from_secs(15);
const MINIMUM_SERVER_VERSION_NUM: i32 = 150000;
/// From this version a CREATEROLE admin can inherit the roles it creates.
const CREATEROLE_SELF_GRANT_VERSION_NUM: i32 = 160000;
const LOGIN_PASSWORD_BYTES: usize = 20;
/// How long `pg_terminate_backend` waits for each of the login's sessions to end.
const SESSION_END_TIMEOUT_MS: i64 = 5_000;
/// A second pass catches a session that was still starting, so not yet listed, during the first.
const SESSION_END_PASSES: usize = 2;
/// Leftover logins a sweep may drop without a ledger entry. Group roles fail `rolcanlogin`,
/// and live runs anywhere keep their `VALID UNTIL` in the future.
const EXPIRED_LOGINS: &str = "
    SELECT rolname::text
    FROM pg_roles
    WHERE rolcanlogin
      AND rolname ~ '^dbvalet_[a-z2-7]{16}$'
      AND rolvaliduntil < now()
      -- Another admin's logins are left to that admin's own sweep.
      AND pg_has_role(current_user, oid, 'USAGE')";

/// Temporary logins created over admin SQL, with a fresh admin connection per operation.
#[derive(Debug)]
pub struct DirectSource {
    alias: DatabaseAlias,
    admin: Arc<AdminLogin>,
}

impl DirectSource {
    pub fn new(alias: DatabaseAlias, admin: AdminLogin) -> Self {
        Self {
            alias,
            admin: Arc::new(admin),
        }
    }
}

impl CredentialSource for DirectSource {
    async fn sweep(&self) -> Result<SweepReport, SourceError> {
        let mut report = SweepReport::default();
        let listed = match ledger::list() {
            Ok(listed) => listed,
            Err(err) => {
                // Without the ledger, pass (b) can't tell a live login, or a read-only one.
                report.failures.push(err.into());
                return Ok(report);
            }
        };
        let connect_failed = |reason| SourceError::Connect {
            alias: self.alias.clone(),
            reason,
        };
        let client = connect(&self.alias, &self.admin)
            .await
            .map_err(connect_failed)?;
        teardown::prepare_session(&client)
            .await
            .map_err(connect_failed)?;

        // Pass (b) leaves every login with an entry alone. This alias's entries are pass (a)'s.
        // Another alias's are that alias's sweep's, which connects to the database holding the
        // login's objects and never has its entries locked by this sweep.
        let mut has_entry = BTreeSet::new();
        let mut listed = listed.into_iter();
        while let Some(next) = listed.next() {
            has_entry.insert(next.login.clone());
            if next.alias != self.alias {
                continue;
            }
            match next.lock() {
                Some(State::Orphan(entry)) => {
                    if !sweep_orphan(&client, entry, &mut report).await {
                        let mut not_reached: Vec<String> = listed
                            .filter(|later| later.alias == self.alias)
                            .map(|later| format!("its ledger's login `{}`", later.login))
                            .collect();
                        not_reached.push("any expired logins".to_owned());
                        report.failures.push(SourceError::SweepStopped {
                            alias: self.alias.clone(),
                            not_reached: not_reached.join(", "),
                        });
                        return Ok(report);
                    }
                }
                Some(State::Held) | None => {}
                Some(State::Unreadable(err)) => report.failures.push(err.into()),
            }
        }

        let expired = match client.query(EXPIRED_LOGINS, &[]).await {
            Ok(rows) => rows,
            Err(err) => {
                report.failures.push(SourceError::ListExpiredLogins {
                    reason: describe_sql_error(&err),
                });
                return Ok(report);
            }
        };
        let mut expired = expired
            .iter()
            .map(|row| row.get::<_, String>(0))
            .filter(|login| is_login_name(login) && !has_entry.contains(login));
        while let Some(login) = expired.next() {
            match drop_leftover_login(&client, &login, None).await {
                Ok(true) => report.dropped.push(login),
                Ok(false) => {}
                Err(failure) => {
                    report.failures.push(SourceError::DropLeftoverLogin {
                        login,
                        reason: failure.reason,
                    });
                    if failure.connection_unusable {
                        let not_reached: Vec<String> =
                            expired.map(|later| format!("`{later}`")).collect();
                        if !not_reached.is_empty() {
                            report.failures.push(SourceError::SweepStopped {
                                alias: self.alias.clone(),
                                not_reached: not_reached.join(", "),
                            });
                        }
                        return Ok(report);
                    }
                }
            }
        }
        Ok(report)
    }

    async fn mint(
        &self,
        grant: &RoleGrant,
        max_ttl: Duration,
        interrupted: impl Future<Output = i32>,
    ) -> Result<MintOutcome, SourceError> {
        let setup_deadline = tokio::time::Instant::now() + ADMIN_MINT_TIMEOUT;
        let preparing = tokio::time::timeout_at(setup_deadline, self.prepare_mint(grant, max_ttl));
        tokio::pin!(interrupted);
        let (mut client, version_num, clock, valid_until) = tokio::select! {
            biased;
            signal = &mut interrupted => return Ok(MintOutcome::Interrupted(signal)),
            prepared = preparing => prepared.map_err(mint_timed_out)??,
        };
        let user = new_login_name().map_err(SourceError::Random)?;
        let starting = tokio::time::timeout_at(setup_deadline, lock_creation(&mut client, &user));
        let transaction = tokio::select! {
            biased;
            signal = &mut interrupted => return Ok(MintOutcome::Interrupted(signal)),
            started = starting => started.map_err(mint_timed_out)??,
        };
        let password = random_base32(LOGIN_PASSWORD_BYTES).map_err(SourceError::Random)?;
        // Prefer a pre-hashed SCRAM verifier so ordinary server logs never hold the password.
        let verifier =
            postgres_protocol::password::scram_sha_256(password.expose_secret().as_bytes());
        // Written before the login exists, so a run killed from here on leaves it to the sweep.
        let ledger_entry = ledger::create(&self.alias, &user, grant.read_only)?;
        let login = NewLogin {
            user: &user,
            valid_until: &valid_until,
            member_of: &grant.member_of,
            version_num,
            read_only: grant.read_only,
        };
        // Once creation starts, give it a bounded chance to finish. On an uncertain
        // outcome the ledger stays, and the database lock protects it from the sweep.
        let creation_deadline = tokio::time::Instant::now() + ADMIN_MINT_TIMEOUT;
        let first = tokio::time::timeout_at(
            creation_deadline,
            commit_verifier_login(transaction, &login, &verifier),
        )
        .await
        .map_err(mint_timed_out)?;
        match first {
            Ok(()) => {}
            Err(err) if rejects_scram_verifier(&err) => {
                // Attempt 1 has rolled back and the ledger flock stays held, so re-acquiring the
                // creation lock protects the retry transaction against sweeps identically.
                let retry_tx =
                    tokio::time::timeout_at(creation_deadline, lock_creation(&mut client, &user))
                        .await
                        .map_err(mint_timed_out)??;
                tokio::time::timeout_at(
                    creation_deadline,
                    commit_plaintext_login(retry_tx, &login, &password),
                )
                .await
                .map_err(mint_timed_out)?
                .map_err(|retry_err| create_failed_redacting(retry_err, &password))?;
            }
            Err(err) => return Err(create_failed_redacting(err, &password)),
        }
        // Best-effort: kept so end_sessions can still match backends by usesysid if another
        // actor drops the role. A lookup failure here shouldn't abort a run whose login already
        // exists, and the ledger entry is already on disk.
        let role_oid: Option<u32> = tokio::time::timeout(
            Duration::from_secs(2),
            client.query_opt("SELECT oid FROM pg_roles WHERE rolname = $1", &[&user]),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .flatten()
        .map(|row| row.get(0));

        let active_push = Arc::new(ActivePush::default());
        let live = LiveLease {
            alias: self.alias.clone(),
            admin: Arc::clone(&self.admin),
            user: user.clone(),
            role_oid,
            member_of: grant.member_of.clone(),
            read_only: grant.read_only,
            ledger_entry,
            proxy: None,
            active_push,
        };
        Ok(MintOutcome::Created(Lease::start(
            UpstreamLogin::new(user, password),
            valid_until.trim_matches('\'').to_owned(),
            live,
            clock,
        )))
    }
}

impl DirectSource {
    async fn prepare_mint(
        &self,
        grant: &RoleGrant,
        max_ttl: Duration,
    ) -> Result<(Client, i32, LeaseClock, String), SourceError> {
        let member_of = grant.member_of.as_str();
        let client =
            connect(&self.alias, &self.admin)
                .await
                .map_err(|reason| SourceError::Connect {
                    alias: self.alias.clone(),
                    reason,
                })?;
        let started_at = Instant::now();
        let started_with_suspend = super::suspend_clock_now();
        let server = client
            .query_one(
                "SELECT current_setting('server_version'),
                        current_setting('server_version_num')::int,
                        now(),
                        rolsuper,
                        rolinherit
                 FROM pg_roles
                 WHERE rolname = current_user",
                &[],
            )
            .await
            .map_err(create_failed)?;
        let (version, version_num, started, superuser, inherit): (
            String,
            i32,
            SystemTime,
            bool,
            bool,
        ) = (
            server.get(0),
            server.get(1),
            server.get(2),
            server.get(3),
            server.get(4),
        );
        check_mint_prerequisites(
            &self.alias,
            self.admin.user(),
            &version,
            version_num,
            superuser,
            inherit,
        )?;
        match inspect_group_role(&client, member_of)
            .await
            .map_err(create_failed)?
        {
            GroupRoleStatus::Safe => {}
            GroupRoleStatus::Missing => {
                return Err(SourceError::CreateLogin {
                    reason: format!("group role `{}` doesn't exist", name_label(member_of)),
                });
            }
            GroupRoleStatus::Dangerous(reason) => {
                return Err(SourceError::DangerousRole {
                    member_of: member_of.to_owned(),
                    reason,
                });
            }
        }
        // A write login's teardown runs REASSIGN OWNED, so a login it couldn't run would stay
        // behind for good. Refused here, before the ledger entry or the login exists.
        if !grant.read_only {
            match read_admin_grants(&client, member_of, version_num)
                .await
                .map_err(create_failed)?
            {
                None => {
                    return Err(SourceError::CreateLogin {
                        reason: format!("group role `{}` doesn't exist", name_label(member_of)),
                    });
                }
                Some(AdminGrants {
                    set: Some(false), ..
                }) => {
                    return Err(SourceError::AdminCannotReassign {
                        alias: self.alias.clone(),
                        user: self.admin.user().to_owned(),
                        member_of: member_of.to_owned(),
                    });
                }
                Some(_) => {}
            }
        }
        let clock = LeaseClock::new(started, started_at, started_with_suspend, max_ttl);
        let valid_until = timestamp_literal(&client, clock.next_expiry(started))
            .await
            .map_err(create_failed)?;
        Ok((client, version_num, clock, valid_until))
    }
}

async fn lock_creation<'a>(
    client: &'a mut Client,
    user: &str,
) -> Result<tokio_postgres::Transaction<'a>, SourceError> {
    let transaction = client.transaction().await.map_err(create_failed)?;
    transaction
        .batch_execute(&format!(
            "SET LOCAL statement_timeout = '{}ms'",
            ADMIN_MINT_TIMEOUT.as_millis()
        ))
        .await
        .map_err(create_failed)?;
    // Acquire the lock before publishing the ledger entry. A later sweep can
    // then distinguish a missing role from an unsettled creation transaction.
    transaction
        .query_one(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
            &[&user],
        )
        .await
        .map_err(create_failed)?;
    Ok(transaction)
}

struct NewLogin<'a> {
    user: &'a str,
    valid_until: &'a str,
    member_of: &'a str,
    version_num: i32,
    read_only: bool,
}

/// Attempts to create the temporary login with a pre-hashed SCRAM verifier and commit it.
///
/// Managed control planes may reject the verifier either during `CREATE ROLE` or at `COMMIT`
/// (in a pre-commit hook). On a statement-time rejection, rolls back the aborted transaction
/// so the connection is idle for a plaintext retry; on a commit-time rejection, PostgreSQL
/// has already rolled back the transaction.
async fn commit_verifier_login(
    transaction: tokio_postgres::Transaction<'_>,
    login: &NewLogin<'_>,
    verifier: &str,
) -> Result<(), tokio_postgres::Error> {
    let sql = create_login_sql(login, verifier, false);
    if let Err(err) = transaction.batch_execute(sql.expose_secret()).await {
        if rejects_scram_verifier(&err) {
            let _ = transaction.rollback().await;
        }
        return Err(err);
    }
    transaction.commit().await
}

/// Retries login creation with the plaintext password inside a zeroized buffer, forcing
/// `password_encryption = 'scram-sha-256'` for this transaction so the server always stores
/// a SCRAM verifier even when the admin session defaults to `md5`.
async fn commit_plaintext_login(
    transaction: tokio_postgres::Transaction<'_>,
    login: &NewLogin<'_>,
    password: &SecretString,
) -> Result<(), tokio_postgres::Error> {
    let sql = create_login_sql(login, password.expose_secret(), true);
    transaction.batch_execute(sql.expose_secret()).await?;
    transaction.commit().await
}

/// Builds the `CREATE ROLE` batch directly into a pre-sized `SecretBox<String>` so dbvalet's
/// own code never keeps a plaintext password in an unzeroized `String` or `Debug` output.
fn create_login_sql(
    login: &NewLogin<'_>,
    password_literal: &str,
    force_scram: bool,
) -> SecretBox<String> {
    let encryption = if force_scram {
        "SET LOCAL password_encryption = 'scram-sha-256';\n"
    } else {
        ""
    };
    // The admin needs the login's privileges to end its sessions and drop what it owns:
    // PostgreSQL 16 and later give them through createrole_self_grant, older ones through ROLE.
    // Both make current_user the member, because teardown runs as current_user, and a role
    // default (ALTER ROLE ... SET role) can make it differ from the connection string's user.
    let (self_grant, admin_member) = if login.version_num >= CREATEROLE_SELF_GRANT_VERSION_NUM {
        ("SET createrole_self_grant = 'inherit';\n", "")
    } else {
        ("", " ROLE CURRENT_USER")
    };
    let group = quote_ident(login.member_of);
    let read_only = if login.read_only {
        format!(
            "\nALTER ROLE {} SET default_transaction_read_only = on;",
            login.user
        )
    } else {
        String::new()
    };
    let quoted_password_len =
        password_literal.len() + password_literal.bytes().filter(|&b| b == b'\'').count() + 2;
    let capacity = encryption.len()
        + self_grant.len()
        + "CREATE ROLE  LOGIN PASSWORD  VALID UNTIL  IN ROLE ;".len()
        + login.user.len()
        + quoted_password_len
        + login.valid_until.len()
        + group.len()
        + admin_member.len()
        + read_only.len();
    let mut sql = SecretBox::new(Box::new(String::with_capacity(capacity)));
    {
        let buf = sql.expose_secret_mut();
        buf.push_str(encryption);
        buf.push_str(self_grant);
        buf.push_str("CREATE ROLE ");
        buf.push_str(login.user);
        buf.push_str(" LOGIN PASSWORD ");
        push_quoted_literal(buf, password_literal);
        buf.push_str(" VALID UNTIL ");
        buf.push_str(login.valid_until);
        buf.push_str(" IN ROLE ");
        buf.push_str(&group);
        buf.push_str(admin_member);
        buf.push(';');
        buf.push_str(&read_only);
    }
    sql
}

/// Appends a single-quoted SQL literal directly into a secret buffer (unlike
/// `postgres_protocol::escape::escape_literal`, which allocates an ordinary `String`).
fn push_quoted_literal(out: &mut String, text: &str) {
    out.push('\'');
    for ch in text.chars() {
        if ch == '\'' {
            out.push('\'');
        }
        out.push(ch);
    }
    out.push('\'');
}

fn create_failed(err: tokio_postgres::Error) -> SourceError {
    SourceError::CreateLogin {
        reason: describe_sql_error(&err),
    }
}

fn create_failed_redacting(err: tokio_postgres::Error, password: &SecretString) -> SourceError {
    let reason = match err.as_db_error() {
        Some(db) => format!(
            "{} (SQLSTATE {})",
            name_label(redact_secret(db.message(), password)),
            db.code().code()
        ),
        None => "the connection to PostgreSQL ended before it answered".to_owned(),
    };
    SourceError::CreateLogin { reason }
}

/// Defensively redacts `secret` from a borrowed server message without allocating an unredacted
/// copy first.
fn redact_secret(text: &str, secret: &SecretString) -> String {
    let raw = secret.expose_secret();
    if raw.is_empty() {
        return text.to_owned();
    }
    if !raw.contains('\'') {
        return text.replace(raw, "[REDACTED]");
    }
    let escaped = SecretString::from(raw.replace('\'', "''"));
    let esc = escaped.expose_secret();
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((idx, len)) = earliest_match(rest, esc, raw) {
        out.push_str(&rest[..idx]);
        out.push_str("[REDACTED]");
        rest = &rest[idx + len..];
    }
    out.push_str(rest);
    out
}

fn earliest_match(haystack: &str, first: &str, second: &str) -> Option<(usize, usize)> {
    match (haystack.find(first), haystack.find(second)) {
        (Some(a), Some(b)) if a <= b => Some((a, first.len())),
        (Some(_), Some(b)) => Some((b, second.len())),
        (Some(a), None) => Some((a, first.len())),
        (None, Some(b)) => Some((b, second.len())),
        (None, None) => None,
    }
}

const PLAINTEXT_REQUIRED_PHRASES: &[&str] = &[
    "only supports being given plaintext password",
    "only supports plaintext password",
    "only plaintext password",
    "requires a plaintext password",
    "requires plaintext password",
    "plaintext password required",
    "plaintext passwords only",
];

/// Some managed PostgreSQL control planes intercept `CREATE ROLE` and refuse pre-hashed
/// SCRAM verifiers, accepting only a plaintext password.
fn rejects_scram_verifier(err: &tokio_postgres::Error) -> bool {
    err.as_db_error()
        .is_some_and(|db| is_plaintext_password_rejection(db.code(), db.message()))
}

fn is_plaintext_password_rejection(code: &SqlState, message: &str) -> bool {
    if !matches!(
        *code,
        SqlState::INTERNAL_ERROR
            | SqlState::FEATURE_NOT_SUPPORTED
            | SqlState::INVALID_PARAMETER_VALUE
    ) {
        return false;
    }
    let lower = message.to_ascii_lowercase();
    PLAINTEXT_REQUIRED_PHRASES
        .iter()
        .any(|phrase| lower.contains(phrase))
}

fn mint_timed_out(_: tokio::time::error::Elapsed) -> SourceError {
    SourceError::CreateLogin {
        reason: format!("no answer within {} s", ADMIN_MINT_TIMEOUT.as_secs()),
    }
}

/// `time` as a quoted literal that `VALID UNTIL` takes, to the microsecond.
async fn timestamp_literal(
    client: &Client,
    time: SystemTime,
) -> Result<String, tokio_postgres::Error> {
    let row = client
        .query_one(
            "SELECT to_char($1::timestamptz AT TIME ZONE 'UTC',
                            'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')",
            &[&time],
        )
        .await?;
    Ok(quote_literal(row.get(0)))
}

/// Tracks an in-flight `ALTER ROLE ... VALID UNTIL` so teardown cancels it on PostgreSQL
/// and waits for it to settle before running `DROP ROLE`.
#[derive(Debug, Default)]
pub(super) struct ActivePush {
    next_id: AtomicU64,
    state: Mutex<ActivePushState>,
}

#[derive(Debug, Default)]
struct ActivePushState {
    closed: bool,
    in_flight: Option<InFlightPush>,
}

#[derive(Clone)]
struct InFlightPush {
    id: u64,
    cancel_token: CancelToken,
    cancel_tls: Option<tls::MakeRustlsConnect>,
    done: watch::Receiver<bool>,
}

impl fmt::Debug for InFlightPush {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InFlightPush")
            .field("id", &self.id)
            .finish()
    }
}

struct PushGuard {
    active_push: Arc<ActivePush>,
    id: u64,
    done: watch::Sender<bool>,
}

impl Drop for PushGuard {
    fn drop(&mut self) {
        let mut state = self
            .active_push
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.in_flight.as_ref().is_some_and(|p| p.id == self.id) {
            state.in_flight = None;
        }
        drop(state);
        let _ = self.done.send(true);
    }
}

impl ActivePush {
    fn begin(
        self: &Arc<Self>,
        cancel_token: CancelToken,
        cancel_tls: Option<tls::MakeRustlsConnect>,
    ) -> Option<PushGuard> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return None;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let (done_tx, done_rx) = watch::channel(false);
        state.in_flight = Some(InFlightPush {
            id,
            cancel_token,
            cancel_tls,
            done: done_rx,
        });
        Some(PushGuard {
            active_push: Arc::clone(self),
            id,
            done: done_tx,
        })
    }

    /// Prevents any new `ALTER ROLE` push from starting and cancels an in-flight one.
    pub(super) async fn close_and_cancel(&self) {
        let in_flight = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.closed = true;
            state.in_flight.take()
        };
        if let Some(in_flight) = in_flight {
            cancel_and_wait(in_flight).await;
        }
    }

    /// Cancels the currently running `ALTER ROLE` (for example after a push timeout) while
    /// allowing later pushes to run. Leaves the record in place until `PushGuard` drops, so
    /// a concurrent teardown still waits for the push to settle.
    pub(super) async fn cancel_in_flight(&self) {
        let in_flight = {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.in_flight.clone()
        };
        if let Some(in_flight) = in_flight {
            cancel_and_wait(in_flight).await;
        }
    }
}

async fn cancel_and_wait(mut in_flight: InFlightPush) {
    let deadline = tokio::time::Instant::now() + ADMIN_CONNECT_TIMEOUT;
    loop {
        if *in_flight.done.borrow() {
            return;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return;
        }
        let cancel = async {
            match in_flight.cancel_tls.clone() {
                Some(tls) => in_flight.cancel_token.cancel_query(tls).await,
                None => in_flight.cancel_token.cancel_query(NoTls).await,
            }
        };
        let _ = tokio::time::timeout(remaining.min(Duration::from_secs(2)), cancel).await;
        let wait = remaining.min(Duration::from_millis(200));
        if tokio::time::timeout(wait, in_flight.done.changed())
            .await
            .is_ok()
            && *in_flight.done.borrow()
        {
            return;
        }
    }
}

/// Outcome of one expiry push against the database.
pub(super) enum PushOutcome {
    /// The login's expiry is at least `expiry`, as of `database_now`.
    Pushed {
        database_now: SystemTime,
        expiry: SystemTime,
    },
    /// The database's clock has already passed `max_ttl`.
    ReachedMaxTtl,
    /// The login no longer exists (for instance, dropped by a sweep after a long outage).
    AlreadyGone,
}

/// Moves the login's `VALID UNTIL` to its next expiry, over a fresh admin connection.
/// Always checks that the login still exists and reads the database's clock, skipping
/// `ALTER ROLE` once the expiry has already reached the cap.
pub(super) async fn push_expiry(
    alias: &DatabaseAlias,
    admin: &AdminLogin,
    user: &str,
    clock: &LeaseClock,
    confirmed_expiry: SystemTime,
    active_push: &Arc<ActivePush>,
) -> Result<PushOutcome, SourceError> {
    let push_failed = |reason| SourceError::PushExpiry {
        login: user.to_owned(),
        reason,
    };
    let (client, cancel_tls) = connect_with_cancel_tls(alias, admin)
        .await
        .map_err(|reason| {
            push_failed(format!(
                "can't connect as the admin login for `{alias}`: {reason}"
            ))
        })?;
    let sql_failed = |err: tokio_postgres::Error| push_failed(describe_sql_error(&err));
    let row = client
        .query_one(
            "SELECT now(), EXISTS (SELECT FROM pg_roles WHERE rolname = $1)",
            &[&user],
        )
        .await
        .map_err(sql_failed)?;
    let database_now: SystemTime = row.get(0);
    let exists: bool = row.get(1);
    if !exists {
        return Ok(PushOutcome::AlreadyGone);
    }
    if clock.remaining(database_now).is_none() {
        return Ok(PushOutcome::ReachedMaxTtl);
    }
    let expiry = clock.next_expiry(database_now);
    if expiry <= confirmed_expiry {
        return Ok(PushOutcome::Pushed {
            database_now,
            expiry: confirmed_expiry,
        });
    }
    let valid_until = timestamp_literal(&client, expiry)
        .await
        .map_err(sql_failed)?;
    let Some(guard) = active_push.begin(client.cancel_token(), cancel_tls) else {
        // Teardown already closed pushes; leave the rest to teardown.
        return Ok(PushOutcome::ReachedMaxTtl);
    };
    let sql = format!("ALTER ROLE {} VALID UNTIL {valid_until}", quote_ident(user));
    // Run in its own task so dropping push_expiry (on abort/timeout) doesn't drop the client
    // before ActivePush::close_and_cancel cancels the server-side statement and observes completion.
    let result = tokio::spawn(async move {
        let _guard = guard;
        client.batch_execute(&sql).await
    })
    .await;
    match result {
        Ok(Ok(())) => Ok(PushOutcome::Pushed {
            database_now,
            expiry,
        }),
        Ok(Err(err)) => {
            if err
                .as_db_error()
                .is_some_and(|db| *db.code() == SqlState::UNDEFINED_OBJECT)
            {
                return Ok(PushOutcome::AlreadyGone);
            }
            Err(sql_failed(err))
        }
        Err(_) => Err(push_failed(
            "the expiry push task stopped unexpectedly".to_owned(),
        )),
    }
}

/// Refuses versions and admin settings under which dbvalet can't drop the login it creates.
fn check_mint_prerequisites(
    alias: &DatabaseAlias,
    user: &str,
    version: &str,
    version_num: i32,
    superuser: bool,
    inherit: bool,
) -> Result<(), SourceError> {
    if version_num < MINIMUM_SERVER_VERSION_NUM {
        return Err(SourceError::TooOld {
            version: version.to_owned(),
        });
    }
    if !superuser && version_num < CREATEROLE_SELF_GRANT_VERSION_NUM && !inherit {
        return Err(SourceError::AdminNoInherit {
            alias: alias.clone(),
            user: user.to_owned(),
            quoted: sql_ident(user),
            version: version.to_owned(),
        });
    }
    Ok(())
}

/// [`LOGIN_PREFIX`] and 16 lowercase base32 characters, safe unquoted in SQL.
fn new_login_name() -> Result<String, getrandom::Error> {
    Ok(format!(
        "{LOGIN_PREFIX}{}",
        random_base32(RUN_ID_BYTES)?.expose_secret()
    ))
}

/// Ends the login's sessions, clears or reassigns what it owns, and drops it. Returns whether
/// the login still existed, as it doesn't when someone else dropped it first.
pub(super) async fn drop_login(
    alias: &DatabaseAlias,
    admin: &AdminLogin,
    user: &str,
    role_oid: Option<u32>,
    member_of: &str,
    read_only: bool,
) -> Result<bool, SourceError> {
    let drop_failed = |reason| SourceError::DropLogin {
        login: user.to_owned(),
        reason,
    };
    let client = connect(alias, admin).await.map_err(drop_failed)?;
    teardown::prepare_session(&client)
        .await
        .map_err(drop_failed)?;
    end_sessions(&client, user, role_oid)
        .await
        .map_err(drop_failed)?;
    let reassign_to = (!read_only).then_some(member_of);
    execute_drop(&client, user, reassign_to)
        .await
        .map_err(|failure| drop_failed(failure.reason))
}

/// Drops the login of an entry whose run has ended, then removes the entry. Returns false when
/// the connection must not be used for anything else.
async fn sweep_orphan(client: &Client, entry: ledger::Entry, report: &mut SweepReport) -> bool {
    let login = entry.login().to_owned();
    match sweep_login(client, &login, entry.read_only()).await {
        Ok(None) => {}
        Ok(Some(existed)) => match entry.remove() {
            Ok(()) if existed => report.dropped.push(login),
            Ok(()) => report.already_gone.push(login),
            Err(err) => report.failures.push(err.into()),
        },
        Err(failure) => {
            report.failures.push(SourceError::DropLeftoverLogin {
                login,
                reason: failure.reason,
            });
            return !failure.connection_unusable;
        }
    }
    true
}

async fn sweep_login(
    client: &Client,
    login: &str,
    read_only: Option<bool>,
) -> Result<Option<bool>, DropFailure> {
    // The creating connection may still hold its lock after dbvalet has gone away.
    // The existence check needs a fresh snapshot taken after that lock is gone.
    let ready: bool = client
        .query_one(
            "SELECT pg_try_advisory_xact_lock(hashtextextended($1, 0))",
            &[&login],
        )
        .await
        .map_err(|err| describe_sql_error(&err))?
        .get(0);
    if !ready {
        return Ok(None);
    }
    drop_leftover_login(client, login, read_only)
        .await
        .map(Some)
}

/// Drops a login an ended run left behind, reading from the database what its lease knew.
/// `ledger_read_only` is the ledger entry's word, when there is one. Returns whether the
/// login still existed.
async fn drop_leftover_login(
    client: &Client,
    user: &str,
    ledger_read_only: Option<bool>,
) -> Result<bool, DropFailure> {
    let Some(role) = client
        .query_opt(
            "SELECT r.oid,
                    ARRAY(SELECT DISTINCT g.rolname::text
                          FROM pg_auth_members m JOIN pg_roles g ON g.oid = m.roleid
                          WHERE m.member = r.oid)
             FROM pg_roles r
             WHERE r.rolname = $1 AND r.rolcanlogin",
            &[&user],
        )
        .await
        .map_err(|err| describe_sql_error(&err))?
    else {
        return Ok(false);
    };
    let role_oid: u32 = role.get(0);
    let groups: Vec<String> = role.get(1);
    // Ended first, so nothing the login does afterwards changes what it owns.
    end_sessions(client, user, Some(role_oid)).await?;
    // The login can change its own settings, so only the ledger can say it was read-only.
    // Without it, what it owns here goes to its group; with nothing owned, DROP OWNED loses
    // nothing and needs no SET on the group.
    let read_only = match ledger_read_only {
        Some(read_only) => read_only,
        None => !owns_objects_here(client, role_oid).await?,
    };
    let reassign_to = match (read_only, groups.as_slice()) {
        (true, _) => None,
        (false, [group]) => Some(group.as_str()),
        (false, []) => {
            return Err(
                "it belongs to no group role that could take over what it created"
                    .to_owned()
                    .into(),
            );
        }
        (false, _) => {
            return Err(format!(
                "it belongs to {} group roles, so dbvalet can't tell which one should own \
                 what it created",
                groups.len()
            )
            .into());
        }
    };
    execute_drop(client, user, reassign_to).await
}

/// Whether the login owns anything in the database this client is connected to.
async fn owns_objects_here(client: &Client, role_oid: u32) -> Result<bool, String> {
    client
        .query_one(
            "SELECT EXISTS (
                 SELECT FROM pg_shdepend
                 WHERE refclassid = 'pg_authid'::regclass
                   AND refobjid = $1
                   AND deptype = 'o'
                   AND dbid = (SELECT oid FROM pg_database WHERE datname = current_database()))",
            &[&role_oid],
        )
        .await
        .map(|row| row.get(0))
        .map_err(|err| describe_sql_error(&err))
}

/// Runs [`drop_login_sql`], once the login's sessions have ended and nothing it left can block
/// it. Returns false when the login was already gone, as when a sweep elsewhere dropped it first.
async fn execute_drop(
    client: &Client,
    user: &str,
    reassign_to: Option<&str>,
) -> Result<bool, DropFailure> {
    teardown::roll_back_prepared(client, user).await?;
    let plain = client
        .batch_execute(&drop_login_sql(user, reassign_to, false))
        .await;
    // The failed batch was one implicit transaction, already rolled back, so the retry starts
    // clean. Its error is dropped: the plain error can name a schema the run chose.
    let result = match plain {
        Err(err) if reassign_to.is_some() && teardown::handover_may_help(client, &err) => {
            teardown::require_plpgsql(client).await?;
            match client
                .batch_execute(&drop_login_sql(user, reassign_to, true))
                .await
            {
                Ok(()) => Ok(()),
                // No schema lacked CREATE, so the plain refusal was about something else.
                Err(retry) if teardown::nothing_to_hand_over(&retry) => {
                    Err(describe_sql_error(&err))
                }
                Err(retry) => Err(teardown::describe_handover_error(&retry)),
            }
        }
        plain => plain.map_err(|err| describe_sql_error(&err)),
    };
    let Err(reason) = result else {
        return Ok(true);
    };
    let still_exists: bool = client
        .query_one(
            "SELECT EXISTS (SELECT FROM pg_roles WHERE rolname = $1)",
            &[&user],
        )
        .await
        .map_err(|err| describe_sql_error(&err))?
        .get(0);
    if still_exists {
        let prepared = teardown::prepared_transactions_note(client, user)
            .await
            .unwrap_or_else(|note| format!(". It couldn't list its prepared transactions: {note}"));
        Err(format!("{reason}{prepared}").into())
    } else {
        Ok(false)
    }
}

async fn end_sessions(client: &Client, user: &str, role_oid: Option<u32>) -> Result<(), String> {
    let mut remaining: i64 = 0;
    for _ in 0..SESSION_END_PASSES {
        client
            .query(
                "SELECT pg_terminate_backend(pid, $3)
                 FROM pg_stat_activity
                 WHERE usename = $1 OR ($2::oid IS NOT NULL AND usesysid = $2)",
                &[&user, &role_oid, &SESSION_END_TIMEOUT_MS],
            )
            .await
            .map_err(|err| describe_sql_error(&err))?;
        // pg_terminate_backend returns false rather than failing, so count what is left.
        remaining = client
            .query_one(
                "SELECT count(*)
                 FROM pg_stat_activity
                 WHERE usename = $1 OR ($2::oid IS NOT NULL AND usesysid = $2)",
                &[&user, &role_oid],
            )
            .await
            .map_err(|err| describe_sql_error(&err))?
            .get(0);
        if remaining == 0 {
            return Ok(());
        }
    }
    Err(format!(
        "{remaining} of its sessions were still open after {SESSION_END_PASSES} rounds of \
         pg_terminate_backend"
    ))
}

/// Without a group to reassign to, as for a read-only login, everything the login owns is
/// dropped, including anything created despite read-only defaults (such as large objects
/// before PostgreSQL 16).
///
/// With a group, `hand_over_schemas` runs `REASSIGN OWNED` as [`teardown::schema_handover_sql`],
/// the retry for a login whose objects sit where the group lacks CREATE. One simple query is one
/// transaction, so a failure anywhere leaves every owner and grant as it was.
fn drop_login_sql(user: &str, reassign_to: Option<&str>, hand_over_schemas: bool) -> String {
    let login = quote_ident(user);
    match reassign_to {
        None => format!(
            "DROP OWNED BY {login};
             DROP ROLE {login};"
        ),
        Some(group) => {
            let reassign = if hand_over_schemas {
                teardown::schema_handover_sql(user, group)
            } else {
                format!("REASSIGN OWNED BY {login} TO {}", quote_ident(group))
            };
            format!(
                "{reassign};
                 DROP OWNED BY {login};
                 DROP ROLE {login};"
            )
        }
    }
}

fn quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

/// An identifier in SQL printed for a person to run: the exact name, and safe on a terminal.
/// A name holding a control or other non-printing character is written in PostgreSQL's
/// Unicode-escape form, `U&"…"`, with those characters as `\XXXX`.
// shortcut: an escape above 007F (a bidi or line-separator character) needs a server encoding
// it converts to, so on a SQL_ASCII database that advice fails; spell such bytes another way if
// an operator hits it.
fn sql_ident(ident: &str) -> String {
    if !ident.chars().any(crate::runlog::needs_terminal_escape) {
        return quote_ident(ident);
    }
    let mut out = String::from("U&\"");
    for ch in ident.chars() {
        match ch {
            '"' => out.push_str("\"\""),
            '\\' => out.push_str("\\\\"),
            // Every character the check escapes is in the Basic Multilingual Plane.
            ch if crate::runlog::needs_terminal_escape(ch) => {
                out.push_str(&format!("\\{:04X}", u32::from(ch)));
            }
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn quote_literal(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

/// The server's message, escaped, and SQLSTATE: admin SQL errors never quote the statement
/// text, but the message can quote a name a role chose.
fn describe_sql_error(err: &tokio_postgres::Error) -> String {
    match err.as_db_error() {
        Some(db) => format!(
            "{} (SQLSTATE {})",
            name_label(db.message()),
            db.code().code()
        ),
        None => "the connection to PostgreSQL ended before it answered".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn printed_sql_names_the_exact_identifier_and_escapes_what_a_terminal_would_act_on() {
        assert_eq!(sql_ident("public"), r#""public""#);
        assert_eq!(sql_ident(r#"a\b "c""#), r#""a\b ""c""""#);
        assert_eq!(
            sql_ident("odd\\name\nwith\x1b[2J\"q\u{202E}"),
            r#"U&"odd\\name\000Awith\001B[2J""q\202E""#
        );
    }

    #[test]
    fn line_separators_and_direction_changes_in_a_name_are_printed_as_escapes() {
        let name = "a\u{2028}b\u{2029}c\u{2066}d";
        assert_eq!(sql_ident(name), r#"U&"a\2028b\2029c\2066d""#);
        assert_eq!(name_label(name), r"a\u{2028}b\u{2029}c\u{2066}d");
    }

    /// Names PostgreSQL accepts, thick with the characters that quoting and escaping treat
    /// specially. A name can't hold a NUL, and PostgreSQL cuts one longer than 63 bytes.
    fn any_name() -> impl Strategy<Value = String> {
        let special = prop::sample::select(vec![
            '"', '\\', '\'', '+', 'U', '&', 'u', '{', '}', '0', ' ', '\n', '\r', '\t', '\x1b',
            '\u{85}', '\u{202E}', '\u{2028}', '\u{2029}', '\u{2066}',
        ]);
        let character = prop_oneof![special, any::<char>().prop_filter("NUL", |ch| *ch != '\0')];
        prop::collection::vec(character, 1..=63).prop_map(|characters| {
            let mut name = String::from_iter(characters);
            name.truncate(name.floor_char_boundary(63));
            name
        })
    }

    /// The name PostgreSQL reads from an identifier in either form [`sql_ident`] prints, `"…"`
    /// or `U&"…"` with `\XXXX` escapes, by the lexical rules in its manual (section 4.1.1).
    /// `None` for anything else.
    fn name_postgresql_reads(sql: &str) -> Option<String> {
        let (unicode_escapes, quoted) = match sql.strip_prefix("U&") {
            Some(quoted) => (true, quoted),
            None => (false, sql),
        };
        let mut rest = quoted.strip_prefix('"')?.strip_suffix('"')?;
        let mut name = String::new();
        while let Some(ch) = rest.chars().next() {
            rest = &rest[ch.len_utf8()..];
            if ch == '"' {
                rest = rest.strip_prefix('"')?;
            } else if ch == '\\' && unicode_escapes {
                if let Some(after) = rest.strip_prefix('\\') {
                    rest = after;
                } else {
                    let (digits, after) = rest.split_at_checked(4)?;
                    if !digits.bytes().all(|digit| digit.is_ascii_hexdigit()) {
                        return None;
                    }
                    name.push(char::from_u32(u32::from_str_radix(digits, 16).ok()?)?);
                    rest = after;
                    continue;
                }
            }
            name.push(ch);
        }
        (!name.is_empty() && !name.contains('\0')).then_some(name)
    }

    #[test]
    fn sql_postgresql_would_refuse_reads_as_no_name() {
        assert_eq!(name_postgresql_reads(r#""""#), None);
        assert_eq!(name_postgresql_reads(r#""a"b""#), None);
        assert_eq!(name_postgresql_reads(r#"U&"\0000""#), None);
        assert_eq!(name_postgresql_reads(r#"U&"\+085""#), None);
        assert_eq!(name_postgresql_reads(r#"U&"\++00085""#), None);
    }

    /// The name a person reads from a label: `\\` is a backslash, `\u{…}` a character.
    fn name_a_person_reads(label: &str) -> Option<String> {
        let mut name = String::new();
        let mut rest = label;
        while let Some((before, escape)) = rest.split_once('\\') {
            name.push_str(before);
            if let Some(after) = escape.strip_prefix('\\') {
                name.push('\\');
                rest = after;
            } else {
                let (digits, after) = escape.strip_prefix("u{")?.split_once('}')?;
                name.push(char::from_u32(u32::from_str_radix(digits, 16).ok()?)?);
                rest = after;
            }
        }
        name.push_str(rest);
        Some(name)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4096))]

        #[test]
        fn postgresql_reads_the_exact_name_from_printed_sql(name in any_name()) {
            prop_assert_eq!(name_postgresql_reads(&sql_ident(&name)), Some(name));
        }

        #[test]
        fn a_label_reads_back_to_the_exact_name(name in any_name()) {
            prop_assert_eq!(name_a_person_reads(&name_label(&name)), Some(name));
        }

        #[test]
        fn a_printed_name_never_holds_a_control_character(name in any_name()) {
            prop_assert!(!sql_ident(&name).contains(char::is_control));
            prop_assert!(!name_label(&name).contains(char::is_control));
        }
    }

    fn alias() -> DatabaseAlias {
        "app".parse().unwrap()
    }

    #[test]
    fn a_new_login_name_is_dbvalet_and_16_lowercase_base32_characters() {
        let name = new_login_name().unwrap();
        let run_id = name.strip_prefix("dbvalet_").unwrap();
        assert_eq!(run_id.len(), 16, "{name}");
        assert!(
            run_id
                .bytes()
                .all(|c| matches!(c, b'a'..=b'z' | b'2'..=b'7')),
            "{name}"
        );
    }

    #[test]
    fn the_login_name_pattern_accepts_a_new_login_name() {
        assert!(is_login_name(&new_login_name().unwrap()));
        assert!(is_login_name("dbvalet_abcdefghijklmnop"));
        assert!(is_login_name("dbvalet_234567234567zzzz"));
    }

    #[test]
    fn the_login_name_pattern_rejects_dbvalet_reader_and_near_misses() {
        assert!(!is_login_name("dbvalet_reader"));
        assert!(!is_login_name("dbvalet_abcdefghijklmno"));
        assert!(!is_login_name("dbvalet_abcdefghijklmnopq"));
        assert!(!is_login_name("dbvalet_ABCDEFGHIJKLMNOP"));
        assert!(!is_login_name("dbvalet_abcdefghijklmno1"));
        assert!(!is_login_name("dbvalet_abcdefghijklmno\u{e9}"));
        assert!(!is_login_name("xdbvalet_abcdefghijklmnop"));
    }

    #[test]
    fn mint_refuses_postgresql_14_as_end_of_life() {
        let err =
            check_mint_prerequisites(&alias(), "super", "14.25", 140025, true, true).unwrap_err();
        assert!(matches!(err, SourceError::TooOld { .. }));
        assert_eq!(
            err.to_string(),
            "PostgreSQL 14.25 is end-of-life: dbvalet needs 15 or later"
        );
    }

    #[test]
    fn mint_refuses_a_noinherit_non_superuser_before_postgresql_16() {
        let err = check_mint_prerequisites(&alias(), "app-admin", "15.8", 150008, false, false)
            .unwrap_err();
        let message = err.to_string();
        assert!(matches!(err, SourceError::AdminNoInherit { .. }));
        assert!(
            message.contains("ALTER ROLE \"app-admin\" INHERIT"),
            "{message}"
        );
        assert!(message.contains("dbvalet doctor app"), "{message}");
    }

    #[test]
    fn mint_allows_supported_admins_on_postgresql_15_and_16() {
        assert!(check_mint_prerequisites(&alias(), "super", "15.20", 150020, true, false).is_ok());
        assert!(check_mint_prerequisites(&alias(), "admin", "15.20", 150020, false, true).is_ok());
        assert!(check_mint_prerequisites(&alias(), "admin", "16.0", 160000, false, false).is_ok());
    }

    #[test]
    fn dropping_a_read_only_login_skips_reassign_owned() {
        let sql = drop_login_sql("dbvalet_aaaaaaaaaaaaaaaa", None, false);
        assert!(!sql.contains("REASSIGN OWNED"), "{sql}");
        assert!(
            sql.contains("DROP OWNED BY \"dbvalet_aaaaaaaaaaaaaaaa\";"),
            "{sql}"
        );
        assert!(
            sql.contains("DROP ROLE \"dbvalet_aaaaaaaaaaaaaaaa\";"),
            "{sql}"
        );
    }

    #[test]
    fn dropping_a_writable_login_reassigns_owned_objects_to_its_group() {
        let sql = drop_login_sql("dbvalet_aaaaaaaaaaaaaaaa", Some("dbvalet_writer"), false);
        assert!(
            sql.contains("REASSIGN OWNED BY \"dbvalet_aaaaaaaaaaaaaaaa\" TO \"dbvalet_writer\";"),
            "{sql}"
        );
        assert!(
            sql.contains("DROP OWNED BY \"dbvalet_aaaaaaaaaaaaaaaa\";"),
            "{sql}"
        );
        assert!(
            sql.contains("DROP ROLE \"dbvalet_aaaaaaaaaaaaaaaa\";"),
            "{sql}"
        );
        assert!(!sql.contains("GRANT"), "{sql}");
    }

    #[test]
    fn a_writable_login_with_objects_where_its_group_lacks_create_is_handed_over_on_the_server() {
        let sql = drop_login_sql("dbvalet_aaaaaaaaaaaaaaaa", Some("dbvalet_writer"), true);
        assert!(sql.starts_with("DO LANGUAGE plpgsql '"), "{sql}");
        assert!(!sql.contains("\nREASSIGN OWNED BY"), "{sql}");
        assert!(
            sql.ends_with(
                "';
                 DROP OWNED BY \"dbvalet_aaaaaaaaaaaaaaaa\";
                 DROP ROLE \"dbvalet_aaaaaaaaaaaaaaaa\";"
            ),
            "{sql}"
        );
    }

    #[test]
    fn a_server_rejection_of_non_plaintext_passwords_triggers_fallback() {
        let neon_message = "Received HTTP code 400 from control plane: \
                            {\"request_id\":\"abc-123\",\"error\":\"Neon only supports being given plaintext passwords\"}";
        assert!(is_plaintext_password_rejection(
            &SqlState::INTERNAL_ERROR,
            neon_message,
        ));
        assert!(is_plaintext_password_rejection(
            &SqlState::FEATURE_NOT_SUPPORTED,
            "Only Plaintext Passwords are supported",
        ));
        assert!(is_plaintext_password_rejection(
            &SqlState::INVALID_PARAMETER_VALUE,
            "CREATE ROLE requires a PLAINTEXT PASSWORD",
        ));
    }

    #[test]
    fn unrelated_create_role_errors_do_not_trigger_plaintext_fallback() {
        assert!(!is_plaintext_password_rejection(
            &SqlState::INTERNAL_ERROR,
            "cache lookup failed for role 12345",
        ));
        assert!(!is_plaintext_password_rejection(
            &SqlState::INTERNAL_ERROR,
            "plaintext passwords are disabled",
        ));
        assert!(!is_plaintext_password_rejection(
            &SqlState::INTERNAL_ERROR,
            "encrypted passwords only; plaintext passwords are not allowed",
        ));
        assert!(!is_plaintext_password_rejection(
            &SqlState::INSUFFICIENT_PRIVILEGE,
            "permission denied: Neon only supports being given plaintext passwords",
        ));
        assert!(!is_plaintext_password_rejection(
            &SqlState::DUPLICATE_OBJECT,
            "role already exists (only plaintext passwords)",
        ));
        assert!(!is_plaintext_password_rejection(
            &SqlState::UNDEFINED_OBJECT,
            "role \"missing\" does not exist",
        ));
        assert!(!is_plaintext_password_rejection(
            &SqlState::SYNTAX_ERROR,
            "syntax error near only plaintext password",
        ));
    }

    #[test]
    fn create_login_sql_holds_the_password_in_a_secret_and_matches_the_server_version() {
        let secret = "pw'unit-secret-7a9";
        let pg16_ro = create_login_sql(
            &NewLogin {
                user: "dbvalet_aaaaaaaaaaaaaaaa",
                valid_until: "'2026-12-01T12:00:00.000000Z'",
                member_of: "dbvalet_reader",
                version_num: 160000,
                read_only: true,
            },
            secret,
            true,
        );
        assert!(!format!("{pg16_ro:?}").contains(secret));
        assert!(!format!("{pg16_ro:?}").contains("pw''unit-secret-7a9"));
        assert_eq!(
            pg16_ro.expose_secret(),
            "SET LOCAL password_encryption = 'scram-sha-256';\n\
             SET createrole_self_grant = 'inherit';\n\
             CREATE ROLE dbvalet_aaaaaaaaaaaaaaaa LOGIN PASSWORD 'pw''unit-secret-7a9' \
             VALID UNTIL '2026-12-01T12:00:00.000000Z' IN ROLE \"dbvalet_reader\";\n\
             ALTER ROLE dbvalet_aaaaaaaaaaaaaaaa SET default_transaction_read_only = on;"
        );

        let pg15_rw = create_login_sql(
            &NewLogin {
                user: "dbvalet_aaaaaaaaaaaaaaaa",
                valid_until: "'2026-12-01T12:00:00.000000Z'",
                member_of: "dbvalet_writer",
                version_num: 150008,
                read_only: false,
            },
            "SCRAM-SHA-256$4096:salt$stored:server",
            false,
        );
        assert_eq!(
            pg15_rw.expose_secret(),
            "CREATE ROLE dbvalet_aaaaaaaaaaaaaaaa LOGIN PASSWORD 'SCRAM-SHA-256$4096:salt$stored:server' \
             VALID UNTIL '2026-12-01T12:00:00.000000Z' IN ROLE \"dbvalet_writer\" ROLE CURRENT_USER;"
        );
    }

    #[test]
    fn redact_secret_replaces_raw_and_sql_escaped_passwords_from_borrowed_errors() {
        let password = SecretString::from("pw'echoed-secret-4c2");
        assert_eq!(
            redact_secret(
                "rejected literal 'pw''echoed-secret-4c2' and raw pw'echoed-secret-4c2",
                &password,
            ),
            "rejected literal '[REDACTED]' and raw [REDACTED]"
        );
        assert_eq!(
            redact_secret("permission denied to create role", &password),
            "permission denied to create role"
        );
        let plain = SecretString::from("abcdefghijklmnopqrstuvwxyz234567");
        assert_eq!(
            redact_secret(
                "rejected abcdefghijklmnopqrstuvwxyz234567 twice: abcdefghijklmnopqrstuvwxyz234567",
                &plain,
            ),
            "rejected [REDACTED] twice: [REDACTED]"
        );
    }

    #[test]
    fn a_noinherit_admin_named_with_terminal_controls_is_refused_escaped_with_sql_naming_it_exactly()
     {
        let err =
            check_mint_prerequisites(&alias(), "ad\x1b[2J\n\tmin", "15.4", 150004, false, false)
                .unwrap_err();
        assert_eq!(
            err.to_string(),
            r#"the admin login `ad\u{1b}[2J\u{a}\u{9}min` has NOINHERIT on PostgreSQL 15.4, so it can't drop temporary logins it creates: run ALTER ROLE U&"ad\001B[2J\000A\0009min" INHERIT, or run `dbvalet doctor app`"#
        );
    }

    #[test]
    fn refusals_naming_roles_with_terminal_controls_show_them_escaped() {
        let dangerous = SourceError::DangerousRole {
            member_of: "g\x1b[2J\nrp".to_owned(),
            reason: "has SUPERUSER".to_owned(),
        };
        let cannot_reassign = SourceError::AdminCannotReassign {
            alias: alias(),
            user: "ad\x1b[2J\n\tmin".to_owned(),
            member_of: "g\x1b[2J\nrp".to_owned(),
        };
        assert_eq!(
            dangerous.to_string(),
            r"refusing group role `g\u{1b}[2J\u{a}rp`: has SUPERUSER"
        );
        assert_eq!(
            cannot_reassign.to_string(),
            r"the admin login `ad\u{1b}[2J\u{a}\u{9}min` lacks SET on group role `g\u{1b}[2J\u{a}rp`, which PostgreSQL 16.16, 17.12, 18.7 and later need to hand what a write run creates to that role before dropping the login: run `dbvalet doctor app`"
        );
    }
}
