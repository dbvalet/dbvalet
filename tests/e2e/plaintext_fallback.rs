//! Plaintext password fallback when a server's control plane rejects pre-hashed SCRAM verifiers
//! in `CREATE ROLE` (at `COMMIT` via a pre-commit hook, or inline during `CREATE ROLE`).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use postgres_protocol::message::frontend;

use crate::support::{
    DBVALET, SUPERUSER_URL, create_reader_group, ledger_entry, login, output_within, passwords_of,
    printed, runtime, superuser_count, superuser_sql, sweeping, text,
};

const RUN_LIMIT: Duration = Duration::from_secs(60);
const SOCKET_TIMEOUT: Duration = Duration::from_secs(30);
const SSL_REQUEST_CODE: u32 = 80_877_103;
const GSSENC_REQUEST_CODE: u32 = 80_877_104;
const CANCEL_REQUEST_CODE: u32 = 80_877_102;

const NEON_REJECTION_DO: &str = r#"DO $$ BEGIN RAISE EXCEPTION 'Received HTTP code 400 from control plane: {"request_id":"e2e-req","error":"Neon only supports being given plaintext passwords"}' USING ERRCODE = 'XX000'; END $$;"#;
const NEON_COMMIT_REJECTION_SQL: &str = r#"ROLLBACK; DO $$ BEGIN RAISE EXCEPTION 'Received HTTP code 400 from control plane: {"request_id":"e2e-req","error":"Neon only supports being given plaintext passwords"}' USING ERRCODE = 'XX000'; END $$;"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObservedQuery {
    CreateRoleScram,
    CreateRolePlaintext,
    Rollback,
    Commit,
}

type QueryRewrite = Arc<dyn Fn(&str, &mut bool) -> Option<String> + Send + Sync>;

/// Transparent PostgreSQL v3 wire proxy in front of `localhost:5432` that records `CREATE ROLE`
/// transaction outcomes and can replace matching simple queries with real server errors.
struct PgInterceptor {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    observed: Arc<Mutex<Vec<ObservedQuery>>>,
    active_clients: Arc<Mutex<Vec<TcpStream>>>,
    accept_thread: Option<JoinHandle<Vec<JoinHandle<()>>>>,
}

impl PgInterceptor {
    fn start(rewrite: impl Fn(&str, &mut bool) -> Option<String> + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let observed = Arc::new(Mutex::new(Vec::new()));
        let active_clients = Arc::new(Mutex::new(Vec::new()));
        let rewrite: QueryRewrite = Arc::new(rewrite);

        let stop_bg = Arc::clone(&stop);
        let observed_bg = Arc::clone(&observed);
        let clients_bg = Arc::clone(&active_clients);
        let accept_thread = thread::spawn(move || {
            let mut workers = Vec::new();
            for incoming in listener.incoming() {
                if stop_bg.load(Ordering::Acquire) {
                    break;
                }
                let Ok(client) = incoming else {
                    break;
                };
                if let Ok(cloned) = client.try_clone() {
                    clients_bg.lock().unwrap().push(cloned);
                }
                let observed = Arc::clone(&observed_bg);
                let rewrite = Arc::clone(&rewrite);
                workers.push(thread::spawn(move || {
                    relay_connection(client, observed, rewrite);
                }));
            }
            workers
        });

        Self {
            addr,
            stop,
            observed,
            active_clients,
            accept_thread: Some(accept_thread),
        }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn finish(mut self) -> Vec<ObservedQuery> {
        self.stop_and_join();
        self.observed.lock().unwrap().clone()
    }

    fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        for stream in self.active_clients.lock().unwrap().drain(..) {
            let _ = stream.shutdown(Shutdown::Both);
        }
        if let Some(handle) = self.accept_thread.take()
            && let Ok(workers) = handle.join()
        {
            for worker in workers {
                let _ = worker.join();
            }
        }
    }
}

impl Drop for PgInterceptor {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

fn relay_connection(
    mut client: TcpStream,
    observed: Arc<Mutex<Vec<ObservedQuery>>>,
    rewrite: QueryRewrite,
) {
    let Ok(mut upstream) = TcpStream::connect(("localhost", 5432)) else {
        return;
    };
    let _ = client.set_nodelay(true);
    let _ = upstream.set_nodelay(true);
    let _ = client.set_read_timeout(Some(SOCKET_TIMEOUT));
    let _ = client.set_write_timeout(Some(SOCKET_TIMEOUT));
    let _ = upstream.set_read_timeout(Some(SOCKET_TIMEOUT));
    let _ = upstream.set_write_timeout(Some(SOCKET_TIMEOUT));

    let Ok(mut client_write) = client.try_clone() else {
        return;
    };
    let Ok(mut upstream_read) = upstream.try_clone() else {
        return;
    };
    let server_to_client = thread::spawn(move || {
        let _ = std::io::copy(&mut upstream_read, &mut client_write);
        let _ = client_write.shutdown(Shutdown::Write);
    });

    let _ = relay_client_frames(&mut client, &mut upstream, &observed, &rewrite);
    let _ = upstream.shutdown(Shutdown::Write);
    let _ = server_to_client.join();
}

fn relay_client_frames(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    observed: &Mutex<Vec<ObservedQuery>>,
    rewrite: &QueryRewrite,
) -> std::io::Result<()> {
    loop {
        let mut len_bytes = [0u8; 4];
        client.read_exact(&mut len_bytes)?;
        let len = u32::from_be_bytes(len_bytes) as usize;
        if len < 4 {
            return Ok(());
        }
        let mut body = vec![0u8; len - 4];
        client.read_exact(&mut body)?;
        upstream.write_all(&len_bytes)?;
        upstream.write_all(&body)?;
        if body.len() >= 4 {
            let code = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
            if len == 8 && (code == SSL_REQUEST_CODE || code == GSSENC_REQUEST_CODE) {
                continue;
            }
            if code == CANCEL_REQUEST_CODE {
                return Ok(());
            }
        }
        break;
    }

    let mut saw_scram_create = false;
    loop {
        let mut header = [0u8; 5];
        if client.read_exact(&mut header).is_err() {
            return Ok(());
        }
        let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
        if len < 4 {
            return Ok(());
        }
        let mut body = vec![0u8; len - 4];
        client.read_exact(&mut body)?;
        if header[0] == b'Q'
            && let Ok(sql) = std::str::from_utf8(body.strip_suffix(b"\0").unwrap_or(&body))
        {
            if let Some(event) = classify_query(sql) {
                observed.lock().unwrap().push(event);
            }
            if let Some(replacement) = rewrite(sql, &mut saw_scram_create) {
                let mut frame = BytesMut::new();
                frontend::query(&replacement, &mut frame).unwrap();
                upstream.write_all(&frame)?;
                continue;
            }
        }
        upstream.write_all(&header)?;
        upstream.write_all(&body)?;
    }
}

fn classify_query(sql: &str) -> Option<ObservedQuery> {
    let trimmed = sql.trim();
    if trimmed.contains("CREATE ROLE ") && trimmed.contains("SCRAM-SHA-256$") {
        Some(ObservedQuery::CreateRoleScram)
    } else if trimmed.contains("CREATE ROLE ") {
        Some(ObservedQuery::CreateRolePlaintext)
    } else if trimmed == "ROLLBACK" {
        Some(ObservedQuery::Rollback)
    } else if trimmed == "COMMIT" {
        Some(ObservedQuery::Commit)
    } else {
        None
    }
}

/// Rejects at `COMMIT` after a SCRAM `CREATE ROLE`, matching Neon's `XACT_EVENT_PRE_COMMIT` hook.
fn reject_scram_at_commit(sql: &str, saw_scram_create: &mut bool) -> Option<String> {
    if sql.contains("CREATE ROLE ") && sql.contains("SCRAM-SHA-256$") {
        *saw_scram_create = true;
        return None;
    }
    if sql.trim() == "COMMIT" && *saw_scram_create {
        *saw_scram_create = false;
        return Some(NEON_COMMIT_REJECTION_SQL.to_owned());
    }
    None
}

fn reject_scram_inline(sql: &str, _saw_scram_create: &mut bool) -> Option<String> {
    (sql.contains("CREATE ROLE ") && sql.contains("SCRAM-SHA-256$"))
        .then(|| NEON_REJECTION_DO.to_owned())
}

fn project_through_interceptor(alias: &str, port: u16, writer_group: Option<&str>) -> PathBuf {
    create_reader_group();
    let admin = alias.replace('-', "_");
    superuser_sql(&format!(
        "DROP ROLE IF EXISTS {admin};
         CREATE ROLE {admin} LOGIN CREATEROLE PASSWORD 'pw-{alias}-admin';
         GRANT dbvalet_reader TO {admin} WITH ADMIN OPTION;"
    ));
    let mut roles = format!(
        "[databases.{alias}.roles]\n\
         reader = {{ member_of = \"dbvalet_reader\", read_only = true }}\n"
    );
    if let Some(group) = writer_group {
        superuser_sql(&format!(
            "DROP SCHEMA IF EXISTS {group} CASCADE;
             DROP ROLE IF EXISTS {group};
             CREATE ROLE {group} NOLOGIN;
             CREATE SCHEMA {group} AUTHORIZATION {group};
             GRANT {group} TO {admin} WITH ADMIN OPTION;"
        ));
        roles.push_str(&format!(
            "writer = {{ member_of = \"{group}\", read_only = false }}\n"
        ));
    }
    let stored = login(
        alias,
        &format!("postgresql://{admin}:pw-{alias}-admin@127.0.0.1:{port}/postgres"),
    );
    assert!(stored.status.success(), "login: {}", text(&stored.stderr));
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(alias);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("dbvalet.toml"), roles).unwrap();
    dir
}

fn run_as(dir: &Path, role: &str, script: &str) -> Command {
    let mut run = Command::new(DBVALET);
    run.current_dir(dir)
        .env("XDG_STATE_HOME", dir.join("state"))
        .args(["run", "--role", role, "--allow-plaintext", "--", "sh", "-c"])
        .arg(script);
    run
}

fn finish_child_within(
    mut child: std::process::Child,
    stdout_rx: mpsc::Receiver<String>,
    stderr_rx: mpsc::Receiver<Vec<u8>>,
    seen: String,
    deadline: Instant,
) -> Output {
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("child still running after {RUN_LIMIT:?}");
        }
        thread::sleep(Duration::from_millis(50));
    };
    let mut full_stdout = seen;
    loop {
        match stdout_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(line) => full_stdout.push_str(&line),
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                panic!("stdout stayed open past {RUN_LIMIT:?}");
            }
        }
    }
    let stderr = stderr_rx
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .expect("stderr stayed open past deadline");
    Output {
        status,
        stdout: full_stdout.into_bytes(),
        stderr,
    }
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_run_falls_back_to_a_plaintext_password_when_commit_rejects_a_scram_verifier() {
    let interceptor = PgInterceptor::start(reject_scram_at_commit);
    let dir = project_through_interceptor("e2e-fb-reader", interceptor.port(), None);
    // Force md5 as the admin session's default so the test proves the plaintext fallback
    // explicitly sets scram-sha-256 for its transaction.
    superuser_sql(
        "ALTER ROLE e2e_fb_reader SET password_encryption = 'md5';
         DROP TABLE IF EXISTS e2e_fb_notes;
         CREATE TABLE e2e_fb_notes (note text);
         INSERT INTO e2e_fb_notes VALUES ('read after fallback');
         GRANT SELECT ON e2e_fb_notes TO dbvalet_reader;",
    );

    let (output, login_name) = {
        let _sweeping = sweeping();
        let deadline = Instant::now() + RUN_LIMIT;
        let mut child = run_as(
            &dir,
            "reader",
            "set -e; \
             echo \"login=$PGUSER\"; \
             printf 'note='; psql -v ON_ERROR_STOP=1 -Atc 'SELECT note FROM e2e_fb_notes'; \
             printf 'member='; psql -v ON_ERROR_STOP=1 -Atc \"SELECT pg_has_role(current_user, 'dbvalet_reader', 'USAGE')\"; \
             printf 'has_expiry='; psql -v ON_ERROR_STOP=1 -Atc 'SELECT rolvaliduntil > now() FROM pg_roles WHERE rolname = current_user'; \
             printf 'ro='; psql -v ON_ERROR_STOP=1 -Atc 'SHOW default_transaction_read_only'; \
             set +e; psql -c 'CREATE TABLE e2e_fb_refused (id int)'; echo \"write_rc=$?\"; set -e; \
             echo READY; read line",
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

        let (stdout_tx, stdout_rx) = mpsc::channel();
        let mut stdout_reader = BufReader::new(child.stdout.take().unwrap());
        thread::spawn(move || {
            let mut line = String::new();
            while stdout_reader.read_line(&mut line).unwrap_or(0) > 0 {
                let sent = std::mem::take(&mut line);
                if stdout_tx.send(sent).is_err() {
                    break;
                }
            }
        });
        let (stderr_tx, stderr_rx) = mpsc::channel();
        let mut stderr_pipe = child.stderr.take().unwrap();
        thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = stderr_pipe.read_to_end(&mut bytes);
            let _ = stderr_tx.send(bytes);
        });

        let mut seen = String::new();
        while !seen.ends_with("READY\n") {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match stdout_rx.recv_timeout(remaining) {
                Ok(line) => seen.push_str(&line),
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let err = stderr_rx
                        .recv_timeout(Duration::from_secs(2))
                        .map(|b| text(&b))
                        .unwrap_or_default();
                    panic!(
                        "child did not reach READY within {RUN_LIMIT:?}; stdout: {seen}; stderr: {err}"
                    );
                }
            }
        }
        let login_name = printed(&seen, "login").to_owned();

        // While the login is live, copy its SCRAM verifier into a witness role so we can prove
        // PostgreSQL stored SCRAM (despite the admin's md5 default) and nothing leaked the password.
        let verifier: String = runtime().block_on(async {
            let (client, connection) =
                tokio_postgres::connect(SUPERUSER_URL, tokio_postgres::NoTls)
                    .await
                    .unwrap();
            tokio::spawn(connection);
            client
                .query_one(
                    "SELECT rolpassword FROM pg_authid WHERE rolname = $1",
                    &[&login_name],
                )
                .await
                .unwrap()
                .get(0)
        });
        assert!(verifier.starts_with("SCRAM-SHA-256$"), "{verifier}");
        superuser_sql(&format!(
            "DROP ROLE IF EXISTS e2e_fb_witness; \
             CREATE ROLE e2e_fb_witness LOGIN PASSWORD '{verifier}';"
        ));

        child.stdin.take().unwrap().write_all(b"\n").unwrap();
        let output = finish_child_within(child, stdout_rx, stderr_rx, seen, deadline);
        (output, login_name)
    };

    let observed = interceptor.finish();
    let stdout = text(&output.stdout);
    let stderr = text(&output.stderr);

    assert!(output.status.success(), "stderr: {stderr}");
    // PostgreSQL 19 warns on stderr about the temporary login's short VALID UNTIL expiry;
    // check that dbvalet itself emitted no errors and that the read-only write failed as expected.
    assert!(!stderr.contains("dbvalet:"), "stderr: {stderr}");
    assert_eq!(printed(&stdout, "note"), "read after fallback");
    assert_eq!(printed(&stdout, "member"), "t");
    assert_eq!(printed(&stdout, "has_expiry"), "t");
    assert_eq!(printed(&stdout, "ro"), "on");
    assert_eq!(printed(&stdout, "write_rc"), "1");
    assert!(
        stderr.contains("cannot execute CREATE TABLE in a read-only transaction"),
        "stderr: {stderr}"
    );
    assert_eq!(
        observed,
        vec![
            ObservedQuery::CreateRoleScram,
            ObservedQuery::Commit,
            ObservedQuery::CreateRolePlaintext,
            ObservedQuery::Commit,
        ]
    );
    assert_eq!(
        superuser_count(
            "SELECT count(*) FROM pg_roles WHERE rolname = $1",
            &login_name
        ),
        0
    );
    assert!(!ledger_entry(&dir, "e2e-fb-reader", &login_name).exists());
    assert!(passwords_of("e2e_fb_witness", &format!("{stdout}\n{stderr}")).is_empty());
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_write_run_falls_back_when_create_role_rejects_a_scram_verifier_inline() {
    let interceptor = PgInterceptor::start(reject_scram_inline);
    let dir = project_through_interceptor(
        "e2e-fb-writer",
        interceptor.port(),
        Some("e2e_fb_writer_group"),
    );

    let out = {
        let _sweeping = sweeping();
        output_within(
            run_as(
                &dir,
                "writer",
                "echo login=$PGUSER; \
                 psql -v ON_ERROR_STOP=1 -qAtXc 'CREATE TABLE e2e_fb_writer_group.made (id int)'",
            ),
            RUN_LIMIT,
        )
    };

    let observed = interceptor.finish();
    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);

    assert!(out.status.success(), "stderr: {stderr}");
    assert!(!stderr.contains("dbvalet:"), "stderr: {stderr}");
    let login_name = printed(&stdout, "login");
    assert_eq!(
        observed,
        vec![
            ObservedQuery::CreateRoleScram,
            ObservedQuery::Rollback,
            ObservedQuery::CreateRolePlaintext,
            ObservedQuery::Commit,
        ]
    );
    assert_eq!(
        superuser_count(
            "SELECT count(*) FROM pg_roles WHERE rolname = $1",
            login_name
        ),
        0
    );
    assert!(!ledger_entry(&dir, "e2e-fb-writer", login_name).exists());
    assert_eq!(
        superuser_count(
            "SELECT count(*) FROM pg_tables
             WHERE schemaname = $1 AND tablename = 'made' AND tableowner = $1",
            "e2e_fb_writer_group"
        ),
        1
    );
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_non_matching_commit_error_is_not_retried_with_a_plaintext_password() {
    let interceptor = PgInterceptor::start(|sql, saw_scram_create| {
        if sql.contains("CREATE ROLE ") && sql.contains("SCRAM-SHA-256$") {
            *saw_scram_create = true;
            return None;
        }
        if sql.trim() == "COMMIT" && *saw_scram_create {
            *saw_scram_create = false;
            return Some(
                "ROLLBACK; DO $$ BEGIN RAISE EXCEPTION 'plaintext passwords are disabled' USING ERRCODE = 'XX000'; END $$;"
                    .to_owned(),
            );
        }
        None
    });
    let dir = project_through_interceptor("e2e-fb-noretry", interceptor.port(), None);

    let out = {
        let _sweeping = sweeping();
        output_within(run_as(&dir, "reader", "psql -Atc 'SELECT 1'"), RUN_LIMIT)
    };

    let observed = interceptor.finish();
    let stderr = text(&out.stderr);

    assert!(!out.status.success(), "expected failure, got: {out:?}");
    assert!(
        stderr.contains("plaintext passwords are disabled (SQLSTATE XX000)"),
        "stderr: {stderr}"
    );
    assert_eq!(
        observed
            .iter()
            .filter(|q| **q == ObservedQuery::CreateRoleScram)
            .count(),
        1,
        "observed: {observed:?}"
    );
    assert!(
        !observed.contains(&ObservedQuery::CreateRolePlaintext),
        "observed: {observed:?}"
    );
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_failing_plaintext_fallback_redacts_the_password_if_the_server_echoes_it() {
    let captured_password = Arc::new(Mutex::new(None::<String>));
    let capture_bg = Arc::clone(&captured_password);
    let interceptor = PgInterceptor::start(move |sql, saw_scram_create| {
        if let Some(rejection) = reject_scram_at_commit(sql, saw_scram_create) {
            return Some(rejection);
        }
        if sql.contains("CREATE ROLE ")
            && !sql.contains("SCRAM-SHA-256$")
            && let Some((_, rest)) = sql.split_once("PASSWORD '")
            && let Some((password, _)) = rest.split_once('\'')
        {
            *capture_bg.lock().unwrap() = Some(password.to_owned());
            return Some(format!(
                "DO $$ BEGIN RAISE EXCEPTION 'rejected literal {password}' USING ERRCODE = 'XX000'; END $$;"
            ));
        }
        None
    });
    let dir = project_through_interceptor("e2e-fb-redact", interceptor.port(), None);

    let out = {
        let _sweeping = sweeping();
        output_within(run_as(&dir, "reader", "psql -Atc 'SELECT 1'"), RUN_LIMIT)
    };

    let _observed = interceptor.finish();
    let stderr = text(&out.stderr);
    let leaked = captured_password
        .lock()
        .unwrap()
        .clone()
        .expect("plaintext fallback attempt should have been intercepted");

    assert!(!out.status.success(), "expected failure, got: {out:?}");
    assert_eq!(leaked.len(), 32);
    assert!(
        stderr.contains("rejected literal [REDACTED] (SQLSTATE XX000)"),
        "stderr: {stderr}"
    );
    assert!(
        !stderr.contains(&leaked),
        "stderr leaked password: {stderr}"
    );
}
