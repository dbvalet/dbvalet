//! Plaintext password fallback when a server's control plane rejects pre-hashed SCRAM verifiers
//! in `CREATE ROLE`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bytes::BytesMut;
use postgres_protocol::message::frontend;

use crate::support::{
    DBVALET, SUPERUSER_URL, create_reader_group, ledger_entry, login, output_within, passwords_of,
    printed, runtime, superuser_count, superuser_sql, sweeping, text,
};

const RUN_LIMIT: Duration = Duration::from_secs(60);
const SSL_REQUEST_CODE: u32 = 80_877_103;
const GSSENC_REQUEST_CODE: u32 = 80_877_104;
const CANCEL_REQUEST_CODE: u32 = 80_877_102;

const NEON_REJECTION_SQL: &str = r#"DO $$ BEGIN RAISE EXCEPTION 'Received HTTP code 400 from control plane: {"request_id":"e2e-req","error":"Neon only supports being given plaintext passwords"}' USING ERRCODE = 'XX000'; END $$;"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObservedQuery {
    Savepoint,
    CreateRoleScram,
    CreateRolePlaintext,
    RollbackToSavepoint,
    ReleaseSavepoint,
    Commit,
}

type QueryRewrite = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// Transparent PostgreSQL v3 wire proxy in front of `localhost:5432` that records `CREATE ROLE`
/// transaction steps and can replace matching simple queries with real server errors.
struct PgInterceptor {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    observed: Arc<Mutex<Vec<ObservedQuery>>>,
    accept_thread: Option<JoinHandle<Vec<JoinHandle<()>>>>,
}

impl PgInterceptor {
    fn start(rewrite: impl Fn(&str) -> Option<String> + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let observed = Arc::new(Mutex::new(Vec::new()));
        let rewrite: QueryRewrite = Arc::new(rewrite);

        let stop_bg = Arc::clone(&stop);
        let observed_bg = Arc::clone(&observed);
        let accept_thread = thread::spawn(move || {
            let mut workers = Vec::new();
            for incoming in listener.incoming() {
                if stop_bg.load(Ordering::Acquire) {
                    break;
                }
                let Ok(client) = incoming else {
                    break;
                };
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
            if let Some(replacement) = rewrite(sql) {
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
    if trimmed.starts_with("SAVEPOINT ") {
        Some(ObservedQuery::Savepoint)
    } else if trimmed.contains("CREATE ROLE ") && trimmed.contains("SCRAM-SHA-256$") {
        Some(ObservedQuery::CreateRoleScram)
    } else if trimmed.contains("CREATE ROLE ") {
        Some(ObservedQuery::CreateRolePlaintext)
    } else if trimmed.starts_with("ROLLBACK TO ") {
        Some(ObservedQuery::RollbackToSavepoint)
    } else if trimmed.starts_with("RELEASE ") {
        Some(ObservedQuery::ReleaseSavepoint)
    } else if trimmed == "COMMIT" {
        Some(ObservedQuery::Commit)
    } else {
        None
    }
}

fn reject_scram_create_role(sql: &str) -> Option<String> {
    (sql.contains("CREATE ROLE ") && sql.contains("SCRAM-SHA-256$"))
        .then(|| NEON_REJECTION_SQL.to_owned())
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

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_run_falls_back_to_a_plaintext_password_when_the_server_rejects_a_scram_verifier() {
    let interceptor = PgInterceptor::start(reject_scram_create_role);
    let dir = project_through_interceptor("e2e-fb-reader", interceptor.port(), None);
    superuser_sql(
        "DROP TABLE IF EXISTS e2e_fb_notes;
         CREATE TABLE e2e_fb_notes (note text);
         INSERT INTO e2e_fb_notes VALUES ('read after fallback');
         GRANT SELECT ON e2e_fb_notes TO dbvalet_reader;",
    );

    let (output, login_name) = {
        let _sweeping = sweeping();
        let mut child = run_as(
            &dir,
            "reader",
            "set -e; \
             echo \"login=$PGUSER\"; \
             printf 'note='; psql -v ON_ERROR_STOP=1 -Atc 'SELECT note FROM e2e_fb_notes'; \
             printf 'member='; psql -v ON_ERROR_STOP=1 -Atc \"SELECT pg_has_role(current_user, 'dbvalet_reader', 'USAGE')\"; \
             printf 'has_expiry='; psql -v ON_ERROR_STOP=1 -Atc 'SELECT rolvaliduntil > now() FROM pg_roles WHERE rolname = current_user'; \
             printf 'ro='; psql -v ON_ERROR_STOP=1 -Atc 'SHOW default_transaction_read_only'; \
             printf 'write_err='; psql -c 'CREATE TABLE e2e_fb_refused (id int)' 2>&1 || true; \
             echo READY; read line",
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut seen = String::new();
        while !seen.ends_with("READY\n") {
            if stdout.read_line(&mut seen).unwrap() == 0 {
                let mut err = String::new();
                child
                    .stderr
                    .take()
                    .unwrap()
                    .read_to_string(&mut err)
                    .unwrap();
                panic!("child exited before READY; stdout: {seen}; stderr: {err}");
            }
        }
        let login_name = printed(&seen, "login").to_owned();

        // While the login is live, copy its SCRAM verifier into a witness role so we can prove
        // PostgreSQL hashed the plaintext password to SCRAM and nothing leaked it.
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
        let mut rest = String::new();
        stdout.read_to_string(&mut rest).unwrap();
        let mut output = child.wait_with_output().unwrap();
        output.stdout = format!("{seen}{rest}").into_bytes();
        (output, login_name)
    };

    let observed = interceptor.finish();
    let stdout = text(&output.stdout);
    let stderr = text(&output.stderr);

    assert!(output.status.success(), "stderr: {stderr}");
    assert_eq!(stderr, "");
    assert_eq!(printed(&stdout, "note"), "read after fallback");
    assert_eq!(printed(&stdout, "member"), "t");
    assert_eq!(printed(&stdout, "has_expiry"), "t");
    assert_eq!(printed(&stdout, "ro"), "on");
    assert!(
        printed(&stdout, "write_err")
            .contains("cannot execute CREATE TABLE in a read-only transaction"),
        "stdout: {stdout}"
    );
    assert_eq!(
        observed,
        vec![
            ObservedQuery::Savepoint,
            ObservedQuery::CreateRoleScram,
            ObservedQuery::RollbackToSavepoint,
            ObservedQuery::ReleaseSavepoint,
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
fn a_write_run_falls_back_to_a_plaintext_password_and_hands_over_its_table_on_teardown() {
    let interceptor = PgInterceptor::start(reject_scram_create_role);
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
    let login_name = printed(&stdout, "login");
    assert_eq!(
        observed,
        vec![
            ObservedQuery::Savepoint,
            ObservedQuery::CreateRoleScram,
            ObservedQuery::RollbackToSavepoint,
            ObservedQuery::ReleaseSavepoint,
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
fn a_non_matching_create_role_error_is_not_retried_with_a_plaintext_password() {
    let interceptor = PgInterceptor::start(|sql| {
        (sql.contains("CREATE ROLE ") && sql.contains("SCRAM-SHA-256$")).then(|| {
            "DO $$ BEGIN RAISE EXCEPTION 'unrelated control plane failure' USING ERRCODE = 'XX000'; END $$;"
                .to_owned()
        })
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
        stderr.contains("unrelated control plane failure (SQLSTATE XX000)"),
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
    assert!(
        !observed.contains(&ObservedQuery::Commit),
        "observed: {observed:?}"
    );
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_failing_plaintext_fallback_redacts_the_password_if_the_server_echoes_it() {
    let captured_password = Arc::new(Mutex::new(None::<String>));
    let capture_bg = Arc::clone(&captured_password);
    let interceptor = PgInterceptor::start(move |sql| {
        if sql.contains("CREATE ROLE ") && sql.contains("SCRAM-SHA-256$") {
            return Some(NEON_REJECTION_SQL.to_owned());
        }
        if sql.contains("CREATE ROLE ")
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
