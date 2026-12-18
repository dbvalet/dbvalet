//! `dbvalet run`'s start frame and receipt: on a terminal's stderr only, never on stdout.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::support::{
    DBVALET, SUPERUSER_URL, gc_command, ledger_entry, printed, project_with_reader, run_in,
    superuser_count, superuser_sql, sweeping, sweeping_alone, text,
};

/// How long a run on a terminal may take before the test kills it and fails.
const TERMINAL_RUN_LIMIT: Duration = Duration::from_secs(45);

/// What a run on a terminal left behind.
struct TerminalRun {
    status: ExitStatus,
    stdout: Vec<u8>,
    terminal: String,
}

/// Runs `dbvalet <args>` in `dir`, with `envs`, stdin and stderr on a terminal and stdout on a
/// pipe. The caller holds the sweep lock the run needs.
fn run_on_terminal(dir: &Path, args: &[&str], envs: &[(&str, &str)]) -> TerminalRun {
    let deadline = Instant::now() + TERMINAL_RUN_LIMIT;
    let pty = nix::pty::openpty(None, None).unwrap();
    let terminal_stderr = pty.slave.try_clone().unwrap();
    let mut run = Command::new(DBVALET);
    run.current_dir(dir)
        .env("XDG_STATE_HOME", dir.join("state"))
        .env_remove("NO_COLOR")
        .env_remove("CLICOLOR_FORCE")
        .env("TERM", "xterm-256color")
        .envs(envs.iter().copied())
        .args(args)
        .stdin(Stdio::from(pty.slave))
        .stdout(Stdio::piped())
        .stderr(Stdio::from(terminal_stderr));
    let mut child = run.spawn().unwrap();
    // Only the child may hold the terminal's other end, so reading it ends when the run does.
    drop(run);
    // Both are read while the run goes on, so neither can fill up and stall it.
    let stdout = read_in_background(child.stdout.take().unwrap());
    let terminal = read_in_background(std::fs::File::from(pty.master));
    let status = wait_until(&mut child, deadline);
    let collect = |bytes: mpsc::Receiver<Vec<u8>>| {
        bytes
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("the run's output stayed open after it exited")
    };
    TerminalRun {
        status,
        stdout: collect(stdout),
        terminal: String::from_utf8_lossy(&collect(terminal)).into_owned(),
    }
}

fn read_in_background(mut from: impl Read + Send + 'static) -> mpsc::Receiver<Vec<u8>> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        // Linux reports EIO, not EOF, once the last holder of a terminal's other end has gone.
        let _ = from.read_to_end(&mut bytes);
        let _ = sender.send(bytes);
    });
    receiver
}

fn wait_until(child: &mut Child, deadline: Instant) -> ExitStatus {
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("still running after {TERMINAL_RUN_LIMIT:?}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// `text` without PostgreSQL 19's login-time warning that the temporary login's password
/// expires soon, which psql prints for every run. Any other text stays.
fn without_expiry_warning(text: &str) -> String {
    const WARNING: &str = "WARNING:  role password will expire soon";
    let mut kept = String::new();
    let mut lines = text.split_inclusive('\n').peekable();
    while let Some(line) = lines.next() {
        let is_warning = line.trim_end_matches(['\r', '\n']) == WARNING;
        let detail_follows = lines.peek().is_some_and(|next| {
            let next = next.trim_end_matches(['\r', '\n']);
            next.starts_with("DETAIL:  The password for role \"dbvalet_")
                && next.ends_with(" minutes.")
        });
        if is_warning && detail_follows {
            lines.next();
        } else {
            kept.push_str(line);
        }
    }
    kept
}

#[test]
fn only_the_password_expiry_warning_and_its_detail_are_left_out() {
    assert_eq!(
        without_expiry_warning(
            "WARNING:  role password will expire soon\r\n\
             DETAIL:  The password for role \"dbvalet_aaaaaaaaaaaaaaaa\" will expire in 14 minutes.\r\n\
             child-end\r\n"
        ),
        "child-end\r\n"
    );
    assert_eq!(
        without_expiry_warning("WARNING:  role password will expire soon\nsomething else\n"),
        "WARNING:  role password will expire soon\nsomething else\n"
    );
}

/// A child that marks on stderr when it starts and ends, around one query.
const MARKED_CHILD: [&str; 3] = [
    "sh",
    "-c",
    "echo child-start >&2; psql -AtX -c 'SELECT 1'; echo child-end >&2",
];

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_piped_run_writes_only_the_childs_output_and_nothing_to_stderr() {
    let dir = project_with_reader("e2e-chrome-piped");

    let output = run_in(&dir, &["psql", "-AtX", "-c", "SELECT 1"]);

    assert!(output.status.success(), "stderr: {}", text(&output.stderr));
    assert_eq!(output.stdout, b"1\n");
    assert_eq!(without_expiry_warning(&text(&output.stderr)), "");
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_run_log_header_records_dbvalets_pid_and_the_port_the_child_was_given() {
    let dir = project_with_reader("e2e-chrome-pid-port");

    let output = run_in(
        &dir,
        &[
            "sh",
            "-c",
            "echo \"login=$PGUSER\"; echo \"port=$PGPORT\"; echo \"parent=$PPID\"",
        ],
    );
    let stdout = text(&output.stdout);
    let run_id = printed(&stdout, "login").strip_prefix("dbvalet_").unwrap();
    let log = Command::new(DBVALET)
        .env("XDG_STATE_HOME", dir.join("state"))
        .args(["log", run_id])
        .output()
        .unwrap();

    assert!(output.status.success(), "stderr: {}", text(&output.stderr));
    assert!(
        text(&log.stdout).contains(&format!(
            "pid: {}\nproxy_port: {}\n",
            printed(&stdout, "parent"),
            printed(&stdout, "port")
        )),
        "log: {}",
        text(&log.stdout)
    );
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn on_a_terminal_the_frame_and_receipt_go_to_stderr_around_the_childs_output() {
    let dir = project_with_reader("e2e-chrome-plain");

    let _sweeping = sweeping();
    let run = run_on_terminal(
        &dir,
        &[&["run", "--allow-plaintext", "--"], &MARKED_CHILD[..]].concat(),
        &[("NO_COLOR", "1")],
    );

    let shown = &run.terminal;
    assert!(run.status.success(), "terminal: {shown}");
    assert_eq!(run.stdout, b"1\n");
    assert!(!shown.contains('\x1b'), "terminal: {shown:?}");
    let (before, rest) = shown.split_once("child-start\r\n").unwrap();
    let (during, after) = rest.split_once("child-end\r\n").unwrap();
    // A terminal without a size reads as 79 columns, too narrow for the proxy and the ttl.
    assert!(
        before.ends_with("╭ dbvalet  e2e-chrome-plain · reader · read-only default · 8h max\r\n"),
        "terminal: {shown:?}"
    );
    assert_eq!(without_expiry_warning(during), "");
    assert!(
        after.starts_with("╰ dbvalet  Login dropped · 1 query · "),
        "terminal: {shown:?}"
    );
    assert!(after.contains("\r\n  dbvalet log "), "terminal: {shown:?}");
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn on_a_terminal_a_styled_run_draws_nothing_while_the_child_runs() {
    let dir = project_with_reader("e2e-chrome-styled");

    let _sweeping = sweeping();
    let run = run_on_terminal(
        &dir,
        &[&["run", "--allow-plaintext", "--"], &MARKED_CHILD[..]].concat(),
        &[],
    );

    let shown = &run.terminal;
    assert!(run.status.success(), "terminal: {shown}");
    assert_eq!(run.stdout, b"1\n");
    let (before, rest) = shown.split_once("child-start\r\n").unwrap();
    let (during, after) = rest.split_once("child-end\r\n").unwrap();
    assert!(before.contains('\x1b'), "terminal: {shown:?}");
    assert!(before.contains("dbvalet"), "terminal: {shown:?}");
    assert_eq!(without_expiry_warning(during), "");
    assert!(after.contains("Login dropped"), "terminal: {shown:?}");
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn on_a_terminal_color_never_gives_a_plain_frame_and_receipt() {
    let dir = project_with_reader("e2e-chrome-never");

    let _sweeping = sweeping();
    let run = run_on_terminal(
        &dir,
        &[
            "--color=never",
            "run",
            "--allow-plaintext",
            "--",
            "psql",
            "-AtX",
            "-c",
            "SELECT 1",
        ],
        &[],
    );

    let shown = &run.terminal;
    assert!(run.status.success(), "terminal: {shown}");
    assert_eq!(run.stdout, b"1\n");
    assert!(!shown.contains('\x1b'), "terminal: {shown:?}");
    assert!(
        shown.starts_with("╭ dbvalet  e2e-chrome-never"),
        "terminal: {shown:?}"
    );
    assert!(
        shown.contains("╰ dbvalet  Login dropped"),
        "terminal: {shown:?}"
    );
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn on_a_terminal_a_run_without_a_sql_log_leaves_the_count_out_of_the_receipt() {
    let dir = project_with_reader("e2e-chrome-no-sql-log");

    let _sweeping = sweeping();
    let run = run_on_terminal(
        &dir,
        &[
            "run",
            "--no-sql-log",
            "--allow-plaintext",
            "--",
            "psql",
            "-AtX",
            "-c",
            "SELECT 1",
        ],
        &[("NO_COLOR", "1")],
    );

    let shown = &run.terminal;
    assert!(run.status.success(), "terminal: {shown}");
    let (_, receipt) = shown.split_once("╰ dbvalet  Login dropped").unwrap();
    assert!(!receipt.contains("quer"), "terminal: {shown:?}");
    assert!(
        receipt.contains("\r\n  dbvalet log "),
        "terminal: {shown:?}"
    );
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn quiet_on_a_terminal_prints_neither_the_frame_nor_the_receipt() {
    let dir = project_with_reader("e2e-chrome-quiet");

    let _sweeping = sweeping();
    let run = run_on_terminal(
        &dir,
        &[
            "run",
            "-q",
            "--allow-plaintext",
            "--",
            "psql",
            "-AtX",
            "-c",
            "SELECT 1",
        ],
        &[],
    );

    assert!(run.status.success(), "terminal: {}", run.terminal);
    assert_eq!(run.stdout, b"1\n");
    assert_eq!(without_expiry_warning(&run.terminal), "");
}

/// A child that prints its login, makes it own `database` so its DROP ROLE fails at teardown,
/// and exits 7.
fn child_owning_a_database(database: &str) -> String {
    format!(
        "echo login=$PGUSER; psql '{SUPERUSER_URL}' -qAtX \
         -c \"CREATE DATABASE {database} OWNER \\\"$PGUSER\\\"\"; exit 7"
    )
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn quiet_on_a_terminal_still_prints_a_failed_drop_and_no_receipt() {
    let dir = project_with_reader("e2e-chrome-quiet-fail");
    superuser_sql("DROP DATABASE IF EXISTS e2e_chrome_owned_quiet;");

    let _sweeping = sweeping();
    let run = run_on_terminal(
        &dir,
        &[
            "run",
            "--quiet",
            "--allow-plaintext",
            "--",
            "sh",
            "-c",
            &child_owning_a_database("e2e_chrome_owned_quiet"),
        ],
        &[],
    );
    let stdout = text(&run.stdout);
    let login = printed(&stdout, "login");
    let logins_left = superuser_count("SELECT count(*) FROM pg_roles WHERE rolname = $1", login);
    // DROP DATABASE can't share a batch, which runs as one transaction.
    superuser_sql("DROP DATABASE e2e_chrome_owned_quiet;");
    superuser_sql(&format!("DROP ROLE \"{login}\";"));

    let shown = &run.terminal;
    assert_eq!(run.status.code(), Some(7), "terminal: {shown}");
    assert_eq!(logins_left, 1);
    assert!(
        shown.contains(&format!(
            "dbvalet: couldn't drop the temporary login `{login}`"
        )),
        "terminal: {shown:?}"
    );
    assert!(
        shown.contains("run `dbvalet gc --allow-plaintext` to retry the cleanup"),
        "terminal: {shown:?}"
    );
    assert!(!shown.contains('╭'), "terminal: {shown:?}");
    assert!(!shown.contains('╰'), "terminal: {shown:?}");
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn on_a_terminal_a_failed_drop_gets_the_frame_and_its_error_but_no_receipt() {
    let dir = project_with_reader("e2e-chrome-loud-fail");
    superuser_sql("DROP DATABASE IF EXISTS e2e_chrome_owned_loud;");

    let _sweeping = sweeping();
    let run = run_on_terminal(
        &dir,
        &[
            "run",
            "--allow-plaintext",
            "--",
            "sh",
            "-c",
            &child_owning_a_database("e2e_chrome_owned_loud"),
        ],
        &[("NO_COLOR", "1")],
    );
    let stdout = text(&run.stdout);
    let login = printed(&stdout, "login");
    let logins_left = superuser_count("SELECT count(*) FROM pg_roles WHERE rolname = $1", login);
    superuser_sql("DROP DATABASE e2e_chrome_owned_loud;");
    superuser_sql(&format!("DROP ROLE \"{login}\";"));

    let shown = &run.terminal;
    assert_eq!(run.status.code(), Some(7), "terminal: {shown}");
    assert_eq!(logins_left, 1);
    assert!(
        shown.starts_with("╭ dbvalet  e2e-chrome-loud-fail"),
        "terminal: {shown:?}"
    );
    assert!(
        shown.contains(&format!(
            "dbvalet: couldn't drop the temporary login `{login}`"
        )),
        "terminal: {shown:?}"
    );
    assert!(
        shown.contains("dbvalet: run `dbvalet gc --allow-plaintext` to retry the cleanup"),
        "terminal: {shown:?}"
    );
    assert!(!shown.contains('╰'), "terminal: {shown:?}");
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn on_a_terminal_a_login_someone_else_dropped_gets_no_receipt() {
    let dir = project_with_reader("e2e-chrome-dropped-elsewhere");

    // Over its own superuser connection the child drops the run's login, as another machine's
    // sweep or an admin could.
    let _sweeping = sweeping();
    let run = run_on_terminal(
        &dir,
        &[
            "run",
            "--allow-plaintext",
            "--",
            "sh",
            "-c",
            &format!("psql '{SUPERUSER_URL}' -qAtX -c \"DROP ROLE \\\"$PGUSER\\\"\""),
        ],
        &[("NO_COLOR", "1")],
    );

    let shown = &run.terminal;
    assert!(run.status.success(), "terminal: {shown}");
    assert!(
        shown.starts_with("╭ dbvalet  e2e-chrome-dropped-elsewhere"),
        "terminal: {shown:?}"
    );
    assert!(!shown.contains("dbvalet: "), "terminal: {shown:?}");
    assert!(!shown.contains('╰'), "terminal: {shown:?}");
}

/// Like [`project_with_reader`], with `max_ttl_minutes` set for `alias`.
fn project_with_reader_and_max_ttl(alias: &str, max_ttl_minutes: u32) -> PathBuf {
    let dir = project_with_reader(alias);
    std::fs::write(
        dir.join("dbvalet.toml"),
        format!(
            "[databases.{alias}]\n\
             max_ttl_minutes = {max_ttl_minutes}\n\
             [databases.{alias}.roles]\n\
             reader = {{ member_of = \"dbvalet_reader\", read_only = true }}\n"
        ),
    )
    .unwrap();
    dir
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn on_a_terminal_a_run_that_reached_max_ttl_gets_its_notice_and_no_receipt() {
    // At max_ttl the login's VALID UNTIL passes before its own teardown drops it, so no other
    // test's sweep may run meanwhile.
    let _alone = sweeping_alone();
    // 20 lease minutes of 400 ms: max_ttl ends the child's query 8 s after the start.
    let dir = project_with_reader_and_max_ttl("e2e-chrome-max-ttl", 20);

    let run = run_on_terminal(
        &dir,
        &[
            "run",
            "--allow-plaintext",
            "--",
            "sh",
            "-c",
            "psql -AtX -c 'SELECT pg_sleep(60)'; exit 0",
        ],
        &[("NO_COLOR", "1"), ("DBVALET_TEST_MINUTE_MS", "400")],
    );

    let shown = &run.terminal;
    assert!(run.status.success(), "terminal: {shown}");
    assert!(
        shown.starts_with("╭ dbvalet  e2e-chrome-max-ttl"),
        "terminal: {shown:?}"
    );
    assert!(
        shown.contains("dbvalet: `e2e-chrome-max-ttl` reached its max_ttl of 20 minutes"),
        "terminal: {shown:?}"
    );
    assert!(!shown.contains('╰'), "terminal: {shown:?}");
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn quiet_a_login_max_ttl_couldnt_drop_gets_one_retry_command_that_works_once_unblocked() {
    // The undroppable login stays past its VALID UNTIL, so no other test's sweep may run.
    let _alone = sweeping_alone();
    // 20 lease minutes of 400 ms: max_ttl ends the child's query 8 s after the start.
    let dir = project_with_reader_and_max_ttl("e2e-chrome-max-ttl-fail", 20);
    superuser_sql("DROP DATABASE IF EXISTS e2e_chrome_owned_max_ttl;");

    // The login owns a database, so max_ttl's DROP ROLE fails while the child still runs.
    let run = run_on_terminal(
        &dir,
        &[
            "run",
            "--quiet",
            "--allow-plaintext",
            "--",
            "sh",
            "-c",
            &format!(
                "echo login=$PGUSER; psql '{SUPERUSER_URL}' -qAtX \
                 -c \"CREATE DATABASE e2e_chrome_owned_max_ttl OWNER \\\"$PGUSER\\\"\"; \
                 psql -AtX -c 'SELECT pg_sleep(60)'; exit 7"
            ),
        ],
        &[("DBVALET_TEST_MINUTE_MS", "400")],
    );
    let stdout = text(&run.stdout);
    let login = printed(&stdout, "login");
    let logins_left = superuser_count("SELECT count(*) FROM pg_roles WHERE rolname = $1", login);
    let ledger = ledger_entry(&dir, "e2e-chrome-max-ttl-fail", login);
    let recorded_before_gc = ledger.exists();
    superuser_sql("DROP DATABASE e2e_chrome_owned_max_ttl;");
    let gc = gc_command(&dir).output().unwrap();
    let logins_after_gc =
        superuser_count("SELECT count(*) FROM pg_roles WHERE rolname = $1", login);

    let shown = &run.terminal;
    assert_eq!(run.status.code(), Some(7), "terminal: {shown}");
    assert_eq!(logins_left, 1);
    assert!(
        shown.contains("dbvalet: `e2e-chrome-max-ttl-fail` reached its max_ttl of 20 minutes"),
        "terminal: {shown:?}"
    );
    assert!(
        shown.contains(&format!(
            "dbvalet: couldn't drop the temporary login `{login}`"
        )),
        "terminal: {shown:?}"
    );
    assert_eq!(
        shown
            .matches("dbvalet: run `dbvalet gc --allow-plaintext` to retry the cleanup")
            .count(),
        1,
        "terminal: {shown:?}"
    );
    assert!(!shown.contains('╭'), "terminal: {shown:?}");
    assert!(!shown.contains('╰'), "terminal: {shown:?}");
    assert!(gc.status.success(), "gc stderr: {}", text(&gc.stderr));
    assert_eq!(logins_after_gc, 0);
    assert!(recorded_before_gc, "failed teardown lost its ledger entry");
    assert!(!ledger.exists());
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn the_receipt_opens_the_same_run_after_a_newer_run_becomes_last() {
    let dir = project_with_reader("e2e-chrome-log-last");

    let _sweeping = sweeping();
    let run = run_on_terminal(
        &dir,
        &[
            "run",
            "--allow-plaintext",
            "--",
            "psql",
            "-AtX",
            "-c",
            "SELECT 1",
            "-c",
            "SELECT 2",
        ],
        &[("NO_COLOR", "1")],
    );
    let log = |id: &str| -> serde_json::Value {
        let output = Command::new(DBVALET)
            .current_dir(&dir)
            .env("XDG_STATE_HOME", dir.join("state"))
            .args(["log", id, "--json"])
            .output()
            .unwrap();
        assert!(output.status.success(), "log: {}", text(&output.stderr));
        serde_json::from_slice(&output.stdout).unwrap()
    };
    let shown = &run.terminal;
    assert!(run.status.success(), "terminal: {shown}");
    let (_, receipt) = shown.split_once("╰ dbvalet  Login dropped · ").unwrap();
    assert!(receipt.starts_with("2 queries · "), "terminal: {shown:?}");
    let (_, run_id) = receipt.split_once("\r\n  dbvalet log ").unwrap();
    let (run_id, _) = run_id.split_once("\r\n").unwrap();
    let last = log("--last");
    assert_eq!(last["run_id"], run_id);
    assert_eq!(last["queries"], 2);
    assert_eq!(last["statements"][1]["sql"], "SELECT 2");

    let newer = run_on_terminal(
        &dir,
        &["run", "--allow-plaintext", "--", "true"],
        &[("NO_COLOR", "1")],
    );
    assert!(newer.status.success(), "terminal: {}", newer.terminal);
    let newest = log("--last");
    assert_ne!(newest["run_id"], run_id);
    assert_eq!(newest["queries"], 0);
    assert_eq!(log(run_id), last);
}
