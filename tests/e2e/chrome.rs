//! `dbvalet run`'s start frame and receipt: on a terminal's stderr only, never on stdout.

use std::io::Read;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};

use crate::support::{
    DBVALET, SUPERUSER_URL, project_with_reader, run_in, superuser_sql, sweeping, text,
};

/// Runs `dbvalet <args>` in `dir` with stdin and stderr on a terminal and stdout on a pipe.
/// Returns the exit status, stdout's bytes, and what the terminal showed.
fn run_on_terminal(
    dir: &Path,
    args: &[&str],
    envs: &[(&str, &str)],
) -> (ExitStatus, Vec<u8>, String) {
    let _sweeping = sweeping();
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
    let mut stdout = Vec::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut stdout)
        .unwrap();
    let mut shown = Vec::new();
    // Linux reports EIO, not EOF, once the last holder of the other end has gone.
    let _ = std::fs::File::from(pty.master).read_to_end(&mut shown);
    let status = child.wait().unwrap();
    (status, stdout, String::from_utf8_lossy(&shown).into_owned())
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_piped_run_writes_only_the_childs_output_and_nothing_to_stderr() {
    let dir = project_with_reader("e2e-chrome-piped");

    let output = run_in(&dir, &["psql", "-AtX", "-c", "SELECT 1"]);

    assert!(output.status.success(), "stderr: {}", text(&output.stderr));
    assert_eq!(output.stdout, b"1\n");
    assert_eq!(output.stderr, b"");
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn on_a_terminal_the_frame_and_receipt_go_to_stderr_around_the_childs_output() {
    let dir = project_with_reader("e2e-chrome-plain");

    let (status, stdout, shown) = run_on_terminal(
        &dir,
        &[
            "run",
            "--allow-plaintext",
            "--",
            "sh",
            "-c",
            "echo child-start >&2; psql -AtX -c 'SELECT 1'; echo child-end >&2",
        ],
        &[("NO_COLOR", "1")],
    );

    assert!(status.success(), "terminal: {shown}");
    assert_eq!(stdout, b"1\n");
    assert!(!shown.contains('\x1b'), "terminal: {shown:?}");
    let (before, rest) = shown.split_once("child-start\r\n").unwrap();
    let (during, after) = rest.split_once("child-end\r\n").unwrap();
    assert!(
        before.starts_with("╭ dbvalet  e2e-chrome-plain · reader (read-only) · 127.0.0.1:"),
        "terminal: {shown:?}"
    );
    assert!(
        before.ends_with(" · ttl 15m (max 8h)\r\n"),
        "terminal: {shown:?}"
    );
    assert_eq!(during, "");
    assert!(
        after.starts_with("╰ dbvalet  dropped dbvalet_"),
        "terminal: {shown:?}"
    );
    assert!(after.contains(" · 1 query · "), "terminal: {shown:?}");
    assert!(after.contains("  (dbvalet log "), "terminal: {shown:?}");
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn on_a_terminal_the_frame_and_receipt_are_styled_unless_color_is_never() {
    let dir = project_with_reader("e2e-chrome-styled");
    let args = [
        "run",
        "--allow-plaintext",
        "--",
        "psql",
        "-AtX",
        "-c",
        "SELECT 1",
    ];

    let (styled_status, styled_stdout, styled) = run_on_terminal(&dir, &args, &[]);
    let (never_status, never_stdout, never) =
        run_on_terminal(&dir, &[&["--color=never"], &args[..]].concat(), &[]);

    assert!(styled_status.success(), "terminal: {styled}");
    assert_eq!(styled_stdout, b"1\n");
    assert!(styled.contains('\x1b'), "terminal: {styled:?}");
    assert!(styled.contains("dropped"), "terminal: {styled:?}");
    assert!(never_status.success(), "terminal: {never}");
    assert_eq!(never_stdout, b"1\n");
    assert!(!never.contains('\x1b'), "terminal: {never:?}");
    assert!(
        never.starts_with("╭ dbvalet  e2e-chrome-styled"),
        "terminal: {never:?}"
    );
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn quiet_on_a_terminal_prints_neither_the_frame_nor_the_receipt() {
    let dir = project_with_reader("e2e-chrome-quiet");

    let (status, stdout, shown) = run_on_terminal(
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

    assert!(status.success(), "terminal: {shown}");
    assert_eq!(stdout, b"1\n");
    assert_eq!(shown, "");
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn quiet_on_a_terminal_still_prints_a_failed_teardown_and_no_receipt() {
    let dir = project_with_reader("e2e-chrome-quiet-fail");
    superuser_sql("DROP DATABASE IF EXISTS e2e_chrome_owned;");

    // A database the login owns makes DROP ROLE fail at teardown.
    let (status, stdout, shown) = run_on_terminal(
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
                 -c \"CREATE DATABASE e2e_chrome_owned OWNER \\\"$PGUSER\\\"\""
            ),
        ],
        &[],
    );
    let stdout = text(&stdout);
    let login = stdout.trim().strip_prefix("login=").unwrap();
    // DROP DATABASE can't share a batch, which runs as one transaction.
    superuser_sql("DROP DATABASE e2e_chrome_owned;");
    superuser_sql(&format!("DROP ROLE IF EXISTS \"{login}\";"));

    assert!(status.success(), "terminal: {shown}");
    assert!(shown.contains("dbvalet: "), "terminal: {shown:?}");
    assert!(!shown.contains('╭'), "terminal: {shown:?}");
    assert!(!shown.contains('╰'), "terminal: {shown:?}");
}
