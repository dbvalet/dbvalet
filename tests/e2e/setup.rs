//! `dbvalet setup` walked on a terminal against real PostgreSQL and the OS keychain.
//!
//! Each test has its own admin and database, named like its alias.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use nix::sys::termios::{SetArg, cfmakeraw, tcgetattr, tcsetattr};

use crate::init::{GRANTS_SNAPSHOT, admin_sql, superuser_text_in};
use crate::support::{DBVALET, doctor, login, run_in, superuser_sql, text};

/// How long a wizard run may take from spawn to exit.
const SETUP_RUN_LIMIT: Duration = Duration::from_secs(60);
const ENTER: &[u8] = b"\r";
const ESCAPE: &[u8] = b"\x1b";
const UP_SPACE_ENTER: &[u8] = b"\x1b[A \r";

/// Creates the superuser login `name` with password `pw-<name>`, a database `name` it owns
/// holding a `billing` schema beside `public`, and an empty project directory.
fn admin_with_two_schemas(name: &str) -> PathBuf {
    superuser_sql(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"));
    superuser_sql(&format!(
        "DROP ROLE IF EXISTS {name};
         CREATE ROLE {name} LOGIN SUPERUSER PASSWORD 'pw-{name}';"
    ));
    superuser_sql(&format!("CREATE DATABASE {name} OWNER {name}"));
    admin_sql(
        name,
        "CREATE SCHEMA billing;
         CREATE TABLE billing.invoices (note text);
         INSERT INTO billing.invoices VALUES ('from billing');",
    );
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn url(name: &str) -> String {
    format!("postgresql://{name}:pw-{name}@localhost:5432/{name}\r")
}

fn reader_entry(name: &str) -> String {
    format!(
        "[databases.{name}]\n\
         max_ttl_minutes = 480\n\
         \n\
         [databases.{name}.roles]\n\
         reader = {{ member_of = \"dbvalet_reader\", read_only = true }}\n"
    )
}

/// What a wizard run on a terminal showed, and how it ended.
struct SetupRun {
    status: ExitStatus,
    terminal: String,
}

/// Runs `dbvalet setup <args>` in `dir` with stdin, stdout and stderr on one terminal. For each
/// step, waits until the terminal shows its text, then types its keys.
fn answer_setup(dir: &Path, args: &[&str], steps: &[(&str, &[u8])]) -> SetupRun {
    let deadline = Instant::now() + SETUP_RUN_LIMIT;
    let pty = nix::pty::openpty(None, None).unwrap();
    // Raw from the start, so the terminal itself never echoes what the test types.
    let mut termios = tcgetattr(&pty.slave).unwrap();
    cfmakeraw(&mut termios);
    tcsetattr(&pty.slave, SetArg::TCSANOW, &termios).unwrap();
    let terminal_stdout = pty.slave.try_clone().unwrap();
    let terminal_stderr = pty.slave.try_clone().unwrap();
    let mut cmd = Command::new(DBVALET);
    cmd.env_remove("NO_COLOR")
        .env("TERM", "xterm-256color")
        .env("XDG_STATE_HOME", dir.join("state"))
        .current_dir(dir)
        .args(["setup", "--allow-plaintext"])
        .args(args)
        .stdin(Stdio::from(pty.slave))
        .stdout(Stdio::from(terminal_stdout))
        .stderr(Stdio::from(terminal_stderr));
    let mut child = cmd.spawn().unwrap();
    // Only the child may hold the terminal's other end, so reading it ends when the run does.
    drop(cmd);

    let mut master = std::fs::File::from(pty.master);
    let mut reader = master.try_clone().unwrap();
    let (chunks, received) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1024];
        // Linux reports EIO, not EOF, once the last holder of the other end has gone.
        while let Ok(n @ 1..) = reader.read(&mut buf) {
            if chunks.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let mut shown = Vec::new();
    let mut seen_up_to = 0;
    for (text, keys) in steps {
        loop {
            let unseen = String::from_utf8_lossy(&shown[seen_up_to..]).into_owned();
            if let Some(at) = unseen.find(text) {
                seen_up_to += unseen[..at + text.len()].len();
                break;
            }
            match received.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(chunk) => shown.extend(chunk),
                Err(_) => kill_and_fail(&mut child, &shown, &format!("never showed {text:?}")),
            }
        }
        master.write_all(keys).unwrap();
    }
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            kill_and_fail(&mut child, &shown, "still running");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    while let Ok(chunk) = received.recv_timeout(deadline.saturating_duration_since(Instant::now()))
    {
        shown.extend(chunk);
    }
    SetupRun {
        status,
        terminal: String::from_utf8_lossy(&shown).into_owned(),
    }
}

fn kill_and_fail(child: &mut std::process::Child, shown: &[u8], why: &str) -> ! {
    let _ = child.kill();
    let _ = child.wait();
    panic!("{why}: {}", String::from_utf8_lossy(shown));
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn setup_on_a_fresh_database_stores_the_login_grants_both_schemas_and_creates_dbvalet_toml() {
    let name = "e2e_setup_walk";
    let dir = admin_with_two_schemas(name);

    let run = answer_setup(
        &dir,
        &[],
        &[
            ("Alias for this database", format!("{name}\r").as_bytes()),
            ("Admin connection string", url(name).as_bytes()),
            ("Schemas dbvalet_reader may read", UP_SPACE_ENTER),
        ],
    );
    let doctor = doctor(name);
    let read = run_in(&dir, &["psql", "-Atc", "SELECT note FROM billing.invoices"]);

    assert_eq!(run.status.code(), Some(0), "terminal: {}", run.terminal);
    assert!(!run.terminal.contains(&format!("pw-{name}")));
    assert!(
        run.terminal
            .contains("Ready. Start an agent with:\n  dbvalet run --allow-plaintext -- claude"),
        "terminal: {}",
        run.terminal
    );
    assert!(doctor.status.success(), "doctor: {}", text(&doctor.stdout));
    assert_eq!(
        std::fs::read_to_string(dir.join("dbvalet.toml")).unwrap(),
        reader_entry(name)
    );
    assert!(read.status.success(), "run: {}", text(&read.stderr));
    assert_eq!(text(&read.stdout), "from billing\n");
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn running_setup_again_and_reusing_the_stored_login_changes_nothing() {
    let name = "e2e_setup_reuse";
    let dir = admin_with_two_schemas(name);
    let first = answer_setup(
        &dir,
        &[name],
        &[
            ("Admin connection string", url(name).as_bytes()),
            ("Schemas dbvalet_reader may read", UP_SPACE_ENTER),
        ],
    );
    assert_eq!(first.status.code(), Some(0), "first: {}", first.terminal);
    assert!(!first.terminal.contains(&format!("pw-{name}")));
    let grants_before = superuser_text_in(name, GRANTS_SNAPSHOT);
    let toml_before = std::fs::read(dir.join("dbvalet.toml")).unwrap();

    let again = answer_setup(
        &dir,
        &[name],
        &[
            ("Replace it?", ENTER),
            ("Schemas dbvalet_reader may read", UP_SPACE_ENTER),
        ],
    );

    assert_eq!(again.status.code(), Some(0), "again: {}", again.terminal);
    assert!(
        !again.terminal.contains("Admin connection string"),
        "again: {}",
        again.terminal
    );
    assert!(
        again.terminal.contains("already lists `e2e_setup_reuse`"),
        "again: {}",
        again.terminal
    );
    assert_eq!(superuser_text_in(name, GRANTS_SNAPSHOT), grants_before);
    assert_eq!(
        std::fs::read(dir.join("dbvalet.toml")).unwrap(),
        toml_before
    );
    assert!(doctor(name).status.success());
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn escape_after_choosing_to_replace_the_stored_login_keeps_the_old_one() {
    let name = "e2e_setup_replace_escape";
    let dir = admin_with_two_schemas(name);
    let stored = login(name, url(name).trim_end());
    assert!(stored.status.success(), "login: {}", text(&stored.stderr));

    let run = answer_setup(
        &dir,
        &[name],
        &[("Replace it?", b"y"), ("Admin connection string", ESCAPE)],
    );

    assert_eq!(run.status.code(), Some(1), "terminal: {}", run.terminal);
    assert!(run.terminal.contains("setup cancelled"), "{}", run.terminal);
    let doctor = doctor(name);
    assert!(doctor.status.success(), "doctor: {}", text(&doctor.stdout));
    assert!(!dir.join("dbvalet.toml").exists());
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn setup_appends_its_entry_to_an_existing_dbvalet_toml_after_a_yes_and_keeps_its_comments() {
    let name = "e2e_setup_append";
    let dir = admin_with_two_schemas(name);
    let existing = "# Databases this repo uses.\n\
                    [databases.other.roles] # staging\n\
                    reader = { member_of = \"dbvalet_reader\", read_only = true }\n";
    std::fs::write(dir.join("dbvalet.toml"), existing).unwrap();

    let run = answer_setup(
        &dir,
        &[name],
        &[
            ("Admin connection string", url(name).as_bytes()),
            ("Schemas dbvalet_reader may read", ENTER),
            ("Append it to", ENTER),
        ],
    );

    assert_eq!(run.status.code(), Some(0), "terminal: {}", run.terminal);
    assert!(!run.terminal.contains(&format!("pw-{name}")));
    assert!(
        run.terminal
            .contains("dbvalet run --db e2e_setup_append --allow-plaintext -- claude"),
        "terminal: {}",
        run.terminal
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("dbvalet.toml")).unwrap(),
        format!("{existing}\n{}", reader_entry(name))
    );
}
