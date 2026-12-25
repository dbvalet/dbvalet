//! `dbvalet setup` walked on a terminal against real PostgreSQL and the OS keychain.
//!
//! Each test has its own admin and database, named like its alias.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use nix::sys::termios::{
    LocalFlags, SetArg, SpecialCharacterIndices, cfmakeraw, tcgetattr, tcsetattr,
};

use crate::init::{
    GRANTS_SNAPSHOT, admin_sql, createrole_admin_with_own_database, superuser_text_in,
};
use crate::support::{DBVALET, doctor, login, run_in, superuser_sql, text};

/// How long a wizard run may take from spawn to exit.
const SETUP_RUN_LIMIT: Duration = Duration::from_secs(60);
pub(crate) const ENTER: &[u8] = b"\r";
pub(crate) const ESCAPE: &[u8] = b"\x1b";
pub(crate) const UP_SPACE_ENTER: &[u8] = b"\x1b[A \r";
pub(crate) const REPLACE_QUESTION: &str = "Type `replace` to replace it";
/// How long a step with no text to wait for pauses, as a person would between keys.
const KEY_GAP: Duration = Duration::from_millis(50);

/// Creates the superuser login `name` with password `pw-<name>`, a database `name` it owns
/// holding a `billing` schema beside `public`, and an empty project directory.
pub(crate) fn admin_with_two_schemas(name: &str) -> PathBuf {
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

pub(crate) fn url(name: &str) -> String {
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
pub(crate) struct SetupRun {
    pub(crate) status: ExitStatus,
    pub(crate) terminal: String,
    /// Typed input setup left unread, which the shell would read next.
    unread: Vec<u8>,
}

/// Runs `dbvalet setup <args>` in `dir` with stdin, stdout and stderr on one terminal, which
/// starts in a user's echoing mode. For each step, waits until the terminal shows its text (or,
/// when it has none, for [`KEY_GAP`] and then until a prompt reads a key), then types its keys.
pub(crate) fn answer_setup(dir: &Path, args: &[&str], steps: &[(&str, &[u8])]) -> SetupRun {
    answer_setup_with(dir, args, steps, |_| {})
}

/// Like [`answer_setup`], calling `before_keys` with each step's text once the terminal shows
/// it, before typing that step's keys.
pub(crate) fn answer_setup_with(
    dir: &Path,
    args: &[&str],
    steps: &[(&str, &[u8])],
    mut before_keys: impl FnMut(&str),
) -> SetupRun {
    let deadline = Instant::now() + SETUP_RUN_LIMIT;
    let pty = nix::pty::openpty(None, None).unwrap();
    // Read once setup has exited, for the input it left behind.
    let next_reader = std::fs::File::from(pty.slave.try_clone().unwrap());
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
    // Once `next_reader` is dropped only the child holds the terminal's other end, so reading
    // it ends when the run does.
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
        if text.is_empty() {
            std::thread::sleep(KEY_GAP);
            wait_for_key_read(&master, &mut child, &shown, deadline);
        }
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
        before_keys(text);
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
    let unread = take_unread(next_reader);
    while let Ok(chunk) = received.recv_timeout(deadline.saturating_duration_since(Instant::now()))
    {
        shown.extend(chunk);
    }
    SetupRun {
        status,
        terminal: String::from_utf8_lossy(&shown).into_owned(),
        unread,
    }
}

/// Returns what is waiting to be read on the terminal, without waiting for more.
fn take_unread(mut reader: std::fs::File) -> Vec<u8> {
    let mut termios = tcgetattr(&reader).unwrap();
    cfmakeraw(&mut termios);
    termios.control_chars[SpecialCharacterIndices::VMIN as usize] = 0;
    termios.control_chars[SpecialCharacterIndices::VTIME as usize] = 0;
    tcsetattr(&reader, SetArg::TCSANOW, &termios).unwrap();
    let mut unread = Vec::new();
    let _ = reader.read_to_end(&mut unread);
    unread
}

/// Waits until a prompt is reading a key. console turns ISIG off for each read, so Ctrl-C typed
/// now is a key; with ISIG on, a terminal that isn't setup's controlling one would swallow it.
fn wait_for_key_read(
    terminal: &std::fs::File,
    child: &mut std::process::Child,
    shown: &[u8],
    deadline: Instant,
) {
    while tcgetattr(terminal)
        .unwrap()
        .local_flags
        .contains(LocalFlags::ISIG)
    {
        if Instant::now() > deadline {
            kill_and_fail(child, shown, "never read a key");
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Runs `sql` as the superuser in the database `name`.
fn superuser_sql_in(name: &str, sql: &str) {
    let url = format!("postgresql://postgres:e2e-throwaway@localhost:5432/{name}");
    crate::support::runtime().block_on(async {
        let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(connection);
        client.batch_execute(sql).await.unwrap();
    });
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
        run.terminal.contains(&format!("alias: {name}")),
        "terminal: {}",
        run.terminal
    );
    // The terminal writes each newline as `\r\n`.
    assert!(
        run.terminal
            .replace("\r\n", "\n")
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
fn setup_says_that_tables_another_role_creates_later_need_their_own_grant() {
    let name = "e2e_setup_caveat";
    let dir = admin_with_two_schemas(name);

    let run = answer_setup(
        &dir,
        &[name],
        &[
            ("Admin connection string", url(name).as_bytes()),
            ("Schemas dbvalet_reader may read", UP_SPACE_ENTER),
        ],
    );

    assert_eq!(run.status.code(), Some(0), "terminal: {}", run.terminal);
    assert!(
        run.terminal.contains(
            "Tables another role creates later need their own GRANT SELECT ... TO dbvalet_reader"
        ),
        "terminal: {}",
        run.terminal
    );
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
            (REPLACE_QUESTION, ENTER),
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
        &[
            (REPLACE_QUESTION, b"replace\r"),
            ("Admin connection string", ESCAPE),
        ],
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

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn ctrl_c_with_a_paste_at_the_replace_question_shows_none_of_it_and_leaves_none_for_the_shell() {
    let name = "e2e_setup_replace_ctrl_c";
    let dir = admin_with_two_schemas(name);
    let stored = login(name, url(name).trim_end());
    assert!(stored.status.success(), "login: {}", text(&stored.stderr));
    let burst = [b"\x03".as_slice(), url(name).as_bytes()].concat();

    let run = answer_setup(&dir, &[name], &[(REPLACE_QUESTION, b""), ("", &burst)]);

    assert_eq!(run.status.code(), Some(1), "{}", run.terminal);
    assert!(
        !run.terminal.contains(&format!("pw-{name}")),
        "{}",
        run.terminal
    );
    assert_eq!(String::from_utf8_lossy(&run.unread), "");
    assert!(doctor(name).status.success());
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_connection_string_pasted_slowly_at_the_replace_question_keeps_the_stored_login_unseen() {
    let name = "e2e_setup_replace_paste";
    let dir = admin_with_two_schemas(name);
    let stored = login(name, url(name).trim_end());
    assert!(stored.status.success(), "login: {}", text(&stored.stderr));
    let paste = url(name);
    let mut steps: Vec<(&str, &[u8])> = vec![(REPLACE_QUESTION, b"")];
    steps.extend(paste.as_bytes().chunks(1).map(|key| ("", key)));
    steps.push(("Schemas dbvalet_reader may read", ESCAPE));

    let run = answer_setup(&dir, &[name], &steps);

    assert_eq!(run.status.code(), Some(1), "{}", run.terminal);
    assert!(run.terminal.contains("setup cancelled"), "{}", run.terminal);
    assert!(
        !run.terminal.contains(&format!("pw-{name}")),
        "{}",
        run.terminal
    );
    assert!(
        !run.terminal.contains("Admin connection string"),
        "{}",
        run.terminal
    );
    assert_eq!(String::from_utf8_lossy(&run.unread), "");
    assert!(doctor(name).status.success());
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn ctrl_c_with_keys_typed_ahead_at_the_schema_list_leaves_none_of_them_for_the_shell() {
    let name = "e2e_setup_schemas_ctrl_c";
    let dir = admin_with_two_schemas(name);

    let run = answer_setup(
        &dir,
        &[name],
        &[
            ("Admin connection string", url(name).as_bytes()),
            ("Schemas dbvalet_reader may read", b""),
            ("", b"\x03echo TYPED-AHEAD\r"),
        ],
    );

    assert_eq!(run.status.code(), Some(1), "{}", run.terminal);
    assert!(!run.terminal.contains("TYPED-AHEAD"), "{}", run.terminal);
    assert_eq!(String::from_utf8_lossy(&run.unread), "");
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn ctrl_c_with_keys_typed_ahead_at_the_append_question_leaves_none_of_them_for_the_shell() {
    let name = "e2e_setup_append_ctrl_c";
    let dir = admin_with_two_schemas(name);
    let existing = "[databases.other.roles]\n\
                    reader = { member_of = \"dbvalet_reader\", read_only = true }\n";
    std::fs::write(dir.join("dbvalet.toml"), existing).unwrap();

    let run = answer_setup(
        &dir,
        &[name],
        &[
            ("Admin connection string", url(name).as_bytes()),
            ("Schemas dbvalet_reader may read", ENTER),
            ("Append it to", b""),
            ("", b"\x03echo TYPED-AHEAD\r"),
        ],
    );

    assert_eq!(run.status.code(), Some(1), "{}", run.terminal);
    assert!(!run.terminal.contains("TYPED-AHEAD"), "{}", run.terminal);
    assert_eq!(String::from_utf8_lossy(&run.unread), "");
    assert_eq!(
        std::fs::read_to_string(dir.join("dbvalet.toml")).unwrap(),
        existing
    );
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_schema_named_with_terminal_controls_is_listed_escaped_and_granted_by_its_exact_name() {
    let name = "e2e_setup_hostile_schemas";
    let dir = admin_with_two_schemas(name);
    admin_sql(
        name,
        r"DO $$ BEGIN
            EXECUTE format('CREATE SCHEMA %I', E'evil\x1b]0;PWNED\x07');
            EXECUTE format('CREATE SCHEMA %I', E'wipe\x1b[2J');
            EXECUTE format('CREATE SCHEMA %I', E'two\nlines');
          END $$;",
    );

    // Listed as billing, evil…, public, two…, wipe…, with the cursor on public: Up picks evil….
    let run = answer_setup(
        &dir,
        &[name],
        &[
            ("Admin connection string", url(name).as_bytes()),
            ("Schemas dbvalet_reader may read", UP_SPACE_ENTER),
        ],
    );
    let usage = superuser_text_in(
        name,
        r"SELECT has_schema_privilege('dbvalet_reader', oid, 'USAGE')::text
          FROM pg_namespace WHERE nspname = E'evil\x1b]0;PWNED\x07'",
    );

    assert_eq!(run.status.code(), Some(0), "{}", run.terminal);
    assert!(
        run.terminal.contains(r"evil\u{1b}]0;PWNED\u{7}"),
        "{}",
        run.terminal
    );
    assert!(run.terminal.contains(r"two\u{a}lines"), "{}", run.terminal);
    assert!(!run.terminal.contains("\x1b]0;PWNED"), "{}", run.terminal);
    assert!(!run.terminal.contains("wipe\x1b[2J"), "{}", run.terminal);
    assert!(!run.terminal.contains("two\nlines"), "{}", run.terminal);
    assert!(!run.terminal.contains("two\r\nlines"), "{}", run.terminal);
    assert_eq!(usage, "true");
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_grant_with_no_effect_names_the_schema_escaped_and_its_advice_grants_the_exact_schema() {
    let name = "e2e_setup_hostile_denied";
    let dir = createrole_admin_with_own_database(name);
    // A backslash, a newline and an escape sequence. Another role owns the schema, and the admin
    // may only use it, so its grant only warns.
    let schema = r"E'odd\\name\nwith\x1b[2Jesc'";
    superuser_sql_in(
        name,
        &format!(
            r"DO $$ BEGIN
                EXECUTE format('CREATE SCHEMA %I AUTHORIZATION postgres', {schema});
                EXECUTE format('GRANT USAGE ON SCHEMA %I TO {name}', {schema});
              END $$;"
        ),
    );
    let usage = || {
        superuser_text_in(
            name,
            &format!(
                "SELECT has_schema_privilege('dbvalet_reader', oid, 'USAGE')::text
                 FROM pg_namespace WHERE nspname = {schema}"
            ),
        )
    };

    // Listed as odd…, public, with the cursor on public: Up picks odd….
    let run = answer_setup(
        &dir,
        &[name],
        &[
            (REPLACE_QUESTION, ENTER),
            ("Schemas dbvalet_reader may read", UP_SPACE_ENTER),
        ],
    );

    assert_eq!(run.status.code(), Some(1), "{}", run.terminal);
    assert!(!run.terminal.contains("with\x1b[2J"), "{}", run.terminal);
    assert!(!dir.join("dbvalet.toml").exists());
    let error = run
        .terminal
        .lines()
        .find(|line| line.contains("had no effect"))
        .unwrap_or_else(|| panic!("no grant error: {}", run.terminal));
    assert!(
        error.contains(r"the grant on schema `odd\\name\u{a}with\u{1b}[2Jesc` had no effect"),
        "{error}"
    );
    // The advice runs as printed and grants the schema itself, not a look-alike.
    let advice = error
        .split_once("must run ")
        .and_then(|(_, rest)| rest.split_once(", or run"))
        .map(|(sql, _)| sql)
        .unwrap_or_else(|| panic!("no advice: {error}"));
    assert_eq!(usage(), "false");
    let granted = Command::new("psql")
        .args([
            &format!("postgresql://postgres:e2e-throwaway@localhost:5432/{name}"),
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            advice,
        ])
        .output()
        .unwrap();
    assert!(
        granted.status.success(),
        "{advice}: {}",
        text(&granted.stderr)
    );
    assert_eq!(usage(), "true", "{advice}");
}
