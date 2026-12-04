//! Replacing an alias's stored admin login while this machine's ledger still needs it.

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use crate::setup::{
    ENTER, ESCAPE, REPLACE_QUESTION, UP_SPACE_ENTER, admin_with_two_schemas, answer_setup,
    answer_setup_with, url,
};
use crate::support::{
    DBVALET, doctor, gc_in, ledger_entry, login, printed, project_with_reader,
    start_run_until_ready, superuser_count, superuser_sql, text,
};

/// An admin login for a database dbvalet never reaches in these tests.
const OTHER_CLUSTER: &str = "postgresql://admin:pw-other-cluster@db.other-cluster.example/app";
const ROLE_COUNT: &str = "SELECT count(*) FROM pg_roles WHERE rolname = $1";

/// A login no run ever created, for ledger entries a test writes itself.
const FAKE_LOGIN: &str = "dbvalet_abcdefghijklmnop";
/// More blank lines than a pipe holds; `login` ignores blank lines.
const PAST_PIPE_CAPACITY: usize = 256 * 1024;

/// `dbvalet login`, reading the connection string from stdin, with `dir`'s ledger.
fn login_in(dir: &Path, alias: &str, connection_string: &str) -> Output {
    login_in_with(dir, alias, connection_string, || {})
}

/// Like [`login_in`], calling `while_reading` once `login` is reading stdin: after its check
/// before reading, and before its check before storing.
fn login_in_with(
    dir: &Path,
    alias: &str,
    connection_string: &str,
    while_reading: impl FnOnce(),
) -> Output {
    let mut login = Command::new(DBVALET)
        .env("XDG_STATE_HOME", dir.join("state"))
        .args(["login", alias])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = login.stdin.take().unwrap();
    // The write ends only once `login` has read part of it, since the pipe can't hold it all.
    let input = format!("{connection_string}\n{}", "\n".repeat(PAST_PIPE_CAPACITY));
    match stdin.write_all(input.as_bytes()) {
        // A login refused before reading has exited without reading.
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => {}
        result => {
            result.unwrap();
            while_reading();
        }
    }
    drop(stdin);
    login.wait_with_output().unwrap()
}

/// Writes a ledger entry no run holds, as a killed run leaves one.
fn write_orphan(entry: &Path) {
    fs::create_dir_all(entry.parent().unwrap()).unwrap();
    fs::write(entry, "writable\n").unwrap();
}

/// `setup`'s admin `name` on this cluster's `postgres` database instead of its own.
fn other_database_url(name: &str) -> String {
    format!("postgresql://{name}:pw-{name}@localhost:5432/postgres\r")
}

/// What `login` says when a killed run's `leftover` on `alias` blocks a login for another
/// database, naming `dir`'s ledger.
fn orphaned(alias: &str, leftover: &str, dir: &Path) -> String {
    format!(
        "Error: the admin login for `{alias}` can't be replaced with one for another database \
         yet: a killed run left the login `{leftover}` on the database it points at. Run \
         `dbvalet gc` to drop it, then try again. If that database is gone for good, delete the \
         `{alias}.*` files in {}: dbvalet then stops trying to drop those logins, and each \
         expires at its VALID UNTIL\n",
        dir.join("state/dbvalet/ledger").display()
    )
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_killed_runs_leftover_login_blocks_a_login_for_another_database_until_gc_drops_it() {
    let name = "e2e_replace_orphan";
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
    let (mut run, seen) = start_run_until_ready(&dir, &[], "echo login=$PGUSER");
    let login_name = printed(&seen, "login").to_owned();
    run.kill().unwrap();
    run.wait().unwrap();
    drop(run.stdin.take());

    let refused = login_in(&dir, name, OTHER_CLUSTER);
    assert_eq!(refused.status.code(), Some(1));
    assert_eq!(text(&refused.stderr), orphaned(name, &login_name, &dir));

    let setup = answer_setup(
        &dir,
        &[name],
        &[
            (REPLACE_QUESTION, b"replace\r"),
            (
                "Admin connection string",
                other_database_url(name).as_bytes(),
            ),
            ("Keeping the stored admin login", b""),
            ("Schemas dbvalet_reader may read", ESCAPE),
        ],
    );
    assert_eq!(setup.status.code(), Some(1), "setup: {}", setup.terminal);
    assert!(
        setup.terminal.contains("for `dbvalet gc` to drop"),
        "{}",
        setup.terminal
    );
    assert!(!setup.terminal.contains("try again"), "{}", setup.terminal);

    let swept = gc_in(&dir);
    assert!(swept.status.success(), "gc: {}", text(&swept.stderr));
    assert_eq!(superuser_count(ROLE_COUNT, &login_name), 0);

    let replaced = login_in(&dir, name, OTHER_CLUSTER);
    assert!(
        replaced.status.success(),
        "login: {}",
        text(&replaced.stderr)
    );
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn after_the_admin_password_changes_a_login_for_the_same_database_is_stored_and_gc_drops_the_leftover()
 {
    let alias = "e2e-replace-new-password";
    let dir = project_with_reader(alias);
    let (mut run, seen) = start_run_until_ready(&dir, &[], "echo login=$PGUSER");
    let login_name = printed(&seen, "login").to_owned();
    run.kill().unwrap();
    run.wait().unwrap();
    drop(run.stdin.take());
    let admin = alias.replace('-', "_");
    superuser_sql(&format!("ALTER ROLE {admin} PASSWORD 'pw-{alias}-new'"));

    let stored = login_in(
        &dir,
        alias,
        &format!("postgresql://{admin}:pw-{alias}-new@localhost:5432/postgres"),
    );
    let swept = gc_in(&dir);

    assert!(stored.status.success(), "login: {}", text(&stored.stderr));
    assert!(swept.status.success(), "gc: {}", text(&swept.stderr));
    assert_eq!(
        text(&swept.stdout),
        format!("`{alias}`: dropped the leftover login `{login_name}`\n")
    );
    assert_eq!(superuser_count(ROLE_COUNT, &login_name), 0);
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn after_a_refused_replacement_gc_drops_the_leftover_login_where_it_was_created() {
    let alias = "e2e-replace-issue";
    let dir = project_with_reader(alias);
    let (mut run, seen) = start_run_until_ready(&dir, &[], "echo login=$PGUSER");
    let login_name = printed(&seen, "login").to_owned();
    run.kill().unwrap();
    run.wait().unwrap();
    drop(run.stdin.take());
    let refused = login_in(&dir, alias, OTHER_CLUSTER);
    assert_eq!(refused.status.code(), Some(1), "{}", text(&refused.stderr));

    let swept = gc_in(&dir);

    assert!(swept.status.success(), "gc: {}", text(&swept.stderr));
    assert_eq!(
        text(&swept.stdout),
        format!("`{alias}`: dropped the leftover login `{login_name}`\n")
    );
    assert_eq!(superuser_count(ROLE_COUNT, &login_name), 0);
    assert!(!ledger_entry(&dir, alias, &login_name).exists());
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_live_run_blocks_a_login_for_another_database_and_still_drops_its_own_login_at_the_end() {
    let alias = "e2e-replace-live";
    let dir = project_with_reader(alias);
    let (mut run, seen) = start_run_until_ready(&dir, &[], "echo login=$PGUSER");
    let login_name = printed(&seen, "login").to_owned();

    let refused = login_in(&dir, alias, OTHER_CLUSTER);
    // The child's `read` ends on this line and exits 0; a closed stdin would make it exit 1.
    run.stdin.take().unwrap().write_all(b"\n").unwrap();
    let ended = run.wait_with_output().unwrap();

    assert_eq!(refused.status.code(), Some(1));
    assert_eq!(
        text(&refused.stderr),
        format!(
            "Error: the admin login for `{alias}` can't be replaced with one for another \
             database while a run is using it (its login `{login_name}`): wait for that run to \
             end, then try again\n"
        )
    );
    assert!(ended.status.success(), "run: {}", text(&ended.stderr));
    assert_eq!(superuser_count(ROLE_COUNT, &login_name), 0);
    assert!(!ledger_entry(&dir, alias, &login_name).exists());
    assert!(doctor(alias).status.success());
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn setup_during_a_live_run_keeps_the_stored_login_over_one_for_another_database_and_completes() {
    let name = "e2e_replace_live_setup";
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
    let (mut run, _) = start_run_until_ready(&dir, &[], "true");

    let again = answer_setup(
        &dir,
        &[name],
        &[
            (REPLACE_QUESTION, b"replace\r"),
            (
                "Admin connection string",
                other_database_url(name).as_bytes(),
            ),
            ("Keeping the stored admin login", b""),
            ("Schemas dbvalet_reader may read", UP_SPACE_ENTER),
        ],
    );
    // The child's `read` ends on this line and exits 0; a closed stdin would make it exit 1.
    run.stdin.take().unwrap().write_all(b"\n").unwrap();
    let ended = run.wait_with_output().unwrap();

    assert_eq!(again.status.code(), Some(0), "again: {}", again.terminal);
    assert!(
        again
            .terminal
            .contains("a run is still using the stored one"),
        "{}",
        again.terminal
    );
    assert!(!again.terminal.contains("try again"), "{}", again.terminal);
    assert!(ended.status.success(), "run: {}", text(&ended.stderr));
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_ledger_entry_doesnt_block_storing_a_first_admin_login_for_its_alias() {
    // A new alias each time, so a rerun in the same keychain is still a first store.
    let started = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let alias = format!("e2e-replace-first-store-{}-{started}", std::process::id());
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(&alias);
    write_orphan(&ledger_entry(&dir, &alias, FAKE_LOGIN));

    let stored = login_in(&dir, &alias, OTHER_CLUSTER);

    assert!(stored.status.success(), "login: {}", text(&stored.stderr));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn an_entry_written_while_login_reads_the_new_login_blocks_storing_it() {
    let alias = "e2e-replace-late-login";
    let dir = project_with_reader(alias);
    let entry = ledger_entry(&dir, alias, FAKE_LOGIN);
    let _ = fs::remove_file(&entry);

    let refused = login_in_with(&dir, alias, OTHER_CLUSTER, || write_orphan(&entry));

    assert_eq!(refused.status.code(), Some(1), "{}", text(&refused.stderr));
    assert_eq!(text(&refused.stderr), orphaned(alias, FAKE_LOGIN, &dir));
    // The stored login still reaches this cluster, which the other one never would.
    assert!(doctor(alias).status.success());
    fs::remove_file(&entry).unwrap();
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn an_entry_written_while_setup_asks_for_schemas_still_blocks_storing_the_new_login() {
    let name = "e2e_replace_late_setup";
    let dir = admin_with_two_schemas(name);
    let stored = login(name, url(name).trim_end());
    assert!(stored.status.success(), "login: {}", text(&stored.stderr));
    let entry = ledger_entry(&dir, name, FAKE_LOGIN);
    let schemas = "Schemas dbvalet_reader may read";

    let run = answer_setup_with(
        &dir,
        &[name],
        &[
            (REPLACE_QUESTION, b"replace\r"),
            (
                "Admin connection string",
                other_database_url(name).as_bytes(),
            ),
            // `postgres` may hold only `public`, which starts selected; Space would clear it.
            (schemas, ENTER),
        ],
        |text| {
            if text == schemas {
                write_orphan(&entry);
            }
        },
    );

    assert_eq!(run.status.code(), Some(1), "terminal: {}", run.terminal);
    assert!(run.terminal.contains(FAKE_LOGIN), "{}", run.terminal);
    assert!(
        run.terminal.contains("Run `dbvalet gc`"),
        "{}",
        run.terminal
    );
    assert!(
        !run.terminal.contains("Stored the admin login"),
        "{}",
        run.terminal
    );
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn an_unreadable_ledger_entry_stops_both_login_and_setup_even_for_the_same_database() {
    let name = "e2e_replace_unreadable";
    let dir = admin_with_two_schemas(name);
    let stored = login(name, url(name).trim_end());
    assert!(stored.status.success(), "login: {}", text(&stored.stderr));
    let entry = ledger_entry(&dir, name, FAKE_LOGIN);
    write_orphan(&entry);
    fs::set_permissions(&entry, fs::Permissions::from_mode(0o000)).unwrap();
    let unreadable = format!("couldn't read the ledger entry {}", entry.display());

    let refused = login_in(&dir, name, url(name).trim_end());
    let setup = answer_setup(
        &dir,
        &[name],
        &[
            (REPLACE_QUESTION, b"replace\r"),
            ("Admin connection string", url(name).as_bytes()),
        ],
    );

    assert_eq!(refused.status.code(), Some(1), "{}", text(&refused.stderr));
    assert!(
        text(&refused.stderr).starts_with(&format!("Error: {unreadable}")),
        "{}",
        text(&refused.stderr)
    );
    assert_eq!(setup.status.code(), Some(1), "setup: {}", setup.terminal);
    assert!(setup.terminal.contains(&unreadable), "{}", setup.terminal);
    assert!(doctor(name).status.success());
}
