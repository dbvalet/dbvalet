//! Replacing an alias's stored admin login while this machine's ledger still needs it.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use crate::setup::{
    ESCAPE, REPLACE_QUESTION, UP_SPACE_ENTER, admin_with_two_schemas, answer_setup, url,
};
use crate::support::{
    DBVALET, doctor, gc_in, ledger_entry, printed, project_with_reader, start_run_until_ready,
    superuser_count, text,
};

/// An admin login for a database dbvalet never reaches in these tests.
const OTHER_CLUSTER: &str = "postgresql://admin:pw-other-cluster@db.other-cluster.example/app";
const ROLE_COUNT: &str = "SELECT count(*) FROM pg_roles WHERE rolname = $1";

/// `dbvalet login`, reading the connection string from stdin, with `dir`'s ledger.
fn login_in(dir: &Path, alias: &str, connection_string: &str) -> Output {
    let mut login = Command::new(DBVALET)
        .env("XDG_STATE_HOME", dir.join("state"))
        .args(["login", alias])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = login.stdin.take().unwrap();
    writeln!(stdin, "{connection_string}").unwrap();
    drop(stdin);
    login.wait_with_output().unwrap()
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_killed_runs_leftover_login_blocks_replacing_the_admin_login_until_gc_drops_it() {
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
    assert_eq!(
        text(&refused.stderr),
        format!(
            "Error: the admin login for `{name}` can't be replaced yet: a killed run left the \
             login `{login_name}` on the database it points at. Run `dbvalet gc` to drop it, \
             then try again\n"
        )
    );

    let setup = answer_setup(
        &dir,
        &[name],
        &[
            ("Keeping the stored admin login", b""),
            ("Schemas dbvalet_reader may read", ESCAPE),
        ],
    );
    assert_eq!(setup.status.code(), Some(1), "setup: {}", setup.terminal);
    assert!(
        setup.terminal.contains("Run `dbvalet gc`"),
        "{}",
        setup.terminal
    );
    assert!(
        !setup.terminal.contains(REPLACE_QUESTION),
        "{}",
        setup.terminal
    );
    assert!(
        !setup.terminal.contains("Admin connection string"),
        "{}",
        setup.terminal
    );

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
fn a_live_run_blocks_replacing_the_admin_login_and_still_drops_its_own_login_at_the_end() {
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
            "Error: the admin login for `{alias}` can't be replaced while a run is using it \
             (its login `{login_name}`): wait for that run to end, then try again\n"
        )
    );
    assert!(ended.status.success(), "run: {}", text(&ended.stderr));
    assert_eq!(superuser_count(ROLE_COUNT, &login_name), 0);
    assert!(!ledger_entry(&dir, alias, &login_name).exists());
    assert!(doctor(alias).status.success());
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn setup_during_a_live_run_keeps_the_stored_login_without_asking_and_completes() {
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
            ("Keeping the stored admin login", b""),
            ("Schemas dbvalet_reader may read", UP_SPACE_ENTER),
        ],
    );
    // The child's `read` ends on this line and exits 0; a closed stdin would make it exit 1.
    run.stdin.take().unwrap().write_all(b"\n").unwrap();
    let ended = run.wait_with_output().unwrap();

    assert_eq!(again.status.code(), Some(0), "again: {}", again.terminal);
    assert!(
        again.terminal.contains("wait for that run to end"),
        "{}",
        again.terminal
    );
    assert!(
        !again.terminal.contains(REPLACE_QUESTION),
        "{}",
        again.terminal
    );
    assert!(ended.status.success(), "run: {}", text(&ended.stderr));
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_ledger_entry_doesnt_block_storing_a_first_admin_login_for_its_alias() {
    let alias = "e2e-replace-first-store";
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(alias);
    let entry = ledger_entry(&dir, alias, "dbvalet_abcdefghijklmnop");
    std::fs::create_dir_all(entry.parent().unwrap()).unwrap();
    std::fs::write(&entry, "read-only\n").unwrap();

    let stored = login_in(&dir, alias, OTHER_CLUSTER);

    assert!(stored.status.success(), "login: {}", text(&stored.stderr));
}
