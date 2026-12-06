//! Names holding terminal controls, from `dbvalet.toml`, the keychain or the server: printed
//! escaped, while the SQL dbvalet prints as advice changes the exact role it names.
//!
//! Each test has its own alias, admin and database.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};

use crate::init::createrole_admin_with_own_database;
use crate::setup::{UP_SPACE_ENTER, admin_with_two_schemas, answer_setup, url};
use crate::support::{
    DBVALET, SUPERUSER_URL, create_reader_group, login, server_version_num, superuser_count,
    superuser_sql, text,
};

/// Creates the login `user` with `attributes` and password `pw-<alias>`, and a database `alias`
/// it owns, and stores that login under `alias`.
fn store_admin(alias: &str, user: &str, attributes: &str) {
    superuser_sql(&format!("DROP DATABASE IF EXISTS {alias} WITH (FORCE)"));
    superuser_sql(&format!(
        "DROP ROLE IF EXISTS \"{user}\";
         CREATE ROLE \"{user}\" LOGIN {attributes} PASSWORD 'pw-{alias}';"
    ));
    superuser_sql(&format!("CREATE DATABASE {alias} OWNER \"{user}\""));
    let user_in_url = utf8_percent_encode(user, NON_ALPHANUMERIC);
    let stored = login(
        alias,
        &format!("postgresql://{user_in_url}:pw-{alias}@localhost:5432/{alias}"),
    );
    assert!(stored.status.success(), "login: {}", text(&stored.stderr));
}

/// An empty project directory named `name`.
fn empty_project(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A project directory named `name` holding `config` as its `dbvalet.toml`.
fn project(name: &str, config: &str) -> PathBuf {
    let dir = empty_project(name);
    std::fs::write(dir.join("dbvalet.toml"), config).unwrap();
    dir
}

fn dbvalet_in(dir: &Path, args: &[&str]) -> Output {
    Command::new(DBVALET)
        .current_dir(dir)
        .env("XDG_STATE_HOME", dir.join("state"))
        .args(args)
        .output()
        .unwrap()
}

/// The SQL that the line of `out` holding `marker` prints from its first `start`, up to `end`.
fn advice<'a>(out: &'a str, marker: &str, start: &str, end: &str) -> &'a str {
    let line = out
        .lines()
        .find(|line| line.contains(marker))
        .unwrap_or_else(|| panic!("no {marker:?} in: {out}"));
    let at = line
        .find(start)
        .unwrap_or_else(|| panic!("no {start:?} in: {line}"));
    line[at..]
        .strip_suffix(end)
        .unwrap_or_else(|| panic!("advice doesn't end with {end:?}: {line}"))
}

/// Runs SQL that dbvalet printed as advice, in psql as the superuser.
fn run_as_superuser(sql: &str) {
    let ran = Command::new("psql")
        .args([SUPERUSER_URL, "-v", "ON_ERROR_STOP=1", "-c", sql])
        .output()
        .unwrap();
    assert!(ran.status.success(), "{sql}: {}", text(&ran.stderr));
}

/// An admin role named with terminal controls: its name, how dbvalet shows it, and how printed
/// SQL names it.
struct HostileRole {
    name: &'static str,
    shown: &'static str,
    sql: &'static str,
}

/// PostgreSQL 19 refuses a newline or carriage return in a role name on CREATE and RENAME, and
/// pg_upgrade refuses an old cluster holding one, so from 19 the role holds only ESC and a tab.
fn hostile_role(with_newline: HostileRole, from_19: HostileRole) -> HostileRole {
    if server_version_num() >= 190000 {
        from_19
    } else {
        with_newline
    }
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn doctor_shows_a_role_key_with_terminal_controls_escaped_in_text_and_json() {
    let alias = "e2e_esc_role_key";
    create_reader_group();
    store_admin(alias, alias, "SUPERUSER");
    let dir = project(
        alias,
        &format!(
            "[databases.{alias}.roles]\n\
             \"k\\u001B[2J\\n\\tx\" = {{ member_of = \"dbvalet_reader\", read_only = true }}\n"
        ),
    );

    let checked = dbvalet_in(&dir, &["doctor", "--allow-plaintext", alias]);
    let json = dbvalet_in(&dir, &["doctor", "--allow-plaintext", "--json", alias]);

    let stdout = text(&checked.stdout);
    assert!(checked.status.success(), "doctor: {stdout}");
    assert!(
        stdout.contains(
            r"ok   role `k\u{1b}[2J\u{a}\u{9}x` (`dbvalet_reader`) has no dangerous attributes"
        ),
        "doctor: {stdout}"
    );
    assert!(!stdout.contains("k\x1b[2J"), "doctor: {stdout}");
    let report: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    let messages: Vec<&str> = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|check| check["message"].as_str().unwrap())
        .collect();
    assert!(
        messages.contains(
            &r"role `k\u{1b}[2J\u{a}\u{9}x` (`dbvalet_reader`) has no dangerous attributes or memberships"
        ),
        "{messages:?}"
    );
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn doctor_names_an_admin_with_terminal_controls_escaped_and_its_advice_fixes_that_exact_role() {
    let alias = "e2e_esc_doctor_admin";
    let role = hostile_role(
        HostileRole {
            name: "e2e_esc_doctor\x1b[2J\n\tadmin",
            shown: r"e2e_esc_doctor\u{1b}[2J\u{a}\u{9}admin",
            sql: r#"U&"e2e_esc_doctor\001B[2J\000A\0009admin""#,
        },
        HostileRole {
            name: "e2e_esc_doctor\x1b[2J\tadmin",
            shown: r"e2e_esc_doctor\u{1b}[2J\u{9}admin",
            sql: r#"U&"e2e_esc_doctor\001B[2J\0009admin""#,
        },
    );
    create_reader_group();
    store_admin(alias, role.name, "");
    let dir = project(
        alias,
        &format!(
            "[databases.{alias}.roles]\n\
             reader = {{ member_of = \"dbvalet_reader\", read_only = true }}\n"
        ),
    );

    let checked = dbvalet_in(&dir, &["doctor", "--allow-plaintext", alias]);

    let stdout = text(&checked.stdout);
    assert!(!checked.status.success(), "doctor: {stdout}");
    assert!(!stdout.contains("doctor\x1b[2J"), "doctor: {stdout}");
    assert!(
        stdout.contains(&format!(
            "FAIL `{}` has neither SUPERUSER nor CREATEROLE",
            role.shown
        )),
        "doctor: {stdout}"
    );
    let alter = advice(
        &stdout,
        "has neither SUPERUSER nor CREATEROLE",
        "ALTER ROLE",
        ", or use your provider's admin login",
    );
    let grant = advice(&stdout, "doesn't hold ADMIN on role `reader`", "GRANT", "");
    assert_eq!(alter, format!("ALTER ROLE {} CREATEROLE", role.sql));
    assert_eq!(
        grant,
        format!("GRANT \"dbvalet_reader\" TO {} WITH ADMIN OPTION", role.sql)
    );
    run_as_superuser(alter);
    run_as_superuser(grant);
    assert_eq!(
        superuser_count(
            "SELECT count(*) FROM pg_roles WHERE rolname = $1 AND rolcreaterole",
            role.name
        ),
        1
    );
    assert_eq!(
        superuser_count(
            "SELECT count(*) FROM pg_auth_members
             WHERE roleid = 'dbvalet_reader'::regrole AND admin_option
               AND member = (SELECT oid FROM pg_roles WHERE rolname = $1)",
            role.name
        ),
        1
    );
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn init_refuses_an_admin_with_terminal_controls_escaped_and_its_advice_gives_that_role_createrole()
{
    let alias = "e2e_esc_init_plain";
    let role = hostile_role(
        HostileRole {
            name: "e2e_esc_init\x1b[2J\n\tplain",
            shown: r"e2e_esc_init\u{1b}[2J\u{a}\u{9}plain",
            sql: r#"U&"e2e_esc_init\001B[2J\000A\0009plain""#,
        },
        HostileRole {
            name: "e2e_esc_init\x1b[2J\tplain",
            shown: r"e2e_esc_init\u{1b}[2J\u{9}plain",
            sql: r#"U&"e2e_esc_init\001B[2J\0009plain""#,
        },
    );
    store_admin(alias, role.name, "");
    let dir = empty_project(alias);

    let refused = dbvalet_in(&dir, &["init", "--allow-plaintext", alias]);

    let stderr = text(&refused.stderr);
    assert!(!refused.status.success(), "init: {stderr}");
    assert!(
        stderr.contains(&format!(
            "`{}` has neither SUPERUSER nor CREATEROLE",
            role.shown
        )),
        "init: {stderr}"
    );
    assert!(!stderr.contains("init\x1b[2J"), "init: {stderr}");
    let alter = advice(
        &stderr,
        "has neither SUPERUSER nor CREATEROLE",
        "ALTER ROLE",
        ", or use your provider's admin login",
    );
    assert_eq!(alter, format!("ALTER ROLE {} CREATEROLE", role.sql));
    run_as_superuser(alter);
    assert_eq!(
        superuser_count(
            "SELECT count(*) FROM pg_roles WHERE rolname = $1 AND rolcreaterole",
            role.name
        ),
        1
    );
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn init_names_an_admin_with_terminal_controls_lacking_admin_escaped_and_its_grant_gives_it_admin() {
    // Before 16, CREATEROLE grants itself ADMIN on dbvalet_reader, so init never lacks it.
    if server_version_num() < 160000 {
        return;
    }
    let alias = "e2e_esc_init_rights";
    let role = hostile_role(
        HostileRole {
            name: "e2e_esc_init\x1b[2J\n\trights",
            shown: r"e2e_esc_init\u{1b}[2J\u{a}\u{9}rights",
            sql: r#"U&"e2e_esc_init\001B[2J\000A\0009rights""#,
        },
        HostileRole {
            name: "e2e_esc_init\x1b[2J\trights",
            shown: r"e2e_esc_init\u{1b}[2J\u{9}rights",
            sql: r#"U&"e2e_esc_init\001B[2J\0009rights""#,
        },
    );
    create_reader_group();
    store_admin(alias, role.name, "CREATEROLE");
    let dir = empty_project(alias);

    let refused = dbvalet_in(&dir, &["init", "--allow-plaintext", alias]);

    let stderr = text(&refused.stderr);
    assert!(!refused.status.success(), "init: {stderr}");
    assert!(
        stderr.contains(&format!(
            "`{}` lacks ADMIN OPTION, INHERIT, SET on dbvalet_reader",
            role.shown
        )),
        "init: {stderr}"
    );
    assert!(!stderr.contains("init\x1b[2J"), "init: {stderr}");
    let grant = advice(&stderr, "on dbvalet_reader: ask a superuser", "GRANT", "");
    assert_eq!(
        grant,
        format!(
            "GRANT dbvalet_reader TO {} WITH ADMIN OPTION, INHERIT TRUE, SET TRUE",
            role.sql
        )
    );
    run_as_superuser(grant);
    assert_eq!(
        superuser_count(
            "SELECT count(*) FROM pg_auth_members
             WHERE roleid = 'dbvalet_reader'::regrole
               AND admin_option AND inherit_option AND set_option
               AND member = (SELECT oid FROM pg_roles WHERE rolname = $1)",
            role.name
        ),
        1
    );
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn init_refuses_a_noinherit_admin_with_terminal_controls_escaped_and_its_advice_gives_it_inherit() {
    // From 16, dbvalet sets createrole_self_grant instead of relying on INHERIT.
    if server_version_num() >= 160000 {
        return;
    }
    let alias = "e2e_esc_init_noinherit";
    let role = HostileRole {
        name: "e2e_esc_init\x1b[2J\n\tnoinherit",
        shown: r"e2e_esc_init\u{1b}[2J\u{a}\u{9}noinherit",
        sql: r#"U&"e2e_esc_init\001B[2J\000A\0009noinherit""#,
    };
    store_admin(alias, role.name, "CREATEROLE NOINHERIT");
    let dir = empty_project(alias);

    let refused = dbvalet_in(&dir, &["init", "--allow-plaintext", alias]);

    let stderr = text(&refused.stderr);
    assert!(!refused.status.success(), "init: {stderr}");
    assert!(
        stderr.contains(&format!("the admin login `{}` has NOINHERIT", role.shown)),
        "init: {stderr}"
    );
    assert!(!stderr.contains("init\x1b[2J"), "init: {stderr}");
    let alter = advice(
        &stderr,
        "has NOINHERIT",
        "ALTER ROLE",
        &format!(", or run `dbvalet doctor {alias}`"),
    );
    assert_eq!(alter, format!("ALTER ROLE {} INHERIT", role.sql));
    run_as_superuser(alter);
    assert_eq!(
        superuser_count(
            "SELECT count(*) FROM pg_roles WHERE rolname = $1 AND rolinherit",
            role.name
        ),
        1
    );
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn doctor_tells_a_nologin_admin_with_terminal_controls_sql_that_lets_that_exact_role_log_in() {
    let alias = "e2e_esc_nologin";
    let role = hostile_role(
        HostileRole {
            name: "e2e_esc\x1b[2J\n\tnologin",
            shown: r"e2e_esc\u{1b}[2J\u{a}\u{9}nologin",
            sql: r#"U&"e2e_esc\001B[2J\000A\0009nologin""#,
        },
        HostileRole {
            name: "e2e_esc\x1b[2J\tnologin",
            shown: r"e2e_esc\u{1b}[2J\u{9}nologin",
            sql: r#"U&"e2e_esc\001B[2J\0009nologin""#,
        },
    );
    store_admin(alias, role.name, "SUPERUSER");
    superuser_sql(&format!("ALTER ROLE \"{}\" NOLOGIN", role.name));
    let dir = empty_project(alias);

    let checked = dbvalet_in(&dir, &["doctor", "--allow-plaintext", alias]);

    let stdout = text(&checked.stdout);
    assert!(!checked.status.success(), "doctor: {stdout}");
    assert!(
        stdout.contains(&format!("FAIL `{}` can't connect", role.shown)),
        "doctor: {stdout}"
    );
    assert!(!stdout.contains("esc\x1b[2J"), "doctor: {stdout}");
    let alter = advice(&stdout, "isn't permitted to log in", "ALTER ROLE", "");
    assert_eq!(alter, format!("ALTER ROLE {} LOGIN", role.sql));
    run_as_superuser(alter);
    assert_eq!(
        superuser_count(
            "SELECT count(*) FROM pg_roles WHERE rolname = $1 AND rolcanlogin",
            role.name
        ),
        1
    );
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn doctor_tells_an_admin_with_terminal_controls_and_a_wrong_password_sql_for_that_exact_role() {
    let alias = "e2e_esc_password";
    let role = hostile_role(
        HostileRole {
            name: "e2e_esc\x1b[2J\n\tpassword",
            shown: r"e2e_esc\u{1b}[2J\u{a}\u{9}password",
            sql: r#"U&"e2e_esc\001B[2J\000A\0009password""#,
        },
        HostileRole {
            name: "e2e_esc\x1b[2J\tpassword",
            shown: r"e2e_esc\u{1b}[2J\u{9}password",
            sql: r#"U&"e2e_esc\001B[2J\0009password""#,
        },
    );
    store_admin(alias, role.name, "SUPERUSER");
    superuser_sql(&format!(
        "ALTER ROLE \"{}\" PASSWORD 'pw-changed' VALID UNTIL '2000-01-01'",
        role.name
    ));
    let dir = empty_project(alias);

    let checked = dbvalet_in(&dir, &["doctor", "--allow-plaintext", alias]);

    let stdout = text(&checked.stdout);
    assert!(!checked.status.success(), "doctor: {stdout}");
    assert!(
        stdout.contains(&format!("FAIL `{}` can't connect", role.shown)),
        "doctor: {stdout}"
    );
    assert!(!stdout.contains("esc\x1b[2J"), "doctor: {stdout}");
    let alter = advice(&stdout, "password authentication failed", "ALTER ROLE", "");
    assert_eq!(
        alter,
        format!("ALTER ROLE {} VALID UNTIL 'infinity'", role.sql)
    );
    run_as_superuser(alter);
    assert_eq!(
        superuser_count(
            "SELECT count(*) FROM pg_roles WHERE rolname = $1 AND rolvaliduntil = 'infinity'",
            role.name
        ),
        1
    );
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn init_shows_a_server_error_naming_a_schema_with_terminal_controls_escaped() {
    let alias = "e2e_esc_server_error";
    let dir = createrole_admin_with_own_database(alias);

    let refused = dbvalet_in(
        &dir,
        &[
            "init",
            "--allow-plaintext",
            alias,
            "--schema",
            "nope\x1b[2J\n\tschema",
        ],
    );

    let stderr = text(&refused.stderr);
    assert!(!refused.status.success(), "init: {stderr}");
    assert!(
        stderr.contains(
            r#"couldn't set up dbvalet_reader: schema "nope\u{1b}[2J\u{a}\u{9}schema" does not exist (SQLSTATE 3F000)"#
        ),
        "init: {stderr}"
    );
    assert!(!stderr.contains("nope\x1b[2J"), "init: {stderr}");
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn setup_in_a_directory_with_terminal_controls_shows_it_and_a_role_key_escaped() {
    let alias = "e2e_esc_setup";
    admin_with_two_schemas(alias);
    let dir = project(
        "e2e_esc_setup\x1b[2J\n\tdir",
        &format!(
            "[databases.{alias}.roles]\n\
             reader = {{ member_of = \"dbvalet_reader\", read_only = true }}\n\
             \"k\\u001B[2J\\n\\tx\" = {{ member_of = \"dbvalet_reader\", read_only = true }}\n"
        ),
    );

    let run = answer_setup(
        &dir,
        &[alias],
        &[
            ("Admin connection string", url(alias).as_bytes()),
            ("Schemas dbvalet_reader may read", UP_SPACE_ENTER),
        ],
    );

    assert_eq!(run.status.code(), Some(0), "{}", run.terminal);
    assert!(
        run.terminal
            .contains(r"e2e_esc_setup\u{1b}[2J\u{a}\u{9}dir/dbvalet.toml already lists"),
        "{}",
        run.terminal
    );
    assert!(
        run.terminal
            .contains(r"role `k\u{1b}[2J\u{a}\u{9}x` (`dbvalet_reader`) has no dangerous"),
        "{}",
        run.terminal
    );
    assert!(!run.terminal.contains("setup\x1b[2J"), "{}", run.terminal);
    assert!(!run.terminal.contains("k\x1b[2J"), "{}", run.terminal);
}
