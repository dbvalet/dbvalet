//! Teardown and `dbvalet gc` after a run's command left something behind that blocks
//! `REASSIGN OWNED` or `DROP ROLE`: a schema whose CREATE it revoked, or a prepared transaction.
//! The prepared-transaction tests need a server started with `max_prepared_transactions > 0`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Once;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::support::{
    DBVALET, SUPERUSER_URL, create_reader_group, drop_owned_if_exists, gc_command, login,
    output_within, printed, project_with_reader_and_admin, runtime, server_version_num,
    superuser_count, superuser_sql, sweeping, text,
};

/// Long enough for a run's mint and teardown, including one 10 s lock timeout, on a loaded
/// CI runner.
const RUN_LIMIT: Duration = Duration::from_secs(60);

/// An admin `<alias>` (with `-` as `_`) that has `admin_attributes` and ADMIN on the writer
/// group `<admin>_group`, which owns a schema of its own name. `dbvalet.toml` lists a read-only
/// `reader` and a writable `writer` role.
fn project_with_writer(alias: &str, admin_attributes: &str) -> PathBuf {
    let dir = project_with_reader_and_admin(alias, admin_attributes);
    let admin = alias.replace('-', "_");
    let drop_group_grants = drop_owned_if_exists(&format!("{admin}_group"));
    superuser_sql(&format!(
        "DROP SCHEMA IF EXISTS {admin}_group CASCADE;
         {drop_group_grants}
         DROP ROLE IF EXISTS {admin}_group;
         CREATE ROLE {admin}_group NOLOGIN;
         CREATE SCHEMA {admin}_group AUTHORIZATION {admin}_group;
         GRANT {admin}_group TO {admin} WITH ADMIN OPTION;"
    ));
    std::fs::write(
        dir.join("dbvalet.toml"),
        format!(
            "[databases.{alias}.roles]\n\
             reader = {{ member_of = \"dbvalet_reader\", read_only = true }}\n\
             writer = {{ member_of = \"{admin}_group\", read_only = false }}\n"
        ),
    )
    .unwrap();
    dir
}

fn run_as(dir: &Path, role: &str, script: &str) -> Output {
    let _sweeping = sweeping();
    let mut run = Command::new(DBVALET);
    run.current_dir(dir)
        .env("XDG_STATE_HOME", dir.join("state"))
        .args(["run", "--role", role, "--allow-plaintext", "--", "sh", "-c"])
        .arg(script);
    output_within(run, RUN_LIMIT)
}

fn gc_in(dir: &Path) -> Output {
    let _sweeping = sweeping();
    output_within(gc_command(dir), RUN_LIMIT)
}

fn logins_named(login: &str) -> i64 {
    superuser_count("SELECT count(*) FROM pg_roles WHERE rolname = $1", login)
}

/// The schema's ACL as PostgreSQL prints it, so a stray grant or grantor shows up, or `default`
/// while nobody has changed it (the owner holds USAGE and CREATE).
fn schema_acl(schema: &str) -> String {
    runtime().block_on(async {
        let (client, connection) = tokio_postgres::connect(SUPERUSER_URL, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(connection);
        client
            .query_one(
                "SELECT coalesce(nspacl::text, 'default') FROM pg_namespace WHERE nspname = $1",
                &[&schema],
            )
            .await
            .unwrap()
            .get(0)
    })
}

/// How many CREATE grants on the schema, from any grantor, name its own-name group as grantee.
fn create_grants_to_group(schema_and_group: &str) -> i64 {
    superuser_count(
        "SELECT count(*)
         FROM pg_namespace n, aclexplode(n.nspacl) a
         WHERE n.nspname = $1 AND a.grantee = to_regrole($1) AND a.privilege_type = 'CREATE'",
        schema_and_group,
    )
}

const SQL_ASCII_DB_URL: &str = "postgresql://postgres:e2e-throwaway@localhost:5432/e2e_td_ascii_db";

/// A database that stores text bytes as they come, so a run can give names that aren't UTF-8.
/// Tests running in parallel share it.
fn create_sql_ascii_database() {
    static CREATED: Once = Once::new();
    CREATED.call_once(|| {
        if superuser_count(
            "SELECT count(*) FROM pg_database WHERE datname = $1 AND encoding = 0",
            "e2e_td_ascii_db",
        ) == 1
        {
            return;
        }
        superuser_sql(
            "CREATE DATABASE e2e_td_ascii_db ENCODING 'SQL_ASCII' LC_COLLATE 'C' LC_CTYPE 'C'
                 TEMPLATE template0;",
        );
    });
}

/// Notices are muted: one naming a schema that isn't UTF-8, such as DROP SCHEMA ... CASCADE's
/// list of what it dropped, can't be sent to this UTF-8 client.
fn superuser_sql_in(url: &str, sql: &str) {
    runtime().block_on(async {
        let (client, connection) = tokio_postgres::connect(url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(connection);
        client
            .batch_execute("SET client_min_messages = warning")
            .await
            .unwrap();
        client.batch_execute(sql).await.unwrap();
    });
}

fn superuser_count_in(url: &str, sql: &str, name: &str) -> i64 {
    runtime().block_on(async {
        let (client, connection) = tokio_postgres::connect(url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(connection);
        client.query_one(sql, &[&name]).await.unwrap().get(0)
    })
}

fn assert_prepared_transactions_enabled() {
    assert_eq!(
        superuser_count(
            "SELECT count(*) FROM pg_settings WHERE name = $1 AND setting::int > 0",
            "max_prepared_transactions"
        ),
        1,
        "start PostgreSQL with -c max_prepared_transactions=64 for this test"
    );
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_write_run_that_revokes_its_groups_create_is_torn_down_and_the_acl_stays_revoked() {
    let dir = project_with_writer("e2e-td-revoke", "CREATEROLE");

    let out = run_as(
        &dir,
        "writer",
        "echo login=$PGUSER; psql -v ON_ERROR_STOP=1 -qAtX \
         -c \"CREATE FUNCTION e2e_td_revoke_group.f() RETURNS int LANGUAGE sql AS 'SELECT 1'\" \
         -c 'REVOKE CREATE ON SCHEMA e2e_td_revoke_group FROM e2e_td_revoke_group' \
         -c \"SELECT 'acl=' || nspacl::text FROM pg_namespace \
              WHERE nspname = 'e2e_td_revoke_group'\"",
    );

    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    assert!(!stderr.contains("dbvalet:"), "stderr: {stderr}");
    assert_eq!(logins_named(printed(&stdout, "login")), 0);
    assert_eq!(
        superuser_count(
            "SELECT count(*) FROM pg_proc
             WHERE proname = 'f' AND pronamespace = to_regnamespace($1) AND proowner = to_regrole($1)",
            "e2e_td_revoke_group"
        ),
        1
    );
    assert_eq!(
        printed(&stdout, "acl"),
        "{e2e_td_revoke_group=U/e2e_td_revoke_group}"
    );
    assert_eq!(
        schema_acl("e2e_td_revoke_group"),
        "{e2e_td_revoke_group=U/e2e_td_revoke_group}"
    );
    assert_eq!(create_grants_to_group("e2e_td_revoke_group"), 0);
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_write_run_that_revokes_create_on_its_own_schema_is_torn_down_and_the_group_lacks_it() {
    let dir = project_with_writer("e2e-td-own", "CREATEROLE");
    superuser_sql(
        "DROP SCHEMA IF EXISTS e2e_td_own_scratch CASCADE;
         GRANT CREATE ON DATABASE postgres TO e2e_td_own_group;",
    );

    let out = run_as(
        &dir,
        "writer",
        "echo login=$PGUSER; psql -v ON_ERROR_STOP=1 -qAtX \
         -c 'CREATE SCHEMA e2e_td_own_scratch' \
         -c \"CREATE FUNCTION e2e_td_own_scratch.f() RETURNS int LANGUAGE sql AS 'SELECT 1'\" \
         -c 'REVOKE CREATE ON SCHEMA e2e_td_own_scratch FROM CURRENT_USER' \
         -c \"SELECT 'acl=' || nspacl::text FROM pg_namespace \
              WHERE nspname = 'e2e_td_own_scratch'\"",
    );
    let acl_after = schema_acl("e2e_td_own_scratch");
    let function_owner_is_group = superuser_count(
        "SELECT count(*) FROM pg_proc
         WHERE proname = 'f' AND pronamespace = 'e2e_td_own_scratch'::regnamespace
           AND proowner = to_regrole($1)",
        "e2e_td_own_group",
    );
    let schema_owner_is_group = superuser_count(
        "SELECT count(*) FROM pg_namespace
         WHERE nspname = 'e2e_td_own_scratch' AND nspowner = to_regrole($1)",
        "e2e_td_own_group",
    );
    superuser_sql(
        "DROP SCHEMA IF EXISTS e2e_td_own_scratch CASCADE;
         REVOKE CREATE ON DATABASE postgres FROM e2e_td_own_group;",
    );

    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    let login_name = printed(&stdout, "login");
    assert!(out.status.success(), "stderr: {stderr}");
    assert!(!stderr.contains("dbvalet:"), "stderr: {stderr}");
    assert_eq!(logins_named(login_name), 0);
    assert_eq!(function_owner_is_group, 1);
    assert_eq!(schema_owner_is_group, 1);
    assert_eq!(
        printed(&stdout, "acl"),
        format!("{{{login_name}=U/{login_name}}}")
    );
    assert_eq!(acl_after, "{e2e_td_own_group=U/e2e_td_own_group}");
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_write_run_that_creates_its_own_schema_hands_it_to_the_group_with_create_intact() {
    let dir = project_with_writer("e2e-td-keep", "CREATEROLE");
    superuser_sql(
        "DROP SCHEMA IF EXISTS e2e_td_keep_scratch CASCADE;
         GRANT CREATE ON DATABASE postgres TO e2e_td_keep_group;",
    );

    let out = run_as(
        &dir,
        "writer",
        "echo login=$PGUSER; psql -v ON_ERROR_STOP=1 -qAtX \
         -c 'CREATE SCHEMA e2e_td_keep_scratch' \
         -c \"CREATE FUNCTION e2e_td_keep_scratch.f() RETURNS int LANGUAGE sql AS 'SELECT 1'\"",
    );
    let acl_after = schema_acl("e2e_td_keep_scratch");
    let schema_owner_is_group = superuser_count(
        "SELECT count(*) FROM pg_namespace
         WHERE nspname = 'e2e_td_keep_scratch' AND nspowner = to_regrole($1)",
        "e2e_td_keep_group",
    );
    let group_can_create = superuser_count(
        "SELECT count(*) FROM pg_namespace
         WHERE nspname = 'e2e_td_keep_scratch' AND has_schema_privilege($1, oid, 'CREATE')",
        "e2e_td_keep_group",
    );
    superuser_sql(
        "DROP SCHEMA IF EXISTS e2e_td_keep_scratch CASCADE;
         REVOKE CREATE ON DATABASE postgres FROM e2e_td_keep_group;",
    );

    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    assert!(!stderr.contains("dbvalet:"), "stderr: {stderr}");
    assert_eq!(logins_named(printed(&stdout, "login")), 0);
    assert_eq!(schema_owner_is_group, 1);
    assert_eq!(acl_after, "default");
    assert_eq!(group_can_create, 1);
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn gc_after_a_killed_write_run_that_revoked_its_groups_create_drops_the_login() {
    let dir = project_with_writer("e2e-td-revoke-gc", "CREATEROLE");

    // The child kills dbvalet itself, so the run ends without its teardown.
    let killed = run_as(
        &dir,
        "writer",
        "echo login=$PGUSER; psql -v ON_ERROR_STOP=1 -qAtX \
         -c \"CREATE FUNCTION e2e_td_revoke_gc_group.f() RETURNS int LANGUAGE sql \
              AS 'SELECT 1'\" \
         -c 'REVOKE CREATE ON SCHEMA e2e_td_revoke_gc_group FROM e2e_td_revoke_gc_group' \
         && kill -9 $PPID",
    );
    let swept = gc_in(&dir);

    let killed_stdout = text(&killed.stdout);
    let login_name = printed(&killed_stdout, "login");
    assert_eq!(killed.status.code(), None, "the run wasn't killed");
    assert!(swept.status.success(), "stderr: {}", text(&swept.stderr));
    assert!(
        text(&swept.stdout).contains(&format!(
            "`e2e-td-revoke-gc`: dropped the leftover login `{login_name}`\n"
        )),
        "stdout: {}",
        text(&swept.stdout)
    );
    assert_eq!(logins_named(login_name), 0);
    assert_eq!(
        schema_acl("e2e_td_revoke_gc_group"),
        "{e2e_td_revoke_gc_group=U/e2e_td_revoke_gc_group}"
    );
}

/// A schema owned by a role the admin can't act as, named with a terminal escape that dbvalet must
/// never print.
const THIRD_SCHEMA: &str = "\"e2e_td_third_\x1b[31m\"";

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_write_run_whose_function_sits_where_the_admin_cant_grant_create_gives_oids_and_the_fix() {
    let dir = project_with_writer("e2e-td-third", "CREATEROLE");
    superuser_sql(&format!(
        "DROP SCHEMA IF EXISTS {THIRD_SCHEMA} CASCADE;
         DROP ROLE IF EXISTS e2e_td_third_owner;
         CREATE ROLE e2e_td_third_owner NOLOGIN;
         CREATE SCHEMA {THIRD_SCHEMA} AUTHORIZATION e2e_td_third_owner;
         GRANT USAGE, CREATE ON SCHEMA {THIRD_SCHEMA} TO e2e_td_third_group;"
    ));

    // The schema's owner, not the run, takes the group's CREATE away after the function exists.
    let out = run_as(
        &dir,
        "writer",
        &format!(
            "echo login=$PGUSER; psql -v ON_ERROR_STOP=1 -qAtX \
             -c 'CREATE FUNCTION {THIRD_SCHEMA}.f() RETURNS int LANGUAGE sql AS $$SELECT 1$$' \
             && psql '{SUPERUSER_URL}' -v ON_ERROR_STOP=1 -qAtX \
             -c 'REVOKE CREATE ON SCHEMA {THIRD_SCHEMA} FROM e2e_td_third_group'"
        ),
    );
    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    let login_name = printed(&stdout, "login");
    let left_behind = logins_named(login_name);
    superuser_sql(&format!(
        "REASSIGN OWNED BY \"{login_name}\" TO \"e2e_td_third_group\"; \
         DROP OWNED BY \"{login_name}\"; DROP ROLE \"{login_name}\";"
    ));
    let dropped_by_the_suggested_sql = logins_named(login_name);
    superuser_sql(&format!("DROP SCHEMA IF EXISTS {THIRD_SCHEMA} CASCADE;"));

    assert!(out.status.success(), "stderr: {stderr}");
    assert_eq!(left_behind, 1);
    assert!(stderr.contains("dbvalet:"), "stderr: {stderr}");
    assert!(
        stderr.contains("SELECT oid, nspname FROM pg_namespace WHERE oid IN ("),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("(SQLSTATE DV001)"), "stderr: {stderr}");
    assert!(!stderr.contains("e2e_td_third_\x1b"), "stderr: {stderr:?}");
    assert!(!stderr.contains('\x1b'), "stderr: {stderr:?}");
    assert!(
        stderr.contains(&format!(
            "REASSIGN OWNED BY \"{login_name}\" TO \"e2e_td_third_group\"; \
             DROP OWNED BY \"{login_name}\"; DROP ROLE \"{login_name}\";"
        )),
        "stderr: {stderr}"
    );
    assert!(
        !stderr.contains("pw-e2e-td-third-admin"),
        "stderr: {stderr}"
    );
    assert_eq!(dropped_by_the_suggested_sql, 0);
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_refused_handover_for_a_group_named_with_a_backslash_prints_a_fix_for_that_exact_group() {
    let dir = project_with_reader_and_admin("e2e-td-backslash", "CREATEROLE");
    superuser_sql(
        "DROP SCHEMA IF EXISTS e2e_td_bs_third CASCADE;
         DROP ROLE IF EXISTS \"e2e_td_bs\\group\";
         DROP ROLE IF EXISTS e2e_td_bs_owner;
         CREATE ROLE \"e2e_td_bs\\group\" NOLOGIN;
         GRANT \"e2e_td_bs\\group\" TO e2e_td_backslash WITH ADMIN OPTION;
         CREATE ROLE e2e_td_bs_owner NOLOGIN;
         CREATE SCHEMA e2e_td_bs_third AUTHORIZATION e2e_td_bs_owner;
         GRANT USAGE, CREATE ON SCHEMA e2e_td_bs_third TO \"e2e_td_bs\\group\";",
    );
    std::fs::write(
        dir.join("dbvalet.toml"),
        "[databases.e2e-td-backslash.roles]\n\
         writer = { member_of = \"e2e_td_bs\\\\group\", read_only = false }\n",
    )
    .unwrap();

    // The schema's owner, not the run, takes the group's CREATE away after the function exists.
    let out = run_as(
        &dir,
        "writer",
        &format!(
            "echo login=$PGUSER; psql -v ON_ERROR_STOP=1 -qAtX \
             -c 'CREATE FUNCTION e2e_td_bs_third.f() RETURNS int LANGUAGE sql AS $$SELECT 1$$' \
             && psql '{SUPERUSER_URL}' -v ON_ERROR_STOP=1 -qAtX \
             -c 'REVOKE CREATE ON SCHEMA e2e_td_bs_third FROM \"e2e_td_bs\\group\"'"
        ),
    );
    let stderr = text(&out.stderr);
    let login_name = printed(&text(&out.stdout), "login").to_owned();
    let fix = format!(
        "REASSIGN OWNED BY \"{login_name}\" TO \"e2e_td_bs\\group\"; \
         DROP OWNED BY \"{login_name}\"; DROP ROLE \"{login_name}\";"
    );
    let printed_fix = stderr.contains(&fix);
    let ran = Command::new("psql")
        .args([SUPERUSER_URL, "-v", "ON_ERROR_STOP=1", "-c", &fix])
        .output()
        .unwrap();
    let owned_by_the_group = superuser_count(
        "SELECT count(*) FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner
         WHERE p.pronamespace = 'e2e_td_bs_third'::regnamespace AND r.rolname = $1",
        "e2e_td_bs\\group",
    );
    let left_behind = logins_named(&login_name);
    superuser_sql("DROP SCHEMA IF EXISTS e2e_td_bs_third CASCADE;");

    assert!(out.status.success(), "stderr: {stderr}");
    assert!(stderr.contains("(SQLSTATE DV001)"), "stderr: {stderr}");
    assert!(printed_fix, "no {fix:?} in stderr: {stderr}");
    assert!(ran.status.success(), "{fix}: {}", text(&ran.stderr));
    assert_eq!(owned_by_the_group, 1);
    assert_eq!(left_behind, 0);
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_write_run_that_shadows_a_catalog_function_in_the_admins_search_path_is_torn_down() {
    let dir = project_with_writer("e2e-td-shadow", "CREATEROLE");
    superuser_sql(
        "DROP FUNCTION IF EXISTS public.has_schema_privilege(oid, oid, text);
         GRANT CREATE ON SCHEMA public TO e2e_td_shadow_group;
         ALTER ROLE e2e_td_shadow SET search_path = public, pg_catalog;",
    );

    // Ahead of pg_catalog for the admin, the run's copy would say the group still has CREATE.
    let out = run_as(
        &dir,
        "writer",
        "echo login=$PGUSER; psql -v ON_ERROR_STOP=1 -qAtX \
         -c \"CREATE FUNCTION e2e_td_shadow_group.f() RETURNS int LANGUAGE sql AS 'SELECT 1'\" \
         -c 'REVOKE CREATE ON SCHEMA e2e_td_shadow_group FROM e2e_td_shadow_group' \
         -c \"CREATE FUNCTION public.has_schema_privilege(oid, oid, text) RETURNS boolean \
              LANGUAGE sql AS 'SELECT true'\"",
    );
    superuser_sql(
        "DROP FUNCTION IF EXISTS public.has_schema_privilege(oid, oid, text);
         REVOKE CREATE ON SCHEMA public FROM e2e_td_shadow_group;",
    );

    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    assert!(!stderr.contains("dbvalet:"), "stderr: {stderr}");
    assert_eq!(logins_named(printed(&stdout, "login")), 0);
    assert_eq!(
        schema_acl("e2e_td_shadow_group"),
        "{e2e_td_shadow_group=U/e2e_td_shadow_group}"
    );
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_write_run_that_leaves_a_prepared_transaction_is_torn_down_and_it_is_rolled_back() {
    assert_prepared_transactions_enabled();
    let dir = project_with_writer("e2e-td-prepared", "CREATEROLE");

    let out = run_as(
        &dir,
        "writer",
        "echo login=$PGUSER; psql -v ON_ERROR_STOP=1 -qAtX <<'SQL'
BEGIN;
CREATE TABLE e2e_td_prepared_group.t (id int);
PREPARE TRANSACTION 'e2e-td-prepared';
SQL",
    );

    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    assert!(!stderr.contains("dbvalet:"), "stderr: {stderr}");
    assert_eq!(logins_named(printed(&stdout, "login")), 0);
    assert_eq!(
        superuser_count(
            "SELECT count(*) FROM pg_prepared_xacts WHERE gid = $1",
            "e2e-td-prepared"
        ),
        0
    );
    assert_eq!(
        superuser_count(
            "SELECT count(*) FROM pg_tables WHERE schemaname = $1",
            "e2e_td_prepared_group"
        ),
        0
    );
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn gc_after_a_killed_write_run_that_left_a_prepared_transaction_drops_the_login() {
    assert_prepared_transactions_enabled();
    let dir = project_with_writer("e2e-td-prepared-gc", "CREATEROLE");

    // The child kills dbvalet itself, so the run ends without its teardown.
    let killed = run_as(
        &dir,
        "writer",
        "echo login=$PGUSER; psql -v ON_ERROR_STOP=1 -qAtX <<'SQL' && kill -9 $PPID
BEGIN;
CREATE TABLE e2e_td_prepared_gc_group.t (id int);
PREPARE TRANSACTION 'e2e-td-prepared-gc';
SQL",
    );
    let swept = gc_in(&dir);

    let killed_stdout = text(&killed.stdout);
    let login_name = printed(&killed_stdout, "login");
    assert_eq!(killed.status.code(), None, "the run wasn't killed");
    assert!(swept.status.success(), "stderr: {}", text(&swept.stderr));
    assert!(
        text(&swept.stdout).contains(&format!(
            "`e2e-td-prepared-gc`: dropped the leftover login `{login_name}`\n"
        )),
        "stdout: {}",
        text(&swept.stdout)
    );
    assert_eq!(logins_named(login_name), 0);
    assert_eq!(
        superuser_count(
            "SELECT count(*) FROM pg_prepared_xacts WHERE gid = $1",
            "e2e-td-prepared-gc"
        ),
        0
    );
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_read_only_run_that_leaves_a_prepared_transaction_has_it_rolled_back() {
    assert_prepared_transactions_enabled();
    let dir = project_with_writer("e2e-td-prepared-reader", "CREATEROLE");

    let out = run_as(
        &dir,
        "reader",
        "echo login=$PGUSER; psql -v ON_ERROR_STOP=1 -qAtX <<'SQL'
BEGIN;
SELECT 1;
PREPARE TRANSACTION 'e2e-td-prepared-reader';
SQL",
    );

    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    assert!(!stderr.contains("dbvalet:"), "stderr: {stderr}");
    assert_eq!(logins_named(printed(&stdout, "login")), 0);
    assert_eq!(
        superuser_count(
            "SELECT count(*) FROM pg_prepared_xacts WHERE gid = $1",
            "e2e-td-prepared-reader"
        ),
        0
    );
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_superuser_admin_rolls_back_a_write_runs_prepared_transaction_and_drops_the_login() {
    assert_prepared_transactions_enabled();
    let dir = project_with_writer("e2e-td-prepared-super", "SUPERUSER");

    let out = run_as(
        &dir,
        "writer",
        "echo login=$PGUSER; psql -v ON_ERROR_STOP=1 -qAtX <<'SQL'
BEGIN;
CREATE TABLE e2e_td_prepared_super_group.t (id int);
PREPARE TRANSACTION 'e2e-td-prepared-super';
SQL",
    );

    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    assert!(!stderr.contains("dbvalet:"), "stderr: {stderr}");
    assert_eq!(logins_named(printed(&stdout, "login")), 0);
    assert_eq!(
        superuser_count(
            "SELECT count(*) FROM pg_prepared_xacts WHERE gid = $1",
            "e2e-td-prepared-super"
        ),
        0
    );
}

/// Prepares one transaction per awkward gid, each containing `tag`. Three hold a table lock, so
/// teardown can't drop the login without rolling them back; one of those has a multibyte
/// character, which must survive the round trip. The rest would run
/// `CREATE TABLE <group>.injected` if a gid were spliced into SQL unquoted.
fn hostile_gids_script(group: &str, tag: &str) -> String {
    format!(
        r#"echo login=$PGUSER; psql -v ON_ERROR_STOP=1 -qAtX <<'SQL'
BEGIN; CREATE TABLE {group}.a (); PREPARE TRANSACTION '{tag} it''s';
BEGIN; CREATE TABLE {group}.b (); PREPARE TRANSACTION '{tag} back\slash';
BEGIN; CREATE TABLE {group}.c (); PREPARE TRANSACTION '{tag} café';
BEGIN; PREPARE TRANSACTION '{tag} esc\''; CREATE TABLE {group}.injected (); --';
BEGIN; PREPARE TRANSACTION '{tag} semi; CREATE TABLE {group}.injected (); --';
BEGIN; PREPARE TRANSACTION '{tag} $$; CREATE TABLE {group}.injected (); $$';
BEGIN; PREPARE TRANSACTION '{tag} new
line; CREATE TABLE {group}.injected ();';
SQL
psql -qAtXc "SELECT 'prepared=' || count(*) FROM pg_prepared_xacts WHERE strpos(gid, '{tag}') > 0""#
    )
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn prepared_transactions_with_hostile_gids_are_rolled_back_and_nothing_else_runs() {
    assert_prepared_transactions_enabled();
    let dir = project_with_writer("e2e-td-gids", "CREATEROLE");

    let out = run_as(
        &dir,
        "writer",
        &hostile_gids_script("e2e_td_gids_group", "e2e-td-gids-std"),
    );

    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    assert!(!stderr.contains("dbvalet:"), "stderr: {stderr}");
    assert_eq!(printed(&stdout, "prepared"), "7", "stderr: {stderr}");
    assert_eq!(logins_named(printed(&stdout, "login")), 0);
    assert_eq!(
        superuser_count(
            "SELECT count(*) FROM pg_prepared_xacts WHERE strpos(gid, $1) > 0",
            "e2e-td-gids-std"
        ),
        0
    );
    assert_eq!(
        superuser_count(
            "SELECT count(*) FROM pg_tables WHERE schemaname = $1",
            "e2e_td_gids_group"
        ),
        0
    );
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn hostile_gids_are_rolled_back_for_an_admin_without_standard_conforming_strings() {
    assert_prepared_transactions_enabled();
    let dir = project_with_writer("e2e-td-gids-nonstd", "CREATEROLE");
    // PostgreSQL 19 refuses `off` (0A000), so from 19 the admin's literals are always standard.
    if server_version_num() < 190000 {
        superuser_sql("ALTER ROLE e2e_td_gids_nonstd SET standard_conforming_strings = off;");
    }

    let out = run_as(
        &dir,
        "writer",
        &hostile_gids_script("e2e_td_gids_nonstd_group", "e2e-td-gids-nonstd"),
    );

    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    assert!(!stderr.contains("dbvalet:"), "stderr: {stderr}");
    assert_eq!(printed(&stdout, "prepared"), "7", "stderr: {stderr}");
    assert_eq!(logins_named(printed(&stdout, "login")), 0);
    assert_eq!(
        superuser_count(
            "SELECT count(*) FROM pg_prepared_xacts WHERE strpos(gid, $1) > 0",
            "e2e-td-gids-nonstd"
        ),
        0
    );
    assert_eq!(
        superuser_count(
            "SELECT count(*) FROM pg_tables WHERE schemaname = $1",
            "e2e_td_gids_nonstd_group"
        ),
        0
    );
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_prepared_transaction_in_another_database_is_described_without_its_gid() {
    assert_prepared_transactions_enabled();
    if superuser_count(
        "SELECT count(*) FROM pg_database WHERE datname = $1",
        "e2e_td_other_db",
    ) == 0
    {
        superuser_sql("CREATE DATABASE e2e_td_other_db;");
    }
    let other_db_url = "postgresql://postgres:e2e-throwaway@localhost:5432/e2e_td_other_db";
    let dir = project_with_writer("e2e-td-other-db", "CREATEROLE");

    // An operator's session in the other database leaves a transaction prepared as the login
    // that holds a lock on its role, which the run's own database can't release. Its gid carries
    // the run's token and a terminal escape, neither of which dbvalet may print. The table is
    // named per login, so one an interrupted earlier attempt left prepared can't block this one.
    let out = run_as(
        &dir,
        "reader",
        &format!(
            "echo login=$PGUSER; echo token=$PGPASSWORD; \
             psql '{other_db_url}' -v ON_ERROR_STOP=1 -qAtX <<SQL
BEGIN;
CREATE TABLE \"$PGUSER\" ();
ALTER TABLE \"$PGUSER\" OWNER TO \"$PGUSER\";
SET LOCAL ROLE \"$PGUSER\";
PREPARE TRANSACTION 'e2e-td-other-$PGPASSWORD-\x1b[31m';
SQL"
        ),
    );
    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    let login_name = printed(&stdout, "login");
    let token = printed(&stdout, "token");
    let left_behind = logins_named(login_name);
    let run_logs: String = std::fs::read_dir(dir.join("state/dbvalet/runs"))
        .unwrap()
        .map(|entry| std::fs::read_to_string(entry.unwrap().path()).unwrap())
        .collect();
    runtime().block_on(async {
        let (client, connection) = tokio_postgres::connect(other_db_url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(connection);
        client
            .batch_execute(&format!(
                "ROLLBACK PREPARED 'e2e-td-other-{token}-\x1b[31m'"
            ))
            .await
            .unwrap();
    });
    superuser_sql(&format!("DROP ROLE IF EXISTS \"{login_name}\";"));

    assert!(out.status.success(), "stderr: {stderr}");
    assert_eq!(left_behind, 1);
    assert!(stderr.contains("dbvalet:"), "stderr: {stderr}");
    assert!(stderr.contains("\"e2e_td_other_db\""), "stderr: {stderr}");
    assert!(
        stderr.contains(&format!(
            "SELECT gid FROM pg_prepared_xacts WHERE owner = '{login_name}'"
        )),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("ROLLBACK PREPARED"), "stderr: {stderr}");
    assert!(!stderr.contains("e2e-td-other-"), "stderr: {stderr}");
    assert!(!stderr.contains(token), "stderr: {stderr}");
    assert!(!stderr.contains('\x1b'), "stderr: {stderr:?}");
    assert!(!run_logs.is_empty());
    assert!(!run_logs.contains(token), "run log: {run_logs}");
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_prepared_transaction_in_a_database_named_with_terminal_controls_names_it_escaped() {
    assert_prepared_transactions_enabled();
    // PostgreSQL 19 refuses a newline in a database name, so this one holds ESC and a tab.
    let database = "e2e_td_odd\x1b[2J\tdb";
    if superuser_count(
        "SELECT count(*) FROM pg_database WHERE datname = $1",
        database,
    ) == 0
    {
        superuser_sql(&format!("CREATE DATABASE \"{database}\";"));
    }
    let other_db_url = "postgresql://postgres:e2e-throwaway@localhost:5432/e2e_td_odd%1B%5B2J%09db";
    let dir = project_with_writer("e2e-td-odd-db", "CREATEROLE");

    // The table and gid are named per login, so a transaction an interrupted earlier attempt left
    // prepared can't block this one.
    let out = run_as(
        &dir,
        "reader",
        &format!(
            "echo login=$PGUSER; \
             psql '{other_db_url}' -v ON_ERROR_STOP=1 -qAtX <<SQL
BEGIN;
CREATE TABLE \"$PGUSER\" ();
ALTER TABLE \"$PGUSER\" OWNER TO \"$PGUSER\";
SET LOCAL ROLE \"$PGUSER\";
PREPARE TRANSACTION 'e2e-td-odd-$PGUSER';
SQL"
        ),
    );
    let stderr = text(&out.stderr);
    let login_name = printed(&text(&out.stdout), "login").to_owned();
    runtime().block_on(async {
        let (client, connection) = tokio_postgres::connect(other_db_url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(connection);
        client
            .batch_execute(&format!("ROLLBACK PREPARED 'e2e-td-odd-{login_name}'"))
            .await
            .unwrap();
    });
    superuser_sql(&format!("DROP ROLE IF EXISTS \"{login_name}\";"));

    assert!(out.status.success(), "stderr: {stderr}");
    assert!(
        stderr.contains(
            r#"In database U&"e2e_td_odd\001B[2J\0009db" it still has 1 prepared transaction(s)"#
        ),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("odd\x1b[2J"), "stderr: {stderr:?}");
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_write_run_is_torn_down_while_another_logins_transaction_stays_prepared_in_another_database() {
    assert_prepared_transactions_enabled();
    if superuser_count(
        "SELECT count(*) FROM pg_database WHERE datname = $1",
        "e2e_td_left_db",
    ) == 0
    {
        superuser_sql("CREATE DATABASE e2e_td_left_db;");
    }
    let left_db_url = "postgresql://postgres:e2e-throwaway@localhost:5432/e2e_td_left_db";
    let dir = project_with_writer("e2e-td-left", "CREATEROLE");
    // Stands in for an earlier run's login in the same group, whose run was stopped after it
    // prepared a transaction in another database. Named per attempt, so what an interrupted
    // earlier attempt of this test left can't collide with it.
    let attempt = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let earlier_login = format!("e2e_td_left_{attempt}");
    superuser_sql(&format!(
        "CREATE ROLE {earlier_login} LOGIN IN ROLE e2e_td_left_group;"
    ));
    superuser_sql_in(
        left_db_url,
        &format!(
            "BEGIN;
             CREATE TABLE {earlier_login} ();
             ALTER TABLE {earlier_login} OWNER TO {earlier_login};
             SET LOCAL ROLE {earlier_login};
             PREPARE TRANSACTION '{earlier_login}';"
        ),
    );

    let out = run_as(
        &dir,
        "writer",
        "echo login=$PGUSER; psql -v ON_ERROR_STOP=1 -qAtXc 'CREATE TABLE e2e_td_left_group.t ()'",
    );
    let left_behind = logins_named(printed(&text(&out.stdout), "login"));
    superuser_sql_in(
        left_db_url,
        &format!("ROLLBACK PREPARED '{earlier_login}';"),
    );
    superuser_sql(&format!("DROP ROLE {earlier_login};"));

    let stderr = text(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    assert!(!stderr.contains("dbvalet:"), "stderr: {stderr}");
    assert_eq!(left_behind, 0);
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_prepared_transaction_whose_gid_isnt_utf8_on_a_sql_ascii_database_is_rolled_back() {
    assert_prepared_transactions_enabled();
    create_sql_ascii_database();
    create_reader_group();
    let drop_admin_grants = drop_owned_if_exists("e2e_td_ascii");
    superuser_sql(&format!(
        "{drop_admin_grants}
         DROP ROLE IF EXISTS e2e_td_ascii;
         CREATE ROLE e2e_td_ascii LOGIN CREATEROLE PASSWORD 'pw-e2e-td-ascii-admin';
         GRANT dbvalet_reader TO e2e_td_ascii WITH ADMIN OPTION;"
    ));
    let stored = login(
        "e2e-td-ascii",
        "postgresql://e2e_td_ascii:pw-e2e-td-ascii-admin@localhost:5432/e2e_td_ascii_db",
    );
    assert!(stored.status.success(), "login: {}", text(&stored.stderr));
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("e2e-td-ascii");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("dbvalet.toml"),
        "[databases.e2e-td-ascii.roles]\n\
         reader = { member_of = \"dbvalet_reader\", read_only = true }\n",
    )
    .unwrap();

    // SQL_ASCII stores the byte 0xff as it is, so the gid reaches dbvalet as text that isn't UTF-8.
    let out = run_as(
        &dir,
        "reader",
        "echo login=$PGUSER; psql -v ON_ERROR_STOP=1 -qAtX <<'SQL'
BEGIN;
PREPARE TRANSACTION E'e2e-td-ascii-\\xff';
SQL
psql -qAtXc \"SELECT 'prepared=' || count(*) FROM pg_prepared_xacts \
              WHERE starts_with(gid, 'e2e-td-ascii-')\"",
    );
    let left_prepared = superuser_count(
        "SELECT count(*) FROM pg_prepared_xacts WHERE starts_with(gid, $1)",
        "e2e-td-ascii-",
    );
    if left_prepared > 0 {
        runtime().block_on(async {
            let (client, connection) =
                tokio_postgres::connect(SQL_ASCII_DB_URL, tokio_postgres::NoTls)
                    .await
                    .unwrap();
            tokio::spawn(connection);
            client
                .batch_execute("ROLLBACK PREPARED E'e2e-td-ascii-\\xff'")
                .await
                .unwrap();
        });
    }

    let stdout = text(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    assert!(!stderr.contains("dbvalet:"), "stderr: {stderr}");
    assert_eq!(printed(&stdout, "prepared"), "1", "stderr: {stderr}");
    assert_eq!(logins_named(printed(&stdout, "login")), 0);
    assert_eq!(left_prepared, 0);
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_write_run_whose_own_schema_name_isnt_utf8_on_a_sql_ascii_database_is_torn_down() {
    create_sql_ascii_database();
    create_reader_group();
    superuser_sql_in(
        SQL_ASCII_DB_URL,
        "DO $$ DECLARE leftover name; BEGIN
             FOR leftover IN SELECT nspname FROM pg_namespace
                             WHERE starts_with(nspname::text, 'e2e_td_asciiw_') LOOP
                 EXECUTE format('DROP SCHEMA %I CASCADE', leftover);
             END LOOP;
         END $$;",
    );
    let drop_admin_grants = drop_owned_if_exists("e2e_td_asciiw");
    let drop_group_grants = drop_owned_if_exists("e2e_td_asciiw_group");
    superuser_sql(&format!(
        "{drop_admin_grants}
         {drop_group_grants}
         DROP ROLE IF EXISTS e2e_td_asciiw;
         DROP ROLE IF EXISTS e2e_td_asciiw_group;
         CREATE ROLE e2e_td_asciiw LOGIN CREATEROLE PASSWORD 'pw-e2e-td-asciiw-admin';
         GRANT dbvalet_reader TO e2e_td_asciiw WITH ADMIN OPTION;
         CREATE ROLE e2e_td_asciiw_group NOLOGIN;
         GRANT e2e_td_asciiw_group TO e2e_td_asciiw WITH ADMIN OPTION;
         GRANT CREATE ON DATABASE e2e_td_ascii_db TO e2e_td_asciiw_group;"
    ));
    let stored = login(
        "e2e-td-asciiw",
        "postgresql://e2e_td_asciiw:pw-e2e-td-asciiw-admin@localhost:5432/e2e_td_ascii_db",
    );
    assert!(stored.status.success(), "login: {}", text(&stored.stderr));
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("e2e-td-asciiw");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("dbvalet.toml"),
        "[databases.e2e-td-asciiw.roles]\n\
         reader = { member_of = \"dbvalet_reader\", read_only = true }\n\
         writer = { member_of = \"e2e_td_asciiw_group\", read_only = false }\n",
    )
    .unwrap();

    // The schema name ends in the byte 0xe9 (LATIN1 é), which isn't UTF-8 on its own. The client
    // says SQL_ASCII so the server takes the byte as it is.
    let out = run_as(
        &dir,
        "writer",
        r#"echo login=$PGUSER; printf '%s\n' \
             "SET client_encoding = 'SQL_ASCII';" \
             "CREATE SCHEMA \"e2e_td_asciiw_caf$(printf '\351')\";" \
             "CREATE FUNCTION \"e2e_td_asciiw_caf$(printf '\351')\".f() RETURNS int
                  LANGUAGE sql AS 'SELECT 1';" \
             | psql -v ON_ERROR_STOP=1 -qAtX"#,
    );
    let schemas_owned_by_group_with_create = superuser_count_in(
        SQL_ASCII_DB_URL,
        "SELECT count(*) FROM pg_namespace
         WHERE starts_with(nspname::text, 'e2e_td_asciiw_caf') AND nspacl IS NULL
           AND nspowner = to_regrole($1) AND has_schema_privilege($1, oid, 'CREATE')",
        "e2e_td_asciiw_group",
    );
    let functions_owned_by_group = superuser_count_in(
        SQL_ASCII_DB_URL,
        "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
         WHERE starts_with(n.nspname::text, 'e2e_td_asciiw_caf') AND p.proowner = to_regrole($1)",
        "e2e_td_asciiw_group",
    );
    superuser_sql_in(
        SQL_ASCII_DB_URL,
        "DO $$ DECLARE leftover name; BEGIN
             FOR leftover IN SELECT nspname FROM pg_namespace
                             WHERE starts_with(nspname::text, 'e2e_td_asciiw_') LOOP
                 EXECUTE format('DROP SCHEMA %I CASCADE', leftover);
             END LOOP;
         END $$;
         REVOKE CREATE ON DATABASE e2e_td_ascii_db FROM e2e_td_asciiw_group;",
    );

    let stdout = text(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    assert!(!stderr.contains("dbvalet:"), "stderr: {stderr}");
    assert_eq!(logins_named(printed(&stdout, "login")), 0);
    assert_eq!(schemas_owned_by_group_with_create, 1);
    assert_eq!(functions_owned_by_group, 1);
}

/// Drops every schema whose name starts with `prefix`, whatever the rest of its name holds.
fn drop_schemas_starting_with(prefix: &str) {
    superuser_sql(&format!(
        "DO $$ DECLARE leftover name; BEGIN
             FOR leftover IN SELECT nspname FROM pg_namespace
                             WHERE starts_with(nspname::text, '{prefix}') LOOP
                 EXECUTE format('DROP SCHEMA %I CASCADE', leftover);
             END LOOP;
         END $$;"
    ));
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_write_run_that_names_its_groups_schema_with_its_token_is_torn_down_without_printing_it() {
    drop_schemas_starting_with("e2e_td_leak_");
    let dir = project_with_writer("e2e-td-leak", "CREATEROLE");
    superuser_sql("GRANT CREATE ON DATABASE postgres TO e2e_td_leak_group;");

    // The plain REASSIGN OWNED fails naming the schema, which carries the token and an escape.
    let out = run_as(
        &dir,
        "writer",
        "echo login=$PGUSER; echo token=$PGPASSWORD; psql -v ON_ERROR_STOP=1 -qAtX <<SQL
ALTER SCHEMA e2e_td_leak_group RENAME TO \"e2e_td_leak_\x1b[31m_$PGPASSWORD\";
CREATE FUNCTION \"e2e_td_leak_\x1b[31m_$PGPASSWORD\".f() RETURNS int LANGUAGE sql AS 'SELECT 1';
REVOKE CREATE ON SCHEMA \"e2e_td_leak_\x1b[31m_$PGPASSWORD\" FROM e2e_td_leak_group;
SQL",
    );
    let functions_owned_by_group = superuser_count(
        "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
         WHERE starts_with(n.nspname::text, 'e2e_td_leak_') AND p.proowner = to_regrole($1)",
        "e2e_td_leak_group",
    );
    drop_schemas_starting_with("e2e_td_leak_");
    superuser_sql("REVOKE CREATE ON DATABASE postgres FROM e2e_td_leak_group;");

    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    let token = printed(&stdout, "token");
    assert!(out.status.success(), "stderr: {stderr}");
    assert!(!stderr.contains("dbvalet:"), "stderr: {stderr:?}");
    assert!(!stderr.contains(token), "stderr: {stderr:?}");
    assert!(!stderr.contains('\x1b'), "stderr: {stderr:?}");
    assert_eq!(logins_named(printed(&stdout, "login")), 0);
    assert_eq!(functions_owned_by_group, 1);
}

fn database_url(db: &str) -> String {
    format!("postgresql://postgres:e2e-throwaway@localhost:5432/{db}")
}

/// Like [`project_with_writer`], with the CREATEROLE admin `<alias>` (with `-` as `_`) working
/// in database `db`, created if missing. The group `<admin>_group` owns no schema.
fn project_with_writer_in(alias: &str, db: &str) -> PathBuf {
    if superuser_count("SELECT count(*) FROM pg_database WHERE datname = $1", db) == 0 {
        superuser_sql(&format!("CREATE DATABASE {db};"));
    }
    create_reader_group();
    let admin = alias.replace('-', "_");
    let drop_admin_grants = drop_owned_if_exists(&admin);
    let drop_group_grants = drop_owned_if_exists(&format!("{admin}_group"));
    superuser_sql(&format!(
        "{drop_admin_grants}
         {drop_group_grants}
         DROP ROLE IF EXISTS {admin};
         DROP ROLE IF EXISTS {admin}_group;
         CREATE ROLE {admin} LOGIN CREATEROLE PASSWORD 'pw-{alias}-admin';
         GRANT dbvalet_reader TO {admin} WITH ADMIN OPTION;
         CREATE ROLE {admin}_group NOLOGIN;
         GRANT {admin}_group TO {admin} WITH ADMIN OPTION;"
    ));
    let stored = login(
        alias,
        &format!("postgresql://{admin}:pw-{alias}-admin@localhost:5432/{db}"),
    );
    assert!(stored.status.success(), "login: {}", text(&stored.stderr));
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(alias);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("dbvalet.toml"),
        format!(
            "[databases.{alias}.roles]\n\
             reader = {{ member_of = \"dbvalet_reader\", read_only = true }}\n\
             writer = {{ member_of = \"{admin}_group\", read_only = false }}\n"
        ),
    )
    .unwrap();
    dir
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_write_run_is_torn_down_where_the_operator_closed_pg_conversion() {
    let dir = project_with_writer_in("e2e-td-noconv", "e2e_td_noconv_db");
    // Catalog grants are per database, so the other tests' databases keep theirs.
    superuser_sql_in(
        &database_url("e2e_td_noconv_db"),
        "REVOKE SELECT ON pg_catalog.pg_conversion FROM PUBLIC;",
    );

    // The run creates nothing, so its drop needs no schema handover and no catalog read.
    let out = run_as(&dir, "writer", "echo login=$PGUSER");

    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    assert!(!stderr.contains("dbvalet:"), "stderr: {stderr}");
    assert_eq!(logins_named(printed(&stdout, "login")), 0);
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_write_run_that_gives_its_groups_schema_a_name_that_isnt_utf8_is_torn_down() {
    create_sql_ascii_database();
    create_reader_group();
    superuser_sql_in(
        SQL_ASCII_DB_URL,
        "DO $$ DECLARE leftover name; BEGIN
             FOR leftover IN SELECT nspname FROM pg_namespace
                             WHERE starts_with(nspname::text, 'e2e_td_asciig_') LOOP
                 EXECUTE format('DROP SCHEMA %I CASCADE', leftover);
             END LOOP;
         END $$;",
    );
    let drop_admin_grants = drop_owned_if_exists("e2e_td_asciig");
    let drop_group_grants = drop_owned_if_exists("e2e_td_asciig_group");
    superuser_sql(&format!(
        "{drop_admin_grants}
         {drop_group_grants}
         DROP ROLE IF EXISTS e2e_td_asciig;
         DROP ROLE IF EXISTS e2e_td_asciig_group;
         CREATE ROLE e2e_td_asciig LOGIN CREATEROLE PASSWORD 'pw-e2e-td-asciig-admin';
         GRANT dbvalet_reader TO e2e_td_asciig WITH ADMIN OPTION;
         CREATE ROLE e2e_td_asciig_group NOLOGIN;
         GRANT e2e_td_asciig_group TO e2e_td_asciig WITH ADMIN OPTION;
         GRANT CREATE ON DATABASE e2e_td_ascii_db TO e2e_td_asciig_group;"
    ));
    superuser_sql_in(
        SQL_ASCII_DB_URL,
        "CREATE SCHEMA e2e_td_asciig_group AUTHORIZATION e2e_td_asciig_group;",
    );
    let stored = login(
        "e2e-td-asciig",
        "postgresql://e2e_td_asciig:pw-e2e-td-asciig-admin@localhost:5432/e2e_td_ascii_db",
    );
    assert!(stored.status.success(), "login: {}", text(&stored.stderr));
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("e2e-td-asciig");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("dbvalet.toml"),
        "[databases.e2e-td-asciig.roles]\n\
         reader = { member_of = \"dbvalet_reader\", read_only = true }\n\
         writer = { member_of = \"e2e_td_asciig_group\", read_only = false }\n",
    )
    .unwrap();

    // The group keeps owning the schema, so the plain REASSIGN OWNED is refused, naming a schema
    // that ends in the byte 0xe9, which PostgreSQL can't convert for a UTF-8 client.
    let out = run_as(
        &dir,
        "writer",
        r#"echo login=$PGUSER; printf '%s\n' \
             "SET client_encoding = 'SQL_ASCII';" \
             "ALTER SCHEMA e2e_td_asciig_group RENAME TO \"e2e_td_asciig_caf$(printf '\351')\";" \
             "CREATE FUNCTION \"e2e_td_asciig_caf$(printf '\351')\".f() RETURNS int
                  LANGUAGE sql AS 'SELECT 1';" \
             "REVOKE CREATE ON SCHEMA \"e2e_td_asciig_caf$(printf '\351')\"
                  FROM e2e_td_asciig_group;" \
             | psql -v ON_ERROR_STOP=1 -qAtX"#,
    );
    let functions_owned_by_group = superuser_count_in(
        SQL_ASCII_DB_URL,
        "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
         WHERE starts_with(n.nspname::text, 'e2e_td_asciig_caf') AND p.proowner = to_regrole($1)",
        "e2e_td_asciig_group",
    );
    let stdout = text(&out.stdout);
    let login_name = printed(&stdout, "login").to_owned();
    let left_behind = logins_named(&login_name);
    // Dropping the schema takes the function with it, so a login left behind owns nothing.
    superuser_sql_in(
        SQL_ASCII_DB_URL,
        "DO $$ DECLARE leftover name; BEGIN
             FOR leftover IN SELECT nspname FROM pg_namespace
                             WHERE starts_with(nspname::text, 'e2e_td_asciig_') LOOP
                 EXECUTE format('DROP SCHEMA %I CASCADE', leftover);
             END LOOP;
         END $$;",
    );
    superuser_sql(&format!(
        "DROP ROLE IF EXISTS \"{login_name}\";
         REVOKE CREATE ON DATABASE e2e_td_ascii_db FROM e2e_td_asciig_group;"
    ));

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    assert!(!stderr.contains("dbvalet:"), "stderr: {stderr}");
    assert_eq!(left_behind, 0, "stderr: {stderr}");
    assert_eq!(functions_owned_by_group, 1);
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_write_run_is_torn_down_where_the_admin_cant_read_pg_prepared_xacts() {
    let dir = project_with_writer_in("e2e-td-noxacts", "e2e_td_noxacts_db");
    superuser_sql_in(
        &database_url("e2e_td_noxacts_db"),
        "REVOKE SELECT ON pg_catalog.pg_prepared_xacts FROM PUBLIC;",
    );
    let can_read = "SELECT count(*) FROM (SELECT) AS one
                    WHERE has_table_privilege($1, 'pg_catalog.pg_prepared_xacts', 'SELECT')";

    let out = run_as(&dir, "writer", "echo login=$PGUSER");

    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    assert!(!stderr.contains("dbvalet:"), "stderr: {stderr}");
    assert_eq!(logins_named(printed(&stdout, "login")), 0);
    // The view's grant is per database: other databases still let the admin read it.
    assert_eq!(
        superuser_count_in(
            &database_url("e2e_td_noxacts_db"),
            can_read,
            "e2e_td_noxacts"
        ),
        0
    );
    assert_eq!(superuser_count(can_read, "e2e_td_noxacts"), 1);
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_write_run_whose_admin_exits_on_error_is_torn_down_after_it_revokes_create() {
    let dir = project_with_writer("e2e-td-exit", "CREATEROLE");
    superuser_sql("ALTER ROLE e2e_td_exit SET exit_on_error = on;");

    let out = run_as(
        &dir,
        "writer",
        "echo login=$PGUSER; psql -v ON_ERROR_STOP=1 -qAtX \
         -c \"CREATE FUNCTION e2e_td_exit_group.f() RETURNS int LANGUAGE sql AS 'SELECT 1'\" \
         -c 'REVOKE CREATE ON SCHEMA e2e_td_exit_group FROM e2e_td_exit_group'",
    );
    superuser_sql("ALTER ROLE e2e_td_exit RESET exit_on_error;");

    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    assert!(!stderr.contains("dbvalet:"), "stderr: {stderr}");
    assert_eq!(logins_named(printed(&stdout, "login")), 0);
    // Any session may turn it off for itself, which is what teardown does.
    assert_eq!(
        superuser_count(
            "SELECT count(*) FROM pg_settings WHERE name = $1 AND context = 'user'",
            "exit_on_error"
        ),
        1
    );
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_write_run_that_gives_its_groups_schema_a_name_with_no_utf8_form_is_torn_down() {
    let win_db_url = database_url("e2e_td_win_db");
    if superuser_count(
        "SELECT count(*) FROM pg_database WHERE datname = $1",
        "e2e_td_win_db",
    ) == 0
    {
        superuser_sql(
            "CREATE DATABASE e2e_td_win_db ENCODING 'WIN1252' LC_COLLATE 'C' LC_CTYPE 'C'
                 TEMPLATE template0;",
        );
    }
    let drop_leftovers = "DO $$ DECLARE leftover name; BEGIN
             FOR leftover IN SELECT nspname FROM pg_namespace
                             WHERE starts_with(nspname::text, 'e2e_td_win_') LOOP
                 EXECUTE format('DROP SCHEMA %I CASCADE', leftover);
             END LOOP;
         END $$;";
    superuser_sql_in(&win_db_url, drop_leftovers);
    let dir = project_with_writer_in("e2e-td-win", "e2e_td_win_db");
    superuser_sql("GRANT CREATE ON DATABASE e2e_td_win_db TO e2e_td_win_group;");
    superuser_sql_in(
        &win_db_url,
        "CREATE SCHEMA e2e_td_win_group AUTHORIZATION e2e_td_win_group;",
    );

    // WIN1252 has no character for the byte 0x81, so PostgreSQL can't convert the plain
    // REASSIGN OWNED's refusal, which names the schema, for a UTF-8 client.
    let out = run_as(
        &dir,
        "writer",
        r#"echo login=$PGUSER; printf '%s\n' \
             "SET client_encoding = 'WIN1252';" \
             "ALTER SCHEMA e2e_td_win_group RENAME TO \"e2e_td_win_x$(printf '\201')\";" \
             "CREATE FUNCTION \"e2e_td_win_x$(printf '\201')\".f() RETURNS int
                  LANGUAGE sql AS 'SELECT 1';" \
             "REVOKE CREATE ON SCHEMA \"e2e_td_win_x$(printf '\201')\" FROM e2e_td_win_group;" \
             | psql -v ON_ERROR_STOP=1 -qAtX"#,
    );
    let functions_owned_by_group = superuser_count_in(
        &win_db_url,
        "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
         WHERE starts_with(n.nspname::text, 'e2e_td_win_x') AND p.proowner = to_regrole($1)",
        "e2e_td_win_group",
    );
    let stdout = text(&out.stdout);
    let login_name = printed(&stdout, "login").to_owned();
    let left_behind = logins_named(&login_name);
    // Dropping the schema takes the function with it, so a login left behind owns nothing.
    superuser_sql_in(&win_db_url, drop_leftovers);
    superuser_sql(&format!(
        "DROP ROLE IF EXISTS \"{login_name}\";
         REVOKE CREATE ON DATABASE e2e_td_win_db FROM e2e_td_win_group;"
    ));

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    assert!(!stderr.contains("dbvalet:"), "stderr: {stderr}");
    assert_eq!(left_behind, 0, "stderr: {stderr}");
    assert_eq!(functions_owned_by_group, 1);
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn gc_after_a_killed_write_run_whose_admin_exits_on_error_drops_the_login() {
    let dir = project_with_writer("e2e-td-exit-gc", "CREATEROLE");
    superuser_sql("ALTER ROLE e2e_td_exit_gc SET exit_on_error = on;");

    // The child kills dbvalet itself, so the run ends without its teardown.
    let killed = run_as(
        &dir,
        "writer",
        "echo login=$PGUSER; psql -v ON_ERROR_STOP=1 -qAtX \
         -c \"CREATE FUNCTION e2e_td_exit_gc_group.f() RETURNS int LANGUAGE sql AS 'SELECT 1'\" \
         -c 'REVOKE CREATE ON SCHEMA e2e_td_exit_gc_group FROM e2e_td_exit_gc_group' \
         && kill -9 $PPID",
    );
    let swept = gc_in(&dir);
    superuser_sql("ALTER ROLE e2e_td_exit_gc RESET exit_on_error;");

    let login_name = printed(&text(&killed.stdout), "login").to_owned();
    assert_eq!(killed.status.code(), None, "the run wasn't killed");
    assert!(swept.status.success(), "stderr: {}", text(&swept.stderr));
    assert_eq!(logins_named(&login_name), 0);
}
