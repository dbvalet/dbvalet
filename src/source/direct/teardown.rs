//! What a run can leave behind that stops `REASSIGN OWNED` or `DROP ROLE`, cleared before the
//! drop: prepared transactions holding locks, and schemas whose CREATE the group lacks.

use postgres_protocol::escape::escape_literal;
use tokio_postgres::Client;
use tokio_postgres::error::{Severity, SqlState};

use super::{CREATEROLE_SELF_GRANT_VERSION_NUM, describe_sql_error, quote_ident, quote_literal};

/// Why a login wasn't dropped.
#[derive(Debug)]
pub(super) struct DropFailure {
    pub(super) reason: String,
    /// `RESET ROLE` failed, so the connection may still be acting as the login, and must not
    /// run anything else.
    pub(super) connection_unusable: bool,
}

impl From<String> for DropFailure {
    fn from(reason: String) -> Self {
        Self {
            reason,
            connection_unusable: false,
        }
    }
}

/// Teardown runs where the run could create functions and operators. With only `pg_catalog`
/// (and the admin's own temporary schema, last) on the path, none of them can stand in for
/// the catalog's own in what the admin runs. The connection is closed after teardown.
pub(super) async fn pin_search_path(client: &Client) -> Result<(), String> {
    client
        .batch_execute("SET search_path = pg_catalog, pg_temp")
        .await
        .map_err(|err| describe_sql_error(&err))
}

/// The login's prepared transactions in this database, whose gids only a connection here can
/// finish. Each gid comes back as its bytes: on a SQL_ASCII database it needn't be UTF-8, and
/// converting to SQL_ASCII passes any encoding's bytes through unchanged.
const PREPARED_HERE: &str = "
    SELECT convert_to(gid, 'SQL_ASCII')
    FROM pg_prepared_xacts
    WHERE owner = $1 AND database = current_database()";

/// Rolls back the login's prepared transactions in this database. Each holds its locks, on the
/// login's role among them, until it is finished, so `DROP ROLE` would wait on it.
pub(super) async fn roll_back_prepared(client: &Client, user: &str) -> Result<(), DropFailure> {
    let gids: Vec<Vec<u8>> = client
        .query(PREPARED_HERE, &[&user])
        .await
        .map_err(|err| describe_sql_error(&err))?
        .iter()
        .map(|row| row.get(0))
        .collect();
    if gids.is_empty() {
        return Ok(());
    }
    let admin = client
        .query_one(
            "SELECT current_setting('is_superuser')::bool,
                    current_setting('server_version_num')::int",
            &[],
        )
        .await
        .map_err(|err| describe_sql_error(&err))?;
    let (superuser, version_num): (bool, i32) = (admin.get(0), admin.get(1));
    let login = quote_ident(user);
    // Even a superuser rolls back as the login, so PostgreSQL checks, as each rollback runs, that
    // the transaction with that gid is still the login's. Mint gives a non-superuser admin
    // INHERIT on the login, and ADMIN as its creator, but not the SET that SET ROLE needs from
    // 16; before 16, membership is enough.
    if !superuser && version_num >= CREATEROLE_SELF_GRANT_VERSION_NUM {
        client
            .batch_execute(&format!("GRANT {login} TO CURRENT_USER WITH SET TRUE"))
            .await
            .map_err(|err| describe_sql_error(&err))?;
    }
    client
        .batch_execute(&format!("SET ROLE {login}"))
        .await
        .map_err(|err| describe_sql_error(&err))?;
    let rolled_back = roll_back_each(client, user, &gids).await;
    if let Err(err) = client.batch_execute("RESET ROLE").await {
        let switched_back = format!(
            "couldn't switch back from it after rolling back its prepared transactions: {}",
            describe_sql_error(&err)
        );
        return Err(DropFailure {
            reason: match rolled_back {
                Ok(()) => switched_back,
                Err(rollback) => format!("{rollback}; then it {switched_back}"),
            },
            connection_unusable: true,
        });
    }
    Ok(rolled_back?)
}

/// Tries every gid, so one that fails doesn't keep the others' locks, and reports the first
/// failure. Stops once the connection has gone.
async fn roll_back_each(client: &Client, user: &str, gids: &[Vec<u8>]) -> Result<(), String> {
    let mut first_failure = None;
    for gid in gids {
        // One statement per query: ROLLBACK PREPARED refuses to run inside a transaction block.
        let Err(err) = client.batch_execute(&rollback_prepared_sql(gid)).await else {
            continue;
        };
        if let Some(failure) = rollback_failure(err.code()) {
            first_failure.get_or_insert(failure);
        }
        if connection_lost(client, &err) {
            break;
        }
    }
    match first_failure {
        None => Ok(()),
        Some(failure) => Err(format!(
            "couldn't roll back one of its prepared transactions ({failure}). A superuser can \
             list them with {}",
            list_prepared_sql(user)
        )),
    }
}

/// A FATAL or PANIC reply carries a SQLSTATE too, but the server closes the session after it.
fn connection_lost(client: &Client, err: &tokio_postgres::Error) -> bool {
    client.is_closed()
        || err.as_db_error().is_none_or(|db| {
            matches!(
                db.parsed_severity(),
                Some(Severity::Fatal | Severity::Panic)
            )
        })
}

/// What a failed rollback says, by its SQLSTATE alone: the server's message can quote the gid,
/// which the run chose. None when the transaction was already gone, finished by someone else
/// after it was listed.
fn rollback_failure(code: Option<&SqlState>) -> Option<String> {
    match code {
        Some(&SqlState::UNDEFINED_OBJECT) => None,
        Some(code) => Some(format!("SQLSTATE {}", code.code())),
        None => Some("the connection to PostgreSQL ended".to_owned()),
    }
}

/// The run chose `gid`. Spelling every byte as an escape keeps the literal plain ASCII, reads
/// the same whatever `standard_conforming_strings` is, and is byte-exact on a SQL_ASCII database.
fn rollback_prepared_sql(gid: &[u8]) -> String {
    let escaped: String = gid.iter().map(|byte| format!("\\x{byte:02x}")).collect();
    format!("ROLLBACK PREPARED E'{escaped}'")
}

/// So an operator can see the gids that dbvalet never prints.
fn list_prepared_sql(user: &str) -> String {
    format!(
        "SELECT gid FROM pg_prepared_xacts WHERE owner = {};",
        quote_literal(user)
    )
}

/// Schemas holding the login's objects that `REASSIGN OWNED` hands over only if the new owner
/// has CREATE on their schema (every catalog it reassigns with a namespace, except relations
/// and types), where the group lacks that CREATE. Superusers skip that check, so get no rows.
/// Besides the schema, it gives whether the login owns it, whether the login has CREATE there,
/// and whether the admin can grant it. `login` and `group` are SQL expressions for the role
/// names. Only `pg_catalog` is on the search path, which also settles the operators.
fn schemas_lacking_create(login: &str, group: &str) -> String {
    format!(
        "SELECT n.oid,
                n.nspname,
                n.nspowner = login.oid AS owned_by_login,
                pg_catalog.has_schema_privilege(login.oid, n.oid, 'CREATE') AS login_can_create,
                pg_catalog.has_schema_privilege(n.oid, 'CREATE WITH GRANT OPTION') AS grantable
         FROM pg_catalog.pg_namespace n
         JOIN pg_catalog.pg_roles login ON login.rolname = {login}
         JOIN pg_catalog.pg_roles grp ON grp.rolname = {group}
         WHERE NOT pg_catalog.current_setting('is_superuser')::pg_catalog.bool
           AND NOT pg_catalog.has_schema_privilege(grp.oid, n.oid, 'CREATE')
           AND (
                 EXISTS (SELECT FROM pg_catalog.pg_proc
                         WHERE pronamespace = n.oid AND proowner = login.oid)
              OR EXISTS (SELECT FROM pg_catalog.pg_operator
                         WHERE oprnamespace = n.oid AND oprowner = login.oid)
              OR EXISTS (SELECT FROM pg_catalog.pg_conversion
                         WHERE connamespace = n.oid AND conowner = login.oid)
              OR EXISTS (SELECT FROM pg_catalog.pg_collation
                         WHERE collnamespace = n.oid AND collowner = login.oid)
              OR EXISTS (SELECT FROM pg_catalog.pg_opclass
                         WHERE opcnamespace = n.oid AND opcowner = login.oid)
              OR EXISTS (SELECT FROM pg_catalog.pg_opfamily
                         WHERE opfnamespace = n.oid AND opfowner = login.oid)
              OR EXISTS (SELECT FROM pg_catalog.pg_ts_config
                         WHERE cfgnamespace = n.oid AND cfgowner = login.oid)
              OR EXISTS (SELECT FROM pg_catalog.pg_ts_dict
                         WHERE dictnamespace = n.oid AND dictowner = login.oid)
              OR EXISTS (SELECT FROM pg_catalog.pg_statistic_ext
                         WHERE stxnamespace = n.oid AND stxowner = login.oid)
           )"
    )
}

/// The gate before every write drop. It reads only what `REASSIGN OWNED` itself depends on, so a
/// drop that needs no handover needs no other catalog, such as `pg_language`.
fn count_schemas_lacking_create_sql() -> String {
    format!(
        "SELECT count(*) FROM ({}) AS needs",
        schemas_lacking_create("$1", "$2")
    )
}

/// Whether the drop needs [`schema_handover_sql`]. Only a count crosses the wire: on a SQL_ASCII
/// database a schema the run named needn't be UTF-8, so its name stays on the server.
pub(super) async fn needs_schema_handover(
    client: &Client,
    user: &str,
    group: &str,
) -> Result<bool, String> {
    let schemas: i64 = client
        .query_one(&count_schemas_lacking_create_sql(), &[&user, &group])
        .await
        .map_err(|err| describe_sql_error(&err))?
        .get(0);
    if schemas == 0 {
        return Ok(false);
    }
    // Read only now, so a drop that needs no handover never needs access to pg_language.
    let plpgsql: bool = client
        .query_one(
            "SELECT EXISTS (SELECT FROM pg_catalog.pg_language WHERE lanname = 'plpgsql')",
            &[],
        )
        .await
        .map_err(|err| describe_sql_error(&err))?
        .get(0);
    if !plpgsql {
        return Err(
            "its group needs CREATE on a schema to take over what it created there, and dbvalet \
             grants it with PL/pgSQL, which isn't installed in this database. A superuser can run \
             CREATE EXTENSION plpgsql;"
                .to_owned(),
        );
    }
    Ok(true)
}

/// `REASSIGN OWNED BY user TO group`, run on the server by schema OID, so no schema name ever
/// crosses the wire. Within the drop's transaction it first gives the group the login's own
/// schemas, so the owner's privileges, CREATE included, move with them. ALTER SCHEMA ... OWNER
/// needs only what REASSIGN OWNED already needed to hand them over: SET on the group, checked
/// before a write run, and CREATE on the database. Where the group still lacks CREATE, it holds
/// CREATE only while REASSIGN OWNED runs. If the admin can't grant it somewhere, the block fails,
/// giving those schemas' OIDs, not their names, which the run can choose, and the SQL a
/// superuser can run instead.
pub(super) fn schema_handover_sql(user: &str, group: &str) -> String {
    let superuser_fix = format!(
        "REASSIGN OWNED BY {login} TO {group}; DROP OWNED BY {login}; DROP ROLE {login};",
        login = quote_ident(user),
        group = quote_ident(group),
    );
    let body = format!(
        "DECLARE
             login_name pg_catalog.text := {login};
             group_name pg_catalog.text := {group};
             superuser_fix pg_catalog.text := {superuser_fix};
             lacking record;
             opened pg_catalog.oid[] := '{{}}';
             refused pg_catalog.oid[] := '{{}}';
             schema_oid pg_catalog.oid;
         BEGIN
             PERFORM pg_catalog.set_config('search_path', 'pg_catalog', true);
             FOR lacking IN {lacking} LOOP
                 IF lacking.owned_by_login THEN
                     EXECUTE pg_catalog.format('ALTER SCHEMA %I OWNER TO %I',
                                               lacking.nspname, group_name);
                     CONTINUE WHEN lacking.login_can_create;
                 END IF;
                 IF lacking.grantable THEN
                     EXECUTE pg_catalog.format('GRANT CREATE ON SCHEMA %I TO %I',
                                               lacking.nspname, group_name);
                     opened := opened || lacking.oid;
                 ELSE
                     refused := refused || lacking.oid;
                 END IF;
             END LOOP;
             IF pg_catalog.cardinality(refused) > 0 THEN
                 RAISE EXCEPTION USING
                     ERRCODE = 'insufficient_privilege',
                     MESSAGE = pg_catalog.format(
                         'its group %I lacks CREATE on the schemas with OID %s, which it needs to '
                         'take over the login''s functions or similar objects there, and the '
                         'admin can''t grant it. A superuser can list them with SELECT oid, '
                         'nspname FROM pg_namespace WHERE oid IN (%s); and hand them over and '
                         'drop the login in this database with: %s',
                         group_name, pg_catalog.array_to_string(refused, ', '),
                         pg_catalog.array_to_string(refused, ', '), superuser_fix);
             END IF;
             EXECUTE pg_catalog.format('REASSIGN OWNED BY %I TO %I', login_name, group_name);
             FOREACH schema_oid IN ARRAY opened LOOP
                 EXECUTE pg_catalog.format('REVOKE CREATE ON SCHEMA %I FROM %I',
                     (SELECT nspname FROM pg_catalog.pg_namespace WHERE oid = schema_oid),
                     group_name);
             END LOOP;
         END",
        login = escape_literal(user),
        group = escape_literal(group),
        superuser_fix = escape_literal(&superuser_fix),
        lacking = schemas_lacking_create("login_name", "group_name"),
    );
    format!("DO LANGUAGE plpgsql {}", escape_literal(&body))
}

/// After a drop failed: the databases where the login still has prepared transactions. One in
/// another database still locks the login's role, and only a connection there can finish it.
/// Database names come from operators, as a login can't create a database.
const PREPARED_ANYWHERE: &str = "
    SELECT convert_to(database::text, 'SQL_ASCII'), count(*)
    FROM pg_prepared_xacts
    WHERE owner = $1 AND database IS NOT NULL
    GROUP BY database
    ORDER BY database";

/// Words for each database where the login's prepared transactions may be holding its drop, and
/// how to finish them, or nothing when it has none. The gids are the run's choice, so they are
/// never printed.
pub(super) async fn prepared_transactions_note(
    client: &Client,
    user: &str,
) -> Result<String, String> {
    let rows = client
        .query(PREPARED_ANYWHERE, &[&user])
        .await
        .map_err(|err| describe_sql_error(&err))?;
    Ok(rows
        .iter()
        .map(|row| {
            let (database, count): (Vec<u8>, i64) = (row.get(0), row.get(1));
            let database = quote_ident(&String::from_utf8_lossy(&database));
            format!(
                ". In database {database} it still has {count} prepared transaction(s), which \
                 hold locks until they are finished: as a superuser, connect to {database}, list \
                 them with {list} and run ROLLBACK PREPARED with each gid",
                list = list_prepared_sql(user),
            )
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_byte_of_a_gid_is_spelled_as_an_escape() {
        assert_eq!(
            rollback_prepared_sql(b"ab-1"),
            "ROLLBACK PREPARED E'\\x61\\x62\\x2d\\x31'"
        );
    }

    #[test]
    fn quotes_backslashes_semicolons_dollars_and_newlines_in_a_gid_become_escapes() {
        assert_eq!(
            rollback_prepared_sql(b"'\\;$\n"),
            "ROLLBACK PREPARED E'\\x27\\x5c\\x3b\\x24\\x0a'"
        );
    }

    #[test]
    fn a_gid_that_isnt_utf8_keeps_its_exact_bytes() {
        assert_eq!(
            rollback_prepared_sql(&[0xc3, 0xa9, 0xff]),
            "ROLLBACK PREPARED E'\\xc3\\xa9\\xff'"
        );
    }

    #[test]
    fn a_rollback_of_a_transaction_already_gone_is_not_a_failure() {
        assert_eq!(rollback_failure(Some(&SqlState::UNDEFINED_OBJECT)), None);
    }

    #[test]
    fn a_failed_rollback_is_described_by_its_sqlstate_alone() {
        assert_eq!(
            rollback_failure(Some(&SqlState::OBJECT_NOT_IN_PREREQUISITE_STATE)),
            Some("SQLSTATE 55000".to_owned())
        );
        assert_eq!(
            rollback_failure(None),
            Some("the connection to PostgreSQL ended".to_owned())
        );
    }

    #[test]
    fn the_handover_pins_the_search_path_then_takes_over_grants_reassigns_and_revokes() {
        let sql = schema_handover_sql("dbvalet_aaaaaaaaaaaaaaaa", "dbvalet_writer");
        let order: Vec<usize> = [
            "set_config(''search_path'', ''pg_catalog'', true)",
            "ALTER SCHEMA %I OWNER TO %I",
            "GRANT CREATE ON SCHEMA %I TO %I",
            "REASSIGN OWNED BY %I TO %I",
            "REVOKE CREATE ON SCHEMA %I FROM %I",
        ]
        .iter()
        .map(|step| {
            sql.find(step)
                .unwrap_or_else(|| panic!("{step} missing: {sql}"))
        })
        .collect();
        assert!(order.is_sorted(), "{order:?}: {sql}");
        assert!(
            sql.contains("login_name pg_catalog.text := ''dbvalet_aaaaaaaaaaaaaaaa'';"),
            "{sql}"
        );
        assert!(
            sql.contains("group_name pg_catalog.text := ''dbvalet_writer'';"),
            "{sql}"
        );
    }

    #[test]
    fn the_gate_before_a_write_drop_counts_without_reading_pg_language() {
        let sql = count_schemas_lacking_create_sql();
        assert!(
            sql.starts_with("SELECT count(*) FROM (SELECT n.oid,"),
            "{sql}"
        );
        assert!(!sql.contains("pg_language"), "{sql}");
    }

    #[test]
    fn the_lookup_for_unprinted_gids_names_the_login() {
        assert_eq!(
            list_prepared_sql("dbvalet_aaaaaaaaaaaaaaaa"),
            "SELECT gid FROM pg_prepared_xacts WHERE owner = 'dbvalet_aaaaaaaaaaaaaaaa';"
        );
    }
}
