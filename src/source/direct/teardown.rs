//! What a run can leave behind that stops `REASSIGN OWNED` or `DROP ROLE`, cleared before the
//! drop: prepared transactions holding locks, and schemas whose CREATE the group lost.

use postgres_protocol::escape::escape_literal;
use tokio_postgres::Client;

use super::{CREATEROLE_SELF_GRANT_VERSION_NUM, describe_sql_error, quote_ident};

/// Teardown runs where the run could create functions and operators. With only `pg_catalog`
/// (and the admin's own temporary schema, last) on the path, none of them can stand in for
/// the catalog's own in what the admin runs. The connection is closed after teardown.
pub(super) async fn pin_search_path(client: &Client) -> Result<(), String> {
    client
        .batch_execute("SET search_path = pg_catalog, pg_temp")
        .await
        .map_err(|err| describe_sql_error(&err))
}

/// Only the preparing user or a superuser may finish one, and only from its own database.
const PREPARED_HERE: &str = "
    SELECT gid
    FROM pg_prepared_xacts
    WHERE owner = $1 AND database = current_database()";

/// Rolls back the login's prepared transactions in this database. Each holds its locks, on the
/// login's role among them, until it is finished, so `DROP ROLE` would wait on it.
pub(super) async fn roll_back_prepared(client: &Client, user: &str) -> Result<(), String> {
    let gids: Vec<String> = client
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
    if superuser {
        return roll_back_each(client, &gids).await;
    }
    let login = quote_ident(user);
    // Mint gives the admin INHERIT on the login, and ADMIN as its creator, but not SET.
    // Before 16, membership alone allows SET ROLE.
    if version_num >= CREATEROLE_SELF_GRANT_VERSION_NUM {
        client
            .batch_execute(&format!("GRANT {login} TO CURRENT_USER WITH SET TRUE"))
            .await
            .map_err(|err| describe_sql_error(&err))?;
    }
    client
        .batch_execute(&format!("SET ROLE {login}"))
        .await
        .map_err(|err| describe_sql_error(&err))?;
    let rolled_back = roll_back_each(client, &gids).await;
    // Whatever happened, nothing else on this connection may run as the login.
    client
        .batch_execute("RESET ROLE")
        .await
        .map_err(|err| describe_sql_error(&err))?;
    rolled_back
}

async fn roll_back_each(client: &Client, gids: &[String]) -> Result<(), String> {
    for gid in gids {
        // One statement per query: ROLLBACK PREPARED refuses to run inside a transaction block.
        client
            .batch_execute(&rollback_prepared_sql(gid))
            .await
            .map_err(|err| {
                format!(
                    "couldn't roll back its prepared transaction {}: {}",
                    escape_literal(gid),
                    describe_sql_error(&err)
                )
            })?;
    }
    Ok(())
}

/// The run chose `gid`, and the statement takes no parameter, so it is quoted as a literal that
/// reads the same whatever `standard_conforming_strings` is.
fn rollback_prepared_sql(gid: &str) -> String {
    format!("ROLLBACK PREPARED {}", escape_literal(gid))
}

/// Schemas holding the login's objects that `REASSIGN OWNED` hands over only if the new owner
/// has CREATE on their schema (every catalog it reassigns with a namespace, except relations
/// and types), where the group lacks that CREATE. Superusers skip that check, so get no rows.
/// The second column is whether the admin can grant it.
const SCHEMAS_LACKING_CREATE: &str = "
    SELECT n.nspname::text, has_schema_privilege(n.oid, 'CREATE WITH GRANT OPTION')
    FROM pg_namespace n
    JOIN pg_roles login ON login.rolname = $1
    JOIN pg_roles grp ON grp.rolname = $2
    WHERE NOT current_setting('is_superuser')::bool
      AND NOT has_schema_privilege(grp.oid, n.oid, 'CREATE')
      AND (
            EXISTS (SELECT FROM pg_proc
                    WHERE pronamespace = n.oid AND proowner = login.oid)
         OR EXISTS (SELECT FROM pg_operator
                    WHERE oprnamespace = n.oid AND oprowner = login.oid)
         OR EXISTS (SELECT FROM pg_conversion
                    WHERE connamespace = n.oid AND conowner = login.oid)
         OR EXISTS (SELECT FROM pg_collation
                    WHERE collnamespace = n.oid AND collowner = login.oid)
         OR EXISTS (SELECT FROM pg_opclass
                    WHERE opcnamespace = n.oid AND opcowner = login.oid)
         OR EXISTS (SELECT FROM pg_opfamily
                    WHERE opfnamespace = n.oid AND opfowner = login.oid)
         OR EXISTS (SELECT FROM pg_ts_config
                    WHERE cfgnamespace = n.oid AND cfgowner = login.oid)
         OR EXISTS (SELECT FROM pg_ts_dict
                    WHERE dictnamespace = n.oid AND dictowner = login.oid)
         OR EXISTS (SELECT FROM pg_statistic_ext
                    WHERE stxnamespace = n.oid AND stxowner = login.oid)
      )
    ORDER BY 1";

/// The schemas the group needs CREATE on, for the length of `REASSIGN OWNED`, to take over
/// what the login owns. Fails, naming them, if the admin can't grant it on any of them.
pub(super) async fn schemas_to_open(
    client: &Client,
    user: &str,
    group: &str,
) -> Result<Vec<String>, String> {
    let rows = client
        .query(SCHEMAS_LACKING_CREATE, &[&user, &group])
        .await
        .map_err(|err| describe_sql_error(&err))?;
    let mut grantable = Vec::new();
    let mut refused = Vec::new();
    for row in rows {
        let schema: String = row.get(0);
        if row.get(1) {
            grantable.push(schema);
        } else {
            refused.push(quote_ident(&schema));
        }
    }
    if refused.is_empty() {
        return Ok(grantable);
    }
    let login = quote_ident(user);
    let group = quote_ident(group);
    Err(format!(
        "its group {group} lacks CREATE on schema {}, which it needs to take over the login's \
         functions or similar objects there, and the admin can't grant it. A superuser can hand \
         them over and drop the login in this database with: REASSIGN OWNED BY {login} TO \
         {group}; DROP OWNED BY {login}; DROP ROLE {login};",
        refused.join(", ")
    ))
}

/// The login's prepared transactions in any database, read after a drop failed. One in another
/// database still locks the login's role, and only a connection there can finish it.
const PREPARED_ANYWHERE: &str = "
    SELECT gid, database::text
    FROM pg_prepared_xacts
    WHERE owner = $1 AND database IS NOT NULL
    ORDER BY prepared";

/// Words naming each prepared transaction of the login that may be holding its drop, and how to
/// finish it, or nothing when it has none.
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
            let (gid, database): (String, String) = (row.get(0), row.get(1));
            format!(
                ". Its prepared transaction {gid} in database {database} holds locks until it is \
                 finished: as a superuser or as the login, connect to {database} and run {sql};",
                gid = escape_literal(&gid),
                database = quote_ident(&database),
                sql = rollback_prepared_sql(&gid),
            )
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plain_gid_is_rolled_back_as_a_plain_literal() {
        assert_eq!(
            rollback_prepared_sql("e2e-prepared"),
            "ROLLBACK PREPARED 'e2e-prepared'"
        );
    }

    #[test]
    fn a_quote_in_a_gid_is_doubled() {
        assert_eq!(
            rollback_prepared_sql("it's'; DROP TABLE t; --"),
            "ROLLBACK PREPARED 'it''s''; DROP TABLE t; --'"
        );
    }

    #[test]
    fn a_gid_with_a_backslash_becomes_an_escape_string_whatever_the_server_setting() {
        assert_eq!(
            rollback_prepared_sql("esc\\'; DROP TABLE t; --"),
            "ROLLBACK PREPARED  E'esc\\\\''; DROP TABLE t; --'"
        );
    }

    #[test]
    fn dollar_quotes_semicolons_and_newlines_in_a_gid_stay_inside_the_literal() {
        assert_eq!(
            rollback_prepared_sql("$$; DROP TABLE t; $$\nnext"),
            "ROLLBACK PREPARED '$$; DROP TABLE t; $$\nnext'"
        );
    }
}
