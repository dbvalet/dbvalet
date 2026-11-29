//! What a run can leave behind that stops `REASSIGN OWNED` or `DROP ROLE`, cleared before the
//! drop: prepared transactions holding locks, and schemas whose CREATE the group lacks.

use tokio_postgres::Client;
use tokio_postgres::error::SqlState;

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
        return Err(DropFailure {
            reason: format!(
                "couldn't switch back from it after rolling back its prepared transactions: {}",
                describe_sql_error(&err)
            ),
            connection_unusable: true,
        });
    }
    Ok(rolled_back?)
}

async fn roll_back_each(client: &Client, user: &str, gids: &[Vec<u8>]) -> Result<(), String> {
    for gid in gids {
        // One statement per query: ROLLBACK PREPARED refuses to run inside a transaction block.
        match client.batch_execute(&rollback_prepared_sql(gid)).await {
            Ok(()) => {}
            // Someone else finished it after it was listed.
            Err(err) if err.code() == Some(&SqlState::UNDEFINED_OBJECT) => {}
            // The server's message can quote the gid, which the run chose, so only its code.
            Err(err) => {
                let failure = match err.code() {
                    Some(code) => format!("SQLSTATE {}", code.code()),
                    None => "the connection to PostgreSQL ended".to_owned(),
                };
                return Err(format!(
                    "couldn't roll back one of its prepared transactions ({failure}). A superuser \
                     can list them with {}",
                    list_prepared_sql(user)
                ));
            }
        }
    }
    Ok(())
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
/// Then: whether the login owns the schema, whether the login has CREATE there, and whether the
/// admin can grant it.
const SCHEMAS_LACKING_CREATE: &str = "
    SELECT n.nspname::text,
           n.nspowner = login.oid,
           has_schema_privilege(login.oid, n.oid, 'CREATE'),
           has_schema_privilege(n.oid, 'CREATE WITH GRANT OPTION')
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

/// What the group needs, within the drop's transaction, to take over the login's objects.
#[derive(Debug, Default)]
pub(super) struct SchemaHandover {
    /// The login's own schemas, given to the group before anything in them. The owner's
    /// privileges move with ownership, so the group gets the CREATE the login kept.
    pub(super) take_over: Vec<String>,
    /// Schemas the group still lacks CREATE on, which it holds only while `REASSIGN OWNED` runs.
    pub(super) open: Vec<String>,
}

/// Fails, naming them, if the admin can't grant CREATE on a schema the group needs it on.
pub(super) async fn schema_handover(
    client: &Client,
    user: &str,
    group: &str,
) -> Result<SchemaHandover, String> {
    let rows = client
        .query(SCHEMAS_LACKING_CREATE, &[&user, &group])
        .await
        .map_err(|err| describe_sql_error(&err))?;
    let mut handover = SchemaHandover::default();
    let mut refused = Vec::new();
    for row in rows {
        let schema: String = row.try_get(0).map_err(|_| {
            "a schema holding its objects has a name that isn't UTF-8, so dbvalet can't name it \
             in SQL"
                .to_owned()
        })?;
        let (owned_by_login, login_can_create, grantable): (bool, bool, bool) =
            (row.get(1), row.get(2), row.get(3));
        if owned_by_login {
            handover.take_over.push(schema.clone());
            if login_can_create {
                continue;
            }
        }
        if grantable {
            handover.open.push(schema);
        } else {
            refused.push(quote_ident(&schema));
        }
    }
    if refused.is_empty() {
        return Ok(handover);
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
    fn the_lookup_for_unprinted_gids_names_the_login() {
        assert_eq!(
            list_prepared_sql("dbvalet_aaaaaaaaaaaaaaaa"),
            "SELECT gid FROM pg_prepared_xacts WHERE owner = 'dbvalet_aaaaaaaaaaaaaaaa';"
        );
    }
}
