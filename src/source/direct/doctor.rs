//! The checks `dbvalet doctor` prints.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

use tokio_postgres::Client;

use super::{
    CREATEROLE_SELF_GRANT_VERSION_NUM, GroupRoleStatus, MINIMUM_SERVER_VERSION_NUM, connect,
    inspect_group_role, read_admin_grants, sql_ident,
};
use crate::DatabaseAlias;
use crate::config::RoleGrant;
use crate::endpoint::{Endpoint, Tls, TrustRoot};
use crate::keychain;
use crate::runlog::name_label;

/// One line of `dbvalet doctor`'s report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub passed: bool,
    pub headline: String,
    pub hint: Option<String>,
}

impl Check {
    fn passed(message: String) -> Self {
        Self {
            passed: true,
            headline: message,
            hint: None,
        }
    }

    fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// The full message used by plain output, JSON and init.
    pub fn message(&self) -> Cow<'_, str> {
        match &self.hint {
            Some(hint) => Cow::Owned(format!("{}: {hint}", self.headline)),
            None => Cow::Borrowed(&self.headline),
        }
    }

    fn failed(message: String) -> Self {
        Self {
            passed: false,
            headline: message,
            hint: None,
        }
    }
}

impl fmt::Display for Check {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let status = if self.passed { "ok  " } else { "FAIL" };
        write!(f, "{status} {}", self.message())
    }
}

/// Stops at the first failed check that later checks depend on.
pub async fn doctor(
    alias: &DatabaseAlias,
    allow_plaintext: bool,
    roles: &BTreeMap<String, RoleGrant>,
) -> Vec<Check> {
    let admin = match keychain::load(alias, allow_plaintext) {
        Ok(admin) => admin,
        Err(err) => {
            let message = err.to_string();
            // These diagnostics contain only a validated alias before the advice.
            if matches!(
                err,
                keychain::KeychainError::NoEntry { .. }
                    | keychain::KeychainError::Unreadable { .. }
                    | keychain::KeychainError::Ambiguous { .. }
            ) && let Some((headline, hint)) = message.split_once(": ")
            {
                return vec![Check::failed(headline.to_owned()).with_hint(hint)];
            }
            return vec![Check::failed(message)];
        }
    };
    let mut checks = vec![Check::passed(format!(
        "the keychain holds an admin login for `{alias}`"
    ))];

    let user = admin.user();
    let shown_user = name_label(user);
    let endpoint = name_label(admin.endpoint().to_string());
    let client = match connect(alias, &admin).await {
        Ok(client) => client,
        Err(reason) => {
            checks.push(Check::failed(format!(
                "`{shown_user}` can't connect to {endpoint}: {reason}"
            )));
            return checks;
        }
    };
    checks.push(Check::passed(format!(
        "`{shown_user}` connects to {endpoint}"
    )));
    checks.push(tls_check(admin.endpoint()));

    match read_rights(&client).await {
        Ok(rights) => {
            checks.push(version_check(&rights));
            checks.push(create_role_check(user, &rights));
            checks.push(end_sessions_check(user, &rights));
            for (role_name, grant) in roles {
                let check_failed = |err: tokio_postgres::Error| {
                    Check::failed(format!(
                        "can't check role `{}` (`{}`): {}",
                        name_label(role_name),
                        name_label(&grant.member_of),
                        describe_query_error(&err)
                    ))
                };
                let status = match inspect_group_role(&client, &grant.member_of).await {
                    Ok(status) => status,
                    Err(err) => {
                        checks.push(check_failed(err));
                        continue;
                    }
                };
                let safe = status == GroupRoleStatus::Safe;
                checks.push(group_role_check(role_name, &grant.member_of, status));
                // A missing or refused role gets no grant advice: the fix is a different role.
                if !safe {
                    continue;
                }
                match read_admin_grants(&client, &grant.member_of, rights.server_version_num).await
                {
                    Ok(Some(grants)) => checks.extend(group_grant_checks(
                        user,
                        role_name,
                        &grant.member_of,
                        grants.admin,
                        // A read-only role's teardown reassigns nothing.
                        grants.set.filter(|_| !grant.read_only),
                    )),
                    Ok(None) => checks.push(group_role_check(
                        role_name,
                        &grant.member_of,
                        GroupRoleStatus::Missing,
                    )),
                    Err(err) => checks.push(check_failed(err)),
                }
            }
        }
        Err(err) => checks.push(Check::failed(format!(
            "can't read the rights of `{shown_user}`: {}",
            describe_query_error(&err)
        ))),
    }
    checks
}

fn group_role_check(role_name: &str, member_of: &str, status: GroupRoleStatus) -> Check {
    let role_name = name_label(role_name);
    let member_of = name_label(member_of);
    match status {
        GroupRoleStatus::Safe => Check::passed(format!(
            "role `{role_name}` (`{member_of}`) has no dangerous attributes or memberships"
        )),
        GroupRoleStatus::Missing => Check::failed(format!(
            "role `{role_name}` (`{member_of}`) doesn't exist in PostgreSQL"
        )),
        GroupRoleStatus::Dangerous(reason) => Check::failed(format!(
            "role `{role_name}` (`{member_of}`) is refused: {reason}"
        )),
    }
}

/// `set` is `None` where teardown doesn't need it: for a read-only role, or before PostgreSQL 16.
fn group_grant_checks(
    user: &str,
    role_name: &str,
    member_of: &str,
    admin: bool,
    set: Option<bool>,
) -> Vec<Check> {
    let group = sql_ident(member_of);
    let quoted_user = sql_ident(user);
    let user = name_label(user);
    let role_name = name_label(role_name);
    let member_of = name_label(member_of);
    let mut checks = vec![if admin {
        Check::passed(format!(
            "`{user}` holds ADMIN on role `{role_name}` (`{member_of}`)"
        ))
    } else {
        Check::failed(format!(
            "`{user}` doesn't hold ADMIN on role `{role_name}` (`{member_of}`)"
        ))
        .with_hint(format!(
            "as a superuser, run GRANT {group} TO {quoted_user} WITH ADMIN OPTION"
        ))
    }];
    match set {
        None => {}
        Some(true) => checks.push(Check::passed(format!(
            "`{user}` can hand what role `{role_name}`'s logins create to `{member_of}`"
        ))),
        Some(false) => {
            let failure = Check::failed(format!(
                "`{user}` lacks SET on `{member_of}`, which PostgreSQL 16.16, 17.12, 18.7 and later \
                 need to hand what role `{role_name}`'s logins create to it"
            ));
            checks.push(failure.with_hint(format!(
                "as a superuser, run GRANT {group} TO {quoted_user} WITH SET TRUE"
            )));
        }
    }
    checks
}

pub(super) struct Rights {
    pub(super) server_version: String,
    pub(super) server_version_num: i32,
    pub(super) superuser: bool,
    create_role: bool,
    pub(super) inherit: bool,
    signal_backend: bool,
    signal_backend_member: bool,
}

pub(super) async fn read_rights(client: &Client) -> Result<Rights, tokio_postgres::Error> {
    let row = client
        .query_one(
            "SELECT current_setting('server_version'),
                    current_setting('server_version_num')::int,
                    rolsuper,
                    rolcreaterole,
                    rolinherit,
                    pg_has_role(current_user, 'pg_signal_backend', 'USAGE'),
                    pg_has_role(current_user, 'pg_signal_backend', 'MEMBER')
             FROM pg_roles
             WHERE rolname = current_user",
            &[],
        )
        .await?;
    Ok(Rights {
        server_version: row.get(0),
        server_version_num: row.get(1),
        superuser: row.get(2),
        create_role: row.get(3),
        inherit: row.get(4),
        signal_backend: row.get(5),
        signal_backend_member: row.get(6),
    })
}

fn tls_check(endpoint: &Endpoint) -> Check {
    match endpoint.tls() {
        Tls::VerifyFull(TrustRoot::System) => {
            Check::passed("TLS verify-full using the OS trust store".to_owned())
        }
        Tls::VerifyFull(TrustRoot::PemFile(path)) => Check::passed(format!(
            "TLS verify-full using sslrootcert `{}`",
            name_label(path)
        )),
        Tls::Plaintext => Check::passed("plaintext on localhost (--allow-plaintext)".to_owned()),
    }
}

fn version_check(rights: &Rights) -> Check {
    let version = &rights.server_version;
    if rights.server_version_num >= MINIMUM_SERVER_VERSION_NUM {
        Check::passed(format!("PostgreSQL {version} is 15 or later"))
    } else {
        Check::failed(format!("PostgreSQL {version} is end-of-life"))
            .with_hint("dbvalet needs 15 or later")
    }
}

pub(super) fn create_role_check(user: &str, rights: &Rights) -> Check {
    let quoted = sql_ident(user);
    let user = name_label(user);
    if rights.superuser {
        Check::passed(format!("`{user}` is a superuser"))
    } else if rights.create_role {
        Check::passed(format!("`{user}` has CREATEROLE"))
    } else {
        Check::failed(format!("`{user}` has neither SUPERUSER nor CREATEROLE")).with_hint(format!(
            "as a superuser, \
             run ALTER ROLE {quoted} CREATEROLE, or use your provider's admin login"
        ))
    }
}

fn end_sessions_check(user: &str, rights: &Rights) -> Check {
    let quoted = sql_ident(user);
    let user = name_label(user);
    if rights.superuser {
        return Check::passed(format!(
            "`{user}` can end other roles' sessions, as a superuser"
        ));
    }
    if rights.signal_backend {
        return Check::passed(format!(
            "`{user}` can end other roles' sessions, through pg_signal_backend"
        ));
    }
    if rights.create_role {
        if rights.server_version_num >= CREATEROLE_SELF_GRANT_VERSION_NUM {
            return Check::passed(format!(
                "`{user}` can end the sessions of logins it creates, \
                 because dbvalet sets createrole_self_grant on PostgreSQL 16 and later"
            ));
        }
        if rights.inherit {
            return Check::passed(format!(
                "`{user}` can end the sessions of logins it creates, \
                 because dbvalet adds it as a member of each login"
            ));
        }
        return Check::failed(format!(
            "`{user}` can't end the sessions of logins it creates because it has NOINHERIT"
        ))
        .with_hint(format!("run ALTER ROLE {quoted} INHERIT"));
    }
    if rights.server_version_num >= CREATEROLE_SELF_GRANT_VERSION_NUM {
        let grant_fix = if rights.signal_backend_member || !rights.inherit {
            format!("GRANT pg_signal_backend TO {quoted} WITH INHERIT TRUE")
        } else {
            format!("GRANT pg_signal_backend TO {quoted}")
        };
        return Check::failed(format!("`{user}` can't end other roles' sessions")).with_hint(
            format!("as a superuser, run ALTER ROLE {quoted} CREATEROLE, or {grant_fix}"),
        );
    }
    let fix = if !rights.inherit && rights.signal_backend_member {
        format!("ALTER ROLE {quoted} INHERIT")
    } else if !rights.inherit {
        format!(
            "ALTER ROLE {quoted} CREATEROLE INHERIT, \
             or GRANT pg_signal_backend TO {quoted} and ALTER ROLE {quoted} INHERIT"
        )
    } else {
        format!("ALTER ROLE {quoted} CREATEROLE, or GRANT pg_signal_backend TO {quoted}")
    };
    Check::failed(format!("`{user}` can't end other roles' sessions"))
        .with_hint(format!("as a superuser, run {fix}"))
}

fn describe_query_error(err: &tokio_postgres::Error) -> String {
    if let Some(db) = err.as_db_error() {
        return format!(
            "the server returned SQLSTATE {}: check the admin role's access to pg_roles",
            db.code().code()
        );
    }
    "the connection ended before PostgreSQL answered: try running `dbvalet doctor` again".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::endpoint::ChannelBinding;

    fn pg(server_version: &str, server_version_num: i32) -> Rights {
        Rights {
            server_version: server_version.to_owned(),
            server_version_num,
            superuser: false,
            create_role: false,
            inherit: true,
            signal_backend: false,
            signal_backend_member: false,
        }
    }

    #[test]
    fn postgresql_14_fails_the_version_check_naming_15_and_end_of_life() {
        let check = version_check(&Rights {
            superuser: true,
            ..pg("14.25", 140025)
        });
        assert!(!check.passed);
        assert_eq!(
            check.message(),
            "PostgreSQL 14.25 is end-of-life: dbvalet needs 15 or later"
        );
    }

    #[test]
    fn postgresql_15_passes_the_version_check() {
        let check = version_check(&Rights {
            superuser: true,
            ..pg("15.0", 150000)
        });
        assert!(check.passed);
        assert_eq!(check.message(), "PostgreSQL 15.0 is 15 or later");
    }

    #[test]
    fn a_superuser_passes_the_create_role_check() {
        let check = create_role_check(
            "admin",
            &Rights {
                superuser: true,
                ..pg("16.4", 160004)
            },
        );
        assert!(check.passed);
        assert_eq!(check.message(), "`admin` is a superuser");
    }

    #[test]
    fn a_createrole_admin_passes_the_create_role_check() {
        let check = create_role_check(
            "admin",
            &Rights {
                create_role: true,
                ..pg("16.4", 160004)
            },
        );
        assert!(check.passed);
        assert_eq!(check.message(), "`admin` has CREATEROLE");
    }

    #[test]
    fn an_admin_without_createrole_fails_with_a_quoted_alter_role_command() {
        let check = create_role_check("postgres.proj-1", &pg("16.4", 160004));
        assert!(!check.passed);
        assert_eq!(
            check.message(),
            "`postgres.proj-1` has neither SUPERUSER nor CREATEROLE: as a superuser, \
             run ALTER ROLE \"postgres.proj-1\" CREATEROLE, or use your provider's admin login"
        );
    }

    #[test]
    fn a_superuser_can_end_sessions() {
        let check = end_sessions_check(
            "admin",
            &Rights {
                superuser: true,
                ..pg("15.20", 150020)
            },
        );
        assert!(check.passed);
        assert_eq!(
            check.message(),
            "`admin` can end other roles' sessions, as a superuser"
        );
    }

    #[test]
    fn an_admin_with_pg_signal_backend_can_end_sessions_on_postgresql_15() {
        let check = end_sessions_check(
            "admin",
            &Rights {
                signal_backend: true,
                signal_backend_member: true,
                ..pg("15.20", 150020)
            },
        );
        assert!(check.passed);
        assert_eq!(
            check.message(),
            "`admin` can end other roles' sessions, through pg_signal_backend"
        );
    }

    #[test]
    fn a_createrole_admin_on_postgresql_16_can_end_sessions() {
        let check = end_sessions_check(
            "admin",
            &Rights {
                create_role: true,
                ..pg("16.0", 160000)
            },
        );
        assert!(check.passed);
        assert_eq!(
            check.message(),
            "`admin` can end the sessions of logins it creates, \
             because dbvalet sets createrole_self_grant on PostgreSQL 16 and later"
        );
    }

    #[test]
    fn a_createrole_inherit_admin_on_postgresql_15_can_end_sessions() {
        let check = end_sessions_check(
            "app-admin",
            &Rights {
                create_role: true,
                ..pg("15.20", 150020)
            },
        );
        assert!(check.passed);
        assert_eq!(
            check.message(),
            "`app-admin` can end the sessions of logins it creates, \
             because dbvalet adds it as a member of each login"
        );
    }

    #[test]
    fn a_noinherit_createrole_admin_on_postgresql_15_is_told_to_enable_inherit() {
        let check = end_sessions_check(
            "app-admin",
            &Rights {
                create_role: true,
                inherit: false,
                ..pg("15.20", 150020)
            },
        );
        assert!(!check.passed);
        assert_eq!(
            check.message(),
            "`app-admin` can't end the sessions of logins it creates because it has NOINHERIT: \
             run ALTER ROLE \"app-admin\" INHERIT"
        );
    }

    #[test]
    fn a_plain_admin_on_postgresql_15_is_told_to_add_createrole_or_grant_pg_signal_backend() {
        let check = end_sessions_check("plain", &pg("15.20", 150020));
        assert!(!check.passed);
        assert_eq!(
            check.message(),
            "`plain` can't end other roles' sessions: \
             as a superuser, run ALTER ROLE \"plain\" CREATEROLE, \
             or GRANT pg_signal_backend TO \"plain\""
        );
    }

    #[test]
    fn a_noinherit_plain_admin_holding_pg_signal_backend_on_postgresql_15_is_told_to_enable_inherit()
     {
        let check = end_sessions_check(
            "plain",
            &Rights {
                inherit: false,
                signal_backend_member: true,
                ..pg("15.20", 150020)
            },
        );
        assert!(!check.passed);
        assert_eq!(
            check.message(),
            "`plain` can't end other roles' sessions: \
             as a superuser, run ALTER ROLE \"plain\" INHERIT"
        );
    }

    #[test]
    fn a_noinherit_plain_admin_on_postgresql_15_is_told_as_superuser_to_add_createrole_and_inherit()
    {
        let check = end_sessions_check(
            "plain",
            &Rights {
                inherit: false,
                ..pg("15.20", 150020)
            },
        );
        assert!(!check.passed);
        assert_eq!(
            check.message(),
            "`plain` can't end other roles' sessions: \
             as a superuser, run ALTER ROLE \"plain\" CREATEROLE INHERIT, \
             or GRANT pg_signal_backend TO \"plain\" and ALTER ROLE \"plain\" INHERIT"
        );
    }

    #[test]
    fn an_admin_without_createrole_on_postgresql_16_is_told_to_add_createrole_first() {
        let check = end_sessions_check("Db\"Admin", &pg("16.4", 160004));
        assert!(!check.passed);
        assert_eq!(
            check.message(),
            "`Db\"Admin` can't end other roles' sessions: \
             as a superuser, run ALTER ROLE \"Db\"\"Admin\" CREATEROLE, \
             or GRANT pg_signal_backend TO \"Db\"\"Admin\""
        );
    }

    #[test]
    fn a_noinherit_admin_without_createrole_on_postgresql_16_is_told_grant_with_inherit_true() {
        let check = end_sessions_check(
            "plain",
            &Rights {
                inherit: false,
                signal_backend_member: true,
                ..pg("17.0", 170000)
            },
        );
        assert!(!check.passed);
        assert_eq!(
            check.message(),
            "`plain` can't end other roles' sessions: \
             as a superuser, run ALTER ROLE \"plain\" CREATEROLE, \
             or GRANT pg_signal_backend TO \"plain\" WITH INHERIT TRUE"
        );
    }

    #[test]
    fn doctor_tls_check_names_the_tls_state_and_trust_root() {
        let system =
            Endpoint::new("db.example.com".to_owned(), 5432, "app".to_owned(), false).unwrap();
        let system_check = tls_check(&system);
        assert!(system_check.passed);
        assert_eq!(
            system_check.message(),
            "TLS verify-full using the OS trust store"
        );

        let custom = Endpoint::with_tls_options(
            "db.example.com".to_owned(),
            5432,
            "app".to_owned(),
            false,
            TrustRoot::PemFile(std::path::PathBuf::from("/etc/ssl/rds-ca.pem")),
            ChannelBinding::Prefer,
        )
        .unwrap();
        let custom_check = tls_check(&custom);
        assert!(custom_check.passed);
        assert_eq!(
            custom_check.message(),
            "TLS verify-full using sslrootcert `/etc/ssl/rds-ca.pem`"
        );

        let plaintext =
            Endpoint::new("localhost".to_owned(), 5432, "postgres".to_owned(), true).unwrap();
        let plaintext_check = tls_check(&plaintext);
        assert!(plaintext_check.passed);
        assert_eq!(
            plaintext_check.message(),
            "plaintext on localhost (--allow-plaintext)"
        );
    }

    #[test]
    fn a_read_only_group_the_admin_holds_without_admin_fails_with_a_quoted_grant_and_no_set_check()
    {
        let checks = group_grant_checks("Db\"Admin", "reader", "app reader", false, None);
        assert_eq!(
            checks,
            vec![
                Check::failed(
                    "`Db\"Admin` doesn't hold ADMIN on role `reader` (`app reader`)".to_owned()
                )
                .with_hint(
                    "as a superuser, run GRANT \"app reader\" TO \"Db\"\"Admin\" WITH ADMIN OPTION"
                )
            ]
        );
    }

    #[test]
    fn a_write_group_the_admin_holds_without_set_fails_with_a_quoted_grant() {
        let checks = group_grant_checks("admin", "writer", "app_writer", true, Some(false));
        assert_eq!(
            checks,
            vec![
                Check::passed("`admin` holds ADMIN on role `writer` (`app_writer`)".to_owned()),
                Check::failed(
                    "`admin` lacks SET on `app_writer`, which PostgreSQL 16.16, 17.12, 18.7 \
                     and later need to hand what role `writer`'s logins create to it"
                        .to_owned()
                )
                .with_hint("as a superuser, run GRANT \"app_writer\" TO \"admin\" WITH SET TRUE"),
            ]
        );
    }

    #[test]
    fn a_write_group_the_admin_holds_with_admin_and_set_passes_both_checks() {
        let checks = group_grant_checks("admin", "writer", "app_writer", true, Some(true));
        assert_eq!(
            checks,
            vec![
                Check::passed("`admin` holds ADMIN on role `writer` (`app_writer`)".to_owned()),
                Check::passed(
                    "`admin` can hand what role `writer`'s logins create to `app_writer`"
                        .to_owned()
                ),
            ]
        );
    }

    #[test]
    fn a_colon_in_a_missing_role_stays_in_the_diagnosis() {
        use crate::ui::{StyleMode, format_doctor};
        let check = group_role_check("team: reader", "group: one", GroupRoleStatus::Missing);
        let report = format_doctor(
            &"app".parse().unwrap(),
            &[check],
            std::time::Duration::ZERO,
            StyleMode::Styled,
        );
        assert!(
            report.contains("role `team: reader` (`group: one`) doesn't exist in PostgreSQL"),
            "{report}"
        );
        assert!(!report.contains("hint:"));
    }

    #[test]
    fn grant_advice_keeps_colons_in_the_role_and_in_the_sql() {
        use crate::ui::{StyleMode, format_doctor, format_doctor_json};
        let checks = group_grant_checks("app: admin", "team: reader", "group: one", false, None);
        let alias = "app".parse().unwrap();
        let styled = format_doctor(
            &alias,
            &checks,
            std::time::Duration::ZERO,
            StyleMode::Styled,
        );
        let shown = console::strip_ansi_codes(&styled);
        assert!(
            shown.contains(
                "`app: admin` doesn't hold ADMIN on role `team: reader` (`group: one`)\n"
            ),
            "{shown}"
        );
        assert!(shown.contains(
            r#"hint: as a superuser, run GRANT "group: one" TO "app: admin" WITH ADMIN OPTION"#
        ));
        let plain = format_doctor(&alias, &checks, std::time::Duration::ZERO, StyleMode::Plain);
        let json = format_doctor_json(&alias, &checks, std::time::Duration::ZERO, None).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        let expected = concat!(
            "`app: admin` doesn't hold ADMIN on role `team: reader` (`group: one`): ",
            r#"as a superuser, run GRANT "group: one" TO "app: admin" WITH ADMIN OPTION"#
        );
        assert_eq!(plain, format!("FAIL {expected}\n"));
        assert_eq!(parsed["checks"][0]["message"], expected);
    }

    #[test]
    fn group_role_check_formats_safe_missing_and_dangerous_results() {
        assert_eq!(
            group_role_check("reader", "dbvalet_reader", GroupRoleStatus::Safe),
            Check::passed(
                "role `reader` (`dbvalet_reader`) has no dangerous attributes or memberships"
                    .to_owned()
            )
        );
        assert_eq!(
            group_role_check("reader", "missing_group", GroupRoleStatus::Missing),
            Check::failed("role `reader` (`missing_group`) doesn't exist in PostgreSQL".to_owned())
        );
        assert_eq!(
            group_role_check(
                "ops",
                "ops_group",
                GroupRoleStatus::Dangerous(
                    "is a member of `pg_execute_server_program` (built-in pg_* role)".to_owned()
                )
            ),
            Check::failed(
                "role `ops` (`ops_group`) is refused: \
                 is a member of `pg_execute_server_program` (built-in pg_* role)"
                    .to_owned()
            )
        );
    }

    #[test]
    fn an_admin_named_with_terminal_controls_is_shown_escaped_and_altered_by_its_exact_name() {
        let check = create_role_check("ad\x1b[2J\n\tmin", &pg("16.4", 160004));
        assert_eq!(
            check.message(),
            r#"`ad\u{1b}[2J\u{a}\u{9}min` has neither SUPERUSER nor CREATEROLE: as a superuser, run ALTER ROLE U&"ad\001B[2J\000A\0009min" CREATEROLE, or use your provider's admin login"#
        );
    }

    #[test]
    fn a_superuser_named_with_terminal_controls_is_shown_escaped() {
        let check = create_role_check(
            "ad\x1b[2J\n\tmin",
            &Rights {
                superuser: true,
                ..pg("16.4", 160004)
            },
        );
        assert_eq!(
            check.message(),
            r"`ad\u{1b}[2J\u{a}\u{9}min` is a superuser"
        );
    }

    #[test]
    fn a_noinherit_admin_named_with_terminal_controls_is_told_sql_naming_its_exact_role() {
        let check = end_sessions_check(
            "ad\x1b[2J\n\tmin",
            &Rights {
                inherit: false,
                ..pg("15.20", 150020)
            },
        );
        assert_eq!(
            check.message(),
            r#"`ad\u{1b}[2J\u{a}\u{9}min` can't end other roles' sessions: as a superuser, run ALTER ROLE U&"ad\001B[2J\000A\0009min" CREATEROLE INHERIT, or GRANT pg_signal_backend TO U&"ad\001B[2J\000A\0009min" and ALTER ROLE U&"ad\001B[2J\000A\0009min" INHERIT"#
        );
    }

    #[test]
    fn a_noinherit_createrole_admin_named_with_terminal_controls_is_told_sql_naming_its_exact_role()
    {
        let check = end_sessions_check(
            "ad\x1b[2J\n\tmin",
            &Rights {
                create_role: true,
                inherit: false,
                ..pg("15.20", 150020)
            },
        );
        assert_eq!(
            check.message(),
            r#"`ad\u{1b}[2J\u{a}\u{9}min` can't end the sessions of logins it creates because it has NOINHERIT: run ALTER ROLE U&"ad\001B[2J\000A\0009min" INHERIT"#
        );
    }

    #[test]
    fn group_grant_advice_for_names_with_terminal_controls_is_escaped_and_names_the_exact_roles() {
        let checks = group_grant_checks(
            "ad\x1b[2J\n\tmin",
            "k\x1b[2J\n\tx",
            "g\nrp",
            false,
            Some(false),
        );
        assert_eq!(
            checks,
            vec![
                Check::failed(
                    r#"`ad\u{1b}[2J\u{a}\u{9}min` doesn't hold ADMIN on role `k\u{1b}[2J\u{a}\u{9}x` (`g\u{a}rp`)"#.to_owned()
                )
                .with_hint(
                    r#"as a superuser, run GRANT U&"g\000Arp" TO U&"ad\001B[2J\000A\0009min" WITH ADMIN OPTION"#
                ),
                Check::failed(
                    r#"`ad\u{1b}[2J\u{a}\u{9}min` lacks SET on `g\u{a}rp`, which PostgreSQL 16.16, 17.12, 18.7 and later need to hand what role `k\u{1b}[2J\u{a}\u{9}x`'s logins create to it"#.to_owned()
                )
                .with_hint(
                    r#"as a superuser, run GRANT U&"g\000Arp" TO U&"ad\001B[2J\000A\0009min" WITH SET TRUE"#
                ),
            ]
        );
    }

    #[test]
    fn a_role_key_and_group_with_terminal_controls_are_shown_escaped() {
        assert_eq!(
            group_role_check("k\x1b[2J\n\tx", "g\nrp", GroupRoleStatus::Missing),
            Check::failed(
                r"role `k\u{1b}[2J\u{a}\u{9}x` (`g\u{a}rp`) doesn't exist in PostgreSQL".to_owned()
            )
        );
    }

    #[test]
    fn an_sslrootcert_path_with_terminal_controls_is_shown_escaped() {
        let endpoint = Endpoint::with_tls_options(
            "db.example.com".to_owned(),
            5432,
            "app".to_owned(),
            false,
            TrustRoot::PemFile(std::path::PathBuf::from("/etc/ssl/ca\u{202E}mep.pem")),
            ChannelBinding::Prefer,
        )
        .unwrap();
        assert_eq!(
            tls_check(&endpoint).message(),
            r"TLS verify-full using sslrootcert `/etc/ssl/ca\u{202e}mep.pem`"
        );
    }
}
