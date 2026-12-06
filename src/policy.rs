//! Which database and role a run uses, decided from `dbvalet.toml` alone.

use std::time::{Duration, SystemTime};

use crate::DatabaseAlias;
use crate::config::{Config, DatabasePolicy, RoleGrant};
use crate::runlog::role_key_label;

/// A database's max_ttl when dbvalet.toml doesn't set `max_ttl_minutes`: 480 minutes.
pub const DEFAULT_MAX_TTL: Duration = Duration::from_secs(480 * 60);

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("dbvalet.toml lists no databases")]
    NoDatabases,
    #[error("dbvalet.toml lists more than one database: pass --db with one of {aliases}")]
    DatabaseNotChosen { aliases: String },
    #[error("dbvalet.toml doesn't list a database `{alias}`: it lists {aliases}")]
    UnknownDatabase {
        alias: DatabaseAlias,
        aliases: String,
    },
    #[error(
        "the role `{}` isn't allowed for `{alias}`: dbvalet.toml allows {allowed}",
        role_key_label(.role)
    )]
    RoleNotAllowed {
        role: String,
        alias: DatabaseAlias,
        allowed: String,
    },
}

/// Picks the requested database, or the only one listed when none is requested.
pub fn choose_database<'a>(
    config: &'a Config,
    requested: Option<&DatabaseAlias>,
) -> Result<(&'a DatabaseAlias, &'a DatabasePolicy), PolicyError> {
    let databases = &config.databases;
    let aliases = || join(databases.keys().map(DatabaseAlias::as_str));
    match requested {
        Some(alias) => databases
            .get_key_value(alias)
            .ok_or_else(|| PolicyError::UnknownDatabase {
                alias: alias.clone(),
                aliases: aliases(),
            }),
        None if databases.len() > 1 => Err(PolicyError::DatabaseNotChosen { aliases: aliases() }),
        None => databases.iter().next().ok_or(PolicyError::NoDatabases),
    }
}

pub fn choose_role<'a>(
    alias: &DatabaseAlias,
    policy: &'a DatabasePolicy,
    requested: &str,
) -> Result<&'a RoleGrant, PolicyError> {
    policy.roles.get(requested).ok_or_else(|| {
        let allowed: Vec<String> = policy
            .roles
            .keys()
            .map(|role| role_key_label(role))
            .collect();
        PolicyError::RoleNotAllowed {
            role: requested.to_owned(),
            alias: alias.clone(),
            allowed: join(allowed.iter().map(String::as_str)),
        }
    })
}

/// The database's max_ttl, or [`DEFAULT_MAX_TTL`] when dbvalet.toml doesn't set one.
pub fn max_ttl(policy: &DatabasePolicy) -> Duration {
    policy.max_ttl().unwrap_or(DEFAULT_MAX_TTL)
}

/// The next `VALID UNTIL`: `ahead` of `now`, but never past `started + max_ttl`.
pub fn next_expiry(
    now: SystemTime,
    started: SystemTime,
    max_ttl: Duration,
    ahead: Duration,
) -> SystemTime {
    let ahead_of_now = now + ahead;
    // A max_ttl too far off for the clock to represent caps nothing.
    started
        .checked_add(max_ttl)
        .map_or(ahead_of_now, |end| ahead_of_now.min(end))
}

fn join<'a>(names: impl Iterator<Item = &'a str>) -> String {
    let names: Vec<&str> = names.collect();
    if names.is_empty() {
        "none".to_owned()
    } else {
        names.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_for_test;

    fn alias(name: &str) -> DatabaseAlias {
        name.parse().unwrap()
    }

    const ONE_DATABASE: &str = r#"
        [databases.app.roles]
        reader = { member_of = "dbvalet_reader", read_only = true }
        writer = { member_of = "app_writer", read_only = false }
    "#;

    const TWO_DATABASES: &str = r#"
        [databases.app.roles]
        reader = { member_of = "dbvalet_reader", read_only = true }
        [databases.analytics.roles]
        reader = { member_of = "dbvalet_reader", read_only = true }
    "#;

    #[test]
    fn the_only_database_is_chosen_when_none_is_requested() {
        let config = parse_for_test(ONE_DATABASE);
        let (chosen, _) = choose_database(&config, None).unwrap();
        assert_eq!(chosen, &alias("app"));
    }

    #[test]
    fn two_databases_and_none_requested_is_refused_with_the_aliases() {
        let config = parse_for_test(TWO_DATABASES);
        let err = choose_database(&config, None).unwrap_err();
        assert_eq!(
            err.to_string(),
            "dbvalet.toml lists more than one database: pass --db with one of analytics, app"
        );
    }

    #[test]
    fn a_requested_database_is_chosen_among_several() {
        let config = parse_for_test(TWO_DATABASES);
        let (chosen, _) = choose_database(&config, Some(&alias("analytics"))).unwrap();
        assert_eq!(chosen, &alias("analytics"));
    }

    #[test]
    fn an_unlisted_database_is_refused_with_the_aliases() {
        let config = parse_for_test(TWO_DATABASES);
        let err = choose_database(&config, Some(&alias("billing"))).unwrap_err();
        assert_eq!(
            err.to_string(),
            "dbvalet.toml doesn't list a database `billing`: it lists analytics, app"
        );
    }

    #[test]
    fn a_file_without_databases_is_refused() {
        let config = parse_for_test("[databases]");
        let err = choose_database(&config, None).unwrap_err();
        assert_eq!(err.to_string(), "dbvalet.toml lists no databases");
    }

    #[test]
    fn a_listed_role_gives_its_grant() {
        let config = parse_for_test(ONE_DATABASE);
        let (chosen, policy) = choose_database(&config, None).unwrap();
        let grant = choose_role(chosen, policy, "writer").unwrap();
        assert_eq!(
            grant,
            &RoleGrant {
                member_of: "app_writer".to_owned(),
                read_only: false,
            }
        );
    }

    #[test]
    fn an_unlisted_role_is_refused_with_the_allowed_roles() {
        let config = parse_for_test(ONE_DATABASE);
        let (chosen, policy) = choose_database(&config, None).unwrap();
        let err = choose_role(chosen, policy, "admin").unwrap_err();
        assert_eq!(
            err.to_string(),
            "the role `admin` isn't allowed for `app`: dbvalet.toml allows reader, writer"
        );
    }

    const MINUTE: Duration = Duration::from_secs(60);

    fn at_minute(minute: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + MINUTE * 1_000_000 + MINUTE * u32::try_from(minute).unwrap()
    }

    #[test]
    fn a_database_without_max_ttl_minutes_gets_480_minutes() {
        let config = parse_for_test(ONE_DATABASE);
        let (_, policy) = choose_database(&config, None).unwrap();
        assert_eq!(max_ttl(policy), Duration::from_secs(480 * 60));
    }

    #[test]
    fn a_database_with_max_ttl_minutes_gets_that_max_ttl() {
        let config = parse_for_test(
            r#"
            [databases.app]
            max_ttl_minutes = 30
            [databases.app.roles]
            reader = { member_of = "dbvalet_reader", read_only = true }
            "#,
        );
        let (_, policy) = choose_database(&config, None).unwrap();
        assert_eq!(max_ttl(policy), Duration::from_secs(30 * 60));
    }

    #[test]
    fn the_next_expiry_is_the_lead_ahead_of_now_while_max_ttl_is_further_off() {
        let expiry = next_expiry(at_minute(10), at_minute(0), MINUTE * 480, MINUTE * 15);
        assert_eq!(expiry, at_minute(25));
    }

    #[test]
    fn the_next_expiry_is_capped_at_the_start_plus_max_ttl() {
        let expiry = next_expiry(at_minute(470), at_minute(0), MINUTE * 480, MINUTE * 15);
        assert_eq!(expiry, at_minute(480));
    }

    #[test]
    fn the_first_expiry_of_a_max_ttl_shorter_than_the_lead_is_the_max_ttl() {
        let expiry = next_expiry(at_minute(0), at_minute(0), MINUTE * 10, MINUTE * 15);
        assert_eq!(expiry, at_minute(10));
    }

    #[test]
    fn a_max_ttl_too_far_off_for_the_clock_leaves_the_expiry_at_the_lead() {
        let expiry = next_expiry(
            at_minute(10),
            at_minute(0),
            Duration::from_secs(u64::MAX),
            MINUTE * 15,
        );
        assert_eq!(expiry, at_minute(25));
    }

    #[test]
    fn an_unlisted_role_is_refused_with_the_names_escaped() {
        let config = parse_for_test(
            r#"
            [databases.app.roles]
            "k\u001B[2J\n\tx" = { member_of = "dbvalet_reader", read_only = true }
            "#,
        );
        let (_, policy) = choose_database(&config, None).unwrap();
        let err = choose_role(&alias("app"), policy, "w\x1b[2Jr").unwrap_err();
        assert_eq!(
            err.to_string(),
            r"the role `w\u{1b}[2Jr` isn't allowed for `app`: dbvalet.toml allows k\u{1b}[2J\u{a}\u{9}x"
        );
    }

    #[test]
    fn an_unlisted_role_is_refused_without_the_password_a_role_key_holds() {
        let config = parse_for_test(
            r#"
            [databases.app.roles]
            "postgresql://app:pw-key-secret-71@db.example.com/app" = { member_of = "g", read_only = true }
            "#,
        );
        let (_, policy) = choose_database(&config, None).unwrap();
        let err = choose_role(&alias("app"), policy, "writer").unwrap_err();
        let message = err.to_string();
        assert!(!message.contains("pw-key-secret-71"), "{message}");
        assert!(message.contains("[REDACTED]"), "{message}");
    }
}
