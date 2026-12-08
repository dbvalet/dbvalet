//! `dbvalet.toml`: the databases a repository uses and the roles each one allows.

use std::collections::BTreeMap;
use std::io;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

use crate::DatabaseAlias;
use crate::runlog::name_label;

pub const FILE_NAME: &str = "dbvalet.toml";
const SECONDS_PER_MINUTE: u64 = 60;
/// Eight hours: a working day, after which a run loses database access.
const INIT_MAX_TTL_MINUTES: u64 = 480;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub(crate) databases: BTreeMap<DatabaseAlias, DatabasePolicy>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabasePolicy {
    #[serde(default)]
    pub(crate) max_ttl_minutes: Option<NonZeroU64>,
    pub(crate) roles: BTreeMap<String, RoleGrant>,
}

impl DatabasePolicy {
    pub fn max_ttl(&self) -> Option<Duration> {
        self.max_ttl_minutes
            .map(|minutes| Duration::from_secs(minutes.get().saturating_mul(SECONDS_PER_MINUTE)))
    }
}

/// The group role a temporary login joins, and whether its transactions default to read-only.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleGrant {
    pub(crate) member_of: String,
    pub(crate) read_only: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("no {FILE_NAME} in {} or any directory above it", name_label(.start))]
    NotFound { start: PathBuf },
    #[error("couldn't read {}", name_label(.path))]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{} isn't valid: {message}", name_label(.path))]
    Invalid { path: PathBuf, message: String },
    #[error("couldn't write {}", name_label(.path))]
    Write {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

/// Loads the nearest `dbvalet.toml`, looking in `start` and then each directory above it.
pub fn find_and_load(start: &Path) -> Result<Config, ConfigError> {
    let path = find(start).ok_or_else(|| ConfigError::NotFound {
        start: start.to_owned(),
    })?;
    let text = std::fs::read_to_string(&path).map_err(|source| ConfigError::Read {
        path: path.clone(),
        source,
    })?;
    parse(&text).map_err(|message| ConfigError::Invalid { path, message })
}

/// The nearest `dbvalet.toml`, in `start` or a directory above it.
pub fn find(start: &Path) -> Option<PathBuf> {
    start
        .ancestors()
        .map(|dir| dir.join(FILE_NAME))
        .find(|path| path.is_file())
}

/// The entry `dbvalet init` writes: a read-only `reader` role joining `dbvalet_reader`.
pub fn reader_entry(alias: &DatabaseAlias) -> String {
    format!(
        "[databases.{alias}]\n\
         max_ttl_minutes = {INIT_MAX_TTL_MINUTES}\n\
         \n\
         [databases.{alias}.roles]\n\
         reader = {{ member_of = \"dbvalet_reader\", read_only = true }}\n"
    )
}

/// The most drafts `create` tries when leftovers of interrupted runs hold the first names.
const DRAFT_ATTEMPTS: u32 = 16;

/// Creates the file `path` holding `text`, failing with `AlreadyExists` rather than replacing
/// anything there. The file appears whole: a draft of our own is written, then hard-linked.
pub fn create(path: &Path, text: &str) -> io::Result<()> {
    let mut attempt = 0;
    let (draft, mut file) = loop {
        let draft = path.with_extension(format!("toml.{}.{attempt}.draft", std::process::id()));
        // create_new never opens an existing file, so a leftover draft, or a symlink, is skipped.
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&draft)
        {
            Ok(file) => break (draft, file),
            Err(err)
                if err.kind() == io::ErrorKind::AlreadyExists && attempt + 1 < DRAFT_ATTEMPTS =>
            {
                attempt += 1;
            }
            Err(err) => return Err(err),
        }
    };
    let created = io::Write::write_all(&mut file, text.as_bytes())
        .and_then(|()| std::fs::hard_link(&draft, path));
    let _ = std::fs::remove_file(&draft);
    created
}

/// What adding `entry` for `alias` to a `dbvalet.toml` holding `existing` takes: `None` when the
/// file lists the alias already, otherwise the text to append. Refuses when the file, or the
/// file with the text appended, isn't valid.
pub fn text_to_append(
    existing: &str,
    alias: &DatabaseAlias,
    entry: &str,
) -> Result<Option<String>, String> {
    // Read untyped, so a file with no database yet, empty or only comments, can gain its first.
    let table: toml::Table = existing
        .parse()
        .map_err(|err: toml::de::Error| omit_quoted_values(err.message()))?;
    if table
        .get("databases")
        .and_then(|databases| databases.get(alias.as_str()))
        .is_some()
    {
        return Ok(None);
    }
    let separator = match existing {
        "" => "",
        text if text.ends_with('\n') => "\n",
        _ => "\n\n",
    };
    let appended = format!("{separator}{entry}");
    parse(&format!("{existing}{appended}"))?;
    Ok(Some(appended))
}

/// Appends `entry` for `alias` to the file at `path` unless it lists the alias by now. Returns
/// whether it appended.
pub fn append_entry(path: &Path, alias: &DatabaseAlias, entry: &str) -> Result<bool, ConfigError> {
    let read_failed = |source| ConfigError::Read {
        path: path.to_owned(),
        source,
    };
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .append(true)
        .open(path)
        .map_err(|source| ConfigError::Write {
            path: path.to_owned(),
            source,
        })?;
    // Two setups appending at once take turns, and the second sees the first's entry.
    file.lock().map_err(read_failed)?;
    let mut existing = String::new();
    io::Read::read_to_string(&mut file, &mut existing).map_err(read_failed)?;
    let appended =
        text_to_append(&existing, alias, entry).map_err(|message| ConfigError::Invalid {
            path: path.to_owned(),
            message,
        })?;
    let Some(appended) = appended else {
        return Ok(false);
    };
    // shortcut: a process killed during this one write_all (SIGKILL, or SIGXFSZ past a file-size
    // limit) can leave part of the entry behind; staging a sibling file and renaming would not.
    if let Err(source) = io::Write::write_all(&mut file, appended.as_bytes()) {
        // A part-written entry would leave the file invalid, so cut it back off.
        let _ = file.set_len(existing.len() as u64);
        return Err(ConfigError::Write {
            path: path.to_owned(),
            source,
        });
    }
    Ok(true)
}

fn parse(text: &str) -> Result<Config, String> {
    toml::from_str(text).map_err(|err| name_label(omit_quoted_values(err.message())))
}

/// Replaces double-quoted string literals in serde/TOML diagnostics so a credential pasted
/// into a wrong config field is never echoed in plain, styled, or JSON error messages.
fn omit_quoted_values(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    let mut chars = message.chars();
    while let Some(c) = chars.next() {
        if c != '"' {
            out.push(c);
            continue;
        }
        out.push_str("<omitted>");
        let mut escaped = false;
        for inner in chars.by_ref() {
            if escaped {
                escaped = false;
            } else if inner == '\\' {
                escaped = true;
            } else if inner == '"' {
                break;
            }
        }
    }
    out
}

#[cfg(test)]
pub(crate) fn parse_for_test(text: &str) -> Config {
    parse(text).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_database_with_a_reader_role_is_parsed() {
        let config = parse(
            r#"
            [databases.app.roles]
            reader = { member_of = "dbvalet_reader", read_only = true }
            "#,
        )
        .unwrap();
        let app: DatabaseAlias = "app".parse().unwrap();
        assert_eq!(
            config.databases[&app].roles["reader"],
            RoleGrant {
                member_of: "dbvalet_reader".to_owned(),
                read_only: true,
            }
        );
    }

    #[test]
    fn a_role_without_read_only_is_refused() {
        let err = parse(
            r#"
            [databases.app.roles]
            reader = { member_of = "dbvalet_reader" }
            "#,
        )
        .unwrap_err();
        assert!(err.contains("read_only"), "{err}");
    }

    #[test]
    fn a_misspelled_field_is_refused() {
        let err = parse(
            r#"
            [databases.app.roles]
            reader = { member_of = "dbvalet_reader", read_only = true, raed_only = false }
            "#,
        )
        .unwrap_err();
        assert!(err.contains("raed_only"), "{err}");
    }

    #[test]
    fn a_database_alias_with_invalid_characters_is_refused() {
        let err = parse(
            r#"
            [databases."my app".roles]
            reader = { member_of = "dbvalet_reader", read_only = true }
            "#,
        )
        .unwrap_err();
        assert!(err.contains("database alias"), "{err}");
    }

    #[test]
    fn a_database_with_max_ttl_minutes_is_parsed() {
        let config = parse(
            r#"
            [databases.app]
            max_ttl_minutes = 480

            [databases.app.roles]
            reader = { member_of = "dbvalet_reader", read_only = true }
            "#,
        )
        .unwrap();
        let app: DatabaseAlias = "app".parse().unwrap();
        assert_eq!(
            config.databases[&app].max_ttl(),
            Some(std::time::Duration::from_secs(480 * 60))
        );
    }

    #[test]
    fn the_entry_init_writes_parses_as_a_read_only_reader_for_eight_hours() {
        let app: DatabaseAlias = "app".parse().unwrap();
        let config = parse(&reader_entry(&app)).unwrap();
        assert_eq!(
            config.databases[&app].max_ttl(),
            Some(std::time::Duration::from_secs(480 * 60))
        );
        assert_eq!(
            config.databases[&app].roles["reader"],
            RoleGrant {
                member_of: "dbvalet_reader".to_owned(),
                read_only: true,
            }
        );
    }

    #[test]
    fn creating_the_file_where_one_exists_fails_and_leaves_it_unchanged() {
        let dir = std::env::temp_dir().join(format!("dbvalet-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(FILE_NAME);
        std::fs::write(&path, "# hand-written\n").unwrap();

        let err = create(&path, "[databases.app]\n").unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "# hand-written\n");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn creating_the_file_skips_a_leftover_draft_without_changing_it() {
        let dir = std::env::temp_dir().join(format!("dbvalet-draft-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(FILE_NAME);
        let leftover = dir.join(format!("dbvalet.toml.{}.0.draft", std::process::id()));
        std::fs::write(&leftover, "# a backup the leftover draft still links to\n").unwrap();

        create(&path, "[databases.app]\n").unwrap();

        assert_eq!(std::fs::read_to_string(&path).unwrap(), "[databases.app]\n");
        assert_eq!(
            std::fs::read_to_string(&leftover).unwrap(),
            "# a backup the leftover draft still links to\n"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn appending_to_a_file_with_comments_adds_a_blank_line_and_the_entry_after_every_byte() {
        let app: DatabaseAlias = "app".parse().unwrap();
        let existing = "# Databases this repo uses.\n\
                        [databases.other] # staging\n\
                        \n\
                        [databases.other.roles]\n\
                        reader = { member_of = \"dbvalet_reader\", read_only = true } # keep\n";

        let appended = text_to_append(existing, &app, &reader_entry(&app))
            .unwrap()
            .unwrap();

        assert_eq!(
            appended,
            "\n[databases.app]\n\
             max_ttl_minutes = 480\n\
             \n\
             [databases.app.roles]\n\
             reader = { member_of = \"dbvalet_reader\", read_only = true }\n"
        );
        let config = parse(&format!("{existing}{appended}")).unwrap();
        let other: DatabaseAlias = "other".parse().unwrap();
        assert!(config.databases.contains_key(&other));
        assert!(config.databases.contains_key(&app));
    }

    #[test]
    fn appending_to_a_file_without_a_final_newline_ends_its_last_line_first() {
        let app: DatabaseAlias = "app".parse().unwrap();
        let existing = "[databases.other.roles]\n\
                        reader = { member_of = \"dbvalet_reader\", read_only = true }";

        let appended = text_to_append(existing, &app, &reader_entry(&app))
            .unwrap()
            .unwrap();

        assert_eq!(appended, format!("\n\n{}", reader_entry(&app)));
    }

    #[test]
    fn a_file_that_already_lists_the_alias_gets_nothing_appended() {
        let app: DatabaseAlias = "app".parse().unwrap();
        let existing = "[databases.app.roles]\n\
                        writer = { member_of = \"app_writer\", read_only = false }\n";

        assert_eq!(
            text_to_append(existing, &app, &reader_entry(&app)),
            Ok(None)
        );
    }

    #[test]
    fn an_empty_or_comment_only_file_gets_the_entry() {
        let app: DatabaseAlias = "app".parse().unwrap();

        assert_eq!(
            text_to_append("", &app, &reader_entry(&app)),
            Ok(Some(reader_entry(&app)))
        );
        assert_eq!(
            text_to_append("# Databases go here.\n", &app, &reader_entry(&app)),
            Ok(Some(format!("\n{}", reader_entry(&app))))
        );
    }

    #[test]
    fn appending_an_entry_writes_it_after_the_files_comments() {
        let dir = std::env::temp_dir().join(format!("dbvalet-append-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(FILE_NAME);
        std::fs::write(&path, "# hand-written\n").unwrap();
        let app: DatabaseAlias = "app".parse().unwrap();

        let appended = append_entry(&path, &app, &reader_entry(&app)).unwrap();

        assert!(appended);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            format!("# hand-written\n\n{}", reader_entry(&app))
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn appending_an_entry_the_file_gained_meanwhile_leaves_the_file_unchanged() {
        let dir = std::env::temp_dir().join(format!("dbvalet-gained-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(FILE_NAME);
        let app: DatabaseAlias = "app".parse().unwrap();
        std::fs::write(&path, reader_entry(&app)).unwrap();

        let appended = append_entry(&path, &app, &reader_entry(&app)).unwrap();

        assert!(!appended);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), reader_entry(&app));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_invalid_file_gets_nothing_appended() {
        let app: DatabaseAlias = "app".parse().unwrap();

        let err = text_to_append("[databases.other\n", &app, &reader_entry(&app)).unwrap_err();

        assert!(!err.is_empty());
    }

    #[test]
    fn an_entry_that_would_break_the_file_is_refused() {
        let app: DatabaseAlias = "app".parse().unwrap();
        let existing = "databases = { other = { roles = { reader = \
                        { member_of = \"dbvalet_reader\", read_only = true } } } }\n";

        let err = text_to_append(existing, &app, &reader_entry(&app)).unwrap_err();

        assert!(!err.is_empty());
    }

    #[test]
    fn a_zero_max_ttl_minutes_is_refused() {
        let err = parse(
            r#"
            [databases.app]
            max_ttl_minutes = 0

            [databases.app.roles]
            reader = { member_of = "dbvalet_reader", read_only = true }
            "#,
        )
        .unwrap_err();
        assert!(err.contains("nonzero"), "{err}");
    }

    #[test]
    fn a_credential_pasted_into_a_config_field_is_omitted_from_parse_errors() {
        let secret = "pw-toml-leak-77c3";
        let err = parse(&format!(
            r#"
            [databases.app]
            max_ttl_minutes = "postgresql://admin:{secret}@db.example.test/app"

            [databases.app.roles]
            reader = {{ member_of = "dbvalet_reader", read_only = true }}
            "#
        ))
        .unwrap_err();
        assert!(!err.contains(secret), "{err}");
        assert!(!err.contains("postgresql://"), "{err}");
        assert!(err.contains("<omitted>"), "{err}");
    }

    #[test]
    fn a_config_path_with_terminal_controls_is_shown_escaped() {
        let err = ConfigError::Invalid {
            path: PathBuf::from("/work/ad\x1b[2J\n\tmin/dbvalet.toml"),
            message: "it lists no databases".to_owned(),
        };
        assert_eq!(
            err.to_string(),
            r"/work/ad\u{1b}[2J\u{a}\u{9}min/dbvalet.toml isn't valid: it lists no databases"
        );
    }

    #[test]
    fn an_unknown_field_named_with_terminal_controls_is_reported_escaped() {
        let err = parse(
            r#"
            [databases.app.roles]
            reader = { member_of = "dbvalet_reader", read_only = true, "odd\u001B[2J\n\tfield" = 1 }
            "#,
        )
        .unwrap_err();
        assert!(err.contains(r"odd\u{1b}[2J\u{a}\u{9}field"), "{err}");
        assert!(
            !err.contains('\x1b') && !err.contains('\n') && !err.contains('\t'),
            "{err:?}"
        );
    }
}
