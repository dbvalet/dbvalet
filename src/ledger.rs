//! Which temporary logins this machine created and hasn't confirmed dropped.
//!
//! One file per login, named `<alias>.<login>`, each locked by the run that owns it.
//! A sweep that can take an entry's lock knows that run has ended.

use std::collections::BTreeSet;
use std::fs::{self, DirBuilder, File, TryLockError};
use std::io::{self, Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use crate::{DatabaseAlias, is_login_name, state_dir};

const READ_ONLY: &str = "read-only\n";
const WRITABLE: &str = "writable\n";
const STATE_DIRECTORY_MODE: u32 = 0o700;

/// No variant carries anything but a path under the state directory and an OS error.
#[derive(Debug, thiserror::Error)]
pub enum LedgerError {
    #[error("can't find the state directory: set HOME or XDG_STATE_HOME")]
    NoStateDirectory,
    #[error("couldn't {action} {}: {reason}", crate::runlog::name_label(.path))]
    Io {
        action: &'static str,
        path: PathBuf,
        reason: io::Error,
    },
}

/// A ledger entry, locked for as long as this value lives.
#[derive(Debug)]
pub struct Entry {
    path: PathBuf,
    login: String,
    read_only: Option<bool>,
    _lock: File,
}

impl Entry {
    pub fn login(&self) -> &str {
        &self.login
    }

    /// Whether the run that wrote the entry was read-only, or `None` if the entry can't say.
    pub fn read_only(&self) -> Option<bool> {
        self.read_only
    }

    /// Deletes the entry while still holding its lock, so no sweep can take it in between.
    pub fn remove(self) -> Result<(), LedgerError> {
        match fs::remove_file(&self.path) {
            // A sweep that opened the entry before its last owner deleted it may find it gone.
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            result => {
                result.map_err(|reason| io_error("remove the ledger entry", &self.path, reason))
            }
        }
    }
}

/// Writes and locks the entry for `login`, before the login exists.
pub fn create(alias: &DatabaseAlias, login: &str, read_only: bool) -> Result<Entry, LedgerError> {
    let dir = ledger_dir()?;
    DirBuilder::new()
        .recursive(true)
        .mode(STATE_DIRECTORY_MODE)
        .create(&dir)
        .map_err(|reason| io_error("create the ledger directory", &dir, reason))?;
    let name = format!("{alias}.{login}");
    let path = dir.join(&name);
    // Written under a hidden name and renamed once locked, so a sweep never sees it unlocked.
    // shortcut: a crash before the rename leaves the hidden file behind; sweep those if they pile up.
    let staging = dir.join(format!(".{name}"));
    let failed = |reason| io_error("write the ledger entry", &path, reason);
    let mut file = File::create_new(&staging).map_err(failed)?;
    file.lock().map_err(failed)?;
    file.write_all(if read_only { READ_ONLY } else { WRITABLE }.as_bytes())
        .map_err(failed)?;
    fs::rename(&staging, &path).map_err(failed)?;
    Ok(Entry {
        path,
        login: login.to_owned(),
        read_only: Some(read_only),
        _lock: file,
    })
}

/// One entry [`list`] found, not yet opened.
#[derive(Debug)]
pub struct Listed {
    pub alias: DatabaseAlias,
    pub login: String,
    path: PathBuf,
}

impl Listed {
    /// Opens and locks the entry. `None` means its run removed it after it was listed.
    pub fn lock(self) -> Option<State> {
        match lock(&self.path, &self.login) {
            Ok(Some(entry)) => Some(State::Orphan(entry)),
            Ok(None) => Some(State::Held),
            Err(err) if is_not_found(&err) => None,
            Err(err) => Some(State::Unreadable(err)),
        }
    }
}

#[derive(Debug)]
pub enum State {
    /// Its run has ended, and the caller now holds its lock.
    Orphan(Entry),
    /// Another process holds its lock: its run is still going, or another sweep has it.
    Held,
    /// It couldn't be opened, locked or read.
    Unreadable(LedgerError),
}

/// Every entry in the ledger, under any alias, without opening any of them.
pub fn list() -> Result<Vec<Listed>, LedgerError> {
    entries(&ledger_dir()?)
}

/// A ledger entry for an alias, whose login only that alias's stored admin login can drop.
#[derive(Debug, PartialEq, Eq)]
pub enum Dependent {
    /// Its run has ended without dropping the login; the next sweep drops it.
    Orphan { login: String },
    /// Its run is still going, or a sweep holds it.
    Live { login: String },
}

/// The first entry for `alias`, if any. Any entry for `alias` that can't be read is an error,
/// even after a readable one, since it may be either.
pub fn dependent(alias: &DatabaseAlias) -> Result<Option<Dependent>, LedgerError> {
    dependent_in(&ledger_dir()?, alias)
}

fn dependent_in(dir: &Path, alias: &DatabaseAlias) -> Result<Option<Dependent>, LedgerError> {
    let mut first = None;
    for listed in entries(dir)? {
        if listed.alias != *alias {
            continue;
        }
        let login = listed.login.clone();
        // An orphan's lock is released when its entry drops at the end of this statement.
        let dependent = match listed.lock() {
            Some(State::Orphan(_)) => Dependent::Orphan { login },
            Some(State::Held) => Dependent::Live { login },
            Some(State::Unreadable(err)) => return Err(err),
            None => continue,
        };
        first.get_or_insert(dependent);
    }
    Ok(first)
}

/// Opens, locks and reads one entry. `None` means another process holds its lock.
fn lock(path: &Path, login: &str) -> Result<Option<Entry>, LedgerError> {
    let mut file =
        File::open(path).map_err(|reason| io_error("read the ledger entry", path, reason))?;
    match file.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => return Ok(None),
        Err(TryLockError::Error(reason)) => {
            return Err(io_error("lock the ledger entry", path, reason));
        }
    }
    let mut contents = Vec::new();
    file.read_to_end(&mut contents)
        .map_err(|reason| io_error("read the ledger entry", path, reason))?;
    let read_only = match contents.as_slice() {
        bytes if bytes == READ_ONLY.as_bytes() => Some(true),
        bytes if bytes == WRITABLE.as_bytes() => Some(false),
        _ => None,
    };
    Ok(Some(Entry {
        path: path.to_owned(),
        login: login.to_owned(),
        read_only,
        _lock: file,
    }))
}

fn is_not_found(err: &LedgerError) -> bool {
    matches!(err, LedgerError::Io { reason, .. } if reason.kind() == io::ErrorKind::NotFound)
}

/// Every database alias with at least one entry, live or not.
pub fn aliases() -> Result<BTreeSet<DatabaseAlias>, LedgerError> {
    Ok(list()?.into_iter().map(|listed| listed.alias).collect())
}

fn entries(dir: &Path) -> Result<Vec<Listed>, LedgerError> {
    let listing = match fs::read_dir(dir) {
        Ok(listing) => listing,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(reason) => return Err(io_error("read the ledger", dir, reason)),
    };
    let mut entries = Vec::new();
    for file in listing {
        let file = file.map_err(|reason| io_error("read the ledger", dir, reason))?;
        let name = file.file_name();
        // Anything else in the directory, such as a README, is never opened. No alias starts
        // with `.`, so staging files are skipped too.
        let Some((alias, login)) = name.to_str().and_then(|name| name.split_once('.')) else {
            continue;
        };
        let Ok(alias) = alias.parse() else {
            continue;
        };
        if !is_login_name(login) {
            continue;
        }
        match file.file_type() {
            Ok(file_type) if file_type.is_file() => {}
            Ok(_) => continue,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(reason) => return Err(io_error("read the ledger", dir, reason)),
        }
        entries.push(Listed {
            alias,
            login: login.to_owned(),
            path: file.path(),
        });
    }
    Ok(entries)
}

pub(crate) fn ledger_dir() -> Result<PathBuf, LedgerError> {
    state_dir()
        .map(|dir| dir.join("ledger"))
        .ok_or(LedgerError::NoStateDirectory)
}

fn io_error(action: &'static str, path: &Path, reason: io::Error) -> LedgerError {
    LedgerError::Io {
        action,
        path: path.to_owned(),
        reason,
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    const LOGIN: &str = "dbvalet_abcdefghijklmnop";

    fn ledger_with_entry(name: &str, entry: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("dbvalet-ledger-{name}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(entry), WRITABLE).unwrap();
        dir
    }

    fn app() -> DatabaseAlias {
        "app".parse().unwrap()
    }

    #[test]
    fn an_entry_whose_run_has_ended_is_an_orphan_depending_on_the_alias() {
        let dir = ledger_with_entry("orphan", "app.dbvalet_abcdefghijklmnop");

        let dependent = dependent_in(&dir, &app()).unwrap();

        assert_eq!(
            dependent,
            Some(Dependent::Orphan {
                login: LOGIN.to_owned()
            })
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_entry_another_holder_has_locked_is_a_live_run_depending_on_the_alias() {
        let dir = ledger_with_entry("live", "app.dbvalet_abcdefghijklmnop");
        let held = File::open(dir.join("app.dbvalet_abcdefghijklmnop")).unwrap();
        held.lock().unwrap();

        let dependent = dependent_in(&dir, &app()).unwrap();

        assert_eq!(
            dependent,
            Some(Dependent::Live {
                login: LOGIN.to_owned()
            })
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_entry_that_cant_be_read_is_an_error() {
        let dir = ledger_with_entry("unreadable", "app.dbvalet_abcdefghijklmnop");
        let entry = dir.join("app.dbvalet_abcdefghijklmnop");
        fs::set_permissions(&entry, fs::Permissions::from_mode(0o000)).unwrap();

        let err = dependent_in(&dir, &app()).unwrap_err();

        assert!(
            err.to_string().starts_with(&format!(
                "couldn't read the ledger entry {}",
                entry.display()
            )),
            "{err}"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_unreadable_entry_is_an_error_even_beside_a_readable_one() {
        let dir = ledger_with_entry("unreadable-beside", "app.dbvalet_abcdefghijklmnop");
        let unreadable = dir.join("app.dbvalet_bbbbbbbbbbbbbbbb");
        fs::write(&unreadable, WRITABLE).unwrap();
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();

        let result = dependent_in(&dir, &app());

        assert!(result.is_err(), "{result:?}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn another_aliass_entry_doesnt_depend_on_this_alias() {
        let dir = ledger_with_entry("other", "billing.dbvalet_abcdefghijklmnop");

        assert_eq!(dependent_in(&dir, &app()).unwrap(), None);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_ledger_that_doesnt_exist_has_nothing_depending_on_the_alias() {
        let dir = std::env::temp_dir().join(format!("dbvalet-ledger-none-{}", std::process::id()));

        assert_eq!(dependent_in(&dir, &app()).unwrap(), None);
    }
}
