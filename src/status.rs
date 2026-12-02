//! What `dbvalet status` shows: each ledger entry, whether its run is still going, and what
//! its run log says about it.

use crate::LOGIN_PREFIX;
use crate::ledger::{self, LedgerError, State};
use crate::runlog::{self, RunSummary};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryState {
    /// Another process holds the entry's lock: its run is still going, or a sweep has it.
    Active,
    /// Its run has ended without dropping the login, which waits for `dbvalet gc`.
    Orphaned,
    /// The entry couldn't be opened, locked or read.
    Unreadable,
}

/// One ledger entry. Nothing here is secret: the run log's command is already redacted.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct StatusEntry {
    pub database: String,
    pub login: String,
    pub state: EntryState,
    /// What an orphan's entry says. `None` for an active entry, which can't be read without
    /// taking the lock its run holds.
    pub read_only: Option<bool>,
    pub error: Option<String>,
    /// `None` when the run left no log.
    pub run: Option<RunSummary>,
}

/// Probes every ledger entry the way a sweep does, without changing or keeping any of them.
pub fn entries() -> Result<Vec<StatusEntry>, LedgerError> {
    let mut entries = Vec::new();
    for listed in ledger::list()? {
        let database = listed.alias.to_string();
        let login = listed.login.clone();
        let (state, read_only, error) = match listed.lock() {
            // Its run removed it after it was listed.
            None => continue,
            Some(State::Held) => (EntryState::Active, None, None),
            Some(State::Orphan(entry)) => {
                let read_only = entry.read_only();
                // Unlocked at once, so a sweep that comes next finds the entry free.
                drop(entry);
                (EntryState::Orphaned, read_only, None)
            }
            Some(State::Unreadable(err)) => (EntryState::Unreadable, None, Some(err.to_string())),
        };
        let run_id = login.strip_prefix(LOGIN_PREFIX).unwrap_or(&login);
        // The run log only adds detail: an entry whose log is missing or unreadable still lists.
        let run = runlog::find(run_id).ok().flatten();
        entries.push(StatusEntry {
            database,
            login,
            state,
            read_only,
            error,
            run,
        });
    }
    entries.sort_by(|a, b| (&a.database, &a.login).cmp(&(&b.database, &b.login)));
    Ok(entries)
}
