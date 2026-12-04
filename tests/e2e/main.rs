//! `dbvalet` as a subprocess, against real PostgreSQL on localhost:5432 and the real OS
//! keychain. CI runs these with `cargo test --test e2e -- --ignored`.
//!
//! Every test uses its own alias and admin role, so they can run in parallel.

mod cancel;
mod chrome;
mod completions;
mod dangerous_roles;
mod escaped_names;
mod expiry;
mod init;
#[cfg(target_os = "linux")]
mod limits;
mod login_doctor;
mod plaintext_fallback;
mod protocol;
mod replace_login;
mod role_default;
mod run_log;
mod run_proxy;
mod setup;
mod signals;
mod status;
mod support;
mod sweep_gc;
mod teardown_hostile;
mod write_runs;
