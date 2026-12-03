//! `dbvalet status` beside a live run, and after a crash, without changing what either does.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output};

use crate::support::{
    DBVALET, gc_in, ledger_entry, project_with_reader, start_run_until_ready, superuser_count, text,
};

fn status_json(dir: &Path) -> serde_json::Value {
    let output = status_in(dir, &["--json"]);
    assert!(output.status.success(), "stderr: {}", text(&output.stderr));
    serde_json::from_slice(&output.stdout).unwrap()
}

fn status_in(dir: &Path, args: &[&str]) -> Output {
    Command::new(DBVALET)
        .current_dir(dir)
        .env("XDG_STATE_HOME", dir.join("state"))
        .arg("status")
        .args(args)
        .output()
        .unwrap()
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn status_shows_a_live_run_as_active_and_the_run_still_ends_and_drops_its_login() {
    let dir = project_with_reader("e2e-status-live");
    let (mut run, seen) = start_run_until_ready(
        &dir,
        &[],
        "echo \"login=$PGUSER\"; echo \"port=$PGPORT\"; echo \"pid=$PPID\"",
    );
    let login = crate::support::printed(&seen, "login").to_owned();
    let port: u16 = crate::support::printed(&seen, "port").parse().unwrap();
    let pid: u32 = crate::support::printed(&seen, "pid").parse().unwrap();

    let entries = status_json(&dir);
    let entry_after_status = std::fs::read_to_string(ledger_entry(&dir, "e2e-status-live", &login));
    // The child's `read` ends on this line and exits 0; a closed stdin would make it exit 1.
    run.stdin.take().unwrap().write_all(b"\n").unwrap();
    let ended = run.wait_with_output().unwrap();

    assert_eq!(entries.as_array().unwrap().len(), 1, "{entries}");
    assert_eq!(entries[0]["login"], login.as_str());
    assert_eq!(entries[0]["state"], "active");
    assert_eq!(entries[0]["run"]["proxy_port"], port);
    assert_eq!(entries[0]["run"]["pid"], pid);
    assert_eq!(entry_after_status.unwrap(), "read-only\n");
    assert!(ended.status.success(), "stderr: {}", text(&ended.stderr));
    assert_eq!(text(&ended.stderr), "");
    assert_eq!(
        superuser_count("SELECT count(*) FROM pg_roles WHERE rolname = $1", &login),
        0
    );
    assert!(!ledger_entry(&dir, "e2e-status-live", &login).exists());
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn after_a_kill_status_shows_the_orphan_and_gc_still_drops_it() {
    let dir = project_with_reader("e2e-status-orphan");
    let (mut run, seen) = start_run_until_ready(&dir, &[], "echo \"login=$PGUSER\"");
    let login = crate::support::printed(&seen, "login").to_owned();
    run.kill().unwrap();
    run.wait().unwrap();
    // The orphaned child exits once its stdin closes.
    drop(run.stdin.take());

    let orphaned = status_json(&dir);
    let shown = status_in(&dir, &[]);
    let swept = gc_in(&dir);
    let after_gc = status_json(&dir);

    assert_eq!(orphaned[0]["login"], login.as_str());
    assert_eq!(orphaned[0]["state"], "orphaned");
    assert_eq!(orphaned[0]["read_only"], true);
    assert!(
        text(&shown.stdout).ends_with("hint: 1 orphaned login waits for `dbvalet gc`\n"),
        "{}",
        text(&shown.stdout)
    );
    assert!(
        text(&swept.stdout).contains(&format!(
            "`e2e-status-orphan`: dropped the leftover login `{login}`\n"
        )),
        "stdout: {} stderr: {}",
        text(&swept.stdout),
        text(&swept.stderr)
    );
    assert_eq!(
        superuser_count("SELECT count(*) FROM pg_roles WHERE rolname = $1", &login),
        0
    );
    assert_eq!(after_gc, serde_json::json!([]));
}
