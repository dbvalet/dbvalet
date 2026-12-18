//! The binary's behaviour that needs no database.
//!
//! `login` tests use only `cli-test-*` aliases and inputs refused before anything is stored.
//! Every command also sets `TEST_KEYCHAIN_VAR` to `1`, so even a `login` that wrongly accepts
//! its input stores it in memory, never in the developer's OS keychain.

// The spawned binary needs debug assertions to honor the test keychain switch.
#![cfg(debug_assertions)]

use std::io::Write;
use std::process::{Command, Stdio};

use dbvalet::keychain::TEST_KEYCHAIN_VAR;

const DBVALET: &str = env!("CARGO_BIN_EXE_dbvalet");

#[test]
fn version_prints_the_crate_version_and_exits_zero() {
    let output = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .arg("--version")
        .output()
        .unwrap();

    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        concat!("dbvalet ", env!("CARGO_PKG_VERSION"), "\n")
    );
}

#[test]
fn login_with_a_malformed_connection_string_fails_without_printing_the_password() {
    let mut login = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .args(["login", "cli-test-malformed"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    login
        .stdin
        .take()
        .unwrap()
        .write_all(b"postgresql://admin:pw-cli-5be81d@localhost:port/postgres\n")
        .unwrap();
    let output = login.wait_with_output().unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(!output.status.success());
    assert!(stderr.contains("can't be used: it isn't a PostgreSQL connection string"));
    assert!(!stdout.contains("pw-cli-5be81d"), "stdout: {stdout}");
    assert!(!stderr.contains("pw-cli-5be81d"), "stderr: {stderr}");
}

#[test]
fn login_refuses_multi_line_piped_stdin_without_printing_either_password() {
    let mut login = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .args(["login", "cli-test-multiline"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    login
        .stdin
        .take()
        .unwrap()
        .write_all(
            b"postgresql://admin:pw-line-one-91a@localhost:5432/postgres\n\
              postgresql://other:pw-line-two-44b@localhost:5432/postgres\n",
        )
        .unwrap();
    let output = login.wait_with_output().unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        !output.status.success(),
        "stdout: {stdout}, stderr: {stderr}"
    );
    assert!(!stdout.contains("pw-line-one-91a"), "stdout: {stdout}");
    assert!(!stderr.contains("pw-line-one-91a"), "stderr: {stderr}");
    assert!(!stdout.contains("pw-line-two-44b"), "stdout: {stdout}");
    assert!(!stderr.contains("pw-line-two-44b"), "stderr: {stderr}");
}

#[test]
fn login_refuses_unencoded_at_in_password_without_printing_it() {
    let mut login = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .args(["login", "cli-test-at"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    login
        .stdin
        .take()
        .unwrap()
        .write_all(b"postgresql://admin:se@cret-PART-9a1@localhost:5432/postgres\n")
        .unwrap();
    let output = login.wait_with_output().unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        !output.status.success(),
        "stdout: {stdout}, stderr: {stderr}"
    );
    assert!(!stdout.contains("cret-PART-9a1"), "stdout: {stdout}");
    assert!(!stderr.contains("cret-PART-9a1"), "stderr: {stderr}");
}

#[test]
fn doctor_with_the_test_keychain_reports_that_no_admin_login_is_stored() {
    let output = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .current_dir(env!("CARGO_TARGET_TMPDIR"))
        .args(["doctor", "cli-test-unstored"])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "FAIL no admin login is stored for `cli-test-unstored`: \
         run `dbvalet login cli-test-unstored`\n"
    );
}

fn project(name: &str, config: &str) -> std::path::PathBuf {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::create_dir_all(dir.join("nested")).unwrap();
    std::fs::write(dir.join("dbvalet.toml"), config).unwrap();
    dir
}

#[test]
fn doctor_names_an_invalid_dbvalet_toml_by_its_path_with_terminal_controls_escaped() {
    let dir = project("cli-test-path\x1b[2J\n\tdir", "databases = 1\n");

    let output = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .current_dir(&dir)
        .args(["doctor", "cli-test-path"])
        .output()
        .unwrap();

    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr.contains(r"cli-test-path\u{1b}[2J\u{a}\u{9}dir/dbvalet.toml isn't valid"),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("path\x1b[2J"), "stderr: {stderr}");
}

#[test]
fn run_with_an_unlisted_role_is_refused_before_reading_the_keychain_and_lists_the_allowed_roles() {
    let dir = project(
        "cli-test-unlisted-role",
        "[databases.cli-test-unstored.roles]\n\
         reader = { member_of = \"dbvalet_reader\", read_only = true }\n",
    );

    let output = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .current_dir(&dir)
        .args([
            "run",
            "--role",
            "writer",
            "--",
            "sh",
            "-c",
            "echo child-ran",
        ])
        .output()
        .unwrap();

    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr.contains(
            "the role `writer` isn't allowed for `cli-test-unstored`: dbvalet.toml allows reader"
        ),
        "stderr: {stderr}"
    );
    assert!(output.stdout.is_empty());
}

#[test]
fn run_with_two_databases_and_no_db_flag_is_refused_and_lists_the_aliases() {
    let dir = project(
        "cli-test-two-databases",
        "[databases.cli-test-app.roles]\n\
         reader = { member_of = \"dbvalet_reader\", read_only = true }\n\
         [databases.cli-test-analytics.roles]\n\
         reader = { member_of = \"dbvalet_reader\", read_only = true }\n",
    );

    let output = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .current_dir(dir.join("nested"))
        .args(["run", "--", "sh", "-c", "echo child-ran"])
        .output()
        .unwrap();

    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr.contains(
            "dbvalet.toml lists more than one database: \
             pass --db with one of cli-test-analytics, cli-test-app"
        ),
        "stderr: {stderr}"
    );
    assert!(output.stdout.is_empty());
}

fn state_home(name: &str) -> std::path::PathBuf {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn log_with_no_runs_prints_empty_notice_and_exits_zero() {
    let state = state_home("cli-test-log-empty");

    let output = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .env("XDG_STATE_HOME", &state)
        .args(["log"])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "No runs logged yet.\n"
    );
}

#[test]
fn log_lists_runs_newest_first() {
    let state = state_home("cli-test-log-order");
    let runs = state.join("dbvalet").join("runs");
    std::fs::create_dir_all(&runs).unwrap();
    std::fs::write(
        runs.join("20261126T100000.000000000Z-aaaaaaaaaaaaaaaa.log"),
        "run_id: aaaaaaaaaaaaaaaa\n\
         started_at: 2026-11-26T10:00:00Z\n\
         database: app\n\
         role: reader\n\
         valid_until: 2026-11-26T10:15:00Z\n\
         max_ttl: 480m\n\
         sql_log: enabled\n\
         command: psql -c 'select 1'\n\
         \n\
         2026-11-26T10:00:01Z [Q] select 1\n",
    )
    .unwrap();
    std::fs::write(
        runs.join("20261126T100500.000000000Z-bbbbbbbbbbbbbbbb.log"),
        "run_id: bbbbbbbbbbbbbbbb\n\
         started_at: 2026-11-26T10:05:00Z\n\
         database: app\n\
         role: reader\n\
         valid_until: 2026-11-26T10:20:00Z\n\
         max_ttl: 480m\n\
         sql_log: enabled\n\
         command: psql -c 'select 2'\n\
         \n\
         2026-11-26T10:05:01Z [Q] select 2\n",
    )
    .unwrap();

    let output = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .env("XDG_STATE_HOME", &state)
        .args(["log"])
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "stdout: {stdout}");
    assert!(lines[0].contains("bbbbbbbbbbbbbbbb"), "stdout: {stdout}");
    assert!(lines[1].contains("aaaaaaaaaaaaaaaa"), "stdout: {stdout}");
}

#[test]
fn log_with_a_run_id_prints_that_run_log_and_fails_when_missing() {
    let state = state_home("cli-test-log-show");
    let runs = state.join("dbvalet").join("runs");
    std::fs::create_dir_all(&runs).unwrap();
    let body = "run_id: cccccccccccccccc\n\
                started_at: 2026-11-26T10:05:00Z\n\
                database: app\n\
                role: reader\n\
                valid_until: 2026-11-26T10:20:00Z\n\
                max_ttl: 480m\n\
                sql_log: enabled\n\
                command: psql -c 'select 1'\n\
                \n\
                2026-11-26T10:05:01Z [Q] select 1\n";
    std::fs::write(
        runs.join("20261126T100500.000000000Z-cccccccccccccccc.log"),
        body,
    )
    .unwrap();

    let found = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .env("XDG_STATE_HOME", &state)
        .args(["log", "cccccccccccccccc"])
        .output()
        .unwrap();
    assert!(
        found.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&found.stderr)
    );
    assert_eq!(String::from_utf8(found.stdout).unwrap(), body);

    let missing = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .env("XDG_STATE_HOME", &state)
        .args(["log", "dddddddddddddddd"])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(1));
    assert!(
        String::from_utf8(missing.stderr)
            .unwrap()
            .contains("no run log found for `dddddddddddddddd`")
    );
}

#[test]
fn gc_with_an_empty_ledger_and_no_dbvalet_toml_has_nothing_to_clean_up() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli-gc-empty");
    std::fs::create_dir_all(&dir).unwrap();

    let output = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .current_dir(&dir)
        .env("XDG_STATE_HOME", dir.join("state"))
        .arg("gc")
        .output()
        .unwrap();

    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "nothing to clean up: no database in the ledger or in dbvalet.toml\n"
    );
}

#[test]
fn doctor_with_color_always_renders_styled_output_and_hint() {
    let output = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .args(["--color", "always", "doctor", "cli-test-styled"])
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!output.status.success());
    assert!(stdout.contains('\x1b'), "expected ANSI escapes: {stdout}");
    assert!(stdout.contains("dbvalet doctor"), "stdout: {stdout}");
    assert!(stdout.contains("✗"), "stdout: {stdout}");
    assert!(stdout.contains("hint:"), "stdout: {stdout}");
}

#[test]
fn doctor_with_json_emits_valid_json_without_ansi_even_with_color_always() {
    let output = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .args(["--color", "always", "doctor", "cli-test-json", "--json"])
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!output.status.success());
    assert!(!stdout.contains('\x1b'), "unexpected ANSI: {stdout}");
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["alias"], "cli-test-json");
    assert_eq!(parsed["passed"], false);
    assert_eq!(parsed["checks"][0]["passed"], false);
}

#[test]
fn gc_with_json_reports_empty_databases_cleanly() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli-gc-json-empty");
    std::fs::create_dir_all(&dir).unwrap();

    let output = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .current_dir(&dir)
        .env("XDG_STATE_HOME", dir.join("state"))
        .args(["gc", "--json"])
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!stdout.contains('\x1b'), "unexpected ANSI: {stdout}");
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["databases"], serde_json::json!([]));
}

#[test]
fn gc_with_color_always_renders_styled_summary() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli-gc-styled-empty");
    std::fs::create_dir_all(&dir).unwrap();

    let output = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .current_dir(&dir)
        .env("XDG_STATE_HOME", dir.join("state"))
        .args(["--color", "always", "gc"])
        .output()
        .unwrap();

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    assert!(stdout.contains('\x1b'), "expected ANSI escapes: {stdout}");
    assert!(stdout.contains("dbvalet gc"), "stdout: {stdout}");
    assert!(stdout.contains("clean"), "stdout: {stdout}");
}

#[test]
fn doctor_and_gc_json_report_malformed_config_as_structured_json() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli-malformed-json");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("dbvalet.toml"), "not = [valid toml").unwrap();

    let doctor = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .current_dir(&dir)
        .args(["--color", "always", "doctor", "app", "--json"])
        .output()
        .unwrap();
    let doctor_stdout = String::from_utf8(doctor.stdout).unwrap();
    let doctor_stderr = String::from_utf8(doctor.stderr).unwrap();
    assert_eq!(doctor.status.code(), Some(1));
    assert!(doctor_stderr.is_empty(), "stderr: {doctor_stderr}");
    assert!(!doctor_stdout.contains('\x1b'), "stdout: {doctor_stdout}");
    let doctor_json: serde_json::Value = serde_json::from_str(&doctor_stdout).unwrap();
    assert_eq!(doctor_json["passed"], false);
    assert!(doctor_json["error"].as_str().is_some());

    let gc = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .current_dir(&dir)
        .env("XDG_STATE_HOME", dir.join("state"))
        .args(["--color", "always", "gc", "--json"])
        .output()
        .unwrap();
    let gc_stdout = String::from_utf8(gc.stdout).unwrap();
    let gc_stderr = String::from_utf8(gc.stderr).unwrap();
    assert_eq!(gc.status.code(), Some(1));
    assert!(gc_stderr.is_empty(), "stderr: {gc_stderr}");
    assert!(!gc_stdout.contains('\x1b'), "stdout: {gc_stdout}");
    let gc_json: serde_json::Value = serde_json::from_str(&gc_stdout).unwrap();
    assert_eq!(gc_json["ok"], false);
    assert!(gc_json["error"].as_str().is_some());
}

#[test]
fn piped_run_without_config_preserves_plain_anyhow_error_prefix() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli-plain-run-err");
    std::fs::create_dir_all(&dir).unwrap();

    let output = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .current_dir(&dir)
        .args(["run", "--", "true"])
        .output()
        .unwrap();

    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(!output.status.success());
    assert!(stderr.starts_with("Error: "), "stderr: {stderr}");
    assert!(!stderr.contains('\x1b'), "stderr: {stderr}");
}

fn run_in_pty(
    args: &[&str],
    envs: &[(&str, &str)],
    cwd: Option<&std::path::Path>,
) -> (std::process::ExitStatus, String) {
    run_in_pty_sized(args, envs, cwd, None)
}

/// Like [`run_in_pty`], on a terminal `columns` wide when given.
fn run_in_pty_sized(
    args: &[&str],
    envs: &[(&str, &str)],
    cwd: Option<&std::path::Path>,
    columns: Option<u16>,
) -> (std::process::ExitStatus, String) {
    use std::io::Read;

    let size = columns.map(|ws_col| nix::pty::Winsize {
        ws_row: 24,
        ws_col,
        ws_xpixel: 0,
        ws_ypixel: 0,
    });
    let pty = nix::pty::openpty(size.as_ref(), None).unwrap();
    let slave_stdout = pty.slave.try_clone().unwrap();
    let slave_stderr = pty.slave.try_clone().unwrap();

    let mut cmd = Command::new(DBVALET);
    cmd.env(TEST_KEYCHAIN_VAR, "1")
        .env_remove("NO_COLOR")
        .env_remove("CLICOLOR")
        .env_remove("CLICOLOR_FORCE")
        .env("TERM", "xterm-256color")
        .args(args)
        .stdin(Stdio::from(pty.slave))
        .stdout(Stdio::from(slave_stdout))
        .stderr(Stdio::from(slave_stderr));
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }

    let mut child = cmd.spawn().unwrap();
    // Drop our handles to the slave side so reading the master sees EOF once the child exits.
    drop(cmd);

    let mut master = std::fs::File::from(pty.master);
    let mut buf = Vec::new();
    let _ = master.read_to_end(&mut buf);
    let status = child.wait().unwrap();
    (status, String::from_utf8_lossy(&buf).into_owned())
}

#[test]
fn pty_honors_color_never_no_color_dumb_term_and_does_not_erase_undrawn_spinner() {
    let (help_status, help_out) = run_in_pty(&["--color=never", "--help"], &[], None);
    assert!(help_status.success());
    assert!(
        !help_out.contains('\x1b'),
        "--color=never --help emitted ANSI: {help_out:?}"
    );

    let (bad_status, bad_out) = run_in_pty(&["--color=never", "not-a-subcommand"], &[], None);
    assert!(!bad_status.success());
    assert!(
        !bad_out.contains('\x1b'),
        "--color=never invalid subcommand emitted ANSI: {bad_out:?}"
    );

    let (_, no_color_out) = run_in_pty(&["doctor", "cli-pty-nocolor"], &[("NO_COLOR", "1")], None);
    assert!(
        !no_color_out.contains('\x1b'),
        "NO_COLOR=1 emitted ANSI: {no_color_out:?}"
    );

    let (_, dumb_out) = run_in_pty(&["doctor", "cli-pty-dumb"], &[("TERM", "dumb")], None);
    assert!(
        !dumb_out.contains('\x1b'),
        "TERM=dumb emitted ANSI: {dumb_out:?}"
    );

    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli-pty-gc-empty");
    std::fs::create_dir_all(&dir).unwrap();
    let state = dir.join("state");
    let state_str = state.to_str().unwrap();
    let (gc_status, gc_out) = run_in_pty(&["gc"], &[("XDG_STATE_HOME", state_str)], Some(&dir));
    assert!(gc_status.success());
    assert!(gc_out.contains("dbvalet gc"), "gc_out: {gc_out:?}");
    assert!(
        !gc_out.contains("\x1b[2K"),
        "fast gc erased output without drawing a spinner: {gc_out:?}"
    );
}

#[test]
fn doctor_and_gc_json_omit_pasted_credentials_in_malformed_config() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli-config-secret-json");
    std::fs::create_dir_all(&dir).unwrap();
    let secret = "pw-config-json-99x";
    std::fs::write(
        dir.join("dbvalet.toml"),
        format!(
            "[databases.app]\nmax_ttl_minutes = \"postgresql://admin:{secret}@db.example.test/app\"\n\
             [databases.app.roles]\nreader = {{ member_of = \"dbvalet_reader\", read_only = true }}\n"
        ),
    )
    .unwrap();

    let doctor = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .current_dir(&dir)
        .args(["doctor", "app", "--json"])
        .output()
        .unwrap();
    let doctor_stdout = String::from_utf8(doctor.stdout).unwrap();
    assert_eq!(doctor.status.code(), Some(1));
    assert!(
        !doctor_stdout.contains(secret),
        "leaked secret: {doctor_stdout}"
    );
    assert!(
        !doctor_stdout.contains("postgresql://"),
        "leaked URI: {doctor_stdout}"
    );
    let doctor_json: serde_json::Value = serde_json::from_str(&doctor_stdout).unwrap();
    assert_eq!(doctor_json["passed"], false);

    let gc = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .current_dir(&dir)
        .env("XDG_STATE_HOME", dir.join("state"))
        .args(["gc", "--json"])
        .output()
        .unwrap();
    let gc_stdout = String::from_utf8(gc.stdout).unwrap();
    assert_eq!(gc.status.code(), Some(1));
    assert!(!gc_stdout.contains(secret), "leaked secret: {gc_stdout}");
    assert!(
        !gc_stdout.contains("postgresql://"),
        "leaked URI: {gc_stdout}"
    );
    let gc_json: serde_json::Value = serde_json::from_str(&gc_stdout).unwrap();
    assert_eq!(gc_json["ok"], false);
}

#[test]
fn clicolor_force_does_not_inject_ansi_into_piped_auto_output() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli-clicolor-force");
    std::fs::create_dir_all(&dir).unwrap();

    let gc = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .env("CLICOLOR_FORCE", "1")
        .current_dir(&dir)
        .env("XDG_STATE_HOME", dir.join("state"))
        .arg("gc")
        .output()
        .unwrap();
    assert!(gc.status.success());
    let gc_stdout = String::from_utf8(gc.stdout).unwrap();
    assert!(!gc_stdout.contains('\x1b'), "gc leaked ANSI: {gc_stdout:?}");

    let help = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .env("CLICOLOR_FORCE", "1")
        .arg("--help")
        .output()
        .unwrap();
    assert!(help.status.success());
    let help_stdout = String::from_utf8(help.stdout).unwrap();
    assert!(
        !help_stdout.contains('\x1b'),
        "help leaked ANSI: {help_stdout:?}"
    );

    let bad = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .env("CLICOLOR_FORCE", "1")
        .arg("not-a-subcommand")
        .output()
        .unwrap();
    assert!(!bad.status.success());
    let bad_stderr = String::from_utf8(bad.stderr).unwrap();
    assert!(
        !bad_stderr.contains('\x1b'),
        "parse error leaked ANSI: {bad_stderr:?}"
    );
}

/// How long a picker test may take from spawn to exit.
const PICKER_RUN_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);

/// What a run answered at the database picker left behind.
struct PickerRun {
    status: std::process::ExitStatus,
    stdout: Vec<u8>,
    terminal: String,
}

/// Runs `dbvalet <global_args> run` in `dir`, with `envs`, stdin and stderr on a terminal and
/// stdout on a pipe, and types `keys` once the database picker shows.
fn answer_database_picker(
    dir: &std::path::Path,
    global_args: &[&str],
    envs: &[(&str, &str)],
    keys: &[u8],
) -> PickerRun {
    use std::io::Read;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use nix::sys::termios::{SetArg, cfmakeraw, tcgetattr, tcsetattr};

    let deadline = Instant::now() + PICKER_RUN_LIMIT;
    let pty = nix::pty::openpty(None, None).unwrap();
    // Raw from the start, so a key typed before the picker reads it is still a key.
    let mut termios = tcgetattr(&pty.slave).unwrap();
    cfmakeraw(&mut termios);
    tcsetattr(&pty.slave, SetArg::TCSANOW, &termios).unwrap();
    let terminal_stderr = pty.slave.try_clone().unwrap();
    let mut cmd = Command::new(DBVALET);
    cmd.env(TEST_KEYCHAIN_VAR, "1")
        .env_remove("NO_COLOR")
        .env_remove("CLICOLOR")
        .env_remove("CLICOLOR_FORCE")
        .env("TERM", "xterm-256color")
        .env("XDG_STATE_HOME", dir.join("state"))
        .envs(envs.iter().copied())
        .current_dir(dir)
        .args(global_args)
        .args(["run", "--", "sh", "-c", "echo child-ran"])
        .stdin(Stdio::from(pty.slave))
        .stdout(Stdio::piped())
        .stderr(Stdio::from(terminal_stderr));
    let mut child = cmd.spawn().unwrap();
    // Only the child may hold the terminal's other end, so reading it ends when the run does.
    drop(cmd);

    let mut stdout_pipe = child.stdout.take().unwrap();
    let stdout = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout_pipe.read_to_end(&mut bytes).unwrap();
        bytes
    });
    let mut master = std::fs::File::from(pty.master);
    let mut reader = master.try_clone().unwrap();
    let (chunks, received) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1024];
        // Linux reports EIO, not EOF, once the last holder of the other end has gone.
        while let Ok(n @ 1..) = reader.read(&mut buf) {
            if chunks.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let mut shown = Vec::new();
    while !String::from_utf8_lossy(&shown).contains("Which database?") {
        match received.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(chunk) => shown.extend(chunk),
            Err(_) => kill_and_fail(&mut child, &shown, "no picker"),
        }
    }
    master.write_all(keys).unwrap();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            kill_and_fail(&mut child, &shown, "still running");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    while let Ok(chunk) = received.recv_timeout(deadline.saturating_duration_since(Instant::now()))
    {
        shown.extend(chunk);
    }
    PickerRun {
        status,
        stdout: stdout.join().unwrap(),
        terminal: String::from_utf8_lossy(&shown).into_owned(),
    }
}

fn kill_and_fail(child: &mut std::process::Child, shown: &[u8], why: &str) -> ! {
    let _ = child.kill();
    let _ = child.wait();
    panic!("{why}: {}", String::from_utf8_lossy(shown));
}

/// Whether `text` holds an ANSI colour or text-style sequence (`ESC [ … m`). The picker's
/// cursor movements are other sequences and don't count.
fn has_colour_codes(text: &str) -> bool {
    text.split("\x1b[").skip(1).any(|rest| {
        rest.trim_start_matches(|c: char| c.is_ascii_digit() || c == ';')
            .starts_with('m')
    })
}

fn two_database_project(name: &str) -> std::path::PathBuf {
    project(
        name,
        "[databases.cli-test-app.roles]\n\
         reader = { member_of = \"dbvalet_reader\", read_only = true }\n\
         [databases.cli-test-analytics.roles]\n\
         reader = { member_of = \"dbvalet_reader\", read_only = true }\n",
    )
}

#[test]
fn escape_at_the_database_picker_exits_non_zero_before_the_keychain() {
    let dir = two_database_project("cli-test-picker-escape");

    let run = answer_database_picker(&dir, &[], &[], b"\x1b");

    assert_eq!(run.status.code(), Some(1), "terminal: {:?}", run.terminal);
    assert!(
        run.terminal.contains("no database chosen"),
        "terminal: {:?}",
        run.terminal
    );
    assert!(
        !run.terminal.contains("admin login"),
        "terminal: {:?}",
        run.terminal
    );
    assert!(run.stdout.is_empty());
}

#[test]
fn ctrl_c_at_the_database_picker_exits_non_zero_before_the_keychain() {
    let dir = two_database_project("cli-test-picker-ctrl-c");

    let run = answer_database_picker(&dir, &[], &[], b"\x03");

    assert_eq!(run.status.code(), Some(1), "terminal: {:?}", run.terminal);
    assert!(
        run.terminal.contains("no database chosen"),
        "terminal: {:?}",
        run.terminal
    );
    assert!(
        !run.terminal.contains("admin login"),
        "terminal: {:?}",
        run.terminal
    );
    assert!(run.stdout.is_empty());
}

#[test]
fn enter_at_the_database_picker_runs_with_the_first_database() {
    let dir = two_database_project("cli-test-picker-enter");

    let run = answer_database_picker(&dir, &[], &[], b"\r");

    assert_eq!(run.status.code(), Some(1), "terminal: {:?}", run.terminal);
    assert!(
        run.terminal
            .contains("no admin login is stored for `cli-test-analytics`"),
        "terminal: {:?}",
        run.terminal
    );
    assert!(run.stdout.is_empty());
}

#[test]
fn down_then_enter_at_the_database_picker_runs_with_the_second_database() {
    let dir = two_database_project("cli-test-picker-down");

    let run = answer_database_picker(&dir, &[], &[], b"\x1b[B\r");

    assert_eq!(run.status.code(), Some(1), "terminal: {:?}", run.terminal);
    assert!(
        run.terminal
            .contains("no admin login is stored for `cli-test-app`"),
        "terminal: {:?}",
        run.terminal
    );
    assert!(run.stdout.is_empty());
}

#[test]
fn the_database_picker_is_coloured_unless_color_is_never() {
    let dir = two_database_project("cli-test-picker-colour");

    // CLICOLOR_FORCE makes cliclack's `console` colour unless dbvalet's own decision wins.
    let coloured = answer_database_picker(&dir, &[], &[], b"\x1b");
    let plain = answer_database_picker(
        &dir,
        &["--color=never"],
        &[("CLICOLOR_FORCE", "1")],
        b"\x1b",
    );

    // The picker's drawing ends with its last item, and dbvalet's own error comes after it.
    let coloured_picker = &coloured.terminal[..coloured.terminal.rfind("cli-test-app").unwrap()];
    let plain_picker = &plain.terminal[..plain.terminal.rfind("cli-test-app").unwrap()];
    assert!(
        has_colour_codes(coloured_picker),
        "terminal: {:?}",
        coloured.terminal
    );
    assert!(
        !has_colour_codes(plain_picker),
        "terminal: {:?}",
        plain.terminal
    );
    assert!(
        plain.terminal.contains("Which database?"),
        "terminal: {:?}",
        plain.terminal
    );
}

#[test]
fn completions_for_bash_zsh_and_fish_name_every_subcommand() {
    for shell in ["bash", "zsh", "fish"] {
        let output = Command::new(DBVALET)
            .env(TEST_KEYCHAIN_VAR, "1")
            .args(["completions", shell])
            .output()
            .unwrap();

        let script = String::from_utf8(output.stdout).unwrap();
        assert!(output.status.success(), "{shell}: {:?}", output.stderr);
        for subcommand in [
            "login",
            "doctor",
            "init",
            "run",
            "log",
            "gc",
            "status",
            "completions",
        ] {
            assert!(script.contains(subcommand), "{shell} lacks {subcommand}");
        }
    }
}

#[test]
fn completions_for_an_unsupported_shell_are_a_usage_error_that_names_the_shells() {
    let output = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .args(["completions", "tcsh"])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("the shell must be one of bash, zsh or fish"),
        "{stderr}"
    );
}

#[test]
fn completions_with_something_pasted_in_place_of_the_shell_fail_without_repeating_it() {
    let output = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .args([
            "completions",
            "postgresql://admin:pw-pasted-shell-36@db/app",
        ])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(!stderr.contains("pw-pasted-shell-36"), "{stderr}");
}

/// Two runs: a log v0.1.0 wrote, and a newer one with the pid and proxy port.
fn state_with_two_runs(name: &str) -> std::path::PathBuf {
    let state = state_home(name);
    let runs = state.join("dbvalet").join("runs");
    std::fs::create_dir_all(&runs).unwrap();
    std::fs::write(
        runs.join("20261202T150837.911779553Z-rmkbybgm3i4tlpln.log"),
        include_str!("fixtures/v0.1.0-run.log"),
    )
    .unwrap();
    std::fs::write(
        runs.join("20261203T090000.000000000Z-cccccccccccccccc.log"),
        "run_id: cccccccccccccccc\n\
         started_at: 2026-12-03T09:00:00Z\n\
         database: app\n\
         role: writer\n\
         valid_until: 2026-12-03T09:15:00Z\n\
         max_ttl: 480m\n\
         sql_log: enabled\n\
         pid: 4242\n\
         proxy_port: 54321\n\
         command: psql -c 'select 1'\n\
         \n\
         2026-12-03T09:00:01Z [Q] select 1\n\
         2026-12-03T09:00:02Z [P] select $1\n",
    )
    .unwrap();
    state
}

fn log_piped(state: &std::path::Path, args: &[&str]) -> std::process::Output {
    Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .env("XDG_STATE_HOME", state)
        .arg("log")
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn piped_log_output_is_byte_for_byte_what_it_was_before_the_table() {
    let state = state_with_two_runs("cli-test-log-piped-bytes");

    let list = log_piped(&state, &[]);
    let one = log_piped(&state, &["rmkbybgm3i4tlpln"]);
    let list_always = log_piped(&state, &["--color=always"]);

    assert_eq!(
        String::from_utf8(list.stdout).unwrap(),
        "2026-12-03T09:00:00Z  cccccccccccccccc  app  writer  psql -c 'select 1'\n\
         2026-12-02T15:08:37Z  rmkbybgm3i4tlpln  baseline  reader  psql -AtX -c 'SELECT 1'\n"
    );
    assert_eq!(
        String::from_utf8(one.stdout).unwrap(),
        include_str!("fixtures/v0.1.0-run.log")
    );
    assert_eq!(
        String::from_utf8(list_always.stdout).unwrap(),
        "2026-12-03T09:00:00Z  cccccccccccccccc  app  writer  psql -c 'select 1'\n\
         2026-12-02T15:08:37Z  rmkbybgm3i4tlpln  baseline  reader  psql -AtX -c 'SELECT 1'\n"
    );
}

#[test]
fn log_last_prints_the_newest_runs_log() {
    let state = state_with_two_runs("cli-test-log-last");

    let output = log_piped(&state, &["--last"]);

    assert!(output.status.success(), "{:?}", output.stderr);
    let shown = String::from_utf8(output.stdout).unwrap();
    assert!(shown.starts_with("run_id: cccccccccccccccc\n"), "{shown}");
    assert!(
        shown.ends_with("2026-12-03T09:00:02Z [P] select $1\n"),
        "{shown}"
    );
}

#[test]
fn log_last_with_no_runs_says_so_and_exits_zero() {
    let state = state_home("cli-test-log-last-empty");

    let output = log_piped(&state, &["--last"]);

    assert!(output.status.success(), "{:?}", output.stderr);
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "No runs logged yet.\n"
    );
}

#[test]
fn log_last_together_with_a_run_id_is_a_usage_error() {
    let state = state_with_two_runs("cli-test-log-last-and-id");

    let output = log_piped(&state, &["--last", "cccccccccccccccc"]);

    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
}

#[test]
fn log_json_lists_runs_without_styling_even_with_color_always() {
    let state = state_with_two_runs("cli-test-log-json-list");

    let output = log_piped(&state, &["--json", "--color=always"]);

    let shown = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    assert!(!shown.contains('\x1b'), "{shown:?}");
    let runs: serde_json::Value = serde_json::from_str(&shown).unwrap();
    assert_eq!(runs[0]["run_id"], "cccccccccccccccc");
    assert_eq!(runs[0]["queries"], 2);
    assert_eq!(runs[0]["pid"], 4242);
    assert_eq!(runs[1]["run_id"], "rmkbybgm3i4tlpln");
    assert_eq!(runs[1]["pid"], serde_json::Value::Null);
}

#[test]
fn log_json_for_one_run_and_for_the_last_run_holds_its_statements() {
    let state = state_with_two_runs("cli-test-log-json-one");

    let one = log_piped(&state, &["--json", "rmkbybgm3i4tlpln"]);
    let last = log_piped(&state, &["--json", "--last"]);

    let one: serde_json::Value = serde_json::from_slice(&one.stdout).unwrap();
    let last: serde_json::Value = serde_json::from_slice(&last.stdout).unwrap();
    assert_eq!(
        one["statements"],
        serde_json::json!([{"at": "2026-12-02T15:08:38Z", "kind": "query", "sql": "SELECT 1"}])
    );
    assert_eq!(last["run_id"], "cccccccccccccccc");
    assert_eq!(last["statements"][1]["kind"], "parse");
}

#[test]
fn log_with_something_pasted_in_place_of_a_run_id_fails_without_repeating_it() {
    let state = state_with_two_runs("cli-test-log-pasted-id");

    for args in [
        &["postgresql://admin:pw-pasted-log-58@db/app"][..],
        &["--json", "postgresql://admin:pw-pasted-log-58@db/app"],
    ] {
        let output = log_piped(&state, args);

        assert_eq!(output.status.code(), Some(1));
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains("that isn't a run ID"), "{stderr}");
        assert!(!stderr.contains("pw-pasted-log-58"), "{stderr}");
    }
}

#[test]
fn log_json_with_no_runs_is_an_empty_list_and_for_the_last_run_null() {
    let state = state_home("cli-test-log-json-empty");

    let list = log_piped(&state, &["--json"]);
    let last = log_piped(&state, &["--json", "--last"]);

    assert_eq!(String::from_utf8(list.stdout).unwrap(), "[]\n");
    assert_eq!(String::from_utf8(last.stdout).unwrap(), "null\n");
    assert!(list.status.success() && last.status.success());
}

#[test]
fn on_a_terminal_log_draws_a_table_and_color_never_or_no_color_keep_it_uncoloured() {
    let state = state_with_two_runs("cli-test-log-pty-table");
    let state = state.to_str().unwrap();

    let (styled_status, styled) = run_in_pty(&["log"], &[("XDG_STATE_HOME", state)], None);
    let (_, never) = run_in_pty(
        &["--color=never", "log"],
        &[("XDG_STATE_HOME", state)],
        None,
    );
    let (_, no_color) = run_in_pty(
        &["log"],
        &[("XDG_STATE_HOME", state), ("NO_COLOR", "1")],
        None,
    );

    assert!(styled_status.success(), "{styled:?}");
    assert!(has_colour_codes(&styled), "{styled:?}");
    for plain in [&never, &no_color] {
        assert!(!plain.contains('\x1b'), "{plain:?}");
        let lines: Vec<&str> = plain
            .lines()
            .map(|line| line.trim_end_matches('\r'))
            .collect();
        // The age column's width depends on the clock, so only what follows it is fixed.
        assert!(lines[0].starts_with("AGE "), "{plain:?}");
        assert!(
            lines[0].ends_with("  RUN ID            DB        ROLE    QUERIES  COMMAND"),
            "{plain:?}"
        );
        assert!(
            lines[1].contains("  cccccccccccccccc  app       writer  2        psql -c 'select 1'"),
            "{plain:?}"
        );
        assert!(
            lines[2]
                .contains("  rmkbybgm3i4tlpln  baseline  reader  1        psql -AtX -c 'SELECT 1'"),
            "{plain:?}"
        );
    }
}

fn ledger_dir(state: &std::path::Path) -> std::path::PathBuf {
    let ledger = state.join("dbvalet").join("ledger");
    std::fs::create_dir_all(&ledger).unwrap();
    ledger
}

#[test]
fn status_with_an_empty_ledger_says_nothing_is_running() {
    let state = state_home("cli-test-status-empty");

    let output = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .env("XDG_STATE_HOME", &state)
        .arg("status")
        .output()
        .unwrap();
    let json = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .env("XDG_STATE_HOME", &state)
        .args(["status", "--json"])
        .output()
        .unwrap();

    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "No active runs or orphaned logins.\n"
    );
    assert_eq!(String::from_utf8(json.stdout).unwrap(), "[]\n");
}

#[test]
fn status_shows_a_locked_entry_as_active_and_an_unlocked_one_as_orphaned_and_leaves_both() {
    let state = state_with_two_runs("cli-test-status-states");
    let ledger = ledger_dir(&state);
    let held_path = ledger.join("app.dbvalet_cccccccccccccccc");
    let orphan_path = ledger.join("baseline.dbvalet_rmkbybgm3i4tlpln");
    std::fs::write(&held_path, "writable\n").unwrap();
    std::fs::write(&orphan_path, "read-only\n").unwrap();
    let held = std::fs::File::open(&held_path).unwrap();
    held.lock().unwrap();

    let output = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .env("XDG_STATE_HOME", &state)
        .args(["status", "--json"])
        .output()
        .unwrap();

    assert!(output.status.success(), "{:?}", output.stderr);
    let entries: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(entries[0]["database"], "app");
    assert_eq!(entries[0]["state"], "active");
    assert_eq!(entries[0]["read_only"], serde_json::Value::Null);
    assert_eq!(entries[0]["run"]["proxy_port"], 54321);
    assert_eq!(entries[1]["database"], "baseline");
    assert_eq!(entries[1]["state"], "orphaned");
    assert_eq!(entries[1]["read_only"], true);
    assert_eq!(entries[1]["run"]["pid"], serde_json::Value::Null);
    assert_eq!(std::fs::read_to_string(&held_path).unwrap(), "writable\n");
    assert_eq!(
        std::fs::read_to_string(&orphan_path).unwrap(),
        "read-only\n"
    );
    let orphan = std::fs::File::open(&orphan_path).unwrap();
    assert!(orphan.try_lock().is_ok(), "status kept the orphan's lock");
}

#[test]
fn status_lists_an_orphan_without_a_run_log_and_points_at_gc() {
    let state = state_home("cli-test-status-no-log");
    std::fs::write(
        ledger_dir(&state).join("app.dbvalet_dddddddddddddddd"),
        "read-only\n",
    )
    .unwrap();

    let output = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .env("XDG_STATE_HOME", &state)
        .arg("status")
        .output()
        .unwrap();

    assert!(output.status.success(), "{:?}", output.stderr);
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "STATE     DB   LOGIN                     ROLE  PROXY  PID  AGE\n\
         orphaned  app  dbvalet_dddddddddddddddd\n\
         hint: 1 orphaned login waits for `dbvalet gc`\n"
    );
}

#[test]
fn the_top_help_starts_with_a_quick_start_and_fits_80_columns() {
    let output = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .arg("--help")
        .output()
        .unwrap();

    let help = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    assert!(!help.contains('\x1b'), "{help:?}");
    assert!(
        !help.contains('▄'),
        "the key is only drawn when styled: {help}"
    );
    let (before_commands, commands) = help.split_once("Commands:\n").unwrap();
    assert!(
        before_commands.contains("Quick start:\n  1. dbvalet setup\n  2. dbvalet run -- claude\n"),
        "{help}"
    );
    assert!(commands.starts_with("  setup "), "{help}");
    assert!(
        help.lines().all(|line| line.chars().count() <= 80),
        "{help}"
    );
}

#[test]
fn bare_dbvalet_prints_the_help_to_stderr_and_exits_two() {
    let output = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .output()
        .unwrap();

    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(stderr.contains("Quick start:"), "{stderr}");
    assert!(!stderr.contains('▄'), "{stderr}");
}

#[test]
fn on_a_terminal_the_help_draws_the_miniature_key_unless_color_is_never() {
    let (styled_status, styled) = run_in_pty(&["--help"], &[], None);
    let (_, never) = run_in_pty(&["--color=never", "--help"], &[], None);

    assert!(styled_status.success(), "{styled:?}");
    assert!(styled.contains("▄▀▀▄▄▄▄▄▄▄▄"), "{styled:?}");
    assert!(!never.contains("▄▀▀▄"), "{never:?}");
}

#[test]
fn on_a_terminal_one_runs_log_is_coloured_and_keeps_its_text() {
    let state = state_with_two_runs("cli-test-log-pty-one");
    let state = state.to_str().unwrap();

    let (status, shown) = run_in_pty(
        &["log", "cccccccccccccccc"],
        &[("XDG_STATE_HOME", state)],
        None,
    );
    let (_, never) = run_in_pty(
        &["--color=never", "log", "cccccccccccccccc"],
        &[("XDG_STATE_HOME", state)],
        None,
    );

    assert!(status.success(), "{shown:?}");
    assert!(has_colour_codes(&shown), "{shown:?}");
    assert!(!never.contains('\x1b'), "{never:?}");
    assert_eq!(console::strip_ansi_codes(&shown), never);
    assert!(never.contains("run_id: cccccccccccccccc\r\n"), "{never:?}");
    assert!(
        never.ends_with("2026-12-03T09:00:02Z [P] select $1\r\n"),
        "{never:?}"
    );
}

#[test]
fn on_a_32_column_terminal_the_color_option_wraps_to_fit() {
    let (status, shown) = run_in_pty_sized(&["--help"], &[], None, Some(32));
    assert!(status.success());
    let shown = console::strip_ansi_codes(&shown);
    assert!(shown.contains("--color <COLOR>"));
    assert!(shown.contains("[default: auto]"));
    assert!(
        shown
            .lines()
            .all(|line| console::measure_text_width(line) <= 32),
        "{shown}"
    );
}

#[test]
fn on_a_44_column_terminal_the_help_wraps_to_fit() {
    let (status, shown) = run_in_pty_sized(&["--help"], &[], None, Some(44));

    assert!(status.success(), "{shown:?}");
    let shown = console::strip_ansi_codes(&shown);
    assert!(
        shown.contains(
            "  setup        Store a database's admin\r\n               \
             login, grant read access, and\r\n"
        ),
        "{shown}"
    );
    assert!(
        shown
            .lines()
            .all(|line| line.trim_end_matches('\r').chars().count() <= 44),
        "{shown}"
    );
}

#[test]
fn on_a_44_column_terminal_the_run_list_keeps_each_run_id_and_role() {
    let state = state_with_two_runs("cli-test-log-narrow");
    let state = state.to_str().unwrap();

    let (status, shown) = run_in_pty_sized(
        &["--color=never", "log"],
        &[("XDG_STATE_HOME", state)],
        None,
        Some(44),
    );

    assert!(status.success(), "{shown:?}");
    assert!(
        shown.starts_with(
            "RUN ID            ROLE    COMMAND\r\n\
             cccccccccccccccc  writer  psql -c 'select 1'\r\n"
        ),
        "{shown}"
    );
    assert!(
        shown
            .lines()
            .all(|line| line.trim_end_matches('\r').chars().count() <= 44),
        "{shown}"
    );
}

#[test]
fn on_a_32_column_terminal_every_command_help_fits_and_run_keeps_double_dash_with_the_command() {
    let commands = [
        "run",
        "log",
        "status",
        "doctor",
        "gc",
        "setup",
        "login",
        "init",
        "completions",
    ];

    for command in commands {
        let (status, shown) = run_in_pty_sized(&[command, "--help"], &[], None, Some(32));
        assert!(status.success(), "{command}: {shown:?}");
        let shown = console::strip_ansi_codes(&shown);
        assert!(
            shown
                .lines()
                .all(|line| console::measure_text_width(line.trim_end_matches('\r')) <= 32),
            "{command}: {shown}"
        );
    }
    let (_, run_help) = run_in_pty_sized(&["run", "--help"], &[], None, Some(32));
    assert!(
        console::strip_ansi_codes(&run_help)
            .contains("Usage: dbvalet run [OPTIONS]\r\n       -- <COMMAND>...\r\n"),
        "{run_help:?}"
    );
}

#[test]
fn a_terminal_reporting_no_width_wraps_the_usage_to_columns_like_the_rest_of_the_help() {
    let (status, shown) = run_in_pty_sized(
        &["--color=never", "run", "--help"],
        &[("COLUMNS", "32")],
        None,
        Some(0),
    );

    assert!(status.success(), "{shown:?}");
    assert!(
        shown.contains("Usage: dbvalet run [OPTIONS]\r\n       -- <COMMAND>...\r\n"),
        "{shown:?}"
    );
}

#[test]
fn piped_help_keeps_usage_on_one_line_even_when_stderr_is_narrow() {
    let size = nix::pty::Winsize {
        ws_row: 24,
        ws_col: 32,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let pty = nix::pty::openpty(Some(&size), None).unwrap();
    let output = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .env_remove("COLUMNS")
        .stderr(Stdio::from(pty.slave))
        .args(["run", "--help"])
        .output()
        .unwrap();

    let help = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success());
    assert!(
        help.contains("Usage: dbvalet run [OPTIONS] -- <COMMAND>...\n"),
        "{help}"
    );
}

#[test]
fn a_narrow_terminal_keeps_the_supplied_database_option_in_parse_errors() {
    let (status, shown) = run_in_pty_sized(
        &["--color=never", "run", "--db", "app"],
        &[],
        None,
        Some(32),
    );
    assert_eq!(status.code(), Some(2));
    assert!(
        shown.contains("Usage: dbvalet run --db <DB> -- <COMMAND>..."),
        "{shown}"
    );
}

#[test]
fn on_a_32_column_terminal_status_and_the_run_list_stack_each_entry_to_fit() {
    let state = state_with_two_runs("cli-test-narrow-stack");
    std::fs::write(
        ledger_dir(&state).join("baseline.dbvalet_rmkbybgm3i4tlpln"),
        "read-only\n",
    )
    .unwrap();
    let state = state.to_str().unwrap();

    let (status_ok, status) = run_in_pty_sized(
        &["--color=never", "status"],
        &[("XDG_STATE_HOME", state)],
        None,
        Some(32),
    );
    let (log_ok, log) = run_in_pty_sized(
        &["--color=never", "log"],
        &[("XDG_STATE_HOME", state)],
        None,
        Some(32),
    );

    assert!(status_ok.success(), "{status:?}");
    assert_eq!(
        status,
        "dbvalet_rmkbybgm3i4tlpln\r\n  \
         orphaned · reader · baseline\r\n\
         hint: 1 orphaned login\r\n      \
         run `dbvalet gc`\r\n"
    );
    assert!(log_ok.success(), "{log:?}");
    assert_eq!(
        log,
        "cccccccccccccccc · app\r\n  \
         writer · psql -c 'select 1'\r\n\
         rmkbybgm3i4tlpln · baseline\r\n  \
         reader · psql -AtX -c 'SELECT…\r\n"
    );
}

#[test]
fn on_a_32_column_terminal_a_stacked_run_list_escapes_controls_in_the_command() {
    let state = state_home("cli-test-narrow-controls");
    let runs = state.join("dbvalet").join("runs");
    std::fs::create_dir_all(&runs).unwrap();
    std::fs::write(
        runs.join("20261203T090000.000000000Z-dddddddddddddddd.log"),
        "run_id: dddddddddddddddd\n\
         started_at: 2026-12-03T09:00:00Z\n\
         database: app\n\
         role: reader\n\
         command: a\x1b[2Jb\n",
    )
    .unwrap();

    let (status, shown) = run_in_pty_sized(
        &["--color=never", "log"],
        &[("XDG_STATE_HOME", state.to_str().unwrap())],
        None,
        Some(32),
    );

    assert!(status.success(), "{shown:?}");
    assert!(!shown.contains('\x1b'), "{shown:?}");
    assert!(shown.starts_with("dddddddddddddddd · app\r\n"), "{shown:?}");
}
