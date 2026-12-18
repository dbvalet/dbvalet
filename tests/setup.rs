//! `dbvalet setup` on a terminal and off one, before it reaches a keychain or a database.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use nix::sys::termios::{
    LocalFlags, SetArg, SpecialCharacterIndices, Termios, cfmakeraw, tcgetattr, tcsetattr,
};
use nix::unistd::Pid;

const DBVALET: &str = env!("CARGO_BIN_EXE_dbvalet");
const TEST_KEYCHAIN_VAR: &str = "DBVALET_TEST_KEYCHAIN";
/// How long a wizard test may take from spawn to exit.
const SETUP_RUN_LIMIT: Duration = Duration::from_secs(10);
const ESCAPE: &[u8] = b"\x1b";

fn empty_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// What a wizard run on a terminal showed, and how it ended.
struct SetupRun {
    status: ExitStatus,
    terminal: String,
    /// The terminal's modes before setup started, and after it exited.
    modes: (Termios, Termios),
    /// Typed input setup left unread, which the shell would read next.
    unread: Vec<u8>,
}

/// Runs `dbvalet setup <args>` in `dir` with stdin, stdout and stderr on one terminal. For each
/// step, waits until the terminal shows its text (or, when it has none, until a prompt reads a
/// key), then types its keys. A terminal that `echoes`
/// starts as a user's does; otherwise it starts raw, so it never echoes what the test types.
fn answer_setup(dir: &Path, args: &[&str], echoes: bool, steps: &[(&str, &[u8])]) -> SetupRun {
    drive_setup(dir, args, echoes, steps, None)
}

/// Like [`answer_setup`], then sends `signal` to setup once every step's keys are typed.
fn drive_setup(
    dir: &Path,
    args: &[&str],
    echoes: bool,
    steps: &[(&str, &[u8])],
    signal: Option<Signal>,
) -> SetupRun {
    let deadline = Instant::now() + SETUP_RUN_LIMIT;
    let pty = nix::pty::openpty(None, None).unwrap();
    if !echoes {
        let mut termios = tcgetattr(&pty.slave).unwrap();
        cfmakeraw(&mut termios);
        tcsetattr(&pty.slave, SetArg::TCSANOW, &termios).unwrap();
    }
    let modes_before = tcgetattr(&pty.slave).unwrap();
    // Read once setup has exited, for the input it left behind.
    let next_reader = std::fs::File::from(pty.slave.try_clone().unwrap());
    let terminal_stdout = pty.slave.try_clone().unwrap();
    let terminal_stderr = pty.slave.try_clone().unwrap();
    let mut cmd = Command::new(DBVALET);
    cmd.env(TEST_KEYCHAIN_VAR, "1")
        .env_remove("NO_COLOR")
        .env("TERM", "xterm-256color")
        .env("XDG_STATE_HOME", dir.join("state"))
        .current_dir(dir)
        .arg("setup")
        .args(args)
        .stdin(Stdio::from(pty.slave))
        .stdout(Stdio::from(terminal_stdout))
        .stderr(Stdio::from(terminal_stderr));
    let mut child = cmd.spawn().unwrap();
    // Once `next_reader` is dropped only the child holds the terminal's other end, so reading
    // it ends when the run does.
    drop(cmd);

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
    let mut seen_up_to = 0;
    for (text, keys) in steps {
        if text.is_empty() {
            wait_for_key_read(&master, &mut child, &shown, deadline);
        }
        loop {
            let unseen = String::from_utf8_lossy(&shown[seen_up_to..]).into_owned();
            if let Some(at) = unseen.find(text) {
                seen_up_to += unseen[..at + text.len()].len();
                break;
            }
            match received.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(chunk) => shown.extend(chunk),
                Err(_) => kill_and_fail(&mut child, &shown, &format!("never showed {text:?}")),
            }
        }
        master.write_all(keys).unwrap();
    }
    if let Some(signal) = signal {
        kill(Pid::from_raw(child.id().try_into().unwrap()), signal).unwrap();
    }
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            kill_and_fail(&mut child, &shown, "still running");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let modes_after = tcgetattr(&master).unwrap();
    let unread = take_unread(next_reader);
    while let Ok(chunk) = received.recv_timeout(deadline.saturating_duration_since(Instant::now()))
    {
        shown.extend(chunk);
    }
    SetupRun {
        status,
        terminal: String::from_utf8_lossy(&shown).into_owned(),
        modes: (modes_before, modes_after),
        unread,
    }
}

/// Returns what is waiting to be read on the terminal, without waiting for more.
fn take_unread(mut reader: std::fs::File) -> Vec<u8> {
    let mut termios = tcgetattr(&reader).unwrap();
    cfmakeraw(&mut termios);
    termios.control_chars[SpecialCharacterIndices::VMIN as usize] = 0;
    termios.control_chars[SpecialCharacterIndices::VTIME as usize] = 0;
    tcsetattr(&reader, SetArg::TCSANOW, &termios).unwrap();
    let mut unread = Vec::new();
    let _ = reader.read_to_end(&mut unread);
    unread
}

/// Waits until a prompt is reading a key. console turns ISIG off for each read, so Ctrl-C typed
/// now is a key; with ISIG on, a terminal that isn't setup's controlling one would swallow it.
fn wait_for_key_read(
    terminal: &std::fs::File,
    child: &mut std::process::Child,
    shown: &[u8],
    deadline: Instant,
) {
    while tcgetattr(terminal)
        .unwrap()
        .local_flags
        .contains(LocalFlags::ISIG)
    {
        if Instant::now() > deadline {
            kill_and_fail(child, shown, "never read a key");
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn kill_and_fail(child: &mut std::process::Child, shown: &[u8], why: &str) -> ! {
    let _ = child.kill();
    let _ = child.wait();
    panic!("{why}: {}", String::from_utf8_lossy(shown));
}

#[test]
fn setup_with_piped_stdin_refuses_before_any_prompt_and_names_the_scriptable_commands() {
    let dir = empty_dir("setup-piped-stdin");

    let output = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .current_dir(&dir)
        .args(["setup", "app"])
        .stdin(Stdio::null())
        .output()
        .unwrap();

    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(1), "stderr: {stderr}");
    assert!(stderr.contains("needs a terminal"), "stderr: {stderr}");
    assert!(stderr.contains("dbvalet login app"), "stderr: {stderr}");
    assert!(stderr.contains("dbvalet init app"), "stderr: {stderr}");
    assert!(stderr.contains("dbvalet doctor app"), "stderr: {stderr}");
    assert!(output.stdout.is_empty());
    assert!(!dir.join("dbvalet.toml").exists());
}

#[test]
fn setup_with_stdout_piped_from_a_terminal_refuses_before_any_prompt() {
    let dir = empty_dir("setup-piped-stdout");
    let pty = nix::pty::openpty(None, None).unwrap();
    let terminal_stderr = pty.slave.try_clone().unwrap();

    let mut child = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .current_dir(&dir)
        .arg("setup")
        .stdin(Stdio::from(pty.slave))
        .stdout(Stdio::piped())
        .stderr(Stdio::from(terminal_stderr))
        .spawn()
        .unwrap();
    let mut shown = Vec::new();
    // Linux ends this read with EIO, not EOF, once the child has closed the terminal.
    let _ = std::fs::File::from(pty.master).read_to_end(&mut shown);
    let mut stdout = Vec::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut stdout)
        .unwrap();
    let status = child.wait().unwrap();
    let terminal = String::from_utf8_lossy(&shown);

    assert_eq!(status.code(), Some(1), "terminal: {terminal}");
    assert!(
        terminal.contains("needs a terminal"),
        "terminal: {terminal}"
    );
    assert!(
        terminal.contains("dbvalet login <alias>"),
        "terminal: {terminal}"
    );
    assert!(!terminal.contains("Alias"), "terminal: {terminal}");
    assert!(stdout.is_empty());
}

#[test]
fn escape_at_the_alias_prompt_exits_non_zero_and_writes_nothing() {
    let dir = empty_dir("setup-escape-alias");

    let run = answer_setup(&dir, &[], false, &[("Alias for this database", ESCAPE)]);

    assert_eq!(run.status.code(), Some(1), "terminal: {}", run.terminal);
    assert!(
        run.terminal.contains("setup cancelled"),
        "terminal: {}",
        run.terminal
    );
    let left: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
    assert!(left.is_empty(), "wrote {left:?}");
}

#[test]
fn a_malformed_connection_string_is_refused_at_the_prompt_without_being_shown() {
    let dir = empty_dir("setup-malformed-url");

    let run = answer_setup(
        &dir,
        &["setup-malformed"],
        false,
        &[
            (
                "Admin connection string",
                b"postgresql://admin:pw-setup-bad-41c@\r",
            ),
            ("it names no host", ESCAPE),
        ],
    );

    assert_eq!(run.status.code(), Some(1), "terminal: {}", run.terminal);
    assert!(
        !run.terminal.contains("pw-setup-bad-41c"),
        "terminal: {}",
        run.terminal
    );
    let left: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
    assert!(left.is_empty(), "wrote {left:?}");
}

#[test]
fn a_connection_string_pasted_into_a_terminal_that_echoes_is_never_shown() {
    let dir = empty_dir("setup-paste-echo");
    let paste: &[u8] = b"postgresql://admin:pw-setup-paste-7e2@\r";

    let run = answer_setup(
        &dir,
        &["setup-paste"],
        true,
        &[
            ("Admin connection string", paste),
            ("it names no host", paste),
            ("more than one `@`", ESCAPE),
        ],
    );

    assert_eq!(run.status.code(), Some(1), "terminal: {}", run.terminal);
    assert!(
        !run.terminal.contains("pw-setup-paste-7e2"),
        "terminal: {}",
        run.terminal
    );
}

#[test]
fn enter_at_the_alias_prompt_takes_app_and_shows_it() {
    let dir = empty_dir("setup-alias-default");

    let run = answer_setup(
        &dir,
        &[],
        true,
        &[
            ("Alias for this database", b""),
            ("", b"\r"),
            ("Admin connection string", ESCAPE),
        ],
    );

    assert_eq!(run.status.code(), Some(1), "terminal: {}", run.terminal);
    assert!(run.terminal.contains("alias: app"), "{}", run.terminal);
}

#[test]
fn a_connection_string_pasted_at_the_alias_prompt_is_never_shown() {
    let dir = empty_dir("setup-alias-paste");

    let run = answer_setup(
        &dir,
        &[],
        true,
        &[
            ("Alias for this database", b""),
            ("", b"postgresql://admin:pw-setup-alias-3f9@localhost/app\r"),
            // Refused and asked again.
            ("a database alias uses only letters", ESCAPE),
        ],
    );

    assert_eq!(run.status.code(), Some(1), "terminal: {}", run.terminal);
    assert!(
        !run.terminal.contains("pw-setup-alias-3f9"),
        "terminal: {}",
        run.terminal
    );
    let left: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
    assert!(left.is_empty(), "wrote {left:?}");
}

#[test]
fn ctrl_c_typed_with_a_paste_at_the_connection_string_prompt_leaves_none_of_it_for_the_shell() {
    let dir = empty_dir("setup-ctrl-c-paste");

    let run = answer_setup(
        &dir,
        &["setup-ctrl-c-paste"],
        true,
        &[(
            "Admin connection string",
            b"\x03postgresql://admin:pw-setup-burst-5d1@localhost/app\r",
        )],
    );

    assert_eq!(run.status.code(), Some(1), "terminal: {}", run.terminal);
    assert!(run.terminal.contains("setup cancelled"), "{}", run.terminal);
    assert!(
        !run.terminal.contains("pw-setup-burst-5d1"),
        "terminal: {}",
        run.terminal
    );
    assert_eq!(String::from_utf8_lossy(&run.unread), "");
}

#[test]
fn ctrl_c_with_keys_typed_ahead_at_the_alias_prompt_leaves_none_of_them_for_the_shell() {
    let dir = empty_dir("setup-ctrl-c-alias");

    let run = answer_setup(
        &dir,
        &[],
        true,
        &[
            ("Alias for this database", b""),
            ("", b"\x03echo TYPED-AHEAD\r"),
        ],
    );

    assert_eq!(run.status.code(), Some(1), "terminal: {}", run.terminal);
    assert!(!run.terminal.contains("TYPED-AHEAD"), "{}", run.terminal);
    assert_eq!(String::from_utf8_lossy(&run.unread), "");
    let left: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
    assert!(left.is_empty(), "wrote {left:?}");
}

#[test]
fn setup_with_stderr_redirected_refuses_before_any_prompt_and_names_the_scriptable_commands() {
    let dir = empty_dir("setup-redirected-stderr");
    let pty = nix::pty::openpty(None, None).unwrap();
    let terminal_stdout = pty.slave.try_clone().unwrap();

    let mut child = Command::new(DBVALET)
        .env(TEST_KEYCHAIN_VAR, "1")
        .current_dir(&dir)
        .args(["setup", "app"])
        .stdin(Stdio::from(pty.slave))
        .stdout(Stdio::from(terminal_stdout))
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut shown = Vec::new();
    // Linux ends this read with EIO, not EOF, once the child has closed the terminal.
    let _ = std::fs::File::from(pty.master).read_to_end(&mut shown);
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    let status = child.wait().unwrap();

    assert_eq!(status.code(), Some(1), "stderr: {stderr}");
    assert!(stderr.contains("needs a terminal"), "stderr: {stderr}");
    assert!(stderr.contains("dbvalet login app"), "stderr: {stderr}");
    assert!(
        shown.is_empty(),
        "terminal: {}",
        String::from_utf8_lossy(&shown)
    );
}

fn a_signal_at_the_connection_string_prompt_restores_the_terminal(name: &str, signal: Signal) {
    let dir = empty_dir(name);

    let run = drive_setup(
        &dir,
        &["setup-signal"],
        true,
        &[("Admin connection string", b"postgresql://adm")],
        Some(signal),
    );

    assert_eq!(
        run.status.code(),
        Some(128 + signal as i32),
        "terminal: {}",
        run.terminal
    );
    let (before, after) = &run.modes;
    assert_eq!(after.local_flags, before.local_flags, "{}", run.terminal);
    assert_eq!(after.input_flags, before.input_flags, "{}", run.terminal);
    let hidden = run.terminal.rfind("\x1b[?25l");
    assert!(
        run.terminal.rfind("\x1b[?25h") > hidden,
        "cursor left hidden: {}",
        run.terminal
    );
    let left: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
    assert!(left.is_empty(), "wrote {left:?}");
}

#[test]
fn sigterm_at_the_connection_string_prompt_restores_echo_and_the_cursor() {
    a_signal_at_the_connection_string_prompt_restores_the_terminal(
        "setup-sigterm",
        Signal::SIGTERM,
    );
}

#[test]
fn sighup_at_the_connection_string_prompt_restores_echo_and_the_cursor() {
    a_signal_at_the_connection_string_prompt_restores_the_terminal("setup-sighup", Signal::SIGHUP);
}

#[test]
fn sigint_at_the_connection_string_prompt_restores_echo_and_the_cursor() {
    a_signal_at_the_connection_string_prompt_restores_the_terminal("setup-sigint", Signal::SIGINT);
}

#[test]
fn on_a_colour_terminal_setup_opens_with_the_key_beside_its_name_and_alias() {
    let dir = empty_dir("setup-key-header");

    let run = answer_setup(
        &dir,
        &["setup-key-header"],
        false,
        &[("Admin connection string", ESCAPE)],
    );

    assert_eq!(run.status.code(), Some(1), "terminal: {}", run.terminal);
    assert!(
        run.terminal.contains("██    █████████████▌"),
        "{}",
        run.terminal
    );
    assert!(run.terminal.contains("dbvalet setup"), "{}", run.terminal);
    assert!(
        run.terminal.contains("setup-key-header"),
        "{}",
        run.terminal
    );
    assert!(
        run.terminal.contains("hidden, saved in the OS keychain"),
        "{}",
        run.terminal
    );
}

#[test]
fn with_color_never_setup_opens_with_a_plain_title_and_no_key() {
    let dir = empty_dir("setup-plain-header");

    let run = answer_setup(
        &dir,
        &["--color=never", "setup-plain-header"],
        false,
        &[("Admin connection string", ESCAPE)],
    );

    assert_eq!(run.status.code(), Some(1), "terminal: {}", run.terminal);
    assert!(!run.terminal.contains('█'), "{}", run.terminal);
    assert!(run.terminal.contains("dbvalet setup"), "{}", run.terminal);
}
