//! The proxy under idle connections, exhausted file descriptors and its handshake deadline.
//! These read the run's CPU time and descriptors from `/proc`, so they run on Linux only.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, ChildStdout, Command, Output, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use nix::sys::signal::{self, Signal};
use nix::unistd::Pid;

use crate::support::{
    DBVALET, printed, project_with_reader, runtime, superuser_count, sweeping, text,
};

/// Far longer than any of these runs takes, mint and teardown included.
const RUN_DEADLINE: Duration = Duration::from_secs(120);
/// The proxy closes a connection that hasn't logged in after 10 s.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// A loopback login takes milliseconds, so this only fails a proxy that can't serve it.
const LOGIN_WITHIN: Duration = Duration::from_secs(5);
const TEARDOWN_WITHIN: Duration = Duration::from_secs(15);
/// How long the run's CPU time is sampled while the proxy has nothing to do.
const CPU_SAMPLE: Duration = Duration::from_secs(2);
/// A quarter of one core over the sample, in the kernel's 100 Hz clock ticks; an accept
/// loop spinning on one core uses all 200.
const MAX_IDLE_CPU_TICKS: u64 = 50;

/// A `dbvalet run` with its soft descriptor limit lowered, whose child prints the proxy's
/// port, the token and the login, then waits on stdin. Its whole process group is
/// SIGKILLed and reaped when it's dropped before it exits, or once it outlives
/// [`RUN_DEADLINE`], so a failing test never leaves it running or hangs on it.
struct LimitedRun {
    child: Child,
    seen: String,
    // Kept open so the run never writes to a closed pipe.
    _stdout: BufReader<ChildStdout>,
    _watchdog: mpsc::Sender<()>,
}

impl LimitedRun {
    fn start(dir: &Path, descriptor_limit: u32) -> Self {
        let mut child = Command::new("sh")
            .current_dir(dir)
            .env("XDG_STATE_HOME", dir.join("state"))
            .args(["-c", "ulimit -S -n \"$0\" && exec \"$@\""])
            .arg(descriptor_limit.to_string())
            .args([DBVALET, "run", "--allow-plaintext", "--", "sh", "-c"])
            .arg(
                "echo \"port=$PGPORT\"; echo \"token=$PGPASSWORD\"; echo \"login=$PGUSER\"; \
                 echo READY; read line",
            )
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let group = Pid::from_raw(i32::try_from(child.id()).unwrap());
        let (watchdog, finished) = mpsc::channel::<()>();
        thread::spawn(move || {
            if finished.recv_timeout(RUN_DEADLINE) == Err(RecvTimeoutError::Timeout) {
                let _ = signal::killpg(group, Signal::SIGKILL);
            }
        });
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut seen = String::new();
        while !seen.ends_with("READY\n") {
            assert_ne!(stdout.read_line(&mut seen).unwrap(), 0, "stdout: {seen}");
        }
        Self {
            child,
            seen,
            _stdout: stdout,
            _watchdog: watchdog,
        }
    }

    fn port(&self) -> u16 {
        printed(&self.seen, "port").parse().unwrap()
    }

    fn token(&self) -> &str {
        printed(&self.seen, "token")
    }

    fn login(&self) -> &str {
        printed(&self.seen, "login")
    }

    /// `sh` execs `dbvalet`, so the child's pid is the run's.
    fn proc_dir(&self) -> String {
        format!("/proc/{}", self.child.id())
    }

    /// User and system CPU time the run has used, in clock ticks.
    fn cpu_ticks(&self) -> u64 {
        let stat = std::fs::read_to_string(format!("{}/stat", self.proc_dir())).unwrap();
        // utime and stime are fields 14 and 15; the command name before ") " may hold spaces.
        let after_name = stat.rsplit_once(") ").unwrap().1;
        let fields: Vec<&str> = after_name.split_whitespace().collect();
        fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap()
    }

    fn open_descriptors(&self) -> usize {
        std::fs::read_dir(format!("{}/fd", self.proc_dir()))
            .unwrap()
            .count()
    }

    /// Lets the child exit and waits for the run's teardown.
    fn finish(mut self) -> Output {
        self.child.stdin.take().unwrap().write_all(b"\n").unwrap();
        let ended = Instant::now();
        let mut stderr = String::new();
        self.child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        let status = self.child.wait().unwrap();
        assert!(
            ended.elapsed() < TEARDOWN_WITHIN,
            "teardown took {:?}",
            ended.elapsed()
        );
        Output {
            status,
            stdout: Vec::new(),
            stderr: stderr.into_bytes(),
        }
    }
}

impl Drop for LimitedRun {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let group = Pid::from_raw(i32::try_from(self.child.id()).unwrap());
            let _ = signal::killpg(group, Signal::SIGKILL);
            let _ = self.child.wait();
        }
    }
}

/// Logs in through the proxy with the run's token and runs `SELECT 42`.
fn select_42_through(run: &LimitedRun) -> Result<String, String> {
    runtime().block_on(async {
        let login = async {
            let (client, connection) = tokio_postgres::Config::new()
                .host("127.0.0.1")
                .port(run.port())
                .user(run.login())
                .password(run.token())
                .dbname("postgres")
                .connect(tokio_postgres::NoTls)
                .await?;
            tokio::spawn(connection);
            let row = client.query_one("SELECT 42::text", &[]).await?;
            Ok::<String, tokio_postgres::Error>(row.get(0))
        };
        match tokio::time::timeout(LOGIN_WITHIN, login).await {
            Ok(answer) => answer.map_err(|err| err.to_string()),
            Err(_) => Err(format!("no answer within {LOGIN_WITHIN:?}")),
        }
    })
}

fn idle_connections(run: &LimitedRun, count: usize) -> Vec<TcpStream> {
    (0..count)
        .map(|_| TcpStream::connect(("127.0.0.1", run.port())).unwrap())
        .collect()
}

fn cpu_ticks_over_sample(run: &LimitedRun) -> u64 {
    let before = run.cpu_ticks();
    // A sampling window, not a wait: nothing is expected to change during it.
    thread::sleep(CPU_SAMPLE);
    run.cpu_ticks() - before
}

fn wait_for_descriptors(run: &LimitedRun, limit: usize) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while run.open_descriptors() < limit {
        assert!(
            Instant::now() < deadline,
            "the run holds only {} of {limit} descriptors",
            run.open_descriptors()
        );
        thread::sleep(Duration::from_millis(50));
    }
}

fn role_count(login: &str) -> i64 {
    superuser_count("SELECT count(*) FROM pg_roles WHERE rolname = $1", login)
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_login_gets_through_1100_idle_connections_while_the_proxy_stays_idle() {
    let dir = project_with_reader("e2e-limits-idle-flood");
    let _sweeping = sweeping();
    let run = LimitedRun::start(&dir, 1024);
    let login = run.login().to_owned();

    let idle = idle_connections(&run, 1100);
    let busy_ticks = cpu_ticks_over_sample(&run);
    let started = Instant::now();
    let answer = select_42_through(&run);
    let login_took = started.elapsed();
    // A flood has to open 100 connections (the cap) within a real client's time to the
    // token to close its handshake; this login's whole time bounds that from above.
    eprintln!(
        "login took {login_took:?}: a flood needs over {:.0} connections/s to evict it",
        100.0 / login_took.as_secs_f64()
    );
    drop(idle);
    let output = run.finish();

    assert!(busy_ticks < MAX_IDLE_CPU_TICKS, "{busy_ticks} ticks");
    assert_eq!(answer.as_deref(), Ok("42"));
    assert!(output.status.success(), "stderr: {}", text(&output.stderr));
    assert!(!text(&output.stderr).contains("dbvalet:"));
    assert_eq!(role_count(&login), 0);
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_proxy_out_of_descriptors_stays_idle_and_logs_in_again_once_they_free() {
    let dir = project_with_reader("e2e-limits-descriptors");
    let _sweeping = sweeping();
    let run = LimitedRun::start(&dir, 64);

    // More than the 64 descriptors and fewer than the cap of 100, so the cap never acts.
    let idle = idle_connections(&run, 80);
    wait_for_descriptors(&run, 64);
    let busy_ticks = cpu_ticks_over_sample(&run);
    drop(idle);
    let answer = select_42_through(&run);
    let output = run.finish();

    assert!(busy_ticks < MAX_IDLE_CPU_TICKS, "{busy_ticks} ticks");
    assert_eq!(answer.as_deref(), Ok("42"));
    assert!(output.status.success(), "stderr: {}", text(&output.stderr));
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_run_whose_proxy_is_out_of_descriptors_still_drops_its_login() {
    let dir = project_with_reader("e2e-limits-teardown");
    let _sweeping = sweeping();
    let run = LimitedRun::start(&dir, 64);
    let login = run.login().to_owned();

    let _idle = idle_connections(&run, 80);
    wait_for_descriptors(&run, 64);
    let output = run.finish();

    assert!(output.status.success(), "stderr: {}", text(&output.stderr));
    assert!(!text(&output.stderr).contains("dbvalet:"));
    assert_eq!(role_count(&login), 0);
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_startup_that_stalls_after_three_bytes_is_refused_at_the_handshake_deadline() {
    let dir = project_with_reader("e2e-limits-stall");
    let _sweeping = sweeping();
    let run = LimitedRun::start(&dir, 1024);
    let mut stalled = TcpStream::connect(("127.0.0.1", run.port())).unwrap();
    stalled
        .set_read_timeout(Some(HANDSHAKE_TIMEOUT * 2))
        .unwrap();
    let started = Instant::now();

    stalled.write_all(b"\0\0\0").unwrap();
    let mut received = Vec::new();
    stalled.read_to_end(&mut received).unwrap();
    let closed_after = started.elapsed();
    let output = run.finish();

    assert!(
        closed_after >= HANDSHAKE_TIMEOUT - Duration::from_secs(1),
        "{closed_after:?}"
    );
    assert_eq!(received.first(), Some(&b'E'), "{received:?}");
    assert!(text(&received).contains("C08006\0"), "{received:?}");
    assert!(output.status.success(), "stderr: {}", text(&output.stderr));
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_long_query_and_an_idle_session_both_outlive_the_handshake_deadline() {
    let dir = project_with_reader("e2e-limits-long-query");
    let _sweeping = sweeping();
    let run = LimitedRun::start(&dir, 1024);
    let config = tokio_postgres::Config::new()
        .host("127.0.0.1")
        .port(run.port())
        .user(run.login())
        .password(run.token())
        .dbname("postgres")
        .clone();

    let (slept, answer) = runtime().block_on(async {
        tokio::time::timeout(RUN_DEADLINE, async {
            let (idle, idle_connection) = config.connect(tokio_postgres::NoTls).await.unwrap();
            tokio::spawn(idle_connection);
            let (busy, busy_connection) = config.connect(tokio_postgres::NoTls).await.unwrap();
            tokio::spawn(busy_connection);
            // Two seconds past the deadline, so both sessions are older than it afterwards.
            let slept = busy.simple_query("SELECT pg_sleep(12)").await.map(|_| ());
            let answer = idle
                .query_one("SELECT 42::text", &[])
                .await
                .map(|row| row.get::<_, String>(0));
            (slept, answer)
        })
        .await
        .unwrap()
    });
    let output = run.finish();

    assert!(slept.is_ok(), "{slept:?}");
    assert_eq!(answer.unwrap(), "42");
    assert!(output.status.success(), "stderr: {}", text(&output.stderr));
}
