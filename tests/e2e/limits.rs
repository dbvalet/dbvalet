//! The proxy under idle connections, exhausted file descriptors and its handshake deadline.
//! These read the run's CPU time from `/proc`, so they run on Linux only.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, ChildStdout, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use nix::sys::signal::{self, Signal};
use nix::unistd::Pid;
use postgres_protocol::message::frontend;
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox, SecretString};
use tokio_postgres::error::SqlState;

use crate::support::{
    DBVALET, printed, project_with_reader, runtime, superuser_count, sweeping, text,
    wait_for_active_query,
};

/// Far longer than any of these runs takes, mint and teardown included.
const RUN_DEADLINE: Duration = Duration::from_secs(120);
/// The proxy closes a connection that hasn't logged in after 10 s.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// A loopback login takes milliseconds, so this only fails a proxy that can't serve it.
const LOGIN_WITHIN: Duration = Duration::from_secs(5);
const TEARDOWN_WITHIN: Duration = Duration::from_secs(15);
/// 20 connections a second, far below the rate that could evict a real login.
const FLOOD_INTERVAL: Duration = Duration::from_millis(50);
/// A soft limit that 20 sessions and fewer than 100 idle sockets exhaust, so the cap of 100
/// never acts and only running out of descriptors can.
const SESSIONS_LEAVE_ROOM_LIMIT: u32 = 96;
const HELD_SESSIONS: usize = 20;
/// Logins waiting at the token prompt behind a full table, more than the spare descriptors
/// a run has been seen to keep.
const HELD_AT_THE_TOKEN: usize = 5;
const RECONNECTING_FLOOD_THREADS: usize = 60;
/// A fill takes about a second even on a loaded runner.
const FILL_WITHIN: Duration = Duration::from_secs(30);
/// Well before the 30 s the cancelled query would sleep.
const CANCEL_WITHIN: Duration = Duration::from_secs(10);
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
    // Kept open so the run never writes to a closed pipe.
    stdout: BufReader<ChildStdout>,
    port: u16,
    login: String,
    token: SecretString,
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
        // Owned from here on, so a failed start is killed and reaped too.
        let mut run = Self {
            stdout: BufReader::new(child.stdout.take().unwrap()),
            child,
            port: 0,
            login: String::new(),
            token: SecretString::from(""),
            _watchdog: watchdog,
        };
        // Holds the token, so it's secret too.
        let mut seen = SecretBox::new(Box::<String>::default());
        while !seen.expose_secret().ends_with("READY\n") {
            let read = run.stdout.read_line(seen.expose_secret_mut()).unwrap();
            assert_ne!(read, 0, "the child exited before it was ready");
        }
        let seen = seen.expose_secret();
        run.port = printed(seen, "port").parse().unwrap();
        run.login = printed(seen, "login").to_owned();
        run.token = SecretString::from(printed(seen, "token"));
        run
    }

    fn config(&self) -> tokio_postgres::Config {
        tokio_postgres::Config::new()
            .host("127.0.0.1")
            .port(self.port)
            .user(&self.login)
            .password(self.token.expose_secret())
            .dbname("postgres")
            .clone()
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
            let (client, connection) = run.config().connect(tokio_postgres::NoTls).await?;
            tokio::spawn(connection);
            let row = client.query_one("SELECT 42::text", &[]).await?;
            Ok::<String, tokio_postgres::Error>(row.get(0))
        };
        match tokio::time::timeout(LOGIN_WITHIN, login).await {
            Ok(answer) => answer.map_err(|err| match err.as_db_error() {
                Some(refusal) => format!(
                    "db error {}{}",
                    sqlstate(refusal.code().code()),
                    descriptor_label(refusal.message())
                ),
                None => err.to_string(),
            }),
            Err(_) => Err(format!("no answer within {LOGIN_WITHIN:?}")),
        }
    })
}

/// One backend message: its tag and its body.
fn read_frame(socket: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut header = [0; 5];
    socket.read_exact(&mut header).unwrap();
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    let mut body = vec![0; len - 4];
    socket.read_exact(&mut body).unwrap();
    (header[0], body)
}

/// Connects and sends a startup, then waits for the proxy to ask for the token.
fn at_the_token_prompt(run: &LimitedRun) -> TcpStream {
    let mut socket = TcpStream::connect(("127.0.0.1", run.port)).unwrap();
    socket.set_read_timeout(Some(LOGIN_WITHIN)).unwrap();
    let mut startup = BytesMut::new();
    frontend::startup_message(
        [("user", run.login.as_str()), ("database", "postgres")],
        &mut startup,
    )
    .unwrap();
    socket.write_all(&startup).unwrap();
    // Fixed text: an unexpected frame could hold a cancel key.
    let (tag, body) = read_frame(&mut socket);
    assert!(
        tag == b'R' && body == b"\0\0\0\x03",
        "the proxy didn't ask for the token"
    );
    socket
}

/// Sends the run's token on a socket [`at_the_token_prompt`] and reads through
/// `ReadyForQuery`, or returns the refusal's label.
fn present_token(run: &LimitedRun, socket: &mut TcpStream) -> Result<(), String> {
    let mut password = BytesMut::new();
    frontend::password_message(run.token.expose_secret().as_bytes(), &mut password).unwrap();
    socket.write_all(&password).unwrap();
    loop {
        match read_frame(socket) {
            (b'Z', _) => return Ok(()),
            (b'E', fields) => return Err(refusal_label(&fields)),
            _ => {}
        }
    }
}

/// An `ErrorResponse`'s SQLSTATE, with a label of this test's own instead of its message,
/// which an upstream server may fill with anything.
fn refusal_label(fields: &[u8]) -> String {
    let field = |code: u8| {
        fields
            .split(|&byte| byte == 0)
            .find_map(|field| field.strip_prefix(&[code]))
            .map(|value| String::from_utf8_lossy(value).into_owned())
            .unwrap_or_default()
    };
    format!(
        "{}{}",
        sqlstate(&field(b'C')),
        descriptor_label(&field(b'M'))
    )
}

/// A SQLSTATE is five ASCII letters or digits; anything else may be arbitrary text.
fn sqlstate(code: &str) -> &str {
    if code.len() == 5 && code.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        code
    } else {
        "an invalid SQLSTATE"
    }
}

/// Names the one failure these tests look for, without echoing the message.
fn descriptor_label(message: &str) -> &'static str {
    if message.contains("(os error 24)") {
        " (the proxy ran out of descriptors)"
    } else {
        ""
    }
}

fn idle_connections(run: &LimitedRun, count: usize) -> Vec<TcpStream> {
    (0..count)
        .map(|_| TcpStream::connect(("127.0.0.1", run.port)).unwrap())
        .collect()
}

/// Holds `count` logged-in sessions through the proxy, like an agent's connection pool.
fn hold_sessions(
    rt: &tokio::runtime::Runtime,
    run: &LimitedRun,
    count: usize,
) -> Vec<tokio_postgres::Client> {
    let config = run.config();
    rt.block_on(async {
        let mut held = Vec::new();
        for _ in 0..count {
            let (client, connection) = config.connect(tokio_postgres::NoTls).await.unwrap();
            tokio::spawn(connection);
            held.push(client);
        }
        held
    })
}

/// Opens idle connections one at a time, each waiting at the token prompt, until the proxy
/// has to close one to accept the next, which shows its descriptor table is full. A refusal
/// at the handshake deadline isn't silent, so that close is an eviction however long the
/// fill takes.
fn fill_descriptors(run: &LimitedRun) -> Vec<TcpStream> {
    let deadline = Instant::now() + FILL_WITHIN;
    let mut idle = Vec::new();
    // The prompt shows each was accepted: the run's descriptor count can't, since another of
    // its descriptors may close at the same moment.
    while closed_count(&idle) == 0 {
        assert!(Instant::now() < deadline, "the fill outlived its deadline");
        idle.push(at_the_token_prompt(run));
    }
    assert!(Instant::now() < deadline, "the fill outlived its deadline");
    idle
}

/// How many of `sockets` the proxy closed without a word. Peeks, so a refusal it sent
/// stays unread and never counts.
fn closed_count(sockets: &[TcpStream]) -> usize {
    sockets
        .iter()
        .filter(|socket| silently_closed(socket))
        .count()
}

fn silently_closed(socket: &TcpStream) -> bool {
    socket.set_nonblocking(true).unwrap();
    matches!(socket.peek(&mut [0; 1]), Ok(0))
}

/// What flood threads report, and their stop signal.
#[derive(Default)]
struct Flood {
    stop: AtomicBool,
    opened: AtomicUsize,
    evicted: AtomicUsize,
}

impl Flood {
    /// Whether a flood thread started at `started` should go on.
    fn going(&self, started: Instant) -> bool {
        !self.stop.load(Ordering::Relaxed) && started.elapsed() < RUN_DEADLINE
    }

    /// Waits until the proxy has closed a flood socket, which shows its table is full.
    fn wait_for_an_eviction(&self) {
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        while self.evicted.load(Ordering::Relaxed) == 0 {
            assert!(
                Instant::now() < deadline,
                "the flood never filled the table"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }
}

/// Stops the flood when dropped, so a failing test never leaves one running.
struct StopFlood(Arc<Flood>);

impl Drop for StopFlood {
    fn drop(&mut self) {
        self.0.stop.store(true, Ordering::Relaxed);
    }
}

/// Opens and holds one idle connection every [`FLOOD_INTERVAL`] until the flood stops.
fn slow_flood(port: u16, flood: Arc<Flood>) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let started = Instant::now();
        let mut held = Vec::new();
        while flood.going(started) {
            if let Ok(socket) =
                TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_secs(1))
            {
                held.push(socket);
                flood.opened.fetch_add(1, Ordering::Relaxed);
            }
            flood.evicted.store(closed_count(&held), Ordering::Relaxed);
            // The flood's pace, which is the point of it, not a wait.
            thread::sleep(FLOOD_INTERVAL);
        }
    })
}

/// Holds one idle connection, and opens the next as soon as the proxy closes it, until the
/// flood stops.
fn reconnecting_flood(port: u16, flood: Arc<Flood>) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let started = Instant::now();
        while flood.going(started) {
            let Ok(socket) =
                TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_secs(1))
            else {
                // The listen queue is full; a real flood would retry too.
                thread::sleep(Duration::from_millis(100));
                continue;
            };
            flood.opened.fetch_add(1, Ordering::Relaxed);
            socket
                .set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
            let mut reader = &socket;
            // A refusal at the handshake deadline comes before its EOF; only a silent close
            // is an eviction.
            let mut refused = false;
            while flood.going(started) {
                match reader.read(&mut [0; 256]) {
                    Ok(0) => {
                        if !refused {
                            flood.evicted.fetch_add(1, Ordering::Relaxed);
                        }
                        break;
                    }
                    Ok(_) => refused = true,
                    Err(err)
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => break,
                }
            }
        }
    })
}

/// Logs in through the proxy at least `count` times, and until the flood has opened `fresh`
/// more connections, so the flood runs throughout.
fn logins_during(
    run: &LimitedRun,
    flood: &Flood,
    count: usize,
    fresh: usize,
) -> Vec<Result<String, String>> {
    let opened_before = flood.opened.load(Ordering::Relaxed);
    let deadline = Instant::now() + RUN_DEADLINE / 2;
    let mut answers = Vec::new();
    while answers.len() < count || flood.opened.load(Ordering::Relaxed) < opened_before + fresh {
        assert!(
            Instant::now() < deadline,
            "the flood stopped opening connections"
        );
        answers.push(select_42_through(run));
    }
    answers
}

fn cpu_ticks_over_sample(run: &LimitedRun) -> u64 {
    let before = run.cpu_ticks();
    // A sampling window, not a wait: nothing is expected to change during it.
    thread::sleep(CPU_SAMPLE);
    run.cpu_ticks() - before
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
    let login = run.login.clone();

    // Held through teardown, so the run ends with the cap full.
    let _idle = idle_connections(&run, 1100);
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

    // Fewer than the cap of 100 fit in 64 descriptors, so the cap never acts.
    let idle = fill_descriptors(&run);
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
    let login = run.login.clone();

    let _idle = fill_descriptors(&run);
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
    let mut stalled = TcpStream::connect(("127.0.0.1", run.port)).unwrap();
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
    let config = run.config();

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

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_cancel_stops_a_running_query_while_idle_connections_fill_the_cap() {
    let dir = project_with_reader("e2e-limits-cancel");
    let _sweeping = sweeping();
    let run = LimitedRun::start(&dir, 1024);
    let config = run.config();
    let (cancel_token, cancel) = mpsc::channel();
    let query = thread::spawn(move || {
        runtime().block_on(async {
            let (client, connection) = config.connect(tokio_postgres::NoTls).await.unwrap();
            tokio::spawn(connection);
            cancel_token.send(client.cancel_token()).unwrap();
            client
                .simple_query("SELECT pg_sleep(30)")
                .await
                .map(|_| ())
                .map_err(|err| err.code().cloned())
        })
    });
    let cancel = cancel.recv_timeout(LOGIN_WITHIN).unwrap();
    wait_for_active_query(&run.login);

    // More than the cap of 100, so the cancel has to evict one to get in.
    let _idle = idle_connections(&run, 150);
    let cancelled_at = Instant::now();
    let sent = runtime().block_on(async {
        tokio::time::timeout(LOGIN_WITHIN, cancel.cancel_query(tokio_postgres::NoTls)).await
    });
    let (finished, finish) = mpsc::channel();
    thread::spawn(move || finished.send(query.join().unwrap()));
    let answer = finish.recv_timeout(CANCEL_WITHIN).unwrap();
    let cancelled_after = cancelled_at.elapsed();
    let output = run.finish();

    assert!(matches!(sent, Ok(Ok(()))), "{sent:?}");
    assert_eq!(answer, Err(Some(SqlState::QUERY_CANCELED)));
    assert!(cancelled_after < CANCEL_WITHIN, "took {cancelled_after:?}");
    assert!(output.status.success(), "stderr: {}", text(&output.stderr));
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_login_gets_through_idle_connections_that_take_the_descriptors_sessions_leave() {
    let dir = project_with_reader("e2e-limits-sessions-idle");
    let _sweeping = sweeping();
    let run = LimitedRun::start(&dir, SESSIONS_LEAVE_ROOM_LIMIT);
    let rt = runtime();
    let _sessions = hold_sessions(&rt, &run, HELD_SESSIONS);

    let mut idle = fill_descriptors(&run);
    // Queued in the listen backlog behind the full descriptor table.
    idle.extend(idle_connections(&run, 5));
    let answer = select_42_through(&run);
    let closed = closed_count(&idle);
    let output = run.finish();

    assert_eq!(answer.as_deref(), Ok("42"));
    // The fill's own eviction, the 5 queued sockets, and the login's accept and dial each
    // need one descriptor. A cascade would close every idle socket.
    assert!(
        closed <= 10,
        "{closed} of {} idle sockets closed",
        idle.len()
    );
    assert!(output.status.success(), "stderr: {}", text(&output.stderr));
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn every_login_gets_through_a_slow_flood_while_sessions_hold_descriptors() {
    let dir = project_with_reader("e2e-limits-sessions-flood");
    let _sweeping = sweeping();
    let run = LimitedRun::start(&dir, SESSIONS_LEAVE_ROOM_LIMIT);
    let rt = runtime();
    let _sessions = hold_sessions(&rt, &run, HELD_SESSIONS);
    let flood = Arc::new(Flood::default());
    let stop = StopFlood(Arc::clone(&flood));

    let worker = slow_flood(run.port, Arc::clone(&flood));
    flood.wait_for_an_eviction();
    let answers = logins_during(&run, &flood, 10, 2);
    drop(stop);
    worker.join().unwrap();
    let output = run.finish();

    assert_eq!(answers, vec![Ok("42".to_owned()); answers.len()]);
    assert!(output.status.success(), "stderr: {}", text(&output.stderr));
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn a_login_gets_through_when_idle_connections_take_every_descriptor() {
    let dir = project_with_reader("e2e-limits-every-descriptor");
    let _sweeping = sweeping();
    let run = LimitedRun::start(&dir, SESSIONS_LEAVE_ROOM_LIMIT);
    let rt = runtime();
    let _sessions = hold_sessions(&rt, &run, HELD_SESSIONS);

    // The table is full, so accepting the login takes the descriptor its eviction freed,
    // and its dial needs another.
    let _idle = fill_descriptors(&run);
    let answers = [(); 5].map(|()| select_42_through(&run));
    let output = run.finish();

    assert_eq!(answers, [(); 5].map(|()| Ok("42".to_owned())));
    assert!(output.status.success(), "stderr: {}", text(&output.stderr));
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn logins_held_at_the_token_all_get_through_a_full_descriptor_table() {
    let dir = project_with_reader("e2e-limits-held-dials");
    let _sweeping = sweeping();
    // Fewer than the cap of 100 fit in 64 descriptors, so the cap never acts.
    let run = LimitedRun::start(&dir, 64);

    let _idle = fill_descriptors(&run);
    // Each is accepted by closing the oldest idle socket, and nothing is queued after them.
    // At most a spare descriptor or two outlasts those accepts, so the later logins' dials
    // find none, and no accept would free one.
    let mut held: Vec<_> = (0..HELD_AT_THE_TOKEN)
        .map(|_| at_the_token_prompt(&run))
        .collect();
    let answers: Vec<_> = held
        .iter_mut()
        .map(|socket| present_token(&run, socket))
        .collect();
    let output = run.finish();

    assert_eq!(answers, vec![Ok(()); HELD_AT_THE_TOKEN]);
    assert!(output.status.success(), "stderr: {}", text(&output.stderr));
}

#[test]
#[ignore = "e2e: needs PostgreSQL on localhost:5432 and a keychain"]
fn every_login_gets_through_a_flood_that_reconnects_as_soon_as_it_is_closed() {
    let dir = project_with_reader("e2e-limits-reconnecting-flood");
    let _sweeping = sweeping();
    // Like the PR #90 interrogate's, scaled down to share CI with the other tests: more flood
    // threads than 64 descriptors leave room for.
    let run = LimitedRun::start(&dir, 64);
    let flood = Arc::new(Flood::default());
    let stop = StopFlood(Arc::clone(&flood));

    let workers: Vec<_> = (0..RECONNECTING_FLOOD_THREADS)
        .map(|_| reconnecting_flood(run.port, Arc::clone(&flood)))
        .collect();
    flood.wait_for_an_eviction();
    let answers = logins_during(&run, &flood, 100, 500);
    drop(stop);
    for worker in workers {
        worker.join().unwrap();
    }
    let output = run.finish();

    let failed: Vec<_> = answers.iter().filter(|answer| answer.is_err()).collect();
    assert!(
        failed.is_empty(),
        "{} of {} logins failed: {failed:?}",
        failed.len(),
        answers.len()
    );
    assert!(output.status.success(), "stderr: {}", text(&output.stderr));
}
