//! The local endpoint the child connects to. Each client connection must present the run
//! token; it then gets its own upstream connection as the temporary login. A cancel request
//! needs no token, as in PostgreSQL: it goes only to the server of the session whose secret
//! key it carries. When SQL logging is enabled, the proxy passively copies `Q` (simple
//! query) and `P` (parse) statement text to the run log without ever blocking or modifying
//! the wire stream (ADR-0002).

use std::collections::VecDeque;
use std::io;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::BytesMut;
use nix::errno::Errno;
use rustls_pki_types::ServerName;
use secrecy::SecretString;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::{Handle, RuntimeFlavor};
use tokio::sync::{Notify, oneshot};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

use crate::endpoint::{Endpoint, Tls};
use crate::runlog::RunLog;
use crate::source::{AccessDeadline, UpstreamLogin};
use crate::tls::{self, TlsError};

mod client;
mod sql_log;
mod upstream;
use client::{Startup, error_response, read_password, read_startup, refuse, token_matches};
use sql_log::relay_with_log;
use upstream::{
    CancelTargets, Cancellable, UpstreamRefusal, UpstreamStream, connect_upstream, forward_cancel,
};

/// SSL and GSS encryption requests are a length and a code, nothing more.
const ENCRYPTION_REQUEST_LEN: usize = 8;
const AUTHENTICATION_OK: [u8; 9] = [b'R', 0, 0, 0, 8, 0, 0, 0, 0];
const AUTHENTICATION_CLEARTEXT_PASSWORD: [u8; 9] = [b'R', 0, 0, 0, 8, 0, 0, 0, 3];
const ERROR_RESPONSE_TAG: u8 = b'E';
const NEGOTIATE_PROTOCOL_VERSION_TAG: u8 = b'v';
const INVALID_PASSWORD_SQLSTATE: &str = "28P01";
const CONNECTION_FAILURE_SQLSTATE: &str = "08006";

/// The client is local and sends its startup and token at once; the rest covers a remote
/// database's TCP, TLS and SCRAM round trips, even one that is slow to wake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// PostgreSQL's default `max_connections`, so no real client logs in more at once, and well
/// under macOS's default limit of 256 descriptors.
const MAX_PENDING_HANDSHAKES: usize = 100;
/// With no handshake left to close, a descriptor frees only when a session ends, so retrying
/// sooner only burns CPU.
const DESCRIPTORS_EXHAUSTED_PAUSE: Duration = Duration::from_millis(100);
/// An aborted idle handshake is dropped on the runtime's next turn, so needing more yields
/// than this means it's busy, and the accept loop pauses instead of waiting on it.
const MAX_EVICTION_YIELDS: usize = 8;
/// A flood that reconnects as soon as it's closed would otherwise churn the accept loop on a
/// whole core, and turn the pending handshakes over faster than a real client logs in.
const EVICTION_PACE: Duration = Duration::from_millis(1);
/// Any other accept error belongs to one connection, so the next accept likely succeeds.
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(10);
/// Long enough for the accept loop to close an idle handshake, and the handshake deadline
/// bounds the retries.
const DIAL_RETRY_PAUSE: Duration = Duration::from_millis(10);

#[derive(Debug)]
pub struct Proxy {
    port: u16,
    stop: oneshot::Sender<()>,
    accept_loop: JoinHandle<()>,
}

#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    #[error(transparent)]
    Tls(#[from] TlsError),
    #[error("couldn't listen on 127.0.0.1")]
    Listen(#[source] io::Error),
}

struct UpstreamTls {
    connector: TlsConnector,
    server_name: ServerName<'static>,
}

/// What every client connection is checked against and relayed as.
struct Access {
    token: SecretString,
    endpoint: Endpoint,
    tls: Option<UpstreamTls>,
    login: UpstreamLogin,
    sql_log: Option<RunLog>,
    deadline: AccessDeadline,
    cancel_targets: CancelTargets,
    /// A login or cancel has a dial to make and the proxy is out of descriptors, or the last
    /// such dial is done.
    descriptor_wanted: Notify,
    /// Dials waiting for a descriptor, counted by [`WaitingDial`].
    dials_waiting: AtomicUsize,
}

/// Counts a dial waiting for a descriptor while it lives, so the accept loop leaves freed
/// descriptors to it. A drop guard, so a dial that's aborted or panics can't leak the count
/// and stop the listener for good.
struct WaitingDial<'a>(&'a Access);

impl<'a> WaitingDial<'a> {
    fn new(access: &'a Access) -> Self {
        access.dials_waiting.fetch_add(1, Ordering::Relaxed);
        Self(access)
    }
}

impl Drop for WaitingDial<'_> {
    fn drop(&mut self) {
        self.0.dials_waiting.fetch_sub(1, Ordering::Relaxed);
        // So the accept loop accepts again.
        self.0.descriptor_wanted.notify_one();
    }
}

/// Listens on a random port of 127.0.0.1 until [`Proxy::stop`].
///
/// # Panics
///
/// On a multi-threaded runtime: closing the oldest pending handshake relies on a
/// current-thread one.
pub async fn start(
    endpoint: Endpoint,
    login: UpstreamLogin,
    token: SecretString,
    sql_log: Option<RunLog>,
    deadline: AccessDeadline,
) -> Result<Proxy, ProxyError> {
    let tls = match endpoint.tls() {
        Tls::Plaintext => None,
        Tls::VerifyFull(trust_root) => {
            let config = tls::client_config(trust_root)?;
            let server_name = tls::server_name(endpoint.host())?;
            Some(UpstreamTls {
                connector: TlsConnector::from(Arc::new(config)),
                server_name,
            })
        }
    };
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(ProxyError::Listen)?;
    let port = listener.local_addr().map_err(ProxyError::Listen)?.port();
    let access = Arc::new(Access {
        token,
        endpoint,
        tls,
        login,
        sql_log,
        deadline,
        cancel_targets: Mutex::default(),
        descriptor_wanted: Notify::new(),
        dials_waiting: AtomicUsize::new(0),
    });
    // The accept loop's eviction relies on no task running between its check and its abort.
    assert_eq!(
        Handle::current().runtime_flavor(),
        RuntimeFlavor::CurrentThread,
        "the proxy needs a current-thread runtime"
    );
    let (stop, stopped) = oneshot::channel();
    let accept_loop = tokio::spawn(accept(
        listener,
        access,
        stopped,
        HANDSHAKE_TIMEOUT,
        MAX_PENDING_HANDSHAKES,
    ));
    Ok(Proxy {
        port,
        stop,
        accept_loop,
    })
}

impl Proxy {
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Closes the listener and every client and upstream connection before it returns.
    pub async fn stop(self) {
        // The loop ends on either a message or a dropped sender, so a failed send is fine.
        let _ = self.stop.send(());
        // A panicked loop has already dropped its connections, and teardown must go on.
        let _ = self.accept_loop.await;
    }
}

async fn accept(
    listener: TcpListener,
    access: Arc<Access>,
    mut stopped: oneshot::Receiver<()>,
    handshake_timeout: Duration,
    max_pending_handshakes: usize,
) {
    let mut connections = JoinSet::new();
    // Connections that haven't shown the token yet, oldest first. A task drops its `Arc` once
    // the token checks out, and the runtime is current-thread (checked in `start`), so none
    // passes that check between the pruning below and an abort.
    let mut pending: VecDeque<(AbortHandle, Weak<()>)> = VecDeque::new();
    loop {
        // While a dial waits for a descriptor, new clients wait in the kernel's backlog; a
        // dial gives up at its handshake deadline, so that's at most 10 s.
        let accepting = access.dials_waiting.load(Ordering::Relaxed) == 0;
        tokio::select! {
            // In this order, so a dial's wake is handled before the listener could take the
            // descriptor it frees.
            biased;
            _ = &mut stopped => break,
            () = access.descriptor_wanted.notified() => {
                // A wake after the last waiting dial is done only lets the listener accept
                // again.
                if access.dials_waiting.load(Ordering::Relaxed) > 0 {
                    evict_oldest(&mut pending);
                }
            }
            Some(_) = connections.join_next() => {}
            accepted = listener.accept(), if accepting => match accepted {
                Ok((client, _)) => {
                    let handshake_deadline = Instant::now() + handshake_timeout;
                    pending.retain(|(_, unauthenticated)| unauthenticated.strong_count() > 0);
                    // The oldest handshake goes, so idle sockets can't lock out a real login.
                    if pending.len() >= max_pending_handshakes {
                        evict_oldest(&mut pending);
                    }
                    let unauthenticated = Arc::new(());
                    let marker = Arc::downgrade(&unauthenticated);
                    let task = connections.spawn(serve(
                        client,
                        Arc::clone(&access),
                        handshake_deadline,
                        unauthenticated,
                    ));
                    pending.push_back((task, marker));
                }
                Err(err) => {
                    if out_of_descriptors(&err)
                        && let Some(evicted) = evict_oldest(&mut pending)
                    {
                        wait_for_eviction(&evicted).await;
                    } else {
                        tokio::time::sleep(accept_error_pause(&err)).await;
                    }
                }
            },
        }
    }
    connections.shutdown().await;
}

/// Closes the oldest connection that hasn't shown the token yet, if there is one.
fn evict_oldest(pending: &mut VecDeque<(AbortHandle, Weak<()>)>) -> Option<AbortHandle> {
    pending.retain(|(_, unauthenticated)| unauthenticated.strong_count() > 0);
    let (oldest, _) = pending.pop_front()?;
    oldest.abort();
    Some(oldest)
}

/// An aborted task frees its descriptor only once the runtime drops it, so the next accept
/// waits for that, one shortage to one eviction, and then for [`EVICTION_PACE`].
async fn wait_for_eviction(evicted: &AbortHandle) {
    for _ in 0..MAX_EVICTION_YIELDS {
        if evicted.is_finished() {
            break;
        }
        tokio::task::yield_now().await;
    }
    let pause = if evicted.is_finished() {
        EVICTION_PACE
    } else {
        DESCRIPTORS_EXHAUSTED_PAUSE
    };
    tokio::time::sleep(pause).await;
}

fn out_of_descriptors(err: &io::Error) -> bool {
    // `io::ErrorKind::TooManyOpenFiles` is unstable (`io_error_too_many_open_files`).
    matches!(
        err.raw_os_error().map(Errno::from_raw),
        Some(Errno::EMFILE | Errno::ENFILE)
    )
}

fn accept_error_pause(err: &io::Error) -> Duration {
    if out_of_descriptors(err) {
        DESCRIPTORS_EXHAUSTED_PAUSE
    } else {
        ACCEPT_ERROR_PAUSE
    }
}

async fn serve(
    mut client: TcpStream,
    access: Arc<Access>,
    handshake_deadline: Instant,
    unauthenticated: Arc<()>,
) {
    // A broken connection ends only itself; the client sees its socket close.
    let _ = relay(&mut client, &access, handshake_deadline, unauthenticated).await;
}

async fn relay(
    client: &mut TcpStream,
    access: &Access,
    handshake_deadline: Instant,
    unauthenticated: Arc<()>,
) -> io::Result<()> {
    let Ok(startup) = tokio::time::timeout_at(handshake_deadline, read_startup(client)).await
    else {
        refuse_late(client);
        return Ok(());
    };
    let parameters = match startup? {
        Startup::Session(parameters) => parameters,
        Startup::Cancel(key) => {
            // Its dial may ask for an idle handshake to be closed, and that mustn't be itself.
            drop(unauthenticated);
            // PostgreSQL never answers a cancel request either, so a failed or late one ends
            // quietly.
            let _ = tokio::time::timeout_at(handshake_deadline, forward_cancel(access, &key)).await;
            return Ok(());
        }
    };
    let logged_in = tokio::time::timeout_at(
        handshake_deadline,
        log_in(client, access, &parameters, unauthenticated),
    )
    .await;
    let Ok(logged_in) = logged_in else {
        refuse_late(client);
        return Ok(());
    };
    let Some((mut server, unread, _cancellable)) = logged_in? else {
        return Ok(());
    };
    match &access.sql_log {
        Some(log) => {
            relay_with_log(client, server, &access.deadline, &parameters, &unread, log).await?;
        }
        None => {
            let mut client = LeaseStream {
                socket: client,
                deadline: access.deadline.clone(),
            };
            let mut server = LeaseStream {
                socket: &mut server,
                deadline: access.deadline.clone(),
            };
            tokio::io::copy_bidirectional(&mut client, &mut server).await?;
        }
    }
    Ok(())
}

/// Best effort only: a client that stalls on purpose may not be reading.
fn refuse_late(client: &TcpStream) {
    let _ = client.try_write(&error_response(
        CONNECTION_FAILURE_SQLSTATE,
        "the dbvalet proxy closed a connection that took too long to log in",
    ));
}

/// An upstream session through its `ReadyForQuery`, as [`connect_upstream`] returns it.
type LoggedIn<'a> = (UpstreamStream, BytesMut, Option<Cancellable<'a>>);

/// Checks the client's token and logs in upstream with its startup `parameters`. `None` when
/// the connection ends there, with a refusal the client has been sent.
async fn log_in<'a>(
    client: &mut TcpStream,
    access: &'a Access,
    parameters: &[(String, String)],
    unauthenticated: Arc<()>,
) -> io::Result<Option<LoggedIn<'a>>> {
    client.write_all(&AUTHENTICATION_CLEARTEXT_PASSWORD).await?;
    let password = read_password(client).await?;
    if !token_matches(&password, &access.token) {
        refuse(
            client,
            INVALID_PASSWORD_SQLSTATE,
            "password authentication failed: the dbvalet proxy accepts only this run's token",
        )
        .await?;
        return Ok(None);
    }
    // The token holder's connection no longer counts toward the cap, so it's never evicted.
    drop(unauthenticated);
    if access.deadline.has_passed() {
        refuse(
            client,
            CONNECTION_FAILURE_SQLSTATE,
            "this run reached its max_ttl",
        )
        .await?;
        return Ok(None);
    }
    let (server, unread, cancellable) = match connect_upstream(access, parameters).await {
        Ok(connected) => connected,
        Err(UpstreamRefusal::ErrorResponse(error)) => {
            client.write_all(&error).await?;
            return Ok(None);
        }
        Err(UpstreamRefusal::Failed(reason)) => {
            refuse(client, CONNECTION_FAILURE_SQLSTATE, &reason).await?;
            return Ok(None);
        }
    };
    client.write_all(&AUTHENTICATION_OK).await?;
    client.write_all(&unread).await?;
    Ok(Some((server, unread, cancellable)))
}

// Guard writes as well as the teardown timer: an already-ready socket may be
// polled before the timer on resume, including a write that was pending at suspend.
struct LeaseStream<T> {
    socket: T,
    deadline: AccessDeadline,
}

impl<T: AsyncRead + Unpin> AsyncRead for LeaseStream<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for LeaseStream<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.deadline.has_passed() {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        Pin::new(&mut self.socket).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bytes::BytesMut;
    use postgres_protocol::message::frontend;
    use tokio::io::AsyncReadExt;

    use std::net::SocketAddr;

    use nix::errno::Errno;
    use secrecy::ExposeSecret;

    use super::client::CancelKey;
    use super::*;

    /// Far longer than a loopback exchange takes, so only a proxy that never answers fails.
    const LOOPBACK_TIMEOUT: Duration = Duration::from_secs(5);
    /// Far longer than any whole test below takes, so a hang fails instead of blocking.
    const TEST_DEADLINE: Duration = Duration::from_secs(20);
    /// Long enough for a loopback login, short enough to keep these tests quick.
    const SHORT_HANDSHAKE: Duration = Duration::from_millis(500);
    /// Far longer than a loopback accept takes, so a listener that accepts too soon fails.
    const QUEUED_FOR: Duration = Duration::from_millis(200);
    /// Far more connections than any of these tests opens.
    const NO_CAP: usize = 1_000;
    const RUN_TOKEN: &str = "run-token";
    const READY_FOR_QUERY: [u8; 6] = [b'Z', 0, 0, 0, 5, b'I'];
    const CANCEL_KEY: &[u8] = b"\0\0\x30\x39\xde\xad\xbe\xef";

    async fn bounded(test: impl Future<Output = ()>) {
        tokio::time::timeout(TEST_DEADLINE, test)
            .await
            .expect("the test outlived its deadline");
    }

    fn access(upstream: &TcpListener) -> Access {
        Access {
            token: SecretString::from(RUN_TOKEN),
            endpoint: Endpoint::new(
                "127.0.0.1".to_owned(),
                upstream.local_addr().unwrap().port(),
                "postgres".to_owned(),
                true,
            )
            .unwrap(),
            tls: None,
            login: UpstreamLogin::new("login".to_owned(), SecretString::from("unused-password")),
            sql_log: None,
            deadline: AccessDeadline::after(Duration::from_secs(60)),
            cancel_targets: Mutex::default(),
            descriptor_wanted: Notify::new(),
            dials_waiting: AtomicUsize::new(0),
        }
    }

    /// Runs the accept loop until the returned sender is dropped.
    async fn listen(
        access: Access,
        handshake_timeout: Duration,
        max_pending_handshakes: usize,
    ) -> (SocketAddr, oneshot::Sender<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel();
        tokio::spawn(accept(
            listener,
            Arc::new(access),
            stopped,
            handshake_timeout,
            max_pending_handshakes,
        ));
        (address, stop)
    }

    /// Plays a server that accepts the proxy's login at once, and returns its end.
    async fn accept_login(upstream: &TcpListener) -> TcpStream {
        let (mut server, _) = upstream.accept().await.unwrap();
        let len = server.read_u32().await.unwrap();
        server
            .read_exact(&mut vec![0; len as usize - 4])
            .await
            .unwrap();
        server.write_all(&AUTHENTICATION_OK).await.unwrap();
        server.write_all(&READY_FOR_QUERY).await.unwrap();
        server
    }

    /// Sends a startup and the run token without waiting for the proxy.
    async fn send_login(proxy: SocketAddr) -> TcpStream {
        let mut client = TcpStream::connect(proxy).await.unwrap();
        let mut out = BytesMut::new();
        frontend::startup_message([("user", "agent"), ("database", "app")], &mut out).unwrap();
        frontend::password_message(RUN_TOKEN.as_bytes(), &mut out).unwrap();
        client.write_all(&out).await.unwrap();
        client
    }

    /// Reads what a logged-in client gets before its first query.
    async fn read_login_reply(client: &mut TcpStream) -> Vec<u8> {
        let mut reply = vec![0; AUTHENTICATION_CLEARTEXT_PASSWORD.len() + 9 + 6];
        client.read_exact(&mut reply).await.unwrap();
        reply
    }

    fn logged_in_reply() -> Vec<u8> {
        [
            &AUTHENTICATION_CLEARTEXT_PASSWORD[..],
            &AUTHENTICATION_OK,
            &READY_FOR_QUERY,
        ]
        .concat()
    }

    async fn read_until_closed(socket: &mut TcpStream) -> Vec<u8> {
        let mut received = Vec::new();
        tokio::time::timeout(LOOPBACK_TIMEOUT, socket.read_to_end(&mut received))
            .await
            .expect("the proxy didn't close the connection")
            .unwrap();
        received
    }

    /// Whether `received` holds a FATAL `ErrorResponse` with this SQLSTATE.
    fn is_refusal(received: &[u8], sqlstate: &str) -> bool {
        received.first() == Some(&ERROR_RESPONSE_TAG)
            && received
                .windows(sqlstate.len() + 1)
                .any(|field| field == format!("C{sqlstate}").as_bytes())
    }

    #[tokio::test]
    async fn a_session_reusing_a_held_cancel_key_is_refused_before_the_client_sees_it() {
        let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let access = Access {
            token: SecretString::from("run-token"),
            endpoint: Endpoint::new(
                "127.0.0.1".to_owned(),
                upstream.local_addr().unwrap().port(),
                "postgres".to_owned(),
                true,
            )
            .unwrap(),
            tls: None,
            login: UpstreamLogin::new("login".to_owned(), SecretString::from("unused-password")),
            sql_log: None,
            deadline: AccessDeadline::after(Duration::from_secs(60)),
            cancel_targets: Mutex::default(),
            descriptor_wanted: Notify::new(),
            dials_waiting: AtomicUsize::new(0),
        };
        let key = CancelKey::parse(b"\0\0\x30\x39\xde\xad\xbe\xef").unwrap();
        let first_server = "[::1]:5432".parse().unwrap();
        access
            .cancel_targets
            .lock()
            .unwrap()
            .insert(key.clone(), first_server);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut proxy_end, _) = listener.accept().await.unwrap();
        let second_server = async {
            let (mut server, _) = upstream.accept().await.unwrap();
            let len = server.read_u32().await.unwrap();
            server
                .read_exact(&mut vec![0; len as usize - 4])
                .await
                .unwrap();
            server
                .write_all(
                    b"R\0\0\0\x08\0\0\0\0K\0\0\0\x0c\0\0\x30\x39\xde\xad\xbe\xefZ\0\0\0\x05I",
                )
                .await
                .unwrap();
            server
        };
        let session = async {
            let mut out = BytesMut::new();
            frontend::startup_message([("user", "agent"), ("database", "app")], &mut out).unwrap();
            frontend::password_message(b"run-token", &mut out).unwrap();
            client.write_all(&out).await.unwrap();
            let mut received = Vec::new();
            client.read_to_end(&mut received).await.unwrap();
            received
        };
        let proxy = async move {
            let relayed = relay(
                &mut proxy_end,
                &access,
                Instant::now() + HANDSHAKE_TIMEOUT,
                Arc::new(()),
            )
            .await;
            relayed.map(|()| access)
        };

        let (_server, received, relayed) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(second_server, session, proxy)
        })
        .await
        .unwrap();

        let (asked_for_password, refusal) =
            received.split_at(AUTHENTICATION_CLEARTEXT_PASSWORD.len());
        assert_eq!(asked_for_password, AUTHENTICATION_CLEARTEXT_PASSWORD);
        assert_eq!(refusal.first(), Some(&ERROR_RESPONSE_TAG), "{received:?}");
        assert!(
            !received
                .windows(4)
                .any(|window| window == b"\xde\xad\xbe\xef"),
            "the client got the secret key: {received:?}"
        );
        let access = relayed.unwrap();
        assert_eq!(
            access.cancel_targets.lock().unwrap().get(&key),
            Some(&first_server)
        );
    }

    #[tokio::test]
    async fn an_expired_proxy_connection_cannot_write_to_its_peer() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut socket = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (peer, _) = listener.accept().await.unwrap();
        let mut stream = LeaseStream {
            socket: &mut socket,
            deadline: AccessDeadline::at(std::time::Duration::ZERO),
        };

        let error = stream.write_all(b"test").await.unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            peer.try_read(&mut [0; 4]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[tokio::test]
    async fn an_expired_split_write_half_cannot_write_to_its_peer() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut socket = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (peer, _) = listener.accept().await.unwrap();
        let (_, write_half) = socket.split();
        let mut stream = LeaseStream {
            socket: write_half,
            deadline: AccessDeadline::at(std::time::Duration::ZERO),
        };

        let error = stream.write_all(b"test").await.unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            peer.try_read(&mut [0; 4]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn running_out_of_descriptors_pauses_accepting_longer_than_other_errors() {
        let emfile = io::Error::from_raw_os_error(Errno::EMFILE as i32);
        let enfile = io::Error::from_raw_os_error(Errno::ENFILE as i32);
        let aborted = io::Error::from_raw_os_error(Errno::ECONNABORTED as i32);

        assert_eq!(accept_error_pause(&emfile), Duration::from_millis(100));
        assert_eq!(accept_error_pause(&enfile), Duration::from_millis(100));
        assert_eq!(accept_error_pause(&aborted), Duration::from_millis(10));
    }

    #[tokio::test]
    async fn a_startup_that_stalls_after_three_bytes_is_refused_at_the_handshake_deadline() {
        bounded(async {
            let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let (proxy, _stop) = listen(access(&upstream), SHORT_HANDSHAKE, NO_CAP).await;
            let started = std::time::Instant::now();
            let mut client = TcpStream::connect(proxy).await.unwrap();

            client.write_all(b"\0\0\0").await.unwrap();
            let received = read_until_closed(&mut client).await;

            assert!(started.elapsed() >= SHORT_HANDSHAKE);
            assert!(is_refusal(&received, "08006"), "{received:?}");
        })
        .await;
    }

    #[tokio::test]
    async fn a_cancel_request_that_stalls_mid_packet_is_refused_at_the_handshake_deadline() {
        bounded(async {
            let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let (proxy, _stop) = listen(access(&upstream), SHORT_HANDSHAKE, NO_CAP).await;
            let started = std::time::Instant::now();
            let mut client = TcpStream::connect(proxy).await.unwrap();

            // The length and code of a 16-byte CancelRequest, without its key.
            client
                .write_all(b"\0\0\0\x10\x04\xd2\x16\x2e")
                .await
                .unwrap();
            let received = read_until_closed(&mut client).await;

            assert!(started.elapsed() >= SHORT_HANDSHAKE);
            assert!(is_refusal(&received, "08006"), "{received:?}");
        })
        .await;
    }

    #[tokio::test]
    async fn an_upstream_that_stalls_during_login_is_refused_at_the_handshake_deadline() {
        bounded(async {
            let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let (proxy, _stop) = listen(access(&upstream), SHORT_HANDSHAKE, NO_CAP).await;

            let mut client = send_login(proxy).await;
            let (_silent_server, _) = upstream.accept().await.unwrap();
            let received = read_until_closed(&mut client).await;

            let (asked_for_password, refusal) =
                received.split_at(AUTHENTICATION_CLEARTEXT_PASSWORD.len());
            assert_eq!(asked_for_password, AUTHENTICATION_CLEARTEXT_PASSWORD);
            assert!(is_refusal(refusal, "08006"), "{received:?}");
        })
        .await;
    }

    #[tokio::test]
    async fn a_logged_in_session_still_relays_after_the_handshake_deadline() {
        bounded(async {
            let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let (proxy, _stop) = listen(access(&upstream), SHORT_HANDSHAKE, NO_CAP).await;
            let (mut client, mut server) = tokio::join!(send_login(proxy), accept_login(&upstream));
            assert_eq!(read_login_reply(&mut client).await, logged_in_reply());

            // Opened after the session, so once the proxy closes it the session's deadline is past.
            let mut idle = TcpStream::connect(proxy).await.unwrap();
            read_until_closed(&mut idle).await;
            client.write_all(b"ping").await.unwrap();
            let mut ping = [0; 4];
            server.read_exact(&mut ping).await.unwrap();
            server.write_all(b"pong").await.unwrap();
            let mut pong = [0; 4];
            tokio::time::timeout(LOOPBACK_TIMEOUT, client.read_exact(&mut pong))
                .await
                .unwrap()
                .unwrap();

            assert_eq!(&ping, b"ping");
            assert_eq!(&pong, b"pong");
        })
        .await;
    }

    #[tokio::test]
    async fn a_full_cap_closes_the_oldest_connection_that_has_not_logged_in() {
        bounded(async {
            let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let (proxy, _stop) = listen(access(&upstream), HANDSHAKE_TIMEOUT, 2).await;
            let mut oldest = TcpStream::connect(proxy).await.unwrap();
            let mut second = TcpStream::connect(proxy).await.unwrap();
            let _third = TcpStream::connect(proxy).await.unwrap();

            let received = read_until_closed(&mut oldest).await;
            let mut startup = BytesMut::new();
            frontend::startup_message([("user", "agent")], &mut startup).unwrap();
            second.write_all(&startup).await.unwrap();
            let mut asked_for_password = [0; 9];
            tokio::time::timeout(LOOPBACK_TIMEOUT, second.read_exact(&mut asked_for_password))
                .await
                .unwrap()
                .unwrap();

            assert_eq!(received, b"");
            assert_eq!(asked_for_password, AUTHENTICATION_CLEARTEXT_PASSWORD);
        })
        .await;
    }

    #[tokio::test]
    async fn each_eviction_for_a_descriptor_waits_out_the_pace_before_the_next_accept() {
        bounded(async {
            let mut pending = VecDeque::new();
            for _ in 0..2 {
                let unauthenticated = Arc::new(());
                let marker = Arc::downgrade(&unauthenticated);
                let task = tokio::spawn(async move {
                    let _unauthenticated = unauthenticated;
                    std::future::pending::<()>().await;
                });
                pending.push_back((task.abort_handle(), marker));
            }

            let started = Instant::now();
            let mut freed = Vec::new();
            for _ in 0..2 {
                let evicted = evict_oldest(&mut pending).unwrap();
                wait_for_eviction(&evicted).await;
                freed.push(evicted.is_finished());
            }

            assert_eq!(freed, [true, true]);
            assert!(
                started.elapsed() >= 2 * EVICTION_PACE,
                "{:?}",
                started.elapsed()
            );
        })
        .await;
    }

    /// Runs the accept loop on `access` until the returned sender is dropped.
    async fn listen_shared(access: &Arc<Access>) -> (SocketAddr, oneshot::Sender<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel();
        tokio::spawn(accept(
            listener,
            Arc::clone(access),
            stopped,
            HANDSHAKE_TIMEOUT,
            NO_CAP,
        ));
        (address, stop)
    }

    /// Connects and sends a startup; the proxy asks for the token once it has accepted.
    async fn send_startup(proxy: SocketAddr) -> TcpStream {
        let mut client = TcpStream::connect(proxy).await.unwrap();
        let mut startup = BytesMut::new();
        frontend::startup_message([("user", "agent")], &mut startup).unwrap();
        client.write_all(&startup).await.unwrap();
        client
    }

    #[tokio::test]
    async fn the_listener_leaves_freed_descriptors_to_a_waiting_dial_until_it_is_aborted() {
        bounded(async {
            let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let access = Arc::new(access(&upstream));
            let (proxy, _stop) = listen_shared(&access).await;
            let dialing = {
                let access = Arc::clone(&access);
                tokio::spawn(async move {
                    let _waiting = WaitingDial::new(&access);
                    access.descriptor_wanted.notify_one();
                    std::future::pending::<()>().await;
                })
            };
            while access.dials_waiting.load(Ordering::Relaxed) == 0 {
                tokio::task::yield_now().await;
            }

            let mut queued = send_startup(proxy).await;
            let mut prompt = [0; 9];
            let while_dialing = tokio::time::timeout(QUEUED_FOR, queued.read_exact(&mut prompt))
                .await
                .is_ok();
            // Checked here: an early accept has already used up the prompt read below.
            assert!(!while_dialing, "the listener accepted while a dial waited");
            dialing.abort();
            let _ = dialing.await;
            let waiting_after = access.dials_waiting.load(Ordering::Relaxed);
            tokio::time::timeout(LOOPBACK_TIMEOUT, queued.read_exact(&mut prompt))
                .await
                .expect("the listener didn't accept again")
                .unwrap();

            assert_eq!(waiting_after, 0);
            assert_eq!(prompt, AUTHENTICATION_CLEARTEXT_PASSWORD);
        })
        .await;
    }

    #[tokio::test]
    async fn a_wake_with_no_dial_waiting_closes_no_connection() {
        bounded(async {
            let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let access = Arc::new(access(&upstream));
            let (proxy, _stop) = listen_shared(&access).await;
            let mut idle = send_startup(proxy).await;
            let mut prompt = [0; 9];
            idle.read_exact(&mut prompt).await.unwrap();

            access.descriptor_wanted.notify_one();
            // The loop handles the wake before it accepts this client, so the wake is done
            // once this client is asked for its token.
            let mut later = send_startup(proxy).await;
            later.read_exact(&mut prompt).await.unwrap();
            let still_open = matches!(
                idle.try_read(&mut [0; 1]),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock
            );

            assert!(still_open, "a stale wake closed a connection");
        })
        .await;
    }

    #[tokio::test]
    async fn a_dial_short_of_descriptors_closes_the_oldest_connection_that_has_not_logged_in() {
        bounded(async {
            let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let access = Arc::new(access(&upstream));
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let proxy = listener.local_addr().unwrap();
            let (_stop, stopped) = oneshot::channel();
            tokio::spawn(accept(
                listener,
                Arc::clone(&access),
                stopped,
                HANDSHAKE_TIMEOUT,
                NO_CAP,
            ));
            let mut startup = BytesMut::new();
            frontend::startup_message([("user", "agent")], &mut startup).unwrap();
            let mut prompts = [[0; 9]; 2];
            let mut clients = Vec::new();
            for prompt in &mut prompts {
                let mut client = TcpStream::connect(proxy).await.unwrap();
                client.write_all(&startup).await.unwrap();
                client.read_exact(prompt).await.unwrap();
                clients.push(client);
            }
            let [mut oldest, mut newer] = <[TcpStream; 2]>::try_from(clients).unwrap();

            let waiting = WaitingDial::new(&access);
            access.descriptor_wanted.notify_one();
            let received = read_until_closed(&mut oldest).await;
            drop(waiting);
            let mut password = BytesMut::new();
            frontend::password_message(RUN_TOKEN.as_bytes(), &mut password).unwrap();
            newer.write_all(&password).await.unwrap();
            let _server = accept_login(&upstream).await;
            let mut logged_in = [0; 15];
            newer.read_exact(&mut logged_in).await.unwrap();

            assert_eq!(prompts, [AUTHENTICATION_CLEARTEXT_PASSWORD; 2]);
            assert_eq!(received, b"");
            assert_eq!(
                logged_in[..],
                [&AUTHENTICATION_OK[..], &READY_FOR_QUERY].concat()
            );
        })
        .await;
    }

    #[tokio::test]
    async fn a_login_gets_through_while_idle_connections_fill_the_cap() {
        bounded(async {
            let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let (proxy, _stop) = listen(access(&upstream), HANDSHAKE_TIMEOUT, 2).await;
            let _idle = [
                TcpStream::connect(proxy).await.unwrap(),
                TcpStream::connect(proxy).await.unwrap(),
            ];

            let (mut client, _server) = tokio::time::timeout(LOOPBACK_TIMEOUT, async {
                tokio::join!(send_login(proxy), accept_login(&upstream))
            })
            .await
            .unwrap();

            assert_eq!(read_login_reply(&mut client).await, logged_in_reply());
        })
        .await;
    }

    #[tokio::test]
    async fn a_cancel_gets_through_while_idle_connections_fill_the_cap() {
        bounded(async {
            let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let access = access(&upstream);
            let key = CancelKey::parse(CANCEL_KEY).unwrap();
            let request = key.cancel_request();
            access
                .cancel_targets
                .lock()
                .unwrap()
                .insert(key, upstream.local_addr().unwrap());
            let (proxy, _stop) = listen(access, HANDSHAKE_TIMEOUT, 2).await;
            let _idle = [
                TcpStream::connect(proxy).await.unwrap(),
                TcpStream::connect(proxy).await.unwrap(),
            ];

            let mut client = TcpStream::connect(proxy).await.unwrap();
            client.write_all(request.expose_secret()).await.unwrap();
            let forwarded = tokio::time::timeout(LOOPBACK_TIMEOUT, async {
                let (mut server, _) = upstream.accept().await.unwrap();
                let mut forwarded = vec![0; request.expose_secret().len()];
                server.read_exact(&mut forwarded).await.unwrap();
                forwarded
            })
            .await
            .unwrap();

            assert_eq!(forwarded, request.expose_secret());
        })
        .await;
    }

    #[tokio::test]
    async fn a_flood_of_new_connections_never_closes_a_session_past_its_token_check() {
        bounded(async {
            let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let (proxy, _stop) = listen(access(&upstream), HANDSHAKE_TIMEOUT, 2).await;
            let (mut relaying, mut relaying_server) =
                tokio::join!(send_login(proxy), accept_login(&upstream));
            assert_eq!(read_login_reply(&mut relaying).await, logged_in_reply());
            let mut logging_in = send_login(proxy).await;
            // The proxy dials upstream only once the token has checked out.
            let (mut logging_in_server, _) = upstream.accept().await.unwrap();

            let mut flood = Vec::new();
            for _ in 0..10 {
                flood.push(TcpStream::connect(proxy).await.unwrap());
            }
            // With a cap of 2, the eighth is closed only once all ten have been accepted.
            read_until_closed(&mut flood[7]).await;
            let len = logging_in_server.read_u32().await.unwrap();
            logging_in_server
                .read_exact(&mut vec![0; len as usize - 4])
                .await
                .unwrap();
            logging_in_server
                .write_all(&AUTHENTICATION_OK)
                .await
                .unwrap();
            logging_in_server.write_all(&READY_FOR_QUERY).await.unwrap();
            let logged_in =
                tokio::time::timeout(LOOPBACK_TIMEOUT, read_login_reply(&mut logging_in))
                    .await
                    .unwrap();
            relaying.write_all(b"ping").await.unwrap();
            let mut ping = [0; 4];
            tokio::time::timeout(LOOPBACK_TIMEOUT, relaying_server.read_exact(&mut ping))
                .await
                .unwrap()
                .unwrap();

            assert_eq!(logged_in, logged_in_reply());
            assert_eq!(&ping, b"ping");
        })
        .await;
    }

    #[tokio::test]
    async fn a_client_that_withholds_its_token_is_refused_at_the_handshake_deadline() {
        bounded(async {
            let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let (proxy, _stop) = listen(access(&upstream), SHORT_HANDSHAKE, NO_CAP).await;
            let mut client = TcpStream::connect(proxy).await.unwrap();
            let mut startup = BytesMut::new();
            frontend::startup_message([("user", "agent")], &mut startup).unwrap();

            client.write_all(&startup).await.unwrap();
            let received = read_until_closed(&mut client).await;

            let (asked_for_password, refusal) =
                received.split_at(AUTHENTICATION_CLEARTEXT_PASSWORD.len());
            assert_eq!(asked_for_password, AUTHENTICATION_CLEARTEXT_PASSWORD);
            assert!(is_refusal(refusal, "08006"), "{received:?}");
        })
        .await;
    }

    #[tokio::test]
    async fn an_upstream_that_stalls_after_its_backend_key_is_refused_at_the_handshake_deadline() {
        bounded(async {
            let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let (proxy, _stop) = listen(access(&upstream), SHORT_HANDSHAKE, NO_CAP).await;

            let mut client = send_login(proxy).await;
            let (mut server, _) = upstream.accept().await.unwrap();
            let len = server.read_u32().await.unwrap();
            server
                .read_exact(&mut vec![0; len as usize - 4])
                .await
                .unwrap();
            server.write_all(&AUTHENTICATION_OK).await.unwrap();
            server
                .write_all(b"K\0\0\0\x0c\0\0\x30\x39\xde\xad\xbe\xef")
                .await
                .unwrap();
            let received = read_until_closed(&mut client).await;

            let (asked_for_password, refusal) =
                received.split_at(AUTHENTICATION_CLEARTEXT_PASSWORD.len());
            assert_eq!(asked_for_password, AUTHENTICATION_CLEARTEXT_PASSWORD);
            assert!(is_refusal(refusal, "08006"), "{received:?}");
        })
        .await;
    }

    #[tokio::test]
    async fn a_cancel_whose_server_never_closes_ends_quietly_at_the_handshake_deadline() {
        bounded(async {
            let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let access = access(&upstream);
            let key = CancelKey::parse(CANCEL_KEY).unwrap();
            let request = key.cancel_request();
            access
                .cancel_targets
                .lock()
                .unwrap()
                .insert(key, upstream.local_addr().unwrap());
            let (proxy, _stop) = listen(access, SHORT_HANDSHAKE, NO_CAP).await;
            let mut client = TcpStream::connect(proxy).await.unwrap();

            client.write_all(request.expose_secret()).await.unwrap();
            let (_silent_server, _) = upstream.accept().await.unwrap();
            let received = read_until_closed(&mut client).await;

            assert_eq!(received, b"");
        })
        .await;
    }
}
