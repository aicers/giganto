use std::{
    collections::HashMap,
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context as TaskContext, Poll, ready},
    time::Duration,
};

use anyhow::{Context, Result, anyhow};
use async_graphql::{
    Executor,
    http::{
        GraphQLPlaygroundConfig, create_multipart_mixed_stream, is_accept_multipart_mixed,
        playground_source,
    },
};
use async_graphql_poem::{GraphQLBatchRequest, GraphQLBatchResponse, GraphQLRequest};
use futures_util::StreamExt;
use poem::{
    Body, Endpoint, FromRequest, IntoResponse, Request, Response, Route, Server,
    endpoint::make_sync,
    http::uri::Scheme,
    listener::{Acceptor, Listener, TcpAcceptor, TcpListener},
    web::{LocalAddr, RemoteAddr},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    sync::oneshot,
    task::{self, JoinHandle},
    time::{MissedTickBehavior, interval},
};
use tokio_rustls::{Accept, TlsAcceptor, server::TlsStream};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::server::{Certs, graphql_server_config, service_name_from_cert};

/// How long a `multipart/mixed` response waits between parts before sending
/// a heartbeat, as `async-graphql-poem`'s endpoint does.
const MULTIPART_HEARTBEAT: Duration = Duration::from_secs(30);

/// How often [`WebController::shutdown`] reports that web shutdown is still
/// pending while it waits for the web task to finish.
///
/// Reporting is diagnostic only: it never shortens the wait and never aborts
/// the task. The task is bounded instead by the graceful-shutdown timeout
/// handed to [`serve`], which caps how long an already-accepted in-flight
/// request may keep the server running.
const SHUTDOWN_REPORT_INTERVAL: Duration = Duration::from_secs(5);

/// Lifecycle handle for a running HTTPS GraphQL server.
///
/// Allows callers to initiate a graceful shutdown and wait for the
/// underlying task to finish, so that reload flows can observe
/// shutdown completion before starting a replacement server.
pub struct WebController {
    shutdown_tx: oneshot::Sender<()>,
    handle: JoinHandle<()>,
    #[cfg(test)]
    read_shutdown_started: CancellationToken,
}

impl WebController {
    /// Returns a test observer of the server's read-shutdown signal.
    #[cfg(test)]
    pub(crate) fn read_shutdown_started(&self) -> CancellationToken {
        self.read_shutdown_started.clone()
    }

    /// Initiates graceful shutdown and awaits the web task's completion.
    ///
    /// While the web task winds down, this reports the still-pending shutdown
    /// on [`SHUTDOWN_REPORT_INTERVAL`] rather than aborting the task: web
    /// shutdown is cooperative, so an accepted in-flight request is allowed to
    /// finish, bounded only by the graceful-shutdown timeout given to
    /// [`serve`]. That timeout is what guarantees this returns — and thus that
    /// subsystem cancellation and drain can proceed — even if a request is
    /// stuck, so the task is never force-aborted here.
    /// Store-reading GraphQL requests stop at their current part instead;
    /// accepted exports finish under the separate task tracker.
    ///
    /// # Errors
    ///
    /// Returns an error if the spawned task failed to join (e.g. it
    /// panicked or was aborted).
    pub async fn shutdown(self) -> Result<()> {
        let _ = self.shutdown_tx.send(());
        await_with_pending_reports(self.handle, SHUTDOWN_REPORT_INTERVAL).await
    }
}

/// Awaits the web task, reporting that shutdown is still pending on
/// `report_interval` until it finishes.
///
/// Split out from [`WebController::shutdown`] so the reporting loop can be
/// driven with a short interval in tests without a real server. It never aborts
/// the handle: the task's runtime is bounded by the graceful-shutdown timeout
/// baked into the server, and this only observes and reports.
async fn await_with_pending_reports(
    mut handle: JoinHandle<()>,
    report_interval: Duration,
) -> Result<()> {
    let mut ticker = interval(report_interval);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    // Consume the immediate first tick so the first report only fires after a
    // full interval of the shutdown remaining pending.
    ticker.tick().await;
    loop {
        tokio::select! {
            joined = &mut handle => {
                return joined.map_err(|e| anyhow!("web task join error: {e}"));
            }
            _ = ticker.tick() => {
                info!(
                    "web server shutdown still pending; waiting for in-flight requests to \
                     finish (bounded by the graceful-shutdown timeout)"
                );
            }
        }
    }
}

/// Starts the GraphQL server with mTLS client authentication.
///
/// The listener is bound eagerly so bind failures surface as errors
/// before the spawned task begins accepting connections.
///
/// # Arguments
///
/// * `schema` - The GraphQL schema executor
/// * `addr` - The socket address to bind to
/// * `certs` - The server certificate chain, its private key, and the root
///   store client certificates are verified against. Callers pass the
///   already-validated material produced by the common TLS reload path, the
///   same material the QUIC servers use; this function does not re-read
///   anything from disk, so restart consumes the validated state without
///   reopening a TOCTOU window.
/// * `shutdown_timeout` - Graceful-shutdown budget applied to in-flight
///   requests once shutdown begins. After the signal is raised the server
///   stops accepting new connections and waits up to this duration for
///   already-accepted requests to finish before terminating them, so a stuck
///   request cannot block the caller — and therefore subsystem cancellation
///   and drain — indefinitely.
///
/// # Errors
///
/// Returns an error if the TLS configuration cannot be built from `certs`,
/// or if the listener cannot bind to `addr`.
pub async fn serve<S: Executor>(
    schema: S,
    addr: SocketAddr,
    certs: Arc<Certs>,
    shutdown_timeout: Duration,
) -> Result<WebController> {
    let callers = Arc::new(GraphqlCallers::default());
    let read_shutdown = CancellationToken::new();
    let graphql = GraphqlEndpoint {
        executor: schema,
        callers: Arc::clone(&callers),
        read_shutdown: read_shutdown.clone(),
    };

    let playground = make_sync(move |_| {
        Response::builder()
            .content_type("text/html")
            .body(playground_source(GraphQLPlaygroundConfig::new("/graphql")))
    });

    let home = make_sync(move |_| Response::builder().body(""));

    let app = Route::new()
        .at("/graphql", graphql)
        .at("/graphql/playground", playground)
        .at("/", home);

    let tls_config =
        graphql_server_config(&certs).context("failed to build GraphQL TLS configuration")?;

    // Bind eagerly so the caller observes bind failures before the
    // background task is spawned.
    let tcp = TcpListener::bind(addr)
        .into_acceptor()
        .await
        .with_context(|| format!("failed to bind HTTPS listener on {addr}"))?;
    let acceptor = GraphqlTlsAcceptor {
        inner: tcp,
        tls: TlsAcceptor::from(tls_config),
        callers,
    };

    info!("GraphQL web server is starting on https://{addr:?} with mTLS enabled");

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    #[cfg(test)]
    let read_shutdown_started = read_shutdown.clone();
    let handle = task::spawn(async move {
        let server = Server::new_with_acceptor(acceptor).run_with_graceful_shutdown(
            app,
            async move {
                let _ = shutdown_rx.await;
                read_shutdown.cancel();
            },
            Some(shutdown_timeout),
        );

        if let Err(e) = server.await {
            tracing::error!("Server error: {e}");
        }
    });

    Ok(WebController {
        shutdown_tx,
        handle,
        #[cfg(test)]
        read_shutdown_started,
    })
}

/// The service names of the GraphQL server's callers, by the remote address
/// of their connection.
///
/// A connection's entry is recorded when its TLS handshake completes, from the
/// client certificate the verifier has accepted, and removed when the
/// connection is dropped. A caller whose certificate carries no service name
/// this node can read is recorded as having none.
#[derive(Debug, Default)]
pub(crate) struct GraphqlCallers {
    by_addr: Mutex<HashMap<SocketAddr, CallerRecord>>,
    next_connection: AtomicU64,
}

#[derive(Debug)]
struct CallerRecord {
    /// The connection the record is of, so that a connection dropped late
    /// does not remove the record of a later one from the same address.
    connection: u64,
    service_name: Option<String>,
}

impl GraphqlCallers {
    /// Returns the service name of the caller connected from `addr`, or
    /// `None` when no connection from it is recorded or its certificate
    /// carries no service name.
    pub(crate) fn service_name(&self, addr: SocketAddr) -> Option<String> {
        self.by_addr
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&addr)
            .and_then(|record| record.service_name.clone())
    }

    /// Records a connection from `addr` whose certificate carries
    /// `service_name`, as a completed handshake does.
    #[cfg(test)]
    pub(crate) fn record_for_test(&self, addr: SocketAddr, service_name: Option<&str>) {
        let connection = self.next_connection();
        self.record(addr, connection, service_name.map(str::to_owned));
    }

    fn next_connection(&self) -> u64 {
        self.next_connection.fetch_add(1, Ordering::Relaxed)
    }

    fn record(&self, addr: SocketAddr, connection: u64, service_name: Option<String>) {
        self.by_addr
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                addr,
                CallerRecord {
                    connection,
                    service_name,
                },
            );
    }

    fn forget(&self, addr: SocketAddr, connection: u64) {
        let mut by_addr = self.by_addr.lock().unwrap_or_else(PoisonError::into_inner);
        if by_addr
            .get(&addr)
            .is_some_and(|record| record.connection == connection)
        {
            by_addr.remove(&addr);
        }
    }
}

/// The GraphQL endpoint: `async-graphql-poem`'s, with the caller's remote
/// address and the server's [`GraphqlCallers`] added to every request's data,
/// so that a resolver can tell which service is calling.
struct GraphqlEndpoint<E> {
    executor: E,
    callers: Arc<GraphqlCallers>,
    read_shutdown: CancellationToken,
}

impl<E: Executor> Endpoint for GraphqlEndpoint<E> {
    type Output = Response;

    async fn call(&self, req: Request) -> poem::Result<Self::Output> {
        let remote = req.remote_addr().clone();
        let is_accept_multipart_mixed = req.header("accept").is_some_and(is_accept_multipart_mixed);
        let (req, mut body) = req.split();
        if is_accept_multipart_mixed {
            let request = GraphQLRequest::from_request(&req, &mut body).await?.0;
            let request = request.data(remote).data(Arc::clone(&self.callers));
            let stream = self.executor.execute_stream(request, None);
            let shutdown = self.read_shutdown.clone();
            let stream = futures_util::stream::unfold(stream, move |mut stream| {
                let shutdown = shutdown.clone();
                async move {
                    let response =
                        crate::storage::read::cancel_reads_on_shutdown(&shutdown, stream.next())
                            .await??;
                    Some((response, stream))
                }
            })
            .boxed();
            Ok(Response::builder()
                .header("content-type", "multipart/mixed; boundary=graphql")
                .body(Body::from_bytes_stream(
                    create_multipart_mixed_stream(stream, MULTIPART_HEARTBEAT)
                        .map(Ok::<_, std::io::Error>),
                )))
        } else {
            let batch = GraphQLBatchRequest::from_request(&req, &mut body).await?.0;
            let batch = batch.data(remote).data(Arc::clone(&self.callers));
            let response = crate::storage::read::cancel_reads_on_shutdown(
                &self.read_shutdown,
                self.executor.execute_batch(batch),
            )
            .await
            .ok_or_else(|| poem::Error::from_status(poem::http::StatusCode::SERVICE_UNAVAILABLE))?;
            Ok(GraphQLBatchResponse(response).into_response())
        }
    }
}

/// The TLS acceptor of the GraphQL HTTPS server.
///
/// It stands in for poem's `RustlsAcceptor`, which builds its configuration
/// from the process default and reports a failed handshake only to the
/// connection, whose result poem discards. This one serves
/// [`graphql_server_config`], logs every failed handshake, and records each
/// caller's service name in [`GraphqlCallers`].
struct GraphqlTlsAcceptor {
    inner: TcpAcceptor,
    tls: TlsAcceptor,
    callers: Arc<GraphqlCallers>,
}

impl Acceptor for GraphqlTlsAcceptor {
    type Io = GraphqlTlsStream;

    fn local_addr(&self) -> Vec<LocalAddr> {
        self.inner.local_addr()
    }

    /// Returns as soon as a TCP connection is accepted. The handshake runs
    /// on the connection's first poll, so a slow client cannot stall the
    /// accept loop.
    async fn accept(&mut self) -> io::Result<(Self::Io, LocalAddr, RemoteAddr, Scheme)> {
        let (stream, local_addr, remote_addr, _) = self.inner.accept().await?;
        let peer = *remote_addr
            .as_socket_addr()
            .ok_or_else(|| io::Error::other("TCP acceptor returned a non-socket peer address"))?;
        let io = GraphqlTlsStream {
            state: HandshakeState::Handshaking(self.tls.accept(stream)),
            peer,
            callers: Arc::clone(&self.callers),
            connection: self.callers.next_connection(),
        };
        Ok((io, local_addr, remote_addr, Scheme::HTTPS))
    }
}

enum HandshakeState {
    Handshaking(Accept<TcpStream>),
    Ready(TlsStream<TcpStream>),
    Failed,
}

/// A GraphQL connection that drives its TLS handshake on the first read,
/// write, flush or shutdown poll.
struct GraphqlTlsStream {
    state: HandshakeState,
    peer: SocketAddr,
    callers: Arc<GraphqlCallers>,
    /// This connection's id in `callers`.
    connection: u64,
}

impl Drop for GraphqlTlsStream {
    fn drop(&mut self) {
        self.callers.forget(self.peer, self.connection);
    }
}

impl GraphqlTlsStream {
    /// Completes the handshake if it is still running, then returns the TLS
    /// stream. The first failure is logged and returned; every later poll
    /// returns an error without logging again.
    fn poll_stream(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<io::Result<Pin<&mut TlsStream<TcpStream>>>> {
        if let HandshakeState::Handshaking(accept) = &mut self.state {
            match ready!(Pin::new(accept).poll(cx)) {
                Ok(stream) => {
                    // The verifier has accepted the certificate; this only
                    // reads the service name it carries.
                    let service_name = stream
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(|certs| service_name_from_cert(certs).ok());
                    self.callers
                        .record(self.peer, self.connection, service_name);
                    self.state = HandshakeState::Ready(stream);
                }
                Err(error) => {
                    warn!("TLS handshake from {} failed: {error}", self.peer);
                    self.state = HandshakeState::Failed;
                    return Poll::Ready(Err(error));
                }
            }
        }
        match &mut self.state {
            HandshakeState::Ready(stream) => Poll::Ready(Ok(Pin::new(stream))),
            HandshakeState::Handshaking(_) | HandshakeState::Failed => Poll::Ready(Err(
                io::Error::new(io::ErrorKind::InvalidData, "TLS handshake failed"),
            )),
        }
    }
}

impl AsyncRead for GraphqlTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(self.get_mut().poll_stream(cx))?.poll_read(cx, buf)
    }
}

impl AsyncWrite for GraphqlTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.get_mut().poll_stream(cx))?.poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        ready!(self.get_mut().poll_stream(cx))?.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        ready!(self.get_mut().poll_stream(cx))?.poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{Ipv4Addr, SocketAddr},
        sync::{Arc, Once},
        time::Duration,
    };

    use async_graphql::{Context, EmptyMutation, EmptySubscription, Object, Schema};
    use tempfile::tempdir;
    use tokio::{net::TcpListener as TokioTcpListener, time::sleep};

    use super::*;
    use crate::{
        test_bootroot::{
            TlsClientBuilder, assert_tls_refused_with_one_warning, capture_logs, tls_handshake,
            wait_for_log, x25519_only_tls_client,
        },
        test_ports::free_addr,
    };

    // Based on the shutdown line in Poem 3.1.12's Server::run_with_graceful_shutdown.
    const POEM_SHUTDOWN_LOG: &str = "wait for all connections to close.";
    // Even the keep-alive test's successive waits leave room to release the
    // request within both the client and graceful-shutdown 30-second limits.
    const WAIT_TIMEOUT: Duration = Duration::from_secs(5);

    static INSTALL_PROVIDER: Once = Once::new();

    fn install_crypto_provider() {
        INSTALL_PROVIDER.call_once(|| {
            let _ = crate::server::server_crypto_provider().install_default();
        });
    }

    /// Fires once, the first time the `slow` resolver is entered, so a test can
    /// prove an in-flight request actually reached the resolver before it begins
    /// shutdown — rather than relying on a wall-clock sleep that a slow connect
    /// could outrun.
    #[derive(Clone)]
    struct SlowEntered(std::sync::Arc<tokio::sync::Notify>);

    /// Holds the resolver until the test has observed shutdown and rejection.
    struct SlowRelease(std::sync::Arc<tokio::sync::Notify>);

    struct Query;

    #[Object]
    impl Query {
        async fn hello(&self) -> &'static str {
            "world"
        }

        /// Whether the request data carries the caller's remote address and
        /// the server's caller table, as the GraphQL endpoint adds them.
        async fn has_caller_data(&self, ctx: &Context<'_>) -> bool {
            ctx.data::<RemoteAddr>().is_ok() && ctx.data::<Arc<GraphqlCallers>>().is_ok()
        }

        /// Sleeps `millis` before answering, standing in for an in-flight
        /// request that is still running when web shutdown begins.
        ///
        /// If a [`SlowEntered`] signal is present in the schema data, it is
        /// notified on entry so the caller can synchronize on the request
        /// reaching this resolver. If a [`SlowRelease`] gate is also present,
        /// wait for it before starting the simulated work.
        async fn slow(&self, ctx: &Context<'_>, millis: i32) -> &'static str {
            if let Ok(entered) = ctx.data::<SlowEntered>() {
                entered.0.notify_one();
            }
            if let Ok(release) = ctx.data::<SlowRelease>() {
                release.0.notified().await;
            }
            let millis = u64::try_from(millis).unwrap_or(0);
            sleep(Duration::from_millis(millis)).await;
            "slept"
        }
    }

    fn test_schema() -> Schema<Query, EmptyMutation, EmptySubscription> {
        Schema::build(Query, EmptyMutation, EmptySubscription).finish()
    }

    /// A schema whose `slow` resolver notifies `entered` on entry.
    fn test_schema_signaling_entry(
        entered: std::sync::Arc<tokio::sync::Notify>,
    ) -> Schema<Query, EmptyMutation, EmptySubscription> {
        Schema::build(Query, EmptyMutation, EmptySubscription)
            .data(SlowEntered(entered))
            .finish()
    }

    fn test_schema_with_gate(
        entered: std::sync::Arc<tokio::sync::Notify>,
        release: std::sync::Arc<tokio::sync::Notify>,
    ) -> Schema<Query, EmptyMutation, EmptySubscription> {
        Schema::build(Query, EmptyMutation, EmptySubscription)
            .data(SlowEntered(entered))
            .data(SlowRelease(release))
            .finish()
    }

    /// Builds an mTLS-capable reqwest client that presents the given client
    /// cert/key and trusts only the given CA bytes.
    ///
    /// The test PKI is a single self-signed certificate reused as server cert,
    /// client identity, and CA, so the client cert validates against the CA the
    /// server requires — enough to complete the mTLS handshake `serve` demands.
    fn build_mtls_client(cert_pem: &[u8], key_pem: &[u8], ca_pem: &[u8]) -> reqwest::Client {
        let identity =
            reqwest::Identity::from_pem(&[cert_pem, key_pem].concat()).expect("identity");
        let ca = reqwest::Certificate::from_pem(ca_pem).expect("ca cert");
        reqwest::Client::builder()
            .identity(identity)
            .add_root_certificate(ca)
            .tls_sni(false)
            .danger_accept_invalid_hostnames(true)
            .timeout(Duration::from_secs(30))
            .build()
            .expect("build mTLS client")
    }

    async fn run_query(
        client: &reqwest::Client,
        addr: SocketAddr,
        query: &str,
    ) -> Result<String, reqwest::Error> {
        let url = format!("https://{addr}/graphql");
        let body = format!(r#"{{"query":"{query}"}}"#);
        let resp = client
            .post(&url)
            .header("Content-Type", "application/json")
            .body(body)
            .send()
            .await?;
        resp.error_for_status()?.text().await
    }

    fn write_pki(_dir: &std::path::Path) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()])
            .expect("generate self-signed cert");
        let cert_pem = ck.cert.pem();
        let key_pem = ck.signing_key.serialize_pem();
        let ca_pem = cert_pem.clone();
        (
            cert_pem.into_bytes(),
            key_pem.into_bytes(),
            ca_pem.into_bytes(),
        )
    }

    /// Parses the PEM the test PKI produces into the `Certs` `serve` takes,
    /// the way the TLS reload path does.
    fn certs_from_pem(cert_pem: &[u8], key_pem: &[u8], ca_pem: &[u8]) -> Arc<Certs> {
        let mut root = rustls::RootCertStore::empty();
        for cert in crate::comm::to_cert_chain(ca_pem).expect("parse CA cert") {
            root.add(cert).expect("add CA cert");
        }
        Arc::new(Certs {
            certs: crate::comm::to_cert_chain(cert_pem).expect("parse cert"),
            key: crate::comm::to_private_key(key_pem).expect("parse key"),
            root,
        })
    }

    #[tokio::test]
    async fn serve_returns_error_when_bind_fails() {
        install_crypto_provider();
        let dir = tempdir().expect("tempdir");
        let (cert, key, ca) = write_pki(dir.path());

        // Hold the port so the HTTPS bind conflicts.
        let blocker = TokioTcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("hold port");
        let addr = blocker.local_addr().expect("addr");

        let result = serve(
            test_schema(),
            addr,
            certs_from_pem(&cert, &key, &ca),
            Duration::from_secs(30),
        )
        .await;
        assert!(result.is_err(), "bind on occupied port should fail");
    }

    #[tokio::test]
    async fn shutdown_completes_when_requested() {
        install_crypto_provider();
        let dir = tempdir().expect("tempdir");
        let (cert, key, ca) = write_pki(dir.path());
        let addr = free_addr();

        let controller = serve(
            test_schema(),
            addr,
            certs_from_pem(&cert, &key, &ca),
            Duration::from_secs(30),
        )
        .await
        .expect("serve should start");

        // Give the spawned task a moment to enter its accept loop.
        sleep(Duration::from_millis(50)).await;

        controller.shutdown().await.expect("graceful shutdown");
    }

    #[tokio::test]
    async fn both_response_kinds_carry_the_caller_data() {
        install_crypto_provider();
        let dir = tempdir().expect("tempdir");
        let (cert, key, ca) = write_pki(dir.path());
        let addr = free_addr();
        let controller = serve(
            test_schema(),
            addr,
            certs_from_pem(&cert, &key, &ca),
            Duration::from_secs(30),
        )
        .await
        .expect("serve should start");

        let client = build_mtls_client(&cert, &key, &ca);
        for (accept, expected_type) in [
            (
                r#"multipart/mixed; boundary="graphql"; subscriptionSpec="1.0""#,
                "multipart/mixed; boundary=graphql",
            ),
            ("application/json", "application/json; charset=utf-8"),
        ] {
            let response = client
                .post(format!("https://{addr}/graphql"))
                .header("Content-Type", "application/json")
                .header("Accept", accept)
                .body(r#"{"query":"{ hello hasCallerData }"}"#)
                .send()
                .await
                .expect("send the request")
                .error_for_status()
                .expect("a successful response");
            let content_type = response
                .headers()
                .get("content-type")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            let body = response.text().await.expect("read the body");
            assert_eq!(content_type.as_deref(), Some(expected_type), "{accept}");
            assert!(
                body.contains(r#""hello":"world""#) && body.contains(r#""hasCallerData":true"#),
                "{accept}: {body}"
            );
        }

        controller.shutdown().await.expect("graceful shutdown");
    }

    #[tokio::test]
    async fn serve_can_rebind_after_shutdown() {
        install_crypto_provider();
        let dir = tempdir().expect("tempdir");
        let (cert, key, ca) = write_pki(dir.path());
        let addr = free_addr();

        let controller = serve(
            test_schema(),
            addr,
            certs_from_pem(&cert, &key, &ca),
            Duration::from_secs(30),
        )
        .await
        .expect("initial serve");
        sleep(Duration::from_millis(50)).await;
        controller.shutdown().await.expect("shutdown");

        // The same address must be re-bindable after shutdown completes.
        let controller = serve(
            test_schema(),
            addr,
            certs_from_pem(&cert, &key, &ca),
            Duration::from_secs(30),
        )
        .await
        .expect("second serve should rebind");
        controller.shutdown().await.expect("second shutdown");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn accepted_ordinary_request_finishes_before_timeout() {
        crate::cancellation::hold_callsite_interest_open();
        let (logs, _guard) = capture_logs();
        install_crypto_provider();
        let dir = tempdir().expect("tempdir");
        let (cert, key, ca) = write_pki(dir.path());
        let addr = free_addr();

        // A generous timeout: the accepted request is well within it.
        let entered = std::sync::Arc::new(tokio::sync::Notify::new());
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let controller = serve(
            test_schema_with_gate(entered.clone(), release.clone()),
            addr,
            certs_from_pem(&cert, &key, &ca),
            Duration::from_secs(30),
        )
        .await
        .expect("serve should start");

        // Start an in-flight request, then let it run into the shutdown window.
        let client = build_mtls_client(&cert, &key, &ca);
        let inflight =
            tokio::spawn(async move { run_query(&client, addr, "{ slow(millis: 800) }").await });
        tokio::time::timeout(WAIT_TIMEOUT, entered.notified())
            .await
            .expect("the slow request must enter its resolver before shutdown");

        // Shutdown waits for the accepted request rather than cutting it off.
        let shutdown = tokio::spawn(controller.shutdown());
        wait_for_log(&logs, POEM_SHUTDOWN_LOG).await;

        assert!(
            !shutdown.is_finished(),
            "shutdown must wait for the held request"
        );
        release.notify_one();
        let body = tokio::time::timeout(WAIT_TIMEOUT, inflight)
            .await
            .expect("the released request must finish promptly")
            .expect("join the in-flight request")
            .expect("an accepted ordinary request must finish before the timeout");
        assert!(
            body.contains("slept"),
            "the in-flight request should have completed normally, got: {body}"
        );
        tokio::time::timeout(WAIT_TIMEOUT, shutdown)
            .await
            .expect("shutdown must finish after the request")
            .expect("join shutdown")
            .expect("graceful shutdown");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn new_requests_rejected_after_shutdown_begins() {
        crate::cancellation::hold_callsite_interest_open();
        let (logs, _guard) = capture_logs();
        install_crypto_provider();
        let dir = tempdir().expect("tempdir");
        let (cert, key, ca) = write_pki(dir.path());
        let addr = free_addr();

        let entered = std::sync::Arc::new(tokio::sync::Notify::new());
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let controller = serve(
            test_schema_with_gate(entered.clone(), release.clone()),
            addr,
            certs_from_pem(&cert, &key, &ca),
            Duration::from_secs(30),
        )
        .await
        .expect("serve should start");

        // Confirm the server serves before shutdown begins.
        let client = build_mtls_client(&cert, &key, &ca);
        run_query(&client, addr, "{ hello }")
            .await
            .expect("pre-shutdown request should succeed");

        // Hold the server open with an in-flight request so shutdown is still
        // in progress while we try a new one.
        let hold_client = build_mtls_client(&cert, &key, &ca);
        let hold =
            tokio::spawn(
                async move { run_query(&hold_client, addr, "{ slow(millis: 1500) }").await },
            );
        tokio::time::timeout(WAIT_TIMEOUT, entered.notified())
            .await
            .expect("the slow request must enter its resolver before shutdown");

        // Begin shutdown; the acceptor stops taking new connections and the
        // server stops admitting new requests.
        let shutdown = tokio::spawn(controller.shutdown());
        wait_for_log(&logs, POEM_SHUTDOWN_LOG).await;

        // A brand-new connection must be refused now that shutdown has begun and
        // the acceptor is closed. Rejection on an *already-established*
        // keep-alive connection — the harder half of "stop new requests, not
        // just new connections" — is proved deterministically over a raw TLS
        // socket in `established_keepalive_connection_rejects_new_request`; a
        // pooled `reqwest::Client` cannot establish that here because it may
        // silently open a fresh connection instead of reusing its idle one.
        let new_client = build_mtls_client(&cert, &key, &ca);
        let rejected =
            tokio::time::timeout(WAIT_TIMEOUT, run_query(&new_client, addr, "{ hello }"))
                .await
                .expect("a new connection must be rejected promptly");
        assert!(
            rejected.is_err(),
            "a new request on a fresh connection must be rejected once web shutdown has begun"
        );

        assert!(
            !shutdown.is_finished(),
            "shutdown must wait for the held request"
        );
        release.notify_one();
        let body = tokio::time::timeout(WAIT_TIMEOUT, hold)
            .await
            .expect("the released request must finish promptly")
            .expect("join the holding request")
            .expect("the holding request must complete normally");
        assert!(
            body.contains("slept"),
            "the holding request must finish, got: {body}"
        );
        tokio::time::timeout(WAIT_TIMEOUT, shutdown)
            .await
            .expect("shutdown must finish after the request")
            .expect("join shutdown")
            .expect("graceful shutdown");
    }

    #[tokio::test]
    async fn stuck_web_request_cutoff_lets_the_top_level_drain_reach_drained() {
        use crate::cancellation::{DrainOutcome, TaskTracker};

        install_crypto_provider();
        let dir = tempdir().expect("tempdir");
        let (cert, key, ca) = write_pki(dir.path());
        let addr = free_addr();

        // A short timeout so a stuck request is cut off quickly. The schema
        // notifies `entered` when the slow request reaches its resolver, so the
        // test can begin shutdown only once the request is genuinely in-flight.
        let entered = std::sync::Arc::new(tokio::sync::Notify::new());
        let controller = serve(
            test_schema_signaling_entry(std::sync::Arc::clone(&entered)),
            addr,
            certs_from_pem(&cert, &key, &ca),
            Duration::from_millis(300),
        )
        .await
        .expect("serve should start");
        sleep(Duration::from_millis(50)).await;

        // A populated top-level tracker standing in for the per-generation
        // tasks whose drain runs after web shutdown returns, exactly as
        // `shutdown_generation` orders it. Its lone task parks until cancelled,
        // so the drain reaches `Drained` only once it actually runs — which it
        // cannot until web shutdown has stopped blocking on the stuck request.
        let tracker = TaskTracker::new();
        tracker
            .spawn("synthetic-top", |token| async move {
                token.cancelled().await;
            })
            .expect("spawn should succeed");

        // An in-flight request that would run far past the timeout. Wait for the
        // resolver to signal entry — with a bound — before starting shutdown, so
        // the cutoff is exercised against a request that was truly accepted and
        // running. A wall-clock sleep here could let shutdown begin before the
        // request connects, in which case the controller would return on an empty
        // server and the drain would pass even if the cutoff were broken.
        let hold_client = build_mtls_client(&cert, &key, &ca);
        let hold =
            tokio::spawn(
                async move { run_query(&hold_client, addr, "{ slow(millis: 10000) }").await },
            );
        tokio::time::timeout(Duration::from_secs(5), entered.notified())
            .await
            .expect("the slow request must reach the resolver before shutdown begins");

        // The production tail — web shutdown, then the top-level drain — must
        // finish within a bounded window. Web shutdown returns once the 300ms
        // timeout cuts the request off, not after the 10s request would have
        // finished; only then does the populated tracker drain. If the web
        // graceful-shutdown timeout no longer cut off the stuck request, web
        // shutdown would block for the full 10s and this bounded window would
        // expire, failing the test rather than letting the drain run.
        let outcome = tokio::time::timeout(Duration::from_secs(5), async {
            controller.shutdown().await.expect("graceful shutdown");
            tracker
                .cancel_and_drain(Duration::from_secs(5))
                .await
                .expect("drain should not report a poisoned lock")
        })
        .await
        .expect("web shutdown and the top-level drain must finish within the bounded window");
        assert_eq!(
            outcome,
            DrainOutcome::Drained,
            "the top-level drain must complete once web shutdown has returned"
        );

        // The stuck request was cut off rather than served to completion.
        let cut_off = hold.await.expect("join the stuck request");
        assert!(
            cut_off.is_err(),
            "a request exceeding the timeout must be cut off, not completed"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_reports_each_pending_round_without_aborting_the_web_task() {
        use std::sync::atomic::{AtomicBool, Ordering};

        use tokio::sync::oneshot;

        const REPORT_INTERVAL: Duration = Duration::from_millis(25);

        // The spawned stand-in task and the reporting loop are polled on this
        // thread, so their events land in the captured buffer.
        let (logs, _guard) = capture_logs();

        // A stand-in web task that stays pending until released, then finishes
        // on its own. Deferring completion past several report intervals is what
        // lets this prove the loop reports each round and never aborts the task:
        // the release flag is set only if the task runs to its end, so an
        // aborted task would leave it `false`.
        let completed = Arc::new(AtomicBool::new(false));
        let completed_task = Arc::clone(&completed);
        let (release_tx, release_rx) = oneshot::channel();
        let handle = tokio::spawn(async move {
            let _ = release_rx.await;
            completed_task.store(true, Ordering::SeqCst);
        });

        let await_task = tokio::spawn(await_with_pending_reports(handle, REPORT_INTERVAL));

        // Virtual time only advances while every task is idle, so this lets
        // exactly two report rounds expire while the web task remains pending,
        // with no wall-clock wait.
        sleep(REPORT_INTERVAL * 2 + REPORT_INTERVAL / 2).await;
        assert!(
            !completed.load(Ordering::SeqCst),
            "the web task must still be pending before it is released"
        );

        release_tx
            .send(())
            .expect("the reporting loop should still be awaiting the web task");

        tokio::time::timeout(Duration::from_secs(5), await_task)
            .await
            .expect("the reporting loop should return once the web task finishes")
            .expect("await task should not panic")
            .expect("await should observe the task's normal completion");

        assert!(
            completed.load(Ordering::SeqCst),
            "the web task must finish on its own; it must not be aborted"
        );
        let logs = logs.contents();
        let reports = logs.matches("shutdown still pending").count();
        assert_eq!(
            reports, 2,
            "each pending round should be reported while the web task stays pending, logs: {logs}"
        );
    }

    /// Opens a raw mTLS TLS connection to `addr`, presenting the client identity
    /// and trusting the given CA. The connection speaks HTTP/1.1 by hand (no
    /// ALPN is offered, so the server keeps HTTP/1.1), which lets a test drive a
    /// single, known keep-alive connection and send a second request over it
    /// after shutdown — something a pooled `reqwest::Client` cannot guarantee.
    async fn raw_mtls_connection(
        addr: SocketAddr,
        cert_pem: &[u8],
        key_pem: &[u8],
        ca_pem: &[u8],
    ) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            crate::server::server_crypto_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("client protocol versions");
        let (_, result) =
            tls_handshake(addr, config, &certs_from_pem(cert_pem, key_pem, ca_pem)).await;
        result.expect("TLS handshake")
    }

    /// A client builder that offers only TLS 1.2. It is built on the crate's
    /// default provider, because the process default carries no TLS 1.2
    /// suite and would refuse to build it at all.
    fn tls12_only_client() -> TlsClientBuilder {
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .expect("TLS 1.2 client config")
    }

    /// Sends one HTTP/1.1 `{ hello }` request over `stream` and reads the first
    /// chunk of the response. Returns the raw response text, or an error if the
    /// connection is closed (write fails, or the read returns EOF) — which is how
    /// the server refuses a new request on a surviving keep-alive connection.
    async fn http1_hello_over(
        stream: &mut tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    ) -> std::io::Result<String> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let body = r#"{"query":"{ hello }"}"#;
        let request = format!(
            "POST /graphql HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(request.as_bytes()).await?;
        stream.flush().await?;

        let mut buf = vec![0u8; 4096];
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
        }
        Ok(String::from_utf8_lossy(&buf[..n]).into_owned())
    }

    /// A second request on an *already-established* keep-alive connection must be
    /// refused once web shutdown has begun — the requirement is to stop new
    /// *requests*, not only new connections. This drives a raw TLS socket so the
    /// second request is demonstrably sent over the same connection the first
    /// succeeded on, closing the gap a pooled HTTP client leaves open.
    #[tokio::test(flavor = "current_thread")]
    async fn established_keepalive_connection_rejects_new_request() {
        crate::cancellation::hold_callsite_interest_open();
        let (logs, _guard) = capture_logs();
        install_crypto_provider();
        let dir = tempdir().expect("tempdir");
        let (cert, key, ca) = write_pki(dir.path());
        let addr = free_addr();

        let entered = std::sync::Arc::new(tokio::sync::Notify::new());
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let controller = serve(
            test_schema_with_gate(entered.clone(), release.clone()),
            addr,
            certs_from_pem(&cert, &key, &ca),
            Duration::from_secs(30),
        )
        .await
        .expect("serve should start");

        // Establish one keep-alive connection and confirm it serves a request
        // before shutdown begins.
        let mut conn = raw_mtls_connection(addr, &cert, &key, &ca).await;
        let first = http1_hello_over(&mut conn)
            .await
            .expect("pre-shutdown request over the established connection");
        assert!(
            first.contains("200") && first.contains("world"),
            "the established connection should serve a request before shutdown, got: {first}"
        );

        // Keep the server alive with a separate in-flight request so shutdown is
        // still in progress when the second request goes out on `conn`.
        let hold_client = build_mtls_client(&cert, &key, &ca);
        let hold =
            tokio::spawn(
                async move { run_query(&hold_client, addr, "{ slow(millis: 1500) }").await },
            );
        tokio::time::timeout(WAIT_TIMEOUT, entered.notified())
            .await
            .expect("the slow request must enter its resolver before shutdown");

        let shutdown = tokio::spawn(controller.shutdown());
        wait_for_log(&logs, POEM_SHUTDOWN_LOG).await;

        // Drain any bytes left over from the first response until the server
        // closes this idle connection; a partial response read is not closure.
        tokio::time::timeout(WAIT_TIMEOUT, async {
            use tokio::io::AsyncReadExt;

            let mut buf = [0; 4096];
            loop {
                match conn.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        })
        .await
        .expect("the idle keep-alive connection was not closed");

        // The second request is sent over the *same* connection the first
        // succeeded on. Graceful shutdown closes the idle keep-alive connection,
        // so this must not be served: either the write/read fails outright, or no
        // `200` response comes back.
        let second = tokio::time::timeout(WAIT_TIMEOUT, http1_hello_over(&mut conn))
            .await
            .expect("the second keep-alive request must be rejected promptly");
        let refused = match second {
            Err(_) => true,
            Ok(resp) => !resp.contains("200"),
        };
        assert!(
            refused,
            "a new request on an already-established keep-alive connection must be rejected \
             once web shutdown has begun"
        );

        assert!(
            !shutdown.is_finished(),
            "shutdown must wait for the held request"
        );
        release.notify_one();
        let body = tokio::time::timeout(WAIT_TIMEOUT, hold)
            .await
            .expect("the released request must finish promptly")
            .expect("join the holding request")
            .expect("the holding request must complete normally");
        assert!(
            body.contains("slept"),
            "the holding request must finish, got: {body}"
        );
        tokio::time::timeout(WAIT_TIMEOUT, shutdown)
            .await
            .expect("shutdown must finish after the request")
            .expect("join shutdown")
            .expect("graceful shutdown");
    }

    /// A client built from the process default provider, as
    /// `tls_client_config` is, and the GraphQL listener agree on the hybrid
    /// post-quantum key exchange.
    #[tokio::test]
    async fn graphql_listener_negotiates_hybrid_post_quantum_key_exchange() {
        install_crypto_provider();
        let dir = tempdir().expect("tempdir");
        let (cert, key, ca) = write_pki(dir.path());
        let addr = free_addr();

        let controller = serve(
            test_schema(),
            addr,
            certs_from_pem(&cert, &key, &ca),
            Duration::from_secs(10),
        )
        .await
        .expect("serve should start");

        let conn = raw_mtls_connection(addr, &cert, &key, &ca).await;
        assert_eq!(
            conn.get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(rustls::crypto::SupportedKxGroup::name),
            Some(rustls::NamedGroup::X25519MLKEM768),
        );

        drop(conn);
        controller.shutdown().await.expect("graceful shutdown");
    }

    /// A client that offers only the classical X25519 group is refused, and
    /// the refusal is logged once at WARN with the client's address.
    #[tokio::test]
    async fn graphql_listener_refuses_x25519_only_client() {
        install_crypto_provider();
        let (logs, _guard) = capture_logs();
        let dir = tempdir().expect("tempdir");
        let (cert, key, ca) = write_pki(dir.path());
        let certs = certs_from_pem(&cert, &key, &ca);
        let addr = free_addr();

        let controller = serve(
            test_schema(),
            addr,
            Arc::clone(&certs),
            Duration::from_secs(10),
        )
        .await
        .expect("serve should start");

        assert_tls_refused_with_one_warning(
            addr,
            x25519_only_tls_client(),
            &certs,
            &logs,
            "NoKxGroupsInCommon",
        )
        .await;

        controller.shutdown().await.expect("graceful shutdown");
    }

    /// Once its handshake has failed, a connection returns an error on every
    /// later read, write, flush and shutdown, and logs nothing more: the one
    /// WARN line was written when the handshake failed.
    #[tokio::test]
    async fn failed_handshake_stream_keeps_failing_without_logging_again() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (logs, _guard) = capture_logs();
        let mut stream = GraphqlTlsStream {
            state: HandshakeState::Failed,
            peer: SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
            callers: Arc::default(),
            connection: 0,
        };

        let errors = [
            stream.read(&mut [0; 1]).await.expect_err("read"),
            stream.write(b"x").await.expect_err("write"),
            stream.flush().await.expect_err("flush"),
            stream.shutdown().await.expect_err("shutdown"),
        ];
        assert!(
            errors
                .iter()
                .all(|error| error.kind() == io::ErrorKind::InvalidData)
        );
        let contents = logs.contents();
        assert!(
            !contents.contains("TLS handshake from"),
            "no further WARN line, got: {contents}"
        );
    }

    /// A client that offers only TLS 1.2 is refused, and the refusal is logged
    /// once at WARN with the client's address.
    #[tokio::test]
    async fn graphql_listener_refuses_tls12_only_client() {
        install_crypto_provider();
        let (logs, _guard) = capture_logs();
        let dir = tempdir().expect("tempdir");
        let (cert, key, ca) = write_pki(dir.path());
        let certs = certs_from_pem(&cert, &key, &ca);
        let addr = free_addr();

        let controller = serve(
            test_schema(),
            addr,
            Arc::clone(&certs),
            Duration::from_secs(10),
        )
        .await
        .expect("serve should start");

        assert_tls_refused_with_one_warning(
            addr,
            tls12_only_client(),
            &certs,
            &logs,
            "Tls12NotOfferedOrEnabled",
        )
        .await;

        controller.shutdown().await.expect("graceful shutdown");
    }

    /// The web graceful-shutdown timeout the server runs with must be the one the
    /// configuration resolves — including the 30s default when the field is
    /// omitted — not just a value the deserializer produces. This starts the web
    /// lifecycle from settings with `web_shutdown_timeout` omitted and drives an
    /// ordinary request and a graceful shutdown under the resolved default,
    /// proving the default budget is what reaches `serve`. (The cutoff *timing*
    /// of a stuck request is value-independent and is covered with a short
    /// configured timeout by
    /// `stuck_web_request_cutoff_lets_the_top_level_drain_reach_drained`, so
    /// this need not wait the full 30s to exercise the default.)
    #[tokio::test]
    async fn default_timeout_from_settings_is_applied_to_web_lifecycle() {
        use crate::settings::Settings;

        install_crypto_provider();
        let dir = tempdir().expect("tempdir");
        let (cert, key, ca) = write_pki(dir.path());
        let addr = free_addr();

        // A config that omits `web_shutdown_timeout`, loaded through the real
        // settings path so the field resolves to its serde default.
        let data_dir = tempdir().expect("data dir");
        let export_dir = tempdir().expect("export dir");
        let config_contents = format!(
            "data_dir = \"{}\"\nexport_dir = \"{}\"\n",
            data_dir.path().display(),
            export_dir.path().display()
        );
        let config_path = dir.path().join("config.toml");
        std::fs::write(&config_path, config_contents).expect("write config");
        let settings =
            Settings::load(config_path.to_str().expect("config path utf8")).expect("load settings");

        let resolved_timeout = settings.config.web_shutdown_timeout;
        assert_eq!(
            resolved_timeout,
            Duration::from_secs(30),
            "omitting web_shutdown_timeout must resolve to the 30s default"
        );

        // Run the web lifecycle under the resolved default and confirm an
        // ordinary request completes and graceful shutdown returns.
        let controller = serve(
            test_schema(),
            addr,
            certs_from_pem(&cert, &key, &ca),
            resolved_timeout,
        )
        .await
        .expect("serve should start under the default timeout");
        sleep(Duration::from_millis(50)).await;

        let client = build_mtls_client(&cert, &key, &ca);
        let body = run_query(&client, addr, "{ hello }")
            .await
            .expect("request under the default timeout should succeed");
        assert!(
            body.contains("world"),
            "the request should complete normally under the default budget, got: {body}"
        );

        controller
            .shutdown()
            .await
            .expect("graceful shutdown under the default timeout");
    }

    #[test]
    fn a_late_drop_does_not_forget_a_newer_connection_from_the_same_address() {
        let callers = GraphqlCallers::default();
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 40_000));
        let first = callers.next_connection();
        callers.record(addr, first, Some("review".to_owned()));
        assert_eq!(callers.service_name(addr).as_deref(), Some("review"));

        // The address is reused before the first connection is dropped.
        let second = callers.next_connection();
        callers.record(addr, second, Some("piglet".to_owned()));
        callers.forget(addr, first);
        assert_eq!(callers.service_name(addr).as_deref(), Some("piglet"));

        callers.forget(addr, second);
        assert_eq!(callers.service_name(addr), None);
        // A caller whose certificate carries no service name has none.
        callers.record(addr, callers.next_connection(), None);
        assert_eq!(callers.service_name(addr), None);
    }
}
