#![allow(clippy::items_after_statements)]

use std::{
    collections::{HashMap, HashSet},
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex as StdMutex, OnceLock,
        atomic::{AtomicI64, Ordering},
    },
    time::{Duration as StdDuration, Instant},
};

use base64::{Engine, engine::general_purpose::STANDARD as base64_engine};
use giganto_client::{
    connection::{client_handshake, server_handshake},
    ingest::{
        host_state::HostState,
        log::Log,
        netflow::{Netflow5, Netflow9},
        network::{
            Arp, Bootp, CaptureOrigin, Conn, DceRpc, DceRpcContext, Dhcp, Dhcpv6, Dns, Ftp,
            FtpCommand, FtpLogin, Http, Icmp, Kerberos, Ldap, Llmnr, MalformedDns, Mdns, Mqtt,
            Nbns, Ndp, Nfs, Ntlm, Radius, Rdp, Smb, Smtp, Ssdp, Ssh, TcpSyn, Tls,
        },
        sysmon::{
            DnsEvent, FileCreate, FileCreateStreamHash, FileCreationTimeChanged, FileDelete,
            FileDeleteDetected, ImageLoaded, NetworkConnection, PipeEvent, ProcessCreate,
            ProcessTampering, ProcessTerminated, RegistryKeyValueRename, RegistryValueSet,
        },
        timeseries::PeriodicTimeSeries,
    },
    publish::{
        PcapFilter, PublishError, SensorPcapRequest, TimeSeriesGeneratorData,
        TimeSeriesGeneratorStreamStart,
        range::{MessageCode, RequestRange, RequestRawData, ResponseRangeData},
        receive_range_data, receive_range_data_request, receive_semi_supervised_data,
        receive_semi_supervised_stream_start_message, receive_time_series_generator_data,
        receive_time_series_generator_stream_start_message, recv_ack_response, send_err, send_ok,
        send_range_data, send_range_data_request, send_stream_request,
        stream::{
            RequestSemiSupervisedStream, RequestStreamRecord, RequestTimeSeriesGeneratorStream,
            StreamRequestPayload,
        },
    },
};
use quinn::{Connection, Endpoint, ReadError, RecvStream, SendStream};
use rustls::{
    RootCertStore,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
};
use tempfile::TempDir;
use tokio::sync::{RwLock, mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::fmt::MakeWriter;

use super::{Server, process_stream};
use crate::test_bootroot::{TestNode, bootroot_cluster_certs, bootroot_cluster_server_name};
use crate::{
    cancellation::{DrainOutcome, TaskTracker},
    comm::{
        IngestSensors, PcapSensors, StreamDirectChannels,
        ingest::NetworkKey,
        new_pcap_sensors, new_peers_data, new_stream_direct_channels,
        peer::{PeerIdentity, PeerIdents, PeerInfo, Peers},
        publish::{implement::RequestStreamMessage, notify_direct_stream},
        stream_channel_key::StreamChannelKey,
    },
    datetime::DateTime,
    server::{Certs, config_client, config_server},
    storage::{Database, DbOptions, RawEventStore, StorageKey},
    tls_reload::{TlsMaterial, TlsWatch},
};

static INIT: OnceLock<()> = OnceLock::new();

#[test]
fn log_capture_keeps_info_callsite_reached_first_without_subscriber() {
    fn emit() {
        tracing::info!("publish capture shared INFO callsite");
    }

    let (capture, _guard) = start_log_capture();
    std::thread::spawn(emit)
        .join()
        .expect("the emitting thread should not panic");
    emit();
    let logs = String::from_utf8_lossy(&capture.buffer.lock().expect("log capture lock poisoned"))
        .into_owned();
    assert!(
        logs.contains("publish capture shared INFO callsite"),
        "{logs}"
    );
}

#[test]
fn leveled_log_capture_keeps_debug_callsite_reached_first_without_subscriber() {
    fn emit() {
        tracing::debug!("publish capture shared DEBUG callsite");
    }

    let (capture, _guard) = start_leveled_log_capture();
    std::thread::spawn(emit)
        .join()
        .expect("the emitting thread should not panic");
    emit();
    assert!(
        captured_lines_at(&capture, "DEBUG")
            .iter()
            .any(|line| line.contains("publish capture shared DEBUG callsite")),
        "the capturing thread should see the shared DEBUG callsite"
    );
}

#[test]
fn logs_connected_client_identity() {
    let certs = NODE1.build_certs();

    super::log_connected_client(&certs.certs).expect("log connected publish client");
}

const SENSOR_SEMI_SUPERVISED_ONE: &str = "src1";
const SENSOR_SEMI_SUPERVISED_TWO: &str = "src2";
const SENSOR_TIME_SERIES_GENERATOR_THREE: &str = "src3";
const POLICY_ID: u32 = 1;

/// Returns the id of the first time series generator stream of a policy, in
/// the form a requester has to send.
fn generator_stream_id(policy_id: u32) -> String {
    format!("{policy_id}/0")
}

/// Returns what the start message of that stream says.
fn generator_stream_start(policy_id: u32) -> TimeSeriesGeneratorStreamStart {
    TimeSeriesGeneratorStreamStart {
        policy_id,
        order: 0,
    }
}

const PROTOCOL_VERSION: &str = env!("CARGO_PKG_VERSION");
const LOG_KIND: &str = "Hello";
const RANGE_MESSAGE_CODE: MessageCode = MessageCode::ReqRange;
const DEFAULT_RANGE_START_NANOS: i64 = 0;
const DEFAULT_RANGE_END_NANOS: i64 = 2_556_143_999_000_000_000;
const FIXED_RAW_EVENT_START_TIME_NANOS: i64 = 1_740_787_200_000_000_000;
const FIXED_CONN_DURATION_NANOS: i64 = 12_345;

const NODE1: NodeConfig = NodeConfig {
    test_node: TestNode::Node1,
    ingest_sensors: &["src1", "src 1", "ingest src 1"],
};

const NODE2: NodeConfig = NodeConfig {
    test_node: TestNode::Node2,
    ingest_sensors: &["src2", "src 2", "ingest src 2"],
};

/// A time-series-generation-policy ID that no sensor in `NODE1` or `NODE2`
/// carries, so a time-series read by it cannot be served by way of the
/// in-charge check that routes sensor reads.
const TIME_SERIES_POLICY_ID: &str = "policy-not-a-sensor";

// Stream types that do not have a time-series generator path.
type StreamsWithoutTsgCase = (RequestStreamRecord, fn() -> Vec<u8>);

struct ClusterContext<T> {
    publish: TestClient,
    cases: Vec<T>,
    node1_db: Database,
    server_handles: Vec<ServerHandle>,
    _temp_dirs: [TempDir; 2],
}

struct RangeCase {
    kind: &'static str,
    expected_payload: Vec<u8>,
    expected_done: Vec<u8>,
    min_data: usize,
}

type StreamInsertFn = fn(&Database, &str, i64) -> Vec<u8>;

struct NetworkStreamCase {
    record_type: RequestStreamRecord,
    semi_payload: fn() -> Vec<u8>,
    direct_payload: fn() -> Vec<u8>,
    insert_db: StreamInsertFn,
}

struct NodeConfig {
    test_node: TestNode,
    ingest_sensors: &'static [&'static str],
}

impl NodeConfig {
    fn build_certs(&self) -> Arc<Certs> {
        Arc::new(bootroot_cluster_certs(self.test_node))
    }

    fn build_ingest_sensors(&self) -> IngestSensors {
        build_ingest_sensors_from_list(self.ingest_sensors)
    }

    fn peer_info_with_port(&self, port: u16) -> PeerInfo {
        PeerInfo {
            ingest_sensors: self
                .ingest_sensors
                .iter()
                .map(std::string::ToString::to_string)
                .collect::<HashSet<String>>(),
            graphql_port: None,
            publish_port: Some(port),
        }
    }

    fn peer_identity_with_addr(&self, addr: SocketAddr) -> PeerIdentity {
        PeerIdentity {
            addr,
            hostname: self.server_name().to_string(),
        }
    }

    fn server_name(&self) -> &str {
        bootroot_cluster_server_name(self.test_node)
    }
}

mod fixtures {
    use super::*;
    use crate::graphql::endpoint_header::fixtures as endpoint_fixtures;
    #[allow(clippy::type_complexity)]
    #[derive(Clone, Copy)]
    pub(super) struct RawEventCase {
        pub(super) kind: &'static str,
        pub(super) insert: fn(&Database, &str, i64) -> Vec<u8>,
        pub(super) build_expected: fn(&[u8], i64, &str) -> Vec<u8>,
        pub(super) validate_payload: Option<fn(&[u8], &str, i64, &[u8])>,
    }

    pub(super) struct RawEventClusterCase {
        pub(super) kind: &'static str,
        pub(super) timestamp: i64,
        pub(super) expected: Vec<u8>,
    }

    pub(super) fn build_expected_response<T: serde::de::DeserializeOwned + ResponseRangeData>(
        ser_body: &[u8],
        timestamp: i64,
        sensor: &str,
    ) -> Vec<u8> {
        bincode::deserialize::<T>(ser_body)
            .unwrap()
            .response_data(timestamp, sensor)
            .unwrap()
    }

    pub(super) struct TestHarness {
        pub(super) _temp_dir: TempDir,
        pub(super) db: Database,
        pub(super) publish: TestClient,
        pub(super) stream_direct_channels: StreamDirectChannels,
        pub(super) pcap_sensors: PcapSensors,
        pub(super) ingest_sensors: IngestSensors,
        pub(super) server_handle: ServerHandle,
        pub(super) server_addr: SocketAddr,
    }

    pub(super) struct TestClient {
        pub(super) send: SendStream,
        pub(super) recv: RecvStream,
        pub(super) conn: Connection,
        pub(super) endpoint: Endpoint,
    }

    /// A running publish entry task, plus the token that ends it.
    pub(super) struct ServerHandle {
        pub(super) token: CancellationToken,
        pub(super) handle: tokio::task::JoinHandle<anyhow::Result<()>>,
    }

    pub(super) struct PcapFixture {
        pub(super) harness: TestHarness,
        pub(super) filter_rx: mpsc::UnboundedReceiver<PcapFilter>,
        pub(super) _sensor_server_endpoint: Endpoint,
        pub(super) _sensor_client_endpoint: Endpoint,
    }

    pub(super) struct PeerPcapServer {
        pub(super) addr: SocketAddr,
        pub(super) connection_rx: mpsc::UnboundedReceiver<()>,
        pub(super) filter_rx: mpsc::UnboundedReceiver<PcapFilter>,
        pub(super) _endpoint: Endpoint,
    }

    pub(super) struct PeerHandshakeServer {
        pub(super) addr: SocketAddr,
        pub(super) connection_rx: mpsc::UnboundedReceiver<()>,
        pub(super) _endpoint: Endpoint,
    }

    pub(super) struct RangeStream {
        pub(super) send: SendStream,
        pub(super) client_conn: Connection,
        pub(super) _server_conn: Connection,
        pub(super) _server_endpoint: Endpoint,
        pub(super) _client_endpoint: Endpoint,
    }

    #[derive(Clone, Default)]
    pub(super) struct LogCapture {
        pub(super) buffer: Arc<StdMutex<Vec<u8>>>,
        pub(super) changed: Arc<tokio::sync::Notify>,
    }

    impl io::Write for LogCapture {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.buffer
                .lock()
                .expect("log capture lock poisoned")
                .extend_from_slice(buf);
            self.changed.notify_one();
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for LogCapture {
        type Writer = LogCapture;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    impl TestClient {
        pub(super) async fn new(server_addr: SocketAddr, host: &str) -> Self {
            Self::with_certs(server_addr, host, &build_test_certs()).await
        }

        /// Connects presenting `certs`, which decide who the server takes the
        /// client for.
        pub(super) async fn with_certs(server_addr: SocketAddr, host: &str, certs: &Certs) -> Self {
            let endpoint = init_client_with_certs(certs);
            let conn = endpoint
            .connect(server_addr, host)
            .expect(
                "Failed to connect server's endpoint, Please check if the setting value is correct",
            )
            .await
            .expect("Failed to connect server's endpoint, Please make sure the Server is alive");
            let (send, recv) = client_handshake(&conn, PROTOCOL_VERSION).await.unwrap();
            Self {
                send,
                recv,
                conn,
                endpoint,
            }
        }

        pub(super) async fn send_range_request<T: serde::de::DeserializeOwned>(
            &self,
            message_code: MessageCode,
            message: RequestRange,
        ) -> Vec<Option<T>> {
            let (mut send_pub_req, mut recv_pub_resp) =
                self.conn.open_bi().await.expect("failed to open stream");
            send_range_data_request(&mut send_pub_req, message_code, message)
                .await
                .unwrap();

            let mut result_data = Vec::new();
            loop {
                let resp_data = tokio::time::timeout(
                    StdDuration::from_secs(5),
                    receive_range_data::<Option<T>>(&mut recv_pub_resp),
                )
                .await
                .expect("range response timeout")
                .expect("failed to receive range response");
                let is_done = resp_data.is_none();

                result_data.push(resp_data);
                if is_done {
                    break;
                }
            }

            result_data
        }

        pub(super) async fn close(&self, reason: &'static [u8]) {
            self.conn.close(0u32.into(), reason);
            self.endpoint.wait_idle().await;
        }
    }

    impl ServerHandle {
        /// Cancels the entry task and waits for it to drain and return.
        pub(super) async fn shutdown(self) {
            self.token.cancel();
            tokio::time::timeout(SERVER_SHUTDOWN_TIMEOUT, self.handle)
                .await
                .expect("publish server drain timeout")
                .expect("publish server task should not panic")
                .expect("publish server should shut down cleanly");
        }
    }

    impl TestHarness {
        pub(super) async fn shutdown(self) {
            self.server_handle.shutdown().await;
        }
    }

    impl<T> ClusterContext<T> {
        pub(super) async fn shutdown(self) {
            for handle in self.server_handles {
                handle.shutdown().await;
            }
        }
    }

    pub(super) type HarnessFuture<'a> = Pin<Box<dyn Future<Output = ()> + 'a>>;

    pub(super) async fn with_test_harness<F>(f: F)
    where
        for<'a> F: FnOnce(&'a mut TestHarness) -> HarnessFuture<'a>,
    {
        let mut harness = setup_test_harness().await;
        f(&mut harness).await;
        harness.publish.close(b"publish_test_done").await;
        harness.shutdown().await;
    }

    /// Returns the target sensor of every key currently registered in
    /// `stream_direct_channels`.
    pub(super) async fn registered_target_sensors(channels: &StreamDirectChannels) -> Vec<String> {
        let guard = channels.read().await;
        let mut sensors = guard
            .keys()
            .map(|key| match key {
                StreamChannelKey::SemiSupervised { target_sensor, .. }
                | StreamChannelKey::TimeSeriesGenerator { target_sensor, .. } => {
                    target_sensor.clone()
                }
            })
            .collect::<Vec<String>>();
        sensors.sort();
        sensors
    }

    /// Polls `stream_direct_channels` until the registered target sensors
    /// satisfy `predicate`, and panics once the bounded deadline passes.
    pub(super) async fn wait_for_registered_sensors<F>(
        channels: &StreamDirectChannels,
        label: &str,
        predicate: F,
    ) where
        F: Fn(&[String]) -> bool,
    {
        let deadline = Instant::now() + StdDuration::from_secs(5);
        loop {
            let sensors = registered_target_sensors(channels).await;
            if predicate(&sensors) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "{label}; registered target sensors: {sensors:?}"
            );
            tokio::time::sleep(StdDuration::from_millis(10)).await;
        }
    }

    /// Opens a semi-supervised subscription for `sensors` on `client` and waits
    /// for its stream start message.
    pub(super) async fn start_semi_supervised_subscription(
        client: &mut TestClient,
        record_type: RequestStreamRecord,
        sensors: &[&str],
    ) -> RecvStream {
        let request = RequestSemiSupervisedStream {
            start: 0,
            sensor: Some(sensors.iter().copied().map(str::to_string).collect()),
        };
        send_stream_request(
            &mut client.send,
            StreamRequestPayload::SemiSupervised {
                record_type,
                request,
            },
        )
        .await
        .expect("sending semi-supervised stream request failed");

        let mut stream = client
            .conn
            .accept_uni()
            .await
            .expect("accepting uni stream");
        let start_msg = receive_semi_supervised_stream_start_message(&mut stream)
            .await
            .expect("receiving semi-supervised stream start message");
        assert_eq!(start_msg, record_type);
        stream
    }

    /// Publishes one record for `sensor` and asserts the subscribing client
    /// reads it back.
    pub(super) async fn assert_receives_direct_record(
        stream: &mut RecvStream,
        channels: &StreamDirectChannels,
        sensor: &str,
        record_type: RequestStreamRecord,
    ) {
        let send_time = next_timestamp();
        let payload = gen_conn_raw_event();
        notify_direct_stream(
            &NetworkKey::new(sensor, record_type),
            &payload,
            send_time,
            sensor,
            &*channels.read().await,
        )
        .expect("notify_direct_stream failed");

        let recv_data = receive_semi_supervised_data(stream)
            .await
            .expect("receiving semi-supervised data");
        let (recv_timestamp, recv_sensor, recv_payload) = decode_semi_supervised_frame(&recv_data);
        assert_eq!(recv_timestamp, send_time, "timestamp mismatch");
        assert_eq!(recv_sensor, sensor, "sensor mismatch");
        assert_eq!(recv_payload, payload, "payload mismatch");
    }

    pub(super) fn next_timestamp() -> i64 {
        static NEXT_TS: AtomicI64 = AtomicI64::new(1_700_000_000_000_000_000);
        NEXT_TS.fetch_add(1, Ordering::Relaxed)
    }

    pub(super) async fn setup_pcap_fixture(sensor: &str) -> PcapFixture {
        let harness = setup_test_harness().await;

        let (sensor_conn, filter_rx, sensor_server_endpoint, sensor_client_endpoint) =
            setup_pcap_sensor_connection(NODE1.server_name()).await;
        harness
            .pcap_sensors
            .write()
            .await
            .insert(sensor.to_string(), vec![sensor_conn]);

        PcapFixture {
            harness,
            filter_rx,
            _sensor_server_endpoint: sensor_server_endpoint,
            _sensor_client_endpoint: sensor_client_endpoint,
        }
    }

    pub(super) fn assert_filter_matches(received: &PcapFilter, expected: &PcapFilter) {
        assert_eq!(received.sensor, expected.sensor);
        assert_eq!(received.src_addr, expected.src_addr);
        assert_eq!(received.dst_addr, expected.dst_addr);
        assert_eq!(received.src_port, expected.src_port);
        assert_eq!(received.dst_port, expected.dst_port);
        assert_eq!(received.proto, expected.proto);
        assert_eq!(received.start_time, expected.start_time);
        assert_eq!(received.end_time, expected.end_time);
        assert_eq!(received.origin, expected.origin);
    }

    /// Returns the capture origin the network fixtures carry.
    pub(super) fn capture_origin() -> CaptureOrigin {
        CaptureOrigin {
            input_port: "0000:3b:00.0".to_string(),
            channel_vlan: Some(100),
            vlan: Some(20),
        }
    }

    /// Returns the filter once without a capture origin, once with an empty
    /// one and once with a filled one.
    pub(super) fn filters_with_and_without_origin(filter: &PcapFilter) -> [PcapFilter; 3] {
        [None, Some(CaptureOrigin::default()), Some(capture_origin())].map(|origin| PcapFilter {
            origin,
            ..filter.clone()
        })
    }

    // Use in tests running on current_thread; subscriber is thread-local.
    pub(super) fn start_log_capture() -> (LogCapture, tracing::dispatcher::DefaultGuard) {
        let capture = LogCapture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .with_level(false)
            .with_target(false)
            .finish();
        crate::cancellation::hold_callsite_interest_open();
        let guard = tracing::subscriber::set_default(subscriber);
        (capture, guard)
    }

    /// Starts a capture that keeps each line's level and lets debug lines
    /// through, for tests that assert which level a message was logged at.
    ///
    /// Use in tests running on `current_thread`; the subscriber is
    /// thread-local.
    pub(super) fn start_leveled_log_capture() -> (LogCapture, tracing::dispatcher::DefaultGuard) {
        let capture = LogCapture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .with_target(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        crate::cancellation::hold_callsite_interest_open();
        let guard = tracing::subscriber::set_default(subscriber);
        (capture, guard)
    }

    /// Returns the captured lines a leveled capture logged at `level`.
    pub(super) fn captured_lines_at(capture: &LogCapture, level: &str) -> Vec<String> {
        String::from_utf8_lossy(&capture.buffer.lock().expect("log capture lock poisoned"))
            .lines()
            .filter(|line| line.split_whitespace().nth(1) == Some(level))
            .map(str::to_string)
            .collect()
    }

    pub(super) async fn assert_log_contains(capture: &LogCapture, expected: &str) {
        let deadline = Instant::now() + StdDuration::from_secs(5);
        let expected_bytes = expected.as_bytes();
        loop {
            let found = {
                let guard = capture.buffer.lock().expect("log capture lock poisoned");
                guard
                    .windows(expected_bytes.len())
                    .any(|window| window == expected_bytes)
            };
            if found {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "log not found: {expected}\nlogs:\n{}",
                String::from_utf8_lossy(&capture.buffer.lock().expect("log capture lock poisoned"))
            );
            tokio::time::sleep(StdDuration::from_millis(10)).await;
        }
    }

    pub(super) async fn recv_with_timeout<T>(
        rx: &mut mpsc::UnboundedReceiver<T>,
        label: &str,
        timeout: StdDuration,
    ) -> T {
        tokio::time::timeout(timeout, rx.recv())
            .await
            .unwrap_or_else(|_| panic!("{label} did not respond"))
            .unwrap_or_else(|| panic!("{label} channel closed"))
    }

    pub(super) async fn send_range_request_and_collect<T: serde::de::DeserializeOwned>(
        publish: &TestClient,
        request: RequestRange,
    ) -> Vec<Option<(i64, String, T)>> {
        let (mut send_pub_req, mut recv_pub_resp) =
            publish.conn.open_bi().await.expect("failed to open stream");
        send_range_data_request(&mut send_pub_req, RANGE_MESSAGE_CODE, request)
            .await
            .expect("failed to send range request");
        let mut result_data = Vec::new();
        loop {
            let resp_data = receive_range_data::<Option<(i64, String, T)>>(&mut recv_pub_resp)
                .await
                .unwrap();
            result_data.push(resp_data);
            if result_data.last().unwrap().is_none() {
                break;
            }
        }
        result_data
    }

    pub(super) async fn open_range_stream(host: &str) -> (SendStream, Connection) {
        let RangeStream {
            send,
            client_conn,
            _server_endpoint,
            _client_endpoint,
            _server_conn: _,
        } = setup_range_stream(host).await;
        (send, client_conn)
    }

    pub(super) fn build_filter_for_sensor(
        sensor: &str,
        start_time: i64,
        end_time: i64,
    ) -> PcapFilter {
        build_pcap_filter(
            sensor,
            start_time,
            end_time,
            "192.168.0.1",
            1234,
            "192.168.0.2",
            80,
            6,
        )
    }

    pub(super) async fn run_pcap_filters_and_recv_single(
        filters: Vec<PcapFilter>,
        pcap_sensors: PcapSensors,
        peers: Arc<RwLock<HashMap<String, PeerInfo>>>,
        peer_idents: Arc<RwLock<HashSet<PeerIdentity>>>,
        rx: &mut mpsc::UnboundedReceiver<PcapFilter>,
        label: &str,
        timeout: StdDuration,
    ) -> PcapFilter {
        run_process_pcap_extract_filters(filters, pcap_sensors, peers, peer_idents).await;
        recv_with_timeout(rx, label, timeout).await
    }

    pub(super) async fn with_log_capture<F, Fut>(f: F)
    where
        F: FnOnce(LogCapture) -> Fut,
        Fut: Future<Output = ()>,
    {
        let (capture, _guard) = start_log_capture();
        f(capture).await;
    }

    pub(super) fn init_crypto() {
        INIT.get_or_init(|| {
            let _ = crate::server::server_crypto_provider().install_default();
        });
    }

    pub(super) fn build_ingest_sensors_from_list(list: &[&str]) -> IngestSensors {
        Arc::new(RwLock::new(
            list.iter()
                .copied()
                .map(str::to_string)
                .collect::<HashSet<String>>(),
        ))
    }

    pub(super) fn build_ingest_sensors() -> IngestSensors {
        NODE1.build_ingest_sensors()
    }

    pub(super) fn build_test_certs() -> Arc<Certs> {
        NODE1.build_certs()
    }

    pub(super) fn build_test_tls_watch(certs: &Arc<Certs>) -> TlsWatch {
        let material = Arc::new(TlsMaterial {
            certs: Arc::clone(certs),
            cert_pem: Vec::new(),
            key_pem: Vec::new(),
            ca_pem: Vec::new(),
            generation: 0,
        });
        let (_sender, receiver) = watch::channel(material);
        receiver
    }

    pub(super) async fn setup_test_harness() -> TestHarness {
        init_crypto();

        let temp_dir = tempfile::tempdir().expect("create publish temp dir");
        let db = Database::open(temp_dir.path(), &DbOptions::default())
            .expect("open publish test database");
        let pcap_sensors = new_pcap_sensors();
        let stream_direct_channels = new_stream_direct_channels();
        let ingest_sensors = build_ingest_sensors();
        let (peers, peer_idents) = new_peers_data(None);
        let certs = build_test_certs();

        let (server_addr, server_handle) = spawn_server(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
            db.clone(),
            pcap_sensors.clone(),
            stream_direct_channels.clone(),
            ingest_sensors.clone(),
            peers,
            peer_idents,
            &certs,
        );

        let publish = tokio::time::timeout(
            StdDuration::from_secs(5),
            TestClient::new(server_addr, NODE1.server_name()),
        )
        .await
        .expect("publish client connect timeout");

        TestHarness {
            _temp_dir: temp_dir,
            db,
            publish,
            stream_direct_channels,
            pcap_sensors,
            ingest_sensors,
            server_handle,
            server_addr,
        }
    }

    pub(super) fn assert_range_result_common<T>(
        result_data: &[Option<(i64, String, T)>],
        request: &RequestRange,
        expected_payload: &[u8],
        expected_done: &[u8],
        min_data: usize,
        context: &str,
    ) where
        T: serde::Serialize + serde::de::DeserializeOwned + PartialEq,
    {
        assert!(!result_data.is_empty(), "range response empty: {context}");
        let (done_message, data_messages) = result_data.split_last().expect("range response empty");

        let done_payload = bincode::serialize(done_message).unwrap();
        assert_eq!(
            expected_done, done_payload,
            "done payload mismatch: {context}"
        );
        assert!(
            data_messages.len() >= min_data,
            "expected at least {min_data} data messages: {context}"
        );
        assert!(
            data_messages.iter().all(Option::is_some),
            "unexpected done message before end: {context}"
        );
        assert!(
            data_messages.len() <= request.count,
            "more messages than requested count: {context}"
        );

        let expected_value: Option<(i64, String, T)> =
            bincode::deserialize(expected_payload).unwrap();
        let expected_value = expected_value.expect("expected payload should be Some");
        let matched = data_messages
            .iter()
            .any(|message| message.as_ref() == Some(&expected_value));
        assert!(matched, "expected payload not found: {context}");

        for message in data_messages.iter().flatten() {
            let (timestamp, sensor, _payload) = message;
            assert_eq!(sensor, &request.sensor, "sensor mismatch: {context}");
            assert!(
                *timestamp >= request.start && *timestamp < request.end,
                "timestamp out of range: {context}"
            );
        }
    }

    pub(super) fn validate_range_payload(kind: &str, timestamp: i64, sensor: &str, payload: &[u8]) {
        if kind == LOG_KIND {
            return;
        }

        let payload_str =
            std::str::from_utf8(payload).expect("range payload must be utf-8 for non-log kinds");

        match kind {
            "netflow5" | "netflow9" => {
                let mut parts = payload_str.splitn(2, '\t');
                let ts_part = parts.next().expect("missing timestamp");
                let rest = parts.next().expect("missing netflow payload");
                assert_eq!(
                    ts_part,
                    format_range_data_time(timestamp),
                    "netflow timestamp mismatch"
                );
                assert!(!rest.is_empty(), "netflow payload is empty");
            }
            _ => {
                let mut parts = payload_str.splitn(3, '\t');
                let ts_part = parts.next().expect("missing timestamp");
                let sensor_part = parts.next().expect("missing sensor");
                let rest = parts.next().expect("missing payload body");
                assert_eq!(
                    ts_part,
                    format_range_data_time(timestamp),
                    "range payload timestamp mismatch"
                );
                assert_eq!(sensor_part, sensor, "range payload sensor mismatch");
                assert!(!rest.is_empty(), "range payload body is empty");
            }
        }
    }

    pub(super) async fn assert_range_cases(
        publish: &TestClient,
        sensor: &str,
        cases: &[RangeCase],
    ) {
        for case in cases {
            let request = build_range_request(sensor, case.kind);
            let result_data = publish
                .send_range_request::<(i64, String, Vec<u8>)>(RANGE_MESSAGE_CODE, request.clone())
                .await;

            assert_range_result_common(
                &result_data,
                &request,
                case.expected_payload.as_slice(),
                case.expected_done.as_slice(),
                case.min_data,
                case.kind,
            );

            for message in result_data.iter().flatten() {
                let (timestamp, sensor, payload) = message;
                validate_range_payload(&request.kind, *timestamp, sensor, payload);
            }
        }
    }

    pub(super) async fn assert_range_cases_series(
        publish: &TestClient,
        sensor: &str,
        cases: &[RangeCase],
    ) {
        for case in cases {
            let request = build_range_request(sensor, case.kind);
            let result_data = publish
                .send_range_request::<(i64, String, Vec<f64>)>(RANGE_MESSAGE_CODE, request.clone())
                .await;

            assert_range_result_common(
                &result_data,
                &request,
                case.expected_payload.as_slice(),
                case.expected_done.as_slice(),
                case.min_data,
                case.kind,
            );
        }
    }

    pub(super) async fn fetch_raw_data(
        publish: &TestClient,
        kind: &str,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<(i64, String, Vec<u8>)> {
        fetch_raw_data_with_payload(publish, kind, sensor, timestamp).await
    }

    pub(super) async fn fetch_raw_data_with_payload<T: serde::de::DeserializeOwned>(
        publish: &TestClient,
        kind: &str,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<(i64, String, T)> {
        let (mut send_pub_req, mut recv_pub_resp) =
            publish.conn.open_bi().await.expect("failed to open stream");

        let message = RequestRawData {
            kind: String::from(kind),
            input: vec![(String::from(sensor), vec![timestamp])],
        };

        send_range_data_request(&mut send_pub_req, MessageCode::RawData, message)
            .await
            .unwrap();

        let mut result_data = Vec::new();
        loop {
            let resp_data = receive_range_data::<Option<(i64, String, T)>>(&mut recv_pub_resp)
                .await
                .unwrap();

            if let Some(data) = resp_data {
                result_data.push(data);
            } else {
                break;
            }
        }

        result_data
    }

    pub(super) async fn setup_pcap_sensor_connection(
        host: &str,
    ) -> (
        Connection,
        mpsc::UnboundedReceiver<PcapFilter>,
        Endpoint,
        Endpoint,
    ) {
        let (sensor_server_conn, sensor_client_conn, sensor_server, sensor_client_endpoint) =
            setup_quic_loopback(host, "sensor").await;

        let (filter_tx, filter_rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let conn = sensor_server_conn;
            while let Ok((send, recv)) = conn.accept_bi().await {
                if let Ok(request) =
                    giganto_client::publish::pcap_extract_response(send, recv).await
                {
                    // These fixtures have no announcement, so the recording sensor is asked.
                    assert!(!request.on_behalf);
                    assert!(!request.compare_vlans);
                    let _ = filter_tx.send(request.filter);
                }
            }
        });

        (
            sensor_client_conn,
            filter_rx,
            sensor_server,
            sensor_client_endpoint,
        )
    }

    pub(super) async fn setup_quic_loopback(
        host: &str,
        label: &str,
    ) -> (Connection, Connection, Endpoint, Endpoint) {
        let label = label.to_string();
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec![host.to_string()])
                .expect("Failed to generate loopback cert");
        let cert_der = cert.der().clone();
        let cert_chain = vec![cert_der.clone()];
        let key = PrivatePkcs8KeyDer::from(signing_key.serialize_der());

        let server_config =
            quinn::ServerConfig::with_single_cert(cert_chain.clone(), PrivateKeyDer::Pkcs8(key))
                .expect("Failed to build loopback server config");

        let mut roots = RootCertStore::empty();
        roots.add(cert_der).expect("Failed to add loopback cert");
        let tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(
            crate::server::server_crypto_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("client protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
        let mut client_config = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
                .expect("Failed to build loopback client config"),
        ));
        client_config.transport_config(Arc::new(quinn::TransportConfig::default()));

        let server = Endpoint::server(
            server_config,
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        )
        .unwrap_or_else(|_| panic!("Failed to start {label} server endpoint"));
        let server_addr = server
            .local_addr()
            .unwrap_or_else(|_| panic!("Failed to get {label} server addr"));

        let server_for_accept = server.clone();
        let label_for_accept = label.clone();
        let accept_handle = tokio::spawn(async move {
            server_for_accept
                .accept()
                .await
                .unwrap_or_else(|| panic!("Failed to accept {label_for_accept} connection"))
                .await
                .unwrap_or_else(|_| panic!("Failed to build {label_for_accept} connection"))
        });

        let mut client = Endpoint::client(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0))
            .unwrap_or_else(|_| panic!("Failed to create {label} client endpoint"));
        client.set_default_client_config(client_config);

        let client_conn = client
            .connect(server_addr, host)
            .unwrap_or_else(|_| panic!("Failed to connect to {label} server"))
            .await
            .unwrap_or_else(|_| panic!("Failed to establish {label} connection"));
        let server_conn = accept_handle
            .await
            .unwrap_or_else(|_| panic!("{label} accept task failed"));

        (server_conn, client_conn, server, client)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn build_pcap_filter(
        sensor: &str,
        start_time: i64,
        end_time: i64,
        src_addr: &str,
        src_port: u16,
        dst_addr: &str,
        dst_port: u16,
        proto: u8,
    ) -> PcapFilter {
        PcapFilter {
            start_time,
            sensor: sensor.to_string(),
            src_addr: src_addr.parse::<IpAddr>().unwrap(),
            src_port,
            dst_addr: dst_addr.parse::<IpAddr>().unwrap(),
            dst_port,
            proto,
            end_time,
            origin: None,
        }
    }

    pub(super) async fn setup_local_pcap_sensor(
        sensor: &str,
    ) -> (PcapSensors, mpsc::UnboundedReceiver<PcapFilter>) {
        let (sensor_conn, filter_rx, _sensor_server_endpoint, _sensor_client_endpoint) =
            setup_pcap_sensor_connection(NODE1.server_name()).await;

        let pcap_sensors = new_pcap_sensors();
        pcap_sensors
            .write()
            .await
            .insert(sensor.to_string(), vec![sensor_conn]);

        (pcap_sensors, filter_rx)
    }

    pub(super) fn build_peers_for_sensor(
        sensor: &str,
        peer_addr: SocketAddr,
    ) -> Arc<RwLock<HashMap<String, PeerInfo>>> {
        Arc::new(RwLock::new(HashMap::from([(
            peer_addr.ip().to_string(),
            PeerInfo {
                ingest_sensors: HashSet::from([sensor.to_string()]),
                graphql_port: None,
                publish_port: Some(peer_addr.port()),
            },
        )])))
    }

    pub(super) fn peer_service_addr(publish_addr: SocketAddr) -> SocketAddr {
        let socket = std::net::UdpSocket::bind(SocketAddr::new(publish_addr.ip(), 0))
            .expect("bind a different peer-service port");
        let addr = socket.local_addr().unwrap();
        assert_ne!(addr.port(), publish_addr.port());
        addr
    }

    pub(super) fn build_peer_idents(
        peer_addr: SocketAddr,
        hostname: &str,
    ) -> Arc<RwLock<HashSet<PeerIdentity>>> {
        Arc::new(RwLock::new(HashSet::from([PeerIdentity {
            // Peer identities record the peer-service port, not the publish port.
            addr: peer_service_addr(peer_addr),
            hostname: hostname.to_string(),
        }])))
    }

    pub(super) async fn run_process_pcap_extract_filters(
        filters: Vec<PcapFilter>,
        pcap_sensors: PcapSensors,
        peers: Arc<RwLock<HashMap<String, PeerInfo>>>,
        peer_idents: Arc<RwLock<HashSet<PeerIdentity>>>,
    ) -> TaskTracker {
        let certs = build_test_certs();
        let tls_watch = build_test_tls_watch(&certs);
        let (mut server_send, _ack_server, _ack_client) = build_ack_stream("ack.local").await;

        // Keep relays tracked so callers can await completion. Discarding the
        // returned tracker leaves them running: dropping a token does not cancel it.
        let tracker = TaskTracker::new();
        let token = tracker.root_token().clone();
        let pcap_dir = tempfile::tempdir().unwrap();
        let pcap_db = Database::open(pcap_dir.path(), &DbOptions::default()).unwrap();
        crate::comm::publish::process_pcap_extract_filters(
            pcap_db,
            filters,
            pcap_sensors,
            peers,
            peer_idents,
            tls_watch,
            &mut server_send,
            "test",
            false,
            &tracker,
            &token,
        )
        .await
        .expect("process_pcap_extract_filters failed");
        tracker
    }

    pub(super) async fn assert_no_peer_connection(
        tracker: &TaskTracker,
        mut connection_rx: mpsc::UnboundedReceiver<()>,
    ) {
        let outcome = tracker.drain(StdDuration::from_secs(5)).await;
        assert!(
            matches!(outcome, Ok(DrainOutcome::Drained)),
            "relay tasks must finish before checking for a dial: {outcome:?}"
        );
        assert_eq!(
            connection_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        );
    }

    pub(super) async fn build_ack_stream(host: &str) -> (SendStream, Endpoint, Endpoint) {
        let (server_conn, _client_conn, ack_server, ack_client) =
            setup_quic_loopback(host, "ack").await;
        let server_send = server_conn.open_uni().await.expect("server uni");

        (server_send, ack_server, ack_client)
    }

    pub(super) async fn setup_peer_pcap_server(certs: Arc<Certs>) -> PeerPcapServer {
        setup_peer_pcap_server_with_ack(certs, None).await
    }

    #[allow(clippy::unused_async)]
    pub(super) async fn setup_peer_pcap_server_with_ack(
        certs: Arc<Certs>,
        ack_error: Option<&'static str>,
    ) -> PeerPcapServer {
        let server_config = config_server(&certs).expect("peer publish server config");
        let endpoint = Endpoint::server(
            server_config,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .expect("Failed to start peer publish server");
        let addr = endpoint
            .local_addr()
            .expect("Failed to get peer publish server addr");
        let (conn_tx, conn_rx) = mpsc::unbounded_channel();
        let (filter_tx, filter_rx) = mpsc::unbounded_channel();

        let endpoint_for_accept = endpoint.clone();
        let ack_error = ack_error.map(str::to_string);
        tokio::spawn(async move {
            let Some(connecting) = endpoint_for_accept.accept().await else {
                return;
            };
            let _ = conn_tx.send(());
            let Ok(connection) = connecting.await else {
                return;
            };
            if server_handshake(&connection, crate::comm::publish::PUBLISH_VERSION_REQ)
                .await
                .is_err()
            {
                return;
            }
            if let Ok((mut send, mut recv)) = connection.accept_bi().await {
                let mut ack_error = ack_error;
                if let Ok((msg_code, data)) = receive_range_data_request(&mut recv).await
                    && msg_code == MessageCode::PcapToRecordingNode
                {
                    match bincode::deserialize::<PcapFilter>(&data) {
                        Ok(filter) => {
                            let _ = filter_tx.send(filter);
                        }
                        // A real peer refuses what it cannot decode.
                        Err(e) => ack_error = Some(e.to_string()),
                    }
                }

                let mut buf = Vec::new();
                if let Some(message) = ack_error {
                    let _ = send_err(&mut send, &mut buf, message).await;
                } else {
                    let _ = send_ok(&mut send, &mut buf, ()).await;
                }
                // A dropped `SendStream` resets, which would discard the
                // acknowledgement just written before a relay could read it.
                // Finishing it, and then holding the connection until the
                // relay lets go, is what a real peer does.
                let _ = send.finish();
                connection.closed().await;
            }
        });

        PeerPcapServer {
            addr,
            connection_rx: conn_rx,
            filter_rx,
            _endpoint: endpoint,
        }
    }

    #[allow(clippy::unused_async)]
    pub(super) async fn setup_peer_handshake_mismatch_server(
        certs: Arc<Certs>,
        version_req: &'static str,
        bind_ip: IpAddr,
    ) -> PeerHandshakeServer {
        let server_config = config_server(&certs).expect("peer publish server config");
        let endpoint = Endpoint::server(server_config, SocketAddr::new(bind_ip, 0))
            .expect("Failed to start peer publish server");
        let addr = endpoint
            .local_addr()
            .expect("Failed to get peer publish server addr");

        let (connection_tx, connection_rx) = mpsc::unbounded_channel();
        let endpoint_for_accept = endpoint.clone();
        tokio::spawn(async move {
            let Some(connecting) = endpoint_for_accept.accept().await else {
                return;
            };
            let _ = connection_tx.send(());
            let Ok(connection) = connecting.await else {
                return;
            };
            let _ = server_handshake(&connection, version_req).await;
        });

        PeerHandshakeServer {
            addr,
            connection_rx,
            _endpoint: endpoint,
        }
    }

    pub(super) async fn setup_range_stream(host: &str) -> RangeStream {
        let (server_conn, client_conn, server, client) = setup_quic_loopback(host, "range").await;
        let server_send = server_conn.open_uni().await.expect("range server uni");

        RangeStream {
            send: server_send,
            client_conn,
            _server_conn: server_conn,
            _server_endpoint: server,
            _client_endpoint: client,
        }
    }

    pub(super) async fn collect_range_data(
        recv: &mut RecvStream,
    ) -> Vec<Option<(i64, String, Vec<u8>)>> {
        let mut result = Vec::new();
        loop {
            let item = receive_range_data::<Option<(i64, String, Vec<u8>)>>(recv)
                .await
                .unwrap();
            let done = item.is_none();
            result.push(item);
            if done {
                break;
            }
        }
        result
    }

    pub(super) fn setup_peer_range_server(
        certs: &Arc<Certs>,
        responses: Vec<(i64, String, Conn)>,
    ) -> PeerHandshakeServer {
        let server_config = config_server(certs).expect("peer range server config");
        let endpoint = Endpoint::server(
            server_config,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .expect("Failed to start peer range server");
        let addr = endpoint
            .local_addr()
            .expect("Failed to get peer range server addr");

        let (connection_tx, connection_rx) = mpsc::unbounded_channel();
        let endpoint_for_accept = endpoint.clone();
        tokio::spawn(async move {
            let Some(connecting) = endpoint_for_accept.accept().await else {
                return;
            };
            let _ = connection_tx.send(());
            let Ok(connection) = connecting.await else {
                return;
            };

            if server_handshake(&connection, crate::comm::publish::PUBLISH_VERSION_REQ)
                .await
                .is_err()
            {
                return;
            }
            let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                return;
            };
            let Ok((_msg_code, _buf)) = receive_range_data_request(&mut recv).await else {
                return;
            };
            for (timestamp, sensor, conn) in responses {
                let _ = send_range_data(&mut send, Some((conn, timestamp, sensor.as_str()))).await;
            }
            let _ = send_range_data::<Conn>(&mut send, None).await;
            let _ = send.finish();
            let _ = connection.closed().await;
        });

        PeerHandshakeServer {
            addr,
            connection_rx,
            _endpoint: endpoint,
        }
    }

    pub(super) fn setup_peer_range_server_without_done(
        certs: &Arc<Certs>,
        responses: Vec<(i64, String, Conn)>,
    ) -> PeerHandshakeServer {
        let server_config = config_server(certs).expect("peer range server config");
        let endpoint = Endpoint::server(
            server_config,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .expect("Failed to start peer range server");
        let addr = endpoint
            .local_addr()
            .expect("Failed to get peer range server addr");

        let (connection_tx, connection_rx) = mpsc::unbounded_channel();
        let endpoint_for_accept = endpoint.clone();
        tokio::spawn(async move {
            let Some(connecting) = endpoint_for_accept.accept().await else {
                return;
            };
            let _ = connection_tx.send(());
            let Ok(connection) = connecting.await else {
                return;
            };

            if server_handshake(&connection, crate::comm::publish::PUBLISH_VERSION_REQ)
                .await
                .is_err()
            {
                return;
            }
            let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                return;
            };
            let Ok((_msg_code, _buf)) = receive_range_data_request(&mut recv).await else {
                return;
            };
            for (timestamp, sensor, conn) in responses {
                let _ = send_range_data(&mut send, Some((conn, timestamp, sensor.as_str()))).await;
            }
            let _ = send.finish();
            let _ = connection.closed().await;
        });

        PeerHandshakeServer {
            addr,
            connection_rx,
            _endpoint: endpoint,
        }
    }

    pub(super) struct RangeCaseSpec {
        pub(super) kind: &'static str,
        pub(super) build_expected: fn(&Database, &str, i64) -> Vec<u8>,
    }

    pub(super) fn done_bytes() -> Vec<u8> {
        Conn::response_done().unwrap()
    }

    pub(super) fn done_series() -> Vec<u8> {
        PeriodicTimeSeries::response_done().unwrap()
    }

    pub(super) fn build_conn_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body = insert_conn_raw_event(&db.conn_store().unwrap(), sensor, timestamp);
        build_expected_response::<Conn>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_dns_range_expected(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        let ser_body = insert_dns_raw_event(&db.dns_store().unwrap(), sensor, timestamp);
        build_expected_response::<Dns>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_malformed_dns_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body =
            insert_malformed_dns_raw_event(&db.malformed_dns_store().unwrap(), sensor, timestamp);
        build_expected_response::<MalformedDns>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_http_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body = insert_http_raw_event(&db.http_store().unwrap(), sensor, timestamp);
        build_expected_response::<Http>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_rdp_range_expected(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        let ser_body = insert_rdp_raw_event(&db.rdp_store().unwrap(), sensor, timestamp);
        build_expected_response::<Rdp>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_smtp_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body = insert_smtp_raw_event(&db.smtp_store().unwrap(), sensor, timestamp);
        build_expected_response::<Smtp>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_ntlm_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body = insert_ntlm_raw_event(&db.ntlm_store().unwrap(), sensor, timestamp);
        build_expected_response::<Ntlm>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_kerberos_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body = insert_kerberos_raw_event(&db.kerberos_store().unwrap(), sensor, timestamp);
        let expected = build_expected_response::<Kerberos>(&ser_body, timestamp, sensor);
        assert_range_text_ends_with(
            &expected,
            "\tservice_name\t13\t0\t-\t18\t-128\t0000:3b:00.0\t100\t20",
        );
        expected
    }

    /// Asserts that the range-data text in `payload` ends with `suffix`.
    fn assert_range_text_ends_with(payload: &[u8], suffix: &str) {
        let (_, _, text) = bincode::deserialize::<Option<(i64, String, Vec<u8>)>>(payload)
            .unwrap()
            .expect("range data must hold a record");
        let text = String::from_utf8(text).unwrap();
        assert!(text.ends_with(suffix), "{text:?} must end with {suffix:?}");
    }

    pub(super) fn build_ssh_range_expected(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        let ser_body = insert_ssh_raw_event(&db.ssh_store().unwrap(), sensor, timestamp);
        build_expected_response::<Ssh>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_dce_rpc_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body = insert_dce_rpc_raw_event(&db.dce_rpc_store().unwrap(), sensor, timestamp);
        build_expected_response::<DceRpc>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_ftp_range_expected(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        let ser_body = insert_ftp_raw_event(&db.ftp_store().unwrap(), sensor, timestamp);
        build_expected_response::<Ftp>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_mqtt_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body = insert_mqtt_raw_event(&db.mqtt_store().unwrap(), sensor, timestamp);
        build_expected_response::<Mqtt>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_ldap_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body = insert_ldap_raw_event(&db.ldap_store().unwrap(), sensor, timestamp);
        build_expected_response::<Ldap>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_tls_range_expected(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        let ser_body = insert_tls_raw_event(&db.tls_store().unwrap(), sensor, timestamp);
        build_expected_response::<Tls>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_smb_range_expected(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        let ser_body = insert_smb_raw_event(&db.smb_store().unwrap(), sensor, timestamp);
        let expected = build_expected_response::<Smb>(&ser_body, timestamp, sensor);
        assert_range_text_ends_with(
            &expected,
            &format!(
                "\ttrue\ttrue\ttrue\t0\t{}\t18446744073709551615\t18446744073709551615\tfalse\t0\t0\t0\t0000:3b:00.0\t100\t20",
                "ab".repeat(16)
            ),
        );
        expected
    }

    pub(super) fn build_nfs_range_expected(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        let ser_body = insert_nfs_raw_event(&db.nfs_store().unwrap(), sensor, timestamp);
        build_expected_response::<Nfs>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_bootp_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body = insert_bootp_raw_event(&db.bootp_store().unwrap(), sensor, timestamp);
        build_expected_response::<Bootp>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_dhcp_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body = insert_dhcp_raw_event(&db.dhcp_store().unwrap(), sensor, timestamp);
        let expected = build_expected_response::<Dhcp>(&ser_body, timestamp, sensor);
        assert_range_text_ends_with(
            &expected,
            "\t2147483649\t0,26,43,60,77,94\taa:bb:cc:00:11:22\t2\t1\t3\t32768\tboot.example\tboot.img\t64\t53,57\t1500\t0000:3b:00.0\t100\t20",
        );
        expected
    }

    pub(super) fn build_icmp_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body = insert_icmp_raw_event(&db.icmp_store().unwrap(), sensor, timestamp);
        build_expected_response::<Icmp>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_arp_range_expected(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        let ser_body = insert_arp_raw_event(&db.arp_store().unwrap(), sensor, timestamp);
        let expected = build_expected_response::<Arp>(&ser_body, timestamp, sensor);
        assert_range_text_ends_with(
            &expected,
            "\t1\taa:bb:cc:dd:ee:ff\t192.168.4.76\t00:00:00:00:00:00\t31.3.245.133\t00:1a:2b:3c:4d:5e\tff:ff:ff:ff:ff:ff\tfalse\t0000:3b:00.0\t100\t0",
        );
        expected
    }

    pub(super) fn build_radius_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body = insert_radius_raw_event(&db.radius_store().unwrap(), sensor, timestamp);
        build_expected_response::<Radius>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_process_create_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body =
            insert_process_create_raw_event(&db.process_create_store().unwrap(), sensor, timestamp);
        build_expected_response::<ProcessCreate>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_file_create_time_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body = insert_file_create_time_raw_event(
            &db.file_create_time_store().unwrap(),
            sensor,
            timestamp,
        );
        build_expected_response::<FileCreationTimeChanged>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_network_connect_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body = insert_network_connect_raw_event(
            &db.network_connect_store().unwrap(),
            sensor,
            timestamp,
        );
        build_expected_response::<NetworkConnection>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_process_terminate_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body = insert_process_terminate_raw_event(
            &db.process_terminate_store().unwrap(),
            sensor,
            timestamp,
        );
        build_expected_response::<ProcessTerminated>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_image_load_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body =
            insert_image_load_raw_event(&db.image_load_store().unwrap(), sensor, timestamp);
        build_expected_response::<ImageLoaded>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_file_create_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body =
            insert_file_create_raw_event(&db.file_create_store().unwrap(), sensor, timestamp);
        build_expected_response::<FileCreate>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_registry_value_set_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body = insert_registry_value_set_raw_event(
            &db.registry_value_set_store().unwrap(),
            sensor,
            timestamp,
        );
        build_expected_response::<RegistryValueSet>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_registry_key_rename_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body = insert_registry_key_rename_raw_event(
            &db.registry_key_rename_store().unwrap(),
            sensor,
            timestamp,
        );
        build_expected_response::<RegistryKeyValueRename>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_file_create_stream_hash_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body = insert_file_create_stream_hash_raw_event(
            &db.file_create_stream_hash_store().unwrap(),
            sensor,
            timestamp,
        );
        build_expected_response::<FileCreateStreamHash>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_pipe_event_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body =
            insert_pipe_event_raw_event(&db.pipe_event_store().unwrap(), sensor, timestamp);
        build_expected_response::<PipeEvent>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_dns_query_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body =
            insert_dns_query_raw_event(&db.dns_query_store().unwrap(), sensor, timestamp);
        build_expected_response::<DnsEvent>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_file_delete_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body =
            insert_file_delete_raw_event(&db.file_delete_store().unwrap(), sensor, timestamp);
        build_expected_response::<FileDelete>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_process_tamper_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body =
            insert_process_tamper_raw_event(&db.process_tamper_store().unwrap(), sensor, timestamp);
        build_expected_response::<ProcessTampering>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_file_delete_detected_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body = insert_file_delete_detected_raw_event(
            &db.file_delete_detected_store().unwrap(),
            sensor,
            timestamp,
        );
        build_expected_response::<FileDeleteDetected>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_netflow5_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body = insert_netflow5_raw_event(&db.netflow5_store().unwrap(), sensor, timestamp);
        build_expected_response::<Netflow5>(&ser_body, timestamp, sensor)
    }

    pub(super) fn build_netflow9_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let ser_body = insert_netflow9_raw_event(&db.netflow9_store().unwrap(), sensor, timestamp);
        build_expected_response::<Netflow9>(&ser_body, timestamp, sensor)
    }

    pub(super) fn insert_host_state_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        let record = crate::graphql::endpoint_host_state::tests::records()
            .into_iter()
            .next()
            .unwrap();
        let bytes = bincode::serialize(&record).unwrap();
        let key = StorageKey::builder()
            .start_key(sensor)
            .end_key(timestamp)
            .build();
        db.endpoint_host_state_store()
            .unwrap()
            .append(&key.key(), &bytes)
            .unwrap();
        bytes
    }

    pub(super) fn build_host_state_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let bytes = insert_host_state_stream(db, sensor, timestamp);
        build_expected_response::<HostState>(&bytes, timestamp, sensor)
    }

    pub(super) const NETWORK_RANGE_SPECS: &[RangeCaseSpec] = &[
        RangeCaseSpec {
            kind: "endpoint_host_state",
            build_expected: build_host_state_range_expected,
        },
        RangeCaseSpec {
            kind: "conn",
            build_expected: build_conn_range_expected,
        },
        RangeCaseSpec {
            kind: "dns",
            build_expected: build_dns_range_expected,
        },
        RangeCaseSpec {
            kind: "malformed_dns",
            build_expected: build_malformed_dns_range_expected,
        },
        RangeCaseSpec {
            kind: "http",
            build_expected: build_http_range_expected,
        },
        RangeCaseSpec {
            kind: "rdp",
            build_expected: build_rdp_range_expected,
        },
        RangeCaseSpec {
            kind: "smtp",
            build_expected: build_smtp_range_expected,
        },
        RangeCaseSpec {
            kind: "ntlm",
            build_expected: build_ntlm_range_expected,
        },
        RangeCaseSpec {
            kind: "kerberos",
            build_expected: build_kerberos_range_expected,
        },
        RangeCaseSpec {
            kind: "ssh",
            build_expected: build_ssh_range_expected,
        },
        RangeCaseSpec {
            kind: "dce rpc",
            build_expected: build_dce_rpc_range_expected,
        },
        RangeCaseSpec {
            kind: "ftp",
            build_expected: build_ftp_range_expected,
        },
        RangeCaseSpec {
            kind: "mqtt",
            build_expected: build_mqtt_range_expected,
        },
        RangeCaseSpec {
            kind: "ldap",
            build_expected: build_ldap_range_expected,
        },
        RangeCaseSpec {
            kind: "tls",
            build_expected: build_tls_range_expected,
        },
        RangeCaseSpec {
            kind: "smb",
            build_expected: build_smb_range_expected,
        },
        RangeCaseSpec {
            kind: "nfs",
            build_expected: build_nfs_range_expected,
        },
        RangeCaseSpec {
            kind: "bootp",
            build_expected: build_bootp_range_expected,
        },
        RangeCaseSpec {
            kind: "dhcp",
            build_expected: build_dhcp_range_expected,
        },
        RangeCaseSpec {
            kind: "arp",
            build_expected: build_arp_range_expected,
        },
        RangeCaseSpec {
            kind: "tcp_syn",
            build_expected: build_tcp_syn_range_expected,
        },
        RangeCaseSpec {
            kind: "mdns",
            build_expected: build_mdns_range_expected,
        },
        RangeCaseSpec {
            kind: "nbns",
            build_expected: build_nbns_range_expected,
        },
        RangeCaseSpec {
            kind: "ssdp",
            build_expected: build_ssdp_range_expected,
        },
        RangeCaseSpec {
            kind: "ndp",
            build_expected: build_ndp_range_expected,
        },
        RangeCaseSpec {
            kind: "llmnr",
            build_expected: build_llmnr_range_expected,
        },
        RangeCaseSpec {
            kind: "dhcpv6",
            build_expected: build_dhcpv6_range_expected,
        },
        RangeCaseSpec {
            kind: "radius",
            build_expected: build_radius_range_expected,
        },
        RangeCaseSpec {
            kind: "icmp",
            build_expected: build_icmp_range_expected,
        },
    ];

    pub(super) const SYSMON_RANGE_SPECS: &[RangeCaseSpec] = &[
        RangeCaseSpec {
            kind: "process_create",
            build_expected: build_process_create_range_expected,
        },
        RangeCaseSpec {
            kind: "file_create_time",
            build_expected: build_file_create_time_range_expected,
        },
        RangeCaseSpec {
            kind: "network_connect",
            build_expected: build_network_connect_range_expected,
        },
        RangeCaseSpec {
            kind: "process_terminate",
            build_expected: build_process_terminate_range_expected,
        },
        RangeCaseSpec {
            kind: "image_load",
            build_expected: build_image_load_range_expected,
        },
        RangeCaseSpec {
            kind: "file_create",
            build_expected: build_file_create_range_expected,
        },
        RangeCaseSpec {
            kind: "registry_value_set",
            build_expected: build_registry_value_set_range_expected,
        },
        RangeCaseSpec {
            kind: "registry_key_rename",
            build_expected: build_registry_key_rename_range_expected,
        },
        RangeCaseSpec {
            kind: "file_create_stream_hash",
            build_expected: build_file_create_stream_hash_range_expected,
        },
        RangeCaseSpec {
            kind: "pipe_event",
            build_expected: build_pipe_event_range_expected,
        },
        RangeCaseSpec {
            kind: "dns_query",
            build_expected: build_dns_query_range_expected,
        },
        RangeCaseSpec {
            kind: "file_delete",
            build_expected: build_file_delete_range_expected,
        },
        RangeCaseSpec {
            kind: "process_tamper",
            build_expected: build_process_tamper_range_expected,
        },
        RangeCaseSpec {
            kind: "file_delete_detected",
            build_expected: build_file_delete_detected_range_expected,
        },
    ];

    pub(super) const NETFLOW_RANGE_SPECS: &[RangeCaseSpec] = &[
        RangeCaseSpec {
            kind: "netflow5",
            build_expected: build_netflow5_range_expected,
        },
        RangeCaseSpec {
            kind: "netflow9",
            build_expected: build_netflow9_range_expected,
        },
    ];

    pub(super) const NETWORK_RAW_EVENT_CASES: &[RawEventCase] = &[
        RawEventCase {
            kind: "conn",
            insert: insert_conn_stream,
            build_expected: build_expected_response::<Conn>,
            validate_payload: Some(validate_csv_payload_with_sensor::<Conn>),
        },
        RawEventCase {
            kind: "dns",
            insert: insert_dns_stream,
            build_expected: build_expected_response::<Dns>,
            validate_payload: Some(validate_csv_payload_with_sensor::<Dns>),
        },
        RawEventCase {
            kind: "malformed_dns",
            insert: insert_malformed_dns_stream,
            build_expected: build_expected_response::<MalformedDns>,
            validate_payload: Some(validate_csv_payload_with_sensor::<MalformedDns>),
        },
        RawEventCase {
            kind: "http",
            insert: insert_http_stream,
            build_expected: build_expected_response::<Http>,
            validate_payload: Some(validate_csv_payload_with_sensor::<Http>),
        },
        RawEventCase {
            kind: "rdp",
            insert: insert_rdp_stream,
            build_expected: build_expected_response::<Rdp>,
            validate_payload: Some(validate_csv_payload_with_sensor::<Rdp>),
        },
        RawEventCase {
            kind: "smtp",
            insert: insert_smtp_stream,
            build_expected: build_expected_response::<Smtp>,
            validate_payload: Some(validate_csv_payload_with_sensor::<Smtp>),
        },
        RawEventCase {
            kind: "ntlm",
            insert: insert_ntlm_stream,
            build_expected: build_expected_response::<Ntlm>,
            validate_payload: Some(validate_csv_payload_with_sensor::<Ntlm>),
        },
        RawEventCase {
            kind: "kerberos",
            insert: insert_kerberos_stream,
            build_expected: build_expected_response::<Kerberos>,
            validate_payload: Some(validate_csv_payload_with_sensor::<Kerberos>),
        },
        RawEventCase {
            kind: "ssh",
            insert: insert_ssh_stream,
            build_expected: build_expected_response::<Ssh>,
            validate_payload: Some(validate_csv_payload_with_sensor::<Ssh>),
        },
        RawEventCase {
            kind: "dce rpc",
            insert: insert_dce_rpc_stream,
            build_expected: build_expected_response::<DceRpc>,
            validate_payload: Some(validate_csv_payload_with_sensor::<DceRpc>),
        },
        RawEventCase {
            kind: "ftp",
            insert: insert_ftp_stream,
            build_expected: build_expected_response::<Ftp>,
            validate_payload: Some(validate_csv_payload_with_sensor::<Ftp>),
        },
        RawEventCase {
            kind: "mqtt",
            insert: insert_mqtt_stream,
            build_expected: build_expected_response::<Mqtt>,
            validate_payload: Some(validate_csv_payload_with_sensor::<Mqtt>),
        },
        RawEventCase {
            kind: "ldap",
            insert: insert_ldap_stream,
            build_expected: build_expected_response::<Ldap>,
            validate_payload: Some(validate_csv_payload_with_sensor::<Ldap>),
        },
        RawEventCase {
            kind: "tls",
            insert: insert_tls_stream,
            build_expected: build_expected_response::<Tls>,
            validate_payload: Some(validate_csv_payload_with_sensor::<Tls>),
        },
        RawEventCase {
            kind: "smb",
            insert: insert_smb_stream,
            build_expected: build_expected_response::<Smb>,
            validate_payload: Some(validate_csv_payload_with_sensor::<Smb>),
        },
        RawEventCase {
            kind: "nfs",
            insert: insert_nfs_stream,
            build_expected: build_expected_response::<Nfs>,
            validate_payload: Some(validate_csv_payload_with_sensor::<Nfs>),
        },
        RawEventCase {
            kind: "bootp",
            insert: insert_bootp_stream,
            build_expected: build_expected_response::<Bootp>,
            validate_payload: Some(validate_csv_payload_with_sensor::<Bootp>),
        },
        RawEventCase {
            kind: "dhcp",
            insert: insert_dhcp_stream,
            build_expected: build_expected_response::<Dhcp>,
            validate_payload: Some(validate_csv_payload_with_sensor::<Dhcp>),
        },
        RawEventCase {
            kind: "endpoint_host_state",
            insert: insert_host_state_stream,
            build_expected: build_expected_response::<HostState>,
            validate_payload: None,
        },
        RawEventCase {
            kind: "arp",
            insert: insert_arp_stream,
            build_expected: build_expected_response::<Arp>,
            validate_payload: Some(validate_csv_payload_with_sensor::<Arp>),
        },
        RawEventCase {
            kind: "tcp_syn",
            insert: insert_tcp_syn_stream,
            build_expected: build_expected_response::<TcpSyn>,
            validate_payload: Some(validate_csv_payload_with_sensor::<TcpSyn>),
        },
        RawEventCase {
            kind: "mdns",
            insert: insert_mdns_stream,
            build_expected: build_expected_response::<Mdns>,
            validate_payload: Some(validate_csv_payload_with_sensor::<Mdns>),
        },
        RawEventCase {
            kind: "nbns",
            insert: insert_nbns_stream,
            build_expected: build_expected_response::<Nbns>,
            validate_payload: Some(validate_csv_payload_with_sensor::<Nbns>),
        },
        RawEventCase {
            kind: "ssdp",
            insert: insert_ssdp_stream,
            build_expected: build_expected_response::<Ssdp>,
            validate_payload: Some(validate_csv_payload_with_sensor::<Ssdp>),
        },
        RawEventCase {
            kind: "ndp",
            insert: insert_ndp_stream,
            build_expected: build_expected_response::<Ndp>,
            validate_payload: Some(validate_csv_payload_with_sensor::<Ndp>),
        },
        RawEventCase {
            kind: "llmnr",
            insert: insert_llmnr_stream,
            build_expected: build_expected_response::<Llmnr>,
            validate_payload: Some(validate_csv_payload_with_sensor::<Llmnr>),
        },
        RawEventCase {
            kind: "dhcpv6",
            insert: insert_dhcpv6_stream,
            build_expected: build_expected_response::<Dhcpv6>,
            validate_payload: Some(validate_csv_payload_with_sensor::<Dhcpv6>),
        },
        RawEventCase {
            kind: "radius",
            insert: insert_radius_stream,
            build_expected: build_expected_response::<Radius>,
            validate_payload: Some(validate_csv_payload_with_sensor::<Radius>),
        },
        RawEventCase {
            kind: "icmp",
            insert: insert_icmp_stream,
            build_expected: build_expected_response::<Icmp>,
            validate_payload: Some(validate_csv_payload_with_sensor::<Icmp>),
        },
    ];

    pub(super) const SYSMON_RAW_EVENT_CASES: &[RawEventCase] = &[
        RawEventCase {
            kind: "process_create",
            insert: insert_process_create_stream,
            build_expected: build_expected_response::<ProcessCreate>,
            validate_payload: Some(validate_csv_payload_with_sensor::<ProcessCreate>),
        },
        RawEventCase {
            kind: "file_create_time",
            insert: insert_file_create_time_stream,
            build_expected: build_expected_response::<FileCreationTimeChanged>,
            validate_payload: Some(validate_csv_payload_with_sensor::<FileCreationTimeChanged>),
        },
        RawEventCase {
            kind: "network_connect",
            insert: insert_network_connect_stream,
            build_expected: build_expected_response::<NetworkConnection>,
            validate_payload: Some(validate_csv_payload_with_sensor::<NetworkConnection>),
        },
        RawEventCase {
            kind: "process_terminate",
            insert: insert_process_terminate_stream,
            build_expected: build_expected_response::<ProcessTerminated>,
            validate_payload: Some(validate_csv_payload_with_sensor::<ProcessTerminated>),
        },
        RawEventCase {
            kind: "image_load",
            insert: insert_image_load_stream,
            build_expected: build_expected_response::<ImageLoaded>,
            validate_payload: Some(validate_csv_payload_with_sensor::<ImageLoaded>),
        },
        RawEventCase {
            kind: "file_create",
            insert: insert_file_create_stream,
            build_expected: build_expected_response::<FileCreate>,
            validate_payload: Some(validate_csv_payload_with_sensor::<FileCreate>),
        },
        RawEventCase {
            kind: "registry_value_set",
            insert: insert_registry_value_set_stream,
            build_expected: build_expected_response::<RegistryValueSet>,
            validate_payload: Some(validate_csv_payload_with_sensor::<RegistryValueSet>),
        },
        RawEventCase {
            kind: "registry_key_rename",
            insert: insert_registry_key_rename_stream,
            build_expected: build_expected_response::<RegistryKeyValueRename>,
            validate_payload: Some(validate_csv_payload_with_sensor::<RegistryKeyValueRename>),
        },
        RawEventCase {
            kind: "file_create_stream_hash",
            insert: insert_file_create_stream_hash_stream,
            build_expected: build_expected_response::<FileCreateStreamHash>,
            validate_payload: Some(validate_csv_payload_with_sensor::<FileCreateStreamHash>),
        },
        RawEventCase {
            kind: "pipe_event",
            insert: insert_pipe_event_stream,
            build_expected: build_expected_response::<PipeEvent>,
            validate_payload: Some(validate_csv_payload_with_sensor::<PipeEvent>),
        },
        RawEventCase {
            kind: "dns_query",
            insert: insert_dns_query_stream,
            build_expected: build_expected_response::<DnsEvent>,
            validate_payload: Some(validate_csv_payload_with_sensor::<DnsEvent>),
        },
        RawEventCase {
            kind: "file_delete",
            insert: insert_file_delete_stream,
            build_expected: build_expected_response::<FileDelete>,
            validate_payload: Some(validate_csv_payload_with_sensor::<FileDelete>),
        },
        RawEventCase {
            kind: "process_tamper",
            insert: insert_process_tamper_stream,
            build_expected: build_expected_response::<ProcessTampering>,
            validate_payload: Some(validate_csv_payload_with_sensor::<ProcessTampering>),
        },
        RawEventCase {
            kind: "file_delete_detected",
            insert: insert_file_delete_detected_stream,
            build_expected: build_expected_response::<FileDeleteDetected>,
            validate_payload: Some(validate_csv_payload_with_sensor::<FileDeleteDetected>),
        },
    ];

    pub(super) const NETFLOW_RAW_EVENT_CASES: &[RawEventCase] = &[
        RawEventCase {
            kind: "netflow5",
            insert: insert_netflow5_stream,
            build_expected: build_expected_response::<Netflow5>,
            validate_payload: Some(validate_csv_payload_without_sensor::<Netflow5>),
        },
        RawEventCase {
            kind: "netflow9",
            insert: insert_netflow9_stream,
            build_expected: build_expected_response::<Netflow9>,
            validate_payload: Some(validate_csv_payload_without_sensor::<Netflow9>),
        },
    ];

    pub(super) fn network_raw_event_cases() -> Vec<RawEventCase> {
        NETWORK_RAW_EVENT_CASES.to_vec()
    }

    pub(super) fn sysmon_raw_event_cases() -> Vec<RawEventCase> {
        SYSMON_RAW_EVENT_CASES.to_vec()
    }

    pub(super) fn netflow_raw_event_cases() -> Vec<RawEventCase> {
        NETFLOW_RAW_EVENT_CASES.to_vec()
    }

    pub(super) fn insert_log_raw_event_case(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let key = gen_network_event_key(sensor, None, timestamp);
        let ser_log_body = gen_log_raw_event();
        db.log_store().unwrap().append(&key, &ser_log_body).unwrap();
        ser_log_body
    }

    pub(super) fn build_log_raw_expected(ser_body: &[u8], timestamp: i64, sensor: &str) -> Vec<u8> {
        bincode::deserialize::<Log>(ser_body)
            .unwrap()
            .response_data(timestamp, sensor)
            .unwrap()
    }

    pub(super) fn insert_periodic_time_series_raw_event_case(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_periodic_time_series_raw_event(
            &db.periodic_time_series_store().unwrap(),
            sensor,
            timestamp,
        )
    }

    pub(super) fn build_periodic_time_series_raw_expected(
        ser_body: &[u8],
        timestamp: i64,
        sensor: &str,
    ) -> Vec<u8> {
        bincode::deserialize::<PeriodicTimeSeries>(ser_body)
            .unwrap()
            .response_data(timestamp, sensor)
            .unwrap()
    }

    pub(super) fn log_raw_event_case() -> RawEventCase {
        RawEventCase {
            kind: LOG_KIND,
            insert: insert_log_raw_event_case,
            build_expected: build_log_raw_expected,
            validate_payload: Some(validate_log_payload),
        }
    }

    pub(super) fn periodic_time_series_raw_event_case() -> RawEventCase {
        RawEventCase {
            kind: "periodic_time_series",
            insert: insert_periodic_time_series_raw_event_case,
            build_expected: build_periodic_time_series_raw_expected,
            validate_payload: None,
        }
    }

    pub(super) fn prepare_raw_event(
        db: &Database,
        sensor: &str,
        case: &RawEventCase,
    ) -> (i64, Vec<u8>, Vec<u8>) {
        let timestamp = next_timestamp();
        let ser_body = (case.insert)(db, sensor, timestamp);
        let expected_resp = (case.build_expected)(&ser_body, timestamp, sensor);

        (timestamp, expected_resp, ser_body)
    }

    pub(super) fn cluster_raw_event_cases() -> Vec<RawEventCase> {
        vec![
            conn_raw_event_case(),
            network_raw_event_case("ndp"),
            log_raw_event_case(),
        ]
    }

    pub(super) fn conn_raw_event_case() -> RawEventCase {
        network_raw_event_case("conn")
    }

    fn network_raw_event_case(kind: &str) -> RawEventCase {
        NETWORK_RAW_EVENT_CASES
            .iter()
            .copied()
            .find(|case| case.kind == kind)
            .expect("a network raw event case")
    }

    pub(super) async fn assert_raw_event_cases(
        publish: &TestClient,
        db: &Database,
        sensor: &str,
        cases: &[RawEventCase],
    ) {
        for case in cases {
            let (timestamp, expected_resp, ser_body) = prepare_raw_event(db, sensor, case);
            let mut result_data = fetch_raw_data(publish, case.kind, sensor, timestamp).await;

            assert_eq!(result_data.len(), 1, "Failed for kind: {}", case.kind);
            assert_eq!(result_data[0].0, timestamp);
            assert_eq!(&result_data[0].1, sensor);
            if let Some(validator) = case.validate_payload {
                validator(&result_data[0].2, sensor, timestamp, &ser_body);
            }
            assert_eq!(
                expected_resp,
                bincode::serialize(&Some(result_data.pop().unwrap())).unwrap()
            );
        }
    }

    pub(super) fn decode_semi_supervised_frame(buf: &[u8]) -> (i64, String, Vec<u8>) {
        assert!(buf.len() >= 8, "semi-supervised frame too short");
        let (ts_bytes, rest) = buf.split_at(8);
        let timestamp = i64::from_le_bytes(ts_bytes.try_into().expect("timestamp slice"));

        let mut cursor = io::Cursor::new(rest);
        let sensor: String = bincode::deserialize_from(&mut cursor).expect("sensor decode failed");
        let consumed =
            usize::try_from(cursor.position()).expect("consumed position conversion failed");
        assert!(rest.len() >= consumed, "sensor bytes exceed frame length");
        let payload = rest[consumed..].to_vec();

        (timestamp, sensor, payload)
    }

    pub(super) async fn assert_semi_supervised_stream(
        publish: &mut TestClient,
        record_type: RequestStreamRecord,
        request: &RequestSemiSupervisedStream,
        stream_direct_channels: &StreamDirectChannels,
        sensors: &[&str],
        payload_fn: fn() -> Vec<u8>,
    ) {
        send_stream_request(
            &mut publish.send,
            StreamRequestPayload::SemiSupervised {
                record_type,
                request: request.clone(),
            },
        )
        .await
        .unwrap();

        let mut stream = publish.conn.accept_uni().await.unwrap();
        let start_msg = receive_semi_supervised_stream_start_message(&mut stream)
            .await
            .unwrap();
        assert_eq!(start_msg, record_type);

        for sensor in sensors {
            let send_time = next_timestamp();
            let key = NetworkKey::new(sensor, record_type);
            let payload = payload_fn();

            notify_direct_stream(
                &key,
                &payload,
                send_time,
                sensor,
                &*stream_direct_channels.read().await,
            )
            .unwrap();

            let recv_data = receive_semi_supervised_data(&mut stream).await.unwrap();
            let (recv_timestamp, recv_sensor, recv_payload) =
                decode_semi_supervised_frame(&recv_data);
            assert_eq!(recv_timestamp, send_time, "timestamp mismatch");
            assert_eq!(recv_sensor, *sensor, "sensor mismatch");
            assert_eq!(recv_payload, payload, "payload mismatch");
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn assert_time_series_generator_stream(
        publish: &mut TestClient,
        record_type: RequestStreamRecord,
        request: &RequestTimeSeriesGeneratorStream,
        stream_direct_channels: &StreamDirectChannels,
        sensor: &str,
        policy_id: u32,
        db_timestamp: i64,
        db_payload: Vec<u8>,
        direct_timestamp: i64,
        direct_payload: Vec<u8>,
    ) {
        send_stream_request(
            &mut publish.send,
            StreamRequestPayload::TimeSeriesGenerator {
                record_type,
                request: request.clone(),
            },
        )
        .await
        .unwrap();

        let mut stream = publish.conn.accept_uni().await.unwrap();
        let start_msg = receive_time_series_generator_stream_start_message(&mut stream)
            .await
            .unwrap();
        assert_eq!(start_msg, generator_stream_start(policy_id));

        assert_eq!(
            receive_time_series_generator_data(&mut stream)
                .await
                .unwrap(),
            TimeSeriesGeneratorData::Event {
                record: db_payload,
                timestamp: db_timestamp,
            },
        );
        assert_eq!(
            receive_time_series_generator_data(&mut stream)
                .await
                .unwrap(),
            TimeSeriesGeneratorData::ReplayEnd {
                timestamp: request.start,
            },
        );

        let key = NetworkKey::new(sensor, record_type);
        notify_direct_stream(
            &key,
            &direct_payload,
            direct_timestamp,
            sensor,
            &*stream_direct_channels.read().await,
        )
        .unwrap();

        assert_eq!(
            receive_time_series_generator_data(&mut stream)
                .await
                .unwrap(),
            TimeSeriesGeneratorData::Event {
                record: direct_payload,
                timestamp: direct_timestamp,
            },
        );
    }

    pub(super) fn insert_stream_from_store<T, StoreFn>(
        db: &Database,
        sensor: &str,
        timestamp: i64,
        store_fn: StoreFn,
        insert_fn: fn(&RawEventStore<T>, &str, i64) -> Vec<u8>,
    ) -> Vec<u8>
    where
        StoreFn: Fn(&Database) -> RawEventStore<T>,
    {
        insert_fn(&store_fn(db), sensor, timestamp)
    }

    pub(super) fn insert_conn_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.conn_store().unwrap(),
            insert_conn_raw_event,
        )
    }

    pub(super) fn insert_dns_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.dns_store().unwrap(),
            insert_dns_raw_event,
        )
    }

    pub(super) fn insert_malformed_dns_stream(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.malformed_dns_store().unwrap(),
            insert_malformed_dns_raw_event,
        )
    }

    pub(super) fn insert_rdp_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.rdp_store().unwrap(),
            insert_rdp_raw_event,
        )
    }

    pub(super) fn insert_http_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.http_store().unwrap(),
            insert_http_raw_event,
        )
    }

    pub(super) fn insert_smtp_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.smtp_store().unwrap(),
            insert_smtp_raw_event,
        )
    }

    pub(super) fn insert_ntlm_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.ntlm_store().unwrap(),
            insert_ntlm_raw_event,
        )
    }

    pub(super) fn insert_kerberos_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.kerberos_store().unwrap(),
            insert_kerberos_raw_event,
        )
    }

    pub(super) fn insert_ssh_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.ssh_store().unwrap(),
            insert_ssh_raw_event,
        )
    }

    pub(super) fn insert_dce_rpc_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.dce_rpc_store().unwrap(),
            insert_dce_rpc_raw_event,
        )
    }

    pub(super) fn insert_ftp_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.ftp_store().unwrap(),
            insert_ftp_raw_event,
        )
    }

    pub(super) fn insert_mqtt_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.mqtt_store().unwrap(),
            insert_mqtt_raw_event,
        )
    }

    pub(super) fn insert_ldap_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.ldap_store().unwrap(),
            insert_ldap_raw_event,
        )
    }

    pub(super) fn insert_tls_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.tls_store().unwrap(),
            insert_tls_raw_event,
        )
    }

    pub(super) fn insert_smb_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.smb_store().unwrap(),
            insert_smb_raw_event,
        )
    }

    pub(super) fn insert_nfs_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.nfs_store().unwrap(),
            insert_nfs_raw_event,
        )
    }

    pub(super) fn insert_bootp_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.bootp_store().unwrap(),
            insert_bootp_raw_event,
        )
    }

    pub(super) fn insert_dhcp_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.dhcp_store().unwrap(),
            insert_dhcp_raw_event,
        )
    }

    pub(super) fn insert_arp_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.arp_store().unwrap(),
            insert_arp_raw_event,
        )
    }

    pub(super) fn insert_tcp_syn_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.tcp_syn_store().unwrap(),
            insert_tcp_syn_raw_event,
        )
    }
    pub(super) fn insert_mdns_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.mdns_store().unwrap(),
            insert_mdns_raw_event,
        )
    }

    pub(super) fn insert_nbns_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.nbns_store().unwrap(),
            insert_nbns_raw_event,
        )
    }

    pub(super) fn insert_ssdp_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.ssdp_store().unwrap(),
            insert_ssdp_raw_event,
        )
    }

    pub(super) fn insert_ndp_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.ndp_store().unwrap(),
            insert_ndp_raw_event,
        )
    }
    pub(super) fn insert_llmnr_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.llmnr_store().unwrap(),
            insert_llmnr_raw_event,
        )
    }

    pub(super) fn insert_dhcpv6_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.dhcpv6_store().unwrap(),
            insert_dhcpv6_raw_event,
        )
    }

    pub(super) fn insert_icmp_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.icmp_store().unwrap(),
            insert_icmp_raw_event,
        )
    }

    pub(super) fn insert_radius_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.radius_store().unwrap(),
            insert_radius_raw_event,
        )
    }

    pub(super) fn insert_netflow5_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.netflow5_store().unwrap(),
            insert_netflow5_raw_event,
        )
    }

    pub(super) fn insert_netflow9_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.netflow9_store().unwrap(),
            insert_netflow9_raw_event,
        )
    }

    pub(super) fn insert_process_create_stream(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.process_create_store().unwrap(),
            insert_process_create_raw_event,
        )
    }

    pub(super) fn insert_file_create_time_stream(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.file_create_time_store().unwrap(),
            insert_file_create_time_raw_event,
        )
    }

    pub(super) fn insert_network_connect_stream(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.network_connect_store().unwrap(),
            insert_network_connect_raw_event,
        )
    }

    pub(super) fn insert_process_terminate_stream(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.process_terminate_store().unwrap(),
            insert_process_terminate_raw_event,
        )
    }

    pub(super) fn insert_image_load_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.image_load_store().unwrap(),
            insert_image_load_raw_event,
        )
    }

    pub(super) fn insert_file_create_stream(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.file_create_store().unwrap(),
            insert_file_create_raw_event,
        )
    }

    pub(super) fn insert_registry_value_set_stream(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.registry_value_set_store().unwrap(),
            insert_registry_value_set_raw_event,
        )
    }

    pub(super) fn insert_registry_key_rename_stream(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.registry_key_rename_store().unwrap(),
            insert_registry_key_rename_raw_event,
        )
    }

    pub(super) fn insert_file_create_stream_hash_stream(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.file_create_stream_hash_store().unwrap(),
            insert_file_create_stream_hash_raw_event,
        )
    }

    pub(super) fn insert_pipe_event_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.pipe_event_store().unwrap(),
            insert_pipe_event_raw_event,
        )
    }

    pub(super) fn insert_dns_query_stream(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.dns_query_store().unwrap(),
            insert_dns_query_raw_event,
        )
    }

    pub(super) fn insert_file_delete_stream(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.file_delete_store().unwrap(),
            insert_file_delete_raw_event,
        )
    }

    pub(super) fn insert_process_tamper_stream(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.process_tamper_store().unwrap(),
            insert_process_tamper_raw_event,
        )
    }

    pub(super) fn insert_file_delete_detected_stream(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_stream_from_store(
            db,
            sensor,
            timestamp,
            |db| db.file_delete_detected_store().unwrap(),
            insert_file_delete_detected_raw_event,
        )
    }

    pub(super) fn init_client() -> Endpoint {
        init_client_with_certs(&build_test_certs())
    }

    fn init_client_with_certs(certs: &Certs) -> Endpoint {
        let mut endpoint =
            Endpoint::client("[::]:0".parse().expect("Failed to parse Endpoint addr"))
                .expect("Failed to create endpoint");
        endpoint
            .set_default_client_config(config_client(certs).expect("publish test client config"));
        endpoint
    }

    /// How long a cancelled publish entry task is given to drain and return.
    pub(super) const SERVER_SHUTDOWN_TIMEOUT: StdDuration = StdDuration::from_secs(10);

    /// The drain reporting cadence a test publish server is started with,
    /// standing in for the one a generation resolves from its settings. No
    /// test here waits a round out over a live server, so the value only has
    /// to be non-zero.
    pub(super) const TEST_DRAIN_REPORT_INTERVAL: StdDuration = StdDuration::from_secs(5);

    /// Binds the production publish listener and runs it under a cancellation
    /// token.
    ///
    /// The entry task, its accept loop, its tracker, and its shutdown sequence
    /// are the ones the node runs; the harness only supplies the token that
    /// ends them.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn spawn_server(
        addr: SocketAddr,
        db: Database,
        pcap_sensors: PcapSensors,
        stream_direct_channels: StreamDirectChannels,
        ingest_sensors: IngestSensors,
        peers: Peers,
        peer_idents: PeerIdents,
        certs: &Arc<Certs>,
    ) -> (SocketAddr, ServerHandle) {
        let server = Server::new(addr, certs);
        let tls_watch = build_test_tls_watch(certs);
        let bound = server.bind().expect("bind publish test server");
        let local_addr = bound.local_addr();
        let token = CancellationToken::new();
        let handle = tokio::spawn(bound.run(
            db,
            pcap_sensors,
            stream_direct_channels,
            ingest_sensors,
            peers,
            peer_idents,
            tls_watch,
            token.clone(),
            TEST_DRAIN_REPORT_INTERVAL,
        ));

        (local_addr, ServerHandle { token, handle })
    }

    pub(super) fn default_time_range() -> (i64, i64) {
        (DEFAULT_RANGE_START_NANOS, DEFAULT_RANGE_END_NANOS)
    }

    pub(super) fn build_range_request(sensor: &str, kind: &str) -> RequestRange {
        let (start, end) = default_time_range();
        RequestRange {
            sensor: sensor.to_string(),
            kind: kind.to_string(),
            start,
            end,
            count: 5,
        }
    }

    pub(super) fn gen_network_event_key(
        sensor: &str,
        kind: Option<&str>,
        timestamp: i64,
    ) -> Vec<u8> {
        let mut key = Vec::new();
        key.extend_from_slice(sensor.as_bytes());
        key.push(0);
        if let Some(kind) = kind {
            key.extend_from_slice(kind.as_bytes());
            key.push(0);
        }
        key.extend(timestamp.to_be_bytes());
        key
    }

    pub(super) fn gen_conn_raw_event() -> Vec<u8> {
        let conn_body = Conn {
            orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
            orig_port: 46378,
            resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
            resp_port: 80,
            proto: 6,
            conn_state: "sf".to_string(),
            start_time: FIXED_RAW_EVENT_START_TIME_NANOS,
            duration: FIXED_CONN_DURATION_NANOS,
            service: "-".to_string(),
            orig_bytes: 77,
            resp_bytes: 295,
            orig_pkts: 397,
            resp_pkts: 511,
            orig_l2_bytes: 21515,
            resp_l2_bytes: 27889,
            continued: true,
            orig_missed_bytes: u64::MAX,
            resp_missed_bytes: 7,
            origin: capture_origin(),
        };

        bincode::serialize(&conn_body).unwrap()
    }

    pub(super) fn gen_dns_raw_event() -> Vec<u8> {
        let dns_body = Dns {
            orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
            orig_port: 46378,
            resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
            resp_port: 80,
            proto: 17,
            start_time: FIXED_RAW_EVENT_START_TIME_NANOS,
            duration: 1_000_000_000,
            orig_pkts: 1,
            resp_pkts: 1,
            orig_l2_bytes: 100,
            resp_l2_bytes: 200,
            query: "Hello Server".to_string(),
            trans_id: 1,
            rtt: 1,
            qclass: 0,
            qtype: 0,
            rcode: 0,
            aa_flag: false,
            tc_flag: false,
            rd_flag: false,
            ra_flag: false,
            ad_flag: true,
            cd_flag: true,
            answers: vec![giganto_client::ingest::network::DnsResourceRecord {
                name: "example.com".to_string(),
                rtype: 1,
                class: 1,
                ttl: 3600,
                data: giganto_client::ingest::network::DnsRecordData::Address(
                    "1.1.1.1".parse().unwrap(),
                ),
            }],
            authorities: vec![],
            additionals: vec![],
            edns: None,
            origin: capture_origin(),
        };

        bincode::serialize(&dns_body).unwrap()
    }

    pub(super) fn gen_malformed_dns_raw_event() -> Vec<u8> {
        let malformed_dns_body = MalformedDns {
            orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
            orig_port: 46378,
            resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
            resp_port: 80,
            proto: 17,
            start_time: FIXED_RAW_EVENT_START_TIME_NANOS,
            duration: 1,
            orig_pkts: 1,
            resp_pkts: 2,
            orig_l2_bytes: 32,
            resp_l2_bytes: 64,
            trans_id: 1,
            flags: 42,
            question_count: 1,
            answer_count: 2,
            authority_count: 3,
            additional_count: 4,
            query_count: 5,
            resp_count: 6,
            query_bytes: 32,
            resp_bytes: 64,
            query_body: vec![b"malformed query".to_vec()],
            resp_body: vec![b"malformed response".to_vec()],
            origin: capture_origin(),
        };

        bincode::serialize(&malformed_dns_body).unwrap()
    }

    pub(super) fn gen_rdp_raw_event() -> Vec<u8> {
        let rdp_body = Rdp {
            orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
            orig_port: 46378,
            resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
            resp_port: 80,
            proto: 17,
            start_time: FIXED_RAW_EVENT_START_TIME_NANOS,
            duration: 1_000_000_000,
            orig_pkts: 1,
            resp_pkts: 1,
            orig_l2_bytes: 100,
            resp_l2_bytes: 200,
            cookie: "rdp_test".to_string(),
            origin: capture_origin(),
        };

        bincode::serialize(&rdp_body).unwrap()
    }

    pub(super) fn gen_http_raw_event() -> Vec<u8> {
        let http_body = Http {
            orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
            orig_port: 46378,
            resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
            resp_port: 80,
            proto: 17,
            start_time: FIXED_RAW_EVENT_START_TIME_NANOS,
            duration: 1_000_000_000,
            orig_pkts: 1,
            resp_pkts: 1,
            orig_l2_bytes: 100,
            resp_l2_bytes: 200,
            method: "POST".to_string(),
            host: "cluml".to_string(),
            uri: "/cluml.gif".to_string(),
            referer: "cluml.com".to_string(),
            version: String::new(),
            user_agent: "giganto".to_string(),
            request_len: 0,
            response_len: 0,
            status_code: 200,
            status_msg: String::new(),
            username: String::new(),
            password: String::new(),
            cookie: String::new(),
            content_encoding: String::new(),
            content_type: String::new(),
            cache_control: String::new(),
            filenames: Vec::new(),
            mime_types: Vec::new(),
            body: Vec::new(),
            state: String::new(),
            request_header_names: vec![
                "Host".to_string(),
                "Accept".to_string(),
                "X-Forwarded-For".to_string(),
                "X-Forwarded-For".to_string(),
            ],
            accept: "text/html".to_string(),
            connection: "keep-alive".to_string(),
            accept_encoding: "gzip, deflate".to_string(),
            accept_language: "en-US,en;q=0.9".to_string(),
            pragma: "no-cache".to_string(),
            file_sha256: vec![String::new(), "ab".repeat(32)],
            omitted_files: 0,
            origin: capture_origin(),
        };

        bincode::serialize(&http_body).unwrap()
    }

    pub(super) fn gen_smtp_raw_event() -> Vec<u8> {
        let smtp_body = Smtp {
            orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
            orig_port: 46378,
            resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
            resp_port: 80,
            proto: 17,
            start_time: FIXED_RAW_EVENT_START_TIME_NANOS,
            duration: 1_000_000_000,
            orig_pkts: 1,
            resp_pkts: 1,
            orig_l2_bytes: 100,
            resp_l2_bytes: 200,
            mailfrom: "google".to_string(),
            date: "2022-11-28".to_string(),
            from: "safe2@cluml.com".to_string(),
            to: "safe1@cluml.com".to_string(),
            subject: "hello giganto".to_string(),
            agent: "giganto".to_string(),
            state: String::new(),
            message_sha256: "ab".repeat(32),
            origin: capture_origin(),
        };

        bincode::serialize(&smtp_body).unwrap()
    }

    pub(super) fn gen_ntlm_raw_event() -> Vec<u8> {
        let ntlm_body = Ntlm {
            orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
            orig_port: 46378,
            resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
            resp_port: 80,
            proto: 17,
            start_time: FIXED_RAW_EVENT_START_TIME_NANOS,
            duration: 1_000_000_000,
            orig_pkts: 1,
            resp_pkts: 1,
            orig_l2_bytes: 100,
            resp_l2_bytes: 200,
            username: "bly".to_string(),
            hostname: "host".to_string(),
            domainname: "domain".to_string(),
            success: "tf".to_string(),
            protocol: "protocol".to_string(),
            origin: capture_origin(),
        };

        bincode::serialize(&ntlm_body).unwrap()
    }

    pub(super) fn gen_kerberos_raw_event() -> Vec<u8> {
        let kerberos_body = Kerberos {
            orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
            orig_port: 46378,
            resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
            resp_port: 80,
            proto: 17,
            start_time: FIXED_RAW_EVENT_START_TIME_NANOS,
            duration: 1_000_000_000,
            orig_pkts: 1,
            resp_pkts: 1,
            orig_l2_bytes: 100,
            resp_l2_bytes: 200,
            client_time: 1,
            server_time: 1,
            error_code: 1,
            client_realm: "client_realm".to_string(),
            cname_type: 1,
            cname: vec!["client_name".to_string()],
            realm: "realm".to_string(),
            sname_type: 1,
            sname: vec!["service_name".to_string()],
            msg_type: 13,
            preauth: 0,
            req_etypes: vec![],
            enc_part_etype: Some(18),
            ticket_etype: Some(-128),
            origin: capture_origin(),
        };

        bincode::serialize(&kerberos_body).unwrap()
    }

    pub(super) fn gen_ssh_raw_event() -> Vec<u8> {
        let ssh_body = Ssh {
            orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
            orig_port: 46378,
            resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
            resp_port: 80,
            proto: 17,
            start_time: FIXED_RAW_EVENT_START_TIME_NANOS,
            duration: 1_000_000_000,
            orig_pkts: 1,
            resp_pkts: 1,
            orig_l2_bytes: 100,
            resp_l2_bytes: 200,
            client: "client".to_string(),
            server: "server".to_string(),
            cipher_alg: "cipher_alg".to_string(),
            mac_alg: "mac_alg".to_string(),
            compression_alg: "compression_alg".to_string(),
            kex_alg: "kex_alg".to_string(),
            host_key_alg: "host_key_alg".to_string(),
            hassh_algorithms: "hassh_algorithms".to_string(),
            hassh: "hassh".to_string(),
            hassh_server_algorithms: "hassh_server_algorithms".to_string(),
            hassh_server: "hassh_server".to_string(),
            client_shka: "client_shka".to_string(),
            server_shka: "server_shka".to_string(),
            origin: capture_origin(),
        };

        bincode::serialize(&ssh_body).unwrap()
    }

    pub(super) fn gen_dce_rpc_raw_event() -> Vec<u8> {
        let dce_rpc_body = DceRpc {
            pipe: String::new(),
            session_id: 0,
            fid: [0; 16],
            server_guid: [0; 16],
            orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
            orig_port: 46378,
            resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
            resp_port: 80,
            proto: 17,
            start_time: FIXED_RAW_EVENT_START_TIME_NANOS,
            duration: 1_000_000_000,
            orig_pkts: 1,
            resp_pkts: 1,
            orig_l2_bytes: 100,
            resp_l2_bytes: 200,
            context: vec![DceRpcContext::default()],
            request: vec!["request_op".to_string()],
            omitted_contexts: 0,
            omitted_requests: 0,
            origin: capture_origin(),
        };

        bincode::serialize(&dce_rpc_body).unwrap()
    }

    pub(super) fn gen_log_raw_event() -> Vec<u8> {
        let log_body = Log {
            kind: String::from("Hello"),
            log: base64_engine.decode("aGVsbG8gd29ybGQ=").unwrap(),
        };

        bincode::serialize(&log_body).unwrap()
    }

    pub(super) fn gen_periodic_time_series_raw_event() -> Vec<u8> {
        let periodic_time_series_body: PeriodicTimeSeries = PeriodicTimeSeries {
            id: String::from("policy_one"),
            data: vec![1.1, 2.2, 3.3, 4.4, 5.5, 6.6],
        };

        bincode::serialize(&periodic_time_series_body).unwrap()
    }

    pub(super) fn format_range_data_time(timestamp: i64) -> String {
        jiff::Timestamp::from_nanosecond(i128::from(timestamp)).map_or_else(
            |_| format!("INVALID_TIMESTAMP({timestamp})"),
            |ts| {
                ts.strftime(giganto_client::RFC3339_RANGE_DATA_FORMAT)
                    .to_string()
            },
        )
    }

    pub(super) fn validate_csv_payload_with_sensor<
        T: serde::de::DeserializeOwned + std::fmt::Display,
    >(
        payload: &[u8],
        sensor: &str,
        timestamp: i64,
        ser_body: &[u8],
    ) {
        let record = bincode::deserialize::<T>(ser_body).unwrap();
        let payload_str = std::str::from_utf8(payload).expect("payload must be utf-8");
        let mut parts = payload_str.splitn(3, '\t');
        let ts_part = parts.next().expect("missing timestamp");
        let sensor_part = parts.next().expect("missing sensor");
        let rest = parts.collect::<Vec<_>>().join("\t");

        assert_eq!(
            ts_part,
            format_range_data_time(timestamp),
            "timestamp mismatch"
        );
        assert_eq!(sensor_part, sensor, "sensor mismatch");
        assert_eq!(rest, record.to_string(), "payload mismatch");
    }

    pub(super) fn validate_csv_payload_without_sensor<
        T: serde::de::DeserializeOwned + std::fmt::Display,
    >(
        payload: &[u8],
        _sensor: &str,
        timestamp: i64,
        ser_body: &[u8],
    ) {
        let record = bincode::deserialize::<T>(ser_body).unwrap();
        let payload_str = std::str::from_utf8(payload).expect("payload must be utf-8");
        let mut parts = payload_str.splitn(2, '\t');
        let ts_part = parts.next().expect("missing timestamp");
        let rest = parts.collect::<Vec<_>>().join("\t");

        assert_eq!(
            ts_part,
            format_range_data_time(timestamp),
            "timestamp mismatch"
        );
        assert_eq!(rest, record.to_string(), "payload mismatch");
    }

    pub(super) fn validate_log_payload(
        payload: &[u8],
        _sensor: &str,
        _timestamp: i64,
        ser_body: &[u8],
    ) {
        let record = bincode::deserialize::<Log>(ser_body).unwrap();
        assert_eq!(payload, record.log.as_slice(), "log payload mismatch");
    }

    pub(super) fn gen_ftp_raw_event() -> Vec<u8> {
        let ftp_body = Ftp {
            orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
            orig_port: 46378,
            resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
            resp_port: 80,
            proto: 17,
            start_time: FIXED_RAW_EVENT_START_TIME_NANOS,
            duration: 1_000_000_000,
            orig_pkts: 1,
            resp_pkts: 1,
            orig_l2_bytes: 100,
            resp_l2_bytes: 200,
            user: "cluml".to_string(),
            password: "aice".to_string(),
            commands: vec![FtpCommand {
                command: "command".to_string(),
                reply_code: "500".to_string(),
                reply_msg: "reply_message".to_string(),
                data_passive: false,
                data_orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
                data_resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
                data_resp_port: 80,
                file: "ftp_file".to_string(),
                file_size: 100,
                file_id: "1".to_string(),
                time: i64::MAX,
                file_sha256: "ab".repeat(32),
                user: "user (1), 100%".to_string(),
            }],
            part: 1,
            logins: vec![FtpLogin {
                time: i64::MAX,
                user: "user (1), 100%".to_string(),
                reply_code: "230".to_string(),
            }],
            omitted_logins: u64::MAX,
            origin: capture_origin(),
        };

        bincode::serialize(&ftp_body).unwrap()
    }

    pub(super) fn gen_mqtt_raw_event() -> Vec<u8> {
        let mqtt_body = Mqtt {
            orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
            orig_port: 46378,
            resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
            resp_port: 80,
            proto: 17,
            start_time: FIXED_RAW_EVENT_START_TIME_NANOS,
            duration: 1_000_000_000,
            orig_pkts: 1,
            resp_pkts: 1,
            orig_l2_bytes: 100,
            resp_l2_bytes: 200,
            protocol: "protocol".to_string(),
            version: 1,
            client_id: "1".to_string(),
            connack_reason: 1,
            subscribe: vec!["subscribe".to_string()],
            suback_reason: vec![1],
            omitted_subscriptions: 0,
            origin: capture_origin(),
        };

        bincode::serialize(&mqtt_body).unwrap()
    }

    pub(super) fn gen_ldap_raw_event() -> Vec<u8> {
        let ldap_body = Ldap {
            orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
            orig_port: 46378,
            resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
            resp_port: 80,
            proto: 17,
            start_time: FIXED_RAW_EVENT_START_TIME_NANOS,
            duration: 1_000_000_000,
            orig_pkts: 1,
            resp_pkts: 1,
            orig_l2_bytes: 100,
            resp_l2_bytes: 200,
            message_id: 1,
            version: 1,
            opcode: vec!["opcode".to_string()],
            result: vec!["result".to_string()],
            diagnostic_message: Vec::new(),
            object: Vec::new(),
            argument: Vec::new(),
            times: vec![i64::MAX, 1],
            omitted_operations: 0,
            origin: capture_origin(),
        };

        bincode::serialize(&ldap_body).unwrap()
    }

    pub(super) fn gen_tls_raw_event() -> Vec<u8> {
        let tls_body = Tls {
            orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
            orig_port: 46378,
            resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
            resp_port: 80,
            proto: 17,
            start_time: FIXED_RAW_EVENT_START_TIME_NANOS,
            duration: 1_000_000_000,
            orig_pkts: 1,
            resp_pkts: 1,
            orig_l2_bytes: 100,
            resp_l2_bytes: 200,
            server_name: "server_name".to_string(),
            alpn_protocol: "alpn_protocol".to_string(),
            ja3: "ja3".to_string(),
            version: "version".to_string(),
            client_cipher_suites: vec![771, 769, 770],
            client_extensions: vec![0, 1, 2],
            cipher: 10,
            extensions: vec![0, 1],
            ja3s: "ja3s".to_string(),
            serial: "serial".to_string(),
            subject_country: "sub_country".to_string(),
            subject_org_name: "sub_org".to_string(),
            subject_common_name: "sub_comm".to_string(),
            validity_not_before: 11,
            validity_not_after: 12,
            subject_alt_name: "sub_alt".to_string(),
            issuer_country: "issuer_country".to_string(),
            issuer_org_name: "issuer_org".to_string(),
            issuer_org_unit_name: "issuer_org_unit".to_string(),
            issuer_common_name: "issuer_comm".to_string(),
            last_alert: 13,
            ja4: "t13d1516h2_8daaf6152771_b186095e22b6".to_string(),
            origin: capture_origin(),
        };

        bincode::serialize(&tls_body).unwrap()
    }

    pub(super) fn gen_smb_raw_event() -> Vec<u8> {
        let smb_body = Smb {
            min_write_offset: u64::MAX,
            set_file_size: u64::MAX,
            rename_replaces: false,
            create_options: 0,
            file_attributes: 0,
            server_flags: 0,
            orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
            orig_port: 46378,
            resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
            resp_port: 80,
            proto: 17,
            start_time: FIXED_RAW_EVENT_START_TIME_NANOS,
            duration: 1_000_000_000,
            orig_pkts: 1,
            resp_pkts: 1,
            orig_l2_bytes: 100,
            resp_l2_bytes: 200,
            command: 0,
            path: "something/path".to_string(),
            service: "service".to_string(),
            file_name: "fine_name".to_string(),
            file_size: 10,
            resource_type: 20,
            fid: [0x1e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            create_time: 10_000_000,
            access_time: 20_000_000,
            write_time: 10_000_000,
            change_time: 20_000_000,
            dialect: 0x0311,
            status: u32::MAX,
            session_id: u64::MAX,
            tree_id: u32::MAX,
            user: "user (1), 100%".to_string(),
            domain: "DOMAIN".to_string(),
            desired_access: 0x0012_019f,
            create_disposition: 1,
            create_action: u32::MAX,
            read_bytes: u64::MAX,
            write_bytes: 1,
            new_file_name: "renamed".to_string(),
            deleted: true,
            encrypted: true,
            continued: true,
            previous_session_id: 0,
            server_guid: [0xab; 16],
            origin: capture_origin(),
        };

        bincode::serialize(&smb_body).unwrap()
    }

    pub(super) fn gen_nfs_raw_event() -> Vec<u8> {
        let nfs_body = Nfs {
            orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
            orig_port: 46378,
            resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
            resp_port: 80,
            proto: 17,
            start_time: FIXED_RAW_EVENT_START_TIME_NANOS,
            duration: 1_000_000_000,
            orig_pkts: 1,
            resp_pkts: 1,
            orig_l2_bytes: 100,
            resp_l2_bytes: 200,
            read_files: vec![],
            write_files: vec![],
            part: 1,
            origin: capture_origin(),
        };

        bincode::serialize(&nfs_body).unwrap()
    }

    pub(super) fn gen_bootp_raw_event() -> Vec<u8> {
        let bootp_body = Bootp {
            orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
            orig_port: 46378,
            resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
            resp_port: 80,
            proto: 17,
            start_time: FIXED_RAW_EVENT_START_TIME_NANOS,
            duration: 1_000_000_000,
            orig_pkts: 1,
            resp_pkts: 1,
            orig_l2_bytes: 100,
            resp_l2_bytes: 200,
            op: 0,
            htype: 0,
            hops: 0,
            xid: 0,
            ciaddr: "192.168.4.1".parse::<IpAddr>().unwrap(),
            yiaddr: "192.168.4.2".parse::<IpAddr>().unwrap(),
            siaddr: "192.168.4.3".parse::<IpAddr>().unwrap(),
            giaddr: "192.168.4.4".parse::<IpAddr>().unwrap(),
            chaddr: vec![0, 1, 2],
            sname: "sname".to_string(),
            file: "file".to_string(),
            origin: capture_origin(),
        };

        bincode::serialize(&bootp_body).unwrap()
    }

    pub(super) fn gen_tcp_syn_raw_event() -> Vec<u8> {
        let mut body =
            crate::graphql::network::tests::tcp_syn_body(FIXED_RAW_EVENT_START_TIME_NANOS);
        body.resp_addr = "31.3.245.133".parse().unwrap();
        bincode::serialize(&body).unwrap()
    }
    pub(super) fn gen_mdns_raw_event() -> Vec<u8> {
        let mut body = crate::graphql::network::tests::mdns_body(FIXED_RAW_EVENT_START_TIME_NANOS);
        body.resp_addr = "31.3.245.133".parse().unwrap();
        bincode::serialize(&body).unwrap()
    }

    pub(super) fn gen_nbns_raw_event() -> Vec<u8> {
        let mut body = crate::graphql::network::tests::nbns_body(FIXED_RAW_EVENT_START_TIME_NANOS);
        body.resp_addr = "31.3.245.133".parse().unwrap();
        bincode::serialize(&body).unwrap()
    }

    pub(super) fn gen_ssdp_raw_event() -> Vec<u8> {
        let mut body = crate::graphql::network::tests::ssdp_body(FIXED_RAW_EVENT_START_TIME_NANOS);
        body.resp_addr = "31.3.245.133".parse().unwrap();
        bincode::serialize(&body).unwrap()
    }

    pub(super) fn gen_ndp_raw_event() -> Vec<u8> {
        let mut body =
            crate::graphql::network::tests::ndp::ndp_body(FIXED_RAW_EVENT_START_TIME_NANOS);
        body.orig_addr = "192.168.4.76".parse().unwrap();
        body.resp_addr = "31.3.245.133".parse().unwrap();
        bincode::serialize(&body).unwrap()
    }
    pub(super) fn gen_llmnr_raw_event() -> Vec<u8> {
        let mut body = crate::graphql::network::tests::llmnr_body(FIXED_RAW_EVENT_START_TIME_NANOS);
        body.resp_addr = "31.3.245.133".parse().unwrap();
        bincode::serialize(&body).unwrap()
    }

    pub(super) fn build_tcp_syn_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let body = insert_tcp_syn_raw_event(&db.tcp_syn_store().unwrap(), sensor, timestamp);
        build_expected_response::<TcpSyn>(&body, timestamp, sensor)
    }
    pub(super) fn build_mdns_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let body = insert_mdns_raw_event(&db.mdns_store().unwrap(), sensor, timestamp);
        build_expected_response::<Mdns>(&body, timestamp, sensor)
    }

    pub(super) fn build_nbns_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let body = insert_nbns_raw_event(&db.nbns_store().unwrap(), sensor, timestamp);
        build_expected_response::<Nbns>(&body, timestamp, sensor)
    }

    pub(super) fn build_ssdp_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let body = insert_ssdp_raw_event(&db.ssdp_store().unwrap(), sensor, timestamp);
        build_expected_response::<Ssdp>(&body, timestamp, sensor)
    }

    pub(super) fn build_ndp_range_expected(db: &Database, sensor: &str, timestamp: i64) -> Vec<u8> {
        let body = insert_ndp_raw_event(&db.ndp_store().unwrap(), sensor, timestamp);
        build_expected_response::<Ndp>(&body, timestamp, sensor)
    }
    pub(super) fn build_llmnr_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let body = insert_llmnr_raw_event(&db.llmnr_store().unwrap(), sensor, timestamp);
        build_expected_response::<Llmnr>(&body, timestamp, sensor)
    }

    pub(super) fn gen_dhcpv6_raw_event() -> Vec<u8> {
        let mut body =
            crate::graphql::network::tests::dhcpv6_body(FIXED_RAW_EVENT_START_TIME_NANOS);
        body.orig_addr = "192.168.4.76".parse().unwrap();
        body.resp_addr = "31.3.245.133".parse().unwrap();
        bincode::serialize(&body).unwrap()
    }

    pub(super) fn build_dhcpv6_range_expected(
        db: &Database,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let body = insert_dhcpv6_raw_event(&db.dhcpv6_store().unwrap(), sensor, timestamp);
        build_expected_response::<Dhcpv6>(&body, timestamp, sensor)
    }

    pub(super) fn gen_arp_raw_event() -> Vec<u8> {
        bincode::serialize(&Arp {
            target_ip: "31.3.245.133".parse().unwrap(),
            ..crate::graphql::network::tests::arp_body(FIXED_RAW_EVENT_START_TIME_NANOS)
        })
        .unwrap()
    }

    pub(super) fn gen_dhcp_raw_event() -> Vec<u8> {
        let dhcp_body = Dhcp {
            orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
            orig_port: 46378,
            resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
            resp_port: 80,
            proto: 17,
            start_time: FIXED_RAW_EVENT_START_TIME_NANOS,
            duration: 1_000_000_000,
            orig_pkts: 1,
            resp_pkts: 1,
            orig_l2_bytes: 100,
            resp_l2_bytes: 200,
            msg_type: 0,
            ciaddr: "192.168.4.1".parse::<IpAddr>().unwrap(),
            yiaddr: "192.168.4.2".parse::<IpAddr>().unwrap(),
            siaddr: "192.168.4.3".parse::<IpAddr>().unwrap(),
            giaddr: "192.168.4.4".parse::<IpAddr>().unwrap(),
            subnet_mask: "192.168.4.5".parse::<IpAddr>().unwrap(),
            router: vec![
                "192.168.1.11".parse::<IpAddr>().unwrap(),
                "192.168.1.22".parse::<IpAddr>().unwrap(),
            ],
            domain_name_server: vec![
                "192.168.1.33".parse::<IpAddr>().unwrap(),
                "192.168.1.44".parse::<IpAddr>().unwrap(),
            ],
            req_ip_addr: "192.168.4.6".parse::<IpAddr>().unwrap(),
            lease_time: 1,
            server_id: "192.168.4.7".parse::<IpAddr>().unwrap(),
            param_req_list: vec![0, 1, 2],
            message: "message".to_string(),
            renewal_time: 1,
            rebinding_time: 1,
            class_id: vec![0, 1, 2],
            client_id_type: 1,
            client_id: vec![0, 1, 2],
            options: vec![(53, vec![1]), (12, vec![0x74, 0x65, 0x73, 0x74])],
            xid: 0x8000_0001,
            chaddr: vec![0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e],
            src_mac: Some([0xaa, 0xbb, 0xcc, 0x00, 0x11, 0x22]),
            op: 2,
            htype: 1,
            hops: 3,
            flags: 32768,
            sname: "boot.example".to_string(),
            file: "boot.img".to_string(),
            ip_ttl: Some(64),
            option_codes: vec![53, 57],
            max_msg_size: Some(1500),
            origin: capture_origin(),
        };

        bincode::serialize(&dhcp_body).unwrap()
    }

    pub(super) fn gen_icmp_raw_event() -> Vec<u8> {
        let icmp_body = Icmp {
            orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
            resp_addr: "192.168.4.77".parse::<IpAddr>().unwrap(),
            proto: 1,
            start_time: FIXED_RAW_EVENT_START_TIME_NANOS,
            duration: 1_000_000,
            orig_pkts: 1,
            resp_pkts: 1,
            orig_l2_bytes: 84,
            resp_l2_bytes: 84,
            icmp_type: 8,
            icmp_code: 0,
            id: 12345,
            seq_num: 1,
            data_len: 56,
            payload: vec![0x61, 0x62, 0x63, 0x64],
            origin: capture_origin(),
        };

        bincode::serialize(&icmp_body).unwrap()
    }

    pub(super) fn gen_radius_raw_event() -> Vec<u8> {
        let radius_body = Radius {
            orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
            orig_port: 1812,
            resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
            resp_port: 1813,
            proto: 17,
            start_time: FIXED_RAW_EVENT_START_TIME_NANOS,
            duration: 2_000_000_000,
            orig_pkts: 1,
            resp_pkts: 1,
            orig_l2_bytes: 100,
            resp_l2_bytes: 200,
            id: 123,
            code: 1,
            resp_code: 2,
            auth: "00112233445566778899aabbccddeeff".to_string(),
            resp_auth: "ffeeddccbbaa99887766554433221100".to_string(),
            user_name: "test_user".to_string().into_bytes(),
            user_passwd: "test_password".to_string().into_bytes(),
            chap_passwd: vec![2u8; 16],
            nas_ip: "192.168.1.1".parse::<IpAddr>().unwrap(),
            nas_port: 12345,
            state: vec![3u8; 8],
            nas_id: "test_nas".to_string().into_bytes(),
            nas_port_type: 15,
            message: "test_message".to_string(),
            acct_status_type: 3,
            framed_ip: "10.0.0.9".parse().unwrap(),
            calling_station_id: vec![0, 31, 255],
            called_station_id: vec![0, 30, 254],
            nas_port_id: vec![87, 128],
            acct_session_id: vec![44, 129],
            acct_session_time: Some(u32::MAX),
            acct_terminate_cause: Some(1),
            framed_ipv6_addrs: vec!["2001:db8::1".parse().unwrap()],
            framed_ipv6_prefixes: vec![("2001:db8::".parse().unwrap(), 64)],
            framed_interface_id: Some([0, 1, 2, 3, 4, 5, 6, 0xff]),
            origin: capture_origin(),
        };

        bincode::serialize(&radius_body).unwrap()
    }

    pub(super) fn insert_network_raw_event<T>(
        store: &RawEventStore<T>,
        sensor: &str,
        timestamp: i64,
        gen_fn: fn() -> Vec<u8>,
    ) -> Vec<u8> {
        let key = gen_network_event_key(sensor, None, timestamp);
        let ser_body = gen_fn();
        store.append(&key, &ser_body).unwrap();
        ser_body
    }

    pub(super) fn insert_conn_raw_event(
        store: &RawEventStore<Conn>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_network_raw_event(store, sensor, timestamp, gen_conn_raw_event)
    }

    pub(super) fn insert_dns_raw_event(
        store: &RawEventStore<Dns>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_network_raw_event(store, sensor, timestamp, gen_dns_raw_event)
    }

    pub(super) fn insert_malformed_dns_raw_event(
        store: &RawEventStore<MalformedDns>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_network_raw_event(store, sensor, timestamp, gen_malformed_dns_raw_event)
    }

    pub(super) fn insert_rdp_raw_event(
        store: &RawEventStore<Rdp>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_network_raw_event(store, sensor, timestamp, gen_rdp_raw_event)
    }

    pub(super) fn insert_http_raw_event(
        store: &RawEventStore<Http>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_network_raw_event(store, sensor, timestamp, gen_http_raw_event)
    }

    pub(super) fn insert_smtp_raw_event(
        store: &RawEventStore<Smtp>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_network_raw_event(store, sensor, timestamp, gen_smtp_raw_event)
    }

    pub(super) fn insert_ntlm_raw_event(
        store: &RawEventStore<Ntlm>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_network_raw_event(store, sensor, timestamp, gen_ntlm_raw_event)
    }

    pub(super) fn insert_kerberos_raw_event(
        store: &RawEventStore<Kerberos>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_network_raw_event(store, sensor, timestamp, gen_kerberos_raw_event)
    }

    pub(super) fn insert_ssh_raw_event(
        store: &RawEventStore<Ssh>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_network_raw_event(store, sensor, timestamp, gen_ssh_raw_event)
    }

    pub(super) fn insert_dce_rpc_raw_event(
        store: &RawEventStore<DceRpc>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_network_raw_event(store, sensor, timestamp, gen_dce_rpc_raw_event)
    }

    pub(super) fn insert_ftp_raw_event(
        store: &RawEventStore<Ftp>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_network_raw_event(store, sensor, timestamp, gen_ftp_raw_event)
    }

    pub(super) fn insert_mqtt_raw_event(
        store: &RawEventStore<Mqtt>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_network_raw_event(store, sensor, timestamp, gen_mqtt_raw_event)
    }

    pub(super) fn insert_ldap_raw_event(
        store: &RawEventStore<Ldap>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_network_raw_event(store, sensor, timestamp, gen_ldap_raw_event)
    }

    pub(super) fn insert_tls_raw_event(
        store: &RawEventStore<Tls>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_network_raw_event(store, sensor, timestamp, gen_tls_raw_event)
    }

    pub(super) fn insert_smb_raw_event(
        store: &RawEventStore<Smb>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_network_raw_event(store, sensor, timestamp, gen_smb_raw_event)
    }

    pub(super) fn insert_nfs_raw_event(
        store: &RawEventStore<Nfs>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_network_raw_event(store, sensor, timestamp, gen_nfs_raw_event)
    }

    pub(super) fn insert_bootp_raw_event(
        store: &RawEventStore<Bootp>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_network_raw_event(store, sensor, timestamp, gen_bootp_raw_event)
    }

    pub(super) fn insert_dhcp_raw_event(
        store: &RawEventStore<Dhcp>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_network_raw_event(store, sensor, timestamp, gen_dhcp_raw_event)
    }

    pub(super) fn insert_arp_raw_event(
        store: &RawEventStore<Arp>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_network_raw_event(store, sensor, timestamp, gen_arp_raw_event)
    }

    pub(super) fn insert_tcp_syn_raw_event(
        store: &RawEventStore<TcpSyn>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_network_raw_event(store, sensor, timestamp, gen_tcp_syn_raw_event)
    }
    pub(super) fn insert_mdns_raw_event(
        store: &RawEventStore<Mdns>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_network_raw_event(store, sensor, timestamp, gen_mdns_raw_event)
    }

    pub(super) fn insert_nbns_raw_event(
        store: &RawEventStore<Nbns>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_network_raw_event(store, sensor, timestamp, gen_nbns_raw_event)
    }

    pub(super) fn insert_ssdp_raw_event(
        store: &RawEventStore<Ssdp>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_network_raw_event(store, sensor, timestamp, gen_ssdp_raw_event)
    }

    pub(super) fn insert_ndp_raw_event(
        store: &RawEventStore<Ndp>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_network_raw_event(store, sensor, timestamp, gen_ndp_raw_event)
    }
    pub(super) fn insert_llmnr_raw_event(
        store: &RawEventStore<Llmnr>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_network_raw_event(store, sensor, timestamp, gen_llmnr_raw_event)
    }

    pub(super) fn insert_dhcpv6_raw_event(
        store: &RawEventStore<Dhcpv6>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_network_raw_event(store, sensor, timestamp, gen_dhcpv6_raw_event)
    }

    pub(super) fn insert_icmp_raw_event(
        store: &RawEventStore<Icmp>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_network_raw_event(store, sensor, timestamp, gen_icmp_raw_event)
    }

    pub(super) fn insert_radius_raw_event(
        store: &RawEventStore<Radius>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        insert_network_raw_event(store, sensor, timestamp, gen_radius_raw_event)
    }

    pub(super) fn insert_log_raw_event(
        store: &RawEventStore<Log>,
        sensor: &str,
        kind: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let key = gen_network_event_key(sensor, Some(kind), timestamp);
        let ser_log_body = gen_log_raw_event();
        store.append(&key, &ser_log_body).unwrap();
        ser_log_body
    }

    pub(super) fn insert_periodic_time_series_raw_event(
        store: &RawEventStore<PeriodicTimeSeries>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let key = gen_network_event_key(sensor, None, timestamp);
        let ser_periodic_time_series_body = gen_periodic_time_series_raw_event();
        store.append(&key, &ser_periodic_time_series_body).unwrap();
        ser_periodic_time_series_body
    }

    pub(super) fn gen_process_create_raw_event() -> Vec<u8> {
        let body = ProcessCreate {
            agent_name: "agent".to_string(),
            process_guid: "guid".to_string(),
            process_id: 123,
            image: "image".to_string(),
            file_version: "1.0".to_string(),
            description: "desc".to_string(),
            product: "product".to_string(),
            company: "company".to_string(),
            original_file_name: "orig".to_string(),
            command_line: "cmd".to_string(),
            current_directory: "dir".to_string(),
            user: "user".to_string(),
            logon_guid: "logon".to_string(),
            logon_id: 1,
            terminal_session_id: 1,
            integrity_level: "high".to_string(),
            hashes: vec!["hash".to_string()],
            parent_process_guid: "pguid".to_string(),
            parent_process_id: 1,
            parent_image: "pimage".to_string(),
            parent_command_line: "pcmd".to_string(),
            agent_id: "agent_id".to_string(),
            parent_user: "puser".to_string(),
            endpoint: None,
            logon_id_full: None,
        };
        bincode::serialize(&body).unwrap()
    }

    pub(super) fn insert_process_create_raw_event(
        store: &RawEventStore<ProcessCreate>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let key = gen_network_event_key(sensor, None, timestamp);
        let ser_body = gen_process_create_raw_event();
        store.append(&key, &ser_body).unwrap();
        ser_body
    }

    pub(super) fn gen_file_create_time_raw_event() -> Vec<u8> {
        let body = FileCreationTimeChanged {
            agent_name: "agent".to_string(),
            process_guid: "guid".to_string(),
            process_id: 123,
            image: "image".to_string(),
            target_filename: "target".to_string(),
            creation_utc_time: 1000,
            previous_creation_utc_time: 900,
            agent_id: "agent_id".to_string(),
            user: "user".to_string(),
            endpoint: None,
        };
        bincode::serialize(&body).unwrap()
    }

    pub(super) fn insert_file_create_time_raw_event(
        store: &RawEventStore<FileCreationTimeChanged>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let key = gen_network_event_key(sensor, None, timestamp);
        let ser_body = gen_file_create_time_raw_event();
        store.append(&key, &ser_body).unwrap();
        ser_body
    }

    pub(super) fn gen_network_connect_raw_event() -> Vec<u8> {
        let body = NetworkConnection {
            agent_name: "agent".to_string(),
            process_guid: "guid".to_string(),
            process_id: 123,
            image: "image".to_string(),
            user: "user".to_string(),
            protocol: "tcp".to_string(),
            initiated: true,
            source_is_ipv6: false,
            source_ip: "192.168.1.1".parse::<IpAddr>().unwrap(),
            source_hostname: "src".to_string(),
            source_port: 1234,
            source_port_name: "port".to_string(),
            destination_is_ipv6: false,
            destination_ip: "1.1.1.1".parse::<IpAddr>().unwrap(),
            destination_hostname: "dst".to_string(),
            destination_port: 80,
            destination_port_name: "http".to_string(),
            agent_id: "agent_id".to_string(),
            endpoint: None,
        };
        bincode::serialize(&body).unwrap()
    }

    pub(super) fn insert_network_connect_raw_event(
        store: &RawEventStore<NetworkConnection>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let key = gen_network_event_key(sensor, None, timestamp);
        let ser_body = gen_network_connect_raw_event();
        store.append(&key, &ser_body).unwrap();
        ser_body
    }

    pub(super) fn gen_process_terminate_raw_event() -> Vec<u8> {
        let body = ProcessTerminated {
            agent_name: "agent".to_string(),
            process_guid: "guid".to_string(),
            process_id: 123,
            image: "image".to_string(),
            user: "user".to_string(),
            agent_id: "agent_id".to_string(),
            endpoint: None,
        };
        bincode::serialize(&body).unwrap()
    }

    pub(super) fn insert_process_terminate_raw_event(
        store: &RawEventStore<ProcessTerminated>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let key = gen_network_event_key(sensor, None, timestamp);
        let ser_body = gen_process_terminate_raw_event();
        store.append(&key, &ser_body).unwrap();
        ser_body
    }

    pub(super) fn gen_image_load_raw_event() -> Vec<u8> {
        let body = ImageLoaded {
            agent_name: "agent".to_string(),
            process_guid: "guid".to_string(),
            process_id: 123,
            image: "image".to_string(),
            image_loaded: "loaded".to_string(),
            file_version: "1.0".to_string(),
            description: "desc".to_string(),
            product: "product".to_string(),
            company: "company".to_string(),
            original_file_name: "orig".to_string(),
            hashes: vec!["hash".to_string()],
            signed: true,
            signature: "sig".to_string(),
            signature_status: "status".to_string(),
            user: "user".to_string(),
            agent_id: "agent_id".to_string(),
            endpoint: None,
        };
        bincode::serialize(&body).unwrap()
    }

    pub(super) fn insert_image_load_raw_event(
        store: &RawEventStore<ImageLoaded>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let key = gen_network_event_key(sensor, None, timestamp);
        let ser_body = gen_image_load_raw_event();
        store.append(&key, &ser_body).unwrap();
        ser_body
    }

    pub(super) fn gen_file_create_raw_event() -> Vec<u8> {
        let body = FileCreate {
            agent_name: "agent".to_string(),
            process_guid: "guid".to_string(),
            process_id: 123,
            image: "image".to_string(),
            target_filename: "target".to_string(),
            creation_utc_time: 1000,
            agent_id: "agent_id".to_string(),
            user: "user".to_string(),
            endpoint: None,
        };
        bincode::serialize(&body).unwrap()
    }

    /// Serializes a `FileCreate` record carrying an endpoint header.
    pub(super) fn gen_file_create_raw_event_with_endpoint() -> Vec<u8> {
        bincode::serialize(&endpoint_fixtures::file_create(Some(
            endpoint_fixtures::full_header(),
        )))
        .unwrap()
    }

    /// Serializes a `FileDelete` record carrying an endpoint header.
    pub(super) fn gen_file_delete_raw_event_with_endpoint() -> Vec<u8> {
        bincode::serialize(&endpoint_fixtures::file_delete(Some(
            endpoint_fixtures::full_header(),
        )))
        .unwrap()
    }

    pub(super) fn insert_file_create_raw_event(
        store: &RawEventStore<FileCreate>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let key = gen_network_event_key(sensor, None, timestamp);
        let ser_body = gen_file_create_raw_event();
        store.append(&key, &ser_body).unwrap();
        ser_body
    }

    pub(super) fn gen_registry_value_set_raw_event() -> Vec<u8> {
        let body = RegistryValueSet {
            agent_name: "agent".to_string(),
            process_guid: "guid".to_string(),
            process_id: 123,
            image: "image".to_string(),
            target_object: "target".to_string(),
            details: "details".to_string(),
            event_type: "type".to_string(),
            user: "user".to_string(),
            agent_id: "agent_id".to_string(),
            endpoint: None,
        };
        bincode::serialize(&body).unwrap()
    }

    pub(super) fn insert_registry_value_set_raw_event(
        store: &RawEventStore<RegistryValueSet>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let key = gen_network_event_key(sensor, None, timestamp);
        let ser_body = gen_registry_value_set_raw_event();
        store.append(&key, &ser_body).unwrap();
        ser_body
    }

    pub(super) fn gen_registry_key_rename_raw_event() -> Vec<u8> {
        let body = RegistryKeyValueRename {
            agent_name: "agent".to_string(),
            process_guid: "guid".to_string(),
            process_id: 123,
            image: "image".to_string(),
            target_object: "target".to_string(),
            new_name: "new".to_string(),
            event_type: "type".to_string(),
            user: "user".to_string(),
            agent_id: "agent_id".to_string(),
            endpoint: None,
        };
        bincode::serialize(&body).unwrap()
    }

    pub(super) fn insert_registry_key_rename_raw_event(
        store: &RawEventStore<RegistryKeyValueRename>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let key = gen_network_event_key(sensor, None, timestamp);
        let ser_body = gen_registry_key_rename_raw_event();
        store.append(&key, &ser_body).unwrap();
        ser_body
    }

    pub(super) fn gen_file_create_stream_hash_raw_event() -> Vec<u8> {
        let body = FileCreateStreamHash {
            agent_name: "agent".to_string(),
            process_guid: "guid".to_string(),
            process_id: 123,
            image: "image".to_string(),
            target_filename: "target".to_string(),
            creation_utc_time: 1000,
            hash: vec!["hash".to_string()],
            contents: "contents".to_string(),
            user: "user".to_string(),
            agent_id: "agent_id".to_string(),
            endpoint: None,
        };
        bincode::serialize(&body).unwrap()
    }

    pub(super) fn insert_file_create_stream_hash_raw_event(
        store: &RawEventStore<FileCreateStreamHash>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let key = gen_network_event_key(sensor, None, timestamp);
        let ser_body = gen_file_create_stream_hash_raw_event();
        store.append(&key, &ser_body).unwrap();
        ser_body
    }

    pub(super) fn gen_pipe_event_raw_event() -> Vec<u8> {
        let body = PipeEvent {
            agent_name: "agent".to_string(),
            process_guid: "guid".to_string(),
            process_id: 123,
            pipe_name: "pipe".to_string(),
            image: "image".to_string(),
            event_type: "type".to_string(),
            user: "user".to_string(),
            agent_id: "agent_id".to_string(),
            endpoint: None,
        };
        bincode::serialize(&body).unwrap()
    }

    pub(super) fn insert_pipe_event_raw_event(
        store: &RawEventStore<PipeEvent>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let key = gen_network_event_key(sensor, None, timestamp);
        let ser_body = gen_pipe_event_raw_event();
        store.append(&key, &ser_body).unwrap();
        ser_body
    }

    pub(super) fn gen_dns_query_raw_event() -> Vec<u8> {
        let body = DnsEvent {
            agent_name: "agent".to_string(),
            process_guid: "guid".to_string(),
            process_id: 123,
            query_name: "query".to_string(),
            query_status: 0,
            query_results: vec!["result".to_string()],
            image: "image".to_string(),
            user: "user".to_string(),
            agent_id: "agent_id".to_string(),
            endpoint: None,
        };
        bincode::serialize(&body).unwrap()
    }

    pub(super) fn insert_dns_query_raw_event(
        store: &RawEventStore<DnsEvent>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let key = gen_network_event_key(sensor, None, timestamp);
        let ser_body = gen_dns_query_raw_event();
        store.append(&key, &ser_body).unwrap();
        ser_body
    }

    pub(super) fn gen_file_delete_raw_event() -> Vec<u8> {
        let body = FileDelete {
            agent_name: "agent".to_string(),
            process_guid: "guid".to_string(),
            process_id: 123,
            image: "image".to_string(),
            target_filename: "target".to_string(),
            agent_id: "agent_id".to_string(),
            hashes: vec!["hash".to_string()],
            is_executable: true,
            archived: true,
            user: "user".to_string(),
            endpoint: None,
        };
        bincode::serialize(&body).unwrap()
    }

    pub(super) fn insert_file_delete_raw_event(
        store: &RawEventStore<FileDelete>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let key = gen_network_event_key(sensor, None, timestamp);
        let ser_body = gen_file_delete_raw_event();
        store.append(&key, &ser_body).unwrap();
        ser_body
    }

    pub(super) fn gen_process_tamper_raw_event() -> Vec<u8> {
        let body = ProcessTampering {
            agent_name: "agent".to_string(),
            process_guid: "guid".to_string(),
            process_id: 123,
            image: "image".to_string(),
            tamper_type: "type".to_string(),
            user: "user".to_string(),
            agent_id: "agent_id".to_string(),
            endpoint: None,
        };
        bincode::serialize(&body).unwrap()
    }

    pub(super) fn insert_process_tamper_raw_event(
        store: &RawEventStore<ProcessTampering>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let key = gen_network_event_key(sensor, None, timestamp);
        let ser_body = gen_process_tamper_raw_event();
        store.append(&key, &ser_body).unwrap();
        ser_body
    }

    pub(super) fn gen_file_delete_detected_raw_event() -> Vec<u8> {
        let body = FileDeleteDetected {
            agent_name: "agent".to_string(),
            process_guid: "guid".to_string(),
            process_id: 123,
            image: "image".to_string(),
            target_filename: "target".to_string(),
            hashes: vec!["hash".to_string()],
            is_executable: true,
            user: "user".to_string(),
            agent_id: "agent_id".to_string(),
            endpoint: None,
        };
        bincode::serialize(&body).unwrap()
    }

    pub(super) fn insert_file_delete_detected_raw_event(
        store: &RawEventStore<FileDeleteDetected>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let key = gen_network_event_key(sensor, None, timestamp);
        let ser_body = gen_file_delete_detected_raw_event();
        store.append(&key, &ser_body).unwrap();
        ser_body
    }

    pub(super) fn gen_netflow5_raw_event() -> Vec<u8> {
        let body = Netflow5 {
            src_addr: "192.168.1.1".parse::<IpAddr>().unwrap(),
            dst_addr: "192.168.1.2".parse::<IpAddr>().unwrap(),
            next_hop: "10.0.0.1".parse::<IpAddr>().unwrap(),
            input: 1,
            output: 2,
            d_pkts: 10,
            d_octets: 1000,
            first: 100,
            last: 200,
            src_port: 1234,
            dst_port: 80,
            tcp_flags: 0,
            prot: 6,
            tos: 0,
            src_as: 0,
            dst_as: 0,
            src_mask: 24,
            dst_mask: 24,
            sampling_mode: 0,
            sampling_rate: 0,
            engine_type: 0,
            engine_id: 0,
            sequence: 0,
        };
        bincode::serialize(&body).unwrap()
    }

    pub(super) fn insert_netflow5_raw_event(
        store: &RawEventStore<Netflow5>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let key = gen_network_event_key(sensor, None, timestamp);
        let ser_body = gen_netflow5_raw_event();
        store.append(&key, &ser_body).unwrap();
        ser_body
    }

    pub(super) fn gen_netflow9_raw_event() -> Vec<u8> {
        let body = Netflow9 {
            orig_addr: "192.168.1.1".parse::<IpAddr>().unwrap(),
            orig_port: 1234,
            resp_addr: "192.168.1.2".parse::<IpAddr>().unwrap(),
            resp_port: 80,
            proto: 6,
            contents: "payload".to_string(),
            sequence: 1,
            source_id: 1,
            template_id: 256,
        };
        bincode::serialize(&body).unwrap()
    }

    pub(super) fn insert_netflow9_raw_event(
        store: &RawEventStore<Netflow9>,
        sensor: &str,
        timestamp: i64,
    ) -> Vec<u8> {
        let key = gen_network_event_key(sensor, None, timestamp);
        let ser_body = gen_netflow9_raw_event();
        store.append(&key, &ser_body).unwrap();
        ser_body
    }

    pub(super) fn build_network_semi_supervised_request() -> RequestSemiSupervisedStream {
        RequestSemiSupervisedStream {
            start: 0,
            sensor: Some(vec![
                String::from(SENSOR_SEMI_SUPERVISED_ONE),
                String::from(SENSOR_SEMI_SUPERVISED_TWO),
            ]),
        }
    }

    pub(super) fn build_network_time_series_generator_request() -> RequestTimeSeriesGeneratorStream
    {
        RequestTimeSeriesGeneratorStream {
            start: 0,
            id: generator_stream_id(POLICY_ID),
            src_ip: Some("192.168.4.76".parse::<IpAddr>().unwrap()),
            dst_ip: Some("31.3.245.133".parse::<IpAddr>().unwrap()),
            sensor: Some(String::from(SENSOR_TIME_SERIES_GENERATOR_THREE)),
        }
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn build_network_stream_cases() -> Vec<NetworkStreamCase> {
        vec![
            NetworkStreamCase {
                record_type: RequestStreamRecord::Conn,
                semi_payload: gen_conn_raw_event,
                direct_payload: gen_conn_raw_event,
                insert_db: insert_conn_stream,
            },
            NetworkStreamCase {
                record_type: RequestStreamRecord::Dns,
                semi_payload: gen_dns_raw_event,
                direct_payload: gen_dns_raw_event,
                insert_db: insert_dns_stream,
            },
            NetworkStreamCase {
                record_type: RequestStreamRecord::Rdp,
                semi_payload: gen_rdp_raw_event,
                direct_payload: gen_rdp_raw_event,
                insert_db: insert_rdp_stream,
            },
            NetworkStreamCase {
                record_type: RequestStreamRecord::Http,
                semi_payload: gen_http_raw_event,
                direct_payload: gen_http_raw_event,
                insert_db: insert_http_stream,
            },
            NetworkStreamCase {
                record_type: RequestStreamRecord::Smtp,
                semi_payload: gen_smtp_raw_event,
                direct_payload: gen_smtp_raw_event,
                insert_db: insert_smtp_stream,
            },
            NetworkStreamCase {
                record_type: RequestStreamRecord::Ntlm,
                semi_payload: gen_ntlm_raw_event,
                direct_payload: gen_ntlm_raw_event,
                insert_db: insert_ntlm_stream,
            },
            NetworkStreamCase {
                record_type: RequestStreamRecord::Kerberos,
                semi_payload: gen_kerberos_raw_event,
                direct_payload: gen_kerberos_raw_event,
                insert_db: insert_kerberos_stream,
            },
            NetworkStreamCase {
                record_type: RequestStreamRecord::Ssh,
                semi_payload: gen_ssh_raw_event,
                direct_payload: gen_ssh_raw_event,
                insert_db: insert_ssh_stream,
            },
            NetworkStreamCase {
                record_type: RequestStreamRecord::DceRpc,
                semi_payload: gen_dce_rpc_raw_event,
                direct_payload: gen_dce_rpc_raw_event,
                insert_db: insert_dce_rpc_stream,
            },
            NetworkStreamCase {
                record_type: RequestStreamRecord::Ftp,
                semi_payload: gen_ftp_raw_event,
                direct_payload: gen_ftp_raw_event,
                insert_db: insert_ftp_stream,
            },
            NetworkStreamCase {
                record_type: RequestStreamRecord::Mqtt,
                semi_payload: gen_mqtt_raw_event,
                direct_payload: gen_mqtt_raw_event,
                insert_db: insert_mqtt_stream,
            },
            NetworkStreamCase {
                record_type: RequestStreamRecord::Ldap,
                semi_payload: gen_ldap_raw_event,
                direct_payload: gen_ldap_raw_event,
                insert_db: insert_ldap_stream,
            },
            NetworkStreamCase {
                record_type: RequestStreamRecord::Tls,
                semi_payload: gen_tls_raw_event,
                direct_payload: gen_tls_raw_event,
                insert_db: insert_tls_stream,
            },
            NetworkStreamCase {
                record_type: RequestStreamRecord::Smb,
                semi_payload: gen_smb_raw_event,
                direct_payload: gen_smb_raw_event,
                insert_db: insert_smb_stream,
            },
            NetworkStreamCase {
                record_type: RequestStreamRecord::Nfs,
                semi_payload: gen_nfs_raw_event,
                direct_payload: gen_nfs_raw_event,
                insert_db: insert_nfs_stream,
            },
            NetworkStreamCase {
                record_type: RequestStreamRecord::Bootp,
                semi_payload: gen_bootp_raw_event,
                direct_payload: gen_bootp_raw_event,
                insert_db: insert_bootp_stream,
            },
            NetworkStreamCase {
                record_type: RequestStreamRecord::Dhcp,
                semi_payload: gen_dhcp_raw_event,
                direct_payload: gen_dhcp_raw_event,
                insert_db: insert_dhcp_stream,
            },
            NetworkStreamCase {
                record_type: RequestStreamRecord::Arp,
                semi_payload: gen_arp_raw_event,
                direct_payload: gen_arp_raw_event,
                insert_db: insert_arp_stream,
            },
            NetworkStreamCase {
                record_type: RequestStreamRecord::TcpSyn,
                semi_payload: gen_tcp_syn_raw_event,
                direct_payload: gen_tcp_syn_raw_event,
                insert_db: insert_tcp_syn_stream,
            },
            NetworkStreamCase {
                record_type: RequestStreamRecord::Mdns,
                semi_payload: gen_mdns_raw_event,
                direct_payload: gen_mdns_raw_event,
                insert_db: insert_mdns_stream,
            },
            NetworkStreamCase {
                record_type: RequestStreamRecord::Nbns,
                semi_payload: gen_nbns_raw_event,
                direct_payload: gen_nbns_raw_event,
                insert_db: insert_nbns_stream,
            },
            NetworkStreamCase {
                record_type: RequestStreamRecord::Ssdp,
                semi_payload: gen_ssdp_raw_event,
                direct_payload: gen_ssdp_raw_event,
                insert_db: insert_ssdp_stream,
            },
            NetworkStreamCase {
                record_type: RequestStreamRecord::Ndp,
                semi_payload: gen_ndp_raw_event,
                direct_payload: gen_ndp_raw_event,
                insert_db: insert_ndp_stream,
            },
            NetworkStreamCase {
                record_type: RequestStreamRecord::Llmnr,
                semi_payload: gen_llmnr_raw_event,
                direct_payload: gen_llmnr_raw_event,
                insert_db: insert_llmnr_stream,
            },
            NetworkStreamCase {
                record_type: RequestStreamRecord::Dhcpv6,
                semi_payload: gen_dhcpv6_raw_event,
                direct_payload: gen_dhcpv6_raw_event,
                insert_db: insert_dhcpv6_stream,
            },
            NetworkStreamCase {
                record_type: RequestStreamRecord::Radius,
                semi_payload: gen_radius_raw_event,
                direct_payload: gen_radius_raw_event,
                insert_db: insert_radius_stream,
            },
        ]
    }

    pub(super) fn build_streams_without_tsg() -> Vec<StreamsWithoutTsgCase> {
        vec![
            (
                RequestStreamRecord::MalformedDns,
                gen_malformed_dns_raw_event,
            ),
            (RequestStreamRecord::FileCreate, gen_file_create_raw_event),
            (
                RequestStreamRecord::FileCreate,
                gen_file_create_raw_event_with_endpoint,
            ),
            (RequestStreamRecord::FileDelete, gen_file_delete_raw_event),
            (
                RequestStreamRecord::FileDelete,
                gen_file_delete_raw_event_with_endpoint,
            ),
            (RequestStreamRecord::Log, gen_log_raw_event),
        ]
    }

    pub(super) fn prepare_network_range_cases(db: &Database, sensor: &str) -> Vec<RangeCase> {
        NETWORK_RANGE_SPECS
            .iter()
            .map(|spec| {
                let send_time = next_timestamp();
                RangeCase {
                    kind: spec.kind,
                    expected_payload: (spec.build_expected)(db, sensor, send_time),
                    expected_done: done_bytes(),
                    min_data: 1,
                }
            })
            .collect()
    }

    pub(super) fn prepare_sysmon_range_cases(db: &Database, sensor: &str) -> Vec<RangeCase> {
        SYSMON_RANGE_SPECS
            .iter()
            .map(|spec| {
                let send_time = next_timestamp();
                RangeCase {
                    kind: spec.kind,
                    expected_payload: (spec.build_expected)(db, sensor, send_time),
                    expected_done: done_bytes(),
                    min_data: 1,
                }
            })
            .collect()
    }

    pub(super) fn prepare_netflow_range_cases(db: &Database, sensor: &str) -> Vec<RangeCase> {
        NETFLOW_RANGE_SPECS
            .iter()
            .map(|spec| {
                let send_time = next_timestamp();
                RangeCase {
                    kind: spec.kind,
                    expected_payload: (spec.build_expected)(db, sensor, send_time),
                    expected_done: done_bytes(),
                    min_data: 1,
                }
            })
            .collect()
    }

    pub(super) fn prepare_log_range_cases(
        db: &Database,
        sensor: &str,
        kind: &'static str,
    ) -> Vec<RangeCase> {
        let log_store = db.log_store().unwrap();
        let send_log_time = next_timestamp();
        let log_data = bincode::deserialize::<Log>(&insert_log_raw_event(
            &log_store,
            sensor,
            kind,
            send_log_time,
        ))
        .unwrap();

        vec![RangeCase {
            kind,
            expected_payload: log_data.response_data(send_log_time, sensor).unwrap(),
            expected_done: Conn::response_done().unwrap(),
            min_data: 1,
        }]
    }

    pub(super) fn prepare_periodic_time_series_range_cases(
        db: &Database,
        sensor: &str,
        kind: &'static str,
    ) -> Vec<RangeCase> {
        let time_series_store = db.periodic_time_series_store().unwrap();
        let send_time_series_time = next_timestamp();
        let time_series_data =
            bincode::deserialize::<PeriodicTimeSeries>(&insert_periodic_time_series_raw_event(
                &time_series_store,
                sensor,
                send_time_series_time,
            ))
            .unwrap();

        vec![RangeCase {
            kind,
            expected_payload: time_series_data
                .response_data(send_time_series_time, sensor)
                .unwrap(),
            expected_done: done_series(),
            min_data: 1,
        }]
    }

    pub(super) async fn setup_cluster_with_cases<T, F>(prepare_cases: F) -> ClusterContext<T>
    where
        F: FnOnce(&Database) -> Vec<T>,
    {
        init_crypto();
        let node2_dir = tempfile::tempdir().expect("create node2 temp dir");
        let node2_db = Database::open(node2_dir.path(), &DbOptions::default())
            .expect("open node2 test database");
        let node2_pcap_sensors = new_pcap_sensors();
        let node2_stream_direct_channels = new_stream_direct_channels();
        let node2_ingest_sensors = NODE2.build_ingest_sensors();
        let node2_certs = NODE2.build_certs();

        let prepared_cluster_cases = prepare_cases(&node2_db);

        let node2_peers = Arc::new(RwLock::new(HashMap::new()));
        let node2_peer_idents = Arc::new(RwLock::new(HashSet::new()));

        let (node2_addr, node2_handle) = spawn_server(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            node2_db,
            node2_pcap_sensors,
            node2_stream_direct_channels,
            node2_ingest_sensors,
            node2_peers.clone(),
            node2_peer_idents.clone(),
            &node2_certs,
        );

        let db_dir = tempfile::tempdir().expect("create node1 temp dir");
        let db =
            Database::open(db_dir.path(), &DbOptions::default()).expect("open node1 test database");
        let pcap_sensors = new_pcap_sensors();
        let stream_direct_channels = new_stream_direct_channels();
        let ingest_sensors = build_ingest_sensors();

        let peers = Arc::new(RwLock::new(HashMap::new()));
        let peer_idents = Arc::new(RwLock::new(HashSet::new()));

        let certs = build_test_certs();

        let (node1_addr, node1_handle) = spawn_server(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
            db.clone(),
            pcap_sensors,
            stream_direct_channels,
            ingest_sensors,
            peers.clone(),
            peer_idents.clone(),
            &certs,
        );

        {
            let mut node2_peers_guard = node2_peers.write().await;
            node2_peers_guard.insert(
                node1_addr.ip().to_string(),
                NODE1.peer_info_with_port(node1_addr.port()),
            );
        }
        {
            let mut node2_peer_idents_guard = node2_peer_idents.write().await;
            node2_peer_idents_guard
                .insert(NODE1.peer_identity_with_addr(peer_service_addr(node1_addr)));
        }
        {
            let mut peers_guard = peers.write().await;
            peers_guard.insert(
                node2_addr.ip().to_string(),
                NODE2.peer_info_with_port(node2_addr.port()),
            );
        }
        {
            let mut peer_idents_guard = peer_idents.write().await;
            peer_idents_guard.insert(NODE2.peer_identity_with_addr(peer_service_addr(node2_addr)));
        }

        let publish = TestClient::new(node1_addr, NODE1.server_name()).await;

        ClusterContext {
            publish,
            cases: prepared_cluster_cases,
            node1_db: db,
            server_handles: vec![node1_handle, node2_handle],
            _temp_dirs: [db_dir, node2_dir],
        }
    }

    pub(super) async fn request_range_data_on_cluster_network<F>(sensor: &str, prepare_cases: F)
    where
        F: FnOnce(&Database) -> Vec<RangeCase>,
    {
        let context = setup_cluster_with_cases(prepare_cases).await;
        let ClusterContext {
            publish,
            cases: range_cases,
            ..
        } = &context;

        assert_range_cases(publish, sensor, range_cases).await;
        context.shutdown().await;
    }
} // mod fixtures

use fixtures::*;
#[tokio::test]
async fn publish_server_run_accepts_connection_and_shutdown() {
    init_crypto();

    let temp_dir = tempfile::tempdir().expect("create publish temp dir");
    let db =
        Database::open(temp_dir.path(), &DbOptions::default()).expect("open publish test database");
    let pcap_sensors = new_pcap_sensors();
    let stream_direct_channels = new_stream_direct_channels();
    let ingest_sensors = build_ingest_sensors();
    let (peers, peer_idents) = new_peers_data(None);
    let certs = build_test_certs();

    let (server_addr, server_handle) = spawn_server(
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        db,
        pcap_sensors,
        stream_direct_channels,
        ingest_sensors,
        peers,
        peer_idents,
        &certs,
    );

    let publish = TestClient::new(server_addr, NODE1.server_name()).await;
    assert_eq!(publish.conn.remote_address().port(), server_addr.port());

    publish.close(b"publish_run_done").await;

    // Cancelling the token is the whole shutdown signal: the entry task leaves
    // its accept loop, drains its tracker, and only then closes the endpoint.
    server_handle.shutdown().await;
}

/// The publish server accepts only X25519MLKEM768: a client that offers only
/// X25519 is refused, and the refusal is logged once at WARN and not at ERROR.
#[tokio::test(flavor = "current_thread")]
async fn publish_server_refuses_x25519_only_client() {
    crate::cancellation::hold_callsite_interest_open();
    let (log_capture, _guard) = start_leveled_log_capture();
    init_crypto();

    let temp_dir = tempfile::tempdir().expect("create publish temp dir");
    let db =
        Database::open(temp_dir.path(), &DbOptions::default()).expect("open publish test database");
    let (peers, peer_idents) = new_peers_data(None);
    let certs = build_test_certs();
    let (server_addr, server_handle) = spawn_server(
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        db,
        new_pcap_sensors(),
        new_stream_direct_channels(),
        build_ingest_sensors(),
        peers,
        peer_idents,
        &certs,
    );

    let mut endpoint =
        Endpoint::client("[::]:0".parse().expect("client endpoint addr")).expect("client endpoint");
    endpoint.set_default_client_config(crate::test_bootroot::config_client_x25519_only(&certs));
    let port = endpoint.local_addr().expect("client local addr").port();
    let result = tokio::time::timeout(
        StdDuration::from_secs(5),
        endpoint
            .connect(server_addr, NODE1.server_name())
            .expect("connect future"),
    )
    .await
    .expect("the refused handshake should end promptly");
    assert!(result.is_err(), "an X25519-only client must be refused");

    let needle = format!("TLS handshake from [::1]:{port} failed:");
    assert_log_contains(&log_capture, &needle).await;
    let warnings: Vec<String> = captured_lines_at(&log_capture, "WARN")
        .into_iter()
        .filter(|line| line.contains(&needle))
        .collect();
    assert_eq!(
        warnings.len(),
        1,
        "exactly one WARN line per refused connection, got: {warnings:?}"
    );
    assert!(
        warnings
            .iter()
            .all(|line| line.contains("NoKxGroupsInCommon")),
        "the WARN line must name the missing group, got: {warnings:?}"
    );
    assert!(
        captured_lines_at(&log_capture, "ERROR")
            .iter()
            .all(|line| !line.contains(&format!("[::1]:{port}"))),
        "a refused handshake must not also be logged at ERROR"
    );

    drop(endpoint);
    server_handle.shutdown().await;
}

#[tokio::test]
async fn request_range_data_with_network_kinds() {
    const SENSOR: &str = "ingest src 1";

    with_test_harness(|harness| {
        Box::pin(async move {
            let cases = prepare_network_range_cases(&harness.db, SENSOR);
            assert_range_cases(&harness.publish, SENSOR, &cases).await;
        })
    })
    .await;
}

/// Asserts that `http` carries the request header names and values
/// `gen_http_raw_event` fills in.
fn assert_gen_http_request_headers(http: &Http) {
    assert_eq!(
        http.request_header_names,
        ["Host", "Accept", "X-Forwarded-For", "X-Forwarded-For"]
    );
    assert_eq!(http.accept, "text/html");
    assert_eq!(http.connection, "keep-alive");
    assert_eq!(http.accept_encoding, "gzip, deflate");
    assert_eq!(http.accept_language, "en-US,en;q=0.9");
    assert_eq!(http.pragma, "no-cache");
}

#[tokio::test]
async fn request_range_data_with_http_carries_request_header_columns() {
    const SENSOR: &str = "ingest src 1";

    with_test_harness(|harness| {
        Box::pin(async move {
            let timestamp = next_timestamp();
            insert_http_raw_event(&harness.db.http_store().unwrap(), SENSOR, timestamp);

            let request = build_range_request(SENSOR, "http");
            let result_data = harness
                .publish
                .send_range_request::<(i64, String, Vec<u8>)>(RANGE_MESSAGE_CODE, request)
                .await;
            let (recv_timestamp, recv_sensor, payload) = result_data
                .into_iter()
                .flatten()
                .next()
                .expect("range response carries the stored http event");
            assert_eq!(recv_timestamp, timestamp);
            assert_eq!(recv_sensor, SENSOR);

            let payload = String::from_utf8(payload).expect("http range payload is utf-8");
            let columns: Vec<&str> = payload.split('\t').collect();
            let trailing = columns
                .len()
                .checked_sub(12)
                .and_then(|start| columns.get(start..))
                .expect("payload has `state` and the eleven columns after it");
            // The request header columns follow `state`, which is empty here
            // and so printed as `-`. The file hashes, of which the first is
            // missing, the number of omitted files and the origin end the line.
            let hashes = format!(",{}", "ab".repeat(32));
            assert_eq!(
                trailing,
                [
                    "-",
                    "Host,Accept,X-Forwarded-For,X-Forwarded-For",
                    "text/html",
                    "keep-alive",
                    "gzip, deflate",
                    "en-US,en;q=0.9",
                    "no-cache",
                    &hashes,
                    "0",
                    "0000:3b:00.0",
                    "100",
                    "20",
                ]
            );
        })
    })
    .await;
}

#[tokio::test]
async fn request_stream_semi_supervised_http_passes_request_headers_unchanged() {
    with_test_harness(|harness| {
        Box::pin(async move {
            let publish = &mut harness.publish;
            send_stream_request(
                &mut publish.send,
                StreamRequestPayload::SemiSupervised {
                    record_type: RequestStreamRecord::Http,
                    request: build_network_semi_supervised_request(),
                },
            )
            .await
            .unwrap();
            let mut stream = publish.conn.accept_uni().await.unwrap();
            let start_msg = receive_semi_supervised_stream_start_message(&mut stream)
                .await
                .unwrap();
            assert_eq!(start_msg, RequestStreamRecord::Http);

            let send_time = next_timestamp();
            let payload = gen_http_raw_event();
            notify_direct_stream(
                &NetworkKey::new(SENSOR_SEMI_SUPERVISED_ONE, RequestStreamRecord::Http),
                &payload,
                send_time,
                SENSOR_SEMI_SUPERVISED_ONE,
                &*harness.stream_direct_channels.read().await,
            )
            .unwrap();

            let recv_data = receive_semi_supervised_data(&mut stream).await.unwrap();
            let (recv_timestamp, recv_sensor, recv_payload) =
                decode_semi_supervised_frame(&recv_data);
            assert_eq!(recv_timestamp, send_time);
            assert_eq!(recv_sensor, SENSOR_SEMI_SUPERVISED_ONE);
            assert_eq!(recv_payload, payload, "live http bytes must pass unchanged");
            let http: Http = bincode::deserialize(&recv_payload).unwrap();
            assert_gen_http_request_headers(&http);
        })
    })
    .await;
}

#[tokio::test]
async fn request_range_data_with_log() {
    const SENSOR: &str = "src1";
    const KIND: &str = LOG_KIND;

    with_test_harness(|harness| {
        Box::pin(async move {
            let cases = prepare_log_range_cases(&harness.db, SENSOR, KIND);
            assert_range_cases(&harness.publish, SENSOR, &cases).await;
        })
    })
    .await;
}

#[tokio::test]
async fn request_range_data_allows_empty_result() {
    const SENSOR: &str = "src1";

    with_test_harness(|harness| {
        Box::pin(async move {
            let request = build_range_request(SENSOR, "conn");
            let result = send_range_request_and_collect::<Vec<u8>>(&harness.publish, request).await;

            assert_eq!(result, vec![None], "expected done-only response");
        })
    })
    .await;
}

#[tokio::test]
async fn request_range_data_with_zero_count_returns_done_only() {
    const SENSOR: &str = "src1";

    with_test_harness(|harness| {
        Box::pin(async move {
            let store = harness.db.conn_store().unwrap();

            let ts1 = next_timestamp();
            insert_conn_raw_event(&store, SENSOR, ts1);

            let mut request = build_range_request(SENSOR, "conn");
            request.start = ts1 - 1;
            request.end = ts1 + 1;
            request.count = 0;

            let result = send_range_request_and_collect::<Vec<u8>>(&harness.publish, request).await;

            assert_eq!(result, vec![None], "expected done-only response");
        })
    })
    .await;
}

#[tokio::test]
async fn request_range_data_count_larger_than_results_returns_all_and_done() {
    const SENSOR: &str = "src1";

    with_test_harness(|harness| {
        Box::pin(async move {
            let store = harness.db.conn_store().unwrap();

            let ts1 = next_timestamp();
            let ts2 = ts1 + 1;
            insert_conn_raw_event(&store, SENSOR, ts1);
            insert_conn_raw_event(&store, SENSOR, ts2);

            let mut request = build_range_request(SENSOR, "conn");
            request.start = ts1 - 1;
            request.end = ts2 + 1;
            request.count = 10;

            let result = send_range_request_and_collect::<Vec<u8>>(&harness.publish, request).await;

            let (done_message, data_messages) = result.split_last().expect("range response empty");
            assert!(done_message.is_none(), "missing done message");
            assert_eq!(data_messages.len(), 2, "expected all data messages");

            let mut timestamps: Vec<i64> = data_messages
                .iter()
                .map(|item| item.as_ref().expect("expected data message").0)
                .collect();
            timestamps.sort_unstable();
            assert_eq!(timestamps, vec![ts1, ts2]);
        })
    })
    .await;
}

#[tokio::test]
async fn request_range_data_respects_count_limit() {
    const SENSOR: &str = "src1";

    with_test_harness(|harness| {
        Box::pin(async move {
            let store = harness.db.conn_store().unwrap();

            let ts1 = next_timestamp();
            let ts2 = ts1 + 1;
            let ts3 = ts2 + 1;
            let ser_body_ts1 = insert_conn_raw_event(&store, SENSOR, ts1);
            insert_conn_raw_event(&store, SENSOR, ts2);
            insert_conn_raw_event(&store, SENSOR, ts3);

            let mut request = build_range_request(SENSOR, "conn");
            request.start = ts1 - 1;
            request.end = ts3 + 1;
            request.count = 1;

            let result = send_range_request_and_collect::<Vec<u8>>(&harness.publish, request).await;

            assert!(!result.is_empty(), "range response empty");
            let (done_message, data_messages) = result.split_last().expect("range response empty");
            assert!(done_message.is_none(), "missing done message");
            assert_eq!(data_messages.len(), 1, "expected exactly one data message");
            let (timestamp, sensor, payload) =
                data_messages[0].as_ref().expect("expected data message");
            assert_eq!(sensor, SENSOR);
            assert_eq!(*timestamp, ts1, "expected earliest timestamp");
            let conn = bincode::deserialize::<Conn>(&ser_body_ts1).unwrap();
            let expected_payload = bincode::deserialize::<Option<(i64, String, Vec<u8>)>>(
                &conn.response_data(ts1, SENSOR).unwrap(),
            )
            .unwrap()
            .expect("expected response payload")
            .2;
            assert_eq!(payload, &expected_payload, "unexpected payload");
        })
    })
    .await;
}

#[tokio::test]
async fn request_range_data_with_inverted_time_range_returns_empty() {
    const SENSOR: &str = "src1";

    with_test_harness(|harness| {
        Box::pin(async move {
            let store = harness.db.conn_store().unwrap();

            let ts1 = next_timestamp();
            insert_conn_raw_event(&store, SENSOR, ts1);

            let mut request = build_range_request(SENSOR, "conn");
            request.start = ts1 + 10;
            request.end = ts1 - 10;

            let result = send_range_request_and_collect::<Vec<u8>>(&harness.publish, request).await;

            assert_eq!(result, vec![None], "expected done-only response");
        })
    })
    .await;
}

#[tokio::test]
async fn request_range_data_with_equal_start_end_returns_empty() {
    const SENSOR: &str = "src1";

    with_test_harness(|harness| {
        Box::pin(async move {
            let store = harness.db.conn_store().unwrap();

            let ts1 = next_timestamp();
            insert_conn_raw_event(&store, SENSOR, ts1);

            let mut request = build_range_request(SENSOR, "conn");
            request.start = ts1;
            request.end = ts1;

            let result = send_range_request_and_collect::<Vec<u8>>(&harness.publish, request).await;

            assert_eq!(result, vec![None], "expected done-only response");
        })
    })
    .await;
}

#[tokio::test]
async fn request_range_data_excludes_end_bound() {
    const SENSOR: &str = "src1";

    with_test_harness(|harness| {
        Box::pin(async move {
            let store = harness.db.conn_store().unwrap();

            let ts1 = next_timestamp();
            let ts2 = ts1 + 1;
            let ser_body_ts1 = insert_conn_raw_event(&store, SENSOR, ts1);
            insert_conn_raw_event(&store, SENSOR, ts2);

            let mut request = build_range_request(SENSOR, "conn");
            request.start = ts1;
            request.end = ts2;
            request.count = 10;

            let result = harness
                .publish
                .send_range_request::<(i64, String, Vec<u8>)>(RANGE_MESSAGE_CODE, request)
                .await;

            let (done_message, data_messages) = result.split_last().expect("range response empty");
            assert!(done_message.is_none(), "missing done message");
            assert_eq!(data_messages.len(), 1, "expected single data message");
            let (timestamp, sensor, payload) =
                data_messages[0].as_ref().expect("expected data message");
            assert_eq!(sensor, SENSOR);
            assert_eq!(*timestamp, ts1, "end bound should be exclusive");
            let conn = bincode::deserialize::<Conn>(&ser_body_ts1).unwrap();
            let expected_payload = bincode::deserialize::<Option<(i64, String, Vec<u8>)>>(
                &conn.response_data(ts1, SENSOR).unwrap(),
            )
            .unwrap()
            .expect("expected response payload")
            .2;
            assert_eq!(payload, &expected_payload, "unexpected payload");
        })
    })
    .await;
}
#[tokio::test]
async fn request_range_data_fails_with_unknown_kind() {
    const SENSOR: &str = "src1";

    with_test_harness(|harness| {
        Box::pin(async move {
            let request = build_range_request(SENSOR, "not-a-kind");
            let (mut send_pub_req, mut recv_pub_resp) = harness
                .publish
                .conn
                .open_bi()
                .await
                .expect("failed to open stream");
            send_range_data_request(&mut send_pub_req, RANGE_MESSAGE_CODE, request)
                .await
                .expect("failed to send range request");

            let err = tokio::time::timeout(
                StdDuration::from_secs(2),
                recv_ack_response(&mut recv_pub_resp),
            )
            .await
            .expect("range error response timeout")
            .expect_err("expected range request to fail");
            assert_eq!(
                err.to_string(),
                "Cannot serialize/deserialize a publish message"
            );
        })
    })
    .await;
}

#[tokio::test]
async fn request_range_data_with_sysmon() {
    const SENSOR: &str = "ingest src 1";

    with_test_harness(|harness| {
        Box::pin(async move {
            let cases = prepare_sysmon_range_cases(&harness.db, SENSOR);
            assert_range_cases(&harness.publish, SENSOR, &cases).await;
        })
    })
    .await;
}

#[tokio::test]
async fn request_range_data_with_netflow() {
    const SENSOR: &str = "ingest src 1";

    with_test_harness(|harness| {
        Box::pin(async move {
            let cases = prepare_netflow_range_cases(&harness.db, SENSOR);
            assert_range_cases(&harness.publish, SENSOR, &cases).await;
        })
    })
    .await;
}

#[test]
fn time_series_policy_id_is_not_a_sensor() {
    for node in [&NODE1, &NODE2] {
        assert!(
            !node.ingest_sensors.contains(&TIME_SERIES_POLICY_ID),
            "{TIME_SERIES_POLICY_ID} must not name a sensor of {}",
            node.server_name()
        );
    }
}

#[tokio::test]
async fn request_range_data_with_periodic_time_series() {
    with_test_harness(|harness| {
        Box::pin(async move {
            let cases = prepare_periodic_time_series_range_cases(
                &harness.db,
                TIME_SERIES_POLICY_ID,
                "periodic_time_series",
            );
            assert_range_cases_series(&harness.publish, TIME_SERIES_POLICY_ID, &cases).await;
        })
    })
    .await;
}

#[tokio::test]
async fn request_range_data_with_periodic_time_series_long_kind() {
    with_test_harness(|harness| {
        Box::pin(async move {
            let cases = prepare_periodic_time_series_range_cases(
                &harness.db,
                TIME_SERIES_POLICY_ID,
                "periodic_time_series",
            );
            assert_range_cases_series(&harness.publish, TIME_SERIES_POLICY_ID, &cases).await;
        })
    })
    .await;
}

#[tokio::test]
async fn request_range_data_with_periodic_time_series_honours_range_and_count() {
    const START: i64 = FIXED_RAW_EVENT_START_TIME_NANOS;
    const END: i64 = START + 10;

    with_test_harness(|harness| {
        Box::pin(async move {
            let store = harness.db.periodic_time_series_store().unwrap();
            // One point on each side of `[START, END)`, five inside it, and
            // inserted out of order so the response order comes from the store.
            for timestamp in [
                END,
                START + 4,
                START + 2,
                START,
                START + 3,
                START + 1,
                START - 1,
            ] {
                insert_periodic_time_series_raw_event(&store, TIME_SERIES_POLICY_ID, timestamp);
            }

            for (count, expected) in [
                (3, vec![START, START + 1, START + 2]),
                (10, vec![START, START + 1, START + 2, START + 3, START + 4]),
            ] {
                let request = RequestRange {
                    sensor: TIME_SERIES_POLICY_ID.to_string(),
                    kind: "periodic_time_series".to_string(),
                    start: START,
                    end: END,
                    count,
                };
                let mut result_data = harness
                    .publish
                    .send_range_request::<(i64, String, Vec<f64>)>(RANGE_MESSAGE_CODE, request)
                    .await;

                assert_eq!(result_data.pop(), Some(None), "missing terminator");
                let timestamps = result_data
                    .into_iter()
                    .map(|message| {
                        let (timestamp, id, _values) = message.expect("data before terminator");
                        assert_eq!(id, TIME_SERIES_POLICY_ID);
                        timestamp
                    })
                    .collect::<Vec<_>>();
                assert_eq!(timestamps, expected, "count {count}");
            }
        })
    })
    .await;
}

/// Stores the series of policy `42` — its marker `42` and two per-IP series —
/// and series of the policies `420` and `4`, which a read of `42` must not
/// cover.
fn insert_grouping_policy_series(db: &Database) {
    let store = db.periodic_time_series_store().unwrap();
    for (series_id, starts) in [
        ("42", &[1, 3][..]),
        ("42/10.0.0.1", &[1, 2]),
        ("42/10.0.0.2", &[1, 3]),
        ("420/10.0.0.1", &[1, 2]),
        ("4/10.0.0.1", &[1]),
    ] {
        for start in starts {
            insert_periodic_time_series_raw_event(&store, series_id, *start);
        }
    }
}

fn policy_range_request(count: usize) -> RequestRange {
    RequestRange {
        sensor: "42".to_string(),
        kind: "periodic_time_series".to_string(),
        start: 0,
        end: 1_000,
        count,
    }
}

#[tokio::test]
async fn request_range_data_reads_every_series_of_a_policy() {
    const ROWS: [(i64, &str); 6] = [
        (1, "42"),
        (1, "42/10.0.0.1"),
        (1, "42/10.0.0.2"),
        (2, "42/10.0.0.1"),
        (3, "42"),
        (3, "42/10.0.0.2"),
    ];
    with_test_harness(|harness| {
        Box::pin(async move {
            insert_grouping_policy_series(&harness.db);

            // Once `count` frames are sent, the rest of the window start of
            // the last one still is.
            for (count, expected) in [
                (100, &ROWS[..]),
                (0, &ROWS[..0]),
                (1, &ROWS[..3]),
                (2, &ROWS[..3]),
                (4, &ROWS[..4]),
                (5, &ROWS[..]),
            ] {
                let mut result_data = harness
                    .publish
                    .send_range_request::<(i64, String, Vec<f64>)>(
                        RANGE_MESSAGE_CODE,
                        policy_range_request(count),
                    )
                    .await;

                assert_eq!(result_data.pop(), Some(None), "missing terminator");
                let rows: Vec<(i64, String)> = result_data
                    .into_iter()
                    .map(|message| {
                        let (start, series_id, _) = message.expect("data before terminator");
                        (start, series_id)
                    })
                    .collect();
                let rows: Vec<(i64, &str)> = rows
                    .iter()
                    .map(|(start, series_id)| (*start, series_id.as_str()))
                    .collect();
                assert_eq!(rows, expected, "count {count}");
            }

            // A policy with no series answers with the terminator alone.
            let mut request = policy_range_request(100);
            request.sensor = "99".to_string();
            let result_data = harness
                .publish
                .send_range_request::<(i64, String, Vec<f64>)>(RANGE_MESSAGE_CODE, request)
                .await;
            assert_eq!(result_data, vec![None]);
        })
    })
    .await;
}

/// A series that cannot be read ends the response after the frames already
/// sent, without the terminator.
#[tokio::test]
async fn request_range_data_of_a_policy_ends_without_terminator_when_a_series_breaks_off() {
    with_test_harness(|harness| {
        Box::pin(async move {
            insert_grouping_policy_series(&harness.db);
            harness
                .db
                .periodic_time_series_store()
                .unwrap()
                .append(&gen_network_event_key("42/10.0.0.1", None, 2), &[0xff])
                .unwrap();

            let (mut send_pub_req, mut recv_pub_resp) = harness
                .publish
                .conn
                .open_bi()
                .await
                .expect("failed to open stream");
            send_range_data_request(
                &mut send_pub_req,
                RANGE_MESSAGE_CODE,
                policy_range_request(100),
            )
            .await
            .expect("failed to send range request");

            let mut rows = Vec::new();
            loop {
                let frame = tokio::time::timeout(
                    StdDuration::from_secs(5),
                    receive_range_data::<Option<(i64, String, Vec<f64>)>>(&mut recv_pub_resp),
                )
                .await
                .expect("range response timeout");
                match frame {
                    Ok(Some((start, series_id, _))) => rows.push((start, series_id)),
                    Ok(None) => panic!("a broken-off read must not send the terminator"),
                    Err(_) => break,
                }
            }
            let rows: Vec<(i64, &str)> = rows
                .iter()
                .map(|(start, series_id)| (*start, series_id.as_str()))
                .collect();
            // `42/10.0.0.1` breaks off when its row at window start 2 is
            // read, right after its row at 1 is sent.
            assert_eq!(rows, [(1, "42"), (1, "42/10.0.0.1")]);
        })
    })
    .await;
}

#[tokio::test]
async fn request_range_data_of_unowned_sensor_ends_without_terminator() {
    const SENSOR: &str = "sensor-nobody-owns";

    with_test_harness(|harness| {
        Box::pin(async move {
            insert_conn_raw_event(
                &harness.db.conn_store().unwrap(),
                SENSOR,
                FIXED_RAW_EVENT_START_TIME_NANOS,
            );
            let request = build_range_request(SENSOR, "conn");
            let (mut send_pub_req, mut recv_pub_resp) = harness
                .publish
                .conn
                .open_bi()
                .await
                .expect("failed to open stream");
            send_range_data_request(&mut send_pub_req, RANGE_MESSAGE_CODE, request)
                .await
                .expect("failed to send range request");

            // The refusal is only logged, so the stream ends before any
            // message, data or terminator, is written.
            tokio::time::timeout(
                StdDuration::from_secs(5),
                receive_range_data::<Option<(i64, String, Vec<u8>)>>(&mut recv_pub_resp),
            )
            .await
            .expect("range response timeout")
            .expect_err("a sensor no node is in charge of must not be served");
        })
    })
    .await;
}

#[tokio::test]
async fn time_series_reads_leave_sensor_sets_unchanged() {
    const KNOWN_SENSOR: &str = "src1";

    with_test_harness(|harness| {
        Box::pin(async move {
            let sensor_store = harness.db.sensors_store().unwrap();
            sensor_store
                .insert(KNOWN_SENSOR, DateTime::from_timestamp_nanos(0))
                .unwrap();
            let stored_before = sensor_store.sensor_list();
            let ingest_before = harness.ingest_sensors.read().await.clone();

            let cases = prepare_periodic_time_series_range_cases(
                &harness.db,
                TIME_SERIES_POLICY_ID,
                "periodic_time_series",
            );
            assert_range_cases_series(&harness.publish, TIME_SERIES_POLICY_ID, &cases).await;
            let case = periodic_time_series_raw_event_case();
            let (timestamp, _expected, _ser_body) =
                prepare_raw_event(&harness.db, TIME_SERIES_POLICY_ID, &case);
            let result_data = fetch_raw_data_with_payload::<Vec<f64>>(
                &harness.publish,
                case.kind,
                TIME_SERIES_POLICY_ID,
                timestamp,
            )
            .await;
            assert_eq!(result_data.len(), 1);

            let stored_after = sensor_store.sensor_list();
            let ingest_after = harness.ingest_sensors.read().await.clone();
            assert_eq!(stored_after, stored_before);
            assert_eq!(ingest_after, ingest_before);
            assert!(!stored_after.contains(TIME_SERIES_POLICY_ID));
            assert!(!ingest_after.contains(TIME_SERIES_POLICY_ID));
        })
    })
    .await;
}

#[tokio::test]
async fn request_streams_semi_supervised_and_time_series_generator() {
    with_test_harness(|harness| {
        Box::pin(async move {
            let db = &harness.db;
            let publish = &mut harness.publish;
            let stream_direct_channels = harness.stream_direct_channels.clone();

            let semi_supervised_msg = build_network_semi_supervised_request();
            let time_series_generator_msg = build_network_time_series_generator_request();

            for case in build_network_stream_cases() {
                assert_semi_supervised_stream(
                    publish,
                    case.record_type,
                    &semi_supervised_msg,
                    &stream_direct_channels,
                    &[SENSOR_SEMI_SUPERVISED_ONE, SENSOR_SEMI_SUPERVISED_TWO],
                    case.semi_payload,
                )
                .await;

                let db_timestamp = next_timestamp();
                let db_payload =
                    (case.insert_db)(db, SENSOR_TIME_SERIES_GENERATOR_THREE, db_timestamp);
                let direct_timestamp = next_timestamp();
                let direct_payload = (case.direct_payload)();

                assert_time_series_generator_stream(
                    publish,
                    case.record_type,
                    &time_series_generator_msg,
                    &stream_direct_channels,
                    SENSOR_TIME_SERIES_GENERATOR_THREE,
                    POLICY_ID,
                    db_timestamp,
                    db_payload,
                    direct_timestamp,
                    direct_payload,
                )
                .await;
            }

            for (record_type, payload_fn) in build_streams_without_tsg() {
                assert_semi_supervised_stream(
                    publish,
                    record_type,
                    &semi_supervised_msg,
                    &stream_direct_channels,
                    &[SENSOR_SEMI_SUPERVISED_ONE],
                    payload_fn,
                )
                .await;
            }
        })
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn request_stream_time_series_generator_missing_sensor_logs_error() {
    with_log_capture(|log_capture| async move {
        with_test_harness(|harness| {
            Box::pin(async move {
                let request = RequestTimeSeriesGeneratorStream {
                    start: 0,
                    id: "p1".to_string(),
                    src_ip: None,
                    dst_ip: None,
                    sensor: None,
                };

                send_stream_request(
                    &mut harness.publish.send,
                    StreamRequestPayload::TimeSeriesGenerator {
                        record_type: RequestStreamRecord::Conn,
                        request,
                    },
                )
                .await
                .expect("sending time series generator stream request failed");

                let expected_log =
                    "Failed to generate the Time Series Generator channel key, sensor is required.";
                assert_log_contains(&log_capture, expected_log).await;
            })
        })
        .await;
    })
    .await;
}

/// A semi-supervised subscription that fails reports it under its own task
/// name, the way the time series generator one above does.
///
/// A request that names no target sensor cannot be turned into channel keys,
/// so the subscription task returns an error rather than registering
/// anything. Nothing on the wire carries that failure — the client is never
/// sent a start message — so the log is the only place it is accounted for,
/// and the name it carries is what says which of a connection's live
/// subscriptions ended.
#[tokio::test(flavor = "current_thread")]
async fn request_stream_semi_supervised_missing_sensor_logs_error() {
    with_log_capture(|log_capture| async move {
        with_test_harness(|harness| {
            Box::pin(async move {
                send_stream_request(
                    &mut harness.publish.send,
                    StreamRequestPayload::SemiSupervised {
                        record_type: RequestStreamRecord::Conn,
                        request: RequestSemiSupervisedStream {
                            start: 0,
                            sensor: None,
                        },
                    },
                )
                .await
                .expect("sending semi-supervised stream request failed");

                assert_log_contains(
                    &log_capture,
                    "-Conn failed: Failed to generate the Semi-supervised Engine channel key, \
                     sensor is required.",
                )
                .await;

                assert_eq!(
                    registered_target_sensors(&harness.stream_direct_channels).await,
                    Vec::<String>::new(),
                    "a subscription that never built a channel key registers nothing"
                );
            })
        })
        .await;
    })
    .await;
}

/// The prefix of the line the request-stream task logs when it stops reading
/// a connection's control stream, whichever level it is logged at.
const REQUEST_STREAM_END_LOG: &str = "Publish stream request from ";

/// Asserts that a client ending its control stream left no error line behind,
/// and that the request-stream task logged the end at debug level.
fn assert_request_stream_ended_quietly(log_capture: &LogCapture) {
    let errors = captured_lines_at(log_capture, "ERROR");
    assert!(
        errors.is_empty(),
        "a client ending its reads is not an error, got: {errors:#?}"
    );
    assert!(
        captured_lines_at(log_capture, "DEBUG")
            .iter()
            .any(|line| line.contains(REQUEST_STREAM_END_LOG)),
        "the end of the control stream should be logged at debug level"
    );
}

/// A client that sends its request and then finishes its send side has ended
/// the control stream the normal way, and is not reported as a failure.
#[tokio::test(flavor = "current_thread")]
async fn a_finished_control_stream_is_not_logged_as_an_error() {
    let (log_capture, _guard) = start_leveled_log_capture();
    with_test_harness(|harness| {
        let log_capture = log_capture.clone();
        Box::pin(async move {
            let _subscription = start_semi_supervised_subscription(
                &mut harness.publish,
                RequestStreamRecord::Conn,
                &[SENSOR_SEMI_SUPERVISED_ONE],
            )
            .await;
            harness
                .publish
                .send
                .finish()
                .expect("finish the control stream");
            assert_log_contains(&log_capture, REQUEST_STREAM_END_LOG).await;
        })
    })
    .await;

    assert_request_stream_ended_quietly(&log_capture);
}

/// A client that closes its connection with an application close has ended
/// the control stream the normal way, and is not reported as a failure.
#[tokio::test(flavor = "current_thread")]
async fn a_closed_connection_is_not_logged_as_an_error() {
    let (log_capture, _guard) = start_leveled_log_capture();
    with_test_harness(|harness| {
        let log_capture = log_capture.clone();
        Box::pin(async move {
            let _subscription = start_semi_supervised_subscription(
                &mut harness.publish,
                RequestStreamRecord::Conn,
                &[SENSOR_SEMI_SUPERVISED_ONE],
            )
            .await;
            harness.publish.conn.close(0_u32.into(), b"");
            assert_log_contains(&log_capture, REQUEST_STREAM_END_LOG).await;
        })
    })
    .await;

    assert_request_stream_ended_quietly(&log_capture);
}

/// A request the server cannot decode is still a failure, and is logged as an
/// error rather than as the end of the control stream.
#[tokio::test(flavor = "current_thread")]
async fn a_malformed_stream_request_is_logged_as_an_error() {
    let (log_capture, _guard) = start_leveled_log_capture();
    with_test_harness(|harness| {
        let log_capture = log_capture.clone();
        Box::pin(async move {
            // No `StreamRequestPayload` variant has this index, so the frame
            // arrives whole and fails to deserialize.
            giganto_client::frame::send_raw(&mut harness.publish.send, &[0xff; 4])
                .await
                .expect("send a malformed stream request");
            assert_log_contains(&log_capture, REQUEST_STREAM_END_LOG).await;

            let errors = captured_lines_at(&log_capture, "ERROR");
            assert!(
                errors
                    .iter()
                    .any(|line| line.contains(REQUEST_STREAM_END_LOG) && line.contains("failed: ")),
                "a malformed request should be logged as an error, got: {errors:#?}"
            );
        })
    })
    .await;
}

/// Only a finished stream and an application or local close of the
/// connection, whether reported directly or through a read, end the control
/// stream normally; every other failure is still one.
#[test]
fn only_a_finished_stream_or_closed_connection_is_a_normal_stream_close() {
    use giganto_client::publish::PublishError;
    use quinn::{ApplicationClose, ConnectionError, ReadError};

    let application_closed = || {
        ConnectionError::ApplicationClosed(ApplicationClose {
            error_code: 0_u32.into(),
            reason: (&b""[..]).into(),
        })
    };

    for normal in [
        PublishError::ConnectionClosed,
        PublishError::ConnectionLost(application_closed()),
        PublishError::ConnectionLost(ConnectionError::LocallyClosed),
        PublishError::ReadError(ReadError::ConnectionLost(application_closed())),
        PublishError::ReadError(ReadError::ConnectionLost(ConnectionError::LocallyClosed)),
    ] {
        assert!(super::is_normal_stream_close(&normal), "{normal:?}");
    }

    for failure in [
        PublishError::ConnectionLost(ConnectionError::TimedOut),
        PublishError::ConnectionLost(ConnectionError::Reset),
        PublishError::ReadError(ReadError::ConnectionLost(ConnectionError::TimedOut)),
        PublishError::ReadError(ReadError::Reset(0_u32.into())),
        PublishError::ReadError(ReadError::ClosedStream),
        PublishError::MessageTooLarge,
        PublishError::InvalidMessageData,
    ] {
        assert!(!super::is_normal_stream_close(&failure), "{failure:?}");
    }
}

/// A request that fails is reported under the name of the task that ran it.
///
/// One connection can have many request handlers in flight at once, and a
/// handler answers on a stream of its own, so a bare failure line would leave
/// a reader unable to tell which request produced it. The malformed body below
/// fails before any response is written, which is exactly the case where the
/// log is all there is.
#[tokio::test(flavor = "current_thread")]
async fn a_failed_request_is_reported_under_its_own_task_name() {
    with_log_capture(|log_capture| async move {
        with_test_harness(|harness| {
            Box::pin(async move {
                let (mut send, _recv) = harness
                    .publish
                    .conn
                    .open_bi()
                    .await
                    .expect("open a request stream");
                // A single byte is not a `RequestRange`, so the handler fails
                // on the request rather than on anything it would have read.
                send_range_data_request(&mut send, MessageCode::ReqRange, 0_u8)
                    .await
                    .expect("sending a malformed range request failed");

                assert_log_contains(&log_capture, "failed: Failed to deserialize message").await;
                assert_log_contains(&log_capture, "publish-request-").await;
            })
        })
        .await;
    })
    .await;
}

#[tokio::test]
async fn notify_direct_stream_time_series_generator_id_with_semi_supervised_substring() {
    let sensor = "src1";
    let network_key = NetworkKey::new(sensor, RequestStreamRecord::Conn);

    let stream_direct_channels: StreamDirectChannels = new_stream_direct_channels();
    let (tx, mut rx) = crate::comm::stream_channel::stream_channel("test".to_string());
    let req_key = StreamChannelKey::TimeSeriesGenerator {
        id: "SemiSupervised-policy".to_string(),
        target_sensor: sensor.to_string(),
        record_type: RequestStreamRecord::Conn,
    };
    stream_direct_channels.write().await.insert(req_key, tx);

    let timestamp: i64 = 99;
    let payload = b"time-series-raw-event".to_vec();
    notify_direct_stream(
        &network_key,
        &payload,
        timestamp,
        sensor,
        &*stream_direct_channels.read().await,
    )
    .expect("notify_direct_stream");

    let frame = rx.recv().await.expect("frame received");
    let (ts_bytes, rest) = frame.split_at(8);
    assert_eq!(i64::from_le_bytes(ts_bytes.try_into().unwrap()), timestamp);
    let (raw_len_bytes, raw_payload) = rest.split_at(4);
    let raw_len = u32::from_le_bytes(raw_len_bytes.try_into().unwrap()) as usize;
    assert_eq!(raw_len, payload.len());
    assert_eq!(raw_payload, payload);
}

#[tokio::test]
async fn stream_direct_channels_cleared_after_client_disconnect() {
    with_test_harness(|harness| {
        Box::pin(async move {
            let request = build_network_semi_supervised_request();
            send_stream_request(
                &mut harness.publish.send,
                StreamRequestPayload::SemiSupervised {
                    record_type: RequestStreamRecord::Conn,
                    request,
                },
            )
            .await
            .expect("sending semi-supervised stream request failed");

            let mut stream = harness.publish.conn.accept_uni().await.unwrap();
            let start_msg = receive_semi_supervised_stream_start_message(&mut stream)
                .await
                .unwrap();
            assert_eq!(start_msg, RequestStreamRecord::Conn);

            assert!(
                !harness.stream_direct_channels.read().await.is_empty(),
                "expected stream channels to be registered"
            );

            let _ = stream.stop(quinn::VarInt::from_u32(0));
            drop(stream);
            harness.publish.close(b"client_done").await;

            let key = NetworkKey::new(SENSOR_SEMI_SUPERVISED_ONE, RequestStreamRecord::Conn);
            let payload = gen_conn_raw_event();
            notify_direct_stream(
                &key,
                &payload,
                next_timestamp(),
                SENSOR_SEMI_SUPERVISED_ONE,
                &*harness.stream_direct_channels.read().await,
            )
            .expect("notify_direct_stream failed");

            let deadline = Instant::now() + StdDuration::from_secs(1);
            loop {
                if harness.stream_direct_channels.read().await.is_empty() {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "stream channels not cleared after disconnect"
                );
                tokio::time::sleep(StdDuration::from_millis(10)).await;
            }
        })
    })
    .await;
}

#[tokio::test]
async fn stream_channels_cleared_after_client_disconnect_without_records() {
    with_test_harness(|harness| {
        Box::pin(async move {
            let stream = start_semi_supervised_subscription(
                &mut harness.publish,
                RequestStreamRecord::Conn,
                &[SENSOR_SEMI_SUPERVISED_ONE, SENSOR_SEMI_SUPERVISED_TWO],
            )
            .await;

            assert_eq!(
                registered_target_sensors(&harness.stream_direct_channels).await,
                vec![
                    SENSOR_SEMI_SUPERVISED_ONE.to_string(),
                    SENSOR_SEMI_SUPERVISED_TWO.to_string()
                ],
                "expected the subscription's channel keys to be registered"
            );

            drop(stream);
            harness.publish.close(b"client_done").await;

            // No record is published here: the subscription has to notice the
            // disconnect on its own.
            wait_for_registered_sensors(
                &harness.stream_direct_channels,
                "stream channels not cleared after disconnect",
                <[String]>::is_empty,
            )
            .await;

            // A dead sender left behind would tear down the ingest stream that
            // hit it, so publishing a matching record has to keep succeeding.
            notify_direct_stream(
                &NetworkKey::new(SENSOR_SEMI_SUPERVISED_ONE, RequestStreamRecord::Conn),
                &gen_conn_raw_event(),
                next_timestamp(),
                SENSOR_SEMI_SUPERVISED_ONE,
                &*harness.stream_direct_channels.read().await,
            )
            .expect("notify_direct_stream after disconnect failed");
        })
    })
    .await;
}

#[tokio::test]
async fn stream_channels_cleared_after_cancellation() {
    with_test_harness(|harness| {
        Box::pin(async move {
            let _stream = start_semi_supervised_subscription(
                &mut harness.publish,
                RequestStreamRecord::Conn,
                &[SENSOR_SEMI_SUPERVISED_ONE],
            )
            .await;

            assert_eq!(
                registered_target_sensors(&harness.stream_direct_channels).await,
                vec![SENSOR_SEMI_SUPERVISED_ONE.to_string()],
                "expected the subscription's channel key to be registered"
            );

            harness.server_handle.token.cancel();

            wait_for_registered_sensors(
                &harness.stream_direct_channels,
                "stream channels not cleared after shutdown",
                <[String]>::is_empty,
            )
            .await;

            notify_direct_stream(
                &NetworkKey::new(SENSOR_SEMI_SUPERVISED_ONE, RequestStreamRecord::Conn),
                &gen_conn_raw_event(),
                next_timestamp(),
                SENSOR_SEMI_SUPERVISED_ONE,
                &*harness.stream_direct_channels.read().await,
            )
            .expect("notify_direct_stream after shutdown failed");
        })
    })
    .await;
}

/// Drives the forwarding loop's cancellation branch on its own.
///
/// The end-to-end shutdown does close the subscribing client's connection, but
/// only after the drain, so a whole-server test cannot say whether the
/// subscription ended on its token or on the connection going away. Driving
/// `process_stream` over a bare connection, with a token wired to nothing
/// else, leaves the connection open so only the cancellation branch can end
/// the subscription.
#[tokio::test]
async fn subscription_cancellation_branch_clears_channels_with_the_connection_open() {
    init_crypto();

    let temp_dir = tempfile::tempdir().expect("create publish temp dir");
    let db =
        Database::open(temp_dir.path(), &DbOptions::default()).expect("open publish test database");
    let channels = new_stream_direct_channels();
    let certs = build_test_certs();

    let server = Server::new(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0), &certs);
    let endpoint = Endpoint::server(server.server_config, server.server_address)
        .expect("subscription endpoint");
    let server_addr = endpoint.local_addr().expect("subscription local addr");

    let client_endpoint = init_client();
    let connecting = client_endpoint
        .connect(server_addr, NODE1.server_name())
        .expect("connecting to the subscription endpoint");
    let (server_conn, client_conn) = tokio::join!(
        async {
            endpoint
                .accept()
                .await
                .expect("incoming connection")
                .await
                .expect("server side connection")
        },
        async { connecting.await.expect("client side connection") },
    );

    let token = CancellationToken::new();
    let subscription = tokio::spawn(process_stream(
        db.clone(),
        server_conn.clone(),
        Some(SENSOR_SEMI_SUPERVISED_ONE.to_string()),
        None,
        RequestStreamRecord::Conn,
        RequestSemiSupervisedStream {
            start: 0,
            sensor: Some(vec![SENSOR_SEMI_SUPERVISED_TWO.to_string()]),
        },
        channels.clone(),
        token.clone(),
    ));

    wait_for_registered_sensors(
        &channels,
        "subscription did not register its channel key",
        |sensors| sensors == [SENSOR_SEMI_SUPERVISED_TWO.to_string()],
    )
    .await;

    // Nothing but cancellation may end the subscription, so it has to still be
    // running here — otherwise the cleared map below would prove nothing about
    // the cancellation branch.
    assert!(
        !subscription.is_finished(),
        "the subscription ended before its token was cancelled"
    );

    // The token is level-triggered, so one cancel is enough and the wait is
    // the task returning rather than a poll interval.
    token.cancel();
    tokio::time::timeout(StdDuration::from_secs(5), subscription)
        .await
        .expect("the subscription did not return on cancellation")
        .expect("subscription task panicked")
        .expect("subscription returned an error");

    // Neither side of the connection closed, so the disconnect branch cannot be
    // what ended the loop.
    assert!(
        server_conn.close_reason().is_none(),
        "the connection closed, so this did not isolate the cancellation branch"
    );
    assert_eq!(
        registered_target_sensors(&channels).await,
        Vec::<String>::new(),
        "expected cancellation to clear the subscription's channel key"
    );

    // A dead sender left behind would tear down the ingest stream that hit it.
    notify_direct_stream(
        &NetworkKey::new(SENSOR_SEMI_SUPERVISED_TWO, RequestStreamRecord::Conn),
        &gen_conn_raw_event(),
        next_timestamp(),
        SENSOR_SEMI_SUPERVISED_TWO,
        &*channels.read().await,
    )
    .expect("notify_direct_stream after shutdown failed");

    client_conn.close(0_u32.into(), b"shutdown_branch_done");
    client_endpoint.wait_idle().await;
}

/// A subscription parked in its QUIC write is released by cancellation.
///
/// The realtime forwarding loop races its write against the token, and this is
/// the only thing that can end a subscription whose client has stopped reading:
/// the loop's other cancellation branch is reached between records, and a
/// subscription blocked mid-record never gets there. So the connection is left
/// open, and the client's receive window is left too small for the records
/// queued behind it, which parks the write with nothing but the token able to
/// release it.
#[tokio::test]
async fn subscription_cancellation_releases_a_blocked_quic_send() {
    /// All the client will ever accept on the subscription's stream: enough
    /// for the stream start message, far short of one record. Reading the
    /// window back below grants one more window's worth, which is still short
    /// of a record, so the write stays parked once it is.
    const STREAM_WINDOW: u32 = 64;
    /// Queued behind the parked write, so the loop cannot reach the
    /// cancellation branch at the top by running out of records.
    const RECORDS: usize = 128;

    init_crypto();

    let temp_dir = tempfile::tempdir().expect("create publish temp dir");
    let db =
        Database::open(temp_dir.path(), &DbOptions::default()).expect("open publish test database");
    let channels = new_stream_direct_channels();
    let certs = build_test_certs();

    let server = Server::new(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0), &certs);
    let endpoint = Endpoint::server(server.server_config, server.server_address)
        .expect("blocked send endpoint");
    let server_addr = endpoint.local_addr().expect("blocked send local addr");

    let mut client_config = config_client(&certs).expect("publish test client config");
    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window(quinn::VarInt::from_u32(STREAM_WINDOW));
    transport.keep_alive_interval(Some(StdDuration::from_secs(5)));
    client_config.transport_config(Arc::new(transport));
    let mut client_endpoint =
        Endpoint::client("[::]:0".parse().expect("failed to parse endpoint addr"))
            .expect("failed to create endpoint");
    client_endpoint.set_default_client_config(client_config);

    let connecting = client_endpoint
        .connect(server_addr, NODE1.server_name())
        .expect("connecting to the blocked send endpoint");
    let (server_conn, client_conn) = tokio::join!(
        async {
            endpoint
                .accept()
                .await
                .expect("incoming connection")
                .await
                .expect("server side connection")
        },
        async { connecting.await.expect("client side connection") },
    );

    let token = CancellationToken::new();
    let subscription = tokio::spawn(process_stream(
        db.clone(),
        server_conn.clone(),
        Some(SENSOR_SEMI_SUPERVISED_ONE.to_string()),
        None,
        RequestStreamRecord::Conn,
        RequestSemiSupervisedStream {
            start: 0,
            sensor: Some(vec![SENSOR_SEMI_SUPERVISED_TWO.to_string()]),
        },
        channels.clone(),
        token.clone(),
    ));

    wait_for_registered_sensors(
        &channels,
        "subscription did not register its channel key",
        |sensors| sensors == [SENSOR_SEMI_SUPERVISED_TWO.to_string()],
    )
    .await;

    for _ in 0..RECORDS {
        notify_direct_stream(
            &NetworkKey::new(SENSOR_SEMI_SUPERVISED_TWO, RequestStreamRecord::Conn),
            &gen_conn_raw_event(),
            next_timestamp(),
            SENSOR_SEMI_SUPERVISED_TWO,
            &*channels.read().await,
        )
        .expect("queue a realtime record");
    }

    // Reading the whole window back is what this test waits on rather than a
    // sleep: the client can only be handed that many bytes if the subscription
    // wrote until the window was out, which is the write it has to be parked
    // in. The credit that read returns is one window against the records still
    // queued, so it is parked there again by the time the token fires.
    let mut stream = tokio::time::timeout(StdDuration::from_secs(5), client_conn.accept_uni())
        .await
        .expect("the subscription should have opened its stream")
        .expect("accept the subscription's stream");
    let mut window = vec![0_u8; STREAM_WINDOW as usize];
    tokio::time::timeout(StdDuration::from_secs(5), stream.read_exact(&mut window))
        .await
        .expect("the subscription should have filled the client's receive window")
        .expect("read the filled window");

    token.cancel();
    tokio::time::timeout(StdDuration::from_secs(5), subscription)
        .await
        .expect("a subscription blocked in a QUIC write did not return on cancellation")
        .expect("subscription task panicked")
        .expect("subscription returned an error");

    // Neither side closed, so the disconnect branch cannot be what released
    // the write.
    assert!(
        server_conn.close_reason().is_none(),
        "the connection closed, so this did not isolate the cancellation branch"
    );
    assert_eq!(
        registered_target_sensors(&channels).await,
        Vec::<String>::new(),
        "a subscription released from a blocked write still owes its cleanup"
    );

    client_conn.close(0_u32.into(), b"blocked_send_done");
    client_endpoint.wait_idle().await;
}

#[tokio::test]
async fn stream_channels_cleared_after_quic_send_failure() {
    with_test_harness(|harness| {
        Box::pin(async move {
            let mut stream = start_semi_supervised_subscription(
                &mut harness.publish,
                RequestStreamRecord::Conn,
                &[SENSOR_SEMI_SUPERVISED_ONE, SENSOR_SEMI_SUPERVISED_TWO],
            )
            .await;

            assert_eq!(
                registered_target_sensors(&harness.stream_direct_channels).await,
                vec![
                    SENSOR_SEMI_SUPERVISED_ONE.to_string(),
                    SENSOR_SEMI_SUPERVISED_TWO.to_string()
                ],
                "expected the subscription's channel keys to be registered"
            );

            // Refusing the uni stream makes the subscription's next write to it
            // fail while the connection itself stays open.
            let _ = stream.stop(quinn::VarInt::from_u32(0));

            // The write fails only once `STOP_SENDING` has reached the server,
            // so keep publishing until the subscription notices, bounded by a
            // deadline. Publishing stays successful either way: before the
            // failure the subscription's senders are live, and afterwards its
            // keys are gone.
            let deadline = Instant::now() + StdDuration::from_secs(5);
            loop {
                let sensors = registered_target_sensors(&harness.stream_direct_channels).await;
                if sensors.is_empty() {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "stream channels not cleared after a failed QUIC send; \
                     registered target sensors: {sensors:?}"
                );
                notify_direct_stream(
                    &NetworkKey::new(SENSOR_SEMI_SUPERVISED_ONE, RequestStreamRecord::Conn),
                    &gen_conn_raw_event(),
                    next_timestamp(),
                    SENSOR_SEMI_SUPERVISED_ONE,
                    &*harness.stream_direct_channels.read().await,
                )
                .expect("notify_direct_stream failed");
                tokio::time::sleep(StdDuration::from_millis(10)).await;
            }

            // The failed subscription leaves the connection and its request
            // loop intact, so a fresh subscription is still dispatched on it.
            let mut second_stream = start_semi_supervised_subscription(
                &mut harness.publish,
                RequestStreamRecord::Conn,
                &[SENSOR_SEMI_SUPERVISED_ONE],
            )
            .await;
            assert_receives_direct_record(
                &mut second_stream,
                &harness.stream_direct_channels,
                SENSOR_SEMI_SUPERVISED_ONE,
                RequestStreamRecord::Conn,
            )
            .await;
        })
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn stream_channels_cleared_when_time_series_replay_fails() {
    with_log_capture(|log_capture| async move {
        with_test_harness(|harness| {
            Box::pin(async move {
                // A log record carries no addresses, so replaying it fails
                // after the subscription has registered its channel keys.
                let log_store = harness.db.log_store().expect("log store");
                insert_log_raw_event(
                    &log_store,
                    SENSOR_TIME_SERIES_GENERATOR_THREE,
                    LOG_KIND,
                    next_timestamp(),
                );

                let request = RequestTimeSeriesGeneratorStream {
                    start: 0,
                    id: generator_stream_id(POLICY_ID),
                    src_ip: None,
                    dst_ip: None,
                    sensor: Some(SENSOR_TIME_SERIES_GENERATOR_THREE.to_string()),
                };
                send_stream_request(
                    &mut harness.publish.send,
                    StreamRequestPayload::TimeSeriesGenerator {
                        record_type: RequestStreamRecord::Log,
                        request,
                    },
                )
                .await
                .expect("sending time series generator stream request failed");

                // The subscription's own task name carries the failure, so a
                // reader can tell which of several live subscriptions it came
                // from.
                assert_log_contains(
                    &log_capture,
                    "publish-stream-src3-Log-1/0 failed: Failed to deserialize database data",
                )
                .await;

                // The failing subscription removes its keys before returning,
                // so the error is logged only after cleanup has run.
                assert_eq!(
                    registered_target_sensors(&harness.stream_direct_channels).await,
                    Vec::<String>::new(),
                    "expected no channel keys to survive the failed replay"
                );
            })
        })
        .await;
    })
    .await;
}

// Each hook belongs to one harness's channel map, so concurrent tests cannot
// pause each other's subscriptions. Remove it before awaiting either signal.
type StartMessageHook = (oneshot::Sender<()>, oneshot::Receiver<()>);
static START_MESSAGE_HOOKS: OnceLock<StdMutex<HashMap<usize, StartMessageHook>>> = OnceLock::new();

pub(super) async fn pause_before_start_message(channels: &StreamDirectChannels) {
    let hook = START_MESSAGE_HOOKS
        .get_or_init(StdMutex::default)
        .lock()
        .unwrap()
        .remove(&(Arc::as_ptr(channels) as usize));
    if let Some((paused, resume)) = hook {
        paused.send(()).unwrap();
        resume.await.unwrap();
    }
}

// Keyed by the request's stream id, which is all `start_stream` has to tell
// subscriptions apart; a test that installs one uses an id no other test uses.
static REPLAY_END_HOOKS: OnceLock<StdMutex<HashMap<String, StartMessageHook>>> = OnceLock::new();

pub(super) async fn pause_before_replay_end(id: Option<&str>) {
    let Some(id) = id else { return };
    let hook = REPLAY_END_HOOKS
        .get_or_init(StdMutex::default)
        .lock()
        .unwrap()
        .remove(id);
    if let Some((paused, resume)) = hook {
        paused.send(()).unwrap();
        resume.await.unwrap();
    }
}

async fn store_conn_and_notify(
    db: &Database,
    channels: &crate::comm::StreamDirectChannelMap,
    timestamp: i64,
    payload: &[u8],
) {
    let sensor = SENSOR_TIME_SERIES_GENERATOR_THREE;
    let key = crate::storage::StorageKey::builder()
        .start_key(sensor)
        .end_key(timestamp)
        .build();
    let (stored, notified) = crate::comm::ingest::store_and_notify(
        &db.conn_store().unwrap(),
        &key.key(),
        payload,
        timestamp,
        true,
        Some((
            &NetworkKey::new(sensor, RequestStreamRecord::Conn),
            channels,
        )),
        sensor,
    )
    .await
    .unwrap();
    assert_eq!(stored, crate::storage::UniqueAppend::Stored(timestamp));
    notified.unwrap();
}

async fn request_conn_subscription(client: &mut TestClient) {
    send_stream_request(
        &mut client.send,
        StreamRequestPayload::TimeSeriesGenerator {
            record_type: RequestStreamRecord::Conn,
            request: build_network_time_series_generator_request(),
        },
    )
    .await
    .unwrap();
}

async fn receive_conn_subscription(client: &TestClient) -> RecvStream {
    let mut stream = client.conn.accept_uni().await.unwrap();
    assert_eq!(
        receive_time_series_generator_stream_start_message(&mut stream)
            .await
            .unwrap(),
        generator_stream_start(POLICY_ID)
    );
    stream
}

async fn next_generator_data(stream: &mut RecvStream) -> TimeSeriesGeneratorData {
    tokio::time::timeout(
        StdDuration::from_secs(10),
        receive_time_series_generator_data(stream),
    )
    .await
    .expect("subscription must deliver the next frame")
    .unwrap()
}

async fn assert_next_conn(stream: &mut RecvStream, timestamp: i64, payload: &[u8]) {
    assert_eq!(
        next_generator_data(stream).await,
        TimeSeriesGeneratorData::Event {
            record: payload.to_vec(),
            timestamp,
        }
    );
}

/// Asserts that the next frame is the replay-end frame of a request whose
/// start time is `start`.
async fn assert_replay_end(stream: &mut RecvStream, start: i64) {
    assert_eq!(
        next_generator_data(stream).await,
        TimeSeriesGeneratorData::ReplayEnd { timestamp: start }
    );
}

#[tokio::test]
async fn time_series_generator_delivers_late_realtime_records() {
    with_test_harness(|harness| {
        Box::pin(async move {
            let sensor = SENSOR_TIME_SERIES_GENERATOR_THREE;
            let first = insert_conn_stream(&harness.db, sensor, 100);
            let last = insert_conn_stream(&harness.db, sensor, 200);
            request_conn_subscription(&mut harness.publish).await;
            let mut stream = receive_conn_subscription(&harness.publish).await;
            assert_next_conn(&mut stream, 100, &first).await;
            assert_next_conn(&mut stream, 200, &last).await;
            assert_replay_end(
                &mut stream,
                build_network_time_series_generator_request().start,
            )
            .await;

            // Stored after the snapshot, even though its timestamp precedes replay's end.
            let late = gen_conn_raw_event();
            store_conn_and_notify(
                &harness.db,
                &*harness.stream_direct_channels.read().await,
                150,
                &late,
            )
            .await;
            let marker = gen_dns_raw_event();
            store_conn_and_notify(
                &harness.db,
                &*harness.stream_direct_channels.read().await,
                201,
                &marker,
            )
            .await;
            assert_next_conn(&mut stream, 150, &late).await;
            assert_next_conn(&mut stream, 201, &marker).await;

            // Realtime eligibility also has no lower bound at the replay start_time.
            store_conn_and_notify(
                &harness.db,
                &*harness.stream_direct_channels.read().await,
                -1,
                &late,
            )
            .await;
            assert_next_conn(&mut stream, -1, &late).await;
        })
    })
    .await;
}

#[tokio::test]
async fn time_series_generator_does_not_duplicate_record_before_start_message() {
    with_test_harness(|harness| {
        Box::pin(async move {
            let initial = insert_conn_stream(&harness.db, SENSOR_TIME_SERIES_GENERATOR_THREE, 100);
            let (paused_tx, paused_rx) = oneshot::channel();
            let (resume_tx, resume_rx) = oneshot::channel();
            START_MESSAGE_HOOKS
                .get_or_init(StdMutex::default)
                .lock()
                .unwrap()
                .insert(
                    Arc::as_ptr(&harness.stream_direct_channels) as usize,
                    (paused_tx, resume_rx),
                );
            request_conn_subscription(&mut harness.publish).await;
            tokio::time::timeout(StdDuration::from_secs(10), paused_rx)
                .await
                .unwrap()
                .unwrap();
            let record = gen_conn_raw_event();
            // The hook is outside the write guard: storage can complete while paused.
            tokio::time::timeout(StdDuration::from_secs(10), async {
                store_conn_and_notify(
                    &harness.db,
                    &*harness.stream_direct_channels.read().await,
                    200,
                    &record,
                )
                .await;
            })
            .await
            .unwrap();
            resume_tx.send(()).unwrap();
            let mut stream = receive_conn_subscription(&harness.publish).await;
            assert_next_conn(&mut stream, 100, &initial).await;
            assert_replay_end(
                &mut stream,
                build_network_time_series_generator_request().start,
            )
            .await;
            assert_next_conn(&mut stream, 200, &record).await;
            let marker = gen_dns_raw_event();
            store_conn_and_notify(
                &harness.db,
                &*harness.stream_direct_channels.read().await,
                201,
                &marker,
            )
            .await;
            assert_next_conn(&mut stream, 201, &marker).await;
        })
    })
    .await;
}

#[tokio::test]
async fn time_series_generator_serializes_snapshot_with_store_and_notification() {
    with_test_harness(|harness| {
        Box::pin(async move {
            let channels = harness.stream_direct_channels.read().await;
            request_conn_subscription(&mut harness.publish).await;
            tokio::time::timeout(StdDuration::from_secs(10), async {
                while harness.stream_direct_channels.try_read().is_ok() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("subscription writer must wait for the ingest read guard");
            let record = gen_conn_raw_event();
            store_conn_and_notify(&harness.db, &channels, 200, &record).await;
            drop(channels);
            let mut stream = receive_conn_subscription(&harness.publish).await;
            assert_next_conn(&mut stream, 200, &record).await;
            assert_replay_end(
                &mut stream,
                build_network_time_series_generator_request().start,
            )
            .await;
            let marker = gen_dns_raw_event();
            store_conn_and_notify(
                &harness.db,
                &*harness.stream_direct_channels.read().await,
                201,
                &marker,
            )
            .await;
            assert_next_conn(&mut stream, 201, &marker).await;
        })
    })
    .await;
}

/// Builds a `Conn` generator request for `SENSOR_TIME_SERIES_GENERATOR_THREE`
/// with a start time other than zero, so a replay-end frame carrying the
/// request's start cannot be mistaken for one carrying a default.
fn conn_generator_request(id: u32, start: i64) -> RequestTimeSeriesGeneratorStream {
    RequestTimeSeriesGeneratorStream {
        start,
        id: generator_stream_id(id),
        ..build_network_time_series_generator_request()
    }
}

async fn subscribe_conn_generator(
    client: &mut TestClient,
    request: RequestTimeSeriesGeneratorStream,
) -> RecvStream {
    let id = request.id.clone();
    send_stream_request(
        &mut client.send,
        StreamRequestPayload::TimeSeriesGenerator {
            record_type: RequestStreamRecord::Conn,
            request,
        },
    )
    .await
    .unwrap();
    let mut stream = client.conn.accept_uni().await.unwrap();
    let start = receive_time_series_generator_stream_start_message(&mut stream)
        .await
        .unwrap();
    assert_eq!(format!("{}/{}", start.policy_id, start.order), id);
    stream
}

#[tokio::test]
async fn time_series_generator_sends_replay_end_after_replayed_records() {
    const START: i64 = 50;
    with_test_harness(|harness| {
        Box::pin(async move {
            let sensor = SENSOR_TIME_SERIES_GENERATOR_THREE;
            // Before the start time, so not replayed.
            insert_conn_stream(&harness.db, sensor, 10);
            let first = insert_conn_stream(&harness.db, sensor, 100);
            let last = insert_conn_stream(&harness.db, sensor, 200);
            let mut stream =
                subscribe_conn_generator(&mut harness.publish, conn_generator_request(11, START))
                    .await;
            assert_next_conn(&mut stream, 100, &first).await;
            assert_next_conn(&mut stream, 200, &last).await;
            assert_replay_end(&mut stream, START).await;

            let realtime = gen_conn_raw_event();
            store_conn_and_notify(
                &harness.db,
                &*harness.stream_direct_channels.read().await,
                300,
                &realtime,
            )
            .await;
            assert_next_conn(&mut stream, 300, &realtime).await;
        })
    })
    .await;
}

#[tokio::test]
async fn time_series_generator_sends_replay_end_when_nothing_is_stored() {
    const START: i64 = 50;
    with_test_harness(|harness| {
        Box::pin(async move {
            let mut stream =
                subscribe_conn_generator(&mut harness.publish, conn_generator_request(12, START))
                    .await;
            assert_replay_end(&mut stream, START).await;

            let realtime = gen_conn_raw_event();
            store_conn_and_notify(
                &harness.db,
                &*harness.stream_direct_channels.read().await,
                300,
                &realtime,
            )
            .await;
            assert_next_conn(&mut stream, 300, &realtime).await;
        })
    })
    .await;
}

#[tokio::test]
async fn time_series_generator_sends_replay_end_when_ip_filter_drops_every_record() {
    const START: i64 = 50;
    with_test_harness(|harness| {
        Box::pin(async move {
            let sensor = SENSOR_TIME_SERIES_GENERATOR_THREE;
            insert_conn_stream(&harness.db, sensor, 100);
            insert_conn_stream(&harness.db, sensor, 200);
            // The stored records run 192.168.4.76 -> 31.3.245.133.
            let request = RequestTimeSeriesGeneratorStream {
                src_ip: Some("10.0.0.1".parse::<IpAddr>().unwrap()),
                dst_ip: Some("10.0.0.2".parse::<IpAddr>().unwrap()),
                ..conn_generator_request(13, START)
            };
            let mut stream = subscribe_conn_generator(&mut harness.publish, request).await;
            assert_replay_end(&mut stream, START).await;

            let realtime = gen_conn_raw_event();
            store_conn_and_notify(
                &harness.db,
                &*harness.stream_direct_channels.read().await,
                300,
                &realtime,
            )
            .await;
            assert_next_conn(&mut stream, 300, &realtime).await;
        })
    })
    .await;
}

#[tokio::test]
async fn time_series_generator_delivers_record_notified_during_replay_after_replay_end() {
    const START: i64 = 50;
    const ID: u32 = 14;
    with_test_harness(|harness| {
        Box::pin(async move {
            let sensor = SENSOR_TIME_SERIES_GENERATOR_THREE;
            let first = insert_conn_stream(&harness.db, sensor, 100);
            let last = insert_conn_stream(&harness.db, sensor, 200);
            let (paused_tx, paused_rx) = oneshot::channel();
            let (resume_tx, resume_rx) = oneshot::channel();
            REPLAY_END_HOOKS
                .get_or_init(StdMutex::default)
                .lock()
                .unwrap()
                .insert(generator_stream_id(ID), (paused_tx, resume_rx));

            let mut stream =
                subscribe_conn_generator(&mut harness.publish, conn_generator_request(ID, START))
                    .await;
            assert_next_conn(&mut stream, 100, &first).await;
            assert_next_conn(&mut stream, 200, &last).await;
            tokio::time::timeout(StdDuration::from_secs(10), paused_rx)
                .await
                .unwrap()
                .unwrap();

            // Replay has sent every stored record but not the replay-end
            // frame yet; this record goes to the subscription's channel.
            let during = gen_conn_raw_event();
            store_conn_and_notify(
                &harness.db,
                &*harness.stream_direct_channels.read().await,
                150,
                &during,
            )
            .await;
            resume_tx.send(()).unwrap();

            assert_replay_end(&mut stream, START).await;
            assert_next_conn(&mut stream, 150, &during).await;
            let marker = gen_dns_raw_event();
            store_conn_and_notify(
                &harness.db,
                &*harness.stream_direct_channels.read().await,
                201,
                &marker,
            )
            .await;
            // The marker following directly shows the record was neither
            // duplicated nor followed by a second replay-end frame.
            assert_next_conn(&mut stream, 201, &marker).await;
        })
    })
    .await;
}

#[tokio::test]
async fn time_series_generator_cancelled_before_replay_end_runs_cleanup() {
    const START: i64 = 50;
    const ID: u32 = 15;
    with_test_harness(|harness| {
        Box::pin(async move {
            let sensor = SENSOR_TIME_SERIES_GENERATOR_THREE;
            let first = insert_conn_stream(&harness.db, sensor, 100);
            let (paused_tx, paused_rx) = oneshot::channel();
            // Held to the end: cancellation, not a resume, must end the pause.
            let (_resume_tx, resume_rx) = oneshot::channel();
            REPLAY_END_HOOKS
                .get_or_init(StdMutex::default)
                .lock()
                .unwrap()
                .insert(generator_stream_id(ID), (paused_tx, resume_rx));

            let mut stream =
                subscribe_conn_generator(&mut harness.publish, conn_generator_request(ID, START))
                    .await;
            assert_next_conn(&mut stream, 100, &first).await;
            tokio::time::timeout(StdDuration::from_secs(10), paused_rx)
                .await
                .unwrap()
                .unwrap();

            // Queued in the subscription's channel while replay-end is pending.
            let queued = gen_conn_raw_event();
            store_conn_and_notify(
                &harness.db,
                &*harness.stream_direct_channels.read().await,
                150,
                &queued,
            )
            .await;

            harness.server_handle.token.cancel();
            wait_for_registered_sensors(
                &harness.stream_direct_channels,
                "the subscription's cleanup did not run after cancellation",
                <[String]>::is_empty,
            )
            .await;

            // The stream ends with neither the replay-end frame nor the
            // queued realtime record.
            let next = tokio::time::timeout(
                StdDuration::from_secs(10),
                receive_time_series_generator_data(&mut stream),
            )
            .await
            .expect("the cancelled subscription's stream must end");
            assert!(
                next.is_err(),
                "unexpected frame after cancellation: {next:?}"
            );
        })
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn time_series_generator_replay_end_write_failure_ends_subscription() {
    const START: i64 = 50;
    const FAILING_ID: u32 = 16;
    const WITNESS_ID: u32 = 17;
    with_log_capture(|log_capture| async move {
        with_test_harness(|harness| {
            Box::pin(async move {
                let (paused_tx, paused_rx) = oneshot::channel();
                let (resume_tx, resume_rx) = oneshot::channel();
                REPLAY_END_HOOKS
                    .get_or_init(StdMutex::default)
                    .lock()
                    .unwrap()
                    .insert(generator_stream_id(FAILING_ID), (paused_tx, resume_rx));

                let _failing = subscribe_conn_generator(
                    &mut harness.publish,
                    conn_generator_request(FAILING_ID, START),
                )
                .await;
                tokio::time::timeout(StdDuration::from_secs(10), paused_rx)
                    .await
                    .unwrap()
                    .unwrap();

                // A second subscription on the same connection reaches the
                // realtime loop, which ends and cleans up once the server
                // sees the connection close. That is the signal that the
                // paused subscription's next write can only fail.
                let mut witness = subscribe_conn_generator(
                    &mut harness.publish,
                    conn_generator_request(WITNESS_ID, START),
                )
                .await;
                assert_replay_end(&mut witness, START).await;
                assert_eq!(
                    registered_target_sensors(&harness.stream_direct_channels).await,
                    vec![SENSOR_TIME_SERIES_GENERATOR_THREE.to_string(); 2]
                );

                harness.publish.conn.close(0_u32.into(), b"");
                wait_for_registered_sensors(
                    &harness.stream_direct_channels,
                    "the witness subscription did not observe the closed connection",
                    |sensors| sensors.len() == 1,
                )
                .await;
                resume_tx.send(()).unwrap();

                // The failed replay-end write ends the subscription the way a
                // failed replayed record does: reported under its task name,
                // after its cleanup has run.
                assert_log_contains(
                    &log_capture,
                    "publish-stream-src3-Conn-16/0 failed: Failed to write the time series generator replay-end frame",
                )
                .await;
                assert_eq!(
                    registered_target_sensors(&harness.stream_direct_channels).await,
                    Vec::<String>::new(),
                    "expected no channel keys to survive the failed replay-end write"
                );
            })
        })
        .await;
    })
    .await;
}

#[tokio::test]
async fn semi_supervised_delivers_negative_timestamps() {
    with_test_harness(|harness| {
        Box::pin(async move {
            let sensor = SENSOR_SEMI_SUPERVISED_ONE;
            let mut stream = start_semi_supervised_subscription(
                &mut harness.publish,
                RequestStreamRecord::Conn,
                &[sensor],
            )
            .await;
            let payload = gen_conn_raw_event();
            {
                let channels = harness.stream_direct_channels.read().await;
                for timestamp in [-1, 1] {
                    notify_direct_stream(
                        &NetworkKey::new(sensor, RequestStreamRecord::Conn),
                        &payload,
                        timestamp,
                        sensor,
                        &channels,
                    )
                    .unwrap();
                }
            }
            for expected in [-1, 1] {
                let received = tokio::time::timeout(
                    StdDuration::from_secs(10),
                    receive_semi_supervised_data(&mut stream),
                )
                .await
                .expect("semi-supervised record must arrive")
                .unwrap();
                let (timestamp, received_sensor, received_payload) =
                    decode_semi_supervised_frame(&received);
                assert_eq!(timestamp, expected);
                assert_eq!(received_sensor, sensor);
                assert_eq!(received_payload, payload);
            }
        })
    })
    .await;
}

#[tokio::test]
async fn cleanup_keeps_channel_key_taken_over_by_newer_subscription() {
    with_test_harness(|harness| {
        Box::pin(async move {
            // The first subscription registers both sensors.
            let first_stream = start_semi_supervised_subscription(
                &mut harness.publish,
                RequestStreamRecord::Conn,
                &[SENSOR_SEMI_SUPERVISED_ONE, SENSOR_SEMI_SUPERVISED_TWO],
            )
            .await;

            // The second one uses the same certificate, so its key for
            // `SENSOR_SEMI_SUPERVISED_ONE` replaces the first one's entry.
            let mut second_client = TestClient::new(harness.server_addr, NODE1.server_name()).await;
            let mut second_stream = start_semi_supervised_subscription(
                &mut second_client,
                RequestStreamRecord::Conn,
                &[SENSOR_SEMI_SUPERVISED_ONE],
            )
            .await;

            drop(first_stream);
            harness.publish.close(b"first_subscription_done").await;

            // The first subscription owns only the second sensor's entry by
            // now, so that is the only one its cleanup may remove.
            wait_for_registered_sensors(
                &harness.stream_direct_channels,
                "first subscription did not clean up its own channel key",
                |sensors| sensors.len() == 1 && sensors[0] == SENSOR_SEMI_SUPERVISED_ONE,
            )
            .await;

            assert_receives_direct_record(
                &mut second_stream,
                &harness.stream_direct_channels,
                SENSOR_SEMI_SUPERVISED_ONE,
                RequestStreamRecord::Conn,
            )
            .await;

            second_client.close(b"second_subscription_done").await;
        })
    })
    .await;
}

#[tokio::test]
async fn concurrent_subscriptions_remove_only_their_own_channel_keys() {
    with_test_harness(|harness| {
        Box::pin(async move {
            let first_stream = start_semi_supervised_subscription(
                &mut harness.publish,
                RequestStreamRecord::Conn,
                &[SENSOR_SEMI_SUPERVISED_ONE],
            )
            .await;

            let mut second_client = TestClient::new(harness.server_addr, NODE1.server_name()).await;
            let mut second_stream = start_semi_supervised_subscription(
                &mut second_client,
                RequestStreamRecord::Conn,
                &[SENSOR_SEMI_SUPERVISED_TWO],
            )
            .await;

            assert_eq!(
                registered_target_sensors(&harness.stream_direct_channels).await,
                vec![
                    SENSOR_SEMI_SUPERVISED_ONE.to_string(),
                    SENSOR_SEMI_SUPERVISED_TWO.to_string()
                ],
                "expected both subscriptions to be registered"
            );

            drop(first_stream);
            harness.publish.close(b"first_subscription_done").await;

            wait_for_registered_sensors(
                &harness.stream_direct_channels,
                "first subscription did not clean up its own channel key",
                |sensors| sensors.len() == 1 && sensors[0] == SENSOR_SEMI_SUPERVISED_TWO,
            )
            .await;

            assert_receives_direct_record(
                &mut second_stream,
                &harness.stream_direct_channels,
                SENSOR_SEMI_SUPERVISED_TWO,
                RequestStreamRecord::Conn,
            )
            .await;

            second_client.close(b"second_subscription_done").await;
        })
    })
    .await;
}

#[tokio::test]
async fn request_stream_dispatches_while_a_subscription_is_running() {
    with_test_harness(|harness| {
        Box::pin(async move {
            // The first subscription now runs for its whole lifetime inside the
            // task `request_stream` spawned for it, so the request loop has to
            // stay free to dispatch the next request on the same connection.
            let mut first_stream = start_semi_supervised_subscription(
                &mut harness.publish,
                RequestStreamRecord::Conn,
                &[SENSOR_SEMI_SUPERVISED_ONE],
            )
            .await;

            let mut second_stream = start_semi_supervised_subscription(
                &mut harness.publish,
                RequestStreamRecord::Conn,
                &[SENSOR_SEMI_SUPERVISED_TWO],
            )
            .await;

            assert_eq!(
                registered_target_sensors(&harness.stream_direct_channels).await,
                vec![
                    SENSOR_SEMI_SUPERVISED_ONE.to_string(),
                    SENSOR_SEMI_SUPERVISED_TWO.to_string()
                ],
                "expected both subscriptions on the connection to be registered"
            );

            // Both subscriptions are still live and each delivers to its own
            // client stream.
            assert_receives_direct_record(
                &mut second_stream,
                &harness.stream_direct_channels,
                SENSOR_SEMI_SUPERVISED_TWO,
                RequestStreamRecord::Conn,
            )
            .await;
            assert_receives_direct_record(
                &mut first_stream,
                &harness.stream_direct_channels,
                SENSOR_SEMI_SUPERVISED_ONE,
                RequestStreamRecord::Conn,
            )
            .await;
        })
    })
    .await;
}

#[tokio::test]
async fn request_raw_events() {
    const SENSOR: &str = "src 1";

    with_test_harness(|harness| {
        Box::pin(async move {
            let cases = network_raw_event_cases();
            assert_raw_event_cases(&harness.publish, &harness.db, SENSOR, &cases).await;
        })
    })
    .await;
}

#[tokio::test]
async fn request_raw_events_sysmon() {
    const SENSOR: &str = "src 1";

    with_test_harness(|harness| {
        Box::pin(async move {
            let cases = sysmon_raw_event_cases();
            assert_raw_event_cases(&harness.publish, &harness.db, SENSOR, &cases).await;
        })
    })
    .await;
}

#[tokio::test]
async fn request_raw_events_netflow() {
    const SENSOR: &str = "src 1";

    with_test_harness(|harness| {
        Box::pin(async move {
            let cases = netflow_raw_event_cases();
            assert_raw_event_cases(&harness.publish, &harness.db, SENSOR, &cases).await;
        })
    })
    .await;
}

#[tokio::test]
async fn request_raw_events_with_unknown_kind_falls_back_to_log() {
    const SENSOR: &str = "src 1";

    with_test_harness(|harness| {
        Box::pin(async move {
            let timestamp = next_timestamp();
            let ser_body = insert_log_raw_event_case(&harness.db, SENSOR, timestamp);
            let expected = build_log_raw_expected(&ser_body, timestamp, SENSOR);

            let mut result_data =
                fetch_raw_data(&harness.publish, "not-a-kind", SENSOR, timestamp).await;

            assert_eq!(result_data.len(), 1, "unexpected raw data count");
            assert_eq!(result_data[0].0, timestamp);
            assert_eq!(&result_data[0].1, SENSOR);
            validate_log_payload(&result_data[0].2, SENSOR, timestamp, &ser_body);
            assert_eq!(
                expected,
                bincode::serialize(&Some(result_data.pop().unwrap())).unwrap()
            );
        })
    })
    .await;
}

#[tokio::test]
async fn request_raw_events_log() {
    const SENSOR: &str = "src 1";

    with_test_harness(|harness| {
        Box::pin(async move {
            let case = log_raw_event_case();
            let (timestamp, expected, ser_body) = prepare_raw_event(&harness.db, SENSOR, &case);

            let mut result_data =
                fetch_raw_data(&harness.publish, case.kind, SENSOR, timestamp).await;

            assert_eq!(result_data.len(), 1, "Failed for kind: {}", case.kind);
            assert_eq!(result_data[0].0, timestamp);
            assert_eq!(&result_data[0].1, SENSOR);
            if let Some(validator) = case.validate_payload {
                validator(&result_data[0].2, SENSOR, timestamp, &ser_body);
            }
            assert_eq!(
                expected,
                bincode::serialize(&Some(result_data.pop().unwrap())).unwrap()
            );
        })
    })
    .await;
}

#[tokio::test]
async fn request_raw_events_periodic_time_series() {
    with_test_harness(|harness| {
        Box::pin(async move {
            let case = periodic_time_series_raw_event_case();
            let (timestamp, expected, _ser_body) =
                prepare_raw_event(&harness.db, TIME_SERIES_POLICY_ID, &case);

            let mut result_data = fetch_raw_data_with_payload::<Vec<f64>>(
                &harness.publish,
                case.kind,
                TIME_SERIES_POLICY_ID,
                timestamp,
            )
            .await;

            assert_eq!(result_data.len(), 1, "Failed for kind: {}", case.kind);
            assert_eq!(result_data[0].0, timestamp);
            assert_eq!(&result_data[0].1, TIME_SERIES_POLICY_ID);
            assert_eq!(
                expected,
                bincode::serialize(&Some(result_data.pop().unwrap())).unwrap()
            );
        })
    })
    .await;
}

#[tokio::test]
#[serial_test::serial(publish_cluster)]
async fn request_range_data_with_network_kinds_giganto_cluster() {
    const SENSOR: &str = "ingest src 2";

    request_range_data_on_cluster_network(SENSOR, |db| prepare_network_range_cases(db, SENSOR))
        .await;
}

#[tokio::test]
#[serial_test::serial(publish_cluster)]
async fn request_range_data_with_periodic_time_series_giganto_cluster() {
    let context = setup_cluster_with_cases(|node2_db| {
        prepare_periodic_time_series_range_cases(
            node2_db,
            TIME_SERIES_POLICY_ID,
            "periodic_time_series",
        )
    })
    .await;
    let publish = &context.publish;
    let request = build_range_request(TIME_SERIES_POLICY_ID, "periodic_time_series");

    // Node 2 holds the series, and node 1 does not fetch it from its peer.
    let result_data = publish
        .send_range_request::<(i64, String, Vec<f64>)>(RANGE_MESSAGE_CODE, request.clone())
        .await;
    assert_eq!(result_data, vec![None], "only the terminator is expected");

    // Once node 1 holds a point of its own, it returns that point alone.
    let local_cases = prepare_periodic_time_series_range_cases(
        &context.node1_db,
        TIME_SERIES_POLICY_ID,
        "periodic_time_series",
    );
    let result_data = publish
        .send_range_request::<(i64, String, Vec<f64>)>(RANGE_MESSAGE_CODE, request.clone())
        .await;
    for case in &local_cases {
        assert_range_result_common(
            &result_data,
            &request,
            case.expected_payload.as_slice(),
            case.expected_done.as_slice(),
            case.min_data,
            case.kind,
        );
    }
    assert_eq!(result_data.len(), 2, "one local point and the terminator");

    publish.close(b"publish_range_time_series_done").await;
    context.shutdown().await;
}

#[tokio::test]
#[serial_test::serial(publish_cluster)]
async fn request_raw_events_giganto_cluster() {
    const SENSOR: &str = "src 2";

    let mut context = setup_cluster_with_cases(|node2_db| {
        let cases = cluster_raw_event_cases();
        cases
            .iter()
            .map(|case| {
                let (timestamp, expected, _ser_body) = prepare_raw_event(node2_db, SENSOR, case);
                RawEventClusterCase {
                    kind: case.kind,
                    timestamp,
                    expected,
                }
            })
            .collect()
    })
    .await;
    let publish = &context.publish;
    let prepared_cases = std::mem::take(&mut context.cases);

    for RawEventClusterCase {
        kind,
        timestamp,
        expected,
    } in prepared_cases
    {
        let mut result_data = fetch_raw_data(publish, kind, SENSOR, timestamp).await;

        assert_eq!(result_data.len(), 1, "Failed for kind: {kind}");
        assert_eq!(result_data[0].0, timestamp);
        assert_eq!(&result_data[0].1, SENSOR);
        assert_eq!(
            expected,
            bincode::serialize(&Some(result_data.pop().unwrap())).unwrap()
        );
    }

    publish.close(b"publish_raw_events_done").await;
    context.shutdown().await;
}

#[tokio::test]
#[serial_test::serial(publish_cluster)]
async fn request_raw_events_periodic_time_series_giganto_cluster() {
    let case = periodic_time_series_raw_event_case();
    let context = setup_cluster_with_cases(|node2_db| {
        let (timestamp, _expected, _ser_body) =
            prepare_raw_event(node2_db, TIME_SERIES_POLICY_ID, &case);
        vec![timestamp]
    })
    .await;
    let publish = &context.publish;

    // Node 2 holds the event, and node 1 does not fetch it from its peer:
    // the response is the terminator alone.
    for &peer_timestamp in &context.cases {
        let result_data = fetch_raw_data_with_payload::<Vec<f64>>(
            publish,
            case.kind,
            TIME_SERIES_POLICY_ID,
            peer_timestamp,
        )
        .await;
        assert!(result_data.is_empty(), "unexpected data: {result_data:?}");
    }

    let (timestamp, expected, _ser_body) =
        prepare_raw_event(&context.node1_db, TIME_SERIES_POLICY_ID, &case);
    let mut result_data = fetch_raw_data_with_payload::<Vec<f64>>(
        publish,
        case.kind,
        TIME_SERIES_POLICY_ID,
        timestamp,
    )
    .await;
    assert_eq!(result_data.len(), 1, "Failed for kind: {}", case.kind);
    assert_eq!(result_data[0].0, timestamp);
    assert_eq!(&result_data[0].1, TIME_SERIES_POLICY_ID);
    assert_eq!(
        expected,
        bincode::serialize(&Some(result_data.pop().unwrap())).unwrap()
    );

    publish.close(b"publish_raw_time_series_done").await;
    context.shutdown().await;
}

#[tokio::test]
async fn process_raw_events_errors_when_peer_handshake_fails() {
    init_crypto();
    const SENSOR: &str = "raw_peer_handshake_fail";

    let temp_dir = tempfile::tempdir().unwrap();
    let db = Database::open(temp_dir.path(), &DbOptions::default()).unwrap();
    let store = db.conn_store().unwrap();

    let peer_certs = NODE2.build_certs();
    let peer_server =
        setup_peer_handshake_mismatch_server(peer_certs, ">=99.0.0", Ipv4Addr::LOCALHOST.into())
            .await;

    let ingest_sensors = build_ingest_sensors_from_list(&[]);
    let peers = build_peers_for_sensor(SENSOR, peer_server.addr);
    let peer_idents = build_peer_idents(peer_server.addr, NODE2.server_name());
    let certs = build_test_certs();
    let tls_watch = build_test_tls_watch(&certs);

    let (mut send, _client_conn) = open_range_stream("raw.peer.handshake").await;

    let request = RequestRawData {
        kind: "conn".to_string(),
        input: vec![(SENSOR.to_string(), vec![next_timestamp()])],
    };

    let err = super::process_raw_events::<Conn, u8>(
        &mut send,
        store,
        request,
        ingest_sensors,
        peers,
        peer_idents,
        &tls_watch,
        &CancellationToken::new(),
    )
    .await
    .expect_err("process_raw_events should fail when peer handshake fails");
    assert_eq!(err.to_string(), "Cannot receive a message");
}

#[tokio::test]
async fn process_raw_events_errors_when_peer_name_missing() {
    init_crypto();
    const SENSOR: &str = "raw_peer_missing_ident";

    let temp_dir = tempfile::tempdir().unwrap();
    let db = Database::open(temp_dir.path(), &DbOptions::default()).unwrap();
    let store = db.conn_store().unwrap();

    let peer_certs = NODE2.build_certs();
    let peer_server = setup_peer_pcap_server(peer_certs).await;

    let ingest_sensors = build_ingest_sensors_from_list(&[]);
    let peers = build_peers_for_sensor(SENSOR, peer_server.addr);
    let peer_idents = Arc::new(RwLock::new(HashSet::new()));
    let certs = build_test_certs();
    let tls_watch = build_test_tls_watch(&certs);

    let (mut send, _client_conn) = open_range_stream("raw.peer.missing_ident").await;

    let request = RequestRawData {
        kind: "conn".to_string(),
        input: vec![(SENSOR.to_string(), vec![next_timestamp()])],
    };

    let err = super::process_raw_events::<Conn, u8>(
        &mut send,
        store,
        request,
        ingest_sensors,
        peers,
        peer_idents,
        &tls_watch,
        &CancellationToken::new(),
    )
    .await
    .expect_err("process_raw_events should fail when peer name is missing");
    assert_eq!(
        err.to_string(),
        format!(
            "Peer giganto's server name cannot be identified for IP {}",
            peer_server.addr.ip()
        )
    );
}

#[tokio::test]
async fn request_pcap_extract() {
    const SENSOR: &str = "pcap_sensor_1";

    let PcapFixture {
        harness,
        mut filter_rx,
        _sensor_server_endpoint,
        _sensor_client_endpoint,
    } = setup_pcap_fixture(SENSOR).await;
    let publish = &harness.publish;

    let filter = PcapFilter {
        origin: Some(capture_origin()),
        ..build_filter_for_sensor(SENSOR, 12345, 13345)
    };

    let (mut send_pub_req, mut recv_pub_resp) =
        publish.conn.open_bi().await.expect("failed to open stream");
    send_range_data_request(&mut send_pub_req, MessageCode::Pcap, vec![filter.clone()])
        .await
        .unwrap();
    recv_ack_response(&mut recv_pub_resp).await.unwrap();

    let received_filter =
        recv_with_timeout(&mut filter_rx, "pcap sensor", StdDuration::from_secs(15)).await;

    assert_filter_matches(&received_filter, &filter);

    publish.close(b"pcap_extract_done").await;
    harness.shutdown().await;
}

/// A client without a peer certificate receives an error for either node
/// request, and no sensor is asked for packets.
#[tokio::test]
async fn pcap_requests_for_recording_and_storing_nodes_are_refused() {
    use giganto_client::publish::range::StoringNodePcapRequest;

    const SENSOR: &str = "pcap_sensor_1";

    let PcapFixture {
        harness,
        mut filter_rx,
        _sensor_server_endpoint,
        _sensor_client_endpoint,
    } = setup_pcap_fixture(SENSOR).await;
    let non_peer = TestClient::with_certs(
        harness.server_addr,
        NODE1.server_name(),
        &bootroot_cluster_certs(TestNode::Reconverge),
    )
    .await;
    let publish = &non_peer;
    let filter = build_filter_for_sensor(SENSOR, 12345, 13345);
    let request = SensorPcapRequest {
        filter: filter.clone(),
        on_behalf: true,
        compare_vlans: false,
    };

    for code in [
        MessageCode::PcapToRecordingNode,
        MessageCode::PcapToStoringNode,
    ] {
        let (mut send, mut recv) = publish.conn.open_bi().await.expect("failed to open stream");
        if code == MessageCode::PcapToRecordingNode {
            send_range_data_request(&mut send, code, filter.clone()).await
        } else {
            let body = StoringNodePcapRequest {
                storing_sensor: SENSOR.to_string(),
                request: request.clone(),
            };
            send_range_data_request(&mut send, code, body).await
        }
        .unwrap();
        let error = recv_ack_response(&mut recv)
            .await
            .expect_err("the request must be refused");
        assert!(
            error.to_string().contains(super::NODE_PCAP_REQUEST_REFUSED),
            "{code:?}: {error}"
        );
    }
    assert!(filter_rx.try_recv().is_err());

    publish.close(b"pcap_requests_refused").await;
    harness.shutdown().await;
}

#[tokio::test]
async fn request_pcap_extract_via_stream_request() {
    const SENSOR: &str = "pcap_stream_sensor";

    let PcapFixture {
        mut harness,
        mut filter_rx,
        _sensor_server_endpoint,
        _sensor_client_endpoint,
    } = setup_pcap_fixture(SENSOR).await;
    let publish = &mut harness.publish;

    let filter = PcapFilter {
        origin: Some(capture_origin()),
        ..build_filter_for_sensor(SENSOR, 321, 654)
    };

    send_stream_request(
        &mut publish.send,
        StreamRequestPayload::PcapExtraction {
            filter: vec![filter.clone()],
        },
    )
    .await
    .expect("sending pcap extraction stream request failed");

    let received_filter =
        recv_with_timeout(&mut filter_rx, "pcap sensor", StdDuration::from_secs(5)).await;

    assert_filter_matches(&received_filter, &filter);

    publish.close(b"pcap_extract_stream_done").await;
    harness.shutdown().await;
}

#[tokio::test]
async fn peer_in_charge_publish_addr_returns_peer() {
    let peers = Arc::new(RwLock::new(HashMap::from([(
        "10.0.0.2".to_string(),
        PeerInfo {
            ingest_sensors: HashSet::from(["sensor_a".to_string()]),
            graphql_port: None,
            publish_port: Some(61000),
        },
    )])));

    let addr = super::peer_in_charge_publish_addr(peers, "sensor_a").await;
    assert_eq!(
        addr,
        Some(SocketAddr::new(
            "10.0.0.2".parse::<IpAddr>().unwrap(),
            61000
        ))
    );
}

#[tokio::test]
async fn peer_in_charge_publish_addr_returns_none_without_match() {
    let peers = Arc::new(RwLock::new(HashMap::from([(
        "10.0.0.3".to_string(),
        PeerInfo {
            ingest_sensors: HashSet::from(["other_sensor".to_string()]),
            graphql_port: None,
            publish_port: Some(62000),
        },
    )])));

    let addr_missing_sensor = super::peer_in_charge_publish_addr(peers.clone(), "unknown").await;
    assert!(addr_missing_sensor.is_none());
}

#[tokio::test]
async fn process_range_data_sends_local_results_and_done() {
    init_crypto();
    const SENSOR: &str = "range_local_sensor";

    let temp_dir = tempfile::tempdir().unwrap();
    let db = Database::open(temp_dir.path(), &DbOptions::default()).unwrap();
    let store = db.conn_store().unwrap();

    let ts1 = next_timestamp();
    let ts2 = ts1 + 1;
    insert_conn_raw_event(&store, SENSOR, ts1);
    insert_conn_raw_event(&store, SENSOR, ts2);

    let request = RequestRange {
        sensor: SENSOR.to_string(),
        kind: "conn".to_string(),
        start: ts1 - 1,
        end: ts2 + 1,
        count: 5,
    };

    let ingest_sensors = build_ingest_sensors_from_list(&[SENSOR]);
    let peers = Arc::new(RwLock::new(HashMap::new()));
    let peer_idents = Arc::new(RwLock::new(HashSet::new()));
    let certs = build_test_certs();
    let tls_watch = build_test_tls_watch(&certs);

    let (mut send, client_conn) = open_range_stream("range.local").await;
    super::process_range_data::<Conn, u8>(
        &mut send,
        store,
        request,
        ingest_sensors,
        peers,
        peer_idents,
        &tls_watch,
        &CancellationToken::new(),
        false,
    )
    .await
    .expect("process_range_data failed");

    let mut recv = client_conn.accept_uni().await.expect("range client uni");
    let responses = collect_range_data(&mut recv).await;
    assert!(responses.last().unwrap().is_none(), "missing done message");

    let mut timestamps = HashSet::new();
    for (timestamp, sensor, payload) in responses.into_iter().flatten() {
        assert_eq!(sensor, SENSOR);
        assert_ne!(payload, [] as [u8; 0]);
        timestamps.insert(timestamp);
    }

    assert!(timestamps.contains(&ts1));
    assert!(timestamps.contains(&ts2));
}

#[tokio::test]
async fn process_range_data_prefers_local_over_peer() {
    init_crypto();
    const SENSOR: &str = "range_local_preferred";

    let temp_dir = tempfile::tempdir().unwrap();
    let db = Database::open(temp_dir.path(), &DbOptions::default()).unwrap();
    let store = db.conn_store().unwrap();

    let ts_local = next_timestamp();
    insert_conn_raw_event(&store, SENSOR, ts_local);

    let ts_peer = ts_local + 1;
    let conn = bincode::deserialize::<Conn>(&gen_conn_raw_event()).unwrap();
    let peer_certs = NODE2.build_certs();
    let peer_server =
        setup_peer_range_server(&peer_certs, vec![(ts_peer, SENSOR.to_string(), conn)]);

    let ingest_sensors = build_ingest_sensors_from_list(&[SENSOR]);
    let peers = build_peers_for_sensor(SENSOR, peer_server.addr);
    let peer_idents = build_peer_idents(peer_server.addr, NODE2.server_name());
    let certs = build_test_certs();
    let tls_watch = build_test_tls_watch(&certs);

    let request = RequestRange {
        sensor: SENSOR.to_string(),
        kind: "conn".to_string(),
        start: ts_local - 1,
        end: ts_peer + 1,
        count: 5,
    };

    let (mut send, client_conn) = open_range_stream("range.local.preferred").await;
    super::process_range_data::<Conn, u8>(
        &mut send,
        store,
        request,
        ingest_sensors,
        peers,
        peer_idents,
        &tls_watch,
        &CancellationToken::new(),
        false,
    )
    .await
    .expect("process_range_data failed");

    let mut recv = client_conn.accept_uni().await.expect("range client uni");
    let responses = collect_range_data(&mut recv).await;
    assert!(responses.last().unwrap().is_none(), "missing done message");

    let timestamps: HashSet<i64> = responses
        .into_iter()
        .flatten()
        .map(|(ts, _, _)| ts)
        .collect();
    assert!(timestamps.contains(&ts_local), "local data missing");
    assert!(
        !timestamps.contains(&ts_peer),
        "peer data should not be included"
    );
}

#[tokio::test]
async fn process_range_data_forwards_peer_results() {
    init_crypto();
    const SENSOR: &str = "range_peer_sensor";

    let temp_dir = tempfile::tempdir().unwrap();
    let db = Database::open(temp_dir.path(), &DbOptions::default()).unwrap();
    let store = db.conn_store().unwrap();

    let ts1 = next_timestamp();
    let ser_body = gen_conn_raw_event();
    let conn = bincode::deserialize::<Conn>(&ser_body).unwrap();
    let expected_payload = bincode::deserialize::<Option<(i64, String, Vec<u8>)>>(
        &conn.response_data(ts1, SENSOR).unwrap(),
    )
    .unwrap()
    .expect("expected response payload")
    .2;

    let peer_certs = NODE2.build_certs();
    let peer_server = setup_peer_range_server(&peer_certs, vec![(ts1, SENSOR.to_string(), conn)]);

    let ingest_sensors = build_ingest_sensors_from_list(&[]);
    let peers = build_peers_for_sensor(SENSOR, peer_server.addr);
    let peer_idents = build_peer_idents(peer_server.addr, NODE2.server_name());
    let certs = build_test_certs();
    let tls_watch = build_test_tls_watch(&certs);

    let request = RequestRange {
        sensor: SENSOR.to_string(),
        kind: "conn".to_string(),
        start: ts1 - 1,
        end: ts1 + 1,
        count: 5,
    };

    let (mut send, client_conn) = open_range_stream("range.peer").await;
    super::process_range_data::<Conn, u8>(
        &mut send,
        store,
        request,
        ingest_sensors,
        peers,
        peer_idents,
        &tls_watch,
        &CancellationToken::new(),
        false,
    )
    .await
    .expect("process_range_data failed");

    let mut recv = client_conn.accept_uni().await.expect("range client uni");
    let responses = collect_range_data(&mut recv).await;
    assert!(responses.last().unwrap().is_none(), "missing done message");
    let data_messages: Vec<_> = responses.into_iter().flatten().collect();
    assert_eq!(data_messages.len(), 1, "expected single peer response");
    let (timestamp, sensor, payload) = &data_messages[0];
    assert_eq!(sensor, SENSOR);
    assert_eq!(*timestamp, ts1);
    assert_eq!(payload, &expected_payload, "unexpected peer payload");
}

#[tokio::test]
async fn process_range_data_errors_when_peer_done_missing() {
    init_crypto();
    const SENSOR: &str = "range_peer_missing_done";

    let temp_dir = tempfile::tempdir().unwrap();
    let db = Database::open(temp_dir.path(), &DbOptions::default()).unwrap();
    let store = db.conn_store().unwrap();

    let ts1 = next_timestamp();
    let conn = bincode::deserialize::<Conn>(&gen_conn_raw_event()).unwrap();

    let peer_certs = NODE2.build_certs();
    let peer_server =
        setup_peer_range_server_without_done(&peer_certs, vec![(ts1, SENSOR.to_string(), conn)]);

    let ingest_sensors = build_ingest_sensors_from_list(&[]);
    let peers = build_peers_for_sensor(SENSOR, peer_server.addr);
    let peer_idents = build_peer_idents(peer_server.addr, NODE2.server_name());
    let certs = build_test_certs();
    let tls_watch = build_test_tls_watch(&certs);

    let request = RequestRange {
        sensor: SENSOR.to_string(),
        kind: "conn".to_string(),
        start: ts1 - 1,
        end: ts1 + 1,
        count: 5,
    };

    let (mut send, _client_conn) = open_range_stream("range.peer.missing_done").await;
    let err = super::process_range_data::<Conn, u8>(
        &mut send,
        store,
        request,
        ingest_sensors,
        peers,
        peer_idents,
        &tls_watch,
        &CancellationToken::new(),
        false,
    )
    .await
    .expect_err("process_range_data should fail when peer omits done");
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("Connection closed by peer") || err_msg.contains("Failed to write"),
        "unexpected error: {err_msg}"
    );
}

#[tokio::test]
async fn process_range_data_returns_error_without_owner() {
    init_crypto();
    const SENSOR: &str = "range_orphan";

    let temp_dir = tempfile::tempdir().unwrap();
    let db = Database::open(temp_dir.path(), &DbOptions::default()).unwrap();
    let store = db.conn_store().unwrap();

    let request = RequestRange {
        sensor: SENSOR.to_string(),
        kind: "conn".to_string(),
        start: 0,
        end: 1,
        count: 5,
    };

    let ingest_sensors = build_ingest_sensors_from_list(&[]);
    let peers = Arc::new(RwLock::new(HashMap::new()));
    let peer_idents = Arc::new(RwLock::new(HashSet::new()));
    let certs = build_test_certs();
    let tls_watch = build_test_tls_watch(&certs);

    let (mut send, _client_conn) = open_range_stream("range.orphan").await;
    let err = super::process_range_data::<Conn, u8>(
        &mut send,
        store,
        request,
        ingest_sensors,
        peers,
        peer_idents,
        &tls_watch,
        &CancellationToken::new(),
        false,
    )
    .await
    .expect_err("process_range_data should fail without owner");

    assert_eq!(
        err.to_string(),
        format!("Neither current nor peer gigantos are in charge of requested sensor {SENSOR}")
    );
}

#[tokio::test]
async fn process_pcap_extract_filters_sends_to_local_sensor() {
    init_crypto();
    const SENSOR: &str = "pcap_local";
    let filter = build_filter_for_sensor(SENSOR, 11111, 22222);

    let (pcap_sensors, mut filter_rx) = setup_local_pcap_sensor(SENSOR).await;
    let peers = Arc::new(RwLock::new(HashMap::new()));
    let peer_idents = Arc::new(RwLock::new(HashSet::new()));

    for filter in filters_with_and_without_origin(&filter) {
        let received_filter = run_pcap_filters_and_recv_single(
            vec![filter.clone()],
            pcap_sensors.clone(),
            peers.clone(),
            peer_idents.clone(),
            &mut filter_rx,
            "pcap sensor",
            StdDuration::from_secs(5),
        )
        .await;
        assert_filter_matches(&received_filter, &filter);
    }
}

#[tokio::test]
async fn process_pcap_extract_filters_handles_multiple_filters() {
    init_crypto();
    const SENSOR: &str = "pcap_multi";
    let filter_one = build_filter_for_sensor(SENSOR, 1, 2);
    let filter_two = build_filter_for_sensor(SENSOR, 3, 4);

    let (pcap_sensors, mut filter_rx) = setup_local_pcap_sensor(SENSOR).await;
    let peers = Arc::new(RwLock::new(HashMap::new()));
    let peer_idents = Arc::new(RwLock::new(HashSet::new()));

    run_process_pcap_extract_filters(
        vec![filter_one.clone(), filter_two.clone()],
        pcap_sensors,
        peers,
        peer_idents,
    )
    .await;

    let recv_one = recv_with_timeout(
        &mut filter_rx,
        "first pcap sensor message",
        StdDuration::from_secs(5),
    )
    .await;
    let recv_two = recv_with_timeout(
        &mut filter_rx,
        "second pcap sensor message",
        StdDuration::from_secs(5),
    )
    .await;

    let mut received = [recv_one, recv_two];
    received.sort_by_key(|f| f.start_time);
    assert_eq!(received[0].start_time, filter_one.start_time);
    assert_eq!(received[1].start_time, filter_two.start_time);
}

#[tokio::test(flavor = "current_thread")]
async fn process_pcap_extract_filters_continues_after_failure() {
    init_crypto();
    const SENSOR_FAIL: &str = "pcap_peer_fail";
    const SENSOR_OK: &str = "pcap_local_ok";

    let filter_fail = build_filter_for_sensor(SENSOR_FAIL, 11, 12);
    let filter_ok = build_filter_for_sensor(SENSOR_OK, 21, 22);

    let (pcap_sensors, mut filter_rx) = setup_local_pcap_sensor(SENSOR_OK).await;

    let peer_certs = NODE2.build_certs();
    let PeerHandshakeServer {
        addr: peer_addr, ..
    } = setup_peer_handshake_mismatch_server(peer_certs, ">=99.0.0", Ipv4Addr::LOCALHOST.into())
        .await;

    let peers = build_peers_for_sensor(SENSOR_FAIL, peer_addr);
    let peer_idents = build_peer_idents(peer_addr, NODE2.server_name());

    let received_filter = run_pcap_filters_and_recv_single(
        vec![filter_fail, filter_ok.clone()],
        pcap_sensors,
        peers,
        peer_idents,
        &mut filter_rx,
        "pcap sensor",
        StdDuration::from_secs(5),
    )
    .await;
    assert_filter_matches(&received_filter, &filter_ok);
}

#[tokio::test(flavor = "current_thread")]
async fn process_pcap_extract_filters_continues_after_peer_partial_failure() {
    init_crypto();
    const SENSOR_FAIL: &str = "pcap_peer_fail_partial";
    const SENSOR_OK: &str = "pcap_peer_ok_partial";

    let filter_fail = build_filter_for_sensor(SENSOR_FAIL, 31, 32);
    let filter_ok = build_filter_for_sensor(SENSOR_OK, 41, 42);

    let peer_certs_fail = NODE2.build_certs();
    let PeerHandshakeServer {
        addr: peer_fail_addr,
        connection_rx: mut peer_fail_rx,
        ..
    } = setup_peer_handshake_mismatch_server(
        peer_certs_fail,
        ">=99.0.0",
        Ipv6Addr::LOCALHOST.into(),
    )
    .await;

    let peer_certs_ok = NODE2.build_certs();
    let PeerPcapServer {
        addr: peer_ok_addr,
        filter_rx: mut peer_ok_rx,
        ..
    } = setup_peer_pcap_server(peer_certs_ok).await;

    let peers = Arc::new(RwLock::new(HashMap::from([
        (
            peer_fail_addr.ip().to_string(),
            PeerInfo {
                ingest_sensors: HashSet::from([SENSOR_FAIL.to_string()]),
                graphql_port: None,
                publish_port: Some(peer_fail_addr.port()),
            },
        ),
        (
            peer_ok_addr.ip().to_string(),
            PeerInfo {
                ingest_sensors: HashSet::from([SENSOR_OK.to_string()]),
                graphql_port: None,
                publish_port: Some(peer_ok_addr.port()),
            },
        ),
    ])));

    let peer_idents = Arc::new(RwLock::new(HashSet::from([
        PeerIdentity {
            addr: peer_fail_addr,
            hostname: NODE2.server_name().to_string(),
        },
        PeerIdentity {
            addr: peer_ok_addr,
            hostname: NODE2.server_name().to_string(),
        },
    ])));

    let pcap_sensors = new_pcap_sensors();
    let received_filter = run_pcap_filters_and_recv_single(
        vec![filter_fail, filter_ok.clone()],
        pcap_sensors,
        peers,
        peer_idents,
        &mut peer_ok_rx,
        "peer ok pcap request",
        StdDuration::from_secs(5),
    )
    .await;
    assert_filter_matches(&received_filter, &filter_ok);
    recv_with_timeout(
        &mut peer_fail_rx,
        "failing peer connection",
        StdDuration::from_secs(5),
    )
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn process_pcap_extract_filters_local_failure_then_next_peer_filter_succeeds() {
    init_crypto();
    const SENSOR_FAIL: &str = "pcap_local_fail";
    const SENSOR_OK: &str = "pcap_peer_ok_after_local_fail";

    let filter_fail = build_filter_for_sensor(SENSOR_FAIL, 51, 52);
    let filter_ok = build_filter_for_sensor(SENSOR_OK, 61, 62);

    let (sensor_conn, _filter_rx, _sensor_server_endpoint, _sensor_client_endpoint) =
        setup_pcap_sensor_connection(NODE1.server_name()).await;
    sensor_conn.close(0_u32.into(), b"closed");

    let peer_certs_ok = NODE2.build_certs();
    let PeerPcapServer {
        addr: peer_ok_addr,
        filter_rx: mut peer_ok_rx,
        ..
    } = setup_peer_pcap_server(peer_certs_ok).await;

    let pcap_sensors = new_pcap_sensors();
    pcap_sensors
        .write()
        .await
        .insert(SENSOR_FAIL.to_string(), vec![sensor_conn]);

    let peers = build_peers_for_sensor(SENSOR_OK, peer_ok_addr);
    let peer_idents = build_peer_idents(peer_ok_addr, NODE2.server_name());

    let received_filter = run_pcap_filters_and_recv_single(
        vec![filter_fail, filter_ok.clone()],
        pcap_sensors,
        peers,
        peer_idents,
        &mut peer_ok_rx,
        "peer ok pcap request",
        StdDuration::from_secs(5),
    )
    .await;
    assert_filter_matches(&received_filter, &filter_ok);
}

#[tokio::test(flavor = "current_thread")]
async fn process_pcap_extract_filters_local_failure_does_not_fallback_to_peer() {
    init_crypto();
    const SENSOR: &str = "pcap_local_fail_no_fallback";

    let filter = build_filter_for_sensor(SENSOR, 131, 132);

    let (sensor_conn, _filter_rx, _sensor_server_endpoint, _sensor_client_endpoint) =
        setup_pcap_sensor_connection(NODE1.server_name()).await;
    sensor_conn.close(0_u32.into(), b"closed");

    let peer_certs = NODE2.build_certs();
    let PeerPcapServer {
        addr: peer_addr,
        connection_rx,
        ..
    } = setup_peer_pcap_server(peer_certs).await;

    let pcap_sensors = new_pcap_sensors();
    pcap_sensors
        .write()
        .await
        .insert(SENSOR.to_string(), vec![sensor_conn]);

    let peers = build_peers_for_sensor(SENSOR, peer_addr);
    let peer_idents = build_peer_idents(peer_addr, NODE2.server_name());

    let tracker =
        run_process_pcap_extract_filters(vec![filter], pcap_sensors, peers, peer_idents).await;

    assert_no_peer_connection(&tracker, connection_rx).await;
}

#[tokio::test(flavor = "current_thread")]
async fn process_pcap_extract_filters_peer_ack_failure_then_local_success() {
    init_crypto();
    const SENSOR_FAIL: &str = "pcap_peer_ack_fail_then_local";
    const SENSOR_OK: &str = "pcap_local_ok_after_ack";

    let filter_fail = build_filter_for_sensor(SENSOR_FAIL, 71, 72);
    let filter_ok = build_filter_for_sensor(SENSOR_OK, 81, 82);

    let (pcap_sensors, mut local_rx) = setup_local_pcap_sensor(SENSOR_OK).await;

    let peer_certs = NODE2.build_certs();
    let PeerPcapServer {
        addr: peer_addr,
        filter_rx: mut _peer_rx,
        ..
    } = setup_peer_pcap_server_with_ack(peer_certs, Some("ack_failed")).await;

    let peers = build_peers_for_sensor(SENSOR_FAIL, peer_addr);
    let peer_idents = build_peer_idents(peer_addr, NODE2.server_name());

    let received_filter = run_pcap_filters_and_recv_single(
        vec![filter_fail, filter_ok.clone()],
        pcap_sensors,
        peers,
        peer_idents,
        &mut local_rx,
        "local pcap sensor",
        StdDuration::from_secs(5),
    )
    .await;
    assert_filter_matches(&received_filter, &filter_ok);
}

#[tokio::test(flavor = "current_thread")]
async fn process_pcap_extract_filters_peer_name_missing_then_local_success() {
    init_crypto();
    const SENSOR_FAIL: &str = "pcap_peer_missing_ident_then_local";
    const SENSOR_OK: &str = "pcap_local_ok_after_missing_ident";

    let filter_fail = build_filter_for_sensor(SENSOR_FAIL, 91, 92);
    let filter_ok = build_filter_for_sensor(SENSOR_OK, 101, 102);

    let (pcap_sensors, mut local_rx) = setup_local_pcap_sensor(SENSOR_OK).await;

    let peer_certs = NODE2.build_certs();
    let PeerPcapServer {
        addr: peer_addr, ..
    } = setup_peer_pcap_server(peer_certs).await;

    let peers = build_peers_for_sensor(SENSOR_FAIL, peer_addr);
    let peer_idents = Arc::new(RwLock::new(HashSet::new()));

    let received_filter = run_pcap_filters_and_recv_single(
        vec![filter_fail, filter_ok.clone()],
        pcap_sensors,
        peers,
        peer_idents,
        &mut local_rx,
        "local pcap sensor",
        StdDuration::from_secs(5),
    )
    .await;
    assert_filter_matches(&received_filter, &filter_ok);
}

#[tokio::test(flavor = "current_thread")]
async fn process_pcap_extract_filters_orphan_then_local_success() {
    init_crypto();
    const SENSOR_FAIL: &str = "pcap_orphan_then_local";
    const SENSOR_OK: &str = "pcap_local_ok_after_orphan";

    let filter_fail = build_filter_for_sensor(SENSOR_FAIL, 111, 112);
    let filter_ok = build_filter_for_sensor(SENSOR_OK, 121, 122);

    let (pcap_sensors, mut local_rx) = setup_local_pcap_sensor(SENSOR_OK).await;

    let peers = Arc::new(RwLock::new(HashMap::new()));
    let peer_idents = Arc::new(RwLock::new(HashSet::new()));

    let received_filter = run_pcap_filters_and_recv_single(
        vec![filter_fail, filter_ok.clone()],
        pcap_sensors,
        peers,
        peer_idents,
        &mut local_rx,
        "local pcap sensor",
        StdDuration::from_secs(5),
    )
    .await;
    assert_filter_matches(&received_filter, &filter_ok);
}

#[tokio::test]
async fn process_pcap_extract_filters_sends_to_peer_when_no_local_sensor() {
    init_crypto();
    const SENSOR: &str = "pcap_peer";
    let filter = build_filter_for_sensor(SENSOR, 10, 20);

    for filter in filters_with_and_without_origin(&filter) {
        let peer_certs = NODE2.build_certs();
        let PeerPcapServer {
            addr: peer_addr,
            mut filter_rx,
            ..
        } = setup_peer_pcap_server(peer_certs).await;

        let peers = build_peers_for_sensor(SENSOR, peer_addr);
        let peer_idents = build_peer_idents(peer_addr, NODE2.server_name());

        let received_filter = run_pcap_filters_and_recv_single(
            vec![filter.clone()],
            new_pcap_sensors(),
            peers,
            peer_idents,
            &mut filter_rx,
            "peer pcap request",
            StdDuration::from_secs(5),
        )
        .await;
        assert_filter_matches(&received_filter, &filter);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn process_pcap_extract_filters_skips_when_peer_name_missing() {
    init_crypto();
    const SENSOR: &str = "pcap_peer_missing_ident";
    let filter = build_filter_for_sensor(SENSOR, 30, 40);

    let peer_certs = NODE2.build_certs();
    let PeerPcapServer {
        addr: peer_addr,
        connection_rx,
        ..
    } = setup_peer_pcap_server(peer_certs).await;

    let peers = build_peers_for_sensor(SENSOR, peer_addr);
    let peer_idents = Arc::new(RwLock::new(HashSet::new()));

    let pcap_sensors = new_pcap_sensors();
    with_log_capture(|log_capture| async move {
        let tracker =
            run_process_pcap_extract_filters(vec![filter], pcap_sensors, peers, peer_idents).await;

        assert_no_peer_connection(&tracker, connection_rx).await;
        let expected_log = format!("PCAP recording sensor {SENSOR}: no node took the request");
        assert_log_contains(&log_capture, &expected_log).await;
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn process_pcap_extract_filters_skips_when_peer_name_ambiguous() {
    init_crypto();
    const SENSOR: &str = "pcap_peer_ambiguous_ident";
    let filter = build_filter_for_sensor(SENSOR, 30, 40);
    let PeerPcapServer {
        addr: peer_addr,
        connection_rx,
        ..
    } = setup_peer_pcap_server(NODE2.build_certs()).await;

    let peers = build_peers_for_sensor(SENSOR, peer_addr);
    let peer_idents = build_peer_idents(peer_addr, NODE2.server_name());
    peer_idents.write().await.insert(PeerIdentity {
        addr: peer_addr,
        hostname: "another-peer.example".to_string(),
    });

    with_log_capture(|log_capture| async move {
        let tracker =
            run_process_pcap_extract_filters(vec![filter], new_pcap_sensors(), peers, peer_idents)
                .await;
        assert_no_peer_connection(&tracker, connection_rx).await;
        assert_log_contains(
            &log_capture,
            &format!("PCAP recording sensor {SENSOR}: no node took the request"),
        )
        .await;
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn process_pcap_extract_filters_logs_peer_ack_failure() {
    init_crypto();
    const SENSOR: &str = "pcap_peer_ack_fail";
    let filter = build_filter_for_sensor(SENSOR, 70, 80);

    let peer_certs = NODE2.build_certs();
    let PeerPcapServer {
        addr: peer_addr,
        mut filter_rx,
        ..
    } = setup_peer_pcap_server_with_ack(peer_certs, Some("ack_failed")).await;

    let peers = build_peers_for_sensor(SENSOR, peer_addr);
    let peer_idents = build_peer_idents(peer_addr, NODE2.server_name());

    let pcap_sensors = new_pcap_sensors();
    with_log_capture(|log_capture| async move {
        run_process_pcap_extract_filters(vec![filter.clone()], pcap_sensors, peers, peer_idents)
            .await;

        let received_filter = recv_with_timeout(
            &mut filter_rx,
            "peer pcap request",
            StdDuration::from_secs(5),
        )
        .await;
        assert_filter_matches(&received_filter, &filter);

        let expected_log = format!("PCAP recording sensor {SENSOR}: no node took the request");
        assert_log_contains(&log_capture, &expected_log).await;
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn process_pcap_extract_filters_logs_peer_connect_failure() {
    init_crypto();
    const SENSOR: &str = "pcap_peer_connect_fail";
    let filter = build_filter_for_sensor(SENSOR, 90, 100);

    let peer_certs = NODE2.build_certs();
    let PeerHandshakeServer {
        addr: peer_addr, ..
    } = setup_peer_handshake_mismatch_server(peer_certs, ">=99.0.0", Ipv4Addr::LOCALHOST.into())
        .await;

    let peers = build_peers_for_sensor(SENSOR, peer_addr);
    let peer_idents = build_peer_idents(peer_addr, NODE2.server_name());

    let pcap_sensors = new_pcap_sensors();
    with_log_capture(|log_capture| async move {
        run_process_pcap_extract_filters(vec![filter], pcap_sensors, peers, peer_idents).await;

        let expected_log = format!("PCAP recording sensor {SENSOR}: no node took the request");
        assert_log_contains(&log_capture, &expected_log).await;
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn process_pcap_extract_filters_skips_when_no_peer_in_charge() {
    init_crypto();
    const SENSOR: &str = "pcap_orphan";
    let filter = build_filter_for_sensor(SENSOR, 50, 60);

    let peer_certs = NODE2.build_certs();
    let PeerPcapServer { connection_rx, .. } = setup_peer_pcap_server(peer_certs).await;

    let peers = Arc::new(RwLock::new(HashMap::new()));
    let peer_idents = Arc::new(RwLock::new(HashSet::new()));

    let pcap_sensors = new_pcap_sensors();
    with_log_capture(|log_capture| async move {
        let tracker =
            run_process_pcap_extract_filters(vec![filter], pcap_sensors, peers, peer_idents).await;

        assert_no_peer_connection(&tracker, connection_rx).await;
        let expected_log = format!("PCAP recording sensor {SENSOR}: no node lists the sensor");
        assert_log_contains(&log_capture, &expected_log).await;
    })
    .await;
}

#[test]
fn filter_ip_semi_supervised_always_true() {
    let semi = RequestSemiSupervisedStream {
        start: 0,
        sensor: None,
    };
    assert!(semi.filter_ip("1.1.1.1".parse().unwrap(), "2.2.2.2".parse().unwrap()));
}

#[test]
fn filter_ip_time_series_generator_matches_all_when_no_ips() {
    let tsg = RequestTimeSeriesGeneratorStream {
        start: 0,
        id: "p1".to_string(),
        src_ip: None,
        dst_ip: None,
        sensor: Some("s1".to_string()),
    };
    assert!(tsg.filter_ip("1.1.1.1".parse().unwrap(), "2.2.2.2".parse().unwrap()));
}

#[test]
fn filter_ip_time_series_generator_matches_src_only() {
    let tsg = RequestTimeSeriesGeneratorStream {
        start: 0,
        id: "p1".to_string(),
        src_ip: Some("1.1.1.1".parse().unwrap()),
        dst_ip: None,
        sensor: Some("s1".to_string()),
    };
    assert!(tsg.filter_ip("1.1.1.1".parse().unwrap(), "5.5.5.5".parse().unwrap()));
    assert!(!tsg.filter_ip("9.9.9.9".parse().unwrap(), "5.5.5.5".parse().unwrap()));
}

#[test]
fn filter_ip_time_series_generator_matches_dst_only() {
    let tsg = RequestTimeSeriesGeneratorStream {
        start: 0,
        id: "p1".to_string(),
        src_ip: None,
        dst_ip: Some("2.2.2.2".parse().unwrap()),
        sensor: Some("s1".to_string()),
    };
    assert!(tsg.filter_ip("9.9.9.9".parse().unwrap(), "2.2.2.2".parse().unwrap()));
    assert!(!tsg.filter_ip("9.9.9.9".parse().unwrap(), "8.8.8.8".parse().unwrap()));
}

#[test]
fn filter_ip_time_series_generator_matches_both() {
    let tsg = RequestTimeSeriesGeneratorStream {
        start: 0,
        id: "p1".to_string(),
        src_ip: Some("1.1.1.1".parse().unwrap()),
        dst_ip: Some("2.2.2.2".parse().unwrap()),
        sensor: Some("s1".to_string()),
    };
    assert!(tsg.filter_ip("1.1.1.1".parse().unwrap(), "2.2.2.2".parse().unwrap()));
    assert!(!tsg.filter_ip("1.1.1.1".parse().unwrap(), "9.9.9.9".parse().unwrap()));
    assert!(!tsg.filter_ip("9.9.9.9".parse().unwrap(), "2.2.2.2".parse().unwrap()));
}

#[tokio::test]
async fn peer_name_matches_canonical_ip_independently_of_port() {
    for (target, recorded) in [
        ("10.0.0.4:61001", "10.0.0.4:61002"),
        ("10.0.0.4:61001", "[::ffff:10.0.0.4]:61002"),
        ("[::ffff:10.0.0.4]:61001", "10.0.0.4:61002"),
        ("[2001:db8::4]:61001", "[2001:db8::4]:61002"),
    ] {
        let peer_idents = Arc::new(RwLock::new(HashSet::from([PeerIdentity {
            addr: recorded.parse().unwrap(),
            hostname: "node-a".to_string(),
        }])));
        let name = super::peer_name(peer_idents, &target.parse().unwrap())
            .await
            .expect("peer_name should resolve by canonical IP");
        assert_eq!(name, "node-a");
    }
}

#[tokio::test]
async fn peer_name_returns_error_without_matching_ip() {
    let addr = "10.0.0.5:61002".parse().unwrap();
    for idents in [
        HashSet::new(),
        HashSet::from([PeerIdentity {
            addr: "10.0.0.6:61002".parse().unwrap(),
            hostname: "node-a".to_string(),
        }]),
    ] {
        let err = super::peer_name(Arc::new(RwLock::new(idents)), &addr)
            .await
            .expect_err("peer_name should return error when missing");
        assert_eq!(
            err.to_string(),
            "Peer giganto's server name cannot be identified for IP 10.0.0.5"
        );
    }
}

#[tokio::test]
async fn peer_name_rejects_distinct_names_for_same_ip() {
    let peer_idents = Arc::new(RwLock::new(HashSet::from([
        PeerIdentity {
            addr: "10.0.0.4:61001".parse().unwrap(),
            hostname: "node-a".to_string(),
        },
        PeerIdentity {
            addr: "[::ffff:10.0.0.4]:61002".parse().unwrap(),
            hostname: "node-b".to_string(),
        },
    ])));
    let err = super::peer_name(peer_idents, &"10.0.0.4:61001".parse().unwrap())
        .await
        .expect_err("even an exact socket match must reject ambiguous names");
    assert_eq!(
        err.to_string(),
        "More than one peer giganto server name matches IP 10.0.0.4"
    );
}

#[tokio::test]
async fn peer_name_deduplicates_names_case_insensitively() {
    let peer_idents = Arc::new(RwLock::new(HashSet::from([
        PeerIdentity {
            addr: "10.0.0.4:61001".parse().unwrap(),
            hostname: "Node-A".to_string(),
        },
        PeerIdentity {
            addr: "[::ffff:10.0.0.4]:61002".parse().unwrap(),
            hostname: "node-a".to_string(),
        },
        PeerIdentity {
            addr: "10.0.0.6:61003".parse().unwrap(),
            hostname: "node-b".to_string(),
        },
    ])));
    let name = super::peer_name(peer_idents, &"10.0.0.4:61003".parse().unwrap())
        .await
        .expect("case variants represent one peer name");
    assert!(name.eq_ignore_ascii_case("node-a"));
}

#[tokio::test]
async fn connect_supports_ipv6() {
    init_crypto();

    let certs = build_test_certs();
    let server_config = config_server(&certs).expect("server config");
    let endpoint = Endpoint::server(
        server_config,
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
    )
    .expect("Failed to start ipv6 server");
    let server_addr = endpoint.local_addr().expect("ipv6 server addr");
    let (handshake_tx, handshake_rx) = oneshot::channel();

    let server_task = tokio::spawn(async move {
        let Some(connecting) = endpoint.accept().await else {
            return;
        };
        let Ok(connection) = connecting.await else {
            return;
        };
        if server_handshake(&connection, crate::comm::publish::PUBLISH_VERSION_REQ)
            .await
            .is_ok()
        {
            let _ = handshake_tx.send(());
        }
        let _ = connection.closed().await;
    });

    let tls_watch = build_test_tls_watch(&certs);
    let (client_endpoint, connection) = super::connect(
        server_addr,
        NODE1.server_name(),
        &tls_watch,
        &CancellationToken::new(),
    )
    .await
    .expect("ipv6 connect failed")
    .expect("connect must not be cancelled");
    let remote_addr = connection.remote_address();
    assert!(remote_addr.ip().is_ipv6(), "remote address is not ipv6");
    assert_eq!(remote_addr.ip(), server_addr.ip(), "remote ip mismatch");
    assert_eq!(
        remote_addr.port(),
        server_addr.port(),
        "remote port mismatch"
    );
    tokio::time::timeout(StdDuration::from_secs(2), handshake_rx)
        .await
        .expect("handshake timeout")
        .expect("handshake signal missing");
    connection.close(0u32.into(), b"done");
    client_endpoint.wait_idle().await;

    let _ = server_task.await;
}

mod tls_reload_connect {
    use std::{
        net::{IpAddr, Ipv6Addr, SocketAddr},
        sync::Arc,
        time::Duration as StdDuration,
    };

    use giganto_client::connection::server_handshake;
    use quinn::Endpoint;
    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
        ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
    };
    use rustls::pki_types::CertificateDer;
    use tokio::sync::{Mutex as TokioMutex, mpsc};
    use tokio_util::sync::CancellationToken;

    use super::super::{PUBLISH_VERSION_REQ, connect};
    use super::fixtures::init_crypto;
    use crate::{
        comm::{to_cert_chain, to_private_key, to_root_cert},
        server::{Certs, config_server, extract_cert_from_conn},
        tls_reload::{CertPaths, ReloadHandle, ReloadOutcome, get_current_tls_material},
    };

    const TEST_SERVER_NAME: &str = "reload-test-server";

    struct ReloadFixture {
        _temp_dir: tempfile::TempDir,
        client_cert_path: String,
        client_key_path: String,
        ca_cert_path: String,
        server_certs: Arc<Certs>,
        ca: CertifiedIssuer<'static, KeyPair>,
    }

    fn build_ca() -> CertifiedIssuer<'static, KeyPair> {
        let key = KeyPair::generate().expect("generate CA key");
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, "Publish Reload Test CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        CertifiedIssuer::self_signed(params, key).expect("build CA")
    }

    fn sign_leaf(
        ca: &CertifiedIssuer<'_, KeyPair>,
        common_name: &str,
        dns_name: &str,
        eku: Vec<ExtendedKeyUsagePurpose>,
    ) -> (String, String) {
        let key = KeyPair::generate().expect("generate leaf key");
        let mut params =
            CertificateParams::new(vec![dns_name.to_string()]).expect("build leaf params");
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        params.extended_key_usages = eku;
        let cert = params.signed_by(&key, ca).expect("sign leaf");
        (cert.pem(), key.serialize_pem())
    }

    fn build_reload_fixture() -> ReloadFixture {
        let ca = build_ca();
        let temp_dir = tempfile::tempdir().expect("tempdir");

        let ca_cert_path = temp_dir.path().join("ca.pem");
        std::fs::write(&ca_cert_path, ca.pem()).expect("write ca");

        let (server_cert_pem, server_key_pem) = sign_leaf(
            &ca,
            "Publish Reload Test Server",
            TEST_SERVER_NAME,
            vec![ExtendedKeyUsagePurpose::ServerAuth],
        );
        let (client_cert_pem, client_key_pem) = sign_leaf(
            &ca,
            "Publish Reload Test Client A",
            "client-a",
            vec![ExtendedKeyUsagePurpose::ClientAuth],
        );

        let client_cert_path = temp_dir.path().join("client-cert.pem");
        let client_key_path = temp_dir.path().join("client-key.pem");
        std::fs::write(&client_cert_path, client_cert_pem.as_bytes()).expect("write client cert");
        std::fs::write(&client_key_path, client_key_pem.as_bytes()).expect("write client key");

        let server_certs = Arc::new(Certs {
            certs: to_cert_chain(server_cert_pem.as_bytes()).expect("server cert chain"),
            key: to_private_key(server_key_pem.as_bytes()).expect("server key"),
            root: to_root_cert(&[ca_cert_path.to_string_lossy().into_owned()])
                .expect("server root"),
        });

        ReloadFixture {
            _temp_dir: temp_dir,
            client_cert_path: client_cert_path.to_string_lossy().into_owned(),
            client_key_path: client_key_path.to_string_lossy().into_owned(),
            ca_cert_path: ca_cert_path.to_string_lossy().into_owned(),
            server_certs,
            ca,
        }
    }

    fn build_client_paths(fixture: &ReloadFixture) -> CertPaths {
        CertPaths {
            cert_path: fixture.client_cert_path.clone(),
            key_path: fixture.client_key_path.clone(),
            ca_certs_paths: vec![fixture.ca_cert_path.clone()],
        }
    }

    fn spawn_capturing_server(
        server_certs: &Arc<Certs>,
    ) -> (
        SocketAddr,
        mpsc::UnboundedReceiver<Vec<CertificateDer<'static>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let server_config = config_server(server_certs).expect("server config");
        let endpoint = Endpoint::server(
            server_config,
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        )
        .expect("start server endpoint");
        let server_addr = endpoint.local_addr().expect("server addr");
        let (cert_tx, cert_rx) = mpsc::unbounded_channel();
        let connections: Arc<TokioMutex<Vec<quinn::Connection>>> =
            Arc::new(TokioMutex::new(Vec::new()));

        let task = tokio::spawn(async move {
            while let Some(connecting) = endpoint.accept().await {
                let cert_tx = cert_tx.clone();
                let connections = Arc::clone(&connections);
                tokio::spawn(async move {
                    let Ok(connection) = connecting.await else {
                        return;
                    };
                    if server_handshake(&connection, PUBLISH_VERSION_REQ)
                        .await
                        .is_err()
                    {
                        return;
                    }
                    if let Ok(chain) = extract_cert_from_conn(&connection) {
                        let owned: Vec<CertificateDer<'static>> =
                            chain.into_iter().map(CertificateDer::into_owned).collect();
                        let _ = cert_tx.send(owned);
                    }
                    connections.lock().await.push(connection);
                });
            }
        });

        (server_addr, cert_rx, task)
    }

    #[tokio::test]
    async fn connect_presents_new_leaf_certificate_after_reload() {
        init_crypto();

        let fixture = build_reload_fixture();
        let (server_addr, mut cert_rx, server_task) = spawn_capturing_server(&fixture.server_certs);

        let paths = build_client_paths(&fixture);
        let loaded = crate::tls_reload::load_tls_material(&paths).expect("initial material");
        let initial = Arc::new(loaded);
        let (handle, watch) = ReloadHandle::new(paths, initial);

        let (endpoint1, conn1) = connect(
            server_addr,
            TEST_SERVER_NAME,
            &watch,
            &CancellationToken::new(),
        )
        .await
        .expect("first connect")
        .expect("connect must not be cancelled");
        let leaf_chain_1 = tokio::time::timeout(StdDuration::from_secs(2), cert_rx.recv())
            .await
            .expect("first cert timeout")
            .expect("first cert missing");
        conn1.close(0u32.into(), b"done");
        endpoint1.wait_idle().await;

        // Rotate the leaf on disk and trigger a reload.
        let (new_cert_pem, new_key_pem) = sign_leaf(
            &fixture.ca,
            "Publish Reload Test Client B",
            "client-b",
            vec![ExtendedKeyUsagePurpose::ClientAuth],
        );
        std::fs::write(&fixture.client_cert_path, new_cert_pem.as_bytes())
            .expect("rewrite client cert");
        std::fs::write(&fixture.client_key_path, new_key_pem.as_bytes())
            .expect("rewrite client key");
        handle.reload();

        let (endpoint2, conn2) = connect(
            server_addr,
            TEST_SERVER_NAME,
            &watch,
            &CancellationToken::new(),
        )
        .await
        .expect("second connect after reload")
        .expect("connect must not be cancelled");
        let leaf_chain_2 = tokio::time::timeout(StdDuration::from_secs(2), cert_rx.recv())
            .await
            .expect("second cert timeout")
            .expect("second cert missing");
        conn2.close(0u32.into(), b"done");
        endpoint2.wait_idle().await;

        assert_ne!(
            leaf_chain_1[0], leaf_chain_2[0],
            "post-reload connect must present the new leaf certificate",
        );

        server_task.abort();
    }

    #[tokio::test]
    async fn reload_does_not_close_established_peer_connection() {
        init_crypto();

        let fixture = build_reload_fixture();
        let (server_addr, _cert_rx, server_task) = spawn_capturing_server(&fixture.server_certs);

        let paths = build_client_paths(&fixture);
        let loaded = crate::tls_reload::load_tls_material(&paths).expect("initial material");
        let initial = Arc::new(loaded);
        let (handle, watch) = ReloadHandle::new(paths, initial);

        let (endpoint, conn) = connect(
            server_addr,
            TEST_SERVER_NAME,
            &watch,
            &CancellationToken::new(),
        )
        .await
        .expect("initial connect")
        .expect("connect must not be cancelled");

        let (new_cert_pem, new_key_pem) = sign_leaf(
            &fixture.ca,
            "Publish Reload Test Client B",
            "client-b",
            vec![ExtendedKeyUsagePurpose::ClientAuth],
        );
        std::fs::write(&fixture.client_cert_path, new_cert_pem.as_bytes())
            .expect("rewrite client cert");
        std::fs::write(&fixture.client_key_path, new_key_pem.as_bytes())
            .expect("rewrite client key");
        assert_eq!(handle.reload(), ReloadOutcome::Updated);

        // Check that the current synchronous reload path leaves the connection open.
        tokio::task::yield_now().await;

        assert!(
            conn.close_reason().is_none(),
            "established peer connection should remain open after TLS reload: {:?}",
            conn.close_reason()
        );

        conn.close(0u32.into(), b"done");
        endpoint.wait_idle().await;
        server_task.abort();
    }

    #[tokio::test]
    async fn failed_reload_preserves_material_for_subsequent_connect() {
        init_crypto();

        let fixture = build_reload_fixture();
        let (server_addr, mut cert_rx, server_task) = spawn_capturing_server(&fixture.server_certs);

        let paths = build_client_paths(&fixture);
        let loaded = crate::tls_reload::load_tls_material(&paths).expect("initial material");
        let initial_cert_pem = loaded.cert_pem.clone();
        let initial = Arc::new(loaded);
        let (handle, watch) = ReloadHandle::new(paths, initial);

        // Corrupt the cert file so reload fails and material is preserved.
        std::fs::write(&fixture.client_cert_path, b"not a cert").expect("corrupt cert");
        handle.reload();

        let current = get_current_tls_material(&watch);
        assert_eq!(
            current.cert_pem, initial_cert_pem,
            "failed reload must preserve previous TLS material",
        );

        // A subsequent connect (e.g. a retry after the reload failure) must
        // still succeed using the preserved material.
        let (endpoint, conn) = connect(
            server_addr,
            TEST_SERVER_NAME,
            &watch,
            &CancellationToken::new(),
        )
        .await
        .expect("connect after failed reload should succeed")
        .expect("connect must not be cancelled");
        let leaf_chain = tokio::time::timeout(StdDuration::from_secs(2), cert_rx.recv())
            .await
            .expect("cert timeout")
            .expect("cert missing");
        assert!(
            !leaf_chain.is_empty(),
            "preserved material should still present a leaf certificate",
        );
        conn.close(0u32.into(), b"done");
        endpoint.wait_idle().await;

        // Repair on-disk material and reload; subsequent connect succeeds with refreshed material.
        let (new_cert_pem, new_key_pem) = sign_leaf(
            &fixture.ca,
            "Publish Reload Test Client B",
            "client-b",
            vec![ExtendedKeyUsagePurpose::ClientAuth],
        );
        std::fs::write(&fixture.client_cert_path, new_cert_pem.as_bytes())
            .expect("rewrite client cert");
        std::fs::write(&fixture.client_key_path, new_key_pem.as_bytes())
            .expect("rewrite client key");
        handle.reload();

        let (endpoint2, conn2) = connect(
            server_addr,
            TEST_SERVER_NAME,
            &watch,
            &CancellationToken::new(),
        )
        .await
        .expect("connect after successful recovery")
        .expect("connect must not be cancelled");
        let leaf_chain_2 = tokio::time::timeout(StdDuration::from_secs(2), cert_rx.recv())
            .await
            .expect("recovery cert timeout")
            .expect("recovery cert missing");
        assert_ne!(
            leaf_chain[0], leaf_chain_2[0],
            "after recovery reload, new leaf certificate should be presented",
        );
        conn2.close(0u32.into(), b"done");
        endpoint2.wait_idle().await;

        server_task.abort();
    }

    /// Regression test for the mid-retry reload path in
    /// `connect_repeatedly()`: when an attempt fails and the caller keeps
    /// retrying, a reload that completes mid-loop must be picked up by the
    /// next retry. Bug: if the first snapshot of `TlsWatch` were captured
    /// outside the retry loop, retries would keep re-presenting the stale
    /// material even after a successful reload.
    ///
    /// The retry loop is forced via an untrusted CA on the client side so
    /// the client's own `connecting.await` fails on every attempt (unlike
    /// client-cert rejection, which quinn surfaces only after connection
    /// establishment and would prematurely unwind the retry loop).
    #[tokio::test]
    async fn retry_loop_picks_up_reloaded_material_mid_flight() {
        init_crypto();

        let fixture = build_reload_fixture();
        let (server_addr, mut cert_rx, server_task) = spawn_capturing_server(&fixture.server_certs);

        // Seed the on-disk CA bundle with an unrelated CA that does NOT
        // trust the server's cert. The client's `connecting.await` will
        // reject every attempt, keeping `connect_repeatedly()` in its
        // retry loop.
        let untrusted_ca = build_ca();
        let untrusted_dir = tempfile::tempdir().expect("untrusted tempdir");
        let untrusted_ca_path = untrusted_dir.path().join("untrusted-ca.pem");
        std::fs::write(&untrusted_ca_path, untrusted_ca.pem()).expect("write untrusted ca");

        let untrusted_paths = CertPaths {
            cert_path: fixture.client_cert_path.clone(),
            key_path: fixture.client_key_path.clone(),
            ca_certs_paths: vec![untrusted_ca_path.to_string_lossy().into_owned()],
        };
        let loaded =
            crate::tls_reload::load_tls_material(&untrusted_paths).expect("initial material");
        let initial = Arc::new(loaded);

        // The `ReloadHandle` must load from paths that will resolve to
        // trusted material on reload, so point it at the real CA bundle.
        // The initial material (above) is the untrusted snapshot.
        let trusted_paths = build_client_paths(&fixture);
        let (handle, watch) = ReloadHandle::new(trusted_paths, initial);

        // Drive connect() concurrently; it must stay in the retry loop
        // because the client rejects the server's cert under the untrusted
        // CA snapshot.
        let watch_for_task = watch.clone();
        let connect_task = tokio::spawn(async move {
            connect(
                server_addr,
                TEST_SERVER_NAME,
                &watch_for_task,
                &CancellationToken::new(),
            )
            .await
        });

        // Wait long enough for at least one failed attempt plus the
        // initial 500ms backoff so the task is provably retrying.
        tokio::time::sleep(StdDuration::from_millis(1500)).await;
        if connect_task.is_finished() {
            let outcome = connect_task.await;
            panic!("connect returned unexpectedly before reload: {outcome:?}");
        }

        // Rotate the client leaf so the post-reload attempt presents a
        // different certificate than the initial (untrusted) snapshot and
        // we can assert the retry observed the reloaded material.
        let (new_cert_pem, new_key_pem) = sign_leaf(
            &fixture.ca,
            "Publish Reload Test Client Recovery",
            "client-recovery",
            vec![ExtendedKeyUsagePurpose::ClientAuth],
        );
        std::fs::write(&fixture.client_cert_path, new_cert_pem.as_bytes())
            .expect("rewrite client cert");
        std::fs::write(&fixture.client_key_path, new_key_pem.as_bytes())
            .expect("rewrite client key");
        handle.reload();

        // The in-progress retry loop must observe the reload on its next
        // attempt and succeed. Back-off can reach a few seconds by this
        // point, so allow a generous timeout.
        let (endpoint, conn) = tokio::time::timeout(StdDuration::from_secs(15), connect_task)
            .await
            .expect("connect did not complete after mid-retry reload")
            .expect("connect task panicked")
            .expect("connect must succeed once refreshed material is published")
            .expect("connect must not be cancelled");

        let leaf_chain = tokio::time::timeout(StdDuration::from_secs(5), cert_rx.recv())
            .await
            .expect("cert capture timeout")
            .expect("cert chain missing");
        let expected_chain =
            crate::comm::to_cert_chain(new_cert_pem.as_bytes()).expect("parse refreshed leaf");
        assert_eq!(
            leaf_chain[0], expected_chain[0],
            "retry after mid-loop reload must present the refreshed leaf",
        );

        conn.close(0u32.into(), b"done");
        endpoint.wait_idle().await;
        server_task.abort();
    }
}

mod bootroot_service_fqdn_contract {
    use std::{
        collections::{HashMap, HashSet},
        sync::Arc,
    };

    use giganto_client::publish::stream::RequestStreamRecord;
    use tokio::sync::RwLock;

    use super::fixtures::decode_semi_supervised_frame;
    use super::{NODE1, NODE2};
    use crate::comm::{
        StreamDirectChannels,
        ingest::NetworkKey,
        new_stream_direct_channels,
        peer::{PeerInfo, Peers},
        publish::{
            is_current_giganto_in_charge, notify_direct_stream, peer_in_charge_publish_addr,
        },
        stream_channel_key::StreamChannelKey,
    };
    use crate::server::service_fqdn_from_cert;
    use crate::test_bootroot::bootroot_cluster_certs;

    fn cert_derived_fqdn(node: crate::test_bootroot::TestNode) -> String {
        let (_, fqdn) = service_fqdn_from_cert(&bootroot_cluster_certs(node).certs)
            .expect("parse bootroot cert");
        fqdn
    }

    #[tokio::test]
    async fn cert_derived_sensor_is_service_fqdn() {
        assert_eq!(
            cert_derived_fqdn(NODE1.test_node),
            "giganto.node1.example.test"
        );
        assert_eq!(
            cert_derived_fqdn(NODE2.test_node),
            "giganto.node2.example.test"
        );
    }

    #[tokio::test]
    async fn is_current_giganto_in_charge_accepts_cert_derived_fqdn() {
        let local_fqdn = cert_derived_fqdn(NODE1.test_node);

        let ingest_sensors = Arc::new(RwLock::new(HashSet::from([local_fqdn.clone()])));

        assert!(is_current_giganto_in_charge(ingest_sensors.clone(), &local_fqdn).await);
        assert!(!is_current_giganto_in_charge(ingest_sensors, "node1").await);
    }

    #[tokio::test]
    async fn peer_in_charge_publish_addr_matches_peer_cert_fqdn() {
        let peer_fqdn = cert_derived_fqdn(NODE2.test_node);

        let peer_ip = "127.0.0.2".to_string();
        let peer_port = 38383;
        let peers: Peers = Arc::new(RwLock::new(HashMap::from([(
            peer_ip.clone(),
            PeerInfo {
                ingest_sensors: HashSet::from([peer_fqdn.clone()]),
                graphql_port: None,
                publish_port: Some(peer_port),
            },
        )])));

        let resolved = peer_in_charge_publish_addr(peers.clone(), &peer_fqdn).await;
        assert_eq!(
            resolved.map(|addr| addr.to_string()),
            Some(format!("{peer_ip}:{peer_port}"))
        );

        let missing = peer_in_charge_publish_addr(peers, "node2").await;
        assert!(missing.is_none());
    }

    #[tokio::test]
    async fn notify_direct_stream_embeds_cert_derived_fqdn_in_semi_supervised_payload() {
        let local_fqdn = cert_derived_fqdn(NODE1.test_node);
        let key = NetworkKey::new(&local_fqdn, RequestStreamRecord::Conn);

        let stream_direct_channels: StreamDirectChannels = new_stream_direct_channels();
        let (tx, mut rx) = crate::comm::stream_channel::stream_channel("test".to_string());
        let req_key = StreamChannelKey::SemiSupervised {
            publisher_sensor: local_fqdn.clone(),
            target_sensor: local_fqdn.clone(),
            record_type: RequestStreamRecord::Conn,
        };
        stream_direct_channels.write().await.insert(req_key, tx);

        let timestamp: i64 = 42;
        let payload = b"raw-event-bytes".to_vec();
        notify_direct_stream(
            &key,
            &payload,
            timestamp,
            &local_fqdn,
            &*stream_direct_channels.read().await,
        )
        .expect("notify_direct_stream");

        let frame = rx.recv().await.expect("frame received");
        // Match the wire layout used by the publish server's stream task,
        // which consumes the length-prefixed sensor before the raw payload.
        let (ts_bytes, rest) = frame.split_at(8);
        assert_eq!(i64::from_le_bytes(ts_bytes.try_into().unwrap()), timestamp);
        let (sensor_len_bytes, rest) = rest.split_at(4);
        let sensor_len = u32::from_le_bytes(sensor_len_bytes.try_into().unwrap()) as usize;
        let (sensor_bytes, rest) = rest.split_at(sensor_len);
        let (_raw_len, raw_payload) = rest.split_at(4);

        let (recv_ts, recv_sensor, recv_payload) = {
            let mut buf = Vec::new();
            buf.extend_from_slice(ts_bytes);
            buf.extend_from_slice(sensor_bytes);
            buf.extend_from_slice(raw_payload);
            decode_semi_supervised_frame(&buf)
        };
        assert_eq!(recv_ts, timestamp);
        assert_eq!(recv_sensor, local_fqdn);
        assert_eq!(recv_payload, payload);
    }
}

/// Shutdown behaviour of the publish subsystem: cancellation, drain, admission
/// closure, and the awaits that only a remote party could otherwise end.
mod shutdown {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration as StdDuration;

    use giganto_client::connection::{client_handshake, server_handshake};
    use giganto_client::publish::range::{MessageCode, RequestRange};
    use giganto_client::publish::{
        send_range_data_request, send_stream_request,
        stream::{RequestSemiSupervisedStream, RequestStreamRecord, StreamRequestPayload},
    };
    use quinn::Endpoint;
    use tokio::sync::mpsc;
    use tokio_util::sync::CancellationToken;

    use super::fixtures::{
        LogCapture, SERVER_SHUTDOWN_TIMEOUT, TEST_DRAIN_REPORT_INTERVAL, TestClient, TestHarness,
        assert_log_contains, build_filter_for_sensor, build_ingest_sensors, build_peer_idents,
        build_peers_for_sensor, build_range_request, build_test_certs, build_test_tls_watch,
        init_client, init_crypto, open_range_stream, recv_with_timeout, registered_target_sensors,
        setup_test_harness, spawn_server, start_log_capture, start_semi_supervised_subscription,
    };
    use super::{NODE1, NODE2, PROTOCOL_VERSION, SENSOR_SEMI_SUPERVISED_ONE};
    use crate::cancellation::{TaskTracker, drain_with_report};
    use crate::comm::publish::{
        PUBLISH_DRAIN_LABEL, PUBLISH_VERSION_REQ, Server, shutdown_publish,
    };
    use crate::comm::{new_pcap_sensors, new_peers_data, new_stream_direct_channels};
    use crate::server::config_server;
    use crate::storage::{Database, DbOptions};
    use crate::test_bootroot::{TestNode, bootroot_cluster_certs};

    /// How long a cancelled task is given to return before the assertion that
    /// it does fails.
    const CANCEL_TIMEOUT: StdDuration = StdDuration::from_secs(5);

    /// How long a caller is given to act on a peer's handshake answer before a
    /// test that wants it parked on its next await cancels it.
    const SETTLE_AFTER_HANDSHAKE: StdDuration = StdDuration::from_millis(300);

    fn captured(capture: &LogCapture) -> String {
        String::from_utf8_lossy(&capture.buffer.lock().expect("log capture lock poisoned"))
            .into_owned()
    }

    /// A publish listener that cannot bind reports the failure instead of
    /// panicking a spawned task.
    ///
    /// QUIC is UDP, so the port has to be held by a UDP socket for the publish
    /// listener to lose it.
    #[tokio::test]
    async fn a_bind_failure_returns_an_error_from_the_entry_task() {
        init_crypto();
        let occupied =
            std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("occupy the publish port");
        let addr = occupied.local_addr().expect("occupied addr");

        let temp_dir = tempfile::tempdir().expect("create publish temp dir");
        let db = Database::open(temp_dir.path(), &DbOptions::default())
            .expect("open publish test database");
        let certs = build_test_certs();
        let (peers, peer_idents) = new_peers_data(None);

        let err = Server::new(addr, &certs)
            .run(
                db,
                new_pcap_sensors(),
                new_stream_direct_channels(),
                build_ingest_sensors(),
                peers,
                peer_idents,
                build_test_tls_watch(&certs),
                CancellationToken::new(),
                TEST_DRAIN_REPORT_INTERVAL,
            )
            .await
            .expect_err("a publish listener that cannot bind must report it");
        assert!(
            format!("{err:#}").contains("failed to bind the publish listener"),
            "the bind failure should name itself, got: {err:#}"
        );
    }

    /// Cancelling the token lets the entry task return only after the work it
    /// admitted has returned, and the subscription's routing entries are gone
    /// by then.
    #[tokio::test]
    async fn cancellation_drains_publish_with_work_in_flight() {
        let mut harness = setup_test_harness().await;

        let _subscription = start_semi_supervised_subscription(
            &mut harness.publish,
            RequestStreamRecord::Conn,
            &[SENSOR_SEMI_SUPERVISED_ONE],
        )
        .await;

        // A request handler in flight alongside the subscription and the
        // request-stream task the connection started.
        let (mut send, _recv) = harness
            .publish
            .conn
            .open_bi()
            .await
            .expect("open a request stream");
        send_range_data_request(
            &mut send,
            MessageCode::ReqRange,
            build_range_request(SENSOR_SEMI_SUPERVISED_ONE, "conn"),
        )
        .await
        .expect("send a range request");

        assert_eq!(
            registered_target_sensors(&harness.stream_direct_channels).await,
            vec![SENSOR_SEMI_SUPERVISED_ONE.to_string()],
            "the subscription should be live when shutdown begins"
        );

        let TestHarness {
            _temp_dir,
            stream_direct_channels,
            server_handle,
            publish,
            ..
        } = harness;

        let (logs, _guard) = start_log_capture();
        tokio::time::timeout(SERVER_SHUTDOWN_TIMEOUT, server_handle.shutdown())
            .await
            .expect("the publish entry task should drain and return");

        assert!(
            registered_target_sensors(&stream_direct_channels)
                .await
                .is_empty(),
            "the subscription should have removed its routing entries before returning"
        );
        // A cooperative return is the success path, so the tracker's
        // completion safety net must have nothing to say about it.
        assert!(
            !captured(&logs).contains("tracked task did not run to completion"),
            "a cooperative shutdown must not report an incomplete task, got: {}",
            captured(&logs)
        );
        drop(publish);
    }

    /// A client that finishes QUIC transport setup and never sends its publish
    /// version message does not hold the drain open.
    ///
    /// Which of the two pre-admission branches gives up on this connection is
    /// deliberately not asserted. A client is established before the server
    /// is, so cancellation can land either on the `conn.await` that has not
    /// yielded a connection yet or on the `server_handshake` past it, and
    /// nothing the client can observe says which — the drain returning is what
    /// this test is for.
    #[tokio::test]
    async fn a_stalled_inbound_handshake_does_not_hold_the_drain_open() {
        init_crypto();
        let temp_dir = tempfile::tempdir().expect("create publish temp dir");
        let db = Database::open(temp_dir.path(), &DbOptions::default())
            .expect("open publish test database");
        let certs = build_test_certs();
        let (peers, peer_idents) = new_peers_data(None);
        let (server_addr, server_handle) = spawn_server(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
            db,
            new_pcap_sensors(),
            new_stream_direct_channels(),
            build_ingest_sensors(),
            peers,
            peer_idents,
            &certs,
        );

        // Transport setup only: no `client_handshake`, so the server's
        // `server_handshake` never resolves on its own.
        let client_endpoint = init_client();
        let stalled = client_endpoint
            .connect(server_addr, NODE1.server_name())
            .expect("connecting to the publish listener")
            .await
            .expect("the QUIC handshake should complete");

        tokio::time::timeout(SERVER_SHUTDOWN_TIMEOUT, server_handle.shutdown())
            .await
            .expect("a stalled version handshake must not hold the drain open");

        // Whichever branch gave up on it, the client is told rather than left
        // to time the connection out on its own.
        tokio::time::timeout(CANCEL_TIMEOUT, stalled.closed())
            .await
            .expect("the abandoned connection should have been closed");
    }

    /// A client that arrives after the accept loop has left is neither
    /// admitted nor rejected.
    #[tokio::test]
    async fn a_late_connection_is_dropped_rather_than_rejected() {
        init_crypto();
        let temp_dir = tempfile::tempdir().expect("create publish temp dir");
        let db = Database::open(temp_dir.path(), &DbOptions::default())
            .expect("open publish test database");
        let certs = build_test_certs();
        let (peers, peer_idents) = new_peers_data(None);
        let (server_addr, server_handle) = spawn_server(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
            db,
            new_pcap_sensors(),
            new_stream_direct_channels(),
            build_ingest_sensors(),
            peers,
            peer_idents,
            &certs,
        );

        let (logs, _guard) = start_log_capture();
        server_handle.token.cancel();

        let client_endpoint = init_client();
        let handshaked = tokio::time::timeout(StdDuration::from_secs(2), async {
            let conn = client_endpoint
                .connect(server_addr, NODE1.server_name())
                .ok()?
                .await
                .ok()?;
            client_handshake(&conn, PROTOCOL_VERSION).await.ok()
        })
        .await;
        assert!(
            !matches!(handshaked, Ok(Some(_))),
            "a client arriving after cancellation must not complete a publish version exchange"
        );

        tokio::time::timeout(SERVER_SHUTDOWN_TIMEOUT, server_handle.shutdown())
            .await
            .expect("a late arrival must not hold the drain open");

        assert!(
            !captured(&logs).contains("Rejected publish connection"),
            "a late arrival is dropped, not rejected, got: {}",
            captured(&logs)
        );
    }

    /// Work a still-running handler tries to register after the tracker has
    /// closed is refused, logged with what it belongs to, and not run outside
    /// the tracker.
    #[tokio::test]
    async fn a_closed_tracker_refuses_and_logs_a_relay_spawn() {
        init_crypto();
        const SENSOR: &str = "pcap_refused_after_close";

        let peer_certs = NODE2.build_certs();
        let super::fixtures::PeerPcapServer {
            addr: peer_addr,
            connection_rx,
            ..
        } = super::fixtures::setup_peer_pcap_server(peer_certs).await;

        let peers = build_peers_for_sensor(SENSOR, peer_addr);
        let peer_idents = build_peer_idents(peer_addr, NODE2.server_name());
        let certs = build_test_certs();
        let tls_watch = build_test_tls_watch(&certs);
        let (mut server_send, _ack_server, _ack_client) =
            super::fixtures::build_ack_stream("ack.refused").await;

        let tracker = TaskTracker::new();
        let token = tracker.root_token().clone();
        tracker.close().expect("close the publish tracker");

        let (logs, _guard) = start_log_capture();
        let pcap_dir = tempfile::tempdir().unwrap();
        let pcap_db = Database::open(pcap_dir.path(), &DbOptions::default()).unwrap();
        crate::comm::publish::process_pcap_extract_filters(
            pcap_db,
            vec![super::fixtures::build_filter_for_sensor(SENSOR, 10, 20)],
            new_pcap_sensors(),
            peers,
            peer_idents,
            tls_watch,
            &mut server_send,
            "publish-request-refused",
            false,
            &tracker,
            &token,
        )
        .await
        .expect("acknowledging the request still succeeds");

        assert_log_contains(&logs, "Rejected publish-pcap-relay-publish-request-refused").await;
        // Nothing ran in the refused relay's place: the peer never saw a dial.
        super::fixtures::assert_no_peer_connection(&tracker, connection_rx).await;
    }

    /// Drives one production `handle_connection` against `tracker` over a real
    /// QUIC connection, and returns the client side of it.
    ///
    /// The caller decides when the tracker closes, which is what makes the
    /// refusal branches reachable: a tracker closed before the call refuses
    /// the request-stream task, and one closed while the handler is running
    /// refuses whatever it registers next.
    async fn drive_handle_connection(
        tracker: &TaskTracker,
        stream_direct_channels: crate::comm::StreamDirectChannels,
    ) -> (TestClient, tempfile::TempDir) {
        init_crypto();
        let temp_dir = tempfile::tempdir().expect("create publish temp dir");
        let db = Database::open(temp_dir.path(), &DbOptions::default())
            .expect("open publish test database");
        let certs = build_test_certs();
        let server_config = config_server(&certs).expect("publish server config");
        let endpoint = Endpoint::server(
            server_config,
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        )
        .expect("start the publish listener");
        let server_addr = endpoint.local_addr().expect("publish local addr");

        let (peers, peer_idents) = new_peers_data(None);
        let handler_tracker = tracker.clone();
        let token = tracker.root_token().clone();
        tokio::spawn(async move {
            let incoming = endpoint.accept().await.expect("an incoming connection");
            let _ = crate::comm::publish::handle_connection(
                incoming,
                db,
                new_pcap_sensors(),
                stream_direct_channels,
                build_ingest_sensors(),
                peers,
                peer_idents,
                build_test_tls_watch(&certs),
                handler_tracker,
                token,
            )
            .await;
        });

        let client = TestClient::new(server_addr, NODE1.server_name()).await;
        (client, temp_dir)
    }

    /// A tracker closed before the connection handler reaches its
    /// request-stream spawn refuses it, logs the refusal with the connection
    /// it belongs to, and runs nothing in its place.
    #[tokio::test]
    async fn a_closed_tracker_refuses_the_request_stream_task() {
        init_crypto();
        let tracker = TaskTracker::new();
        tracker.close().expect("close the publish tracker");
        let channels = new_stream_direct_channels();

        let (logs, _guard) = start_log_capture();
        let (mut client, _temp_dir) = drive_handle_connection(&tracker, channels.clone()).await;

        assert_log_contains(&logs, "Rejected publish-req-stream-").await;

        // Nothing ran outside the tracker: no request-stream task means no
        // subscription can be started on this connection. The refused task's
        // receive side went with it, so the write below may be stopped
        // outright; either outcome says the same thing.
        let _ = send_stream_request(
            &mut client.send,
            StreamRequestPayload::SemiSupervised {
                record_type: RequestStreamRecord::Conn,
                request: RequestSemiSupervisedStream {
                    start: 0,
                    sensor: Some(vec![SENSOR_SEMI_SUPERVISED_ONE.to_string()]),
                },
            },
        )
        .await;
        assert!(
            tokio::time::timeout(StdDuration::from_secs(1), client.conn.accept_uni())
                .await
                .is_err(),
            "a refused request-stream task must not answer a subscription"
        );
        assert!(
            registered_target_sensors(&channels).await.is_empty(),
            "a refused request-stream task must register no routing entries"
        );

        tracker.cancel_children();
    }

    /// A tracker closed while a connection handler is running refuses the
    /// subscription and the request handler it registers next.
    #[tokio::test]
    async fn a_closed_tracker_refuses_a_subscription_and_a_request() {
        init_crypto();
        let tracker = TaskTracker::new();
        let channels = new_stream_direct_channels();
        let (mut client, _temp_dir) = drive_handle_connection(&tracker, channels.clone()).await;

        // The request-stream task is admitted before the close, so it is the
        // work it registers next that gets refused.
        let deadline = std::time::Instant::now() + CANCEL_TIMEOUT;
        while tracker.pending_count() == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "the request-stream task should have been admitted"
            );
            tokio::task::yield_now().await;
        }

        let (logs, _guard) = start_log_capture();
        tracker.close().expect("close the publish tracker");

        send_stream_request(
            &mut client.send,
            StreamRequestPayload::SemiSupervised {
                record_type: RequestStreamRecord::Conn,
                request: RequestSemiSupervisedStream {
                    start: 0,
                    sensor: Some(vec![SENSOR_SEMI_SUPERVISED_ONE.to_string()]),
                },
            },
        )
        .await
        .expect("sending a stream request");
        assert_log_contains(&logs, "Rejected publish-stream-").await;
        assert!(
            registered_target_sensors(&channels).await.is_empty(),
            "a refused subscription must register no routing entries"
        );

        // The other kind of subscription is registered from its own branch, so
        // it is refused separately and names itself from its own request
        // rather than from the connection.
        send_stream_request(
            &mut client.send,
            StreamRequestPayload::TimeSeriesGenerator {
                record_type: RequestStreamRecord::Conn,
                request: giganto_client::publish::stream::RequestTimeSeriesGeneratorStream {
                    start: 0,
                    id: "refused-id".to_string(),
                    src_ip: None,
                    dst_ip: None,
                    sensor: Some("refused_tsg_sensor".to_string()),
                },
            },
        )
        .await
        .expect("sending a time series generator stream request");
        assert_log_contains(
            &logs,
            "Rejected publish-stream-refused_tsg_sensor-Conn-refused-id",
        )
        .await;
        assert!(
            registered_target_sensors(&channels).await.is_empty(),
            "a refused time series generator subscription must register no routing entries"
        );

        let (mut send, _recv) = client.conn.open_bi().await.expect("open a request stream");
        send_range_data_request(
            &mut send,
            MessageCode::ReqRange,
            build_range_request(SENSOR_SEMI_SUPERVISED_ONE, "conn"),
        )
        .await
        .expect("send a range request");
        assert_log_contains(&logs, "Rejected publish-request-").await;

        tracker.cancel_children();
    }

    /// A retry loop dialing a peer that never answers gives up when its token
    /// fires, rather than dialing through the drain.
    #[tokio::test]
    async fn connect_repeatedly_gives_up_a_dial_on_cancellation() {
        init_crypto();
        // A UDP socket nobody reads: the dial reaches a live port, so no ICMP
        // rejection cuts it short, and it waits out its handshake timeout.
        let black_hole = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind the black hole socket");
        let peer_addr = black_hole.local_addr().expect("black hole addr");

        let certs = build_test_certs();
        let tls_watch = build_test_tls_watch(&certs);
        let endpoint = Endpoint::client("[::]:0".parse().expect("client addr"))
            .expect("build a client endpoint");
        let token = CancellationToken::new();

        let dial = tokio::spawn({
            let token = token.clone();
            async move {
                crate::comm::publish::connect_repeatedly(
                    &endpoint,
                    peer_addr,
                    NODE2.server_name(),
                    &tls_watch,
                    &token,
                )
                .await
            }
        });

        // The first datagram off the endpoint is the dial: it proves the
        // attempt is in flight before the token fires, with no sleep to guess
        // at how long that takes.
        let mut buf = [0_u8; 1];
        tokio::time::timeout(CANCEL_TIMEOUT, black_hole.recv_from(&mut buf))
            .await
            .expect("the dial should reach the black hole")
            .expect("read the dial datagram");

        token.cancel();
        let outcome = tokio::time::timeout(CANCEL_TIMEOUT, dial)
            .await
            .expect("a cancelled dial must return")
            .expect("the dial task should not panic")
            .expect("giving up a dial is a normal return, not an error");
        assert!(
            outcome.is_none(),
            "a cancelled dial reports that it produced no connection"
        );
    }

    /// The wait between dial attempts loses the same race.
    ///
    /// The server name is not a valid DNS name, so every attempt fails inside
    /// `connect_with` without touching the network and the loop is in its
    /// backoff almost at once.
    #[tokio::test]
    async fn connect_repeatedly_gives_up_a_retry_sleep_on_cancellation() {
        init_crypto();
        let certs = build_test_certs();
        let tls_watch = build_test_tls_watch(&certs);
        let endpoint = Endpoint::client("[::]:0".parse().expect("client addr"))
            .expect("build a client endpoint");
        let token = CancellationToken::new();
        let peer_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1);

        let (logs, _guard) = start_log_capture();
        let dial = tokio::spawn({
            let token = token.clone();
            async move {
                crate::comm::publish::connect_repeatedly(
                    &endpoint,
                    peer_addr,
                    "not a valid dns name",
                    &tls_watch,
                    &token,
                )
                .await
            }
        });

        // The failure log is what says the loop has reached its backoff.
        assert_log_contains(&logs, "Cannot connect:").await;

        token.cancel();
        let outcome = tokio::time::timeout(CANCEL_TIMEOUT, dial)
            .await
            .expect("a cancelled retry sleep must return")
            .expect("the dial task should not panic")
            .expect("giving up a retry is a normal return, not an error");
        assert!(
            outcome.is_none(),
            "a cancelled retry reports that it produced no connection"
        );
    }

    /// A peer that accepts a QUIC connection and never answers the publish
    /// version exchange releases on cancellation.
    #[tokio::test]
    async fn a_stalled_outbound_handshake_releases_on_cancellation() {
        init_crypto();
        let peer_certs = NODE2.build_certs();
        let server_config = config_server(&peer_certs).expect("peer publish server config");
        let endpoint = Endpoint::server(
            server_config,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .expect("start the stalling peer listener");
        let peer_addr = endpoint.local_addr().expect("stalling peer addr");

        let (accepted_tx, mut accepted_rx) = mpsc::unbounded_channel();
        let accept_endpoint = endpoint.clone();
        let _accept = tokio::spawn(async move {
            let Some(incoming) = accept_endpoint.accept().await else {
                return;
            };
            let Ok(connection) = incoming.await else {
                return;
            };
            let _ = accepted_tx.send(());
            // Never answers the version exchange; hold the connection open.
            std::future::pending::<()>().await;
            drop(connection);
        });

        let certs = build_test_certs();
        let tls_watch = build_test_tls_watch(&certs);
        let token = CancellationToken::new();

        let (connected, ()) = tokio::join!(
            crate::comm::publish::connect(peer_addr, NODE2.server_name(), &tls_watch, &token),
            async {
                recv_with_timeout(&mut accepted_rx, "stalling peer accept", CANCEL_TIMEOUT).await;
                token.cancel();
            },
        );
        assert!(
            connected
                .expect("giving up a handshake is a normal return, not an error")
                .is_none(),
            "a cancelled outbound handshake reports no connection"
        );
    }

    /// A peer that takes a range request and then goes quiet does not hold the
    /// receive loop, or the drain behind it, open.
    #[tokio::test]
    async fn a_quiet_peer_releases_the_range_receive_loop_on_cancellation() {
        init_crypto();
        const SENSOR: &str = "range_quiet_peer";

        let peer_certs = NODE2.build_certs();
        let server_config = config_server(&peer_certs).expect("peer publish server config");
        let endpoint = Endpoint::server(
            server_config,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .expect("start the quiet peer listener");
        let peer_addr = endpoint.local_addr().expect("quiet peer addr");

        let (requested_tx, mut requested_rx) = mpsc::unbounded_channel();
        let accept_endpoint = endpoint.clone();
        let _accept = tokio::spawn(async move {
            let Some(incoming) = accept_endpoint.accept().await else {
                return;
            };
            let Ok(connection) = incoming.await else {
                return;
            };
            if server_handshake(&connection, PUBLISH_VERSION_REQ)
                .await
                .is_err()
            {
                return;
            }
            let Ok((send, mut recv)) = connection.accept_bi().await else {
                return;
            };
            if giganto_client::publish::receive_range_data_request(&mut recv)
                .await
                .is_err()
            {
                return;
            }
            let _ = requested_tx.send(());
            // Takes the request and answers nothing.
            std::future::pending::<()>().await;
            drop(send);
        });

        let peer_idents = build_peer_idents(peer_addr, NODE2.server_name());
        let certs = build_test_certs();
        let tls_watch = build_test_tls_watch(&certs);
        let token = CancellationToken::new();
        let (mut send, _client_conn) = open_range_stream("range.quiet.peer").await;

        let request_range = RequestRange {
            sensor: SENSOR.to_string(),
            kind: "conn".to_string(),
            start: 0,
            end: i64::MAX,
            count: 5,
        };
        let (relayed, ()) = tokio::join!(
            crate::comm::publish::process_range_data_in_peer_giganto::<u8>(
                &mut send,
                peer_idents,
                peer_addr,
                &tls_watch,
                request_range,
                &token,
            ),
            async {
                recv_with_timeout(
                    &mut requested_rx,
                    "quiet peer range request",
                    CANCEL_TIMEOUT,
                )
                .await;
                token.cancel();
            },
        );
        relayed.expect("a peer that goes quiet ends the relay cooperatively");
    }

    /// A publish client can still be built against the harness after the
    /// entry task has drained, and gets nothing.
    #[tokio::test]
    async fn the_endpoint_is_closed_only_after_the_drain() {
        init_crypto();
        let temp_dir = tempfile::tempdir().expect("create publish temp dir");
        let db = Database::open(temp_dir.path(), &DbOptions::default())
            .expect("open publish test database");
        let certs = build_test_certs();
        let (peers, peer_idents) = new_peers_data(None);
        let stream_direct_channels = new_stream_direct_channels();
        let (server_addr, server_handle) = spawn_server(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
            db,
            new_pcap_sensors(),
            stream_direct_channels.clone(),
            build_ingest_sensors(),
            peers,
            peer_idents,
            &certs,
        );

        let mut client = TestClient::new(server_addr, NODE1.server_name()).await;
        let _subscription = start_semi_supervised_subscription(
            &mut client,
            RequestStreamRecord::Conn,
            &[SENSOR_SEMI_SUPERVISED_ONE],
        )
        .await;

        // The subscription is up, so its cleanup runs during the drain, on a
        // connection the entry task closes only afterwards.
        tokio::time::timeout(SERVER_SHUTDOWN_TIMEOUT, server_handle.shutdown())
            .await
            .expect("the entry task should drain and return");
        assert!(
            registered_target_sensors(&stream_direct_channels)
                .await
                .is_empty(),
            "the subscription's cleanup should have run before the entry task returned"
        );

        // A connection that has admitted work is left for the post-drain
        // endpoint close, which sends no reason. The only branches that close
        // a publish connection themselves — the one that gives up on the
        // version handshake and the one that rejects an incompatible version —
        // both send one, so an empty reason says neither of them fired here.
        let closed = tokio::time::timeout(CANCEL_TIMEOUT, client.conn.closed())
            .await
            .expect("the drained connection should have been closed");
        assert!(
            matches!(
                &closed,
                quinn::ConnectionError::ApplicationClosed(close) if close.reason.is_empty()
            ),
            "a connection with work in flight should outlive the drain and be closed \
             by the endpoint, got: {closed:?}"
        );

        // The listener is gone once the entry task has returned.
        let late = init_client();
        let refused = tokio::time::timeout(StdDuration::from_secs(2), async {
            late.connect(server_addr, NODE1.server_name())
                .ok()?
                .await
                .ok()
        })
        .await;
        assert!(
            !matches!(refused, Ok(Some(_))),
            "the publish endpoint should be closed once the entry task has returned"
        );
        drop(client);
    }

    /// A peer relay that gives up on cancellation leaves the range response
    /// unterminated.
    ///
    /// The client can only tell an incomplete response apart from an empty one
    /// by the missing terminator, so a relay that returned early must not let
    /// its caller write one. The token is cancelled before the call, so the
    /// dial gives up on its first check and every step after it runs without
    /// yielding — the same window a cancellation landing mid-poll opens.
    #[tokio::test]
    async fn a_cancelled_peer_range_relay_writes_no_terminator() {
        init_crypto();
        const SENSOR: &str = "range_cancelled_before_dial";

        let temp_dir = tempfile::tempdir().expect("create publish temp dir");
        let db = Database::open(temp_dir.path(), &DbOptions::default())
            .expect("open publish test database");
        let store = db.conn_store().expect("open the conn store");

        // Nothing listens here: if the relay dialled at all, it would retry
        // until the token stopped it rather than return at once.
        let peer_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1);
        let peers = build_peers_for_sensor(SENSOR, peer_addr);
        let peer_idents = build_peer_idents(peer_addr, NODE2.server_name());
        let certs = build_test_certs();
        let tls_watch = build_test_tls_watch(&certs);
        let token = CancellationToken::new();
        token.cancel();

        let (mut send, client_conn) = open_range_stream("range.cancelled.relay").await;
        crate::comm::publish::process_range_data::<giganto_client::ingest::network::Conn, u8>(
            &mut send,
            store,
            RequestRange {
                sensor: SENSOR.to_string(),
                kind: "conn".to_string(),
                start: 0,
                end: i64::MAX,
                count: 5,
            },
            super::fixtures::build_ingest_sensors_from_list(&[]),
            peers,
            peer_idents,
            &tls_watch,
            &token,
            false,
        )
        .await
        .expect("giving up a relay is a normal return, not an error");

        assert_no_terminator(&client_conn, "range").await;
    }

    /// The raw-data path owes the client the same.
    #[tokio::test]
    async fn a_cancelled_peer_raw_data_relay_writes_no_terminator() {
        init_crypto();
        const SENSOR: &str = "raw_cancelled_before_dial";

        let temp_dir = tempfile::tempdir().expect("create publish temp dir");
        let db = Database::open(temp_dir.path(), &DbOptions::default())
            .expect("open publish test database");
        let store = db.conn_store().expect("open the conn store");

        let peer_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1);
        let peers = build_peers_for_sensor(SENSOR, peer_addr);
        let peer_idents = build_peer_idents(peer_addr, NODE2.server_name());
        let certs = build_test_certs();
        let tls_watch = build_test_tls_watch(&certs);
        let token = CancellationToken::new();
        token.cancel();

        let (mut send, client_conn) = open_range_stream("raw.cancelled.relay").await;
        crate::comm::publish::process_raw_events::<giganto_client::ingest::network::Conn, u8>(
            &mut send,
            store,
            giganto_client::publish::range::RequestRawData {
                kind: "conn".to_string(),
                input: vec![(SENSOR.to_string(), vec![1])],
            },
            super::fixtures::build_ingest_sensors_from_list(&[]),
            peers,
            peer_idents,
            &tls_watch,
            &token,
        )
        .await
        .expect("giving up a relay is a normal return, not an error");

        assert_no_terminator(&client_conn, "raw-data").await;
    }

    /// Fails if the server wrote anything the client could read as a complete
    /// response.
    ///
    /// A relay that gave up may have written nothing at all, so an unopened
    /// stream counts as no terminator; what must not arrive is the `None` that
    /// says the response is done.
    async fn assert_no_terminator(client_conn: &quinn::Connection, label: &str) {
        let Ok(Ok(mut recv)) =
            tokio::time::timeout(StdDuration::from_secs(1), client_conn.accept_uni()).await
        else {
            return;
        };
        let received = tokio::time::timeout(
            StdDuration::from_secs(1),
            giganto_client::publish::receive_range_data::<Option<(i64, String, Vec<u8>)>>(
                &mut recv,
            ),
        )
        .await;
        assert!(
            !matches!(received, Ok(Ok(None))),
            "a cancelled {label} relay must not tell the client the response is complete"
        );
    }

    /// A relay that was already accepted and is cancelled while dialing
    /// reports what it gave up rather than claiming it delivered.
    ///
    /// The acknowledgement written before the relay started promised
    /// acceptance, not delivery, so the log is the only place the abandoned
    /// filter is accounted for.
    #[tokio::test]
    async fn a_cancelled_pcap_relay_reports_what_it_gave_up() {
        init_crypto();
        const SENSOR: &str = "pcap_relay_cancelled_mid_dial";

        // A UDP socket nobody reads, so the dial waits out its handshake
        // timeout instead of being refused.
        let black_hole = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind the black hole socket");
        let peer_addr = black_hole.local_addr().expect("black hole addr");

        let peers = build_peers_for_sensor(SENSOR, peer_addr);
        let peer_idents = build_peer_idents(peer_addr, NODE2.server_name());
        let certs = build_test_certs();
        let tls_watch = build_test_tls_watch(&certs);
        let (mut server_send, _ack_server, _ack_client) =
            super::fixtures::build_ack_stream("ack.cancelled.relay").await;

        let tracker = TaskTracker::new();
        let token = tracker.root_token().clone();

        let (logs, _guard) = start_log_capture();
        let pcap_dir = tempfile::tempdir().unwrap();
        let pcap_db = Database::open(pcap_dir.path(), &DbOptions::default()).unwrap();
        crate::comm::publish::process_pcap_extract_filters(
            pcap_db,
            vec![super::fixtures::build_filter_for_sensor(SENSOR, 10, 20)],
            new_pcap_sensors(),
            peers,
            peer_idents,
            tls_watch,
            &mut server_send,
            "publish-request-cancelled",
            false,
            &tracker,
            &token,
        )
        .await
        .expect("the request is acknowledged before the relay starts");

        // The first datagram off the relay's endpoint says the dial is in
        // flight, so the cancellation below lands on a real attempt.
        let mut buf = [0_u8; 1];
        tokio::time::timeout(CANCEL_TIMEOUT, black_hole.recv_from(&mut buf))
            .await
            .expect("the relay should have dialled the peer")
            .expect("read the dial datagram");

        tracker.cancel_children();
        assert_log_contains(&logs, "gave up PCAP request on shutdown").await;

        // The relay returns cooperatively, so the drain behind it empties.
        tokio::time::timeout(CANCEL_TIMEOUT, async {
            crate::cancellation::drain_with_report(
                &tracker,
                StdDuration::from_millis(100),
                "publish-test",
            )
            .await
        })
        .await
        .expect("a cancelled relay must let the drain finish")
        .expect("draining the test tracker");
        assert!(
            !captured(&logs).contains("tracked task did not run to completion"),
            "a cancelled relay returns cooperatively, got: {}",
            captured(&logs)
        );
    }

    /// A packet-capture relay accepted through the production entry task holds
    /// the drain open until it gives up, and the entry task returns only
    /// afterwards.
    ///
    /// The relay is the one tracked publish task with no client stream of its
    /// own: its acknowledgement is written before it starts, so nothing the
    /// client can observe says whether the drain waited for it. Driving it
    /// through `BoundServer::run`, rather than calling
    /// `process_pcap_extract_filters` against a tracker the test built itself,
    /// is what puts the entry task's own tracker between the two.
    #[tokio::test]
    async fn the_drain_waits_for_a_pcap_relay_started_through_the_entry_task() {
        init_crypto();
        const SENSOR: &str = "pcap_relay_drained_by_entry_task";

        // A UDP socket nobody reads, so the relay's dial stays in flight
        // instead of being refused.
        let black_hole = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind the black hole socket");
        let peer_addr = black_hole.local_addr().expect("black hole addr");

        let temp_dir = tempfile::tempdir().expect("create publish temp dir");
        let db = Database::open(temp_dir.path(), &DbOptions::default())
            .expect("open publish test database");
        let certs = build_test_certs();
        let (server_addr, server_handle) = spawn_server(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
            db,
            new_pcap_sensors(),
            new_stream_direct_channels(),
            build_ingest_sensors(),
            build_peers_for_sensor(SENSOR, peer_addr),
            build_peer_idents(peer_addr, NODE2.server_name()),
            &certs,
        );

        // Not a peer: a peer's request is not relayed.
        let client_certs = bootroot_cluster_certs(TestNode::Reconverge);
        let mut client =
            TestClient::with_certs(server_addr, NODE1.server_name(), &client_certs).await;
        let (logs, _guard) = start_log_capture();
        send_stream_request(
            &mut client.send,
            StreamRequestPayload::PcapExtraction {
                filter: vec![build_filter_for_sensor(SENSOR, 10, 20)],
            },
        )
        .await
        .expect("sending the pcap extraction request");

        // The first datagram off the relay's endpoint says its task is live
        // and parked in the dial, so the shutdown below lands on real work
        // rather than on a relay that has not started yet.
        let mut buf = [0_u8; 1];
        tokio::time::timeout(CANCEL_TIMEOUT, black_hole.recv_from(&mut buf))
            .await
            .expect("the relay should have dialled the peer")
            .expect("read the dial datagram");

        tokio::time::timeout(SERVER_SHUTDOWN_TIMEOUT, server_handle.shutdown())
            .await
            .expect("a relay parked in a dial must not hold the drain open");

        // The relay named itself and reported the filter it could not deliver,
        // and it returned cooperatively rather than being dropped mid-dial.
        assert!(
            captured(&logs).contains("publish-pcap-relay-"),
            "the report should name the relay task, got: {}",
            captured(&logs)
        );
        assert!(
            captured(&logs).contains("gave up PCAP request on shutdown"),
            "the relay should have reported what it gave up, got: {}",
            captured(&logs)
        );
        assert!(
            !captured(&logs).contains("tracked task did not run to completion"),
            "a cancelled relay returns cooperatively, got: {}",
            captured(&logs)
        );
        drop(client);
    }

    /// A publish task that lingers past a drain interval produces a reported
    /// pending round, and the drain attempt that follows reaches the task
    /// rather than aborting it.
    ///
    /// No production publish path can be made to outlast the shared five
    /// second report interval on demand, so the straggler is a task registered
    /// the way publish registers its own — same tracker shape, same name form.
    /// The interval is the constant the entry task passes, and virtual time is
    /// what lets two rounds expire without a wall-clock wait, so the rounds
    /// asserted below are the ones a real publish shutdown would emit.
    #[tokio::test(start_paused = true)]
    async fn the_drain_reports_a_straggler_and_waits_for_it() {
        let (logs, _guard) = start_log_capture();
        let token = CancellationToken::new();
        let tracker = TaskTracker::with_token(token);

        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let straggler = tracker
            .spawn("publish-request-straggler", |_token| async move {
                // Deliberately deaf to its token: what is under test is the
                // drain loop's tolerance of a task that is slow to return, not
                // the task's own cooperation.
                let _ = release_rx.await;
            })
            .expect("register the straggling publish task");

        let drain = tokio::spawn({
            let tracker = tracker.clone();
            async move {
                drain_with_report(&tracker, TEST_DRAIN_REPORT_INTERVAL, PUBLISH_DRAIN_LABEL).await
            }
        });

        // Virtual time advances only while every task is idle, so this lets
        // exactly two rounds expire and releases the straggler while the third
        // is in flight. Nothing waits out a real interval.
        tokio::time::sleep(TEST_DRAIN_REPORT_INTERVAL * 2 + TEST_DRAIN_REPORT_INTERVAL / 2).await;
        release_tx
            .send(())
            .expect("the drain should still be waiting on the straggler");

        drain
            .await
            .expect("the drain task should not panic")
            .expect("the drain should finish once the straggler returns");

        // The straggler returned on its own rather than being aborted, which
        // is what the tracker's completion safety net would otherwise report.
        straggler
            .await
            .expect("the straggler should not have been aborted");
        assert_eq!(tracker.pending_count(), 0);

        let output = captured(&logs);
        assert!(
            output.contains("publish drain round 1: 1 task(s) still pending"),
            "the first pending round should be reported, got: {output}"
        );
        assert!(
            output.contains("publish drain round 2: 1 task(s) still pending"),
            "another drain attempt should follow the reported round, got: {output}"
        );
        assert!(
            output.contains("publish-request-straggler"),
            "the report should name the straggling task, got: {output}"
        );
        assert!(
            !output.contains("tracked task did not run to completion"),
            "a straggler the drain waits for is not aborted, got: {output}"
        );
    }

    /// A relay cancelled before it looks at its first filter reports the whole
    /// batch as given up rather than starting on it.
    ///
    /// The acknowledgement is written before the relay is registered, so a
    /// cancellation landing in that gap leaves a client believing its request
    /// was accepted and nothing anywhere saying it was not carried out. The
    /// single-threaded runtime is what makes the gap addressable: the relay is
    /// registered but unpolled until this test yields, so the cancellation
    /// below is guaranteed to arrive before its first filter is read.
    #[tokio::test(flavor = "current_thread")]
    async fn a_relay_cancelled_before_it_starts_reports_the_filter_it_dropped() {
        init_crypto();
        const SENSOR: &str = "pcap_relay_cancelled_before_start";

        let (pcap_sensors, mut filter_rx) = super::fixtures::setup_local_pcap_sensor(SENSOR).await;
        let (peers, peer_idents) = new_peers_data(None);
        let certs = build_test_certs();
        let tls_watch = build_test_tls_watch(&certs);
        let (mut server_send, _ack_server, _ack_client) =
            super::fixtures::build_ack_stream("ack.before.start").await;

        let tracker = TaskTracker::new();
        let token = tracker.root_token().clone();

        let (logs, _guard) = start_log_capture();
        let pcap_dir = tempfile::tempdir().unwrap();
        let pcap_db = Database::open(pcap_dir.path(), &DbOptions::default()).unwrap();
        crate::comm::publish::process_pcap_extract_filters(
            pcap_db,
            vec![build_filter_for_sensor(SENSOR, 10, 20)],
            pcap_sensors,
            peers,
            peer_idents,
            tls_watch,
            &mut server_send,
            "publish-request-before-start",
            false,
            &tracker,
            &token,
        )
        .await
        .expect("the request is acknowledged before the relay starts");

        // Nothing has been awaited since the relay was registered, so it has
        // not run yet and this lands on its first check.
        tracker.cancel_children();

        assert_log_contains(&logs, "gave up PCAP request on shutdown").await;
        assert!(
            !matches!(
                tokio::time::timeout(StdDuration::from_millis(200), filter_rx.recv()).await,
                Ok(Some(_))
            ),
            "a relay that gave up before it started must not reach the sensor"
        );

        tokio::time::timeout(CANCEL_TIMEOUT, async {
            drain_with_report(&tracker, StdDuration::from_millis(100), "publish-test").await
        })
        .await
        .expect("a relay that gave up must let the drain finish")
        .expect("draining the test tracker");
    }

    /// A relay cancelled while a sensor is holding its request reports what it
    /// gave up instead of waiting the sensor out.
    ///
    /// The exchange with a sensor is the one relay step with no peer
    /// connection behind it, so nothing is closed on the way out; the log is
    /// all that accounts for the filter, and the drain behind the relay is
    /// what a missing branch here would hold open.
    #[tokio::test]
    async fn a_relay_cancelled_mid_sensor_exchange_reports_what_it_gave_up() {
        init_crypto();
        const SENSOR: &str = "pcap_relay_quiet_sensor";

        let (sensor_conn, mut requested_rx, _sensor_server, _sensor_client) =
            silent_pcap_sensor().await;
        let pcap_sensors = new_pcap_sensors();
        pcap_sensors
            .write()
            .await
            .insert(SENSOR.to_string(), vec![sensor_conn]);

        let (peers, peer_idents) = new_peers_data(None);
        let certs = build_test_certs();
        let tls_watch = build_test_tls_watch(&certs);
        let (mut server_send, _ack_server, _ack_client) =
            super::fixtures::build_ack_stream("ack.quiet.sensor").await;

        let tracker = TaskTracker::new();
        let token = tracker.root_token().clone();

        let (logs, _guard) = start_log_capture();
        let pcap_dir = tempfile::tempdir().unwrap();
        let pcap_db = Database::open(pcap_dir.path(), &DbOptions::default()).unwrap();
        crate::comm::publish::process_pcap_extract_filters(
            pcap_db,
            vec![build_filter_for_sensor(SENSOR, 30, 40)],
            pcap_sensors,
            peers,
            peer_idents,
            tls_watch,
            &mut server_send,
            "publish-request-quiet-sensor",
            false,
            &tracker,
            &token,
        )
        .await
        .expect("the request is acknowledged before the relay starts");

        // The sensor has the request and is answering nothing, so the relay is
        // parked on the acknowledgement when this fires.
        recv_with_timeout(
            &mut requested_rx,
            "the sensor's pcap request",
            CANCEL_TIMEOUT,
        )
        .await;
        tracker.cancel_children();

        assert_log_contains(&logs, "gave up PCAP request on shutdown").await;

        tokio::time::timeout(CANCEL_TIMEOUT, async {
            drain_with_report(&tracker, StdDuration::from_millis(100), "publish-test").await
        })
        .await
        .expect("a cancelled sensor exchange must let the drain finish")
        .expect("draining the test tracker");
    }

    /// An uncancelled relay stays registered until the peer has acknowledged
    /// the request it carried, so the drain covers the whole exchange.
    ///
    /// Every other relay assertion in this module ends on a cancellation, and
    /// a relay that returned as soon as it had written the request would pass
    /// all of them while leaving the acknowledgement to arrive after the
    /// subsystem had gone. The drain here neither closes admission early nor
    /// cancels, so the only thing that can end it is the relay finishing on
    /// its own terms.
    #[tokio::test]
    async fn a_relay_stays_registered_until_the_peer_acknowledges() {
        init_crypto();
        const SENSOR: &str = "pcap_relay_peer_ack";

        let peer_certs = NODE2.build_certs();
        let super::fixtures::PeerPcapServer {
            addr: peer_addr,
            mut filter_rx,
            ..
        } = super::fixtures::setup_peer_pcap_server(peer_certs).await;

        let peers = build_peers_for_sensor(SENSOR, peer_addr);
        let peer_idents = build_peer_idents(peer_addr, NODE2.server_name());
        let certs = build_test_certs();
        let tls_watch = build_test_tls_watch(&certs);
        let (mut server_send, _ack_server, _ack_client) =
            super::fixtures::build_ack_stream("ack.peer.ack").await;

        let tracker = TaskTracker::new();
        let token = tracker.root_token().clone();

        let filter = build_filter_for_sensor(SENSOR, 50, 60);
        let (logs, _guard) = start_log_capture();
        let pcap_dir = tempfile::tempdir().unwrap();
        let pcap_db = Database::open(pcap_dir.path(), &DbOptions::default()).unwrap();
        crate::comm::publish::process_pcap_extract_filters(
            pcap_db,
            vec![filter.clone()],
            new_pcap_sensors(),
            peers,
            peer_idents,
            tls_watch,
            &mut server_send,
            "publish-request-peer-ack",
            false,
            &tracker,
            &token,
        )
        .await
        .expect("the request is acknowledged before the relay starts");

        // Closes admission and waits, but never cancels: the relay returns
        // because it is done, not because it was told to stop.
        let outcome = tokio::time::timeout(CANCEL_TIMEOUT, tracker.drain(CANCEL_TIMEOUT))
            .await
            .expect("the relay should return well inside the timeout")
            .expect("draining the test tracker");
        assert!(
            matches!(outcome, crate::cancellation::DrainOutcome::Drained),
            "an uncancelled relay should finish the exchange it started"
        );

        let relayed =
            recv_with_timeout(&mut filter_rx, "the peer's pcap filter", CANCEL_TIMEOUT).await;
        assert_eq!(relayed.start_time, filter.start_time);

        let output = captured(&logs);
        assert!(
            !output.contains("gave up"),
            "an acknowledged relay gives nothing up, got: {output}"
        );
        assert!(
            !output.contains("Failed to receive ack response from peer"),
            "the peer answered, got: {output}"
        );
    }

    /// A relay cancelled while it waits for a peer's acknowledgement reports
    /// the wait it abandoned and closes the connection behind it.
    ///
    /// The peer already has the request and may still act on it, so the loss
    /// is only the confirmation; what must not happen is the relay holding the
    /// drain open until a peer that has gone quiet answers.
    #[tokio::test]
    async fn a_relay_gives_up_waiting_for_a_peer_acknowledgement() {
        init_crypto();
        const SENSOR: &str = "pcap_relay_unacknowledging_peer";

        let peer_certs = NODE2.build_certs();
        let server_config = config_server(&peer_certs).expect("peer publish server config");
        let endpoint = Endpoint::server(
            server_config,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .expect("start the unacknowledging peer listener");
        let peer_addr = endpoint.local_addr().expect("unacknowledging peer addr");

        let (requested_tx, mut requested_rx) = mpsc::unbounded_channel();
        let accept_endpoint = endpoint.clone();
        let _accept = tokio::spawn(async move {
            let Some(incoming) = accept_endpoint.accept().await else {
                return;
            };
            let Ok(connection) = incoming.await else {
                return;
            };
            if server_handshake(&connection, PUBLISH_VERSION_REQ)
                .await
                .is_err()
            {
                return;
            }
            let Ok((send, mut recv)) = connection.accept_bi().await else {
                return;
            };
            if giganto_client::publish::receive_range_data_request(&mut recv)
                .await
                .is_err()
            {
                return;
            }
            let _ = requested_tx.send(());
            // Takes the request and acknowledges nothing.
            std::future::pending::<()>().await;
            drop(send);
        });

        let peers = build_peers_for_sensor(SENSOR, peer_addr);
        let peer_idents = build_peer_idents(peer_addr, NODE2.server_name());
        let certs = build_test_certs();
        let tls_watch = build_test_tls_watch(&certs);
        let (mut server_send, _ack_server, _ack_client) =
            super::fixtures::build_ack_stream("ack.unacknowledging.peer").await;

        let tracker = TaskTracker::new();
        let token = tracker.root_token().clone();

        let (logs, _guard) = start_log_capture();
        let pcap_dir = tempfile::tempdir().unwrap();
        let pcap_db = Database::open(pcap_dir.path(), &DbOptions::default()).unwrap();
        crate::comm::publish::process_pcap_extract_filters(
            pcap_db,
            vec![build_filter_for_sensor(SENSOR, 70, 80)],
            new_pcap_sensors(),
            peers,
            peer_idents,
            tls_watch,
            &mut server_send,
            "publish-request-unacknowledged",
            false,
            &tracker,
            &token,
        )
        .await
        .expect("the request is acknowledged before the relay starts");

        recv_with_timeout(&mut requested_rx, "the peer's pcap request", CANCEL_TIMEOUT).await;
        tracker.cancel_children();

        assert_log_contains(&logs, "gave up PCAP request on shutdown").await;

        tokio::time::timeout(CANCEL_TIMEOUT, async {
            drain_with_report(&tracker, StdDuration::from_millis(100), "publish-test").await
        })
        .await
        .expect("a relay that gave up on an acknowledgement must let the drain finish")
        .expect("draining the test tracker");
    }

    /// The raw-data relay owes the same as the range one: a peer that takes
    /// the request and goes quiet does not hold the receive loop, or the drain
    /// behind it, open.
    #[tokio::test]
    async fn a_quiet_peer_releases_the_raw_data_receive_loop_on_cancellation() {
        init_crypto();
        const SENSOR: &str = "raw_quiet_peer";

        let peer_certs = NODE2.build_certs();
        let server_config = config_server(&peer_certs).expect("peer publish server config");
        let endpoint = Endpoint::server(
            server_config,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .expect("start the quiet peer listener");
        let peer_addr = endpoint.local_addr().expect("quiet peer addr");

        let (requested_tx, mut requested_rx) = mpsc::unbounded_channel();
        let accept_endpoint = endpoint.clone();
        let _accept = tokio::spawn(async move {
            let Some(incoming) = accept_endpoint.accept().await else {
                return;
            };
            let Ok(connection) = incoming.await else {
                return;
            };
            if server_handshake(&connection, PUBLISH_VERSION_REQ)
                .await
                .is_err()
            {
                return;
            }
            let Ok((send, mut recv)) = connection.accept_bi().await else {
                return;
            };
            if giganto_client::publish::receive_range_data_request(&mut recv)
                .await
                .is_err()
            {
                return;
            }
            let _ = requested_tx.send(());
            // Takes the request and answers nothing.
            std::future::pending::<()>().await;
            drop(send);
        });

        let peers = build_peers_for_sensor(SENSOR, peer_addr);
        let peer_idents = build_peer_idents(peer_addr, NODE2.server_name());
        let certs = build_test_certs();
        let tls_watch = build_test_tls_watch(&certs);
        let token = CancellationToken::new();
        let (mut send, _client_conn) = open_range_stream("raw.quiet.peer").await;

        let (relayed, ()) = tokio::join!(
            crate::comm::publish::process_raw_event_in_peer_gigantos::<u8>(
                &mut send,
                "conn".to_string(),
                &tls_watch,
                peers,
                peer_idents,
                vec![(SENSOR.to_string(), vec![1])],
                &token,
            ),
            async {
                recv_with_timeout(
                    &mut requested_rx,
                    "quiet peer raw-data request",
                    CANCEL_TIMEOUT,
                )
                .await;
                token.cancel();
            },
        );
        relayed.expect("a peer that goes quiet ends the relay cooperatively");
    }

    /// A request-stream task that fails is reported under the name of the
    /// connection it belongs to.
    ///
    /// The task reads one client's control stream, so a bare failure line
    /// would leave a reader unable to tell which of a node's connections went
    /// down. Stopping the control stream's receive side is what makes the
    /// acknowledgement below unwritable, and the round trip before it is what
    /// puts the stop at the server before the request that trips over it.
    #[tokio::test]
    async fn a_failed_request_stream_is_reported_under_its_connection() {
        init_crypto();
        let tracker = TaskTracker::new();
        let (mut client, _temp_dir) =
            drive_handle_connection(&tracker, new_stream_direct_channels()).await;

        // The server's half of the control stream is stopped, so the
        // acknowledgement a packet-capture request is owed cannot be written.
        client
            .recv
            .stop(quinn::VarInt::from_u32(0))
            .expect("stop the control stream");

        // A request answered on a stream of its own says the stop above has
        // reached the server, so the packet-capture request below cannot slip
        // in ahead of it.
        let (mut send, mut recv) = client.conn.open_bi().await.expect("open a request stream");
        send_range_data_request(
            &mut send,
            MessageCode::ReqRange,
            build_range_request(SENSOR_SEMI_SUPERVISED_ONE, "conn"),
        )
        .await
        .expect("send a range request");
        giganto_client::publish::receive_range_data::<Option<(i64, String, Vec<u8>)>>(&mut recv)
            .await
            .expect("the request handler should answer");

        let (logs, _guard) = start_log_capture();
        send_stream_request(
            &mut client.send,
            StreamRequestPayload::PcapExtraction { filter: Vec::new() },
        )
        .await
        .expect("sending a packet-capture request");

        assert_log_contains(&logs, "publish-req-stream-").await;
        assert_log_contains(&logs, "failed: acknowledging PCAP extraction").await;

        tracker.cancel_children();
    }

    /// A peer that completes the handshake and then grants no further stream
    /// releases the request that was waiting for one.
    ///
    /// `a_stalled_outbound_handshake_releases_on_cancellation` covers the step
    /// before this: there the connection is not up yet, here it is, and giving
    /// up has to close it rather than let it die by drop. Nothing has been
    /// requested at this point, so the loss is the request itself.
    #[tokio::test]
    async fn a_peer_that_grants_no_stream_releases_a_range_request() {
        init_crypto();
        let (peer_addr, mut blocked_rx, _endpoint, _accept) = stream_starved_peer().await;

        let certs = build_test_certs();
        let tls_watch = build_test_tls_watch(&certs);
        let token = CancellationToken::new();

        let (relayed, ()) = tokio::join!(
            crate::comm::publish::request_range_data_to_peer(
                peer_addr,
                NODE2.server_name(),
                &tls_watch,
                MessageCode::ReqRange,
                build_range_request("range_starved_peer", "conn"),
                &token,
            ),
            async {
                recv_with_timeout(
                    &mut blocked_rx,
                    "the blocked stream request",
                    CANCEL_TIMEOUT,
                )
                .await;
                token.cancel();
            },
        );
        assert!(
            relayed
                .expect("giving up on a stream is a normal return, not an error")
                .is_none(),
            "a cancelled request reports no peer streams"
        );
    }

    /// The raw-data relay opens its own stream and owes the same.
    #[tokio::test]
    async fn a_peer_that_grants_no_stream_releases_a_raw_data_relay() {
        init_crypto();
        const SENSOR: &str = "raw_starved_peer";
        let (peer_addr, mut blocked_rx, _endpoint, _accept) = stream_starved_peer().await;

        let peers = build_peers_for_sensor(SENSOR, peer_addr);
        let peer_idents = build_peer_idents(peer_addr, NODE2.server_name());
        let certs = build_test_certs();
        let tls_watch = build_test_tls_watch(&certs);
        let token = CancellationToken::new();
        let (mut send, _client_conn) = open_range_stream("raw.starved.peer").await;

        let (relayed, ()) = tokio::join!(
            crate::comm::publish::process_raw_event_in_peer_gigantos::<u8>(
                &mut send,
                "conn".to_string(),
                &tls_watch,
                peers,
                peer_idents,
                vec![(SENSOR.to_string(), vec![1])],
                &token,
            ),
            async {
                recv_with_timeout(
                    &mut blocked_rx,
                    "the blocked stream request",
                    CANCEL_TIMEOUT,
                )
                .await;
                token.cancel();
            },
        );
        relayed.expect("giving up on a stream ends the relay cooperatively");
    }

    /// A peer that answers the version exchange and then lets no further
    /// stream be opened.
    ///
    /// Its stream limit is the one the handshake itself consumes, and the
    /// handshake's streams are held open so that credit is never returned, so
    /// the caller's next `open_bi` waits for a stream that never comes.
    ///
    /// The receiver fires once the peer has answered the version exchange and
    /// the caller has had time to act on the answer. Nothing observable is
    /// emitted by a connection whose peer is parked on `open_bi` — quinn does
    /// not send `STREAMS_BLOCKED` — so this is the closest a test can get to
    /// waiting for that state. A cancellation that still lands early is a
    /// cancelled handshake, which the assertions below accept just as
    /// readily; what neither can be is a request that went through.
    #[allow(clippy::unused_async)]
    async fn stream_starved_peer() -> (
        SocketAddr,
        mpsc::UnboundedReceiver<()>,
        Endpoint,
        tokio::task::JoinHandle<()>,
    ) {
        let peer_certs = NODE2.build_certs();
        let mut server_config = config_server(&peer_certs).expect("peer publish server config");
        std::sync::Arc::get_mut(&mut server_config.transport)
            .expect("a freshly built server config owns its transport")
            .max_concurrent_bidi_streams(1_u8.into());
        let endpoint = Endpoint::server(
            server_config,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .expect("start the stream-starved peer listener");
        let addr = endpoint.local_addr().expect("stream-starved peer addr");

        let (blocked_tx, blocked_rx) = mpsc::unbounded_channel();
        let accept_endpoint = endpoint.clone();
        let accept = tokio::spawn(async move {
            let Some(incoming) = accept_endpoint.accept().await else {
                return;
            };
            let Ok(connection) = incoming.await else {
                return;
            };
            // Holding the handshake's streams is what keeps the one stream
            // this peer allows in use.
            let Ok(handshake) = server_handshake(&connection, PUBLISH_VERSION_REQ).await else {
                return;
            };
            tokio::time::sleep(SETTLE_AFTER_HANDSHAKE).await;
            let _ = blocked_tx.send(());
            std::future::pending::<()>().await;
            drop(handshake);
        });

        (addr, blocked_rx, endpoint, accept)
    }

    /// A packet-capture sensor that takes the request and answers nothing.
    ///
    /// Returns the connection publish holds for it and a receiver that fires
    /// once the request has arrived, so a test can cancel with the relay
    /// parked on the acknowledgement rather than racing it.
    async fn silent_pcap_sensor() -> (
        quinn::Connection,
        mpsc::UnboundedReceiver<()>,
        Endpoint,
        Endpoint,
    ) {
        let (sensor_server_conn, sensor_client_conn, sensor_server, sensor_client) =
            super::fixtures::setup_quic_loopback(NODE1.server_name(), "silent-sensor").await;

        let (requested_tx, requested_rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let Ok((send, recv)) = sensor_server_conn.accept_bi().await else {
                return;
            };
            let _ = requested_tx.send(());
            std::future::pending::<()>().await;
            drop((send, recv));
        });

        (
            sensor_client_conn,
            requested_rx,
            sensor_server,
            sensor_client,
        )
    }

    /// The publish shutdown tail, driven over a tracker the test poisoned
    /// itself.
    ///
    /// The tail is what `run` calls as its last statement, so what holds here
    /// holds for the entry task. A poisoned admission lock used to return the
    /// entry task at its preliminary `close()`, before the drain and before
    /// the listener teardown, leaving the request handlers, subscriptions and
    /// relays running while the generation moved on. Now the close is reported
    /// and the tail carries on: the drain closes the tracker itself, cancels
    /// it, and waits until it is empty, and the endpoint teardown runs before
    /// the captured error is returned.
    #[tokio::test]
    async fn the_publish_tail_waits_and_tears_down_through_a_poisoned_tracker() {
        init_crypto();
        let certs = build_test_certs();
        let bound = Server::new(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0), &certs)
            .bind()
            .expect("bind publish test server");
        let local_addr = bound.local_addr();
        let endpoint = bound.endpoint;

        let tracker = TaskTracker::with_token(CancellationToken::new());
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let handler_cancelled = Arc::new(AtomicBool::new(false));
        let handler = tracker
            .spawn("publish-conn-test", {
                let handler_cancelled = Arc::clone(&handler_cancelled);
                move |token| async move {
                    token.cancelled().await;
                    handler_cancelled.store(true, Ordering::SeqCst);
                    let _ = release_rx.await;
                }
            })
            .expect("a fresh tracker admits the handler");

        // Only now, with the handler registered: the production trigger
        // poisons a tracker before any runtime exists, which is a tracker that
        // can hold nothing.
        tracker.poison_admission_lock();

        let tail = tokio::spawn({
            let tracker = tracker.clone();
            async move {
                let result =
                    shutdown_publish(&tracker, &endpoint, TEST_DRAIN_REPORT_INTERVAL).await;
                (result, endpoint)
            }
        });

        // Cancellation reaching the handler is the proof the tail did not
        // return at its preliminary `close()`: nothing else in this test
        // cancels, and the only `cancel_children` in the process is inside
        // `drain_with_report`.
        wait_for(CANCEL_TIMEOUT, || handler_cancelled.load(Ordering::SeqCst)).await;
        assert!(
            !tail.is_finished(),
            "the tail must not return while a nested handler is still running"
        );
        assert!(
            tracker.is_closed(),
            "the drain closes the tracker through the poison"
        );

        release_tx.send(()).expect("the handler is still waiting");
        handler.await.expect("the handler should not be aborted");
        let (result, endpoint) = tokio::time::timeout(SERVER_SHUTDOWN_TIMEOUT, tail)
            .await
            .expect("the tail returns once its tracker is empty")
            .expect("the tail should not panic");

        result.expect_err("a poisoned tracker lock is reported to the entry task");
        assert_eq!(
            tracker.pending_count(),
            0,
            "the tail returns only once its tracker is empty"
        );

        // The teardown ran despite the error: a closed endpoint hands back no
        // more connections, and dropping it releases the address the next
        // generation has to rebind.
        assert!(
            endpoint.accept().await.is_none(),
            "the post-drain endpoint teardown should have closed the listener"
        );
        drop(endpoint);
        // The endpoint's driver releases the UDP socket once the last handle
        // is gone, which it does on its own schedule, so the rebind is
        // retried until it succeeds rather than attempted once.
        wait_for(SERVER_SHUTDOWN_TIMEOUT, || {
            Server::new(local_addr, &certs).bind().is_ok()
        })
        .await;
    }

    /// `run` reaches the tail unconditionally, which is what carries the
    /// assertions above back to the entry task.
    #[test]
    fn publish_run_ends_in_the_shutdown_tail() {
        let source = include_str!("../publish.rs");
        assert!(
            source.contains(
                "shutdown_publish(&tracker, &endpoint, drain_report_interval).await\n    }"
            ),
            "`run` should end in one unconditional call to `shutdown_publish`"
        );
    }

    /// Polls `condition` until it holds, failing the test if it does not
    /// inside `limit`.
    async fn wait_for(limit: StdDuration, mut condition: impl FnMut() -> bool) {
        let wait = async {
            while !condition() {
                tokio::time::sleep(StdDuration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(limit, wait)
            .await
            .expect("the condition should hold inside the limit");
    }
}

#[test]
fn publish_version_req_admits_only_this_minor_release() {
    let req = semver::VersionReq::parse(super::PUBLISH_VERSION_REQ).unwrap();
    assert!(
        req.matches(&semver::Version::parse(PROTOCOL_VERSION).unwrap()),
        "{PROTOCOL_VERSION} must be admitted"
    );
    let previous_minor = crate::version_req::previous_minor_version();
    for refused in [
        semver::Version::parse("0.28.0").unwrap(),
        semver::Version::parse("0.37.0").unwrap(),
        previous_minor,
    ] {
        assert!(!req.matches(&refused), "{refused} must be refused");
    }
}

/// A client announcing an earlier release, such as the `0.28.0` crusher and
/// Hog announce, is refused at the version handshake.
#[tokio::test]
async fn handshake_refuses_a_client_of_an_earlier_release() {
    init_crypto();
    let temp_dir = tempfile::tempdir().expect("create publish temp dir");
    let db =
        Database::open(temp_dir.path(), &DbOptions::default()).expect("open publish test database");
    let certs = build_test_certs();
    let (peers, peer_idents) = new_peers_data(None);
    let (server_addr, server_handle) = spawn_server(
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        db,
        new_pcap_sensors(),
        new_stream_direct_channels(),
        build_ingest_sensors(),
        peers,
        peer_idents,
        &certs,
    );

    let client_endpoint = init_client();
    let conn = client_endpoint
        .connect(server_addr, NODE1.server_name())
        .expect("Failed to connect")
        .await
        .expect("Failed to finish connection");
    let err = tokio::time::timeout(SERVER_SHUTDOWN_TIMEOUT, client_handshake(&conn, "0.28.0"))
        .await
        .expect("the version handshake must finish in time")
        .expect_err("a 0.28.0 client must be refused");
    assert!(
        matches!(
            &err,
            giganto_client::connection::HandshakeError::IncompatibleProtocol(version)
                if version == "0.28.0"
        ),
        "unexpected handshake error: {err:?}"
    );

    conn.close(0u32.into(), b"done");
    client_endpoint.wait_idle().await;
    server_handle.shutdown().await;
}

mod multi_source;
mod pcap_relay;

#[tokio::test]
async fn host_state_time_series_stream_is_refused_without_subscribing_or_sending_records() {
    init_crypto();

    let temp_dir = tempfile::tempdir().expect("create publish temp dir");
    let db =
        Database::open(temp_dir.path(), &DbOptions::default()).expect("open publish test database");
    let channels = new_stream_direct_channels();
    let certs = build_test_certs();

    let server = Server::new(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0), &certs);
    let endpoint = Endpoint::server(server.server_config, server.server_address)
        .expect("subscription endpoint");
    let server_addr = endpoint.local_addr().expect("subscription local addr");

    let client_endpoint = init_client();
    let connecting = client_endpoint
        .connect(server_addr, NODE1.server_name())
        .expect("connecting to the subscription endpoint");
    let (server_conn, client_conn) = tokio::join!(
        async {
            endpoint
                .accept()
                .await
                .expect("incoming connection")
                .await
                .expect("server side connection")
        },
        async { connecting.await.expect("client side connection") },
    );

    let result = process_stream(
        db,
        server_conn.clone(),
        None,
        None,
        RequestStreamRecord::EndpointHostState,
        RequestTimeSeriesGeneratorStream {
            start: 0,
            sensor: Some("endpoint".to_string()),
            id: "host-state".to_string(),
            src_ip: None,
            dst_ip: None,
        },
        channels.clone(),
        CancellationToken::new(),
    )
    .await;
    assert!(result.unwrap_err().to_string().contains("not served"));
    assert!(channels.read().await.is_empty());
    // Closing after the synchronous refusal lets accept_uni prove no stream was opened.
    server_conn.close(0_u32.into(), b"refused");
    assert!(client_conn.accept_uni().await.is_err());
    client_endpoint.close(0_u32.into(), b"done");
    endpoint.close(0_u32.into(), b"done");
    client_endpoint.wait_idle().await;
    endpoint.wait_idle().await;
}

/// The stream records only the endpoint entry forwards, other than
/// `EndpointHostState` and [`MACOS_RECORDS`].
const NEW_ENDPOINT_RECORDS: [RequestStreamRecord; 25] = [
    RequestStreamRecord::ProcessCreate,
    RequestStreamRecord::FileCreateTime,
    RequestStreamRecord::NetworkConnect,
    RequestStreamRecord::ProcessTerminate,
    RequestStreamRecord::DriverLoad,
    RequestStreamRecord::ImageLoad,
    RequestStreamRecord::CreateRemoteThread,
    RequestStreamRecord::RawAccessRead,
    RequestStreamRecord::ProcessAccess,
    RequestStreamRecord::RegistryObjectAddDel,
    RequestStreamRecord::RegistryValueSet,
    RequestStreamRecord::RegistryKeyRename,
    RequestStreamRecord::FileCreateStreamHash,
    RequestStreamRecord::PipeEvent,
    RequestStreamRecord::DnsQuery,
    RequestStreamRecord::ProcessTamper,
    RequestStreamRecord::FileDeleteDetected,
    RequestStreamRecord::SysmonServiceStateChange,
    RequestStreamRecord::SysmonConfigChange,
    RequestStreamRecord::SysmonError,
    RequestStreamRecord::WindowsEventLog,
    RequestStreamRecord::Journald,
    RequestStreamRecord::Auditd,
    RequestStreamRecord::Amsi,
    RequestStreamRecord::EndpointVerdict,
];

/// The stream records of macOS endpoints, which only semi-supervised
/// subscriptions are served.
const MACOS_RECORDS: [RequestStreamRecord; 5] = [
    RequestStreamRecord::MacosProcessExec,
    RequestStreamRecord::MacosProcessExit,
    RequestStreamRecord::MacosFile,
    RequestStreamRecord::MacosNetwork,
    RequestStreamRecord::MacosEvent,
];

#[tokio::test]
async fn endpoint_record_time_series_streams_are_refused_without_subscribing_or_sending_records() {
    init_crypto();

    let temp_dir = tempfile::tempdir().expect("create publish temp dir");
    let db =
        Database::open(temp_dir.path(), &DbOptions::default()).expect("open publish test database");
    let channels = new_stream_direct_channels();
    let certs = build_test_certs();

    let server = Server::new(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0), &certs);
    let endpoint = Endpoint::server(server.server_config, server.server_address)
        .expect("subscription endpoint");
    let server_addr = endpoint.local_addr().expect("subscription local addr");

    let client_endpoint = init_client();
    let connecting = client_endpoint
        .connect(server_addr, NODE1.server_name())
        .expect("connecting to the subscription endpoint");
    let (server_conn, client_conn) = tokio::join!(
        async {
            endpoint
                .accept()
                .await
                .expect("incoming connection")
                .await
                .expect("server side connection")
        },
        async { connecting.await.expect("client side connection") },
    );

    for record_type in NEW_ENDPOINT_RECORDS
        .into_iter()
        .chain([RequestStreamRecord::EndpointHostState])
    {
        let result = process_stream(
            db.clone(),
            server_conn.clone(),
            None,
            None,
            record_type,
            RequestTimeSeriesGeneratorStream {
                start: 0,
                sensor: Some("endpoint".to_string()),
                id: format!("{record_type:?}"),
                src_ip: None,
                dst_ip: None,
            },
            channels.clone(),
            CancellationToken::new(),
        )
        .await;
        let error = result.expect_err("refused").to_string();
        assert!(error.contains("not served"), "{record_type:?}: {error}");
        assert!(channels.read().await.is_empty(), "{record_type:?}");
    }
    // Closing after the synchronous refusals lets accept_uni prove no stream
    // was opened.
    server_conn.close(0_u32.into(), b"refused");
    assert!(client_conn.accept_uni().await.is_err());
    client_endpoint.close(0_u32.into(), b"done");
    endpoint.close(0_u32.into(), b"done");
    client_endpoint.wait_idle().await;
    endpoint.wait_idle().await;
}

/// A client whose time series generator subscribes to a macOS record type gets
/// a stream that fails with the refusal code before its start message. Nothing
/// is subscribed, and the connection still serves other subscriptions.
#[tokio::test]
async fn macos_record_time_series_streams_are_refused_with_an_error_the_client_receives() {
    const TIMEOUT: StdDuration = StdDuration::from_secs(10);

    with_test_harness(|harness| {
        Box::pin(async move {
            let client = &mut harness.publish;
            for record_type in MACOS_RECORDS {
                send_stream_request(
                    &mut client.send,
                    StreamRequestPayload::TimeSeriesGenerator {
                        record_type,
                        request: RequestTimeSeriesGeneratorStream {
                            start: 0,
                            id: generator_stream_id(POLICY_ID),
                            src_ip: None,
                            dst_ip: None,
                            sensor: Some("endpoint".to_string()),
                        },
                    },
                )
                .await
                .unwrap();
                let mut stream = tokio::time::timeout(TIMEOUT, client.conn.accept_uni())
                    .await
                    .expect("the refusal must reach the client")
                    .unwrap();
                let error = tokio::time::timeout(
                    TIMEOUT,
                    receive_time_series_generator_stream_start_message(&mut stream),
                )
                .await
                .expect("the refusal must end the stream")
                .expect_err("the subscription must be refused");
                assert!(
                    matches!(
                        error,
                        PublishError::ReadError(ReadError::Reset(code))
                            if code == super::STREAM_REFUSED
                    ),
                    "{record_type:?}: {error:?}"
                );
                assert!(harness.stream_direct_channels.read().await.is_empty());
            }

            subscribe_conn_generator(client, conn_generator_request(POLICY_ID, 0)).await;
            assert_eq!(harness.stream_direct_channels.read().await.len(), 1);
        })
    })
    .await;
}

/// A refusal that cannot reach the client ends: quietly when Giganto is
/// shutting down, and with an error when the connection is gone.
#[tokio::test]
async fn macos_record_refusal_ends_on_cancellation_and_on_a_closed_connection() {
    init_crypto();
    let (server_conn, _client_conn, _server, _client) =
        setup_quic_loopback(NODE1.server_name(), "refusal").await;
    let record_type = RequestStreamRecord::MacosFile;

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    super::refuse_stream(&server_conn, record_type, &cancelled)
        .await
        .expect("a shutdown is not an error");

    server_conn.close(0_u32.into(), b"done");
    let error = super::refuse_stream(&server_conn, record_type, &CancellationToken::new())
        .await
        .expect_err("a closed connection opens no stream");
    assert!(
        error.to_string().starts_with("opening a stream to refuse"),
        "{error:#}"
    );
}

#[tokio::test]
async fn endpoint_record_semi_supervised_streams_deliver_new_endpoint_entry_records() {
    with_test_harness(|harness| {
        Box::pin(async move {
            let mut client = TestClient::new(harness.server_addr, NODE1.server_name()).await;
            let endpoint_id = uuid::Uuid::from_u128(1);
            let sensor = endpoint_id.to_string();
            let before = 1_700_000_000_000_000_000;
            let after = before + 1_000;
            // Stored before anyone subscribes, so never sent.
            crate::comm::endpoint::tests::deliver_one_record_per_column_family(
                &harness.db,
                harness.stream_direct_channels.clone(),
                endpoint_id,
                uuid::Uuid::from_u128(0x5a),
                before,
            )
            .await;

            let record_types: Vec<_> = NEW_ENDPOINT_RECORDS
                .into_iter()
                .chain(MACOS_RECORDS)
                .collect();
            let targets = [sensor.clone(), "all".to_string()];
            for &record_type in &record_types {
                for target in &targets {
                    send_stream_request(
                        &mut client.send,
                        StreamRequestPayload::SemiSupervised {
                            record_type,
                            request: RequestSemiSupervisedStream {
                                start: 0,
                                sensor: Some(vec![target.clone()]),
                            },
                        },
                    )
                    .await
                    .unwrap();
                }
            }
            let mut streams = Vec::new();
            for _ in 0..record_types.len() * targets.len() {
                let mut stream =
                    tokio::time::timeout(StdDuration::from_secs(10), client.conn.accept_uni())
                        .await
                        .unwrap()
                        .unwrap();
                let record_type = receive_semi_supervised_stream_start_message(&mut stream)
                    .await
                    .unwrap();
                streams.push((record_type, stream));
            }
            for &record_type in &record_types {
                assert_eq!(
                    streams.iter().filter(|(r, _)| *r == record_type).count(),
                    targets.len(),
                    "{record_type:?}"
                );
            }

            let forwarded = crate::comm::endpoint::tests::deliver_one_record_per_column_family(
                &harness.db,
                harness.stream_direct_channels.clone(),
                endpoint_id,
                uuid::Uuid::from_u128(0x5b),
                after,
            )
            .await;
            for (record_type, stream) in &mut streams {
                let value = forwarded
                    .iter()
                    .find(|(forwarded_as, _)| *forwarded_as == Some(*record_type))
                    .map_or_else(
                        || panic!("no {record_type:?} record delivered"),
                        |(_, value)| value.clone(),
                    );
                let frame = tokio::time::timeout(
                    StdDuration::from_secs(10),
                    receive_semi_supervised_data(stream),
                )
                .await
                .unwrap()
                .unwrap();
                assert_eq!(
                    decode_semi_supervised_frame(&frame),
                    (after, sensor.clone(), value),
                    "{record_type:?}"
                );
            }
            assert_eq!(
                harness.stream_direct_channels.read().await.len(),
                record_types.len() * targets.len()
            );
        })
    })
    .await;
}

#[tokio::test]
async fn host_state_semi_supervised_stream_delivers_endpoint_entry_records_after_tsg_refusal() {
    with_test_harness(|harness| {
        Box::pin(async move {
            let mut client = TestClient::new(harness.server_addr, NODE1.server_name()).await;
            let endpoint_id = uuid::Uuid::from_u128(1);
            let sensor = endpoint_id.to_string();
            insert_host_state_stream(&harness.db, &sensor, 1);
            send_stream_request(
                &mut client.send,
                StreamRequestPayload::TimeSeriesGenerator {
                    record_type: RequestStreamRecord::EndpointHostState,
                    request: RequestTimeSeriesGeneratorStream {
                        start: 0,
                        id: "refused-host-state".to_string(),
                        src_ip: None,
                        dst_ip: None,
                        sensor: Some(sensor.clone()),
                    },
                },
            )
            .await
            .unwrap();
            send_stream_request(
                &mut client.send,
                StreamRequestPayload::SemiSupervised {
                    record_type: RequestStreamRecord::EndpointHostState,
                    request: RequestSemiSupervisedStream {
                        start: 0,
                        sensor: Some(vec![sensor.clone()]),
                    },
                },
            )
            .await
            .unwrap();
            let mut stream =
                tokio::time::timeout(StdDuration::from_secs(10), client.conn.accept_uni())
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(
                receive_semi_supervised_stream_start_message(&mut stream)
                    .await
                    .unwrap(),
                RequestStreamRecord::EndpointHostState
            );
            let timestamp = 1_700_000_000_000_000_000;
            let bytes = crate::comm::endpoint::tests::deliver_host_state(
                &harness.db,
                harness.stream_direct_channels.clone(),
                endpoint_id,
                timestamp,
            )
            .await;
            let frame = tokio::time::timeout(
                StdDuration::from_secs(10),
                receive_semi_supervised_data(&mut stream),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(
                decode_semi_supervised_frame(&frame),
                (timestamp, sensor, bytes)
            );
            assert_eq!(harness.stream_direct_channels.read().await.len(), 1);
        })
    })
    .await;
}

#[tokio::test]
async fn closed_endpoint_subscriber_cleanup_preserves_a_replacement_sender() {
    let channels = new_stream_direct_channels();
    let key = StreamChannelKey::SemiSupervised {
        publisher_sensor: "hog".to_string(),
        target_sensor: "endpoint".to_string(),
        record_type: RequestStreamRecord::EndpointHostState,
    };
    let (failed_sender, failed_receiver) =
        crate::comm::stream_channel::stream_channel("failed".to_string());
    drop(failed_receiver);
    channels
        .write()
        .await
        .insert(key.clone(), failed_sender.clone());
    assert!(failed_sender.send(Vec::new()).is_err());
    // A registration takes the key between detecting a closed channel and
    // acquiring the write guard for cleanup.
    let (replacement, mut receiver) =
        crate::comm::stream_channel::stream_channel("replacement".to_string());
    channels
        .write()
        .await
        .insert(key.clone(), replacement.clone());
    super::remove_owned_channel_keys(&channels, std::slice::from_ref(&key), &failed_sender).await;
    assert!(
        channels
            .read()
            .await
            .get(&key)
            .unwrap()
            .same_channel(&replacement)
    );
    super::notify_endpoint_stream(
        &channels,
        vec![(
            RequestStreamRecord::EndpointHostState,
            crate::storage::endpoint::EndpointRecordRow {
                column_family: "endpoint host state",
                sensor: "endpoint".to_string(),
                timestamp: 1,
                value: vec![1, 2, 3],
            },
        )],
    )
    .await;
    let frame = receiver.try_recv().unwrap();
    assert!(frame.starts_with(&1_i64.to_le_bytes()));
    assert!(frame.ends_with(&[1, 2, 3]));
}

#[tokio::test]
async fn unsupported_stream_records_succeed_without_subscribing_or_sending_records() {
    init_crypto();

    let temp_dir = tempfile::tempdir().expect("create publish temp dir");
    let db =
        Database::open(temp_dir.path(), &DbOptions::default()).expect("open publish test database");
    let channels = new_stream_direct_channels();
    let certs = build_test_certs();

    let server = Server::new(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0), &certs);
    let endpoint = Endpoint::server(server.server_config, server.server_address)
        .expect("subscription endpoint");
    let server_addr = endpoint.local_addr().expect("subscription local addr");

    let client_endpoint = init_client();
    let connecting = client_endpoint
        .connect(server_addr, NODE1.server_name())
        .expect("connecting to the subscription endpoint");
    let (server_conn, client_conn) = tokio::join!(
        async {
            endpoint
                .accept()
                .await
                .expect("incoming connection")
                .await
                .expect("server side connection")
        },
        async { connecting.await.expect("client side connection") },
    );

    for record in [RequestStreamRecord::Pcap] {
        for semi_supervised in [true, false] {
            let result = if semi_supervised {
                process_stream(
                    db.clone(),
                    server_conn.clone(),
                    Some("sensor".to_string()),
                    None,
                    record,
                    RequestSemiSupervisedStream {
                        start: 0,
                        sensor: Some(vec!["sensor".to_string()]),
                    },
                    channels.clone(),
                    CancellationToken::new(),
                )
                .await
            } else {
                process_stream(
                    db.clone(),
                    server_conn.clone(),
                    None,
                    None,
                    record,
                    RequestTimeSeriesGeneratorStream {
                        start: 0,
                        sensor: Some("sensor".to_string()),
                        id: "unsupported".to_string(),
                        src_ip: None,
                        dst_ip: None,
                    },
                    channels.clone(),
                    CancellationToken::new(),
                )
                .await
            };
            assert!(result.is_ok(), "{record:?}: {result:?}");
            assert!(channels.read().await.is_empty());
        }
    }
    // Closing after all requests return lets accept_uni prove no stream was opened.
    server_conn.close(0_u32.into(), b"done");
    assert!(client_conn.accept_uni().await.is_err());
    client_endpoint.close(0_u32.into(), b"done");
    endpoint.close(0_u32.into(), b"done");
    client_endpoint.wait_idle().await;
    endpoint.wait_idle().await;
}

#[tokio::test]
async fn tcp_syn_and_dhcpv6_all_sensor_streams_deliver_both_sensors() {
    with_test_harness(|harness| {
        Box::pin(async move {
            let request = RequestSemiSupervisedStream {
                start: 0,
                sensor: Some(vec!["all".to_string()]),
            };
            for (kind, payload) in [
                (
                    RequestStreamRecord::TcpSyn,
                    gen_tcp_syn_raw_event as fn() -> Vec<u8>,
                ),
                (
                    RequestStreamRecord::Mdns,
                    gen_mdns_raw_event as fn() -> Vec<u8>,
                ),
                (
                    RequestStreamRecord::Nbns,
                    gen_nbns_raw_event as fn() -> Vec<u8>,
                ),
                (
                    RequestStreamRecord::Ssdp,
                    gen_ssdp_raw_event as fn() -> Vec<u8>,
                ),
                (
                    RequestStreamRecord::Ndp,
                    gen_ndp_raw_event as fn() -> Vec<u8>,
                ),
                (
                    RequestStreamRecord::Llmnr,
                    gen_llmnr_raw_event as fn() -> Vec<u8>,
                ),
                (
                    RequestStreamRecord::Dhcpv6,
                    gen_dhcpv6_raw_event as fn() -> Vec<u8>,
                ),
            ] {
                assert_semi_supervised_stream(
                    &mut harness.publish,
                    kind,
                    &request,
                    &harness.stream_direct_channels,
                    &[SENSOR_SEMI_SUPERVISED_ONE, SENSOR_SEMI_SUPERVISED_TWO],
                    payload,
                )
                .await;
            }
        })
    })
    .await;
}

#[tokio::test]
// Keep the QUIC fixture, blocked-write observations and cleanup in one test.
#[allow(clippy::too_many_lines)]
async fn byte_limit_closes_a_blocked_quic_send_and_discards_its_queue() {
    /// All the client will ever accept on the subscription's stream: enough
    /// for the stream start message, far short of one record. Reading the
    /// window back below grants one more window's worth, which is still short
    /// of a record, so the write stays parked once it is.
    const STREAM_WINDOW: u32 = 64;

    init_crypto();

    let temp_dir = tempfile::tempdir().expect("create publish temp dir");
    let db =
        Database::open(temp_dir.path(), &DbOptions::default()).expect("open publish test database");
    let channels = new_stream_direct_channels();
    let certs = build_test_certs();

    let server = Server::new(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0), &certs);
    let endpoint = Endpoint::server(server.server_config, server.server_address)
        .expect("blocked send endpoint");
    let server_addr = endpoint.local_addr().expect("blocked send local addr");

    let mut client_config = config_client(&certs).expect("publish test client config");
    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window(quinn::VarInt::from_u32(STREAM_WINDOW));
    transport.keep_alive_interval(Some(StdDuration::from_secs(5)));
    client_config.transport_config(Arc::new(transport));
    let mut client_endpoint =
        Endpoint::client("[::]:0".parse().expect("failed to parse endpoint addr"))
            .expect("failed to create endpoint");
    client_endpoint.set_default_client_config(client_config);

    let connecting = client_endpoint
        .connect(server_addr, NODE1.server_name())
        .expect("connecting to the blocked send endpoint");
    let (server_conn, client_conn) = tokio::join!(
        async {
            endpoint
                .accept()
                .await
                .expect("incoming connection")
                .await
                .expect("server side connection")
        },
        async { connecting.await.expect("client side connection") },
    );

    let (logs, _guard) = crate::test_bootroot::capture_logs();
    let queues = crate::comm::stream_channel::ConnectionQueue::with_limits(
        "blocked-test-client".to_string(),
        Some(server_conn.clone()),
        1024 * 1024,
        128,
        64,
    );
    let subscription = tokio::spawn(super::process_stream_with_queue(
        db.clone(),
        server_conn.clone(),
        queues.clone(),
        Some(SENSOR_SEMI_SUPERVISED_ONE.to_string()),
        None,
        RequestStreamRecord::Conn,
        RequestSemiSupervisedStream {
            start: 0,
            sensor: Some(vec![SENSOR_SEMI_SUPERVISED_TWO.to_string()]),
        },
        channels.clone(),
        CancellationToken::new(),
    ));

    wait_for_registered_sensors(
        &channels,
        "subscription did not register its channel key",
        |sensors| sensors == [SENSOR_SEMI_SUPERVISED_TWO.to_string()],
    )
    .await;

    notify_direct_stream(
        &NetworkKey::new(SENSOR_SEMI_SUPERVISED_TWO, RequestStreamRecord::Conn),
        &gen_conn_raw_event(),
        next_timestamp(),
        SENSOR_SEMI_SUPERVISED_TWO,
        &*channels.read().await,
    )
    .expect("queue a realtime record");

    // Reading the whole window back is what this test waits on rather than a
    // sleep: the client can only be handed that many bytes if the subscription
    // wrote until the window was out, which is the write it has to be parked
    // in. The credit that read returns is one window against the records still
    // queued, so the write remains parked when the byte limit closes it.
    let mut stream = tokio::time::timeout(StdDuration::from_secs(5), client_conn.accept_uni())
        .await
        .expect("the subscription should have opened its stream")
        .expect("accept the subscription's stream");
    let mut window = vec![0_u8; usize::try_from(STREAM_WINDOW).unwrap()];
    tokio::time::timeout(StdDuration::from_secs(5), stream.read_exact(&mut window))
        .await
        .expect("the subscription should have filled the client's receive window")
        .expect("read the filled window");

    let sender = channels.read().await.values().next().unwrap().clone();
    assert_eq!(
        sender.pending(),
        0,
        "the frame is held by the blocked writer"
    );
    sender.set_byte_limit(1024);
    // Two frames separately fit, but their combined bytes exhaust the queue.
    while !queues.is_slow() {
        notify_direct_stream(
            &NetworkKey::new(SENSOR_SEMI_SUPERVISED_TWO, RequestStreamRecord::Conn),
            &gen_conn_raw_event(),
            next_timestamp(),
            SENSOR_SEMI_SUPERVISED_TWO,
            &*channels.read().await,
        )
        .unwrap();
        assert!(sender.queued_bytes() <= 1024);
    }
    let closed = tokio::time::timeout(StdDuration::from_secs(5), client_conn.closed())
        .await
        .unwrap();
    match closed {
        quinn::ConnectionError::ApplicationClosed(close) => {
            assert_eq!(
                close.error_code,
                crate::comm::stream_channel::SUBSCRIBER_TOO_SLOW
            );
            assert_eq!(&close.reason[..], b"subscriber too slow");
        }
        error => panic!("unexpected close: {error:?}"),
    }
    assert_eq!(sender.queued_bytes(), 0);
    assert_eq!(sender.pending(), 0);
    tokio::time::timeout(StdDuration::from_secs(5), subscription)
        .await
        .expect(
            "a subscription blocked in a QUIC write did not return on the slow-subscriber close",
        )
        .expect("subscription task panicked")
        .expect("subscription returned an error");

    assert!(server_conn.close_reason().is_some());
    let contents = logs.contents();
    let warnings: Vec<_> = contents
        .lines()
        .filter(|line| line.contains("Closing connection: subscriber too slow"))
        .collect();
    assert_eq!(warnings.len(), 1, "{contents}");
    assert!(warnings[0].contains("blocked-test-client"));
    assert!(warnings[0].contains("queued_bytes="));
    assert!(warnings[0].contains("largest="));
    assert!(warnings[0].contains("close_count=1"));
    assert_eq!(
        registered_target_sensors(&channels).await,
        Vec::<String>::new(),
        "a subscription released from a blocked write still owes its cleanup"
    );

    client_conn.close(0_u32.into(), b"blocked_send_done");
    client_endpoint.wait_idle().await;
}

#[tokio::test]
// Keep the close, independent reader and reconnect assertions in one scenario.
#[allow(clippy::too_many_lines)]
async fn slow_subscriber_close_is_normal_and_reconnect_receives_only_new_records() {
    with_test_harness(|harness| {
        Box::pin(async move {
            let (logs, _guard) = crate::test_bootroot::capture_logs();
            let mut slow_stream = start_semi_supervised_subscription(
                &mut harness.publish,
                RequestStreamRecord::Conn,
                &[SENSOR_SEMI_SUPERVISED_ONE],
            )
            .await;
            let slow_sender = harness
                .stream_direct_channels
                .read()
                .await
                .values()
                .next()
                .unwrap()
                .clone();
            slow_sender.set_byte_limit(1024);

            // A different identity has independent routing and connection accounting.
            let mut reader = TestClient::with_certs(
                harness.server_addr,
                NODE1.server_name(),
                &NODE2.build_certs(),
            )
            .await;
            let mut reader_stream = start_semi_supervised_subscription(
                &mut reader,
                RequestStreamRecord::Conn,
                &[SENSOR_SEMI_SUPERVISED_ONE],
            )
            .await;
            let (mut range_send, mut range_recv) = harness.publish.conn.open_bi().await.unwrap();
            range_send.write_all(&[0]).await.unwrap();
            let first = next_timestamp();
            let mut expected = Vec::new();
            for offset in 0..12 {
                let timestamp = first + offset;
                let raw = insert_conn_stream(&harness.db, SENSOR_SEMI_SUPERVISED_ONE, timestamp);
                notify_direct_stream(
                    &NetworkKey::new(SENSOR_SEMI_SUPERVISED_ONE, RequestStreamRecord::Conn),
                    &raw,
                    timestamp,
                    SENSOR_SEMI_SUPERVISED_ONE,
                    &*harness.stream_direct_channels.read().await,
                )
                .unwrap();
                expected.push((timestamp, raw));
            }
            let closed =
                tokio::time::timeout(StdDuration::from_secs(5), harness.publish.conn.closed())
                    .await
                    .unwrap();
            assert!(
                matches!(closed, quinn::ConnectionError::ApplicationClosed(close)
            if close.error_code == crate::comm::stream_channel::SUBSCRIBER_TOO_SLOW
                && close.reason.as_ref() == b"subscriber too slow")
            );
            assert_eq!(slow_sender.queued_bytes(), 0);
            assert!(range_recv.read(&mut [0; 1]).await.is_err());
            // Let the forwarding task clean up before checking its map entries.
            tokio::time::timeout(StdDuration::from_secs(5), async {
                loop {
                    if harness
                        .stream_direct_channels
                        .read()
                        .await
                        .values()
                        .all(|sender| !sender.same_channel(&slow_sender))
                    {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert!(
                receive_semi_supervised_data(&mut slow_stream)
                    .await
                    .is_err()
            );
            for (timestamp, raw) in &expected {
                let frame = tokio::time::timeout(
                    StdDuration::from_secs(5),
                    receive_semi_supervised_data(&mut reader_stream),
                )
                .await
                .unwrap()
                .unwrap();
                assert_eq!(
                    decode_semi_supervised_frame(&frame),
                    (
                        *timestamp,
                        SENSOR_SEMI_SUPERVISED_ONE.to_string(),
                        raw.clone()
                    )
                );
            }
            assert!(reader.conn.close_reason().is_none());
            let during_disconnect = first + 20;
            insert_conn_stream(&harness.db, SENSOR_SEMI_SUPERVISED_ONE, during_disconnect);
            let mut reconnect = TestClient::new(harness.server_addr, NODE1.server_name()).await;
            // The start helper requests start=0. Stored and previously queued
            // records must still not be replayed for a semi-supervised engine.
            let mut new_stream = start_semi_supervised_subscription(
                &mut reconnect,
                RequestStreamRecord::Conn,
                &[SENSOR_SEMI_SUPERVISED_ONE],
            )
            .await;
            let after = first + 30;
            let raw = insert_conn_stream(&harness.db, SENSOR_SEMI_SUPERVISED_ONE, after);
            notify_direct_stream(
                &NetworkKey::new(SENSOR_SEMI_SUPERVISED_ONE, RequestStreamRecord::Conn),
                &raw,
                after,
                SENSOR_SEMI_SUPERVISED_ONE,
                &*harness.stream_direct_channels.read().await,
            )
            .unwrap();
            let frame = tokio::time::timeout(
                StdDuration::from_secs(5),
                receive_semi_supervised_data(&mut new_stream),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(
                decode_semi_supervised_frame(&frame),
                (after, SENSOR_SEMI_SUPERVISED_ONE.to_string(), raw)
            );
            let stored: Vec<_> = harness
                .db
                .conn_store()
                .unwrap()
                .iter_forward()
                .map(|row| row.unwrap())
                .collect();
            assert_eq!(stored.len(), expected.len() + 2);
            reader.close(b"done").await;
            reconnect.close(b"done").await;
            let contents = logs.contents();
            let warnings: Vec<_> = contents
                .lines()
                .filter(|line| line.contains("Closing connection: subscriber too slow"))
                .collect();
            assert_eq!(warnings.len(), 1, "{contents}");
            assert!(
                !contents
                    .lines()
                    .any(|line| line.contains("ERROR") && line.contains("failed")),
                "{contents}"
            );
        })
    })
    .await;
}

#[tokio::test]
async fn endpoint_notifications_after_a_slow_close_log_closed_channels_at_debug() {
    use crate::comm::stream_channel::ConnectionQueue;
    let (logs, _guard) = start_leveled_log_capture();
    let queues = ConnectionQueue::with_limits("slow-endpoint".to_string(), None, 64, 128, 64);
    let (sender, _receiver) = queues.channel("endpoint-subscriber".to_string(), true);
    sender.send(Vec::new()).unwrap();
    assert!(sender.send(Vec::new()).is_err());
    let channels = new_stream_direct_channels();
    channels.write().await.insert(
        StreamChannelKey::SemiSupervised {
            publisher_sensor: "engine".to_string(),
            target_sensor: "endpoint".to_string(),
            record_type: RequestStreamRecord::Amsi,
        },
        sender,
    );
    super::notify_endpoint_stream(
        &channels,
        vec![(
            RequestStreamRecord::Amsi,
            crate::storage::endpoint::EndpointRecordRow {
                column_family: "endpoint amsi",
                sensor: "endpoint".to_string(),
                timestamp: 1,
                value: vec![1],
            },
        )],
    )
    .await;
    assert!(channels.read().await.is_empty());
    assert!(
        captured_lines_at(&logs, "DEBUG")
            .iter()
            .any(|line| line.contains("Endpoint subscriber channel is closed"))
    );
    assert!(
        !captured_lines_at(&logs, "WARN")
            .iter()
            .any(|line| line.contains("Endpoint subscriber channel is closed"))
    );
}

#[test]
fn publish_task_errors_use_debug_only_after_a_slow_subscriber_close() {
    use crate::comm::stream_channel::ConnectionQueue;

    let (logs, _guard) = start_leveled_log_capture();
    let queues = ConnectionQueue::with_limits("task-error-client".to_string(), None, 64, 128, 64);
    let (sender, _receiver) = queues.channel("engine".to_string(), true);
    let error = anyhow::anyhow!("connection closed").context("range request interrupted");
    let label = "publish-request-task-error-client";

    super::log_publish_task_error(&queues, label, &error);
    let errors = captured_lines_at(&logs, "ERROR");
    assert_eq!(errors.len(), 1);
    assert!(errors.first().unwrap().contains(label));
    assert!(
        errors
            .first()
            .unwrap()
            .contains("range request interrupted: connection closed")
    );
    assert_eq!(captured_lines_at(&logs, "DEBUG"), Vec::<String>::new());

    sender.send(Vec::new()).unwrap();
    assert!(sender.send(Vec::new()).is_err());
    super::log_publish_task_error(&queues, label, &error);
    assert_eq!(captured_lines_at(&logs, "ERROR"), errors);
    let debug = captured_lines_at(&logs, "DEBUG");
    assert_eq!(debug.len(), 1);
    let line = debug.first().unwrap();
    assert!(line.contains(label));
    assert!(line.contains("ended after closing a slow subscriber"));
    assert!(line.contains("range request interrupted: connection closed"));
}

#[tokio::test]
async fn finishing_the_queue_ends_a_waiting_forwarder_with_the_connection_open() {
    use crate::comm::stream_channel::ConnectionQueue;

    let RangeStream {
        mut send,
        client_conn,
        _server_conn: server_conn,
        _server_endpoint,
        _client_endpoint: client_endpoint,
    } = setup_range_stream("finished.subscriber.queue").await;
    let queues = ConnectionQueue::with_limits("finished-client".to_string(), None, 64, 128, 64);
    let (sender, mut receiver) = queues.channel("finished-engine".to_string(), true);
    let token = CancellationToken::new();
    {
        let forward = super::forward_realtime_records(
            &mut send,
            &mut receiver,
            &server_conn,
            &token,
            "finished-engine",
        );
        tokio::pin!(forward);
        assert!(futures_util::poll!(&mut forward).is_pending());
        queues.finish();
        tokio::time::timeout(StdDuration::from_secs(5), forward)
            .await
            .expect("queue cleanup must wake the forwarding task");
    }
    assert!(!token.is_cancelled());
    assert!(server_conn.close_reason().is_none());
    assert!(sender.send(Vec::new()).is_err());
    assert_eq!(sender.pending(), 0);
    client_conn.close(0_u32.into(), b"queue_finish_done");
    client_endpoint.wait_idle().await;
}

#[tokio::test]
async fn slow_close_cancels_replay_and_frees_its_realtime_queue() {
    const ID: u32 = 220_301;
    with_test_harness(|harness| {
        Box::pin(async move {
            let (paused_tx, paused_rx) = oneshot::channel();
            let (resume_tx, resume_rx) = oneshot::channel();
            REPLAY_END_HOOKS
                .get_or_init(StdMutex::default)
                .lock()
                .unwrap()
                .insert(generator_stream_id(ID), (paused_tx, resume_rx));
            let _generator =
                subscribe_conn_generator(&mut harness.publish, conn_generator_request(ID, 0)).await;
            tokio::time::timeout(StdDuration::from_secs(5), paused_rx)
                .await
                .unwrap()
                .unwrap();
            let _engine = start_semi_supervised_subscription(
                &mut harness.publish,
                RequestStreamRecord::Conn,
                &[SENSOR_SEMI_SUPERVISED_ONE],
            )
            .await;
            let engine_sender = harness
                .stream_direct_channels
                .read()
                .await
                .iter()
                .find(|(key, _)| key.is_semi_supervised())
                .unwrap()
                .1
                .clone();
            let generator_sender = harness
                .stream_direct_channels
                .read()
                .await
                .iter()
                .find(|(key, _)| !key.is_semi_supervised())
                .unwrap()
                .1
                .clone();
            notify_direct_stream(
                &NetworkKey::new(
                    SENSOR_TIME_SERIES_GENERATOR_THREE,
                    RequestStreamRecord::Conn,
                ),
                &gen_conn_raw_event(),
                next_timestamp(),
                SENSOR_TIME_SERIES_GENERATOR_THREE,
                &*harness.stream_direct_channels.read().await,
            )
            .unwrap();
            assert_eq!(generator_sender.pending(), 1);
            engine_sender.set_byte_limit(64);
            notify_direct_stream(
                &NetworkKey::new(SENSOR_SEMI_SUPERVISED_ONE, RequestStreamRecord::Conn),
                &gen_conn_raw_event(),
                next_timestamp(),
                SENSOR_SEMI_SUPERVISED_ONE,
                &*harness.stream_direct_channels.read().await,
            )
            .unwrap();
            tokio::time::timeout(StdDuration::from_secs(5), async {
                while !harness.stream_direct_channels.read().await.is_empty() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert_eq!(generator_sender.pending(), 0);
            assert_eq!(engine_sender.pending(), 0);
            assert!(
                resume_tx.send(()).is_err(),
                "the stalled replay future was dropped"
            );
        })
    })
    .await;
}

mod read_isolation;
