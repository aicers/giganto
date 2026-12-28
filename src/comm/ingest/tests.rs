#![allow(clippy::items_after_statements)]

use std::{
    cell::RefCell,
    future::IntoFuture,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex as StdMutex, OnceLock,
        atomic::{AtomicBool, AtomicI64, Ordering},
    },
};

use base64::{Engine, engine::general_purpose::STANDARD as base64_engine};
use giganto_client::frame::SendError;
use giganto_client::ingest::log::SecuLog;
use giganto_client::ingest::netflow::{Netflow5, Netflow9};
use giganto_client::ingest::network::{Icmp, MalformedDns, Radius};
use giganto_client::ingest::sysmon::{
    DnsEvent, FileCreate, FileCreateStreamHash, FileCreationTimeChanged, FileDelete,
    FileDeleteDetected, ImageLoaded, NetworkConnection, PipeEvent, ProcessCreate, ProcessTampering,
    ProcessTerminated, RegistryKeyValueRename, RegistryValueSet,
};
use giganto_client::{
    RawEventKind,
    connection::client_handshake,
    frame::{recv_bytes, send_bytes, send_handshake, send_raw},
    ingest::{
        Packet,
        log::{Log, OpLog, OpLogLevel},
        network::{
            Bootp, CaptureOrigin, Conn, DceRpc, DceRpcContext, Dhcp, Dns, Ftp, FtpCommand,
            FtpLogin, Http, Kerberos, Ldap, Mqtt, Nfs, Ntlm, Rdp, Smb, Smtp, Ssh, Tls,
        },
        receive_ack_timestamp, send_record_header,
        statistics::Statistics,
        timeseries::PeriodicTimeSeries,
    },
    publish::stream::RequestStreamRecord,
};
use quinn::{Connection, Endpoint};
use serde::{Serialize, de::DeserializeOwned};
use tempfile::TempDir;

use crate::datetime::DateTime;
static INIT: OnceLock<()> = OnceLock::new();

fn init_crypto() {
    INIT.get_or_init(|| {
        let _ = crate::server::server_crypto_provider().install_default();
    });
}

use tokio::{
    sync::{Notify, mpsc, oneshot, watch},
    task::JoinHandle,
    time::{Instant, sleep, timeout},
};
use tokio_util::sync::CancellationToken;

use super::{Server, shutdown_ingest};
use crate::test_bootroot::{
    BundleOrder, PeerPresentation, bootroot_chain_node1_client_certs, bootroot_chain_node1_fixture,
    bootroot_chain_node1_server_certs, build_bootroot_chain_fixture, config_client_for_tests,
    config_client_x25519_only, load_certs, load_server_client_certs,
};
use crate::{
    cancellation::TaskTracker,
    comm::{
        IngestSensors, PcapSensors, RunTimeIngestSensors, StreamDirectChannels, new_ingest_sensors,
        new_pcap_sensors, new_runtime_ingest_sensors, new_stream_direct_channels,
        stream_channel_key::StreamChannelKey,
    },
    server::{Certs, config_client, host_fqdn_from_cert, service_fqdn_from_cert},
    storage::{Database, DbOptions, RawEventStore, StorageKey, rocksdb_options},
    tls_reload::{TlsMaterial, TlsWatch},
};

const PROTOCOL_VERSION: &str = env!("CARGO_PKG_VERSION");
const FIXED_CONN_DURATION_NANOS: i64 = 12_345;
/// How long a test waits for a cancelled ingest entry task to drain and
/// return. Generous enough that a slow machine does not fail the test, short
/// enough that a task which never observes cancellation does.
const SHUTDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// The drain reporting cadence these tests hand to the ingest entry points,
/// standing in for the one a generation resolves from its settings. No test
/// here waits a full round out, so the value only has to be non-zero.
const TEST_DRAIN_REPORT_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);
const STOREABLE_RAW_EVENT_KINDS: &[RawEventKind] = &[
    RawEventKind::Conn,
    RawEventKind::Dns,
    RawEventKind::MalformedDns,
    RawEventKind::Log,
    RawEventKind::Http,
    RawEventKind::Rdp,
    RawEventKind::PeriodicTimeSeries,
    RawEventKind::Smtp,
    RawEventKind::Ntlm,
    RawEventKind::Kerberos,
    RawEventKind::Ssh,
    RawEventKind::DceRpc,
    RawEventKind::Statistics,
    RawEventKind::OpLog,
    RawEventKind::Packet,
    RawEventKind::Ftp,
    RawEventKind::Mqtt,
    RawEventKind::Ldap,
    RawEventKind::Tls,
    RawEventKind::Smb,
    RawEventKind::Nfs,
    RawEventKind::Bootp,
    RawEventKind::Dhcp,
    RawEventKind::Arp,
    RawEventKind::TcpSyn,
    RawEventKind::Dhcpv6,
    RawEventKind::Mdns,
    RawEventKind::Llmnr,
    RawEventKind::Nbns,
    RawEventKind::Ssdp,
    RawEventKind::Ndp,
    RawEventKind::Radius,
    RawEventKind::Icmp,
    RawEventKind::ProcessCreate,
    RawEventKind::FileCreateTime,
    RawEventKind::NetworkConnect,
    RawEventKind::ProcessTerminate,
    RawEventKind::ImageLoad,
    RawEventKind::FileCreate,
    RawEventKind::RegistryValueSet,
    RawEventKind::RegistryKeyRename,
    RawEventKind::FileCreateStreamHash,
    RawEventKind::PipeEvent,
    RawEventKind::DnsQuery,
    RawEventKind::FileDelete,
    RawEventKind::ProcessTamper,
    RawEventKind::FileDeleteDetected,
    RawEventKind::Netflow5,
    RawEventKind::Netflow9,
    RawEventKind::SecuLog,
];

/// Returns the capture origin the network fixtures carry.
fn capture_origin() -> CaptureOrigin {
    CaptureOrigin {
        input_port: "0000:3b:00.0".to_string(),
        channel_vlan: Some(100),
        vlan: Some(20),
    }
}

fn test_server_name() -> &'static str {
    &bootroot_chain_node1_fixture().server_name
}

struct TestClient {
    conn: Connection,
    endpoint: Endpoint,
}

impl TestClient {
    async fn new(server_addr: SocketAddr) -> Self {
        let endpoint = init_client();
        let conn = endpoint
            .connect(server_addr, test_server_name())
            .expect(
                "Failed to connect server's endpoint, Please check if the setting value is correct",
            )
            .await
            .expect("Failed to connect server's endpoint, Please make sure the Server is alive");
        client_handshake(&conn, PROTOCOL_VERSION).await.unwrap();
        Self { conn, endpoint }
    }
}

fn load_test_client_certs() -> Arc<Certs> {
    Arc::new(bootroot_chain_node1_client_certs())
}

fn load_test_server_certs() -> Arc<Certs> {
    Arc::new(bootroot_chain_node1_server_certs())
}

#[test]
fn logs_connected_client_identity() {
    let certs = load_test_client_certs();

    super::log_connected_client(&certs.certs).expect("log connected ingest client");
}

fn server(addr: SocketAddr) -> Server {
    let certs = load_test_server_certs();
    Server::new(addr, &certs)
}

/// Publishes the test TLS material the ingest listener reloads from.
///
/// The sender is handed back so the caller can keep it alive: a `TlsWatch`
/// whose sender has been dropped reports the closure to the listener, which
/// then stops watching for reloads.
fn test_tls_watch(certs: Arc<Certs>) -> (watch::Sender<Arc<TlsMaterial>>, TlsWatch) {
    watch::channel(Arc::new(TlsMaterial {
        certs,
        cert_pem: Vec::new(),
        key_pem: Vec::new(),
        ca_pem: Vec::new(),
        generation: 0,
    }))
}

/// Starts the real ingest entry task and reports the address it bound.
///
/// The tests drive the production `BoundServer::run` rather than a copy of its
/// accept loop, so what they assert about admission, draining, and ACK
/// behavior is what the running node does.
fn spawn_server_with(
    db: Database,
    ack_transmission_cnt: u16,
    notify_sensor: Option<Arc<Notify>>,
) -> TestServer {
    spawn_server_with_certs(
        db,
        ack_transmission_cnt,
        notify_sensor,
        load_test_server_certs(),
    )
}

fn spawn_server_with_certs(
    db: Database,
    ack_transmission_cnt: u16,
    notify_sensor: Option<Arc<Notify>>,
    certs: Arc<Certs>,
) -> TestServer {
    init_crypto();
    let pcap_sensors = new_pcap_sensors();
    let ingest_sensors = new_ingest_sensors(&db);
    let runtime_ingest_sensors = new_runtime_ingest_sensors();
    let stream_direct_channels = new_stream_direct_channels();
    let server_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0);
    let bound = Server::new(server_addr, &certs)
        .bind()
        .expect("bind ingest test server");
    let local_addr = bound.local_addr();
    let (tls_sender, tls_watch) = test_tls_watch(certs);
    let token = CancellationToken::new();
    let handle = tokio::spawn(bound.run(
        db,
        pcap_sensors.clone(),
        ingest_sensors.clone(),
        runtime_ingest_sensors.clone(),
        stream_direct_channels.clone(),
        notify_sensor,
        ack_transmission_cnt,
        tls_watch,
        token.clone(),
        TEST_DRAIN_REPORT_INTERVAL,
    ));
    TestServer {
        local_addr,
        token,
        handle: Some(handle),
        pcap_sensors,
        ingest_sensors,
        runtime_ingest_sensors,
        stream_direct_channels,
        tls_sender,
    }
}

/// A running ingest entry task, plus the shared state it maintains.
struct TestServer {
    local_addr: SocketAddr,
    token: CancellationToken,
    handle: Option<JoinHandle<anyhow::Result<()>>>,
    pcap_sensors: PcapSensors,
    ingest_sensors: IngestSensors,
    runtime_ingest_sensors: RunTimeIngestSensors,
    stream_direct_channels: StreamDirectChannels,
    tls_sender: watch::Sender<Arc<TlsMaterial>>,
}

impl TestServer {
    /// Cancels the entry task and waits for it to drain and return.
    async fn shutdown(&mut self) {
        self.token.cancel();
        let handle = self.handle.take().expect("ingest server already shut down");
        with_timeout("ingest server drain", SHUTDOWN_TIMEOUT, handle)
            .await
            .expect("ingest server task should not panic")
            .expect("ingest server should shut down cleanly");
    }
}

fn spawn_server(db: Database) -> TestServer {
    spawn_server_with(db, 1024_u16, Some(Arc::new(Notify::new())))
}

async fn send_events<T: Serialize>(
    send: &mut quinn::SendStream,
    timestamp: i64,
    msg: T,
) -> anyhow::Result<()> {
    let msg_buf = bincode::serialize(&msg)?;
    let buf = bincode::serialize(&vec![(timestamp, msg_buf)])?;
    send_raw(send, &buf).await?;
    Ok(())
}

fn init_client() -> Endpoint {
    let certs = load_test_client_certs();
    let mut endpoint =
        quinn::Endpoint::client("[::]:0".parse().expect("Failed to parse Endpoint addr"))
            .expect("Failed to create endpoint");
    endpoint.set_default_client_config(config_client(&certs).expect("ingest test client config"));
    endpoint
}

fn ip(addr: &str) -> IpAddr {
    addr.parse().unwrap()
}

const DEFAULT_START_TIME_NANOS: i64 = 1_740_787_200_000_000_000;

fn default_start_time() -> i64 {
    DEFAULT_START_TIME_NANOS
}

fn next_timestamp() -> i64 {
    static NEXT_TS: AtomicI64 = AtomicI64::new(1_700_000_000_000_000_000);
    NEXT_TS.fetch_add(1, Ordering::Relaxed)
}

struct TestHarness {
    _db_dir: TempDir,
    db: Database,
    client: TestClient,
    server: TestServer,
}

impl TestHarness {
    async fn new() -> Self {
        Self::with_ack_transmission(1024_u16).await
    }

    async fn with_ack_transmission(ack_transmission_cnt: u16) -> Self {
        let db_dir = tempfile::tempdir().expect("create ingest temp dir");
        Self::with_db_dir(db_dir, ack_transmission_cnt).await
    }

    /// Starts the harness over the database already in `db_dir`.
    async fn with_db_dir(db_dir: TempDir, ack_transmission_cnt: u16) -> Self {
        init_crypto();
        let db = Database::open(db_dir.path(), &DbOptions::default())
            .expect("open ingest test database");
        Self::with_database(db_dir, db, ack_transmission_cnt).await
    }

    async fn with_database(db_dir: TempDir, db: Database, ack_transmission_cnt: u16) -> Self {
        let server = spawn_server_with(
            db.clone(),
            ack_transmission_cnt,
            Some(Arc::new(Notify::new())),
        );
        let client = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            TestClient::new(server.local_addr),
        )
        .await
        .expect("ingest client connect timeout");
        Self {
            _db_dir: db_dir,
            db,
            client,
            server,
        }
    }

    async fn open_bi(&self) -> (quinn::SendStream, quinn::RecvStream) {
        self.client
            .conn
            .open_bi()
            .await
            .expect("failed to open stream")
    }

    async fn shutdown(mut self, reason: &[u8]) {
        self.client.conn.close(0u32.into(), reason);
        self.client.endpoint.wait_idle().await;
        self.server.shutdown().await;
    }

    /// Cancels the ingest entry task while the client is still connected, and
    /// waits for the drain to finish.
    async fn cancel_and_drain(&mut self) {
        self.server.shutdown().await;
    }
}

fn test_sensor_name() -> String {
    static TEST_SENSOR: OnceLock<String> = OnceLock::new();
    TEST_SENSOR
        .get_or_init(|| {
            let certs = load_test_client_certs();
            let (_service, sensor) =
                service_fqdn_from_cert(&certs.certs).expect("failed to parse test certificate");
            sensor
        })
        .clone()
}

fn test_host_fqdn() -> String {
    static TEST_HOST_FQDN: OnceLock<String> = OnceLock::new();
    TEST_HOST_FQDN
        .get_or_init(|| {
            let certs = load_test_client_certs();
            host_fqdn_from_cert(&certs.certs).expect("failed to parse test certificate")
        })
        .clone()
}

fn expected_raw_event_bytes(kind: RawEventKind, body_bytes: Vec<u8>) -> Vec<u8> {
    match kind {
        RawEventKind::OpLog => {
            let mut op_log: OpLog =
                bincode::deserialize(&body_bytes).expect("failed to deserialize OpLog");
            op_log.sensor = test_host_fqdn();
            bincode::serialize(&op_log).expect("failed to serialize OpLog")
        }
        _ => body_bytes,
    }
}

fn read_single_raw_event<T: DeserializeOwned>(store: &RawEventStore<'_, T>) -> Option<Vec<u8>> {
    let mut iter = store.iter_forward();
    let first = {
        let value = iter.next()?;
        value.expect("failed to read stored event")
    };
    assert!(iter.next().is_none(), "expected exactly one stored event");
    let (_key, value) = first;
    Some(value.to_vec())
}

fn read_single_raw_event_kv<T: DeserializeOwned>(
    store: &RawEventStore<'_, T>,
) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut iter = store.iter_forward();
    let first = {
        let value = iter.next()?;
        value.expect("failed to read stored event")
    };
    assert!(iter.next().is_none(), "expected exactly one stored event");
    let (key, value) = first;
    Some((key.to_vec(), value.to_vec()))
}

fn read_raw_event_from_db(db: &Database, kind: RawEventKind) -> Option<Vec<u8>> {
    match kind {
        RawEventKind::Conn => read_single_raw_event(&db.conn_store().unwrap()),
        RawEventKind::Dns => read_single_raw_event(&db.dns_store().unwrap()),
        RawEventKind::MalformedDns => read_single_raw_event(&db.malformed_dns_store().unwrap()),
        RawEventKind::Log => read_single_raw_event(&db.log_store().unwrap()),
        RawEventKind::Http => read_single_raw_event(&db.http_store().unwrap()),
        RawEventKind::Rdp => read_single_raw_event(&db.rdp_store().unwrap()),
        RawEventKind::PeriodicTimeSeries => {
            read_single_raw_event(&db.periodic_time_series_store().unwrap())
        }
        RawEventKind::Smtp => read_single_raw_event(&db.smtp_store().unwrap()),
        RawEventKind::Ntlm => read_single_raw_event(&db.ntlm_store().unwrap()),
        RawEventKind::Kerberos => read_single_raw_event(&db.kerberos_store().unwrap()),
        RawEventKind::Ssh => read_single_raw_event(&db.ssh_store().unwrap()),
        RawEventKind::DceRpc => read_single_raw_event(&db.dce_rpc_store().unwrap()),
        RawEventKind::Statistics => read_single_raw_event(&db.statistics_store().unwrap()),
        RawEventKind::OpLog => read_single_raw_event(&db.op_log_store().unwrap()),
        RawEventKind::Packet => read_single_raw_event(&db.packet_store().unwrap()),
        RawEventKind::Ftp => read_single_raw_event(&db.ftp_store().unwrap()),
        RawEventKind::Mqtt => read_single_raw_event(&db.mqtt_store().unwrap()),
        RawEventKind::Ldap => read_single_raw_event(&db.ldap_store().unwrap()),
        RawEventKind::Tls => read_single_raw_event(&db.tls_store().unwrap()),
        RawEventKind::Smb => read_single_raw_event(&db.smb_store().unwrap()),
        RawEventKind::Nfs => read_single_raw_event(&db.nfs_store().unwrap()),
        RawEventKind::Bootp => read_single_raw_event(&db.bootp_store().unwrap()),
        RawEventKind::Dhcp => read_single_raw_event(&db.dhcp_store().unwrap()),
        RawEventKind::Arp => read_single_raw_event(&db.arp_store().unwrap()),
        RawEventKind::TcpSyn => read_single_raw_event(&db.tcp_syn_store().unwrap()),
        RawEventKind::Mdns => read_single_raw_event(&db.mdns_store().unwrap()),
        RawEventKind::Nbns => read_single_raw_event(&db.nbns_store().unwrap()),
        RawEventKind::Ssdp => read_single_raw_event(&db.ssdp_store().unwrap()),
        RawEventKind::Ndp => read_single_raw_event(&db.ndp_store().unwrap()),
        RawEventKind::Llmnr => read_single_raw_event(&db.llmnr_store().unwrap()),

        RawEventKind::Dhcpv6 => read_single_raw_event(&db.dhcpv6_store().unwrap()),
        RawEventKind::Radius => read_single_raw_event(&db.radius_store().unwrap()),
        RawEventKind::ProcessCreate => read_single_raw_event(&db.process_create_store().unwrap()),
        RawEventKind::FileCreateTime => {
            read_single_raw_event(&db.file_create_time_store().unwrap())
        }
        RawEventKind::NetworkConnect => read_single_raw_event(&db.network_connect_store().unwrap()),
        RawEventKind::ProcessTerminate => {
            read_single_raw_event(&db.process_terminate_store().unwrap())
        }
        RawEventKind::ImageLoad => read_single_raw_event(&db.image_load_store().unwrap()),
        RawEventKind::FileCreate => read_single_raw_event(&db.file_create_store().unwrap()),
        RawEventKind::RegistryValueSet => {
            read_single_raw_event(&db.registry_value_set_store().unwrap())
        }
        RawEventKind::RegistryKeyRename => {
            read_single_raw_event(&db.registry_key_rename_store().unwrap())
        }
        RawEventKind::FileCreateStreamHash => {
            read_single_raw_event(&db.file_create_stream_hash_store().unwrap())
        }
        RawEventKind::PipeEvent => read_single_raw_event(&db.pipe_event_store().unwrap()),
        RawEventKind::DnsQuery => read_single_raw_event(&db.dns_query_store().unwrap()),
        RawEventKind::FileDelete => read_single_raw_event(&db.file_delete_store().unwrap()),
        RawEventKind::ProcessTamper => read_single_raw_event(&db.process_tamper_store().unwrap()),
        RawEventKind::FileDeleteDetected => {
            read_single_raw_event(&db.file_delete_detected_store().unwrap())
        }
        RawEventKind::Netflow5 => read_single_raw_event(&db.netflow5_store().unwrap()),
        RawEventKind::Netflow9 => read_single_raw_event(&db.netflow9_store().unwrap()),
        RawEventKind::SecuLog => read_single_raw_event(&db.secu_log_store().unwrap()),
        RawEventKind::Icmp => read_single_raw_event(&db.icmp_store().unwrap()),
        _ => panic!("no test storage mapping for {kind:?}"),
    }
}

fn read_raw_event_kv_from_db(db: &Database, kind: RawEventKind) -> Option<(Vec<u8>, Vec<u8>)> {
    match kind {
        RawEventKind::Log => read_single_raw_event_kv(&db.log_store().unwrap()),
        RawEventKind::PeriodicTimeSeries => {
            read_single_raw_event_kv(&db.periodic_time_series_store().unwrap())
        }
        RawEventKind::Packet => read_single_raw_event_kv(&db.packet_store().unwrap()),
        RawEventKind::Statistics => read_single_raw_event_kv(&db.statistics_store().unwrap()),
        RawEventKind::SecuLog => read_single_raw_event_kv(&db.secu_log_store().unwrap()),
        _ => panic!("no test storage key mapping for {kind:?}"),
    }
}

async fn wait_for_raw_event(db: &Database, kind: RawEventKind) -> Vec<u8> {
    let deadline = Instant::now() + std::time::Duration::from_secs(2);
    loop {
        if let Some(value) = read_raw_event_from_db(db, kind) {
            return value;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for stored {kind:?} event"
        );
        sleep(std::time::Duration::from_millis(10)).await;
    }
}

async fn wait_for_raw_event_kv(db: &Database, kind: RawEventKind) -> (Vec<u8>, Vec<u8>) {
    let deadline = Instant::now() + std::time::Duration::from_secs(2);
    loop {
        if let Some(value) = read_raw_event_kv_from_db(db, kind) {
            return value;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for stored {kind:?} event"
        );
        sleep(std::time::Duration::from_millis(10)).await;
    }
}

async fn with_timeout<F, T>(label: &str, dur: std::time::Duration, fut: F) -> T
where
    F: std::future::Future<Output = T>,
{
    timeout(dur, fut)
        .await
        .unwrap_or_else(|_| panic!("{label} timed out after {dur:?}"))
}

async fn wait_until<F, Fut>(label: &str, dur: std::time::Duration, mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = Instant::now() + dur;
    loop {
        if cond().await {
            return;
        }
        assert!(Instant::now() < deadline, "{label} timed out after {dur:?}");
        sleep(std::time::Duration::from_millis(10)).await;
    }
}

/// Checks stores after the caller has observed handler termination.
fn assert_no_raw_events(db: &Database, kinds: &[RawEventKind]) {
    for kind in kinds {
        assert!(
            read_raw_event_from_db(db, *kind).is_none(),
            "unexpected stored {kind:?} event"
        );
    }
}

async fn send_record<T: Serialize>(
    send: &mut quinn::SendStream,
    kind: RawEventKind,
    timestamp: i64,
    msg: T,
) -> anyhow::Result<()> {
    send_record_header(send, kind).await?;
    send_events(send, timestamp, msg).await
}

struct SingleEventCase {
    name: &'static str,
    kind: RawEventKind,
    body: Vec<u8>,
}

fn single_event_case<T: Serialize>(
    name: &'static str,
    kind: RawEventKind,
    body: T,
) -> SingleEventCase {
    SingleEventCase {
        name,
        kind,
        body: bincode::serialize(&body).expect("serialize test body"),
    }
}

async fn run_single_event_case(case: &SingleEventCase) {
    let expected_bytes = expected_raw_event_bytes(case.kind, case.body.clone());
    let harness = TestHarness::new().await;
    let (mut send, _) = harness.open_bi().await;
    send_record_header(&mut send, case.kind).await.unwrap();
    let timestamp = next_timestamp();
    let buf = bincode::serialize(&vec![(timestamp, case.body.clone())]).unwrap();
    send_raw(&mut send, &buf).await.unwrap();
    send.finish().expect("failed to shutdown stream");
    let stored = wait_for_raw_event(&harness.db, case.kind).await;
    harness.shutdown(b"done").await;
    assert_eq!(expected_bytes, stored, "case {}", case.name);
}

#[allow(clippy::too_many_lines)]
fn single_event_cases() -> Vec<SingleEventCase> {
    vec![
        single_event_case(
            "tcp_syn",
            RawEventKind::TcpSyn,
            crate::graphql::network::tests::tcp_syn_body(default_start_time()),
        ),
        single_event_case(
            "mdns",
            RawEventKind::Mdns,
            crate::graphql::network::tests::mdns_body(default_start_time()),
        ),
        single_event_case(
            "nbns",
            RawEventKind::Nbns,
            crate::graphql::network::tests::nbns_body(default_start_time()),
        ),
        single_event_case(
            "ssdp",
            RawEventKind::Ssdp,
            crate::graphql::network::tests::ssdp_body(default_start_time()),
        ),
        single_event_case(
            "ndp",
            RawEventKind::Ndp,
            crate::graphql::network::tests::ndp::ndp_body(default_start_time()),
        ),
        single_event_case(
            "llmnr",
            RawEventKind::Llmnr,
            crate::graphql::network::tests::llmnr_body(default_start_time()),
        ),
        single_event_case(
            "dhcpv6",
            RawEventKind::Dhcpv6,
            crate::graphql::network::tests::dhcpv6_body(default_start_time()),
        ),
        single_event_case(
            "arp",
            RawEventKind::Arp,
            crate::graphql::network::tests::arp_body(default_start_time()),
        ),
        single_event_case(
            "conn",
            RawEventKind::Conn,
            Conn {
                orig_addr: ip("192.168.4.76"),
                orig_port: 46378,
                resp_addr: ip("192.168.4.76"),
                resp_port: 80,
                proto: 6,
                conn_state: "sf".to_string(),
                start_time: default_start_time(),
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
            },
        ),
        single_event_case(
            "dns",
            RawEventKind::Dns,
            Dns {
                orig_addr: ip("192.168.4.76"),
                orig_port: 46378,
                resp_addr: ip("31.3.245.133"),
                resp_port: 80,
                proto: 17,
                start_time: default_start_time(),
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
            },
        ),
        single_event_case(
            "malformed_dns",
            RawEventKind::MalformedDns,
            MalformedDns {
                orig_addr: ip("192.168.1.1"),
                orig_port: 1234,
                resp_addr: ip("192.168.1.2"),
                resp_port: 53,
                proto: 17,
                start_time: 1000,
                trans_id: 0,
                flags: 0,
                additional_count: 0,
                answer_count: 0,
                authority_count: 0,
                query_count: 0,
                resp_count: 0,
                query_bytes: 0,
                resp_bytes: 0,
                duration: 0,
                query_body: vec![],
                resp_body: vec![],
                question_count: 0,
                orig_pkts: 1,
                resp_pkts: 1,
                orig_l2_bytes: 100,
                resp_l2_bytes: 100,
                origin: capture_origin(),
            },
        ),
        single_event_case(
            "log",
            RawEventKind::Log,
            Log {
                kind: String::from("Hello"),
                log: base64_engine.decode("aGVsbG8gd29ybGQ=").unwrap(),
            },
        ),
        single_event_case(
            "http",
            RawEventKind::Http,
            Http {
                orig_addr: ip("192.168.4.76"),
                orig_port: 46378,
                resp_addr: ip("192.168.4.76"),
                resp_port: 80,
                proto: 17,
                start_time: default_start_time(),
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
                request_header_names: populated_request_header_names(),
                accept: "text/html".to_string(),
                connection: "keep-alive".to_string(),
                accept_encoding: "gzip, deflate".to_string(),
                accept_language: "en-US,en;q=0.9".to_string(),
                pragma: "no-cache".to_string(),
                file_sha256: vec![String::new(), "ab".repeat(32)],
                omitted_files: 0,
                origin: capture_origin(),
            },
        ),
        single_event_case(
            "rdp",
            RawEventKind::Rdp,
            Rdp {
                orig_addr: ip("192.168.4.76"),
                orig_port: 46378,
                resp_addr: ip("192.168.4.76"),
                resp_port: 80,
                proto: 17,
                start_time: default_start_time(),
                duration: 1_000_000_000,
                orig_pkts: 1,
                resp_pkts: 1,
                orig_l2_bytes: 100,
                resp_l2_bytes: 100,
                cookie: "rdp_test".to_string(),
                origin: capture_origin(),
            },
        ),
        single_event_case(
            "periodic_time_series",
            RawEventKind::PeriodicTimeSeries,
            PeriodicTimeSeries {
                id: String::from("model_one"),
                data: vec![1.1, 2.2, 3.3, 4.4, 5.5, 6.6],
            },
        ),
        single_event_case(
            "smtp",
            RawEventKind::Smtp,
            Smtp {
                orig_addr: ip("192.168.4.76"),
                orig_port: 46378,
                resp_addr: ip("192.168.4.76"),
                resp_port: 80,
                proto: 17,
                start_time: default_start_time(),
                duration: 1_000_000_000,
                orig_pkts: 1,
                resp_pkts: 1,
                orig_l2_bytes: 100,
                resp_l2_bytes: 200,
                mailfrom: "mailfrom".to_string(),
                date: "date".to_string(),
                from: "from".to_string(),
                to: "to".to_string(),
                subject: "subject".to_string(),
                agent: "agent".to_string(),
                state: String::new(),
                message_sha256: "ab".repeat(32),
                origin: capture_origin(),
            },
        ),
        single_event_case(
            "ntlm",
            RawEventKind::Ntlm,
            Ntlm {
                orig_addr: ip("192.168.4.76"),
                orig_port: 46378,
                resp_addr: ip("192.168.4.76"),
                resp_port: 80,
                proto: 17,
                start_time: default_start_time(),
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
            },
        ),
        single_event_case(
            "kerberos",
            RawEventKind::Kerberos,
            Kerberos {
                orig_addr: ip("192.168.4.76"),
                orig_port: 46378,
                resp_addr: ip("192.168.4.76"),
                resp_port: 80,
                proto: 17,
                start_time: default_start_time(),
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
                msg_type: 11,
                preauth: 2,
                req_etypes: vec![18, -135],
                enc_part_etype: Some(18),
                ticket_etype: Some(23),
                origin: capture_origin(),
            },
        ),
        single_event_case(
            "ssh",
            RawEventKind::Ssh,
            Ssh {
                orig_addr: ip("192.168.4.76"),
                orig_port: 46378,
                resp_addr: ip("192.168.4.76"),
                resp_port: 80,
                proto: 17,
                start_time: default_start_time(),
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
            },
        ),
        single_event_case(
            "dce_rpc",
            RawEventKind::DceRpc,
            DceRpc {
                pipe: String::new(),
                session_id: 0,
                fid: [0; 16],
                server_guid: [0; 16],
                orig_addr: ip("192.168.4.76"),
                orig_port: 46378,
                resp_addr: ip("192.168.4.76"),
                resp_port: 80,
                proto: 17,
                start_time: default_start_time(),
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
            },
        ),
        single_event_case(
            "statistics",
            RawEventKind::Statistics,
            Statistics {
                core: 1,
                period: 600,
                stats: vec![(RawEventKind::Statistics, 1000, 10_001_000)],
                channels: Vec::new(),
            },
        ),
        single_event_case(
            "op_log",
            RawEventKind::OpLog,
            OpLog {
                sensor: String::new(),
                service_name: "giganto".to_string(),
                log_level: OpLogLevel::Info,
                contents: "op_log".to_string(),
            },
        ),
        single_event_case(
            "packet",
            RawEventKind::Packet,
            Packet {
                packet_timestamp: next_timestamp(),
                packet: vec![0, 1, 0, 1, 0, 1],
                requested_sensor: "src 1".to_string(),
            },
        ),
        single_event_case(
            "ftp",
            RawEventKind::Ftp,
            Ftp {
                orig_addr: ip("192.168.4.76"),
                orig_port: 46378,
                resp_addr: ip("31.3.245.133"),
                resp_port: 80,
                proto: 17,
                start_time: default_start_time(),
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
                    data_orig_addr: ip("192.168.4.76"),
                    data_resp_addr: ip("31.3.245.133"),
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
            },
        ),
        single_event_case(
            "mqtt",
            RawEventKind::Mqtt,
            Mqtt {
                orig_addr: ip("192.168.4.76"),
                orig_port: 46378,
                resp_addr: ip("31.3.245.133"),
                resp_port: 80,
                proto: 17,
                start_time: default_start_time(),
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
            },
        ),
        single_event_case(
            "ldap",
            RawEventKind::Ldap,
            Ldap {
                orig_addr: ip("192.168.4.76"),
                orig_port: 46378,
                resp_addr: ip("31.3.245.133"),
                resp_port: 80,
                proto: 17,
                start_time: default_start_time(),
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
            },
        ),
        single_event_case(
            "tls",
            RawEventKind::Tls,
            Tls {
                orig_addr: ip("192.168.4.76"),
                orig_port: 46378,
                resp_addr: ip("31.3.245.133"),
                resp_port: 80,
                proto: 17,
                start_time: default_start_time(),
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
            },
        ),
        single_event_case(
            "smb",
            RawEventKind::Smb,
            Smb {
                min_write_offset: u64::MAX,
                set_file_size: u64::MAX,
                rename_replaces: false,
                create_options: 0,
                file_attributes: 0,
                server_flags: 0,
                orig_addr: ip("192.168.4.76"),
                orig_port: 46378,
                resp_addr: ip("31.3.245.133"),
                resp_port: 80,
                proto: 17,
                start_time: default_start_time(),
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
            },
        ),
        single_event_case(
            "nfs",
            RawEventKind::Nfs,
            Nfs {
                orig_addr: ip("192.168.4.76"),
                orig_port: 46378,
                resp_addr: ip("31.3.245.133"),
                resp_port: 80,
                proto: 17,
                start_time: default_start_time(),
                duration: 1_000_000_000,
                orig_pkts: 1,
                resp_pkts: 1,
                orig_l2_bytes: 100,
                resp_l2_bytes: 200,
                read_files: vec![],
                write_files: vec![],
                part: 1,
                origin: capture_origin(),
            },
        ),
        single_event_case(
            "bootp",
            RawEventKind::Bootp,
            Bootp {
                orig_addr: ip("192.168.4.76"),
                orig_port: 46378,
                resp_addr: ip("31.3.245.133"),
                resp_port: 80,
                proto: 17,
                start_time: default_start_time(),
                duration: 1_000_000_000,
                orig_pkts: 1,
                resp_pkts: 1,
                orig_l2_bytes: 100,
                resp_l2_bytes: 200,
                op: 0,
                htype: 0,
                hops: 0,
                xid: 0,
                ciaddr: ip("192.168.4.1"),
                yiaddr: ip("192.168.4.2"),
                siaddr: ip("192.168.4.3"),
                giaddr: ip("192.168.4.4"),
                chaddr: vec![0, 1, 2],
                sname: "sname".to_string(),
                file: "file".to_string(),
                origin: capture_origin(),
            },
        ),
        single_event_case(
            "dhcp",
            RawEventKind::Dhcp,
            Dhcp {
                orig_addr: ip("192.168.4.76"),
                orig_port: 46378,
                resp_addr: ip("31.3.245.133"),
                resp_port: 80,
                proto: 17,
                start_time: default_start_time(),
                duration: 1_000_000_000,
                orig_pkts: 1,
                resp_pkts: 1,
                orig_l2_bytes: 100,
                resp_l2_bytes: 200,
                msg_type: 0,
                ciaddr: ip("192.168.4.1"),
                yiaddr: ip("192.168.4.2"),
                siaddr: ip("192.168.4.3"),
                giaddr: ip("192.168.4.4"),
                subnet_mask: ip("192.168.4.5"),
                router: vec![ip("192.168.1.11"), ip("192.168.1.22")],
                domain_name_server: vec![ip("192.168.1.33"), ip("192.168.1.44")],
                req_ip_addr: ip("192.168.4.6"),
                lease_time: 1,
                server_id: ip("192.168.4.7"),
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
            },
        ),
        single_event_case(
            "radius",
            RawEventKind::Radius,
            Radius {
                orig_addr: ip("192.168.1.1"),
                orig_port: 1234,
                resp_addr: ip("192.168.1.2"),
                resp_port: 1812,
                proto: 17,
                start_time: 1000,
                code: 1,
                id: 1,
                auth: "auth".to_string(),
                chap_passwd: "pass".as_bytes().to_vec(),
                user_name: "user".as_bytes().to_vec(),
                nas_ip: ip("192.168.1.3"),
                nas_port: 123,
                nas_id: "nas".as_bytes().to_vec(),
                nas_port_type: 1,
                message: "msg".to_string(),
                state: vec![],
                resp_code: 2,
                resp_auth: "resp_auth".to_string(),
                user_passwd: "user_pass".as_bytes().to_vec(),
                duration: 0,
                orig_pkts: 1,
                resp_pkts: 1,
                orig_l2_bytes: 100,
                resp_l2_bytes: 100,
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
            },
        ),
        single_event_case(
            "icmp",
            RawEventKind::Icmp,
            Icmp {
                orig_addr: ip("192.168.4.76"),
                resp_addr: ip("192.168.4.77"),
                proto: 1,
                start_time: default_start_time(),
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
            },
        ),
        single_event_case(
            "process_create",
            RawEventKind::ProcessCreate,
            ProcessCreate {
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
            },
        ),
        single_event_case(
            "file_create_time",
            RawEventKind::FileCreateTime,
            FileCreationTimeChanged {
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
            },
        ),
        single_event_case(
            "network_connect",
            RawEventKind::NetworkConnect,
            NetworkConnection {
                agent_name: "agent".to_string(),
                process_guid: "guid".to_string(),
                process_id: 123,
                image: "image".to_string(),
                user: "user".to_string(),
                protocol: "tcp".to_string(),
                initiated: true,
                source_is_ipv6: false,
                source_ip: ip("192.168.1.1"),
                source_hostname: "src".to_string(),
                source_port: 1234,
                source_port_name: "port".to_string(),
                destination_is_ipv6: false,
                destination_ip: ip("1.1.1.1"),
                destination_hostname: "dst".to_string(),
                destination_port: 80,
                destination_port_name: "http".to_string(),
                agent_id: "agent_id".to_string(),
                endpoint: None,
            },
        ),
        single_event_case(
            "process_terminate",
            RawEventKind::ProcessTerminate,
            ProcessTerminated {
                agent_name: "agent".to_string(),
                process_guid: "guid".to_string(),
                process_id: 123,
                image: "image".to_string(),
                user: "user".to_string(),
                agent_id: "agent_id".to_string(),
                endpoint: None,
            },
        ),
        single_event_case(
            "image_load",
            RawEventKind::ImageLoad,
            ImageLoaded {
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
            },
        ),
        single_event_case(
            "file_create",
            RawEventKind::FileCreate,
            FileCreate {
                agent_name: "agent".to_string(),
                process_guid: "guid".to_string(),
                process_id: 123,
                image: "image".to_string(),
                target_filename: "target".to_string(),
                creation_utc_time: 1000,
                agent_id: "agent_id".to_string(),
                user: "user".to_string(),
                endpoint: None,
            },
        ),
        single_event_case(
            "registry_value_set",
            RawEventKind::RegistryValueSet,
            RegistryValueSet {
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
            },
        ),
        single_event_case(
            "registry_key_rename",
            RawEventKind::RegistryKeyRename,
            RegistryKeyValueRename {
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
            },
        ),
        single_event_case(
            "file_create_stream_hash",
            RawEventKind::FileCreateStreamHash,
            FileCreateStreamHash {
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
            },
        ),
        single_event_case(
            "pipe_event",
            RawEventKind::PipeEvent,
            PipeEvent {
                agent_name: "agent".to_string(),
                process_guid: "guid".to_string(),
                process_id: 123,
                pipe_name: "pipe".to_string(),
                image: "image".to_string(),
                event_type: "type".to_string(),
                user: "user".to_string(),
                agent_id: "agent_id".to_string(),
                endpoint: None,
            },
        ),
        single_event_case(
            "dns_query",
            RawEventKind::DnsQuery,
            DnsEvent {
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
            },
        ),
        single_event_case(
            "file_delete",
            RawEventKind::FileDelete,
            FileDelete {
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
            },
        ),
        single_event_case(
            "process_tamper",
            RawEventKind::ProcessTamper,
            ProcessTampering {
                agent_name: "agent".to_string(),
                process_guid: "guid".to_string(),
                process_id: 123,
                image: "image".to_string(),
                tamper_type: "type".to_string(),
                user: "user".to_string(),
                agent_id: "agent_id".to_string(),
                endpoint: None,
            },
        ),
        single_event_case(
            "file_delete_detected",
            RawEventKind::FileDeleteDetected,
            FileDeleteDetected {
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
            },
        ),
        single_event_case(
            "netflow5",
            RawEventKind::Netflow5,
            Netflow5 {
                src_addr: ip("192.168.1.1"),
                dst_addr: ip("192.168.1.2"),
                next_hop: ip("10.0.0.1"),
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
            },
        ),
        single_event_case(
            "netflow9",
            RawEventKind::Netflow9,
            Netflow9 {
                orig_addr: ip("192.168.1.1"),
                orig_port: 1234,
                resp_addr: ip("192.168.1.2"),
                resp_port: 80,
                proto: 6,
                contents: "payload".to_string(),
                sequence: 1,
                source_id: 1,
                template_id: 256,
            },
        ),
        single_event_case(
            "secu_log",
            RawEventKind::SecuLog,
            SecuLog {
                log_type: "type".to_string(),
                version: "1.0".to_string(),
                orig_addr: Some(ip("192.168.1.1")),
                orig_port: Some(1234),
                resp_addr: Some(ip("192.168.1.2")),
                resp_port: Some(80),
                proto: Some(6),
                contents: "content".to_string(),
                kind: "kind".to_string(),
            },
        ),
    ]
}

#[tokio::test]
async fn single_event_roundtrip_all_kinds() {
    for case in single_event_cases() {
        run_single_event_case(&case).await;
    }
}

#[tokio::test]
async fn log_key_includes_sensor_and_kind() {
    const RAW_EVENT_KIND_LOG: RawEventKind = RawEventKind::Log;
    let harness = TestHarness::new().await;
    let (mut send, _) = harness.open_bi().await;

    let timestamp = next_timestamp();
    let log_body = Log {
        kind: "log_kind".to_string(),
        log: vec![1, 2, 3],
    };

    send_record(&mut send, RAW_EVENT_KIND_LOG, timestamp, &log_body)
        .await
        .unwrap();
    send.finish().expect("failed to shutdown stream");

    let (key, _value) = wait_for_raw_event_kv(&harness.db, RAW_EVENT_KIND_LOG).await;
    let expected_key = StorageKey::builder()
        .start_key(&test_sensor_name())
        .mid_key(Some(log_body.kind.as_bytes().to_vec()))
        .end_key(timestamp)
        .build()
        .key();
    assert_eq!(expected_key, key);

    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn periodic_time_series_key_uses_id() {
    const RAW_EVENT_KIND_PERIODIC: RawEventKind = RawEventKind::PeriodicTimeSeries;
    let harness = TestHarness::new().await;
    let (mut send, _) = harness.open_bi().await;

    let timestamp = next_timestamp();
    let body = PeriodicTimeSeries {
        id: String::from("series_id"),
        data: vec![1.0, 2.0],
    };

    send_record(&mut send, RAW_EVENT_KIND_PERIODIC, timestamp, &body)
        .await
        .unwrap();
    send.finish().expect("failed to shutdown stream");

    let (key, _value) = wait_for_raw_event_kv(&harness.db, RAW_EVENT_KIND_PERIODIC).await;
    let expected_key = StorageKey::builder()
        .start_key(&body.id)
        .end_key(timestamp)
        .build()
        .key();
    assert_eq!(expected_key, key);

    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn packet_key_includes_ingest_timestamp_and_packet_timestamp() {
    const RAW_EVENT_KIND_PACKET: RawEventKind = RawEventKind::Packet;
    let harness = TestHarness::new().await;
    let (mut send, _) = harness.open_bi().await;

    let timestamp = next_timestamp();
    let body = Packet {
        packet_timestamp: next_timestamp(),
        packet: vec![0, 1, 2, 3],
        requested_sensor: "src 1".to_string(),
    };

    send_record(&mut send, RAW_EVENT_KIND_PACKET, timestamp, &body)
        .await
        .unwrap();
    send.finish().expect("failed to shutdown stream");

    let (key, _value) = wait_for_raw_event_kv(&harness.db, RAW_EVENT_KIND_PACKET).await;
    let expected_key = StorageKey::builder()
        .start_key(&test_sensor_name())
        .mid_key(Some(
            [
                timestamp.to_be_bytes().as_slice(),
                b"\0",
                body.requested_sensor.as_bytes(),
            ]
            .concat(),
        ))
        .end_key(body.packet_timestamp)
        .build()
        .key();
    assert_eq!(expected_key, key);

    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn statistics_key_includes_core() {
    const RAW_EVENT_KIND_STATISTICS: RawEventKind = RawEventKind::Statistics;
    let harness = TestHarness::new().await;
    let (mut send, _) = harness.open_bi().await;

    let timestamp = next_timestamp();
    let body = Statistics {
        core: 7,
        period: 600,
        stats: vec![(RAW_EVENT_KIND_STATISTICS, 1000, 10_001_000)],
        channels: Vec::new(),
    };

    send_record(&mut send, RAW_EVENT_KIND_STATISTICS, timestamp, &body)
        .await
        .unwrap();
    send.finish().expect("failed to shutdown stream");

    let (key, _value) = wait_for_raw_event_kv(&harness.db, RAW_EVENT_KIND_STATISTICS).await;
    let expected_key = StorageKey::builder()
        .start_key(&test_sensor_name())
        .mid_key(Some(body.core.to_be_bytes().to_vec()))
        .end_key(timestamp)
        .build()
        .key();
    assert_eq!(expected_key, key);

    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn secu_log_key_includes_kind() {
    const RAW_EVENT_KIND_SECU_LOG: RawEventKind = RawEventKind::SecuLog;
    let harness = TestHarness::new().await;
    let (mut send, _) = harness.open_bi().await;

    let timestamp = next_timestamp();
    let body = SecuLog {
        log_type: "type".to_string(),
        version: "1.0".to_string(),
        orig_addr: Some(ip("192.168.1.1")),
        orig_port: Some(1234),
        resp_addr: Some(ip("192.168.1.2")),
        resp_port: Some(80),
        proto: Some(6),
        contents: "content".to_string(),
        kind: "secu_kind".to_string(),
    };

    send_record(&mut send, RAW_EVENT_KIND_SECU_LOG, timestamp, &body)
        .await
        .unwrap();
    send.finish().expect("failed to shutdown stream");

    let (key, _value) = wait_for_raw_event_kv(&harness.db, RAW_EVENT_KIND_SECU_LOG).await;
    let expected_key = StorageKey::builder()
        .start_key(&test_sensor_name())
        .mid_key(Some(body.kind.as_bytes().to_vec()))
        .end_key(timestamp)
        .build()
        .key();
    assert_eq!(expected_key, key);

    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn op_log_sensor_uses_host_fqdn() {
    const RAW_EVENT_KIND_OP_LOG: RawEventKind = RawEventKind::OpLog;
    let harness = TestHarness::new().await;
    let (mut send, _) = harness.open_bi().await;

    let timestamp = next_timestamp();
    let body = OpLog {
        sensor: String::new(),
        service_name: "data-broker".to_string(),
        log_level: OpLogLevel::Info,
        contents: "op_log content".to_string(),
    };

    send_record(&mut send, RAW_EVENT_KIND_OP_LOG, timestamp, &body)
        .await
        .unwrap();
    send.finish().expect("failed to shutdown stream");

    let stored = wait_for_raw_event(&harness.db, RAW_EVENT_KIND_OP_LOG).await;
    let stored_op_log: OpLog =
        bincode::deserialize(&stored).expect("failed to deserialize stored OpLog");

    assert_eq!(stored_op_log.sensor, test_host_fqdn());
    assert_eq!(stored_op_log.sensor, "node1.example.test");

    harness.shutdown(b"done").await;
}

/// Returns every key and value in `store`, in key order.
fn stored_kvs<T: DeserializeOwned>(store: &RawEventStore<'_, T>) -> Vec<(Vec<u8>, Vec<u8>)> {
    store
        .iter_forward()
        .map(|item| {
            let (key, value) = item.expect("failed to read stored event");
            (key.to_vec(), value.to_vec())
        })
        .collect()
}

/// Returns the timestamp at the end of a storage key.
fn key_timestamp(key: &[u8]) -> i64 {
    let (_, timestamp) = key
        .split_last_chunk::<8>()
        .expect("a storage key ends with a timestamp");
    i64::from_be_bytes(*timestamp)
}

/// Returns each stored event's key timestamp and value, in key order.
fn stored_timestamps_and_values<T: DeserializeOwned>(
    store: &RawEventStore<'_, T>,
) -> Vec<(i64, Vec<u8>)> {
    stored_kvs(store)
        .into_iter()
        .map(|(key, value)| (key_timestamp(&key), value))
        .collect()
}

/// Sends one batch of already serialized events and returns the ACK that
/// follows it.
///
/// The harness must acknowledge every batch (`ack_transmission_cnt` of 1), so
/// the ACK also says the handler has stored the whole batch.
///
/// The timeout only bounds a hang. It is wide because a batch that walks the
/// whole probe limit makes 65,536 lookups, which an unoptimized or
/// coverage-instrumented build on a busy runner can stretch toward the
/// 2 seconds the other ACK waits here allow.
async fn send_batch_and_receive_ack(
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    events: &[(i64, Vec<u8>)],
) -> i64 {
    let buf = bincode::serialize(events).expect("serialize batch");
    send_raw(send, &buf).await.expect("send batch");
    with_timeout(
        "receive_ack_timestamp",
        std::time::Duration::from_secs(10),
        receive_ack_timestamp(recv),
    )
    .await
    .expect("receive ack")
}

fn http_event(uri: &str) -> Vec<u8> {
    bincode::serialize(&Http {
        orig_addr: ip("192.168.4.76"),
        orig_port: 46378,
        resp_addr: ip("192.168.4.77"),
        resp_port: 80,
        proto: 6,
        start_time: default_start_time(),
        duration: 1_000_000_000,
        orig_pkts: 1,
        resp_pkts: 1,
        orig_l2_bytes: 100,
        resp_l2_bytes: 200,
        method: "GET".to_string(),
        host: "cluml".to_string(),
        uri: uri.to_string(),
        referer: String::new(),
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
        request_header_names: Vec::new(),
        accept: String::new(),
        connection: String::new(),
        accept_encoding: String::new(),
        accept_language: String::new(),
        pragma: String::new(),
        file_sha256: vec![String::new(), "ab".repeat(32)],
        omitted_files: 0,
        origin: capture_origin(),
    })
    .expect("serialize http event")
}

/// Returns request header names in their original case, with a duplicate
/// name kept where it was received.
fn populated_request_header_names() -> Vec<String> {
    [
        "Host",
        "User-Agent",
        "Accept",
        "X-Forwarded-For",
        "x-forwarded-for",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

/// Sends `record` as one batch of `kind` and asserts that it is stored
/// byte for byte and reads back as sent.
async fn assert_ingested_unchanged<T>(
    harness: &TestHarness,
    kind: RawEventKind,
    store: &RawEventStore<'_, T>,
    record: &T,
) where
    T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, kind).await.unwrap();
    let timestamp = next_timestamp();
    let bytes = bincode::serialize(record).unwrap();
    let ack = send_batch_and_receive_ack(&mut send, &mut recv, &[(timestamp, bytes.clone())]).await;
    assert_eq!(ack, timestamp);

    let stored = stored_timestamps_and_values(store);
    assert_eq!(stored, vec![(timestamp, bytes)]);
    assert_eq!(&bincode::deserialize::<T>(&stored[0].1).unwrap(), record);
    send.finish().expect("failed to shutdown stream");
}

#[tokio::test]
async fn sysmon_records_with_an_endpoint_header_are_stored_unchanged() {
    use crate::graphql::endpoint_header::fixtures::{file_create, file_delete, full_header};

    let harness = TestHarness::with_ack_transmission(1).await;
    assert_ingested_unchanged(
        &harness,
        RawEventKind::FileCreate,
        &harness.db.file_create_store().unwrap(),
        &file_create(Some(full_header())),
    )
    .await;
    assert_ingested_unchanged(
        &harness,
        RawEventKind::FileDelete,
        &harness.db.file_delete_store().unwrap(),
        &file_delete(Some(full_header())),
    )
    .await;
    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn http_with_request_headers_is_stored_unchanged() {
    let harness = TestHarness::with_ack_transmission(1).await;
    let mut http: Http = bincode::deserialize(&http_event("/request-headers")).unwrap();
    http.request_header_names = populated_request_header_names();
    http.accept = "text/html,application/xhtml+xml".to_string();
    http.connection = "keep-alive".to_string();
    http.accept_encoding = "gzip, deflate, br".to_string();
    http.accept_language = "ko-KR,ko;q=0.9,en;q=0.8".to_string();
    http.pragma = "no-cache".to_string();
    assert_ingested_unchanged(
        &harness,
        RawEventKind::Http,
        &harness.db.http_store().unwrap(),
        &http,
    )
    .await;
    harness.shutdown(b"done").await;
}

/// Splits a semi-supervised stream frame into its timestamp, publisher
/// sensor and event.
fn decode_semi_supervised_frame(frame: &[u8]) -> (i64, String, Vec<u8>) {
    let (time, rest) = frame.split_at(8);
    let (sensor_len, rest) = rest.split_at(4);
    let sensor_len = usize::try_from(u32::from_le_bytes(sensor_len.try_into().unwrap())).unwrap();
    let (sensor, rest) = rest.split_at(sensor_len);
    let (event_len, event) = rest.split_at(4);
    assert_eq!(
        usize::try_from(u32::from_le_bytes(event_len.try_into().unwrap())).unwrap(),
        event.len()
    );
    (
        i64::from_le_bytes(time.try_into().unwrap()),
        bincode::deserialize(sensor).unwrap(),
        event.to_vec(),
    )
}

#[tokio::test]
async fn sysmon_records_with_an_endpoint_header_reach_stream_subscribers_unchanged() {
    use crate::graphql::endpoint_header::fixtures::{file_create, file_delete, full_header};

    let harness = TestHarness::with_ack_transmission(1).await;
    let cases = [
        (
            RawEventKind::FileCreate,
            RequestStreamRecord::FileCreate,
            bincode::serialize(&file_create(Some(full_header()))).unwrap(),
        ),
        (
            RawEventKind::FileDelete,
            RequestStreamRecord::FileDelete,
            bincode::serialize(&file_delete(Some(full_header()))).unwrap(),
        ),
    ];
    for (kind, record_type, bytes) in cases {
        let (subscriber, mut subscription) =
            crate::comm::stream_channel::stream_channel("test".to_string());
        harness.server.stream_direct_channels.write().await.insert(
            StreamChannelKey::SemiSupervised {
                publisher_sensor: "semi-supervised".to_string(),
                target_sensor: test_sensor_name(),
                record_type,
            },
            subscriber,
        );

        let (mut send, mut recv) = harness.open_bi().await;
        send_record_header(&mut send, kind).await.unwrap();
        let timestamp = next_timestamp();
        let ack =
            send_batch_and_receive_ack(&mut send, &mut recv, &[(timestamp, bytes.clone())]).await;
        assert_eq!(ack, timestamp);

        let frame = subscription
            .try_recv()
            .unwrap_or_else(|e| panic!("no {kind:?} record forwarded: {e}"));
        assert_eq!(
            decode_semi_supervised_frame(&frame),
            (timestamp, test_sensor_name(), bytes),
            "{kind:?} record changed on its way to the subscriber"
        );
        assert!(
            subscription.try_recv().is_err(),
            "{kind:?} forwarded more than once"
        );
        send.finish().expect("failed to shutdown stream");
    }
    harness.shutdown(b"done").await;
}

/// Every network record with its origin and new fields filled is stored and
/// forwarded to its subscriber byte for byte.
#[tokio::test]
async fn network_records_with_the_new_fields_are_stored_and_forwarded_unchanged() {
    let harness = TestHarness::with_ack_transmission(1).await;
    let origin = bincode::serialize(&capture_origin()).unwrap();
    // The records built by the GraphQL fixtures carry another filled origin.
    let shared_origin =
        bincode::serialize(&crate::graphql::network::tests::capture_origin()).unwrap();
    let mut ingested = 0;
    for case in single_event_cases() {
        if !case.body.ends_with(&origin) && !case.body.ends_with(&shared_origin) {
            continue;
        }
        let record_type = RequestStreamRecord::all()
            .into_iter()
            .find(|record_type| record_type.raw_event_kind() == Some(case.kind))
            .unwrap();
        let (subscriber, mut subscription) =
            crate::comm::stream_channel::stream_channel("test".to_string());
        harness.server.stream_direct_channels.write().await.insert(
            StreamChannelKey::SemiSupervised {
                publisher_sensor: "semi-supervised".to_string(),
                target_sensor: test_sensor_name(),
                record_type,
            },
            subscriber,
        );

        let (mut send, mut recv) = harness.open_bi().await;
        send_record_header(&mut send, case.kind).await.unwrap();
        let timestamp = next_timestamp();
        let batch = [(timestamp, case.body.clone())];
        let ack = send_batch_and_receive_ack(&mut send, &mut recv, &batch).await;
        assert_eq!(ack, timestamp, "{}", case.name);
        send.finish().expect("failed to shutdown stream");

        let frame = subscription.try_recv().unwrap();
        assert_eq!(
            decode_semi_supervised_frame(&frame),
            (timestamp, test_sensor_name(), case.body.clone()),
            "{}",
            case.name
        );
        let column_family = match case.kind {
            RawEventKind::DceRpc => "dce rpc",
            RawEventKind::TcpSyn => "tcp syn",
            _ => case.name,
        };
        let stored: Vec<_> = harness
            .db
            .entries_for_test(column_family)
            .unwrap()
            .into_iter()
            .map(|(_, value)| value)
            .collect();
        assert_eq!(stored, [case.body], "{}", case.name);
        ingested += 1;
    }
    assert_eq!(ingested, 28);
    harness.shutdown(b"done").await;
}

/// The Sysmon stream records only the endpoint entry forwards.
const ENDPOINT_ONLY_SYSMON_RECORDS: [RequestStreamRecord; 20] = [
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
];

#[tokio::test]
async fn sensor_port_sysmon_records_of_endpoint_only_kinds_are_not_forwarded() {
    let harness = TestHarness::with_ack_transmission(1).await;
    let mut subscriptions = Vec::new();
    {
        let mut channels = harness.server.stream_direct_channels.write().await;
        for record_type in ENDPOINT_ONLY_SYSMON_RECORDS {
            for target_sensor in [test_sensor_name(), "all".to_string()] {
                let (subscriber, subscription) =
                    crate::comm::stream_channel::stream_channel("test".to_string());
                channels.insert(
                    StreamChannelKey::SemiSupervised {
                        publisher_sensor: "semi-supervised".to_string(),
                        target_sensor,
                        record_type,
                    },
                    subscriber,
                );
                subscriptions.push((record_type, subscription));
            }
        }
    }

    let mut ingested = 0;
    for case in single_event_cases() {
        let forwarded_as = ENDPOINT_ONLY_SYSMON_RECORDS
            .into_iter()
            .find(|record_type| record_type.raw_event_kind() == Some(case.kind));
        if forwarded_as.is_none() {
            continue;
        }
        let (mut send, mut recv) = harness.open_bi().await;
        send_record_header(&mut send, case.kind).await.unwrap();
        let timestamp = next_timestamp();
        let ack = send_batch_and_receive_ack(&mut send, &mut recv, &[(timestamp, case.body)]).await;
        assert_eq!(ack, timestamp, "{}", case.name);
        send.finish().expect("failed to shutdown stream");
        ingested += 1;
    }
    // Every Sysmon kind the sensor port accepts but FileCreate and FileDelete.
    assert_eq!(ingested, 12);
    for (record_type, subscription) in &mut subscriptions {
        assert!(
            subscription.try_recv().is_err(),
            "a sensor-port record reached a {record_type:?} subscriber"
        );
    }
    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn sensor_port_file_create_and_delete_are_forwarded_past_the_endpoint_bound() {
    use crate::comm::stream_channel::ENDPOINT_PENDING_FRAME_LIMIT;
    use crate::graphql::endpoint_header::fixtures::{file_create, file_delete, full_header};

    let harness = TestHarness::with_ack_transmission(1).await;
    let cases = [
        (
            RawEventKind::FileCreate,
            RequestStreamRecord::FileCreate,
            bincode::serialize(&file_create(Some(full_header()))).unwrap(),
        ),
        (
            RawEventKind::FileDelete,
            RequestStreamRecord::FileDelete,
            bincode::serialize(&file_delete(Some(full_header()))).unwrap(),
        ),
    ];
    for (kind, record_type, bytes) in cases {
        let (subscriber, mut subscription) =
            crate::comm::stream_channel::stream_channel("test".to_string());
        // A subscriber that has not taken anything, its channel already past
        // the endpoint entry's bound.
        for _ in 0..=ENDPOINT_PENDING_FRAME_LIMIT {
            subscriber.send(Vec::new()).unwrap();
        }
        harness.server.stream_direct_channels.write().await.insert(
            StreamChannelKey::SemiSupervised {
                publisher_sensor: "semi-supervised".to_string(),
                target_sensor: test_sensor_name(),
                record_type,
            },
            subscriber.clone(),
        );

        let (mut send, mut recv) = harness.open_bi().await;
        send_record_header(&mut send, kind).await.unwrap();
        let timestamp = next_timestamp();
        let ack =
            send_batch_and_receive_ack(&mut send, &mut recv, &[(timestamp, bytes.clone())]).await;
        assert_eq!(ack, timestamp);

        assert_eq!(subscriber.pending(), ENDPOINT_PENDING_FRAME_LIMIT + 2);
        assert_eq!(subscriber.dropped(record_type), 0);
        for _ in 0..=ENDPOINT_PENDING_FRAME_LIMIT {
            assert_eq!(subscription.try_recv().unwrap(), Vec::<u8>::new());
        }
        let frame = subscription
            .try_recv()
            .unwrap_or_else(|e| panic!("no {kind:?} record forwarded: {e}"));
        assert_eq!(
            decode_semi_supervised_frame(&frame),
            (timestamp, test_sensor_name(), bytes),
        );
        assert!(subscription.try_recv().is_err());
        assert_eq!(subscriber.pending(), 0);
        send.finish().expect("failed to shutdown stream");
    }
    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn colliding_events_in_one_batch_are_stored_at_the_next_free_nanoseconds() {
    let harness = TestHarness::with_ack_transmission(1).await;
    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::Http)
        .await
        .unwrap();

    let timestamp = next_timestamp();
    let events = [http_event("/a"), http_event("/b"), http_event("/c")];
    let batch: Vec<_> = events.iter().map(|e| (timestamp, e.clone())).collect();
    let ack = send_batch_and_receive_ack(&mut send, &mut recv, &batch).await;
    assert_eq!(ack, timestamp, "the ack reports the received timestamp");

    let stored = stored_timestamps_and_values(&harness.db.http_store().unwrap());
    assert_eq!(
        stored,
        vec![
            (timestamp, events[0].clone()),
            (timestamp + 1, events[1].clone()),
            (timestamp + 2, events[2].clone()),
        ]
    );
    for (_, value) in &stored {
        bincode::deserialize::<Http>(value).expect("stored event reads back");
    }
    let (key, _) = stored_kvs(&harness.db.http_store().unwrap())
        .pop()
        .expect("events are stored");
    let expected_key = StorageKey::builder()
        .start_key(&test_sensor_name())
        .end_key(timestamp + 2)
        .build()
        .key();
    assert_eq!(key, expected_key, "only the timestamp of the key moves");

    send.finish().expect("failed to shutdown stream");
    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn colliding_events_across_batches_and_streams_are_all_kept() {
    let harness = TestHarness::with_ack_transmission(1).await;
    let (mut send_a, mut recv_a) = harness.open_bi().await;
    send_record_header(&mut send_a, RawEventKind::Http)
        .await
        .unwrap();
    let (mut send_b, mut recv_b) = harness.open_bi().await;
    send_record_header(&mut send_b, RawEventKind::Http)
        .await
        .unwrap();

    let timestamp = next_timestamp();
    let first = http_event("/first");
    let second = http_event("/second");
    let third = http_event("/third");
    let fourth = http_event("/fourth");

    // T and T+1 are taken before the third event arrives at T, so it lands
    // at T+2.
    send_batch_and_receive_ack(&mut send_a, &mut recv_a, &[(timestamp, first.clone())]).await;
    send_batch_and_receive_ack(&mut send_b, &mut recv_b, &[(timestamp + 1, second.clone())]).await;
    let ack =
        send_batch_and_receive_ack(&mut send_a, &mut recv_a, &[(timestamp, third.clone())]).await;
    assert_eq!(ack, timestamp);
    send_batch_and_receive_ack(&mut send_b, &mut recv_b, &[(timestamp, fourth.clone())]).await;

    let stored = stored_timestamps_and_values(&harness.db.http_store().unwrap());
    assert_eq!(
        stored,
        vec![
            (timestamp, first),
            (timestamp + 1, second),
            (timestamp + 2, third),
            (timestamp + 3, fourth),
        ]
    );

    send_a.finish().expect("failed to shutdown stream");
    send_b.finish().expect("failed to shutdown stream");
    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn an_identical_resend_is_stored_once() {
    let harness = TestHarness::with_ack_transmission(1).await;
    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::Http)
        .await
        .unwrap();

    let timestamp = next_timestamp();
    let original = http_event("/original");
    let other = http_event("/other");
    send_batch_and_receive_ack(
        &mut send,
        &mut recv,
        &[
            (timestamp, original.clone()),
            (timestamp, other.clone()),
            (timestamp, original.clone()),
        ],
    )
    .await;
    // A resend in a later batch, of both the event at T and the one moved to
    // T+1.
    send_batch_and_receive_ack(
        &mut send,
        &mut recv,
        &[(timestamp, other.clone()), (timestamp, original.clone())],
    )
    .await;

    let stored = stored_timestamps_and_values(&harness.db.http_store().unwrap());
    assert_eq!(stored, vec![(timestamp, original), (timestamp + 1, other)]);

    send.finish().expect("failed to shutdown stream");
    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn colliding_log_and_secu_log_events_of_one_kind_are_kept() {
    let harness = TestHarness::with_ack_transmission(1).await;
    let timestamp = next_timestamp();

    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::Log)
        .await
        .unwrap();
    let logs: Vec<_> = [1, 2]
        .into_iter()
        .map(|n| {
            bincode::serialize(&Log {
                kind: "log_kind".to_string(),
                log: vec![n],
            })
            .unwrap()
        })
        .collect();
    let other_kind = bincode::serialize(&Log {
        kind: "other_kind".to_string(),
        log: vec![3],
    })
    .unwrap();
    send_batch_and_receive_ack(
        &mut send,
        &mut recv,
        &[
            (timestamp, logs[0].clone()),
            (timestamp, other_kind.clone()),
            (timestamp, logs[1].clone()),
        ],
    )
    .await;
    send.finish().expect("failed to shutdown stream");

    let log_key = |kind: &str, timestamp: i64| {
        StorageKey::builder()
            .start_key(&test_sensor_name())
            .mid_key(Some(kind.as_bytes().to_vec()))
            .end_key(timestamp)
            .build()
            .key()
    };
    assert_eq!(
        stored_kvs(&harness.db.log_store().unwrap()),
        vec![
            (log_key("log_kind", timestamp), logs[0].clone()),
            (log_key("log_kind", timestamp + 1), logs[1].clone()),
            // Another kind has keys of its own, so it does not move.
            (log_key("other_kind", timestamp), other_kind),
        ]
    );

    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::SecuLog)
        .await
        .unwrap();
    let secu_logs: Vec<_> = ["first", "second"]
        .into_iter()
        .map(|contents| {
            bincode::serialize(&SecuLog {
                kind: "secu_kind".to_string(),
                log_type: "type".to_string(),
                version: "1.0".to_string(),
                orig_addr: None,
                orig_port: None,
                resp_addr: None,
                resp_port: None,
                proto: None,
                contents: contents.to_string(),
            })
            .unwrap()
        })
        .collect();
    send_batch_and_receive_ack(
        &mut send,
        &mut recv,
        &[
            (timestamp, secu_logs[0].clone()),
            (timestamp, secu_logs[1].clone()),
        ],
    )
    .await;
    send.finish().expect("failed to shutdown stream");

    assert_eq!(
        stored_kvs(&harness.db.secu_log_store().unwrap()),
        vec![
            (log_key("secu_kind", timestamp), secu_logs[0].clone()),
            (log_key("secu_kind", timestamp + 1), secu_logs[1].clone()),
        ]
    );

    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn colliding_statistics_of_one_core_are_both_kept() {
    let harness = TestHarness::with_ack_transmission(1).await;
    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::Statistics)
        .await
        .unwrap();

    let timestamp = next_timestamp();
    let records: Vec<_> = [1000, 10]
        .into_iter()
        .map(|count| {
            bincode::serialize(&Statistics {
                core: 3,
                period: 600,
                stats: vec![(RawEventKind::Conn, count, count * 100)],
                channels: Vec::new(),
            })
            .unwrap()
        })
        .collect();
    send_batch_and_receive_ack(
        &mut send,
        &mut recv,
        &[
            (timestamp, records[0].clone()),
            (timestamp, records[1].clone()),
        ],
    )
    .await;

    assert_eq!(
        stored_timestamps_and_values(&harness.db.statistics_store().unwrap()),
        vec![
            (timestamp, records[0].clone()),
            (timestamp + 1, records[1].clone()),
        ]
    );

    send.finish().expect("failed to shutdown stream");
    harness.shutdown(b"done").await;
}

/// A lookup that fails is handled like a failed write: the stream ends
/// without acknowledging the batch, and the events after the failing one are
/// not stored.
#[tokio::test]
async fn a_failed_lookup_ends_the_stream_without_an_ack() {
    let db_dir = tempfile::tempdir().expect("create ingest temp dir");
    let timestamp = next_timestamp();
    {
        // A raw handle, because `Database` flushes only the default column
        // family. The other column families are added when the harness opens
        // the database.
        let (db_opts, cf_opts) = rocksdb_options(&DbOptions::default());
        let db = rocksdb::DB::open_cf_descriptors(
            &db_opts,
            db_dir.path(),
            [rocksdb::ColumnFamilyDescriptor::new("http", cf_opts)],
        )
        .unwrap();
        let cf = db.cf_handle("http").unwrap();
        let key = StorageKey::builder()
            .start_key(&test_sensor_name())
            .end_key(timestamp)
            .build()
            .key();
        db.put_cf(cf, key, http_event("/stored")).unwrap();
        db.flush_cf(cf).unwrap();
    }
    // The stored event is now the only data block, at the start of the only
    // table file. Damaging it fails the checksum of the next read of that key,
    // which is the lookup of an event colliding with it.
    let mut tables = 0;
    for entry in std::fs::read_dir(db_dir.path()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "sst") {
            let mut bytes = std::fs::read(&path).unwrap();
            for byte in &mut bytes[..8] {
                *byte ^= 0xff;
            }
            std::fs::write(&path, bytes).unwrap();
            tables += 1;
        }
    }
    assert_eq!(tables, 1, "the stored event is flushed to one table file");

    let harness = TestHarness::with_db_dir(db_dir, 1).await;
    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::Http)
        .await
        .unwrap();
    let after = timestamp + 1_000;
    let batch = vec![
        (timestamp, http_event("/colliding")),
        (after, http_event("/after")),
    ];
    send_raw(
        &mut send,
        &bincode::serialize(&batch).expect("serialize batch"),
    )
    .await
    .expect("send batch");
    let ack = with_timeout(
        "receive_ack_timestamp",
        std::time::Duration::from_secs(2),
        receive_ack_timestamp(&mut recv),
    )
    .await;
    assert!(ack.is_err(), "the batch is not acknowledged: {ack:?}");

    let stored_after = harness.db.http_store().unwrap().batched_multi_get_from_ts(
        &test_sensor_name(),
        &[DateTime::from_timestamp_nanos(after)],
    );
    assert!(
        stored_after.is_empty(),
        "nothing after the failure is stored"
    );

    harness.shutdown(b"done").await;
}

/// Returns the timestamp and event of every payload forwarded to
/// `subscription` so far.
fn drain_forwarded(
    subscription: &mut crate::comm::stream_channel::StreamReceiver,
) -> Vec<(i64, Vec<u8>)> {
    let mut forwarded = Vec::new();
    while let Ok(payload) = subscription.try_recv() {
        let (time, rest) = payload.split_at(8);
        let (len, event) = rest.split_at(4);
        assert_eq!(
            usize::try_from(u32::from_le_bytes(len.try_into().unwrap())).unwrap(),
            event.len()
        );
        forwarded.push((i64::from_le_bytes(time.try_into().unwrap()), event.to_vec()));
    }
    forwarded
}

#[tokio::test]
async fn direct_stream_subscribers_receive_the_stored_timestamps() {
    let harness = TestHarness::with_ack_transmission(1).await;
    let (subscriber, mut subscription) =
        crate::comm::stream_channel::stream_channel("test".to_string());
    harness.server.stream_direct_channels.write().await.insert(
        StreamChannelKey::TimeSeriesGenerator {
            id: "collision-test".to_string(),
            target_sensor: test_sensor_name(),
            record_type: RequestStreamRecord::Http,
        },
        subscriber,
    );

    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::Http)
        .await
        .unwrap();
    let timestamp = next_timestamp();
    let first = http_event("/first");
    let second = http_event("/second");
    let ack = send_batch_and_receive_ack(
        &mut send,
        &mut recv,
        &[
            (timestamp, first.clone()),
            (timestamp, second.clone()),
            (timestamp, first.clone()),
        ],
    )
    .await;
    assert_eq!(ack, timestamp);

    // The second event is forwarded with the time it is stored under, and the
    // resend of the first is not forwarded again.
    assert_eq!(
        drain_forwarded(&mut subscription),
        vec![(timestamp, first), (timestamp + 1, second)]
    );

    send.finish().expect("failed to shutdown stream");
    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn a_resent_batch_is_stored_and_forwarded_once() {
    let harness = TestHarness::with_ack_transmission(1).await;
    let (subscriber, mut subscription) =
        crate::comm::stream_channel::stream_channel("test".to_string());
    harness.server.stream_direct_channels.write().await.insert(
        StreamChannelKey::TimeSeriesGenerator {
            id: "resend-test".to_string(),
            target_sensor: test_sensor_name(),
            record_type: RequestStreamRecord::Http,
        },
        subscriber,
    );

    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::Http)
        .await
        .unwrap();
    let timestamp = next_timestamp();
    let first = http_event("/first");
    let second = http_event("/second");
    let third = http_event("/third");
    let batch = [
        (timestamp, first.clone()),
        (timestamp, second.clone()),
        (timestamp + 5, third.clone()),
    ];
    let expected = vec![
        (timestamp, first),
        (timestamp + 1, second),
        (timestamp + 5, third),
    ];

    let ack = send_batch_and_receive_ack(&mut send, &mut recv, &batch).await;
    assert_eq!(ack, timestamp + 5);
    assert_eq!(drain_forwarded(&mut subscription), expected);

    // A sensor that reconnects before receiving the ACK resends the batch.
    // It is still acknowledged, so the sensor does not resend it again.
    let ack = send_batch_and_receive_ack(&mut send, &mut recv, &batch).await;
    assert_eq!(ack, timestamp + 5);
    assert_eq!(
        drain_forwarded(&mut subscription),
        Vec::new(),
        "a resent event is not forwarded again"
    );
    assert_eq!(
        stored_timestamps_and_values(&harness.db.http_store().unwrap()),
        expected
    );

    send.finish().expect("failed to shutdown stream");
    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn periodic_series_overwrites_and_packets_keep_collisions() {
    let harness = TestHarness::with_ack_transmission(1).await;
    let timestamp = next_timestamp();

    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::PeriodicTimeSeries)
        .await
        .unwrap();
    let series: Vec<_> = [1.0, 2.0]
        .into_iter()
        .map(|value| {
            bincode::serialize(&PeriodicTimeSeries {
                id: "series".to_string(),
                data: vec![value],
            })
            .unwrap()
        })
        .collect();
    send_batch_and_receive_ack(
        &mut send,
        &mut recv,
        &[
            (timestamp, series[0].clone()),
            (timestamp, series[1].clone()),
        ],
    )
    .await;
    send.finish().expect("failed to shutdown stream");
    assert_eq!(
        stored_timestamps_and_values(&harness.db.periodic_time_series_store().unwrap()),
        vec![(timestamp, series[1].clone())]
    );

    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::Packet)
        .await
        .unwrap();
    let packet_timestamp = next_timestamp();
    let packets: Vec<_> = [vec![1], vec![2]]
        .into_iter()
        .map(|packet| {
            bincode::serialize(&Packet {
                packet_timestamp,
                packet,
                requested_sensor: test_sensor_name(),
            })
            .unwrap()
        })
        .collect();
    send_batch_and_receive_ack(
        &mut send,
        &mut recv,
        &[
            (timestamp, packets[0].clone()),
            (timestamp, packets[1].clone()),
        ],
    )
    .await;
    send_batch_and_receive_ack(
        &mut send,
        &mut recv,
        &[
            (timestamp, packets[0].clone()),
            (timestamp, packets[1].clone()),
        ],
    )
    .await;
    send.finish().expect("failed to shutdown stream");
    assert_eq!(
        stored_timestamps_and_values(&harness.db.packet_store().unwrap()),
        vec![
            (packet_timestamp, packets[0].clone()),
            (packet_timestamp + 1, packets[1].clone())
        ]
    );

    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn packets_for_two_requested_sensors_stay_separate() {
    let harness = TestHarness::with_ack_transmission(1).await;
    let timestamp = next_timestamp();
    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::Packet)
        .await
        .unwrap();
    let records: Vec<_> = ["r", "requested-long"]
        .into_iter()
        .map(|sensor| {
            (
                timestamp,
                bincode::serialize(&Packet {
                    packet_timestamp: timestamp,
                    packet: vec![1],
                    requested_sensor: sensor.to_string(),
                })
                .unwrap(),
            )
        })
        .collect();
    send_batch_and_receive_ack(&mut send, &mut recv, &records).await;
    send_batch_and_receive_ack(&mut send, &mut recv, &records).await;
    send.finish().unwrap();
    let stored = stored_kvs(&harness.db.packet_store().unwrap());
    assert_eq!(stored.len(), 2);
    for ((key, value), (_, expected)) in stored.iter().zip(&records) {
        assert_eq!(key_timestamp(key), timestamp);
        assert_eq!(value, expected);
    }
    harness.shutdown(b"done").await;
}

fn series_row(id: &str, value: f64) -> Vec<u8> {
    bincode::serialize(&PeriodicTimeSeries {
        id: id.to_string(),
        data: vec![value],
    })
    .unwrap()
}

/// Returns each stored key's series ID and window start, with its value, in
/// key order.
fn stored_series(db: &Database) -> Vec<(String, i64, Vec<u8>)> {
    stored_kvs(&db.periodic_time_series_store().unwrap())
        .into_iter()
        .map(|(key, value)| {
            let id_len = key.iter().position(|&b| b == 0).expect("a series key");
            let id = String::from_utf8(key[..id_len].to_vec()).unwrap();
            (id, key_timestamp(&key), value)
        })
        .collect()
}

/// Waits for the handler to end the stream without acknowledging anything.
async fn assert_stream_ends_without_ack(recv: &mut quinn::RecvStream) {
    let rest = timeout(std::time::Duration::from_secs(5), recv.read_to_end(64))
        .await
        .expect("handler should finish the response stream")
        .expect("handler should send FIN without a reset or excessive data");
    assert!(rest.is_empty(), "nothing may be acknowledged, got {rest:?}");
}

/// A frame's per-IP rows and its window-completion marker are stored
/// together, each under its series ID, and acknowledged once written.
#[tokio::test]
async fn a_time_series_frame_is_stored_whole() {
    let harness = TestHarness::with_ack_transmission(1).await;
    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::PeriodicTimeSeries)
        .await
        .unwrap();
    let start = next_timestamp();
    let frame = [
        (start, series_row("42/10.0.0.1", 1.0)),
        (start, series_row("42/2001:db8::1", 2.0)),
        (start, series_row("42", 3.0)),
    ];

    let ack = send_batch_and_receive_ack(&mut send, &mut recv, &frame).await;

    assert_eq!(ack, start);
    assert_eq!(
        stored_series(&harness.db),
        vec![
            ("42".to_string(), start, frame[2].1.clone()),
            ("42/10.0.0.1".to_string(), start, frame[0].1.clone()),
            ("42/2001:db8::1".to_string(), start, frame[1].1.clone()),
        ]
    );
    send.finish().expect("failed to shutdown stream");
    harness.shutdown(b"done").await;
}

/// A row that does not decode leaves every row of its frame unstored, rows
/// before it included, and fails the stream with nothing acknowledged.
#[tokio::test]
async fn a_time_series_frame_with_an_undecodable_row_stores_none_of_its_rows() {
    let harness = TestHarness::with_ack_transmission(1).await;
    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::PeriodicTimeSeries)
        .await
        .unwrap();
    let start = next_timestamp();
    let frame = [
        (start, series_row("42/10.0.0.1", 1.0)),
        (start, series_row("42", 2.0)),
        (start, vec![0xff]),
    ];
    send_raw(&mut send, &bincode::serialize(&frame[..]).unwrap())
        .await
        .unwrap();

    assert_stream_ends_without_ack(&mut recv).await;
    assert_eq!(stored_series(&harness.db), Vec::new());
    harness.shutdown(b"done").await;
}

/// A channel-close entry in a time-series frame is acknowledged only once the
/// frame's rows are written.
#[tokio::test]
async fn a_time_series_channel_close_is_acknowledged_after_the_frame_is_written() {
    const CHANNEL_CLOSE_TIMESTAMP: i64 = -1;
    const CHANNEL_CLOSE_MESSAGE: &[u8; 12] = b"channel done";

    let harness = TestHarness::new().await;
    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::PeriodicTimeSeries)
        .await
        .unwrap();
    let start = next_timestamp();
    let frame = [
        (start, series_row("42/10.0.0.1", 1.0)),
        (CHANNEL_CLOSE_TIMESTAMP, CHANNEL_CLOSE_MESSAGE.to_vec()),
        (start, series_row("42", 2.0)),
    ];
    send_raw(&mut send, &bincode::serialize(&frame[..]).unwrap())
        .await
        .unwrap();

    let ack = with_timeout(
        "receive_ack_timestamp",
        std::time::Duration::from_secs(5),
        receive_ack_timestamp(&mut recv),
    )
    .await
    .expect("receive ack");
    assert_eq!(ack, CHANNEL_CLOSE_TIMESTAMP);
    let stored: Vec<(String, i64)> = stored_series(&harness.db)
        .into_iter()
        .map(|(id, start, _)| (id, start))
        .collect();
    assert_eq!(
        stored,
        vec![
            ("42".to_string(), start),
            ("42/10.0.0.1".to_string(), start)
        ]
    );
    send.finish().expect("failed to shutdown stream");
    harness.shutdown(b"done").await;
}

/// A channel-close entry in a time-series frame whose ACK cannot be sent fails
/// the stream, after the frame's rows have been written.
#[tokio::test]
async fn a_time_series_channel_close_that_cannot_be_acknowledged_fails_the_stream() {
    const CHANNEL_CLOSE_TIMESTAMP: i64 = -1;
    const CHANNEL_CLOSE_MESSAGE: &[u8; 12] = b"channel done";

    let (logs, _guard) = capture_logs();
    let harness = TestHarness::new().await;
    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::PeriodicTimeSeries)
        .await
        .unwrap();
    // Stopped before the frame is sent, so no ACK can be written to it.
    recv.stop(quinn::VarInt::from_u32(0))
        .expect("stop the ACK stream");
    let start = next_timestamp();
    let frame = [
        (start, series_row("42/10.0.0.1", 1.0)),
        (CHANNEL_CLOSE_TIMESTAMP, CHANNEL_CLOSE_MESSAGE.to_vec()),
        (start, series_row("42", 2.0)),
    ];
    send_raw(&mut send, &bincode::serialize(&frame[..]).unwrap())
        .await
        .unwrap();

    timeout(std::time::Duration::from_secs(5), send.stopped())
        .await
        .expect("the handler should stop reading the stream")
        .expect("the connection should stay open");
    let stored: Vec<(String, i64)> = stored_series(&harness.db)
        .into_iter()
        .map(|(id, start, _)| (id, start))
        .collect();
    assert_eq!(
        stored,
        vec![
            ("42".to_string(), start),
            ("42/10.0.0.1".to_string(), start)
        ]
    );
    let logs = captured(&logs);
    assert!(
        logs.contains("Failed to send ack timestamp"),
        "the failed ACK should be reported, got {logs:?}"
    );
    harness.shutdown(b"done").await;
}

/// Other kinds are still stored event by event: the events of a frame before
/// one that does not decode stay stored.
#[tokio::test]
async fn a_log_frame_keeps_the_events_before_an_undecodable_one() {
    let harness = TestHarness::with_ack_transmission(1).await;
    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::Log)
        .await
        .unwrap();
    let timestamp = next_timestamp();
    let log = bincode::serialize(&Log {
        kind: "log_kind".to_string(),
        log: vec![1],
    })
    .unwrap();
    let frame = [(timestamp, log.clone()), (timestamp + 1, vec![0xff])];
    send_raw(&mut send, &bincode::serialize(&frame[..]).unwrap())
        .await
        .unwrap();

    assert_stream_ends_without_ack(&mut recv).await;
    assert_eq!(
        stored_timestamps_and_values(&harness.db.log_store().unwrap()),
        vec![(timestamp, log)]
    );
    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn a_collision_at_the_largest_timestamp_is_dropped_and_logged() {
    let (logs, _guard) = capture_logs();
    let harness = TestHarness::with_ack_transmission(1).await;
    let (subscriber, mut subscription) =
        crate::comm::stream_channel::stream_channel("test".to_string());
    harness.server.stream_direct_channels.write().await.insert(
        StreamChannelKey::TimeSeriesGenerator {
            id: "overflow-test".to_string(),
            target_sensor: test_sensor_name(),
            record_type: RequestStreamRecord::Http,
        },
        subscriber,
    );
    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::Http)
        .await
        .unwrap();

    let kept = http_event("/kept");
    let dropped = http_event("/dropped");
    let next = http_event("/next");
    let timestamp = next_timestamp();
    let ack = send_batch_and_receive_ack(
        &mut send,
        &mut recv,
        &[
            (i64::MAX, kept.clone()),
            (i64::MAX, dropped),
            (timestamp, next.clone()),
        ],
    )
    .await;
    assert_eq!(ack, timestamp);

    assert_eq!(
        stored_timestamps_and_values(&harness.db.http_store().unwrap()),
        vec![(timestamp, next), (i64::MAX, kept)]
    );
    let mut forwarded = 0;
    while subscription.try_recv().is_ok() {
        forwarded += 1;
    }
    assert_eq!(forwarded, 2, "the dropped event is not forwarded");
    let output = captured(&logs);
    assert!(
        output.contains("ERROR")
            && output.contains(&format!(
                "Dropped Http event from {} at {}",
                test_sensor_name(),
                i64::MAX
            )),
        "{output}"
    );

    send.finish().expect("failed to shutdown stream");
    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn an_event_past_the_probe_limit_is_dropped_and_the_next_one_is_stored() {
    const LIMIT: i64 = 64;
    let (logs, _guard) = capture_logs();
    init_crypto();
    let db_dir = tempfile::tempdir().expect("create ingest temp dir");
    let db = Database::open(db_dir.path(), &DbOptions::default())
        .expect("open ingest test database")
        .with_append_unique_max_probes(LIMIT);
    let harness = TestHarness::with_database(db_dir, db, 1).await;
    let timestamp = next_timestamp();
    // Take far more timestamps than `next_timestamp` hands out across the
    // tests, starting well past them.
    let crowded = timestamp + 1_000_000_000;
    {
        let store = harness.db.http_store().unwrap();
        for offset in 0..LIMIT - 1 {
            store
                .append(
                    &StorageKey::builder()
                        .start_key(&test_sensor_name())
                        .end_key(crowded + offset)
                        .build()
                        .key(),
                    &offset.to_be_bytes(),
                )
                .unwrap();
        }
    }

    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::Http)
        .await
        .unwrap();
    let last = http_event("/last");
    assert_eq!(
        send_batch_and_receive_ack(
            &mut send,
            &mut recv,
            &[(crowded, last.clone()), (crowded, last.clone())],
        )
        .await,
        crowded
    );
    let stored = stored_timestamps_and_values(&harness.db.http_store().unwrap());
    assert_eq!(stored.len(), usize::try_from(LIMIT).unwrap());
    assert_eq!(stored.last(), Some(&(crowded + LIMIT - 1, last)));

    let next = http_event("/next");
    let ack = send_batch_and_receive_ack(
        &mut send,
        &mut recv,
        &[(crowded, http_event("/dropped")), (timestamp, next.clone())],
    )
    .await;
    assert_eq!(ack, timestamp);

    let stored = stored_timestamps_and_values(&harness.db.http_store().unwrap());
    assert_eq!(stored.len(), usize::try_from(LIMIT).unwrap() + 1);
    assert_eq!(stored.first(), Some(&(timestamp, next)));
    assert_eq!(
        stored.last().map(|(time, _)| *time),
        Some(crowded + LIMIT - 1)
    );
    let output = captured(&logs);
    assert!(
        output.contains("ERROR")
            && output.contains(&format!(
                "Dropped Http event from {} at {crowded}",
                test_sensor_name()
            ))
            && output.contains(&format!("the {LIMIT} timestamps")),
        "{output}"
    );

    send.finish().expect("failed to shutdown stream");
    harness.shutdown(b"done").await;
}

/// The count-triggered ACK: exactly `ack_transmission_cnt` events arrive, so
/// the threshold trips without the interval deadline being involved. The
/// interval path is covered separately, further down.
#[tokio::test]
async fn ack_count_threshold_sends_last_timestamp() {
    const RAW_EVENT_KIND_LOG: RawEventKind = RawEventKind::Log;

    let harness = TestHarness::new().await;
    let (mut send_log, mut recv_log) = harness.open_bi().await;

    let log_body = Log {
        kind: String::from("Hello Server I am Log"),
        log: vec![0; 10],
    };

    send_record_header(&mut send_log, RAW_EVENT_KIND_LOG)
        .await
        .unwrap();
    let base_timestamp = next_timestamp();
    send_events(&mut send_log, base_timestamp, log_body)
        .await
        .unwrap();

    for i in 0..1023 {
        let log_body: Log = Log {
            kind: String::from("Hello Server I am Log"),
            log: vec![0; 10],
        };
        send_events(&mut send_log, base_timestamp + i64::from(i + 1), log_body)
            .await
            .unwrap();
    }

    let recv_timestamp = with_timeout(
        "receive_ack_timestamp",
        std::time::Duration::from_secs(2),
        receive_ack_timestamp(&mut recv_log),
    )
    .await
    .unwrap();

    send_log.finish().expect("failed to shutdown stream");
    harness.shutdown(b"log_done").await;
    assert_eq!(base_timestamp + 1023, recv_timestamp);
}

#[tokio::test]
async fn channel_close_sends_ack_timestamp() {
    const RAW_EVENT_KIND_LOG: RawEventKind = RawEventKind::Log;
    const CHANNEL_CLOSE_TIMESTAMP: i64 = -1;
    const CHANNEL_CLOSE_MESSAGE: &[u8; 12] = b"channel done";

    let harness = TestHarness::new().await;
    let (mut send_log, mut recv_log) = harness.open_bi().await;

    send_record_header(&mut send_log, RAW_EVENT_KIND_LOG)
        .await
        .unwrap();
    send_events(
        &mut send_log,
        CHANNEL_CLOSE_TIMESTAMP,
        CHANNEL_CLOSE_MESSAGE,
    )
    .await
    .unwrap();

    let mut ts_buf = [0; std::mem::size_of::<u64>()];
    with_timeout(
        "recv_ack_timestamp_bytes",
        std::time::Duration::from_secs(2),
        recv_bytes(&mut recv_log, &mut ts_buf),
    )
    .await
    .unwrap();
    let recv_timestamp = i64::from_be_bytes(ts_buf);

    send_log.finish().expect("failed to shutdown stream");
    harness.shutdown(b"log_done").await;
    assert_eq!(CHANNEL_CLOSE_TIMESTAMP, recv_timestamp);
}

#[tokio::test]
async fn invalid_record_header() {
    let harness = TestHarness::new().await;
    let (mut send, mut recv) = harness.open_bi().await;

    // Send an unknown RawEventKind value as the header.
    let invalid_header = (u32::MAX - 1).to_le_bytes();
    send_bytes(&mut send, &invalid_header)
        .await
        .expect("failed to send data");

    send.finish().expect("failed to shutdown stream");
    timeout(std::time::Duration::from_secs(2), recv.read_to_end(64))
        .await
        .expect("handler should finish the response stream")
        .expect("handler should send FIN without a reset or excessive data");
    assert_no_raw_events(&harness.db, STOREABLE_RAW_EVENT_KINDS);
    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn incomplete_record_header() {
    let harness = TestHarness::new().await;
    let (mut send, mut recv) = harness.open_bi().await;

    // Send fewer than 4 bytes for the header.
    send_bytes(&mut send, &[0x01, 0x00])
        .await
        .expect("failed to send data");
    send.finish().expect("failed to shutdown stream");

    timeout(std::time::Duration::from_secs(2), recv.read_to_end(64))
        .await
        .expect("handler should finish the response stream")
        .expect("handler should send FIN without a reset or excessive data");
    assert_no_raw_events(&harness.db, STOREABLE_RAW_EVENT_KINDS);
    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn invalid_body_all_kinds() {
    let invalid_body = b"invalid_body_data";

    for kind in STOREABLE_RAW_EVENT_KINDS {
        let harness = TestHarness::new().await;
        let (mut send, mut recv) = harness.open_bi().await;

        send_record_header(&mut send, *kind).await.unwrap();
        send_raw(&mut send, invalid_body)
            .await
            .expect("failed to send data");
        send.finish().expect("failed to shutdown stream");

        timeout(std::time::Duration::from_secs(2), recv.read_to_end(64))
            .await
            .expect("handler should finish the response stream")
            .expect("handler should send FIN without a reset or excessive data");
        assert_no_raw_events(&harness.db, STOREABLE_RAW_EVENT_KINDS);
        harness.shutdown(b"done").await;
    }
}

#[tokio::test]
async fn send_ack_timestamp_sends_be_bytes() {
    init_crypto();
    let certs = load_test_server_certs();

    let server_config = crate::server::config_server(&certs).unwrap();
    let endpoint = quinn::Endpoint::server(
        server_config,
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
    )
    .unwrap();
    let server_addr = endpoint.local_addr().expect("ack server addr");

    let server_task = tokio::spawn(async move {
        let incoming = with_timeout(
            "ack_server_accept",
            std::time::Duration::from_secs(2),
            endpoint.accept(),
        )
        .await
        .unwrap();
        let conn = with_timeout(
            "ack_server_incoming",
            std::time::Duration::from_secs(2),
            incoming.into_future(),
        )
        .await
        .unwrap();
        let (_mut_send, mut recv) = with_timeout(
            "ack_server_accept_bi",
            std::time::Duration::from_secs(2),
            conn.accept_bi(),
        )
        .await
        .unwrap();

        let mut buf = [0u8; 8];
        with_timeout(
            "ack_server_recv_bytes",
            std::time::Duration::from_secs(2),
            recv_bytes(&mut recv, &mut buf),
        )
        .await
        .unwrap();

        // return the data to be verified
        buf.to_vec()
    });

    let client_endpoint = init_client();
    let conn = client_endpoint
        .connect(server_addr, test_server_name())
        .unwrap()
        .await
        .unwrap();
    let (mut send, _recv) = conn.open_bi().await.unwrap();

    let timestamp: i64 = 123_456_789;
    super::send_ack_timestamp(&mut send, timestamp)
        .await
        .unwrap();
    send.finish().unwrap();

    let received_data = with_timeout(
        "ack_server_task",
        std::time::Duration::from_secs(2),
        server_task,
    )
    .await
    .unwrap();
    assert_eq!(received_data, timestamp.to_be_bytes());

    conn.close(0u32.into(), b"done");
}

#[tokio::test]
async fn check_sensors_conn_updates_runtime_state() {
    use tokio::sync::mpsc;

    use crate::comm::ingest::ConnState;

    let harness = TestHarness::new().await;
    let db = harness.db.clone();
    let pcap_sensors = new_pcap_sensors();
    let ingest_sensors = new_ingest_sensors(&db);
    let runtime_ingest_sensors = new_runtime_ingest_sensors();
    let (tx, rx) = mpsc::channel(10);
    let sensor_token = CancellationToken::new();

    let db_clone = db.clone();
    let pcap_sensors_clone = pcap_sensors.clone();
    let ingest_sensors_clone = ingest_sensors.clone();
    let runtime_ingest_sensors_clone = runtime_ingest_sensors.clone();
    let sensor_token_clone = sensor_token.clone();

    let sensor_state = tokio::spawn(async move {
        super::check_sensors_conn(
            db_clone,
            pcap_sensors_clone,
            ingest_sensors_clone,
            runtime_ingest_sensors_clone,
            rx,
            None,
            sensor_token_clone,
        )
        .await
        .unwrap();
    });

    let sensor_name = "test_sensor".to_string();
    let now = DateTime::now();

    // Test Connection
    tx.send((
        sensor_name.clone(),
        now,
        ConnState::Connected(oneshot::channel().0),
        false,
        harness.client.conn.clone(),
    ))
    .await
    .unwrap();

    wait_until(
        "sensor connected",
        std::time::Duration::from_secs(1),
        || async {
            let ingest_has = ingest_sensors.read().await.contains(&sensor_name);
            let runtime_has = runtime_ingest_sensors
                .read()
                .await
                .get(&sensor_name)
                .is_some();
            ingest_has && runtime_has
        },
    )
    .await;

    // Test Disconnection
    tx.send((
        sensor_name.clone(),
        now,
        ConnState::Disconnected,
        false,
        harness.client.conn.clone(),
    ))
    .await
    .unwrap();
    wait_until(
        "sensor disconnected",
        std::time::Duration::from_secs(1),
        || async {
            !runtime_ingest_sensors
                .read()
                .await
                .contains_key(&sensor_name)
        },
    )
    .await;

    sensor_token.cancel();
    drop(tx);
    with_timeout("sensor-state drain", SHUTDOWN_TIMEOUT, sensor_state)
        .await
        .expect("sensor-state task should not panic");
    harness.shutdown(b"done").await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn notify_sensor_on_connect_updates_state_and_db() {
    use tokio::sync::mpsc;

    use crate::comm::ingest::ConnState;

    let harness = TestHarness::new().await;
    let db = harness.db.clone();
    let pcap_sensors = new_pcap_sensors();
    let ingest_sensors = new_ingest_sensors(&db);
    let runtime_ingest_sensors = new_runtime_ingest_sensors();
    let (tx, rx) = mpsc::channel(10);
    let sensor_token = CancellationToken::new();
    let notify_sensor = Arc::new(Notify::new());

    let db_clone = db.clone();
    let pcap_sensors_clone = pcap_sensors.clone();
    let ingest_sensors_clone = ingest_sensors.clone();
    let runtime_ingest_sensors_clone = runtime_ingest_sensors.clone();
    let sensor_token_clone = sensor_token.clone();
    let notify_sensor_clone = notify_sensor.clone();

    let sensor_state = tokio::spawn(async move {
        super::check_sensors_conn(
            db_clone,
            pcap_sensors_clone,
            ingest_sensors_clone,
            runtime_ingest_sensors_clone,
            rx,
            Some(notify_sensor_clone),
            sensor_token_clone,
        )
        .await
        .unwrap();
    });

    let sensor_name = "notify_sensor".to_string();
    let now = DateTime::now();

    tx.send((
        sensor_name,
        now,
        ConnState::Connected(oneshot::channel().0),
        false,
        harness.client.conn.clone(),
    ))
    .await
    .unwrap();

    with_timeout(
        "notify_sensor",
        std::time::Duration::from_secs(1),
        notify_sensor.notified(),
    )
    .await;

    wait_until(
        "notify_sensor_state",
        std::time::Duration::from_secs(1),
        || async {
            let ingest_has = ingest_sensors.read().await.contains("notify_sensor");
            let runtime_has = runtime_ingest_sensors
                .read()
                .await
                .contains_key("notify_sensor");
            ingest_has && runtime_has
        },
    )
    .await;

    let second_notify = timeout(
        std::time::Duration::from_millis(200),
        notify_sensor.notified(),
    )
    .await;
    let _ = second_notify.expect_err("notify_sensor fired more than once");

    let sensor_store = db.sensors_store().unwrap();
    assert!(
        sensor_store.sensor_list().contains("notify_sensor"),
        "sensor_store not updated on connect"
    );

    // Duplicate connect should notify again.
    tx.send((
        "notify_sensor".to_string(),
        now,
        ConnState::Connected(oneshot::channel().0),
        false,
        harness.client.conn.clone(),
    ))
    .await
    .unwrap();
    with_timeout(
        "notify_sensor_duplicate",
        std::time::Duration::from_secs(1),
        notify_sensor.notified(),
    )
    .await;

    // Disconnect then reconnect should notify again and restore runtime state.
    tx.send((
        "notify_sensor".to_string(),
        now,
        ConnState::Disconnected,
        false,
        harness.client.conn.clone(),
    ))
    .await
    .unwrap();
    wait_until(
        "notify_sensor_disconnected",
        std::time::Duration::from_secs(1),
        || async {
            !runtime_ingest_sensors
                .read()
                .await
                .contains_key("notify_sensor")
        },
    )
    .await;
    tx.send((
        "notify_sensor".to_string(),
        now,
        ConnState::Connected(oneshot::channel().0),
        false,
        harness.client.conn.clone(),
    ))
    .await
    .unwrap();
    with_timeout(
        "notify_sensor_reconnect",
        std::time::Duration::from_secs(1),
        notify_sensor.notified(),
    )
    .await;
    wait_until(
        "notify_sensor_state_reconnected",
        std::time::Duration::from_secs(1),
        || async {
            runtime_ingest_sensors
                .read()
                .await
                .contains_key("notify_sensor")
        },
    )
    .await;

    sensor_token.cancel();
    drop(tx);
    with_timeout("sensor-state drain", SHUTDOWN_TIMEOUT, sensor_state)
        .await
        .expect("sensor-state task should not panic");
    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn notify_sensor_and_pcap_disconnect_behaviors() {
    use tokio::sync::mpsc;

    use crate::comm::ingest::ConnState;

    let harness = TestHarness::new().await;
    let db = harness.db.clone();
    let pcap_sensors = new_pcap_sensors();
    let ingest_sensors = new_ingest_sensors(&db);
    let runtime_ingest_sensors = new_runtime_ingest_sensors();
    let (tx, rx) = mpsc::channel(10);
    let sensor_token = CancellationToken::new();
    let notify_sensor = Arc::new(Notify::new());

    let db_clone = db.clone();
    let pcap_sensors_clone = pcap_sensors.clone();
    let ingest_sensors_clone = ingest_sensors.clone();
    let runtime_ingest_sensors_clone = runtime_ingest_sensors.clone();
    let sensor_token_clone = sensor_token.clone();
    let notify_sensor_clone = notify_sensor.clone();

    let sensor_state = tokio::spawn(async move {
        super::check_sensors_conn(
            db_clone,
            pcap_sensors_clone,
            ingest_sensors_clone,
            runtime_ingest_sensors_clone,
            rx,
            Some(notify_sensor_clone),
            sensor_token_clone,
        )
        .await
        .unwrap();
    });

    let sensor_name = "notify_sensor_disconnect".to_string();
    let now = DateTime::now();

    pcap_sensors
        .write()
        .await
        .insert(sensor_name.clone(), vec![harness.client.conn.clone()]);

    tx.send((
        sensor_name,
        now,
        ConnState::Disconnected,
        false,
        harness.client.conn.clone(),
    ))
    .await
    .unwrap();

    let res = timeout(
        std::time::Duration::from_millis(200),
        notify_sensor.notified(),
    )
    .await;
    let _ = res.expect_err("notify_sensor fired on disconnect");

    let ingest_has = ingest_sensors
        .read()
        .await
        .contains("notify_sensor_disconnect");
    let runtime_has = runtime_ingest_sensors
        .read()
        .await
        .contains_key("notify_sensor_disconnect");
    assert!(!ingest_has, "ingest_sensors updated on disconnect");
    assert!(!runtime_has, "runtime_ingest_sensors updated on disconnect");

    let pcap_len = pcap_sensors
        .read()
        .await
        .get("notify_sensor_disconnect")
        .map_or_default(Vec::len);
    assert_eq!(pcap_len, 1, "pcap_sensors should not change on non-pcap");

    // Pcap disconnect should remove one connection without notifying.
    tx.send((
        "notify_sensor_disconnect".to_string(),
        now,
        ConnState::Disconnected,
        true,
        harness.client.conn.clone(),
    ))
    .await
    .unwrap();
    let res = timeout(
        std::time::Duration::from_millis(200),
        notify_sensor.notified(),
    )
    .await;
    let _ = res.expect_err("notify_sensor fired on pcap disconnect");

    let pcap_len = pcap_sensors
        .read()
        .await
        .get("notify_sensor_disconnect")
        .map_or_default(Vec::len);
    assert_eq!(pcap_len, 0, "pcap_sensors not updated on pcap disconnect");

    sensor_token.cancel();
    drop(tx);
    with_timeout("sensor-state drain", SHUTDOWN_TIMEOUT, sensor_state)
        .await
        .expect("sensor-state task should not panic");
    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn check_sensors_conn_pcap_removes_runtime_on_disconnect() {
    // Verifies that runtime sensors update correctly for pcap sensors on connect/disconnect.
    use tokio::sync::mpsc;

    use crate::comm::ingest::ConnState;

    let harness = TestHarness::new().await;
    let db = harness.db.clone();
    let pcap_sensors = new_pcap_sensors();
    let ingest_sensors = new_ingest_sensors(&db);
    let runtime_ingest_sensors = new_runtime_ingest_sensors();
    let (tx, rx) = mpsc::channel::<super::SensorInfo>(10);
    let sensor_token = CancellationToken::new();

    let db_clone = db.clone();
    let pcap_sensors_clone = pcap_sensors.clone();
    let ingest_sensors_clone = ingest_sensors.clone();
    let runtime_ingest_sensors_clone = runtime_ingest_sensors.clone();
    let sensor_token_clone = sensor_token.clone();

    let sensor_state = tokio::spawn(async move {
        super::check_sensors_conn(
            db_clone,
            pcap_sensors_clone,
            ingest_sensors_clone,
            runtime_ingest_sensors_clone,
            rx,
            None,
            sensor_token_clone,
        )
        .await
        .unwrap();
    });

    let sensor_name = "piglet_sensor".to_string(); // "piglet" implies pcap sensor logic in handle_connection, but here we explicitly set is_pcap_sensor
    let now = DateTime::now();

    tx.send((
        sensor_name.clone(),
        now,
        ConnState::Connected(oneshot::channel().0),
        true,
        harness.client.conn.clone(),
    ))
    .await
    .unwrap();
    wait_until(
        "pcap_sensor_connected",
        std::time::Duration::from_secs(1),
        || async {
            runtime_ingest_sensors
                .read()
                .await
                .contains_key(&sensor_name)
        },
    )
    .await;

    tx.send((
        sensor_name.clone(),
        now,
        ConnState::Disconnected,
        true,
        harness.client.conn.clone(),
    ))
    .await
    .unwrap();
    wait_until(
        "pcap_sensor_disconnected",
        std::time::Duration::from_secs(1),
        || async {
            !runtime_ingest_sensors
                .read()
                .await
                .contains_key(&sensor_name)
        },
    )
    .await;

    assert!(
        !runtime_ingest_sensors
            .read()
            .await
            .contains_key(&sensor_name)
    );

    sensor_token.cancel();
    drop(tx);
    with_timeout("sensor-state drain", SHUTDOWN_TIMEOUT, sensor_state)
        .await
        .expect("sensor-state task should not panic");
    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn overlapping_pcap_connections_disconnect_a_first() {
    assert_overlapping_pcap_disconnects(false).await;
}

#[tokio::test]
async fn overlapping_pcap_connections_disconnect_b_first() {
    assert_overlapping_pcap_disconnects(true).await;
}

#[allow(clippy::too_many_lines)]
async fn assert_overlapping_pcap_disconnects(b_first: bool) {
    let harness = TestHarness::new().await;
    let client_b = TestClient::new(harness.server.local_addr).await;
    let a = &harness.client.conn;
    let b = &client_b.conn;
    assert_ne!(a.stable_id(), b.stable_id());
    let sensor = "overlapping_pcap";
    let store = harness.db.sensors_store().unwrap();
    let pcap = new_pcap_sensors();
    let ingest = new_ingest_sensors(&harness.db);
    let runtime = new_runtime_ingest_sensors();
    let mut live = std::collections::HashMap::new();
    pcap.write()
        .await
        .insert(sensor.to_string(), vec![a.clone(), b.clone()]);
    for conn in [a, b] {
        super::apply_sensor_update(
            (
                sensor.to_string(),
                DateTime::now(),
                super::ConnState::Connected(oneshot::channel().0),
                true,
                conn.clone(),
            ),
            &mut live,
            &store,
            &pcap,
            &ingest,
            &runtime,
            None,
        )
        .await;
    }
    let (first, last) = if b_first { (b, a) } else { (a, b) };
    super::apply_sensor_update(
        (
            sensor.to_string(),
            DateTime::now(),
            super::ConnState::Disconnected,
            true,
            first.clone(),
        ),
        &mut live,
        &store,
        &pcap,
        &ingest,
        &runtime,
        None,
    )
    .await;
    assert!(runtime.read().await.contains_key(sensor));
    assert_eq!(
        pcap.read()
            .await
            .get(sensor)
            .unwrap()
            .iter()
            .map(Connection::stable_id)
            .collect::<Vec<_>>(),
        vec![last.stable_id()],
    );
    let selected =
        crate::comm::publish::get_pcap_conn_if_current_giganto_in_charge(pcap.clone(), sensor)
            .await
            .unwrap();
    assert_eq!(selected.stable_id(), last.stable_id());
    super::apply_sensor_update(
        (
            sensor.to_string(),
            DateTime::now(),
            super::ConnState::Disconnected,
            true,
            last.clone(),
        ),
        &mut live,
        &store,
        &pcap,
        &ingest,
        &runtime,
        None,
    )
    .await;
    assert!(!runtime.read().await.contains_key(sensor));
    assert!(!pcap.read().await.contains_key(sensor));
    assert!(!live.contains_key(sensor));
    assert!(ingest.read().await.contains(sensor));
    client_b.conn.close(0_u32.into(), b"done");
    client_b.endpoint.wait_idle().await;
    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn stale_disconnect_after_customer_cleanup_does_not_recreate_sensor() {
    let harness = TestHarness::new().await;
    let sensor = "deleted_pcap";
    let store = harness.db.sensors_store().unwrap();
    let pcap = new_pcap_sensors();
    let ingest = new_ingest_sensors(&harness.db);
    let runtime = new_runtime_ingest_sensors();
    let mut live = std::collections::HashMap::new();
    let conn = &harness.client.conn;
    pcap.write()
        .await
        .insert(sensor.to_string(), vec![conn.clone()]);
    super::apply_sensor_update(
        (
            sensor.to_string(),
            DateTime::now(),
            super::ConnState::Connected(oneshot::channel().0),
            true,
            conn.clone(),
        ),
        &mut live,
        &store,
        &pcap,
        &ingest,
        &runtime,
        None,
    )
    .await;
    store.delete(sensor).unwrap();
    runtime.write().await.remove(sensor);
    pcap.write().await.remove(sensor);
    let (logs, guard) = capture_logs();
    super::apply_sensor_update(
        (
            sensor.to_string(),
            DateTime::now(),
            super::ConnState::Disconnected,
            true,
            conn.clone(),
        ),
        &mut live,
        &store,
        &pcap,
        &ingest,
        &runtime,
        None,
    )
    .await;
    assert!(!store.sensor_list().contains(sensor));
    assert!(!runtime.read().await.contains_key(sensor));
    assert!(!pcap.read().await.contains_key(sensor));
    assert!(!captured(&logs).contains("ERROR"));
    drop(guard);
    harness.shutdown(b"done").await;
}

/// A connecting sensor writes its `sensors` row under the lock of the
/// connected sensors, as customer data deletion checks and deletes it, so a
/// deletion never removes the row of a sensor it does not see connected yet.
#[tokio::test]
async fn a_connecting_sensor_writes_its_row_under_the_runtime_lock() {
    let harness = TestHarness::new().await;
    let sensor = "connecting_pcap";
    let store = harness.db.sensors_store().unwrap();
    let pcap = new_pcap_sensors();
    let ingest = new_ingest_sensors(&harness.db);
    let runtime = new_runtime_ingest_sensors();
    let mut live = std::collections::HashMap::new();

    let deletion = runtime.write().await;
    let mut connect = Box::pin(super::apply_sensor_update(
        (
            sensor.to_string(),
            DateTime::now(),
            super::ConnState::Connected(oneshot::channel().0),
            true,
            harness.client.conn.clone(),
        ),
        &mut live,
        &store,
        &pcap,
        &ingest,
        &runtime,
        None,
    ));
    assert!(futures_util::poll!(&mut connect).is_pending());
    assert!(!store.sensor_list().contains(sensor));
    assert!(!ingest.read().await.contains(sensor));

    drop(deletion);
    connect.await;
    assert!(store.sensor_list().contains(sensor));
    assert!(runtime.read().await.contains_key(sensor));
    assert!(ingest.read().await.contains(sensor));
    harness.shutdown(b"done").await;
}

/// A deletion by a period with an end leaves a connected sensor connected:
/// its next records are stored and streamed over the same connection.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn a_deletion_by_an_ended_period_leaves_the_connection_and_its_streams() {
    use crate::{
        cancellation::TaskTracker,
        graphql::{
            customer_deletion::{
                DeletionOutcome, WorkerOutcome, start_customer_deletion_worker_from_stored_job,
            },
            network::tests::arp_body,
        },
        storage::{
            CustomerDataDeletion, CustomerDataDeletionStatus,
            deletion_coordination::CustomerDeletionCoordinator,
            sensor_periods::{DeletionPeriod, SensorDeletionPeriods},
        },
    };

    const CUSTOMER_ID: u32 = 1;
    let harness = TestHarness::with_ack_transmission(1).await;
    let sensor = test_sensor_name();
    let (subscriber, mut subscription) =
        crate::comm::stream_channel::stream_channel("test".to_string());
    let channels = harness.server.stream_direct_channels.clone();
    channels.write().await.insert(
        StreamChannelKey::SemiSupervised {
            publisher_sensor: "arp-subscriber".to_string(),
            target_sensor: sensor.clone(),
            record_type: RequestStreamRecord::Arp,
        },
        subscriber,
    );
    let runtime = new_runtime_ingest_sensors();
    runtime
        .write()
        .await
        .insert(sensor.clone(), DateTime::now());
    let pcap = new_pcap_sensors();
    pcap.write().await.insert(sensor.clone(), Vec::new());
    let ingest = new_ingest_sensors(&harness.db);
    ingest.write().await.insert(sensor.clone());

    let timestamp = next_timestamp();
    let body = bincode::serialize(&arp_body(timestamp)).unwrap();
    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::Arp)
        .await
        .unwrap();
    send_batch_and_receive_ack(&mut send, &mut recv, &[(timestamp, body.clone())]).await;
    subscription.try_recv().expect("streamed before");

    let job = CustomerDataDeletion {
        service_fqdn_list: Vec::new(),
        requested_at: timestamp,
        status: CustomerDataDeletionStatus::InProgress,
        completed_at: None,
        error: None,
        periodic_time_series_ids: Vec::new(),
    };
    harness
        .db
        .customer_deletion_job_store()
        .unwrap()
        .create(CUSTOMER_ID, &job)
        .unwrap();
    let period = DeletionPeriod {
        start: i64::MIN,
        end: Some(timestamp + 1),
    };
    let outcome = start_customer_deletion_worker_from_stored_job(
        &TaskTracker::new(),
        Arc::new(CustomerDeletionCoordinator::new())
            .begin_deletion(CUSTOMER_ID)
            .unwrap(),
        harness.db.clone(),
        CUSTOMER_ID,
        job,
        Vec::new(),
        vec![SensorDeletionPeriods::new(sensor.clone(), vec![period])],
        Arc::new(crate::comm::endpoint::EndpointFlows::new(
            harness.db.clone(),
        )),
        ingest.clone(),
        runtime.clone(),
        pcap.clone(),
        channels.clone(),
        None,
    )
    .unwrap()
    .await
    .unwrap();
    assert!(matches!(
        outcome,
        DeletionOutcome::StatusPersisted(WorkerOutcome::Succeeded)
    ));
    assert_eq!(
        stored_timestamps_and_values(&harness.db.arp_store().unwrap()),
        []
    );
    assert!(runtime.read().await.contains_key(&sensor));
    assert!(pcap.read().await.contains_key(&sensor));
    assert!(ingest.read().await.contains(&sensor));

    let next = timestamp + 1;
    assert_eq!(
        send_batch_and_receive_ack(&mut send, &mut recv, &[(next, body.clone())]).await,
        next
    );
    assert_eq!(
        stored_timestamps_and_values(&harness.db.arp_store().unwrap()),
        [(next, body.clone())]
    );
    assert_eq!(
        decode_semi_supervised_frame(&subscription.try_recv().expect("streamed after")),
        (next, sensor, body)
    );
    send.finish().unwrap();
    harness.shutdown(b"done").await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn overlapping_real_pcap_connections_keep_live_publish_connection() {
    init_crypto();
    let fixture = build_bootroot_chain_fixture(
        "001.piglet.node1.example.test",
        "001.piglet.node1.example.test",
    );
    let server_certs = Arc::new(load_certs(
        &fixture.server_leaf_path,
        &fixture.server_key_path,
        &fixture.ca_bundle_intermediate_then_root_path,
    ));
    let client_certs = load_certs(
        &fixture.client_leaf_path,
        &fixture.client_key_path,
        &fixture.ca_bundle_intermediate_then_root_path,
    );
    let db_dir = tempfile::tempdir().unwrap();
    let db = Database::open(db_dir.path(), &DbOptions::default()).unwrap();
    let mut server = spawn_server_with_certs(db, 1024, None, server_certs);
    let mut endpoint = Endpoint::client("[::]:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(config_client(&client_certs).unwrap());
    let sensor = "piglet.node1.example.test";
    let a = endpoint
        .connect(server.local_addr, &fixture.server_name)
        .unwrap()
        .await
        .unwrap();
    client_handshake(&a, PROTOCOL_VERSION).await.unwrap();
    wait_until(
        "pcap A registered",
        std::time::Duration::from_secs(2),
        || async {
            server
                .pcap_sensors
                .read()
                .await
                .get(sensor)
                .is_some_and(|connections| connections.len() == 1)
        },
    )
    .await;
    wait_until(
        "pcap A runtime entry applied",
        std::time::Duration::from_secs(2),
        || async {
            server
                .runtime_ingest_sensors
                .read()
                .await
                .contains_key(sensor)
        },
    )
    .await;
    let a_id = server
        .pcap_sensors
        .read()
        .await
        .get(sensor)
        .unwrap()
        .first()
        .unwrap()
        .stable_id();
    let b = endpoint
        .connect(server.local_addr, &fixture.server_name)
        .unwrap()
        .await
        .unwrap();
    client_handshake(&b, PROTOCOL_VERSION).await.unwrap();
    wait_until(
        "pcap B registered",
        std::time::Duration::from_secs(2),
        || async {
            server
                .pcap_sensors
                .read()
                .await
                .get(sensor)
                .is_some_and(|connections| connections.len() == 2)
        },
    )
    .await;
    let b_id = server
        .pcap_sensors
        .read()
        .await
        .get(sensor)
        .unwrap()
        .last()
        .unwrap()
        .stable_id();
    assert_ne!(a_id, b_id);
    b.close(0_u32.into(), b"disconnect B");
    wait_until(
        "pcap B disconnect applied",
        std::time::Duration::from_secs(2),
        || async {
            server
                .pcap_sensors
                .read()
                .await
                .get(sensor)
                .is_some_and(|connections| connections.len() == 1)
        },
    )
    .await;
    assert!(
        server
            .runtime_ingest_sensors
            .read()
            .await
            .contains_key(sensor)
    );
    let selected = crate::comm::publish::get_pcap_conn_if_current_giganto_in_charge(
        server.pcap_sensors.clone(),
        sensor,
    )
    .await
    .unwrap();
    assert_eq!(selected.stable_id(), a_id);
    assert!(selected.close_reason().is_none());
    a.close(0_u32.into(), b"done");
    wait_until(
        "pcap A disconnect applied",
        std::time::Duration::from_secs(2),
        || async { !server.pcap_sensors.read().await.contains_key(sensor) },
    )
    .await;
    assert!(
        !server
            .runtime_ingest_sensors
            .read()
            .await
            .contains_key(sensor)
    );
    endpoint.wait_idle().await;
    server.shutdown().await;
}

#[tokio::test]
async fn handle_connection_closes_on_handshake_failure() {
    init_crypto();
    let db_dir = tempfile::tempdir().expect("create ingest temp dir");
    let db =
        Database::open(db_dir.path(), &DbOptions::default()).expect("open ingest test database");
    let mut server = spawn_server(db);
    let server_addr = server.local_addr;

    let endpoint = init_client();
    let conn = endpoint
        .connect(server_addr, test_server_name())
        .expect("Failed to connect")
        .await
        .expect("Failed to finish connection");

    let (mut send, _) = conn.open_bi().await.expect("failed to open stream");

    // send_bytes sends [len][data]. Data is empty, so it sends [0,0,0,0].
    send_bytes(&mut send, &[]).await.unwrap();
    send.finish().unwrap();

    let err = with_timeout(
        "connection_close_after_handshake_failure",
        std::time::Duration::from_secs(2),
        conn.closed(),
    )
    .await; // Waits for connection close
    assert!(matches!(err, quinn::ConnectionError::ApplicationClosed(_)));
    endpoint.wait_idle().await;
    server.shutdown().await;
}

#[tokio::test]
async fn send_ack_timestamp_after_finish_fails() {
    let harness = TestHarness::new().await;
    let (mut send, _recv) = harness.open_bi().await;

    super::send_ack_timestamp(&mut send, 100).await.unwrap();

    // Now FINISH/CLOSE the stream to force a failure on next send?
    send.finish().unwrap(); // Half-closed

    // Sending on a finished stream should fail?
    // Quic SendStream: "Writing to a stream that has been finished or reset will return an error."
    let res = super::send_ack_timestamp(&mut send, 200).await;
    assert!(matches!(res.unwrap_err(), SendError::WriteError(_)));

    harness.shutdown(b"done").await;
}

thread_local! {
    /// Where this thread's log events are collected while a capture is active.
    static LOG_SINK: RefCell<Option<Arc<StdMutex<Vec<u8>>>>> = const { RefCell::new(None) };
}

/// Writer the process-wide test subscriber sends every event through. Events
/// from a thread with no active capture are dropped.
struct ThreadLocalLogWriter;

impl std::io::Write for ThreadLocalLogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        LOG_SINK.with(|sink| {
            if let Some(sink) = sink.borrow().as_ref() {
                sink.lock().expect("log sink lock").extend_from_slice(buf);
            }
        });
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Detaches this thread's sink when the capture goes out of scope.
struct LogCaptureGuard;

impl Drop for LogCaptureGuard {
    fn drop(&mut self) {
        LOG_SINK.with(|sink| sink.borrow_mut().take());
    }
}

/// Starts collecting this thread's log events.
///
/// The subscriber is installed once for the whole test binary rather than per
/// thread, because callsite interest is cached process-wide the first time an
/// event is emitted: a parallel test reaching one of these callsites while no
/// subscriber was installed anywhere would cache it as "never" and leave every
/// later capture empty. A global subscriber that routes to a thread-local sink
/// keeps the callsites live while still giving each test its own buffer, and
/// events from threads that are not capturing are dropped.
fn capture_logs() -> (Arc<StdMutex<Vec<u8>>>, LogCaptureGuard) {
    static INSTALL: OnceLock<()> = OnceLock::new();
    INSTALL.get_or_init(|| {
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_target(false)
            .with_writer(|| ThreadLocalLogWriter)
            .finish();
        let _ = tracing::subscriber::set_global_default(subscriber);
    });

    let buf = Arc::new(StdMutex::new(Vec::new()));
    LOG_SINK.with(|sink| *sink.borrow_mut() = Some(Arc::clone(&buf)));
    (buf, LogCaptureGuard)
}

fn captured(buf: &Arc<StdMutex<Vec<u8>>>) -> String {
    String::from_utf8(buf.lock().expect("log sink lock").clone()).expect("utf8 log output")
}

fn test_log_body() -> Log {
    Log {
        kind: String::from("shutdown test log"),
        log: vec![0; 10],
    }
}

/// A cancelled ingest listener stops accepting: a sensor that arrives after
/// the drain gets no connection at all.
#[tokio::test]
async fn cancellation_rejects_new_connections() {
    init_crypto();
    let db_dir = tempfile::tempdir().expect("create ingest temp dir");
    let db = Database::open(db_dir.path(), &DbOptions::default()).expect("open ingest test db");
    let mut server = spawn_server(db);
    let server_addr = server.local_addr;

    server.shutdown().await;

    let endpoint = init_client();
    let connecting = endpoint
        .connect(server_addr, test_server_name())
        .expect("client config should build");
    match timeout(std::time::Duration::from_secs(2), connecting).await {
        // Either no answer at all or an outright refusal is fine; what must
        // not happen is a connection.
        Err(_) | Ok(Err(_)) => {}
        Ok(Ok(_conn)) => panic!("ingest accepted a connection after shutdown"),
    }
}

/// Cancellation releases a connection parked on `accept_bi`. The client does
/// nothing to help it along, and no fixed delay is waited out.
#[tokio::test]
async fn cancellation_releases_an_idle_connection() {
    let mut harness = TestHarness::new().await;

    harness.cancel_and_drain().await;

    let reason = with_timeout(
        "client observes close",
        SHUTDOWN_TIMEOUT,
        harness.client.conn.closed(),
    )
    .await;
    assert!(
        matches!(reason, quinn::ConnectionError::ApplicationClosed(_)),
        "ingest should close the connection itself, got: {reason:?}"
    );
}

/// A sensor sends its version request but does not read the version response,
/// stalling the `server_handshake` response write. It must not hold the drain open.
#[tokio::test]
async fn cancellation_releases_a_connection_stalled_before_the_version_handshake() {
    init_crypto();
    let db_dir = tempfile::tempdir().expect("create ingest temp dir");
    let db = Database::open(db_dir.path(), &DbOptions::default()).expect("open ingest test db");
    let mut server = spawn_server(db);

    let endpoint = init_client_with_stream_window(0);
    let conn = with_timeout(
        "stalled client connect",
        std::time::Duration::from_secs(2),
        endpoint
            .connect(server.local_addr, test_server_name())
            .expect("client config should build"),
    )
    .await
    .expect("the QUIC handshake should complete");
    let (mut send, _recv) = conn.open_bi().await.expect("open version stream");
    send_handshake(&mut send, PROTOCOL_VERSION.as_bytes())
        .await
        .expect("send version request");
    wait_until("version response blocked", SHUTDOWN_TIMEOUT, || async {
        conn.stats().frame_rx.stream_data_blocked >= 1
    })
    .await;

    server.shutdown().await;
    drop(conn);
}

/// Once ingest has drained, the connection is gone, so the sensor cannot open
/// another stream on it and nothing it tries to send is stored.
#[tokio::test]
async fn cancellation_rejects_new_streams_on_an_existing_connection() {
    let mut harness = TestHarness::new().await;

    harness.cancel_and_drain().await;

    assert!(
        harness.client.conn.open_bi().await.is_err(),
        "ingest admitted a stream after shutdown"
    );
    assert_no_raw_events(&harness.db, STOREABLE_RAW_EVENT_KINDS);
}

/// What a handler appended before cancellation survives the shutdown, and by
/// the time the ingest entry task has returned no ingest task is still holding
/// the database — the next generation can reopen the same directory, which
/// RocksDB's file lock would refuse otherwise.
#[tokio::test]
async fn appended_events_survive_the_drain_and_the_database_is_released() {
    init_crypto();
    let db_dir = tempfile::tempdir().expect("create ingest temp dir");
    let db = Database::open(db_dir.path(), &DbOptions::default()).expect("open ingest test db");
    // A threshold this high keeps the count-triggered ACK and its flush out of
    // the way, so the only flush left is the one the handler owes on its way
    // out.
    let mut server = spawn_server_with(db.clone(), 1024_u16, Some(Arc::new(Notify::new())));
    let client = TestClient::new(server.local_addr).await;
    let (mut send, _recv) = client.conn.open_bi().await.expect("failed to open stream");

    send_record(
        &mut send,
        RawEventKind::Log,
        next_timestamp(),
        test_log_body(),
    )
    .await
    .expect("failed to send log");
    let stored = wait_for_raw_event(&db, RawEventKind::Log).await;

    // The handler is now parked in `recv_raw` with an un-ACKed event behind
    // it: cancellation has to flush that event, not drop it.
    server.shutdown().await;

    client.conn.close(0u32.into(), b"done");
    client.endpoint.wait_idle().await;
    drop(db);

    let reopened = Database::open(db_dir.path(), &DbOptions::default())
        .expect("the next generation should be able to reopen the data directory");
    assert_eq!(
        read_raw_event_from_db(&reopened, RawEventKind::Log).as_deref(),
        Some(stored.as_slice()),
        "an event appended before cancellation was lost"
    );
}

/// Cancellation lands on a handler parked inside `recv_raw` with a frame only
/// half on the wire. That half frame is what the loss tolerance allows to go:
/// it was never fully received, so nothing in it is stored and nothing about
/// it is acknowledged. The batch that completed before it is what the
/// tolerance keeps, and it is still there once ingest has drained.
#[tokio::test]
async fn cancellation_drops_a_half_received_frame_and_keeps_the_completed_batch() {
    let mut harness = TestHarness::with_ack_transmission(1024_u16).await;
    let (mut send, mut recv) = harness.open_bi().await;

    send_record_header(&mut send, RawEventKind::Log)
        .await
        .expect("failed to send record header");
    send_events(&mut send, next_timestamp(), test_log_body())
        .await
        .expect("failed to send log");
    // Waiting for the append is what puts the handler back in `recv_raw`: it
    // could not have stored this batch without having read all of it.
    let stored = wait_for_raw_event(&harness.db, RawEventKind::Log).await;

    // Announce a frame and then send only part of it. `recv_raw` reads a
    // length header and then the body it announces, so the handler cannot get
    // past this until the rest arrives, and the rest never does.
    let batch = bincode::serialize(&vec![(
        next_timestamp(),
        bincode::serialize(&test_log_body()).expect("failed to serialize the log body"),
    )])
    .expect("failed to serialize the log batch");
    let len = u32::try_from(batch.len()).expect("the batch length should fit in a u32");
    send_bytes(&mut send, &len.to_le_bytes())
        .await
        .expect("failed to send the frame length");
    send_bytes(&mut send, &batch[..batch.len() / 2])
        .await
        .expect("failed to send the partial frame");

    // The drain returning at all is the first assertion: a handler stuck
    // mid-frame has to be released by cancellation, not waited out.
    harness.cancel_and_drain().await;

    let ack = timeout(SHUTDOWN_TIMEOUT, receive_ack_timestamp(&mut recv)).await;
    assert!(
        !matches!(ack, Ok(Ok(_))),
        "a half-received frame was acknowledged: {ack:?}"
    );
    // `read_raw_event_from_db` asserts that the store holds a single event, so
    // this also pins that nothing was salvaged out of the half frame.
    assert_eq!(
        read_raw_event_from_db(&harness.db, RawEventKind::Log).as_deref(),
        Some(stored.as_slice()),
        "the batch appended before cancellation was lost"
    );
}

/// Builds a client that grants each stream only `window` bytes of receive
/// window, so a server that writes more than that on one stream blocks until
/// the client reads — which these tests never do.
fn init_client_with_stream_window(window: u32) -> Endpoint {
    let certs = load_test_client_certs();
    let mut config = config_client(&certs).expect("ingest test client config");
    let mut transport = quinn::TransportConfig::default();
    // Leave the connection window alone so only the stream window controls
    // which server write blocks.
    transport.stream_receive_window(quinn::VarInt::from_u32(window));
    transport.keep_alive_interval(Some(std::time::Duration::from_secs(5)));
    config.transport_config(Arc::new(transport));
    let mut endpoint =
        quinn::Endpoint::client("[::]:0".parse().expect("failed to parse endpoint addr"))
            .expect("failed to create endpoint");
    endpoint.set_default_client_config(config);
    endpoint
}

fn stored_log_count(db: &Database) -> usize {
    db.log_store()
        .expect("open the log store")
        .iter_forward()
        .count()
}

/// A sensor that stops reading its acknowledgements parks the request handler
/// in the middle of a write, and the handler's own cancellation arm cannot
/// reach it there: `select!` is not polling anything while that write is
/// awaited. What releases it is the connection handler closing the connection
/// on its way out, so this pins the drain finishing anyway — and everything
/// appended behind the blocked write still being flushed.
#[tokio::test]
async fn cancellation_releases_a_handler_blocked_writing_an_ack() {
    // Eight bytes per acknowledgement, so this window is out after 32 of
    // them, and the events below produce four times that many.
    const STREAM_WINDOW: u32 = 256;
    const EVENTS: usize = 128;

    init_crypto();
    let db_dir = tempfile::tempdir().expect("create ingest temp dir");
    let db = Database::open(db_dir.path(), &DbOptions::default()).expect("open ingest test db");
    // One acknowledgement per event, so the window runs out on the events
    // this test can send without waiting.
    let mut server = spawn_server_with(db.clone(), 1_u16, Some(Arc::new(Notify::new())));

    let endpoint = init_client_with_stream_window(STREAM_WINDOW);
    let conn = with_timeout(
        "stalled-reader connect",
        std::time::Duration::from_secs(2),
        endpoint
            .connect(server.local_addr, test_server_name())
            .expect("client config should build"),
    )
    .await
    .expect("the QUIC handshake should complete");
    client_handshake(&conn, PROTOCOL_VERSION)
        .await
        .expect("the version handshake should complete");

    // `recv` is held and never read, which is what keeps the window shut.
    let (mut send, _recv) = conn.open_bi().await.expect("failed to open stream");
    send_record_header(&mut send, RawEventKind::Log)
        .await
        .expect("failed to send record header");
    // Distinct timestamps, so every event lands under a key of its own and
    // the row count below is the number appended.
    for _ in 0..EVENTS {
        send_events(&mut send, next_timestamp(), test_log_body())
            .await
            .expect("failed to send log");
    }

    // The handshake response was read and fits in the window, so the blocked
    // frame now identifies the data stream's acknowledgement write.
    wait_until("acknowledgement blocked", SHUTDOWN_TIMEOUT, || async {
        conn.stats().frame_rx.stream_data_blocked >= 1
    })
    .await;
    let appended = stored_log_count(&db);
    assert!(
        0 < appended && appended < EVENTS,
        "expected the acknowledgement window to block after some of the \
         {EVENTS} events, got {appended}"
    );

    // The assertion is `shutdown` returning at all: a handler nothing releases
    // would hold the drain past `SHUTDOWN_TIMEOUT`.
    server.shutdown().await;

    conn.close(0u32.into(), b"done");
    endpoint.wait_idle().await;
    drop(db);

    let reopened = Database::open(db_dir.path(), &DbOptions::default())
        .expect("the next generation should be able to reopen the data directory");
    assert_eq!(
        stored_log_count(&reopened),
        appended,
        "events appended behind the blocked acknowledgement were not flushed"
    );
}

/// One request handler driven directly, with the connection under the test's
/// control rather than a connection handler's.
///
/// The entry-task tests above cancel the whole subsystem, and there the
/// connection handler closes the connection on its way out, so a stream on it
/// fails its read whether or not the request handler ever looks at its own
/// token. That hides the handler's cancellation arm behind an I/O error. Here
/// nothing closes the connection, so the token is the only thing that can
/// release the handler.
struct DirectRequestHandler {
    _server_endpoint: Endpoint,
    server_conn: Connection,
    _client_endpoint: Endpoint,
    client_conn: Connection,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    token: CancellationToken,
    handle: JoinHandle<anyhow::Result<()>>,
}

/// Connects a client to a bare ingest listener and hands the server side of
/// one `Log` stream to [`super::handle_request`].
async fn spawn_direct_request_handler(
    db: Database,
    ack_transmission_cnt: u16,
) -> DirectRequestHandler {
    init_crypto();
    let bound = server(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0))
        .bind()
        .expect("bind ingest test server");
    let server_addr = bound.local_addr();
    let server_endpoint = bound.endpoint;

    // Neither side of a QUIC handshake finishes without the other being
    // polled, and there is no accept loop here to do it, so both run together.
    let client_endpoint = init_client();
    let connecting = client_endpoint
        .connect(server_addr, test_server_name())
        .expect("client config should build");
    let accepting = async {
        let incoming = server_endpoint
            .accept()
            .await
            .expect("the listener should offer a connection");
        incoming.into_future().await
    };
    let (client_conn, server_conn) = with_timeout(
        "direct handshake",
        std::time::Duration::from_secs(2),
        async { tokio::join!(connecting, accepting) },
    )
    .await;
    let client_conn = client_conn.expect("the client side should finish the handshake");
    let server_conn = server_conn.expect("the server side should finish the handshake");

    // The record header is both what `handle_request` reads first and what
    // makes the freshly opened stream visible to `accept_bi`.
    let (mut send, recv) = client_conn.open_bi().await.expect("failed to open stream");
    send_record_header(&mut send, RawEventKind::Log)
        .await
        .expect("failed to send record header");
    let server_stream = with_timeout(
        "direct server accept_bi",
        std::time::Duration::from_secs(2),
        server_conn.accept_bi(),
    )
    .await
    .expect("the server side should see the stream");

    let token = CancellationToken::new();
    let handle = tokio::spawn(super::handle_request(
        test_sensor_name(),
        test_host_fqdn(),
        server_stream,
        db,
        new_stream_direct_channels(),
        token.clone(),
        ack_transmission_cnt,
    ));

    DirectRequestHandler {
        _server_endpoint: server_endpoint,
        server_conn,
        _client_endpoint: client_endpoint,
        client_conn,
        send,
        recv,
        token,
        handle,
    }
}

/// Cancelling a request handler that is parked inside `recv_raw` releases it
/// on its own, with the connection still up and the stream still readable. It
/// returns cleanly, it acknowledges nothing about the frame it abandoned, and
/// what it appended before is still there.
#[tokio::test]
async fn cancelling_a_request_handler_releases_it_mid_frame() {
    let db_dir = tempfile::tempdir().expect("create ingest temp dir");
    let db = Database::open(db_dir.path(), &DbOptions::default()).expect("open ingest test db");
    // A threshold out of reach keeps the count-triggered ACK away, so any
    // acknowledgement the client sees is one cancellation invented.
    let mut handler = spawn_direct_request_handler(db.clone(), 1024_u16).await;

    send_events(&mut handler.send, next_timestamp(), test_log_body())
        .await
        .expect("failed to send log");
    let stored = wait_for_raw_event(&db, RawEventKind::Log).await;

    // Announce a frame and send only part of it, so the handler is inside
    // `recv_raw` waiting for a body that never finishes arriving.
    let batch = bincode::serialize(&vec![(
        next_timestamp(),
        bincode::serialize(&test_log_body()).expect("failed to serialize the log body"),
    )])
    .expect("failed to serialize the log batch");
    let len = u32::try_from(batch.len()).expect("the batch length should fit in a u32");
    send_bytes(&mut handler.send, &len.to_le_bytes())
        .await
        .expect("failed to send the frame length");
    send_bytes(&mut handler.send, &batch[..batch.len() / 2])
        .await
        .expect("failed to send the partial frame");

    handler.token.cancel();

    let outcome = with_timeout("request handler returns", SHUTDOWN_TIMEOUT, handler.handle)
        .await
        .expect("the request handler should not panic");
    assert!(
        outcome.is_ok(),
        "a cancelled request handler should return cleanly, got: {outcome:?}"
    );
    assert!(
        handler.client_conn.close_reason().is_none(),
        "the token alone should have released the handler, but the connection went away"
    );

    let ack = timeout(
        std::time::Duration::from_millis(200),
        receive_ack_timestamp(&mut handler.recv),
    )
    .await;
    assert!(
        !matches!(ack, Ok(Ok(_))),
        "a cancelled handler acknowledged a frame it never finished reading: {ack:?}"
    );
    assert_eq!(
        read_raw_event_from_db(&db, RawEventKind::Log).as_deref(),
        Some(stored.as_slice()),
        "the batch appended before cancellation was lost"
    );
}

/// The periodic ACK used to be its own task, ticking regardless of what the
/// receive loop was doing. It is now an arm of that loop's `select!`, so this
/// pins the behaviour the rework had to preserve: a batch too small to trip
/// the count threshold is still acknowledged once the interval deadline
/// passes, and the acknowledgement carries the last timestamp appended.
///
/// Time is paused rather than waited out, so the deadline arrives without the
/// test taking `ACK_INTERVAL_TIME` to run. The client's keep-alive is shorter
/// than the idle timeout, so advancing in steps below it keeps the connection
/// up across the jump instead of letting one side time the other out.
/// Resume before both QUIC reads: an idle paused runtime auto-advances timers,
/// which can time out the first read before the ACK arrives or let the
/// no-ACK-after-cancel check pass without actually waiting for network I/O.
#[tokio::test]
async fn ack_interval_acknowledges_a_batch_below_the_count_threshold() {
    let db_dir = tempfile::tempdir().expect("create ingest temp dir");
    let db = Database::open(db_dir.path(), &DbOptions::default()).expect("open ingest test db");
    // Out of reach for the single event below, so the interval is the only
    // thing that can produce an acknowledgement here.
    let mut handler = spawn_direct_request_handler(db.clone(), 1024_u16).await;

    let timestamp = next_timestamp();
    send_events(&mut handler.send, timestamp, test_log_body())
        .await
        .expect("failed to send log");
    // Waiting for the append puts the handler back on `recv_frame` with no
    // frame waiting, which is the only state the interval arm can win from.
    wait_for_raw_event(&db, RawEventKind::Log).await;

    tokio::time::pause();
    // One tick was consumed by the `reset` at the top of `handle_data`, so the
    // deadline is a full interval out from when the handler started.
    for _ in 0..=super::ACK_INTERVAL_TIME {
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
    }

    tokio::time::resume();
    let acked = with_timeout(
        "periodic ack",
        std::time::Duration::from_secs(2),
        receive_ack_timestamp(&mut handler.recv),
    )
    .await
    .expect("the interval should have acknowledged the batch");
    assert_eq!(
        acked, timestamp,
        "the periodic ack should carry the last timestamp appended"
    );

    // The arm belongs to the handler, so releasing the handler stops it. A
    // ticker outliving the loop would keep acknowledging past this point.
    handler.token.cancel();
    let outcome = with_timeout("request handler returns", SHUTDOWN_TIMEOUT, handler.handle)
        .await
        .expect("the request handler should not panic");
    assert!(
        outcome.is_ok(),
        "a cancelled request handler should return cleanly, got: {outcome:?}"
    );
    tokio::time::pause();
    for _ in 0..=super::ACK_INTERVAL_TIME {
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
    }
    tokio::time::resume();
    let ack = timeout(
        std::time::Duration::from_millis(200),
        receive_ack_timestamp(&mut handler.recv),
    )
    .await;
    assert!(
        !matches!(ack, Ok(Ok(_))),
        "the periodic ack outlived the handler it belongs to: {ack:?}"
    );
}

/// The disconnect a connection handler reports while it is cleaning up is
/// admitted after cancellation, and the sensor-state task still has to apply
/// it before it returns. So once ingest has drained, the runtime sensor map no
/// longer carries the sensor that just went away.
#[tokio::test]
async fn sensor_state_updates_admitted_during_shutdown_are_drained() {
    init_crypto();
    let db_dir = tempfile::tempdir().expect("create ingest temp dir");
    let db = Database::open(db_dir.path(), &DbOptions::default()).expect("open ingest test db");
    let mut server = spawn_server_with(db.clone(), 1024_u16, Some(Arc::new(Notify::new())));
    let client = TestClient::new(server.local_addr).await;
    let sensor = test_sensor_name();

    wait_until(
        "sensor connect recorded",
        std::time::Duration::from_secs(2),
        || async {
            server
                .runtime_ingest_sensors
                .read()
                .await
                .contains_key(&sensor)
        },
    )
    .await;

    server.shutdown().await;

    assert!(
        !server
            .runtime_ingest_sensors
            .read()
            .await
            .contains_key(&sensor),
        "the disconnect admitted during shutdown was not drained"
    );
    assert!(
        server.ingest_sensors.read().await.contains(&sensor),
        "the sensor should stay in the known-sensor set across a disconnect"
    );
    assert!(
        server.pcap_sensors.read().await.is_empty(),
        "a non-pcap sensor should leave no connection behind"
    );
    drop(client);
}

/// Shutdown puts nothing on the wire that the batching rules would not have
/// sent. With the count threshold out of reach and the 60-second interval
/// never coming due, any timestamp the client sees would have to be an ACK
/// shutdown invented.
#[tokio::test]
async fn shutdown_sends_no_extra_ack() {
    let mut harness = TestHarness::with_ack_transmission(1024_u16).await;
    let (mut send, mut recv) = harness.open_bi().await;

    send_record(
        &mut send,
        RawEventKind::Log,
        next_timestamp(),
        test_log_body(),
    )
    .await
    .expect("failed to send log");
    wait_for_raw_event(&harness.db, RawEventKind::Log).await;

    assert!(
        timeout(
            std::time::Duration::from_millis(200),
            receive_ack_timestamp(&mut recv),
        )
        .await
        .is_err(),
        "an ACK arrived before the batching rules called for one"
    );

    harness.cancel_and_drain().await;

    // The connection is closed by now, so the read fails or times out; either
    // way no acknowledgement was produced.
    let ack = timeout(SHUTDOWN_TIMEOUT, receive_ack_timestamp(&mut recv)).await;
    assert!(
        !matches!(ack, Ok(Ok(_))),
        "shutdown sent an extra ack: {ack:?}"
    );
}

/// ACK batching is unchanged by the move into the request handler's own loop:
/// an ACK still lands on every `ack_transmission` events, carrying the last
/// timestamp of that batch, and the counter still restarts afterwards.
#[tokio::test]
async fn ack_batching_acks_once_per_threshold_batch() {
    let harness = TestHarness::with_ack_transmission(2_u16).await;
    let (mut send, mut recv) = harness.open_bi().await;

    send_record_header(&mut send, RawEventKind::Log)
        .await
        .expect("failed to send record header");
    let base = next_timestamp();
    for offset in 0..4 {
        send_events(&mut send, base + offset, test_log_body())
            .await
            .expect("failed to send log");
    }

    let first = with_timeout(
        "first ack",
        std::time::Duration::from_secs(2),
        receive_ack_timestamp(&mut recv),
    )
    .await
    .expect("failed to receive the first ack");
    let second = with_timeout(
        "second ack",
        std::time::Duration::from_secs(2),
        receive_ack_timestamp(&mut recv),
    )
    .await
    .expect("failed to receive the second ack");

    assert_eq!(first, base + 1);
    assert_eq!(second, base + 3);

    send.finish().expect("failed to shutdown stream");
    harness.shutdown(b"done").await;
}

/// A stream that fails names itself: the log line carries the sensor and the
/// QUIC stream id, so a failure can be tied back to the stream it came from.
#[tokio::test]
async fn stream_error_log_names_the_failing_stream() {
    let (logs, _guard) = capture_logs();
    let harness = TestHarness::new().await;
    let (mut send, _recv) = harness.open_bi().await;

    send_record_header(&mut send, RawEventKind::Log)
        .await
        .expect("failed to send record header");
    send_raw(&mut send, b"not a bincode batch")
        .await
        .expect("failed to send body");
    send.finish().expect("failed to shutdown stream");

    let expected = format!("ingest-stream-{}-", test_sensor_name());
    wait_until("stream error logged", SHUTDOWN_TIMEOUT, || async {
        captured(&logs).contains(&expected)
    })
    .await;

    let output = captured(&logs);
    assert!(
        output.contains("Failed to deserialize received message"),
        "the domain error should be logged, got: {output}"
    );

    harness.shutdown(b"done").await;
}

/// The ingest shutdown tail, driven over a tracker the test poisoned itself.
///
/// The tail is what `run` calls as its last statement, so what holds here
/// holds for the entry task. A poisoned admission lock used to return the
/// entry task at its preliminary `close()`, before the drain and before the
/// listener teardown, leaving the connection and stream handlers running while
/// the generation moved on. Now the close is reported and the tail carries on:
/// the drain closes the tracker itself, cancels it, and waits until it is
/// empty, and the endpoint teardown runs before the captured error is
/// returned.
#[tokio::test]
async fn the_ingest_tail_waits_and_tears_down_through_a_poisoned_tracker() {
    init_crypto();
    let bound = server(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0))
        .bind()
        .expect("bind ingest test server");
    let local_addr = bound.local_addr();
    let endpoint = bound.endpoint;

    let tracker = TaskTracker::with_token(CancellationToken::new());

    // A nested handler with the shape a connection handler has: it observes
    // cancellation, and only then finishes what it was doing.
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let handler_cancelled = Arc::new(AtomicBool::new(false));
    let handler = tracker
        .spawn("ingest-conn-test", {
            let handler_cancelled = Arc::clone(&handler_cancelled);
            move |token| async move {
                token.cancelled().await;
                handler_cancelled.store(true, Ordering::SeqCst);
                let _ = release_rx.await;
            }
        })
        .expect("a fresh tracker admits the handler");

    let (tx, mut rx) = mpsc::channel::<super::SensorInfo>(1);
    let sensor_state_handle = tracker
        .spawn("ingest-sensor-state", |_token| async move {
            // The real one returns when the channel the entry task holds the
            // last sender of closes.
            while rx.recv().await.is_some() {}
            Ok(())
        })
        .expect("a fresh tracker admits the sensor-state stand-in");

    // Only now, with both tasks registered: the production trigger poisons a
    // tracker before any runtime exists, which is a tracker that can hold
    // nothing.
    tracker.poison_admission_lock();

    let tail = tokio::spawn({
        let tracker = tracker.clone();
        async move {
            let result = shutdown_ingest(
                &tracker,
                &endpoint,
                sensor_state_handle,
                tx,
                TEST_DRAIN_REPORT_INTERVAL,
            )
            .await;
            (result, endpoint)
        }
    });

    // Cancellation reaching the handler is the proof the tail did not return
    // at its preliminary `close()`: nothing else in this test cancels, and the
    // only `cancel_children` in the process is inside `drain_with_report`.
    wait_until("the tail reaches the drain", SHUTDOWN_TIMEOUT, || async {
        handler_cancelled.load(Ordering::SeqCst)
    })
    .await;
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
    let (result, endpoint) = with_timeout("ingest tail", SHUTDOWN_TIMEOUT, tail)
        .await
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
    // The endpoint's driver releases the UDP socket once the last handle is
    // gone, which it does on its own schedule, so the rebind is retried until
    // it succeeds rather than attempted once.
    wait_until(
        "the ingest address is released",
        SHUTDOWN_TIMEOUT,
        || async { server(local_addr).bind().is_ok() },
    )
    .await;
}

/// `run` reaches the tail unconditionally, which is what carries the
/// assertions above back to the entry task.
#[test]
fn ingest_run_ends_in_the_shutdown_tail() {
    let source = include_str!("../ingest.rs");
    assert!(
        source.contains(
            "shutdown_ingest(\n            &tracker,\n            &endpoint,\n            \
             sensor_state_handle,\n            tx,\n            drain_report_interval,\n        \
             )\n        .await\n    }"
        ),
        "`run` should end in one unconditional call to `shutdown_ingest`"
    );
}

#[test]
fn ingest_version_req_admits_only_this_minor_release() {
    let req = semver::VersionReq::parse(super::INGEST_VERSION_REQ).unwrap();
    assert!(
        req.matches(&semver::Version::parse(PROTOCOL_VERSION).unwrap()),
        "{PROTOCOL_VERSION} must be admitted"
    );
    let previous_minor = crate::version_req::previous_minor_version();
    for refused in [
        semver::Version::parse("0.27.0").unwrap(),
        semver::Version::parse("0.28.0").unwrap(),
        previous_minor,
    ] {
        assert!(!req.matches(&refused), "{refused} must be refused");
    }
}

/// A sensor announcing an earlier release, such as the `0.28.0` that current
/// sensor builds announce, is refused at the version handshake.
#[tokio::test]
async fn handshake_refuses_a_client_of_an_earlier_release() {
    init_crypto();
    let db_dir = tempfile::tempdir().expect("create ingest temp dir");
    let db =
        Database::open(db_dir.path(), &DbOptions::default()).expect("open ingest test database");
    let mut server = spawn_server(db);

    let endpoint = init_client();
    let conn = endpoint
        .connect(server.local_addr, test_server_name())
        .expect("Failed to connect")
        .await
        .expect("Failed to finish connection");

    let err = with_timeout(
        "refused version handshake",
        SHUTDOWN_TIMEOUT,
        client_handshake(&conn, "0.28.0"),
    )
    .await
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
    endpoint.wait_idle().await;
    server.shutdown().await;
}

/// Connects a QUIC client built on `config` to `server_addr` and returns the
/// client's port with the outcome of the handshake.
async fn quic_connect(
    server_addr: SocketAddr,
    config: quinn::ClientConfig,
) -> (u16, Result<Connection, quinn::ConnectionError>) {
    let mut endpoint =
        Endpoint::client("[::]:0".parse().expect("client endpoint addr")).expect("client endpoint");
    endpoint.set_default_client_config(config);
    let port = endpoint.local_addr().expect("client local addr").port();
    let result = with_timeout(
        "QUIC handshake",
        SHUTDOWN_TIMEOUT,
        endpoint
            .connect(server_addr, test_server_name())
            .expect("connect future"),
    )
    .await;
    (port, result)
}

/// Asserts that an X25519-only client presenting `client_certs` is refused,
/// that the refusal is logged once at WARN with the client's address, and
/// that it is not also logged at ERROR.
async fn assert_x25519_only_client_refused(
    server_addr: SocketAddr,
    client_certs: &Certs,
    logs: &Arc<StdMutex<Vec<u8>>>,
) {
    let (port, result) = quic_connect(server_addr, config_client_x25519_only(client_certs)).await;
    assert!(result.is_err(), "an X25519-only client must be refused");

    let needle = format!("TLS handshake from [::1]:{port} failed:");
    wait_until("refused handshake logged", SHUTDOWN_TIMEOUT, || async {
        captured(logs).contains(&needle)
    })
    .await;

    let output = captured(logs);
    let warnings: Vec<&str> = output
        .lines()
        .filter(|line| line.contains("WARN") && line.contains(&needle))
        .collect();
    assert_eq!(
        warnings.len(),
        1,
        "exactly one WARN line per refused connection, got: {output}"
    );
    assert!(
        warnings
            .iter()
            .all(|line| line.contains("NoKxGroupsInCommon")),
        "the WARN line must name the missing group, got: {warnings:?}"
    );
    assert!(
        !output.contains(&format!("Connection to [::1]:{port} failed")),
        "a refused handshake must not also be logged at ERROR, got: {output}"
    );
}

/// The ingest server accepts only X25519MLKEM768: a client that offers only
/// X25519 is refused, and the refusal is logged once at WARN.
#[tokio::test]
async fn refuses_x25519_only_client() {
    init_crypto();
    let (logs, _guard) = capture_logs();
    let db_dir = tempfile::tempdir().expect("create ingest temp dir");
    let db = Database::open(db_dir.path(), &DbOptions::default()).expect("open ingest test db");
    let mut server = spawn_server(db);

    assert_x25519_only_client_refused(server.local_addr, &load_test_client_certs(), &logs).await;

    server.shutdown().await;
}

/// A TLS reload rebuilds the ingest server configuration under the same
/// policy: an X25519-only client is still refused, and a default client
/// presenting the new material still connects.
#[tokio::test]
async fn refuses_x25519_only_client_after_reload() {
    init_crypto();
    let (logs, _guard) = capture_logs();
    let db_dir = tempfile::tempdir().expect("create ingest temp dir");
    let db = Database::open(db_dir.path(), &DbOptions::default()).expect("open ingest test db");
    let mut server = spawn_server(db);

    // Fresh material under a new CA, with the same names, so a client of the
    // old material could not connect to the reloaded server.
    let fixture = build_bootroot_chain_fixture(
        "001.giganto.node1.example.test",
        "001.giganto.node1.example.test",
    );
    let (server_certs, client_certs) = load_server_client_certs(
        &fixture,
        BundleOrder::IntermediateThenRoot,
        PeerPresentation::LeafOnly,
    );
    server
        .tls_sender
        .send(Arc::new(TlsMaterial {
            certs: Arc::new(server_certs),
            cert_pem: Vec::new(),
            key_pem: Vec::new(),
            ca_pem: Vec::new(),
            generation: 1,
        }))
        .expect("the ingest listener should be watching for reloads");
    // The old configuration refuses X25519 too, so probing before the reload
    // took effect would prove nothing.
    wait_until("server config reloaded", SHUTDOWN_TIMEOUT, || async {
        captured(&logs).contains("Ingest listener: server config reloaded")
    })
    .await;

    assert_x25519_only_client_refused(server.local_addr, &client_certs, &logs).await;

    let (_, accepted) =
        quic_connect(server.local_addr, config_client_for_tests(&client_certs)).await;
    let conn = accepted.expect("a default client of the new material should connect");
    conn.close(0_u32.into(), b"done");

    server.shutdown().await;
}

#[tokio::test]
async fn arp_collisions_preserve_frames_and_stream_sensor_isolation() {
    use crate::graphql::network::tests::arp_body;

    let harness = TestHarness::with_ack_transmission(1).await;
    let mut subscriptions = Vec::new();
    for target_sensor in [
        test_sensor_name(),
        "all".to_string(),
        "other-sensor".to_string(),
    ] {
        let (subscriber, subscription) =
            crate::comm::stream_channel::stream_channel("test".to_string());
        harness.server.stream_direct_channels.write().await.insert(
            StreamChannelKey::SemiSupervised {
                publisher_sensor: "arp-subscriber".to_string(),
                target_sensor,
                record_type: RequestStreamRecord::Arp,
            },
            subscriber,
        );
        subscriptions.push(subscription);
    }
    let timestamp = next_timestamp();
    let first = arp_body(timestamp);
    let mut second = first.clone();
    second.sender_mac = [0x11; 6];
    let first_bytes = bincode::serialize(&first).unwrap();
    let second_bytes = bincode::serialize(&second).unwrap();
    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::Arp)
        .await
        .unwrap();
    assert_eq!(
        send_batch_and_receive_ack(
            &mut send,
            &mut recv,
            &[
                (timestamp, first_bytes.clone()),
                (timestamp, second_bytes.clone()),
                (timestamp, first_bytes.clone()),
            ]
        )
        .await,
        timestamp
    );
    let expected = vec![(timestamp, first_bytes), (timestamp + 1, second_bytes)];
    assert_eq!(
        stored_timestamps_and_values(&harness.db.arp_store().unwrap()),
        expected
    );
    for (index, subscription) in subscriptions.iter_mut().enumerate() {
        if index == 2 {
            assert!(subscription.try_recv().is_err());
            continue;
        }
        for (time, bytes) in &expected {
            let frame = subscription.try_recv().unwrap();
            assert_eq!(
                decode_semi_supervised_frame(&frame),
                (*time, test_sensor_name(), bytes.clone())
            );
        }
        assert!(subscription.try_recv().is_err());
    }
    send.finish().unwrap();
    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn sensor_ingest_does_not_accept_host_state() {
    let harness = TestHarness::new().await;
    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::HostState)
        .await
        .unwrap();
    // A refused record header closes the response without acknowledging a batch.
    let response = tokio::time::timeout(std::time::Duration::from_secs(5), recv.read_to_end(1024))
        .await
        .expect("host state ingest refusal returned");
    assert!(response.map_or(true, |bytes| bytes.is_empty()));
    assert!(
        harness
            .db
            .endpoint_host_state_store()
            .unwrap()
            .iter_forward()
            .next()
            .is_none()
    );
    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn sensor_ingest_does_not_accept_new_endpoint_kinds() {
    let harness = TestHarness::new().await;
    for kind in [
        RawEventKind::SysmonServiceStateChange,
        RawEventKind::SysmonConfigChange,
        RawEventKind::SysmonError,
        RawEventKind::Amsi,
        RawEventKind::Etw,
        RawEventKind::EndpointVerdict,
        RawEventKind::MacosProcessExec,
        RawEventKind::MacosProcessExit,
        RawEventKind::MacosFile,
        RawEventKind::MacosNetwork,
        RawEventKind::MacosEvent,
    ] {
        let (mut send, mut recv) = harness.open_bi().await;
        send_record_header(&mut send, kind).await.unwrap();
        let response =
            tokio::time::timeout(std::time::Duration::from_secs(5), recv.read_to_end(1024))
                .await
                .expect("unsupported ingest refusal returned");
        assert!(response.map_or(true, |bytes| bytes.is_empty()), "{kind:?}");
    }
    assert!(
        harness
            .db
            .sysmon_service_state_change_store()
            .unwrap()
            .iter_forward()
            .next()
            .is_none()
    );
    assert!(
        harness
            .db
            .sysmon_config_change_store()
            .unwrap()
            .iter_forward()
            .next()
            .is_none()
    );
    assert!(
        harness
            .db
            .sysmon_error_store()
            .unwrap()
            .iter_forward()
            .next()
            .is_none()
    );
    assert!(
        harness
            .db
            .endpoint_amsi_store()
            .unwrap()
            .iter_forward()
            .next()
            .is_none()
    );
    assert!(
        harness
            .db
            .endpoint_etw_store()
            .unwrap()
            .iter_forward()
            .next()
            .is_none()
    );
    for cf in [
        "endpoint macos process exec",
        "endpoint macos process exit",
        "endpoint macos file",
        "endpoint macos network",
        "endpoint macos event",
    ] {
        assert!(harness.db.entries_for_test(cf).unwrap().is_empty(), "{cf}");
    }
    harness.shutdown(b"done").await;
}

/// Announcements replace the whole row before acknowledgement; records on
/// another stream of the connection keep working.
#[tokio::test]
async fn packet_source_announcements_are_stored_before_acknowledgement() {
    use giganto_client::ingest::packet_source::{
        PacketSourceAnnouncement, PacketSources, send_packet_source_announcement,
    };

    let harness = TestHarness::with_ack_transmission(1).await;
    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::Log)
        .await
        .unwrap();
    for sources in [
        PacketSources::Itself,
        PacketSources::Groups(vec![]),
        PacketSources::Groups(vec![vec!["other".to_string(); 1_000]; 100]),
    ] {
        let announcement = PacketSourceAnnouncement {
            sources,
            vlan_split_ports: vec!["0000:3b:00.0".to_string()],
        };
        with_timeout(
            "packet source announcement",
            SHUTDOWN_TIMEOUT,
            send_packet_source_announcement(&harness.client.conn, &announcement),
        )
        .await
        .expect("announcement must be stored");
        assert_eq!(
            harness.db.packet_sources(&test_sensor_name()).unwrap(),
            Some(announcement)
        );
        let timestamp = next_timestamp();
        let event = bincode::serialize(&Log {
            kind: "beside announcement".into(),
            log: vec![1],
        })
        .unwrap();
        assert_eq!(
            send_batch_and_receive_ack(&mut send, &mut recv, &[(timestamp, event)]).await,
            timestamp
        );
    }
    send.finish().unwrap();
    harness.shutdown(b"done").await;
}

#[test]
fn new_sysmon_state_events_filter_only_by_agent() {
    use super::implement::EventFilter;
    use crate::graphql::endpoint_header::fixtures::{
        sysmon_config_change, sysmon_error, sysmon_service_state_change,
    };

    let service = sysmon_service_state_change(None);
    let config = sysmon_config_change(None);
    let error = sysmon_error(None);
    let records: [(&dyn EventFilter, &str); 3] = [
        (&service, "sysmon service state change"),
        (&config, "sysmon config change"),
        (&error, "sysmon error"),
    ];
    for (record, protocol) in records {
        assert_eq!(record.data_type(), protocol);
        assert_eq!(record.agent_id().as_deref(), Some("agent_id"));
        assert_eq!(record.orig_addr(), None);
        assert_eq!(record.resp_addr(), None);
        assert_eq!(record.orig_port(), None);
        assert_eq!(record.resp_port(), None);
        assert_eq!(record.log_level(), None);
        assert_eq!(record.log_contents(), None);
    }
}

#[tokio::test]
async fn tcp_syn_collisions_preserve_frames_and_stream_sensor_isolation() {
    use crate::graphql::network::tests::tcp_syn_body;

    let harness = TestHarness::with_ack_transmission(1).await;
    let mut subscriptions = Vec::new();
    for target_sensor in [
        test_sensor_name(),
        "all".to_string(),
        "other-sensor".to_string(),
    ] {
        let (subscriber, subscription) =
            crate::comm::stream_channel::stream_channel("test".to_string());
        harness.server.stream_direct_channels.write().await.insert(
            StreamChannelKey::SemiSupervised {
                publisher_sensor: "tcp_syn-subscriber".to_string(),
                target_sensor,
                record_type: RequestStreamRecord::TcpSyn,
            },
            subscriber,
        );
        subscriptions.push(subscription);
    }
    let timestamp = next_timestamp();
    let first = tcp_syn_body(timestamp);
    let mut second = first.clone();
    second.eth_src_mac = Some([0x11; 6]);
    let first_bytes = bincode::serialize(&first).unwrap();
    let second_bytes = bincode::serialize(&second).unwrap();
    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::TcpSyn)
        .await
        .unwrap();
    assert_eq!(
        send_batch_and_receive_ack(
            &mut send,
            &mut recv,
            &[
                (timestamp, first_bytes.clone()),
                (timestamp, second_bytes.clone()),
                (timestamp, first_bytes.clone()),
            ]
        )
        .await,
        timestamp
    );
    let expected = vec![(timestamp, first_bytes), (timestamp + 1, second_bytes)];
    assert_eq!(
        stored_timestamps_and_values(&harness.db.tcp_syn_store().unwrap()),
        expected
    );
    for (index, subscription) in subscriptions.iter_mut().enumerate() {
        if index == 2 {
            assert!(subscription.try_recv().is_err());
            continue;
        }
        for (time, bytes) in &expected {
            let frame = subscription.try_recv().unwrap();
            assert_eq!(
                decode_semi_supervised_frame(&frame),
                (*time, test_sensor_name(), bytes.clone())
            );
        }
        assert!(subscription.try_recv().is_err());
    }
    send.finish().unwrap();
    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn dhcpv6_collisions_preserve_frames_and_stream_sensor_isolation() {
    use crate::graphql::network::tests::dhcpv6_body;

    let harness = TestHarness::with_ack_transmission(1).await;
    let mut subscriptions = Vec::new();
    for target_sensor in [
        test_sensor_name(),
        "all".to_string(),
        "other-sensor".to_string(),
    ] {
        let (subscriber, subscription) =
            crate::comm::stream_channel::stream_channel("test".to_string());
        harness.server.stream_direct_channels.write().await.insert(
            StreamChannelKey::SemiSupervised {
                publisher_sensor: "dhcpv6-subscriber".to_string(),
                target_sensor,
                record_type: RequestStreamRecord::Dhcpv6,
            },
            subscriber,
        );
        subscriptions.push(subscription);
    }
    let timestamp = next_timestamp();
    let first = dhcpv6_body(timestamp);
    let mut second = first.clone();
    second.eth_src_mac = Some([0x11; 6]);
    let first_bytes = bincode::serialize(&first).unwrap();
    let second_bytes = bincode::serialize(&second).unwrap();
    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::Dhcpv6)
        .await
        .unwrap();
    assert_eq!(
        send_batch_and_receive_ack(
            &mut send,
            &mut recv,
            &[
                (timestamp, first_bytes.clone()),
                (timestamp, second_bytes.clone()),
                (timestamp, first_bytes.clone()),
            ]
        )
        .await,
        timestamp
    );
    let expected = vec![(timestamp, first_bytes), (timestamp + 1, second_bytes)];
    assert_eq!(
        stored_timestamps_and_values(&harness.db.dhcpv6_store().unwrap()),
        expected
    );
    for (index, subscription) in subscriptions.iter_mut().enumerate() {
        if index == 2 {
            assert!(subscription.try_recv().is_err());
            continue;
        }
        for (time, bytes) in &expected {
            let frame = subscription.try_recv().unwrap();
            assert_eq!(
                decode_semi_supervised_frame(&frame),
                (*time, test_sensor_name(), bytes.clone())
            );
        }
        assert!(subscription.try_recv().is_err());
    }
    send.finish().unwrap();
    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn mdns_collisions_preserve_frames_and_stream_sensor_isolation() {
    use crate::graphql::network::tests::mdns_body;

    let harness = TestHarness::with_ack_transmission(1).await;
    let mut subscriptions = Vec::new();
    for target_sensor in [
        test_sensor_name(),
        "all".to_string(),
        "other-sensor".to_string(),
    ] {
        let (subscriber, subscription) =
            crate::comm::stream_channel::stream_channel("test".to_string());
        harness.server.stream_direct_channels.write().await.insert(
            StreamChannelKey::SemiSupervised {
                publisher_sensor: "mdns-subscriber".to_string(),
                target_sensor,
                record_type: RequestStreamRecord::Mdns,
            },
            subscriber,
        );
        subscriptions.push(subscription);
    }
    let timestamp = next_timestamp();
    let first = mdns_body(timestamp);
    let mut second = first.clone();
    second.eth_src_mac = Some([0x11; 6]);
    let mut third = first.clone();
    third.eth_src_mac = Some([0x22; 6]);
    let first_bytes = bincode::serialize(&first).unwrap();
    let second_bytes = bincode::serialize(&second).unwrap();
    let third_bytes = bincode::serialize(&third).unwrap();
    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::Mdns)
        .await
        .unwrap();
    assert_eq!(
        send_batch_and_receive_ack(
            &mut send,
            &mut recv,
            &[
                (timestamp, first_bytes.clone()),
                (timestamp, second_bytes.clone()),
                (timestamp, third_bytes.clone()),
                (timestamp, second_bytes.clone()),
                (timestamp, third_bytes.clone()),
                (timestamp, first_bytes.clone()),
            ]
        )
        .await,
        timestamp
    );
    let expected = vec![
        (timestamp, first_bytes),
        (timestamp + 1, second_bytes),
        (timestamp + 2, third_bytes),
    ];
    assert_eq!(
        stored_timestamps_and_values(&harness.db.mdns_store().unwrap()),
        expected
    );
    for (index, subscription) in subscriptions.iter_mut().enumerate() {
        if index == 2 {
            assert!(subscription.try_recv().is_err());
            continue;
        }
        for (time, bytes) in &expected {
            let frame = subscription.try_recv().unwrap();
            assert_eq!(
                decode_semi_supervised_frame(&frame),
                (*time, test_sensor_name(), bytes.clone())
            );
        }
        assert!(subscription.try_recv().is_err());
    }
    send.finish().unwrap();
    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn nbns_collisions_preserve_frames_and_stream_sensor_isolation() {
    use crate::graphql::network::tests::nbns_body;

    let harness = TestHarness::with_ack_transmission(1).await;
    let mut subscriptions = Vec::new();
    for target_sensor in [
        test_sensor_name(),
        "all".to_string(),
        "other-sensor".to_string(),
    ] {
        let (subscriber, subscription) =
            crate::comm::stream_channel::stream_channel("test".to_string());
        harness.server.stream_direct_channels.write().await.insert(
            StreamChannelKey::SemiSupervised {
                publisher_sensor: "nbns-subscriber".to_string(),
                target_sensor,
                record_type: RequestStreamRecord::Nbns,
            },
            subscriber,
        );
        subscriptions.push(subscription);
    }
    let timestamp = next_timestamp();
    let first = nbns_body(timestamp);
    let mut second = first.clone();
    second.eth_src_mac = Some([0x11; 6]);
    let mut third = first.clone();
    third.eth_src_mac = Some([0x22; 6]);
    let first_bytes = bincode::serialize(&first).unwrap();
    let second_bytes = bincode::serialize(&second).unwrap();
    let third_bytes = bincode::serialize(&third).unwrap();
    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::Nbns)
        .await
        .unwrap();
    assert_eq!(
        send_batch_and_receive_ack(
            &mut send,
            &mut recv,
            &[
                (timestamp, first_bytes.clone()),
                (timestamp, second_bytes.clone()),
                (timestamp, third_bytes.clone()),
                (timestamp, second_bytes.clone()),
                (timestamp, third_bytes.clone()),
                (timestamp, first_bytes.clone()),
            ]
        )
        .await,
        timestamp
    );
    let expected = vec![
        (timestamp, first_bytes),
        (timestamp + 1, second_bytes),
        (timestamp + 2, third_bytes),
    ];
    assert_eq!(
        stored_timestamps_and_values(&harness.db.nbns_store().unwrap()),
        expected
    );
    for (index, subscription) in subscriptions.iter_mut().enumerate() {
        if index == 2 {
            assert!(subscription.try_recv().is_err());
            continue;
        }
        for (time, bytes) in &expected {
            let frame = subscription.try_recv().unwrap();
            assert_eq!(
                decode_semi_supervised_frame(&frame),
                (*time, test_sensor_name(), bytes.clone())
            );
        }
        assert!(subscription.try_recv().is_err());
    }
    send.finish().unwrap();
    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn ssdp_collisions_preserve_frames_and_stream_sensor_isolation() {
    use crate::graphql::network::tests::ssdp_body;

    let harness = TestHarness::with_ack_transmission(1).await;
    let mut subscriptions = Vec::new();
    for target_sensor in [
        test_sensor_name(),
        "all".to_string(),
        "other-sensor".to_string(),
    ] {
        let (subscriber, subscription) =
            crate::comm::stream_channel::stream_channel("test".to_string());
        harness.server.stream_direct_channels.write().await.insert(
            StreamChannelKey::SemiSupervised {
                publisher_sensor: "ssdp-subscriber".to_string(),
                target_sensor,
                record_type: RequestStreamRecord::Ssdp,
            },
            subscriber,
        );
        subscriptions.push(subscription);
    }
    let timestamp = next_timestamp();
    let first = ssdp_body(timestamp);
    let mut second = first.clone();
    second.eth_src_mac = Some([0x11; 6]);
    let mut third = first.clone();
    third.eth_src_mac = Some([0x22; 6]);
    let first_bytes = bincode::serialize(&first).unwrap();
    let second_bytes = bincode::serialize(&second).unwrap();
    let third_bytes = bincode::serialize(&third).unwrap();
    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::Ssdp)
        .await
        .unwrap();
    assert_eq!(
        send_batch_and_receive_ack(
            &mut send,
            &mut recv,
            &[
                (timestamp, first_bytes.clone()),
                (timestamp, second_bytes.clone()),
                (timestamp, third_bytes.clone()),
                (timestamp, second_bytes.clone()),
                (timestamp, third_bytes.clone()),
                (timestamp, first_bytes.clone()),
            ]
        )
        .await,
        timestamp
    );
    let expected = vec![
        (timestamp, first_bytes),
        (timestamp + 1, second_bytes),
        (timestamp + 2, third_bytes),
    ];
    assert_eq!(
        stored_timestamps_and_values(&harness.db.ssdp_store().unwrap()),
        expected
    );
    for (index, subscription) in subscriptions.iter_mut().enumerate() {
        if index == 2 {
            assert!(subscription.try_recv().is_err());
            continue;
        }
        for (time, bytes) in &expected {
            let frame = subscription.try_recv().unwrap();
            assert_eq!(
                decode_semi_supervised_frame(&frame),
                (*time, test_sensor_name(), bytes.clone())
            );
        }
        assert!(subscription.try_recv().is_err());
    }
    send.finish().unwrap();
    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn ndp_collisions_preserve_frames_and_stream_sensor_isolation() {
    use crate::graphql::network::tests::ndp::ndp_body;

    let harness = TestHarness::with_ack_transmission(1).await;
    let mut subscriptions = Vec::new();
    for target_sensor in [
        test_sensor_name(),
        "all".to_string(),
        "other-sensor".to_string(),
    ] {
        let (subscriber, subscription) =
            crate::comm::stream_channel::stream_channel("test".to_string());
        harness.server.stream_direct_channels.write().await.insert(
            StreamChannelKey::SemiSupervised {
                publisher_sensor: "ndp-subscriber".to_string(),
                target_sensor,
                record_type: RequestStreamRecord::Ndp,
            },
            subscriber,
        );
        subscriptions.push(subscription);
    }
    let timestamp = next_timestamp();
    let first = ndp_body(timestamp);
    let mut second = first.clone();
    second.eth_src_mac = Some([0x11; 6]);
    let mut third = first.clone();
    third.eth_src_mac = Some([0x22; 6]);
    let first_bytes = bincode::serialize(&first).unwrap();
    let second_bytes = bincode::serialize(&second).unwrap();
    let third_bytes = bincode::serialize(&third).unwrap();
    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::Ndp)
        .await
        .unwrap();
    assert_eq!(
        send_batch_and_receive_ack(
            &mut send,
            &mut recv,
            &[
                (timestamp, first_bytes.clone()),
                (timestamp, second_bytes.clone()),
                (timestamp, third_bytes.clone()),
                (timestamp, second_bytes.clone()),
                (timestamp, third_bytes.clone()),
                (timestamp, first_bytes.clone()),
            ]
        )
        .await,
        timestamp
    );
    let expected = vec![
        (timestamp, first_bytes),
        (timestamp + 1, second_bytes),
        (timestamp + 2, third_bytes),
    ];
    assert_eq!(
        stored_timestamps_and_values(&harness.db.ndp_store().unwrap()),
        expected
    );
    for (index, subscription) in subscriptions.iter_mut().enumerate() {
        if index == 2 {
            assert!(subscription.try_recv().is_err());
            continue;
        }
        for (time, bytes) in &expected {
            let frame = subscription.try_recv().unwrap();
            assert_eq!(
                decode_semi_supervised_frame(&frame),
                (*time, test_sensor_name(), bytes.clone())
            );
        }
        assert!(subscription.try_recv().is_err());
    }
    send.finish().unwrap();
    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn llmnr_collisions_preserve_frames_and_stream_sensor_isolation() {
    use crate::graphql::network::tests::llmnr_body;

    let harness = TestHarness::with_ack_transmission(1).await;
    let mut subscriptions = Vec::new();
    for target_sensor in [
        test_sensor_name(),
        "all".to_string(),
        "other-sensor".to_string(),
    ] {
        let (subscriber, subscription) =
            crate::comm::stream_channel::stream_channel("test".to_string());
        harness.server.stream_direct_channels.write().await.insert(
            StreamChannelKey::SemiSupervised {
                publisher_sensor: "llmnr-subscriber".to_string(),
                target_sensor,
                record_type: RequestStreamRecord::Llmnr,
            },
            subscriber,
        );
        subscriptions.push(subscription);
    }
    let timestamp = next_timestamp();
    let first = llmnr_body(timestamp);
    let mut second = first.clone();
    second.eth_src_mac = Some([0x11; 6]);
    let mut third = first.clone();
    third.eth_src_mac = Some([0x22; 6]);
    let first_bytes = bincode::serialize(&first).unwrap();
    let second_bytes = bincode::serialize(&second).unwrap();
    let third_bytes = bincode::serialize(&third).unwrap();
    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::Llmnr)
        .await
        .unwrap();
    assert_eq!(
        send_batch_and_receive_ack(
            &mut send,
            &mut recv,
            &[
                (timestamp, first_bytes.clone()),
                (timestamp, second_bytes.clone()),
                (timestamp, third_bytes.clone()),
                (timestamp, second_bytes.clone()),
                (timestamp, third_bytes.clone()),
                (timestamp, first_bytes.clone()),
            ]
        )
        .await,
        timestamp
    );
    let expected = vec![
        (timestamp, first_bytes),
        (timestamp + 1, second_bytes),
        (timestamp + 2, third_bytes),
    ];
    assert_eq!(
        stored_timestamps_and_values(&harness.db.llmnr_store().unwrap()),
        expected
    );
    for (index, subscription) in subscriptions.iter_mut().enumerate() {
        if index == 2 {
            assert!(subscription.try_recv().is_err());
            continue;
        }
        for (time, bytes) in &expected {
            let frame = subscription.try_recv().unwrap();
            assert_eq!(
                decode_semi_supervised_frame(&frame),
                (*time, test_sensor_name(), bytes.clone())
            );
        }
        assert!(subscription.try_recv().is_err());
    }
    send.finish().unwrap();
    harness.shutdown(b"done").await;
}

/// Run explicitly with `--ignored --nocapture` on the same host before and
/// after changing realtime queueing. Times storage and notification together.
#[tokio::test]
#[ignore = "manual store-and-notify throughput measurement"]
async fn network_store_rate_with_one_subscriber() {
    const RECORDS: i64 = 100_000;
    let directory = tempfile::tempdir().unwrap();
    let db = Database::open(directory.path(), &DbOptions::default()).unwrap();
    let store = db.http_store().unwrap();
    let sensor = "rate-sensor";
    let network_key = super::NetworkKey::new(sensor, RequestStreamRecord::Http);
    let raw = http_event("/throughput");
    let (sender, mut receiver) =
        crate::comm::stream_channel::stream_channel("rate-subscriber".to_string());
    let channels = std::collections::HashMap::from([(
        StreamChannelKey::SemiSupervised {
            publisher_sensor: "rate-subscriber".to_string(),
            target_sensor: sensor.to_string(),
            record_type: RequestStreamRecord::Http,
        },
        sender,
    )]);
    for round in 0..5 {
        let started = std::time::Instant::now();
        for sequence in 0..RECORDS {
            let timestamp = round * RECORDS + sequence;
            let key = StorageKey::builder()
                .start_key(sensor)
                .end_key(timestamp)
                .build()
                .key();
            let (_, notified) = super::store_and_notify(
                &store,
                &key,
                &raw,
                timestamp,
                true,
                Some((&network_key, &channels)),
                sensor,
            )
            .await
            .unwrap();
            notified.unwrap();
            receiver.try_recv().unwrap();
        }
        eprintln!(
            "store-and-notify round {round}: {:.0} records/s ({RECORDS} records in {:?})",
            f64::from(i32::try_from(RECORDS).unwrap()) / started.elapsed().as_secs_f64(),
            started.elapsed()
        );
    }
}

#[tokio::test]
async fn closed_subscribers_before_a_reader_do_not_interrupt_storage_or_acknowledgements() {
    use crate::comm::stream_channel::{ConnectionQueue, stream_channel};

    let harness = TestHarness::with_ack_transmission(1).await;
    let (closed, receiver) = stream_channel("closed".to_string());
    drop(receiver);
    let queues = ConnectionQueue::with_limits("slow".to_string(), None, 64, 128, 64);
    let (slow, _receiver) = queues.channel("slow".to_string(), true);
    slow.send(Vec::new()).unwrap();
    assert!(slow.send(Vec::new()).is_err());
    let (reader, mut subscription) = stream_channel("reader".to_string());
    let mut channels = std::collections::HashMap::new();
    for id in ["a", "b", "c"] {
        channels.insert(
            StreamChannelKey::TimeSeriesGenerator {
                id: id.to_string(),
                target_sensor: test_sensor_name(),
                record_type: RequestStreamRecord::Http,
            },
            reader.clone(),
        );
    }
    // Replacing values keeps the iteration order: the healthy reader is
    // deliberately after both an ordinary closed channel and a slow one.
    let keys: Vec<_> = channels.keys().cloned().collect();
    let mut ordered_keys = keys.into_iter();
    channels.insert(ordered_keys.next().unwrap(), closed);
    channels.insert(ordered_keys.next().unwrap(), slow);
    *harness.server.stream_direct_channels.write().await = channels;

    let (mut send, mut recv) = harness.open_bi().await;
    send_record_header(&mut send, RawEventKind::Http)
        .await
        .unwrap();
    let start = next_timestamp();
    let records: Vec<_> = (0..10)
        .map(|offset| (start + offset, http_event("/kept")))
        .collect();
    for record in &records {
        let ack =
            send_batch_and_receive_ack(&mut send, &mut recv, std::slice::from_ref(record)).await;
        assert_eq!(ack, record.0);
    }
    assert_eq!(drain_forwarded(&mut subscription), records);
    let stored = stored_timestamps_and_values(&harness.db.http_store().unwrap());
    assert_eq!(stored, records);
    send.finish().unwrap();
    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn announcements_wait_for_connection_registration_during_deletion() {
    use giganto_client::{
        ingest::packet_source::{
            PACKET_SOURCE_ANNOUNCEMENT_CODE, PacketSourceAnnouncement, PacketSources,
        },
        publish::recv_ack_response,
    };

    init_crypto();
    for cancel in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let sensor = test_sensor_name();
        let original = PacketSourceAnnouncement {
            sources: PacketSources::Itself,
            vlan_split_ports: vec![],
        };
        db.store_packet_sources(&sensor, &original).unwrap();
        let bound = server(SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 0))
            .bind()
            .unwrap();
        let addr = bound.local_addr();
        let endpoint = bound.endpoint;
        let (sender, mut updates) = mpsc::channel(1);
        let tracker = TaskTracker::new();
        let token = tracker.root_token().clone();
        let connection = tokio::spawn({
            let endpoint = endpoint.clone();
            let db = db.clone();
            let tracker = tracker.clone();
            let token = token.clone();
            async move {
                let incoming = endpoint.accept().await.unwrap();
                super::handle_connection(
                    incoming,
                    db,
                    new_pcap_sensors(),
                    sender,
                    new_stream_direct_channels(),
                    tracker,
                    token,
                    1,
                )
                .await
            }
        });
        let client = TestClient::new(addr).await;
        let update = updates.recv().await.unwrap();
        assert!(matches!(update.2, super::ConnState::Connected(_)));
        let replacement = PacketSourceAnnouncement {
            sources: PacketSources::Groups(vec![vec!["storing".into()]]),
            vlan_split_ports: vec!["new port".into()],
        };
        let (mut send, mut recv) = client.conn.open_bi().await.unwrap();
        send_bytes(&mut send, &PACKET_SOURCE_ANNOUNCEMENT_CODE.to_le_bytes())
            .await
            .unwrap();
        send_raw(&mut send, &bincode::serialize(&replacement).unwrap())
            .await
            .unwrap();
        send.finish().unwrap();
        assert_eq!(tracker.pending_count(), 0, "streams wait for registration");
        // Settlement still sees an unconnected sensor at this point. Once
        // registration finishes, its new announcement must survive cleanup.
        db.delete_packet_sources(&sensor).unwrap();
        if cancel {
            token.cancel();
        } else {
            super::apply_sensor_update(
                update,
                &mut std::collections::HashMap::new(),
                &db.sensors_store().unwrap(),
                &new_pcap_sensors(),
                &new_ingest_sensors(&db),
                &new_runtime_ingest_sensors(),
                None,
            )
            .await;
            with_timeout(
                "announcement after registration",
                SHUTDOWN_TIMEOUT,
                recv_ack_response(&mut recv),
            )
            .await
            .unwrap();
            assert_eq!(db.packet_sources(&sensor).unwrap(), Some(replacement));
        }
        client.conn.close(0_u32.into(), b"done");
        with_timeout(
            "connection registration cleanup",
            SHUTDOWN_TIMEOUT,
            connection,
        )
        .await
        .unwrap()
        .unwrap();
        tracker.cancel_and_drain(SHUTDOWN_TIMEOUT).await.unwrap();
        endpoint.close(0_u32.into(), b"done");
        endpoint.wait_idle().await;
        if cancel {
            assert_eq!(db.packet_sources(&sensor).unwrap(), None);
        }
    }
}

#[tokio::test]
async fn an_undecodable_packet_source_announcement_is_refused_without_replacing_the_row() {
    use giganto_client::ingest::packet_source::{
        PACKET_SOURCE_ANNOUNCEMENT_CODE, PacketSourceAnnouncement, PacketSources,
        send_packet_source_announcement,
    };
    let harness = TestHarness::new().await;
    let announcement = PacketSourceAnnouncement {
        sources: PacketSources::Itself,
        vlan_split_ports: vec!["port".into()],
    };
    send_packet_source_announcement(&harness.client.conn, &announcement)
        .await
        .unwrap();
    let (mut send, mut recv) = harness.open_bi().await;
    send.write_all(&PACKET_SOURCE_ANNOUNCEMENT_CODE.to_le_bytes())
        .await
        .unwrap();
    send_raw(&mut send, &[255; 4]).await.unwrap();
    send.finish().unwrap();
    assert!(
        giganto_client::publish::recv_ack_response(&mut recv)
            .await
            .is_err()
    );
    assert_eq!(
        harness.db.packet_sources(&test_sensor_name()).unwrap(),
        Some(announcement)
    );
    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn a_stopped_announcement_response_reports_the_sensor_after_storing() {
    use giganto_client::ingest::packet_source::{PacketSourceAnnouncement, PacketSources};

    let dir = tempfile::tempdir().unwrap();
    let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
    let handler = spawn_direct_request_handler(db.clone(), 1024).await;
    let (mut send, mut recv) = handler.client_conn.open_bi().await.unwrap();
    let announcement = PacketSourceAnnouncement {
        sources: PacketSources::Itself,
        vlan_split_ports: vec![],
    };
    send_raw(&mut send, &bincode::serialize(&announcement).unwrap())
        .await
        .unwrap();
    let (server_send, server_recv) = handler.server_conn.accept_bi().await.unwrap();
    recv.stop(0_u32.into()).unwrap();
    assert_eq!(server_send.stopped().await.unwrap(), Some(0_u32.into()));
    let sensor = test_sensor_name();
    let error = super::store_packet_source_announcement(
        server_send,
        server_recv,
        &db,
        &sensor,
        &CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains(&format!("answering packet source announcement of {sensor}"))
    );
    assert_eq!(db.packet_sources(&sensor).unwrap(), Some(announcement));
    handler.token.cancel();
    with_timeout("direct handler shutdown", SHUTDOWN_TIMEOUT, handler.handle)
        .await
        .unwrap()
        .unwrap();
    handler.client_conn.close(0_u32.into(), b"done");
}

#[tokio::test]
async fn a_packet_source_worker_panic_is_reported_without_replacing_the_announcement() {
    use giganto_client::ingest::packet_source::{
        AnnouncementError, PacketSourceAnnouncement, PacketSources, send_packet_source_announcement,
    };

    let harness = TestHarness::new().await;
    let previous = PacketSourceAnnouncement {
        sources: PacketSources::Itself,
        vlan_split_ports: vec!["port".into()],
    };
    send_packet_source_announcement(&harness.client.conn, &previous)
        .await
        .unwrap();
    harness.db.panic_packet_source_writes(true);
    let replacement = PacketSourceAnnouncement {
        sources: PacketSources::Groups(vec![]),
        vlan_split_ports: vec![],
    };
    let error = send_packet_source_announcement(&harness.client.conn, &replacement)
        .await
        .unwrap_err();
    let AnnouncementError::Refused(message) = error else {
        panic!("worker panic must be returned as a refusal: {error}");
    };
    assert!(message.contains(&format!(
        "joining packet source write for {}",
        test_sensor_name()
    )));
    assert_eq!(
        harness.db.packet_sources(&test_sensor_name()).unwrap(),
        Some(previous)
    );
    harness.db.panic_packet_source_writes(false);
    send_packet_source_announcement(&harness.client.conn, &replacement)
        .await
        .unwrap();
    assert_eq!(
        harness.db.packet_sources(&test_sensor_name()).unwrap(),
        Some(replacement)
    );
    harness.shutdown(b"done").await;
}

#[tokio::test]
async fn cancelling_an_incomplete_packet_source_announcement_does_not_acknowledge_or_store_it() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
    let handler = spawn_direct_request_handler(db.clone(), 1024).await;
    let (mut send, mut recv) = handler.client_conn.open_bi().await.unwrap();
    // Announce a body without supplying it, so reading the announcement is pending.
    send.write_all(&100_u32.to_le_bytes()).await.unwrap();
    let (server_send, server_recv) = handler.server_conn.accept_bi().await.unwrap();
    let token = CancellationToken::new();
    token.cancel();
    super::store_packet_source_announcement(
        server_send,
        server_recv,
        &db,
        &test_sensor_name(),
        &token,
    )
    .await
    .unwrap();
    assert!(
        with_timeout(
            "cancelled announcement response",
            SHUTDOWN_TIMEOUT,
            giganto_client::publish::recv_ack_response(&mut recv),
        )
        .await
        .is_err()
    );
    assert_eq!(db.packet_sources(&test_sensor_name()).unwrap(), None);
    handler.token.cancel();
    with_timeout("direct handler shutdown", SHUTDOWN_TIMEOUT, handler.handle)
        .await
        .unwrap()
        .unwrap();
    handler.client_conn.close(0_u32.into(), b"done");
}

#[tokio::test]
async fn a_packet_source_store_failure_is_an_error_and_keeps_the_previous_announcement() {
    use giganto_client::ingest::packet_source::{
        AnnouncementError, PacketSourceAnnouncement, PacketSources, send_packet_source_announcement,
    };
    let harness = TestHarness::new().await;
    let previous = PacketSourceAnnouncement {
        sources: PacketSources::Itself,
        vlan_split_ports: vec!["port".into()],
    };
    send_packet_source_announcement(&harness.client.conn, &previous)
        .await
        .unwrap();
    harness.db.fail_packet_source_writes(true);
    let replacement = PacketSourceAnnouncement {
        sources: PacketSources::Groups(vec![]),
        vlan_split_ports: vec![],
    };
    let error = send_packet_source_announcement(&harness.client.conn, &replacement)
        .await
        .unwrap_err();
    assert!(matches!(error, AnnouncementError::Refused(_)));
    assert_eq!(
        harness.db.packet_sources(&test_sensor_name()).unwrap(),
        Some(previous)
    );
    harness.db.fail_packet_source_writes(false);
    send_packet_source_announcement(&harness.client.conn, &replacement)
        .await
        .unwrap();
    assert_eq!(
        harness.db.packet_sources(&test_sensor_name()).unwrap(),
        Some(replacement)
    );
    harness.shutdown(b"done").await;
}
