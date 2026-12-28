//! PCAP extraction requests that cross nodes, with the production request
//! handling on the receiving side.

use super::*;

const OWN_SENSOR: &str = "pcap relay own sensor";
const PEER_SENSOR: &str = "pcap relay peer sensor";
const ORPHAN_SENSOR: &str = "pcap relay orphan sensor";
const TIMEOUT: StdDuration = StdDuration::from_secs(10);
/// What the log says of a filter a peer sent for a sensor that is not here.
const NOT_RELAYED: &str = "no node took the request";

/// The two ways a client sends a PCAP extraction request.
#[derive(Clone, Copy, Debug)]
enum RequestForm {
    /// `StreamRequestPayload::PcapExtraction` on the control stream.
    Stream,
    /// `MessageCode::Pcap` on a stream of its own.
    Message,
}

const REQUEST_FORMS: [RequestForm; 2] = [RequestForm::Stream, RequestForm::Message];

#[tokio::test(start_paused = true)]
async fn a_large_batch_limits_active_filters_and_starts_each_deadline_with_its_turn() {
    use std::{cell::RefCell, rc::Rc};

    let started = Rc::new(RefCell::new(Vec::new()));
    let completed = Rc::new(RefCell::new(Vec::new()));
    let release = tokio::sync::Notify::new();
    let epoch = tokio::time::Instant::now();
    let batch = super::super::pcap::for_each_filter(
        (0..65)
            .map(|index| build_filter_for_sensor(PEER_SENSOR, index, index + 1))
            .collect(),
        |filter| {
            let started = Rc::clone(&started);
            let completed = Rc::clone(&completed);
            let release = &release;
            async move {
                started
                    .borrow_mut()
                    .push((filter.start_time, epoch.elapsed()));
                assert!(started.borrow().len() - completed.borrow().len() <= 32);
                let answer = async {
                    if filter.start_time == 1 {
                        release.notified().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                };
                let _ = tokio::time::timeout(TIMEOUT, answer).await;
                completed.borrow_mut().push(filter.start_time);
            }
        },
    );
    tokio::pin!(batch);
    assert!(futures_util::poll!(&mut batch).is_pending());
    assert_eq!(started.borrow().len(), 32);
    tokio::time::advance(StdDuration::from_secs(2)).await;
    release.notify_one();
    assert!(futures_util::poll!(&mut batch).is_pending());
    assert_eq!(
        started.borrow().last(),
        Some(&(32, StdDuration::from_secs(2)))
    );
    assert_eq!(*completed.borrow(), [1]);

    tokio::time::advance(StdDuration::from_secs(8)).await;
    assert!(futures_util::poll!(&mut batch).is_pending());
    assert_eq!(completed.borrow().len(), 32);
    assert!(
        !completed.borrow().contains(&32),
        "a queued filter gets its own ten seconds"
    );
    assert_eq!(started.borrow().len(), 64);
    tokio::time::advance(StdDuration::from_secs(2)).await;
    assert!(futures_util::poll!(&mut batch).is_pending());
    assert_eq!(
        started.borrow().last(),
        Some(&(64, StdDuration::from_secs(12)))
    );
    tokio::time::advance(StdDuration::from_secs(8)).await;
    assert!(futures_util::poll!(&mut batch).is_pending());
    assert_eq!(completed.borrow().len(), 64);
    tokio::time::advance(StdDuration::from_secs(2)).await;
    assert!(futures_util::poll!(&mut batch).is_ready());
    assert_eq!(completed.borrow().len(), 65);
}

impl RequestForm {
    /// Sends `filters` in this form and waits for the acknowledgement.
    async fn send(self, client: &mut TestClient, filters: Vec<PcapFilter>) {
        self.send_result(client, filters).await.unwrap();
    }

    async fn send_result(
        self,
        client: &mut TestClient,
        filters: Vec<PcapFilter>,
    ) -> Result<(), PublishError> {
        let acknowledged = match self {
            Self::Stream => {
                let request = StreamRequestPayload::PcapExtraction { filter: filters };
                send_stream_request(&mut client.send, request)
                    .await
                    .expect("send a pcap extraction stream request");
                tokio::time::timeout(TIMEOUT, recv_ack_response(&mut client.recv)).await
            }
            Self::Message => {
                let (mut send, mut recv) = client.conn.open_bi().await.expect("open a stream");
                send_range_data_request(&mut send, MessageCode::Pcap, filters)
                    .await
                    .expect("send a pcap request");
                tokio::time::timeout(TIMEOUT, recv_ack_response(&mut recv)).await
            }
        };
        acknowledged.unwrap_or_else(|_| panic!("{self:?} request was not answered"))
    }
}

/// A production publish server and the peer state it routes by.
struct Node {
    config: &'static NodeConfig,
    addr: SocketAddr,
    peers: Peers,
    peer_idents: PeerIdents,
    handle: ServerHandle,
    db: Database,
    _temp_dir: TempDir,
}

impl Node {
    fn start(config: &'static NodeConfig, ip: IpAddr, pcap_sensors: PcapSensors) -> Self {
        init_crypto();
        let temp_dir = tempfile::tempdir().expect("create a node's temp dir");
        let db =
            Database::open(temp_dir.path(), &DbOptions::default()).expect("open a node's database");
        let (peers, peer_idents) = new_peers_data(None);
        let (addr, handle) = spawn_server(
            SocketAddr::new(ip, 0),
            db.clone(),
            pcap_sensors,
            new_stream_direct_channels(),
            build_ingest_sensors_from_list(&[]),
            peers.clone(),
            peer_idents.clone(),
            &config.build_certs(),
        );
        Self {
            config,
            addr,
            peers,
            peer_idents,
            handle,
            db,
            _temp_dir: temp_dir,
        }
    }

    /// Records the node of `config` at `addr` as a peer in charge of `sensor`.
    async fn hold_in_charge(&self, config: &NodeConfig, addr: SocketAddr, sensor: &str) {
        self.peers.write().await.insert(
            addr.ip().to_string(),
            PeerInfo {
                ingest_sensors: HashSet::from([sensor.to_string()]),
                graphql_port: None,
                publish_port: Some(addr.port()),
            },
        );
        self.peer_idents
            .write()
            .await
            .insert(config.peer_identity_with_addr(peer_service_addr(addr)));
    }

    /// Connects a client presenting the certificate of `identity`.
    async fn connect_as(&self, identity: TestNode) -> TestClient {
        let certs = bootroot_cluster_certs(identity);
        tokio::time::timeout(
            TIMEOUT,
            TestClient::with_certs(self.addr, self.config.server_name(), &certs),
        )
        .await
        .expect("client connect timeout")
    }

    async fn shutdown(self) {
        self.handle.shutdown().await;
    }
}

/// Starts two nodes of which the first holds the second to be in charge of
/// `PEER_SENSOR`. Their addresses differ, as `peers` is keyed by IP address.
async fn start_two_nodes(first: PcapSensors, second: PcapSensors) -> (Node, Node) {
    let first = Node::start(&NODE1, Ipv6Addr::LOCALHOST.into(), first);
    let second = Node::start(&NODE2, Ipv4Addr::LOCALHOST.into(), second);
    first.hold_in_charge(&NODE2, second.addr, PEER_SENSOR).await;
    (first, second)
}

fn count_lines(lines: &[String], needle: &str) -> usize {
    lines.iter().filter(|line| line.contains(needle)).count()
}

#[tokio::test]
#[serial_test::serial(publish_cluster)]
async fn a_relayed_request_reaches_the_sensor_of_the_other_node_unchanged() {
    init_crypto();
    let (second_sensors, mut filter_rx) = setup_local_pcap_sensor(PEER_SENSOR).await;
    let (first, second) = start_two_nodes(new_pcap_sensors(), second_sensors).await;
    let mut client = first.connect_as(TestNode::Reconverge).await;

    let filter = build_filter_for_sensor(PEER_SENSOR, 12_345, 67_890);
    for form in REQUEST_FORMS {
        for filter in filters_with_and_without_origin(&filter) {
            form.send(&mut client, vec![filter.clone()]).await;
            let received = recv_with_timeout(&mut filter_rx, "sensor", TIMEOUT).await;
            assert_eq!(received, filter, "{form:?}");
        }
    }

    client.close(b"done").await;
    first.shutdown().await;
    second.shutdown().await;
}

#[tokio::test]
#[serial_test::serial(publish_cluster)]
async fn both_engine_request_forms_forward_batches_larger_than_the_concurrency_limit() {
    init_crypto();
    let sensors = new_pcap_sensors();
    let mut sensor = PacketSensor::attach(&sensors, PEER_SENSOR, Answer::Accept).await;
    let (first, second) = start_two_nodes(new_pcap_sensors(), sensors).await;
    let mut engine = first.connect_as(TestNode::Reconverge).await;
    for form in REQUEST_FORMS {
        let filters: Vec<_> = (0..65)
            .map(|index| build_filter_for_sensor(PEER_SENSOR, index, index + 1))
            .collect();
        form.send(&mut engine, filters.clone()).await;
        let mut received = Vec::new();
        for _ in &filters {
            let request = sensor.next().await;
            assert!(!request.on_behalf);
            assert!(!request.compare_vlans);
            received.push(request.filter);
        }
        received.sort_unstable_by_key(|filter| filter.start_time);
        assert_eq!(received, filters, "{form:?}");
        assert!(sensor.rx.try_recv().is_err());
    }
    engine.close(b"done").await;
    first.shutdown().await;
    second.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(publish_cluster)]
async fn each_filter_of_a_request_is_delivered_or_reported_on_its_own() {
    init_crypto();
    let (first_sensors, mut own_rx) = setup_local_pcap_sensor(OWN_SENSOR).await;
    let (second_sensors, mut peer_rx) = setup_local_pcap_sensor(PEER_SENSOR).await;
    let (first, second) = start_two_nodes(first_sensors, second_sensors).await;
    let mut client = first.connect_as(TestNode::Reconverge).await;

    let orphan = build_filter_for_sensor(ORPHAN_SENSOR, 1, 2);
    let own = build_filter_for_sensor(OWN_SENSOR, 3, 4);
    let peer = [(5, 6), (7, 8)].map(|(s, e)| build_filter_for_sensor(PEER_SENSOR, s, e));

    let (logs, _guard) = start_leveled_log_capture();
    // The filter nobody serves goes first, so the others prove it stops none.
    let [peer_one, peer_two] = peer.clone();
    RequestForm::Message
        .send(&mut client, vec![orphan, peer_one, own.clone(), peer_two])
        .await;

    assert_eq!(recv_with_timeout(&mut own_rx, "own", TIMEOUT).await, own);
    let received = [
        recv_with_timeout(&mut peer_rx, "peer", TIMEOUT).await,
        recv_with_timeout(&mut peer_rx, "peer", TIMEOUT).await,
    ];
    assert!(peer.iter().all(|filter| received.contains(filter)));

    client.close(b"done").await;
    first.shutdown().await;
    second.shutdown().await;

    let errors = captured_lines_at(&logs, "ERROR");
    assert_eq!(errors.len(), 1, "{errors:?}");
    let expected = format!("PCAP recording sensor {ORPHAN_SENSOR}: no node lists the sensor");
    assert_eq!(count_lines(&errors, &expected), 1, "{errors:?}");
    let infos = captured_lines_at(&logs, "INFO");
    let dialed = "Connected to ";
    assert_eq!(count_lines(&infos, dialed), 2, "one request per filter");
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(publish_cluster)]
async fn a_request_is_relayed_once_when_each_node_holds_the_other_in_charge() {
    let (first, second) = start_two_nodes(new_pcap_sensors(), new_pcap_sensors()).await;
    second.hold_in_charge(&NODE1, first.addr, PEER_SENSOR).await;
    let mut client = first.connect_as(TestNode::Reconverge).await;

    let (logs, _guard) = start_leveled_log_capture();
    let filter = build_filter_for_sensor(PEER_SENSOR, 1, 2);
    RequestForm::Message.send(&mut client, vec![filter]).await;
    assert_log_contains(&logs, NOT_RELAYED).await;

    // Both nodes have drained once they are shut down, so a further relay
    // would have been logged by then.
    client.close(b"done").await;
    first.shutdown().await;
    second.shutdown().await;

    let errors = captured_lines_at(&logs, "ERROR");
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(count_lines(&errors, NOT_RELAYED), 1, "{errors:?}");
    assert_eq!(count_lines(&errors, PEER_SENSOR), 1, "{errors:?}");
    let infos = captured_lines_at(&logs, "INFO");
    assert_eq!(count_lines(&infos, "Connected to "), 1, "{infos:?}");
}

/// The requesting client, the node and the peer all share one IP address here,
/// so only the client's certificate can tell the two cases apart.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(publish_cluster)]
async fn the_certificate_of_the_client_decides_whether_its_request_is_relayed() {
    init_crypto();
    for form in REQUEST_FORMS {
        let mut peer = setup_peer_pcap_server(NODE2.build_certs()).await;
        let node = Node::start(&NODE1, Ipv4Addr::LOCALHOST.into(), new_pcap_sensors());
        node.hold_in_charge(&NODE2, peer.addr, PEER_SENSOR).await;
        let filter = build_filter_for_sensor(PEER_SENSOR, 1, 2);

        let mut giganto = node.connect_as(TestNode::Node2).await;
        {
            let (logs, _guard) = start_leveled_log_capture();
            assert!(
                form.send_result(&mut giganto, vec![filter.clone()])
                    .await
                    .is_err()
            );
            let errors = captured_lines_at(&logs, "ERROR");
            assert!(errors.is_empty(), "{form:?}: {errors:?}");
        }
        assert!(
            peer.connection_rx.try_recv().is_err(),
            "{form:?}: a peer's request must not be relayed"
        );

        let mut reconverge = node.connect_as(TestNode::Reconverge).await;
        form.send(&mut reconverge, vec![filter.clone()]).await;
        let received = recv_with_timeout(&mut peer.filter_rx, "peer", TIMEOUT).await;
        assert_eq!(received, filter, "{form:?}");

        giganto.close(b"done").await;
        reconverge.close(b"done").await;
        node.shutdown().await;
    }
}

use giganto_client::ingest::packet_source::{PacketSourceAnnouncement, PacketSources};

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(publish_cluster)]
async fn an_unreadable_announcement_does_not_stop_other_filters_or_close_the_control_stream() {
    init_crypto();
    let (sensors, mut received) = setup_local_pcap_sensor(OWN_SENSOR).await;
    let node = Node::start(&NODE1, Ipv4Addr::LOCALHOST.into(), sensors);
    node.db
        .put_cf_for_test("packet sources", ORPHAN_SENSOR.as_bytes(), &[255; 4])
        .unwrap();
    let mut peer = node.connect_as(TestNode::Node2).await;
    let mut engine = node.connect_as(TestNode::Reconverge).await;
    let (logs, _guard) = start_leveled_log_capture();
    for form in REQUEST_FORMS {
        let corrupt = build_filter_for_sensor(ORPHAN_SENSOR, 1, 2);
        let healthy = build_filter_for_sensor(OWN_SENSOR, 3, 4);
        assert!(
            form.send_result(&mut peer, vec![corrupt.clone()])
                .await
                .is_err()
        );
        form.send(&mut peer, vec![corrupt, healthy.clone()]).await;
        assert_eq!(
            recv_with_timeout(&mut received, "healthy filter", TIMEOUT).await,
            healthy
        );
        let corrupt = build_filter_for_sensor(ORPHAN_SENSOR, 5, 6);
        let healthy = build_filter_for_sensor(OWN_SENSOR, 7, 8);
        form.send(&mut engine, vec![corrupt, healthy.clone()]).await;
        assert_eq!(
            recv_with_timeout(&mut received, "healthy engine filter", TIMEOUT).await,
            healthy
        );
    }
    peer.close(b"done").await;
    engine.close(b"done").await;
    node.shutdown().await;
    let errors = captured_lines_at(&logs, "ERROR");
    assert_eq!(errors.len(), 6, "{errors:?}");
    assert!(
        errors
            .iter()
            .all(|line| line.contains(ORPHAN_SENSOR) && line.contains("decoding packet sources")),
        "{errors:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(publish_cluster)]
async fn a_recording_sensor_disconnecting_after_acceptance_does_not_cause_another_relay() {
    let (sensors, _received) = setup_local_pcap_sensor(PEER_SENSOR).await;
    let (first, second) = start_two_nodes(sensors.clone(), new_pcap_sensors()).await;
    let routing = super::super::pcap::Routing {
        db: first.db.clone(),
        sensors: sensors.clone(),
        peers: first.peers.clone(),
        idents: first.peer_idents.clone(),
        tls: build_test_tls_watch(&NODE1.build_certs()),
    };
    assert!(routing.handles(PEER_SENSOR).await.unwrap());
    sensors.write().await.clear();
    let (logs, _guard) = start_leveled_log_capture();
    routing
        .recording(build_filter_for_sensor(PEER_SENSOR, 10, 20), true)
        .await;
    let errors = captured_lines_at(&logs, "ERROR");
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors
            .iter()
            .all(|line| line.contains(PEER_SENSOR) && line.contains("no node took the request"))
    );
    assert_eq!(
        count_lines(&captured_lines_at(&logs, "INFO"), "Connected to "),
        0,
        "a peer request must not be forwarded after the recording sensor disconnects"
    );
    first.shutdown().await;
    second.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(publish_cluster)]
async fn peer_setup_failures_name_the_phase_and_do_not_prevent_local_delivery() {
    let (sensors, mut received) = setup_local_pcap_sensor(OWN_SENSOR).await;
    let (first, second) = start_two_nodes(sensors.clone(), new_pcap_sensors()).await;
    for (phase, hostname, invalid_certs) in [
        ("configuring TLS", NODE2.server_name(), true),
        ("starting PCAP connection", "", false),
        ("connecting PCAP node", "wrong-peer.example", false),
    ] {
        let mut certs = (*NODE1.build_certs()).clone();
        if invalid_certs {
            certs.certs.clear();
        }
        *first.peer_idents.write().await = HashSet::from([PeerIdentity {
            addr: peer_service_addr(second.addr),
            hostname: hostname.into(),
        }]);
        let routing = super::super::pcap::Routing {
            db: first.db.clone(),
            sensors: sensors.clone(),
            peers: first.peers.clone(),
            idents: first.peer_idents.clone(),
            tls: build_test_tls_watch(&Arc::new(certs)),
        };
        let (logs, _guard) = start_leveled_log_capture();
        let healthy = build_filter_for_sensor(OWN_SENSOR, 30, 40);
        tokio::join!(
            routing.recording(build_filter_for_sensor(PEER_SENSOR, 10, 20), false),
            routing.recording(healthy.clone(), false),
        );
        assert_eq!(
            recv_with_timeout(&mut received, "local request after peer failure", TIMEOUT).await,
            healthy
        );
        let errors = captured_lines_at(&logs, "ERROR");
        assert_eq!(
            count_lines(
                &errors,
                &format!("PCAP recording sensor {PEER_SENSOR}: no node took the request")
            ),
            1,
            "{phase}: {errors:?}"
        );
        let debug = captured_lines_at(&logs, "DEBUG");
        assert_eq!(count_lines(&debug, phase), 1, "{phase}: {debug:?}");
    }
    first.shutdown().await;
    second.shutdown().await;
}

/// A sensor retaining the complete wire request, including its routing flags.
struct PacketSensor {
    rx: mpsc::UnboundedReceiver<SensorPcapRequest>,
    task: tokio::task::JoinHandle<()>,
    _endpoints: (Endpoint, Endpoint),
}

#[derive(Clone, Copy)]
enum Answer {
    Accept,
    Refuse,
    Silent,
}

impl PacketSensor {
    async fn attach(sensors: &PcapSensors, name: &str, answer: Answer) -> Self {
        let (server, client, server_endpoint, client_endpoint) =
            setup_quic_loopback("packets.local", "packet sensor").await;
        sensors.write().await.insert(name.to_owned(), vec![client]);
        let (tx, rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            while let Ok((mut send, mut recv)) = server.accept_bi().await {
                let request =
                    giganto_client::frame::recv::<SensorPcapRequest>(&mut recv, &mut Vec::new())
                        .await
                        .unwrap();
                tx.send(request).unwrap();
                match answer {
                    Answer::Accept => send_ok(&mut send, &mut Vec::new(), ()).await.unwrap(),
                    Answer::Refuse => send_err(&mut send, &mut Vec::new(), "unavailable")
                        .await
                        .unwrap(),
                    Answer::Silent => {
                        let _ = send.stopped().await;
                        continue;
                    }
                }
                send.finish().unwrap();
            }
        });
        Self {
            rx,
            task,
            _endpoints: (server_endpoint, client_endpoint),
        }
    }

    async fn next(&mut self) -> SensorPcapRequest {
        recv_with_timeout(&mut self.rx, "full packet request", TIMEOUT).await
    }
}

impl Drop for PacketSensor {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(publish_cluster)]
async fn a_closed_tracker_refuses_a_storing_request_without_asking_the_sensor() {
    use giganto_client::publish::range::StoringNodePcapRequest;

    init_crypto();
    let sensors = new_pcap_sensors();
    let mut sensor = PacketSensor::attach(&sensors, OWN_SENSOR, Answer::Accept).await;
    let (server, client, _server_endpoint, _client_endpoint) =
        setup_quic_loopback("pcap.shutdown", "storing request").await;
    let (mut send, mut recv) = client.open_bi().await.unwrap();
    send_range_data_request(
        &mut send,
        MessageCode::PcapToStoringNode,
        StoringNodePcapRequest {
            storing_sensor: OWN_SENSOR.into(),
            request: SensorPcapRequest {
                filter: build_filter_for_sensor(PEER_SENSOR, 10, 20),
                on_behalf: true,
                compare_vlans: true,
            },
        },
    )
    .await
    .unwrap();
    let stream = server.accept_bi().await.unwrap();
    let tracker = TaskTracker::new();
    tracker.close().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
    let (peers, idents) = new_peers_data(None);
    let (logs, _guard) = start_leveled_log_capture();
    super::super::handle_request(
        stream,
        db,
        sensors,
        build_ingest_sensors_from_list(&[]),
        peers,
        idents,
        build_test_tls_watch(&NODE1.build_certs()),
        tracker.clone(),
        "storing-shutdown".into(),
        true,
        tracker.root_token().clone(),
    )
    .await
    .unwrap();
    recv_ack_response(&mut recv).await.unwrap();
    assert_eq!(tracker.pending_count(), 0);
    assert!(sensor.rx.try_recv().is_err());
    assert_eq!(
        count_lines(
            &captured_lines_at(&logs, "WARN"),
            "Rejected PCAP storing request"
        ),
        1
    );
}

#[tokio::test]
async fn a_failed_engine_acknowledgement_starts_neither_local_nor_peer_requests() {
    init_crypto();
    let sensors = new_pcap_sensors();
    let mut sensor = PacketSensor::attach(&sensors, OWN_SENSOR, Answer::Accept).await;
    let peer = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let (server, client, _server_endpoint, _client_endpoint) =
        setup_quic_loopback("pcap.failed-ack", "engine acknowledgement").await;
    let (mut send, mut recv) = client.open_bi().await.unwrap();
    send.write_all(&[0]).await.unwrap();
    let (mut response, _request) = server.accept_bi().await.unwrap();
    recv.stop(0_u32.into()).unwrap();
    assert_eq!(response.stopped().await.unwrap(), Some(0_u32.into()));

    let dir = tempfile::tempdir().unwrap();
    let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
    let tracker = TaskTracker::new();
    let error = super::super::process_pcap_extract_filters(
        db,
        vec![
            build_filter_for_sensor(OWN_SENSOR, 10, 20),
            build_filter_for_sensor(PEER_SENSOR, 30, 40),
        ],
        sensors,
        build_peers_for_sensor(PEER_SENSOR, peer_addr),
        build_peer_idents(peer_addr, NODE2.server_name()),
        build_test_tls_watch(&NODE1.build_certs()),
        &mut response,
        "failed-engine-ack",
        false,
        &tracker,
        tracker.root_token(),
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("acknowledging PCAP extraction"));
    assert_eq!(tracker.pending_count(), 0);
    assert!(matches!(
        tracker.drain(TIMEOUT).await.unwrap(),
        DrainOutcome::Drained
    ));
    assert!(sensor.rx.try_recv().is_err());
    assert_eq!(
        peer.try_recv_from(&mut [0_u8; 1]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "a failed acknowledgement must not start dialing a peer"
    );
}

#[tokio::test]
async fn a_cancelled_request_does_not_start_recording_sensor_work() {
    init_crypto();
    let (mut send, _server_endpoint, _client_endpoint) = build_ack_stream("pcap.cancelled").await;
    let dir = tempfile::tempdir().unwrap();
    let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
    let tracker = TaskTracker::new();
    let token = tracker.root_token().clone();
    token.cancel();
    let (peers, idents) = new_peers_data(None);
    super::super::process_pcap_extract_filters(
        db,
        vec![build_filter_for_sensor(OWN_SENSOR, 10, 20)],
        new_pcap_sensors(),
        peers,
        idents,
        build_test_tls_watch(&NODE1.build_certs()),
        &mut send,
        "cancelled-recording",
        false,
        &tracker,
        &token,
    )
    .await
    .unwrap();
    assert_eq!(tracker.pending_count(), 0);
}

#[tokio::test]
#[serial_test::serial(publish_cluster)]
async fn malformed_node_requests_are_refused_without_preventing_subsequent_requests() {
    use giganto_client::publish::range::StoringNodePcapRequest;

    init_crypto();
    let sensors = new_pcap_sensors();
    let mut sensor = PacketSensor::attach(&sensors, OWN_SENSOR, Answer::Accept).await;
    let node = Node::start(&NODE1, Ipv4Addr::LOCALHOST.into(), sensors);
    let peer = node.connect_as(TestNode::Node2).await;
    let filter = build_filter_for_sensor(OWN_SENSOR, 10, 20);
    for code in [
        MessageCode::PcapToRecordingNode,
        MessageCode::PcapToStoringNode,
    ] {
        let (mut send, mut recv) = peer.conn.open_bi().await.unwrap();
        // A complete frame with a body that cannot decode as either request.
        send_range_data_request(&mut send, code, [255_u8; 4])
            .await
            .unwrap();
        send.finish().unwrap();
        let error = tokio::time::timeout(TIMEOUT, recv_ack_response(&mut recv))
            .await
            .unwrap()
            .expect_err("a malformed node request must be refused");
        assert!(
            error.to_string().contains("decoding node PCAP request"),
            "{code:?}: {error}"
        );

        let request = SensorPcapRequest {
            filter: filter.clone(),
            on_behalf: code == MessageCode::PcapToStoringNode,
            compare_vlans: code == MessageCode::PcapToStoringNode,
        };
        let (mut send, mut recv) = peer.conn.open_bi().await.unwrap();
        if code == MessageCode::PcapToRecordingNode {
            send_range_data_request(&mut send, code, &filter).await
        } else {
            send_range_data_request(
                &mut send,
                code,
                StoringNodePcapRequest {
                    storing_sensor: OWN_SENSOR.into(),
                    request: request.clone(),
                },
            )
            .await
        }
        .unwrap();
        tokio::time::timeout(TIMEOUT, recv_ack_response(&mut recv))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sensor.next().await, request);
    }
    peer.close(b"done").await;
    node.shutdown().await;
    assert!(sensor.rx.try_recv().is_err());
}

async fn wait_for_completion(logs: &LogCapture, sensor: &str, start: i64) {
    let expected = format!("Finished PCAP recording sensor {sensor} at {start}");
    tokio::time::timeout(StdDuration::from_secs(15), async {
        loop {
            let changed = logs.changed.notified();
            let found = {
                let bytes = logs.buffer.lock().expect("log capture lock poisoned");
                String::from_utf8_lossy(&bytes).contains(&expected)
            };
            if found {
                break;
            }
            changed.await;
        }
    })
    .await
    .expect("the PCAP exchanges must finish after their ten-second deadlines");
}

fn announce(node: &Node, recording: &str, sources: PacketSources, ports: &[&str]) {
    node.db
        .store_packet_sources(
            recording,
            &PacketSourceAnnouncement {
                sources,
                vlan_split_ports: ports.iter().map(|port| (*port).to_string()).collect(),
            },
        )
        .unwrap();
}

#[tokio::test]
#[serial_test::serial(publish_cluster)]
async fn every_group_is_asked_once_with_unchanged_filters_and_recording_vlan_flags() {
    init_crypto();
    let sensors = new_pcap_sensors();
    let mut recording = PacketSensor::attach(&sensors, OWN_SENSOR, Answer::Accept).await;
    let mut a = PacketSensor::attach(&sensors, "a", Answer::Accept).await;
    let mut b = PacketSensor::attach(&sensors, "b", Answer::Accept).await;
    let node = Node::start(&NODE1, Ipv4Addr::LOCALHOST.into(), sensors);
    announce(
        &node,
        OWN_SENSOR,
        PacketSources::Groups(vec![
            vec![OWN_SENSOR.into(), "a".into()],
            vec!["a".into(), "b".into()],
        ]),
        &[&capture_origin().input_port],
    );
    let mut engine = node.connect_as(TestNode::Reconverge).await;
    for form in REQUEST_FORMS {
        let base = build_filter_for_sensor(OWN_SENSOR, 10, 20);
        let mut other_port = capture_origin();
        other_port.input_port = "unannounced".into();
        for (origin, compare_vlans) in [
            (None, false),
            (Some(capture_origin()), true),
            (Some(other_port), false),
        ] {
            let filter = PcapFilter {
                origin,
                ..base.clone()
            };
            form.send(&mut engine, vec![filter.clone()]).await;
            for (receiver, on_behalf) in [(&mut recording, false), (&mut a, true), (&mut b, true)] {
                assert_eq!(
                    receiver.next().await,
                    SensorPcapRequest {
                        filter: filter.clone(),
                        on_behalf,
                        compare_vlans
                    }
                );
                assert!(
                    receiver.rx.try_recv().is_err(),
                    "duplicate sensor in groups was asked twice"
                );
            }
        }
    }
    engine.close(b"done").await;
    node.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(publish_cluster)]
async fn itself_and_no_groups_have_distinct_routing() {
    init_crypto();
    let sensors = new_pcap_sensors();
    let mut sensor = PacketSensor::attach(&sensors, OWN_SENSOR, Answer::Accept).await;
    let node = Node::start(&NODE1, Ipv4Addr::LOCALHOST.into(), sensors.clone());
    let mut engine = node.connect_as(TestNode::Reconverge).await;
    let (logs, _guard) = start_leveled_log_capture();
    for form in REQUEST_FORMS {
        announce(&node, OWN_SENSOR, PacketSources::Itself, &[]);
        let filter = PcapFilter {
            origin: Some(capture_origin()),
            ..build_filter_for_sensor(OWN_SENSOR, 10, 20)
        };
        form.send(&mut engine, vec![filter.clone()]).await;
        assert_eq!(
            sensor.next().await,
            SensorPcapRequest {
                filter,
                on_behalf: false,
                compare_vlans: false
            }
        );
    }
    sensors.write().await.remove(OWN_SENSOR);
    announce(&node, OWN_SENSOR, PacketSources::Groups(vec![]), &[]);
    for form in REQUEST_FORMS {
        form.send(
            &mut engine,
            vec![build_filter_for_sensor(OWN_SENSOR, 30, 40)],
        )
        .await;
    }
    engine.close(b"done").await;
    node.shutdown().await;
    assert!(
        sensor.rx.try_recv().is_err(),
        "an empty list asks no sensor"
    );
    assert_eq!(captured_lines_at(&logs, "ERROR"), Vec::<String>::new());
}

#[tokio::test]
#[serial_test::serial(publish_cluster)]
async fn a_disconnected_recording_sensor_routes_back_to_a_storing_sensor_on_the_engine_node() {
    init_crypto();
    let sensors = new_pcap_sensors();
    let mut sensor = PacketSensor::attach(&sensors, OWN_SENSOR, Answer::Accept).await;
    let (first, second) = start_two_nodes(sensors, new_pcap_sensors()).await;
    second.hold_in_charge(&NODE1, first.addr, OWN_SENSOR).await;
    announce(
        &second,
        PEER_SENSOR,
        PacketSources::Groups(vec![vec![OWN_SENSOR.into()]]),
        &[&capture_origin().input_port],
    );
    let mut engine = first.connect_as(TestNode::Reconverge).await;
    for form in REQUEST_FORMS {
        let mut other_port = capture_origin();
        other_port.input_port = "unannounced".into();
        for (origin, compare_vlans) in [
            (None, false),
            (Some(capture_origin()), true),
            (Some(other_port), false),
        ] {
            let filter = PcapFilter {
                origin,
                ..build_filter_for_sensor(PEER_SENSOR, 10, 20)
            };
            form.send(&mut engine, vec![filter.clone()]).await;
            assert_eq!(
                sensor.next().await,
                SensorPcapRequest {
                    filter,
                    on_behalf: true,
                    compare_vlans
                }
            );
        }
    }
    engine.close(b"done").await;
    first.shutdown().await;
    second.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(publish_cluster)]
async fn every_storing_node_is_asked_and_a_stale_listing_is_not_an_error() {
    init_crypto();
    let sensors = new_pcap_sensors();
    let mut sensor = PacketSensor::attach(&sensors, PEER_SENSOR, Answer::Accept).await;
    let (first, second) = start_two_nodes(new_pcap_sensors(), sensors).await;
    let stale = Node::start(&NODE1, Ipv6Addr::LOCALHOST.into(), new_pcap_sensors());
    first.hold_in_charge(&NODE1, stale.addr, PEER_SENSOR).await;
    announce(
        &first,
        OWN_SENSOR,
        PacketSources::Groups(vec![vec![PEER_SENSOR.into()]]),
        &[&capture_origin().input_port],
    );
    let mut engine = first.connect_as(TestNode::Reconverge).await;
    let (logs, _guard) = start_leveled_log_capture();
    for (index, form) in REQUEST_FORMS.into_iter().enumerate() {
        let start = 10 + i64::try_from(index).unwrap();
        let filter = PcapFilter {
            origin: Some(capture_origin()),
            ..build_filter_for_sensor(OWN_SENSOR, start, 20)
        };
        form.send(&mut engine, vec![filter.clone()]).await;
        assert_eq!(
            sensor.next().await,
            SensorPcapRequest {
                filter,
                on_behalf: true,
                compare_vlans: true
            }
        );
        assert_log_contains(
            &logs,
            &format!("Finished PCAP recording sensor {OWN_SENSOR} at {start}"),
        )
        .await;
    }
    // Drain outgoing work to observe the stale node's refusal, too.
    assert_log_contains(
        &logs,
        &format!("Finished PCAP recording sensor {OWN_SENSOR} at 10"),
    )
    .await;
    engine.close(b"done").await;
    first.shutdown().await;
    assert!(
        captured_lines_at(&logs, "ERROR").is_empty(),
        "{:?}",
        captured_lines_at(&logs, "ERROR")
    );
    let infos = captured_lines_at(&logs, "INFO");
    assert_eq!(
        count_lines(&infos, &format!("Connected to {}", stale.addr)),
        2
    );
    second.shutdown().await;
    stale.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(publish_cluster)]
async fn every_recording_node_is_asked_even_if_one_has_no_connection_or_announcement() {
    init_crypto();
    let sensors = new_pcap_sensors();
    let mut sensor = PacketSensor::attach(&sensors, PEER_SENSOR, Answer::Accept).await;
    let (first, second) = start_two_nodes(new_pcap_sensors(), sensors).await;
    let stale = Node::start(&NODE1, Ipv6Addr::LOCALHOST.into(), new_pcap_sensors());
    first.hold_in_charge(&NODE1, stale.addr, PEER_SENSOR).await;
    let mut engine = first.connect_as(TestNode::Reconverge).await;
    let (logs, _guard) = start_leveled_log_capture();
    for (index, form) in REQUEST_FORMS.into_iter().enumerate() {
        let start = 10 + i64::try_from(index).unwrap();
        let filter = build_filter_for_sensor(PEER_SENSOR, start, 20);
        form.send(&mut engine, vec![filter.clone()]).await;
        assert_eq!(sensor.next().await.filter, filter);
        assert_log_contains(
            &logs,
            &format!("Finished PCAP recording sensor {PEER_SENSOR} at {start}"),
        )
        .await;
    }
    assert_log_contains(
        &logs,
        &format!("Finished PCAP recording sensor {PEER_SENSOR} at 10"),
    )
    .await;
    engine.close(b"done").await;
    first.shutdown().await;
    assert_eq!(captured_lines_at(&logs, "ERROR"), Vec::<String>::new());
    assert_eq!(
        count_lines(
            &captured_lines_at(&logs, "INFO"),
            &format!("Connected to {}", stale.addr)
        ),
        2
    );
    second.shutdown().await;
    stale.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(publish_cluster)]
async fn silent_sensors_and_unreachable_nodes_time_out_without_delaying_other_requests() {
    init_crypto();
    let sensors = new_pcap_sensors();
    let mut good = PacketSensor::attach(&sensors, "good", Answer::Accept).await;
    let mut quiet = PacketSensor::attach(&sensors, "quiet", Answer::Silent).await;
    let mut refused = PacketSensor::attach(&sensors, "refused", Answer::Refuse).await;
    let black_hole = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = black_hole.local_addr().unwrap();
    let node = Node::start(&NODE1, Ipv4Addr::LOCALHOST.into(), sensors);
    node.hold_in_charge(&NODE2, addr, "unreachable").await;
    announce(
        &node,
        OWN_SENSOR,
        PacketSources::Groups(vec![vec![
            "quiet".into(),
            "refused".into(),
            "unreachable".into(),
            "unlisted".into(),
            "good".into(),
        ]]),
        &[],
    );
    let mut engine = node.connect_as(TestNode::Reconverge).await;
    let (logs, _guard) = start_leveled_log_capture();
    let start = tokio::time::Instant::now();
    RequestForm::Message
        .send(
            &mut engine,
            vec![
                build_filter_for_sensor(OWN_SENSOR, 10, 20),
                build_filter_for_sensor("good", 30, 40),
            ],
        )
        .await;
    let requests = [good.next().await, good.next().await];
    assert!(
        requests
            .iter()
            .any(|request| request.filter.sensor == OWN_SENSOR && request.on_behalf)
    );
    assert!(
        requests
            .iter()
            .any(|request| request.filter.sensor == "good" && !request.on_behalf)
    );
    assert!(
        start.elapsed() < StdDuration::from_secs(10),
        "healthy requests waited for a timeout"
    );
    quiet.next().await;
    refused.next().await;
    black_hole.recv_from(&mut [0_u8; 1]).await.unwrap();
    // QUIC uses a real transport clock. Await the completion event instead of
    // advancing Tokio's clock independently of its live sockets.
    wait_for_completion(&logs, OWN_SENSOR, 10).await;
    let errors = captured_lines_at(&logs, "ERROR");
    for (sensor, reason) in [
        ("quiet", "sensor did not answer within 10 seconds"),
        ("refused", "sensor refused or failed"),
        ("unreachable", "no node took the request"),
        ("unlisted", "no node lists the sensor"),
    ] {
        assert_eq!(
            errors
                .iter()
                .filter(|line| line.contains(OWN_SENSOR)
                    && line.contains(&format!("storing sensor {sensor}: {reason}")))
                .count(),
            1,
            "{errors:?}"
        );
    }
    assert_eq!(errors.len(), 4, "{errors:?}");
    engine.close(b"done").await;
    node.shutdown().await;
}

#[tokio::test]
#[serial_test::serial(publish_cluster)]
async fn a_disconnected_recording_sensor_is_handled_both_locally_and_by_its_peer() {
    init_crypto();
    let sensors = new_pcap_sensors();
    let mut sensor = PacketSensor::attach(&sensors, OWN_SENSOR, Answer::Accept).await;
    let (first, second) = start_two_nodes(sensors, new_pcap_sensors()).await;
    second.hold_in_charge(&NODE1, first.addr, OWN_SENSOR).await;
    for node in [&first, &second] {
        announce(
            node,
            PEER_SENSOR,
            PacketSources::Groups(vec![vec![OWN_SENSOR.into()]]),
            &[&capture_origin().input_port],
        );
    }
    let mut engine = first.connect_as(TestNode::Reconverge).await;
    for form in REQUEST_FORMS {
        let filter = PcapFilter {
            origin: Some(capture_origin()),
            ..build_filter_for_sensor(PEER_SENSOR, 10, 20)
        };
        form.send(&mut engine, vec![filter.clone()]).await;
        for _ in 0..2 {
            assert_eq!(
                sensor.next().await,
                SensorPcapRequest {
                    filter: filter.clone(),
                    on_behalf: true,
                    compare_vlans: true
                }
            );
        }
        assert!(sensor.rx.try_recv().is_err());
    }
    engine.close(b"done").await;
    first.shutdown().await;
    second.shutdown().await;
}

#[tokio::test]
#[serial_test::serial(publish_cluster)]
async fn a_storing_node_stops_waiting_for_a_silent_sensor_on_shutdown() {
    init_crypto();
    for form in REQUEST_FORMS {
        let sensors = new_pcap_sensors();
        let mut sensor = PacketSensor::attach(&sensors, PEER_SENSOR, Answer::Silent).await;
        let (first, second) = start_two_nodes(new_pcap_sensors(), sensors).await;
        announce(
            &first,
            OWN_SENSOR,
            PacketSources::Groups(vec![vec![PEER_SENSOR.into()]]),
            &[],
        );
        let mut engine = first.connect_as(TestNode::Reconverge).await;
        let filter = build_filter_for_sensor(OWN_SENSOR, 10, 20);
        form.send(&mut engine, vec![filter.clone()]).await;
        assert_eq!(sensor.next().await.filter, filter);
        tokio::time::timeout(StdDuration::from_secs(3), second.shutdown())
            .await
            .expect(
                "shutdown must cancel the storing-node exchange before its ten-second deadline",
            );
        engine.close(b"done").await;
        first.shutdown().await;
    }
}

// Keep the real routing, ingest and packet query assertions in one scenario.
#[allow(clippy::too_many_lines)]
#[tokio::test]
#[serial_test::serial(publish_cluster)]
async fn duplicate_returns_from_two_handling_nodes_are_queryable_by_recording_sensor() {
    use giganto_client::{
        RawEventKind,
        frame::send_raw,
        ingest::{Packet, receive_ack_timestamp, send_record_header},
    };

    init_crypto();
    let certs = bootroot_cluster_certs(TestNode::Reconverge);
    let (_, storing) = crate::server::service_fqdn_from_cert(&certs.certs).unwrap();
    let sensors = new_pcap_sensors();
    let mut sensor = PacketSensor::attach(&sensors, &storing, Answer::Accept).await;
    let (first, second) = start_two_nodes(sensors, new_pcap_sensors()).await;
    second.hold_in_charge(&NODE1, first.addr, &storing).await;
    for node in [&first, &second] {
        announce(
            node,
            PEER_SENSOR,
            PacketSources::Groups(vec![vec![storing.clone()]]),
            &[&capture_origin().input_port],
        );
    }

    let server_certs = NODE1.build_certs();
    let bound = crate::comm::ingest::Server::new(
        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0),
        &server_certs,
    )
    .bind()
    .unwrap();
    let ingest_addr = bound.local_addr();
    let token = CancellationToken::new();
    let ingest_task = tokio::spawn(bound.run(
        first.db.clone(),
        new_pcap_sensors(),
        crate::comm::new_ingest_sensors(&first.db),
        crate::comm::new_runtime_ingest_sensors(),
        new_stream_direct_channels(),
        None,
        1,
        build_test_tls_watch(&server_certs),
        token.clone(),
        StdDuration::from_secs(1),
    ));
    let mut endpoint = Endpoint::client(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0)).unwrap();
    endpoint.set_default_client_config(config_client(&certs).unwrap());
    let ingest = endpoint
        .connect(ingest_addr, NODE1.server_name())
        .unwrap()
        .await
        .unwrap();
    client_handshake(&ingest, env!("CARGO_PKG_VERSION"))
        .await
        .unwrap();
    let (mut send, mut recv) = ingest.open_bi().await.unwrap();
    send_record_header(&mut send, RawEventKind::Packet)
        .await
        .unwrap();
    let schema = async_graphql::Schema::build(
        crate::graphql::Query::default(),
        async_graphql::EmptyMutation,
        async_graphql::EmptySubscription,
    )
    .data(first.db.clone())
    .finish();
    let mut engine = first.connect_as(TestNode::Reconverge).await;
    for (index, form) in REQUEST_FORMS.into_iter().enumerate() {
        let timestamp = 1_674_172_800_000_000_000 + i64::try_from(index).unwrap();
        let filter = PcapFilter {
            origin: Some(capture_origin()),
            ..build_filter_for_sensor(PEER_SENSOR, timestamp, timestamp + 10)
        };
        form.send(&mut engine, vec![filter.clone()]).await;
        for _ in 0..2 {
            let request = sensor.next().await;
            assert_eq!(request.filter, filter);
            assert!(request.on_behalf);
            assert!(request.compare_vlans);
            // Both handling nodes ask the same storing sensor, which returns
            // identical packets each time, including a timestamp collision.
            let records: Vec<_> = [vec![1], vec![2]]
                .into_iter()
                .map(|packet| {
                    (
                        request.filter.start_time,
                        bincode::serialize(&Packet {
                            requested_sensor: request.filter.sensor.clone(),
                            packet_timestamp: timestamp,
                            packet,
                        })
                        .unwrap(),
                    )
                })
                .collect();
            send_raw(&mut send, &bincode::serialize(&records).unwrap())
                .await
                .unwrap();
            assert_eq!(
                tokio::time::timeout(TIMEOUT, receive_ack_timestamp(&mut recv))
                    .await
                    .unwrap()
                    .unwrap(),
                timestamp
            );
        }
        for (requested, expected) in [
            (
                PEER_SENSOR,
                serde_json::json!([{"node":{"packet":"AQ=="}}, {"node":{"packet":"Ag=="}}]),
            ),
            (ORPHAN_SENSOR, serde_json::json!([])),
        ] {
            let response = schema
                .execute(format!(
                    "{{packets(localOnly:true, first:10, filter:{{sensor:{storing:?}, requestedSensor:{requested:?}, requestTime:{:?}}}) {{edges {{node {{packet}}}}}}}}",
                    DateTime::from_timestamp_nanos(timestamp).to_string()
                ))
                .await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            assert_eq!(
                response.data.into_json().unwrap(),
                serde_json::json!({"packets":{"edges":expected}})
            );
        }
    }
    send.finish().unwrap();
    endpoint.close(0_u32.into(), b"done");
    endpoint.wait_idle().await;
    token.cancel();
    tokio::time::timeout(TIMEOUT, ingest_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    drop(schema);
    engine.close(b"done").await;
    first.shutdown().await;
    second.shutdown().await;
}
