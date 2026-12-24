//! PCAP extraction requests that cross nodes, with the production request
//! handling on the receiving side.

use super::*;

const OWN_SENSOR: &str = "pcap relay own sensor";
const PEER_SENSOR: &str = "pcap relay peer sensor";
const ORPHAN_SENSOR: &str = "pcap relay orphan sensor";
const TIMEOUT: StdDuration = StdDuration::from_secs(10);
/// What the log says of a filter a peer sent for a sensor that is not here.
const NOT_RELAYED: &str = "the request came from a peer";

/// The two ways a client sends a PCAP extraction request.
#[derive(Clone, Copy, Debug)]
enum RequestForm {
    /// `StreamRequestPayload::PcapExtraction` on the control stream.
    Stream,
    /// `MessageCode::Pcap` on a stream of its own.
    Message,
}

const REQUEST_FORMS: [RequestForm; 2] = [RequestForm::Stream, RequestForm::Message];

impl RequestForm {
    /// Sends `filters` in this form and waits for the acknowledgement.
    async fn send(self, client: &mut TestClient, filters: Vec<PcapFilter>) {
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
        acknowledged
            .unwrap_or_else(|_| panic!("{self:?} request was not answered"))
            .unwrap_or_else(|e| panic!("{self:?} request was refused: {e}"));
    }
}

/// A production publish server and the peer state it routes by.
struct Node {
    config: &'static NodeConfig,
    addr: SocketAddr,
    peers: Peers,
    peer_idents: PeerIdents,
    handle: ServerHandle,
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
            db,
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
    // The filters of one request are relayed in order.
    for filter in peer {
        let received = recv_with_timeout(&mut peer_rx, "peer", TIMEOUT).await;
        assert_eq!(received, filter);
    }

    client.close(b"done").await;
    first.shutdown().await;
    second.shutdown().await;

    let errors = captured_lines_at(&logs, "ERROR");
    assert_eq!(errors.len(), 1, "{errors:?}");
    let expected = format!(
        "Neither this node nor peers are in charge of requested pcap sensor {ORPHAN_SENSOR}"
    );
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
            form.send(&mut giganto, vec![filter.clone()]).await;
            assert_log_contains(&logs, NOT_RELAYED).await;
            let errors = captured_lines_at(&logs, "ERROR");
            assert_eq!(count_lines(&errors, PEER_SENSOR), 1, "{form:?}: {errors:?}");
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
