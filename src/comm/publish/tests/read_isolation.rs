//! Real connections use a different runtime from the deliberately blocked server.

use async_graphql::{EmptyMutation, EmptySubscription, Schema};
use giganto_client::{
    RawEventKind,
    frame::send_raw,
    ingest::{receive_ack_timestamp, send_record_header},
    publish::range::RequestMultiSourceRange,
};
use tokio::runtime::Builder;

use super::*;

const RESPONSE_DEADLINE: StdDuration = StdDuration::from_secs(1);
// Gate coordination and cleanup may take longer than the measured responses.
const COORDINATION_DEADLINE: StdDuration = StdDuration::from_secs(10);
const BLOCKED_SENSOR: &str = "src1";
const BLOCKED_SERIES: &str = "src1/10.0.0.1";
const OTHER_SENSOR: &str = "src 1";

#[derive(Clone, Copy, Debug)]
enum ReadKind {
    Lookup,
    Range,
    MultiSource,
    Series,
    Replay,
    Paged,
    Search,
    Union,
    Statistics,
    PacketCounts,
    Export,
}

async fn within<T>(label: &str, work: impl Future<Output = T>) -> T {
    within_deadline(label, COORDINATION_DEADLINE, work).await
}

async fn within_response<T>(label: &str, work: impl Future<Output = T>) -> T {
    within_deadline(label, RESPONSE_DEADLINE, work).await
}

async fn within_deadline<T>(
    label: &str,
    deadline: StdDuration,
    work: impl Future<Output = T>,
) -> T {
    let start = Instant::now();
    tokio::time::timeout(deadline, work)
        .await
        .unwrap_or_else(|_| panic!("{label} took {:?}, exceeding {deadline:?}", start.elapsed()))
}

async fn start_read(client: &mut TestClient, kind: ReadKind) -> Option<RecvStream> {
    if matches!(kind, ReadKind::Replay) {
        let request = RequestTimeSeriesGeneratorStream {
            sensor: Some(BLOCKED_SENSOR.to_owned()),
            start: 0,
            ..conn_generator_request(450, 0)
        };
        send_stream_request(
            &mut client.send,
            StreamRequestPayload::TimeSeriesGenerator {
                record_type: RequestStreamRecord::Conn,
                request,
            },
        )
        .await
        .unwrap();
        // Replay now takes its snapshot before opening the iterator, so its
        // first seek may block before or after the start frame is received.
        return None;
    }
    let (mut send, recv) = client.conn.open_bi().await.unwrap();
    match kind {
        ReadKind::Lookup => send_range_data_request(
            &mut send,
            MessageCode::RawDataWithStatus,
            RequestRawData {
                kind: "conn".to_owned(),
                input: vec![(BLOCKED_SENSOR.to_owned(), vec![10])],
            },
        )
        .await
        .unwrap(),
        ReadKind::Range => send_range_data_request(
            &mut send,
            MessageCode::ReqRange,
            RequestRange {
                sensor: BLOCKED_SENSOR.to_owned(),
                kind: "conn".to_owned(),
                start: 0,
                end: 100,
                count: 100,
            },
        )
        .await
        .unwrap(),
        ReadKind::MultiSource => send_range_data_request(
            &mut send,
            MessageCode::MultiSourceRange,
            RequestMultiSourceRange {
                kind: "conn".to_owned(),
                sources: vec![(BLOCKED_SENSOR.to_owned(), 0)],
                end: 100,
                count: 100,
            },
        )
        .await
        .unwrap(),
        ReadKind::Series => send_range_data_request(
            &mut send,
            MessageCode::MultiSourceRange,
            RequestMultiSourceRange {
                kind: "periodic_time_series".to_owned(),
                sources: vec![(BLOCKED_SENSOR.to_owned(), 0)],
                end: 100,
                count: 100,
            },
        )
        .await
        .unwrap(),
        _ => unreachable!("GraphQL reads use HTTPS"),
    }
    send.finish().unwrap();
    Some(recv)
}

async fn check_connections(
    harness: &TestHarness,
    ingest_addr: SocketAddr,
    graphql_addr: SocketAddr,
    label: &str,
    read_publish: bool,
) {
    within_response(&format!("ingest during {label}"), async {
        let client = TestClient::new(ingest_addr, NODE1.server_name()).await;
        let (mut send, mut recv) = client.conn.open_bi().await.unwrap();
        send_record_header(&mut send, RawEventKind::Conn)
            .await
            .unwrap();
        let body = gen_conn_raw_event();
        send_raw(
            &mut send,
            &bincode::serialize(&vec![(20_i64, body)]).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(receive_ack_timestamp(&mut recv).await.unwrap(), 20);
        let (_, sensor) = crate::server::service_fqdn_from_cert(&build_test_certs().certs).unwrap();
        let stored = harness
            .db
            .conn_store()
            .unwrap()
            .batched_multi_get_with_sensor(&sensor, &[20]);
        assert_eq!(
            stored.first().map(|event| &event.2),
            Some(&gen_conn_raw_event()),
            "acknowledged event of sensor {sensor} must be stored"
        );
        client.conn.close(0_u32.into(), b"done");
    })
    .await;
    within_response(&format!("new publish during {label}"), async {
        let client = TestClient::new(harness.server_addr, NODE1.server_name()).await;
        if read_publish {
            let result = client
                .send_range_request::<(i64, String, Vec<u8>)>(
                    MessageCode::ReqRange,
                    RequestRange {
                        sensor: OTHER_SENSOR.to_owned(),
                        kind: "conn".to_owned(),
                        start: 0,
                        end: 100,
                        count: 1,
                    },
                )
                .await;
            assert_eq!(result.len(), 2);
            assert_eq!(result.first().unwrap().as_ref().unwrap().0, 10);
        }
        client.conn.close(0_u32.into(), b"done");
    })
    .await;
    within_response(&format!("GraphQL during {label}"), async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let certs = build_test_certs();
        let config = crate::server::tls_client_config(&certs).unwrap();
        let tcp = tokio::net::TcpStream::connect(graphql_addr).await.unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config)).connect(
            rustls::pki_types::ServerName::try_from(NODE1.server_name()).unwrap(), tcp,
        ).await.unwrap();
        let body = if read_publish {
            r#"{"query":"{ connRawEvents(filter: {sensor: \"src 1\"}, first: 1) { edges { node { time } } } }"}"#
        } else { r#"{"query":"{ ping }"}"# };
        let request = format!("POST /graphql HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", NODE1.server_name(), body.len());
        tls.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        while !String::from_utf8_lossy(&response).contains(if read_publish { "connRawEvents" } else { r#"{"data":{"ping":true}}"# }) {
            assert!(tls.read_buf(&mut response).await.unwrap() > 0, "GraphQL closed before answering ping");
        }
        let response = String::from_utf8(response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(!response.contains("errors"), "{response}");
        if read_publish { assert!(response.contains("1970-01-01"), "{response}"); }
    })
    .await;
}

// The current-thread client runtime owns every deadline. In the red version
// the server's only worker is blocked, so a timeout there could never fire.
#[allow(clippy::too_many_lines)]
fn exercise(workers: usize, repeats: usize, lookup_only: bool) {
    exercise_reads(workers, repeats, lookup_only, None);
}

#[allow(clippy::too_many_lines)]
fn exercise_reads(workers: usize, repeats: usize, lookup_only: bool, graphql: Option<&[ReadKind]>) {
    let server = Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .unwrap();
    let clients = Builder::new_current_thread().enable_all().build().unwrap();
    clients.block_on(async {
        let (harness, ingest_addr, ingest_token, ingest_task, graphql_addr, web, export_dir, exports) = server
            .spawn(async {
                let harness = setup_test_harness().await;
                insert_conn_raw_event(&harness.db.conn_store().unwrap(), BLOCKED_SENSOR, 10);
                insert_conn_raw_event(&harness.db.conn_store().unwrap(), OTHER_SENSOR, 10);
                harness
                    .db
                    .periodic_time_series_store()
                    .unwrap()
                    .append(
                        &gen_network_event_key(BLOCKED_SERIES, None, 10),
                        &gen_periodic_time_series_raw_event(),
                    )
                    .unwrap();
                let statistics = giganto_client::ingest::statistics::Statistics {
                    core: 0, period: 1, stats: Vec::new(), channels: Vec::new(),
                };
                let key = StorageKey::builder().start_key(BLOCKED_SENSOR)
                    .mid_key(Some(0_u32.to_be_bytes().to_vec())).end_key(10).build().key();
                harness.db.statistics_store().unwrap().append(&key, &bincode::serialize(&statistics).unwrap()).unwrap();
                let certs = build_test_certs();
                let bound = crate::comm::ingest::Server::new("[::1]:0".parse().unwrap(), &certs)
                    .bind()
                    .unwrap();
                let ingest_addr = bound.local_addr();
                let ingest_token = CancellationToken::new();
                let ingest_task = tokio::spawn(bound.run(
                    harness.db.clone(),
                    harness.pcap_sensors.clone(),
                    harness.ingest_sensors.clone(),
                    crate::comm::new_runtime_ingest_sensors(),
                    harness.stream_direct_channels.clone(),
                    None,
                    1,
                    build_test_tls_watch(&certs),
                    ingest_token.clone(),
                    TEST_DRAIN_REPORT_INTERVAL,
                ));
                let export_dir = tempfile::tempdir().unwrap();
                let exports = TaskTracker::new();
                let schema = Schema::build(
                    crate::graphql::Query::default(),
                    EmptyMutation,
                    EmptySubscription,
                )
                .data(harness.db.clone())
                .data(harness.ingest_sensors.clone())
                .data(crate::comm::new_peers_data(None).0)
                .data(export_dir.path().to_path_buf())
                .data(crate::graphql::NodeName("test".to_owned()))
                .data(exports.clone())
                .finish();
                let (graphql_addr, web) = loop {
                    let listener = std::net::TcpListener::bind("[::1]:0").unwrap();
                    let addr = listener.local_addr().unwrap();
                    drop(listener);
                    match crate::web::serve(schema.clone(), addr, Arc::clone(&certs), StdDuration::from_secs(1))
                        .await
                    {
                        Ok(web) => break (addr, web),
                        Err(error)
                            if error
                                .downcast_ref::<io::Error>()
                                .is_some_and(|error| error.kind() == io::ErrorKind::AddrInUse) => {}
                        Err(error) => panic!("start GraphQL listener: {error:#}"),
                    }
                };
                (
                    harness,
                    ingest_addr,
                    ingest_token,
                    ingest_task,
                    graphql_addr,
                    web,
                    export_dir,
                    exports,
                )
            })
            .await
            .unwrap();

        // A fresh client endpoint puts client I/O on this runtime too.
        let mut slow = TestClient::new(harness.server_addr, NODE1.server_name()).await;
        if repeats == 0 {
            use crate::storage::read::READ_PLACES;
            let gate = harness.db.gate_reads(BLOCKED_SENSOR, 0);
            let mut graphql_replies = Vec::new();
            if graphql.is_some() {
                for query in [
                    r#"{connRawEvents(filter:{sensor:"src1"},first:1){edges{cursor}}}"#,
                    r#"{export(exportType:"json",filter:{protocol:"conn",sensorId:"src1"})}"#,
                ] {
                    graphql_replies.push(tokio::spawn(graphql_request(graphql_addr, query)));
                }
                within("query and export occupying shared places", gate.wait_blocked(2)).await;
            }
            let mut replies = Vec::new();
            for _ in 0..READ_PLACES + 4 {
                replies.push(start_read(&mut slow, ReadKind::Lookup).await.unwrap());
            }
            within("all read places occupied", gate.wait_blocked(READ_PLACES)).await;
            assert_eq!(gate.blocked_count(), READ_PLACES);
            check_connections(
                &harness,
                ingest_addr,
                graphql_addr,
                "saturated read capacity",
                false,
            )
            .await;
            assert_eq!(gate.blocked_count(), READ_PLACES);
            gate.open();
            for response in &mut replies {
                assert!(
                    within(
                        "waiting read finishing after capacity returns",
                        receive_range_data::<Option<(i64, String, Vec<u8>)>>(response)
                    )
                    .await
                    .unwrap()
                    .is_some()
                );
            }
            for reply in graphql_replies {
                let response = within("GraphQL completing after capacity returns", reply).await.unwrap();
                assert!(response.get("errors").is_none(), "{response}");
            }
        }
        for _ in 0..repeats {
            let kinds: &[ReadKind] = if let Some(kinds) = graphql {
                kinds
            } else if lookup_only {
                &[ReadKind::Lookup]
            } else {
                &[
                    ReadKind::Lookup,
                    ReadKind::Range,
                    ReadKind::MultiSource,
                    ReadKind::Series,
                    ReadKind::Replay,
                ]
            };
            for &kind in kinds {
                let mut slow = TestClient::new(harness.server_addr, NODE1.server_name()).await;
                let gate_sensor = if matches!(kind, ReadKind::Series) {
                    BLOCKED_SERIES
                } else {
                    BLOCKED_SENSOR
                };
                let gate = harness.db.gate_reads(gate_sensor, if matches!(kind, ReadKind::Statistics) { 2 } else { 0 });
                let query_task = graphql.is_some().then(|| tokio::spawn(graphql_request(graphql_addr, match kind {
                    ReadKind::Paged => r#"{connRawEvents(filter:{sensor:"src1"},first:1){edges{node{time}}}}"#,
                    ReadKind::Search => r#"{searchConnRawEvents(filter:{sensor:"src1",times:["1970-01-01T00:00:00.000000010Z"]})}"#,
                    ReadKind::Union => r#"{networkRawEvents(filter:{sensor:"src1"},first:1){edges{cursor}}}"#,
                    ReadKind::Statistics => r#"{statistics(sensors:["src1"]){sensor stats{timestamp}}}"#,
                    ReadKind::PacketCounts => r#"{packetCounts(requestedSensor:"requested",requestTime:"1970-01-01T00:00:00Z",sensors:["src1"],localOnly:true){sensor count size}}"#,
                    ReadKind::Export => r#"{export(exportType:"json",filter:{protocol:"conn",sensorId:"src1"})}"#,
                    _ => unreachable!(),
                })));
                let response = if graphql.is_some() { None } else { start_read(&mut slow, kind).await };
                within(&format!("{kind:?} reaching the store gate"), gate.blocked()).await;

                check_connections(
                    &harness,
                    ingest_addr,
                    graphql_addr,
                    &format!("{kind:?} with {workers} workers"),
                    true,
                )
                .await;
                gate.open();
                within("unblocked response", async {
                    if let Some(query_task) = query_task {
                        let response = query_task.await.unwrap();
                        assert!(response.get("errors").is_none(), "{response}");
                        if matches!(kind, ReadKind::Export) {
                            let token = response["data"]["export"].as_str().unwrap();
                            let path = token.rsplit_once('@').unwrap().0;
                            loop {
                                if let Ok(contents) = std::fs::read_to_string(path) {
                                    assert_eq!(contents.lines().count(), 1);
                                    break;
                                }
                                tokio::task::yield_now().await;
                            }
                        }
                    } else if matches!(kind, ReadKind::Replay) {
                        let mut response = slow.conn.accept_uni().await.unwrap();
                        receive_time_series_generator_stream_start_message(&mut response)
                            .await
                            .unwrap();
                        assert!(
                            receive_time_series_generator_data(&mut response)
                                .await
                                .is_ok()
                        );
                        response.stop(0_u32.into()).unwrap();
                    } else if matches!(kind, ReadKind::Series) {
                        let mut response = response.unwrap();
                        assert!(
                            receive_range_data::<Option<(i64, String, Vec<f64>)>>(&mut response)
                                .await
                                .unwrap()
                                .is_some()
                        );
                    } else {
                        let mut response = response.unwrap();
                        assert!(
                            receive_range_data::<Option<(i64, String, Vec<u8>)>>(&mut response)
                                .await
                                .unwrap()
                                .is_some()
                        );
                    }
                })
                .await;
                slow.conn.close(0_u32.into(), b"done");
            }
        }
        slow.conn.close(0_u32.into(), b"done");
        harness.server_handle.token.cancel();
        ingest_token.cancel();
        within("publish drain", harness.server_handle.handle)
            .await
            .unwrap()
            .unwrap();
        within("ingest drain", ingest_task).await.unwrap().unwrap();
        web.shutdown().await.unwrap();
        exports.cancel_and_drain(StdDuration::from_secs(1)).await.unwrap();
        drop(export_dir);
    });
}

#[test]
fn blocked_publish_keeps_one_worker_responsive() {
    exercise(1, 1, false);
}

#[test]
fn blocked_publish_keeps_four_workers_responsive() {
    exercise(4, 5, false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn lookup_sends_first_part_before_reading_last_and_stops_after_disconnect() {
    use crate::storage::read::LOOKUP_KEYS;

    let harness = setup_test_harness().await;
    let times: Vec<_> = (0..i64::try_from(LOOKUP_KEYS * 3).unwrap()).collect();
    for time in &times {
        insert_conn_raw_event(&harness.db.conn_store().unwrap(), BLOCKED_SENSOR, *time);
    }
    let gate = harness.db.gate_reads(BLOCKED_SENSOR, 1);
    let (mut send, mut recv) = harness.publish.conn.open_bi().await.unwrap();
    send_range_data_request(
        &mut send,
        MessageCode::RawDataWithStatus,
        RequestRawData {
            kind: "conn".to_owned(),
            input: vec![(BLOCKED_SENSOR.to_owned(), times)],
        },
    )
    .await
    .unwrap();
    within("second group reaching the gate", gate.blocked()).await;
    let first = within(
        "first part while the next group is blocked",
        receive_range_data::<Option<(i64, String, Vec<u8>)>>(&mut recv),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(first.0, 0);
    assert_eq!(gate.calls(), 2);
    harness.publish.conn.close(0_u32.into(), b"done");
    harness.publish.conn.closed().await;
    within(
        "server observing the response stop",
        gate.response_stopped(),
    )
    .await;
    gate.open();
    harness.server_handle.shutdown().await;
    assert_eq!(gate.calls(), 2, "the last group must never be read");
    let db_path = harness.db.path().to_owned();
    drop(harness.db);
    Database::open(&db_path, &DbOptions::default())
        .expect("the drain released every database handle");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn empty_lookup_stops_after_disconnect_or_shutdown_and_drain_releases_database() {
    use crate::storage::read::LOOKUP_KEYS;

    for end in ["disconnect", "stop", "shutdown"] {
        let mut harness = setup_test_harness().await;
        let gate = harness.db.gate_reads(BLOCKED_SENSOR, 0);
        let times: Vec<_> = (0..i64::try_from(LOOKUP_KEYS * 3).unwrap()).collect();
        let (mut send, mut recv) = harness.publish.conn.open_bi().await.unwrap();
        send_range_data_request(
            &mut send,
            MessageCode::RawDataWithStatus,
            RequestRawData {
                kind: "conn".to_owned(),
                input: vec![(BLOCKED_SENSOR.to_owned(), times)],
            },
        )
        .await
        .unwrap();
        within("empty lookup reaching the store", gate.blocked()).await;
        if end == "shutdown" {
            harness.server_handle.token.cancel();
            // Cancellation must join the borrowed step, not detach it.
            use futures_util::FutureExt;
            assert!((&mut harness.server_handle.handle).now_or_never().is_none());
        } else if end == "stop" {
            recv.stop(0_u32.into()).unwrap();
            within(
                "small request after stopping the empty response",
                harness
                    .publish
                    .send_range_request::<(i64, String, Vec<u8>)>(
                        MessageCode::ReqRange,
                        RequestRange {
                            sensor: OTHER_SENSOR.to_owned(),
                            kind: "conn".to_owned(),
                            start: 0,
                            end: 100,
                            count: 1,
                        },
                    ),
            )
            .await;
        } else {
            harness.publish.conn.close(0_u32.into(), b"done");
            harness.publish.conn.closed().await;
        }
        if end != "shutdown" {
            // Local close completion and activity on another stream do not
            // establish that the server received the close or STOP_SENDING.
            within(
                "server observing the response stop",
                gate.response_stopped(),
            )
            .await;
        }
        gate.open();
        harness.server_handle.shutdown().await;
        assert_eq!(gate.calls(), 1, "an empty part still observes cancellation");
        let db_path = harness.db.path().to_owned();
        drop(harness.db);
        Database::open(&db_path, &DbOptions::default()).expect("the database lock was released");
    }
}

// The limit is process-wide by design. A child keeps other parallel tests'
// deliberately blocked reads from occupying this test's eight places.
#[test]
fn read_limit_bounds_store_work_and_keeps_connections_responsive() {
    const CHILD: &str = "GIGANTO_READ_LIMIT_TEST_CHILD";
    if std::env::var_os(CHILD).is_some() {
        exercise(1, 0, false);
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "comm::publish::tests::read_isolation::read_limit_bounds_store_work_and_keeps_connections_responsive", "--nocapture"])
        .env(CHILD, "1").output().unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn stalled_client_releases_all_read_places() {
    use crate::storage::read::all_places_available;

    // Exceed the QUIC send buffer plus the unread stream's receive window,
    // so the very first response write stays pending until the client reads.
    const RECORD_BYTES: usize = 16 * 1024 * 1024;
    let harness = setup_test_harness().await;
    let payload = bincode::serialize(&Log {
        kind: LOG_KIND.to_owned(),
        log: vec![0; RECORD_BYTES],
    })
    .unwrap();
    harness
        .db
        .log_store()
        .unwrap()
        .append(
            &gen_network_event_key(BLOCKED_SENSOR, Some(LOG_KIND), 0),
            &payload,
        )
        .unwrap();
    let gate = harness.db.gate_reads(BLOCKED_SENSOR, usize::MAX);
    let (mut send, mut recv) = harness.publish.conn.open_bi().await.unwrap();
    send_range_data_request(
        &mut send,
        MessageCode::ReqRange,
        RequestRange {
            sensor: BLOCKED_SENSOR.to_owned(),
            kind: LOG_KIND.to_owned(),
            start: 0,
            end: 10,
            count: 10,
        },
    )
    .await
    .unwrap();
    // Creating the iterator and reading the oversized first record are two
    // store calls. The client deliberately does not drain that record.
    within("first range part read", gate.wait_calls(2)).await;
    within(
        "all places released while the response stalls",
        all_places_available(),
    )
    .await;
    recv.stop(0_u32.into()).unwrap();
    harness.publish.conn.close(0_u32.into(), b"done");
    harness.server_handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn blocked_replay_releases_ingest_lock_and_preserves_snapshot_boundary() {
    let mut harness = setup_test_harness().await;
    let initial = insert_conn_stream(&harness.db, SENSOR_TIME_SERIES_GENERATOR_THREE, 100);
    let gate = harness.db.gate_reads(SENSOR_TIME_SERIES_GENERATOR_THREE, 0);
    send_stream_request(
        &mut harness.publish.send,
        StreamRequestPayload::TimeSeriesGenerator {
            record_type: RequestStreamRecord::Conn,
            request: conn_generator_request(600, 0),
        },
    )
    .await
    .unwrap();
    within("replay seek reaching the gate", gate.blocked()).await;
    let realtime = gen_conn_raw_event();
    within("store and notification while replay is blocked", async {
        store_conn_and_notify(
            &harness.db,
            &*harness.stream_direct_channels.read().await,
            200,
            &realtime,
        )
        .await;
    })
    .await;
    gate.open();
    let mut stream = harness.publish.conn.accept_uni().await.unwrap();
    receive_time_series_generator_stream_start_message(&mut stream)
        .await
        .unwrap();
    assert_next_conn(&mut stream, 100, &initial).await;
    assert_replay_end(&mut stream, 0).await;
    assert_next_conn(&mut stream, 200, &realtime).await;
    store_conn_and_notify(
        &harness.db,
        &*harness.stream_direct_channels.read().await,
        201,
        &realtime,
    )
    .await;
    assert_next_conn(&mut stream, 201, &realtime).await;
    stream.stop(0_u32.into()).unwrap();
    harness.publish.conn.close(0_u32.into(), b"done");
    harness.shutdown().await;
}

#[test]
fn blocked_lookup_keeps_four_workers_responsive() {
    exercise(4, 5, true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn malformed_range_keys_observe_disconnect_between_parts() {
    use crate::storage::read::RANGE_RECORDS;

    for code in [MessageCode::ReqRange, MessageCode::MultiSourceRange] {
        let harness = setup_test_harness().await;
        let store = harness.db.conn_store().unwrap();
        for index in 0..RANGE_RECORDS * 3 {
            let mut key = StorageKey::builder()
                .start_key(BLOCKED_SENSOR)
                .build()
                .key();
            key.push(0x81);
            key.extend_from_slice(&u16::try_from(index).unwrap().to_be_bytes());
            store.append(&key, b"invalid").unwrap();
        }
        let gate = harness.db.gate_reads(BLOCKED_SENSOR, RANGE_RECORDS / 2);
        let (mut send, _recv) = harness.publish.conn.open_bi().await.unwrap();
        if matches!(code, MessageCode::ReqRange) {
            send_range_data_request(
                &mut send,
                code,
                RequestRange {
                    sensor: BLOCKED_SENSOR.to_owned(),
                    kind: "conn".to_owned(),
                    start: i64::MIN,
                    end: 0,
                    count: usize::MAX,
                },
            )
            .await
            .unwrap();
        } else {
            send_range_data_request(
                &mut send,
                code,
                RequestMultiSourceRange {
                    kind: "conn".to_owned(),
                    sources: vec![(BLOCKED_SENSOR.to_owned(), i64::MIN)],
                    end: 0,
                    count: usize::MAX,
                },
            )
            .await
            .unwrap();
        }
        within("malformed keys reaching the store gate", gate.blocked()).await;
        harness.publish.conn.close(0_u32.into(), b"done");
        harness.publish.conn.closed().await;
        gate.open();
        harness.server_handle.shutdown().await;
        assert!(
            gate.calls() <= RANGE_RECORDS + 1,
            "a disconnected range read scanned {} raw records",
            gate.calls() - 1
        );
    }
}

async fn graphql_request(address: SocketAddr, query: &'static str) -> serde_json::Value {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let config = crate::server::tls_client_config(&build_test_certs()).unwrap();
    let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(
            rustls::pki_types::ServerName::try_from(NODE1.server_name()).unwrap(),
            tcp,
        )
        .await
        .unwrap();
    let body = serde_json::json!({"query": query}).to_string();
    let request = format!(
        "POST /graphql HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        NODE1.server_name(),
        body.len()
    );
    tls.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    loop {
        assert!(
            tls.read_buf(&mut response).await.unwrap() > 0,
            "GraphQL closed: {}",
            String::from_utf8_lossy(&response)
        );
        if let Some(offset) = response.windows(4).position(|bytes| bytes == b"\r\n\r\n")
            && let Ok(body) = serde_json::from_slice(&response[offset + 4..])
        {
            return body;
        }
    }
}

#[test]
fn blocked_graphql_and_export_keep_one_worker_responsive() {
    isolated_graphql_read(
        "comm::publish::tests::read_isolation::blocked_graphql_and_export_keep_one_worker_responsive",
        1,
        &[
            ReadKind::Paged,
            ReadKind::Search,
            ReadKind::Union,
            ReadKind::Statistics,
            ReadKind::PacketCounts,
        ],
    );
}

#[test]
fn blocked_graphql_and_export_keep_four_workers_responsive() {
    isolated_graphql_read(
        "comm::publish::tests::read_isolation::blocked_graphql_and_export_keep_four_workers_responsive",
        4,
        &[
            ReadKind::Paged,
            ReadKind::Search,
            ReadKind::Union,
            ReadKind::Statistics,
            ReadKind::PacketCounts,
        ],
    );
}

#[test]
fn blocked_export_keeps_one_worker_responsive() {
    isolated_graphql_read(
        "comm::publish::tests::read_isolation::blocked_export_keeps_one_worker_responsive",
        1,
        &[ReadKind::Export],
    );
}

#[test]
fn blocked_export_keeps_four_workers_responsive() {
    isolated_graphql_read(
        "comm::publish::tests::read_isolation::blocked_export_keeps_four_workers_responsive",
        4,
        &[ReadKind::Export],
    );
}

// Deliberately gated reads in parallel tests must not consume this test's
// shared places. An exact invocation already runs alone; the full suite uses
// a child with just this test, without changing any process-wide settings.
fn isolated_graphql_read(name: &str, workers: usize, kinds: &[ReadKind]) {
    if std::env::args().any(|argument| argument == name) {
        exercise_reads(workers, usize::from(!kinds.is_empty()), false, Some(kinds));
        return;
    }
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "test child {pid}: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
}

#[test]
fn read_limit_is_shared_by_queries_exports_and_publish() {
    isolated_graphql_read(
        "comm::publish::tests::read_isolation::read_limit_is_shared_by_queries_exports_and_publish",
        1,
        &[],
    );
}

#[test]
fn graphql_shutdown_stops_after_the_running_part() {
    use crate::{graphql::tests::TestSchema, storage::read::RANGE_RECORDS};

    let server = Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let clients = Builder::new_current_thread().enable_all().build().unwrap();
    clients.block_on(async {
        for accept in ["application/json", "multipart/mixed; boundary=graphql; subscriptionSpec=1.0"] {
        let fixture = TestSchema::new();
        {
            let store = fixture.db.conn_store().unwrap();
            for time in 0..i64::try_from(RANGE_RECORDS * 3).unwrap() {
                let key = StorageKey::builder()
                    .start_key(BLOCKED_SENSOR)
                    .end_key(time)
                    .build()
                    .key();
                store.append(&key, b"invalid").unwrap();
            }
        }
        let schema = fixture.schema.clone();
        let (address, web) = server
            .spawn(async move {
                loop {
                    let address = crate::test_ports::free_addr();
                    match crate::web::serve(
                        schema.clone(),
                        address,
                        build_test_certs(),
                        StdDuration::from_secs(30),
                    )
                    .await
                    {
                        Ok(web) => break (address, web),
                        Err(error)
                            if error
                                .downcast_ref::<io::Error>()
                                .is_some_and(|error| error.kind() == io::ErrorKind::AddrInUse) => {}
                        Err(error) => panic!("start GraphQL listener: {error:#}"),
                    }
                }
            })
            .await
            .unwrap();
        let gate = fixture.db.gate_reads(BLOCKED_SENSOR, 1);
        let query = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let config = crate::server::tls_client_config(&build_test_certs()).unwrap();
            let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
            let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect(
                    rustls::pki_types::ServerName::try_from(NODE1.server_name()).unwrap(),
                    tcp,
                )
                .await
                .unwrap();
            let body = serde_json::json!({"query": r#"{connRawEvents(filter:{sensor:"src1"},first:1){edges{cursor}}}"#}).to_string();
            let request = format!("POST /graphql HTTP/1.1\r\nHost: {}\r\nAccept: {accept}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", NODE1.server_name(), body.len());
            tls.write_all(request.as_bytes()).await.unwrap();
            let mut response = Vec::new();
            // Shutdown may end a multipart response without a closing TLS frame.
            let _result = tls.read_to_end(&mut response).await;
        });
        within("query entering its first part", gate.blocked()).await;
        let read_shutdown = web.read_shutdown_started();
        let shutdown = server.spawn(web.shutdown());
        // Observe the server processing shutdown before releasing the store.
        // TCP probes can race listener closure and wait for a retransmission.
        within("GraphQL read shutdown starting", read_shutdown.cancelled()).await;
        gate.open();
        within("GraphQL shutdown", shutdown).await.unwrap().unwrap();
        // A server that cancels the request may close without a GraphQL body.
        within("GraphQL request ending", query).await.unwrap();
        assert_eq!(
            gate.calls(),
            RANGE_RECORDS + 1,
            "shutdown must stop after iterator creation and the running part"
        );
        }
    });
}
