//! The telemetry an admitted connection carries: streams, batches and their
//! acknowledgements, over the entry's port or a pipe.

use giganto_client::publish::stream::RequestStreamRecord;
use senta_protocol::{
    connection::{Message, cbor},
    telemetry::{Ack, DroppedRange, OpenStream, RecordBatch, ResumeInfo, TelemetryMessage},
    telemetry_codes::DropReason,
};
use serde::{Deserialize, Serialize};
use tokio::io::DuplexStream;

use super::*;
use crate::{
    comm::endpoint::receiver::tests::{
        BASE, PROCESS_CREATE_CF, process_create, record_key, stored_seqs, stored_value, unaccepted,
        unconvertible, windows_event_log,
    },
    graphql::tests::TestSchema,
    storage::{
        SENSORS_CF,
        endpoint::{ENDPOINT_LOSSES_CF, ENDPOINT_STREAMS_CF},
    },
};

/// The endpoint id of the list entry `Running::start` lists the fake
/// endpoint's key under.
const ENDPOINT_ID: Uuid = Uuid::from_u128(1);
const STREAM: Uuid = Uuid::from_u128(0x5a);
const KEY_A: [u8; 32] = [0xa; 32];
const KEY_B: [u8; 32] = [0xb; 32];

/// A fake endpoint whose `hello` was admitted, speaking telemetry.
struct Telemetry<S> {
    stream: S,
    decoder: FrameDecoder,
}

impl Telemetry<EndpointStream> {
    /// Connects to `running` and completes the handshake, expecting
    /// `entry_id`.
    async fn connect(running: &Running, node: &Node, entry_id: Uuid) -> Self {
        let mut stream = running.connect(node.ca.root.pem()).await;
        handshake_expecting(&mut stream, entry_id).await;
        Self::new(stream)
    }
}

impl Telemetry<DuplexStream> {
    /// Serves a connection from the key `key` of `entry` over a pipe, and
    /// completes the handshake. The task ends when the connection does.
    async fn piped(
        entry: &Entry,
        key: [u8; 32],
        token: &CancellationToken,
    ) -> (Self, JoinHandle<()>) {
        let (mut side, mut entry_side) = tokio::io::duplex(SERVER_ACTIVE_RECEIVE_LIMIT as usize);
        let task = tokio::spawn({
            let entry = entry.clone();
            let token = token.clone();
            async move {
                let remote = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
                run_admitted_by_list(&mut entry_side, remote, key, entry, &token).await;
            }
        });
        let (_endpoint, hello) = hello(ENTRY_ID);
        side.write_all(hello.as_bytes())
            .await
            .expect("send the hello");
        let mut telemetry = Self::new(side);
        let (kind, _) = next_frame_of(&mut telemetry.stream, &mut telemetry.decoder).await;
        assert_eq!(kind, HelloAck::T);
        (telemetry, task)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Telemetry<S> {
    fn new(stream: S) -> Self {
        Self {
            stream,
            decoder: FrameDecoder::new(ENDPOINT_RECEIVE_LIMIT),
        }
    }

    async fn send_frame(&mut self, frame: &Frame) {
        self.stream
            .write_all(frame.as_bytes())
            .await
            .expect("send a frame");
        self.stream.flush().await.expect("flush");
    }

    async fn send(&mut self, message: &TelemetryMessage) {
        self.send_frame(&message.to_frame().expect("encode a message"))
            .await;
    }

    /// Returns the next telemetry message the entry sends.
    async fn next(&mut self) -> TelemetryMessage {
        loop {
            let (kind, payload) = next_frame_of(&mut self.stream, &mut self.decoder).await;
            if kind == Ping::T {
                continue;
            }
            let envelope = Envelope::parse(&payload).expect("an envelope");
            return TelemetryMessage::decode(envelope.t(), envelope.body())
                .expect("a telemetry message");
        }
    }

    async fn open_stream(&mut self, stream: Uuid) -> ResumeInfo {
        self.send(&TelemetryMessage::OpenStream(OpenStream { stream }))
            .await;
        match self.next().await {
            TelemetryMessage::ResumeInfo(info) => info,
            other => panic!("open_stream answered {other:?}"),
        }
    }

    async fn send_batch(&mut self, stream: Uuid, records: Vec<Vec<u8>>) {
        let batch = RecordBatch::new(stream, records).expect("a batch in size");
        self.send(&TelemetryMessage::RecordBatch(batch)).await;
    }

    /// Reads until the entry closes the connection, and returns the
    /// telemetry messages it sent before.
    async fn until_closed(&mut self) -> Vec<TelemetryMessage> {
        let mut received = Vec::new();
        tokio::time::timeout(IO_TIMEOUT, self.stream.read_to_end(&mut received))
            .await
            .expect("the entry closes the connection in time")
            .expect("the entry closes the connection cleanly");
        self.decoder.push(&received);
        let mut messages = Vec::new();
        while let Some(payload) = self.decoder.next_frame().expect("a frame within the limit") {
            let envelope = Envelope::parse(&payload).expect("an envelope");
            messages.push(
                TelemetryMessage::decode(envelope.t(), envelope.body())
                    .expect("a telemetry message"),
            );
        }
        messages
    }
}

fn ack(stream: Uuid, a: u64) -> TelemetryMessage {
    TelemetryMessage::Ack(Ack { stream, a })
}

fn stream_error(stream: Uuid, error: TelemetryError) -> TelemetryMessage {
    TelemetryMessage::ErrorMessage(ErrorMessage {
        stream: Some(stream),
        error,
    })
}

fn list_error(error: TelemetryError) -> TelemetryMessage {
    TelemetryMessage::ErrorMessage(ErrorMessage {
        stream: None,
        error,
    })
}

/// Waits until `condition` holds, yielding to the runtime and the blocking
/// threads in between.
async fn until(mut condition: impl FnMut() -> bool) {
    while !condition() {
        tokio::task::yield_now().await;
        std::thread::yield_now();
    }
}

/// Returns the response data of `query` on `schema`.
async fn graphql(schema: &TestSchema, query: &str) -> serde_json::Value {
    let response = schema.execute(query).await;
    assert!(response.errors.is_empty(), "{query}: {:?}", response.errors);
    response.data.into_json().expect("JSON data")
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One scene: storage, queries and the sensor sets.
async fn records_are_acknowledged_once_stored_and_read_as_the_endpoints_sensor() {
    let schema = TestSchema::new();
    let node = Node::new();
    let material = node.material(&node.cert, &node.ca.bundle_pem());
    let running = Running::start_on(
        material,
        DEFAULT_LEASE_LENGTH,
        schema.db.clone(),
        schema.ingest_sensors.clone(),
    )
    .await;
    running
        .apply(
            &full(
                1,
                vec![entry(1, endpoint_spki(&ENDPOINT_SEED), EntryState::Active)],
            ),
            ENTRY_ID,
        )
        .await
        .expect("the full list applies");
    let sensor = ENDPOINT_ID.to_string();

    let mut endpoint = Telemetry::connect(&running, &node, ENTRY_ID).await;
    assert_eq!(endpoint.open_stream(STREAM).await.a, 0);
    let (tx, mut rx) = crate::comm::stream_channel::stream_channel("durability".to_owned());
    running.stream_direct_channels.write().await.insert(
        semi_supervised_channel(&sensor, "durability", RequestStreamRecord::ProcessCreate),
        tx,
    );
    let gate = running.flows.controls().hold_next_sync();
    endpoint
        .send_batch(
            STREAM,
            vec![
                process_create(ENDPOINT_ID, STREAM, 1, BASE, "cmd.exe"),
                windows_event_log(ENDPOINT_ID, STREAM, 2, BASE + 1, "Security"),
            ],
        )
        .await;
    gate.entered().await;
    let listed_early = running.ingest_sensors.read().await.contains(&sensor);
    let live_early = running
        .runtime_ingest_sensors
        .read()
        .await
        .contains_key(&sensor);
    let notified_early = rx.try_recv().is_ok();
    let answered_early = futures_util::FutureExt::now_or_never(endpoint.next()).is_some();
    let readable = stored_seqs(&running.db, &sensor, STREAM);
    gate.release();
    assert!(!listed_early);
    assert!(!live_early);
    assert!(!notified_early, "no real-time notice before WAL sync");
    assert!(!answered_early, "no answer before WAL sync");
    assert_eq!(readable, [1]);
    assert_eq!(endpoint.next().await, ack(STREAM, 2));
    assert!(rx.try_recv().is_ok(), "notice is queued before the answer");
    // Acknowledged once stored, with the stream's state.
    assert_eq!(stored_seqs(&running.db, &sensor, STREAM), [1]);
    let state = running.db.endpoint_streams(ENTRY_ID).unwrap();
    assert_eq!(state.len(), 1);
    assert_eq!(state[0].1.a, 2);

    let data = graphql(
        &schema,
        &format!(
            "{{ processCreateEvents(filter: {{ sensor: \"{sensor}\" }}, first: 10) \
             {{ edges {{ node {{ image agentId }} }} }} }}"
        ),
    )
    .await;
    assert_eq!(
        data["processCreateEvents"]["edges"][0]["node"],
        serde_json::json!({ "image": "cmd.exe", "agentId": sensor })
    );
    let data = graphql(
        &schema,
        &format!(
            "{{ endpointWindowsEventLogEvents(filter: {{ sensor: \"{sensor}\" }}, first: 10) \
             {{ edges {{ node {{ channel }} }} }} }}"
        ),
    )
    .await;
    assert_eq!(
        data["endpointWindowsEventLogEvents"]["edges"][0]["node"]["channel"],
        "Security"
    );

    // The endpoint joined the sensor sets, and peers were told.
    let row = running
        .db
        .get_cf_for_test(SENSORS_CF, sensor.as_bytes())
        .unwrap()
        .expect("the sensors row");
    assert!(running.ingest_sensors.read().await.contains(&sensor));
    assert!(
        running
            .runtime_ingest_sensors
            .read()
            .await
            .contains_key(&sensor)
    );
    tokio::time::timeout(IO_TIMEOUT, running.sensor_change.notified())
        .await
        .expect("peers are told of the new sensor");

    // Its last connection closing takes it out of the runtime set, with its
    // row rewritten; it stays a sensor.
    endpoint.stream.shutdown().await.expect("send close_notify");
    assert!(
        endpoint.until_closed().await.is_empty(),
        "closed without a word"
    );
    tokio::time::timeout(IO_TIMEOUT, async {
        while running
            .runtime_ingest_sensors
            .read()
            .await
            .contains_key(&sensor)
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the runtime set loses the endpoint in time");
    let rewritten = running
        .db
        .get_cf_for_test(SENSORS_CF, sensor.as_bytes())
        .unwrap()
        .expect("the sensors row");
    assert!(rewritten > row, "written again with the close time");
    assert!(running.ingest_sensors.read().await.contains(&sensor));

    // A reconnecting connection that stores a batch adds it again.
    let mut endpoint = Telemetry::connect(&running, &node, ENTRY_ID).await;
    assert_eq!(endpoint.open_stream(STREAM).await.a, 2);
    endpoint
        .send_batch(
            STREAM,
            vec![process_create(ENDPOINT_ID, STREAM, 3, BASE + 2, "more.exe")],
        )
        .await;
    assert_eq!(endpoint.next().await, ack(STREAM, 3));
    assert!(
        running
            .runtime_ingest_sensors
            .read()
            .await
            .contains_key(&sensor)
    );
    drop(endpoint);
    running.stop().await;
}

#[tokio::test]
async fn a_batch_finding_no_free_key_is_not_acknowledged_and_its_resend_is_stored() {
    let node = Node::new();
    let material = node.material(&node.cert, &node.ca.bundle_pem());
    let dir = tempfile::tempdir().expect("tempdir");
    let db = Database::open(dir.path(), &DbOptions::default())
        .expect("open the database")
        .with_append_unique_max_probes(1);
    let sensor = ENDPOINT_ID.to_string();
    let taken = record_key(&sensor, BASE);
    let another = process_create(ENDPOINT_ID, Uuid::from_u128(0x77), 9, BASE, "another.exe");
    db.put_cf_for_test(PROCESS_CREATE_CF, &taken, &stored_value(&another))
        .unwrap();
    let ingest_sensors = crate::comm::new_ingest_sensors(&db);
    let running = Running::start_on(material, DEFAULT_LEASE_LENGTH, db, ingest_sensors).await;
    running
        .apply(
            &full(
                1,
                vec![entry(1, endpoint_spki(&ENDPOINT_SEED), EntryState::Active)],
            ),
            ENTRY_ID,
        )
        .await
        .expect("the full list applies");
    let record = process_create(ENDPOINT_ID, STREAM, 1, BASE, "cmd.exe");

    let mut endpoint = Telemetry::connect(&running, &node, ENTRY_ID).await;
    endpoint.open_stream(STREAM).await;
    endpoint.send_batch(STREAM, vec![record.clone()]).await;
    assert!(
        endpoint.until_closed().await.is_empty(),
        "closed without an ack"
    );
    assert!(
        stored_seqs(&running.db, &sensor, STREAM).is_empty(),
        "nothing is stored"
    );

    running
        .db
        .entries_for_test(PROCESS_CREATE_CF)
        .unwrap()
        .iter()
        .for_each(|(key, _)| assert_eq!(*key, taken));
    let store = running.db.process_create_store().unwrap();
    store.delete(&taken).unwrap();
    let mut endpoint = Telemetry::connect(&running, &node, ENTRY_ID).await;
    assert_eq!(endpoint.open_stream(STREAM).await.a, 0);
    endpoint.send_batch(STREAM, vec![record]).await;
    assert_eq!(endpoint.next().await, ack(STREAM, 1));
    assert_eq!(stored_seqs(&running.db, &sensor, STREAM), [1]);
    drop(endpoint);
    running.stop().await;
}

/// A `record_batch` past a size limit that still decodes.
#[derive(Serialize, Deserialize)]
struct OversizeBatch {
    #[serde(with = "cbor::uuid")]
    stream: Uuid,
    records: Vec<RecordBytes>,
}

struct RecordBytes(Vec<u8>);

impl Serialize for RecordBytes {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        cbor::bytes::serialize(&self.0, serializer)
    }
}

impl<'de> Deserialize<'de> for RecordBytes {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        cbor::bytes::deserialize(deserializer).map(Self)
    }
}

impl Message for OversizeBatch {
    const T: &'static str = RecordBatch::T;
}

/// An `open_stream` whose body is not one.
#[derive(Serialize, Deserialize)]
struct NotAnOpenStream(u8);

impl Message for NotAnOpenStream {
    const T: &'static str = OpenStream::T;
}

#[tokio::test]
async fn an_oversize_batch_is_too_large_and_a_malformed_body_closes() {
    let node = Node::new();
    let material = node.material(&node.cert, &node.ca.bundle_pem());
    let running = Running::start(material, Some(ENTRY_ID)).await;
    let mut endpoint = Telemetry::connect(&running, &node, ENTRY_ID).await;
    endpoint.open_stream(STREAM).await;

    let oversize = Frame::from_message(&OversizeBatch {
        stream: STREAM,
        records: vec![RecordBytes(vec![
            0;
            senta_protocol::telemetry::MAX_RECORD_LEN
                + 1
        ])],
    })
    .expect("encode the batch");
    endpoint.send_frame(&oversize).await;
    assert_eq!(
        endpoint.next().await,
        stream_error(STREAM, TelemetryError::TooLarge)
    );
    ping_pong(&mut endpoint.stream).await;

    let malformed = Frame::from_message(&NotAnOpenStream(7)).expect("encode the frame");
    endpoint.send_frame(&malformed).await;
    assert!(
        endpoint.until_closed().await.is_empty(),
        "a body that does not decode closes without a word"
    );
    running.stop().await;
}

#[tokio::test]
async fn a_call_that_panics_closes_its_connection_without_a_word() {
    let node = Node::new();
    let material = node.material(&node.cert, &node.ca.bundle_pem());
    let running = Running::start(material, Some(ENTRY_ID)).await;
    let sensor = ENDPOINT_ID.to_string();
    let record = process_create(ENDPOINT_ID, STREAM, 1, BASE, "a.exe");
    let mut endpoint = Telemetry::connect(&running, &node, ENTRY_ID).await;
    endpoint.open_stream(STREAM).await;

    // The connection task runs on this test's thread, so its log is caught.
    let (logs, guard) = crate::test_bootroot::capture_logs();
    running.flows.controls().panic_next_lock();
    endpoint.send_batch(STREAM, vec![record.clone()]).await;
    assert!(
        endpoint.until_closed().await.is_empty(),
        "closed without a word"
    );
    drop(guard);
    assert!(
        logs.contents().contains("handling a message failed"),
        "{}",
        logs.contents()
    );
    assert_eq!(stored_seqs(&running.db, &sensor, STREAM), [0_u64; 0]);

    // The streams are read again, and the resend is stored.
    let mut endpoint = Telemetry::connect(&running, &node, ENTRY_ID).await;
    assert_eq!(endpoint.open_stream(STREAM).await.a, 0);
    endpoint.send_batch(STREAM, vec![record]).await;
    assert_eq!(endpoint.next().await, ack(STREAM, 1));
    assert_eq!(stored_seqs(&running.db, &sensor, STREAM), [1]);
    drop(endpoint);
    running.stop().await;
}

#[tokio::test]
async fn the_stream_rules_hold_over_a_connection() {
    let node = Node::new();
    let material = node.material(&node.cert, &node.ca.bundle_pem());
    let running = Running::start(material, Some(ENTRY_ID)).await;
    let sensor = ENDPOINT_ID.to_string();
    let mut endpoint = Telemetry::connect(&running, &node, ENTRY_ID).await;
    endpoint.open_stream(STREAM).await;

    // A kind outside the hello_ack: what came before it is stored and
    // acknowledged, and the connection is kept.
    endpoint
        .send_batch(
            STREAM,
            vec![
                process_create(ENDPOINT_ID, STREAM, 1, BASE, "a.exe"),
                unaccepted(ENDPOINT_ID, STREAM, 2),
            ],
        )
        .await;
    assert_eq!(endpoint.next().await, ack(STREAM, 1));
    assert_eq!(
        endpoint.next().await,
        stream_error(STREAM, TelemetryError::UnsupportedKind)
    );
    ping_pong(&mut endpoint.stream).await;

    // A record that does not convert is a loss; the rest is stored.
    endpoint
        .send_batch(
            STREAM,
            vec![
                unconvertible(ENDPOINT_ID, STREAM, 2),
                process_create(ENDPOINT_ID, STREAM, 3, BASE + 3, "c.exe"),
            ],
        )
        .await;
    assert_eq!(endpoint.next().await, ack(STREAM, 3));
    assert_eq!(stored_seqs(&running.db, &sensor, STREAM), [1, 3]);
    assert_eq!(
        running
            .db
            .entries_for_test(ENDPOINT_LOSSES_CF)
            .unwrap()
            .len(),
        1
    );

    // A record naming another endpoint closes the connection and stores
    // nothing of its batch.
    endpoint
        .send_batch(
            STREAM,
            vec![
                process_create(ENDPOINT_ID, STREAM, 4, BASE + 4, "d.exe"),
                process_create(Uuid::from_u128(2), STREAM, 5, BASE + 5, "e.exe"),
            ],
        )
        .await;
    assert!(
        endpoint.until_closed().await.is_empty(),
        "closed without a word"
    );
    assert_eq!(stored_seqs(&running.db, &sensor, STREAM), [1, 3]);
    running.stop().await;
}

#[tokio::test]
async fn a_new_entry_id_moves_the_streams_or_changes_nothing() {
    let node = Node::new();
    let material = node.material(&node.cert, &node.ca.bundle_pem());
    let running = Running::start(material, Some(ENTRY_ID)).await;
    let entries = vec![entry(1, endpoint_spki(&ENDPOINT_SEED), EntryState::Active)];
    let mut endpoint = Telemetry::connect(&running, &node, ENTRY_ID).await;
    endpoint.open_stream(STREAM).await;
    endpoint
        .send_batch(
            STREAM,
            vec![process_create(ENDPOINT_ID, STREAM, 1, BASE, "a.exe")],
        )
        .await;
    assert_eq!(endpoint.next().await, ack(STREAM, 1));
    endpoint
        .send(&TelemetryMessage::DroppedRange(DroppedRange {
            stream: STREAM,
            from: 2,
            to: 3,
            reason: DropReason::BufferOverflow,
        }))
        .await;
    assert_eq!(endpoint.next().await, ack(STREAM, 3));

    // A change that cannot be stored changes nothing.
    let streams = running.db.entries_for_test(ENDPOINT_STREAMS_CF).unwrap();
    let losses = running.db.entries_for_test(ENDPOINT_LOSSES_CF).unwrap();
    assert_eq!(losses.len(), 1);
    running.db.fail_entry_id_writes_for_test(true);
    let refusal = running
        .apply(&full(2, entries.clone()), other_entry_id())
        .await
        .expect_err("the entry_id cannot be stored");
    assert!(
        matches!(&refusal.failure, ApplyFailure::Store(e)
            if format!("{e:#}").contains("injected failure writing the endpoint entry_id")),
        "{:?}",
        refusal.failure
    );
    running.db.fail_entry_id_writes_for_test(false);
    assert_eq!(running.list.state().entry_id, Some(ENTRY_ID));
    assert_eq!(running.list.state().version, Some(1));
    assert_eq!(running.flows.entry_id(), Some(ENTRY_ID));
    assert_eq!(running.db.endpoint_entry_id().unwrap(), Some(ENTRY_ID));
    assert_eq!(
        running.db.entries_for_test(ENDPOINT_STREAMS_CF).unwrap(),
        streams,
        "the stream states stay"
    );
    assert_eq!(
        running.db.entries_for_test(ENDPOINT_LOSSES_CF).unwrap(),
        losses,
        "the losses stay"
    );
    ping_pong(&mut endpoint.stream).await;

    running
        .apply(&full(2, entries), other_entry_id())
        .await
        .expect("the new entry_id applies");
    assert!(
        endpoint.until_closed().await.is_empty(),
        "closed without a word"
    );
    assert_eq!(running.flows.entry_id(), Some(other_entry_id()));
    assert!(
        running.db.endpoint_streams(ENTRY_ID).unwrap().is_empty(),
        "no stream state is stored"
    );
    assert!(
        running
            .db
            .entries_for_test(ENDPOINT_STREAMS_CF)
            .unwrap()
            .is_empty(),
        "the old entry_id's streams are gone"
    );
    assert_eq!(
        running
            .db
            .entries_for_test(ENDPOINT_LOSSES_CF)
            .unwrap()
            .len(),
        1,
        "its losses stay"
    );

    let mut endpoint = Telemetry::connect(&running, &node, other_entry_id()).await;
    assert_eq!(
        endpoint.open_stream(STREAM).await,
        ResumeInfo {
            stream: STREAM,
            a: 0,
            last_stored: None,
        },
        "a reconnecting endpoint's stream starts empty"
    );
    drop(endpoint);
    running.stop().await;
}

/// The node's list, database and streams, with endpoints 1 and 2 listed
/// under `KEY_A` and `KEY_B`, served over pipes.
struct Piped {
    list: Arc<EndpointList>,
    db: Database,
    flows: Arc<EndpointFlows>,
    entry: Entry,
    token: CancellationToken,
    _dir: TempDir,
}

impl Piped {
    async fn new(lease: Duration) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Database::open(dir.path(), &DbOptions::default()).expect("open the database");
        let list = Arc::new(EndpointList::new(lease));
        list.load_entry_id(&db);
        let flows = Arc::new(EndpointFlows::new(db.clone()));
        let entries = vec![
            entry(1, KEY_A, EntryState::Active),
            entry(2, KEY_B, EntryState::Active),
        ];
        list.apply(&encode(&full(1, entries)), &ENTRY_ID.to_string(), &flows)
            .await
            .expect("the full list applies");
        let entry = Entry::for_test(&list, &db, &flows);
        Self {
            list,
            db,
            flows,
            entry,
            token: CancellationToken::new(),
            _dir: dir,
        }
    }

    async fn connect(&self, key: [u8; 32]) -> (Telemetry<DuplexStream>, JoinHandle<()>) {
        Telemetry::piped(&self.entry, key, &self.token).await
    }
}

/// An update that closes a connection whose batch write is in progress
/// answers only after the write finished, and the batch is stored.
#[tokio::test]
async fn an_update_closing_a_connection_waits_for_its_batch_write() {
    let piped = Piped::new(DEFAULT_LEASE_LENGTH).await;
    let (mut a, task) = piped.connect(KEY_A).await;
    a.open_stream(STREAM).await;
    let gate = piped.flows.controls().hold_next_batch();
    a.send_batch(
        STREAM,
        vec![process_create(Uuid::from_u128(1), STREAM, 1, BASE, "a.exe")],
    )
    .await;
    gate.entered().await;

    let apply = tokio::spawn({
        let list = Arc::clone(&piped.list);
        let flows = Arc::clone(&piped.flows);
        async move {
            list.apply(
                &encode(&diff(1, 2, Vec::new(), vec![1])),
                &ENTRY_ID.to_string(),
                &flows,
            )
            .await
        }
    });
    until(|| piped.flows.controls().waiters() == 1).await;
    assert!(!apply.is_finished(), "the update waits for the write");
    assert!(
        stored_seqs(&piped.db, "00000000-0000-0000-0000-000000000001", STREAM).is_empty(),
        "nothing is stored"
    );

    gate.release();
    apply
        .await
        .expect("the update task joins")
        .expect("the diff applies");
    assert!(
        task.is_finished(),
        "the connection stopped before the update answered"
    );
    let sensor = Uuid::from_u128(1).to_string();
    assert_eq!(
        stored_seqs(&piped.db, &sensor, STREAM),
        [1],
        "the batch is stored"
    );
    assert_eq!(
        a.until_closed().await,
        [ack(STREAM, 1), list_error(TelemetryError::NotListed)]
    );
    assert_eq!(stored_seqs(&piped.db, &sensor, STREAM), [1]);
}

/// A lease expiry closes a connection whose call waits for the lock that
/// another endpoint's batch write holds: the confirmation that delivers it
/// answers once that write finished, and the waiting call writes nothing.
#[tokio::test(start_paused = true)]
async fn a_call_waiting_for_the_lock_of_a_closed_connection_writes_nothing() {
    const LEASE: Duration = Duration::from_secs(30);

    let piped = Piped::new(LEASE).await;
    let (mut a, a_task) = piped.connect(KEY_A).await;
    let (mut b, b_task) = piped.connect(KEY_B).await;
    let stream_b = Uuid::from_u128(0x5b);
    a.open_stream(STREAM).await;
    b.open_stream(stream_b).await;

    let gate = piped.flows.controls().hold_next_batch();
    b.send_batch(
        stream_b,
        vec![process_create(
            Uuid::from_u128(2),
            stream_b,
            1,
            BASE,
            "b.exe",
        )],
    )
    .await;
    gate.entered().await;
    a.send_batch(
        STREAM,
        vec![process_create(Uuid::from_u128(1), STREAM, 1, BASE, "a.exe")],
    )
    .await;
    until(|| piped.flows.controls().waiters() == 1).await;

    tokio::time::advance(LEASE).await;
    let confirm = tokio::spawn({
        let list = Arc::clone(&piped.list);
        async move { list.confirm(1).await }
    });
    until(|| piped.list.registered() == (0, 0)).await;
    assert!(
        !confirm.is_finished(),
        "the confirmation waits for the write"
    );

    gate.release();
    confirm.await.expect("the confirmation task joins");
    assert!(a_task.is_finished() && b_task.is_finished());
    let sensor_a = Uuid::from_u128(1).to_string();
    let sensor_b = Uuid::from_u128(2).to_string();
    assert_eq!(stored_seqs(&piped.db, &sensor_b, stream_b), [1]);
    assert!(
        stored_seqs(&piped.db, &sensor_a, STREAM).is_empty(),
        "the call of the closed connection wrote nothing"
    );
    let state = piped.db.endpoint_streams(ENTRY_ID).unwrap();
    let a_state = state
        .iter()
        .find(|((endpoint, _), _)| *endpoint == Uuid::from_u128(1))
        .map(|(_, state)| state.a);
    assert_eq!(a_state, Some(0));
    assert_eq!(
        a.until_closed().await,
        [list_error(TelemetryError::LeaseExpired)]
    );
    assert_eq!(
        b.until_closed().await,
        [ack(stream_b, 1), list_error(TelemetryError::LeaseExpired)]
    );
}

/// The node's GraphQL schema with an entry over its active list, telemetry
/// streams, database and sensor sets, listing endpoints 1 and 2 under
/// `KEY_A` and `KEY_B`, served over pipes: what customer data deletion and
/// the endpoint entry share on a node.
struct Deleting {
    schema: Arc<TestSchema>,
    entry: Entry,
    token: CancellationToken,
}

/// The endpoint the deletion tests delete, listed under `KEY_A`.
const DELETED: Uuid = Uuid::from_u128(1);
/// The endpoint the deletion tests keep, listed under `KEY_B`.
const KEPT: Uuid = Uuid::from_u128(2);
const STREAM_B: Uuid = Uuid::from_u128(0x5b);

impl Deleting {
    async fn new() -> Self {
        let schema = Arc::new(TestSchema::new_with_ingest_sensors(&[]));
        let entries = vec![
            entry(1, KEY_A, EntryState::Active),
            entry(2, KEY_B, EntryState::Active),
        ];
        schema
            .endpoint_list
            .apply(
                &encode(&full(1, entries)),
                &ENTRY_ID.to_string(),
                &schema.endpoint_flows,
            )
            .await
            .expect("the full list applies");
        let entry = Entry {
            stream_direct_channels: crate::comm::new_stream_direct_channels(),
            list: Arc::clone(&schema.endpoint_list),
            database: schema.db.clone(),
            flows: Arc::clone(&schema.endpoint_flows),
            sensors: Arc::new(EndpointSensors::new(
                schema.db.clone(),
                schema.ingest_sensors.clone(),
                schema.runtime_ingest_sensors.clone(),
                None,
            )),
        };
        Self {
            schema,
            entry,
            token: CancellationToken::new(),
        }
    }

    fn db(&self) -> &Database {
        &self.schema.db
    }

    async fn connect(&self, key: [u8; 32]) -> (Telemetry<DuplexStream>, JoinHandle<()>) {
        Telemetry::piped(&self.entry, key, &self.token).await
    }

    /// Serves a connection from `key` over a pipe that says `hello`, and
    /// returns what the entry sent it before it closed.
    async fn hello_answer(&self, key: [u8; 32]) -> Vec<TelemetryMessage> {
        let (mut side, mut entry_side) = tokio::io::duplex(SERVER_ACTIVE_RECEIVE_LIMIT as usize);
        let task = tokio::spawn({
            let entry = self.entry.clone();
            let token = self.token.clone();
            async move {
                let remote = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
                run_admitted_by_list(&mut entry_side, remote, key, entry, &token).await;
            }
        });
        let (_endpoint, hello) = hello(ENTRY_ID);
        side.write_all(hello.as_bytes())
            .await
            .expect("send the hello");
        let answer = Telemetry::new(side).until_closed().await;
        task.await.expect("the connection task joins");
        answer
    }

    /// Sends REview's deletion of `endpoint_ids` for `customer_id`, naming
    /// no service FQDN, and returns its answer.
    async fn delete(&self, customer_id: u32, endpoint_ids: &[Uuid]) -> String {
        delete_as_review(&self.schema, customer_id, endpoint_ids).await
    }

    /// Waits until the deletion job of `customer_id` has succeeded.
    async fn until_succeeded(&self, customer_id: u32) {
        tokio::time::timeout(IO_TIMEOUT, async {
            loop {
                let job = self
                    .db()
                    .customer_deletion_job_store()
                    .unwrap()
                    .get(customer_id)
                    .unwrap();
                if let Some(job) = job
                    && job.status != crate::storage::CustomerDataDeletionStatus::InProgress
                {
                    assert_eq!(
                        job.status,
                        crate::storage::CustomerDataDeletionStatus::Succeeded,
                        "{:?}",
                        job.error
                    );
                    return;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the deletion ends in time");
    }

    /// Returns whether a record of `endpoint_id` is stored at `timestamp` in
    /// `column_family`.
    fn has_record(&self, column_family: &str, endpoint_id: Uuid, timestamp: i64) -> bool {
        self.db()
            .get_cf_for_test(
                column_family,
                &record_key(&endpoint_id.to_string(), timestamp),
            )
            .unwrap()
            .is_some()
    }

    fn sensors_row(&self, endpoint_id: Uuid) -> Option<Vec<u8>> {
        self.db()
            .get_cf_for_test(SENSORS_CF, endpoint_id.to_string().as_bytes())
            .unwrap()
    }
}

/// Sends REview's deletion of `endpoint_ids` for `customer_id` to `schema`,
/// naming no service FQDN, and returns its answer.
async fn delete_as_review(schema: &TestSchema, customer_id: u32, endpoint_ids: &[Uuid]) -> String {
    let ids = endpoint_ids
        .iter()
        .map(|id| format!("\"{id}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let query = format!(
        r#"mutation {{ deleteCustomerData(serviceFqdnList: [], customerId: "{customer_id}",
            requestFromPeer: true, endpointIds: [{ids}]) }}"#
    );
    let response = schema
        .execute_as(Some(crate::graphql::caller::REVIEW_SERVICE), &query)
        .await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    response.data.into_json().expect("JSON data")["deleteCustomerData"]
        .as_str()
        .expect("a status")
        .to_owned()
}

/// REview deletes a customer whose endpoint is active and connected: the
/// endpoint is blocked first, its connection closed, and then its records,
/// its losses under every `entry_id`, its events, its last received time,
/// its stream states and its sensor entries go, while another endpoint's
/// data stays and its stream goes on. Sending the deletion again changes
/// nothing.
#[tokio::test]
#[allow(clippy::too_many_lines)] // One scene: what is deleted, what is kept.
async fn a_deleted_endpoint_is_blocked_then_all_its_data_goes() {
    let node = Deleting::new().await;
    let db = node.db().clone();
    let mut verdict = senta_protocol::telemetry::Record::from_bytes(&process_create(
        DELETED,
        STREAM,
        3,
        BASE + 2,
        "a.exe",
    ))
    .unwrap();
    verdict.kind = senta_protocol::telemetry::kind::ENDPOINT_VERDICT;
    verdict.body = senta_protocol::telemetry::RecordBody::encode(
        &crate::comm::endpoint::receiver::tests::verdict_body(),
    )
    .unwrap();
    let (mut a, a_task) = node.connect(KEY_A).await;
    a.open_stream(STREAM).await;
    a.send_batch(
        STREAM,
        vec![
            process_create(DELETED, STREAM, 1, BASE, "a.exe"),
            windows_event_log(DELETED, STREAM, 2, BASE + 1, "Security"),
            verdict.to_bytes().unwrap(),
        ],
    )
    .await;
    assert_eq!(a.next().await, ack(STREAM, 3));
    let (mut b, _b_task) = node.connect(KEY_B).await;
    b.open_stream(STREAM_B).await;
    b.send_batch(
        STREAM_B,
        vec![process_create(KEPT, STREAM_B, 1, BASE, "b.exe")],
    )
    .await;
    assert_eq!(b.next().await, ack(STREAM_B, 1));

    // A loss under an `entry_id` the node had before, and an event each.
    let earlier_entry = Uuid::from_u128(0xea71);
    for endpoint_id in [DELETED, KEPT] {
        db.write_endpoint_batch(crate::storage::endpoint::EndpointBatch {
            entry_id: earlier_entry,
            received_ns: BASE,
            changes: vec![crate::storage::endpoint::EndpointChange::Loss {
                endpoint_id,
                stream: STREAM,
                from: 1,
                to: 3,
                reason: crate::storage::endpoint::LossReason::Dropped,
                detail: "queue_full".to_owned(),
            }],
            received_from: Vec::new(),
        })
        .expect("write a loss");
        db.append_endpoint_duplicate_key(
            BASE,
            endpoint_id,
            &crate::storage::endpoint::DuplicateKeyEvent {
                spki_sha256: [1; 32],
                addresses: vec!["192.0.2.1".parse().unwrap()],
                replacements: 4,
            },
        )
        .expect("write an event");
    }
    let deleted = DELETED.to_string();
    assert!(node.schema.ingest_sensors.read().await.contains(&deleted));
    assert!(
        node.schema
            .runtime_ingest_sensors
            .read()
            .await
            .contains_key(&deleted)
    );

    assert_eq!(node.delete(7, &[DELETED]).await, "ACCEPTED");
    assert!(db.is_endpoint_blocked(DELETED).unwrap());
    assert_eq!(
        a.until_closed().await,
        [list_error(TelemetryError::NotListed)]
    );
    // The closed connection's teardown, its `EndpointSensors::remove`
    // included, has run once the task ends.
    a_task.await.expect("the connection task joins");
    node.until_succeeded(7).await;

    let assert_deleted = || {
        assert!(!node.has_record("endpoint verdict", DELETED, BASE + 2));
        assert!(!node.has_record(PROCESS_CREATE_CF, DELETED, BASE));
        assert!(!node.has_record("endpoint windows event log", DELETED, BASE + 1));
        assert!(node.has_record(PROCESS_CREATE_CF, KEPT, BASE));
        let losses = db.endpoint_losses_since(-1).unwrap();
        assert!(!losses.is_empty(), "the other endpoint's losses stay");
        assert!(losses.iter().all(|loss| loss.endpoint_id == KEPT));
        let events = db.endpoint_events_since(-1).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].endpoint_id, KEPT);
        let (last_received, _) = db.endpoint_last_received(None, 10).unwrap();
        assert_eq!(
            last_received.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            [KEPT]
        );
        let streams = db.endpoint_streams(ENTRY_ID).unwrap();
        assert_eq!(streams.len(), 1);
        assert_eq!(streams[0].0, (KEPT, STREAM_B));
        assert_eq!(node.sensors_row(DELETED), None, "not written back");
        assert!(node.sensors_row(KEPT).is_some());
        assert!(!db.holds_endpoint_data(&[DELETED]).unwrap());
    };
    assert_deleted();
    assert!(!node.schema.ingest_sensors.read().await.contains(&deleted));
    assert!(
        !node
            .schema
            .runtime_ingest_sensors
            .read()
            .await
            .contains_key(&deleted)
    );
    assert!(
        node.schema
            .ingest_sensors
            .read()
            .await
            .contains(&KEPT.to_string())
    );

    // The other endpoint's stream stays open: its connection goes on
    // sending on it without opening it again.
    b.send_batch(
        STREAM_B,
        vec![process_create(KEPT, STREAM_B, 2, BASE + 1, "b.exe")],
    )
    .await;
    assert_eq!(b.next().await, ack(STREAM_B, 2));
    assert_eq!(stored_seqs(&db, &KEPT.to_string(), STREAM_B), [1, 2]);

    // The deleted endpoint cannot come back.
    assert_eq!(
        node.hello_answer(KEY_A).await,
        [list_error(TelemetryError::NotListed)]
    );

    // The same deletion again ends where the first did.
    assert_eq!(node.delete(7, &[DELETED]).await, "ALREADY_COMPLETED");
    assert_deleted();
    assert_eq!(
        db.endpoint_deletion_job(7).unwrap(),
        Some(vec![DELETED]),
        "the job's endpoint ids are stored"
    );
}

/// A batch write in progress when the deletion arrives finishes before the
/// request is answered and before anything is deleted, and is then deleted
/// with the rest; nothing of the endpoint is written after it.
#[tokio::test]
async fn deletion_waits_for_a_batch_write_in_progress() {
    let node = Deleting::new().await;
    let db = node.db().clone();
    let (mut a, a_task) = node.connect(KEY_A).await;
    a.open_stream(STREAM).await;
    let gate = node.schema.endpoint_flows.controls().hold_next_batch();
    a.send_batch(
        STREAM,
        vec![process_create(DELETED, STREAM, 1, BASE, "a.exe")],
    )
    .await;
    gate.entered().await;

    let deletion = tokio::spawn({
        let schema = Arc::clone(&node.schema);
        async move { delete_as_review(&schema, 8, &[DELETED]).await }
    });
    until(|| node.schema.endpoint_flows.controls().waiters() == 1).await;
    assert!(!deletion.is_finished(), "the block waits for the write");
    assert!(db.is_endpoint_blocked(DELETED).unwrap(), "stored first");
    assert_eq!(
        db.customer_deletion_job_store().unwrap().get(8).unwrap(),
        None,
        "nothing is judged before the block is complete"
    );

    gate.release();
    assert_eq!(deletion.await.expect("the deletion task joins"), "ACCEPTED");
    assert_eq!(
        a.until_closed().await,
        [ack(STREAM, 1), list_error(TelemetryError::NotListed)]
    );
    a_task.await.expect("the connection task joins");
    node.until_succeeded(8).await;
    assert!(
        stored_seqs(&db, &DELETED.to_string(), STREAM).is_empty(),
        "the batch written before the block is deleted"
    );
    assert!(
        db.endpoint_streams(ENTRY_ID).unwrap().is_empty(),
        "its stream state is deleted"
    );
    assert_eq!(node.sensors_row(DELETED), None);
    assert!(
        !node
            .schema
            .ingest_sensors
            .read()
            .await
            .contains(&DELETED.to_string()),
        "the batch stored before the block added the endpoint to no set"
    );
}

/// A connection whose endpoint is blocked before the block has closed it
/// writes nothing more: its next batch is not stored or acknowledged, and
/// the connection is closed.
#[tokio::test]
async fn a_connection_of_a_blocked_endpoint_writes_nothing() {
    let node = Deleting::new().await;
    let (mut a, a_task) = node.connect(KEY_A).await;
    a.open_stream(STREAM).await;
    node.db()
        .block_endpoints(&[DELETED], 1)
        .expect("store the block");
    a.send_batch(
        STREAM,
        vec![process_create(DELETED, STREAM, 1, BASE, "a.exe")],
    )
    .await;
    assert!(a.until_closed().await.is_empty(), "closed without a word");
    a_task.await.expect("the connection task joins");
    assert!(
        stored_seqs(node.db(), &DELETED.to_string(), STREAM).is_empty(),
        "nothing is stored"
    );
    let streams = node.db().endpoint_streams(ENTRY_ID).unwrap();
    assert_eq!(streams.len(), 1);
    assert_eq!(streams[0].1.a, 0, "nothing acknowledged");
}

/// REview's confirmation was applied but its response lost, so the node
/// still holds the endpoint active with a live lease when the deletion
/// arrives, before the diff removing it: once deleted, the endpoint writes
/// nothing again, however the lease is kept up.
#[tokio::test]
async fn an_endpoint_still_active_in_the_list_writes_nothing_after_deletion() {
    let node = Deleting::new().await;
    let db = node.db().clone();
    assert!(node.schema.endpoint_list.confirm(1).await.ready);
    let (mut a, a_task) = node.connect(KEY_A).await;
    a.open_stream(STREAM).await;
    a.send_batch(
        STREAM,
        vec![process_create(DELETED, STREAM, 1, BASE, "a.exe")],
    )
    .await;
    assert_eq!(a.next().await, ack(STREAM, 1));

    assert_eq!(node.delete(9, &[DELETED]).await, "ACCEPTED");
    assert_eq!(
        a.until_closed().await,
        [list_error(TelemetryError::NotListed)]
    );
    a_task.await.expect("the connection task joins");
    node.until_succeeded(9).await;

    for _ in 0..2 {
        assert!(node.schema.endpoint_list.confirm(1).await.ready);
        assert_eq!(
            node.hello_answer(KEY_A).await,
            [list_error(TelemetryError::NotListed)]
        );
    }
    assert!(
        stored_seqs(&db, &DELETED.to_string(), STREAM).is_empty(),
        "no record is written again"
    );
    assert!(!db.holds_endpoint_data(&[DELETED]).unwrap());
    assert_eq!(node.sensors_row(DELETED), None);
}

#[tokio::test]
async fn malformed_host_state_is_a_loss_and_the_next_record_is_stored() {
    use crate::comm::endpoint::receiver::tests::{
        header, host_state_body, host_state_record, invalid_host_state_bodies,
    };
    use crate::storage::endpoint::{LossReason, endpoint_loss_key};

    let node = Node::new();
    let running = Running::start(
        node.material(&node.cert, &node.ca.bundle_pem()),
        Some(ENTRY_ID),
    )
    .await;
    running
        .apply(
            &full(
                1,
                vec![entry(1, endpoint_spki(&ENDPOINT_SEED), EntryState::Active)],
            ),
            ENTRY_ID,
        )
        .await
        .unwrap();
    let mut endpoint = Telemetry::connect(&running, &node, ENTRY_ID).await;
    endpoint.open_stream(STREAM).await;
    for (i, body) in invalid_host_state_bodies().into_iter().enumerate() {
        let seq = u64::try_from(i).unwrap() * 2 + 1;
        let bad = host_state_record(header(ENDPOINT_ID, STREAM, seq, BASE), 1300, body);
        let good = host_state_record(
            header(
                ENDPOINT_ID,
                STREAM,
                seq + 1,
                BASE + i64::try_from(i).unwrap(),
            ),
            1300,
            host_state_body(1),
        );
        endpoint
            .send_batch(STREAM, vec![bad.clone(), good.clone()])
            .await;
        assert_eq!(endpoint.next().await, ack(STREAM, seq + 1));
        let stored = running.db.entries_for_test("endpoint host state").unwrap();
        assert_eq!(stored.len(), i + 1, "only the valid record is stored");
        assert_eq!(stored.last().unwrap().1, stored_value(&good));
        let losses = running.db.entries_for_test(ENDPOINT_LOSSES_CF).unwrap();
        assert_eq!(losses.len(), i + 1);
        let (key, value) = losses.last().unwrap();
        let received = i64::from_be_bytes(key[key.len() - 8..].try_into().unwrap());
        assert_eq!(
            *key,
            endpoint_loss_key(
                ENTRY_ID,
                ENDPOINT_ID,
                STREAM,
                seq,
                seq,
                LossReason::ConversionFailure,
                received
            )
            .as_slice()
        );
        let reason = crate::comm::endpoint::convert::convert(
            senta_protocol::telemetry::Record::from_bytes(&bad).unwrap(),
        )
        .unwrap_err()
        .to_string();
        assert_eq!(*value, reason.as_bytes());
    }
    endpoint.stream.shutdown().await.unwrap();
    assert_eq!(
        endpoint.until_closed().await,
        Vec::<TelemetryMessage>::new()
    );
    running.stop().await;
}

#[tokio::test]
async fn depth_kinds_and_large_amsi_are_stored_and_bad_hash_is_a_loss_over_a_pipe() {
    use crate::comm::endpoint::receiver::tests::{
        amsi_body, depth_records, header, host_state_record, invalid_amsi_body,
    };
    let node = Piped::new(DEFAULT_LEASE_LENGTH).await;
    let (mut telemetry, task) = node.connect(KEY_A).await;
    telemetry.open_stream(STREAM).await;
    let records = depth_records(ENDPOINT_ID, STREAM);
    telemetry.send_batch(STREAM, records.clone()).await;
    assert_eq!(telemetry.next().await, ack(STREAM, 5));
    for (bytes, family) in records.iter().zip([
        "sysmon service state change",
        "sysmon config change",
        "sysmon error",
        "endpoint amsi",
        "endpoint etw",
    ]) {
        assert_eq!(
            node.db.entries_for_test(family).unwrap(),
            vec![(
                record_key(&ENDPOINT_ID.to_string(), BASE),
                stored_value(bytes)
            )],
            "{family}"
        );
    }
    let bad = host_state_record(
        header(ENDPOINT_ID, STREAM, 6, BASE + 1),
        1001,
        invalid_amsi_body(),
    );
    let content: Vec<_> = (0..131_072)
        .map(|i| u8::try_from(i % 256).unwrap())
        .collect();
    let next = host_state_record(
        header(ENDPOINT_ID, STREAM, 7, BASE + 2),
        1001,
        amsi_body(Some(content.clone())),
    );
    telemetry.send_batch(STREAM, vec![bad, next.clone()]).await;
    assert_eq!(telemetry.next().await, ack(STREAM, 7));
    let rows = node.db.entries_for_test("endpoint amsi").unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows[1],
        (
            record_key(&ENDPOINT_ID.to_string(), BASE + 2),
            stored_value(&next)
        )
    );
    let stored: giganto_client::ingest::log::Amsi = bincode::deserialize(&rows[1].1).unwrap();
    assert_eq!(stored.content_bytes, Some(content));
    let losses = node.db.entries_for_test(ENDPOINT_LOSSES_CF).unwrap();
    assert_eq!(losses.len(), 1);
    let mut prefix =
        crate::storage::endpoint::endpoint_stream_key(ENTRY_ID, ENDPOINT_ID, STREAM).to_vec();
    prefix.extend_from_slice(&6_u64.to_be_bytes());
    prefix.extend_from_slice(&6_u64.to_be_bytes());
    prefix.push(crate::storage::endpoint::LossReason::ConversionFailure.code());
    assert!(losses[0].0.starts_with(&prefix));
    node.token.cancel();
    drop(telemetry);
    task.await.unwrap();
}

fn host_state_channel(
    target: &str,
    publisher: &str,
) -> crate::comm::stream_channel_key::StreamChannelKey {
    semi_supervised_channel(target, publisher, RequestStreamRecord::EndpointHostState)
}

fn semi_supervised_channel(
    target: &str,
    publisher: &str,
    record_type: RequestStreamRecord,
) -> crate::comm::stream_channel_key::StreamChannelKey {
    crate::comm::stream_channel_key::StreamChannelKey::SemiSupervised {
        publisher_sensor: publisher.to_string(),
        target_sensor: target.to_string(),
        record_type,
    }
}

fn assert_host_state_frame(frame: &[u8], time: i64, sensor: &str, value: &[u8]) {
    assert_endpoint_frame(frame, time, sensor, value);
    let _: giganto_client::ingest::host_state::HostState = bincode::deserialize(value).unwrap();
}

/// Asserts that `frame` is the semi-supervised frame of `value` stored at
/// `time` from `sensor`.
fn assert_endpoint_frame(frame: &[u8], time: i64, sensor: &str, value: &[u8]) {
    let mut expected = time.to_le_bytes().to_vec();
    let sensor = bincode::serialize(sensor).unwrap();
    expected.extend_from_slice(&u32::try_from(sensor.len()).unwrap().to_le_bytes());
    expected.extend_from_slice(&sensor);
    expected.extend_from_slice(&u32::try_from(value.len()).unwrap().to_le_bytes());
    expected.extend_from_slice(value);
    assert_eq!(frame, expected);
}

#[tokio::test]
async fn host_state_notifications_are_queued_before_ack_with_shifted_storage_keys() {
    use giganto_client::publish::stream::STREAM_REQUEST_ALL_SENSOR;

    use crate::comm::endpoint::receiver::tests::{header, host_state_body, host_state_record};
    use crate::comm::stream_channel::stream_channel;

    let node = Node::new();
    let running = Running::start(
        node.material(&node.cert, &node.ca.bundle_pem()),
        Some(ENTRY_ID),
    )
    .await;
    let sensor = ENDPOINT_ID.to_string();
    let (tx, mut rx) = stream_channel("test".to_string());
    let (all_tx, mut all_rx) = stream_channel("test".to_string());
    let (other_tx, mut other_rx) = stream_channel("test".to_string());
    let (closed_tx, closed_rx) = stream_channel("test".to_string());
    drop(closed_rx);
    let closed_key = host_state_channel(&sensor, "closed");
    {
        let mut channels = running.stream_direct_channels.write().await;
        channels.insert(host_state_channel(&sensor, "specific"), tx);
        channels.insert(host_state_channel(STREAM_REQUEST_ALL_SENSOR, "all"), all_tx);
        channels.insert(
            host_state_channel(&Uuid::from_u128(2).to_string(), "other"),
            other_tx,
        );
        channels.insert(closed_key.clone(), closed_tx);
    }
    let mut endpoint = Telemetry::connect(&running, &node, ENTRY_ID).await;
    endpoint.open_stream(STREAM).await;
    let records: Vec<_> = (1..=2)
        .map(|part| {
            host_state_record(
                header(ENDPOINT_ID, STREAM, u64::from(part), BASE),
                1300,
                host_state_body(part),
            )
        })
        .collect();
    endpoint.send_batch(STREAM, records.clone()).await;
    assert_eq!(endpoint.next().await, ack(STREAM, 2));
    // try_recv after the wire ACK proves enqueueing happened before the ACK.
    for (i, record) in records.iter().enumerate() {
        let value = stored_value(record);
        let time = BASE + i64::try_from(i).unwrap();
        assert_host_state_frame(&rx.try_recv().unwrap(), time, &sensor, &value);
        assert_host_state_frame(&all_rx.try_recv().unwrap(), time, &sensor, &value);
        assert_eq!(
            running
                .db
                .get_cf_for_test("endpoint host state", &record_key(&sensor, time))
                .unwrap(),
            Some(value)
        );
    }
    assert!(other_rx.try_recv().is_err());
    assert!(
        !running
            .stream_direct_channels
            .read()
            .await
            .contains_key(&closed_key)
    );

    // The framework must not publish another endpoint kind even to a channel
    // for HostState on this endpoint.
    endpoint
        .send_batch(
            STREAM,
            vec![windows_event_log(ENDPOINT_ID, STREAM, 3, BASE, "System")],
        )
        .await;
    assert_eq!(endpoint.next().await, ack(STREAM, 3));
    assert!(rx.try_recv().is_err());
    assert!(all_rx.try_recv().is_err());
    assert_eq!(
        running
            .db
            .entries_for_test("endpoint windows event log")
            .unwrap()
            .len(),
        1
    );

    let other_id = Uuid::from_u128(2);
    let value = super::deliver_host_state(
        &running.db,
        running.stream_direct_channels.clone(),
        other_id,
        BASE,
    )
    .await;
    assert_host_state_frame(
        &all_rx.try_recv().unwrap(),
        BASE,
        &other_id.to_string(),
        &value,
    );
    assert_host_state_frame(
        &other_rx.try_recv().unwrap(),
        BASE,
        &other_id.to_string(),
        &value,
    );
    assert!(rx.try_recv().is_err());
    running.stop().await;
}

#[tokio::test]
async fn host_state_retries_enqueue_nothing_and_later_batches_shift_keys() {
    use crate::comm::endpoint::receiver::tests::{header, host_state_body, host_state_record};
    use crate::comm::stream_channel::stream_channel;

    let node = Node::new();
    let running = Running::start(
        node.material(&node.cert, &node.ca.bundle_pem()),
        Some(ENTRY_ID),
    )
    .await;
    let sensor = ENDPOINT_ID.to_string();
    let (tx, mut rx) = stream_channel("test".to_string());
    running
        .stream_direct_channels
        .write()
        .await
        .insert(host_state_channel(&sensor, "subscriber"), tx);
    let mut endpoint = Telemetry::connect(&running, &node, ENTRY_ID).await;
    endpoint.open_stream(STREAM).await;
    let record = host_state_record(
        header(ENDPOINT_ID, STREAM, 1, BASE),
        1300,
        host_state_body(1),
    );
    endpoint.send_batch(STREAM, vec![record.clone()]).await;
    assert_eq!(endpoint.next().await, ack(STREAM, 1));
    assert_host_state_frame(
        &rx.try_recv().unwrap(),
        BASE,
        &sensor,
        &stored_value(&record),
    );

    // Retrying an acknowledged batch stores nothing and sends no duplicates.
    endpoint.send_batch(STREAM, vec![record]).await;
    assert_eq!(endpoint.next().await, ack(STREAM, 1));
    assert!(rx.try_recv().is_err());
    assert_eq!(
        running
            .db
            .entries_for_test("endpoint host state")
            .unwrap()
            .len(),
        1
    );

    // A later batch uses the next free key and enqueues only its own record.
    let record = host_state_record(
        header(ENDPOINT_ID, STREAM, 2, BASE),
        1300,
        host_state_body(2),
    );
    let value = stored_value(&record);
    endpoint.send_batch(STREAM, vec![record]).await;
    assert_eq!(endpoint.next().await, ack(STREAM, 2));
    assert_host_state_frame(&rx.try_recv().unwrap(), BASE + 1, &sensor, &value);
    assert!(rx.try_recv().is_err());
    assert_eq!(
        running
            .db
            .get_cf_for_test("endpoint host state", &record_key(&sensor, BASE + 1))
            .unwrap(),
        Some(value)
    );
    running.stop().await;
}

#[tokio::test]
async fn failed_blocked_and_stopped_host_state_batches_enqueue_nothing() {
    use crate::comm::endpoint::receiver::tests::{header, host_state_body, host_state_record};
    use crate::comm::stream_channel::stream_channel;

    for mode in ["failed", "blocked", "stopped"] {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        db.replace_endpoint_entry_id(ENTRY_ID, None).unwrap();
        let mut session = Session::for_test(&db);
        session.receiver = Some(ReceiverConnection::new(
            ENDPOINT_ID,
            convert::accepted_kinds(),
        ));
        assert!(matches!(
            session
                .message_for_test(TelemetryMessage::OpenStream(OpenStream { stream: STREAM }))
                .await,
            Next::Reply(_)
        ));
        let (tx, mut rx) = stream_channel("test".to_string());
        session.stream_direct_channels.write().await.insert(
            host_state_channel(&ENDPOINT_ID.to_string(), "subscriber"),
            tx,
        );
        match mode {
            "failed" => session.flows.controls().fail_writes(true),
            "blocked" => {
                db.block_endpoints(&[ENDPOINT_ID], 1).unwrap();
            }
            "stopped" => session.stop.cancel(),
            _ => unreachable!(),
        }
        let record = host_state_record(
            header(ENDPOINT_ID, STREAM, 1, BASE),
            1300,
            host_state_body(1),
        );
        let next = session
            .message_for_test(TelemetryMessage::RecordBatch(
                RecordBatch::new(STREAM, vec![record]).unwrap(),
            ))
            .await;
        if mode == "stopped" {
            assert!(matches!(next, Next::Stopped));
        }
        if mode == "blocked" {
            assert!(matches!(next, Next::Close));
        }
        assert!(rx.try_recv().is_err(), "{mode}");
        assert!(
            db.entries_for_test("endpoint host state")
                .unwrap()
                .is_empty(),
            "{mode}"
        );
    }
}

/// The stream record each raw-data column family's records are forwarded as,
/// as the issue that introduced the forwarding lists them.
const FORWARDED: [(&str, RequestStreamRecord); 33] = [
    ("process create", RequestStreamRecord::ProcessCreate),
    ("file create time", RequestStreamRecord::FileCreateTime),
    ("network connect", RequestStreamRecord::NetworkConnect),
    ("process terminate", RequestStreamRecord::ProcessTerminate),
    ("driver load", RequestStreamRecord::DriverLoad),
    ("image load", RequestStreamRecord::ImageLoad),
    (
        "create remote thread",
        RequestStreamRecord::CreateRemoteThread,
    ),
    ("raw access read", RequestStreamRecord::RawAccessRead),
    ("process access", RequestStreamRecord::ProcessAccess),
    ("file create", RequestStreamRecord::FileCreate),
    (
        "registry object add del",
        RequestStreamRecord::RegistryObjectAddDel,
    ),
    ("registry value set", RequestStreamRecord::RegistryValueSet),
    (
        "registry key rename",
        RequestStreamRecord::RegistryKeyRename,
    ),
    (
        "file create stream hash",
        RequestStreamRecord::FileCreateStreamHash,
    ),
    ("pipe event", RequestStreamRecord::PipeEvent),
    ("dns query", RequestStreamRecord::DnsQuery),
    ("file delete", RequestStreamRecord::FileDelete),
    ("process tamper", RequestStreamRecord::ProcessTamper),
    (
        "file delete detected",
        RequestStreamRecord::FileDeleteDetected,
    ),
    (
        "sysmon service state change",
        RequestStreamRecord::SysmonServiceStateChange,
    ),
    (
        "sysmon config change",
        RequestStreamRecord::SysmonConfigChange,
    ),
    ("sysmon error", RequestStreamRecord::SysmonError),
    (
        "endpoint windows event log",
        RequestStreamRecord::WindowsEventLog,
    ),
    ("endpoint journald", RequestStreamRecord::Journald),
    ("endpoint auditd", RequestStreamRecord::Auditd),
    ("endpoint amsi", RequestStreamRecord::Amsi),
    (
        "endpoint macos process exec",
        RequestStreamRecord::MacosProcessExec,
    ),
    (
        "endpoint macos process exit",
        RequestStreamRecord::MacosProcessExit,
    ),
    ("endpoint macos file", RequestStreamRecord::MacosFile),
    ("endpoint macos network", RequestStreamRecord::MacosNetwork),
    ("endpoint macos event", RequestStreamRecord::MacosEvent),
    ("endpoint verdict", RequestStreamRecord::EndpointVerdict),
    (
        "endpoint host state",
        RequestStreamRecord::EndpointHostState,
    ),
];

#[test]
fn every_column_family_but_etw_is_forwarded_as_its_stream_record() {
    for family in convert::RECORD_COLUMN_FAMILIES {
        let expected = FORWARDED
            .iter()
            .find(|(forwarded, _)| *forwarded == family)
            .map(|&(_, record_type)| record_type);
        assert_eq!(convert::stream_record(family), expected, "{family}");
        assert_eq!(expected.is_none(), family == "endpoint etw", "{family}");
    }
    assert_eq!(convert::stream_record("conn"), None);
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One delivery scenario checks every stream kind, plus both verdict reasons.
async fn every_forwarded_kind_reaches_semi_supervised_subscribers_before_ack() {
    use giganto_client::publish::stream::STREAM_REQUEST_ALL_SENSOR;

    use crate::comm::{
        endpoint::receiver::tests::{column_family_of, one_record_per_column_family},
        stream_channel::stream_channel,
        stream_channel_key::StreamChannelKey,
    };

    let node = Node::new();
    let running = Running::start(
        node.material(&node.cert, &node.ca.bundle_pem()),
        Some(ENTRY_ID),
    )
    .await;
    let sensor = ENDPOINT_ID.to_string();
    let other = Uuid::from_u128(2).to_string();
    let mut subscriptions = Vec::new();
    let mut unmatched = Vec::new();
    {
        let mut channels = running.stream_direct_channels.write().await;
        for (_, record_type) in FORWARDED {
            for target in [sensor.as_str(), STREAM_REQUEST_ALL_SENSOR] {
                let (tx, rx) = stream_channel(format!("{record_type:?} {target}"));
                channels.insert(semi_supervised_channel(target, "hog", record_type), tx);
                subscriptions.push((record_type, target, rx));
            }
            let (tx, rx) = stream_channel(format!("{record_type:?} {other}"));
            channels.insert(semi_supervised_channel(&other, "hog", record_type), tx);
            unmatched.push((format!("{record_type:?} of another endpoint"), rx));
        }
        // The endpoint path never feeds a time series generator, even of the
        // two kinds such a subscription is accepted for.
        for record_type in [
            RequestStreamRecord::FileCreate,
            RequestStreamRecord::FileDelete,
        ] {
            for target in [sensor.as_str(), STREAM_REQUEST_ALL_SENSOR] {
                let (tx, rx) = stream_channel(format!("tsg {record_type:?} {target}"));
                channels.insert(
                    StreamChannelKey::TimeSeriesGenerator {
                        id: "tsg".to_string(),
                        target_sensor: target.to_string(),
                        record_type,
                    },
                    tx,
                );
                unmatched.push((format!("time series generator {record_type:?}"), rx));
            }
        }
    }

    let mut endpoint = Telemetry::connect(&running, &node, ENTRY_ID).await;
    endpoint.open_stream(STREAM).await;
    let records = one_record_per_column_family(ENDPOINT_ID, STREAM, 1, BASE);
    assert_eq!(records.len(), convert::RECORD_COLUMN_FAMILIES.len());
    endpoint.send_batch(STREAM, records.clone()).await;
    assert_eq!(
        endpoint.next().await,
        ack(STREAM, u64::try_from(records.len()).unwrap())
    );

    // try_recv after the wire ACK proves enqueueing happened before the ACK.
    for bytes in &records {
        let family = column_family_of(bytes);
        let value = stored_value(bytes);
        assert_eq!(
            running
                .db
                .get_cf_for_test(family, &record_key(&sensor, BASE))
                .unwrap(),
            Some(value.clone()),
            "{family}"
        );
        let Some(&(_, record_type)) = FORWARDED.iter().find(|(f, _)| *f == family) else {
            assert_eq!(family, "endpoint etw");
            continue;
        };
        for (_, target, rx) in subscriptions
            .iter_mut()
            .filter(|(subscribed, ..)| *subscribed == record_type)
        {
            let frame = rx
                .try_recv()
                .unwrap_or_else(|e| panic!("{family} did not reach {target}: {e}"));
            assert_endpoint_frame(&frame, BASE, &sensor, &value);
        }
    }
    // Exercise an ordinary verdict as well as the summary in the family fixture.
    let mut verdict = senta_protocol::telemetry::Record::from_bytes(
        records
            .last()
            .expect("the last family fixture is a verdict"),
    )
    .unwrap();
    assert_eq!(
        verdict.kind,
        senta_protocol::telemetry::kind::ENDPOINT_VERDICT
    );
    verdict.header.seq += 1;
    verdict.header.event_time = jiff::Timestamp::from_nanosecond(i128::from(BASE + 1)).unwrap();
    let mut body = receiver::tests::verdict_body();
    body.reason = "not_sent".into();
    body.matched_kind = Some(senta_protocol::telemetry::kind::SYSMON_PROCESS_CREATE);
    body.record = Some(senta_protocol::telemetry::verdict::VerdictRecord {
        schema: 1,
        body: senta_protocol::telemetry::RecordBody::default(),
    });
    verdict.body = senta_protocol::telemetry::RecordBody::encode(&body).unwrap();
    let bytes = verdict.to_bytes().unwrap();
    let value = stored_value(&bytes);
    endpoint.send_batch(STREAM, vec![bytes]).await;
    assert_eq!(endpoint.next().await, ack(STREAM, verdict.header.seq));
    for (_, target, rx) in subscriptions
        .iter_mut()
        .filter(|(kind, ..)| *kind == RequestStreamRecord::EndpointVerdict)
    {
        let frame = rx
            .try_recv()
            .unwrap_or_else(|e| panic!("verdict did not reach {target}: {e}"));
        assert_endpoint_frame(&frame, BASE + 1, &sensor, &value);
    }
    // Every subscriber took exactly the one record of its kind, so the ETW
    // record reached none of them.
    for (record_type, target, rx) in &mut subscriptions {
        assert!(rx.try_recv().is_err(), "{record_type:?} {target}");
    }
    for (name, rx) in &mut unmatched {
        assert!(rx.try_recv().is_err(), "{name}");
    }
    running.stop().await;
}

/// Each macOS kind, with every field filled, is stored under its endpoint and
/// event time with every value sent, acknowledged, and forwarded with its
/// stored bytes to the subscribers of the endpoint and of all sensors.
#[tokio::test]
async fn every_macos_kind_is_stored_acknowledged_and_forwarded_whole() {
    use giganto_client::publish::stream::STREAM_REQUEST_ALL_SENSOR;

    use crate::comm::{
        endpoint::receiver::tests::macos::{
            MACOS_KINDS, one_record_per_macos_kind, stored_full_body, stored_header,
        },
        stream_channel::stream_channel,
    };

    let node = Node::new();
    let running = Running::start(
        node.material(&node.cert, &node.ca.bundle_pem()),
        Some(ENTRY_ID),
    )
    .await;
    let sensor = ENDPOINT_ID.to_string();
    let other = Uuid::from_u128(2).to_string();
    let mut subscriptions = Vec::new();
    let mut unmatched = Vec::new();
    {
        let mut channels = running.stream_direct_channels.write().await;
        for (family, record_type) in FORWARDED
            .into_iter()
            .filter(|(family, _)| family.starts_with("endpoint macos"))
        {
            for target in [sensor.as_str(), STREAM_REQUEST_ALL_SENSOR] {
                let (tx, rx) = stream_channel(format!("{record_type:?} {target}"));
                channels.insert(semi_supervised_channel(target, "hog", record_type), tx);
                subscriptions.push((family, rx));
            }
            let (tx, rx) = stream_channel(format!("{record_type:?} {other}"));
            channels.insert(semi_supervised_channel(&other, "hog", record_type), tx);
            unmatched.push(rx);
        }
    }
    assert_eq!(subscriptions.len(), 10);

    let mut endpoint = Telemetry::connect(&running, &node, ENTRY_ID).await;
    endpoint.open_stream(STREAM).await;
    let sent: Vec<_> = MACOS_KINDS
        .into_iter()
        .zip(1_u64..)
        .zip(BASE..)
        .map(|(((kind, family), seq), time)| (kind, family, seq, time))
        .collect();
    let records = one_record_per_macos_kind(ENDPOINT_ID, STREAM, BASE);
    endpoint.send_batch(STREAM, records).await;
    assert_eq!(endpoint.next().await, ack(STREAM, 12));

    for &(kind, family, seq, time) in &sent {
        let expected = stored_full_body(kind, stored_header(kind, ENDPOINT_ID, STREAM, seq, time))
            .to_bincode()
            .unwrap();
        assert_eq!(
            running
                .db
                .get_cf_for_test(family, &record_key(&sensor, time))
                .unwrap(),
            Some(expected.clone()),
            "kind {kind}"
        );
        for (_, rx) in subscriptions.iter_mut().filter(|(f, _)| *f == family) {
            let frame = rx
                .try_recv()
                .unwrap_or_else(|e| panic!("kind {kind} was not forwarded: {e}"));
            assert_endpoint_frame(&frame, time, &sensor, &expected);
        }
    }
    for rx in subscriptions
        .iter_mut()
        .map(|(_, rx)| rx)
        .chain(&mut unmatched)
    {
        assert!(rx.try_recv().is_err());
    }
    let stored: usize = convert::RECORD_COLUMN_FAMILIES
        .into_iter()
        .map(|family| running.db.entries_for_test(family).unwrap().len())
        .sum();
    assert_eq!(stored, sent.len(), "nothing is stored twice or elsewhere");
    assert_eq!(
        running.db.entries_for_test(ENDPOINT_LOSSES_CF).unwrap(),
        Vec::new()
    );
    running.stop().await;
}

#[tokio::test]
async fn a_forwarded_record_carries_its_shifted_key_time_and_lowercase_endpoint_id() {
    use crate::comm::{
        endpoint::receiver::tests::{header, process_create_record},
        stream_channel::stream_channel,
    };

    let dir = tempfile::tempdir().unwrap();
    let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
    let endpoint_id = Uuid::from_u128(0x0b1c_2d3e_4f50_6172_8394_a5b6_c7d8_e9f0);
    let sensor = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0";
    let channels = crate::comm::new_stream_direct_channels();
    let (tx, mut rx) = stream_channel("subscriber".to_string());
    channels.write().await.insert(
        semi_supervised_channel(sensor, "hog", RequestStreamRecord::ProcessCreate),
        tx,
    );
    let records: Vec<_> = ["a.exe", "b.exe"]
        .into_iter()
        .zip(1..)
        .map(|(image, seq)| {
            process_create_record(header(endpoint_id, STREAM, seq, BASE), image)
                .to_bytes()
                .unwrap()
        })
        .collect();
    super::deliver_records(&db, channels.clone(), endpoint_id, STREAM, records.clone()).await;

    for (bytes, time) in records.iter().zip([BASE, BASE + 1]) {
        let value = stored_value(bytes);
        assert_eq!(
            db.get_cf_for_test(PROCESS_CREATE_CF, &record_key(sensor, time))
                .unwrap(),
            Some(value.clone())
        );
        assert_endpoint_frame(&rx.try_recv().unwrap(), time, sensor, &value);
    }
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn a_stalled_subscriber_loses_records_past_the_bound_without_holding_up_others() {
    use giganto_client::publish::stream::STREAM_REQUEST_ALL_SENSOR;

    use crate::{
        comm::stream_channel::{ENDPOINT_PENDING_FRAME_LIMIT, stream_channel},
        test_bootroot::capture_logs,
    };

    const STALLED: &str = "publish-stream-stalled";

    fn warnings(logs: &str, needle: &str) -> usize {
        logs.lines()
            .filter(|line| line.contains(" WARN ") && line.contains(STALLED))
            .filter(|line| line.contains(needle))
            .count()
    }

    let (logs, _guard) = capture_logs();
    let node = Node::new();
    let running = Running::start(
        node.material(&node.cert, &node.ca.bundle_pem()),
        Some(ENTRY_ID),
    )
    .await;
    let sensor = ENDPOINT_ID.to_string();
    // One subscriber that takes nothing, of two kinds, its channel one frame
    // short of the bound, and one that keeps up.
    let (stalled, mut stalled_rx) = stream_channel(STALLED.to_string());
    for _ in 1..ENDPOINT_PENDING_FRAME_LIMIT {
        stalled.send(Vec::new()).unwrap();
    }
    let (reader, mut reader_rx) = stream_channel("publish-stream-reader".to_string());
    {
        let mut channels = running.stream_direct_channels.write().await;
        for record_type in [
            RequestStreamRecord::ProcessCreate,
            RequestStreamRecord::WindowsEventLog,
        ] {
            channels.insert(
                semi_supervised_channel(&sensor, "stalled", record_type),
                stalled.clone(),
            );
            channels.insert(
                semi_supervised_channel(STREAM_REQUEST_ALL_SENSOR, "reader", record_type),
                reader.clone(),
            );
        }
    }

    let mut endpoint = Telemetry::connect(&running, &node, ENTRY_ID).await;
    endpoint.open_stream(STREAM).await;
    let records = vec![
        process_create(ENDPOINT_ID, STREAM, 1, BASE, "a.exe"),
        process_create(ENDPOINT_ID, STREAM, 2, BASE + 10, "b.exe"),
        process_create(ENDPOINT_ID, STREAM, 3, BASE + 20, "c.exe"),
        windows_event_log(ENDPOINT_ID, STREAM, 4, BASE + 30, "System"),
    ];
    endpoint.send_batch(STREAM, records.clone()).await;
    assert_eq!(endpoint.next().await, ack(STREAM, 4));

    // The first record filled the stalled channel; the rest were dropped for
    // it alone, and counted per kind.
    assert_eq!(stalled.pending(), ENDPOINT_PENDING_FRAME_LIMIT);
    assert_eq!(stalled.dropped(RequestStreamRecord::ProcessCreate), 2);
    assert_eq!(stalled.dropped(RequestStreamRecord::WindowsEventLog), 1);
    for (bytes, time) in records.iter().zip([BASE, BASE + 10, BASE + 20, BASE + 30]) {
        assert_endpoint_frame(
            &reader_rx.try_recv().unwrap(),
            time,
            &sensor,
            &stored_value(bytes),
        );
    }
    let contents = logs.contents();
    assert_eq!(
        warnings(&contents, "dropped 1 endpoint ProcessCreate records"),
        1,
        "{contents}"
    );
    assert_eq!(
        warnings(&contents, "dropped 1 endpoint WindowsEventLog records"),
        1,
        "{contents}"
    );

    // Within the minute, further drops are counted but not logged again,
    // and the endpoint and the other subscriber are not held up.
    let more = vec![
        process_create(ENDPOINT_ID, STREAM, 5, BASE + 40, "d.exe"),
        process_create(ENDPOINT_ID, STREAM, 6, BASE + 50, "e.exe"),
    ];
    endpoint.send_batch(STREAM, more.clone()).await;
    assert_eq!(endpoint.next().await, ack(STREAM, 6));
    assert_eq!(stalled.dropped(RequestStreamRecord::ProcessCreate), 4);
    for (bytes, time) in more.iter().zip([BASE + 40, BASE + 50]) {
        assert_endpoint_frame(
            &reader_rx.try_recv().unwrap(),
            time,
            &sensor,
            &stored_value(bytes),
        );
    }
    let contents = logs.contents();
    assert_eq!(
        warnings(&contents, "endpoint ProcessCreate records"),
        1,
        "{contents}"
    );

    // The stalled subscriber kept the records it had room for, in order.
    for _ in 1..ENDPOINT_PENDING_FRAME_LIMIT {
        assert_eq!(stalled_rx.try_recv().unwrap(), Vec::<u8>::new());
    }
    assert_endpoint_frame(
        &stalled_rx.try_recv().unwrap(),
        BASE,
        &sensor,
        &stored_value(&records[0]),
    );
    assert!(stalled_rx.try_recv().is_err());
    assert!(reader_rx.try_recv().is_err());
    running.stop().await;
}

#[tokio::test]
async fn stopping_a_connection_waits_for_its_shared_wal_sync() {
    let piped = Piped::new(DEFAULT_LEASE_LENGTH).await;
    let (mut endpoint, task) = piped.connect(KEY_A).await;
    endpoint.open_stream(STREAM).await;
    let gate = piped.flows.controls().hold_next_sync();
    endpoint
        .send_batch(
            STREAM,
            vec![process_create(ENDPOINT_ID, STREAM, 1, BASE, "a.exe")],
        )
        .await;
    gate.entered().await;
    piped.token.cancel();
    assert!(!task.is_finished(), "delivery owns the pending sync");
    gate.release();
    tokio::time::timeout(IO_TIMEOUT, task)
        .await
        .unwrap()
        .unwrap();
    endpoint.until_closed().await;
    assert_eq!(
        stored_seqs(&piped.db, &ENDPOINT_ID.to_string(), STREAM),
        [1]
    );
}

#[tokio::test]
async fn a_failed_sync_closes_connections_of_both_rounds_and_future_messages() {
    for panic in [false, true] {
        let piped = Piped::new(DEFAULT_LEASE_LENGTH).await;
        let (mut a, a_task) = piped.connect(KEY_A).await;
        let (mut b, b_task) = piped.connect(KEY_B).await;
        a.open_stream(STREAM).await;
        b.open_stream(STREAM).await;
        let gate = piped.flows.controls().hold_next_sync();
        piped.flows.controls().fail_sync(panic);
        a.send_batch(
            STREAM,
            vec![process_create(ENDPOINT_ID, STREAM, 1, BASE, "a.exe")],
        )
        .await;
        gate.entered().await;
        let second = Uuid::from_u128(2);
        b.send_batch(
            STREAM,
            vec![process_create(second, STREAM, 1, BASE, "b.exe")],
        )
        .await;
        // This write finishes after the first round has begun, so its
        // connection must wait for a later round.
        let written = tokio::time::timeout(
            IO_TIMEOUT,
            until(|| stored_seqs(&piped.db, &second.to_string(), STREAM) == [1]),
        )
        .await;
        gate.release();
        written.expect("the second connection writes while the first sync is held");
        assert_eq!(a.until_closed().await, Vec::<TelemetryMessage>::new());
        assert_eq!(b.until_closed().await, Vec::<TelemetryMessage>::new());
        a_task.await.unwrap();
        b_task.await.unwrap();

        // Even a read-only open_stream and a new batch on a fresh
        // connection must close without acknowledging unsafe state.
        for message in [
            TelemetryMessage::OpenStream(OpenStream { stream: STREAM }),
            TelemetryMessage::RecordBatch(
                RecordBatch::new(
                    STREAM,
                    vec![process_create(ENDPOINT_ID, STREAM, 2, BASE, "c.exe")],
                )
                .unwrap(),
            ),
        ] {
            let (mut endpoint, task) = piped.connect(KEY_A).await;
            endpoint.send(&message).await;
            assert_eq!(
                endpoint.until_closed().await,
                Vec::<TelemetryMessage>::new()
            );
            task.await.unwrap();
        }
        assert_eq!(
            stored_seqs(&piped.db, &ENDPOINT_ID.to_string(), STREAM),
            [1]
        );
    }
}

#[tokio::test]
async fn pipelined_batches_keep_reply_order_across_sync_rounds() {
    let piped = Piped::new(DEFAULT_LEASE_LENGTH).await;
    let (mut endpoint, task) = piped.connect(KEY_A).await;
    endpoint.open_stream(STREAM).await;
    let first = piped.flows.controls().hold_next_sync();
    endpoint
        .send_batch(
            STREAM,
            vec![process_create(ENDPOINT_ID, STREAM, 1, BASE, "a.exe")],
        )
        .await;
    first.entered().await;
    endpoint
        .send_batch(
            STREAM,
            vec![process_create(ENDPOINT_ID, STREAM, 2, BASE, "b.exe")],
        )
        .await;
    let second = piped.flows.controls().hold_next_sync();
    let before = stored_seqs(&piped.db, &ENDPOINT_ID.to_string(), STREAM);
    first.release();
    second.entered().await;
    let first_reply = endpoint.next().await;
    let second_reply_early = futures_util::FutureExt::now_or_never(endpoint.next()).is_some();
    second.release();
    assert_eq!(before, [1], "the next delivery waits for the first sync");
    assert_eq!(first_reply, ack(STREAM, 1));
    assert!(!second_reply_early);
    assert_eq!(endpoint.next().await, ack(STREAM, 2));
    piped.token.cancel();
    task.await.unwrap();
}
