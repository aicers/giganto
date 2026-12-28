//! Receiver failure injection and gates for batch writes and shared WAL syncs.

pub(crate) mod macos;
mod scenes;

use std::sync::{
    Arc, Condvar, Mutex, PoisonError,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};

use anyhow::{Result, bail};
use senta_protocol::telemetry::ReceiverChange;
use tokio::sync::watch;

/// The switches a test sets on [`EndpointFlows`](super::EndpointFlows).
#[derive(Default)]
pub(crate) struct Controls {
    fail: AtomicBool,
    sync_fail: AtomicBool,
    sync_panic: AtomicBool,
    write_panic: AtomicBool,
    sync_gate: Mutex<Option<Arc<Gate>>>,
    syncs: AtomicU64,
    sync_delay_ms: AtomicU64,
    panic: AtomicBool,
    gate: Mutex<Option<Arc<Gate>>>,
    waiting: AtomicUsize,
    writes: AtomicU64,
}

/// Counts a call waiting for a lock or sync while it lives.
pub(super) struct Waiting<'a>(&'a AtomicUsize);

impl<'a> Waiting<'a> {
    pub(super) fn new(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self(counter)
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Controls {
    /// Fails subsequent WAL syncs, with either an error or a panic.
    pub(crate) fn fail_sync(&self, panic: bool) {
        self.sync_fail.store(!panic, Ordering::SeqCst);
        self.sync_panic.store(panic, Ordering::SeqCst);
    }

    pub(crate) fn hold_next_sync(&self) -> Arc<Gate> {
        let gate = Arc::new(Gate::new());
        *self.sync_gate.lock().unwrap() = Some(Arc::clone(&gate));
        gate
    }

    pub(super) fn before_sync(&self) -> Result<()> {
        self.syncs.fetch_add(1, Ordering::SeqCst);
        let delay = self.sync_delay_ms.load(Ordering::SeqCst);
        if delay != 0 {
            // Simulates disk latency for the requested throughput measurement.
            std::thread::sleep(std::time::Duration::from_millis(delay));
        }
        let gate = self.sync_gate.lock().unwrap().take();
        if let Some(gate) = gate {
            gate.hold();
        }
        assert!(
            !self.sync_panic.load(Ordering::SeqCst),
            "injected sync panic"
        );
        if self.sync_fail.load(Ordering::SeqCst) {
            bail!("injected sync failure");
        }
        Ok(())
    }

    pub(super) fn after_write(&self) {
        assert!(
            !self.write_panic.swap(false, Ordering::SeqCst),
            "injected panic after write"
        );
    }

    pub(super) fn waiting(&self) -> Waiting<'_> {
        Waiting::new(&self.waiting)
    }

    /// Returns how many calls are taking the lock.
    pub(crate) fn waiters(&self) -> usize {
        self.waiting.load(Ordering::SeqCst)
    }

    /// Makes every later batch write fail, writing nothing, while `fail` is
    /// `true`.
    pub(crate) fn fail_writes(&self, fail: bool) {
        self.fail.store(fail, Ordering::SeqCst);
    }

    pub(super) fn check_failure(&self) -> Result<()> {
        if self.fail.load(Ordering::SeqCst) {
            bail!("injected write failure");
        }
        Ok(())
    }

    /// Makes the next call that takes the lock panic while holding it, as a
    /// call failing midway would.
    pub(crate) fn panic_next_lock(&self) {
        self.panic.store(true, Ordering::SeqCst);
    }

    pub(super) fn check_panic(&self) {
        assert!(
            !self.panic.swap(false, Ordering::SeqCst),
            "injected panic under the lock"
        );
    }

    /// Holds the next batch write that carries a record, before anything of
    /// it is written, until the returned gate is released.
    pub(crate) fn hold_next_batch(&self) -> Arc<Gate> {
        let gate = Arc::new(Gate::new());
        *self.gate.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&gate));
        gate
    }

    /// Returns how many batch writes were attempted and not failed by
    /// [`fail_writes`](Self::fail_writes).
    pub(crate) fn writes(&self) -> u64 {
        self.writes.load(Ordering::SeqCst)
    }

    pub(super) fn before_write(&self, changes: &[ReceiverChange]) -> Result<()> {
        self.check_failure()?;
        self.writes.fetch_add(1, Ordering::SeqCst);
        if changes
            .iter()
            .any(|change| matches!(change, ReceiverChange::AppendRecord(_)))
        {
            let gate = self
                .gate
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            if let Some(gate) = gate {
                gate.hold();
            }
        }
        Ok(())
    }
}

/// A batch write held until a test releases it.
pub(crate) struct Gate {
    entered: watch::Sender<bool>,
    released: Mutex<bool>,
    wake: Condvar,
}

impl Gate {
    fn new() -> Self {
        Self {
            entered: watch::Sender::new(false),
            released: Mutex::new(false),
            wake: Condvar::new(),
        }
    }

    fn hold(&self) {
        self.entered.send_replace(true);
        let mut released = self.released.lock().unwrap_or_else(PoisonError::into_inner);
        while !*released {
            released = self
                .wake
                .wait(released)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Waits until a write is held.
    pub(crate) async fn entered(&self) {
        let mut entered = self.entered.subscribe();
        entered
            .wait_for(|entered| *entered)
            .await
            .expect("the gate keeps its sender");
    }

    /// Lets the held write go on.
    pub(crate) fn release(&self) {
        *self.released.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.wake.notify_all();
    }
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

use giganto_client::ingest::sysmon::ProcessCreate as StoredProcessCreate;
use jiff::Timestamp;
use senta_protocol::{
    host::{CollectionMode, OsFamily, OsInfo},
    telemetry::{
        Ack, CloseStream, DroppedRange, ErrorMessage, LostOnReset, NetStateSource, OpenStream,
        RECEIVER_CLOSED_RETENTION, ReceiverConnection, ReceiverOutput, Record, RecordBatch,
        RecordBody, RecordHeader, ResumeInfo, SeqRange, TelemetryMessage, kind, logs, record_hash,
        sysmon,
    },
    telemetry_codes::{DropReason, TelemetryError},
};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{Delivered, EndpointFlows, Handled, convert, flow_state, nanos, record_row};
use crate::{
    storage::{
        Database, DbOptions, SENSORS_CF, StorageKey,
        endpoint::{
            ENDPOINT_ENTRY_CF, ENDPOINT_LAST_RECEIVED_CF, ENDPOINT_LOSSES_CF, ENDPOINT_STREAMS_CF,
            LossReason, StoredStream, endpoint_loss_key, endpoint_stream_key,
        },
    },
    test_bootroot::capture_logs,
};

/// A stream's state as the tuple its value is the bincode 1 of: `A`,
/// `(L, H)` and the closed time.
type StreamTuple = (u64, Option<(u64, [u8; 16])>, Option<i64>);

/// The `entry_id` the node's streams are under.
pub(crate) const ENTRY: Uuid = Uuid::from_u128(0x0e17_0000_0000_4000_8000_0000_0000_00e1);
const OTHER_ENTRY: Uuid = Uuid::from_u128(0x0e17_0000_0000_4000_8000_0000_0000_00e2);
/// The endpoint the connections are from.
pub(crate) const ENDPOINT: Uuid = Uuid::from_u128(0x0b1c_2d3e_4f50_6172_8394_a5b6_c7d8_e9f0);
const OTHER_ENDPOINT: Uuid = Uuid::from_u128(0x0b1c_2d3e_4f50_6172_8394_a5b6_c7d8_e9f1);
const STREAM: Uuid = Uuid::from_u128(0x5a);
const OTHER_STREAM: Uuid = Uuid::from_u128(0x5b);
// The crate a log target starts with: these tests also run in `gen_schema`,
// which compiles the same modules under its own name.
const CRATE_NAME: &str = env!("CARGO_CRATE_NAME");
/// 2023-11-14T22:13:20Z.
pub(crate) const BASE: i64 = 1_700_000_000_000_000_000;
pub(crate) const PROCESS_CREATE_CF: &str = "process create";

fn ts(nanos: i64) -> Timestamp {
    Timestamp::from_nanosecond(i128::from(nanos)).expect("a time in range")
}

fn nanos_of(time: Timestamp) -> i64 {
    i64::try_from(time.as_nanosecond()).expect("a time in range")
}

pub(crate) fn header(endpoint_id: Uuid, stream: Uuid, seq: u64, event_time: i64) -> RecordHeader {
    RecordHeader {
        endpoint_id,
        stream,
        seq,
        event_time: ts(event_time),
        collected_at: ts(event_time),
        clock_offset: None,
        hostname: "host-01".to_owned(),
        ips: vec!["192.0.2.10".parse().expect("an address")],
        default_route_ip: None,
        net_state_source: NetStateSource::Observed,
        os: OsInfo {
            family: OsFamily::Windows,
            version: "10.0.22631".to_owned(),
        },
        collection_mode: CollectionMode::Essential,
        process_key: None,
    }
}

/// Returns a `ProcessCreate` record of `image`.
pub(crate) fn process_create_record(header: RecordHeader, image: &str) -> Record {
    let body = sysmon::ProcessCreate {
        image: Some(image.to_owned()),
        ..Default::default()
    };
    Record {
        header,
        kind: kind::SYSMON_PROCESS_CREATE,
        schema: 1,
        body: sysmon::Body::from(body)
            .to_record_body()
            .expect("the body encodes"),
    }
}

/// Returns the bytes of a `ProcessCreate` record of `image`.
pub(crate) fn process_create(
    endpoint_id: Uuid,
    stream: Uuid,
    seq: u64,
    event_time: i64,
    image: &str,
) -> Vec<u8> {
    process_create_record(header(endpoint_id, stream, seq, event_time), image)
        .to_bytes()
        .expect("the record encodes")
}

/// Returns the bytes of a Windows event log record of `channel`.
pub(crate) fn windows_event_log(
    endpoint_id: Uuid,
    stream: Uuid,
    seq: u64,
    event_time: i64,
    channel: &str,
) -> Vec<u8> {
    let body = logs::LogBody::WindowsEventLog(logs::WindowsEventLogBody {
        channel: Some(channel.to_owned()),
        ..Default::default()
    });
    Record {
        header: header(endpoint_id, stream, seq, event_time),
        kind: body.kind(),
        schema: 1,
        body: body.to_body().expect("the body encodes"),
    }
    .to_bytes()
    .expect("the record encodes")
}

/// Returns the bytes of a `ProcessCreate` record whose body does not convert.
pub(crate) fn unconvertible(endpoint_id: Uuid, stream: Uuid, seq: u64) -> Vec<u8> {
    let body: std::collections::BTreeMap<&str, &str> = [("process_id", "4242")].into();
    Record {
        header: header(endpoint_id, stream, seq, BASE),
        kind: kind::SYSMON_PROCESS_CREATE,
        schema: 1,
        body: RecordBody::encode(&body).expect("a map encodes"),
    }
    .to_bytes()
    .expect("the record encodes")
}

/// Returns the bytes of a record of a kind the entry does not accept.
pub(crate) fn unaccepted(endpoint_id: Uuid, stream: Uuid, seq: u64) -> Vec<u8> {
    Record {
        kind: 18,
        ..process_create_record(header(endpoint_id, stream, seq, BASE), "x.exe")
    }
    .to_bytes()
    .expect("the record encodes")
}

/// Returns why `bytes` does not convert.
fn convert_error(bytes: &[u8]) -> String {
    convert::convert(Record::from_bytes(bytes).expect("the record decodes"))
        .expect_err("the record does not convert")
        .to_string()
}

/// Returns the value `bytes` is stored as.
pub(crate) fn stored_value(bytes: &[u8]) -> Vec<u8> {
    convert::convert(Record::from_bytes(bytes).expect("the record decodes"))
        .expect("the record converts")
        .event
        .to_bincode()
        .expect("the struct serializes")
}

pub(crate) fn record_key(sensor: &str, timestamp: i64) -> Vec<u8> {
    StorageKey::builder()
        .start_key(sensor)
        .end_key(timestamp)
        .build()
        .key()
}

fn ack(stream: Uuid, a: u64) -> TelemetryMessage {
    TelemetryMessage::Ack(Ack { stream, a })
}

fn error(stream: Uuid, error: TelemetryError) -> TelemetryMessage {
    TelemetryMessage::ErrorMessage(ErrorMessage {
        stream: Some(stream),
        error,
    })
}

fn batch(stream: Uuid, records: Vec<Vec<u8>>) -> TelemetryMessage {
    TelemetryMessage::RecordBatch(RecordBatch::new(stream, records).expect("a batch in size"))
}

/// Returns the `ProcessCreate` records stored under `sensor`, by the time in
/// their keys.
pub(crate) fn stored_records(db: &Database, sensor: &str) -> Vec<(i64, StoredProcessCreate)> {
    let mut prefix = sensor.as_bytes().to_vec();
    prefix.push(0);
    db.entries_for_test(PROCESS_CREATE_CF)
        .expect("read the records")
        .into_iter()
        .filter(|(key, _)| key.starts_with(&prefix) && key.len() == prefix.len() + 8)
        .map(|(key, value)| {
            let time: [u8; 8] = key[prefix.len()..].try_into().expect("a timestamp");
            let record = bincode::deserialize(&value).expect("a ProcessCreate");
            (i64::from_be_bytes(time), record)
        })
        .collect()
}

/// Returns the sequence numbers of the stored records of `stream`.
pub(crate) fn stored_seqs(db: &Database, sensor: &str, stream: Uuid) -> Vec<u64> {
    stored_records(db, sensor)
        .into_iter()
        .filter_map(|(_, record)| record.endpoint)
        .filter(|header| header.stream == stream)
        .map(|header| header.seq)
        .collect()
}

/// Returns the state of `stream` of `endpoint` stored under `entry`.
fn stored_state(db: &Database, entry: Uuid, endpoint: Uuid, stream: Uuid) -> Option<StoredStream> {
    db.endpoint_streams(entry)
        .expect("read the streams")
        .into_iter()
        .find(|((e, s), _)| *e == endpoint && *s == stream)
        .map(|(_, state)| state)
}

/// A node's database and telemetry streams, with `ENTRY` stored.
pub(crate) struct Node {
    pub(crate) db: Database,
    pub(crate) flows: EndpointFlows,
    pub(crate) dir: TempDir,
}

impl Node {
    pub(crate) fn new() -> Self {
        Self::open(tempfile::tempdir().expect("tempdir"), None)
    }

    /// Opens the database in `dir`, with `probes` as its probe limit when
    /// given, and stores `ENTRY` in it.
    pub(crate) fn open(dir: TempDir, probes: Option<i64>) -> Self {
        let mut db = Database::open(dir.path(), &DbOptions::default()).expect("open the database");
        if let Some(probes) = probes {
            db = db.with_append_unique_max_probes(probes);
        }
        db.replace_endpoint_entry_id(ENTRY, None)
            .expect("store the entry_id");
        let flows = EndpointFlows::new(db.clone());
        Self { db, flows, dir }
    }

    /// Closes the database and opens it again, as a new generation does.
    pub(crate) fn reopen(self) -> Self {
        let Self { db, flows, dir } = self;
        drop(flows);
        db.shutdown().expect("shut the database down");
        drop(db);
        let db = Database::open(dir.path(), &DbOptions::default()).expect("reopen the database");
        let flows = EndpointFlows::new(db.clone());
        Self { db, flows, dir }
    }

    #[allow(clippy::unused_self)] // A connection to this node, as tests read it.
    pub(crate) fn connection(&self) -> ReceiverConnection {
        ReceiverConnection::new(ENDPOINT, convert::accepted_kinds())
    }

    /// Hands `message` to the streams as `connection`'s, and returns the
    /// output and the received time of a write that stored records.
    pub(crate) fn send_reporting(
        &self,
        connection: &mut ReceiverConnection,
        message: TelemetryMessage,
    ) -> (ReceiverOutput, Option<Timestamp>) {
        match self.flows.handle(
            &CancellationToken::new(),
            connection,
            Delivered::Message(message),
        ) {
            Handled::Done {
                output, stored_at, ..
            } => (output, stored_at),
            Handled::Stopped => panic!("an open connection is not stopped"),
        }
    }

    pub(crate) fn send(
        &self,
        connection: &mut ReceiverConnection,
        message: TelemetryMessage,
    ) -> ReceiverOutput {
        self.send_reporting(connection, message).0
    }

    /// Hands `message` over, expecting the connection to be kept, and
    /// returns the replies.
    fn answer(
        &self,
        connection: &mut ReceiverConnection,
        message: TelemetryMessage,
    ) -> Vec<TelemetryMessage> {
        match self.send(connection, message) {
            ReceiverOutput::Reply(messages) => messages,
            ReceiverOutput::Disconnect => panic!("the connection was closed"),
        }
    }

    fn open_stream(&self, connection: &mut ReceiverConnection, stream: Uuid) -> ResumeInfo {
        match self.send(
            connection,
            TelemetryMessage::OpenStream(OpenStream { stream }),
        ) {
            ReceiverOutput::Reply(messages) => match messages.as_slice() {
                [TelemetryMessage::ResumeInfo(info)] => *info,
                other => panic!("open_stream answered {other:?}"),
            },
            ReceiverOutput::Disconnect => panic!("open_stream disconnected"),
        }
    }

    fn records(&self) -> Vec<(i64, StoredProcessCreate)> {
        stored_records(&self.db, &ENDPOINT.to_string())
    }

    fn state(&self, stream: Uuid) -> Option<StoredStream> {
        stored_state(&self.db, ENTRY, ENDPOINT, stream)
    }

    fn losses(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.db
            .entries_for_test(ENDPOINT_LOSSES_CF)
            .expect("read the losses")
    }

    fn last_received(&self) -> Option<Vec<u8>> {
        self.db
            .get_cf_for_test(ENDPOINT_LAST_RECEIVED_CF, ENDPOINT.as_bytes())
            .expect("read the last received time")
    }

    fn sensors_row(&self) -> Option<Vec<u8>> {
        self.db
            .get_cf_for_test(SENSORS_CF, ENDPOINT.to_string().as_bytes())
            .expect("read the sensors row")
    }
}

fn reply(messages: Vec<TelemetryMessage>) -> ReceiverOutput {
    ReceiverOutput::Reply(messages)
}

// ---------------------------------------------------------------------------
// Writes
// ---------------------------------------------------------------------------

#[test]
fn a_batch_is_stored_with_its_stream_state_before_it_is_acknowledged() {
    let node = Node::new();
    let mut conn = node.connection();
    assert_eq!(
        node.open_stream(&mut conn, STREAM),
        ResumeInfo {
            stream: STREAM,
            a: 0,
            last_stored: None
        }
    );
    let first = process_create(ENDPOINT, STREAM, 1, BASE, "a.exe");
    let second = process_create(ENDPOINT, STREAM, 2, BASE + 5, "b.exe");
    let (output, stored_at) =
        node.send_reporting(&mut conn, batch(STREAM, vec![first, second.clone()]));
    assert_eq!(output, reply(vec![ack(STREAM, 2)]));
    let received = nanos_of(stored_at.expect("the write stored records"));

    assert_eq!(
        node.state(STREAM),
        Some(StoredStream {
            a: 2,
            last_stored: Some((2, record_hash(&second))),
            closed_at_ns: None,
        })
    );
    let records = node.records();
    let keys: Vec<i64> = records.iter().map(|(time, _)| *time).collect();
    assert_eq!(keys, [BASE, BASE + 5], "stored under the event times");
    let images: Vec<&str> = records.iter().map(|(_, r)| r.image.as_str()).collect();
    assert_eq!(images, ["a.exe", "b.exe"]);
    for (seq, (_, record)) in (1..).zip(&records) {
        assert_eq!(record.agent_id, ENDPOINT.to_string());
        let header = record.endpoint.as_ref().expect("the endpoint header");
        assert_eq!(
            (header.endpoint_id, header.stream, header.seq),
            (ENDPOINT, STREAM, seq)
        );
    }
    assert_eq!(node.sensors_row(), Some(received.to_be_bytes().to_vec()));
    assert_eq!(node.last_received(), Some(received.to_be_bytes().to_vec()));
}

/// Deleting the streams of an endpoint the stream held does not remember
/// keeps the stream held as it was, and its endpoint goes on from where it
/// was.
#[test]
fn deleting_another_endpoints_streams_keeps_the_stream_held() {
    let node = Node::new();
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    let first = process_create(ENDPOINT, STREAM, 1, BASE, "a.exe");
    assert_eq!(
        node.send(&mut conn, batch(STREAM, vec![first])),
        reply(vec![ack(STREAM, 1)])
    );

    node.flows
        .lock()
        .delete_endpoint_streams(&[Uuid::from_u128(0xdead)])
        .expect("delete another endpoint's streams");

    assert_eq!(node.state(STREAM).map(|state| state.a), Some(1));
    let second = process_create(ENDPOINT, STREAM, 2, BASE + 5, "b.exe");
    assert_eq!(
        node.send(&mut conn, batch(STREAM, vec![second])),
        reply(vec![ack(STREAM, 2)])
    );
    assert_eq!(node.records().len(), 2);
}

#[test]
fn the_stream_and_loss_records_have_their_layouts() {
    let node = Node::new();
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    let first = process_create(ENDPOINT, STREAM, 1, BASE, "a.exe");
    node.answer(&mut conn, batch(STREAM, vec![first.clone()]));

    let mut stream_key = ENTRY.as_bytes().to_vec();
    stream_key.extend_from_slice(ENDPOINT.as_bytes());
    stream_key.extend_from_slice(STREAM.as_bytes());
    assert_eq!(
        endpoint_stream_key(ENTRY, ENDPOINT, STREAM).as_slice(),
        stream_key
    );
    let value = node
        .db
        .get_cf_for_test(ENDPOINT_STREAMS_CF, &stream_key)
        .unwrap()
        .expect("the stream's state");
    let expected: StreamTuple = (1, Some((1, record_hash(&first))), None);
    assert_eq!(value, bincode::serialize(&expected).unwrap());

    let before = nanos_of(Timestamp::now());
    let dropped = TelemetryMessage::DroppedRange(DroppedRange {
        stream: STREAM,
        from: 2,
        to: 3,
        reason: DropReason::BufferOverflow,
    });
    assert_eq!(node.send(&mut conn, dropped), reply(vec![ack(STREAM, 3)]));
    let lost = TelemetryMessage::LostOnReset(LostOnReset {
        old_stream: STREAM,
        ranges: vec![SeqRange { from: 7, to: 9 }],
    });
    assert_eq!(node.send(&mut conn, lost), reply(Vec::new()));
    let bad = unconvertible(ENDPOINT, STREAM, 4);
    assert_eq!(
        node.send(&mut conn, batch(STREAM, vec![bad.clone()])),
        reply(vec![ack(STREAM, 4)])
    );
    let after = nanos_of(Timestamp::now());

    let losses = node.losses();
    assert_eq!(losses.len(), 3);
    let expected = [
        (2_u64, 3_u64, 0_u8, b"buffer_overflow".to_vec()),
        (4, 4, 2, convert_error(&bad).into_bytes()),
        (7, 9, 1, Vec::new()),
    ];
    for ((key, value), (from, to, code, detail)) in losses.iter().zip(expected) {
        assert_eq!(key.len(), 16 * 3 + 8 + 8 + 1 + 8);
        let mut prefix = stream_key.clone();
        prefix.extend_from_slice(&from.to_be_bytes());
        prefix.extend_from_slice(&to.to_be_bytes());
        prefix.push(code);
        assert_eq!(&key[..prefix.len()], prefix.as_slice());
        let received = i64::from_be_bytes(key[prefix.len()..].try_into().unwrap());
        assert!((before..=after).contains(&received), "the received time");
        let reason = match code {
            0 => LossReason::Dropped,
            1 => LossReason::LostOnReset,
            _ => LossReason::ConversionFailure,
        };
        assert_eq!(
            endpoint_loss_key(ENTRY, ENDPOINT, STREAM, from, to, reason, received).as_slice(),
            key.as_slice()
        );
        assert_eq!(*value, detail);
    }

    let close = TelemetryMessage::CloseStream(CloseStream { stream: STREAM });
    assert_eq!(node.send(&mut conn, close), reply(Vec::new()));
    let state = node.state(STREAM).expect("a closed stream is remembered");
    let closed = state.closed_at_ns.expect("closed");
    assert!(closed >= after);
    // The crate takes an unconvertible record as stored: `L` is its number.
    let expected: StreamTuple = (4, Some((4, record_hash(&bad))), Some(closed));
    assert_eq!(
        node.db
            .get_cf_for_test(ENDPOINT_STREAMS_CF, &stream_key)
            .unwrap(),
        Some(bincode::serialize(&expected).unwrap())
    );
}

#[test]
fn a_failed_write_leaves_neither_records_nor_state() {
    let node = Node::new();
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    let first = process_create(ENDPOINT, STREAM, 1, BASE, "a.exe");
    node.flows.controls().fail_writes(true);
    let (logs, guard) = capture_logs();
    assert_eq!(
        node.send(&mut conn, batch(STREAM, vec![first.clone()])),
        ReceiverOutput::Disconnect
    );
    drop(guard);
    assert!(
        logs.contents().contains(&format!(
            "ERROR {CRATE_NAME}::comm::endpoint::receiver: Endpoint {ENDPOINT}, stream {STREAM}: \
             the batch was not written"
        )),
        "{}",
        logs.contents()
    );
    assert!(node.records().is_empty(), "nothing is stored");
    assert_eq!(node.state(STREAM).map(|state| state.a), Some(0));
    assert_eq!(node.last_received(), None);
    assert_eq!(node.sensors_row(), None);

    node.flows.controls().fail_writes(false);
    let mut conn = node.connection();
    assert_eq!(node.open_stream(&mut conn, STREAM).a, 0);
    assert_eq!(
        node.send(&mut conn, batch(STREAM, vec![first])),
        reply(vec![ack(STREAM, 1)])
    );
    assert_eq!(node.records().len(), 1);
}

/// What a crash leaves is what is in the files: the copy is taken while the
/// database is open, with nothing flushed or shut down, and holds both the
/// records and the stream state the write acknowledged.
#[test]
fn a_batch_is_on_disk_once_its_write_returns() {
    let node = Node::new();
    let crashed = tempfile::tempdir().expect("tempdir");
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    let first = process_create(ENDPOINT, STREAM, 1, BASE, "a.exe");
    assert_eq!(
        node.send(&mut conn, batch(STREAM, vec![first])),
        reply(vec![ack(STREAM, 1)])
    );
    for file in std::fs::read_dir(node.dir.path()).expect("list the database files") {
        let file = file.expect("a database file");
        if file.file_type().expect("its type").is_file() {
            std::fs::copy(file.path(), crashed.path().join(file.file_name()))
                .expect("copy a database file");
        }
    }
    let recovered = Database::open(crashed.path(), &DbOptions::default()).expect("recover");
    assert_eq!(
        stored_state(&recovered, ENTRY, ENDPOINT, STREAM).map(|state| state.a),
        Some(1)
    );
    assert_eq!(stored_seqs(&recovered, &ENDPOINT.to_string(), STREAM), [1]);
}

#[test]
fn records_never_share_a_key() {
    let node = Node::new();
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    // Already stored, by another sender, byte for byte what record 3 is
    // stored as.
    let third = process_create(ENDPOINT, STREAM, 3, BASE + 10, "c.exe");
    let store = node.db.process_create_store().unwrap();
    store
        .append(
            &record_key(&ENDPOINT.to_string(), BASE + 10),
            &stored_value(&third),
        )
        .unwrap();

    let records = vec![
        process_create(ENDPOINT, STREAM, 1, BASE, "a.exe"),
        process_create(ENDPOINT, STREAM, 2, BASE, "b.exe"),
        third.clone(),
    ];
    assert_eq!(
        node.send(&mut conn, batch(STREAM, records)),
        reply(vec![ack(STREAM, 3)])
    );
    let stored: Vec<(i64, String)> = node
        .records()
        .into_iter()
        .map(|(time, record)| (time, record.image))
        .collect();
    assert_eq!(
        stored,
        [
            (BASE, "a.exe".to_owned()),
            (BASE + 1, "b.exe".to_owned()),
            (BASE + 10, "c.exe".to_owned()),
            (BASE + 11, "c.exe".to_owned()),
        ],
        "same-time records of one batch, and a record identical to one stored, take the next \
         free keys"
    );
}

#[test]
fn a_record_finding_no_free_key_writes_nothing_of_its_batch() {
    let (logs, _guard) = crate::test_bootroot::capture_logs();
    let node = Node::open(tempfile::tempdir().expect("tempdir"), Some(2));
    let sensor = ENDPOINT.to_string();
    let store = node.db.process_create_store().unwrap();
    let taken = stored_value(&process_create(
        ENDPOINT,
        OTHER_STREAM,
        9,
        BASE,
        "taken.exe",
    ));
    for time in [BASE, BASE + 1, i64::MAX] {
        store.append(&record_key(&sensor, time), &taken).unwrap();
    }
    let sent = |node: &Node| -> Vec<i64> {
        node.records()
            .into_iter()
            .filter(|(_, record)| record.image != "taken.exe")
            .map(|(time, _)| time)
            .collect()
    };
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    let free = process_create(ENDPOINT, STREAM, 1, BASE + 50, "free.exe");
    let crowded = process_create(ENDPOINT, STREAM, 2, BASE, "crowded.exe");
    // Past the probe limit.
    assert_eq!(
        node.send(
            &mut conn,
            batch(STREAM, vec![free.clone(), crowded.clone()])
        ),
        ReceiverOutput::Disconnect
    );
    assert!(sent(&node).is_empty(), "nothing of the batch is stored");
    assert_eq!(node.state(STREAM).map(|state| state.a), Some(0));
    assert_eq!((node.last_received(), node.sensors_row()), (None, None));
    let logged = logs.contents();
    assert!(
        logged.contains("ERROR")
            && logged.contains(&format!(
                "Endpoint {ENDPOINT}, stream {STREAM}: the batch was not written"
            ))
            && logged.contains("are all taken"),
        "{logged}"
    );

    // Past i64::MAX.
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    let last = process_create(ENDPOINT, STREAM, 1, i64::MAX, "last.exe");
    assert_eq!(
        node.send(&mut conn, batch(STREAM, vec![last.clone()])),
        ReceiverOutput::Disconnect
    );
    assert!(sent(&node).is_empty(), "nothing is stored");
    assert!(
        logs.contents().contains("up to i64::MAX"),
        "{}",
        logs.contents()
    );

    // Once keys are free, the endpoint's resend is stored.
    store.delete(&record_key(&sensor, BASE + 1)).unwrap();
    store.delete(&record_key(&sensor, i64::MAX)).unwrap();
    let mut conn = node.connection();
    assert_eq!(node.open_stream(&mut conn, STREAM).a, 0);
    assert_eq!(
        node.send(&mut conn, batch(STREAM, vec![free, crowded])),
        reply(vec![ack(STREAM, 2)])
    );
    let other = process_create(ENDPOINT, STREAM, 3, i64::MAX, "last.exe");
    assert_eq!(
        node.send(&mut conn, batch(STREAM, vec![other])),
        reply(vec![ack(STREAM, 3)])
    );
    assert_eq!(sent(&node), [BASE + 1, BASE + 50, i64::MAX]);
    drop(last);
}

#[test]
fn an_unconvertible_record_is_a_loss_and_the_rest_is_stored() {
    let node = Node::new();
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    let records = vec![
        process_create(ENDPOINT, STREAM, 1, BASE, "a.exe"),
        unconvertible(ENDPOINT, STREAM, 2),
        process_create(ENDPOINT, STREAM, 3, BASE + 2, "c.exe"),
    ];
    let third_hash = record_hash(&records[2]);
    let (logs, guard) = capture_logs();
    assert_eq!(
        node.send(&mut conn, batch(STREAM, records)),
        reply(vec![ack(STREAM, 3)])
    );
    drop(guard);
    assert!(
        logs.contents().contains(&format!(
            "WARN {CRATE_NAME}::comm::endpoint::receiver: Endpoint {ENDPOINT}, stream {STREAM}: \
             record 2 is not stored: "
        )),
        "{}",
        logs.contents()
    );
    assert_eq!(stored_seqs(&node.db, &ENDPOINT.to_string(), STREAM), [1, 3]);
    let losses = node.losses();
    assert_eq!(losses.len(), 1);
    let (key, _) = &losses[0];
    let mut prefix = endpoint_stream_key(ENTRY, ENDPOINT, STREAM).to_vec();
    prefix.extend_from_slice(&2_u64.to_be_bytes());
    prefix.extend_from_slice(&2_u64.to_be_bytes());
    prefix.push(2);
    assert!(key.starts_with(&prefix));
    assert_eq!(
        node.state(STREAM).and_then(|state| state.last_stored),
        Some((3, third_hash))
    );
}

#[test]
fn a_write_whose_records_all_fail_to_convert_still_sets_the_last_received_time() {
    let node = Node::new();
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    let before = nanos_of(Timestamp::now());
    let (output, stored_at) = node.send_reporting(
        &mut conn,
        batch(STREAM, vec![unconvertible(ENDPOINT, STREAM, 1)]),
    );
    assert_eq!(output, reply(vec![ack(STREAM, 1)]));
    assert_eq!(stored_at, None, "no record was stored");
    let last = node.last_received().expect("the last received time");
    let last = i64::from_be_bytes(last.try_into().unwrap());
    assert!(last >= before);
    assert_eq!(node.sensors_row(), None, "no record, no sensors row");
    assert!(node.records().is_empty(), "nothing is stored");

    // A write without records leaves it.
    let dropped = TelemetryMessage::DroppedRange(DroppedRange {
        stream: STREAM,
        from: 2,
        to: 2,
        reason: DropReason::RetentionExpired,
    });
    node.answer(&mut conn, dropped);
    assert_eq!(node.last_received(), Some(last.to_be_bytes().to_vec()));
}

#[test]
fn dropped_and_lost_ranges_are_recorded_once_each() {
    let node = Node::new();
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    node.answer(
        &mut conn,
        batch(
            STREAM,
            vec![process_create(ENDPOINT, STREAM, 1, BASE, "a.exe")],
        ),
    );
    let dropped = TelemetryMessage::DroppedRange(DroppedRange {
        stream: STREAM,
        from: 1,
        to: 3,
        reason: DropReason::BufferOverflow,
    });
    assert_eq!(
        node.send(&mut conn, dropped.clone()),
        reply(vec![ack(STREAM, 3)])
    );
    let losses = node.losses();
    assert_eq!(losses.len(), 1, "only the new tail, 2 to 3, is a loss");
    assert!(losses[0].0.starts_with(&{
        let mut prefix = endpoint_stream_key(ENTRY, ENDPOINT, STREAM).to_vec();
        prefix.extend_from_slice(&2_u64.to_be_bytes());
        prefix.extend_from_slice(&3_u64.to_be_bytes());
        prefix.push(0);
        prefix
    }));
    let writes = node.flows.controls().writes();
    assert_eq!(node.send(&mut conn, dropped), reply(vec![ack(STREAM, 3)]));
    assert_eq!(
        node.losses().len(),
        1,
        "a repeated dropped range changes nothing"
    );
    assert_eq!(node.flows.controls().writes(), writes);

    let lost = TelemetryMessage::LostOnReset(LostOnReset {
        old_stream: STREAM,
        ranges: vec![SeqRange { from: 2, to: 3 }],
    });
    assert!(
        !node
            .db
            .has_endpoint_lost_on_reset(ENTRY, ENDPOINT, STREAM, 2, 3)
            .unwrap(),
        "a dropped loss is not a lost-on-reset one"
    );
    node.answer(&mut conn, lost.clone());
    assert_eq!(
        node.losses().len(),
        2,
        "a dropped and a lost loss of one range both stay"
    );
    assert!(
        node.db
            .has_endpoint_lost_on_reset(ENTRY, ENDPOINT, STREAM, 2, 3)
            .unwrap()
    );
    assert!(
        !node
            .db
            .has_endpoint_lost_on_reset(ENTRY, ENDPOINT, STREAM, 2, 4)
            .unwrap()
    );
    let mut again = node.connection();
    node.answer(&mut again, lost);
    assert_eq!(
        node.losses().len(),
        2,
        "a lost range received again adds nothing"
    );
}

#[test]
fn the_receiving_rules_are_the_crates() {
    let node = Node::new();
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    let records: Vec<Vec<u8>> = (1..=3)
        .map(|seq| {
            process_create(
                ENDPOINT,
                STREAM,
                seq,
                BASE + 10 * i64::try_from(seq).unwrap(),
                "p.exe",
            )
        })
        .collect();

    // Only A + 1 is taken.
    assert_eq!(
        node.send(&mut conn, batch(STREAM, vec![records[1].clone()])),
        reply(vec![
            ack(STREAM, 0),
            error(STREAM, TelemetryError::Gap { expected: 1 })
        ])
    );
    assert!(node.records().is_empty(), "nothing is stored");
    assert_eq!(
        node.send(&mut conn, batch(STREAM, records[..2].to_vec())),
        reply(vec![ack(STREAM, 2)])
    );
    // A resent batch at or below A is acknowledged without a write.
    let writes = node.flows.controls().writes();
    assert_eq!(
        node.send(&mut conn, batch(STREAM, records[..2].to_vec())),
        reply(vec![ack(STREAM, 2)])
    );
    assert_eq!(node.flows.controls().writes(), writes);
    assert_eq!(stored_seqs(&node.db, &ENDPOINT.to_string(), STREAM), [1, 2]);

    // A kind outside the hello_ack stores what came before it and keeps the
    // connection.
    let unsupported = vec![records[2].clone(), unaccepted(ENDPOINT, STREAM, 4)];
    assert_eq!(
        node.send(&mut conn, batch(STREAM, unsupported)),
        reply(vec![
            ack(STREAM, 3),
            error(STREAM, TelemetryError::UnsupportedKind)
        ])
    );
    assert_eq!(
        stored_seqs(&node.db, &ENDPOINT.to_string(), STREAM),
        [1, 2, 3]
    );

    // A record naming another endpoint stores nothing of its batch and
    // closes the connection.
    let foreign = vec![
        process_create(ENDPOINT, STREAM, 4, BASE + 40, "p.exe"),
        process_create(OTHER_ENDPOINT, STREAM, 5, BASE + 50, "p.exe"),
    ];
    assert_eq!(
        node.send(&mut conn, batch(STREAM, foreign)),
        ReceiverOutput::Disconnect
    );
    assert_eq!(
        stored_seqs(&node.db, &ENDPOINT.to_string(), STREAM),
        [1, 2, 3]
    );
    assert!(
        stored_records(&node.db, &OTHER_ENDPOINT.to_string()).is_empty(),
        "nothing is stored"
    );

    // A closed stream is refused.
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    node.answer(
        &mut conn,
        TelemetryMessage::CloseStream(CloseStream { stream: STREAM }),
    );
    assert_eq!(
        node.send(
            &mut conn,
            TelemetryMessage::OpenStream(OpenStream { stream: STREAM })
        ),
        reply(vec![error(STREAM, TelemetryError::Closed)])
    );
}

#[test]
fn prune_forgets_streams_closed_thirty_days_ago_and_keeps_their_records() {
    let node = Node::new();
    let mut conn = node.connection();
    for stream in [STREAM, OTHER_STREAM] {
        // Opening the second closes the first.
        node.open_stream(&mut conn, stream);
        node.answer(
            &mut conn,
            batch(
                stream,
                vec![process_create(ENDPOINT, stream, 1, BASE, "p.exe")],
            ),
        );
        node.answer(
            &mut conn,
            TelemetryMessage::DroppedRange(DroppedRange {
                stream,
                from: 2,
                to: 2,
                reason: DropReason::TooLarge,
            }),
        );
    }
    node.answer(
        &mut conn,
        TelemetryMessage::CloseStream(CloseStream {
            stream: OTHER_STREAM,
        }),
    );
    let first = node
        .state(STREAM)
        .and_then(|state| state.closed_at_ns)
        .expect("closed");
    let second = node
        .state(OTHER_STREAM)
        .and_then(|state| state.closed_at_ns)
        .expect("closed");
    assert!(first < second);

    // The closed times are read back by the next generation.
    let node = node.reopen();
    let (logs, guard) = capture_logs();
    node.flows.controls().fail_writes(true);
    node.flows.prune(ts(first) + RECEIVER_CLOSED_RETENTION);
    assert!(
        node.state(STREAM).is_some(),
        "a failed prune forgets nothing"
    );
    assert!(
        logs.contents()
            .contains("closed telemetry streams were not forgotten"),
        "{}",
        logs.contents()
    );
    node.flows.controls().fail_writes(false);

    node.flows.prune(ts(first) + RECEIVER_CLOSED_RETENTION);
    drop(guard);
    assert!(
        logs.contents()
            .contains("forgot 1 stream(s) closed 30 days ago or more"),
        "{}",
        logs.contents()
    );
    assert_eq!(node.state(STREAM), None, "closed 30 days ago: forgotten");
    assert!(
        node.state(OTHER_STREAM).is_some(),
        "closed less than 30 days ago: kept"
    );
    assert_eq!(node.records().len(), 2, "the records stay");
    assert_eq!(node.losses().len(), 2, "the losses stay");

    // The stream's id is new to the entry again.
    let mut conn = node.connection();
    assert_eq!(node.open_stream(&mut conn, STREAM).a, 0);
}

// ---------------------------------------------------------------------------
// The entry_id and the stream held
// ---------------------------------------------------------------------------

#[test]
fn a_new_entry_id_forgets_the_old_streams_and_keeps_their_losses() {
    let node = Node::new();
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    node.answer(
        &mut conn,
        batch(
            STREAM,
            vec![process_create(ENDPOINT, STREAM, 1, BASE, "a.exe")],
        ),
    );
    node.answer(
        &mut conn,
        TelemetryMessage::DroppedRange(DroppedRange {
            stream: STREAM,
            from: 2,
            to: 4,
            reason: DropReason::BufferOverflow,
        }),
    );

    let state = node.state(STREAM);
    assert_eq!(state.as_ref().map(|state| state.a), Some(4));
    let losses = node.losses();
    assert_eq!(losses.len(), 1);

    // A write that fails once the new stream is built changes nothing.
    node.db.fail_entry_id_writes_for_test(true);
    let e = node
        .flows
        .lock()
        .change_entry_id(OTHER_ENTRY)
        .expect_err("the entry_id cannot be stored");
    node.db.fail_entry_id_writes_for_test(false);
    assert!(
        format!("{e:#}").contains("injected failure writing the endpoint entry_id"),
        "{e:#}"
    );
    assert_eq!(node.db.endpoint_entry_id().unwrap(), Some(ENTRY));
    assert_eq!(node.flows.entry_id(), Some(ENTRY));
    assert_eq!(node.state(STREAM), state, "the stream state stays");
    assert_eq!(node.losses(), losses, "the losses stay");

    node.flows
        .lock()
        .change_entry_id(OTHER_ENTRY)
        .expect("the entry_id changes");
    assert_eq!(node.db.endpoint_entry_id().unwrap(), Some(OTHER_ENTRY));
    assert_eq!(node.flows.entry_id(), Some(OTHER_ENTRY));
    assert!(
        node.db.endpoint_streams(ENTRY).unwrap().is_empty(),
        "no stream state is stored"
    );
    assert_eq!(node.losses().len(), 1, "the old entry_id's losses stay");
    assert_eq!(node.records().len(), 1, "the records stay");

    let mut conn = node.connection();
    assert_eq!(
        node.open_stream(&mut conn, STREAM).a,
        0,
        "the stream starts empty"
    );
    assert!(stored_state(&node.db, OTHER_ENTRY, ENDPOINT, STREAM).is_some());
}

#[test]
fn without_an_entry_id_no_stream_is_held_until_one_is_stored() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = Database::open(dir.path(), &DbOptions::default()).expect("open the database");
    let flows = EndpointFlows::new(db.clone());
    assert_eq!(flows.entry_id(), None);
    let mut conn = ReceiverConnection::new(ENDPOINT, convert::accepted_kinds());
    let (logs, guard) = capture_logs();
    let handled = flows.handle(
        &CancellationToken::new(),
        &mut conn,
        Delivered::Message(TelemetryMessage::OpenStream(OpenStream { stream: STREAM })),
    );
    drop(guard);
    assert!(matches!(
        handled,
        Handled::Done {
            output: ReceiverOutput::Disconnect,
            ..
        }
    ));
    assert!(
        logs.contents().contains(&format!(
            "Endpoint {ENDPOINT}: no telemetry stream is served; closing the connection"
        )),
        "{}",
        logs.contents()
    );
    flows
        .lock()
        .change_entry_id(ENTRY)
        .expect("the first entry_id is stored");
    assert_eq!(flows.entry_id(), Some(ENTRY));
    assert_eq!(db.endpoint_entry_id().unwrap(), Some(ENTRY));
}

#[test]
fn an_entry_id_change_is_refused_while_the_stored_one_cannot_be_read() {
    let node = Node::new();
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    let mut guard = node.flows.lock();
    node.db
        .put_cf_for_test(ENDPOINT_ENTRY_CF, b"entry_id", b"short")
        .expect("write");
    let e = guard
        .change_entry_id(OTHER_ENTRY)
        .expect_err("the replaced entry_id is unknown");
    drop(guard);
    assert!(
        format!("{e:#}").contains("cannot tell which entry_id the new one replaces"),
        "{e:#}"
    );
    assert_eq!(
        node.db
            .get_cf_for_test(ENDPOINT_ENTRY_CF, b"entry_id")
            .unwrap(),
        Some(b"short".to_vec()),
        "nothing is written"
    );
    assert!(node.state(STREAM).is_some(), "the stream state stays");
    assert_eq!(node.flows.entry_id(), Some(ENTRY), "the stream held stays");
}

#[test]
fn a_stream_state_that_cannot_be_read_is_read_again_at_the_next_call() {
    let node = Node::new();
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    let key = endpoint_stream_key(ENTRY, ENDPOINT, STREAM);
    let good = node
        .db
        .get_cf_for_test(ENDPOINT_STREAMS_CF, &key)
        .unwrap()
        .unwrap();
    node.db
        .put_cf_for_test(ENDPOINT_STREAMS_CF, &key, b"garbage")
        .unwrap();

    let flows = EndpointFlows::new(node.db.clone());
    let (logs, guard) = capture_logs();
    assert_eq!(flows.entry_id(), None, "the state does not decode");
    drop(guard);
    assert!(
        logs.contents()
            .contains(&format!("cannot read the stream state of entry_id {ENTRY}")),
        "{}",
        logs.contents()
    );
    let mut conn = node.connection();
    let handled = flows.handle(
        &CancellationToken::new(),
        &mut conn,
        Delivered::Message(TelemetryMessage::OpenStream(OpenStream { stream: STREAM })),
    );
    assert!(matches!(
        handled,
        Handled::Done {
            output: ReceiverOutput::Disconnect,
            ..
        }
    ));

    node.db
        .put_cf_for_test(ENDPOINT_STREAMS_CF, &key, &good)
        .unwrap();
    assert_eq!(flows.entry_id(), Some(ENTRY), "read again once it can be");
}

#[test]
fn an_entry_id_that_cannot_be_read_serves_no_stream() {
    let node = Node::new();
    node.db
        .put_cf_for_test(ENDPOINT_ENTRY_CF, b"entry_id", b"short")
        .unwrap();
    let flows = EndpointFlows::new(node.db.clone());
    let (logs, guard) = capture_logs();
    assert_eq!(flows.entry_id(), None);
    drop(guard);
    assert!(
        logs.contents().contains("no telemetry stream is served"),
        "{}",
        logs.contents()
    );
}

#[test]
fn a_call_that_panicked_under_the_lock_reads_the_streams_again() {
    let node = Node::new();
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    node.flows.controls().panic_next_lock();
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        node.flows.load();
    }));
    assert!(panicked.is_err(), "the injected panic");

    let (logs, guard) = capture_logs();
    assert_eq!(node.flows.entry_id(), Some(ENTRY));
    drop(guard);
    assert!(
        logs.contents().contains("reading them again"),
        "{}",
        logs.contents()
    );
    // The panic closed the connection; the endpoint opens the stream again.
    let mut conn = node.connection();
    assert_eq!(node.open_stream(&mut conn, STREAM).a, 0);
    assert_eq!(
        node.send(
            &mut conn,
            batch(
                STREAM,
                vec![process_create(ENDPOINT, STREAM, 1, BASE, "a.exe")]
            ),
        ),
        reply(vec![ack(STREAM, 1)])
    );
}

#[test]
fn an_empty_change_set_that_fails_is_logged_without_a_stream() {
    use senta_protocol::telemetry::ReceiverStore;

    let node = Node::new();
    let mut store = node.flows.store();
    node.flows.controls().fail_writes(true);
    let (logs, guard) = capture_logs();
    assert!(store.write(ENTRY, Vec::new()).is_err());
    drop(guard);
    assert!(
        logs.contents()
            .contains("Endpoint entry: an empty batch was not written"),
        "{}",
        logs.contents()
    );
}

#[test]
fn a_record_that_does_not_decode_is_not_a_row() {
    let record = senta_protocol::telemetry::ReceiverRecord {
        endpoint_id: ENDPOINT,
        stream: STREAM,
        seq: 1,
        bytes: vec![0xff; 4],
    };
    let reason = record_row(&record).expect_err("the bytes are not a record");
    assert!(
        reason.starts_with("the record does not decode: "),
        "{reason}"
    );
}

#[test]
fn times_outside_i64_nanoseconds_are_errors() {
    assert!(nanos(Timestamp::MAX).is_err());
    assert_eq!(nanos(ts(BASE)).unwrap(), BASE);
    let state = flow_state(StoredStream {
        a: 3,
        last_stored: None,
        closed_at_ns: Some(BASE),
    })
    .unwrap();
    assert_eq!(state.closed_at, Some(ts(BASE)));
}

#[test]
fn a_stopped_connection_writes_nothing() {
    let node = Node::new();
    let mut conn = node.connection();
    let stop = CancellationToken::new();
    stop.cancel();
    let handled = node.flows.handle(
        &stop,
        &mut conn,
        Delivered::Message(TelemetryMessage::OpenStream(OpenStream { stream: STREAM })),
    );
    assert!(matches!(handled, Handled::Stopped));
    assert_eq!(node.state(STREAM), None);
}

#[test]
fn an_oversize_batch_is_answered_too_large() {
    let node = Node::new();
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    let handled = node.flows.handle(
        &CancellationToken::new(),
        &mut conn,
        Delivered::BatchTooLarge(STREAM),
    );
    match handled {
        Handled::Done {
            output, stored_at, ..
        } => {
            assert_eq!(output, reply(vec![error(STREAM, TelemetryError::TooLarge)]));
            assert_eq!(stored_at, None);
        }
        Handled::Stopped => panic!("not stopped"),
    }
}

#[test]
fn retention_deletes_old_endpoint_records() {
    let node = Node::new();
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    let records = vec![
        process_create(ENDPOINT, STREAM, 1, BASE, "old.exe"),
        process_create(ENDPOINT, STREAM, 2, BASE + 10, "new.exe"),
    ];
    node.answer(&mut conn, batch(STREAM, records));
    node.db.retain_older_than_for_test(BASE + 5).unwrap();
    let images: Vec<String> = node.records().into_iter().map(|(_, r)| r.image).collect();
    assert_eq!(
        images,
        ["new.exe"],
        "the endpoint is a sensor retention walks"
    );
}

// ---------------------------------------------------------------------------
// A process killed while it writes
// ---------------------------------------------------------------------------

/// Names the directory the child writes batches into, and marks the child.
const KILL_DIR_ENV: &str = "GIGANTO_TEST_ENDPOINT_KILL_DIR";
/// What the child prints after each batch it wrote.
const WRITTEN_MARK: &str = "endpoint-batch-written";
/// How many batches the parent waits for before it kills the child.
const BATCHES_BEFORE_KILL: usize = 40;

/// A process killed during writes leaves every batch whole or absent: the
/// child, this test run again, writes batches until it is killed with
/// `SIGKILL`; the database it leaves holds, for every stream, an `A` equal
/// to the highest sequence number among the stream's stored records, and
/// the endpoint's resend on the same stream stores no record twice.
#[test]
fn a_killed_process_leaves_every_batch_whole_or_absent() {
    use std::io::BufRead;

    if let Some(dir) = std::env::var_os(KILL_DIR_ENV) {
        write_until_killed(std::path::Path::new(&dir));
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let name = module_path!()
        .split_once("::")
        .map_or(module_path!(), |(_, path)| path);
    let mut child = std::process::Command::new(std::env::current_exe().expect("the test binary"))
        .args([
            &format!("{name}::a_killed_process_leaves_every_batch_whole_or_absent"),
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(KILL_DIR_ENV, dir.path())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("run the child");
    let stdout = child.stdout.take().expect("the child's stdout");
    let written = std::io::BufReader::new(stdout)
        .lines()
        .map_while(Result::ok)
        .filter(|line| line.starts_with(WRITTEN_MARK))
        .take(BATCHES_BEFORE_KILL)
        .count();
    child.kill().expect("kill the child");
    child.wait().expect("reap the child");
    assert_eq!(written, BATCHES_BEFORE_KILL, "the child wrote batches");

    let node = Node::open(dir, None);
    let sensor = ENDPOINT.to_string();
    assert!(
        node.state(STREAM).unwrap().a >= 5 * u64::try_from(BATCHES_BEFORE_KILL).unwrap(),
        "every acknowledged batch survives the kill"
    );
    let streams = node.db.endpoint_streams(ENTRY).unwrap();
    assert!(!streams.is_empty(), "nothing is left");
    for ((_, stream), state) in &streams {
        let seqs = stored_seqs(&node.db, &sensor, *stream);
        assert_eq!(
            seqs.iter().max().copied().unwrap_or(0),
            state.a,
            "stream {stream}: A is the last record stored"
        );
        let mut unique = seqs.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), seqs.len());
    }

    // The endpoint resends everything it sent on the open stream.
    let ((_, stream), state) = streams
        .iter()
        .find(|(_, state)| state.closed_at_ns.is_none())
        .copied()
        .expect("the open stream");
    let mut conn = node.connection();
    assert_eq!(node.open_stream(&mut conn, stream).a, state.a);
    let resend: Vec<Vec<u8>> = (1..=state.a + 3)
        .map(|seq| killed_record(stream, seq))
        .collect();
    for chunk in resend.chunks(8) {
        let output = node.send(&mut conn, batch(stream, chunk.to_vec()));
        assert!(matches!(output, ReceiverOutput::Reply(_)), "{output:?}");
    }
    let mut seqs = stored_seqs(&node.db, &sensor, stream);
    seqs.sort_unstable();
    let expected: Vec<u64> = (1..=state.a + 3).collect();
    assert_eq!(seqs, expected, "no record stored twice, none missing");
}

/// The record `seq` of `stream` the child writes.
fn killed_record(stream: Uuid, seq: u64) -> Vec<u8> {
    let time = BASE + i64::try_from(seq).unwrap();
    process_create(ENDPOINT, stream, seq, time, "killed.exe")
}

/// Writes batches of five records into the database in `dir` until the
/// process is killed, printing a mark after each.
fn write_until_killed(dir: &std::path::Path) {
    let db = Database::open(dir, &DbOptions::default()).expect("open the database");
    db.replace_endpoint_entry_id(ENTRY, None)
        .expect("store the entry_id");
    let flows = EndpointFlows::new(db);
    let mut conn = ReceiverConnection::new(ENDPOINT, convert::accepted_kinds());
    let stop = CancellationToken::new();
    let mut send = |message| match flows.handle(&stop, &mut conn, Delivered::Message(message)) {
        Handled::Done {
            output: ReceiverOutput::Reply(_),
            ..
        } => {}
        other => panic!("{other:?}"),
    };
    send(TelemetryMessage::OpenStream(OpenStream { stream: STREAM }));
    let mut seq = 0;
    loop {
        let records = (seq + 1..=seq + 5)
            .map(|seq| killed_record(STREAM, seq))
            .collect();
        send(batch(STREAM, records));
        seq += 5;
        println!("{WRITTEN_MARK} {seq}");
    }
}

/// Builds a host-state record without enforcing sender-only envelope rules.
pub(crate) fn host_state_record(header: RecordHeader, kind: u16, body: RecordBody) -> Vec<u8> {
    Record {
        header,
        kind,
        schema: 1,
        body,
    }
    .to_bytes()
    .unwrap()
}

pub(crate) fn host_state_body(part: u16) -> RecordBody {
    RecordBody::encode(
        &serde_json::json!({"snapshot": 7, "state": "full", "part": part, "parts": 3,
        "content_hash": "ab".repeat(32), "rows": [{"name": "host"}]}),
    )
    .unwrap()
}

/// Values rejected by the host-state decoder, carried in otherwise valid envelopes.
pub(crate) fn invalid_host_state_bodies() -> Vec<RecordBody> {
    struct Bytes([u8; 2]);
    impl serde::Serialize for Bytes {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_bytes(&self.0)
        }
    }
    #[derive(serde::Serialize)]
    struct Envelope<T> {
        snapshot: u64,
        state: &'static str,
        part: u16,
        parts: u16,
        rows: [std::collections::BTreeMap<&'static str, T>; 1],
    }

    fn body(value: impl serde::Serialize) -> RecordBody {
        RecordBody::encode(&Envelope {
            snapshot: 1,
            state: "full",
            part: 1,
            parts: 1,
            rows: [std::collections::BTreeMap::from([("value", value)])],
        })
        .unwrap()
    }

    let invalid_scalars = [
        serde_json::json!(1.5),
        serde_json::Value::Null,
        serde_json::json!(u64::MAX),
    ]
    .into_iter()
    .flat_map(|value| {
        [
            value.clone(),
            serde_json::json!([value.clone()]),
            serde_json::json!({"nested": value}),
        ]
    });
    let mut bodies: Vec<_> = [
        serde_json::json!([[1]]),
        serde_json::json!({"nested": {"v": true}}),
        serde_json::json!([{"v": 1}]),
        serde_json::json!({"nested": [1]}),
    ]
    .into_iter()
    .chain(invalid_scalars)
    .map(body)
    .collect();
    bodies.extend([
        body(Bytes([1, 2])),
        body([Bytes([1, 2])]),
        body(std::collections::BTreeMap::from([(
            "nested",
            Bytes([1, 2]),
        )])),
    ]);
    let below_min = i128::from(i64::MIN) - 1;
    bodies.extend([
        body(below_min),
        body([below_min]),
        body(std::collections::BTreeMap::from([("nested", below_min)])),
    ]);
    bodies
}

#[test]
fn all_host_state_kinds_are_stored_and_acknowledged() {
    let node = Node::new();
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    let records: Vec<_> = (1300..=1313)
        .enumerate()
        .map(|(i, kind)| {
            host_state_record(
                header(ENDPOINT, STREAM, u64::try_from(i).unwrap() + 1, BASE),
                kind,
                host_state_body(1),
            )
        })
        .collect();
    assert_eq!(
        node.send(&mut conn, batch(STREAM, records.clone())),
        reply(vec![ack(STREAM, 14)])
    );
    let rows = node.db.entries_for_test("endpoint host state").unwrap();
    assert_eq!(rows.len(), 14);
    for (i, (key, value)) in rows.into_iter().enumerate() {
        assert_eq!(
            key,
            record_key(&ENDPOINT.to_string(), BASE + i64::try_from(i).unwrap())
        );
        assert_eq!(value, stored_value(&records[i]));
        let stored: giganto_client::ingest::host_state::HostState =
            bincode::deserialize(&value).unwrap();
        assert_eq!(stored.kind, 1300 + u16::try_from(i).unwrap());
        assert_eq!(stored.endpoint.event_time, BASE);
    }
}

#[test]
fn host_state_parts_at_the_same_time_take_distinct_keys() {
    let node = Node::new();
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    let records: Vec<_> = (1..=2)
        .map(|part| {
            host_state_record(
                header(ENDPOINT, STREAM, u64::from(part), BASE),
                1300,
                host_state_body(part),
            )
        })
        .collect();
    assert_eq!(
        node.send(&mut conn, batch(STREAM, records.clone())),
        reply(vec![ack(STREAM, 2)])
    );
    let rows = node.db.entries_for_test("endpoint host state").unwrap();
    assert_eq!(rows.len(), 2);
    for (i, (key, value)) in rows.into_iter().enumerate() {
        assert_eq!(
            key,
            record_key(&ENDPOINT.to_string(), BASE + i64::try_from(i).unwrap())
        );
        assert_eq!(value, stored_value(&records[i]));
        let stored: giganto_client::ingest::host_state::HostState =
            bincode::deserialize(&value).unwrap();
        assert_eq!(stored.part, u16::try_from(i).unwrap() + 1);
        assert_eq!(stored.snapshot, 7);
        assert_eq!(stored.endpoint.event_time, BASE);
    }
}

#[test]
fn host_state_receiver_accepts_only_schema_one() {
    let node = Node::new();
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    for (i, kind) in (1300..=1313).enumerate() {
        let seq = u64::try_from(i).unwrap() + 1;
        let mut record = Record {
            header: header(ENDPOINT, STREAM, seq, BASE),
            kind,
            schema: 1,
            body: host_state_body(1),
        };
        for schema in [0, 2, u16::MAX] {
            record.schema = schema;
            assert_eq!(
                node.send(&mut conn, batch(STREAM, vec![record.to_bytes().unwrap()])),
                reply(vec![
                    ack(STREAM, seq - 1),
                    error(STREAM, TelemetryError::UnsupportedKind)
                ]),
                "kind {kind}, schema {schema}"
            );
            assert_eq!(
                node.db
                    .entries_for_test("endpoint host state")
                    .unwrap()
                    .len(),
                i,
                "an unsupported schema stores nothing"
            );
            assert_eq!(node.losses(), Vec::<(Vec<u8>, Vec<u8>)>::new());
        }
        record.schema = 1;
        let bytes = record.to_bytes().unwrap();
        assert_eq!(
            node.send(&mut conn, batch(STREAM, vec![bytes.clone()])),
            reply(vec![ack(STREAM, seq)])
        );
        let rows = node.db.entries_for_test("endpoint host state").unwrap();
        assert_eq!(rows.len(), i + 1);
        assert_eq!(rows.last().unwrap().1, stored_value(&bytes));
    }
}

/// A body with all required fields but an invalid SHA-256 byte-string length.
pub(crate) fn invalid_amsi_body() -> RecordBody {
    struct BadHash;
    impl serde::Serialize for BadHash {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_bytes(&[0xab; 31])
        }
    }
    #[derive(serde::Serialize)]
    struct Body {
        app_name: &'static str,
        app_family: &'static str,
        content_state: &'static str,
        original_size: u64,
        truncated: bool,
        content_sha256: BadHash,
        provider_dropped: u64,
    }
    RecordBody::encode(&Body {
        app_name: "PowerShell",
        app_family: "powershell",
        content_state: "suppressed",
        original_size: 0,
        truncated: false,
        content_sha256: BadHash,
        provider_dropped: 0,
    })
    .unwrap()
}

pub(crate) fn amsi_body(content_bytes: Option<Vec<u8>>) -> RecordBody {
    use senta_protocol::telemetry::amsi::AmsiScanBody;
    let full = content_bytes.is_some();
    let original_size = content_bytes
        .as_ref()
        .map_or(0, |bytes| u64::try_from(bytes.len()).unwrap());
    AmsiScanBody {
        app_name: "PowerShell".to_owned(),
        app_family: "powershell".to_owned(),
        content_name: None,
        session: None,
        process_id: None,
        process_start_time: None,
        process_image: None,
        user_sid: None,
        content_state: if full { "full" } else { "suppressed" }.to_owned(),
        content_text: None,
        content_bytes,
        original_size,
        truncated: false,
        content_sha256: [0xab; 32],
        stored_sha256: full.then_some([0xcd; 32]),
        suppressed_count: (!full).then_some(3),
        provider_dropped: 0,
    }
    .to_body()
    .unwrap()
}

/// A Windows ETW body with every required field.
pub(crate) fn etw_body() -> RecordBody {
    use senta_protocol::telemetry::etw::WindowsEtwBody;
    WindowsEtwBody {
        provider: "Provider".to_owned(),
        provider_guid: Uuid::from_u128(0x1234),
        event_id: 42,
        version: 1,
        level: 2,
        opcode: 3,
        task: 4,
        keywords: 5,
        process_id: 6,
        thread_id: 7,
        process_start_time: None,
        process_image: None,
        properties: Vec::new(),
    }
    .to_body()
    .unwrap()
}

/// Returns one record for each raw-data column family the entry stores in,
/// `endpoint etw` included, all at `event_time` and numbered from
/// `first_seq`: one of every accepted kind but the host-state kinds after
/// the first and the macOS event kinds after the first, which share a family.
pub(crate) fn one_record_per_column_family(
    endpoint_id: Uuid,
    stream: Uuid,
    first_seq: u64,
    event_time: i64,
) -> Vec<Vec<u8>> {
    const FIRST_HOST_STATE_KIND: u16 = 1300;
    const LAST_HOST_STATE_KIND: u16 = 1313;
    const FIRST_MACOS_EVENT_KIND: u16 = 1204;
    const LAST_MACOS_EVENT_KIND: u16 = 1211;
    convert::ACCEPTED_KINDS
        .into_iter()
        .filter(|&kind| !(FIRST_HOST_STATE_KIND + 1..=LAST_HOST_STATE_KIND).contains(&kind))
        .filter(|&kind| !(FIRST_MACOS_EVENT_KIND + 1..=LAST_MACOS_EVENT_KIND).contains(&kind))
        .zip(first_seq..)
        .map(|(kind, seq)| {
            let body = match kind {
                FIRST_HOST_STATE_KIND => host_state_body(1),
                kind::ENDPOINT_VERDICT => RecordBody::encode(&verdict_body()).unwrap(),
                kind::AMSI_SCAN => amsi_body(None),
                kind::WINDOWS_ETW => etw_body(),
                kind::MACOS_PROCESS_EXEC..=LAST_MACOS_EVENT_KIND => macos::full_body(kind),
                _ => RecordBody::default(),
            };
            Record {
                header: header(endpoint_id, stream, seq, event_time),
                kind,
                schema: 1,
                body,
            }
            .to_bytes()
            .unwrap()
        })
        .collect()
}

/// Returns the raw-data column family `bytes` is stored in.
pub(crate) fn column_family_of(bytes: &[u8]) -> &'static str {
    convert::convert(Record::from_bytes(bytes).expect("the record decodes"))
        .expect("the record converts")
        .event
        .column_family()
}

/// A record of each newly accepted kind, without a process key.
pub(crate) fn depth_records(endpoint_id: Uuid, stream: Uuid) -> Vec<Vec<u8>> {
    let bodies = [
        (
            kind::SYSMON_SERVICE_STATE_CHANGE,
            sysmon::Body::from(sysmon::ServiceStateChange {
                state: Some("Started".to_owned()),
                version: Some("15".to_owned()),
                schema_version: Some("4.9".to_owned()),
            })
            .to_record_body()
            .unwrap(),
        ),
        (
            kind::SYSMON_CONFIG_CHANGE,
            sysmon::Body::from(sysmon::ConfigChange {
                configuration: Some("config.xml".to_owned()),
                configuration_file_hash: Some("SHA256=abCD".to_owned()),
            })
            .to_record_body()
            .unwrap(),
        ),
        (
            kind::SYSMON_ERROR,
            sysmon::Body::from(sysmon::ErrorReport {
                id: Some("1".to_owned()),
                description: Some("error".to_owned()),
            })
            .to_record_body()
            .unwrap(),
        ),
        (kind::AMSI_SCAN, amsi_body(None)),
        (kind::WINDOWS_ETW, etw_body()),
    ];
    bodies
        .into_iter()
        .enumerate()
        .map(|(i, (kind, body))| {
            Record {
                header: RecordHeader {
                    process_key: None,
                    ..header(endpoint_id, stream, u64::try_from(i).unwrap() + 1, BASE)
                },
                kind,
                schema: 1,
                body,
            }
            .to_bytes()
            .unwrap()
        })
        .collect()
}

#[test]
fn the_five_depth_kinds_are_stored_and_acknowledged() {
    let node = Node::new();
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    let records = depth_records(ENDPOINT, STREAM);
    assert_eq!(
        node.send(&mut conn, batch(STREAM, records.clone())),
        reply(vec![ack(STREAM, 5)])
    );
    for (bytes, family) in records.iter().zip([
        "sysmon service state change",
        "sysmon config change",
        "sysmon error",
        "endpoint amsi",
        "endpoint etw",
    ]) {
        let rows = node.db.entries_for_test(family).unwrap();
        assert_eq!(
            rows,
            vec![(record_key(&ENDPOINT.to_string(), BASE), stored_value(bytes))],
            "{family}"
        );
    }
    assert_eq!(node.losses(), Vec::new());
}

#[test]
fn the_five_depth_kinds_accept_only_schema_one() {
    let node = Node::new();
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    for bytes in depth_records(ENDPOINT, STREAM) {
        let mut record = Record::from_bytes(&bytes).unwrap();
        let seq = record.header.seq;
        let family = convert::convert(record.clone())
            .unwrap()
            .event
            .column_family();
        for schema in [0, 2, u16::MAX] {
            record.schema = schema;
            assert_eq!(
                node.send(&mut conn, batch(STREAM, vec![record.to_bytes().unwrap()])),
                reply(vec![
                    ack(STREAM, seq - 1),
                    error(STREAM, TelemetryError::UnsupportedKind)
                ]),
                "kind {}, schema {schema}",
                record.kind
            );
            assert_eq!(node.db.entries_for_test(family).unwrap(), Vec::new());
            assert_eq!(node.losses(), Vec::new());
        }
        assert_eq!(
            node.send(&mut conn, batch(STREAM, vec![bytes.clone()])),
            reply(vec![ack(STREAM, seq)])
        );
        assert_eq!(
            node.db.entries_for_test(family).unwrap(),
            vec![(
                record_key(&ENDPOINT.to_string(), BASE),
                stored_value(&bytes)
            )]
        );
    }
}

#[test]
fn an_amsi_bad_hash_is_a_conversion_loss_and_the_next_record_is_stored() {
    let node = Node::new();
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    let bad = host_state_record(
        header(ENDPOINT, STREAM, 1, BASE),
        kind::AMSI_SCAN,
        invalid_amsi_body(),
    );
    let next = host_state_record(
        header(ENDPOINT, STREAM, 2, BASE + 1),
        kind::AMSI_SCAN,
        amsi_body(None),
    );
    assert_eq!(
        node.send(&mut conn, batch(STREAM, vec![bad.clone(), next.clone()])),
        reply(vec![ack(STREAM, 2)])
    );
    assert_eq!(
        node.db.entries_for_test("endpoint amsi").unwrap(),
        vec![(
            record_key(&ENDPOINT.to_string(), BASE + 1),
            stored_value(&next)
        )]
    );
    let losses = node.losses();
    assert_eq!(losses.len(), 1);
    let mut prefix = endpoint_stream_key(ENTRY, ENDPOINT, STREAM).to_vec();
    prefix.extend_from_slice(&1_u64.to_be_bytes());
    prefix.extend_from_slice(&1_u64.to_be_bytes());
    prefix.push(LossReason::ConversionFailure.code());
    assert!(losses[0].0.starts_with(&prefix));
    assert_eq!(losses[0].1, convert_error(&bad).as_bytes());
    assert!(convert_error(&bad).contains("does not decode"));
}

#[test]
fn a_128_kib_amsi_content_is_stored_whole() {
    let node = Node::new();
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    let content: Vec<_> = (0..131_072)
        .map(|i| u8::try_from(i % 256).unwrap())
        .collect();
    let bytes = host_state_record(
        header(ENDPOINT, STREAM, 1, BASE),
        kind::AMSI_SCAN,
        amsi_body(Some(content.clone())),
    );
    assert_eq!(
        node.send(&mut conn, batch(STREAM, vec![bytes.clone()])),
        reply(vec![ack(STREAM, 1)])
    );
    let rows = node.db.entries_for_test("endpoint amsi").unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].1, stored_value(&bytes));
    let stored: giganto_client::ingest::log::Amsi = bincode::deserialize(&rows[0].1).unwrap();
    assert_eq!(stored.content_bytes, Some(content));
    assert_eq!(node.losses(), Vec::new());
}

#[test]
fn notifications_accumulate_successful_writes_and_exclude_a_failed_change_set() {
    use senta_protocol::telemetry::{ReceiverRecord, ReceiverStore};

    let node = Node::open(tempfile::tempdir().unwrap(), Some(1));
    let mut store = node.flows.store();
    let change = |seq, time| {
        ReceiverChange::AppendRecord(ReceiverRecord {
            endpoint_id: ENDPOINT,
            stream: STREAM,
            seq,
            bytes: host_state_record(
                header(ENDPOINT, STREAM, seq, time),
                1300,
                host_state_body(1),
            ),
        })
    };
    store.write(ENTRY, vec![change(1, BASE)]).unwrap();
    store.write(ENTRY, vec![change(2, BASE + 1)]).unwrap();
    store.write(ENTRY, Vec::new()).unwrap();
    // The first record of this batch finds a key, but the second exhausts
    // the probe limit. Neither is committed or collected.
    assert!(
        store
            .write(ENTRY, vec![change(3, BASE + 2), change(4, BASE)])
            .is_err()
    );
    let notifications = store.notifications.take();
    assert_eq!(notifications.len(), 2);
    let rows = node.db.entries_for_test("endpoint host state").unwrap();
    assert_eq!(rows.len(), 2);
    for (row, (record_type, notification)) in rows.iter().zip(notifications) {
        assert_eq!(
            record_type,
            giganto_client::publish::stream::RequestStreamRecord::EndpointHostState
        );
        assert_eq!(
            row.0,
            record_key(&notification.sensor, notification.timestamp)
        );
        assert_eq!(*row.1, notification.value);
    }
}

/// A summary fixture shared by endpoint delivery and conversion tests.
pub(crate) fn verdict_body() -> senta_protocol::telemetry::verdict::EndpointVerdictBody {
    use senta_protocol::telemetry::verdict::{DroppedVerdicts, EndpointVerdictBody};
    EndpointVerdictBody {
        verdict_id: Uuid::nil(),
        reason: "summary".into(),
        pack_sha256: [0xab; 32],
        pack_version: u64::MAX,
        hog_revision: 7,
        rule: None,
        matched_kind: None,
        matched_fields: None,
        value_truncated: None,
        dedup_key: None,
        process_guid: None,
        parent_process_guid: None,
        image: None,
        target_filename: None,
        sha256: None,
        event_record_id: None,
        record: None,
        record_truncated: None,
        action: None,
        minute: Some(Timestamp::from_nanosecond(i128::from(BASE)).unwrap()),
        dropped: Some(vec![
            DroppedVerdicts {
                source: "sigma_hq".into(),
                source_rule_id: "one".into(),
                count: 2,
            },
            DroppedVerdicts {
                source: "future".into(),
                source_rule_id: "two".into(),
                count: u64::MAX,
            },
        ]),
    }
}

#[test]
fn verdict_delivery_survives_reopen_and_follows_retention() {
    let node = Node::new();
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    let records = [BASE, BASE + 10]
        .into_iter()
        .zip(1..)
        .map(|(time, seq)| {
            let mut body = verdict_body();
            if seq == 2 {
                body.reason = "not_sent".into();
                body.matched_kind = Some(kind::SYSMON_PROCESS_CREATE);
                body.record = Some(senta_protocol::telemetry::verdict::VerdictRecord {
                    schema: 1,
                    body: RecordBody::default(),
                });
            }
            Record {
                header: header(ENDPOINT, STREAM, seq, time),
                kind: kind::ENDPOINT_VERDICT,
                schema: 1,
                body: RecordBody::encode(&body).unwrap(),
            }
            .to_bytes()
            .unwrap()
        })
        .collect();
    node.answer(&mut conn, batch(STREAM, records));
    assert_eq!(
        node.db.entries_for_test("endpoint verdict").unwrap().len(),
        2
    );
    let node = node.reopen();
    let rows = node.db.entries_for_test("endpoint verdict").unwrap();
    assert_eq!(rows.len(), 2);
    for (_, bytes) in rows {
        let stored: giganto_client::ingest::endpoint_verdict::EndpointVerdict =
            bincode::deserialize(&bytes).unwrap();
        assert!(matches!(
            stored.reason.to_string().as_str(),
            "summary" | "not_sent"
        ));
        assert_eq!(stored.dropped.len(), 2);
    }
    node.db.retain_older_than_for_test(BASE + 5).unwrap();
    assert_eq!(
        node.db.entries_for_test("endpoint verdict").unwrap().len(),
        1
    );
}

#[test]
fn malformed_verdicts_use_conversion_loss_without_partial_storage() {
    use senta_protocol::telemetry::verdict::VerdictRecord;
    for kind in [
        kind::WINDOWS_ETW,
        kind::HOST_OS,
        kind::SYSMON_PROCESS_CREATE,
    ] {
        let node = Node::new();
        let mut conn = node.connection();
        node.open_stream(&mut conn, STREAM);
        let mut body = verdict_body();
        body.matched_kind = Some(kind);
        body.record = Some(VerdictRecord {
            schema: 1,
            body: RecordBody::encode(&serde_json::json!({"process_id":"bad"})).unwrap(),
        });
        let bytes = Record {
            header: header(ENDPOINT, STREAM, 1, BASE),
            kind: kind::ENDPOINT_VERDICT,
            schema: 1,
            body: RecordBody::encode(&body).unwrap(),
        }
        .to_bytes()
        .unwrap();
        node.answer(&mut conn, batch(STREAM, vec![bytes]));
        assert_eq!(node.losses().len(), 1);
        assert_eq!(
            node.db.entries_for_test("endpoint verdict").unwrap(),
            vec![]
        );
        assert_eq!(node.records(), vec![]);
    }
}

/// Releases a held sync even if an assertion fails, so scoped workers join.
struct ReleaseGate<'a>(&'a Gate);

impl Drop for ReleaseGate<'_> {
    fn drop(&mut self) {
        self.0.release();
    }
}

/// Waits for a gate without sleeping or polling on a test thread.
fn entered(gate: &Gate) {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(gate.entered());
}

fn copy_database(node: &Node) -> TempDir {
    let copy = tempfile::tempdir().unwrap();
    for file in std::fs::read_dir(node.dir.path()).unwrap() {
        let file = file.unwrap();
        if file.file_type().unwrap().is_file() {
            std::fs::copy(file.path(), copy.path().join(file.file_name())).unwrap();
        }
    }
    copy
}

#[test]
fn shared_sync_holds_records_state_and_notifications_until_durable() {
    let node = Node::new();
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    let gate = node.flows.controls().hold_next_sync();
    std::thread::scope(|scope| {
        let _release = ReleaseGate(&gate);
        let send = scope.spawn(|| {
            node.flows.handle(
                &CancellationToken::new(),
                &mut conn,
                Delivered::Message(batch(
                    STREAM,
                    vec![process_create(ENDPOINT, STREAM, 1, BASE, "a.exe")],
                )),
            )
        });
        entered(&gate);
        assert!(!send.is_finished());
        assert_eq!(node.records().len(), 1, "queries can see unsynced data");
        // Taking the stream lock succeeds while the WAL sync is held.
        assert_eq!(node.flows.entry_id(), Some(ENTRY));
        let store = node.db.process_create_store().unwrap();
        let key = record_key(&ENDPOINT.to_string(), BASE);
        let value = stored_value(&process_create(ENDPOINT, STREAM, 1, BASE, "a.exe"));
        assert!(
            matches!(
                tokio::runtime::Builder::new_current_thread()
                    .enable_time()
                    .build()
                    .unwrap()
                    .block_on(async {
                        tokio::time::timeout(
                            std::time::Duration::from_secs(10),
                            store.append_unique(&key, &value),
                        )
                        .await
                    }),
                Ok(Ok(crate::storage::UniqueAppend::Duplicate(BASE)))
            ),
            "module ingest can take the same append lock during sync"
        );
        let copy = copy_database(&node);
        let before = Database::open(copy.path(), &DbOptions::default()).unwrap();
        assert_eq!(
            stored_seqs(&before, &ENDPOINT.to_string(), STREAM),
            Vec::<u64>::new()
        );
        assert_eq!(stored_state(&before, ENTRY, ENDPOINT, STREAM).unwrap().a, 0);
        gate.release();
        match send.join().unwrap() {
            Handled::Done {
                output,
                stored_at,
                notifications,
            } => {
                assert_eq!(output, reply(vec![ack(STREAM, 1)]));
                assert!(stored_at.is_some());
                assert_eq!(notifications.len(), 1);
            }
            Handled::Stopped => panic!("not stopped"),
        }
    });
    let copy = copy_database(&node);
    let after = Database::open(copy.path(), &DbOptions::default()).unwrap();
    assert_eq!(stored_seqs(&after, &ENDPOINT.to_string(), STREAM), [1]);
    assert_eq!(stored_state(&after, ENTRY, ENDPOINT, STREAM).unwrap().a, 1);
    assert_eq!(node.flows.controls().syncs.load(Ordering::SeqCst), 2);
}

#[test]
fn read_only_reply_waits_for_another_endpoints_write() {
    let node = Node::new();
    let mut writer = node.connection();
    node.open_stream(&mut writer, STREAM);
    let mut reader = ReceiverConnection::new(OTHER_ENDPOINT, convert::accepted_kinds());
    node.open_stream(&mut reader, OTHER_STREAM);
    let initial_write_count = node.flows.controls().writes();
    let gate = node.flows.controls().hold_next_sync();
    std::thread::scope(|scope| {
        let _release = ReleaseGate(&gate);
        let send = scope.spawn(|| {
            node.send(
                &mut writer,
                batch(
                    STREAM,
                    vec![process_create(ENDPOINT, STREAM, 1, BASE, "a.exe")],
                ),
            )
        });
        entered(&gate);
        let read = scope.spawn(|| node.open_stream(&mut reader, OTHER_STREAM));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while node.flows.durability.waiters.load(Ordering::SeqCst) == 0 {
            assert!(
                !read.is_finished(),
                "the read-only reply escaped before sync"
            );
            assert!(
                std::time::Instant::now() < deadline,
                "the reader never waited for sync"
            );
            std::thread::yield_now();
        }
        assert_eq!(
            node.flows.controls().writes(),
            initial_write_count + 1,
            "the reader wrote nothing"
        );
        assert!(!read.is_finished());
        gate.release();
        assert_eq!(send.join().unwrap(), reply(vec![ack(STREAM, 1)]));
        assert_eq!(read.join().unwrap().a, 0);
    });
}

#[test]
fn close_stream_without_reply_waits_for_its_write() {
    let node = Node::new();
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    let writes = node.flows.controls().writes();
    let gate = node.flows.controls().hold_next_sync();
    std::thread::scope(|scope| {
        let _release = ReleaseGate(&gate);
        let close = scope.spawn(|| {
            node.send(
                &mut conn,
                TelemetryMessage::CloseStream(CloseStream { stream: STREAM }),
            )
        });
        entered(&gate);
        assert_eq!(node.flows.controls().writes(), writes + 1);
        assert!(node.state(STREAM).unwrap().closed_at_ns.is_some());
        assert!(
            !close.is_finished(),
            "a write with no reply must still wait"
        );
        gate.release();
        assert_eq!(close.join().unwrap(), reply(vec![]));
    });
    let copy = copy_database(&node);
    let after = Database::open(copy.path(), &DbOptions::default()).unwrap();
    assert!(
        stored_state(&after, ENTRY, ENDPOINT, STREAM)
            .unwrap()
            .closed_at_ns
            .is_some()
    );
}

#[test]
fn replay_after_a_panic_waits_for_the_original_write() {
    let node = Node::new();
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    let record = process_create(ENDPOINT, STREAM, 1, BASE, "a.exe");
    node.flows
        .controls()
        .write_panic
        .store(true, Ordering::SeqCst);
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = node.send(&mut conn, batch(STREAM, vec![record.clone()]));
        }))
        .is_err()
    );
    assert_eq!(node.flows.durability.written(), 2);
    let gate = node.flows.controls().hold_next_sync();
    std::thread::scope(|scope| {
        let _release = ReleaseGate(&gate);
        let replay = scope.spawn(|| {
            let mut conn = node.connection();
            node.open_stream(&mut conn, STREAM)
        });
        entered(&gate);
        assert!(!replay.is_finished(), "even a read-only reply must wait");
        gate.release();
        replay.join().unwrap();
    });
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    assert_eq!(
        node.send(&mut conn, batch(STREAM, vec![record])),
        reply(vec![ack(STREAM, 1)])
    );
    assert_eq!(node.records().len(), 1);
}

#[test]
fn failed_or_panicked_sync_is_final_until_reopen() {
    for panic in [false, true] {
        let node = Node::new();
        let mut conn = node.connection();
        node.open_stream(&mut conn, STREAM);
        node.flows
            .controls()
            .sync_fail
            .store(!panic, Ordering::SeqCst);
        node.flows
            .controls()
            .sync_panic
            .store(panic, Ordering::SeqCst);
        let record = process_create(ENDPOINT, STREAM, 1, BASE, "a.exe");
        assert_eq!(
            node.send(&mut conn, batch(STREAM, vec![record.clone()])),
            ReceiverOutput::Disconnect
        );
        let mut conn = node.connection();
        assert_eq!(
            node.send(
                &mut conn,
                TelemetryMessage::OpenStream(OpenStream { stream: STREAM })
            ),
            ReceiverOutput::Disconnect
        );
        assert_eq!(
            node.send(&mut conn, batch(STREAM, vec![record.clone()])),
            ReceiverOutput::Disconnect
        );
        assert_eq!(node.flows.controls().syncs.load(Ordering::SeqCst), 2);
        let node = node.reopen();
        let mut conn = node.connection();
        node.open_stream(&mut conn, STREAM);
        assert_eq!(
            node.send(&mut conn, batch(STREAM, vec![record])),
            reply(vec![ack(STREAM, 1)])
        );
        assert_eq!(node.records().len(), 1);
    }
}

#[test]
fn prune_preserves_expired_streams_after_a_sync_failure() {
    for panic in [false, true] {
        let (logs, _guard) = capture_logs();
        let node = Node::new();
        let mut conn = node.connection();
        node.open_stream(&mut conn, STREAM);
        node.answer(
            &mut conn,
            TelemetryMessage::CloseStream(CloseStream { stream: STREAM }),
        );
        let closed = node.state(STREAM).expect("the closed stream is stored");
        let expired =
            ts(closed.closed_at_ns.expect("the stream is closed")) + RECEIVER_CLOSED_RETENTION;

        node.flows.controls().fail_sync(panic);
        assert_eq!(
            node.send(
                &mut conn,
                TelemetryMessage::OpenStream(OpenStream {
                    stream: OTHER_STREAM,
                }),
            ),
            ReceiverOutput::Disconnect
        );
        let writes = node.flows.controls().writes();
        let syncs = node.flows.controls().syncs.load(Ordering::SeqCst);
        node.flows.prune(expired);
        assert_eq!(node.state(STREAM), Some(closed));
        assert_eq!(node.flows.controls().writes(), writes);
        assert_eq!(node.flows.controls().syncs.load(Ordering::SeqCst), syncs);
        let logged = logs.contents();
        assert_eq!(logged.matches("the node must be restarted").count(), 1);
        assert!(
            logged.contains(if panic {
                "WAL sync panicked"
            } else {
                "injected sync failure"
            }),
            "{logged}"
        );

        // Reopening clears the failure latch, so pruning can resume.
        let node = node.reopen();
        node.flows.prune(expired);
        assert_eq!(node.state(STREAM), None);
        assert_eq!(node.flows.controls().syncs.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn arrivals_during_sync_need_the_next_round_and_failure_wakes_both_rounds() {
    // Both an ordinary error and a panic must fail every sync cohort.
    for (fail, panic) in [(false, false), (true, false), (true, true)] {
        let durability = super::Durability::default();
        durability.record_write();
        let first = Gate::new();
        let second = Gate::new();
        std::thread::scope(|scope| {
            let _first_release = ReleaseGate(&first);
            let _second_release = ReleaseGate(&second);
            let leader = scope.spawn(|| {
                durability.wait(1, || {
                    first.hold();
                    assert!(!panic, "injected sync panic with two cohorts");
                    if fail {
                        bail!("sync failed")
                    }
                    Ok(())
                })
            });
            entered(&first);
            let same_round = scope.spawn(|| {
                durability.wait(1, || panic!("the first round already covers this waiter"))
            });
            durability.record_write();
            let later = scope.spawn(|| {
                durability.wait(2, || {
                    second.hold();
                    Ok(())
                })
            });
            first.release();
            if fail {
                assert!(!leader.join().unwrap());
            } else {
                entered(&second);
                assert!(leader.join().unwrap());
                assert!(!later.is_finished());
                second.release();
            }
            assert_eq!(same_round.join().unwrap(), !fail);
            assert_eq!(later.join().unwrap(), !fail);
            assert_eq!(durability.failed(), fail);
        });
    }
}

#[test]
fn blocking_an_endpoint_during_sync_prevents_its_next_write() {
    let node = Node::new();
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    let gate = node.flows.controls().hold_next_sync();
    std::thread::scope(|scope| {
        let _release = ReleaseGate(&gate);
        let send = scope.spawn(|| {
            node.send(
                &mut conn,
                batch(
                    STREAM,
                    vec![process_create(ENDPOINT, STREAM, 1, BASE, "a.exe")],
                ),
            )
        });
        entered(&gate);
        {
            let _guard = node.flows.lock();
            node.db.block_endpoints(&[ENDPOINT], BASE).unwrap();
        }
        gate.release();
        let _ = send.join().unwrap();
    });
    assert_eq!(
        node.send(
            &mut conn,
            batch(
                STREAM,
                vec![process_create(ENDPOINT, STREAM, 2, BASE + 1, "b.exe")]
            )
        ),
        ReceiverOutput::Disconnect
    );
    assert_eq!(node.records().len(), 1);
}

/// The deliberate delay models the disk requested by the issue; it is
/// benchmark workload, not synchronisation between test threads.
#[test]
#[ignore = "manual throughput and reply latency measurement"]
fn measure_shared_sync_throughput() {
    for delay in [0, 50] {
        for endpoints in [1_u128, 10, 50] {
            shared_sync_workload(delay, endpoints);
        }
    }
}

#[test]
fn shared_sync_meets_single_endpoint_and_fifty_endpoint_acceptance() {
    shared_sync_workload(50, 1);
    shared_sync_workload(50, 50);
}

fn shared_sync_workload(delay: u64, endpoints: u128) {
    use std::time::{Duration, Instant};
    let node = Node::new();
    let connections: Vec<_> = (1..=endpoints)
        .map(|id| {
            let endpoint = Uuid::from_u128(id);
            let mut conn = ReceiverConnection::new(endpoint, convert::accepted_kinds());
            node.open_stream(&mut conn, STREAM);
            (endpoint, conn)
        })
        .collect();
    node.flows.controls().syncs.store(0, Ordering::SeqCst);
    node.flows
        .controls()
        .sync_delay_ms
        .store(delay, Ordering::SeqCst);
    let start = Instant::now();
    let latencies = std::thread::scope(|scope| {
        let mut tasks = Vec::new();
        for (endpoint, mut conn) in connections {
            let node = &node;
            tasks.push(scope.spawn(move || {
                let mut latencies = Vec::new();
                for seq in 1..=20 {
                    let record = process_create(endpoint, STREAM, seq, BASE, "a.exe");
                    let start = Instant::now();
                    assert_eq!(
                        node.send(&mut conn, batch(STREAM, vec![record])),
                        reply(vec![ack(STREAM, seq)])
                    );
                    latencies.push(start.elapsed());
                }
                latencies
            }));
        }
        tasks
            .into_iter()
            .flat_map(|task| task.join().unwrap())
            .collect::<Vec<_>>()
    });
    let elapsed = start.elapsed();
    let syncs = node.flows.controls().syncs.load(Ordering::SeqCst);
    let mean = latencies.iter().sum::<Duration>().as_secs_f64() * 1000.0
        / f64::from(u32::try_from(latencies.len()).unwrap());
    eprintln!(
        "endpoint benchmark: endpoints={endpoints} sync_ms={delay} batches/s={:.1} mean_reply_ms={mean:.1} syncs={syncs}",
        f64::from(u32::try_from(endpoints * 20).unwrap()) / elapsed.as_secs_f64()
    );
    if delay == 50 && endpoints == 50 {
        assert!(syncs <= 45, "1000 batches used {syncs} syncs");
    }
    if endpoints == 1 {
        assert_eq!(syncs, 20);
    }
}
