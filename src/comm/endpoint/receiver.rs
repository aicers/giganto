//! The endpoint entry's telemetry streams: one senta-protocol
//! [`ReceiverStream`] per generation, over a [`ReceiverStore`] in the
//! generation's database, behind one lock.
//!
//! The stream rules — which records a batch stores, acknowledgements, gaps,
//! dropped and lost ranges, closed streams — are the crate's. What is here is
//! the store: each change set the crate writes becomes one atomic RocksDB
//! write, its records converted into the Giganto structs of their kinds,
//! together with the streams' states and loss records, so that what is
//! acknowledged and what is stored never disagree.

use std::{
    cell::Cell,
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
};

use anyhow::{Context, Result};
use giganto_client::publish::stream::RequestStreamRecord;
use jiff::Timestamp;
use senta_protocol::telemetry::{
    LastStored, ReceiverChange, ReceiverConnection, ReceiverEntryState, ReceiverFlowKey,
    ReceiverFlowState, ReceiverLossReason, ReceiverOutput, ReceiverRecord, ReceiverStore,
    ReceiverStream, Record, SeqRange, TelemetryMessage,
};
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use uuid::Uuid;

use super::convert;
use crate::storage::{
    Database,
    endpoint::{EndpointBatch, EndpointChange, EndpointRecordRow, LossReason, StoredStream},
};

/// A stored record to forward to real-time subscribers, with the stream
/// record it is forwarded as. The row's timestamp is the time of the key it
/// was stored under.
pub(crate) type Notification = (RequestStreamRecord, EndpointRecordRow);

/// The telemetry streams of the generation's entry: the `ReceiverStream`
/// lock.
///
/// It holds the stream of the `entry_id` stored, or none while no `entry_id`
/// is stored or its state could not be read. Every call that takes the lock
/// blocks for a batch write, so it is taken only on blocking threads. It is
/// taken before the active list's lock, never while that is held.
pub(crate) struct EndpointFlows {
    database: Database,
    durability: Arc<Durability>,
    stream: Mutex<Option<ReceiverStream<EndpointStore>>>,
    #[cfg(test)]
    controls: std::sync::Arc<tests::Controls>,
}

/// Progress belongs to the entry, not the rebuildable receiver. A round
/// covers only writes completed before its flush began. Later arrivals
/// gather for the next round without holding any storage or stream lock.
#[derive(Default)]
struct Durability {
    state: Mutex<SyncState>,
    wake: Condvar,
    #[cfg(test)]
    waiters: std::sync::atomic::AtomicUsize,
}

#[derive(Default)]
struct SyncState {
    written: u64,
    synced: u64,
    running: bool,
    failed: bool,
}

impl Durability {
    fn record_write(&self) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .written += 1;
    }

    fn written(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .written
    }

    fn failed(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .failed
    }

    // Called only from blocking handlers. The leader owns the flush until
    // completion, even if its connection stops; there is no detached task.
    fn wait(&self, target: u64, sync: impl Fn() -> Result<()>) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if state.failed {
                return false;
            }
            if state.synced >= target {
                return true;
            }
            if state.running {
                #[cfg(test)]
                let _waiting = tests::Waiting::new(&self.waiters);
                state = self
                    .wake
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
                continue;
            }
            let through = state.written;
            state.running = true;
            drop(state);
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(&sync));
            state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.running = false;
            match result {
                Ok(Ok(())) => state.synced = through,
                failure => {
                    state.failed = true;
                    let reason = match failure {
                        Ok(Err(e)) => format!("{e:#}"),
                        _ => "WAL sync panicked".to_owned(),
                    };
                    error!(
                        "Endpoint entry: {reason}; the node must be restarted before serving telemetry again"
                    );
                }
            }
            self.wake.notify_all();
        }
    }
}

fn disconnected() -> Handled {
    Handled::Done {
        output: ReceiverOutput::Disconnect,
        stored_at: None,
        notifications: Vec::new(),
    }
}

/// The `ReceiverStream` lock, held.
pub(crate) struct FlowsGuard<'a> {
    flows: &'a EndpointFlows,
    stream: MutexGuard<'a, Option<ReceiverStream<EndpointStore>>>,
}

/// What a connection delivered, decoded.
#[derive(Debug)]
pub(super) enum Delivered {
    /// A telemetry message.
    Message(TelemetryMessage),
    /// A `record_batch` of this stream past a size limit.
    BatchTooLarge(Uuid),
}

/// What became of a delivered message.
#[derive(Debug)]
pub(super) enum Handled {
    /// The connection was stopped before its message was handled; nothing
    /// was done.
    Stopped,
    /// The message was handled.
    Done {
        /// What to send, or to close the connection.
        output: ReceiverOutput,
        /// The received time of the write that handled the message, when
        /// that write stored at least one record.
        stored_at: Option<Timestamp>,
        /// Publishable records from every successful write of this call.
        notifications: Vec<Notification>,
    },
}

impl EndpointFlows {
    /// Creates the streams of a generation over `database`, holding no
    /// stream yet: the first call that takes the lock builds the stream of
    /// the `entry_id` stored, if one is.
    pub(crate) fn new(database: Database) -> Self {
        Self {
            database,
            durability: Arc::default(),
            stream: Mutex::new(None),
            #[cfg(test)]
            controls: std::sync::Arc::default(),
        }
    }

    /// Builds the stream of the `entry_id` stored, if one is and none is held
    /// yet; a failure is logged.
    ///
    /// It blocks, so it must not be called on an async worker thread.
    pub(crate) fn load(&self) {
        drop(self.lock());
    }

    /// Takes the `ReceiverStream` lock. Without a stream, it tries to build
    /// one from the `entry_id` stored, if any.
    ///
    /// It blocks, so it must not be called on an async worker thread.
    pub(crate) fn lock(&self) -> FlowsGuard<'_> {
        #[cfg(test)]
        let _waiting = self.controls.waiting();
        let stream = self.stream.lock().unwrap_or_else(|poisoned| {
            // A call that panicked under the lock may have left the stream's
            // copy of the state behind the store: it is read again.
            warn!("Endpoint entry: a call on the telemetry streams panicked; reading them again");
            let mut stream = poisoned.into_inner();
            *stream = None;
            self.stream.clear_poison();
            stream
        });
        #[cfg(test)]
        self.controls.check_panic();
        let mut guard = FlowsGuard {
            flows: self,
            stream,
        };
        if guard.stream.is_none() {
            *guard.stream = self.restore();
        }
        guard
    }

    /// Builds the stream of the `entry_id` stored, or returns `None`, with
    /// the reason logged, when none is stored or it cannot be read.
    fn restore(&self) -> Option<ReceiverStream<EndpointStore>> {
        match self.read_stream() {
            Ok(stream) => stream,
            Err(e) => {
                error!("Endpoint entry: {e:#}; no telemetry stream is served until it can be read");
                None
            }
        }
    }

    /// Builds the stream of the `entry_id` stored, if one is.
    fn read_stream(&self) -> Result<Option<ReceiverStream<EndpointStore>>> {
        let Some(entry_id) = self.database.endpoint_entry_id()? else {
            return Ok(None);
        };
        ReceiverStream::restore(entry_id, self.store())
            .map(Some)
            .with_context(|| format!("cannot read the stream state of entry_id {entry_id}"))
    }

    /// Returns a store over the generation's database.
    fn store(&self) -> EndpointStore {
        EndpointStore {
            database: self.database.clone(),
            durability: Arc::clone(&self.durability),
            stored_at: Cell::new(None),
            notifications: Cell::new(Vec::new()),
            #[cfg(test)]
            controls: std::sync::Arc::clone(&self.controls),
        }
    }

    /// Handles a message delivered on `connection`, unless the connection's
    /// `stop` token is cancelled by the time the lock is taken, or its
    /// endpoint is blocked by then: then nothing is written, nothing is
    /// sent, and the connection is closed.
    ///
    /// The block is checked here, under the lock, as well as at the
    /// connection's `hello`: a connection admitted just before its endpoint
    /// was blocked writes nothing once the block is stored, even before the
    /// block has closed it.
    ///
    /// Returns results only after a WAL sync covering all preceding writes
    /// succeeds. A sync failure closes the connection instead.
    ///
    /// It blocks, so it must not be called on an async worker thread.
    pub(super) fn handle(
        &self,
        stop: &CancellationToken,
        connection: &mut ReceiverConnection,
        delivered: Delivered,
    ) -> Handled {
        let mut guard = self.lock();
        if stop.is_cancelled() {
            return Handled::Stopped;
        }
        if self.durability.failed() {
            return disconnected();
        }
        let endpoint_id = connection.endpoint_id();
        // Refused rather than written when the block cannot be read: a write
        // the block should have stopped cannot be taken back.
        if self
            .database
            .is_endpoint_blocked_or_unreadable(endpoint_id, "closing the connection")
        {
            info!("Endpoint {endpoint_id}: blocked by customer data deletion; closing");
            return disconnected();
        }
        let Some(stream) = guard.stream.as_mut() else {
            let endpoint_id = connection.endpoint_id();
            warn!("Endpoint {endpoint_id}: no telemetry stream is served; closing the connection");
            return disconnected();
        };
        stream.store().stored_at.set(None);
        stream.store().notifications.set(Vec::new());
        let now = Timestamp::now();
        let output = match delivered {
            Delivered::Message(message) => stream.receive(connection, message, now),
            Delivered::BatchTooLarge(id) => stream.receive_batch_too_large(connection, id, now),
        };
        let handled = Handled::Done {
            output,
            stored_at: stream.store().stored_at.take(),
            notifications: stream.store().notifications.take(),
        };
        // Capture all earlier writes, including writes made by another
        // connection or before a poisoned stream was rebuilt.
        let target = self.durability.written();
        drop(guard);
        if self.durability.wait(target, || {
            #[cfg(test)]
            self.controls.before_sync()?;
            self.database.sync_endpoint_wal()
        }) {
            handled
        } else {
            disconnected()
        }
    }

    /// Forgets the streams closed at least
    /// [`RECEIVER_CLOSED_RETENTION`](senta_protocol::telemetry::RECEIVER_CLOSED_RETENTION)
    /// before `now`; their records and loss records stay. A failure is
    /// logged.
    ///
    /// It blocks, so it must not be called on an async worker thread.
    pub(super) fn prune(&self, now: Timestamp) {
        let mut guard = self.lock();
        if self.durability.failed() {
            return;
        }
        let Some(stream) = guard.stream.as_mut() else {
            return;
        };
        match stream.prune(now).map(|forgotten| forgotten.len()) {
            Ok(0) => {}
            Ok(count) => {
                info!("Endpoint entry: forgot {count} stream(s) closed 30 days ago or more");
            }
            Err(e) => error!("Endpoint entry: closed telemetry streams were not forgotten: {e:#}"),
        }
    }

    /// Returns the switches tests set.
    #[cfg(test)]
    pub(crate) fn controls(&self) -> &tests::Controls {
        &self.controls
    }

    /// Returns the `entry_id` of the stream held, if any; the lock is taken.
    #[cfg(test)]
    pub(crate) fn entry_id(&self) -> Option<Uuid> {
        self.lock().stream.as_ref().map(ReceiverStream::entry_id)
    }
}

impl FlowsGuard<'_> {
    /// Makes `entry_id` the node's, replacing the one stored: reads the
    /// `entry_id` stored, builds the new `entry_id`'s stream, then, in one
    /// synced write, stores the `entry_id` and forgets the stream states of
    /// the one it replaces, and only then holds the new stream. The loss
    /// records of the replaced `entry_id` stay.
    ///
    /// The `entry_id` replaced is read from the database under the lock, not
    /// taken from the active list's copy, which stays `None` when the read
    /// at the generation's start failed even after the database can be read
    /// again and the stream of the stored `entry_id` was built.
    ///
    /// # Errors
    ///
    /// Returns an error if the stored `entry_id` or the new stream's state
    /// cannot be read or the write fails; then nothing has changed.
    pub(crate) fn change_entry_id(&mut self, entry_id: Uuid) -> Result<()> {
        let previous = self
            .flows
            .database
            .endpoint_entry_id()
            .context("cannot tell which entry_id the new one replaces")?;
        let stream = ReceiverStream::restore(entry_id, self.flows.store())
            .context("cannot read the telemetry stream state of the new entry_id")?;
        self.flows
            .database
            .replace_endpoint_entry_id(entry_id, previous)?;
        *self.stream = Some(stream);
        Ok(())
    }

    /// Deletes the stream states of every endpoint of `endpoint_ids`, which
    /// customer data deletion has blocked, from the store.
    ///
    /// The stream held is kept as it is. Rebuilding it from the store would
    /// forget the opening of every open stream, which is not persistent, so
    /// every other endpoint's connection would get `unknown_stream` at its
    /// next batch; kept, those streams go on. What the stream held still
    /// remembers of a blocked endpoint is never used again: a blocked
    /// endpoint's messages are refused under the lock before the stream
    /// sees them, and forgetting one of its closed streams deletes what is
    /// already gone. The next stream built from the store, at a new
    /// generation or `entry_id`, remembers none of it.
    ///
    /// # Errors
    ///
    /// Returns an error if the stream states cannot be read or deleted.
    pub(crate) fn delete_endpoint_streams(&self, endpoint_ids: &[Uuid]) -> Result<()> {
        self.flows.database.delete_endpoint_streams(endpoint_ids)
    }
}

/// The [`ReceiverStore`] of the endpoint entry, over the generation's
/// database.
pub(crate) struct EndpointStore {
    database: Database,
    durability: Arc<Durability>,
    /// The received time of the last write that stored a record, taken by
    /// [`EndpointFlows::handle`].
    stored_at: Cell<Option<Timestamp>>,
    /// Collected after each successful write, drained after receive.
    notifications: Cell<Vec<Notification>>,
    #[cfg(test)]
    controls: std::sync::Arc<tests::Controls>,
}

// Unlike the trait's durable-write contract, this store writes without sync.
// Every caller must withhold results until Durability::wait succeeds, as
// EndpointFlows::handle does. Pruning is exempt: a removed stream that returns
// after a crash is pruned again, and pruning produces no reply or notification.
impl ReceiverStore for EndpointStore {
    type Error = anyhow::Error;

    fn load(&self, entry_id: Uuid) -> Result<ReceiverEntryState> {
        let mut state = ReceiverEntryState::default();
        for ((endpoint_id, stream), stored) in self.database.endpoint_streams(entry_id)? {
            state.flows.insert(
                ReceiverFlowKey {
                    endpoint_id,
                    stream,
                },
                flow_state(stored)?,
            );
        }
        Ok(state)
    }

    fn has_lost_on_reset(
        &self,
        entry_id: Uuid,
        endpoint_id: Uuid,
        stream: Uuid,
        range: SeqRange,
    ) -> Result<bool> {
        self.database.has_endpoint_lost_on_reset(
            entry_id,
            endpoint_id,
            stream,
            range.from,
            range.to,
        )
    }

    fn write(&mut self, entry_id: Uuid, changes: Vec<ReceiverChange>) -> Result<()> {
        let subject = changes.first().map(change_subject);
        let written = self.write_changes(entry_id, changes);
        if let Err(e) = &written {
            if let Some((endpoint_id, stream)) = subject {
                error!("Endpoint {endpoint_id}, stream {stream}: the batch was not written: {e:#}");
            } else {
                error!("Endpoint entry: an empty batch was not written: {e:#}");
            }
        }
        written
    }
}

impl EndpointStore {
    /// Writes `changes` of `entry_id` as one batch, converting the records.
    fn write_changes(&mut self, entry_id: Uuid, changes: Vec<ReceiverChange>) -> Result<()> {
        #[cfg(test)]
        self.controls.before_write(&changes)?;
        let received = Timestamp::now();
        let received_ns = nanos(received)?;
        let mut batch = EndpointBatch {
            entry_id,
            received_ns,
            changes: Vec::with_capacity(changes.len()),
            received_from: Vec::new(),
        };
        for change in changes {
            let change = match change {
                ReceiverChange::SetFlow { key, state } => EndpointChange::SetStream {
                    endpoint_id: key.endpoint_id,
                    stream: key.stream,
                    state: stored_stream(state)?,
                },
                ReceiverChange::RemoveFlow(key) => EndpointChange::RemoveStream {
                    endpoint_id: key.endpoint_id,
                    stream: key.stream,
                },
                ReceiverChange::AppendLoss(loss) => {
                    let (reason, detail) = match &loss.reason {
                        ReceiverLossReason::Dropped(reason) => {
                            (LossReason::Dropped, convert::wire_tag(reason))
                        }
                        ReceiverLossReason::LostOnReset => (LossReason::LostOnReset, String::new()),
                    };
                    EndpointChange::Loss {
                        endpoint_id: loss.endpoint_id,
                        stream: loss.stream,
                        from: loss.range.from,
                        to: loss.range.to,
                        reason,
                        detail,
                    }
                }
                ReceiverChange::AppendRecord(record) => {
                    if !batch.received_from.contains(&record.endpoint_id) {
                        batch.received_from.push(record.endpoint_id);
                    }
                    match record_row(&record) {
                        Ok(row) => EndpointChange::Record(row),
                        Err(reason) => conversion_loss(&record, reason),
                    }
                }
            };
            batch.changes.push(change);
        }
        let stored = self.database.write_endpoint_batch(batch)?;
        self.durability.record_write();
        #[cfg(test)]
        self.controls.after_write();
        if !stored.is_empty() {
            self.stored_at.set(Some(received));
        }
        self.notifications
            .get_mut()
            .extend(stored.into_iter().filter_map(|row| {
                convert::stream_record(row.column_family).map(|record_type| (record_type, row))
            }));
        Ok(())
    }
}

/// Returns the endpoint and stream a change is about.
fn change_subject(change: &ReceiverChange) -> (Uuid, Uuid) {
    match change {
        ReceiverChange::SetFlow { key, .. } | ReceiverChange::RemoveFlow(key) => {
            (key.endpoint_id, key.stream)
        }
        ReceiverChange::AppendRecord(record) => (record.endpoint_id, record.stream),
        ReceiverChange::AppendLoss(loss) => (loss.endpoint_id, loss.stream),
    }
}

/// Returns the loss that records `record`, which cannot be stored for
/// `reason`, in its place; the failure is logged.
fn conversion_loss(record: &ReceiverRecord, reason: String) -> EndpointChange {
    let (endpoint_id, stream, seq) = (record.endpoint_id, record.stream, record.seq);
    warn!("Endpoint {endpoint_id}, stream {stream}: record {seq} is not stored: {reason}");
    EndpointChange::Loss {
        endpoint_id,
        stream,
        from: seq,
        to: seq,
        reason: LossReason::ConversionFailure,
        detail: reason,
    }
}

/// Converts a record into the row it is stored as, or returns why it cannot
/// be.
fn record_row(record: &ReceiverRecord) -> Result<EndpointRecordRow, String> {
    let decoded = Record::from_bytes(&record.bytes)
        .map_err(|e| format!("the record does not decode: {e}"))?;
    let converted = convert::convert(decoded).map_err(|e| e.to_string())?;
    let value = converted
        .event
        .to_bincode()
        .map_err(|e| format!("the converted record does not serialize: {e}"))?;
    Ok(EndpointRecordRow {
        column_family: converted.event.column_family(),
        // The connection's endpoint id, which the crate has checked the
        // header's against: lowercase hyphenated, as `converted.sensor`.
        sensor: record.endpoint_id.to_string(),
        timestamp: converted.timestamp,
        value,
    })
}

/// Returns `time` in nanoseconds since the Unix epoch.
fn nanos(time: Timestamp) -> Result<i64> {
    i64::try_from(time.as_nanosecond())
        .with_context(|| format!("{time} does not fit i64 nanoseconds since the Unix epoch"))
}

/// Returns a stream state as it is stored.
fn stored_stream(state: ReceiverFlowState) -> Result<StoredStream> {
    Ok(StoredStream {
        a: state.a,
        last_stored: state.last_stored.map(|last| (last.seq, last.hash)),
        closed_at_ns: state.closed_at.map(nanos).transpose()?,
    })
}

/// Returns a stream state as it was stored.
fn flow_state(stored: StoredStream) -> Result<ReceiverFlowState> {
    let closed_at = stored
        .closed_at_ns
        .map(|ns| Timestamp::from_nanosecond(i128::from(ns)))
        .transpose()
        .context("a stream's closed time is out of range")?;
    Ok(ReceiverFlowState {
        a: stored.a,
        last_stored: stored
            .last_stored
            .map(|(seq, hash)| LastStored { seq, hash }),
        closed_at,
    })
}

#[cfg(test)]
pub(super) mod tests;
