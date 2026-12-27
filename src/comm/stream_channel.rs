//! Nonblocking realtime subscription queues and accounting shared by a
//! publish connection. Endpoint frame drops remain local to a subscription;
//! the byte budget closes an entire slow semi-supervised connection.

use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
};

use giganto_client::publish::stream::RequestStreamRecord;
use quinn::{Connection, VarInt};
use tokio::{
    sync::{
        Notify,
        mpsc::error::{SendError, TryRecvError},
    },
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

/// The endpoint-only bound on frames not yet taken by a forwarding task.
pub(crate) const ENDPOINT_PENDING_FRAME_LIMIT: usize = 4_096;
/// The shortest interval between endpoint drop warnings for one kind.
pub(crate) const DROPPED_RECORDS_WARNING_INTERVAL: Duration = Duration::from_secs(60);
/// The combined budget of one connection's semi-supervised subscriptions.
const SEMI_SUPERVISED_BYTE_LIMIT: usize = 1024 * 1024 * 1024;
/// The allowance for each frame's queue and allocation overhead.
const FRAME_OVERHEAD: usize = 64;
/// The first time series queue warning threshold.
const TIME_SERIES_WARNING_BYTES: usize = 128 * 1024 * 1024;
/// The minimum interval peak worth reporting periodically.
const TIME_SERIES_REPORT_BYTES: usize = 1024 * 1024;
/// The interval for time series queue size reports.
pub(super) const QUEUE_REPORT_INTERVAL: Duration = Duration::from_mins(10);
/// The application close code for a connection that exhausts its byte budget.
pub(super) const SUBSCRIBER_TOO_SLOW: VarInt = VarInt::from_u32(2);
const SLOW_SUBSCRIBER_REASON: &[u8] = b"subscriber too slow";

static SLOW_CLOSE_COUNTS: OnceLock<Mutex<HashMap<String, u64>>> = OnceLock::new();

#[derive(Debug)]
struct SubscriptionQueue {
    name: String,
    semi_supervised: bool,
    frames: VecDeque<Box<[u8]>>,
    bytes: usize,
    ready: Arc<Notify>,
}

#[derive(Debug)]
struct QueueState {
    subscriptions: HashMap<usize, SubscriptionQueue>,
    next_id: usize,
    limit: usize,
    semi_bytes: usize,
    time_series_bytes: usize,
    time_series_peak: usize,
    interval_peak: usize,
    next_warning: usize,
    has_time_series: bool,
    closed: bool,
    slow: bool,
}

/// Shared realtime queue accounting for one publish connection.
#[derive(Debug)]
pub(super) struct ConnectionQueue {
    client: String,
    connection: Option<Connection>,
    warning_bytes: usize,
    report_bytes: usize,
    slow_close: CancellationToken,
    state: Mutex<QueueState>,
}

impl ConnectionQueue {
    /// Creates independent accounting for an authenticated connection.
    #[must_use]
    pub(super) fn new(client: String, connection: Connection) -> Arc<Self> {
        Self::with_limits(
            client,
            Some(connection),
            SEMI_SUPERVISED_BYTE_LIMIT,
            TIME_SERIES_WARNING_BYTES,
            TIME_SERIES_REPORT_BYTES,
        )
    }

    /// Creates accounting with explicitly supplied queue thresholds.
    #[must_use]
    pub(super) fn with_limits(
        client: String,
        connection: Option<Connection>,
        limit: usize,
        warning_bytes: usize,
        report_bytes: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            client,
            connection,
            warning_bytes,
            report_bytes,
            slow_close: CancellationToken::new(),
            state: Mutex::new(QueueState {
                subscriptions: HashMap::new(),
                next_id: 0,
                limit,
                semi_bytes: 0,
                time_series_bytes: 0,
                time_series_peak: 0,
                interval_peak: 0,
                next_warning: warning_bytes,
                has_time_series: false,
                closed: false,
                slow: false,
            }),
        })
    }

    fn state(&self) -> MutexGuard<'_, QueueState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Returns whether this connection was closed for exhausting its budget.
    #[must_use]
    pub(super) fn is_slow(&self) -> bool {
        self.state().slow
    }

    /// Waits until the byte limit closes this connection; cancel safe.
    pub(super) async fn slow_closed(&self) {
        self.slow_close.cancelled().await;
    }

    /// Registers a subscription with this connection's shared accounting.
    #[must_use]
    pub(super) fn channel(
        self: &Arc<Self>,
        subscriber: String,
        semi_supervised: bool,
    ) -> (StreamSender, StreamReceiver) {
        let ready = Arc::new(Notify::new());
        let mut queues = self.state();
        let id = queues.next_id;
        queues.next_id += 1;
        if !queues.closed {
            queues.has_time_series |= !semi_supervised;
            queues.subscriptions.insert(
                id,
                SubscriptionQueue {
                    name: subscriber.clone(),
                    semi_supervised,
                    frames: VecDeque::new(),
                    bytes: 0,
                    ready: Arc::clone(&ready),
                },
            );
        }
        drop(queues);
        let state = Arc::new(ChannelState {
            subscriber,
            id,
            queues: Arc::clone(self),
            ready,
            senders: AtomicUsize::new(1),
            dropped: Mutex::new(Vec::new()),
        });
        (
            StreamSender {
                state: Arc::clone(&state),
            },
            StreamReceiver { state },
        )
    }

    /// Reports current and interval peak time series bytes, then resets the interval.
    pub(super) fn report(&self) {
        let mut state = self.state();
        if state.interval_peak > self.report_bytes {
            info!(client = %self.client, queued_bytes = state.time_series_bytes,
                peak_bytes = state.interval_peak, "Time series subscriber queue");
        }
        state.interval_peak = state.time_series_bytes;
    }

    /// Logs the lifetime peak and frees all queued frames at connection end.
    pub(super) fn finish(&self) {
        let mut state = self.state();
        if state.closed && !state.has_time_series {
            return;
        }
        if state.has_time_series {
            info!(client = %self.client, peak_bytes = state.time_series_peak,
                "Time series subscriber connection ended");
            state.has_time_series = false;
        }
        state.clear();
    }

    /// Arranges cleanup even when the connection handler returns early.
    #[must_use]
    pub(super) fn guard(self: &Arc<Self>) -> ConnectionQueueGuard {
        ConnectionQueueGuard(Arc::clone(self))
    }
}

/// A guard that finishes queue accounting when the connection handler exits.
pub(super) struct ConnectionQueueGuard(Arc<ConnectionQueue>);

impl Drop for ConnectionQueueGuard {
    fn drop(&mut self) {
        self.0.finish();
    }
}

impl QueueState {
    fn largest(&self, semi_supervised: bool) -> Vec<(String, usize)> {
        let mut largest: Vec<_> = self
            .subscriptions
            .values()
            .filter(|queue| queue.semi_supervised == semi_supervised)
            .map(|queue| (queue.name.clone(), queue.bytes))
            .collect();
        largest.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        largest.truncate(3);
        largest
    }

    fn clear(&mut self) {
        self.closed = true;
        for (_, queue) in self.subscriptions.drain() {
            queue.ready.notify_waiters();
        }
        self.semi_bytes = 0;
        self.time_series_bytes = 0;
    }

    fn take_bytes(&mut self, semi_supervised: bool, bytes: usize, warning_bytes: usize) {
        if semi_supervised {
            self.semi_bytes -= bytes;
        } else {
            self.time_series_bytes -= bytes;
            if self.time_series_bytes < warning_bytes / 2 {
                self.next_warning = warning_bytes;
            }
        }
    }
}

/// Creates a standalone channel for tests that do not have a publish connection.
#[cfg(test)]
#[must_use]
pub(crate) fn stream_channel(subscriber: String) -> (StreamSender, StreamReceiver) {
    ConnectionQueue::with_limits(
        subscriber.clone(),
        None,
        usize::MAX,
        TIME_SERIES_WARNING_BYTES,
        TIME_SERIES_REPORT_BYTES,
    )
    .channel(subscriber, true)
}

/// The sending half of one subscription, registered in the routing map.
#[derive(Debug)]
pub(crate) struct StreamSender {
    state: Arc<ChannelState>,
}

impl Clone for StreamSender {
    fn clone(&self) -> Self {
        self.state.senders.fetch_add(1, Ordering::Relaxed);
        Self {
            state: Arc::clone(&self.state),
        }
    }
}

impl Drop for StreamSender {
    fn drop(&mut self) {
        if self.state.senders.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.state.ready.notify_waiters();
        }
    }
}

/// The receiving half, owned by the task forwarding this subscription.
#[derive(Debug)]
pub(crate) struct StreamReceiver {
    state: Arc<ChannelState>,
}

/// The result of applying the endpoint frame bound to a send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Bounded {
    Enqueued,
    Dropped,
}

#[derive(Debug)]
struct ChannelState {
    subscriber: String,
    id: usize,
    queues: Arc<ConnectionQueue>,
    ready: Arc<Notify>,
    senders: AtomicUsize,
    dropped: Mutex<Vec<DroppedRecords>>,
}

#[derive(Debug)]
struct DroppedRecords {
    record_type: RequestStreamRecord,
    unreported: u64,
    total: u64,
    last_warning: Option<Instant>,
}

impl StreamSender {
    /// Enqueues a frame without waiting for the client.
    ///
    /// # Errors
    ///
    /// Returns the frame if the queue is closed or this send exhausts the
    /// connection's byte budget and closes it.
    pub(crate) fn send(&self, frame: Vec<u8>) -> Result<(), SendError<Vec<u8>>> {
        self.enqueue(frame, None).map(|_| ())
    }

    /// Applies the endpoint frame bound before the connection byte budget.
    ///
    /// # Errors
    ///
    /// Returns the frame if the queue is closed or this send exhausts the
    /// connection's byte budget and closes it. Endpoint frame drops succeed.
    pub(crate) fn send_bounded(
        &self,
        frame: Vec<u8>,
        record_type: RequestStreamRecord,
    ) -> Result<Bounded, SendError<Vec<u8>>> {
        self.enqueue(frame, Some(record_type))
    }

    fn enqueue(
        &self,
        frame: Vec<u8>,
        record_type: Option<RequestStreamRecord>,
    ) -> Result<Bounded, SendError<Vec<u8>>> {
        let budget = &self.state.queues;
        let mut state = budget.state();
        let Some(queue) = state.subscriptions.get(&self.state.id) else {
            return Err(SendError(frame));
        };
        if let Some(record_type) = record_type
            && queue.frames.len() >= ENDPOINT_PENDING_FRAME_LIMIT
        {
            drop(state);
            self.state.count_dropped(record_type, Instant::now());
            return Ok(Bounded::Dropped);
        }
        let semi_supervised = queue.semi_supervised;
        let bytes = frame.len().saturating_add(FRAME_OVERHEAD);
        if semi_supervised && bytes > state.limit.saturating_sub(state.semi_bytes) {
            let queued_bytes = state.semi_bytes;
            let largest = state.largest(true);
            state.slow = true;
            state.clear();
            budget.slow_close.cancel();
            if let Some(connection) = &budget.connection {
                connection.close(SUBSCRIBER_TOO_SLOW, SLOW_SUBSCRIBER_REASON);
            }
            drop(state);
            let count = {
                let mut counts = SLOW_CLOSE_COUNTS
                    .get_or_init(Mutex::default)
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let count = counts.entry(budget.client.clone()).or_default();
                *count += 1;
                *count
            };
            warn!(client = %budget.client,
                address = ?budget.connection.as_ref().map(Connection::remote_address),
                queued_bytes, ?largest, close_count = count, "Closing connection: subscriber too slow");
            return Err(SendError(frame));
        }
        // Boxed slices retain exactly the frame length, including for callers
        // that passed a Vec with spare capacity.
        if let Some(queue) = state.subscriptions.get_mut(&self.state.id) {
            queue.frames.push_back(frame.into_boxed_slice());
            queue.bytes += bytes;
        }
        if semi_supervised {
            state.semi_bytes += bytes;
        } else {
            state.time_series_bytes += bytes;
            state.time_series_peak = state.time_series_peak.max(state.time_series_bytes);
            state.interval_peak = state.interval_peak.max(state.time_series_bytes);
            if state.time_series_bytes >= state.next_warning {
                warn!(client = %budget.client, queued_bytes = state.time_series_bytes,
                    largest = ?state.largest(false), "Time series subscriber queue is growing");
                state.next_warning = state.time_series_bytes.saturating_mul(2);
            }
        }
        drop(state);
        self.state.ready.notify_one();
        Ok(Bounded::Enqueued)
    }

    /// Returns whether two senders belong to the same subscription.
    #[must_use]
    pub(crate) fn same_channel(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.state, &other.state)
    }

    /// Returns whether this connection exhausted its byte budget.
    #[must_use]
    pub(super) fn is_slow(&self) -> bool {
        self.state.queues.is_slow()
    }

    /// Sets a small byte limit on a test connection without changing others.
    #[cfg(test)]
    pub(super) fn set_byte_limit(&self, limit: usize) {
        self.state.queues.state().limit = limit;
    }

    /// Returns the bytes queued for all semi-supervised subscriptions.
    #[cfg(test)]
    #[must_use]
    pub(super) fn queued_bytes(&self) -> usize {
        self.state.queues.state().semi_bytes
    }

    /// Returns the pending frame count.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn pending(&self) -> usize {
        self.state
            .queues
            .state()
            .subscriptions
            .get(&self.state.id)
            .map_or(0, |queue| queue.frames.len())
    }

    /// Returns the endpoint drop count for a record type.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn dropped(&self, record_type: RequestStreamRecord) -> u64 {
        self.state
            .dropped()
            .iter()
            .find(|entry| entry.record_type == record_type)
            .map_or(0, |entry| entry.total)
    }
}

impl StreamReceiver {
    /// Takes the next frame, waiting if necessary; cancel safe.
    pub(crate) async fn recv(&mut self) -> Option<Vec<u8>> {
        loop {
            let ready = self.state.ready.notified();
            tokio::pin!(ready);
            ready.as_mut().enable();
            match self.take() {
                Ok(frame) => return Some(frame),
                Err(TryRecvError::Disconnected) => return None,
                Err(TryRecvError::Empty) => ready.await,
            }
        }
    }

    fn take(&self) -> Result<Vec<u8>, TryRecvError> {
        let mut state = self.state.queues.state();
        let queue = state
            .subscriptions
            .get_mut(&self.state.id)
            .ok_or(TryRecvError::Disconnected)?;
        let Some(frame) = queue.frames.pop_front() else {
            return Err(if self.state.senders.load(Ordering::Acquire) == 0 {
                TryRecvError::Disconnected
            } else {
                TryRecvError::Empty
            });
        };
        let bytes = frame.len() + FRAME_OVERHEAD;
        queue.bytes -= bytes;
        let semi_supervised = queue.semi_supervised;
        state.take_bytes(semi_supervised, bytes, self.state.queues.warning_bytes);
        Ok(frame.into_vec())
    }

    /// Takes the next frame without waiting.
    ///
    /// # Errors
    ///
    /// Returns an error if the queue is empty or closed.
    #[cfg(test)]
    pub(crate) fn try_recv(&mut self) -> Result<Vec<u8>, TryRecvError> {
        self.take()
    }

    /// Logs endpoint drop warnings that have come due.
    pub(crate) fn report_dropped(&self) {
        self.state.report_dropped(None, Instant::now());
    }
}

impl Drop for StreamReceiver {
    fn drop(&mut self) {
        let mut state = self.state.queues.state();
        if let Some(queue) = state.subscriptions.remove(&self.state.id) {
            state.take_bytes(
                queue.semi_supervised,
                queue.bytes,
                self.state.queues.warning_bytes,
            );
        }
    }
}

impl ChannelState {
    fn dropped(&self) -> MutexGuard<'_, Vec<DroppedRecords>> {
        // A panic while the lock was held cannot leave a count inconsistent
        // with anything else, so the counts are still usable.
        self.dropped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Counts one dropped record of `record_type` and logs the warning about
    /// that kind if it is due at `now`.
    fn count_dropped(&self, record_type: RequestStreamRecord, now: Instant) {
        {
            let mut dropped = self.dropped();
            if let Some(entry) = dropped
                .iter_mut()
                .find(|entry| entry.record_type == record_type)
            {
                entry.unreported += 1;
                entry.total += 1;
            } else {
                dropped.push(DroppedRecords {
                    record_type,
                    unreported: 1,
                    total: 1,
                    last_warning: None,
                });
            }
        }
        self.report_dropped(Some(record_type), now);
    }

    /// Logs, for `only` or else for every kind, the number of records
    /// dropped since the previous warning, where that number is not zero and
    /// no warning about the kind was logged within the last
    /// [`DROPPED_RECORDS_WARNING_INTERVAL`].
    fn report_dropped(&self, only: Option<RequestStreamRecord>, now: Instant) {
        let mut due = Vec::new();
        for entry in self.dropped().iter_mut() {
            if only.is_some_and(|only| only != entry.record_type) || entry.unreported == 0 {
                continue;
            }
            if entry
                .last_warning
                .is_some_and(|last| now.duration_since(last) < DROPPED_RECORDS_WARNING_INTERVAL)
            {
                continue;
            }
            due.push((entry.record_type, entry.unreported));
            entry.unreported = 0;
            entry.last_warning = Some(now);
        }
        for (record_type, count) in due {
            warn!(
                "{}: dropped {count} endpoint {record_type:?} records since the previous \
                 warning; the subscriber is not taking its records and \
                 {ENDPOINT_PENDING_FRAME_LIMIT} frames are pending",
                self.subscriber
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_bootroot::capture_logs;

    const SUBSCRIBER: &str = "publish-stream-hog-ProcessCreate";

    fn warnings(logs: &str) -> Vec<&str> {
        logs.lines()
            .filter(|line| line.contains(" WARN ") && line.contains(SUBSCRIBER))
            .collect()
    }

    #[tokio::test]
    async fn pending_counts_every_sender_and_falls_as_the_receiver_takes() {
        let (sender, mut receiver) = stream_channel(SUBSCRIBER.to_string());
        let other = sender.clone();
        sender.send(vec![1]).unwrap();
        assert_eq!(
            other
                .send_bounded(vec![2], RequestStreamRecord::FileCreate)
                .unwrap(),
            Bounded::Enqueued
        );
        assert_eq!(sender.pending(), 2);
        assert_eq!(receiver.recv().await, Some(vec![1]));
        assert_eq!(sender.pending(), 1);
        assert_eq!(receiver.try_recv().unwrap(), vec![2]);
        assert_eq!(sender.pending(), 0);
    }

    #[tokio::test]
    async fn the_bound_drops_and_counts_only_bounded_sends() {
        let (sender, mut receiver) = stream_channel(SUBSCRIBER.to_string());
        for i in 0..ENDPOINT_PENDING_FRAME_LIMIT {
            assert_eq!(
                sender
                    .send_bounded(vec![0], RequestStreamRecord::ProcessCreate)
                    .unwrap(),
                Bounded::Enqueued,
                "frame {i}"
            );
        }
        assert_eq!(
            sender
                .send_bounded(vec![1], RequestStreamRecord::ProcessCreate)
                .unwrap(),
            Bounded::Dropped
        );
        assert_eq!(
            sender
                .send_bounded(vec![1], RequestStreamRecord::Amsi)
                .unwrap(),
            Bounded::Dropped
        );
        // The unbounded path still enqueues past the bound.
        sender.send(vec![2]).unwrap();
        assert_eq!(sender.pending(), ENDPOINT_PENDING_FRAME_LIMIT + 1);
        assert_eq!(sender.dropped(RequestStreamRecord::ProcessCreate), 1);
        assert_eq!(sender.dropped(RequestStreamRecord::Amsi), 1);
        assert_eq!(sender.dropped(RequestStreamRecord::FileCreate), 0);

        // Room made by the forwarding task is room for the bounded path.
        receiver.try_recv().unwrap();
        receiver.try_recv().unwrap();
        assert_eq!(
            sender
                .send_bounded(vec![3], RequestStreamRecord::ProcessCreate)
                .unwrap(),
            Bounded::Enqueued
        );
    }

    #[tokio::test]
    async fn a_closed_channel_is_an_error_full_or_not() {
        let (sender, receiver) = stream_channel(SUBSCRIBER.to_string());
        for _ in 0..ENDPOINT_PENDING_FRAME_LIMIT {
            sender.send(Vec::new()).unwrap();
        }
        drop(receiver);
        assert!(
            sender
                .send_bounded(Vec::new(), RequestStreamRecord::ProcessCreate)
                .is_err()
        );
        assert!(sender.send(Vec::new()).is_err());
        assert_eq!(sender.dropped(RequestStreamRecord::ProcessCreate), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn dropped_record_warnings_are_rate_limited_per_kind() {
        let (logs, _guard) = capture_logs();
        let (sender, receiver) = stream_channel(SUBSCRIBER.to_string());
        for _ in 0..ENDPOINT_PENDING_FRAME_LIMIT {
            sender.send(Vec::new()).unwrap();
        }
        let drop_one = |record_type| {
            assert_eq!(
                sender.send_bounded(Vec::new(), record_type).unwrap(),
                Bounded::Dropped
            );
        };

        drop_one(RequestStreamRecord::ProcessCreate);
        drop_one(RequestStreamRecord::ProcessCreate);
        drop_one(RequestStreamRecord::ProcessCreate);
        drop_one(RequestStreamRecord::Journald);
        let contents = logs.contents();
        let lines = warnings(&contents);
        assert_eq!(lines.len(), 2, "{contents}");
        assert!(lines[0].contains("dropped 1 endpoint ProcessCreate records"));
        assert!(lines[1].contains("dropped 1 endpoint Journald records"));

        // Within the interval nothing more is logged, by a drop or a tick.
        tokio::time::advance(
            DROPPED_RECORDS_WARNING_INTERVAL
                .checked_sub(Duration::from_secs(1))
                .unwrap(),
        )
        .await;
        drop_one(RequestStreamRecord::ProcessCreate);
        receiver.report_dropped();
        assert_eq!(warnings(&logs.contents()).len(), 2);

        // Once it has passed, the count since the previous line is reported
        // without a further drop, and only for the kind with one.
        tokio::time::advance(Duration::from_secs(1)).await;
        receiver.report_dropped();
        let contents = logs.contents();
        let lines = warnings(&contents);
        assert_eq!(lines.len(), 3, "{contents}");
        assert!(lines[2].contains("dropped 3 endpoint ProcessCreate records"));

        // A zero count logs nothing however much time passes.
        tokio::time::advance(DROPPED_RECORDS_WARNING_INTERVAL * 2).await;
        receiver.report_dropped();
        assert_eq!(warnings(&logs.contents()).len(), 3);
        assert_eq!(sender.dropped(RequestStreamRecord::ProcessCreate), 4);
        assert_eq!(sender.dropped(RequestStreamRecord::Journald), 1);
    }
}

#[cfg(test)]
mod connection_tests {
    use super::*;
    use crate::test_bootroot::capture_logs;

    fn budget(limit: usize) -> Arc<ConnectionQueue> {
        ConnectionQueue::with_limits("queue-test-client".to_string(), None, limit, 128, 64)
    }

    #[test]
    fn filtering_queue_logs_preserves_accounting_and_cleanup() {
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::ERROR)
            .with_writer(std::io::sink)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            let queues = budget(128);
            let (generator, _receiver) = queues.channel("filtered-tsg".to_string(), false);
            generator.send(Vec::new()).unwrap();
            generator.send(Vec::new()).unwrap();
            queues.report();
            assert_eq!(queues.state().time_series_bytes, 128);
            assert_eq!(queues.state().time_series_peak, 128);
            assert_eq!(queues.state().interval_peak, 128);
            assert!(!queues.is_slow());
            queues.finish();
            assert_eq!(queues.state().time_series_bytes, 0);
            assert!(queues.state().subscriptions.is_empty());

            let queues = budget(64);
            let (engine, _receiver) = queues.channel("filtered-engine".to_string(), true);
            engine.send(Vec::new()).unwrap();
            assert!(engine.send(Vec::new()).is_err());
            assert!(queues.is_slow());
            assert_eq!(queues.state().semi_bytes, 0);
            assert!(queues.state().subscriptions.is_empty());
        });
    }

    #[tokio::test]
    async fn subscriptions_share_a_byte_limit_and_overflow_discards_every_queue() {
        let queues = budget(200);
        let (first, mut first_rx) = queues.channel("first".to_string(), true);
        let (second, mut second_rx) = queues.channel("second".to_string(), true);
        // 36 payload bytes + 64 overhead bytes, exactly 200 together.
        first.send(vec![1; 36]).unwrap();
        second.send(vec![2; 36]).unwrap();
        assert_eq!(queues.state().semi_bytes, 200);
        assert!(!queues.is_slow());
        assert!(first.send(Vec::new()).is_err());
        assert!(queues.is_slow());
        assert_eq!(queues.state().semi_bytes, 0);
        assert!(queues.state().subscriptions.is_empty());
        assert_eq!(first_rx.recv().await, None);
        assert_eq!(second_rx.recv().await, None);
        assert!(second.send(Vec::new()).is_err());
    }

    #[tokio::test]
    async fn connections_are_independent_and_a_reconnected_client_starts_empty() {
        let old = budget(100);
        let other = budget(100);
        let (old_tx, mut old_rx) = old.channel("same".to_string(), true);
        let (other_tx, mut other_rx) = other.channel("other".to_string(), true);
        old_tx.send(vec![1; 36]).unwrap();
        other_tx.send(vec![2; 36]).unwrap();
        assert!(old_tx.send(Vec::new()).is_err());
        assert_eq!(old_rx.recv().await, None);
        assert_eq!(other_rx.recv().await, Some(vec![2; 36]));
        assert!(!other.is_slow());
        let new = budget(100);
        let (new_tx, mut new_rx) = new.channel("same".to_string(), true);
        assert_eq!(new_rx.try_recv(), Err(TryRecvError::Empty));
        new_tx.send(vec![3; 36]).unwrap();
        assert_eq!(new_rx.recv().await, Some(vec![3; 36]));
    }

    #[tokio::test]
    async fn endpoint_drops_precede_the_byte_budget_and_receiving_releases_bytes() {
        let limit = ENDPOINT_PENDING_FRAME_LIMIT * FRAME_OVERHEAD;
        let queues = budget(limit);
        let (tx, mut rx) = queues.channel("endpoint".to_string(), true);
        for _ in 0..ENDPOINT_PENDING_FRAME_LIMIT {
            assert_eq!(
                tx.send_bounded(Vec::new(), RequestStreamRecord::Amsi)
                    .unwrap(),
                Bounded::Enqueued
            );
        }
        assert_eq!(queues.state().semi_bytes, limit);
        assert_eq!(
            tx.send_bounded(Vec::new(), RequestStreamRecord::Amsi)
                .unwrap(),
            Bounded::Dropped
        );
        assert!(!queues.is_slow());
        rx.recv().await.unwrap();
        assert_eq!(queues.state().semi_bytes, limit - FRAME_OVERHEAD);
        assert_eq!(
            tx.send_bounded(Vec::new(), RequestStreamRecord::Amsi)
                .unwrap(),
            Bounded::Enqueued
        );
        drop(rx);
        assert_eq!(queues.state().semi_bytes, 0);
        assert!(tx.send(Vec::new()).is_err());

        let queues = budget(100);
        let (tx, _rx) = queues.channel("endpoint".to_string(), true);
        assert_eq!(
            tx.send_bounded(vec![0; 36], RequestStreamRecord::Amsi)
                .unwrap(),
            Bounded::Enqueued
        );
        assert!(
            tx.send_bounded(Vec::new(), RequestStreamRecord::Amsi)
                .is_err()
        );
        assert!(queues.is_slow());
    }

    #[tokio::test]
    async fn a_frame_retains_only_its_exact_size() {
        let queues = budget(100);
        let (tx, mut rx) = queues.channel("exact".to_string(), true);
        let mut frame = Vec::with_capacity(4096);
        frame.extend_from_slice(&[1; 36]);
        tx.send(frame).unwrap();
        assert_eq!(queues.state().semi_bytes, 100);
        let frame = rx.recv().await.unwrap();
        assert_eq!(frame.len(), frame.capacity());
        assert_eq!(queues.state().semi_bytes, 0);
    }

    #[tokio::test]
    async fn time_series_bytes_do_not_consume_a_semi_supervised_budget() {
        let queues = budget(100);
        let (engine, mut engine_rx) = queues.channel("engine".to_string(), true);
        let (generator, generator_rx) = queues.channel("generator".to_string(), false);
        generator.send(vec![1; 136]).unwrap();
        engine.send(vec![2; 36]).unwrap();
        assert!(!queues.is_slow());
        assert_eq!(engine_rx.recv().await, Some(vec![2; 36]));

        // Removing a generator with pending frames releases only its bytes.
        engine.send(vec![3; 36]).unwrap();
        drop(generator_rx);
        assert!(generator.send(Vec::new()).is_err());
        assert!(!queues.is_slow());
        assert_eq!(engine_rx.recv().await, Some(vec![3; 36]));

        // An overflowing single frame must also close an otherwise empty queue.
        assert!(engine.send(vec![4; 37]).is_err());
        assert!(queues.is_slow());
        assert_eq!(engine_rx.recv().await, None);
    }

    #[tokio::test]
    async fn waiting_receivers_wake_on_the_last_sender_or_connection_end() {
        let queues = budget(100);
        let (sender, mut receiver) = queues.channel("waiting".to_string(), true);
        let other = sender.clone();
        let receive = receiver.recv();
        tokio::pin!(receive);
        assert!(futures_util::poll!(&mut receive).is_pending());
        drop(sender);
        assert!(futures_util::poll!(&mut receive).is_pending());
        drop(other);
        assert_eq!(
            futures_util::poll!(&mut receive),
            std::task::Poll::Ready(None)
        );

        let (sender, mut receiver) = queues.channel("finished".to_string(), true);
        let receive = receiver.recv();
        tokio::pin!(receive);
        assert!(futures_util::poll!(&mut receive).is_pending());
        queues.finish();
        assert_eq!(
            futures_util::poll!(&mut receive),
            std::task::Poll::Ready(None)
        );
        assert!(sender.send(Vec::new()).is_err());
        let (late_sender, mut late_receiver) = queues.channel("late".to_string(), true);
        assert!(late_sender.send(Vec::new()).is_err());
        assert_eq!(late_receiver.recv().await, None);
    }

    #[tokio::test]
    async fn cancelling_a_pending_receive_preserves_the_next_frame() {
        let queues = budget(100);
        let (sender, mut receiver) = queues.channel("cancelled-receive".to_string(), true);
        {
            let receive = receiver.recv();
            tokio::pin!(receive);
            assert!(futures_util::poll!(&mut receive).is_pending());
        }
        sender.send(vec![1; 36]).unwrap();
        assert_eq!(receiver.recv().await, Some(vec![1; 36]));
        drop(sender);
        assert_eq!(receiver.recv().await, None);
    }

    #[tokio::test]
    async fn periodic_reports_use_the_interval_peak_and_reset_after_reporting() {
        let (logs, _guard) = capture_logs();
        let queues = budget(1);
        let (sender, mut receiver) = queues.channel("reporting-tsg".to_string(), false);
        let reports = || {
            logs.contents()
                .lines()
                .filter(|line| {
                    line.contains(" INFO ") && line.contains("Time series subscriber queue")
                })
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };

        sender.send(Vec::new()).unwrap();
        queues.report();
        assert!(reports().is_empty(), "the report cutoff is exclusive");
        sender.send(Vec::new()).unwrap();
        receiver.recv().await.unwrap();
        receiver.recv().await.unwrap();
        queues.report();
        let lines = reports();
        assert_eq!(lines.len(), 1);
        assert!(lines.first().unwrap().contains("queued_bytes=0"));
        assert!(lines.first().unwrap().contains("peak_bytes=128"));
        queues.report();
        assert_eq!(
            reports().len(),
            1,
            "the old peak must not be reported again"
        );

        sender.send(vec![1; 1]).unwrap();
        queues.report();
        queues.report();
        let lines = reports();
        assert_eq!(lines.len(), 3, "a queue above the cutoff is still reported");
        assert!(lines.last().unwrap().contains("peak_bytes=65"));
    }

    #[tokio::test]
    async fn time_series_warns_at_doublings_resets_and_reports_interval_and_lifetime_peaks() {
        let (logs, _guard) = capture_logs();
        let queues = budget(1);
        let (tx, mut rx) = queues.channel("largest-tsg".to_string(), false);
        let (second, mut second_rx) = queues.channel("second-tsg".to_string(), false);
        let (third, mut third_rx) = queues.channel("third-tsg".to_string(), false);
        let (fourth, mut fourth_rx) = queues.channel("fourth-tsg".to_string(), false);
        let warnings = || {
            logs.contents()
                .lines()
                .filter(|line| line.contains("Time series subscriber queue is growing"))
                .count()
        };
        // Each frame is 64 bytes including overhead.
        tx.send(Vec::new()).unwrap();
        assert_eq!(warnings(), 0);
        second.send(Vec::new()).unwrap();
        assert_eq!(warnings(), 1);
        third.send(Vec::new()).unwrap();
        assert_eq!(warnings(), 1);
        fourth.send(Vec::new()).unwrap();
        assert_eq!(warnings(), 2);
        tx.send(Vec::new()).unwrap();
        assert_eq!(warnings(), 2);
        assert!(!queues.is_slow());
        let largest = queues.state().largest(false);
        assert_eq!(largest.len(), 3);
        assert_eq!(largest.first(), Some(&("largest-tsg".to_string(), 128)));
        queues.report();
        assert!(logs.contents().contains("peak_bytes=320"));
        rx.recv().await.unwrap();
        rx.recv().await.unwrap();
        second_rx.recv().await.unwrap();
        third_rx.recv().await.unwrap();
        // Exactly half of the first threshold does not rearm warnings.
        tx.send(Vec::new()).unwrap();
        assert_eq!(warnings(), 2);
        rx.recv().await.unwrap();
        fourth_rx.recv().await.unwrap();
        // Below half rearms them.
        tx.send(Vec::new()).unwrap();
        tx.send(Vec::new()).unwrap();
        assert_eq!(warnings(), 3);
        queues.report();
        queues.finish();
        queues.finish();
        let contents = logs.contents();
        let end: Vec<_> = contents
            .lines()
            .filter(|line| line.contains("Time series subscriber connection ended"))
            .collect();
        assert_eq!(end.len(), 1, "{contents}");
        assert!(end[0].contains("peak_bytes=320"), "{contents}");
        assert_eq!(queues.state().time_series_bytes, 0);
    }

    #[tokio::test]
    async fn quiet_time_series_connections_report_even_a_zero_lifetime_peak() {
        let (logs, _guard) = capture_logs();
        let queues = budget(1);
        let (_tx, _rx) = queues.channel("empty-tsg".to_string(), false);
        queues.report();
        assert!(!logs.contents().contains("Time series subscriber queue"));
        queues.finish();
        let contents = logs.contents();
        assert!(contents.contains("Time series subscriber connection ended"));
        assert!(contents.contains("peak_bytes=0"));
    }

    #[tokio::test]
    async fn concurrent_senders_cannot_overrun_the_shared_limit() {
        let queues = budget(128);
        let (tx, _rx) = queues.channel("concurrent".to_string(), true);
        let mut threads = Vec::new();
        for _ in 0..8 {
            let tx = tx.clone();
            threads.push(std::thread::spawn(move || {
                let _ = tx.send(Vec::new());
            }));
        }
        for thread in threads {
            thread.join().unwrap();
        }
        assert!(queues.is_slow());
        assert_eq!(queues.state().semi_bytes, 0);
        assert!(queues.state().subscriptions.is_empty());
    }
}

#[cfg(test)]
mod close_count_tests {
    use super::*;
    use crate::test_bootroot::capture_logs;

    #[tokio::test]
    async fn the_close_count_survives_a_clients_reconnect() {
        let (logs, _guard) = capture_logs();
        for _ in 0..2 {
            let queues = ConnectionQueue::with_limits(
                "repeat-close-client".to_string(),
                None,
                FRAME_OVERHEAD,
                128,
                64,
            );
            let (tx, _rx) = queues.channel("repeat".to_string(), true);
            tx.send(Vec::new()).unwrap();
            assert!(tx.send(Vec::new()).is_err());
            assert!(tx.send(Vec::new()).is_err());
        }
        let contents = logs.contents();
        let warnings: Vec<_> = contents
            .lines()
            .filter(|line| line.contains("Closing connection: subscriber too slow"))
            .collect();
        assert_eq!(warnings.len(), 2, "{contents}");
        let mut warnings = warnings.into_iter();
        assert!(warnings.next().unwrap().contains("close_count=1"));
        assert!(warnings.next().unwrap().contains("close_count=2"));
    }
}
