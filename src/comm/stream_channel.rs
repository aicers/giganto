//! The channel that carries one publish subscription's realtime frames from
//! the paths that store records to the task that forwards them to the
//! subscribing client.
//!
//! The channel itself is unbounded: the sensor-port ingest path enqueues
//! every record it stores. Beside it, the channel's senders and its receiver
//! share a count of the frames enqueued and not yet taken by the forwarding
//! task, which tokio's `UnboundedSender` cannot report, so that the endpoint
//! path can bound what it queues for one subscriber without ever waiting for
//! that subscriber. The records the endpoint path drops for a subscriber are
//! counted per kind and reported in a rate-limited warning.

use std::sync::{
    Arc, Mutex, MutexGuard,
    atomic::{AtomicUsize, Ordering},
};

use giganto_client::publish::stream::RequestStreamRecord;
use tokio::{
    sync::mpsc::{UnboundedReceiver, UnboundedSender, error::SendError, unbounded_channel},
    time::{Duration, Instant},
};
use tracing::warn;

/// The number of frames a subscriber's channel may hold, not yet taken by
/// its forwarding task, at which the endpoint path stops enqueueing for that
/// subscriber and drops its records instead.
pub(crate) const ENDPOINT_PENDING_FRAME_LIMIT: usize = 4_096;

/// The shortest time between two warnings about the records dropped for one
/// subscriber and kind.
pub(crate) const DROPPED_RECORDS_WARNING_INTERVAL: Duration = Duration::from_secs(60);

/// Creates the channel of one subscription, named `subscriber` in the
/// warnings about the records dropped for it.
#[must_use]
pub(crate) fn stream_channel(subscriber: String) -> (StreamSender, StreamReceiver) {
    let (sender, receiver) = unbounded_channel();
    let state = Arc::new(ChannelState {
        subscriber,
        pending: AtomicUsize::new(0),
        dropped: Mutex::new(Vec::new()),
    });
    (
        StreamSender {
            sender,
            state: Arc::clone(&state),
        },
        StreamReceiver { receiver, state },
    )
}

/// The sending half of a subscription's channel, as registered in
/// `StreamDirectChannels`.
#[derive(Clone, Debug)]
pub(crate) struct StreamSender {
    sender: UnboundedSender<Vec<u8>>,
    state: Arc<ChannelState>,
}

/// The receiving half of a subscription's channel, owned by its forwarding
/// task.
#[derive(Debug)]
pub(crate) struct StreamReceiver {
    receiver: UnboundedReceiver<Vec<u8>>,
    state: Arc<ChannelState>,
}

/// What [`StreamSender::send_bounded`] did with a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Bounded {
    /// The frame was enqueued.
    Enqueued,
    /// The channel was full, so the frame was dropped and counted.
    Dropped,
}

/// What a channel's senders and its receiver share.
#[derive(Debug)]
struct ChannelState {
    /// The subscription's name, for the dropped-record warnings.
    subscriber: String,
    /// The frames enqueued and not yet taken by the forwarding task.
    pending: AtomicUsize,
    /// The records the endpoint path dropped, per kind.
    dropped: Mutex<Vec<DroppedRecords>>,
}

/// The records of one kind the endpoint path dropped for one subscriber.
#[derive(Debug)]
struct DroppedRecords {
    record_type: RequestStreamRecord,
    /// The records dropped since the last warning.
    unreported: u64,
    /// The records dropped since the channel was created.
    total: u64,
    /// When the last warning about this kind was logged.
    last_warning: Option<Instant>,
}

impl StreamSender {
    /// Enqueues `frame` whatever the number of frames already pending.
    ///
    /// # Errors
    ///
    /// Returns the frame back if the receiver has been dropped.
    pub(crate) fn send(&self, frame: Vec<u8>) -> Result<(), SendError<Vec<u8>>> {
        // Counted before the frame becomes visible to the receiver, so that
        // the receiver's decrement can never precede this increment.
        self.state.pending.fetch_add(1, Ordering::AcqRel);
        self.sender.send(frame).inspect_err(|_| {
            self.state.pending.fetch_sub(1, Ordering::AcqRel);
        })
    }

    /// Enqueues `frame`, a record of `record_type`, unless the channel
    /// already holds [`ENDPOINT_PENDING_FRAME_LIMIT`] frames not yet taken by
    /// the forwarding task, whichever path enqueued them. A frame that does
    /// not fit is dropped and counted, and a warning is logged if one about
    /// `record_type` is due. Never waits.
    ///
    /// # Errors
    ///
    /// Returns the frame back if the receiver has been dropped.
    pub(crate) fn send_bounded(
        &self,
        frame: Vec<u8>,
        record_type: RequestStreamRecord,
    ) -> Result<Bounded, SendError<Vec<u8>>> {
        let reserved = self
            .state
            .pending
            .try_update(Ordering::AcqRel, Ordering::Acquire, |pending| {
                (pending < ENDPOINT_PENDING_FRAME_LIMIT).then_some(pending + 1)
            })
            .is_ok();
        if !reserved {
            if self.sender.is_closed() {
                return Err(SendError(frame));
            }
            self.state.count_dropped(record_type, Instant::now());
            return Ok(Bounded::Dropped);
        }
        match self.sender.send(frame) {
            Ok(()) => Ok(Bounded::Enqueued),
            Err(e) => {
                self.state.pending.fetch_sub(1, Ordering::AcqRel);
                Err(e)
            }
        }
    }

    /// Returns whether `self` and `other` send to the same channel.
    #[must_use]
    pub(crate) fn same_channel(&self, other: &Self) -> bool {
        self.sender.same_channel(&other.sender)
    }

    /// Returns the number of frames enqueued and not yet taken.
    #[cfg(test)]
    pub(crate) fn pending(&self) -> usize {
        self.state.pending.load(Ordering::Acquire)
    }

    /// Returns the number of records of `record_type` dropped for this
    /// channel since it was created.
    #[cfg(test)]
    pub(crate) fn dropped(&self, record_type: RequestStreamRecord) -> u64 {
        self.state
            .dropped()
            .iter()
            .find(|dropped| dropped.record_type == record_type)
            .map_or(0, |dropped| dropped.total)
    }
}

impl StreamReceiver {
    /// Takes the next frame, waiting for one; returns `None` once every
    /// sender has been dropped and the channel is empty.
    ///
    /// Cancel safe, as `UnboundedReceiver::recv` is: the pending count is
    /// decreased in the same poll that takes the frame.
    pub(crate) async fn recv(&mut self) -> Option<Vec<u8>> {
        let frame = self.receiver.recv().await;
        if frame.is_some() {
            self.state.pending.fetch_sub(1, Ordering::AcqRel);
        }
        frame
    }

    /// Takes the next frame if one is pending.
    ///
    /// # Errors
    ///
    /// Returns an error if no frame is pending.
    #[cfg(test)]
    pub(crate) fn try_recv(&mut self) -> Result<Vec<u8>, tokio::sync::mpsc::error::TryRecvError> {
        let frame = self.receiver.try_recv()?;
        self.state.pending.fetch_sub(1, Ordering::AcqRel);
        Ok(frame)
    }

    /// Logs the warnings about dropped records that are due.
    pub(crate) fn report_dropped(&self) {
        self.state.report_dropped(None, Instant::now());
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
