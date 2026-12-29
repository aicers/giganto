//! Database-local, sensor-specific blocking read gates for regression tests.

use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{Arc, Condvar, Mutex},
};

use tokio::sync::Notify;

/// The read gates belonging to one database.
#[derive(Default)]
pub(super) struct ReadGates(Mutex<HashMap<Vec<u8>, Arc<State>>>);

#[derive(Default)]
struct Progress {
    calls: usize,
    blocked: usize,
    open: bool,
    failed_lookup: Option<(i64, rocksdb::Error)>,
    response_stopped: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
}

#[derive(Default)]
struct State {
    progress: Mutex<Progress>,
    wake: Condvar,
    changed: Notify,
    after: usize,
}

/// A read gate that releases blocked store calls even when a test unwinds.
pub(crate) struct ReadGate(Arc<State>);

impl super::Database {
    /// Registers the server's response-stop observer for a gated sensor.
    pub(crate) fn observe_response_stop(
        &self,
        sensor: &str,
        stopped: impl Future<Output = ()> + Send + 'static,
    ) {
        if let Some(state) = self.read_gates.0.lock().unwrap().get(sensor.as_bytes()) {
            state.progress.lock().unwrap().response_stopped = Some(Box::pin(stopped));
            state.changed.notify_waiters();
        }
    }
}

impl ReadGates {
    /// Closes reads of `sensor` after `after` store calls.
    pub(super) fn close(&self, sensor: &str, after: usize) -> ReadGate {
        let state = Arc::new(State {
            after,
            ..State::default()
        });
        self.0
            .lock()
            .unwrap()
            .insert(sensor.as_bytes().to_vec(), Arc::clone(&state));
        ReadGate(state)
    }

    /// Returns the lookup failure injected at this timestamp, if any.
    pub(super) fn failure(&self, sensor: &[u8], timestamp: i64) -> Option<rocksdb::Error> {
        self.0.lock().unwrap().get(sensor).and_then(|state| {
            state
                .progress
                .lock()
                .unwrap()
                .failed_lookup
                .as_ref()
                .filter(|(time, _)| *time == timestamp)
                .map(|(_, error)| error.clone())
        })
    }

    /// Blocks a store call when its sensor has a closed gate.
    pub(super) fn enter(&self, sensor: &[u8]) {
        let state = self.0.lock().unwrap().get(sensor).cloned();
        if let Some(state) = state {
            let mut progress = state.progress.lock().unwrap();
            progress.calls += 1;
            state.changed.notify_waiters();
            if progress.calls > state.after && !progress.open {
                progress.blocked += 1;
                state.changed.notify_waiters();
                while !progress.open {
                    progress = state.wake.wait(progress).unwrap();
                }
                progress.blocked -= 1;
            }
        }
    }
}

impl ReadGate {
    /// Waits until the server observes the client stopping the response.
    pub(crate) async fn response_stopped(&self) {
        let stopped = loop {
            let changed = self.0.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let stopped = self.0.progress.lock().unwrap().response_stopped.take();
            if let Some(stopped) = stopped {
                break stopped;
            }
            changed.await;
        };
        stopped.await;
    }

    /// Waits until at least one store call is blocked.
    pub(crate) async fn blocked(&self) {
        self.wait_blocked(1).await;
    }

    /// Waits until `count` store calls are blocked.
    pub(crate) async fn wait_blocked(&self, count: usize) {
        loop {
            let changed = self.0.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.0.progress.lock().unwrap().blocked >= count {
                return;
            }
            changed.await;
        }
    }

    /// Waits until the store has been called `count` times.
    pub(crate) async fn wait_calls(&self, count: usize) {
        loop {
            let changed = self.0.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.calls() >= count {
                return;
            }
            changed.await;
        }
    }

    /// Makes a lookup at `timestamp` report `error`.
    pub(crate) fn fail_lookup_at(&self, timestamp: i64, error: rocksdb::Error) {
        self.0.progress.lock().unwrap().failed_lookup = Some((timestamp, error));
    }

    /// Returns the number of store calls observed.
    pub(crate) fn calls(&self) -> usize {
        self.0.progress.lock().unwrap().calls
    }

    /// Returns the number of store calls currently blocked.
    pub(crate) fn blocked_count(&self) -> usize {
        self.0.progress.lock().unwrap().blocked
    }

    /// Releases the blocked store calls and allows subsequent reads.
    pub(crate) fn open(&self) {
        self.0.progress.lock().unwrap().open = true;
        self.0.wake.notify_all();
    }
}

impl Drop for ReadGate {
    fn drop(&mut self) {
        self.open();
        self.0.progress.lock().unwrap().failed_lookup = None;
    }
}
