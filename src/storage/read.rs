//! Bounded synchronous store work shared by request handlers.

use tokio::{runtime::RuntimeFlavor, sync::Semaphore};

// Limit disk contention and replacement workers even when many clients read.
pub(crate) const READ_PLACES: usize = 8;
// Bound point-lookup allocations and give other requests a turn between groups.
pub(crate) const LOOKUP_KEYS: usize = 256;
// Bound the work done before a range response can send or observe cancellation.
pub(crate) const RANGE_RECORDS: usize = 1_000;
// Bound raw data retained per part; a single oversized record is allowed.
pub(crate) const RANGE_BYTES: usize = 4 * 1024 * 1024;

static PLACES: Semaphore = Semaphore::const_new(READ_PLACES);

/// Runs one synchronous read step with a process-wide concurrency bound.
///
/// Borrows the caller's store instead of detaching a database clone: even
/// cancellation cannot leave a read behind when the generation drains.
/// Current-thread runtimes (used by unit tests) cannot hand off their worker.
pub(crate) async fn read_step<T>(read: impl FnOnce() -> T) -> T {
    // Even empty/filtered parts must let cancellation and stream stops run.
    tokio::task::yield_now().await;
    let _place = PLACES
        .acquire()
        .await
        .expect("the read semaphore is never closed");
    if tokio::runtime::Handle::current().runtime_flavor() == RuntimeFlavor::MultiThread {
        tokio::task::block_in_place(read)
    } else {
        read()
    }
}

/// Reads one part, counting raw records and bytes before decoding or filtering.
pub(crate) fn range_part<I>(iter: &mut I, count: usize) -> Vec<I::Item>
where
    I: Iterator<Item = Result<super::RawValue, rocksdb::Error>> + ?Sized,
{
    let mut bytes = 0_usize;
    let mut part = Vec::new();
    for row in iter.take(count.min(RANGE_RECORDS)) {
        if let Ok((key, value)) = &row {
            bytes = bytes.saturating_add(key.len()).saturating_add(value.len());
        }
        part.push(row);
        if bytes >= RANGE_BYTES {
            break;
        }
    }
    part
}

/// Waits until a stalled response has released every read place.
#[cfg(test)]
pub(crate) async fn all_places_available() {
    let places = PLACES
        .acquire_many(u32::try_from(READ_PLACES).unwrap())
        .await
        .unwrap();
    drop(places);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_count_undecodable_records_and_raw_bytes() {
        let rows = || {
            (0..=RANGE_RECORDS).map(|_| Ok((Box::from(&b"key"[..]), Box::from(&b"invalid"[..]))))
        };
        let mut iter = rows();
        assert_eq!(range_part(&mut iter, usize::MAX).len(), RANGE_RECORDS);
        assert_eq!(range_part(&mut iter, usize::MAX).len(), 1);
        assert_eq!(range_part(&mut iter, usize::MAX).len(), 0);
        let mut large = (0..3).map(|_| {
            Ok((
                Box::from(&b"key"[..]),
                vec![0; RANGE_BYTES].into_boxed_slice(),
            ))
        });
        assert_eq!(range_part(&mut large, usize::MAX).len(), 1);
        assert_eq!(range_part(&mut large, usize::MAX).len(), 1);
        assert_eq!(range_part(&mut rows(), 0).len(), 0);
    }
}
