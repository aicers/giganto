//! Bounded synchronous store work shared by request handlers.

use std::iter::Peekable;

use tokio::{runtime::RuntimeFlavor, sync::Semaphore};

// Limit disk contention and replacement workers even when many clients read.
pub(crate) const READ_PLACES: usize = 8;
// Bound point-lookup allocations and give other requests a turn between groups.
pub(crate) const LOOKUP_KEYS: usize = 256;
// Bound the work done before a range response can send or observe cancellation.
pub(crate) const RANGE_RECORDS: usize = 1_000;
// Bound raw keys and values per part; an oversized record occupies a part alone.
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
///
/// Retains at most one lookahead record in `iter` when it cannot fit this part.
pub(crate) fn range_part<I>(iter: &mut Peekable<I>, count: usize) -> Vec<I::Item>
where
    I: Iterator<Item = Result<super::RawValue, rocksdb::Error>>,
{
    let mut bytes = 0_usize;
    let mut part = Vec::new();
    for _ in 0..count.min(RANGE_RECORDS) {
        let Some(row) = iter.next_if(|row| {
            let row_bytes = row
                .as_ref()
                .map_or(0, |(key, value)| key.len().saturating_add(value.len()));
            if !part.is_empty() && row_bytes > RANGE_BYTES.saturating_sub(bytes) {
                return false;
            }
            bytes = bytes.saturating_add(row_bytes);
            true
        }) else {
            break;
        };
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
    fn parts_defer_records_that_exceed_the_remaining_byte_budget() {
        for sizes in [
            vec![3 * 1024 * 1024, 3 * 1024 * 1024],
            vec![1, RANGE_BYTES, 1],
        ] {
            let mut iter = sizes
                .iter()
                .enumerate()
                .map(|(index, size)| {
                    Ok((
                        vec![u8::try_from(index).unwrap()].into_boxed_slice(),
                        vec![0; *size].into_boxed_slice(),
                    ))
                })
                .peekable();
            for (index, size) in sizes.iter().enumerate() {
                let part = range_part(&mut iter, usize::MAX);
                assert_eq!(part.len(), 1, "record {index} must occupy its own part");
                let (key, value) = part.into_iter().next().unwrap().unwrap();
                assert_eq!(&*key, &[u8::try_from(index).unwrap()]);
                assert_eq!(value.len(), *size);
            }
            assert_eq!(range_part(&mut iter, usize::MAX).len(), 0);
        }
    }

    #[test]
    fn parts_admit_records_that_exactly_fill_the_byte_budget() {
        let mut iter = [RANGE_BYTES - 2, 0, 1]
            .into_iter()
            .enumerate()
            .map(|(index, size)| {
                Ok((
                    vec![u8::try_from(index).unwrap()].into_boxed_slice(),
                    vec![0; size].into_boxed_slice(),
                ))
            })
            .peekable();
        let first = range_part(&mut iter, usize::MAX);
        assert_eq!(first.len(), 2);
        assert_eq!(
            first
                .into_iter()
                .map(|row| {
                    let (key, value) = row.unwrap();
                    key.len() + value.len()
                })
                .sum::<usize>(),
            RANGE_BYTES
        );
        let last = range_part(&mut iter, usize::MAX);
        assert_eq!(last.len(), 1);
        assert_eq!(&*last.into_iter().next().unwrap().unwrap().0, &[2]);
        assert_eq!(range_part(&mut iter, usize::MAX).len(), 0);
    }

    #[test]
    fn parts_count_undecodable_records_and_raw_bytes() {
        let rows = || {
            (0..=RANGE_RECORDS).map(|_| Ok((Box::from(&b"key"[..]), Box::from(&b"invalid"[..]))))
        };
        let mut iter = rows().peekable();
        assert_eq!(range_part(&mut iter, usize::MAX).len(), RANGE_RECORDS);
        assert_eq!(range_part(&mut iter, usize::MAX).len(), 1);
        assert_eq!(range_part(&mut iter, usize::MAX).len(), 0);
        let mut large = (0..3)
            .map(|_| {
                Ok((
                    Box::from(&b"key"[..]),
                    vec![0; RANGE_BYTES].into_boxed_slice(),
                ))
            })
            .peekable();
        assert_eq!(range_part(&mut large, usize::MAX).len(), 1);
        assert_eq!(range_part(&mut large, usize::MAX).len(), 1);
        assert_eq!(range_part(&mut rows().peekable(), 0).len(), 0);
    }
}
