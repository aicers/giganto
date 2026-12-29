//! Resumable reads that keep only the next candidate of each merge input.

use serde::de::DeserializeOwned;

use super::RawEventFilter;
use crate::{
    comm::ingest::implement::EventFilter,
    storage::{
        FilteredIter, KeyValue, RawValue, decode_record,
        read::{RANGE_BYTES, RANGE_RECORDS, read_step},
    },
};

/// A filtered merge input, with at most one decoded record of lookahead.
///
/// A step stops at the shared raw-record or byte bound, or at the first match.
/// Rejected and undecodable rows consume that budget too. No input buffers a
/// whole part: only its next candidate can remain between steps.
pub(super) struct FilteredRows<'a, T, F: RawEventFilter = super::NetworkFilter> {
    iter: FilteredIter<'a, T, F>,
    peeked: Option<Result<KeyValue<T>, rocksdb::Error>>,
    exhausted: bool,
    pending: Option<Result<RawValue, rocksdb::Error>>,
}

impl<'a, T, F> FilteredRows<'a, T, F>
where
    T: DeserializeOwned + EventFilter,
    F: RawEventFilter,
{
    /// Wraps a filtered input without reading or buffering it.
    #[must_use]
    pub(super) fn new(iter: FilteredIter<'a, T, F>) -> Self {
        Self {
            iter,
            peeked: None,
            exhausted: false,
            pending: None,
        }
    }

    /// Returns the next match, yielding at each raw work bound.
    pub(super) async fn next(&mut self) -> Option<Result<KeyValue<T>, rocksdb::Error>> {
        if let Some(peeked) = self.peeked.take() {
            return Some(peeked);
        }
        if self.exhausted {
            return None;
        }
        loop {
            let (done, row) = read_step(|| {
                let mut bytes = 0_usize;
                for count in 0..RANGE_RECORDS {
                    let Some(row) = self.pending.take().or_else(|| self.iter.read_next()) else {
                        return (true, None);
                    };
                    let row_bytes = row
                        .as_ref()
                        .map_or(0, |(key, value)| key.len().saturating_add(value.len()));
                    if count > 0 && row_bytes > RANGE_BYTES.saturating_sub(bytes) {
                        self.pending = Some(row);
                        break;
                    }
                    bytes = bytes.saturating_add(row_bytes);
                    match row {
                        Ok((key, value)) => {
                            if let Some(value) = self.iter.check(&key, &value) {
                                return (false, Some(Ok((key, value))));
                            }
                        }
                        Err(error) => return (false, Some(Err(error))),
                    }
                    if bytes >= RANGE_BYTES {
                        break;
                    }
                }
                (false, None)
            })
            .await;
            self.exhausted = done;
            if done || row.is_some() {
                return row;
            }
        }
    }

    /// Returns the next match without consuming its candidate.
    pub(super) async fn peek(&mut self) -> Option<&Result<KeyValue<T>, rocksdb::Error>> {
        if self.peeked.is_none() && !self.exhausted {
            self.peeked = self.next().await;
        }
        self.peeked.as_ref()
    }
}

/// A decoded input, retaining one candidate rather than a part per input.
pub(super) struct DecodedRows<I, T> {
    iter: I,
    minimum_key_len: usize,
    value: std::marker::PhantomData<fn() -> T>,
}

impl<I, T> DecodedRows<I, T>
where
    I: Iterator<Item = Result<RawValue, rocksdb::Error>>,
    T: DeserializeOwned,
{
    /// Wraps a raw input without retaining a part for this input alone.
    #[must_use]
    pub(super) fn new(iter: I, minimum_key_len: usize) -> Self {
        Self {
            iter,
            minimum_key_len,
            value: std::marker::PhantomData,
        }
    }

    /// Returns one decoded row, reading each candidate under shared admission.
    pub(super) async fn next(&mut self) -> Option<anyhow::Result<KeyValue<T>>> {
        loop {
            let row = read_step(|| {
                self.iter.next().map(|row| match row {
                    Ok((key, _)) if key.len() < self.minimum_key_len => None,
                    row => Some(
                        row.map_err(anyhow::Error::from)
                            .and_then(|(key, value)| Ok((key, decode_record(&value)?))),
                    ),
                })
            })
            .await?;
            if let Some(row) = row {
                return Some(row);
            }
        }
    }
}

/// Supplies one decoded record without hiding an unbounded synchronous scan.
pub(super) trait EventRows<T> {
    /// Returns the next decoded row, a read/decode error, or the end of input.
    fn read_next(
        &mut self,
    ) -> impl std::future::Future<Output = Option<anyhow::Result<KeyValue<T>>>> + Send;
}

impl<I, T> EventRows<T> for DecodedRows<I, T>
where
    I: Iterator<Item = Result<RawValue, rocksdb::Error>> + Send,
    T: DeserializeOwned + Send,
{
    async fn read_next(&mut self) -> Option<anyhow::Result<KeyValue<T>>> {
        self.next().await
    }
}

// Pure aggregation/formatting tests supply already decoded, in-memory rows.
#[cfg(test)]
impl<I, T: Send> EventRows<T> for I
where
    I: Iterator<Item = anyhow::Result<KeyValue<T>>> + Send,
{
    async fn read_next(&mut self) -> Option<anyhow::Result<KeyValue<T>>> {
        read_step(|| self.next()).await
    }
}

#[cfg(test)]
pub(super) mod tests {
    use crate::{
        graphql::{network::tests::insert_conn_raw_event, tests::TestSchema},
        storage::{StorageKey, read::RANGE_RECORDS},
    };

    fn unfiltered() -> crate::graphql::SearchFilter {
        crate::graphql::SearchFilter {
            time: None,
            sensor: "src1".to_owned(),
            orig_addr: None,
            resp_addr: None,
            orig_port: None,
            resp_port: None,
            times: Vec::new(),
            keyword: None,
            agent_id: None,
        }
    }

    /// Checks page contents, lookahead, and diagnostic kind after corrupt rows.
    pub(in crate::graphql) async fn assert_page_after_corrupt_records<T>(
        record: T,
        expected_kind: &str,
    ) where
        T: serde::Serialize
            + serde::de::DeserializeOwned
            + crate::comm::ingest::implement::EventFilter,
    {
        let value = bincode::serialize(&record).unwrap();
        for reverse in [false, true] {
            let rows: Vec<_> = [
                b"invalid".to_vec(),
                b"invalid".to_vec(),
                value.clone(),
                value.clone(),
            ]
            .into_iter()
            .enumerate()
            .map(|(time, value)| {
                let time = if reverse { 3 - time } else { time };
                let key = StorageKey::builder()
                    .start_key("src1")
                    .end_key(i64::try_from(time).unwrap())
                    .build()
                    .key();
                (key.into_boxed_slice(), value.into_boxed_slice())
            })
            .collect();
            let expected_key = rows.get(2).unwrap().0.clone();
            let minimum_key_len = expected_key.len();
            let (page, has_more) = crate::graphql::collect_records::<_, T>(
                rows.into_iter().map(Ok),
                1,
                &unfiltered(),
                minimum_key_len,
            )
            .await;
            assert!(has_more, "{expected_kind}: lookahead survives corruption");
            let (key, record) = page.first().unwrap();
            assert_eq!(*key, expected_key);
            assert_eq!(record.data_type(), expected_kind);
            assert_eq!(bincode::serialize(record).unwrap(), value);
            assert_eq!(page.len(), 1);
        }
    }

    #[tokio::test]
    async fn filtered_rows_cross_count_and_byte_bounds_without_losing_candidates() {
        use super::FilteredRows;
        use crate::{
            comm::ingest::implement::EventFilter,
            storage::{FilteredIter, read::RANGE_BYTES},
        };

        let schema = TestSchema::new();
        let store = schema.db.conn_store().unwrap();
        insert_conn_raw_event(&store, "src1", 0);
        let prefix = StorageKey::builder().start_key("src1").build().key();
        let (key, record) = store
            .timestamp_range_iter(&prefix, None, None, None, rocksdb::Direction::Forward)
            .next()
            .unwrap()
            .unwrap();
        let value = bincode::serialize(&record).unwrap();
        let filter = unfiltered();
        for sizes in [
            vec![3 * 1024 * 1024; 2],
            vec![RANGE_BYTES - key.len()],
            vec![RANGE_BYTES],
            vec![1; RANGE_RECORDS + 1],
        ] {
            let rows = sizes
                .into_iter()
                .map(|size| vec![b'x'; size])
                .chain(std::iter::once(value.clone()))
                .map(|value| Ok((key.clone(), value.into_boxed_slice())));
            let mut rows = FilteredRows::<giganto_client::ingest::network::Conn, _>::new(
                FilteredIter::new(rows, &filter),
            );
            for _ in 0..2 {
                assert_eq!(
                    rows.peek().await.unwrap().as_ref().unwrap().1.data_type(),
                    "conn"
                );
            }
            let (found_key, found) = rows.next().await.unwrap().unwrap();
            assert_eq!(found_key, key);
            assert_eq!(bincode::serialize(&found).unwrap(), value);
            assert!(rows.next().await.is_none());
            assert!(rows.peek().await.is_none());
            assert!(rows.next().await.is_none());
        }
    }

    #[test]
    fn filtered_iterator_skips_malformed_rows_and_continues_after_read_errors() {
        use crate::storage::FilteredIter;
        let schema = TestSchema::new();
        let store = schema.db.conn_store().unwrap();
        insert_conn_raw_event(&store, "src1", 0);
        let prefix = StorageKey::builder().start_key("src1").build().key();
        let (key, record) = store
            .timestamp_range_iter(&prefix, None, None, None, rocksdb::Direction::Forward)
            .next()
            .unwrap()
            .unwrap();
        let value = bincode::serialize(&record).unwrap().into_boxed_slice();
        let file = tempfile::NamedTempFile::new().unwrap();
        let error = rocksdb::DB::open_default(file.path()).unwrap_err();
        let expected_error = error.to_string();
        let rows = [
            Ok((Box::from(&b"short"[..]), value.clone())),
            Ok((key.clone(), Box::from(&b"invalid"[..]))),
            Err(error),
            Ok((key.clone(), value.clone())),
        ];
        let filter = unfiltered();
        let mut iter = FilteredIter::<giganto_client::ingest::network::Conn, _>::new(
            rows.into_iter(),
            &filter,
        )
        .with_minimum_key_len(key.len());
        assert_eq!(
            iter.next().unwrap().unwrap_err().to_string(),
            expected_error
        );
        let (found_key, found) = iter.next().unwrap().unwrap();
        assert_eq!(found_key, key);
        assert_eq!(bincode::serialize(&found).unwrap().as_slice(), &*value);
        assert!(iter.next().is_none());
    }

    #[tokio::test]
    async fn decoded_rows_skip_short_keys_and_preserve_errors_and_order() {
        use super::DecodedRows;
        let file = tempfile::NamedTempFile::new().unwrap();
        let error = rocksdb::DB::open_default(file.path()).unwrap_err();
        let expected_error = error.to_string();
        let rows = [
            Ok((Box::from(&b"short"[..]), Box::from(&b"invalid"[..]))),
            Ok((Box::from(&b"valid-key"[..]), Box::from(&b"invalid"[..]))),
            Err(error),
            Ok((
                Box::from(&b"valid-key"[..]),
                bincode::serialize(&42_u64).unwrap().into_boxed_slice(),
            )),
        ];
        let mut rows = DecodedRows::<_, u64>::new(rows.into_iter(), 9);
        assert!(rows.next().await.unwrap().is_err());
        assert_eq!(
            rows.next().await.unwrap().unwrap_err().to_string(),
            expected_error
        );
        let (key, value) = rows.next().await.unwrap().unwrap();
        assert_eq!(&*key, b"valid-key");
        assert_eq!(value, 42);
        assert!(rows.next().await.is_none());
    }

    #[tokio::test]
    async fn pages_cross_filtered_and_undecodable_part_edges_in_both_directions() {
        let schema = TestSchema::new();
        let store = schema.db.conn_store().unwrap();
        let boundary = i64::try_from(RANGE_RECORDS).unwrap();
        // Two empty parts separate the matches. Decode failures straddle their
        // edges, so raw rows rather than successful decodes must be budgeted.
        for time in 0..boundary * 4 {
            let key = StorageKey::builder()
                .start_key("src1")
                .end_key(time)
                .build()
                .key();
            store.append(&key, b"invalid").unwrap();
        }
        let matches = [boundary - 1, boundary * 3, boundary * 4 - 1];
        for time in matches {
            insert_conn_raw_event(&store, "src1", time);
        }
        for conditions in ["", ",protos:[6]"] {
            for (count, position, expected, flag) in [
                ("first", "after", matches.to_vec(), "hasNextPage"),
                (
                    "last",
                    "before",
                    matches.into_iter().rev().collect(),
                    "hasPreviousPage",
                ),
            ] {
                let mut cursor = None;
                for (index, expected) in expected.into_iter().enumerate() {
                    let cursor_argument = cursor.as_ref().map_or(String::new(), |cursor| {
                        format!(", {position}: \"{cursor}\"")
                    });
                    let query = format!(
                        r#"{{connRawEvents(filter:{{sensor:"src1"{conditions}}}, {count}:1 {cursor_argument}){{pageInfo{{hasNextPage hasPreviousPage}} edges{{cursor node{{time}}}}}}}}"#
                    );
                    let response = schema.execute(&query).await;
                    assert!(response.errors.is_empty(), "{:?}", response.errors);
                    let data = response.data.into_json().unwrap();
                    let page = &data["connRawEvents"];
                    let edges = page["edges"].as_array().unwrap();
                    assert_eq!(edges.len(), 1);
                    let time: jiff::Timestamp =
                        edges[0]["node"]["time"].as_str().unwrap().parse().unwrap();
                    assert_eq!(time.as_nanosecond(), i128::from(expected));
                    // Legacy page info treats a decoding error as possible further
                    // data; exact record filters keep searching for another match.
                    assert_eq!(
                        page["pageInfo"][flag],
                        index < 2 || (conditions.is_empty() && count == "last")
                    );
                    cursor = Some(edges[0]["cursor"].as_str().unwrap().to_owned());
                }
                let cursor = cursor.unwrap();
                let query = format!(
                    r#"{{connRawEvents(filter:{{sensor:"src1"{conditions}}},{count}:1,{position}:"{cursor}"){{pageInfo{{hasNextPage hasPreviousPage}} edges{{cursor}}}}}}"#
                );
                let response = schema.execute(&query).await;
                assert!(response.errors.is_empty(), "{:?}", response.errors);
                let data = response.data.into_json().unwrap();
                assert_eq!(data["connRawEvents"]["edges"], serde_json::json!([]));
                assert_eq!(data["connRawEvents"]["pageInfo"]["hasNextPage"], false);
                assert_eq!(data["connRawEvents"]["pageInfo"]["hasPreviousPage"], false);
            }
        }
        for count in ["first", "last"] {
            let query = format!(
                r#"{{connRawEvents(filter:{{sensor:"src1",origPort:{{start:1,end:2}}}}, {count}:1){{pageInfo{{hasNextPage hasPreviousPage}} edges{{cursor}}}}}}"#
            );
            let response = schema.execute(&query).await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            let data = response.data.into_json().unwrap();
            assert_eq!(data["connRawEvents"]["edges"], serde_json::json!([]));
            assert_eq!(data["connRawEvents"]["pageInfo"]["hasNextPage"], false);
            assert_eq!(data["connRawEvents"]["pageInfo"]["hasPreviousPage"], false);
        }
    }
    #[tokio::test]
    async fn timestamp_groups_keep_sorted_distinct_matches_across_key_bounds() {
        use crate::{datetime::DateTime, storage::read::LOOKUP_KEYS};
        let schema = TestSchema::new();
        let store = schema.db.conn_store().unwrap();
        for time in 0..i64::try_from(LOOKUP_KEYS + 2).unwrap() {
            insert_conn_raw_event(&store, "src1", time);
        }
        let bad_time = i64::try_from(LOOKUP_KEYS).unwrap();
        let key = StorageKey::builder()
            .start_key("src1")
            .end_key(bad_time)
            .build()
            .key();
        store.append(&key, b"invalid").unwrap();
        for count in [
            LOOKUP_KEYS - 1,
            LOOKUP_KEYS,
            LOOKUP_KEYS + 1,
            LOOKUP_KEYS + 2,
        ] {
            let mut times: Vec<_> = (0..i64::try_from(count).unwrap())
                .rev()
                .map(|time| DateTime::from_timestamp_nanos(time).to_rfc3339())
                .collect();
            if count == LOOKUP_KEYS + 2 {
                times.extend([
                    times.first().unwrap().clone(),
                    times.last().unwrap().clone(),
                ]);
            }
            let query = format!(
                r#"{{searchConnRawEvents(filter:{{sensor:"src1",times:{}}})}}"#,
                serde_json::to_string(&times).unwrap()
            );
            let response = schema.execute(&query).await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            let data = response.data.into_json().unwrap();
            let expected: Vec<_> = (0..i64::try_from(count).unwrap())
                .filter(|time| *time != bad_time)
                .map(|time| DateTime::from_timestamp_nanos(time).to_rfc3339())
                .collect();
            assert_eq!(data["searchConnRawEvents"], serde_json::json!(expected));
        }
    }

    #[test]
    fn dropping_large_record_queries_and_timestamp_searches_stops_between_parts() {
        use crate::{datetime::DateTime, storage::read::LOOKUP_KEYS};

        let server = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let client = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        client.block_on(async {
            for kind in ["paged", "search"] {
                let schema = TestSchema::new();
                let query = if kind == "search" {
                    let times: Vec<_> = (0..i64::try_from(LOOKUP_KEYS * 3).unwrap())
                        .map(|time| DateTime::from_timestamp_nanos(time).to_rfc3339())
                        .collect();
                    format!(
                        r#"{{searchConnRawEvents(filter:{{sensor:"src1",times:{}}})}}"#,
                        serde_json::to_string(&times).unwrap()
                    )
                } else {
                    // Two records exceed the byte bound well before the count
                    // bound. Both rejected values must still consume the budget.
                    let value = vec![b'x'; 3 * 1024 * 1024];
                    let store = schema.db.conn_store().unwrap();
                    for time in 0..4_i64 {
                        let key = StorageKey::builder()
                            .start_key("src1")
                            .end_key(time)
                            .build()
                            .key();
                        store.append(&key, &value).unwrap();
                    }
                    r#"{connRawEvents(filter:{sensor:"src1"},first:1){edges{cursor}}}"#.to_owned()
                };
                let gate = schema.db.gate_reads("src1", usize::from(kind != "search"));
                let query_schema = schema.schema.clone();
                let request = server.spawn(async move { query_schema.execute(&query).await });
                tokio::time::timeout(std::time::Duration::from_secs(1), gate.blocked())
                    .await
                    .unwrap();
                request.abort();
                gate.open();
                assert!(request.await.unwrap_err().is_cancelled());
                assert_eq!(
                    gate.calls(),
                    if kind == "search" { 1 } else { 3 },
                    "{kind}: only the running group, or iterator creation plus one part and its lookahead, may read"
                );
                drop(gate);
                let directory = schema.into_data_directory();
                assert!(
                    crate::storage::Database::open(
                        directory.path(),
                        &crate::storage::DbOptions::default()
                    )
                    .is_ok(),
                    "{kind}: a cancelled query must release the database"
                );
            }
        });
    }

    #[test]
    fn paged_reads_keep_their_view_while_waiting_between_parts() {
        let server = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let client = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        client.block_on(async {
            for direction in ["first", "last"] {
                let schema = TestSchema::new();
                let store = schema.db.conn_store().unwrap();
                let boundary = i64::try_from(RANGE_RECORDS).unwrap();
                for time in 0..boundary + 2 {
                    insert_conn_raw_event(&store, "src1", time);
                }
                let prefix = StorageKey::builder().start_key("src1").build().key();
                let mut replacement = store
                    .timestamp_range_iter(&prefix, None, None, None, rocksdb::Direction::Forward)
                    .next()
                    .unwrap()
                    .unwrap()
                    .1;
                replacement.orig_port = 1;
                let replacement = bincode::serialize(&replacement).unwrap();
                // Hold the start of the second part, after one full part was
                // consumed. A retained iterator must not see these mutations.
                let gate = schema.db.gate_reads("src1", RANGE_RECORDS + 1);
                let query_schema = schema.schema.clone();
                let query = format!(
                    r#"{{connRawEvents(filter:{{sensor:"src1",origPort:{{start:1,end:2}}}},{direction}:1){{edges{{cursor}}}}}}"#
                );
                let request = server.spawn(async move { query_schema.execute(&query).await });
                tokio::time::timeout(std::time::Duration::from_secs(1), gate.blocked())
                    .await
                    .unwrap();
                // Replace every stored nonmatching row with a matching row.
                // A new iterator per part would now produce a spurious edge.
                for time in 0..boundary + 2 {
                    let key = StorageKey::builder()
                        .start_key("src1")
                        .end_key(time)
                        .build()
                        .key();
                    store.append(&key, &replacement).unwrap();
                }
                gate.open();
                let response = request.await.unwrap();
                assert!(response.errors.is_empty(), "{:?}", response.errors);
                let data = response.data.into_json().unwrap();
                assert_eq!(data["connRawEvents"]["edges"], serde_json::json!([]));
            }
        });
    }

    #[test]
    fn dropping_scans_and_statistics_stops_after_the_running_store_step() {
        use std::time::{Duration, Instant};

        // The merged scan opens one iterator per supported network kind.
        const NETWORK_ITERATORS: usize = 28;
        // Core discovery seeks twice, then opens the sole core's iterator.
        const STATISTICS_SETUP_READS: usize = 3;

        let server = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let client = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        client.block_on(async {
            for (query, setup_reads, statistics) in [
                (
                    r#"{connRawEvents(filter:{sensor:"src1"},first:1,scanLimit:2000){edges{cursor}}}"#,
                    1,
                    false,
                ),
                (
                    r#"{networkRawEvents(filter:{sensor:"src1"},first:1,scanLimit:2000){edges{cursor}}}"#,
                    NETWORK_ITERATORS,
                    false,
                ),
                (
                    r#"{statistics(sensors:["src1"]){sensor stats{timestamp}}}"#,
                    STATISTICS_SETUP_READS,
                    true,
                ),
            ] {
                let schema = TestSchema::new();
                for time in 0..3_i64 {
                    let key = StorageKey::builder()
                        .start_key("src1")
                        .mid_key(statistics.then(|| 0_u32.to_be_bytes().to_vec()))
                        .end_key(time)
                        .build()
                        .key();
                    if statistics {
                        let store = schema.db.statistics_store().unwrap();
                        store.append(&key, b"invalid").unwrap();
                    } else {
                        let store = schema.db.conn_store().unwrap();
                        store.append(&key, b"invalid").unwrap();
                    }
                }
                let gate = schema.db.gate_reads("src1", setup_reads);
                let query_schema = schema.schema.clone();
                let request = server.spawn(async move { query_schema.execute(query).await });
                let started = Instant::now();
                assert!(
                    tokio::time::timeout(Duration::from_secs(1), gate.blocked())
                        .await
                        .is_ok(),
                    "{query}: store gate was not reached after {:?}",
                    started.elapsed()
                );
                request.abort();
                gate.open();
                assert!(request.await.unwrap_err().is_cancelled());
                assert_eq!(
                    gate.calls(),
                    setup_reads + 1,
                    "{query}: cancellation must prevent the next store step"
                );
                drop(gate);
                let directory = schema.into_data_directory();
                assert!(
                    crate::storage::Database::open(
                        directory.path(),
                        &crate::storage::DbOptions::default()
                    )
                    .is_ok(),
                    "{query}: cancellation must release the database"
                );
            }
        });
    }
}

#[cfg(test)]
#[test]
fn dropping_a_query_stops_after_the_running_raw_part() {
    use crate::{
        graphql::tests::TestSchema,
        storage::{StorageKey, read::RANGE_RECORDS},
    };
    let server = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let client = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    client.block_on(async {
        let schema = TestSchema::new();
        for time in 0..i64::try_from(RANGE_RECORDS * 4).unwrap() {
            let key = StorageKey::builder()
                .start_key("src1")
                .end_key(time)
                .build()
                .key();
            schema
                .db
                .conn_store()
                .unwrap()
                .append(&key, b"invalid")
                .unwrap();
        }
        let gate = schema.db.gate_reads("src1", 1);
        let query_schema = schema.schema.clone();
        let query = server.spawn(async move {
            query_schema
                .execute(r#"{connRawEvents(filter:{sensor:"src1"},first:1){edges{cursor}}}"#)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(1), gate.blocked())
            .await
            .unwrap();
        query.abort();
        gate.open();
        assert!(query.await.unwrap_err().is_cancelled());
        assert_eq!(
            gate.calls(),
            RANGE_RECORDS + 1,
            "only iterator creation and the running part may read"
        );
        drop(gate);
        let directory = schema.into_data_directory();
        assert!(
            crate::storage::Database::open(directory.path(), &crate::storage::DbOptions::default())
                .is_ok()
        );
    });
}
