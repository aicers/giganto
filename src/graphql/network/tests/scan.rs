//! `scanLimit` of the network record queries: what it counts, where a query
//! stops, and how the next one goes on.

use giganto_client::ingest::network::{CommunityId, Ndp};
use serde_json::Value;

#[cfg(feature = "cluster")]
use super::filter::Peer;
use super::{
    filter::{ALL, Case, bytes, cursor, protos, root, same, store_variants, time},
    ndp::{KIND_NUMBERS, key, ndp_body},
    *,
};
use crate::storage::{Database, take_checked_records};

const SENSOR: &str = "src 1";
const PAGE_SIZES: [usize; 5] = [0, 1, 2, 3, 100];

/// One page of a query and where its scan stopped.
#[derive(Debug, PartialEq)]
struct Page {
    /// The cursors in scan order.
    cursors: Vec<String>,
    /// The page flag of the scan direction, and the other one.
    flags: (bool, bool),
    /// `scanCursor` and `scannedTo`, which are only ever set together.
    stop: Option<(String, i64)>,
}

fn page_query(root: &str, sensor: &str, filter: &str, arguments: &str) -> String {
    format!(
        r#"{{ {root}(filter: {{ sensor: "{sensor}", {filter} }}, {arguments}) {{
            scanCursor scannedTo
            pageInfo {{ hasNextPage hasPreviousPage startCursor endCursor }}
            edges {{ cursor }}
        }} }}"#
    )
}

pub(super) fn nanos(time: &Value) -> i64 {
    let time: jiff::Timestamp = time.as_str().unwrap().parse().unwrap();
    i64::try_from(time.as_nanosecond()).unwrap()
}

async fn page(
    schema: &TestSchema,
    root: &str,
    sensor: &str,
    filter: &str,
    arguments: &str,
    forward: bool,
) -> Page {
    let data = arp_query(schema, &page_query(root, sensor, filter, arguments)).await;
    let connection = &data[root];
    let info = &connection["pageInfo"];
    let mut cursors: Vec<_> = connection["edges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|edge| edge["cursor"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        info["startCursor"].as_str(),
        cursors.first().map(String::as_str)
    );
    assert_eq!(
        info["endCursor"].as_str(),
        cursors.last().map(String::as_str)
    );
    let next = info["hasNextPage"].as_bool().unwrap();
    let previous = info["hasPreviousPage"].as_bool().unwrap();
    let flags = if forward {
        (next, previous)
    } else {
        cursors.reverse();
        (previous, next)
    };
    let stop = connection["scanCursor"]
        .as_str()
        .map(|cursor| (cursor.to_string(), nanos(&connection["scannedTo"])));
    assert_eq!(stop.is_none(), connection["scannedTo"].is_null());
    Page {
        cursors,
        flags,
        stop,
    }
}

fn arguments(forward: bool, size: usize, cursor: Option<&str>) -> String {
    let (count, position) = if forward {
        ("first", "after")
    } else {
        ("last", "before")
    };
    let cursor = cursor.map_or_else(String::new, |cursor| format!(r#", {position}: "{cursor}""#));
    format!("{count}: {size}{cursor}")
}

/// Follows the cursors of a query with a limit to the end and returns the
/// cursors of all pages, in scan order.
pub(super) async fn follow(
    schema: &TestSchema,
    root: &str,
    filter: &str,
    size: usize,
    limit: usize,
    forward: bool,
) -> Vec<String> {
    let mut returned = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let arguments = arguments(forward, size, cursor.as_deref());
        let page = page(
            schema,
            root,
            SENSOR,
            filter,
            &format!("{arguments}, scanLimit: {limit}"),
            forward,
        )
        .await;
        let last = page.cursors.last().cloned();
        returned.extend(page.cursors);
        if !page.flags.0 {
            assert_eq!(page.stop, None);
            return returned;
        }
        cursor = page.stop.map(|(cursor, _)| cursor).or(last);
        assert!(cursor.is_some(), "a page with another has a cursor");
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Stored {
    Match,
    Miss,
    Undecodable,
}
use Stored::{Match, Miss, Undecodable};

/// The matching records meet each of these alone.
const FILTERS: [&str; 3] = [
    "vlans: [10]",
    // Without a condition on the record itself, an unlimited query counts any
    // record as a further page. One with a limit does not.
    r#"origAddr: { start: "10.0.0.1", end: "10.0.0.2" }"#,
    r#"hosts: [{ start: "10.0.0.1", end: "10.0.0.2" }]"#,
];

/// Returns the Community IDs of the records of `store_records` that have the
/// given originator, by ascending kind number.
fn community_ids(orig_addr: &str) -> [String; 3] {
    let orig_addr: IpAddr = orig_addr.parse().unwrap();
    macro_rules! id {
        ($record:ident, $body:expr) => {
            $record { orig_addr, ..$body }.community_id(0).unwrap()
        };
    }
    [
        id!(Conn, create_conn_body(None, None, None, None)),
        id!(Dns, dns_body()),
        id!(Ndp, ndp_body(FIXED_TIME1_NANOS)),
    ]
}

/// Returns conditions on the session of a record, each of which the matching
/// records meet alone.
fn session_filters() -> [String; 3] {
    let detections = |orig_addr| {
        let entries = community_ids(orig_addr).map(|id| {
            format!(r#"{{ communityId: "{id}", inputPort: "", times: ["{FIXED_TIME1}"] }}"#)
        });
        format!("detections: [{}]", entries.join(", "))
    };
    [
        detections("10.0.0.1"),
        format!("{}, detectionsMode: EXCLUDE", detections("10.0.0.2")),
        r#"direction: OUTBOUND, internalNetworks: [{ start: "10.0.0.1", end: "10.0.0.1" }]"#
            .to_string(),
    ]
}

/// Records of three kinds as (time, kind number, state), in ascending order.
/// They share timestamps, and records that do not match or cannot be decoded
/// come before, between and after the matching ones.
const RECORDS: [(usize, u8, Stored); 15] = [
    (0, 0, Miss),
    (0, 27, Undecodable),
    (1, 0, Match),
    (1, 1, Match),
    (1, 27, Match),
    (2, 0, Miss),
    (2, 1, Undecodable),
    (3, 0, Undecodable),
    (4, 0, Match),
    (4, 27, Miss),
    (5, 0, Match),
    (5, 1, Miss),
    (5, 27, Match),
    (6, 0, Miss),
    (6, 1, Undecodable),
];

/// Stores `records`, and a matching record of another sensor beside each.
fn store_records(db: &Database, records: &[(usize, u8, Stored)]) {
    for (index, kind, state) in records {
        let (addr, vlan) = if *state == Match {
            ("10.0.0.1", 10)
        } else {
            ("10.0.0.2", 20)
        };
        let orig_addr: IpAddr = addr.parse().unwrap();
        let origin = CaptureOrigin {
            vlan: Some(vlan),
            ..CaptureOrigin::default()
        };
        macro_rules! store {
            ($store:ident, $record:ident, $body:expr) => {{
                let store = db.$store().unwrap();
                let record = bincode::serialize(&$record {
                    orig_addr,
                    origin,
                    ..$body
                })
                .unwrap();
                let value = if *state == Undecodable {
                    vec![0xff]
                } else {
                    record.clone()
                };
                store.append(&key(SENSOR, time(*index)), &value).unwrap();
                store.append(&key("src 10", time(*index)), &record).unwrap();
            }};
        }
        match kind {
            0 => store!(conn_store, Conn, create_conn_body(None, None, None, None)),
            1 => store!(dns_store, Dns, dns_body()),
            27 => store!(ndp_store, Ndp, ndp_body(FIXED_TIME1_NANOS)),
            _ => panic!("no records of kind {kind}"),
        }
    }
}

/// Checks every page of a query with a limit against what its definition says
/// of `records`, which are in scan order, and the pages joined against the
/// query without a limit.
async fn assert_limited_scan(
    schema: &TestSchema,
    root: &str,
    filter: &str,
    records: &[(String, i64, Stored)],
    (size, limit, forward): (usize, usize, bool),
) {
    let matching = |records: &[(String, i64, Stored)]| -> Vec<String> {
        records
            .iter()
            .filter(|(_, _, state)| *state == Match)
            .map(|(cursor, _, _)| cursor.clone())
            .collect()
    };
    let mut start = 0;
    let mut cursor: Option<String> = None;
    let mut returned = Vec::new();
    loop {
        let left = &records[start..];
        let mut cursors = matching(&left[..limit.min(left.len())]);
        // Every record up to where the scan ends is checked, and none after it:
        // the end is the match that does not fit, the limit, or the last record.
        let checked = left
            .iter()
            .enumerate()
            .filter(|(_, (_, _, state))| *state == Match)
            .nth(size)
            .map_or(left.len(), |(index, _)| index + 1)
            .min(limit);
        let expected = if cursors.len() > size {
            cursors.truncate(size);
            Page {
                cursors,
                flags: (true, false),
                stop: None,
            }
        } else {
            let stop = (limit < left.len()).then(|| {
                let (cursor, time, _) = &left[limit - 1];
                (cursor.clone(), *time)
            });
            Page {
                cursors,
                flags: (stop.is_some(), false),
                stop,
            }
        };
        let arguments = arguments(forward, size, cursor.as_deref());
        let arguments = format!("{arguments}, scanLimit: {limit}");
        take_checked_records();
        let page = page(schema, root, SENSOR, filter, &arguments, forward).await;
        assert_eq!(
            take_checked_records(),
            checked,
            "{root} {filter} {arguments}"
        );
        assert_eq!(page, expected, "{root} {filter} {arguments}");
        let last = page.cursors.last().cloned();
        returned.extend(page.cursors);
        if !page.flags.0 {
            break;
        }
        cursor = page.stop.map(|(cursor, _)| cursor).or(last);
        let Some(cursor) = &cursor else {
            // An empty page has no cursor of its own to go on from.
            assert_eq!(size, 0);
            return;
        };
        let position = records.iter().position(|(other, _, _)| other == cursor);
        start = position.unwrap() + 1;
    }
    let all = page(
        schema,
        root,
        SENSOR,
        filter,
        &arguments(forward, 100, None),
        forward,
    )
    .await;
    assert_eq!(returned, all.cursors, "{root} {filter} {size} {limit}");
    assert_eq!(returned, matching(records));
}

/// Every limit and page size, in both directions, returns the same records as
/// one query without a limit, and stops where the definition says.
#[tokio::test]
async fn limited_scans_join_to_the_unlimited_result() {
    let schema = TestSchema::new();
    store_records(&schema.db, &RECORDS);
    let session_filters = session_filters();
    let filters = FILTERS
        .into_iter()
        .chain(session_filters.iter().map(String::as_str));
    // The whole range starts and ends with records that do not match, the
    // other one with matching ones.
    let part = format!(
        r#"time: {{ start: "{}", end: "{}" }}"#,
        jiff::Timestamp::from_nanosecond(time(1).into()).unwrap(),
        jiff::Timestamp::from_nanosecond(time(6).into()).unwrap(),
    );
    for (range, times) in [("", 0..7), (part.as_str(), 1..6)] {
        for (root, kind) in [("connRawEvents", Some(0)), ("networkRawEvents", None)] {
            let mut records: Vec<_> = RECORDS
                .iter()
                .filter(|(index, _, _)| times.contains(index))
                .filter(|(_, number, _)| kind.is_none_or(|kind| kind == *number))
                .map(|(index, number, state)| {
                    let cursor = cursor(SENSOR, *index);
                    let cursor = if kind.is_none() {
                        format!("{cursor}:{number}")
                    } else {
                        cursor
                    };
                    (cursor, time(*index), *state)
                })
                .collect();
            for forward in [true, false] {
                for filter in filters.clone() {
                    let filter = format!("{filter}, {range}");
                    for limit in 1..=records.len() + 1 {
                        for size in PAGE_SIZES {
                            let scan = (size, limit, forward);
                            assert_limited_scan(&schema, root, &filter, &records, scan).await;
                        }
                    }
                }
                records.reverse();
            }
        }
    }
}

/// The places where a limit can be reached, spelled out for one kind.
#[tokio::test]
async fn a_scan_stops_only_at_the_limit() {
    let schema = TestSchema::new();
    let states = [Miss, Miss, Match, Miss, Match, Undecodable, Miss, Match];
    let records: Vec<_> = (0..).zip(states).map(|(i, state)| (i, 0, state)).collect();
    store_records(&schema.db, &records);
    let [conn_id, ..] = community_ids("10.0.0.1");
    for filter in ["vlans: [10]", &format!(r#"communityId: "{conn_id}""#)] {
        assert_stops(&schema, filter).await;
    }
}

/// Asserts where a query with `filter` stops over the records of
/// `a_scan_stops_only_at_the_limit`.
async fn assert_stops(schema: &TestSchema, filter: &str) {
    for (size, limit, matches, more, stop) in [
        // Before the first match, also when nothing is found.
        (1, 2, &[][..], true, Some(1)),
        // On the match that fills the page, with the next one unknown.
        (1, 3, &[2], true, Some(2)),
        // Between matches, while looking for the next match.
        (1, 4, &[2], true, Some(3)),
        (2, 4, &[2], true, Some(3)),
        // On the next match: the page is finished.
        (1, 5, &[2], true, None),
        // At a record that cannot be decoded.
        (2, 6, &[2, 4], true, Some(5)),
        // One before the end, and on the last record, which is a match that
        // does not fit in the page or does.
        (2, 7, &[2, 4], true, Some(6)),
        (2, 8, &[2, 4], true, None),
        (3, 8, &[2, 4, 7], false, None),
        (3, 9, &[2, 4, 7], false, None),
    ] {
        let arguments = format!("first: {size}, scanLimit: {limit}");
        for (root, kind) in [("connRawEvents", ""), ("networkRawEvents", ":0")] {
            let cursor = |index| format!("{}{kind}", cursor(SENSOR, index));
            let expected = Page {
                cursors: matches.iter().map(|index| cursor(*index)).collect(),
                flags: (more, false),
                stop: stop.map(|index| (cursor(index), time(index))),
            };
            let page = page(schema, root, SENSOR, filter, &arguments, true).await;
            assert_eq!(page, expected, "{root} {arguments}");
        }
    }
    // The page's own cursor goes on with the match that did not fit.
    let after = arguments(true, 1, Some(&cursor(SENSOR, 2)));
    let next = page(schema, "connRawEvents", SENSOR, filter, &after, true).await;
    assert_eq!(next.cursors, [cursor(SENSOR, 4)]);
    // No match is left after the last record of the range.
    let ended = "first: 1, scanLimit: 1, after: ";
    let ended = format!(r#"{ended}"{}""#, cursor(SENSOR, 6));
    let page = page(schema, "connRawEvents", SENSOR, filter, &ended, true).await;
    assert_eq!((page.flags, page.stop), ((false, false), None));
}

/// The limit counts the records before every condition, for every kind.
#[tokio::test]
async fn limits_join_with_every_condition_and_kind() {
    let schema = TestSchema::new();
    store_variants(&schema.db, SENSOR);
    let all = ALL.len() * KIND_NUMBERS.len();
    let cases: [Case; 7] = [
        same("", ALL),
        same("vlans: [10]", &[0, 5]),
        same(
            r#"channels: [{ inputPort: "eth0", channelVlan: 100 }]"#,
            &[0],
        ),
        protos("protos: [58]", &[2], &[58]),
        bytes(r#"totalL2Bytes: { min: "300", max: "300" }"#, &[0, 4]),
        same(
            r#"vlans: [100, 10], origAddr: { start: "10.0.0.2", end: "10.0.0.3" }"#,
            &[1, 5],
        ),
        same(
            r#"direction: OUTBOUND, internalNetworks: [{ start: "10.0.0.1", end: "10.0.0.1" }], detections: [], detectionsMode: EXCLUDE"#,
            &[0, 2, 4, 6],
        ),
    ];
    for case in &cases {
        for forward in [true, false] {
            let ordered = |mut cursors: Vec<String>| {
                if !forward {
                    cursors.reverse();
                }
                cursors
            };
            for (kind, _) in KIND_NUMBERS {
                let returned = follow(&schema, &root(kind), case.filter, 1, 2, forward).await;
                let expected = ordered(case.cursors(SENSOR, kind));
                assert_eq!(returned, expected, "{kind} {}", case.filter);
            }
            for (size, limit) in [(2, 5), (100, 29), (3, all - 1), (100, all)] {
                let root = "networkRawEvents";
                let returned = follow(&schema, root, case.filter, size, limit, forward).await;
                let expected = ordered(case.union_cursors(SENSOR));
                assert_eq!(returned, expected, "{} {size} {limit}", case.filter);
            }
        }
    }
}

/// No more records are decoded and checked than the limit allows, although the
/// merged query has to know the next record of every kind.
#[tokio::test]
async fn no_record_beyond_the_limit_is_checked() {
    let schema = TestSchema::new();
    store_variants(&schema.db, SENSOR);
    let kinds = KIND_NUMBERS.map(|(kind, _)| root(kind));
    for root in kinds.iter().map(String::as_str).chain(["networkRawEvents"]) {
        for forward in [true, false] {
            for filter in ["", "vlans: [4000]"] {
                for limit in 1..ALL.len() {
                    let arguments = arguments(forward, 100, None);
                    let arguments = format!("{arguments}, scanLimit: {limit}");
                    take_checked_records();
                    let page = page(&schema, root, SENSOR, filter, &arguments, forward).await;
                    let checked = take_checked_records();
                    assert_eq!(checked, limit, "{root} {filter} {arguments}");
                    assert!(page.stop.is_some(), "{root} {filter} {arguments}");
                }
            }
        }
    }
}

/// Without a limit, page information is what it has always been, and nothing
/// says that a scan stopped.
#[tokio::test]
async fn no_limit_applies_unless_asked_for() {
    let schema = TestSchema::new();
    store_records(&schema.db, &RECORDS);
    let filter = FILTERS[1];
    for (root, more) in [
        // The record after the last match counts as a further page here only.
        ("connRawEvents", true),
        ("networkRawEvents", false),
    ] {
        let size = if more { 3 } else { 6 };
        for forward in [true, false] {
            let omitted = arguments(forward, size, None);
            let null = format!("{omitted}, scanLimit: null");
            for arguments in [omitted, null] {
                let page = page(&schema, root, SENSOR, filter, &arguments, forward).await;
                assert_eq!(page.cursors.len(), size, "{root} {arguments}");
                assert_eq!(page.flags, (more, false), "{root} {arguments}");
                assert_eq!(page.stop, None, "{root} {arguments}");
            }
        }
    }
}

#[tokio::test]
async fn limits_below_one_are_refused() {
    let schema = TestSchema::new();
    let kinds = KIND_NUMBERS.map(|(kind, _)| root(kind));
    for root in kinds.iter().map(String::as_str).chain(["networkRawEvents"]) {
        for sensor in [SENSOR, "in charge of no node"] {
            for limit in [0, -1, i32::MIN] {
                let query = page_query(root, sensor, "", &format!("scanLimit: {limit}"));
                let response = schema.execute(&query).await;
                assert_eq!(response.errors.len(), 1, "{query}");
                assert_eq!(response.errors[0].message, "scanLimit must be at least 1");
            }
        }
    }
}

/// A record that cannot be read ends a limited query with an error, as what
/// follows it is unknown.
#[tokio::test]
async fn limited_scans_return_storage_errors() {
    let schema = TestSchema::new();
    store_records(&schema.db, &RECORDS);
    for root in ["connRawEvents", "networkRawEvents"] {
        for after_record in [false, true] {
            let file = tempfile::NamedTempFile::new().unwrap();
            let error = rocksdb::DB::open_default(file.path()).unwrap_err();
            crate::storage::inject_filtered_iter_error_for::<Conn>(error, after_record);
            let query = page_query(root, SENSOR, "", "scanLimit: 20");
            let response = schema.execute(&query).await;
            assert_eq!(response.errors.len(), 1, "{root} {after_record}");
            assert_eq!(response.errors[0].message, "failed to read network events");
        }
    }
}

#[test]
fn limits_have_the_documented_types() {
    let sdl = TestSchema::new().schema.sdl();
    for (kind, _) in KIND_NUMBERS.into_iter().chain([("NetworkRawEvents", 0)]) {
        let start = sdl.find(&format!("type {kind}Connection {{")).expect(kind);
        let body = &sdl[start..];
        let body = &body[..body.find("\n}").unwrap()];
        for field in ["scanCursor: String", "scannedTo: DateTime"] {
            assert!(body.lines().any(|line| line.trim() == field), "{kind}");
        }
    }
    assert_eq!(
        sdl.matches("last: Int, scanLimit: Int):").count(),
        KIND_NUMBERS.len() + 1
    );
}

/// Every query passes the limit on to the peer in charge and returns the
/// peer's answer unchanged, and its cursors go on through the relay.
#[cfg(feature = "cluster")]
#[tokio::test]
async fn forwarded_limits_return_the_peer_s_answer() {
    let peer = Peer::new(store_variants).await;
    let filter = "vlans: [10]";
    let kinds = KIND_NUMBERS.map(|(kind, _)| root(kind));
    for root in kinds.iter().map(String::as_str).chain(["networkRawEvents"]) {
        for forward in [true, false] {
            // A limit that ends the scan, one that a finished page may forestall,
            // and one above the number of records.
            let stopping = if root == "networkRawEvents" { 30 } else { 3 };
            for (size, limit) in [(100, stopping), (0, 6), (100, 1000)] {
                let mut cursor: Option<String> = None;
                for step in 0..2 {
                    let arguments = arguments(forward, size, cursor.as_deref());
                    let arguments = format!("{arguments}, scanLimit: {limit}");
                    let query = page_query(root, Peer::SENSOR, filter, &arguments);
                    let answered = arp_query(&peer.local, &query).await;
                    let relayed = arp_query(&peer.relay, &query).await;
                    assert_eq!(relayed, answered, "{query}");
                    let stop = relayed[root]["scanCursor"].as_str();
                    if limit == stopping && step == 0 {
                        assert!(stop.is_some(), "{query}");
                    } else if limit == 1000 {
                        assert!(stop.is_none(), "{query}");
                    }
                    cursor = stop.map(str::to_string);
                }
            }
        }
    }
}

/// A sensor that no node is in charge of has no records to scan.
#[cfg(feature = "cluster")]
#[tokio::test]
async fn limits_without_a_node_in_charge_return_an_empty_page() {
    let schema = TestSchema::new();
    for root in ["connRawEvents", "networkRawEvents"] {
        let page = page(&schema, root, "unknown", "", "scanLimit: 1", true).await;
        assert_eq!(page.cursors, [""; 0]);
        assert_eq!((page.flags, page.stop), ((false, false), None));
    }
}

/// An answer without data has no records and does not say that a scan stopped.
#[cfg(feature = "cluster")]
#[tokio::test]
async fn a_peer_s_answer_without_data_is_an_empty_page() {
    let mut server = mockito::Server::new_async().await;
    let mock = server
        .mock("POST", "/graphql")
        .with_body(r#"{"data": null}"#)
        .expect(2)
        .create_async()
        .await;
    let schema = TestSchema::new_with_graphql_peer(server.socket_address().port());
    for root in ["connRawEvents", "networkRawEvents"] {
        let page = page(&schema, root, "src 2", "", "scanLimit: 1", true).await;
        assert_eq!(page.cursors, [""; 0]);
        assert_eq!((page.flags, page.stop), ((false, false), None));
    }
    mock.assert_async().await;
}
