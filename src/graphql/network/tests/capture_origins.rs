//! `captureOrigins`, the capture points in a sensor's `Conn` records.

#[cfg(feature = "cluster")]
use serde_json::json;

#[cfg(feature = "cluster")]
use super::filter::{Peer, store_variants};
use super::{filter::time, ndp::key, scan::nanos, *};
use crate::storage::Database;

const SENSOR: &str = "src 1";

/// Origins stored at consecutive times, `None` for a record that cannot be
/// decoded.
const ORIGINS: [Option<(&str, Option<u16>)>; 9] = [
    Some(("eth2", Some(1))),
    Some(("eth0", Some(100))),
    Some(("", None)),
    Some(("eth0", None)),
    None,
    Some(("eth0", Some(u16::MAX))),
    Some(("eth1", Some(100))),
    Some(("eth0", Some(0))),
    Some(("eth0", Some(100))),
];

fn store_origins(db: &Database, sensor: &str, origins: &[Option<(&str, Option<u16>)>]) {
    let store = db.conn_store().unwrap();
    for (index, origin) in origins.iter().enumerate() {
        let value = origin.map_or_else(
            || vec![0xff],
            |(input_port, channel_vlan)| {
                let mut conn = create_conn_body(None, None, None, None);
                // The start time and the original VLAN are not looked at.
                conn.start_time = 0;
                conn.origin = CaptureOrigin {
                    input_port: input_port.to_string(),
                    channel_vlan,
                    vlan: Some(u16::try_from(index).unwrap()),
                };
                bincode::serialize(&conn).unwrap()
            },
        );
        store.append(&key(sensor, time(index)), &value).unwrap();
    }
}

fn query(sensor: &str, time: &str, limit: i32) -> String {
    format!(
        r#"{{ captureOrigins(sensor: "{sensor}", time: {{ {time} }}, scanLimit: {limit}) {{
            origins {{ inputPort channelVlan lastSeen }} scannedTo
        }} }}"#
    )
}

/// Returns the origins as (port, tag, time) and the time the scan stopped at.
async fn capture_origins(
    schema: &TestSchema,
    sensor: &str,
    time: &str,
    limit: i32,
) -> (Vec<(String, Option<u64>, i64)>, Option<i64>) {
    let data = arp_query(schema, &query(sensor, time, limit)).await;
    let result = &data["captureOrigins"];
    let origins = result["origins"]
        .as_array()
        .unwrap()
        .iter()
        .map(|origin| {
            (
                origin["inputPort"].as_str().unwrap().to_string(),
                origin["channelVlan"].as_u64(),
                nanos(&origin["lastSeen"]),
            )
        })
        .collect();
    let scanned_to = Some(&result["scannedTo"]).filter(|time| !time.is_null());
    (origins, scanned_to.map(nanos))
}

fn origin(index: usize) -> (String, Option<u64>, i64) {
    let (port, tag) = ORIGINS[index].unwrap();
    (port.to_string(), tag.map(u64::from), time(index))
}

/// Every limit returns the pairs of the latest records, each once with its
/// latest time, and says that it stopped only if a record was left.
#[tokio::test]
async fn pairs_are_listed_once_latest_first() {
    let schema = TestSchema::new();
    store_origins(&schema.db, SENSOR, &ORIGINS);
    store_origins(&schema.db, "src 10", &[Some(("other", Some(7))); 12]);
    insert_dns_raw_event(&schema.db.dns_store().unwrap(), SENSOR, time(20));
    // The pair at index 1 is seen again at 8, and 4 cannot be decoded.
    let latest_first = [8, 7, 6, 5, 3, 2, 0];
    for limit in 1..=ORIGINS.len() + 2 {
        let first_scanned = ORIGINS.len().saturating_sub(limit);
        let expected: Vec<_> = latest_first
            .into_iter()
            .filter(|index| *index >= first_scanned)
            .map(origin)
            .collect();
        let scanned_to = (first_scanned > 0).then(|| time(first_scanned));
        let returned = capture_origins(&schema, SENSOR, "", i32::try_from(limit).unwrap()).await;
        assert_eq!(returned, (expected, scanned_to), "{limit}");
    }
}

#[tokio::test]
async fn time_range_includes_its_start_and_excludes_its_end() {
    let schema = TestSchema::new();
    store_origins(&schema.db, SENSOR, &ORIGINS);
    let at = |index| jiff::Timestamp::from_nanosecond(time(index).into()).unwrap();
    let from = |index| format!(r#"start: "{}""#, at(index));
    let to = |index| format!(r#"end: "{}""#, at(index));
    for (range, limit, indexes, scanned_to) in [
        (from(6), 3, &[8, 7, 6][..], None),
        (to(2), 2, &[1, 0], None),
        (format!("{}, {}", from(1), to(4)), 3, &[3, 2, 1], None),
        (format!("{}, {}", from(1), to(4)), 2, &[3, 2], Some(2)),
        (format!("{}, {}", from(4), to(5)), 1, &[], None),
        (from(9), 1, &[], None),
        (to(0), 1, &[], None),
        (format!("{}, {}", from(3), to(3)), 1, &[], None),
        ("start: null, end: null".to_string(), 1, &[8], Some(8)),
    ] {
        let expected: Vec<_> = indexes.iter().map(|index| origin(*index)).collect();
        let returned = capture_origins(&schema, SENSOR, &range, limit).await;
        assert_eq!(returned, (expected, scanned_to.map(time)), "{range}");
    }
    let empty = capture_origins(&schema, "ingest src 1", "", 1).await;
    assert_eq!(empty, (Vec::new(), None));
}

#[tokio::test]
async fn invalid_arguments_are_refused() {
    let schema = TestSchema::new();
    store_origins(&schema.db, SENSOR, &ORIGINS);
    for sensor in [SENSOR, "in charge of no node"] {
        for limit in [0, -1, i32::MIN] {
            let response = schema.execute(&query(sensor, "", limit)).await;
            assert_eq!(response.errors.len(), 1, "{sensor} {limit}");
            assert_eq!(response.errors[0].message, "scanLimit must be at least 1");
        }
        let time = r#"end: "2262-04-11T23:47:16.854775808Z""#;
        let response = schema.execute(&query(sensor, time, 1)).await;
        assert_eq!(response.errors.len(), 1, "{sensor}");
        assert!(response.errors[0].message.contains("time filter end"));
    }
}

#[test]
fn capture_origins_has_the_documented_types() {
    let sdl = TestSchema::new().schema.sdl();
    assert!(sdl.contains(
        "captureOrigins(sensor: String!, time: TimeRange!, scanLimit: Int!): CaptureOrigins!"
    ));
    for field in [
        "origins: [CaptureOrigin!]!",
        "inputPort: String!",
        "channelVlan: Int",
        "lastSeen: DateTime!",
    ] {
        assert!(sdl.lines().any(|line| line.trim() == field), "{field}");
    }
}

/// A peer in charge of the sensor answers with the same result.
#[cfg(feature = "cluster")]
#[tokio::test]
async fn forwarded_capture_origins_are_the_peer_s() {
    let peer = Peer::new(store_variants).await;
    // These replace the first records the peer already has.
    store_origins(&peer.local.db, Peer::SENSOR, &ORIGINS);
    let range = format!(
        r#"start: "{}""#,
        jiff::Timestamp::from_nanosecond(time(1).into()).unwrap()
    );
    for (time_range, limit, count, stopped) in [
        ("", 1, 1, true),
        ("", 5, 4, true),
        ("", 9, 7, false),
        (range.as_str(), 7, 6, true),
        (range.as_str(), 8, 6, false),
    ] {
        let query = query(Peer::SENSOR, time_range, limit);
        let answered = arp_query(&peer.local, &query).await;
        let relayed = arp_query(&peer.relay, &query).await;
        assert_eq!(relayed, answered, "{query}");
        let result = &relayed["captureOrigins"];
        assert_eq!(result["origins"].as_array().unwrap().len(), count);
        assert_eq!(!result["scannedTo"].is_null(), stopped, "{query}");
    }
    let unknown = arp_query(&peer.relay, &query("unknown", "", 1)).await;
    let empty = json!({"captureOrigins": {"origins": [], "scannedTo": null}});
    assert_eq!(unknown, empty);
}

/// Asks a relay whose peer in charge of the sensor always answers `body`.
#[cfg(feature = "cluster")]
async fn relay_answer(body: &str) -> async_graphql::Response {
    let mut server = mockito::Server::new_async().await;
    let mock = server
        .mock("POST", "/graphql")
        .with_body(body)
        .create_async()
        .await;
    let port = server.socket_address().port();
    let schema = TestSchema::new_with_graphql_peer(port);
    let response = schema.execute(&query("src 2", "", 1)).await;
    mock.assert_async().await;
    response
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn a_peer_s_answer_without_data_has_no_origins() {
    let response = relay_answer(r#"{"data": null}"#).await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data.into_json().unwrap(),
        json!({"captureOrigins": {"origins": [], "scannedTo": null}})
    );
}

/// A tag that no record can hold is an error, not a pair with another tag.
#[cfg(feature = "cluster")]
#[tokio::test]
async fn a_peer_s_tag_out_of_range_is_refused() {
    let answer = |tag: i64| {
        json!({"data": {"captureOrigins": {
            "origins": [{
                "inputPort": "eth0",
                "channelVlan": tag,
                "lastSeen": "2020-01-01T00:00:01Z",
            }],
            "scannedTo": null,
        }}})
        .to_string()
    };
    let accepted = relay_answer(&answer(u16::MAX.into())).await;
    assert!(accepted.errors.is_empty(), "{:?}", accepted.errors);
    for tag in [-1, i64::from(u16::MAX) + 1] {
        let response = relay_answer(&answer(tag)).await;
        assert_eq!(response.errors.len(), 1, "{tag}");
    }
}
