//! Tests of the `statistics` query with `channels`.

use giganto_client::{
    RawEventKind,
    ingest::statistics::{ChannelCount, ChannelStatistics, Statistics},
};
use serde_json::{Value, json};

use crate::{
    datetime::DateTime,
    graphql::tests::TestSchema,
    storage::{Database, StorageKey},
};

const BASE: i64 = 1_709_528_767_000_000_000;
const SEC: i64 = 1_000_000_000;
const SEVEN_DAYS: i64 = 7 * 24 * 60 * 60 * SEC;
const PERIOD: u16 = 600;
const RANGE_ERROR: &str =
    "with channels, time needs both start and end, and they may be at most 7 days apart";

/// Kind, records, packets and bytes.
type Count = (RawEventKind, u64, u64, u64);

fn channel(input_port: &str, channel_vlan: Option<u16>, counts: &[Count]) -> ChannelStatistics {
    ChannelStatistics {
        input_port: input_port.to_string(),
        channel_vlan,
        counts: counts
            .iter()
            .map(|&(kind, events, packets, bytes)| ChannelCount {
                kind,
                events,
                packets,
                bytes,
            })
            .collect(),
    }
}

/// Stores a record at `BASE + offset`.
fn store(
    db: &Database,
    sensor: &str,
    core: u32,
    offset: i64,
    stats: &[(RawEventKind, u64, u64)],
    channels: Vec<ChannelStatistics>,
) {
    let key = StorageKey::builder()
        .start_key(sensor)
        .mid_key(Some(core.to_be_bytes().to_vec()))
        .end_key(BASE + offset)
        .build()
        .key();
    let record = Statistics {
        core,
        period: PERIOD,
        stats: stats.to_vec(),
        channels,
    };
    db.statistics_store()
        .unwrap()
        .append(&key, &bincode::serialize(&record).unwrap())
        .unwrap();
}

/// Stores a record whose `stats` has totals that no channel has.
fn store_divided(
    db: &Database,
    sensor: &str,
    core: u32,
    offset: i64,
    channels: Vec<ChannelStatistics>,
) {
    let stats = [
        (RawEventKind::Statistics, 999_999, 999_999),
        (RawEventKind::Conn, 999_999, 999_999),
    ];
    store(db, sensor, core, offset, &stats, channels);
}

/// Returns the `time` argument from `BASE + start` to `BASE + end`.
fn time(start: i64, end: i64) -> String {
    let [start, end] =
        [start, end].map(|offset| DateTime::from_timestamp_nanos(BASE + offset).to_string());
    format!(r#", time: {{ start: "{start}", end: "{end}" }}"#)
}

fn query(sensors: &[&str], arguments: &str) -> String {
    format!(
        "{{ statistics(sensors: {sensors:?}{arguments}) {{
            sensor stats {{ timestamp undivided detail {{ protocol bps pps eps count size }} }}
        }} }}"
    )
}

/// Returns the results in the order of their sensors, with the details in the
/// order of their protocols.
async fn ask(schema: &TestSchema, sensors: &[&str], arguments: &str) -> Value {
    let response = schema.execute(&query(sensors, arguments)).await;
    assert!(response.errors.is_empty(), "{arguments}: {response:?}");
    let mut results = response.data.into_json().unwrap()["statistics"].take();
    let sensors = results.as_array_mut().unwrap();
    sensors.sort_by_key(|result| result["sensor"].to_string());
    for result in sensors {
        for info in result["stats"].as_array_mut().unwrap() {
            info["detail"]
                .as_array_mut()
                .unwrap()
                .sort_by_key(|detail| detail["protocol"].to_string());
        }
    }
    results
}

async fn ask_error(schema: &TestSchema, sensors: &[&str], arguments: &str) -> String {
    let response = schema.execute(&query(sensors, arguments)).await;
    assert_eq!(response.errors.len(), 1, "{arguments}: {response:?}");
    response.errors[0].message.clone()
}

fn info(offset: i64, undivided: bool, detail: &[Value]) -> Value {
    json!({"timestamp": (BASE + offset).to_string(), "undivided": undivided, "detail": detail})
}

/// Returns the expected values of `protocol`.
fn detail(protocol: &str, [bps, pps, eps]: [f64; 3], count: u64, size: u64) -> Value {
    json!({
        "protocol": protocol, "bps": bps, "pps": pps, "eps": eps,
        "count": count.to_string(), "size": size.to_string(),
    })
}

/// Returns the values of `Statistics` for `packets` of 100 bytes each.
fn received(packets: u32) -> Value {
    let packets_per_second = f64::from(packets) / f64::from(PERIOD);
    detail(
        "Statistics",
        [packets_per_second * 800.0, packets_per_second, 0.0],
        packets.into(),
        u64::from(packets) * 100,
    )
}

/// Returns the count that `received` describes.
fn packets(packets: u64) -> Count {
    (RawEventKind::Statistics, 0, packets, packets * 100)
}

#[tokio::test]
async fn values_are_those_of_the_listed_channels_over_all_cores() {
    use RawEventKind::{Arp, Conn, Http, Statistics};

    let schema = TestSchema::new();
    let vlan_1 = [
        (Statistics, 0, 6_000, 600_000),
        (Conn, 60, 1_200, 90_000),
        (Arp, 7, 8, 420),
    ];
    let vlan_2 = [(Statistics, 0, 600, 60_000), (Http, 30, 300, 6_000)];
    for core in [0, 47] {
        let channels = vec![
            channel("eth0", Some(1), &vlan_1),
            channel("eth0", Some(2), &vlan_2),
            channel("eth1", Some(1), &[(Conn, 5, 5, 5), packets(5)]),
        ];
        store_divided(&schema.db, "src1", core, 0, channels);
    }
    // Another time of one core is not added.
    store_divided(
        &schema.db,
        "src1",
        47,
        SEC,
        vec![channel("eth0", Some(1), &[packets(600)])],
    );

    let arp = detail("Arp", [11.2, 0.03, 0.02], 14, 840);
    let conn = detail("Conn", [2_400.0, 4.0, 0.2], 120, 180_000);
    let http = detail("Http", [160.0, 1.0, 0.1], 60, 12_000);
    let one = [
        arp.clone(),
        conn.clone(),
        detail("Statistics", [16_000.0, 20.0, 0.0], 12_000, 1_200_000),
    ];
    let both = [
        arp,
        conn.clone(),
        http,
        detail("Statistics", [17_600.0, 22.0, 0.0], 13_200, 1_320_000),
    ];
    let first = r#"{ sensor: "src1", inputPort: "eth0", channelVlan: 1 }"#;
    let second = r#"{ sensor: "src1", inputPort: "eth0", channelVlan: 2 }"#;
    for (channels, protocols, expected) in [
        (first.to_string(), "", &one[..]),
        (format!("{first}, {second}"), "", &both[..]),
        // A repeated channel counts once.
        (format!("{first}, {second}, {first}"), "", &both[..]),
        (first.to_string(), r#", protocols: ["conn"]"#, &[conn][..]),
        (second.to_string(), r#", protocols: ["conn"]"#, &[]),
    ] {
        let arguments = format!("{}{protocols}, channels: [{channels}]", time(0, SEC));
        assert_eq!(
            ask(&schema, &["src1"], &arguments).await,
            json!([{"sensor": "src1", "stats": [info(0, false, expected)]}]),
            "{arguments}"
        );
    }

    // Without `time`, only the latest time is returned, even for a channel
    // that had traffic only before.
    for (channels, expected) in [(first, vec![received(600)]), (second, vec![])] {
        assert_eq!(
            ask(&schema, &["src1"], &format!(", channels: [{channels}]")).await,
            json!([{"sensor": "src1", "stats": [info(SEC, false, &expected)]}]),
        );
    }
}

#[tokio::test]
async fn a_channel_matches_by_sensor_port_and_vlan() {
    let schema = TestSchema::new();
    for (sensor, factor) in [("src 1", 1), ("src1", 10_000)] {
        let channels = [
            ("eth0", None, 600),
            ("eth0", Some(0), 1_200),
            ("eth0", Some(100), 1_800),
            ("eth0", Some(4095), 2_400),
            ("eth1", Some(100), 3_000),
        ]
        .map(|(port, vlan, count)| channel(port, vlan, &[packets(count * factor)]));
        store_divided(&schema.db, sensor, 0, 0, channels.to_vec());
    }

    let result = |sensor, count: Option<u32>| {
        let stats: Vec<_> = count
            .map(|count| info(0, false, &[received(count)]))
            .into_iter()
            .collect();
        json!({"sensor": sensor, "stats": stats})
    };
    for (channels, first, second) in [
        (r#"{ sensor: "src 1", inputPort: "eth0" }"#, Some(600), None),
        (
            r#"{ sensor: "src 1", inputPort: "eth0", channelVlan: null }"#,
            Some(600),
            None,
        ),
        (
            r#"{ sensor: "src 1", inputPort: "eth0", channelVlan: 0 }"#,
            Some(1_200),
            None,
        ),
        (
            r#"{ sensor: "src 1", inputPort: "eth0", channelVlan: 100 }"#,
            Some(1_800),
            None,
        ),
        (
            r#"{ sensor: "src 1", inputPort: "eth0", channelVlan: 4095 }"#,
            Some(2_400),
            None,
        ),
        (
            r#"{ sensor: "src 1", inputPort: "eth1", channelVlan: 100 }"#,
            Some(3_000),
            None,
        ),
        (
            r#"{ sensor: "src 1", inputPort: "eth0", channelVlan: 100 },
               { sensor: "src1", inputPort: "eth0", channelVlan: 100 }"#,
            Some(1_800),
            Some(18_000_000),
        ),
        (
            r#"{ sensor: "src 1", inputPort: "eth0", channelVlan: 100 },
               { sensor: "src1", inputPort: "eth0" }"#,
            Some(1_800),
            Some(6_000_000),
        ),
        // A sensor that is not asked for has no effect.
        (
            r#"{ sensor: "src1", inputPort: "eth0" },
               { sensor: "ingest src 1", inputPort: "eth0" }"#,
            None,
            Some(6_000_000),
        ),
        ("", None, None),
    ] {
        for time in [String::new(), time(0, SEC)] {
            let arguments = format!("{time}, channels: [{channels}]");
            assert_eq!(
                ask(&schema, &["src 1", "src1"], &arguments).await,
                json!([result("src 1", first), result("src1", second)]),
                "{arguments}"
            );
        }
    }
}

#[tokio::test]
async fn times_without_traffic_and_undivided_records_are_told_apart() {
    use RawEventKind::{Conn, Statistics};

    let schema = TestSchema::new();
    let db = &schema.db;
    let listed = || vec![channel("eth0", None, &[packets(600)])];
    let traffic = [(Statistics, 10, 1_000)];
    // The listed channel is missing, has no counts, or has only zeros.
    store_divided(db, "src1", 0, 0, vec![channel("eth1", None, &[packets(1)])]);
    store_divided(db, "src1", 0, SEC, vec![channel("eth0", None, &[])]);
    let zeros = [packets(0), (Conn, 0, 0, 0)];
    store_divided(db, "src1", 0, 2 * SEC, vec![channel("eth0", None, &zeros)]);
    // Empty `channels`, without traffic.
    store(db, "src1", 0, 3 * SEC, &[], vec![]);
    let idle = [(Statistics, 0, 0), (Conn, 0, 0)];
    store(db, "src1", 0, 4 * SEC, &idle, vec![]);
    // Empty `channels`, with a count or a size only.
    store(db, "src1", 0, 5 * SEC, &[(Conn, 1, 0)], vec![]);
    store(db, "src1", 0, 6 * SEC, &[(Conn, 0, 1)], vec![]);
    // Beside a divided record of the same time.
    store(db, "src1", 0, 7 * SEC, &traffic, vec![]);
    store_divided(db, "src1", 1, 7 * SEC, listed());
    store_divided(db, "src1", 0, 8 * SEC, listed());
    store(db, "src1", 1, 8 * SEC, &traffic, vec![]);
    store(db, "src1", 0, 9 * SEC, &idle, vec![]);
    store_divided(db, "src1", 1, 9 * SEC, listed());

    let channels = r#", channels: [{ sensor: "src1", inputPort: "eth0" }]"#;
    let undivided = [5, 6, 7, 8];
    for (protocols, detail) in [
        ("", vec![received(600)]),
        (r#", protocols: ["statistics"]"#, vec![received(600)]),
        (r#", protocols: ["dns"]"#, vec![]),
        (", protocols: []", vec![]),
    ] {
        let expected: Vec<_> = (0..10)
            .rev()
            .map(|second| {
                let detail = if second >= 7 { &detail[..] } else { &[] };
                info(second * SEC, undivided.contains(&second), detail)
            })
            .collect();
        let arguments = format!("{}{protocols}{channels}", time(0, 10 * SEC));
        assert_eq!(
            ask(&schema, &["src1"], &arguments).await,
            json!([{"sensor": "src1", "stats": expected}]),
            "{protocols}"
        );
    }

    // Without `channels`, nothing is marked.
    for arguments in [
        time(0, 10 * SEC),
        format!("{}, channels: null", time(0, 10 * SEC)),
    ] {
        let results = ask(&schema, &["src1"], &arguments).await;
        let stats = results[0]["stats"].as_array().unwrap();
        assert_eq!(stats.len(), 10);
        assert!(stats.iter().all(|info| info["undivided"] == false));
    }
}

/// Without `time`, the latest record decides, also when it is not divided.
#[tokio::test]
async fn the_latest_time_can_be_undivided() {
    let schema = TestSchema::new();
    let listed = vec![channel("eth0", None, &[packets(600)])];
    store_divided(&schema.db, "src1", 0, 0, listed);
    let traffic = [(RawEventKind::Conn, 1, 1)];
    store(&schema.db, "src1", 1, SEC, &traffic, vec![]);
    let channels = r#", channels: [{ sensor: "src1", inputPort: "eth0" }]"#;
    assert_eq!(
        ask(&schema, &["src1"], channels).await,
        json!([{"sensor": "src1", "stats": [info(SEC, true, &[])]}])
    );
}

/// A sensor sends the period 0 when it does not fit, and no rate can be told.
#[tokio::test]
async fn a_period_of_zero_has_no_rates() {
    let schema = TestSchema::new();
    let key = StorageKey::builder()
        .start_key("src1")
        .mid_key(Some(0_u32.to_be_bytes().to_vec()))
        .end_key(BASE)
        .build()
        .key();
    let record = Statistics {
        core: 0,
        period: 0,
        stats: vec![],
        channels: vec![channel("eth0", None, &[packets(6)])],
    };
    let store = schema.db.statistics_store().unwrap();
    store
        .append(&key, &bincode::serialize(&record).unwrap())
        .unwrap();
    let channels = r#", channels: [{ sensor: "src1", inputPort: "eth0" }]"#;
    let detail = json!({
        "protocol": "Statistics", "bps": null, "pps": null, "eps": 0.0, "count": "6", "size": "600",
    });
    assert_eq!(
        ask(&schema, &["src1"], channels).await,
        json!([{"sensor": "src1", "stats": [info(0, false, &[detail])]}])
    );
}

/// Returns the `time` arguments that `channels` refuses.
fn refused_times() -> Vec<String> {
    let bound = DateTime::from_timestamp_nanos(BASE);
    vec![
        time(0, SEVEN_DAYS + 1),
        format!(r#", time: {{ start: "{bound}" }}"#),
        format!(r#", time: {{ end: "{bound}" }}"#),
        ", time: {}".to_string(),
    ]
}

#[tokio::test]
async fn the_time_range_is_limited_only_with_channels() {
    let schema = TestSchema::new();
    let listed = vec![channel("eth0", None, &[packets(600)])];
    store_divided(&schema.db, "src1", 0, 0, listed);
    let listed = r#"{ sensor: "src1", inputPort: "eth0" }"#;

    let accepted = format!("{}, channels: [{listed}]", time(0, SEVEN_DAYS));
    assert_eq!(
        ask(&schema, &["src1"], &accepted).await,
        json!([{"sensor": "src1", "stats": [info(0, false, &[received(600)])]}])
    );
    for time in refused_times() {
        for channels in [listed, ""] {
            let refused = format!("{time}, channels: [{channels}]");
            assert_eq!(ask_error(&schema, &["src1"], &refused).await, RANGE_ERROR);
        }
        ask(&schema, &["src1"], &time).await;
    }
    // The widest range that keys can have.
    let widest = r#", time: { start: "1677-09-21T00:12:43.145224192Z", end: "2262-04-11T23:47:16.854775807Z" }"#;
    let refused = format!("{widest}, channels: [{listed}]");
    assert_eq!(ask_error(&schema, &["src1"], &refused).await, RANGE_ERROR);
    ask(&schema, &["src1"], widest).await;
}

#[tokio::test]
async fn overflowing_sums_are_errors() {
    use RawEventKind::Conn;

    for (large, one, error) in [
        (
            (Conn, u64::MAX, 0, 0),
            (Conn, 1, 0, 0),
            "statistics record count overflow for Conn",
        ),
        (
            (Conn, 0, u64::MAX, 0),
            (Conn, 0, 1, 0),
            "statistics packet count overflow for Conn",
        ),
        (
            (Conn, 0, 0, u64::MAX),
            (Conn, 0, 0, 1),
            "statistics size overflow for Conn",
        ),
    ] {
        let schema = TestSchema::new();
        store_divided(
            &schema.db,
            "src1",
            0,
            0,
            vec![channel("eth0", None, &[large])],
        );
        store_divided(
            &schema.db,
            "src1",
            1,
            0,
            vec![channel("eth1", None, &[one])],
        );
        let both = r#", channels: [{ sensor: "src1", inputPort: "eth0" }, { sensor: "src1", inputPort: "eth1" }]"#;
        assert_eq!(ask_error(&schema, &["src1"], both).await, error);
        // The channel that would overflow the sum is not listed.
        let single = r#", channels: [{ sensor: "src1", inputPort: "eth0" }]"#;
        ask(&schema, &["src1"], single).await;
    }
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn a_cluster_applies_the_channels_on_every_node() {
    use crate::graphql::network::tests::filter::Peer;

    let records = |db: &Database, sensor: &str| {
        let channels = vec![
            channel("eth0", None, &[packets(600)]),
            channel("eth0", Some(100), &[packets(1_200)]),
        ];
        store_divided(db, sensor, 0, 0, channels);
        let traffic = [(RawEventKind::Conn, 1, 1)];
        store(db, sensor, 1, 0, &traffic, vec![]);
        store_divided(db, sensor, 0, SEC, vec![channel("eth1", None, &[])]);
    };
    let peer = Peer::new(records).await;
    let relay = &peer.relay;
    records(&relay.db, "src 1");

    let expected = |packets| json!([info(SEC, false, &[]), info(0, true, &[received(packets)]),]);
    let untagged = r#"{ sensor: "src 1", inputPort: "eth0" }"#;
    let tagged = r#"{ sensor: "src 2", inputPort: "eth0", channelVlan: 100 }"#;
    let range = time(0, SEVEN_DAYS);

    let arguments = format!("{range}, channels: [{tagged}]");
    let on_peer = json!([{"sensor": "src 2", "stats": expected(1_200)}]);
    assert_eq!(ask(relay, &["src 2"], &arguments).await, on_peer);
    assert_eq!(ask(&peer.local, &["src 2"], &arguments).await, on_peer);

    // Each sensor has one result, although the peer answers for both.
    let both = ["src 1", "src 2"];
    let arguments = format!("{range}, channels: [{untagged}, {tagged}]");
    assert_eq!(
        ask(relay, &both, &arguments).await,
        json!([
            {"sensor": "src 1", "stats": expected(600)},
            {"sensor": "src 2", "stats": expected(1_200)},
        ])
    );
    let arguments = format!("{range}, channels: [{tagged}]");
    assert_eq!(
        ask(relay, &both, &arguments).await,
        json!([
            {"sensor": "src 1", "stats": []},
            {"sensor": "src 2", "stats": expected(1_200)},
        ])
    );
    assert_eq!(
        ask(relay, &both, ", channels: []").await,
        json!([{"sensor": "src 1", "stats": []}, {"sensor": "src 2", "stats": []}])
    );
    // Only the latest time of each sensor.
    let arguments = format!(", channels: [{untagged}, {tagged}]");
    assert_eq!(
        ask(relay, &both, &arguments).await,
        json!([
            {"sensor": "src 1", "stats": [info(SEC, false, &[])]},
            {"sensor": "src 2", "stats": [info(SEC, false, &[])]},
        ])
    );

    for time in refused_times() {
        for sensors in [&both[..], &both[1..]] {
            let refused = format!("{time}, channels: [{untagged}, {tagged}]");
            assert_eq!(ask_error(relay, sensors, &refused).await, RANGE_ERROR);
        }
    }
}

/// With several peers, a peer that is not in charge of a sensor may answer
/// after the one that is.
#[cfg(feature = "cluster")]
#[test]
fn a_sensor_keeps_the_results_of_the_nodes_in_charge() {
    use super::{StatisticsInfo, StatisticsRawEvent, drop_answers_of_uninvolved_nodes};

    let result = |sensor: &str, times: &[i64]| StatisticsRawEvent {
        sensor: sensor.to_string(),
        stats: times
            .iter()
            .map(|&time| StatisticsInfo {
                timestamp: time.into(),
                detail: Vec::new(),
                undivided: false,
            })
            .collect(),
    };
    let kept: Vec<_> = drop_answers_of_uninvolved_nodes(vec![
        result("a", &[1]),
        result("b", &[]),
        result("c", &[]),
        result("a", &[]),
        result("b", &[2]),
        result("c", &[]),
    ])
    .into_iter()
    .map(|result| (result.sensor, result.stats.len()))
    .collect();
    assert_eq!(
        kept,
        [("a", 1), ("c", 0), ("b", 1)].map(|(sensor, len)| (sensor.to_string(), len))
    );
}
