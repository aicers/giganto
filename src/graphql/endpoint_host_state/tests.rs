use giganto_client::ingest::host_state::{
    HostState, HostStateError, HostStateKind, HostStateValue,
};
use serde_json::{Value, json};

use super::EndpointHostStateFilter;
#[cfg(feature = "cluster")]
use crate::graphql::sysmon::tests::endpoint::assert_relayed_from_peer;
use crate::{
    datetime::DateTime,
    graphql::{
        endpoint_header::fixtures::{HEADER_SELECTION, full_header, full_header_graphql},
        tests::TestSchema,
    },
    storage::{RawEventStore, StorageKey},
};

const SENSOR: &str = "src 1";
const BASE: i64 = 1_700_000_100_000_000_000;
const QUERY: &str = "endpointHostStateRawEvents";
const SELECTION: &str =
    "time kind snapshot state part parts contentHash sameAs partial error { code message } rows";
pub(crate) const ROW: &str = r#"{"z":"row\ntext","a":-9223372036854775808,"bool":true,"list":["item",7,false],"fields":{"z":1,"a":2}}"#;

pub(crate) fn records() -> [HostState; 3] {
    let full = HostState {
        kind: 1300,
        snapshot: u64::MAX,
        state: HostStateKind::Full,
        part: 1,
        parts: 2,
        content_hash: Some("hash".to_string()),
        same_as: None,
        partial: true,
        error: None,
        rows: vec![
            vec![
                (
                    "z".to_string(),
                    HostStateValue::Text("row\ntext".to_string()),
                ),
                ("a".to_string(), HostStateValue::Int(i64::MIN)),
                ("bool".to_string(), HostStateValue::Bool(true)),
                (
                    "list".to_string(),
                    HostStateValue::List(vec![
                        HostStateValue::Text("item".to_string()),
                        HostStateValue::Int(7),
                        HostStateValue::Bool(false),
                    ]),
                ),
                (
                    "fields".to_string(),
                    HostStateValue::Fields(vec![
                        ("z".to_string(), HostStateValue::Int(1)),
                        ("a".to_string(), HostStateValue::Int(2)),
                    ]),
                ),
            ],
            Vec::new(),
        ],
        endpoint: full_header(),
    };
    let unchanged = HostState {
        kind: 1313,
        snapshot: 43,
        state: HostStateKind::Unchanged,
        part: 0,
        parts: 0,
        content_hash: None,
        same_as: Some(u64::MAX),
        partial: false,
        error: None,
        rows: Vec::new(),
        endpoint: full_header(),
    };
    let failed = HostState {
        snapshot: 44,
        state: HostStateKind::Failed,
        same_as: None,
        error: Some(HostStateError {
            code: "denied".to_string(),
            message: "access denied".to_string(),
        }),
        ..unchanged.clone()
    };
    [full, unchanged, failed]
}

fn put(store: &RawEventStore<'_, HostState>, sensor: &str, timestamp: i64, record: &HostState) {
    let key = StorageKey::builder()
        .start_key(sensor)
        .end_key(timestamp)
        .build();
    store
        .append(&key.key(), &bincode::serialize(record).unwrap())
        .unwrap();
}

async fn query(schema: &TestSchema, filter: &str, page: &str) -> Value {
    let request = format!(
        "{{ {QUERY}(filter: {{ sensor: \"{SENSOR}\", {filter} }}, {page}) {{ pageInfo {{ hasNextPage hasPreviousPage }} edges {{ cursor node {{ {SELECTION} {HEADER_SELECTION} }} }} }} }}"
    );
    let response = schema.execute(&request).await;
    assert!(
        response.errors.is_empty(),
        "{request}: {:?}",
        response.errors
    );
    response.data.into_json().unwrap()[QUERY].clone()
}

fn time(timestamp: i64) -> String {
    DateTime::from_timestamp_nanos(timestamp).to_rfc3339()
}

#[test]
fn host_state_filter_round_trips_and_rejects_other_record_types() {
    use async_graphql::{InputType, Pos};

    use crate::graphql::{RawEventFilter, endpoint_header::fixtures::journald};

    for value in [
        async_graphql::value!({ "sensor": SENSOR, "time": null, "kind": null, "state": null }),
        async_graphql::value!({
            "sensor": SENSOR,
            "time": { "start": time(BASE), "end": time(BASE + 3) },
            "kind": 1300,
            "state": "FULL",
        }),
    ] {
        let filter = EndpointHostStateFilter::parse(Some(value.clone()))
            .map_err(|error| error.into_server_error(Pos::default()))
            .unwrap();
        assert_eq!(filter.to_value(), value);
        let round_trip = EndpointHostStateFilter::parse(Some(filter.to_value()))
            .map_err(|error| error.into_server_error(Pos::default()))
            .unwrap();
        assert_eq!(round_trip.to_value(), value);
        assert!(!filter.check_record(&[], &journald()));
        assert!(filter.check_record(&[], &records()[0]));
    }
}

#[test]
fn host_state_filter_requires_an_object_with_a_sensor() {
    use async_graphql::InputType;

    for value in [
        None,
        Some(async_graphql::Value::Null),
        Some(async_graphql::value!(SENSOR)),
        Some(async_graphql::value!({})),
        Some(async_graphql::value!({ "sensor": null })),
    ] {
        assert!(EndpointHostStateFilter::parse(value).is_err());
    }
}

#[tokio::test]
async fn host_state_query_returns_all_states_and_ordered_row_json() {
    let schema = TestSchema::new();
    let store = schema.db.endpoint_host_state_store().unwrap();
    for (offset, record) in (0..).zip(records()) {
        put(&store, SENSOR, BASE + offset, &record);
    }
    let result = query(&schema, "", "first: 10").await;
    let nodes: Vec<_> = result["edges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|edge| edge["node"].clone())
        .collect();
    assert_eq!(
        nodes,
        vec![
            json!({"time": time(BASE), "kind": 1300, "snapshot": u64::MAX.to_string(), "state": "FULL", "part": 1, "parts": 2, "contentHash": "hash", "sameAs": null, "partial": true, "error": null, "rows": [ROW, "{}"], "endpoint": full_header_graphql()}),
            json!({"time": time(BASE+1), "kind": 1313, "snapshot": "43", "state": "UNCHANGED", "part": 0, "parts": 0, "contentHash": null, "sameAs": u64::MAX.to_string(), "partial": false, "error": null, "rows": [], "endpoint": full_header_graphql()}),
            json!({"time": time(BASE+2), "kind": 1313, "snapshot": "44", "state": "FAILED", "part": 0, "parts": 0, "contentHash": null, "sameAs": null, "partial": false, "error": {"code": "denied", "message": "access denied"}, "rows": [], "endpoint": full_header_graphql()}),
        ]
    );
    let row: Value = serde_json::from_str(nodes[0]["rows"][0].as_str().unwrap()).unwrap();
    assert_eq!(
        row,
        json!({"z": "row\ntext", "a": i64::MIN, "bool": true, "list": ["item", 7, false], "fields": {"z": 1, "a": 2}})
    );
}

#[tokio::test]
async fn host_state_filters_precede_forward_backward_and_cursor_paging() {
    let schema = TestSchema::new();
    let store = schema.db.endpoint_host_state_store().unwrap();
    // Alternating matching and non-matching records exercise page boundaries.
    for (offset, record) in (0..).zip(records().into_iter().cycle().take(6)) {
        put(&store, SENSOR, BASE + offset, &record);
    }
    put(&store, "other", BASE, &records()[0]);
    let all = query(&schema, "", "first: 10").await;
    assert_eq!(all["edges"].as_array().unwrap().len(), 6);
    for (filter, expected) in [
        ("kind: 1300", 2),
        ("state: UNCHANGED", 2),
        ("kind: 1313, state: FAILED", 2),
        ("kind: -1", 0),
        ("kind: 65536", 0),
        ("kind: 0", 0),
        ("kind: 65535", 0),
    ] {
        assert_eq!(
            query(&schema, filter, "first: 10").await["edges"]
                .as_array()
                .unwrap()
                .len(),
            expected,
            "{filter}"
        );
    }
    let range = format!(
        "time: {{ start: \"{}\", end: \"{}\" }}",
        time(BASE + 1),
        time(BASE + 4)
    );
    assert_eq!(
        query(&schema, &range, "first: 10").await["edges"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    let first = query(&schema, "kind: 1300", "first: 1").await;
    assert_eq!(first["edges"][0]["node"]["time"], time(BASE));
    assert_eq!(first["pageInfo"]["hasNextPage"], true);
    let after = format!("first: 1, after: {}", first["edges"][0]["cursor"]);
    let next = query(&schema, "kind: 1300", &after).await;
    assert_eq!(next["edges"][0]["node"]["time"], time(BASE + 3));
    assert_eq!(next["pageInfo"]["hasNextPage"], false);
    let last = query(&schema, "kind: 1300", "last: 1").await;
    assert_eq!(last["edges"][0]["node"]["time"], time(BASE + 3));
    assert_eq!(last["pageInfo"]["hasPreviousPage"], true);
    let before = format!("last: 1, before: {}", last["edges"][0]["cursor"]);
    let previous = query(&schema, "kind: 1300", &before).await;
    assert_eq!(previous["edges"][0]["node"]["time"], time(BASE));
    assert_eq!(previous["pageInfo"]["hasPreviousPage"], false);
}

#[tokio::test]
async fn host_state_kind_filter_matches_u16_boundaries_without_wrapping() {
    let schema = TestSchema::new();
    let store = schema.db.endpoint_host_state_store().unwrap();
    for (offset, kind) in (0..).zip([0, u16::MAX]) {
        let mut record = records().into_iter().next().unwrap();
        record.kind = kind;
        put(&store, SENSOR, BASE + offset, &record);
    }
    for kind in [0, i32::from(u16::MAX)] {
        let result = query(&schema, &format!("kind: {kind}"), "first: 10").await;
        assert_eq!(result["edges"].as_array().unwrap().len(), 1);
        assert_eq!(result["edges"][0]["node"]["kind"], kind);
    }
    for kind in [-1, 65536, i32::MIN, i32::MAX] {
        let result = query(&schema, &format!("kind: {kind}"), "first: 10").await;
        assert!(result["edges"].as_array().unwrap().is_empty(), "{kind}");
    }
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn host_state_relay_carries_every_field() {
    let peer = TestSchema::new();
    let store = peer.db.endpoint_host_state_store().unwrap();
    for (offset, record) in (0..).zip(records()) {
        put(&store, SENSOR, BASE + offset, &record);
    }
    assert_relayed_from_peer(&peer, "endpoint_host_state_raw_events").await;
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn host_state_relay_forwards_filters_and_pagination() {
    use async_graphql::{Request, Variables};

    const PEER_SENSOR: &str = "src 2";
    let peer = TestSchema::new_with_ingest_sensors(&[PEER_SENSOR]);
    let store = peer.db.endpoint_host_state_store().unwrap();
    for (offset, record) in (0..).zip(records()) {
        put(&store, PEER_SENSOR, BASE + offset, &record);
    }
    let document = include_str!("../client/schema/endpoint_host_state_raw_events.graphql");
    let mut server = mockito::Server::new_async().await;
    let cluster = TestSchema::new_with_graphql_peer(server.socket_address().port());

    for state in ["FULL", "UNCHANGED", "FAILED"] {
        let kind = if state == "FULL" { 1300 } else { 1313 };
        for forward in [true, false] {
            let mut variables = json!({
                "filter": {
                    "sensor": PEER_SENSOR,
                    "time": { "start": time(BASE - 1), "end": time(BASE + 4) },
                    "kind": kind,
                    "state": state,
                },
                "first": null, "last": null, "after": null, "before": null,
            });
            // Keep both cursors within the range and outside the stored records.
            let cursor = if forward { BASE - 1 } else { BASE + 3 };
            let key = StorageKey::builder()
                .start_key(PEER_SENSOR)
                .end_key(cursor)
                .build();
            let cursor = base64::Engine::encode(&super::super::base64_engine, key.key());
            variables[if forward { "after" } else { "before" }] = json!(cursor);
            variables[if forward { "first" } else { "last" }] = json!(1);
            let request =
                || Request::new(document).variables(Variables::from_json(variables.clone()));
            let expected = peer.schema.execute(request()).await;
            assert!(expected.errors.is_empty(), "{:?}", expected.errors);
            let expected = expected.data.into_json().unwrap();
            assert_eq!(expected[QUERY]["edges"].as_array().unwrap().len(), 1);
            let mock = server
                .mock("POST", "/graphql")
                .match_body(mockito::Matcher::PartialJson(
                    json!({ "variables": variables }),
                ))
                .with_status(200)
                .with_body(json!({ "data": expected }).to_string())
                .create_async()
                .await;

            let response = cluster.schema.execute(request()).await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            assert_eq!(response.data.into_json().unwrap(), expected);
            mock.assert_async().await;
        }
    }
}

#[test]
fn host_state_has_no_network_or_log_metadata() {
    use crate::comm::ingest::implement::EventFilter;
    let record = records().into_iter().next().unwrap();
    assert_eq!(record.data_type(), "endpoint host state");
    assert_eq!(record.orig_addr(), None);
    assert_eq!(record.resp_addr(), None);
    assert_eq!(record.orig_port(), None);
    assert_eq!(record.resp_port(), None);
    assert_eq!(record.log_level(), None);
    assert_eq!(record.log_contents(), None);
    assert_eq!(record.agent_id(), None);
}
