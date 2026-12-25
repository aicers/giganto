use giganto_client::ingest::log::{Amsi, Etw, LogField, LogValue};
use serde::Serialize;
use serde_json::{Value, json};

use super::{EndpointAmsiFilter, EndpointEtwFilter};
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
const AMSI_QUERY: &str = "endpointAmsiRawEvents";
const ETW_QUERY: &str = "endpointEtwRawEvents";
const AMSI_FIELDS: &str = "time appName appFamily contentName session processId processStartTime processImage userSid contentState contentText contentBytes originalSize truncated contentSha256 storedSha256 suppressedCount providerDropped";
const ETW_FIELDS: &str = "time provider providerGuid eventId version level opcode task keywords processId threadId processStartTime processImage properties { name text bytes }";

pub(crate) fn amsi_records() -> [Amsi; 4] {
    let text = Amsi {
        app_name: "PowerShell".into(),
        app_family: "powershell".into(),
        content_name: Some("script.ps1".into()),
        session: Some(u64::MAX),
        process_id: Some(u32::MAX),
        process_start_time: Some(1_700_000_000_000_000_001),
        process_image: Some("C:\\Windows\\powershell.exe".into()),
        user_sid: Some("S-1-5-18".into()),
        content_state: "full".into(),
        content_text: Some("Write-Host 'private body'".into()),
        content_bytes: None,
        original_size: u64::MAX,
        truncated: true,
        content_sha256: "aBcDeF".into(),
        stored_sha256: Some("stored hash".into()),
        suppressed_count: Some(u64::MAX),
        provider_dropped: u64::MAX,
        endpoint: full_header(),
    };
    let bytes = Amsi {
        content_text: None,
        content_bytes: Some(vec![0, 15, 171, 255]),
        ..text.clone()
    };
    let suppressed = Amsi {
        app_name: "Excel".into(),
        app_family: "office".into(),
        content_name: None,
        session: None,
        process_id: None,
        process_start_time: None,
        process_image: None,
        user_sid: None,
        content_state: "suppressed".into(),
        content_text: None,
        content_bytes: None,
        original_size: 0,
        truncated: false,
        content_sha256: "other hash".into(),
        stored_sha256: None,
        suppressed_count: None,
        provider_dropped: 0,
        endpoint: full_header(),
    };
    let unknown = Amsi {
        app_family: "future family".into(),
        content_state: "future state".into(),
        ..suppressed.clone()
    };
    [text, bytes, suppressed, unknown]
}

pub(crate) fn etw_records() -> [Etw; 4] {
    let full = Etw {
        provider: "Microsoft-Windows-DotNETRuntime".into(),
        provider_guid: "E13C0D23-CCBC-4E12-931B-D9CC2EEE27E4".parse().unwrap(),
        event_id: u16::MAX,
        version: u8::MAX,
        level: 4,
        opcode: 2,
        task: u16::MAX,
        keywords: u64::MAX,
        process_id: u32::MAX,
        thread_id: u32::MAX,
        process_start_time: None,
        process_image: None,
        properties: vec![
            LogField {
                name: "Text".into(),
                value: LogValue::Text("event text".into()),
            },
            LogField {
                name: "Binary".into(),
                value: LogValue::Bytes(vec![0, 15, 171, 255]),
            },
        ],
        endpoint: full_header(),
    };
    let empty = Etw {
        event_id: 0,
        process_start_time: Some(1_700_000_000_000_000_001),
        process_image: Some("C:\\process.exe".into()),
        properties: vec![],
        ..full.clone()
    };
    let other = Etw {
        provider: "other".into(),
        ..full.clone()
    };
    [
        full.clone(),
        empty.clone(),
        other,
        Etw {
            provider: "other".into(),
            ..empty
        },
    ]
}

pub(crate) fn put<T: Serialize>(store: &RawEventStore<'_, T>, sensor: &str, at: i64, record: &T) {
    let key = StorageKey::builder().start_key(sensor).end_key(at).build();
    store
        .append(&key.key(), &bincode::serialize(record).unwrap())
        .unwrap();
}

fn time(at: i64) -> String {
    DateTime::from_timestamp_nanos(at).to_rfc3339()
}

#[test]
fn content_filters_round_trip_and_reject_other_record_types() {
    use async_graphql::{InputType, Pos};

    use crate::graphql::{RawEventFilter, endpoint_header::fixtures::journald};

    for (amsi_value, etw_value) in [
        (
            async_graphql::value!({ "sensor": SENSOR, "time": null, "appFamily": null, "contentSha256": null, "contentState": null }),
            async_graphql::value!({ "sensor": SENSOR, "time": null, "provider": null, "eventId": null }),
        ),
        (
            async_graphql::value!({
                "sensor": SENSOR,
                "time": { "start": time(BASE), "end": time(BASE + 3) },
                "appFamily": "powershell", "contentSha256": "ABCDEF", "contentState": "full",
            }),
            async_graphql::value!({
                "sensor": SENSOR,
                "time": { "start": time(BASE), "end": time(BASE + 3) },
                "provider": "Microsoft-Windows-DotNETRuntime", "eventId": 65535,
            }),
        ),
    ] {
        let amsi_filter = EndpointAmsiFilter::parse(Some(amsi_value.clone()))
            .map_err(|error| error.into_server_error(Pos::default()))
            .unwrap();
        assert_eq!(amsi_filter.to_value(), amsi_value);
        assert!(amsi_filter.check_record(&[], &amsi_records()[0]));
        assert!(!amsi_filter.check_record(&[], &etw_records()[0]));
        assert!(!amsi_filter.check_record(&[], &journald()));

        let etw_filter = EndpointEtwFilter::parse(Some(etw_value.clone()))
            .map_err(|error| error.into_server_error(Pos::default()))
            .unwrap();
        assert_eq!(etw_filter.to_value(), etw_value);
        assert!(etw_filter.check_record(&[], &etw_records()[0]));
        assert!(!etw_filter.check_record(&[], &amsi_records()[0]));
        assert!(!etw_filter.check_record(&[], &journald()));
    }
}

async fn query(schema: &TestSchema, name: &str, filter: &str, page: &str) -> Value {
    let fields = if name == AMSI_QUERY {
        AMSI_FIELDS
    } else {
        ETW_FIELDS
    };
    let request = format!(
        "{{ {name}(filter: {{ sensor: \"{SENSOR}\", {filter} }}, {page}) {{ pageInfo {{ hasNextPage hasPreviousPage }} edges {{ cursor node {{ {fields} {HEADER_SELECTION} }} }} }} }}"
    );
    let response = schema.execute(&request).await;
    assert!(
        response.errors.is_empty(),
        "{request}: {:?}",
        response.errors
    );
    response.data.into_json().unwrap()[name].clone()
}

fn nodes(result: &Value) -> Vec<Value> {
    result["edges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|edge| edge["node"].clone())
        .collect()
}

#[tokio::test]
async fn amsi_query_preserves_all_fields_bodies_nulls_and_unknown_values() {
    let schema = TestSchema::new();
    let store = schema.db.endpoint_amsi_store().unwrap();
    for (offset, record) in (0..).zip(amsi_records()) {
        put(&store, SENSOR, BASE + offset, &record);
    }
    let full = json!({
        "time": time(BASE), "appName": "PowerShell", "appFamily": "powershell",
        "contentName": "script.ps1", "session": u64::MAX.to_string(), "processId": u32::MAX.to_string(),
        "processStartTime": time(1_700_000_000_000_000_001), "processImage": "C:\\Windows\\powershell.exe",
        "userSid": "S-1-5-18", "contentState": "full", "contentText": "Write-Host 'private body'",
        "contentBytes": null, "originalSize": u64::MAX.to_string(), "truncated": true,
        "contentSha256": "aBcDeF", "storedSha256": "stored hash", "suppressedCount": u64::MAX.to_string(),
        "providerDropped": u64::MAX.to_string(), "endpoint": full_header_graphql(),
    });
    let mut bytes = full.clone();
    bytes["time"] = json!(time(BASE + 1));
    bytes["contentText"] = Value::Null;
    bytes["contentBytes"] = json!("000fabff");
    let suppressed = json!({
        "time": time(BASE + 2), "appName": "Excel", "appFamily": "office", "contentName": null,
        "session": null, "processId": null, "processStartTime": null, "processImage": null, "userSid": null,
        "contentState": "suppressed", "contentText": null, "contentBytes": null, "originalSize": "0",
        "truncated": false, "contentSha256": "other hash", "storedSha256": null, "suppressedCount": null,
        "providerDropped": "0", "endpoint": full_header_graphql(),
    });
    let mut unknown = suppressed.clone();
    unknown["time"] = json!(time(BASE + 3));
    unknown["appFamily"] = json!("future family");
    unknown["contentState"] = json!("future state");
    assert_eq!(
        nodes(&query(&schema, AMSI_QUERY, "", "first: 10").await),
        [full, bytes, suppressed, unknown]
    );
}

#[tokio::test]
async fn etw_query_preserves_all_fields_ordered_properties_and_empty_properties() {
    let schema = TestSchema::new();
    let store = schema.db.endpoint_etw_store().unwrap();
    for (offset, record) in (0..).zip(etw_records()) {
        put(&store, SENSOR, BASE + offset, &record);
    }
    let full = json!({
        "time": time(BASE), "provider": "Microsoft-Windows-DotNETRuntime",
        "providerGuid": "e13c0d23-ccbc-4e12-931b-d9cc2eee27e4", "eventId": 65535, "version": 255,
        "level": 4, "opcode": 2, "task": 65535, "keywords": u64::MAX.to_string(),
        "processId": u32::MAX.to_string(), "threadId": u32::MAX.to_string(),
        "processStartTime": null, "processImage": null,
        "properties": [{ "name": "Text", "text": "event text", "bytes": null }, { "name": "Binary", "text": null, "bytes": "000fabff" }],
        "endpoint": full_header_graphql(),
    });
    let mut empty = full.clone();
    empty["time"] = json!(time(BASE + 1));
    empty["eventId"] = json!(0);
    empty["processStartTime"] = json!(time(1_700_000_000_000_000_001));
    empty["processImage"] = json!("C:\\process.exe");
    empty["properties"] = json!([]);
    let mut other_full = full.clone();
    other_full["time"] = json!(time(BASE + 2));
    other_full["provider"] = json!("other");
    let mut other_empty = empty.clone();
    other_empty["time"] = json!(time(BASE + 3));
    other_empty["provider"] = json!("other");
    assert_eq!(
        nodes(&query(&schema, ETW_QUERY, "", "first: 10").await),
        [full, empty, other_full, other_empty]
    );
}

async fn assert_filters_and_paging(
    schema: &TestSchema,
    name: &str,
    cases: &[(&str, usize)],
    filter: &str,
    offsets: &[i64],
) {
    assert_eq!(nodes(&query(schema, name, "", "first: 20").await).len(), 8);
    for &(filter, expected) in cases {
        assert_eq!(
            nodes(&query(schema, name, filter, "first: 20").await).len(),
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
        nodes(&query(schema, name, &range, "first: 20").await).len(),
        3
    );
    let mut forward = vec![];
    let mut page = "first: 1".to_string();
    loop {
        let result = query(schema, name, filter, &page).await;
        forward.extend(nodes(&result).into_iter().map(|node| node["time"].clone()));
        if result["pageInfo"]["hasNextPage"] == false {
            break;
        }
        page = format!("first: 1, after: {}", result["edges"][0]["cursor"]);
    }
    let expected: Vec<_> = offsets
        .iter()
        .map(|offset| json!(time(BASE + offset)))
        .collect();
    assert_eq!(forward, expected);
    let mut backward = vec![];
    page = "last: 1".into();
    loop {
        let result = query(schema, name, filter, &page).await;
        backward.extend(nodes(&result).into_iter().map(|node| node["time"].clone()));
        if result["pageInfo"]["hasPreviousPage"] == false {
            break;
        }
        page = format!("last: 1, before: {}", result["edges"][0]["cursor"]);
    }
    assert_eq!(backward.into_iter().rev().collect::<Vec<_>>(), expected);
}

#[tokio::test]
async fn amsi_filters_apply_before_forward_and_backward_paging() {
    let schema = TestSchema::new();
    let store = schema.db.endpoint_amsi_store().unwrap();
    for (offset, record) in (0..).zip(amsi_records().into_iter().cycle().take(8)) {
        put(&store, SENSOR, BASE + offset, &record);
    }
    put(&store, "other", BASE, &amsi_records()[0]);
    assert_filters_and_paging(
        &schema,
        AMSI_QUERY,
        &[
            (r#"appFamily: "powershell""#, 4),
            (r#"contentSha256: "ABCDEF""#, 4),
            (r#"contentSha256: "abcdef""#, 4),
            (r#"contentState: "full""#, 4),
            (
                r#"appFamily: "powershell", contentSha256: "ABCDEF", contentState: "full""#,
                4,
            ),
            (r#"appFamily: "PowerShell""#, 0),
            (r#"contentState: "FULL""#, 0),
            (r#"appFamily: "office", contentState: "full""#, 0),
        ],
        r#"appFamily: "powershell", contentState: "full""#,
        &[0, 1, 4, 5],
    )
    .await;
    // A single match in each group leaves nonmatching records between pages.
    assert_filters_and_paging(&schema, AMSI_QUERY, &[], r#"appFamily: "office""#, &[2, 6]).await;
    let filter = format!(
        "appFamily: \"powershell\", time: {{ start: \"{}\", end: \"{}\" }}",
        time(BASE + 1),
        time(BASE + 5)
    );
    assert_filters_and_paging(&schema, AMSI_QUERY, &[], &filter, &[1, 4]).await;
}

#[tokio::test]
async fn etw_filters_apply_before_forward_and_backward_paging() {
    let schema = TestSchema::new();
    let store = schema.db.endpoint_etw_store().unwrap();
    for (offset, record) in (0..).zip(etw_records().into_iter().cycle().take(8)) {
        put(&store, SENSOR, BASE + offset, &record);
    }
    put(&store, "other", BASE, &etw_records()[0]);
    assert_filters_and_paging(
        &schema,
        ETW_QUERY,
        &[
            (r#"provider: "Microsoft-Windows-DotNETRuntime""#, 4),
            ("eventId: 65535", 4),
            (
                r#"provider: "Microsoft-Windows-DotNETRuntime", eventId: 65535"#,
                2,
            ),
            ("eventId: 0", 4),
            ("eventId: -1", 0),
            ("eventId: 65536", 0),
            (r#"provider: "OTHER""#, 0),
        ],
        r#"provider: "Microsoft-Windows-DotNETRuntime", eventId: 65535"#,
        &[0, 4],
    )
    .await;
    let filter = format!(
        "provider: \"other\", eventId: 0, time: {{ start: \"{}\", end: \"{}\" }}",
        time(BASE + 4),
        time(BASE + 7)
    );
    assert_filters_and_paging(&schema, ETW_QUERY, &[], &filter, &[]).await;
}

#[tokio::test]
async fn amsi_and_etw_reject_invalid_pagination_and_time_bounds() {
    let schema = TestSchema::new();
    for populated in [false, true] {
        if populated {
            put(
                &schema.db.endpoint_amsi_store().unwrap(),
                SENSOR,
                BASE,
                &amsi_records()[0],
            );
            put(
                &schema.db.endpoint_etw_store().unwrap(),
                SENSOR,
                BASE,
                &etw_records()[0],
            );
        }
        for name in [AMSI_QUERY, ETW_QUERY] {
            for page in [
                "first: -1",
                "last: -1",
                "first: 1, last: 1",
                r#"after: "!", first: 1"#,
                r#"before: "!", last: 1"#,
                r#"after: "!", before: "!""#,
                r#"before: "!", first: 1"#,
                r#"after: "!", last: 1"#,
            ] {
                let request = format!(
                    "{{ {name}(filter: {{ sensor: \"{SENSOR}\" }}, {page}) {{ edges {{ node {{ time }} }} }} }}"
                );
                let response = schema.execute(&request).await;
                assert_eq!(response.errors.len(), 1, "{request}: {response:?}");
            }
            for bound in ["start", "end"] {
                for timestamp in [
                    "1677-09-21T00:12:43.145224191Z",
                    "2262-04-11T23:47:16.854775808Z",
                ] {
                    let request = format!(
                        "{{ {name}(filter: {{ sensor: \"{SENSOR}\", time: {{ {bound}: \"{timestamp}\" }} }}) {{ edges {{ node {{ time }} }} }} }}"
                    );
                    let response = schema.execute(&request).await;
                    assert_eq!(response.errors.len(), 1, "{request}: {response:?}");
                    assert!(
                        response.errors[0].message.contains("time filter"),
                        "{request}: {response:?}"
                    );
                }
            }
        }
    }
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn amsi_and_etw_relays_carry_every_field() {
    let peer = TestSchema::new();
    for (offset, record) in (0..).zip(amsi_records()) {
        put(
            &peer.db.endpoint_amsi_store().unwrap(),
            SENSOR,
            BASE + offset,
            &record,
        );
    }
    for (offset, record) in (0..).zip(etw_records()) {
        put(
            &peer.db.endpoint_etw_store().unwrap(),
            SENSOR,
            BASE + offset,
            &record,
        );
    }
    assert_relayed_from_peer(&peer, "endpoint_amsi_raw_events").await;
    assert_relayed_from_peer(&peer, "endpoint_etw_raw_events").await;
}

#[test]
fn amsi_and_etw_have_only_endpoint_log_metadata() {
    use crate::comm::ingest::implement::EventFilter;
    let amsi = amsi_records().into_iter().next().unwrap();
    let etw = etw_records().into_iter().next().unwrap();
    for (record, kind) in [
        (&amsi as &dyn EventFilter, "endpoint amsi"),
        (&etw as &dyn EventFilter, "endpoint etw"),
    ] {
        assert_eq!(record.data_type(), kind);
        assert_eq!(record.orig_addr(), None);
        assert_eq!(record.resp_addr(), None);
        assert_eq!(record.orig_port(), None);
        assert_eq!(record.resp_port(), None);
        assert_eq!(record.log_level(), None);
        assert_eq!(record.log_contents(), None);
        assert_eq!(record.agent_id(), None);
    }
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn amsi_and_etw_relays_forward_filters_and_cursor_pagination() {
    use async_graphql::{Request, Variables};

    const PEER_SENSOR: &str = "src 2";
    let peer = TestSchema::new_with_ingest_sensors(&[PEER_SENSOR]);
    for (offset, record) in (0..).zip(amsi_records()) {
        put(
            &peer.db.endpoint_amsi_store().unwrap(),
            PEER_SENSOR,
            BASE + offset,
            &record,
        );
    }
    for (offset, record) in (0..).zip(etw_records()) {
        put(
            &peer.db.endpoint_etw_store().unwrap(),
            PEER_SENSOR,
            BASE + offset,
            &record,
        );
    }
    let mut server = mockito::Server::new_async().await;
    let cluster = TestSchema::new_with_graphql_peer(server.socket_address().port());
    for (name, document, filters) in [
        (
            AMSI_QUERY,
            include_str!("../client/schema/endpoint_amsi_raw_events.graphql"),
            vec![
                json!({"appFamily": "powershell", "contentSha256": "ABCDEF", "contentState": "full"}),
                json!({"appFamily": "future family", "contentSha256": "OTHER HASH", "contentState": "future state"}),
            ],
        ),
        (
            ETW_QUERY,
            include_str!("../client/schema/endpoint_etw_raw_events.graphql"),
            vec![
                json!({"provider": "Microsoft-Windows-DotNETRuntime", "eventId": 65535}),
                json!({"provider": "other", "eventId": 0}),
            ],
        ),
    ] {
        for mut filter in filters {
            filter["sensor"] = json!(PEER_SENSOR);
            filter["time"] = json!({"start": time(BASE - 1), "end": time(BASE + 5)});
            for forward in [true, false] {
                let key = StorageKey::builder()
                    .start_key(PEER_SENSOR)
                    .end_key(if forward { BASE - 1 } else { BASE + 4 })
                    .build();
                let cursor = base64::Engine::encode(&crate::graphql::base64_engine, key.key());
                let mut variables = json!({"filter": filter, "after": null, "before": null, "first": null, "last": null});
                variables[if forward { "after" } else { "before" }] = json!(cursor);
                variables[if forward { "first" } else { "last" }] = json!(1);
                let request =
                    || Request::new(document).variables(Variables::from_json(variables.clone()));
                let expected = peer.schema.execute(request()).await;
                assert!(expected.errors.is_empty(), "{:?}", expected.errors);
                let expected = expected.data.into_json().unwrap();
                assert_eq!(expected[name]["edges"].as_array().unwrap().len(), 1);
                let mock = server
                    .mock("POST", "/graphql")
                    .match_body(mockito::Matcher::PartialJson(
                        json!({"variables": variables}),
                    ))
                    .with_status(200)
                    .with_body(json!({"data": expected}).to_string())
                    .create_async()
                    .await;
                let response = cluster.schema.execute(request()).await;
                assert!(response.errors.is_empty(), "{:?}", response.errors);
                assert_eq!(response.data.into_json().unwrap(), expected);
                mock.assert_async().await;
            }
        }
    }
}
