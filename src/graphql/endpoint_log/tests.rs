use giganto_client::ingest::log::WindowsEventLog;
use serde::Serialize;
use serde_json::{Value, json};

#[cfg(feature = "cluster")]
use crate::graphql::sysmon::tests::endpoint::assert_relayed_from_peer;
use crate::{
    datetime::DateTime,
    graphql::{
        endpoint_header::fixtures::{
            HEADER_SELECTION, auditd, empty_auditd, empty_journald, empty_windows_event_log,
            full_header_graphql, journald, sparse_header_graphql, windows_event_log,
        },
        tests::TestSchema,
    },
    storage::{RawEventStore, StorageKey},
};

/// A sensor this node ingests, which the queries read locally.
const SENSOR: &str = "src 1";
/// 2023-11-14T22:15:00Z.
const BASE: i64 = 1_700_000_100_000_000_000;

fn put<T: Serialize>(store: &RawEventStore<'_, T>, timestamp: i64, record: &T) {
    let mut key = SENSOR.as_bytes().to_vec();
    key.push(0);
    key.extend_from_slice(&timestamp.to_be_bytes());
    store
        .append(&key, &bincode::serialize(record).unwrap())
        .unwrap();
}

fn time(timestamp: i64) -> String {
    DateTime::from_timestamp_nanos(timestamp).to_rfc3339()
}

async fn nodes(schema: &TestSchema, query: &str, filter: &str, selection: &str) -> Vec<Value> {
    let request = format!(
        "{{ {query}(filter: {{ {filter} }}, first: 10) \
         {{ edges {{ node {{ {selection} {HEADER_SELECTION} }} }} }} }}"
    );
    let res = schema.execute(&request).await;
    assert!(res.errors.is_empty(), "{request}: {:?}", res.errors);
    let data = res.data.into_json().unwrap();
    data[query]["edges"]
        .as_array()
        .expect("edges is a list")
        .iter()
        .map(|edge| edge["node"].clone())
        .collect()
}

fn sensor_filter() -> String {
    format!("sensor: \"{SENSOR}\"")
}

#[tokio::test]
async fn windows_event_log_events_return_every_field() {
    let schema = TestSchema::new();
    let store = schema.db.endpoint_windows_event_log_store().unwrap();
    put(&store, BASE, &windows_event_log());
    put(&store, BASE + 1, &empty_windows_event_log());

    let selection = "time channel provider eventId version level task opcode keywords \
        recordId computer userSid eventData { name value } userDataXml";
    assert_eq!(
        nodes(
            &schema,
            "endpointWindowsEventLogEvents",
            &sensor_filter(),
            selection
        )
        .await,
        vec![
            json!({
                "time": time(BASE),
                "channel": "Security",
                "provider": "Microsoft-Windows-Security-Auditing",
                "eventId": 4624,
                "version": 2,
                "level": 4,
                "task": 12544,
                "opcode": 1,
                "keywords": "9232379236109516800",
                "recordId": "123456",
                "computer": "host-01",
                "userSid": "S-1-5-18",
                "eventData": [
                    {"name": "SubjectUserName", "value": "SYSTEM"},
                    {"name": null, "value": "unnamed"},
                ],
                "userDataXml": "<UserData/>",
                "endpoint": full_header_graphql(),
            }),
            json!({
                "time": time(BASE + 1),
                "channel": null,
                "provider": null,
                "eventId": null,
                "version": null,
                "level": null,
                "task": null,
                "opcode": null,
                "keywords": null,
                "recordId": null,
                "computer": null,
                "userSid": null,
                "eventData": null,
                "userDataXml": null,
                "endpoint": sparse_header_graphql(),
            }),
        ]
    );
}

#[tokio::test]
async fn journald_events_return_every_field() {
    let schema = TestSchema::new();
    let store = schema.db.endpoint_journald_store().unwrap();
    put(&store, BASE, &journald());
    put(&store, BASE + 1, &empty_journald());

    assert_eq!(
        nodes(
            &schema,
            "endpointJournaldEvents",
            &sensor_filter(),
            "time fields { name text bytes }"
        )
        .await,
        vec![
            json!({
                "time": time(BASE),
                "fields": [
                    {"name": "MESSAGE", "text": "Started session", "bytes": null},
                    {"name": "BINARY", "text": null, "bytes": "001fa0ff"},
                ],
                "endpoint": full_header_graphql(),
            }),
            json!({
                "time": time(BASE + 1),
                "fields": null,
                "endpoint": sparse_header_graphql(),
            }),
        ]
    );
}

#[tokio::test]
async fn auditd_events_return_every_field() {
    let schema = TestSchema::new();
    let store = schema.db.endpoint_auditd_store().unwrap();
    put(&store, BASE, &auditd());
    put(&store, BASE + 1, &empty_auditd());

    assert_eq!(
        nodes(
            &schema,
            "endpointAuditdEvents",
            &sensor_filter(),
            "time serial records { recordType fields { name text bytes } }"
        )
        .await,
        vec![
            json!({
                "time": time(BASE),
                "serial": "8731",
                "records": [
                    {
                        "recordType": "SYSCALL",
                        "fields": [{"name": "syscall", "text": "59", "bytes": null}],
                    },
                    {
                        "recordType": "EXECVE",
                        "fields": [
                            {"name": "argc", "text": "1", "bytes": null},
                            {"name": "a0", "text": null, "bytes": "6c73"},
                        ],
                    },
                    {"recordType": "EOE", "fields": []},
                ],
                "endpoint": full_header_graphql(),
            }),
            json!({
                "time": time(BASE + 1),
                "serial": null,
                "records": null,
                "endpoint": sparse_header_graphql(),
            }),
        ]
    );
}

#[tokio::test]
async fn endpoint_log_filter_selects_sensor_and_time() {
    let schema = TestSchema::new();
    let store = schema.db.endpoint_journald_store().unwrap();
    put(&store, BASE, &journald());
    put(&store, BASE + 1_000_000_000, &journald());

    let filter = format!(
        "sensor: \"{SENSOR}\", time: {{ start: \"{}\" }}",
        time(BASE + 1_000_000_000)
    );
    let selected = nodes(&schema, "endpointJournaldEvents", &filter, "time").await;
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0]["time"], json!(time(BASE + 1_000_000_000)));

    let other_sensor = nodes(
        &schema,
        "endpointJournaldEvents",
        "sensor: \"other\"",
        "time",
    )
    .await;
    assert_eq!(other_sensor, Vec::<Value>::new());
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn endpoint_log_results_relayed_from_a_peer_carry_every_field() {
    let peer = TestSchema::new();
    let windows = peer.db.endpoint_windows_event_log_store().unwrap();
    put(&windows, BASE, &windows_event_log());
    put(&windows, BASE + 1, &empty_windows_event_log());
    let journald_store = peer.db.endpoint_journald_store().unwrap();
    put(&journald_store, BASE, &journald());
    put(&journald_store, BASE + 1, &empty_journald());
    let auditd_store = peer.db.endpoint_auditd_store().unwrap();
    put(&auditd_store, BASE, &auditd());
    put(&auditd_store, BASE + 1, &empty_auditd());

    for file in [
        "endpoint_windows_event_log_events",
        "endpoint_journald_events",
        "endpoint_auditd_events",
    ] {
        assert_relayed_from_peer(&peer, file).await;
    }
}

const WINDOWS_QUERY: &str = "endpointWindowsEventLogEvents";
const WINDOWS_ONLY_ERROR: &str =
    "channel, provider and eventIds filter Windows event log records only";

/// Returns the four Windows event log records the filter tests cycle through:
/// a successful logon, a service state change, a failed logon and a record
/// without any optional column.
fn filter_records() -> [WindowsEventLog; 4] {
    let service = WindowsEventLog {
        channel: Some("System".to_string()),
        provider: Some("Service Control Manager".to_string()),
        event_id: Some(7036),
        ..windows_event_log()
    };
    let failed_logon = WindowsEventLog {
        event_id: Some(4625),
        ..windows_event_log()
    };
    [
        windows_event_log(),
        service,
        failed_logon,
        empty_windows_event_log(),
    ]
}

fn put_for_sensor<T: Serialize>(store: &RawEventStore<'_, T>, sensor: &str, at: i64, record: &T) {
    let key = StorageKey::builder().start_key(sensor).end_key(at).build();
    store
        .append(&key.key(), &bincode::serialize(record).unwrap())
        .unwrap();
}

/// Returns the `endpointWindowsEventLogEvents` connection, with cursors and
/// `pageInfo`, for `filter` and `page`.
async fn windows_page(schema: &TestSchema, filter: &str, page: &str) -> Value {
    let request = format!(
        "{{ {WINDOWS_QUERY}(filter: {{ sensor: \"{SENSOR}\", {filter} }}, {page}) \
         {{ pageInfo {{ hasNextPage hasPreviousPage }} \
         edges {{ cursor node {{ time channel provider eventId }} }} }} }}"
    );
    let res = schema.execute(&request).await;
    assert!(res.errors.is_empty(), "{request}: {:?}", res.errors);
    res.data.into_json().unwrap()[WINDOWS_QUERY].clone()
}

fn page_times(result: &Value) -> Vec<Value> {
    result["edges"]
        .as_array()
        .expect("edges is a list")
        .iter()
        .map(|edge| edge["node"]["time"].clone())
        .collect()
}

fn times(offsets: &[i64]) -> Vec<Value> {
    offsets
        .iter()
        .map(|offset| json!(time(BASE + offset)))
        .collect()
}

#[test]
fn endpoint_log_filter_matches_windows_event_log_fields() {
    use async_graphql::{InputType, Pos};

    use super::EndpointLogFilter;
    use crate::graphql::RawEventFilter;

    let parse = |value: async_graphql::Value| {
        EndpointLogFilter::parse(Some(value))
            .map_err(|error| error.into_server_error(Pos::default()))
            .unwrap()
    };
    let full = windows_event_log();
    let empty = empty_windows_event_log();

    for value in [
        async_graphql::value!({ "sensor": SENSOR }),
        async_graphql::value!({
            "sensor": SENSOR, "channel": null, "provider": null, "eventIds": null,
        }),
    ] {
        let filter = parse(value);
        assert!(filter.check_record(&[], &full));
        assert!(filter.check_record(&[], &empty));
        assert!(filter.check_record(&[], &journald()));
        assert!(filter.check_record(&[], &auditd()));
    }

    let filter = parse(async_graphql::value!({ "sensor": SENSOR, "eventIds": [4624] }));
    assert!(filter.check_record(&[], &full));
    assert!(!filter.check_record(&[], &empty));
    assert!(!filter.check_record(&[], &journald()));
    assert!(!filter.check_record(&[], &auditd()));

    for (ids, expected) in [
        (async_graphql::value!([4625, 4624]), true),
        (async_graphql::value!([4624, 4624]), true),
        (async_graphql::value!([4625]), false),
        (async_graphql::value!([]), false),
        (async_graphql::value!([-1]), false),
        (async_graphql::value!([65536]), false),
        (async_graphql::value!([70160]), false),
    ] {
        let filter = parse(async_graphql::value!({ "sensor": SENSOR, "eventIds": ids }));
        assert_eq!(filter.check_record(&[], &full), expected, "{ids}");
    }

    for (value, expected) in [
        (
            async_graphql::value!({ "sensor": SENSOR, "channel": "Security" }),
            true,
        ),
        (
            async_graphql::value!({ "sensor": SENSOR, "channel": "security" }),
            false,
        ),
        (
            async_graphql::value!({
                "sensor": SENSOR, "provider": "Microsoft-Windows-Security-Auditing",
            }),
            true,
        ),
        (
            async_graphql::value!({
                "sensor": SENSOR, "provider": "MICROSOFT-WINDOWS-SECURITY-AUDITING",
            }),
            false,
        ),
    ] {
        let filter = parse(value.clone());
        assert_eq!(filter.check_record(&[], &full), expected, "{value}");
        assert!(!filter.check_record(&[], &empty), "{value}");
        assert!(!filter.check_record(&[], &journald()), "{value}");
    }

    let matching = async_graphql::value!({
        "sensor": SENSOR,
        "channel": "Security",
        "provider": "Microsoft-Windows-Security-Auditing",
        "eventIds": [4624],
    });
    assert!(parse(matching.clone()).check_record(&[], &full));
    for (field, other) in [
        ("channel", async_graphql::value!("System")),
        ("provider", async_graphql::value!("Service Control Manager")),
        ("eventIds", async_graphql::value!([4625])),
    ] {
        let async_graphql::Value::Object(mut object) = matching.clone() else {
            unreachable!("the filter is an object");
        };
        object.insert(async_graphql::Name::new(field), other);
        assert!(
            !parse(async_graphql::Value::Object(object)).check_record(&[], &full),
            "{field}"
        );
    }
}

#[tokio::test]
async fn windows_event_log_filters_apply_before_forward_and_backward_paging() {
    let schema = TestSchema::new();
    let store = schema.db.endpoint_windows_event_log_store().unwrap();
    for (offset, record) in (0..).zip(filter_records().into_iter().cycle().take(8)) {
        put_for_sensor(&store, SENSOR, BASE + offset, &record);
    }
    put_for_sensor(&store, "other", BASE, &windows_event_log());

    for (filter, expected) in [
        ("", 8),
        ("eventIds: [4624]", 2),
        ("eventIds: [4624, 4625]", 4),
        ("eventIds: [1]", 0),
        ("eventIds: []", 0),
        ("eventIds: [-1]", 0),
        ("eventIds: [65536]", 0),
        ("eventIds: [70160]", 0),
        (r#"channel: "Security""#, 4),
        (r#"channel: "security""#, 0),
        (r#"channel: "System""#, 2),
        (r#"provider: "Service Control Manager""#, 2),
        (r#"channel: "Security", eventIds: [7036]"#, 0),
        (
            r#"channel: "Security", provider: "Microsoft-Windows-Security-Auditing", eventIds: [4624, 4625]"#,
            4,
        ),
    ] {
        assert_eq!(
            page_times(&windows_page(&schema, filter, "first: 20").await).len(),
            expected,
            "{filter}"
        );
    }

    // Records that do not match do not consume the page.
    let logons = "eventIds: [4624, 4625]";
    let first = windows_page(&schema, logons, "first: 2").await;
    assert_eq!(page_times(&first), times(&[0, 2]));
    assert_eq!(first["pageInfo"]["hasNextPage"], json!(true));
    let second = windows_page(
        &schema,
        logons,
        &format!("first: 2, after: {}", first["edges"][1]["cursor"]),
    )
    .await;
    assert_eq!(page_times(&second), times(&[4, 6]));
    assert_eq!(second["pageInfo"]["hasNextPage"], json!(false));
    let successful = windows_page(&schema, "eventIds: [4624]", "first: 3").await;
    assert_eq!(page_times(&successful), times(&[0, 4]));
    assert_eq!(successful["pageInfo"]["hasNextPage"], json!(false));

    let mut forward = vec![];
    let mut page = "first: 1".to_string();
    loop {
        let result = windows_page(&schema, logons, &page).await;
        forward.extend(page_times(&result));
        if result["pageInfo"]["hasNextPage"] == false {
            break;
        }
        page = format!("first: 1, after: {}", result["edges"][0]["cursor"]);
    }
    assert_eq!(forward, times(&[0, 2, 4, 6]));
    let mut backward = vec![];
    page = "last: 1".to_string();
    loop {
        let result = windows_page(&schema, logons, &page).await;
        backward.extend(page_times(&result));
        if result["pageInfo"]["hasPreviousPage"] == false {
            break;
        }
        page = format!("last: 1, before: {}", result["edges"][0]["cursor"]);
    }
    assert_eq!(backward, times(&[6, 4, 2, 0]));

    let ranged = format!(
        "eventIds: [4624], time: {{ start: \"{}\", end: \"{}\" }}",
        time(BASE + 1),
        time(BASE + 5)
    );
    assert_eq!(
        page_times(&windows_page(&schema, &ranged, "first: 20").await),
        times(&[4])
    );

    let none = windows_page(&schema, "eventIds: []", "first: 1").await;
    assert_eq!(page_times(&none), Vec::<Value>::new());
    assert_eq!(none["pageInfo"]["hasNextPage"], json!(false));
    assert_eq!(none["pageInfo"]["hasPreviousPage"], json!(false));
}

#[tokio::test]
async fn null_windows_event_log_fields_mean_no_filter() {
    let schema = TestSchema::new();
    let store = schema.db.endpoint_windows_event_log_store().unwrap();
    put(&store, BASE, &windows_event_log());
    put(&store, BASE + 1, &empty_windows_event_log());

    let selection = "time channel provider eventId";
    let omitted = nodes(&schema, WINDOWS_QUERY, &sensor_filter(), selection).await;
    assert_eq!(omitted.len(), 2);
    let nulls = format!(
        "{}, channel: null, provider: null, eventIds: null",
        sensor_filter()
    );
    assert_eq!(
        nodes(&schema, WINDOWS_QUERY, &nulls, selection).await,
        omitted
    );
}

#[tokio::test]
async fn journald_and_auditd_reject_windows_event_log_fields() {
    let schema = TestSchema::new();
    put(
        &schema.db.endpoint_journald_store().unwrap(),
        BASE,
        &journald(),
    );
    put(&schema.db.endpoint_auditd_store().unwrap(), BASE, &auditd());

    for query in ["endpointJournaldEvents", "endpointAuditdEvents"] {
        for field in [
            r#"channel: "Security""#,
            r#"provider: "x""#,
            "eventIds: [4624]",
            "eventIds: []",
        ] {
            let request = format!(
                "{{ {query}(filter: {{ {}, {field} }}, first: 10) \
                 {{ edges {{ node {{ time }} }} }} }}",
                sensor_filter()
            );
            let res = schema.execute(&request).await;
            assert_eq!(res.errors.len(), 1, "{request}: {:?}", res.errors);
            assert_eq!(res.errors[0].message, WINDOWS_ONLY_ERROR, "{request}");
            assert_eq!(res.data.into_json().unwrap(), Value::Null, "{request}");
        }

        let nulls = format!(
            "{}, channel: null, provider: null, eventIds: null",
            sensor_filter()
        );
        assert_eq!(
            nodes(&schema, query, &nulls, "time").await,
            vec![json!({"time": time(BASE), "endpoint": full_header_graphql()})],
            "{query}"
        );
    }
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn windows_event_log_relay_forwards_filter_and_cursor_pagination() {
    use async_graphql::{Request, Variables};

    const PEER_SENSOR: &str = "src 2";
    let peer = TestSchema::new_with_ingest_sensors(&[PEER_SENSOR]);
    let store = peer.db.endpoint_windows_event_log_store().unwrap();
    for (offset, record) in (0..).zip(filter_records()) {
        put_for_sensor(&store, PEER_SENSOR, BASE + offset, &record);
    }
    let mut server = mockito::Server::new_async().await;
    let cluster = TestSchema::new_with_graphql_peer(server.socket_address().port());
    let document = include_str!("../client/schema/endpoint_windows_event_log_events.graphql");
    for (mut filter, forward_offset, backward_offset) in [
        (
            json!({
                "channel": "Security",
                "provider": "Microsoft-Windows-Security-Auditing",
                "eventIds": [4624, 4625],
            }),
            0,
            2,
        ),
        (
            json!({
                "channel": "System",
                "provider": "Service Control Manager",
                "eventIds": [7036],
            }),
            1,
            1,
        ),
    ] {
        filter["sensor"] = json!(PEER_SENSOR);
        filter["time"] = json!({"start": time(BASE - 1), "end": time(BASE + 5)});
        for forward in [true, false] {
            let key = StorageKey::builder()
                .start_key(PEER_SENSOR)
                .end_key(if forward { BASE - 1 } else { BASE + 4 })
                .build();
            let cursor = base64::Engine::encode(&crate::graphql::base64_engine, key.key());
            let mut variables = json!({"filter": filter});
            variables[if forward { "after" } else { "before" }] = json!(cursor);
            variables[if forward { "first" } else { "last" }] = json!(1);
            let request =
                || Request::new(document).variables(Variables::from_json(variables.clone()));
            let expected = peer.schema.execute(request()).await;
            assert!(expected.errors.is_empty(), "{:?}", expected.errors);
            let expected = expected.data.into_json().unwrap();
            let offset = if forward {
                forward_offset
            } else {
                backward_offset
            };
            let edges = expected[WINDOWS_QUERY]["edges"].as_array().unwrap();
            assert_eq!(edges.len(), 1, "{variables}");
            assert_eq!(edges[0]["node"]["time"], json!(time(BASE + offset)));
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

#[cfg(feature = "cluster")]
#[test]
fn relayed_endpoint_log_requests_omit_unset_filter_fields() {
    use super::EndpointLogFilter;
    use crate::graphql::client::derives::{
        endpoint_auditd_events, endpoint_journald_events, endpoint_windows_event_log_events,
    };

    let sensor_only = || EndpointLogFilter {
        time: None,
        sensor: SENSOR.to_string(),
        channel: None,
        provider: None,
        event_ids: None,
    };
    let expected = json!({"filter": {"sensor": SENSOR}});

    macro_rules! assert_omits_unset_fields {
        ($($module:ident),*) => {
            $(
                let variables = $module::Variables {
                    filter: sensor_only().into(),
                    after: None,
                    before: None,
                    first: None,
                    last: None,
                };
                assert_eq!(
                    serde_json::to_value(&variables).unwrap(),
                    expected,
                    stringify!($module)
                );
            )*
        };
    }
    assert_omits_unset_fields!(
        endpoint_windows_event_log_events,
        endpoint_journald_events,
        endpoint_auditd_events
    );
}
