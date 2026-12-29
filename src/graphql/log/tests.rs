#[cfg(feature = "cluster")]
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use giganto_client::ingest::log::{Log, OpLog, OpLogLevel};

use super::{
    Engine, LogFilter, LogRawEvent, OpLogFilter, OpLogRawEvent, RawEventFilter, base64_engine,
};
use crate::comm::ingest::generation::SequenceGenerator;
use crate::datetime::DateTime;
use crate::graphql::load_connection;
use crate::{
    graphql::{TimeRange, tests::TestSchema},
    storage::RawEventStore,
};

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn legacy_keys_paginate_across_epoch_for_both_layouts() {
    let schema = TestSchema::new();
    let logs = schema.db.log_store().unwrap();
    let oplogs = schema.db.op_log_store().unwrap();
    let generator = OnceLock::new();
    for timestamp in [-1, 0, 1] {
        insert_log_raw_event(&logs, "src1", timestamp, "kind1", b"log");
        insert_oplog_raw_event(&oplogs, "giganto", "src1", timestamp, &generator);
    }
    let range = Some(TimeRange {
        start: Some(DateTime::from_timestamp_nanos(-2)),
        end: Some(DateTime::from_timestamp_nanos(2)),
    });
    let log_filter = LogFilter {
        time: range.clone(),
        sensor: "src1".into(),
        kind: Some("kind1".into()),
    };
    let op_filter = OpLogFilter {
        time: range,
        sensor: None,
        service_name: None,
        log_level: None,
        contents: None,
    };
    for reverse in [false, true] {
        let mut log_cursor = None;
        let mut op_cursor = None;
        let mut log_times = Vec::new();
        let mut op_times = Vec::new();
        for _ in 0..3 {
            let (logs_page, _, _) = super::super::get_connection(
                &logs,
                &log_filter,
                if reverse { None } else { log_cursor.clone() },
                if reverse { log_cursor.clone() } else { None },
                if reverse { None } else { Some(1) },
                if reverse { Some(1) } else { None },
            )
            .await
            .unwrap();
            let (op_page, _, _) = super::super::get_connection_by_prefix_timestamp_key(
                &oplogs,
                &op_filter,
                if reverse { None } else { op_cursor.clone() },
                if reverse { op_cursor.clone() } else { None },
                if reverse { None } else { Some(1) },
                if reverse { Some(1) } else { None },
            )
            .await
            .unwrap();
            assert_eq!(logs_page.len(), 1);
            assert_eq!(op_page.len(), 1);
            log_cursor = Some(base64_engine.encode(&logs_page[0].0));
            op_cursor = Some(base64_engine.encode(&op_page[0].0));
            log_times.push(
                super::get_time_from_key(&logs_page[0].0)
                    .unwrap()
                    .timestamp_nanos_opt()
                    .unwrap(),
            );
            op_times.push(
                super::get_time_from_key_prefix(&op_page[0].0)
                    .unwrap()
                    .timestamp_nanos_opt()
                    .unwrap(),
            );
        }
        if reverse {
            log_times.reverse();
            op_times.reverse();
        }
        assert_eq!(log_times, [-1, 0, 1]);
        assert_eq!(op_times, [-1, 0, 1]);
    }
}

/// A cursor must name a key of the queried sensor and kind, and must not lie
/// before `start` when paging forward or after `end` when paging backward;
/// a negative cursor inside the range is accepted.
#[tokio::test]
async fn cursor_checks_hold_across_the_epoch() {
    let schema = TestSchema::new();
    let logs = schema.db.log_store().unwrap();
    for timestamp in [-3, -1, 1] {
        insert_log_raw_event(&logs, "src1", timestamp, "kind1", b"log");
    }
    let filter = LogFilter {
        time: Some(TimeRange {
            start: Some(DateTime::from_timestamp_nanos(-2)),
            end: Some(DateTime::from_timestamp_nanos(2)),
        }),
        sensor: "src1".into(),
        kind: Some("kind1".into()),
    };
    let cursor_of = |sensor: &str, kind: &str, timestamp: i64| {
        let mut key = format!("{sensor}\0{kind}\0").into_bytes();
        key.extend_from_slice(&timestamp.to_be_bytes());
        base64_engine.encode(key)
    };
    let cursor = |sensor: &str, timestamp: i64| cursor_of(sensor, "kind1", timestamp);
    let page = async |after: Option<String>, before: Option<String>| {
        let (first, last) = if before.is_some() {
            (None, Some(10))
        } else {
            (Some(10), None)
        };
        super::super::get_connection(&logs, &filter, after, before, first, last)
            .await
            .map(|(records, _, _)| {
                records
                    .iter()
                    .map(|(key, _)| {
                        super::get_time_from_key(key)
                            .unwrap()
                            .timestamp_nanos_opt()
                            .unwrap()
                    })
                    .collect::<Vec<_>>()
            })
    };
    let invalid = |result: async_graphql::Result<Vec<i64>>| {
        result.is_err_and(|error| error.message == "invalid cursor")
    };
    assert!(invalid(page(Some(cursor("src1", -3)), None).await));
    assert!(invalid(page(None, Some(cursor("src1", 3))).await));
    assert!(invalid(page(Some(cursor("src2", -1)), None).await));
    assert!(invalid(
        page(Some(cursor_of("src1", "kind2", -1)), None).await
    ));
    assert_eq!(page(Some(cursor("src1", -2)), None).await.unwrap(), [-1, 1]);
    assert_eq!(page(None, Some(cursor("src1", 2))).await.unwrap(), [-1, 1]);
    assert_eq!(
        page(None, Some(cursor("src1", -1))).await.unwrap(),
        [] as [i64; 0]
    );
    assert_eq!(page(Some(cursor("src1", -1)), None).await.unwrap(), [1]);
}

#[tokio::test]
async fn graphql_omitted_null_and_zero_time_bounds() {
    let schema = TestSchema::new();
    let logs = schema.db.log_store().unwrap();
    let oplogs = schema.db.op_log_store().unwrap();
    let generator = OnceLock::new();
    for timestamp in [-1, 0, 1] {
        insert_log_raw_event(&logs, "src1", timestamp, "kind1", b"log");
        insert_oplog_raw_event(&oplogs, "giganto", "src1", timestamp, &generator);
    }
    for (time, expected) in [
        ("", vec![-1, 0, 1]),
        ("time: {start: null, end: null}", vec![-1, 0, 1]),
        ("time: {start: \"1970-01-01T00:00:00Z\"}", vec![0, 1]),
        ("time: {end: \"1970-01-01T00:00:00Z\"}", vec![-1]),
    ] {
        let query = format!(
            r#"{{
            logRawEvents(filter: {{sensor: "src1", kind: "kind1", {time}}}) {{ edges {{ node {{ time }} }} }}
            opLogRawEvents(filter: {{{time}}}) {{ edges {{ node {{ time }} }} }}
        }}"#
        );
        let response = schema.execute(&query).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let data = response.data.into_json().unwrap();
        for field in ["logRawEvents", "opLogRawEvents"] {
            let actual = data[field]["edges"]
                .as_array()
                .unwrap()
                .iter()
                .map(|edge| {
                    let time = edge["node"]["time"]
                        .as_str()
                        .unwrap()
                        .parse::<jiff::Timestamp>()
                        .unwrap();
                    i64::try_from(time.as_nanosecond()).unwrap()
                })
                .collect::<Vec<_>>();
            assert_eq!(actual, expected, "{field} with {time}");
        }
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn load_time_range() {
    let schema = TestSchema::new();
    let store = schema.db.log_store().unwrap();

    insert_log_raw_event(&store, "src1", 1, "kind1", b"log1");
    insert_log_raw_event(&store, "src1", 2, "kind1", b"log2");
    insert_log_raw_event(&store, "src1", 3, "kind1", b"log3");
    insert_log_raw_event(&store, "src1", 4, "kind1", b"log4");
    insert_log_raw_event(&store, "src1", 5, "kind1", b"log5");

    // backward traversal in `start..end`
    let connection = load_connection::<LogRawEvent, _>(
        &store,
        &LogFilter {
            time: Some(TimeRange {
                start: Some(DateTime::from_timestamp_nanos(1)),
                end: Some(DateTime::from_timestamp_nanos(3)),
            }),
            sensor: "src1".to_string(),
            kind: Some("kind1".to_string()),
        },
        None,
        None,
        None,
        Some(3),
    )
    .await
    .unwrap();
    assert_eq!(connection.edges.len(), 2);
    assert_eq!(
        base64_engine.decode(&connection.edges[0].node.log).unwrap(),
        b"log1"
    );
    assert_eq!(
        base64_engine.decode(&connection.edges[1].node.log).unwrap(),
        b"log2"
    );

    // backward traversal in `start..`
    let connection = load_connection::<LogRawEvent, _>(
        &store,
        &LogFilter {
            time: Some(TimeRange {
                start: Some(DateTime::from_timestamp_nanos(3)),
                end: None,
            }),
            sensor: "src1".to_string(),
            kind: Some("kind1".to_string()),
        },
        None,
        None,
        None,
        Some(3),
    )
    .await
    .unwrap();
    assert_eq!(connection.edges.len(), 3);
    assert_eq!(
        base64_engine.decode(&connection.edges[0].node.log).unwrap(),
        b"log3"
    );
    assert_eq!(
        base64_engine.decode(&connection.edges[1].node.log).unwrap(),
        b"log4"
    );
    assert_eq!(
        base64_engine.decode(&connection.edges[2].node.log).unwrap(),
        b"log5"
    );

    // backward traversal in `..end`
    let connection = load_connection::<LogRawEvent, _>(
        &store,
        &LogFilter {
            time: Some(TimeRange {
                start: None,
                end: Some(DateTime::from_timestamp_nanos(4)),
            }),
            sensor: "src1".to_string(),
            kind: Some("kind1".to_string()),
        },
        None,
        None,
        None,
        Some(3),
    )
    .await
    .unwrap();
    assert_eq!(connection.edges.len(), 3);
    assert_eq!(
        base64_engine.decode(&connection.edges[0].node.log).unwrap(),
        b"log1"
    );
    assert_eq!(
        base64_engine.decode(&connection.edges[1].node.log).unwrap(),
        b"log2"
    );
    assert_eq!(
        base64_engine.decode(&connection.edges[2].node.log).unwrap(),
        b"log3"
    );

    // forward traversal in `start..end`
    let connection = load_connection::<LogRawEvent, _>(
        &store,
        &LogFilter {
            time: Some(TimeRange {
                start: Some(DateTime::from_timestamp_nanos(1)),
                end: Some(DateTime::from_timestamp_nanos(3)),
            }),
            sensor: "src1".to_string(),
            kind: Some("kind1".to_string()),
        },
        None,
        None,
        Some(3),
        None,
    )
    .await
    .unwrap();
    assert_eq!(connection.edges.len(), 2);
    assert_eq!(
        base64_engine.decode(&connection.edges[0].node.log).unwrap(),
        b"log1"
    );
    assert_eq!(
        base64_engine.decode(&connection.edges[1].node.log).unwrap(),
        b"log2"
    );

    // forward traversal `start..`
    let connection = load_connection::<LogRawEvent, _>(
        &store,
        &LogFilter {
            time: Some(TimeRange {
                start: Some(DateTime::from_timestamp_nanos(3)),
                end: None,
            }),
            sensor: "src1".to_string(),
            kind: Some("kind1".to_string()),
        },
        None,
        None,
        Some(3),
        None,
    )
    .await
    .unwrap();
    assert_eq!(connection.edges.len(), 3);
    assert_eq!(
        base64_engine.decode(&connection.edges[0].node.log).unwrap(),
        b"log3"
    );
    assert_eq!(
        base64_engine.decode(&connection.edges[1].node.log).unwrap(),
        b"log4"
    );
    assert_eq!(
        base64_engine.decode(&connection.edges[2].node.log).unwrap(),
        b"log5"
    );

    // forward traversal `..end`
    let connection = load_connection::<LogRawEvent, _>(
        &store,
        &LogFilter {
            time: Some(TimeRange {
                start: None,
                end: Some(DateTime::from_timestamp_nanos(3)),
            }),
            sensor: "src1".to_string(),
            kind: Some("kind1".to_string()),
        },
        None,
        None,
        Some(3),
        None,
    )
    .await
    .unwrap();
    assert_eq!(connection.edges.len(), 2);
    assert_eq!(
        base64_engine.decode(&connection.edges[0].node.log).unwrap(),
        b"log1"
    );
    assert_eq!(
        base64_engine.decode(&connection.edges[1].node.log).unwrap(),
        b"log2"
    );

    // backward traversal in `start..end` and `before cursor`
    let connection = load_connection::<LogRawEvent, _>(
        &store,
        &LogFilter {
            time: Some(TimeRange {
                start: Some(DateTime::from_timestamp_nanos(1)),
                end: Some(DateTime::from_timestamp_nanos(3)),
            }),
            sensor: "src1".to_string(),
            kind: Some("kind1".to_string()),
        },
        None,
        Some(base64_engine.encode(b"src1\x00kind1\x00\x00\x00\x00\x00\x00\x00\x00\x03")),
        None,
        Some(3),
    )
    .await
    .unwrap();
    assert_eq!(connection.edges.len(), 2);
    assert_eq!(
        base64_engine.decode(&connection.edges[0].node.log).unwrap(),
        b"log1"
    );
    assert_eq!(
        base64_engine.decode(&connection.edges[1].node.log).unwrap(),
        b"log2"
    );

    // backward traversal in `start..` and `before cursor`
    let connection = load_connection::<LogRawEvent, _>(
        &store,
        &LogFilter {
            time: Some(TimeRange {
                start: Some(DateTime::from_timestamp_nanos(2)),
                end: None,
            }),
            sensor: "src1".to_string(),
            kind: Some("kind1".to_string()),
        },
        None,
        Some(base64_engine.encode(b"src1\x00kind1\x00\x00\x00\x00\x00\x00\x00\x00\x04")),
        None,
        Some(3),
    )
    .await
    .unwrap();
    assert_eq!(connection.edges.len(), 2);
    assert_eq!(
        base64_engine.decode(&connection.edges[0].node.log).unwrap(),
        b"log2"
    );
    assert_eq!(
        base64_engine.decode(&connection.edges[1].node.log).unwrap(),
        b"log3"
    );

    // backward traversal in `..end` and `before cursor`
    let connection = load_connection::<LogRawEvent, _>(
        &store,
        &LogFilter {
            time: Some(TimeRange {
                start: None,
                end: Some(DateTime::from_timestamp_nanos(5)),
            }),
            sensor: "src1".to_string(),
            kind: Some("kind1".to_string()),
        },
        None,
        Some(base64_engine.encode(b"src1\x00kind1\x00\x00\x00\x00\x00\x00\x00\x00\x04")),
        None,
        Some(3),
    )
    .await
    .unwrap();
    assert_eq!(connection.edges.len(), 3);
    assert_eq!(
        base64_engine.decode(&connection.edges[0].node.log).unwrap(),
        b"log1"
    );
    assert_eq!(
        base64_engine.decode(&connection.edges[1].node.log).unwrap(),
        b"log2"
    );
    assert_eq!(
        base64_engine.decode(&connection.edges[2].node.log).unwrap(),
        b"log3"
    );

    // forward traversal in `start..end` and `after cursor`
    let connection = load_connection::<LogRawEvent, _>(
        &store,
        &LogFilter {
            time: Some(TimeRange {
                start: Some(DateTime::from_timestamp_nanos(1)),
                end: Some(DateTime::from_timestamp_nanos(4)),
            }),
            sensor: "src1".to_string(),
            kind: Some("kind1".to_string()),
        },
        Some(base64_engine.encode(b"src1\x00kind1\x00\x00\x00\x00\x00\x00\x00\x00\x01")),
        None,
        Some(3),
        None,
    )
    .await
    .unwrap();
    assert_eq!(connection.edges.len(), 2);
    assert_eq!(
        base64_engine.decode(&connection.edges[0].node.log).unwrap(),
        b"log2"
    );
    assert_eq!(
        base64_engine.decode(&connection.edges[1].node.log).unwrap(),
        b"log3"
    );

    // forward traversal `start..` and `after cursor`
    let connection = load_connection::<LogRawEvent, _>(
        &store,
        &LogFilter {
            time: Some(TimeRange {
                start: Some(DateTime::from_timestamp_nanos(2)),
                end: None,
            }),
            sensor: "src1".to_string(),
            kind: Some("kind1".to_string()),
        },
        Some(base64_engine.encode(b"src1\x00kind1\x00\x00\x00\x00\x00\x00\x00\x00\x03")),
        None,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(connection.edges.len(), 2);
    assert_eq!(
        base64_engine.decode(&connection.edges[0].node.log).unwrap(),
        b"log4"
    );
    assert_eq!(
        base64_engine.decode(&connection.edges[1].node.log).unwrap(),
        b"log5"
    );

    // forward traversal `..end` and `after cursor`
    let connection = load_connection::<LogRawEvent, _>(
        &store,
        &LogFilter {
            time: Some(TimeRange {
                start: None,
                end: Some(DateTime::from_timestamp_nanos(4)),
            }),
            sensor: "src1".to_string(),
            kind: Some("kind1".to_string()),
        },
        Some(base64_engine.encode(b"src1\x00kind1\x00\x00\x00\x00\x00\x00\x00\x00\x01")),
        None,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(connection.edges.len(), 2);
    assert_eq!(
        base64_engine.decode(&connection.edges[0].node.log).unwrap(),
        b"log2"
    );
    assert_eq!(
        base64_engine.decode(&connection.edges[1].node.log).unwrap(),
        b"log3"
    );

    // forward traversal `..`
    let connection = load_connection::<LogRawEvent, _>(
        &store,
        &LogFilter {
            time: Some(TimeRange {
                start: None,
                end: None,
            }),
            sensor: "src1".to_string(),
            kind: Some("kind1".to_string()),
        },
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(connection.edges.len(), 5);
    assert_eq!(
        base64_engine.decode(&connection.edges[0].node.log).unwrap(),
        b"log1"
    );
    assert_eq!(
        base64_engine.decode(&connection.edges[4].node.log).unwrap(),
        b"log5"
    );
}

#[tokio::test]
async fn log_empty() {
    let schema = TestSchema::new();
    let query = r#"
        {
            logRawEvents (filter: {sensor: "cluml", kind: "Hello"}, first: 1) {
                edges {
                    node {
                        log
                    }
                }
            }
        }"#;
    let res = schema.execute(query).await;
    assert_eq!(res.data.to_string(), "{logRawEvents: {edges: []}}");
}

#[tokio::test]
async fn log_requires_kind() {
    let schema = TestSchema::new();
    let query = r#"
        {
            logRawEvents (filter: {sensor: "src 1"}, first: 1) {
                edges {
                    node {
                        log
                    }
                }
            }
        }"#;
    let res = schema.execute(query).await;
    assert!(
        res.errors
            .first()
            .is_some_and(|error| error.message.contains("kind is required"))
    );
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn log_empty_giganto_cluster() {
    // given
    let query = r#"
    {
        logRawEvents (
            filter: {
                sensor: "src 2"
                kind: "Hello"
            }
            first: 1
        ) {
            edges {
                node {
                    log
                }
            }
        }
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "logRawEvents": {
                "pageInfo": {
                    "hasPreviousPage": false,
                    "hasNextPage": false
                },
                "edges": [
                ]
            }
        }
    }
    "#;
    let mock = peer_server
        .mock("POST", "/graphql")
        .with_status(200)
        .with_body(peer_response_mock_data)
        .create();

    let peer_port = peer_server
        .host_with_port()
        .parse::<SocketAddr>()
        .expect("Port must exist")
        .port();
    let schema = TestSchema::new_with_graphql_peer(peer_port);

    let res = schema.execute(query).await;
    assert_eq!(res.data.to_string(), "{logRawEvents: {edges: []}}");
    mock.assert_async().await;
}

#[tokio::test]
async fn log_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.log_store().unwrap();

    insert_log_raw_event(&store, "src 1", 1, "kind 1", b"log 1");
    insert_log_raw_event(&store, "src 1", 2, "kind 2", b"log 2");

    let query = r#"
        {
            logRawEvents (filter: {sensor: "src 1", kind: "kind 1"}, first: 1) {
                edges {
                    node {
                        log
                    }
                }
                pageInfo {
                    hasPreviousPage
                }
            }
        }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        format!(
            "{{logRawEvents: {{edges: [{{node: {{log: \"{}\"}}}}], pageInfo: {{hasPreviousPage: false}}}}}}",
            base64_engine.encode("log 1")
        )
    );
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn log_with_data_giganto_cluster() {
    // given
    let query = r#"
    {
            logRawEvents(
                filter: {
                    sensor: "src 2"
                    kind: "kind 1"
                }
                first: 1
            ) {
                edges {
                    node {
                        log
                        time
                    }
                }
            }
        }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let encoded_log = base64_engine.encode("log 1");
    let peer_response_mock_data = format!(
        r#"
    {{
        "data": {{
            "logRawEvents": {{
                "pageInfo": {{
                    "hasPreviousPage": false,
                    "hasNextPage": false,
                    "startCursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                    "endCursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM="
                }},
                "edges": [
                    {{
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {{
                            "time": "2024-03-04T05:06:07+00:00",
                            "log": "{encoded_log}"
                        }}
                    }}
                ]
            }}
        }}
    }}
    "#
    );

    let mock = peer_server
        .mock("POST", "/graphql")
        .with_status(200)
        .with_body(peer_response_mock_data)
        .create();

    let peer_port = peer_server
        .host_with_port()
        .parse::<SocketAddr>()
        .expect("Port must exist")
        .port();
    let schema = TestSchema::new_with_graphql_peer(peer_port);

    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        format!(
            "{{logRawEvents: {{edges: [{{node: {{log: \"{encoded_log}\", time: \"2024-03-04T05:06:07Z\"}}}}]}}}}",
        )
    );
    mock.assert_async().await;
}

#[tokio::test]
async fn log_timestamp_fomat_stability() {
    let schema = TestSchema::new();
    let store = schema.db.log_store().unwrap();

    let sensor = "src1";
    let kind = "kind1";
    let timestamp = "2024-03-04T05:06:07Z"
        .parse::<jiff::Timestamp>()
        .unwrap()
        .as_nanosecond()
        .try_into()
        .expect("timestamp fits i64");
    insert_log_raw_event(&store, sensor, timestamp, kind, b"interface");

    let query = format!(
        r#"
        {{
            logRawEvents(
                filter: {{
                    sensor: "{sensor}",
                    kind: "{kind}",
                    time: {{ start: "2024-03-04T05:06:06Z", end: "2024-03-04T05:06:08Z" }}
                }}
                first: 1
            ) {{
                edges {{
                    node {{
                        time
                    }}
                }}
            }}
        }}"#
    );

    let res = schema.execute(&query).await;
    assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
    let res_json = res.data.into_json().unwrap();
    let node = res_json["logRawEvents"]["edges"][0]["node"]
        .as_object()
        .unwrap();
    assert_eq!(node["time"].as_str().unwrap(), "2024-03-04T05:06:07Z");
}

#[tokio::test]
async fn oplog_empty() {
    let schema = TestSchema::new();
    let query = r#"
        {
            opLogRawEvents (filter: {serviceName: "giganto", logLevel: "Info", contents: ""}, first: 1) {
                edges {
                    node {
                        level,
                        contents
                    }
                }
            }
        }"#;
    let res = schema.execute(query).await;
    assert_eq!(res.data.to_string(), "{opLogRawEvents: {edges: []}}");
}

#[tokio::test]
async fn oplog_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.op_log_store().unwrap();
    let generator: OnceLock<Arc<SequenceGenerator>> = OnceLock::new();
    insert_oplog_raw_event(&store, "giganto", "src1", 1, &generator);

    let query = r#"
        {
            opLogRawEvents (filter: {serviceName: "giganto", logLevel: "Info"}, first: 1) {
                edges {
                    node {
                        level,
                        contents
                    }
                }
            }
        }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{opLogRawEvents: {edges: [{node: {level: \"Info\", contents: \"oplog\"}}]}}"
    );
}

#[tokio::test]
async fn oplog_timestamp_fomat_stability() {
    let schema = TestSchema::new();
    let store = schema.db.op_log_store().unwrap();
    let generator: OnceLock<Arc<SequenceGenerator>> = OnceLock::new();

    let timestamp = "2024-03-04T05:06:07Z"
        .parse::<jiff::Timestamp>()
        .unwrap()
        .as_nanosecond()
        .try_into()
        .expect("timestamp fits i64");
    insert_oplog_raw_event(&store, "giganto", "src1", timestamp, &generator);

    let query = r#"
        {
            opLogRawEvents(
                filter: {
                    serviceName: "giganto",
                    logLevel: "Info",
                    time: { start: "2024-03-04T05:06:06Z", end: "2024-03-04T05:06:08Z" }
                },
                first: 1
            ) {
                edges {
                    node {
                        time
                    }
                }
            }
        }"#;
    let res = schema.execute(query).await;
    assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
    let res_json = res.data.into_json().unwrap();
    let node = res_json["opLogRawEvents"]["edges"][0]["node"]
        .as_object()
        .unwrap();
    assert_eq!(node["time"].as_str().unwrap(), "2024-03-04T05:06:07Z");
}

#[tokio::test]
async fn load_oplog() {
    let schema = TestSchema::new();
    let store = schema.db.op_log_store().unwrap();
    let generator: OnceLock<Arc<SequenceGenerator>> = OnceLock::new();

    insert_oplog_raw_event(&store, "giganto", "src1", 1, &generator);
    insert_oplog_raw_event(&store, "giganto", "src1", 2, &generator);
    insert_oplog_raw_event(&store, "manager", "src1", 2, &generator);
    insert_oplog_raw_event(&store, "manager", "src1", 3, &generator);
    insert_oplog_raw_event(&store, "giganto", "src1", 3, &generator);
    insert_oplog_raw_event(&store, "giganto", "src1", 4, &generator);
    insert_oplog_raw_event(&store, "giganto", "src1", 5, &generator);
    insert_oplog_raw_event(&store, "manager", "src1", 5, &generator);
    insert_oplog_raw_event(&store, "aice", "src1", 5, &generator);

    let connection = super::load_connection_by_prefix_timestamp_key::<OpLogRawEvent, _>(
        &store,
        &OpLogFilter {
            time: Some(TimeRange {
                start: Some(DateTime::from_timestamp_nanos(5)),
                end: Some(DateTime::from_timestamp_nanos(7)),
            }),
            service_name: None,
            log_level: Some("Info".to_string()),
            contents: Some("oplog".to_string()),
            sensor: None,
        },
        None,
        None,
        Some(5),
        None,
    )
    .await
    .unwrap();
    assert_eq!(connection.edges.len(), 3);
    assert_eq!(connection.edges[0].node.level.as_str(), "Info");
    assert_eq!(connection.edges[0].node.contents.as_str(), "oplog");
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn load_connection_by_prefix_timestamp_key() {
    let schema = TestSchema::new();
    let store = schema.db.op_log_store().unwrap();
    let generator: OnceLock<Arc<SequenceGenerator>> = OnceLock::new();
    let key_list: Vec<Vec<u8>> = vec![
        insert_oplog_raw_event(&store, "sensor", "src1", 1, &generator),
        insert_oplog_raw_event(&store, "sensor", "src1", 2, &generator),
        insert_oplog_raw_event(&store, "manager", "src1", 2, &generator),
        insert_oplog_raw_event(&store, "manager", "src1", 3, &generator),
        insert_oplog_raw_event(&store, "sensor", "src1", 3, &generator),
        insert_oplog_raw_event(&store, "sensor", "src1", 4, &generator),
        insert_oplog_raw_event(&store, "sensor", "src2", 5, &generator),
        insert_oplog_raw_event(&store, "sensor", "src2", 6, &generator),
        insert_oplog_raw_event(&store, "manager", "src1", 4, &generator),
        insert_oplog_raw_event(&store, "manager", "src2", 5, &generator),
    ];

    let connection = super::load_connection_by_prefix_timestamp_key::<OpLogRawEvent, _>(
        &store,
        &OpLogFilter {
            time: Some(TimeRange {
                start: Some(DateTime::from_timestamp_nanos(1)),
                end: Some(DateTime::from_timestamp_nanos(10)),
            }),
            service_name: Some("manager".to_string()),
            log_level: Some("Info".to_string()),
            contents: Some("oplog".to_string()),
            sensor: Some("src1".to_string()),
        },
        None,
        None,
        Some(10),
        None,
    )
    .await
    .unwrap();
    assert_eq!(connection.edges.len(), 3);
    assert_eq!(connection.edges[0].node.level.as_str(), "Info");
    assert_eq!(connection.edges[0].node.contents.as_str(), "oplog");

    let after = key_list.get(3).unwrap();
    let after = base64_engine.encode(after);
    let connection = super::load_connection_by_prefix_timestamp_key::<OpLogRawEvent, _>(
        &store,
        &OpLogFilter {
            time: Some(TimeRange {
                start: Some(DateTime::from_timestamp_nanos(1)),
                end: Some(DateTime::from_timestamp_nanos(10)),
            }),
            service_name: Some("manager".to_string()),
            log_level: Some("Info".to_string()),
            contents: Some("oplog".to_string()),
            sensor: Some("src1".to_string()),
        },
        Some(after),
        None,
        Some(10),
        None,
    )
    .await
    .unwrap();
    assert_eq!(connection.edges.len(), 1);
    assert_eq!(connection.edges[0].node.level.as_str(), "Info");
    assert_eq!(connection.edges[0].node.contents.as_str(), "oplog");

    let before = key_list.get(8).unwrap();
    let before = base64_engine.encode(before);
    let connection = super::load_connection_by_prefix_timestamp_key::<OpLogRawEvent, _>(
        &store,
        &OpLogFilter {
            time: Some(TimeRange {
                start: Some(DateTime::from_timestamp_nanos(1)),
                end: Some(DateTime::from_timestamp_nanos(10)),
            }),
            service_name: Some("manager".to_string()),
            log_level: Some("Info".to_string()),
            contents: Some("oplog".to_string()),
            sensor: Some("src1".to_string()),
        },
        None,
        Some(before),
        None,
        Some(10),
    )
    .await
    .unwrap();
    assert_eq!(connection.edges.len(), 2);
    assert_eq!(connection.edges[0].node.level.as_str(), "Info");
    assert_eq!(connection.edges[1].node.contents.as_str(), "oplog");

    let connection = super::load_connection_by_prefix_timestamp_key::<OpLogRawEvent, _>(
        &store,
        &OpLogFilter {
            time: Some(TimeRange {
                start: Some(DateTime::from_timestamp_nanos(1)),
                end: Some(DateTime::from_timestamp_nanos(10)),
            }),
            service_name: Some("sensor".to_string()),
            log_level: Some("Info".to_string()),
            contents: Some("oplog".to_string()),
            sensor: Some("src2".to_string()),
        },
        None,
        None,
        None,
        Some(10),
    )
    .await
    .unwrap();
    assert_eq!(connection.edges.len(), 2);
    assert_eq!(connection.edges[0].node.level.as_str(), "Info");
    assert_eq!(connection.edges[0].node.contents.as_str(), "oplog");
}

fn insert_log_raw_event(
    store: &RawEventStore<Log>,
    sensor: &str,
    timestamp: i64,
    kind: &str,
    body: &[u8],
) {
    let mut key: Vec<u8> = Vec::new();
    key.extend_from_slice(sensor.as_bytes());
    key.push(0);
    key.extend_from_slice(kind.as_bytes());
    key.push(0);
    key.extend_from_slice(&timestamp.to_be_bytes());
    let log_body = Log {
        kind: kind.to_string(),
        log: body.to_vec(),
    };
    let value = bincode::serialize(&log_body).unwrap();
    store.append(&key, &value).unwrap();
}

fn insert_oplog_raw_event(
    store: &RawEventStore<'_, OpLog>,
    service_name: &str,
    sensor: &str,
    timestamp: i64,
    generator: &OnceLock<Arc<SequenceGenerator>>,
) -> Vec<u8> {
    let generator = generator.get_or_init(SequenceGenerator::init_generator);
    let date_key = SequenceGenerator::get_date_key();
    let sequence_number = generator.generate_sequence_number(date_key);

    let mut key: Vec<u8> = Vec::new();
    key.extend_from_slice(&timestamp.to_be_bytes());
    key.extend_from_slice(&sequence_number.to_be_bytes());

    let oplog_body = OpLog {
        sensor: sensor.to_string(),
        service_name: service_name.to_string(),
        log_level: OpLogLevel::Info,
        contents: "oplog".to_string(),
    };

    let value = bincode::serialize(&oplog_body).unwrap();
    store.append(&key, &value).unwrap();
    key
}

#[test]
#[allow(clippy::too_many_lines)]
fn op_log_filter_check_cases() {
    struct Case {
        name: &'static str,
        filter: OpLogFilter,
        log_level: Option<&'static str>,
        log_contents: Option<&'static str>,
        sensor: Option<&'static str>,
        service_name: Option<&'static str>,
        expected: bool,
    }

    let cases = [
        Case {
            name: "matches_all_filters",
            filter: OpLogFilter {
                time: None,
                sensor: Some("sensor-a".to_string()),
                service_name: Some("service-1".to_string()),
                log_level: Some("Info".to_string()),
                contents: Some("oplog".to_string()),
            },
            log_level: Some("Info"),
            log_contents: Some("my oplog entry"),
            sensor: Some("sensor-a"),
            service_name: Some("service-1"),
            expected: true,
        },
        Case {
            name: "rejects_log_level_mismatch",
            filter: OpLogFilter {
                time: None,
                sensor: None,
                service_name: None,
                log_level: Some("Info".to_string()),
                contents: None,
            },
            log_level: Some("Warn"),
            log_contents: None,
            sensor: None,
            service_name: None,
            expected: false,
        },
        Case {
            name: "rejects_contents_mismatch",
            filter: OpLogFilter {
                time: None,
                sensor: None,
                service_name: None,
                log_level: None,
                contents: Some("needle".to_string()),
            },
            log_level: None,
            log_contents: Some("haystack"),
            sensor: None,
            service_name: None,
            expected: false,
        },
        Case {
            name: "rejects_service_name_mismatch",
            filter: OpLogFilter {
                time: None,
                sensor: None,
                service_name: Some("service-1".to_string()),
                log_level: None,
                contents: None,
            },
            log_level: None,
            log_contents: None,
            sensor: None,
            service_name: Some("service-2"),
            expected: false,
        },
        Case {
            name: "rejects_sensor_mismatch",
            filter: OpLogFilter {
                time: None,
                sensor: Some("sensor-a".to_string()),
                service_name: None,
                log_level: None,
                contents: None,
            },
            log_level: None,
            log_contents: None,
            sensor: Some("sensor-b"),
            service_name: None,
            expected: false,
        },
        Case {
            name: "allows_missing_log_level",
            filter: OpLogFilter {
                time: None,
                sensor: None,
                service_name: None,
                log_level: Some("Info".to_string()),
                contents: None,
            },
            log_level: None,
            log_contents: None,
            sensor: None,
            service_name: None,
            expected: true,
        },
        Case {
            name: "allows_missing_contents",
            filter: OpLogFilter {
                time: None,
                sensor: None,
                service_name: None,
                log_level: None,
                contents: Some("payload".to_string()),
            },
            log_level: None,
            log_contents: None,
            sensor: None,
            service_name: None,
            expected: true,
        },
        Case {
            name: "allows_missing_service_name",
            filter: OpLogFilter {
                time: None,
                sensor: None,
                service_name: Some("service-1".to_string()),
                log_level: None,
                contents: None,
            },
            log_level: None,
            log_contents: None,
            sensor: None,
            service_name: None,
            expected: true,
        },
        Case {
            name: "allows_missing_sensor",
            filter: OpLogFilter {
                time: None,
                sensor: Some("sensor-a".to_string()),
                service_name: None,
                log_level: None,
                contents: None,
            },
            log_level: None,
            log_contents: None,
            sensor: None,
            service_name: None,
            expected: true,
        },
    ];

    for case in cases {
        let ok = case
            .filter
            .check(
                None,
                None,
                None,
                None,
                case.log_level.map(str::to_string),
                case.log_contents.map(str::to_string),
                None,
                case.sensor.map(str::to_string),
                None,
                case.service_name.map(str::to_string),
            )
            .unwrap();

        assert_eq!(ok, case.expected, "case: {}", case.name);
    }
}
