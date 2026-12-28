use std::collections::{HashMap, HashSet};
#[cfg(feature = "cluster")]
use std::net::SocketAddr;

use crate::graphql::tests::TestSchema;

pub(crate) mod endpoint;
mod fixtures;
#[cfg(feature = "cluster")]
use fixtures::run_cluster_event_query;
use fixtures::{
    insert_dns_event, insert_file_create_event, insert_file_create_stream_hash_event,
    insert_file_create_time_event, insert_file_delete_detected_event, insert_file_delete_event,
    insert_image_loaded_event, insert_network_connect_event, insert_pipe_event_raw_event,
    insert_process_create_event, insert_process_create_event_with_agent_id,
    insert_process_tampering_event, insert_process_terminated_event,
    insert_registry_key_rename_event, insert_registry_value_set_event, make_after_last_query,
    make_before_first_query, make_out_of_range_after_query, make_out_of_range_before_query,
    make_same_cursor_query, run_local_error_query, run_local_event_query, setup_dns_query,
    setup_file_create, setup_file_create_stream_hash, setup_file_create_time, setup_file_delete,
    setup_file_delete_detected, setup_image_load, setup_network_connect, setup_pipe_event,
    setup_process_create, setup_process_tamper, setup_process_terminate, setup_registry_key_rename,
    setup_registry_value_set, setup_search_dns_query, setup_search_file_create,
    setup_search_file_create_stream_hash, setup_search_file_create_time, setup_search_file_delete,
    setup_search_file_delete_detected, setup_search_image_load, setup_search_network_connect,
    setup_search_pipe_event, setup_search_process_create, setup_search_process_tamper,
    setup_search_process_terminate, setup_search_registry_key_rename,
    setup_search_registry_value_set,
};

const FIXED_SYSMON_BASE_TIMESTAMP_NANOS: i64 = 1_709_528_767_000_000_000;
const FIXED_SYSMON_NEXT_TIMESTAMP_NANOS: i64 = 1_709_528_768_000_000_000;
const FIXED_SYSMON_PAGINATION_BASE_TIMESTAMP_NANOS: i64 = 1_704_067_200_000_000_000;

#[tokio::test]
async fn merged_sysmon_events_include_timestamp_extremes() {
    // A kind with no record stands at the extreme time the merge sorts last,
    // so a record at that extreme ties with it. Registry object add/delete is
    // the merge's last arm: every arm before it must give way when its own
    // kind has no record.
    for (timestamp, page) in [(i64::MIN, "last: 1"), (i64::MAX, "first: 1")] {
        let schema = TestSchema::new();
        let mut key = b"src1\0".to_vec();
        key.extend_from_slice(&timestamp.to_be_bytes());
        let value = crate::graphql::endpoint_header::fixtures::registry_object_add_del(None);
        schema
            .db
            .registry_object_add_del_store()
            .unwrap()
            .append(&key, &bincode::serialize(&value).unwrap())
            .unwrap();
        let query = format!(
            r#"{{ sysmonEvents(filter: {{sensor: "src1"}}, {page}) {{ edges {{ node {{ __typename }} }} }} }}"#
        );
        let response = schema.execute(&query).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let data = response.data.into_json().unwrap();
        assert_eq!(data["sysmonEvents"]["edges"].as_array().unwrap().len(), 1);
    }
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn sysmon_events_timestamp_format_stability() {
    let schema = TestSchema::new();
    let sensor = "src1";
    let base_ts = FIXED_SYSMON_BASE_TIMESTAMP_NANOS;
    let step = 1_000_000;

    let process_create_store = schema.db.process_create_store().unwrap();
    let file_create_time_store = schema.db.file_create_time_store().unwrap();
    let network_connect_store = schema.db.network_connect_store().unwrap();
    let process_terminate_store = schema.db.process_terminate_store().unwrap();
    let image_load_store = schema.db.image_load_store().unwrap();
    let file_create_store = schema.db.file_create_store().unwrap();
    let registry_value_set_store = schema.db.registry_value_set_store().unwrap();
    let registry_key_rename_store = schema.db.registry_key_rename_store().unwrap();
    let file_create_stream_hash_store = schema.db.file_create_stream_hash_store().unwrap();
    let pipe_event_store = schema.db.pipe_event_store().unwrap();
    let dns_query_store = schema.db.dns_query_store().unwrap();
    let file_delete_store = schema.db.file_delete_store().unwrap();
    let process_tamper_store = schema.db.process_tamper_store().unwrap();
    let file_delete_detected_store = schema.db.file_delete_detected_store().unwrap();

    insert_process_create_event(&process_create_store, sensor, base_ts);
    let file_create_time_creation = base_ts + step + 10;
    let file_create_time_previous = base_ts + step - 10;
    insert_file_create_time_event(
        &file_create_time_store,
        sensor,
        base_ts + step,
        file_create_time_creation,
        file_create_time_previous,
    );
    insert_network_connect_event(&network_connect_store, sensor, base_ts + step * 2);
    insert_process_terminated_event(&process_terminate_store, sensor, base_ts + step * 3);
    insert_image_loaded_event(&image_load_store, sensor, base_ts + step * 4);
    let file_create_creation = base_ts + step * 5 + 20;
    insert_file_create_event(
        &file_create_store,
        sensor,
        base_ts + step * 5,
        file_create_creation,
    );
    insert_registry_value_set_event(&registry_value_set_store, sensor, base_ts + step * 6);
    insert_registry_key_rename_event(&registry_key_rename_store, sensor, base_ts + step * 7);
    insert_file_create_stream_hash_event(
        &file_create_stream_hash_store,
        sensor,
        base_ts + step * 8,
    );
    insert_pipe_event_raw_event(&pipe_event_store, sensor, base_ts + step * 9);
    insert_dns_event(&dns_query_store, sensor, base_ts + step * 10);
    insert_file_delete_event(&file_delete_store, sensor, base_ts + step * 11);
    insert_process_tampering_event(&process_tamper_store, sensor, base_ts + step * 12);
    insert_file_delete_detected_event(&file_delete_detected_store, sensor, base_ts + step * 13);

    let query = r#"
    {
        sysmonEvents(
            filter: {
                sensor: "src1",
                time: { start: "2024-03-04T05:06:06Z", end: "2024-03-04T05:06:25Z" }
            },
            first: 20
        ) {
            edges {
                node {
                    __typename
                    ... on ProcessCreateEvent { time }
                    ... on FileCreationTimeChangedEvent { time creationUtcTime previousCreationUtcTime }
                    ... on NetworkConnectionEvent { time }
                    ... on ProcessTerminatedEvent { time }
                    ... on ImageLoadedEvent { time }
                    ... on FileCreateEvent { time creationUtcTime }
                    ... on RegistryValueSetEvent { time }
                    ... on RegistryKeyValueRenameEvent { time }
                    ... on FileCreateStreamHashEvent { time creationUtcTime }
                    ... on PipeEventEvent { time }
                    ... on DnsEventEvent { time }
                    ... on FileDeleteEvent { time }
                    ... on ProcessTamperingEvent { time }
                    ... on FileDeleteDetectedEvent { time }
                }
            }
        }
    }"#;

    let res = schema.execute(query).await;
    assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
    let data = res.data.into_json().unwrap();
    let edges = data["sysmonEvents"]["edges"].as_array().unwrap();

    let expected_types = [
        "ProcessCreateEvent",
        "FileCreationTimeChangedEvent",
        "NetworkConnectionEvent",
        "ProcessTerminatedEvent",
        "ImageLoadedEvent",
        "FileCreateEvent",
        "RegistryValueSetEvent",
        "RegistryKeyValueRenameEvent",
        "FileCreateStreamHashEvent",
        "PipeEventEvent",
        "DnsEventEvent",
        "FileDeleteEvent",
        "ProcessTamperingEvent",
        "FileDeleteDetectedEvent",
    ];
    let mut seen = HashSet::new();
    let expected_times: HashMap<&str, &str> = HashMap::from([
        ("ProcessCreateEvent", "2024-03-04T05:06:07Z"),
        ("FileCreationTimeChangedEvent", "2024-03-04T05:06:07.001Z"),
        ("NetworkConnectionEvent", "2024-03-04T05:06:07.002Z"),
        ("ProcessTerminatedEvent", "2024-03-04T05:06:07.003Z"),
        ("ImageLoadedEvent", "2024-03-04T05:06:07.004Z"),
        ("FileCreateEvent", "2024-03-04T05:06:07.005Z"),
        ("RegistryValueSetEvent", "2024-03-04T05:06:07.006Z"),
        ("RegistryKeyValueRenameEvent", "2024-03-04T05:06:07.007Z"),
        ("FileCreateStreamHashEvent", "2024-03-04T05:06:07.008Z"),
        ("PipeEventEvent", "2024-03-04T05:06:07.009Z"),
        ("DnsEventEvent", "2024-03-04T05:06:07.01Z"),
        ("FileDeleteEvent", "2024-03-04T05:06:07.011Z"),
        ("ProcessTamperingEvent", "2024-03-04T05:06:07.012Z"),
        ("FileDeleteDetectedEvent", "2024-03-04T05:06:07.013Z"),
    ]);

    for edge in edges {
        let node = edge["node"].as_object().unwrap();
        let typename = node["__typename"].as_str().unwrap();
        seen.insert(typename.to_string());
        let expected_time = expected_times.get(typename).unwrap();
        assert_eq!(node["time"].as_str().unwrap(), *expected_time);
        match typename {
            "FileCreationTimeChangedEvent" => {
                assert_eq!(
                    node["creationUtcTime"].as_str().unwrap(),
                    "2024-03-04T05:06:07.00100001Z"
                );
                assert_eq!(
                    node["previousCreationUtcTime"].as_str().unwrap(),
                    "2024-03-04T05:06:07.00099999Z"
                );
            }
            "FileCreateEvent" => {
                assert_eq!(
                    node["creationUtcTime"].as_str().unwrap(),
                    "2024-03-04T05:06:07.00500002Z"
                );
            }
            "FileCreateStreamHashEvent" => {
                assert_eq!(
                    node["creationUtcTime"].as_str().unwrap(),
                    "2024-03-04T05:06:07.008Z"
                );
            }
            _ => {}
        }
    }
    assert_eq!(seen.len(), expected_types.len());
    for expected in expected_types {
        assert!(
            seen.contains(expected),
            "Missing sysmon event type {expected}"
        );
    }
}

#[tokio::test]
async fn sysmon_events_last_selects_latest() {
    let schema = TestSchema::new();
    let process_create_store = schema.db.process_create_store().unwrap();
    let file_delete_detected_store = schema.db.file_delete_detected_store().unwrap();

    let time1 = FIXED_SYSMON_BASE_TIMESTAMP_NANOS;
    let time2 = FIXED_SYSMON_NEXT_TIMESTAMP_NANOS;

    insert_process_create_event(&process_create_store, "src1", time1);
    insert_file_delete_detected_event(&file_delete_detected_store, "src1", time2);

    let query = r#"
    {
        sysmonEvents(
            filter: {
                sensor: "src1",
                time: { start: "2024-03-04T05:06:06Z", end: "2024-03-04T05:06:09Z" }
            },
            last: 1
        ) {
            edges {
                node {
                    __typename
                    ... on ProcessCreateEvent { time }
                    ... on FileDeleteDetectedEvent { time }
                }
            }
        }
    }"#;

    let res = schema.execute(query).await;
    assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
    let data = res.data.into_json().unwrap();
    let node = &data["sysmonEvents"]["edges"][0]["node"];
    assert_eq!(
        node["__typename"].as_str().unwrap(),
        "FileDeleteDetectedEvent"
    );
    assert_eq!(node["time"].as_str().unwrap(), "2024-03-04T05:06:08Z");
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
#[cfg(feature = "cluster")]
async fn sysmon_events_with_data_giganto_cluster() {
    let query = r#"
    {
        sysmonEvents(
            filter: { sensor: "src 2" }
            first: 20
        ) {
            edges {
                node {
                    __typename
                    ... on ProcessCreateEvent { time agentName agentId processGuid image commandLine parentProcessGuid }
                    ... on FileCreationTimeChangedEvent { time agentName agentId processGuid targetFilename creationUtcTime }
                    ... on NetworkConnectionEvent { time agentName agentId processGuid protocol sourceIp destinationIp }
                    ... on ProcessTerminatedEvent { time agentName agentId processGuid image }
                    ... on ImageLoadedEvent { time agentName agentId processGuid imageLoaded signed }
                    ... on FileCreateEvent { time agentName agentId processGuid targetFilename }
                    ... on RegistryValueSetEvent { time agentName agentId processGuid eventType targetObject }
                    ... on RegistryKeyValueRenameEvent { time agentName agentId processGuid eventType newName }
                    ... on FileCreateStreamHashEvent { time agentName agentId processGuid targetFilename contents }
                    ... on PipeEventEvent { time agentName agentId processGuid eventType pipeName }
                    ... on DnsEventEvent { time agentName agentId processGuid queryName queryStatus }
                    ... on FileDeleteEvent { time agentName agentId processGuid targetFilename archived }
                    ... on ProcessTamperingEvent { time agentName agentId processGuid tamperType image }
                    ... on FileDeleteDetectedEvent { time agentName agentId processGuid targetFilename isExecutable }
                }
            }
        }
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "sysmonEvents": {
                "pageInfo": {
                    "hasPreviousPage": false,
                    "hasNextPage": false,
                    "startCursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                    "endCursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM="
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "__typename": "ProcessCreateEvent",
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "agentName": "pc-agent",
                            "agentId": "pc-agent_id",
                            "processGuid": "guid",
                            "processId": "1234",
                            "image": "proc.exe",
                            "fileVersion": "1.0",
                            "description": "desc",
                            "product": "product",
                            "company": "company",
                            "originalFileName": "proc.exe",
                            "commandLine": "proc.exe /S",
                            "currentDirectory": "C:\\",
                            "user": "user",
                            "logonGuid": "logon_guid",
                            "logonId": "99",
                            "terminalSessionId": "1",
                            "integrityLevel": "high",
                            "hashes": ["SHA256=abc"],
                            "parentProcessGuid": "parent_guid",
                            "parentProcessId": "4321",
                            "parentImage": "parent.exe",
                            "parentCommandLine": "parent.exe",
                            "parentUser": "parent_user"
                        }
                    },
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "__typename": "FileCreationTimeChangedEvent",
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "agentName": "agent",
                            "agentId": "agent_id",
                            "processGuid": "guid",
                            "processId": "123",
                            "image": "proc.exe",
                            "targetFilename": "time.log",
                            "creationUtcTime": "2023-11-16T15:03:45.291779203+00:00",
                            "previousCreationUtcTime": "2023-11-16T15:03:35.291779203+00:00",
                            "user": "user"
                        }
                    },
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "__typename": "NetworkConnectionEvent",
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "agentName": "agent",
                            "agentId": "agent_id",
                            "processGuid": "guid",
                            "processId": "1",
                            "image": "proc.exe",
                            "user": "user",
                            "protocol": "TCP",
                            "initiated": true,
                            "sourceIsIpv6": false,
                            "sourceIp": "192.0.2.1",
                            "sourceHostname": "src-host",
                            "sourcePort": 1234,
                            "sourcePortName": "src",
                            "destinationIsIpv6": false,
                            "destinationIp": "192.0.2.2",
                            "destinationHostname": "dst-host",
                            "destinationPort": 4321,
                            "destinationPortName": "dst"
                        }
                    },
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "__typename": "ProcessTerminatedEvent",
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "agentName": "agent",
                            "agentId": "agent_id",
                            "processGuid": "guid",
                            "processId": "77",
                            "image": "terminated.exe",
                            "user": "user"
                        }
                    },
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "__typename": "ImageLoadedEvent",
                            "time": "2020-06-01T00:01:01+00:00",
                            "agentName": "agent",
                            "agentId": "agent_id",
                            "processGuid": "guid",
                            "processId": "99",
                            "image": "proc.exe",
                            "imageLoaded": "loaded.dll",
                            "fileVersion": "1.0.0",
                            "description": "desc",
                            "product": "product",
                            "company": "company",
                            "originalFileName": "loaded.dll",
                            "hashes": ["SHA256=123"],
                            "signed": true,
                            "signature": "signature",
                            "signatureStatus": "Valid",
                            "user": "user"
                        }
                    },
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "__typename": "FileCreateEvent",
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "agentName": "agent",
                            "agentId": "agent_id",
                            "processGuid": "guid",
                            "processId": "42",
                            "image": "proc.exe",
                            "targetFilename": "created.txt",
                            "creationUtcTime": "2023-11-16T15:03:45.291779203+00:00",
                            "user": "user"
                        }
                    },
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "__typename": "RegistryValueSetEvent",
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "agentName": "agent",
                            "agentId": "agent_id",
                            "eventType": "set",
                            "processGuid": "guid",
                            "processId": "44",
                            "image": "proc.exe",
                            "targetObject": "HKLM\\Software\\Key",
                            "details": "value=1",
                            "user": "user"
                        }
                    },
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "__typename": "RegistryKeyValueRenameEvent",
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "agentName": "agent",
                            "agentId": "agent_id",
                            "eventType": "rename",
                            "processGuid": "guid",
                            "processId": "45",
                            "image": "proc.exe",
                            "targetObject": "HKLM\\Software\\Old",
                            "newName": "HKLM\\Software\\New",
                            "user": "user"
                        }
                    },
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "__typename": "FileCreateStreamHashEvent",
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "agentName": "agent",
                            "agentId": "agent_id",
                            "processGuid": "guid",
                            "processId": "9",
                            "image": "proc.exe",
                            "targetFilename": "stream.log",
                            "creationUtcTime": "2023-11-16T15:03:45.291779203+00:00",
                            "hash": ["SHA256=stream"],
                            "contents": "stream-bytes",
                            "user": "user"
                        }
                    },
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "__typename": "PipeEventEvent",
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "agentName": "agent",
                            "agentId": "agent_id",
                            "eventType": "create",
                            "processGuid": "guid",
                            "processId": "47",
                            "pipeName": "\\\\pipe\\\\pipe",
                            "image": "proc.exe",
                            "user": "user"
                        }
                    },
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "__typename": "DnsEventEvent",
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "agentName": "agent",
                            "agentId": "agent_id",
                            "processGuid": "guid",
                            "processId": "12",
                            "queryName": "example.com",
                            "queryStatus": "0",
                            "queryResults": ["93.184.216.34"],
                            "image": "proc.exe",
                            "user": "user"
                        }
                    },
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "__typename": "FileDeleteEvent",
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "agentName": "agent",
                            "agentId": "agent_id",
                            "processGuid": "guid",
                            "processId": "49",
                            "user": "user",
                            "image": "proc.exe",
                            "targetFilename": "deleted.txt",
                            "hashes": ["SHA256=deadbeef"],
                            "isExecutable": false,
                            "archived": true
                        }
                    },
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "__typename": "ProcessTamperingEvent",
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "agentName": "agent",
                            "agentId": "agent_id",
                            "processGuid": "guid",
                            "processId": "50",
                            "image": "proc.exe",
                            "tamperType": "suspend",
                            "user": "user"
                        }
                    },
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "__typename": "FileDeleteDetectedEvent",
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "agentName": "agent",
                            "agentId": "agent_id",
                            "processGuid": "guid",
                            "processId": "51",
                            "user": "user",
                            "image": "proc.exe",
                            "targetFilename": "deleted.txt",
                            "hashes": ["SHA256=deadbeef"],
                            "isExecutable": true
                        }
                    }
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

    assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
    let data = res.data.into_json().unwrap();
    let edges = data["sysmonEvents"]["edges"].as_array().unwrap();
    let expected_types = [
        "ProcessCreateEvent",
        "FileCreationTimeChangedEvent",
        "NetworkConnectionEvent",
        "ProcessTerminatedEvent",
        "ImageLoadedEvent",
        "FileCreateEvent",
        "RegistryValueSetEvent",
        "RegistryKeyValueRenameEvent",
        "FileCreateStreamHashEvent",
        "PipeEventEvent",
        "DnsEventEvent",
        "FileDeleteEvent",
        "ProcessTamperingEvent",
        "FileDeleteDetectedEvent",
    ];
    let mut seen = HashSet::new();
    for edge in edges {
        let node = edge["node"].as_object().unwrap();
        let typename = node["__typename"].as_str().unwrap();
        seen.insert(typename.to_string());
        match typename {
            "ProcessCreateEvent" => {
                assert_eq!(
                    node["time"].as_str().unwrap(),
                    "2023-11-16T15:03:45.291779203Z"
                );
                assert_eq!(node["agentName"].as_str().unwrap(), "pc-agent");
                assert_eq!(node["agentId"].as_str().unwrap(), "pc-agent_id");
                assert_eq!(node["processGuid"].as_str().unwrap(), "guid");
                assert_eq!(node["image"].as_str().unwrap(), "proc.exe");
                assert_eq!(node["commandLine"].as_str().unwrap(), "proc.exe /S");
                assert_eq!(node["parentProcessGuid"].as_str().unwrap(), "parent_guid");
            }
            "FileCreationTimeChangedEvent" => {
                assert_eq!(
                    node["time"].as_str().unwrap(),
                    "2023-11-16T15:03:45.291779203Z"
                );
                assert_eq!(node["agentName"].as_str().unwrap(), "agent");
                assert_eq!(node["agentId"].as_str().unwrap(), "agent_id");
                assert_eq!(node["processGuid"].as_str().unwrap(), "guid");
                assert_eq!(node["targetFilename"].as_str().unwrap(), "time.log");
                assert_eq!(
                    node["creationUtcTime"].as_str().unwrap(),
                    "2023-11-16T15:03:45.291779203Z"
                );
            }
            "NetworkConnectionEvent" => {
                assert_eq!(
                    node["time"].as_str().unwrap(),
                    "2023-11-16T15:03:45.291779203Z"
                );
                assert_eq!(node["agentName"].as_str().unwrap(), "agent");
                assert_eq!(node["agentId"].as_str().unwrap(), "agent_id");
                assert_eq!(node["processGuid"].as_str().unwrap(), "guid");
                assert_eq!(node["protocol"].as_str().unwrap(), "TCP");
                assert_eq!(node["sourceIp"].as_str().unwrap(), "192.0.2.1");
                assert_eq!(node["destinationIp"].as_str().unwrap(), "192.0.2.2");
            }
            "ProcessTerminatedEvent" => {
                assert_eq!(
                    node["time"].as_str().unwrap(),
                    "2023-11-16T15:03:45.291779203Z"
                );
                assert_eq!(node["agentName"].as_str().unwrap(), "agent");
                assert_eq!(node["agentId"].as_str().unwrap(), "agent_id");
                assert_eq!(node["processGuid"].as_str().unwrap(), "guid");
                assert_eq!(node["image"].as_str().unwrap(), "terminated.exe");
            }
            "ImageLoadedEvent" => {
                assert_eq!(node["time"].as_str().unwrap(), "2020-06-01T00:01:01Z");
                assert_eq!(node["agentName"].as_str().unwrap(), "agent");
                assert_eq!(node["agentId"].as_str().unwrap(), "agent_id");
                assert_eq!(node["processGuid"].as_str().unwrap(), "guid");
                assert_eq!(node["imageLoaded"].as_str().unwrap(), "loaded.dll");
                assert!(node["signed"].as_bool().unwrap());
            }
            "FileCreateEvent" => {
                assert_eq!(
                    node["time"].as_str().unwrap(),
                    "2023-11-16T15:03:45.291779203Z"
                );
                assert_eq!(node["agentName"].as_str().unwrap(), "agent");
                assert_eq!(node["agentId"].as_str().unwrap(), "agent_id");
                assert_eq!(node["processGuid"].as_str().unwrap(), "guid");
                assert_eq!(node["targetFilename"].as_str().unwrap(), "created.txt");
            }
            "RegistryValueSetEvent" => {
                assert_eq!(
                    node["time"].as_str().unwrap(),
                    "2023-11-16T15:03:45.291779203Z"
                );
                assert_eq!(node["agentName"].as_str().unwrap(), "agent");
                assert_eq!(node["agentId"].as_str().unwrap(), "agent_id");
                assert_eq!(node["processGuid"].as_str().unwrap(), "guid");
                assert_eq!(node["eventType"].as_str().unwrap(), "set");
                assert_eq!(
                    node["targetObject"].as_str().unwrap(),
                    "HKLM\\Software\\Key"
                );
            }
            "RegistryKeyValueRenameEvent" => {
                assert_eq!(
                    node["time"].as_str().unwrap(),
                    "2023-11-16T15:03:45.291779203Z"
                );
                assert_eq!(node["agentName"].as_str().unwrap(), "agent");
                assert_eq!(node["agentId"].as_str().unwrap(), "agent_id");
                assert_eq!(node["processGuid"].as_str().unwrap(), "guid");
                assert_eq!(node["eventType"].as_str().unwrap(), "rename");
                assert_eq!(node["newName"].as_str().unwrap(), "HKLM\\Software\\New");
            }
            "FileCreateStreamHashEvent" => {
                assert_eq!(
                    node["time"].as_str().unwrap(),
                    "2023-11-16T15:03:45.291779203Z"
                );
                assert_eq!(node["agentName"].as_str().unwrap(), "agent");
                assert_eq!(node["agentId"].as_str().unwrap(), "agent_id");
                assert_eq!(node["processGuid"].as_str().unwrap(), "guid");
                assert_eq!(node["targetFilename"].as_str().unwrap(), "stream.log");
                assert_eq!(node["contents"].as_str().unwrap(), "stream-bytes");
            }
            "PipeEventEvent" => {
                assert_eq!(
                    node["time"].as_str().unwrap(),
                    "2023-11-16T15:03:45.291779203Z"
                );
                assert_eq!(node["agentName"].as_str().unwrap(), "agent");
                assert_eq!(node["agentId"].as_str().unwrap(), "agent_id");
                assert_eq!(node["processGuid"].as_str().unwrap(), "guid");
                assert_eq!(node["eventType"].as_str().unwrap(), "create");
                assert_eq!(node["pipeName"].as_str().unwrap(), "\\\\pipe\\\\pipe");
            }
            "DnsEventEvent" => {
                assert_eq!(
                    node["time"].as_str().unwrap(),
                    "2023-11-16T15:03:45.291779203Z"
                );
                assert_eq!(node["agentName"].as_str().unwrap(), "agent");
                assert_eq!(node["agentId"].as_str().unwrap(), "agent_id");
                assert_eq!(node["processGuid"].as_str().unwrap(), "guid");
                assert_eq!(node["queryName"].as_str().unwrap(), "example.com");
                assert_eq!(node["queryStatus"].as_str().unwrap(), "0");
            }
            "FileDeleteEvent" => {
                assert_eq!(
                    node["time"].as_str().unwrap(),
                    "2023-11-16T15:03:45.291779203Z"
                );
                assert_eq!(node["agentName"].as_str().unwrap(), "agent");
                assert_eq!(node["agentId"].as_str().unwrap(), "agent_id");
                assert_eq!(node["processGuid"].as_str().unwrap(), "guid");
                assert_eq!(node["targetFilename"].as_str().unwrap(), "deleted.txt");
                assert!(node["archived"].as_bool().unwrap());
            }
            "ProcessTamperingEvent" => {
                assert_eq!(
                    node["time"].as_str().unwrap(),
                    "2023-11-16T15:03:45.291779203Z"
                );
                assert_eq!(node["agentName"].as_str().unwrap(), "agent");
                assert_eq!(node["agentId"].as_str().unwrap(), "agent_id");
                assert_eq!(node["processGuid"].as_str().unwrap(), "guid");
                assert_eq!(node["tamperType"].as_str().unwrap(), "suspend");
                assert_eq!(node["image"].as_str().unwrap(), "proc.exe");
            }
            "FileDeleteDetectedEvent" => {
                assert_eq!(
                    node["time"].as_str().unwrap(),
                    "2023-11-16T15:03:45.291779203Z"
                );
                assert_eq!(node["agentName"].as_str().unwrap(), "agent");
                assert_eq!(node["agentId"].as_str().unwrap(), "agent_id");
                assert_eq!(node["processGuid"].as_str().unwrap(), "guid");
                assert_eq!(node["targetFilename"].as_str().unwrap(), "deleted.txt");
                assert!(node["isExecutable"].as_bool().unwrap());
            }
            _ => {}
        }
    }
    assert_eq!(seen.len(), expected_types.len());
    for expected in expected_types {
        assert!(
            seen.contains(expected),
            "Missing sysmon event type {expected}"
        );
    }
    mock.assert_async().await;
}

#[tokio::test]
async fn sysmon_events_local_cases() {
    for case in EVENT_CASES {
        run_local_event_query(case.setup, case.query, case.expected).await;
        let same_cursor_query = make_same_cursor_query(case.query);
        run_local_error_query(&same_cursor_query, "cannot use both `after` and `before`").await;
        let after_last_query = make_after_last_query(case.query);
        run_local_error_query(
            &after_last_query,
            "'after' and 'last' cannot be specified simultaneously",
        )
        .await;
        let before_first_query = make_before_first_query(case.query);
        run_local_error_query(
            &before_first_query,
            "'before' and 'first' cannot be specified simultaneously",
        )
        .await;
        let out_of_range_after_query = make_out_of_range_after_query(case.query);
        run_local_error_query(&out_of_range_after_query, "invalid cursor").await;
        let out_of_range_before_query = make_out_of_range_before_query(case.query);
        run_local_error_query(&out_of_range_before_query, "invalid cursor").await;
    }
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn sysmon_events_cluster_cases() {
    for case in CLUSTER_EVENT_CASES {
        run_cluster_event_query(case.query, case.expected, case.peer_response).await;
        let same_cursor_query = make_same_cursor_query(case.query);
        run_local_error_query(&same_cursor_query, "cannot use both `after` and `before`").await;
        let after_last_query = make_after_last_query(case.query);
        run_local_error_query(
            &after_last_query,
            "'after' and 'last' cannot be specified simultaneously",
        )
        .await;
        let before_first_query = make_before_first_query(case.query);
        run_local_error_query(
            &before_first_query,
            "'before' and 'first' cannot be specified simultaneously",
        )
        .await;
        let out_of_range_after_query = make_out_of_range_after_query(case.query);
        run_local_error_query(&out_of_range_after_query, "invalid cursor").await;
        let out_of_range_before_query = make_out_of_range_before_query(case.query);
        run_local_error_query(&out_of_range_before_query, "invalid cursor").await;
    }
}

#[tokio::test]
async fn sysmon_search_local_cases() {
    for case in SEARCH_CASES {
        run_local_event_query(case.setup, case.query, case.expected).await;
    }
}

#[tokio::test]
async fn sysmon_search_local_empty_cases() {
    for case in SEARCH_EMPTY_CASES {
        run_local_event_query(case.setup, case.query, case.expected).await;
    }
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn sysmon_search_cluster_cases() {
    for case in SEARCH_CLUSTER_CASES {
        run_cluster_event_query(case.query, case.expected, case.peer_response).await;
    }
}

struct EventCase {
    query: &'static str,
    expected: &'static str,
    setup: fn(&TestSchema),
}

#[cfg(feature = "cluster")]
struct ClusterEventCase {
    query: &'static str,
    expected: &'static str,
    peer_response: &'static str,
}

struct SearchCase {
    query: &'static str,
    expected: &'static str,
    setup: fn(&TestSchema),
}

#[cfg(feature = "cluster")]
struct SearchClusterCase {
    query: &'static str,
    expected: &'static str,
    peer_response: &'static str,
}

const EVENT_CASES: &[EventCase] = &[
    EventCase {
        query: r#"
    {
        processCreateEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    agentId
                    agentName
                    processGuid
                    processId
                    time
                }
            }
        }
    }"#,
        expected: "{processCreateEvents: {edges: [{node: {agentId: \"pc-agent_id\", agentName: \"pc-agent\", processGuid: \"guid\", processId: \"1234\", time: \"2020-01-01T00:00:01Z\"}}]}}",
        setup: setup_process_create,
    },
    EventCase {
        query: r#"
    {
        fileCreateTimeEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    agentId
                    agentName
                    processGuid
                    processId
                    time
                }
            }
        }
    }"#,
        expected: "{fileCreateTimeEvents: {edges: [{node: {agentId: \"agent_id\", agentName: \"agent\", processGuid: \"guid\", processId: \"123\", time: \"2020-01-01T00:00:01Z\"}}]}}",
        setup: setup_file_create_time,
    },
    EventCase {
        query: r#"
    {
        networkConnectEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    agentId
                    agentName
                    processGuid
                    processId
                    time
                }
            }
        }
    }"#,
        expected: "{networkConnectEvents: {edges: [{node: {agentId: \"agent_id\", agentName: \"agent\", processGuid: \"guid\", processId: \"1\", time: \"2020-01-01T00:00:01Z\"}}]}}",
        setup: setup_network_connect,
    },
    EventCase {
        query: r#"
    {
        processTerminateEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    agentId
                    agentName
                    processGuid
                    processId
                    time
                }
            }
        }
    }"#,
        expected: "{processTerminateEvents: {edges: [{node: {agentId: \"agent_id\", agentName: \"agent\", processGuid: \"guid\", processId: \"77\", time: \"2020-01-01T00:00:01Z\"}}]}}",
        setup: setup_process_terminate,
    },
    EventCase {
        query: r#"
    {
        imageLoadEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    agentId
                    agentName
                    processGuid
                    processId
                    time
                }
            }
        }
    }"#,
        expected: "{imageLoadEvents: {edges: [{node: {agentId: \"agent_id\", agentName: \"agent\", processGuid: \"guid\", processId: \"99\", time: \"2020-01-01T00:00:01Z\"}}]}}",
        setup: setup_image_load,
    },
    EventCase {
        query: r#"
    {
        fileCreateEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    agentId
                    agentName
                    processGuid
                    processId
                    time
                }
            }
        }
    }"#,
        expected: "{fileCreateEvents: {edges: [{node: {agentId: \"agent_id\", agentName: \"agent\", processGuid: \"guid\", processId: \"42\", time: \"2020-01-01T00:00:01Z\"}}]}}",
        setup: setup_file_create,
    },
    EventCase {
        query: r#"
    {
        registryValueSetEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    agentId
                    agentName
                    processGuid
                    processId
                    time
                }
            }
        }
    }"#,
        expected: "{registryValueSetEvents: {edges: [{node: {agentId: \"agent_id\", agentName: \"agent\", processGuid: \"guid\", processId: \"8\", time: \"2020-01-01T00:00:01Z\"}}]}}",
        setup: setup_registry_value_set,
    },
    EventCase {
        query: r#"
    {
        registryKeyRenameEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    agentId
                    agentName
                    processGuid
                    processId
                    time
                }
            }
        }
    }"#,
        expected: "{registryKeyRenameEvents: {edges: [{node: {agentId: \"agent_id\", agentName: \"agent\", processGuid: \"guid\", processId: \"8\", time: \"2020-01-01T00:00:01Z\"}}]}}",
        setup: setup_registry_key_rename,
    },
    EventCase {
        query: r#"
    {
        fileCreateStreamHashEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    agentId
                    agentName
                    processGuid
                    processId
                    time
                }
            }
        }
    }"#,
        expected: "{fileCreateStreamHashEvents: {edges: [{node: {agentId: \"agent_id\", agentName: \"agent\", processGuid: \"guid\", processId: \"9\", time: \"2020-01-01T00:00:01Z\"}}]}}",
        setup: setup_file_create_stream_hash,
    },
    EventCase {
        query: r#"
    {
        pipeEventEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    agentId
                    agentName
                    processGuid
                    processId
                    time
                }
            }
        }
    }"#,
        expected: "{pipeEventEvents: {edges: [{node: {agentId: \"agent_id\", agentName: \"agent\", processGuid: \"guid\", processId: \"11\", time: \"2020-01-01T00:00:01Z\"}}]}}",
        setup: setup_pipe_event,
    },
    EventCase {
        query: r#"
    {
        dnsQueryEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    agentId
                    agentName
                    processGuid
                    processId
                    time
                }
            }
        }
    }"#,
        expected: "{dnsQueryEvents: {edges: [{node: {agentId: \"agent_id\", agentName: \"agent\", processGuid: \"guid\", processId: \"12\", time: \"2020-01-01T00:00:01Z\"}}]}}",
        setup: setup_dns_query,
    },
    EventCase {
        query: r#"
    {
        fileDeleteEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    agentId
                    agentName
                    processGuid
                    processId
                    time
                }
            }
        }
    }"#,
        expected: "{fileDeleteEvents: {edges: [{node: {agentId: \"agent_id\", agentName: \"agent\", processGuid: \"guid\", processId: \"13\", time: \"2020-01-01T00:00:01Z\"}}]}}",
        setup: setup_file_delete,
    },
    EventCase {
        query: r#"
    {
        processTamperEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    agentId
                    agentName
                    processGuid
                    processId
                    time
                }
            }
        }
    }"#,
        expected: "{processTamperEvents: {edges: [{node: {agentId: \"agent_id\", agentName: \"agent\", processGuid: \"guid\", processId: \"14\", time: \"2020-01-01T00:00:01Z\"}}]}}",
        setup: setup_process_tamper,
    },
    EventCase {
        query: r#"
    {
        fileDeleteDetectedEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    agentId
                    agentName
                    processGuid
                    processId
                    time
                }
            }
        }
    }"#,
        expected: "{fileDeleteDetectedEvents: {edges: [{node: {agentId: \"agent_id\", agentName: \"agent\", processGuid: \"guid\", processId: \"15\", time: \"2020-01-01T00:00:01Z\"}}]}}",
        setup: setup_file_delete_detected,
    },
];

#[cfg(feature = "cluster")]
const CLUSTER_EVENT_CASES: &[ClusterEventCase] = &[
    ClusterEventCase {
        query: r#"
    {
        processCreateEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    agentId
                    agentName
                    processGuid
                    processId
                    time
                }
            }
        }
    }"#,
        expected: "{processCreateEvents: {edges: [{node: {agentId: \"pc-agent_id\", agentName: \"pc-agent\", processGuid: \"guid\", processId: \"1234\", time: \"2023-11-16T15:03:45.291779203Z\"}}]}}",
        peer_response: r#"
    {
        "data": {
            "processCreateEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "agentName": "pc-agent",
                            "agentId": "pc-agent_id",
                            "processGuid": "guid",
                            "processId": "1234",
                            "image": "proc.exe",
                            "fileVersion": "1.0",
                            "description": "desc",
                            "product": "product",
                            "company": "company",
                            "originalFileName": "proc.exe",
                            "commandLine": "proc.exe /S",
                            "currentDirectory": "C:\\",
                            "user": "user",
                            "logonGuid": "logon_guid",
                            "logonId": "99",
                            "terminalSessionId": "1",
                            "integrityLevel": "high",
                            "hashes": ["SHA256=abc"],
                            "parentProcessGuid": "parent_guid",
                            "parentProcessId": "4321",
                            "parentImage": "parent.exe",
                            "parentCommandLine": "parent.exe",
                            "parentUser": "parent_user"
                        }
                    }
                ]
            }
        }
    }
    "#,
    },
    ClusterEventCase {
        query: r#"
    {
        fileCreateTimeEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    agentId
                    agentName
                    processGuid
                    processId
                    time
                }
            }
        }
    }"#,
        expected: "{fileCreateTimeEvents: {edges: [{node: {agentId: \"agent_id\", agentName: \"agent\", processGuid: \"guid\", processId: \"123\", time: \"2023-11-16T15:03:45.291779203Z\"}}]}}",
        peer_response: r#"
    {
        "data": {
            "fileCreateTimeEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "agentName": "agent",
                            "agentId": "agent_id",
                            "processGuid": "guid",
                            "processId": "123",
                            "image": "proc.exe",
                            "targetFilename": "time.log",
                            "creationUtcTime": "2023-11-16T15:03:45.291779203+00:00",
                            "previousCreationUtcTime": "2023-11-16T15:03:35.291779203+00:00",
                            "user": "user"
                        }
                    }
                ]
            }
        }
    }
    "#,
    },
    ClusterEventCase {
        query: r#"
    {
        networkConnectEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    agentId
                    agentName
                    processGuid
                    processId
                    time
                }
            }
        }
    }"#,
        expected: "{networkConnectEvents: {edges: [{node: {agentId: \"agent_id\", agentName: \"agent\", processGuid: \"guid\", processId: \"1\", time: \"2023-11-16T15:03:45.291779203Z\"}}]}}",
        peer_response: r#"
    {
        "data": {
            "networkConnectEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "agentName": "agent",
                            "agentId": "agent_id",
                            "processGuid": "guid",
                            "processId": "1",
                            "image": "proc.exe",
                            "user": "user",
                            "protocol": "TCP",
                            "initiated": true,
                            "sourceIsIpv6": false,
                            "sourceIp": "192.0.2.1",
                            "sourceHostname": "src-host",
                            "sourcePort": 1234,
                            "sourcePortName": "src",
                            "destinationIsIpv6": false,
                            "destinationIp": "192.0.2.2",
                            "destinationHostname": "dst-host",
                            "destinationPort": 4321,
                            "destinationPortName": "dst"
                        }
                    }
                ]
            }
        }
    }
    "#,
    },
    ClusterEventCase {
        query: r#"
    {
        processTerminateEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    agentId
                    agentName
                    processGuid
                    processId
                    time
                }
            }
        }
    }"#,
        expected: "{processTerminateEvents: {edges: [{node: {agentId: \"agent_id\", agentName: \"agent\", processGuid: \"guid\", processId: \"77\", time: \"2023-11-16T15:03:45.291779203Z\"}}]}}",
        peer_response: r#"
    {
        "data": {
            "processTerminateEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "agentName": "agent",
                            "agentId": "agent_id",
                            "processGuid": "guid",
                            "processId": "77",
                            "image": "terminated.exe",
                            "user": "user"
                        }
                    }
                ]
            }
        }
    }
    "#,
    },
    ClusterEventCase {
        query: r#"
    {
        imageLoadEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    agentId
                    agentName
                    processGuid
                    processId
                    time
                }
            }
        }
    }"#,
        expected: "{imageLoadEvents: {edges: [{node: {agentId: \"agent_id\", agentName: \"agent\", processGuid: \"guid\", processId: \"99\", time: \"2020-06-01T00:01:01Z\"}}]}}",
        peer_response: r#"
    {
        "data": {
            "imageLoadEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2020-06-01T00:01:01+00:00",
                            "agentName": "agent",
                            "agentId": "agent_id",
                            "processGuid": "guid",
                            "processId": "99",
                            "image": "proc.exe",
                            "imageLoaded": "loaded.dll",
                            "fileVersion": "1.0.0",
                            "description": "desc",
                            "product": "product",
                            "company": "company",
                            "originalFileName": "loaded.dll",
                            "hashes": ["SHA256=123"],
                            "signed": true,
                            "signature": "signature",
                            "signatureStatus": "Valid",
                            "user": "user"
                        }
                    }
                ]
            }
        }
    }
    "#,
    },
    ClusterEventCase {
        query: r#"
    {
        fileCreateEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    agentId
                    agentName
                    processGuid
                    processId
                    time
                }
            }
        }
    }"#,
        expected: "{fileCreateEvents: {edges: [{node: {agentId: \"agent_id\", agentName: \"agent\", processGuid: \"guid\", processId: \"42\", time: \"2023-11-16T15:03:45.291779203Z\"}}]}}",
        peer_response: r#"
    {
        "data": {
            "fileCreateEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "agentName": "agent",
                            "agentId": "agent_id",
                            "processGuid": "guid",
                            "processId": "42",
                            "image": "proc.exe",
                            "targetFilename": "created.txt",
                            "creationUtcTime": "2023-11-16T15:03:45.291779203+00:00",
                            "user": "user"
                        }
                    }
                ]
            }
        }
    }
    "#,
    },
    ClusterEventCase {
        query: r#"
    {
        registryValueSetEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    agentId
                    agentName
                    processGuid
                    processId
                    time
                }
            }
        }
    }"#,
        expected: "{registryValueSetEvents: {edges: [{node: {agentId: \"agent_id\", agentName: \"agent\", processGuid: \"guid\", processId: \"44\", time: \"2023-11-16T15:03:45.291779203Z\"}}]}}",
        peer_response: r#"
    {
        "data": {
            "registryValueSetEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "agentName": "agent",
                            "agentId": "agent_id",
                            "eventType": "set",
                            "processGuid": "guid",
                            "processId": "44",
                            "image": "proc.exe",
                            "targetObject": "HKLM\\Software\\Key",
                            "details": "value=1",
                            "user": "user"
                        }
                    }
                ]
            }
        }
    }
    "#,
    },
    ClusterEventCase {
        query: r#"
    {
        registryKeyRenameEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    agentId
                    agentName
                    processGuid
                    processId
                    time
                }
            }
        }
    }"#,
        expected: "{registryKeyRenameEvents: {edges: [{node: {agentId: \"agent_id\", agentName: \"agent\", processGuid: \"guid\", processId: \"45\", time: \"2023-11-16T15:03:45.291779203Z\"}}]}}",
        peer_response: r#"
    {
        "data": {
            "registryKeyRenameEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "agentName": "agent",
                            "agentId": "agent_id",
                            "eventType": "rename",
                            "processGuid": "guid",
                            "processId": "45",
                            "image": "proc.exe",
                            "targetObject": "HKLM\\Software\\Old",
                            "newName": "HKLM\\Software\\New",
                            "user": "user"
                        }
                    }
                ]
            }
        }
    }
    "#,
    },
    ClusterEventCase {
        query: r#"
    {
        fileCreateStreamHashEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    agentId
                    agentName
                    processGuid
                    processId
                    time
                }
            }
        }
    }"#,
        expected: "{fileCreateStreamHashEvents: {edges: [{node: {agentId: \"agent_id\", agentName: \"agent\", processGuid: \"guid\", processId: \"9\", time: \"2023-11-16T15:03:45.291779203Z\"}}]}}",
        peer_response: r#"
    {
        "data": {
            "fileCreateStreamHashEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "agentName": "agent",
                            "agentId": "agent_id",
                            "processGuid": "guid",
                            "processId": "9",
                            "image": "proc.exe",
                            "targetFilename": "stream.log",
                            "creationUtcTime": "2023-11-16T15:03:45.291779203+00:00",
                            "hash": ["SHA256=stream"],
                            "contents": "stream-bytes",
                            "user": "user"
                        }
                    }
                ]
            }
        }
    }
    "#,
    },
    ClusterEventCase {
        query: r#"
    {
        pipeEventEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    agentId
                    agentName
                    processGuid
                    processId
                    time
                }
            }
        }
    }"#,
        expected: "{pipeEventEvents: {edges: [{node: {agentId: \"agent_id\", agentName: \"agent\", processGuid: \"guid\", processId: \"47\", time: \"2023-11-16T15:03:45.291779203Z\"}}]}}",
        peer_response: r#"
    {
        "data": {
            "pipeEventEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "agentName": "agent",
                            "agentId": "agent_id",
                            "eventType": "create",
                            "processGuid": "guid",
                            "processId": "47",
                            "pipeName": "\\\\pipe\\\\pipe",
                            "image": "proc.exe",
                            "user": "user"
                        }
                    }
                ]
            }
        }
    }
    "#,
    },
    ClusterEventCase {
        query: r#"
    {
        dnsQueryEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    agentId
                    agentName
                    processGuid
                    processId
                    time
                }
            }
        }
    }"#,
        expected: "{dnsQueryEvents: {edges: [{node: {agentId: \"agent_id\", agentName: \"agent\", processGuid: \"guid\", processId: \"12\", time: \"2023-11-16T15:03:45.291779203Z\"}}]}}",
        peer_response: r#"
    {
        "data": {
            "dnsQueryEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "agentName": "agent",
                            "agentId": "agent_id",
                            "processGuid": "guid",
                            "processId": "12",
                            "queryName": "example.com",
                            "queryStatus": "0",
                            "queryResults": ["93.184.216.34"],
                            "image": "proc.exe",
                            "user": "user"
                        }
                    }
                ]
            }
        }
    }
    "#,
    },
    ClusterEventCase {
        query: r#"
    {
        fileDeleteEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    agentId
                    agentName
                    processGuid
                    processId
                    time
                }
            }
        }
    }"#,
        expected: "{fileDeleteEvents: {edges: [{node: {agentId: \"agent_id\", agentName: \"agent\", processGuid: \"guid\", processId: \"49\", time: \"2023-11-16T15:03:45.291779203Z\"}}]}}",
        peer_response: r#"
    {
        "data": {
            "fileDeleteEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "agentName": "agent",
                            "agentId": "agent_id",
                            "processGuid": "guid",
                            "processId": "49",
                            "user": "user",
                            "image": "proc.exe",
                            "targetFilename": "deleted.txt",
                            "hashes": ["SHA256=deadbeef"],
                            "isExecutable": false,
                            "archived": true
                        }
                    }
                ]
            }
        }
    }
    "#,
    },
    ClusterEventCase {
        query: r#"
    {
        processTamperEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    agentId
                    agentName
                    processGuid
                    processId
                    time
                }
            }
        }
    }"#,
        expected: "{processTamperEvents: {edges: [{node: {agentId: \"agent_id\", agentName: \"agent\", processGuid: \"guid\", processId: \"50\", time: \"2023-11-16T15:03:45.291779203Z\"}}]}}",
        peer_response: r#"
    {
        "data": {
            "processTamperEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "agentName": "agent",
                            "agentId": "agent_id",
                            "processGuid": "guid",
                            "processId": "50",
                            "image": "proc.exe",
                            "tamperType": "suspend",
                            "user": "user"
                        }
                    }
                ]
            }
        }
    }
    "#,
    },
    ClusterEventCase {
        query: r#"
    {
        fileDeleteDetectedEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    agentId
                    agentName
                    processGuid
                    processId
                    time
                }
            }
        }
    }"#,
        expected: "{fileDeleteDetectedEvents: {edges: [{node: {agentId: \"agent_id\", agentName: \"agent\", processGuid: \"guid\", processId: \"51\", time: \"2023-11-16T15:03:45.291779203Z\"}}]}}",
        peer_response: r#"
    {
        "data": {
            "fileDeleteDetectedEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "agentName": "agent",
                            "agentId": "agent_id",
                            "processGuid": "guid",
                            "processId": "51",
                            "user": "user",
                            "image": "proc.exe",
                            "targetFilename": "deleted.txt",
                            "hashes": ["SHA256=deadbeef"],
                            "isExecutable": true
                        }
                    }
                ]
            }
        }
    }
    "#,
    },
];

const SEARCH_CASES: &[SearchCase] = &[
    SearchCase {
        query: r#"
    {
        searchProcessCreateEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchProcessCreateEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}",
        setup: setup_search_process_create,
    },
    SearchCase {
        query: r#"
    {
        searchFileCreateTimeEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchFileCreateTimeEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}",
        setup: setup_search_file_create_time,
    },
    SearchCase {
        query: r#"
    {
        searchNetworkConnectEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchNetworkConnectEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}",
        setup: setup_search_network_connect,
    },
    SearchCase {
        query: r#"
    {
        searchProcessTerminateEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchProcessTerminateEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}",
        setup: setup_search_process_terminate,
    },
    SearchCase {
        query: r#"
    {
        searchImageLoadEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchImageLoadEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}",
        setup: setup_search_image_load,
    },
    SearchCase {
        query: r#"
    {
        searchFileCreateEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchFileCreateEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}",
        setup: setup_search_file_create,
    },
    SearchCase {
        query: r#"
    {
        searchRegistryValueSetEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchRegistryValueSetEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}",
        setup: setup_search_registry_value_set,
    },
    SearchCase {
        query: r#"
    {
        searchRegistryKeyRenameEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchRegistryKeyRenameEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}",
        setup: setup_search_registry_key_rename,
    },
    SearchCase {
        query: r#"
    {
        searchFileCreateStreamHashEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchFileCreateStreamHashEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}",
        setup: setup_search_file_create_stream_hash,
    },
    SearchCase {
        query: r#"
    {
        searchPipeEventEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchPipeEventEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}",
        setup: setup_search_pipe_event,
    },
    SearchCase {
        query: r#"
    {
        searchDnsQueryEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchDnsQueryEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}",
        setup: setup_search_dns_query,
    },
    SearchCase {
        query: r#"
    {
        searchFileDeleteEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchFileDeleteEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}",
        setup: setup_search_file_delete,
    },
    SearchCase {
        query: r#"
    {
        searchProcessTamperEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchProcessTamperEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}",
        setup: setup_search_process_tamper,
    },
    SearchCase {
        query: r#"
    {
        searchFileDeleteDetectedEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchFileDeleteDetectedEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}",
        setup: setup_search_file_delete_detected,
    },
];

const SEARCH_EMPTY_CASES: &[SearchCase] = &[
    SearchCase {
        query: r#"
    {
        searchProcessCreateEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "no-match"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchProcessCreateEvents: []}",
        setup: setup_search_process_create,
    },
    SearchCase {
        query: r#"
    {
        searchFileCreateTimeEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "no-match"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchFileCreateTimeEvents: []}",
        setup: setup_search_file_create_time,
    },
    SearchCase {
        query: r#"
    {
        searchNetworkConnectEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "no-match"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchNetworkConnectEvents: []}",
        setup: setup_search_network_connect,
    },
    SearchCase {
        query: r#"
    {
        searchProcessTerminateEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "no-match"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchProcessTerminateEvents: []}",
        setup: setup_search_process_terminate,
    },
    SearchCase {
        query: r#"
    {
        searchImageLoadEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "no-match"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchImageLoadEvents: []}",
        setup: setup_search_image_load,
    },
    SearchCase {
        query: r#"
    {
        searchFileCreateEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "no-match"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchFileCreateEvents: []}",
        setup: setup_search_file_create,
    },
    SearchCase {
        query: r#"
    {
        searchRegistryValueSetEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "no-match"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchRegistryValueSetEvents: []}",
        setup: setup_search_registry_value_set,
    },
    SearchCase {
        query: r#"
    {
        searchRegistryKeyRenameEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "no-match"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchRegistryKeyRenameEvents: []}",
        setup: setup_search_registry_key_rename,
    },
    SearchCase {
        query: r#"
    {
        searchFileCreateStreamHashEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "no-match"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchFileCreateStreamHashEvents: []}",
        setup: setup_search_file_create_stream_hash,
    },
    SearchCase {
        query: r#"
    {
        searchPipeEventEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "no-match"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchPipeEventEvents: []}",
        setup: setup_search_pipe_event,
    },
    SearchCase {
        query: r#"
    {
        searchDnsQueryEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "no-match"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchDnsQueryEvents: []}",
        setup: setup_search_dns_query,
    },
    SearchCase {
        query: r#"
    {
        searchFileDeleteEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "no-match"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchFileDeleteEvents: []}",
        setup: setup_search_file_delete,
    },
    SearchCase {
        query: r#"
    {
        searchProcessTamperEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "no-match"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchProcessTamperEvents: []}",
        setup: setup_search_process_tamper,
    },
    SearchCase {
        query: r#"
    {
        searchFileDeleteDetectedEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "no-match"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchFileDeleteDetectedEvents: []}",
        setup: setup_search_file_delete_detected,
    },
];

#[cfg(feature = "cluster")]
const SEARCH_CLUSTER_CASES: &[SearchClusterCase] = &[
    SearchClusterCase {
        query: r#"
    {
        searchProcessCreateEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchProcessCreateEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}",
        peer_response: r#"
    {
        "data": {
            "searchProcessCreateEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
        }
    }
    "#,
    },
    SearchClusterCase {
        query: r#"
    {
        searchFileCreateTimeEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchFileCreateTimeEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}",
        peer_response: r#"
    {
        "data": {
            "searchFileCreateTimeEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
        }
    }
    "#,
    },
    SearchClusterCase {
        query: r#"
    {
        searchNetworkConnectEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchNetworkConnectEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}",
        peer_response: r#"
    {
        "data": {
            "searchNetworkConnectEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
        }
    }
    "#,
    },
    SearchClusterCase {
        query: r#"
    {
        searchProcessTerminateEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchProcessTerminateEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}",
        peer_response: r#"
    {
        "data": {
            "searchProcessTerminateEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
        }
    }
    "#,
    },
    SearchClusterCase {
        query: r#"
    {
        searchImageLoadEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchImageLoadEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}",
        peer_response: r#"
    {
        "data": {
            "searchImageLoadEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
        }
    }
    "#,
    },
    SearchClusterCase {
        query: r#"
    {
        searchFileCreateEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchFileCreateEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}",
        peer_response: r#"
    {
        "data": {
            "searchFileCreateEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
        }
    }
    "#,
    },
    SearchClusterCase {
        query: r#"
    {
        searchRegistryValueSetEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchRegistryValueSetEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}",
        peer_response: r#"
    {
        "data": {
            "searchRegistryValueSetEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
        }
    }
    "#,
    },
    SearchClusterCase {
        query: r#"
    {
        searchRegistryKeyRenameEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchRegistryKeyRenameEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}",
        peer_response: r#"
    {
        "data": {
            "searchRegistryKeyRenameEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
        }
    }
    "#,
    },
    SearchClusterCase {
        query: r#"
    {
        searchFileCreateStreamHashEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchFileCreateStreamHashEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}",
        peer_response: r#"
    {
        "data": {
            "searchFileCreateStreamHashEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
        }
    }
    "#,
    },
    SearchClusterCase {
        query: r#"
    {
        searchPipeEventEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchPipeEventEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}",
        peer_response: r#"
    {
        "data": {
            "searchPipeEventEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
        }
    }
    "#,
    },
    SearchClusterCase {
        query: r#"
    {
        searchDnsQueryEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchDnsQueryEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}",
        peer_response: r#"
    {
        "data": {
            "searchDnsQueryEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
        }
    }
    "#,
    },
    SearchClusterCase {
        query: r#"
    {
        searchFileDeleteEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchFileDeleteEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}",
        peer_response: r#"
    {
        "data": {
            "searchFileDeleteEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
        }
    }
    "#,
    },
    SearchClusterCase {
        query: r#"
    {
        searchProcessTamperEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchProcessTamperEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}",
        peer_response: r#"
    {
        "data": {
            "searchProcessTamperEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
        }
    }
    "#,
    },
    SearchClusterCase {
        query: r#"
    {
        searchFileDeleteDetectedEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#,
        expected: "{searchFileDeleteDetectedEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}",
        peer_response: r#"
    {
        "data": {
            "searchFileDeleteDetectedEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
        }
    }
    "#,
    },
];

#[tokio::test]
async fn sysmon_connection_pagination_after_first_sets_has_previous_page() {
    let schema = TestSchema::new();
    let sensor = "src1";
    let base_ts = FIXED_SYSMON_PAGINATION_BASE_TIMESTAMP_NANOS;
    let step = 1_000_000_000; // 1 second

    // Insert multiple events to test pagination
    let process_create_store = schema.db.process_create_store().unwrap();
    for i in 0..5 {
        insert_process_create_event(&process_create_store, sensor, base_ts + step * i);
    }

    // First, get some initial results to obtain a cursor
    let query_first = r#"
    {
        sysmonEvents(
            filter: {
                sensor: "src1",
                time: { start: "2024-01-01T00:00:00Z", end: "2024-01-01T00:10:00Z" }
            },
            first: 2
        ) {
            pageInfo {
                hasPreviousPage
                hasNextPage
            }
            edges {
                cursor
                node {
                    __typename
                    ... on ProcessCreateEvent { time }
                }
            }
        }
    }"#;

    let res = schema.execute(query_first).await;
    assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
    let data = res.data.into_json().unwrap();
    let edges = data["sysmonEvents"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 2);
    let first_cursor = edges[0]["cursor"].as_str().unwrap();

    // Now test pagination with after cursor
    let query_after = format!(
        r#"
    {{
        sysmonEvents(
            filter: {{
                sensor: "src1",
                time: {{ start: "2024-01-01T00:00:00Z", end: "2024-01-01T00:10:00Z" }}
            }},
            after: "{first_cursor}",
            first: 2
        ) {{
            pageInfo {{
                hasPreviousPage
                hasNextPage
            }}
            edges {{
                cursor
                node {{
                    __typename
                    ... on ProcessCreateEvent {{ time }}
                }}
            }}
        }}
    }}"#
    );

    let res = schema.execute(&query_after).await;
    assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
    let data = res.data.into_json().unwrap();
    let page_info = &data["sysmonEvents"]["pageInfo"];

    // Assert that hasPreviousPage is true when using after cursor
    assert!(
        page_info["hasPreviousPage"].as_bool().unwrap(),
        "hasPreviousPage should be true when using after cursor with first"
    );
}

#[tokio::test]
async fn sysmon_connection_pagination_before_last_sets_has_next_page() {
    let schema = TestSchema::new();
    let sensor = "src1";
    let base_ts = FIXED_SYSMON_PAGINATION_BASE_TIMESTAMP_NANOS;
    let step = 1_000_000_000; // 1 second

    // Insert multiple events to test pagination
    let process_create_store = schema.db.process_create_store().unwrap();
    for i in 0..5 {
        insert_process_create_event(&process_create_store, sensor, base_ts + step * i);
    }

    // First, get some initial results to obtain a cursor
    let query_first = r#"
    {
        sysmonEvents(
            filter: {
                sensor: "src1",
                time: { start: "2024-01-01T00:00:00Z", end: "2024-01-01T00:10:00Z" }
            },
            last: 2
        ) {
            pageInfo {
                hasPreviousPage
                hasNextPage
            }
            edges {
                cursor
                node {
                    __typename
                    ... on ProcessCreateEvent { time }
                }
            }
        }
    }"#;

    let res = schema.execute(query_first).await;
    assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
    let data = res.data.into_json().unwrap();
    let edges = data["sysmonEvents"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 2);
    let last_cursor = edges[edges.len() - 1]["cursor"].as_str().unwrap();

    // Now test pagination with before cursor
    let query_before = format!(
        r#"
    {{
        sysmonEvents(
            filter: {{
                sensor: "src1",
                time: {{ start: "2024-01-01T00:00:00Z", end: "2024-01-01T00:10:00Z" }}
            }},
            before: "{last_cursor}",
            last: 2
        ) {{
            pageInfo {{
                hasPreviousPage
                hasNextPage
            }}
            edges {{
                cursor
                node {{
                    __typename
                    ... on ProcessCreateEvent {{ time }}
                }}
            }}
        }}
    }}"#
    );

    let res = schema.execute(&query_before).await;
    assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
    let data = res.data.into_json().unwrap();
    let page_info = &data["sysmonEvents"]["pageInfo"];

    // Assert that hasNextPage is true when using before cursor
    assert!(
        page_info["hasNextPage"].as_bool().unwrap(),
        "hasNextPage should be true when using before cursor with last"
    );
}

#[test]
fn sysmon_event_filter_agent_id_check() {
    use crate::graphql::{RawEventFilter, SysmonEventFilter};

    let filter = SysmonEventFilter {
        time: None,
        sensor: "src 1".to_string(),
        agent_id: Some("agent-1".to_string()),
    };

    let matches = filter
        .check(
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some("agent-1".to_string()),
            None,
        )
        .unwrap();
    assert!(matches);

    let mismatch = filter
        .check(
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some("agent-2".to_string()),
            None,
        )
        .unwrap();
    assert!(!mismatch);

    let missing = filter
        .check(None, None, None, None, None, None, None, None, None, None)
        .unwrap();
    assert!(!missing);

    let unfiltered = SysmonEventFilter {
        time: None,
        sensor: "src 1".to_string(),
        agent_id: None,
    };
    assert!(
        unfiltered
            .check(
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some("agent-1".to_string()),
                None,
            )
            .unwrap()
    );
    assert!(
        unfiltered
            .check(None, None, None, None, None, None, None, None, None, None)
            .unwrap()
    );
}

#[tokio::test]
async fn process_create_events_filtered_by_agent_id() {
    let schema = TestSchema::new();
    let store = schema.db.process_create_store().unwrap();
    let sensor = "src1";
    let base_ts = FIXED_SYSMON_BASE_TIMESTAMP_NANOS;

    insert_process_create_event_with_agent_id(&store, sensor, base_ts, "agent-A");
    insert_process_create_event_with_agent_id(&store, sensor, base_ts + 1_000_000, "agent-B");

    let query_match = r#"
    {
        processCreateEvents(
            filter: {
                sensor: "src1",
                agentId: "agent-A"
            },
            first: 10
        ) {
            edges { node { agentId } }
        }
    }"#;
    let res = schema.execute(query_match).await;
    assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
    let data = res.data.into_json().unwrap();
    let edges = data["processCreateEvents"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0]["node"]["agentId"].as_str().unwrap(), "agent-A");

    let query_no_match = r#"
    {
        processCreateEvents(
            filter: {
                sensor: "src1",
                agentId: "agent-X"
            },
            first: 10
        ) {
            edges { node { agentId } }
        }
    }"#;
    let res = schema.execute(query_no_match).await;
    assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
    let data = res.data.into_json().unwrap();
    let edges = data["processCreateEvents"]["edges"].as_array().unwrap();
    assert_eq!(edges.as_slice(), [] as [serde_json::Value; 0]);

    let query_no_filter = r#"
    {
        processCreateEvents(
            filter: {
                sensor: "src1"
            },
            first: 10
        ) {
            edges { node { agentId } }
        }
    }"#;
    let res = schema.execute(query_no_filter).await;
    assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
    let data = res.data.into_json().unwrap();
    let edges = data["processCreateEvents"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 2);
}

#[tokio::test]
async fn zero_size_pagination_respects_cursor_and_filter_bounds() {
    let schema = TestSchema::new();
    let store = schema.db.process_create_store().unwrap();
    for offset in 0..5 {
        insert_process_create_event_with_agent_id(
            &store,
            "src 1",
            FIXED_SYSMON_BASE_TIMESTAMP_NANOS + offset,
            if offset == 2 { "match" } else { "other" },
        );
    }
    for root in ["processCreateEvents", "sysmonEvents"] {
        let response = schema
            .execute(&format!(
                r#"{{ {root}(filter: {{ sensor: "src 1" }}, first: 5) {{ edges {{ cursor }} }} }}"#,
            ))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let data = response.data.into_json().unwrap();
        let edges = data[root]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 5);
        let first_cursor = edges[0]["cursor"].as_str().unwrap();
        let middle_cursor = edges[2]["cursor"].as_str().unwrap();
        let last_cursor = edges[4]["cursor"].as_str().unwrap();

        for (size_arg, cursor_arg, cursor, expected) in [
            ("first", "after", first_cursor, true),
            ("first", "after", middle_cursor, false),
            ("first", "after", last_cursor, false),
            ("last", "before", last_cursor, true),
            ("last", "before", middle_cursor, false),
            ("last", "before", first_cursor, false),
        ] {
            let response = schema
                .execute(&format!(
                    r#"{{ {root}(filter: {{ sensor: "src 1", agentId: "match" }},
                    {size_arg}: 0, {cursor_arg}: "{cursor}") {{
                    edges {{ cursor }} pageInfo {{ hasNextPage hasPreviousPage }}
                }} }}"#,
                ))
                .await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            let data = response.data.into_json().unwrap();
            assert_eq!(data[root]["edges"], serde_json::json!([]));
            let flag = if size_arg == "first" {
                "hasNextPage"
            } else {
                "hasPreviousPage"
            };
            assert_eq!(
                data[root]["pageInfo"][flag], expected,
                "{root}: {size_arg}, {cursor_arg}: {cursor}"
            );
        }

        for size_arg in ["first", "last"] {
            for (filter, expected) in [
                (r#"sensor: "src 1""#, true),
                (r#"sensor: "src 1", agentId: "match""#, true),
                (r#"sensor: "missing""#, false),
                (
                    r#"sensor: "src 1", time: { end: "2020-01-01T00:00:00Z" }"#,
                    false,
                ),
                (r#"sensor: "src 1", agentId: "missing""#, false),
            ] {
                let response = schema.execute(&format!(
                    "{{ {root}(filter: {{ {filter} }}, {size_arg}: 0) {{ edges {{ cursor }} pageInfo {{ hasNextPage hasPreviousPage }} }} }}",
                )).await;
                assert!(response.errors.is_empty(), "{:?}", response.errors);
                let data = response.data.into_json().unwrap();
                assert_eq!(data[root]["edges"], serde_json::json!([]));
                let flag = if size_arg == "first" {
                    "hasNextPage"
                } else {
                    "hasPreviousPage"
                };
                assert_eq!(
                    data[root]["pageInfo"][flag], expected,
                    "{root}: {size_arg}, {filter}"
                );
            }
        }
    }
}

#[tokio::test]
async fn pagination_preserves_positive_sizes_and_validation() {
    let schema = TestSchema::new();
    let store = schema.db.process_create_store().unwrap();
    for offset in 0..105 {
        insert_process_create_event(&store, "src 1", FIXED_SYSMON_BASE_TIMESTAMP_NANOS + offset);
    }
    for root in ["processCreateEvents", "sysmonEvents"] {
        for size_arg in ["first", "last"] {
            for (size, expected_len) in [(1, 1), (100, 100), (101, 100)] {
                let response = schema
                    .execute(&format!(
                        r#"{{ {root}(filter: {{ sensor: "src 1" }}, {size_arg}: {size}) {{
                        edges {{ cursor }} pageInfo {{ hasNextPage hasPreviousPage }}
                    }} }}"#,
                    ))
                    .await;
                assert!(response.errors.is_empty(), "{:?}", response.errors);
                let data = response.data.into_json().unwrap();
                assert_eq!(data[root]["edges"].as_array().unwrap().len(), expected_len);
                let flag = if size_arg == "first" {
                    "hasNextPage"
                } else {
                    "hasPreviousPage"
                };
                assert_eq!(data[root]["pageInfo"][flag], true);
            }
        }
        for args in [
            "first: -1",
            "last: -1",
            "first: 0, last: 0",
            r#"before: "invalid", first: 0"#,
            r#"after: "invalid", last: 0"#,
            r#"after: "invalid", first: 0"#,
            r#"before: "invalid", last: 0"#,
        ] {
            let response = schema.execute(&format!(
                r#"{{ {root}(filter: {{ sensor: "src 1" }}, {args}) {{ edges {{ cursor }} }} }}"#,
            )).await;
            assert!(!response.errors.is_empty(), "{root}: {args}");
        }
    }
}

#[tokio::test]
async fn merged_zero_size_pagination_checks_later_stores() {
    let schema = TestSchema::new();
    let store = schema.db.file_delete_store().unwrap();
    insert_file_delete_event(&store, "src 1", FIXED_SYSMON_BASE_TIMESTAMP_NANOS);
    for (size_arg, flag) in [("first", "hasNextPage"), ("last", "hasPreviousPage")] {
        let response = schema
            .execute(&format!(
                r#"{{ sysmonEvents(filter: {{ sensor: "src 1" }}, {size_arg}: 0) {{
                edges {{ cursor }} pageInfo {{ hasNextPage hasPreviousPage }}
            }} }}"#,
            ))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let data = response.data.into_json().unwrap();
        assert_eq!(data["sysmonEvents"]["edges"], serde_json::json!([]));
        assert_eq!(data["sysmonEvents"]["pageInfo"][flag], true);
    }
}

#[tokio::test]
async fn merged_queries_skip_undecodable_records() {
    let schema = TestSchema::new();
    let store = schema.db.process_create_store().unwrap();
    let other = schema.db.file_delete_store().unwrap();
    let base = FIXED_SYSMON_BASE_TIMESTAMP_NANOS;
    for offset in [1, 3, 5] {
        insert_process_create_event(&store, "src 1", base + offset);
    }
    insert_file_delete_event(&other, "src 1", base + 4);
    let query = |args: &str| {
        format!(
            r#"{{ sysmonEvents(filter: {{ sensor: "src 1" }}, {args}) {{
        edges {{ cursor node {{ __typename }} }} pageInfo {{ hasNextPage hasPreviousPage }}
    }} }}"#
        )
    };
    let baseline = schema.execute(&query("first: 20")).await;
    assert!(baseline.errors.is_empty(), "{:?}", baseline.errors);
    let baseline = baseline.data.into_json().unwrap();
    let edges = baseline["sysmonEvents"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 4);
    let first = edges.first().unwrap()["cursor"].as_str().unwrap();
    let last = edges.last().unwrap()["cursor"].as_str().unwrap();
    let queries = [
        "first: 20".to_string(),
        "last: 20".to_string(),
        "first: 2".to_string(),
        "last: 2".to_string(),
        format!(r#"after: "{first}", first: 20"#),
        format!(r#"before: "{last}", last: 20"#),
    ];
    let mut expected = Vec::new();
    for args in &queries {
        let response = schema.execute(&query(args)).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        expected.push(response.data.into_json().unwrap());
    }
    for offset in [0, 2, 6] {
        let mut key = b"src 1\0".to_vec();
        key.extend_from_slice(&(base + offset).to_be_bytes());
        store.append(&key, b"invalid").unwrap();
    }
    // This store has no readable records and must not hide the other stores.
    let empty_store = schema.db.dns_query_store().unwrap();
    let mut key = b"src 1\0".to_vec();
    key.extend_from_slice(&(base + 2).to_be_bytes());
    empty_store.append(&key, b"invalid").unwrap();
    for (args, expected) in queries.iter().zip(expected) {
        let response = schema.execute(&query(args)).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(response.data.into_json().unwrap(), expected, "{args}");
    }
}

#[tokio::test]
async fn merged_queries_return_storage_errors() {
    let schema = TestSchema::new();
    let file = tempfile::NamedTempFile::new().unwrap();
    let error = rocksdb::DB::open_default(file.path()).unwrap_err();
    crate::storage::inject_filtered_iter_error(error);
    let response = schema
        .execute(r#"{ sysmonEvents(filter: { sensor: "src 1" }, first: 10) { edges { cursor } } }"#)
        .await;
    assert!(
        response
            .errors
            .iter()
            .any(|error| error.message == "failed to read sysmon events"),
        "{:?}",
        response.errors
    );
}

#[tokio::test]
async fn merged_queries_return_storage_errors_after_record() {
    let schema = TestSchema::new();
    let store = schema.db.process_create_store().unwrap();
    insert_process_create_event(&store, "src 1", FIXED_SYSMON_BASE_TIMESTAMP_NANOS);
    for size_arg in ["first", "last"] {
        let query = format!(
            r#"{{ sysmonEvents(filter: {{ sensor: "src 1" }}, {size_arg}: 10) {{ edges {{ cursor }} }} }}"#
        );
        let baseline = schema.execute(&query).await;
        assert!(baseline.errors.is_empty(), "{:?}", baseline.errors);
        assert_eq!(
            baseline.data.into_json().unwrap()["sysmonEvents"]["edges"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        let file = tempfile::NamedTempFile::new().unwrap();
        let error = rocksdb::DB::open_default(file.path()).unwrap_err();
        crate::storage::inject_filtered_iter_error_after_record(error);
        let response = schema.execute(&query).await;
        assert!(
            response
                .errors
                .iter()
                .any(|error| error.message == "failed to read sysmon events"),
            "{:?}",
            response.errors
        );
        assert_eq!(response.data, async_graphql::Value::Null);
    }
}

/// Every kind `sysmonEvents` merges reports a storage error from its first
/// read and from the read after its record was added to the page.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn merged_query_read_errors_for_every_kind() {
    use giganto_client::ingest::sysmon::{
        CreateRemoteThread, DnsEvent, DriverLoad, FileCreate, FileCreateStreamHash,
        FileCreationTimeChanged, FileDelete, FileDeleteDetected, ImageLoaded, NetworkConnection,
        PipeEvent, ProcessAccess, ProcessCreate, ProcessTampering, ProcessTerminated,
        RawAccessRead, RegistryKeyValueRename, RegistryObjectAddDel, RegistryValueSet,
        SysmonConfigChange, SysmonError, SysmonServiceStateChange,
    };

    use crate::graphql::endpoint_header::fixtures;

    macro_rules! check_type {
        ($event:ty, $store:ident, $value:expr) => {{
            let schema = TestSchema::new();
            let store = schema.db.$store().unwrap();
            let mut key = b"src 1\0".to_vec();
            key.extend_from_slice(&FIXED_SYSMON_BASE_TIMESTAMP_NANOS.to_be_bytes());
            store.append(&key, &bincode::serialize(&$value).unwrap()).unwrap();
            for after_record in [false, true] {
                for size_arg in ["first", "last"] {
                    let query = format!(r#"{{ sysmonEvents(filter: {{ sensor: "src 1" }}, {size_arg}: 10) {{ edges {{ cursor }} }} }}"#);
                    let baseline = schema.execute(&query).await;
                    assert!(baseline.errors.is_empty(), "{:?}", baseline.errors);
                    assert_eq!(baseline.data.into_json().unwrap()["sysmonEvents"]["edges"].as_array().unwrap().len(), 1);
                    let file = tempfile::NamedTempFile::new().unwrap();
                    let error = rocksdb::DB::open_default(file.path()).unwrap_err();
                    crate::storage::inject_filtered_iter_error_for::<$event>(error, after_record);
                    let response = schema.execute(&query).await;
                    assert!(response.errors.iter().any(|error| error.message == "failed to read sysmon events"), "{:?}", response.errors);
                    assert_eq!(response.data, async_graphql::Value::Null);
                }
            }
        }};
    }
    check_type!(
        ProcessCreate,
        process_create_store,
        fixtures::process_create(None, None)
    );
    check_type!(
        FileCreationTimeChanged,
        file_create_time_store,
        fixtures::file_creation_time_changed(None)
    );
    check_type!(
        NetworkConnection,
        network_connect_store,
        fixtures::network_connection(None)
    );
    check_type!(
        ProcessTerminated,
        process_terminate_store,
        fixtures::process_terminated(None)
    );
    check_type!(ImageLoaded, image_load_store, fixtures::image_loaded(None));
    check_type!(FileCreate, file_create_store, fixtures::file_create(None));
    check_type!(
        RegistryValueSet,
        registry_value_set_store,
        fixtures::registry_value_set(None)
    );
    check_type!(
        RegistryKeyValueRename,
        registry_key_rename_store,
        fixtures::registry_key_value_rename(None)
    );
    check_type!(
        FileCreateStreamHash,
        file_create_stream_hash_store,
        fixtures::file_create_stream_hash(None)
    );
    check_type!(PipeEvent, pipe_event_store, fixtures::pipe_event(None));
    check_type!(DnsEvent, dns_query_store, fixtures::dns_event(None));
    check_type!(FileDelete, file_delete_store, fixtures::file_delete(None));
    check_type!(
        ProcessTampering,
        process_tamper_store,
        fixtures::process_tampering(None)
    );
    check_type!(
        FileDeleteDetected,
        file_delete_detected_store,
        fixtures::file_delete_detected(None)
    );
    check_type!(DriverLoad, driver_load_store, fixtures::driver_load(None));
    check_type!(
        CreateRemoteThread,
        create_remote_thread_store,
        fixtures::create_remote_thread(None)
    );
    check_type!(
        RawAccessRead,
        raw_access_read_store,
        fixtures::raw_access_read(None)
    );
    check_type!(
        ProcessAccess,
        process_access_store,
        fixtures::process_access(None)
    );
    check_type!(
        RegistryObjectAddDel,
        registry_object_add_del_store,
        fixtures::registry_object_add_del(None)
    );
    check_type!(
        SysmonServiceStateChange,
        sysmon_service_state_change_store,
        fixtures::sysmon_service_state_change(None)
    );
    check_type!(
        SysmonConfigChange,
        sysmon_config_change_store,
        fixtures::sysmon_config_change(None)
    );
    check_type!(
        SysmonError,
        sysmon_error_store,
        fixtures::sysmon_error(None)
    );
}

#[tokio::test]
async fn merged_query_filters_after_undecodable_record() {
    let schema = TestSchema::new();
    let store = schema.db.process_create_store().unwrap();
    let base = FIXED_SYSMON_BASE_TIMESTAMP_NANOS;
    let mut key = b"src 1\0".to_vec();
    key.extend_from_slice(&base.to_be_bytes());
    store.append(&key, b"invalid").unwrap();
    insert_process_create_event_with_agent_id(&store, "src 1", base + 1, "agent-A");
    insert_process_create_event_with_agent_id(&store, "src 1", base + 2, "agent-B");
    let response = schema.execute(r#"{ sysmonEvents(filter: { sensor: "src 1", agentId: "agent-A" }, first: 10) { edges { node { ... on ProcessCreateEvent { agentId } } } } }"#).await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    let data = response.data.into_json().unwrap();
    let edges = data["sysmonEvents"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0]["node"]["agentId"], "agent-A");
}

#[tokio::test]
async fn merged_query_returns_storage_error_after_full_page() {
    // The read that decides whether another page follows fails once the page
    // is full. Whether more records exist is then unknown, so the query
    // reports the error instead of a page with a guessed `hasNextPage`.
    let schema = TestSchema::new();
    let store = schema.db.process_create_store().unwrap();
    insert_process_create_event(&store, "src 1", FIXED_SYSMON_BASE_TIMESTAMP_NANOS);
    insert_process_create_event(&store, "src 1", FIXED_SYSMON_BASE_TIMESTAMP_NANOS + 1);
    for size_arg in ["first", "last"] {
        let query = format!(
            r#"{{ sysmonEvents(filter: {{ sensor: "src 1" }}, {size_arg}: 1) {{ edges {{ cursor }} pageInfo {{ hasNextPage hasPreviousPage }} }} }}"#
        );
        let baseline = schema.execute(&query).await;
        assert!(baseline.errors.is_empty(), "{:?}", baseline.errors);
        let baseline = baseline.data.into_json().unwrap();
        assert_eq!(
            baseline["sysmonEvents"]["edges"].as_array().unwrap().len(),
            1
        );
        // The look-ahead read finds the second record.
        let more = if size_arg == "first" {
            "hasNextPage"
        } else {
            "hasPreviousPage"
        };
        assert_eq!(
            baseline["sysmonEvents"]["pageInfo"][more], true,
            "{size_arg}"
        );

        let file = tempfile::NamedTempFile::new().unwrap();
        let error = rocksdb::DB::open_default(file.path()).unwrap_err();
        crate::storage::inject_filtered_iter_error_after_record(error);
        let response = schema.execute(&query).await;
        assert!(
            response
                .errors
                .iter()
                .any(|error| error.message == "failed to read sysmon events"),
            "{size_arg}: {:?}",
            response.errors
        );
        assert_eq!(response.data, async_graphql::Value::Null, "{size_arg}");
    }
}

#[tokio::test]
async fn merged_query_returns_storage_error_at_cursor() {
    // With a cursor, the first read of each store is the peek that skips the
    // cursor record. An error there must reach the caller rather than be
    // taken for an empty store.
    let schema = TestSchema::new();
    let store = schema.db.process_create_store().unwrap();
    for offset in 0..3 {
        insert_process_create_event(&store, "src 1", FIXED_SYSMON_BASE_TIMESTAMP_NANOS + offset);
    }
    let baseline = schema
        .execute(r#"{ sysmonEvents(filter: { sensor: "src 1" }, first: 10) { edges { cursor } } }"#)
        .await;
    assert!(baseline.errors.is_empty(), "{:?}", baseline.errors);
    let baseline = baseline.data.into_json().unwrap();
    let edges = baseline["sysmonEvents"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 3);
    let first = edges.first().unwrap()["cursor"].as_str().unwrap();
    let last = edges.last().unwrap()["cursor"].as_str().unwrap();
    for args in [
        format!(r#"after: "{first}", first: 10"#),
        format!(r#"before: "{last}", last: 10"#),
    ] {
        let query = format!(
            r#"{{ sysmonEvents(filter: {{ sensor: "src 1" }}, {args}) {{ edges {{ cursor }} }} }}"#
        );
        let response = schema.execute(&query).await;
        assert!(response.errors.is_empty(), "{args}: {:?}", response.errors);
        assert_eq!(
            response.data.into_json().unwrap()["sysmonEvents"]["edges"]
                .as_array()
                .unwrap()
                .len(),
            2,
            "{args}"
        );

        let file = tempfile::NamedTempFile::new().unwrap();
        let error = rocksdb::DB::open_default(file.path()).unwrap_err();
        crate::storage::inject_filtered_iter_error(error);
        let response = schema.execute(&query).await;
        assert!(
            response
                .errors
                .iter()
                .any(|error| error.message == "failed to read sysmon events"),
            "{args}: {:?}",
            response.errors
        );
        assert_eq!(response.data, async_graphql::Value::Null, "{args}");
    }
}

#[tokio::test]
async fn pages_preserve_sysmon_records_and_diagnostics_after_corruption() {
    use crate::graphql::{
        endpoint_header::fixtures, read::tests::assert_page_after_corrupt_records as check,
    };
    check(fixtures::process_create(None, None), "process create").await;
    check(
        fixtures::file_creation_time_changed(None),
        "file creation time changed",
    )
    .await;
    check(fixtures::network_connection(None), "network connection").await;
    check(fixtures::process_terminated(None), "process terminated").await;
    check(fixtures::image_loaded(None), "image loaded").await;
    check(fixtures::file_create(None), "file create").await;
    check(fixtures::registry_value_set(None), "registry value set").await;
    check(
        fixtures::registry_key_value_rename(None),
        "registry key value rename",
    )
    .await;
    check(
        fixtures::file_create_stream_hash(None),
        "file create stream hash",
    )
    .await;
    check(fixtures::pipe_event(None), "pipe event").await;
    check(fixtures::dns_event(None), "dns event").await;
    check(fixtures::file_delete(None), "file delete").await;
    check(fixtures::process_tampering(None), "process tampering").await;
    check(fixtures::file_delete_detected(None), "file delete detected").await;
}
