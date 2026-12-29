use std::fmt::Write as _;
use std::fs;
#[cfg(feature = "cluster")]
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use anyhow::anyhow;
use giganto_client::ingest::{
    log::OpLog,
    network::{Conn, Dhcp, Http, Kerberos},
};
#[cfg(feature = "cluster")]
use mockito::Server;
use tempfile::tempdir;

use super::{
    ExportClaim, ExportFilter, export_file, export_oplog_file, export_statistic_file,
    to_string_or_empty,
};
use crate::comm::ingest::generation::SequenceGenerator;
use crate::datetime::DateTime;
use crate::graphql::TimeRange;
use crate::graphql::export::tests::fixture::assert_export_response_with_node_name;
use crate::graphql::export::tests::fixture::{
    assert_export_error, assert_export_response, export_cases, export_filter_base,
    insert_bootp_raw_event, insert_conn_raw_event, insert_dce_rpc_raw_event, insert_dhcp_raw_event,
    insert_dns_raw_event, insert_ftp_raw_event, insert_http_raw_event, insert_icmp_raw_event,
    insert_kerberos_raw_event, insert_ldap_raw_event, insert_log_raw_event, insert_mqtt_raw_event,
    insert_nfs_raw_event, insert_ntlm_raw_event, insert_op_log_raw_event, insert_rdp_raw_event,
    insert_smb_raw_event, insert_smtp_raw_event, insert_ssh_raw_event, insert_statistics_raw_event,
    insert_time_series, insert_tls_raw_event, run_export_case, sensor_bounds,
    test_event_timestamp_nanos,
};
use crate::graphql::export::tests::fixture::{
    dhcp_raw_event_body, http_raw_event_body, insert_dhcp_record, insert_http_record,
    insert_kerberos_record, kerberos_raw_event_body, read_export_file_with_retry,
};
use crate::graphql::tests::TestSchema;
use crate::storage::{Database, DbOptions, Direction, KeyExtractor, TimestampKeyExtractor};

mod endpoint;
mod fixture;
mod record_format;

#[tokio::test]
async fn ip_range_rejects_exports_before_registering_tasks() {
    let schema = TestSchema::new();
    // A registered task pauses before opening its store, so it cannot finish
    // before the pending-count assertion and hide an unintended admission.
    let control = Arc::new(crate::graphql::ExportTestControl::new());
    let _registration =
        crate::graphql::register_export_test_control(schema.export_dir.path(), control);
    for populated in [false, true] {
        if populated {
            insert_conn_raw_event(&schema.db.conn_store().unwrap(), "src1", 1, 1);
        }
        for protocol in [
            "conn",
            "dns",
            "malformed_dns",
            "http",
            "rdp",
            "smtp",
            "ntlm",
            "kerberos",
            "ssh",
            "dce rpc",
            "ftp",
            "mqtt",
            "ldap",
            "tls",
            "smb",
            "nfs",
            "bootp",
            "dhcp",
            "arp",
            "tcp syn",
            "dhcpv6",
            "mdns",
            "llmnr",
            "nbns",
            "ssdp",
            "ndp",
            "radius",
            "icmp",
            "network connect",
            "netflow5",
            "netflow9",
            "secu log",
        ] {
            for address in ["origAddr", "respAddr"] {
                for bound in ["start", "end"] {
                    let query = format!(
                        "{{ export(filter: {{ protocol: \"{protocol}\", sensorId: \"src1\", \
                         kind: {}, {address}: {{ {bound}: \"invalid\" }} }}, \
                         exportType: \"json\") }}",
                        if protocol == "secu log" {
                            "\"device\""
                        } else {
                            "null"
                        }
                    );
                    let response = schema.execute(&query).await;
                    assert_eq!(schema.top_level_tracker.pending_count(), 0, "{query}");
                    assert_eq!(response.errors.len(), 1, "{query}: {response:?}");
                    assert!(response.errors[0].message.contains("invalid ip"));
                    assert_eq!(fs::read_dir(schema.export_dir.path()).unwrap().count(), 0);
                }
            }
        }
    }
}

#[test]
fn test_to_string_or_empty() {
    assert_eq!(to_string_or_empty(Some(42)), "42");
    assert_eq!(to_string_or_empty::<i32>(None), "-");
}

#[test]
fn export_filter_mid_key() {
    let mut filter = export_filter_base("process create");
    filter.agent_name = Some("agent-name".to_string());
    filter.agent_id = Some("agent-id".to_string());

    let mid_key = filter.get_mid_key().expect("mid_key should be set");
    assert_eq!(mid_key, b"agent-name\0agent-id".to_vec());
}

#[test]
fn export_filter_time_range_keys() {
    let mut filter = export_filter_base("conn");
    assert_eq!(filter.get_range_end_key(), (None, None));
    assert_eq!(filter.get_range_start_key(), (None, None));

    let start = DateTime::from("2024-03-04T05:06:06Z".parse::<jiff::Timestamp>().unwrap());
    let end = DateTime::from("2024-03-04T05:06:08Z".parse::<jiff::Timestamp>().unwrap());
    filter.time = Some(TimeRange {
        start: Some(start),
        end: Some(end),
    });

    assert_eq!(filter.get_range_end_key(), (Some(start), Some(end)));
    assert_eq!(filter.get_range_start_key(), (Some(start), Some(end)));
}

#[tokio::test]
async fn export_file_succeeds_with_invalid_data() {
    let dir = tempdir().unwrap();
    let progress_path = dir.path().join("progress.dump");
    let done_path = dir.path().join("done.csv");
    let filter = export_filter_base("conn");
    let iter: Vec<anyhow::Result<(Box<[u8]>, Conn)>> =
        vec![Err(anyhow!("invalid1")), Err(anyhow!("invalid2"))];

    let result = export_file::<_, Conn, super::ConnJsonOutput>(
        raw_rows(iter.into_iter()),
        &filter,
        "csv",
        ExportClaim {
            file: fs::File::create(&progress_path).unwrap(),
            progress_path: progress_path.clone(),
            done_path: done_path.clone(),
            remove_on_drop: true,
        },
        0,
    )
    .await;

    assert!(result.is_ok());
    assert!(done_path.exists());
}

#[tokio::test]
async fn export_oplog_file_succeeds_with_invalid_data() {
    let dir = tempdir().unwrap();
    let progress_path = dir.path().join("progress.dump");
    let done_path = dir.path().join("done.csv");
    let filter = export_filter_base("op_log");
    let iter: Vec<anyhow::Result<(Box<[u8]>, OpLog)>> =
        vec![Err(anyhow!("invalid1")), Err(anyhow!("invalid2"))];

    let result = export_oplog_file(
        raw_rows(iter.into_iter()),
        &filter,
        "csv",
        ExportClaim {
            file: fs::File::create(&progress_path).unwrap(),
            progress_path: progress_path.clone(),
            done_path: done_path.clone(),
            remove_on_drop: true,
        },
    )
    .await;

    assert!(result.is_ok());
    assert!(done_path.exists());
}

#[tokio::test]
async fn export_statistic_file_orders_multiple_iterators() {
    let dir = tempdir().unwrap();
    let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
    let store = db.statistics_store().unwrap();

    insert_statistics_raw_event(&store, 5, "sensor-a", 1, 1, 100, 1000);
    insert_statistics_raw_event(&store, 15, "sensor-a", 1, 1, 200, 2000);
    insert_statistics_raw_event(&store, 10, "sensor-b", 1, 1, 300, 3000);
    insert_statistics_raw_event(&store, 20, "sensor-b", 1, 1, 400, 4000);

    let filter = export_filter_base("statistics");
    let mut bounds = Vec::new();
    let mut iterators = Vec::new();
    for sensor in ["sensor-a", "sensor-b"] {
        bounds.push(sensor_bounds(sensor));
        let (from, to) = bounds.last().unwrap();
        iterators.push(store.boundary_iter(from, to, Direction::Forward).peekable());
    }

    let progress_path = dir.path().join("stats_progress.csv");
    let done_path = dir.path().join("stats_done.csv");
    let result = export_statistic_file(
        iterators,
        &filter,
        "csv",
        ExportClaim {
            file: fs::File::create(&progress_path).unwrap(),
            progress_path: progress_path.clone(),
            done_path: done_path.clone(),
            remove_on_drop: true,
        },
    )
    .await;

    assert!(result.is_ok());
    assert!(done_path.exists());

    let contents = fs::read_to_string(&done_path).unwrap();
    let extracted_times: Vec<&str> = contents
        .lines()
        .filter_map(|line| line.split('\t').next())
        .collect();
    let expected = vec!["0.000000005", "0.000000010", "0.000000015", "0.000000020"];

    assert_eq!(extracted_times, expected);
}

#[tokio::test]
async fn statistics_export_skips_malformed_records_without_losing_readable_records() {
    // Each tuple is (core, timestamp, readable). Values identify each record.
    let cases: &[&[(u32, i64, bool)]] = &[
        &[(0, 1, false), (1, 1, true), (1, 2, true)],
        &[
            (0, 1, false),
            (1, 1, true),
            (1, 4, true),
            (2, 2, true),
            (2, 5, true),
            (3, 3, true),
            (3, 10, true),
            (4, 1, false),
            (5, 2, false),
        ],
        &[
            (0, 1, false),
            (1, 1, true),
            (2, 1, false),
            (3, 2, true),
            (4, 1, false),
            (5, 3, true),
        ],
        &[
            (0, 1, false),
            (0, 3, true),
            (0, 4, false),
            (0, 5, true),
            (1, 2, true),
            (2, 4, true),
            (2, 6, true),
        ],
        &[(0, 1, true), (1, 1, true), (0, 2, true), (1, 2, true)],
    ];
    for records in cases {
        let dir = tempdir().unwrap();
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let store = db.statistics_store().unwrap();
        for &(core, timestamp, readable) in *records {
            if readable {
                let count = u64::try_from(timestamp).unwrap() * 10 + u64::from(core);
                insert_statistics_raw_event(&store, timestamp, "src1", core, 7, count, count + 100);
            } else {
                let mut key = b"src1\0".to_vec();
                key.extend_from_slice(&core.to_be_bytes());
                key.push(0);
                key.extend_from_slice(&timestamp.to_be_bytes());
                store.append(&key, b"invalid").unwrap();
            }
        }
        let mut filter = export_filter_base("statistics");
        filter.sensor_id = "src1".to_string();
        let progress_path = dir.path().join("progress.dump");
        let done_path = dir.path().join("done.json");
        super::process_statistics_export(
            &store,
            &filter,
            "json",
            ExportClaim {
                file: fs::File::create(&progress_path).unwrap(),
                progress_path: progress_path.clone(),
                done_path: done_path.clone(),
                remove_on_drop: true,
            },
        )
        .await
        .unwrap();
        assert!(!progress_path.exists());
        let output = fs::read_to_string(done_path).unwrap();
        let actual: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let mut expected: Vec<_> = records.iter().filter(|record| record.2).collect();
        expected.sort_by_key(|record| (record.1, record.0));
        assert_eq!(actual.len(), expected.len());
        for (value, &&(core, timestamp, _)) in actual.iter().zip(&expected) {
            let count = u64::try_from(timestamp).unwrap() * 10 + u64::from(core);
            assert_eq!(value["time"], format!("0.{timestamp:09}"));
            assert_eq!(value["sensor"], "src1");
            assert_eq!(value["core"], core);
            assert_eq!(value["period"], 7);
            assert_eq!(value["stats"][0][1], count);
            assert_eq!(value["stats"][0][2], count + 100);
        }
    }
}

#[tokio::test]
async fn statistics_export_contains_every_stored_core() {
    let dir = tempdir().unwrap();
    let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
    let store = db.statistics_store().unwrap();
    let cores = [0, 15, 16, 47, 256, 65_536, u32::MAX];
    // Each core of a timestamp is written before the lower ones.
    for timestamp in [2, 1] {
        for core in cores.into_iter().rev() {
            insert_statistics_raw_event(&store, timestamp, "src1", core, 7, 10, 20);
        }
    }
    // Outside the time range, between cores that are inside it.
    insert_statistics_raw_event(&store, 3, "src1", 20, 7, 10, 20);
    for sensor in ["src", "src10"] {
        insert_statistics_raw_event(&store, 1, sensor, 30, 7, 10, 20);
    }

    let mut filter = export_filter_base("statistics");
    filter.sensor_id = "src1".to_string();
    filter.time = Some(TimeRange {
        start: Some(DateTime::from_timestamp_nanos(1)),
        end: Some(DateTime::from_timestamp_nanos(3)),
    });
    let export = async |export_type: &str| {
        let progress_path = dir.path().join("progress.dump");
        let done_path = dir.path().join("done").with_extension(export_type);
        super::process_statistics_export(
            &store,
            &filter,
            export_type,
            ExportClaim {
                file: fs::File::create(&progress_path).unwrap(),
                progress_path,
                done_path: done_path.clone(),
                remove_on_drop: true,
            },
        )
        .await
        .unwrap();
        fs::read_to_string(done_path).unwrap()
    };
    let expected: Vec<_> = [1, 2]
        .into_iter()
        .flat_map(|timestamp| cores.map(|core| (format!("0.{timestamp:09}"), core)))
        .collect();

    let json: Vec<_> = export("json")
        .await
        .lines()
        .map(|line| {
            let row: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(row["sensor"], "src1");
            (
                row["time"].as_str().unwrap().to_owned(),
                u32::try_from(row["core"].as_u64().unwrap()).unwrap(),
            )
        })
        .collect();
    assert_eq!(json, expected);

    let csv: Vec<_> = export("csv")
        .await
        .lines()
        .map(|line| {
            let mut fields = line.split('\t');
            let time = fields.next().unwrap().to_owned();
            assert_eq!(fields.next(), Some("src1"));
            (time, fields.next().unwrap().parse::<u32>().unwrap())
        })
        .collect();
    assert_eq!(csv, expected);
}

#[tokio::test]
async fn statistics_export_publishes_nothing_when_the_core_lookup_fails() {
    let (logs, _guard) = crate::test_bootroot::capture_logs();
    let schema = TestSchema::new();
    let store = schema.db.statistics_store().unwrap();
    insert_statistics_raw_event(&store, 1, "src1", 0, 1, 100, 1000);
    schema.db.corrupt_cf_for_test("statistics").unwrap();

    let done = download_file(&start_fixed(&schema, "statistics", "src1").await.unwrap());
    let progress = done.with_extension("csv.dump");
    assert!(progress.exists());
    schema
        .top_level_tracker
        .cancel_and_drain(std::time::Duration::from_secs(30))
        .await
        .unwrap();
    assert!(!done.exists());
    assert!(!progress.exists());
    let contents = logs.contents();
    assert!(contents.contains("Failed to export file"), "{contents}");
    assert!(
        contents.contains("failed to look up the statistics cores of sensor src1: Corruption"),
        "{contents}"
    );
}

#[tokio::test]
async fn export_rejects_log_with_addr_filter() {
    let query = r#"
    {
        export(
            filter:{
                protocol: "log",
                sensorId: "src1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.72", end: "192.168.4.79" }
            }
            ,exportType:"json")
    }"#;
    assert_export_error(query, "Invalid ip/port input").await;
}

#[tokio::test]
async fn export_rejects_kind_with_network_protocol() {
    let query = r#"
    {
        export(
            filter:{
                protocol: "conn",
                sensorId: "src1",
                kind: "log1"
            }
            ,exportType:"json")
    }"#;
    assert_export_error(query, "Invalid kind/agent_name/agent_id input").await;
}

#[tokio::test]
async fn export_rejects_invalid_format() {
    let query = r#"
    {
        export(
            filter:{
                protocol: "conn",
                sensorId: "src1",
            }
            ,exportType:"ppt")
    }"#;
    assert_export_error(query, "Invalid export file format").await;
}

#[tokio::test]
async fn export_rejects_unknown_protocol() {
    let query = r#"
     {
         export(
             filter:{
                 protocol: "invalid_proto",
                 sensorId: "src1",
             }
             ,exportType:"json")
     }"#;
    assert_export_error(query, "Unknown protocol").await;
}

#[tokio::test]
async fn export_rejects_unknown_protocol_paths_before_claiming() {
    let schema = TestSchema::new();
    let outside = tempdir().unwrap();
    for protocol in [
        outside.path().join("missing/x").display().to_string(),
        outside.path().join("x").display().to_string(),
        "../x".to_string(),
    ] {
        let err = start_fixed(&schema, &protocol, "src1").await.unwrap_err();
        assert!(err.message.contains("Unknown protocol"), "{err:?}");
        assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);
        assert_eq!(fs::read_dir(schema.export_dir.path()).unwrap().count(), 0);
    }
}

#[tokio::test]
async fn export_statistics_with_no_matching_records_publishes_empty_file() {
    let schema = TestSchema::new();
    let store = schema.db.statistics_store().unwrap();
    insert_statistics_raw_event(
        &store,
        test_event_timestamp_nanos(),
        "other",
        1,
        1,
        100,
        1000,
    );

    let done = download_file(&start_fixed(&schema, "statistics", "src1").await.unwrap());
    wait_done(&done).await;
    assert_eq!(fs::read(&done).unwrap(), b"");
    assert!(!done.with_extension("csv.dump").exists());
}

#[tokio::test]
async fn export_statistics_with_only_invalid_records_publishes_empty_file() {
    let schema = TestSchema::new();
    let store = schema.db.statistics_store().unwrap();
    for core in [0_u32, 1] {
        let mut key = b"src1\0".to_vec();
        key.extend_from_slice(&core.to_be_bytes());
        key.push(0);
        key.extend_from_slice(&test_event_timestamp_nanos().to_be_bytes());
        store.append(&key, b"invalid").unwrap();
    }

    let done = download_file(&start_fixed(&schema, "statistics", "src1").await.unwrap());
    wait_done(&done).await;
    assert_eq!(fs::read(&done).unwrap(), b"");
    assert!(!done.with_extension("csv.dump").exists());
}

#[tokio::test]
async fn export_rejects_agent_filter_for_non_sysmon() {
    let query = r#"
    {
        export(
            filter:{
                protocol: "conn",
                sensorId: "src1",
                agentName: "agent",
                agentId: "agent_id"
            }
            ,exportType:"json")
    }"#;
    assert_export_error(query, "Invalid kind/agent_name/agent_id input").await;
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn export_conn_giganto_cluster_with_address_filter() {
    let query = r#"
    {
        export(
            filter:{
                protocol: "conn",
                sensorId: "src 2",
                time: { start: "2024-03-04T05:06:06Z", end: "2024-03-04T05:06:08Z" },
                origAddr: { start: "192.0.2.1", end: "192.0.2.9" },
                respAddr: { start: "192.0.2.10", end: "192.0.2.19" },
                origPort: { start: 1000, end: 2000 },
                respPort: { start: 3000, end: 4000 }
            }
            ,exportType:"json")
    }"#;

    let mut peer_server = Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "export": "download-token-address"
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
    assert_eq!(res.data.to_string(), "{export: \"download-token-address\"}");
    mock.assert_async().await;
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn export_sysmon_giganto_cluster_with_agent_filter() {
    let query = r#"
    {
        export(
            filter:{
                protocol: "process create",
                sensorId: "src 2",
                agentName: "agent-name",
                agentId: "agent-id",
                time: { start: "2024-03-04T05:06:06Z", end: "2024-03-04T05:06:08Z" }
            }
            ,exportType:"json")
    }"#;

    let mut peer_server = Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "export": "download-token-agent"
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
    assert_eq!(res.data.to_string(), "{export: \"download-token-agent\"}");
    mock.assert_async().await;
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn export_log_giganto_cluster_with_kind_filter() {
    let query = r#"
    {
        export(
            filter:{
                protocol: "log",
                sensorId: "src 2",
                kind: "kind1",
                time: { start: "2024-03-04T05:06:06Z", end: "2024-03-04T05:06:08Z" }
            }
            ,exportType:"json")
    }"#;

    let mut peer_server = Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "export": "download-token-kind"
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
    assert_eq!(res.data.to_string(), "{export: \"download-token-kind\"}");
    mock.assert_async().await;
}

#[tokio::test]
async fn export_conn() {
    let schema = TestSchema::new();
    let store = schema.db.conn_store().unwrap();

    insert_conn_raw_event(&store, "src1", test_event_timestamp_nanos(), 12345);
    insert_conn_raw_event(&store, "ingest src 1", test_event_timestamp_nanos(), 12345);

    // export csv file
    let query = r#"
    {
        export(
            filter:{
                protocol: "conn",
                sensorId: "src1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.72", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46378, end: 46379 }
                respPort: { start: 50, end: 200 }
            }
            ,exportType:"csv")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "conn", "csv").await;

    // export json file
    let query = r#"
    {
        export(
            filter:{
                protocol: "conn",
                sensorId: "ingest src 1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.72", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46378, end: 46379 }
                respPort: { start: 50, end: 200 }
            }
            ,exportType:"json")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "conn", "json").await;
}

#[tokio::test]
async fn export_timestamp_format_stability() {
    for case in export_cases() {
        run_export_case(case).await;
    }
}

#[tokio::test]
async fn export_dns() {
    let schema = TestSchema::new();
    let store = schema.db.dns_store().unwrap();

    insert_dns_raw_event(&store, "src1", test_event_timestamp_nanos());
    insert_dns_raw_event(&store, "ingest src 1", test_event_timestamp_nanos());

    // export csv file
    let query = r#"
    {
        export(
            filter:{
                protocol: "dns",
                sensorId: "src1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "31.3.245.100", end: "31.3.245.245" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            ,exportType:"csv")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "dns", "csv").await;

    // export json file
    let query = r#"
    {
        export(
            filter:{
                protocol: "dns",
                sensorId: "ingest src 1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "31.3.245.100", end: "31.3.245.245" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            ,exportType:"json")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "dns", "json").await;
}

#[tokio::test]
async fn export_http() {
    let schema = TestSchema::new();
    let store = schema.db.http_store().unwrap();

    insert_http_raw_event(&store, "src1", test_event_timestamp_nanos());
    insert_http_raw_event(&store, "ingest src 1", test_event_timestamp_nanos());

    // export csv file
    let query = r#"
    {
        export(
            filter:{
                protocol: "http",
                sensorId: "src1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            ,exportType:"csv")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "http", "csv").await;

    // export json file
    let query = r#"
    {
        export(
            filter:{
                protocol: "http",
                sensorId: "ingest src 1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            ,exportType:"json")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "http", "json").await;
}

#[tokio::test]
async fn export_rdp() {
    let schema = TestSchema::new();
    let store = schema.db.rdp_store().unwrap();

    insert_rdp_raw_event(&store, "src1", test_event_timestamp_nanos());
    insert_rdp_raw_event(&store, "ingest src 1", test_event_timestamp_nanos());

    // export csv file
    let query = r#"
    {
        export(
            filter:{
                protocol: "rdp",
                sensorId: "src1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            ,exportType:"csv")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "rdp", "csv").await;

    // export json file
    let query = r#"
    {
        export(
            filter:{
                protocol: "rdp",
                sensorId: "ingest src 1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            ,exportType:"json")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "rdp", "json").await;
}

#[tokio::test]
async fn export_smtp() {
    let schema = TestSchema::new();
    let store = schema.db.smtp_store().unwrap();

    insert_smtp_raw_event(&store, "src1", test_event_timestamp_nanos());
    insert_smtp_raw_event(&store, "ingest src 1", test_event_timestamp_nanos());

    // export csv file
    let query = r#"
    {
        export(
            filter:{
                protocol: "smtp",
                sensorId: "src1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            ,exportType:"csv")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "smtp", "csv").await;

    // export json file
    let query = r#"
    {
        export(
            filter:{
                protocol: "smtp",
                sensorId: "ingest src 1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            ,exportType:"json")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "smtp", "json").await;
}

#[tokio::test]
async fn export_ntlm() {
    let schema = TestSchema::new();
    let store = schema.db.ntlm_store().unwrap();

    insert_ntlm_raw_event(&store, "src1", test_event_timestamp_nanos());
    insert_ntlm_raw_event(&store, "ingest src 1", test_event_timestamp_nanos());

    // export csv file
    let query = r#"
    {
        export(
            filter:{
                protocol: "ntlm",
                sensorId: "src1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.72", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46378, end: 46379 }
                respPort: { start: 50, end: 200 }
            }
            ,exportType:"csv")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "ntlm", "csv").await;

    // export json file
    let query = r#"
    {
        export(
            filter:{
                protocol: "ntlm",
                sensorId: "ingest src 1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.72", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46378, end: 46379 }
                respPort: { start: 50, end: 200 }
            }
            ,exportType:"json")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "ntlm", "json").await;
}

#[tokio::test]
async fn export_kerberos() {
    let schema = TestSchema::new();
    let store = schema.db.kerberos_store().unwrap();

    insert_kerberos_raw_event(&store, "src1", test_event_timestamp_nanos());
    insert_kerberos_raw_event(&store, "ingest src 1", test_event_timestamp_nanos());

    // export csv file
    let query = r#"
    {
        export(
            filter:{
                protocol: "kerberos",
                sensorId: "src1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.72", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46378, end: 46379 }
                respPort: { start: 50, end: 200 }
            }
            ,exportType:"csv")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "kerberos", "csv").await;

    // export json file
    let query = r#"
    {
        export(
            filter:{
                protocol: "kerberos",
                sensorId: "ingest src 1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.72", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46378, end: 46379 }
                respPort: { start: 50, end: 200 }
            }
            ,exportType:"json")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "kerberos", "json").await;
}

async fn export_identification_lines(
    schema: &TestSchema,
    protocol: &str,
    export_type: &str,
) -> Vec<String> {
    export_lines(schema, protocol, "src1", export_type).await
}

/// Exports one sensor's records of 2026-01-01 and returns the lines written.
async fn export_lines(
    schema: &TestSchema,
    protocol: &str,
    sensor: &str,
    export_type: &str,
) -> Vec<String> {
    let query = format!(
        r#"
    {{
        export(
            filter:{{
                protocol: "{protocol}",
                sensorId: "{sensor}",
                time: {{ start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }}
            }}
            ,exportType:"{export_type}")
    }}"#
    );
    let res = schema.execute(&query).await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    let token = res.data.into_json().unwrap()["export"]
        .as_str()
        .unwrap()
        .to_string();
    read_export_file_with_retry(&token)
        .await
        .lines()
        .map(ToString::to_string)
        .collect()
}

/// Returns the client's serde form of a network record with the three `origin`
/// values at the top level, as the JSON export writes them.
fn flat_payload<T: serde::Serialize>(body: &T) -> serde_json::Value {
    let mut payload = serde_json::to_value(body).unwrap();
    let origin = payload.as_object_mut().unwrap().remove("origin").unwrap();
    for key in ["input_port", "channel_vlan", "vlan"] {
        payload[key] = origin[key].clone();
    }
    payload
}

/// Asserts that `keys` are the last keys of the JSON object `line`, in order.
fn assert_keys_in_order(line: &str, keys: &[&str]) {
    let positions: Vec<usize> = keys
        .iter()
        .map(|key| {
            line.find(&format!("\"{key}\":"))
                .unwrap_or_else(|| panic!("{key} missing from {line}"))
        })
        .collect();
    assert!(positions.is_sorted(), "{keys:?} out of order in {line}");
    let last = keys.last().unwrap();
    let tail = &line[*positions.last().unwrap() + last.len() + 3..];
    assert!(
        !tail.contains("\":"),
        "{last} is not the last key in {line}"
    );
}

#[tokio::test]
async fn export_kerberos_identification_fields() {
    let schema = TestSchema::new();
    let store = schema.db.kerberos_store().unwrap();
    let request = Kerberos {
        msg_type: 10,
        preauth: 2,
        req_etypes: vec![18, 17, 23, -135],
        ..kerberos_raw_event_body()
    };
    let reply = Kerberos {
        msg_type: 11,
        preauth: 2,
        enc_part_etype: Some(18),
        ticket_etype: Some(-128),
        ..kerberos_raw_event_body()
    };
    let timestamp = test_event_timestamp_nanos();
    insert_kerberos_record(&store, "src1", timestamp, &request);
    insert_kerberos_record(&store, "src1", timestamp + 1, &reply);

    let csv = export_identification_lines(&schema, "kerberos", "csv").await;
    assert_eq!(csv.len(), 2);
    assert!(csv[0].ends_with(&format!("\t{request}")));
    assert!(csv[0].ends_with("\tservice_name\t10\t2\t18,17,23,-135\t-\t-\t-\t-\t-"));
    assert!(csv[1].ends_with(&format!("\t{reply}")));
    assert!(csv[1].ends_with("\tservice_name\t11\t2\t-\t18\t-128\t-\t-\t-"));

    let lines = export_identification_lines(&schema, "kerberos", "json").await;
    assert_keys_in_order(
        &lines[0],
        &[
            "sname",
            "msg_type",
            "preauth",
            "req_etypes",
            "enc_part_etype",
            "ticket_etype",
            "input_port",
            "channel_vlan",
            "vlan",
        ],
    );
    let json: Vec<serde_json::Value> = lines
        .iter()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(json.len(), 2);
    assert_eq!(json[0]["msg_type"], serde_json::json!(10));
    assert_eq!(json[0]["preauth"], serde_json::json!(2));
    assert_eq!(json[0]["req_etypes"], serde_json::json!([18, 17, 23, -135]));
    assert!(json[0]["enc_part_etype"].is_null());
    assert!(json[0]["ticket_etype"].is_null());
    assert_eq!(json[1]["msg_type"], serde_json::json!(11));
    assert_eq!(json[1]["req_etypes"], serde_json::json!([]));
    assert_eq!(json[1]["enc_part_etype"], serde_json::json!(18));
    assert_eq!(json[1]["ticket_etype"], serde_json::json!(-128));
}

#[tokio::test]
async fn export_http_request_header_fields() {
    let schema = TestSchema::new();
    let store = schema.db.http_store().unwrap();
    let populated = http_raw_event_body();
    let empty = Http {
        request_header_names: Vec::new(),
        accept: String::new(),
        connection: String::new(),
        accept_encoding: String::new(),
        accept_language: String::new(),
        pragma: String::new(),
        ..http_raw_event_body()
    };
    let timestamp = test_event_timestamp_nanos();
    insert_http_record(&store, "src1", timestamp, &populated);
    insert_http_record(&store, "src1", timestamp + 1, &empty);

    let csv = export_identification_lines(&schema, "http", "csv").await;
    assert_eq!(csv.len(), 2);
    assert!(csv[0].ends_with(&format!("\t{populated}")));
    assert!(csv[0].ends_with(
        "\t-\tHost,Accept,Cookie,cookie\ttext/html\tkeep-alive\tgzip, deflate\ten-US,en;q=0.9\tno-cache\t-\t0\t-\t-\t-"
    ));
    assert!(csv[1].ends_with(&format!("\t{empty}")));
    assert!(csv[1].ends_with("\t-\t-\t-\t-\t-\t-\t-\t-\t0\t-\t-\t-"));

    let lines = export_identification_lines(&schema, "http", "json").await;
    assert_keys_in_order(
        &lines[0],
        &[
            "state",
            "request_header_names",
            "accept",
            "connection",
            "accept_encoding",
            "accept_language",
            "pragma",
            "file_sha256",
            "input_port",
            "channel_vlan",
            "vlan",
        ],
    );
    let json: Vec<serde_json::Value> = lines
        .iter()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(json.len(), 2);
    assert_eq!(
        json[0]["request_header_names"],
        serde_json::json!(["Host", "Accept", "Cookie", "cookie"])
    );
    assert_eq!(json[0]["accept"], serde_json::json!("text/html"));
    assert_eq!(json[0]["connection"], serde_json::json!("keep-alive"));
    assert_eq!(
        json[0]["accept_encoding"],
        serde_json::json!("gzip, deflate")
    );
    assert_eq!(
        json[0]["accept_language"],
        serde_json::json!("en-US,en;q=0.9")
    );
    assert_eq!(json[0]["pragma"], serde_json::json!("no-cache"));
    assert_eq!(json[1]["request_header_names"], serde_json::json!([]));
    for key in [
        "accept",
        "connection",
        "accept_encoding",
        "accept_language",
        "pragma",
    ] {
        assert_eq!(json[1][key], serde_json::json!(""), "{key}");
    }
}

#[tokio::test]
async fn export_ssh() {
    let schema = TestSchema::new();
    let store = schema.db.ssh_store().unwrap();

    insert_ssh_raw_event(&store, "src1", test_event_timestamp_nanos());
    insert_ssh_raw_event(&store, "ingest src 1", test_event_timestamp_nanos());

    // export csv file
    let query = r#"
    {
        export(
            filter:{
                protocol: "ssh",
                sensorId: "src1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.72", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            ,exportType:"csv")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "ssh", "csv").await;

    // export json file
    let query = r#"
    {
        export(
            filter:{
                protocol: "ssh",
                sensorId: "ingest src 1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.72", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            ,exportType:"json")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "ssh", "json").await;
}

#[tokio::test]
async fn export_dce_rpc() {
    let schema = TestSchema::new();
    let store = schema.db.dce_rpc_store().unwrap();

    insert_dce_rpc_raw_event(&store, "src1", test_event_timestamp_nanos());
    insert_dce_rpc_raw_event(&store, "ingest src 1", test_event_timestamp_nanos());

    // export csv file
    let query = r#"
    {
        export(
            filter:{
                protocol: "dce rpc",
                sensorId: "src1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            ,exportType:"csv")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "dce rpc", "csv").await;

    // export json file
    let query = r#"
    {
        export(
            filter:{
                protocol: "dce rpc",
                sensorId: "ingest src 1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            ,exportType:"json")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "dce rpc", "json").await;
}

#[tokio::test]
async fn export_log() {
    let schema = TestSchema::new();
    let store = schema.db.log_store().unwrap();

    insert_log_raw_event(
        &store,
        "src1",
        test_event_timestamp_nanos(),
        "kind1",
        b"log1",
    );
    insert_log_raw_event(
        &store,
        "ingest src 1",
        test_event_timestamp_nanos(),
        "kind2",
        b"log2",
    );

    // export csv file
    let query = r#"
    {
        export(
            filter:{
                protocol: "log",
                sensorId: "src1",
                kind: "kind1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
            }
            ,exportType:"csv")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "log", "csv").await;

    // export json file
    let query = r#"
            {
                export(
                    filter:{
                        protocol: "log",
                        sensorId: "ingest src 1",
                        kind: "kind2",
                        time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                    }
                    ,exportType:"json")
            }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "log", "json").await;
}

#[tokio::test]
async fn export_time_series() {
    let schema = TestSchema::new();
    let store = schema.db.periodic_time_series_store().unwrap();

    insert_time_series(&store, "src1", test_event_timestamp_nanos(), vec![0.0; 12]);
    insert_time_series(
        &store,
        "ingest src 1",
        test_event_timestamp_nanos(),
        vec![0.0; 12],
    );

    // export csv file
    let query = r#"
    {
        export(
            filter:{
                protocol: "periodic time series",
                sensorId: "src1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
            }
            ,exportType:"csv")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "periodic time series", "csv").await;

    // export json file
    let query = r#"
    {
        export(
            filter:{
                protocol: "periodic time series",
                sensorId: "ingest src 1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
            }
            ,exportType:"json")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "periodic time series", "json").await;
}

#[tokio::test]
async fn export_op_log() {
    let schema = TestSchema::new();
    let store = schema.db.op_log_store().unwrap();
    let generator: OnceLock<Arc<SequenceGenerator>> = OnceLock::new();

    insert_op_log_raw_event(&store, "service1", "src1", 1, &generator);
    insert_op_log_raw_event(&store, "service2", "src1", 1, &generator);

    // export csv file
    let query = r#"
    {
        export(
            filter:{
                protocol: "op_log",
                sensorId: "src1",
            }
            ,exportType:"csv")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "op_log", "csv").await;

    // export json file
    let query = r#"
    {
        export(
            filter:{
                protocol: "op_log",
                sensorId: "src1",
            }
            ,exportType:"json")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "op_log", "json").await;
}

#[tokio::test]
async fn export_ftp() {
    let schema = TestSchema::new();
    let store = schema.db.ftp_store().unwrap();

    insert_ftp_raw_event(&store, "src1", test_event_timestamp_nanos());
    insert_ftp_raw_event(&store, "ingest src 1", test_event_timestamp_nanos());

    // export csv file
    let query = r#"
    {
        export(
            filter:{
                protocol: "ftp",
                sensorId: "src1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            ,exportType:"csv")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "ftp", "csv").await;

    // export json file
    let query = r#"
    {
        export(
            filter:{
                protocol: "ftp",
                sensorId: "ingest src 1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            ,exportType:"json")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "ftp", "json").await;
}

#[tokio::test]
async fn export_mqtt() {
    let schema = TestSchema::new();
    let store = schema.db.mqtt_store().unwrap();

    insert_mqtt_raw_event(&store, "src1", test_event_timestamp_nanos());
    insert_mqtt_raw_event(&store, "ingest src 1", test_event_timestamp_nanos());

    // export csv file
    let query = r#"
    {
        export(
            filter:{
                protocol: "mqtt",
                sensorId: "src1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            ,exportType:"csv")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "mqtt", "csv").await;

    // export json file
    let query = r#"
    {
        export(
            filter:{
                protocol: "mqtt",
                sensorId: "ingest src 1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            ,exportType:"json")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "mqtt", "json").await;
}

#[tokio::test]
async fn export_ldap() {
    let schema = TestSchema::new();
    let store = schema.db.ldap_store().unwrap();

    insert_ldap_raw_event(&store, "src1", test_event_timestamp_nanos());
    insert_ldap_raw_event(&store, "ingest src 1", test_event_timestamp_nanos());

    // export csv file
    let query = r#"
    {
        export(
            filter:{
                protocol: "ldap",
                sensorId: "src1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            ,exportType:"csv")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "ldap", "csv").await;

    // export json file
    let query = r#"
    {
        export(
            filter:{
                protocol: "ldap",
                sensorId: "ingest src 1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            ,exportType:"json")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "ldap", "json").await;
}

#[tokio::test]
async fn export_tls() {
    let schema = TestSchema::new();
    let store = schema.db.tls_store().unwrap();

    insert_tls_raw_event(&store, "src1", test_event_timestamp_nanos());
    insert_tls_raw_event(&store, "ingest src 1", test_event_timestamp_nanos());

    // export csv file
    let query = r#"
    {
        export(
            filter:{
                protocol: "tls",
                sensorId: "src1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            ,exportType:"csv")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "tls", "csv").await;

    // export json file
    let query = r#"
    {
        export(
            filter:{
                protocol: "tls",
                sensorId: "ingest src 1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            ,exportType:"json")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "tls", "json").await;
}

#[tokio::test]
async fn export_smb() {
    let schema = TestSchema::new();
    let store = schema.db.smb_store().unwrap();

    insert_smb_raw_event(&store, "src1", test_event_timestamp_nanos());
    insert_smb_raw_event(&store, "ingest src 1", test_event_timestamp_nanos());

    // export csv file
    let query = r#"
    {
        export(
            filter:{
                protocol: "smb",
                sensorId: "src1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            ,exportType:"csv")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "smb", "csv").await;

    // export json file
    let query = r#"
    {
        export(
            filter:{
                protocol: "smb",
                sensorId: "ingest src 1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            ,exportType:"json")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "smb", "json").await;
}

#[tokio::test]
async fn export_nfs() {
    let schema = TestSchema::new();
    let store = schema.db.nfs_store().unwrap();

    insert_nfs_raw_event(&store, "src1", test_event_timestamp_nanos());
    insert_nfs_raw_event(&store, "ingest src 1", test_event_timestamp_nanos());

    // export csv file
    let query = r#"
    {
        export(
            filter:{
                protocol: "nfs",
                sensorId: "src1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            ,exportType:"csv")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "nfs", "csv").await;

    // export json file
    let query = r#"
    {
        export(
            filter:{
                protocol: "nfs",
                sensorId: "ingest src 1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            ,exportType:"json")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "nfs", "json").await;
}

#[tokio::test]
async fn export_bootp() {
    let schema = TestSchema::new();
    let store = schema.db.bootp_store().unwrap();

    insert_bootp_raw_event(&store, "src1", test_event_timestamp_nanos());
    insert_bootp_raw_event(&store, "ingest src 1", test_event_timestamp_nanos());

    // export csv file
    let query = r#"
    {
        export(
            filter:{
                protocol: "bootp",
                sensorId: "src1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            ,exportType:"csv")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "bootp", "csv").await;

    // export json file
    let query = r#"
    {
        export(
            filter:{
                protocol: "bootp",
                sensorId: "ingest src 1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            ,exportType:"json")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "bootp", "json").await;
}

#[tokio::test]
async fn export_dhcp() {
    let schema = TestSchema::new();
    let store = schema.db.dhcp_store().unwrap();

    insert_dhcp_raw_event(&store, "src1", test_event_timestamp_nanos());
    insert_dhcp_raw_event(&store, "ingest src 1", test_event_timestamp_nanos());

    // export csv file
    let query = r#"
    {
        export(
            filter:{
                protocol: "dhcp",
                sensorId: "src1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            ,exportType:"csv")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "dhcp", "csv").await;

    // export json file
    let query = r#"
    {
        export(
            filter:{
                protocol: "dhcp",
                sensorId: "ingest src 1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            ,exportType:"json")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "dhcp", "json").await;
}

#[tokio::test]
async fn export_dhcp_identification_fields() {
    let schema = TestSchema::new();
    let store = schema.db.dhcp_store().unwrap();
    let with_mac = Dhcp {
        xid: 0x8000_0001,
        chaddr: vec![0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e],
        src_mac: Some([0xaa, 0xbb, 0xcc, 0x00, 0x11, 0x22]),
        ..dhcp_raw_event_body()
    };
    let without_mac = Dhcp {
        xid: 7,
        chaddr: vec![0x01, 0x02],
        src_mac: None,
        ..dhcp_raw_event_body()
    };
    let timestamp = test_event_timestamp_nanos();
    insert_dhcp_record(&store, "src1", timestamp, &with_mac);
    insert_dhcp_record(&store, "src1", timestamp + 1, &without_mac);

    let csv = export_identification_lines(&schema, "dhcp", "csv").await;
    assert_eq!(csv.len(), 2);
    assert!(csv[0].ends_with(&format!("\t{with_mac}")));
    assert!(csv[0].contains("\t2147483649\t0,26,43,60,77,94\taa:bb:cc:00:11:22\t"));
    assert!(csv[1].ends_with(&format!("\t{without_mac}")));
    assert!(csv[1].contains("\t7\t1,2\t-\t"));

    let lines = export_identification_lines(&schema, "dhcp", "json").await;
    assert_keys_in_order(
        &lines[1],
        &[
            "options",
            "xid",
            "chaddr",
            "src_mac",
            "op",
            "htype",
            "hops",
            "flags",
            "sname",
            "file",
            "ip_ttl",
            "option_codes",
            "max_msg_size",
            "input_port",
            "channel_vlan",
            "vlan",
        ],
    );
    let json: Vec<serde_json::Value> = lines
        .iter()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(json.len(), 2);
    assert_eq!(json[0]["xid"], serde_json::json!(2_147_483_649_u32));
    assert_eq!(
        json[0]["chaddr"],
        serde_json::json!([0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e])
    );
    assert_eq!(
        json[0]["src_mac"],
        serde_json::json!([0xaa, 0xbb, 0xcc, 0x00, 0x11, 0x22])
    );
    assert_eq!(json[1]["xid"], serde_json::json!(7));
    assert_eq!(json[1]["chaddr"], serde_json::json!([1, 2]));
    assert!(json[1]["src_mac"].is_null());
}

#[tokio::test]
async fn export_download_path_uses_host_fqdn_under_bootroot() {
    let schema = TestSchema::new_with_node_name("node1.example.test");
    let store = schema.db.conn_store().unwrap();

    insert_conn_raw_event(&store, "src1", test_event_timestamp_nanos(), 12345);

    let query = r#"
    {
        export(
            filter:{
                protocol: "conn",
                sensorId: "src1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.72", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46378, end: 46379 }
                respPort: { start: 50, end: 200 }
            }
            ,exportType:"csv")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response_with_node_name(&schema, &res, "conn", "csv", "node1.example.test").await;
}

#[tokio::test]
async fn export_icmp() {
    let schema = TestSchema::new();
    let store = schema.db.icmp_store().unwrap();

    insert_icmp_raw_event(&store, "src1", test_event_timestamp_nanos());
    insert_icmp_raw_event(&store, "ingest src 1", test_event_timestamp_nanos());

    // export csv file
    let query = r#"
    {
        export(
            filter:{
                protocol: "icmp",
                sensorId: "src1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
            }
            ,exportType:"csv")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "icmp", "csv").await;

    // export json file
    let query = r#"
    {
        export(
            filter:{
                protocol: "icmp",
                sensorId: "ingest src 1",
                time: { start: "2026-01-01T00:00:00Z", end: "2026-01-02T00:00:00Z" }
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
            }
            ,exportType:"json")
    }"#;
    let res = schema.execute(query).await;
    assert_export_response(&schema, &res, "icmp", "json").await;
}

/// The detached export task must be registered in the top-level tracker so the
/// generation's drain waits for an accepted export to finish before
/// `database.shutdown()`. This drives `export_by_protocol` directly with a
/// tracker, then drains it and asserts the export's output file exists once the
/// drain has returned — the drain could only have observed it by waiting for
/// the registered task.
#[tokio::test]
async fn export_task_is_registered_and_drained() {
    use std::time::Duration;

    use crate::cancellation::{DrainOutcome, TaskTracker};

    let db_dir = tempdir().expect("db dir");
    let db = Database::open(db_dir.path(), &DbOptions::default()).expect("open db");
    let store = db.conn_store().expect("conn store");
    let ts = test_event_timestamp_nanos();
    insert_conn_raw_event(&store, "src1", ts, ts);

    let export_dir = tempdir().expect("export dir");
    let done_path = export_dir.path().join("conn_export.csv");
    let progress_path = export_dir.path().join("conn_export.csv.dump");

    let tracker = TaskTracker::new();
    let mut filter = export_filter_base("conn");
    filter.time = Some(TimeRange {
        start: Some(DateTime::from_timestamp_nanos(ts - 1)),
        end: Some(DateTime::from_timestamp_nanos(ts + 1)),
    });

    super::export_by_protocol(
        &tracker,
        db.clone(),
        &filter,
        "csv".to_string(),
        export_dir.path(),
        "conn_export",
    )
    .await
    .expect("export should be accepted while the tracker is open");

    let outcome = tracker
        .cancel_and_drain(Duration::from_secs(30))
        .await
        .expect("drain should not hit a poisoned lock");
    assert_eq!(
        outcome,
        DrainOutcome::Drained,
        "the export task should finish within the drain timeout"
    );
    assert!(
        done_path.exists(),
        "the drain must have waited for the registered export to finalize its output file"
    );
    assert!(!progress_path.exists());
}

/// Once the tracker is closed, `export_by_protocol` cannot register new work.
/// This is the narrow shutdown-window edge: web-first shutdown normally keeps
/// new export requests from arriving at all, so nothing is spawned and no
/// output is produced, but the request itself is not turned into a hard error.
#[tokio::test]
async fn export_after_tracker_closed_registers_nothing() {
    use std::time::Duration;

    use crate::cancellation::TaskTracker;

    let db_dir = tempdir().expect("db dir");
    let db = Database::open(db_dir.path(), &DbOptions::default()).expect("open db");
    let store = db.conn_store().expect("conn store");
    let ts = test_event_timestamp_nanos();
    insert_conn_raw_event(&store, "src1", ts, ts);

    let export_dir = tempdir().expect("export dir");
    let done_path = export_dir.path().join("conn_export.csv");
    let progress_path = export_dir.path().join("conn_export.csv.dump");

    let tracker = TaskTracker::new();
    // Drain it empty so it is closed, standing in for a shutdown already begun.
    tracker
        .cancel_and_drain(Duration::from_secs(5))
        .await
        .expect("empty drain");

    let filter = export_filter_base("conn");
    super::export_by_protocol(
        &tracker,
        db.clone(),
        &filter,
        "csv".to_string(),
        export_dir.path(),
        "conn_export",
    )
    .await
    .expect("a closed tracker is reported, not surfaced as a request error");

    assert_eq!(tracker.pending_count(), 0);
    assert!(matches!(
        tracker
            .drain(Duration::from_secs(5))
            .await
            .expect("drain closed tracker"),
        crate::cancellation::DrainOutcome::Drained
    ));

    assert!(
        !done_path.exists(),
        "no export task should run once the tracker is closed"
    );
    assert!(!progress_path.exists());
}

fn fixed_export_time() -> jiff::ZonedDateTime {
    "2024-03-04T05:06:07+00:00[UTC]".parse().unwrap()
}

async fn start_fixed(
    schema: &TestSchema,
    protocol: &str,
    sensor: &str,
) -> async_graphql::Result<String> {
    let mut filter = export_filter_base(protocol);
    filter.sensor_id = sensor.to_string();
    if protocol == "op_log" {
        let ts = test_event_timestamp_nanos() + i64::from(sensor == "sensor-b");
        filter.time = Some(TimeRange {
            start: Some(DateTime::from_timestamp_nanos(ts)),
            end: Some(DateTime::from_timestamp_nanos(ts + 1)),
        });
    }
    super::start_export(
        &schema.db,
        schema.export_dir.path(),
        &crate::graphql::NodeName("giganto1".into()),
        &schema.top_level_tracker,
        &filter,
        "csv".into(),
        &fixed_export_time(),
    )
    .await
}

fn download_file(download: &str) -> std::path::PathBuf {
    download.split_once('@').unwrap().0.into()
}

async fn wait_done(path: &std::path::Path) {
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        while !path.is_file() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("export completion");
}

#[tokio::test]
async fn exports_claim_unique_paths_concurrently_and_sequentially() {
    for protocol in ["conn", "op_log", "statistics"] {
        let schema = TestSchema::new();
        let ts = test_event_timestamp_nanos();
        match protocol {
            "conn" => {
                let store = schema.db.conn_store().unwrap();
                insert_conn_raw_event(&store, "sensor-a", ts, ts);
                insert_conn_raw_event(&store, "sensor-b", ts + 1, ts + 1);
            }
            "op_log" => {
                let store = schema.db.op_log_store().unwrap();
                let generator = OnceLock::new();
                insert_op_log_raw_event(&store, "service-a", "sensor-a", ts, &generator);
                insert_op_log_raw_event(&store, "service-b", "sensor-b", ts + 1, &generator);
            }
            _ => {
                let store = schema.db.statistics_store().unwrap();
                insert_statistics_raw_event(&store, ts, "sensor-a", 1, 1, 111, 1000);
                insert_statistics_raw_event(&store, ts + 1, "sensor-b", 1, 1, 222, 2000);
            }
        }
        let control = Arc::new(super::ExportTestControl::new());
        let registration =
            super::register_export_test_control(schema.export_dir.path(), Arc::clone(&control));
        let a = download_file(&start_fixed(&schema, protocol, "sensor-a").await.unwrap());
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            control.started.notified(),
        )
        .await
        .unwrap();
        drop(registration);
        let b = download_file(&start_fixed(&schema, protocol, "sensor-b").await.unwrap());
        assert!(b.ends_with(format!("{protocol}_20240304_050607_1.csv")));
        wait_done(&b).await;
        control.release.notify_one();
        tokio::time::timeout(std::time::Duration::from_secs(30), async {
            while !control.finished.load(std::sync::atomic::Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        wait_done(&a).await;
        let first = fs::read(&a).unwrap();
        let second = fs::read(&b).unwrap();
        assert!(!first.is_empty() && !second.is_empty());
        assert_ne!(first, second);
        assert!(String::from_utf8_lossy(&first).contains("sensor-a"));
        assert!(!String::from_utf8_lossy(&first).contains("sensor-b"));
        assert!(String::from_utf8_lossy(&second).contains("sensor-b"));
        assert!(!String::from_utf8_lossy(&second).contains("sensor-a"));
        let c = download_file(&start_fixed(&schema, protocol, "sensor-b").await.unwrap());
        wait_done(&c).await;
        assert_ne!(a, c);
        assert_eq!(fs::read(&a).unwrap(), first);
        assert_eq!(fs::read(&c).unwrap(), second);
    }
}

#[tokio::test]
async fn export_claim_skips_existing_entries_and_exhaustion() {
    use std::os::unix::fs::symlink;
    for case in ["done", "progress", "symlink"] {
        let schema = TestSchema::new();
        let base = schema.export_dir.path().join("conn_20240304_050607.csv");
        let progress = base.with_extension("csv.dump");
        match case {
            "done" => fs::write(&base, b"original").unwrap(),
            "progress" => fs::write(&progress, b"original").unwrap(),
            _ => symlink("missing", &base).unwrap(),
        }
        let download = start_fixed(&schema, "conn", "src1").await.unwrap();
        let result = download_file(&download);
        assert!(result.ends_with("conn_20240304_050607_1.csv"));
        wait_done(&result).await;
        match case {
            "done" => assert_eq!(fs::read(&base).unwrap(), b"original"),
            "progress" => assert_eq!(fs::read(&progress).unwrap(), b"original"),
            _ => assert!(
                fs::symlink_metadata(&base)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            ),
        }
        if case != "progress" {
            assert!(!progress.exists());
        }
    }
    let schema = TestSchema::new();
    for n in 0..1000 {
        let suffix = if n == 0 {
            String::new()
        } else {
            format!("_{n}")
        };
        fs::write(
            schema
                .export_dir
                .path()
                .join(format!("conn_20240304_050607{suffix}.csv")),
            b"original",
        )
        .unwrap();
    }
    assert!(start_fixed(&schema, "conn", "src1").await.is_err());
    assert_eq!(
        fs::read_dir(schema.export_dir.path()).unwrap().count(),
        1000
    );
    for entry in fs::read_dir(schema.export_dir.path()).unwrap() {
        assert_eq!(fs::read(entry.unwrap().path()).unwrap(), b"original");
    }
}

#[tokio::test]
async fn export_claim_cleanup_and_errors() {
    let schema = TestSchema::new();
    let expected = schema.export_dir.path().join("conn_20240304_050607.csv");
    let token = start_fixed(&schema, "conn", "src1").await.unwrap();
    assert_eq!(token, format!("{}@giganto1", expected.display()));
    wait_done(&expected).await;
    for poisoned in [false, true] {
        let schema = TestSchema::new();
        if poisoned {
            schema.top_level_tracker.poison_admission_lock();
        } else {
            schema.top_level_tracker.close().unwrap();
        }
        assert!(start_fixed(&schema, "conn", "src1").await.is_ok());
        assert_eq!(fs::read_dir(schema.export_dir.path()).unwrap().count(), 0);
    }
    let schema = TestSchema::new();
    assert!(start_fixed(&schema, "unknown", "src1").await.is_err());
    assert_eq!(fs::read_dir(schema.export_dir.path()).unwrap().count(), 0);
    let bad = schema.export_dir.path().join("file");
    fs::write(&bad, b"original").unwrap();
    let err = super::start_export(
        &schema.db,
        &bad,
        &crate::graphql::NodeName("node".into()),
        &schema.top_level_tracker,
        &export_filter_base("conn"),
        "csv".into(),
        &fixed_export_time(),
    )
    .await
    .unwrap_err();
    assert!(format!("{err:?}").contains(&bad.display().to_string()));
    assert_eq!(fs::read(&bad).unwrap(), b"original");
}

#[tokio::test]
async fn export_rename_failure_removes_progress() {
    let schema = TestSchema::new();
    let control = Arc::new(super::ExportTestControl::new());
    let _registration =
        super::register_export_test_control(schema.export_dir.path(), Arc::clone(&control));
    let done = download_file(&start_fixed(&schema, "conn", "src1").await.unwrap());
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        control.started.notified(),
    )
    .await
    .unwrap();
    fs::create_dir(&done).unwrap();
    control.release.notify_one();
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        while !control.finished.load(std::sync::atomic::Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(done.is_dir());
    assert!(!done.with_extension("csv.dump").exists());
}

#[tokio::test]
async fn export_writer_failure_removes_progress() {
    let dir = tempdir().unwrap();
    let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
    let store = db.conn_store().unwrap();
    let ts = test_event_timestamp_nanos();
    insert_conn_raw_event(&store, "src1", ts, ts);
    let (from, to) = sensor_bounds("src1");
    let iter = store.boundary_iter(&from, &to, Direction::Forward);
    let progress_path = dir.path().join("writer.csv.dump");
    let done_path = dir.path().join("writer.csv");
    fs::write(&progress_path, b"").unwrap();
    let claim = ExportClaim {
        file: fs::File::open(&progress_path).unwrap(),
        progress_path: progress_path.clone(),
        done_path: done_path.clone(),
        remove_on_drop: true,
    };
    assert!(
        export_file::<_, Conn, super::ConnJsonOutput>(
            iter.map(|row| row
                .map(|(key, value)| (key, bincode::serialize(&value).unwrap().into_boxed_slice()))
                .or_else(|_| Ok::<_, rocksdb::Error>((
                    Box::from(&b"key"[..]),
                    Box::from(&b"invalid"[..])
                )))),
            &export_filter_base("conn"),
            "csv",
            claim,
            0
        )
        .await
        .is_err()
    );
    assert!(!progress_path.exists());
    assert!(!done_path.exists());
}

#[tokio::test]
async fn export_arp_exact_json_and_tsv_use_storage_times() {
    use giganto_client::ingest::network::{Arp, CaptureOrigin};
    use serde_json::json;

    use crate::{
        graphql::network::tests::arp_body,
        storage::{StorageKey, UniqueAppend},
    };

    let schema = TestSchema::new();
    let store = schema.db.arp_store().unwrap();
    let timestamp = test_event_timestamp_nanos();
    let first = arp_body(timestamp);
    let mut second = first.clone();
    second.sender_mac = [0x11; 6];
    let third = Arp {
        op: 2,
        origin: CaptureOrigin::default(),
        eth_src_mac: None,
        eth_dst_mac: None,
        gratuitous: true,
        ..first.clone()
    };
    let fourth = Arp {
        op: u16::MAX,
        ..third.clone()
    };
    let bodies = [first, second, third, fourth];
    let key = StorageKey::builder()
        .start_key("src1")
        .end_key(timestamp)
        .build()
        .key();
    for (index, body) in bodies.iter().enumerate() {
        assert_eq!(
            store
                .append_unique(&key, &bincode::serialize(body).unwrap())
                .await
                .unwrap(),
            UniqueAppend::Stored(timestamp + i64::try_from(index).unwrap())
        );
    }
    let csv = export_identification_lines(&schema, "arp", "csv").await;
    let lines = export_identification_lines(&schema, "arp", "json").await;
    assert_eq!(csv.len(), 4);
    assert_eq!(lines.len(), 4);
    for (index, body) in bodies.iter().enumerate() {
        let time = DateTime::from_timestamp_nanos(timestamp + i64::try_from(index).unwrap())
            .format_unix_seconds_with_nanos();
        assert_eq!(csv[index], format!("{time}\tsrc1\t{body}"));
        let optional = index < 2;
        let expected = json!({
            "time": time, "sensor": "src1", "start_time": timestamp, "op": body.op,
            "sender_mac": if index == 1 { "11:11:11:11:11:11" } else { "aa:bb:cc:dd:ee:ff" },
            "sender_ip": "192.168.4.76", "target_mac": "00:00:00:00:00:00", "target_ip": "192.168.4.77",
            "eth_src_mac": if optional { json!("00:1a:2b:3c:4d:5e") } else { json!(null) },
            "eth_dst_mac": if optional { json!("ff:ff:ff:ff:ff:ff") } else { json!(null) },
            "gratuitous": !optional,
            "input_port": if optional { "0000:3b:00.0" } else { "" },
            "channel_vlan": if optional { json!(100) } else { json!(null) },
            "vlan": if optional { json!(0) } else { json!(null) }
        });
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&lines[index]).unwrap(),
            expected
        );
        // `vlan` moved to the end of the line together with the origin.
        assert_keys_in_order(
            &lines[index],
            &["gratuitous", "input_port", "channel_vlan", "vlan"],
        );
        // The storage time and the sensor precede the record's twelve columns.
        assert_eq!(csv[index].split('\t').count(), 14);
    }
    assert!(
        csv[0].ends_with("\t00:1a:2b:3c:4d:5e\tff:ff:ff:ff:ff:ff\tfalse\t0000:3b:00.0\t100\t0")
    );
    assert!(csv[2].ends_with("\t-\t-\ttrue\t-\t-\t-"));
    for port in ["origPort", "respPort"] {
        let query = format!(
            r#"{{ export(filter: {{ protocol: "arp", sensorId: "src1", {port}: {{ start: 0 }} }}, exportType: "json") }}"#
        );
        let res = schema.execute(&query).await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        let token = res.data.into_json().unwrap()["export"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(read_export_file_with_retry(&token).await, "");
    }
}

#[tokio::test]
async fn export_structured_dns_json_and_csv() {
    use crate::graphql::network::tests::{dns_body, structured_dns_body};

    let schema = TestSchema::new();
    let store = schema.db.dns_store().unwrap();
    let bodies = [
        structured_dns_body(),
        giganto_client::ingest::network::Dns {
            answers: vec![],
            authorities: vec![],
            additionals: vec![],
            edns: None,
            ..dns_body()
        },
    ];
    let timestamp = test_event_timestamp_nanos();
    for (offset, body) in bodies.iter().enumerate() {
        let key = crate::storage::StorageKey::builder()
            .start_key("src1")
            .end_key(timestamp + i64::try_from(offset).unwrap())
            .build()
            .key();
        store
            .append(&key, &bincode::serialize(body).unwrap())
            .unwrap();
    }
    let csv = export_identification_lines(&schema, "dns", "csv").await;
    let json = export_identification_lines(&schema, "dns", "json").await;
    assert_eq!(csv.len(), bodies.len());
    assert_eq!(json.len(), bodies.len());
    for ((csv, json), body) in csv.iter().zip(&json).zip(&bodies) {
        assert!(csv.ends_with(&format!("\t{body}")));
        let value: serde_json::Value = serde_json::from_str(json).unwrap();
        assert!(value.get("answer").is_none());
        assert!(value.get("ttl").is_none());
        assert_eq!(value["ad_flag"], body.ad_flag);
        assert_eq!(value["cd_flag"], body.cd_flag);
        for (field, expected) in [
            ("answers", serde_json::to_value(&body.answers).unwrap()),
            (
                "authorities",
                serde_json::to_value(&body.authorities).unwrap(),
            ),
            (
                "additionals",
                serde_json::to_value(&body.additionals).unwrap(),
            ),
            ("edns", serde_json::to_value(&body.edns).unwrap()),
        ] {
            assert_eq!(value[field], expected, "{field}");
        }
    }
    // The enum stays externally tagged, and byte payloads stay numeric arrays.
    let value: serde_json::Value = serde_json::from_str(&json[0]).unwrap();
    assert_eq!(
        value["answers"][7]["data"],
        serde_json::json!({"Raw": [0, 128, 255]})
    );
    assert_eq!(
        value["edns"]["options"][0]["data"],
        serde_json::json!([0, 128, 255])
    );
    let empty: serde_json::Value = serde_json::from_str(&json[1]).unwrap();
    assert!(empty["edns"].is_null());
}

#[tokio::test]
async fn export_dhcp_and_radius_appended_fields() {
    let schema = TestSchema::new();
    let store = schema.db.dhcp_store().unwrap();
    let timestamp = test_event_timestamp_nanos();
    let bodies = [
        dhcp_raw_event_body(),
        Dhcp {
            ip_ttl: None,
            ..dhcp_raw_event_body()
        },
    ];
    for (offset, body) in bodies.iter().enumerate() {
        insert_dhcp_record(
            &store,
            "src1",
            timestamp + i64::try_from(offset).unwrap(),
            body,
        );
    }
    let csv = export_identification_lines(&schema, "dhcp", "csv").await;
    let json = export_identification_lines(&schema, "dhcp", "json").await;
    assert_eq!(csv.len(), 2);
    assert_eq!(json.len(), 2);
    for ((csv, json), body) in csv.iter().zip(&json).zip(&bodies) {
        assert!(csv.ends_with(&format!("\t{body}")));
        let value: serde_json::Value = serde_json::from_str(json).unwrap();
        assert_eq!(value["op"], 2);
        assert_eq!(value["htype"], 1);
        assert_eq!(value["hops"], 3);
        assert_eq!(value["flags"], 32768);
        assert_eq!(value["sname"], "boot.example");
        assert_eq!(value["file"], "boot.img");
        assert_eq!(value["ip_ttl"], serde_json::to_value(body.ip_ttl).unwrap());
    }
    let body = crate::graphql::network::tests::radius_body();
    let store = schema.db.radius_store().unwrap();
    let key = crate::storage::StorageKey::builder()
        .start_key("src1")
        .end_key(timestamp)
        .build()
        .key();
    store
        .append(&key, &bincode::serialize(&body).unwrap())
        .unwrap();
    let csv = export_identification_lines(&schema, "radius", "csv").await;
    let json = export_identification_lines(&schema, "radius", "json").await;
    assert_eq!(csv.len(), 1);
    assert_eq!(json.len(), 1);
    assert!(csv[0].ends_with(&format!("\t{body}")));
    let value: serde_json::Value = serde_json::from_str(&json[0]).unwrap();
    assert_eq!(value["acct_status_type"], 3);
    assert_eq!(value["framed_ip"], "10.0.0.9");
    assert_eq!(value["calling_station_id"], serde_json::json!([0, 31, 255]));
    assert_eq!(value["called_station_id"], serde_json::json!([0, 30, 254]));
    assert_eq!(value["nas_port_id"], serde_json::json!([87, 128]));
    assert_eq!(value["acct_session_id"], serde_json::json!([44, 129]));
}

#[tokio::test]
async fn export_tcp_syn_exact_json_and_tsv_use_storage_times() {
    use crate::{
        graphql::network::tests::{empty_tcp_syn_body, tcp_syn_body},
        storage::{StorageKey, UniqueAppend},
    };
    let schema = TestSchema::new();
    let store = schema.db.tcp_syn_store().unwrap();
    let timestamp = test_event_timestamp_nanos();
    let bodies = [tcp_syn_body(timestamp), empty_tcp_syn_body(timestamp)];
    let key = StorageKey::builder()
        .start_key("src1")
        .end_key(timestamp)
        .build()
        .key();
    for (index, body) in bodies.iter().enumerate() {
        assert_eq!(
            store
                .append_unique(&key, &bincode::serialize(body).unwrap())
                .await
                .unwrap(),
            UniqueAppend::Stored(timestamp + i64::try_from(index).unwrap())
        );
    }
    let csv = export_identification_lines(&schema, "tcp syn", "csv").await;
    let lines = export_identification_lines(&schema, "tcp syn", "json").await;
    assert_eq!(csv.len(), 2);
    assert_eq!(lines.len(), 2);
    for (index, body) in bodies.iter().enumerate() {
        let time = DateTime::from_timestamp_nanos(timestamp + i64::try_from(index).unwrap())
            .format_unix_seconds_with_nanos();
        assert_eq!(csv[index], format!("{time}\tsrc1\t{body}"));
        // The client's serde form is the payload contract, except Ethernet MAC strings.
        let mut payload = flat_payload(body);
        payload["eth_src_mac"] = if index == 0 {
            serde_json::json!("00:1a:2b:3c:4d:5e")
        } else {
            serde_json::Value::Null
        };
        payload["eth_dst_mac"] = if index == 0 {
            serde_json::json!("ff:ff:ff:ff:ff:ff")
        } else {
            serde_json::Value::Null
        };
        let mut expected = format!(
            "{{\"time\":{},\"sensor\":\"src1\"",
            serde_json::to_string(&time).unwrap()
        );
        for field in [
            "orig_addr",
            "orig_port",
            "resp_addr",
            "resp_port",
            "start_time",
            "eth_src_mac",
            "eth_dst_mac",
            "ip_ttl",
            "df",
            "tcp_flags",
            "window",
            "window_scale",
            "mss",
            "options",
            "input_port",
            "channel_vlan",
            "vlan",
        ] {
            write!(expected, ",\"{field}\":{}", payload[field]).unwrap();
        }
        expected.push('}');
        assert_eq!(lines[index], expected);
    }
}

#[tokio::test]
async fn export_dhcpv6_exact_json_and_tsv_use_storage_times() {
    use crate::{
        graphql::network::tests::{dhcpv6_body, empty_dhcpv6_body},
        storage::{StorageKey, UniqueAppend},
    };
    let schema = TestSchema::new();
    let store = schema.db.dhcpv6_store().unwrap();
    let timestamp = test_event_timestamp_nanos();
    let bodies = [dhcpv6_body(timestamp), empty_dhcpv6_body(timestamp)];
    let key = StorageKey::builder()
        .start_key("src1")
        .end_key(timestamp)
        .build()
        .key();
    for (index, body) in bodies.iter().enumerate() {
        assert_eq!(
            store
                .append_unique(&key, &bincode::serialize(body).unwrap())
                .await
                .unwrap(),
            UniqueAppend::Stored(timestamp + i64::try_from(index).unwrap())
        );
    }
    let csv = export_identification_lines(&schema, "dhcpv6", "csv").await;
    let lines = export_identification_lines(&schema, "dhcpv6", "json").await;
    assert_eq!(csv.len(), 2);
    assert_eq!(lines.len(), 2);
    for (index, body) in bodies.iter().enumerate() {
        let time = DateTime::from_timestamp_nanos(timestamp + i64::try_from(index).unwrap())
            .format_unix_seconds_with_nanos();
        assert_eq!(csv[index], format!("{time}\tsrc1\t{body}"));
        // The client's serde form is the payload contract, except Ethernet MAC strings.
        let mut payload = flat_payload(body);
        payload["eth_src_mac"] = if index == 0 {
            serde_json::json!("00:1a:2b:3c:4d:5e")
        } else {
            serde_json::Value::Null
        };
        let mut expected = format!(
            "{{\"time\":{},\"sensor\":\"src1\"",
            serde_json::to_string(&time).unwrap()
        );
        for field in [
            "orig_addr",
            "orig_port",
            "resp_addr",
            "resp_port",
            "start_time",
            "eth_src_mac",
            "relays",
            "msg_type",
            "transaction_id",
            "client_duid",
            "server_duid",
            "ia_na",
            "ia_pd",
            "status",
            "options",
            "input_port",
            "channel_vlan",
            "vlan",
        ] {
            let value = match field {
                "relays" => serde_json::to_string(&body.relays).unwrap(),
                "ia_na" => serde_json::to_string(&body.ia_na).unwrap(),
                "ia_pd" => serde_json::to_string(&body.ia_pd).unwrap(),
                "status" => serde_json::to_string(&body.status).unwrap(),
                "options" => serde_json::to_string(&body.options).unwrap(),
                _ => payload[field].to_string(),
            };
            write!(expected, ",\"{field}\":{value}").unwrap();
        }
        expected.push('}');
        assert_eq!(lines[index], expected);
    }
}

#[tokio::test]
async fn export_mdns_exact_json_and_tsv_use_storage_times() {
    use crate::{
        graphql::network::tests::{empty_mdns_body, mdns_body},
        storage::{StorageKey, UniqueAppend},
    };
    let schema = TestSchema::new();
    let store = schema.db.mdns_store().unwrap();
    let timestamp = test_event_timestamp_nanos();
    let bodies = [mdns_body(timestamp), empty_mdns_body(timestamp)];
    let key = StorageKey::builder()
        .start_key("src1")
        .end_key(timestamp)
        .build()
        .key();
    for (index, body) in bodies.iter().enumerate() {
        assert_eq!(
            store
                .append_unique(&key, &bincode::serialize(body).unwrap())
                .await
                .unwrap(),
            UniqueAppend::Stored(timestamp + i64::try_from(index).unwrap())
        );
    }
    let csv = export_identification_lines(&schema, "mdns", "csv").await;
    let lines = export_identification_lines(&schema, "mdns", "json").await;
    assert_eq!(csv.len(), 2);
    assert_eq!(lines.len(), 2);
    for (index, body) in bodies.iter().enumerate() {
        let time = DateTime::from_timestamp_nanos(timestamp + i64::try_from(index).unwrap())
            .format_unix_seconds_with_nanos();
        assert_eq!(csv[index], format!("{time}\tsrc1\t{body}"));
        // The client's serde form is the payload contract, except Ethernet MAC strings.
        let mut payload = flat_payload(body);
        payload["eth_src_mac"] = if index == 0 {
            serde_json::json!("00:1a:2b:3c:4d:5e")
        } else {
            serde_json::Value::Null
        };
        let mut expected = format!(
            "{{\"time\":{},\"sensor\":\"src1\"",
            serde_json::to_string(&time).unwrap()
        );
        for field in [
            "orig_addr",
            "orig_port",
            "resp_addr",
            "resp_port",
            "start_time",
            "eth_src_mac",
            "trans_id",
            "flags",
            "questions",
            "answers",
            "authorities",
            "additionals",
            "edns",
            "input_port",
            "channel_vlan",
            "vlan",
        ] {
            let value = match field {
                "questions" => serde_json::to_string(&body.questions).unwrap(),
                "answers" => serde_json::to_string(&body.answers).unwrap(),
                "authorities" => serde_json::to_string(&body.authorities).unwrap(),
                "additionals" => serde_json::to_string(&body.additionals).unwrap(),
                "edns" => serde_json::to_string(&body.edns).unwrap(),
                _ => payload[field].to_string(),
            };
            write!(expected, ",\"{field}\":{value}").unwrap();
        }
        expected.push('}');
        assert_eq!(lines[index], expected);
    }
}

#[tokio::test]
async fn export_nbns_exact_json_and_tsv_use_storage_times() {
    use crate::{
        graphql::network::tests::{empty_nbns_body, nbns_body},
        storage::{StorageKey, UniqueAppend},
    };
    let schema = TestSchema::new();
    let store = schema.db.nbns_store().unwrap();
    let timestamp = test_event_timestamp_nanos();
    let bodies = [nbns_body(timestamp), empty_nbns_body(timestamp)];
    let key = StorageKey::builder()
        .start_key("src1")
        .end_key(timestamp)
        .build()
        .key();
    for (index, body) in bodies.iter().enumerate() {
        assert_eq!(
            store
                .append_unique(&key, &bincode::serialize(body).unwrap())
                .await
                .unwrap(),
            UniqueAppend::Stored(timestamp + i64::try_from(index).unwrap())
        );
    }
    let csv = export_identification_lines(&schema, "nbns", "csv").await;
    let lines = export_identification_lines(&schema, "nbns", "json").await;
    assert_eq!(csv.len(), 2);
    assert_eq!(lines.len(), 2);
    for (index, body) in bodies.iter().enumerate() {
        let time = DateTime::from_timestamp_nanos(timestamp + i64::try_from(index).unwrap())
            .format_unix_seconds_with_nanos();
        assert_eq!(csv[index], format!("{time}\tsrc1\t{body}"));
        // The client's serde form is the payload contract, except Ethernet MAC strings.
        let mut payload = flat_payload(body);
        payload["eth_src_mac"] = if index == 0 {
            serde_json::json!("00:1a:2b:3c:4d:5e")
        } else {
            serde_json::Value::Null
        };
        let mut expected = format!(
            "{{\"time\":{},\"sensor\":\"src1\"",
            serde_json::to_string(&time).unwrap()
        );
        for field in [
            "orig_addr",
            "orig_port",
            "resp_addr",
            "resp_port",
            "start_time",
            "eth_src_mac",
            "trans_id",
            "flags",
            "questions",
            "answers",
            "authorities",
            "additionals",
            "input_port",
            "channel_vlan",
            "vlan",
        ] {
            let value = match field {
                "questions" => serde_json::to_string(&body.questions).unwrap(),
                "answers" => serde_json::to_string(&body.answers).unwrap(),
                "authorities" => serde_json::to_string(&body.authorities).unwrap(),
                "additionals" => serde_json::to_string(&body.additionals).unwrap(),
                _ => payload[field].to_string(),
            };
            write!(expected, ",\"{field}\":{value}").unwrap();
        }
        expected.push('}');
        assert_eq!(lines[index], expected);
    }
}

#[tokio::test]
async fn nbns_and_ssdp_exports_apply_address_and_port_filters() {
    use crate::{
        graphql::network::tests::{nbns_body, ssdp_body},
        storage::StorageKey,
    };

    for (protocol, server_port) in [("nbns", 137), ("ssdp", 1900)] {
        let schema = TestSchema::new();
        let timestamp = test_event_timestamp_nanos();
        for offset in [0, 1] {
            let key = StorageKey::builder()
                .start_key("src1")
                .end_key(timestamp + offset)
                .build()
                .key();
            let (orig_port, resp_port) = if offset == 0 {
                (40000, server_port)
            } else {
                (server_port, 40000)
            };
            if protocol == "nbns" {
                let mut body = nbns_body(timestamp + offset);
                body.orig_port = orig_port;
                body.resp_port = resp_port;
                if offset == 1 {
                    body.orig_addr = "192.168.4.1".parse().unwrap();
                    body.resp_addr = "192.168.4.76".parse().unwrap();
                }
                schema
                    .db
                    .nbns_store()
                    .unwrap()
                    .append(&key, &bincode::serialize(&body).unwrap())
                    .unwrap();
            } else {
                let mut body = ssdp_body(timestamp + offset);
                body.orig_port = orig_port;
                body.resp_port = resp_port;
                if offset == 1 {
                    body.orig_addr = "192.168.4.1".parse().unwrap();
                    body.resp_addr = "192.168.4.76".parse().unwrap();
                }
                schema
                    .db
                    .ssdp_store()
                    .unwrap()
                    .append(&key, &bincode::serialize(&body).unwrap())
                    .unwrap();
            }
        }
        for export_type in ["json", "csv"] {
            for (filter, offset) in [
                (
                    r#"origAddr: { start: "192.168.4.76", end: "192.168.4.77" }"#,
                    0,
                ),
                (
                    r#"respAddr: { start: "192.168.4.76", end: "192.168.4.77" }"#,
                    1,
                ),
                ("origPort: { start: 40000, end: 40001 }", 0),
                ("respPort: { start: 40000, end: 40001 }", 1),
            ] {
                let query = format!(
                    r#"{{ export(filter: {{ protocol: "{protocol}" sensorId: "src1" {filter} }} exportType: "{export_type}") }}"#
                );
                let response = schema.execute(&query).await;
                assert!(response.errors.is_empty(), "{:?}", response.errors);
                let data = response.data.into_json().unwrap();
                let token = data["export"].as_str().unwrap();
                let output = read_export_file_with_retry(token).await;
                let lines: Vec<_> = output.lines().collect();
                assert_eq!(lines.len(), 1, "{protocol} {export_type}: {filter}");
                let expected_time = DateTime::from_timestamp_nanos(timestamp + offset)
                    .format_unix_seconds_with_nanos();
                if export_type == "json" {
                    let value: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
                    assert_eq!(value["time"], expected_time);
                } else {
                    assert_eq!(lines[0].split('\t').next().unwrap(), expected_time);
                }
            }
        }
    }
}

#[tokio::test]
async fn export_ssdp_exact_json_and_tsv_use_storage_times() {
    use crate::{
        graphql::network::tests::{empty_ssdp_body, ssdp_body},
        storage::{StorageKey, UniqueAppend},
    };
    let schema = TestSchema::new();
    let store = schema.db.ssdp_store().unwrap();
    let timestamp = test_event_timestamp_nanos();
    let bodies = [ssdp_body(timestamp), empty_ssdp_body(timestamp)];
    let key = StorageKey::builder()
        .start_key("src1")
        .end_key(timestamp)
        .build()
        .key();
    for (index, body) in bodies.iter().enumerate() {
        assert_eq!(
            store
                .append_unique(&key, &bincode::serialize(body).unwrap())
                .await
                .unwrap(),
            UniqueAppend::Stored(timestamp + i64::try_from(index).unwrap())
        );
    }
    let csv = export_identification_lines(&schema, "ssdp", "csv").await;
    let lines = export_identification_lines(&schema, "ssdp", "json").await;
    assert_eq!(csv.len(), 2);
    assert_eq!(lines.len(), 2);
    for (index, body) in bodies.iter().enumerate() {
        let time = DateTime::from_timestamp_nanos(timestamp + i64::try_from(index).unwrap())
            .format_unix_seconds_with_nanos();
        assert_eq!(csv[index], format!("{time}\tsrc1\t{body}"));
        // The client's serde form is the payload contract, except Ethernet MAC strings.
        let mut payload = flat_payload(body);
        payload["eth_src_mac"] = if index == 0 {
            serde_json::json!("00:1a:2b:3c:4d:5e")
        } else {
            serde_json::Value::Null
        };
        let mut expected = format!(
            "{{\"time\":{},\"sensor\":\"src1\"",
            serde_json::to_string(&time).unwrap()
        );
        for field in [
            "orig_addr",
            "orig_port",
            "resp_addr",
            "resp_port",
            "start_time",
            "eth_src_mac",
            "start_line",
            "headers",
            "input_port",
            "channel_vlan",
            "vlan",
        ] {
            let value = payload[field].to_string();
            write!(expected, ",\"{field}\":{value}").unwrap();
        }
        expected.push('}');
        assert_eq!(lines[index], expected);
    }
}

// The literals of four records in both forms.
#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn export_ndp_exact_json_and_tsv_use_storage_times() {
    use crate::{
        graphql::network::tests::ndp::ndp_bodies,
        storage::{StorageKey, UniqueAppend},
    };
    let schema = TestSchema::new();
    let store = schema.db.ndp_store().unwrap();
    let timestamp = test_event_timestamp_nanos();
    let key = StorageKey::builder()
        .start_key("src1")
        .end_key(timestamp)
        .build()
        .key();
    let mut times = Vec::new();
    for (body, stored) in ndp_bodies(timestamp).iter().zip(timestamp..) {
        assert_eq!(
            store
                .append_unique(&key, &bincode::serialize(body).unwrap())
                .await
                .unwrap(),
            UniqueAppend::Stored(stored)
        );
        times.push(DateTime::from_timestamp_nanos(stored).format_unix_seconds_with_nanos());
    }
    // The packet time as the client's text form writes it.
    let start = "2026-01-01T00:00:00+00:00";
    let macs = "00:1a:2b:3c:4d:5e\t33:33:ff:00:00:05";
    assert_eq!(
        export_identification_lines(&schema, "ndp", "csv").await,
        [
            format!(
                concat!(
                    "{}\tsrc1\tfe80::1\tff02::1\t{}\t00:1a:2b:3c:4d:5e\t33:33:00:00:00:01\t",
                    "134\t0\t255\t-\taa:bb:cc:dd:ee:ff\t192\t65535\t",
                    r#"[{{"prefix":"2001:db8:1::","length":64,"flags":192,"#,
                    r#""valid_lifetime":4294967295,"preferred_lifetime":4294967294}},"#,
                    r#"{{"prefix":"fd00::","length":48,"flags":0,"#,
                    r#""valid_lifetime":0,"preferred_lifetime":0}}]"#,
                    "\t2001:db8::53,2001:db8::54\t4294967295\t0000:3b:00.0\t100\t0"
                ),
                times[0], start
            ),
            format!(
                "{}\tsrc1\tfe80::2\tff02::1:ff00:5\t{start}\t{macs}\t135\t0\t255\t2001:db8::5\t\
                 aa:bb:cc:dd:ee:ff\t0\t-\t-\t-\t-\t0000:3b:00.0\t100\t0",
                times[1]
            ),
            format!(
                "{}\tsrc1\t2001:db8::5\tfe80::2\t{start}\t{macs}\t136\t0\t255\t2001:db8::5\t\
                 aa:bb:cc:dd:ee:ff\t96\t-\t-\t-\t-\t0000:3b:00.0\t100\t0",
                times[2]
            ),
            format!(
                "{}\tsrc1\t::\tff02::2\t{start}\t-\t-\t133\t7\t64\t-\t-\t0\t-\t-\t-\t-\t-\t-\t-",
                times[3]
            ),
        ]
    );
    let line = |time: &str, payload: &str| {
        format!(r#"{{"time":"{time}","sensor":"src1",{payload}}}"#)
            .replace("START", &timestamp.to_string())
    };
    assert_eq!(
        export_identification_lines(&schema, "ndp", "json").await,
        [
            line(
                &times[0],
                concat!(
                    r#""orig_addr":"fe80::1","resp_addr":"ff02::1","start_time":START,"#,
                    r#""eth_src_mac":"00:1a:2b:3c:4d:5e","eth_dst_mac":"33:33:00:00:00:01","#,
                    r#""icmp_type":134,"icmp_code":0,"hop_limit":255,"target_addr":null,"#,
                    r#""link_addr":"aa:bb:cc:dd:ee:ff","flags":192,"router_lifetime":65535,"#,
                    r#""prefixes":[{"prefix":"2001:db8:1::","length":64,"flags":192,"#,
                    r#""valid_lifetime":4294967295,"preferred_lifetime":4294967294},"#,
                    r#"{"prefix":"fd00::","length":48,"flags":0,"#,
                    r#""valid_lifetime":0,"preferred_lifetime":0}],"#,
                    r#""dns_servers":["2001:db8::53","2001:db8::54"],"mtu":4294967295,"#,
                    r#""input_port":"0000:3b:00.0","channel_vlan":100,"vlan":0"#
                )
            ),
            line(
                &times[1],
                concat!(
                    r#""orig_addr":"fe80::2","resp_addr":"ff02::1:ff00:5","start_time":START,"#,
                    r#""eth_src_mac":"00:1a:2b:3c:4d:5e","eth_dst_mac":"33:33:ff:00:00:05","#,
                    r#""icmp_type":135,"icmp_code":0,"hop_limit":255,"target_addr":"2001:db8::5","#,
                    r#""link_addr":"aa:bb:cc:dd:ee:ff","flags":0,"router_lifetime":null,"#,
                    r#""prefixes":[],"dns_servers":[],"mtu":null,"#,
                    r#""input_port":"0000:3b:00.0","channel_vlan":100,"vlan":0"#
                )
            ),
            line(
                &times[2],
                concat!(
                    r#""orig_addr":"2001:db8::5","resp_addr":"fe80::2","start_time":START,"#,
                    r#""eth_src_mac":"00:1a:2b:3c:4d:5e","eth_dst_mac":"33:33:ff:00:00:05","#,
                    r#""icmp_type":136,"icmp_code":0,"hop_limit":255,"target_addr":"2001:db8::5","#,
                    r#""link_addr":"aa:bb:cc:dd:ee:ff","flags":96,"router_lifetime":null,"#,
                    r#""prefixes":[],"dns_servers":[],"mtu":null,"#,
                    r#""input_port":"0000:3b:00.0","channel_vlan":100,"vlan":0"#
                )
            ),
            line(
                &times[3],
                concat!(
                    r#""orig_addr":"::","resp_addr":"ff02::2","start_time":START,"#,
                    r#""eth_src_mac":null,"eth_dst_mac":null,"#,
                    r#""icmp_type":133,"icmp_code":7,"hop_limit":64,"target_addr":null,"#,
                    r#""link_addr":null,"flags":0,"router_lifetime":null,"#,
                    r#""prefixes":[],"dns_servers":[],"mtu":null,"#,
                    r#""input_port":"","channel_vlan":null,"vlan":null"#
                )
            ),
        ]
    );
}

#[tokio::test]
async fn ndp_exports_apply_address_filters_and_exclude_ports() {
    use crate::{graphql::network::tests::ndp::ndp_bodies, storage::StorageKey};

    let schema = TestSchema::new();
    let store = schema.db.ndp_store().unwrap();
    let timestamp = test_event_timestamp_nanos();
    for (body, time) in ndp_bodies(timestamp).iter().zip(timestamp..) {
        let key = StorageKey::builder()
            .start_key("src1")
            .end_key(time)
            .build()
            .key();
        store
            .append(&key, &bincode::serialize(body).unwrap())
            .unwrap();
    }
    for export_type in ["json", "csv"] {
        for (filter, stored) in [
            (
                r#"origAddr: { start: "fe80::1", end: "fe80::2" }"#,
                Some(timestamp),
            ),
            (
                r#"respAddr: { start: "fe80::2", end: "fe80::3" }"#,
                Some(timestamp + 2),
            ),
            // The target of two records, which only one of them sent.
            (
                r#"origAddr: { start: "2001:db8::5", end: "2001:db8::6" }"#,
                Some(timestamp + 2),
            ),
            (
                r#"respAddr: { start: "2001:db8::5", end: "2001:db8::6" }"#,
                None,
            ),
            ("origPort: { start: 0 }", None),
            ("respPort: { start: 0 }", None),
        ] {
            let query = format!(
                r#"{{ export(filter: {{ protocol: "ndp" sensorId: "src1" {filter} }} exportType: "{export_type}") }}"#
            );
            let response = schema.execute(&query).await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            let data = response.data.into_json().unwrap();
            let output = read_export_file_with_retry(data["export"].as_str().unwrap()).await;
            let lines: Vec<_> = output.lines().collect();
            assert_eq!(
                lines.len(),
                usize::from(stored.is_some()),
                "{export_type}: {filter}"
            );
            for (line, time) in lines.iter().zip(stored) {
                let time = DateTime::from_timestamp_nanos(time).format_unix_seconds_with_nanos();
                assert!(line.contains(&time), "{export_type}: {filter}: {line}");
            }
        }
    }
}

#[tokio::test]
async fn export_llmnr_exact_json_and_tsv_use_storage_times() {
    use crate::{
        graphql::network::tests::{empty_llmnr_body, llmnr_body},
        storage::{StorageKey, UniqueAppend},
    };
    let schema = TestSchema::new();
    let store = schema.db.llmnr_store().unwrap();
    let timestamp = test_event_timestamp_nanos();
    let bodies = [llmnr_body(timestamp), empty_llmnr_body(timestamp)];
    let key = StorageKey::builder()
        .start_key("src1")
        .end_key(timestamp)
        .build()
        .key();
    for (index, body) in bodies.iter().enumerate() {
        assert_eq!(
            store
                .append_unique(&key, &bincode::serialize(body).unwrap())
                .await
                .unwrap(),
            UniqueAppend::Stored(timestamp + i64::try_from(index).unwrap())
        );
    }
    let csv = export_identification_lines(&schema, "llmnr", "csv").await;
    let lines = export_identification_lines(&schema, "llmnr", "json").await;
    assert_eq!(csv.len(), 2);
    assert_eq!(lines.len(), 2);
    for (index, body) in bodies.iter().enumerate() {
        let time = DateTime::from_timestamp_nanos(timestamp + i64::try_from(index).unwrap())
            .format_unix_seconds_with_nanos();
        assert_eq!(csv[index], format!("{time}\tsrc1\t{body}"));
        // The client's serde form is the payload contract, except Ethernet MAC strings.
        let mut payload = flat_payload(body);
        payload["eth_src_mac"] = if index == 0 {
            serde_json::json!("00:1a:2b:3c:4d:5e")
        } else {
            serde_json::Value::Null
        };
        let mut expected = format!(
            "{{\"time\":{},\"sensor\":\"src1\"",
            serde_json::to_string(&time).unwrap()
        );
        for field in [
            "orig_addr",
            "orig_port",
            "resp_addr",
            "resp_port",
            "start_time",
            "eth_src_mac",
            "trans_id",
            "flags",
            "questions",
            "answers",
            "authorities",
            "additionals",
            "edns",
            "input_port",
            "channel_vlan",
            "vlan",
        ] {
            let value = match field {
                "questions" => serde_json::to_string(&body.questions).unwrap(),
                "answers" => serde_json::to_string(&body.answers).unwrap(),
                "authorities" => serde_json::to_string(&body.authorities).unwrap(),
                "additionals" => serde_json::to_string(&body.additionals).unwrap(),
                "edns" => serde_json::to_string(&body.edns).unwrap(),
                _ => payload[field].to_string(),
            };
            write!(expected, ",\"{field}\":{value}").unwrap();
        }
        expected.push('}');
        assert_eq!(lines[index], expected);
    }
}

#[test]
fn accepted_export_spanning_parts_finishes_before_database_reopens() {
    use std::time::Duration;

    use crate::storage::read::RANGE_RECORDS;
    let server = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let clients = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    clients.block_on(async {
        let schema = TestSchema::new();
        let count = RANGE_RECORDS * 3 + 1;
        {
            let store = schema.db.conn_store().unwrap();
            for time in 0..i64::try_from(count).unwrap() {
                insert_conn_raw_event(&store, "src1", time, time);
            }
        }
        let gate = schema.db.gate_reads("src1", RANGE_RECORDS + 1);
        let db = schema.db.clone();
        let tracker = schema.top_level_tracker.clone();
        let destination = schema.export_dir.path().to_path_buf();
        let token = server
            .spawn(async move {
                super::start_export(
                    &db,
                    &destination,
                    &crate::graphql::NodeName("test".to_owned()),
                    &tracker,
                    &export_filter_base("conn"),
                    "csv".to_owned(),
                    &fixed_export_time(),
                )
                .await
                .unwrap()
            })
            .await
            .unwrap();
        let done = download_file(&token);
        tokio::time::timeout(Duration::from_secs(1), gate.blocked())
            .await
            .unwrap();
        let progress = fs::read_to_string(done.with_extension("csv.dump")).unwrap();
        assert_eq!(
            progress.lines().count(),
            RANGE_RECORDS,
            "the first part must be written before reading the next"
        );
        schema.top_level_tracker.close().unwrap();
        schema.top_level_tracker.cancel_children();
        gate.open();
        schema
            .top_level_tracker
            .drain(Duration::from_secs(30))
            .await
            .unwrap();
        let contents = fs::read_to_string(&done).unwrap();
        assert_eq!(contents.lines().count(), count);
        for (time, line) in contents.lines().enumerate() {
            let expected = DateTime::from_timestamp_nanos(i64::try_from(time).unwrap())
                .format_unix_seconds_with_nanos();
            assert_eq!(
                line.split('\t').next(),
                Some(expected.as_str()),
                "line {time}"
            );
        }
        drop(gate);
        let directory = schema.into_data_directory();
        assert!(Database::open(directory.path(), &DbOptions::default()).is_ok());
    });
}

fn raw_rows<T: serde::Serialize>(
    iter: impl Iterator<Item = anyhow::Result<crate::storage::KeyValue<T>>>,
) -> impl Iterator<Item = Result<crate::storage::RawValue, rocksdb::Error>> {
    iter.map(|row| {
        Ok(match row {
            Ok((key, value)) => (key, bincode::serialize(&value).unwrap().into_boxed_slice()),
            Err(_) => (Box::from(&b"invalid-key"[..]), Box::from(&b"invalid"[..])),
        })
    })
}

#[tokio::test]
async fn export_parts_match_one_record_at_a_time_below_at_and_above_the_bound() {
    use crate::storage::read::RANGE_RECORDS;
    let schema = TestSchema::new();
    let store = schema.db.conn_store().unwrap();
    for time in 0..i64::try_from(RANGE_RECORDS + 1).unwrap() {
        insert_conn_raw_event(&store, "src1", time, time);
    }
    for time in [RANGE_RECORDS - 2, RANGE_RECORDS - 1] {
        let key = crate::storage::StorageKey::builder()
            .start_key("src1")
            .end_key(i64::try_from(time).unwrap())
            .build()
            .key();
        store.append(&key, b"invalid").unwrap();
    }
    for count in [RANGE_RECORDS - 1, RANGE_RECORDS, RANGE_RECORDS + 1] {
        let mut filter = export_filter_base("conn");
        let end = DateTime::from_timestamp_nanos(i64::try_from(count).unwrap());
        filter.time = Some(TimeRange {
            start: Some(DateTime::from_timestamp_nanos(0)),
            end: Some(end),
        });
        for format in ["csv", "json"] {
            let base = format!("part-{count}-{format}");
            let claim = ExportClaim::claim(schema.export_dir.path(), &base, format).unwrap();
            let done = claim.done_path.clone();
            let expected_path = schema.export_dir.path().join(format!("{base}.expected"));
            {
                let mut expected = fs::File::create(&expected_path).unwrap();
                // The previous export loop read and wrote one record at a time.
                // Keep it as the reference for ordering and skipped decodes.
                let prefix = crate::storage::StorageKey::builder()
                    .start_key("src1")
                    .build()
                    .key();
                for (key, value) in store
                    .timestamp_range_iter(
                        &prefix,
                        Some(DateTime::from_timestamp_nanos(0)),
                        Some(end),
                        None,
                        Direction::Forward,
                    )
                    .flatten()
                {
                    super::write_filtered_data_to_file(
                        &filter,
                        format,
                        &key,
                        &value,
                        &mut expected,
                    )
                    .unwrap();
                }
            }
            super::process_export(&store, &filter, format, claim)
                .await
                .unwrap();
            assert_eq!(
                fs::read(&done).unwrap(),
                fs::read(&expected_path).unwrap(),
                "{count} raw rows, {format}"
            );
        }
    }
}
