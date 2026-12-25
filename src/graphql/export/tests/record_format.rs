//! The capture origin of every network record and the fields single records
//! gained with it, as the CSV and JSON exports write them, and the channels of
//! the statistics export.

use giganto_client::{
    RawEventKind,
    ingest::{
        network::{CaptureOrigin, DceRpc, Ftp, Http, Ldap, Mqtt, Nfs},
        statistics::{ChannelCount, ChannelStatistics, Statistics},
    },
};
use serde_json::{Value, json};

use super::{assert_keys_in_order, export_lines, test_event_timestamp_nanos};
use crate::{
    datetime::DateTime,
    graphql::{
        network::tests::{
            dce_rpc_body, ftp_body, http_body, ldap_body, mqtt_body, nfs_body,
            record_format::{RecordCase, field_cases, origin_cases, schema_with_protocol_sensors},
        },
        tests::TestSchema,
    },
    storage::{StorageKey, earlier_layout},
};

/// Exports the records of `case` and returns the JSON lines, after checking
/// that each CSV line is the storage time, the sensor and the record's text.
async fn export_case(schema: &TestSchema, case: &RecordCase, timestamp: i64) -> Vec<String> {
    let csv = export_lines(schema, case.protocol, &case.sensor, "csv").await;
    let expected: Vec<_> = case
        .texts
        .iter()
        .zip(timestamp..)
        .map(|(text, timestamp)| {
            let time = DateTime::from_timestamp_nanos(timestamp).format_unix_seconds_with_nanos();
            format!("{time}\t{}\t{text}", case.sensor)
        })
        .collect();
    assert_eq!(csv, expected, "{}", case.protocol);
    let json = export_lines(schema, case.protocol, &case.sensor, "json").await;
    assert_eq!(json.len(), expected.len(), "{}", case.protocol);
    json
}

#[tokio::test]
async fn every_network_export_ends_with_the_origin() {
    let schema = schema_with_protocol_sensors();
    let timestamp = test_event_timestamp_nanos();
    for case in origin_cases(&schema.db, None, timestamp) {
        let lines = export_case(&schema, &case, timestamp).await;
        for (line, origin) in lines.iter().zip([
            r#","input_port":"0000:3b:00.0","channel_vlan":100,"vlan":0}"#,
            r#","input_port":"","channel_vlan":null,"vlan":null}"#,
        ]) {
            assert!(line.ends_with(origin), "{line}");
            let value: Value = serde_json::from_str(line).unwrap();
            assert!(value.get("origin").is_none(), "{line}");
        }
        assert!(case.texts[0].ends_with("\t0000:3b:00.0\t100\t0"));
        assert!(case.texts[1].ends_with("\t-\t-\t-"));
    }
}

#[tokio::test]
async fn network_exports_contain_the_new_fields() {
    let schema = schema_with_protocol_sensors();
    let timestamp = test_event_timestamp_nanos();
    for case in field_cases(&schema.db, None, timestamp) {
        let protocol = case.record.protocol;
        let lines = export_case(&schema, &case.record, timestamp).await;
        for ((line, expected), (text, columns)) in lines
            .iter()
            .zip(&case.rows)
            .zip(case.record.texts.iter().zip(&case.columns))
        {
            let value: Value = serde_json::from_str(line).unwrap();
            for (key, expected) in expected.as_object().unwrap() {
                assert_eq!(&value[key], expected, "{protocol} {key}");
            }
            let mut keys = case.keys.clone();
            keys.extend(["input_port", "channel_vlan", "vlan"]);
            assert_keys_in_order(line, &keys);
            assert!(
                text.ends_with(&format!("\t{columns}\t-\t-\t-")),
                "{protocol}: {text}"
            );
        }
    }
}

/// CSV exports have the columns of release 0.43, also for the six kinds whose
/// text form has gained some, whatever their values are and whichever layout the
/// record is stored in.
#[tokio::test]
async fn csv_exports_leave_out_the_added_columns() {
    let schema = schema_with_protocol_sensors();
    let timestamp = test_event_timestamp_nanos();
    let origin = CaptureOrigin {
        input_port: "eth0\t1".to_string(),
        channel_vlan: Some(100),
        vlan: None,
    };
    let trailing = bincode::serialize(&origin).unwrap().len();
    // The column count of release 0.43 includes the time and the sensor.
    macro_rules! check {
        ($protocol:literal, $body:expr, $ty:ident, $added:expr, $columns:expr, $last:expr,
         { $($field:ident),+ }) => {
            let record = $ty { $($field: 7,)+ origin: origin.clone(), ..$body };
            let stored = [
                bincode::serialize(&record).unwrap(),
                earlier_layout(&record, $added, trailing),
            ];
            for (at, bytes) in (timestamp..).zip(stored) {
                let key = StorageKey::builder().start_key($protocol).end_key(at).build().key();
                schema.db.put_cf_for_test($protocol, &key, &bytes).unwrap();
            }
            let lines = export_lines(&schema, $protocol, $protocol, "csv").await;
            assert_eq!(lines.len(), 2, "{}", $protocol);
            for line in lines {
                assert_eq!(line.split('\t').count(), $columns, "{line}");
                assert!(line.ends_with(concat!($last, "\teth0 1\t100\t-")), "{line}");
            }
        };
    }
    check!("http", http_body(), Http, 8, 43, "no-cache\t-", {
        omitted_files
    });
    check!(
        "ftp",
        ftp_body(),
        Ftp,
        4,
        19,
        "1970-01-01T00:00:00+00:00,-,-)",
        { part }
    );
    check!("nfs", nfs_body(), Nfs, 4, 18, "-\t-", { part });
    check!("ldap", ldap_body(), Ldap, 8, 24, "-\t-\t-", {
        omitted_operations
    });
    check!("mqtt", mqtt_body(), Mqtt, 8, 22, "subscribe\t1", {
        omitted_subscriptions
    });
    check!("dce rpc", dce_rpc_body(), DceRpc, 16, 18, "request_op", {
        omitted_contexts,
        omitted_requests
    });
}

/// Every JSON key of an FTP command, the new ones last.
#[tokio::test]
async fn ftp_export_keeps_the_command_keys_in_order() {
    let schema = schema_with_protocol_sensors();
    let timestamp = test_event_timestamp_nanos();
    let case = field_cases(&schema.db, None, timestamp)
        .into_iter()
        .find(|case| case.record.protocol == "ftp")
        .unwrap();
    let lines = export_case(&schema, &case.record, timestamp).await;
    let commands = &lines[0][lines[0].find("\"commands\":[").unwrap()..];
    assert_keys_in_order(
        &commands[..=commands.find('}').unwrap()],
        &[
            "command",
            "reply_code",
            "reply_msg",
            "data_passive",
            "data_orig_addr",
            "data_resp_addr",
            "data_resp_port",
            "file",
            "file_size",
            "file_id",
            "time",
            "file_sha256",
            "user",
        ],
    );
}

#[tokio::test]
async fn statistics_export_appends_the_channels() {
    let schema = TestSchema::new();
    let store = schema.db.statistics_store().unwrap();
    let timestamp = test_event_timestamp_nanos();
    let count = |kind, events, packets, bytes| ChannelCount {
        kind,
        events,
        packets,
        bytes,
    };
    let filled = vec![
        ChannelStatistics {
            input_port: "0000:3b:00.0".to_string(),
            channel_vlan: Some(100),
            counts: vec![
                count(RawEventKind::Statistics, 0, 70, 700),
                count(RawEventKind::Conn, u64::MAX, u64::MAX, u64::MAX),
            ],
        },
        ChannelStatistics {
            input_port: "0000:3b:00.0".to_string(),
            channel_vlan: None,
            counts: vec![count(RawEventKind::MalformedDns, 1, 2, 3)],
        },
    ];
    for (time, channels) in [(timestamp, Vec::new()), (timestamp + 1, filled)] {
        let statistics = Statistics {
            core: 1,
            period: 60,
            stats: vec![(RawEventKind::Conn, 100, 1000)],
            channels,
        };
        let key = StorageKey::builder()
            .start_key("src1")
            .mid_key(Some(1_u32.to_be_bytes().to_vec()))
            .end_key(time)
            .build()
            .key();
        store
            .append(&key, &bincode::serialize(&statistics).unwrap())
            .unwrap();
    }

    let filled = concat!(
        r#"[{"input_port":"0000:3b:00.0","channel_vlan":100,"counts":["#,
        r#"{"kind":"Statistics","events":0,"packets":70,"bytes":700},"#,
        r#"{"kind":"Conn","events":18446744073709551615,"packets":18446744073709551615,"#,
        r#""bytes":18446744073709551615}]},"#,
        r#"{"input_port":"0000:3b:00.0","channel_vlan":null,"counts":["#,
        r#"{"kind":"MalformedDns","events":1,"packets":2,"bytes":3}]}]"#,
    );
    let times = [timestamp, timestamp + 1]
        .map(|time| DateTime::from_timestamp_nanos(time).format_unix_seconds_with_nanos());
    let csv = export_lines(&schema, "statistics", "src1", "csv").await;
    assert_eq!(
        csv,
        [
            format!("{}\tsrc1\t1\t60\tConn/1000/100\t-", times[0]),
            format!("{}\tsrc1\t1\t60\tConn/1000/100\t{filled}", times[1]),
        ]
    );
    let json = export_lines(&schema, "statistics", "src1", "json").await;
    let line = |time: &str, channels: &str| {
        format!(
            r#"{{"time":"{time}","sensor":"src1","core":1,"period":60,"stats":[["Conn",100,1000]],"channels":{channels}}}"#
        )
    };
    assert_eq!(json, [line(&times[0], "[]"), line(&times[1], filled)]);
    assert_eq!(
        serde_json::from_str::<Value>(&json[0]).unwrap()["channels"],
        json!([])
    );
}
