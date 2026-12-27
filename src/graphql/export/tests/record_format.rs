//! The capture origin of every network record and the fields single records
//! gained with it, as the CSV and JSON exports write them, and the channels of
//! the statistics export.

use giganto_client::{
    RawEventKind,
    ingest::{
        network::{CaptureOrigin, DceRpc, Ftp, FtpLogin, Http, Ldap, Mqtt, Nfs},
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
            record_format::{
                RecordCase, field_cases, origin_cases, part_and_omission_cases,
                schema_with_protocol_sensors,
            },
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
    for make_cases in [field_cases, part_and_omission_cases] {
        let schema = schema_with_protocol_sensors();
        let timestamp = test_event_timestamp_nanos();
        for case in make_cases(&schema.db, None, timestamp) {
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
}

/// A CSV row ends with the text form the client writes for the record, with every
/// column, whichever layout the record is stored in.
#[tokio::test]
async fn csv_exports_have_every_column_of_the_client() {
    let schema = schema_with_protocol_sensors();
    let timestamp = test_event_timestamp_nanos();
    let origin = CaptureOrigin {
        input_port: "eth0\t1".to_string(),
        channel_vlan: Some(100),
        vlan: None,
    };
    let trailing = bincode::serialize(&origin).unwrap().len();
    let logins = vec![FtpLogin {
        time: 0,
        user: "a\tb".to_string(),
        reply_code: "230".to_string(),
    }];
    let logins_size = bincode::serialize(&(&logins, 7_u64)).unwrap().len();
    // The bytes an earlier layout lacks, with the columns it is exported with.
    // The column count includes the time and the sensor.
    macro_rules! check {
        ($protocol:literal, $body:expr, $ty:ident, $count:expr,
         { $($field:ident: $value:expr),+ }, [$($layout:expr),+]) => {
            let record = $ty { $($field: $value,)+ origin: origin.clone(), ..$body };
            let layouts = [$($layout),+];
            for (at, (added, _)) in (timestamp..).zip(&layouts) {
                let key = StorageKey::builder().start_key($protocol).end_key(at).build().key();
                let bytes = earlier_layout(&record, *added, trailing);
                schema.db.put_cf_for_test($protocol, &key, &bytes).unwrap();
            }
            let lines = export_lines(&schema, $protocol, $protocol, "csv").await;
            assert_eq!(lines.len(), layouts.len(), "{}", $protocol);
            assert!(lines[0].ends_with(&format!("\t{}\t{record}", $protocol)), "{}", lines[0]);
            for (line, (_, columns)) in lines.iter().zip(layouts) {
                assert_eq!(line.split('\t').count(), $count, "{line}");
                assert!(line.ends_with(&format!("\t{columns}\teth0 1\t100\t-")), "{line}");
            }
        };
    }
    check!("http", http_body(), Http, 44, { omitted_files: 7 }, [
        (0, "no-cache\t-\t7"),
        (8, "no-cache\t-\t0")
    ]);
    check!(
        "ftp",
        ftp_body(),
        Ftp,
        22,
        { part: 7, logins: logins.clone(), omitted_logins: 7 },
        [
            (0, "7\t(1970-01-01T00:00:00+00:00,a b,230)\t7"),
            (logins_size, "7\t-\t0"),
            (4 + logins_size, "1\t-\t0")
        ]
    );
    check!("nfs", nfs_body(), Nfs, 19, { part: 7 }, [(0, "-\t-\t7"), (4, "-\t-\t1")]);
    check!("ldap", ldap_body(), Ldap, 25, { omitted_operations: 7 }, [
        (0, "-\t-\t-\t7"),
        (8, "-\t-\t-\t0")
    ]);
    check!("mqtt", mqtt_body(), Mqtt, 23, { omitted_subscriptions: 7 }, [
        (0, "subscribe\t1\t7"),
        (8, "subscribe\t1\t0")
    ]);
    check!("dce rpc", dce_rpc_body(), DceRpc, 20, { omitted_contexts: 7, omitted_requests: 8 }, [
        (0, "request_op\t7\t8"),
        (16, "request_op\t0\t0")
    ]);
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

/// The login attempts follow the commands and precede the origin, and a username
/// with line breaks stays within its line.
#[tokio::test]
async fn ftp_export_writes_the_attempts_before_the_origin() {
    let schema = schema_with_protocol_sensors();
    let timestamp = test_event_timestamp_nanos();
    let case = field_cases(&schema.db, None, timestamp)
        .into_iter()
        .find(|case| case.record.protocol == "ftp")
        .unwrap();
    let lines = export_case(&schema, &case.record, timestamp).await;
    let ends = [
        concat!(
            r#"{"time":0,"user":"","reply_code":""}],"omitted_logins":18446744073709551615,"part":1,"#,
            r#""input_port":"","channel_vlan":null,"vlan":null}"#
        ),
        r#"],"logins":[],"omitted_logins":0,"part":1,"input_port":"","channel_vlan":null,"vlan":null}"#,
        concat!(
            r#"],"logins":[{"time":1700000000123456789,"#,
            r#""user":"a,\"b\" 'c' (d),(e) 100%25\r\n\tx 한글","reply_code":"4,(2)%"}],"#,
            r#""omitted_logins":1,"part":4294967295,"input_port":"","channel_vlan":null,"vlan":null}"#
        ),
        r#"],"logins":[],"omitted_logins":3,"part":1,"input_port":"","channel_vlan":null,"vlan":null}"#,
    ];
    assert_eq!(lines.len(), ends.len());
    for (line, end) in lines.iter().zip(ends) {
        assert!(line.ends_with(end), "{line}");
    }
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
