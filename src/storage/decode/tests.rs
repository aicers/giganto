use std::fmt::Debug;

use giganto_client::ingest::{
    Packet,
    host_state::HostState,
    network::{Arp, CaptureOrigin, DceRpc, Ftp, FtpCommand, FtpLogin, Http, Ldap, Mqtt, Nfs},
};
use serde::{Serialize, de::DeserializeOwned};

use super::{EARLIER_LAYOUTS, decode_earlier, decode_record};
use crate::graphql::network::tests::{
    arp_body, dce_rpc_body, ftp_body, http_body, ldap_body, mqtt_body, nfs_body,
};

/// Capture origins whose encodings differ in length, including the shortest.
fn origins() -> Vec<CaptureOrigin> {
    let mut origins = Vec::new();
    for input_port in ["", "a", "eth0", "ens1f0np", "0000:3b:00.0"] {
        for (channel_vlan, vlan) in [
            (None, None),
            (Some(1), None),
            (None, Some(4094)),
            (Some(0), Some(0)),
            (Some(100), Some(20)),
        ] {
            origins.push(CaptureOrigin {
                input_port: input_port.to_string(),
                channel_vlan,
                vlan,
            });
        }
    }
    origins
}

/// Returns `record` as an earlier release stored it: without the `added` bytes
/// in front of the `trailing` ones.
pub(crate) fn earlier_layout(record: &impl Serialize, added: usize, trailing: usize) -> Vec<u8> {
    let mut bytes = bincode::serialize(record).unwrap();
    let end = bytes.len() - trailing;
    bytes.drain(end - added..end);
    bytes
}

/// Asserts that a record is read from the current layout as it is and from the
/// earlier one with its added fields unknown.
fn assert_both_layouts<T>(record: &T, unknown: &T, added: usize, origin: &CaptureOrigin)
where
    T: Serialize + DeserializeOwned + PartialEq + Debug,
{
    let bytes = bincode::serialize(record).unwrap();
    assert_eq!(&decode_record::<T>(&bytes).unwrap(), record);

    let trailing = bincode::serialize(origin).unwrap().len();
    let earlier = earlier_layout(record, added, trailing);
    assert_eq!(&decode_record::<T>(&earlier).unwrap(), unknown);
    // Nothing but a whole record is read.
    assert!(decode_record::<T>(&earlier[..earlier.len() - 1]).is_err());
}

#[test]
fn network_records_are_read_from_both_layouts() {
    for origin in origins() {
        macro_rules! check {
            ($body:expr, $ty:ident, $added:expr, { $($field:ident: $value:expr => $unknown:expr),* }) => {
                let unknown = $ty { $($field: $unknown,)* origin: origin.clone(), ..$body };
                assert_both_layouts(
                    &$ty { $($field: $value,)* ..unknown.clone() },
                    &unknown,
                    $added,
                    &origin,
                );
            };
        }
        check!(http_body(), Http, 8, { omitted_files: 7 => 0 });
        check!(nfs_body(), Nfs, 4, { part: 7 => 1 });
        check!(ldap_body(), Ldap, 8, { omitted_operations: 7 => 0 });
        check!(mqtt_body(), Mqtt, 8, { omitted_subscriptions: 7 => 0 });
        check!(dce_rpc_body(), DceRpc, 16, {
            omitted_contexts: 7 => 0,
            omitted_requests: 8 => 0
        });
    }
}

/// Returns the bytes of `record` in each layout of `Ftp`, written field by field
/// and so independent of the current type: as releases 0.42 and 0.43 stored it,
/// as release 0.44 did, and as this release does.
fn ftp_layouts(record: &Ftp) -> [Vec<u8>; 3] {
    let commands: Vec<_> = record
        .commands
        .iter()
        .map(|command| {
            (
                &command.command,
                &command.reply_code,
                &command.reply_msg,
                command.data_passive,
                command.data_orig_addr,
                command.data_resp_addr,
                command.data_resp_port,
                &command.file,
                command.file_size,
                &command.file_id,
                command.time,
                &command.file_sha256,
                &command.user,
            )
        })
        .collect();
    let logins: Vec<_> = record
        .logins
        .iter()
        .map(|login| (login.time, &login.user, &login.reply_code))
        .collect();
    let start = bincode::serialize(&(
        record.orig_addr,
        record.orig_port,
        record.resp_addr,
        record.resp_port,
        record.proto,
        record.start_time,
        record.duration,
        record.orig_pkts,
        record.resp_pkts,
        record.orig_l2_bytes,
        record.resp_l2_bytes,
        &record.user,
        &record.password,
        commands,
    ))
    .unwrap();
    let part = bincode::serialize(&record.part).unwrap();
    let logins = bincode::serialize(&(logins, record.omitted_logins)).unwrap();
    let origin = &record.origin;
    let origin =
        bincode::serialize(&(&origin.input_port, origin.channel_vlan, origin.vlan)).unwrap();
    [
        [start.as_slice(), &origin].concat(),
        [start.as_slice(), &part, &origin].concat(),
        [start.as_slice(), &part, &logins, &origin].concat(),
    ]
}

/// Returns `record` as it is read from each of its [`ftp_layouts`].
fn ftp_values(record: &Ftp) -> [Ftp; 3] {
    let with_part = Ftp {
        logins: Vec::new(),
        omitted_logins: 0,
        ..record.clone()
    };
    let without_part = Ftp {
        part: 1,
        ..with_part.clone()
    };
    [without_part, with_part, record.clone()]
}

/// Returns FTP records without and with commands, names and attempts.
fn ftp_records() -> Vec<Ftp> {
    let body = ftp_body();
    let command = body.commands[0].clone();
    let filled = FtpCommand {
        reply_msg: "50% (a,b)".to_string(),
        time: i64::MAX,
        file_sha256: "ab".repeat(32),
        user: "\u{d55c}\u{ae00}, \"user\"\r\n".to_string(),
        ..command.clone()
    };
    let login = |time, user: &str, reply_code: &str| FtpLogin {
        time,
        user: user.to_string(),
        reply_code: reply_code.to_string(),
    };
    vec![
        Ftp {
            user: String::new(),
            password: String::new(),
            commands: Vec::new(),
            part: 0,
            logins: Vec::new(),
            omitted_logins: 0,
            ..body.clone()
        },
        Ftp {
            part: 1,
            logins: vec![login(0, "", "")],
            omitted_logins: 1,
            ..body.clone()
        },
        Ftp {
            commands: vec![filled, command],
            part: u32::MAX,
            logins: vec![login(1, "alice", "230"), login(i64::MAX, "bob", "")],
            omitted_logins: u64::MAX,
            ..body
        },
    ]
}

/// For each pair of the three layouts of `Ftp`, a record of the earlier one does
/// not read as the later one, whatever is in front of the capture origin, how
/// long the input port is, and which VLAN IDs follow it. The text of a port is
/// made of the smallest byte it can have, which makes the smallest lengths.
#[test]
fn ftp_layouts_are_told_apart() {
    const VLANS: [Option<u16>; 4] = [None, Some(0), Some(1), Some(u16::MAX)];

    for body in ftp_records() {
        for length in 0..=40 {
            for (channel_vlan, vlan) in VLANS
                .into_iter()
                .flat_map(|channel| VLANS.map(|vlan| (channel, vlan)))
            {
                let origin = CaptureOrigin {
                    input_port: "\u{1}".repeat(length),
                    channel_vlan,
                    vlan,
                };
                let record = Ftp {
                    origin,
                    ..body.clone()
                };
                let [of_0_43, of_0_44, current] = ftp_layouts(&record);
                assert_eq!(bincode::serialize(&record).unwrap(), current);
                let context = format!("{length} {channel_vlan:?} {vlan:?}");

                // Without `part`, against each of the two later layouts.
                assert!(bincode::deserialize::<Ftp>(&of_0_43).is_err(), "{context}");
                assert!(decode_earlier::<Ftp>(&of_0_43, 0).is_err(), "{context}");
                // With `part` alone, against the current one.
                assert!(bincode::deserialize::<Ftp>(&of_0_44).is_err(), "{context}");

                for (bytes, expected) in [of_0_43, of_0_44, current].iter().zip(ftp_values(&record))
                {
                    assert_eq!(decode_record::<Ftp>(bytes).unwrap(), expected, "{context}");
                }
            }
        }
    }
}

/// An FTP record of the earliest layout is refused when it is cut short, as no
/// earlier layout is left to read it in, and there is no layout beyond the three.
#[test]
fn incomplete_ftp_records_are_refused() {
    for body in ftp_records() {
        for origin in origins() {
            let record = Ftp {
                origin,
                ..body.clone()
            };
            let layouts = ftp_layouts(&record);
            for bytes in &layouts {
                assert!(decode_earlier::<Ftp>(bytes, EARLIER_LAYOUTS).is_err());
            }
            let [of_0_43, ..] = &layouts;
            assert!(decode_record::<Ftp>(&of_0_43[..of_0_43.len() - 1]).is_err());
        }
    }
}

#[test]
fn packets_are_read_from_both_layouts() {
    for packet in [vec![], vec![0; 16], vec![1, 2, 3]] {
        let record = Packet {
            packet_timestamp: 1,
            packet,
            requested_sensor: "sensor".to_string(),
        };
        let bytes = bincode::serialize(&record).unwrap();
        assert_eq!(decode_record::<Packet>(&bytes).unwrap(), record);

        // The bytes an earlier release wrote, independent of the current type.
        let earlier = bincode::serialize(&(record.packet_timestamp, &record.packet)).unwrap();
        assert_eq!(
            decode_record::<Packet>(&earlier).unwrap(),
            Packet {
                requested_sensor: String::new(),
                ..record
            }
        );
    }
}

/// A kind whose layout has not changed is read as before, also when it has a
/// field named like an added one, as `HostState` has `part`.
#[test]
fn other_records_have_no_earlier_layout() {
    let arp = arp_body(1);
    let bytes = bincode::serialize(&arp).unwrap();
    assert_eq!(decode_record::<Arp>(&bytes).unwrap(), arp);
    assert!(decode_record::<Arp>(&bytes[..bytes.len() - 1]).is_err());

    let state = crate::graphql::endpoint_host_state::tests::records()
        .into_iter()
        .next()
        .unwrap();
    let bytes = bincode::serialize(&state).unwrap();
    assert_eq!(decode_record::<HostState>(&bytes).unwrap(), state);
    assert!(decode_record::<HostState>(&bytes[..bytes.len() - 1]).is_err());
    assert!(decode_record::<u64>(&[0]).is_err());
}

/// A database written by release 0.43 answers queries for the kinds whose
/// layout has changed as it did there.
#[tokio::test]
async fn queries_return_records_of_the_earlier_layout() {
    use serde_json::json;

    use crate::{graphql::tests::TestSchema, storage::StorageKey};

    const SENSOR: &str = "src 1";
    let schema = TestSchema::new();
    let origin = CaptureOrigin {
        input_port: "eth0".to_string(),
        channel_vlan: Some(100),
        vlan: None,
    };
    let trailing = bincode::serialize(&origin).unwrap().len();
    let key = |at| {
        StorageKey::builder()
            .start_key(SENSOR)
            .end_key(at)
            .build()
            .key()
    };
    let http = Http {
        origin,
        ..http_body()
    };
    let store = schema.db.http_store().unwrap();
    store
        .append(&key(1), &earlier_layout(&http, 8, trailing))
        .unwrap();
    store
        .append(&key(2), &bincode::serialize(&http).unwrap())
        .unwrap();
    let packet_key = StorageKey::builder()
        .start_key(SENSOR)
        .mid_key(Some(1_i64.to_be_bytes().to_vec()))
        .end_key(2)
        .build()
        .key();
    schema
        .db
        .packet_store()
        .unwrap()
        .append(
            &packet_key,
            &bincode::serialize(&(2_i64, vec![1_u8, 2, 3])).unwrap(),
        )
        .unwrap();

    let response = schema
        .execute(
            r#"{
                httpRawEvents(filter: { sensor: "src 1" }, first: 5) {
                    edges { node { time host inputPort channelVlan vlan } }
                }
                networkRawEvents(filter: { sensor: "src 1" }, first: 5) {
                    edges { node { ... on HttpRawEvent { time } } }
                }
                packets(
                    filter: { sensor: "src 1", requestTime: "1970-01-01T00:00:00.000000001Z" }
                    first: 5
                ) {
                    edges { node { packetTime packet } }
                }
            }"#,
        )
        .await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    let data = response.data.into_json().unwrap();
    let node = |at| {
        json!({ "node": {
            "time": format!("1970-01-01T00:00:00.00000000{at}Z"), "host": http.host,
            "inputPort": "eth0", "channelVlan": 100, "vlan": null,
        } })
    };
    assert_eq!(data["httpRawEvents"]["edges"], json!([node(1), node(2)]));
    let merged = data["networkRawEvents"]["edges"].as_array().unwrap();
    assert_eq!(merged.len(), 2);
    let packets = data["packets"]["edges"].as_array().unwrap();
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0]["node"]["packet"], "AQID");
}

/// A database that holds FTP records of releases 0.42 to 0.44 and of this one
/// returns all of them, those of the earlier releases without attempts.
#[tokio::test]
async fn queries_return_ftp_records_of_every_layout() {
    use serde_json::json;

    use crate::{graphql::tests::TestSchema, storage::StorageKey};

    let schema = TestSchema::new();
    let store = schema.db.ftp_store().unwrap();
    let mut at = 0_i64;
    let mut expected = Vec::new();
    for origin in [
        CaptureOrigin::default(),
        CaptureOrigin {
            input_port: "eth0".to_string(),
            channel_vlan: Some(100),
            vlan: None,
        },
    ] {
        let record = Ftp {
            part: 7,
            logins: vec![FtpLogin {
                time: 1,
                user: "alice".to_string(),
                reply_code: "230".to_string(),
            }],
            omitted_logins: 2,
            origin,
            ..ftp_body()
        };
        let login = json!([{
            "time": "1970-01-01T00:00:00.000000001Z", "user": "alice", "replyCode": "230"
        }]);
        for (bytes, (logins, omitted)) in
            ftp_layouts(&record)
                .iter()
                .zip([(json!([]), "0"), (json!([]), "0"), (login, "2")])
        {
            at += 1;
            let key = StorageKey::builder()
                .start_key("src 1")
                .end_key(at)
                .build()
                .key();
            store.append(&key, bytes).unwrap();
            expected.push(json!({ "node": {
                "time": format!("1970-01-01T00:00:00.00000000{at}Z"),
                "user": record.user,
                "commands": [{ "command": record.commands[0].command }],
                "logins": logins,
                "omittedLogins": omitted,
                "inputPort": record.origin.input_port,
                "channelVlan": record.origin.channel_vlan,
                "vlan": null,
            } }));
        }
    }

    let fields = "time user commands { command } logins { time user replyCode } omittedLogins \
                  inputPort channelVlan vlan";
    let response = schema
        .execute(&format!(
            r#"{{
                ftpRawEvents(filter: {{ sensor: "src 1" }}, first: 10) {{
                    edges {{ node {{ {fields} }} }}
                }}
                networkRawEvents(filter: {{ sensor: "src 1" }}, first: 10) {{
                    edges {{ node {{ ... on FtpRawEvent {{ {fields} }} }} }}
                }}
            }}"#
        ))
        .await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    let data = response.data.into_json().unwrap();
    for root in ["ftpRawEvents", "networkRawEvents"] {
        assert_eq!(data[root]["edges"], json!(expected), "{root}");
    }
}
