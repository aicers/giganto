use std::fmt::Debug;

use giganto_client::ingest::{
    Packet,
    host_state::HostState,
    network::{Arp, CaptureOrigin, DceRpc, Ftp, Http, Ldap, Mqtt, Nfs},
};
use serde::{Serialize, de::DeserializeOwned};

use super::decode_record;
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

/// Returns `record` as releases 0.42 and 0.43 stored it: without the `added`
/// bytes in front of the `trailing` ones.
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
        check!(ftp_body(), Ftp, 4, { part: 7 => 1 });
        check!(nfs_body(), Nfs, 4, { part: 7 => 1 });
        check!(ldap_body(), Ldap, 8, { omitted_operations: 7 => 0 });
        check!(mqtt_body(), Mqtt, 8, { omitted_subscriptions: 7 => 0 });
        check!(dce_rpc_body(), DceRpc, 16, {
            omitted_contexts: 7 => 0,
            omitted_requests: 8 => 0
        });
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
