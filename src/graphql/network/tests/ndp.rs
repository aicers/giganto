//! `IPv6` neighbor discovery packets as GraphQL serves them. The storage, ingest,
//! publish and export tests build their records with [`ndp_bodies`].

use giganto_client::ingest::network::{Ndp, NdpPrefix};
use serde_json::{Value, json};

use super::{record_format::origin_cases, *};
use crate::{
    datetime::DateTime,
    storage::{Database, StorageKey, UniqueAppend},
};

const NDP_FIELDS: &str = "time origAddr respAddr startTime ethSrcMac ethDstMac icmpType icmpCode hopLimit targetAddr linkAddr flags routerLifetime prefixes { prefix length flags validLifetime preferredLifetime } dnsServers mtu inputPort channelVlan vlan";

/// Creates a router advertisement with several prefixes and DNS servers and
/// the integers at their maximum.
#[must_use]
pub(crate) fn ndp_body(start_time: i64) -> Ndp {
    Ndp {
        orig_addr: "fe80::1".parse().unwrap(),
        resp_addr: "ff02::1".parse().unwrap(),
        start_time,
        eth_src_mac: Some([0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e]),
        eth_dst_mac: Some([0x33, 0x33, 0, 0, 0, 1]),
        icmp_type: 134,
        icmp_code: 0,
        hop_limit: 255,
        target_addr: None,
        link_addr: Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
        flags: 0xc0,
        router_lifetime: Some(u16::MAX),
        prefixes: vec![
            NdpPrefix {
                prefix: "2001:db8:1::".parse().unwrap(),
                length: 64,
                flags: 0xc0,
                valid_lifetime: u32::MAX,
                preferred_lifetime: u32::MAX - 1,
            },
            NdpPrefix {
                prefix: "fd00::".parse().unwrap(),
                length: 48,
                flags: 0,
                valid_lifetime: 0,
                preferred_lifetime: 0,
            },
        ],
        dns_servers: vec![
            "2001:db8::53".parse().unwrap(),
            "2001:db8::54".parse().unwrap(),
        ],
        mtu: Some(u32::MAX),
        origin: capture_origin(),
    }
}

/// Creates a router advertisement, a neighbor solicitation, a neighbor
/// advertisement, and a router solicitation with every optional field and list
/// empty.
#[must_use]
pub(crate) fn ndp_bodies(start_time: i64) -> [Ndp; 4] {
    let advertisement = ndp_body(start_time);
    let solicitation = Ndp {
        orig_addr: "fe80::2".parse().unwrap(),
        resp_addr: "ff02::1:ff00:5".parse().unwrap(),
        eth_dst_mac: Some([0x33, 0x33, 0xff, 0, 0, 5]),
        icmp_type: 135,
        target_addr: Some("2001:db8::5".parse().unwrap()),
        flags: 0,
        router_lifetime: None,
        prefixes: vec![],
        dns_servers: vec![],
        mtu: None,
        ..advertisement.clone()
    };
    let answer = Ndp {
        orig_addr: "2001:db8::5".parse().unwrap(),
        resp_addr: "fe80::2".parse().unwrap(),
        icmp_type: 136,
        flags: 0x60,
        ..solicitation.clone()
    };
    let empty = Ndp {
        orig_addr: "::".parse().unwrap(),
        resp_addr: "ff02::2".parse().unwrap(),
        eth_src_mac: None,
        eth_dst_mac: None,
        icmp_type: 133,
        icmp_code: 7,
        hop_limit: 64,
        target_addr: None,
        link_addr: None,
        origin: CaptureOrigin::default(),
        ..solicitation.clone()
    };
    [advertisement, solicitation, answer, empty]
}

pub(super) fn key(sensor: &str, time: i64) -> Vec<u8> {
    StorageKey::builder()
        .start_key(sensor)
        .end_key(time)
        .build()
        .key()
}

/// Stores `ndp_bodies` at consecutive nanoseconds from `FIXED_TIME1_NANOS`.
fn store_bodies(db: &Database, sensor: &str) {
    let store = db.ndp_store().unwrap();
    for (body, time) in ndp_bodies(FIXED_TIME1_NANOS)
        .iter()
        .zip(FIXED_TIME1_NANOS..)
    {
        store
            .append(&key(sensor, time), &bincode::serialize(body).unwrap())
            .unwrap();
    }
}

fn times() -> [String; 4] {
    std::array::from_fn(|offset| {
        DateTime::from_timestamp_nanos(FIXED_TIME1_NANOS + i64::try_from(offset).unwrap())
            .to_string()
    })
}

/// Returns the GraphQL form of what `store_bodies` stores.
fn expected_nodes() -> [Value; 4] {
    let [first, second, third, fourth] = times();
    [
        json!({
            "time": first, "origAddr": "fe80::1", "respAddr": "ff02::1",
            "startTime": FIXED_TIME1, "ethSrcMac": "00:1a:2b:3c:4d:5e",
            "ethDstMac": "33:33:00:00:00:01", "icmpType": 134, "icmpCode": 0, "hopLimit": 255,
            "targetAddr": null, "linkAddr": "aa:bb:cc:dd:ee:ff", "flags": 192,
            "routerLifetime": 65535,
            "prefixes": [
                {
                    "prefix": "2001:db8:1::", "length": 64, "flags": 192,
                    "validLifetime": "4294967295", "preferredLifetime": "4294967294"
                },
                {
                    "prefix": "fd00::", "length": 48, "flags": 0,
                    "validLifetime": "0", "preferredLifetime": "0"
                }
            ],
            "dnsServers": ["2001:db8::53", "2001:db8::54"], "mtu": "4294967295",
            "inputPort": "0000:3b:00.0", "channelVlan": 100, "vlan": 0
        }),
        json!({
            "time": second, "origAddr": "fe80::2", "respAddr": "ff02::1:ff00:5",
            "startTime": FIXED_TIME1, "ethSrcMac": "00:1a:2b:3c:4d:5e",
            "ethDstMac": "33:33:ff:00:00:05", "icmpType": 135, "icmpCode": 0, "hopLimit": 255,
            "targetAddr": "2001:db8::5", "linkAddr": "aa:bb:cc:dd:ee:ff", "flags": 0,
            "routerLifetime": null, "prefixes": [], "dnsServers": [], "mtu": null,
            "inputPort": "0000:3b:00.0", "channelVlan": 100, "vlan": 0
        }),
        json!({
            "time": third, "origAddr": "2001:db8::5", "respAddr": "fe80::2",
            "startTime": FIXED_TIME1, "ethSrcMac": "00:1a:2b:3c:4d:5e",
            "ethDstMac": "33:33:ff:00:00:05", "icmpType": 136, "icmpCode": 0, "hopLimit": 255,
            "targetAddr": "2001:db8::5", "linkAddr": "aa:bb:cc:dd:ee:ff", "flags": 96,
            "routerLifetime": null, "prefixes": [], "dnsServers": [], "mtu": null,
            "inputPort": "0000:3b:00.0", "channelVlan": 100, "vlan": 0
        }),
        json!({
            "time": fourth, "origAddr": "::", "respAddr": "ff02::2",
            "startTime": FIXED_TIME1, "ethSrcMac": null, "ethDstMac": null,
            "icmpType": 133, "icmpCode": 7, "hopLimit": 64, "targetAddr": null,
            "linkAddr": null, "flags": 0, "routerLifetime": null, "prefixes": [],
            "dnsServers": [], "mtu": null, "inputPort": "", "channelVlan": null, "vlan": null
        }),
    ]
}

fn nodes(data: &Value, root: &str) -> Vec<Value> {
    data[root]["edges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|edge| edge["node"].clone())
        .collect()
}

#[tokio::test]
async fn queries_return_every_field() {
    let schema = TestSchema::new();
    store_bodies(&schema.db, "src 1");
    for (root, selection) in [
        ("ndpRawEvents", NDP_FIELDS.to_string()),
        (
            "networkRawEvents",
            format!("... on NdpRawEvent {{ {NDP_FIELDS} }}"),
        ),
    ] {
        for page in ["first: 10", "last: 10"] {
            let data = arp_query(
                &schema,
                &format!(
                    r#"{{ {root}(filter: {{ sensor: "src 1" }}, {page}) {{ edges {{ node {{ {selection} }} }} }} }}"#
                ),
            )
            .await;
            assert_eq!(nodes(&data, root), expected_nodes(), "{root} {page}");
        }
        assert_raw_event_empty(&schema, root, r#"sensor: "other""#, "__typename").await;
    }
}

#[test]
fn schema_has_the_documented_types() {
    let sdl = TestSchema::new().schema.sdl();
    let fields = |kind: &str| -> Vec<String> {
        let start = sdl.find(&format!("type {kind} {{")).expect(kind);
        let body = &sdl[start..];
        body[..body.find("\n}").unwrap()]
            .lines()
            .skip(1)
            .map(str::trim)
            .filter(|line| {
                line.split_once(": ").is_some_and(|(name, graphql_type)| {
                    name.chars().all(char::is_alphanumeric) && !graphql_type.contains(' ')
                })
            })
            .map(ToString::to_string)
            .collect()
    };
    assert_eq!(
        fields("NdpRawEvent"),
        [
            "time: DateTime!",
            "origAddr: String!",
            "respAddr: String!",
            "startTime: DateTime!",
            "ethSrcMac: String",
            "ethDstMac: String",
            "icmpType: Int!",
            "icmpCode: Int!",
            "hopLimit: Int!",
            "targetAddr: String",
            "linkAddr: String",
            "flags: Int!",
            "routerLifetime: Int",
            "prefixes: [NdpPrefix!]!",
            "dnsServers: [String!]!",
            "mtu: StringNumberU32",
            "inputPort: String!",
            "channelVlan: Int",
            "vlan: Int",
        ]
    );
    assert_eq!(
        fields("NdpPrefix"),
        [
            "prefix: String!",
            "length: Int!",
            "flags: Int!",
            "validLifetime: StringNumberU32!",
            "preferredLifetime: StringNumberU32!",
        ]
    );
    assert!(sdl.lines().any(|line| {
        line.starts_with("union NetworkRawEvents = ") && line.ends_with(" | NdpRawEvent")
    }));
}

/// Different records of one timestamp are paged by their storage times, and
/// keep the packet time.
#[tokio::test]
async fn collisions_are_paged_and_searched_by_storage_time() {
    let schema = TestSchema::new();
    let store = schema.db.ndp_store().unwrap();
    let first = ndp_body(FIXED_TIME1_NANOS);
    let second = Ndp {
        hop_limit: 64,
        ..first.clone()
    };
    for (body, expected) in [
        (&first, UniqueAppend::Stored(FIXED_TIME1_NANOS)),
        (&second, UniqueAppend::Stored(FIXED_TIME1_NANOS + 1)),
        (&first, UniqueAppend::Duplicate(FIXED_TIME1_NANOS)),
        (&second, UniqueAppend::Duplicate(FIXED_TIME1_NANOS + 1)),
    ] {
        assert_eq!(
            store
                .append_unique(
                    &key("src 1", FIXED_TIME1_NANOS),
                    &bincode::serialize(body).unwrap()
                )
                .await
                .unwrap(),
            expected
        );
    }
    let [time, shifted, ..] = times();
    let mut after = String::new();
    for (time, hop_limit, more) in [(&time, 255, true), (&shifted, 64, false)] {
        let data = arp_query(
            &schema,
            &format!(
                r#"{{ ndpRawEvents(filter: {{ sensor: "src 1" }}, first: 1{after}) {{ pageInfo {{ hasNextPage endCursor }} edges {{ node {{ time startTime hopLimit }} }} }} }}"#
            ),
        )
        .await;
        assert_eq!(
            nodes(&data, "ndpRawEvents"),
            [json!({"time": time, "startTime": FIXED_TIME1, "hopLimit": hop_limit})]
        );
        let info = &data["ndpRawEvents"]["pageInfo"];
        assert_eq!(info["hasNextPage"], more);
        after = format!(", after: {}", info["endCursor"]);
    }
    let data = arp_query(
        &schema,
        &format!(
            r#"{{ searchNdpRawEvents(filter: {{ sensor: "src 1", times: ["{time}", "{shifted}", "{FIXED_TIME2}"] }}) }}"#
        ),
    )
    .await;
    assert_eq!(data["searchNdpRawEvents"], json!([time, shifted]));
}

/// Address filters match the sender and the receiver only, and a port filter
/// excludes every record.
#[tokio::test]
async fn filters_match_the_sender_and_receiver_only() {
    let schema = TestSchema::new();
    store_bodies(&schema.db, "src 1");
    let [advertisement, solicitation, answer, empty] = &times();
    let all = [advertisement, solicitation, answer, empty];
    let quoted = all.map(|time| format!(r#""{time}""#)).join(", ");
    for (filter, expected) in [
        ("", all.to_vec()),
        (
            r#"origAddr: { start: "fe80::1", end: "fe80::2" }"#,
            vec![advertisement],
        ),
        (
            r#"respAddr: { start: "ff02::1", end: "ff02::2" }"#,
            vec![advertisement],
        ),
        (
            r#"respAddr: { start: "fe80::2", end: "fe80::3" }"#,
            vec![answer],
        ),
        // The target of the solicitation and the answer, sent by the latter.
        (
            r#"origAddr: { start: "2001:db8::5", end: "2001:db8::6" }"#,
            vec![answer],
        ),
        (
            r#"respAddr: { start: "2001:db8::5", end: "2001:db8::6" }"#,
            vec![],
        ),
        // Prefixes and DNS servers of the advertisement.
        (
            r#"origAddr: { start: "2001:db8::53", end: "2001:db8:2::" }"#,
            vec![],
        ),
        ("origPort: { start: 0 }", vec![]),
        ("respPort: { start: 0 }", vec![]),
        ("origPort: { end: 65535 }", vec![]),
        ("respPort: { end: 65535 }", vec![]),
    ] {
        for (root, selection) in [
            ("ndpRawEvents", "time"),
            ("networkRawEvents", "... on NdpRawEvent { time }"),
        ] {
            let data = arp_query(
                &schema,
                &format!(
                    r#"{{ {root}(filter: {{ sensor: "src 1" {filter} }}) {{ edges {{ node {{ {selection} }} }} }} }}"#
                ),
            )
            .await;
            let expected: Vec<_> = expected.iter().map(|time| json!({"time": time})).collect();
            assert_eq!(nodes(&data, root), expected, "{root}: {filter}");
        }
        let data = arp_query(
            &schema,
            &format!(
                r#"{{ searchNdpRawEvents(filter: {{ sensor: "src 1", times: [{quoted}] {filter} }}) }}"#
            ),
        )
        .await;
        assert_eq!(data["searchNdpRawEvents"], json!(expected), "{filter}");
    }
}

/// The kinds in union order with their cursor numbers. The numbers are part of
/// cursors clients hold, so none may ever change.
pub(super) const KIND_NUMBERS: [(&str, u8); 28] = [
    ("ConnRawEvent", 0),
    ("DnsRawEvent", 1),
    ("MalformedDnsRawEvent", 2),
    ("HttpRawEvent", 3),
    ("RdpRawEvent", 4),
    ("NtlmRawEvent", 5),
    ("KerberosRawEvent", 6),
    ("SshRawEvent", 7),
    ("DceRpcRawEvent", 8),
    ("FtpRawEvent", 9),
    ("MqttRawEvent", 10),
    ("LdapRawEvent", 11),
    ("TlsRawEvent", 12),
    ("SmbRawEvent", 13),
    ("NfsRawEvent", 14),
    ("SmtpRawEvent", 15),
    ("BootpRawEvent", 16),
    ("DhcpRawEvent", 17),
    ("ArpRawEvent", 18),
    ("TcpSynRawEvent", 19),
    ("Dhcpv6RawEvent", 20),
    ("RadiusRawEvent", 21),
    ("IcmpRawEvent", 22),
    ("MdnsRawEvent", 23),
    ("LlmnrRawEvent", 24),
    ("NbnsRawEvent", 25),
    ("SsdpRawEvent", 26),
    ("NdpRawEvent", 27),
];

/// Pages of one record, in both directions, over a record of every kind at one
/// timestamp and another of every kind at the next.
#[tokio::test]
async fn union_pages_every_kind_of_equal_timestamps_once() {
    let schema = TestSchema::new();
    origin_cases(&schema.db, Some("src 1"), FIXED_TIME1_NANOS);
    let expected: Vec<_> = [FIXED_TIME1_NANOS, FIXED_TIME1_NANOS + 1]
        .iter()
        .flat_map(|time| {
            let key = base64_engine.encode(key("src 1", *time));
            KIND_NUMBERS.map(|(kind, number)| (kind.to_string(), format!("{key}:{number}")))
        })
        .collect();
    for (page, argument, cursor, more, opposite) in [
        (
            "first: 1",
            "after",
            "endCursor",
            "hasNextPage",
            "hasPreviousPage",
        ),
        (
            "last: 1",
            "before",
            "startCursor",
            "hasPreviousPage",
            "hasNextPage",
        ),
    ] {
        let mut position = String::new();
        let mut paged = Vec::new();
        for index in 1..=expected.len() {
            let data = arp_query(
                &schema,
                &format!(
                    r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {page}{position}) {{ pageInfo {{ startCursor endCursor hasNextPage hasPreviousPage }} edges {{ cursor node {{ __typename }} }} }} }}"#
                ),
            )
            .await;
            let connection = &data["networkRawEvents"];
            let [edge] = connection["edges"].as_array().unwrap().as_slice() else {
                panic!("{page}: {connection}");
            };
            paged.push((
                edge["node"]["__typename"].as_str().unwrap().to_string(),
                edge["cursor"].as_str().unwrap().to_string(),
            ));
            let info = &connection["pageInfo"];
            assert_eq!(info[more], index < expected.len(), "{page} {index}");
            assert_eq!(info[opposite], false, "{page} {index}");
            assert_eq!(info[cursor], edge["cursor"]);
            position = format!(", {argument}: {}", info[cursor]);
        }
        if argument == "before" {
            paged.reverse();
        }
        assert_eq!(paged, expected, "{page}");
    }
}

/// The documents sent to a peer select every field, and the relay returns what
/// the peer answered.
#[cfg(feature = "cluster")]
#[tokio::test]
async fn relayed_queries_return_every_field() {
    use async_graphql::{Request, Variables};

    const SENSOR: &str = "src 2";

    let local = TestSchema::new_with_ingest_sensors(&[SENSOR]);
    store_bodies(&local.db, SENSOR);
    let mut peer_server = mockito::Server::new_async().await;
    let peer = TestSchema::new_with_graphql_peer(peer_server.socket_address().port());
    let of_kind = expected_nodes().to_vec();
    let mut of_union = of_kind.clone();
    for node in &mut of_union {
        node["__typename"] = json!("NdpRawEvent");
    }
    let paged = |nodes| (json!({"filter": {"sensor": SENSOR}, "first": 4}), nodes);
    for (root, document, (variables, expected)) in [
        (
            "ndpRawEvents",
            include_str!("../../client/schema/ndp_raw_events.graphql"),
            paged(of_kind),
        ),
        (
            "networkRawEvents",
            include_str!("../../client/schema/network_raw_events.graphql"),
            paged(of_union),
        ),
        (
            "searchNdpRawEvents",
            include_str!("../../client/schema/search_ndp_raw_events.graphql"),
            (
                json!({"filter": {"sensor": SENSOR, "times": times()}}),
                times().map(Value::from).to_vec(),
            ),
        ),
    ] {
        let request = || Request::new(document).variables(Variables::from_json(variables.clone()));
        let answered = local.schema.execute(request()).await;
        assert!(answered.errors.is_empty(), "{root}: {:?}", answered.errors);
        let answered = answered.data.into_json().unwrap();
        let mock = peer_server
            .mock("POST", "/graphql")
            .match_body(mockito::Matcher::PartialJson(
                json!({"variables": {"filter": {"sensor": SENSOR}}}),
            ))
            .with_status(200)
            .with_body(json!({"data": answered}).to_string())
            .create_async()
            .await;
        let relayed = peer.schema.execute(request()).await;
        assert!(relayed.errors.is_empty(), "{root}: {:?}", relayed.errors);
        let relayed = relayed.data.into_json().unwrap();
        assert_eq!(relayed, answered, "{root}");
        let values = if root == "searchNdpRawEvents" {
            relayed[root].as_array().unwrap().clone()
        } else {
            nodes(&relayed, root)
        };
        assert_eq!(values, expected, "{root}");
        mock.assert_async().await;
        mock.remove_async().await;
    }
}
