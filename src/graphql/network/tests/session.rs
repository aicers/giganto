//! The Community ID and the one-way mark of the network events, and the
//! conditions of `NetworkFilter` on the session of a record.

use async_graphql::{InputType, Request, Variables};
use giganto_client::ingest::{
    log::Log,
    network::{CommunityId, Dhcpv6, Llmnr, Mdns, Nbns, Ndp, Ssdp, TcpSyn, community_id},
};
use serde_json::{Value, json};

#[cfg(feature = "cluster")]
use super::filter::Peer;
use super::{
    filter::{SENSOR, assert_pages, page_query, root},
    ndp::{KIND_NUMBERS, key, ndp_body},
    *,
};
use crate::{comm::ingest::implement::EventFilter, datetime::DateTime, storage::Database};

/// The time every record of the tests is relative to.
const BASE: i64 = FIXED_TIME1_NANOS;
pub(super) const SEEDS: [u16; 3] = [0, 1, u16::MAX];

/// A node with the records of a test, and one that forwards queries for the
/// same records to a cluster peer.
struct Nodes {
    local: TestSchema,
    #[cfg(feature = "cluster")]
    peer: Peer,
}

impl Nodes {
    async fn new(store: impl Fn(&Database, &str)) -> Self {
        let local = TestSchema::new();
        store(&local.db, SENSOR);
        crate::graphql::ready(Self {
            local,
            #[cfg(feature = "cluster")]
            peer: Peer::new(store).await,
        })
        .await
    }

    /// Returns the nodes to ask, each with the sensor of the records.
    fn all(&self) -> Vec<(&TestSchema, &'static str)> {
        vec![
            (&self.local, SENSOR),
            #[cfg(feature = "cluster")]
            (&self.peer.relay, Peer::SENSOR),
        ]
    }
}

fn append<T: serde::Serialize>(store: &RawEventStore<T>, sensor: &str, time: i64, record: &T) {
    store
        .append(&key(sensor, time), &bincode::serialize(record).unwrap())
        .unwrap();
}

pub(super) fn kind_number(kind: &str) -> u8 {
    let found = KIND_NUMBERS.iter().find(|(name, _)| *name == kind);
    found.expect("a network event").1
}

fn date_time(offset: i64) -> String {
    DateTime::from_timestamp_nanos(BASE + offset).to_string()
}

/// Asserts that every node returns the records at `expected` for `filter`, from
/// the queries of their kinds and from `networkRawEvents`, in both directions
/// and in pages of each of `sizes`. `records` has the kind and the time of all
/// stored ones, by ascending time.
async fn assert_returned(
    nodes: &[(&TestSchema, &'static str)],
    filter: &str,
    records: &[(&str, i64)],
    expected: &[usize],
    sizes: &[usize],
) {
    let mut kinds: Vec<_> = records.iter().map(|(kind, _)| *kind).collect();
    kinds.sort_unstable();
    kinds.dedup();
    for (schema, sensor) in nodes {
        let expected: Vec<_> = expected
            .iter()
            .map(|index| {
                let (kind, time) = records[*index];
                (kind, base64_engine.encode(key(sensor, time)))
            })
            .collect();
        let union: Vec<_> = expected
            .iter()
            .map(|(kind, cursor)| format!("{cursor}:{}", kind_number(kind)))
            .collect();
        for size in sizes {
            for asked in &kinds {
                let cursors: Vec<_> = expected
                    .iter()
                    .filter(|(kind, _)| kind == asked)
                    .map(|(_, cursor)| cursor.clone())
                    .collect();
                assert_pages(schema, &root(asked), sensor, filter, *size, &cursors).await;
            }
            assert_pages(schema, "networkRawEvents", sensor, filter, *size, &union).await;
        }
    }
}

/// Stores a record of every kind with a capture origin at `BASE + 100`, which
/// started at `BASE`, and returns the Community IDs `giganto-client` computes
/// for each, by the seeds in `SEEDS`.
pub(super) fn store_kinds(
    db: &Database,
    sensor: &str,
) -> [(&'static str, [Option<String>; 3]); 28] {
    macro_rules! store {
        ($($record:ident $store:ident: $body:expr;)+) => {[$({
            let record = $record { start_time: BASE, origin: capture_origin(), ..$body };
            assert_eq!(EventFilter::start_time(&record), Some(BASE));
            append(&db.$store().unwrap(), sensor, BASE + 100, &record);
            (
                concat!(stringify!($record), "RawEvent"),
                SEEDS.map(|seed| CommunityId::community_id(&record, seed)),
            )
        }),+]};
    }
    store!(
        Conn conn_store: create_conn_body(None, None, None, None);
        Dns dns_store: dns_body();
        MalformedDns malformed_dns_store: malformed_dns_body();
        Http http_store: http_body();
        Rdp rdp_store: rdp_body();
        Ntlm ntlm_store: ntlm_body();
        Kerberos kerberos_store: kerberos_body();
        Ssh ssh_store: ssh_body();
        DceRpc dce_rpc_store: dce_rpc_body();
        Ftp ftp_store: ftp_body();
        Mqtt mqtt_store: mqtt_body();
        Ldap ldap_store: ldap_body();
        Tls tls_store: tls_body();
        Smb smb_store: smb_body();
        Nfs nfs_store: nfs_body();
        Smtp smtp_store: smtp_body();
        Bootp bootp_store: bootp_body();
        Dhcp dhcp_store: dhcp_body();
        Arp arp_store: arp_body(BASE);
        TcpSyn tcp_syn_store: tcp_syn_body(BASE);
        Dhcpv6 dhcpv6_store: dhcpv6_body(BASE);
        Radius radius_store: radius_body();
        Icmp icmp_store: icmp_body();
        Mdns mdns_store: mdns_body(BASE);
        Llmnr llmnr_store: llmnr_body(BASE);
        Nbns nbns_store: nbns_body(BASE);
        Ssdp ssdp_store: ssdp_body(BASE);
        Ndp ndp_store: ndp_body(BASE);
    )
}

/// Returns the Community IDs of `store_kinds` without storing anything that
/// outlives the call.
fn kind_ids() -> [(&'static str, [Option<String>; 3]); 28] {
    store_kinds(&TestSchema::new().db, SENSOR)
}

/// A record that is no session has no Community ID, start time and addresses,
/// so only the conditions that leave sessions out return it.
#[test]
fn records_without_a_session_meet_no_session_condition() {
    let log = Log {
        kind: "kind".to_string(),
        log: Vec::new(),
    };
    assert_eq!(log.start_time(), None);
    assert_eq!(log.community_id(0), None);
    let networks = json!([{ "start": "0.0.0.0", "end": "255.255.255.255" }]);
    for (condition, matched) in [
        (json!({}), true),
        (json!({ "communityId": "1:" }), false),
        (json!({ "detections": [] }), false),
        (
            json!({ "detections": [], "detectionsMode": "EXCLUDE" }),
            true,
        ),
        (
            json!({ "direction": "INTERNAL", "internalNetworks": networks }),
            false,
        ),
    ] {
        let mut filter = condition.clone();
        filter["sensor"] = json!(SENSOR);
        let Ok(filter) = NetworkFilter::parse(Some(filter.try_into().unwrap())) else {
            panic!("a valid filter: {condition}");
        };
        let key = key(SENSOR, BASE);
        assert_eq!(filter.check_record(&key, &log), matched, "{condition}");
    }
}

/// One query returns the ID `giganto-client` computes for each of several seeds,
/// for every kind, from its own query, from `networkRawEvents` and from a peer.
#[tokio::test]
async fn community_id_of_every_kind() {
    const FIELDS: &str = "omitted: communityId first: communityId(seed: 0) second: communityId(seed: 1) third: communityId(seed: $max)";

    let nodes = Nodes::new(|db, sensor| {
        store_kinds(db, sensor);
    })
    .await;
    let expected = kind_ids().map(|(kind, [first, second, third])| {
        assert_eq!(first.is_none(), kind == "ArpRawEvent");
        assert_ne!(first.is_some(), first == second);
        let node = json!({
            "omitted": first, "first": first, "second": second, "third": third
        });
        (kind, node)
    });
    let ask = async |schema: &TestSchema, root: &str, sensor: &str, fields: &str| {
        let query = format!(
            r#"query($max: Int!) {{ {root}(filter: {{ sensor: "{sensor}" }}, first: 100) {{ edges {{ node {{ {fields} }} }} }} }}"#
        );
        let variables = Variables::from_json(json!({ "max": u16::MAX }));
        let response = schema
            .schema
            .execute(Request::new(query).variables(variables))
            .await;
        assert!(response.errors.is_empty(), "{root} {:?}", response.errors);
        let data = response.data.into_json().unwrap();
        let edges = data[root]["edges"].as_array().unwrap().clone();
        edges
            .into_iter()
            .map(|mut edge| edge["node"].take())
            .collect::<Vec<_>>()
    };
    for (schema, sensor) in nodes.all() {
        for (kind, node) in &expected {
            let returned = ask(schema, &root(kind), sensor, FIELDS).await;
            assert_eq!(returned, std::slice::from_ref(node), "{kind}");
        }
        let fragments = KIND_NUMBERS
            .map(|(kind, _)| format!("... on {kind} {{ {FIELDS} }}"))
            .join(" ");
        let returned = ask(schema, "networkRawEvents", sensor, &fragments).await;
        let nodes = expected.each_ref().map(|(_, node)| node.clone());
        assert_eq!(returned, nodes);
    }
}

/// The IDs are those of the Community ID specification.
#[tokio::test]
async fn community_id_has_the_reference_values() {
    let schema = TestSchema::new();
    let conn = create_conn_body(
        Some("128.232.110.120".parse().unwrap()),
        Some(34855),
        Some("66.35.250.204".parse().unwrap()),
        Some(80),
    );
    append(&schema.db.conn_store().unwrap(), SENSOR, BASE, &conn);
    let data = arp_query(
        &schema,
        r#"{ connRawEvents(filter: { sensor: "src 1" }) { nodes { communityId second: communityId(seed: 1) } } }"#,
    )
    .await;
    assert_eq!(
        data["connRawEvents"]["nodes"],
        json!([{
            "communityId": "1:LQU9qZlK+B5F3KDmev6m5PMibrg=",
            "second": "1:3V71V58M3Ksw/yuFALMcW0LAHvc=",
        }])
    );
}

/// The ID a record returns for a seed finds that record, and no record with
/// another ID.
#[tokio::test]
async fn community_id_finds_its_record() {
    let nodes = Nodes::new(|db, sensor| {
        store_kinds(db, sensor);
    })
    .await;
    let ids = kind_ids();
    let records = ids.each_ref().map(|(kind, _)| (*kind, BASE + 100));
    // The queries of the kinds that miss are covered by the first two kinds.
    for (index, seed) in SEEDS.into_iter().enumerate() {
        for (_, kind_ids) in ids.iter().step_by(if seed == 1 { 1 } else { 9 }) {
            let Some(id) = &kind_ids[index] else {
                continue;
            };
            let expected: Vec<_> = (0..ids.len())
                .filter(|other| ids[*other].1[index].as_ref() == Some(id))
                .collect();
            let filter = format!(r#"communityId: "{id}", communityIdSeed: {seed}"#);
            assert_returned(&nodes.all(), &filter, &records, &expected, &[100]).await;
            if seed != 0 {
                let filter = format!(r#"communityId: "{id}""#);
                assert_returned(&nodes.all()[..1], &filter, &records, &[], &[100]).await;
            }
        }
    }
}

#[tokio::test]
async fn one_way_when_exactly_one_side_sent_no_packets() {
    let nodes = Nodes::new(|db, sensor| {
        let store = db.conn_store().unwrap();
        for (time, (orig_pkts, resp_pkts, continued)) in (BASE..).zip([
            (0, 3, false),
            (3, 0, false),
            (0, 0, false),
            (3, 3, false),
            (3, 0, true),
            (u64::MAX, 0, false),
        ]) {
            let conn = Conn {
                orig_pkts,
                resp_pkts,
                continued,
                ..create_conn_body(None, None, None, None)
            };
            append(&store, sensor, time, &conn);
        }
    })
    .await;
    for (schema, sensor) in nodes.all() {
        for (root, fields) in [
            ("connRawEvents", "oneWay"),
            ("networkRawEvents", "... on ConnRawEvent { oneWay }"),
        ] {
            let query = format!(
                r#"{{ {root}(filter: {{ sensor: "{sensor}" }}) {{ nodes {{ {fields} }} }} }}"#
            );
            let data = arp_query(schema, &query).await;
            let expected =
                [true, true, false, false, true, true].map(|one_way| json!({ "oneWay": one_way }));
            assert_eq!(data[root]["nodes"], json!(expected), "{root}");
        }
    }
}

/// Asserts that every node refuses `query` as a whole, and returns the `code`
/// extension of each error.
async fn assert_refused(nodes: &Nodes, query: impl Fn(&str) -> Request) -> Vec<Value> {
    let mut codes = Vec::new();
    for (schema, sensor) in nodes.all() {
        let response = schema.schema.execute(query(sensor)).await;
        let context = format!("{sensor} {:?}", query(sensor).query);
        assert_eq!(response.data, async_graphql::Value::Null, "{context}");
        let [error] = response.errors.as_slice() else {
            panic!("{context}: {:?}", response.errors);
        };
        let code = error.extensions.as_ref().and_then(|e| e.get("code"));
        codes.push(serde_json::to_value(code).unwrap());
    }
    codes
}

/// A seed out of range fails the query wherever the field is selected, also when
/// there is no record to compute an ID for.
#[tokio::test]
async fn seeds_out_of_range_are_refused() {
    let nodes = Nodes::new(|db, sensor| {
        store_kinds(db, sensor);
    })
    .await;
    for selection in [
        "edges { node { communityId(seed: 65536) } }",
        "edges { node { communityId(seed: -1) } }",
        "nodes { communityId(seed: 65536) }",
        "edges { node { communityId good: communityId(seed: 1) bad: communityId(seed: 65536) } }",
        "edges { node { communityId(seed: $bad) } }",
        "...Page",
    ] {
        for time in ["", r#", time: { end: "2000-01-01T00:00:00Z" }"#] {
            for (root, kind) in [
                ("connRawEvents", "ConnRawEvent"),
                ("arpRawEvents", "ArpRawEvent"),
                ("networkRawEvents", "NdpRawEvent"),
            ] {
                let selection = if root == "networkRawEvents" {
                    selection
                        .replace("node {", &format!("node {{ ... on {kind} {{"))
                        .replace("nodes {", &format!("nodes {{ ... on {kind} {{"))
                        + if selection.contains("node") { " }" } else { "" }
                } else {
                    selection.to_string()
                };
                let connection = if root == "networkRawEvents" {
                    "NetworkRawEventsConnection".to_string()
                } else {
                    format!("{kind}Connection")
                };
                let fragment = if selection == "...Page" {
                    format!(
                        "fragment Page on {connection} {{ edges {{ node {{ ...Event }} }} }} fragment Event on {kind} {{ communityId(seed: 70000) }}"
                    )
                } else {
                    String::new()
                };
                let variable = if selection.contains("$bad") {
                    "query($bad: Int!) "
                } else {
                    ""
                };
                let request = |sensor: &str| {
                    Request::new(format!(
                        r#"{variable}{{ {root}(filter: {{ sensor: "{sensor}"{time} }}) {{ {selection} }} }} {fragment}"#
                    ))
                    .variables(Variables::from_json(json!({ "bad": 65536 })))
                };
                assert_refused(&nodes, request).await;
            }
        }
    }
}

#[tokio::test]
async fn invalid_conditions_are_refused() {
    let nodes = Nodes::new(|db, sensor| {
        store_kinds(db, sensor);
    })
    .await;
    let range = |start: &str, end: &str| {
        format!(
            r#"internalNetworks: [{{ start: "10.0.0.0", end: "10.0.0.1" }}, {{ start: "{start}", end: "{end}" }}]"#
        )
    };
    let mut filters = [
        "communityIdSeed: 65536",
        "communityIdSeed: -1",
        "direction: OUTBOUND",
        "direction: INBOUND, internalNetworks: null",
        "direction: SIDEWAYS, internalNetworks: []",
        "detectionsMode: ONLY",
        "detections: [null]",
        r#"detections: [{ communityId: "1:a", inputPort: "" }]"#,
        r#"detections: [{ communityId: "1:a", inputPort: "", times: ["yesterday"] }]"#,
        r#"detections: [{ communityId: "1:a", inputPort: "", channelVlan: 65536, times: [] }]"#,
        r#"direction: OUTBOUND, internalNetworks: [{ start: "10.0.0.0" }]"#,
    ]
    .map(ToString::to_string)
    .to_vec();
    for (start, end) in [
        ("", ""),
        ("10.0.0.0/8", "10.0.0.255"),
        ("10.0.0.1", "10.0.0.256"),
        ("host", "10.0.0.1"),
        ("10.0.0.2", "10.0.0.1"),
        ("2001:db8::2", "2001:db8::1"),
        ("10.0.0.1", "2001:db8::1"),
        ("::", "10.0.0.1"),
    ] {
        filters.push(format!("direction: INTERNAL, {}", range(start, end)));
        // The ranges are checked even when no direction refers to them.
        filters.push(range(start, end));
    }
    for filter in &filters {
        for root in ["connRawEvents", "networkRawEvents"] {
            let codes = assert_refused(&nodes, |sensor| {
                Request::new(page_query(root, sensor, filter, "first: 1"))
            })
            .await;
            assert!(codes.iter().all(Value::is_null), "{filter} {codes:?}");
        }
    }
}

/// Both limits hold for the list as it was sent, repeated entries and times
/// included, also for a sensor of a cluster peer, where the asked node refuses
/// the list before it forwards anything.
#[tokio::test]
async fn detections_above_a_limit_are_refused() {
    let nodes = Nodes::new(|db, sensor| {
        store_kinds(db, sensor);
    })
    .await;
    let request = |root: &str, sensor: &str, times: &[usize]| {
        let detections: Vec<_> = times
            .iter()
            .enumerate()
            .map(|(index, count)| {
                let times = vec![date_time(0); *count];
                json!({ "communityId": format!("1:{}", index / 2), "inputPort": "", "times": times })
            })
            .collect();
        let query = format!(
            "query($filter: NetworkFilter!) {{ {root}(filter: $filter, first: 1) {{ edges {{ cursor }} }} }}"
        );
        Request::new(query).variables(Variables::from_json(json!({
            "filter": { "sensor": sensor, "detections": detections, "detectionsMode": "EXCLUDE" }
        })))
    };
    let at_limit = vec![5; 10_000];
    let one_entry_more = vec![0; 10_001];
    let mut one_time_more = at_limit.clone();
    one_time_more[7] = 6;
    for root in ["connRawEvents", "networkRawEvents"] {
        for accepted in [&at_limit[..], &[50_000]] {
            for (schema, sensor) in nodes.all() {
                let response = schema.schema.execute(request(root, sensor, accepted)).await;
                assert!(response.errors.is_empty(), "{:?}", response.errors);
                let data = response.data.into_json().unwrap();
                assert_eq!(data[root]["edges"].as_array().unwrap().len(), 1);
            }
        }
        for refused in [&one_entry_more[..], &[50_001], &one_time_more] {
            let codes = assert_refused(&nodes, |sensor| request(root, sensor, refused)).await;
            assert!(
                codes.iter().all(|code| code == "TOO_MANY_DETECTIONS"),
                "{codes:?}"
            );
        }
    }
}

/// The kind of each record of `store_sessions` and the time it is stored under.
const SESSIONS: [(&str, i64); 10] = [
    // Two UDP sessions with the same addresses and ports.
    ("ConnRawEvent", BASE + 200),
    ("ConnRawEvent", BASE + 1_100),
    // Two requests in one connection.
    ("HttpRawEvent", BASE + 2_100),
    ("HttpRawEvent", BASE + 2_200),
    // Sessions at one time that differ only in the capture channel.
    ("ConnRawEvent", BASE + 3_100),
    ("ConnRawEvent", BASE + 3_101),
    ("ConnRawEvent", BASE + 3_102),
    ("ConnRawEvent", BASE + 3_103),
    ("ArpRawEvent", BASE + 4_100),
    // A session without a known start.
    ("ConnRawEvent", BASE + 5_000),
];

/// The source ports of the sessions in `SESSIONS`.
const REUSED: u16 = 1_000;
const REQUESTS: u16 = 2_000;
const CHANNELS: u16 = 3_000;
const NO_START: u16 = 5_000;

const ORIG_ADDR: &str = "10.0.0.1";
const RESP_ADDR: &str = "192.0.2.1";

/// Returns the Community ID of the session with the given source port.
fn session_id(orig_port: u16, seed: u16) -> String {
    community_id(
        ORIG_ADDR.parse().unwrap(),
        orig_port,
        RESP_ADDR.parse().unwrap(),
        53,
        17,
        seed,
    )
}

fn store_sessions(db: &Database, sensor: &str) {
    let origin = |input_port: &str, channel_vlan| CaptureOrigin {
        input_port: input_port.to_string(),
        channel_vlan,
        vlan: None,
    };
    let conns = db.conn_store().unwrap();
    for (index, orig_port, start_time, origin) in [
        (0, REUSED, BASE + 100, origin("eth0", None)),
        (1, REUSED, BASE + 1_000, origin("eth0", None)),
        (4, CHANNELS, BASE + 3_000, origin("eth0", Some(100))),
        (5, CHANNELS, BASE + 3_000, origin("eth0", Some(200))),
        (6, CHANNELS, BASE + 3_000, origin("eth0", None)),
        (7, CHANNELS, BASE + 3_000, origin("eth1", Some(100))),
        (9, NO_START, 0, origin("eth0", None)),
    ] {
        let conn = Conn {
            orig_addr: ORIG_ADDR.parse().unwrap(),
            orig_port,
            resp_addr: RESP_ADDR.parse().unwrap(),
            resp_port: 53,
            proto: 17,
            start_time,
            origin,
            ..create_conn_body(None, None, None, None)
        };
        append(&conns, sensor, SESSIONS[index].1, &conn);
    }
    for index in [2, 3] {
        let http = Http {
            orig_addr: ORIG_ADDR.parse().unwrap(),
            orig_port: REQUESTS,
            resp_addr: RESP_ADDR.parse().unwrap(),
            resp_port: 53,
            proto: 17,
            start_time: BASE + 2_000,
            origin: origin("eth0", None),
            ..http_body()
        };
        append(&db.http_store().unwrap(), sensor, SESSIONS[index].1, &http);
    }
    let arp = Arp {
        sender_ip: ORIG_ADDR.parse().unwrap(),
        target_ip: RESP_ADDR.parse().unwrap(),
        origin: origin("eth0", None),
        ..arp_body(BASE + 4_000)
    };
    append(&db.arp_store().unwrap(), sensor, SESSIONS[8].1, &arp);
}

/// Returns an entry for the session with the given source port. `channel` is the
/// input port, with the channel VLAN after a comma when it has one, and `times`
/// are relative to `BASE`.
fn entry(orig_port: u16, seed: u16, channel: &str, times: &[i64]) -> String {
    let id = session_id(orig_port, seed);
    let times: Vec<_> = times
        .iter()
        .map(|time| format!(r#""{}""#, date_time(*time)))
        .collect();
    let (input_port, vlan) = channel.split_once(',').map_or_else(
        || (channel, String::new()),
        |(input_port, vlan)| (input_port, format!("channelVlan: {vlan}, ")),
    );
    format!(
        r#"{{ communityId: "{id}", inputPort: "{input_port}", {vlan}times: [{}] }}"#,
        times.join(", ")
    )
}

/// Each list returns the records that satisfy it, or all others, and the two
/// modes together return what the filter returns without the condition.
#[tokio::test]
async fn detections_select_the_records_of_their_sessions() {
    let nodes = Nodes::new(store_sessions).await;
    let conn = |port, channel, times: &[i64]| vec![entry(port, 0, channel, times)];
    let epoch = date_time(-BASE);
    let id = session_id(NO_START, 0);
    let arp_like = |id: &str| {
        let time = date_time(4_100);
        vec![format!(
            r#"{{ communityId: "{id}", inputPort: "eth0", times: ["{time}"] }}"#
        )]
    };
    let cases: Vec<(Vec<String>, &[usize])> = vec![
        (vec![], &[]),
        // The later of two sessions that reuse addresses and ports is another.
        (conn(REUSED, "eth0", &[150]), &[0]),
        (conn(REUSED, "eth0", &[1_050]), &[1]),
        (conn(REUSED, "eth0", &[500]), &[]),
        (conn(REUSED, "eth0", &[]), &[]),
        // Both ends are inclusive, to the nanosecond.
        (conn(REUSED, "eth0", &[99]), &[]),
        (conn(REUSED, "eth0", &[100]), &[0]),
        (conn(REUSED, "eth0", &[200]), &[0]),
        (conn(REUSED, "eth0", &[201]), &[]),
        // Neither the order nor repeated times or entries matter.
        (conn(REUSED, "eth0", &[1_050, 500, 150, 1_050, 0]), &[0, 1]),
        (
            vec![
                entry(REUSED, 0, "eth0", &[1_050]),
                entry(REUSED, 0, "eth0", &[]),
                entry(REQUESTS, 0, "eth0", &[2_150]),
                entry(REUSED, 0, "eth0", &[150]),
                entry(REUSED, 0, "eth0", &[1_050]),
            ],
            &[0, 1, 3],
        ),
        // A detection counts for every request that had not ended before it.
        (conn(REQUESTS, "eth0", &[2_000]), &[2, 3]),
        (conn(REQUESTS, "eth0", &[2_100]), &[2, 3]),
        (conn(REQUESTS, "eth0", &[2_101]), &[3]),
        (conn(REQUESTS, "eth0", &[1_999, 2_201]), &[]),
        // The input port and the channel VLAN tell sessions apart.
        (conn(CHANNELS, "eth0,100", &[3_050]), &[4]),
        (conn(CHANNELS, "eth0,200", &[3_050]), &[5]),
        (conn(CHANNELS, "eth0", &[3_050]), &[6]),
        (conn(CHANNELS, "eth0,null", &[3_050]), &[6]),
        (conn(CHANNELS, "eth1,100", &[3_050]), &[7]),
        (conn(CHANNELS, "eth1", &[3_050]), &[]),
        (conn(CHANNELS, "", &[3_050]), &[]),
        (
            vec![
                entry(CHANNELS, 0, "eth1,100", &[3_050]),
                entry(CHANNELS, 0, "eth0,100", &[3_050]),
            ],
            &[4, 7],
        ),
        // Without a known start only the time of the record itself counts.
        (conn(NO_START, "eth0", &[5_000]), &[9]),
        (conn(NO_START, "eth0", &[4_999, 5_001]), &[]),
        (
            vec![format!(
                r#"{{ communityId: "{id}", inputPort: "eth0", times: ["{epoch}", "2025-12-31T23:59:59Z"] }}"#
            )],
            &[],
        ),
        // Times that no record can have are accepted.
        (
            vec![format!(
                r#"{{ communityId: "{id}", inputPort: "eth0", times: ["0001-01-01T00:00:00Z", "9000-01-01T00:00:00Z"] }}"#
            )],
            &[],
        ),
        // ARP satisfies no entry.
        (arp_like(""), &[]),
        (arp_like("null"), &[]),
        // IDs of another seed.
        (vec![entry(REUSED, 1, "eth0", &[150])], &[]),
    ];
    for (entries, included) in cases {
        assert_partition(&nodes, "", &entries.join(", "), included).await;
    }
    for (seed, included) in [(1, &[0][..]), (0, &[]), (2, &[])] {
        let seed = format!("communityIdSeed: {seed}, ");
        let entries = entry(REUSED, 1, "eth0", &[150]);
        assert_partition(&nodes, &seed, &entries, included).await;
    }
}

/// Asserts what both modes return for a list, with `settings` before it.
async fn assert_partition(nodes: &Nodes, settings: &str, entries: &str, included: &[usize]) {
    let excluded: Vec<_> = (0..SESSIONS.len())
        .filter(|index| !included.contains(index))
        .collect();
    for (mode, expected) in [
        ("", included),
        (", detectionsMode: null", included),
        (", detectionsMode: INCLUDE", included),
        (", detectionsMode: EXCLUDE", &excluded[..]),
    ] {
        let filter = format!("{settings}detections: [{entries}]{mode}");
        assert_returned(&nodes.all()[..1], &filter, &SESSIONS, expected, &[1]).await;
        if mode.is_empty() || mode.ends_with("EXCLUDE") {
            assert_returned(&nodes.all()[1..], &filter, &SESSIONS, expected, &[100]).await;
        }
    }
}

/// `null` is no condition in either mode, unlike an empty list.
#[tokio::test]
async fn detections_without_a_list_are_no_condition() {
    let nodes = Nodes::new(store_sessions).await;
    let all: Vec<_> = (0..SESSIONS.len()).collect();
    for mode in ["INCLUDE", "EXCLUDE"] {
        for detections in ["", "detections: null, "] {
            // A page of all, because the page information of the kinds keeps
            // its meaning without a new condition.
            let filter = format!("{detections}detectionsMode: {mode}");
            assert_returned(&nodes.all(), &filter, &SESSIONS, &all, &[100]).await;
        }
    }
}

/// The new conditions restrict each other and the existing ones, and pages of
/// one record return every match once although others lie between them, also
/// from a cluster peer.
#[tokio::test]
async fn session_conditions_combine_and_page() {
    let nodes = Nodes::new(store_sessions).await;
    let networks = r#"internalNetworks: [{ start: "10.0.0.0", end: "10.255.255.255" }]"#;
    let reused = session_id(REUSED, 0);
    let channels = session_id(CHANNELS, 0);
    let detections = [
        entry(REUSED, 0, "eth0", &[1_050]),
        entry(REQUESTS, 0, "eth0", &[2_050]),
        entry(CHANNELS, 0, "eth0,200", &[3_050]),
        entry(CHANNELS, 0, "eth1,100", &[3_050]),
    ]
    .join(", ");
    for (filter, expected) in [
        (format!("detections: [{detections}]"), &[1, 2, 3, 5, 7][..]),
        (
            format!("detections: [{detections}], detectionsMode: EXCLUDE"),
            &[0, 4, 6, 8, 9],
        ),
        (format!(r#"communityId: "{reused}""#), &[0, 1]),
        (
            format!(r#"communityId: "{reused}", detections: [{detections}]"#),
            &[1],
        ),
        (
            format!(
                r#"communityId: "{channels}", detections: [{detections}], detectionsMode: EXCLUDE, direction: OUTBOUND, {networks}"#
            ),
            &[4, 6],
        ),
        (
            format!(r#"communityId: "{channels}", direction: INBOUND, {networks}"#),
            &[],
        ),
        (
            format!(
                r#"detections: [{detections}], direction: OUTBOUND, {networks}, protos: [17], origAddr: {{ start: "10.0.0.1", end: "10.0.0.2" }}, channels: [{{ inputPort: "eth0", channelVlan: 200 }}, {{ inputPort: "eth0" }}]"#
            ),
            &[1, 2, 3, 5],
        ),
        (
            format!(
                "detections: [{detections}], detectionsMode: EXCLUDE, protos: [17], origPort: {{ start: {REUSED}, end: {NO_START} }}"
            ),
            &[0, 4, 6],
        ),
        (
            format!(
                r#"detections: [{detections}], detectionsMode: EXCLUDE, time: {{ start: "{}", end: "{}" }}"#,
                date_time(200),
                date_time(4_100)
            ),
            &[0, 4, 6],
        ),
    ] {
        assert_returned(&nodes.all(), &filter, &SESSIONS, expected, &[1, 2, 100]).await;
    }
}

/// Every pair of addresses at and just outside the ends of the ranges has the
/// direction that the internal ones among them give it.
#[tokio::test]
async fn directions_include_both_ends_of_a_range() {
    const NETWORKS: &str = r#"[{ start: "2001:db8::10", end: "2001:db8::1f" }, { start: "192.0.2.7", end: "192.0.2.7" }, { start: "10.1.0.0", end: "10.1.0.255" }, { start: "10.1.0.4", end: "10.1.0.9" }]"#;
    const ADDRS: [(&str, bool); 12] = [
        ("10.0.255.255", false),
        ("10.1.0.0", true),
        ("10.1.0.255", true),
        ("10.1.1.0", false),
        ("192.0.2.6", false),
        ("192.0.2.7", true),
        ("192.0.2.8", false),
        ("2001:db8::f", false),
        ("2001:db8::10", true),
        ("2001:db8::1f", true),
        ("2001:db8::20", false),
        // An IPv6 address, which no range of IPv4 addresses has.
        ("::ffff:10.1.0.5", false),
    ];

    let pairs: Vec<_> = ADDRS
        .iter()
        .flat_map(|orig| ADDRS.iter().map(move |resp| (*orig, *resp)))
        .collect();
    let nodes = Nodes::new(|db, sensor| {
        let store = db.conn_store().unwrap();
        for (time, ((orig, _), (resp, _))) in (BASE..).zip(&pairs) {
            let conn = create_conn_body(
                Some(orig.parse().unwrap()),
                None,
                Some(resp.parse().unwrap()),
                None,
            );
            append(&store, sensor, time, &conn);
        }
    })
    .await;
    let records: Vec<_> = (BASE..)
        .zip(&pairs)
        .map(|(time, _)| ("ConnRawEvent", time))
        .collect();
    for (direction, sides) in [
        ("OUTBOUND", (true, false)),
        ("INBOUND", (false, true)),
        ("INTERNAL", (true, true)),
    ] {
        let expected: Vec<_> = (0..pairs.len())
            .filter(|index| {
                let ((_, orig), (_, resp)) = pairs[*index];
                (orig, resp) == sides
            })
            .collect();
        assert_ne!(expected.len(), 0);
        let filter = format!("direction: {direction}, internalNetworks: {NETWORKS}");
        assert_returned(&nodes.all(), &filter, &records, &expected, &[10, 100]).await;
    }
}

/// Every query forwards every new condition with its value.
#[cfg(feature = "cluster")]
#[tokio::test]
async fn every_query_forwards_the_session_conditions() {
    let peer = Peer::new(|db, sensor| {
        store_kinds(db, sensor);
    })
    .await;
    let ids = kind_ids();
    let cursor = base64_engine.encode(key(Peer::SENSOR, BASE + 100));
    for (kind, kind_ids) in &ids {
        let id = &kind_ids[1];
        let filter = format!(
            r#"communityId: "{}", communityIdSeed: 1,
            detections: [{{ communityId: "{}", inputPort: "0000:3b:00.0", channelVlan: 100, times: ["{}", "{}"] }}, {{ communityId: "0", inputPort: "", times: [] }}],
            detectionsMode: INCLUDE, direction: INTERNAL,
            internalNetworks: [{{ start: "0.0.0.0", end: "255.255.255.255" }}, {{ start: "::", end: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" }}]"#,
            id.as_deref().unwrap_or("none"),
            id.as_deref().unwrap_or("none"),
            date_time(100),
            date_time(1),
        );
        let expected: Vec<_> = id.iter().map(|_| cursor.clone()).collect();
        let forwarded = peer.assert_forwarded(&root(kind), &filter, &expected).await;
        assert_session_conditions(&forwarded, id.as_deref());

        let expected: Vec<_> = ids
            .iter()
            .filter(|(_, ids)| id.is_some() && ids[1] == *id)
            .map(|(kind, _)| format!("{cursor}:{}", kind_number(kind)))
            .collect();
        let forwarded = peer
            .assert_forwarded("networkRawEvents", &filter, &expected)
            .await;
        assert_session_conditions(&forwarded, id.as_deref());

        let filter =
            "detections: [], detectionsMode: EXCLUDE, direction: OUTBOUND, internalNetworks: []";
        let forwarded = peer.assert_forwarded(&root(kind), filter, &[]).await;
        for (name, value) in [
            ("communityId", Value::Null),
            ("communityIdSeed", Value::Null),
            ("detections", json!([])),
            ("detectionsMode", json!("EXCLUDE")),
            ("direction", json!("OUTBOUND")),
            ("internalNetworks", json!([])),
        ] {
            assert_eq!(forwarded[name], value, "{kind} {name}");
        }
    }
}

/// Asserts the values `every_query_forwards_the_session_conditions` sends, whose
/// entries and times are forwarded in order.
#[cfg(feature = "cluster")]
fn assert_session_conditions(forwarded: &Value, id: Option<&str>) {
    let id = id.unwrap_or("none");
    for (name, value) in [
        ("communityId", json!(id)),
        ("communityIdSeed", json!(1)),
        (
            "detections",
            json!([
                { "communityId": "0", "inputPort": "", "channelVlan": null, "times": [] },
                {
                    "communityId": id, "inputPort": "0000:3b:00.0", "channelVlan": 100,
                    "times": [date_time(1), date_time(100)],
                },
            ]),
        ),
        ("detectionsMode", json!("INCLUDE")),
        ("direction", json!("INTERNAL")),
        (
            "internalNetworks",
            json!([
                { "start": "0.0.0.0", "end": "255.255.255.255" },
                { "start": "::", "end": "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" },
            ]),
        ),
    ] {
        assert_eq!(forwarded[name], value, "{name}");
    }
}
