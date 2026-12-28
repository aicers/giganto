//! The conditions of `NetworkFilter` on the protocol, the capture origin and
//! the frame bytes, over a record of every kind.

use giganto_client::ingest::network::{Dhcpv6, Llmnr, Mdns, Nbns, Ndp, Ssdp, TcpSyn, community_id};
#[cfg(feature = "cluster")]
use serde_json::{Value, json};

use super::{
    ndp::{KIND_NUMBERS, key, ndp_body},
    *,
};
use crate::storage::Database;

pub(super) const SENSOR: &str = "src 1";

/// The values the conditions read from one record of every kind.
struct Variant {
    addr: &'static str,
    input_port: &'static str,
    channel_vlan: Option<u16>,
    vlan: Option<u16>,
    /// The protocol number of the kinds that store one.
    proto: u8,
    /// The frame bytes of the kinds that count them.
    bytes: (u64, u64),
}

const fn variant(
    addr: &'static str,
    (input_port, channel_vlan, vlan): (&'static str, Option<u16>, Option<u16>),
    proto: u8,
    bytes: (u64, u64),
) -> Variant {
    Variant {
        addr,
        input_port,
        channel_vlan,
        vlan,
        proto,
        bytes,
    }
}

/// The stored variants. The one at index `i` is stored for every kind at
/// `FIXED_TIME1_NANOS + i`.
const VARIANTS: [Variant; 7] = [
    variant("10.0.0.1", ("eth0", Some(100), Some(10)), 6, (100, 200)),
    variant("10.0.0.2", ("eth0", None, Some(100)), 17, (0, 0)),
    variant("10.0.0.1", ("eth1", Some(100), None), 58, (u64::MAX, 1)),
    variant("10.0.0.2", ("", None, None), 1, (50, 251)),
    variant("10.0.0.1", ("eth0", Some(10), Some(100)), 6, (300, 0)),
    variant(
        "10.0.0.2",
        ("", Some(100), Some(10)),
        255,
        (u64::MAX, u64::MAX),
    ),
    variant("10.0.0.1", ("eth0", Some(0), Some(0)), 0, (200, 99)),
];

/// The kinds without frame byte counts, with their fixed protocol number.
const FIXED_PROTOS: [(&str, Option<u8>); 8] = [
    ("ArpRawEvent", None),
    ("TcpSynRawEvent", Some(6)),
    ("Dhcpv6RawEvent", Some(17)),
    ("MdnsRawEvent", Some(17)),
    ("LlmnrRawEvent", Some(17)),
    ("NbnsRawEvent", Some(17)),
    ("SsdpRawEvent", Some(17)),
    ("NdpRawEvent", Some(58)),
];

/// The variants a filter returns.
pub(super) struct Case {
    pub(super) filter: &'static str,
    /// Those of the kinds that store a protocol number and frame byte counts.
    counted: &'static [usize],
    /// Those of the kinds in `FIXED_PROTOS`.
    fixed: Fixed,
}

enum Fixed {
    /// The same variants as those of the other kinds.
    Same,
    None,
    /// The given variants of the kinds with one of the given protocol numbers.
    Protos(&'static [u8], &'static [usize]),
}

pub(super) const ALL: &[usize] = &[0, 1, 2, 3, 4, 5, 6];

const CASES: &[Case] = &[
    // No condition, spelled in both ways.
    same("", ALL),
    same(
        "protos: null, vlans: null, channels: null, origL2Bytes: null, respL2Bytes: null, totalL2Bytes: null",
        ALL,
    ),
    same("hosts: null, ports: null", ALL),
    same("hosts: []", &[]),
    same("ports: []", &[]),
    same("hosts: [{}]", ALL),
    same(r#"hosts: [{ start: "10.0.0.1", end: "10.0.0.2" }]"#, &[0, 2, 4, 6]),
    same(r#"hosts: [{ end: "10.0.0.2" }]"#, &[0, 2, 4, 6]),
    same(r#"hosts: [{ start: "10.0.0.1", end: "10.0.0.2" }, { start: "10.0.0.1", end: "10.0.0.3" }]"#, ALL),
    same(r#"hosts: [{ start: "10.0.0.1" }], protos: [], channels: []"#, &[]),
    // Protocol numbers.
    same("protos: []", &[]),
    protos("protos: [6]", &[0, 4], &[6]),
    protos("protos: [17]", &[1], &[17]),
    protos("protos: [58]", &[2], &[58]),
    protos("protos: [1]", &[3], &[]),
    protos("protos: [0, 255]", &[5, 6], &[]),
    protos("protos: [58, 6, 17]", &[0, 1, 2, 4], &[6, 17, 58]),
    // VLANs.
    same("vlans: []", &[]),
    same("vlans: [10]", &[0, 5]),
    same("vlans: [100]", &[1, 4]),
    same("vlans: [0]", &[6]),
    same("vlans: [100, 0]", &[1, 4, 6]),
    same("vlans: [65535]", &[]),
    // Channels.
    same("channels: []", &[]),
    same(
        r#"channels: [{ inputPort: "eth0", channelVlan: 100 }]"#,
        &[0],
    ),
    same(
        r#"channels: [{ inputPort: "eth1", channelVlan: 100 }]"#,
        &[2],
    ),
    same(
        r#"channels: [{ inputPort: "eth0", channelVlan: 10 }]"#,
        &[4],
    ),
    same(r#"channels: [{ inputPort: "eth0", channelVlan: 0 }]"#, &[6]),
    same(r#"channels: [{ inputPort: "eth0" }]"#, &[1]),
    same(
        r#"channels: [{ inputPort: "eth0", channelVlan: null }]"#,
        &[1],
    ),
    same(r#"channels: [{ inputPort: "" }]"#, &[3]),
    same(r#"channels: [{ inputPort: "", channelVlan: 100 }]"#, &[5]),
    same(r#"channels: [{ inputPort: "eth1" }]"#, &[]),
    same(
        r#"channels: [{ inputPort: "eth0" }, { inputPort: "eth1", channelVlan: 100 }]"#,
        &[1, 2],
    ),
    // Frame bytes: both bounds, one open bound, and both open.
    bytes(r#"origL2Bytes: { min: "100", max: "200" }"#, &[0, 6]),
    bytes(r#"origL2Bytes: { min: "101", max: "199" }"#, &[]),
    bytes(r#"origL2Bytes: { min: "200" }"#, &[2, 4, 5, 6]),
    bytes(r#"origL2Bytes: { max: "50", min: null }"#, &[1, 3]),
    bytes(r#"origL2Bytes: { min: "18446744073709551615" }"#, &[2, 5]),
    bytes("origL2Bytes: {}", ALL),
    bytes(r#"respL2Bytes: { min: "200", max: "251" }"#, &[0, 3]),
    bytes(r#"respL2Bytes: { max: "0" }"#, &[1, 4]),
    bytes(r#"respL2Bytes: { min: "1", max: "1" }"#, &[2]),
    bytes("respL2Bytes: {}", ALL),
    bytes(r#"totalL2Bytes: { min: "300", max: "300" }"#, &[0, 4]),
    bytes(r#"totalL2Bytes: { min: "299", max: "301" }"#, &[0, 3, 4, 6]),
    // Sums above the maximum `u64` are neither small nor within any `max`.
    bytes(r#"totalL2Bytes: { max: "300" }"#, &[0, 1, 4, 6]),
    bytes(
        r#"totalL2Bytes: { max: "18446744073709551615" }"#,
        &[0, 1, 3, 4, 6],
    ),
    bytes(r#"totalL2Bytes: { min: "18446744073709551615" }"#, &[2, 5]),
    bytes(r#"totalL2Bytes: { min: "1" }"#, &[0, 2, 3, 4, 5, 6]),
    bytes("totalL2Bytes: {}", ALL),
    // Combinations.
    same(
        r#"vlans: [100], channels: [{ inputPort: "eth0", channelVlan: 10 }]"#,
        &[4],
    ),
    same(
        r#"vlans: [10], origAddr: { start: "10.0.0.1", end: "10.0.0.2" }"#,
        &[0],
    ),
    protos("protos: [6, 17], vlans: [100]", &[1, 4], &[]).with_fixed(&[6, 17], &[1, 4]),
    protos("protos: [6, 17], vlans: []", &[], &[]),
    bytes(r#"vlans: [10], totalL2Bytes: { max: "300" }"#, &[0]),
    bytes(
        r#"protos: [6], origL2Bytes: { min: "100" }, respL2Bytes: { max: "0" }, origAddr: { start: "10.0.0.1", end: "10.0.0.2" }"#,
        &[4],
    ),
    // Settings of a condition that is not given.
    same(
        "communityId: null, communityIdSeed: 7, detections: null, detectionsMode: EXCLUDE, direction: null, internalNetworks: []",
        ALL,
    ),
    // Community ID and detections.
    same(r#"communityId: "1:none""#, &[]),
    same("detections: []", &[]),
    same("detections: [], detectionsMode: null", &[]),
    same("detections: [], detectionsMode: EXCLUDE", ALL),
    // Directions. The originators are 10.0.0.1 and 10.0.0.2, and every
    // responder is above them.
    same(
        r#"direction: OUTBOUND, internalNetworks: [{ start: "10.0.0.1", end: "10.0.0.1" }]"#,
        &[0, 2, 4, 6],
    ),
    same(
        r#"direction: INBOUND, internalNetworks: [{ start: "10.0.0.3", end: "255.255.255.255" }, { start: "::", end: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" }]"#,
        ALL,
    ),
    same(
        r#"direction: INTERNAL, internalNetworks: [{ start: "::", end: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" }, { start: "10.0.0.2", end: "255.255.255.255" }]"#,
        &[1, 3, 5],
    ),
    same("direction: OUTBOUND, internalNetworks: []", &[]),
    same("direction: INBOUND, internalNetworks: []", &[]),
    same("direction: INTERNAL, internalNetworks: []", &[]),
    same(
        r#"direction: OUTBOUND, internalNetworks: [{ start: "10.0.0.1", end: "10.0.0.1" }], channels: [{ inputPort: "eth0", channelVlan: 10 }, { inputPort: "" }], detections: [], detectionsMode: EXCLUDE"#,
        &[4],
    ),
    protos(
        r#"direction: OUTBOUND, internalNetworks: [{ start: "10.0.0.1", end: "10.0.0.1" }], protos: [6], origAddr: { start: "10.0.0.1" }"#,
        &[0, 4],
        &[],
    )
    .with_fixed(&[6], &[0, 2, 4, 6]),
];

pub(super) const fn same(filter: &'static str, variants: &'static [usize]) -> Case {
    Case {
        filter,
        counted: variants,
        fixed: Fixed::Same,
    }
}

pub(super) const fn bytes(filter: &'static str, counted: &'static [usize]) -> Case {
    Case {
        filter,
        counted,
        fixed: Fixed::None,
    }
}

pub(super) const fn protos(
    filter: &'static str,
    counted: &'static [usize],
    fixed: &'static [u8],
) -> Case {
    Case {
        filter,
        counted,
        fixed: Fixed::Protos(fixed, ALL),
    }
}

impl Case {
    const fn with_fixed(self, protos: &'static [u8], variants: &'static [usize]) -> Self {
        Self {
            filter: self.filter,
            counted: self.counted,
            fixed: Fixed::Protos(protos, variants),
        }
    }

    /// Returns the variants of `kind` that the filter returns.
    fn variants(&self, kind: &str) -> &'static [usize] {
        let Some((_, proto)) = FIXED_PROTOS.iter().find(|(fixed, _)| *fixed == kind) else {
            return self.counted;
        };
        match self.fixed {
            Fixed::Same => self.counted,
            Fixed::Protos(protos, variants)
                if proto.is_some_and(|proto| protos.contains(&proto)) =>
            {
                variants
            }
            Fixed::None | Fixed::Protos(..) => &[],
        }
    }

    /// Returns the cursors `kind`'s own query returns for the filter.
    pub(super) fn cursors(&self, sensor: &str, kind: &str) -> Vec<String> {
        self.variants(kind)
            .iter()
            .map(|index| cursor(sensor, *index))
            .collect()
    }

    /// Returns the cursors `networkRawEvents` returns for the filter.
    pub(super) fn union_cursors(&self, sensor: &str) -> Vec<String> {
        ALL.iter()
            .flat_map(|index| {
                KIND_NUMBERS
                    .iter()
                    .filter(|(kind, _)| self.variants(kind).contains(index))
                    .map(|(_, number)| format!("{}:{number}", cursor(sensor, *index)))
            })
            .collect()
    }
}

pub(super) fn time(index: usize) -> i64 {
    FIXED_TIME1_NANOS + i64::try_from(index).unwrap()
}

pub(super) fn cursor(sensor: &str, index: usize) -> String {
    base64_engine.encode(key(sensor, time(index)))
}

/// Returns the query of a kind, `connRawEvents` for `ConnRawEvent`.
pub(super) fn root(kind: &str) -> String {
    let (first, rest) = kind.split_at(1);
    format!("{}{rest}s", first.to_lowercase())
}

/// Stores every variant of every kind.
pub(super) fn store_variants(db: &Database, sensor: &str) {
    for (index, variant) in VARIANTS.iter().enumerate() {
        let key = key(sensor, time(index));
        let addr: IpAddr = variant.addr.parse().unwrap();
        let origin = CaptureOrigin {
            input_port: variant.input_port.to_string(),
            channel_vlan: variant.channel_vlan,
            vlan: variant.vlan,
        };
        let start = FIXED_TIME1_NANOS;
        macro_rules! store {
            ($($store:ident $record:ident: $body:expr;)+) => {$(
                let record = $record { orig_addr: addr, origin: origin.clone(), ..$body };
                db.$store().unwrap().append(&key, &bincode::serialize(&record).unwrap()).unwrap();
            )+};
        }
        macro_rules! store_counted {
            ($($store:ident $record:ident: $body:expr;)+) => {store!($(
                $store $record: $record {
                    proto: variant.proto,
                    orig_l2_bytes: variant.bytes.0,
                    resp_l2_bytes: variant.bytes.1,
                    ..$body
                };
            )+)};
        }
        store_counted!(
            conn_store Conn: create_conn_body(None, None, None, None);
            dns_store Dns: dns_body();
            malformed_dns_store MalformedDns: malformed_dns_body();
            http_store Http: http_body();
            rdp_store Rdp: rdp_body();
            smtp_store Smtp: smtp_body();
            ntlm_store Ntlm: ntlm_body();
            kerberos_store Kerberos: kerberos_body();
            ssh_store Ssh: ssh_body();
            dce_rpc_store DceRpc: dce_rpc_body();
            ftp_store Ftp: ftp_body();
            mqtt_store Mqtt: mqtt_body();
            ldap_store Ldap: ldap_body();
            tls_store Tls: tls_body();
            smb_store Smb: smb_body();
            nfs_store Nfs: nfs_body();
            bootp_store Bootp: bootp_body();
            dhcp_store Dhcp: dhcp_body();
            radius_store Radius: radius_body();
            icmp_store Icmp: icmp_body();
        );
        store!(
            tcp_syn_store TcpSyn: tcp_syn_body(start);
            dhcpv6_store Dhcpv6: dhcpv6_body(start);
            mdns_store Mdns: mdns_body(start);
            llmnr_store Llmnr: llmnr_body(start);
            nbns_store Nbns: nbns_body(start);
            ssdp_store Ssdp: ssdp_body(start);
            ndp_store Ndp: ndp_body(start);
        );
        let arp = Arp {
            sender_ip: addr,
            origin,
            ..arp_body(start)
        };
        db.arp_store()
            .unwrap()
            .append(&key, &bincode::serialize(&arp).unwrap())
            .unwrap();
    }
}

pub(super) fn page_query(root: &str, sensor: &str, filter: &str, arguments: &str) -> String {
    format!(
        r#"{{ {root}(filter: {{ sensor: "{sensor}", {filter} }}, {arguments}) {{ pageInfo {{ hasNextPage hasPreviousPage }} edges {{ cursor }} }} }}"#
    )
}

/// Returns the cursors of one page and its `hasNextPage` and
/// `hasPreviousPage`.
pub(super) async fn page(
    schema: &TestSchema,
    root: &str,
    sensor: &str,
    filter: &str,
    arguments: &str,
) -> (Vec<String>, bool, bool) {
    let data = arp_query(schema, &page_query(root, sensor, filter, arguments)).await;
    let connection = &data[root];
    let cursors = connection["edges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|edge| edge["cursor"].as_str().unwrap().to_string())
        .collect();
    let info = |name: &str| connection["pageInfo"][name].as_bool().unwrap();
    (cursors, info("hasNextPage"), info("hasPreviousPage"))
}

/// Asserts that pages of `size` records return exactly `expected` in both
/// directions, and that only the last page says that there is no other.
pub(super) async fn assert_pages(
    schema: &TestSchema,
    root: &str,
    sensor: &str,
    filter: &str,
    size: usize,
    expected: &[String],
) {
    for forward in [true, false] {
        let (count, position) = if forward {
            ("first", "after")
        } else {
            ("last", "before")
        };
        let mut arguments = format!("{count}: {size}");
        let mut returned = Vec::new();
        loop {
            let (mut cursors, next, previous) =
                page(schema, root, sensor, filter, &arguments).await;
            if !forward {
                cursors.reverse();
            }
            returned.append(&mut cursors);
            let context = format!("{root} {filter} {arguments}");
            let (more, opposite) = if forward {
                (next, previous)
            } else {
                (previous, next)
            };
            assert_eq!(more, returned.len() < expected.len(), "{context}");
            assert!(!opposite, "{context}");
            if !more {
                break;
            }
            let last = returned.last().expect("a page before another has records");
            arguments = format!(r#"{count}: {size}, {position}: "{last}""#);
        }
        if !forward {
            returned.reverse();
        }
        assert_eq!(returned, expected, "{root} {filter}");
    }
}

/// Every condition returns exactly the matching records of each kind, and
/// `networkRawEvents` returns those of all kinds together.
#[tokio::test]
async fn conditions_return_the_matching_records_of_every_kind() {
    let schema = TestSchema::new();
    store_variants(&schema.db, SENSOR);
    for case in CASES {
        let mut returned = Vec::new();
        for (kind, number) in KIND_NUMBERS {
            let (cursors, next, previous) =
                page(&schema, &root(kind), SENSOR, case.filter, "first: 100").await;
            assert_eq!(
                cursors,
                case.cursors(SENSOR, kind),
                "{kind} {}",
                case.filter
            );
            assert!(!next && !previous, "{kind} {}", case.filter);
            returned.extend(
                cursors
                    .into_iter()
                    .map(|cursor| format!("{cursor}:{number}")),
            );
        }
        let mut expected = case.union_cursors(SENSOR);
        assert_pages(
            &schema,
            "networkRawEvents",
            SENSOR,
            case.filter,
            100,
            &expected,
        )
        .await;
        returned.sort_unstable();
        expected.sort_unstable();
        assert_eq!(returned, expected, "{}", case.filter);
    }
}

/// A port range combined with a new condition returns only what meets both.
#[tokio::test]
async fn conditions_combine_with_port_ranges() {
    let schema = TestSchema::new();
    let store = schema.db.conn_store().unwrap();
    for (index, (port, vlan)) in [(80, 10), (80, 20), (443, 10), (81, 10)]
        .into_iter()
        .enumerate()
    {
        let mut conn = create_conn_body(None, None, None, Some(port));
        conn.origin.vlan = Some(vlan);
        store
            .append(
                &key(SENSOR, time(index)),
                &bincode::serialize(&conn).unwrap(),
            )
            .unwrap();
    }
    let filter = "vlans: [10], respPort: { start: 80, end: 82 }";
    let expected = [0, 3].map(|index| cursor(SENSOR, index));
    assert_pages(&schema, "connRawEvents", SENSOR, filter, 1, &expected).await;
    let expected = expected.map(|cursor| format!("{cursor}:0"));
    assert_pages(&schema, "networkRawEvents", SENSOR, filter, 1, &expected).await;
}

/// Asserts that `condition` together with an address range, and with a port
/// range, returns only the records that meet both. `set` makes a record meet the
/// condition or miss it.
///
/// A record that meets the condition alone and one that meets the range alone
/// lie before the first match and after the last one, so that a page fails that
/// counts either of them as a further one.
async fn assert_combines_with_ranges(condition: &str, set: impl Fn(&mut Conn, bool)) {
    const RECORDS: [(bool, bool); 9] = [
        (true, false),
        (false, true),
        (true, true),
        (false, false),
        (true, false),
        (false, true),
        (true, true),
        (false, true),
        (true, false),
    ];

    let schema = TestSchema::new();
    let store = schema.db.conn_store().unwrap();
    for (index, (meets_condition, in_range)) in RECORDS.into_iter().enumerate() {
        let (addr, port) = if in_range {
            ("10.0.0.1", 80)
        } else {
            ("10.0.0.2", 443)
        };
        let mut conn = create_conn_body(Some(addr.parse().unwrap()), None, None, Some(port));
        set(&mut conn, meets_condition);
        let value = bincode::serialize(&conn).unwrap();
        store.append(&key(SENSOR, time(index)), &value).unwrap();
    }
    let expected = [2, 6].map(|index| cursor(SENSOR, index));
    let union_expected = expected.clone().map(|cursor| format!("{cursor}:0"));
    for range in [
        r#"origAddr: { start: "10.0.0.1", end: "10.0.0.2" }"#,
        "respPort: { start: 80, end: 81 }",
    ] {
        let filter = format!("{condition}, {range}");
        for size in [1, 2, 100] {
            for (root, expected) in [
                ("connRawEvents", &expected),
                ("networkRawEvents", &union_expected),
            ] {
                assert_pages(&schema, root, SENSOR, &filter, size, expected).await;
            }
        }
    }
}

#[tokio::test]
async fn channels_combine_with_address_and_port_ranges() {
    assert_combines_with_ranges(
        r#"channels: [{ inputPort: "eth0", channelVlan: 100 }]"#,
        |conn, meets| {
            conn.origin.input_port = "eth0".to_string();
            conn.origin.channel_vlan = Some(if meets { 100 } else { 10 });
        },
    )
    .await;
}

#[tokio::test]
async fn total_bytes_combine_with_address_and_port_ranges() {
    assert_combines_with_ranges(
        r#"totalL2Bytes: { min: "300", max: "300" }"#,
        |conn, meets| {
            conn.orig_l2_bytes = 100;
            conn.resp_l2_bytes = if meets { 200 } else { 201 };
        },
    )
    .await;
}

/// Makes `conn`, a record of `assert_combines_with_ranges`, one side of a flow
/// between 10.0.0.1:443 and 10.0.0.2:80 when `in_flow`. The record in the range
/// and the one out of it are the two directions of that flow, which have one
/// Community ID.
fn set_flow(conn: &mut Conn, in_flow: bool) {
    let (resp_addr, orig_port) = if conn.resp_port == 80 {
        ("10.0.0.2", 443)
    } else {
        ("10.0.0.1", 80)
    };
    conn.resp_addr = resp_addr.parse().unwrap();
    conn.orig_port = if in_flow { orig_port } else { 1 };
    conn.start_time = time(0);
}

/// Returns the Community ID of the flow of `set_flow`.
fn flow_id() -> String {
    let [first, second] = ["10.0.0.1", "10.0.0.2"].map(|addr| addr.parse().unwrap());
    community_id(first, 443, second, 80, 6, 0)
}

#[tokio::test]
async fn community_id_combines_with_address_and_port_ranges() {
    let condition = format!(r#"communityId: "{}""#, flow_id());
    assert_combines_with_ranges(&condition, set_flow).await;
}

#[tokio::test]
async fn detections_combine_with_address_and_port_ranges() {
    let detections = format!(
        r#"detections: [{{ communityId: "{}", inputPort: "", times: ["{FIXED_TIME1}"] }}]"#,
        flow_id()
    );
    assert_combines_with_ranges(&detections, set_flow).await;
    let condition = format!("{detections}, detectionsMode: EXCLUDE");
    assert_combines_with_ranges(&condition, |conn, meets| set_flow(conn, !meets)).await;
}

#[tokio::test]
async fn direction_combines_with_address_and_port_ranges() {
    assert_combines_with_ranges(
        r#"direction: OUTBOUND, internalNetworks: [{ start: "10.0.0.1", end: "10.0.0.2" }]"#,
        |conn, meets| {
            let resp_addr = if meets { "192.0.2.1" } else { "10.0.0.1" };
            conn.resp_addr = resp_addr.parse().unwrap();
        },
    )
    .await;
}

/// Pages of one record skip the records between matching ones, and the last
/// one is known to be the last although records that miss a condition follow.
#[tokio::test]
async fn pages_return_every_matching_record_once() {
    let schema = TestSchema::new();
    store_variants(&schema.db, SENSOR);
    for case in [
        same(r#"hosts: [{ end: "10.0.0.2" }]"#, &[0, 2, 4, 6]),
        same(
            r#"hosts: [{ end: "10.0.0.2" }], channels: [{ inputPort: "eth0", channelVlan: 10 }]"#,
            &[4],
        ),
        same(
            r#"channels: [{ inputPort: "eth0", channelVlan: 10 }, { inputPort: "eth1", channelVlan: 100 }]"#,
            &[2, 4],
        ),
        // Records after the last match and before the first one meet either
        // the new condition or the address range, never both.
        same(
            r#"vlans: [10], origAddr: { start: "10.0.0.1", end: "10.0.0.2" }"#,
            &[0],
        ),
        same(
            r#"vlans: [100, 10], origAddr: { start: "10.0.0.2", end: "10.0.0.3" }"#,
            &[1, 5],
        ),
        bytes(
            r#"totalL2Bytes: { min: "300" }, vlans: [10, 100]"#,
            &[0, 4, 5],
        ),
    ] {
        for (kind, _) in KIND_NUMBERS {
            let expected = case.cursors(SENSOR, kind);
            assert_pages(&schema, &root(kind), SENSOR, case.filter, 1, &expected).await;
        }
        let expected = case.union_cursors(SENSOR);
        assert_pages(
            &schema,
            "networkRawEvents",
            SENSOR,
            case.filter,
            1,
            &expected,
        )
        .await;
    }
}

/// A record that cannot be read matches no condition, so it is no further
/// page either.
#[tokio::test]
async fn unreadable_records_are_not_a_further_page() {
    let schema = TestSchema::new();
    store_variants(&schema.db, SENSOR);
    let store = schema.db.conn_store().unwrap();
    store
        .append(&key(SENSOR, time(VARIANTS.len())), &[0xff])
        .unwrap();
    let expected = [cursor(SENSOR, 6)];
    assert_pages(&schema, "connRawEvents", SENSOR, "vlans: [0]", 1, &expected).await;
    // Without a new condition it still counts as one, as it always has.
    let (cursors, next, _) = page(&schema, "connRawEvents", SENSOR, "", "first: 7").await;
    assert_eq!((cursors.len(), next), (7, true));
}

/// Without a new condition, page information of a kind's own query still
/// counts a record outside the address range as a further page.
#[tokio::test]
async fn queries_without_new_conditions_keep_their_page_information() {
    let schema = TestSchema::new();
    store_variants(&schema.db, SENSOR);
    let address = r#"origAddr: { start: "10.0.0.2", end: "10.0.0.3" }"#;
    for filter in [
        address.to_string(),
        format!("{address}, protos: null, vlans: null, channels: null, totalL2Bytes: null"),
        format!("{address}, communityId: null, detections: null, direction: null"),
        // These say how other conditions apply, and are none themselves.
        format!("{address}, communityIdSeed: 1, detectionsMode: EXCLUDE, internalNetworks: []"),
    ] {
        let expected = [1, 3, 5].map(|index| cursor(SENSOR, index)).to_vec();
        let returned = page(&schema, "connRawEvents", SENSOR, &filter, "first: 3").await;
        assert_eq!(returned, (expected.clone(), true, false), "{filter}");
        let returned = page(&schema, "connRawEvents", SENSOR, &filter, "last: 3").await;
        assert_eq!(returned, (expected, false, true), "{filter}");
    }
}

#[tokio::test]
async fn values_out_of_range_are_rejected() {
    let schema = TestSchema::new();
    for filter in [
        "protos: [256]",
        "protos: [-1]",
        "protos: [null]",
        "vlans: [65536]",
        "vlans: [-1]",
        "channels: [{ channelVlan: 1 }]",
        r#"channels: [{ inputPort: "", channelVlan: 65536 }]"#,
        r#"totalL2Bytes: { min: "18446744073709551616" }"#,
        r#"origL2Bytes: { max: "-1" }"#,
        "respL2Bytes: { max: 1 }",
    ] {
        for root in ["connRawEvents", "networkRawEvents"] {
            let query = page_query(root, SENSOR, filter, "first: 1");
            let response = schema.execute(&query).await;
            assert!(!response.errors.is_empty(), "{root} {filter}");
        }
    }
}

#[test]
fn conditions_have_the_documented_types() {
    let sdl = TestSchema::new().schema.sdl();
    for (input, fields) in [
        (
            "NetworkFilter",
            &[
                "protos: [Int!]",
                "vlans: [Int!]",
                "channels: [CaptureChannel!]",
                "origL2Bytes: ByteRange",
                "respL2Bytes: ByteRange",
                "totalL2Bytes: ByteRange",
                "communityId: String",
                "communityIdSeed: Int",
                "detections: [Detection!]",
                "detectionsMode: DetectionsMode",
                "direction: TrafficDirection",
                "internalNetworks: [InternalNetwork!]",
            ][..],
        ),
        (
            "CaptureChannel",
            &["inputPort: String!", "channelVlan: Int"][..],
        ),
        (
            "Detection",
            &[
                "communityId: String!",
                "inputPort: String!",
                "channelVlan: Int",
                "times: [DateTime!]!",
            ][..],
        ),
        ("InternalNetwork", &["start: String!", "end: String!"][..]),
        (
            "ByteRange",
            &["min: StringNumberU64", "max: StringNumberU64"][..],
        ),
    ] {
        let start = sdl.find(&format!("input {input} {{")).expect(input);
        let body = &sdl[start..];
        let body = &body[..body.find("\n}").unwrap()];
        for field in fields {
            assert!(
                body.lines().any(|line| line.trim() == *field),
                "{input}.{field}"
            );
        }
    }
}

/// A peer that answers forwarded queries from its own store.
#[cfg(feature = "cluster")]
pub(in crate::graphql) struct Peer {
    pub(in crate::graphql) local: TestSchema,
    /// The node that forwards to `local`.
    pub(in crate::graphql) relay: TestSchema,
    _server: mockito::ServerGuard,
    /// The filter of the last forwarded query.
    forwarded: std::sync::Arc<std::sync::Mutex<Value>>,
}

#[cfg(feature = "cluster")]
impl Peer {
    pub(in crate::graphql) const SENSOR: &str = "src 2";

    /// Creates a peer whose store `store` fills for the given sensor, which is
    /// `Self::SENSOR`.
    pub(in crate::graphql) async fn new(store: impl FnOnce(&Database, &str)) -> Self {
        let local = TestSchema::new_with_ingest_sensors(&[Self::SENSOR]);
        store(&local.db, Self::SENSOR);
        let forwarded = std::sync::Arc::new(std::sync::Mutex::new(Value::Null));
        let mut server = mockito::Server::new_async().await;
        let relay = TestSchema::new_with_graphql_peer(server.socket_address().port());
        let (schema, last) = (local.schema.clone(), forwarded.clone());
        server
            .mock("POST", "/graphql")
            .with_status(200)
            .with_body_from_request(move |request| {
                let body: Value = serde_json::from_slice(request.body().unwrap()).unwrap();
                *last.lock().unwrap() = body["variables"]["filter"].clone();
                let request: async_graphql::Request = serde_json::from_value(body).unwrap();
                let schema = schema.clone();
                // The callback is synchronous and runs inside a runtime, so the
                // query needs a runtime of its own on another thread.
                std::thread::spawn(move || {
                    let response = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap()
                        .block_on(schema.execute(request));
                    serde_json::to_vec(&response).unwrap()
                })
                .join()
                .unwrap()
            })
            .create_async()
            .await;
        Self {
            local,
            relay,
            _server: server,
            forwarded,
        }
    }

    /// Asserts that `root` returns `expected`, both when the peer is asked
    /// itself and when it answers a forwarded query, and returns the filter
    /// that was forwarded.
    pub(super) async fn assert_forwarded(
        &self,
        root: &str,
        filter: &str,
        expected: &[String],
    ) -> Value {
        let expected = &expected[..expected.len().min(100)];
        let answered = page(&self.local, root, Self::SENSOR, filter, "first: 100").await;
        assert_eq!(answered.0, expected, "{root} {filter}");
        *self.forwarded.lock().unwrap() = Value::Null;
        let relayed = page(&self.relay, root, Self::SENSOR, filter, "first: 100").await;
        assert_eq!(relayed, answered, "{root} {filter}");
        let forwarded = self.forwarded.lock().unwrap().clone();
        assert_eq!(forwarded["sensor"], Self::SENSOR, "{root} {filter}");
        forwarded
    }
}

/// A peer that answers a forwarded query applies the same conditions, `null`
/// and empty lists included.
#[cfg(feature = "cluster")]
#[tokio::test]
async fn forwarded_conditions_match_the_same_records() {
    let peer = Peer::new(store_variants).await;
    for case in CASES {
        for kind in ["ConnRawEvent", "NdpRawEvent"] {
            let expected = case.cursors(Peer::SENSOR, kind);
            peer.assert_forwarded(&root(kind), case.filter, &expected)
                .await;
        }
        let expected = case.union_cursors(Peer::SENSOR);
        peer.assert_forwarded("networkRawEvents", case.filter, &expected)
            .await;
    }
}

/// Every query forwards every condition with its exact value.
#[cfg(feature = "cluster")]
#[tokio::test]
async fn every_query_forwards_every_condition() {
    const MAX: &str = "18446744073709551615";

    let peer = Peer::new(store_variants).await;
    let filter = r#"
        protos: [0, 6, 17, 58, 255], vlans: [0, 10, 65535],
        channels: [{ inputPort: "eth0", channelVlan: 100 }, { inputPort: "eth0" }, { inputPort: "", channelVlan: 100 }],
        origL2Bytes: { min: "0", max: "18446744073709551615" }, respL2Bytes: { min: "200" },
        totalL2Bytes: { min: "300", max: "18446744073709551615" }"#;
    let all = bytes(filter, &[0]);
    let empty = same("protos: [], vlans: [], channels: []", &[]);
    let null = same("protos: null, vlans: null, channels: null", ALL);
    let kinds = KIND_NUMBERS.map(|(kind, _)| Some(kind));
    for kind in kinds.into_iter().chain([None]) {
        let root = kind.map_or("networkRawEvents".to_string(), root);
        let expected = |case: &Case| {
            kind.map_or_else(
                || case.union_cursors(Peer::SENSOR),
                |kind| case.cursors(Peer::SENSOR, kind),
            )
        };
        let forwarded = peer.assert_forwarded(&root, filter, &expected(&all)).await;
        for (name, value) in [
            ("protos", json!([0, 6, 17, 58, 255])),
            ("vlans", json!([0, 10, 65535])),
            (
                "channels",
                json!([
                    {"inputPort": "eth0", "channelVlan": 100},
                    {"inputPort": "eth0", "channelVlan": null},
                    {"inputPort": "", "channelVlan": 100},
                ]),
            ),
            ("origL2Bytes", json!({"min": "0", "max": MAX})),
            ("respL2Bytes", json!({"min": "200", "max": null})),
            ("totalL2Bytes", json!({"min": "300", "max": MAX})),
        ] {
            assert_eq!(forwarded[name], value, "{root} {name}");
        }
        for (case, value) in [(&empty, json!([])), (&null, Value::Null)] {
            let forwarded = peer
                .assert_forwarded(&root, case.filter, &expected(case))
                .await;
            for name in ["protos", "vlans", "channels"] {
                assert_eq!(forwarded[name], value, "{root} {name}");
            }
        }
    }
}

#[tokio::test]
async fn hosts_combine_with_address_and_port_ranges() {
    assert_combines_with_ranges(
        r#"hosts: [{start: "203.0.113.1", end: "203.0.113.2"}]"#,
        |conn, meets| {
            conn.resp_addr = if meets { "203.0.113.1" } else { "203.0.113.2" }
                .parse()
                .unwrap();
        },
    )
    .await;
}

#[tokio::test]
async fn ports_combine_with_address_and_port_ranges() {
    assert_combines_with_ranges("ports: [{start: 1234, end: 1235}]", |conn, meets| {
        conn.orig_port = if meets { 1234 } else { 1235 };
    })
    .await;
}
