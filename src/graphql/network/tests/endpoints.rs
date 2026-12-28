//! Address and port conditions on either endpoint, shared by local and peer queries.

#[cfg(feature = "cluster")]
use super::filter::Peer;
use super::filter::{assert_pages, cursor, root};
use super::*;
use crate::storage::Database;

const SENSOR: &str = "src 1";
const RECORDS: [(&str, u16, &str, u16); 8] = [
    ("192.0.2.1", 80, "198.51.100.1", 443),
    ("198.51.100.1", 443, "192.0.2.1", 80),
    ("192.0.2.1", 443, "192.0.2.1", 443),
    ("198.51.100.1", 80, "198.51.100.1", 80),
    ("255.255.255.255", 0, "198.51.100.1", 65535),
    ("::", 80, "2001:db8::1", 443),
    (
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        443,
        "2001:db8::1",
        80,
    ),
    ("198.51.100.1", 22, "198.51.100.2", 22),
];

fn store(db: &Database, sensor: &str) {
    for (index, (orig, orig_port, resp, resp_port)) in RECORDS.iter().enumerate() {
        let mut conn = create_conn_body(
            Some(orig.parse().unwrap()),
            Some(*orig_port),
            Some(resp.parse().unwrap()),
            Some(*resp_port),
        );
        conn.proto = if [0, 3, 5, 7].contains(&index) { 6 } else { 17 };
        conn.origin.input_port = if [1, 2, 3, 6].contains(&index) {
            "eth0".to_string()
        } else {
            String::new()
        };
        let dns = Dns {
            orig_addr: conn.orig_addr,
            resp_addr: conn.resp_addr,
            orig_port: conn.orig_port,
            resp_port: conn.resp_port,
            proto: conn.proto,
            origin: conn.origin.clone(),
            ..dns_body()
        };
        let key = super::ndp::key(sensor, super::filter::time(index));
        db.conn_store()
            .unwrap()
            .append(&key, &bincode::serialize(&conn).unwrap())
            .unwrap();
        db.dns_store()
            .unwrap()
            .append(&key, &bincode::serialize(&dns).unwrap())
            .unwrap();
    }
}

const CASES: &[(&str, &[usize])] = &[
    ("hosts: null, ports: null", &[0, 1, 2, 3, 4, 5, 6, 7]),
    ("hosts: []", &[]),
    ("ports: []", &[]),
    ("ports: [{start: 443, end: 443}]", &[]),
    ("ports: [{start: 444, end: 443}]", &[]),
    (r#"hosts: [{start: "192.0.2.1", end: "192.0.2.1"}]"#, &[]),
    ("hosts: [{}], ports: [{}]", &[0, 1, 2, 3, 4, 5, 6, 7]),
    (
        r#"hosts: [{start: "192.0.2.1", end: "192.0.2.2"}]"#,
        &[0, 1, 2],
    ),
    ("ports: [{start: 443, end: 444}]", &[0, 1, 2, 5, 6]),
    ("ports: [{start: 80, end: 81}]", &[0, 1, 3, 5, 6]),
    ("ports: [{end: 1}, {start: 65535}]", &[4]),
    (
        r#"hosts: [{start: "192.0.2.1", end: "192.0.2.2"}], ports: [{start: 443, end: 444}], protos: [6, 17], channels: [{inputPort: ""}, {inputPort: "eth0"}]"#,
        &[0, 1, 2],
    ),
    // Each condition admits records that the other excludes.
    (
        r#"hosts: [{start: "192.0.2.1", end: "192.0.2.2"}], protos: [6]"#,
        &[0],
    ),
    ("ports: [{start: 443, end: 444}], protos: [6]", &[0, 5]),
    (
        r#"ports: [{start: 443, end: 444}], channels: [{inputPort: "eth0"}]"#,
        &[1, 2, 6],
    ),
    (
        "ports: [{start: 80, end: 81}, {start: 80, end: 444}]",
        &[0, 1, 2, 3, 5, 6],
    ),
    (
        r#"hosts: [{start: "192.0.2.1", end: "192.0.2.2"}], ports: [{start: 443, end: 444}]"#,
        &[0, 1, 2],
    ),
    (r#"hosts: [{start: "255.255.255.0", end: "::"}]"#, &[4]),
    (r#"hosts: [{start: "255.255.255.0"}]"#, &[4, 5, 6]),
    (r#"hosts: [{end: "::"}]"#, &[0, 1, 2, 3, 4, 7]),
    (
        r#"hosts: [{start: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ff00"}]"#,
        &[6],
    ),
    (
        r#"hosts: [{start: "192.0.2.1", end: "192.0.2.2"}], origAddr: {start: "192.0.2.1", end: "192.0.2.2"}, respPort: {start: 443, end: 444}"#,
        &[0, 2],
    ),
];

fn expected(sensor: &str, indices: &[usize], merged: bool) -> Vec<String> {
    indices
        .iter()
        .flat_map(|i| {
            let c = cursor(sensor, *i);
            if merged {
                vec![format!("{c}:0"), format!("{c}:1")]
            } else {
                vec![c]
            }
        })
        .collect()
}

#[tokio::test]
async fn either_endpoint_ranges_and_pages() {
    let schema = TestSchema::new();
    store(&schema.db, SENSOR);
    for (filter, indices) in CASES {
        for root in ["connRawEvents", "dnsRawEvents", "networkRawEvents"] {
            assert_pages(
                &schema,
                root,
                SENSOR,
                filter,
                1,
                &expected(SENSOR, indices, root == "networkRawEvents"),
            )
            .await;
        }
    }
    for (filter, indices) in CASES {
        for root in ["connRawEvents", "dnsRawEvents", "networkRawEvents"] {
            for forward in [true, false] {
                let mut want = expected(SENSOR, indices, root == "networkRawEvents");
                if !forward {
                    want.reverse();
                }
                let got = super::scan::follow(&schema, root, filter, 1, 1, forward).await;
                assert_eq!(got, want, "{root} {filter} {forward}");
            }
        }
    }
    for root in ["connRawEvents", "networkRawEvents"] {
        for field in ["start", "end"] {
            let query = format!(
                r#"{{ {root}(filter: {{ sensor: "{SENSOR}", hosts: [{{{field}: "invalid"}}] }}) {{ edges {{ cursor }} }} }}"#
            );
            let response = schema.execute(&query).await;
            let error = response
                .errors
                .first()
                .expect("invalid addresses are refused");
            assert!(
                error.message.to_ascii_lowercase().contains("ip"),
                "{}",
                error.message
            );
        }
    }
}

#[tokio::test]
async fn portless_kinds_never_match_ports() {
    let schema = TestSchema::new();
    filter::store_variants(&schema.db, SENSOR);
    for (kind, _) in super::ndp::KIND_NUMBERS {
        let expected: Vec<_> = if ["IcmpRawEvent", "ArpRawEvent", "NdpRawEvent"].contains(&kind) {
            vec![]
        } else {
            (0..7).map(|i| cursor(SENSOR, i)).collect()
        };
        assert_pages(&schema, &root(kind), SENSOR, "ports: [{}]", 1, &expected).await;
    }
    for kind in ["IcmpRawEvent", "ArpRawEvent", "NdpRawEvent"] {
        for filter in [
            "ports: [{}]",
            "ports: [{start: 0}]",
            "ports: [{end: 65535}]",
            "ports: []",
        ] {
            assert_pages(&schema, &root(kind), SENSOR, filter, 1, &[]).await;
        }
    }
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn endpoint_ranges_forward_to_peer_unchanged() {
    let peer = Peer::new(store).await;
    for (filter, indices) in CASES {
        for root in ["connRawEvents", "dnsRawEvents", "networkRawEvents"] {
            peer.assert_forwarded(
                root,
                filter,
                &expected(Peer::SENSOR, indices, root == "networkRawEvents"),
            )
            .await;
        }
    }
}

#[tokio::test]
async fn portless_hosts_match_destination_addresses() {
    let schema = TestSchema::new();
    let addr = "203.0.113.1".parse().unwrap();
    let timestamp = super::filter::time(0);
    let key = super::ndp::key(SENSOR, timestamp);
    let icmp = Icmp {
        resp_addr: addr,
        ..icmp_body()
    };
    let arp = Arp {
        target_ip: addr,
        ..arp_body(timestamp)
    };
    let ndp = giganto_client::ingest::network::Ndp {
        resp_addr: addr,
        ..super::ndp::ndp_body(timestamp)
    };
    schema
        .db
        .icmp_store()
        .unwrap()
        .append(&key, &bincode::serialize(&icmp).unwrap())
        .unwrap();
    schema
        .db
        .arp_store()
        .unwrap()
        .append(&key, &bincode::serialize(&arp).unwrap())
        .unwrap();
    schema
        .db
        .ndp_store()
        .unwrap()
        .append(&key, &bincode::serialize(&ndp).unwrap())
        .unwrap();
    let hosts = r#"hosts: [{ start: "203.0.113.1", end: "203.0.113.2" }]"#;
    for kind in ["IcmpRawEvent", "ArpRawEvent", "NdpRawEvent"] {
        assert_pages(&schema, &root(kind), SENSOR, hosts, 1, &[cursor(SENSOR, 0)]).await;
    }
    let expected: Vec<_> = [18, 22, 27]
        .map(|kind| format!("{}:{kind}", cursor(SENSOR, 0)))
        .into_iter()
        .collect();
    assert_pages(&schema, "networkRawEvents", SENSOR, hosts, 1, &expected).await;
    for ports in ["ports: [{}]", "ports: []", "ports: [{start: 0}]"] {
        assert_pages(
            &schema,
            "networkRawEvents",
            SENSOR,
            &format!("{hosts}, {ports}"),
            1,
            &[],
        )
        .await;
    }
}
