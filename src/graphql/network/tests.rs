use std::collections::{HashMap, HashSet};
use std::mem;
use std::net::IpAddr;
#[cfg(feature = "cluster")]
use std::net::SocketAddr;

use base64::{Engine, engine::general_purpose::STANDARD as base64_engine};
use giganto_client::ingest::network::{
    Arp, Bootp, CaptureOrigin, Conn, DceRpc, DceRpcContext, Dhcp, Dns, Ftp, FtpCommand, FtpLogin,
    Http, Icmp, Kerberos, Ldap, MalformedDns, Mqtt, Nfs, Ntlm, Radius, Rdp, Smb, Smtp, Ssh, Tls,
};

use crate::graphql::{
    IpRange, NetworkFilter, PortRange, RawEventFilter, SearchFilter, StringNumberUsize,
    tests::TestSchema,
};
use crate::storage::RawEventStore;

mod capture_origins;
mod endpoints;
pub(in crate::graphql) mod filter;
pub(crate) mod ndp;
mod network_session;
pub(crate) mod record_format;
mod scan;
mod session;

const FIXED_TIME1: &str = "2026-01-01T00:00:00Z";
const FIXED_TIME2: &str = "2026-01-01T00:00:01Z";
const FIXED_TIME1_NANOS: i64 = 1_767_225_600_000_000_000;
const FIXED_TIME2_NANOS: i64 = 1_767_225_601_000_000_000;
const SEARCH_TIME_1_NANOS: i64 = 1_577_836_801_000_000_000;
const SEARCH_TIME_2_NANOS: i64 = 1_577_836_861_000_000_000;
const SEARCH_TIME_3_NANOS: i64 = 1_577_840_461_000_000_000;
const SEARCH_TIME_4_NANOS: i64 = 1_577_923_201_000_000_000;
const NETWORK_UNION_DNS_TIME_NANOS: i64 = 1_609_459_261_000_000_000;
const NETWORK_UNION_HTTP_TIME_NANOS: i64 = 1_590_969_661_000_000_000;
const NETWORK_UNION_RDP_TIME_NANOS: i64 = 1_578_182_461_000_000_000;
const NETWORK_UNION_NTLM_TIME_NANOS: i64 = 1_641_340_861_000_000_000;
const NETWORK_UNION_KERBEROS_TIME_NANOS: i64 = 1_672_876_861_000_000_000;
const NETWORK_UNION_DCE_RPC_TIME_NANOS: i64 = 1_578_204_300_000_000_000;
const NETWORK_UNION_FTP_TIME_NANOS: i64 = 1_672_920_720_000_000_000;
const NETWORK_UNION_LDAP_TIME_NANOS: i64 = 1_673_007_120_000_000_000;
const NETWORK_UNION_TLS_TIME_NANOS: i64 = 1_673_003_460_000_000_000;
const NETWORK_UNION_SMB_TIME_NANOS: i64 = 1_673_007_130_000_000_000;
const NETWORK_UNION_NFS_TIME_NANOS: i64 = 1_673_007_180_000_000_000;
const NETWORK_UNION_SMTP_TIME_NANOS: i64 = 1_577_836_805_000_000_000;
const NETWORK_UNION_BOOTP_TIME_NANOS: i64 = 1_577_836_799_000_000_000;
const NETWORK_UNION_DHCP_TIME_NANOS: i64 = 1_673_007_190_000_000_000;
const NETWORK_UNION_ICMP_TIME_NANOS: i64 = 1_583_020_800_000_000_000;
const FIXED_ADDR_PORT_TIME_1_NANOS: i64 = 1_709_528_767_000_000_000;
const FIXED_ADDR_PORT_TIME_2_NANOS: i64 = 1_709_528_768_000_000_000;
const FIXED_ADDR_PORT_TIME_3_NANOS: i64 = 1_709_528_769_000_000_000;

fn fixed_time_nanos() -> (i64, i64) {
    (FIXED_TIME1_NANOS, FIXED_TIME2_NANOS)
}

fn fixed_search_time_nanos() -> [i64; 4] {
    [
        SEARCH_TIME_1_NANOS,
        SEARCH_TIME_2_NANOS,
        SEARCH_TIME_3_NANOS,
        SEARCH_TIME_4_NANOS,
    ]
}

fn fixed_icmp_search_time_nanos() -> [i64; 2] {
    [SEARCH_TIME_2_NANOS, SEARCH_TIME_3_NANOS]
}

async fn assert_raw_event_expected(
    schema: &TestSchema,
    root: &str,
    filter: &str,
    fields: &str,
    expected: &str,
) {
    let query = format!(
        r"
    {{
        {root}(filter: {{ {filter} }}) {{
            edges {{
                node {{
                    {fields}
                }}
            }}
        }}
    }}"
    );
    let res = schema.execute(&query).await;
    assert_eq!(res.data.to_string(), expected);
}

async fn assert_time_boundaries(
    schema: &TestSchema,
    root: &str,
    sensor: &str,
    field: &str,
    value_repr: &str,
) {
    let base = format!(r#"sensor: "{sensor}""#);

    let filter = format!(r#"time: {{ start: "{FIXED_TIME1}", end: "{FIXED_TIME2}" }} {base}"#);
    let expected = format!("{{{root}: {{edges: [{{node: {{{field}: {value_repr}}}}}]}}}}");
    assert_raw_event_expected(schema, root, &filter, field, &expected).await;

    let filter = format!(r#"time: {{ start: "{FIXED_TIME1}", end: "{FIXED_TIME1}" }} {base}"#);
    assert_raw_event_empty(schema, root, &filter, field).await;

    let filter = format!(r#"time: {{ start: "{FIXED_TIME2}", end: "{FIXED_TIME1}" }} {base}"#);
    assert_raw_event_empty(schema, root, &filter, field).await;
}

async fn assert_raw_event_empty(schema: &TestSchema, root: &str, filter: &str, fields: &str) {
    let expected: String = format!("{{{root}: {{edges: []}}}}");
    assert_raw_event_expected(schema, root, filter, fields, &expected).await;
}

async fn assert_addr_port_boundaries(
    schema: &TestSchema,
    root: &str,
    sensor: &str,
    addr: &str,
    addr_end: &str,
    port: u16,
    port_end: u16,
) {
    let base = format!(r#"sensor: "{sensor}""#);

    let filter = format!(r#"{base} origAddr: {{ start: "{addr}", end: "{addr_end}" }}"#);
    let expected = format!(
        "{{{root}: {{edges: [{{node: {{origAddr: \"{addr}\"}}}}, \
        {{node: {{origAddr: \"{addr}\"}}}}]}}}}"
    );
    assert_raw_event_expected(schema, root, &filter, "origAddr", &expected).await;

    let filter = format!(r#"{base} origAddr: {{ start: "{addr}", end: "{addr}" }}"#);
    assert_raw_event_empty(schema, root, &filter, "origAddr").await;

    let filter = format!(r#"{base} origAddr: {{ start: "{addr_end}", end: "{addr}" }}"#);
    assert_raw_event_empty(schema, root, &filter, "origAddr").await;

    let filter = format!(r"{base} origPort: {{ start: {port}, end: {port_end} }}");
    let expected = format!(
        "{{{root}: {{edges: [{{node: {{origPort: {port}}}}}, \
        {{node: {{origPort: {port}}}}}]}}}}"
    );
    assert_raw_event_expected(schema, root, &filter, "origPort", &expected).await;

    let filter = format!(r"{base} origPort: {{ start: {port}, end: {port} }}");
    assert_raw_event_empty(schema, root, &filter, "origPort").await;

    let filter = format!(r"{base} origPort: {{ start: {port_end}, end: {port} }}");
    assert_raw_event_empty(schema, root, &filter, "origPort").await;
}

#[tokio::test]
async fn conn_empty() {
    let schema = TestSchema::new();
    let query = r#"
    {
        connRawEvents(
            filter: {
                time: { start: "1992-06-05T00:00:00Z", end: "2011-09-22T00:00:00Z" }
                sensor: "ingest_sensor_1"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 50, end: 200 }
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    respAddr,
                    origPort,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(res.data.to_string(), "{connRawEvents: {edges: []}}");
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn conn_empty_giganto_cluster() {
    // given
    let query = r#"
    {
        connRawEvents(
            filter: {
                time: { start: "1992-06-05T00:00:00Z", end: "2011-09-22T00:00:00Z" }
                sensor: "ingest src 2"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 50, end: 200 }
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    respAddr,
                    origPort,
                }
            }
        }
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "connRawEvents": {
                "pageInfo": {
                    "hasPreviousPage": false,
                    "hasNextPage": false
                },
                "edges": [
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

    // when
    let res = schema.execute(query).await;

    // then
    assert_eq!(res.data.to_string(), "{connRawEvents: {edges: []}}");

    mock.assert_async().await;
}

#[tokio::test]
async fn conn_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.conn_store().unwrap();

    let (time1, time2) = fixed_time_nanos();
    insert_conn_raw_event(&store, "src 1", time1);
    insert_conn_raw_event(&store, "src 1", time2);

    let query = r#"
    {
        connRawEvents(
            filter: {
                time: { start: "1992-06-05T00:00:00Z", end: "2050-09-22T00:00:00Z" }
                sensor: "src 1"
                origAddr: { start: "192.168.4.72", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46378, end: 46379 }
                respPort: { start: 50, end: 200 }
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    respAddr,
                    origPort,
                    respPort,
                    proto,
                    time,
                    startTime,
                    duration,
                    connState,
                    service,
                    origBytes,
                    respBytes,
                    origPkts,
                    respPkts,
                    origL2Bytes,
                    respL2Bytes,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{connRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", respAddr: \"192.168.4.76\", \
         origPort: 46378, respPort: 80, proto: 6, time: \"2026-01-01T00:00:00Z\", \
         startTime: \"2026-01-01T00:00:00Z\", duration: \"1000000000\", connState: \"sf\", service: \"-\", \
         origBytes: \"77\", respBytes: \"295\", origPkts: \
         \"397\", respPkts: \"511\", origL2Bytes: \"21515\", respL2Bytes: \"27889\"}}]}}"
    );

    assert_addr_port_boundaries(
        &schema,
        "connRawEvents",
        "src 1",
        "192.168.4.76",
        "192.168.4.77",
        46378,
        46379,
    )
    .await;

    assert_time_boundaries(
        &schema,
        "connRawEvents",
        "src 1",
        "origAddr",
        "\"192.168.4.76\"",
    )
    .await;
}

pub(crate) fn insert_conn_raw_event(store: &RawEventStore<Conn>, sensor: &str, timestamp: i64) {
    let mut key = Vec::with_capacity(sensor.len() + 1 + mem::size_of::<i64>());
    key.extend_from_slice(sensor.as_bytes());
    key.push(0);
    key.extend(timestamp.to_be_bytes());

    let conn_body = create_conn_body(None, None, None, None);
    let ser_conn_body = bincode::serialize(&conn_body).unwrap();
    store.append(&key, &ser_conn_body).unwrap();
}

fn create_conn_body(
    orig_addr: Option<IpAddr>,
    orig_port: Option<u16>,
    resp_addr: Option<IpAddr>,
    resp_port: Option<u16>,
) -> Conn {
    Conn {
        orig_addr: orig_addr.unwrap_or("192.168.4.76".parse::<IpAddr>().unwrap()),
        orig_port: orig_port.unwrap_or(46378),
        resp_addr: resp_addr.unwrap_or("192.168.4.76".parse::<IpAddr>().unwrap()),
        resp_port: resp_port.unwrap_or(80),
        proto: 6,
        conn_state: "sf".to_string(),
        start_time: fixed_time_nanos().0,
        duration: 1_000_000_000,
        service: "-".to_string(),
        orig_bytes: 77,
        resp_bytes: 295,
        orig_pkts: 397,
        resp_pkts: 511,
        orig_l2_bytes: 21515,
        resp_l2_bytes: 27889,
        continued: false,
        orig_missed_bytes: 0,
        resp_missed_bytes: 0,
        origin: CaptureOrigin::default(),
    }
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn conn_with_data_giganto_cluster() {
    // given
    let query = r#"
    {
        connRawEvents(
            filter: {
                time: { start: "1992-06-05T00:00:00Z", end: "2050-09-22T00:00:00Z" }
                sensor: "ingest src 2"
                origAddr: { start: "192.168.4.72", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46378, end: 46379 }
                respPort: { start: 50, end: 200 }
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    respAddr,
                    origPort,
                    startTime,
                    origBytes,
                    respBytes,
                    origPkts,
                    respPkts,
                    origL2Bytes,
                    respL2Bytes,
                }
            }
        }
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "connRawEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2026-01-01T00:00:00+00:00",
                            "origAddr": "192.168.4.76",
                            "respAddr": "192.168.4.76",
                            "origPort": 46378,
                            "respPort": 443,
                            "proto": 6,
                            "connState": "-",
                            "service": "-",
                            "startTime": "2026-01-01T00:00:00+00:00",
                            "duration": "1000000000",
                            "origBytes": "0",
                            "respBytes": "0",
                            "origPkts": "6",
                            "respPkts": "0",
                            "origL2Bytes": "0",
                            "respL2Bytes": "0",
                            "inputPort": "", "continued": false, "origMissedBytes": "0", "respMissedBytes": "0"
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

    // when
    let res = schema.execute(query).await;

    // then
    assert_eq!(
        res.data.to_string(),
        "{connRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", respAddr: \"192.168.4.76\", \
         origPort: 46378, startTime: \"2026-01-01T00:00:00Z\", \
         origBytes: \"0\", respBytes: \"0\", \
         origPkts: \"6\", respPkts: \"0\", origL2Bytes: \"0\", respL2Bytes: \"0\"}}]}}"
    );

    mock.assert_async().await;
}

#[tokio::test]
async fn merged_network_events_include_timestamp_extremes() {
    // A kind with no record stands at the extreme time the merge sorts last,
    // so a record at that extreme ties with it. ICMP is the merge's last arm:
    // every arm before it must give way when its own kind has no record.
    for (timestamp, page) in [(i64::MIN, "last: 1"), (i64::MAX, "first: 1")] {
        let schema = TestSchema::new();
        insert_icmp_raw_event(&schema.db.icmp_store().unwrap(), "src1", timestamp);
        let query = format!(
            r#"{{ networkRawEvents(filter: {{sensor: "src1"}}, {page}) {{ edges {{ node {{ __typename }} }} }} }}"#
        );
        let response = schema.execute(&query).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let data = response.data.into_json().unwrap();
        assert_eq!(
            data["networkRawEvents"]["edges"].as_array().unwrap().len(),
            1
        );
    }
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn network_raw_events_timestamp_format_stability() {
    let schema = TestSchema::new();
    let sensor = "src1";
    let base_ts = FIXED_ADDR_PORT_TIME_1_NANOS;
    let step = 1_000_000;

    let conn_store = schema.db.conn_store().unwrap();
    let dns_store = schema.db.dns_store().unwrap();
    let malformed_dns_store = schema.db.malformed_dns_store().unwrap();
    let http_store = schema.db.http_store().unwrap();
    let rdp_store = schema.db.rdp_store().unwrap();
    let ntlm_store = schema.db.ntlm_store().unwrap();
    let kerberos_store = schema.db.kerberos_store().unwrap();
    let ssh_store = schema.db.ssh_store().unwrap();
    let dce_rpc_store = schema.db.dce_rpc_store().unwrap();
    let ftp_store = schema.db.ftp_store().unwrap();
    let mqtt_store = schema.db.mqtt_store().unwrap();
    let ldap_store = schema.db.ldap_store().unwrap();
    let tls_store = schema.db.tls_store().unwrap();
    let smb_store = schema.db.smb_store().unwrap();
    let nfs_store = schema.db.nfs_store().unwrap();
    let smtp_store = schema.db.smtp_store().unwrap();
    let bootp_store = schema.db.bootp_store().unwrap();
    let dhcp_store = schema.db.dhcp_store().unwrap();
    let radius_store = schema.db.radius_store().unwrap();
    let icmp_store = schema.db.icmp_store().unwrap();

    insert_conn_raw_event(&conn_store, sensor, base_ts);
    insert_dns_raw_event(&dns_store, sensor, base_ts + step);
    insert_malformed_dns_raw_event(&malformed_dns_store, sensor, base_ts + step * 2);
    insert_http_raw_event(&http_store, sensor, base_ts + step * 3);
    insert_rdp_raw_event(&rdp_store, sensor, base_ts + step * 4);
    insert_ntlm_raw_event(&ntlm_store, sensor, base_ts + step * 5);
    insert_kerberos_raw_event(&kerberos_store, sensor, base_ts + step * 6);
    insert_ssh_raw_event(&ssh_store, sensor, base_ts + step * 7);
    insert_dce_rpc_raw_event(&dce_rpc_store, sensor, base_ts + step * 8);
    insert_ftp_raw_event(&ftp_store, sensor, base_ts + step * 9);
    insert_mqtt_raw_event(&mqtt_store, sensor, base_ts + step * 10);
    insert_ldap_raw_event(&ldap_store, sensor, base_ts + step * 11);
    insert_tls_raw_event(&tls_store, sensor, base_ts + step * 12);
    insert_smb_raw_event(&smb_store, sensor, base_ts + step * 13);
    insert_nfs_raw_event(&nfs_store, sensor, base_ts + step * 14);
    insert_smtp_raw_event(&smtp_store, sensor, base_ts + step * 15);
    insert_bootp_raw_event(&bootp_store, sensor, base_ts + step * 16);
    insert_dhcp_raw_event(&dhcp_store, sensor, base_ts + step * 17);
    insert_radius_raw_event(&radius_store, sensor, base_ts + step * 18);
    insert_icmp_raw_event(&icmp_store, sensor, base_ts + step * 19);

    let query = r#"
    {
        networkRawEvents(
            filter: {
                sensor: "src1",
                time: { start: "2024-03-04T05:06:06Z", end: "2024-03-04T05:07:00Z" }
            },
            first: 50
        ) {
            edges {
                node {
                    __typename
                    ... on ConnRawEvent { time }
                    ... on DnsRawEvent { time }
                    ... on MalformedDnsRawEvent { time }
                    ... on HttpRawEvent { time }
                    ... on RdpRawEvent { time }
                    ... on NtlmRawEvent { time }
                    ... on KerberosRawEvent { time }
                    ... on SshRawEvent { time }
                    ... on DceRpcRawEvent { time }
                    ... on FtpRawEvent { time }
                    ... on MqttRawEvent { time }
                    ... on LdapRawEvent { time }
                    ... on TlsRawEvent { time }
                    ... on SmbRawEvent { time }
                    ... on NfsRawEvent { time }
                    ... on SmtpRawEvent { time }
                    ... on BootpRawEvent { time }
                    ... on DhcpRawEvent { time }
                    ... on RadiusRawEvent { time }
                    ... on IcmpRawEvent { time }
                }
            }
        }
    }"#;

    let res = schema.execute(query).await;
    assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
    let data = res.data.into_json().unwrap();
    let edges = data["networkRawEvents"]["edges"].as_array().unwrap();

    let expected_types = [
        "ConnRawEvent",
        "DnsRawEvent",
        "MalformedDnsRawEvent",
        "HttpRawEvent",
        "RdpRawEvent",
        "NtlmRawEvent",
        "KerberosRawEvent",
        "SshRawEvent",
        "DceRpcRawEvent",
        "FtpRawEvent",
        "MqttRawEvent",
        "LdapRawEvent",
        "TlsRawEvent",
        "SmbRawEvent",
        "NfsRawEvent",
        "SmtpRawEvent",
        "BootpRawEvent",
        "DhcpRawEvent",
        "RadiusRawEvent",
        "IcmpRawEvent",
    ];

    let expected_times: HashMap<&str, &str> = HashMap::from([
        ("ConnRawEvent", "2024-03-04T05:06:07Z"),
        ("DnsRawEvent", "2024-03-04T05:06:07.001Z"),
        ("MalformedDnsRawEvent", "2024-03-04T05:06:07.002Z"),
        ("HttpRawEvent", "2024-03-04T05:06:07.003Z"),
        ("RdpRawEvent", "2024-03-04T05:06:07.004Z"),
        ("NtlmRawEvent", "2024-03-04T05:06:07.005Z"),
        ("KerberosRawEvent", "2024-03-04T05:06:07.006Z"),
        ("SshRawEvent", "2024-03-04T05:06:07.007Z"),
        ("DceRpcRawEvent", "2024-03-04T05:06:07.008Z"),
        ("FtpRawEvent", "2024-03-04T05:06:07.009Z"),
        ("MqttRawEvent", "2024-03-04T05:06:07.01Z"),
        ("LdapRawEvent", "2024-03-04T05:06:07.011Z"),
        ("TlsRawEvent", "2024-03-04T05:06:07.012Z"),
        ("SmbRawEvent", "2024-03-04T05:06:07.013Z"),
        ("NfsRawEvent", "2024-03-04T05:06:07.014Z"),
        ("SmtpRawEvent", "2024-03-04T05:06:07.015Z"),
        ("BootpRawEvent", "2024-03-04T05:06:07.016Z"),
        ("DhcpRawEvent", "2024-03-04T05:06:07.017Z"),
        ("RadiusRawEvent", "2024-03-04T05:06:07.018Z"),
        ("IcmpRawEvent", "2024-03-04T05:06:07.019Z"),
    ]);
    let mut seen = HashSet::new();

    for edge in edges {
        let node = edge["node"].as_object().unwrap();
        let typename = node["__typename"].as_str().unwrap();
        seen.insert(typename.to_string());
        let expected = expected_times
            .get(typename)
            .expect("expected network event type");
        assert_eq!(node["time"].as_str().unwrap(), *expected);
    }

    assert_eq!(seen.len(), expected_types.len());
    for expected in expected_types {
        assert!(
            seen.contains(expected),
            "Missing network event type {expected}"
        );
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
#[cfg(feature = "cluster")]
async fn network_raw_events_with_data_giganto_cluster() {
    let query = r#"
    {
        networkRawEvents(
            filter: { sensor: "src 2" }
            first: 4
        ) {
            pageInfo {
                hasNextPage
            }
            edges {
                node {
                    __typename
                    ... on ConnRawEvent {
                        time
                        origAddr
                        respAddr
                        origPort
                        respPort
                        proto
                        startTime
                        duration
                        origPkts
                        respPkts
                    }
                    ... on DnsRawEvent {
                        time
                        origAddr
                        respAddr
                        origPort
                        respPort
                        proto
                        query
                        qtype
                        qclass
                        rcode
                    }
                    ... on HttpRawEvent {
                        time
                        origAddr
                        respAddr
                        origPort
                        respPort
                        method
                        host
                        uri
                        statusCode
                    }
                    ... on RdpRawEvent {
                        time
                        origAddr
                        respAddr
                        origPort
                        respPort
                        cookie
                    }
                }
            }
        }
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "networkRawEvents": {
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
                            "__typename": "ConnRawEvent",
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "origAddr": "192.168.4.76",
                            "respAddr": "192.168.4.76",
                            "origPort": 46378,
                            "respPort": 443,
                            "proto": 6,
                            "connState": "-",
                            "service": "-",
                            "startTime": "2023-11-16T15:03:45.291779203+00:00",
                            "duration": "1000000000",
                            "origBytes": "0",
                            "respBytes": "0",
                            "origPkts": "6",
                            "respPkts": "0",
                            "origL2Bytes": "0",
                            "respL2Bytes": "0",
                            "inputPort": "", "continued": false, "origMissedBytes": "0", "respMissedBytes": "0"
                        }
                    },
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "__typename": "DnsRawEvent",
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "origAddr": "192.168.4.76",
                            "respAddr": "31.3.245.133",
                            "origPort": 46378,
                            "respPort": 443,
                            "startTime": "2023-11-16T15:03:45.291779203+00:00",
                            "duration": "1000000000",
                            "origPkts": "1",
                            "respPkts": "1",
                            "origL2Bytes": "100",
                            "respL2Bytes": "200",
                            "proto": 6,
                            "query": "example.com",
                            "transId": 12345,
                            "rtt": "567",
                            "qclass": 1,
                            "qtype": 1,
                            "rcode": 0,
                            "aaFlag": true,
                            "tcFlag": false,
                            "rdFlag": true,
                            "raFlag": false,
                            "adFlag": true, "cdFlag": true,
                            "answers": [{"name": "example.com", "rtype": 1, "class": 1, "ttl": "3600", "data": "192.168.1.1"}],
                            "authorities": [], "additionals": [], "edns": null,
                            "inputPort": ""
                        }
                    },
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "__typename": "HttpRawEvent",
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "origAddr": "192.168.4.76",
                            "respAddr": "192.168.4.76",
                            "origPort": 46378,
                            "respPort": 443,
                            "proto": 6,
                            "startTime": "2023-11-16T15:03:45.291779203+00:00",
                            "duration": "1000000000",
                            "origPkts": "1",
                            "respPkts": "1",
                            "origL2Bytes": "100",
                            "respL2Bytes": "200",
                            "method": "GET",
                            "host": "example.com",
                            "uri": "/path/to/resource",
                            "referer": "http://referrer.com",
                            "version": "HTTP/1.1",
                            "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36",
                            "requestLen": "1024",
                            "responseLen": "2048",
                            "statusCode": 200,
                            "statusMsg": "OK",
                            "username": "user123",
                            "password": "pass456",
                            "cookie": "session=abc123",
                            "contentEncoding": "gzip",
                            "contentType": "text/html",
                            "cacheControl": "no-cache",
                            "filenames": ["file1.txt", "file2.txt", "response1.txt", "response2.txt"],
                            "mimeTypes": ["text/plain", "text/plain"],
                            "body": [200, 300],
                            "state": "OK",
                            "requestHeaderNames": ["Host", "Accept"],
                            "accept": "*/*",
                            "connection": "close",
                            "acceptEncoding": "gzip",
                            "acceptLanguage": "en",
                            "pragma": "",
                            "inputPort": "", "fileSha256": [], "omittedFiles": "0"
                        }
                    },
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "__typename": "RdpRawEvent",
                            "time": "2023-11-16T15:03:45.291779203+00:00",
                            "origAddr": "192.168.4.76",
                            "respAddr": "192.168.4.76",
                            "origPort": 46378,
                            "respPort": 54321,
                            "proto": 6,
                            "startTime": "2023-11-16T15:03:45.291779203+00:00",
                            "duration": "1000000000",
                            "origPkts": "1",
                            "respPkts": "1",
                            "origL2Bytes": "100",
                            "respL2Bytes": "200",
                            "cookie": "session=xyz789",
                            "inputPort": ""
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
    let edges = data["networkRawEvents"]["edges"].as_array().unwrap();
    let page_info = &data["networkRawEvents"]["pageInfo"];
    let mut seen_types = HashSet::new();
    let allowed_types: HashSet<&str> =
        ["ConnRawEvent", "DnsRawEvent", "HttpRawEvent", "RdpRawEvent"]
            .into_iter()
            .collect();
    assert_eq!(edges.len(), 4, "first: 4 should return 4 edges");
    assert!(
        !page_info["hasNextPage"].as_bool().unwrap(),
        "first: 4 should not have next page for 4 edges"
    );

    let expected_order = [
        ("2023-11-16T15:03:45.291779203Z", "ConnRawEvent"),
        ("2023-11-16T15:03:45.291779203Z", "DnsRawEvent"),
        ("2023-11-16T15:03:45.291779203Z", "HttpRawEvent"),
        ("2023-11-16T15:03:45.291779203Z", "RdpRawEvent"),
    ];
    let actual_order: Vec<(&str, &str)> = edges
        .iter()
        .map(|e| {
            let node = e["node"].as_object().unwrap();
            (
                node["time"].as_str().unwrap(),
                node["__typename"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(actual_order, expected_order);

    for edge in edges {
        let node = edge["node"].as_object().unwrap();
        let typename = node["__typename"].as_str().unwrap();
        seen_types.insert(typename);

        match typename {
            "ConnRawEvent" => {
                assert_eq!(
                    (
                        node["origAddr"].as_str().unwrap(),
                        node["respAddr"].as_str().unwrap(),
                        node["origPort"].as_u64().unwrap(),
                        node["respPort"].as_u64().unwrap(),
                        node["proto"].as_u64().unwrap(),
                        node["startTime"].as_str().unwrap(),
                        node["duration"].as_str().unwrap(),
                        node["origPkts"].as_str().unwrap(),
                        node["respPkts"].as_str().unwrap()
                    ),
                    (
                        "192.168.4.76",
                        "192.168.4.76",
                        46378,
                        443,
                        6,
                        "2023-11-16T15:03:45.291779203Z",
                        "1000000000",
                        "6",
                        "0"
                    )
                );
            }
            "DnsRawEvent" => {
                assert_eq!(
                    (
                        node["query"].as_str().unwrap(),
                        node["qtype"].as_u64().unwrap(),
                        node["qclass"].as_u64().unwrap(),
                        node["rcode"].as_u64().unwrap(),
                        node["origAddr"].as_str().unwrap(),
                        node["respAddr"].as_str().unwrap(),
                        node["origPort"].as_u64().unwrap(),
                        node["respPort"].as_u64().unwrap(),
                        node["proto"].as_u64().unwrap()
                    ),
                    (
                        "example.com",
                        1,
                        1,
                        0,
                        "192.168.4.76",
                        "31.3.245.133",
                        46378,
                        443,
                        6
                    )
                );
            }
            "HttpRawEvent" => {
                assert_eq!(
                    (
                        node["method"].as_str().unwrap(),
                        node["host"].as_str().unwrap(),
                        node["uri"].as_str().unwrap(),
                        node["statusCode"].as_u64().unwrap(),
                        node["origAddr"].as_str().unwrap(),
                        node["respAddr"].as_str().unwrap(),
                        node["origPort"].as_u64().unwrap(),
                        node["respPort"].as_u64().unwrap()
                    ),
                    (
                        "GET",
                        "example.com",
                        "/path/to/resource",
                        200,
                        "192.168.4.76",
                        "192.168.4.76",
                        46378,
                        443
                    )
                );
            }
            "RdpRawEvent" => {
                assert_eq!(
                    (
                        node["origAddr"].as_str().unwrap(),
                        node["respAddr"].as_str().unwrap(),
                        node["origPort"].as_u64().unwrap(),
                        node["respPort"].as_u64().unwrap(),
                        node["cookie"].as_str().unwrap(),
                    ),
                    (
                        "192.168.4.76",
                        "192.168.4.76",
                        46378,
                        54321,
                        "session=xyz789"
                    )
                );
            }
            _ => panic!("Unexpected network event type {typename}"),
        }
    }

    assert_eq!(seen_types, allowed_types, "Unexpected network event types");

    mock.assert_async().await;
}

#[tokio::test]
async fn dns_empty() {
    let schema = TestSchema::new();
    let query = r#"
    {
        dnsRawEvents(
            filter: {
                time: { start: "1992-06-05T00:00:00Z", end: "2011-09-22T00:00:00Z" }
                sensor: "cluml"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "31.3.245.123", end: "31.3.245.143" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 100, end: 200 }
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    respAddr,
                    origPort,
                }
            }
            pageInfo {
                hasPreviousPage
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{dnsRawEvents: {edges: [], pageInfo: {hasPreviousPage: false}}}"
    );
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn dns_empty_giganto_cluster() {
    // given
    let query = r#"
    {
        dnsRawEvents(
            filter: {
                time: { start: "1992-06-05T00:00:00Z", end: "2011-09-22T00:00:00Z" }
                sensor: "src 2"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "31.3.245.123", end: "31.3.245.143" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 100, end: 200 }
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    respAddr,
                    origPort,
                }
            }
            pageInfo {
                hasPreviousPage
            }
        }
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "dnsRawEvents": {
                "pageInfo": {
                    "hasPreviousPage": false,
                    "hasNextPage": false
                },
                "edges": [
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

    // when
    let res = schema.execute(query).await;

    // then
    assert_eq!(
        res.data.to_string(),
        "{dnsRawEvents: {edges: [], pageInfo: {hasPreviousPage: false}}}"
    );
    mock.assert_async().await;
}

#[tokio::test]
async fn dns_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.dns_store().unwrap();

    let (time1, time2) = fixed_time_nanos();
    insert_dns_raw_event(&store, "src 1", time1);
    insert_dns_raw_event(&store, "src 1", time2);

    let query = r#"
    {
        dnsRawEvents(
            filter: {
                sensor: "src 1"
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "31.3.245.100", end: "31.3.245.245" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            last: 1
        ) {
            edges {
                node {
                    origAddr,
                    respAddr,
                    origPort,
                    respPort,
                    proto,
                    time,
                    startTime,
                    duration,
                    origPkts,
                    respPkts,
                    origL2Bytes,
                    respL2Bytes,
                    rtt,
                    query,
                    transId,
                    qclass,
                    qtype,
                    rcode,
                    aaFlag,
                    tcFlag,
                    rdFlag,
                    raFlag,
                    adFlag, cdFlag,
                    answers { name rtype class ttl data },
                    authorities { name }, additionals { name },
                    edns { udpPayloadSize },
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{dnsRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", respAddr: \"31.3.245.133\", \
        origPort: 46378, respPort: 80, proto: 17, time: \"2026-01-01T00:00:01Z\", \
        startTime: \"2026-01-01T00:00:00Z\", duration: \"1000000000\", origPkts: \"1\", respPkts: \"1\", \
        origL2Bytes: \"100\", respL2Bytes: \"200\", rtt: \"1\", query: \"Hello Server Hello Server Hello Server\", \
        transId: 1, qclass: 0, qtype: 0, rcode: 0, aaFlag: false, tcFlag: false, \
        rdFlag: false, raFlag: false, adFlag: true, cdFlag: true, answers: [{name: \"example.com\", rtype: 1, class: 1, ttl: \"3600\", data: \"1.1.1.1\"}], authorities: [], additionals: [], edns: null}}]}}"
    );

    assert_addr_port_boundaries(
        &schema,
        "dnsRawEvents",
        "src 1",
        "192.168.4.76",
        "192.168.4.77",
        46378,
        46379,
    )
    .await;

    assert_time_boundaries(
        &schema,
        "dnsRawEvents",
        "src 1",
        "origAddr",
        "\"192.168.4.76\"",
    )
    .await;
}

/// Returns a DNS fixture with one address answer.
#[must_use]
pub(crate) fn dns_body() -> Dns {
    Dns {
        orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
        orig_port: 46378,
        resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
        resp_port: 80,
        proto: 17,
        start_time: fixed_time_nanos().0,
        duration: 1_000_000_000,
        orig_pkts: 1,
        resp_pkts: 1,
        orig_l2_bytes: 100,
        resp_l2_bytes: 200,
        query: "Hello Server Hello Server Hello Server".to_string(),
        trans_id: 1,
        rtt: 1,
        qclass: 0,
        qtype: 0,
        rcode: 0,
        aa_flag: false,
        tc_flag: false,
        rd_flag: false,
        ra_flag: false,
        ad_flag: true,
        cd_flag: true,
        answers: vec![giganto_client::ingest::network::DnsResourceRecord {
            name: "example.com".to_string(),
            rtype: 1,
            class: 1,
            ttl: 3600,
            data: giganto_client::ingest::network::DnsRecordData::Address(
                "1.1.1.1".parse().unwrap(),
            ),
        }],
        authorities: vec![],
        additionals: vec![],
        edns: None,
        origin: CaptureOrigin::default(),
    }
}

pub(crate) fn insert_dns_raw_event(store: &RawEventStore<Dns>, sensor: &str, timestamp: i64) {
    let mut key = Vec::with_capacity(sensor.len() + 1 + mem::size_of::<i64>());
    key.extend_from_slice(sensor.as_bytes());
    key.push(0);
    key.extend(timestamp.to_be_bytes());

    let dns_body = dns_body();
    let ser_dns_body = bincode::serialize(&dns_body).unwrap();

    store.append(&key, &ser_dns_body).unwrap();
}

fn malformed_dns_body() -> MalformedDns {
    MalformedDns {
        orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
        orig_port: 46378,
        resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
        resp_port: 80,
        proto: 17,
        start_time: fixed_time_nanos().0,
        duration: 1,
        orig_pkts: 1,
        resp_pkts: 2,
        orig_l2_bytes: 32,
        resp_l2_bytes: 64,
        trans_id: 1,
        flags: 42,
        question_count: 1,
        answer_count: 2,
        authority_count: 3,
        additional_count: 4,
        query_count: 5,
        resp_count: 6,
        query_bytes: 32,
        resp_bytes: 64,
        query_body: vec![vec![113]],
        resp_body: vec![vec![114]],
        origin: CaptureOrigin::default(),
    }
}

fn insert_malformed_dns_raw_event(
    store: &RawEventStore<MalformedDns>,
    sensor: &str,
    timestamp: i64,
) {
    let mut key = Vec::with_capacity(sensor.len() + 1 + mem::size_of::<i64>());
    key.extend_from_slice(sensor.as_bytes());
    key.push(0);
    key.extend(timestamp.to_be_bytes());

    let ser_malformed_dns_body = bincode::serialize(&malformed_dns_body()).unwrap();

    store.append(&key, &ser_malformed_dns_body).unwrap();
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn dns_with_data_giganto_cluster() {
    // given
    let query = r#"
    {
        dnsRawEvents(
            filter: {
                sensor: "src 2"
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "31.3.245.100", end: "31.3.245.245" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            last: 1
        ) {
            edges {
                node {
                    origAddr,
                    respAddr,
                    origPort,
                    startTime,
                    rtt,
                }
            }
        }
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "dnsRawEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2026-01-01T00:00:00+00:00",
                            "origAddr": "192.168.4.76",
                            "respAddr": "31.3.245.133",
                            "origPort": 46378,
                            "respPort": 443,
                            "startTime": "2026-01-01T00:00:00+00:00",
                            "duration": "1000000000",
                            "origPkts": "1",
                            "respPkts": "1",
                            "origL2Bytes": "100",
                            "respL2Bytes": "200",
                            "proto": 6,
                            "query": "example.com",
                            "transId": 12345,
                            "rtt": "567",
                            "qclass": 1,
                            "qtype": 1,
                            "rcode": 0,
                            "aaFlag": true,
                            "tcFlag": false,
                            "rdFlag": true,
                            "raFlag": false,
                            "adFlag": true, "cdFlag": true,
                            "answers": [{"name": "example.com", "rtype": 1, "class": 1, "ttl": "3600", "data": "192.168.1.1"}],
                            "authorities": [], "additionals": [], "edns": null,
                            "inputPort": ""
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

    // when
    let res = schema.execute(query).await;

    // then
    assert_eq!(
        res.data.to_string(),
        "{dnsRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", respAddr: \"31.3.245.133\", \
        origPort: 46378, startTime: \"2026-01-01T00:00:00Z\", rtt: \"567\"}}]}}"
    );

    mock.assert_async().await;
}

#[tokio::test]
async fn malformed_dns_empty() {
    let schema = TestSchema::new();
    let query = r#"
    {
        malformedDnsRawEvents(
            filter: {
                time: { start: "1992-06-05T00:00:00Z", end: "2011-09-22T00:00:00Z" }
                sensor: "ingest_sensor_1"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "31.3.245.123", end: "31.3.245.143" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 100, end: 200 }
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    respAddr,
                    origPort,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(res.data.to_string(), "{malformedDnsRawEvents: {edges: []}}");
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn malformed_dns_empty_giganto_cluster() {
    // given
    let query = r#"
    {
        malformedDnsRawEvents(
            filter: {
                time: { start: "1992-06-05T00:00:00Z", end: "2011-09-22T00:00:00Z" }
                sensor: "src 2"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "31.3.245.123", end: "31.3.245.143" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 100, end: 200 }
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    respAddr,
                    origPort,
                }
            }
        }
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "malformedDnsRawEvents": {
                "pageInfo": {
                    "hasPreviousPage": false,
                    "hasNextPage": false
                },
                "edges": [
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

    // when
    let res = schema.execute(query).await;

    // then
    assert_eq!(res.data.to_string(), "{malformedDnsRawEvents: {edges: []}}");

    mock.assert_async().await;
}

#[tokio::test]
async fn malformed_dns_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.malformed_dns_store().unwrap();

    let (time1, time2) = fixed_time_nanos();
    insert_malformed_dns_raw_event(&store, "src 1", time1);
    insert_malformed_dns_raw_event(&store, "src 1", time2);

    let query = r#"
    {
        malformedDnsRawEvents(
            filter: {
                sensor: "src 1"
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "31.3.245.100", end: "31.3.245.245" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            last: 1
        ) {
            edges {
                node {
                    origAddr,
                    respAddr,
                    origPort,
                    respPort,
                    proto,
                    time,
                    startTime,
                    duration,
                    origPkts,
                    respPkts,
                    origL2Bytes,
                    respL2Bytes,
                    transId,
                    flags,
                    questionCount,
                    answerCount,
                    authorityCount,
                    additionalCount,
                    queryCount,
                    respCount,
                    queryBytes,
                    respBytes,
                    queryBody,
                    respBody,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{malformedDnsRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", respAddr: \"31.3.245.133\", \
        origPort: 46378, respPort: 80, proto: 17, time: \"2026-01-01T00:00:01Z\", \
        startTime: \"2026-01-01T00:00:00Z\", duration: \"1\", origPkts: \"1\", respPkts: \"2\", \
        origL2Bytes: \"32\", respL2Bytes: \"64\", transId: 1, flags: 42, questionCount: 1, answerCount: 2, \
        authorityCount: 3, additionalCount: 4, queryCount: \"5\", respCount: \"6\", queryBytes: \"32\", \
        respBytes: \"64\", queryBody: [[113]], respBody: [[114]]}}]}}"
    );

    assert_addr_port_boundaries(
        &schema,
        "malformedDnsRawEvents",
        "src 1",
        "192.168.4.76",
        "192.168.4.77",
        46378,
        46379,
    )
    .await;

    assert_time_boundaries(
        &schema,
        "malformedDnsRawEvents",
        "src 1",
        "origAddr",
        "\"192.168.4.76\"",
    )
    .await;
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn malformed_dns_with_data_giganto_cluster() {
    // given
    let query = r#"
    {
        malformedDnsRawEvents(
            filter: {
                sensor: "src 2"
                origAddr: { start: "192.168.4.70", end: "192.168.4.78" }
                respAddr: { start: "31.3.245.100", end: "31.3.245.245" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            last: 1
        ) {
            edges {
                node {
                    origAddr,
                    respAddr,
                    questionCount,
                    startTime,
                    queryCount,
                }
            }
        }
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "malformedDnsRawEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "bWFsZm9ybWVkRG5zQ3Vyc29y",
                        "node": {
                            "time": "2026-01-01T00:00:00+00:00",
                            "origAddr": "192.168.4.76",
                            "respAddr": "31.3.245.133",
                            "origPort": 46378,
                            "respPort": 80,
                            "proto": 17,
                            "startTime": "2026-01-01T00:00:00+00:00",
                            "duration": "1",
                            "origPkts": "1",
                            "respPkts": "2",
                            "origL2Bytes": "32",
                            "respL2Bytes": "64",
                            "transId": 1,
                            "flags": 42,
                            "questionCount": 1,
                            "answerCount": 2,
                            "authorityCount": 3,
                            "additionalCount": 4,
                            "queryCount": "5",
                            "respCount": "6",
                            "queryBytes": "32",
                            "respBytes": "64",
                            "queryBody": [[113]],
                            "respBody": [[114]],
                            "inputPort": ""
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

    // when
    let res = schema.execute(query).await;

    // then
    assert_eq!(
        res.data.to_string(),
        "{malformedDnsRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", respAddr: \"31.3.245.133\", questionCount: 1, startTime: \"2026-01-01T00:00:00Z\", queryCount: \"5\"}}]}}"
    );

    mock.assert_async().await;
}

#[tokio::test]
async fn http_empty() {
    let schema = TestSchema::new();
    let query = r#"
    {
        httpRawEvents(
            filter: {
                time: { start: "1992-06-05T00:00:00Z", end: "2024-09-22T00:00:00Z" }
                sensor: "cluml"
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    respAddr,
                    origPort,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(res.data.to_string(), "{httpRawEvents: {edges: []}}");
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn http_empty_giganto_cluster() {
    // given
    let query = r#"
{
    httpRawEvents(
        filter: {
            time: { start: "1992-06-05T00:00:00Z", end: "2024-09-22T00:00:00Z" }
            sensor: "src 2"
            respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
            origPort: { start: 46377, end: 46380 }
            respPort: { start: 0, end: 200 }
        }
        first: 1
    ) {
        edges {
            node {
                origAddr,
                respAddr,
                origPort,
            }
        }
    }
}"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
{
    "data": {
        "httpRawEvents": {
            "pageInfo": {
                "hasPreviousPage": false,
                "hasNextPage": false
            },
            "edges": [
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

    // when
    let res = schema.execute(query).await;

    // then
    assert_eq!(res.data.to_string(), "{httpRawEvents: {edges: []}}");

    mock.assert_async().await;
}

#[tokio::test]
async fn http_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.http_store().unwrap();

    let (time1, time2) = fixed_time_nanos();
    insert_http_raw_event(&store, "src 1", time1);
    insert_http_raw_event(&store, "src 1", time2);

    let query = r#"
    {
        httpRawEvents(
            filter: {
                time: { start: "1992-06-05T00:00:00Z", end: "2030-09-22T00:00:00Z" }
                sensor: "src 1"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    respAddr,
                    origPort,
                    method,
                    host,
                    uri,
                    referer,
                    version,
                    userAgent,
                    requestLen,
                    responseLen,
                    statusCode,
                    statusMsg,
                    username,
                    password,
                    cookie,
                    contentEncoding,
                    contentType,
                    cacheControl,
                    filenames,
                    mimeTypes,
                    body,
                    state,
                    requestHeaderNames,
                    accept,
                    connection,
                    acceptEncoding,
                    acceptLanguage,
                    pragma,
                    respPort,
                    proto,
                    time,
                    startTime,
                    duration,
                    origPkts,
                    respPkts,
                    origL2Bytes,
                    respL2Bytes,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        format!(
            "{{httpRawEvents: {{edges: [{{node: {{origAddr: \"192.168.4.76\", respAddr: \"192.168.4.76\", \
             origPort: 46378, method: \"POST\", host: \"cluml\", uri: \"/cluml.gif\", \
             referer: \"cluml.com\", version: \"\", userAgent: \"giganto\", requestLen: \"0\", responseLen: \"0\", \
             statusCode: 200, statusMsg: \"\", username: \"\", password: \"\", cookie: \"\", \
             contentEncoding: \"\", contentType: \"\", cacheControl: \"\", filenames: [], mimeTypes: [], \
             body: [], state: \"\", {HTTP_REQUEST_HEADERS_EXPECTED}, respPort: 80, proto: 17, \
             time: \"2026-01-01T00:00:00Z\", startTime: \"2026-01-01T00:00:00Z\", duration: \"1000000000\", \
             origPkts: \"1\", respPkts: \"1\", origL2Bytes: \"100\", respL2Bytes: \"200\"}}}}]}}}}"
        )
    );

    assert_addr_port_boundaries(
        &schema,
        "httpRawEvents",
        "src 1",
        "192.168.4.76",
        "192.168.4.77",
        46378,
        46379,
    )
    .await;

    assert_time_boundaries(
        &schema,
        "httpRawEvents",
        "src 1",
        "origAddr",
        "\"192.168.4.76\"",
    )
    .await;
}

pub(crate) fn insert_http_raw_event(store: &RawEventStore<Http>, sensor: &str, timestamp: i64) {
    insert_raw_event_bytes(
        store,
        sensor,
        timestamp,
        &bincode::serialize(&http_body()).unwrap(),
    );
}

/// Returns an `Http` whose request header names keep a duplicate in the
/// order received, and whose five request header values are all set.
pub(crate) fn http_body() -> Http {
    Http {
        orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
        orig_port: 46378,
        resp_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
        resp_port: 80,
        proto: 17,
        start_time: fixed_time_nanos().0,
        duration: 1_000_000_000,
        orig_pkts: 1,
        resp_pkts: 1,
        orig_l2_bytes: 100,
        resp_l2_bytes: 200,
        method: "POST".to_string(),
        host: "cluml".to_string(),
        uri: "/cluml.gif".to_string(),
        referer: "cluml.com".to_string(),
        version: String::new(),
        user_agent: "giganto".to_string(),
        request_len: 0,
        response_len: 0,
        status_code: 200,
        status_msg: String::new(),
        username: String::new(),
        password: String::new(),
        cookie: String::new(),
        content_encoding: String::new(),
        content_type: String::new(),
        cache_control: String::new(),
        filenames: Vec::new(),
        mime_types: Vec::new(),
        body: Vec::new(),
        state: String::new(),
        request_header_names: vec![
            "Host".to_string(),
            "X-Forwarded-For".to_string(),
            "Accept".to_string(),
            "x-forwarded-for".to_string(),
            "X-Forwarded-For".to_string(),
        ],
        accept: "text/html,application/xhtml+xml".to_string(),
        connection: "keep-alive".to_string(),
        accept_encoding: "gzip, deflate, br".to_string(),
        accept_language: "ko-KR,ko;q=0.9".to_string(),
        pragma: "no-cache".to_string(),
        file_sha256: Vec::new(),
        omitted_files: 0,
        origin: CaptureOrigin::default(),
    }
}

/// Returns `http_body` with no request header names and all five request
/// header values empty.
fn http_body_without_request_headers() -> Http {
    Http {
        request_header_names: Vec::new(),
        accept: String::new(),
        connection: String::new(),
        accept_encoding: String::new(),
        accept_language: String::new(),
        pragma: String::new(),
        ..http_body()
    }
}

const HTTP_REQUEST_HEADERS_EXPECTED: &str = "requestHeaderNames: [\"Host\", \"X-Forwarded-For\", \
     \"Accept\", \"x-forwarded-for\", \"X-Forwarded-For\"], accept: \"text/html,application/xhtml+xml\", \
     connection: \"keep-alive\", acceptEncoding: \"gzip, deflate, br\", acceptLanguage: \"ko-KR,ko;q=0.9\", \
     pragma: \"no-cache\"";

const HTTP_REQUEST_HEADERS_EMPTY_EXPECTED: &str = "requestHeaderNames: [], accept: \"\", \
     connection: \"\", acceptEncoding: \"\", acceptLanguage: \"\", pragma: \"\"";

/// The `networkRawEvents` query selecting the request header fields of
/// `HttpRawEvent` members.
const NETWORK_HTTP_REQUEST_HEADERS_QUERY: &str = r#"
    {
        networkRawEvents(
            filter: { sensor: "src 1" }
            first: 2
        ) {
            edges {
                node {
                    __typename
                    ... on HttpRawEvent {
                        requestHeaderNames
                        accept
                        connection
                        acceptEncoding
                        acceptLanguage
                        pragma
                    }
                }
            }
        }
    }"#;

fn network_http_request_headers_expected() -> String {
    format!(
        "{{networkRawEvents: {{edges: [\
         {{node: {{__typename: \"HttpRawEvent\", {HTTP_REQUEST_HEADERS_EXPECTED}}}}}, \
         {{node: {{__typename: \"HttpRawEvent\", {HTTP_REQUEST_HEADERS_EMPTY_EXPECTED}}}}}]}}}}"
    )
}

#[tokio::test]
async fn http_request_header_fields_empty() {
    let schema = TestSchema::new();
    let store = schema.db.http_store().unwrap();
    let (time1, _) = fixed_time_nanos();
    insert_raw_event_bytes(
        &store,
        "src 1",
        time1,
        &bincode::serialize(&http_body_without_request_headers()).unwrap(),
    );

    let query = r#"
    {
        httpRawEvents(filter: { sensor: "src 1" }, first: 1) {
            edges {
                node {
                    requestHeaderNames
                    accept
                    connection
                    acceptEncoding
                    acceptLanguage
                    pragma
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    assert_eq!(
        res.data.to_string(),
        format!(
            "{{httpRawEvents: {{edges: [{{node: {{{HTTP_REQUEST_HEADERS_EMPTY_EXPECTED}}}}}]}}}}"
        )
    );
}

#[tokio::test]
async fn network_raw_events_http_request_header_fields() {
    let schema = TestSchema::new();
    let store = schema.db.http_store().unwrap();
    let (time1, _) = fixed_time_nanos();
    insert_http_raw_event(&store, "src 1", time1);
    insert_raw_event_bytes(
        &store,
        "src 1",
        time1 + 1,
        &bincode::serialize(&http_body_without_request_headers()).unwrap(),
    );

    let res = schema.execute(NETWORK_HTTP_REQUEST_HEADERS_QUERY).await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    assert_eq!(
        res.data.to_string(),
        network_http_request_headers_expected()
    );
}

/// Returns the peer's JSON `node` of a `networkRawEvents` edge for an
/// `HttpRawEvent`, with the given request header fields.
#[cfg(feature = "cluster")]
fn peer_http_node(time: &str, request_headers: &str) -> String {
    format!(
        r#"{{
            "__typename": "HttpRawEvent",
            "time": "{time}",
            "origAddr": "192.168.4.76",
            "respAddr": "192.168.4.76",
            "origPort": 46378,
            "respPort": 80,
            "proto": 17,
            "startTime": "{time}",
            "duration": "1000000000",
            "origPkts": "1",
            "respPkts": "1",
            "origL2Bytes": "100",
            "respL2Bytes": "200",
            "method": "POST",
            "host": "cluml",
            "uri": "/cluml.gif",
            "referer": "cluml.com",
            "version": "",
            "userAgent": "giganto",
            "requestLen": "0",
            "responseLen": "0",
            "statusCode": 200,
            "statusMsg": "",
            "username": "",
            "password": "",
            "cookie": "",
            "contentEncoding": "",
            "contentType": "",
            "cacheControl": "",
            "filenames": [],
            "mimeTypes": [],
            "body": [],
            "state": "",
            "fileSha256": [],
            "omittedFiles": "0",
            "inputPort": "",
            {request_headers}
        }}"#
    )
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn network_raw_events_http_request_header_fields_giganto_cluster() {
    let nodes = [
        peer_http_node(
            "2026-01-01T00:00:00+00:00",
            r#""requestHeaderNames": ["Host", "X-Forwarded-For", "Accept", "x-forwarded-for",
            "X-Forwarded-For"], "accept": "text/html,application/xhtml+xml",
            "connection": "keep-alive", "acceptEncoding": "gzip, deflate, br",
            "acceptLanguage": "ko-KR,ko;q=0.9", "pragma": "no-cache""#,
        ),
        peer_http_node(
            "2026-01-01T00:00:00.000000001+00:00",
            r#""requestHeaderNames": [], "accept": "", "connection": "",
            "acceptEncoding": "", "acceptLanguage": "", "pragma": """#,
        ),
    ];
    let edges = nodes
        .iter()
        .map(|node| format!(r#"{{"cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=", "node": {node}}}"#))
        .collect::<Vec<_>>()
        .join(",");
    let peer_response_mock_data = format!(
        r#"{{
            "data": {{
                "networkRawEvents": {{
                    "pageInfo": {{
                        "hasPreviousPage": false,
                        "hasNextPage": false,
                        "startCursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "endCursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM="
                    }},
                    "edges": [{edges}]
                }}
            }}
        }}"#
    );

    let mut peer_server = mockito::Server::new_async().await;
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

    let query = NETWORK_HTTP_REQUEST_HEADERS_QUERY.replace("src 1", "src 2");
    let res = schema.execute(&query).await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    assert_eq!(
        res.data.to_string(),
        network_http_request_headers_expected()
    );

    mock.assert_async().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
#[cfg(feature = "cluster")]
async fn http_with_data_giganto_cluster() {
    // given
    let query = r#"
    {
        httpRawEvents(
            filter: {
                time: { start: "1992-06-05T00:00:00Z", end: "2025-09-22T00:00:00Z" }
                sensor: "src 2"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    respAddr,
                    origPort,
                    startTime,
                    requestLen,
                    responseLen,
                    requestHeaderNames,
                    accept,
                    connection,
                    acceptEncoding,
                    acceptLanguage,
                    pragma,
                }
            }
        }
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "httpRawEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {

                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2026-01-01T00:00:00+00:00",
                            "origAddr": "192.168.4.76",
                            "respAddr": "192.168.4.76",
                            "origPort": 46378,
                            "respPort": 443,
                            "proto": 6,
                            "startTime": "2026-01-01T00:00:00+00:00",
                            "duration": "1000000000",
                            "origPkts": "1",
                            "respPkts": "1",
                            "origL2Bytes": "100",
                            "respL2Bytes": "200",
                            "method": "GET",
                            "host": "example.com",
                            "uri": "/path/to/resource",
                            "referer": "http://referrer.com",
                            "version": "HTTP/1.1",
                            "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36",
                            "requestLen": "1024",
                            "responseLen": "2048",
                            "statusCode": 200,
                            "statusMsg": "OK",
                            "username": "user123",
                            "password": "pass456",
                            "cookie": "session=abc123",
                            "contentEncoding": "gzip",
                            "contentType": "text/html",
                            "cacheControl": "no-cache",
                            "filenames": [
                                "file1.txt",
                                "file2.txt",
                                "response1.txt",
                                "response2.txt"
                            ],
                            "mimeTypes": [
                                "text/plain",
                                "text/plain"
                            ],
                            "body": [
                                200,
                                300
                            ],
                            "state": "OK",
                            "requestHeaderNames": [
                                "Host",
                                "X-Forwarded-For",
                                "Accept",
                                "x-forwarded-for",
                                "X-Forwarded-For"
                            ],
                            "accept": "text/html,application/xhtml+xml",
                            "connection": "keep-alive",
                            "acceptEncoding": "gzip, deflate, br",
                            "acceptLanguage": "ko-KR,ko;q=0.9",
                            "pragma": "no-cache",
                            "inputPort": "", "fileSha256": [], "omittedFiles": "0"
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

    // when
    let res = schema.execute(query).await;

    // then
    assert_eq!(
        res.data.to_string(),
        format!(
            "{{httpRawEvents: {{edges: [{{node: {{origAddr: \"192.168.4.76\", respAddr: \"192.168.4.76\", \
             origPort: 46378, startTime: \"2026-01-01T00:00:00Z\", requestLen: \"1024\", responseLen: \"2048\", \
             {HTTP_REQUEST_HEADERS_EXPECTED}}}}}]}}}}"
        )
    );

    mock.assert_async().await;
}

#[tokio::test]
async fn rdp_empty() {
    let schema = TestSchema::new();
    let query = r#"
    {
        rdpRawEvents(
            filter: {
                time: { start: "1992-06-05T00:00:00Z", end: "2025-09-22T00:00:00Z" }
                sensor: "cluml"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respPort: { start: 0, end: 200 }
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    respAddr,
                    origPort,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(res.data.to_string(), "{rdpRawEvents: {edges: []}}");
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn rdp_empty_giganto_cluster() {
    // given
    let query = r#"
    {
        rdpRawEvents(
            filter: {
                time: { start: "1992-06-05T00:00:00Z", end: "2025-09-22T00:00:00Z" }
                sensor: "ingest src 2"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respPort: { start: 0, end: 200 }
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    respAddr,
                    origPort,
                }
            }
        }
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "rdpRawEvents": {
                "pageInfo": {
                    "hasPreviousPage": false,
                    "hasNextPage": false
                },
                "edges": [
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

    // when
    let res = schema.execute(query).await;

    // then
    assert_eq!(res.data.to_string(), "{rdpRawEvents: {edges: []}}");

    mock.assert_async().await;
}

#[tokio::test]
async fn rdp_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.rdp_store().unwrap();

    let (time1, time2) = fixed_time_nanos();
    insert_rdp_raw_event(&store, "src 1", time1);
    insert_rdp_raw_event(&store, "src 1", time2);

    let query = r#"
    {
        rdpRawEvents(
            filter: {
                time: { start: "1992-06-05T00:00:00Z", end: "2030-09-22T00:00:00Z" }
                sensor: "src 1"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
        first: 1
        ) {
            edges {
                node {
                    origAddr,
                    respAddr,
                    origPort,
                    respPort,
                    proto,
                    time,
                    startTime,
                    duration,
                    origPkts,
                    respPkts,
                    origL2Bytes,
                    respL2Bytes,
                    cookie,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{rdpRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", respAddr: \"192.168.4.76\", \
        origPort: 46378, respPort: 80, proto: 17, time: \"2026-01-01T00:00:00Z\", \
        startTime: \"2026-01-01T00:00:00Z\", duration: \"1000000000\", origPkts: \"1\", respPkts: \"1\", \
        origL2Bytes: \"100\", respL2Bytes: \"200\", cookie: \"rdp_test\"}}]}}"
    );

    assert_addr_port_boundaries(
        &schema,
        "rdpRawEvents",
        "src 1",
        "192.168.4.76",
        "192.168.4.77",
        46378,
        46379,
    )
    .await;

    assert_time_boundaries(
        &schema,
        "rdpRawEvents",
        "src 1",
        "origAddr",
        "\"192.168.4.76\"",
    )
    .await;
}

fn rdp_body() -> Rdp {
    Rdp {
        orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
        orig_port: 46378,
        resp_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
        resp_port: 80,
        proto: 17,
        start_time: fixed_time_nanos().0,
        duration: 1_000_000_000,
        orig_pkts: 1,
        resp_pkts: 1,
        orig_l2_bytes: 100,
        resp_l2_bytes: 200,
        cookie: "rdp_test".to_string(),
        origin: CaptureOrigin::default(),
    }
}

fn insert_rdp_raw_event(store: &RawEventStore<Rdp>, sensor: &str, timestamp: i64) {
    let mut key = Vec::with_capacity(sensor.len() + 1 + mem::size_of::<i64>());
    key.extend_from_slice(sensor.as_bytes());
    key.push(0);
    key.extend(timestamp.to_be_bytes());

    let ser_rdp_body = bincode::serialize(&rdp_body()).unwrap();

    store.append(&key, &ser_rdp_body).unwrap();
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn rdp_with_data_giganto_cluster() {
    // given
    let query = r#"
    {
        rdpRawEvents(
            filter: {
                time: { start: "1992-06-05T00:00:00Z", end: "2025-09-22T00:00:00Z" }
                sensor: "src 2"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 0, end: 200 }
            }
        first: 1
        ) {
            edges {
                node {
                    origAddr,
                    respAddr,
                    origPort,
                    startTime,
                }
            }
        }
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "rdpRawEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2026-01-01T00:00:00+00:00",
                            "origAddr": "192.168.4.76",
                            "respAddr": "192.168.4.76",
                            "origPort": 46378,
                            "respPort": 54321,
                            "proto": 6,
                            "startTime": "2026-01-01T00:00:00+00:00",
                            "duration": "1000000000",
                            "origPkts": "1",
                            "respPkts": "1",
                            "origL2Bytes": "100",
                            "respL2Bytes": "200",
                            "cookie": "session=xyz789",
                            "inputPort": ""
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

    // when
    let res = schema.execute(query).await;

    // then
    assert_eq!(
        res.data.to_string(),
        "{rdpRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", respAddr: \"192.168.4.76\", origPort: 46378, startTime: \"2026-01-01T00:00:00Z\"}}]}}"
    );

    mock.assert_async().await;
}

#[tokio::test]
async fn smtp_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.smtp_store().unwrap();

    let (time1, time2) = fixed_time_nanos();
    insert_smtp_raw_event(&store, "src 1", time1);
    insert_smtp_raw_event(&store, "src 1", time2);

    let query = r#"
    {
        smtpRawEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    startTime,
                    mailfrom,
                    date,
                    from,
                    to,
                    subject,
                    agent,
                    state,
                    respAddr,
                    origPort,
                    respPort,
                    proto,
                    time,
                    duration,
                    origPkts,
                    respPkts,
                    origL2Bytes,
                    respL2Bytes,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{smtpRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", startTime: \"2026-01-01T00:00:00Z\", \
        mailfrom: \"mailfrom\", date: \"date\", from: \"from\", to: \"to\", subject: \"subject\", \
        agent: \"agent\", state: \"\", respAddr: \"192.168.4.76\", origPort: 46378, respPort: 80, proto: 17, \
        time: \"2026-01-01T00:00:00Z\", duration: \"1000000000\", origPkts: \"1\", respPkts: \"1\", \
        origL2Bytes: \"100\", respL2Bytes: \"200\"}}]}}"
    );

    assert_addr_port_boundaries(
        &schema,
        "smtpRawEvents",
        "src 1",
        "192.168.4.76",
        "192.168.4.77",
        46378,
        46379,
    )
    .await;

    assert_time_boundaries(
        &schema,
        "smtpRawEvents",
        "src 1",
        "origAddr",
        "\"192.168.4.76\"",
    )
    .await;
}

fn smtp_body() -> Smtp {
    Smtp {
        orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
        orig_port: 46378,
        resp_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
        resp_port: 80,
        proto: 17,
        start_time: fixed_time_nanos().0,
        duration: 1_000_000_000,
        orig_pkts: 1,
        resp_pkts: 1,
        orig_l2_bytes: 100,
        resp_l2_bytes: 200,
        mailfrom: "mailfrom".to_string(),
        date: "date".to_string(),
        from: "from".to_string(),
        to: "to".to_string(),
        subject: "subject".to_string(),
        agent: "agent".to_string(),
        state: String::new(),
        message_sha256: String::new(),
        origin: CaptureOrigin::default(),
    }
}

fn insert_smtp_raw_event(store: &RawEventStore<Smtp>, sensor: &str, timestamp: i64) {
    let mut key = Vec::with_capacity(sensor.len() + 1 + mem::size_of::<i64>());
    key.extend_from_slice(sensor.as_bytes());
    key.push(0);
    key.extend(timestamp.to_be_bytes());

    let ser_smtp_body = bincode::serialize(&smtp_body()).unwrap();

    store.append(&key, &ser_smtp_body).unwrap();
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn smtp_with_data_giganto_cluster() {
    // given
    let query = r#"
    {
        smtpRawEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    startTime,
                }
            }
        }
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "smtpRawEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2026-01-01T00:00:00+00:00",
                            "origAddr": "192.168.4.76",
                            "respAddr": "192.168.4.76",
                            "origPort": 25,
                            "respPort": 587,
                            "proto": 6,
                            "startTime": "2026-01-01T00:00:00+00:00",
                            "duration": "1000000000",
                            "origPkts": "1",
                            "respPkts": "1",
                            "origL2Bytes": "100",
                            "respL2Bytes": "200",
                            "mailfrom": "sender@example.com",
                            "date": "2023-11-16T15:03:45+00:00",
                            "from": "sender@example.com",
                            "to": "recipient@example.com",
                            "subject": "Test Email",
                            "agent": "SMTP Client 1.0",
                            "state": "OK",
                            "inputPort": "", "messageSha256": ""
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

    // when
    let res = schema.execute(query).await;

    // then
    assert_eq!(
        res.data.to_string(),
        "{smtpRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", startTime: \"2026-01-01T00:00:00Z\"}}]}}"
    );

    mock.assert_async().await;
}

#[tokio::test]
async fn ntlm_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.ntlm_store().unwrap();

    let (time1, time2) = fixed_time_nanos();
    insert_ntlm_raw_event(&store, "src 1", time1);
    insert_ntlm_raw_event(&store, "src 1", time2);

    let query = r#"
    {
        ntlmRawEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    startTime,
                    username,
                    hostname,
                    domainname,
                    success,
                    protocol,
                    respAddr,
                    origPort,
                    respPort,
                    proto,
                    time,
                    duration,
                    origPkts,
                    respPkts,
                    origL2Bytes,
                    respL2Bytes,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{ntlmRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", startTime: \"2026-01-01T00:00:00Z\", \
        username: \"bly\", hostname: \"host\", domainname: \"domain\", success: \"tf\", protocol: \"protocol\", \
        respAddr: \"192.168.4.76\", origPort: 46378, respPort: 80, proto: 17, time: \"2026-01-01T00:00:00Z\", \
        duration: \"1000000000\", origPkts: \"1\", respPkts: \"1\", origL2Bytes: \"100\", respL2Bytes: \"200\"}}]}}"
    );

    assert_addr_port_boundaries(
        &schema,
        "ntlmRawEvents",
        "src 1",
        "192.168.4.76",
        "192.168.4.77",
        46378,
        46379,
    )
    .await;

    assert_time_boundaries(
        &schema,
        "ntlmRawEvents",
        "src 1",
        "origAddr",
        "\"192.168.4.76\"",
    )
    .await;
}

fn ntlm_body() -> Ntlm {
    Ntlm {
        orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
        orig_port: 46378,
        resp_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
        resp_port: 80,
        proto: 17,
        start_time: fixed_time_nanos().0,
        duration: 1_000_000_000,
        orig_pkts: 1,
        resp_pkts: 1,
        orig_l2_bytes: 100,
        resp_l2_bytes: 200,
        username: "bly".to_string(),
        hostname: "host".to_string(),
        domainname: "domain".to_string(),
        success: "tf".to_string(),
        protocol: "protocol".to_string(),
        origin: CaptureOrigin::default(),
    }
}

fn insert_ntlm_raw_event(store: &RawEventStore<Ntlm>, sensor: &str, timestamp: i64) {
    let mut key = Vec::with_capacity(sensor.len() + 1 + mem::size_of::<i64>());
    key.extend_from_slice(sensor.as_bytes());
    key.push(0);
    key.extend(timestamp.to_be_bytes());

    let ser_ntlm_body = bincode::serialize(&ntlm_body()).unwrap();

    store.append(&key, &ser_ntlm_body).unwrap();
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn ntlm_with_data_giganto_cluster() {
    // given
    let query = r#"
    {
        ntlmRawEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    startTime,
                }
            }
        }
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "ntlmRawEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2026-01-01T00:00:00+00:00",
                            "origAddr": "192.168.4.76",
                            "respAddr": "192.168.1.200",
                            "origPort": 12345,
                            "respPort": 6789,
                            "proto": 6,
                            "startTime": "2026-01-01T00:00:00+00:00",
                            "duration": "1000000000",
                            "origPkts": "1",
                            "respPkts": "1",
                            "origL2Bytes": "100",
                            "respL2Bytes": "200",
                            "username": "john_doe",
                            "hostname": "client_machine",
                            "domainname": "example.com",
                            "success": "true",
                            "protocol": "6",
                            "inputPort": ""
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

    // when
    let res = schema.execute(query).await;

    // then
    assert_eq!(
        res.data.to_string(),
        "{ntlmRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", startTime: \"2026-01-01T00:00:00Z\"}}]}}"
    );

    mock.assert_async().await;
}

#[tokio::test]
async fn kerberos_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.kerberos_store().unwrap();

    let (time1, time2) = fixed_time_nanos();
    insert_kerberos_raw_event(&store, "src 1", time1);
    insert_kerberos_raw_event(&store, "src 1", time2);

    let query = r#"
    {
        kerberosRawEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    startTime,
                    clientTime,
                    serverTime,
                    errorCode,
                    clientRealm,
                    cnameType,
                    cname,
                    realm,
                    snameType,
                    sname,
                    msgType,
                    preauth,
                    reqEtypes,
                    encPartEtype,
                    ticketEtype,
                    respAddr,
                    origPort,
                    respPort,
                    proto,
                    time,
                    duration,
                    origPkts,
                    respPkts,
                    origL2Bytes,
                    respL2Bytes,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{kerberosRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", startTime: \"2026-01-01T00:00:00Z\", \
        clientTime: \"1\", serverTime: \"1\", errorCode: \"1\", clientRealm: \"client_realm\", cnameType: 1, \
        cname: [\"client_name\"], realm: \"realm\", snameType: 1, sname: [\"service_name\"], \
        msgType: 10, preauth: 2, reqEtypes: [18, 17, 23, -135], encPartEtype: null, ticketEtype: null, \
        respAddr: \"192.168.4.76\", origPort: 46378, respPort: 80, proto: 17, time: \"2026-01-01T00:00:00Z\", \
        duration: \"1000000000\", origPkts: \"1\", respPkts: \"1\", origL2Bytes: \"100\", respL2Bytes: \"200\"}}]}}"
    );

    assert_addr_port_boundaries(
        &schema,
        "kerberosRawEvents",
        "src 1",
        "192.168.4.76",
        "192.168.4.77",
        46378,
        46379,
    )
    .await;

    assert_time_boundaries(
        &schema,
        "kerberosRawEvents",
        "src 1",
        "origAddr",
        "\"192.168.4.76\"",
    )
    .await;
}

#[tokio::test]
async fn kerberos_reply_identification_fields() {
    let schema = TestSchema::new();
    let store = schema.db.kerberos_store().unwrap();
    let (time1, _) = fixed_time_nanos();
    insert_raw_event_bytes(
        &store,
        "src 1",
        time1,
        &bincode::serialize(&kerberos_reply_body()).unwrap(),
    );

    let query = r#"
    {
        kerberosRawEvents(filter: { sensor: "src 1" }, first: 1) {
            edges {
                node { msgType, preauth, reqEtypes, encPartEtype, ticketEtype }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    assert_eq!(
        res.data.to_string(),
        "{kerberosRawEvents: {edges: [{node: {msgType: 11, preauth: 2, reqEtypes: [], \
        encPartEtype: 18, ticketEtype: -128}}]}}"
    );
}

#[tokio::test]
async fn kerberos_old_shape_record_is_never_presented() {
    // A record stored before the identification fields were added fails to
    // deserialize. The connection queries handle it as any undecodable
    // record: both the per-protocol query and the union query skip it, so it
    // is never presented with made-up values.
    let schema = TestSchema::new();
    let store = schema.db.kerberos_store().unwrap();
    let (time1, time2) = fixed_time_nanos();
    insert_kerberos_raw_event(&store, "src 1", time1);
    insert_raw_event_bytes(
        &store,
        "src 1",
        time2,
        &old_shape_kerberos_bytes(&kerberos_body()),
    );
    assert!(bincode::deserialize::<Kerberos>(&old_shape_kerberos_bytes(&kerberos_body())).is_err());

    let expected = "{edges: [{node: {time: \"2026-01-01T00:00:00Z\", msgType: 10}}]}";
    for (name, query) in [
        (
            "kerberosRawEvents",
            r#"{ kerberosRawEvents(filter: { sensor: "src 1" }, first: 2) {
                edges { node { time, msgType } } } }"#,
        ),
        (
            "kerberosRawEvents",
            r#"{ kerberosRawEvents(filter: { sensor: "src 1" }, last: 2) {
                edges { node { time, msgType } } } }"#,
        ),
        (
            "networkRawEvents",
            r#"{ networkRawEvents(filter: { sensor: "src 1" }, first: 2) {
                edges { node { ... on KerberosRawEvent { time, msgType } } } } }"#,
        ),
    ] {
        let res = schema.execute(query).await;
        assert!(res.errors.is_empty(), "{query}: {:?}", res.errors);
        assert_eq!(
            res.data.to_string(),
            format!("{{{name}: {expected}}}"),
            "{query}"
        );
    }
}

fn insert_kerberos_raw_event(store: &RawEventStore<Kerberos>, sensor: &str, timestamp: i64) {
    insert_raw_event_bytes(
        store,
        sensor,
        timestamp,
        &bincode::serialize(&kerberos_body()).unwrap(),
    );
}

/// Appends `value` to `store` as the record of `sensor` at `timestamp`.
fn insert_raw_event_bytes<T>(store: &RawEventStore<T>, sensor: &str, timestamp: i64, value: &[u8]) {
    let mut key = Vec::with_capacity(sensor.len() + 1 + mem::size_of::<i64>());
    key.extend_from_slice(sensor.as_bytes());
    key.push(0);
    key.extend(timestamp.to_be_bytes());

    store.append(&key, value).unwrap();
}

/// Returns an AS-REQ record carrying pre-authentication data.
fn kerberos_body() -> Kerberos {
    Kerberos {
        orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
        orig_port: 46378,
        resp_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
        resp_port: 80,
        proto: 17,
        start_time: fixed_time_nanos().0,
        duration: 1_000_000_000,
        orig_pkts: 1,
        resp_pkts: 1,
        orig_l2_bytes: 100,
        resp_l2_bytes: 200,
        client_time: 1,
        server_time: 1,
        error_code: 1,
        client_realm: "client_realm".to_string(),
        cname_type: 1,
        cname: vec!["client_name".to_string()],
        realm: "realm".to_string(),
        sname_type: 1,
        sname: vec!["service_name".to_string()],
        msg_type: 10,
        preauth: 2,
        req_etypes: vec![18, 17, 23, -135],
        enc_part_etype: None,
        ticket_etype: None,
        origin: CaptureOrigin::default(),
    }
}

/// Returns an AS-REP record with both encryption types.
fn kerberos_reply_body() -> Kerberos {
    Kerberos {
        msg_type: 11,
        req_etypes: vec![],
        enc_part_etype: Some(18),
        ticket_etype: Some(-128),
        ..kerberos_body()
    }
}

/// Serializes `body` as a `Kerberos` record stored before the identification
/// fields were added, which ends at `sname`.
fn old_shape_kerberos_bytes(body: &Kerberos) -> Vec<u8> {
    // `msg_type` and `preauth` (1 byte each), an empty `req_etypes` (an 8-byte
    // length) and two `None`s (1 byte each).
    const IDENTIFICATION_BYTES: usize = 12;
    let body = Kerberos {
        req_etypes: vec![],
        enc_part_etype: None,
        ticket_etype: None,
        ..body.clone()
    };
    let mut bytes = bincode::serialize(&body).unwrap();
    bytes.truncate(bytes.len() - IDENTIFICATION_BYTES);
    bytes
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn kerberos_with_data_giganto_cluster() {
    // given
    let query = r#"
    {
        kerberosRawEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    startTime,
                    clientTime,
                    serverTime,
                    errorCode,
                    msgType,
                    preauth,
                    reqEtypes,
                    encPartEtype,
                    ticketEtype,
                }
            }
        }
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "kerberosRawEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2026-01-01T00:00:00+00:00",
                            "origAddr": "192.168.4.76",
                            "respAddr": "192.168.1.200",
                            "origPort": 12345,
                            "respPort": 6789,
                            "proto": 17,
                            "startTime": "2026-01-01T00:00:00+00:00",
                            "duration": "1000000000",
                            "origPkts": "1",
                            "respPkts": "1",
                            "origL2Bytes": "100",
                            "respL2Bytes": "200",
                            "clientTime": "123456789",
                            "serverTime": "987654321",
                            "errorCode": "0",
                            "clientRealm": "client_realm",
                            "cnameType": 1,
                            "cname": [
                                "john_doe"
                            ],
                            "realm": "example.com",
                            "snameType": 2,
                            "sname": [
                                "service_name_1",
                                "service_name_2"
                            ],
                            "msgType": 12,
                            "preauth": 0,
                            "reqEtypes": [18, -135],
                            "encPartEtype": null,
                            "ticketEtype": 23,
                            "inputPort": ""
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

    // when
    let res = schema.execute(query).await;

    // then
    assert_eq!(
        res.data.to_string(),
        "{kerberosRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", startTime: \
        \"2026-01-01T00:00:00Z\", clientTime: \"123456789\", serverTime: \
        \"987654321\", errorCode: \"0\", msgType: 12, preauth: 0, reqEtypes: [18, -135], \
        encPartEtype: null, ticketEtype: 23}}]}}"
    );

    mock.assert_async().await;
}

#[tokio::test]
async fn ssh_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.ssh_store().unwrap();

    let (time1, time2) = fixed_time_nanos();
    insert_ssh_raw_event(&store, "src 1", time1);
    insert_ssh_raw_event(&store, "src 1", time2);

    let query = r#"
    {
        sshRawEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    startTime,
                    client,
                    server,
                    cipherAlg,
                    macAlg,
                    compressionAlg,
                    kexAlg,
                    hostKeyAlg,
                    hasshAlgorithms,
                    hassh,
                    hasshServerAlgorithms,
                    hasshServer,
                    clientShka,
                    serverShka,
                    respAddr,
                    origPort,
                    respPort,
                    proto,
                    time,
                    duration,
                    origPkts,
                    respPkts,
                    origL2Bytes,
                    respL2Bytes,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{sshRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", startTime: \"2026-01-01T00:00:00Z\", \
        client: \"client\", server: \"server\", cipherAlg: \"cipher_alg\", macAlg: \"mac_alg\", \
        compressionAlg: \"compression_alg\", kexAlg: \"kex_alg\", hostKeyAlg: \"host_key_alg\", \
        hasshAlgorithms: \"hassh_algorithms\", hassh: \"hassh\", hasshServerAlgorithms: \"hassh_server_algorithms\", \
        hasshServer: \"hassh_server\", clientShka: \"client_shka\", serverShka: \"server_shka\", \
        respAddr: \"192.168.4.76\", origPort: 46378, respPort: 80, proto: 17, time: \"2026-01-01T00:00:00Z\", \
        duration: \"1000000000\", origPkts: \"1\", respPkts: \"1\", origL2Bytes: \"100\", respL2Bytes: \"200\"}}]}}"
    );

    assert_addr_port_boundaries(
        &schema,
        "sshRawEvents",
        "src 1",
        "192.168.4.76",
        "192.168.4.77",
        46378,
        46379,
    )
    .await;

    assert_time_boundaries(
        &schema,
        "sshRawEvents",
        "src 1",
        "origAddr",
        "\"192.168.4.76\"",
    )
    .await;
}

fn ssh_body() -> Ssh {
    Ssh {
        orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
        orig_port: 46378,
        resp_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
        resp_port: 80,
        proto: 17,
        start_time: fixed_time_nanos().0,
        duration: 1_000_000_000,
        orig_pkts: 1,
        resp_pkts: 1,
        orig_l2_bytes: 100,
        resp_l2_bytes: 200,
        client: "client".to_string(),
        server: "server".to_string(),
        cipher_alg: "cipher_alg".to_string(),
        mac_alg: "mac_alg".to_string(),
        compression_alg: "compression_alg".to_string(),
        kex_alg: "kex_alg".to_string(),
        host_key_alg: "host_key_alg".to_string(),
        hassh_algorithms: "hassh_algorithms".to_string(),
        hassh: "hassh".to_string(),
        hassh_server_algorithms: "hassh_server_algorithms".to_string(),
        hassh_server: "hassh_server".to_string(),
        client_shka: "client_shka".to_string(),
        server_shka: "server_shka".to_string(),
        origin: CaptureOrigin::default(),
    }
}

fn insert_ssh_raw_event(store: &RawEventStore<Ssh>, sensor: &str, timestamp: i64) {
    let mut key = Vec::with_capacity(sensor.len() + 1 + mem::size_of::<i64>());
    key.extend_from_slice(sensor.as_bytes());
    key.push(0);
    key.extend(timestamp.to_be_bytes());

    let ser_ssh_body = bincode::serialize(&ssh_body()).unwrap();

    store.append(&key, &ser_ssh_body).unwrap();
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn ssh_with_data_giganto_cluster() {
    // given
    let query = r#"
    {
        sshRawEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    startTime,
                }
            }
        }
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "sshRawEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2026-01-01T00:00:00+00:00",
                            "origAddr": "192.168.4.76",
                            "respAddr": "192.168.4.76",
                            "origPort": 22,
                            "respPort": 54321,
                            "proto": 6,
                            "startTime": "2026-01-01T00:00:00+00:00",
                            "duration": "1000000000",
                            "origPkts": "1",
                            "respPkts": "1",
                            "origL2Bytes": "100",
                            "respL2Bytes": "200",
                            "client": "ssh_client",
                            "server": "ssh_server",
                            "cipherAlg": "aes256-ctr",
                            "macAlg": "hmac-sha2-256",
                            "compressionAlg": "none",
                            "kexAlg": "diffie-hellman-group14-sha1",
                            "hostKeyAlg": "ssh-rsa",
                            "hasshAlgorithms": "hassh_algorithms",
                            "hassh": "hassh",
                            "hasshServerAlgorithms": "hassh_server_algorithms",
                            "hasshServer": "hassh_server",
                            "clientShka": "client_shka",
                            "serverShka": "server_shka",
                            "inputPort": ""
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

    // when
    let res = schema.execute(query).await;

    // then
    assert_eq!(
        res.data.to_string(),
        "{sshRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", startTime: \"2026-01-01T00:00:00Z\"}}]}}"
    );

    mock.assert_async().await;
}

#[tokio::test]
async fn dce_rpc_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.dce_rpc_store().unwrap();

    let (time1, time2) = fixed_time_nanos();
    insert_dce_rpc_raw_event(&store, "src 1", time1);
    insert_dce_rpc_raw_event(&store, "src 1", time2);

    let query = r#"
    {
        dceRpcRawEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    startTime,
                    context {
                        id,
                        abstractSyntax,
                        abstractMajor,
                        abstractMinor,
                        transferSyntax,
                        transferMajor,
                        transferMinor,
                        acceptance,
                        reason,
                    },
                    request,
                    respAddr,
                    origPort,
                    respPort,
                    proto,
                    time,
                    duration,
                    origPkts,
                    respPkts,
                    origL2Bytes,
                    respL2Bytes,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{dceRpcRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", startTime: \"2026-01-01T00:00:00Z\", \
        context: [{id: 0, abstractSyntax: \"00000000000000000000000000000000\", abstractMajor: 0, abstractMinor: 0, \
        transferSyntax: \"00000000000000000000000000000000\", transferMajor: 0, transferMinor: 0, acceptance: 0, \
        reason: 0}], request: [\"request_op\"], \
        respAddr: \"192.168.4.76\", origPort: 46378, respPort: 80, proto: 17, time: \"2026-01-01T00:00:00Z\", \
        duration: \"1000000000\", origPkts: \"1\", respPkts: \"1\", origL2Bytes: \"100\", respL2Bytes: \"200\"}}]}}"
    );

    assert_addr_port_boundaries(
        &schema,
        "dceRpcRawEvents",
        "src 1",
        "192.168.4.76",
        "192.168.4.77",
        46378,
        46379,
    )
    .await;

    assert_time_boundaries(
        &schema,
        "dceRpcRawEvents",
        "src 1",
        "origAddr",
        "\"192.168.4.76\"",
    )
    .await;
}

pub(crate) fn dce_rpc_body() -> DceRpc {
    DceRpc {
        pipe: String::new(),
        session_id: 0,
        fid: [0; 16],
        server_guid: [0; 16],
        orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
        orig_port: 46378,
        resp_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
        resp_port: 80,
        proto: 17,
        start_time: fixed_time_nanos().0,
        duration: 1_000_000_000,
        orig_pkts: 1,
        resp_pkts: 1,
        orig_l2_bytes: 100,
        resp_l2_bytes: 200,
        context: vec![DceRpcContext::default()],
        request: vec!["request_op".to_string()],
        omitted_contexts: 0,
        omitted_requests: 0,
        origin: CaptureOrigin::default(),
    }
}

fn insert_dce_rpc_raw_event(store: &RawEventStore<DceRpc>, sensor: &str, timestamp: i64) {
    let mut key = Vec::with_capacity(sensor.len() + 1 + mem::size_of::<i64>());
    key.extend_from_slice(sensor.as_bytes());
    key.push(0);
    key.extend(timestamp.to_be_bytes());

    let ser_dce_rpc_body = bincode::serialize(&dce_rpc_body()).unwrap();

    store.append(&key, &ser_dce_rpc_body).unwrap();
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn dce_rpc_with_data_giganto_cluster() {
    // given
    let query = r#"
    {
        dceRpcRawEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    startTime,
                    request,
                }
            }
        }
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "dceRpcRawEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2026-01-01T00:00:00+00:00",
                            "origAddr": "192.168.4.76",
                            "respAddr": "192.168.4.76",
                            "origPort": 135,
                            "respPort": 54321,
                            "proto": 6,
                            "startTime": "2026-01-01T00:00:00+00:00",
                            "duration": "1000000000",
                            "origPkts": "1",
                            "respPkts": "1",
                            "origL2Bytes": "100",
                            "respL2Bytes": "200",
                            "context": [],
                            "request": ["request_op"],
                            "omittedContexts": "0",
                            "omittedRequests": "0",
                            "pipe": "",
                            "sessionId": "0",
                            "fid": "00000000000000000000000000000000",
                            "serverGuid": "00000000000000000000000000000000",
                            "inputPort": ""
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

    // when
    let res = schema.execute(query).await;

    // then
    assert_eq!(
        res.data.to_string(),
        "{dceRpcRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", startTime: \"2026-01-01T00:00:00Z\", request: [\"request_op\"]}}]}}"
    );
    mock.assert_async().await;
}

#[tokio::test]
async fn ftp_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.ftp_store().unwrap();

    let (time1, time2) = fixed_time_nanos();
    insert_ftp_raw_event(&store, "src 1", time1);
    insert_ftp_raw_event(&store, "src 1", time2);

    let query = r#"
    {
        ftpRawEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    startTime,
                    user,
                    password,
                    commands {
                        command,
                        replyCode,
                        replyMsg,
                        dataPassive,
                        dataOrigAddr,
                        dataRespAddr,
                        dataRespPort,
                        file,
                        fileSize,
                        fileId,
                    },
                    respAddr,
                    origPort,
                    respPort,
                    proto,
                    time,
                    duration,
                    origPkts,
                    respPkts,
                    origL2Bytes,
                    respL2Bytes,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{ftpRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", startTime: \"2026-01-01T00:00:00Z\", \
        user: \"cluml\", password: \"aice\", commands: [{command: \"command\", replyCode: \"500\", \
        replyMsg: \"reply_message\", dataPassive: false, dataOrigAddr: \"192.168.4.76\", \
        dataRespAddr: \"31.3.245.133\", dataRespPort: 80, file: \"ftp_file\", fileSize: \"100\", \
        fileId: \"1\"}], respAddr: \"31.3.245.133\", origPort: 46378, respPort: 80, proto: 17, \
        time: \"2026-01-01T00:00:00Z\", duration: \"1000000000\", origPkts: \"1\", respPkts: \"1\", \
        origL2Bytes: \"100\", respL2Bytes: \"200\"}}]}}"
    );

    assert_addr_port_boundaries(
        &schema,
        "ftpRawEvents",
        "src 1",
        "192.168.4.76",
        "192.168.4.77",
        46378,
        46379,
    )
    .await;

    assert_time_boundaries(
        &schema,
        "ftpRawEvents",
        "src 1",
        "origAddr",
        "\"192.168.4.76\"",
    )
    .await;
}

pub(crate) fn ftp_body() -> Ftp {
    Ftp {
        orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
        orig_port: 46378,
        resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
        resp_port: 80,
        proto: 17,
        start_time: fixed_time_nanos().0,
        duration: 1_000_000_000,
        orig_pkts: 1,
        resp_pkts: 1,
        orig_l2_bytes: 100,
        resp_l2_bytes: 200,
        user: "cluml".to_string(),
        password: "aice".to_string(),
        commands: vec![FtpCommand {
            command: "command".to_string(),
            reply_code: "500".to_string(),
            reply_msg: "reply_message".to_string(),
            data_passive: false,
            data_orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
            data_resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
            data_resp_port: 80,
            file: "ftp_file".to_string(),
            file_size: 100,
            file_id: "1".to_string(),
            time: 0,
            file_sha256: String::new(),
            user: String::new(),
        }],
        part: 1,
        logins: Vec::new(),
        omitted_logins: 0,
        origin: CaptureOrigin::default(),
    }
}

fn insert_ftp_raw_event(store: &RawEventStore<Ftp>, sensor: &str, timestamp: i64) {
    let mut key = Vec::with_capacity(sensor.len() + 1 + mem::size_of::<i64>());
    key.extend_from_slice(sensor.as_bytes());
    key.push(0);
    key.extend(timestamp.to_be_bytes());

    let ser_ftp_body = bincode::serialize(&ftp_body()).unwrap();

    store.append(&key, &ser_ftp_body).unwrap();
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn ftp_with_data_giganto_cluster() {
    // given
    let query = r#"
    {
        ftpRawEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    startTime,
                    commands {
                        fileSize,
                    }
                    logins {
                        time,
                        user,
                        replyCode,
                    }
                    omittedLogins,
                }
            }
        }
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "ftpRawEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2026-01-01T00:00:00+00:00",
                            "origAddr": "192.168.4.76",
                            "respAddr": "192.168.4.76",
                            "origPort": 21,
                            "respPort": 12345,
                            "proto": 6,
                            "startTime": "2026-01-01T00:00:00+00:00",
                            "duration": "1000000000",
                            "origPkts": "1",
                            "respPkts": "1",
                            "origL2Bytes": "100",
                            "respL2Bytes": "200",
                            "user": "example_user",
                            "password": "example_password",
                            "commands": [
                                {
                                    "command": "example_command",
                                    "replyCode": "200",
                                    "replyMsg": "Command OK",
                                    "dataPassive": true,
                                    "dataOrigAddr": "192.168.4.76",
                                    "dataRespAddr": "192.168.4.76",
                                    "dataRespPort": 54321,
                                    "file": "example_file.txt",
                                    "fileSize": "1024",
                                    "fileId": "123456789",
                            "time": "1970-01-01T00:00:00Z", "fileSha256": "", "user": ""
                                }
                            ],
                            "logins": [
                                {"time": "2026-01-01T00:00:00Z", "user": "a", "replyCode": "230"}
                            ],
                            "omittedLogins": "18446744073709551615",
                            "part": "1",
                            "inputPort": ""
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

    // when
    let res = schema.execute(query).await;

    // then
    assert_eq!(
        res.data.to_string(),
        "{ftpRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", startTime: \
        \"2026-01-01T00:00:00Z\", commands: [{fileSize: \"1024\"}], logins: [{time: \
        \"2026-01-01T00:00:00Z\", user: \"a\", replyCode: \"230\"}], omittedLogins: \
        \"18446744073709551615\"}}]}}"
    );

    mock.assert_async().await;
}

#[tokio::test]
async fn mqtt_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.mqtt_store().unwrap();

    let (time1, time2) = fixed_time_nanos();
    insert_mqtt_raw_event(&store, "src 1", time1);
    insert_mqtt_raw_event(&store, "src 1", time2);

    let query = r#"
    {
        mqttRawEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    startTime,
                    protocol,
                    version,
                    clientId,
                    connackReason,
                    subscribe,
                    subackReason,
                    respAddr,
                    origPort,
                    respPort,
                    proto,
                    time,
                    duration,
                    origPkts,
                    respPkts,
                    origL2Bytes,
                    respL2Bytes,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{mqttRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", startTime: \"2026-01-01T00:00:00Z\", \
        protocol: \"protocol\", version: 1, clientId: \"1\", connackReason: 1, subscribe: [\"subscribe\"], \
        subackReason: [1], respAddr: \"31.3.245.133\", origPort: 46378, respPort: 80, proto: 17, \
        time: \"2026-01-01T00:00:00Z\", duration: \"1000000000\", origPkts: \"1\", respPkts: \"1\", \
        origL2Bytes: \"100\", respL2Bytes: \"200\"}}]}}"
    );

    assert_addr_port_boundaries(
        &schema,
        "mqttRawEvents",
        "src 1",
        "192.168.4.76",
        "192.168.4.77",
        46378,
        46379,
    )
    .await;

    assert_time_boundaries(
        &schema,
        "mqttRawEvents",
        "src 1",
        "origAddr",
        "\"192.168.4.76\"",
    )
    .await;
}

pub(crate) fn mqtt_body() -> Mqtt {
    Mqtt {
        orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
        orig_port: 46378,
        resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
        resp_port: 80,
        proto: 17,
        start_time: fixed_time_nanos().0,
        duration: 1_000_000_000,
        orig_pkts: 1,
        resp_pkts: 1,
        orig_l2_bytes: 100,
        resp_l2_bytes: 200,
        protocol: "protocol".to_string(),
        version: 1,
        client_id: "1".to_string(),
        connack_reason: 1,
        subscribe: vec!["subscribe".to_string()],
        suback_reason: vec![1],
        omitted_subscriptions: 0,
        origin: CaptureOrigin::default(),
    }
}

fn insert_mqtt_raw_event(store: &RawEventStore<Mqtt>, sensor: &str, timestamp: i64) {
    let mut key = Vec::with_capacity(sensor.len() + 1 + mem::size_of::<i64>());
    key.extend_from_slice(sensor.as_bytes());
    key.push(0);
    key.extend(timestamp.to_be_bytes());

    let ser_mqtt_body = bincode::serialize(&mqtt_body()).unwrap();

    store.append(&key, &ser_mqtt_body).unwrap();
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn mqtt_with_data_giganto_cluster() {
    // given

    let query = r#"
    {
        mqttRawEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    startTime,
                }
            }
        }
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "mqttRawEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2026-01-01T00:00:00+00:00",
                            "origAddr": "192.168.4.76",
                            "respAddr": "192.168.4.76",
                            "origPort": 1883,
                            "respPort": 5678,
                            "proto": 6,
                            "startTime": "2026-01-01T00:00:00+00:00",
                            "duration": "1000000000",
                            "origPkts": "1",
                            "respPkts": "1",
                            "origL2Bytes": "100",
                            "respL2Bytes": "200",
                            "protocol": "MQTT",
                            "version": 4,
                            "clientId": "example_client_id",
                            "connackReason": 0,
                            "subscribe": [
                                "topic/example"
                            ],
                            "subackReason": [
                                0
                            ],
                            "omittedSubscriptions": "0",
                            "inputPort": ""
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

    // when
    let res = schema.execute(query).await;

    // then
    assert_eq!(
        res.data.to_string(),
        "{mqttRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", startTime: \"2026-01-01T00:00:00Z\"}}]}}"
    );

    mock.assert_async().await;
}

#[tokio::test]
async fn ldap_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.ldap_store().unwrap();

    let (time1, time2) = fixed_time_nanos();
    insert_ldap_raw_event(&store, "src 1", time1);
    insert_ldap_raw_event(&store, "src 1", time2);

    let query = r#"
    {
        ldapRawEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    startTime,
                    messageId,
                    version,
                    opcode,
                    result,
                    diagnosticMessage,
                    object,
                    argument,
                    respAddr,
                    origPort,
                    respPort,
                    proto,
                    time,
                    duration,
                    origPkts,
                    respPkts,
                    origL2Bytes,
                    respL2Bytes,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{ldapRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", startTime: \"2026-01-01T00:00:00Z\", \
        messageId: \"1\", version: 1, opcode: [\"opcode\"], result: [\"result\"], diagnosticMessage: [], \
        object: [], argument: [], respAddr: \"31.3.245.133\", origPort: 46378, respPort: 80, proto: 17, \
        time: \"2026-01-01T00:00:00Z\", duration: \"1000000000\", origPkts: \"1\", respPkts: \"1\", \
        origL2Bytes: \"100\", respL2Bytes: \"200\"}}]}}"
    );

    assert_addr_port_boundaries(
        &schema,
        "ldapRawEvents",
        "src 1",
        "192.168.4.76",
        "192.168.4.77",
        46378,
        46379,
    )
    .await;

    assert_time_boundaries(
        &schema,
        "ldapRawEvents",
        "src 1",
        "origAddr",
        "\"192.168.4.76\"",
    )
    .await;
}

pub(crate) fn ldap_body() -> Ldap {
    Ldap {
        orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
        orig_port: 46378,
        resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
        resp_port: 80,
        proto: 17,
        start_time: fixed_time_nanos().0,
        duration: 1_000_000_000,
        orig_pkts: 1,
        resp_pkts: 1,
        orig_l2_bytes: 100,
        resp_l2_bytes: 200,
        message_id: 1,
        version: 1,
        opcode: vec!["opcode".to_string()],
        result: vec!["result".to_string()],
        diagnostic_message: Vec::new(),
        object: Vec::new(),
        argument: Vec::new(),
        times: Vec::new(),
        omitted_operations: 0,
        origin: CaptureOrigin::default(),
    }
}

fn insert_ldap_raw_event(store: &RawEventStore<Ldap>, sensor: &str, timestamp: i64) {
    let mut key = Vec::with_capacity(sensor.len() + 1 + mem::size_of::<i64>());
    key.extend_from_slice(sensor.as_bytes());
    key.push(0);
    key.extend(timestamp.to_be_bytes());

    let ser_ldap_body = bincode::serialize(&ldap_body()).unwrap();

    store.append(&key, &ser_ldap_body).unwrap();
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn ldap_with_data_giganto_cluster() {
    // given
    let query = r#"
    {
        ldapRawEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    startTime,
                    messageId,
                }
            }
        }
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "ldapRawEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2026-01-01T00:00:00+00:00",
                            "origAddr": "192.168.4.76",
                            "respAddr": "192.168.4.76",
                            "origPort": 389,
                            "respPort": 636,
                            "proto": 6,
                            "startTime": "2026-01-01T00:00:00+00:00",
                            "duration": "1000000000",
                            "origPkts": "1",
                            "respPkts": "1",
                            "origL2Bytes": "100",
                            "respL2Bytes": "200",
                            "messageId": "123",
                            "version": 3,
                            "opcode": [
                                "bind",
                                "search"
                            ],
                            "result": [
                                "success",
                                "noSuchObject"
                            ],
                            "diagnosticMessage": [
                                "",
                                "Object not found"
                            ],
                            "object": [
                                "CN=John Doe",
                                "OU=Users"
                            ],
                            "argument": [
                                "username",
                                "(&(objectClass=user)(sAMAccountName=jdoe))"
                            ],
                            "inputPort": "", "times": [], "omittedOperations": "0"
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

    // when
    let res = schema.execute(query).await;

    // then
    assert_eq!(
        res.data.to_string(),
        "{ldapRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", startTime: \"2026-01-01T00:00:00Z\", messageId: \"123\"}}]}}"
    );

    mock.assert_async().await;
}

#[tokio::test]
async fn tls_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.tls_store().unwrap();

    let (time1, time2) = fixed_time_nanos();
    insert_tls_raw_event(&store, "src 1", time1);
    insert_tls_raw_event(&store, "src 1", time2);

    let query = r#"
    {
        tlsRawEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    startTime,
                    serverName,
                    alpnProtocol,
                    ja3,
                    version,
                    clientCipherSuites,
                    clientExtensions,
                    cipher,
                    extensions,
                    ja3S,
                    serial,
                    subjectCountry,
                    subjectOrgName,
                    subjectCommonName,
                    validityNotBefore,
                    validityNotAfter,
                    subjectAltName,
                    issuerCountry,
                    issuerOrgName,
                    issuerOrgUnitName,
                    issuerCommonName,
                    lastAlert,
                    respAddr,
                    origPort,
                    respPort,
                    proto,
                    time,
                    duration,
                    origPkts,
                    respPkts,
                    origL2Bytes,
                    respL2Bytes,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{tlsRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", startTime: \"2026-01-01T00:00:00Z\", \
        serverName: \"server_name\", alpnProtocol: \"alpn_protocol\", ja3: \"ja3\", version: \"version\", \
        clientCipherSuites: [771, 769, 770], clientExtensions: [0, 1, 2], cipher: 10, extensions: [0, 1], \
        ja3S: \"ja3s\", serial: \"serial\", subjectCountry: \"sub_country\", subjectOrgName: \"sub_org\", \
        subjectCommonName: \"sub_comm\", validityNotBefore: \"11\", validityNotAfter: \"12\", \
        subjectAltName: \"sub_alt\", issuerCountry: \"issuer_country\", issuerOrgName: \"issuer_org\", \
        issuerOrgUnitName: \"issuer_org_unit\", issuerCommonName: \"issuer_comm\", lastAlert: 13, \
        respAddr: \"31.3.245.133\", origPort: 46378, respPort: 80, proto: 17, \
        time: \"2026-01-01T00:00:00Z\", duration: \"1000000000\", origPkts: \"1\", respPkts: \"1\", \
        origL2Bytes: \"100\", respL2Bytes: \"200\"}}]}}"
    );

    assert_addr_port_boundaries(
        &schema,
        "tlsRawEvents",
        "src 1",
        "192.168.4.76",
        "192.168.4.77",
        46378,
        46379,
    )
    .await;

    assert_time_boundaries(
        &schema,
        "tlsRawEvents",
        "src 1",
        "origAddr",
        "\"192.168.4.76\"",
    )
    .await;
}

fn tls_body() -> Tls {
    Tls {
        orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
        orig_port: 46378,
        resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
        resp_port: 80,
        proto: 17,
        start_time: fixed_time_nanos().0,
        duration: 1_000_000_000,
        orig_pkts: 1,
        resp_pkts: 1,
        orig_l2_bytes: 100,
        resp_l2_bytes: 200,
        server_name: "server_name".to_string(),
        alpn_protocol: "alpn_protocol".to_string(),
        ja3: "ja3".to_string(),
        version: "version".to_string(),
        client_cipher_suites: vec![771, 769, 770],
        client_extensions: vec![0, 1, 2],
        cipher: 10,
        extensions: vec![0, 1],
        ja3s: "ja3s".to_string(),
        serial: "serial".to_string(),
        subject_country: "sub_country".to_string(),
        subject_org_name: "sub_org".to_string(),
        subject_common_name: "sub_comm".to_string(),
        validity_not_before: 11,
        validity_not_after: 12,
        subject_alt_name: "sub_alt".to_string(),
        issuer_country: "issuer_country".to_string(),
        issuer_org_name: "issuer_org".to_string(),
        issuer_org_unit_name: "issuer_org_unit".to_string(),
        issuer_common_name: "issuer_comm".to_string(),
        last_alert: 13,
        ja4: String::new(),
        origin: CaptureOrigin::default(),
    }
}

fn insert_tls_raw_event(store: &RawEventStore<Tls>, sensor: &str, timestamp: i64) {
    let mut key = Vec::with_capacity(sensor.len() + 1 + mem::size_of::<i64>());
    key.extend_from_slice(sensor.as_bytes());
    key.push(0);
    key.extend(timestamp.to_be_bytes());

    let ser_tls_body = bincode::serialize(&tls_body()).unwrap();

    store.append(&key, &ser_tls_body).unwrap();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
#[cfg(feature = "cluster")]
async fn tls_with_data_giganto_cluster() {
    // given
    let query = r#"
    {
        tlsRawEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    startTime,
                    validityNotBefore,
                    validityNotAfter,
                }
            }
        }
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "tlsRawEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2026-01-01T00:00:00+00:00",
                            "origAddr": "192.168.4.76",
                            "respAddr": "192.168.4.76",
                            "origPort": 443,
                            "respPort": 54321,
                            "proto": 6,
                            "startTime": "2026-01-01T00:00:00+00:00",
                            "duration": "1000000000",
                            "origPkts": "1",
                            "respPkts": "1",
                            "origL2Bytes": "100",
                            "respL2Bytes": "200",
                            "serverName": "example.com",
                            "alpnProtocol": "h2",
                            "ja3": "aabbccddeeff",
                            "version": "TLSv1.2",
                            "clientCipherSuites": [
                                771,
                                769,
                                770
                            ],
                            "clientExtensions": [
                                0,
                                1,
                                2
                            ],
                            "cipher": 256,
                            "extensions": [
                                0,
                                1
                            ],
                            "ja3S": "1122334455",
                            "serial": "1234567890",
                            "subjectCountry": "US",
                            "subjectOrgName": "Organization",
                            "subjectCommonName": "CommonName",
                            "validityNotBefore": "1637076000",
                            "validityNotAfter": "1668612000",
                            "subjectAltName": "www.example.com",
                            "issuerCountry": "CA",
                            "issuerOrgName": "IssuerOrg",
                            "issuerOrgUnitName": "IssuerUnit",
                            "issuerCommonName": "IssuerCommon",
                            "lastAlert": 789012345,
                            "inputPort": "", "ja4": ""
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

    // when
    let res = schema.execute(query).await;

    // then
    assert_eq!(
        res.data.to_string(),
        "{tlsRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", startTime: \
        \"2026-01-01T00:00:00Z\", validityNotBefore: \
        \"1637076000\", validityNotAfter: \"1668612000\"}}]}}"
    );

    mock.assert_async().await;
}

#[tokio::test]
async fn smb_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.smb_store().unwrap();

    let (time1, time2) = fixed_time_nanos();
    insert_smb_raw_event(&store, "src 1", time1);
    insert_smb_raw_event(&store, "src 1", time2);

    let query = r#"
    {
        smbRawEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    startTime,
                    command,
                    path,
                    service,
                    fileName,
                    fileSize,
                    resourceType,
                    fid,
                    createTime,
                    accessTime,
                    writeTime,
                    changeTime,
                    respAddr,
                    origPort,
                    respPort,
                    proto,
                    time,
                    duration,
                    origPkts,
                    respPkts,
                    origL2Bytes,
                    respL2Bytes,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{smbRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", startTime: \"2026-01-01T00:00:00Z\", \
        command: 0, path: \"something/path\", service: \"service\", fileName: \"fine_name\", fileSize: \"10\", \
        resourceType: 20, fid: \"1e000000000000000000000000000000\", createTime: \"10000000\", accessTime: \"20000000\", writeTime: \"10000000\", \
        changeTime: \"20000000\", respAddr: \"31.3.245.133\", origPort: 46378, respPort: 80, proto: 17, \
        time: \"2026-01-01T00:00:00Z\", duration: \"1000000000\", origPkts: \"1\", respPkts: \"1\", \
        origL2Bytes: \"100\", respL2Bytes: \"200\"}}]}}"
    );

    assert_addr_port_boundaries(
        &schema,
        "smbRawEvents",
        "src 1",
        "192.168.4.76",
        "192.168.4.77",
        46378,
        46379,
    )
    .await;

    assert_time_boundaries(
        &schema,
        "smbRawEvents",
        "src 1",
        "origAddr",
        "\"192.168.4.76\"",
    )
    .await;
}

fn smb_body() -> Smb {
    Smb {
        min_write_offset: u64::MAX,
        set_file_size: u64::MAX,
        rename_replaces: false,
        create_options: 0,
        file_attributes: 0,
        server_flags: 0,
        orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
        orig_port: 46378,
        resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
        resp_port: 80,
        proto: 17,
        start_time: fixed_time_nanos().0,
        duration: 1_000_000_000,
        orig_pkts: 1,
        resp_pkts: 1,
        orig_l2_bytes: 100,
        resp_l2_bytes: 200,
        command: 0,
        path: "something/path".to_string(),
        service: "service".to_string(),
        file_name: "fine_name".to_string(),
        file_size: 10,
        resource_type: 20,
        fid: [0x1e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        create_time: 10_000_000,
        access_time: 20_000_000,
        write_time: 10_000_000,
        change_time: 20_000_000,
        dialect: 0,
        status: u32::MAX,
        session_id: 0,
        tree_id: 0,
        user: String::new(),
        domain: String::new(),
        desired_access: 0,
        create_disposition: 0,
        create_action: u32::MAX,
        read_bytes: 0,
        write_bytes: 0,
        new_file_name: String::new(),
        deleted: false,
        encrypted: false,
        continued: false,
        previous_session_id: 0,
        server_guid: [0; 16],
        origin: CaptureOrigin::default(),
    }
}

fn insert_smb_raw_event(store: &RawEventStore<Smb>, sensor: &str, timestamp: i64) {
    let mut key = Vec::with_capacity(sensor.len() + 1 + mem::size_of::<i64>());
    key.extend_from_slice(sensor.as_bytes());
    key.push(0);
    key.extend(timestamp.to_be_bytes());

    let ser_smb_body = bincode::serialize(&smb_body()).unwrap();

    store.append(&key, &ser_smb_body).unwrap();
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn smb_with_data_giganto_cluster() {
    // given
    let query = r#"
    {
        smbRawEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    startTime,
                    fileSize,
                    createTime,
                    accessTime,
                    writeTime,
                    changeTime,
                }
            }
        }
    }"#;
    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "smbRawEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2026-01-01T00:00:00+00:00",
                            "origAddr": "192.168.4.76",
                            "respAddr": "192.168.4.77",
                            "origPort": 445,
                            "respPort": 12345,
                            "proto": 6,
                            "startTime": "2026-01-01T00:00:00+00:00",
                            "duration": "1000000000",
                            "origPkts": "1",
                            "respPkts": "1",
                            "origL2Bytes": "100",
                            "respL2Bytes": "200",
                            "command": 1,
                            "path": "\\share\\folder\\file.txt",
                            "service": "IPC",
                            "fileName": "file.txt",
                            "fileSize": "1024",
                            "resourceType": 1,
                            "fid": "7b000000000000000000000000000000",
                            "createTime": "1609459200",
                            "accessTime": "1637076000",
                            "writeTime": "1668612000",
                            "changeTime": "1700148000",
                            "inputPort": "", "dialect": 0, "status": "4294967295", "sessionId": "0", "treeId": "0", "user": "", "domain": "", "desiredAccess": "0", "createDisposition": "0", "createAction": "4294967295", "readBytes": "0", "writeBytes": "0", "newFileName": "", "deleted": false, "encrypted": false, "continued": false, "previousSessionId": "0", "serverGuid": "00000000000000000000000000000000",
                            "minWriteOffset": "18446744073709551615",
                            "setFileSize": "18446744073709551615",
                            "renameReplaces": false,
                            "createOptions": "0",
                            "fileAttributes": "0",
                            "serverFlags": "0"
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

    // when
    let res = schema.execute(query).await;

    // then
    assert_eq!(
        res.data.to_string(),
        "{smbRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", startTime: \
        \"2026-01-01T00:00:00Z\", fileSize: \"1024\", createTime: \
        \"1609459200\", accessTime: \"1637076000\", writeTime: \"1668612000\", \
        changeTime: \"1700148000\"}}]}}"
    );

    mock.assert_async().await;
}

#[tokio::test]
async fn nfs_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.nfs_store().unwrap();

    let (time1, time2) = fixed_time_nanos();
    insert_nfs_raw_event(&store, "src 1", time1);
    insert_nfs_raw_event(&store, "src 1", time2);

    let query = r#"
    {
        nfsRawEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    startTime,
                    readFiles,
                    writeFiles,
                    respAddr,
                    origPort,
                    respPort,
                    proto,
                    time,
                    duration,
                    origPkts,
                    respPkts,
                    origL2Bytes,
                    respL2Bytes,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{nfsRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", startTime: \"2026-01-01T00:00:00Z\", \
        readFiles: [], writeFiles: [], respAddr: \"31.3.245.133\", origPort: 46378, respPort: 80, proto: 17, \
        time: \"2026-01-01T00:00:00Z\", duration: \"1000000000\", origPkts: \"1\", respPkts: \"1\", \
        origL2Bytes: \"100\", respL2Bytes: \"200\"}}]}}"
    );

    assert_addr_port_boundaries(
        &schema,
        "nfsRawEvents",
        "src 1",
        "192.168.4.76",
        "192.168.4.77",
        46378,
        46379,
    )
    .await;

    assert_time_boundaries(
        &schema,
        "nfsRawEvents",
        "src 1",
        "origAddr",
        "\"192.168.4.76\"",
    )
    .await;
}

pub(crate) fn nfs_body() -> Nfs {
    Nfs {
        orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
        orig_port: 46378,
        resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
        resp_port: 80,
        proto: 17,
        start_time: fixed_time_nanos().0,
        duration: 1_000_000_000,
        orig_pkts: 1,
        resp_pkts: 1,
        orig_l2_bytes: 100,
        resp_l2_bytes: 200,
        read_files: vec![],
        write_files: vec![],
        part: 1,
        origin: CaptureOrigin::default(),
    }
}

fn insert_nfs_raw_event(store: &RawEventStore<Nfs>, sensor: &str, timestamp: i64) {
    let mut key = Vec::with_capacity(sensor.len() + 1 + mem::size_of::<i64>());
    key.extend_from_slice(sensor.as_bytes());
    key.push(0);
    key.extend(timestamp.to_be_bytes());

    let ser_nfs_body = bincode::serialize(&nfs_body()).unwrap();

    store.append(&key, &ser_nfs_body).unwrap();
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn nfs_with_data_giganto_cluster() {
    // given
    let query = r#"
    {
        nfsRawEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    startTime,
                }
            }
        }
    }"#;
    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "nfsRawEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2026-01-01T00:00:00+00:00",
                            "origAddr": "192.168.4.76",
                            "respAddr": "192.168.4.76",
                            "origPort": 2049,
                            "respPort": 54321,
                            "proto": 6,
                            "startTime": "2026-01-01T00:00:00+00:00",
                            "duration": "1000000000",
                            "origPkts": "1",
                            "respPkts": "1",
                            "origL2Bytes": "100",
                            "respL2Bytes": "200",
                            "readFiles": [
                                "file1.txt",
                                "file2.txt"
                            ],
                            "writeFiles": [
                                "file3.txt",
                                "file4.txt"
                            ],
                            "part": "1",
                            "inputPort": ""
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

    // when
    let res = schema.execute(query).await;

    // then
    assert_eq!(
        res.data.to_string(),
        "{nfsRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", startTime: \
        \"2026-01-01T00:00:00Z\"}}]}}"
    );
    mock.assert_async().await;
}

#[tokio::test]
async fn bootp_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.bootp_store().unwrap();

    let (time1, time2) = fixed_time_nanos();
    insert_bootp_raw_event(&store, "src 1", time1);
    insert_bootp_raw_event(&store, "src 1", time2);

    let query = r#"
    {
        bootpRawEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    startTime,
                    op,
                    htype,
                    hops,
                    xid,
                    ciaddr,
                    yiaddr,
                    siaddr,
                    giaddr,
                    chaddr,
                    sname,
                    file,
                    respAddr,
                    origPort,
                    respPort,
                    proto,
                    time,
                    duration,
                    origPkts,
                    respPkts,
                    origL2Bytes,
                    respL2Bytes,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{bootpRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", startTime: \"2026-01-01T00:00:00Z\", \
        op: 0, htype: 0, hops: 0, xid: \"0\", ciaddr: \"192.168.4.1\", yiaddr: \"192.168.4.2\", \
        siaddr: \"192.168.4.3\", giaddr: \"192.168.4.4\", chaddr: [0, 1, 2], sname: \"sname\", \
        file: \"file\", respAddr: \"31.3.245.133\", origPort: 46378, respPort: 80, proto: 17, \
        time: \"2026-01-01T00:00:00Z\", duration: \"1000000000\", origPkts: \"1\", respPkts: \"1\", \
        origL2Bytes: \"100\", respL2Bytes: \"200\"}}]}}"
    );

    assert_addr_port_boundaries(
        &schema,
        "bootpRawEvents",
        "src 1",
        "192.168.4.76",
        "192.168.4.77",
        46378,
        46379,
    )
    .await;

    assert_time_boundaries(
        &schema,
        "bootpRawEvents",
        "src 1",
        "origAddr",
        "\"192.168.4.76\"",
    )
    .await;
}

fn bootp_body() -> Bootp {
    Bootp {
        orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
        orig_port: 46378,
        resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
        resp_port: 80,
        proto: 17,
        start_time: fixed_time_nanos().0,
        duration: 1_000_000_000,
        orig_pkts: 1,
        resp_pkts: 1,
        orig_l2_bytes: 100,
        resp_l2_bytes: 200,
        op: 0,
        htype: 0,
        hops: 0,
        xid: 0,
        ciaddr: "192.168.4.1".parse::<IpAddr>().unwrap(),
        yiaddr: "192.168.4.2".parse::<IpAddr>().unwrap(),
        siaddr: "192.168.4.3".parse::<IpAddr>().unwrap(),
        giaddr: "192.168.4.4".parse::<IpAddr>().unwrap(),
        chaddr: vec![0, 1, 2],
        sname: "sname".to_string(),
        file: "file".to_string(),
        origin: CaptureOrigin::default(),
    }
}

fn insert_bootp_raw_event(store: &RawEventStore<Bootp>, sensor: &str, timestamp: i64) {
    let mut key = Vec::with_capacity(sensor.len() + 1 + mem::size_of::<i64>());
    key.extend_from_slice(sensor.as_bytes());
    key.push(0);
    key.extend(timestamp.to_be_bytes());

    let ser_bootp_body = bincode::serialize(&bootp_body()).unwrap();

    store.append(&key, &ser_bootp_body).unwrap();
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn bootp_with_data_giganto_cluster() {
    // given
    let query = r#"
    {
        bootpRawEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    startTime,
                    xid,
                }
            }
        }
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "bootpRawEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2026-01-01T00:00:00+00:00",
                            "origAddr": "192.168.4.76",
                            "respAddr": "31.3.245.133",
                            "origPort": 46378,
                            "respPort": 80,
                            "proto": 17,
                            "startTime": "2026-01-01T00:00:00+00:00",
                            "duration": "1000000000",
                            "origPkts": "1",
                            "respPkts": "1",
                            "origL2Bytes": "100",
                            "respL2Bytes": "200",
                            "op": 0,
                            "htype": 0,
                            "hops": 0,
                            "xid": "0",
                            "ciaddr": "192.168.4.1",
                            "yiaddr": "192.168.4.2",
                            "siaddr": "192.168.4.3",
                            "giaddr": "192.168.4.4",
                            "chaddr": [0, 1, 2],
                            "sname": "sname",
                            "file": "file",
                            "inputPort": ""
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

    // when
    let res = schema.execute(query).await;

    // then
    assert_eq!(
        res.data.to_string(),
        "{bootpRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", startTime: \
        \"2026-01-01T00:00:00Z\", xid: \"0\"}}]}}"
    );

    mock.assert_async().await;
}

#[tokio::test]
async fn dhcp_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.dhcp_store().unwrap();

    let (time1, time2) = fixed_time_nanos();
    insert_dhcp_raw_event(&store, "src 1", time1);
    insert_dhcp_raw_event(&store, "src 1", time2);

    let query = r#"
    {
        dhcpRawEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    startTime,
                    msgType,
                    serverId,
                    leaseTime,
                    renewalTime,
                    rebindingTime,
                    ciaddr,
                    yiaddr,
                    siaddr,
                    giaddr,
                    subnetMask,
                    router,
                    domainNameServer,
                    reqIpAddr,
                    paramReqList,
                    message,
                    classId,
                    clientIdType,
                    clientId,
                    xid,
                    chaddr,
                    srcMac,
                    respAddr,
                    origPort,
                    respPort,
                    proto,
                    time,
                    duration,
                    origPkts,
                    respPkts,
                    origL2Bytes,
                    respL2Bytes,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{dhcpRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", startTime: \
        \"2026-01-01T00:00:00Z\", msgType: 0, serverId: \"192.168.4.7\", leaseTime: \"1\", renewalTime: \"1\", \
        rebindingTime: \"1\", ciaddr: \"192.168.4.1\", yiaddr: \"192.168.4.2\", siaddr: \"192.168.4.3\", \
        giaddr: \"192.168.4.4\", subnetMask: \"192.168.4.5\", router: [\"192.168.1.11\", \"192.168.1.22\"], \
        domainNameServer: [\"192.168.1.33\", \"192.168.1.44\"], reqIpAddr: \"192.168.4.6\", \
        paramReqList: [0, 1, 2], message: \"message\", classId: [0, 1, 2], clientIdType: 1, clientId: [0, 1, 2], \
        xid: \"2147483649\", chaddr: [0, 26, 43, 60, 77, 94], srcMac: [170, 187, 204, 0, 17, 34], \
        respAddr: \"31.3.245.133\", origPort: 46378, respPort: 80, proto: 17, time: \"2026-01-01T00:00:00Z\", \
        duration: \"1000000000\", origPkts: \"1\", respPkts: \"1\", origL2Bytes: \"100\", respL2Bytes: \"200\"}}]}}"
    );

    assert_addr_port_boundaries(
        &schema,
        "dhcpRawEvents",
        "src 1",
        "192.168.4.76",
        "192.168.4.77",
        46378,
        46379,
    )
    .await;

    assert_time_boundaries(
        &schema,
        "dhcpRawEvents",
        "src 1",
        "origAddr",
        "\"192.168.4.76\"",
    )
    .await;
}

#[tokio::test]
async fn dhcp_without_src_mac() {
    let schema = TestSchema::new();
    let store = schema.db.dhcp_store().unwrap();
    let (time1, _) = fixed_time_nanos();
    let body = Dhcp {
        xid: 7,
        chaddr: vec![],
        src_mac: None,
        ..dhcp_body()
    };
    insert_raw_event_bytes(&store, "src 1", time1, &bincode::serialize(&body).unwrap());

    let query = r#"
    {
        dhcpRawEvents(filter: { sensor: "src 1" }, first: 1) {
            edges { node { xid, chaddr, srcMac } }
        }
    }"#;
    let res = schema.execute(query).await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    assert_eq!(
        res.data.to_string(),
        "{dhcpRawEvents: {edges: [{node: {xid: \"7\", chaddr: [], srcMac: null}}]}}"
    );
}

#[tokio::test]
async fn dhcp_old_shape_record_is_never_presented() {
    // A record stored before the identification fields were added fails to
    // deserialize. The connection queries handle it as any undecodable
    // record: both the per-protocol query and the union query skip it, so it
    // is never presented with made-up values.
    let schema = TestSchema::new();
    let store = schema.db.dhcp_store().unwrap();
    let (time1, time2) = fixed_time_nanos();
    insert_dhcp_raw_event(&store, "src 1", time1);
    insert_raw_event_bytes(&store, "src 1", time2, &old_shape_dhcp_bytes(&dhcp_body()));
    assert!(bincode::deserialize::<Dhcp>(&old_shape_dhcp_bytes(&dhcp_body())).is_err());

    let expected = "{edges: [{node: {time: \"2026-01-01T00:00:00Z\", xid: \"2147483649\"}}]}";
    for (name, query) in [
        (
            "dhcpRawEvents",
            r#"{ dhcpRawEvents(filter: { sensor: "src 1" }, first: 2) {
                edges { node { time, xid } } } }"#,
        ),
        (
            "dhcpRawEvents",
            r#"{ dhcpRawEvents(filter: { sensor: "src 1" }, last: 2) {
                edges { node { time, xid } } } }"#,
        ),
        (
            "networkRawEvents",
            r#"{ networkRawEvents(filter: { sensor: "src 1" }, first: 2) {
                edges { node { ... on DhcpRawEvent { time, xid } } } } }"#,
        ),
    ] {
        let res = schema.execute(query).await;
        assert!(res.errors.is_empty(), "{query}: {:?}", res.errors);
        assert_eq!(
            res.data.to_string(),
            format!("{{{name}: {expected}}}"),
            "{query}"
        );
    }
}

fn insert_dhcp_raw_event(store: &RawEventStore<Dhcp>, sensor: &str, timestamp: i64) {
    insert_raw_event_bytes(
        store,
        sensor,
        timestamp,
        &bincode::serialize(&dhcp_body()).unwrap(),
    );
}

/// Returns a record whose `xid` is above 2^31 and that carries a source MAC.
fn dhcp_body() -> Dhcp {
    Dhcp {
        orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
        orig_port: 46378,
        resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
        resp_port: 80,
        proto: 17,
        start_time: fixed_time_nanos().0,
        duration: 1_000_000_000,
        orig_pkts: 1,
        resp_pkts: 1,
        orig_l2_bytes: 100,
        resp_l2_bytes: 200,
        msg_type: 0,
        ciaddr: "192.168.4.1".parse::<IpAddr>().unwrap(),
        yiaddr: "192.168.4.2".parse::<IpAddr>().unwrap(),
        siaddr: "192.168.4.3".parse::<IpAddr>().unwrap(),
        giaddr: "192.168.4.4".parse::<IpAddr>().unwrap(),
        subnet_mask: "192.168.4.5".parse::<IpAddr>().unwrap(),
        router: vec![
            "192.168.1.11".parse::<IpAddr>().unwrap(),
            "192.168.1.22".parse::<IpAddr>().unwrap(),
        ],
        domain_name_server: vec![
            "192.168.1.33".parse::<IpAddr>().unwrap(),
            "192.168.1.44".parse::<IpAddr>().unwrap(),
        ],
        req_ip_addr: "192.168.4.6".parse::<IpAddr>().unwrap(),
        lease_time: 1,
        server_id: "192.168.4.7".parse::<IpAddr>().unwrap(),
        param_req_list: vec![0, 1, 2],
        message: "message".to_string(),
        renewal_time: 1,
        rebinding_time: 1,
        class_id: vec![0, 1, 2],
        client_id_type: 1,
        client_id: vec![0, 1, 2],
        options: vec![(53, vec![1]), (12, vec![0x74, 0x65, 0x73, 0x74])],
        xid: 0x8000_0001,
        chaddr: vec![0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e],
        src_mac: Some([0xaa, 0xbb, 0xcc, 0x00, 0x11, 0x22]),
        op: 2,
        htype: 1,
        hops: 3,
        flags: 32768,
        sname: "boot.example".to_string(),
        file: "boot.img".to_string(),
        ip_ttl: Some(64),
        option_codes: Vec::new(),
        max_msg_size: None,
        origin: CaptureOrigin::default(),
    }
}

/// Serializes `body` as a `Dhcp` record stored before the identification
/// fields were added, which ends at `options`.
fn old_shape_dhcp_bytes(body: &Dhcp) -> Vec<u8> {
    // `xid` (4 bytes), an empty `chaddr` (an 8-byte length) and a `None`
    // (1 byte).
    const IDENTIFICATION_BYTES: usize = 13;
    let body = Dhcp {
        xid: 0,
        chaddr: vec![],
        src_mac: None,
        ..body.clone()
    };
    let mut bytes = bincode::serialize(&body).unwrap();
    let appended_bytes = bincode::serialize(&(
        body.op,
        body.htype,
        body.hops,
        body.flags,
        &body.sname,
        &body.file,
        body.ip_ttl,
    ))
    .unwrap()
    .len();
    bytes.truncate(bytes.len() - IDENTIFICATION_BYTES - appended_bytes);
    bytes
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn dhcp_with_data_giganto_cluster() {
    // given
    let query = r#"
    {
        dhcpRawEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    startTime,
                    leaseTime,
                    renewalTime,
                    rebindingTime,
                    xid,
                    chaddr,
                    srcMac,
                }
            }
        }
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "dhcpRawEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2026-01-01T00:00:00+00:00",
                            "origAddr": "192.168.4.76",
                            "respAddr": "31.3.245.133",
                            "origPort": 46378,
                            "respPort": 80,
                            "proto": 17,
                            "startTime": "2026-01-01T00:00:00+00:00",
                            "duration": "1000000000",
                            "origPkts": "1",
                            "respPkts": "1",
                            "origL2Bytes": "100",
                            "respL2Bytes": "200",
                            "msgType": 0,
                            "ciaddr": "192.168.4.1",
                            "yiaddr": "192.168.4.2",
                            "siaddr": "192.168.4.3",
                            "giaddr": "192.168.4.4",
                            "subnetMask": "192.168.4.5",
                            "router": ["192.168.1.11", "192.168.1.22"],
                            "domainNameServer": ["192.168.1.33", "192.168.1.44"],
                            "reqIpAddr": "192.168.4.6",
                            "leaseTime": "1",
                            "serverId": "192.168.4.7",
                            "paramReqList": [0, 1, 2],
                            "message": "message",
                            "renewalTime": "1",
                            "rebindingTime": "1",
                            "classId": [0, 1, 2],
                            "clientIdType": 1,
                            "clientId": [0, 1, 2],
                            "options": [
                                {"code": 53, "value": [1]},
                                {"code": 12, "value": [116, 101, 115, 116]}
                            ],
                            "xid": "2147483649",
                            "chaddr": [0, 26, 43, 60, 77, 94],
                            "srcMac": [170, 187, 204, 0, 17, 34], "op": 2, "htype": 1, "hops": 3, "flags": 32768, "sname": "boot.example", "file": "boot.img", "ipTtl": 64,
                            "inputPort": "", "optionCodes": []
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

    // when
    let res = schema.execute(query).await;

    // then
    assert_eq!(
        res.data.to_string(),
        "{dhcpRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", startTime: \"2026-01-01T00:00:00Z\", leaseTime: \"1\", renewalTime: \"1\", rebindingTime: \"1\", xid: \"2147483649\", chaddr: [0, 26, 43, 60, 77, 94], srcMac: [170, 187, 204, 0, 17, 34]}}]}}"
    );

    mock.assert_async().await;
}

#[tokio::test]
async fn radius_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.radius_store().unwrap();

    let (time1, time2) = fixed_time_nanos();
    insert_radius_raw_event(&store, "src 1", time1);
    insert_radius_raw_event(&store, "src 1", time2);

    let query = r#"
    {
        radiusRawEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    startTime,
                    nasPort,
                    code,
                    respCode,
                    message,
                    auth,
                    id,
                    respAuth,
                    userName,
                    userPasswd,
                    chapPasswd,
                    nasIp,
                    state,
                    nasId,
                    nasPortType,
                    respAddr,
                    origPort,
                    respPort,
                    proto,
                    time,
                    duration,
                    origPkts,
                    respPkts,
                    origL2Bytes,
                    respL2Bytes,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{radiusRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", startTime: \"2026-01-01T00:00:00Z\", \
        nasPort: \"12345\", code: 1, respCode: 2, message: \"test_message\", \
        auth: \"00112233445566778899aabbccddeeff\", id: 123, respAuth: \"ffeeddccbbaa99887766554433221100\", \
        userName: [116, 101, 115, 116, 95, 117, 115, 101, 114], \
        userPasswd: [116, 101, 115, 116, 95, 112, 97, 115, 115, 119, 111, 114, 100], \
        chapPasswd: [2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2], \
        nasIp: \"192.168.1.1\", state: [3, 3, 3, 3, 3, 3, 3, 3], \
        nasId: [116, 101, 115, 116, 95, 110, 97, 115], nasPortType: \"15\", \
        respAddr: \"31.3.245.133\", origPort: 1812, respPort: 1813, proto: 17, \
        time: \"2026-01-01T00:00:00Z\", duration: \"1000000000\", origPkts: \"1\", respPkts: \"1\", \
        origL2Bytes: \"100\", respL2Bytes: \"200\"}}]}}"
    );

    assert_addr_port_boundaries(
        &schema,
        "radiusRawEvents",
        "src 1",
        "192.168.4.76",
        "192.168.4.77",
        1812,
        1813,
    )
    .await;

    assert_time_boundaries(
        &schema,
        "radiusRawEvents",
        "src 1",
        "origAddr",
        "\"192.168.4.76\"",
    )
    .await;
}

/// Returns a RADIUS fixture with accounting and station attributes set.
#[must_use]
pub(crate) fn radius_body() -> Radius {
    Radius {
        orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
        orig_port: 1812,
        resp_addr: "31.3.245.133".parse::<IpAddr>().unwrap(),
        resp_port: 1813,
        proto: 17,
        start_time: fixed_time_nanos().0,
        duration: 1_000_000_000,
        orig_pkts: 1,
        resp_pkts: 1,
        orig_l2_bytes: 100,
        resp_l2_bytes: 200,
        id: 123,
        code: 1,
        resp_code: 2,
        auth: "00112233445566778899aabbccddeeff".to_string(),
        resp_auth: "ffeeddccbbaa99887766554433221100".to_string(),
        user_name: "test_user".to_string().into_bytes(),
        user_passwd: "test_password".to_string().into_bytes(),
        chap_passwd: vec![2u8; 16],
        nas_ip: "192.168.1.1".parse::<IpAddr>().unwrap(),
        nas_port: 12345,
        state: vec![3u8; 8],
        nas_id: "test_nas".to_string().into_bytes(),
        nas_port_type: 15,
        message: "test_message".to_string(),
        acct_status_type: 3,
        framed_ip: "10.0.0.9".parse().unwrap(),
        calling_station_id: vec![0, 31, 255],
        called_station_id: vec![0, 30, 254],
        nas_port_id: vec![87, 128],
        acct_session_id: vec![44, 129],
        acct_session_time: None,
        acct_terminate_cause: None,
        framed_ipv6_addrs: Vec::new(),
        framed_ipv6_prefixes: Vec::new(),
        framed_interface_id: None,
        origin: CaptureOrigin::default(),
    }
}

fn insert_radius_raw_event(store: &RawEventStore<Radius>, sensor: &str, timestamp: i64) {
    let mut key = Vec::with_capacity(sensor.len() + 1 + mem::size_of::<i64>());
    key.extend_from_slice(sensor.as_bytes());
    key.push(0);
    key.extend(timestamp.to_be_bytes());

    let radius_body = radius_body();
    let ser_radius_body = bincode::serialize(&radius_body).unwrap();

    store.append(&key, &ser_radius_body).unwrap();
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn radius_with_data_giganto_cluster() {
    // given
    let query = r#"
    {
        radiusRawEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    startTime,
                    nasPort,
                    code,
                    respCode,
                    message,
                }
            }
        }
    }"#;
    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "radiusRawEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2026-01-01T00:00:00+00:00",
                            "origAddr": "192.168.4.76",
                            "respAddr": "31.3.245.133",
                            "origPort": 1812,
                            "respPort": 1813,
                            "proto": 17,
                            "startTime": "2026-01-01T00:00:00+00:00",
                            "duration": "1000000000",
                            "origPkts": "1",
                            "respPkts": "1",
                            "origL2Bytes": "100",
                            "respL2Bytes": "200",
                            "id": 123,
                            "code": 1,
                            "respCode": 2,
                            "auth": "00112233445566778899aabbccddeeff",
                            "respAuth": "ffeeddccbbaa99887766554433221100",
                            "userName": [116, 101, 115, 116, 95, 117, 115, 101, 114],
                            "userPasswd": [116, 101, 115, 116, 95, 112, 97, 115, 115, 119, 111, 114, 100],
                            "chapPasswd": [2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2],
                            "nasIp": "192.168.1.1",
                            "nasPort": "12345",
                            "state": [3, 3, 3, 3, 3, 3, 3, 3],
                            "nasId": [116, 101, 115, 116, 95, 110, 97, 115],
                            "nasPortType": "15", "acctStatusType": "3", "framedIp": "10.0.0.9", "callingStationId": [0, 31, 255], "calledStationId": [0, 30, 254], "nasPortId": [87, 128], "acctSessionId": [44, 129],
                            "message": "test_message",
                            "inputPort": "", "framedIpv6Addrs": [], "framedIpv6Prefixes": []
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

    // when
    let res = schema.execute(query).await;

    // then
    assert_eq!(
        res.data.to_string(),
        "{radiusRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", startTime: \
        \"2026-01-01T00:00:00Z\", nasPort: \"12345\", code: 1, respCode: 2, \
        message: \"test_message\"}}]}}"
    );
    mock.assert_async().await;
}

fn icmp_body() -> Icmp {
    Icmp {
        orig_addr: "192.168.4.76".parse::<IpAddr>().unwrap(),
        resp_addr: "192.168.4.77".parse::<IpAddr>().unwrap(),
        proto: 1,
        start_time: fixed_time_nanos().0,
        duration: 1_000_000,
        orig_pkts: 1,
        resp_pkts: 1,
        orig_l2_bytes: 84,
        resp_l2_bytes: 84,
        icmp_type: 8,
        icmp_code: 0,
        id: 12345,
        seq_num: 1,
        data_len: 56,
        payload: vec![0x61, 0x62, 0x63, 0x64],
        origin: CaptureOrigin::default(),
    }
}

fn insert_icmp_raw_event(store: &RawEventStore<Icmp>, sensor: &str, timestamp: i64) {
    let mut key = Vec::with_capacity(sensor.len() + 1 + mem::size_of::<i64>());
    key.extend_from_slice(sensor.as_bytes());
    key.push(0);
    key.extend(timestamp.to_be_bytes());

    let ser_icmp_body = bincode::serialize(&icmp_body()).unwrap();

    store.append(&key, &ser_icmp_body).unwrap();
}

#[tokio::test]
async fn icmp_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.icmp_store().unwrap();

    let (time1, time2) = fixed_time_nanos();
    insert_icmp_raw_event(&store, "src 1", time1);
    insert_icmp_raw_event(&store, "src 1", time2);

    let query = r#"
    {
        icmpRawEvents(
            filter: {
                sensor: "src 1"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    respAddr,
                    proto,
                    startTime,
                    duration,
                    origPkts,
                    respPkts,
                    origL2Bytes,
                    respL2Bytes,
                    icmpType,
                    icmpCode,
                    id,
                    seqNum,
                    dataLen,
                    payload,
                    time,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{icmpRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", respAddr: \"192.168.4.77\", \
        proto: 1, startTime: \"2026-01-01T00:00:00Z\", duration: \"1000000\", origPkts: \"1\", \
        respPkts: \"1\", origL2Bytes: \"84\", respL2Bytes: \"84\", icmpType: 8, icmpCode: 0, \
        id: 12345, seqNum: 1, dataLen: 56, payload: [97, 98, 99, 100], \
        time: \"2026-01-01T00:00:00Z\"}}]}}"
    );

    assert_time_boundaries(
        &schema,
        "icmpRawEvents",
        "src 1",
        "origAddr",
        "\"192.168.4.76\"",
    )
    .await;
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn icmp_with_data_giganto_cluster() {
    // given
    let query = r#"
    {
        icmpRawEvents(
            filter: {
                sensor: "src 2"
            }
            first: 1
        ) {
            edges {
                node {
                    origAddr,
                    respAddr,
                    icmpType,
                    icmpCode,
                    id,
                    seqNum,
                }
            }
        }
    }"#;
    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "icmpRawEvents": {
                "pageInfo": {
                    "hasPreviousPage": true,
                    "hasNextPage": false
                },
                "edges": [
                    {
                        "cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "node": {
                            "time": "2026-01-01T00:00:00+00:00",
                            "origAddr": "192.168.4.76",
                            "respAddr": "192.168.4.77",
                            "proto": 1,
                            "startTime": "2026-01-01T00:00:00+00:00",
                            "duration": "1000000",
                            "origPkts": "1",
                            "respPkts": "1",
                            "origL2Bytes": "84",
                            "respL2Bytes": "84",
                            "icmpType": 8,
                            "icmpCode": 0,
                            "id": 12345,
                            "seqNum": 1,
                            "dataLen": 56,
                            "payload": [97, 98, 99, 100],
                            "inputPort": ""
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

    // when
    let res = schema.execute(query).await;

    // then
    assert_eq!(
        res.data.to_string(),
        "{icmpRawEvents: {edges: [{node: {origAddr: \"192.168.4.76\", respAddr: \"192.168.4.77\", \
        icmpType: 8, icmpCode: 0, id: 12345, seqNum: 1}}]}}"
    );
    mock.assert_async().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn test_search_boundary_for_addr_port() {
    let schema = TestSchema::new();
    let store = schema.db.conn_store().unwrap();

    insert_conn_raw_event_with_addr_port(
        &store,
        "src 1",
        FIXED_ADDR_PORT_TIME_1_NANOS,
        "192.168.4.70".parse::<IpAddr>().ok(),
        Some(100),
        "192.168.4.80".parse::<IpAddr>().ok(),
        Some(200),
    );
    insert_conn_raw_event_with_addr_port(
        &store,
        "src 1",
        FIXED_ADDR_PORT_TIME_2_NANOS,
        "192.168.4.71".parse::<IpAddr>().ok(),
        Some(101),
        "192.168.4.81".parse::<IpAddr>().ok(),
        Some(201),
    );
    insert_conn_raw_event_with_addr_port(
        &store,
        "src 1",
        FIXED_ADDR_PORT_TIME_3_NANOS,
        "192.168.4.72".parse::<IpAddr>().ok(),
        Some(102),
        "192.168.4.82".parse::<IpAddr>().ok(),
        Some(202),
    );

    // Only the start value of origAddr is provided (Retrieves all events where origAddr is greater
    // than or equal to the given start value)
    let query = r#"
    {
        connRawEvents(
            filter: {
                time: { start: "1992-06-05T00:00:00Z", end: "2050-09-22T00:00:00Z" }
                sensor: "src 1"
                origAddr: { start: "192.168.4.70" }
            }
        ) {
            edges {
                node {
                    origAddr
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{connRawEvents: {edges: [{node: {origAddr: \"192.168.4.70\"}}, {node: {origAddr: \"192.168.4.71\"}}, {node: {origAddr: \"192.168.4.72\"}}]}}"
    );

    // Only the end value of origAddr is provided (Retrieves all events where origAddr is less
    // than the given end value)
    let query = r#"
    {
        connRawEvents(
            filter: {
                time: { start: "1992-06-05T00:00:00Z", end: "2050-09-22T00:00:00Z" }
                sensor: "src 1"
                origAddr: { end: "192.168.4.72" }
            }
        ) {
            edges {
                node {
                    origAddr,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{connRawEvents: {edges: [{node: {origAddr: \"192.168.4.70\"}}, {node: {origAddr: \"192.168.4.71\"}}]}}"
    );

    // Both start and end origAddr are provided (Retrieves all events where origAddr is within the
    // range from the given start origAddr (inclusive) to end origAddr (exclusive)).
    let query = r#"
    {
        connRawEvents(
            filter: {
                time: { start: "1992-06-05T00:00:00Z", end: "2050-09-22T00:00:00Z" }
                sensor: "src 1"
                origAddr: { start: "192.168.4.70", end: "192.168.4.72"}
            }
        ) {
            edges {
                node {
                    origAddr,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{connRawEvents: {edges: [{node: {origAddr: \"192.168.4.70\"}}, {node: {origAddr: \"192.168.4.71\"}}]}}"
    );

    // Only the start value of respAddr is provided (Retrieves all events where respAddr is greater
    // than or equal to the given start value)
    let query = r#"
    {
        connRawEvents(
            filter: {
                time: { start: "1992-06-05T00:00:00Z", end: "2050-09-22T00:00:00Z" }
                sensor: "src 1"
                respAddr: { start: "192.168.4.80" }
            }
        ) {
            edges {
                node {
                    respAddr
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{connRawEvents: {edges: [{node: {respAddr: \"192.168.4.80\"}}, {node: {respAddr: \"192.168.4.81\"}}, {node: {respAddr: \"192.168.4.82\"}}]}}"
    );

    // Only the end value of respAddr is provided (Retrieves all events where respAddr is less
    // than the given end value)
    let query = r#"
    {
        connRawEvents(
            filter: {
                time: { start: "1992-06-05T00:00:00Z", end: "2050-09-22T00:00:00Z" }
                sensor: "src 1"
                respAddr: { end: "192.168.4.82" }
            }
        ) {
            edges {
                node {
                    respAddr,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{connRawEvents: {edges: [{node: {respAddr: \"192.168.4.80\"}}, {node: {respAddr: \"192.168.4.81\"}}]}}"
    );

    // Both start and end respAddr are provided (Retrieves all events where respAddr is within the
    // range from the given start respAddr (inclusive) to end respAddr (exclusive)).
    let query = r#"
    {
        connRawEvents(
            filter: {
                time: { start: "1992-06-05T00:00:00Z", end: "2050-09-22T00:00:00Z" }
                sensor: "src 1"
                respAddr: { start: "192.168.4.80", end: "192.168.4.82"}
            }
        ) {
            edges {
                node {
                    respAddr,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{connRawEvents: {edges: [{node: {respAddr: \"192.168.4.80\"}}, {node: {respAddr: \"192.168.4.81\"}}]}}"
    );

    // Only the start value of origPort is provided (Retrieves all events where origPort is greater
    // than or equal to the given start value)
    let query = r#"
    {
        connRawEvents(
            filter: {
                time: { start: "1992-06-05T00:00:00Z", end: "2050-09-22T00:00:00Z" }
                sensor: "src 1"
                origPort: { start: 100 }
            }
        ) {
            edges {
                node {
                    origPort
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{connRawEvents: {edges: [{node: {origPort: 100}}, {node: {origPort: 101}}, {node: {origPort: 102}}]}}"
    );

    // Only the end value of origPort is provided (Retrieves all events where origPort is less
    // than the given end value)
    let query = r#"
    {
        connRawEvents(
            filter: {
                time: { start: "1992-06-05T00:00:00Z", end: "2050-09-22T00:00:00Z" }
                sensor: "src 1"
                origPort: { end: 102 }
            }
        ) {
            edges {
                node {
                    origPort,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{connRawEvents: {edges: [{node: {origPort: 100}}, {node: {origPort: 101}}]}}"
    );

    // Both start and end origPort are provided (Retrieves all events where origPort is within the
    // range from the given start origPort (inclusive) to end origPort (exclusive)).
    let query = r#"
    {
        connRawEvents(
            filter: {
                time: { start: "1992-06-05T00:00:00Z", end: "2050-09-22T00:00:00Z" }
                sensor: "src 1"
                origPort: { start: 100, end: 102}
            }
        ) {
            edges {
                node {
                    origPort,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{connRawEvents: {edges: [{node: {origPort: 100}}, {node: {origPort: 101}}]}}"
    );

    // Only the start value of respPort is provided (Retrieves all events where respPort is greater
    // than or equal to the given start value)
    let query = r#"
    {
        connRawEvents(
            filter: {
                time: { start: "1992-06-05T00:00:00Z", end: "2050-09-22T00:00:00Z" }
                sensor: "src 1"
                respPort: { start: 200 }
            }
        ) {
            edges {
                node {
                    respPort
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{connRawEvents: {edges: [{node: {respPort: 200}}, {node: {respPort: 201}}, {node: {respPort: 202}}]}}"
    );

    // Only the end value of respPort is provided (Retrieves all events where respPort is less
    // than the given end value)
    let query = r#"
    {
        connRawEvents(
            filter: {
                time: { start: "1992-06-05T00:00:00Z", end: "2050-09-22T00:00:00Z" }
                sensor: "src 1"
                respPort: { end: 202 }
            }
        ) {
            edges {
                node {
                    respPort,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{connRawEvents: {edges: [{node: {respPort: 200}}, {node: {respPort: 201}}]}}"
    );

    // Both start and end respPort are provided (Retrieves all events where respPort is within the
    // range from the given start respPort (inclusive) to end respPort (exclusive)).
    let query = r#"
    {
        connRawEvents(
            filter: {
                time: { start: "1992-06-05T00:00:00Z", end: "2050-09-22T00:00:00Z" }
                sensor: "src 1"
                respPort: { start: 200, end: 202}
            }
        ) {
            edges {
                node {
                    respPort,
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{connRawEvents: {edges: [{node: {respPort: 200}}, {node: {respPort: 201}}]}}"
    );
}

fn insert_conn_raw_event_with_addr_port(
    store: &RawEventStore<Conn>,
    sensor: &str,
    timestamp: i64,
    orig_addr: Option<IpAddr>,
    orig_port: Option<u16>,
    resp_addr: Option<IpAddr>,
    resp_port: Option<u16>,
) {
    let mut key = Vec::with_capacity(sensor.len() + 1 + mem::size_of::<i64>());
    key.extend_from_slice(sensor.as_bytes());
    key.push(0);
    key.extend(timestamp.to_be_bytes());

    let conn_body = create_conn_body(orig_addr, orig_port, resp_addr, resp_port);
    let ser_conn_body = bincode::serialize(&conn_body).unwrap();
    store.append(&key, &ser_conn_body).unwrap();
}

#[tokio::test]
async fn ip_range_preserves_query_results_for_valid_and_optional_bounds() {
    let schema = TestSchema::new();
    let store = schema.db.conn_store().unwrap();
    for (timestamp, address) in [(1, "192.0.2.2"), (2, "2001:db8::2")] {
        let address = Some(address.parse().unwrap());
        insert_conn_raw_event_with_addr_port(
            &store, "src1", timestamp, address, None, address, None,
        );
    }
    for address in ["origAddr", "respAddr"] {
        for (bounds, expected_addresses) in [
            (
                "{ start: \"192.0.2.1\", end: \"192.0.2.3\" }",
                vec!["192.0.2.2"],
            ),
            (
                "{ start: \"2001:db8::1\", end: \"2001:db8::3\" }",
                vec!["2001:db8::2"],
            ),
            (
                "{ start: \"192.0.2.2\", end: \"192.0.2.3\" }",
                vec!["192.0.2.2"],
            ),
            (
                "{ start: \"2001:db8::2\", end: \"2001:db8::3\" }",
                vec!["2001:db8::2"],
            ),
            ("{ start: \"192.0.2.1\", end: \"192.0.2.2\" }", vec![]),
            ("{ start: \"2001:db8::1\", end: \"2001:db8::2\" }", vec![]),
            ("{ start: \"192.0.2.3\", end: \"192.0.2.4\" }", vec![]),
            ("{ start: \"2001:db8::3\", end: \"2001:db8::4\" }", vec![]),
            ("{ start: \"192.0.2.1\" }", vec!["192.0.2.2", "2001:db8::2"]),
            ("{ end: \"192.0.2.3\" }", vec!["192.0.2.2"]),
            ("{ start: \"2001:db8::1\" }", vec!["2001:db8::2"]),
            ("{ end: \"2001:db8::3\" }", vec!["192.0.2.2", "2001:db8::2"]),
            ("{}", vec!["192.0.2.2", "2001:db8::2"]),
            (
                "{ start: null, end: null }",
                vec!["192.0.2.2", "2001:db8::2"],
            ),
            ("null", vec!["192.0.2.2", "2001:db8::2"]),
        ] {
            let query = format!(
                "{{ connRawEvents(filter: {{ sensor: \"src1\", {address}: {bounds} }}) \
                 {{ edges {{ node {{ origAddr respAddr }} }} }} }}"
            );
            let response = schema.execute(&query).await;
            assert!(response.errors.is_empty(), "{query}: {response:?}");
            let data = response.data.into_json().unwrap();
            assert_eq!(
                data["connRawEvents"]["edges"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|edge| edge["node"][address].as_str().unwrap())
                    .collect::<Vec<_>>(),
                expected_addresses,
                "{query}"
            );
        }
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn union() {
    let schema = TestSchema::new();
    let conn_store = schema.db.conn_store().unwrap();
    let dns_store = schema.db.dns_store().unwrap();
    let http_store = schema.db.http_store().unwrap();
    let rdp_store = schema.db.rdp_store().unwrap();
    let ntlm_store = schema.db.ntlm_store().unwrap();
    let kerberos_store = schema.db.kerberos_store().unwrap();
    let ssh_store = schema.db.ssh_store().unwrap();
    let dce_rpc_store = schema.db.dce_rpc_store().unwrap();
    let ftp_store = schema.db.ftp_store().unwrap();
    let mqtt_store = schema.db.mqtt_store().unwrap();
    let ldap_store = schema.db.ldap_store().unwrap();
    let tls_store = schema.db.tls_store().unwrap();
    let smb_store = schema.db.smb_store().unwrap();
    let nfs_store = schema.db.nfs_store().unwrap();
    let smtp_store = schema.db.smtp_store().unwrap();
    let bootp_store = schema.db.bootp_store().unwrap();
    let dhcp_store = schema.db.dhcp_store().unwrap();
    let icmp_store = schema.db.icmp_store().unwrap();

    insert_conn_raw_event(&conn_store, "src 1", SEARCH_TIME_2_NANOS);
    insert_dns_raw_event(&dns_store, "src 1", NETWORK_UNION_DNS_TIME_NANOS);
    insert_http_raw_event(&http_store, "src 1", NETWORK_UNION_HTTP_TIME_NANOS);
    insert_rdp_raw_event(&rdp_store, "src 1", NETWORK_UNION_RDP_TIME_NANOS);
    insert_ntlm_raw_event(&ntlm_store, "src 1", NETWORK_UNION_NTLM_TIME_NANOS);
    insert_kerberos_raw_event(&kerberos_store, "src 1", NETWORK_UNION_KERBEROS_TIME_NANOS);
    insert_ssh_raw_event(&ssh_store, "src 1", SEARCH_TIME_1_NANOS);
    insert_dce_rpc_raw_event(&dce_rpc_store, "src 1", NETWORK_UNION_DCE_RPC_TIME_NANOS);
    insert_ftp_raw_event(&ftp_store, "src 1", NETWORK_UNION_FTP_TIME_NANOS);
    insert_mqtt_raw_event(&mqtt_store, "src 1", NETWORK_UNION_FTP_TIME_NANOS);
    insert_ldap_raw_event(&ldap_store, "src 1", NETWORK_UNION_LDAP_TIME_NANOS);
    insert_tls_raw_event(&tls_store, "src 1", NETWORK_UNION_TLS_TIME_NANOS);
    insert_smb_raw_event(&smb_store, "src 1", NETWORK_UNION_SMB_TIME_NANOS);
    insert_nfs_raw_event(&nfs_store, "src 1", NETWORK_UNION_NFS_TIME_NANOS);
    insert_smtp_raw_event(&smtp_store, "src 1", NETWORK_UNION_SMTP_TIME_NANOS);
    insert_bootp_raw_event(&bootp_store, "src 1", NETWORK_UNION_BOOTP_TIME_NANOS);
    insert_dhcp_raw_event(&dhcp_store, "src 1", NETWORK_UNION_DHCP_TIME_NANOS);
    insert_icmp_raw_event(&icmp_store, "src 1", NETWORK_UNION_ICMP_TIME_NANOS);

    // order: bootp, ssh, smtp, conn, rdp, dce_rpc, icmp, http, dns, ntlm, kerberos, ftp, mqtt, tls, ldap, smb, nfs, dhcp
    let query = r#"
    {
        networkRawEvents(
            filter: {
                time: { start: "1992-06-05T00:00:00Z", end: "2025-09-22T00:00:00Z" }
                sensor: "src 1"
            }
            first: 21
            ) {
            edges {
                node {
                    ... on ConnRawEvent {
                        time
                    }
                    ... on DnsRawEvent {
                        time
                    }
                    ... on HttpRawEvent {
                        time
                    }
                    ... on RdpRawEvent {
                        time
                    }
                    ... on NtlmRawEvent {
                        time
                    }
                    ... on KerberosRawEvent {
                        time
                    }
                    ... on SshRawEvent {
                        time
                    }
                    ... on DceRpcRawEvent {
                        time
                    }
                    ... on FtpRawEvent {
                        time
                    }
                    ... on MqttRawEvent {
                        time
                    }
                    ... on LdapRawEvent {
                        time
                    }
                    ... on TlsRawEvent {
                        time
                    }
                    ... on SmbRawEvent {
                        time
                    }
                    ... on NfsRawEvent {
                        time
                    }
                    ... on SmtpRawEvent {
                        time
                    }
                    ... on BootpRawEvent {
                        time
                    }
                    ... on DhcpRawEvent {
                        time
                    }
                    ... on IcmpRawEvent {
                        time
                    }
                    __typename
                }
            }
        }
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{networkRawEvents: {edges: [{node: {time: \"2019-12-31T23:59:59Z\", __typename: \"BootpRawEvent\"}}, {node: {time: \"2020-01-01T00:00:01Z\", __typename: \"SshRawEvent\"}}, {node: {time: \"2020-01-01T00:00:05Z\", __typename: \"SmtpRawEvent\"}}, {node: {time: \"2020-01-01T00:01:01Z\", __typename: \"ConnRawEvent\"}}, {node: {time: \"2020-01-05T00:01:01Z\", __typename: \"RdpRawEvent\"}}, {node: {time: \"2020-01-05T06:05:00Z\", __typename: \"DceRpcRawEvent\"}}, {node: {time: \"2020-03-01T00:00:00Z\", __typename: \"IcmpRawEvent\"}}, {node: {time: \"2020-06-01T00:01:01Z\", __typename: \"HttpRawEvent\"}}, {node: {time: \"2021-01-01T00:01:01Z\", __typename: \"DnsRawEvent\"}}, {node: {time: \"2022-01-05T00:01:01Z\", __typename: \"NtlmRawEvent\"}}, {node: {time: \"2023-01-05T00:01:01Z\", __typename: \"KerberosRawEvent\"}}, {node: {time: \"2023-01-05T12:12:00Z\", __typename: \"FtpRawEvent\"}}, {node: {time: \"2023-01-05T12:12:00Z\", __typename: \"MqttRawEvent\"}}, {node: {time: \"2023-01-06T11:11:00Z\", __typename: \"TlsRawEvent\"}}, {node: {time: \"2023-01-06T12:12:00Z\", __typename: \"LdapRawEvent\"}}, {node: {time: \"2023-01-06T12:12:10Z\", __typename: \"SmbRawEvent\"}}, {node: {time: \"2023-01-06T12:13:00Z\", __typename: \"NfsRawEvent\"}}, {node: {time: \"2023-01-06T12:13:10Z\", __typename: \"DhcpRawEvent\"}}]}}"
    );
}

#[tokio::test]
async fn search_empty() {
    let schema = TestSchema::new();
    let query = r#"
    {
        searchHttpRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 46377, end: 46380 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(res.data.to_string(), "{searchHttpRawEvents: []}");
}

#[tokio::test]
async fn search_http_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.http_store().unwrap();

    let [time1, time2, time3, time4] = fixed_search_time_nanos();

    insert_http_raw_event(&store, "src 1", time1);
    insert_http_raw_event(&store, "src 1", time2);
    insert_http_raw_event(&store, "src 1", time3);
    insert_http_raw_event(&store, "src 1", time4);

    let query = r#"
    {
        searchHttpRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{searchHttpRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
}

#[test]
fn search_filter_keyword_checks_text() {
    let filter = SearchFilter {
        time: None,
        sensor: "src 1".to_string(),
        orig_addr: None,
        resp_addr: None,
        orig_port: None,
        resp_port: None,
        times: Vec::new(),
        keyword: Some("needle".to_string()),
        agent_id: None,
    };
    let ok = filter
        .check(
            None,
            None,
            None,
            None,
            None,
            None,
            Some("haystack NEEDLE".to_string()),
            None,
            None,
            None,
        )
        .unwrap();
    assert!(ok);

    let filter = SearchFilter {
        time: None,
        sensor: "src 1".to_string(),
        orig_addr: None,
        resp_addr: None,
        orig_port: None,
        resp_port: None,
        times: Vec::new(),
        keyword: Some("needle".to_string()),
        agent_id: None,
    };
    let missing_text = filter
        .check(None, None, None, None, None, None, None, None, None, None)
        .unwrap();
    assert!(!missing_text);

    let filter = SearchFilter {
        time: None,
        sensor: "src 1".to_string(),
        orig_addr: None,
        resp_addr: None,
        orig_port: None,
        resp_port: None,
        times: Vec::new(),
        keyword: Some("needle".to_string()),
        agent_id: None,
    };
    let mismatch = filter
        .check(
            None,
            None,
            None,
            None,
            None,
            None,
            Some("haystack".to_string()),
            None,
            None,
            None,
        )
        .unwrap();
    assert!(!mismatch);
}

#[test]
fn network_filter_matches_all_fields() {
    let filter = NetworkFilter {
        time: None,
        sensor: "src 1".to_string(),
        orig_addr: Some(IpRange {
            start: Some("192.168.4.1".to_string()),
            end: Some("192.168.4.10".to_string()),
        }),
        resp_addr: Some(IpRange {
            start: Some("192.168.4.2".to_string()),
            end: Some("192.168.4.20".to_string()),
        }),
        orig_port: Some(PortRange {
            start: Some(1000),
            end: Some(2000),
        }),
        resp_port: Some(PortRange {
            start: Some(1500),
            end: Some(2500),
        }),
        hosts: None,
        ports: None,
        protos: None,
        vlans: None,
        channels: None,
        orig_l2_bytes: None,
        resp_l2_bytes: None,
        total_l2_bytes: None,
        community_id: None,
        community_id_seed: None,
        detections: None,
        detections_mode: None,
        direction: None,
        internal_networks: None,
    };

    let ok = filter
        .check(
            Some("192.168.4.5".parse().unwrap()),
            Some("192.168.4.6".parse().unwrap()),
            Some(1500),
            Some(1600),
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap();
    assert!(ok);
}

#[test]
fn string_number_usize_from_usize() {
    let value = StringNumberUsize::from(42usize);
    assert_eq!(value, StringNumberUsize(42));
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn search_http_with_data_giganto_cluster() {
    let query = r#"
    {
        searchHttpRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "searchHttpRawEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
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
    assert_eq!(
        res.data.to_string(),
        "{searchHttpRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
    mock.assert_async().await;
}

#[tokio::test]
async fn search_conn_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.conn_store().unwrap();

    let [time1, time2, time3, time4] = fixed_search_time_nanos();

    insert_conn_raw_event(&store, "src 1", time1);
    insert_conn_raw_event(&store, "src 1", time2);
    insert_conn_raw_event(&store, "src 1", time3);
    insert_conn_raw_event(&store, "src 1", time4);

    let query = r#"
    {
        searchConnRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{searchConnRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn search_conn_with_data_giganto_cluster() {
    let query = r#"
    {
        searchConnRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "searchConnRawEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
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
    assert_eq!(
        res.data.to_string(),
        "{searchConnRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
    mock.assert_async().await;
}

#[tokio::test]
async fn search_dns_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.dns_store().unwrap();

    let [time1, time2, time3, time4] = fixed_search_time_nanos();

    insert_dns_raw_event(&store, "src 1", time1);
    insert_dns_raw_event(&store, "src 1", time2);
    insert_dns_raw_event(&store, "src 1", time3);
    insert_dns_raw_event(&store, "src 1", time4);

    let query = r#"
    {
        searchDnsRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "31.3.245.130", end: "31.3.245.135" }
                origPort: { start: 70, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{searchDnsRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn search_dns_with_data_giganto_cluster() {
    let query = r#"
    {
        searchDnsRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "31.3.245.130", end: "31.3.245.135" }
                origPort: { start: 70, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "searchDnsRawEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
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
    assert_eq!(
        res.data.to_string(),
        "{searchDnsRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
    mock.assert_async().await;
}

#[tokio::test]
async fn search_malformed_dns_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.malformed_dns_store().unwrap();

    let [time1, time2, time3, time4] = fixed_search_time_nanos();

    insert_malformed_dns_raw_event(&store, "src 1", time1);
    insert_malformed_dns_raw_event(&store, "src 1", time2);
    insert_malformed_dns_raw_event(&store, "src 1", time3);
    insert_malformed_dns_raw_event(&store, "src 1", time4);

    let query = r#"
    {
        searchMalformedDnsRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "31.3.245.130", end: "31.3.245.135" }
                origPort: { start: 70, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{searchMalformedDnsRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn search_malformed_dns_with_data_giganto_cluster() {
    let query = r#"
    {
        searchMalformedDnsRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "31.3.245.130", end: "31.3.245.135" }
                origPort: { start: 70, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "searchMalformedDnsRawEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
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
    assert_eq!(
        res.data.to_string(),
        "{searchMalformedDnsRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
    mock.assert_async().await;
}

#[tokio::test]
async fn search_rdp_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.rdp_store().unwrap();

    let [time1, time2, time3, time4] = fixed_search_time_nanos();

    insert_rdp_raw_event(&store, "src 1", time1);
    insert_rdp_raw_event(&store, "src 1", time2);
    insert_rdp_raw_event(&store, "src 1", time3);
    insert_rdp_raw_event(&store, "src 1", time4);

    let query = r#"
    {
        searchRdpRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{searchRdpRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn search_rdp_with_data_giganto_cluster() {
    let query = r#"
    {
        searchRdpRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "searchRdpRawEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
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
    assert_eq!(
        res.data.to_string(),
        "{searchRdpRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
    mock.assert_async().await;
}

#[tokio::test]
async fn search_smtp_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.smtp_store().unwrap();

    let [time1, time2, time3, time4] = fixed_search_time_nanos();

    insert_smtp_raw_event(&store, "src 1", time1);
    insert_smtp_raw_event(&store, "src 1", time2);
    insert_smtp_raw_event(&store, "src 1", time3);
    insert_smtp_raw_event(&store, "src 1", time4);

    let query = r#"
    {
        searchSmtpRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{searchSmtpRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn search_smtp_with_data_giganto_cluster() {
    let query = r#"
    {
        searchSmtpRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "searchSmtpRawEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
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
    assert_eq!(
        res.data.to_string(),
        "{searchSmtpRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
    mock.assert_async().await;
}

#[tokio::test]
async fn search_ntlm_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.ntlm_store().unwrap();

    let [time1, time2, time3, time4] = fixed_search_time_nanos();

    insert_ntlm_raw_event(&store, "src 1", time1);
    insert_ntlm_raw_event(&store, "src 1", time2);
    insert_ntlm_raw_event(&store, "src 1", time3);
    insert_ntlm_raw_event(&store, "src 1", time4);

    let query = r#"
    {
        searchNtlmRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{searchNtlmRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn search_ntlm_with_data_giganto_cluster() {
    let query = r#"
    {
        searchNtlmRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "searchNtlmRawEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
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
    assert_eq!(
        res.data.to_string(),
        "{searchNtlmRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
    mock.assert_async().await;
}

#[tokio::test]
async fn search_kerberos_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.kerberos_store().unwrap();

    let [time1, time2, time3, time4] = fixed_search_time_nanos();

    insert_kerberos_raw_event(&store, "src 1", time1);
    insert_kerberos_raw_event(&store, "src 1", time2);
    insert_kerberos_raw_event(&store, "src 1", time3);
    insert_kerberos_raw_event(&store, "src 1", time4);

    let query = r#"
    {
        searchKerberosRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{searchKerberosRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
}

#[tokio::test]
async fn search_kerberos_skips_old_shape_record() {
    let schema = TestSchema::new();
    let store = schema.db.kerberos_store().unwrap();

    let [_, time2, time3, _] = fixed_search_time_nanos();
    insert_raw_event_bytes(
        &store,
        "src 1",
        time2,
        &old_shape_kerberos_bytes(&kerberos_body()),
    );
    insert_kerberos_raw_event(&store, "src 1", time3);

    let query = r#"
    {
        searchKerberosRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                times:["2020-01-01T00:01:01Z","2020-01-01T01:01:01Z"]
            }
        )
    }"#;
    let res = schema.execute(query).await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    assert_eq!(
        res.data.to_string(),
        "{searchKerberosRawEvents: [\"2020-01-01T01:01:01Z\"]}"
    );
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn search_kerberos_with_data_giganto_cluster() {
    let query = r#"
    {
        searchKerberosRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "searchKerberosRawEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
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
    assert_eq!(
        res.data.to_string(),
        "{searchKerberosRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
    mock.assert_async().await;
}

#[tokio::test]
async fn search_ssh_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.ssh_store().unwrap();

    let [time1, time2, time3, time4] = fixed_search_time_nanos();

    insert_ssh_raw_event(&store, "src 1", time1);
    insert_ssh_raw_event(&store, "src 1", time2);
    insert_ssh_raw_event(&store, "src 1", time3);
    insert_ssh_raw_event(&store, "src 1", time4);

    let query = r#"
    {
        searchSshRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{searchSshRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn search_ssh_with_data_giganto_cluster() {
    let query = r#"
    {
        searchSshRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "searchSshRawEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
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
    assert_eq!(
        res.data.to_string(),
        "{searchSshRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
    mock.assert_async().await;
}

#[tokio::test]
async fn search_dce_rpc_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.dce_rpc_store().unwrap();

    let [time1, time2, time3, time4] = fixed_search_time_nanos();

    insert_dce_rpc_raw_event(&store, "src 1", time1);
    insert_dce_rpc_raw_event(&store, "src 1", time2);
    insert_dce_rpc_raw_event(&store, "src 1", time3);
    insert_dce_rpc_raw_event(&store, "src 1", time4);

    let query = r#"
    {
        searchDceRpcRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{searchDceRpcRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn search_dce_rpc_with_data_giganto_cluster() {
    let query = r#"
    {
        searchDceRpcRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "searchDceRpcRawEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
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
    assert_eq!(
        res.data.to_string(),
        "{searchDceRpcRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
    mock.assert_async().await;
}

#[tokio::test]
async fn search_ftp_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.ftp_store().unwrap();

    let [time1, time2, time3, time4] = fixed_search_time_nanos();

    insert_ftp_raw_event(&store, "src 1", time1);
    insert_ftp_raw_event(&store, "src 1", time2);
    insert_ftp_raw_event(&store, "src 1", time3);
    insert_ftp_raw_event(&store, "src 1", time4);

    let query = r#"
    {
        searchFtpRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "31.3.245.130", end: "31.3.245.135" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{searchFtpRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn search_ftp_with_data_giganto_cluster() {
    let query = r#"
    {
        searchFtpRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "31.3.245.130", end: "31.3.245.135" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "searchFtpRawEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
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
    assert_eq!(
        res.data.to_string(),
        "{searchFtpRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
    mock.assert_async().await;
}

#[tokio::test]
async fn search_mqtt_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.mqtt_store().unwrap();

    let [time1, time2, time3, time4] = fixed_search_time_nanos();

    insert_mqtt_raw_event(&store, "src 1", time1);
    insert_mqtt_raw_event(&store, "src 1", time2);
    insert_mqtt_raw_event(&store, "src 1", time3);
    insert_mqtt_raw_event(&store, "src 1", time4);

    let query = r#"
    {
        searchMqttRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "31.3.245.130", end: "31.3.245.135" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{searchMqttRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn search_mqtt_with_data_giganto_cluster() {
    let query = r#"
    {
        searchMqttRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "31.3.245.130", end: "31.3.245.135" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "searchMqttRawEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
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
    assert_eq!(
        res.data.to_string(),
        "{searchMqttRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
    mock.assert_async().await;
}

#[tokio::test]
async fn search_ldap_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.ldap_store().unwrap();

    let [time1, time2, time3, time4] = fixed_search_time_nanos();

    insert_ldap_raw_event(&store, "src 1", time1);
    insert_ldap_raw_event(&store, "src 1", time2);
    insert_ldap_raw_event(&store, "src 1", time3);
    insert_ldap_raw_event(&store, "src 1", time4);

    let query = r#"
    {
        searchLdapRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "31.3.245.130", end: "31.3.245.135" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{searchLdapRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn search_ldap_with_data_giganto_cluster() {
    let query = r#"
    {
        searchLdapRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "31.3.245.130", end: "31.3.245.135" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "searchLdapRawEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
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
    assert_eq!(
        res.data.to_string(),
        "{searchLdapRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
    mock.assert_async().await;
}

#[tokio::test]
async fn search_tls_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.tls_store().unwrap();

    let [time1, time2, time3, time4] = fixed_search_time_nanos();

    insert_tls_raw_event(&store, "src 1", time1);
    insert_tls_raw_event(&store, "src 1", time2);
    insert_tls_raw_event(&store, "src 1", time3);
    insert_tls_raw_event(&store, "src 1", time4);

    let query = r#"
    {
        searchTlsRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "31.3.245.130", end: "31.3.245.135" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{searchTlsRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn search_tls_with_data_giganto_cluster() {
    let query = r#"
    {
        searchTlsRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "31.3.245.130", end: "31.3.245.135" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "searchTlsRawEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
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
    assert_eq!(
        res.data.to_string(),
        "{searchTlsRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
    mock.assert_async().await;
}

#[tokio::test]
async fn search_smb_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.smb_store().unwrap();

    let [time1, time2, time3, time4] = fixed_search_time_nanos();

    insert_smb_raw_event(&store, "src 1", time1);
    insert_smb_raw_event(&store, "src 1", time2);
    insert_smb_raw_event(&store, "src 1", time3);
    insert_smb_raw_event(&store, "src 1", time4);

    let query = r#"
    {
        searchSmbRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "31.3.245.130", end: "31.3.245.135" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{searchSmbRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn search_smb_with_data_giganto_cluster() {
    let query = r#"
    {
        searchSmbRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "31.3.245.130", end: "31.3.245.135" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "searchSmbRawEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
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
    assert_eq!(
        res.data.to_string(),
        "{searchSmbRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
    mock.assert_async().await;
}

#[tokio::test]
async fn search_nfs_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.nfs_store().unwrap();

    let [time1, time2, time3, time4] = fixed_search_time_nanos();

    insert_nfs_raw_event(&store, "src 1", time1);
    insert_nfs_raw_event(&store, "src 1", time2);
    insert_nfs_raw_event(&store, "src 1", time3);
    insert_nfs_raw_event(&store, "src 1", time4);

    let query = r#"
    {
        searchNfsRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "31.3.245.130", end: "31.3.245.135" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{searchNfsRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn search_nfs_with_data_giganto_cluster() {
    let query = r#"
    {
        searchNfsRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "31.3.245.130", end: "31.3.245.135" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "searchNfsRawEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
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
    assert_eq!(
        res.data.to_string(),
        "{searchNfsRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
    mock.assert_async().await;
}

#[tokio::test]
async fn search_bootp_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.bootp_store().unwrap();

    let [time1, time2, time3, time4] = fixed_search_time_nanos();

    insert_bootp_raw_event(&store, "src 1", time1);
    insert_bootp_raw_event(&store, "src 1", time2);
    insert_bootp_raw_event(&store, "src 1", time3);
    insert_bootp_raw_event(&store, "src 1", time4);

    let query = r#"
    {
        searchBootpRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "31.3.245.130", end: "31.3.245.135" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{searchBootpRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn search_bootp_with_data_giganto_cluster() {
    let query = r#"
    {
        searchBootpRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "31.3.245.130", end: "31.3.245.135" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "searchBootpRawEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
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
    assert_eq!(
        res.data.to_string(),
        "{searchBootpRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
    mock.assert_async().await;
}

#[tokio::test]
async fn search_dhcp_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.dhcp_store().unwrap();

    let [time1, time2, time3, time4] = fixed_search_time_nanos();

    insert_dhcp_raw_event(&store, "src 1", time1);
    insert_dhcp_raw_event(&store, "src 1", time2);
    insert_dhcp_raw_event(&store, "src 1", time3);
    insert_dhcp_raw_event(&store, "src 1", time4);

    let query = r#"
    {
        searchDhcpRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "31.3.245.130", end: "31.3.245.135" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{searchDhcpRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
}

#[tokio::test]
async fn search_dhcp_skips_old_shape_record() {
    let schema = TestSchema::new();
    let store = schema.db.dhcp_store().unwrap();

    let [_, time2, time3, _] = fixed_search_time_nanos();
    insert_dhcp_raw_event(&store, "src 1", time2);
    insert_raw_event_bytes(&store, "src 1", time3, &old_shape_dhcp_bytes(&dhcp_body()));

    let query = r#"
    {
        searchDhcpRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                times:["2020-01-01T00:01:01Z","2020-01-01T01:01:01Z"]
            }
        )
    }"#;
    let res = schema.execute(query).await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    assert_eq!(
        res.data.to_string(),
        "{searchDhcpRawEvents: [\"2020-01-01T00:01:01Z\"]}"
    );
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn search_dhcp_with_data_giganto_cluster() {
    let query = r#"
    {
        searchDhcpRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "31.3.245.130", end: "31.3.245.135" }
                origPort: { start: 46377, end: 46380 }
                respPort: { start: 75, end: 85 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "searchDhcpRawEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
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
    assert_eq!(
        res.data.to_string(),
        "{searchDhcpRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
    mock.assert_async().await;
}

#[tokio::test]
async fn search_radius_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.radius_store().unwrap();

    let [time1, time2, time3, time4] = fixed_search_time_nanos();

    insert_radius_raw_event(&store, "src 1", time1);
    insert_radius_raw_event(&store, "src 1", time2);
    insert_radius_raw_event(&store, "src 1", time3);
    insert_radius_raw_event(&store, "src 1", time4);

    let query = r#"
    {
        searchRadiusRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 1"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "31.3.245.130", end: "31.3.245.135" }
                origPort: { start: 1810, end: 1815 }
                respPort: { start: 1810, end: 1815 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{searchRadiusRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn search_radius_with_data_giganto_cluster() {
    let query = r#"
    {
        searchRadiusRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "31.3.245.130", end: "31.3.245.135" }
                origPort: { start: 1810, end: 1815 }
                respPort: { start: 1810, end: 1815 }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "searchRadiusRawEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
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
    assert_eq!(
        res.data.to_string(),
        "{searchRadiusRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
    mock.assert_async().await;
}

#[tokio::test]
async fn search_icmp_with_data() {
    let schema = TestSchema::new();
    let store = schema.db.icmp_store().unwrap();

    let [time1, time2] = fixed_icmp_search_time_nanos();

    insert_icmp_raw_event(&store, "src 1", time1);
    insert_icmp_raw_event(&store, "src 1", time2);

    let query = r#"
    {
        searchIcmpRawEvents(
            filter: {
                sensor: "src 1"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;
    let res = schema.execute(query).await;
    assert_eq!(
        res.data.to_string(),
        "{searchIcmpRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn search_icmp_with_data_giganto_cluster() {
    let query = r#"
    {
        searchIcmpRawEvents(
            filter: {
                time: { start: "2020-01-01T00:01:01Z", end: "2020-01-01T01:01:02Z" }
                sensor: "src 2"
                origAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                respAddr: { start: "192.168.4.75", end: "192.168.4.79" }
                times:["2020-01-01T00:00:01Z","2020-01-01T00:01:01Z","2020-01-01T01:01:01Z","2020-01-02T00:00:01Z"]
            }
        )
    }"#;

    let mut peer_server = mockito::Server::new_async().await;
    let peer_response_mock_data = r#"
    {
        "data": {
            "searchIcmpRawEvents": [
                "2020-01-01T00:01:01+00:00",
                "2020-01-01T01:01:01+00:00"
            ]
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
    assert_eq!(
        res.data.to_string(),
        "{searchIcmpRawEvents: [\"2020-01-01T00:01:01Z\", \"2020-01-01T01:01:01Z\"]}"
    );
    mock.assert_async().await;
}

#[tokio::test]
async fn zero_size_pagination_respects_cursor_and_filter_bounds() {
    let schema = TestSchema::new();
    let store = schema.db.conn_store().unwrap();
    for offset in 0..5 {
        insert_conn_raw_event_with_addr_port(
            &store,
            "src 1",
            FIXED_TIME1_NANOS + offset,
            None,
            Some(if offset == 2 { 101 } else { 100 }),
            None,
            None,
        );
    }
    for root in ["connRawEvents", "networkRawEvents"] {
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
                    r#"{{ {root}(filter: {{ sensor: "src 1", origPort: {{ start: 101, end: 102 }} }},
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
                (
                    r#"sensor: "src 1", origPort: { start: 101, end: 102 }"#,
                    true,
                ),
                (r#"sensor: "missing""#, false),
                (
                    r#"sensor: "src 1", time: { end: "2020-01-01T00:00:00Z" }"#,
                    false,
                ),
                (r#"sensor: "src 1", origPort: { start: 999 }"#, false),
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
    let store = schema.db.conn_store().unwrap();
    for offset in 0..105 {
        insert_conn_raw_event(&store, "src 1", FIXED_TIME1_NANOS + offset);
    }
    for root in ["connRawEvents", "networkRawEvents"] {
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
    let store = schema.db.dns_store().unwrap();
    insert_dns_raw_event(&store, "src 1", FIXED_TIME1_NANOS);
    for (size_arg, flag) in [("first", "hasNextPage"), ("last", "hasPreviousPage")] {
        let response = schema
            .execute(&format!(
                r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {size_arg}: 0) {{
                edges {{ cursor }} pageInfo {{ hasNextPage hasPreviousPage }}
            }} }}"#,
            ))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let data = response.data.into_json().unwrap();
        assert_eq!(data["networkRawEvents"]["edges"], serde_json::json!([]));
        assert_eq!(data["networkRawEvents"]["pageInfo"][flag], true);
    }
}

const NETWORK_IDENTIFICATION_QUERY: &str = r#"
    {
        networkRawEvents(filter: { sensor: "src 1" }, first: 10) {
            edges {
                node {
                    __typename
                    ... on KerberosRawEvent {
                        msgType
                        preauth
                        reqEtypes
                        encPartEtype
                        ticketEtype
                    }
                    ... on DhcpRawEvent {
                        msgType
                        xid
                        chaddr
                        srcMac
                    }
                }
            }
        }
    }"#;

const NETWORK_IDENTIFICATION_EXPECTED: &str = "{networkRawEvents: {edges: [\
    {node: {__typename: \"KerberosRawEvent\", msgType: 10, preauth: 2, reqEtypes: [18, 17, 23, -135], \
    encPartEtype: null, ticketEtype: null}}, \
    {node: {__typename: \"KerberosRawEvent\", msgType: 11, preauth: 2, reqEtypes: [], \
    encPartEtype: 18, ticketEtype: -128}}, \
    {node: {__typename: \"DhcpRawEvent\", msgType: 0, xid: \"2147483649\", \
    chaddr: [0, 26, 43, 60, 77, 94], srcMac: [170, 187, 204, 0, 17, 34]}}, \
    {node: {__typename: \"DhcpRawEvent\", msgType: 0, xid: \"7\", chaddr: [], srcMac: null}}]}}";

#[tokio::test]
async fn network_raw_events_identification_fields() {
    let schema = TestSchema::new();
    let kerberos_store = schema.db.kerberos_store().unwrap();
    let dhcp_store = schema.db.dhcp_store().unwrap();
    let (time1, _) = fixed_time_nanos();
    insert_kerberos_raw_event(&kerberos_store, "src 1", time1);
    insert_raw_event_bytes(
        &kerberos_store,
        "src 1",
        time1 + 1,
        &bincode::serialize(&kerberos_reply_body()).unwrap(),
    );
    insert_dhcp_raw_event(&dhcp_store, "src 1", time1 + 2);
    let without_mac = Dhcp {
        xid: 7,
        chaddr: vec![],
        src_mac: None,
        ..dhcp_body()
    };
    insert_raw_event_bytes(
        &dhcp_store,
        "src 1",
        time1 + 3,
        &bincode::serialize(&without_mac).unwrap(),
    );

    let res = schema.execute(NETWORK_IDENTIFICATION_QUERY).await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    assert_eq!(res.data.to_string(), NETWORK_IDENTIFICATION_EXPECTED);
}

/// Returns the peer's JSON `node` of a `networkRawEvents` edge for a
/// `KerberosRawEvent`, with the given identification fields.
#[cfg(feature = "cluster")]
fn peer_kerberos_node(time: &str, identification: &str) -> String {
    format!(
        r#"{{
            "__typename": "KerberosRawEvent",
            "time": "{time}",
            "origAddr": "192.168.4.76",
            "respAddr": "192.168.4.76",
            "origPort": 46378,
            "respPort": 88,
            "proto": 17,
            "startTime": "{time}",
            "duration": "1000000000",
            "origPkts": "1",
            "respPkts": "1",
            "origL2Bytes": "100",
            "respL2Bytes": "200",
            "clientTime": "1",
            "serverTime": "1",
            "errorCode": "0",
            "clientRealm": "client_realm",
            "cnameType": 1,
            "cname": ["client_name"],
            "realm": "realm",
            "snameType": 1,
            "sname": ["service_name"],
            "inputPort": "",
            {identification}
        }}"#
    )
}

/// Returns the peer's JSON `node` of a `networkRawEvents` edge for a
/// `DhcpRawEvent`, with the given identification fields.
#[cfg(feature = "cluster")]
fn peer_dhcp_node(time: &str, identification: &str) -> String {
    format!(
        r#"{{
            "__typename": "DhcpRawEvent",
            "time": "{time}",
            "origAddr": "192.168.4.76",
            "respAddr": "31.3.245.133",
            "origPort": 46378,
            "respPort": 80,
            "proto": 17,
            "startTime": "{time}",
            "duration": "1000000000",
            "origPkts": "1",
            "respPkts": "1",
            "origL2Bytes": "100",
            "respL2Bytes": "200",
            "msgType": 0,
            "ciaddr": "192.168.4.1",
            "yiaddr": "192.168.4.2",
            "siaddr": "192.168.4.3",
            "giaddr": "192.168.4.4",
            "subnetMask": "192.168.4.5",
            "router": ["192.168.1.11"],
            "domainNameServer": ["192.168.1.33"],
            "reqIpAddr": "192.168.4.6",
            "leaseTime": "1",
            "serverId": "192.168.4.7",
            "paramReqList": [0, 1, 2],
            "message": "message",
            "renewalTime": "1",
            "rebindingTime": "1",
            "classId": [0, 1, 2],
            "clientIdType": 1,
            "clientId": [0, 1, 2],
            "options": [{{"code": 53, "value": [1]}}],
            "optionCodes": [],
            "inputPort": "",
            {identification}
        }}"#
    )
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn network_raw_events_identification_fields_giganto_cluster() {
    let nodes = [
        peer_kerberos_node(
            "2026-01-01T00:00:00+00:00",
            r#""msgType": 10, "preauth": 2, "reqEtypes": [18, 17, 23, -135],
            "encPartEtype": null, "ticketEtype": null"#,
        ),
        peer_kerberos_node(
            "2026-01-01T00:00:00.000000001+00:00",
            r#""msgType": 11, "preauth": 2, "reqEtypes": [],
            "encPartEtype": 18, "ticketEtype": -128"#,
        ),
        peer_dhcp_node(
            "2026-01-01T00:00:00.000000002+00:00",
            r#""xid": "2147483649", "chaddr": [0, 26, 43, 60, 77, 94],
            "srcMac": [170, 187, 204, 0, 17, 34], "op": 2, "htype": 1, "hops": 3, "flags": 32768, "sname": "boot.example", "file": "boot.img", "ipTtl": 64"#,
        ),
        peer_dhcp_node(
            "2026-01-01T00:00:00.000000003+00:00",
            r#""xid": "7", "chaddr": [], "srcMac": null, "op": 2, "htype": 1, "hops": 3, "flags": 32768, "sname": "boot.example", "file": "boot.img", "ipTtl": 64"#,
        ),
    ];
    let edges = nodes
        .iter()
        .map(|node| format!(r#"{{"cursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=", "node": {node}}}"#))
        .collect::<Vec<_>>()
        .join(",");
    let peer_response_mock_data = format!(
        r#"{{
            "data": {{
                "networkRawEvents": {{
                    "pageInfo": {{
                        "hasPreviousPage": false,
                        "hasNextPage": false,
                        "startCursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM=",
                        "endCursor": "cGl0YTIwMjNNQlAAF5gitjR0HIM="
                    }},
                    "edges": [{edges}]
                }}
            }}
        }}"#
    );

    let mut peer_server = mockito::Server::new_async().await;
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

    let query = NETWORK_IDENTIFICATION_QUERY.replace("src 1", "src 2");
    let res = schema.execute(&query).await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    assert_eq!(res.data.to_string(), NETWORK_IDENTIFICATION_EXPECTED);

    mock.assert_async().await;
}

/// Returns a capture origin whose channel tag differs from its VLAN, which must
/// never be mistaken for each other.
#[must_use]
pub(crate) fn capture_origin() -> CaptureOrigin {
    CaptureOrigin {
        input_port: "0000:3b:00.0".to_string(),
        channel_vlan: Some(100),
        vlan: Some(0),
    }
}

/// Adds the GraphQL fields of an empty origin, or of `capture_origin`, to an
/// expected node.
fn set_expected_origin(node: &mut serde_json::Value, empty: bool) {
    let (input_port, channel_vlan, vlan) = if empty {
        ("", None, None)
    } else {
        ("0000:3b:00.0", Some(100), Some(0))
    };
    node["inputPort"] = serde_json::json!(input_port);
    node["channelVlan"] = serde_json::json!(channel_vlan);
    node["vlan"] = serde_json::json!(vlan);
}

/// Creates an ARP test frame with explicit optional Ethernet fields.
#[must_use]
pub(crate) fn arp_body(start_time: i64) -> Arp {
    Arp {
        start_time,
        op: 1,
        sender_mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        sender_ip: "192.168.4.76".parse().unwrap(),
        target_mac: [0; 6],
        target_ip: "192.168.4.77".parse().unwrap(),
        eth_src_mac: Some([0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e]),
        eth_dst_mac: Some([0xff; 6]),
        gratuitous: false,
        origin: capture_origin(),
    }
}

const ARP_FIELDS: &str = "time startTime op senderMac senderIp targetMac targetIp ethSrcMac ethDstMac gratuitous inputPort channelVlan vlan";

async fn arp_query(schema: &TestSchema, query: &str) -> serde_json::Value {
    let response = schema.execute(query).await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    response.data.into_json().unwrap()
}

// Keep the assertions together to verify one shared sequence of collision keys.
#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn arp_collision_pagination_search_filters_and_network_merge() {
    use crate::{
        datetime::DateTime,
        storage::{StorageKey, UniqueAppend},
    };

    let schema = TestSchema::new();
    let store = schema.db.arp_store().unwrap();
    let first = arp_body(FIXED_TIME1_NANOS);
    let mut second = first.clone();
    second.sender_mac = [0x11; 6];
    let key = StorageKey::builder()
        .start_key("src 1")
        .end_key(FIXED_TIME1_NANOS)
        .build()
        .key();
    for (body, expected) in [
        (&first, UniqueAppend::Stored(FIXED_TIME1_NANOS)),
        (&second, UniqueAppend::Stored(FIXED_TIME1_NANOS + 1)),
        (&first, UniqueAppend::Duplicate(FIXED_TIME1_NANOS)),
    ] {
        assert_eq!(
            store
                .append_unique(&key, &bincode::serialize(body).unwrap())
                .await
                .unwrap(),
            expected
        );
    }
    insert_dns_raw_event(
        &schema.db.dns_store().unwrap(),
        "src 1",
        FIXED_TIME1_NANOS + 2,
    );
    let query = format!(
        r#"{{ arpRawEvents(filter: {{ sensor: "src 1" }}, first: 1) {{ pageInfo {{ hasNextPage endCursor }} edges {{ node {{ {ARP_FIELDS} }} }} }} }}"#
    );
    let data = arp_query(&schema, &query).await;
    let node = &data["arpRawEvents"]["edges"][0]["node"];
    assert_eq!(
        node,
        &serde_json::json!({
            "time": FIXED_TIME1, "startTime": FIXED_TIME1, "op": 1,
            "senderMac": "aa:bb:cc:dd:ee:ff", "senderIp": "192.168.4.76",
            "targetMac": "00:00:00:00:00:00", "targetIp": "192.168.4.77",
            "ethSrcMac": "00:1a:2b:3c:4d:5e", "ethDstMac": "ff:ff:ff:ff:ff:ff", "gratuitous": false,
            "inputPort": "0000:3b:00.0", "channelVlan": 100, "vlan": 0
        })
    );
    assert_eq!(data["arpRawEvents"]["pageInfo"]["hasNextPage"], true);
    let cursor = data["arpRawEvents"]["pageInfo"]["endCursor"]
        .as_str()
        .unwrap();
    let query = format!(
        r#"{{ arpRawEvents(filter: {{ sensor: "src 1" }}, after: "{cursor}", first: 1) {{ edges {{ node {{ {ARP_FIELDS} }} }} }} }}"#
    );
    let data = arp_query(&schema, &query).await;
    let shifted = DateTime::from_timestamp_nanos(FIXED_TIME1_NANOS + 1).to_string();
    let node = &data["arpRawEvents"]["edges"][0]["node"];
    assert_eq!(node["time"], shifted);
    assert_eq!(node["startTime"], FIXED_TIME1);
    assert_eq!(node["senderMac"], "11:11:11:11:11:11");
    for filter in [
        r#"origAddr: { start: "192.168.4.77" }"#.to_string(),
        r#"respAddr: { end: "192.168.4.77" }"#.to_string(),
        "origPort: { start: 0 }".to_string(),
        "respPort: { end: 65535 }".to_string(),
        format!(r#"time: {{ start: "{FIXED_TIME1}", end: "{FIXED_TIME1}" }}"#),
    ] {
        assert_raw_event_empty(
            &schema,
            "arpRawEvents",
            &format!(r#"sensor: "src 1" {filter}"#),
            "time",
        )
        .await;
    }
    let filter = format!(
        r#"sensor: "src 1" time: {{ start: "{shifted}", end: "{FIXED_TIME2}" }} origAddr: {{ start: "192.168.4.76", end: "192.168.4.77" }} respAddr: {{ start: "192.168.4.77", end: "192.168.4.78" }}"#
    );
    assert_raw_event_expected(
        &schema,
        "arpRawEvents",
        &filter,
        "time",
        &format!(r#"{{arpRawEvents: {{edges: [{{node: {{time: "{shifted}"}}}}]}}}}"#),
    )
    .await;
    assert_raw_event_empty(&schema, "arpRawEvents", r#"sensor: "other""#, "time").await;
    for (extra, matches) in [
        ("", true),
        (
            r#"origAddr: { start: "192.168.4.76", end: "192.168.4.77" } respAddr: { start: "192.168.4.77", end: "192.168.4.78" }"#,
            true,
        ),
        (r#"origAddr: { start: "192.168.4.77" }"#, false),
        (r#"respAddr: { end: "192.168.4.77" }"#, false),
        ("origPort: { start: 0 }", false),
        ("respPort: { start: 0 }", false),
        // Like other network records, ARP exposes no text for keyword searches.
        (r#"keyword: "AA:BB:CC""#, false),
    ] {
        let query = format!(
            r#"{{ searchArpRawEvents(filter: {{ sensor: "src 1" times: ["{FIXED_TIME1}", "{shifted}", "{FIXED_TIME2}"] {extra} }}) }}"#
        );
        let data = arp_query(&schema, &query).await;
        let expected = if matches {
            serde_json::json!([FIXED_TIME1, shifted])
        } else {
            serde_json::json!([])
        };
        assert_eq!(data["searchArpRawEvents"], expected);
    }
    for pagination in ["first: 3", "last: 3"] {
        let query = format!(
            r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {pagination}) {{ edges {{ node {{ __typename ... on ArpRawEvent {{ time startTime }} ... on DnsRawEvent {{ time }} }} }} }} }}"#
        );
        let data = arp_query(&schema, &query).await;
        let edges = data["networkRawEvents"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 3);
        assert_eq!(edges[0]["node"]["time"], FIXED_TIME1);
        assert_eq!(edges[1]["node"]["time"], shifted);
        assert_eq!(edges[1]["node"]["startTime"], FIXED_TIME1);
        assert_eq!(edges[2]["node"]["__typename"], "DnsRawEvent");
    }
    for pagination in ["first: 1", "last: 1"] {
        let query = format!(
            r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {pagination}) {{ pageInfo {{ startCursor endCursor }} edges {{ node {{ __typename }} }} }} }}"#
        );
        let data = arp_query(&schema, &query).await;
        let (argument, cursor) = if pagination.starts_with("first") {
            ("after", "endCursor")
        } else {
            ("before", "startCursor")
        };
        let cursor = data["networkRawEvents"]["pageInfo"][cursor]
            .as_str()
            .unwrap();
        let query = format!(
            r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {pagination}, {argument}: "{cursor}") {{ edges {{ node {{ ... on ArpRawEvent {{ time }} }} }} }} }}"#
        );
        let data = arp_query(&schema, &query).await;
        assert_eq!(
            data["networkRawEvents"]["edges"][0]["node"]["time"],
            shifted
        );
    }
}

#[tokio::test]
async fn arp_optional_values_and_operations() {
    use crate::storage::StorageKey;
    let schema = TestSchema::new();
    let store = schema.db.arp_store().unwrap();
    for (offset, op) in [1, 2, u16::MAX].into_iter().enumerate() {
        let body = Arp {
            op,
            origin: CaptureOrigin::default(),
            eth_src_mac: None,
            eth_dst_mac: None,
            gratuitous: true,
            ..arp_body(FIXED_TIME1_NANOS)
        };
        let key = StorageKey::builder()
            .start_key("src 1")
            .end_key(FIXED_TIME1_NANOS + i64::try_from(offset).unwrap())
            .build()
            .key();
        store
            .append(&key, &bincode::serialize(&body).unwrap())
            .unwrap();
    }
    let query = format!(
        r#"{{ arpRawEvents(filter: {{ sensor: "src 1" }}) {{ edges {{ node {{ {ARP_FIELDS} }} }} }} }}"#
    );
    let data = arp_query(&schema, &query).await;
    let edges = data["arpRawEvents"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 3);
    for (edge, op) in edges.iter().zip([1, 2, 65535]) {
        let node = &edge["node"];
        assert_eq!(node["op"], op);
        assert_eq!(node["gratuitous"], true);
        assert_eq!(node["inputPort"], "");
        assert!(node["channelVlan"].is_null());
        assert!(node["vlan"].is_null());
        assert!(node["ethSrcMac"].is_null());
        assert!(node["ethDstMac"].is_null());
    }
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn arp_cluster_paged_union_and_search_preserve_fields() {
    use serde_json::json;

    let mut peer = mockito::Server::new_async().await;
    let schema = TestSchema::new_with_graphql_peer(peer.socket_address().port());
    for union in [false, true] {
        let root = if union {
            "networkRawEvents"
        } else {
            "arpRawEvents"
        };
        let mut nodes = Vec::new();
        for (time, optional, op) in [
            (FIXED_TIME1, true, 1),
            ("2026-01-01T00:00:00.000000001Z", false, 65535),
        ] {
            let mut node = json!({
                "time": time, "startTime": FIXED_TIME1, "op": op,
                "senderMac": "aa:bb:cc:dd:ee:ff", "senderIp": "192.168.4.76",
                "targetMac": "00:00:00:00:00:00", "targetIp": "192.168.4.77",
                "ethSrcMac": null, "ethDstMac": null, "gratuitous": !optional
            });
            set_expected_origin(&mut node, !optional);
            if optional {
                node["ethSrcMac"] = json!("00:1a:2b:3c:4d:5e");
                node["ethDstMac"] = json!("ff:ff:ff:ff:ff:ff");
            }
            if union {
                node["__typename"] = json!("ArpRawEvent");
            }
            nodes.push(node);
        }
        let mock = peer.mock("POST", "/graphql").with_status(200).with_body(json!({"data": {root: {
            "pageInfo": {"hasPreviousPage": false, "hasNextPage": false, "startCursor": "cursor1", "endCursor": "cursor2"},
            "edges": [{"cursor": "cursor1", "node": nodes[0]}, {"cursor": "cursor2", "node": nodes[1]}]
        }}}).to_string()).create_async().await;
        let fields = if union {
            format!("__typename ... on ArpRawEvent {{ {ARP_FIELDS} }}")
        } else {
            ARP_FIELDS.to_string()
        };
        let query = format!(
            r#"{{ {root}(filter: {{ sensor: "src 2" }}) {{ edges {{ node {{ {fields} }} }} }} }}"#
        );
        let data = arp_query(&schema, &query).await;
        let edges = data[root]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 2);
        for (edge, node) in edges.iter().zip(nodes) {
            assert_eq!(edge["node"], node);
        }
        mock.assert_async().await;
        mock.remove_async().await;
    }
    let mock = peer
        .mock("POST", "/graphql")
        .with_status(200)
        .with_body(json!({"data": {"searchArpRawEvents": [FIXED_TIME1]}}).to_string())
        .create_async()
        .await;
    let data = arp_query(
        &schema,
        &format!(
            r#"{{ searchArpRawEvents(filter: {{ sensor: "src 2", times: ["{FIXED_TIME1}"] }}) }}"#
        ),
    )
    .await;
    assert_eq!(data["searchArpRawEvents"], json!([FIXED_TIME1]));
    mock.assert_async().await;
}

#[tokio::test]
async fn merged_queries_skip_undecodable_records() {
    let schema = TestSchema::new();
    let store = schema.db.conn_store().unwrap();
    let other = schema.db.dns_store().unwrap();
    let base = FIXED_TIME1_NANOS;
    for offset in [1, 3, 5] {
        insert_conn_raw_event(&store, "src 1", base + offset);
    }
    insert_dns_raw_event(&other, "src 1", base + 4);
    let query = |args: &str| {
        format!(
            r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {args}) {{
        edges {{ cursor node {{ __typename }} }} pageInfo {{ hasNextPage hasPreviousPage }}
    }} }}"#
        )
    };
    let baseline = schema.execute(&query("first: 20")).await;
    assert!(baseline.errors.is_empty(), "{:?}", baseline.errors);
    let baseline = baseline.data.into_json().unwrap();
    let edges = baseline["networkRawEvents"]["edges"].as_array().unwrap();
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
    let empty_store = schema.db.http_store().unwrap();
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
        .execute(
            r#"{ networkRawEvents(filter: { sensor: "src 1" }, first: 10) { edges { cursor } } }"#,
        )
        .await;
    assert!(
        response
            .errors
            .iter()
            .any(|error| error.message == "failed to read network events"),
        "{:?}",
        response.errors
    );
}

#[tokio::test]
async fn merged_queries_return_storage_errors_after_record() {
    let schema = TestSchema::new();
    let store = schema.db.conn_store().unwrap();
    insert_conn_raw_event(&store, "src 1", FIXED_TIME1_NANOS);
    for size_arg in ["first", "last"] {
        let query = format!(
            r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {size_arg}: 10) {{ edges {{ cursor }} }} }}"#
        );
        let baseline = schema.execute(&query).await;
        assert!(baseline.errors.is_empty(), "{:?}", baseline.errors);
        assert_eq!(
            baseline.data.into_json().unwrap()["networkRawEvents"]["edges"]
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
                .any(|error| error.message == "failed to read network events"),
            "{:?}",
            response.errors
        );
        assert_eq!(response.data, async_graphql::Value::Null);
    }
}

/// Every kind `networkRawEvents` merges reports a storage error from its
/// first read and from the read after its record was added to the page.
// Keep the complete kind matrix together so missing coverage is visible.
#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn merged_query_read_errors_for_every_kind() {
    macro_rules! check_kind {
        ($event:ty, $store:ident, $insert:expr) => {{
            let schema = TestSchema::new();
            let store = schema.db.$store().unwrap();
            $insert(&store);
            for after_record in [false, true] {
                for size_arg in ["first", "last"] {
                    let query = format!(
                        r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {size_arg}: 10) {{ edges {{ cursor }} }} }}"#
                    );
                    let baseline = schema.execute(&query).await;
                    assert!(baseline.errors.is_empty(), "{:?}", baseline.errors);
                    assert_eq!(
                        baseline.data.into_json().unwrap()["networkRawEvents"]["edges"]
                            .as_array()
                            .unwrap()
                            .len(),
                        1,
                        "{}",
                        stringify!($event)
                    );
                    let file = tempfile::NamedTempFile::new().unwrap();
                    let error = rocksdb::DB::open_default(file.path()).unwrap_err();
                    crate::storage::inject_filtered_iter_error_for::<$event>(error, after_record);
                    let response = schema.execute(&query).await;
                    assert!(
                        response
                            .errors
                            .iter()
                            .any(|error| error.message == "failed to read network events"),
                        "{} after_record={after_record} {size_arg}: {:?}",
                        stringify!($event),
                        response.errors
                    );
                    assert_eq!(response.data, async_graphql::Value::Null);
                }
            }
        }};
    }
    let time = FIXED_TIME1_NANOS;
    check_kind!(Conn, conn_store, |s| insert_conn_raw_event(
        s, "src 1", time
    ));
    check_kind!(Dns, dns_store, |s| insert_dns_raw_event(s, "src 1", time));
    check_kind!(MalformedDns, malformed_dns_store, |s| {
        insert_malformed_dns_raw_event(s, "src 1", time);
    });
    check_kind!(Http, http_store, |s| insert_http_raw_event(
        s, "src 1", time
    ));
    check_kind!(Rdp, rdp_store, |s| insert_rdp_raw_event(s, "src 1", time));
    check_kind!(Ntlm, ntlm_store, |s| insert_ntlm_raw_event(
        s, "src 1", time
    ));
    check_kind!(Kerberos, kerberos_store, |s| {
        insert_kerberos_raw_event(s, "src 1", time);
    });
    check_kind!(Ssh, ssh_store, |s| insert_ssh_raw_event(s, "src 1", time));
    check_kind!(DceRpc, dce_rpc_store, |s| {
        insert_dce_rpc_raw_event(s, "src 1", time);
    });
    check_kind!(Ftp, ftp_store, |s| insert_ftp_raw_event(s, "src 1", time));
    check_kind!(Mqtt, mqtt_store, |s| insert_mqtt_raw_event(
        s, "src 1", time
    ));
    check_kind!(Ldap, ldap_store, |s| insert_ldap_raw_event(
        s, "src 1", time
    ));
    check_kind!(Tls, tls_store, |s| insert_tls_raw_event(s, "src 1", time));
    check_kind!(Smb, smb_store, |s| insert_smb_raw_event(s, "src 1", time));
    check_kind!(Nfs, nfs_store, |s| insert_nfs_raw_event(s, "src 1", time));
    check_kind!(Smtp, smtp_store, |s| insert_smtp_raw_event(
        s, "src 1", time
    ));
    check_kind!(Bootp, bootp_store, |s| insert_bootp_raw_event(
        s, "src 1", time
    ));
    check_kind!(Dhcp, dhcp_store, |s| insert_dhcp_raw_event(
        s, "src 1", time
    ));
    check_kind!(Arp, arp_store, |s: &RawEventStore<Arp>| {
        let mut key = b"src 1\0".to_vec();
        key.extend_from_slice(&time.to_be_bytes());
        s.append(&key, &bincode::serialize(&arp_body(time)).unwrap())
            .unwrap();
    });
    check_kind!(
        giganto_client::ingest::network::TcpSyn,
        tcp_syn_store,
        |s: &RawEventStore<giganto_client::ingest::network::TcpSyn>| {
            let mut key = b"src 1\0".to_vec();
            key.extend_from_slice(&time.to_be_bytes());
            s.append(&key, &bincode::serialize(&tcp_syn_body(time)).unwrap())
                .unwrap();
        }
    );
    check_kind!(
        giganto_client::ingest::network::Mdns,
        mdns_store,
        |s: &RawEventStore<giganto_client::ingest::network::Mdns>| {
            let mut key = b"src 1\0".to_vec();
            key.extend_from_slice(&time.to_be_bytes());
            s.append(&key, &bincode::serialize(&mdns_body(time)).unwrap())
                .unwrap();
        }
    );
    check_kind!(
        giganto_client::ingest::network::Llmnr,
        llmnr_store,
        |s: &RawEventStore<giganto_client::ingest::network::Llmnr>| {
            let mut key = b"src 1\0".to_vec();
            key.extend_from_slice(&time.to_be_bytes());
            s.append(&key, &bincode::serialize(&llmnr_body(time)).unwrap())
                .unwrap();
        }
    );
    check_kind!(
        giganto_client::ingest::network::Dhcpv6,
        dhcpv6_store,
        |s: &RawEventStore<giganto_client::ingest::network::Dhcpv6>| {
            let mut key = b"src 1\0".to_vec();
            key.extend_from_slice(&time.to_be_bytes());
            s.append(&key, &bincode::serialize(&dhcpv6_body(time)).unwrap())
                .unwrap();
        }
    );
    check_kind!(
        giganto_client::ingest::network::Ndp,
        ndp_store,
        |s: &RawEventStore<giganto_client::ingest::network::Ndp>| {
            let mut key = b"src 1\0".to_vec();
            key.extend_from_slice(&time.to_be_bytes());
            s.append(&key, &bincode::serialize(&ndp::ndp_body(time)).unwrap())
                .unwrap();
        }
    );
    check_kind!(Radius, radius_store, |s| {
        insert_radius_raw_event(s, "src 1", time);
    });
    check_kind!(Icmp, icmp_store, |s| insert_icmp_raw_event(
        s, "src 1", time
    ));
}

#[tokio::test]
async fn merged_query_filters_after_undecodable_record() {
    let schema = TestSchema::new();
    let store = schema.db.conn_store().unwrap();
    let base = FIXED_TIME1_NANOS;
    let mut key = b"src 1\0".to_vec();
    key.extend_from_slice(&base.to_be_bytes());
    store.append(&key, b"invalid").unwrap();
    insert_conn_raw_event_with_addr_port(&store, "src 1", base + 1, None, Some(101), None, None);
    insert_conn_raw_event_with_addr_port(&store, "src 1", base + 2, None, Some(202), None, None);
    let response = schema.execute(r#"{ networkRawEvents(filter: { sensor: "src 1", origPort: { start: 101, end: 102 } }, first: 10) { edges { node { ... on ConnRawEvent { origPort } } } } }"#).await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    let data = response.data.into_json().unwrap();
    let edges = data["networkRawEvents"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0]["node"]["origPort"], 101);
}

#[tokio::test]
async fn merged_query_returns_storage_error_after_full_page() {
    // The read that decides whether another page follows fails once the page
    // is full. Whether more records exist is then unknown, so the query
    // reports the error instead of a page with a guessed `hasNextPage`.
    let schema = TestSchema::new();
    let store = schema.db.conn_store().unwrap();
    insert_conn_raw_event(&store, "src 1", FIXED_TIME1_NANOS);
    insert_conn_raw_event(&store, "src 1", FIXED_TIME1_NANOS + 1);
    for size_arg in ["first", "last"] {
        let query = format!(
            r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {size_arg}: 1) {{ edges {{ cursor }} pageInfo {{ hasNextPage hasPreviousPage }} }} }}"#
        );
        let baseline = schema.execute(&query).await;
        assert!(baseline.errors.is_empty(), "{:?}", baseline.errors);
        let baseline = baseline.data.into_json().unwrap();
        assert_eq!(
            baseline["networkRawEvents"]["edges"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        // The look-ahead read finds the second record.
        let more = if size_arg == "first" {
            "hasNextPage"
        } else {
            "hasPreviousPage"
        };
        assert_eq!(
            baseline["networkRawEvents"]["pageInfo"][more], true,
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
                .any(|error| error.message == "failed to read network events"),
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
    let store = schema.db.conn_store().unwrap();
    for offset in 0..3 {
        insert_conn_raw_event(&store, "src 1", FIXED_TIME1_NANOS + offset);
    }
    let baseline = schema
        .execute(
            r#"{ networkRawEvents(filter: { sensor: "src 1" }, first: 10) { edges { cursor } } }"#,
        )
        .await;
    assert!(baseline.errors.is_empty(), "{:?}", baseline.errors);
    let baseline = baseline.data.into_json().unwrap();
    let edges = baseline["networkRawEvents"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 3);
    let first = edges.first().unwrap()["cursor"].as_str().unwrap();
    let last = edges.last().unwrap()["cursor"].as_str().unwrap();
    for args in [
        format!(r#"after: "{first}", first: 10"#),
        format!(r#"before: "{last}", last: 10"#),
    ] {
        let query = format!(
            r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {args}) {{ edges {{ cursor }} }} }}"#
        );
        let response = schema.execute(&query).await;
        assert!(response.errors.is_empty(), "{args}: {:?}", response.errors);
        assert_eq!(
            response.data.into_json().unwrap()["networkRawEvents"]["edges"]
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
                .any(|error| error.message == "failed to read network events"),
            "{args}: {:?}",
            response.errors
        );
        assert_eq!(response.data, async_graphql::Value::Null, "{args}");
    }
}

#[tokio::test]
async fn merged_query_logs_undecodable_records_once() {
    let (logs, _guard) = crate::test_bootroot::capture_logs();
    let schema = TestSchema::new();
    let store = schema.db.conn_store().unwrap();
    let base = FIXED_TIME1_NANOS;
    for offset in [0, 2] {
        let mut key = b"src 1\0".to_vec();
        key.extend_from_slice(&(base + offset).to_be_bytes());
        store.append(&key, b"invalid").unwrap();
    }
    insert_conn_raw_event(&store, "src 1", base + 1);
    let response = schema
        .execute(
            r#"{ networkRawEvents(filter: { sensor: "src 1" }, first: 10) { edges { cursor } } }"#,
        )
        .await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    let contents = logs.contents();
    assert_eq!(
        contents.matches("Failed to decode events").count(),
        1,
        "{contents}"
    );
    assert!(contents.contains("kind=Conn"), "{contents}");
    assert!(contents.contains("sensor=src 1"), "{contents}");
    assert!(contents.contains("skipped=2"), "{contents}");
}

/// Reads the `time` of every edge of `networkRawEvents` as nanoseconds,
/// with the page's end cursor and whether another page follows.
async fn merged_network_page(
    schema: &TestSchema,
    args: &str,
) -> (Vec<i64>, Option<String>, Option<String>, bool, bool) {
    let query = format!(
        r"{{ networkRawEvents({args}) {{
            pageInfo {{ hasNextPage hasPreviousPage startCursor endCursor }}
            edges {{ node {{
                ... on ConnRawEvent {{ time }}
                ... on DnsRawEvent {{ time }}
                ... on HttpRawEvent {{ time }}
            }} }}
        }} }}"
    );
    let response = schema.execute(&query).await;
    assert!(response.errors.is_empty(), "{query}: {:?}", response.errors);
    let data = response.data.into_json().unwrap();
    let connection = &data["networkRawEvents"];
    let times = connection["edges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|edge| {
            let time = edge["node"]["time"]
                .as_str()
                .unwrap()
                .parse::<jiff::Timestamp>()
                .unwrap();
            i64::try_from(time.as_nanosecond()).unwrap()
        })
        .collect();
    let page_info = &connection["pageInfo"];
    (
        times,
        page_info["startCursor"].as_str().map(str::to_string),
        page_info["endCursor"].as_str().map(str::to_string),
        page_info["hasNextPage"].as_bool().unwrap(),
        page_info["hasPreviousPage"].as_bool().unwrap(),
    )
}

#[tokio::test]
async fn merged_network_events_cross_epoch_in_order() {
    let schema = TestSchema::new();
    let conn_store = schema.db.conn_store().unwrap();
    let dns_store = schema.db.dns_store().unwrap();
    let http_store = schema.db.http_store().unwrap();
    insert_conn_raw_event(&conn_store, "src1", -3);
    insert_dns_raw_event(&dns_store, "src1", -2);
    insert_conn_raw_event(&conn_store, "src1", -1);
    insert_http_raw_event(&http_store, "src1", 0);
    insert_dns_raw_event(&dns_store, "src1", 1);
    insert_conn_raw_event(&conn_store, "src1", 2);

    let range =
        r#"time: {start: "1969-12-31T23:59:59.999999998Z", end: "1970-01-01T00:00:00.000000002Z"}"#;
    for (filter, expected) in [
        (String::new(), vec![-3, -2, -1, 0, 1, 2]),
        (range.to_string(), vec![-2, -1, 0, 1]),
        (
            r#"time: {end: "1970-01-01T00:00:00Z"}"#.to_string(),
            vec![-3, -2, -1],
        ),
        (
            r#"time: {start: "1970-01-01T00:00:00Z"}"#.to_string(),
            vec![0, 1, 2],
        ),
    ] {
        let args = format!(r#"filter: {{sensor: "src1", {filter}}}"#);
        let (times, ..) = merged_network_page(&schema, &args).await;
        assert_eq!(times, expected, "{filter}");
        let args = format!(r#"filter: {{sensor: "src1", {filter}}}, last: 10"#);
        let (times, ..) = merged_network_page(&schema, &args).await;
        assert_eq!(times, expected, "last with {filter}");
    }

    // Forward pages of one record each, across the epoch.
    let mut cursor: Option<String> = None;
    let mut forward = Vec::new();
    loop {
        let after = cursor
            .as_ref()
            .map_or(String::new(), |c| format!(r#", after: "{c}""#));
        let args = format!(r#"filter: {{sensor: "src1", {range}}}, first: 1{after}"#);
        let (times, _, end, has_next, _) = merged_network_page(&schema, &args).await;
        forward.extend(times);
        if !has_next {
            break;
        }
        cursor = end;
    }
    assert_eq!(forward, [-2, -1, 0, 1]);

    // Backward pages of one record each, across the epoch.
    let mut cursor: Option<String> = None;
    let mut backward = Vec::new();
    loop {
        let before = cursor
            .as_ref()
            .map_or(String::new(), |c| format!(r#", before: "{c}""#));
        let args = format!(r#"filter: {{sensor: "src1", {range}}}, last: 1{before}"#);
        let (times, start, _, _, has_previous) = merged_network_page(&schema, &args).await;
        backward.splice(0..0, times);
        if !has_previous {
            break;
        }
        cursor = start;
    }
    assert_eq!(backward, [-2, -1, 0, 1]);
}

/// Returns DNS data covering every record-data variant, all sections and EDNS.
#[must_use]
pub(crate) fn structured_dns_body() -> Dns {
    use giganto_client::ingest::network::{
        DnsEdns, DnsEdnsOption, DnsRecordData, DnsResourceRecord,
    };

    let data = vec![
        DnsRecordData::Address("192.0.2.1".parse().unwrap()),
        DnsRecordData::Address("2001:db8::1".parse().unwrap()),
        DnsRecordData::Name("alias.example".to_string()),
        DnsRecordData::Mx {
            preference: 10,
            exchange: "mail.example".to_string(),
        },
        DnsRecordData::Srv {
            priority: 1,
            weight: 2,
            port: 443,
            target: "service.example".to_string(),
        },
        DnsRecordData::Txt(vec![b"hello".to_vec(), vec![0, 255]]),
        DnsRecordData::Soa {
            mname: "ns.example".to_string(),
            rname: "hostmaster.example".to_string(),
            serial: 1,
            refresh: 2,
            retry: 3,
            expire: 4,
            minimum: 5,
        },
        DnsRecordData::Raw(vec![0, 128, 255]),
        DnsRecordData::Text("imported value".to_string()),
    ];
    let records: Vec<_> = data
        .into_iter()
        .map(|data| DnsResourceRecord {
            name: "example.com".to_string(),
            rtype: 65280,
            class: 32769,
            ttl: u32::MAX,
            data,
        })
        .collect();
    let section_records = |section: &str, rtype, ttl| {
        records
            .iter()
            .cloned()
            .map(|mut record| {
                record.name = format!("{section}.example.com");
                record.rtype = rtype;
                record.ttl = ttl;
                record
            })
            .collect()
    };
    Dns {
        ad_flag: true,
        cd_flag: false,
        authorities: section_records("authority", 6, 60),
        additionals: section_records("additional", 28, 0),
        answers: records,
        edns: Some(DnsEdns {
            udp_payload_size: 4096,
            extended_rcode: 1,
            version: 2,
            dnssec_ok: true,
            options: vec![
                DnsEdnsOption {
                    code: 65001,
                    data: vec![0, 128, 255],
                },
                DnsEdnsOption {
                    code: 12,
                    data: vec![],
                },
            ],
        }),
        ..dns_body()
    }
}

const DNS_STRUCTURED_FIELDS: &str = "adFlag cdFlag answers { name rtype class ttl data } authorities { name rtype class ttl data } additionals { name rtype class ttl data } edns { udpPayloadSize extendedRcode version dnssecOk options { code data } }";
const DHCP_APPENDED_FIELDS: &str = "op htype hops flags sname file ipTtl";
const RADIUS_APPENDED_FIELDS: &str =
    "acctStatusType framedIp callingStationId calledStationId nasPortId acctSessionId";

fn structured_dns_expected(body: &Dns) -> serde_json::Value {
    let records = |records: &[giganto_client::ingest::network::DnsResourceRecord]| {
        records
            .iter()
            .map(|record| {
                serde_json::json!({
                    "name": record.name, "rtype": record.rtype, "class": record.class,
                    "ttl": record.ttl.to_string(), "data": record.data.to_string(),
                })
            })
            .collect::<Vec<_>>()
    };
    serde_json::json!({
        "adFlag": body.ad_flag, "cdFlag": body.cd_flag,
        "answers": records(&body.answers), "authorities": records(&body.authorities),
        "additionals": records(&body.additionals),
        "edns": body.edns.as_ref().map(|edns| serde_json::json!({
            "udpPayloadSize": edns.udp_payload_size, "extendedRcode": edns.extended_rcode,
            "version": edns.version, "dnssecOk": edns.dnssec_ok,
            "options": edns.options.iter().map(|option| serde_json::json!({"code": option.code, "data": option.data})).collect::<Vec<_>>()
        }))
    })
}

async fn assert_kind_and_union_fields(
    schema: &TestSchema,
    root: &str,
    kind: &str,
    fields: &str,
    expected: &[serde_json::Value],
) {
    for (root, selection) in [
        (root, fields.to_string()),
        ("networkRawEvents", format!("... on {kind} {{ {fields} }}")),
    ] {
        let response = schema.execute(&format!(r#"{{ {root}(filter: {{ sensor: "src 1" }}, first: 10) {{ edges {{ node {{ {selection} }} }} }} }}"#)).await;
        assert!(response.errors.is_empty(), "{root}: {:?}", response.errors);
        let data = response.data.into_json().unwrap();
        let nodes: Vec<_> = data[root]["edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| edge["node"].clone())
            .collect();
        assert_eq!(nodes, expected, "{root}");
    }
}

#[tokio::test]
async fn dns_structured_sections_and_optional_edns() {
    let schema = TestSchema::new();
    let body = structured_dns_body();
    let empty = Dns {
        ad_flag: false,
        cd_flag: true,
        answers: vec![],
        authorities: vec![],
        additionals: vec![],
        edns: None,
        ..dns_body()
    };
    let store = schema.db.dns_store().unwrap();
    for (offset, body) in [(0, &body), (1, &empty)] {
        insert_raw_event_bytes(
            &store,
            "src 1",
            FIXED_TIME1_NANOS + offset,
            &bincode::serialize(body).unwrap(),
        );
    }
    assert_kind_and_union_fields(
        &schema,
        "dnsRawEvents",
        "DnsRawEvent",
        DNS_STRUCTURED_FIELDS,
        &[
            structured_dns_expected(&body),
            structured_dns_expected(&empty),
        ],
    )
    .await;

    let response = schema
        .execute(r#"{ __type(name: "DnsRawEvent") { fields { name } } }"#)
        .await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    let fields = response.data.into_json().unwrap();
    for removed in ["answer", "ttl"] {
        assert!(
            !fields["__type"]["fields"]
                .as_array()
                .unwrap()
                .iter()
                .any(|field| field["name"] == removed)
        );
    }
    let expected_text = body.answer_texts();
    let converted: Vec<_> = body
        .answers
        .into_iter()
        .map(super::DnsResourceRecord::from)
        .map(|rr| rr.data)
        .collect();
    assert_eq!(converted, expected_text);
}

#[tokio::test]
async fn dhcp_and_radius_appended_fields() {
    let schema = TestSchema::new();
    let store = schema.db.dhcp_store().unwrap();
    for (offset, ip_ttl) in [(0, Some(64)), (1, None)] {
        let body = Dhcp {
            ip_ttl,
            ..dhcp_body()
        };
        insert_raw_event_bytes(
            &store,
            "src 1",
            FIXED_TIME1_NANOS + offset,
            &bincode::serialize(&body).unwrap(),
        );
    }
    let mut expected = serde_json::json!({"op": 2, "htype": 1, "hops": 3, "flags": 32768, "sname": "boot.example", "file": "boot.img", "ipTtl": 64});
    let first = expected.clone();
    expected["ipTtl"] = serde_json::Value::Null;
    assert_kind_and_union_fields(
        &schema,
        "dhcpRawEvents",
        "DhcpRawEvent",
        DHCP_APPENDED_FIELDS,
        &[first, expected],
    )
    .await;

    let schema = TestSchema::new();
    insert_radius_raw_event(
        &schema.db.radius_store().unwrap(),
        "src 1",
        FIXED_TIME1_NANOS,
    );
    assert_kind_and_union_fields(&schema, "radiusRawEvents", "RadiusRawEvent", RADIUS_APPENDED_FIELDS, &[serde_json::json!({
        "acctStatusType": "3", "framedIp": "10.0.0.9", "callingStationId": [0, 31, 255], "calledStationId": [0, 30, 254], "nasPortId": [87, 128], "acctSessionId": [44, 129]
    })]).await;
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn structured_records_relay_matches_local_queries() {
    use async_graphql::{Request, Variables};

    let local = TestSchema::new_with_ingest_sensors(&["src 2"]);
    let dns_store = local.db.dns_store().unwrap();
    let dhcp_store = local.db.dhcp_store().unwrap();
    let radius_store = local.db.radius_store().unwrap();
    for (offset, body) in [
        (0, structured_dns_body()),
        (
            1,
            Dns {
                ad_flag: false,
                cd_flag: true,
                answers: vec![],
                authorities: vec![],
                additionals: vec![],
                edns: None,
                ..dns_body()
            },
        ),
    ] {
        insert_raw_event_bytes(
            &dns_store,
            "src 2",
            FIXED_TIME1_NANOS + offset,
            &bincode::serialize(&body).unwrap(),
        );
    }
    for (offset, ip_ttl) in [(2, Some(64)), (3, None)] {
        insert_raw_event_bytes(
            &dhcp_store,
            "src 2",
            FIXED_TIME1_NANOS + offset,
            &bincode::serialize(&Dhcp {
                ip_ttl,
                ..dhcp_body()
            })
            .unwrap(),
        );
    }
    insert_raw_event_bytes(
        &radius_store,
        "src 2",
        FIXED_TIME1_NANOS + 4,
        &bincode::serialize(&radius_body()).unwrap(),
    );
    let mut peer_server = mockito::Server::new_async().await;
    let peer = TestSchema::new_with_graphql_peer(peer_server.socket_address().port());
    for (root, document) in [
        (
            "dnsRawEvents",
            include_str!("../client/schema/dns_raw_events.graphql"),
        ),
        (
            "dhcpRawEvents",
            include_str!("../client/schema/dhcp_raw_events.graphql"),
        ),
        (
            "radiusRawEvents",
            include_str!("../client/schema/radius_raw_events.graphql"),
        ),
        (
            "networkRawEvents",
            include_str!("../client/schema/network_raw_events.graphql"),
        ),
    ] {
        let request = || {
            Request::new(document).variables(Variables::from_json(
                serde_json::json!({"filter": {"sensor": "src 2"}, "first": 10}),
            ))
        };
        let local_response = local.schema.execute(request()).await;
        assert!(
            local_response.errors.is_empty(),
            "{root}: {:?}",
            local_response.errors
        );
        let expected = local_response.data.into_json().unwrap();
        let count = match root {
            "dnsRawEvents" | "dhcpRawEvents" => 2,
            "radiusRawEvents" => 1,
            _ => 5,
        };
        assert_eq!(expected[root]["edges"].as_array().unwrap().len(), count);
        let mock = peer_server
            .mock("POST", "/graphql")
            .with_status(200)
            .with_body(serde_json::json!({"data": expected}).to_string())
            .create_async()
            .await;
        let relayed = peer.schema.execute(request()).await;
        assert!(relayed.errors.is_empty(), "{root}: {:?}", relayed.errors);
        assert_eq!(relayed.data.into_json().unwrap(), expected, "{root}");
        mock.assert_async().await;
        mock.remove_async().await;
    }
}

/// Creates a `TcpSyn` fixture with every field populated.
#[must_use]
pub(crate) fn tcp_syn_body(start_time: i64) -> giganto_client::ingest::network::TcpSyn {
    let mut body: giganto_client::ingest::network::TcpSyn =
        serde_json::from_value(serde_json::json!({
            "orig_addr": "192.168.4.76",
            "orig_port": 46378,
            "resp_addr": "192.168.4.77",
            "resp_port": 80,
            "start_time": 0,
            "eth_src_mac": [
                0,
                26,
                43,
                60,
                77,
                94
            ],
            "eth_dst_mac": [
                255,
                255,
                255,
                255,
                255,
                255
            ],
            "ip_ttl": 64,
            "df": true,
            "tcp_flags": 194,
            "window": 65535,
            "window_scale": 14,
            "mss": 1460,
            "options": [
                2,
                1,
                3,
                0
            ],
            "origin": {"input_port": "0000:3b:00.0", "channel_vlan": 100, "vlan": 0}
        }))
        .unwrap();
    body.start_time = start_time;
    body
}

/// Creates a TCP SYN fixture with absent options and empty lists.
#[must_use]
pub(crate) fn empty_tcp_syn_body(start_time: i64) -> giganto_client::ingest::network::TcpSyn {
    let mut body: giganto_client::ingest::network::TcpSyn =
        serde_json::from_value(serde_json::json!({
            "orig_addr": "192.168.4.76",
            "orig_port": 46378,
            "resp_addr": "192.168.4.77",
            "resp_port": 80,
            "start_time": 0,
            "eth_src_mac": null,
            "eth_dst_mac": null,
            "ip_ttl": 64,
            "df": true,
            "tcp_flags": 194,
            "window": 65535,
            "window_scale": null,
            "mss": null,
            "options": [],
            "origin": {"input_port": "", "channel_vlan": null, "vlan": null}
        }))
        .unwrap();
    body.start_time = start_time;
    body
}

const TCP_SYN_FIELDS: &str = "time origAddr origPort respAddr respPort startTime ethSrcMac ethDstMac ipTtl df tcpFlags window windowScale mss options inputPort channelVlan vlan";

fn expected_tcp_syn(empty: bool) -> serde_json::Value {
    let mut node = if empty {
        serde_json::json!({
            "origAddr": "192.168.4.76",
            "origPort": 46378,
            "respAddr": "192.168.4.77",
            "respPort": 80,
            "startTime": "2026-01-01T00:00:00Z",
            "ethSrcMac": null,
            "ethDstMac": null,
            "ipTtl": 64,
            "df": true,
            "tcpFlags": 194,
            "window": 65535,
            "windowScale": null,
            "mss": null,
            "options": [],
            "time": "2026-01-01T00:00:00Z"
        })
    } else {
        serde_json::json!({
            "origAddr": "192.168.4.76",
            "origPort": 46378,
            "respAddr": "192.168.4.77",
            "respPort": 80,
            "startTime": "2026-01-01T00:00:00Z",
            "ethSrcMac": "00:1a:2b:3c:4d:5e",
            "ethDstMac": "ff:ff:ff:ff:ff:ff",
            "ipTtl": 64,
            "df": true,
            "tcpFlags": 194,
            "window": 65535,
            "windowScale": 14,
            "mss": 1460,
            "options": [
                2,
                1,
                3,
                0
            ],
            "time": "2026-01-01T00:00:00Z"
        })
    };
    set_expected_origin(&mut node, empty);
    node
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn tcp_syn_collision_pagination_search_filters_and_network_merge() {
    use crate::{
        datetime::DateTime,
        storage::{StorageKey, UniqueAppend},
    };

    let schema = TestSchema::new();
    let store = schema.db.tcp_syn_store().unwrap();
    let first = tcp_syn_body(FIXED_TIME1_NANOS);
    let mut second = first.clone();
    second.eth_src_mac = Some([0x11; 6]);
    let key = StorageKey::builder()
        .start_key("src 1")
        .end_key(FIXED_TIME1_NANOS)
        .build()
        .key();
    for (body, expected) in [
        (&first, UniqueAppend::Stored(FIXED_TIME1_NANOS)),
        (&second, UniqueAppend::Stored(FIXED_TIME1_NANOS + 1)),
        (&first, UniqueAppend::Duplicate(FIXED_TIME1_NANOS)),
    ] {
        assert_eq!(
            store
                .append_unique(&key, &bincode::serialize(body).unwrap())
                .await
                .unwrap(),
            expected
        );
    }
    insert_dns_raw_event(
        &schema.db.dns_store().unwrap(),
        "src 1",
        FIXED_TIME1_NANOS + 2,
    );
    let query = format!(
        r#"{{ tcpSynRawEvents(filter: {{ sensor: "src 1" }}, first: 1) {{ pageInfo {{ hasNextPage endCursor }} edges {{ node {{ {TCP_SYN_FIELDS} }} }} }} }}"#
    );
    let data = arp_query(&schema, &query).await;
    let node = &data["tcpSynRawEvents"]["edges"][0]["node"];
    assert_eq!(node, &expected_tcp_syn(false));
    assert_eq!(data["tcpSynRawEvents"]["pageInfo"]["hasNextPage"], true);
    let cursor = data["tcpSynRawEvents"]["pageInfo"]["endCursor"]
        .as_str()
        .unwrap();
    let query = format!(
        r#"{{ tcpSynRawEvents(filter: {{ sensor: "src 1" }}, after: "{cursor}", first: 1) {{ edges {{ node {{ {TCP_SYN_FIELDS} }} }} }} }}"#
    );
    let data = arp_query(&schema, &query).await;
    let shifted = DateTime::from_timestamp_nanos(FIXED_TIME1_NANOS + 1).to_string();
    let node = &data["tcpSynRawEvents"]["edges"][0]["node"];
    assert_eq!(node["time"], shifted);
    assert_eq!(node["startTime"], FIXED_TIME1);
    assert_eq!(node["ethSrcMac"], "11:11:11:11:11:11");
    for filter in [
        r#"origAddr: { start: "192.168.4.77" }"#.to_string(),
        r#"respAddr: { end: "192.168.4.77" }"#.to_string(),
        "origPort: { start: 60000 }".to_string(),
        "respPort: { end: 1 }".to_string(),
        format!(r#"time: {{ start: "{FIXED_TIME1}", end: "{FIXED_TIME1}" }}"#),
    ] {
        assert_raw_event_empty(
            &schema,
            "tcpSynRawEvents",
            &format!(r#"sensor: "src 1" {filter}"#),
            "time",
        )
        .await;
    }
    let filter = format!(
        r#"sensor: "src 1" time: {{ start: "{shifted}", end: "{FIXED_TIME2}" }} origAddr: {{ start: "192.168.4.76", end: "192.168.4.77" }} respAddr: {{ start: "192.168.4.77", end: "192.168.4.78" }} origPort: {{ start: 1, end: 60000 }} respPort: {{ start: 1, end: 60000 }}"#
    );
    assert_raw_event_expected(
        &schema,
        "tcpSynRawEvents",
        &filter,
        "time",
        &format!(r#"{{tcpSynRawEvents: {{edges: [{{node: {{time: "{shifted}"}}}}]}}}}"#),
    )
    .await;
    assert_raw_event_empty(&schema, "tcpSynRawEvents", r#"sensor: "other""#, "time").await;
    for (extra, matches) in [
        ("", true),
        (
            r#"origAddr: { start: "192.168.4.76", end: "192.168.4.77" } respAddr: { start: "192.168.4.77", end: "192.168.4.78" }"#,
            true,
        ),
        (r#"origAddr: { start: "192.168.4.77" }"#, false),
        (r#"respAddr: { end: "192.168.4.77" }"#, false),
        ("origPort: { start: 0 }", true),
        ("respPort: { start: 0 }", true),
        // Network records expose no text for keyword searches.
        (r#"keyword: "AA:BB:CC""#, false),
    ] {
        let query = format!(
            r#"{{ searchTcpSynRawEvents(filter: {{ sensor: "src 1" times: ["{FIXED_TIME1}", "{shifted}", "{FIXED_TIME2}"] {extra} }}) }}"#
        );
        let data = arp_query(&schema, &query).await;
        let expected = if matches {
            serde_json::json!([FIXED_TIME1, shifted])
        } else {
            serde_json::json!([])
        };
        assert_eq!(data["searchTcpSynRawEvents"], expected);
    }
    for pagination in ["first: 3", "last: 3"] {
        let query = format!(
            r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {pagination}) {{ edges {{ node {{ __typename ... on TcpSynRawEvent {{ time startTime }} ... on DnsRawEvent {{ time }} }} }} }} }}"#
        );
        let data = arp_query(&schema, &query).await;
        let edges = data["networkRawEvents"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 3);
        assert_eq!(edges[0]["node"]["time"], FIXED_TIME1);
        assert_eq!(edges[1]["node"]["time"], shifted);
        assert_eq!(edges[1]["node"]["startTime"], FIXED_TIME1);
        assert_eq!(edges[2]["node"]["__typename"], "DnsRawEvent");
    }
    for pagination in ["first: 1", "last: 1"] {
        let query = format!(
            r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {pagination}) {{ pageInfo {{ startCursor endCursor }} edges {{ node {{ __typename }} }} }} }}"#
        );
        let data = arp_query(&schema, &query).await;
        let (argument, cursor) = if pagination.starts_with("first") {
            ("after", "endCursor")
        } else {
            ("before", "startCursor")
        };
        let cursor = data["networkRawEvents"]["pageInfo"][cursor]
            .as_str()
            .unwrap();
        let query = format!(
            r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {pagination}, {argument}: "{cursor}") {{ edges {{ node {{ ... on TcpSynRawEvent {{ time }} }} }} }} }}"#
        );
        let data = arp_query(&schema, &query).await;
        assert_eq!(
            data["networkRawEvents"]["edges"][0]["node"]["time"],
            shifted
        );
    }
}

#[tokio::test]
async fn tcp_syn_empty_values() {
    use crate::storage::StorageKey;
    let schema = TestSchema::new();
    let body = empty_tcp_syn_body(FIXED_TIME1_NANOS);
    let key = StorageKey::builder()
        .start_key("src 1")
        .end_key(FIXED_TIME1_NANOS)
        .build()
        .key();
    schema
        .db
        .tcp_syn_store()
        .unwrap()
        .append(&key, &bincode::serialize(&body).unwrap())
        .unwrap();
    let query = format!(
        r#"{{ tcpSynRawEvents(filter: {{ sensor: "src 1" }}) {{ edges {{ node {{ {TCP_SYN_FIELDS} }} }} }} }}"#
    );
    let data = arp_query(&schema, &query).await;
    assert_eq!(
        data["tcpSynRawEvents"]["edges"][0]["node"],
        expected_tcp_syn(true)
    );
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn tcp_syn_cluster_paged_union_and_search_preserve_fields() {
    use serde_json::json;
    let mut peer = mockito::Server::new_async().await;
    let schema = TestSchema::new_with_graphql_peer(peer.socket_address().port());
    let after = "opaque-peer-cursor:19";
    for union in [false, true] {
        let root = if union {
            "networkRawEvents"
        } else {
            "tcpSynRawEvents"
        };
        let mut nodes = vec![expected_tcp_syn(false), expected_tcp_syn(true)];
        nodes[1]["time"] = json!("2026-01-01T00:00:00.000000001Z");
        if union {
            for node in &mut nodes {
                node["__typename"] = json!("TcpSynRawEvent");
            }
        }
        let mock = peer.mock("POST", "/graphql")
            .match_body(mockito::Matcher::PartialJson(json!({"variables": {"after": after, "first": 2}})))
            .with_status(200).with_body(json!({"data": {root: {
            "pageInfo": {"hasPreviousPage": false, "hasNextPage": false, "startCursor": "cursor1", "endCursor": "cursor2"},
            "edges": [{"cursor": "cursor1", "node": nodes[0]}, {"cursor": "cursor2", "node": nodes[1]}]
        }}}).to_string()).create_async().await;
        let fields = if union {
            format!("__typename ... on TcpSynRawEvent {{ {TCP_SYN_FIELDS} }}")
        } else {
            TCP_SYN_FIELDS.to_string()
        };
        let data = arp_query(&schema, &format!(r#"{{ {root}(filter: {{ sensor: "src 2" }}, after: "{after}", first: 2) {{ pageInfo {{ startCursor endCursor }} edges {{ cursor node {{ {fields} }} }} }} }}"#)).await;
        assert_eq!(data[root]["pageInfo"]["startCursor"], "cursor1");
        assert_eq!(data[root]["pageInfo"]["endCursor"], "cursor2");
        assert_eq!(data[root]["edges"][0]["cursor"], "cursor1");
        assert_eq!(data[root]["edges"][1]["cursor"], "cursor2");
        for (edge, node) in data[root]["edges"].as_array().unwrap().iter().zip(nodes) {
            assert_eq!(edge["node"], node);
        }
        mock.assert_async().await;
        mock.remove_async().await;
    }
    let mock = peer
        .mock("POST", "/graphql")
        .with_status(200)
        .with_body(json!({"data": {"searchTcpSynRawEvents": [FIXED_TIME1]}}).to_string())
        .create_async()
        .await;
    let data = arp_query(&schema, &format!(r#"{{ searchTcpSynRawEvents(filter: {{ sensor: "src 2", times: ["{FIXED_TIME1}"] }}) }}"#)).await;
    assert_eq!(data["searchTcpSynRawEvents"], json!([FIXED_TIME1]));
    mock.assert_async().await;
}

/// Creates a `Dhcpv6` fixture with every field populated.
#[must_use]
// Keep the complete relay and scope fixture together for review.
#[allow(clippy::too_many_lines)]
pub(crate) fn dhcpv6_body(start_time: i64) -> giganto_client::ingest::network::Dhcpv6 {
    let mut body: giganto_client::ingest::network::Dhcpv6 =
        serde_json::from_value(serde_json::json!({
            "orig_addr": "2001:db8::76",
            "orig_port": 547,
            "resp_addr": "2001:db8::77",
            "resp_port": 546,
            "start_time": 0,
            "eth_src_mac": [
                0,
                26,
                43,
                60,
                77,
                94
            ],
            "relays": [
                {
                    "msg_type": 12,
                    "hop_count": 2,
                    "link_addr": "2001:db8::1",
                    "peer_addr": "2001:db8::2",
                    "options": [
                        {
                            "code": 101,
                            "data": [
                                0,
                                128,
                                255
                            ]
                        }
                    ]
                },
                {
                    "msg_type": 13,
                    "hop_count": 1,
                    "link_addr": "::",
                    "peer_addr": "fe80::1",
                    "options": [
                        {
                            "code": 102,
                            "data": [
                                0,
                                128,
                                255
                            ]
                        }
                    ]
                }
            ],
            "msg_type": 7,
            "transaction_id": 16_777_215,
            "client_duid": [
                0,
                1,
                255
            ],
            "server_duid": [
                0,
                2,
                128
            ],
            "ia_na": [
                {
                    "iaid": u32::MAX,
                    "t1": 100,
                    "t2": 200,
                    "addresses": [
                        {
                            "addr": "2001:db8::10",
                            "preferred_lifetime": u32::MAX,
                            "valid_lifetime": 4000,
                            "status": {
                                "code": 3,
                                "message": "scope 3"
                            },
                            "options": [
                                {
                                    "code": 103,
                                    "data": [
                                        0,
                                        128,
                                        255
                                    ]
                                }
                            ]
                        }
                    ],
                    "status": {
                        "code": 2,
                        "message": "scope 2"
                    },
                    "options": [
                        {
                            "code": 104,
                            "data": [
                                0,
                                128,
                                255
                            ]
                        }
                    ]
                }
            ],
            "ia_pd": [
                {
                    "iaid": 10,
                    "t1": 300,
                    "t2": 400,
                    "prefixes": [
                        {
                            "prefix": "2001:db8:100::",
                            "prefix_len": 56,
                            "preferred_lifetime": 3000,
                            "valid_lifetime": u32::MAX,
                            "status": {
                                "code": 5,
                                "message": "scope 5"
                            },
                            "options": [
                                {
                                    "code": 105,
                                    "data": [
                                        0,
                                        128,
                                        255
                                    ]
                                }
                            ]
                        }
                    ],
                    "status": {
                        "code": 4,
                        "message": "scope 4"
                    },
                    "options": [
                        {
                            "code": 106,
                            "data": [
                                0,
                                128,
                                255
                            ]
                        }
                    ]
                }
            ],
            "status": {
                "code": 1,
                "message": "scope 1"
            },
            "options": [
                {
                    "code": 13,
                    "data": [
                        0,
                        6,
                        101
                    ]
                },
                {
                    "code": 3,
                    "data": [
                        1,
                        2
                    ]
                },
                {
                    "code": 25,
                    "data": [
                        3
                    ]
                },
                {
                    "code": 26,
                    "data": [
                        4
                    ]
                },
                {
                    "code": 5,
                    "data": [
                        5
                    ]
                }
            ],
            "origin": {"input_port": "0000:3b:00.0", "channel_vlan": 100, "vlan": 0}
        }))
        .unwrap();
    body.start_time = start_time;
    body
}

/// Creates a `DHCPv6` fixture with absent options and empty lists.
#[must_use]
pub(crate) fn empty_dhcpv6_body(start_time: i64) -> giganto_client::ingest::network::Dhcpv6 {
    let mut body: giganto_client::ingest::network::Dhcpv6 =
        serde_json::from_value(serde_json::json!({
            "orig_addr": "2001:db8::76",
            "orig_port": 547,
            "resp_addr": "2001:db8::77",
            "resp_port": 546,
            "start_time": 0,
            "eth_src_mac": null,
            "relays": [],
            "msg_type": 7,
            "transaction_id": 16_777_215,
            "client_duid": [],
            "server_duid": [],
            "ia_na": [],
            "ia_pd": [],
            "status": null,
            "options": [],
            "origin": {"input_port": "", "channel_vlan": null, "vlan": null}
        }))
        .unwrap();
    body.start_time = start_time;
    body
}

const DHCPV6_FIELDS: &str = "time origAddr origPort respAddr respPort startTime ethSrcMac relays { msgType hopCount linkAddr peerAddr options { code data } } msgType transactionId clientDuid serverDuid iaNa { iaid t1 t2 addresses { addr preferredLifetime validLifetime status { code message } options { code data } } status { code message } options { code data } } iaPd { iaid t1 t2 prefixes { prefix prefixLen preferredLifetime validLifetime status { code message } options { code data } } status { code message } options { code data } } status { code message } options { code data } inputPort channelVlan vlan";

// Spell out every GraphQL value independently of the conversion code.
#[allow(clippy::too_many_lines)]
fn expected_dhcpv6(empty: bool) -> serde_json::Value {
    let mut node = if empty {
        serde_json::json!({
            "origAddr": "2001:db8::76",
            "origPort": 547,
            "respAddr": "2001:db8::77",
            "respPort": 546,
            "startTime": "2026-01-01T00:00:00Z",
            "ethSrcMac": null,
            "relays": [],
            "msgType": 7,
            "transactionId": "16777215",
            "clientDuid": [],
            "serverDuid": [],
            "iaNa": [],
            "iaPd": [],
            "status": null,
            "options": [],
            "time": "2026-01-01T00:00:00Z"
        })
    } else {
        serde_json::json!({
            "origAddr": "2001:db8::76",
            "origPort": 547,
            "respAddr": "2001:db8::77",
            "respPort": 546,
            "startTime": "2026-01-01T00:00:00Z",
            "ethSrcMac": "00:1a:2b:3c:4d:5e",
            "relays": [
                {
                    "msgType": 12,
                    "hopCount": 2,
                    "linkAddr": "2001:db8::1",
                    "peerAddr": "2001:db8::2",
                    "options": [
                        {
                            "code": 101,
                            "data": [
                                0,
                                128,
                                255
                            ]
                        }
                    ]
                },
                {
                    "msgType": 13,
                    "hopCount": 1,
                    "linkAddr": "::",
                    "peerAddr": "fe80::1",
                    "options": [
                        {
                            "code": 102,
                            "data": [
                                0,
                                128,
                                255
                            ]
                        }
                    ]
                }
            ],
            "msgType": 7,
            "transactionId": "16777215",
            "clientDuid": [
                0,
                1,
                255
            ],
            "serverDuid": [
                0,
                2,
                128
            ],
            "iaNa": [
                {
                    "iaid": "4294967295",
                    "t1": "100",
                    "t2": "200",
                    "addresses": [
                        {
                            "addr": "2001:db8::10",
                            "preferredLifetime": "4294967295",
                            "validLifetime": "4000",
                            "status": {
                                "code": 3,
                                "message": "scope 3"
                            },
                            "options": [
                                {
                                    "code": 103,
                                    "data": [
                                        0,
                                        128,
                                        255
                                    ]
                                }
                            ]
                        }
                    ],
                    "status": {
                        "code": 2,
                        "message": "scope 2"
                    },
                    "options": [
                        {
                            "code": 104,
                            "data": [
                                0,
                                128,
                                255
                            ]
                        }
                    ]
                }
            ],
            "iaPd": [
                {
                    "iaid": "10",
                    "t1": "300",
                    "t2": "400",
                    "prefixes": [
                        {
                            "prefix": "2001:db8:100::",
                            "prefixLen": 56,
                            "preferredLifetime": "3000",
                            "validLifetime": "4294967295",
                            "status": {
                                "code": 5,
                                "message": "scope 5"
                            },
                            "options": [
                                {
                                    "code": 105,
                                    "data": [
                                        0,
                                        128,
                                        255
                                    ]
                                }
                            ]
                        }
                    ],
                    "status": {
                        "code": 4,
                        "message": "scope 4"
                    },
                    "options": [
                        {
                            "code": 106,
                            "data": [
                                0,
                                128,
                                255
                            ]
                        }
                    ]
                }
            ],
            "status": {
                "code": 1,
                "message": "scope 1"
            },
            "options": [
                {
                    "code": 13,
                    "data": [
                        0,
                        6,
                        101
                    ]
                },
                {
                    "code": 3,
                    "data": [
                        1,
                        2
                    ]
                },
                {
                    "code": 25,
                    "data": [
                        3
                    ]
                },
                {
                    "code": 26,
                    "data": [
                        4
                    ]
                },
                {
                    "code": 5,
                    "data": [
                        5
                    ]
                }
            ],
            "time": "2026-01-01T00:00:00Z"
        })
    };
    set_expected_origin(&mut node, empty);
    node
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn dhcpv6_collision_pagination_search_filters_and_network_merge() {
    use crate::{
        datetime::DateTime,
        storage::{StorageKey, UniqueAppend},
    };

    let schema = TestSchema::new();
    let store = schema.db.dhcpv6_store().unwrap();
    let first = dhcpv6_body(FIXED_TIME1_NANOS);
    let mut second = first.clone();
    second.eth_src_mac = Some([0x11; 6]);
    let key = StorageKey::builder()
        .start_key("src 1")
        .end_key(FIXED_TIME1_NANOS)
        .build()
        .key();
    for (body, expected) in [
        (&first, UniqueAppend::Stored(FIXED_TIME1_NANOS)),
        (&second, UniqueAppend::Stored(FIXED_TIME1_NANOS + 1)),
        (&first, UniqueAppend::Duplicate(FIXED_TIME1_NANOS)),
    ] {
        assert_eq!(
            store
                .append_unique(&key, &bincode::serialize(body).unwrap())
                .await
                .unwrap(),
            expected
        );
    }
    insert_dns_raw_event(
        &schema.db.dns_store().unwrap(),
        "src 1",
        FIXED_TIME1_NANOS + 2,
    );
    let query = format!(
        r#"{{ dhcpv6RawEvents(filter: {{ sensor: "src 1" }}, first: 1) {{ pageInfo {{ hasNextPage endCursor }} edges {{ node {{ {DHCPV6_FIELDS} }} }} }} }}"#
    );
    let data = arp_query(&schema, &query).await;
    let node = &data["dhcpv6RawEvents"]["edges"][0]["node"];
    assert_eq!(node, &expected_dhcpv6(false));
    assert_eq!(data["dhcpv6RawEvents"]["pageInfo"]["hasNextPage"], true);
    let cursor = data["dhcpv6RawEvents"]["pageInfo"]["endCursor"]
        .as_str()
        .unwrap();
    let query = format!(
        r#"{{ dhcpv6RawEvents(filter: {{ sensor: "src 1" }}, after: "{cursor}", first: 1) {{ edges {{ node {{ {DHCPV6_FIELDS} }} }} }} }}"#
    );
    let data = arp_query(&schema, &query).await;
    let shifted = DateTime::from_timestamp_nanos(FIXED_TIME1_NANOS + 1).to_string();
    let node = &data["dhcpv6RawEvents"]["edges"][0]["node"];
    assert_eq!(node["time"], shifted);
    assert_eq!(node["startTime"], FIXED_TIME1);
    assert_eq!(node["ethSrcMac"], "11:11:11:11:11:11");
    for filter in [
        r#"origAddr: { start: "2001:db8::77" }"#.to_string(),
        r#"respAddr: { end: "2001:db8::77" }"#.to_string(),
        "origPort: { start: 60000 }".to_string(),
        "respPort: { end: 1 }".to_string(),
        format!(r#"time: {{ start: "{FIXED_TIME1}", end: "{FIXED_TIME1}" }}"#),
    ] {
        assert_raw_event_empty(
            &schema,
            "dhcpv6RawEvents",
            &format!(r#"sensor: "src 1" {filter}"#),
            "time",
        )
        .await;
    }
    let filter = format!(
        r#"sensor: "src 1" time: {{ start: "{shifted}", end: "{FIXED_TIME2}" }} origAddr: {{ start: "2001:db8::76", end: "2001:db8::77" }} respAddr: {{ start: "2001:db8::77", end: "2001:db8::78" }} origPort: {{ start: 1, end: 60000 }} respPort: {{ start: 1, end: 60000 }}"#
    );
    assert_raw_event_expected(
        &schema,
        "dhcpv6RawEvents",
        &filter,
        "time",
        &format!(r#"{{dhcpv6RawEvents: {{edges: [{{node: {{time: "{shifted}"}}}}]}}}}"#),
    )
    .await;
    assert_raw_event_empty(&schema, "dhcpv6RawEvents", r#"sensor: "other""#, "time").await;
    for (extra, matches) in [
        ("", true),
        (
            r#"origAddr: { start: "2001:db8::76", end: "2001:db8::77" } respAddr: { start: "2001:db8::77", end: "2001:db8::78" }"#,
            true,
        ),
        (r#"origAddr: { start: "2001:db8::77" }"#, false),
        (r#"respAddr: { end: "2001:db8::77" }"#, false),
        ("origPort: { start: 0 }", true),
        ("respPort: { start: 0 }", true),
        // Network records expose no text for keyword searches.
        (r#"keyword: "AA:BB:CC""#, false),
    ] {
        let query = format!(
            r#"{{ searchDhcpv6RawEvents(filter: {{ sensor: "src 1" times: ["{FIXED_TIME1}", "{shifted}", "{FIXED_TIME2}"] {extra} }}) }}"#
        );
        let data = arp_query(&schema, &query).await;
        let expected = if matches {
            serde_json::json!([FIXED_TIME1, shifted])
        } else {
            serde_json::json!([])
        };
        assert_eq!(data["searchDhcpv6RawEvents"], expected);
    }
    for pagination in ["first: 3", "last: 3"] {
        let query = format!(
            r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {pagination}) {{ edges {{ node {{ __typename ... on Dhcpv6RawEvent {{ time startTime }} ... on DnsRawEvent {{ time }} }} }} }} }}"#
        );
        let data = arp_query(&schema, &query).await;
        let edges = data["networkRawEvents"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 3);
        assert_eq!(edges[0]["node"]["time"], FIXED_TIME1);
        assert_eq!(edges[1]["node"]["time"], shifted);
        assert_eq!(edges[1]["node"]["startTime"], FIXED_TIME1);
        assert_eq!(edges[2]["node"]["__typename"], "DnsRawEvent");
    }
    for pagination in ["first: 1", "last: 1"] {
        let query = format!(
            r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {pagination}) {{ pageInfo {{ startCursor endCursor }} edges {{ node {{ __typename }} }} }} }}"#
        );
        let data = arp_query(&schema, &query).await;
        let (argument, cursor) = if pagination.starts_with("first") {
            ("after", "endCursor")
        } else {
            ("before", "startCursor")
        };
        let cursor = data["networkRawEvents"]["pageInfo"][cursor]
            .as_str()
            .unwrap();
        let query = format!(
            r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {pagination}, {argument}: "{cursor}") {{ edges {{ node {{ ... on Dhcpv6RawEvent {{ time }} }} }} }} }}"#
        );
        let data = arp_query(&schema, &query).await;
        assert_eq!(
            data["networkRawEvents"]["edges"][0]["node"]["time"],
            shifted
        );
    }
}

#[tokio::test]
async fn dhcpv6_empty_values() {
    use crate::storage::StorageKey;
    let schema = TestSchema::new();
    let body = empty_dhcpv6_body(FIXED_TIME1_NANOS);
    let key = StorageKey::builder()
        .start_key("src 1")
        .end_key(FIXED_TIME1_NANOS)
        .build()
        .key();
    schema
        .db
        .dhcpv6_store()
        .unwrap()
        .append(&key, &bincode::serialize(&body).unwrap())
        .unwrap();
    let query = format!(
        r#"{{ dhcpv6RawEvents(filter: {{ sensor: "src 1" }}) {{ edges {{ node {{ {DHCPV6_FIELDS} }} }} }} }}"#
    );
    let data = arp_query(&schema, &query).await;
    assert_eq!(
        data["dhcpv6RawEvents"]["edges"][0]["node"],
        expected_dhcpv6(true)
    );
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn dhcpv6_cluster_paged_union_and_search_preserve_fields() {
    use serde_json::json;
    let mut peer = mockito::Server::new_async().await;
    let schema = TestSchema::new_with_graphql_peer(peer.socket_address().port());
    let after = "opaque-peer-cursor:19";
    for union in [false, true] {
        let root = if union {
            "networkRawEvents"
        } else {
            "dhcpv6RawEvents"
        };
        let mut nodes = vec![expected_dhcpv6(false), expected_dhcpv6(true)];
        nodes[1]["time"] = json!("2026-01-01T00:00:00.000000001Z");
        if union {
            for node in &mut nodes {
                node["__typename"] = json!("Dhcpv6RawEvent");
            }
        }
        let mock = peer.mock("POST", "/graphql")
            .match_body(mockito::Matcher::PartialJson(json!({"variables": {"after": after, "first": 2}})))
            .with_status(200).with_body(json!({"data": {root: {
            "pageInfo": {"hasPreviousPage": false, "hasNextPage": false, "startCursor": "cursor1", "endCursor": "cursor2"},
            "edges": [{"cursor": "cursor1", "node": nodes[0]}, {"cursor": "cursor2", "node": nodes[1]}]
        }}}).to_string()).create_async().await;
        let fields = if union {
            format!("__typename ... on Dhcpv6RawEvent {{ {DHCPV6_FIELDS} }}")
        } else {
            DHCPV6_FIELDS.to_string()
        };
        let data = arp_query(&schema, &format!(r#"{{ {root}(filter: {{ sensor: "src 2" }}, after: "{after}", first: 2) {{ pageInfo {{ startCursor endCursor }} edges {{ cursor node {{ {fields} }} }} }} }}"#)).await;
        assert_eq!(data[root]["pageInfo"]["startCursor"], "cursor1");
        assert_eq!(data[root]["pageInfo"]["endCursor"], "cursor2");
        assert_eq!(data[root]["edges"][0]["cursor"], "cursor1");
        assert_eq!(data[root]["edges"][1]["cursor"], "cursor2");
        for (edge, node) in data[root]["edges"].as_array().unwrap().iter().zip(nodes) {
            assert_eq!(edge["node"], node);
        }
        mock.assert_async().await;
        mock.remove_async().await;
    }
    let mock = peer
        .mock("POST", "/graphql")
        .with_status(200)
        .with_body(json!({"data": {"searchDhcpv6RawEvents": [FIXED_TIME1]}}).to_string())
        .create_async()
        .await;
    let data = arp_query(&schema, &format!(r#"{{ searchDhcpv6RawEvents(filter: {{ sensor: "src 2", times: ["{FIXED_TIME1}"] }}) }}"#)).await;
    assert_eq!(data["searchDhcpv6RawEvents"], json!([FIXED_TIME1]));
    mock.assert_async().await;
}

/// A SYN and its connection can share a sensor and key timestamp.
#[tokio::test]
async fn tcp_syn_and_dhcpv6_union_pagination_preserves_equal_timestamps() {
    use crate::storage::StorageKey;

    let schema = TestSchema::new();
    let key = StorageKey::builder()
        .start_key("src 1")
        .end_key(FIXED_TIME1_NANOS)
        .build()
        .key();
    insert_conn_raw_event(&schema.db.conn_store().unwrap(), "src 1", FIXED_TIME1_NANOS);
    schema
        .db
        .tcp_syn_store()
        .unwrap()
        .append(
            &key,
            &bincode::serialize(&tcp_syn_body(FIXED_TIME1_NANOS)).unwrap(),
        )
        .unwrap();
    schema
        .db
        .dhcpv6_store()
        .unwrap()
        .append(
            &key,
            &bincode::serialize(&dhcpv6_body(FIXED_TIME1_NANOS)).unwrap(),
        )
        .unwrap();

    for (pagination, argument, cursor_field, flag) in [
        ("first: 1", "after", "endCursor", "hasNextPage"),
        ("last: 1", "before", "startCursor", "hasPreviousPage"),
    ] {
        let mut cursor_argument = String::new();
        let mut kinds = Vec::new();
        for page in 0..3 {
            let query = format!(
                r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {pagination} {cursor_argument}) {{ pageInfo {{ startCursor endCursor hasNextPage hasPreviousPage }} edges {{ node {{ __typename }} }} }} }}"#
            );
            let data = arp_query(&schema, &query).await;
            let connection = &data["networkRawEvents"];
            let edges = connection["edges"].as_array().unwrap();
            assert_eq!(edges.len(), 1, "{pagination}: page {page}");
            kinds.push(edges[0]["node"]["__typename"].as_str().unwrap().to_string());
            assert_eq!(connection["pageInfo"][flag], page < 2);
            let cursor = connection["pageInfo"][cursor_field].as_str().unwrap();
            cursor_argument = format!(r#", {argument}: "{cursor}""#);
        }
        if pagination.starts_with("last") {
            kinds.reverse();
        }
        assert_eq!(kinds, ["ConnRawEvent", "TcpSynRawEvent", "Dhcpv6RawEvent"]);
    }
}

#[cfg(feature = "cluster")]
#[tokio::test]
// Exercise the five peer documents against the same populated stores.
#[allow(clippy::too_many_lines)]
async fn tcp_syn_and_dhcpv6_peer_query_documents_select_every_field() {
    use async_graphql::{Request, Variables};
    use serde_json::json;

    use crate::{datetime::DateTime, storage::StorageKey};

    let schema = TestSchema::new();
    let shifted = DateTime::from_timestamp_nanos(FIXED_TIME1_NANOS + 1).to_string();
    for (offset, empty) in [(0, false), (1, true)] {
        let key = StorageKey::builder()
            .start_key("src 1")
            .end_key(FIXED_TIME1_NANOS + offset)
            .build()
            .key();
        let tcp_syn = if empty {
            empty_tcp_syn_body(FIXED_TIME1_NANOS)
        } else {
            tcp_syn_body(FIXED_TIME1_NANOS)
        };
        let dhcpv6 = if empty {
            empty_dhcpv6_body(FIXED_TIME1_NANOS)
        } else {
            dhcpv6_body(FIXED_TIME1_NANOS)
        };
        schema
            .db
            .tcp_syn_store()
            .unwrap()
            .append(&key, &bincode::serialize(&tcp_syn).unwrap())
            .unwrap();
        schema
            .db
            .dhcpv6_store()
            .unwrap()
            .append(&key, &bincode::serialize(&dhcpv6).unwrap())
            .unwrap();
    }

    for (document, root, kind) in [
        (
            include_str!("../client/schema/tcp_syn_raw_events.graphql"),
            "tcpSynRawEvents",
            Some("TcpSynRawEvent"),
        ),
        (
            include_str!("../client/schema/dhcpv6_raw_events.graphql"),
            "dhcpv6RawEvents",
            Some("Dhcpv6RawEvent"),
        ),
        (
            include_str!("../client/schema/network_raw_events.graphql"),
            "networkRawEvents",
            None,
        ),
    ] {
        let response = schema
            .schema
            .execute(Request::new(document).variables(Variables::from_json(
                json!({"filter": {"sensor": "src 1"}, "first": 4}),
            )))
            .await;
        assert!(response.errors.is_empty(), "{root}: {:?}", response.errors);
        let data = response.data.into_json().unwrap();
        let mut expected = Vec::new();
        for empty in [false, true] {
            for event_kind in ["TcpSynRawEvent", "Dhcpv6RawEvent"] {
                if kind.is_some_and(|kind| kind != event_kind) {
                    continue;
                }
                let mut node = if event_kind == "TcpSynRawEvent" {
                    expected_tcp_syn(empty)
                } else {
                    expected_dhcpv6(empty)
                };
                if empty {
                    node["time"] = json!(shifted);
                }
                if kind.is_none() {
                    node["__typename"] = json!(event_kind);
                }
                expected.push(node);
            }
        }
        let actual: Vec<_> = data[root]["edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| edge["node"].clone())
            .collect();
        assert_eq!(actual, expected, "{root}");
    }

    for (document, root) in [
        (
            include_str!("../client/schema/search_tcp_syn_raw_events.graphql"),
            "searchTcpSynRawEvents",
        ),
        (
            include_str!("../client/schema/search_dhcpv6_raw_events.graphql"),
            "searchDhcpv6RawEvents",
        ),
    ] {
        let response = schema.schema.execute(Request::new(document).variables(
            Variables::from_json(json!({"filter": {"sensor": "src 1", "times": [FIXED_TIME1, shifted, FIXED_TIME2]}}))
        )).await;
        assert!(response.errors.is_empty(), "{root}: {:?}", response.errors);
        assert_eq!(
            response.data.into_json().unwrap()[root],
            json!([FIXED_TIME1, shifted])
        );
    }
}

#[tokio::test]
async fn network_union_accepts_legacy_cursors_and_rejects_invalid_kind_cursors() {
    let schema = TestSchema::new();
    insert_conn_raw_event(&schema.db.conn_store().unwrap(), "src 1", FIXED_TIME1_NANOS);
    insert_conn_raw_event(
        &schema.db.conn_store().unwrap(),
        "src 1",
        FIXED_TIME1_NANOS + 1,
    );
    let first_page = arp_query(
        &schema,
        r#"{ networkRawEvents(filter: { sensor: "src 1" }, first: 1) {
        pageInfo { endCursor } edges { cursor }
    } }"#,
    )
    .await;
    let tagged = first_page["networkRawEvents"]["pageInfo"]["endCursor"]
        .as_str()
        .unwrap();
    let (legacy, _) = tagged.rsplit_once(':').unwrap();
    for cursor in [tagged, legacy] {
        let data = arp_query(&schema, &format!(r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, first: 1, after: "{cursor}") {{
            pageInfo {{ hasNextPage }} edges {{ node {{ ... on ConnRawEvent {{ time }} }} }}
        }} }}"#)).await;
        assert_eq!(
            data["networkRawEvents"]["edges"].as_array().unwrap().len(),
            1
        );
        assert_eq!(
            data["networkRawEvents"]["edges"][0]["node"]["time"],
            crate::datetime::DateTime::from_timestamp_nanos(FIXED_TIME1_NANOS + 1).to_string()
        );
        assert_eq!(data["networkRawEvents"]["pageInfo"]["hasNextPage"], false);
    }
    for cursor in [
        format!("{legacy}:255"),
        format!("{legacy}:invalid"),
        "invalid:19".to_string(),
    ] {
        for size in [0, 1] {
            let response = schema.execute(&format!(r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, first: {size}, after: "{cursor}") {{ edges {{ cursor }} }} }}"#)).await;
            assert!(!response.errors.is_empty(), "{cursor}");
            assert_eq!(response.data, async_graphql::Value::Null);
        }
    }
}

/// Creates a Mdns fixture with every DNS data variant and section populated.
#[must_use]
pub(crate) fn mdns_body(start_time: i64) -> giganto_client::ingest::network::Mdns {
    let dns = structured_dns_body();
    giganto_client::ingest::network::Mdns {
        orig_addr: "192.168.4.76".parse().unwrap(),
        orig_port: 5353,
        resp_addr: "224.0.0.251".parse().unwrap(),
        resp_port: 5353,
        start_time,
        eth_src_mac: Some([0, 26, 43, 60, 77, 94]),
        trans_id: 65535,
        flags: 0x8400,
        questions: vec![
            giganto_client::ingest::network::DnsQuestion {
                name: "host.local".to_string(),
                qtype: 1,
                qclass: 32769,
            },
            giganto_client::ingest::network::DnsQuestion {
                name: "_service._tcp.local".to_string(),
                qtype: 12,
                qclass: 1,
            },
        ],
        answers: dns.answers,
        authorities: dns.authorities,
        additionals: dns.additionals,
        edns: dns.edns,
        origin: capture_origin(),
    }
}

/// Creates an empty Mdns message with nullable fields absent.
#[must_use]
pub(crate) fn empty_mdns_body(start_time: i64) -> giganto_client::ingest::network::Mdns {
    giganto_client::ingest::network::Mdns {
        eth_src_mac: None,
        questions: vec![],
        answers: vec![],
        authorities: vec![],
        additionals: vec![],
        edns: None,
        origin: CaptureOrigin::default(),
        ..mdns_body(start_time)
    }
}

const MDNS_FIELDS: &str = "time origAddr origPort respAddr respPort startTime ethSrcMac transId flags questions { name qtype qclass } answers { name rtype class ttl data } authorities { name rtype class ttl data } additionals { name rtype class ttl data } edns { udpPayloadSize extendedRcode version dnssecOk options { code data } } inputPort channelVlan vlan";

fn expected_mdns(empty: bool) -> serde_json::Value {
    let body = if empty {
        empty_mdns_body(FIXED_TIME1_NANOS)
    } else {
        mdns_body(FIXED_TIME1_NANOS)
    };
    let records = |records: Vec<giganto_client::ingest::network::DnsResourceRecord>| {
        records.into_iter().map(|r| serde_json::json!({"name": r.name, "rtype": r.rtype, "class": r.class, "ttl": r.ttl.to_string(), "data": r.data.to_string()})).collect::<Vec<_>>()
    };
    let mut node = serde_json::json!({
        "time": FIXED_TIME1, "origAddr": body.orig_addr.to_string(), "origPort": body.orig_port,
        "respAddr": body.resp_addr.to_string(), "respPort": body.resp_port, "startTime": FIXED_TIME1,
        "ethSrcMac": if empty { None } else { Some("00:1a:2b:3c:4d:5e") }, "transId": body.trans_id, "flags": body.flags,
        "questions": body.questions, "answers": records(body.answers), "authorities": records(body.authorities),
        "additionals": records(body.additionals), "edns": body.edns.map(|e| serde_json::json!({
            "udpPayloadSize": e.udp_payload_size, "extendedRcode": e.extended_rcode, "version": e.version, "dnssecOk": e.dnssec_ok, "options": e.options
        }))
    });
    set_expected_origin(&mut node, empty);
    node
}

/// Creates a Llmnr fixture with every DNS data variant and section populated.
#[must_use]
pub(crate) fn llmnr_body(start_time: i64) -> giganto_client::ingest::network::Llmnr {
    let dns = structured_dns_body();
    giganto_client::ingest::network::Llmnr {
        orig_addr: "192.168.4.76".parse().unwrap(),
        orig_port: 5355,
        resp_addr: "224.0.0.252".parse().unwrap(),
        resp_port: 5355,
        start_time,
        eth_src_mac: Some([0, 26, 43, 60, 77, 94]),
        trans_id: 65535,
        flags: 0x8400,
        questions: vec![
            giganto_client::ingest::network::DnsQuestion {
                name: "host.local".to_string(),
                qtype: 1,
                qclass: 32769,
            },
            giganto_client::ingest::network::DnsQuestion {
                name: "_service._tcp.local".to_string(),
                qtype: 12,
                qclass: 1,
            },
        ],
        answers: dns.answers,
        authorities: dns.authorities,
        additionals: dns.additionals,
        edns: dns.edns,
        origin: capture_origin(),
    }
}

/// Creates an empty Llmnr message with nullable fields absent.
#[must_use]
pub(crate) fn empty_llmnr_body(start_time: i64) -> giganto_client::ingest::network::Llmnr {
    giganto_client::ingest::network::Llmnr {
        eth_src_mac: None,
        questions: vec![],
        answers: vec![],
        authorities: vec![],
        additionals: vec![],
        edns: None,
        origin: CaptureOrigin::default(),
        ..llmnr_body(start_time)
    }
}

const LLMNR_FIELDS: &str = "time origAddr origPort respAddr respPort startTime ethSrcMac transId flags questions { name qtype qclass } answers { name rtype class ttl data } authorities { name rtype class ttl data } additionals { name rtype class ttl data } edns { udpPayloadSize extendedRcode version dnssecOk options { code data } } inputPort channelVlan vlan";

fn expected_llmnr(empty: bool) -> serde_json::Value {
    let body = if empty {
        empty_llmnr_body(FIXED_TIME1_NANOS)
    } else {
        llmnr_body(FIXED_TIME1_NANOS)
    };
    let records = |records: Vec<giganto_client::ingest::network::DnsResourceRecord>| {
        records.into_iter().map(|r| serde_json::json!({"name": r.name, "rtype": r.rtype, "class": r.class, "ttl": r.ttl.to_string(), "data": r.data.to_string()})).collect::<Vec<_>>()
    };
    let mut node = serde_json::json!({
        "time": FIXED_TIME1, "origAddr": body.orig_addr.to_string(), "origPort": body.orig_port,
        "respAddr": body.resp_addr.to_string(), "respPort": body.resp_port, "startTime": FIXED_TIME1,
        "ethSrcMac": if empty { None } else { Some("00:1a:2b:3c:4d:5e") }, "transId": body.trans_id, "flags": body.flags,
        "questions": body.questions, "answers": records(body.answers), "authorities": records(body.authorities),
        "additionals": records(body.additionals), "edns": body.edns.map(|e| serde_json::json!({
            "udpPayloadSize": e.udp_payload_size, "extendedRcode": e.extended_rcode, "version": e.version, "dnssecOk": e.dnssec_ok, "options": e.options
        }))
    });
    set_expected_origin(&mut node, empty);
    node
}

#[tokio::test]
async fn mdns_empty_values() {
    use crate::storage::StorageKey;
    let schema = TestSchema::new();
    let body = empty_mdns_body(FIXED_TIME1_NANOS);
    let key = StorageKey::builder()
        .start_key("src 1")
        .end_key(FIXED_TIME1_NANOS)
        .build()
        .key();
    schema
        .db
        .mdns_store()
        .unwrap()
        .append(&key, &bincode::serialize(&body).unwrap())
        .unwrap();
    let query = format!(
        r#"{{ mdnsRawEvents(filter: {{ sensor: "src 1" }}) {{ edges {{ node {{ {MDNS_FIELDS} }} }} }} }}"#
    );
    let data = arp_query(&schema, &query).await;
    assert_eq!(
        data["mdnsRawEvents"]["edges"][0]["node"],
        expected_mdns(true)
    );
}

#[tokio::test]
async fn nbns_empty_values() {
    use crate::storage::StorageKey;
    let schema = TestSchema::new();
    let body = empty_nbns_body(FIXED_TIME1_NANOS);
    let key = StorageKey::builder()
        .start_key("src 1")
        .end_key(FIXED_TIME1_NANOS)
        .build()
        .key();
    schema
        .db
        .nbns_store()
        .unwrap()
        .append(&key, &bincode::serialize(&body).unwrap())
        .unwrap();
    let query = format!(
        r#"{{ nbnsRawEvents(filter: {{ sensor: "src 1" }}) {{ edges {{ node {{ {NBNS_FIELDS} }} }} }} }}"#
    );
    let data = arp_query(&schema, &query).await;
    assert_eq!(
        data["nbnsRawEvents"]["edges"][0]["node"],
        expected_nbns(true)
    );
}

#[tokio::test]
async fn ssdp_empty_values() {
    use crate::storage::StorageKey;
    let schema = TestSchema::new();
    let body = empty_ssdp_body(FIXED_TIME1_NANOS);
    let key = StorageKey::builder()
        .start_key("src 1")
        .end_key(FIXED_TIME1_NANOS)
        .build()
        .key();
    schema
        .db
        .ssdp_store()
        .unwrap()
        .append(&key, &bincode::serialize(&body).unwrap())
        .unwrap();
    let query = format!(
        r#"{{ ssdpRawEvents(filter: {{ sensor: "src 1" }}) {{ edges {{ node {{ {SSDP_FIELDS} }} }} }} }}"#
    );
    let data = arp_query(&schema, &query).await;
    assert_eq!(
        data["ssdpRawEvents"]["edges"][0]["node"],
        expected_ssdp(true)
    );
}

#[tokio::test]
async fn llmnr_empty_values() {
    use crate::storage::StorageKey;
    let schema = TestSchema::new();
    let body = empty_llmnr_body(FIXED_TIME1_NANOS);
    let key = StorageKey::builder()
        .start_key("src 1")
        .end_key(FIXED_TIME1_NANOS)
        .build()
        .key();
    schema
        .db
        .llmnr_store()
        .unwrap()
        .append(&key, &bincode::serialize(&body).unwrap())
        .unwrap();
    let query = format!(
        r#"{{ llmnrRawEvents(filter: {{ sensor: "src 1" }}) {{ edges {{ node {{ {LLMNR_FIELDS} }} }} }} }}"#
    );
    let data = arp_query(&schema, &query).await;
    assert_eq!(
        data["llmnrRawEvents"]["edges"][0]["node"],
        expected_llmnr(true)
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn mdns_collision_pagination_search_filters_and_network_merge() {
    use crate::{
        datetime::DateTime,
        storage::{StorageKey, UniqueAppend},
    };

    let schema = TestSchema::new();
    let store = schema.db.mdns_store().unwrap();
    let first = mdns_body(FIXED_TIME1_NANOS);
    let mut second = first.clone();
    second.eth_src_mac = Some([0x11; 6]);
    let key = StorageKey::builder()
        .start_key("src 1")
        .end_key(FIXED_TIME1_NANOS)
        .build()
        .key();
    for (body, expected) in [
        (&first, UniqueAppend::Stored(FIXED_TIME1_NANOS)),
        (&second, UniqueAppend::Stored(FIXED_TIME1_NANOS + 1)),
        (&first, UniqueAppend::Duplicate(FIXED_TIME1_NANOS)),
    ] {
        assert_eq!(
            store
                .append_unique(&key, &bincode::serialize(body).unwrap())
                .await
                .unwrap(),
            expected
        );
    }
    insert_dns_raw_event(
        &schema.db.dns_store().unwrap(),
        "src 1",
        FIXED_TIME1_NANOS + 2,
    );
    let query = format!(
        r#"{{ mdnsRawEvents(filter: {{ sensor: "src 1" }}, first: 1) {{ pageInfo {{ hasNextPage endCursor }} edges {{ node {{ {MDNS_FIELDS} }} }} }} }}"#
    );
    let data = arp_query(&schema, &query).await;
    let node = &data["mdnsRawEvents"]["edges"][0]["node"];
    assert_eq!(node, &expected_mdns(false));
    assert_eq!(data["mdnsRawEvents"]["pageInfo"]["hasNextPage"], true);
    let cursor = data["mdnsRawEvents"]["pageInfo"]["endCursor"]
        .as_str()
        .unwrap();
    let query = format!(
        r#"{{ mdnsRawEvents(filter: {{ sensor: "src 1" }}, after: "{cursor}", first: 1) {{ edges {{ node {{ {MDNS_FIELDS} }} }} }} }}"#
    );
    let data = arp_query(&schema, &query).await;
    let shifted = DateTime::from_timestamp_nanos(FIXED_TIME1_NANOS + 1).to_string();
    let node = &data["mdnsRawEvents"]["edges"][0]["node"];
    assert_eq!(node["time"], shifted);
    assert_eq!(node["startTime"], FIXED_TIME1);
    assert_eq!(node["ethSrcMac"], "11:11:11:11:11:11");
    for filter in [
        r#"origAddr: { start: "224.0.0.251" }"#.to_string(),
        r#"respAddr: { end: "224.0.0.251" }"#.to_string(),
        "origPort: { start: 60000 }".to_string(),
        "respPort: { end: 1 }".to_string(),
        format!(r#"time: {{ start: "{FIXED_TIME1}", end: "{FIXED_TIME1}" }}"#),
    ] {
        assert_raw_event_empty(
            &schema,
            "mdnsRawEvents",
            &format!(r#"sensor: "src 1" {filter}"#),
            "time",
        )
        .await;
    }
    let filter = format!(
        r#"sensor: "src 1" time: {{ start: "{shifted}", end: "{FIXED_TIME2}" }} origAddr: {{ start: "192.168.4.76", end: "224.0.0.251" }} respAddr: {{ start: "224.0.0.251", end: "239.255.255.255" }} origPort: {{ start: 1, end: 60000 }} respPort: {{ start: 1, end: 60000 }}"#
    );
    assert_raw_event_expected(
        &schema,
        "mdnsRawEvents",
        &filter,
        "time",
        &format!(r#"{{mdnsRawEvents: {{edges: [{{node: {{time: "{shifted}"}}}}]}}}}"#),
    )
    .await;
    assert_raw_event_empty(&schema, "mdnsRawEvents", r#"sensor: "other""#, "time").await;
    for (extra, matches) in [
        ("", true),
        (
            r#"origAddr: { start: "192.168.4.76", end: "224.0.0.251" } respAddr: { start: "224.0.0.251", end: "239.255.255.255" }"#,
            true,
        ),
        (r#"origAddr: { start: "224.0.0.251" }"#, false),
        (r#"respAddr: { end: "224.0.0.251" }"#, false),
        ("origPort: { start: 0 }", true),
        ("respPort: { start: 0 }", true),
        // Network records expose no text for keyword searches.
        (r#"keyword: "AA:BB:CC""#, false),
    ] {
        let query = format!(
            r#"{{ searchMdnsRawEvents(filter: {{ sensor: "src 1" times: ["{FIXED_TIME1}", "{shifted}", "{FIXED_TIME2}"] {extra} }}) }}"#
        );
        let data = arp_query(&schema, &query).await;
        let expected = if matches {
            serde_json::json!([FIXED_TIME1, shifted])
        } else {
            serde_json::json!([])
        };
        assert_eq!(data["searchMdnsRawEvents"], expected);
    }
    for pagination in ["first: 3", "last: 3"] {
        let query = format!(
            r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {pagination}) {{ edges {{ node {{ __typename ... on MdnsRawEvent {{ time startTime }} ... on DnsRawEvent {{ time }} }} }} }} }}"#
        );
        let data = arp_query(&schema, &query).await;
        let edges = data["networkRawEvents"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 3);
        assert_eq!(edges[0]["node"]["time"], FIXED_TIME1);
        assert_eq!(edges[1]["node"]["time"], shifted);
        assert_eq!(edges[1]["node"]["startTime"], FIXED_TIME1);
        assert_eq!(edges[2]["node"]["__typename"], "DnsRawEvent");
    }
    for pagination in ["first: 1", "last: 1"] {
        let query = format!(
            r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {pagination}) {{ pageInfo {{ startCursor endCursor }} edges {{ node {{ __typename }} }} }} }}"#
        );
        let data = arp_query(&schema, &query).await;
        let (argument, cursor) = if pagination.starts_with("first") {
            ("after", "endCursor")
        } else {
            ("before", "startCursor")
        };
        let cursor = data["networkRawEvents"]["pageInfo"][cursor]
            .as_str()
            .unwrap();
        let query = format!(
            r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {pagination}, {argument}: "{cursor}") {{ edges {{ node {{ ... on MdnsRawEvent {{ time }} }} }} }} }}"#
        );
        let data = arp_query(&schema, &query).await;
        assert_eq!(
            data["networkRawEvents"]["edges"][0]["node"]["time"],
            shifted
        );
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn nbns_collision_pagination_search_filters_and_network_merge() {
    use crate::{
        datetime::DateTime,
        storage::{StorageKey, UniqueAppend},
    };

    let schema = TestSchema::new();
    let store = schema.db.nbns_store().unwrap();
    let first = nbns_body(FIXED_TIME1_NANOS);
    let mut second = first.clone();
    second.eth_src_mac = Some([0x11; 6]);
    let key = StorageKey::builder()
        .start_key("src 1")
        .end_key(FIXED_TIME1_NANOS)
        .build()
        .key();
    for (body, expected) in [
        (&first, UniqueAppend::Stored(FIXED_TIME1_NANOS)),
        (&second, UniqueAppend::Stored(FIXED_TIME1_NANOS + 1)),
        (&first, UniqueAppend::Duplicate(FIXED_TIME1_NANOS)),
    ] {
        assert_eq!(
            store
                .append_unique(&key, &bincode::serialize(body).unwrap())
                .await
                .unwrap(),
            expected
        );
    }
    insert_dns_raw_event(
        &schema.db.dns_store().unwrap(),
        "src 1",
        FIXED_TIME1_NANOS + 2,
    );
    let query = format!(
        r#"{{ nbnsRawEvents(filter: {{ sensor: "src 1" }}, first: 1) {{ pageInfo {{ hasNextPage endCursor }} edges {{ node {{ {NBNS_FIELDS} }} }} }} }}"#
    );
    let data = arp_query(&schema, &query).await;
    let node = &data["nbnsRawEvents"]["edges"][0]["node"];
    assert_eq!(node, &expected_nbns(false));
    assert_eq!(data["nbnsRawEvents"]["pageInfo"]["hasNextPage"], true);
    let cursor = data["nbnsRawEvents"]["pageInfo"]["endCursor"]
        .as_str()
        .unwrap();
    let query = format!(
        r#"{{ nbnsRawEvents(filter: {{ sensor: "src 1" }}, after: "{cursor}", first: 1) {{ edges {{ node {{ {NBNS_FIELDS} }} }} }} }}"#
    );
    let data = arp_query(&schema, &query).await;
    let shifted = DateTime::from_timestamp_nanos(FIXED_TIME1_NANOS + 1).to_string();
    let node = &data["nbnsRawEvents"]["edges"][0]["node"];
    assert_eq!(node["time"], shifted);
    assert_eq!(node["startTime"], FIXED_TIME1);
    assert_eq!(node["ethSrcMac"], "11:11:11:11:11:11");
    for filter in [
        r#"origAddr: { start: "192.168.4.255" }"#.to_string(),
        r#"respAddr: { end: "192.168.4.255" }"#.to_string(),
        "origPort: { start: 60000 }".to_string(),
        "respPort: { end: 1 }".to_string(),
        format!(r#"time: {{ start: "{FIXED_TIME1}", end: "{FIXED_TIME1}" }}"#),
    ] {
        assert_raw_event_empty(
            &schema,
            "nbnsRawEvents",
            &format!(r#"sensor: "src 1" {filter}"#),
            "time",
        )
        .await;
    }
    let filter = format!(
        r#"sensor: "src 1" time: {{ start: "{shifted}", end: "{FIXED_TIME2}" }} origAddr: {{ start: "192.168.4.76", end: "192.168.4.255" }} respAddr: {{ start: "192.168.4.255", end: "239.255.255.255" }} origPort: {{ start: 1, end: 60000 }} respPort: {{ start: 1, end: 60000 }}"#
    );
    assert_raw_event_expected(
        &schema,
        "nbnsRawEvents",
        &filter,
        "time",
        &format!(r#"{{nbnsRawEvents: {{edges: [{{node: {{time: "{shifted}"}}}}]}}}}"#),
    )
    .await;
    assert_raw_event_empty(&schema, "nbnsRawEvents", r#"sensor: "other""#, "time").await;
    for (extra, matches) in [
        ("", true),
        (
            r#"origAddr: { start: "192.168.4.76", end: "192.168.4.255" } respAddr: { start: "192.168.4.255", end: "239.255.255.255" }"#,
            true,
        ),
        (r#"origAddr: { start: "192.168.4.255" }"#, false),
        (r#"respAddr: { end: "192.168.4.255" }"#, false),
        ("origPort: { start: 0 }", true),
        ("respPort: { start: 0 }", true),
        // Network records expose no text for keyword searches.
        (r#"keyword: "AA:BB:CC""#, false),
    ] {
        let query = format!(
            r#"{{ searchNbnsRawEvents(filter: {{ sensor: "src 1" times: ["{FIXED_TIME1}", "{shifted}", "{FIXED_TIME2}"] {extra} }}) }}"#
        );
        let data = arp_query(&schema, &query).await;
        let expected = if matches {
            serde_json::json!([FIXED_TIME1, shifted])
        } else {
            serde_json::json!([])
        };
        assert_eq!(data["searchNbnsRawEvents"], expected);
    }
    for pagination in ["first: 3", "last: 3"] {
        let query = format!(
            r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {pagination}) {{ edges {{ node {{ __typename ... on NbnsRawEvent {{ time startTime }} ... on DnsRawEvent {{ time }} }} }} }} }}"#
        );
        let data = arp_query(&schema, &query).await;
        let edges = data["networkRawEvents"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 3);
        assert_eq!(edges[0]["node"]["time"], FIXED_TIME1);
        assert_eq!(edges[1]["node"]["time"], shifted);
        assert_eq!(edges[1]["node"]["startTime"], FIXED_TIME1);
        assert_eq!(edges[2]["node"]["__typename"], "DnsRawEvent");
    }
    for pagination in ["first: 1", "last: 1"] {
        let query = format!(
            r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {pagination}) {{ pageInfo {{ startCursor endCursor }} edges {{ node {{ __typename }} }} }} }}"#
        );
        let data = arp_query(&schema, &query).await;
        let (argument, cursor) = if pagination.starts_with("first") {
            ("after", "endCursor")
        } else {
            ("before", "startCursor")
        };
        let cursor = data["networkRawEvents"]["pageInfo"][cursor]
            .as_str()
            .unwrap();
        let query = format!(
            r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {pagination}, {argument}: "{cursor}") {{ edges {{ node {{ ... on NbnsRawEvent {{ time }} }} }} }} }}"#
        );
        let data = arp_query(&schema, &query).await;
        assert_eq!(
            data["networkRawEvents"]["edges"][0]["node"]["time"],
            shifted
        );
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn ssdp_collision_pagination_search_filters_and_network_merge() {
    use crate::{
        datetime::DateTime,
        storage::{StorageKey, UniqueAppend},
    };

    let schema = TestSchema::new();
    let store = schema.db.ssdp_store().unwrap();
    let first = ssdp_body(FIXED_TIME1_NANOS);
    let mut second = first.clone();
    second.eth_src_mac = Some([0x11; 6]);
    let key = StorageKey::builder()
        .start_key("src 1")
        .end_key(FIXED_TIME1_NANOS)
        .build()
        .key();
    for (body, expected) in [
        (&first, UniqueAppend::Stored(FIXED_TIME1_NANOS)),
        (&second, UniqueAppend::Stored(FIXED_TIME1_NANOS + 1)),
        (&first, UniqueAppend::Duplicate(FIXED_TIME1_NANOS)),
    ] {
        assert_eq!(
            store
                .append_unique(&key, &bincode::serialize(body).unwrap())
                .await
                .unwrap(),
            expected
        );
    }
    insert_dns_raw_event(
        &schema.db.dns_store().unwrap(),
        "src 1",
        FIXED_TIME1_NANOS + 2,
    );
    let query = format!(
        r#"{{ ssdpRawEvents(filter: {{ sensor: "src 1" }}, first: 1) {{ pageInfo {{ hasNextPage endCursor }} edges {{ node {{ {SSDP_FIELDS} }} }} }} }}"#
    );
    let data = arp_query(&schema, &query).await;
    let node = &data["ssdpRawEvents"]["edges"][0]["node"];
    assert_eq!(node, &expected_ssdp(false));
    assert_eq!(data["ssdpRawEvents"]["pageInfo"]["hasNextPage"], true);
    let cursor = data["ssdpRawEvents"]["pageInfo"]["endCursor"]
        .as_str()
        .unwrap();
    let query = format!(
        r#"{{ ssdpRawEvents(filter: {{ sensor: "src 1" }}, after: "{cursor}", first: 1) {{ edges {{ node {{ {SSDP_FIELDS} }} }} }} }}"#
    );
    let data = arp_query(&schema, &query).await;
    let shifted = DateTime::from_timestamp_nanos(FIXED_TIME1_NANOS + 1).to_string();
    let node = &data["ssdpRawEvents"]["edges"][0]["node"];
    assert_eq!(node["time"], shifted);
    assert_eq!(node["startTime"], FIXED_TIME1);
    assert_eq!(node["ethSrcMac"], "11:11:11:11:11:11");
    for filter in [
        r#"origAddr: { start: "239.255.255.250" }"#.to_string(),
        r#"respAddr: { end: "239.255.255.250" }"#.to_string(),
        "origPort: { start: 60000 }".to_string(),
        "respPort: { end: 1 }".to_string(),
        format!(r#"time: {{ start: "{FIXED_TIME1}", end: "{FIXED_TIME1}" }}"#),
    ] {
        assert_raw_event_empty(
            &schema,
            "ssdpRawEvents",
            &format!(r#"sensor: "src 1" {filter}"#),
            "time",
        )
        .await;
    }
    let filter = format!(
        r#"sensor: "src 1" time: {{ start: "{shifted}", end: "{FIXED_TIME2}" }} origAddr: {{ start: "192.168.4.76", end: "239.255.255.250" }} respAddr: {{ start: "239.255.255.250", end: "239.255.255.255" }} origPort: {{ start: 1, end: 60000 }} respPort: {{ start: 1, end: 60000 }}"#
    );
    assert_raw_event_expected(
        &schema,
        "ssdpRawEvents",
        &filter,
        "time",
        &format!(r#"{{ssdpRawEvents: {{edges: [{{node: {{time: "{shifted}"}}}}]}}}}"#),
    )
    .await;
    assert_raw_event_empty(&schema, "ssdpRawEvents", r#"sensor: "other""#, "time").await;
    for (extra, matches) in [
        ("", true),
        (
            r#"origAddr: { start: "192.168.4.76", end: "239.255.255.250" } respAddr: { start: "239.255.255.250", end: "239.255.255.255" }"#,
            true,
        ),
        (r#"origAddr: { start: "239.255.255.250" }"#, false),
        (r#"respAddr: { end: "239.255.255.250" }"#, false),
        ("origPort: { start: 0 }", true),
        ("respPort: { start: 0 }", true),
        // Network records expose no text for keyword searches.
        (r#"keyword: "AA:BB:CC""#, false),
    ] {
        let query = format!(
            r#"{{ searchSsdpRawEvents(filter: {{ sensor: "src 1" times: ["{FIXED_TIME1}", "{shifted}", "{FIXED_TIME2}"] {extra} }}) }}"#
        );
        let data = arp_query(&schema, &query).await;
        let expected = if matches {
            serde_json::json!([FIXED_TIME1, shifted])
        } else {
            serde_json::json!([])
        };
        assert_eq!(data["searchSsdpRawEvents"], expected);
    }
    for pagination in ["first: 3", "last: 3"] {
        let query = format!(
            r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {pagination}) {{ edges {{ node {{ __typename ... on SsdpRawEvent {{ time startTime }} ... on DnsRawEvent {{ time }} }} }} }} }}"#
        );
        let data = arp_query(&schema, &query).await;
        let edges = data["networkRawEvents"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 3);
        assert_eq!(edges[0]["node"]["time"], FIXED_TIME1);
        assert_eq!(edges[1]["node"]["time"], shifted);
        assert_eq!(edges[1]["node"]["startTime"], FIXED_TIME1);
        assert_eq!(edges[2]["node"]["__typename"], "DnsRawEvent");
    }
    for pagination in ["first: 1", "last: 1"] {
        let query = format!(
            r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {pagination}) {{ pageInfo {{ startCursor endCursor }} edges {{ node {{ __typename }} }} }} }}"#
        );
        let data = arp_query(&schema, &query).await;
        let (argument, cursor) = if pagination.starts_with("first") {
            ("after", "endCursor")
        } else {
            ("before", "startCursor")
        };
        let cursor = data["networkRawEvents"]["pageInfo"][cursor]
            .as_str()
            .unwrap();
        let query = format!(
            r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {pagination}, {argument}: "{cursor}") {{ edges {{ node {{ ... on SsdpRawEvent {{ time }} }} }} }} }}"#
        );
        let data = arp_query(&schema, &query).await;
        assert_eq!(
            data["networkRawEvents"]["edges"][0]["node"]["time"],
            shifted
        );
    }
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn mdns_cluster_paged_union_and_search_preserve_fields() {
    use serde_json::json;
    let mut peer = mockito::Server::new_async().await;
    let schema = TestSchema::new_with_graphql_peer(peer.socket_address().port());
    let after = "opaque-peer-cursor:19";
    for union in [false, true] {
        let root = if union {
            "networkRawEvents"
        } else {
            "mdnsRawEvents"
        };
        let mut nodes = vec![expected_mdns(false), expected_mdns(true)];
        nodes[1]["time"] = json!("2026-01-01T00:00:00.000000001Z");
        if union {
            for node in &mut nodes {
                node["__typename"] = json!("MdnsRawEvent");
            }
        }
        let mock = peer.mock("POST", "/graphql")
            .match_body(mockito::Matcher::PartialJson(json!({"variables": {"after": after, "first": 2}})))
            .with_status(200).with_body(json!({"data": {root: {
            "pageInfo": {"hasPreviousPage": false, "hasNextPage": false, "startCursor": "cursor1", "endCursor": "cursor2"},
            "edges": [{"cursor": "cursor1", "node": nodes[0]}, {"cursor": "cursor2", "node": nodes[1]}]
        }}}).to_string()).create_async().await;
        let fields = if union {
            format!("__typename ... on MdnsRawEvent {{ {MDNS_FIELDS} }}")
        } else {
            MDNS_FIELDS.to_string()
        };
        let data = arp_query(&schema, &format!(r#"{{ {root}(filter: {{ sensor: "src 2" }}, after: "{after}", first: 2) {{ pageInfo {{ startCursor endCursor }} edges {{ cursor node {{ {fields} }} }} }} }}"#)).await;
        assert_eq!(data[root]["pageInfo"]["startCursor"], "cursor1");
        assert_eq!(data[root]["pageInfo"]["endCursor"], "cursor2");
        assert_eq!(data[root]["edges"][0]["cursor"], "cursor1");
        assert_eq!(data[root]["edges"][1]["cursor"], "cursor2");
        for (edge, node) in data[root]["edges"].as_array().unwrap().iter().zip(nodes) {
            assert_eq!(edge["node"], node);
        }
        mock.assert_async().await;
        mock.remove_async().await;
    }
    let mock = peer
        .mock("POST", "/graphql")
        .with_status(200)
        .with_body(json!({"data": {"searchMdnsRawEvents": [FIXED_TIME1]}}).to_string())
        .create_async()
        .await;
    let data = arp_query(
        &schema,
        &format!(
            r#"{{ searchMdnsRawEvents(filter: {{ sensor: "src 2", times: ["{FIXED_TIME1}"] }}) }}"#
        ),
    )
    .await;
    assert_eq!(data["searchMdnsRawEvents"], json!([FIXED_TIME1]));
    mock.assert_async().await;
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn nbns_cluster_paged_union_and_search_preserve_fields() {
    use serde_json::json;
    let mut peer = mockito::Server::new_async().await;
    let schema = TestSchema::new_with_graphql_peer(peer.socket_address().port());
    let after = "opaque-peer-cursor:19";
    for union in [false, true] {
        let root = if union {
            "networkRawEvents"
        } else {
            "nbnsRawEvents"
        };
        let mut nodes = vec![expected_nbns(false), expected_nbns(true)];
        nodes[1]["time"] = json!("2026-01-01T00:00:00.000000001Z");
        if union {
            for node in &mut nodes {
                node["__typename"] = json!("NbnsRawEvent");
            }
        }
        let mock = peer.mock("POST", "/graphql")
            .match_body(mockito::Matcher::PartialJson(json!({"variables": {"after": after, "first": 2}})))
            .with_status(200).with_body(json!({"data": {root: {
            "pageInfo": {"hasPreviousPage": false, "hasNextPage": false, "startCursor": "cursor1", "endCursor": "cursor2"},
            "edges": [{"cursor": "cursor1", "node": nodes[0]}, {"cursor": "cursor2", "node": nodes[1]}]
        }}}).to_string()).create_async().await;
        let fields = if union {
            format!("__typename ... on NbnsRawEvent {{ {NBNS_FIELDS} }}")
        } else {
            NBNS_FIELDS.to_string()
        };
        let data = arp_query(&schema, &format!(r#"{{ {root}(filter: {{ sensor: "src 2" }}, after: "{after}", first: 2) {{ pageInfo {{ startCursor endCursor }} edges {{ cursor node {{ {fields} }} }} }} }}"#)).await;
        assert_eq!(data[root]["pageInfo"]["startCursor"], "cursor1");
        assert_eq!(data[root]["pageInfo"]["endCursor"], "cursor2");
        assert_eq!(data[root]["edges"][0]["cursor"], "cursor1");
        assert_eq!(data[root]["edges"][1]["cursor"], "cursor2");
        for (edge, node) in data[root]["edges"].as_array().unwrap().iter().zip(nodes) {
            assert_eq!(edge["node"], node);
        }
        mock.assert_async().await;
        mock.remove_async().await;
    }
    let mock = peer
        .mock("POST", "/graphql")
        .with_status(200)
        .with_body(json!({"data": {"searchNbnsRawEvents": [FIXED_TIME1]}}).to_string())
        .create_async()
        .await;
    let data = arp_query(
        &schema,
        &format!(
            r#"{{ searchNbnsRawEvents(filter: {{ sensor: "src 2", times: ["{FIXED_TIME1}"] }}) }}"#
        ),
    )
    .await;
    assert_eq!(data["searchNbnsRawEvents"], json!([FIXED_TIME1]));
    mock.assert_async().await;
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn ssdp_cluster_paged_union_and_search_preserve_fields() {
    use serde_json::json;
    let mut peer = mockito::Server::new_async().await;
    let schema = TestSchema::new_with_graphql_peer(peer.socket_address().port());
    let after = "opaque-peer-cursor:19";
    for union in [false, true] {
        let root = if union {
            "networkRawEvents"
        } else {
            "ssdpRawEvents"
        };
        let mut nodes = vec![expected_ssdp(false), expected_ssdp(true)];
        nodes[1]["time"] = json!("2026-01-01T00:00:00.000000001Z");
        if union {
            for node in &mut nodes {
                node["__typename"] = json!("SsdpRawEvent");
            }
        }
        let mock = peer.mock("POST", "/graphql")
            .match_body(mockito::Matcher::PartialJson(json!({"variables": {"after": after, "first": 2}})))
            .with_status(200).with_body(json!({"data": {root: {
            "pageInfo": {"hasPreviousPage": false, "hasNextPage": false, "startCursor": "cursor1", "endCursor": "cursor2"},
            "edges": [{"cursor": "cursor1", "node": nodes[0]}, {"cursor": "cursor2", "node": nodes[1]}]
        }}}).to_string()).create_async().await;
        let fields = if union {
            format!("__typename ... on SsdpRawEvent {{ {SSDP_FIELDS} }}")
        } else {
            SSDP_FIELDS.to_string()
        };
        let data = arp_query(&schema, &format!(r#"{{ {root}(filter: {{ sensor: "src 2" }}, after: "{after}", first: 2) {{ pageInfo {{ startCursor endCursor }} edges {{ cursor node {{ {fields} }} }} }} }}"#)).await;
        assert_eq!(data[root]["pageInfo"]["startCursor"], "cursor1");
        assert_eq!(data[root]["pageInfo"]["endCursor"], "cursor2");
        assert_eq!(data[root]["edges"][0]["cursor"], "cursor1");
        assert_eq!(data[root]["edges"][1]["cursor"], "cursor2");
        for (edge, node) in data[root]["edges"].as_array().unwrap().iter().zip(nodes) {
            assert_eq!(edge["node"], node);
        }
        mock.assert_async().await;
        mock.remove_async().await;
    }
    let mock = peer
        .mock("POST", "/graphql")
        .with_status(200)
        .with_body(json!({"data": {"searchSsdpRawEvents": [FIXED_TIME1]}}).to_string())
        .create_async()
        .await;
    let data = arp_query(
        &schema,
        &format!(
            r#"{{ searchSsdpRawEvents(filter: {{ sensor: "src 2", times: ["{FIXED_TIME1}"] }}) }}"#
        ),
    )
    .await;
    assert_eq!(data["searchSsdpRawEvents"], json!([FIXED_TIME1]));
    mock.assert_async().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn llmnr_collision_pagination_search_filters_and_network_merge() {
    use crate::{
        datetime::DateTime,
        storage::{StorageKey, UniqueAppend},
    };

    let schema = TestSchema::new();
    let store = schema.db.llmnr_store().unwrap();
    let first = llmnr_body(FIXED_TIME1_NANOS);
    let mut second = first.clone();
    second.eth_src_mac = Some([0x11; 6]);
    let key = StorageKey::builder()
        .start_key("src 1")
        .end_key(FIXED_TIME1_NANOS)
        .build()
        .key();
    for (body, expected) in [
        (&first, UniqueAppend::Stored(FIXED_TIME1_NANOS)),
        (&second, UniqueAppend::Stored(FIXED_TIME1_NANOS + 1)),
        (&first, UniqueAppend::Duplicate(FIXED_TIME1_NANOS)),
    ] {
        assert_eq!(
            store
                .append_unique(&key, &bincode::serialize(body).unwrap())
                .await
                .unwrap(),
            expected
        );
    }
    insert_dns_raw_event(
        &schema.db.dns_store().unwrap(),
        "src 1",
        FIXED_TIME1_NANOS + 2,
    );
    let query = format!(
        r#"{{ llmnrRawEvents(filter: {{ sensor: "src 1" }}, first: 1) {{ pageInfo {{ hasNextPage endCursor }} edges {{ node {{ {LLMNR_FIELDS} }} }} }} }}"#
    );
    let data = arp_query(&schema, &query).await;
    let node = &data["llmnrRawEvents"]["edges"][0]["node"];
    assert_eq!(node, &expected_llmnr(false));
    assert_eq!(data["llmnrRawEvents"]["pageInfo"]["hasNextPage"], true);
    let cursor = data["llmnrRawEvents"]["pageInfo"]["endCursor"]
        .as_str()
        .unwrap();
    let query = format!(
        r#"{{ llmnrRawEvents(filter: {{ sensor: "src 1" }}, after: "{cursor}", first: 1) {{ edges {{ node {{ {LLMNR_FIELDS} }} }} }} }}"#
    );
    let data = arp_query(&schema, &query).await;
    let shifted = DateTime::from_timestamp_nanos(FIXED_TIME1_NANOS + 1).to_string();
    let node = &data["llmnrRawEvents"]["edges"][0]["node"];
    assert_eq!(node["time"], shifted);
    assert_eq!(node["startTime"], FIXED_TIME1);
    assert_eq!(node["ethSrcMac"], "11:11:11:11:11:11");
    for filter in [
        r#"origAddr: { start: "224.0.0.252" }"#.to_string(),
        r#"respAddr: { end: "224.0.0.252" }"#.to_string(),
        "origPort: { start: 60000 }".to_string(),
        "respPort: { end: 1 }".to_string(),
        format!(r#"time: {{ start: "{FIXED_TIME1}", end: "{FIXED_TIME1}" }}"#),
    ] {
        assert_raw_event_empty(
            &schema,
            "llmnrRawEvents",
            &format!(r#"sensor: "src 1" {filter}"#),
            "time",
        )
        .await;
    }
    let filter = format!(
        r#"sensor: "src 1" time: {{ start: "{shifted}", end: "{FIXED_TIME2}" }} origAddr: {{ start: "192.168.4.76", end: "224.0.0.252" }} respAddr: {{ start: "224.0.0.252", end: "239.255.255.255" }} origPort: {{ start: 1, end: 60000 }} respPort: {{ start: 1, end: 60000 }}"#
    );
    assert_raw_event_expected(
        &schema,
        "llmnrRawEvents",
        &filter,
        "time",
        &format!(r#"{{llmnrRawEvents: {{edges: [{{node: {{time: "{shifted}"}}}}]}}}}"#),
    )
    .await;
    assert_raw_event_empty(&schema, "llmnrRawEvents", r#"sensor: "other""#, "time").await;
    for (extra, matches) in [
        ("", true),
        (
            r#"origAddr: { start: "192.168.4.76", end: "224.0.0.252" } respAddr: { start: "224.0.0.252", end: "239.255.255.255" }"#,
            true,
        ),
        (r#"origAddr: { start: "224.0.0.252" }"#, false),
        (r#"respAddr: { end: "224.0.0.252" }"#, false),
        ("origPort: { start: 0 }", true),
        ("respPort: { start: 0 }", true),
        // Network records expose no text for keyword searches.
        (r#"keyword: "AA:BB:CC""#, false),
    ] {
        let query = format!(
            r#"{{ searchLlmnrRawEvents(filter: {{ sensor: "src 1" times: ["{FIXED_TIME1}", "{shifted}", "{FIXED_TIME2}"] {extra} }}) }}"#
        );
        let data = arp_query(&schema, &query).await;
        let expected = if matches {
            serde_json::json!([FIXED_TIME1, shifted])
        } else {
            serde_json::json!([])
        };
        assert_eq!(data["searchLlmnrRawEvents"], expected);
    }
    for pagination in ["first: 3", "last: 3"] {
        let query = format!(
            r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {pagination}) {{ edges {{ node {{ __typename ... on LlmnrRawEvent {{ time startTime }} ... on DnsRawEvent {{ time }} }} }} }} }}"#
        );
        let data = arp_query(&schema, &query).await;
        let edges = data["networkRawEvents"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 3);
        assert_eq!(edges[0]["node"]["time"], FIXED_TIME1);
        assert_eq!(edges[1]["node"]["time"], shifted);
        assert_eq!(edges[1]["node"]["startTime"], FIXED_TIME1);
        assert_eq!(edges[2]["node"]["__typename"], "DnsRawEvent");
    }
    for pagination in ["first: 1", "last: 1"] {
        let query = format!(
            r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {pagination}) {{ pageInfo {{ startCursor endCursor }} edges {{ node {{ __typename }} }} }} }}"#
        );
        let data = arp_query(&schema, &query).await;
        let (argument, cursor) = if pagination.starts_with("first") {
            ("after", "endCursor")
        } else {
            ("before", "startCursor")
        };
        let cursor = data["networkRawEvents"]["pageInfo"][cursor]
            .as_str()
            .unwrap();
        let query = format!(
            r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {pagination}, {argument}: "{cursor}") {{ edges {{ node {{ ... on LlmnrRawEvent {{ time }} }} }} }} }}"#
        );
        let data = arp_query(&schema, &query).await;
        assert_eq!(
            data["networkRawEvents"]["edges"][0]["node"]["time"],
            shifted
        );
    }
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn llmnr_cluster_paged_union_and_search_preserve_fields() {
    use serde_json::json;
    let mut peer = mockito::Server::new_async().await;
    let schema = TestSchema::new_with_graphql_peer(peer.socket_address().port());
    let after = "opaque-peer-cursor:19";
    for union in [false, true] {
        let root = if union {
            "networkRawEvents"
        } else {
            "llmnrRawEvents"
        };
        let mut nodes = vec![expected_llmnr(false), expected_llmnr(true)];
        nodes[1]["time"] = json!("2026-01-01T00:00:00.000000001Z");
        if union {
            for node in &mut nodes {
                node["__typename"] = json!("LlmnrRawEvent");
            }
        }
        let mock = peer.mock("POST", "/graphql")
            .match_body(mockito::Matcher::PartialJson(json!({"variables": {"after": after, "first": 2}})))
            .with_status(200).with_body(json!({"data": {root: {
            "pageInfo": {"hasPreviousPage": false, "hasNextPage": false, "startCursor": "cursor1", "endCursor": "cursor2"},
            "edges": [{"cursor": "cursor1", "node": nodes[0]}, {"cursor": "cursor2", "node": nodes[1]}]
        }}}).to_string()).create_async().await;
        let fields = if union {
            format!("__typename ... on LlmnrRawEvent {{ {LLMNR_FIELDS} }}")
        } else {
            LLMNR_FIELDS.to_string()
        };
        let data = arp_query(&schema, &format!(r#"{{ {root}(filter: {{ sensor: "src 2" }}, after: "{after}", first: 2) {{ pageInfo {{ startCursor endCursor }} edges {{ cursor node {{ {fields} }} }} }} }}"#)).await;
        assert_eq!(data[root]["pageInfo"]["startCursor"], "cursor1");
        assert_eq!(data[root]["pageInfo"]["endCursor"], "cursor2");
        assert_eq!(data[root]["edges"][0]["cursor"], "cursor1");
        assert_eq!(data[root]["edges"][1]["cursor"], "cursor2");
        for (edge, node) in data[root]["edges"].as_array().unwrap().iter().zip(nodes) {
            assert_eq!(edge["node"], node);
        }
        mock.assert_async().await;
        mock.remove_async().await;
    }
    let mock = peer
        .mock("POST", "/graphql")
        .with_status(200)
        .with_body(json!({"data": {"searchLlmnrRawEvents": [FIXED_TIME1]}}).to_string())
        .create_async()
        .await;
    let data = arp_query(
        &schema,
        &format!(
            r#"{{ searchLlmnrRawEvents(filter: {{ sensor: "src 2", times: ["{FIXED_TIME1}"] }}) }}"#
        ),
    )
    .await;
    assert_eq!(data["searchLlmnrRawEvents"], json!([FIXED_TIME1]));
    mock.assert_async().await;
}

#[tokio::test]
async fn mdns_and_llmnr_union_pagination_preserves_equal_timestamps() {
    use crate::storage::StorageKey;

    let schema = TestSchema::new();
    let key = StorageKey::builder()
        .start_key("src 1")
        .end_key(FIXED_TIME1_NANOS)
        .build()
        .key();
    insert_conn_raw_event(&schema.db.conn_store().unwrap(), "src 1", FIXED_TIME1_NANOS);
    schema
        .db
        .mdns_store()
        .unwrap()
        .append(
            &key,
            &bincode::serialize(&mdns_body(FIXED_TIME1_NANOS)).unwrap(),
        )
        .unwrap();
    schema
        .db
        .llmnr_store()
        .unwrap()
        .append(
            &key,
            &bincode::serialize(&llmnr_body(FIXED_TIME1_NANOS)).unwrap(),
        )
        .unwrap();

    for pagination in ["first: 3", "last: 3"] {
        let query = format!(
            r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {pagination}) {{ pageInfo {{ hasNextPage hasPreviousPage }} edges {{ node {{ __typename }} }} }} }}"#
        );
        let data = arp_query(&schema, &query).await;
        let connection = &data["networkRawEvents"];
        let kinds: Vec<_> = connection["edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| edge["node"]["__typename"].as_str().unwrap())
            .collect();
        assert_eq!(kinds, ["ConnRawEvent", "MdnsRawEvent", "LlmnrRawEvent"]);
        assert_eq!(connection["pageInfo"]["hasNextPage"], false);
        assert_eq!(connection["pageInfo"]["hasPreviousPage"], false);
    }

    for (pagination, argument, cursor_field, flag) in [
        ("first: 1", "after", "endCursor", "hasNextPage"),
        ("last: 1", "before", "startCursor", "hasPreviousPage"),
    ] {
        let mut cursor_argument = String::new();
        let mut kinds = Vec::new();
        for page in 0..3 {
            let query = format!(
                r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {pagination} {cursor_argument}) {{ pageInfo {{ startCursor endCursor hasNextPage hasPreviousPage }} edges {{ node {{ __typename }} }} }} }}"#
            );
            let data = arp_query(&schema, &query).await;
            let connection = &data["networkRawEvents"];
            let edges = connection["edges"].as_array().unwrap();
            assert_eq!(edges.len(), 1, "{pagination}: page {page}");
            kinds.push(edges[0]["node"]["__typename"].as_str().unwrap().to_string());
            assert_eq!(connection["pageInfo"][flag], page < 2);
            let cursor = connection["pageInfo"][cursor_field].as_str().unwrap();
            let expected_suffix = match kinds.last().unwrap().as_str() {
                "MdnsRawEvent" => ":23",
                "LlmnrRawEvent" => ":24",
                _ => ":0",
            };
            assert!(cursor.ends_with(expected_suffix));
            cursor_argument = format!(r#", {argument}: "{cursor}""#);
        }
        if pagination.starts_with("last") {
            kinds.reverse();
        }
        assert_eq!(kinds, ["ConnRawEvent", "MdnsRawEvent", "LlmnrRawEvent"]);
    }
}

#[cfg(feature = "cluster")]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn mdns_and_llmnr_peer_query_documents_select_every_field() {
    use async_graphql::{Request, Variables};
    use serde_json::json;

    use crate::{datetime::DateTime, storage::StorageKey};

    let schema = TestSchema::new();
    let shifted = DateTime::from_timestamp_nanos(FIXED_TIME1_NANOS + 1).to_string();
    for (offset, empty) in [(0, false), (1, true)] {
        let key = StorageKey::builder()
            .start_key("src 1")
            .end_key(FIXED_TIME1_NANOS + offset)
            .build()
            .key();
        let mdns = if empty {
            empty_mdns_body(FIXED_TIME1_NANOS)
        } else {
            mdns_body(FIXED_TIME1_NANOS)
        };
        let llmnr = if empty {
            empty_llmnr_body(FIXED_TIME1_NANOS)
        } else {
            llmnr_body(FIXED_TIME1_NANOS)
        };
        schema
            .db
            .mdns_store()
            .unwrap()
            .append(&key, &bincode::serialize(&mdns).unwrap())
            .unwrap();
        schema
            .db
            .llmnr_store()
            .unwrap()
            .append(&key, &bincode::serialize(&llmnr).unwrap())
            .unwrap();
    }

    for (document, root, kind) in [
        (
            include_str!("../client/schema/mdns_raw_events.graphql"),
            "mdnsRawEvents",
            Some("MdnsRawEvent"),
        ),
        (
            include_str!("../client/schema/llmnr_raw_events.graphql"),
            "llmnrRawEvents",
            Some("LlmnrRawEvent"),
        ),
        (
            include_str!("../client/schema/network_raw_events.graphql"),
            "networkRawEvents",
            None,
        ),
    ] {
        let response = schema
            .schema
            .execute(Request::new(document).variables(Variables::from_json(
                json!({"filter": {"sensor": "src 1"}, "first": 4}),
            )))
            .await;
        assert!(response.errors.is_empty(), "{root}: {:?}", response.errors);
        let data = response.data.into_json().unwrap();
        let mut expected = Vec::new();
        for empty in [false, true] {
            for event_kind in ["MdnsRawEvent", "LlmnrRawEvent"] {
                if kind.is_some_and(|kind| kind != event_kind) {
                    continue;
                }
                let mut node = if event_kind == "MdnsRawEvent" {
                    expected_mdns(empty)
                } else {
                    expected_llmnr(empty)
                };
                if empty {
                    node["time"] = json!(shifted);
                }
                if kind.is_none() {
                    node["__typename"] = json!(event_kind);
                }
                expected.push(node);
            }
        }
        let actual: Vec<_> = data[root]["edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| edge["node"].clone())
            .collect();
        assert_eq!(actual, expected, "{root}");
    }

    for (document, root) in [
        (
            include_str!("../client/schema/search_mdns_raw_events.graphql"),
            "searchMdnsRawEvents",
        ),
        (
            include_str!("../client/schema/search_llmnr_raw_events.graphql"),
            "searchLlmnrRawEvents",
        ),
    ] {
        let response = schema.schema.execute(Request::new(document).variables(
            Variables::from_json(json!({"filter": {"sensor": "src 1", "times": [FIXED_TIME1, shifted, FIXED_TIME2]}}))
        )).await;
        assert!(response.errors.is_empty(), "{root}: {:?}", response.errors);
        assert_eq!(
            response.data.into_json().unwrap()[root],
            json!([FIXED_TIME1, shifted])
        );
    }
}

#[tokio::test]
async fn mdns_and_llmnr_announcements_keep_all_sections_without_questions() {
    use crate::storage::StorageKey;
    let schema = TestSchema::new();
    let key = StorageKey::builder()
        .start_key("src 1")
        .end_key(FIXED_TIME1_NANOS)
        .build()
        .key();
    let mut mdns = mdns_body(FIXED_TIME1_NANOS);
    mdns.questions.clear();
    schema
        .db
        .mdns_store()
        .unwrap()
        .append(&key, &bincode::serialize(&mdns).unwrap())
        .unwrap();
    let mut llmnr = llmnr_body(FIXED_TIME1_NANOS);
    llmnr.questions.clear();
    schema
        .db
        .llmnr_store()
        .unwrap()
        .append(&key, &bincode::serialize(&llmnr).unwrap())
        .unwrap();
    for (root, fields, mut expected) in [
        ("mdnsRawEvents", MDNS_FIELDS, expected_mdns(false)),
        ("llmnrRawEvents", LLMNR_FIELDS, expected_llmnr(false)),
    ] {
        expected["questions"] = serde_json::json!([]);
        let result = arp_query(
            &schema,
            &format!(
                r#"{{ {root}(filter: {{sensor: "src 1"}}) {{ edges {{node {{{fields}}}}} }} }}"#
            ),
        )
        .await;
        assert_eq!(result[root]["edges"][0]["node"], expected);
    }
}

#[tokio::test]
async fn mdns_and_llmnr_ipv6_multicast_addresses_are_filterable() {
    use crate::storage::StorageKey;

    let schema = TestSchema::new();
    let key = StorageKey::builder()
        .start_key("src 1")
        .end_key(FIXED_TIME1_NANOS)
        .build()
        .key();
    let mut mdns = empty_mdns_body(FIXED_TIME1_NANOS);
    mdns.orig_addr = "fe80::1".parse().unwrap();
    mdns.resp_addr = "ff02::fb".parse().unwrap();
    schema
        .db
        .mdns_store()
        .unwrap()
        .append(&key, &bincode::serialize(&mdns).unwrap())
        .unwrap();
    let mut llmnr = empty_llmnr_body(FIXED_TIME1_NANOS);
    llmnr.orig_addr = "fe80::1".parse().unwrap();
    llmnr.resp_addr = "ff02::1:3".parse().unwrap();
    schema
        .db
        .llmnr_store()
        .unwrap()
        .append(&key, &bincode::serialize(&llmnr).unwrap())
        .unwrap();

    for (root, receiver, port) in [
        ("mdnsRawEvents", "ff02::fb", 5353),
        ("llmnrRawEvents", "ff02::1:3", 5355),
    ] {
        let query = format!(
            r#"{{ {root}(filter: {{ sensor: "src 1" origAddr: {{ start: "fe80::1", end: "fe80::2" }} respAddr: {{ start: "{receiver}", end: "ff03::" }} origPort: {{ start: {port} }} respPort: {{ start: {port} }} }}) {{ edges {{ node {{ origAddr respAddr origPort respPort }} }} }} }}"#
        );
        let data = arp_query(&schema, &query).await;
        assert_eq!(
            data[root]["edges"],
            serde_json::json!([{"node": {
                "origAddr": "fe80::1", "respAddr": receiver,
                "origPort": port, "respPort": port
            }}])
        );
        assert_raw_event_empty(
            &schema,
            root,
            r#"sensor: "src 1" origAddr: { start: "fe80::2" }"#,
            "time",
        )
        .await;
        assert_raw_event_empty(
            &schema,
            root,
            &format!(r#"sensor: "src 1" respAddr: {{ end: "{receiver}" }}"#),
            "time",
        )
        .await;
    }
}

/// Creates an NBNS response with all sections and parsed data variants.
#[must_use]
pub(crate) fn nbns_body(start_time: i64) -> giganto_client::ingest::network::Nbns {
    use giganto_client::ingest::network::{
        NbAddress, Nbns, NbnsQuestion, NbnsRecordData, NbnsResourceRecord, NbstatName,
    };
    let record = |name: &str, suffix, rtype, data| NbnsResourceRecord {
        name: name.to_string(),
        suffix,
        scope: "office.example".to_string(),
        rtype,
        class: 1,
        ttl: u32::MAX,
        data,
    };
    let mut body = Nbns {
        orig_addr: "192.168.4.76".parse().unwrap(),
        orig_port: 137,
        resp_addr: "192.168.4.255".parse().unwrap(),
        resp_port: 137,
        start_time,
        eth_src_mac: Some([0, 26, 43, 60, 77, 94]),
        trans_id: 65535,
        flags: 0x8510,
        questions: vec![
            NbnsQuestion {
                name: "WORKSTATION".to_string(),
                suffix: 32,
                scope: "office.example".to_string(),
                qtype: 32,
                qclass: 1,
            },
            NbnsQuestion {
                name: "bad�label".to_string(),
                suffix: 0,
                scope: String::new(),
                qtype: 33,
                qclass: 1,
            },
        ],
        answers: vec![record(
            "WORKSTATION",
            32,
            32,
            NbnsRecordData::Nb(vec![
                NbAddress {
                    flags: 0x6000,
                    addr: "192.168.4.76".parse().unwrap(),
                },
                NbAddress {
                    flags: 0x8000,
                    addr: "192.168.4.77".parse().unwrap(),
                },
            ]),
        )],
        authorities: vec![record(
            "WORKSTATION",
            0,
            33,
            NbnsRecordData::Nbstat {
                names: vec![
                    NbstatName {
                        name: "WORKSTATION".to_string(),
                        suffix: 32,
                        flags: 0x400,
                    },
                    NbstatName {
                        name: "WORKGROUP".to_string(),
                        suffix: 0,
                        flags: 0x8000,
                    },
                ],
                unit_id: [0, 26, 43, 60, 77, 94],
                statistics: vec![0, 127, 255],
            },
        )],
        additionals: vec![record(
            "bad�label",
            0,
            65535,
            NbnsRecordData::Raw(vec![0, 255, 9, 44]),
        )],
        origin: capture_origin(),
    };
    // Exercise every generated section-specific relay conversion.
    let records: Vec<_> = body
        .answers
        .iter()
        .chain(&body.authorities)
        .chain(&body.additionals)
        .cloned()
        .collect();
    body.answers.clone_from(&records);
    body.authorities.clone_from(&records);
    body.additionals = records;
    body
}

/// Creates an empty NBNS message without an Ethernet header.
#[must_use]
pub(crate) fn empty_nbns_body(start_time: i64) -> giganto_client::ingest::network::Nbns {
    giganto_client::ingest::network::Nbns {
        eth_src_mac: None,
        questions: vec![],
        answers: vec![],
        authorities: vec![],
        additionals: vec![],
        origin: CaptureOrigin::default(),
        ..nbns_body(start_time)
    }
}

/// Creates an SSDP notification with ordered, mixed-case headers.
#[must_use]
pub(crate) fn ssdp_body(start_time: i64) -> giganto_client::ingest::network::Ssdp {
    use giganto_client::ingest::network::{Ssdp, SsdpHeader};
    Ssdp {
        orig_addr: "192.168.4.76".parse().unwrap(),
        orig_port: 1900,
        resp_addr: "239.255.255.250".parse().unwrap(),
        resp_port: 1900,
        start_time,
        eth_src_mac: Some([0, 26, 43, 60, 77, 94]),
        start_line: "NOTIFY * HTTP/1.1".to_string(),
        headers: vec![
            SsdpHeader {
                name: "HOST".to_string(),
                value: "239.255.255.250:1900".to_string(),
            },
            SsdpHeader {
                name: "Location".to_string(),
                value: "http://192.168.4.76/device.xml".to_string(),
            },
            SsdpHeader {
                name: "x-Test".to_string(),
                value: "tab\tand,comma".to_string(),
            },
            SsdpHeader {
                name: "HOST".to_string(),
                value: "second".to_string(),
            },
        ],
        origin: capture_origin(),
    }
}

/// Creates an empty SSDP message without an Ethernet header.
#[must_use]
pub(crate) fn empty_ssdp_body(start_time: i64) -> giganto_client::ingest::network::Ssdp {
    giganto_client::ingest::network::Ssdp {
        eth_src_mac: None,
        headers: vec![],
        origin: CaptureOrigin::default(),
        ..ssdp_body(start_time)
    }
}

const NBNS_FIELDS: &str = "time origAddr origPort respAddr respPort startTime ethSrcMac transId flags questions { name suffix scope qtype qclass } answers { name suffix scope rtype class ttl data { __typename ... on NbnsNbData { addresses { flags addr } } ... on NbnsNbstatData { names { name suffix flags } unitId statistics } ... on NbnsRawData { data } } } authorities { name suffix scope rtype class ttl data { __typename ... on NbnsNbData { addresses { flags addr } } ... on NbnsNbstatData { names { name suffix flags } unitId statistics } ... on NbnsRawData { data } } } additionals { name suffix scope rtype class ttl data { __typename ... on NbnsNbData { addresses { flags addr } } ... on NbnsNbstatData { names { name suffix flags } unitId statistics } ... on NbnsRawData { data } } } inputPort channelVlan vlan";
const SSDP_FIELDS: &str = "time origAddr origPort respAddr respPort startTime ethSrcMac startLine headers { name value } inputPort channelVlan vlan";

fn expected_nbns(empty: bool) -> serde_json::Value {
    use giganto_client::ingest::network::NbnsRecordData;
    use serde_json::json;
    let body = if empty {
        empty_nbns_body(FIXED_TIME1_NANOS)
    } else {
        nbns_body(FIXED_TIME1_NANOS)
    };
    let records = |records: Vec<giganto_client::ingest::network::NbnsResourceRecord>| {
        records.into_iter().map(|r| {
        let data = match r.data {
            NbnsRecordData::Nb(addresses) => json!({"__typename": "NbnsNbData", "addresses": addresses}),
            NbnsRecordData::Nbstat { names, unit_id: _, statistics } => json!({"__typename": "NbnsNbstatData", "names": names, "unitId": "00:1a:2b:3c:4d:5e", "statistics": statistics}),
            NbnsRecordData::Raw(data) => json!({"__typename": "NbnsRawData", "data": data}),
        };
        json!({"name": r.name, "suffix": r.suffix, "scope": r.scope, "rtype": r.rtype, "class": r.class, "ttl": r.ttl.to_string(), "data": data})
    }).collect::<Vec<_>>()
    };
    let mut node = json!({"time": FIXED_TIME1, "origAddr": body.orig_addr.to_string(), "origPort": body.orig_port,
        "respAddr": body.resp_addr.to_string(), "respPort": body.resp_port, "startTime": FIXED_TIME1,
        "ethSrcMac": if empty { None } else { Some("00:1a:2b:3c:4d:5e") }, "transId": body.trans_id, "flags": body.flags,
        "questions": body.questions, "answers": records(body.answers), "authorities": records(body.authorities), "additionals": records(body.additionals)});
    set_expected_origin(&mut node, empty);
    node
}

fn expected_ssdp(empty: bool) -> serde_json::Value {
    let body = if empty {
        empty_ssdp_body(FIXED_TIME1_NANOS)
    } else {
        ssdp_body(FIXED_TIME1_NANOS)
    };
    let mut node = serde_json::json!({"time": FIXED_TIME1, "origAddr": body.orig_addr.to_string(), "origPort": body.orig_port,
        "respAddr": body.resp_addr.to_string(), "respPort": body.resp_port, "startTime": FIXED_TIME1,
        "ethSrcMac": if empty { None } else { Some("00:1a:2b:3c:4d:5e") }, "startLine": body.start_line, "headers": body.headers});
    set_expected_origin(&mut node, empty);
    node
}

#[tokio::test]
async fn nbns_and_ssdp_union_pagination_preserves_equal_timestamps() {
    use crate::storage::StorageKey;

    let schema = TestSchema::new();
    let key = StorageKey::builder()
        .start_key("src 1")
        .end_key(FIXED_TIME1_NANOS)
        .build()
        .key();
    insert_conn_raw_event(&schema.db.conn_store().unwrap(), "src 1", FIXED_TIME1_NANOS);
    schema
        .db
        .nbns_store()
        .unwrap()
        .append(
            &key,
            &bincode::serialize(&nbns_body(FIXED_TIME1_NANOS)).unwrap(),
        )
        .unwrap();
    schema
        .db
        .ssdp_store()
        .unwrap()
        .append(
            &key,
            &bincode::serialize(&ssdp_body(FIXED_TIME1_NANOS)).unwrap(),
        )
        .unwrap();

    for pagination in ["first: 3", "last: 3"] {
        let query = format!(
            r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {pagination}) {{ pageInfo {{ hasNextPage hasPreviousPage }} edges {{ node {{ __typename }} }} }} }}"#
        );
        let data = arp_query(&schema, &query).await;
        let connection = &data["networkRawEvents"];
        let kinds: Vec<_> = connection["edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| edge["node"]["__typename"].as_str().unwrap())
            .collect();
        assert_eq!(kinds, ["ConnRawEvent", "NbnsRawEvent", "SsdpRawEvent"]);
        assert_eq!(connection["pageInfo"]["hasNextPage"], false);
        assert_eq!(connection["pageInfo"]["hasPreviousPage"], false);
    }

    for (pagination, argument, cursor_field, flag) in [
        ("first: 1", "after", "endCursor", "hasNextPage"),
        ("last: 1", "before", "startCursor", "hasPreviousPage"),
    ] {
        let mut cursor_argument = String::new();
        let mut kinds = Vec::new();
        for page in 0..3 {
            let query = format!(
                r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {pagination} {cursor_argument}) {{ pageInfo {{ startCursor endCursor hasNextPage hasPreviousPage }} edges {{ node {{ __typename }} }} }} }}"#
            );
            let data = arp_query(&schema, &query).await;
            let connection = &data["networkRawEvents"];
            let edges = connection["edges"].as_array().unwrap();
            assert_eq!(edges.len(), 1, "{pagination}: page {page}");
            kinds.push(edges[0]["node"]["__typename"].as_str().unwrap().to_string());
            assert_eq!(connection["pageInfo"][flag], page < 2);
            let opposite_flag = if flag == "hasNextPage" {
                "hasPreviousPage"
            } else {
                "hasNextPage"
            };
            assert_eq!(connection["pageInfo"][opposite_flag], false);
            let cursor = connection["pageInfo"][cursor_field].as_str().unwrap();
            let expected_suffix = match kinds.last().unwrap().as_str() {
                "NbnsRawEvent" => ":25",
                "SsdpRawEvent" => ":26",
                _ => ":0",
            };
            assert!(cursor.ends_with(expected_suffix));
            assert_eq!(
                cursor.rsplit_once(':').unwrap().0,
                base64_engine.encode(&key)
            );
            cursor_argument = format!(r#", {argument}: "{cursor}""#);
        }
        if pagination.starts_with("last") {
            kinds.reverse();
        }
        assert_eq!(kinds, ["ConnRawEvent", "NbnsRawEvent", "SsdpRawEvent"]);
    }
}

#[tokio::test]
async fn nbns_and_ssdp_union_legacy_cursors_exclude_equal_storage_keys() {
    use crate::{datetime::DateTime, storage::StorageKey};

    let schema = TestSchema::new();
    let keys = [0, 1].map(|offset| {
        StorageKey::builder()
            .start_key("src 1")
            .end_key(FIXED_TIME1_NANOS + offset)
            .build()
            .key()
    });
    for key in &keys {
        schema
            .db
            .nbns_store()
            .unwrap()
            .append(
                key,
                &bincode::serialize(&nbns_body(FIXED_TIME1_NANOS)).unwrap(),
            )
            .unwrap();
        schema
            .db
            .ssdp_store()
            .unwrap()
            .append(
                key,
                &bincode::serialize(&ssdp_body(FIXED_TIME1_NANOS)).unwrap(),
            )
            .unwrap();
    }
    for (pagination, argument, cursor_key, expected_time) in [
        (
            "first: 2",
            "after",
            keys.first().unwrap(),
            FIXED_TIME1_NANOS + 1,
        ),
        ("last: 2", "before", keys.last().unwrap(), FIXED_TIME1_NANOS),
    ] {
        let cursor = base64_engine.encode(cursor_key);
        let query = format!(
            r#"{{ networkRawEvents(filter: {{ sensor: "src 1" }}, {pagination}, {argument}: "{cursor}") {{
            pageInfo {{ hasNextPage hasPreviousPage }}
            edges {{ node {{ __typename ... on NbnsRawEvent {{ time }} ... on SsdpRawEvent {{ time }} }} }}
        }} }}"#
        );
        let data = arp_query(&schema, &query).await;
        let connection = &data["networkRawEvents"];
        let edges = connection["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 2);
        for (edge, kind) in edges.iter().zip(["NbnsRawEvent", "SsdpRawEvent"]) {
            assert_eq!(edge["node"]["__typename"], kind);
            assert_eq!(
                edge["node"]["time"],
                DateTime::from_timestamp_nanos(expected_time).to_string()
            );
        }
        assert_eq!(connection["pageInfo"]["hasNextPage"], false);
        assert_eq!(connection["pageInfo"]["hasPreviousPage"], false);
    }
    for root in ["nbnsRawEvents", "ssdpRawEvents"] {
        let data = arp_query(
            &schema,
            &format!(
                r#"{{ {root}(filter: {{ sensor: "src 1" }}, first: 1) {{ edges {{ cursor }} }} }}"#
            ),
        )
        .await;
        assert_eq!(
            data[root]["edges"][0]["cursor"],
            base64_engine.encode(keys.first().unwrap())
        );
    }
}

#[cfg(feature = "cluster")]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn nbns_and_ssdp_peer_query_documents_select_every_field() {
    use async_graphql::{Request, Variables};
    use serde_json::json;

    use crate::{datetime::DateTime, storage::StorageKey};

    let schema = TestSchema::new();
    let shifted = DateTime::from_timestamp_nanos(FIXED_TIME1_NANOS + 1).to_string();
    for (offset, empty) in [(0, false), (1, true)] {
        let key = StorageKey::builder()
            .start_key("src 1")
            .end_key(FIXED_TIME1_NANOS + offset)
            .build()
            .key();
        let nbns = if empty {
            empty_nbns_body(FIXED_TIME1_NANOS)
        } else {
            nbns_body(FIXED_TIME1_NANOS)
        };
        let ssdp = if empty {
            empty_ssdp_body(FIXED_TIME1_NANOS)
        } else {
            ssdp_body(FIXED_TIME1_NANOS)
        };
        schema
            .db
            .nbns_store()
            .unwrap()
            .append(&key, &bincode::serialize(&nbns).unwrap())
            .unwrap();
        schema
            .db
            .ssdp_store()
            .unwrap()
            .append(&key, &bincode::serialize(&ssdp).unwrap())
            .unwrap();
    }

    for (document, root, kind) in [
        (
            include_str!("../client/schema/nbns_raw_events.graphql"),
            "nbnsRawEvents",
            Some("NbnsRawEvent"),
        ),
        (
            include_str!("../client/schema/ssdp_raw_events.graphql"),
            "ssdpRawEvents",
            Some("SsdpRawEvent"),
        ),
        (
            include_str!("../client/schema/network_raw_events.graphql"),
            "networkRawEvents",
            None,
        ),
    ] {
        let response = schema
            .schema
            .execute(Request::new(document).variables(Variables::from_json(
                json!({"filter": {"sensor": "src 1"}, "first": 4}),
            )))
            .await;
        assert!(response.errors.is_empty(), "{root}: {:?}", response.errors);
        let data = response.data.into_json().unwrap();
        let mut expected = Vec::new();
        for empty in [false, true] {
            for event_kind in ["NbnsRawEvent", "SsdpRawEvent"] {
                if kind.is_some_and(|kind| kind != event_kind) {
                    continue;
                }
                let mut node = if event_kind == "NbnsRawEvent" {
                    expected_nbns(empty)
                } else {
                    expected_ssdp(empty)
                };
                if empty {
                    node["time"] = json!(shifted);
                }
                if kind.is_none() {
                    node["__typename"] = json!(event_kind);
                }
                expected.push(node);
            }
        }
        let actual: Vec<_> = data[root]["edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| edge["node"].clone())
            .collect();
        assert_eq!(actual, expected, "{root}");
    }

    for (document, root) in [
        (
            include_str!("../client/schema/search_nbns_raw_events.graphql"),
            "searchNbnsRawEvents",
        ),
        (
            include_str!("../client/schema/search_ssdp_raw_events.graphql"),
            "searchSsdpRawEvents",
        ),
    ] {
        let response = schema.schema.execute(Request::new(document).variables(
            Variables::from_json(json!({"filter": {"sensor": "src 1", "times": [FIXED_TIME1, shifted, FIXED_TIME2]}}))
        )).await;
        assert!(response.errors.is_empty(), "{root}: {:?}", response.errors);
        assert_eq!(
            response.data.into_json().unwrap()[root],
            json!([FIXED_TIME1, shifted])
        );
    }
}

#[tokio::test]
async fn nbns_broadcast_queries_and_ssdp_message_forms_are_preserved() {
    use crate::storage::StorageKey;
    let schema = TestSchema::new();
    let mut nbns = nbns_body(FIXED_TIME1_NANOS);
    nbns.flags = 0x0110;
    nbns.answers.clear();
    nbns.authorities.clear();
    nbns.additionals.clear();
    let key = StorageKey::builder()
        .start_key("src 1")
        .end_key(FIXED_TIME1_NANOS)
        .build()
        .key();
    schema
        .db
        .nbns_store()
        .unwrap()
        .append(&key, &bincode::serialize(&nbns).unwrap())
        .unwrap();
    let data = arp_query(&schema, &format!(r#"{{ nbnsRawEvents(filter: {{ sensor: "src 1" }}) {{ edges {{ node {{ {NBNS_FIELDS} }} }} }} }}"#)).await;
    let mut expected = expected_nbns(false);
    expected["flags"] = serde_json::json!(0x0110);
    for section in ["answers", "authorities", "additionals"] {
        expected[section] = serde_json::json!([]);
    }
    assert_eq!(data["nbnsRawEvents"]["edges"][0]["node"], expected);

    let lines = [
        "NOTIFY * HTTP/1.1",
        "M-SEARCH * HTTP/1.1",
        "HTTP/1.1 200 OK",
    ];
    for (index, line) in lines.iter().enumerate() {
        let mut body = ssdp_body(FIXED_TIME1_NANOS);
        body.start_line = (*line).to_string();
        if index == 1 {
            body.orig_addr = "fe80::1".parse().unwrap();
            body.resp_addr = "ff02::c".parse().unwrap();
        } else if index == 2 {
            body.orig_addr = "192.168.4.1".parse().unwrap();
            body.resp_addr = "192.168.4.76".parse().unwrap();
        }
        let timestamp = FIXED_TIME1_NANOS + i64::try_from(index).unwrap();
        let key = StorageKey::builder()
            .start_key("src 1")
            .end_key(timestamp)
            .build()
            .key();
        schema
            .db
            .ssdp_store()
            .unwrap()
            .append(&key, &bincode::serialize(&body).unwrap())
            .unwrap();
    }
    let data = arp_query(&schema, &format!(r#"{{ ssdpRawEvents(filter: {{ sensor: "src 1" }}) {{ edges {{ node {{ {SSDP_FIELDS} }} }} }} }}"#)).await;
    for (index, line) in lines.iter().enumerate() {
        let node = &data["ssdpRawEvents"]["edges"][index]["node"];
        assert_eq!(node["startLine"], *line);
        assert_eq!(
            node["headers"],
            serde_json::json!(ssdp_body(FIXED_TIME1_NANOS).headers)
        );
        assert_eq!(node["startTime"], FIXED_TIME1);
    }
    assert_eq!(
        data["ssdpRawEvents"]["edges"][1]["node"]["respAddr"],
        "ff02::c"
    );
    assert_raw_event_expected(&schema, "ssdpRawEvents", r#"sensor: "src 1" origAddr: { start: "fe80::1", end: "fe80::2" } respAddr: { start: "ff02::c", end: "ff02::d" }"#, "respAddr", r#"{ssdpRawEvents: {edges: [{node: {respAddr: "ff02::c"}}]}}"#).await;
}

#[tokio::test]
async fn nbns_and_ssdp_filters_distinguish_sender_and_receiver_ports() {
    use crate::{datetime::DateTime, storage::StorageKey};

    for (root, search, server_port) in [
        ("nbnsRawEvents", "searchNbnsRawEvents", 137),
        ("ssdpRawEvents", "searchSsdpRawEvents", 1900),
    ] {
        let schema = TestSchema::new();
        let shifted = DateTime::from_timestamp_nanos(FIXED_TIME1_NANOS + 1).to_string();
        for (offset, orig_port, resp_port) in [(0, 40000, server_port), (1, server_port, 40000)] {
            let key = StorageKey::builder()
                .start_key("src 1")
                .end_key(FIXED_TIME1_NANOS + offset)
                .build()
                .key();
            if root == "nbnsRawEvents" {
                let mut body = nbns_body(FIXED_TIME1_NANOS);
                body.orig_port = orig_port;
                body.resp_port = resp_port;
                schema
                    .db
                    .nbns_store()
                    .unwrap()
                    .append(&key, &bincode::serialize(&body).unwrap())
                    .unwrap();
            } else {
                let mut body = ssdp_body(FIXED_TIME1_NANOS);
                body.orig_port = orig_port;
                body.resp_port = resp_port;
                schema
                    .db
                    .ssdp_store()
                    .unwrap()
                    .append(&key, &bincode::serialize(&body).unwrap())
                    .unwrap();
            }
        }

        for (filter, time) in [
            ("origPort: { start: 40000, end: 40001 }", FIXED_TIME1),
            ("respPort: { start: 40000, end: 40001 }", shifted.as_str()),
        ] {
            for query_root in [root, "networkRawEvents"] {
                let fields = if query_root == root {
                    "time"
                } else {
                    "... on NbnsRawEvent { time } ... on SsdpRawEvent { time }"
                };
                let data = arp_query(&schema, &format!(
                    r#"{{ {query_root}(filter: {{ sensor: "src 1" {filter} }}) {{ edges {{ node {{ {fields} }} }} }} }}"#
                )).await;
                assert_eq!(
                    data[query_root]["edges"],
                    serde_json::json!([{"node": {"time": time}}]),
                    "{root}: {filter}"
                );
            }
            let data = arp_query(&schema, &format!(
                r#"{{ {search}(filter: {{ sensor: "src 1" times: ["{FIXED_TIME1}", "{shifted}"] {filter} }}) }}"#
            )).await;
            assert_eq!(data[search], serde_json::json!([time]), "{filter}");
        }
    }
}

#[tokio::test]
async fn pages_preserve_network_records_and_diagnostics_after_corruption() {
    use crate::graphql::read::tests::assert_page_after_corrupt_records as check;
    check(create_conn_body(None, None, None, None), "conn").await;
    check(dns_body(), "dns").await;
    check(malformed_dns_body(), "malformed_dns").await;
    check(http_body(), "http").await;
    check(rdp_body(), "rdp").await;
    check(smtp_body(), "smtp").await;
    check(ntlm_body(), "ntlm").await;
    check(kerberos_body(), "kerberos").await;
    check(ssh_body(), "ssh").await;
    check(dce_rpc_body(), "dce rpc").await;
    check(ftp_body(), "ftp").await;
    check(mqtt_body(), "mqtt").await;
    check(ldap_body(), "ldap").await;
    check(tls_body(), "tls").await;
    check(smb_body(), "smb").await;
    check(nfs_body(), "nfs").await;
    check(bootp_body(), "bootp").await;
    check(dhcp_body(), "dhcp").await;
    check(radius_body(), "radius").await;
    check(icmp_body(), "icmp").await;
    check(arp_body(0), "arp").await;
    check(ndp::ndp_body(0), "ndp").await;
    check(tcp_syn_body(0), "tcp syn").await;
    check(dhcpv6_body(0), "dhcpv6").await;
    check(mdns_body(0), "mdns").await;
    check(llmnr_body(0), "llmnr").await;
    check(nbns_body(0), "nbns").await;
    check(ssdp_body(0), "ssdp").await;
}
