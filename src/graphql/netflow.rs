use std::{fmt::Debug, net::IpAddr};

use async_graphql::{Context, InputObject, Object, Result, SimpleObject, connection::Connection};
use giganto_client::ingest::netflow::{Netflow5, Netflow9};
#[cfg(feature = "cluster")]
use giganto_proc_macro::ConvertGraphQLEdgesNode;
#[cfg(feature = "cluster")]
use graphql_client::GraphQLQuery;

use super::{
    FromKeyValue, IpRange, PortRange, check_address, check_contents, check_port, get_time_from_key,
    handle_paged_events, paged_events_in_cluster,
};
use crate::datetime::DateTime;
#[cfg(feature = "cluster")]
use crate::graphql::client::{
    cluster::impl_from_giganto_range_structs_for_graphql_client,
    derives::{Netflow5RawEvents, Netflow9RawEvents, netflow5_raw_events, netflow9_raw_events},
};
use crate::{
    graphql::{RawEventFilter, StringNumberU32, TimeRange},
    storage::{Database, KeyExtractor},
};

static TCP_FLAGS: [(u8, &str); 8] = [
    (0x01, "FIN"),
    (0x02, "SYN"),
    (0x04, "RST"),
    (0x08, "PSH"),
    (0x10, "ACK"),
    (0x20, "URG"),
    (0x40, "ECE"),
    (0x80, "CWR"),
];

#[derive(Default)]
pub(super) struct NetflowQuery;

#[derive(InputObject, Clone)]
#[allow(clippy::module_name_repetitions)]
pub struct NetflowFilter {
    time: Option<TimeRange>,
    sensor: String,
    orig_addr: Option<IpRange>,
    resp_addr: Option<IpRange>,
    orig_port: Option<PortRange>,
    resp_port: Option<PortRange>,
    contents: Option<String>,
}

impl KeyExtractor for NetflowFilter {
    fn get_start_key(&self) -> &str {
        &self.sensor
    }

    fn get_mid_key(&self) -> Option<Vec<u8>> {
        None
    }

    fn get_range_end_key(&self) -> (Option<DateTime>, Option<DateTime>) {
        if let Some(time) = &self.time {
            (time.start, time.end)
        } else {
            (None, None)
        }
    }
}

impl RawEventFilter for NetflowFilter {
    fn check(
        &self,
        orig_addr: Option<IpAddr>,
        resp_addr: Option<IpAddr>,
        orig_port: Option<u16>,
        resp_port: Option<u16>,
        _log_level: Option<String>,
        log_contents: Option<String>,
        _text: Option<String>,
        _sensor: Option<String>,
        _agent_id: Option<String>,
        _service_name: Option<String>,
    ) -> Result<bool> {
        Ok(check_address(self.orig_addr.as_ref(), orig_addr)?
            && check_address(self.resp_addr.as_ref(), resp_addr)?
            && check_port(self.orig_port.as_ref(), orig_port)
            && check_port(self.resp_port.as_ref(), resp_port)
            && check_contents(self.contents.as_deref(), log_contents))
    }
}

#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    netflow5_raw_events::Netflow5RawEventsNetflow5RawEventsEdgesNode
]))]
#[allow(clippy::module_name_repetitions)]
pub struct Netflow5RawEvent {
    time: DateTime,
    src_addr: String,
    dst_addr: String,
    next_hop: String,
    input: u16,
    output: u16,
    d_pkts: StringNumberU32,
    d_octets: StringNumberU32,
    first: String, // seconds, formatted to three decimal places
    last: String,  // seconds, formatted to three decimal places
    src_port: u16,
    dst_port: u16,
    tcp_flags: String,
    prot: u8,
    tos: String, // Hex
    src_as: u16,
    dst_as: u16,
    src_mask: u8,
    dst_mask: u8,
    sequence: StringNumberU32,
    engine_type: u8,
    engine_id: u8,
    sampling_mode: String,
    sampling_rate: u16,
}

impl FromKeyValue<Netflow5> for Netflow5RawEvent {
    fn from_key_value(key: &[u8], val: Netflow5) -> Result<Self> {
        Ok(Netflow5RawEvent {
            time: get_time_from_key(key)?,
            src_addr: val.src_addr.to_string(),
            dst_addr: val.dst_addr.to_string(),
            next_hop: val.next_hop.to_string(),
            input: val.input,
            output: val.output,
            d_pkts: val.d_pkts.into(),
            d_octets: val.d_octets.into(),
            first: millis_to_secs(val.first),
            last: millis_to_secs(val.last),
            src_port: val.src_port,
            dst_port: val.dst_port,
            tcp_flags: tcp_flags(val.tcp_flags),
            prot: val.prot,
            tos: format!("{:x}", val.tos),
            src_as: val.src_as,
            dst_as: val.dst_as,
            src_mask: val.src_mask,
            dst_mask: val.dst_mask,
            sequence: val.sequence.into(),
            engine_type: val.engine_type,
            engine_id: val.engine_id,
            sampling_mode: format!("{:x}", val.sampling_mode),
            sampling_rate: val.sampling_rate,
        })
    }
}

#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    netflow9_raw_events::Netflow9RawEventsNetflow9RawEventsEdgesNode
]))]
#[allow(clippy::module_name_repetitions)]
pub struct Netflow9RawEvent {
    time: DateTime,
    sequence: StringNumberU32,
    source_id: StringNumberU32,
    template_id: u16,
    orig_addr: String,
    orig_port: u16,
    resp_addr: String,
    resp_port: u16,
    proto: u8,
    contents: String,
}

impl FromKeyValue<Netflow9> for Netflow9RawEvent {
    fn from_key_value(key: &[u8], val: Netflow9) -> Result<Self> {
        Ok(Netflow9RawEvent {
            time: get_time_from_key(key)?,
            sequence: val.sequence.into(),
            source_id: val.source_id.into(),
            template_id: val.template_id,
            orig_addr: val.orig_addr.to_string(),
            orig_port: val.orig_port,
            resp_addr: val.resp_addr.to_string(),
            resp_port: val.resp_port,
            proto: val.proto,
            contents: val.contents,
        })
    }
}

pub(crate) fn millis_to_secs(millis: u32) -> String {
    format!("{}.{:03}", millis / 1000, millis % 1000)
}

pub(crate) fn tcp_flags(b: u8) -> String {
    let mut res = String::new();
    for e in &TCP_FLAGS {
        if b & e.0 == e.0 {
            res.push_str(e.1);
            res.push('-');
        }
    }
    if res.is_empty() {
        res.push_str("None");
    }

    if res.ends_with('-') {
        res.pop();
    }
    res
}

async fn handle_netflow5_raw_events(
    ctx: &Context<'_>,
    filter: NetflowFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
) -> Result<Connection<String, Netflow5RawEvent>> {
    let db = ctx.data::<Database>()?;
    let store = db.netflow5_store()?;

    handle_paged_events(store, filter, after, before, first, last).await
}

async fn handle_netflow9_raw_events(
    ctx: &Context<'_>,
    filter: NetflowFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
) -> Result<Connection<String, Netflow9RawEvent>> {
    let db = ctx.data::<Database>()?;
    let store = db.netflow9_store()?;

    handle_paged_events(store, filter, after, before, first, last).await
}

#[Object]
impl NetflowQuery {
    #[allow(clippy::too_many_arguments)]
    async fn netflow5_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetflowFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
    ) -> Result<Connection<String, Netflow5RawEvent>> {
        let handler = handle_netflow5_raw_events;

        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            Netflow5RawEvents,
            netflow5_raw_events::Variables,
            netflow5_raw_events::ResponseData,
            netflow5_raw_events
        )
    }

    #[allow(clippy::too_many_arguments)]
    async fn netflow9_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetflowFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
    ) -> Result<Connection<String, Netflow9RawEvent>> {
        let handler = handle_netflow9_raw_events;

        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            Netflow9RawEvents,
            netflow9_raw_events::Variables,
            netflow9_raw_events::ResponseData,
            netflow9_raw_events
        )
    }
}

#[cfg(feature = "cluster")]
macro_rules! impl_from_giganto_netflow_filter_for_graphql_client {
    ($($autogen_mod:ident),*) => {
        $(
            impl From<NetflowFilter> for $autogen_mod::NetflowFilter {
                fn from(filter: NetflowFilter) -> Self {
                    Self {
                        time: filter.time.map(Into::into),
                        sensor: filter.sensor,
                        orig_addr: filter.orig_addr.map(Into::into),
                        resp_addr: filter.resp_addr.map(Into::into),
                        orig_port: filter.orig_port.map(Into::into),
                        resp_port: filter.resp_port.map(Into::into),
                        contents: filter.contents,
                    }
                }
            }
        )*
    };
}
#[cfg(feature = "cluster")]
impl_from_giganto_range_structs_for_graphql_client!(netflow5_raw_events, netflow9_raw_events);
#[cfg(feature = "cluster")]
impl_from_giganto_netflow_filter_for_graphql_client!(netflow5_raw_events, netflow9_raw_events);

#[cfg(test)]
mod tests {
    #[cfg(feature = "cluster")]
    use std::net::SocketAddr;
    use std::{net::IpAddr, str::FromStr};

    use giganto_client::ingest::netflow::{Netflow5, Netflow9};

    use super::{NetflowFilter, millis_to_secs, tcp_flags};
    use crate::{
        datetime::DateTime,
        graphql::{IpRange, PortRange, RawEventFilter, TimeRange, tests::TestSchema},
        storage::{KeyExtractor, RawEventStore},
    };

    #[tokio::test]
    async fn ip_range_rejects_netflow_bounds_with_stored_records() {
        let schema = TestSchema::new();
        insert_netflow5_raw_event(&schema.db.netflow5_store().unwrap(), "src1", 1, 0, 1);
        insert_netflow9_raw_event(&schema.db.netflow9_store().unwrap(), "src1", 1);
        for field in ["netflow5RawEvents", "netflow9RawEvents"] {
            crate::graphql::tests::assert_invalid_ip_ranges(
                &schema,
                field,
                "",
                "{ edges { node { time } } }",
            )
            .await;
        }
    }

    #[test]
    fn millis_to_secs_formats_three_fractional_digits() {
        for (millis, expected) in [
            (0, "0.000"),
            (1, "0.001"),
            (10, "0.010"),
            (100, "0.100"),
            (999, "0.999"),
            (1000, "1.000"),
            (1001, "1.001"),
            (1010, "1.010"),
            (1999, "1.999"),
            (u32::MAX, "4294967.295"),
        ] {
            assert_eq!(millis_to_secs(millis), expected, "millis: {millis}");
        }
    }

    #[tokio::test]
    async fn netflow5_timestamp_format_stability() {
        let schema = TestSchema::new();
        let store = schema.db.netflow5_store().unwrap();

        let sensor = "src1";
        let timestamp = "2024-03-04T05:06:07Z"
            .parse::<jiff::Timestamp>()
            .unwrap()
            .as_nanosecond()
            .try_into()
            .expect("timestamp fits i64");
        insert_netflow5_raw_event(&store, sensor, timestamp, 1001, 1010);

        let query = format!(
            r#"
            {{
                netflow5RawEvents(
                    filter: {{
                        sensor: "{sensor}",
                        time: {{ start: "2024-03-04T05:06:06Z", end: "2024-03-04T05:06:08Z" }}
                    }},
                    first: 1
                ) {{
                    edges {{
                        node {{
                            time
                            dPkts
                            dOctets
                            first
                            last
                            tcpFlags
                            tos
                            samplingMode
                            samplingRate
                            sequence
                        }}
                    }}
                }}
            }}"#
        );

        let res = schema.execute(&query).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        let res_json = res.data.into_json().unwrap();
        let node = res_json["netflow5RawEvents"]["edges"][0]["node"]
            .as_object()
            .unwrap();
        assert_eq!(node["time"].as_str().unwrap(), "2024-03-04T05:06:07Z");
        assert_eq!(node["dPkts"].as_str().unwrap(), "10");
        assert_eq!(node["dOctets"].as_str().unwrap(), "20");
        assert_eq!(node["first"].as_str().unwrap(), "1.001");
        assert_eq!(node["last"].as_str().unwrap(), "1.010");
        assert_eq!(node["tcpFlags"].as_str().unwrap(), "FIN-SYN");
        assert_eq!(node["tos"].as_str().unwrap(), "1f");
        assert_eq!(node["samplingMode"].as_str().unwrap(), "0");
        assert_eq!(node["samplingRate"].as_i64().unwrap(), 100);
        assert_eq!(node["sequence"].as_str().unwrap(), "55");
    }

    #[tokio::test]
    async fn netflow9_timestamp_format_stability() {
        let schema = TestSchema::new();
        let store = schema.db.netflow9_store().unwrap();

        let sensor = "src1";
        let timestamp = "2024-03-04T05:06:07Z"
            .parse::<jiff::Timestamp>()
            .unwrap()
            .as_nanosecond()
            .try_into()
            .expect("timestamp fits i64");
        insert_netflow9_raw_event(&store, sensor, timestamp);

        let query = format!(
            r#"
            {{
                netflow9RawEvents(
                    filter: {{
                        sensor: "{sensor}",
                        time: {{ start: "2024-03-04T05:06:06Z", end: "2024-03-04T05:06:08Z" }}
                    }},
                    first: 1
                ) {{
                    edges {{
                        node {{
                            time
                            sequence
                            sourceId
                            templateId
                            origAddr
                            origPort
                            respAddr
                            respPort
                            proto
                            contents
                        }}
                    }}
                }}
            }}"#
        );

        let res = schema.execute(&query).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        let res_json = res.data.into_json().unwrap();
        let node = res_json["netflow9RawEvents"]["edges"][0]["node"]
            .as_object()
            .unwrap();
        assert_eq!(node["time"].as_str().unwrap(), "2024-03-04T05:06:07Z");
        assert_eq!(node["sequence"].as_str().unwrap(), "42");
        assert_eq!(node["sourceId"].as_str().unwrap(), "7");
        assert_eq!(node["templateId"].as_i64().unwrap(), 9);
        assert_eq!(node["origAddr"].as_str().unwrap(), "10.1.0.1");
        assert_eq!(node["origPort"].as_i64().unwrap(), 345);
        assert_eq!(node["respAddr"].as_str().unwrap(), "10.1.0.2");
        assert_eq!(node["respPort"].as_i64().unwrap(), 678);
        assert_eq!(node["proto"].as_i64().unwrap(), 17);
        assert_eq!(node["contents"].as_str().unwrap(), "netflow9_contents");
    }

    #[tokio::test]
    #[cfg(feature = "cluster")]
    async fn netflow5_empty_giganto_cluster() {
        let query = r#"
        {
            netflow5RawEvents(
                filter: {
                    sensor: "ingest src 2",
                    time: { start: "2024-03-04T05:06:06Z", end: "2024-03-04T05:06:08Z" }
                },
                first: 1
            ) {
                edges {
                    node {
                        time
                        srcAddr
                    }
                }
            }
        }"#;

        let peer_response_mock_data = r#"
        {
            "data": {
                "netflow5RawEvents": {
                    "pageInfo": {
                        "hasPreviousPage": false,
                        "hasNextPage": false,
                        "startCursor": null,
                        "endCursor": null
                    },
                    "edges": [
                    ]
                }
            }
        }
        "#;
        assert_giganto_cluster_query(
            query,
            peer_response_mock_data,
            "{netflow5RawEvents: {edges: []}}",
        )
        .await;
    }

    #[tokio::test]
    #[cfg(feature = "cluster")]
    async fn netflow5_with_data_giganto_cluster() {
        let query = r#"
        {
            netflow5RawEvents(
                filter: {
                    sensor: "ingest src 2",
                    time: { start: "2024-03-04T05:06:06Z", end: "2024-03-04T05:06:08Z" }
                },
                first: 1
            ) {
                edges {
                    node {
                        time
                        srcAddr
                        dstAddr
                        dPkts
                        sequence
                        samplingRate
                    }
                }
            }
        }"#;

        let peer_response_mock_data = r#"
        {
            "data": {
                "netflow5RawEvents": {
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
                                "time": "2024-03-04T05:06:07+00:00",
                                "srcAddr": "10.0.0.1",
                                "dstAddr": "10.0.0.2",
                                "nextHop": "10.0.0.3",
                                "input": 1,
                                "output": 2,
                                "dPkts": "10",
                                "dOctets": "20",
                                "first": "123.456",
                                "last": "123.789",
                                "srcPort": 1000,
                                "dstPort": 2000,
                                "tcpFlags": "FIN-SYN",
                                "prot": 6,
                                "tos": "1f",
                                "srcAs": 12,
                                "dstAs": 34,
                                "srcMask": 24,
                                "dstMask": 24,
                                "sequence": "55",
                                "engineType": 1,
                                "engineId": 2,
                                "samplingMode": "0",
                                "samplingRate": 100
                            }
                        }
                    ]
                }
            }
        }
        "#;
        assert_giganto_cluster_query(
            query,
            peer_response_mock_data,
            "{netflow5RawEvents: {edges: [{node: {time: \"2024-03-04T05:06:07Z\", \
             srcAddr: \"10.0.0.1\", dstAddr: \"10.0.0.2\", dPkts: \"10\", sequence: \"55\", \
             samplingRate: 100}}]}}",
        )
        .await;
    }

    #[tokio::test]
    #[cfg(feature = "cluster")]
    async fn netflow9_empty_giganto_cluster() {
        let query = r#"
        {
            netflow9RawEvents(
                filter: {
                    sensor: "ingest src 2",
                    time: { start: "2024-03-04T05:06:06Z", end: "2024-03-04T05:06:08Z" }
                },
                first: 1
            ) {
                edges {
                    node {
                        time
                        origAddr
                    }
                }
            }
        }"#;

        let peer_response_mock_data = r#"
        {
            "data": {
                "netflow9RawEvents": {
                    "pageInfo": {
                        "hasPreviousPage": false,
                        "hasNextPage": false,
                        "startCursor": null,
                        "endCursor": null
                    },
                    "edges": [
                    ]
                }
            }
        }
        "#;
        assert_giganto_cluster_query(
            query,
            peer_response_mock_data,
            "{netflow9RawEvents: {edges: []}}",
        )
        .await;
    }

    #[tokio::test]
    #[cfg(feature = "cluster")]
    async fn netflow9_with_data_giganto_cluster() {
        let query = r#"
        {
            netflow9RawEvents(
                filter: {
                    sensor: "ingest src 2",
                    time: { start: "2024-03-04T05:06:06Z", end: "2024-03-04T05:06:08Z" }
                },
                first: 1
            ) {
                edges {
                    node {
                        time
                        origAddr
                        respAddr
                        sequence
                        contents
                    }
                }
            }
        }"#;

        let peer_response_mock_data = r#"
        {
            "data": {
                "netflow9RawEvents": {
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
                                "time": "2024-03-04T05:06:07+00:00",
                                "sequence": "42",
                                "sourceId": "7",
                                "templateId": 9,
                                "origAddr": "10.1.0.1",
                                "origPort": 345,
                                "respAddr": "10.1.0.2",
                                "respPort": 678,
                                "proto": 17,
                                "contents": "netflow9_contents"
                            }
                        }
                    ]
                }
            }
        }
        "#;
        assert_giganto_cluster_query(
            query,
            peer_response_mock_data,
            "{netflow9RawEvents: {edges: [{node: {time: \"2024-03-04T05:06:07Z\", \
             origAddr: \"10.1.0.1\", respAddr: \"10.1.0.2\", sequence: \"42\", \
             contents: \"netflow9_contents\"}}]}}",
        )
        .await;
    }

    #[cfg(feature = "cluster")]
    async fn assert_giganto_cluster_query(
        query: &str,
        peer_response_mock_data: &str,
        expected: &str,
    ) {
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

        let res = schema.execute(query).await;
        assert_eq!(res.data.to_string(), expected);
        mock.assert_async().await;
    }

    fn insert_netflow5_raw_event(
        store: &RawEventStore<Netflow5>,
        sensor: &str,
        timestamp: i64,
        first: u32,
        last: u32,
    ) {
        let mut key = Vec::with_capacity(sensor.len() + 1 + std::mem::size_of::<i64>());
        key.extend_from_slice(sensor.as_bytes());
        key.push(0);
        key.extend_from_slice(&timestamp.to_be_bytes());

        let event = Netflow5 {
            src_addr: IpAddr::from_str("10.0.0.1").unwrap(),
            dst_addr: IpAddr::from_str("10.0.0.2").unwrap(),
            next_hop: IpAddr::from_str("10.0.0.3").unwrap(),
            input: 1,
            output: 2,
            d_pkts: 10,
            d_octets: 20,
            first,
            last,
            src_port: 1000,
            dst_port: 2000,
            tcp_flags: 0x03,
            prot: 6,
            tos: 0x1f,
            src_as: 12,
            dst_as: 34,
            src_mask: 24,
            dst_mask: 24,
            sequence: 55,
            engine_type: 1,
            engine_id: 2,
            sampling_mode: 0,
            sampling_rate: 100,
        };
        let value = bincode::serialize(&event).unwrap();
        store.append(&key, &value).unwrap();
    }

    fn insert_netflow9_raw_event(store: &RawEventStore<Netflow9>, sensor: &str, timestamp: i64) {
        let mut key = Vec::with_capacity(sensor.len() + 1 + std::mem::size_of::<i64>());
        key.extend_from_slice(sensor.as_bytes());
        key.push(0);
        key.extend_from_slice(&timestamp.to_be_bytes());

        let event = Netflow9 {
            sequence: 42,
            source_id: 7,
            template_id: 9,
            orig_addr: IpAddr::from_str("10.1.0.1").unwrap(),
            orig_port: 345,
            resp_addr: IpAddr::from_str("10.1.0.2").unwrap(),
            resp_port: 678,
            proto: 17,
            contents: "netflow9_contents".to_string(),
        };
        let value = bincode::serialize(&event).unwrap();
        store.append(&key, &value).unwrap();
    }

    #[test]
    fn test_netflow_filter_range_end_key() {
        let filter = NetflowFilter {
            time: None,
            sensor: "src1".to_string(),
            orig_addr: None,
            resp_addr: None,
            orig_port: None,
            resp_port: None,
            contents: None,
        };
        assert_eq!(filter.get_range_end_key(), (None, None));

        let start = DateTime::from("2024-03-04T05:06:07Z".parse::<jiff::Timestamp>().unwrap());
        let end = DateTime::from("2024-03-04T05:06:08Z".parse::<jiff::Timestamp>().unwrap());
        let filter = NetflowFilter {
            time: Some(TimeRange {
                start: Some(start),
                end: Some(end),
            }),
            sensor: "src1".to_string(),
            orig_addr: None,
            resp_addr: None,
            orig_port: None,
            resp_port: None,
            contents: None,
        };
        assert_eq!(filter.get_range_end_key(), (Some(start), Some(end)));
    }

    #[test]
    fn test_netflow_filter_check_matches_and_rejects() {
        let filter = NetflowFilter {
            time: None,
            sensor: "src1".to_string(),
            orig_addr: Some(IpRange {
                start: Some("10.0.0.1".to_string()),
                end: Some("10.0.0.3".to_string()),
            }),
            resp_addr: Some(IpRange {
                start: Some("10.0.0.5".to_string()),
                end: Some("10.0.0.9".to_string()),
            }),
            orig_port: Some(PortRange {
                start: Some(1000),
                end: Some(2000),
            }),
            resp_port: Some(PortRange {
                start: Some(3000),
                end: Some(4000),
            }),
            contents: Some("needle".to_string()),
        };

        let ok = filter
            .check(
                Some(IpAddr::from_str("10.0.0.2").unwrap()),
                Some(IpAddr::from_str("10.0.0.6").unwrap()),
                Some(1500),
                Some(3500),
                None,
                Some("haystack needle".to_string()),
                None,
                None,
                None,
                None,
            )
            .unwrap();
        assert!(ok);

        let reject_contents = filter
            .check(
                Some(IpAddr::from_str("10.0.0.2").unwrap()),
                Some(IpAddr::from_str("10.0.0.6").unwrap()),
                Some(1500),
                Some(3500),
                None,
                Some("haystack".to_string()),
                None,
                None,
                None,
                None,
            )
            .unwrap();
        assert!(!reject_contents);
    }

    #[test]
    fn test_tcp_flags_various_combinations() {
        let cases = [
            (0, "None"),
            (0x04, "RST"),
            (0x03, "FIN-SYN"),
            (0x08, "PSH"),
            (0x7F, "FIN-SYN-RST-PSH-ACK-URG-ECE"),
            (0x80, "CWR"),
        ];

        for (input, expected) in cases {
            assert_eq!(tcp_flags(input), expected);
        }
    }
}
