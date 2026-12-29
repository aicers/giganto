use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
};

use anyhow::Context as _;
use async_graphql::{Context, InputObject, Object, Result, SimpleObject, connection::Connection};
use base64::{Engine, engine::general_purpose::STANDARD as base64_engine};
use giganto_client::ingest::Packet as pk;
#[cfg(feature = "cluster")]
use giganto_proc_macro::ConvertGraphQLEdgesNode;
#[cfg(feature = "cluster")]
use graphql_client::GraphQLQuery;
use tracing::{info, warn};

use super::{
    Direction, FromKeyValue, PcapReaperTracker, RawEventFilter, StringNumberU64, TIMESTAMP_SIZE,
    TimeRange, collect_records, handle_paged_events, write_run_tcpdump,
};
use crate::datetime::DateTime;
#[cfg(feature = "cluster")]
use crate::graphql::client::{
    cluster::impl_from_giganto_time_range_struct_for_graphql_client,
    derives::{Packets, Pcap as Pcaps, packets, pcap as pcaps},
};
use crate::storage::read::{range_part, read_step};
use crate::{
    graphql::{events_in_cluster, paged_events_in_cluster},
    storage::{Database, KeyExtractor, RawEventStore, StorageKey, decode_record},
};

#[derive(Default)]
pub(super) struct PacketQuery;

#[allow(clippy::module_name_repetitions)]
#[derive(InputObject)]
pub struct PacketFilter {
    sensor: String,
    requested_sensor: String,
    request_time: DateTime,
    packet_time: Option<TimeRange>,
}

impl KeyExtractor for PacketFilter {
    fn get_start_key(&self) -> &str {
        &self.sensor
    }

    fn get_mid_key(&self) -> Option<Vec<u8>> {
        let mut prefix = self
            .request_time
            .timestamp_nanos_opt()?
            .to_be_bytes()
            .to_vec();
        prefix.push(0);
        prefix.extend_from_slice(self.requested_sensor.as_bytes());
        Some(prefix)
    }

    fn get_range_end_key(&self) -> (Option<DateTime>, Option<DateTime>) {
        if let Some(time) = &self.packet_time {
            (time.start, time.end)
        } else {
            (None, None)
        }
    }
}

impl RawEventFilter for PacketFilter {
    fn check(
        &self,
        _orig_addr: Option<IpAddr>,
        _resp_addr: Option<IpAddr>,
        _orig_port: Option<u16>,
        _resp_port: Option<u16>,
        _log_level: Option<String>,
        _log_contents: Option<String>,
        _text: Option<String>,
        _sensor: Option<String>,
        _agent_id: Option<String>,
        _service_name: Option<String>,
    ) -> Result<bool> {
        Ok(true)
    }
}

#[derive(SimpleObject)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    packets::PacketsPacketsEdgesNode
]))]
#[allow(clippy::struct_field_names)]
struct Packet {
    request_time: DateTime,
    packet_time: DateTime,
    packet: String,
}

#[derive(SimpleObject)]
struct PacketCount {
    sensor: String,
    count: StringNumberU64,
    size: StringNumberU64,
}

#[derive(SimpleObject, Debug, Default)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    pcaps::PcapPcap
]))]
struct Pcap {
    request_time: DateTime,
    parsed_pcap: String,
}

impl Pcap {
    #[allow(dead_code)]
    fn new() -> Self {
        Self::default()
    }
}

impl FromKeyValue<pk> for Packet {
    fn from_key_value(key: &[u8], pk: pk) -> Result<Self> {
        Ok(Packet {
            request_time: {
                let sensor_end = key
                    .iter()
                    .position(|&byte| byte == 0)
                    .ok_or_else(|| async_graphql::Error::new("packet key has no storing sensor"))?;
                let timestamp_start = sensor_end + 1;
                let timestamp = key
                    .get(timestamp_start..timestamp_start + TIMESTAMP_SIZE)
                    .ok_or_else(|| async_graphql::Error::new("packet key has no request time"))?;
                DateTime::from_timestamp_nanos(i64::from_be_bytes(timestamp.try_into()?))
            },
            packet_time: DateTime::from_timestamp_nanos(pk.packet_timestamp),
            packet: base64_engine.encode(&pk.packet),
        })
    }
}

async fn handle_packets(
    ctx: &Context<'_>,
    filter: PacketFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
) -> Result<Connection<String, Packet>> {
    super::validate_key_time_bounds((Some(filter.request_time), None))?;
    let db = ctx.data::<Database>()?;
    let store = db.packet_store()?;

    handle_paged_events(store, filter, after, before, first, last).await
}

async fn handle_pcap(ctx: &Context<'_>, filter: &PacketFilter) -> Result<Pcap> {
    super::validate_key_time_bounds((Some(filter.request_time), None))?;
    let db = ctx.data::<Database>()?;
    let store = db.packet_store()?;

    let prefix = StorageKey::builder()
        .start_key(filter.get_start_key())
        .mid_key(filter.get_mid_key())
        .build()
        .key();
    let (start, end) = filter.get_range_end_key();
    let iter = crate::storage::read::read_step(|| {
        store.timestamp_range_read_iter(&prefix, start, end, None, Direction::Forward, false)
    })
    .await;
    let (records, _) = collect_records(iter, 10, filter, prefix.len() + TIMESTAMP_SIZE).await;

    let packet_vector: Vec<_> = records.into_iter().map(|(_, packet)| packet).collect();

    // The web-owned reaper tracker: if the web graceful-shutdown timeout drops
    // this request future mid-`tcpdump`, the child's kill-and-reap runs on this
    // tracker, which the generation drains as part of web shutdown.
    let reaper_tracker = ctx.data::<PcapReaperTracker>()?.0.clone();
    let pcap = write_run_tcpdump(&packet_vector, reaper_tracker).await?;

    Ok(Pcap {
        request_time: filter.request_time,
        parsed_pcap: pcap,
    })
}

async fn count_local(
    store: &RawEventStore<'_, pk>,
    sensor: &str,
    requested_sensor: &str,
    request_time: DateTime,
) -> anyhow::Result<PacketCount> {
    let filter = PacketFilter {
        sensor: sensor.to_owned(),
        requested_sensor: requested_sensor.to_owned(),
        request_time,
        packet_time: None,
    };
    let prefix = StorageKey::builder()
        .start_key(sensor)
        .mid_key(filter.get_mid_key())
        .build()
        .key();
    let mut count = 0_u64;
    let mut size = 0_u64;
    let mut undecodable = 0_u64;
    let mut records = read_step(|| {
        store
            .timestamp_range_read_iter(&prefix, None, None, None, Direction::Forward, false)
            .peekable()
    })
    .await;
    loop {
        let done = read_step(|| {
            let part = range_part(&mut records, usize::MAX);
            let done = part.is_empty();
            for record in part {
                let (key, value) = record.with_context(|| {
                    format!("reading packet counts for storing sensor {sensor}, requested sensor {requested_sensor}, request time {request_time}")
                })?;
                if key.len() < prefix.len() + TIMESTAMP_SIZE {
                    continue;
                }
                let Ok(packet) = decode_record::<pk>(&value) else {
                    undecodable += 1;
                    continue;
                };
                count = count
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("packet count overflow"))?;
                size = size
                    .checked_add(u64::try_from(packet.packet.len())?)
                    .ok_or_else(|| anyhow::anyhow!("packet size overflow"))?;
            }
            Ok::<_, anyhow::Error>(done)
        })
        .await?;
        if done {
            break;
        }
    }
    if undecodable > 0 {
        warn!(%sensor, %requested_sensor, %request_time, skipped = undecodable, "Failed to decode packets while counting");
    }
    Ok(PacketCount {
        sensor: sensor.to_owned(),
        count: StringNumberU64(count),
        size: StringNumberU64(size),
    })
}

#[cfg(feature = "cluster")]
async fn count_peer(
    ctx: &Context<'_>,
    peer: std::net::SocketAddr,
    sensors: Vec<String>,
    requested_sensor: &str,
    request_time: DateTime,
) -> Result<Vec<PacketCount>> {
    use crate::graphql::client::derives::{PacketCounts, packet_counts};

    let mut expected: HashSet<_> = sensors.iter().cloned().collect();
    let response = crate::graphql::client::cluster::request_peer(
        ctx,
        peer,
        PacketCounts::build_query(packet_counts::Variables {
            requested_sensor: requested_sensor.to_owned(),
            request_time,
            sensors,
            local_only: Some(true),
        }),
        |data: Option<packet_counts::ResponseData>| data,
    )
    .await?
    .ok_or_else(|| async_graphql::Error::new("missing packet counts from peer"))?;
    let mut result = Vec::new();
    for item in response.packet_counts {
        if !expected.remove(&item.sensor) {
            return Err(async_graphql::Error::new(
                "unexpected sensor counts from peer",
            ));
        }
        result.push(PacketCount {
            sensor: item.sensor,
            count: item.count,
            size: item.size,
        });
    }
    if !expected.is_empty() {
        return Err(async_graphql::Error::new("missing sensor count from peer"));
    }
    Ok(result)
}

#[Object]
impl PacketQuery {
    async fn packet_counts(
        &self,
        ctx: &Context<'_>,
        requested_sensor: String,
        request_time: DateTime,
        sensors: Vec<String>,
        // Keep localOnly in the standalone schema, where every read is local.
        #[cfg_attr(not(feature = "cluster"), allow(unused_variables))] local_only: Option<bool>,
    ) -> Result<Vec<PacketCount>> {
        super::validate_key_time_bounds((Some(request_time), None))?;
        let mut seen = HashSet::new();
        let sensors: Vec<_> = sensors
            .into_iter()
            .filter(|s| seen.insert(s.clone()))
            .collect();
        let mut counts = HashMap::new();
        #[cfg(feature = "cluster")]
        let mut peers = HashMap::<_, Vec<String>>::new();
        let mut local_sensors = Vec::new();
        for sensor in &sensors {
            #[cfg(feature = "cluster")]
            if !local_only.unwrap_or(false)
                && !crate::graphql::client::cluster::is_current_giganto_in_charge(ctx, sensor).await
            {
                if let Some(peer) =
                    crate::graphql::client::cluster::peer_in_charge_graphql_addr(ctx, sensor).await
                {
                    peers.entry(peer).or_default().push(sensor.clone());
                } else {
                    counts.insert(
                        sensor.clone(),
                        PacketCount {
                            sensor: sensor.clone(),
                            count: StringNumberU64(0),
                            size: StringNumberU64(0),
                        },
                    );
                }
                continue;
            }
            local_sensors.push(sensor.clone());
        }
        if !local_sensors.is_empty() {
            let db = ctx.data::<Database>()?;
            let store = db
                .packet_store()
                .context("opening packet store for counts")
                .map_err(|error| format!("{error:#}"))?;
            for sensor in local_sensors {
                let item = count_local(&store, &sensor, &requested_sensor, request_time)
                    .await
                    .map_err(|error| format!("{error:#}"))?;
                counts.insert(item.sensor.clone(), item);
            }
        }
        #[cfg(feature = "cluster")]
        {
            let responses =
                futures_util::future::try_join_all(peers.into_iter().map(|(peer, sensors)| {
                    count_peer(ctx, peer, sensors, &requested_sensor, request_time)
                }))
                .await?;
            for response in responses {
                for item in response {
                    counts.insert(item.sensor.clone(), item);
                }
            }
        }
        sensors
            .into_iter()
            .map(|sensor| {
                counts
                    .remove(&sensor)
                    .ok_or_else(|| async_graphql::Error::new("missing sensor count"))
            })
            .collect()
    }

    // GraphQL exposes pagination and localOnly as separate query arguments.
    #[allow(clippy::too_many_arguments)]
    async fn packets(
        &self,
        ctx: &Context<'_>,
        filter: PacketFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        local_only: Option<bool>,
    ) -> Result<Connection<String, Packet>> {
        if local_only.unwrap_or(false) {
            return handle_packets(ctx, filter, after, before, first, last).await;
        }
        let handler = handle_packets;

        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            Packets,
            packets::Variables,
            packets::ResponseData,
            packets,
            with_extra_query_args (local_only := Some(true))
        )
    }

    async fn pcap(
        &self,
        ctx: &Context<'_>,
        filter: PacketFilter,
        local_only: Option<bool>,
    ) -> Result<Pcap> {
        super::validate_key_time_bounds(filter.get_range_end_key())?;
        info!(
            "PCAP extraction request received. Sensor: {}, Time range: {:?}",
            filter.sensor, filter.packet_time
        );
        if local_only.unwrap_or(false) {
            return handle_pcap(ctx, &filter).await;
        }
        let handler = handle_pcap;
        let request_time = filter.request_time;

        let mut result = events_in_cluster!(
            async_handler
            ctx,
            filter,
            filter.sensor,
            handler,
            Pcaps,
            pcaps::Variables,
            pcaps::ResponseData,
            pcap,
            Pcap,
            with_extra_query_args (local_only := Some(true))
        )?;
        result.request_time = request_time;
        Ok(result)
    }
}

#[cfg(feature = "cluster")]
macro_rules! impl_from_giganto_packet_filter_for_graphql_client {
    ($($autogen_mod:ident),*) => {
        $(
            impl From<PacketFilter> for $autogen_mod::PacketFilter {
                fn from(filter: PacketFilter) -> Self {
                    Self {
                        sensor: filter.sensor,
                        requested_sensor: filter.requested_sensor,
                        request_time: filter.request_time,
                        packet_time: filter.packet_time.map(Into::into),
                    }
                }
            }
        )*
    };
}

#[cfg(feature = "cluster")]
impl_from_giganto_time_range_struct_for_graphql_client!(packets, pcaps);
#[cfg(feature = "cluster")]
impl_from_giganto_packet_filter_for_graphql_client!(packets, pcaps);

#[cfg(test)]
mod tests {
    use std::mem;
    #[cfg(feature = "cluster")]
    use std::net::SocketAddr;

    use giganto_client::ingest::Packet as pk;
    use jiff::{fmt::strtime, tz::TimeZone};

    use super::PacketFilter;
    use crate::{
        datetime::DateTime,
        graphql::{TimeRange, tests::TestSchema},
        storage::{KeyExtractor, RawEventStore},
    };

    const PACKET_TS_2023_01_20_00_00_00: i64 = 1_674_172_800_000_000_000;
    const PACKET_TS_2023_01_20_00_00_01: i64 = 1_674_172_801_000_000_000;
    const PACKET_TS_2023_01_20_00_00_02: i64 = 1_674_172_802_000_000_000;
    const PACKET_TS_2023_01_20_00_00_00_123456789: i64 = 1_674_172_800_123_456_789;
    const PACKET_TS_2023_01_20_00_00_01_234567890: i64 = 1_674_172_801_234_567_890;
    const PACKET_TS_2023_01_20_00_00_02_345678901: i64 = 1_674_172_802_345_678_901;
    const PACKET_TS_2024_03_04_05_06_07: i64 = 1_709_528_767_000_000_000;
    const PACKET_TS_2024_03_04_05_06_08: i64 = 1_709_528_768_000_000_000;
    const PACKET_TS_2024_03_04_05_06_09: i64 = 1_709_528_769_000_000_000;

    #[tokio::test]
    async fn packets_empty() {
        let schema = TestSchema::new();
        let query = r#"
        {
            packets(
                filter: {
                    sensor: "a"
                    requestedSensor: "requested"
                    requestTime: "1992-06-05T00:00:00Z"
                    packetTime: { start: "1992-06-05T00:00:00Z", end: "2023-09-22T00:00:00Z" }
                }
                first: 1
            ) {
                edges {
                    node {
                        packet
                    }
                }
            }
        }"#;
        let res = schema.execute(query).await;
        assert_eq!(res.data.to_string(), "{packets: {edges: []}}");
    }

    #[tokio::test]
    async fn empty_pcap_retains_the_request_time() {
        let schema = TestSchema::new();
        let result = schema.execute(r#"{pcap(filter:{sensor:"unknown", requestedSensor:"long-requested-sensor", requestTime:"2023-01-20T00:00:00Z"}) {requestTime parsedPcap}}"#).await;
        assert!(result.errors.is_empty(), "{:?}", result.errors);
        assert_eq!(
            result.data.into_json().unwrap()["pcap"]["requestTime"],
            "2023-01-20T00:00:00Z"
        );
    }

    #[tokio::test]
    async fn packets_with_data() {
        let schema = TestSchema::new();
        let store = schema.db.packet_store().unwrap();

        let ts1 = PACKET_TS_2023_01_20_00_00_00;
        let ts2 = PACKET_TS_2023_01_20_00_00_01;
        let ts3 = PACKET_TS_2023_01_20_00_00_02;

        insert_packet(&store, "src 1", ts1, ts1);
        insert_packet(&store, "src 1", ts1, ts2);

        insert_packet(&store, "ingest src 1", ts1, ts1);
        insert_packet(&store, "ingest src 1", ts1, ts3);

        insert_packet(&store, "src 1", ts2, ts1);
        insert_packet(&store, "src 1", ts2, ts3);

        let query = r#"
        {
            packets(
                filter: {
                    sensor: "src 1"
                    requestedSensor: "requested"
                    requestTime: "2023-01-20T00:00:00Z"
                }
                first: 10
            ) {
                edges {
                    node {
                        packet
                        packetTime
                        requestTime
                    }
                }
            }
        }"#;
        let res = schema.execute(query).await;
        assert_eq!(
            res.data.to_string(),
            "{packets: {edges: [{node: {packet: \"AAECAw==\", packetTime: \"2023-01-20T00:00:00Z\", requestTime: \"2023-01-20T00:00:00Z\"}}, {node: {packet: \"AAECAw==\", packetTime: \"2023-01-20T00:00:01Z\", requestTime: \"2023-01-20T00:00:00Z\"}}]}}"
        );

        let query = r#"
        {
            packets(
                filter: {
                    sensor: "ingest src 1"
                    requestedSensor: "requested"
                    requestTime: "2023-01-20T00:00:00Z"
                }
                first: 10
            ) {
                edges {
                    node {
                        packetTime
                    }
                }
            }
        }"#;
        let res = schema.execute(query).await;
        assert_eq!(
            res.data.to_string(),
            "{packets: {edges: [{node: {packetTime: \"2023-01-20T00:00:00Z\"}}, {node: {packetTime: \"2023-01-20T00:00:02Z\"}}]}}"
        );

        let query = r#"
        {
            packets(
                filter: {
                    sensor: "src 1"
                    requestedSensor: "requested"
                    requestTime: "2023-01-20T00:00:01Z"
                }
                first: 10
            ) {
                edges {
                    node {
                        packetTime
                    }
                }
            }
        }"#;
        let res = schema.execute(query).await;
        assert_eq!(
            res.data.to_string(),
            "{packets: {edges: [{node: {packetTime: \"2023-01-20T00:00:00Z\"}}, {node: {packetTime: \"2023-01-20T00:00:02Z\"}}]}}"
        );
    }

    #[tokio::test]
    async fn packets_apply_packet_time_range() {
        let schema = TestSchema::new();
        let store = schema.db.packet_store().unwrap();

        let request_ts = PACKET_TS_2023_01_20_00_00_00;
        let packet_ts1 = PACKET_TS_2023_01_20_00_00_00;
        let packet_ts2 = PACKET_TS_2023_01_20_00_00_01;
        let packet_ts3 = PACKET_TS_2023_01_20_00_00_02;

        insert_packet(&store, "src 1", request_ts, packet_ts1);
        insert_packet(&store, "src 1", request_ts, packet_ts2);
        insert_packet(&store, "src 1", request_ts, packet_ts3);

        let query = r#"
        {
            packets(
                filter: {
                    sensor: "src 1"
                    requestedSensor: "requested"
                    requestTime: "2023-01-20T00:00:00Z"
                    packetTime: { start: "2023-01-20T00:00:00Z", end: "2023-01-20T00:00:02Z" }
                }
                first: 10
            ) {
                edges {
                    node {
                        packetTime
                    }
                }
            }
        }"#;
        let res = schema.execute(query).await;
        assert_eq!(
            res.data.to_string(),
            "{packets: {edges: [{node: {packetTime: \"2023-01-20T00:00:00Z\"}}, {node: {packetTime: \"2023-01-20T00:00:01Z\"}}]}}"
        );
    }

    #[tokio::test]
    #[cfg(feature = "cluster")]
    async fn packets_with_data_giganto_cluster() {
        let query = r#"
        {
            packets(
                filter: {
                    sensor: "ingest src 2"
                    requestedSensor: "requested"
                    requestTime: "2023-01-20T00:00:00Z"
                }
                first: 1
            ) {
                pageInfo {
                    hasPreviousPage
                    hasNextPage
                    startCursor
                    endCursor
                }
                edges {
                    cursor
                    node {
                        packet
                        packetTime
                        requestTime
                    }
                }
            }
        }"#;

        let mut peer_server = mockito::Server::new_async().await;
        let peer_response_mock_data = r#"
        {
            "data": {
                "packets": {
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
                                "requestTime": "2023-01-20T00:00:00+00:00",
                                "packetTime": "2023-01-20T00:00:00+00:00",
                                "packet": "AAECAw=="
                            }
                        }
                    ]
                }
            }
        }
        "#;

        let mock = peer_server
            .mock("POST", "/graphql")
            .match_body(mockito::Matcher::PartialJson(serde_json::json!({
                "variables": {
                    "filter": {
                        "sensor": "ingest src 2",
                        "requestedSensor": "requested",
                        "requestTime": "2023-01-20T00:00:00Z"
                    },
                    "localOnly": true
                }
            })))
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
        let packets = data["packets"].as_object().unwrap();
        let page_info = packets["pageInfo"].as_object().unwrap();
        assert_eq!(page_info["hasPreviousPage"].as_bool(), Some(false));
        assert_eq!(page_info["hasNextPage"].as_bool(), Some(false));

        let edges = packets["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 1);

        let cursor = edges[0]["cursor"].as_str().unwrap();
        assert_eq!(page_info["startCursor"].as_str(), Some(cursor));
        assert_eq!(page_info["endCursor"].as_str(), Some(cursor));

        let node = packets["edges"][0]["node"].as_object().unwrap();
        assert_eq!(node["packet"].as_str(), Some("AAECAw=="));
        assert_eq!(node["packetTime"].as_str(), Some("2023-01-20T00:00:00Z"));
        assert_eq!(node["requestTime"].as_str(), Some("2023-01-20T00:00:00Z"));
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn pcap_with_data() {
        let schema = TestSchema::new();
        let store = schema.db.packet_store().unwrap();

        let pattern = r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+";
        let re = regex::Regex::new(pattern).unwrap();

        let ts1 = PACKET_TS_2023_01_20_00_00_00_123456789;
        let ts2 = PACKET_TS_2023_01_20_00_00_01_234567890;
        let ts3 = PACKET_TS_2023_01_20_00_00_02_345678901;

        insert_packet(&store, "src 1", ts1, ts1);
        insert_packet(&store, "src 1", ts1, ts2);

        insert_packet(&store, "ingest src 1", ts1, ts1);
        insert_packet(&store, "ingest src 1", ts1, ts3);

        insert_packet(&store, "src 1", ts2, ts1);
        insert_packet(&store, "src 1", ts2, ts3);

        let query = r#"
        {
            pcap(
                filter: {
                    sensor: "src 1"
                    requestedSensor: "requested"
                    requestTime: "2023-01-20T00:00:00.123456789Z"
                }
            ) {
                parsedPcap
            }
        }"#;
        let res = schema.execute(query).await;

        // get response timestamps
        let res_json = res.data.into_json().unwrap();
        let parsed_pcap = res_json["pcap"]["parsedPcap"].as_str().unwrap();

        let timestamps: Vec<&str> = re.find_iter(parsed_pcap).map(|m| m.as_str()).collect();

        // Change to the UTC timezone by applying an offset
        let ts1 = convert_to_utc_timezone(timestamps[0]);
        let ts2 = convert_to_utc_timezone(timestamps[1]);

        assert_eq!(ts1, "2023-01-20 00:00:00.123456 UTC");
        assert_eq!(ts2, "2023-01-20 00:00:01.234567 UTC");

        let query = r#"
        {
            pcap(
                filter: {
                    sensor: "ingest src 1"
                    requestedSensor: "requested"
                    requestTime: "2023-01-20T00:00:00.123456789Z"
                }
            ) {
                parsedPcap
            }
        }"#;
        let res = schema.execute(query).await;

        // get response timestamps
        let res_json = res.data.into_json().unwrap();
        let parsed_pcap = res_json["pcap"]["parsedPcap"].as_str().unwrap();
        let timestamps: Vec<&str> = re.find_iter(parsed_pcap).map(|m| m.as_str()).collect();

        // Change to the UTC timezone by applying an offset
        let ts1 = convert_to_utc_timezone(timestamps[0]);
        let ts2 = convert_to_utc_timezone(timestamps[1]);

        assert_eq!(ts1, "2023-01-20 00:00:00.123456 UTC");
        assert_eq!(ts2, "2023-01-20 00:00:02.345678 UTC");

        let query = r#"
        {
            pcap(
                filter: {
                    sensor: "src 1"
                    requestedSensor: "requested"
                    requestTime: "2023-01-20T00:00:01.234567890Z"
                }
            ) {
                parsedPcap
            }
        }"#;
        let res = schema.execute(query).await;

        // get response timestamps
        let res_json = res.data.into_json().unwrap();
        let parsed_pcap = res_json["pcap"]["parsedPcap"].as_str().unwrap();
        let timestamps: Vec<&str> = re.find_iter(parsed_pcap).map(|m| m.as_str()).collect();

        // Change to the UTC timezone by applying an offset
        let ts1 = convert_to_utc_timezone(timestamps[0]);
        let ts2 = convert_to_utc_timezone(timestamps[1]);

        assert_eq!(ts1, "2023-01-20 00:00:00.123456 UTC");
        assert_eq!(ts2, "2023-01-20 00:00:02.345678 UTC");
    }

    #[tokio::test]
    #[cfg(feature = "cluster")]
    async fn pcap_with_data_giganto_cluster() {
        let query = r#"
        {
            pcap(
                filter: {
                    sensor: "ingest src 2"
                    requestedSensor: "requested"
                    requestTime: "2023-01-20T00:00:00.123456789Z"
                    packetTime: { start: "2023-01-20T00:00:00Z", end: "2023-01-20T00:00:02Z" }
                }
            ) {
                requestTime
                parsedPcap
            }
        }"#;

        let mut peer_server = mockito::Server::new_async().await;
        let peer_response_mock_data = r#"
        {
            "data": {
                "pcap": {
                    "requestTime": "2023-01-20T00:00:00.123456789+00:00",
                    "parsedPcap": "pcap-data"
                }
            }
        }
        "#;

        let mock = peer_server
            .mock("POST", "/graphql")
            .match_body(mockito::Matcher::PartialJson(serde_json::json!({
                "variables": {
                    "filter": {
                        "sensor": "ingest src 2",
                        "requestedSensor": "requested",
                        "requestTime": "2023-01-20T00:00:00.123456789Z",
                        "packetTime": {
                            "start": "2023-01-20T00:00:00Z",
                            "end": "2023-01-20T00:00:02Z"
                        }
                    },
                    "localOnly": true
                }
            })))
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
            "{pcap: {requestTime: \"2023-01-20T00:00:00.123456789Z\", parsedPcap: \"pcap-data\"}}"
        );
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn packets_timestamp_format_stability() {
        let schema = TestSchema::new();
        let store = schema.db.packet_store().unwrap();

        let request_dt = PACKET_TS_2024_03_04_05_06_07;
        let packet_dt = PACKET_TS_2024_03_04_05_06_08;

        insert_packet(&store, "src1", request_dt, packet_dt);

        let query = r#"
        {
            packets(
                filter: {
                    sensor: "src1"
                    requestedSensor: "requested"
                    requestTime: "2024-03-04T05:06:07Z"
                }
                first: 1
            ) {
                edges {
                    node {
                        packetTime
                        requestTime
                    }
                }
            }
        }"#;

        let res = schema.execute(query).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        let res_json = res.data.into_json().unwrap();
        let node = res_json["packets"]["edges"][0]["node"].as_object().unwrap();
        assert_eq!(
            node["requestTime"].as_str().unwrap(),
            "2024-03-04T05:06:07Z"
        );
        assert_eq!(node["packetTime"].as_str().unwrap(), "2024-03-04T05:06:08Z");
    }

    #[tokio::test]
    async fn pcap_timestamp_format_stability() {
        let schema = TestSchema::new();
        let store = schema.db.packet_store().unwrap();

        let request_ts = PACKET_TS_2024_03_04_05_06_07;
        let packet_ts = PACKET_TS_2024_03_04_05_06_09;
        insert_packet(&store, "src1", request_ts, packet_ts);

        let query = r#"
        {
            pcap(
                filter: {
                    sensor: "src1"
                    requestedSensor: "requested"
                    requestTime: "2024-03-04T05:06:07Z"
                }
            ) {
                requestTime
            }
        }"#;
        let res = schema.execute(query).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let node = data["pcap"].as_object().unwrap();
        assert_eq!(
            node["requestTime"].as_str().unwrap(),
            "2024-03-04T05:06:07Z"
        );
    }

    fn insert_packet(
        store: &RawEventStore<pk>,
        sensor: &str,
        req_timestamp: i64,
        pk_timestamp: i64,
    ) {
        let mut key = Vec::with_capacity(
            sensor.len() + 1 + mem::size_of::<i64>() + 1 + mem::size_of::<i64>(),
        );
        key.extend_from_slice(sensor.as_bytes());
        key.push(0);
        key.extend(req_timestamp.to_be_bytes());
        key.push(0);
        key.extend_from_slice(b"requested\0");
        key.extend(pk_timestamp.to_be_bytes());

        let packet_body = pk {
            packet_timestamp: pk_timestamp,
            packet: vec![0, 1, 2, 3],
            requested_sensor: "requested".to_string(),
        };
        let ser_packet_body = bincode::serialize(&packet_body).unwrap();

        store.append(&key, &ser_packet_body).unwrap();
    }

    fn convert_to_utc_timezone(timestamp: &str) -> String {
        let local_datetime = strtime::parse("%Y-%m-%d %H:%M:%S%.f", timestamp)
            .expect("pcap timestamp should parse as local civil datetime")
            .to_datetime()
            .expect("pcap timestamp should contain a full civil datetime");
        let utc_time = local_datetime
            .to_zoned_datetime(TimeZone::system())
            .expect("local civil datetime should resolve in system timezone")
            .in_tz("UTC")
            .expect("pcap timestamp should convert to UTC");
        utc_time.strftime("%Y-%m-%d %H:%M:%S%.6f %Z").to_string()
    }

    // Keep partitioning, range selection and paging assertions on the same collision fixture.
    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn collisions_partition_counts_and_bidirectional_paging() {
        let schema = TestSchema::new();
        let store = schema.db.packet_store().unwrap();
        let ts = PACKET_TS_2023_01_20_00_00_00;
        let re = regex::Regex::new(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+").unwrap();
        for sensor in ["s", "sensor-long"] {
            for requested in ["r", "requested-long"] {
                for bytes in [vec![1], vec![2, 3]] {
                    let key = crate::storage::StorageKey::builder()
                        .start_key(sensor)
                        .mid_key(Some(
                            [ts.to_be_bytes().as_slice(), b"\0", requested.as_bytes()].concat(),
                        ))
                        .end_key(ts)
                        .build()
                        .key();
                    let value = bincode::serialize(&pk {
                        packet_timestamp: ts,
                        packet: bytes,
                        requested_sensor: requested.to_string(),
                    })
                    .unwrap();
                    store.append_unique(&key, &value).await.unwrap();
                    store.append_unique(&key, &value).await.unwrap();
                }
            }
        }
        for sensor in ["s", "sensor-long"] {
            for requested in ["r", "requested-long"] {
                let query = format!(
                    r#"{{ packetCounts(requestedSensor: "{requested}", requestTime: "2023-01-20T00:00:00Z", sensors: ["{sensor}", "missing", "{sensor}"], localOnly: true) {{ sensor count size }} }}"#
                );
                let res = schema.execute(&query).await;
                assert!(res.errors.is_empty(), "{:?}", res.errors);
                let data = res.data.into_json().unwrap();
                assert_eq!(
                    data["packetCounts"],
                    serde_json::json!([
                        {"sensor":sensor,"count":"2","size":"3"},
                        {"sensor":"missing","count":"0","size":"0"}
                    ])
                );
                let range_query = format!(
                    r#"{{ packets(filter: {{sensor: "{sensor}", requestedSensor: "{requested}", requestTime: "2023-01-20T00:00:00Z", packetTime: {{start:"2023-01-20T00:00:00.000000001Z", end:"2023-01-20T00:00:00.000000002Z"}}}}, localOnly:true) {{ edges {{node {{packet packetTime}}}} }} }}"#
                );
                let res = schema.execute(&range_query).await;
                assert!(res.errors.is_empty(), "{:?}", res.errors);
                assert_eq!(
                    res.data.into_json().unwrap()["packets"]["edges"],
                    serde_json::json!([{"node":{"packet":"AgM=", "packetTime":"2023-01-20T00:00:00Z"}}])
                );
                let pcap_query = format!(
                    r#"{{pcap(filter: {{sensor: "{sensor}", requestedSensor:"{requested}", requestTime:"2023-01-20T00:00:00Z"}}, localOnly:true) {{requestTime parsedPcap}}}}"#
                );
                let res = schema.execute(&pcap_query).await;
                assert!(res.errors.is_empty(), "{:?}", res.errors);
                let data = res.data.into_json().unwrap();
                assert_eq!(data["pcap"]["requestTime"], "2023-01-20T00:00:00Z");
                assert_eq!(
                    re.find_iter(data["pcap"]["parsedPcap"].as_str().unwrap())
                        .count(),
                    2
                );
                let range_query = format!(
                    r#"{{pcap(filter: {{sensor: "{sensor}", requestedSensor:"{requested}", requestTime:"2023-01-20T00:00:00Z", packetTime: {{start:"2023-01-20T00:00:00.000000001Z", end:"2023-01-20T00:00:00.000000002Z"}}}}, localOnly:true) {{requestTime parsedPcap}}}}"#
                );
                let res = schema.execute(&range_query).await;
                assert!(res.errors.is_empty(), "{:?}", res.errors);
                let data = res.data.into_json().unwrap();
                let timestamps: Vec<_> = re
                    .find_iter(data["pcap"]["parsedPcap"].as_str().unwrap())
                    .collect();
                assert_eq!(timestamps.len(), 1);
                assert_eq!(
                    convert_to_utc_timezone(timestamps[0].as_str()),
                    "2023-01-20 00:00:00.000000 UTC"
                );
                for backwards in [false, true] {
                    let mut cursor = None;
                    let mut packets = Vec::new();
                    loop {
                        let paging = if backwards { "last: 1" } else { "first: 1" };
                        let bound = cursor.as_ref().map_or(String::new(), |c| {
                            format!("{}: \"{c}\"", if backwards { "before" } else { "after" })
                        });
                        let query = format!(
                            r#"{{ packets(filter: {{sensor: "{sensor}", requestedSensor: "{requested}", requestTime: "2023-01-20T00:00:00Z"}}, localOnly: true, {paging}, {bound}) {{ edges {{ cursor node {{ packet packetTime requestTime }} }} }} }}"#
                        );
                        let res = schema.execute(&query).await;
                        assert!(res.errors.is_empty(), "{:?}", res.errors);
                        let data = res.data.into_json().unwrap();
                        let edges = data["packets"]["edges"].as_array().unwrap();
                        if edges.is_empty() {
                            break;
                        }
                        assert!(packets.len() < 2);
                        let edge = &edges[0];
                        assert_eq!(edge["node"]["packetTime"], "2023-01-20T00:00:00Z");
                        assert_eq!(edge["node"]["requestTime"], "2023-01-20T00:00:00Z");
                        packets.push(edge["node"]["packet"].as_str().unwrap().to_string());
                        cursor = Some(edge["cursor"].as_str().unwrap().to_string());
                    }
                    if backwards {
                        packets.reverse();
                    }
                    assert_eq!(packets, ["AQ==", "AgM="]);
                }
            }
        }
        let res = schema.execute(r#"{ packetCounts(requestedSensor:"r", requestTime:"2023-01-20T00:00:00Z", sensors:[]) {count} }"#).await;
        assert_eq!(res.data.to_string(), "{packetCounts: []}");
    }

    // Exercise routing, local reads and peer failures against the same moved-sensor fixture.
    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    #[cfg(feature = "cluster")]
    async fn counts_route_to_peer_and_local_only_reads_moved_sensor() {
        let mut peer = mockito::Server::new_async().await;
        let port = peer.host_with_port().parse::<SocketAddr>().unwrap().port();
        let schema = TestSchema::new_with_graphql_peer(port);
        let store = schema.db.packet_store().unwrap();
        insert_packet(
            &store,
            "ingest src 1",
            PACKET_TS_2023_01_20_00_00_00,
            PACKET_TS_2023_01_20_00_00_00,
        );
        insert_packet(
            &store,
            "ingest src 2",
            PACKET_TS_2023_01_20_00_00_00,
            PACKET_TS_2023_01_20_00_00_00,
        );
        let mock = peer
            .mock("POST", "/graphql")
            .match_body(mockito::Matcher::PartialJson(
                serde_json::json!({"variables": {
                    "requestedSensor":"requested", "requestTime":"2023-01-20T00:00:00Z",
                    "sensors":["ingest src 2"], "localOnly":true
                }}),
            ))
            .with_body(
                r#"{"data":{"packetCounts":[{"sensor":"ingest src 2","count":"7","size":"20"}]}}"#,
            )
            .expect(1)
            .create_async()
            .await;
        let query = r#"{ packetCounts(requestedSensor:"requested", requestTime:"2023-01-20T00:00:00Z", sensors:["ingest src 1", "ingest src 2"]) {sensor count size} }"#;
        let res = schema.execute(query).await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        assert_eq!(
            res.data.into_json().unwrap()["packetCounts"],
            serde_json::json!([
                {"sensor":"ingest src 1", "count":"1", "size":"4"},
                {"sensor":"ingest src 2", "count":"7", "size":"20"}
            ])
        );
        mock.assert_async().await;
        let local = query.replace("sensors:", "localOnly:true, sensors:");
        let res = schema.execute(&local).await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        assert_eq!(
            res.data.into_json().unwrap()["packetCounts"],
            serde_json::json!([
                {"sensor":"ingest src 1", "count":"1", "size":"4"},
                {"sensor":"ingest src 2", "count":"1", "size":"4"}
            ])
        );
        let res = schema.execute(r#"{packets(localOnly:true, filter:{sensor:"ingest src 2", requestedSensor:"requested", requestTime:"2023-01-20T00:00:00Z"}) {edges {node {packet}}}}"#).await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        assert_eq!(
            res.data.into_json().unwrap()["packets"]["edges"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let res = schema.execute(r#"{pcap(localOnly:true, filter:{sensor:"ingest src 2", requestedSensor:"requested", requestTime:"2023-01-20T00:00:00Z"}) {requestTime parsedPcap}}"#).await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let timestamps = regex::Regex::new(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+").unwrap();
        assert_eq!(
            timestamps
                .find_iter(data["pcap"]["parsedPcap"].as_str().unwrap())
                .count(),
            1
        );
        mock.assert_async().await;
        mock.remove_async().await;
        let failure = peer
            .mock("POST", "/graphql")
            .with_status(500)
            .create_async()
            .await;
        let res = schema.execute(query).await;
        assert_eq!(res.errors.len(), 1);
        assert_eq!(res.data, async_graphql::Value::Null);
        failure.assert_async().await;
        failure.remove_async().await;

        // A successful HTTP response must still supply exactly the requested sensor.
        for body in [
            serde_json::json!({
                "data": {"packetCounts": [
                    {"sensor":"ingest src 2", "count":"1", "size":"4"}
                ]},
                "errors": [{"message":"packet store read failed"}]
            }),
            serde_json::json!({"data": null}),
            serde_json::json!({"data": {"packetCounts": []}}),
            serde_json::json!({"data": {"packetCounts": [
                {"sensor":"wrong", "count":"1", "size":"4"}
            ]}}),
            serde_json::json!({"data": {"packetCounts": [
                {"sensor":"ingest src 2", "count":"1", "size":"4"},
                {"sensor":"ingest src 2", "count":"1", "size":"4"}
            ]}}),
        ] {
            let malformed = peer
                .mock("POST", "/graphql")
                .with_body(body.to_string())
                .expect(1)
                .create_async()
                .await;
            let res = schema.execute(query).await;
            assert_eq!(res.errors.len(), 1, "{body}");
            assert_eq!(res.data, async_graphql::Value::Null);
            malformed.assert_async().await;
            malformed.remove_async().await;
        }
    }

    #[tokio::test]
    #[cfg(feature = "cluster")]
    async fn counts_for_an_unassigned_sensor_require_local_only_to_read_leftover_packets() {
        let schema = TestSchema::new();
        let store = schema.db.packet_store().unwrap();
        insert_packet(
            &store,
            "retired",
            PACKET_TS_2023_01_20_00_00_00,
            PACKET_TS_2023_01_20_00_00_00,
        );
        for argument in ["", ", localOnly:false", ", localOnly:true"] {
            let query = format!(
                r#"{{packetCounts(requestedSensor:"requested", requestTime:"2023-01-20T00:00:00Z", sensors:["retired", "missing", "retired"]{argument}) {{sensor count size}}}}"#
            );
            let res = schema.execute(&query).await;
            assert!(res.errors.is_empty(), "{:?}", res.errors);
            let (count, size) = if argument == ", localOnly:true" {
                ("1", "4")
            } else {
                ("0", "0")
            };
            assert_eq!(
                res.data.into_json().unwrap()["packetCounts"],
                serde_json::json!([
                    {"sensor":"retired", "count":count, "size":size},
                    {"sensor":"missing", "count":"0", "size":"0"}
                ])
            );
        }
    }

    #[tokio::test]
    async fn counts_report_store_read_failures() {
        let schema = TestSchema::new();
        let ts = PACKET_TS_2023_01_20_00_00_00;
        insert_packet(&schema.db.packet_store().unwrap(), "src 1", ts, ts);
        schema.db.corrupt_cf_for_test("packet").unwrap();

        let response = schema.execute(r#"{packetCounts(requestedSensor:"requested", requestTime:"2023-01-20T00:00:00Z", sensors:["src 1", "missing"], localOnly:true) {sensor count size}}"#).await;
        assert_eq!(response.errors.len(), 1, "{response:?}");
        assert!(
            response.errors[0]
                .message
                .contains("reading packet counts for storing sensor src 1"),
            "{response:?}"
        );
        assert!(
            response.errors[0].message.contains("Corruption"),
            "{response:?}"
        );
        assert_eq!(response.data, async_graphql::Value::Null);
    }

    #[tokio::test]
    async fn counts_cross_raw_part_boundaries() {
        use crate::storage::read::RANGE_RECORDS;

        for rows in [RANGE_RECORDS - 1, RANGE_RECORDS, RANGE_RECORDS + 1] {
            let schema = TestSchema::new();
            let store = schema.db.packet_store().unwrap();
            let ts = PACKET_TS_2023_01_20_00_00_00;
            for offset in 0..rows {
                insert_packet(&store, "src 1", ts, ts + i64::try_from(offset).unwrap());
            }
            let filter = super::PacketFilter {
                sensor: "src 1".to_owned(),
                requested_sensor: "requested".to_owned(),
                request_time: DateTime::from_timestamp_nanos(ts),
                packet_time: None,
            };
            let key = crate::storage::StorageKey::builder()
                .start_key("src 1")
                .mid_key(super::KeyExtractor::get_mid_key(&filter))
                .end_key(ts + i64::try_from(rows - 1).unwrap())
                .build()
                .key();
            store.append(&key, b"invalid").unwrap();
            let response = schema.execute(r#"{packetCounts(requestedSensor:"requested",requestTime:"2023-01-20T00:00:00Z",sensors:["src 1"],localOnly:true){count size}}"#).await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            assert_eq!(
                response.data.into_json().unwrap()["packetCounts"],
                serde_json::json!([{"count": (rows - 1).to_string(), "size": ((rows - 1) * 4).to_string()}]),
                "{rows} raw records"
            );
        }
    }

    #[test]
    fn cancelled_counts_stop_after_one_raw_part_and_release_the_database() {
        use std::time::{Duration, Instant};

        use crate::storage::{Database, DbOptions, StorageKey, read::RANGE_RECORDS};

        let server = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let clients = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        clients.block_on(async {
            for large in [false, true] {
                let schema = TestSchema::new();
                {
                    let store = schema.db.packet_store().unwrap();
                    let value = vec![b'x'; if large { 3 * 1024 * 1024 } else { 1 }];
                    let rows = if large { 4 } else { RANGE_RECORDS * 3 };
                    for time in 0..i64::try_from(rows).unwrap() {
                        let key = StorageKey::builder()
                            .start_key("src1")
                            .mid_key(Some([0_i64.to_be_bytes().as_slice(), b"\0requested"].concat()))
                            .end_key(time)
                            .build()
                            .key();
                        store.append(&key, &value).unwrap();
                    }
                }
                let gate = schema.db.gate_reads("src1", 1);
                let query_schema = schema.schema.clone();
                let request = server.spawn(async move {
                    query_schema.execute(r#"{packetCounts(requestedSensor:"requested",requestTime:"1970-01-01T00:00:00Z",sensors:["src1"],localOnly:true){count size}}"#).await
                });
                let started = Instant::now();
                assert!(
                    tokio::time::timeout(Duration::from_secs(1), gate.blocked()).await.is_ok(),
                    "packet counts did not reach the gate after {:?}", started.elapsed()
                );
                request.abort();
                gate.open();
                assert!(request.await.unwrap_err().is_cancelled());
                assert_eq!(gate.calls(), if large { 3 } else { RANGE_RECORDS + 1 });
                drop(gate);
                let directory = schema.into_data_directory();
                assert!(Database::open(directory.path(), &DbOptions::default()).is_ok());
            }
        });
    }

    #[tokio::test]
    async fn counts_match_packets_when_a_stored_packet_cannot_be_decoded() {
        let schema = TestSchema::new();
        let store = schema.db.packet_store().unwrap();
        let ts = PACKET_TS_2023_01_20_00_00_00;
        insert_packet(&store, "src 1", ts, ts);
        let key = crate::storage::StorageKey::builder()
            .start_key("src 1")
            .mid_key(Some([ts.to_be_bytes().as_slice(), b"\0requested"].concat()))
            .end_key(ts + 1)
            .build()
            .key();
        store.append(&key, b"malformed").unwrap();
        let res = schema.execute(r#"{packetCounts(requestedSensor:"requested", requestTime:"2023-01-20T00:00:00Z", sensors:["missing", "src 1"], localOnly:true) {sensor count size}}"#).await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        assert_eq!(
            res.data.into_json().unwrap()["packetCounts"],
            serde_json::json!([
                {"sensor":"missing", "count":"0", "size":"0"},
                {"sensor":"src 1", "count":"1", "size":"4"}
            ])
        );
        let res = schema.execute(r#"{packets(localOnly:true, filter:{sensor:"src 1", requestedSensor:"requested", requestTime:"2023-01-20T00:00:00Z"}) {edges {node {packet}}}}"#).await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        assert_eq!(
            res.data.into_json().unwrap()["packets"]["edges"],
            serde_json::json!([
                {"node":{"packet":"AAECAw=="}}
            ])
        );
    }

    #[tokio::test]
    async fn pcap_limits_output_to_ten_decodable_packets() {
        let schema = TestSchema::new();
        let store = schema.db.packet_store().unwrap();
        let ts = PACKET_TS_2023_01_20_00_00_00;
        for offset in 0..12 {
            insert_packet(&store, "src 1", ts, ts + offset * 1_000_000_000);
        }
        let key = crate::storage::StorageKey::builder()
            .start_key("src 1")
            .mid_key(Some([ts.to_be_bytes().as_slice(), b"\0requested"].concat()))
            .end_key(ts - 1)
            .build()
            .key();
        store.append(&key, b"malformed").unwrap();
        let res = schema.execute(r#"{pcap(localOnly:true, filter:{sensor:"src 1", requestedSensor:"requested", requestTime:"2023-01-20T00:00:00Z"}) {parsedPcap}}"#).await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let timestamps = regex::Regex::new(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+").unwrap();
        let times: Vec<_> = timestamps
            .find_iter(data["pcap"]["parsedPcap"].as_str().unwrap())
            .map(|m| convert_to_utc_timezone(m.as_str()))
            .collect();
        let expected: Vec<_> = (0..10)
            .map(|second| format!("2023-01-20 00:00:{second:02}.000000 UTC"))
            .collect();
        assert_eq!(times, expected);
    }

    #[tokio::test]
    #[cfg(feature = "cluster")]
    async fn counts_batch_sensors_on_one_peer_and_restore_input_order() {
        let mut peer = mockito::Server::new_async().await;
        let schema = TestSchema::new_with_graphql_peer(peer.socket_address().port());
        let mock = peer.mock("POST", "/graphql")
            .match_body(mockito::Matcher::PartialJson(serde_json::json!({"variables": {
                "requestedSensor":"requested", "requestTime":"2023-01-20T00:00:00Z",
                "sensors":["src2", "src 2"], "localOnly":true
            }})))
            .with_body(r#"{"data":{"packetCounts":[{"sensor":"src 2","count":"2","size":"8"},{"sensor":"src2","count":"1","size":"4"}]}}"#)
            .expect(1).create_async().await;
        let res = schema.execute(r#"{packetCounts(requestedSensor:"requested", requestTime:"2023-01-20T00:00:00Z", sensors:["src2", "src1", "src 2", "src2"]) {sensor count size}}"#).await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        assert_eq!(
            res.data.into_json().unwrap()["packetCounts"],
            serde_json::json!([
                {"sensor":"src2", "count":"1", "size":"4"},
                {"sensor":"src1", "count":"0", "size":"0"},
                {"sensor":"src 2", "count":"2", "size":"8"}
            ])
        );
        mock.assert_async().await;
    }

    #[tokio::test]
    #[cfg(feature = "cluster")]
    async fn local_queries_on_two_nodes_return_each_moved_sensors_packet_once() {
        // Both nodes have a peer configured; any accidental forwarding fails.
        let mut peer = mockito::Server::new_async().await;
        let unexpected = peer.mock("POST", "/graphql").expect(0).create_async().await;
        let nodes = [
            TestSchema::new_with_graphql_peer(peer.socket_address().port()),
            TestSchema::new_with_graphql_peer(peer.socket_address().port()),
        ];
        let ts = PACKET_TS_2023_01_20_00_00_00;
        let mut packets = Vec::new();
        let mut pcap_times = Vec::new();
        let timestamps = regex::Regex::new(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+").unwrap();
        for (node, packet_ts) in nodes.iter().zip([ts, ts + 1_000_000_000]) {
            insert_packet(
                &node.db.packet_store().unwrap(),
                "ingest src 2",
                ts,
                packet_ts,
            );
            let res = node.execute(r#"{
                packets(localOnly:true, filter:{sensor:"ingest src 2", requestedSensor:"requested", requestTime:"2023-01-20T00:00:00Z"}) {edges {node {packetTime}}}
                packetCounts(localOnly:true, requestedSensor:"requested", requestTime:"2023-01-20T00:00:00Z", sensors:["ingest src 2"]) {sensor count size}
                pcap(localOnly:true, filter:{sensor:"ingest src 2", requestedSensor:"requested", requestTime:"2023-01-20T00:00:00Z"}) {parsedPcap}
            }"#).await;
            assert!(res.errors.is_empty(), "{:?}", res.errors);
            let data = res.data.into_json().unwrap();
            assert_eq!(
                data["packetCounts"],
                serde_json::json!([
                    {"sensor":"ingest src 2", "count":"1", "size":"4"}
                ])
            );
            let edges = data["packets"]["edges"].as_array().unwrap();
            assert_eq!(edges.len(), 1);
            packets.push(edges[0]["node"]["packetTime"].as_str().unwrap().to_owned());
            pcap_times.extend(
                timestamps
                    .find_iter(data["pcap"]["parsedPcap"].as_str().unwrap())
                    .map(|m| convert_to_utc_timezone(m.as_str())),
            );
        }
        assert_eq!(packets, ["2023-01-20T00:00:00Z", "2023-01-20T00:00:01Z"]);
        assert_eq!(
            pcap_times,
            [
                "2023-01-20 00:00:00.000000 UTC",
                "2023-01-20 00:00:01.000000 UTC"
            ]
        );
        unexpected.assert_async().await;
    }

    #[test]
    fn test_packet_filter_range_end_key() {
        let start = DateTime::from_timestamp_nanos(1);
        let end = DateTime::from_timestamp_nanos(2);
        let filter = PacketFilter {
            sensor: "sensor".to_string(),
            requested_sensor: "requested".to_string(),
            request_time: DateTime::from_timestamp_nanos(0),
            packet_time: Some(TimeRange {
                start: Some(start),
                end: Some(end),
            }),
        };

        let (range_start, range_end) = filter.get_range_end_key();
        assert_eq!(range_start, Some(start));
        assert_eq!(range_end, Some(end));
    }
}
