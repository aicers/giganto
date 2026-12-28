#![allow(clippy::module_name_repetitions)]
// The `async_graphql::Enum` derive on `Protocol` (feature `storage_diagnostics`)
// generates an `OutputType::resolve` impl whose `async` body has no `.await`,
// tripping `clippy::unused_async_trait_impl`. The code originates inside the
// derive macro, and the lint's level is resolved at this enclosing module rather
// than at the enum, so the allow must sit here.
// Remove `unused_async_trait_impl` after async-graphql issue #1832 is fixed and released.
#![allow(clippy::unused_async_trait_impl)]

use std::{
    collections::{HashMap, HashSet},
    str::FromStr,
};

use anyhow::anyhow;
#[cfg(feature = "storage_diagnostics")]
use async_graphql::Enum;
use async_graphql::{Context, InputObject, Object, Result, SimpleObject};
use giganto_client::{RawEventKind, ingest::statistics::Statistics};
#[cfg(feature = "cluster")]
use giganto_proc_macro::ConvertGraphQLEdgesNode;
#[cfg(feature = "cluster")]
use graphql_client::GraphQLQuery;
use num_traits::NumCast;
use rocksdb::Direction;
use serde::de::DeserializeOwned;
use tracing::{error, warn};

use super::{
    TIMESTAMP_SIZE,
    read::{DecodedRows, EventRows},
};
#[cfg(feature = "cluster")]
use crate::graphql::client::{
    cluster::impl_from_giganto_time_range_struct_for_graphql_client,
    derives::{Statistics as Stats, statistics as stats},
};
use crate::storage::read::read_step;
use crate::{
    datetime::DateTime,
    graphql::{StringNumberI64, StringNumberU64, TimeRange, events_in_cluster},
    storage::{Database, KeyValue, RawEventStore, StorageKey},
};

const BYTE_TO_BIT: u128 = 8;
/// The longest time range of a query with `channels`, 7 days in nanoseconds. A
/// record divided by many channels can reach 100 KB.
const MAX_CHANNELS_TIME_RANGE: i64 = 7 * 24 * 60 * 60 * 1_000_000_000;
const STATS_ALLOWED_KINDS: [RawEventKind; 30] = [
    RawEventKind::Conn,
    RawEventKind::Dns,
    RawEventKind::MalformedDns,
    RawEventKind::Radius,
    RawEventKind::Rdp,
    RawEventKind::Http,
    RawEventKind::Smtp,
    RawEventKind::Ntlm,
    RawEventKind::Kerberos,
    RawEventKind::Ssh,
    RawEventKind::DceRpc,
    RawEventKind::Ftp,
    RawEventKind::Mqtt,
    RawEventKind::Ldap,
    RawEventKind::Tls,
    RawEventKind::Smb,
    RawEventKind::Nfs,
    RawEventKind::Bootp,
    RawEventKind::Dhcp,
    RawEventKind::Icmp,
    RawEventKind::Statistics,
    RawEventKind::Arp,
    RawEventKind::TcpSyn,
    RawEventKind::Dhcpv6,
    RawEventKind::Mdns,
    RawEventKind::Llmnr,
    RawEventKind::Nbns,
    RawEventKind::Ssdp,
    RawEventKind::Ndp,
    RawEventKind::HostState,
];

#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    stats::StatisticsStatistics
]))]
pub struct StatisticsRawEvent {
    pub sensor: String,
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    pub stats: Vec<StatisticsInfo>,
}

#[derive(SimpleObject, Debug, Clone)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    stats::StatisticsStatisticsStats
]))]
pub struct StatisticsInfo {
    pub timestamp: StringNumberI64,
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    pub detail: Vec<StatisticsDetail>,
    /// Whether a record of this time has traffic that was not divided by
    /// capture channel, which `detail` then lacks. Always `false` without
    /// `channels`.
    pub undivided: bool,
}

#[derive(SimpleObject, Debug, Default, Clone)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    stats::StatisticsStatisticsStatsDetail
]))]
pub struct StatisticsDetail {
    pub protocol: String,
    pub bps: Option<f64>,
    pub pps: Option<f64>,
    pub eps: Option<f64>,
    pub count: Option<StringNumberU64>,
    pub size: Option<StringNumberU64>,
}

/// A capture channel of one sensor.
///
/// It matches the channel whose input port and channel VLAN both equal the
/// given ones.
#[derive(InputObject, Clone)]
pub struct StatisticsChannel {
    /// The sensor the channel belongs to. An entry for a sensor that is not in
    /// `sensors` has no effect.
    sensor: String,
    /// Device name of the input port.
    input_port: String,
    /// VLAN ID of the channel tag. `null` matches the channel without a tag,
    /// not any. 4095 matches the entry under which a sensor collects the
    /// channels of the port that it does not count one by one.
    channel_vlan: Option<u16>,
}

/// The input ports and channel VLANs of the capture channels of one sensor.
type ChannelSet<'a> = HashSet<(&'a str, Option<u16>)>;

/// The sums of one kind over capture channels.
#[derive(Default)]
struct ChannelTotal {
    events: u64,
    packets: u64,
    bytes: u64,
}

#[cfg(feature = "storage_diagnostics")]
#[derive(Enum, Copy, Clone, Debug, Eq, PartialEq)]
pub enum Protocol {
    /// Session(connection) events
    Session,
    /// DNS events
    Dns,
    /// Malformed DNS events
    MalformedDns,
    /// HTTP events
    Http,
    /// RDP events
    Rdp,
    /// SMTP events
    Smtp,
    /// NTLM events
    Ntlm,
    /// Kerberos events
    Kerberos,
    /// SSH events
    Ssh,
    /// DCE RPC events
    DceRpc,
    /// FTP events
    Ftp,
    /// MQTT events
    Mqtt,
    /// LDAP events
    Ldap,
    /// TLS events
    Tls,
    /// SMB events
    Smb,
    /// NFS events
    Nfs,
    /// BOOTP events
    Bootp,
    /// DHCP events
    Dhcp,
    /// RADIUS events
    Radius,
    /// ICMP events
    Icmp,
    /// ARP frames
    Arp,
    /// TCP SYN fingerprints
    TcpSyn,
    /// `DHCPv6` messages
    Dhcpv6,
    /// Multicast DNS messages.
    Mdns,
    /// Link-local multicast name resolution messages.
    Llmnr,
    /// `NetBIOS` Name Service messages.
    Nbns,
    /// Simple Service Discovery Protocol messages.
    Ssdp,
    /// `IPv6` neighbor discovery packets.
    Ndp,
}

#[cfg(feature = "storage_diagnostics")]
impl Protocol {
    /// Returns the RocksDB column family name for this protocol.
    pub(crate) fn cf_name(self) -> &'static str {
        match self {
            Self::Session => "conn",
            Self::Dns => "dns",
            Self::MalformedDns => "malformed_dns",
            Self::Http => "http",
            Self::Rdp => "rdp",
            Self::Smtp => "smtp",
            Self::Ntlm => "ntlm",
            Self::Kerberos => "kerberos",
            Self::Ssh => "ssh",
            Self::DceRpc => "dce rpc",
            Self::Ftp => "ftp",
            Self::Mqtt => "mqtt",
            Self::Ldap => "ldap",
            Self::Tls => "tls",
            Self::Smb => "smb",
            Self::Nfs => "nfs",
            Self::Bootp => "bootp",
            Self::Dhcp => "dhcp",
            Self::Radius => "radius",
            Self::Icmp => "icmp",
            Self::Arp => "arp",
            Self::TcpSyn => "tcp syn",
            Self::Dhcpv6 => "dhcpv6",
            Self::Mdns => "mdns",
            Self::Llmnr => "llmnr",
            Self::Nbns => "nbns",
            Self::Ssdp => "ssdp",
            Self::Ndp => "ndp",
        }
    }
}

#[derive(Default)]
pub(super) struct StatisticsQuery;

async fn handle_statistics(
    ctx: &Context<'_>,
    sensors: &Vec<String>,
    time: Option<&TimeRange>,
    protocols: Option<&Vec<String>>,
    channels: Option<&[StatisticsChannel]>,
) -> Result<Vec<StatisticsRawEvent>> {
    let db = ctx.data::<Database>()?;
    let mut total_stats: Vec<StatisticsRawEvent> = Vec::new();

    // Configure the protocol HashSet for which statistics output is allowed.
    let raw_event_kinds = if let Some(protocols) = protocols {
        let mut records = HashSet::new();
        for proto in protocols {
            records.insert(convert_to_stats_allowed_type(proto)?);
        }
        records
    } else {
        STATS_ALLOWED_KINDS.into_iter().collect()
    };

    let channels_by_sensor = channels.map(|channels| {
        let mut by_sensor: HashMap<&str, ChannelSet> = HashMap::new();
        for channel in channels {
            by_sensor
                .entry(&channel.sensor)
                .or_default()
                .insert((&channel.input_port, channel.channel_vlan));
        }
        by_sensor
    });

    // Configure statistics results by sensor.
    let store = db.statistics_store()?;
    for sensor in sensors {
        let sensor_channels = match &channels_by_sensor {
            Some(by_sensor) => {
                let Some(sensor_channels) = by_sensor.get(sensor.as_str()) else {
                    total_stats.push(StatisticsRawEvent {
                        sensor: sensor.clone(),
                        stats: Vec::new(),
                    });
                    continue;
                };
                Some(sensor_channels)
            }
            None => None,
        };
        let cores = store
            .statistics_cores_bounded(sensor)
            .await
            .map_err(|error| statistics_read_error(&error.into(), sensor))?;
        let mut stats_iters = Vec::new();
        for core in cores {
            stats_iters.push(get_statistics_iter(&store, core, sensor, time).await);
        }
        let stats = gen_statistics(
            &mut stats_iters,
            sensor,
            time.is_none(),
            &raw_event_kinds,
            sensor_channels,
        )
        .await?;
        total_stats.push(stats);
    }
    Ok(total_stats)
}

#[Object]
impl StatisticsQuery {
    /// Returns statistics for the given sensors.
    ///
    /// When provided, `protocols` must contain only the following `RawEventKind`
    /// strings supported by the statistics API: `conn`, `dns`, `malformed_dns`,
    /// `radius`, `rdp`, `http`, `smtp`, `ntlm`, `kerberos`, `ssh`, `dce_rpc`,
    /// `ftp`, `mqtt`, `ldap`, `tls`, `smb`, `nfs`, `bootp`, `dhcp`, `icmp`, `arp`, `tcp_syn`, `dhcpv6`, `mdns`, `llmnr`, `nbns`, `ssdp`, `ndp`, `endpoint_host_state`, or `statistics`.
    /// Invalid values are rejected at runtime.
    ///
    /// With `channels`, the values are those of the listed capture channels
    /// only, added up for each sensor, and every kind has `bps`, `pps` and
    /// `eps`. `count` is then the number of packets for `Statistics` and the
    /// number of records for every other kind. `time`, when given, needs both
    /// `start` and `end`, at most 7 days apart.
    async fn statistics(
        &self,
        ctx: &Context<'_>,
        sensors: Vec<String>,
        time: Option<TimeRange>,
        protocols: Option<Vec<String>>,
        #[allow(unused_variables)] request_from_peer: Option<bool>,
        channels: Option<Vec<StatisticsChannel>>,
    ) -> Result<Vec<StatisticsRawEvent>> {
        super::validate_key_time_range(time.as_ref())?;
        if channels.is_some() {
            validate_channels_time_range(time.as_ref())?;
        }
        let handler = handle_statistics;

        let statistics: Vec<StatisticsRawEvent> = events_in_cluster!(
            multiple_sensors
            ctx,
            sensors,
            request_from_peer,
            handler,
            Stats,
            stats::Variables,
            stats::ResponseData,
            statistics,
            Vec<StatisticsRawEvent>,
            with_extra_handler_args (time.as_ref(), protocols.as_ref(), channels.as_deref()),
            with_extra_query_args (
                time := time.clone().map(Into::into),
                protocols := protocols.clone(),
                channels := channels
                    .clone()
                    .map(|channels| channels.into_iter().map(Into::into).collect())
            )
        )?;
        #[cfg(feature = "cluster")]
        let statistics = if channels.is_some() {
            drop_answers_of_uninvolved_nodes(statistics)
        } else {
            statistics
        };
        Ok(statistics)
    }

    /// Returns the exact number of events stored for the given protocol.
    ///
    /// This API is intended for quality checks and testing, not for production hot paths.
    /// It may take significant time on large datasets as it iterates over all keys.
    ///
    /// # Errors
    ///
    /// This function will return an error if:
    /// * The database connection fails
    /// * The specified column family is not found
    /// * The feature flag `storage_diagnostics` is not enabled
    #[cfg(feature = "storage_diagnostics")]
    async fn count_by_protocol(
        &self,
        ctx: &Context<'_>,
        protocol: Protocol,
    ) -> Result<StringNumberU64> {
        tracing::info!("Counting events for protocol: {protocol:?}");
        let db = ctx.data::<Database>()?;
        let n = count_cf_snapshot(db, protocol).await?;
        crate::graphql::ready(Ok(StringNumberU64(n))).await
    }
}

#[cfg(feature = "cluster")]
impl_from_giganto_time_range_struct_for_graphql_client!(stats);

#[cfg(feature = "cluster")]
impl From<StatisticsChannel> for stats::StatisticsChannel {
    fn from(channel: StatisticsChannel) -> Self {
        Self {
            sensor: channel.sensor,
            input_port: channel.input_port,
            channel_vlan: channel.channel_vlan.map(Into::into),
        }
    }
}

/// Drops the empty results of a sensor that another node has a result for.
///
/// A peer is sent every sensor of the query and answers for the sensors of
/// other nodes too, with an empty `stats`. A sensor whose results are all empty
/// keeps one of them.
#[cfg(feature = "cluster")]
fn drop_answers_of_uninvolved_nodes(
    mut statistics: Vec<StatisticsRawEvent>,
) -> Vec<StatisticsRawEvent> {
    let mut answered: HashSet<String> = statistics
        .iter()
        .filter(|result| !result.stats.is_empty())
        .map(|result| result.sensor.clone())
        .collect();
    statistics.retain(|result| !result.stats.is_empty() || answered.insert(result.sensor.clone()));
    statistics
}

/// Checks the time range of a query with `channels`, whose bounds
/// `validate_key_time_range` has accepted. No time range at all is accepted, as
/// it reads only the latest records.
fn validate_channels_time_range(time: Option<&TimeRange>) -> Result<()> {
    let Some(time) = time else {
        return Ok(());
    };
    let nanos = |bound: Option<DateTime>| bound.and_then(|time| time.timestamp_nanos_opt());
    match (nanos(time.start), nanos(time.end)) {
        (Some(start), Some(end)) if end.saturating_sub(start) <= MAX_CHANNELS_TIME_RANGE => Ok(()),
        _ => Err(
            "with channels, time needs both start and end, and they may be at most 7 days apart"
                .into(),
        ),
    }
}

/// Counts the exact number of keys in a column family using a snapshot.
///
/// This function creates a database snapshot and iterates over all keys in the specified
/// protocol's column family to return an exact count. This operation can be expensive
/// on large datasets and is intended for testing and quality assurance purposes.
///
/// # Arguments
///
/// * `db` - The database instance
/// * `protocol` - The protocol type to count events for
///
/// # Returns
///
/// Returns the exact count of events for the specified protocol.
///
/// # Errors
///
/// This function will return an error if:
/// * The column family for the specified protocol is not found
/// * Database access fails during snapshot creation or iteration
#[cfg(feature = "storage_diagnostics")]
async fn count_cf_snapshot(db: &Database, protocol: Protocol) -> Result<u64> {
    Ok(db.count_cf_entries(protocol.cf_name()).await?)
}

async fn get_statistics_iter<'c, T>(
    store: &RawEventStore<'c, T>,
    core_id: u32,
    sensor: &str,
    time: Option<&TimeRange>,
) -> impl EventRows<T> + use<'c, T>
where
    T: DeserializeOwned + Send + 'c,
{
    let (start, end) = time.map_or((None, None), |time| (time.start, time.end));
    let prefix = StorageKey::builder()
        .start_key(sensor)
        .mid_key(Some(core_id.to_be_bytes().to_vec()))
        .build()
        .key();
    let iter = read_step(|| {
        store.timestamp_range_read_iter(&prefix, start, end, None, Direction::Reverse, false)
    })
    .await;
    StatisticsRows {
        iter: DecodedRows::new(iter, prefix.len() + TIMESTAMP_SIZE),
        skipped: SkippedStatistics {
            sensor: sensor.to_owned(),
            core_id,
            count: 0,
        },
    }
}

struct StatisticsRows<I, T> {
    iter: DecodedRows<I, T>,
    skipped: SkippedStatistics,
}

impl<I, T> EventRows<T> for StatisticsRows<I, T>
where
    I: Iterator<Item = std::result::Result<crate::storage::RawValue, rocksdb::Error>> + Send,
    T: DeserializeOwned + Send,
{
    async fn read_next(&mut self) -> Option<anyhow::Result<KeyValue<T>>> {
        loop {
            let item = self.iter.next().await?;
            match item {
                Err(error) if error.is::<bincode::Error>() => self.skipped.record_skip(),
                item => return Some(item),
            }
        }
    }
}

struct SkippedStatistics {
    sensor: String,
    core_id: u32,
    count: usize,
}

impl SkippedStatistics {
    fn record_skip(&mut self) {
        self.count += 1;
    }
}

impl Drop for SkippedStatistics {
    fn drop(&mut self) {
        if self.count > 0 {
            warn!(sensor = %self.sensor, core = self.core_id, skipped = self.count, "Failed to decode statistics records");
        }
    }
}

#[cfg(test)]
fn skip_statistics_decode_errors<T, I>(
    iter: I,
    sensor: &str,
    core_id: u32,
) -> impl Iterator<Item = anyhow::Result<KeyValue<T>>> + use<T, I>
where
    I: Iterator<Item = anyhow::Result<KeyValue<T>>>,
{
    let mut skipped = SkippedStatistics {
        sensor: sensor.to_owned(),
        core_id,
        count: 0,
    };
    iter.filter_map(move |item| match item {
        Err(error) if error.is::<bincode::Error>() => {
            skipped.record_skip();
            None
        }
        item => Some(item),
    })
}

fn statistics_read_error(error: &anyhow::Error, sensor: &str) -> anyhow::Error {
    error!(%error, %sensor, "Failed to read statistics");
    anyhow!("failed to read statistics")
}

#[allow(clippy::too_many_lines)]
async fn gen_statistics<I>(
    stats_iters: &mut Vec<I>,
    sensor: &str,
    latest_flag: bool,
    allowed_raw_event_kinds: &HashSet<RawEventKind>,
    channels: Option<&ChannelSet<'_>>,
) -> Result<StatisticsRawEvent>
where
    I: EventRows<Statistics>,
{
    let mut stats_info_vec: Vec<StatisticsInfo> = Vec::new();
    let mut stats_detail_vec: Vec<StatisticsDetail> = Vec::new();
    let mut iter_next_values: Vec<(Box<[u8]>, Statistics)> = Vec::with_capacity(stats_iters.len());

    let mut index = 0;
    while index < stats_iters.len() {
        let iter = stats_iters
            .get_mut(index)
            .expect("index is below the iterator count");
        if let Some(item) = iter.read_next().await {
            iter_next_values.push(item.map_err(|error| statistics_read_error(&error, sensor))?);
            index += 1;
        } else {
            stats_iters.remove(index);
        }
    }

    loop {
        let mut next_candidate = Vec::new();

        // Find the most recent statistics in iter by core.
        let Some((latest_key, latest_stats)) = iter_next_values.iter().max_by_key(|(key, _)| {
            i64::from_be_bytes(
                key[(key.len() - TIMESTAMP_SIZE)..]
                    .try_into()
                    .expect("an eight-byte slice converts to [u8; 8]"),
            )
        }) else {
            break;
        };

        let latest_key_timestamp =
            i64::from_be_bytes(latest_key[(latest_key.len() - TIMESTAMP_SIZE)..].try_into()?);
        let mut total_stats: HashMap<RawEventKind, (u64, u64)> = HashMap::new();
        let mut channel_totals: HashMap<RawEventKind, ChannelTotal> = HashMap::new();
        let mut undivided = false;

        // Collect statistics formed at the same timestamp as the most recent statistics into a HashMap.
        for (idx, (key, value)) in iter_next_values.iter().enumerate() {
            let compare_key_timestamp =
                i64::from_be_bytes(key[(key.len() - TIMESTAMP_SIZE)..].try_into()?);
            if latest_key_timestamp == compare_key_timestamp {
                if let Some(channels) = channels {
                    undivided |= is_undivided(value);
                    add_channel_counts(
                        &mut channel_totals,
                        value,
                        channels,
                        allowed_raw_event_kinds,
                    )?;
                } else {
                    for (record, count, size) in &value.stats {
                        if allowed_raw_event_kinds.contains(record) {
                            let (stats_count, stats_size) = total_stats.entry(*record).or_default();
                            *stats_count = stats_count.checked_add(*count).ok_or_else(|| {
                                anyhow!("statistics count overflow for {record:?}")
                            })?;
                            *stats_size = stats_size.checked_add(*size).ok_or_else(|| {
                                anyhow!("statistics size overflow for {record:?}")
                            })?;
                        }
                    }
                }
                next_candidate.push(idx);
            }
        }
        next_candidate.reverse();

        // Generates StatisticsDetail by calculating the bps/pps/eps.
        for (r_type, (count, size)) in total_stats {
            let mut stats_detail = StatisticsDetail {
                protocol: format!("{r_type:?}"),
                count: Some(StringNumberU64(count)),
                size: Some(StringNumberU64(size)),
                ..Default::default()
            };
            if r_type == RawEventKind::Statistics {
                stats_detail.bps = Some(calculate_ps(
                    latest_stats.period,
                    <u128 as From<u64>>::from(size) * BYTE_TO_BIT,
                )); // convert to bit size
                stats_detail.pps = Some(calculate_ps(latest_stats.period, count.into()));
            } else {
                stats_detail.eps = Some(calculate_ps(latest_stats.period, count.into()));
            }
            stats_detail_vec.push(stats_detail);
        }
        stats_detail_vec.extend(channel_details(channel_totals, latest_stats.period));

        stats_info_vec.push(StatisticsInfo {
            timestamp: latest_key_timestamp.into(),
            detail: stats_detail_vec.clone(),
            undivided,
        });
        stats_detail_vec.clear();

        // If there is no time condition, only the most recent statistics are passed.
        if latest_flag {
            break;
        }

        // Change the value of the selected iter to the following value.
        for idx in next_candidate {
            if let Some(iter) = stats_iters.get_mut(idx) {
                if let Some(item) = iter.read_next().await {
                    *iter_next_values.get_mut(idx).expect("`next_candidate` is generated during iteration over `iter_next_values`, ensuring all its indices are valid within the latter.") = item.map_err(|error| statistics_read_error(&error, sensor))?;
                } else {
                    // No value to call with the iterator.
                    let _ = stats_iters.remove(idx);
                    let _ = iter_next_values.remove(idx);
                }
            }
        }
    }

    Ok(StatisticsRawEvent {
        sensor: sensor.to_string(),
        stats: stats_info_vec,
    })
}

/// Returns whether the record has traffic that was not divided by capture
/// channel.
fn is_undivided(statistics: &Statistics) -> bool {
    statistics.channels.is_empty()
        && statistics
            .stats
            .iter()
            .any(|&(_, count, size)| count > 0 || size > 0)
}

/// Adds the counts of the given capture channels in the record to `totals`.
fn add_channel_counts(
    totals: &mut HashMap<RawEventKind, ChannelTotal>,
    statistics: &Statistics,
    channels: &ChannelSet,
    allowed_raw_event_kinds: &HashSet<RawEventKind>,
) -> Result<()> {
    let counts = statistics
        .channels
        .iter()
        .filter(|channel| channels.contains(&(channel.input_port.as_str(), channel.channel_vlan)))
        .flat_map(|channel| &channel.counts)
        .filter(|count| allowed_raw_event_kinds.contains(&count.kind));
    for count in counts {
        let kind = count.kind;
        let total = totals.entry(kind).or_default();
        for (sum, value, name) in [
            (&mut total.events, count.events, "record count"),
            (&mut total.packets, count.packets, "packet count"),
            (&mut total.bytes, count.bytes, "size"),
        ] {
            *sum = sum
                .checked_add(value)
                .ok_or_else(|| anyhow!("statistics {name} overflow for {kind:?}"))?;
        }
    }
    Ok(())
}

/// Returns the values of the kinds that have a count.
fn channel_details(
    totals: HashMap<RawEventKind, ChannelTotal>,
    period: u16,
) -> impl Iterator<Item = StatisticsDetail> {
    totals
        .into_iter()
        .filter(|(_, total)| (total.events, total.packets, total.bytes) != (0, 0, 0))
        .map(move |(kind, total)| channel_detail(kind, &total, period))
}

/// Returns the values of one kind over capture channels, which are packets for
/// `Statistics` and records for every other kind.
fn channel_detail(kind: RawEventKind, total: &ChannelTotal, period: u16) -> StatisticsDetail {
    let (eps, count) = if kind == RawEventKind::Statistics {
        (0.0, total.packets)
    } else {
        (calculate_ps(period, total.events.into()), total.events)
    };
    StatisticsDetail {
        protocol: format!("{kind:?}"),
        bps: Some(calculate_ps(
            period,
            <u128 as From<u64>>::from(total.bytes) * BYTE_TO_BIT,
        )),
        pps: Some(calculate_ps(period, total.packets.into())),
        eps: Some(eps),
        count: Some(StringNumberU64(count)),
        size: Some(StringNumberU64(total.bytes)),
    }
}

fn convert_to_stats_allowed_type(input: &str) -> Result<RawEventKind> {
    let raw_event_kind = RawEventKind::from_str(input).unwrap_or_default();
    if STATS_ALLOWED_KINDS.contains(&raw_event_kind) {
        Ok(raw_event_kind)
    } else {
        Err(anyhow!("not allowed RawEventKind string: {input}").into())
    }
}

fn calculate_ps(period: u16, len: u128) -> f64 {
    if let (Some(len), Some(period)) = (NumCast::from(len), NumCast::from(period)) {
        let cal_len: f64 = len;
        let cal_period: f64 = period;
        let cal_result = format!("{:.2}", cal_len / cal_period);
        if let Ok(result) = cal_result.parse::<f64>() {
            return result;
        }
    }
    warn!("Failed to convert period/len to f64, using default value");
    0.0
}

#[cfg(test)]
mod channel_tests;

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    #[cfg(feature = "cluster")]
    use std::net::SocketAddr;

    use giganto_client::{
        RawEventKind,
        ingest::statistics::{ChannelCount, ChannelStatistics, Statistics},
    };

    use crate::graphql::StringNumberU64;
    #[cfg(all(test, feature = "storage_diagnostics"))]
    use crate::graphql::network::tests::{
        insert_conn_raw_event, insert_dns_raw_event, insert_http_raw_event,
    };
    use crate::graphql::statistics::{
        STATS_ALLOWED_KINDS, convert_to_stats_allowed_type, gen_statistics, get_statistics_iter,
        skip_statistics_decode_errors,
    };
    use crate::{
        graphql::tests::TestSchema,
        storage::{RawEventStore, StorageKey},
    };

    const FIXED_STATISTICS_TIMESTAMP_NANOS: i64 = 1_709_528_767_000_000_000;

    #[tokio::test]
    async fn test_statistics() {
        let schema = TestSchema::new();
        let store = schema.db.statistics_store().unwrap();
        insert_statistics_raw_event_kind(
            &store,
            FIXED_STATISTICS_TIMESTAMP_NANOS,
            "src 1",
            0,
            600,
            RawEventKind::Statistics,
            1_000_000,
            300_000_000,
        );
        insert_statistics_raw_event_kind(
            &store,
            FIXED_STATISTICS_TIMESTAMP_NANOS,
            "src 1",
            1,
            600,
            RawEventKind::Statistics,
            2_000_000,
            600_000_000,
        );
        insert_statistics_raw_event_kind(
            &store,
            FIXED_STATISTICS_TIMESTAMP_NANOS,
            "src 1",
            2,
            600,
            RawEventKind::Statistics,
            3_000_000,
            900_000_000,
        );

        let query = r#"
    {
        statistics(
            sensors: ["src 1"]
        ) {
            sensor,
            stats {
                detail {
                    protocol,
                    bps,
                    pps,
                    count,
                    size,
                }
            }
        }
    }"#;
        let res = schema.execute(query).await;
        assert_eq!(
            res.data.to_string(),
            "{statistics: [{sensor: \"src 1\", stats: [{detail: [{protocol: \"Statistics\", bps: 24000000.0, pps: 10000.0, count: \"6000000\", size: \"1800000000\"}]}]}]}"
        );
    }

    #[tokio::test]
    async fn statistics_latest_is_independent_per_sensor() {
        let schema = TestSchema::new();
        let store = schema.db.statistics_store().unwrap();
        let t1 = FIXED_STATISTICS_TIMESTAMP_NANOS;
        let t2 = t1 + 1_000_000_000;
        let t3 = t2 + 1_000_000_000;
        for (sensor, timestamp, count) in [
            ("sensor A", t1, 10),
            ("sensor A", t2, 20),
            ("sensor A", t3, 30),
            ("sensor B", t1, 100),
        ] {
            insert_statistics_raw_event_kind(
                &store,
                timestamp,
                sensor,
                0,
                60,
                RawEventKind::Statistics,
                count,
                0,
            );
        }

        for sensors in [["sensor A", "sensor B"], ["sensor B", "sensor A"]] {
            // Peer requests preserve the supplied sensor processing order.
            let query = format!(
                "{{ statistics(sensors: {sensors:?}, requestFromPeer: true) {{
                    sensor stats {{ timestamp detail {{ protocol count }} }}
                }} }}"
            );
            let res = schema.execute(&query).await;
            assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
            let expected = sensors.map(|sensor| {
                let (timestamp, count) = if sensor == "sensor A" {
                    (t3, "30")
                } else {
                    (t1, "100")
                };
                serde_json::json!({
                    "sensor": sensor,
                    "stats": [{
                        "timestamp": timestamp.to_string(),
                        "detail": [{"protocol": "Statistics", "count": count}]
                    }]
                })
            });
            assert_eq!(
                res.data.into_json().unwrap(),
                serde_json::json!({"statistics": expected}),
                "sensor processing order: {sensors:?}"
            );
        }
    }

    /// The latest statistics across cores is chosen by signed time, so a
    /// core whose newest record is before the epoch does not outrank one
    /// after it, and a time range spanning the epoch lists both in order.
    #[tokio::test]
    async fn statistics_order_cores_across_the_epoch() {
        let schema = TestSchema::new();
        let store = schema.db.statistics_store().unwrap();
        for (core, timestamp, count) in [(0, -1, 10), (1, 1, 20)] {
            insert_statistics_raw_event_kind(
                &store,
                timestamp,
                "src 1",
                core,
                60,
                RawEventKind::Statistics,
                count,
                0,
            );
        }
        for (time, expected) in [
            ("", vec![("1", "20")]),
            (
                r#", time: { start: "1969-12-31T23:59:59.999999998Z", end: "1970-01-01T00:00:00.000000002Z" }"#,
                vec![("1", "20"), ("-1", "10")],
            ),
        ] {
            let query = format!(
                r#"{{ statistics(sensors: ["src 1"]{time}) {{
                    stats {{ timestamp detail {{ count }} }}
                }} }}"#
            );
            let res = schema.execute(&query).await;
            assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
            let stats = expected
                .into_iter()
                .map(|(timestamp, count)| {
                    serde_json::json!({"timestamp": timestamp, "detail": [{"count": count}]})
                })
                .collect::<Vec<_>>();
            assert_eq!(
                res.data.into_json().unwrap(),
                serde_json::json!({"statistics": [{"stats": stats}]}),
                "{time}"
            );
        }
    }

    #[tokio::test]
    async fn statistics_latest_with_empty_sensor() {
        let schema = TestSchema::new();
        let store = schema.db.statistics_store().unwrap();
        let t1 = FIXED_STATISTICS_TIMESTAMP_NANOS;
        let t2 = t1 + 1_000_000_000;
        let t3 = t2 + 1_000_000_000;
        for (timestamp, count) in [(t1, 10), (t2, 20), (t3, 30)] {
            insert_statistics_raw_event_kind(
                &store,
                timestamp,
                "populated",
                0,
                60,
                RawEventKind::Statistics,
                count,
                0,
            );
        }

        for sensors in [["populated", "empty"], ["empty", "populated"]] {
            let query = format!(
                "{{ statistics(sensors: {sensors:?}, requestFromPeer: true) {{
                    sensor stats {{ timestamp detail {{ protocol count }} }}
                }} }}"
            );
            let res = schema.execute(&query).await;
            assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
            let expected = sensors.map(|sensor| {
                let stats = if sensor == "empty" {
                    serde_json::json!([])
                } else {
                    serde_json::json!([{
                        "timestamp": t3.to_string(),
                        "detail": [{"protocol": "Statistics", "count": "30"}]
                    }])
                };
                serde_json::json!({"sensor": sensor, "stats": stats})
            });
            assert_eq!(
                res.data.into_json().unwrap(),
                serde_json::json!({"statistics": expected}),
                "sensor processing order: {sensors:?}"
            );
        }
    }

    #[tokio::test]
    async fn statistics_timestamp_fomat_stability() {
        let schema = TestSchema::new();
        let store = schema.db.statistics_store().unwrap();
        let timestamp = FIXED_STATISTICS_TIMESTAMP_NANOS;
        insert_statistics_raw_event_kind(
            &store,
            timestamp,
            "src1",
            0,
            600,
            RawEventKind::Statistics,
            1_000_000,
            100_000_000,
        );

        let query = r#"
        {
            statistics(sensors: ["src1"]) {
                stats {
                    timestamp
                    detail {
                        protocol
                    }
                }
            }
        }"#;
        let res = schema.execute(query).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        let res_json = res.data.into_json().unwrap();
        let stats = res_json["statistics"][0]["stats"][0].as_object().unwrap();
        assert_eq!(stats["timestamp"].as_str().unwrap(), "1709528767000000000");
    }

    #[tokio::test]
    async fn statistics_with_protocols_and_time_filter() {
        let schema = TestSchema::new();
        let store = schema.db.statistics_store().unwrap();
        let timestamp = FIXED_STATISTICS_TIMESTAMP_NANOS;
        insert_statistics_raw_event_kind(
            &store,
            timestamp,
            "src1",
            0,
            60,
            RawEventKind::Dns,
            120,
            0,
        );

        let query = r#"
        {
            statistics(
                sensors: ["src1"]
                time: { start: "2024-03-04T05:06:00Z", end: "2024-03-04T05:06:10Z" }
                protocols: ["dns"]
            ) {
                stats {
                    detail {
                        protocol
                        bps
                        pps
                        eps
                        count
                        size
                    }
                }
            }
        }"#;
        let res = schema.execute(query).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        let res_json = res.data.into_json().unwrap();
        let detail = &res_json["statistics"][0]["stats"][0]["detail"][0];
        assert_eq!(detail["protocol"].as_str().unwrap(), "Dns");
        assert!(detail["bps"].is_null());
        assert!(detail["pps"].is_null());
        assert_eq!(detail["eps"], 2.0);
        assert_eq!(detail["count"].as_str().unwrap(), "120");
        assert_eq!(detail["size"].as_str().unwrap(), "0");
    }

    #[tokio::test]
    async fn statistics_with_arp_counts() {
        let schema = TestSchema::new();
        let store = schema.db.statistics_store().unwrap();
        let timestamp = FIXED_STATISTICS_TIMESTAMP_NANOS;
        insert_statistics_raw_event_kind(
            &store,
            timestamp,
            "src1",
            0,
            60,
            RawEventKind::Arp,
            120,
            0,
        );

        let query = r#"
        {
            statistics(
                sensors: ["src1"]
                time: { start: "2024-03-04T05:06:00Z", end: "2024-03-04T05:06:10Z" }
                protocols: ["arp"]
            ) {
                stats {
                    detail {
                        protocol
                        bps
                        pps
                        eps
                        count
                        size
                    }
                }
            }
        }"#;
        let res = schema.execute(query).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        let res_json = res.data.into_json().unwrap();
        let detail = &res_json["statistics"][0]["stats"][0]["detail"][0];
        assert_eq!(detail["protocol"].as_str().unwrap(), "Arp");
        assert!(detail["bps"].is_null());
        assert!(detail["pps"].is_null());
        assert_eq!(detail["eps"], 2.0);
        assert_eq!(detail["count"].as_str().unwrap(), "120");
        assert_eq!(detail["size"].as_str().unwrap(), "0");
    }

    #[tokio::test]
    async fn statistics_with_host_state_counts() {
        let schema = TestSchema::new();
        let store = schema.db.statistics_store().unwrap();
        let timestamp = FIXED_STATISTICS_TIMESTAMP_NANOS;
        insert_statistics_raw_event_kind(
            &store,
            timestamp,
            "src1",
            0,
            60,
            RawEventKind::HostState,
            120,
            600,
        );

        let query = r#"
        {
            statistics(
                sensors: ["src1"]
                time: { start: "2024-03-04T05:06:00Z", end: "2024-03-04T05:06:10Z" }
                protocols: ["endpoint_host_state"]
            ) {
                stats {
                    detail {
                        protocol
                        bps
                        pps
                        eps
                        count
                        size
                    }
                }
            }
        }"#;
        let res = schema.execute(query).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        let res_json = res.data.clone().into_json().unwrap();
        let detail = &res_json["statistics"][0]["stats"][0]["detail"][0];
        assert_eq!(detail["protocol"].as_str().unwrap(), "HostState");
        assert!(detail["bps"].is_null());
        assert!(detail["pps"].is_null());
        assert_eq!(detail["eps"], 2.0);
        assert_eq!(detail["count"].as_str().unwrap(), "120");
        assert_eq!(detail["size"].as_str().unwrap(), "600");
        let unfiltered = schema
            .execute(&query.replace("protocols: [\"endpoint_host_state\"]", ""))
            .await;
        assert!(unfiltered.errors.is_empty(), "{:?}", unfiltered.errors);
        assert_eq!(unfiltered.data, res.data);
    }

    #[tokio::test]
    async fn host_state_statistics_without_counts_matches_arp() {
        let schema = TestSchema::new();
        // A statistics record with only another kind must not synthesize counts.
        let store = schema.db.statistics_store().unwrap();
        insert_statistics_raw_event_kind(
            &store,
            FIXED_STATISTICS_TIMESTAMP_NANOS,
            "src1",
            0,
            60,
            RawEventKind::Dns,
            120,
            0,
        );
        for sensor in ["src1", "unknown"] {
            let query = |protocol| {
                format!(
                    "{{ statistics(sensors: [\"{sensor}\"], protocols: [\"{protocol}\"]) {{ sensor stats {{ detail {{ protocol count size eps }} }} }} }}"
                )
            };
            let host = schema.execute(&query("endpoint_host_state")).await;
            let arp = schema.execute(&query("arp")).await;
            assert!(host.errors.is_empty(), "{:?}", host.errors);
            assert!(arp.errors.is_empty(), "{:?}", arp.errors);
            assert_eq!(host.data, arp.data);
        }
    }

    #[tokio::test]
    async fn statistics_skips_undecodable_records() {
        let start = FIXED_STATISTICS_TIMESTAMP_NANOS;
        // Cover a gap, unreadable newest records, and no readable records.
        for readable in [vec![(0, 10), (2, 30)], vec![(0, 10), (1, 20)], vec![]] {
            let (logs, _guard) = crate::test_bootroot::capture_logs();
            let schema = TestSchema::new();
            let store = schema.db.statistics_store().unwrap();
            for offset in 0..4 {
                let key = crate::storage::StorageKey::builder()
                    .start_key("src1")
                    .mid_key(Some(0_u32.to_be_bytes().to_vec()))
                    .end_key(start + offset * 1_000_000_000)
                    .build();
                store.append(&key.key(), b"undecodable").unwrap();
            }
            for &(offset, count) in &readable {
                insert_statistics_raw_event_kind(
                    &store,
                    start + offset * 1_000_000_000,
                    "src1",
                    0,
                    60,
                    RawEventKind::Statistics,
                    count,
                    120,
                );
            }

            for time in [
                "",
                ", time: { start: \"2024-03-04T05:06:07Z\", end: \"2024-03-04T05:06:11Z\" }",
            ] {
                let query = format!(
                    "{{ statistics(sensors: [\"src1\"]{time}) {{
                        sensor stats {{ timestamp detail {{ protocol count size bps pps eps }} }}
                    }} }}"
                );
                let response = schema.execute(&query).await;
                assert!(response.errors.is_empty(), "{response:?}");
                let expected: Vec<_> = readable
                    .iter()
                    .rev()
                    .take(if time.is_empty() { 1 } else { readable.len() })
                    .map(|&(offset, count)| {
                        serde_json::json!({
                            "timestamp": (start + offset * 1_000_000_000).to_string(),
                            "detail": [{
                                "protocol": "Statistics", "count": count.to_string(),
                                "size": "120", "bps": 16.0,
                                "pps": match count { 10 => 0.17, 20 => 0.33, 30 => 0.5, _ => unreachable!() }, "eps": null
                            }]
                        })
                    })
                    .collect();
                assert_eq!(
                    response.data.into_json().unwrap(),
                    serde_json::json!({"statistics": [{"sensor": "src1", "stats": expected}]}),
                    "readable records: {readable:?}, time filter: {time}"
                );
            }
            assert!(
                logs.contents()
                    .contains("Failed to decode statistics records")
            );
        }
    }

    #[tokio::test]
    async fn statistics_preserves_aggregation_and_time_bounds() {
        let schema = TestSchema::new();
        let store = schema.db.statistics_store().unwrap();
        let start = FIXED_STATISTICS_TIMESTAMP_NANOS;
        for offset in 0..3 {
            for core in 0..2 {
                insert_statistics_raw_event_kind(
                    &store,
                    start + offset * 1_000_000_000,
                    "src1",
                    core,
                    60,
                    RawEventKind::Statistics,
                    30,
                    60,
                );
            }
        }
        for (time, offsets) in [
            ("", vec![2]),
            (
                ", time: { start: \"2024-03-04T05:06:07Z\", end: \"2024-03-04T05:06:09Z\" }",
                vec![1, 0],
            ),
        ] {
            let query = format!(
                "{{ statistics(sensors: [\"src1\"]{time}) {{
                    sensor stats {{ timestamp detail {{ protocol count size bps pps eps }} }}
                }} }}"
            );
            let response = schema.execute(&query).await;
            assert!(response.errors.is_empty(), "{response:?}");
            let expected: Vec<_> = offsets
                .into_iter()
                .map(|offset| {
                    serde_json::json!({
                        "timestamp": (start + offset * 1_000_000_000).to_string(),
                        "detail": [{"protocol": "Statistics", "count": "60", "size": "120",
                            "bps": 16.0, "pps": 1.0, "eps": null}]
                    })
                })
                .collect();
            assert_eq!(
                response.data.into_json().unwrap(),
                serde_json::json!({
                    "statistics": [{"sensor": "src1", "stats": expected}]
                })
            );
        }
    }

    /// Inserts one record per `(sensor, core, second, count)`, `second`
    /// counting from `FIXED_STATISTICS_TIMESTAMP_NANOS`.
    fn insert_core_counts(schema: &TestSchema, records: &[(&str, u32, i64, u64)]) {
        let store = schema.db.statistics_store().unwrap();
        for &(sensor, core, second, count) in records {
            insert_statistics_raw_event_kind(
                &store,
                FIXED_STATISTICS_TIMESTAMP_NANOS + second * 1_000_000_000,
                sensor,
                core,
                60,
                RawEventKind::Statistics,
                count,
                0,
            );
        }
    }

    /// Checks the `(second, count)` pairs `statistics` returns for `sensor`,
    /// with `time` covering the first two seconds or omitted.
    async fn assert_core_counts(
        schema: &TestSchema,
        sensor: &str,
        with_time: bool,
        expected: &[(i64, u64)],
    ) {
        let time = if with_time {
            ", time: { start: \"2024-03-04T05:06:07Z\", end: \"2024-03-04T05:06:09Z\" }"
        } else {
            ""
        };
        let query = format!(
            "{{ statistics(sensors: [\"{sensor}\"]{time}) {{
                sensor stats {{ timestamp detail {{ count }} }}
            }} }}"
        );
        let response = schema.execute(&query).await;
        assert!(response.errors.is_empty(), "{response:?}");
        let stats: Vec<_> = expected
            .iter()
            .map(|(second, count)| {
                serde_json::json!({
                    "timestamp":
                        (FIXED_STATISTICS_TIMESTAMP_NANOS + second * 1_000_000_000).to_string(),
                    "detail": [{"count": count.to_string()}]
                })
            })
            .collect();
        assert_eq!(
            response.data.into_json().unwrap(),
            serde_json::json!({"statistics": [{"sensor": sensor, "stats": stats}]}),
            "sensor: {sensor}, with time: {with_time}"
        );
    }

    #[tokio::test]
    async fn statistics_sums_every_stored_core() {
        let schema = TestSchema::new_with_ingest_sensors(&["src1", "zero", "src10", "src"]);
        insert_core_counts(
            &schema,
            &[
                ("src1", 0, 0, 1),
                ("src1", 15, 0, 20),
                ("src1", 16, 0, 300),
                ("src1", 47, 0, 4_000),
                ("src1", u32::MAX, 0, 50_000),
                // Core numbers that contain zero bytes.
                ("zero", 0, 0, 1),
                ("zero", 256, 0, 20),
                ("zero", 257, 0, 300),
                ("zero", 65_536, 0, 4_000),
                // No core below 16, under a name that extends another one.
                ("src10", 16, 0, 7),
                ("src", 48, 0, 8),
            ],
        );
        for (sensor, count) in [("src1", 54_321), ("zero", 4_321), ("src10", 7), ("src", 8)] {
            for with_time in [true, false] {
                assert_core_counts(&schema, sensor, with_time, &[(0, count)]).await;
            }
        }
    }

    #[tokio::test]
    async fn statistics_passes_over_cores_outside_the_time_range() {
        let schema = TestSchema::new();
        insert_core_counts(
            &schema,
            &[
                ("src1", 0, 2, 1),
                ("src1", 16, 0, 20),
                ("src1", 17, -1, 300),
                ("src1", 47, 0, 4_000),
                ("src1", 47, 1, 50_000),
            ],
        );
        assert_core_counts(&schema, "src1", true, &[(1, 50_000), (0, 4_020)]).await;
        assert_core_counts(&schema, "src1", false, &[(2, 1)]).await;
    }

    /// `channels` divides the totals in `stats`, so filling it changes nothing
    /// in the result, whatever the number of cores and with or without `time`.
    #[tokio::test]
    async fn statistics_ignores_channels() {
        let channel = |channel_vlan, packets| ChannelStatistics {
            input_port: "0000:3b:00.0".to_string(),
            channel_vlan,
            counts: [RawEventKind::Statistics, RawEventKind::Conn]
                .map(|kind| ChannelCount {
                    kind,
                    events: 5,
                    packets,
                    bytes: packets * 10,
                })
                .to_vec(),
        };
        let filled = vec![channel(Some(100), 40), channel(None, 60)];
        let sensors: [(&str, Vec<u32>); 2] = [("several", vec![0, 1, 47]), ("single", vec![0])];
        let mut results = Vec::new();
        for channels in [Vec::new(), filled] {
            let schema = TestSchema::new_with_ingest_sensors(&["single", "several"]);
            let store = schema.db.statistics_store().unwrap();
            for (sensor, cores) in &sensors {
                for &core in cores {
                    for second in [0, 1] {
                        let key = StorageKey::builder()
                            .start_key(sensor)
                            .mid_key(Some(core.to_be_bytes().to_vec()))
                            .end_key(FIXED_STATISTICS_TIMESTAMP_NANOS + second * 1_000_000_000)
                            .build()
                            .key();
                        let statistics = Statistics {
                            core,
                            period: 60,
                            stats: vec![
                                (RawEventKind::Statistics, 100, 1000),
                                (RawEventKind::Conn, 100, 1000),
                            ],
                            channels: channels.clone(),
                        };
                        store
                            .append(&key, &bincode::serialize(&statistics).unwrap())
                            .unwrap();
                    }
                }
            }
            for (time, seconds) in [
                ("", 1),
                (
                    ", time: { start: \"2024-03-04T05:06:07Z\", end: \"2024-03-04T05:06:09Z\" }",
                    2,
                ),
            ] {
                let query = format!(
                    "{{ statistics(sensors: [\"single\", \"several\"]{time}) {{
                        sensor stats {{ timestamp detail {{ protocol bps pps eps count size }} }}
                    }} }}"
                );
                let response = schema.execute(&query).await;
                assert!(response.errors.is_empty(), "{response:?}");
                let result = response.data.into_json().unwrap();
                // The order of the sensors and of the protocols is not defined.
                let mut result = result["statistics"].as_array().unwrap().clone();
                result.sort_by_key(|sensor| sensor["sensor"].to_string());
                assert_eq!(result.len(), sensors.len());
                for (sensor_result, (sensor, cores)) in result.iter_mut().zip(&sensors) {
                    assert_eq!(sensor_result["sensor"], *sensor);
                    let stats = sensor_result["stats"].as_array_mut().unwrap();
                    assert_eq!(stats.len(), seconds);
                    for stat in stats {
                        let details = stat["detail"].as_array_mut().unwrap();
                        details.sort_by_key(|detail| detail["protocol"].to_string());
                        assert_eq!(details.len(), 2);
                        for detail in details {
                            assert_eq!(detail["count"], (100 * cores.len()).to_string());
                            assert_eq!(detail["size"], (1000 * cores.len()).to_string());
                        }
                    }
                }
                results.push(result);
            }
        }
        assert_eq!(results[..2], results[2..]);
    }

    #[tokio::test]
    async fn statistics_reports_a_failed_core_lookup() {
        let (logs, _guard) = crate::test_bootroot::capture_logs();
        let schema = TestSchema::new();
        insert_core_counts(&schema, &[("src1", 0, 0, 1)]);
        schema.db.corrupt_cf_for_test("statistics").unwrap();

        let response = schema
            .execute("{ statistics(sensors: [\"src1\"]) { sensor } }")
            .await;
        assert_eq!(response.errors.len(), 1, "{response:?}");
        assert_eq!(response.errors[0].message, "failed to read statistics");
        let contents = logs.contents();
        assert!(
            contents.contains("Failed to read statistics error=Corruption"),
            "{contents}"
        );
    }

    #[test]
    fn statistics_decode_warning_counts_skips_on_drop() {
        let (logs, _guard) = crate::test_bootroot::capture_logs();
        let invalid = || {
            Err(bincode::deserialize::<Statistics>(b"invalid")
                .unwrap_err()
                .into())
        };
        let readable = Ok((
            Box::from(&b"key"[..]),
            Statistics {
                core: 3,
                period: 60,
                stats: vec![],
                channels: Vec::new(),
            },
        ));
        let mut iter = skip_statistics_decode_errors(
            vec![invalid(), invalid(), readable, invalid()].into_iter(),
            "sensor-a",
            3,
        );
        assert!(iter.next().unwrap().is_ok());
        drop(iter);
        let contents = logs.contents();
        assert_eq!(
            contents
                .matches("Failed to decode statistics records")
                .count(),
            1
        );
        assert!(contents.contains("sensor=sensor-a"), "{contents}");
        assert!(contents.contains("core=3"), "{contents}");
        assert!(contents.contains("skipped=2"), "{contents}");
    }

    #[tokio::test]
    async fn statistics_propagates_rocksdb_read_errors() {
        let (logs, _guard) = crate::test_bootroot::capture_logs();
        let dir = tempfile::tempdir().unwrap();
        let db = rocksdb::DB::open_default(dir.path()).unwrap();
        for after_readable in [false, true] {
            let mut records: Vec<anyhow::Result<crate::storage::KeyValue<Statistics>>> = Vec::new();
            if after_readable {
                records.push(Ok((
                    Box::from(FIXED_STATISTICS_TIMESTAMP_NANOS.to_be_bytes()),
                    Statistics {
                        core: 0,
                        period: 60,
                        stats: vec![],
                        channels: Vec::new(),
                    },
                )));
            }
            // A decoding error is skipped, but the following RocksDB error must reach the caller.
            records.push(Err(bincode::deserialize::<Statistics>(b"invalid")
                .unwrap_err()
                .into()));
            // RocksDB rejects persisted-only reads for iterators with a read error.
            let mut options = rocksdb::ReadOptions::default();
            options.set_read_tier(rocksdb::ReadTier::Persisted);
            let failed_iter = crate::storage::BoundaryIter::<Statistics>::new(
                db.iterator_opt(rocksdb::IteratorMode::Start, options),
            );
            let mut iters = vec![
                skip_statistics_decode_errors(records.into_iter().chain(failed_iter), "src1", 0)
                    .peekable(),
            ];
            let allowed = STATS_ALLOWED_KINDS.into_iter().collect();
            let error = gen_statistics(&mut iters, "src1", false, &allowed, None)
                .await
                .unwrap_err();
            assert_eq!(error.message, "failed to read statistics");
            assert!(logs.contents().contains("not yet supported in iterators"));
        }
    }

    #[tokio::test]
    async fn gen_statistics_latest_does_not_read_older_records() {
        let record = || {
            Ok((
                Box::from(FIXED_STATISTICS_TIMESTAMP_NANOS.to_be_bytes()),
                Statistics {
                    core: 0,
                    period: 60,
                    stats: vec![(RawEventKind::Statistics, 60, 120)],
                    channels: Vec::new(),
                },
            ))
        };
        let mut iters = (0..2)
            .map(|_| {
                vec![record(), Err(anyhow::anyhow!("older read failed"))]
                    .into_iter()
                    .peekable()
            })
            .collect();
        let allowed = STATS_ALLOWED_KINDS.into_iter().collect();

        let stats = gen_statistics(&mut iters, "src1", true, &allowed, None)
            .await
            .unwrap();
        assert_eq!(stats.stats.len(), 1);
        assert_eq!(stats.stats[0].detail[0].count, Some(StringNumberU64(120)));
        assert_eq!(stats.stats[0].detail[0].size, Some(StringNumberU64(240)));
    }

    #[tokio::test]
    async fn gen_statistics_handles_empty_iters() {
        let mut stats_iters = Vec::<
            std::iter::Peekable<
                std::iter::Empty<anyhow::Result<crate::storage::KeyValue<Statistics>>>,
            >,
        >::new();
        let allowed_raw_event_kinds = STATS_ALLOWED_KINDS.into_iter().collect::<HashSet<_>>();

        let stats = gen_statistics(
            &mut stats_iters,
            "src1",
            false,
            &allowed_raw_event_kinds,
            None,
        )
        .await
        .expect("gen_statistics should succeed with empty iter");

        assert!(stats.stats.is_empty());
    }

    #[tokio::test]
    async fn gen_statistics_advances_iter_with_multiple_entries() {
        let schema = TestSchema::new();
        let store = schema.db.statistics_store().unwrap();
        let ts1 = 1_702_272_560;
        let ts2 = 1_702_272_561;

        insert_statistics_raw_event_kind(
            &store,
            ts1,
            "src1",
            0,
            60,
            RawEventKind::Statistics,
            60,
            120,
        );
        insert_statistics_raw_event_kind(
            &store,
            ts2,
            "src1",
            0,
            60,
            RawEventKind::Statistics,
            60,
            120,
        );

        let iter = get_statistics_iter(&store, 0, "src1", None).await;
        let mut stats_iters = vec![iter];
        let allowed_raw_event_kinds = STATS_ALLOWED_KINDS.into_iter().collect::<HashSet<_>>();

        let stats = gen_statistics(
            &mut stats_iters,
            "src1",
            false,
            &allowed_raw_event_kinds,
            None,
        )
        .await
        .expect("gen_statistics should succeed");

        let expected_timestamps = [ts2, ts1];
        assert_eq!(stats.stats.len(), expected_timestamps.len());

        for (idx, expected_ts) in expected_timestamps.iter().enumerate() {
            let info = &stats.stats[idx];
            assert_eq!(info.timestamp.0, *expected_ts);
            assert_eq!(info.detail.len(), 1);
            let detail = &info.detail[0];
            assert_eq!(detail.protocol, "Statistics");
            assert_eq!(detail.bps, Some(16.0));
            assert_eq!(detail.pps, Some(1.0));
            assert!(detail.eps.is_none());
            assert_eq!(detail.count, Some(StringNumberU64(60)));
            assert_eq!(detail.size, Some(StringNumberU64(120)));
        }
    }

    #[tokio::test]
    async fn gen_statistics_checks_aggregation_and_calculates_large_rates() {
        for (first, second, expected_error) in [
            ((u64::MAX - 1, 0), (1, 0), None),
            ((0, u64::MAX - 1), (0, 1), None),
            ((u64::MAX, 0), (1, 0), Some("count overflow")),
            ((0, u64::MAX), (0, 1), Some("size overflow")),
            ((1, 1_u64 << 61), (1, 0), None),
            ((1, 1), (1, 1), None),
        ] {
            let schema = TestSchema::new();
            let store = schema.db.statistics_store().unwrap();
            for (core, (count, size)) in [first, second].into_iter().enumerate() {
                insert_statistics_raw_event_kind(
                    &store,
                    1_702_272_560,
                    "src1",
                    u32::try_from(core).unwrap(),
                    3,
                    RawEventKind::Statistics,
                    count,
                    size,
                );
            }
            let mut iters = Vec::new();
            for core in 0..2 {
                iters.push(get_statistics_iter(&store, core, "src1", None).await);
            }
            let allowed = STATS_ALLOWED_KINDS.into_iter().collect::<HashSet<_>>();
            let result = gen_statistics(&mut iters, "src1", false, &allowed, None).await;
            if let Some(message) = expected_error {
                assert!(result.unwrap_err().message.contains(message));
            } else {
                let stats = result.expect("aggregation should succeed");
                let detail = &stats.stats[0].detail[0];
                assert_eq!(detail.count, Some(StringNumberU64(first.0 + second.0)));
                assert_eq!(detail.size, Some(StringNumberU64(first.1 + second.1)));
                if first == (1, 1_u64 << 61) {
                    assert_eq!(detail.bps, Some(18_446_744_073_709_551_616.0 / 3.0));
                } else if first == (1, 1) {
                    assert_eq!(detail.bps, Some(5.33));
                    assert_eq!(detail.pps, Some(0.67));
                }
            }
        }
    }

    #[tokio::test]
    async fn statistics_returns_graphql_errors_on_aggregation_overflow() {
        for (first, second, expected_error) in [
            ((u64::MAX, 0), (1, 0), "count overflow"),
            ((0, u64::MAX), (0, 1), "size overflow"),
        ] {
            let schema = TestSchema::new();
            let store = schema.db.statistics_store().unwrap();
            for (core, (count, size)) in [first, second].into_iter().enumerate() {
                insert_statistics_raw_event_kind(
                    &store,
                    FIXED_STATISTICS_TIMESTAMP_NANOS,
                    "src1",
                    u32::try_from(core).unwrap(),
                    60,
                    RawEventKind::Statistics,
                    count,
                    size,
                );
            }

            let response = schema
                .execute("{ statistics(sensors: [\"src1\"]) { sensor } }")
                .await;
            assert_eq!(response.errors.len(), 1, "{response:?}");
            assert!(response.errors[0].message.contains(expected_error));
            assert!(response.data.into_json().unwrap().is_null());
        }
    }

    #[test]
    fn convert_to_stats_allowed_type_rejects_invalid() {
        let res = convert_to_stats_allowed_type("not-a-protocol");
        assert!(res.is_err());
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_statistics_raw_event_kind(
        store: &RawEventStore<Statistics>,
        timestamp: i64,
        sensor: &str,
        core: u32,
        period: u16,
        kind: RawEventKind,
        count: u64,
        size: u64,
    ) {
        let mut key = Vec::with_capacity(sensor.len() + 1 + std::mem::size_of::<i64>());
        key.extend_from_slice(sensor.as_bytes());
        key.push(0);
        key.extend_from_slice(&core.to_be_bytes());
        key.push(0);
        key.extend_from_slice(&timestamp.to_be_bytes());

        let msg = Statistics {
            core,
            period,
            stats: vec![(kind, count, size)],
            channels: Vec::new(),
        };
        let msg = bincode::serialize(&msg).unwrap();
        store.append(&key, &msg).unwrap();
    }

    #[tokio::test]
    #[cfg(feature = "cluster")]
    async fn test_statistics_giganto_cluster() {
        // given
        let query = r#"
        {
            statistics(
                sensors: ["src 2"]
            ) {
                sensor,
                stats {
                    detail {
                        protocol,
                        bps,
                        pps,
                        count,
                        size,
                    }
                }
            }
        }"#;

        let mut peer_server = mockito::Server::new_async().await;
        let peer_response_mock_data = r#"
        {
            "data": {
                "statistics": [
                    {
                        "sensor": "src 2",
                        "stats": [
                            {
                                "timestamp": "1702272566",
                                "undivided": false,
                                "detail": [
                                    {
                                        "protocol": "Statistics",
                                        "bps": 24000000.0,
                                        "pps": 10000.0,
                                        "eps": 12413.1,
                                        "count": "6000000",
                                        "size": "1800000000"
                                    }
                                ]
                            }
                        ]
                    }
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

        // when
        let res = schema.execute(query).await;

        // then
        assert_eq!(
            res.data.to_string(),
            "{statistics: [{sensor: \"src 2\", stats: [{detail: [{protocol: \"Statistics\", bps: 24000000.0, pps: 10000.0, count: \"6000000\", size: \"1800000000\"}]}]}]}"
        );

        mock.assert_async().await;
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    #[cfg(feature = "cluster")]
    async fn test_statistics_giganto_cluster_combined() {
        // given
        let query = r#"
        {
            statistics(
                sensors: ["src 2", "src2", "ingest src 2", "src 1"]
            ) {
                sensor,
                stats {
                    timestamp
                    detail {
                        protocol,
                        bps,
                        pps,
                        count,
                        size,
                    }
                }
            }
        }"#;

        let mut peer_server = mockito::Server::new_async().await;
        let peer_response_mock_data = r#"
        {
            "data": {
                "statistics": [
                    {
                        "sensor": "src2",
                        "stats": [
                            {
                                "timestamp": "1702272560",
                                "undivided": false,
                                "detail": [
                                    {
                                        "protocol": "Statistics",
                                        "bps": 24000000.0,
                                        "pps": 10000.0,
                                        "eps": 12413.1,
                                        "count": "6000000",
                                        "size": "1800000000"
                                    }
                                ]
                            }
                        ]
                    },
                    {
                        "sensor": "ingest src 2",
                        "stats": [
                            {
                                "timestamp": "1702272560",
                                "undivided": false,
                                "detail": [
                                    {
                                        "protocol": "Statistics",
                                        "bps": 24000000.0,
                                        "pps": 10000.0,
                                        "eps": 12413.1,
                                        "count": "6000000",
                                        "size": "1800000000"
                                    }
                                ]
                            }
                        ]
                    },
                    {
                        "sensor": "src 2",
                        "stats": [
                            {
                                "timestamp": "1702272560",
                                "undivided": false,
                                "detail": [
                                    {
                                        "protocol": "Statistics",
                                        "bps": 24000000.0,
                                        "pps": 10000.0,
                                        "eps": 12413.1,
                                        "count": "6000000",
                                        "size": "1800000000"
                                    }
                                ]
                            }
                        ]
                    }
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

        let store = schema.db.statistics_store().unwrap();
        let timestamp: i64 = 1_702_272_560;

        insert_statistics_raw_event_kind(
            &store,
            timestamp,
            "src 1",
            0,
            600,
            RawEventKind::Statistics,
            1_000_000,
            300_000_000,
        );
        insert_statistics_raw_event_kind(
            &store,
            timestamp,
            "src 1",
            1,
            600,
            RawEventKind::Statistics,
            2_000_000,
            600_000_000,
        );
        insert_statistics_raw_event_kind(
            &store,
            timestamp,
            "src 1",
            2,
            600,
            RawEventKind::Statistics,
            3_000_000,
            900_000_000,
        );

        // when
        let res = schema.execute(query).await;

        // then
        assert_eq!(
            res.data.to_string(),
            "{statistics: [{sensor: \"src2\", stats: [{timestamp: \"1702272560\", detail: \
            [{protocol: \"Statistics\", bps: 24000000.0, pps: 10000.0, count: \"6000000\", \
            size: \"1800000000\"}]}]}, {sensor: \"ingest src 2\", stats: [{timestamp: \
            \"1702272560\", detail: [{protocol: \"Statistics\", bps: 24000000.0, pps: 10000.0, \
            count: \"6000000\", size: \"1800000000\"}]}]}, {sensor: \"src 2\", stats: \
            [{timestamp: \"1702272560\", detail: [{protocol: \"Statistics\", bps: 24000000.0, \
            pps: 10000.0, count: \"6000000\", size: \"1800000000\"}]}]}, {sensor: \"src 1\", \
            stats: [{timestamp: \"1702272560\", detail: [{protocol: \"Statistics\", \
            bps: 24000000.0, pps: 10000.0, count: \"6000000\", size: \"1800000000\"}]}]}]}"
        );

        mock.assert_async().await;
    }

    #[cfg(all(test, feature = "storage_diagnostics"))]
    #[test]
    fn protocol_cf_name_matches_raw_data_column_families() {
        use std::collections::HashSet;

        use super::Protocol;
        use crate::storage::RAW_DATA_COLUMN_FAMILY_NAMES;

        let cf_names: HashSet<&str> = RAW_DATA_COLUMN_FAMILY_NAMES.iter().copied().collect();
        let protocols = [
            Protocol::Session,
            Protocol::Dns,
            Protocol::MalformedDns,
            Protocol::Http,
            Protocol::Rdp,
            Protocol::Smtp,
            Protocol::Ntlm,
            Protocol::Kerberos,
            Protocol::Ssh,
            Protocol::DceRpc,
            Protocol::Ftp,
            Protocol::Mqtt,
            Protocol::Ldap,
            Protocol::Tls,
            Protocol::Smb,
            Protocol::Nfs,
            Protocol::Bootp,
            Protocol::Dhcp,
            Protocol::Radius,
            Protocol::Icmp,
            Protocol::Arp,
            Protocol::TcpSyn,
            Protocol::Dhcpv6,
            Protocol::Mdns,
            Protocol::Llmnr,
            Protocol::Nbns,
            Protocol::Ssdp,
            Protocol::Ndp,
        ];

        for protocol in protocols {
            let cf_name = protocol.cf_name();
            assert!(
                cf_names.contains(cf_name),
                "Protocol {protocol:?} maps to {cf_name:?}, which is not in \
                 RAW_DATA_COLUMN_FAMILY_NAMES"
            );
        }

        assert_eq!(Protocol::DceRpc.cf_name(), "dce rpc");
        assert_eq!(Protocol::MalformedDns.cf_name(), "malformed_dns");
    }

    #[cfg(all(test, feature = "storage_diagnostics"))]
    #[tokio::test]
    async fn test_count_by_protocol_empty_db() {
        let schema = TestSchema::new();

        let query = r"
            query {
                countByProtocol(protocol: SESSION)
            }";

        let res = schema.execute(query).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);

        let json = serde_json::to_value(&res.data).unwrap();
        let count_result = json
            .get("countByProtocol")
            .and_then(serde_json::Value::as_str)
            .expect("countByProtocol should be a string");

        assert_eq!(count_result, "0", "SESSION on empty DB must be 0");

        let query = r"
            query {
                countByProtocol(protocol: DNS)
            }";

        let res = schema.execute(query).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);

        let json = serde_json::to_value(&res.data).unwrap();
        let count_result = json
            .get("countByProtocol")
            .and_then(serde_json::Value::as_str)
            .expect("countByProtocol should be a string");

        assert_eq!(count_result, "0", "DNS on empty DB must be 0");

        let query = r"
            query {
                countByProtocol(protocol: HTTP)
            }
        ";

        let res = schema.execute(query).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);

        let json = serde_json::to_value(&res.data).unwrap();
        let count_result = json
            .get("countByProtocol")
            .and_then(serde_json::Value::as_str)
            .expect("countByProtocol should be a string");

        assert_eq!(count_result, "0", "HTTP on empty DB must be 0");

        let query = r"
            query {
                countByProtocol(protocol: DCE_RPC)
            }
        ";

        let res = schema.execute(query).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);

        let json = serde_json::to_value(&res.data).unwrap();
        let count_result = json
            .get("countByProtocol")
            .and_then(serde_json::Value::as_str)
            .expect("countByProtocol should be a string");

        assert_eq!(count_result, "0", "DCE_RPC on empty DB must be 0");
    }

    #[cfg(all(test, feature = "storage_diagnostics"))]
    #[tokio::test]
    async fn test_count_by_protocol_basic() {
        let schema = TestSchema::new();

        let conn_store = schema.db.conn_store().unwrap();
        let dns_store = schema.db.dns_store().unwrap();
        let http_store = schema.db.http_store().unwrap();

        // Insert into each CF:
        //   SESSION -> 5 events
        //   DNS     -> 7 events
        //   HTTP    -> 9 events
        for i in 0..5 {
            let sensor = format!("sensor{i}");
            insert_conn_raw_event(&conn_store, &sensor, FIXED_STATISTICS_TIMESTAMP_NANOS + i);
        }

        for i in 0..7 {
            let sensor = format!("sensor{i}");
            insert_dns_raw_event(&dns_store, &sensor, FIXED_STATISTICS_TIMESTAMP_NANOS + i);
        }

        for i in 0..9 {
            let sensor = format!("sensor{i}");
            insert_http_raw_event(&http_store, &sensor, FIXED_STATISTICS_TIMESTAMP_NANOS + i);
        }

        let query = r"
            query {
                countByProtocol(protocol: SESSION)
            }";

        let res = schema.execute(query).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        let json = serde_json::to_value(&res.data).unwrap();
        let count_result = json
            .get("countByProtocol")
            .and_then(serde_json::Value::as_str)
            .expect("countByProtocol should be a string");
        assert_eq!(count_result, "5", "SESSION count must be 5");

        let query = r"
            query {
                countByProtocol(protocol: DNS)
            }";

        let res = schema.execute(query).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        let json = serde_json::to_value(&res.data).unwrap();
        let count_result = json
            .get("countByProtocol")
            .and_then(serde_json::Value::as_str)
            .expect("countByProtocol should be a string");
        assert_eq!(count_result, "7", "DNS count must be 7");

        let query = r"
            query {
                countByProtocol(protocol: HTTP)
            }";

        let res = schema.execute(query).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        let json = serde_json::to_value(&res.data).unwrap();
        let count_result = json
            .get("countByProtocol")
            .and_then(serde_json::Value::as_str)
            .expect("countByProtocol should be a string");
        assert_eq!(count_result, "9", "HTTP count must be 9");
    }
    #[tokio::test]
    async fn statistics_with_tcp_syn_counts() {
        let schema = TestSchema::new();
        let store = schema.db.statistics_store().unwrap();
        let timestamp = FIXED_STATISTICS_TIMESTAMP_NANOS;
        insert_statistics_raw_event_kind(
            &store,
            timestamp,
            "src1",
            0,
            60,
            RawEventKind::TcpSyn,
            120,
            0,
        );

        let query = r#"
        {
            statistics(
                sensors: ["src1"]
                time: { start: "2024-03-04T05:06:00Z", end: "2024-03-04T05:06:10Z" }
                protocols: ["tcp_syn"]
            ) {
                stats {
                    detail {
                        protocol
                        bps
                        pps
                        eps
                        count
                        size
                    }
                }
            }
        }"#;
        let res = schema.execute(query).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        let res_json = res.data.into_json().unwrap();
        let detail = &res_json["statistics"][0]["stats"][0]["detail"][0];
        assert_eq!(detail["protocol"].as_str().unwrap(), "TcpSyn");
        assert!(detail["bps"].is_null());
        assert!(detail["pps"].is_null());
        assert_eq!(detail["eps"], 2.0);
        assert_eq!(detail["count"].as_str().unwrap(), "120");
        assert_eq!(detail["size"].as_str().unwrap(), "0");
    }
    #[tokio::test]
    async fn statistics_with_mdns_counts() {
        let schema = TestSchema::new();
        let store = schema.db.statistics_store().unwrap();
        let timestamp = FIXED_STATISTICS_TIMESTAMP_NANOS;
        insert_statistics_raw_event_kind(
            &store,
            timestamp,
            "src1",
            0,
            60,
            RawEventKind::Mdns,
            120,
            0,
        );

        let query = r#"
        {
            statistics(
                sensors: ["src1"]
                time: { start: "2024-03-04T05:06:00Z", end: "2024-03-04T05:06:10Z" }
                protocols: ["mdns"]
            ) {
                stats {
                    detail {
                        protocol
                        bps
                        pps
                        eps
                        count
                        size
                    }
                }
            }
        }"#;
        let res = schema.execute(query).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        let res_json = res.data.into_json().unwrap();
        let detail = &res_json["statistics"][0]["stats"][0]["detail"][0];
        assert_eq!(detail["protocol"].as_str().unwrap(), "Mdns");
        assert!(detail["bps"].is_null());
        assert!(detail["pps"].is_null());
        assert_eq!(detail["eps"], 2.0);
        assert_eq!(detail["count"].as_str().unwrap(), "120");
        assert_eq!(detail["size"].as_str().unwrap(), "0");
    }

    #[tokio::test]
    async fn statistics_with_nbns_counts() {
        let schema = TestSchema::new();
        let store = schema.db.statistics_store().unwrap();
        let timestamp = FIXED_STATISTICS_TIMESTAMP_NANOS;
        insert_statistics_raw_event_kind(
            &store,
            timestamp,
            "src1",
            0,
            60,
            RawEventKind::Nbns,
            120,
            0,
        );

        let query = r#"
        {
            statistics(
                sensors: ["src1"]
                time: { start: "2024-03-04T05:06:00Z", end: "2024-03-04T05:06:10Z" }
                protocols: ["nbns"]
            ) {
                stats {
                    detail {
                        protocol
                        bps
                        pps
                        eps
                        count
                        size
                    }
                }
            }
        }"#;
        let res = schema.execute(query).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        let res_json = res.data.into_json().unwrap();
        let detail = &res_json["statistics"][0]["stats"][0]["detail"][0];
        assert_eq!(detail["protocol"].as_str().unwrap(), "Nbns");
        assert!(detail["bps"].is_null());
        assert!(detail["pps"].is_null());
        assert_eq!(detail["eps"], 2.0);
        assert_eq!(detail["count"].as_str().unwrap(), "120");
        assert_eq!(detail["size"].as_str().unwrap(), "0");
    }

    #[tokio::test]
    async fn statistics_with_ssdp_counts() {
        let schema = TestSchema::new();
        let store = schema.db.statistics_store().unwrap();
        let timestamp = FIXED_STATISTICS_TIMESTAMP_NANOS;
        insert_statistics_raw_event_kind(
            &store,
            timestamp,
            "src1",
            0,
            60,
            RawEventKind::Ssdp,
            120,
            0,
        );

        let query = r#"
        {
            statistics(
                sensors: ["src1"]
                time: { start: "2024-03-04T05:06:00Z", end: "2024-03-04T05:06:10Z" }
                protocols: ["ssdp"]
            ) {
                stats {
                    detail {
                        protocol
                        bps
                        pps
                        eps
                        count
                        size
                    }
                }
            }
        }"#;
        let res = schema.execute(query).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        let res_json = res.data.into_json().unwrap();
        let detail = &res_json["statistics"][0]["stats"][0]["detail"][0];
        assert_eq!(detail["protocol"].as_str().unwrap(), "Ssdp");
        assert!(detail["bps"].is_null());
        assert!(detail["pps"].is_null());
        assert_eq!(detail["eps"], 2.0);
        assert_eq!(detail["count"].as_str().unwrap(), "120");
        assert_eq!(detail["size"].as_str().unwrap(), "0");
    }

    #[tokio::test]
    async fn statistics_with_ndp_counts() {
        let schema = TestSchema::new();
        insert_statistics_raw_event_kind(
            &schema.db.statistics_store().unwrap(),
            FIXED_STATISTICS_TIMESTAMP_NANOS,
            "src1",
            0,
            60,
            RawEventKind::Ndp,
            120,
            0,
        );
        for protocols in [r#"protocols: ["ndp"]"#, ""] {
            let query = format!(
                r#"{{ statistics(
                    sensors: ["src1"]
                    time: {{ start: "2024-03-04T05:06:00Z", end: "2024-03-04T05:06:10Z" }}
                    {protocols}
                ) {{ stats {{ detail {{ protocol bps pps eps count size }} }} }} }}"#
            );
            let res = schema.execute(&query).await;
            assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
            assert_eq!(
                res.data.into_json().unwrap(),
                serde_json::json!({"statistics": [{"stats": [{"detail": [{
                    "protocol": "Ndp", "bps": null, "pps": null, "eps": 2.0,
                    "count": "120", "size": "0"
                }]}]}]}),
                "{protocols}"
            );
        }
    }

    #[cfg(feature = "storage_diagnostics")]
    #[tokio::test]
    async fn count_by_protocol_counts_ndp() {
        let schema = TestSchema::new();
        let store = schema.db.ndp_store().unwrap();
        for time in 1..=3_i64 {
            let mut key = b"src1\0".to_vec();
            key.extend_from_slice(&time.to_be_bytes());
            store.append(&key, b"record").unwrap();
        }
        let res = schema.execute("{ countByProtocol(protocol: NDP) }").await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        assert_eq!(
            res.data.into_json().unwrap(),
            serde_json::json!({"countByProtocol": "3"})
        );
    }
    #[tokio::test]
    async fn statistics_with_llmnr_counts() {
        let schema = TestSchema::new();
        let store = schema.db.statistics_store().unwrap();
        let timestamp = FIXED_STATISTICS_TIMESTAMP_NANOS;
        insert_statistics_raw_event_kind(
            &store,
            timestamp,
            "src1",
            0,
            60,
            RawEventKind::Llmnr,
            120,
            0,
        );

        let query = r#"
        {
            statistics(
                sensors: ["src1"]
                time: { start: "2024-03-04T05:06:00Z", end: "2024-03-04T05:06:10Z" }
                protocols: ["llmnr"]
            ) {
                stats {
                    detail {
                        protocol
                        bps
                        pps
                        eps
                        count
                        size
                    }
                }
            }
        }"#;
        let res = schema.execute(query).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        let res_json = res.data.into_json().unwrap();
        let detail = &res_json["statistics"][0]["stats"][0]["detail"][0];
        assert_eq!(detail["protocol"].as_str().unwrap(), "Llmnr");
        assert!(detail["bps"].is_null());
        assert!(detail["pps"].is_null());
        assert_eq!(detail["eps"], 2.0);
        assert_eq!(detail["count"].as_str().unwrap(), "120");
        assert_eq!(detail["size"].as_str().unwrap(), "0");
    }

    #[tokio::test]
    async fn statistics_with_dhcpv6_counts() {
        let schema = TestSchema::new();
        let store = schema.db.statistics_store().unwrap();
        let timestamp = FIXED_STATISTICS_TIMESTAMP_NANOS;
        insert_statistics_raw_event_kind(
            &store,
            timestamp,
            "src1",
            0,
            60,
            RawEventKind::Dhcpv6,
            120,
            0,
        );

        let query = r#"
        {
            statistics(
                sensors: ["src1"]
                time: { start: "2024-03-04T05:06:00Z", end: "2024-03-04T05:06:10Z" }
                protocols: ["dhcpv6"]
            ) {
                stats {
                    detail {
                        protocol
                        bps
                        pps
                        eps
                        count
                        size
                    }
                }
            }
        }"#;
        let res = schema.execute(query).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        let res_json = res.data.into_json().unwrap();
        let detail = &res_json["statistics"][0]["stats"][0]["detail"][0];
        assert_eq!(detail["protocol"].as_str().unwrap(), "Dhcpv6");
        assert!(detail["bps"].is_null());
        assert!(detail["pps"].is_null());
        assert_eq!(detail["eps"], 2.0);
        assert_eq!(detail["count"].as_str().unwrap(), "120");
        assert_eq!(detail["size"].as_str().unwrap(), "0");
    }
}
