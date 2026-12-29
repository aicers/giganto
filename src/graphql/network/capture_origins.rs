//! The capture points a sensor has recently reported.

use std::{cmp::Reverse, collections::HashMap, num::NonZeroUsize};

use async_graphql::{Context, Result, SimpleObject};
use giganto_client::ingest::network::Conn;
use rocksdb::Direction;
use tracing::warn;

use super::{merged_read_error, scan::parse_scan_limit};
#[cfg(feature = "cluster")]
use crate::graphql::client::{
    cluster::{
        impl_from_giganto_time_range_struct_for_graphql_client, is_current_giganto_in_charge,
        peer_in_charge_graphql_addr, request_peer,
    },
    derives::{CaptureOrigins as CaptureOriginsQuery, capture_origins},
};
use crate::{
    datetime::DateTime,
    graphql::{TimeRange, get_time_from_key, validate_key_time_range},
    storage::{Database, StorageKey},
};

/// The capture points found in the `Conn` records of a sensor.
#[derive(SimpleObject, Debug, Default)]
pub(super) struct CaptureOrigins {
    /// Each distinct pair of input port and channel VLAN once, latest first.
    origins: Vec<CaptureOrigin>,
    /// `null` when the whole time range was scanned. Otherwise the scan stopped
    /// at `scanLimit`, and this is the storage-key time of the last record
    /// scanned.
    scanned_to: Option<DateTime>,
}

/// A point where a sensor captured traffic.
#[derive(SimpleObject, Debug)]
struct CaptureOrigin {
    /// Device name of the input port, empty when none.
    input_port: String,
    /// VLAN ID the sensor reads as a channel tag, or `null` when there is no
    /// channel tag.
    channel_vlan: Option<u16>,
    /// Latest storage-key time of a record captured there.
    last_seen: DateTime,
}

/// Lists the capture points of `sensor`, on the node in charge of it.
pub(super) async fn handle_capture_origins(
    ctx: &Context<'_>,
    sensor: String,
    time: TimeRange,
    scan_limit: i32,
) -> Result<CaptureOrigins> {
    let limit = parse_scan_limit(scan_limit)?;
    validate_key_time_range(Some(&time))?;
    #[cfg(feature = "cluster")]
    if !is_current_giganto_in_charge(ctx, &sensor).await {
        return request_capture_origins(ctx, sensor, time, scan_limit).await;
    }
    scan_capture_origins(ctx.data::<Database>()?, &sensor, &time, limit).await
}

/// Scans the `Conn` records of `sensor` from the latest one backward.
async fn scan_capture_origins(
    db: &Database,
    sensor: &str,
    time: &TimeRange,
    scan_limit: NonZeroUsize,
) -> Result<CaptureOrigins> {
    let prefix = StorageKey::builder().start_key(sensor).build().key();
    let mut records = crate::storage::read::read_step(|| {
        Ok::<_, async_graphql::Error>(db.conn_store()?.timestamp_range_read_iter(
            &prefix,
            time.start,
            time.end,
            None,
            Direction::Reverse,
            false,
        ))
    })
    .await?;
    let mut last_seen_by_origin = HashMap::new();
    let mut last_scanned = None;
    let mut scanned_to = None;
    let mut undecodable = 0_u32;
    let mut scanned = 0;
    while let Some(record) = crate::storage::read::read_step(|| records.next()).await {
        let (key, value) = record.map_err(|error| merged_read_error(&error))?;
        if key.len() < prefix.len() + crate::graphql::TIMESTAMP_SIZE {
            continue;
        }
        if scanned == scan_limit.get() {
            // This record is not scanned; it only shows that one is left.
            scanned_to = last_scanned;
            break;
        }
        scanned += 1;
        let time = get_time_from_key(&key)?;
        last_scanned = Some(time);
        let Ok(conn) = bincode::deserialize::<Conn>(&value) else {
            undecodable += 1;
            continue;
        };
        // The first record of a pair is its latest one.
        last_seen_by_origin
            .entry((conn.origin.input_port, conn.origin.channel_vlan))
            .or_insert(time);
    }
    if undecodable > 0 {
        warn!(kind = "Conn", %sensor, skipped = undecodable, "Failed to decode events");
    }
    let mut origins: Vec<_> = last_seen_by_origin
        .into_iter()
        .map(|((input_port, channel_vlan), last_seen)| CaptureOrigin {
            input_port,
            channel_vlan,
            last_seen,
        })
        .collect();
    origins.sort_unstable_by_key(|origin| Reverse(origin.last_seen));
    Ok(CaptureOrigins {
        origins,
        scanned_to,
    })
}

/// Asks the peer in charge of `sensor`, if there is one.
#[cfg(feature = "cluster")]
async fn request_capture_origins(
    ctx: &Context<'_>,
    sensor: String,
    time: TimeRange,
    scan_limit: i32,
) -> Result<CaptureOrigins> {
    use graphql_client::GraphQLQuery;

    let Some(peer_addr) = peer_in_charge_graphql_addr(ctx, &sensor).await else {
        return Ok(CaptureOrigins::default());
    };
    let request = CaptureOriginsQuery::build_query(capture_origins::Variables {
        sensor,
        time: time.into(),
        scan_limit: scan_limit.into(),
    });
    request_peer(
        ctx,
        peer_addr,
        request,
        |data: Option<capture_origins::ResponseData>| {
            data.map_or_else(
                || Ok(CaptureOrigins::default()),
                |data| data.capture_origins.try_into(),
            )
        },
    )
    .await?
}

#[cfg(feature = "cluster")]
impl_from_giganto_time_range_struct_for_graphql_client!(capture_origins);

#[cfg(feature = "cluster")]
impl TryFrom<capture_origins::CaptureOriginsCaptureOrigins> for CaptureOrigins {
    type Error = async_graphql::Error;

    fn try_from(response: capture_origins::CaptureOriginsCaptureOrigins) -> Result<Self> {
        let origins = response
            .origins
            .into_iter()
            .map(|origin| {
                Ok(CaptureOrigin {
                    input_port: origin.input_port,
                    channel_vlan: origin.channel_vlan.map(u16::try_from).transpose()?,
                    last_seen: origin.last_seen,
                })
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            origins,
            scanned_to: response.scanned_to,
        })
    }
}
