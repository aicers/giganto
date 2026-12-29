#[cfg(test)]
mod tests;

use std::{fmt::Debug, net::IpAddr};

use anyhow::anyhow;
use async_graphql::{
    Context, InputObject, Object, Result, SimpleObject,
    connection::{Connection, query},
};
use giganto_client::ingest::log::{Log, OpLog};
#[cfg(feature = "cluster")]
use giganto_proc_macro::ConvertGraphQLEdgesNode;
#[cfg(feature = "cluster")]
use graphql_client::GraphQLQuery;

use super::{
    Engine, FromKeyValue, base64_engine, get_time_from_key, get_time_from_key_prefix,
    handle_paged_events, load_connection_by_prefix_timestamp_key, paged_events_in_cluster,
};
use crate::datetime::DateTime;
#[cfg(feature = "cluster")]
use crate::graphql::client::{
    cluster::impl_from_giganto_time_range_struct_for_graphql_client,
    derives::{LogRawEvents, log_raw_events},
};
use crate::{
    graphql::{RawEventFilter, TimeRange},
    storage::{Database, KeyExtractor, TimestampKeyExtractor},
};

#[derive(Default)]
pub(super) struct LogQuery;

#[allow(clippy::module_name_repetitions)]
#[derive(InputObject)]
pub struct LogFilter {
    time: Option<TimeRange>,
    sensor: String,
    kind: Option<String>,
}

impl KeyExtractor for LogFilter {
    fn get_start_key(&self) -> &str {
        &self.sensor
    }

    fn get_mid_key(&self) -> Option<Vec<u8>> {
        self.kind.as_ref().map(|kind| kind.as_bytes().to_vec())
    }

    fn get_range_end_key(&self) -> (Option<DateTime>, Option<DateTime>) {
        if let Some(time) = &self.time {
            (time.start, time.end)
        } else {
            (None, None)
        }
    }
}

impl RawEventFilter for LogFilter {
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

/// Filters for operational log queries.
///
/// String filters in this input use substring matching.
#[derive(InputObject)]
pub struct OpLogFilter {
    time: Option<TimeRange>,
    sensor: Option<String>,
    service_name: Option<String>,
    log_level: Option<String>,
    contents: Option<String>,
}

impl TimestampKeyExtractor for OpLogFilter {
    fn get_range_start_key(&self) -> (Option<DateTime>, Option<DateTime>) {
        if let Some(time) = &self.time {
            (time.start, time.end)
        } else {
            (None, None)
        }
    }
}

impl RawEventFilter for OpLogFilter {
    fn check(
        &self,
        _orig_addr: Option<IpAddr>,
        _resp_addr: Option<IpAddr>,
        _orig_port: Option<u16>,
        _resp_port: Option<u16>,
        log_level: Option<String>,
        log_contents: Option<String>,
        _text: Option<String>,
        sensor: Option<String>,
        _agent_id: Option<String>,
        service_name: Option<String>,
    ) -> Result<bool> {
        if let Some(filter_level) = &self.log_level {
            let log_level = if let Some(log_level) = log_level {
                filter_level != &log_level
            } else {
                false
            };
            if log_level {
                return Ok(false);
            }
        }
        if let Some(filter_str) = &self.contents {
            let contents = if let Some(contents) = log_contents {
                !contents.contains(filter_str)
            } else {
                false
            };
            if contents {
                return Ok(false);
            }
        }
        if let Some(filter_service_name) = &self.service_name {
            let is_service_name_mismatch = if let Some(service_name) = service_name {
                !service_name.contains(filter_service_name)
            } else {
                false
            };
            if is_service_name_mismatch {
                return Ok(false);
            }
        }
        if let Some(filter_sensor) = &self.sensor {
            let is_sensor_mismatch = if let Some(sensor) = sensor {
                !sensor.contains(filter_sensor)
            } else {
                false
            };
            if is_sensor_mismatch {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    log_raw_events::LogRawEventsLogRawEventsEdgesNode
]))]
struct LogRawEvent {
    time: DateTime,
    log: String,
}

impl FromKeyValue<Log> for LogRawEvent {
    fn from_key_value(key: &[u8], l: Log) -> Result<Self> {
        Ok(LogRawEvent {
            time: get_time_from_key(key)?,
            log: base64_engine.encode(l.log),
        })
    }
}

#[derive(SimpleObject, Debug)]
struct OpLogRawEvent {
    time: DateTime,
    level: String,
    contents: String,
    service_name: String,
    sensor: String,
}

impl FromKeyValue<OpLog> for OpLogRawEvent {
    fn from_key_value(key: &[u8], l: OpLog) -> Result<Self> {
        Ok(OpLogRawEvent {
            time: get_time_from_key_prefix(key)?,
            level: format!("{:?}", l.log_level),
            contents: l.contents,
            service_name: l.service_name,
            sensor: l.sensor,
        })
    }
}

async fn handle_log_raw_events(
    ctx: &Context<'_>,
    filter: LogFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
) -> Result<Connection<String, LogRawEvent>> {
    let db = ctx.data::<Database>()?;
    let store = db.log_store()?;

    handle_paged_events(store, filter, after, before, first, last).await
}

#[Object]
impl LogQuery {
    /// Returns raw log events for the given sensor.
    ///
    /// The filter must specify an event kind.
    ///
    /// # Errors
    ///
    /// Returns an error if no event kind is specified in the filter.
    async fn log_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: LogFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
    ) -> Result<Connection<String, LogRawEvent>> {
        if filter.kind.is_none() {
            return Err(anyhow!("log query failed: kind is required").into());
        }

        let handler = handle_log_raw_events;

        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            LogRawEvents,
            log_raw_events::Variables,
            log_raw_events::ResponseData,
            log_raw_events
        )
    }

    async fn op_log_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: OpLogFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
    ) -> Result<Connection<String, OpLogRawEvent>> {
        let db = ctx.data::<Database>()?;
        let store = db.op_log_store()?;
        query(
            after,
            before,
            first,
            last,
            |after, before, first, last| async move {
                load_connection_by_prefix_timestamp_key(&store, &filter, after, before, first, last)
                    .await
            },
        )
        .await
    }
}

#[cfg(feature = "cluster")]
macro_rules! impl_from_giganto_log_filter_for_graphql_client {
    ($($autogen_mod:ident),*) => {
        $(
            impl From<LogFilter> for $autogen_mod::LogFilter {
                fn from(filter: LogFilter) -> Self {
                    Self {
                        time:   filter.time.map(Into::into),
                        sensor: filter.sensor,
                        kind:   filter.kind,
                    }
                }
            }
        )*
    };
}

#[cfg(feature = "cluster")]
impl_from_giganto_time_range_struct_for_graphql_client!(log_raw_events);
#[cfg(feature = "cluster")]
impl_from_giganto_log_filter_for_graphql_client!(log_raw_events);
