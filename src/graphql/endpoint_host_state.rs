//! Queries for endpoint host state snapshots.

#[cfg(test)]
pub(crate) mod tests;

use std::net::IpAddr;

use anyhow::Context as _;
use async_graphql::{Context, InputObject, Object, Result, SimpleObject, connection::Connection};
use giganto_client::ingest::host_state::{HostState, HostStateKind, row_to_json};
#[cfg(feature = "cluster")]
use giganto_proc_macro::ConvertGraphQLEdgesNode;
#[cfg(feature = "cluster")]
use graphql_client::GraphQLQuery;

use super::{
    FromKeyValue, RawEventFilter, StringNumberU64, TimeRange, endpoint_header::EndpointHeader,
    get_time_from_key, handle_paged_events, paged_events_in_cluster,
};
#[cfg(feature = "cluster")]
use crate::graphql::client::{
    cluster::impl_from_giganto_time_range_struct_for_graphql_client,
    derives::{EndpointHostStateRawEvents, endpoint_host_state_raw_events},
};
use crate::{
    comm::ingest::implement::EventFilter,
    datetime::DateTime,
    storage::{Database, KeyExtractor},
};

#[derive(Default)]
pub(super) struct EndpointHostStateQuery;

// async-graphql's Enum derive emits an async resolve body without an await.
// Keep the workaround confined to this module until upstream issue 1832 is fixed.
#[allow(clippy::unused_async_trait_impl)]
mod snapshot_state {
    use async_graphql::Enum;

    /// The collection state of a host snapshot.
    #[derive(Enum, Copy, Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(rename_all = "SCREAMING_SNAKE_CASE")]
    pub(in crate::graphql) enum EndpointHostStateKind {
        Full,
        Unchanged,
        Failed,
    }
}

pub(super) use snapshot_state::EndpointHostStateKind;

impl From<&HostStateKind> for EndpointHostStateKind {
    fn from(state: &HostStateKind) -> Self {
        match state {
            HostStateKind::Full => Self::Full,
            HostStateKind::Unchanged => Self::Unchanged,
            HostStateKind::Failed => Self::Failed,
        }
    }
}

/// Filters host snapshots by their storage key and envelope.
#[derive(InputObject)]
struct EndpointHostStateFilter {
    sensor: String,
    time: Option<TimeRange>,
    kind: Option<i32>,
    state: Option<EndpointHostStateKind>,
}

impl KeyExtractor for EndpointHostStateFilter {
    fn get_start_key(&self) -> &str {
        &self.sensor
    }
    fn get_mid_key(&self) -> Option<Vec<u8>> {
        None
    }
    fn get_range_end_key(&self) -> (Option<DateTime>, Option<DateTime>) {
        self.time
            .as_ref()
            .map_or((None, None), |time| (time.start, time.end))
    }
}

impl RawEventFilter for EndpointHostStateFilter {
    fn check_record<T: EventFilter>(&self, record: &T) -> bool {
        record.host_state().is_some_and(|record| {
            self.kind.is_none_or(|kind| i32::from(record.kind) == kind)
                && self
                    .state
                    .is_none_or(|state| EndpointHostStateKind::from(&record.state) == state)
        })
    }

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

/// An endpoint's collection failure.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    endpoint_host_state_raw_events::EndpointHostStateRawEventsEndpointHostStateRawEventsEdgesNodeError
]))]
struct EndpointHostStateError {
    code: String,
    message: String,
}

/// A stored endpoint host state snapshot.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    endpoint_host_state_raw_events::EndpointHostStateRawEventsEndpointHostStateRawEventsEdgesNode
]))]
struct EndpointHostStateEvent {
    time: DateTime,
    kind: u16,
    snapshot: StringNumberU64,
    state: EndpointHostStateKind,
    part: u16,
    parts: u16,
    content_hash: Option<String>,
    same_as: Option<StringNumberU64>,
    partial: bool,
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    error: Option<EndpointHostStateError>,
    /// One JSON object per row, retaining the stored field order.
    rows: Vec<String>,
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    endpoint: EndpointHeader,
}

impl FromKeyValue<HostState> for EndpointHostStateEvent {
    fn from_key_value(key: &[u8], val: HostState) -> Result<Self> {
        Ok(Self {
            time: get_time_from_key(key)?,
            kind: val.kind,
            snapshot: val.snapshot.into(),
            state: (&val.state).into(),
            part: val.part,
            parts: val.parts,
            content_hash: val.content_hash,
            same_as: val.same_as.map(Into::into),
            partial: val.partial,
            error: val.error.map(|error| EndpointHostStateError {
                code: error.code,
                message: error.message,
            }),
            rows: val
                .rows
                .iter()
                .map(|row| {
                    row_to_json(row).with_context(|| {
                        format!("rendering host state row for snapshot {}", val.snapshot)
                    })
                })
                .collect::<std::result::Result<_, _>>()?,
            endpoint: val.endpoint.into(),
        })
    }
}

async fn handle_endpoint_host_state_raw_events(
    ctx: &Context<'_>,
    filter: EndpointHostStateFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
) -> Result<Connection<String, EndpointHostStateEvent>> {
    let store = ctx.data::<Database>()?.endpoint_host_state_store()?;
    handle_paged_events(store, filter, after, before, first, last).await
}

#[Object]
impl EndpointHostStateQuery {
    /// Returns the host state snapshots an endpoint sent.
    async fn endpoint_host_state_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: EndpointHostStateFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
    ) -> Result<Connection<String, EndpointHostStateEvent>> {
        let handler = handle_endpoint_host_state_raw_events;
        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            EndpointHostStateRawEvents,
            endpoint_host_state_raw_events::Variables,
            endpoint_host_state_raw_events::ResponseData,
            endpoint_host_state_raw_events
        )
    }
}

#[cfg(feature = "cluster")]
impl_from_giganto_time_range_struct_for_graphql_client!(endpoint_host_state_raw_events);

#[cfg(feature = "cluster")]
impl From<EndpointHostStateFilter> for endpoint_host_state_raw_events::EndpointHostStateFilter {
    fn from(filter: EndpointHostStateFilter) -> Self {
        Self {
            sensor: filter.sensor,
            time: filter.time.map(Into::into),
            kind: filter.kind.map(Into::into),
            state: filter.state,
        }
    }
}
