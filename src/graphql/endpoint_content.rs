//! Paged queries for endpoint AMSI scan content and ETW events.

#[cfg(test)]
pub(crate) mod tests;

use std::net::IpAddr;

use async_graphql::{Context, InputObject, Object, Result, SimpleObject, connection::Connection};
use giganto_client::ingest::log::{Amsi, Etw};
#[cfg(feature = "cluster")]
use giganto_proc_macro::ConvertGraphQLEdgesNode;
#[cfg(feature = "cluster")]
use graphql_client::GraphQLQuery;

#[cfg(feature = "cluster")]
use super::client::{
    cluster::impl_from_giganto_time_range_struct_for_graphql_client,
    derives::{
        EndpointAmsiRawEvents, EndpointEtwRawEvents, endpoint_amsi_raw_events,
        endpoint_etw_raw_events, endpoint_verdict_events,
    },
};
use super::{
    FromKeyValue, RawEventFilter, StringNumberU32, StringNumberU64, TimeRange,
    endpoint_header::{EndpointHeader, to_hex},
    endpoint_log::EndpointLogField,
    get_time_from_key, handle_paged_events, paged_events_in_cluster,
};
use crate::{
    comm::ingest::implement::EventFilter,
    datetime::DateTime,
    storage::{Database, KeyExtractor},
};

#[derive(Default)]
pub(super) struct EndpointContentQuery;

/// Filters stored endpoint AMSI records before pagination.
#[derive(InputObject)]
struct EndpointAmsiFilter {
    sensor: String,
    time: Option<TimeRange>,
    app_family: Option<String>,
    content_sha256: Option<String>,
    content_state: Option<String>,
}

impl KeyExtractor for EndpointAmsiFilter {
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

impl RawEventFilter for EndpointAmsiFilter {
    fn check_record<T: EventFilter>(&self, _key: &[u8], record: &T) -> bool {
        record.amsi().is_some_and(|record| {
            self.app_family
                .as_ref()
                .is_none_or(|value| record.app_family == *value)
                && self
                    .content_sha256
                    .as_ref()
                    .is_none_or(|value| record.content_sha256.eq_ignore_ascii_case(value))
                && self
                    .content_state
                    .as_ref()
                    .is_none_or(|value| record.content_state == *value)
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

/// A stored endpoint AMSI record.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    endpoint_verdict_events::EndpointVerdictEventsEndpointVerdictEventsEdgesNodeRecordOnEndpointAmsiEvent,
    endpoint_amsi_raw_events::EndpointAmsiRawEventsEndpointAmsiRawEventsEdgesNode
]))]
pub(super) struct EndpointAmsiEvent {
    time: DateTime,
    app_name: String,
    app_family: String,
    content_name: Option<String>,
    session: Option<StringNumberU64>,
    process_id: Option<StringNumberU32>,
    process_start_time: Option<DateTime>,
    process_image: Option<String>,
    user_sid: Option<String>,
    content_state: String,
    content_text: Option<String>,
    content_bytes: Option<String>,
    original_size: StringNumberU64,
    truncated: bool,
    content_sha256: String,
    stored_sha256: Option<String>,
    suppressed_count: Option<StringNumberU64>,
    provider_dropped: StringNumberU64,
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    endpoint: EndpointHeader,
}

impl FromKeyValue<Amsi> for EndpointAmsiEvent {
    fn from_key_value(key: &[u8], val: Amsi) -> Result<Self> {
        Ok(Self {
            time: get_time_from_key(key)?,
            app_name: val.app_name,
            app_family: val.app_family,
            content_name: val.content_name,
            session: val.session.map(Into::into),
            process_id: val.process_id.map(Into::into),
            process_start_time: val.process_start_time.map(DateTime::from_timestamp_nanos),
            process_image: val.process_image,
            user_sid: val.user_sid,
            content_state: val.content_state,
            content_text: val.content_text,
            content_bytes: val.content_bytes.as_deref().map(to_hex),
            original_size: val.original_size.into(),
            truncated: val.truncated,
            content_sha256: val.content_sha256,
            stored_sha256: val.stored_sha256,
            suppressed_count: val.suppressed_count.map(Into::into),
            provider_dropped: val.provider_dropped.into(),
            endpoint: val.endpoint.into(),
        })
    }
}

async fn handle_endpoint_amsi_raw_events(
    ctx: &Context<'_>,
    filter: EndpointAmsiFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
) -> Result<Connection<String, EndpointAmsiEvent>> {
    let store = ctx.data::<Database>()?.endpoint_amsi_store()?;
    handle_paged_events(store, filter, after, before, first, last).await
}

#[cfg(feature = "cluster")]
impl_from_giganto_time_range_struct_for_graphql_client!(endpoint_amsi_raw_events);

#[cfg(feature = "cluster")]
impl From<EndpointAmsiFilter> for endpoint_amsi_raw_events::EndpointAmsiFilter {
    fn from(filter: EndpointAmsiFilter) -> Self {
        Self {
            sensor: filter.sensor,
            time: filter.time.map(Into::into),
            app_family: filter.app_family,
            content_sha256: filter.content_sha256,
            content_state: filter.content_state,
        }
    }
}

/// Filters stored endpoint ETW records before pagination.
#[derive(InputObject)]
struct EndpointEtwFilter {
    sensor: String,
    time: Option<TimeRange>,
    provider: Option<String>,
    event_id: Option<i32>,
}

impl KeyExtractor for EndpointEtwFilter {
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

impl RawEventFilter for EndpointEtwFilter {
    fn check_record<T: EventFilter>(&self, _key: &[u8], record: &T) -> bool {
        record.etw().is_some_and(|record| {
            self.provider
                .as_ref()
                .is_none_or(|value| record.provider == *value)
                && self
                    .event_id
                    .is_none_or(|value| i32::from(record.event_id) == value)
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

/// A stored endpoint ETW record.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    endpoint_etw_raw_events::EndpointEtwRawEventsEndpointEtwRawEventsEdgesNode
]))]
struct EndpointEtwEvent {
    time: DateTime,
    provider: String,
    provider_guid: String,
    event_id: u16,
    version: u8,
    level: u8,
    opcode: u8,
    task: u16,
    keywords: StringNumberU64,
    process_id: StringNumberU32,
    thread_id: StringNumberU32,
    process_start_time: Option<DateTime>,
    process_image: Option<String>,
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    properties: Vec<EndpointLogField>,
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    endpoint: EndpointHeader,
}

impl FromKeyValue<Etw> for EndpointEtwEvent {
    fn from_key_value(key: &[u8], val: Etw) -> Result<Self> {
        Ok(Self {
            time: get_time_from_key(key)?,
            provider: val.provider,
            provider_guid: val.provider_guid.to_string(),
            event_id: val.event_id,
            version: val.version,
            level: val.level,
            opcode: val.opcode,
            task: val.task,
            keywords: val.keywords.into(),
            process_id: val.process_id.into(),
            thread_id: val.thread_id.into(),
            process_start_time: val.process_start_time.map(DateTime::from_timestamp_nanos),
            process_image: val.process_image,
            properties: val.properties.into_iter().map(Into::into).collect(),
            endpoint: val.endpoint.into(),
        })
    }
}

async fn handle_endpoint_etw_raw_events(
    ctx: &Context<'_>,
    filter: EndpointEtwFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
) -> Result<Connection<String, EndpointEtwEvent>> {
    let store = ctx.data::<Database>()?.endpoint_etw_store()?;
    handle_paged_events(store, filter, after, before, first, last).await
}

#[cfg(feature = "cluster")]
impl_from_giganto_time_range_struct_for_graphql_client!(endpoint_etw_raw_events);

#[cfg(feature = "cluster")]
impl From<EndpointEtwFilter> for endpoint_etw_raw_events::EndpointEtwFilter {
    fn from(filter: EndpointEtwFilter) -> Self {
        Self {
            sensor: filter.sensor,
            time: filter.time.map(Into::into),
            provider: filter.provider,
            event_id: filter.event_id.map(Into::into),
        }
    }
}

#[Object]
impl EndpointContentQuery {
    /// Returns the AMSI records stored for an endpoint.
    async fn endpoint_amsi_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: EndpointAmsiFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
    ) -> Result<Connection<String, EndpointAmsiEvent>> {
        let handler = handle_endpoint_amsi_raw_events;
        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            EndpointAmsiRawEvents,
            endpoint_amsi_raw_events::Variables,
            endpoint_amsi_raw_events::ResponseData,
            endpoint_amsi_raw_events
        )
    }
    /// Returns the ETW records stored for an endpoint.
    async fn endpoint_etw_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: EndpointEtwFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
    ) -> Result<Connection<String, EndpointEtwEvent>> {
        let handler = handle_endpoint_etw_raw_events;
        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            EndpointEtwRawEvents,
            endpoint_etw_raw_events::Variables,
            endpoint_etw_raw_events::ResponseData,
            endpoint_etw_raw_events
        )
    }
}
