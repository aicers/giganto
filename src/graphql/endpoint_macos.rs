//! Paged queries for the records macOS endpoints send.

#[cfg(test)]
pub(crate) mod tests;

use std::net::IpAddr;

use async_graphql::{Context, InputObject, Object, Result, SimpleObject, connection::Connection};
use giganto_client::ingest::macos::{
    MacosEvent, MacosFile, MacosNetwork, MacosProcessExec, MacosProcessExit,
};
#[cfg(feature = "cluster")]
use giganto_proc_macro::ConvertGraphQLEdgesNode;
#[cfg(feature = "cluster")]
use graphql_client::GraphQLQuery;

#[cfg(feature = "cluster")]
use super::client::{
    cluster::impl_from_giganto_time_range_struct_for_graphql_client,
    derives::{
        EndpointMacosEventRawEvents, EndpointMacosFileRawEvents, EndpointMacosNetworkRawEvents,
        EndpointMacosProcessExecRawEvents, EndpointMacosProcessExitRawEvents,
        endpoint_macos_event_raw_events, endpoint_macos_file_raw_events,
        endpoint_macos_network_raw_events, endpoint_macos_process_exec_raw_events,
        endpoint_macos_process_exit_raw_events,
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
pub(super) struct EndpointMacosQuery;

/// Implements the storage key of a filter, which is the sensor and the time,
/// and its check of a record: `$accessor` returns the record when it is of the
/// queried kind, and `$condition` decides on it.
macro_rules! impl_macos_filter {
    ($filter:ty, $accessor:ident, |$this:ident, $record:ident| $condition:expr) => {
        impl KeyExtractor for $filter {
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

        impl RawEventFilter for $filter {
            fn check_record<T: EventFilter>(&self, _key: &[u8], record: &T) -> bool {
                let $this = self;
                record.$accessor().is_some_and(|$record| $condition)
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
    };
}

/// Returns whether `value` meets `condition`: every value does when there is
/// none, and an absent value meets no condition.
fn is_exactly(condition: Option<&String>, value: Option<&String>) -> bool {
    condition.is_none() || condition == value
}

/// Does what [`is_exactly`] does, ignoring ASCII case.
fn is_ignoring_case(condition: Option<&String>, value: Option<&String>) -> bool {
    condition
        .is_none_or(|condition| value.is_some_and(|value| value.eq_ignore_ascii_case(condition)))
}

/// Returns whether `value` equals `condition`. A condition outside the range of
/// the value equals none.
fn is_number(condition: Option<i32>, value: Option<u16>) -> bool {
    condition.is_none_or(|condition| value.map(i32::from) == Some(condition))
}

/// Returns whether `value` is the address `condition` spells, in whatever form.
fn is_address(condition: Option<&String>, value: Option<IpAddr>) -> bool {
    condition.is_none_or(|condition| {
        value.is_some_and(|value| condition.parse::<IpAddr>().is_ok_and(|ip| ip == value))
    })
}

/// Filters stored macOS endpoint process execution records before pagination.
///
/// A record matches when it meets every condition given. A record without a
/// value for a given condition does not match.
#[derive(InputObject)]
struct EndpointMacosProcessExecFilter {
    /// Sensor
    ///
    /// The endpoint ID the records are stored under.
    sensor: String,
    time: Option<TimeRange>,
    /// Image
    ///
    /// Returns records whose image is exactly this path (case-sensitive).
    image: Option<String>,
    /// SHA-256
    ///
    /// Returns records whose hash equals this value, ignoring ASCII case.
    sha256: Option<String>,
}

impl_macos_filter!(
    EndpointMacosProcessExecFilter,
    macos_process_exec,
    |filter, record| is_exactly(filter.image.as_ref(), record.image.as_ref())
        && is_ignoring_case(filter.sha256.as_ref(), record.sha256.as_ref())
);

/// A process execution or fork on a macOS endpoint.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    endpoint_macos_process_exec_raw_events::EndpointMacosProcessExecRawEventsEndpointMacosProcessExecRawEventsEdgesNode
]))]
struct EndpointMacosProcessExecEvent {
    /// Event Time
    ///
    /// The time the record is stored under.
    time: DateTime,
    /// Action
    ///
    /// `exec`, `fork`, or another value as sent.
    action: String,
    /// Process ID
    ///
    /// The ID of the process that was executed or forked.
    process_id: Option<StringNumberU32>,
    /// Image
    ///
    /// The path of the process's executable.
    image: Option<String>,
    /// Signing ID
    ///
    /// The signing identifier of the executable's code signature.
    signing_id: Option<String>,
    /// Team ID
    ///
    /// The team identifier of the executable's code signature.
    team_id: Option<String>,
    /// Platform Binary
    ///
    /// Whether the binary is part of macOS.
    platform_binary: Option<bool>,
    /// User ID
    ///
    /// The effective user ID of the process.
    user_id: Option<StringNumberU32>,
    /// User
    ///
    /// The name of the user `userId` identifies.
    user: Option<String>,
    /// Command Line
    ///
    /// The arguments joined with spaces.
    command_line: Option<String>,
    /// Arguments
    ///
    /// Empty when absent.
    args: Vec<String>,
    /// Arguments Truncated
    ///
    /// Whether the endpoint cut `args` or `commandLine`.
    args_truncated: Option<bool>,
    /// Current Directory
    current_directory: Option<String>,
    /// Script Path
    ///
    /// The script that was run through its shebang line.
    script_path: Option<String>,
    /// TTY
    tty: Option<String>,
    /// Code Directory Hash
    cdhash: Option<String>,
    /// SHA-256
    sha256: Option<String>,
    /// Quarantined
    ///
    /// Whether the executable carried the macOS quarantine attribute.
    quarantined: Option<bool>,
    /// Previous Process Key
    ///
    /// The key of the earlier execution under the same process ID, in lowercase
    /// hexadecimal.
    previous_process_key: Option<String>,
    /// Parent Process Key
    ///
    /// Lowercase hexadecimal.
    parent_process_key: Option<String>,
    /// Parent Process ID
    parent_process_id: Option<StringNumberU32>,
    /// Parent Image
    parent_image: Option<String>,
    /// Parent Command Line
    parent_command_line: Option<String>,
    /// Responsible Process Key
    ///
    /// Lowercase hexadecimal.
    responsible_process_key: Option<String>,
    /// Responsible Image
    responsible_image: Option<String>,
    /// Endpoint Header
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    endpoint: EndpointHeader,
}

impl FromKeyValue<MacosProcessExec> for EndpointMacosProcessExecEvent {
    fn from_key_value(key: &[u8], val: MacosProcessExec) -> Result<Self> {
        Ok(Self {
            time: get_time_from_key(key)?,
            action: val.action,
            process_id: val.process_id.map(Into::into),
            image: val.image,
            signing_id: val.signing_id,
            team_id: val.team_id,
            platform_binary: val.platform_binary,
            user_id: val.user_id.map(Into::into),
            user: val.user,
            command_line: val.command_line,
            args: val.args,
            args_truncated: val.args_truncated,
            current_directory: val.current_directory,
            script_path: val.script_path,
            tty: val.tty,
            cdhash: val.cdhash,
            sha256: val.sha256,
            quarantined: val.quarantined,
            previous_process_key: val.previous_process_key.as_deref().map(to_hex),
            parent_process_key: val.parent_process_key.as_deref().map(to_hex),
            parent_process_id: val.parent_process_id.map(Into::into),
            parent_image: val.parent_image,
            parent_command_line: val.parent_command_line,
            responsible_process_key: val.responsible_process_key.as_deref().map(to_hex),
            responsible_image: val.responsible_image,
            endpoint: val.endpoint.into(),
        })
    }
}

async fn handle_endpoint_macos_process_exec_raw_events(
    ctx: &Context<'_>,
    filter: EndpointMacosProcessExecFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
) -> Result<Connection<String, EndpointMacosProcessExecEvent>> {
    let store = ctx
        .data::<Database>()?
        .endpoint_macos_process_exec_store()?;
    handle_paged_events(store, filter, after, before, first, last).await
}

#[cfg(feature = "cluster")]
impl From<EndpointMacosProcessExecFilter>
    for endpoint_macos_process_exec_raw_events::EndpointMacosProcessExecFilter
{
    fn from(filter: EndpointMacosProcessExecFilter) -> Self {
        Self {
            sensor: filter.sensor,
            time: filter.time.map(Into::into),
            image: filter.image,
            sha256: filter.sha256,
        }
    }
}

/// Filters stored macOS endpoint process exit records before pagination.
#[derive(InputObject)]
struct EndpointMacosProcessExitFilter {
    /// Sensor
    ///
    /// The endpoint ID the records are stored under.
    sensor: String,
    time: Option<TimeRange>,
}

impl_macos_filter!(
    EndpointMacosProcessExitFilter,
    macos_process_exit,
    |_filter, _record| true
);

/// A process exit on a macOS endpoint.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    endpoint_macos_process_exit_raw_events::EndpointMacosProcessExitRawEventsEndpointMacosProcessExitRawEventsEdgesNode
]))]
struct EndpointMacosProcessExitEvent {
    /// Event Time
    ///
    /// The time the record is stored under.
    time: DateTime,
    /// Action
    ///
    /// `exit`, or another value as sent.
    action: String,
    /// Process ID
    ///
    /// The ID of the process that exited.
    process_id: Option<StringNumberU32>,
    /// Image
    ///
    /// The path of the process's executable.
    image: Option<String>,
    /// Signing ID
    ///
    /// The signing identifier of the executable's code signature.
    signing_id: Option<String>,
    /// Team ID
    ///
    /// The team identifier of the executable's code signature.
    team_id: Option<String>,
    /// Platform Binary
    ///
    /// Whether the binary is part of macOS.
    platform_binary: Option<bool>,
    /// User ID
    ///
    /// The effective user ID of the process.
    user_id: Option<StringNumberU32>,
    /// User
    ///
    /// The name of the user `userId` identifies.
    user: Option<String>,
    /// Exit Code
    exit_code: Option<i32>,
    /// Signal
    signal: Option<i32>,
    /// Endpoint Header
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    endpoint: EndpointHeader,
}

impl FromKeyValue<MacosProcessExit> for EndpointMacosProcessExitEvent {
    fn from_key_value(key: &[u8], val: MacosProcessExit) -> Result<Self> {
        Ok(Self {
            time: get_time_from_key(key)?,
            action: val.action,
            process_id: val.process_id.map(Into::into),
            image: val.image,
            signing_id: val.signing_id,
            team_id: val.team_id,
            platform_binary: val.platform_binary,
            user_id: val.user_id.map(Into::into),
            user: val.user,
            exit_code: val.exit_code,
            signal: val.signal,
            endpoint: val.endpoint.into(),
        })
    }
}

async fn handle_endpoint_macos_process_exit_raw_events(
    ctx: &Context<'_>,
    filter: EndpointMacosProcessExitFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
) -> Result<Connection<String, EndpointMacosProcessExitEvent>> {
    let store = ctx
        .data::<Database>()?
        .endpoint_macos_process_exit_store()?;
    handle_paged_events(store, filter, after, before, first, last).await
}

#[cfg(feature = "cluster")]
impl From<EndpointMacosProcessExitFilter>
    for endpoint_macos_process_exit_raw_events::EndpointMacosProcessExitFilter
{
    fn from(filter: EndpointMacosProcessExitFilter) -> Self {
        Self {
            sensor: filter.sensor,
            time: filter.time.map(Into::into),
        }
    }
}

/// Filters stored macOS endpoint file records before pagination.
///
/// A record matches when it meets every condition given. A record without a
/// value for a given condition does not match.
#[derive(InputObject)]
struct EndpointMacosFileFilter {
    /// Sensor
    ///
    /// The endpoint ID the records are stored under.
    sensor: String,
    time: Option<TimeRange>,
    /// Target Filename
    ///
    /// Returns records whose target file name is exactly this path
    /// (case-sensitive).
    target_filename: Option<String>,
}

impl_macos_filter!(EndpointMacosFileFilter, macos_file, |filter, record| {
    is_exactly(
        filter.target_filename.as_ref(),
        record.target_filename.as_ref(),
    )
});

/// A file creation, rename or deletion on a macOS endpoint.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    endpoint_macos_file_raw_events::EndpointMacosFileRawEventsEndpointMacosFileRawEventsEdgesNode
]))]
struct EndpointMacosFileEvent {
    /// Event Time
    ///
    /// The time the record is stored under.
    time: DateTime,
    /// Action
    ///
    /// `create`, `rename`, `delete`, or another value as sent.
    action: String,
    /// Process ID
    ///
    /// The ID of the process that touched the file.
    process_id: Option<StringNumberU32>,
    /// Image
    ///
    /// The path of the process's executable.
    image: Option<String>,
    /// Signing ID
    ///
    /// The signing identifier of the executable's code signature.
    signing_id: Option<String>,
    /// Team ID
    ///
    /// The team identifier of the executable's code signature.
    team_id: Option<String>,
    /// Platform Binary
    ///
    /// Whether the binary is part of macOS.
    platform_binary: Option<bool>,
    /// User ID
    ///
    /// The effective user ID of the process.
    user_id: Option<StringNumberU32>,
    /// User
    ///
    /// The name of the user `userId` identifies.
    user: Option<String>,
    /// Target Filename
    ///
    /// The file acted on; the new name for a rename.
    target_filename: Option<String>,
    /// Previous Filename
    ///
    /// The old name for a rename.
    previous_filename: Option<String>,
    /// Endpoint Header
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    endpoint: EndpointHeader,
}

impl FromKeyValue<MacosFile> for EndpointMacosFileEvent {
    fn from_key_value(key: &[u8], val: MacosFile) -> Result<Self> {
        Ok(Self {
            time: get_time_from_key(key)?,
            action: val.action,
            process_id: val.process_id.map(Into::into),
            image: val.image,
            signing_id: val.signing_id,
            team_id: val.team_id,
            platform_binary: val.platform_binary,
            user_id: val.user_id.map(Into::into),
            user: val.user,
            target_filename: val.target_filename,
            previous_filename: val.previous_filename,
            endpoint: val.endpoint.into(),
        })
    }
}

async fn handle_endpoint_macos_file_raw_events(
    ctx: &Context<'_>,
    filter: EndpointMacosFileFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
) -> Result<Connection<String, EndpointMacosFileEvent>> {
    let store = ctx.data::<Database>()?.endpoint_macos_file_store()?;
    handle_paged_events(store, filter, after, before, first, last).await
}

#[cfg(feature = "cluster")]
impl From<EndpointMacosFileFilter> for endpoint_macos_file_raw_events::EndpointMacosFileFilter {
    fn from(filter: EndpointMacosFileFilter) -> Self {
        Self {
            sensor: filter.sensor,
            time: filter.time.map(Into::into),
            target_filename: filter.target_filename,
        }
    }
}

/// Filters stored macOS endpoint network records before pagination.
///
/// A record matches when it meets every condition given. A record without a
/// value for a given condition does not match.
#[derive(InputObject)]
struct EndpointMacosNetworkFilter {
    /// Sensor
    ///
    /// The endpoint ID the records are stored under.
    sensor: String,
    time: Option<TimeRange>,
    /// Remote IP Address
    ///
    /// Returns records whose remote address is this address, however it is
    /// spelled. A value that is not an IP address is an error.
    #[graphql(validator(ip))]
    remote_ip: Option<String>,
    /// Remote Port
    ///
    /// Returns records whose remote port equals this value. A value outside
    /// 0 to 65535 matches no record.
    remote_port: Option<i32>,
    /// DNS Query
    ///
    /// Returns records whose DNS name equals this value, ignoring ASCII case.
    dns_query: Option<String>,
}

impl_macos_filter!(
    EndpointMacosNetworkFilter,
    macos_network,
    |filter, record| is_address(filter.remote_ip.as_ref(), record.remote_ip)
        && is_number(filter.remote_port, record.remote_port)
        && is_ignoring_case(filter.dns_query.as_ref(), record.dns_query.as_ref())
);

/// The start or end of a network flow on a macOS endpoint.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    endpoint_macos_network_raw_events::EndpointMacosNetworkRawEventsEndpointMacosNetworkRawEventsEdgesNode
]))]
struct EndpointMacosNetworkEvent {
    /// Event Time
    ///
    /// The time the record is stored under.
    time: DateTime,
    /// Action
    ///
    /// `connect`, `disconnect`, or another value as sent.
    action: String,
    /// Flow ID
    ///
    /// A lowercase hyphenated UUID, the same in the `connect` and `disconnect`
    /// records of one flow.
    flow_id: String,
    /// Process ID
    ///
    /// The ID of the process that owns the flow.
    process_id: Option<StringNumberU32>,
    /// Image
    ///
    /// The path of the process's executable.
    image: Option<String>,
    /// Signing ID
    ///
    /// The signing identifier of the executable's code signature.
    signing_id: Option<String>,
    /// Team ID
    ///
    /// The team identifier of the executable's code signature.
    team_id: Option<String>,
    /// Platform Binary
    ///
    /// Whether the binary is part of macOS.
    platform_binary: Option<bool>,
    /// User ID
    ///
    /// The effective user ID of the process.
    user_id: Option<StringNumberU32>,
    /// User
    ///
    /// The name of the user `userId` identifies.
    user: Option<String>,
    /// Via Process ID
    ///
    /// The ID of the process that opened the flow on behalf of the main process.
    via_process_id: Option<StringNumberU32>,
    /// Via Image
    ///
    /// The executable path of the process that opened the flow on behalf of the
    /// main process.
    via_image: Option<String>,
    /// Protocol
    ///
    /// The IP protocol number.
    protocol: Option<u8>,
    /// Initiated
    ///
    /// Whether this Mac opened the connection.
    initiated: Option<bool>,
    /// Local IP Address
    local_ip: Option<String>,
    /// Local Port
    local_port: Option<u16>,
    /// Remote IP Address
    remote_ip: Option<String>,
    /// Remote Port
    remote_port: Option<u16>,
    /// Remote Hostname
    remote_hostname: Option<String>,
    /// DNS Query
    dns_query: Option<String>,
    /// DNS Count
    ///
    /// The number of DNS flows merged into the record.
    dns_count: Option<StringNumberU32>,
    /// End Time
    ///
    /// The time the flow ended.
    ended_at: Option<DateTime>,
    /// Bytes In
    bytes_in: Option<StringNumberU64>,
    /// Bytes Out
    bytes_out: Option<StringNumberU64>,
    /// Endpoint Header
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    endpoint: EndpointHeader,
}

impl FromKeyValue<MacosNetwork> for EndpointMacosNetworkEvent {
    fn from_key_value(key: &[u8], val: MacosNetwork) -> Result<Self> {
        Ok(Self {
            time: get_time_from_key(key)?,
            action: val.action,
            flow_id: val.flow_id.to_string(),
            process_id: val.process_id.map(Into::into),
            image: val.image,
            signing_id: val.signing_id,
            team_id: val.team_id,
            platform_binary: val.platform_binary,
            user_id: val.user_id.map(Into::into),
            user: val.user,
            via_process_id: val.via_process_id.map(Into::into),
            via_image: val.via_image,
            protocol: val.protocol,
            initiated: val.initiated,
            local_ip: val.local_ip.map(|ip| ip.to_string()),
            local_port: val.local_port,
            remote_ip: val.remote_ip.map(|ip| ip.to_string()),
            remote_port: val.remote_port,
            remote_hostname: val.remote_hostname,
            dns_query: val.dns_query,
            dns_count: val.dns_count.map(Into::into),
            ended_at: val.ended_at.map(DateTime::from_timestamp_nanos),
            bytes_in: val.bytes_in.map(Into::into),
            bytes_out: val.bytes_out.map(Into::into),
            endpoint: val.endpoint.into(),
        })
    }
}

async fn handle_endpoint_macos_network_raw_events(
    ctx: &Context<'_>,
    filter: EndpointMacosNetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
) -> Result<Connection<String, EndpointMacosNetworkEvent>> {
    let store = ctx.data::<Database>()?.endpoint_macos_network_store()?;
    handle_paged_events(store, filter, after, before, first, last).await
}

#[cfg(feature = "cluster")]
impl From<EndpointMacosNetworkFilter>
    for endpoint_macos_network_raw_events::EndpointMacosNetworkFilter
{
    fn from(filter: EndpointMacosNetworkFilter) -> Self {
        Self {
            sensor: filter.sensor,
            time: filter.time.map(Into::into),
            remote_ip: filter.remote_ip,
            remote_port: filter.remote_port.map(Into::into),
            dns_query: filter.dns_query,
        }
    }
}

/// Filters the other macOS endpoint records before pagination.
///
/// A record matches when it meets every condition given. A record without a
/// value for a given condition does not match.
#[derive(InputObject)]
struct EndpointMacosEventFilter {
    /// Sensor
    ///
    /// The endpoint ID the records are stored under.
    sensor: String,
    time: Option<TimeRange>,
    /// Original Record Kind
    ///
    /// Returns records whose original record kind equals this value. A value
    /// outside 0 to 65535 matches no record.
    senta_kind: Option<i32>,
    /// Event
    ///
    /// Returns records whose event name is exactly this (case-sensitive).
    event: Option<String>,
}

impl_macos_filter!(
    EndpointMacosEventFilter,
    macos_event,
    |filter, record| is_number(filter.senta_kind, Some(record.senta_kind))
        && is_exactly(filter.event.as_ref(), Some(&record.event))
);

/// Another record a macOS endpoint sent: a mount, login, account, launch item, injection, library, security or
/// unified log event.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    endpoint_macos_event_raw_events::EndpointMacosEventRawEventsEndpointMacosEventRawEventsEdgesNode
]))]
struct EndpointMacosEventEvent {
    /// Event Time
    ///
    /// The time the record is stored under.
    time: DateTime,
    /// Original Record Kind
    ///
    /// 1204 mount, 1205 login, 1206 account, 1207 launch item, 1208 injection,
    /// 1209 library, 1210 security, 1211 unified log, or another value as sent.
    senta_kind: u16,
    /// Event
    ///
    /// The event name within `sentaKind`, as sent.
    event: String,
    /// Process ID
    ///
    /// The ID of the process that requested the action.
    process_id: Option<StringNumberU32>,
    /// Image
    ///
    /// The path of the process's executable.
    image: Option<String>,
    /// Signing ID
    ///
    /// The signing identifier of the executable's code signature.
    signing_id: Option<String>,
    /// Team ID
    ///
    /// The team identifier of the executable's code signature.
    team_id: Option<String>,
    /// Platform Binary
    ///
    /// Whether the binary is part of macOS.
    platform_binary: Option<bool>,
    /// User ID
    ///
    /// The effective user ID of the process.
    user_id: Option<StringNumberU32>,
    /// User
    ///
    /// The name of the user `userId` identifies.
    user: Option<String>,
    /// Submitter Image
    ///
    /// The system daemon that reported the event, when it is not the main process.
    submitter_image: Option<String>,
    /// Fields
    ///
    /// The event's own fields in stored order; a name may repeat. Empty when
    /// absent.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    fields: Vec<EndpointLogField>,
    /// Endpoint Header
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    endpoint: EndpointHeader,
}

impl FromKeyValue<MacosEvent> for EndpointMacosEventEvent {
    fn from_key_value(key: &[u8], val: MacosEvent) -> Result<Self> {
        Ok(Self {
            time: get_time_from_key(key)?,
            senta_kind: val.senta_kind,
            event: val.event,
            process_id: val.process_id.map(Into::into),
            image: val.image,
            signing_id: val.signing_id,
            team_id: val.team_id,
            platform_binary: val.platform_binary,
            user_id: val.user_id.map(Into::into),
            user: val.user,
            submitter_image: val.submitter_image,
            fields: val.fields.into_iter().map(Into::into).collect(),
            endpoint: val.endpoint.into(),
        })
    }
}

async fn handle_endpoint_macos_event_raw_events(
    ctx: &Context<'_>,
    filter: EndpointMacosEventFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
) -> Result<Connection<String, EndpointMacosEventEvent>> {
    let store = ctx.data::<Database>()?.endpoint_macos_event_store()?;
    handle_paged_events(store, filter, after, before, first, last).await
}

#[cfg(feature = "cluster")]
impl From<EndpointMacosEventFilter> for endpoint_macos_event_raw_events::EndpointMacosEventFilter {
    fn from(filter: EndpointMacosEventFilter) -> Self {
        Self {
            sensor: filter.sensor,
            time: filter.time.map(Into::into),
            senta_kind: filter.senta_kind.map(Into::into),
            event: filter.event,
        }
    }
}

#[cfg(feature = "cluster")]
impl_from_giganto_time_range_struct_for_graphql_client!(
    endpoint_macos_process_exec_raw_events,
    endpoint_macos_process_exit_raw_events,
    endpoint_macos_file_raw_events,
    endpoint_macos_network_raw_events,
    endpoint_macos_event_raw_events
);

#[Object]
impl EndpointMacosQuery {
    /// Returns the process executions and forks stored for a macOS endpoint.
    async fn endpoint_macos_process_exec_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: EndpointMacosProcessExecFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
    ) -> Result<Connection<String, EndpointMacosProcessExecEvent>> {
        let handler = handle_endpoint_macos_process_exec_raw_events;
        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            EndpointMacosProcessExecRawEvents,
            endpoint_macos_process_exec_raw_events::Variables,
            endpoint_macos_process_exec_raw_events::ResponseData,
            endpoint_macos_process_exec_raw_events
        )
    }

    /// Returns the process exits stored for a macOS endpoint.
    async fn endpoint_macos_process_exit_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: EndpointMacosProcessExitFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
    ) -> Result<Connection<String, EndpointMacosProcessExitEvent>> {
        let handler = handle_endpoint_macos_process_exit_raw_events;
        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            EndpointMacosProcessExitRawEvents,
            endpoint_macos_process_exit_raw_events::Variables,
            endpoint_macos_process_exit_raw_events::ResponseData,
            endpoint_macos_process_exit_raw_events
        )
    }

    /// Returns the file creations, renames and deletions stored for a macOS endpoint.
    async fn endpoint_macos_file_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: EndpointMacosFileFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
    ) -> Result<Connection<String, EndpointMacosFileEvent>> {
        let handler = handle_endpoint_macos_file_raw_events;
        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            EndpointMacosFileRawEvents,
            endpoint_macos_file_raw_events::Variables,
            endpoint_macos_file_raw_events::ResponseData,
            endpoint_macos_file_raw_events
        )
    }

    /// Returns the network flow records stored for a macOS endpoint.
    async fn endpoint_macos_network_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: EndpointMacosNetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
    ) -> Result<Connection<String, EndpointMacosNetworkEvent>> {
        let handler = handle_endpoint_macos_network_raw_events;
        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            EndpointMacosNetworkRawEvents,
            endpoint_macos_network_raw_events::Variables,
            endpoint_macos_network_raw_events::ResponseData,
            endpoint_macos_network_raw_events
        )
    }

    /// Returns the mount, login, account, launch item, injection, library,
    /// security and unified log records stored for a macOS endpoint.
    async fn endpoint_macos_event_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: EndpointMacosEventFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
    ) -> Result<Connection<String, EndpointMacosEventEvent>> {
        let handler = handle_endpoint_macos_event_raw_events;
        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            EndpointMacosEventRawEvents,
            endpoint_macos_event_raw_events::Variables,
            endpoint_macos_event_raw_events::ResponseData,
            endpoint_macos_event_raw_events
        )
    }
}
