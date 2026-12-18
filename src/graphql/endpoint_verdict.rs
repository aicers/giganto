//! Endpoint verdict queries and typed evidence.
use async_graphql::{Context, Object, Result, SimpleObject, Union, connection::Connection};
use giganto_client::ingest::endpoint_verdict::{EndpointVerdict, EndpointVerdictRecord};

use super::endpoint_content::EndpointAmsiEvent;
use super::endpoint_log::{
    EndpointAuditdEvent, EndpointJournaldEvent, EndpointWindowsEventLogEvent,
};
use super::sysmon::{
    CreateRemoteThreadEvent, DnsEventEvent, DriverLoadEvent, FileCreateEvent,
    FileCreateStreamHashEvent, FileCreationTimeChangedEvent, FileDeleteDetectedEvent,
    FileDeleteEvent, ImageLoadedEvent, NetworkConnectionEvent, PipeEventEvent, ProcessAccessEvent,
    ProcessCreateEvent, ProcessTamperingEvent, ProcessTerminatedEvent, RawAccessReadEvent,
    RegistryKeyValueRenameEvent, RegistryObjectAddDelEvent, RegistryValueSetEvent,
    SysmonConfigChangeEvent, SysmonErrorEvent, SysmonServiceStateChangeEvent,
};
use super::{
    FromKeyValue, StringNumberU64,
    endpoint_header::{EndpointHeader, to_hex},
    get_time_from_key, handle_paged_events,
};
use crate::{datetime::DateTime, storage::Database};
#[derive(Default)]
pub(super) struct EndpointVerdictQuery;
/// The rule that matched an endpoint record.
#[derive(SimpleObject, Debug)]
#[cfg_attr(
    feature = "cluster",
    derive(giganto_proc_macro::ConvertGraphQLEdgesNode)
)]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    endpoint_verdict_events::EndpointVerdictEventsEndpointVerdictEventsEdgesNodeRule,
]))]
struct EndpointVerdictRule {
    source: String,
    source_rule_id: String,
    source_version: String,
    title: String,
    severity: String,
    author: Option<String>,
    license: Option<String>,
    techniques: Vec<String>,
    tactics: Vec<String>,
}
/// A count of verdicts dropped for a rule during the summary minute.
#[derive(SimpleObject, Debug)]
#[cfg_attr(
    feature = "cluster",
    derive(giganto_proc_macro::ConvertGraphQLEdgesNode)
)]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    endpoint_verdict_events::EndpointVerdictEventsEndpointVerdictEventsEdgesNodeDropped,
]))]
struct EndpointVerdictDropped {
    source: String,
    source_rule_id: String,
    count: StringNumberU64,
}
// Evidence variants use the existing GraphQL object names.
#[allow(clippy::enum_variant_names)]
#[derive(Union, Debug)]
enum EndpointVerdictEvidence {
    ProcessCreateEvent(ProcessCreateEvent),
    FileCreationTimeChangedEvent(FileCreationTimeChangedEvent),
    NetworkConnectionEvent(NetworkConnectionEvent),
    ProcessTerminatedEvent(ProcessTerminatedEvent),
    DriverLoadEvent(DriverLoadEvent),
    ImageLoadedEvent(ImageLoadedEvent),
    CreateRemoteThreadEvent(CreateRemoteThreadEvent),
    RawAccessReadEvent(RawAccessReadEvent),
    ProcessAccessEvent(ProcessAccessEvent),
    FileCreateEvent(FileCreateEvent),
    RegistryObjectAddDelEvent(RegistryObjectAddDelEvent),
    RegistryValueSetEvent(RegistryValueSetEvent),
    RegistryKeyValueRenameEvent(RegistryKeyValueRenameEvent),
    FileCreateStreamHashEvent(FileCreateStreamHashEvent),
    PipeEventEvent(PipeEventEvent),
    DnsEventEvent(DnsEventEvent),
    FileDeleteEvent(FileDeleteEvent),
    ProcessTamperingEvent(ProcessTamperingEvent),
    FileDeleteDetectedEvent(FileDeleteDetectedEvent),
    SysmonServiceStateChangeEvent(SysmonServiceStateChangeEvent),
    SysmonConfigChangeEvent(SysmonConfigChangeEvent),
    SysmonErrorEvent(SysmonErrorEvent),
    EndpointWindowsEventLogEvent(EndpointWindowsEventLogEvent),
    EndpointJournaldEvent(EndpointJournaldEvent),
    EndpointAuditdEvent(EndpointAuditdEvent),
    EndpointAmsiEvent(EndpointAmsiEvent),
}
/// An endpoint verdict or a summary of dropped verdicts.
#[derive(SimpleObject, Debug)]
#[cfg_attr(
    feature = "cluster",
    derive(giganto_proc_macro::ConvertGraphQLEdgesNode)
)]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    endpoint_verdict_events::EndpointVerdictEventsEndpointVerdictEventsEdgesNode,
]))]
struct EndpointVerdictEvent {
    time: DateTime,
    verdict_id: String,
    reason: String,
    pack_sha256: String,
    pack_version: StringNumberU64,
    hog_revision: StringNumberU64,
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    rule: Option<EndpointVerdictRule>,
    matched_kind: Option<u16>,
    matched_fields: Vec<String>,
    value_truncated: Option<bool>,
    dedup_key: Option<String>,
    process_guid: Option<String>,
    parent_process_guid: Option<String>,
    image: Option<String>,
    target_filename: Option<String>,
    sha256: Option<String>,
    event_record_id: Option<StringNumberU64>,
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    record: Option<EndpointVerdictEvidence>,
    record_truncated: Option<bool>,
    action: Option<String>,
    minute: Option<DateTime>,
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    dropped: Vec<EndpointVerdictDropped>,
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    endpoint: EndpointHeader,
}
impl FromKeyValue<EndpointVerdict> for EndpointVerdictEvent {
    #[allow(clippy::too_many_lines)] // The 26 evidence variants reuse their per-kind conversions.
    fn from_key_value(key: &[u8], val: EndpointVerdict) -> Result<Self> {
        let record = val
            .record
            .map(|record| -> Result<EndpointVerdictEvidence> {
                Ok(match record {
                    EndpointVerdictRecord::ProcessCreate(event) => {
                        EndpointVerdictEvidence::ProcessCreateEvent(
                            ProcessCreateEvent::from_key_value(key, *event)?,
                        )
                    }
                    EndpointVerdictRecord::FileCreateTime(event) => {
                        EndpointVerdictEvidence::FileCreationTimeChangedEvent(
                            FileCreationTimeChangedEvent::from_key_value(key, *event)?,
                        )
                    }
                    EndpointVerdictRecord::NetworkConnect(event) => {
                        EndpointVerdictEvidence::NetworkConnectionEvent(
                            NetworkConnectionEvent::from_key_value(key, *event)?,
                        )
                    }
                    EndpointVerdictRecord::ProcessTerminate(event) => {
                        EndpointVerdictEvidence::ProcessTerminatedEvent(
                            ProcessTerminatedEvent::from_key_value(key, *event)?,
                        )
                    }
                    EndpointVerdictRecord::DriverLoad(event) => {
                        EndpointVerdictEvidence::DriverLoadEvent(DriverLoadEvent::from_key_value(
                            key, *event,
                        )?)
                    }
                    EndpointVerdictRecord::ImageLoad(event) => {
                        EndpointVerdictEvidence::ImageLoadedEvent(ImageLoadedEvent::from_key_value(
                            key, *event,
                        )?)
                    }
                    EndpointVerdictRecord::CreateRemoteThread(event) => {
                        EndpointVerdictEvidence::CreateRemoteThreadEvent(
                            CreateRemoteThreadEvent::from_key_value(key, *event)?,
                        )
                    }
                    EndpointVerdictRecord::RawAccessRead(event) => {
                        EndpointVerdictEvidence::RawAccessReadEvent(
                            RawAccessReadEvent::from_key_value(key, *event)?,
                        )
                    }
                    EndpointVerdictRecord::ProcessAccess(event) => {
                        EndpointVerdictEvidence::ProcessAccessEvent(
                            ProcessAccessEvent::from_key_value(key, *event)?,
                        )
                    }
                    EndpointVerdictRecord::FileCreate(event) => {
                        EndpointVerdictEvidence::FileCreateEvent(FileCreateEvent::from_key_value(
                            key, *event,
                        )?)
                    }
                    EndpointVerdictRecord::RegistryObjectAddDel(event) => {
                        EndpointVerdictEvidence::RegistryObjectAddDelEvent(
                            RegistryObjectAddDelEvent::from_key_value(key, *event)?,
                        )
                    }
                    EndpointVerdictRecord::RegistryValueSet(event) => {
                        EndpointVerdictEvidence::RegistryValueSetEvent(
                            RegistryValueSetEvent::from_key_value(key, *event)?,
                        )
                    }
                    EndpointVerdictRecord::RegistryKeyRename(event) => {
                        EndpointVerdictEvidence::RegistryKeyValueRenameEvent(
                            RegistryKeyValueRenameEvent::from_key_value(key, *event)?,
                        )
                    }
                    EndpointVerdictRecord::FileCreateStreamHash(event) => {
                        EndpointVerdictEvidence::FileCreateStreamHashEvent(
                            FileCreateStreamHashEvent::from_key_value(key, *event)?,
                        )
                    }
                    EndpointVerdictRecord::PipeEvent(event) => {
                        EndpointVerdictEvidence::PipeEventEvent(PipeEventEvent::from_key_value(
                            key, *event,
                        )?)
                    }
                    EndpointVerdictRecord::DnsQuery(event) => {
                        EndpointVerdictEvidence::DnsEventEvent(DnsEventEvent::from_key_value(
                            key, *event,
                        )?)
                    }
                    EndpointVerdictRecord::FileDelete(event) => {
                        EndpointVerdictEvidence::FileDeleteEvent(FileDeleteEvent::from_key_value(
                            key, *event,
                        )?)
                    }
                    EndpointVerdictRecord::ProcessTamper(event) => {
                        EndpointVerdictEvidence::ProcessTamperingEvent(
                            ProcessTamperingEvent::from_key_value(key, *event)?,
                        )
                    }
                    EndpointVerdictRecord::FileDeleteDetected(event) => {
                        EndpointVerdictEvidence::FileDeleteDetectedEvent(
                            FileDeleteDetectedEvent::from_key_value(key, *event)?,
                        )
                    }
                    EndpointVerdictRecord::SysmonServiceStateChange(event) => {
                        EndpointVerdictEvidence::SysmonServiceStateChangeEvent(
                            SysmonServiceStateChangeEvent::from_key_value(key, *event)?,
                        )
                    }
                    EndpointVerdictRecord::SysmonConfigChange(event) => {
                        EndpointVerdictEvidence::SysmonConfigChangeEvent(
                            SysmonConfigChangeEvent::from_key_value(key, *event)?,
                        )
                    }
                    EndpointVerdictRecord::SysmonError(event) => {
                        EndpointVerdictEvidence::SysmonErrorEvent(SysmonErrorEvent::from_key_value(
                            key, *event,
                        )?)
                    }
                    EndpointVerdictRecord::WindowsEventLog(event) => {
                        EndpointVerdictEvidence::EndpointWindowsEventLogEvent(
                            EndpointWindowsEventLogEvent::from_key_value(key, *event)?,
                        )
                    }
                    EndpointVerdictRecord::Journald(event) => {
                        EndpointVerdictEvidence::EndpointJournaldEvent(
                            EndpointJournaldEvent::from_key_value(key, *event)?,
                        )
                    }
                    EndpointVerdictRecord::Auditd(event) => {
                        EndpointVerdictEvidence::EndpointAuditdEvent(
                            EndpointAuditdEvent::from_key_value(key, *event)?,
                        )
                    }
                    EndpointVerdictRecord::Amsi(event) => {
                        EndpointVerdictEvidence::EndpointAmsiEvent(
                            EndpointAmsiEvent::from_key_value(key, *event)?,
                        )
                    }
                })
            })
            .transpose()?;
        Ok(Self {
            time: get_time_from_key(key)?,
            verdict_id: val.verdict_id.to_string(),
            reason: val.reason.to_string(),
            pack_sha256: val.pack_sha256,
            pack_version: val.pack_version.into(),
            hog_revision: val.hog_revision.into(),
            rule: val.rule.map(|rule| EndpointVerdictRule {
                source: rule.source,
                source_rule_id: rule.source_rule_id,
                source_version: rule.source_version,
                title: rule.title,
                severity: rule.severity,
                author: rule.author,
                license: rule.license,
                techniques: rule.techniques,
                tactics: rule.tactics,
            }),
            matched_kind: val.matched_kind,
            matched_fields: val.matched_fields,
            value_truncated: val.value_truncated,
            dedup_key: val.dedup_key.as_deref().map(to_hex),
            process_guid: val.process_guid,
            parent_process_guid: val.parent_process_guid,
            image: val.image,
            target_filename: val.target_filename,
            sha256: val.sha256,
            event_record_id: val.event_record_id.map(Into::into),
            record,
            record_truncated: val.record_truncated,
            action: val.action.map(|action| action.to_string()),
            minute: val.minute.map(DateTime::from_timestamp_nanos),
            dropped: val
                .dropped
                .into_iter()
                .map(|item| EndpointVerdictDropped {
                    source: item.source,
                    source_rule_id: item.source_rule_id,
                    count: item.count.into(),
                })
                .collect(),
            endpoint: val.endpoint.into(),
        })
    }
}
/// Filters endpoint verdicts by endpoint ID and optional time range.
#[derive(async_graphql::InputObject)]
struct EndpointVerdictFilter {
    sensor: String,
    time: Option<super::TimeRange>,
}
impl crate::storage::KeyExtractor for EndpointVerdictFilter {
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
impl super::RawEventFilter for EndpointVerdictFilter {
    fn check(
        &self,
        _: Option<std::net::IpAddr>,
        _: Option<std::net::IpAddr>,
        _: Option<u16>,
        _: Option<u16>,
        _: Option<String>,
        _: Option<String>,
        _: Option<String>,
        _: Option<String>,
        _: Option<String>,
        _: Option<String>,
    ) -> Result<bool> {
        Ok(true)
    }
}
async fn handle_endpoint_verdict_events(
    ctx: &Context<'_>,
    filter: EndpointVerdictFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
) -> Result<Connection<String, EndpointVerdictEvent>> {
    let store = ctx.data::<Database>()?.endpoint_verdict_store()?;
    handle_paged_events(store, filter, after, before, first, last).await
}
#[Object]
impl EndpointVerdictQuery {
    /// Returns the verdicts and dropped-verdict summaries stored for an endpoint.
    async fn endpoint_verdict_events(
        &self,
        ctx: &Context<'_>,
        filter: EndpointVerdictFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
    ) -> Result<Connection<String, EndpointVerdictEvent>> {
        let handler = handle_endpoint_verdict_events;
        super::paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            EndpointVerdictEvents,
            endpoint_verdict_events::Variables,
            endpoint_verdict_events::ResponseData,
            endpoint_verdict_events
        )
    }
}

#[cfg(feature = "cluster")]
use graphql_client::GraphQLQuery;

#[cfg(feature = "cluster")]
use super::client::derives::{EndpointVerdictEvents, endpoint_verdict_events};
#[cfg(feature = "cluster")]
super::client::cluster::impl_from_giganto_time_range_struct_for_graphql_client!(
    endpoint_verdict_events
);
#[cfg(feature = "cluster")]
impl From<EndpointVerdictFilter> for endpoint_verdict_events::EndpointVerdictFilter {
    fn from(filter: EndpointVerdictFilter) -> Self {
        Self {
            sensor: filter.sensor,
            time: filter.time.map(Into::into),
        }
    }
}
#[cfg(feature = "cluster")]
impl From<endpoint_verdict_events::EndpointVerdictEventsEndpointVerdictEventsEdgesNodeRecord>
    for EndpointVerdictEvidence
{
    fn from(
        record: endpoint_verdict_events::EndpointVerdictEventsEndpointVerdictEventsEdgesNodeRecord,
    ) -> Self {
        use endpoint_verdict_events::EndpointVerdictEventsEndpointVerdictEventsEdgesNodeRecord as Record;
        match record {
            Record::ProcessCreateEvent(value) => Self::ProcessCreateEvent(value.into()),
            Record::FileCreationTimeChangedEvent(value) => {
                Self::FileCreationTimeChangedEvent(value.into())
            }
            Record::NetworkConnectionEvent(value) => Self::NetworkConnectionEvent(value.into()),
            Record::ProcessTerminatedEvent(value) => Self::ProcessTerminatedEvent(value.into()),
            Record::DriverLoadEvent(value) => Self::DriverLoadEvent(value.into()),
            Record::ImageLoadedEvent(value) => Self::ImageLoadedEvent(value.into()),
            Record::CreateRemoteThreadEvent(value) => Self::CreateRemoteThreadEvent(value.into()),
            Record::RawAccessReadEvent(value) => Self::RawAccessReadEvent(value.into()),
            Record::ProcessAccessEvent(value) => Self::ProcessAccessEvent(value.into()),
            Record::FileCreateEvent(value) => Self::FileCreateEvent(value.into()),
            Record::RegistryObjectAddDelEvent(value) => {
                Self::RegistryObjectAddDelEvent(value.into())
            }
            Record::RegistryValueSetEvent(value) => Self::RegistryValueSetEvent(value.into()),
            Record::RegistryKeyValueRenameEvent(value) => {
                Self::RegistryKeyValueRenameEvent(value.into())
            }
            Record::FileCreateStreamHashEvent(value) => {
                Self::FileCreateStreamHashEvent(value.into())
            }
            Record::PipeEventEvent(value) => Self::PipeEventEvent(value.into()),
            Record::DnsEventEvent(value) => Self::DnsEventEvent(value.into()),
            Record::FileDeleteEvent(value) => Self::FileDeleteEvent(value.into()),
            Record::ProcessTamperingEvent(value) => Self::ProcessTamperingEvent(value.into()),
            Record::FileDeleteDetectedEvent(value) => Self::FileDeleteDetectedEvent(value.into()),
            Record::SysmonServiceStateChangeEvent(value) => {
                Self::SysmonServiceStateChangeEvent(value.into())
            }
            Record::SysmonConfigChangeEvent(value) => Self::SysmonConfigChangeEvent(value.into()),
            Record::SysmonErrorEvent(value) => Self::SysmonErrorEvent(value.into()),
            Record::EndpointWindowsEventLogEvent(value) => {
                Self::EndpointWindowsEventLogEvent(value.into())
            }
            Record::EndpointJournaldEvent(value) => Self::EndpointJournaldEvent(value.into()),
            Record::EndpointAuditdEvent(value) => Self::EndpointAuditdEvent(value.into()),
            Record::EndpointAmsiEvent(value) => Self::EndpointAmsiEvent(value.into()),
        }
    }
}

#[cfg(test)]
mod tests;
