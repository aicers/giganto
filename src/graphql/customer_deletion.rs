use std::{borrow::Cow, collections::HashSet, future, sync::Arc};
#[cfg(feature = "cluster")]
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
};

use anyhow::{Context as AnyhowContext, Result as AnyhowResult, anyhow};
use async_graphql::{
    Context, ContextSelectionSet, InputObject, Object, OutputType, Positioned, Result,
    ServerResult, SimpleObject, Value,
    indexmap::IndexMap,
    parser::types::Field,
    registry::{Deprecation, MetaEnumValue, MetaType, MetaTypeId, Registry},
    resolver_utils::{EnumItem, EnumType},
};
#[cfg(feature = "cluster")]
use futures_util::future::join_all;
#[cfg(feature = "cluster")]
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use tracing::{error, info, warn};
use uuid::Uuid;

#[cfg(feature = "cluster")]
use super::NodeName;
use super::{
    StringNumberI64, StringNumberU32,
    caller::{GIGANTO_SERVICE, REVIEW_SERVICE, caller_service},
};
use crate::{
    cancellation::{SpawnError, TaskTracker},
    comm::{
        IngestSensors, PcapSensors, RunTimeIngestSensors, StreamDirectChannels,
        endpoint::{ENDPOINT_RECORD_COLUMN_FAMILIES, EndpointFlows, EndpointList},
        stream_channel_key::StreamChannelKey,
    },
    datetime::DateTime,
    storage::{
        CustomerDataDeletion, CustomerDataDeletionStatus, CustomerDeletionJobStore, Database,
        deletion_coordination::{CustomerDeletionCoordinator, DeletionBlocked, DeletionGuard},
        sensor_periods::{DeletionPeriod, JobSensorPeriods, STATISTICS_CF, SensorDeletionPeriods},
    },
};
#[cfg(feature = "cluster")]
use crate::{comm::peer::Peers, graphql::client::cluster::request_peer};

#[cfg(feature = "cluster")]
const PEER_DELETE_CUSTOMER_DATA_MUTATION: &str = r"
    mutation DeleteCustomerDataForPeer(
        $serviceFqdnList: [String!]!
        $customerId: StringNumberU32!
        $requestFromPeer: Boolean
        $periodicTimeSeriesIds: [String!]
    ) {
        deleteCustomerData(
            serviceFqdnList: $serviceFqdnList
            customerId: $customerId
            requestFromPeer: $requestFromPeer
            periodicTimeSeriesIds: $periodicTimeSeriesIds
        )
    }
";

/// The relayed mutation of a request naming endpoints. A request naming none
/// is relayed as [`PEER_DELETE_CUSTOMER_DATA_MUTATION`], exactly as before
/// `endpointIds` existed, so a peer that does not know the argument still
/// takes it.
#[cfg(feature = "cluster")]
const PEER_DELETE_CUSTOMER_DATA_WITH_ENDPOINTS_MUTATION: &str = r"
    mutation DeleteCustomerDataForPeer(
        $serviceFqdnList: [String!]!
        $customerId: StringNumberU32!
        $requestFromPeer: Boolean
        $periodicTimeSeriesIds: [String!]
        $endpointIds: [String!]
    ) {
        deleteCustomerData(
            serviceFqdnList: $serviceFqdnList
            customerId: $customerId
            requestFromPeer: $requestFromPeer
            periodicTimeSeriesIds: $periodicTimeSeriesIds
            endpointIds: $endpointIds
        )
    }
";

/// The relayed mutation of a request naming sensor periods, with or without
/// endpoints. A request naming none is relayed as before `sensorPeriods`
/// existed.
#[cfg(feature = "cluster")]
const PEER_DELETE_CUSTOMER_DATA_WITH_PERIODS_MUTATION: &str = r"
    mutation DeleteCustomerDataForPeer(
        $serviceFqdnList: [String!]!
        $customerId: StringNumberU32!
        $requestFromPeer: Boolean
        $periodicTimeSeriesIds: [String!]
        $endpointIds: [String!]
        $sensorPeriods: [SensorPeriodsInput!]
    ) {
        deleteCustomerData(
            serviceFqdnList: $serviceFqdnList
            customerId: $customerId
            requestFromPeer: $requestFromPeer
            periodicTimeSeriesIds: $periodicTimeSeriesIds
            endpointIds: $endpointIds
            sensorPeriods: $sensorPeriods
        )
    }
";

#[cfg(feature = "cluster")]
const PEER_CUSTOMER_DATA_DELETION_RESULT_QUERY: &str = r"
    query CustomerDataDeletionResultForPeer(
        $customerId: StringNumberU32!
        $requestFromPeer: Boolean
    ) {
        customerDataDeletionResult(
            customerId: $customerId
            requestFromPeer: $requestFromPeer
        ) {
            customerId
            requestedAt
            serviceFqdnList
            status
            completedAt
            error
        }
    }
";

/// The prefix of the service names whose records may be deleted by periods.
const PIGLET_PREFIX: &str = "piglet.";

/// The column families deleted for a `piglet.` name by the time that follows
/// the name in the key. Its `statistics`, keyed by core before the time, are
/// deleted too; see [`piglet_column_families_and_statistics`].
const PIGLET_COLUMN_FAMILIES: [&str; 29] = [
    "conn",
    "dns",
    "malformed_dns",
    "http",
    "rdp",
    "smtp",
    "ntlm",
    "kerberos",
    "ssh",
    "dce rpc",
    "ftp",
    "mqtt",
    "ldap",
    "tls",
    "smb",
    "nfs",
    "bootp",
    "dhcp",
    "radius",
    "icmp",
    "packet",
    "arp",
    "tcp syn",
    "dhcpv6",
    "mdns",
    "llmnr",
    "nbns",
    "ssdp",
    "ndp",
];

const REPRODUCE_COLUMN_FAMILIES: [&str; 18] = [
    "process create",
    "file create time",
    "network connect",
    "process terminate",
    "image load",
    "file create",
    "registry value set",
    "registry key rename",
    "file create stream hash",
    "pipe event",
    "dns query",
    "file delete",
    "process tamper",
    "file delete detected",
    "log",
    "seculog",
    "netflow5",
    "netflow9",
];

/// Returns every column family that holds records deleted for a `piglet.`
/// name.
fn piglet_column_families_and_statistics() -> Vec<&'static str> {
    PIGLET_COLUMN_FAMILIES
        .into_iter()
        .chain([STATISTICS_CF])
        .collect()
}

/// A time period in nanoseconds since 1970 (UTC).
#[derive(InputObject)]
#[cfg_attr(feature = "cluster", derive(serde::Serialize))]
struct TimePeriodInput {
    /// The first time in the period. Without it the period reaches back to the earliest time.
    #[cfg_attr(feature = "cluster", serde(skip_serializing_if = "Option::is_none"))]
    start: Option<StringNumberI64>,
    /// The first time after the period. Without it the period goes on.
    #[cfg_attr(feature = "cluster", serde(skip_serializing_if = "Option::is_none"))]
    end: Option<StringNumberI64>,
}

/// A sensor and the time periods whose records are deleted.
#[derive(InputObject)]
#[cfg_attr(feature = "cluster", derive(serde::Serialize))]
struct SensorPeriodsInput {
    /// A service name that begins with `piglet.`.
    sensor: String,
    /// One or more periods, in any order.
    periods: Vec<TimePeriodInput>,
}

#[cfg(feature = "cluster")]
impl From<&SensorDeletionPeriods> for SensorPeriodsInput {
    fn from(target: &SensorDeletionPeriods) -> Self {
        Self {
            sensor: target.sensor().to_string(),
            periods: target
                .periods()
                .iter()
                .map(|period| TimePeriodInput {
                    start: (period.start != i64::MIN).then_some(StringNumberI64(period.start)),
                    end: period.end.map(StringNumberI64),
                })
                .collect(),
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "cluster", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "cluster", serde(rename_all = "SCREAMING_SNAKE_CASE"))]
pub enum CustomerDataDeletionRequestStatus {
    /// Terminal mutation response: this node accepted the request and started the deletion job.
    Accepted,
    /// Terminal mutation response: an earlier deletion job for this customer already succeeded.
    AlreadyCompleted,
    /// Wait for the existing job: this customer's previously accepted deletion is still running.
    DeletionInProgress,
    /// Retry later: another customer's deletion or startup recovery blocks this request, which was not accepted.
    BlockedByAnotherDeletion,
    /// Retry later: retention cleanup blocks this request, which was not accepted.
    BlockedByRetention,
    /// Retry after restart or on another node: shutdown blocks this request, which was not accepted.
    BlockedByShutdown,
    /// Node-local no-op: none of the requested targets are stored on this node.
    NoLocalTargetOnThisNode,
}

impl EnumType for CustomerDataDeletionRequestStatus {
    fn items() -> &'static [EnumItem<Self>] {
        &[
            EnumItem {
                name: "ACCEPTED",
                value: Self::Accepted,
            },
            EnumItem {
                name: "ALREADY_COMPLETED",
                value: Self::AlreadyCompleted,
            },
            EnumItem {
                name: "DELETION_IN_PROGRESS",
                value: Self::DeletionInProgress,
            },
            EnumItem {
                name: "BLOCKED_BY_ANOTHER_DELETION",
                value: Self::BlockedByAnotherDeletion,
            },
            EnumItem {
                name: "BLOCKED_BY_RETENTION",
                value: Self::BlockedByRetention,
            },
            EnumItem {
                name: "BLOCKED_BY_SHUTDOWN",
                value: Self::BlockedByShutdown,
            },
            EnumItem {
                name: "NO_LOCAL_TARGET_ON_THIS_NODE",
                value: Self::NoLocalTargetOnThisNode,
            },
        ]
    }
}

// Keep this output-only enum explicit because async-graphql's Enum derive emits an
// async OutputType::resolve implementation without awaits.
impl OutputType for CustomerDataDeletionRequestStatus {
    fn type_name() -> Cow<'static, str> {
        Cow::Borrowed("CustomerDataDeletionRequestStatus")
    }

    fn create_type_info(registry: &mut Registry) -> String {
        registry.create_output_type::<Self, _>(MetaTypeId::Enum, |_| MetaType::Enum {
            name: Self::type_name().into_owned(),
            description: None,
            enum_values: [
                (
                    "ACCEPTED",
                    "Terminal mutation response: this node accepted the request and started the deletion job.",
                ),
                (
                    "ALREADY_COMPLETED",
                    "Terminal mutation response: an earlier deletion job for this customer already succeeded.",
                ),
                (
                    "DELETION_IN_PROGRESS",
                    "Wait for the existing job: this customer's previously accepted deletion is still running.",
                ),
                (
                    "BLOCKED_BY_ANOTHER_DELETION",
                    "Retry later: another customer's deletion or startup recovery blocks this request, which was not accepted.",
                ),
                (
                    "BLOCKED_BY_RETENTION",
                    "Retry later: retention cleanup blocks this request, which was not accepted.",
                ),
                (
                    "BLOCKED_BY_SHUTDOWN",
                    "Retry after restart or on another node: shutdown blocks this request, which was not accepted.",
                ),
                (
                    "NO_LOCAL_TARGET_ON_THIS_NODE",
                    "Node-local no-op: none of the requested targets are stored on this node.",
                ),
            ]
            .into_iter()
            .map(|(name, description)| {
                (
                    name.to_owned(),
                    MetaEnumValue {
                        name: name.to_owned(),
                        description: Some(description.to_owned()),
                        deprecation: Deprecation::NoDeprecated,
                        visible: None,
                        inaccessible: false,
                        tags: Vec::new(),
                        directive_invocations: Vec::new(),
                    },
                )
            })
            .collect::<IndexMap<_, _>>(),
            visible: None,
            inaccessible: false,
            tags: Vec::new(),
            rust_typename: Some(std::any::type_name::<Self>()),
            directive_invocations: Vec::new(),
            requires_scopes: Vec::new(),
        })
    }

    fn resolve(
        &self,
        _: &ContextSelectionSet<'_>,
        _: &Positioned<Field>,
    ) -> impl Future<Output = ServerResult<Value>> + Send {
        future::ready(Ok(async_graphql::resolver_utils::enum_value(*self)))
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "cluster", derive(serde::Deserialize))]
#[cfg_attr(feature = "cluster", serde(rename_all = "SCREAMING_SNAKE_CASE"))]
pub enum CustomerDataDeletionStatusOutput {
    InProgress,
    Succeeded,
    Failed,
}

impl EnumType for CustomerDataDeletionStatusOutput {
    fn items() -> &'static [EnumItem<Self>] {
        &[
            EnumItem {
                name: "IN_PROGRESS",
                value: Self::InProgress,
            },
            EnumItem {
                name: "SUCCEEDED",
                value: Self::Succeeded,
            },
            EnumItem {
                name: "FAILED",
                value: Self::Failed,
            },
        ]
    }
}

impl OutputType for CustomerDataDeletionStatusOutput {
    fn type_name() -> Cow<'static, str> {
        Cow::Borrowed("CustomerDataDeletionStatusOutput")
    }

    fn create_type_info(registry: &mut Registry) -> String {
        registry.create_output_type::<Self, _>(MetaTypeId::Enum, |_| MetaType::Enum {
            name: Self::type_name().into_owned(),
            description: Some("The persisted state of a customer data deletion job.".to_string()),
            enum_values: ["IN_PROGRESS", "SUCCEEDED", "FAILED"]
                .into_iter()
                .map(|name| {
                    (
                        name.to_owned(),
                        MetaEnumValue {
                            name: name.to_owned(),
                            description: None,
                            deprecation: Deprecation::NoDeprecated,
                            visible: None,
                            inaccessible: false,
                            tags: Vec::new(),
                            directive_invocations: Vec::new(),
                        },
                    )
                })
                .collect::<IndexMap<_, _>>(),
            visible: None,
            inaccessible: false,
            tags: Vec::new(),
            rust_typename: Some(std::any::type_name::<Self>()),
            directive_invocations: Vec::new(),
            requires_scopes: Vec::new(),
        })
    }

    fn resolve(
        &self,
        _: &ContextSelectionSet<'_>,
        _: &Positioned<Field>,
    ) -> impl Future<Output = ServerResult<Value>> + Send {
        future::ready(Ok(async_graphql::resolver_utils::enum_value(*self)))
    }
}

#[derive(Clone, Debug, PartialEq, SimpleObject)]
#[cfg_attr(feature = "cluster", derive(serde::Deserialize))]
#[cfg_attr(feature = "cluster", serde(rename_all = "camelCase"))]
pub struct CustomerDataDeletionResult {
    customer_id: StringNumberU32,
    requested_at: DateTime,
    service_fqdn_list: Vec<String>,
    status: CustomerDataDeletionStatusOutput,
    completed_at: Option<DateTime>,
    /// Node failure details, which may be present while the aggregated status is in progress.
    error: Option<String>,
}

#[derive(Default)]
pub(super) struct CustomerDeletionQuery;

#[Object]
impl CustomerDeletionQuery {
    /// Returns the aggregated customer data deletion job for the requested customer.
    async fn customer_data_deletion_result(
        &self,
        ctx: &Context<'_>,
        customer_id: StringNumberU32,
        request_from_peer: Option<bool>,
    ) -> Result<Option<CustomerDataDeletionResult>> {
        let local_result = local_customer_data_deletion_result(ctx, customer_id.0)?;

        #[cfg(not(feature = "cluster"))]
        {
            let _ = request_from_peer;
            crate::graphql::ready(Ok(local_result)).await
        }

        #[cfg(feature = "cluster")]
        {
            if !request_from_peer.unwrap_or_default() {
                let endpoints = peer_graphql_endpoints(ctx).await?;
                if endpoints.is_empty() {
                    return Ok(local_result);
                }
                let peer_requests = endpoints.iter().map(|(_, endpoint)| {
                    request_customer_data_deletion_result_from_peer(ctx, *endpoint, customer_id.0)
                });
                let peer_responses = join_all(peer_requests).await;

                let local_name = ctx.data::<NodeName>()?.0.clone();
                let mut node_results = Vec::with_capacity(peer_responses.len() + 1);
                if let Some(result) = local_result {
                    node_results.push((local_name, result));
                }
                for ((node, _), response) in endpoints.into_iter().zip(peer_responses) {
                    if let Some(result) = response? {
                        node_results.push((node, result));
                    }
                }
                return Ok(merge_customer_data_deletion_results(
                    customer_id.0,
                    node_results,
                ));
            }
            Ok(local_result)
        }
    }
}

fn local_customer_data_deletion_result(
    ctx: &Context<'_>,
    customer_id: u32,
) -> Result<Option<CustomerDataDeletionResult>> {
    let db = ctx.data::<Database>()?;
    let store = db.customer_deletion_job_store()?;
    let Some(job) = store.get(customer_id)? else {
        return Ok(None);
    };

    let status = match job.status {
        CustomerDataDeletionStatus::InProgress => CustomerDataDeletionStatusOutput::InProgress,
        CustomerDataDeletionStatus::Succeeded => CustomerDataDeletionStatusOutput::Succeeded,
        CustomerDataDeletionStatus::Failed => CustomerDataDeletionStatusOutput::Failed,
    };

    let mut service_fqdn_list = job.service_fqdn_list;
    service_fqdn_list.extend(
        db.sensor_deletion_periods(customer_id)?
            .requested()
            .iter()
            .map(|target| target.sensor().to_string()),
    );

    Ok(Some(CustomerDataDeletionResult {
        customer_id: StringNumberU32(customer_id),
        requested_at: DateTime::from_timestamp_nanos(job.requested_at),
        service_fqdn_list,
        status,
        completed_at: job.completed_at.map(DateTime::from_timestamp_nanos),
        error: job.error,
    }))
}

#[cfg(feature = "cluster")]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PeerDeletionMutationVariables {
    service_fqdn_list: Vec<String>,
    customer_id: String,
    request_from_peer: bool,
    periodic_time_series_ids: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    endpoint_ids: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    sensor_periods: Vec<SensorPeriodsInput>,
}

#[cfg(feature = "cluster")]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PeerDeletionMutationResponse {
    delete_customer_data: CustomerDataDeletionRequestStatus,
}

#[cfg(feature = "cluster")]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PeerDeletionResultVariables {
    customer_id: String,
    request_from_peer: bool,
}

#[cfg(feature = "cluster")]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PeerDeletionResultResponse {
    customer_data_deletion_result: Option<CustomerDataDeletionResult>,
}

/// Returns every currently connected peer GraphQL endpoint exactly once.
#[cfg(feature = "cluster")]
async fn peer_graphql_endpoints(ctx: &Context<'_>) -> Result<Vec<(String, SocketAddr)>> {
    let Some(peers) = ctx.data_opt::<Peers>() else {
        return Ok(Vec::new());
    };
    let peers = peers.read().await;
    let mut endpoints = BTreeMap::new();
    for (peer_addr, peer_info) in peers.iter() {
        let ip = peer_addr.parse::<IpAddr>().map_err(|e| {
            async_graphql::Error::new(format!(
                "Currently connected peer {peer_addr} has an invalid address: {e}"
            ))
        })?;
        let port = peer_info.graphql_port.ok_or_else(|| {
            async_graphql::Error::new(format!(
                "Currently connected peer {peer_addr} has no GraphQL port"
            ))
        })?;
        let endpoint = SocketAddr::new(ip, port);
        endpoints
            .entry(endpoint)
            .or_insert_with(|| endpoint.to_string());
    }
    Ok(endpoints
        .into_iter()
        .map(|(endpoint, node)| (node, endpoint))
        .collect())
}

#[cfg(feature = "cluster")]
async fn request_delete_customer_data_from_peer(
    ctx: &Context<'_>,
    endpoint: SocketAddr,
    service_fqdn_list: Vec<String>,
    periodic_time_series_ids: Vec<String>,
    endpoint_ids: Vec<String>,
    sensor_periods: &[SensorDeletionPeriods],
    customer_id: u32,
) -> Result<CustomerDataDeletionRequestStatus> {
    let query = if !sensor_periods.is_empty() {
        PEER_DELETE_CUSTOMER_DATA_WITH_PERIODS_MUTATION
    } else if endpoint_ids.is_empty() {
        PEER_DELETE_CUSTOMER_DATA_MUTATION
    } else {
        PEER_DELETE_CUSTOMER_DATA_WITH_ENDPOINTS_MUTATION
    };
    let body = graphql_client::QueryBody {
        variables: PeerDeletionMutationVariables {
            service_fqdn_list,
            customer_id: customer_id.to_string(),
            request_from_peer: true,
            periodic_time_series_ids,
            endpoint_ids,
            sensor_periods: sensor_periods.iter().map(Into::into).collect(),
        },
        query,
        operation_name: "DeleteCustomerDataForPeer",
    };
    let response = request_peer(ctx, endpoint, body, |data: Option<_>| data).await?;
    response
        .map(|data: PeerDeletionMutationResponse| data.delete_customer_data)
        .ok_or_else(|| {
            async_graphql::Error::new(format!(
                "Currently connected peer {endpoint} could not process the customer data deletion request"
            ))
        })
}

#[cfg(feature = "cluster")]
async fn request_customer_data_deletion_result_from_peer(
    ctx: &Context<'_>,
    endpoint: SocketAddr,
    customer_id: u32,
) -> Result<Option<CustomerDataDeletionResult>> {
    let body = graphql_client::QueryBody {
        variables: PeerDeletionResultVariables {
            customer_id: customer_id.to_string(),
            request_from_peer: true,
        },
        query: PEER_CUSTOMER_DATA_DELETION_RESULT_QUERY,
        operation_name: "CustomerDataDeletionResultForPeer",
    };
    let response = request_peer(ctx, endpoint, body, |data: Option<_>| data).await?;
    response
        .map(
            |data: PeerDeletionResultResponse| data.customer_data_deletion_result,
        )
        .ok_or_else(|| {
            async_graphql::Error::new(format!(
                "Currently connected peer {endpoint} could not return the customer data deletion result"
            ))
        })
}

#[cfg(feature = "cluster")]
fn aggregate_deletion_request_statuses(
    mut node_statuses: Vec<(String, CustomerDataDeletionRequestStatus)>,
) -> Result<CustomerDataDeletionRequestStatus> {
    node_statuses.sort_by(|left, right| left.0.cmp(&right.0));
    let mut target_statuses = node_statuses
        .into_iter()
        .filter(|(_, status)| *status != CustomerDataDeletionRequestStatus::NoLocalTargetOnThisNode)
        .collect::<Vec<_>>();

    if target_statuses.is_empty() {
        return Ok(CustomerDataDeletionRequestStatus::NoLocalTargetOnThisNode);
    }
    if target_statuses
        .iter()
        .all(|(_, status)| *status == target_statuses[0].1)
    {
        return Ok(target_statuses[0].1);
    }

    let any_accepted = target_statuses
        .iter()
        .any(|(_, status)| *status == CustomerDataDeletionRequestStatus::Accepted);
    let all_active_or_completed = target_statuses.iter().all(|(_, status)| {
        matches!(
            status,
            CustomerDataDeletionRequestStatus::Accepted
                | CustomerDataDeletionRequestStatus::DeletionInProgress
                | CustomerDataDeletionRequestStatus::AlreadyCompleted
        )
    });
    if all_active_or_completed {
        return Ok(if any_accepted {
            CustomerDataDeletionRequestStatus::Accepted
        } else {
            CustomerDataDeletionRequestStatus::DeletionInProgress
        });
    }

    if any_accepted {
        target_statuses
            .retain(|(_, status)| *status != CustomerDataDeletionRequestStatus::Accepted);
        return Err(format!(
            "Customer data deletion was accepted by only part of the target Giganto nodes. \
             Accepted tasks will continue running. Non-accepted statuses: {target_statuses:?}"
        )
        .into());
    }

    Err(format!(
        "Customer data deletion was not accepted by any target Giganto node. Target statuses: \
         {target_statuses:?}"
    )
    .into())
}

#[cfg(feature = "cluster")]
fn merge_customer_data_deletion_results(
    customer_id: u32,
    mut node_results: Vec<(String, CustomerDataDeletionResult)>,
) -> Option<CustomerDataDeletionResult> {
    if node_results.is_empty() {
        return None;
    }
    node_results.sort_by(|left, right| left.0.cmp(&right.0));
    let service_fqdn_list = node_results
        .iter()
        .flat_map(|(_, result)| result.service_fqdn_list.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let status = node_results
        .iter()
        .map(|(_, result)| result.status)
        .max_by_key(|status| match status {
            CustomerDataDeletionStatusOutput::Succeeded => 0,
            CustomerDataDeletionStatusOutput::Failed => 1,
            CustomerDataDeletionStatusOutput::InProgress => 2,
        })
        .expect("node_results is not empty");
    let requested_at = node_results
        .iter()
        .map(|(_, result)| result.requested_at)
        .min()
        .expect("node_results is not empty");
    let completed_at = (status != CustomerDataDeletionStatusOutput::InProgress)
        .then(|| {
            node_results
                .iter()
                .filter_map(|(_, result)| result.completed_at)
                .max()
        })
        .flatten();
    let errors = node_results
        .iter()
        .filter_map(|(node, result)| {
            result
                .error
                .as_ref()
                .map(|message| format!("{node}: {message}"))
        })
        .collect::<Vec<_>>();

    Some(CustomerDataDeletionResult {
        customer_id: StringNumberU32(customer_id),
        requested_at,
        service_fqdn_list,
        status,
        completed_at,
        error: (!errors.is_empty()).then(|| errors.join("; ")),
    })
}

#[derive(Default)]
pub(super) struct CustomerDeletionMutation;

#[Object]
impl CustomerDeletionMutation {
    /// Starts asynchronous deletion of customer-owned data across the Giganto cluster.
    // Kept to one line above, because async-graphql publishes a resolver's doc
    // comment as the field's GraphQL description; the rest belongs here.
    //
    // Three of the seven responses are refusals this node decides on before it
    // writes anything, and all three are read off state rather than guessed at:
    // the generation's `TaskTracker` says whether shutdown has begun, and the
    // `CustomerDeletionCoordinator` says whether retention or another
    // customer's deletion owns the store. A refused request leaves the job
    // store exactly as it found it.
    //
    // None of the three is reached by a node that holds neither a job for this
    // customer, nor a sensor named in the request, nor a periodic time series
    // of a time-series generation policy named in it. Such a node would have
    // nothing to do even with the store to itself, so #1675 has it answer
    // `NO_LOCAL_TARGET_ON_THIS_NODE` ahead of the maintenance state: telling a
    // caller to retry after shutdown or after retention would send it back for
    // an answer that can never change.
    //
    // Periodic time series carry no sensor or customer, so they are deleted by
    // the time-series-generation-policy IDs in `periodicTimeSeriesIds`, which
    // only the Central Manager can map to a customer. Each ID `P` covers every
    // series of that policy: `P` itself and every `P/<IP>`. The Time Series
    // Generators that produce those IDs must have stopped producing them before
    // the request is made: a window written after the deletion is not deleted
    // by it, and is left for retention to remove.
    //
    // Endpoints (Clumit Endpoint) are named by their endpoint IDs in
    // `endpointIds`, which only REview, or a peer Giganto relaying with
    // `requestFromPeer: true`, may give. Each one is blocked for good before
    // anything else is judged, even on a node that holds nothing of it and
    // whatever the answer: REview removes the endpoints from its own tables
    // once the nodes have answered, and an endpoint that moved here later
    // must never write again.
    //
    // Sensors in `sensorPeriods` lose only their records in the given periods,
    // because one name can belong to several customers one after the other,
    // and only the Central Manager knows when it belonged to which. A sensor
    // whose last period has an end may be in use by its next customer, so its
    // connection and streams are left alone.
    // Each parameter is an argument of the GraphQL field.
    #[allow(clippy::too_many_arguments)]
    async fn delete_customer_data(
        &self,
        ctx: &Context<'_>,
        service_fqdn_list: Vec<String>,
        customer_id: StringNumberU32,
        request_from_peer: Option<bool>,
        periodic_time_series_ids: Option<Vec<String>>,
        endpoint_ids: Option<Vec<String>>,
        sensor_periods: Option<Vec<SensorPeriodsInput>>,
    ) -> Result<CustomerDataDeletionRequestStatus> {
        let (provided_targets, provided_series_ids, provided_endpoint_ids, provided_periods) =
            validate_deletion_targets(
                service_fqdn_list,
                periodic_time_series_ids,
                endpoint_ids,
                sensor_periods,
            )?;
        if !provided_endpoint_ids.is_empty() {
            check_endpoint_caller(ctx, request_from_peer)?;
        }
        block_endpoints(ctx, &provided_endpoint_ids).await?;

        #[cfg(feature = "cluster")]
        if !request_from_peer.unwrap_or_default() {
            let endpoints = peer_graphql_endpoints(ctx).await?;
            let local_targets = provided_targets.clone();
            let local_series_ids = provided_series_ids.clone();
            let relayed_endpoint_ids: Vec<String> =
                provided_endpoint_ids.iter().map(Uuid::to_string).collect();
            let peer_requests = endpoints.iter().map(|(_, endpoint)| {
                request_delete_customer_data_from_peer(
                    ctx,
                    *endpoint,
                    provided_targets.clone(),
                    provided_series_ids.clone(),
                    relayed_endpoint_ids.clone(),
                    &provided_periods,
                    customer_id.0,
                )
            });
            let (local_response, peer_responses) = futures_util::future::join(
                delete_customer_data_locally(
                    ctx,
                    local_targets,
                    local_series_ids,
                    provided_endpoint_ids,
                    &provided_periods,
                    customer_id.0,
                ),
                join_all(peer_requests),
            )
            .await;

            let local_name = ctx.data::<NodeName>()?.0.clone();
            let mut node_responses = Vec::with_capacity(peer_responses.len() + 1);
            node_responses.push((local_name, local_response?));
            for ((node, _), response) in endpoints.into_iter().zip(peer_responses) {
                node_responses.push((node, response?));
            }
            return aggregate_deletion_request_statuses(node_responses);
        }

        delete_customer_data_locally(
            ctx,
            provided_targets,
            provided_series_ids,
            provided_endpoint_ids,
            &provided_periods,
            customer_id.0,
        )
        .await
    }
}

/// Refuses a request naming endpoints unless its caller is REview, or a peer
/// Giganto relaying with `requestFromPeer: true`.
///
/// # Errors
///
/// Returns an error for any other caller.
fn check_endpoint_caller(ctx: &Context<'_>, request_from_peer: Option<bool>) -> Result<()> {
    match caller_service(ctx).as_deref() {
        Some(REVIEW_SERVICE) => Ok(()),
        Some(GIGANTO_SERVICE) if request_from_peer == Some(true) => Ok(()),
        _ => Err(
            "endpointIds may be given only by REview, or by a peer Giganto with \
             requestFromPeer: true"
                .into(),
        ),
    }
}

/// Blocks every endpoint of `endpoint_ids` for good, as
/// [`EndpointList::block`] does: once this returns, none of them can write
/// on this node again, and no batch write of theirs is in progress.
///
/// # Errors
///
/// Returns an error if the blocks cannot be stored.
async fn block_endpoints(ctx: &Context<'_>, endpoint_ids: &[Uuid]) -> Result<()> {
    if endpoint_ids.is_empty() {
        return Ok(());
    }
    let db = ctx.data::<Database>()?;
    let list = ctx.data::<Arc<EndpointList>>()?;
    let flows = ctx.data::<Arc<EndpointFlows>>()?;
    list.block(db, flows, endpoint_ids).await.map_err(|e| {
        error!("Failed to block endpoints for customer data deletion: {e:#}");
        async_graphql::Error::new(format!("Failed to block the endpoints: {e:#}"))
    })
}

// One request's judgments in the order they are made, each with the reason
// it is where it is.
#[allow(clippy::too_many_lines)]
async fn delete_customer_data_locally(
    ctx: &Context<'_>,
    provided_targets: Vec<String>,
    provided_series_ids: Vec<String>,
    provided_endpoint_ids: Vec<Uuid>,
    provided_periods: &[SensorDeletionPeriods],
    customer_id: u32,
) -> Result<CustomerDataDeletionRequestStatus> {
    let db = ctx.data::<Database>()?;
    let endpoint_flows = ctx.data::<Arc<EndpointFlows>>()?.clone();
    let ingest_sensors = ctx.data::<IngestSensors>()?.clone();
    let runtime_ingest_sensors = ctx.data::<RunTimeIngestSensors>()?.clone();
    let pcap_sensors = ctx.data::<PcapSensors>()?.clone();
    let stream_direct_channels = ctx.data::<StreamDirectChannels>()?.clone();
    let peer_notify = ctx.data_opt::<Arc<Notify>>().cloned();
    let tracker = ctx.data::<TaskTracker>()?.clone();
    let coordination = ctx.data::<Arc<CustomerDeletionCoordinator>>()?;

    let store = db.customer_deletion_job_store()?;
    // Asked first, and asked without claiming anything: a node with no
    // stake in the request answers it instead of refusing it, and a
    // refusal it never needed must not make a retention cycle give way or
    // turn another customer away.
    if store.get(customer_id)?.is_none()
        && local_targets(&provided_targets, &ingest_sensors)
            .await
            .is_empty()
        && local_sensor_periods(provided_periods, &ingest_sensors)
            .await
            .is_empty()
        && !holds_any_periodic_time_series(db, &provided_series_ids)?
        && !holds_any_endpoint_data(db, &ingest_sensors, &provided_endpoint_ids).await?
    {
        return Ok(CustomerDataDeletionRequestStatus::NoLocalTargetOnThisNode);
    }

    // Asked before anything is written. The tracker is closed for the
    // whole of shutdown, so a request that arrives after it began can
    // never be finished here, and accepting one would leave an
    // `InProgress` job behind that nothing in this generation will ever
    // resolve.
    if tracker.is_closed() {
        return Ok(CustomerDataDeletionRequestStatus::BlockedByShutdown);
    }

    // The claim on the store, and the only serialization this resolver
    // needs: it is taken without awaiting, two concurrent requests cannot
    // both hold it, and dropping the guard on any path below — including
    // every early return between here and the registration — releases it.
    let deletion_guard = match coordination.begin_deletion(customer_id) {
        Ok(guard) => guard,
        Err(DeletionBlocked::SameCustomer) => {
            return Ok(CustomerDataDeletionRequestStatus::DeletionInProgress);
        }
        Err(DeletionBlocked::AnotherDeletion) => {
            return Ok(CustomerDataDeletionRequestStatus::BlockedByAnotherDeletion);
        }
        Err(DeletionBlocked::Retention) => {
            return Ok(CustomerDataDeletionRequestStatus::BlockedByRetention);
        }
    };

    // Read again rather than reused from the check above: that read
    // answered a question no claim was needed for, and the job store can
    // have moved on between the two. This one is taken under the claim,
    // which is what makes it the state the request acts on — without it a
    // request that saw no job before waiting for the sensor list could
    // overwrite a deletion that succeeded while it waited.
    //
    // Kept whole rather than consumed: it is both what this request reads
    // its decision off and what the job store is put back to if the
    // registration below loses a race with shutdown.
    let previous_job = store.get(customer_id)?;
    // Read with the job, and put back with it if the registration is refused.
    let previous_endpoint_ids = db.endpoint_deletion_job(customer_id)?;
    let previous_periods = db.sensor_deletion_periods(customer_id)?;
    let (local_targets, periodic_time_series_ids, endpoint_ids, sensor_periods) =
        if let Some(job) = &previous_job {
            match job.status {
                // This is the persisted job's answer rather than the
                // coordinator's: an `InProgress` job can outlive the
                // generation-local claim that originally started it. Startup
                // recovery resumes such a job, and normal requests report it
                // as running until it reaches a terminal state.
                CustomerDataDeletionStatus::InProgress => {
                    return Ok(CustomerDataDeletionRequestStatus::DeletionInProgress);
                }
                CustomerDataDeletionStatus::Succeeded => {
                    return Ok(CustomerDataDeletionRequestStatus::AlreadyCompleted);
                }
                CustomerDataDeletionStatus::Failed => {
                    let (targets, series_ids) =
                        retry_targets(job, &provided_targets, &provided_series_ids)?;
                    let endpoint_ids = retry_endpoint_ids(
                        previous_endpoint_ids.as_deref().unwrap_or_default(),
                        &provided_endpoint_ids,
                    )?;
                    let sensor_periods = retry_sensor_periods(&previous_periods, provided_periods)?;
                    (targets, series_ids, endpoint_ids, sensor_periods)
                }
            }
        } else {
            let targets = local_targets(&provided_targets, &ingest_sensors).await;
            let sensor_periods = local_sensor_periods(provided_periods, &ingest_sensors).await;
            if targets.is_empty()
                && sensor_periods.is_empty()
                && !holds_any_periodic_time_series(db, &provided_series_ids)?
                && !holds_any_endpoint_data(db, &ingest_sensors, &provided_endpoint_ids).await?
            {
                return Ok(CustomerDataDeletionRequestStatus::NoLocalTargetOnThisNode);
            }
            // Every given ID is stored, not only those with a window or data
            // here: deleting the data of an ID with none is a no-op.
            (
                targets,
                provided_series_ids,
                provided_endpoint_ids,
                sensor_periods.into(),
            )
        };

    let in_progress = CustomerDataDeletion {
        service_fqdn_list: local_targets,
        requested_at: now_nanos(),
        status: CustomerDataDeletionStatus::InProgress,
        completed_at: None,
        error: None,
        periodic_time_series_ids,
    };
    // Puts back what is stored beside the job.
    let restore_previous_targets = || {
        restore_previous_endpoint_ids(db, customer_id, previous_endpoint_ids.as_deref())?;
        db.set_sensor_deletion_periods(customer_id, &previous_periods)
    };
    let written = store_job(
        db,
        &store,
        customer_id,
        previous_job.is_some(),
        &in_progress,
        &endpoint_ids,
        &sensor_periods,
    );
    if let Err(e) = written {
        if let Err(undo) = restore_previous_targets() {
            error!(
                customer_id,
                "The endpoint IDs and sensor periods written for a customer data deletion job \
                 that could not be written were not undone: {undo:#}"
            );
        }
        return Err(e.into());
    }

    if let Err(e) = start_customer_deletion_worker(
        &tracker,
        deletion_guard,
        db.clone(),
        customer_id,
        in_progress.service_fqdn_list,
        in_progress.periodic_time_series_ids,
        endpoint_ids,
        sensor_periods.to_delete(),
        endpoint_flows,
        ingest_sensors,
        runtime_ingest_sensors,
        pcap_sensors,
        stream_direct_channels,
        peer_notify,
    ) {
        return refuse_registration(&e, customer_id, || {
            restore_previous_job(&store, customer_id, previous_job.as_ref())?;
            restore_previous_targets()
        });
    }
    Ok(CustomerDataDeletionRequestStatus::Accepted)
}

/// Stores a job, and before it the endpoint IDs and sensor periods that are
/// kept beside it, so that a job recovered after a restart always finds them.
/// Those a request does not name are cleared.
///
/// # Errors
///
/// Returns an error if any of them cannot be written, in which case some of
/// them may have been.
fn store_job(
    db: &Database,
    store: &CustomerDeletionJobStore<'_>,
    customer_id: u32,
    replaces_job: bool,
    job: &CustomerDataDeletion,
    endpoint_ids: &[Uuid],
    sensor_periods: &JobSensorPeriods,
) -> AnyhowResult<()> {
    if endpoint_ids.is_empty() {
        db.delete_endpoint_deletion_job(customer_id)?;
    } else {
        db.put_endpoint_deletion_job(customer_id, endpoint_ids)?;
    }
    db.set_sensor_deletion_periods(customer_id, sensor_periods)?;
    if replaces_job {
        store.update(customer_id, job)
    } else {
        store.create(customer_id, job)
    }
}

/// The sensors and periods a `Failed` retry deletes: those stored with the
/// failed job.
///
/// The retry must name every one of those sensors with the periods first
/// requested, however they are split. Whatever other sensors it names are
/// ignored. If a restart interrupted the job before it failed, the periods
/// without an end go on stopping where that restart made them stop.
///
/// # Errors
///
/// Returns an error if the request leaves out a sensor of the failed job or
/// gives it other periods.
fn retry_sensor_periods(
    stored: &JobSensorPeriods,
    provided: &[SensorDeletionPeriods],
) -> Result<JobSensorPeriods> {
    for target in stored.requested() {
        let sensor = target.sensor();
        match provided.iter().find(|other| other.sensor() == sensor) {
            None => {
                return Err(format!(
                    "Retry request must include sensor {sensor} of the failed job in sensorPeriods"
                )
                .into());
            }
            Some(other) if other != target => {
                return Err(format!(
                    "Retry request must give sensor {sensor} the same periods as the failed job"
                )
                .into());
            }
            Some(_) => {}
        }
    }
    Ok(stored.clone())
}

/// The endpoint IDs a `Failed` retry deletes: those stored with the failed
/// job.
///
/// The retry must name every one of them. Whatever else it names has been
/// blocked, as every endpoint a request names is, but is not added to the
/// job.
///
/// # Errors
///
/// Returns an error if the request leaves out an endpoint ID of the failed
/// job.
fn retry_endpoint_ids(stored: &[Uuid], provided: &[Uuid]) -> Result<Vec<Uuid>> {
    if !stored.iter().all(|id| provided.contains(id)) {
        return Err("Retry request must include every endpoint ID from the failed job".into());
    }
    Ok(stored.to_vec())
}

/// Returns whether this node holds data of any endpoint of `endpoint_ids`:
/// the endpoint is a sensor in `ingest_sensors`, or the endpoint entry's
/// column families hold its last received time, a stream state, a loss
/// record or an event.
///
/// # Errors
///
/// Returns an error if a column family cannot be read.
async fn holds_any_endpoint_data(
    db: &Database,
    ingest_sensors: &IngestSensors,
    endpoint_ids: &[Uuid],
) -> AnyhowResult<bool> {
    if endpoint_ids.is_empty() {
        return Ok(false);
    }
    {
        let sensors = ingest_sensors.read().await;
        if endpoint_ids
            .iter()
            .any(|id| sensors.contains(&id.to_string()))
        {
            return Ok(true);
        }
    }
    // The stream, loss and event column families are read whole.
    let db = db.clone();
    let endpoint_ids = endpoint_ids.to_vec();
    tokio::task::spawn_blocking(move || db.holds_endpoint_data(&endpoint_ids))
        .await
        .context("reading the endpoint data was interrupted")?
}

/// The targets a `Failed` retry deletes: those stored with the failed job.
///
/// The retry must name every one of them, and whatever else it names is
/// ignored.
///
/// # Errors
///
/// Returns an error if the request leaves out a service FQDN or a periodic
/// time series ID of the failed job.
fn retry_targets(
    job: &CustomerDataDeletion,
    provided_targets: &[String],
    provided_series_ids: &[String],
) -> Result<(Vec<String>, Vec<String>)> {
    let names_all = |stored: &[String], provided: &[String]| {
        let provided: HashSet<&str> = provided.iter().map(String::as_str).collect();
        stored.iter().all(|value| provided.contains(value.as_str()))
    };
    if !names_all(&job.service_fqdn_list, provided_targets) {
        return Err("Retry request must include every service FQDN from the failed job".into());
    }
    if !names_all(&job.periodic_time_series_ids, provided_series_ids) {
        return Err(
            "Retry request must include every periodic time series ID from the failed job".into(),
        );
    }
    Ok((
        job.service_fqdn_list.clone(),
        job.periodic_time_series_ids.clone(),
    ))
}

/// The service FQDNs of `provided` this node ingests, in the order given.
///
/// Only a first request resolves its targets this way. A `Failed` retry uses
/// the list stored with the job instead, because an earlier attempt that
/// partly succeeded may already have removed the sensors it deleted.
async fn local_targets(provided: &[String], ingest_sensors: &IngestSensors) -> Vec<String> {
    let local_sensors = ingest_sensors.read().await;
    provided
        .iter()
        .filter(|target| local_sensors.contains(*target))
        .cloned()
        .collect()
}

/// The sensors of `provided` this node ingests, with their periods, whether
/// or not it holds records in them; resolved as [`local_targets`] does.
async fn local_sensor_periods(
    provided: &[SensorDeletionPeriods],
    ingest_sensors: &IngestSensors,
) -> Vec<SensorDeletionPeriods> {
    let local_sensors = ingest_sensors.read().await;
    provided
        .iter()
        .filter(|target| local_sensors.contains(target.sensor()))
        .cloned()
        .collect()
}

/// Returns whether this node holds a periodic time series window of any of
/// the time-series generation policies `ids`, that is, a window of a series
/// `P` or `P/<IP>` for some `P` in `ids`.
///
/// # Errors
///
/// Returns an error if the periodic time series column family cannot be read.
fn holds_any_periodic_time_series(db: &Database, ids: &[String]) -> AnyhowResult<bool> {
    for id in ids {
        if db.has_periodic_time_series(id)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Answers a request whose registration the tracker refused.
///
/// The two refusals are different answers, because the reason carries more
/// than one response can. `Closed` is the shutdown this node expected to lose
/// the race to: the caller can retry elsewhere now or here after a restart, so
/// it is `BLOCKED_BY_SHUTDOWN`. `LockPoisoned` is a tracker that will admit
/// nothing again for the rest of the generation — nothing about it is a
/// shutdown, and answering as though it were would send the caller away to
/// retry against a node that will refuse every later request the same way. It
/// is raised as an error instead, and logged where it happens.
///
/// `undo` puts the job store back the way the request found it, and only a
/// request that leaves it that way is a refusal. When the undo fails, the job
/// just written remains `InProgress` with no worker registered in the current
/// generation. Startup recovery retries that persisted job in the next
/// generation; until then, later requests report it as still in progress. That
/// is a failure of the mutation, not a refusal the caller could act on, so it is
/// raised as an error.
///
/// # Errors
///
/// Returns an error if `undo` fails or if registration failed because the
/// tracker's admission lock was poisoned.
fn refuse_registration(
    spawn_error: &SpawnError,
    customer_id: u32,
    undo: impl FnOnce() -> AnyhowResult<()>,
) -> Result<CustomerDataDeletionRequestStatus> {
    match spawn_error {
        SpawnError::Closed => warn!(
            customer_id,
            "Refusing an accepted customer data deletion: the shutdown tracker would not admit it: {spawn_error}"
        ),
        SpawnError::LockPoisoned => error!(
            customer_id,
            error = %spawn_error,
            "Failed to register customer data deletion supervisor"
        ),
    }
    if let Err(e) = undo() {
        error!(
            customer_id,
            "Customer data deletion supervisor registration failed, and the job written for it \
             could not be undone: {e:#}"
        );
        return Err(format!(
            "Customer data deletion supervisor registration failed for customer {customer_id}, \
             and the job record written for it could not be undone: {e:#}. The job is left in \
             progress with nothing running it, and requests for this customer will report \
             DELETION_IN_PROGRESS until it is recovered."
        )
        .into());
    }
    match spawn_error {
        SpawnError::Closed => Ok(CustomerDataDeletionRequestStatus::BlockedByShutdown),
        SpawnError::LockPoisoned => Err(format!(
            "Failed to register customer data deletion supervisor: {spawn_error}"
        )
        .into()),
    }
}

/// Puts the job store back the way a refused request found it.
///
/// A first request wrote a job where there was none, so the job goes; a retry
/// overwrote the `Failed` job it was retrying, so that job comes back
/// unchanged — error text, completion time and all. Either way the customer is
/// left able to ask again, on this node once it restarts or on another one now.
///
/// # Errors
///
/// Returns an error if the job store cannot be written.
fn restore_previous_job(
    store: &CustomerDeletionJobStore<'_>,
    customer_id: u32,
    previous_job: Option<&CustomerDataDeletion>,
) -> AnyhowResult<()> {
    match previous_job {
        Some(job) => store.update(customer_id, job),
        None => store.delete(customer_id),
    }
}

/// Puts the endpoint IDs of customer `customer_id`'s job back the way a
/// refused request found them, as [`restore_previous_job`] does the job.
///
/// # Errors
///
/// Returns an error if the endpoint IDs cannot be written.
fn restore_previous_endpoint_ids(
    db: &Database,
    customer_id: u32,
    previous: Option<&[Uuid]>,
) -> AnyhowResult<()> {
    match previous {
        Some(ids) => db.put_endpoint_deletion_job(customer_id, ids),
        None => db.delete_endpoint_deletion_job(customer_id),
    }
}

/// The validated targets of a deletion request: service FQDNs, periodic time
/// series IDs, endpoint IDs and sensors with their periods.
type DeletionTargets = (
    Vec<String>,
    Vec<String>,
    Vec<Uuid>,
    Vec<SensorDeletionPeriods>,
);

/// Validates the four target lists of a deletion request, deduplicating
/// all but the sensor periods, which may name no sensor twice.
///
/// `serviceFqdnList` may be empty only when another list is not: a customer
/// with time-series generation policies or endpoints but no Sensor has no
/// event service name, and one whose Sensors are named with periods needs
/// none.
fn validate_deletion_targets(
    service_fqdn_list: Vec<String>,
    periodic_time_series_ids: Option<Vec<String>>,
    endpoint_ids: Option<Vec<String>>,
    sensor_periods: Option<Vec<SensorPeriodsInput>>,
) -> Result<DeletionTargets> {
    let periodic_time_series_ids =
        validate_periodic_time_series_ids(periodic_time_series_ids.unwrap_or_default())?;
    let endpoint_ids = validate_endpoint_ids(endpoint_ids.unwrap_or_default())?;
    let sensor_periods = sensor_periods.unwrap_or_default();
    if service_fqdn_list.is_empty()
        && periodic_time_series_ids.is_empty()
        && endpoint_ids.is_empty()
        && sensor_periods.is_empty()
    {
        return Err(
            "serviceFqdnList must not be empty unless periodicTimeSeriesIds, endpointIds or \
             sensorPeriods is given"
                .into(),
        );
    }
    let service_fqdn_list = validate_service_fqdn_list(service_fqdn_list)?;
    let sensor_periods = validate_sensor_periods(sensor_periods, &service_fqdn_list)?;
    Ok((
        service_fqdn_list,
        periodic_time_series_ids,
        endpoint_ids,
        sensor_periods,
    ))
}

/// Validates the sensors and periods of a request, joining the periods of a
/// sensor that touch or overlap.
///
/// # Errors
///
/// Returns an error naming the sensor if its name is not a valid service
/// FQDN that begins with `piglet.`, is named twice or is in
/// `service_fqdn_list` too, or if it has no periods or one whose end is not
/// after its start.
fn validate_sensor_periods(
    sensor_periods: Vec<SensorPeriodsInput>,
    service_fqdn_list: &[String],
) -> Result<Vec<SensorDeletionPeriods>> {
    let mut validated: Vec<SensorDeletionPeriods> = Vec::with_capacity(sensor_periods.len());
    for SensorPeriodsInput { sensor, periods } in sensor_periods {
        let refuse =
            |reason: &str| Err(format!("Invalid sensorPeriods entry {sensor:?}: {reason}").into());
        if let Err(reason) = validate_service_fqdn("sensorPeriods", &sensor) {
            return refuse(&reason);
        }
        if !sensor.starts_with(PIGLET_PREFIX) {
            return refuse("the sensor must begin with \"piglet.\"");
        }
        if service_fqdn_list.contains(&sensor) {
            return refuse("the sensor is in serviceFqdnList too");
        }
        if validated.iter().any(|target| target.sensor() == sensor) {
            return refuse("the sensor is named twice");
        }
        if periods.is_empty() {
            return refuse("the sensor has no periods");
        }
        let mut validated_periods = Vec::with_capacity(periods.len());
        for period in periods {
            let start = period.start.map_or(i64::MIN, |start| start.0);
            let end = period.end.map(|end| end.0);
            if let Some(end) = end
                && end <= start
            {
                return refuse(&format!(
                    "the end {end} of a period must be after its start {start}"
                ));
            }
            validated_periods.push(DeletionPeriod { start, end });
        }
        validated.push(SensorDeletionPeriods::new(sensor, validated_periods));
    }
    Ok(validated)
}

/// Validates the endpoint IDs of a request, keeping the first of each
/// duplicate.
///
/// Each must be a UUID, in any form [`Uuid::parse_str`] reads; it is taken in
/// the lowercase hyphenated form the endpoint's records are stored under, so
/// two spellings of one ID are duplicates.
fn validate_endpoint_ids(ids: Vec<String>) -> Result<Vec<Uuid>> {
    let mut validated = Vec::with_capacity(ids.len());
    for id in ids {
        let parsed = Uuid::parse_str(&id)
            .map_err(|e| format!("Invalid endpoint ID {id:?}: must be a UUID: {e}"))?;
        if !validated.contains(&parsed) {
            validated.push(parsed);
        }
    }
    Ok(validated)
}

/// Validates the Central Manager's time-series-generation-policy IDs, keeping
/// the first of each duplicate.
///
/// An ID is one or more ASCII decimal digits, so it can contain neither the
/// key separator `0x00` nor the series separator `/`, nor anything else that
/// would make its key ranges reach another ID's. Leading zeros are kept:
/// `"03"` and `"3"` are distinct IDs.
fn validate_periodic_time_series_ids(ids: Vec<String>) -> Result<Vec<String>> {
    let mut seen = HashSet::new();
    let mut validated = Vec::with_capacity(ids.len());
    for id in ids {
        if id.is_empty() || !id.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(format!(
                "Invalid periodic time series ID {id:?}: must be one or more ASCII decimal digits"
            )
            .into());
        }
        if seen.insert(id.clone()) {
            validated.push(id);
        }
    }
    Ok(validated)
}

fn validate_service_fqdn_list(service_fqdn_list: Vec<String>) -> Result<Vec<String>> {
    let mut seen = HashSet::new();
    let mut validated = Vec::with_capacity(service_fqdn_list.len());
    for service_fqdn in service_fqdn_list {
        validate_service_fqdn("serviceFqdnList", &service_fqdn)?;
        if seen.insert(service_fqdn.clone()) {
            validated.push(service_fqdn);
        }
    }
    Ok(validated)
}

/// Checks the form of one service FQDN of the argument `list`.
///
/// # Errors
///
/// Returns why the name is refused.
fn validate_service_fqdn(list: &str, service_fqdn: &str) -> std::result::Result<(), String> {
    if service_fqdn.is_empty() {
        return Err(format!("{list} entries must not be empty"));
    }
    if service_fqdn.chars().any(char::is_whitespace) {
        return Err(format!("{list} entries must not contain whitespace"));
    }
    let labels = service_fqdn.split('.').collect::<Vec<_>>();
    if labels.len() < 3 || labels.iter().any(|label| label.is_empty()) {
        return Err(format!("Invalid service FQDN: {service_fqdn}"));
    }
    if !matches!(labels[0], "piglet" | "reproduce") {
        return Err(format!("Unsupported service FQDN: {service_fqdn}"));
    }
    Ok(())
}

/// Deletes the records of every sensor of `sensor_periods` in its periods,
/// among them its `statistics`. Their `sensors` rows are left to
/// [`settle_period_sensors`].
///
/// # Errors
///
/// Returns an error naming the sensor whose records could not be deleted.
fn delete_sensor_periods_from_db(
    db: &Database,
    sensor_periods: &[SensorDeletionPeriods],
) -> AnyhowResult<()> {
    for target in sensor_periods {
        db.delete_sensor_periods(target, &PIGLET_COLUMN_FAMILIES)
            .with_context(|| {
                format!(
                    "cannot delete the records of {} by periods",
                    target.sensor()
                )
            })?;
    }
    Ok(())
}

/// Settles what this node keeps of every sensor of `sensor_periods` once its
/// records are deleted.
///
/// A sensor's `sensors` row, through which retention finds its records, and
/// its place in `ingest_sensors` go only if no record of it is left and, when
/// its last period has an end, it is not connected. Its announcement goes
/// with the row, or when the last period has no end. Both the check and the
/// deletion happen under the `runtime_ingest_sensors` lock, under which a
/// connecting sensor writes them, so a sensor that connects meanwhile keeps
/// both.
///
/// The connection state is dropped only for a sensor whose last period has no
/// end; otherwise the sensor may be connected for its next customer.
///
/// It blocks on the locks, so it runs on a blocking thread.
///
/// # Errors
///
/// Returns an error if the records left cannot be looked up or a row cannot
/// be deleted.
fn settle_period_sensors(
    db: &Database,
    sensor_periods: &[SensorDeletionPeriods],
    ingest_sensors: &IngestSensors,
    runtime_ingest_sensors: &RunTimeIngestSensors,
    pcap_sensors: &PcapSensors,
    stream_direct_channels: &StreamDirectChannels,
) -> AnyhowResult<()> {
    let column_families = piglet_column_families_and_statistics();
    for target in sensor_periods {
        let sensor = target.sensor();
        let goes_on = target.goes_on();
        {
            let mut runtime = runtime_ingest_sensors.blocking_write();
            let remove_sensor = (goes_on || !runtime.contains_key(sensor))
                && !db.holds_sensor_records(sensor, &column_families)?;
            if goes_on || remove_sensor {
                db.delete_packet_sources(sensor)?;
            }
            if remove_sensor {
                db.sensors_store()?
                    .delete(sensor)
                    .with_context(|| format!("cannot delete exact sensors key for {sensor}"))?;
                ingest_sensors.blocking_write().remove(sensor);
            }
            if goes_on {
                runtime.remove(sensor);
            }
        }
        if goes_on {
            pcap_sensors.blocking_write().remove(sensor);
            stream_direct_channels
                .blocking_write()
                .retain(|key, _| channel_target(key) != sensor);
        }
    }
    Ok(())
}

/// Returns the sensor whose records the channel of `key` streams.
fn channel_target(key: &StreamChannelKey) -> &str {
    match key {
        StreamChannelKey::SemiSupervised { target_sensor, .. }
        | StreamChannelKey::TimeSeriesGenerator { target_sensor, .. } => target_sensor,
    }
}

/// Deletes a job's data from the database. It blocks, taking the
/// `ReceiverStream` lock of `endpoint_flows` to delete the endpoints' stream
/// states, so it runs on a blocking thread.
fn delete_customer_data_from_db(
    db: &Database,
    endpoint_flows: &EndpointFlows,
    service_fqdn_list: &[String],
    periodic_time_series_ids: &[String],
    endpoint_ids: &[Uuid],
) -> AnyhowResult<()> {
    delete_customer_data_with(
        service_fqdn_list,
        periodic_time_series_ids,
        endpoint_ids,
        |key_prefix, cf_names| db.delete_customer_event_ranges(key_prefix, cf_names),
        |id| db.delete_periodic_time_series(id),
        |endpoint_ids| {
            for endpoint_id in endpoint_ids {
                db.delete_customer_event_ranges(
                    &endpoint_id.to_string(),
                    &ENDPOINT_RECORD_COLUMN_FAMILIES,
                )
                .with_context(|| format!("cannot delete the records of endpoint {endpoint_id}"))?;
            }
            db.delete_endpoint_history(endpoint_ids)
        },
        |endpoint_ids| endpoint_flows.lock().delete_endpoint_streams(endpoint_ids),
        |sensor| {
            db.delete_packet_sources(sensor)?;
            db.sensors_store()?.delete(sensor)
        },
    )
}

/// Deletes the event ranges of every service FQDN, the data of every endpoint
/// ID and the periodic time series of every time-series-generation-policy ID,
/// then the endpoints' stream states, then the sensors.
///
/// A series is keyed by its series ID, `P` or `P/<IP>` for a policy `P`, so
/// `delete_periodic_time_series` removes every key that starts with `P 0x00`
/// or with `P /` from the periodic time series column family, and nothing of
/// another policy.
///
/// An endpoint is a sensor named by its endpoint ID: `delete_endpoint_data`
/// deletes the endpoints' records from the column families of the endpoint
/// record kinds, their loss records under every `entry_id`, their events and
/// their last received times, none of which a blocked endpoint can write
/// again. Their stream states are deleted by `delete_endpoint_streams`, under
/// the `ReceiverStream` lock, which keeps the stream held, so that other
/// endpoints' open streams go on.
#[allow(clippy::too_many_arguments)]
fn delete_customer_data_with(
    service_fqdn_list: &[String],
    periodic_time_series_ids: &[String],
    endpoint_ids: &[Uuid],
    mut delete_event_ranges: impl FnMut(&str, &[&str]) -> AnyhowResult<()>,
    mut delete_periodic_time_series: impl FnMut(&str) -> AnyhowResult<()>,
    delete_endpoint_data: impl FnOnce(&[Uuid]) -> AnyhowResult<()>,
    delete_endpoint_streams: impl FnOnce(&[Uuid]) -> AnyhowResult<()>,
    mut delete_sensor: impl FnMut(&str) -> AnyhowResult<()>,
) -> AnyhowResult<()> {
    let piglet_column_families = piglet_column_families_and_statistics();
    for service_fqdn in service_fqdn_list {
        let column_families = if service_fqdn.starts_with(PIGLET_PREFIX) {
            piglet_column_families.as_slice()
        } else {
            REPRODUCE_COLUMN_FAMILIES.as_slice()
        };
        delete_event_ranges(service_fqdn, column_families)
            .with_context(|| format!("cannot delete customer event ranges for {service_fqdn}"))?;
    }

    if !endpoint_ids.is_empty() {
        delete_endpoint_data(endpoint_ids).context("cannot delete the data of the endpoints")?;
    }

    for id in periodic_time_series_ids {
        delete_periodic_time_series(id)
            .with_context(|| format!("cannot delete periodic time series of policy {id}"))?;
    }

    if !endpoint_ids.is_empty() {
        delete_endpoint_streams(endpoint_ids)
            .context("cannot delete the stream states of the endpoints")?;
    }

    for service_fqdn in service_fqdn_list {
        delete_sensor(service_fqdn)
            .with_context(|| format!("cannot delete exact sensors key for {service_fqdn}"))?;
    }
    for endpoint_id in endpoint_ids {
        delete_sensor(&endpoint_id.to_string())
            .with_context(|| format!("cannot delete exact sensors key for {endpoint_id}"))?;
    }
    Ok(())
}

/// Registers an accepted deletion on the generation's tracker and starts it.
///
/// Registration is what ties the deletion to shutdown. The supervisor awaits
/// the blocking worker, so a drain that waits for the supervisor waits for the
/// RocksDB range deletes too, and the generation cannot reach
/// `database.shutdown()` with a deletion still running. That is the only gate:
/// there is no deletion-specific close path.
///
/// The cancellation token is ignored on purpose. An accepted deletion is a
/// commitment recorded in the job store, and abandoning it halfway would leave
/// a customer's data partly deleted with nothing to say so — the opposite of
/// what the drain is for.
///
/// # Errors
///
/// Returns [`SpawnError`] when the tracker refuses the registration, which is
/// what a request racing the start of shutdown gets. `deletion_guard` and
/// every clone this takes then travel into a future that is dropped without
/// ever being polled, so nothing was started and the store claim is released.
/// That is also why the blocking worker is spawned inside the future rather
/// than built here: a worker built in this factory would outlive the
/// registration that was refused.
#[allow(clippy::too_many_arguments)]
fn start_customer_deletion_worker(
    tracker: &TaskTracker,
    deletion_guard: DeletionGuard,
    db: Database,
    customer_id: u32,
    service_fqdn_list: Vec<String>,
    periodic_time_series_ids: Vec<String>,
    endpoint_ids: Vec<Uuid>,
    sensor_periods: Vec<SensorDeletionPeriods>,
    endpoint_flows: Arc<EndpointFlows>,
    ingest_sensors: IngestSensors,
    runtime_ingest_sensors: RunTimeIngestSensors,
    pcap_sensors: PcapSensors,
    stream_direct_channels: StreamDirectChannels,
    peer_notify: Option<Arc<Notify>>,
) -> Result<(), SpawnError> {
    register_customer_deletion_worker(
        tracker,
        deletion_guard,
        db,
        customer_id,
        service_fqdn_list,
        periodic_time_series_ids,
        endpoint_ids,
        sensor_periods,
        endpoint_flows,
        ingest_sensors,
        runtime_ingest_sensors,
        pcap_sensors,
        stream_direct_channels,
        peer_notify,
    )
    .map(drop)
}

/// Restarts a deletion from its already-persisted job without rewriting it.
///
/// Recovery uses the stored targets, the endpoint IDs stored with the job
/// among them, and does not relay the deletion request to peers. Those
/// endpoints were blocked before the job was written, and the blocks are
/// stored, so none of them can write again. `sensor_periods` are those that
/// [`Database::resume_sensor_deletion_periods`] returns, in which no period
/// is left without an end. After successful local cleanup, the optional
/// notifier propagates the updated local sensor list. The returned tracked
/// handle lets the recovery loop await this customer's terminal outcome before
/// starting the next recovered customer under the batch's exclusive claim.
#[allow(clippy::too_many_arguments)]
pub(crate) fn start_customer_deletion_worker_from_stored_job(
    tracker: &TaskTracker,
    deletion_guard: DeletionGuard,
    db: Database,
    customer_id: u32,
    job: CustomerDataDeletion,
    endpoint_ids: Vec<Uuid>,
    sensor_periods: Vec<SensorDeletionPeriods>,
    endpoint_flows: Arc<EndpointFlows>,
    ingest_sensors: IngestSensors,
    runtime_ingest_sensors: RunTimeIngestSensors,
    pcap_sensors: PcapSensors,
    stream_direct_channels: StreamDirectChannels,
    peer_notify: Option<Arc<Notify>>,
) -> Result<tokio::task::JoinHandle<DeletionOutcome>, SpawnError> {
    register_customer_deletion_worker(
        tracker,
        deletion_guard,
        db,
        customer_id,
        job.service_fqdn_list,
        job.periodic_time_series_ids,
        endpoint_ids,
        sensor_periods,
        endpoint_flows,
        ingest_sensors,
        runtime_ingest_sensors,
        pcap_sensors,
        stream_direct_channels,
        peer_notify,
    )
}

#[allow(clippy::too_many_arguments)]
fn register_customer_deletion_worker(
    tracker: &TaskTracker,
    deletion_guard: DeletionGuard,
    db: Database,
    customer_id: u32,
    service_fqdn_list: Vec<String>,
    periodic_time_series_ids: Vec<String>,
    endpoint_ids: Vec<Uuid>,
    sensor_periods: Vec<SensorDeletionPeriods>,
    endpoint_flows: Arc<EndpointFlows>,
    ingest_sensors: IngestSensors,
    runtime_ingest_sensors: RunTimeIngestSensors,
    pcap_sensors: PcapSensors,
    stream_direct_channels: StreamDirectChannels,
    peer_notify: Option<Arc<Notify>>,
) -> Result<tokio::task::JoinHandle<DeletionOutcome>, SpawnError> {
    tracker.spawn("customer-deletion", move |_cancel| async move {
        // Held for the whole deletion and dropped with this future, so every
        // way it can end — success, failure, a panic in the supervisor, or a
        // registration that was refused — releases this customer's claim.
        // A recovery guard keeps the batch exclusive between customers.
        let _deletion_guard = deletion_guard;
        let endpoint_sensors: Vec<String> = endpoint_ids.iter().map(Uuid::to_string).collect();
        // First, under the lock `EndpointSensors::add` reads the block under,
        // so that neither a blocked endpoint's closing connection nor module
        // ingest's periodic refresh writes its `sensors` row back once it is
        // deleted, and a batch stored just before the block adds it to
        // neither sensor set again.
        if !endpoint_sensors.is_empty() {
            let mut runtime = runtime_ingest_sensors.write().await;
            for sensor in &endpoint_sensors {
                runtime.remove(sensor);
            }
        }
        let worker = tokio::task::spawn_blocking({
            let db = db.clone();
            let targets = service_fqdn_list.clone();
            let ingest_sensors = ingest_sensors.clone();
            let runtime_ingest_sensors = runtime_ingest_sensors.clone();
            let pcap_sensors = pcap_sensors.clone();
            let stream_direct_channels = stream_direct_channels.clone();
            move || {
                delete_sensor_periods_from_db(&db, &sensor_periods)?;
                delete_customer_data_from_db(
                    &db,
                    &endpoint_flows,
                    &targets,
                    &periodic_time_series_ids,
                    &endpoint_ids,
                )?;
                settle_period_sensors(
                    &db,
                    &sensor_periods,
                    &ingest_sensors,
                    &runtime_ingest_sensors,
                    &pcap_sensors,
                    &stream_direct_channels,
                )
            }
        });

        let mut runtime_targets = service_fqdn_list;
        runtime_targets.extend(endpoint_sensors);
        supervise_worker(
            worker,
            db,
            customer_id,
            runtime_targets,
            ingest_sensors,
            runtime_ingest_sensors,
            pcap_sensors,
            stream_direct_channels,
            peer_notify,
        )
        .await
    })
}

async fn cleanup_runtime_for_targets(
    targets: &[String],
    ingest_sensors: &IngestSensors,
    runtime_ingest_sensors: &RunTimeIngestSensors,
    pcap_sensors: &PcapSensors,
    stream_direct_channels: &StreamDirectChannels,
    peer_notify: Option<&Arc<Notify>>,
) {
    info!(
        target_count = targets.len(),
        "Cleaning customer runtime state"
    );

    {
        let mut ingest_sensors = ingest_sensors.write().await;
        for target in targets {
            ingest_sensors.remove(target);
        }
    }

    {
        let mut runtime_ingest_sensors = runtime_ingest_sensors.write().await;
        for target in targets {
            runtime_ingest_sensors.remove(target);
        }
    }

    {
        let mut pcap_sensors = pcap_sensors.write().await;
        for target in targets {
            pcap_sensors.remove(target);
        }
    }

    let targets = targets.iter().map(String::as_str).collect::<HashSet<_>>();
    stream_direct_channels
        .write()
        .await
        .retain(|key, _| !targets.contains(channel_target(key)));

    if let Some(notify) = peer_notify {
        notify.notify_one();
    }

    info!(
        target_count = targets.len(),
        "Customer runtime state cleaned"
    );
}

#[derive(Debug)]
pub(crate) enum DeletionOutcome {
    StatusPersisted(WorkerOutcome),
    StatusPersistenceFailed(WorkerOutcome),
}

#[derive(Debug)]
pub(crate) enum WorkerOutcome {
    Succeeded,
    Failed(String),
}

impl WorkerOutcome {
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed(_) => "failed",
        }
    }
}

const TERMINAL_STATUS_UPDATE_ATTEMPTS: usize = 2;

/// Owns the single transition from `InProgress` to a durable terminal state.
///
/// The blocking worker only performs deletion and returns its outcome. Keeping
/// persistence here ensures a failed status write can be retried without
/// repeating deletion work.
///
/// This runs inside the task [`start_customer_deletion_worker`] registered on
/// the generation's tracker, so the shutdown drain waits for it — and, through
/// the `worker.await` below, for the blocking deletion it supervises.
#[allow(clippy::too_many_arguments)]
async fn supervise_worker(
    worker: tokio::task::JoinHandle<AnyhowResult<()>>,
    db: Database,
    customer_id: u32,
    service_fqdn_list: Vec<String>,
    ingest_sensors: IngestSensors,
    runtime_ingest_sensors: RunTimeIngestSensors,
    pcap_sensors: PcapSensors,
    stream_direct_channels: StreamDirectChannels,
    peer_notify: Option<Arc<Notify>>,
) -> DeletionOutcome {
    let outcome = match worker.await {
        Ok(Ok(())) => {
            info!(customer_id, "Customer database deletion succeeded");
            cleanup_runtime_for_targets(
                &service_fqdn_list,
                &ingest_sensors,
                &runtime_ingest_sensors,
                &pcap_sensors,
                &stream_direct_channels,
                peer_notify.as_ref(),
            )
            .await;
            info!(customer_id, "Customer data deletion succeeded");
            WorkerOutcome::Succeeded
        }
        Ok(Err(err)) => {
            let message = format!("{err:#}");
            error!(customer_id, "Customer data deletion failed: {message}");
            WorkerOutcome::Failed(message)
        }
        Err(join_error) => {
            let message = format!("Customer data deletion task join failure: {join_error}");
            error!(customer_id, "{message}");
            WorkerOutcome::Failed(message)
        }
    };

    for attempt in 1..=TERMINAL_STATUS_UPDATE_ATTEMPTS {
        let update = match &outcome {
            WorkerOutcome::Succeeded => mark_job_succeeded(&db, customer_id),
            WorkerOutcome::Failed(message) => mark_job_failed(&db, customer_id, message.clone()),
        };
        match update {
            Ok(()) => return DeletionOutcome::StatusPersisted(outcome),
            Err(err) => error!(
                customer_id,
                attempt,
                max_attempts = TERMINAL_STATUS_UPDATE_ATTEMPTS,
                "Failed to persist terminal customer data deletion status: {err:#}"
            ),
        }
    }

    DeletionOutcome::StatusPersistenceFailed(outcome)
}

fn mark_job_succeeded(db: &Database, customer_id: u32) -> AnyhowResult<()> {
    let store = db.customer_deletion_job_store()?;
    let mut job = store
        .get(customer_id)?
        .ok_or_else(|| anyhow!("customer deletion job disappeared"))?;
    job.status = CustomerDataDeletionStatus::Succeeded;
    job.completed_at = Some(now_nanos());
    job.error = None;
    store.update(customer_id, &job)
}

fn mark_job_failed(db: &Database, customer_id: u32, error: String) -> AnyhowResult<()> {
    let store = db.customer_deletion_job_store()?;
    let mut job = store
        .get(customer_id)?
        .ok_or_else(|| anyhow!("customer deletion job disappeared"))?;
    job.status = CustomerDataDeletionStatus::Failed;
    job.completed_at = Some(now_nanos());
    job.error = Some(error);
    store.update(customer_id, &job)
}

fn now_nanos() -> i64 {
    DateTime::now().timestamp_nanos_opt().unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    #[cfg(feature = "cluster")]
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::time::Duration;

    use anyhow::anyhow;
    #[cfg(feature = "cluster")]
    use async_graphql_poem::GraphQL;
    use giganto_client::publish::stream::{RequestStreamRecord, STREAM_REQUEST_ALL_SENSOR};
    #[cfg(feature = "cluster")]
    use mockito::{Matcher, Server};
    #[cfg(feature = "cluster")]
    use poem::{Route, Server as PoemServer, listener::TcpAcceptor};
    use tokio::sync::Notify;

    use super::{
        CustomerDataDeletionRequestStatus, DeletionOutcome, ENDPOINT_RECORD_COLUMN_FAMILIES,
        JobSensorPeriods, PIGLET_COLUMN_FAMILIES, REPRODUCE_COLUMN_FAMILIES, SensorDeletionPeriods,
        SensorPeriodsInput, StringNumberI64, TimePeriodInput, WorkerOutcome,
        cleanup_runtime_for_targets, delete_customer_data_from_db, delete_customer_data_with,
        piglet_column_families_and_statistics, refuse_registration, restore_previous_job,
        start_customer_deletion_worker, supervise_worker, validate_deletion_targets,
        validate_service_fqdn_list,
    };
    #[cfg(feature = "cluster")]
    use super::{
        CustomerDataDeletionResult, CustomerDataDeletionStatusOutput,
        PEER_CUSTOMER_DATA_DELETION_RESULT_QUERY, PEER_DELETE_CUSTOMER_DATA_MUTATION,
        aggregate_deletion_request_statuses, merge_customer_data_deletion_results,
    };
    #[cfg(feature = "cluster")]
    use crate::comm::peer::PeerIdentity;
    #[cfg(feature = "cluster")]
    use crate::graphql::StringNumberU32;
    #[cfg(feature = "cluster")]
    use crate::graphql::tests::GRAPHQL_PEER_QUIC_PORT;
    use crate::{
        cancellation::{SpawnError, TaskTracker},
        comm::{
            IngestSensors, PcapSensors, RunTimeIngestSensors, StreamDirectChannels,
            new_ingest_sensors, new_pcap_sensors, new_runtime_ingest_sensors,
            new_stream_direct_channels, peer::tests::fixtures::SensorListPeerHarness,
            stream_channel_key::StreamChannelKey,
        },
        datetime::DateTime,
        graphql::tests::TestSchema,
        storage::{
            CustomerDataDeletion, CustomerDataDeletionStatus, Database, DbOptions,
            PERIODIC_TIME_SERIES_CF, deletion_coordination::CustomerDeletionCoordinator,
        },
    };

    fn delete_customer_data_mutation(targets: &[&str], customer_id: u32) -> String {
        let targets = targets
            .iter()
            .map(|target| format!("\"{target}\""))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            r#"mutation {{
                deleteCustomerData(serviceFqdnList: [{targets}] customerId: "{customer_id}")
            }}"#
        )
    }

    fn delete_customer_data_with_series_mutation(
        targets: &[&str],
        series_ids: &[&str],
        customer_id: u32,
    ) -> String {
        // JSON string escapes are valid GraphQL string escapes, so an ID with
        // a control character reaches the resolver instead of the parser.
        let quoted = |values: &[&str]| {
            values
                .iter()
                .map(|value| serde_json::to_string(value).unwrap())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let targets = quoted(targets);
        let series_ids = quoted(series_ids);
        format!(
            r#"mutation {{
                deleteCustomerData(
                    serviceFqdnList: [{targets}]
                    customerId: "{customer_id}"
                    periodicTimeSeriesIds: [{series_ids}]
                )
            }}"#
        )
    }

    /// Deletes `fqdns` and `series` from `db`, as a job naming no endpoint
    /// does.
    fn delete_from_db(db: &Database, fqdns: &[String], series: &[String]) -> anyhow::Result<()> {
        let flows = crate::comm::endpoint::EndpointFlows::new(db.clone());
        delete_customer_data_from_db(db, &flows, fqdns, series, &[])
    }

    fn series_key(id: &str) -> Vec<u8> {
        event_key(id, &1_i64.to_be_bytes())
    }

    fn put_series(db: &Database, ids: &[&str]) {
        for id in ids {
            db.put_cf_for_test(PERIODIC_TIME_SERIES_CF, &series_key(id), b"series")
                .unwrap();
        }
    }

    fn series_present(db: &Database, id: &str) -> bool {
        db.get_cf_for_test(PERIODIC_TIME_SERIES_CF, &series_key(id))
            .unwrap()
            .is_some()
    }

    async fn customer_data_deletion_result(
        schema: &TestSchema,
        customer_id: u32,
    ) -> serde_json::Value {
        let response = schema
            .execute(&format!(
                r#"query {{
                    customerDataDeletionResult(customerId: "{customer_id}") {{
                        customerId
                        requestedAt
                        serviceFqdnList
                        status
                        completedAt
                        error
                    }}
                }}"#
            ))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        response.data.into_json().unwrap()["customerDataDeletionResult"].clone()
    }

    fn job_status(db: &Database, customer_id: u32) -> Option<CustomerDataDeletionStatus> {
        db.customer_deletion_job_store()
            .unwrap()
            .get(customer_id)
            .unwrap()
            .map(|job| job.status)
    }

    type RuntimeState = (
        IngestSensors,
        RunTimeIngestSensors,
        PcapSensors,
        StreamDirectChannels,
    );

    fn runtime_state(db: &Database) -> RuntimeState {
        (
            new_ingest_sensors(db),
            new_runtime_ingest_sensors(),
            new_pcap_sensors(),
            new_stream_direct_channels(),
        )
    }

    async fn supervise_test_worker(
        worker: tokio::task::JoinHandle<anyhow::Result<()>>,
        db: Database,
        customer_id: u32,
        service_fqdn_list: Vec<String>,
        runtime_state: &RuntimeState,
        peer_notify: Option<Arc<Notify>>,
    ) -> DeletionOutcome {
        supervise_worker(
            worker,
            db,
            customer_id,
            service_fqdn_list,
            runtime_state.0.clone(),
            runtime_state.1.clone(),
            runtime_state.2.clone(),
            runtime_state.3.clone(),
            peer_notify,
        )
        .await
    }

    async fn seed_runtime_target(runtime_state: &RuntimeState, target: &str) -> StreamChannelKey {
        runtime_state.0.write().await.insert(target.to_string());
        runtime_state
            .1
            .write()
            .await
            .insert(target.to_string(), DateTime::now());
        runtime_state
            .2
            .write()
            .await
            .insert(target.to_string(), Vec::new());
        let key = StreamChannelKey::SemiSupervised {
            publisher_sensor: "publisher".to_string(),
            target_sensor: target.to_string(),
            record_type: RequestStreamRecord::Conn,
        };
        let (sender, _receiver) = crate::comm::stream_channel::stream_channel("test".to_string());
        runtime_state.3.write().await.insert(key.clone(), sender);
        key
    }

    async fn assert_runtime_target_present(
        runtime_state: &RuntimeState,
        target: &str,
        channel_key: &StreamChannelKey,
    ) {
        assert!(runtime_state.0.read().await.contains(target));
        assert!(runtime_state.1.read().await.contains_key(target));
        assert!(runtime_state.2.read().await.contains_key(target));
        assert!(runtime_state.3.read().await.contains_key(channel_key));
    }

    fn event_key(service_fqdn: &str, suffix: &[u8]) -> Vec<u8> {
        let mut key = service_fqdn.as_bytes().to_vec();
        key.push(0);
        key.extend_from_slice(suffix);
        key
    }

    async fn wait_for_terminal_job(db: &Database, customer_id: u32) -> CustomerDataDeletion {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let job = db
                .customer_deletion_job_store()
                .unwrap()
                .get(customer_id)
                .unwrap()
                .unwrap();
            if job.status != CustomerDataDeletionStatus::InProgress {
                return job;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "customer deletion job did not finish"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn wait_for_claim_release(coordination: &CustomerDeletionCoordinator) {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !coordination.is_idle() {
            assert!(
                std::time::Instant::now() < deadline,
                "customer deletion claim was not released"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[test]
    fn validates_and_deduplicates_service_fqdns() {
        let result = validate_service_fqdn_list(vec![
            "piglet.node1.example.test".to_string(),
            "reproduce.node2.example.test".to_string(),
            "piglet.node1.example.test".to_string(),
        ])
        .unwrap();
        assert_eq!(
            result,
            ["piglet.node1.example.test", "reproduce.node2.example.test"]
        );
    }

    #[test]
    fn rejects_invalid_service_fqdns() {
        let invalid_lists = [
            vec![""],
            vec!["piglet.node1"],
            vec!["piglet..example.test"],
            vec!["piglet.node 1.example.test"],
            vec!["Piglet.node1.example.test"],
            vec!["manager.node1.example.test"],
        ];
        for invalid in invalid_lists {
            assert!(
                validate_service_fqdn_list(invalid.into_iter().map(str::to_string).collect())
                    .is_err()
            );
        }
    }

    #[test]
    fn validates_and_deduplicates_periodic_time_series_ids() {
        let ids = |ids: &[&str]| Some(ids.iter().map(ToString::to_string).collect::<Vec<_>>());
        let (fqdns, series_ids, _, _) = validate_deletion_targets(
            vec!["piglet.node1.example.test".to_string()],
            ids(&["3", "10", "3", "03", "0"]),
            None,
            None,
        )
        .unwrap();
        assert_eq!(fqdns, ["piglet.node1.example.test"]);
        assert_eq!(series_ids, ["3", "10", "03", "0"]);

        let (fqdns, series_ids, _, _) =
            validate_deletion_targets(Vec::new(), ids(&["7"]), None, None).unwrap();
        assert_eq!(fqdns, Vec::<String>::new());
        assert_eq!(series_ids, ["7"]);

        let (_, series_ids, _, _) = validate_deletion_targets(
            vec!["piglet.node1.example.test".to_string()],
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(series_ids, Vec::<String>::new());
    }

    #[test]
    fn rejects_invalid_periodic_time_series_ids_and_empty_targets() {
        for invalid in ["", "3a", " 3", "3 ", "-3", "+3", "\0", "3\x003", "１"] {
            let message = validate_deletion_targets(
                vec!["piglet.node1.example.test".to_string()],
                Some(vec!["1".to_string(), invalid.to_string()]),
                None,
                None,
            )
            .unwrap_err()
            .message;
            assert!(
                message.contains(&format!("{invalid:?}")),
                "the refusal must name {invalid:?}: {message}"
            );
        }

        assert!(validate_deletion_targets(Vec::new(), None, None, None).is_err());
        assert!(
            validate_deletion_targets(
                Vec::new(),
                Some(Vec::new()),
                Some(Vec::new()),
                Some(Vec::new())
            )
            .is_err()
        );
        assert!(
            validate_deletion_targets(
                vec!["piglet.node1".to_string()],
                Some(vec!["7".to_string()]),
                None,
                None,
            )
            .is_err()
        );
    }

    #[cfg(feature = "cluster")]
    #[test]
    fn mutation_status_aggregation_follows_cluster_rules() {
        use CustomerDataDeletionRequestStatus::{
            Accepted, AlreadyCompleted, BlockedByRetention, BlockedByShutdown, DeletionInProgress,
            NoLocalTargetOnThisNode,
        };

        assert_eq!(
            aggregate_deletion_request_statuses(vec![
                ("node-b".to_string(), Accepted),
                ("node-a".to_string(), NoLocalTargetOnThisNode),
                ("node-c".to_string(), AlreadyCompleted),
            ])
            .unwrap(),
            Accepted
        );
        assert_eq!(
            aggregate_deletion_request_statuses(vec![
                ("node-b".to_string(), NoLocalTargetOnThisNode),
                ("node-a".to_string(), NoLocalTargetOnThisNode),
            ])
            .unwrap(),
            NoLocalTargetOnThisNode
        );
        assert_eq!(
            aggregate_deletion_request_statuses(vec![
                ("node-b".to_string(), AlreadyCompleted),
                ("node-a".to_string(), NoLocalTargetOnThisNode),
            ])
            .unwrap(),
            AlreadyCompleted
        );
        assert_eq!(
            aggregate_deletion_request_statuses(vec![
                ("node-a".to_string(), Accepted),
                ("node-b".to_string(), DeletionInProgress),
            ])
            .unwrap(),
            Accepted
        );
        assert_eq!(
            aggregate_deletion_request_statuses(vec![
                ("node-a".to_string(), Accepted),
                ("node-b".to_string(), DeletionInProgress),
                ("node-c".to_string(), AlreadyCompleted),
            ])
            .unwrap(),
            Accepted
        );
        assert_eq!(
            aggregate_deletion_request_statuses(vec![
                ("node-a".to_string(), DeletionInProgress),
                ("node-b".to_string(), AlreadyCompleted),
            ])
            .unwrap(),
            DeletionInProgress
        );

        let partial = aggregate_deletion_request_statuses(vec![
            ("node-c".to_string(), BlockedByShutdown),
            ("node-a".to_string(), Accepted),
            ("node-b".to_string(), BlockedByRetention),
        ])
        .unwrap_err()
        .message;
        assert_eq!(
            partial,
            "Customer data deletion was accepted by only part of the target Giganto nodes. \
             Accepted tasks will continue running. Non-accepted statuses: \
             [(\"node-b\", BlockedByRetention), (\"node-c\", BlockedByShutdown)]"
        );

        let rejected = aggregate_deletion_request_statuses(vec![
            ("node-b".to_string(), BlockedByShutdown),
            ("node-a".to_string(), BlockedByRetention),
        ])
        .unwrap_err()
        .message;
        assert_eq!(
            rejected,
            "Customer data deletion was not accepted by any target Giganto node. Target \
             statuses: [(\"node-a\", BlockedByRetention), (\"node-b\", BlockedByShutdown)]"
        );
    }

    #[cfg(feature = "cluster")]
    #[test]
    fn deletion_results_merge_targets_timestamps_status_and_errors() {
        let first_requested = DateTime::from_timestamp_nanos(10);
        let later_requested = DateTime::from_timestamp_nanos(20);
        let first_completed = DateTime::from_timestamp_nanos(30);
        let later_completed = DateTime::from_timestamp_nanos(40);
        let merged = merge_customer_data_deletion_results(
            77,
            vec![
                (
                    "node-b".to_string(),
                    CustomerDataDeletionResult {
                        customer_id: StringNumberU32(77),
                        requested_at: later_requested,
                        service_fqdn_list: vec![
                            "reproduce.b.example.test".to_string(),
                            "piglet.shared.example.test".to_string(),
                        ],
                        status: CustomerDataDeletionStatusOutput::Failed,
                        completed_at: Some(later_completed),
                        error: Some("disk failure".to_string()),
                    },
                ),
                (
                    "node-a".to_string(),
                    CustomerDataDeletionResult {
                        customer_id: StringNumberU32(77),
                        requested_at: first_requested,
                        service_fqdn_list: vec![
                            "piglet.a.example.test".to_string(),
                            "piglet.shared.example.test".to_string(),
                        ],
                        status: CustomerDataDeletionStatusOutput::Succeeded,
                        completed_at: Some(first_completed),
                        error: None,
                    },
                ),
            ],
        )
        .unwrap();

        assert_eq!(merged.customer_id, StringNumberU32(77));
        assert_eq!(merged.requested_at, first_requested);
        assert_eq!(merged.completed_at, Some(later_completed));
        assert_eq!(merged.status, CustomerDataDeletionStatusOutput::Failed);
        assert_eq!(
            merged.service_fqdn_list,
            [
                "piglet.a.example.test",
                "piglet.shared.example.test",
                "reproduce.b.example.test",
            ]
        );
        assert_eq!(merged.error.as_deref(), Some("node-b: disk failure"));

        let in_progress = merge_customer_data_deletion_results(
            77,
            vec![
                (
                    "node-a".to_string(),
                    CustomerDataDeletionResult {
                        customer_id: StringNumberU32(77),
                        requested_at: first_requested,
                        service_fqdn_list: vec!["piglet.a.example.test".to_string()],
                        status: CustomerDataDeletionStatusOutput::Failed,
                        completed_at: Some(later_completed),
                        error: Some("disk failure".to_string()),
                    },
                ),
                (
                    "node-b".to_string(),
                    CustomerDataDeletionResult {
                        customer_id: StringNumberU32(77),
                        requested_at: first_requested,
                        service_fqdn_list: Vec::new(),
                        status: CustomerDataDeletionStatusOutput::Succeeded,
                        completed_at: Some(first_completed),
                        error: None,
                    },
                ),
                (
                    "node-c".to_string(),
                    CustomerDataDeletionResult {
                        customer_id: StringNumberU32(77),
                        requested_at: later_requested,
                        service_fqdn_list: Vec::new(),
                        status: CustomerDataDeletionStatusOutput::InProgress,
                        completed_at: None,
                        error: None,
                    },
                ),
            ],
        )
        .unwrap();
        assert_eq!(
            in_progress.status,
            CustomerDataDeletionStatusOutput::InProgress
        );
        assert_eq!(in_progress.completed_at, None);
        assert_eq!(in_progress.error.as_deref(), Some("node-a: disk failure"));
    }

    #[cfg(feature = "cluster")]
    #[tokio::test]
    async fn mutation_broadcasts_original_input_without_requested_at() {
        let target = "piglet.peer.example.test";
        let customer_id = 91;
        let mut server = Server::new_async().await;
        let expected_body = serde_json::json!({
            "variables": {
                "serviceFqdnList": [target],
                "customerId": customer_id.to_string(),
                "requestFromPeer": true,
                "periodicTimeSeriesIds": [],
            },
            "query": PEER_DELETE_CUSTOMER_DATA_MUTATION,
            "operationName": "DeleteCustomerDataForPeer",
        });
        assert!(expected_body["variables"].get("requestedAt").is_none());
        let peer = server
            .mock("POST", "/graphql")
            .match_body(Matcher::Json(expected_body))
            .with_status(200)
            .with_body(r#"{"data":{"deleteCustomerData":"ACCEPTED"}}"#)
            .create_async()
            .await;
        let schema = TestSchema::new_with_graphql_peer(server.socket_address().port());

        let response = schema
            .execute(&delete_customer_data_mutation(&[target], customer_id))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(response.data.to_string(), "{deleteCustomerData: ACCEPTED}");
        peer.assert_async().await;
    }

    #[cfg(feature = "cluster")]
    #[tokio::test]
    async fn mutation_relays_validated_periodic_time_series_ids_to_peers() {
        let customer_id = 97;
        let mut server = Server::new_async().await;
        let expected_body = serde_json::json!({
            "variables": {
                "serviceFqdnList": [],
                "customerId": customer_id.to_string(),
                "requestFromPeer": true,
                "periodicTimeSeriesIds": ["3", "10"],
            },
            "query": PEER_DELETE_CUSTOMER_DATA_MUTATION,
            "operationName": "DeleteCustomerDataForPeer",
        });
        let peer = server
            .mock("POST", "/graphql")
            .match_body(Matcher::Json(expected_body))
            .with_status(200)
            .with_body(r#"{"data":{"deleteCustomerData":"ACCEPTED"}}"#)
            .create_async()
            .await;
        let schema = TestSchema::new_with_graphql_peer(server.socket_address().port());

        let response = schema
            .execute(&delete_customer_data_with_series_mutation(
                &[],
                &["3", "10", "3"],
                customer_id,
            ))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(response.data.to_string(), "{deleteCustomerData: ACCEPTED}");
        peer.assert_async().await;
    }

    /// A peer reached through a real GraphQL endpoint parses the relayed
    /// mutation, IDs included, and deletes the series it holds.
    #[cfg(feature = "cluster")]
    #[tokio::test]
    async fn peer_receives_periodic_time_series_ids_and_deletes_its_series() {
        let customer_id = 98;
        let peer = TestSchema::new_with_ingest_sensors(&[]);
        put_series(&peer.db, &["3", "30"]);

        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let acceptor = TcpAcceptor::from_std(listener).unwrap();
        let app = Route::new().at("/graphql", GraphQL::new(peer.schema.clone()));
        let server = tokio::spawn(PoemServer::new_with_acceptor(acceptor).run(app));
        let initiating_node = TestSchema::new_with_graphql_peer(port);

        let response = initiating_node
            .execute(&delete_customer_data_with_series_mutation(
                &[],
                &["3"],
                customer_id,
            ))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(response.data.to_string(), "{deleteCustomerData: ACCEPTED}");

        let completed = wait_for_terminal_job(&peer.db, customer_id).await;
        assert_eq!(completed.status, CustomerDataDeletionStatus::Succeeded);
        assert_eq!(completed.periodic_time_series_ids, ["3"]);
        assert!(!series_present(&peer.db, "3"));
        assert!(series_present(&peer.db, "30"));
        assert_eq!(
            job_status(&initiating_node.db, customer_id),
            None,
            "the initiating node holds no series of the ID"
        );

        server.abort();
        let _ = server.await;
    }

    #[cfg(feature = "cluster")]
    #[tokio::test]
    async fn relay_retries_failed_job_after_sensor_ownership_removal() {
        let target = "piglet.peer.example.test";
        let customer_id = 96;
        let peer = TestSchema::new_with_ingest_sensors(&[]);
        let failed = CustomerDataDeletion {
            service_fqdn_list: vec![target.to_string()],
            requested_at: 1,
            status: CustomerDataDeletionStatus::Failed,
            completed_at: Some(2),
            error: Some("old failure".to_string()),
            periodic_time_series_ids: Vec::new(),
        };
        peer.db
            .customer_deletion_job_store()
            .unwrap()
            .create(customer_id, &failed)
            .unwrap();
        assert!(!peer.ingest_sensors.read().await.contains(target));

        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let acceptor = TcpAcceptor::from_std(listener).unwrap();
        let app = Route::new().at("/graphql", GraphQL::new(peer.schema.clone()));
        let server = tokio::spawn(PoemServer::new_with_acceptor(acceptor).run(app));
        let initiating_node = TestSchema::new_with_graphql_peer(port);

        let response = initiating_node
            .execute(&delete_customer_data_mutation(&[target], customer_id))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(response.data.to_string(), "{deleteCustomerData: ACCEPTED}");

        let completed = wait_for_terminal_job(&peer.db, customer_id).await;
        assert!(completed.requested_at > failed.requested_at);
        assert_eq!(completed.service_fqdn_list, [target]);
        assert_eq!(completed.status, CustomerDataDeletionStatus::Succeeded);

        server.abort();
        let _ = server.await;
    }

    #[cfg(feature = "cluster")]
    #[tokio::test]
    async fn peer_requests_do_not_relay_recursively() {
        let mut server = Server::new_async().await;
        let no_relay = server
            .mock("POST", "/graphql")
            .match_body(Matcher::Any)
            .expect(0)
            .create_async()
            .await;
        let schema = TestSchema::new_with_graphql_peer(server.socket_address().port());
        let response = schema
            .execute(
                r#"mutation {
                    deleteCustomerData(
                        serviceFqdnList: ["piglet.peer.example.test"]
                        customerId: "92"
                        requestFromPeer: true
                    )
                }"#,
            )
            .await;
        assert_eq!(
            response.data.to_string(),
            "{deleteCustomerData: NO_LOCAL_TARGET_ON_THIS_NODE}"
        );
        let response = schema
            .execute(
                r#"query {
                    customerDataDeletionResult(customerId: "92" requestFromPeer: true) {
                        customerId
                    }
                }"#,
            )
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.to_string(),
            "{customerDataDeletionResult: null}"
        );
        no_relay.assert_async().await;
    }

    #[cfg(feature = "cluster")]
    #[tokio::test]
    async fn split_nodes_store_only_local_targets_and_generate_local_timestamps() {
        let piglet = "piglet.node-a.example.test";
        let reproduce = "reproduce.node-b.example.test";
        let request = format!(
            r#"mutation {{
                deleteCustomerData(
                    serviceFqdnList: ["{piglet}", "{reproduce}"]
                    customerId: "93"
                    requestFromPeer: true
                )
            }}"#
        );

        let first = TestSchema::new_with_ingest_sensors(&[piglet]);
        let first_response = first.execute(&request).await;
        assert_eq!(
            first_response.data.to_string(),
            "{deleteCustomerData: ACCEPTED}"
        );
        assert_eq!(
            first
                .top_level_tracker
                .drain(Duration::from_secs(5))
                .await
                .unwrap(),
            crate::cancellation::DrainOutcome::Drained,
        );
        let first_job = wait_for_terminal_job(&first.db, 93).await;
        // Release the first node's database before opening the independent
        // second node, keeping file usage bounded during parallel tests.
        drop(first);

        let second = TestSchema::new_with_ingest_sensors(&[reproduce]);
        let second_response = second.execute(&request).await;
        assert_eq!(
            second_response.data.to_string(),
            "{deleteCustomerData: ACCEPTED}"
        );
        let second_job = wait_for_terminal_job(&second.db, 93).await;
        assert_eq!(first_job.service_fqdn_list, [piglet]);
        assert_eq!(second_job.service_fqdn_list, [reproduce]);
        assert_ne!(first_job.requested_at, second_job.requested_at);
    }

    #[cfg(feature = "cluster")]
    #[tokio::test]
    async fn result_query_reads_every_peer_and_merges_node_local_jobs() {
        let customer_id = 94;
        let local_target = "piglet.local.example.test";
        let peer_target = "reproduce.peer.example.test";
        let local_requested = 10;
        let local_completed = 30;
        let peer_requested = 20;
        let peer_completed = 40;
        let mut server = Server::new_async().await;
        let expected_body = serde_json::json!({
            "variables": {
                "customerId": customer_id.to_string(),
                "requestFromPeer": true,
            },
            "query": PEER_CUSTOMER_DATA_DELETION_RESULT_QUERY,
            "operationName": "CustomerDataDeletionResultForPeer",
        });
        let peer = server
            .mock("POST", "/graphql")
            .match_body(Matcher::Json(expected_body))
            .with_status(200)
            .with_body(
                serde_json::json!({
                    "data": {
                        "customerDataDeletionResult": {
                            "customerId": customer_id.to_string(),
                            "requestedAt": DateTime::from_timestamp_nanos(peer_requested),
                            "serviceFqdnList": [peer_target, local_target],
                            "status": "FAILED",
                            "completedAt": DateTime::from_timestamp_nanos(peer_completed),
                            "error": "peer failure",
                        }
                    }
                })
                .to_string(),
            )
            .create_async()
            .await;
        let endpoint = server.socket_address();
        let schema = TestSchema::new_with_graphql_peer(endpoint.port());
        schema
            .db
            .customer_deletion_job_store()
            .unwrap()
            .create(
                customer_id,
                &CustomerDataDeletion {
                    service_fqdn_list: vec![local_target.to_string()],
                    requested_at: local_requested,
                    status: CustomerDataDeletionStatus::Succeeded,
                    completed_at: Some(local_completed),
                    error: None,
                    periodic_time_series_ids: Vec::new(),
                },
            )
            .unwrap();

        let result = customer_data_deletion_result(&schema, customer_id).await;
        assert_eq!(result["status"], "FAILED");
        assert_eq!(
            result["requestedAt"],
            serde_json::json!(DateTime::from_timestamp_nanos(local_requested))
        );
        assert_eq!(
            result["completedAt"],
            serde_json::json!(DateTime::from_timestamp_nanos(peer_completed))
        );
        assert_eq!(
            result["serviceFqdnList"],
            serde_json::json!([local_target, peer_target])
        );
        assert_eq!(result["error"], format!("{endpoint}: peer failure"));
        peer.assert_async().await;
    }

    /// A peer known only from its inbound connection is reached by the name
    /// it advertised, recorded after the schema was built.
    #[cfg(feature = "cluster")]
    #[tokio::test]
    async fn peer_recorded_after_the_schema_is_built_is_reached_by_name() {
        const INBOUND_PEER_NAME: &str = "inbound.giganto.example.test";
        let mut server = Server::new_async().await;
        let port = server.socket_address().port();
        let peer = server
            .mock("POST", "/graphql")
            .match_header("host", format!("{INBOUND_PEER_NAME}:{port}").as_str())
            .with_status(200)
            .with_body(r#"{"data":{"customerDataDeletionResult":null}}"#)
            .create_async()
            .await;
        let schema = TestSchema::new_with_unrecorded_graphql_peer(port);
        schema.peer_idents.write().await.insert(PeerIdentity {
            addr: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), GRAPHQL_PEER_QUIC_PORT),
            hostname: INBOUND_PEER_NAME.to_string(),
        });

        assert_eq!(
            customer_data_deletion_result(&schema, 93).await,
            serde_json::Value::Null
        );
        peer.assert_async().await;
    }

    /// A connected peer with no recorded identity is sent nothing, and the
    /// refusal names its IP in the error and in one WARN line.
    #[cfg(feature = "cluster")]
    #[tokio::test]
    async fn peer_without_a_recorded_identity_is_refused() {
        const REFUSAL: &str =
            "Peer GraphQL request to 127.0.0.1 refused: no recorded peer identity";
        let (logs, _guard) = crate::test_bootroot::capture_logs();
        let mut server = Server::new_async().await;
        let peer = server
            .mock("POST", "/graphql")
            .match_body(Matcher::Any)
            .expect(0)
            .create_async()
            .await;
        let schema = TestSchema::new_with_unrecorded_graphql_peer(server.socket_address().port());

        let response = schema
            .execute(r#"query { customerDataDeletionResult(customerId: "92") { customerId } }"#)
            .await;
        assert_eq!(response.data.to_string(), "null");
        assert_eq!(
            response
                .errors
                .iter()
                .map(|error| error.message.as_str())
                .collect::<Vec<_>>(),
            [REFUSAL]
        );
        let contents = logs.contents();
        let warnings: Vec<_> = contents
            .lines()
            .filter(|line| line.contains(" WARN ") && line.contains(REFUSAL))
            .collect();
        assert_eq!(warnings.len(), 1, "{contents}");
        peer.assert_async().await;
    }

    #[cfg(feature = "cluster")]
    #[tokio::test]
    async fn peer_communication_failure_is_an_error_but_local_work_continues() {
        let target = "piglet.local.example.test";
        let mut server = Server::new_async().await;
        let peer = server
            .mock("POST", "/graphql")
            .match_body(Matcher::Any)
            .with_status(500)
            .create_async()
            .await;
        let schema = TestSchema::new_with_graphql_peer(server.socket_address().port());
        schema
            .ingest_sensors
            .write()
            .await
            .insert(target.to_string());

        let response = schema
            .execute(&delete_customer_data_mutation(&[target], 95))
            .await;
        assert_eq!(response.data.to_string(), "null");
        assert!(
            response.errors[0]
                .message
                .contains("Peer giganto's response status is not success")
        );
        assert_eq!(
            wait_for_terminal_job(&schema.db, 95).await.status,
            CustomerDataDeletionStatus::Succeeded
        );
        peer.assert_async().await;
    }

    #[tokio::test]
    async fn query_returns_exact_job_and_null_for_missing_customer() {
        const CUSTOMER_ID: u32 = 4_000_000_042;
        let schema = TestSchema::new_with_ingest_sensors(&[]);
        let requested_at = 1_709_528_767_123_456_789;
        let job = CustomerDataDeletion {
            service_fqdn_list: vec![
                "piglet.node1.example.test".to_string(),
                "reproduce.node2.example.test".to_string(),
            ],
            requested_at,
            status: CustomerDataDeletionStatus::InProgress,
            completed_at: None,
            error: None,
            periodic_time_series_ids: Vec::new(),
        };
        schema
            .db
            .customer_deletion_job_store()
            .unwrap()
            .create(CUSTOMER_ID, &job)
            .unwrap();

        assert_eq!(
            customer_data_deletion_result(&schema, CUSTOMER_ID).await,
            serde_json::json!({
                "customerId": CUSTOMER_ID.to_string(),
                "requestedAt": DateTime::from_timestamp_nanos(requested_at),
                "serviceFqdnList": [
                    "piglet.node1.example.test",
                    "reproduce.node2.example.test"
                ],
                "status": "IN_PROGRESS",
                "completedAt": null,
                "error": null,
            })
        );
        assert_eq!(
            customer_data_deletion_result(&schema, CUSTOMER_ID - 1).await,
            serde_json::Value::Null
        );
    }

    #[tokio::test]
    async fn query_isolates_jobs_by_customer_id() {
        const STORED_CUSTOMER_ID: u32 = 0x0102_0304;
        const OTHER_CUSTOMER_ID: u32 = 0x0403_0201;
        let schema = TestSchema::new_with_ingest_sensors(&[]);
        schema
            .db
            .customer_deletion_job_store()
            .unwrap()
            .create(
                STORED_CUSTOMER_ID,
                &CustomerDataDeletion {
                    service_fqdn_list: vec!["piglet.node1.example.test".to_string()],
                    requested_at: 1,
                    status: CustomerDataDeletionStatus::Succeeded,
                    completed_at: Some(2),
                    error: None,
                    periodic_time_series_ids: Vec::new(),
                },
            )
            .unwrap();

        assert_eq!(
            customer_data_deletion_result(&schema, OTHER_CUSTOMER_ID).await,
            serde_json::Value::Null
        );
    }

    #[tokio::test]
    async fn query_restores_each_persisted_state_and_failure_details() {
        const IN_PROGRESS: u32 = 501;
        const SUCCEEDED: u32 = 502;
        const FAILED: u32 = 503;
        let schema = TestSchema::new_with_ingest_sensors(&[]);
        let in_progress = CustomerDataDeletion {
            service_fqdn_list: vec!["piglet.in-progress.example.test".to_string()],
            requested_at: 1_700_000_000_000_000_001,
            status: CustomerDataDeletionStatus::InProgress,
            completed_at: None,
            error: None,
            periodic_time_series_ids: Vec::new(),
        };
        let succeeded = CustomerDataDeletion {
            service_fqdn_list: vec!["reproduce.succeeded.example.test".to_string()],
            requested_at: 1_700_000_000_000_000_002,
            status: CustomerDataDeletionStatus::Succeeded,
            completed_at: Some(1_700_000_001_000_000_002),
            error: None,
            periodic_time_series_ids: Vec::new(),
        };
        let failed = CustomerDataDeletion {
            service_fqdn_list: vec![
                "piglet.failed.example.test".to_string(),
                "reproduce.failed.example.test".to_string(),
            ],
            requested_at: 1_700_000_000_000_000_003,
            status: CustomerDataDeletionStatus::Failed,
            completed_at: Some(1_700_000_001_000_000_003),
            error: Some("persisted deletion failure".to_string()),
            periodic_time_series_ids: Vec::new(),
        };
        let store = schema.db.customer_deletion_job_store().unwrap();
        store.create(IN_PROGRESS, &in_progress).unwrap();
        store
            .create(
                SUCCEEDED,
                &CustomerDataDeletion {
                    status: CustomerDataDeletionStatus::InProgress,
                    completed_at: None,
                    ..succeeded.clone()
                },
            )
            .unwrap();
        store.update(SUCCEEDED, &succeeded).unwrap();
        store
            .create(
                FAILED,
                &CustomerDataDeletion {
                    status: CustomerDataDeletionStatus::InProgress,
                    completed_at: None,
                    error: None,
                    ..failed.clone()
                },
            )
            .unwrap();
        store.update(FAILED, &failed).unwrap();

        assert_eq!(
            customer_data_deletion_result(&schema, IN_PROGRESS).await,
            serde_json::json!({
                "customerId": IN_PROGRESS.to_string(),
                "requestedAt": DateTime::from_timestamp_nanos(in_progress.requested_at),
                "serviceFqdnList": in_progress.service_fqdn_list,
                "status": "IN_PROGRESS",
                "completedAt": null,
                "error": null,
            })
        );
        assert_eq!(
            customer_data_deletion_result(&schema, SUCCEEDED).await,
            serde_json::json!({
                "customerId": SUCCEEDED.to_string(),
                "requestedAt": DateTime::from_timestamp_nanos(succeeded.requested_at),
                "serviceFqdnList": succeeded.service_fqdn_list,
                "status": "SUCCEEDED",
                "completedAt": succeeded.completed_at.map(DateTime::from_timestamp_nanos),
                "error": null,
            })
        );
        assert_eq!(
            customer_data_deletion_result(&schema, FAILED).await,
            serde_json::json!({
                "customerId": FAILED.to_string(),
                "requestedAt": DateTime::from_timestamp_nanos(failed.requested_at),
                "serviceFqdnList": failed.service_fqdn_list,
                "status": "FAILED",
                "completedAt": failed.completed_at.map(DateTime::from_timestamp_nanos),
                "error": failed.error,
            })
        );
    }

    #[tokio::test]
    async fn mutation_accepts_first_request_and_observes_existing_states() {
        let target = "piglet.node1.example.test";
        let schema = TestSchema::new_with_ingest_sensors(&[target]);
        let before = DateTime::now().timestamp_nanos_opt().unwrap();
        let response = schema
            .execute(&format!(
                r#"mutation {{
                    deleteCustomerData(
                        serviceFqdnList: ["{target}", "{target}"]
                        customerId: "42"
                    )
                }}"#
            ))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(response.data.to_string(), "{deleteCustomerData: ACCEPTED}");

        let completed = wait_for_terminal_job(&schema.db, 42).await;
        wait_for_claim_release(&schema.deletion_coordination).await;
        assert_eq!(completed.status, CustomerDataDeletionStatus::Succeeded);
        assert_eq!(completed.service_fqdn_list, [target]);
        assert!(completed.requested_at >= before);
        assert!(completed.completed_at.is_some());
        assert!(completed.error.is_none());

        let response = schema
            .execute(&format!(
                r#"mutation {{
                    deleteCustomerData(serviceFqdnList: ["{target}"] customerId: "42")
                }}"#
            ))
            .await;
        assert_eq!(
            response.data.to_string(),
            "{deleteCustomerData: ALREADY_COMPLETED}"
        );

        let in_progress = CustomerDataDeletion {
            service_fqdn_list: vec![target.to_string()],
            requested_at: 1,
            status: CustomerDataDeletionStatus::InProgress,
            completed_at: None,
            error: None,
            periodic_time_series_ids: Vec::new(),
        };
        schema
            .db
            .customer_deletion_job_store()
            .unwrap()
            .create(43, &in_progress)
            .unwrap();
        let response = schema
            .execute(&format!(
                r#"mutation {{
                    deleteCustomerData(serviceFqdnList: ["{target}"] customerId: "43")
                }}"#
            ))
            .await;
        assert_eq!(
            response.data.to_string(),
            "{deleteCustomerData: DELETION_IN_PROGRESS}"
        );
    }

    #[tokio::test]
    async fn failed_retry_regenerates_requested_at_and_uses_stored_targets() {
        let stored_target = "reproduce.node1.example.test";
        let extra_target = "piglet.node2.example.test";
        let schema = TestSchema::new_with_ingest_sensors(&[]);
        let failed = CustomerDataDeletion {
            service_fqdn_list: vec![stored_target.to_string()],
            requested_at: 1,
            status: CustomerDataDeletionStatus::Failed,
            completed_at: Some(2),
            error: Some("old failure".to_string()),
            periodic_time_series_ids: Vec::new(),
        };
        schema
            .db
            .customer_deletion_job_store()
            .unwrap()
            .create(77, &failed)
            .unwrap();

        let inconsistent = schema
            .execute(&format!(
                r#"mutation {{
                    deleteCustomerData(serviceFqdnList: ["{extra_target}"] customerId: "77")
                }}"#
            ))
            .await;
        assert_ne!(inconsistent.errors.as_slice(), []);
        assert_eq!(
            schema
                .db
                .customer_deletion_job_store()
                .unwrap()
                .get(77)
                .unwrap(),
            Some(failed)
        );

        let response = schema
            .execute(&format!(
                r#"mutation {{
                    deleteCustomerData(
                        serviceFqdnList: ["{extra_target}", "{stored_target}"]
                        customerId: "77"
                    )
                }}"#
            ))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(response.data.to_string(), "{deleteCustomerData: ACCEPTED}");
        let completed = wait_for_terminal_job(&schema.db, 77).await;
        assert!(completed.requested_at > 1);
        assert_eq!(completed.service_fqdn_list, [stored_target]);
        assert_eq!(completed.status, CustomerDataDeletionStatus::Succeeded);
    }

    #[tokio::test]
    async fn mutation_returns_no_local_target_without_creating_job() {
        let schema = TestSchema::new_with_ingest_sensors(&[]);
        let response = schema
            .execute(
                r#"mutation {
                    deleteCustomerData(
                        serviceFqdnList: ["piglet.node1.example.test"]
                        customerId: "5"
                    )
                }"#,
            )
            .await;
        assert_eq!(
            response.data.to_string(),
            "{deleteCustomerData: NO_LOCAL_TARGET_ON_THIS_NODE}"
        );
        assert!(
            schema
                .db
                .customer_deletion_job_store()
                .unwrap()
                .get(5)
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn mutation_deletes_periodic_time_series_of_given_ids() {
        let target = "piglet.node1.example.test";
        let schema = TestSchema::new_with_ingest_sensors(&[target]);
        put_series(&schema.db, &["3", "10", "1", "30"]);
        let conn_key = event_key(target, &[1]);
        schema
            .db
            .put_cf_for_test("conn", &conn_key, b"event")
            .unwrap();

        let response = schema
            .execute(&delete_customer_data_with_series_mutation(
                &[target],
                &["3", "10", "3"],
                110,
            ))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(response.data.to_string(), "{deleteCustomerData: ACCEPTED}");

        let completed = wait_for_terminal_job(&schema.db, 110).await;
        assert_eq!(completed.status, CustomerDataDeletionStatus::Succeeded);
        assert_eq!(completed.service_fqdn_list, [target]);
        assert_eq!(completed.periodic_time_series_ids, ["3", "10"]);
        assert!(!series_present(&schema.db, "3"));
        assert!(!series_present(&schema.db, "10"));
        assert!(series_present(&schema.db, "1"));
        assert!(series_present(&schema.db, "30"));
        assert!(
            schema
                .db
                .get_cf_for_test("conn", &conn_key)
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn mutation_without_series_ids_stores_and_deletes_none() {
        let target = "piglet.node1.example.test";
        let schema = TestSchema::new_with_ingest_sensors(&[target]);
        put_series(&schema.db, &["3"]);

        let response = schema
            .execute(&delete_customer_data_mutation(&[target], 111))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(response.data.to_string(), "{deleteCustomerData: ACCEPTED}");

        let completed = wait_for_terminal_job(&schema.db, 111).await;
        assert_eq!(completed.status, CustomerDataDeletionStatus::Succeeded);
        assert_eq!(completed.periodic_time_series_ids, Vec::<String>::new());
        assert!(series_present(&schema.db, "3"));
    }

    /// A node that ingests none of the service FQDNs still has a local target
    /// when it holds a series of one of the IDs, and every given ID is stored.
    #[tokio::test]
    async fn series_alone_is_a_local_target() {
        let schema = TestSchema::new_with_ingest_sensors(&[]);
        put_series(&schema.db, &["7", "70"]);

        let response = schema
            .execute(&delete_customer_data_with_series_mutation(
                &["piglet.elsewhere.example.test"],
                &["404", "7"],
                112,
            ))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(response.data.to_string(), "{deleteCustomerData: ACCEPTED}");
        let completed = wait_for_terminal_job(&schema.db, 112).await;
        assert_eq!(completed.status, CustomerDataDeletionStatus::Succeeded);
        assert_eq!(completed.service_fqdn_list, Vec::<String>::new());
        assert_eq!(completed.periodic_time_series_ids, ["404", "7"]);
        assert!(!series_present(&schema.db, "7"));
        assert!(series_present(&schema.db, "70"));

        wait_for_claim_release(&schema.deletion_coordination).await;
        put_series(&schema.db, &["8"]);
        let response = schema
            .execute(&delete_customer_data_with_series_mutation(&[], &["8"], 113))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(response.data.to_string(), "{deleteCustomerData: ACCEPTED}");
        let completed = wait_for_terminal_job(&schema.db, 113).await;
        assert_eq!(completed.status, CustomerDataDeletionStatus::Succeeded);
        assert_eq!(completed.service_fqdn_list, Vec::<String>::new());
        assert_eq!(completed.periodic_time_series_ids, ["8"]);
        assert!(!series_present(&schema.db, "8"));
        assert!(series_present(&schema.db, "70"));
    }

    /// A policy whose series are all per-IP series, `42/<IP>`, is a local
    /// target, and its deletion removes them; a policy whose ID is a prefix of
    /// `42` or has `42` as a prefix is not.
    #[tokio::test]
    async fn grouped_series_are_a_local_target_of_their_policy_only() {
        let schema = TestSchema::new_with_ingest_sensors(&[]);
        put_series(&schema.db, &["42/10.0.0.1", "42/10.0.0.2"]);

        for (policy, customer_id) in [("4", 130), ("420", 131)] {
            let response = schema
                .execute(&delete_customer_data_with_series_mutation(
                    &[],
                    &[policy],
                    customer_id,
                ))
                .await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            assert_eq!(
                response.data.to_string(),
                "{deleteCustomerData: NO_LOCAL_TARGET_ON_THIS_NODE}"
            );
            assert_eq!(job_status(&schema.db, customer_id), None);
        }

        let response = schema
            .execute(&delete_customer_data_with_series_mutation(
                &[],
                &["42"],
                132,
            ))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(response.data.to_string(), "{deleteCustomerData: ACCEPTED}");
        let completed = wait_for_terminal_job(&schema.db, 132).await;
        assert_eq!(completed.status, CustomerDataDeletionStatus::Succeeded);
        assert_eq!(completed.periodic_time_series_ids, ["42"]);
        assert!(!series_present(&schema.db, "42/10.0.0.1"));
        assert!(!series_present(&schema.db, "42/10.0.0.2"));
    }

    #[tokio::test]
    async fn neither_sensor_nor_series_is_no_local_target() {
        let schema = TestSchema::new_with_ingest_sensors(&[]);
        put_series(&schema.db, &["70"]);

        for (targets, customer_id) in [(&["piglet.node1.example.test"][..], 114), (&[][..], 115)] {
            let response = schema
                .execute(&delete_customer_data_with_series_mutation(
                    targets,
                    &["7"],
                    customer_id,
                ))
                .await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            assert_eq!(
                response.data.to_string(),
                "{deleteCustomerData: NO_LOCAL_TARGET_ON_THIS_NODE}"
            );
            assert_eq!(job_status(&schema.db, customer_id), None);
        }
        assert!(series_present(&schema.db, "70"));
    }

    #[tokio::test]
    async fn invalid_series_ids_and_empty_targets_are_refused_and_write_nothing() {
        let target = "piglet.node1.example.test";
        let schema = TestSchema::new_with_ingest_sensors(&[target]);
        put_series(&schema.db, &["3"]);

        for invalid in ["", "3a", " 3", "3\0"] {
            let response = schema
                .execute(&delete_customer_data_with_series_mutation(
                    &[target],
                    &["3", invalid],
                    116,
                ))
                .await;
            assert_eq!(response.data.to_string(), "null");
            assert!(
                response.errors[0].message.contains(&format!("{invalid:?}")),
                "{:?}",
                response.errors
            );
        }
        let response = schema
            .execute(&delete_customer_data_with_series_mutation(&[], &[], 116))
            .await;
        assert_eq!(response.data.to_string(), "null");
        assert_ne!(response.errors.as_slice(), []);
        let response = schema
            .execute(
                r#"mutation {
                    deleteCustomerData(serviceFqdnList: [] customerId: "116")
                }"#,
            )
            .await;
        assert_eq!(response.data.to_string(), "null");
        assert_ne!(response.errors.as_slice(), []);

        assert_eq!(job_status(&schema.db, 116), None);
        assert!(series_present(&schema.db, "3"));
        assert!(schema.ingest_sensors.read().await.contains(target));
    }

    #[tokio::test]
    async fn failed_retry_must_name_every_stored_series_id() {
        let target = "reproduce.node1.example.test";
        let schema = TestSchema::new_with_ingest_sensors(&[]);
        put_series(&schema.db, &["3", "10", "30"]);
        let failed = CustomerDataDeletion {
            service_fqdn_list: vec![target.to_string()],
            requested_at: 1,
            status: CustomerDataDeletionStatus::Failed,
            completed_at: Some(2),
            error: Some("old failure".to_string()),
            periodic_time_series_ids: vec!["3".to_string(), "10".to_string()],
        };
        let store = schema.db.customer_deletion_job_store().unwrap();
        store.create(117, &failed).unwrap();

        for series_ids in [&[][..], &["3"][..], &["03", "10"][..]] {
            let response = schema
                .execute(&delete_customer_data_with_series_mutation(
                    &[target],
                    series_ids,
                    117,
                ))
                .await;
            assert_eq!(response.data.to_string(), "null");
            assert_eq!(
                response.errors[0].message,
                "Retry request must include every periodic time series ID from the failed job"
            );
            assert_eq!(store.get(117).unwrap().as_ref(), Some(&failed));
        }
        assert!(series_present(&schema.db, "3"));
        assert!(series_present(&schema.db, "10"));

        let response = schema
            .execute(&delete_customer_data_with_series_mutation(
                &[target],
                &["30", "10", "3"],
                117,
            ))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(response.data.to_string(), "{deleteCustomerData: ACCEPTED}");
        let completed = wait_for_terminal_job(&schema.db, 117).await;
        assert_eq!(completed.status, CustomerDataDeletionStatus::Succeeded);
        assert_eq!(completed.service_fqdn_list, [target]);
        assert_eq!(completed.periodic_time_series_ids, ["3", "10"]);
        assert!(!series_present(&schema.db, "3"));
        assert!(!series_present(&schema.db, "10"));
        assert!(
            series_present(&schema.db, "30"),
            "an ID the retry names beyond the stored ones is ignored"
        );
    }

    /// A node with neither a job for the customer nor a sensor named in the
    /// request answers `NO_LOCAL_TARGET_ON_THIS_NODE` whatever its store is
    /// busy with.
    ///
    /// The three refusals all mean "ask again later", and later never helps
    /// here: no cycle of retention, no other customer's deletion and no
    /// restart gives this node data it never held. It also claims nothing on
    /// the way to that answer, so a request it has no part in cannot make a
    /// retention cycle give way or turn another customer away.
    #[tokio::test]
    async fn no_local_target_outranks_every_refusal() {
        const REQUESTING: u32 = 800;
        const OTHER: u32 = 801;
        let schema = TestSchema::new_with_ingest_sensors(&[]);
        let query = delete_customer_data_mutation(&["piglet.node1.example.test"], REQUESTING);
        let no_local_target = "{deleteCustomerData: NO_LOCAL_TARGET_ON_THIS_NODE}";

        let retention = schema
            .deletion_coordination
            .begin_retention()
            .expect("nothing has claimed the store yet");
        assert_eq!(
            schema.execute(&query).await.data.to_string(),
            no_local_target
        );
        drop(retention);

        let other_customer = schema
            .deletion_coordination
            .begin_deletion(OTHER)
            .expect("the retention cycle released the store");
        assert_eq!(
            schema.execute(&query).await.data.to_string(),
            no_local_target
        );
        drop(other_customer);

        schema
            .top_level_tracker
            .close()
            .expect("a fresh tracker closes");
        assert_eq!(
            schema.execute(&query).await.data.to_string(),
            no_local_target
        );

        assert_eq!(
            job_status(&schema.db, REQUESTING),
            None,
            "a node with no local target must write no job"
        );
        drop(
            schema
                .deletion_coordination
                .begin_retention()
                .expect("a request answered this way claims nothing"),
        );
    }

    // Keep all runtime and persistent state assertions in one deletion scenario.
    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn multiple_runtime_targets_are_cleaned_without_affecting_other_state() {
        let piglet = "piglet.node1.example.test";
        let reproduce = "reproduce.node2.example.test";
        let similar = "piglet.node1.example.test2";
        let unrelated = "piglet.other.example.test";
        let schema = TestSchema::new_with_ingest_sensors(&[piglet, reproduce, similar, unrelated]);

        let announcement = giganto_client::ingest::packet_source::PacketSourceAnnouncement {
            sources: giganto_client::ingest::packet_source::PacketSources::Groups(vec![vec![
                piglet.into(),
            ]]),
            vlan_split_ports: vec!["port".into()],
        };
        for sensor in [piglet, reproduce, similar, unrelated] {
            schema
                .db
                .store_packet_sources(sensor, &announcement)
                .unwrap();
        }

        schema.runtime_ingest_sensors.write().await.extend([
            (piglet.to_string(), DateTime::now()),
            (reproduce.to_string(), DateTime::now()),
            (similar.to_string(), DateTime::now()),
            (unrelated.to_string(), DateTime::now()),
        ]);
        schema.pcap_sensors.write().await.extend([
            (piglet.to_string(), Vec::new()),
            (reproduce.to_string(), Vec::new()),
            (similar.to_string(), Vec::new()),
            (unrelated.to_string(), Vec::new()),
        ]);

        let piglet_key = StreamChannelKey::SemiSupervised {
            publisher_sensor: "publisher".to_string(),
            target_sensor: piglet.to_string(),
            record_type: RequestStreamRecord::Conn,
        };
        let reproduce_key = StreamChannelKey::TimeSeriesGenerator {
            id: "reproduce-generator".to_string(),
            target_sensor: reproduce.to_string(),
            record_type: RequestStreamRecord::Dns,
        };
        let similar_key = StreamChannelKey::SemiSupervised {
            publisher_sensor: "publisher".to_string(),
            target_sensor: similar.to_string(),
            record_type: RequestStreamRecord::Conn,
        };
        let wildcard_key = StreamChannelKey::TimeSeriesGenerator {
            id: "wildcard-generator".to_string(),
            target_sensor: STREAM_REQUEST_ALL_SENSOR.to_string(),
            record_type: RequestStreamRecord::Dns,
        };
        let unrelated_key = StreamChannelKey::SemiSupervised {
            publisher_sensor: "publisher".to_string(),
            target_sensor: unrelated.to_string(),
            record_type: RequestStreamRecord::Conn,
        };
        let mut receivers = Vec::new();
        {
            let mut channels = schema.stream_direct_channels.write().await;
            for key in [
                piglet_key.clone(),
                reproduce_key.clone(),
                similar_key.clone(),
                wildcard_key.clone(),
                unrelated_key.clone(),
            ] {
                let (sender, receiver) =
                    crate::comm::stream_channel::stream_channel("test".to_string());
                channels.insert(key, sender);
                receivers.push(receiver);
            }
        }

        let response = schema
            .execute(&format!(
                r#"mutation {{
                    deleteCustomerData(
                        serviceFqdnList: ["{piglet}", "{reproduce}"]
                        customerId: "101"
                    )
                }}"#
            ))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let completed = wait_for_terminal_job(&schema.db, 101).await;
        assert_eq!(completed.status, CustomerDataDeletionStatus::Succeeded);

        for sensor in [piglet, reproduce] {
            assert_eq!(schema.db.packet_sources(sensor).unwrap(), None);
        }
        for sensor in [similar, unrelated] {
            assert_eq!(
                schema.db.packet_sources(sensor).unwrap(),
                Some(announcement.clone())
            );
        }

        let ingest_sensors = schema.ingest_sensors.read().await;
        assert!(!ingest_sensors.contains(piglet));
        assert!(!ingest_sensors.contains(reproduce));
        assert!(ingest_sensors.contains(similar));
        assert!(ingest_sensors.contains(unrelated));
        drop(ingest_sensors);

        let runtime_ingest_sensors = schema.runtime_ingest_sensors.read().await;
        assert!(!runtime_ingest_sensors.contains_key(piglet));
        assert!(!runtime_ingest_sensors.contains_key(reproduce));
        assert!(runtime_ingest_sensors.contains_key(similar));
        assert!(runtime_ingest_sensors.contains_key(unrelated));
        drop(runtime_ingest_sensors);

        let pcap_sensors = schema.pcap_sensors.read().await;
        assert!(!pcap_sensors.contains_key(piglet));
        assert!(!pcap_sensors.contains_key(reproduce));
        assert!(pcap_sensors.contains_key(similar));
        assert!(pcap_sensors.contains_key(unrelated));
        drop(pcap_sensors);

        let channels = schema.stream_direct_channels.read().await;
        assert!(!channels.contains_key(&piglet_key));
        assert!(!channels.contains_key(&reproduce_key));
        assert!(channels.contains_key(&similar_key));
        assert!(channels.contains_key(&wildcard_key));
        assert!(channels.contains_key(&unrelated_key));
    }

    #[tokio::test]
    async fn peer_propagation_happens_when_configured_and_is_optional() {
        let target = "piglet.node1.example.test";
        let peer_notify = Arc::new(Notify::new());
        let schema = TestSchema::new_with_ingest_sensors_and_peer_notify(
            &[target],
            Some(peer_notify.clone()),
        );

        let response = schema
            .execute(&format!(
                r#"mutation {{
                    deleteCustomerData(serviceFqdnList: ["{target}"] customerId: "102")
                }}"#
            ))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let completed = wait_for_terminal_job(&schema.db, 102).await;
        assert_eq!(completed.status, CustomerDataDeletionStatus::Succeeded);
        tokio::time::timeout(Duration::from_secs(1), peer_notify.notified())
            .await
            .expect("peer sensor-list notification was not sent");
        drop(schema);

        let without_peers = TestSchema::new_with_ingest_sensors(&[target]);
        let response = without_peers
            .execute(&format!(
                r#"mutation {{
                    deleteCustomerData(serviceFqdnList: ["{target}"] customerId: "103")
                }}"#
            ))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let completed = wait_for_terminal_job(&without_peers.db, 103).await;
        assert_eq!(completed.status, CustomerDataDeletionStatus::Succeeded);
    }

    #[tokio::test]
    async fn peer_receives_sensor_list_after_customer_target_is_removed() {
        let target = "piglet.node1.example.test";
        let unrelated = "reproduce.other.example.test";
        let ingest_sensors = Arc::new(tokio::sync::RwLock::new(HashSet::from([
            target.to_string(),
            unrelated.to_string(),
        ])));
        let peer_notify = Arc::new(Notify::new());
        let schema = TestSchema::new_with_shared_ingest_sensors_and_peer_notify(
            ingest_sensors.clone(),
            Some(peer_notify.clone()),
        );
        let (peer, initial_sensor_list) =
            SensorListPeerHarness::start(ingest_sensors, peer_notify).await;
        assert_eq!(
            initial_sensor_list,
            HashSet::from([target.to_string(), unrelated.to_string()])
        );

        let response = schema
            .execute(&format!(
                r#"mutation {{
                    deleteCustomerData(serviceFqdnList: ["{target}"] customerId: "104")
                }}"#
            ))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        let completed = wait_for_terminal_job(&schema.db, 104).await;
        assert_eq!(completed.status, CustomerDataDeletionStatus::Succeeded);

        assert_eq!(
            peer.receive_sensor_list().await,
            HashSet::from([unrelated.to_string()])
        );
        peer.shutdown().await;
    }

    #[tokio::test]
    async fn runtime_cleanup_is_idempotent() {
        let target = "piglet.node1.example.test".to_string();
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let (ingest_sensors, runtime_ingest_sensors, pcap_sensors, stream_direct_channels) =
            runtime_state(&db);
        ingest_sensors.write().await.insert(target.clone());
        runtime_ingest_sensors
            .write()
            .await
            .insert(target.clone(), DateTime::now());
        pcap_sensors
            .write()
            .await
            .insert(target.clone(), Vec::new());
        let exact_key = StreamChannelKey::SemiSupervised {
            publisher_sensor: "publisher".to_string(),
            target_sensor: target.clone(),
            record_type: RequestStreamRecord::Conn,
        };
        let (sender, _receiver) = crate::comm::stream_channel::stream_channel("test".to_string());
        stream_direct_channels
            .write()
            .await
            .insert(exact_key.clone(), sender);

        for _ in 0..2 {
            cleanup_runtime_for_targets(
                std::slice::from_ref(&target),
                &ingest_sensors,
                &runtime_ingest_sensors,
                &pcap_sensors,
                &stream_direct_channels,
                None,
            )
            .await;
        }

        assert!(!ingest_sensors.read().await.contains(&target));
        assert!(!runtime_ingest_sensors.read().await.contains_key(&target));
        assert!(!pcap_sensors.read().await.contains_key(&target));
        assert!(!stream_direct_channels.read().await.contains_key(&exact_key));
    }

    #[test]
    fn deletes_owned_ranges_and_preserves_other_data() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let piglet = "piglet.node1.example.test";
        let reproduce = "reproduce.node1.example.test";
        let similar = "piglet.node1.example.test2";
        let other = "piglet.other.example.test";
        let piglet_key = event_key(piglet, &[1]);
        let reproduce_key = event_key(reproduce, &[1]);
        let similar_key = event_key(similar, &[1]);
        let other_key = event_key(other, &[1]);

        for cf in piglet_column_families_and_statistics() {
            db.put_cf_for_test(cf, &piglet_key, b"target").unwrap();
            db.put_cf_for_test(cf, &similar_key, b"similar").unwrap();
            db.put_cf_for_test(cf, &other_key, b"other").unwrap();
        }
        for cf in REPRODUCE_COLUMN_FAMILIES {
            db.put_cf_for_test(cf, &reproduce_key, b"target").unwrap();
            db.put_cf_for_test(cf, &other_key, b"other").unwrap();
        }
        for cf in [PERIODIC_TIME_SERIES_CF, "oplog"] {
            db.put_cf_for_test(cf, &piglet_key, b"excluded").unwrap();
        }
        // Statistics are deleted for a `piglet.` name only.
        for cf in [PERIODIC_TIME_SERIES_CF, "statistics", "oplog"] {
            db.put_cf_for_test(cf, &reproduce_key, b"excluded").unwrap();
        }
        let timestamp = 1_i64.to_be_bytes();
        let owned_series =
            ["3", "10", "3/10.0.0.1", "10/2001:db8::1"].map(|id| event_key(id, &timestamp));
        let other_series =
            ["1", "30", "03", "30/10.0.0.1", "1/10.0.0.1"].map(|id| event_key(id, &timestamp));
        for key in owned_series.iter().chain(&other_series) {
            db.put_cf_for_test(PERIODIC_TIME_SERIES_CF, key, b"series")
                .unwrap();
        }
        let sensors = db.sensors_store().unwrap();
        let now = DateTime::now();
        for sensor in [piglet, reproduce, similar, other] {
            sensors.insert(sensor, now).unwrap();
        }

        delete_from_db(
            &db,
            &[piglet.to_string(), reproduce.to_string()],
            &["3".to_string(), "10".to_string()],
        )
        .unwrap();

        for cf in piglet_column_families_and_statistics() {
            assert!(db.get_cf_for_test(cf, &piglet_key).unwrap().is_none());
            assert!(db.get_cf_for_test(cf, &similar_key).unwrap().is_some());
            assert!(db.get_cf_for_test(cf, &other_key).unwrap().is_some());
        }
        for cf in REPRODUCE_COLUMN_FAMILIES {
            assert!(db.get_cf_for_test(cf, &reproduce_key).unwrap().is_none());
            assert!(db.get_cf_for_test(cf, &other_key).unwrap().is_some());
        }
        for cf in [PERIODIC_TIME_SERIES_CF, "oplog"] {
            assert!(db.get_cf_for_test(cf, &piglet_key).unwrap().is_some());
        }
        for cf in [PERIODIC_TIME_SERIES_CF, "statistics", "oplog"] {
            assert!(db.get_cf_for_test(cf, &reproduce_key).unwrap().is_some());
        }
        for key in &owned_series {
            assert!(
                db.get_cf_for_test(PERIODIC_TIME_SERIES_CF, key)
                    .unwrap()
                    .is_none()
            );
        }
        for key in &other_series {
            assert!(
                db.get_cf_for_test(PERIODIC_TIME_SERIES_CF, key)
                    .unwrap()
                    .is_some()
            );
        }
        let remaining_sensors = db.sensors_store().unwrap().sensor_list();
        assert!(!remaining_sensors.contains(piglet));
        assert!(!remaining_sensors.contains(reproduce));
        assert!(remaining_sensors.contains(similar));
        assert!(remaining_sensors.contains(other));
    }

    /// Every record that carries an origin and the new per-protocol fields is
    /// deleted with its sensor, and another sensor keeps its own unchanged.
    #[test]
    fn deletes_network_records_with_the_new_fields() {
        use crate::graphql::network::tests::record_format::{field_cases, origin_cases};

        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let target = "piglet.node1.example.test";
        let other = "piglet.other.example.test";
        for sensor in [other, target] {
            field_cases(&db, Some(sensor), 10);
        }
        let mut stored = Vec::new();
        for case in origin_cases(&db, Some(other), 1) {
            stored.push((case.protocol, db.entries_for_test(case.protocol).unwrap()));
        }
        origin_cases(&db, Some(target), 1);
        // The snapshot above already holds the target's own field records.
        let belongs_to = |sensor: &str, key: &[u8]| key.starts_with(&event_key(sensor, &[]));
        for (protocol, _) in &stored {
            let entries = db.entries_for_test(protocol).unwrap();
            assert!(entries.iter().any(|(key, _)| belongs_to(target, key)));
        }

        delete_from_db(&db, &[target.to_string()], &[]).unwrap();

        for (protocol, mut expected) in stored {
            expected.retain(|(key, _)| belongs_to(other, key));
            assert!(!expected.is_empty(), "{protocol}");
            assert_eq!(
                db.entries_for_test(protocol).unwrap(),
                expected,
                "{protocol}"
            );
        }
    }

    /// A policy's deletion covers its own series, `42` and every `42/<IP>`,
    /// and no series of a policy whose ID it is a prefix of or that is a
    /// prefix of it.
    #[test]
    fn series_deletion_covers_every_series_of_the_policy_and_no_other() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let timestamps = [1_i64, 2].map(i64::to_be_bytes);
        let keys = |ids: &[&str]| -> Vec<Vec<u8>> {
            ids.iter()
                .flat_map(|id| timestamps.iter().map(|timestamp| event_key(id, timestamp)))
                .collect()
        };
        let owned = keys(&["42", "42/10.0.0.1", "42/10.0.0.2", "42/2001:db8::1"]);
        let kept = keys(&[
            "420",
            "420/10.0.0.1",
            "4",
            "4/10.0.0.1",
            "4/2",
            "042/10.0.0.1",
        ]);
        for key in owned.iter().chain(&kept) {
            db.put_cf_for_test(PERIODIC_TIME_SERIES_CF, key, b"series")
                .unwrap();
        }

        delete_from_db(&db, &[], &["42".to_string()]).unwrap();

        for key in &owned {
            assert!(
                db.get_cf_for_test(PERIODIC_TIME_SERIES_CF, key)
                    .unwrap()
                    .is_none(),
                "{key:?} should be deleted"
            );
        }
        for key in &kept {
            assert!(
                db.get_cf_for_test(PERIODIC_TIME_SERIES_CF, key)
                    .unwrap()
                    .is_some(),
                "{key:?} should be kept"
            );
        }
        assert!(!db.has_periodic_time_series("42").unwrap());
        assert!(db.has_periodic_time_series("420").unwrap());
        assert!(db.has_periodic_time_series("4").unwrap());
    }

    #[test]
    fn missing_target_data_is_a_successful_no_op() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        delete_from_db(
            &db,
            &[
                "piglet.missing.example.test".to_string(),
                "reproduce.missing.example.test".to_string(),
            ],
            &["404".to_string()],
        )
        .unwrap();
    }

    #[test]
    fn sensor_deletion_only_runs_after_all_event_deletions_succeed() {
        let delete_series = |id: &str| -> anyhow::Result<()> {
            assert_eq!(id, "3");
            Ok(())
        };
        let sensor_delete_count = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&sensor_delete_count);
        let result = delete_customer_data_with(
            &["piglet.node1.example.test".to_string()],
            &["3".to_string()],
            &[],
            |service_fqdn, cf_names| {
                assert_eq!(service_fqdn, "piglet.node1.example.test");
                assert_eq!(cf_names, piglet_column_families_and_statistics());
                anyhow::bail!("injected event deletion failure");
            },
            delete_series,
            NO_ENDPOINT_STEP,
            NO_ENDPOINT_STEP,
            move |_| {
                count.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        );
        assert!(result.is_err());
        assert_eq!(sensor_delete_count.load(Ordering::SeqCst), 0);

        let count = Arc::clone(&sensor_delete_count);
        let result = delete_customer_data_with(
            &["piglet.node1.example.test".to_string()],
            &["3".to_string()],
            &[],
            |key_prefix, _| {
                assert_ne!(key_prefix, "3", "a series is not deleted as an event range");
                Ok(())
            },
            |id| {
                assert_eq!(id, "3");
                anyhow::bail!("injected series deletion failure");
            },
            NO_ENDPOINT_STEP,
            NO_ENDPOINT_STEP,
            move |_| {
                count.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        );
        assert!(result.is_err());
        assert_eq!(sensor_delete_count.load(Ordering::SeqCst), 0);

        // Once every event range and series is deleted, the sensor is too.
        let count = Arc::clone(&sensor_delete_count);
        delete_customer_data_with(
            &["piglet.node1.example.test".to_string()],
            &["3".to_string()],
            &[],
            |_, _| Ok(()),
            delete_series,
            NO_ENDPOINT_STEP,
            NO_ENDPOINT_STEP,
            move |_| {
                count.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(sensor_delete_count.load(Ordering::SeqCst), 1);
    }

    /// An endpoint step the call under test never reaches, or one that has
    /// nothing to do.
    const NO_ENDPOINT_STEP: fn(&[uuid::Uuid]) -> anyhow::Result<()> = |_| Ok(());

    /// Endpoint data goes with the event ranges, endpoint streams after the
    /// series, and the endpoints' sensors last; a sensor that cannot be
    /// deleted is an error naming the endpoint.
    #[test]
    fn endpoint_sensors_are_deleted_after_their_data_and_streams() {
        let target = "piglet.node1.example.test";
        let endpoint = EP1.to_string();
        for fail_endpoint_sensor in [false, true] {
            let steps = std::cell::RefCell::new(Vec::<String>::new());
            let record = |step: String| steps.borrow_mut().push(step);
            let result = delete_customer_data_with(
                &[target.to_string()],
                &["3".to_string()],
                &[EP1],
                |fqdn, _| {
                    record(format!("events {fqdn}"));
                    Ok(())
                },
                |id| {
                    record(format!("series {id}"));
                    Ok(())
                },
                |ids| {
                    assert_eq!(ids, [EP1]);
                    record("endpoint data".to_string());
                    Ok(())
                },
                |ids| {
                    record("endpoint streams".to_string());
                    NO_ENDPOINT_STEP(ids)
                },
                |sensor| {
                    record(format!("sensor {sensor}"));
                    if fail_endpoint_sensor && sensor == endpoint {
                        anyhow::bail!("injected sensor deletion failure");
                    }
                    Ok(())
                },
            );
            assert_eq!(
                steps.into_inner(),
                [
                    format!("events {target}"),
                    "endpoint data".to_string(),
                    "series 3".to_string(),
                    "endpoint streams".to_string(),
                    format!("sensor {target}"),
                    format!("sensor {endpoint}"),
                ]
            );
            if fail_endpoint_sensor {
                let error = format!("{:#}", result.unwrap_err());
                assert!(
                    error.contains(&format!("cannot delete exact sensors key for {endpoint}")),
                    "{error}"
                );
            } else {
                result.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn worker_panic_preserves_runtime_state_and_skips_peer_notification() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let target = "piglet.node1.example.test";
        let make_job = || CustomerDataDeletion {
            service_fqdn_list: vec![target.to_string()],
            requested_at: 1,
            status: CustomerDataDeletionStatus::InProgress,
            completed_at: None,
            error: None,
            periodic_time_series_ids: Vec::new(),
        };
        let store = db.customer_deletion_job_store().unwrap();
        store.create(1, &make_job()).unwrap();
        let panicking_worker = tokio::task::spawn_blocking(|| {
            panic!("injected worker panic");
        });
        let runtime_state = runtime_state(&db);
        let channel_key = seed_runtime_target(&runtime_state, target).await;
        let peer_notify = Arc::new(Notify::new());
        supervise_test_worker(
            panicking_worker,
            db.clone(),
            1,
            vec![target.to_string()],
            &runtime_state,
            Some(peer_notify.clone()),
        )
        .await;
        let failed = store.get(1).unwrap().unwrap();
        assert_eq!(failed.status, CustomerDataDeletionStatus::Failed);
        assert!(failed.completed_at.is_some());
        assert!(
            failed
                .error
                .as_deref()
                .is_some_and(|message| message.contains("join failure"))
        );
        assert_runtime_target_present(&runtime_state, target, &channel_key).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(50), peer_notify.notified())
                .await
                .is_err(),
            "peer notification must not fire after a worker panic"
        );
    }

    #[tokio::test]
    async fn database_deletion_failure_preserves_runtime_state_and_skips_peer_notification() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let target = "reproduce.node1.example.test";
        let job = CustomerDataDeletion {
            service_fqdn_list: vec![target.to_string()],
            requested_at: 1,
            status: CustomerDataDeletionStatus::InProgress,
            completed_at: None,
            error: None,
            periodic_time_series_ids: Vec::new(),
        };
        let store = db.customer_deletion_job_store().unwrap();
        store.create(2, &job).unwrap();
        let runtime_state = runtime_state(&db);
        let channel_key = seed_runtime_target(&runtime_state, target).await;
        let peer_notify = Arc::new(Notify::new());
        let worker =
            tokio::task::spawn_blocking(|| anyhow::bail!("injected RocksDB deletion failure"));

        supervise_test_worker(
            worker,
            db.clone(),
            2,
            vec![target.to_string()],
            &runtime_state,
            Some(peer_notify.clone()),
        )
        .await;

        let failed = store.get(2).unwrap().unwrap();
        assert_eq!(failed.status, CustomerDataDeletionStatus::Failed);
        assert_eq!(
            failed.error.as_deref(),
            Some("injected RocksDB deletion failure")
        );
        assert_runtime_target_present(&runtime_state, target, &channel_key).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(50), peer_notify.notified())
                .await
                .is_err(),
            "peer notification must not fire after database deletion fails"
        );
    }

    /// The supervisor's returned outcome must distinguish a completed deletion
    /// from a deletion whose terminal job status could not be made durable.
    #[tokio::test]
    async fn terminal_status_persistence_failure_is_returned_with_deletion_outcome() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let runtime_state = runtime_state(&db);

        let succeeded = supervise_test_worker(
            tokio::task::spawn_blocking(|| Ok(())),
            db.clone(),
            300,
            Vec::new(),
            &runtime_state,
            None,
        )
        .await;
        assert!(
            matches!(
                &succeeded,
                DeletionOutcome::StatusPersistenceFailed(WorkerOutcome::Succeeded)
            ),
            "unexpected successful deletion outcome: {succeeded:?}"
        );

        let failed = supervise_test_worker(
            tokio::task::spawn_blocking(|| anyhow::bail!("injected deletion failure")),
            db,
            301,
            Vec::new(),
            &runtime_state,
            None,
        )
        .await;
        assert!(
            matches!(
                &failed,
                DeletionOutcome::StatusPersistenceFailed(WorkerOutcome::Failed(error))
                    if error.as_str() == "injected deletion failure"
            ),
            "unexpected failed deletion outcome: {failed:?}"
        );
    }

    #[tokio::test]
    async fn supervisor_owns_terminal_job_updates() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let make_job = || CustomerDataDeletion {
            service_fqdn_list: vec!["piglet.node1.example.test".to_string()],
            requested_at: 1,
            status: CustomerDataDeletionStatus::InProgress,
            completed_at: None,
            error: None,
            periodic_time_series_ids: Vec::new(),
        };
        let store = db.customer_deletion_job_store().unwrap();

        store.create(1, &make_job()).unwrap();
        let succeeded_worker = tokio::task::spawn_blocking(|| Ok(()));
        let runtime_state = runtime_state(&db);
        supervise_test_worker(
            succeeded_worker,
            db.clone(),
            1,
            vec!["piglet.node1.example.test".to_string()],
            &runtime_state,
            None,
        )
        .await;
        let succeeded = store.get(1).unwrap().unwrap();
        assert_eq!(succeeded.status, CustomerDataDeletionStatus::Succeeded);
        assert!(succeeded.completed_at.is_some());
        assert!(succeeded.error.is_none());
    }

    /// A request that arrives after shutdown has begun is refused, and the job
    /// store is left exactly as it was.
    ///
    /// Both shapes of request are covered because the two write differently: a
    /// first request would create a job where there was none, and a retry
    /// would overwrite the `Failed` job it is retrying. Neither may leave an
    /// `InProgress` job behind for a generation that is on its way out.
    #[tokio::test]
    async fn a_request_after_shutdown_has_begun_is_refused_and_writes_nothing() {
        let target = "piglet.node1.example.test";
        let schema = TestSchema::new_with_ingest_sensors(&[target]);
        let failed = CustomerDataDeletion {
            service_fqdn_list: vec![target.to_string()],
            requested_at: 1,
            status: CustomerDataDeletionStatus::Failed,
            completed_at: Some(2),
            error: Some("old failure".to_string()),
            periodic_time_series_ids: Vec::new(),
        };
        let store = schema.db.customer_deletion_job_store().unwrap();
        store.create(201, &failed).unwrap();

        // Exactly what the generation's teardown does on its way into the
        // drain, and the only thing this node needs to know to refuse.
        schema
            .top_level_tracker
            .close()
            .expect("a fresh tracker closes");

        for customer_id in [200, 201] {
            let response = schema
                .execute(&delete_customer_data_mutation(&[target], customer_id))
                .await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            assert_eq!(
                response.data.to_string(),
                "{deleteCustomerData: BLOCKED_BY_SHUTDOWN}"
            );
        }

        assert_eq!(
            job_status(&schema.db, 200),
            None,
            "a refused first request must leave no job behind"
        );
        assert_eq!(
            store.get(201).unwrap(),
            Some(failed),
            "a refused retry must leave the failed job it would have replaced untouched"
        );
    }

    /// A request that arrives while a retention cycle owns the store is
    /// refused, writes nothing, and is taken once that cycle ends.
    #[tokio::test]
    async fn a_request_while_retention_runs_is_refused_and_writes_nothing() {
        let target = "piglet.node1.example.test";
        let schema = TestSchema::new_with_ingest_sensors(&[target]);

        // The claim a retention cycle holds for as long as it is deleting.
        let retention = schema
            .deletion_coordination
            .begin_retention()
            .expect("nothing has claimed the store yet");

        let response = schema
            .execute(&delete_customer_data_mutation(&[target], 202))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.to_string(),
            "{deleteCustomerData: BLOCKED_BY_RETENTION}"
        );
        assert_eq!(
            job_status(&schema.db, 202),
            None,
            "a refused request must leave no job behind"
        );

        // The refusal was the cycle's, not the node's: releasing the claim is
        // the only thing that changes between these two requests.
        drop(retention);
        let response = schema
            .execute(&delete_customer_data_mutation(&[target], 202))
            .await;
        assert_eq!(response.data.to_string(), "{deleteCustomerData: ACCEPTED}");
        assert_eq!(
            wait_for_terminal_job(&schema.db, 202).await.status,
            CustomerDataDeletionStatus::Succeeded
        );
    }

    /// The batch reservation must reject new GraphQL deletions even when no
    /// recovered worker is active, while preserving the active customer's reply.
    #[tokio::test]
    async fn recovery_blocks_new_requests_until_the_whole_batch_finishes() {
        const RECOVERING: u32 = 302;
        const REQUESTING: u32 = 303;
        let target = "piglet.node1.example.test";
        let schema = TestSchema::new_with_ingest_sensors(&[target]);
        let recovery = schema
            .deletion_coordination
            .begin_recovery()
            .expect("claim recovery");

        let query = delete_customer_data_mutation(&[target], REQUESTING);
        let before_first_job = schema.execute(&query).await;
        assert_eq!(before_first_job.errors.as_slice(), []);
        assert_eq!(
            before_first_job.data.to_string(),
            "{deleteCustomerData: BLOCKED_BY_ANOTHER_DELETION}"
        );

        let worker = recovery.begin_deletion(RECOVERING).expect("first job");
        let repeat = schema
            .execute(&delete_customer_data_mutation(&[target], RECOVERING))
            .await;
        assert_eq!(repeat.errors.as_slice(), []);
        assert_eq!(
            repeat.data.to_string(),
            "{deleteCustomerData: DELETION_IN_PROGRESS}"
        );
        drop(worker);

        let between_jobs = schema.execute(&query).await;
        assert_eq!(between_jobs.errors.as_slice(), []);
        assert_eq!(
            between_jobs.data.to_string(),
            "{deleteCustomerData: BLOCKED_BY_ANOTHER_DELETION}"
        );
        assert_eq!(job_status(&schema.db, REQUESTING), None);
        assert_eq!(job_status(&schema.db, RECOVERING), None);

        let no_local_target = schema
            .execute(&delete_customer_data_mutation(
                &["piglet.absent.example.test"],
                304,
            ))
            .await;
        assert_eq!(
            no_local_target.data.to_string(),
            "{deleteCustomerData: NO_LOCAL_TARGET_ON_THIS_NODE}"
        );

        drop(recovery);
        let accepted = schema.execute(&query).await;
        assert_eq!(accepted.errors.as_slice(), []);
        assert_eq!(accepted.data.to_string(), "{deleteCustomerData: ACCEPTED}");
        assert_eq!(
            wait_for_terminal_job(&schema.db, REQUESTING).await.status,
            CustomerDataDeletionStatus::Succeeded
        );
    }

    /// A tracker closure after recovery acquired a customer must leave the
    /// batch reserved until its outer guard is released, without doing deletion.
    #[tokio::test]
    async fn a_refused_recovery_worker_releases_only_its_customer_claim() {
        let schema = TestSchema::new_with_ingest_sensors(&["piglet.node1.example.test"]);
        let recovery = schema
            .deletion_coordination
            .begin_recovery()
            .expect("claim recovery");
        let worker = recovery.begin_deletion(305).expect("first job");
        schema.top_level_tracker.close().expect("close tracker");

        let refused = start_customer_deletion_worker(
            &schema.top_level_tracker,
            worker,
            schema.db.clone(),
            305,
            vec!["piglet.node1.example.test".to_string()],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Arc::clone(&schema.endpoint_flows),
            schema.ingest_sensors.clone(),
            schema.runtime_ingest_sensors.clone(),
            schema.pcap_sensors.clone(),
            schema.stream_direct_channels.clone(),
            None,
        );
        assert!(matches!(refused, Err(SpawnError::Closed)));
        assert!(
            schema
                .ingest_sensors
                .read()
                .await
                .contains("piglet.node1.example.test")
        );
        assert!(schema.deletion_coordination.begin_retention().is_none());
        drop(
            recovery
                .begin_deletion(306)
                .expect("customer slot released"),
        );
        drop(recovery);
        drop(
            schema
                .deletion_coordination
                .begin_retention()
                .expect("batch released"),
        );
    }

    /// While one customer's deletion is in flight, another customer's request
    /// is refused and a repeat of the in-flight one is told to wait.
    ///
    /// Nothing here is timed. The claim is taken inside the resolver, so it is
    /// already held when `ACCEPTED` comes back, and the deletion is kept from
    /// finishing by a write guard on the runtime sensor list — the second of
    /// the four runtime maps the supervisor clears once the RocksDB deletes
    /// are done. The resolver never reads that map, so the requests below run
    /// while the deletion is parked on it.
    #[tokio::test]
    async fn a_deletion_in_flight_refuses_other_customers_and_repeats_itself() {
        let first = "piglet.node1.example.test";
        let second = "reproduce.node2.example.test";
        let schema = TestSchema::new_with_ingest_sensors(&[first, second]);

        let hold_runtime_sensors = schema.runtime_ingest_sensors.write().await;
        let accepted = schema
            .execute(&delete_customer_data_mutation(&[first], 300))
            .await;
        assert!(accepted.errors.is_empty(), "{:?}", accepted.errors);
        assert_eq!(accepted.data.to_string(), "{deleteCustomerData: ACCEPTED}");

        let other_customer = schema
            .execute(&delete_customer_data_mutation(&[second], 301))
            .await;
        assert_eq!(
            other_customer.data.to_string(),
            "{deleteCustomerData: BLOCKED_BY_ANOTHER_DELETION}"
        );
        assert_eq!(
            job_status(&schema.db, 301),
            None,
            "a customer that was turned away must have no job of its own"
        );

        let repeat = schema
            .execute(&delete_customer_data_mutation(&[first], 300))
            .await;
        assert_eq!(
            repeat.data.to_string(),
            "{deleteCustomerData: DELETION_IN_PROGRESS}",
            "the customer already deleting is told to wait, not that it is blocked"
        );

        drop(hold_runtime_sensors);
        assert_eq!(
            wait_for_terminal_job(&schema.db, 300).await.status,
            CustomerDataDeletionStatus::Succeeded
        );

        wait_for_claim_release(&schema.deletion_coordination).await;

        // The store goes back to whoever asks next, so the customer that was
        // turned away is taken now.
        let retry = schema
            .execute(&delete_customer_data_mutation(&[second], 301))
            .await;
        assert_eq!(retry.data.to_string(), "{deleteCustomerData: ACCEPTED}");
        assert_eq!(
            wait_for_terminal_job(&schema.db, 301).await.status,
            CustomerDataDeletionStatus::Succeeded
        );
    }

    /// A registration the tracker refuses starts nothing and releases the
    /// store.
    ///
    /// This is the window the resolver's early `is_closed` check cannot close:
    /// shutdown can begin between that check and the registration. The future
    /// the tracker built is dropped without ever being polled, which is why
    /// the blocking deletion is created inside it — and why the claim it
    /// carries is released rather than stranded.
    #[tokio::test]
    async fn a_refused_registration_starts_nothing_and_releases_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let target = "piglet.node1.example.test";
        db.sensors_store()
            .unwrap()
            .insert(target, DateTime::now())
            .unwrap();

        let coordination = Arc::new(CustomerDeletionCoordinator::new());
        let deletion_guard = coordination
            .begin_deletion(500)
            .expect("nothing has claimed the store yet");
        let tracker = TaskTracker::new();
        tracker.close().expect("a fresh tracker closes");
        let runtime_state = runtime_state(&db);

        let refused = start_customer_deletion_worker(
            &tracker,
            deletion_guard,
            db.clone(),
            500,
            vec![target.to_string()],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Arc::new(crate::comm::endpoint::EndpointFlows::new(db.clone())),
            runtime_state.0.clone(),
            runtime_state.1.clone(),
            runtime_state.2.clone(),
            runtime_state.3.clone(),
            None,
        );

        assert!(refused.is_err(), "a closed tracker admits nothing");
        assert!(
            db.sensors_store().unwrap().sensor_list().contains(target),
            "a refused registration must not have started deleting"
        );
        drop(
            coordination
                .begin_retention()
                .expect("the refused registration released the store"),
        );
    }

    /// A deletion that ends in failure releases the store exactly as one that
    /// succeeds does.
    ///
    /// The failure is the one the supervisor already models: the job row is
    /// not there, so every attempt at the terminal status write has nothing to
    /// update and the task ends without ever reaching a terminal status. Which
    /// branch the supervisor took is beside the point — the claim is a field of
    /// the future the tracker holds, so the drain that ends the future is what
    /// ends the claim, and the drain is also this test's synchronization.
    #[tokio::test]
    async fn a_deletion_that_ends_in_failure_releases_the_store() {
        use crate::cancellation::DrainOutcome;

        const FAILING: u32 = 900;
        const NEXT: u32 = 901;
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let target = "piglet.node1.example.test";
        db.sensors_store()
            .unwrap()
            .insert(target, DateTime::now())
            .unwrap();

        let coordination = Arc::new(CustomerDeletionCoordinator::new());
        let deletion_guard = coordination
            .begin_deletion(FAILING)
            .expect("nothing has claimed the store yet");
        let tracker = TaskTracker::new();
        let runtime_state = runtime_state(&db);

        start_customer_deletion_worker(
            &tracker,
            deletion_guard,
            db.clone(),
            FAILING,
            vec![target.to_string()],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Arc::new(crate::comm::endpoint::EndpointFlows::new(db.clone())),
            runtime_state.0.clone(),
            runtime_state.1.clone(),
            runtime_state.2.clone(),
            runtime_state.3.clone(),
            None,
        )
        .expect("an open tracker admits the deletion");

        assert_eq!(
            tracker.drain(Duration::from_secs(5)).await.unwrap(),
            DrainOutcome::Drained,
            "the drain must not leave the deletion behind"
        );
        assert_eq!(
            db.customer_deletion_job_store()
                .unwrap()
                .get(FAILING)
                .unwrap(),
            None,
            "the supervisor must not write a job it was never given one for"
        );
        drop(
            coordination
                .begin_deletion(NEXT)
                .expect("the deletion that failed released the store"),
        );
        drop(
            coordination
                .begin_retention()
                .expect("the deletion that failed released the store"),
        );
    }

    /// A request already in flight when shutdown begins is refused and leaves
    /// the job store alone.
    ///
    /// The request is parked at the sensor list it reads to work out its local
    /// targets — the resolver's first `.await`, and, on a current-thread
    /// runtime, where a single yield is enough to put it — and held there
    /// until the tracker has been closed. What it does next is the whole of
    /// the resolver's shutdown handling: the `is_closed` check it now fails,
    /// and the claim and the job write it therefore never reaches.
    #[tokio::test]
    async fn a_request_in_flight_when_shutdown_begins_is_refused_and_writes_nothing() {
        const REQUESTING: u32 = 700;
        let target = "piglet.node1.example.test";
        let schema = TestSchema::new_with_ingest_sensors(&[target]);

        let hold_sensors = schema.ingest_sensors.write().await;
        let request = tokio::spawn({
            let schema = schema.schema.clone();
            let query = delete_customer_data_mutation(&[target], REQUESTING);
            async move { schema.execute(query).await }
        });
        // Polls the request up to its first park, which is the sensor list
        // this test is holding: everything before it is synchronous.
        tokio::task::yield_now().await;

        schema
            .top_level_tracker
            .close()
            .expect("a fresh tracker closes");
        drop(hold_sensors);

        let refused = request.await.unwrap();
        assert!(refused.errors.is_empty(), "{:?}", refused.errors);
        assert_eq!(
            refused.data.to_string(),
            "{deleteCustomerData: BLOCKED_BY_SHUTDOWN}"
        );
        assert_eq!(
            job_status(&schema.db, REQUESTING),
            None,
            "a refused request must leave no job behind"
        );
        assert!(
            schema.ingest_sensors.read().await.contains(target),
            "a refused request must not have started the runtime cleanup"
        );
        drop(
            schema
                .deletion_coordination
                .begin_retention()
                .expect("the refused request claimed nothing"),
        );
    }

    /// A registration the tracker refuses undoes the job the request had
    /// already written, for both shapes of request.
    ///
    /// This is the window the two tests above cannot be driven through:
    /// nothing in the resolver awaits between the `is_closed` check and the
    /// registration, so a request only reaches it when shutdown begins in the
    /// middle of a synchronous run. What stands in for that here is the other
    /// way the tracker refuses work — a poisoned admission lock, which
    /// `is_closed` does not report and `spawn` does. The undo is what the two
    /// refusals share, and it is what this test is about; the answers differ,
    /// and a poisoned lock is reported as an error rather than as the shutdown
    /// it is not.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn a_registration_the_tracker_refuses_undoes_the_job_it_wrote() {
        const REQUESTING: u32 = 700;
        const RETRYING: u32 = 701;
        const NAMING_ENDPOINTS: u32 = 703;
        const NAMING_PERIODS: u32 = 704;
        let target = "piglet.node1.example.test";
        let schema = TestSchema::new_with_ingest_sensors(&[target]);
        let failed = CustomerDataDeletion {
            service_fqdn_list: vec![target.to_string()],
            requested_at: 1,
            status: CustomerDataDeletionStatus::Failed,
            completed_at: Some(2),
            error: Some("old failure".to_string()),
            periodic_time_series_ids: Vec::new(),
        };
        schema
            .db
            .customer_deletion_job_store()
            .unwrap()
            .create(RETRYING, &failed)
            .unwrap();

        // Poisons the admission lock the way `cancellation` already tests:
        // the inner spawn panics off a runtime, and it panics while the lock
        // is held. Done on a thread of its own because this test has a
        // runtime, and left uncaught nowhere because a panicking test thread
        // would take the assertions with it.
        std::thread::spawn({
            let tracker = schema.top_level_tracker.clone();
            move || {
                let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _ = tracker.spawn("off-runtime", |_token| async {});
                }));
                assert!(panicked.is_err(), "spawning off a runtime should panic");
            }
        })
        .join()
        .expect("the poisoning thread caught its own panic");
        assert!(
            !schema.top_level_tracker.is_closed(),
            "the request must pass the check the registration then fails"
        );

        for customer_id in [REQUESTING, RETRYING] {
            let refused = schema
                .execute(&delete_customer_data_mutation(&[target], customer_id))
                .await;
            let messages: Vec<&str> = refused.errors.iter().map(|e| e.message.as_str()).collect();
            assert!(
                messages
                    .iter()
                    .any(|m| m.contains("Failed to register customer data deletion supervisor")),
                "a poisoned admission lock is reported as an error, got: {messages:?}"
            );
            let data = refused.data.to_string();
            assert_ne!(
                data, "{deleteCustomerData: BLOCKED_BY_SHUTDOWN}",
                "a poisoned lock is not the shutdown the caller could retry past"
            );
        }

        let refused = schema
            .execute(&delete_periods_mutation(
                &[],
                &[(target, &[(None, Some(20))])],
                NAMING_PERIODS,
            ))
            .await;
        assert_eq!(refused.errors.len(), 1);
        assert_eq!(job_status(&schema.db, NAMING_PERIODS), None);
        assert_eq!(
            schema
                .db
                .sensor_deletion_periods(NAMING_PERIODS)
                .unwrap()
                .requested(),
            [],
            "the periods the refused request wrote must be undone"
        );

        let refused = as_review(
            &schema,
            &delete_endpoints_mutation(
                &[target],
                &[&EP1.to_string()],
                NAMING_ENDPOINTS,
                Some(true),
            ),
        )
        .await;
        assert!(
            refused.errors.iter().any(|e| e
                .message
                .contains("Failed to register customer data deletion supervisor")),
            "{:?}",
            refused.errors
        );
        assert!(blocked(&schema.db, EP1), "blocked before registering");
        assert_eq!(job_status(&schema.db, NAMING_ENDPOINTS), None);
        assert_eq!(
            schema.db.endpoint_deletion_job(NAMING_ENDPOINTS).unwrap(),
            None,
            "the endpoint IDs the refused request wrote must be undone"
        );

        assert_eq!(
            job_status(&schema.db, REQUESTING),
            None,
            "the job the refused first request wrote must be undone"
        );
        assert_eq!(
            schema
                .db
                .customer_deletion_job_store()
                .unwrap()
                .get(RETRYING)
                .unwrap(),
            Some(failed),
            "a refused retry must leave the failed job it overwrote as it was"
        );
        assert!(
            schema.ingest_sensors.read().await.contains(target),
            "a refused registration must not have started deleting"
        );
        drop(
            schema
                .deletion_coordination
                .begin_retention()
                .expect("both refused requests released the store"),
        );
    }

    /// A tracker closed by shutdown is a refusal the caller can act on.
    #[test]
    fn a_closed_tracker_is_answered_as_a_shutdown_refusal() {
        const CUSTOMER: u32 = 702;
        let undone = std::cell::Cell::new(false);
        let refusal = refuse_registration(&SpawnError::Closed, CUSTOMER, || {
            undone.set(true);
            Ok(())
        })
        .expect("an undone request is a refusal, not a failure");
        assert_eq!(
            refusal,
            CustomerDataDeletionRequestStatus::BlockedByShutdown
        );
        assert!(
            undone.get(),
            "the job written for the request must be undone"
        );
    }

    /// A poisoned tracker lock is not a shutdown, so it is raised as an error.
    ///
    /// Answering `BLOCKED_BY_SHUTDOWN` would send the caller away to retry,
    /// while this node will refuse every later request the same way for the
    /// rest of the generation. The job the request wrote is still undone.
    #[test]
    fn a_poisoned_tracker_lock_is_an_error_not_a_shutdown_refusal() {
        const CUSTOMER: u32 = 703;
        let undone = std::cell::Cell::new(false);
        let failure = refuse_registration(&SpawnError::LockPoisoned, CUSTOMER, || {
            undone.set(true);
            Ok(())
        })
        .expect_err("a poisoned tracker lock is not a refusal the caller can act on");
        let message = failure.message;
        assert!(
            message.contains("Failed to register customer data deletion supervisor"),
            "{message}"
        );
        assert!(
            !message.contains("DELETION_IN_PROGRESS"),
            "an undone job is not left in progress: {message}"
        );
        assert!(
            undone.get(),
            "the job written for the request must be undone on this path too"
        );
    }

    /// An undo that fails is raised as an error rather than answered as a
    /// refusal, whichever refusal it followed.
    ///
    /// Nothing ran the job the request wrote and nothing has removed it, so
    /// reporting `BLOCKED_BY_SHUTDOWN` would tell the caller to retry elsewhere
    /// while this node continues answering `DELETION_IN_PROGRESS` until startup
    /// recovery retries the persisted job in the next generation.
    #[test]
    fn an_undo_that_fails_is_an_error_not_a_refusal() {
        const CUSTOMER: u32 = 704;
        for spawn_error in [SpawnError::Closed, SpawnError::LockPoisoned] {
            let failure = refuse_registration(&spawn_error, CUSTOMER, || {
                Err(anyhow!("the job store is gone"))
            })
            .expect_err("an undo that failed is not a refusal the caller can act on");
            let message = failure.message;
            assert!(message.contains("the job store is gone"), "{message}");
            assert!(message.contains("DELETION_IN_PROGRESS"), "{message}");
        }
    }

    /// Undoing the job a refused request wrote leaves the store as the request
    /// found it, for both shapes of request.
    #[test]
    fn undoing_a_refused_request_restores_the_job_store() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let store = db.customer_deletion_job_store().unwrap();
        let in_progress = CustomerDataDeletion {
            service_fqdn_list: vec!["piglet.node1.example.test".to_string()],
            requested_at: 3,
            status: CustomerDataDeletionStatus::InProgress,
            completed_at: None,
            error: None,
            periodic_time_series_ids: Vec::new(),
        };

        store.create(600, &in_progress).unwrap();
        restore_previous_job(&store, 600, None).unwrap();
        assert_eq!(
            store.get(600).unwrap(),
            None,
            "a first request that was refused leaves no job"
        );

        let failed = CustomerDataDeletion {
            service_fqdn_list: vec!["piglet.node1.example.test".to_string()],
            requested_at: 1,
            status: CustomerDataDeletionStatus::Failed,
            completed_at: Some(2),
            error: Some("old failure".to_string()),
            periodic_time_series_ids: Vec::new(),
        };
        store.create(601, &failed).unwrap();
        store.update(601, &in_progress).unwrap();
        restore_previous_job(&store, 601, Some(&failed)).unwrap();
        assert_eq!(
            store.get(601).unwrap(),
            Some(failed),
            "a retry that was refused leaves the failed job it would have replaced"
        );
    }

    const EP1: uuid::Uuid = uuid::Uuid::from_u128(0x0b1c_2d3e_4f50_6172_8394_a5b6_c7d8_e9f1);
    const EP2: uuid::Uuid = uuid::Uuid::from_u128(0x0b1c_2d3e_4f50_6172_8394_a5b6_c7d8_e9f2);

    /// A deletion naming `targets`, `endpoint_ids` and no series, with
    /// `requestFromPeer` as given.
    fn delete_endpoints_mutation(
        targets: &[&str],
        endpoint_ids: &[&str],
        customer_id: u32,
        request_from_peer: Option<bool>,
    ) -> String {
        let quoted = |values: &[&str]| {
            values
                .iter()
                .map(|value| serde_json::to_string(value).unwrap())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let from_peer =
            request_from_peer.map_or_default(|from_peer| format!("requestFromPeer: {from_peer}"));
        format!(
            r#"mutation {{
                deleteCustomerData(
                    serviceFqdnList: [{}]
                    customerId: "{customer_id}"
                    endpointIds: [{}]
                    {from_peer}
                )
            }}"#,
            quoted(targets),
            quoted(endpoint_ids),
        )
    }

    async fn as_review(schema: &TestSchema, query: &str) -> async_graphql::Response {
        schema
            .execute_as(Some(crate::graphql::caller::REVIEW_SERVICE), query)
            .await
    }

    fn blocked(db: &Database, id: uuid::Uuid) -> bool {
        db.is_endpoint_blocked(id).unwrap()
    }

    /// Stores a record of endpoint `id` in the process create column family,
    /// at time 1, and its `sensors` row.
    fn put_endpoint_record(db: &Database, id: uuid::Uuid) -> Vec<u8> {
        let key = event_key(&id.to_string(), &1_i64.to_be_bytes());
        db.put_cf_for_test("process create", &key, b"record")
            .unwrap();
        db.sensors_store()
            .unwrap()
            .insert(&id.to_string(), DateTime::now())
            .unwrap();
        key
    }

    #[test]
    fn endpoint_ids_are_normalized_and_deduplicated() {
        let ids = super::validate_endpoint_ids(
            [
                "0B1C2D3E-4F50-6172-8394-A5B6C7D8E9F1",
                "0b1c2d3e4f5061728394a5b6c7d8e9f1",
                "{0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f2}",
                "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f2",
            ]
            .map(ToString::to_string)
            .to_vec(),
        )
        .unwrap();
        assert_eq!(ids, [EP1, EP2]);
        assert_eq!(
            EP1.to_string(),
            "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f1",
            "the sensor form records use"
        );
        for invalid in ["", "not-a-uuid", "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f", " "] {
            let message = super::validate_endpoint_ids(vec![invalid.to_string()])
                .unwrap_err()
                .message;
            assert!(message.contains(&format!("{invalid:?}")), "{message}");
        }

        let (fqdns, series, endpoint_ids, _) =
            validate_deletion_targets(Vec::new(), None, Some(vec![EP1.to_string()]), None).unwrap();
        assert!(fqdns.is_empty() && series.is_empty());
        assert_eq!(endpoint_ids, [EP1]);
    }

    #[tokio::test]
    async fn an_invalid_endpoint_id_is_refused_with_no_effect() {
        let schema = TestSchema::new_with_ingest_sensors(&[]);
        let response = as_review(
            &schema,
            &delete_endpoints_mutation(&[], &[&EP1.to_string(), "not-a-uuid"], 900, Some(true)),
        )
        .await;
        assert!(!response.errors.is_empty(), "an invalid ID is refused");
        assert!(!blocked(&schema.db, EP1), "nothing is blocked");
        assert_eq!(job_status(&schema.db, 900), None);
    }

    #[tokio::test]
    async fn only_review_or_a_relaying_peer_may_name_endpoints() {
        let schema = TestSchema::new_with_ingest_sensors(&[]);
        let ep = EP1.to_string();
        for (service, from_peer) in [
            (Some("piglet"), Some(true)),
            (Some("piglet"), None),
            (None, Some(true)),
            (Some("giganto"), None),
            (Some("giganto"), Some(false)),
        ] {
            let response = schema
                .execute_as(
                    service,
                    &delete_endpoints_mutation(&[], &[&ep], 901, from_peer),
                )
                .await;
            assert!(
                !response.errors.is_empty(),
                "{service:?} with requestFromPeer {from_peer:?} is refused"
            );
            assert!(!blocked(&schema.db, EP1), "nothing is blocked");
        }
        // Not even with the request otherwise valid.
        let response = schema
            .execute(&delete_endpoints_mutation(&[], &[&ep], 901, Some(true)))
            .await;
        assert!(!response.errors.is_empty(), "a caller naming no service");
        assert!(!blocked(&schema.db, EP1));

        let response = schema
            .execute_as(
                Some("giganto"),
                &delete_endpoints_mutation(&[], &[&ep], 901, Some(true)),
            )
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert!(blocked(&schema.db, EP1), "a relaying peer is accepted");

        let response = as_review(
            &schema,
            &delete_endpoints_mutation(&[], &[&EP2.to_string()], 901, None),
        )
        .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert!(blocked(&schema.db, EP2), "REview is accepted");

        // A request naming no endpoint is checked as before.
        let response = schema
            .execute_as(
                Some("piglet"),
                &delete_customer_data_mutation(&["piglet.node1.example.test"], 902),
            )
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
    }

    #[tokio::test]
    async fn a_node_holding_nothing_of_an_endpoint_blocks_it_and_has_no_local_target() {
        let schema = TestSchema::new_with_ingest_sensors(&[]);
        let response = as_review(
            &schema,
            &delete_endpoints_mutation(&[], &[&EP1.to_string()], 903, Some(true)),
        )
        .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.to_string(),
            "{deleteCustomerData: NO_LOCAL_TARGET_ON_THIS_NODE}"
        );
        assert!(blocked(&schema.db, EP1));
        assert_eq!(job_status(&schema.db, 903), None);
        assert_eq!(schema.db.endpoint_deletion_job(903).unwrap(), None);
    }

    #[tokio::test]
    async fn an_endpoint_only_request_is_accepted_and_deletes() {
        let ep = EP1.to_string();
        let schema = TestSchema::new_with_ingest_sensors(&[&ep]);
        schema
            .runtime_ingest_sensors
            .write()
            .await
            .insert(ep.clone(), DateTime::now());
        let key = put_endpoint_record(&schema.db, EP1);
        let other = put_endpoint_record(&schema.db, EP2);

        for family in ENDPOINT_RECORD_COLUMN_FAMILIES {
            for record_key in [&key, &other] {
                schema
                    .db
                    .put_cf_for_test(family, record_key, b"endpoint record")
                    .unwrap();
            }
        }
        let response = as_review(
            &schema,
            &delete_endpoints_mutation(&[], &[&ep], 904, Some(true)),
        )
        .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(response.data.to_string(), "{deleteCustomerData: ACCEPTED}");
        let completed = wait_for_terminal_job(&schema.db, 904).await;
        assert_eq!(completed.status, CustomerDataDeletionStatus::Succeeded);
        assert!(completed.service_fqdn_list.is_empty(), "no service FQDN");
        assert_eq!(
            schema.db.endpoint_deletion_job(904).unwrap(),
            Some(vec![EP1])
        );
        assert!(
            schema
                .db
                .get_cf_for_test("process create", &key)
                .unwrap()
                .is_none()
        );
        assert!(
            schema
                .db
                .get_cf_for_test("process create", &other)
                .unwrap()
                .is_some()
        );
        for family in ENDPOINT_RECORD_COLUMN_FAMILIES {
            assert_eq!(
                schema.db.get_cf_for_test(family, &key).unwrap(),
                None,
                "{family}"
            );
            assert_eq!(
                schema.db.get_cf_for_test(family, &other).unwrap(),
                Some(b"endpoint record".to_vec()),
                "{family}"
            );
        }
        let sensors = schema.db.sensors_store().unwrap().sensor_list();
        assert!(!sensors.contains(&ep));
        assert!(sensors.contains(&EP2.to_string()));
        assert!(!schema.ingest_sensors.read().await.contains(&ep));
        assert!(!schema.runtime_ingest_sensors.read().await.contains_key(&ep));
    }

    /// Every endpoint named is blocked before any other judgment, whatever
    /// the request is then answered.
    #[tokio::test]
    async fn endpoints_are_blocked_before_every_other_answer() {
        let target = "piglet.node1.example.test";
        let schema = TestSchema::new_with_ingest_sensors(&[target]);
        let store = schema.db.customer_deletion_job_store().unwrap();
        let job = |status| CustomerDataDeletion {
            service_fqdn_list: vec![target.to_string()],
            requested_at: 1,
            status,
            completed_at: None,
            error: None,
            periodic_time_series_ids: Vec::new(),
        };
        store
            .create(910, &job(CustomerDataDeletionStatus::Succeeded))
            .unwrap();
        store
            .create(911, &job(CustomerDataDeletionStatus::InProgress))
            .unwrap();
        let mut next = 0x100_u128;
        let mut request = |customer_id: u32| {
            next += 1;
            let id = uuid::Uuid::from_u128(next);
            let query =
                delete_endpoints_mutation(&[target], &[&id.to_string()], customer_id, Some(true));
            (id, query)
        };

        let mut answers = Vec::new();
        for (customer_id, expected) in [(910, "ALREADY_COMPLETED"), (911, "DELETION_IN_PROGRESS")] {
            let (id, query) = request(customer_id);
            answers.push((id, as_review(&schema, &query).await, expected));
        }

        let other_customer = schema
            .deletion_coordination
            .begin_deletion(999)
            .expect("nothing has claimed the store yet");
        let (id, query) = request(912);
        answers.push((
            id,
            as_review(&schema, &query).await,
            "BLOCKED_BY_ANOTHER_DELETION",
        ));
        drop(other_customer);

        let retention = schema
            .deletion_coordination
            .begin_retention()
            .expect("the other customer released the store");
        let (id, query) = request(913);
        answers.push((id, as_review(&schema, &query).await, "BLOCKED_BY_RETENTION"));
        drop(retention);

        schema
            .top_level_tracker
            .close()
            .expect("a fresh tracker closes");
        let (id, query) = request(914);
        answers.push((id, as_review(&schema, &query).await, "BLOCKED_BY_SHUTDOWN"));

        for (id, response, expected) in answers {
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            assert_eq!(
                response.data.to_string(),
                format!("{{deleteCustomerData: {expected}}}")
            );
            assert!(blocked(&schema.db, id), "blocked though {expected}");
        }
        for customer_id in [912, 913, 914] {
            assert_eq!(job_status(&schema.db, customer_id), None);
            assert_eq!(schema.db.endpoint_deletion_job(customer_id).unwrap(), None);
        }
    }

    #[tokio::test]
    async fn a_failed_retry_must_name_every_stored_endpoint_id() {
        let schema = TestSchema::new_with_ingest_sensors(&[]);
        let failed = CustomerDataDeletion {
            service_fqdn_list: Vec::new(),
            requested_at: 1,
            status: CustomerDataDeletionStatus::Failed,
            completed_at: Some(2),
            error: Some("old failure".to_string()),
            periodic_time_series_ids: Vec::new(),
        };
        schema
            .db
            .customer_deletion_job_store()
            .unwrap()
            .create(920, &failed)
            .unwrap();
        schema.db.put_endpoint_deletion_job(920, &[EP1]).unwrap();
        let key1 = put_endpoint_record(&schema.db, EP1);
        let key2 = put_endpoint_record(&schema.db, EP2);

        let response = as_review(
            &schema,
            &delete_endpoints_mutation(&[], &[&EP2.to_string()], 920, Some(true)),
        )
        .await;
        assert!(
            response.errors[0]
                .message
                .contains("every endpoint ID from the failed job"),
            "{:?}",
            response.errors
        );
        assert!(blocked(&schema.db, EP2), "blocked though refused");
        assert_eq!(
            job_status(&schema.db, 920),
            Some(CustomerDataDeletionStatus::Failed)
        );

        let response = as_review(
            &schema,
            &delete_endpoints_mutation(&[], &[&EP2.to_string(), &EP1.to_string()], 920, Some(true)),
        )
        .await;
        assert_eq!(response.data.to_string(), "{deleteCustomerData: ACCEPTED}");
        let completed = wait_for_terminal_job(&schema.db, 920).await;
        assert_eq!(completed.status, CustomerDataDeletionStatus::Succeeded);
        assert_eq!(
            schema.db.endpoint_deletion_job(920).unwrap(),
            Some(vec![EP1]),
            "the other ID is not added to the job"
        );
        assert!(blocked(&schema.db, EP1) && blocked(&schema.db, EP2));
        assert!(
            schema
                .db
                .get_cf_for_test("process create", &key1)
                .unwrap()
                .is_none()
        );
        assert!(
            schema
                .db
                .get_cf_for_test("process create", &key2)
                .unwrap()
                .is_some(),
            "the stored list is what the retry deletes"
        );
    }

    /// Endpoint IDs left without a job, as an undo that failed leaves them,
    /// are not taken up by the next request naming no endpoint: it clears
    /// them.
    #[tokio::test]
    async fn a_request_naming_no_endpoint_clears_endpoint_ids_left_without_a_job() {
        let target = "piglet.node1.example.test";
        let schema = TestSchema::new_with_ingest_sensors(&[target]);
        schema.db.put_endpoint_deletion_job(932, &[EP1]).unwrap();

        let response = schema
            .execute(&delete_customer_data_mutation(&[target], 932))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(response.data.to_string(), "{deleteCustomerData: ACCEPTED}");
        assert_eq!(schema.db.endpoint_deletion_job(932).unwrap(), None);
        let completed = wait_for_terminal_job(&schema.db, 932).await;
        assert_eq!(completed.status, CustomerDataDeletionStatus::Succeeded);
        assert!(
            !blocked(&schema.db, EP1),
            "an endpoint not named is not blocked"
        );
    }

    #[test]
    fn undoing_a_refused_request_restores_the_endpoint_ids() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        db.put_endpoint_deletion_job(930, &[EP1]).unwrap();
        super::restore_previous_endpoint_ids(&db, 930, None).unwrap();
        assert_eq!(db.endpoint_deletion_job(930).unwrap(), None);

        db.put_endpoint_deletion_job(931, &[EP2]).unwrap();
        super::restore_previous_endpoint_ids(&db, 931, Some(&[EP1])).unwrap();
        assert_eq!(db.endpoint_deletion_job(931).unwrap(), Some(vec![EP1]));
    }

    #[test]
    fn deleting_an_endpoints_data_again_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let flows = crate::comm::endpoint::EndpointFlows::new(db.clone());
        let key = put_endpoint_record(&db, EP1);
        for _ in 0..2 {
            delete_customer_data_from_db(&db, &flows, &[], &[], &[EP1, EP2]).unwrap();
            assert!(
                db.get_cf_for_test("process create", &key)
                    .unwrap()
                    .is_none()
            );
            assert!(
                !db.sensors_store()
                    .unwrap()
                    .sensor_list()
                    .contains(&EP1.to_string())
            );
        }
    }

    #[cfg(feature = "cluster")]
    #[tokio::test]
    async fn mutation_relays_endpoint_ids_to_peers() {
        let customer_id = 940;
        let mut server = Server::new_async().await;
        let expected_body = serde_json::json!({
            "variables": {
                "serviceFqdnList": [],
                "customerId": customer_id.to_string(),
                "requestFromPeer": true,
                "periodicTimeSeriesIds": [],
                "endpointIds": [EP1.to_string()],
            },
            "query": super::PEER_DELETE_CUSTOMER_DATA_WITH_ENDPOINTS_MUTATION,
            "operationName": "DeleteCustomerDataForPeer",
        });
        let peer = server
            .mock("POST", "/graphql")
            .match_body(Matcher::Json(expected_body))
            .with_status(200)
            .with_body(r#"{"data":{"deleteCustomerData":"NO_LOCAL_TARGET_ON_THIS_NODE"}}"#)
            .create_async()
            .await;
        let schema = TestSchema::new_with_graphql_peer(server.socket_address().port());

        let response = as_review(
            &schema,
            &delete_endpoints_mutation(
                &[],
                &["0B1C2D3E-4F50-6172-8394-A5B6C7D8E9F1", &EP1.to_string()],
                customer_id,
                None,
            ),
        )
        .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.to_string(),
            "{deleteCustomerData: NO_LOCAL_TARGET_ON_THIS_NODE}"
        );
        assert!(blocked(&schema.db, EP1), "the relaying node blocks too");
        peer.assert_async().await;
    }

    /// A peer reached through a real GraphQL endpoint, which sees the relay
    /// as coming from a Giganto, blocks the relayed endpoints before it
    /// answers, though it holds nothing of them.
    #[cfg(feature = "cluster")]
    #[tokio::test]
    async fn peer_blocks_the_relayed_endpoint_ids_first() {
        use async_graphql_poem::{GraphQLRequest, GraphQLResponse};
        use poem::{FromRequest, IntoResponse};

        let customer_id = 941;
        let peer = TestSchema::new_with_ingest_sensors(&[]);
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let acceptor = TcpAcceptor::from_std(listener).unwrap();
        let schema = peer.schema.clone();
        // As the GraphQL endpoint does, with every caller recorded as a
        // Giganto, the service a peer's certificate names.
        let endpoint = poem::endpoint::make(move |req: poem::Request| {
            let schema = schema.clone();
            async move {
                let remote = req.remote_addr().clone();
                let callers = Arc::new(crate::web::GraphqlCallers::default());
                let addr = remote
                    .as_socket_addr()
                    .expect("a request over TCP comes from a socket address");
                callers.record_for_test(*addr, Some(crate::graphql::caller::GIGANTO_SERVICE));
                let (req, mut body) = req.split();
                let request = GraphQLRequest::from_request(&req, &mut body).await?.0;
                let request = request.data(remote).data(callers);
                Ok::<_, poem::Error>(GraphQLResponse(schema.execute(request).await).into_response())
            }
        });
        let app = Route::new().at("/graphql", endpoint);
        let server = tokio::spawn(PoemServer::new_with_acceptor(acceptor).run(app));
        let initiating_node = TestSchema::new_with_graphql_peer(port);

        let response = as_review(
            &initiating_node,
            &delete_endpoints_mutation(&[], &[&EP1.to_string()], customer_id, None),
        )
        .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            response.data.to_string(),
            "{deleteCustomerData: NO_LOCAL_TARGET_ON_THIS_NODE}"
        );
        assert!(blocked(&peer.db, EP1), "the peer blocked it");
        assert!(blocked(&initiating_node.db, EP1));

        server.abort();
        let _ = server.await;
    }

    /// One `sensorPeriods` entry: a sensor and its periods.
    type Periods<'a> = (&'a str, &'a [(Option<i64>, Option<i64>)]);

    fn delete_periods_mutation(targets: &[&str], sensors: &[Periods], customer_id: u32) -> String {
        let bound = |name: &str, time: Option<i64>| {
            time.map_or_default(|time| format!("{name}: \"{time}\" "))
        };
        let sensors = sensors
            .iter()
            .map(|(sensor, periods)| {
                let periods = periods
                    .iter()
                    .map(|&(start, end)| {
                        format!("{{ {}{}}}", bound("start", start), bound("end", end))
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                let sensor = serde_json::to_string(sensor).unwrap();
                format!("{{ sensor: {sensor} periods: [{periods}] }}")
            })
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            r#"mutation {{
                deleteCustomerData(
                    serviceFqdnList: {}
                    customerId: "{customer_id}"
                    sensorPeriods: [{sensors}]
                )
            }}"#,
            serde_json::to_string(targets).unwrap(),
        )
    }

    /// The validated form of `sensors`.
    fn sensor_periods(sensors: &[Periods]) -> Vec<SensorDeletionPeriods> {
        validate_periods(&[], sensors).unwrap()
    }

    fn validate_periods(
        targets: &[&str],
        sensors: &[Periods],
    ) -> async_graphql::Result<Vec<SensorDeletionPeriods>> {
        let sensors = sensors
            .iter()
            .map(|(sensor, periods)| SensorPeriodsInput {
                sensor: (*sensor).to_string(),
                periods: periods
                    .iter()
                    .map(|&(start, end)| TimePeriodInput {
                        start: start.map(StringNumberI64),
                        end: end.map(StringNumberI64),
                    })
                    .collect(),
            })
            .collect();
        validate_deletion_targets(
            targets.iter().map(ToString::to_string).collect(),
            None,
            None,
            Some(sensors),
        )
        .map(|(_, _, _, periods)| periods)
    }

    /// The keys of a record of `sensor` at `time` in `cf`: one for each of two
    /// cores in the statistics, and one whose packet time is not the request
    /// time in the packets.
    fn record_keys(cf: &str, sensor: &str, time: i64) -> Vec<Vec<u8>> {
        let time = time.to_be_bytes();
        match cf {
            "statistics" => [0_u32, 256]
                .iter()
                .map(|core| event_key(sensor, &[&core.to_be_bytes()[..], &[0], &time].concat()))
                .collect(),
            "packet" => ["other", "other-long"]
                .into_iter()
                .map(|requested| {
                    event_key(
                        sensor,
                        &[
                            &time[..],
                            &[0],
                            requested.as_bytes(),
                            &[0],
                            &25_i64.to_be_bytes(),
                        ]
                        .concat(),
                    )
                })
                .collect(),
            _ => vec![event_key(sensor, &time)],
        }
    }

    /// Stores a record of `sensor` at each of `times` in every column family
    /// deleted for a sensor.
    fn put_sensor_records(db: &Database, sensor: &str, times: &[i64]) {
        for cf in piglet_column_families_and_statistics() {
            for &time in times {
                for key in record_keys(cf, sensor, time) {
                    db.put_cf_for_test(cf, &key, format!("{sensor} {time}").as_bytes())
                        .unwrap();
                }
            }
        }
    }

    /// Asserts that `db` holds exactly the records [`put_sensor_records`]
    /// stores for `expected`, byte for byte.
    fn assert_sensor_records(db: &Database, expected: &[(&str, &[i64])]) {
        for cf in piglet_column_families_and_statistics() {
            let mut records = Vec::new();
            for (sensor, times) in expected {
                for &time in *times {
                    for key in record_keys(cf, sensor, time) {
                        records.push((key, format!("{sensor} {time}").into_bytes()));
                    }
                }
            }
            records.sort_unstable();
            assert_eq!(db.entries_for_test(cf).unwrap(), records, "{cf}");
        }
    }

    #[test]
    fn periods_delete_exactly_the_records_in_them_from_every_column_family() {
        const TIMES: [i64; 11] = [
            i64::MIN,
            -30,
            -20,
            -1,
            0,
            10,
            20,
            30,
            40,
            i64::MAX - 1,
            i64::MAX,
        ];
        let cases: [&[(Option<i64>, Option<i64>)]; 11] = [
            &[(Some(20), Some(30))],
            &[(None, Some(20))],
            &[(None, Some(-20))],
            &[(Some(30), None)],
            &[(Some(-20), None)],
            &[(None, None)],
            &[(Some(-20), Some(20))],
            &[(Some(-30), Some(-1))],
            &[(Some(30), Some(31)), (None, Some(-1)), (Some(10), Some(11))],
            // Touching and overlapping ones.
            &[
                (Some(20), Some(30)),
                (Some(-1), Some(20)),
                (Some(25), Some(35)),
            ],
            &[(Some(i64::MAX), None), (Some(i64::MIN), Some(i64::MIN + 1))],
        ];
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let sensors: Vec<String> = (0..cases.len())
            .map(|case| format!("piglet.case{case}.example.test"))
            .collect();
        let neighbors: Vec<String> = sensors
            .iter()
            .flat_map(|sensor| [format!("{sensor}2"), format!("{sensor}.kr")])
            .chain(["piglet.case".to_string(), "piglet.case1".to_string()])
            .collect();
        for sensor in sensors.iter().chain(&neighbors) {
            put_sensor_records(&db, sensor, &TIMES);
        }

        let targets: Vec<Periods> = sensors
            .iter()
            .zip(cases)
            .map(|(sensor, periods)| (sensor.as_str(), periods))
            .collect();
        let kept: Vec<Vec<i64>> = cases
            .iter()
            .map(|periods| {
                let in_period = |time: i64| {
                    periods.iter().any(|(start, end)| {
                        start.is_none_or(|start| start <= time) && end.is_none_or(|end| time < end)
                    })
                };
                TIMES.into_iter().filter(|&time| !in_period(time)).collect()
            })
            .collect();
        assert_eq!(
            kept[0],
            [
                i64::MIN,
                -30,
                -20,
                -1,
                0,
                10,
                30,
                40,
                i64::MAX - 1,
                i64::MAX
            ]
        );
        let expected: Vec<(&str, &[i64])> = sensors
            .iter()
            .zip(&kept)
            .map(|(sensor, times)| (sensor.as_str(), times.as_slice()))
            .chain(neighbors.iter().map(|name| (name.as_str(), &TIMES[..])))
            .collect();
        // Repeating a deletion changes nothing.
        for _ in 0..2 {
            super::delete_sensor_periods_from_db(&db, &sensor_periods(&targets)).unwrap();
            assert_sensor_records(&db, &expected);
        }
    }

    /// The inputs `sensorPeriods` refuses, each with the sensor its error
    /// names.
    const REFUSED_PERIODS: [(&[&str], &[Periods], &str); 14] = [
        (
            &["piglet.a.test"],
            &[("piglet.a.test", &[(None, None)])],
            "piglet.a.test",
        ),
        (
            &[],
            &[
                ("piglet.a.test", &[(None, Some(1))]),
                ("piglet.a.test", &[(Some(1), None)]),
            ],
            "piglet.a.test",
        ),
        (
            &[],
            &[("reproduce.a.test", &[(None, None)])],
            "reproduce.a.test",
        ),
        (
            &[],
            &[("manager.a.test", &[(None, None)])],
            "manager.a.test",
        ),
        (
            &[],
            &[("pigletx.a.test", &[(None, None)])],
            "pigletx.a.test",
        ),
        (&[], &[("", &[(None, None)])], "\"\""),
        (&[], &[("piglet.a", &[(None, None)])], "piglet.a"),
        (&[], &[("piglet..test", &[(None, None)])], "piglet..test"),
        (
            &[],
            &[("piglet.a b.test", &[(None, None)])],
            "piglet.a b.test",
        ),
        (&[], &[("piglet.a.test", &[])], "piglet.a.test"),
        (
            &[],
            &[("piglet.a.test", &[(Some(5), Some(5))])],
            "piglet.a.test",
        ),
        (
            &[],
            &[("piglet.a.test", &[(Some(5), Some(-5))])],
            "piglet.a.test",
        ),
        (
            &[],
            &[("piglet.a.test", &[(None, Some(i64::MIN))])],
            "piglet.a.test",
        ),
        (
            &[],
            &[
                ("piglet.good.test", &[(None, None)]),
                ("piglet.a.test", &[(Some(1), Some(2)), (Some(4), Some(3))]),
            ],
            "piglet.a.test",
        ),
    ];

    #[test]
    fn refused_sensor_periods_name_the_sensor() {
        for (targets, sensors, named) in REFUSED_PERIODS {
            let message = validate_periods(targets, sensors).unwrap_err().message;
            assert!(message.contains(named), "{named:?}: {message}");
        }
    }

    #[test]
    fn sensor_periods_need_no_service_fqdn_and_no_order() {
        let sensor = "piglet.a.test";
        assert_eq!(
            sensor_periods(&[(sensor, &[(Some(3), None), (Some(1), Some(3))])]),
            sensor_periods(&[(sensor, &[(Some(1), None)])])
        );
        assert_eq!(
            sensor_periods(&[(sensor, &[(Some(i64::MIN), Some(1))])]),
            sensor_periods(&[(sensor, &[(None, Some(1))])])
        );
    }

    #[cfg(feature = "cluster")]
    #[tokio::test]
    async fn refused_sensor_periods_are_neither_stored_nor_relayed() {
        let mut server = Server::new_async().await;
        let no_relay = server
            .mock("POST", "/graphql")
            .match_body(Matcher::Any)
            .expect(0)
            .create_async()
            .await;
        let schema = TestSchema::new_with_graphql_peer(server.socket_address().port());
        for name in ["piglet.a.test", "piglet.good.test"] {
            schema.ingest_sensors.write().await.insert(name.to_string());
        }
        for (targets, sensors, named) in REFUSED_PERIODS {
            let response = schema
                .execute(&delete_periods_mutation(targets, sensors, 1))
                .await;
            assert_eq!(response.errors.len(), 1, "{named:?}");
            assert_eq!(job_status(&schema.db, 1), None);
            assert_eq!(
                schema.db.sensor_deletion_periods(1).unwrap().requested(),
                []
            );
        }
        no_relay.assert_async().await;
    }

    /// The `sensors` row and the place in the sensor set go only with the
    /// last record of an unconnected sensor, and the connection state only
    /// when the last period has no end.
    #[tokio::test]
    async fn a_sensor_is_kept_while_it_has_records_or_is_connected() {
        use giganto_client::ingest::packet_source::{PacketSourceAnnouncement, PacketSources};

        let left = "piglet.left.example.test";
        let statistics_left = "piglet.statistics.example.test";
        let gone = "piglet.gone.example.test";
        let connected = "piglet.connected.example.test";
        let ended = "piglet.ended.example.test";
        let ended_left = "piglet.endedleft.example.test";
        let all = [left, statistics_left, gone, connected, ended, ended_left];
        let schema = TestSchema::new_with_ingest_sensors(&all);
        let db = &schema.db;
        let announcement = PacketSourceAnnouncement {
            sources: PacketSources::Itself,
            vlan_split_ports: vec!["port".into()],
        };
        for sensor in all {
            db.store_packet_sources(sensor, &announcement).unwrap();
            db.sensors_store()
                .unwrap()
                .insert(sensor, DateTime::now())
                .unwrap();
            put_sensor_records(db, sensor, &[10]);
        }
        put_sensor_records(db, left, &[30]);
        for key in record_keys("statistics", statistics_left, 30) {
            db.put_cf_for_test("statistics", &key, b"left").unwrap();
        }
        put_sensor_records(db, ended_left, &[5]);
        let runtime: RuntimeState = (
            schema.ingest_sensors.clone(),
            schema.runtime_ingest_sensors.clone(),
            schema.pcap_sensors.clone(),
            schema.stream_direct_channels.clone(),
        );
        let connected_channel = seed_runtime_target(&runtime, connected).await;
        let ended_channels = [
            seed_runtime_target(&runtime, ended).await,
            seed_runtime_target(&runtime, ended_left).await,
        ];

        let ends = &[(Some(10), Some(20))][..];
        let goes_on = &[(Some(10), None)][..];
        let response = schema
            .execute(&delete_periods_mutation(
                &[],
                &[
                    (left, ends),
                    (statistics_left, ends),
                    (gone, ends),
                    (connected, ends),
                    (ended, goes_on),
                    (ended_left, goes_on),
                ],
                50,
            ))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(response.data.to_string(), "{deleteCustomerData: ACCEPTED}");
        let completed = wait_for_terminal_job(db, 50).await;
        assert_eq!(completed.status, CustomerDataDeletionStatus::Succeeded);

        let kept = HashSet::from([left, statistics_left, connected, ended_left].map(String::from));
        assert_eq!(db.sensors_store().unwrap().sensor_list(), kept);
        assert_eq!(*schema.ingest_sensors.read().await, kept);
        for sensor in all {
            let expected = [left, statistics_left, connected]
                .contains(&sensor)
                .then(|| announcement.clone());
            assert_eq!(db.packet_sources(sensor).unwrap(), expected, "{sensor}");
        }
        assert_runtime_target_present(&runtime, connected, &connected_channel).await;
        for (sensor, channel) in [ended, ended_left].iter().zip(&ended_channels) {
            assert!(!runtime.1.read().await.contains_key(*sensor));
            assert!(!runtime.2.read().await.contains_key(*sensor));
            assert!(!runtime.3.read().await.contains_key(channel));
        }
        for cf in PIGLET_COLUMN_FAMILIES {
            assert_eq!(
                db.entries_for_test(cf).unwrap().len(),
                2 * record_keys(cf, left, 30).len(),
                "{cf}"
            );
        }

        // Retention finds what is left through the rows.
        db.retain_older_than_for_test(40).unwrap();
        for cf in piglet_column_families_and_statistics() {
            assert_eq!(db.entries_for_test(cf).unwrap(), [], "{cf}");
        }
    }

    #[tokio::test]
    async fn a_connecting_sensors_announcement_survives_period_settlement() {
        use giganto_client::ingest::packet_source::{PacketSourceAnnouncement, PacketSources};

        let sensor = "piglet.connecting.example.test";
        let schema = TestSchema::new_with_ingest_sensors(&[sensor]);
        let original = PacketSourceAnnouncement {
            sources: PacketSources::Itself,
            vlan_split_ports: vec![],
        };
        schema.db.store_packet_sources(sensor, &original).unwrap();
        schema
            .db
            .sensors_store()
            .unwrap()
            .insert(sensor, DateTime::now())
            .unwrap();
        put_sensor_records(&schema.db, sensor, &[10]);
        let periods = sensor_periods(&[(sensor, &[(None, Some(20))])]);
        super::delete_sensor_periods_from_db(&schema.db, &periods).unwrap();

        // The connection update holds this lock while registering the sensor.
        // Settlement must see that update before deciding to remove its row.
        let mut runtime = schema.runtime_ingest_sensors.write().await;
        let (started, waiting) = tokio::sync::oneshot::channel();
        let worker = tokio::task::spawn_blocking({
            let db = schema.db.clone();
            let ingest = schema.ingest_sensors.clone();
            let runtime = schema.runtime_ingest_sensors.clone();
            let pcap = schema.pcap_sensors.clone();
            let channels = schema.stream_direct_channels.clone();
            move || {
                started.send(()).unwrap();
                super::settle_period_sensors(&db, &periods, &ingest, &runtime, &pcap, &channels)
            }
        });
        waiting.await.unwrap();
        runtime.insert(sensor.into(), DateTime::now());
        schema
            .db
            .sensors_store()
            .unwrap()
            .insert(sensor, DateTime::now())
            .unwrap();
        let replacement = PacketSourceAnnouncement {
            sources: PacketSources::Groups(vec![vec!["storing".into()]]),
            vlan_split_ports: vec!["new port".into()],
        };
        schema
            .db
            .store_packet_sources(sensor, &replacement)
            .unwrap();
        drop(runtime);
        worker.await.unwrap().unwrap();
        assert_eq!(schema.db.packet_sources(sensor).unwrap(), Some(replacement));
        assert!(
            schema
                .db
                .sensors_store()
                .unwrap()
                .sensor_list()
                .contains(sensor)
        );
        assert!(schema.ingest_sensors.read().await.contains(sensor));
    }

    /// A sensor counts as a target if the node knows its name, and only the
    /// local ones are stored; the result lists both lists.
    #[tokio::test]
    async fn sensors_of_both_lists_are_stored_where_they_are_known() {
        let whole = "piglet.whole.example.test";
        let by_period = "piglet.period.example.test";
        let unknown = "piglet.unknown.example.test";
        let ends = &[(None, Some(20))][..];
        let schema = TestSchema::new_with_ingest_sensors(&[whole, by_period]);

        let response = schema
            .execute(&delete_periods_mutation(&[], &[(unknown, ends)], 60))
            .await;
        assert_eq!(
            response.data.to_string(),
            "{deleteCustomerData: NO_LOCAL_TARGET_ON_THIS_NODE}"
        );
        assert_eq!(job_status(&schema.db, 60), None);
        assert_eq!(
            schema.db.sensor_deletion_periods(60).unwrap().requested(),
            []
        );

        put_sensor_records(&schema.db, whole, &[10, 30]);
        put_sensor_records(&schema.db, by_period, &[30]);
        let response = schema
            .execute(&delete_periods_mutation(
                &[whole],
                &[(by_period, ends), (unknown, ends)],
                60,
            ))
            .await;
        assert_eq!(response.data.to_string(), "{deleteCustomerData: ACCEPTED}");
        let completed = wait_for_terminal_job(&schema.db, 60).await;
        assert_eq!(completed.status, CustomerDataDeletionStatus::Succeeded);
        assert_eq!(completed.service_fqdn_list, [whole]);
        assert_eq!(
            schema.db.sensor_deletion_periods(60).unwrap().requested(),
            sensor_periods(&[(by_period, ends)])
        );
        assert_sensor_records(&schema.db, &[(by_period, &[30])]);
        let result = customer_data_deletion_result(&schema, 60).await;
        assert_eq!(
            result["serviceFqdnList"],
            serde_json::json!([whole, by_period])
        );
    }

    #[tokio::test]
    async fn a_failed_retry_must_name_every_stored_sensor_with_its_periods() {
        const CUSTOMER: u32 = 61;
        let stored = "piglet.stored.example.test";
        let other = "piglet.other.example.test";
        let schema = TestSchema::new_with_ingest_sensors(&[other]);
        let failed = CustomerDataDeletion {
            service_fqdn_list: Vec::new(),
            requested_at: 1,
            status: CustomerDataDeletionStatus::Failed,
            completed_at: Some(2),
            error: Some("old failure".to_string()),
            periodic_time_series_ids: Vec::new(),
        };
        let store = schema.db.customer_deletion_job_store().unwrap();
        store.create(CUSTOMER, &failed).unwrap();
        let periods = JobSensorPeriods::from(sensor_periods(&[(stored, &[(Some(10), Some(30))])]));
        schema
            .db
            .set_sensor_deletion_periods(CUSTOMER, &periods)
            .unwrap();
        put_sensor_records(&schema.db, stored, &[10, 20, 30]);
        put_sensor_records(&schema.db, other, &[10]);

        let refused: [(&[&str], &[Periods]); 5] = [
            (&[], &[(stored, &[(Some(10), Some(31))])]),
            (&[], &[(stored, &[(Some(10), None)])]),
            (
                &[],
                &[(stored, &[(Some(10), Some(20)), (Some(21), Some(30))])],
            ),
            (&[], &[(other, &[(Some(10), Some(30))])]),
            (&[stored], &[]),
        ];
        for (targets, sensors) in refused {
            let response = schema
                .execute(&delete_periods_mutation(targets, sensors, CUSTOMER))
                .await;
            assert_eq!(response.errors.len(), 1, "{sensors:?}");
            assert!(response.errors[0].message.contains(stored));
            assert_eq!(store.get(CUSTOMER).unwrap(), Some(failed.clone()));
            assert_eq!(
                schema.db.sensor_deletion_periods(CUSTOMER).unwrap(),
                periods
            );
        }

        // The same periods, split otherwise, with one more sensor.
        let response = schema
            .execute(&delete_periods_mutation(
                &[],
                &[
                    (other, &[(None, None)]),
                    (stored, &[(Some(20), Some(30)), (Some(10), Some(20))]),
                ],
                CUSTOMER,
            ))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(response.data.to_string(), "{deleteCustomerData: ACCEPTED}");
        let completed = wait_for_terminal_job(&schema.db, CUSTOMER).await;
        assert_eq!(completed.status, CustomerDataDeletionStatus::Succeeded);
        assert_eq!(
            schema.db.sensor_deletion_periods(CUSTOMER).unwrap(),
            periods
        );
        assert_sensor_records(&schema.db, &[(stored, &[30]), (other, &[10])]);
    }

    /// Periods left without a job, as an undo that failed leaves them, are
    /// not taken up by the next request naming none.
    #[tokio::test]
    async fn a_request_naming_no_periods_clears_those_left_without_a_job() {
        let target = "piglet.node1.example.test";
        let other = "piglet.node2.example.test";
        let schema = TestSchema::new_with_ingest_sensors(&[target, other]);
        put_sensor_records(&schema.db, other, &[10]);
        let left = sensor_periods(&[(other, &[(None, None)])]).into();
        schema.db.set_sensor_deletion_periods(62, &left).unwrap();

        let response = schema
            .execute(&delete_customer_data_mutation(&[target], 62))
            .await;
        assert_eq!(response.data.to_string(), "{deleteCustomerData: ACCEPTED}");
        assert_eq!(
            schema.db.sensor_deletion_periods(62).unwrap().requested(),
            []
        );
        wait_for_terminal_job(&schema.db, 62).await;
        assert_sensor_records(&schema.db, &[(other, &[10])]);
    }

    /// Records outside the periods that are stored while the deletion runs
    /// are all kept.
    #[test]
    fn records_stored_during_a_deletion_by_periods_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let sensor = "piglet.busy.example.test";
        put_sensor_records(&db, sensor, &[10]);
        let targets = sensor_periods(&[(sensor, &[(None, Some(100))])]);
        let times: Vec<i64> = (100..300).collect();
        let started = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let writer = scope.spawn(|| {
                started.wait();
                for &time in &times {
                    put_sensor_records(&db, sensor, &[time]);
                }
            });
            started.wait();
            loop {
                let last = writer.is_finished();
                super::delete_sensor_periods_from_db(&db, &targets).unwrap();
                if last {
                    break;
                }
            }
        });
        assert_sensor_records(&db, &[(sensor, &times)]);
    }

    #[cfg(feature = "cluster")]
    #[tokio::test]
    async fn mutation_relays_joined_sensor_periods_to_peers() {
        let whole = "piglet.whole.example.test";
        let sensor = "piglet.period.example.test";
        let mut server = Server::new_async().await;
        let expected_body = serde_json::json!({
            "variables": {
                "serviceFqdnList": [whole],
                "customerId": "63",
                "requestFromPeer": true,
                "periodicTimeSeriesIds": [],
                "sensorPeriods": [{
                    "sensor": sensor,
                    "periods": [{ "end": "-5" }, { "start": "10", "end": "30" }, { "start": "40" }],
                }],
            },
            "query": super::PEER_DELETE_CUSTOMER_DATA_WITH_PERIODS_MUTATION,
            "operationName": "DeleteCustomerDataForPeer",
        });
        let peer = server
            .mock("POST", "/graphql")
            .match_body(Matcher::Json(expected_body))
            .with_status(200)
            .with_body(r#"{"data":{"deleteCustomerData":"ACCEPTED"}}"#)
            .create_async()
            .await;
        let schema = TestSchema::new_with_graphql_peer(server.socket_address().port());
        let periods = &[
            (Some(40), None),
            (Some(20), Some(30)),
            (None, Some(-5)),
            (Some(10), Some(20)),
        ];
        let response = schema
            .execute(&delete_periods_mutation(&[whole], &[(sensor, periods)], 63))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(response.data.to_string(), "{deleteCustomerData: ACCEPTED}");
        peer.assert_async().await;
    }

    /// The node asked and a peer reached through a real GraphQL endpoint each
    /// delete by the periods.
    #[cfg(feature = "cluster")]
    #[tokio::test]
    async fn every_node_of_a_cluster_deletes_by_the_periods() {
        let sensor = "piglet.moved.example.test";
        let peer = TestSchema::new_with_ingest_sensors(&[sensor]);
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let acceptor = TcpAcceptor::from_std(listener).unwrap();
        let app = Route::new().at("/graphql", GraphQL::new(peer.schema.clone()));
        let server = tokio::spawn(PoemServer::new_with_acceptor(acceptor).run(app));
        let asked = TestSchema::new_with_graphql_peer(port);
        asked
            .ingest_sensors
            .write()
            .await
            .insert(sensor.to_string());
        for node in [&asked, &peer] {
            put_sensor_records(&node.db, sensor, &[-10, 10, 20, 30]);
        }

        let periods = &[(None, Some(0)), (Some(20), Some(30))];
        let response = asked
            .execute(&delete_periods_mutation(&[], &[(sensor, periods)], 64))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(response.data.to_string(), "{deleteCustomerData: ACCEPTED}");
        for node in [&asked, &peer] {
            let completed = wait_for_terminal_job(&node.db, 64).await;
            assert_eq!(completed.status, CustomerDataDeletionStatus::Succeeded);
            assert_sensor_records(&node.db, &[(sensor, &[10, 30])]);
            assert_eq!(
                node.db.sensor_deletion_periods(64).unwrap().requested(),
                sensor_periods(&[(sensor, periods)])
            );
        }

        server.abort();
        let _ = server.await;
    }
}
