use std::{collections::HashSet, net::IpAddr, net::SocketAddr};

use async_graphql::{
    Context, Error, ErrorExtensions, OutputType, Result,
    connection::{Connection, Edge, EmptyFields},
};
use graphql_client::Response as GraphQlResponse;
use num_traits::AsPrimitive;
use serde::Deserialize;
use serde::Serialize;
use tracing::warn;

use crate::{
    comm::{
        IngestSensors,
        peer::{PeerIdents, Peers},
    },
    graphql::{
        MAXIMUM_PAGE_SIZE,
        peer_client::{PeerGraphqlClient, peer_graphql_url},
    },
};

pub trait ClusterSortKey {
    fn secondary(&self) -> Option<&str>;
}

#[allow(unused)]
#[derive(PartialEq)]
enum TakeDirection {
    First,
    Last,
}

#[allow(unused)]
fn sort_and_truncate_edges<N>(
    mut edges: Vec<Edge<String, N, EmptyFields>>,
    before: Option<&str>,
    first: Option<i32>,
    last: Option<i32>,
) -> Vec<Edge<String, N, EmptyFields>>
where
    N: OutputType + ClusterSortKey,
{
    let (take_direction, get_len) = if before.is_some() || last.is_some() {
        (
            TakeDirection::Last,
            last.map_or(MAXIMUM_PAGE_SIZE, |l| MAXIMUM_PAGE_SIZE.min(l.as_())),
        )
    } else {
        (
            TakeDirection::First,
            first.map_or(MAXIMUM_PAGE_SIZE, |f| MAXIMUM_PAGE_SIZE.min(f.as_())),
        )
    };

    // Sort by `cursor`, and then `sensor`. Since each node in giganto may have
    // conflicting `cursor` values, we need a secondary sort key.
    edges.sort_unstable_by(|a, b| {
        a.cursor.cmp(&b.cursor).then_with(|| {
            a.node
                .secondary()
                .unwrap_or_default()
                .cmp(b.node.secondary().unwrap_or_default())
        })
    });

    if take_direction == TakeDirection::First {
        edges.truncate(get_len);
    } else {
        let drain_start = edges.len().saturating_sub(get_len);
        edges = edges.drain(drain_start..).collect();
    }

    edges
}

#[allow(unused)]
fn combine_results<N>(
    current_giganto_result: Connection<String, N>,
    peer_results: Vec<Connection<String, N>>,
    before: Option<&str>,
    first: Option<i32>,
    last: Option<i32>,
) -> Connection<String, N>
where
    N: OutputType + ClusterSortKey,
{
    let (has_prev_page_combined, has_next_page_combined) = peer_results.iter().fold(
        (
            current_giganto_result.has_previous_page,
            current_giganto_result.has_next_page,
        ),
        |(has_prev_page, has_next_page), result| {
            (
                has_prev_page || result.has_previous_page,
                has_next_page || result.has_next_page,
            )
        },
    );

    let edges_combined = peer_results
        .into_iter()
        .flat_map(|fpr| fpr.edges)
        .chain(current_giganto_result.edges)
        .collect();
    let edges_combined = sort_and_truncate_edges(edges_combined, before, first, last);

    let mut connection_to_return = Connection::new(has_prev_page_combined, has_next_page_combined);
    connection_to_return.edges = edges_combined;

    connection_to_return
}

pub(crate) async fn is_current_giganto_in_charge(ctx: &Context<'_>, sensor_filter: &str) -> bool {
    let ingest_sensors = ctx.data_opt::<IngestSensors>();
    match ingest_sensors {
        Some(ingest_sensors) => ingest_sensors.read().await.contains(sensor_filter),
        None => false,
    }
}

pub(crate) async fn peer_in_charge_graphql_addr(
    ctx: &Context<'_>,
    sensor_filter: &str,
) -> Option<SocketAddr> {
    let peers = ctx.data_opt::<Peers>();
    match peers {
        Some(peers) => {
            peers
                .read()
                .await
                .iter()
                .find_map(|(peer_addr, peer_info)| {
                    peer_info
                        .ingest_sensors
                        .contains(sensor_filter)
                        .then(|| {
                            SocketAddr::new(
                                peer_addr.parse::<IpAddr>().expect("Peer's IP address must be valid, because it is validated when peer giganto started."),
                                peer_info.graphql_port.expect("Peer's graphql port must be valid, because it is validated when peer giganto started."),
                            )
                        })
                })
        }
        None => None,
    }
}

pub(crate) async fn find_who_are_in_charge(
    ctx: &Context<'_>,
    sensors: &HashSet<&str>,
) -> (Vec<String>, Vec<SocketAddr>) {
    let ingest_sensors = ctx.data_opt::<IngestSensors>();

    let sensors_to_handle_by_current_giganto: Vec<String> = match ingest_sensors {
        Some(ingest_sensors) => {
            let ingest_sensors = ingest_sensors.read().await;
            let ingest_sensors_set = ingest_sensors
                .iter()
                .map(std::string::String::as_str)
                .collect::<HashSet<_>>();

            sensors
                .intersection(&ingest_sensors_set)
                .map(ToString::to_string)
                .collect()
        }
        None => Vec::new(),
    };

    let peers = ctx.data_opt::<Peers>();
    let peers_in_charge_graphql_addrs: Vec<SocketAddr> = match peers {
        Some(peers) => peers
            .read()
            .await
            .iter()
            .filter(|&(_peer_addr, peer_info)| {
                peer_info
                    .ingest_sensors
                    .iter()
                    .any(|ingest_sensor| sensors.contains(&ingest_sensor.as_str()))
            })
            .map(|(peer_addr, peer_info)| {
                SocketAddr::new(
                    peer_addr
                        .parse::<IpAddr>()
                        .expect("Peer's IP address must be valid, because it is validated when peer giganto started."),
                    peer_info
                        .graphql_port
                        .expect("Peer's graphql port must be valid, because it is validated when peer giganto started."),
                )
            })
            .collect(),
        None => Vec::new(),
    };

    (
        sensors_to_handle_by_current_giganto,
        peers_in_charge_graphql_addrs,
    )
}

/// Sends a GraphQL request to the peer whose GraphQL server is at
/// `peer_graphql_addr`, and converts its response.
///
/// The request goes to the one certificate name recorded for the peer's IP,
/// on the port of `peer_graphql_addr`. If no name, more than one name, or a
/// name that is not a DNS name is recorded for the IP, nothing is sent, and
/// the refusal is logged at WARN and returned.
///
/// The error for a peer that answers with GraphQL errors has their messages, and
/// the first `code` extension among them, which callers tell refusals apart by.
pub async fn request_peer<QueryBodyType, ResponseDataType, ResultDataType, F>(
    ctx: &Context<'_>,
    peer_graphql_addr: SocketAddr,
    req_body: graphql_client::QueryBody<QueryBodyType>,
    response_to_result_converter: F,
) -> Result<ResultDataType>
where
    QueryBodyType: Serialize,
    ResponseDataType: for<'a> Deserialize<'a>,
    F: 'static + FnOnce(Option<ResponseDataType>) -> ResultDataType,
{
    let peer_client = ctx.data::<PeerGraphqlClient>()?;
    let url = {
        let idents = ctx.data::<PeerIdents>()?.read().await;
        peer_graphql_url(peer_client.scheme(), &idents, peer_graphql_addr)
    };
    let url = url.map_err(|refusal| {
        let message = refusal.to_string();
        warn!("{message}");
        Error::new(message)
    })?;
    let req = peer_client
        .client()
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .json(&req_body);

    let resp = req
        .send()
        .await
        .map_err(|e| Error::new(format!("Peer giganto did not respond {e}")))?;

    let graphql_res = resp
        .error_for_status()
        .map_err(|e| {
            Error::new(format!(
                "Peer giganto's response status is not success. {e}"
            ))
        })?
        .json::<GraphQlResponse<ResponseDataType>>()
        .await
        .map_err(|_| Error::new("Peer giganto's response failed to deserialize."))?;

    if let Some(errors) = graphql_res.errors.filter(|errors| !errors.is_empty()) {
        let code = errors.iter().find_map(|error| {
            let code = error.extensions.as_ref()?.get("code")?;
            code.as_str().map(ToString::to_string)
        });
        let messages = errors
            .into_iter()
            .map(|error| error.message)
            .collect::<Vec<_>>()
            .join("; ");
        let error = Error::new(format!("Peer giganto returned GraphQL errors: {messages}"));
        return Err(match code {
            Some(code) => error.extend_with(|_, extensions| extensions.set("code", code.as_str())),
            None => error,
        });
    }

    Ok(response_to_result_converter(graphql_res.data))
}

// This macro helps to reduce boilerplate for handling
// `search_[something]_events` APIs in giganto cluster. If the current giganto
// is in charge of the given `filter.sensor`, it will execute the handler
// locally. Otherwise, it will forward the request to a peer giganto in charge
// of the given `filter.sensor`. Peer giganto's response will be converted to
// the return type of the current giganto.
//
// Below is detailed explanation of arguments:
// * `$ctx` - The context of the GraphQL query.
// * `$filter` - The filter of the query.
// * `$sensor` - The sensor of the query.
// * `$handler` - The handler to be carried out by the current giganto if it is
//   in charge.
// * `$graphql_query_type` - Name of the struct that derives `GraphQLQuery`.
// * `$variables_type` - Query variable type generated by `graphql_client`. For
//   example, `search_conn_raw_events::Variables`.
// * `$response_data_type` - Response data type generated by `graphql_client`.
//   For example, `search_conn_raw_events::ResponseData`.
// * `$field_name` - Name of the field in the response data that contains the
//   result. For example, `search_conn_raw_events`.
// * `$result_type` - The type to which the response data will be converted.
// * `with_extra_handler_args ($($handler_arg:expr ),* )` - Extra arguments to
//  be passed to the handler. For example, `with_extra_handler_args (after,
//  before, first, last)`.
// * `with_extra_query_args ($($query_arg:tt := $query_arg_from:expr),* )` -
//  Extra arguments to be passed to the GraphQL query variables. For example,
//  `with_extra_query_args (after := after, before := before, first := first,
//  last := last)`.
//
// For your information, `$variables_type`, `$response_data_type`, `$field_name`
// are generated by `graphql_client` macro. You can `cargo expand` to see the
// generated code.
macro_rules! events_in_cluster {
    ($ctx:expr,
     $filter:expr,
     $sensor:expr,
     $handler:ident,
     $graphql_query_type:ident,
     $variables_type:ty,
     $response_data_type:path,
     $field_name:ident,
     $result_type:tt
     $(, with_extra_handler_args ($($handler_arg:expr ),* ))?
     $(, with_extra_query_args ($($query_arg:tt := $query_arg_from:expr),* ))? ) => {{
        type QueryVariables = $variables_type;
        if crate::graphql::client::cluster::is_current_giganto_in_charge($ctx, &$sensor).await {
            $handler($ctx, &$filter, $($($handler_arg)*)*)
        } else {
            let peer_addr = crate::graphql::client::cluster::peer_in_charge_graphql_addr($ctx, &$sensor).await;

            match peer_addr {
                Some(peer_addr) => {
                    #[allow(clippy::redundant_field_names)]
                    let request_body = $graphql_query_type::build_query(QueryVariables {
                        filter: $filter.into(),
                        $($($query_arg: $query_arg_from),*)*
                    });
                    let response_to_result_converter = |resp_data: Option<$response_data_type>| {
                        resp_data.map_or_else($result_type::new, |resp_data| {
                            resp_data.$field_name.into()
                        })
                    };
                    crate::graphql::client::cluster::request_peer(
                        $ctx,
                        peer_addr,
                        request_body,
                        response_to_result_converter,
                    )
                    .await
                }
                None => Ok($result_type::new()),
            }
        }
    }};

    // Same as the primary variant, but for an `async` handler: the local branch
    // awaits it directly. Used by resolvers whose local work has a real yield
    // point that must stay cancellation-aware (e.g. `pcap`, which awaits a
    // child process). Peer forwarding is unchanged.
    (async_handler
     $ctx:expr,
     $filter:expr,
     $sensor:expr,
     $handler:ident,
     $graphql_query_type:ident,
     $variables_type:ty,
     $response_data_type:path,
     $field_name:ident,
     $result_type:tt
     $(, with_extra_handler_args ($($handler_arg:expr ),* ))?
     $(, with_extra_query_args ($($query_arg:tt := $query_arg_from:expr),* ))? ) => {{
        type QueryVariables = $variables_type;
        if crate::graphql::client::cluster::is_current_giganto_in_charge($ctx, &$sensor).await {
            $handler($ctx, &$filter, $($($handler_arg)*)*).await
        } else {
            let peer_addr = crate::graphql::client::cluster::peer_in_charge_graphql_addr($ctx, &$sensor).await;

            match peer_addr {
                Some(peer_addr) => {
                    #[allow(clippy::redundant_field_names)]
                    let request_body = $graphql_query_type::build_query(QueryVariables {
                        filter: $filter.into(),
                        $($($query_arg: $query_arg_from),*)*
                    });
                    let response_to_result_converter = |resp_data: Option<$response_data_type>| {
                        resp_data.map_or_else($result_type::new, |resp_data| {
                            resp_data.$field_name.into()
                        })
                    };
                    crate::graphql::client::cluster::request_peer(
                        $ctx,
                        peer_addr,
                        request_body,
                        response_to_result_converter,
                    )
                    .await
                }
                None => Ok($result_type::new()),
            }
        }
    }};

    // This variant of the macro is for the case where API request comes with
    // multiple sensors. In this case, current giganto will figure out which
    // gigantos are in charge of requested `sensors`, including itself. If
    // current giganto is in charge of any of the requested `sensors`, it will
    // handle the request locally, and if peer gigantos are in charge of any of
    // the requested `sensors`, it will forward the request to them.
    //
    // This macro has the same arguments as the primary macro variant, except
    // these arguments:
    // * `$sensors` - The sensors of the query. It should be iterable.
    // * `$request_from_peer` - Whether the request comes from a peer giganto.
    (multiple_sensors
     $ctx:expr,
     $sensors:expr,
     $request_from_peer:expr,
     $handler:ident,
     $graphql_query_type:ident,
     $variables_type:ty,
     $response_data_type:path,
     $field_name:ident,
     $result_type:path
     $(, with_extra_handler_args ($($handler_arg:expr ),* ))?
     $(, with_extra_query_args ($($query_arg:tt := $query_arg_from:expr),* ))? ) => {{
        if $request_from_peer.unwrap_or_default() {
            return $handler($ctx, $sensors.as_ref(), $($($handler_arg,)*)*).await;
        }

        let sensors_set: HashSet<_> = $sensors.iter().map(|s| s.as_str()).collect();
        let (sensors_to_handle_by_current_giganto, peers_in_charge_graphql_addrs)
            = crate::graphql::client::cluster::find_who_are_in_charge(&$ctx, &sensors_set).await;

        match (
            !sensors_to_handle_by_current_giganto.is_empty(),
            !peers_in_charge_graphql_addrs.is_empty(),
        ) {
            (true, true) => {
                let current_giganto_result_fut = $handler($ctx, sensors_to_handle_by_current_giganto.as_ref(), $($($handler_arg,)*)*);

                let peer_results_fut = crate::graphql::client::cluster::request_selected_peers_for_events_fut!(
                    $ctx,
                    $sensors,
                    peers_in_charge_graphql_addrs,
                    $response_data_type,
                    $field_name,
                    $variables_type,
                    $graphql_query_type,
                    $($($query_arg := $query_arg_from),*)*
                );

                let (current_giganto_result, peer_results) = tokio::join!(current_giganto_result_fut, peer_results_fut);

                let current_giganto_result = current_giganto_result
                    .map_err(|_| async_graphql::Error::new("Current giganto failed to get result"))?;

                let peer_results = peer_results
                    .into_iter()
                    .map(|peer_result| match peer_result {
                        Ok(result) => Ok(result),
                        Err(e) => Err(async_graphql::Error::new(format!("Peer giganto failed to respond {e:?}"))),
                    })
                    .collect::<Result<Vec<$result_type>>>()?;

                let combined = peer_results
                    .into_iter()
                    .flatten()
                    .chain(current_giganto_result)
                    .collect();

                Ok(combined)
            }
            (false, true) => {
                let peer_results = crate::graphql::client::cluster::request_selected_peers_for_events_fut!(
                    $ctx,
                    $sensors,
                    peers_in_charge_graphql_addrs,
                    $response_data_type,
                    $field_name,
                    $variables_type,
                    $graphql_query_type,
                    $($($query_arg := $query_arg_from),*)*
                ).await;

                let peer_results = peer_results
                    .into_iter()
                    .map(|result| result.map_err(|e| async_graphql::Error::new(format!("Peer giganto failed to respond {e:?}"))))
                    .collect::<Result<Vec<$result_type>, _>>()?;

                Ok(peer_results.into_iter().flatten().collect())
            }
            (true, false) => {
                $handler($ctx, sensors_to_handle_by_current_giganto.as_ref(), $($($handler_arg,)*)*).await
            }
            (false, false) => Ok(Vec::new()),
        }
    }};
}
pub(crate) use events_in_cluster;

// This macro helps to reduce boilerplate for handling
// `[something]_events_connection` APIs in giganto cluster. If the current
// giganto is in charge of the given `filter.sensor`, it will execute the
// handler locally. Otherwise, it will forward the request to a peer giganto in
// charge of the given `filter.sensor`. Peer giganto's response will be
// converted to the return type of the current giganto.
//
// Below is detailed explanation of arguments:
// * `$ctx` - The context of the GraphQL query.
// * `$filter` - The filter of the query.
// * `$sensor` - The sensor of the query.
// * `$after` - The cursor of the last edge of the previous page.
// * `$before` - The cursor of the first edge of the next page.
// * `$first` - The number of edges to be returned from the first edge of the
//   next page.
// * `$last` - The number of edges to be returned from the last edge of the
//   previous page.
// * `$handler` - The handler to be carried out by the current giganto if it is
//   in charge.
// * `$graphql_query_type` - Name of the struct that derives `GraphQLQuery`.
// * `$variables_type` - Query variable type generated by `graphql_client`. For
//   example, `conn_raw_events::Variables`.
// * `$response_data_type` - Response data type generated by `graphql_client`.
//   For example, `conn_raw_events::ResponseData`.
// * `$field_name` - Name of the field in the response data that contains the
//   result. For example, `conn_raw_events`.
// * `with_extra_query_args ($($query_arg:tt := $query_arg_from:expr),* )` -
//  Extra arguments to be passed to the GraphQL query variables.
// * `with_scan_limit ($scan_limit:expr)` - The `scanLimit` argument of a query
//  that has one. It is passed to the handler as its last argument and to the
//  peer, and the connection carries `ScanFields`.
//
// For your information, `$variables_type`, `$response_data_type`, `$field_name`
// are generated by `graphql_client` macro. You can `cargo expand` to see the
// generated code.
macro_rules! paged_events_in_cluster {
    ($ctx:expr,
     $filter:expr,
     $sensor:expr,
     $after:expr,
     $before:expr,
     $first:expr,
     $last:expr,
     $handler:expr,
     $graphql_query_type:ident,
     $variables_type:ty,
     $response_data_type:path,
     $field_name:ident
     $(, with_extra_query_args ($($query_arg:tt := $query_arg_from:expr),* ))?
     $(, with_scan_limit ($scan_limit:expr))? ) => {{
        crate::graphql::validate_key_time_bounds(crate::storage::KeyExtractor::get_range_end_key(&$filter))?;
        crate::graphql::validate_pagination_args($after.as_ref(), $before.as_ref(), $first.as_ref(), $last.as_ref())?;
        $($scan_limit.map(crate::graphql::network::scan::parse_scan_limit).transpose()?;)?
        if crate::graphql::client::cluster::is_current_giganto_in_charge($ctx, &$sensor).await {
            $handler($ctx, $filter, $after, $before, $first, $last $(, $scan_limit)?).await
        } else {
            let peer_addr = crate::graphql::client::cluster::peer_in_charge_graphql_addr($ctx, &$sensor).await;

            match peer_addr {
                Some(peer_addr) => {
                    type QueryVariables = $variables_type;
                    let request_body = $graphql_query_type::build_query(QueryVariables {
                        filter: $filter.into(),
                        after: $after,
                        before: $before,
                        first: $first.map(std::convert::Into::into),
                        last: $last.map(std::convert::Into::into),
                        $($($query_arg: $query_arg_from),*)*
                        $(scan_limit: $scan_limit.map(std::convert::Into::into),)?
                    });

                    let response_to_result_converter = |resp_data: Option<$response_data_type>| {
                        if let Some(data) = resp_data {
                            let page_info = data.$field_name.page_info;

                            let mut connection = async_graphql::connection::Connection::with_additional_fields(
                                page_info.has_previous_page,
                                page_info.has_next_page,
                                crate::graphql::client::cluster::peer_connection_fields!(
                                    data.$field_name $(, $scan_limit)?
                                ),
                            );

                            connection.edges = data
                                .$field_name
                                .edges
                                .into_iter()
                                .map(|e| {
                                    async_graphql::connection::Edge::new(e.cursor, e.node.into())
                                })
                                .collect();

                            connection
                        } else {
                            async_graphql::connection::Connection::with_additional_fields(
                                false,
                                false,
                                Default::default(),
                            )
                        }
                    };

                    crate::graphql::client::cluster::request_peer(
                        $ctx,
                        peer_addr,
                        request_body,
                        response_to_result_converter,
                    )
                    .await
                }
                None => Ok(Connection::with_additional_fields(
                    false,
                    false,
                    Default::default(),
                )),
            }
        }
    }};

    // This macro variant is for the case where user does not specify `sensor`
    // in the filter. In this case, the current giganto will request all peers
    // for the result and combine them.
    //
    // This macro has the same arguments as the primary macro variant, except
    // these arguments:
    // * `$request_from_peer` - Whether the request comes from a peer giganto.
    (request_all_peers_if_sensor_is_none
     $ctx:expr,
     $filter:expr,
     $after:expr,
     $before:expr,
     $first:expr,
     $last:expr,
     $request_from_peer:expr,
     $handler:expr,
     $graphql_query_type:ident,
     $variables_type:ty,
     $response_data_type:path,
     $field_name:ident) => {{
        crate::graphql::validate_pagination_args($after.as_ref(), $before.as_ref(), $first.as_ref(), $last.as_ref())?;
        if $request_from_peer.unwrap_or_default() {
            return $handler($ctx, $filter, $after, $before, $first, $last).await;
        }

        match &$filter.sensor {
            Some(sensor) => {
                paged_events_in_cluster!(
                    $ctx,
                    $filter,
                    sensor,
                    $after,
                    $before,
                    $first,
                    $last,
                    $handler,
                    $graphql_query_type,
                    $variables_type,
                    $response_data_type,
                    $field_name,
                    with_extra_query_args (request_from_peer := Some(true))

                )
            }
            None => {
                let current_giganto_result_fut = $handler(
                    $ctx,
                    $filter.clone(),
                    $after.clone(),
                    $before.clone(),
                    $first,
                    $last,
                );

                let peer_results_fut = crate::graphql::client::cluster::request_all_peers_for_paged_events_fut!(
                    $ctx,
                    $filter,
                    $after,
                    $before,
                    $first,
                    $last,
                    $request_from_peer,
                    $graphql_query_type,
                    $variables_type,
                    $response_data_type,
                    $field_name
                );

                let (current_giganto_result, peer_results) =
                    tokio::join!(current_giganto_result_fut, peer_results_fut);

                let current_giganto_result = current_giganto_result
                    .map_err(|_| Error::new("Current giganto failed to get result"))?;

                let peer_results: Vec<_> = peer_results
                    .into_iter()
                    .map(|result| result.map_err(|e| Error::new(format!("Peer giganto failed to respond {e:?}"))))
                    .collect::<Result<Vec<_>, _>>()?;

                Ok(crate::graphql::client::cluster::combine_results(
                    current_giganto_result,
                    peer_results,
                    &$before,
                    $first,
                    $last,
                ))
            }
        }
    }};

    (request_all_peers
        $ctx:expr,
        $filter:expr,
        $after:expr,
        $before:expr,
        $first:expr,
        $last:expr,
        $request_from_peer:expr,
        $handler:expr,
        $graphql_query_type:ident,
        $variables_type:ty,
        $response_data_type:path,
        $field_name:ident) => {{
            crate::graphql::validate_pagination_args($after.as_ref(), $before.as_ref(), $first.as_ref(), $last.as_ref())?;
            if $request_from_peer.unwrap_or_default() {
               return $handler($ctx, $filter, $after, $before, $first, $last).await;
            }

            let current_giganto_result_fut = $handler(
                $ctx,
                $filter.clone(),
                $after.clone(),
                $before.clone(),
                $first,
                $last,
            );

            let peer_results_fut = crate::graphql::client::cluster::request_all_peers_for_paged_events_fut!(
                $ctx,
                $filter,
                $after,
                $before,
                $first,
                $last,
                $request_from_peer,
                $graphql_query_type,
                $variables_type,
                $response_data_type,
                $field_name
            );

            let (current_giganto_result, peer_results) =
                tokio::join!(current_giganto_result_fut, peer_results_fut);

            let current_giganto_result = current_giganto_result
                .map_err(|_| async_graphql::Error::new("Current giganto failed to get result"))?;

            let peer_results: Vec<_> = peer_results
                .into_iter()
                .map(|result| result.map_err(|e| async_graphql::Error::new(format!("Peer giganto failed to respond {e:?}"))))
                .collect::<Result<Vec<_>, _>>()?;

            Ok(crate::graphql::client::cluster::combine_results(
                current_giganto_result,
                peer_results,
                &$before,
                $first,
                $last,
            ))
       }};
}
pub(crate) use paged_events_in_cluster;

// Takes the additional fields of a connection out of a peer's response: those of
// a query with a scan limit, or none.
macro_rules! peer_connection_fields {
    ($connection:expr) => {
        async_graphql::connection::EmptyFields
    };
    ($connection:expr, $scan_limit:expr) => {
        crate::graphql::network::scan::ScanFields {
            scan_cursor: $connection.scan_cursor,
            scanned_to: $connection.scanned_to,
        }
    };
}
pub(crate) use peer_connection_fields;

// This macro is a specialized macro. It calls `events_in_cluster` macro with
// `Vec` as the `$result_type` type, without extra args. It is one of the most
// common cases, so this macro is provided for convenience.
macro_rules! events_vec_in_cluster {
    ($ctx:expr,
     $filter:expr,
     $sensor:expr,
     $handler:ident,
     $graphql_query_type:ident,
     $variables_type:ty,
     $response_data_type:path,
     $field_name:ident) => {{
        crate::graphql::client::cluster::events_in_cluster!(
            async_handler
            $ctx,
            $filter,
            $sensor,
            $handler,
            $graphql_query_type,
            $variables_type,
            $response_data_type,
            $field_name,
            Vec
        )
    }};
}
pub(crate) use events_vec_in_cluster;

#[allow(unused_macros)]
macro_rules! request_all_peers_for_paged_events_fut {
    ($ctx:expr,
     $filter:expr,
     $after:expr,
     $before:expr,
     $first:expr,
     $last:expr,
     $request_from_peer:expr,
     $graphql_query_type:ident,
     $variables_type:ty,
     $response_data_type:path,
     $field_name:ident) => {{
        let peer_graphql_endpoints = match $ctx.data_opt::<crate::peer::Peers>() {
            Some(peers) => {
                peers
                    .read()
                    .await
                    .iter()
                    .map(|(peer_addr, peer_info)| {
                        std::net::SocketAddr::new(
                            peer_addr.parse::<IpAddr>().expect("Peer's IP address must be valid, because it is validated when peer giganto started."),
                            peer_info.graphql_port.expect("Peer's graphql port must be valid, because it is validated when peer giganto started."),
                        )
                    }).collect()
            }
            None => Vec::new(),
        };

        let response_to_result_converter = |resp_data: Option<$response_data_type>| {
            if let Some(data) = resp_data {
                let page_info = data.$field_name.page_info;

                let mut connection = async_graphql::connection::Connection::new(
                    page_info.has_previous_page,
                    page_info.has_next_page,
                );

                connection.edges = data
                    .$field_name
                    .edges
                    .into_iter()
                    .map(|e| async_graphql::connection::Edge::new(e.cursor, e.node.into()))
                    .collect();

                connection
            } else {
                Connection::new(false, false)
            }
        };

        let peer_requests = peer_graphql_endpoints
        .into_iter()
        .map(|peer_endpoint| {
                type QueryVariables = $variables_type;
                let request_body = $graphql_query_type::build_query(QueryVariables {
                    filter: $filter.clone().into(),
                    after: $after.clone(),
                    before: $before.clone(),
                    first: $first.map(std::convert::Into::into),
                    last: $last.map(std::convert::Into::into),
                    request_from_peer: $request_from_peer.into(),
                });
                crate::graphql::client::cluster::request_peer(
                    $ctx,
                    peer_endpoint,
                    request_body,
                    response_to_result_converter,
                )
            });

        futures_util::future::join_all(peer_requests)
    }};
}
#[allow(unused_imports)]
pub(crate) use request_all_peers_for_paged_events_fut;

macro_rules! request_selected_peers_for_events_fut {
    ($ctx:expr,
     $sensors:expr,
     $peers_in_charge_graphql_addrs:expr,
     $response_data_type:path,
     $field_name:ident,
     $variables_type:ty,
     $graphql_query_type:ident,
     $($query_arg:tt := $query_arg_from:expr),*) => {{
        let response_to_result_converter = |resp_data: Option<$response_data_type>| {
            resp_data.map_or_else(Vec::new, |resp_data| {
                resp_data.$field_name.into_iter().map(Into::into).collect()
            })
        };

        let peer_requests = $peers_in_charge_graphql_addrs
            .into_iter()
            .map(|peer_endpoint| {
                type QueryVariables = $variables_type;
                let request_body = $graphql_query_type::build_query(QueryVariables {
                    sensors: $sensors.clone(),
                    request_from_peer: Some(true),
                    $($query_arg: $query_arg_from),*
                });
                crate::graphql::client::cluster::request_peer(
                    $ctx,
                    peer_endpoint,
                    request_body,
                    response_to_result_converter,
                )
            });
        futures_util::future::join_all(peer_requests)
    }};
}
pub(crate) use request_selected_peers_for_events_fut;

macro_rules! impl_from_giganto_time_range_struct_for_graphql_client {
    ($($autogen_mod:ident),*) => {
        $(
            impl From<crate::graphql::TimeRange> for $autogen_mod::TimeRange {
                fn from(range: crate::graphql::TimeRange) -> Self {
                    Self {
                        start: range.start,
                        end: range.end,
                    }
                }
            }
        )*
    };
}
pub(crate) use impl_from_giganto_time_range_struct_for_graphql_client;

macro_rules! impl_from_giganto_range_structs_for_graphql_client {
    ($($autogen_mod:ident),*) => {
        $(
            crate::graphql::client::cluster::impl_from_giganto_time_range_struct_for_graphql_client!($autogen_mod);

            impl From<crate::graphql::IpRange> for $autogen_mod::IpRange {
                fn from(range: crate::graphql::IpRange) -> Self {
                    Self {
                        start: range.start,
                        end: range.end,
                    }
                }
            }
            impl From<crate::graphql::PortRange> for $autogen_mod::PortRange {
                fn from(range: crate::graphql::PortRange) -> Self {
                    Self {
                        start: range.start.map(Into::into),
                        end: range.end.map(Into::into),
                    }
                }
            }
        )*
    };
}
pub(crate) use impl_from_giganto_range_structs_for_graphql_client;

macro_rules! impl_from_giganto_network_filter_for_graphql_client {
    ($($autogen_mod:ident),*) => {
        $(
            impl From<crate::graphql::ByteRange> for $autogen_mod::ByteRange {
                fn from(range: crate::graphql::ByteRange) -> Self {
                    Self {
                        min: range.min,
                        max: range.max,
                    }
                }
            }
            impl From<crate::graphql::CaptureChannel> for $autogen_mod::CaptureChannel {
                fn from(channel: crate::graphql::CaptureChannel) -> Self {
                    Self {
                        input_port: channel.input_port,
                        channel_vlan: channel.channel_vlan.map(Into::into),
                    }
                }
            }
            impl From<crate::graphql::network::conditions::Detection> for $autogen_mod::Detection {
                fn from(detection: crate::graphql::network::conditions::Detection) -> Self {
                    Self {
                        community_id: detection.community_id,
                        input_port: detection.input_port,
                        channel_vlan: detection.channel_vlan.map(Into::into),
                        times: detection.times,
                    }
                }
            }
            impl From<crate::graphql::network::conditions::InternalNetwork>
                for $autogen_mod::InternalNetwork
            {
                fn from(network: crate::graphql::network::conditions::InternalNetwork) -> Self {
                    Self {
                        start: network.start,
                        end: network.end,
                    }
                }
            }
            impl From<NetworkFilter> for $autogen_mod::NetworkFilter {
                fn from(filter: NetworkFilter) -> Self {
                    Self {
                        time: filter.time.map(Into::into),
                        sensor: filter.sensor,
                        orig_addr: filter.orig_addr.map(Into::into),
                        resp_addr: filter.resp_addr.map(Into::into),
                        orig_port: filter.orig_port.map(Into::into),
                        resp_port: filter.resp_port.map(Into::into),
                        hosts: filter.hosts.map(|ranges| ranges.into_iter().map(Into::into).collect()),
                        ports: filter.ports.map(|ranges| ranges.into_iter().map(Into::into).collect()),
                        protos: filter
                            .protos
                            .map(|protos| protos.into_iter().map(Into::into).collect()),
                        vlans: filter
                            .vlans
                            .map(|vlans| vlans.into_iter().map(Into::into).collect()),
                        channels: filter
                            .channels
                            .map(|channels| channels.into_iter().map(Into::into).collect()),
                        orig_l2_bytes: filter.orig_l2_bytes.map(Into::into),
                        resp_l2_bytes: filter.resp_l2_bytes.map(Into::into),
                        total_l2_bytes: filter.total_l2_bytes.map(Into::into),
                        community_id: filter.community_id,
                        community_id_seed: filter.community_id_seed.map(Into::into),
                        detections: filter.detections.map(|detections| {
                            detections
                                .into_entries()
                                .into_iter()
                                .map(Into::into)
                                .collect()
                        }),
                        detections_mode: filter.detections_mode,
                        direction: filter.direction,
                        internal_networks: filter.internal_networks.map(|networks| {
                            networks
                                .to_entries()
                                .into_iter()
                                .map(Into::into)
                                .collect()
                        }),
                    }
                }
            }
        )*
    };
}
pub(crate) use impl_from_giganto_network_filter_for_graphql_client;

macro_rules! impl_from_giganto_sysmon_event_filter_for_graphql_client {
    ($($autogen_mod:ident),*) => {
        $(
            impl From<SysmonEventFilter> for $autogen_mod::SysmonEventFilter {
                fn from(filter: SysmonEventFilter) -> Self {
                    Self {
                        time: filter.time.map(Into::into),
                        sensor: filter.sensor,
                        agent_id: filter.agent_id,
                    }
                }
            }
        )*
    };
}
pub(crate) use impl_from_giganto_sysmon_event_filter_for_graphql_client;

macro_rules! impl_from_giganto_search_filter_for_graphql_client {
    ($($autogen_mod:ident),*) => {
        $(
            impl From<SearchFilter> for $autogen_mod::SearchFilter {
                fn from(filter: SearchFilter) -> Self {
                    Self {
                        time: filter.time.map(Into::into),
                        sensor: filter.sensor,
                        orig_addr: filter.orig_addr.map(Into::into),
                        resp_addr: filter.resp_addr.map(Into::into),
                        orig_port: filter.orig_port.map(Into::into),
                        resp_port: filter.resp_port.map(Into::into),
                        times: filter.times,
                        keyword: filter.keyword,
                        agent_id: filter.agent_id,
                    }
                }
            }
        )*
    };
}
pub(crate) use impl_from_giganto_search_filter_for_graphql_client;

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    use async_graphql::{
        Context, EmptyMutation, EmptySubscription, Object, Request, Schema, SimpleObject,
        connection::{Connection, Edge, EmptyFields},
    };
    use mockito::Server;
    use rustls::pki_types::CertificateDer;
    use serde_json::Value;
    use tokio::sync::RwLock;

    use super::{
        ClusterSortKey, combine_results, find_who_are_in_charge, is_current_giganto_in_charge,
        peer_in_charge_graphql_addr, request_peer, sort_and_truncate_edges,
    };
    use crate::comm::{
        IngestSensors,
        peer::{PeerIdentity, PeerIdents, PeerInfo, Peers},
    };
    use crate::datetime::DateTime;
    use crate::graphql::{peer_client::PeerGraphqlClient, validate_pagination_args};
    use crate::server::Certs;
    use crate::test_bootroot::{
        TestNode as ClusterNode, bootroot_cluster_certs, bootroot_cluster_server_name,
    };
    use crate::tls_reload::{TlsMaterial, TlsWatch, test_tls_watch};

    #[derive(SimpleObject, Debug)]
    struct TestNode {
        time: DateTime,
        secondary: Option<String>,
    }

    impl ClusterSortKey for TestNode {
        fn secondary(&self) -> Option<&str> {
            self.secondary.as_deref()
        }
    }

    fn edges_fixture() -> Vec<Edge<String, TestNode, EmptyFields>> {
        vec![
            Edge::new(
                "warn_001".to_string(),
                TestNode {
                    time: DateTime::now(),
                    secondary: None,
                },
            ),
            Edge::new(
                "danger_001".to_string(),
                TestNode {
                    time: DateTime::now(),
                    secondary: None,
                },
            ),
            Edge::new(
                "danger_002".to_string(),
                TestNode {
                    time: DateTime::now(),
                    secondary: None,
                },
            ),
            Edge::new(
                "info_001".to_string(),
                TestNode {
                    time: DateTime::now(),
                    secondary: None,
                },
            ),
            Edge::new(
                "info_002".to_string(),
                TestNode {
                    time: DateTime::now(),
                    secondary: None,
                },
            ),
            Edge::new(
                "info_003".to_string(),
                TestNode {
                    time: DateTime::now(),
                    secondary: None,
                },
            ),
        ]
    }

    #[test]
    fn test_sort_and_truncate_edges() {
        let empty_vec = Vec::<Edge<String, TestNode, EmptyFields>>::new();
        let result = sort_and_truncate_edges(empty_vec, None, None, None);
        assert!(result.is_empty());

        let result = sort_and_truncate_edges(edges_fixture(), None, None, None);
        assert_eq!(result.len(), 6);
        assert!(result.windows(2).all(|w| w[0].cursor < w[1].cursor));
        assert_eq!(result[0].cursor, "danger_001".to_string());
        assert_eq!(result[result.len() - 1].cursor, "warn_001".to_string());

        let result = sort_and_truncate_edges(edges_fixture(), None, Some(5), None);
        assert_eq!(result.len(), 5);
        assert!(result.windows(2).all(|w| w[0].cursor < w[1].cursor));
        assert_eq!(result[0].cursor, "danger_001".to_string());
        assert_eq!(result[result.len() - 1].cursor, "info_003".to_string());

        let result = sort_and_truncate_edges(edges_fixture(), None, Some(10), None);
        assert_eq!(result.len(), 6);
        assert!(result.windows(2).all(|w| w[0].cursor < w[1].cursor));
        assert_eq!(result[0].cursor, "danger_001".to_string());
        assert_eq!(result[result.len() - 1].cursor, "warn_001".to_string());

        let result = sort_and_truncate_edges(edges_fixture(), None, None, Some(5));
        assert_eq!(result.len(), 5);
        assert!(result.windows(2).all(|w| w[0].cursor < w[1].cursor));
        assert_eq!(result[0].cursor, "danger_002".to_string());
        assert_eq!(result[result.len() - 1].cursor, "warn_001".to_string());

        let result = sort_and_truncate_edges(edges_fixture(), None, None, Some(10));
        assert_eq!(result.len(), 6);
        assert!(result.windows(2).all(|w| w[0].cursor < w[1].cursor));
        assert_eq!(result[0].cursor, "danger_001".to_string());
        assert_eq!(result[result.len() - 1].cursor, "warn_001".to_string());

        let result = sort_and_truncate_edges(edges_fixture(), Some("zebra_001"), None, None);
        assert_eq!(result.len(), 6);
        assert!(result.windows(2).all(|w| w[0].cursor < w[1].cursor));
        assert_eq!(result[0].cursor, "danger_001".to_string());
        assert_eq!(result[result.len() - 1].cursor, "warn_001".to_string());

        let result = sort_and_truncate_edges(edges_fixture(), Some("zebra_001"), None, Some(5));
        assert_eq!(result.len(), 5);
        assert!(result.windows(2).all(|w| w[0].cursor < w[1].cursor));
        assert_eq!(result[0].cursor, "danger_002".to_string());
        assert_eq!(result[result.len() - 1].cursor, "warn_001".to_string());

        let result = sort_and_truncate_edges(edges_fixture(), Some("zebra_001"), None, Some(10));
        assert_eq!(result.len(), 6);
        assert!(result.windows(2).all(|w| w[0].cursor < w[1].cursor));
        assert_eq!(result[0].cursor, "danger_001".to_string());
        assert_eq!(result[result.len() - 1].cursor, "warn_001".to_string());
    }

    #[test]
    fn test_combine_results_flag_cross_combination_true_false_and_false_true() {
        let mut current = Connection::<String, TestNode>::new(true, false);
        current.edges = Vec::new();

        let mut peer = Connection::<String, TestNode>::new(false, true);
        peer.edges = Vec::new();

        let combined = combine_results(current, vec![peer], None, None, None);

        assert!(combined.has_previous_page);
        assert!(combined.has_next_page);
    }

    #[test]
    fn test_combine_results_flag_cross_combination_false_false_and_true_false() {
        let mut current = Connection::<String, TestNode>::new(false, false);
        current.edges = Vec::new();

        let mut peer = Connection::<String, TestNode>::new(true, false);
        peer.edges = Vec::new();

        let combined = combine_results(current, vec![peer], None, None, None);

        assert!(combined.has_previous_page);
        assert!(!combined.has_next_page);
    }

    #[test]
    fn test_combine_results_flag_accumulates_across_multiple_peers() {
        let mut current = Connection::<String, TestNode>::new(false, false);
        current.edges = Vec::new();

        let mut peer_1 = Connection::<String, TestNode>::new(true, false);
        peer_1.edges = Vec::new();

        let mut peer_2 = Connection::<String, TestNode>::new(false, true);
        peer_2.edges = Vec::new();

        let combined = combine_results(current, vec![peer_1, peer_2], None, None, None);

        assert!(combined.has_previous_page);
        assert!(combined.has_next_page);
    }

    #[test]
    fn test_combine_results_with_empty_peer_results_matches_current() {
        let mut current = Connection::<String, TestNode>::new(true, false);
        current.edges = vec![
            Edge::new(
                "a_001".to_string(),
                TestNode {
                    time: DateTime::now(),
                    secondary: None,
                },
            ),
            Edge::new(
                "b_001".to_string(),
                TestNode {
                    time: DateTime::now(),
                    secondary: None,
                },
            ),
        ];

        let current_has_previous_page = current.has_previous_page;
        let current_has_next_page = current.has_next_page;
        let current_cursors = current
            .edges
            .iter()
            .map(|edge| edge.cursor.clone())
            .collect::<Vec<_>>();

        let combined = combine_results(current, vec![], None, None, None);
        let combined_cursors = combined
            .edges
            .iter()
            .map(|edge| edge.cursor.clone())
            .collect::<Vec<_>>();

        assert_eq!(combined.has_previous_page, current_has_previous_page);
        assert_eq!(combined.has_next_page, current_has_next_page);
        assert_eq!(combined_cursors, current_cursors);
    }

    #[test]
    fn test_sort_and_truncate_edges_secondary_order() {
        let time = DateTime::from("2026-01-01T00:00:00Z".parse::<jiff::Timestamp>().unwrap());
        let make_edges = || {
            vec![
                Edge::new(
                    "same".to_string(),
                    TestNode {
                        time,
                        secondary: Some("b".to_string()),
                    },
                ),
                Edge::new(
                    "same".to_string(),
                    TestNode {
                        time,
                        secondary: Some("a".to_string()),
                    },
                ),
                Edge::new(
                    "same".to_string(),
                    TestNode {
                        time,
                        secondary: Some("c".to_string()),
                    },
                ),
                Edge::new(
                    "same".to_string(),
                    TestNode {
                        time,
                        secondary: None,
                    },
                ),
            ]
        };
        let result = sort_and_truncate_edges(make_edges(), None, None, None);
        assert_eq!(result.len(), 4);
        assert_eq!(result[0].node.secondary.as_deref(), None);
        assert_eq!(result[1].node.secondary.as_deref(), Some("a"));
        assert_eq!(result[2].node.secondary.as_deref(), Some("b"));
        assert_eq!(result[3].node.secondary.as_deref(), Some("c"));

        let result_first = sort_and_truncate_edges(make_edges(), None, Some(2), None);
        assert_eq!(result_first.len(), 2);
        assert_eq!(result_first[0].node.secondary.as_deref(), None);
        assert_eq!(result_first[1].node.secondary.as_deref(), Some("a"));

        let result_last = sort_and_truncate_edges(make_edges(), Some("any"), None, Some(2));
        assert_eq!(result_last.len(), 2);
        assert_eq!(result_last[0].node.secondary.as_deref(), Some("b"));
        assert_eq!(result_last[1].node.secondary.as_deref(), Some("c"));
    }

    #[test]
    fn test_combine_results_merges_flags_and_sorts_edges() {
        let time = DateTime::from("2026-01-01T00:00:00Z".parse::<jiff::Timestamp>().unwrap());
        let mut current = Connection::new(false, true);
        current.edges = vec![Edge::new(
            "b".to_string(),
            TestNode {
                time,
                secondary: None,
            },
        )];

        let mut peer = Connection::new(true, false);
        peer.edges = vec![Edge::new(
            "a".to_string(),
            TestNode {
                time,
                secondary: None,
            },
        )];

        let combined = combine_results(current, vec![peer], None, None, None);
        assert!(combined.has_previous_page);
        assert!(combined.has_next_page);
        assert_eq!(combined.edges.len(), 2);
        assert_eq!(combined.edges[0].cursor, "a");
        assert_eq!(combined.edges[1].cursor, "b");
    }

    #[derive(Default)]
    struct TestQuery;

    #[Object]
    impl TestQuery {
        async fn in_charge(&self, ctx: &Context<'_>, sensor: String) -> bool {
            is_current_giganto_in_charge(ctx, &sensor).await
        }

        async fn find_in_charge(&self, ctx: &Context<'_>, sensors: Vec<String>) -> Vec<String> {
            let sensors_set = sensors.iter().map(String::as_str).collect();
            let (local_sensors, peer_addrs) = find_who_are_in_charge(ctx, &sensors_set).await;

            let mut combined: Vec<String> = local_sensors
                .into_iter()
                .map(|sensor| format!("local:{sensor}"))
                .collect();
            combined.extend(peer_addrs.into_iter().map(|addr| format!("peer:{addr}")));
            combined.sort_unstable();
            combined
        }
    }

    #[tokio::test]
    async fn is_current_giganto_in_charge_reads_from_context() {
        let ingest_sensors: IngestSensors =
            Arc::new(RwLock::new(HashSet::from(["sensor-a".to_string()])));
        let schema = Schema::build(TestQuery, EmptyMutation, EmptySubscription)
            .data(ingest_sensors)
            .finish();

        let res = schema
            .execute(Request::new(r#"{ inCharge(sensor: "sensor-a") }"#))
            .await;
        assert_eq!(res.data.to_string(), "{inCharge: true}");
    }

    #[tokio::test]
    async fn is_current_giganto_in_charge_defaults_when_missing_data() {
        let schema = Schema::build(TestQuery, EmptyMutation, EmptySubscription).finish();
        let res = schema
            .execute(Request::new(r#"{ inCharge(sensor: "sensor-a") }"#))
            .await;
        assert_eq!(res.data.to_string(), "{inCharge: false}");
    }

    #[derive(Default)]
    struct PeerQuery;

    #[Object]
    impl PeerQuery {
        async fn peer_addr(&self, ctx: &Context<'_>, sensor: String) -> Option<String> {
            peer_in_charge_graphql_addr(ctx, &sensor)
                .await
                .map(|addr| addr.to_string())
        }
    }

    #[tokio::test]
    async fn peer_in_charge_graphql_addr_returns_peer_address() {
        let peers: Peers = Arc::new(RwLock::new(HashMap::from([(
            "127.0.0.1".to_string(),
            PeerInfo {
                ingest_sensors: HashSet::from(["sensor-a".to_string()]),
                graphql_port: Some(9000),
                publish_port: None,
            },
        )])));

        let schema = Schema::build(PeerQuery, EmptyMutation, EmptySubscription)
            .data(peers)
            .finish();
        let res = schema
            .execute(Request::new(r#"{ peerAddr(sensor: "sensor-a") }"#))
            .await;
        assert_eq!(res.data.to_string(), "{peerAddr: \"127.0.0.1:9000\"}");
    }

    #[tokio::test]
    async fn peer_in_charge_graphql_addr_returns_none_when_unknown() {
        let schema = Schema::build(PeerQuery, EmptyMutation, EmptySubscription).finish();
        let res = schema
            .execute(Request::new(r#"{ peerAddr(sensor: "sensor-a") }"#))
            .await;
        assert_eq!(res.data.to_string(), "{peerAddr: null}");
    }

    #[tokio::test]
    async fn test_find_who_are_in_charge() {
        let ingest_sensors_data: IngestSensors = Arc::new(RwLock::new(HashSet::from([
            "sensor-local-1".to_string(),
            "sensor-local-2".to_string(),
        ])));

        let mut peer_map = HashMap::new();
        peer_map.insert(
            "192.168.1.10".to_string(),
            PeerInfo {
                ingest_sensors: HashSet::from([
                    "sensor-peer-1".to_string(),
                    "sensor-peer-2".to_string(),
                ]),
                graphql_port: Some(8080),
                publish_port: None,
            },
        );
        let peers_data: Peers = Arc::new(RwLock::new(peer_map));

        let schema = Schema::build(TestQuery, EmptyMutation, EmptySubscription)
            .data(ingest_sensors_data)
            .data(peers_data)
            .finish();
        let res = schema
            .execute(Request::new(
                r#"{ findInCharge(sensors: ["sensor-local-1", "sensor-peer-1", "sensor99"]) }"#,
            ))
            .await;

        assert_eq!(
            res.data.to_string(),
            "{findInCharge: [\"local:sensor-local-1\", \"peer:192.168.1.10:8080\"]}"
        );
    }

    /// The certificate name the mocked peers' identities are recorded under.
    const MOCK_PEER_NAME: &str = "peer.giganto.example.test";
    /// The QUIC port recorded with a peer identity, unrelated to the GraphQL
    /// port a request goes to.
    const PEER_QUIC_PORT: u16 = 38_383;

    struct RequestPeerTestQuery {
        server_addr: SocketAddr,
    }

    impl RequestPeerTestQuery {
        fn new(server_addr: SocketAddr) -> Self {
            Self { server_addr }
        }
    }

    #[Object]
    impl RequestPeerTestQuery {
        async fn request_peer_success(&self, ctx: &Context<'_>) -> async_graphql::Result<bool> {
            let body = graphql_client::QueryBody {
                variables: (),
                query: "query { result }",
                operation_name: "TestQuery",
            };

            request_peer(ctx, self.server_addr, body, |data: Option<Value>| {
                data.is_some()
            })
            .await
        }
    }

    /// Returns peer sets in which `hostname` is recorded at `server_addr`'s IP
    /// and that IP is a connected peer.
    fn recorded_peer_sets(server_addr: SocketAddr, hostname: &str) -> (PeerIdents, Peers) {
        let peer_idents: PeerIdents = Arc::new(RwLock::new(HashSet::from([PeerIdentity {
            addr: SocketAddr::new(server_addr.ip(), PEER_QUIC_PORT),
            hostname: hostname.to_string(),
        }])));
        let peers: Peers = Arc::new(RwLock::new(HashMap::from([(
            server_addr.ip().to_string(),
            PeerInfo::default(),
        )])));
        (peer_idents, peers)
    }

    fn request_peer_schema(
        server_addr: SocketAddr,
        peer_idents: PeerIdents,
        peers: Peers,
        client: PeerGraphqlClient,
    ) -> Schema<RequestPeerTestQuery, EmptyMutation, EmptySubscription> {
        Schema::build(
            RequestPeerTestQuery::new(server_addr),
            EmptyMutation,
            EmptySubscription,
        )
        .data(peer_idents)
        .data(peers)
        .data(client)
        .finish()
    }

    /// Builds a schema that sends its request over plain HTTP to the mocked
    /// peer at `server_addr`, recorded under [`MOCK_PEER_NAME`].
    fn mock_peer_schema(
        server_addr: SocketAddr,
    ) -> Schema<RequestPeerTestQuery, EmptyMutation, EmptySubscription> {
        let (peer_idents, peers) = recorded_peer_sets(server_addr, MOCK_PEER_NAME);
        let client = PeerGraphqlClient::plain_http(Arc::clone(&peer_idents), Arc::clone(&peers));
        request_peer_schema(server_addr, peer_idents, peers, client)
    }

    #[tokio::test]
    async fn test_request_peer_success() {
        crate::test_bootroot::init_crypto();
        let mut server = Server::new_async().await;
        let server_addr = server.socket_address();
        let _m = server
            .mock("POST", "/graphql")
            .match_header(
                "host",
                format!("{MOCK_PEER_NAME}:{}", server_addr.port()).as_str(),
            )
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"data": {"result": "ok"}}"#)
            .create_async()
            .await;

        let schema = mock_peer_schema(server_addr);

        let res = schema.execute(Request::new("{ requestPeerSuccess }")).await;

        assert_eq!(res.data.to_string(), "{requestPeerSuccess: true}");
    }

    #[tokio::test]
    async fn test_request_peer_failure() {
        crate::test_bootroot::init_crypto();
        let mut server = Server::new_async().await;
        let _m = server
            .mock("POST", "/graphql")
            .with_status(500)
            .with_header("content-type", "application/json")
            .with_body(r#"{"errors": [{"message": "boom"}]}"#)
            .create_async()
            .await;

        let schema = mock_peer_schema(server.socket_address());

        let res = schema.execute(Request::new("{ requestPeerSuccess }")).await;
        assert_eq!(res.data.to_string(), "null");
        assert!(
            res.errors.iter().any(|err| {
                err.message
                    .contains("Peer giganto's response status is not success.")
            }),
            "expected a peer response error, got {res:?}"
        );
    }

    #[tokio::test]
    async fn test_request_peer_graphql_error() {
        crate::test_bootroot::init_crypto();
        let mut server = Server::new_async().await;
        let _m = server
            .mock("POST", "/graphql")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"data": null, "errors": [{"message": "peer resolver failed"}]}"#)
            .create_async()
            .await;

        let schema = mock_peer_schema(server.socket_address());

        let res = schema.execute(Request::new("{ requestPeerSuccess }")).await;
        assert_eq!(res.data.to_string(), "null");
        assert!(
            res.errors
                .iter()
                .any(|err| err.message
                    == "Peer giganto returned GraphQL errors: peer resolver failed"),
            "expected a peer GraphQL error, got {res:?}"
        );
    }

    /// The `code` extension of a peer's refusal reaches the caller, beside the
    /// messages of all its errors.
    #[tokio::test]
    async fn test_request_peer_keeps_the_error_code() {
        crate::test_bootroot::init_crypto();
        let mut server = Server::new_async().await;
        let _m = server
            .mock("POST", "/graphql")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                r#"{"data": null, "errors": [{"message": "first"}, {"message": "second", "extensions": {"code": "TOO_MANY_DETECTIONS", "limit": 1}}]}"#,
            )
            .create_async()
            .await;

        let schema = mock_peer_schema(server.socket_address());

        let res = schema.execute(Request::new("{ requestPeerSuccess }")).await;
        assert_eq!(res.data.to_string(), "null");
        let [error] = res.errors.as_slice() else {
            panic!("expected one error, got {res:?}");
        };
        assert_eq!(
            error.message,
            "Peer giganto returned GraphQL errors: first; second"
        );
        assert_eq!(
            serde_json::to_value(&error.extensions).unwrap(),
            serde_json::json!({"code": "TOO_MANY_DETECTIONS"})
        );
    }

    /// The client follows no redirect: a peer answering 308 to another URL
    /// fails the request, and the redirect target is never asked.
    #[tokio::test]
    async fn test_request_peer_follows_no_redirect() {
        crate::test_bootroot::init_crypto();
        let mut target = Server::new_async().await;
        let redirected = target
            .mock("POST", "/graphql")
            .expect(0)
            .create_async()
            .await;
        let mut server = Server::new_async().await;
        let _m = server
            .mock("POST", "/graphql")
            .with_status(308)
            .with_header("location", &format!("{}/graphql", target.url()))
            .create_async()
            .await;

        let schema = mock_peer_schema(server.socket_address());

        let res = schema.execute(Request::new("{ requestPeerSuccess }")).await;
        assert_eq!(res.data.to_string(), "null");
        assert!(!res.errors.is_empty(), "expected an error, got {res:?}");
        redirected.assert_async().await;
    }

    /// The production client sends nothing to a URL that is not `https`.
    #[tokio::test]
    async fn production_client_refuses_plain_http() {
        crate::test_bootroot::init_crypto();
        let mut server = Server::new_async().await;
        let server_addr = server.socket_address();
        let mock = server
            .mock("POST", "/graphql")
            .expect(0)
            .create_async()
            .await;
        let (peer_idents, peers) = recorded_peer_sets(server_addr, MOCK_PEER_NAME);
        let (_tls_tx, tls_watch) = test_tls_watch_for(ClusterNode::Node1, 0);
        let client = PeerGraphqlClient::new(peer_idents, peers, tls_watch).unwrap();

        let result = client
            .client()
            .post(format!(
                "http://{MOCK_PEER_NAME}:{}/graphql",
                server_addr.port()
            ))
            .send()
            .await;
        assert!(result.is_err(), "{result:?}");
        mock.assert_async().await;
    }

    // ── Peer GraphQL over TLS ───────────────────────────────────────────

    /// What the TLS test server saw of one connection.
    struct SeenConnection {
        sni: Option<String>,
        client_cert: Option<CertificateDer<'static>>,
        request_completed: bool,
    }

    /// A one-connection-at-a-time HTTPS server on `127.0.0.1`, configured
    /// with the production GraphQL server policy over the `Certs` it presents,
    /// that answers every request with a fixed GraphQL response.
    struct TlsTestServer {
        addr: SocketAddr,
        seen: Arc<std::sync::Mutex<Vec<SeenConnection>>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl TlsTestServer {
        async fn start(certs: &Certs) -> Self {
            let config = crate::server::graphql_server_config(certs).unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(config);
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let addr = listener.local_addr().unwrap();
            let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
            let task = tokio::spawn({
                let seen = Arc::clone(&seen);
                async move {
                    loop {
                        let Ok((tcp, _)) = listener.accept().await else {
                            return;
                        };
                        let Ok(mut tls) = acceptor.accept(tcp).await else {
                            continue;
                        };
                        let (_, connection) = tls.get_ref();
                        let sni = connection.server_name().map(str::to_string);
                        let client_cert = connection
                            .peer_certificates()
                            .and_then(|certs| certs.first())
                            .map(|cert| cert.clone().into_owned());
                        let request_completed = answer_one_request(&mut tls).await.is_ok();
                        seen.lock().unwrap().push(SeenConnection {
                            sni,
                            client_cert,
                            request_completed,
                        });
                    }
                }
            });
            Self { addr, seen, task }
        }

        fn completed_requests(&self) -> usize {
            self.seen
                .lock()
                .unwrap()
                .iter()
                .filter(|seen| seen.request_completed)
                .count()
        }

        async fn stop(self) {
            self.task.abort();
            let _ = self.task.await;
        }
    }

    /// Reads one HTTP/1.1 request and answers it with a fixed GraphQL
    /// response, closing the connection.
    async fn answer_one_request<S>(stream: &mut S) -> std::io::Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        const RESPONSE_BODY: &str = r#"{"data": {"result": "ok"}}"#;

        let mut reader = BufReader::new(&mut *stream);
        let mut content_length = 0;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).await? == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            let line = line.trim_end();
            if line.is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                content_length = value
                    .trim()
                    .parse()
                    .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
            }
        }
        let mut body = vec![0; content_length];
        reader.read_exact(&mut body).await?;

        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{RESPONSE_BODY}",
            RESPONSE_BODY.len()
        );
        stream.write_all(response.as_bytes()).await?;
        stream.flush().await?;
        stream.shutdown().await
    }

    fn tls_material(node: ClusterNode, generation: u64) -> Arc<TlsMaterial> {
        Arc::new(TlsMaterial {
            certs: Arc::new(bootroot_cluster_certs(node)),
            cert_pem: Vec::new(),
            key_pem: Vec::new(),
            ca_pem: Vec::new(),
            generation,
        })
    }

    fn test_tls_watch_for(
        node: ClusterNode,
        generation: u64,
    ) -> (tokio::sync::watch::Sender<Arc<TlsMaterial>>, TlsWatch) {
        test_tls_watch(tls_material(node, generation))
    }

    /// Builds a schema whose `request_peer` goes over `https`, through the
    /// production client built from `tls_watch`, to the server at
    /// `server_addr`, recorded under node 1's name.
    fn tls_peer_schema(
        server_addr: SocketAddr,
        tls_watch: TlsWatch,
    ) -> Schema<RequestPeerTestQuery, EmptyMutation, EmptySubscription> {
        let (peer_idents, peers) = recorded_peer_sets(
            server_addr,
            bootroot_cluster_server_name(ClusterNode::Node1),
        );
        let client =
            PeerGraphqlClient::new(Arc::clone(&peer_idents), Arc::clone(&peers), tls_watch)
                .unwrap();
        request_peer_schema(server_addr, peer_idents, peers, client)
    }

    #[tokio::test]
    async fn tls_request_reaches_the_peer_presenting_its_recorded_name() {
        crate::test_bootroot::init_crypto();
        let server = TlsTestServer::start(&bootroot_cluster_certs(ClusterNode::Node1)).await;
        let (_tls_tx, tls_watch) = test_tls_watch_for(ClusterNode::Node1, 0);
        let schema = tls_peer_schema(server.addr, tls_watch);

        let res = schema.execute(Request::new("{ requestPeerSuccess }")).await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        assert_eq!(res.data.to_string(), "{requestPeerSuccess: true}");
        {
            let seen = server.seen.lock().unwrap();
            assert_eq!(seen.len(), 1);
            assert_eq!(
                seen.first().and_then(|seen| seen.sni.as_deref()),
                Some(bootroot_cluster_server_name(ClusterNode::Node1))
            );
        }
        server.stop().await;
    }

    #[tokio::test]
    async fn tls_request_is_refused_by_a_peer_with_another_peers_certificate() {
        crate::test_bootroot::init_crypto();
        let server = TlsTestServer::start(&bootroot_cluster_certs(ClusterNode::Node2)).await;
        let (_tls_tx, tls_watch) = test_tls_watch_for(ClusterNode::Node1, 0);
        let schema = tls_peer_schema(server.addr, tls_watch);

        let res = schema.execute(Request::new("{ requestPeerSuccess }")).await;
        assert_eq!(res.data.to_string(), "null");
        assert!(
            res.errors
                .iter()
                .any(|err| err.message.starts_with("Peer giganto did not respond")),
            "expected a connection failure, got {res:?}"
        );
        assert_eq!(server.completed_requests(), 0);
        server.stop().await;
    }

    #[tokio::test]
    async fn tls_request_after_a_reload_presents_the_new_client_certificate() {
        crate::test_bootroot::init_crypto();
        let server = TlsTestServer::start(&bootroot_cluster_certs(ClusterNode::Node1)).await;
        let (tls_tx, tls_watch) = test_tls_watch_for(ClusterNode::Node1, 0);
        let schema = tls_peer_schema(server.addr, tls_watch);

        let res = schema.execute(Request::new("{ requestPeerSuccess }")).await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);

        let node2 = tls_material(ClusterNode::Node2, 1);
        let node2_cert = node2.certs.certs.first().cloned();
        tls_tx.send(node2).unwrap();

        let res = schema.execute(Request::new("{ requestPeerSuccess }")).await;
        assert!(res.errors.is_empty(), "{:?}", res.errors);

        {
            let seen = server.seen.lock().unwrap();
            let client_certs: Vec<_> = seen.iter().map(|seen| seen.client_cert.clone()).collect();
            assert_eq!(
                client_certs,
                [
                    bootroot_cluster_certs(ClusterNode::Node1)
                        .certs
                        .first()
                        .cloned(),
                    node2_cert,
                ]
            );
        }
        server.stop().await;
    }

    // ── Cluster pagination validation tests ─────────────────────────────
    //
    // These mirror the tests in `graphql.rs` but use the exact argument
    // types that the `paged_events_in_cluster!` macro passes to
    // `validate_pagination_args` (`Option<String>` / `Option<usize>`),
    // ensuring the cluster path rejects the same invalid combinations.

    #[test]
    fn cluster_pagination_rejects_before_and_first() {
        let after: Option<String> = None;
        let before: Option<String> = Some("cursor".to_string());
        let first: Option<usize> = Some(10);
        let last: Option<usize> = None;

        let err = validate_pagination_args(
            after.as_ref(),
            before.as_ref(),
            first.as_ref(),
            last.as_ref(),
        )
        .unwrap_err();
        assert_eq!(
            err.message,
            "'before' and 'first' cannot be specified simultaneously"
        );
    }

    #[test]
    fn cluster_pagination_rejects_after_and_last() {
        let after: Option<String> = Some("cursor".to_string());
        let before: Option<String> = None;
        let first: Option<usize> = None;
        let last: Option<usize> = Some(10);

        let err = validate_pagination_args(
            after.as_ref(),
            before.as_ref(),
            first.as_ref(),
            last.as_ref(),
        )
        .unwrap_err();
        assert_eq!(
            err.message,
            "'after' and 'last' cannot be specified simultaneously"
        );
    }

    #[test]
    fn cluster_pagination_rejects_after_and_before() {
        let after: Option<String> = Some("cursor_a".to_string());
        let before: Option<String> = Some("cursor_b".to_string());
        let first: Option<usize> = None;
        let last: Option<usize> = None;

        let err = validate_pagination_args(
            after.as_ref(),
            before.as_ref(),
            first.as_ref(),
            last.as_ref(),
        )
        .unwrap_err();
        assert_eq!(err.message, "cannot use both `after` and `before`");
    }

    #[test]
    fn cluster_pagination_rejects_first_and_last() {
        let after: Option<String> = None;
        let before: Option<String> = None;
        let first: Option<usize> = Some(10);
        let last: Option<usize> = Some(5);

        let err = validate_pagination_args(
            after.as_ref(),
            before.as_ref(),
            first.as_ref(),
            last.as_ref(),
        )
        .unwrap_err();
        assert_eq!(err.message, "first and last cannot be used together");
    }

    #[test]
    fn cluster_pagination_accepts_valid_combinations() {
        // first only
        let (after, before, first, last): (
            Option<String>,
            Option<String>,
            Option<usize>,
            Option<usize>,
        ) = (None, None, Some(10), None);
        assert!(
            validate_pagination_args(
                after.as_ref(),
                before.as_ref(),
                first.as_ref(),
                last.as_ref()
            )
            .is_ok()
        );

        // last only
        let (after, before, first, last): (
            Option<String>,
            Option<String>,
            Option<usize>,
            Option<usize>,
        ) = (None, None, None, Some(10));
        assert!(
            validate_pagination_args(
                after.as_ref(),
                before.as_ref(),
                first.as_ref(),
                last.as_ref()
            )
            .is_ok()
        );

        // after + first (forward pagination)
        let (after, before, first, last): (
            Option<String>,
            Option<String>,
            Option<usize>,
            Option<usize>,
        ) = (Some("cursor".to_string()), None, Some(10), None);
        assert!(
            validate_pagination_args(
                after.as_ref(),
                before.as_ref(),
                first.as_ref(),
                last.as_ref()
            )
            .is_ok()
        );

        // before + last (backward pagination)
        let (after, before, first, last): (
            Option<String>,
            Option<String>,
            Option<usize>,
            Option<usize>,
        ) = (None, Some("cursor".to_string()), None, Some(10));
        assert!(
            validate_pagination_args(
                after.as_ref(),
                before.as_ref(),
                first.as_ref(),
                last.as_ref()
            )
            .is_ok()
        );

        // no args
        let (after, before, first, last): (
            Option<String>,
            Option<String>,
            Option<usize>,
            Option<usize>,
        ) = (None, None, None, None);
        assert!(
            validate_pagination_args(
                after.as_ref(),
                before.as_ref(),
                first.as_ref(),
                last.as_ref()
            )
            .is_ok()
        );
    }

    mod bootroot_cluster_routing {
        use super::*;
        use crate::server::service_fqdn_from_cert;
        use crate::test_bootroot::{TestNode, bootroot_cluster_certs};

        fn cert_derived_fqdn(node: TestNode) -> String {
            let (_, fqdn) = service_fqdn_from_cert(&bootroot_cluster_certs(node).certs)
                .expect("parse bootroot cert");
            fqdn
        }

        #[tokio::test]
        async fn is_current_giganto_in_charge_matches_service_fqdn_under_bootroot() {
            let local_fqdn = cert_derived_fqdn(TestNode::Node1);
            assert_eq!(local_fqdn, "giganto.node1.example.test");

            let ingest_sensors: IngestSensors =
                Arc::new(RwLock::new(HashSet::from([local_fqdn.clone()])));
            let schema = Schema::build(TestQuery, EmptyMutation, EmptySubscription)
                .data(ingest_sensors)
                .finish();

            let matching = schema
                .execute(Request::new(format!(
                    r#"{{ inCharge(sensor: "{local_fqdn}") }}"#
                )))
                .await;
            assert_eq!(matching.data.to_string(), "{inCharge: true}");

            let legacy_bare_host = schema
                .execute(Request::new(r#"{ inCharge(sensor: "node1") }"#))
                .await;
            assert_eq!(legacy_bare_host.data.to_string(), "{inCharge: false}");
        }

        #[tokio::test]
        async fn peer_in_charge_graphql_addr_matches_service_fqdn_under_bootroot() {
            let peer_fqdn = cert_derived_fqdn(TestNode::Node2);
            assert_eq!(peer_fqdn, "giganto.node2.example.test");

            let peers: Peers = Arc::new(RwLock::new(HashMap::from([(
                "127.0.0.1".to_string(),
                PeerInfo {
                    ingest_sensors: HashSet::from([peer_fqdn.clone()]),
                    graphql_port: Some(9000),
                    publish_port: None,
                },
            )])));
            let schema = Schema::build(PeerQuery, EmptyMutation, EmptySubscription)
                .data(peers)
                .finish();

            let res = schema
                .execute(Request::new(format!(
                    r#"{{ peerAddr(sensor: "{peer_fqdn}") }}"#
                )))
                .await;
            assert_eq!(res.data.to_string(), "{peerAddr: \"127.0.0.1:9000\"}");

            let legacy_bare_host = schema
                .execute(Request::new(r#"{ peerAddr(sensor: "node2") }"#))
                .await;
            assert_eq!(legacy_bare_host.data.to_string(), "{peerAddr: null}");
        }

        #[tokio::test]
        async fn find_who_are_in_charge_partitions_by_service_fqdn_under_bootroot() {
            let local_fqdn = cert_derived_fqdn(TestNode::Node1);
            let peer_fqdn = cert_derived_fqdn(TestNode::Node2);

            let ingest_sensors: IngestSensors =
                Arc::new(RwLock::new(HashSet::from([local_fqdn.clone()])));
            let peers: Peers = Arc::new(RwLock::new(HashMap::from([(
                "192.168.1.10".to_string(),
                PeerInfo {
                    ingest_sensors: HashSet::from([peer_fqdn.clone()]),
                    graphql_port: Some(8080),
                    publish_port: None,
                },
            )])));
            let schema = Schema::build(TestQuery, EmptyMutation, EmptySubscription)
                .data(ingest_sensors)
                .data(peers)
                .finish();

            let res = schema
                .execute(Request::new(format!(
                    r#"{{ findInCharge(sensors: [{local_fqdn:?}, {peer_fqdn:?}, "unknown.node9.example.test"]) }}"#
                )))
                .await;
            assert_eq!(
                res.data.to_string(),
                format!("{{findInCharge: [\"local:{local_fqdn}\", \"peer:192.168.1.10:8080\"]}}")
            );
        }
    }
}
