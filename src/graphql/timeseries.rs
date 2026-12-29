use std::{fmt::Debug, net::IpAddr};

use async_graphql::{
    Context, InputObject, Object, Result, SimpleObject,
    connection::{Connection, query},
};
use giganto_client::ingest::timeseries::PeriodicTimeSeries;

use super::{FromKeyValue, get_time_from_key, load_connection};
use crate::datetime::DateTime;
use crate::{
    graphql::{RawEventFilter, TimeRange},
    storage::{Database, KeyExtractor},
};

#[derive(Default)]
pub(super) struct TimeSeriesQuery;

// #[allow(clippy::module_name_repetitions)]
#[derive(InputObject)]
pub struct TimeSeriesFilter {
    time: Option<TimeRange>,
    id: String,
}

impl KeyExtractor for TimeSeriesFilter {
    fn get_start_key(&self) -> &str {
        &self.id
    }

    // timeseries event don't use mid key
    fn get_mid_key(&self) -> Option<Vec<u8>> {
        None
    }

    fn get_range_end_key(&self) -> (Option<DateTime>, Option<DateTime>) {
        if let Some(time) = &self.time {
            (time.start, time.end)
        } else {
            (None, None)
        }
    }
}

impl RawEventFilter for TimeSeriesFilter {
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

#[derive(SimpleObject, Debug)]
struct TimeSeries {
    start: DateTime,
    id: String,
    data: Vec<f64>,
}

impl FromKeyValue<PeriodicTimeSeries> for TimeSeries {
    fn from_key_value(key: &[u8], p: PeriodicTimeSeries) -> Result<Self> {
        Ok(TimeSeries {
            start: get_time_from_key(key)?,
            id: p.id,
            data: p.data,
        })
    }
}

#[Object]
impl TimeSeriesQuery {
    async fn periodic_time_series(
        &self,
        ctx: &Context<'_>,
        filter: TimeSeriesFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
    ) -> Result<Connection<String, TimeSeries>> {
        let db = ctx.data::<Database>()?;
        let store = db.periodic_time_series_store()?;

        query(
            after,
            before,
            first,
            last,
            |after, before, first, last| async move {
                load_connection(&store, &filter, after, before, first, last).await
            },
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use giganto_client::ingest::timeseries::PeriodicTimeSeries;

    use crate::{graphql::tests::TestSchema, storage::RawEventStore};

    #[tokio::test]
    async fn time_series_empty() {
        let schema = TestSchema::new();
        let query = r#"
        {
            periodicTimeSeries (filter: {id: "-1"}, first: 1) {
                edges {
                    node {
                        id
                    }
                }
            }
        }"#;
        let res = schema.execute(query).await;
        assert_eq!(res.data.to_string(), "{periodicTimeSeries: {edges: []}}");
    }

    #[tokio::test]
    async fn time_series_with_data() {
        let schema = TestSchema::new();
        let store = schema.db.periodic_time_series_store().unwrap();

        insert_time_series(&store, "src 1", 1, vec![0.0; 12]);
        insert_time_series(&store, "src 1", 2, vec![0.0; 12]);

        let query = r#"
        {
            periodicTimeSeries (filter: {id: "src 1"}, first: 1) {
                edges {
                    node {
                        id
                        data
                    }
                }
                pageInfo {
                    hasPreviousPage
                }
            }
        }"#;
        let res = schema.execute(query).await;
        assert_eq!(
            res.data.to_string(),
            "{periodicTimeSeries: {edges: [{node: {id: \"src 1\", data: [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]}}], pageInfo: {hasPreviousPage: false}}}"
        );
    }

    /// A per-IP series of a grouping policy is read by its exact series ID,
    /// without the policy's other series.
    #[tokio::test]
    async fn time_series_of_one_ip_of_a_grouping_policy() {
        let schema = TestSchema::new();
        let store = schema.db.periodic_time_series_store().unwrap();

        insert_time_series(&store, "42", 1, vec![9.0]);
        insert_time_series(&store, "42/10.0.0.1", 1, vec![1.0, 2.0]);
        insert_time_series(&store, "42/10.0.0.1", 2, vec![3.0]);
        insert_time_series(&store, "42/10.0.0.10", 1, vec![4.0]);
        insert_time_series(&store, "42/10.0.0.2", 1, vec![5.0]);

        let query = r#"
        {
            periodicTimeSeries (filter: {id: "42/10.0.0.1"}, first: 10) {
                edges {
                    node {
                        id
                        data
                    }
                }
            }
        }"#;
        let res = schema.execute(query).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        assert_eq!(
            res.data.to_string(),
            "{periodicTimeSeries: {edges: [{node: {id: \"42/10.0.0.1\", data: [1.0, 2.0]}}, {node: {id: \"42/10.0.0.1\", data: [3.0]}}]}}"
        );
    }

    #[tokio::test]
    async fn time_series_timestamp_fomat_stability() {
        let schema = TestSchema::new();
        let store = schema.db.periodic_time_series_store().unwrap();

        let timestamp = 1_709_528_767_000_000_000;
        insert_time_series(&store, "sensor", timestamp, vec![1.0, 2.0, 3.0]);

        let query = r#"
        {
            periodicTimeSeries(
                filter: { id: "sensor", time: { start: "2024-03-04T05:06:06Z", end: "2024-03-04T05:06:08Z" } },
                first: 1
            ) {
                edges {
                    node {
                        start
                        id
                    }
                }
            }
        }"#;
        let res = schema.execute(query).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        let res_json = res.data.into_json().unwrap();
        let node = res_json["periodicTimeSeries"]["edges"][0]["node"]
            .as_object()
            .unwrap();
        assert_eq!(node["start"].as_str().unwrap(), "2024-03-04T05:06:07Z");
        assert_eq!(node["id"].as_str().unwrap(), "sensor");
    }

    fn insert_time_series(
        store: &RawEventStore<PeriodicTimeSeries>,
        id: &str,
        start: i64,
        data: Vec<f64>,
    ) {
        let mut key: Vec<u8> = Vec::new();
        key.extend_from_slice(id.as_bytes());
        key.push(0);
        key.extend_from_slice(&start.to_be_bytes());
        let time_series_data = PeriodicTimeSeries {
            id: id.to_string(),
            data,
        };
        let value = bincode::serialize(&time_series_data).unwrap();
        store.append(&key, &value).unwrap();
    }
}
