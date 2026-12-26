use async_graphql::{Request, Variables};
use senta_protocol::telemetry::{Record, RecordBody, kind, verdict::VerdictRecord};
use serde_json::json;
use uuid::Uuid;

use crate::{
    comm::endpoint::{
        EndpointEvent, convert_for_test as convert, one_record_per_column_family, verdict_body,
    },
    graphql::tests::TestSchema,
    storage::StorageKey,
};

#[tokio::test]
#[allow(clippy::too_many_lines)] // The union query checks all 26 evidence members in one fixture.
async fn verdict_query_resolves_all_evidence_and_summary_and_pages_by_endpoint() {
    let schema = TestSchema::new();
    let endpoint = Uuid::nil();
    let mut expected = Vec::new();
    for bytes in one_record_per_column_family(endpoint, endpoint, 1, 1_700_000_000_000_000_000) {
        let evidence = Record::from_bytes(&bytes).unwrap();
        // A verdict carrying one of these kinds as evidence is refused.
        if evidence.kind == kind::WINDOWS_ETW
            || evidence.kind == kind::ENDPOINT_VERDICT
            || (kind::MACOS_PROCESS_EXEC..=kind::MACOS_UNIFIED_LOG).contains(&evidence.kind)
            || (1300..=1313).contains(&evidence.kind)
        {
            continue;
        }
        let mut body = verdict_body();
        body.reason = "unknown_reason".into();
        body.action = Some("future_action".into());
        body.dedup_key = Some(vec![0, 0xab, 0xff]);
        body.event_record_id = Some(u64::MAX);
        body.rule = Some(senta_protocol::telemetry::verdict::RuleHeader {
            source: "future_source".into(),
            source_rule_id: "rule-id".into(),
            source_version: "v1".into(),
            title: "rule".into(),
            severity: senta_protocol::telemetry::verdict::Severity::High,
            author: Some("author".into()),
            license: None,
            techniques: vec!["T1".into()],
            tactics: vec![],
        });
        body.matched_kind = Some(evidence.kind);
        body.record = Some(VerdictRecord {
            schema: 7,
            body: evidence.body,
        });
        let converted = convert(Record {
            header: evidence.header,
            kind: kind::ENDPOINT_VERDICT,
            schema: 1,
            body: RecordBody::encode(&body).unwrap(),
        })
        .unwrap();
        let EndpointEvent::EndpointVerdict(event) = converted.event else {
            panic!("verdict")
        };
        let time = converted.timestamp + i64::try_from(expected.len()).unwrap();
        let key = StorageKey::builder()
            .start_key("src 1")
            .end_key(time)
            .build()
            .key();
        schema
            .db
            .endpoint_verdict_store()
            .unwrap()
            .append(&key, &bincode::serialize(&event).unwrap())
            .unwrap();
        expected.push(evidence.kind);
    }
    assert_eq!(expected.len(), 26);
    #[cfg(feature = "cluster")]
    crate::graphql::sysmon::tests::endpoint::assert_relayed_from_peer(
        &schema,
        "endpoint_verdict_events",
    )
    .await;
    let query = include_str!("../client/schema/endpoint_verdict_events.graphql");
    let response = schema
        .schema
        .execute(Request::new(query).variables(Variables::from_json(
            json!({"filter":{"sensor":"src 1"},"first":100}),
        )))
        .await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    let data = response.data.into_json().unwrap();
    let nodes = data["endpointVerdictEvents"]["edges"].as_array().unwrap();
    assert_eq!(nodes.len(), 26);
    for (node, kind) in nodes.iter().zip(expected) {
        let node = &node["node"];
        assert_eq!(node["matchedKind"], kind);
        let expected_type = match kind {
            1 => "ProcessCreateEvent",
            2 => "FileCreationTimeChangedEvent",
            3 => "NetworkConnectionEvent",
            4 => "SysmonServiceStateChangeEvent",
            5 => "ProcessTerminatedEvent",
            6 => "DriverLoadEvent",
            7 => "ImageLoadedEvent",
            8 => "CreateRemoteThreadEvent",
            9 => "RawAccessReadEvent",
            10 => "ProcessAccessEvent",
            11 => "FileCreateEvent",
            12 => "RegistryObjectAddDelEvent",
            13 => "RegistryValueSetEvent",
            14 => "RegistryKeyValueRenameEvent",
            15 => "FileCreateStreamHashEvent",
            16 => "SysmonConfigChangeEvent",
            17 => "PipeEventEvent",
            22 => "DnsEventEvent",
            23 => "FileDeleteEvent",
            25 => "ProcessTamperingEvent",
            26 => "FileDeleteDetectedEvent",
            255 => "SysmonErrorEvent",
            1000 => "EndpointWindowsEventLogEvent",
            1100 => "EndpointJournaldEvent",
            1101 => "EndpointAuditdEvent",
            1001 => "EndpointAmsiEvent",
            other => panic!("unexpected evidence kind {other}"),
        };
        assert_eq!(node["record"]["__typename"], expected_type);
        assert_eq!(node["packVersion"], u64::MAX.to_string());
        assert_eq!(node["dropped"][1]["count"], u64::MAX.to_string());
        assert_eq!(node["reason"], "unknown_reason");
        assert_eq!(node["action"], "future_action");
        assert_eq!(node["dedupKey"], "00abff");
        assert_eq!(node["eventRecordId"], u64::MAX.to_string());
        assert_eq!(node["rule"]["source"], "future_source");
        assert_eq!(node["record"]["time"], node["time"]);
        assert_eq!(node["record"]["endpoint"]["schema"], 7);
        assert_eq!(node["packSha256"], "ab".repeat(32));
        assert_eq!(node["dropped"].as_array().unwrap().len(), 2);
    }
    let response = schema
        .schema
        .execute(Request::new(query).variables(Variables::from_json(
            json!({"filter":{"sensor":"another"},"first":100}),
        )))
        .await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data.into_json().unwrap()["endpointVerdictEvents"]["edges"],
        json!([])
    );
}

#[tokio::test]
async fn summary_has_no_evidence_and_honours_time_and_pagination() {
    let schema = TestSchema::new();
    for time in [1_i64, 2, 3] {
        let evidence =
            Record::from_bytes(&one_record_per_column_family(Uuid::nil(), Uuid::nil(), 1, time)[0])
                .unwrap();
        let converted = convert(Record {
            header: evidence.header,
            kind: kind::ENDPOINT_VERDICT,
            schema: 1,
            body: RecordBody::encode(&verdict_body()).unwrap(),
        })
        .unwrap();
        let bytes = converted.event.to_bincode().unwrap();
        let key = StorageKey::builder()
            .start_key("src 1")
            .end_key(time)
            .build()
            .key();
        schema
            .db
            .endpoint_verdict_store()
            .unwrap()
            .append(&key, &bytes)
            .unwrap();
    }
    let query = include_str!("../client/schema/endpoint_verdict_events.graphql");
    let response = schema.schema.execute(Request::new(query).variables(Variables::from_json(json!({"filter":{"sensor":"src 1", "time":{"start":"1970-01-01T00:00:00.000000002Z"}},"first":1})))).await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    let data = response.data.into_json().unwrap();
    let page = &data["endpointVerdictEvents"];
    assert_eq!(page["edges"].as_array().unwrap().len(), 1);
    assert_eq!(page["pageInfo"]["hasNextPage"], true);
    let node = &page["edges"][0]["node"];
    assert!(node["record"].is_null());
    assert!(node["rule"].is_null());
    assert_eq!(node["reason"], "summary");
    let cursor = page["edges"][0]["cursor"].clone();
    let response = schema
        .schema
        .execute(Request::new(query).variables(Variables::from_json(
            json!({"filter":{"sensor":"src 1"},"after":cursor,"first":1}),
        )))
        .await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data.into_json().unwrap()["endpointVerdictEvents"]["edges"][0]["node"]["time"],
        crate::datetime::DateTime::from_timestamp_nanos(3).to_rfc3339()
    );
}
