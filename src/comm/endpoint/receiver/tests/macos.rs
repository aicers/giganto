//! macOS record fixtures shared by the endpoint entry's tests, and what the
//! streams make of macOS records that do not convert.

use giganto_client::ingest::{
    endpoint::{ClockOffset, CollectionMode as StoredMode, EndpointHeader, OsFamily as StoredOs},
    log::{LogField, LogValue},
    macos::{MacosEvent, MacosFile, MacosNetwork, MacosProcessExec, MacosProcessExit},
};
use pretty_assertions::assert_eq;
use senta_protocol::{
    connection::{ClockOffset as SentaClockOffset, cbor},
    telemetry::macos::{
        MacosEventBody, MacosExecBody, MacosExitBody, MacosField, MacosFileBody, MacosNetworkBody,
        MacosProcess, macos_process_key,
    },
};

use super::*;
use crate::comm::endpoint::convert::EndpointEvent;

/// The macOS kinds, each with the column family its records are stored in.
pub(crate) const MACOS_KINDS: [(u16, &str); 12] = [
    (1200, "endpoint macos process exec"),
    (1201, "endpoint macos process exit"),
    (1202, "endpoint macos file"),
    (1203, "endpoint macos network"),
    (1204, "endpoint macos event"),
    (1205, "endpoint macos event"),
    (1206, "endpoint macos event"),
    (1207, "endpoint macos event"),
    (1208, "endpoint macos event"),
    (1209, "endpoint macos event"),
    (1210, "endpoint macos event"),
    (1211, "endpoint macos event"),
];
pub(crate) const FLOW_ID: Uuid = Uuid::from_u128(0xabcd_ef01_2345_6789_abcd_ef01_2345_6789);
const ENDED_AT: i64 = BASE + 7;
const BOOT_ID: Uuid = Uuid::from_u128(0x0011_2233_4455_6677_8899_aabb_ccdd_eeff);
const PID: u32 = 501;
const PID_VERSION: u32 = 1_234;
/// The key [`macos_process_key`] makes of the three above.
const PROCESS_KEY: [u8; 24] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    0x00, 0x00, 0x01, 0xf5, 0x00, 0x00, 0x04, 0xd2,
];

// The value of a body field, which is always optional.
#[expect(clippy::unnecessary_wraps)]
fn s(value: &str) -> Option<String> {
    Some(value.to_owned())
}

/// Returns a macOS record's header with every value a header of `kind` may
/// have: the unified log carries no process key.
pub(crate) fn full_header(
    kind: u16,
    endpoint_id: Uuid,
    stream: Uuid,
    seq: u64,
    event_time: i64,
) -> RecordHeader {
    RecordHeader {
        collected_at: ts(event_time + 1),
        clock_offset: Some(SentaClockOffset {
            offset_ms: -15,
            uncertainty_ms: 3,
            measured_at: ts(event_time - 1),
        }),
        default_route_ip: Some("2001:db8::1".parse().unwrap()),
        os: OsInfo {
            family: OsFamily::Macos,
            version: "15.5".to_owned(),
        },
        collection_mode: CollectionMode::Extended,
        process_key: (kind != kind::MACOS_UNIFIED_LOG)
            .then(|| macos_process_key(BOOT_ID, PID, PID_VERSION)),
        ..header(endpoint_id, stream, seq, event_time)
    }
}

/// Returns the header [`full_header`] is stored as.
pub(crate) fn stored_header(
    kind: u16,
    endpoint_id: Uuid,
    stream: Uuid,
    seq: u64,
    event_time: i64,
) -> EndpointHeader {
    EndpointHeader {
        endpoint_id,
        stream,
        seq,
        event_time,
        collected_at: event_time + 1,
        clock_offset: Some(ClockOffset {
            offset_ms: -15,
            uncertainty_ms: 3,
            measured_at: event_time - 1,
        }),
        hostname: "host-01".to_owned(),
        ips: vec!["192.0.2.10".parse().unwrap()],
        default_route_ip: Some("2001:db8::1".parse().unwrap()),
        net_state_source: giganto_client::ingest::endpoint::NetStateSource::Observed,
        os_family: StoredOs::Macos,
        os_version: "15.5".to_owned(),
        collection_mode: StoredMode::Extended,
        process_key: (kind != 1211).then(|| PROCESS_KEY.to_vec()),
        schema: 1,
    }
}

pub(crate) fn full_exec() -> MacosExecBody {
    MacosExecBody {
        action: "exec".to_owned(),
        process_id: Some(u32::MAX),
        image: s("/bin/zsh"),
        signing_id: s("com.apple.zsh"),
        team_id: s("TEAM123456"),
        platform_binary: Some(true),
        user_id: Some(502),
        user: s("alice"),
        command_line: s("zsh -c a b"),
        args: Some(["zsh", "-c", "a b", ""].map(str::to_owned).to_vec()),
        args_truncated: Some(true),
        current_directory: s("/private/tmp"),
        script_path: s("/private/tmp/run.sh"),
        tty: s("/dev/ttys001"),
        cdhash: s("00FFcd"),
        sha256: s("not a hash"),
        quarantined: Some(true),
        previous_process_key: Some(vec![0x00, 0xab]),
        parent_process_key: Some(PROCESS_KEY.to_vec()),
        parent_process_id: Some(1),
        parent_image: s("/sbin/launchd"),
        parent_command_line: s("launchd -s"),
        responsible_process_key: Some(vec![0xef; 32]),
        responsible_image: s("/Applications/Terminal"),
    }
}

pub(crate) fn stored_full_exec(endpoint: EndpointHeader) -> MacosProcessExec {
    MacosProcessExec {
        action: "exec".to_owned(),
        process_id: Some(u32::MAX),
        image: s("/bin/zsh"),
        signing_id: s("com.apple.zsh"),
        team_id: s("TEAM123456"),
        platform_binary: Some(true),
        user_id: Some(502),
        user: s("alice"),
        command_line: s("zsh -c a b"),
        args: ["zsh", "-c", "a b", ""].map(str::to_owned).to_vec(),
        args_truncated: Some(true),
        current_directory: s("/private/tmp"),
        script_path: s("/private/tmp/run.sh"),
        tty: s("/dev/ttys001"),
        cdhash: s("00FFcd"),
        sha256: s("not a hash"),
        quarantined: Some(true),
        previous_process_key: Some(vec![0x00, 0xab]),
        parent_process_key: Some(PROCESS_KEY.to_vec()),
        parent_process_id: Some(1),
        parent_image: s("/sbin/launchd"),
        parent_command_line: s("launchd -s"),
        responsible_process_key: Some(vec![0xef; 32]),
        responsible_image: s("/Applications/Terminal"),
        endpoint,
    }
}

pub(crate) fn full_exit() -> MacosExitBody {
    MacosExitBody {
        action: "exit".to_owned(),
        process_id: Some(502),
        image: s("/bin/ls"),
        signing_id: s("com.apple.ls"),
        team_id: s("TEAM123456"),
        platform_binary: Some(true),
        user_id: Some(503),
        user: s("bob"),
        exit_code: Some(-1),
        signal: Some(9),
    }
}

pub(crate) fn stored_full_exit(endpoint: EndpointHeader) -> MacosProcessExit {
    MacosProcessExit {
        action: "exit".to_owned(),
        process_id: Some(502),
        image: s("/bin/ls"),
        signing_id: s("com.apple.ls"),
        team_id: s("TEAM123456"),
        platform_binary: Some(true),
        user_id: Some(503),
        user: s("bob"),
        exit_code: Some(-1),
        signal: Some(9),
        endpoint,
    }
}

pub(crate) fn full_file() -> MacosFileBody {
    MacosFileBody {
        action: "rename".to_owned(),
        process_id: Some(504),
        image: s("/bin/mv"),
        signing_id: s("com.apple.mv"),
        team_id: s("TEAM123456"),
        platform_binary: Some(true),
        user_id: Some(505),
        user: s("carol"),
        target_filename: s("/private/tmp/new"),
        previous_filename: s("/private/tmp/old"),
    }
}

pub(crate) fn stored_full_file(endpoint: EndpointHeader) -> MacosFile {
    MacosFile {
        action: "rename".to_owned(),
        process_id: Some(504),
        image: s("/bin/mv"),
        signing_id: s("com.apple.mv"),
        team_id: s("TEAM123456"),
        platform_binary: Some(true),
        user_id: Some(505),
        user: s("carol"),
        target_filename: s("/private/tmp/new"),
        previous_filename: s("/private/tmp/old"),
        endpoint,
    }
}

pub(crate) fn full_network() -> MacosNetworkBody {
    MacosNetworkBody {
        action: "disconnect".to_owned(),
        flow_id: FLOW_ID,
        process_id: Some(506),
        image: s("/usr/bin/curl"),
        signing_id: s("com.apple.curl"),
        team_id: s("TEAM123456"),
        platform_binary: Some(true),
        user_id: Some(507),
        user: s("dave"),
        via_process_id: Some(508),
        via_image: s("/usr/sbin/mDNSResponder"),
        protocol: Some(17),
        initiated: Some(true),
        local_ip: Some("192.0.2.1".parse().unwrap()),
        local_port: Some(u16::MAX),
        remote_ip: Some("2001:db8::53".parse().unwrap()),
        remote_port: Some(53),
        remote_hostname: s("dns.example.com"),
        dns_query: s("Www.Example.com"),
        dns_count: Some(12),
        ended_at: Some(ts(ENDED_AT)),
        bytes_in: Some(u64::MAX),
        bytes_out: Some(u64::MAX - 1),
    }
}

pub(crate) fn stored_full_network(endpoint: EndpointHeader) -> MacosNetwork {
    MacosNetwork {
        action: "disconnect".to_owned(),
        flow_id: FLOW_ID,
        process_id: Some(506),
        image: s("/usr/bin/curl"),
        signing_id: s("com.apple.curl"),
        team_id: s("TEAM123456"),
        platform_binary: Some(true),
        user_id: Some(507),
        user: s("dave"),
        via_process_id: Some(508),
        via_image: s("/usr/sbin/mDNSResponder"),
        protocol: Some(17),
        initiated: Some(true),
        local_ip: Some("192.0.2.1".parse().unwrap()),
        local_port: Some(u16::MAX),
        remote_ip: Some("2001:db8::53".parse().unwrap()),
        remote_port: Some(53),
        remote_hostname: s("dns.example.com"),
        dns_query: s("Www.Example.com"),
        dns_count: Some(12),
        ended_at: Some(ENDED_AT),
        bytes_in: Some(u64::MAX),
        bytes_out: Some(u64::MAX - 1),
        endpoint,
    }
}

/// An event body with every field, one name of its `fields` repeated.
pub(crate) fn full_event() -> MacosEventBody {
    let field = |name: &str, value: &str| MacosField {
        name: name.to_owned(),
        value: value.to_owned(),
    };
    MacosEventBody {
        event: "od_group_set".to_owned(),
        process: Some(MacosProcess {
            process_id: Some(509),
            image: s("/usr/bin/dscl"),
            signing_id: s("com.apple.dscl"),
            team_id: s("TEAM123456"),
            platform_binary: Some(true),
            user_id: Some(510),
            user: s("erin"),
        }),
        submitter_image: s("/usr/libexec/opendirectoryd"),
        fields: Some(vec![
            field("member_name", "zoe"),
            field("group_name", "admin"),
            field("member_name", "adam"),
            field("member_name", ""),
        ]),
    }
}

pub(crate) fn stored_full_event(senta_kind: u16, endpoint: EndpointHeader) -> MacosEvent {
    let field = |name: &str, value: &str| LogField {
        name: name.to_owned(),
        value: LogValue::Text(value.to_owned()),
    };
    MacosEvent {
        senta_kind,
        event: "od_group_set".to_owned(),
        process_id: Some(509),
        image: s("/usr/bin/dscl"),
        signing_id: s("com.apple.dscl"),
        team_id: s("TEAM123456"),
        platform_binary: Some(true),
        user_id: Some(510),
        user: s("erin"),
        submitter_image: s("/usr/libexec/opendirectoryd"),
        fields: vec![
            field("member_name", "zoe"),
            field("group_name", "admin"),
            field("member_name", "adam"),
            field("member_name", ""),
        ],
        endpoint,
    }
}

/// Returns the body of `kind` with every field filled.
pub(crate) fn full_body(kind: u16) -> RecordBody {
    match kind {
        1200 => full_exec().to_body(),
        1201 => full_exit().to_body(),
        1202 => full_file().to_body(),
        1203 => full_network().to_body(),
        1204..=1211 => full_event().to_body(),
        other => panic!("{other} is not a macOS kind"),
    }
    .unwrap()
}

/// Returns what [`full_body`] of `kind` is stored as.
pub(crate) fn stored_full_body(kind: u16, endpoint: EndpointHeader) -> EndpointEvent {
    match kind {
        1200 => EndpointEvent::MacosProcessExec(Box::new(stored_full_exec(endpoint))),
        1201 => EndpointEvent::MacosProcessExit(Box::new(stored_full_exit(endpoint))),
        1202 => EndpointEvent::MacosFile(Box::new(stored_full_file(endpoint))),
        1203 => EndpointEvent::MacosNetwork(Box::new(stored_full_network(endpoint))),
        1204..=1211 => EndpointEvent::MacosEvent(Box::new(stored_full_event(kind, endpoint))),
        other => panic!("{other} is not a macOS kind"),
    }
}

/// A body of any macOS kind written field by field, so that it can lack a
/// required field or hold a value the kind's own type cannot.
#[derive(Default, serde::Serialize)]
pub(crate) struct RawBody {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) action: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) event: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none", with = "cbor::uuid::option")]
    pub(crate) flow_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) ended_at: Option<i128>,
    /// A number in every body type.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) process_id: Option<&'static str>,
    /// A map in an event body.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) process: Option<&'static str>,
}

impl RawBody {
    /// Returns a body with only the required fields of `kind`.
    pub(crate) fn required(kind: u16) -> Self {
        match kind {
            1200..=1202 => Self {
                action: Some("future action"),
                ..Self::default()
            },
            1203 => Self {
                action: Some("future action"),
                flow_id: Some(FLOW_ID),
                ..Self::default()
            },
            1204..=1211 => Self {
                event: Some("future event"),
                ..Self::default()
            },
            other => panic!("{other} is not a macOS kind"),
        }
    }

    pub(crate) fn encode(&self) -> RecordBody {
        RecordBody::encode(self).unwrap()
    }
}

/// Returns bodies of `kind` that do not convert, each with what is wrong.
pub(crate) fn invalid_bodies(kind: u16) -> Vec<(&'static str, RecordBody)> {
    let required = || RawBody::required(kind);
    let mut bodies = vec![("an empty body", RawBody::default())];
    if kind < 1204 {
        bodies.push((
            "no action",
            RawBody {
                action: None,
                ..required()
            },
        ));
        bodies.push((
            "a text process_id",
            RawBody {
                process_id: Some("501"),
                ..required()
            },
        ));
    } else {
        bodies.push((
            "an action in place of event",
            RawBody {
                action: Some("exec"),
                ..RawBody::default()
            },
        ));
        bodies.push((
            "a text process",
            RawBody {
                process: Some("/bin/zsh"),
                ..required()
            },
        ));
    }
    if kind == 1203 {
        bodies.push((
            "no flow_id",
            RawBody {
                flow_id: None,
                ..required()
            },
        ));
        for (what, time) in [
            ("ended_at past i64", i128::from(i64::MAX) + 1),
            ("ended_at before i64", i128::from(i64::MIN) - 1),
        ] {
            bodies.push((
                what,
                RawBody {
                    ended_at: Some(time),
                    ..required()
                },
            ));
        }
    }
    bodies
        .into_iter()
        .map(|(what, body)| (what, body.encode()))
        .collect()
}

/// Returns the bytes of a macOS record with [`full_header`].
pub(crate) fn macos_record(
    kind: u16,
    body: RecordBody,
    endpoint_id: Uuid,
    stream: Uuid,
    seq: u64,
    event_time: i64,
) -> Vec<u8> {
    host_state_record(
        full_header(kind, endpoint_id, stream, seq, event_time),
        kind,
        body,
    )
}

/// Returns a record of each of [`MACOS_KINDS`] with every field filled,
/// numbered from 1 and one nanosecond apart from `event_time` on.
pub(crate) fn one_record_per_macos_kind(
    endpoint_id: Uuid,
    stream: Uuid,
    event_time: i64,
) -> Vec<Vec<u8>> {
    MACOS_KINDS
        .into_iter()
        .zip(1..)
        .zip(event_time..)
        .map(|(((kind, _), seq), time)| {
            macos_record(kind, full_body(kind), endpoint_id, stream, seq, time)
        })
        .collect()
}

/// Returns the detail of the one conversion-failure loss of record `seq` of
/// `stream`, if there is one.
fn conversion_loss_of(node: &Node, stream: Uuid, seq: u64) -> Option<Vec<u8>> {
    let mut prefix = endpoint_stream_key(ENTRY, ENDPOINT, stream).to_vec();
    prefix.extend_from_slice(&seq.to_be_bytes());
    prefix.extend_from_slice(&seq.to_be_bytes());
    prefix.push(LossReason::ConversionFailure.code());
    node.losses()
        .into_iter()
        .find(|(key, _)| key.starts_with(&prefix))
        .map(|(_, detail)| detail)
}

/// Every case is a batch of its own stream, at times of its own.
#[test]
fn a_macos_record_that_does_not_convert_is_a_loss_between_two_stored_ones() {
    let node = Node::new();
    let sensor = ENDPOINT.to_string();
    let cases = MACOS_KINDS.into_iter().flat_map(|(kind, family)| {
        invalid_bodies(kind)
            .into_iter()
            .map(move |(what, body)| (kind, family, what, body))
    });
    let mut count = 0;
    for ((kind, family, what, body), n) in cases.zip(1_u8..) {
        let stream = Uuid::from_u128(u128::from(n));
        let time = BASE + 10 * i64::from(n);
        let mut conn = node.connection();
        node.open_stream(&mut conn, stream);
        let first = macos_record(kind, full_body(kind), ENDPOINT, stream, 1, time);
        let bad = macos_record(kind, body, ENDPOINT, stream, 2, time + 1);
        let last_body = RawBody::required(kind).encode();
        let last = macos_record(kind, last_body, ENDPOINT, stream, 3, time + 2);
        assert_eq!(
            node.send(
                &mut conn,
                batch(stream, vec![first.clone(), bad.clone(), last.clone()])
            ),
            reply(vec![ack(stream, 3)]),
            "{kind}, {what}"
        );
        for (time, stored) in [
            (time, Some(stored_value(&first))),
            (time + 1, None),
            (time + 2, Some(stored_value(&last))),
        ] {
            assert_eq!(
                node.db
                    .get_cf_for_test(family, &record_key(&sensor, time))
                    .unwrap(),
                stored,
                "{kind}, {what}"
            );
        }
        assert_eq!(
            conversion_loss_of(&node, stream, 2),
            Some(convert_error(&bad).into_bytes()),
            "{kind}, {what}"
        );
        count += 1;
        assert_eq!(node.losses().len(), count, "{kind}, {what}");
    }
}

#[test]
fn the_macos_kinds_accept_only_schema_one() {
    let node = Node::new();
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    for (kind, family) in MACOS_KINDS {
        for schema in [0, 2, u16::MAX] {
            let bytes = Record {
                header: full_header(kind, ENDPOINT, STREAM, 1, BASE),
                kind,
                schema,
                body: full_body(kind),
            }
            .to_bytes()
            .unwrap();
            assert_eq!(
                node.send(&mut conn, batch(STREAM, vec![bytes])),
                reply(vec![
                    ack(STREAM, 0),
                    error(STREAM, TelemetryError::UnsupportedKind)
                ]),
                "kind {kind}, schema {schema}"
            );
            assert_eq!(node.db.entries_for_test(family).unwrap(), Vec::new());
            assert_eq!(node.losses(), Vec::new());
        }
    }
}

#[test]
fn a_verdict_with_macos_evidence_is_a_loss_and_stores_neither() {
    use senta_protocol::telemetry::verdict::VerdictRecord;

    let node = Node::new();
    let mut conn = node.connection();
    node.open_stream(&mut conn, STREAM);
    for ((kind, family), seq) in MACOS_KINDS.into_iter().zip(1..) {
        let mut body = verdict_body();
        body.matched_kind = Some(kind);
        body.record = Some(VerdictRecord {
            schema: 1,
            body: full_body(kind),
        });
        let bytes = host_state_record(
            header(ENDPOINT, STREAM, seq, BASE),
            kind::ENDPOINT_VERDICT,
            RecordBody::encode(&body).unwrap(),
        );
        assert_eq!(
            node.send(&mut conn, batch(STREAM, vec![bytes])),
            reply(vec![ack(STREAM, seq)])
        );
        assert_eq!(
            conversion_loss_of(&node, STREAM, seq),
            Some(
                convert::ConvertError::UnsupportedKind(kind)
                    .to_string()
                    .into_bytes()
            ),
            "{kind}"
        );
        for family in ["endpoint verdict", family] {
            assert_eq!(
                node.db.entries_for_test(family).unwrap(),
                Vec::new(),
                "{kind}"
            );
        }
    }
    assert_eq!(node.losses().len(), MACOS_KINDS.len());
}
