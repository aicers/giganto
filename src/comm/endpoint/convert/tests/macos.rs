//! The conversion of the macOS kinds, 1200 to 1211.

use pretty_assertions::assert_eq;
use senta_protocol::telemetry::macos::MacosProcess;
use serde::de::IgnoredAny;

use super::*;
use crate::comm::endpoint::receiver::tests::macos::{
    FLOW_ID, MACOS_KINDS, RawBody, full_body, full_event, full_exec, full_exit, full_file,
    full_header, full_network, invalid_bodies, stored_full_body, stored_full_event,
    stored_full_exec, stored_full_exit, stored_full_file, stored_full_network, stored_header,
};

fn macos_record(kind: u16, body: RecordBody) -> Record {
    Record {
        header: full_header(kind, ENDPOINT_ID, STREAM, SEQ, EVENT_TIME),
        kind,
        schema: SCHEMA,
        body,
    }
}

fn header_of(kind: u16) -> EndpointHeader {
    stored_header(kind, ENDPOINT_ID, STREAM, SEQ, EVENT_TIME)
}

fn converted(kind: u16, body: RecordBody) -> EndpointEvent {
    convert(macos_record(kind, body))
        .unwrap_or_else(|e| panic!("kind {kind}: {e}"))
        .event
}

/// Returns how many fields a body has.
fn field_count(body: &RecordBody) -> usize {
    body.decode::<BTreeMap<String, Option<IgnoredAny>>>()
        .unwrap()
        .len()
}

/// What a body of `kind` with only its required fields is stored as.
pub(super) fn stored_required(kind: u16, endpoint: EndpointHeader) -> EndpointEvent {
    let action = "future action".to_owned();
    match kind {
        1200 => EndpointEvent::MacosProcessExec(Box::new(MacosProcessExec {
            action,
            process_id: None,
            image: None,
            signing_id: None,
            team_id: None,
            platform_binary: None,
            user_id: None,
            user: None,
            command_line: None,
            args: Vec::new(),
            args_truncated: None,
            current_directory: None,
            script_path: None,
            tty: None,
            cdhash: None,
            sha256: None,
            quarantined: None,
            previous_process_key: None,
            parent_process_key: None,
            parent_process_id: None,
            parent_image: None,
            parent_command_line: None,
            responsible_process_key: None,
            responsible_image: None,
            endpoint,
        })),
        1201 => EndpointEvent::MacosProcessExit(Box::new(MacosProcessExit {
            action,
            process_id: None,
            image: None,
            signing_id: None,
            team_id: None,
            platform_binary: None,
            user_id: None,
            user: None,
            exit_code: None,
            signal: None,
            endpoint,
        })),
        1202 => EndpointEvent::MacosFile(Box::new(MacosFile {
            action,
            process_id: None,
            image: None,
            signing_id: None,
            team_id: None,
            platform_binary: None,
            user_id: None,
            user: None,
            target_filename: None,
            previous_filename: None,
            endpoint,
        })),
        1203 => EndpointEvent::MacosNetwork(Box::new(MacosNetwork {
            action,
            flow_id: FLOW_ID,
            process_id: None,
            image: None,
            signing_id: None,
            team_id: None,
            platform_binary: None,
            user_id: None,
            user: None,
            via_process_id: None,
            via_image: None,
            protocol: None,
            initiated: None,
            local_ip: None,
            local_port: None,
            remote_ip: None,
            remote_port: None,
            remote_hostname: None,
            dns_query: None,
            dns_count: None,
            ended_at: None,
            bytes_in: None,
            bytes_out: None,
            endpoint,
        })),
        1204..=1211 => EndpointEvent::MacosEvent(Box::new(MacosEvent {
            senta_kind: kind,
            event: "future event".to_owned(),
            process_id: None,
            image: None,
            signing_id: None,
            team_id: None,
            platform_binary: None,
            user_id: None,
            user: None,
            submitter_image: None,
            fields: Vec::new(),
            endpoint,
        })),
        other => panic!("{other} is not a macOS kind"),
    }
}

#[test]
fn every_macos_kind_converts_every_field() {
    for (kind, family) in MACOS_KINDS {
        let converted = convert(macos_record(kind, full_body(kind))).unwrap();
        assert_eq!(converted.sensor, ENDPOINT_ID_TEXT, "kind {kind}");
        assert_eq!(converted.timestamp, EVENT_TIME, "kind {kind}");
        assert_eq!(converted.kind(), giganto_kind(kind), "kind {kind}");
        assert_eq!(converted.event.column_family(), family, "kind {kind}");
        assert_eq!(
            converted.event,
            stored_full_body(kind, header_of(kind)),
            "kind {kind}"
        );
    }
}

/// Unknown `action` and `event` values are part of these bodies.
#[test]
fn every_macos_kind_converts_a_body_with_only_the_required_fields() {
    for (kind, _) in MACOS_KINDS {
        assert_eq!(
            converted(kind, RawBody::required(kind).encode()),
            stored_required(kind, header_of(kind)),
            "kind {kind}"
        );
    }
}

/// Asserts that `$body` without each one of the optional fields listed is
/// stored as `$stored` without that field alone, and that the fields listed
/// are all the optional ones: `$required` others are left.
macro_rules! assert_each_field_may_be_absent {
    ($kind:expr, $variant:ident, $body:expr, $stored:expr, required: $required:expr,
     options: [$($option:ident),* $(,)?], lists: [$($list:ident),* $(,)?]) => {{
        let kind: u16 = $kind;
        let optional = [$(stringify!($option),)* $(stringify!($list),)*];
        assert_eq!(
            field_count(&$body.to_body().unwrap()),
            $required + optional.len(),
            "kind {kind}"
        );
        $(
            let mut body = $body;
            body.$option = None;
            let mut stored = $stored;
            stored.$option = None;
            assert_eq!(
                converted(kind, body.to_body().unwrap()),
                EndpointEvent::$variant(Box::new(stored)),
                "kind {kind} without {}",
                stringify!($option)
            );
        )*
        $(
            let mut body = $body;
            body.$list = None;
            let mut stored = $stored;
            stored.$list = Vec::new();
            assert_eq!(
                converted(kind, body.to_body().unwrap()),
                EndpointEvent::$variant(Box::new(stored)),
                "kind {kind} without {}",
                stringify!($list)
            );
        )*
    }};
}

#[test]
fn a_macos_body_without_one_optional_field_lacks_only_that_field() {
    assert_each_field_may_be_absent!(
        1200, MacosProcessExec, full_exec(), stored_full_exec(header_of(1200)),
        required: 1,
        options: [
            process_id, image, signing_id, team_id, platform_binary, user_id, user, command_line,
            args_truncated, current_directory, script_path, tty, cdhash, sha256, quarantined,
            previous_process_key, parent_process_key, parent_process_id, parent_image,
            parent_command_line, responsible_process_key, responsible_image,
        ],
        lists: [args]
    );
    assert_each_field_may_be_absent!(
        1201, MacosProcessExit, full_exit(), stored_full_exit(header_of(1201)),
        required: 1,
        options: [
            process_id, image, signing_id, team_id, platform_binary, user_id, user, exit_code,
            signal,
        ],
        lists: []
    );
    assert_each_field_may_be_absent!(
        1202, MacosFile, full_file(), stored_full_file(header_of(1202)),
        required: 1,
        options: [
            process_id, image, signing_id, team_id, platform_binary, user_id, user,
            target_filename, previous_filename,
        ],
        lists: []
    );
    assert_each_field_may_be_absent!(
        1203, MacosNetwork, full_network(), stored_full_network(header_of(1203)),
        required: 2,
        options: [
            process_id, image, signing_id, team_id, platform_binary, user_id, user,
            via_process_id, via_image, protocol, initiated, local_ip, local_port, remote_ip,
            remote_port, remote_hostname, dns_query, dns_count, ended_at, bytes_in, bytes_out,
        ],
        lists: []
    );
    for kind in 1204..=1211 {
        // `event`, and `process`, whose fields are taken out below.
        assert_each_field_may_be_absent!(
            kind, MacosEvent, full_event(), stored_full_event(kind, header_of(kind)),
            required: 2,
            options: [submitter_image],
            lists: [fields]
        );
    }
}

#[test]
fn a_partly_filled_or_absent_process_leaves_its_missing_fields_absent() {
    macro_rules! without {
        ($($field:ident),* $(,)?) => {$(
            let mut body = full_event();
            body.process.as_mut().unwrap().$field = None;
            let mut stored = stored_full_event(1206, header_of(1206));
            stored.$field = None;
            assert_eq!(
                converted(1206, body.to_body().unwrap()),
                EndpointEvent::MacosEvent(Box::new(stored)),
                "without process.{}",
                stringify!($field)
            );
        )*};
    }
    without!(
        process_id,
        image,
        signing_id,
        team_id,
        platform_binary,
        user_id,
        user,
    );

    let stored = EndpointEvent::MacosEvent(Box::new(MacosEvent {
        process_id: None,
        image: None,
        signing_id: None,
        team_id: None,
        platform_binary: None,
        user_id: None,
        user: None,
        ..stored_full_event(1206, header_of(1206))
    }));
    for process in [None, Some(MacosProcess::default())] {
        let body = MacosEventBody {
            process,
            ..full_event()
        };
        assert_eq!(converted(1206, body.to_body().unwrap()), stored);
    }
}

// A body field's value, which is always optional.
#[expect(clippy::unnecessary_wraps)]
fn empty() -> Option<String> {
    Some(String::new())
}

#[test]
fn present_empty_false_and_zero_macos_exec_values_stay_present() {
    let body = MacosExecBody {
        process_id: Some(0),
        image: empty(),
        signing_id: empty(),
        team_id: empty(),
        platform_binary: Some(false),
        user_id: Some(0),
        user: empty(),
        command_line: empty(),
        args: Some(Vec::new()),
        args_truncated: Some(false),
        current_directory: empty(),
        script_path: empty(),
        tty: empty(),
        cdhash: empty(),
        sha256: empty(),
        quarantined: Some(false),
        previous_process_key: Some(Vec::new()),
        parent_process_key: Some(Vec::new()),
        parent_process_id: Some(0),
        parent_image: empty(),
        parent_command_line: empty(),
        responsible_process_key: Some(Vec::new()),
        responsible_image: empty(),
        action: String::new(),
    };
    assert_eq!(
        converted(1200, body.to_body().unwrap()),
        EndpointEvent::MacosProcessExec(Box::new(MacosProcessExec {
            action: String::new(),
            process_id: Some(0),
            image: empty(),
            signing_id: empty(),
            team_id: empty(),
            platform_binary: Some(false),
            user_id: Some(0),
            user: empty(),
            command_line: empty(),
            args: Vec::new(),
            args_truncated: Some(false),
            current_directory: empty(),
            script_path: empty(),
            tty: empty(),
            cdhash: empty(),
            sha256: empty(),
            quarantined: Some(false),
            previous_process_key: Some(Vec::new()),
            parent_process_key: Some(Vec::new()),
            parent_process_id: Some(0),
            parent_image: empty(),
            parent_command_line: empty(),
            responsible_process_key: Some(Vec::new()),
            responsible_image: empty(),
            endpoint: header_of(1200),
        }))
    );
}

#[test]
fn present_empty_false_and_zero_macos_exit_file_and_network_values_stay_present() {
    let body = MacosExitBody {
        exit_code: Some(0),
        signal: Some(0),
        ..full_exit()
    };
    assert_eq!(
        converted(1201, body.to_body().unwrap()),
        EndpointEvent::MacosProcessExit(Box::new(MacosProcessExit {
            exit_code: Some(0),
            signal: Some(0),
            ..stored_full_exit(header_of(1201))
        }))
    );

    let body = MacosFileBody {
        target_filename: empty(),
        previous_filename: empty(),
        ..full_file()
    };
    assert_eq!(
        converted(1202, body.to_body().unwrap()),
        EndpointEvent::MacosFile(Box::new(MacosFile {
            target_filename: empty(),
            previous_filename: empty(),
            ..stored_full_file(header_of(1202))
        }))
    );

    let body = MacosNetworkBody {
        flow_id: Uuid::nil(),
        via_process_id: Some(0),
        via_image: empty(),
        protocol: Some(0),
        initiated: Some(false),
        local_port: Some(0),
        remote_port: Some(0),
        remote_hostname: empty(),
        dns_query: empty(),
        dns_count: Some(0),
        ended_at: Some(ts(0)),
        bytes_in: Some(0),
        bytes_out: Some(0),
        ..full_network()
    };
    assert_eq!(
        converted(1203, body.to_body().unwrap()),
        EndpointEvent::MacosNetwork(Box::new(MacosNetwork {
            flow_id: Uuid::nil(),
            via_process_id: Some(0),
            via_image: empty(),
            protocol: Some(0),
            initiated: Some(false),
            local_port: Some(0),
            remote_port: Some(0),
            remote_hostname: empty(),
            dns_query: empty(),
            dns_count: Some(0),
            ended_at: Some(0),
            bytes_in: Some(0),
            bytes_out: Some(0),
            ..stored_full_network(header_of(1203))
        }))
    );
}

#[test]
fn present_empty_false_and_zero_macos_event_values_stay_present() {
    let body = MacosEventBody {
        event: String::new(),
        process: Some(MacosProcess {
            process_id: Some(0),
            image: empty(),
            signing_id: empty(),
            team_id: empty(),
            platform_binary: Some(false),
            user_id: Some(0),
            user: empty(),
        }),
        submitter_image: empty(),
        fields: Some(Vec::new()),
    };
    assert_eq!(
        converted(1211, body.to_body().unwrap()),
        EndpointEvent::MacosEvent(Box::new(MacosEvent {
            senta_kind: 1211,
            event: String::new(),
            process_id: Some(0),
            image: empty(),
            signing_id: empty(),
            team_id: empty(),
            platform_binary: Some(false),
            user_id: Some(0),
            user: empty(),
            submitter_image: empty(),
            fields: Vec::new(),
            endpoint: header_of(1211),
        }))
    );
}

#[test]
fn macos_network_and_exit_values_at_their_bounds_are_unchanged() {
    for ended_at in [i64::MIN, -1, i64::MAX] {
        let body = RawBody {
            ended_at: Some(i128::from(ended_at)),
            ..RawBody::required(1203)
        };
        let EndpointEvent::MacosNetwork(stored) = converted(1203, body.encode()) else {
            panic!("not a MacosNetwork")
        };
        assert_eq!(stored.ended_at, Some(ended_at));
    }
    for (local, remote) in [
        ("0.0.0.0", "255.255.255.255"),
        ("::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
        ("2001:db8::1", "192.0.2.1"),
        ("::ffff:192.0.2.1", "::1"),
    ] {
        let body = MacosNetworkBody {
            local_ip: Some(local.parse().unwrap()),
            remote_ip: Some(remote.parse().unwrap()),
            ..full_network()
        };
        assert_eq!(
            converted(1203, body.to_body().unwrap()),
            EndpointEvent::MacosNetwork(Box::new(MacosNetwork {
                local_ip: Some(local.parse().unwrap()),
                remote_ip: Some(remote.parse().unwrap()),
                ..stored_full_network(header_of(1203))
            }))
        );
    }
    for code in [i32::MIN, -1, i32::MAX] {
        let body = MacosExitBody {
            exit_code: Some(code),
            signal: Some(code),
            ..full_exit()
        };
        assert_eq!(
            converted(1201, body.to_body().unwrap()),
            EndpointEvent::MacosProcessExit(Box::new(MacosProcessExit {
                exit_code: Some(code),
                signal: Some(code),
                ..stored_full_exit(header_of(1201))
            }))
        );
    }
}

#[test]
fn a_macos_event_is_kept_under_any_kind() {
    for kind in 1204..=1211 {
        for event in ["mount", "sudo", "tcc_modify", "exec", "never heard of"] {
            let body = MacosEventBody {
                event: event.to_owned(),
                ..full_event()
            };
            assert_eq!(
                converted(kind, body.to_body().unwrap()),
                EndpointEvent::MacosEvent(Box::new(MacosEvent {
                    event: event.to_owned(),
                    ..stored_full_event(kind, header_of(kind))
                })),
                "{event} under kind {kind}"
            );
        }
    }
}

#[test]
fn macos_bodies_without_a_required_field_or_of_a_wrong_type_are_refused() {
    for (kind, _) in MACOS_KINDS {
        for (what, body) in invalid_bodies(kind) {
            assert!(
                matches!(
                    convert(macos_record(kind, body)),
                    Err(ConvertError::Body { kind: refused, .. }) if refused == kind
                ),
                "kind {kind}: {what}"
            );
        }
    }
}
