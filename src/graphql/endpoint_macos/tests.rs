use giganto_client::ingest::{
    log::{LogField, LogValue},
    macos::{MacosEvent, MacosFile, MacosNetwork, MacosProcessExec, MacosProcessExit},
};
use serde_json::{Value, json};

#[cfg(feature = "cluster")]
use crate::graphql::sysmon::tests::endpoint::assert_relayed_from_peer;
use crate::{
    comm::ingest::implement::EventFilter,
    datetime::DateTime,
    graphql::{
        RawEventFilter, TimeRange,
        endpoint_content::tests::put,
        endpoint_header::fixtures::{
            HEADER_SELECTION, full_header, full_header_graphql, sparse_header,
            sparse_header_graphql,
        },
        tests::TestSchema,
    },
    storage::Database,
};

const SENSOR: &str = "src 1";
const BASE: i64 = 1_700_000_100_000_000_000;

const PROCESS_EXEC_QUERY: &str = "endpointMacosProcessExecRawEvents";
const PROCESS_EXIT_QUERY: &str = "endpointMacosProcessExitRawEvents";
const FILE_QUERY: &str = "endpointMacosFileRawEvents";
const NETWORK_QUERY: &str = "endpointMacosNetworkRawEvents";
const EVENT_QUERY: &str = "endpointMacosEventRawEvents";
const QUERIES: [&str; 5] = [
    PROCESS_EXEC_QUERY,
    PROCESS_EXIT_QUERY,
    FILE_QUERY,
    NETWORK_QUERY,
    EVENT_QUERY,
];

const PROCESS_FIELDS: &str = "processId image signingId teamId platformBinary userId user";

fn fields(query: &str) -> String {
    let own = match query {
        PROCESS_EXEC_QUERY => {
            "action commandLine args argsTruncated currentDirectory scriptPath tty cdhash sha256 \
             quarantined previousProcessKey parentProcessKey parentProcessId parentImage \
             parentCommandLine responsibleProcessKey responsibleImage"
        }
        PROCESS_EXIT_QUERY => "action exitCode signal",
        FILE_QUERY => "action targetFilename previousFilename",
        NETWORK_QUERY => {
            "action flowId viaProcessId viaImage protocol initiated localIp localPort remoteIp \
             remotePort remoteHostname dnsQuery dnsCount endedAt bytesIn bytesOut"
        }
        EVENT_QUERY => "sentaKind event submitterImage fields { name text bytes }",
        _ => unreachable!("not a query for macOS endpoint records: {query}"),
    };
    format!("time {PROCESS_FIELDS} {own} {HEADER_SELECTION}")
}

/// Returns an execution with every field filled and one with only the required
/// ones and an unknown action.
pub(crate) fn process_exec_records() -> [MacosProcessExec; 2] {
    [
        MacosProcessExec {
            action: "exec".to_string(),
            process_id: Some(u32::MAX),
            image: Some("/bin/zsh".to_string()),
            signing_id: Some("com.apple.zsh".to_string()),
            team_id: Some("TEAM123456".to_string()),
            platform_binary: Some(true),
            user_id: Some(u32::MAX - 1),
            user: Some("root".to_string()),
            command_line: Some("zsh -c a b".to_string()),
            args: ["zsh", "-c", "a b", ""].map(ToString::to_string).to_vec(),
            args_truncated: Some(false),
            current_directory: Some("/tmp".to_string()),
            script_path: Some("/tmp/run.sh".to_string()),
            tty: Some("/dev/ttys001".to_string()),
            cdhash: Some("00FFcd".to_string()),
            sha256: Some("aBcDeF".to_string()),
            quarantined: Some(true),
            previous_process_key: Some(vec![0x00, 0xab]),
            parent_process_key: Some(vec![0x01, 0xcd]),
            parent_process_id: Some(1),
            parent_image: Some("/sbin/launchd".to_string()),
            parent_command_line: Some("launchd -s".to_string()),
            responsible_process_key: Some(vec![0x02, 0xef]),
            responsible_image: Some("/Applications/Terminal".to_string()),
            endpoint: full_header(),
        },
        MacosProcessExec {
            action: "future action".to_string(),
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
            endpoint: sparse_header(),
        },
    ]
}

/// Returns an exit with every field filled and one with only the required ones
/// and an unknown action.
pub(crate) fn process_exit_records() -> [MacosProcessExit; 2] {
    [
        MacosProcessExit {
            action: "exit".to_string(),
            process_id: Some(u32::MAX),
            image: Some("/bin/zsh".to_string()),
            signing_id: Some("com.apple.zsh".to_string()),
            team_id: Some("TEAM123456".to_string()),
            platform_binary: Some(false),
            user_id: Some(0),
            user: Some("root".to_string()),
            exit_code: Some(i32::MIN),
            signal: Some(9),
            endpoint: full_header(),
        },
        MacosProcessExit {
            action: "future action".to_string(),
            process_id: None,
            image: None,
            signing_id: None,
            team_id: None,
            platform_binary: None,
            user_id: None,
            user: None,
            exit_code: None,
            signal: None,
            endpoint: sparse_header(),
        },
    ]
}

/// Returns a rename with every field filled and a record with only the required
/// ones and an unknown action.
pub(crate) fn file_records() -> [MacosFile; 2] {
    [
        MacosFile {
            action: "rename".to_string(),
            process_id: Some(u32::MAX),
            image: Some("/bin/mv".to_string()),
            signing_id: Some("com.apple.mv".to_string()),
            team_id: Some("TEAM123456".to_string()),
            platform_binary: Some(true),
            user_id: Some(501),
            user: Some("user".to_string()),
            target_filename: Some("/tmp/new".to_string()),
            previous_filename: Some("/tmp/old".to_string()),
            endpoint: full_header(),
        },
        MacosFile {
            action: "future action".to_string(),
            process_id: None,
            image: None,
            signing_id: None,
            team_id: None,
            platform_binary: None,
            user_id: None,
            user: None,
            target_filename: None,
            previous_filename: None,
            endpoint: sparse_header(),
        },
    ]
}

/// Returns a flow end with every field filled and a record with only the
/// required ones and an unknown action.
pub(crate) fn network_records() -> [MacosNetwork; 2] {
    let flow_id = "ABCDEF01-2345-6789-ABCD-EF0123456789"
        .parse()
        .expect("valid UUID");
    [
        MacosNetwork {
            action: "disconnect".to_string(),
            flow_id,
            process_id: Some(u32::MAX),
            image: Some("/usr/bin/curl".to_string()),
            signing_id: Some("com.apple.curl".to_string()),
            team_id: Some("TEAM123456".to_string()),
            platform_binary: Some(true),
            user_id: Some(501),
            user: Some("user".to_string()),
            via_process_id: Some(u32::MAX - 1),
            via_image: Some("/usr/sbin/mDNSResponder".to_string()),
            protocol: Some(u8::MAX),
            initiated: Some(true),
            local_ip: Some("192.0.2.1".parse().expect("valid IP")),
            local_port: Some(u16::MAX),
            remote_ip: Some("2001:db8::1".parse().expect("valid IP")),
            remote_port: Some(443),
            remote_hostname: Some("www.example.com".to_string()),
            dns_query: Some("Www.Example.com".to_string()),
            dns_count: Some(u32::MAX),
            ended_at: Some(1_700_000_000_000_000_001),
            bytes_in: Some(u64::MAX),
            bytes_out: Some(u64::MAX - 1),
            endpoint: full_header(),
        },
        MacosNetwork {
            action: "future action".to_string(),
            flow_id,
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
            endpoint: sparse_header(),
        },
    ]
}

/// Returns a login with every field filled, one name of which repeats, and a
/// record with only the required ones, whose kind and event are unknown.
pub(crate) fn event_records() -> [MacosEvent; 2] {
    let field = |name: &str, value| LogField {
        name: name.to_string(),
        value,
    };
    [
        MacosEvent {
            senta_kind: 1205,
            event: "login".to_string(),
            process_id: Some(u32::MAX),
            image: Some("/usr/bin/login".to_string()),
            signing_id: Some("com.apple.login".to_string()),
            team_id: Some("TEAM123456".to_string()),
            platform_binary: Some(true),
            user_id: Some(0),
            user: Some("root".to_string()),
            submitter_image: Some("/usr/libexec/opendirectoryd".to_string()),
            fields: vec![
                field("zeta", LogValue::Text("first".to_string())),
                field("alpha", LogValue::Bytes(vec![0x00, 0x0f, 0xff])),
                field("zeta", LogValue::Text(String::new())),
            ],
            endpoint: full_header(),
        },
        MacosEvent {
            senta_kind: u16::MAX,
            event: "future event".to_string(),
            process_id: None,
            image: None,
            signing_id: None,
            team_id: None,
            platform_binary: None,
            user_id: None,
            user: None,
            submitter_image: None,
            fields: Vec::new(),
            endpoint: sparse_header(),
        },
    ]
}

/// Stores the two records of every kind for `sensor` at `BASE` and one
/// nanosecond later.
fn store_all(db: &Database, sensor: &str) {
    macro_rules! store {
        ($store:ident, $records:ident) => {
            for (at, record) in (BASE..).zip($records()) {
                put(&db.$store().unwrap(), sensor, at, &record);
            }
        };
    }
    store!(endpoint_macos_process_exec_store, process_exec_records);
    store!(endpoint_macos_process_exit_store, process_exit_records);
    store!(endpoint_macos_file_store, file_records);
    store!(endpoint_macos_network_store, network_records);
    store!(endpoint_macos_event_store, event_records);
}

fn time(at: i64) -> String {
    DateTime::from_timestamp_nanos(at).to_rfc3339()
}

fn request(name: &str, filter: &str, page: &str) -> String {
    format!(
        "{{ {name}(filter: {{ sensor: \"{SENSOR}\", {filter} }}, {page}) {{ \
         pageInfo {{ hasNextPage hasPreviousPage }} \
         edges {{ cursor node {{ {} }} }} }} }}",
        fields(name)
    )
}

async fn query(schema: &TestSchema, name: &str, filter: &str, page: &str) -> Value {
    let request = request(name, filter, page);
    let response = schema.execute(&request).await;
    assert!(
        response.errors.is_empty(),
        "{request}: {:?}",
        response.errors
    );
    response.data.into_json().unwrap()[name].clone()
}

fn nodes(result: &Value) -> Vec<Value> {
    result["edges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|edge| edge["node"].clone())
        .collect()
}

/// Asserts that `filter` selects exactly the records stored `expected`
/// nanoseconds after `BASE`, read in one page and one by one in both
/// directions.
async fn assert_selects(schema: &TestSchema, name: &str, filter: &str, expected: &[i64]) {
    let times = |result: &Value| -> Vec<Value> {
        nodes(result)
            .into_iter()
            .map(|node| node["time"].clone())
            .collect()
    };
    let expected: Vec<_> = expected
        .iter()
        .map(|offset| json!(time(BASE + offset)))
        .collect();
    let all = query(schema, name, filter, "first: 100").await;
    assert_eq!(times(&all), expected, "{name}, {filter}");

    for (size, cursor, more) in [
        ("first", "after", "hasNextPage"),
        ("last", "before", "hasPreviousPage"),
    ] {
        let mut read = Vec::new();
        let mut page = format!("{size}: 1");
        loop {
            let result = query(schema, name, filter, &page).await;
            read.extend(times(&result));
            if result["pageInfo"][more] == false {
                break;
            }
            page = format!("{size}: 1, {cursor}: {}", result["edges"][0]["cursor"]);
        }
        if size == "last" {
            read.reverse();
        }
        assert_eq!(read, expected, "{name}, {filter}, {size}");
    }
}

/// Returns the node of a record with only the required fields: `required` as
/// given, `lists` empty and every other field of the query `null`.
fn sparse_node(name: &str, required: &Value, lists: &[&str]) -> Value {
    let own = fields(name)
        .replace("fields { name text bytes }", "fields")
        .replace(HEADER_SELECTION, "");
    let mut node = json!({ "time": time(BASE + 1), "endpoint": sparse_header_graphql() });
    for field in own.split_whitespace().filter(|field| *field != "time") {
        node[field] = if lists.contains(&field) {
            json!([])
        } else {
            required[field].clone()
        };
    }
    node
}

#[tokio::test]
async fn queries_return_every_field_of_full_and_sparse_records() {
    let schema = TestSchema::new();
    store_all(&schema.db, SENSOR);
    let max = u32::MAX.to_string();

    let exec = json!({
        "time": time(BASE), "action": "exec", "processId": max, "image": "/bin/zsh",
        "signingId": "com.apple.zsh", "teamId": "TEAM123456", "platformBinary": true,
        "userId": (u32::MAX - 1).to_string(), "user": "root", "commandLine": "zsh -c a b",
        "args": ["zsh", "-c", "a b", ""], "argsTruncated": false, "currentDirectory": "/tmp",
        "scriptPath": "/tmp/run.sh", "tty": "/dev/ttys001", "cdhash": "00FFcd",
        "sha256": "aBcDeF", "quarantined": true, "previousProcessKey": "00ab",
        "parentProcessKey": "01cd", "parentProcessId": "1", "parentImage": "/sbin/launchd",
        "parentCommandLine": "launchd -s", "responsibleProcessKey": "02ef",
        "responsibleImage": "/Applications/Terminal", "endpoint": full_header_graphql(),
    });
    let exit = json!({
        "time": time(BASE), "action": "exit", "processId": max, "image": "/bin/zsh",
        "signingId": "com.apple.zsh", "teamId": "TEAM123456", "platformBinary": false,
        "userId": "0", "user": "root", "exitCode": i32::MIN, "signal": 9,
        "endpoint": full_header_graphql(),
    });
    let file = json!({
        "time": time(BASE), "action": "rename", "processId": max, "image": "/bin/mv",
        "signingId": "com.apple.mv", "teamId": "TEAM123456", "platformBinary": true,
        "userId": "501", "user": "user", "targetFilename": "/tmp/new",
        "previousFilename": "/tmp/old", "endpoint": full_header_graphql(),
    });
    let network = json!({
        "time": time(BASE), "action": "disconnect",
        "flowId": "abcdef01-2345-6789-abcd-ef0123456789", "processId": max,
        "image": "/usr/bin/curl", "signingId": "com.apple.curl", "teamId": "TEAM123456",
        "platformBinary": true, "userId": "501", "user": "user",
        "viaProcessId": (u32::MAX - 1).to_string(), "viaImage": "/usr/sbin/mDNSResponder",
        "protocol": 255, "initiated": true, "localIp": "192.0.2.1", "localPort": 65535,
        "remoteIp": "2001:db8::1", "remotePort": 443, "remoteHostname": "www.example.com",
        "dnsQuery": "Www.Example.com", "dnsCount": max,
        "endedAt": time(1_700_000_000_000_000_001), "bytesIn": u64::MAX.to_string(),
        "bytesOut": (u64::MAX - 1).to_string(), "endpoint": full_header_graphql(),
    });
    let event = json!({
        "time": time(BASE), "sentaKind": 1205, "event": "login", "processId": max,
        "image": "/usr/bin/login", "signingId": "com.apple.login", "teamId": "TEAM123456",
        "platformBinary": true, "userId": "0", "user": "root",
        "submitterImage": "/usr/libexec/opendirectoryd",
        "fields": [
            { "name": "zeta", "text": "first", "bytes": null },
            { "name": "alpha", "text": null, "bytes": "000fff" },
            { "name": "zeta", "text": "", "bytes": null },
        ],
        "endpoint": full_header_graphql(),
    });

    let action = json!({ "action": "future action" });
    for (name, full, required, lists) in [
        (PROCESS_EXEC_QUERY, exec, action.clone(), &["args"][..]),
        (PROCESS_EXIT_QUERY, exit, action.clone(), &[]),
        (FILE_QUERY, file, action.clone(), &[]),
        (
            NETWORK_QUERY,
            network,
            json!({
                "action": "future action",
                "flowId": "abcdef01-2345-6789-abcd-ef0123456789",
            }),
            &[],
        ),
        (
            EVENT_QUERY,
            event,
            json!({ "sentaKind": 65535, "event": "future event" }),
            &["fields"],
        ),
    ] {
        assert_eq!(
            nodes(&query(&schema, name, "", "first: 10").await),
            [full, sparse_node(name, &required, lists)],
            "{name}"
        );
    }
}

#[tokio::test]
async fn sensor_and_time_select_records_of_every_kind() {
    let schema = TestSchema::new();
    store_all(&schema.db, SENSOR);
    store_all(&schema.db, "src 10");
    let range = |start, end| {
        format!(
            "time: {{ start: \"{}\", end: \"{}\" }}",
            time(BASE + start),
            time(BASE + end)
        )
    };
    for name in QUERIES {
        assert_selects(&schema, name, "", &[0, 1]).await;
        assert_selects(&schema, name, &range(0, 1), &[0]).await;
        assert_selects(&schema, name, &range(1, 2), &[1]).await;
        assert_selects(&schema, name, &range(2, 3), &[]).await;
    }
}

#[tokio::test]
async fn process_exec_conditions_select_matching_records() {
    let schema = TestSchema::new();
    let store = schema.db.endpoint_macos_process_exec_store().unwrap();
    let [full, sparse] = process_exec_records();
    let record = |image: Option<&str>, sha256: Option<&str>| MacosProcessExec {
        image: image.map(ToString::to_string),
        sha256: sha256.map(ToString::to_string),
        ..sparse.clone()
    };
    for (at, record) in (BASE..).zip([
        full.clone(),
        sparse.clone(),
        record(Some("/bin/zsh"), None),
        record(Some("/bin/ZSH"), Some("ABCDEF")),
        record(None, Some("abcdef")),
        record(Some("/bin/zsh"), Some("abcdef")),
        record(Some("/bin/zsh"), Some("other")),
        record(Some(""), Some("")),
    ]) {
        put(&store, SENSOR, at, &record);
    }
    let range = format!(
        "time: {{ start: \"{}\", end: \"{}\" }}",
        time(BASE + 1),
        time(BASE + 6)
    );
    for (filter, expected) in [
        (r#"image: "/bin/zsh""#, &[0, 2, 5, 6][..]),
        (r#"image: "/bin""#, &[]),
        (r#"image: """#, &[7]),
        (r#"sha256: "AbCdEf""#, &[0, 3, 4, 5]),
        (r#"sha256: "abcde""#, &[]),
        (r#"image: "/bin/zsh", sha256: "ABCDEF""#, &[0, 5]),
        ("image: null, sha256: null", &[0, 1, 2, 3, 4, 5, 6, 7]),
    ] {
        assert_selects(&schema, PROCESS_EXEC_QUERY, filter, expected).await;
    }
    let filter = format!(r#"image: "/bin/zsh", sha256: "ABCDEF", {range}"#);
    assert_selects(&schema, PROCESS_EXEC_QUERY, &filter, &[5]).await;
}

#[tokio::test]
async fn file_condition_selects_matching_records() {
    let schema = TestSchema::new();
    let store = schema.db.endpoint_macos_file_store().unwrap();
    let [full, sparse] = file_records();
    let previous_name_only = MacosFile {
        previous_filename: Some("/tmp/new".to_string()),
        ..sparse.clone()
    };
    let other_case = MacosFile {
        target_filename: Some("/tmp/NEW".to_string()),
        ..sparse.clone()
    };
    for (at, record) in (BASE..).zip([
        full.clone(),
        sparse.clone(),
        previous_name_only,
        other_case,
        full.clone(),
    ]) {
        put(&store, SENSOR, at, &record);
    }
    for (filter, expected) in [
        (r#"targetFilename: "/tmp/new""#, &[0, 4][..]),
        (r#"targetFilename: "/tmp/NEW""#, &[3]),
        (r#"targetFilename: "/tmp""#, &[]),
        (r#"targetFilename: """#, &[]),
    ] {
        assert_selects(&schema, FILE_QUERY, filter, expected).await;
    }
}

#[tokio::test]
async fn network_conditions_select_matching_records() {
    let schema = TestSchema::new();
    let store = schema.db.endpoint_macos_network_store().unwrap();
    let [full, sparse] = network_records();
    let record = |ip: Option<&str>, port: Option<u16>, name: Option<&str>| MacosNetwork {
        remote_ip: ip.map(|ip| ip.parse().expect("valid IP")),
        remote_port: port,
        dns_query: name.map(ToString::to_string),
        ..sparse.clone()
    };
    for (at, record) in (BASE..).zip([
        full.clone(),
        sparse.clone(),
        record(Some("192.0.2.1"), Some(443), None),
        record(Some("2001:db8::1"), Some(0), Some("www.example.com")),
        record(Some("2001:db8::2"), Some(443), Some("WWW.EXAMPLE.COM")),
        record(None, Some(65535), Some("example.com")),
        full.clone(),
    ]) {
        put(&store, SENSOR, at, &record);
    }
    for (filter, expected) in [
        (r#"remoteIp: "2001:db8::1""#, &[0, 3, 6][..]),
        (r#"remoteIp: "2001:0DB8:0:0:0:0:0:0001""#, &[0, 3, 6]),
        (r#"remoteIp: "192.0.2.1""#, &[2]),
        (r#"remoteIp: "192.0.2.2""#, &[]),
        ("remotePort: 443", &[0, 2, 4, 6]),
        ("remotePort: 0", &[3]),
        ("remotePort: 65535", &[5]),
        ("remotePort: 65536", &[]),
        ("remotePort: 65979", &[]),
        ("remotePort: -1", &[]),
        (r#"dnsQuery: "www.EXAMPLE.com""#, &[0, 3, 4, 6]),
        (r#"dnsQuery: "example.com""#, &[5]),
        (r#"dnsQuery: "example""#, &[]),
        (
            r#"remoteIp: "2001:DB8::1", remotePort: 443, dnsQuery: "www.example.com""#,
            &[0, 6],
        ),
        (r#"remoteIp: "192.0.2.1", dnsQuery: "www.example.com""#, &[]),
    ] {
        assert_selects(&schema, NETWORK_QUERY, filter, expected).await;
    }
}

#[tokio::test]
async fn an_invalid_remote_ip_is_an_error() {
    let schema = TestSchema::new();
    for populated in [false, true] {
        if populated {
            store_all(&schema.db, SENSOR);
        }
        for address in ["", "www.example.com", "192.0.2", "192.0.2.1/32", "2001:db8"] {
            let request = request(
                NETWORK_QUERY,
                &format!("remoteIp: \"{address}\""),
                "first: 1",
            );
            let response = schema.execute(&request).await;
            assert_eq!(response.errors.len(), 1, "{address}: {response:?}");
        }
    }
}

#[tokio::test]
async fn event_conditions_select_matching_records() {
    let schema = TestSchema::new();
    let store = schema.db.endpoint_macos_event_store().unwrap();
    let [full, sparse] = event_records();
    let record = |senta_kind, event: &str| MacosEvent {
        senta_kind,
        event: event.to_string(),
        ..sparse.clone()
    };
    for (at, record) in (BASE..).zip([
        full.clone(),
        sparse.clone(),
        record(1204, "login"),
        record(1205, "logout"),
        record(0, "Login"),
        full.clone(),
    ]) {
        put(&store, SENSOR, at, &record);
    }
    for (filter, expected) in [
        ("sentaKind: 1205", &[0, 3, 5][..]),
        ("sentaKind: 0", &[4]),
        ("sentaKind: 65535", &[1]),
        ("sentaKind: 65536", &[]),
        ("sentaKind: 66741", &[]),
        ("sentaKind: -1", &[]),
        (r#"event: "login""#, &[0, 2, 5]),
        (r#"event: "future event""#, &[1]),
        (r#"event: "log""#, &[]),
        (r#"sentaKind: 1205, event: "login""#, &[0, 5]),
        (r#"sentaKind: 1204, event: "logout""#, &[]),
    ] {
        assert_selects(&schema, EVENT_QUERY, filter, expected).await;
    }
}

/// The records of kinds 1204 to 1211 the endpoint entry stores keep their
/// kind, by which the query finds each.
#[tokio::test]
async fn events_the_endpoint_entry_stored_are_found_by_their_kind() {
    let endpoint_id = uuid::Uuid::from_u128(1);
    let schema = TestSchema::new_with_ingest_sensors(&[&endpoint_id.to_string()]);
    crate::comm::endpoint::tests::deliver_one_record_per_macos_kind(
        &schema.db,
        endpoint_id,
        uuid::Uuid::from_u128(0x5a),
        BASE,
    )
    .await;
    // The records of kinds 1200 to 1203 come before.
    for (kind, at) in (1204..=1211).zip(BASE + 4..) {
        let response = schema
            .execute(&format!(
                "{{ {EVENT_QUERY}(filter: {{ sensor: \"{endpoint_id}\", sentaKind: {kind} }}, \
                 first: 10) {{ edges {{ node {{ time sentaKind event }} }} }} }}"
            ))
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(
            nodes(&response.data.into_json().unwrap()[EVENT_QUERY]),
            [json!({ "time": time(at), "sentaKind": kind, "event": "od_group_set" })]
        );
    }
}

#[tokio::test]
async fn invalid_paging_and_time_bounds_are_errors() {
    let schema = TestSchema::new();
    for name in QUERIES {
        for page in [
            "first: -1",
            "first: 1, last: 1",
            r#"after: "!", first: 1"#,
            r#"before: "!", first: 1"#,
        ] {
            let response = schema.execute(&request(name, "", page)).await;
            assert_eq!(response.errors.len(), 1, "{name}, {page}: {response:?}");
        }
        let filter = r#"time: { start: "1677-09-21T00:12:43.145224191Z" }"#;
        let response = schema.execute(&request(name, filter, "first: 1")).await;
        assert_eq!(response.errors.len(), 1, "{name}: {response:?}");
        assert!(response.errors[0].message.contains("time filter"));
    }
}

#[test]
fn records_have_only_endpoint_log_metadata() {
    let [exec, _] = process_exec_records();
    let [exit, _] = process_exit_records();
    let [file, _] = file_records();
    let [network, _] = network_records();
    let [event, _] = event_records();
    for (record, kind) in [
        (&exec as &dyn EventFilter, "endpoint macos process exec"),
        (&exit, "endpoint macos process exit"),
        (&file, "endpoint macos file"),
        (&network, "endpoint macos network"),
        (&event, "endpoint macos event"),
    ] {
        assert_eq!(record.data_type(), kind);
        assert_eq!(record.orig_addr(), None);
        assert_eq!(record.resp_addr(), None);
        assert_eq!(record.orig_port(), None);
        assert_eq!(record.resp_port(), None);
        assert_eq!(record.log_level(), None);
        assert_eq!(record.log_contents(), None);
        assert_eq!(record.agent_id(), None);
    }
}

#[test]
fn a_filter_without_conditions_matches_only_its_own_kind() {
    let sensor = || SENSOR.to_string();
    let time = || {
        Some(TimeRange {
            start: None,
            end: None,
        })
    };
    let [exec, _] = process_exec_records();
    let [exit, _] = process_exit_records();
    let [file, _] = file_records();
    let [network, _] = network_records();
    let [event, _] = event_records();
    macro_rules! assert_matches_only {
        ($filter:expr, $expected:expr) => {
            let filter = $filter;
            let matched = [
                filter.matches(&[], &exec),
                filter.matches(&[], &exit),
                filter.matches(&[], &file),
                filter.matches(&[], &network),
                filter.matches(&[], &event),
            ];
            assert_eq!(matched, $expected);
        };
    }

    assert_matches_only!(
        super::EndpointMacosProcessExecFilter {
            sensor: sensor(),
            time: time(),
            image: None,
            sha256: None,
        },
        [true, false, false, false, false]
    );
    assert_matches_only!(
        super::EndpointMacosProcessExitFilter {
            sensor: sensor(),
            time: time(),
        },
        [false, true, false, false, false]
    );
    assert_matches_only!(
        super::EndpointMacosFileFilter {
            sensor: sensor(),
            time: time(),
            target_filename: None,
        },
        [false, false, true, false, false]
    );
    assert_matches_only!(
        super::EndpointMacosNetworkFilter {
            sensor: sensor(),
            time: time(),
            remote_ip: None,
            remote_port: None,
            dns_query: None,
        },
        [false, false, false, true, false]
    );
    assert_matches_only!(
        super::EndpointMacosEventFilter {
            sensor: sensor(),
            time: time(),
            senta_kind: None,
            event: None,
        },
        [false, false, false, false, true]
    );
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn relays_carry_every_field() {
    let peer = TestSchema::new();
    store_all(&peer.db, SENSOR);
    for query in [
        "endpoint_macos_process_exec_raw_events",
        "endpoint_macos_process_exit_raw_events",
        "endpoint_macos_file_raw_events",
        "endpoint_macos_network_raw_events",
        "endpoint_macos_event_raw_events",
    ] {
        assert_eq!(assert_relayed_from_peer(&peer, query).await.len(), 2);
    }
}

/// The document a relaying node sends must ask for every field of the node, or
/// a field would be lost without an error.
#[cfg(feature = "cluster")]
#[test]
fn cluster_documents_select_every_field() {
    for (name, document) in CLUSTER_DOCUMENTS {
        let (selection, _) = document.split_once("fragment").expect("a header fragment");
        let selected: Vec<_> = selection.split_whitespace().collect();
        for field in fields(name)
            .replace(HEADER_SELECTION, "")
            .split_whitespace()
        {
            assert!(selected.contains(&field), "{name}: {field}");
        }
    }
}

#[cfg(feature = "cluster")]
const CLUSTER_DOCUMENTS: [(&str, &str); 5] = [
    (
        PROCESS_EXEC_QUERY,
        include_str!("../client/schema/endpoint_macos_process_exec_raw_events.graphql"),
    ),
    (
        PROCESS_EXIT_QUERY,
        include_str!("../client/schema/endpoint_macos_process_exit_raw_events.graphql"),
    ),
    (
        FILE_QUERY,
        include_str!("../client/schema/endpoint_macos_file_raw_events.graphql"),
    ),
    (
        NETWORK_QUERY,
        include_str!("../client/schema/endpoint_macos_network_raw_events.graphql"),
    ),
    (
        EVENT_QUERY,
        include_str!("../client/schema/endpoint_macos_event_raw_events.graphql"),
    ),
];

#[cfg(feature = "cluster")]
#[tokio::test]
async fn relays_forward_every_condition_and_paging_argument() {
    use async_graphql::{Request, Variables};

    const PEER_SENSOR: &str = "src 2";
    let peer = TestSchema::new_with_ingest_sensors(&[PEER_SENSOR]);
    store_all(&peer.db, PEER_SENSOR);
    let mut server = mockito::Server::new_async().await;
    let cluster = TestSchema::new_with_graphql_peer(server.socket_address().port());
    let conditions = [
        json!({ "image": "/bin/zsh", "sha256": "ABCDEF" }),
        json!({}),
        json!({ "targetFilename": "/tmp/new" }),
        json!({
            "remoteIp": "2001:DB8:0::1", "remotePort": 443, "dnsQuery": "www.example.com",
        }),
        json!({ "sentaKind": 1205, "event": "login" }),
    ];
    for ((name, document), mut filter) in CLUSTER_DOCUMENTS.into_iter().zip(conditions) {
        filter["sensor"] = json!(PEER_SENSOR);
        filter["time"] = json!({ "start": time(BASE - 1), "end": time(BASE + 2) });
        for (size, cursor, at) in [("first", "after", BASE - 1), ("last", "before", BASE + 1)] {
            let key = crate::storage::StorageKey::builder()
                .start_key(PEER_SENSOR)
                .end_key(at)
                .build();
            let mut variables = json!({
                "filter": filter, "after": null, "before": null, "first": null, "last": null,
            });
            variables[cursor] = json!(base64::Engine::encode(
                &crate::graphql::base64_engine,
                key.key()
            ));
            variables[size] = json!(1);
            let request =
                || Request::new(document).variables(Variables::from_json(variables.clone()));
            let expected = peer.schema.execute(request()).await;
            assert!(expected.errors.is_empty(), "{name}: {:?}", expected.errors);
            let expected = expected.data.into_json().unwrap();
            let selected = nodes(&expected[name]);
            assert_eq!(selected.len(), 1, "{name}, {size}");
            assert_eq!(selected[0]["time"], time(BASE), "{name}, {size}");
            let mock = server
                .mock("POST", "/graphql")
                .match_body(mockito::Matcher::PartialJson(
                    json!({ "variables": variables }),
                ))
                .with_status(200)
                .with_body(json!({ "data": expected }).to_string())
                .create_async()
                .await;
            let response = cluster.schema.execute(request()).await;
            assert!(response.errors.is_empty(), "{name}: {:?}", response.errors);
            assert_eq!(response.data.into_json().unwrap(), expected);
            mock.assert_async().await;
        }
    }
}
