//! The capture origin of every network record and the fields single records
//! gained with it, as GraphQL serves them. The export tests read the same
//! records through [`origin_cases`] and [`field_cases`].

use std::fmt::Display;

use giganto_client::ingest::network::{Dhcpv6, Llmnr, Mdns, Nbns, Ndp, Ssdp, TcpSyn};
use serde::Serialize;
use serde_json::{Value, json};

use super::{ndp::ndp_body, *};
use crate::{graphql::network::format_bytes, storage::Database};

const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HASH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const JA4: &str = "t13d1516h2_8daaf6152771_b186095e22b6";
/// 2023-11-14T22:13:20.123456789Z.
const OPERATION_TIME: i64 = 1_700_000_000_123_456_789;

/// The export protocols of the 28 network records.
const PROTOCOLS: [&str; 28] = [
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
    "arp",
    "tcp syn",
    "dhcpv6",
    "mdns",
    "llmnr",
    "nbns",
    "ssdp",
    "ndp",
];

/// Creates a schema that serves a sensor named after each protocol, so that
/// `networkRawEvents` can be asked for the records of one kind.
pub(crate) fn schema_with_protocol_sensors() -> TestSchema {
    TestSchema::new_with_ingest_sensors(&PROTOCOLS)
}

/// The stored records of one network record kind.
pub(crate) struct RecordCase {
    /// The query that pages through the kind.
    pub(crate) root: &'static str,
    /// The GraphQL type of the kind.
    pub(crate) kind: &'static str,
    /// The query document sent to cluster peers.
    #[cfg(feature = "cluster")]
    pub(super) document: &'static str,
    /// The export protocol, which is also the column family.
    pub(crate) protocol: &'static str,
    /// The sensor the records are stored under.
    pub(crate) sensor: String,
    /// The CSV export text of each record, in stored order.
    pub(crate) texts: Vec<String>,
}

/// The stored records of a kind that has fields of its own to check.
pub(crate) struct FieldCase {
    pub(crate) record: RecordCase,
    /// The GraphQL selection of the fields.
    pub(super) selection: &'static str,
    /// The GraphQL value of each record.
    pub(super) nodes: Vec<Value>,
    /// The JSON export value of each record.
    pub(crate) rows: Vec<Value>,
    /// The JSON keys of the fields in order, after the last key they follow.
    pub(crate) keys: Vec<&'static str>,
    /// The text columns of the fields in each record, up to the origin.
    pub(crate) columns: Vec<String>,
}

/// Stores `records` at consecutive nanoseconds from `timestamp` and returns
/// their CSV export texts.
fn store_records<T: Serialize + Display>(
    db: &Database,
    protocol: &str,
    sensor: &str,
    timestamp: i64,
    records: &[T],
) -> Vec<String> {
    for (record, time) in records.iter().zip(timestamp..) {
        let mut key = sensor.as_bytes().to_vec();
        key.push(0);
        key.extend_from_slice(&time.to_be_bytes());
        db.put_cf_for_test(protocol, &key, &bincode::serialize(record).unwrap())
            .unwrap();
    }
    records.iter().map(ToString::to_string).collect()
}

/// Stores the given records and describes how each kind is queried. Without a
/// sensor, each kind is stored under its own protocol name.
macro_rules! store_cases {
    ($db:expr, $sensor:expr, $timestamp:expr; $(
        $record:ident $root:literal $file:literal $protocol:literal: $records:expr;
    )+) => {
        vec![$({
            let sensor: String = $sensor.map_or($protocol, |sensor: &str| sensor).to_string();
            RecordCase {
                root: $root,
                kind: concat!(stringify!($record), "RawEvent"),
                #[cfg(feature = "cluster")]
                document: include_str!(concat!(
                    "../../client/schema/",
                    $file,
                    "_raw_events.graphql"
                )),
                protocol: $protocol,
                texts: store_records::<$record>($db, $protocol, &sensor, $timestamp, &$records),
                sensor,
            }
        }),+]
    };
}

/// Stores each of the 28 network records twice: with `capture_origin`, and with
/// an empty origin one nanosecond later.
pub(crate) fn origin_cases(db: &Database, sensor: Option<&str>, timestamp: i64) -> Vec<RecordCase> {
    macro_rules! origins {
        ($record:ident, $body:expr) => {
            [
                $record {
                    origin: capture_origin(),
                    ..$body
                },
                $record {
                    origin: CaptureOrigin::default(),
                    ..$body
                },
            ]
        };
    }
    let start = FIXED_TIME1_NANOS;
    let cases = store_cases!(db, sensor, timestamp;
        Conn "connRawEvents" "conn" "conn": origins!(Conn, create_conn_body(None, None, None, None));
        Dns "dnsRawEvents" "dns" "dns": origins!(Dns, dns_body());
        MalformedDns "malformedDnsRawEvents" "malformed_dns" "malformed_dns": origins!(MalformedDns, malformed_dns_body());
        Http "httpRawEvents" "http" "http": origins!(Http, http_body());
        Rdp "rdpRawEvents" "rdp" "rdp": origins!(Rdp, rdp_body());
        Smtp "smtpRawEvents" "smtp" "smtp": origins!(Smtp, smtp_body());
        Ntlm "ntlmRawEvents" "ntlm" "ntlm": origins!(Ntlm, ntlm_body());
        Kerberos "kerberosRawEvents" "kerberos" "kerberos": origins!(Kerberos, kerberos_body());
        Ssh "sshRawEvents" "ssh" "ssh": origins!(Ssh, ssh_body());
        DceRpc "dceRpcRawEvents" "dce_rpc" "dce rpc": origins!(DceRpc, dce_rpc_body());
        Ftp "ftpRawEvents" "ftp" "ftp": origins!(Ftp, ftp_body());
        Mqtt "mqttRawEvents" "mqtt" "mqtt": origins!(Mqtt, mqtt_body());
        Ldap "ldapRawEvents" "ldap" "ldap": origins!(Ldap, ldap_body());
        Tls "tlsRawEvents" "tls" "tls": origins!(Tls, tls_body());
        Smb "smbRawEvents" "smb" "smb": origins!(Smb, smb_body());
        Nfs "nfsRawEvents" "nfs" "nfs": origins!(Nfs, nfs_body());
        Bootp "bootpRawEvents" "bootp" "bootp": origins!(Bootp, bootp_body());
        Dhcp "dhcpRawEvents" "dhcp" "dhcp": origins!(Dhcp, dhcp_body());
        Radius "radiusRawEvents" "radius" "radius": origins!(Radius, radius_body());
        Icmp "icmpRawEvents" "icmp" "icmp": origins!(Icmp, icmp_body());
        Arp "arpRawEvents" "arp" "arp": origins!(Arp, arp_body(start));
        TcpSyn "tcpSynRawEvents" "tcp_syn" "tcp syn": origins!(TcpSyn, tcp_syn_body(start));
        Dhcpv6 "dhcpv6RawEvents" "dhcpv6" "dhcpv6": origins!(Dhcpv6, dhcpv6_body(start));
        Mdns "mdnsRawEvents" "mdns" "mdns": origins!(Mdns, mdns_body(start));
        Llmnr "llmnrRawEvents" "llmnr" "llmnr": origins!(Llmnr, llmnr_body(start));
        Nbns "nbnsRawEvents" "nbns" "nbns": origins!(Nbns, nbns_body(start));
        Ssdp "ssdpRawEvents" "ssdp" "ssdp": origins!(Ssdp, ssdp_body(start));
        Ndp "ndpRawEvents" "ndp" "ndp": origins!(Ndp, ndp_body(start));
    );
    assert!(cases.iter().map(|case| case.protocol).eq(PROTOCOLS));
    cases
}

/// Returns an `Http` record with three files, a hash missing at the first,
/// second and third of them in turn, and one without files.
fn http_records() -> [Http; 4] {
    let record = |filenames: &[&str], hashes: &[&str]| Http {
        filenames: filenames.iter().map(ToString::to_string).collect(),
        file_sha256: hashes.iter().map(ToString::to_string).collect(),
        ..http_body()
    };
    let files = ["one", "two", "three"];
    [
        record(&files, &["", HASH_A, HASH_B]),
        record(&files, &[HASH_A, "", HASH_B]),
        record(&files, &[HASH_A, HASH_B, ""]),
        record(&[], &[]),
    ]
}

/// A username with every character that a text form could trip over.
const LOGIN_USER: &str = "a,\"b\" 'c' (d),(e) 100%25\r\n\tx \u{d55c}\u{ae00}";

/// Returns `Ftp` records with several login attempts, none, one, and none but
/// some that were left out.
///
/// The first command of the first record has the characters the text form escapes
/// in each of the three elements that can hold them, and its second command has
/// the unknown values. Its attempts include one without a user, one without a
/// reply and one without either.
pub(super) fn ftp_records() -> [Ftp; 4] {
    let body = ftp_body();
    let unknown = body.commands[0].clone();
    let filled = FtpCommand {
        reply_msg: "50% (a,b)".to_string(),
        file: "%2C,(1).txt".to_string(),
        time: OPERATION_TIME,
        file_sha256: HASH_A.to_string(),
        user: "(u),%25".to_string(),
        ..unknown.clone()
    };
    let login = |time, user: &str, reply_code: &str| FtpLogin {
        time,
        user: user.to_string(),
        reply_code: reply_code.to_string(),
    };
    [
        Ftp {
            commands: vec![filled, unknown],
            logins: vec![
                login(OPERATION_TIME + 2, "alice", "530"),
                login(OPERATION_TIME, "", "230"),
                login(OPERATION_TIME + 3, "bob", ""),
                login(0, "", ""),
            ],
            omitted_logins: u64::MAX,
            ..body.clone()
        },
        body.clone(),
        Ftp {
            part: u32::MAX,
            logins: vec![login(OPERATION_TIME, LOGIN_USER, "4,(2)%")],
            omitted_logins: 1,
            ..body.clone()
        },
        Ftp {
            omitted_logins: 3,
            ..body
        },
    ]
}

/// The GraphQL values of `logins` and `omittedLogins` of each of `ftp_records`.
pub(super) fn ftp_login_nodes() -> [Value; 4] {
    [
        json!({
            "logins": [
                {"time": "2023-11-14T22:13:20.123456791Z", "user": "alice", "replyCode": "530"},
                {"time": "2023-11-14T22:13:20.123456789Z", "user": "", "replyCode": "230"},
                {"time": "2023-11-14T22:13:20.123456792Z", "user": "bob", "replyCode": ""},
                {"time": "1970-01-01T00:00:00Z", "user": "", "replyCode": ""}
            ],
            "omittedLogins": "18446744073709551615"
        }),
        json!({"logins": [], "omittedLogins": "0"}),
        json!({
            "logins": [{
                "time": "2023-11-14T22:13:20.123456789Z", "user": LOGIN_USER, "replyCode": "4,(2)%"
            }],
            "omittedLogins": "1"
        }),
        json!({"logins": [], "omittedLogins": "3"}),
    ]
}

fn radius_record() -> Radius {
    Radius {
        acct_session_time: Some(u32::MAX),
        acct_terminate_cause: Some(u32::MAX),
        framed_ipv6_addrs: vec!["2001:db8::1".parse().unwrap(), "::1".parse().unwrap()],
        framed_ipv6_prefixes: vec![
            ("2001:db8::".parse().unwrap(), 64),
            ("::".parse().unwrap(), 0),
        ],
        framed_interface_id: Some([0, 1, 2, 3, 0xab, 0xcd, 0xef, 0xff]),
        ..radius_body()
    }
}

/// Returns an `Smb` record with every field known and the integers without an
/// enumerated meaning at their maximum.
fn smb_record() -> Smb {
    Smb {
        command: 5,
        fid: std::array::from_fn(|index| u8::try_from(index).unwrap()),
        dialect: 0x0311,
        status: 0xc000_0022,
        session_id: u64::MAX,
        tree_id: u32::MAX,
        user: "user".to_string(),
        domain: "DOMAIN".to_string(),
        desired_access: u32::MAX,
        create_disposition: u32::MAX,
        create_action: 3,
        read_bytes: u64::MAX,
        write_bytes: u64::MAX,
        new_file_name: "renamed".to_string(),
        deleted: true,
        encrypted: true,
        continued: true,
        previous_session_id: u64::MAX,
        server_guid: std::array::from_fn(|index| 0xf0 + u8::try_from(index).unwrap()),
        ..smb_body()
    }
}

/// Stores the records that have new fields of their own, with the fields filled
/// and with their unknown values.
#[allow(clippy::too_many_lines)]
pub(crate) fn field_cases(db: &Database, sensor: Option<&str>, timestamp: i64) -> Vec<FieldCase> {
    let conn = create_conn_body(None, None, None, None);
    let records = store_cases!(db, sensor, timestamp;
        Conn "connRawEvents" "conn" "conn": [
            Conn {
                continued: true,
                orig_missed_bytes: u64::MAX,
                resp_missed_bytes: u64::MAX - 1,
                ..conn.clone()
            },
            conn,
        ];
        Tls "tlsRawEvents" "tls" "tls": [Tls { ja4: JA4.to_string(), ..tls_body() }, tls_body()];
        Http "httpRawEvents" "http" "http": http_records();
        Ftp "ftpRawEvents" "ftp" "ftp": ftp_records();
        Smtp "smtpRawEvents" "smtp" "smtp": [
            Smtp { message_sha256: HASH_A.to_string(), ..smtp_body() },
            smtp_body(),
        ];
        Ldap "ldapRawEvents" "ldap" "ldap": [
            Ldap { times: vec![OPERATION_TIME, OPERATION_TIME + 2], ..ldap_body() },
            ldap_body(),
        ];
        Radius "radiusRawEvents" "radius" "radius": [radius_record(), radius_body()];
        Dhcp "dhcpRawEvents" "dhcp" "dhcp": [
            Dhcp {
                option_codes: vec![53, 61, 57, 254, 53],
                max_msg_size: Some(u16::MAX),
                ..dhcp_body()
            },
            dhcp_body(),
        ];
        Smb "smbRawEvents" "smb" "smb": [
            smb_record(),
            Smb { command: u16::MAX, fid: [0; 16], ..smb_body() },
        ];
    );
    let zeros = "0".repeat(32);
    let fields = [
        (
            "continued origMissedBytes respMissedBytes",
            vec![
                json!({"continued": true, "origMissedBytes": "18446744073709551615", "respMissedBytes": "18446744073709551614"}),
                json!({"continued": false, "origMissedBytes": "0", "respMissedBytes": "0"}),
            ],
            vec![
                json!({"continued": true, "orig_missed_bytes": u64::MAX, "resp_missed_bytes": u64::MAX - 1}),
                json!({"continued": false, "orig_missed_bytes": 0, "resp_missed_bytes": 0}),
            ],
            vec![
                "resp_l2_bytes",
                "continued",
                "orig_missed_bytes",
                "resp_missed_bytes",
            ],
            vec![
                "true\t18446744073709551615\t18446744073709551614".to_string(),
                "false\t0\t0".to_string(),
            ],
        ),
        (
            "ja4",
            vec![json!({"ja4": JA4}), json!({"ja4": ""})],
            vec![json!({"ja4": JA4}), json!({"ja4": ""})],
            vec!["last_alert", "ja4"],
            vec![JA4.to_string(), "-".to_string()],
        ),
        {
            let files = ["one", "two", "three"];
            let hashes = [
                ["", HASH_A, HASH_B],
                [HASH_A, "", HASH_B],
                [HASH_A, HASH_B, ""],
            ];
            let mut nodes: Vec<_> = hashes
                .iter()
                .map(|hashes| json!({"filenames": files, "fileSha256": hashes}))
                .collect();
            nodes.push(json!({"filenames": [], "fileSha256": []}));
            let mut rows: Vec<_> = hashes
                .iter()
                .map(|hashes| json!({"filenames": files, "file_sha256": hashes}))
                .collect();
            rows.push(json!({"filenames": [], "file_sha256": []}));
            (
                "filenames fileSha256",
                nodes,
                rows,
                vec!["pragma", "file_sha256"],
                vec![
                    format!(",{HASH_A},{HASH_B}\t0"),
                    format!("{HASH_A},,{HASH_B}\t0"),
                    format!("{HASH_A},{HASH_B},\t0"),
                    "-\t0".to_string(),
                ],
            )
        },
        {
            // The second command of the first record, and the only one of the others.
            let node = json!({
                "replyMsg": "reply_message", "file": "ftp_file", "fileId": "1",
                "time": "1970-01-01T00:00:00Z", "fileSha256": "", "user": ""
            });
            let row = json!({
                "command": "command", "reply_code": "500", "reply_msg": "reply_message",
                "data_passive": false, "data_orig_addr": "192.168.4.76",
                "data_resp_addr": "31.3.245.133", "data_resp_port": 80, "file": "ftp_file",
                "file_size": 100, "file_id": "1", "time": 0, "file_sha256": "", "user": ""
            });
            let text = "(command,500,reply_message,false,192.168.4.76,31.3.245.133,80,\
                        ftp_file,100,1,1970-01-01T00:00:00+00:00,-,-)";
            let mut nodes = ftp_login_nodes().to_vec();
            for (index, record) in nodes.iter_mut().enumerate() {
                record["commands"] = json!([node]);
                if index == 0 {
                    record["commands"] = json!([
                        {
                            "replyMsg": "50% (a,b)", "file": "%2C,(1).txt", "fileId": "1",
                            "time": "2023-11-14T22:13:20.123456789Z", "fileSha256": HASH_A,
                            "user": "(u),%25"
                        },
                        node
                    ]);
                }
            }
            (
                "commands { replyMsg file fileId time fileSha256 user } \
                 logins { time user replyCode } omittedLogins",
                nodes,
                vec![
                    json!({
                        "commands": [
                            {
                                "command": "command", "reply_code": "500", "reply_msg": "50% (a,b)",
                                "data_passive": false, "data_orig_addr": "192.168.4.76",
                                "data_resp_addr": "31.3.245.133", "data_resp_port": 80,
                                "file": "%2C,(1).txt", "file_size": 100, "file_id": "1",
                                "time": OPERATION_TIME, "file_sha256": HASH_A, "user": "(u),%25"
                            },
                            row
                        ],
                        "logins": [
                            {"time": OPERATION_TIME + 2, "user": "alice", "reply_code": "530"},
                            {"time": OPERATION_TIME, "user": "", "reply_code": "230"},
                            {"time": OPERATION_TIME + 3, "user": "bob", "reply_code": ""},
                            {"time": 0, "user": "", "reply_code": ""}
                        ],
                        "omitted_logins": u64::MAX
                    }),
                    json!({"commands": [row], "logins": [], "omitted_logins": 0}),
                    json!({
                        "commands": [row],
                        "logins": [
                            {"time": OPERATION_TIME, "user": LOGIN_USER, "reply_code": "4,(2)%"}
                        ],
                        "omitted_logins": 1
                    }),
                    json!({"commands": [row], "logins": [], "omitted_logins": 3}),
                ],
                vec!["password", "commands", "logins", "omitted_logins"],
                vec![
                    format!(
                        "(command,500,50%25 %28a%2Cb%29,false,192.168.4.76,31.3.245.133,80,\
                         %252C%2C%281%29.txt,100,1,2023-11-14T22:13:20.123456789+00:00,{HASH_A},\
                         %28u%29%2C%2525),{text}\t1\t\
                         (2023-11-14T22:13:20.123456791+00:00,alice,530),\
                         (2023-11-14T22:13:20.123456789+00:00,-,230),\
                         (2023-11-14T22:13:20.123456792+00:00,bob,-),\
                         (1970-01-01T00:00:00+00:00,-,-)\t18446744073709551615"
                    ),
                    format!("{text}\t1\t-\t0"),
                    format!(
                        "{text}\t4294967295\t(2023-11-14T22:13:20.123456789+00:00,\
                         a%2C\"b\" 'c' %28d%29%2C%28e%29 100%2525   x \u{d55c}\u{ae00},\
                         4%2C%282%29%25)\t1"
                    ),
                    format!("{text}\t1\t-\t3"),
                ],
            )
        },
        (
            "messageSha256",
            vec![
                json!({"messageSha256": HASH_A}),
                json!({"messageSha256": ""}),
            ],
            vec![
                json!({"message_sha256": HASH_A}),
                json!({"message_sha256": ""}),
            ],
            vec!["state", "message_sha256"],
            vec![HASH_A.to_string(), "-".to_string()],
        ),
        (
            "times",
            vec![
                json!({"times": ["2023-11-14T22:13:20.123456789Z", "2023-11-14T22:13:20.123456791Z"]}),
                json!({"times": []}),
            ],
            vec![
                json!({"times": [OPERATION_TIME, OPERATION_TIME + 2]}),
                json!({"times": []}),
            ],
            vec!["argument", "times"],
            vec![
                "2023-11-14T22:13:20.123456789+00:00,2023-11-14T22:13:20.123456791+00:00\t0"
                    .to_string(),
                "-\t0".to_string(),
            ],
        ),
        (
            "acctSessionTime acctTerminateCause framedIpv6Addrs framedIpv6Prefixes framedInterfaceId",
            vec![
                json!({
                    "acctSessionTime": "4294967295", "acctTerminateCause": "4294967295",
                    "framedIpv6Addrs": ["2001:db8::1", "::1"],
                    "framedIpv6Prefixes": ["2001:db8::/64", "::/0"],
                    "framedInterfaceId": "00010203abcdefff"
                }),
                json!({
                    "acctSessionTime": null, "acctTerminateCause": null, "framedIpv6Addrs": [],
                    "framedIpv6Prefixes": [], "framedInterfaceId": null
                }),
            ],
            vec![
                json!({
                    "acct_session_time": u32::MAX, "acct_terminate_cause": u32::MAX,
                    "framed_ipv6_addrs": ["2001:db8::1", "::1"],
                    "framed_ipv6_prefixes": ["2001:db8::/64", "::/0"],
                    "framed_interface_id": "00010203abcdefff"
                }),
                json!({
                    "acct_session_time": null, "acct_terminate_cause": null,
                    "framed_ipv6_addrs": [], "framed_ipv6_prefixes": [],
                    "framed_interface_id": null
                }),
            ],
            vec![
                "acct_session_id",
                "acct_session_time",
                "acct_terminate_cause",
                "framed_ipv6_addrs",
                "framed_ipv6_prefixes",
                "framed_interface_id",
            ],
            vec![
                "4294967295\t4294967295\t2001:db8::1,::1\t2001:db8::/64,::/0\t00010203abcdefff"
                    .to_string(),
                "-\t-\t-\t-\t-".to_string(),
            ],
        ),
        (
            "optionCodes maxMsgSize",
            vec![
                json!({"optionCodes": [53, 61, 57, 254, 53], "maxMsgSize": 65535}),
                json!({"optionCodes": [], "maxMsgSize": null}),
            ],
            vec![
                json!({"option_codes": [53, 61, 57, 254, 53], "max_msg_size": 65535}),
                json!({"option_codes": [], "max_msg_size": null}),
            ],
            vec!["ip_ttl", "option_codes", "max_msg_size"],
            vec!["53,61,57,254,53\t65535".to_string(), "-\t-".to_string()],
        ),
        (
            "command fid dialect status sessionId treeId user domain desiredAccess \
             createDisposition createAction readBytes writeBytes newFileName deleted encrypted \
             continued previousSessionId serverGuid",
            vec![
                json!({
                    "command": 5, "fid": "000102030405060708090a0b0c0d0e0f", "dialect": 785,
                    "status": "3221225506", "sessionId": "18446744073709551615",
                    "treeId": "4294967295", "user": "user", "domain": "DOMAIN",
                    "desiredAccess": "4294967295", "createDisposition": "4294967295",
                    "createAction": "3", "readBytes": "18446744073709551615",
                    "writeBytes": "18446744073709551615", "newFileName": "renamed",
                    "deleted": true, "encrypted": true, "continued": true,
                    "previousSessionId": "18446744073709551615",
                    "serverGuid": "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
                }),
                json!({
                    "command": 65535, "fid": zeros, "dialect": 0, "status": "4294967295",
                    "sessionId": "0", "treeId": "0", "user": "", "domain": "",
                    "desiredAccess": "0", "createDisposition": "0", "createAction": "4294967295",
                    "readBytes": "0", "writeBytes": "0", "newFileName": "", "deleted": false,
                    "encrypted": false, "continued": false, "previousSessionId": "0",
                    "serverGuid": zeros
                }),
            ],
            vec![
                json!({
                    "command": 5, "fid": "000102030405060708090a0b0c0d0e0f", "dialect": 785,
                    "status": 3_221_225_506_u32, "session_id": u64::MAX, "tree_id": u32::MAX,
                    "user": "user", "domain": "DOMAIN", "desired_access": u32::MAX,
                    "create_disposition": u32::MAX, "create_action": 3, "read_bytes": u64::MAX,
                    "write_bytes": u64::MAX, "new_file_name": "renamed", "deleted": true,
                    "encrypted": true, "continued": true, "previous_session_id": u64::MAX,
                    "server_guid": "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
                }),
                json!({
                    "command": 65535, "fid": zeros, "dialect": 0, "status": u32::MAX,
                    "session_id": 0, "tree_id": 0, "user": "", "domain": "",
                    "desired_access": 0, "create_disposition": 0, "create_action": u32::MAX,
                    "read_bytes": 0, "write_bytes": 0, "new_file_name": "", "deleted": false,
                    "encrypted": false, "continued": false, "previous_session_id": 0,
                    "server_guid": zeros
                }),
            ],
            vec![
                "resource_type",
                "fid",
                "create_time",
                "access_time",
                "write_time",
                "change_time",
                "dialect",
                "status",
                "session_id",
                "tree_id",
                "user",
                "domain",
                "desired_access",
                "create_disposition",
                "create_action",
                "read_bytes",
                "write_bytes",
                "new_file_name",
                "deleted",
                "encrypted",
                "continued",
                "previous_session_id",
                "server_guid",
            ],
            vec![
                "785\t3221225506\t18446744073709551615\t4294967295\tuser\tDOMAIN\t4294967295\t\
                 4294967295\t3\t18446744073709551615\t18446744073709551615\trenamed\ttrue\ttrue\t\
                 true\t18446744073709551615\tf0f1f2f3f4f5f6f7f8f9fafbfcfdfeff\t18446744073709551615\t18446744073709551615\tfalse\t0\t0\t0"
                    .to_string(),
                format!(
                    "0\t4294967295\t0\t0\t-\t-\t0\t0\t4294967295\t0\t0\t-\tfalse\tfalse\tfalse\t0\t\
                     {zeros}\t18446744073709551615\t18446744073709551615\tfalse\t0\t0\t0"
                ),
            ],
        ),
    ];
    assert_eq!(records.len(), fields.len());
    records
        .into_iter()
        .zip(fields)
        .map(|(record, (selection, nodes, rows, keys, columns))| {
            for count in [nodes.len(), rows.len(), columns.len()] {
                assert_eq!(count, record.texts.len(), "{}", record.kind);
            }
            FieldCase {
                record,
                selection,
                nodes,
                rows,
                keys,
                columns,
            }
        })
        .collect()
}

/// Distinct, unknown and largest values of the SMB and SMB-pipe fields.
fn smb_pipe_cases(db: &Database, sensor: Option<&str>, timestamp: i64) -> Vec<FieldCase> {
    let mut cases = Vec::new();
    let smb = [
        Smb {
            min_write_offset: 17,
            set_file_size: 29,
            rename_replaces: true,
            create_options: 31,
            file_attributes: 37,
            server_flags: 41,
            ..smb_body()
        },
        smb_body(),
        Smb {
            min_write_offset: u64::MAX,
            set_file_size: u64::MAX,
            rename_replaces: true,
            create_options: u32::MAX,
            file_attributes: u32::MAX,
            server_flags: u32::MAX,
            ..smb_body()
        },
    ];
    let dce = [
        DceRpc {
            pipe: String::new(),
            omitted_contexts: 23,
            omitted_requests: 29,
            session_id: 43,
            fid: std::array::from_fn(|i| u8::try_from(i).unwrap()),
            server_guid: std::array::from_fn(|i| u8::try_from(i + 16).unwrap()),
            ..dce_rpc_body()
        },
        dce_rpc_body(),
        DceRpc {
            pipe: "host\t\"파이프".to_string(),
            omitted_contexts: u64::MAX,
            omitted_requests: u64::MAX,
            session_id: u64::MAX,
            fid: [255; 16],
            server_guid: [255; 16],
            ..dce_rpc_body()
        },
    ];
    let mut stored = store_cases!(db, sensor, timestamp;
        Smb "smbRawEvents" "smb" "smb": smb;
        DceRpc "dceRpcRawEvents" "dce_rpc" "dce rpc": dce;
    )
    .into_iter();
    let record = stored.next().unwrap();
    cases.push(FieldCase {
        columns: vec!["17\t29\ttrue\t31\t37\t41".into(),
            format!("{0}\t{0}\tfalse\t0\t0\t0", u64::MAX),
            format!("{0}\t{0}\ttrue\t{1}\t{1}\t{1}", u64::MAX, u32::MAX)],
        record,
        selection: "minWriteOffset setFileSize renameReplaces createOptions fileAttributes serverFlags",
        nodes: smb.iter().map(|r| json!({"minWriteOffset": r.min_write_offset.to_string(),
            "setFileSize": r.set_file_size.to_string(), "renameReplaces": r.rename_replaces,
            "createOptions": r.create_options.to_string(), "fileAttributes": r.file_attributes.to_string(),
            "serverFlags": r.server_flags.to_string()})).collect(),
        rows: smb.iter().map(|r| json!({"min_write_offset": r.min_write_offset,
            "set_file_size": r.set_file_size, "rename_replaces": r.rename_replaces,
            "create_options": r.create_options, "file_attributes": r.file_attributes,
            "server_flags": r.server_flags})).collect(),
        keys: vec!["server_guid", "min_write_offset", "set_file_size", "rename_replaces",
            "create_options", "file_attributes", "server_flags"],
    });
    let record = stored.next().unwrap();
    cases.push(FieldCase {
        columns: vec![
            "-\t43\t000102030405060708090a0b0c0d0e0f\t101112131415161718191a1b1c1d1e1f".into(),
            format!("-\t0\t{0}\t{0}", "0".repeat(32)),
            format!("host \"파이프\t{}\t{1}\t{1}", u64::MAX, "f".repeat(32)),
        ],
        record,
        selection: "pipe sessionId fid serverGuid",
        nodes: dce
            .iter()
            .map(|r| {
                json!({"pipe": r.pipe, "sessionId": r.session_id.to_string(),
            "fid": format_bytes(r.fid), "serverGuid": format_bytes(r.server_guid)})
            })
            .collect(),
        rows: dce
            .iter()
            .map(|r| {
                json!({"pipe": r.pipe, "session_id": r.session_id,
            "fid": format_bytes(r.fid), "server_guid": format_bytes(r.server_guid)})
            })
            .collect(),
        keys: vec![
            "omitted_requests",
            "pipe",
            "session_id",
            "fid",
            "server_guid",
        ],
    });
    cases
}

/// Stores part numbers and trailing omission counts at distinct, unknown and
/// maximum values. The text expectations also pin all preceding column positions.
pub(crate) fn part_and_omission_cases(
    db: &Database,
    sensor: Option<&str>,
    timestamp: i64,
) -> Vec<FieldCase> {
    let mut cases = Vec::new();
    macro_rules! case {
        ($record:ident $root:literal $file:literal $protocol:literal, $body:expr,
         $previous:literal; $( $field:ident $name:literal: $values:expr ),+) => {{
            let values = [$( $values ),+];
            let records: Vec<_> = (0..3).map(|index| $record {
                $( $field: $values[index], )+
                ..$body
            }).collect();
            let mut stored = store_cases!(db, sensor, timestamp;
                $record $root $file $protocol: records;
            );
            let record = stored.pop().unwrap();
            let mut keys = vec![$previous];
            keys.extend([$(stringify!($field)),+]);
            let mut nodes = Vec::new();
            let mut rows = Vec::new();
            let mut columns = Vec::new();
            for index in 0..3 {
                nodes.push(json!({ $( $name: $values[index].to_string() ),+ }));
                rows.push(json!({ $( stringify!($field): $values[index] ),+ }));
                columns.push(values.iter().map(|values| values[index].to_string())
                    .collect::<Vec<_>>().join("\t"));
            }
            // Every earlier column stays identical to the client's base record.
            let base = $body.to_string();
            let base_columns: Vec<_> = base.split('\t').collect();
            let prefix_len = base_columns.len() - 3 - values.len()
                - if $protocol == "ftp" { 2 } else if $protocol == "dce rpc" { 4 } else { 0 };
            for text in &record.texts {
                assert!(text.split('\t').take(prefix_len)
                    .eq(base_columns.iter().take(prefix_len).copied()), "{text}");
            }
            cases.push(FieldCase {
                record, selection: concat!($( $name, " " ),+), nodes, rows, keys, columns,
            });
        }};
    }
    case!(Http "httpRawEvents" "http" "http", http_body(), "file_sha256";
        omitted_files "omittedFiles": [17_u64, 0, u64::MAX]);
    case!(DceRpc "dceRpcRawEvents" "dce_rpc" "dce rpc", dce_rpc_body(), "request";
        omitted_contexts "omittedContexts": [23_u64, 0, u64::MAX],
        omitted_requests "omittedRequests": [29_u64, 0, u64::MAX]);
    case!(Ldap "ldapRawEvents" "ldap" "ldap", ldap_body(), "times";
        omitted_operations "omittedOperations": [31_u64, 0, u64::MAX]);
    case!(Mqtt "mqttRawEvents" "mqtt" "mqtt", mqtt_body(), "suback_reason";
        omitted_subscriptions "omittedSubscriptions": [37_u64, 0, u64::MAX]);
    case!(Nfs "nfsRawEvents" "nfs" "nfs", nfs_body(), "write_files";
        part "part": [41_u32, 1, u32::MAX]);
    case!(Ftp "ftpRawEvents" "ftp" "ftp", ftp_body(), "omitted_logins";
        part "part": [43_u32, 1, u32::MAX]);
    // FTP's client text puts part before logins; its JSON appends part after
    // the already exposed login fields.
    let ftp = cases.last_mut().unwrap();
    ftp.columns = [43_u32, 1, u32::MAX]
        .map(|part| format!("{part}\t-\t0"))
        .to_vec();
    for added in smb_pipe_cases(db, sensor, timestamp) {
        if added.record.protocol == "dce rpc" {
            let existing = cases
                .iter_mut()
                .find(|case| case.record.protocol == "dce rpc")
                .unwrap();
            existing.record = added.record;
            existing.selection = "omittedContexts omittedRequests pipe sessionId fid serverGuid";
            for (old, new) in existing.nodes.iter_mut().zip(added.nodes) {
                old.as_object_mut()
                    .unwrap()
                    .extend(new.as_object().unwrap().clone());
            }
            for (old, new) in existing.rows.iter_mut().zip(added.rows) {
                old.as_object_mut()
                    .unwrap()
                    .extend(new.as_object().unwrap().clone());
            }
            for (old, new) in existing.columns.iter_mut().zip(added.columns) {
                old.push('\t');
                old.push_str(&new);
            }
            existing.keys.extend(added.keys.into_iter().skip(1));
        } else {
            cases.push(added);
        }
    }
    cases
}

#[tokio::test]
async fn part_numbers_and_omission_counts_are_returned_unchanged() {
    let schema = schema_with_protocol_sensors();
    for case in part_and_omission_cases(&schema.db, None, FIXED_TIME1_NANOS) {
        assert_nodes(&schema, &case.record, case.selection, &case.nodes).await;
    }
}

#[tokio::test]
async fn ftp_address_and_port_query_returns_all_parts() {
    let schema = schema_with_protocol_sensors();
    let records = [1, 2, 3].map(|part| Ftp { part, ..ftp_body() });
    store_records(&schema.db, "ftp", "ftp", FIXED_TIME1_NANOS, &records);
    for root in ["ftpRawEvents", "networkRawEvents"] {
        let selection = if root == "ftpRawEvents" {
            "part"
        } else {
            "... on FtpRawEvent { part }"
        };
        let data = arp_query(&schema, &format!(r#"{{
            {root}(filter: {{sensor: "ftp", origAddr: {{start: "192.168.4.76", end: "192.168.4.77"}},
                respAddr: {{start: "31.3.245.133", end: "31.3.245.134"}},
                origPort: {{start: 46378, end: 46379}}, respPort: {{start: 80, end: 81}} }}) {{
                edges {{ node {{ {selection} }} }}
            }}
        }}"#)).await;
        let parts: Vec<_> = data[root]["edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| edge["node"]["part"].clone())
            .collect();
        assert_eq!(parts, vec![json!("1"), json!("2"), json!("3")]);
    }
}

/// Returns the GraphQL origin of the two records `origin_cases` stores.
fn origin_nodes() -> Vec<Value> {
    vec![
        json!({"inputPort": "0000:3b:00.0", "channelVlan": 100, "vlan": 0}),
        json!({"inputPort": "", "channelVlan": null, "vlan": null}),
    ]
}

/// Asserts that the kind's own query and `networkRawEvents` return `expected`.
async fn assert_nodes(schema: &TestSchema, case: &RecordCase, selection: &str, expected: &[Value]) {
    for (root, selection) in [
        (case.root, selection.to_string()),
        (
            "networkRawEvents",
            format!("... on {} {{ {selection} }}", case.kind),
        ),
    ] {
        let data = arp_query(
            schema,
            &format!(
                r#"{{ {root}(filter: {{ sensor: "{}" }}) {{ edges {{ node {{ {selection} }} }} }} }}"#,
                case.sensor
            ),
        )
        .await;
        let nodes: Vec<_> = data[root]["edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| edge["node"].clone())
            .collect();
        assert_eq!(nodes, expected, "{root} {}", case.kind);
    }
}

#[tokio::test]
async fn every_network_record_serves_its_origin() {
    let schema = schema_with_protocol_sensors();
    for case in origin_cases(&schema.db, None, FIXED_TIME1_NANOS) {
        assert_nodes(
            &schema,
            &case,
            "inputPort channelVlan vlan",
            &origin_nodes(),
        )
        .await;
    }
}

#[tokio::test]
async fn network_records_serve_their_new_fields() {
    let schema = schema_with_protocol_sensors();
    for case in field_cases(&schema.db, None, FIXED_TIME1_NANOS) {
        assert_nodes(&schema, &case.record, case.selection, &case.nodes).await;
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn new_network_fields_have_the_documented_types() {
    let schema = schema_with_protocol_sensors();
    let origin = [
        ("inputPort", "String!"),
        ("channelVlan", "Int"),
        ("vlan", "Int"),
    ];
    let cases = origin_cases(&schema.db, None, FIXED_TIME1_NANOS);
    let mut expected: Vec<(&str, Vec<(&str, &str)>)> = cases
        .iter()
        .map(|case| (case.kind, origin.to_vec()))
        .collect();
    expected.extend([
        (
            "ConnRawEvent",
            vec![
                ("continued", "Boolean!"),
                ("origMissedBytes", "StringNumberU64!"),
                ("respMissedBytes", "StringNumberU64!"),
            ],
        ),
        ("TlsRawEvent", vec![("ja4", "String!")]),
        (
            "HttpRawEvent",
            vec![
                ("fileSha256", "[String!]!"),
                ("omittedFiles", "StringNumberU64!"),
            ],
        ),
        ("NfsRawEvent", vec![("part", "StringNumberU32!")]),
        (
            "DceRpcRawEvent",
            vec![
                ("omittedContexts", "StringNumberU64!"),
                ("omittedRequests", "StringNumberU64!"),
                ("pipe", "String!"),
                ("sessionId", "StringNumberU64!"),
                ("fid", "String!"),
                ("serverGuid", "String!"),
            ],
        ),
        (
            "MqttRawEvent",
            vec![("omittedSubscriptions", "StringNumberU64!")],
        ),
        (
            "FtpRawEvent",
            vec![
                ("logins", "[FtpLogin!]!"),
                ("omittedLogins", "StringNumberU64!"),
                ("part", "StringNumberU32!"),
            ],
        ),
        (
            "FtpLogin",
            vec![
                ("time", "DateTime!"),
                ("user", "String!"),
                ("replyCode", "String!"),
            ],
        ),
        (
            "FtpCommandRawEvent",
            vec![
                ("time", "DateTime!"),
                ("fileSha256", "String!"),
                ("user", "String!"),
            ],
        ),
        ("SmtpRawEvent", vec![("messageSha256", "String!")]),
        (
            "LdapRawEvent",
            vec![
                ("times", "[DateTime!]!"),
                ("omittedOperations", "StringNumberU64!"),
            ],
        ),
        (
            "RadiusRawEvent",
            vec![
                ("acctSessionTime", "StringNumberU32"),
                ("acctTerminateCause", "StringNumberU32"),
                ("framedIpv6Addrs", "[String!]!"),
                ("framedIpv6Prefixes", "[String!]!"),
                ("framedInterfaceId", "String"),
            ],
        ),
        (
            "DhcpRawEvent",
            vec![("optionCodes", "[Int!]!"), ("maxMsgSize", "Int")],
        ),
        (
            "SmbRawEvent",
            vec![
                ("command", "Int!"),
                ("fid", "String!"),
                ("dialect", "Int!"),
                ("status", "StringNumberU32!"),
                ("sessionId", "StringNumberU64!"),
                ("treeId", "StringNumberU32!"),
                ("user", "String!"),
                ("domain", "String!"),
                ("desiredAccess", "StringNumberU32!"),
                ("createDisposition", "StringNumberU32!"),
                ("createAction", "StringNumberU32!"),
                ("readBytes", "StringNumberU64!"),
                ("writeBytes", "StringNumberU64!"),
                ("newFileName", "String!"),
                ("deleted", "Boolean!"),
                ("encrypted", "Boolean!"),
                ("continued", "Boolean!"),
                ("previousSessionId", "StringNumberU64!"),
                ("minWriteOffset", "StringNumberU64!"),
                ("setFileSize", "StringNumberU64!"),
                ("renameReplaces", "Boolean!"),
                ("createOptions", "StringNumberU32!"),
                ("fileAttributes", "StringNumberU32!"),
                ("serverFlags", "StringNumberU32!"),
                ("serverGuid", "String!"),
            ],
        ),
    ]);
    let sdl = schema.schema.sdl();
    for (kind, fields) in expected {
        let start = sdl.find(&format!("type {kind} {{")).expect(kind);
        let body = &sdl[start..];
        let body = &body[..body.find("\n}").unwrap()];
        for (name, graphql_type) in fields {
            assert!(
                body.lines()
                    .any(|line| line.trim() == format!("{name}: {graphql_type}")),
                "{kind}.{name}: {graphql_type} missing"
            );
        }
    }
}

/// Asserts that `actual` has every key and element of `expected`.
#[cfg(feature = "cluster")]
fn assert_contains(actual: &Value, expected: &Value, context: &str) {
    match (actual, expected) {
        (Value::Object(actual), Value::Object(expected)) => {
            for (key, value) in expected {
                assert_contains(&actual[key], value, &format!("{context}.{key}"));
            }
        }
        (Value::Array(actual), Value::Array(expected)) => {
            assert_eq!(actual.len(), expected.len(), "{context}");
            for (actual, expected) in actual.iter().zip(expected) {
                assert_contains(actual, expected, context);
            }
        }
        _ => assert_eq!(actual, expected, "{context}"),
    }
}

/// The documents sent to a peer select every new field, and the relay returns
/// what the peer answered.
#[cfg(feature = "cluster")]
#[tokio::test]
async fn relayed_queries_return_the_new_fields() {
    use async_graphql::{Request, Variables};

    const SENSOR: &str = "src 2";

    let local = TestSchema::new_with_ingest_sensors(&[SENSOR]);
    let mut cases: Vec<(RecordCase, Vec<Value>)> =
        origin_cases(&local.db, Some(SENSOR), FIXED_TIME1_NANOS)
            .into_iter()
            .map(|case| (case, origin_nodes()))
            .collect();
    for field_case in field_cases(&local.db, Some(SENSOR), FIXED_TIME1_NANOS + 10) {
        let (_, nodes) = cases
            .iter_mut()
            .find(|(case, _)| case.kind == field_case.record.kind)
            .unwrap();
        nodes.extend(field_case.nodes);
    }

    for field_case in part_and_omission_cases(&local.db, Some(SENSOR), FIXED_TIME1_NANOS + 30) {
        let (_, nodes) = cases
            .iter_mut()
            .find(|(case, _)| case.kind == field_case.record.kind)
            .unwrap();
        nodes.extend(field_case.nodes);
    }

    let mut peer_server = mockito::Server::new_async().await;
    let peer = TestSchema::new_with_graphql_peer(peer_server.socket_address().port());
    let kinds = cases.iter().map(|(case, _)| (case.root, case.document));
    let union = (
        "networkRawEvents",
        include_str!("../../client/schema/network_raw_events.graphql"),
    );
    for (root, document) in kinds.chain([union]) {
        let request = || {
            Request::new(document).variables(Variables::from_json(
                json!({"filter": {"sensor": SENSOR}, "first": 100}),
            ))
        };
        let answered = local.schema.execute(request()).await;
        assert!(answered.errors.is_empty(), "{root}: {:?}", answered.errors);
        let answered = answered.data.into_json().unwrap();
        let mock = peer_server
            .mock("POST", "/graphql")
            .with_status(200)
            .with_body(json!({"data": answered}).to_string())
            .create_async()
            .await;
        let relayed = peer.schema.execute(request()).await;
        assert!(relayed.errors.is_empty(), "{root}: {:?}", relayed.errors);
        let relayed = relayed.data.into_json().unwrap();
        assert_eq!(relayed, answered, "{root}");
        mock.assert_async().await;
        mock.remove_async().await;

        let edges = relayed[root]["edges"].as_array().unwrap();
        for (case, expected) in &cases {
            if root != "networkRawEvents" && root != case.root {
                continue;
            }
            let nodes: Vec<_> = edges
                .iter()
                .map(|edge| &edge["node"])
                .filter(|node| {
                    node.get("__typename")
                        .is_none_or(|kind| kind.as_str() == Some(case.kind))
                })
                .collect();
            assert_eq!(nodes.len(), expected.len(), "{root} {}", case.kind);
            for (node, expected) in nodes.into_iter().zip(expected) {
                assert_contains(node, expected, case.kind);
            }
        }
    }
}
