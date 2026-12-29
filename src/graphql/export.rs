#[cfg(test)]
mod tests;

use std::{
    borrow::Cow,
    fmt::Display,
    fs::{self, File, OpenOptions},
    io::Write,
    net::IpAddr,
    path::{Path, PathBuf},
};
#[cfg(test)]
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

use anyhow::{Context as _, anyhow};
use async_graphql::{Context, InputObject, Object, Result};
use giganto_client::{
    RawEventKind,
    ingest::{
        endpoint::EndpointHeader,
        host_state::{HostState, HostStateError, HostStateKind, rows_to_json},
        log::{
            Amsi, AuditRecord, Auditd, Etw, EventData, Journald, Log, LogField, LogValue, OpLog,
            SecuLog, WindowsEventLog,
        },
        macos::{MacosEvent, MacosFile, MacosNetwork, MacosProcessExec, MacosProcessExit},
        netflow::{Netflow5, Netflow9},
        network::{
            Arp, Bootp, CaptureOrigin, Conn, DceRpc, Dhcp, Dhcpv6, Dns, DnsEdns, DnsResourceRecord,
            Ftp, Http, Icmp, Kerberos, Ldap, Llmnr, MalformedDns, Mdns, Mqtt, Nbns, Ndp, Nfs, Ntlm,
            Qclass, Qtype, Radius, Rdp, Smb, Smtp, Ssdp, Ssh, TcpSyn, Tls,
        },
        statistics::{ChannelStatistics, Statistics},
        sysmon::{
            CreateRemoteThread, DnsEvent, DriverLoad, FileCreate, FileCreateStreamHash,
            FileCreationTimeChanged, FileDelete, FileDeleteDetected, ImageLoaded,
            NetworkConnection, PipeEvent, ProcessAccess, ProcessCreate, ProcessTampering,
            ProcessTerminated, RawAccessRead, RegistryKeyValueRename, RegistryObjectAddDel,
            RegistryValueSet, SysmonConfigChange, SysmonError, SysmonServiceStateChange,
        },
        timeseries::PeriodicTimeSeries,
    },
};
#[cfg(feature = "cluster")]
use graphql_client::GraphQLQuery;
use serde::{Serialize, de::DeserializeOwned};
#[cfg(test)]
use tokio::sync::Notify;
use tracing::{error, info, warn};

use super::{
    IpRange, NodeName, PortRange, RawEventFilter, TIMESTAMP_SIZE, TimeRange, check_address,
    check_agent_id, check_port,
    endpoint_header::to_hex,
    netflow::{millis_to_secs, tcp_flags},
    network::{format_ipv6_prefixes, format_mac},
};
use crate::datetime::DateTime;
#[cfg(feature = "cluster")]
use crate::graphql::client::{
    cluster::impl_from_giganto_range_structs_for_graphql_client,
    derives::{Export as Exports, export as exports},
};
use crate::{
    cancellation::TaskTracker,
    comm::ingest::implement::EventFilter,
    graphql::events_in_cluster,
    storage::{
        Database, Direction, KeyExtractor, RawEventStore, StorageKey, TimestampKeyExtractor,
    },
};

const ADDRESS_PROTOCOL: [&str; 29] = [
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
    "arp",
    "tcp syn",
    "dhcpv6",
    "mdns",
    "llmnr",
    "nbns",
    "ssdp",
    "ndp",
    "radius",
    "icmp",
    "network connect",
];
const SYSMON_EVENT_TYPES: [&str; 22] = [
    "process create",
    "file create time",
    "process terminate",
    "image load",
    "file create",
    "network connect",
    "registry value set",
    "registry key rename",
    "file create stream hash",
    "pipe event",
    "dns query",
    "file delete",
    "process tamper",
    "file delete detected",
    "driver load",
    "sysmon service state change",
    "sysmon config change",
    "sysmon error",
    "create remote thread",
    "raw access read",
    "process access",
    "registry object add del",
];
const LOG_EVENT_TYPES: [&str; 2] = ["log", "secu log"];

#[cfg(test)]
static EXPORT_TEST_CONTROLS: OnceLock<Mutex<HashMap<PathBuf, Arc<ExportTestControl>>>> =
    OnceLock::new();

/// A test-only gate for holding an accepted export inside its tracked task.
#[cfg(test)]
pub(crate) struct ExportTestControl {
    pub(crate) started: Notify,
    pub(crate) release: Notify,
    pub(crate) finished: Arc<AtomicBool>,
}

#[cfg(test)]
impl ExportTestControl {
    pub(crate) fn new() -> Self {
        Self {
            started: Notify::new(),
            release: Notify::new(),
            finished: Arc::new(AtomicBool::new(false)),
        }
    }
}

/// Keeps one test control installed until the owning test iteration ends.
#[cfg(test)]
pub(crate) struct ExportTestControlRegistration {
    destination: PathBuf,
    control: Arc<ExportTestControl>,
}

#[cfg(test)]
impl Drop for ExportTestControlRegistration {
    fn drop(&mut self) {
        let mut controls = export_test_controls().lock().expect("lock");
        if controls
            .get(&self.destination)
            .is_some_and(|control| Arc::ptr_eq(control, &self.control))
        {
            controls.remove(&self.destination);
        }
    }
}

#[cfg(test)]
pub(crate) fn register_export_test_control(
    destination: &Path,
    control: Arc<ExportTestControl>,
) -> ExportTestControlRegistration {
    export_test_controls()
        .lock()
        .expect("lock")
        .insert(destination.to_path_buf(), Arc::clone(&control));
    ExportTestControlRegistration {
        destination: destination.to_path_buf(),
        control,
    }
}

#[cfg(test)]
fn export_test_controls() -> &'static Mutex<HashMap<PathBuf, Arc<ExportTestControl>>> {
    EXPORT_TEST_CONTROLS.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(test)]
struct ExportTestFinishedGuard(Arc<AtomicBool>);

#[cfg(test)]
impl Drop for ExportTestFinishedGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[derive(Default)]
pub(super) struct ExportQuery;

#[derive(Serialize, Debug)]
struct ConnJsonOutput {
    time: String,
    sensor: String,
    orig_addr: String,
    orig_port: u16,
    resp_addr: String,
    resp_port: u16,
    proto: u8,
    conn_state: String,
    start_time: i64,
    duration: i64,
    service: String,
    orig_bytes: u64,
    resp_bytes: u64,
    orig_pkts: u64,
    resp_pkts: u64,
    orig_l2_bytes: u64,
    resp_l2_bytes: u64,
    continued: bool,
    orig_missed_bytes: u64,
    resp_missed_bytes: u64,
    #[serde(flatten)]
    origin: CaptureOrigin,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Serialize, Debug)]
struct DnsJsonOutput {
    time: String,
    sensor: String,
    orig_addr: String,
    orig_port: u16,
    resp_addr: String,
    resp_port: u16,
    proto: u8,
    start_time: i64,
    duration: i64,
    orig_pkts: u64,
    resp_pkts: u64,
    orig_l2_bytes: u64,
    resp_l2_bytes: u64,
    query: String,
    trans_id: u16,
    rtt: i64,
    qclass: String,
    qtype: String,
    rcode: u16,
    aa_flag: bool,
    tc_flag: bool,
    rd_flag: bool,
    ra_flag: bool,
    ad_flag: bool,
    cd_flag: bool,
    answers: Vec<DnsResourceRecord>,
    authorities: Vec<DnsResourceRecord>,
    additionals: Vec<DnsResourceRecord>,
    edns: Option<DnsEdns>,
    #[serde(flatten)]
    origin: CaptureOrigin,
}

#[derive(Serialize, Debug)]
struct MalformedDnsJsonOutput {
    time: String,
    sensor: String,
    orig_addr: String,
    orig_port: u16,
    resp_addr: String,
    resp_port: u16,
    proto: u8,
    start_time: i64,
    duration: i64,
    orig_pkts: u64,
    resp_pkts: u64,
    orig_l2_bytes: u64,
    resp_l2_bytes: u64,
    trans_id: u16,
    flags: u16,
    question_count: u16,
    answer_count: u16,
    authority_count: u16,
    additional_count: u16,
    query_count: u32,
    resp_count: u32,
    query_bytes: u64,
    resp_bytes: u64,
    query_body: Vec<Vec<u8>>,
    resp_body: Vec<Vec<u8>>,
    #[serde(flatten)]
    origin: CaptureOrigin,
}

#[derive(Serialize, Debug)]
struct HttpJsonOutput {
    time: String,
    sensor: String,
    orig_addr: String,
    orig_port: u16,
    resp_addr: String,
    resp_port: u16,
    proto: u8,
    start_time: i64,
    duration: i64,
    orig_pkts: u64,
    resp_pkts: u64,
    orig_l2_bytes: u64,
    resp_l2_bytes: u64,
    method: String,
    host: String,
    uri: String,
    referer: String,
    version: String,
    user_agent: String,
    request_len: usize,
    response_len: usize,
    status_code: u16,
    status_msg: String,
    username: String,
    password: String,
    cookie: String,
    content_encoding: String,
    content_type: String,
    cache_control: String,
    filenames: Vec<String>,
    mime_types: Vec<String>,
    body: Vec<u8>,
    state: String,
    request_header_names: Vec<String>,
    accept: String,
    connection: String,
    accept_encoding: String,
    accept_language: String,
    pragma: String,
    file_sha256: Vec<String>,
    omitted_files: u64,
    #[serde(flatten)]
    origin: CaptureOrigin,
}

#[derive(Serialize, Debug)]
struct RdpJsonOutput {
    time: String,
    sensor: String,
    orig_addr: String,
    orig_port: u16,
    resp_addr: String,
    resp_port: u16,
    proto: u8,
    start_time: i64,
    duration: i64,
    orig_pkts: u64,
    resp_pkts: u64,
    orig_l2_bytes: u64,
    resp_l2_bytes: u64,
    cookie: String,
    #[serde(flatten)]
    origin: CaptureOrigin,
}

#[derive(Serialize, Debug)]
struct SmtpJsonOutput {
    time: String,
    sensor: String,
    orig_addr: String,
    orig_port: u16,
    resp_addr: String,
    resp_port: u16,
    proto: u8,
    start_time: i64,
    duration: i64,
    orig_pkts: u64,
    resp_pkts: u64,
    orig_l2_bytes: u64,
    resp_l2_bytes: u64,
    mailfrom: String,
    date: String,
    from: String,
    to: String,
    subject: String,
    agent: String,
    state: String,
    message_sha256: String,
    #[serde(flatten)]
    origin: CaptureOrigin,
}

#[derive(Serialize, Debug)]
struct NtlmJsonOutput {
    time: String,
    sensor: String,
    orig_addr: String,
    orig_port: u16,
    resp_addr: String,
    resp_port: u16,
    proto: u8,
    start_time: i64,
    duration: i64,
    orig_pkts: u64,
    resp_pkts: u64,
    orig_l2_bytes: u64,
    resp_l2_bytes: u64,
    username: String,
    hostname: String,
    domainname: String,
    success: String,
    protocol: String,
    #[serde(flatten)]
    origin: CaptureOrigin,
}

#[derive(Serialize, Debug)]
struct KerberosJsonOutput {
    time: String,
    sensor: String,
    orig_addr: String,
    orig_port: u16,
    resp_addr: String,
    resp_port: u16,
    proto: u8,
    start_time: i64,
    duration: i64,
    orig_pkts: u64,
    resp_pkts: u64,
    orig_l2_bytes: u64,
    resp_l2_bytes: u64,
    client_time: i64,
    server_time: i64,
    error_code: u32,
    client_realm: String,
    cname_type: u8,
    cname: Vec<String>,
    realm: String,
    sname_type: u8,
    sname: Vec<String>,
    msg_type: u8,
    preauth: u8,
    req_etypes: Vec<i32>,
    enc_part_etype: Option<i32>,
    ticket_etype: Option<i32>,
    #[serde(flatten)]
    origin: CaptureOrigin,
}

#[derive(Serialize, Debug)]
struct SshJsonOutput {
    time: String,
    sensor: String,
    orig_addr: String,
    orig_port: u16,
    resp_addr: String,
    resp_port: u16,
    proto: u8,
    start_time: i64,
    duration: i64,
    orig_pkts: u64,
    resp_pkts: u64,
    orig_l2_bytes: u64,
    resp_l2_bytes: u64,
    client: String,
    server: String,
    cipher_alg: String,
    mac_alg: String,
    compression_alg: String,
    kex_alg: String,
    host_key_alg: String,
    hassh_algorithms: String,
    hassh: String,
    hassh_server_algorithms: String,
    hassh_server: String,
    client_shka: String,
    server_shka: String,
    #[serde(flatten)]
    origin: CaptureOrigin,
}

#[derive(Serialize, Debug)]
struct DceRpcContextJsonOutput {
    id: u16,
    abstract_syntax: String,
    abstract_major: u16,
    abstract_minor: u16,
    transfer_syntax: String,
    transfer_major: u16,
    transfer_minor: u16,
    acceptance: u16,
    reason: u16,
}

#[derive(Serialize, Debug)]
struct DceRpcJsonOutput {
    time: String,
    sensor: String,
    orig_addr: String,
    orig_port: u16,
    resp_addr: String,
    resp_port: u16,
    proto: u8,
    start_time: i64,
    duration: i64,
    orig_pkts: u64,
    resp_pkts: u64,
    orig_l2_bytes: u64,
    resp_l2_bytes: u64,
    context: Vec<DceRpcContextJsonOutput>,
    request: Vec<String>,
    omitted_contexts: u64,
    omitted_requests: u64,
    pipe: String,
    session_id: u64,
    fid: String,
    server_guid: String,
    #[serde(flatten)]
    origin: CaptureOrigin,
}

#[derive(Serialize, Debug)]
struct FtpCommandJsonOutput {
    command: String,
    reply_code: String,
    reply_msg: String,
    data_passive: bool,
    data_orig_addr: String,
    data_resp_addr: String,
    data_resp_port: u16,
    file: String,
    file_size: u64,
    file_id: String,
    time: i64,
    file_sha256: String,
    user: String,
}

#[derive(Serialize, Debug)]
struct FtpLoginJsonOutput {
    time: i64,
    user: String,
    reply_code: String,
}

#[derive(Serialize, Debug)]
struct FtpJsonOutput {
    time: String,
    sensor: String,
    orig_addr: String,
    orig_port: u16,
    resp_addr: String,
    resp_port: u16,
    proto: u8,
    start_time: i64,
    duration: i64,
    orig_pkts: u64,
    resp_pkts: u64,
    orig_l2_bytes: u64,
    resp_l2_bytes: u64,
    user: String,
    password: String,
    commands: Vec<FtpCommandJsonOutput>,
    logins: Vec<FtpLoginJsonOutput>,
    omitted_logins: u64,
    part: u32,
    #[serde(flatten)]
    origin: CaptureOrigin,
}

#[derive(Serialize, Debug)]
struct MqttJsonOutput {
    time: String,
    sensor: String,
    orig_addr: String,
    orig_port: u16,
    resp_addr: String,
    resp_port: u16,
    proto: u8,
    start_time: i64,
    duration: i64,
    orig_pkts: u64,
    resp_pkts: u64,
    orig_l2_bytes: u64,
    resp_l2_bytes: u64,
    protocol: String,
    version: u8,
    client_id: String,
    connack_reason: u8,
    subscribe: Vec<String>,
    suback_reason: Vec<String>,
    omitted_subscriptions: u64,
    #[serde(flatten)]
    origin: CaptureOrigin,
}

#[derive(Serialize, Debug)]
struct LdapJsonOutput {
    time: String,
    sensor: String,
    orig_addr: String,
    orig_port: u16,
    resp_addr: String,
    resp_port: u16,
    proto: u8,
    start_time: i64,
    duration: i64,
    orig_pkts: u64,
    resp_pkts: u64,
    orig_l2_bytes: u64,
    resp_l2_bytes: u64,
    message_id: u32,
    version: u8,
    opcode: Vec<String>,
    result: Vec<String>,
    diagnostic_message: Vec<String>,
    object: Vec<String>,
    argument: Vec<String>,
    times: Vec<i64>,
    omitted_operations: u64,
    #[serde(flatten)]
    origin: CaptureOrigin,
}

#[derive(Serialize, Debug)]
struct TlsJsonOutput {
    time: String,
    sensor: String,
    orig_addr: String,
    orig_port: u16,
    resp_addr: String,
    resp_port: u16,
    proto: u8,
    start_time: i64,
    duration: i64,
    orig_pkts: u64,
    resp_pkts: u64,
    orig_l2_bytes: u64,
    resp_l2_bytes: u64,
    server_name: String,
    alpn_protocol: String,
    ja3: String,
    version: String,
    client_cipher_suites: Vec<u16>,
    client_extensions: Vec<u16>,
    cipher: u16,
    extensions: Vec<u16>,
    ja3s: String,
    serial: String,
    subject_country: String,
    subject_org_name: String,
    subject_common_name: String,
    validity_not_before: i64,
    validity_not_after: i64,
    subject_alt_name: String,
    issuer_country: String,
    issuer_org_name: String,
    issuer_org_unit_name: String,
    issuer_common_name: String,
    last_alert: u8,
    ja4: String,
    #[serde(flatten)]
    origin: CaptureOrigin,
}

#[derive(Serialize, Debug)]
// The SMB record carries independent protocol flags as separate booleans.
#[allow(clippy::struct_excessive_bools)]
struct SmbJsonOutput {
    time: String,
    sensor: String,
    orig_addr: String,
    orig_port: u16,
    resp_addr: String,
    resp_port: u16,
    proto: u8,
    start_time: i64,
    duration: i64,
    orig_pkts: u64,
    resp_pkts: u64,
    orig_l2_bytes: u64,
    resp_l2_bytes: u64,
    command: u16,
    path: String,
    service: String,
    file_name: String,
    file_size: u64,
    resource_type: u16,
    fid: String,
    create_time: i64,
    access_time: i64,
    write_time: i64,
    change_time: i64,
    dialect: u16,
    status: u32,
    session_id: u64,
    tree_id: u32,
    user: String,
    domain: String,
    desired_access: u32,
    create_disposition: u32,
    create_action: u32,
    read_bytes: u64,
    write_bytes: u64,
    new_file_name: String,
    deleted: bool,
    encrypted: bool,
    continued: bool,
    previous_session_id: u64,
    server_guid: String,
    min_write_offset: u64,
    set_file_size: u64,
    rename_replaces: bool,
    create_options: u32,
    file_attributes: u32,
    server_flags: u32,
    #[serde(flatten)]
    origin: CaptureOrigin,
}

#[derive(Serialize, Debug)]
struct NfsJsonOutput {
    time: String,
    sensor: String,
    orig_addr: String,
    orig_port: u16,
    resp_addr: String,
    resp_port: u16,
    proto: u8,
    start_time: i64,
    duration: i64,
    orig_pkts: u64,
    resp_pkts: u64,
    orig_l2_bytes: u64,
    resp_l2_bytes: u64,
    read_files: Vec<String>,
    write_files: Vec<String>,
    part: u32,
    #[serde(flatten)]
    origin: CaptureOrigin,
}

#[derive(Serialize, Debug)]
struct BootpJsonOutput {
    time: String,
    sensor: String,
    orig_addr: String,
    orig_port: u16,
    resp_addr: String,
    resp_port: u16,
    proto: u8,
    start_time: i64,
    duration: i64,
    orig_pkts: u64,
    resp_pkts: u64,
    orig_l2_bytes: u64,
    resp_l2_bytes: u64,
    op: u8,
    htype: u8,
    hops: u8,
    xid: u32,
    ciaddr: String,
    yiaddr: String,
    siaddr: String,
    giaddr: String,
    chaddr: Vec<u8>,
    sname: String,
    file: String,
    #[serde(flatten)]
    origin: CaptureOrigin,
}

#[derive(Serialize, Debug)]
struct DhcpJsonOutput {
    time: String,
    sensor: String,
    orig_addr: String,
    orig_port: u16,
    resp_addr: String,
    resp_port: u16,
    proto: u8,
    start_time: i64,
    duration: i64,
    orig_pkts: u64,
    resp_pkts: u64,
    orig_l2_bytes: u64,
    resp_l2_bytes: u64,
    msg_type: u8,
    ciaddr: String,
    yiaddr: String,
    siaddr: String,
    giaddr: String,
    subnet_mask: String,
    router: Vec<String>,
    domain_name_server: Vec<String>,
    req_ip_addr: String,
    lease_time: u32,
    server_id: String,
    param_req_list: Vec<u8>,
    message: String,
    renewal_time: u32,
    rebinding_time: u32,
    class_id: Vec<u8>,
    client_id_type: u8,
    client_id: Vec<u8>,
    options: Vec<(u8, Vec<u8>)>,
    xid: u32,
    chaddr: Vec<u8>,
    src_mac: Option<[u8; 6]>,
    op: u8,
    htype: u8,
    hops: u8,
    flags: u16,
    sname: String,
    file: String,
    ip_ttl: Option<u8>,
    option_codes: Vec<u8>,
    max_msg_size: Option<u16>,
    #[serde(flatten)]
    origin: CaptureOrigin,
}

#[derive(Serialize, Debug)]
struct TcpSynJsonOutput {
    time: String,
    sensor: String,
    orig_addr: String,
    orig_port: u16,
    resp_addr: String,
    resp_port: u16,
    start_time: i64,
    eth_src_mac: Option<String>,
    eth_dst_mac: Option<String>,
    ip_ttl: u8,
    df: bool,
    tcp_flags: u8,
    window: u16,
    window_scale: Option<u8>,
    mss: Option<u16>,
    options: Vec<u8>,
    #[serde(flatten)]
    origin: CaptureOrigin,
}

#[derive(Serialize, Debug)]
struct MdnsJsonOutput {
    time: String,
    sensor: String,
    orig_addr: String,
    orig_port: u16,
    resp_addr: String,
    resp_port: u16,
    start_time: i64,
    eth_src_mac: Option<String>,
    trans_id: u16,
    flags: u16,
    questions: Vec<giganto_client::ingest::network::DnsQuestion>,
    answers: Vec<giganto_client::ingest::network::DnsResourceRecord>,
    authorities: Vec<giganto_client::ingest::network::DnsResourceRecord>,
    additionals: Vec<giganto_client::ingest::network::DnsResourceRecord>,
    edns: Option<giganto_client::ingest::network::DnsEdns>,
    #[serde(flatten)]
    origin: CaptureOrigin,
}

#[derive(Serialize, Debug)]
struct NbnsJsonOutput {
    time: String,
    sensor: String,
    orig_addr: String,
    orig_port: u16,
    resp_addr: String,
    resp_port: u16,
    start_time: i64,
    eth_src_mac: Option<String>,
    trans_id: u16,
    flags: u16,
    questions: Vec<giganto_client::ingest::network::NbnsQuestion>,
    answers: Vec<giganto_client::ingest::network::NbnsResourceRecord>,
    authorities: Vec<giganto_client::ingest::network::NbnsResourceRecord>,
    additionals: Vec<giganto_client::ingest::network::NbnsResourceRecord>,
    #[serde(flatten)]
    origin: CaptureOrigin,
}

#[derive(Serialize, Debug)]
struct SsdpJsonOutput {
    time: String,
    sensor: String,
    orig_addr: String,
    orig_port: u16,
    resp_addr: String,
    resp_port: u16,
    start_time: i64,
    eth_src_mac: Option<String>,
    start_line: String,
    headers: Vec<giganto_client::ingest::network::SsdpHeader>,
    #[serde(flatten)]
    origin: CaptureOrigin,
}

#[derive(Serialize, Debug)]
struct NdpJsonOutput {
    time: String,
    sensor: String,
    orig_addr: String,
    resp_addr: String,
    start_time: i64,
    eth_src_mac: Option<String>,
    eth_dst_mac: Option<String>,
    icmp_type: u8,
    icmp_code: u8,
    hop_limit: u8,
    target_addr: Option<String>,
    link_addr: Option<String>,
    flags: u8,
    router_lifetime: Option<u16>,
    prefixes: Vec<giganto_client::ingest::network::NdpPrefix>,
    dns_servers: Vec<String>,
    mtu: Option<u32>,
    #[serde(flatten)]
    origin: CaptureOrigin,
}

#[derive(Serialize, Debug)]
struct LlmnrJsonOutput {
    time: String,
    sensor: String,
    orig_addr: String,
    orig_port: u16,
    resp_addr: String,
    resp_port: u16,
    start_time: i64,
    eth_src_mac: Option<String>,
    trans_id: u16,
    flags: u16,
    questions: Vec<giganto_client::ingest::network::DnsQuestion>,
    answers: Vec<giganto_client::ingest::network::DnsResourceRecord>,
    authorities: Vec<giganto_client::ingest::network::DnsResourceRecord>,
    additionals: Vec<giganto_client::ingest::network::DnsResourceRecord>,
    edns: Option<giganto_client::ingest::network::DnsEdns>,
    #[serde(flatten)]
    origin: CaptureOrigin,
}

#[derive(Serialize, Debug)]
struct Dhcpv6JsonOutput {
    time: String,
    sensor: String,
    orig_addr: String,
    orig_port: u16,
    resp_addr: String,
    resp_port: u16,
    start_time: i64,
    eth_src_mac: Option<String>,
    relays: Vec<giganto_client::ingest::network::Dhcpv6Relay>,
    msg_type: u8,
    transaction_id: u32,
    client_duid: Vec<u8>,
    server_duid: Vec<u8>,
    ia_na: Vec<giganto_client::ingest::network::Dhcpv6Ia>,
    ia_pd: Vec<giganto_client::ingest::network::Dhcpv6IaPd>,
    status: Option<giganto_client::ingest::network::Dhcpv6Status>,
    options: Vec<giganto_client::ingest::network::Dhcpv6Option>,
    #[serde(flatten)]
    origin: CaptureOrigin,
}

#[derive(Serialize, Debug)]
struct ArpJsonOutput {
    time: String,
    sensor: String,
    start_time: i64,
    op: u16,
    sender_mac: String,
    sender_ip: String,
    target_mac: String,
    target_ip: String,
    eth_src_mac: Option<String>,
    eth_dst_mac: Option<String>,
    gratuitous: bool,
    #[serde(flatten)]
    origin: CaptureOrigin,
}

#[derive(Serialize, Debug)]
struct RadiusJsonOutput {
    time: String,
    sensor: String,
    orig_addr: String,
    orig_port: u16,
    resp_addr: String,
    resp_port: u16,
    proto: u8,
    start_time: i64,
    duration: i64,
    orig_pkts: u64,
    resp_pkts: u64,
    orig_l2_bytes: u64,
    resp_l2_bytes: u64,
    id: u8,
    code: u8,
    resp_code: u8,
    auth: String,
    resp_auth: String,
    user_name: Vec<u8>,
    user_passwd: Vec<u8>,
    chap_passwd: Vec<u8>,
    nas_ip: String,
    nas_port: u32,
    state: Vec<u8>,
    nas_id: Vec<u8>,
    nas_port_type: u32,
    message: String,
    acct_status_type: u32,
    framed_ip: String,
    calling_station_id: Vec<u8>,
    called_station_id: Vec<u8>,
    nas_port_id: Vec<u8>,
    acct_session_id: Vec<u8>,
    acct_session_time: Option<u32>,
    acct_terminate_cause: Option<u32>,
    framed_ipv6_addrs: Vec<String>,
    framed_ipv6_prefixes: Vec<String>,
    framed_interface_id: Option<String>,
    #[serde(flatten)]
    origin: CaptureOrigin,
}

#[derive(Serialize, Debug)]
struct IcmpJsonOutput {
    time: String,
    sensor: String,
    orig_addr: String,
    resp_addr: String,
    proto: u8,
    start_time: i64,
    duration: i64,
    orig_pkts: u64,
    resp_pkts: u64,
    orig_l2_bytes: u64,
    resp_l2_bytes: u64,
    icmp_type: u8,
    icmp_code: u8,
    id: u16,
    seq_num: u16,
    data_len: u16,
    payload: Vec<u8>,
    #[serde(flatten)]
    origin: CaptureOrigin,
}

#[derive(Serialize, Debug)]
struct LogJsonOutput {
    time: String,
    sensor: String,
    kind: String,
    log: String,
}

#[derive(Serialize, Debug)]
struct TimeSeriesJsonOutput {
    start: String,
    id: String,
    data: Vec<f64>,
}

#[derive(Serialize, Debug)]
struct OpLogJsonOutput {
    time: String,
    sensor: String,
    service_name: String,
    level: String,
    contents: String,
}

#[derive(Serialize, Debug)]
struct SecuLogJsonOutput {
    time: String,
    sensor: String,
    kind: String,
    orig_addr: String,
    orig_port: String,
    resp_addr: String,
    resp_port: String,
    proto: String,
    contents: String,
}

#[derive(Serialize, Debug)]
struct StatisticsJsonOutput {
    time: String,
    sensor: String,
    core: u32,
    period: u16,
    stats: Vec<(RawEventKind, u64, u64)>,
    channels: Vec<ChannelStatistics>,
}

#[derive(Serialize, Debug)]
struct ProcessCreateJsonOutput {
    time: String,
    sensor: String,
    agent_name: String,
    agent_id: String,
    process_guid: String,
    process_id: u32,
    image: String,
    file_version: String,
    description: String,
    product: String,
    company: String,
    original_file_name: String,
    command_line: String,
    current_directory: String,
    user: String,
    logon_guid: String,
    logon_id: u32,
    terminal_session_id: u32,
    integrity_level: String,
    hashes: Vec<String>,
    parent_process_guid: String,
    parent_process_id: u32,
    parent_image: String,
    parent_command_line: String,
    parent_user: String,
    endpoint: Option<EndpointJsonOutput>,
    logon_id_full: Option<u64>,
}

#[derive(Serialize, Debug)]
struct FileCreateTimeJsonOutput {
    time: String,
    sensor: String,
    agent_name: String,
    agent_id: String,
    process_guid: String,
    process_id: u32,
    image: String,
    target_filename: String,
    creation_utc_time: i64,
    previous_creation_utc_time: i64,
    user: String,
    endpoint: Option<EndpointJsonOutput>,
}

#[derive(Serialize, Debug)]
struct NetworkConnectJsonOutput {
    time: String,
    sensor: String,
    agent_name: String,
    agent_id: String,
    process_guid: String,
    process_id: u32,
    image: String,
    user: String,
    protocol: String,
    initiated: bool,
    source_is_ipv6: bool,
    source_ip: String,
    source_hostname: String,
    source_port: u16,
    source_port_name: String,
    destination_is_ipv6: bool,
    destination_ip: String,
    destination_hostname: String,
    destination_port: u16,
    destination_port_name: String,
    endpoint: Option<EndpointJsonOutput>,
}

#[derive(Serialize, Debug)]
struct ProcessTerminateJsonOutput {
    time: String,
    sensor: String,
    agent_name: String,
    agent_id: String,
    process_guid: String,
    process_id: u32,
    image: String,
    user: String,
    endpoint: Option<EndpointJsonOutput>,
}

#[derive(Serialize, Debug)]
struct ImageLoadJsonOutput {
    time: String,
    sensor: String,
    agent_name: String,
    agent_id: String,
    process_guid: String,
    process_id: u32,
    image: String,
    image_loaded: String,
    file_version: String,
    description: String,
    product: String,
    company: String,
    original_file_name: String,
    hashes: Vec<String>,
    signed: bool,
    signature: String,
    signature_status: String,
    user: String,
    endpoint: Option<EndpointJsonOutput>,
}

#[derive(Serialize, Debug)]
struct FileCreateJsonOutput {
    time: String,
    sensor: String,
    agent_name: String,
    agent_id: String,
    process_guid: String,
    process_id: u32,
    image: String,
    target_filename: String,
    creation_utc_time: i64,
    user: String,
    endpoint: Option<EndpointJsonOutput>,
}

#[derive(Serialize, Debug)]
struct RegistryValueSetJsonOutput {
    time: String,
    sensor: String,
    agent_name: String,
    agent_id: String,
    event_type: String,
    process_guid: String,
    process_id: u32,
    image: String,
    target_object: String,
    details: String,
    user: String,
    endpoint: Option<EndpointJsonOutput>,
}

#[derive(Serialize, Debug)]
struct RegistryKeyRenameJsonOutput {
    time: String,
    sensor: String,
    agent_name: String,
    agent_id: String,
    event_type: String,
    process_guid: String,
    process_id: u32,
    image: String,
    target_object: String,
    new_name: String,
    user: String,
    endpoint: Option<EndpointJsonOutput>,
}

#[derive(Serialize, Debug)]
struct FileCreateStreamHashJsonOutput {
    time: String,
    sensor: String,
    agent_name: String,
    agent_id: String,
    process_guid: String,
    process_id: u32,
    image: String,
    target_filename: String,
    creation_utc_time: i64,
    hash: Vec<String>,
    contents: String,
    user: String,
    endpoint: Option<EndpointJsonOutput>,
}

#[derive(Serialize, Debug)]
struct PipeEventJsonOutput {
    time: String,
    sensor: String,
    agent_name: String,
    agent_id: String,
    event_type: String,
    process_guid: String,
    process_id: u32,
    pipe_name: String,
    image: String,
    user: String,
    endpoint: Option<EndpointJsonOutput>,
}

#[derive(Serialize, Debug)]
struct DnsQueryJsonOutput {
    time: String,
    sensor: String,
    agent_name: String,
    agent_id: String,
    process_guid: String,
    process_id: u32,
    query_name: String,
    query_status: u32,
    query_results: Vec<String>, // divided by ';'
    image: String,
    user: String,
    endpoint: Option<EndpointJsonOutput>,
}

#[derive(Serialize, Debug)]
struct FileDeleteJsonOutput {
    time: String,
    sensor: String,
    agent_name: String,
    agent_id: String,
    process_guid: String,
    process_id: u32,
    user: String,
    image: String,
    target_filename: String,
    hashes: Vec<String>,
    is_executable: bool,
    archived: bool,
    endpoint: Option<EndpointJsonOutput>,
}

#[derive(Serialize, Debug)]
struct ProcessTamperJsonOutput {
    time: String,
    sensor: String,
    agent_name: String,
    agent_id: String,
    process_guid: String,
    process_id: u32,
    image: String,
    tamper_type: String,
    user: String,
    endpoint: Option<EndpointJsonOutput>,
}

#[derive(Serialize, Debug)]
struct FileDeleteDetectedJsonOutput {
    time: String,
    sensor: String,
    agent_name: String,
    agent_id: String,
    process_guid: String,
    process_id: u32,
    user: String,
    image: String,
    target_filename: String,
    hashes: Vec<String>,
    is_executable: bool,
    endpoint: Option<EndpointJsonOutput>,
}

/// The JSON form of an endpoint record's host header.
#[derive(Serialize, Debug)]
struct EndpointJsonOutput {
    endpoint_id: String,
    stream: String,
    seq: u64,
    event_time: String,
    collected_at: String,
    clock_offset: Option<ClockOffsetJsonOutput>,
    hostname: String,
    ips: Vec<String>,
    default_route_ip: Option<String>,
    net_state_source: String,
    os_family: String,
    os_version: String,
    collection_mode: String,
    process_key: Option<String>,
    schema: u16,
}

#[derive(Serialize, Debug)]
struct ClockOffsetJsonOutput {
    offset_ms: i64,
    uncertainty_ms: u32,
    measured_at: String,
}

impl From<&EndpointHeader> for EndpointJsonOutput {
    fn from(header: &EndpointHeader) -> Self {
        Self {
            endpoint_id: header.endpoint_id.to_string(),
            stream: header.stream.to_string(),
            seq: header.seq,
            event_time: format_nanos(header.event_time),
            collected_at: format_nanos(header.collected_at),
            clock_offset: header
                .clock_offset
                .as_ref()
                .map(|offset| ClockOffsetJsonOutput {
                    offset_ms: offset.offset_ms,
                    uncertainty_ms: offset.uncertainty_ms,
                    measured_at: format_nanos(offset.measured_at),
                }),
            hostname: header.hostname.clone(),
            ips: header.ips.iter().map(ToString::to_string).collect(),
            default_route_ip: header.default_route_ip.map(|ip| ip.to_string()),
            net_state_source: header.net_state_source.to_string(),
            os_family: header.os_family.to_string(),
            os_version: header.os_version.clone(),
            collection_mode: header.collection_mode.to_string(),
            process_key: header.process_key.as_deref().map(to_hex),
            schema: header.schema,
        }
    }
}

/// Formats nanoseconds since the Unix epoch the way the `time` key is.
fn format_nanos(nanos: i64) -> String {
    DateTime::from_timestamp_nanos(nanos).format_unix_seconds_with_nanos()
}

#[derive(Serialize, Debug)]
struct DriverLoadJsonOutput {
    time: String,
    sensor: String,
    agent_name: String,
    agent_id: String,
    image_loaded: String,
    hashes: Vec<String>,
    signed: bool,
    signature: String,
    signature_status: String,
    endpoint: Option<EndpointJsonOutput>,
}

#[derive(Serialize, Debug)]
struct SysmonErrorJsonOutput {
    time: String,
    sensor: String,
    agent_name: String,
    agent_id: String,
    id: String,
    description: String,
    endpoint: Option<EndpointJsonOutput>,
}

#[derive(Serialize, Debug)]
struct SysmonConfigChangeJsonOutput {
    time: String,
    sensor: String,
    agent_name: String,
    agent_id: String,
    configuration: String,
    configuration_file_hash: String,
    endpoint: Option<EndpointJsonOutput>,
}

#[derive(Serialize, Debug)]
struct SysmonServiceStateChangeJsonOutput {
    time: String,
    sensor: String,
    agent_name: String,
    agent_id: String,
    state: String,
    version: String,
    schema_version: String,
    endpoint: Option<EndpointJsonOutput>,
}

#[derive(Serialize, Debug)]
struct CreateRemoteThreadJsonOutput {
    time: String,
    sensor: String,
    agent_name: String,
    agent_id: String,
    source_process_guid: String,
    source_process_id: u32,
    source_image: String,
    target_process_guid: String,
    target_process_id: u32,
    target_image: String,
    new_thread_id: u32,
    start_address: String,
    start_module: String,
    start_function: String,
    source_user: String,
    target_user: String,
    endpoint: Option<EndpointJsonOutput>,
}

#[derive(Serialize, Debug)]
struct RawAccessReadJsonOutput {
    time: String,
    sensor: String,
    agent_name: String,
    agent_id: String,
    process_guid: String,
    process_id: u32,
    image: String,
    device: String,
    user: String,
    endpoint: Option<EndpointJsonOutput>,
}

#[derive(Serialize, Debug)]
struct ProcessAccessJsonOutput {
    time: String,
    sensor: String,
    agent_name: String,
    agent_id: String,
    source_process_guid: String,
    source_process_id: u32,
    source_thread_id: u32,
    source_image: String,
    target_process_guid: String,
    target_process_id: u32,
    target_image: String,
    granted_access: u64,
    call_trace: String,
    source_user: String,
    target_user: String,
    endpoint: Option<EndpointJsonOutput>,
}

#[derive(Serialize, Debug)]
struct RegistryObjectAddDelJsonOutput {
    time: String,
    sensor: String,
    agent_name: String,
    agent_id: String,
    event_type: String,
    process_guid: String,
    process_id: u32,
    image: String,
    target_object: String,
    user: String,
    endpoint: Option<EndpointJsonOutput>,
}

#[derive(Serialize, Debug)]
struct EventDataJsonOutput {
    name: Option<String>,
    value: String,
}

impl From<&EventData> for EventDataJsonOutput {
    fn from(data: &EventData) -> Self {
        Self {
            name: data.name.clone(),
            value: data.value.clone(),
        }
    }
}

/// A field whose value is in `text` when it is text and in `bytes`, as
/// lowercase hexadecimal, otherwise.
#[derive(Serialize, Debug)]
struct LogFieldJsonOutput {
    name: String,
    text: Option<String>,
    bytes: Option<String>,
}

impl From<&LogField> for LogFieldJsonOutput {
    fn from(field: &LogField) -> Self {
        let (text, bytes) = match &field.value {
            LogValue::Text(text) => (Some(text.clone()), None),
            LogValue::Bytes(bytes) => (None, Some(to_hex(bytes))),
        };
        Self {
            name: field.name.clone(),
            text,
            bytes,
        }
    }
}

#[derive(Serialize, Debug)]
struct AuditRecordJsonOutput {
    record_type: String,
    fields: Vec<LogFieldJsonOutput>,
}

impl From<&AuditRecord> for AuditRecordJsonOutput {
    fn from(record: &AuditRecord) -> Self {
        Self {
            record_type: record.record_type.clone(),
            fields: record.fields.iter().map(Into::into).collect(),
        }
    }
}

#[derive(Serialize, Debug)]
struct WindowsEventLogJsonOutput {
    time: String,
    sensor: String,
    channel: Option<String>,
    provider: Option<String>,
    event_id: Option<u16>,
    version: Option<u8>,
    level: Option<u8>,
    task: Option<u16>,
    opcode: Option<u8>,
    keywords: Option<u64>,
    record_id: Option<u64>,
    computer: Option<String>,
    user_sid: Option<String>,
    event_data: Option<Vec<EventDataJsonOutput>>,
    user_data_xml: Option<String>,
    endpoint: EndpointJsonOutput,
}

#[derive(Serialize, Debug)]
struct AmsiJsonOutput {
    time: String,
    sensor: String,
    app_name: String,
    app_family: String,
    content_name: Option<String>,
    session: Option<u64>,
    process_id: Option<u32>,
    process_start_time: Option<String>,
    process_image: Option<String>,
    user_sid: Option<String>,
    content_state: String,
    content_text: Option<String>,
    content_bytes: Option<String>,
    original_size: u64,
    truncated: bool,
    content_sha256: String,
    stored_sha256: Option<String>,
    suppressed_count: Option<u64>,
    provider_dropped: u64,
    endpoint: EndpointJsonOutput,
}

#[derive(Serialize, Debug)]
struct EtwJsonOutput {
    time: String,
    sensor: String,
    provider: String,
    provider_guid: String,
    event_id: u16,
    version: u8,
    level: u8,
    opcode: u8,
    task: u16,
    keywords: u64,
    process_id: u32,
    thread_id: u32,
    process_start_time: Option<String>,
    process_image: Option<String>,
    properties: Vec<LogFieldJsonOutput>,
    endpoint: EndpointJsonOutput,
}

#[derive(Serialize, Debug)]
struct MacosProcessExecJsonOutput {
    time: String,
    sensor: String,
    action: String,
    process_id: Option<u32>,
    image: Option<String>,
    signing_id: Option<String>,
    team_id: Option<String>,
    platform_binary: Option<bool>,
    user_id: Option<u32>,
    user: Option<String>,
    command_line: Option<String>,
    args: Vec<String>,
    args_truncated: Option<bool>,
    current_directory: Option<String>,
    script_path: Option<String>,
    tty: Option<String>,
    cdhash: Option<String>,
    sha256: Option<String>,
    quarantined: Option<bool>,
    previous_process_key: Option<String>,
    parent_process_key: Option<String>,
    parent_process_id: Option<u32>,
    parent_image: Option<String>,
    parent_command_line: Option<String>,
    responsible_process_key: Option<String>,
    responsible_image: Option<String>,
    endpoint: EndpointJsonOutput,
}

#[derive(Serialize, Debug)]
struct MacosProcessExitJsonOutput {
    time: String,
    sensor: String,
    action: String,
    process_id: Option<u32>,
    image: Option<String>,
    signing_id: Option<String>,
    team_id: Option<String>,
    platform_binary: Option<bool>,
    user_id: Option<u32>,
    user: Option<String>,
    exit_code: Option<i32>,
    signal: Option<i32>,
    endpoint: EndpointJsonOutput,
}

#[derive(Serialize, Debug)]
struct MacosFileJsonOutput {
    time: String,
    sensor: String,
    action: String,
    process_id: Option<u32>,
    image: Option<String>,
    signing_id: Option<String>,
    team_id: Option<String>,
    platform_binary: Option<bool>,
    user_id: Option<u32>,
    user: Option<String>,
    target_filename: Option<String>,
    previous_filename: Option<String>,
    endpoint: EndpointJsonOutput,
}

#[derive(Serialize, Debug)]
struct MacosNetworkJsonOutput {
    time: String,
    sensor: String,
    action: String,
    flow_id: String,
    process_id: Option<u32>,
    image: Option<String>,
    signing_id: Option<String>,
    team_id: Option<String>,
    platform_binary: Option<bool>,
    user_id: Option<u32>,
    user: Option<String>,
    via_process_id: Option<u32>,
    via_image: Option<String>,
    protocol: Option<u8>,
    initiated: Option<bool>,
    local_ip: Option<IpAddr>,
    local_port: Option<u16>,
    remote_ip: Option<IpAddr>,
    remote_port: Option<u16>,
    remote_hostname: Option<String>,
    dns_query: Option<String>,
    dns_count: Option<u32>,
    ended_at: Option<String>,
    bytes_in: Option<u64>,
    bytes_out: Option<u64>,
    endpoint: EndpointJsonOutput,
}

#[derive(Serialize, Debug)]
struct MacosEventJsonOutput {
    time: String,
    sensor: String,
    senta_kind: u16,
    event: String,
    process_id: Option<u32>,
    image: Option<String>,
    signing_id: Option<String>,
    team_id: Option<String>,
    platform_binary: Option<bool>,
    user_id: Option<u32>,
    user: Option<String>,
    submitter_image: Option<String>,
    fields: Vec<LogFieldJsonOutput>,
    endpoint: EndpointJsonOutput,
}

#[derive(Serialize, Debug)]
struct JournaldJsonOutput {
    time: String,
    sensor: String,
    fields: Option<Vec<LogFieldJsonOutput>>,
    endpoint: EndpointJsonOutput,
}

#[derive(Serialize, Debug)]
struct AuditdJsonOutput {
    time: String,
    sensor: String,
    serial: Option<u64>,
    records: Option<Vec<AuditRecordJsonOutput>>,
    endpoint: EndpointJsonOutput,
}

#[derive(Serialize, Debug)]
struct HostStateJsonOutput {
    time: String,
    sensor: String,
    kind: u16,
    snapshot: u64,
    #[serde(serialize_with = "serialize_host_state_kind")]
    state: HostStateKind,
    part: u16,
    parts: u16,
    content_hash: Option<String>,
    same_as: Option<u64>,
    partial: bool,
    error: Option<HostStateError>,
    rows: Box<serde_json::value::RawValue>,
    endpoint: EndpointJsonOutput,
}

fn serialize_host_state_kind<S: serde::Serializer>(
    state: &HostStateKind,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    serializer.collect_str(state)
}

impl JsonOutput<HostStateJsonOutput> for HostState {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<HostStateJsonOutput> {
        let rows = rows_to_json(&self.rows)
            .with_context(|| format!("rendering host state rows for sensor {sensor}"))?;
        let rows = serde_json::value::RawValue::from_string(rows)
            .context("embedding host state rows as JSON")?;
        Ok(HostStateJsonOutput {
            time,
            sensor,
            kind: self.kind,
            snapshot: self.snapshot,
            state: self.state.clone(),
            part: self.part,
            parts: self.parts,
            content_hash: self.content_hash.clone(),
            same_as: self.same_as,
            partial: self.partial,
            error: self.error.clone(),
            rows,
            endpoint: (&self.endpoint).into(),
        })
    }
}

#[derive(Serialize, Debug)]
pub struct Netflow5JsonOutput {
    time: String,
    sensor: String,
    src_addr: String,
    dst_addr: String,
    next_hop: String,
    input: u16,
    output: u16,
    d_pkts: u32,
    d_octets: u32,
    first: String, // seconds, formatted to three decimal places
    last: String,  // seconds, formatted to three decimal places
    src_port: u16,
    dst_port: u16,
    tcp_flags: String,
    prot: u8,
    tos: String, // Hex
    src_as: u16,
    dst_as: u16,
    src_mask: u8,
    dst_mask: u8,
    sequence: u32,
    engine_type: u8,
    engine_id: u8,
    sampling_mode: String,
    sampling_rate: u16,
}

#[derive(Serialize, Debug)]
pub struct Netflow9JsonOutput {
    time: String,
    sequence: u32,
    source_id: u32,
    template_id: u16,
    orig_addr: String,
    orig_port: u16,
    resp_addr: String,
    resp_port: u16,
    proto: u8,
    contents: String,
}

pub trait JsonOutput<T>: Sized {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<T>;
}

/// Implements `JsonOutput` for a record that has the common session fields.
///
/// The fields after the record type are copied as they are, and those after `;`
/// go through the function given with `=>`.
macro_rules! convert_json_output {
    ($to:ident, $from:ty, $($fields:ident),* $(; $($converted:ident => $convert:ident),+)?) => {
        impl JsonOutput<$to> for $from {
            fn convert_json_output(&self, time:String, sensor:String) -> Result<$to> {
                Ok($to {
                    time,
                    sensor,
                    orig_addr: self.orig_addr.to_string(),
                    orig_port: self.orig_port,
                    resp_addr: self.resp_addr.to_string(),
                    resp_port: self.resp_port,
                    proto: self.proto,
                    start_time: self.start_time,
                    duration: self.duration,
                    orig_pkts: self.orig_pkts,
                    resp_pkts: self.resp_pkts,
                    orig_l2_bytes: self.orig_l2_bytes,
                    resp_l2_bytes: self.resp_l2_bytes,
                    $(
                        $fields: self.$fields.clone(),
                    )*
                    $($(
                        $converted: $convert(&self.$converted),
                    )+)?
                    origin: self.origin.clone(),
                })
            }
        }
    };
}

convert_json_output!(
    HttpJsonOutput,
    Http,
    method,
    host,
    uri,
    referer,
    version,
    user_agent,
    request_len,
    response_len,
    status_code,
    status_msg,
    username,
    password,
    cookie,
    content_encoding,
    content_type,
    cache_control,
    filenames,
    mime_types,
    body,
    state,
    request_header_names,
    accept,
    connection,
    accept_encoding,
    accept_language,
    pragma,
    file_sha256,
    omitted_files
);

convert_json_output!(RdpJsonOutput, Rdp, cookie);

convert_json_output!(
    SmtpJsonOutput,
    Smtp,
    mailfrom,
    date,
    from,
    to,
    subject,
    agent,
    state,
    message_sha256
);

convert_json_output!(
    NtlmJsonOutput,
    Ntlm,
    username,
    hostname,
    domainname,
    success,
    protocol
);

convert_json_output!(
    KerberosJsonOutput,
    Kerberos,
    client_time,
    server_time,
    error_code,
    client_realm,
    cname_type,
    cname,
    realm,
    sname_type,
    sname,
    msg_type,
    preauth,
    req_etypes,
    enc_part_etype,
    ticket_etype
);

convert_json_output!(
    SshJsonOutput,
    Ssh,
    client,
    server,
    cipher_alg,
    mac_alg,
    compression_alg,
    kex_alg,
    host_key_alg,
    hassh_algorithms,
    hassh,
    hassh_server_algorithms,
    hassh_server,
    client_shka,
    server_shka
);

impl JsonOutput<DceRpcJsonOutput> for DceRpc {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<DceRpcJsonOutput> {
        let context = self
            .context
            .iter()
            .map(|c| DceRpcContextJsonOutput {
                id: c.id,
                abstract_syntax: format!("{:032X}", c.abstract_syntax),
                abstract_major: c.abstract_major,
                abstract_minor: c.abstract_minor,
                transfer_syntax: format!("{:032X}", c.transfer_syntax),
                transfer_major: c.transfer_major,
                transfer_minor: c.transfer_minor,
                acceptance: c.acceptance,
                reason: c.reason,
            })
            .collect();

        Ok(DceRpcJsonOutput {
            time,
            sensor,
            orig_addr: self.orig_addr.to_string(),
            orig_port: self.orig_port,
            resp_addr: self.resp_addr.to_string(),
            resp_port: self.resp_port,
            proto: self.proto,
            start_time: self.start_time,
            duration: self.duration,
            orig_pkts: self.orig_pkts,
            resp_pkts: self.resp_pkts,
            orig_l2_bytes: self.orig_l2_bytes,
            resp_l2_bytes: self.resp_l2_bytes,
            context,
            request: self.request.clone(),
            omitted_contexts: self.omitted_contexts,
            omitted_requests: self.omitted_requests,
            pipe: self.pipe.clone(),
            session_id: self.session_id,
            fid: to_hex(&self.fid),
            server_guid: to_hex(&self.server_guid),
            origin: self.origin.clone(),
        })
    }
}

convert_json_output!(
    LdapJsonOutput,
    Ldap,
    message_id,
    version,
    opcode,
    result,
    diagnostic_message,
    object,
    argument,
    times,
    omitted_operations
);

convert_json_output!(
    TlsJsonOutput,
    Tls,
    server_name,
    alpn_protocol,
    ja3,
    version,
    client_cipher_suites,
    client_extensions,
    cipher,
    extensions,
    ja3s,
    serial,
    subject_country,
    subject_org_name,
    subject_common_name,
    validity_not_before,
    validity_not_after,
    subject_alt_name,
    issuer_country,
    issuer_org_name,
    issuer_org_unit_name,
    issuer_common_name,
    last_alert,
    ja4
);

convert_json_output!(
    SmbJsonOutput,
    Smb,
    command,
    path,
    service,
    file_name,
    file_size,
    resource_type,
    create_time,
    access_time,
    write_time,
    change_time,
    dialect,
    status,
    session_id,
    tree_id,
    user,
    domain,
    desired_access,
    create_disposition,
    create_action,
    read_bytes,
    write_bytes,
    new_file_name,
    deleted,
    encrypted,
    continued,
    min_write_offset,
    set_file_size,
    rename_replaces,
    create_options,
    file_attributes,
    server_flags,
    previous_session_id;
    fid => to_hex,
    server_guid => to_hex
);

convert_json_output!(NfsJsonOutput, Nfs, read_files, write_files, part);

impl JsonOutput<ConnJsonOutput> for Conn {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<ConnJsonOutput> {
        Ok(ConnJsonOutput {
            time,
            sensor,
            orig_addr: self.orig_addr.to_string(),
            orig_port: self.orig_port,
            resp_addr: self.resp_addr.to_string(),
            resp_port: self.resp_port,
            proto: self.proto,
            conn_state: self.conn_state.clone(),
            start_time: self.start_time,
            duration: self.duration,
            service: self.service.clone(),
            orig_bytes: self.orig_bytes,
            resp_bytes: self.resp_bytes,
            orig_pkts: self.orig_pkts,
            resp_pkts: self.resp_pkts,
            orig_l2_bytes: self.orig_l2_bytes,
            resp_l2_bytes: self.resp_l2_bytes,
            continued: self.continued,
            orig_missed_bytes: self.orig_missed_bytes,
            resp_missed_bytes: self.resp_missed_bytes,
            origin: self.origin.clone(),
        })
    }
}

impl JsonOutput<DnsJsonOutput> for Dns {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<DnsJsonOutput> {
        Ok(DnsJsonOutput {
            time,
            sensor,
            orig_addr: self.orig_addr.to_string(),
            orig_port: self.orig_port,
            resp_addr: self.resp_addr.to_string(),
            resp_port: self.resp_port,
            proto: self.proto,
            start_time: self.start_time,
            duration: self.duration,
            orig_pkts: self.orig_pkts,
            resp_pkts: self.resp_pkts,
            orig_l2_bytes: self.orig_l2_bytes,
            resp_l2_bytes: self.resp_l2_bytes,
            query: self.query.clone(),
            trans_id: self.trans_id,
            rtt: self.rtt,
            qclass: Qclass::from(self.qclass).to_string(),
            qtype: Qtype::from(self.qtype).to_string(),
            rcode: self.rcode,
            aa_flag: self.aa_flag,
            tc_flag: self.tc_flag,
            rd_flag: self.rd_flag,
            ra_flag: self.ra_flag,
            ad_flag: self.ad_flag,
            cd_flag: self.cd_flag,
            answers: self.answers.clone(),
            authorities: self.authorities.clone(),
            additionals: self.additionals.clone(),
            edns: self.edns.clone(),
            origin: self.origin.clone(),
        })
    }
}

impl JsonOutput<MalformedDnsJsonOutput> for MalformedDns {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<MalformedDnsJsonOutput> {
        Ok(MalformedDnsJsonOutput {
            time,
            sensor,
            orig_addr: self.orig_addr.to_string(),
            orig_port: self.orig_port,
            resp_addr: self.resp_addr.to_string(),
            resp_port: self.resp_port,
            proto: self.proto,
            start_time: self.start_time,
            duration: self.duration,
            orig_pkts: self.orig_pkts,
            resp_pkts: self.resp_pkts,
            orig_l2_bytes: self.orig_l2_bytes,
            resp_l2_bytes: self.resp_l2_bytes,
            trans_id: self.trans_id,
            flags: self.flags,
            question_count: self.question_count,
            answer_count: self.answer_count,
            authority_count: self.authority_count,
            additional_count: self.additional_count,
            query_count: self.query_count,
            resp_count: self.resp_count,
            query_bytes: self.query_bytes,
            resp_bytes: self.resp_bytes,
            query_body: self.query_body.clone(),
            resp_body: self.resp_body.clone(),
            origin: self.origin.clone(),
        })
    }
}

impl JsonOutput<LogJsonOutput> for Log {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<LogJsonOutput> {
        Ok(LogJsonOutput {
            time,
            sensor,
            kind: self.kind.clone(),
            log: String::from_utf8_lossy(&self.log).to_string(),
        })
    }
}

impl JsonOutput<TimeSeriesJsonOutput> for PeriodicTimeSeries {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<TimeSeriesJsonOutput> {
        Ok(TimeSeriesJsonOutput {
            start: time,
            id: sensor,
            data: self.data.clone(),
        })
    }
}

impl JsonOutput<OpLogJsonOutput> for OpLog {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<OpLogJsonOutput> {
        Ok(OpLogJsonOutput {
            time,
            sensor,
            service_name: self.service_name.clone(),
            level: self.log_level().unwrap_or_else(|| "-".to_string()),
            contents: self.contents.clone(),
        })
    }
}

impl JsonOutput<SecuLogJsonOutput> for SecuLog {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<SecuLogJsonOutput> {
        Ok(SecuLogJsonOutput {
            time,
            sensor,
            kind: self.kind.clone(),
            orig_addr: to_string_or_empty(self.orig_addr),
            orig_port: to_string_or_empty(self.orig_port),
            resp_addr: to_string_or_empty(self.resp_addr),
            resp_port: to_string_or_empty(self.resp_port),
            proto: to_string_or_empty(self.proto),
            contents: self.contents.clone(),
        })
    }
}

impl JsonOutput<FtpJsonOutput> for Ftp {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<FtpJsonOutput> {
        let commands = self
            .commands
            .iter()
            .map(|cmd| FtpCommandJsonOutput {
                command: cmd.command.clone(),
                reply_code: cmd.reply_code.clone(),
                reply_msg: cmd.reply_msg.clone(),
                data_passive: cmd.data_passive,
                data_orig_addr: cmd.data_orig_addr.to_string(),
                data_resp_addr: cmd.data_resp_addr.to_string(),
                data_resp_port: cmd.data_resp_port,
                file: cmd.file.clone(),
                file_size: cmd.file_size,
                file_id: cmd.file_id.clone(),
                time: cmd.time,
                file_sha256: cmd.file_sha256.clone(),
                user: cmd.user.clone(),
            })
            .collect();
        let logins = self
            .logins
            .iter()
            .map(|login| FtpLoginJsonOutput {
                time: login.time,
                user: login.user.clone(),
                reply_code: login.reply_code.clone(),
            })
            .collect();

        Ok(FtpJsonOutput {
            time,
            sensor,
            orig_addr: self.orig_addr.to_string(),
            orig_port: self.orig_port,
            resp_addr: self.resp_addr.to_string(),
            resp_port: self.resp_port,
            proto: self.proto,
            start_time: self.start_time,
            duration: self.duration,
            orig_pkts: self.orig_pkts,
            resp_pkts: self.resp_pkts,
            orig_l2_bytes: self.orig_l2_bytes,
            resp_l2_bytes: self.resp_l2_bytes,
            user: self.user.clone(),
            password: self.password.clone(),
            commands,
            logins,
            omitted_logins: self.omitted_logins,
            part: self.part,
            origin: self.origin.clone(),
        })
    }
}

impl JsonOutput<MqttJsonOutput> for Mqtt {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<MqttJsonOutput> {
        Ok(MqttJsonOutput {
            time,
            sensor,
            orig_addr: self.orig_addr.to_string(),
            orig_port: self.orig_port,
            resp_addr: self.resp_addr.to_string(),
            resp_port: self.resp_port,
            proto: self.proto,
            start_time: self.start_time,
            duration: self.duration,
            orig_pkts: self.orig_pkts,
            resp_pkts: self.resp_pkts,
            orig_l2_bytes: self.orig_l2_bytes,
            resp_l2_bytes: self.resp_l2_bytes,
            protocol: self.protocol.clone(),
            version: self.version,
            client_id: self.client_id.clone(),
            connack_reason: self.connack_reason,
            subscribe: self.subscribe.clone(),
            suback_reason: to_vec_string(&self.suback_reason),
            omitted_subscriptions: self.omitted_subscriptions,
            origin: self.origin.clone(),
        })
    }
}

impl JsonOutput<BootpJsonOutput> for Bootp {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<BootpJsonOutput> {
        Ok(BootpJsonOutput {
            time,
            sensor,
            orig_addr: self.orig_addr.to_string(),
            orig_port: self.orig_port,
            resp_addr: self.resp_addr.to_string(),
            resp_port: self.resp_port,
            proto: self.proto,
            start_time: self.start_time,
            duration: self.duration,
            orig_pkts: self.orig_pkts,
            resp_pkts: self.resp_pkts,
            orig_l2_bytes: self.orig_l2_bytes,
            resp_l2_bytes: self.resp_l2_bytes,
            op: self.op,
            htype: self.htype,
            hops: self.hops,
            xid: self.xid,
            ciaddr: self.ciaddr.to_string(),
            yiaddr: self.yiaddr.to_string(),
            siaddr: self.siaddr.to_string(),
            giaddr: self.giaddr.to_string(),
            chaddr: self.chaddr.clone(),
            sname: self.sname.clone(),
            file: self.file.clone(),
            origin: self.origin.clone(),
        })
    }
}

impl JsonOutput<DhcpJsonOutput> for Dhcp {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<DhcpJsonOutput> {
        Ok(DhcpJsonOutput {
            time,
            sensor,
            orig_addr: self.orig_addr.to_string(),
            orig_port: self.orig_port,
            resp_addr: self.resp_addr.to_string(),
            resp_port: self.resp_port,
            proto: self.proto,
            start_time: self.start_time,
            duration: self.duration,
            orig_pkts: self.orig_pkts,
            resp_pkts: self.resp_pkts,
            orig_l2_bytes: self.orig_l2_bytes,
            resp_l2_bytes: self.resp_l2_bytes,
            msg_type: self.msg_type,
            ciaddr: self.ciaddr.to_string(),
            yiaddr: self.yiaddr.to_string(),
            siaddr: self.siaddr.to_string(),
            giaddr: self.giaddr.to_string(),
            subnet_mask: self.subnet_mask.to_string(),
            router: self.router.iter().map(ToString::to_string).collect(),
            domain_name_server: self
                .domain_name_server
                .iter()
                .map(ToString::to_string)
                .collect(),
            req_ip_addr: self.req_ip_addr.to_string(),
            lease_time: self.lease_time,
            server_id: self.server_id.to_string(),
            param_req_list: self.param_req_list.clone(),
            message: self.message.clone(),
            renewal_time: self.renewal_time,
            rebinding_time: self.rebinding_time,
            class_id: self.class_id.clone(),
            client_id_type: self.client_id_type,
            client_id: self.client_id.clone(),
            options: self.options.clone(),
            xid: self.xid,
            chaddr: self.chaddr.clone(),
            src_mac: self.src_mac,
            op: self.op,
            htype: self.htype,
            hops: self.hops,
            flags: self.flags,
            sname: self.sname.clone(),
            file: self.file.clone(),
            ip_ttl: self.ip_ttl,
            option_codes: self.option_codes.clone(),
            max_msg_size: self.max_msg_size,
            origin: self.origin.clone(),
        })
    }
}

impl JsonOutput<TcpSynJsonOutput> for TcpSyn {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<TcpSynJsonOutput> {
        Ok(TcpSynJsonOutput {
            time,
            sensor,
            orig_addr: self.orig_addr.to_string(),
            orig_port: self.orig_port,
            resp_addr: self.resp_addr.to_string(),
            resp_port: self.resp_port,
            start_time: self.start_time,
            eth_src_mac: self.eth_src_mac.map(format_mac),
            eth_dst_mac: self.eth_dst_mac.map(format_mac),
            ip_ttl: self.ip_ttl,
            df: self.df,
            tcp_flags: self.tcp_flags,
            window: self.window,
            window_scale: self.window_scale,
            mss: self.mss,
            options: self.options.clone(),
            origin: self.origin.clone(),
        })
    }
}

impl JsonOutput<MdnsJsonOutput> for Mdns {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<MdnsJsonOutput> {
        Ok(MdnsJsonOutput {
            time,
            sensor,
            orig_addr: self.orig_addr.to_string(),
            orig_port: self.orig_port,
            resp_addr: self.resp_addr.to_string(),
            resp_port: self.resp_port,
            start_time: self.start_time,
            eth_src_mac: self.eth_src_mac.map(format_mac),
            trans_id: self.trans_id,
            flags: self.flags,
            questions: self.questions.clone(),
            answers: self.answers.clone(),
            authorities: self.authorities.clone(),
            additionals: self.additionals.clone(),
            edns: self.edns.clone(),
            origin: self.origin.clone(),
        })
    }
}

impl JsonOutput<NbnsJsonOutput> for Nbns {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<NbnsJsonOutput> {
        Ok(NbnsJsonOutput {
            time,
            sensor,
            orig_addr: self.orig_addr.to_string(),
            orig_port: self.orig_port,
            resp_addr: self.resp_addr.to_string(),
            resp_port: self.resp_port,
            start_time: self.start_time,
            eth_src_mac: self.eth_src_mac.map(format_mac),
            trans_id: self.trans_id,
            flags: self.flags,
            questions: self.questions.clone(),
            answers: self.answers.clone(),
            authorities: self.authorities.clone(),
            additionals: self.additionals.clone(),
            origin: self.origin.clone(),
        })
    }
}

impl JsonOutput<SsdpJsonOutput> for Ssdp {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<SsdpJsonOutput> {
        Ok(SsdpJsonOutput {
            time,
            sensor,
            orig_addr: self.orig_addr.to_string(),
            orig_port: self.orig_port,
            resp_addr: self.resp_addr.to_string(),
            resp_port: self.resp_port,
            start_time: self.start_time,
            eth_src_mac: self.eth_src_mac.map(format_mac),
            start_line: self.start_line.clone(),
            headers: self.headers.clone(),
            origin: self.origin.clone(),
        })
    }
}

impl JsonOutput<NdpJsonOutput> for Ndp {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<NdpJsonOutput> {
        Ok(NdpJsonOutput {
            time,
            sensor,
            orig_addr: self.orig_addr.to_string(),
            resp_addr: self.resp_addr.to_string(),
            start_time: self.start_time,
            eth_src_mac: self.eth_src_mac.map(format_mac),
            eth_dst_mac: self.eth_dst_mac.map(format_mac),
            icmp_type: self.icmp_type,
            icmp_code: self.icmp_code,
            hop_limit: self.hop_limit,
            target_addr: self.target_addr.map(|addr| addr.to_string()),
            link_addr: self.link_addr.map(format_mac),
            flags: self.flags,
            router_lifetime: self.router_lifetime,
            prefixes: self.prefixes.clone(),
            dns_servers: self.dns_servers.iter().map(ToString::to_string).collect(),
            mtu: self.mtu,
            origin: self.origin.clone(),
        })
    }
}

impl JsonOutput<LlmnrJsonOutput> for Llmnr {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<LlmnrJsonOutput> {
        Ok(LlmnrJsonOutput {
            time,
            sensor,
            orig_addr: self.orig_addr.to_string(),
            orig_port: self.orig_port,
            resp_addr: self.resp_addr.to_string(),
            resp_port: self.resp_port,
            start_time: self.start_time,
            eth_src_mac: self.eth_src_mac.map(format_mac),
            trans_id: self.trans_id,
            flags: self.flags,
            questions: self.questions.clone(),
            answers: self.answers.clone(),
            authorities: self.authorities.clone(),
            additionals: self.additionals.clone(),
            edns: self.edns.clone(),
            origin: self.origin.clone(),
        })
    }
}

impl JsonOutput<Dhcpv6JsonOutput> for Dhcpv6 {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<Dhcpv6JsonOutput> {
        Ok(Dhcpv6JsonOutput {
            time,
            sensor,
            orig_addr: self.orig_addr.to_string(),
            orig_port: self.orig_port,
            resp_addr: self.resp_addr.to_string(),
            resp_port: self.resp_port,
            start_time: self.start_time,
            eth_src_mac: self.eth_src_mac.map(format_mac),
            relays: self.relays.clone(),
            msg_type: self.msg_type,
            transaction_id: self.transaction_id,
            client_duid: self.client_duid.clone(),
            server_duid: self.server_duid.clone(),
            ia_na: self.ia_na.clone(),
            ia_pd: self.ia_pd.clone(),
            status: self.status.clone(),
            options: self.options.clone(),
            origin: self.origin.clone(),
        })
    }
}

impl JsonOutput<ArpJsonOutput> for Arp {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<ArpJsonOutput> {
        Ok(ArpJsonOutput {
            time,
            sensor,
            start_time: self.start_time,
            op: self.op,
            sender_mac: format_mac(self.sender_mac),
            sender_ip: self.sender_ip.to_string(),
            target_mac: format_mac(self.target_mac),
            target_ip: self.target_ip.to_string(),
            eth_src_mac: self.eth_src_mac.map(format_mac),
            eth_dst_mac: self.eth_dst_mac.map(format_mac),
            gratuitous: self.gratuitous,
            origin: self.origin.clone(),
        })
    }
}

impl JsonOutput<RadiusJsonOutput> for Radius {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<RadiusJsonOutput> {
        Ok(RadiusJsonOutput {
            time,
            sensor,
            orig_addr: self.orig_addr.to_string(),
            orig_port: self.orig_port,
            resp_addr: self.resp_addr.to_string(),
            resp_port: self.resp_port,
            proto: self.proto,
            start_time: self.start_time,
            duration: self.duration,
            orig_pkts: self.orig_pkts,
            resp_pkts: self.resp_pkts,
            orig_l2_bytes: self.orig_l2_bytes,
            resp_l2_bytes: self.resp_l2_bytes,
            id: self.id,
            code: self.code,
            resp_code: self.resp_code,
            auth: self.auth.clone(),
            resp_auth: self.resp_auth.clone(),
            user_name: self.user_name.clone(),
            user_passwd: self.user_passwd.clone(),
            chap_passwd: self.chap_passwd.clone(),
            nas_ip: self.nas_ip.to_string(),
            nas_port: self.nas_port,
            state: self.state.clone(),
            nas_id: self.nas_id.clone(),
            nas_port_type: self.nas_port_type,
            message: self.message.clone(),
            acct_status_type: self.acct_status_type,
            framed_ip: self.framed_ip.to_string(),
            calling_station_id: self.calling_station_id.clone(),
            called_station_id: self.called_station_id.clone(),
            nas_port_id: self.nas_port_id.clone(),
            acct_session_id: self.acct_session_id.clone(),
            acct_session_time: self.acct_session_time,
            acct_terminate_cause: self.acct_terminate_cause,
            framed_ipv6_addrs: self
                .framed_ipv6_addrs
                .iter()
                .map(ToString::to_string)
                .collect(),
            framed_ipv6_prefixes: format_ipv6_prefixes(&self.framed_ipv6_prefixes),
            framed_interface_id: self.framed_interface_id.map(|id| to_hex(&id)),
            origin: self.origin.clone(),
        })
    }
}

impl JsonOutput<IcmpJsonOutput> for Icmp {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<IcmpJsonOutput> {
        Ok(IcmpJsonOutput {
            time,
            sensor,
            orig_addr: self.orig_addr.to_string(),
            resp_addr: self.resp_addr.to_string(),
            proto: self.proto,
            start_time: self.start_time,
            duration: self.duration,
            orig_pkts: self.orig_pkts,
            resp_pkts: self.resp_pkts,
            orig_l2_bytes: self.orig_l2_bytes,
            resp_l2_bytes: self.resp_l2_bytes,
            icmp_type: self.icmp_type,
            icmp_code: self.icmp_code,
            id: self.id,
            seq_num: self.seq_num,
            data_len: self.data_len,
            payload: self.payload.clone(),
            origin: self.origin.clone(),
        })
    }
}

impl JsonOutput<StatisticsJsonOutput> for Statistics {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<StatisticsJsonOutput> {
        Ok(StatisticsJsonOutput {
            time,
            sensor,
            core: self.core,
            period: self.period,
            stats: self.stats.clone(),
            channels: self.channels.clone(),
        })
    }
}

impl JsonOutput<ProcessCreateJsonOutput> for ProcessCreate {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<ProcessCreateJsonOutput> {
        Ok(ProcessCreateJsonOutput {
            time,
            sensor,
            agent_name: self.agent_name.clone(),
            agent_id: self.agent_id.clone(),
            process_guid: self.process_guid.clone(),
            process_id: self.process_id,
            image: self.image.clone(),
            file_version: self.file_version.clone(),
            description: self.description.clone(),
            product: self.product.clone(),
            company: self.company.clone(),
            original_file_name: self.original_file_name.clone(),
            command_line: self.command_line.clone(),
            current_directory: self.current_directory.clone(),
            user: self.user.clone(),
            logon_guid: self.logon_guid.clone(),
            logon_id: self.logon_id,
            terminal_session_id: self.terminal_session_id,
            integrity_level: self.integrity_level.clone(),
            hashes: self.hashes.clone(),
            parent_process_guid: self.parent_process_guid.clone(),
            parent_process_id: self.parent_process_id,
            parent_image: self.parent_image.clone(),
            parent_command_line: self.parent_command_line.clone(),
            parent_user: self.user.clone(),
            endpoint: self.endpoint.as_ref().map(EndpointJsonOutput::from),
            logon_id_full: self.logon_id_full,
        })
    }
}

impl JsonOutput<FileCreateTimeJsonOutput> for FileCreationTimeChanged {
    fn convert_json_output(
        &self,
        time: String,
        sensor: String,
    ) -> Result<FileCreateTimeJsonOutput> {
        Ok(FileCreateTimeJsonOutput {
            time,
            sensor,
            agent_name: self.agent_name.clone(),
            agent_id: self.agent_id.clone(),
            process_guid: self.process_guid.clone(),
            process_id: self.process_id,
            image: self.image.clone(),
            target_filename: self.target_filename.clone(),
            creation_utc_time: self.creation_utc_time,
            previous_creation_utc_time: self.previous_creation_utc_time,
            user: self.user.clone(),
            endpoint: self.endpoint.as_ref().map(EndpointJsonOutput::from),
        })
    }
}

impl JsonOutput<NetworkConnectJsonOutput> for NetworkConnection {
    fn convert_json_output(
        &self,
        time: String,
        sensor: String,
    ) -> Result<NetworkConnectJsonOutput> {
        Ok(NetworkConnectJsonOutput {
            time,
            sensor,
            agent_name: self.agent_name.clone(),
            agent_id: self.agent_id.clone(),
            process_guid: self.process_guid.clone(),
            process_id: self.process_id,
            image: self.image.clone(),
            user: self.user.clone(),
            protocol: self.protocol.clone(),
            initiated: self.initiated,
            source_is_ipv6: self.source_is_ipv6,
            source_ip: self.source_ip.to_string(),
            source_hostname: self.source_hostname.clone(),
            source_port: self.source_port,
            source_port_name: self.source_port_name.clone(),
            destination_is_ipv6: self.destination_is_ipv6,
            destination_ip: self.destination_ip.to_string(),
            destination_hostname: self.destination_hostname.clone(),
            destination_port: self.destination_port,
            destination_port_name: self.destination_port_name.clone(),
            endpoint: self.endpoint.as_ref().map(EndpointJsonOutput::from),
        })
    }
}

impl JsonOutput<ProcessTerminateJsonOutput> for ProcessTerminated {
    fn convert_json_output(
        &self,
        time: String,
        sensor: String,
    ) -> Result<ProcessTerminateJsonOutput> {
        Ok(ProcessTerminateJsonOutput {
            time,
            sensor,
            agent_name: self.agent_name.clone(),
            agent_id: self.agent_id.clone(),
            process_guid: self.process_guid.clone(),
            process_id: self.process_id,
            image: self.image.clone(),
            user: self.user.clone(),
            endpoint: self.endpoint.as_ref().map(EndpointJsonOutput::from),
        })
    }
}

impl JsonOutput<ImageLoadJsonOutput> for ImageLoaded {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<ImageLoadJsonOutput> {
        Ok(ImageLoadJsonOutput {
            time,
            sensor,
            agent_name: self.agent_name.clone(),
            agent_id: self.agent_id.clone(),
            process_guid: self.process_guid.clone(),
            process_id: self.process_id,
            image: self.image.clone(),
            image_loaded: self.image_loaded.clone(),
            file_version: self.file_version.clone(),
            description: self.description.clone(),
            product: self.product.clone(),
            company: self.company.clone(),
            original_file_name: self.original_file_name.clone(),
            hashes: self.hashes.clone(),
            signed: self.signed,
            signature: self.signature.clone(),
            signature_status: self.signature_status.clone(),
            user: self.user.clone(),
            endpoint: self.endpoint.as_ref().map(EndpointJsonOutput::from),
        })
    }
}

impl JsonOutput<FileCreateJsonOutput> for FileCreate {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<FileCreateJsonOutput> {
        Ok(FileCreateJsonOutput {
            time,
            sensor,
            agent_name: self.agent_name.clone(),
            agent_id: self.agent_id.clone(),
            process_guid: self.process_guid.clone(),
            process_id: self.process_id,
            image: self.image.clone(),
            target_filename: self.target_filename.clone(),
            creation_utc_time: self.creation_utc_time,
            user: self.user.clone(),
            endpoint: self.endpoint.as_ref().map(EndpointJsonOutput::from),
        })
    }
}

impl JsonOutput<RegistryValueSetJsonOutput> for RegistryValueSet {
    fn convert_json_output(
        &self,
        time: String,
        sensor: String,
    ) -> Result<RegistryValueSetJsonOutput> {
        Ok(RegistryValueSetJsonOutput {
            time,
            sensor,
            agent_name: self.agent_name.clone(),
            agent_id: self.agent_id.clone(),
            event_type: self.event_type.clone(),
            process_guid: self.process_guid.clone(),
            process_id: self.process_id,
            image: self.image.clone(),
            target_object: self.target_object.clone(),
            details: self.details.clone(),
            user: self.user.clone(),
            endpoint: self.endpoint.as_ref().map(EndpointJsonOutput::from),
        })
    }
}

impl JsonOutput<RegistryKeyRenameJsonOutput> for RegistryKeyValueRename {
    fn convert_json_output(
        &self,
        time: String,
        sensor: String,
    ) -> Result<RegistryKeyRenameJsonOutput> {
        Ok(RegistryKeyRenameJsonOutput {
            time,
            sensor,
            agent_name: self.agent_name.clone(),
            agent_id: self.agent_id.clone(),
            event_type: self.event_type.clone(),
            process_guid: self.process_guid.clone(),
            process_id: self.process_id,
            image: self.image.clone(),
            target_object: self.target_object.clone(),
            new_name: self.new_name.clone(),
            user: self.user.clone(),
            endpoint: self.endpoint.as_ref().map(EndpointJsonOutput::from),
        })
    }
}

impl JsonOutput<FileCreateStreamHashJsonOutput> for FileCreateStreamHash {
    fn convert_json_output(
        &self,
        time: String,
        sensor: String,
    ) -> Result<FileCreateStreamHashJsonOutput> {
        Ok(FileCreateStreamHashJsonOutput {
            time,
            sensor,
            agent_name: self.agent_name.clone(),
            agent_id: self.agent_id.clone(),
            process_guid: self.process_guid.clone(),
            process_id: self.process_id,
            image: self.image.clone(),
            target_filename: self.target_filename.clone(),
            creation_utc_time: self.creation_utc_time,
            hash: self.hash.clone(),
            contents: self.contents.clone(),
            user: self.user.clone(),
            endpoint: self.endpoint.as_ref().map(EndpointJsonOutput::from),
        })
    }
}

impl JsonOutput<PipeEventJsonOutput> for PipeEvent {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<PipeEventJsonOutput> {
        Ok(PipeEventJsonOutput {
            time,
            sensor,
            agent_name: self.agent_name.clone(),
            agent_id: self.agent_id.clone(),
            event_type: self.event_type.clone(),
            process_guid: self.process_guid.clone(),
            process_id: self.process_id,
            pipe_name: self.pipe_name.clone(),
            image: self.image.clone(),
            user: self.user.clone(),
            endpoint: self.endpoint.as_ref().map(EndpointJsonOutput::from),
        })
    }
}

impl JsonOutput<DnsQueryJsonOutput> for DnsEvent {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<DnsQueryJsonOutput> {
        Ok(DnsQueryJsonOutput {
            time,
            sensor,
            agent_name: self.agent_name.clone(),
            agent_id: self.agent_id.clone(),
            process_guid: self.process_guid.clone(),
            process_id: self.process_id,
            query_name: self.query_name.clone(),
            query_status: self.query_status,
            query_results: self.query_results.clone(),
            image: self.image.clone(),
            user: self.user.clone(),
            endpoint: self.endpoint.as_ref().map(EndpointJsonOutput::from),
        })
    }
}

impl JsonOutput<FileDeleteJsonOutput> for FileDelete {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<FileDeleteJsonOutput> {
        Ok(FileDeleteJsonOutput {
            time,
            sensor,
            agent_name: self.agent_name.clone(),
            agent_id: self.agent_id.clone(),
            process_guid: self.process_guid.clone(),
            process_id: self.process_id,
            user: self.user.clone(),
            image: self.image.clone(),
            target_filename: self.target_filename.clone(),
            hashes: self.hashes.clone(),
            is_executable: self.is_executable,
            archived: self.archived,
            endpoint: self.endpoint.as_ref().map(EndpointJsonOutput::from),
        })
    }
}

impl JsonOutput<ProcessTamperJsonOutput> for ProcessTampering {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<ProcessTamperJsonOutput> {
        Ok(ProcessTamperJsonOutput {
            time,
            sensor,
            agent_name: self.agent_name.clone(),
            agent_id: self.agent_id.clone(),
            process_guid: self.process_guid.clone(),
            process_id: self.process_id,
            image: self.image.clone(),
            tamper_type: self.tamper_type.clone(),
            user: self.user.clone(),
            endpoint: self.endpoint.as_ref().map(EndpointJsonOutput::from),
        })
    }
}

impl JsonOutput<FileDeleteDetectedJsonOutput> for FileDeleteDetected {
    fn convert_json_output(
        &self,
        time: String,
        sensor: String,
    ) -> Result<FileDeleteDetectedJsonOutput> {
        Ok(FileDeleteDetectedJsonOutput {
            time,
            sensor,
            agent_name: self.agent_name.clone(),
            agent_id: self.agent_id.clone(),
            process_guid: self.process_guid.clone(),
            process_id: self.process_id,
            user: self.user.clone(),
            image: self.image.clone(),
            target_filename: self.target_filename.clone(),
            hashes: self.hashes.clone(),
            is_executable: self.is_executable,
            endpoint: self.endpoint.as_ref().map(EndpointJsonOutput::from),
        })
    }
}

impl JsonOutput<DriverLoadJsonOutput> for DriverLoad {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<DriverLoadJsonOutput> {
        Ok(DriverLoadJsonOutput {
            time,
            sensor,
            agent_name: self.agent_name.clone(),
            agent_id: self.agent_id.clone(),
            image_loaded: self.image_loaded.clone(),
            hashes: self.hashes.clone(),
            signed: self.signed,
            signature: self.signature.clone(),
            signature_status: self.signature_status.clone(),
            endpoint: self.endpoint.as_ref().map(EndpointJsonOutput::from),
        })
    }
}

impl JsonOutput<SysmonErrorJsonOutput> for SysmonError {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<SysmonErrorJsonOutput> {
        Ok(SysmonErrorJsonOutput {
            time,
            sensor,
            agent_name: self.agent_name.clone(),
            agent_id: self.agent_id.clone(),
            id: self.id.clone(),
            description: self.description.clone(),
            endpoint: self.endpoint.as_ref().map(EndpointJsonOutput::from),
        })
    }
}

impl JsonOutput<SysmonConfigChangeJsonOutput> for SysmonConfigChange {
    fn convert_json_output(
        &self,
        time: String,
        sensor: String,
    ) -> Result<SysmonConfigChangeJsonOutput> {
        Ok(SysmonConfigChangeJsonOutput {
            time,
            sensor,
            agent_name: self.agent_name.clone(),
            agent_id: self.agent_id.clone(),
            configuration: self.configuration.clone(),
            configuration_file_hash: self.configuration_file_hash.clone(),
            endpoint: self.endpoint.as_ref().map(EndpointJsonOutput::from),
        })
    }
}

impl JsonOutput<SysmonServiceStateChangeJsonOutput> for SysmonServiceStateChange {
    fn convert_json_output(
        &self,
        time: String,
        sensor: String,
    ) -> Result<SysmonServiceStateChangeJsonOutput> {
        Ok(SysmonServiceStateChangeJsonOutput {
            time,
            sensor,
            agent_name: self.agent_name.clone(),
            agent_id: self.agent_id.clone(),
            state: self.state.clone(),
            version: self.version.clone(),
            schema_version: self.schema_version.clone(),
            endpoint: self.endpoint.as_ref().map(EndpointJsonOutput::from),
        })
    }
}

impl JsonOutput<CreateRemoteThreadJsonOutput> for CreateRemoteThread {
    fn convert_json_output(
        &self,
        time: String,
        sensor: String,
    ) -> Result<CreateRemoteThreadJsonOutput> {
        Ok(CreateRemoteThreadJsonOutput {
            time,
            sensor,
            agent_name: self.agent_name.clone(),
            agent_id: self.agent_id.clone(),
            source_process_guid: self.source_process_guid.clone(),
            source_process_id: self.source_process_id,
            source_image: self.source_image.clone(),
            target_process_guid: self.target_process_guid.clone(),
            target_process_id: self.target_process_id,
            target_image: self.target_image.clone(),
            new_thread_id: self.new_thread_id,
            start_address: self.start_address.clone(),
            start_module: self.start_module.clone(),
            start_function: self.start_function.clone(),
            source_user: self.source_user.clone(),
            target_user: self.target_user.clone(),
            endpoint: self.endpoint.as_ref().map(EndpointJsonOutput::from),
        })
    }
}

impl JsonOutput<RawAccessReadJsonOutput> for RawAccessRead {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<RawAccessReadJsonOutput> {
        Ok(RawAccessReadJsonOutput {
            time,
            sensor,
            agent_name: self.agent_name.clone(),
            agent_id: self.agent_id.clone(),
            process_guid: self.process_guid.clone(),
            process_id: self.process_id,
            image: self.image.clone(),
            device: self.device.clone(),
            user: self.user.clone(),
            endpoint: self.endpoint.as_ref().map(EndpointJsonOutput::from),
        })
    }
}

impl JsonOutput<ProcessAccessJsonOutput> for ProcessAccess {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<ProcessAccessJsonOutput> {
        Ok(ProcessAccessJsonOutput {
            time,
            sensor,
            agent_name: self.agent_name.clone(),
            agent_id: self.agent_id.clone(),
            source_process_guid: self.source_process_guid.clone(),
            source_process_id: self.source_process_id,
            source_thread_id: self.source_thread_id,
            source_image: self.source_image.clone(),
            target_process_guid: self.target_process_guid.clone(),
            target_process_id: self.target_process_id,
            target_image: self.target_image.clone(),
            granted_access: self.granted_access,
            call_trace: self.call_trace.clone(),
            source_user: self.source_user.clone(),
            target_user: self.target_user.clone(),
            endpoint: self.endpoint.as_ref().map(EndpointJsonOutput::from),
        })
    }
}

impl JsonOutput<RegistryObjectAddDelJsonOutput> for RegistryObjectAddDel {
    fn convert_json_output(
        &self,
        time: String,
        sensor: String,
    ) -> Result<RegistryObjectAddDelJsonOutput> {
        Ok(RegistryObjectAddDelJsonOutput {
            time,
            sensor,
            agent_name: self.agent_name.clone(),
            agent_id: self.agent_id.clone(),
            event_type: self.event_type.clone(),
            process_guid: self.process_guid.clone(),
            process_id: self.process_id,
            image: self.image.clone(),
            target_object: self.target_object.clone(),
            user: self.user.clone(),
            endpoint: self.endpoint.as_ref().map(EndpointJsonOutput::from),
        })
    }
}

impl JsonOutput<WindowsEventLogJsonOutput> for WindowsEventLog {
    fn convert_json_output(
        &self,
        time: String,
        sensor: String,
    ) -> Result<WindowsEventLogJsonOutput> {
        Ok(WindowsEventLogJsonOutput {
            time,
            sensor,
            channel: self.channel.clone(),
            provider: self.provider.clone(),
            event_id: self.event_id,
            version: self.version,
            level: self.level,
            task: self.task,
            opcode: self.opcode,
            keywords: self.keywords,
            record_id: self.record_id,
            computer: self.computer.clone(),
            user_sid: self.user_sid.clone(),
            event_data: self
                .event_data
                .as_ref()
                .map(|data| data.iter().map(Into::into).collect()),
            user_data_xml: self.user_data_xml.clone(),
            endpoint: (&self.endpoint).into(),
        })
    }
}

impl JsonOutput<AmsiJsonOutput> for Amsi {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<AmsiJsonOutput> {
        Ok(AmsiJsonOutput {
            time,
            sensor,
            app_name: self.app_name.clone(),
            app_family: self.app_family.clone(),
            content_name: self.content_name.clone(),
            session: self.session,
            process_id: self.process_id,
            process_start_time: self.process_start_time.map(format_nanos),
            process_image: self.process_image.clone(),
            user_sid: self.user_sid.clone(),
            content_state: self.content_state.clone(),
            content_text: self.content_text.clone(),
            content_bytes: self.content_bytes.as_deref().map(to_hex),
            original_size: self.original_size,
            truncated: self.truncated,
            content_sha256: self.content_sha256.clone(),
            stored_sha256: self.stored_sha256.clone(),
            suppressed_count: self.suppressed_count,
            provider_dropped: self.provider_dropped,
            endpoint: (&self.endpoint).into(),
        })
    }
}

impl JsonOutput<EtwJsonOutput> for Etw {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<EtwJsonOutput> {
        Ok(EtwJsonOutput {
            time,
            sensor,
            provider: self.provider.clone(),
            provider_guid: self.provider_guid.to_string(),
            event_id: self.event_id,
            version: self.version,
            level: self.level,
            opcode: self.opcode,
            task: self.task,
            keywords: self.keywords,
            process_id: self.process_id,
            thread_id: self.thread_id,
            process_start_time: self.process_start_time.map(format_nanos),
            process_image: self.process_image.clone(),
            properties: self.properties.iter().map(Into::into).collect(),
            endpoint: (&self.endpoint).into(),
        })
    }
}

impl JsonOutput<MacosProcessExecJsonOutput> for MacosProcessExec {
    fn convert_json_output(
        &self,
        time: String,
        sensor: String,
    ) -> Result<MacosProcessExecJsonOutput> {
        Ok(MacosProcessExecJsonOutput {
            time,
            sensor,
            action: self.action.clone(),
            process_id: self.process_id,
            image: self.image.clone(),
            signing_id: self.signing_id.clone(),
            team_id: self.team_id.clone(),
            platform_binary: self.platform_binary,
            user_id: self.user_id,
            user: self.user.clone(),
            command_line: self.command_line.clone(),
            args: self.args.clone(),
            args_truncated: self.args_truncated,
            current_directory: self.current_directory.clone(),
            script_path: self.script_path.clone(),
            tty: self.tty.clone(),
            cdhash: self.cdhash.clone(),
            sha256: self.sha256.clone(),
            quarantined: self.quarantined,
            previous_process_key: self.previous_process_key.as_deref().map(to_hex),
            parent_process_key: self.parent_process_key.as_deref().map(to_hex),
            parent_process_id: self.parent_process_id,
            parent_image: self.parent_image.clone(),
            parent_command_line: self.parent_command_line.clone(),
            responsible_process_key: self.responsible_process_key.as_deref().map(to_hex),
            responsible_image: self.responsible_image.clone(),
            endpoint: (&self.endpoint).into(),
        })
    }
}

impl JsonOutput<MacosProcessExitJsonOutput> for MacosProcessExit {
    fn convert_json_output(
        &self,
        time: String,
        sensor: String,
    ) -> Result<MacosProcessExitJsonOutput> {
        Ok(MacosProcessExitJsonOutput {
            time,
            sensor,
            action: self.action.clone(),
            process_id: self.process_id,
            image: self.image.clone(),
            signing_id: self.signing_id.clone(),
            team_id: self.team_id.clone(),
            platform_binary: self.platform_binary,
            user_id: self.user_id,
            user: self.user.clone(),
            exit_code: self.exit_code,
            signal: self.signal,
            endpoint: (&self.endpoint).into(),
        })
    }
}

impl JsonOutput<MacosFileJsonOutput> for MacosFile {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<MacosFileJsonOutput> {
        Ok(MacosFileJsonOutput {
            time,
            sensor,
            action: self.action.clone(),
            process_id: self.process_id,
            image: self.image.clone(),
            signing_id: self.signing_id.clone(),
            team_id: self.team_id.clone(),
            platform_binary: self.platform_binary,
            user_id: self.user_id,
            user: self.user.clone(),
            target_filename: self.target_filename.clone(),
            previous_filename: self.previous_filename.clone(),
            endpoint: (&self.endpoint).into(),
        })
    }
}

impl JsonOutput<MacosNetworkJsonOutput> for MacosNetwork {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<MacosNetworkJsonOutput> {
        Ok(MacosNetworkJsonOutput {
            time,
            sensor,
            action: self.action.clone(),
            flow_id: self.flow_id.to_string(),
            process_id: self.process_id,
            image: self.image.clone(),
            signing_id: self.signing_id.clone(),
            team_id: self.team_id.clone(),
            platform_binary: self.platform_binary,
            user_id: self.user_id,
            user: self.user.clone(),
            via_process_id: self.via_process_id,
            via_image: self.via_image.clone(),
            protocol: self.protocol,
            initiated: self.initiated,
            local_ip: self.local_ip,
            local_port: self.local_port,
            remote_ip: self.remote_ip,
            remote_port: self.remote_port,
            remote_hostname: self.remote_hostname.clone(),
            dns_query: self.dns_query.clone(),
            dns_count: self.dns_count,
            ended_at: self.ended_at.map(format_nanos),
            bytes_in: self.bytes_in,
            bytes_out: self.bytes_out,
            endpoint: (&self.endpoint).into(),
        })
    }
}

impl JsonOutput<MacosEventJsonOutput> for MacosEvent {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<MacosEventJsonOutput> {
        Ok(MacosEventJsonOutput {
            time,
            sensor,
            senta_kind: self.senta_kind,
            event: self.event.clone(),
            process_id: self.process_id,
            image: self.image.clone(),
            signing_id: self.signing_id.clone(),
            team_id: self.team_id.clone(),
            platform_binary: self.platform_binary,
            user_id: self.user_id,
            user: self.user.clone(),
            submitter_image: self.submitter_image.clone(),
            fields: self.fields.iter().map(Into::into).collect(),
            endpoint: (&self.endpoint).into(),
        })
    }
}

impl JsonOutput<JournaldJsonOutput> for Journald {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<JournaldJsonOutput> {
        Ok(JournaldJsonOutput {
            time,
            sensor,
            fields: self
                .fields
                .as_ref()
                .map(|fields| fields.iter().map(Into::into).collect()),
            endpoint: (&self.endpoint).into(),
        })
    }
}

impl JsonOutput<AuditdJsonOutput> for Auditd {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<AuditdJsonOutput> {
        Ok(AuditdJsonOutput {
            time,
            sensor,
            serial: self.serial,
            records: self
                .records
                .as_ref()
                .map(|records| records.iter().map(Into::into).collect()),
            endpoint: (&self.endpoint).into(),
        })
    }
}

impl JsonOutput<Netflow5JsonOutput> for Netflow5 {
    fn convert_json_output(&self, time: String, sensor: String) -> Result<Netflow5JsonOutput> {
        Ok(Netflow5JsonOutput {
            time,
            sensor,
            src_addr: self.src_addr.to_string(),
            dst_addr: self.dst_addr.to_string(),
            next_hop: self.next_hop.to_string(),
            input: self.input,
            output: self.output,
            d_pkts: self.d_pkts,
            d_octets: self.d_octets,
            first: millis_to_secs(self.first),
            last: millis_to_secs(self.last),
            src_port: self.src_port,
            dst_port: self.dst_port,
            tcp_flags: tcp_flags(self.tcp_flags),
            prot: self.prot,
            tos: format!("{:x}", self.tos),
            src_as: self.src_as,
            dst_as: self.dst_as,
            src_mask: self.src_mask,
            dst_mask: self.dst_mask,
            sequence: self.sequence,
            engine_type: self.engine_type,
            engine_id: self.engine_id,
            sampling_mode: format!("{:x}", self.sampling_mode),
            sampling_rate: self.sampling_rate,
        })
    }
}

impl JsonOutput<Netflow9JsonOutput> for Netflow9 {
    fn convert_json_output(&self, time: String, _sensor: String) -> Result<Netflow9JsonOutput> {
        Ok(Netflow9JsonOutput {
            time,
            sequence: self.sequence,
            source_id: self.source_id,
            template_id: self.template_id,
            orig_addr: self.orig_addr.to_string(),
            orig_port: self.orig_port,
            resp_addr: self.resp_addr.to_string(),
            resp_port: self.resp_port,
            proto: self.proto,
            contents: self.contents.clone(),
        })
    }
}

fn to_string_or_empty<T: Display>(option: Option<T>) -> String {
    match option {
        Some(val) => val.to_string(),
        None => "-".to_string(),
    }
}

/// Filters for exporting events.
///
/// Some fields are only valid for specific protocol categories and will be
/// rejected at runtime if used with an incompatible `protocol`.
///
/// Protocol-dependent filters:
/// - `origAddr`, `respAddr`, `origPort`, `respPort` are only valid for
///   network-related protocols.
/// - `agentName`, `agentId` are only valid for Sysmon-related protocols.
/// - `kind` is only valid for `log` and `secu log`.
///
/// The `protocol` value must be one of the supported protocol names.
#[allow(clippy::module_name_repetitions)]
#[derive(InputObject, Serialize, Clone)]
pub struct ExportFilter {
    protocol: String,
    sensor_id: String,
    agent_name: Option<String>,
    agent_id: Option<String>,
    kind: Option<String>,
    time: Option<TimeRange>,
    orig_addr: Option<IpRange>,
    resp_addr: Option<IpRange>,
    orig_port: Option<PortRange>,
    resp_port: Option<PortRange>,
}

impl KeyExtractor for ExportFilter {
    fn get_start_key(&self) -> &str {
        &self.sensor_id
    }

    fn get_mid_key(&self) -> Option<Vec<u8>> {
        let mut mid_key = Vec::new();
        if let Some(kind) = &self.kind {
            mid_key.extend_from_slice(kind.as_bytes());
            return Some(mid_key);
        }
        if let Some(agent_name) = &self.agent_name {
            mid_key.extend_from_slice(agent_name.as_bytes());
            if let Some(agent_id) = &self.agent_id {
                mid_key.push(0);
                mid_key.extend_from_slice(agent_id.as_bytes());
            }
            return Some(mid_key);
        }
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

impl TimestampKeyExtractor for ExportFilter {
    fn get_range_start_key(&self) -> (Option<DateTime>, Option<DateTime>) {
        if let Some(time) = &self.time {
            (time.start, time.end)
        } else {
            (None, None)
        }
    }
}

impl RawEventFilter for ExportFilter {
    fn check(
        &self,
        orig_addr: Option<IpAddr>,
        resp_addr: Option<IpAddr>,
        orig_port: Option<u16>,
        resp_port: Option<u16>,
        _log_level: Option<String>,
        _log_contents: Option<String>,
        _text: Option<String>,
        _sensor: Option<String>,
        agent_id: Option<String>,
        _service_name: Option<String>,
    ) -> Result<bool> {
        Ok(check_address(self.orig_addr.as_ref(), orig_addr)?
            && check_address(self.resp_addr.as_ref(), resp_addr)?
            && check_port(self.orig_port.as_ref(), orig_port)
            && check_port(self.resp_port.as_ref(), resp_port)
            && check_agent_id(self.agent_id.as_deref(), agent_id.as_deref()))
    }
}

struct ExportClaim {
    file: File,
    progress_path: PathBuf,
    done_path: PathBuf,
    remove_on_drop: bool,
}

impl ExportClaim {
    fn claim(dir: &Path, base: &str, extension: &str) -> Result<Self> {
        fs::create_dir_all(dir)
            .with_context(|| format!("creating export directory {}", dir.display()))?;
        for n in 0..1000 {
            let suffix = if n == 0 {
                String::new()
            } else {
                format!("_{n}")
            };
            let done_path = dir.join(format!("{base}{suffix}.{extension}"));
            let progress_path = dir.join(format!("{base}{suffix}.{extension}.dump"));
            let file = match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&progress_path)
            {
                Ok(file) => file,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(e)
                        .with_context(|| {
                            format!("creating export progress file {}", progress_path.display())
                        })
                        .map_err(Into::into);
                }
            };
            let claim = Self {
                file,
                progress_path,
                done_path,
                remove_on_drop: true,
            };
            match fs::symlink_metadata(&claim.done_path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(claim),
                Ok(_) => claim.discard()?,
                Err(e) => {
                    return Err(e)
                        .with_context(|| {
                            format!("inspecting export file {}", claim.done_path.display())
                        })
                        .map_err(Into::into);
                }
            }
        }
        Err(anyhow!(
            "no available export path in {} for {base}.{extension}",
            dir.display()
        )
        .into())
    }

    fn discard(mut self) -> Result<()> {
        fs::remove_file(&self.progress_path).with_context(|| {
            format!(
                "removing export progress file {}",
                self.progress_path.display()
            )
        })?;
        self.remove_on_drop = false;
        Ok(())
    }

    fn rename(mut self) -> Result<String> {
        fs::rename(&self.progress_path, &self.done_path).with_context(|| {
            format!(
                "renaming export progress file {} to {}",
                self.progress_path.display(),
                self.done_path.display()
            )
        })?;
        self.remove_on_drop = false;
        Ok(format!("export file success: {}", self.done_path.display()))
    }
}

impl Drop for ExportClaim {
    fn drop(&mut self) {
        if self.remove_on_drop
            && let Err(e) = fs::remove_file(&self.progress_path)
        {
            warn!(
                "Failed to remove export progress file {}: {e}",
                self.progress_path.display()
            );
        }
    }
}

async fn handle_export(
    ctx: &Context<'_>,
    filter: &ExportFilter,
    export_type: String,
) -> Result<String> {
    let now = jiff::ZonedDateTime::now();
    start_export(
        ctx.data::<Database>()?,
        ctx.data::<PathBuf>()?,
        ctx.data::<NodeName>()?,
        ctx.data::<TaskTracker>()?,
        filter,
        export_type,
        &now,
    )
    .await
}

async fn start_export(
    db: &Database,
    path: &Path,
    node_name: &NodeName,
    tracker: &TaskTracker,
    filter: &ExportFilter,
    export_type: String,
    now: &jiff::ZonedDateTime,
) -> Result<String> {
    info!(
        "File export request received. Protocol: {}, Sensor: {}, Format: {export_type}",
        filter.protocol, filter.sensor_id
    );
    let base = format!(
        "{}_{}{}",
        filter.protocol,
        filter
            .kind
            .as_ref()
            .map_or(String::new(), |k| format!("{k}_")),
        now.strftime("%Y%m%d_%H%M%S")
    )
    .replace(' ', "");
    let done_path =
        export_by_protocol(tracker, db.clone(), filter, export_type, path, &base).await?;
    Ok(format!("{}@{}", done_path.display(), node_name.0))
}

#[Object]
impl ExportQuery {
    /// Exports matching events to a file and returns the download path.
    ///
    /// `exportType` must be either `csv` or `json`.
    /// The allowed filter fields depend on the selected protocol.
    ///
    /// Supported filter categories:
    /// - IP/port filters (`origAddr`, `respAddr`, `origPort`, `respPort`) are
    ///   supported only for network-related protocols.
    /// - Agent filters (`agentName`, `agentId`) are supported only for
    ///   Sysmon-related protocols.
    /// - `kind` is supported only for log-related protocols such as `log` and
    ///   `secu log`.
    ///
    /// # Errors
    ///
    /// Returns an error if `exportType` is not supported or if the filter
    /// contains fields that are invalid for the selected protocol.
    async fn export(
        &self,
        ctx: &Context<'_>,
        export_type: String,
        filter: ExportFilter,
    ) -> Result<String> {
        super::validate_key_time_range(filter.time.as_ref())?;
        if !ADDRESS_PROTOCOL.contains(&filter.protocol.as_str()) {
            // check sysmon type/log type/time_series/statistics filter format
            if filter.orig_addr.is_some()
                || filter.resp_addr.is_some()
                || filter.orig_port.is_some()
                || filter.resp_port.is_some()
            {
                return Err(anyhow!("Invalid ip/port input").into());
            }
        }
        if !SYSMON_EVENT_TYPES.contains(&filter.protocol.as_str()) {
            // check network/log type/time_series/netflow/statistics filter format
            if filter.agent_name.is_some() || filter.agent_id.is_some() {
                return Err(anyhow!("Invalid kind/agent_name/agent_id input").into());
            }
        }
        if !LOG_EVENT_TYPES.contains(&filter.protocol.as_str()) {
            // check sysmon/network/time_series/netflow/statistics filter format
            if filter.kind.is_some() {
                return Err(anyhow!("Invalid kind/agent_name/agent_id input").into());
            }
        }

        // check export file type
        if !(export_type.eq("csv") || export_type.eq("json")) {
            return Err(anyhow!("Invalid export file format").into());
        }

        let handler = handle_export;

        events_in_cluster!(
            async_handler
            ctx,
            filter,
            filter.sensor_id,
            handler,
            Exports,
            exports::Variables,
            exports::ResponseData,
            export,
            String,
            with_extra_handler_args (export_type),
            with_extra_query_args (export_type := export_type)
        )
    }
}

/// Spawns the export as a detached task registered in the generation's
/// top-level [`TaskTracker`].
///
/// The export work never lives in the GraphQL request future: the `export`
/// mutation returns the download path without awaiting it, so a dropped request
/// future — the web graceful-shutdown timeout included — has nothing of the
/// job's to cancel. Registering the task in the tracker is what ties its
/// lifetime to shutdown: the drain in `shutdown_generation` waits for it before
/// `database.shutdown()`, so an export accepted before shutdown finishes
/// reading RocksDB and writing its file rather than being cut off.
///
/// Permitted loss and cleanup: the task ignores its cancellation token on
/// purpose — an accepted export runs to completion and is only ever waited on,
/// never cancelled. The claim cleans up partial output on failure. New exports
/// stop arriving because web-first shutdown stops the web server accepting
/// requests, not because this path refuses them; a `SpawnError` here therefore
/// only happens in the narrow window where the tracker is already closed, and
/// it is reported through the same logging path as an export failure.
// Keep all protocol dispatches together so their stores and export formats are visible.
#[allow(clippy::too_many_lines)]
async fn export_by_protocol(
    tracker: &TaskTracker,
    db: Database,
    filter: &ExportFilter,
    export_type: String,
    path: &Path,
    base: &str,
) -> Result<PathBuf> {
    let filter = filter.clone();
    let protocol = filter.protocol.as_str();

    macro_rules! spawn_export {
        ($store_method:ident, $process_fn:ident) => {{
            crate::storage::read::read_step(|| {
                let claim = ExportClaim::claim(path, base, &export_type)?;
                let done_path = claim.done_path.clone();
                // The token is ignored: an accepted export is waited on by the
                // drain, never cancelled, so it runs to completion.
                let spawn_result = tracker.spawn("export", move |_cancel| async move {
                    #[cfg(test)]
                    let _finished_guard = {
                        let control = claim.done_path.parent().and_then(|destination| {
                            export_test_controls()
                                .lock()
                                .expect("lock")
                                .get(destination)
                                .cloned()
                        });
                        if let Some(control) = control {
                            let guard = ExportTestFinishedGuard(Arc::clone(&control.finished));
                            control.started.notify_one();
                            control.release.notified().await;
                            Some(guard)
                        } else {
                            None
                        }
                    };

                    let owned_claim = claim;
                    if let Ok(store) = db.$store_method() {
                        match $process_fn(&store, &filter, &export_type, owned_claim).await {
                            Ok(result) => info!("{}", result),
                            Err(e) => error!("Failed to export file: {:?}", e),
                        }
                    } else {
                        crate::storage::read::read_step(|| drop(owned_claim)).await;
                        error!("Failed to open db store");
                    }
                });
                Ok::<_, async_graphql::Error>((spawn_result, done_path))
            })
            .await?
        }};
    }

    let (spawn_result, done_path) = match protocol {
        "conn" => spawn_export!(conn_store, process_export),
        "dns" => spawn_export!(dns_store, process_export),
        "malformed_dns" => spawn_export!(malformed_dns_store, process_export),
        "http" => spawn_export!(http_store, process_export),
        "log" => spawn_export!(log_store, process_export),
        "rdp" => spawn_export!(rdp_store, process_export),
        "smtp" => spawn_export!(smtp_store, process_export),
        "periodic time series" => spawn_export!(periodic_time_series_store, process_export),
        "ntlm" => spawn_export!(ntlm_store, process_export),
        "kerberos" => spawn_export!(kerberos_store, process_export),
        "ssh" => spawn_export!(ssh_store, process_export),
        "dce rpc" => spawn_export!(dce_rpc_store, process_export),
        "op_log" => spawn_export!(op_log_store, process_oplog_export),
        "ftp" => spawn_export!(ftp_store, process_export),
        "mqtt" => spawn_export!(mqtt_store, process_export),
        "ldap" => spawn_export!(ldap_store, process_export),
        "tls" => spawn_export!(tls_store, process_export),
        "smb" => spawn_export!(smb_store, process_export),
        "nfs" => spawn_export!(nfs_store, process_export),
        "bootp" => spawn_export!(bootp_store, process_export),
        "dhcp" => spawn_export!(dhcp_store, process_export),
        "arp" => spawn_export!(arp_store, process_export),
        "tcp syn" => spawn_export!(tcp_syn_store, process_export),
        "llmnr" => spawn_export!(llmnr_store, process_export),
        "mdns" => spawn_export!(mdns_store, process_export),
        "nbns" => spawn_export!(nbns_store, process_export),
        "ssdp" => spawn_export!(ssdp_store, process_export),
        "ndp" => spawn_export!(ndp_store, process_export),
        "dhcpv6" => spawn_export!(dhcpv6_store, process_export),
        "radius" => spawn_export!(radius_store, process_export),
        "icmp" => spawn_export!(icmp_store, process_export),
        "statistics" => spawn_export!(statistics_store, process_statistics_export),
        "process create" => spawn_export!(process_create_store, process_export),
        "file create time" => spawn_export!(file_create_time_store, process_export),
        "network_connect" => spawn_export!(network_connect_store, process_export),
        "process terminate" => spawn_export!(process_terminate_store, process_export),
        "image load" => spawn_export!(image_load_store, process_export),
        "file create" => spawn_export!(file_create_store, process_export),
        "registry value set" => spawn_export!(registry_value_set_store, process_export),
        "registry key rename" => spawn_export!(registry_key_rename_store, process_export),
        "file create stream hash" => spawn_export!(file_create_stream_hash_store, process_export),
        "pipe event" => spawn_export!(pipe_event_store, process_export),
        "dns query" => spawn_export!(dns_query_store, process_export),
        "file delete" => spawn_export!(file_delete_store, process_export),
        "process tamper" => spawn_export!(process_tamper_store, process_export),
        "file delete detected" => spawn_export!(file_delete_detected_store, process_export),
        "netflow5" => spawn_export!(netflow5_store, process_export),
        "netflow9" => spawn_export!(netflow9_store, process_export),
        "secu log" => spawn_export!(secu_log_store, process_export),
        "driver load" => spawn_export!(driver_load_store, process_export),
        "sysmon error" => spawn_export!(sysmon_error_store, process_export),
        "sysmon config change" => spawn_export!(sysmon_config_change_store, process_export),
        "sysmon service state change" => {
            spawn_export!(sysmon_service_state_change_store, process_export)
        }
        "create remote thread" => spawn_export!(create_remote_thread_store, process_export),
        "raw access read" => spawn_export!(raw_access_read_store, process_export),
        "process access" => spawn_export!(process_access_store, process_export),
        "registry object add del" => spawn_export!(registry_object_add_del_store, process_export),
        "endpoint windows event log" => {
            spawn_export!(endpoint_windows_event_log_store, process_export)
        }
        "endpoint journald" => spawn_export!(endpoint_journald_store, process_export),
        "endpoint auditd" => spawn_export!(endpoint_auditd_store, process_export),
        "endpoint amsi" => spawn_export!(endpoint_amsi_store, process_export),
        "endpoint etw" => spawn_export!(endpoint_etw_store, process_export),
        "endpoint macos process exec" => {
            spawn_export!(endpoint_macos_process_exec_store, process_export)
        }
        "endpoint macos process exit" => {
            spawn_export!(endpoint_macos_process_exit_store, process_export)
        }
        "endpoint macos file" => spawn_export!(endpoint_macos_file_store, process_export),
        "endpoint macos network" => spawn_export!(endpoint_macos_network_store, process_export),
        "endpoint macos event" => spawn_export!(endpoint_macos_event_store, process_export),
        "endpoint host state" => spawn_export!(endpoint_host_state_store, process_export),
        none => return Err(anyhow!("{none}: Unknown protocol").into()),
    };

    if let Err(e) = spawn_result {
        // The tracker is already closed, which only happens once shutdown has
        // begun. Report it through the same path as an export failure rather
        // than adding a separate refusal path; web-first shutdown is what keeps
        // new export requests from reaching here in the first place.
        error!("Failed to register export task for draining: {e}");
    }

    Ok(done_path)
}

async fn process_export<T, N>(
    store: &RawEventStore<'_, T>,
    filter: &(impl RawEventFilter + KeyExtractor),
    export_type: &str,
    claim: ExportClaim,
) -> Result<String>
where
    T: DeserializeOwned + Display + EventFilter + JsonOutput<N> + Send + Serialize,
    N: Serialize,
{
    let prefix = StorageKey::builder()
        .start_key(filter.get_start_key())
        .mid_key(filter.get_mid_key())
        .build()
        .key();
    let (start, end) = filter.get_range_end_key();
    let iter = crate::storage::read::read_step(|| {
        store.timestamp_range_read_iter(&prefix, start, end, None, Direction::Forward, false)
    })
    .await;
    export_file::<_, T, N>(
        iter,
        filter,
        export_type,
        claim,
        prefix.len() + TIMESTAMP_SIZE,
    )
    .await
}

async fn process_oplog_export(
    store: &RawEventStore<'_, OpLog>,
    filter: &(impl RawEventFilter + TimestampKeyExtractor),
    export_type: &str,
    claim: ExportClaim,
) -> Result<String> {
    let (start, end) = filter.get_range_start_key();
    let iter = crate::storage::read::read_step(|| {
        store.timestamp_range_read_iter(&[], start, end, None, Direction::Forward, false)
    })
    .await;
    export_oplog_file(iter, filter, export_type, claim).await
}

async fn process_statistics_export(
    store: &RawEventStore<'_, Statistics>,
    filter: &(impl RawEventFilter + KeyExtractor),
    export_type: &str,
    claim: ExportClaim,
) -> Result<String> {
    let sensor = filter.get_start_key();
    let cores = match store.statistics_cores_bounded(sensor).await {
        Ok(cores) => cores,
        Err(error) => {
            return crate::storage::read::read_step(move || {
                drop(claim);
                Err(
                    anyhow!("failed to look up the statistics cores of sensor {sensor}: {error}")
                        .into(),
                )
            })
            .await;
        }
    };
    let mut iter_vec = Vec::new();
    for core in cores {
        let prefix = StorageKey::builder()
            .start_key(sensor)
            .mid_key(Some(core.to_be_bytes().to_vec()))
            .build()
            .key();
        let (start, end) = filter.get_range_end_key();
        let iter = crate::storage::read::read_step(|| {
            store.timestamp_range_read_iter(&prefix, start, end, None, Direction::Forward, false)
        })
        .await;
        iter_vec.push(super::read::DecodedRows::new(
            iter,
            prefix.len() + TIMESTAMP_SIZE,
        ));
    }
    export_statistic_file(iter_vec, filter, export_type, claim).await
}

async fn export_file<I, T, N>(
    iter: I,
    filter: &(impl RawEventFilter + KeyExtractor),
    export_type: &str,
    mut claim: ExportClaim,
    minimum_key_len: usize,
) -> Result<String>
where
    I: Iterator<Item = std::result::Result<crate::storage::RawValue, rocksdb::Error>>,
    T: DeserializeOwned + Display + EventFilter + JsonOutput<N> + Serialize,
    N: Serialize,
{
    use crate::storage::read::{range_part, read_step};
    let result = async {
        let mut iter = iter.peekable();
        let mut invalid_data_cnt: u32 = 0;
        loop {
            let done = read_step(|| {
                let part = range_part(&mut iter, usize::MAX);
                let done = part.is_empty();
                for item in part {
                    if item
                        .as_ref()
                        .is_ok_and(|(key, _)| key.len() < minimum_key_len)
                    {
                        continue;
                    }
                    let item = item.map_err(anyhow::Error::from).and_then(|(key, value)| {
                        Ok((key, crate::storage::decode_record::<T>(&value)?))
                    });
                    let Ok((key, value)) = item else {
                        invalid_data_cnt += 1;
                        continue;
                    };
                    write_filtered_data_to_file(
                        filter,
                        export_type,
                        &key,
                        &value,
                        &mut claim.file,
                    )?;
                }
                Ok::<_, async_graphql::Error>(done)
            })
            .await?;
            if done {
                break;
            }
        }
        if invalid_data_cnt > 1 {
            warn!("Failed to read database or invalid data #{invalid_data_cnt}");
        }
        Ok::<_, async_graphql::Error>(())
    }
    .await;
    crate::storage::read::read_step(move || {
        result?;
        claim.rename()
    })
    .await
}

async fn export_oplog_file<I>(
    iter: I,
    filter: &impl RawEventFilter,
    export_type: &str,
    mut claim: ExportClaim,
) -> Result<String>
where
    I: Iterator<Item = std::result::Result<crate::storage::RawValue, rocksdb::Error>>,
{
    use crate::storage::read::{range_part, read_step};
    let result = async {
        let mut iter = iter.peekable();
        let mut invalid_data_cnt: u32 = 0;
        loop {
            let done = read_step(|| {
                let part = range_part(&mut iter, usize::MAX);
                let done = part.is_empty();
                for item in part {
                    if item
                        .as_ref()
                        .is_ok_and(|(key, _)| key.len() < TIMESTAMP_SIZE)
                    {
                        continue;
                    }
                    let item = item.map_err(anyhow::Error::from).and_then(|(key, value)| {
                        Ok((key, crate::storage::decode_record::<OpLog>(&value)?))
                    });
                    let Ok((key, value)) = item else {
                        invalid_data_cnt += 1;
                        continue;
                    };
                    write_oplog_data_to_file(filter, export_type, &key, &value, &mut claim.file)?;
                }
                Ok::<_, async_graphql::Error>(done)
            })
            .await?;
            if done {
                break;
            }
        }
        if invalid_data_cnt > 1 {
            warn!("Failed to read database or invalid data #{invalid_data_cnt}");
        }
        Ok::<_, async_graphql::Error>(())
    }
    .await;
    crate::storage::read::read_step(move || {
        result?;
        claim.rename()
    })
    .await
}

async fn export_statistic_file<I>(
    mut statistics_vec: Vec<I>,
    filter: &(impl RawEventFilter + KeyExtractor),
    export_type: &str,
    mut claim: ExportClaim,
) -> Result<String>
where
    I: super::read::EventRows<Statistics>,
{
    let result = async {
        // store the first value of all iters in a comparison vector.
        let mut iter_next_values = Vec::with_capacity(statistics_vec.len());
        let mut invalid_data_cnt: u32 = 0;
        let mut index = 0;
        while index < statistics_vec.len() {
            let iter = statistics_vec
                .get_mut(index)
                .expect("index is below the iterator count");
            loop {
                match iter.read_next().await {
                    Some(Ok(item)) => {
                        iter_next_values.push(item);
                        index += 1;
                        break;
                    }
                    Some(Err(_)) => invalid_data_cnt += 1,
                    None => {
                        statistics_vec.remove(index);
                        break;
                    }
                }
            }
        }

        while !iter_next_values.is_empty() {
            // select the value and index with the smallest timestamp.
            let (min_index, (key, value)) = iter_next_values.iter().enumerate().fold(
                (0, (&iter_next_values[0].0, &iter_next_values[0].1)),
                |(min_index, (min_key, min_value)), (index, (key, value))| {
                    let timestamp = i64::from_be_bytes(
                        key[(key.len() - TIMESTAMP_SIZE)..]
                            .try_into()
                            .expect("an eight-byte slice converts to [u8; 8]"),
                    );
                    let min_timestamp = i64::from_be_bytes(
                        min_key[(min_key.len() - TIMESTAMP_SIZE)..]
                            .try_into()
                            .expect("an eight-byte slice converts to [u8; 8]"),
                    );
                    if timestamp < min_timestamp {
                        (index, (key, value))
                    } else {
                        (min_index, (min_key, min_value))
                    }
                },
            );

            crate::storage::read::read_step(|| {
                write_filtered_data_to_file(filter, export_type, key, value, &mut claim.file)
            })
            .await?;

            // change the value of the selected iter to the following value.
            if let Some(iter) = statistics_vec.get_mut(min_index) {
                loop {
                    match iter.read_next().await {
                        Some(Ok(item)) => {
                            *iter_next_values
                                .get_mut(min_index)
                                .expect("The index is one of the actual elements in the vector, so it is always valid.") = item;
                            break;
                        }
                        Some(Err(_)) => {
                            // deserialize fail
                            invalid_data_cnt += 1;
                        }
                        None => {
                            // No value to call with the iterator.
                            let _ = statistics_vec.remove(min_index);
                            let _ = iter_next_values.remove(min_index);
                            break;
                        }
                    }
                }
            }
        }

        if invalid_data_cnt > 1 {
            warn!("Failed to read database or invalid data #{invalid_data_cnt}");
        }
        Ok::<_, async_graphql::Error>(())
    }
    .await;
    crate::storage::read::read_step(move || {
        result?;
        claim.rename()
    })
    .await
}

fn write_filtered_data_to_file<T, N>(
    filter: &(impl RawEventFilter + KeyExtractor),
    export_type: &str,
    key: &[u8],
    value: &T,
    writer: &mut File,
) -> Result<()>
where
    T: Display + EventFilter + JsonOutput<N> + Serialize,
    N: Serialize,
{
    if let Ok(true) = filter.check(
        value.orig_addr(),
        value.resp_addr(),
        value.orig_port(),
        value.resp_port(),
        value.log_level(),
        value.log_contents(),
        value.text(),
        value.sensor(),
        value.agent_id(),
        value.service_name(),
    ) {
        let (sensor, timestamp) = parse_key(key)?;
        let time = DateTime::from_timestamp_nanos(timestamp).format_unix_seconds_with_nanos();

        match export_type {
            "csv" => {
                writeln!(writer, "{time}\t{sensor}\t{value}")?;
            }
            "json" => {
                let json_data = value.convert_json_output(time, sensor.to_string())?;
                let json_data = serde_json::to_string(&json_data)?;
                writeln!(writer, "{json_data}")?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn write_oplog_data_to_file(
    filter: &impl RawEventFilter,
    export_type: &str,
    key: &[u8],
    value: &OpLog,
    writer: &mut File,
) -> Result<()> {
    if let Ok(true) = filter.check(
        value.orig_addr(),
        value.resp_addr(),
        value.orig_port(),
        value.resp_port(),
        value.log_level(),
        value.log_contents(),
        value.text(),
        value.sensor(),
        value.agent_id(),
        value.service_name(),
    ) {
        let timestamp = parse_oplog_key(key)?;
        let time = DateTime::from_timestamp_nanos(timestamp).format_unix_seconds_with_nanos();
        // For OpLog, the sensor info is stored in the value itself
        let sensor = &value.sensor;

        match export_type {
            "csv" => {
                writeln!(writer, "{time}\t{sensor}\t{value}")?;
            }
            "json" => {
                let json_data = value.convert_json_output(time, sensor.clone())?;
                let json_data = serde_json::to_string(&json_data)?;
                writeln!(writer, "{json_data}")?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn parse_key(key: &[u8]) -> anyhow::Result<(Cow<'_, str>, i64)> {
    if let Some(pos) = key.iter().position(|x| *x == 0)
        && let Some(s) = key.get(..pos)
    {
        let sensor = String::from_utf8_lossy(s);
        if let Some(t) = key.get(key.len() - 8..) {
            let timestamp = i64::from_be_bytes(t.try_into()?);
            return Ok((sensor, timestamp));
        }
    }
    Err(anyhow!("Invalid key"))
}

/// Parses an `OpLog` key which uses a timestamp-prefix format.
///
/// `OpLog` keys are structured as: `[timestamp:8 bytes][sequence_number:8 bytes]`
/// where both values are big-endian encoded.
fn parse_oplog_key(key: &[u8]) -> anyhow::Result<i64> {
    if key.len() >= TIMESTAMP_SIZE {
        let timestamp_bytes: [u8; TIMESTAMP_SIZE] = key[..TIMESTAMP_SIZE]
            .try_into()
            .map_err(|_| anyhow!("Invalid OpLog key: failed to extract timestamp"))?;
        Ok(i64::from_be_bytes(timestamp_bytes))
    } else {
        Err(anyhow!("Invalid OpLog key: key too short"))
    }
}

fn to_vec_string<T>(vec: &[T]) -> Vec<String>
where
    T: Display,
{
    if vec.is_empty() {
        vec!["-".to_string()]
    } else {
        vec.iter().map(ToString::to_string).collect::<Vec<_>>()
    }
}

#[cfg(feature = "cluster")]
macro_rules! impl_from_giganto_export_filter_for_graphql_client {
    ($($autogen_mod:ident),*) => {
        $(
            impl From<ExportFilter> for $autogen_mod::ExportFilter {
                fn from(filter: ExportFilter) -> Self {
                    Self {
                        protocol: filter.protocol,
                        sensor_id: filter.sensor_id,
                        agent_name: filter.agent_name,
                        agent_id: filter.agent_id,
                        kind: filter.kind,
                        time: filter.time.map(Into::into),
                        orig_addr: filter.orig_addr.map(Into::into),
                        resp_addr: filter.resp_addr.map(Into::into),
                        orig_port: filter.orig_port.map(Into::into),
                        resp_port: filter.resp_port.map(Into::into),
                    }
                }
            }
        )*
    };
}

#[cfg(feature = "cluster")]
impl_from_giganto_range_structs_for_graphql_client!(exports);
#[cfg(feature = "cluster")]
impl_from_giganto_export_filter_for_graphql_client!(exports);
