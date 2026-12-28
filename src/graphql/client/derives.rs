#![allow(clippy::enum_variant_names)]

use graphql_client::GraphQLQuery;

type DateTime = crate::datetime::DateTime;

use crate::graphql::{
    StringNumberI64, StringNumberU32, StringNumberU64, StringNumberUsize,
    endpoint_host_state::EndpointHostStateKind,
    network::conditions::{DetectionsMode, TrafficDirection},
};

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/network_raw_events.graphql",
    response_derives = "Clone, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct NetworkRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/sysmon_events.graphql",
    response_derives = "Clone, PartialEq"
)]
pub struct SysmonEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/conn_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct ConnRawEvents;

/// A cluster query for the capture points of a sensor.
#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/capture_origins.graphql",
    response_derives = "Clone, PartialEq"
)]
pub struct CaptureOrigins;

/// A cluster query for the session of a record.
#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/network_session.graphql",
    response_derives = "Clone, PartialEq"
)]
pub struct NetworkSession;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/dns_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct DnsRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/malformed_dns_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct MalformedDnsRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/dce_rpc_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct DceRpcRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/http_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct HttpRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/rdp_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct RdpRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/bootp_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct BootpRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/dhcp_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct DhcpRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/radius_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct RadiusRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/icmp_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct IcmpRawEvents;

// Currently, `PeriodicTimeSeries` is not used in cluster mode. However, this API may be extended
// for use in the future. For now, `#[allow(dead_code)]` is applied to suppress clippy warnings.
#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/periodic_time_series.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
#[allow(dead_code)]
pub struct PeriodicTimeSeries;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/process_create_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct ProcessCreateEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/file_create_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct FileCreateEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/file_delete_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct FileDeleteEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/registry_value_set_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct RegistryValueSetEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/file_create_time_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct FileCreateTimeEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/network_connect_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct NetworkConnectEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/process_terminate_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct ProcessTerminateEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/image_load_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct ImageLoadEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/registry_key_rename_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct RegistryKeyRenameEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/file_create_stream_hash_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct FileCreateStreamHashEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/pipe_event_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct PipeEventEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/dns_query_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct DnsQueryEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/process_tamper_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct ProcessTamperEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/file_delete_detected_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct FileDeleteDetectedEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/ftp_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct FtpRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/kerberos_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct KerberosRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/ldap_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct LdapRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/mqtt_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct MqttRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/nfs_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct NfsRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/ntlm_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct NtlmRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/smb_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct SmbRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/smtp_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct SmtpRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/ssh_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct SshRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/tls_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct TlsRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/packets.graphql",
    response_derives = "Debug, Clone, PartialEq"
)]
pub(crate) struct Packets;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/pcap.graphql",
    response_derives = "Debug, Clone, PartialEq"
)]
pub(crate) struct Pcap;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_conn_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchConnRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_dns_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchDnsRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_malformed_dns_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchMalformedDnsRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_http_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchHttpRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_rdp_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchRdpRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_smtp_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchSmtpRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_ntlm_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchNtlmRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_kerberos_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchKerberosRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_ssh_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchSshRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_dce_rpc_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchDceRpcRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_ftp_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchFtpRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_mqtt_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchMqttRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_ldap_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchLdapRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_tls_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchTlsRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_smb_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchSmbRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_nfs_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchNfsRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_bootp_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchBootpRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_dhcp_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchDhcpRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_radius_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchRadiusRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_icmp_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchIcmpRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_process_create_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchProcessCreateEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_file_create_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchFileCreateEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_file_delete_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchFileDeleteEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_registry_value_set_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchRegistryValueSetEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_file_create_time_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchFileCreateTimeEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_network_connect_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchNetworkConnectEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_process_terminate_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchProcessTerminateEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_image_load_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchImageLoadEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_registry_key_rename_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchRegistryKeyRenameEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_file_create_stream_hash_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchFileCreateStreamHashEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_pipe_event_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchPipeEventEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_dns_query_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchDnsQueryEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_process_tamper_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchProcessTamperEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_file_delete_detected_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchFileDeleteDetectedEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/log_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct LogRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/netflow5_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct Netflow5RawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/netflow9_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct Netflow9RawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/secu_log_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SecuLogRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/export.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct Export;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/statistics.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct Statistics;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/driver_load_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct DriverLoadEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/create_remote_thread_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct CreateRemoteThreadEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/raw_access_read_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct RawAccessReadEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/process_access_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct ProcessAccessEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/registry_object_add_del_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct RegistryObjectAddDelEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_driver_load_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchDriverLoadEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_create_remote_thread_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchCreateRemoteThreadEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_raw_access_read_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchRawAccessReadEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_process_access_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchProcessAccessEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_registry_object_add_del_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchRegistryObjectAddDelEvents;

// `skip_serializing_none` on the three endpoint log queries keeps a relayed
// request free of the filter fields the client did not set, so that a peer of
// an earlier 0.40 release, which does not know them, accepts it.
#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/endpoint_windows_event_log_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    skip_serializing_none
)]
pub struct EndpointWindowsEventLogEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/endpoint_journald_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    skip_serializing_none
)]
pub struct EndpointJournaldEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/endpoint_auditd_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    skip_serializing_none
)]
pub struct EndpointAuditdEvents;

/// A cluster query for paginated ARP frames.
#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/arp_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct ArpRawEvents;

/// A cluster query for paginated TCP SYN fingerprints.
#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/tcp_syn_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct TcpSynRawEvents;

/// A cluster query for paginated LLMNR messages.
#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/llmnr_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct LlmnrRawEvents;

/// A cluster query for paginated mDNS messages.
#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/mdns_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct MdnsRawEvents;

/// A cluster query for paginated NBNS messages.
#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/nbns_raw_events.graphql",
    response_derives = "Clone, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct NbnsRawEvents;

/// A cluster query for paginated SSDP messages.
#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/ssdp_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct SsdpRawEvents;

/// A cluster query for paginated `IPv6` neighbor discovery packets.
#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/ndp_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct NdpRawEvents;

/// A cluster query for paginated `DHCPv6` messages.
#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/dhcpv6_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq",
    extern_enums("DetectionsMode", "TrafficDirection")
)]
pub struct Dhcpv6RawEvents;

/// A cluster query for matching ARP event times.
#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_arp_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchArpRawEvents;

/// A cluster query for matching TCP SYN fingerprints event times.
#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_tcp_syn_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchTcpSynRawEvents;

/// A cluster query for matching LLMNR storage times.
#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_llmnr_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchLlmnrRawEvents;

/// A cluster query for matching mDNS storage times.
#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_mdns_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchMdnsRawEvents;

/// A cluster query for matching NBNS storage times.
#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_nbns_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchNbnsRawEvents;

/// A cluster query for matching SSDP storage times.
#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_ssdp_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchSsdpRawEvents;

/// A cluster query for matching neighbor discovery storage times.
#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_ndp_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchNdpRawEvents;

/// A cluster query for matching `DHCPv6` messages event times.
#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_dhcpv6_raw_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchDhcpv6RawEvents;

/// A cluster query for endpoint host snapshots.
#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/endpoint_host_state_raw_events.graphql",
    response_derives = "Clone, PartialEq",
    extern_enums("EndpointHostStateKind")
)]
pub struct EndpointHostStateRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/sysmon_service_state_change_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SysmonServiceStateChangeEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_sysmon_service_state_change_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchSysmonServiceStateChangeEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/sysmon_config_change_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SysmonConfigChangeEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_sysmon_config_change_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchSysmonConfigChangeEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/sysmon_error_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SysmonErrorEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/search_sysmon_error_events.graphql",
    response_derives = "Clone, Default, PartialEq"
)]
pub struct SearchSysmonErrorEvents;

/// A cluster query for endpoint AMSI records.
#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/endpoint_amsi_raw_events.graphql",
    response_derives = "Clone, PartialEq"
)]
pub struct EndpointAmsiRawEvents;

/// A cluster query for endpoint ETW records.
#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/endpoint_etw_raw_events.graphql",
    response_derives = "Clone, PartialEq"
)]
pub struct EndpointEtwRawEvents;

/// A cluster query for macOS endpoint process execution records.
#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/endpoint_macos_process_exec_raw_events.graphql",
    response_derives = "Clone, PartialEq"
)]
pub struct EndpointMacosProcessExecRawEvents;

/// A cluster query for macOS endpoint process exit records.
#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/endpoint_macos_process_exit_raw_events.graphql",
    response_derives = "Clone, PartialEq"
)]
pub struct EndpointMacosProcessExitRawEvents;

/// A cluster query for macOS endpoint file records.
#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/endpoint_macos_file_raw_events.graphql",
    response_derives = "Clone, PartialEq"
)]
pub struct EndpointMacosFileRawEvents;

/// A cluster query for macOS endpoint network records.
#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/endpoint_macos_network_raw_events.graphql",
    response_derives = "Clone, PartialEq"
)]
pub struct EndpointMacosNetworkRawEvents;

/// A cluster query for other macOS endpoint records.
#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/endpoint_macos_event_raw_events.graphql",
    response_derives = "Clone, PartialEq"
)]
pub struct EndpointMacosEventRawEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/endpoint_verdict_events.graphql",
    response_derives = "Clone, PartialEq"
)]
pub struct EndpointVerdictEvents;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "src/graphql/client/schema/schema.graphql",
    query_path = "src/graphql/client/schema/packet_counts.graphql",
    response_derives = "Debug, Clone, PartialEq"
)]
pub(crate) struct PacketCounts;
