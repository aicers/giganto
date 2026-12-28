mod capture_origins;
mod computed;
pub(super) mod conditions;
mod scan;
mod session;
#[cfg(test)]
pub(crate) mod tests;

use std::{
    collections::BTreeSet,
    fmt::Debug,
    iter::Peekable,
    net::{IpAddr, Ipv6Addr},
};

use async_graphql::{
    Context, Object, Result, SimpleObject, Union,
    connection::{Connection, Edge, query},
};
use base64::Engine;
use giganto_client::ingest::network::{
    Arp, Bootp, Conn, DceRpc, Dhcp, Dhcpv6, Dns, Ftp, Http, Icmp, Kerberos, Ldap, Llmnr,
    MalformedDns, Mdns, Mqtt, Nbns, Ndp, Nfs, Ntlm, Radius, Rdp, Smb, Smtp, Ssdp, Ssh, TcpSyn, Tls,
};
#[cfg(feature = "cluster")]
use giganto_proc_macro::ConvertGraphQLEdgesNode;
#[cfg(feature = "cluster")]
use graphql_client::GraphQLQuery;
use num_enum::{IntoPrimitive, TryFromPrimitive};
use serde::de::DeserializeOwned;

use self::{
    capture_origins::{CaptureOrigins, handle_capture_origins},
    computed::CommunityIdSeeds,
    conditions::DetectionsMode,
    scan::{
        NetworkScanSources, ScanFields, handle_paged_network_events, parse_scan_limit,
        without_scan_limit,
    },
    session::{DEFAULT_RANGE, NetworkSession, SessionArguments, handle_network_session},
};
use super::{
    CaptureChannel, FromKeyValue, NetworkFilter, RawEventFilter, SearchFilter, StringNumberI64,
    StringNumberU32, StringNumberU64, StringNumberUsize, TimeRange, base64_engine, check_address,
    check_agent_id, check_port, collect_exist_times, endpoint_header::to_hex,
    events_vec_in_cluster, get_filtered_iter, get_time_from_key, min_max_time,
    paged_events_in_cluster,
};
use crate::datetime::DateTime;
#[cfg(feature = "cluster")]
use crate::graphql::client::{
    cluster::{
        impl_from_giganto_network_filter_for_graphql_client,
        impl_from_giganto_range_structs_for_graphql_client,
        impl_from_giganto_search_filter_for_graphql_client,
    },
    derives::{
        ArpRawEvents, BootpRawEvents, ConnRawEvents, DceRpcRawEvents, DhcpRawEvents,
        Dhcpv6RawEvents, DnsRawEvents, FtpRawEvents, HttpRawEvents, IcmpRawEvents,
        KerberosRawEvents, LdapRawEvents, LlmnrRawEvents, MalformedDnsRawEvents, MdnsRawEvents,
        MqttRawEvents, NbnsRawEvents, NdpRawEvents, NetworkRawEvents as GraphQlNetworkRawEvents,
        NfsRawEvents, NtlmRawEvents, RadiusRawEvents, RdpRawEvents, SearchArpRawEvents,
        SearchBootpRawEvents, SearchConnRawEvents, SearchDceRpcRawEvents, SearchDhcpRawEvents,
        SearchDhcpv6RawEvents, SearchDnsRawEvents, SearchFtpRawEvents, SearchHttpRawEvents,
        SearchIcmpRawEvents, SearchKerberosRawEvents, SearchLdapRawEvents, SearchLlmnrRawEvents,
        SearchMalformedDnsRawEvents, SearchMdnsRawEvents, SearchMqttRawEvents, SearchNbnsRawEvents,
        SearchNdpRawEvents, SearchNfsRawEvents, SearchNtlmRawEvents, SearchRadiusRawEvents,
        SearchRdpRawEvents, SearchSmbRawEvents, SearchSmtpRawEvents, SearchSsdpRawEvents,
        SearchSshRawEvents, SearchTcpSynRawEvents, SearchTlsRawEvents, SmbRawEvents, SmtpRawEvents,
        SsdpRawEvents, SshRawEvents, TcpSynRawEvents, TlsRawEvents, arp_raw_events,
        bootp_raw_events, conn_raw_events, dce_rpc_raw_events, dhcp_raw_events, dhcpv6_raw_events,
        dns_raw_events, ftp_raw_events, http_raw_events, icmp_raw_events, kerberos_raw_events,
        ldap_raw_events, llmnr_raw_events, malformed_dns_raw_events, mdns_raw_events,
        mqtt_raw_events, nbns_raw_events, ndp_raw_events, network_raw_events, network_session,
        nfs_raw_events, ntlm_raw_events, radius_raw_events, rdp_raw_events, search_arp_raw_events,
        search_bootp_raw_events, search_conn_raw_events, search_dce_rpc_raw_events,
        search_dhcp_raw_events, search_dhcpv6_raw_events, search_dns_raw_events,
        search_ftp_raw_events, search_http_raw_events, search_icmp_raw_events,
        search_kerberos_raw_events, search_ldap_raw_events, search_llmnr_raw_events,
        search_malformed_dns_raw_events, search_mdns_raw_events, search_mqtt_raw_events,
        search_nbns_raw_events, search_ndp_raw_events, search_nfs_raw_events,
        search_ntlm_raw_events, search_radius_raw_events, search_rdp_raw_events,
        search_smb_raw_events, search_smtp_raw_events, search_ssdp_raw_events,
        search_ssh_raw_events, search_tcp_syn_raw_events, search_tls_raw_events, smb_raw_events,
        smtp_raw_events, ssdp_raw_events, ssh_raw_events, tcp_syn_raw_events, tls_raw_events,
    },
};
use crate::{
    comm::ingest::implement::EventFilter,
    storage::{Database, FilteredIter, KeyExtractor, RawEventStore},
};

#[derive(Default)]
pub(super) struct NetworkQuery;

impl KeyExtractor for NetworkFilter {
    fn get_start_key(&self) -> &str {
        &self.sensor
    }

    // network event don't use mid key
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

impl NetworkFilter {
    /// Returns whether the filter has a condition that `check_record` applies.
    fn has_record_condition(&self) -> bool {
        self.protos.is_some()
            || self.vlans.is_some()
            || self.channels.is_some()
            || self.orig_l2_bytes.is_some()
            || self.resp_l2_bytes.is_some()
            || self.total_l2_bytes.is_some()
            || self.community_id.is_some()
            || self.detections.is_some()
            || self.direction.is_some()
    }

    /// Returns whether the addresses of `record`, those the address ranges
    /// apply to, have the direction asked for.
    fn check_direction<T: EventFilter>(&self, record: &T) -> bool {
        let Some(direction) = self.direction else {
            return true;
        };
        let (Some(networks), Some(orig), Some(resp)) = (
            self.internal_networks.as_ref(),
            record.orig_addr(),
            record.resp_addr(),
        ) else {
            return false;
        };
        direction.matches(networks.contain(orig), networks.contain(resp))
    }

    /// Returns whether the session of `record`, stored under `key`, meets the
    /// conditions that refer to it by its Community ID.
    fn check_session<T: EventFilter>(&self, key: &[u8], record: &T) -> bool {
        if self.community_id.is_none() && self.detections.is_none() {
            return true;
        }
        let id = record.community_id(self.community_id_seed.unwrap_or_default());
        check_condition(self.community_id.as_ref(), id.as_deref(), |expected, id| {
            expected == id
        }) && self.detections.as_ref().is_none_or(|detections| {
            let satisfied = id.is_some_and(|id| {
                record
                    .origin()
                    .zip(record.start_time())
                    .zip(get_time_from_key(key).ok())
                    .is_some_and(|((origin, start_time), time)| {
                        detections.are_satisfied(&id, origin, start_time, time)
                    })
            });
            match self.detections_mode.unwrap_or_default() {
                DetectionsMode::Include => satisfied,
                DetectionsMode::Exclude => !satisfied,
            }
        })
    }
}

/// Returns whether `value` meets a condition. No condition admits every record,
/// and a condition no record without the value.
fn check_condition<C, V>(
    condition: Option<&C>,
    value: Option<V>,
    matches: impl FnOnce(&C, V) -> bool,
) -> bool {
    condition.is_none_or(|condition| value.is_some_and(|value| matches(condition, value)))
}

impl RawEventFilter for NetworkFilter {
    fn check_record<T: EventFilter>(&self, key: &[u8], record: &T) -> bool {
        let origin = record.origin();
        let bytes = record
            .l2_bytes()
            .map(|(orig, resp)| (u128::from(orig), u128::from(resp)));
        check_condition(self.protos.as_ref(), record.proto(), |protos, proto| {
            protos.contains(&proto)
        }) && check_condition(
            self.vlans.as_ref(),
            origin.and_then(|origin| origin.vlan),
            |vlans, vlan| vlans.contains(&vlan),
        ) && check_condition(self.channels.as_ref(), origin, |channels, origin| {
            channels.iter().any(|channel| {
                channel.input_port == origin.input_port
                    && channel.channel_vlan == origin.channel_vlan
            })
        }) && check_condition(self.orig_l2_bytes.as_ref(), bytes, |range, (orig, _)| {
            range.contains(orig)
        }) && check_condition(self.resp_l2_bytes.as_ref(), bytes, |range, (_, resp)| {
            range.contains(resp)
        }) && check_condition(
            self.total_l2_bytes.as_ref(),
            bytes,
            |range, (orig, resp)| range.contains(orig + resp),
        ) && self.check_direction(record)
            && self.check_session(key, record)
    }

    fn has_exact_page_info(&self) -> bool {
        self.hosts.is_some() || self.ports.is_some() || self.has_record_condition()
    }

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
        _agent_id: Option<String>,
        _service_name: Option<String>,
    ) -> Result<bool> {
        Ok(check_address(self.orig_addr.as_ref(), orig_addr)?
            && check_address(self.resp_addr.as_ref(), resp_addr)?
            && check_port(self.orig_port.as_ref(), orig_port)
            && check_port(self.resp_port.as_ref(), resp_port)
            && self.hosts.as_ref().is_none_or(|ranges| {
                ranges.iter().any(|range| {
                    check_address(Some(range), orig_addr).unwrap_or(false)
                        || check_address(Some(range), resp_addr).unwrap_or(false)
                })
            })
            && self.ports.as_ref().is_none_or(|ranges| {
                ranges.iter().any(|range| {
                    check_port(Some(range), orig_port) || check_port(Some(range), resp_port)
                })
            }))
    }
}

impl RawEventFilter for SearchFilter {
    fn check(
        &self,
        orig_addr: Option<IpAddr>,
        resp_addr: Option<IpAddr>,
        orig_port: Option<u16>,
        resp_port: Option<u16>,
        _log_level: Option<String>,
        _log_contents: Option<String>,
        text: Option<String>,
        _sensor: Option<String>,
        agent_id: Option<String>,
        _service_name: Option<String>,
    ) -> Result<bool> {
        if let Some(keyword) = &self.keyword {
            if let Some(text) = text {
                if !text.to_lowercase().contains(&keyword.to_lowercase()) {
                    return Ok(false);
                }
            } else {
                return Ok(false);
            }
        }
        Ok(check_address(self.orig_addr.as_ref(), orig_addr)?
            && check_address(self.resp_addr.as_ref(), resp_addr)?
            && check_port(self.orig_port.as_ref(), orig_port)
            && check_port(self.resp_port.as_ref(), resp_port)
            && check_agent_id(self.agent_id.as_deref(), agent_id.as_deref()))
    }
}

/// Represents an event extracted from a session.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    conn_raw_events::ConnRawEventsConnRawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionConns,
    network_session::NetworkSessionNetworkSessionRecordsOnConnRawEvent,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnConnRawEvent
]))]
#[graphql(complex)]
struct ConnRawEvent {
    /// Event Time
    ///
    /// The timestamp the sensor sent with this event. The event is stored under
    /// this time, and the `time` range of a query filter matches it. Sensors send
    /// the time they created the event, not the session start time, which is
    /// `startTime`. When a different event of the same kind from the same sensor
    /// already holds this time, the event is stored at the next free nanosecond.
    time: DateTime,
    /// Source IP Address
    orig_addr: String,
    /// Source Port Number
    orig_port: u16,
    /// Destination IP Address
    resp_addr: String,
    /// Destination Port Number
    resp_port: u16,
    /// Protocol Number
    ///
    /// TCP is 6, and UDP is 17.
    proto: u8,
    /// Connection State
    ///
    /// This is only used in TCP connections.
    ///
    /// The connection state is a string of letters that represent the state of the connection. The
    /// letters are as follows:
    ///
    /// - S: The originator sent a SYN segment.
    /// - h: The responder sent a SYN ACK segment.
    /// - A: The originator sent an ACK segment.
    /// - D: The originator sent at least one segment with payload data. In this case, that was HTTP
    ///   over TCP.
    /// - a: The responder replied with an ACK segment.
    /// - d: The responder replied with at least one segment with payload data.
    /// - F: The originator sent a FIN ACK segment.
    /// - f: The responder replied with a FIN ACK segment.
    /// - R: The originator sent a RST segment.
    /// - r: The responder sent a RST segment.
    /// - T: Timeout
    ///
    /// For example, `ShDdAaFf` indicates a session without packet loss.
    conn_state: String,
    /// Start Time
    start_time: DateTime,
    /// Duration
    ///
    /// It is measured in nanoseconds.
    duration: StringNumberI64,
    /// Service Name
    service: String,
    /// Bytes Sent by Source
    orig_bytes: StringNumberU64,
    /// Bytes Received by Destination
    resp_bytes: StringNumberU64,
    /// Packets Sent by Source
    orig_pkts: StringNumberU64,
    /// Packets Received by Destination
    resp_pkts: StringNumberU64,
    /// Layer 2 Bytes Sent by Source
    orig_l2_bytes: StringNumberU64,
    /// Layer 2 Bytes Received by Destination
    resp_l2_bytes: StringNumberU64,
    /// Continued
    ///
    /// Whether this TCP record continues an earlier record of the same
    /// connection that the idle timer closed. `false` when unknown.
    continued: bool,
    /// Missed Bytes Sent by Source
    ///
    /// The bytes from the source that the sensor did not see. For TCP,
    /// `origBytes` includes them. 0 when unknown.
    orig_missed_bytes: StringNumberU64,
    /// Missed Bytes Sent by Destination
    ///
    /// The bytes from the destination that the sensor did not see. For TCP,
    /// `respBytes` includes them. 0 when unknown.
    resp_missed_bytes: StringNumberU64,
    /// Input Port
    ///
    /// The device name of the sensor's input port on which the traffic was
    /// captured. Empty when there is none, as for imported data.
    input_port: String,
    /// Channel VLAN
    ///
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `null` when it does not, or when there is no tag.
    channel_vlan: Option<u16>,
    /// VLAN
    ///
    /// The VLAN ID of the original network. `null` when untagged. It is never
    /// the channel tag, which is `channelVlan`.
    vlan: Option<u16>,
}

/// Represents an event extracted from the DNS protocol.
#[allow(clippy::struct_excessive_bools)]
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    dns_raw_events::DnsRawEventsDnsRawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionRecordsOnDnsRawEvent,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnDnsRawEvent
]))]
#[graphql(complex)]
struct DnsRawEvent {
    /// Event Time
    ///
    /// The timestamp the sensor sent with this event. The event is stored under
    /// this time, and the `time` range of a query filter matches it. Sensors send
    /// the time they created the event, not the session start time, which is
    /// `startTime`. When a different event of the same kind from the same sensor
    /// already holds this time, the event is stored at the next free nanosecond.
    time: DateTime,
    /// Source IP address
    orig_addr: String,
    /// Source Port Number
    orig_port: u16,
    /// Destination IP Address
    resp_addr: String,
    /// Destination Port Number
    resp_port: u16,
    /// Protocol Number
    ///
    /// TCP is 6, and UDP is 17.
    proto: u8,
    /// Start Time
    start_time: DateTime,
    /// Duration
    ///
    /// It is measured in nanoseconds.
    duration: StringNumberI64,
    /// Packets Sent by Source
    orig_pkts: StringNumberU64,
    /// Packets Received by Destination
    resp_pkts: StringNumberU64,
    /// Layer 2 Bytes Sent by Source
    orig_l2_bytes: StringNumberU64,
    /// Layer 2 Bytes Received by Destination
    resp_l2_bytes: StringNumberU64,
    /// Query
    query: String,
    /// Transaction ID
    trans_id: u16,
    /// Round-Trip Time
    rtt: StringNumberI64,
    /// Query Class
    qclass: u16,
    /// Query Type
    qtype: u16,
    /// Response Code
    rcode: u16,
    /// Authoritative Answer Flag
    aa_flag: bool,
    /// Truncated Flag
    tc_flag: bool,
    /// Recursion Desired Flag
    rd_flag: bool,
    /// Recursion Available Flag
    ra_flag: bool,
    /// Authenticated Data flag indicating DNSSEC validation.
    ad_flag: bool,
    /// Checking Disabled flag requesting no DNSSEC validation.
    cd_flag: bool,
    /// Resource records in the DNS answer section.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    answers: Vec<DnsResourceRecord>,
    /// Resource records in the DNS authority section.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    authorities: Vec<DnsResourceRecord>,
    /// Resource records in the DNS additional section, excluding OPT.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    additionals: Vec<DnsResourceRecord>,
    /// EDNS OPT pseudo-record, carried here and never in `additionals`.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    edns: Option<DnsEdns>,
    /// Input Port
    ///
    /// The device name of the sensor's input port on which the traffic was
    /// captured. Empty when there is none, as for imported data.
    input_port: String,
    /// Channel VLAN
    ///
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `null` when it does not, or when there is no tag.
    channel_vlan: Option<u16>,
    /// VLAN
    ///
    /// The VLAN ID of the original network. `null` when untagged. It is never
    /// the channel tag, which is `channelVlan`.
    vlan: Option<u16>,
}

/// A DNS resource record with its owner, metadata and value as text.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    dns_raw_events::DnsRawEventsDnsRawEventsEdgesNodeAnswers,
    dns_raw_events::DnsRawEventsDnsRawEventsEdgesNodeAuthorities,
    dns_raw_events::DnsRawEventsDnsRawEventsEdgesNodeAdditionals,
    network_session::NetworkSessionNetworkSessionRecordsOnDnsRawEventAnswers,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnDnsRawEventAnswers,
    network_session::NetworkSessionNetworkSessionRecordsOnDnsRawEventAuthorities,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnDnsRawEventAuthorities,
    network_session::NetworkSessionNetworkSessionRecordsOnDnsRawEventAdditionals,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnDnsRawEventAdditionals,
    mdns_raw_events::MdnsRawEventsMdnsRawEventsEdgesNodeAnswers,
    network_session::NetworkSessionNetworkSessionRecordsOnMdnsRawEventAnswers,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnMdnsRawEventAnswers,
    mdns_raw_events::MdnsRawEventsMdnsRawEventsEdgesNodeAuthorities,
    network_session::NetworkSessionNetworkSessionRecordsOnMdnsRawEventAuthorities,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnMdnsRawEventAuthorities,
    mdns_raw_events::MdnsRawEventsMdnsRawEventsEdgesNodeAdditionals,
    network_session::NetworkSessionNetworkSessionRecordsOnMdnsRawEventAdditionals,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnMdnsRawEventAdditionals,
    llmnr_raw_events::LlmnrRawEventsLlmnrRawEventsEdgesNodeAnswers,
    network_session::NetworkSessionNetworkSessionRecordsOnLlmnrRawEventAnswers,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnLlmnrRawEventAnswers,
    llmnr_raw_events::LlmnrRawEventsLlmnrRawEventsEdgesNodeAuthorities,
    network_session::NetworkSessionNetworkSessionRecordsOnLlmnrRawEventAuthorities,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnLlmnrRawEventAuthorities,
    llmnr_raw_events::LlmnrRawEventsLlmnrRawEventsEdgesNodeAdditionals,
    network_session::NetworkSessionNetworkSessionRecordsOnLlmnrRawEventAdditionals,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnLlmnrRawEventAdditionals
]))]
struct DnsResourceRecord {
    /// Owner name of the resource record.
    name: String,
    /// DNS resource record type number.
    rtype: u16,
    /// DNS resource record class number.
    class: u16,
    /// Time to live in seconds.
    ttl: StringNumberU32,
    /// Record value as text, using the DNS record data's Display form.
    data: String,
}

impl From<giganto_client::ingest::network::DnsResourceRecord> for DnsResourceRecord {
    fn from(record: giganto_client::ingest::network::DnsResourceRecord) -> Self {
        Self {
            name: record.name,
            rtype: record.rtype,
            class: record.class,
            ttl: record.ttl.into(),
            data: record.data.to_string(),
        }
    }
}

/// EDNS metadata from the DNS OPT pseudo-record.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    dns_raw_events::DnsRawEventsDnsRawEventsEdgesNodeEdns,
    network_session::NetworkSessionNetworkSessionRecordsOnDnsRawEventEdns,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnDnsRawEventEdns,
    mdns_raw_events::MdnsRawEventsMdnsRawEventsEdgesNodeEdns,
    network_session::NetworkSessionNetworkSessionRecordsOnMdnsRawEventEdns,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnMdnsRawEventEdns,
    llmnr_raw_events::LlmnrRawEventsLlmnrRawEventsEdgesNodeEdns,
    network_session::NetworkSessionNetworkSessionRecordsOnLlmnrRawEventEdns,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnLlmnrRawEventEdns
]))]
struct DnsEdns {
    /// Advertised UDP payload size in bytes.
    udp_payload_size: u16,
    /// Extended DNS response code.
    extended_rcode: u8,
    /// EDNS version number.
    version: u8,
    /// DNSSEC OK flag from the OPT flags.
    dnssec_ok: bool,
    /// EDNS options in wire order.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    options: Vec<DnsEdnsOption>,
}

impl From<giganto_client::ingest::network::DnsEdns> for DnsEdns {
    fn from(edns: giganto_client::ingest::network::DnsEdns) -> Self {
        Self {
            udp_payload_size: edns.udp_payload_size,
            extended_rcode: edns.extended_rcode,
            version: edns.version,
            dnssec_ok: edns.dnssec_ok,
            options: edns.options.into_iter().map(Into::into).collect(),
        }
    }
}

/// An EDNS option's code and raw payload.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    dns_raw_events::DnsRawEventsDnsRawEventsEdgesNodeEdnsOptions,
    network_session::NetworkSessionNetworkSessionRecordsOnDnsRawEventEdnsOptions,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnDnsRawEventEdnsOptions,
    mdns_raw_events::MdnsRawEventsMdnsRawEventsEdgesNodeEdnsOptions,
    network_session::NetworkSessionNetworkSessionRecordsOnMdnsRawEventEdnsOptions,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnMdnsRawEventEdnsOptions,
    llmnr_raw_events::LlmnrRawEventsLlmnrRawEventsEdgesNodeEdnsOptions,
    network_session::NetworkSessionNetworkSessionRecordsOnLlmnrRawEventEdnsOptions,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnLlmnrRawEventEdnsOptions
]))]
struct DnsEdnsOption {
    /// EDNS option code number.
    code: u16,
    /// Raw option payload as bytes.
    data: Vec<u8>,
}

impl From<giganto_client::ingest::network::DnsEdnsOption> for DnsEdnsOption {
    fn from(option: giganto_client::ingest::network::DnsEdnsOption) -> Self {
        Self {
            code: option.code,
            data: option.data,
        }
    }
}

/// Represents an event for malformed DNS traffic.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    malformed_dns_raw_events::MalformedDnsRawEventsMalformedDnsRawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionRecordsOnMalformedDnsRawEvent,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnMalformedDnsRawEvent
]))]
#[graphql(complex)]
struct MalformedDnsRawEvent {
    /// Event Time
    ///
    /// The timestamp the sensor sent with this event. The event is stored under
    /// this time, and the `time` range of a query filter matches it. Sensors send
    /// the time they created the event, not the session start time, which is
    /// `startTime`. When a different event of the same kind from the same sensor
    /// already holds this time, the event is stored at the next free nanosecond.
    time: DateTime,
    /// Source IP address
    orig_addr: String,
    /// Source Port Number
    orig_port: u16,
    /// Destination IP Address
    resp_addr: String,
    /// Destination Port Number
    resp_port: u16,
    /// Protocol Number
    ///
    /// TCP is 6, and UDP is 17.
    proto: u8,
    /// Start Time
    start_time: DateTime,
    /// Duration
    ///
    /// It is measured in nanoseconds.
    duration: StringNumberI64,
    /// Packets Sent by Source
    orig_pkts: StringNumberU64,
    /// Packets Received by Destination
    resp_pkts: StringNumberU64,
    /// Layer 2 Bytes Sent by Source
    orig_l2_bytes: StringNumberU64,
    /// Layer 2 Bytes Received by Destination
    resp_l2_bytes: StringNumberU64,
    /// Transaction ID
    trans_id: u16,
    /// DNS Flags bitfield
    flags: u16,
    /// Question Record count
    question_count: u16,
    /// Answer Record count
    answer_count: u16,
    /// Authority Record count
    authority_count: u16,
    /// Additional Record count
    additional_count: u16,
    /// Captured malformed query count
    query_count: StringNumberU32,
    /// Captured malformed response count
    resp_count: StringNumberU32,
    /// Total malformed query bytes
    query_bytes: StringNumberU64,
    /// Total malformed response bytes
    resp_bytes: StringNumberU64,
    /// Raw malformed query payloads
    query_body: Vec<Vec<u8>>,
    /// Raw malformed response payloads
    resp_body: Vec<Vec<u8>>,
    /// Input Port
    ///
    /// The device name of the sensor's input port on which the traffic was
    /// captured. Empty when there is none, as for imported data.
    input_port: String,
    /// Channel VLAN
    ///
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `null` when it does not, or when there is no tag.
    channel_vlan: Option<u16>,
    /// VLAN
    ///
    /// The VLAN ID of the original network. `null` when untagged. It is never
    /// the channel tag, which is `channelVlan`.
    vlan: Option<u16>,
}

/// Represents an event extracted from the HTTP protocol.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    http_raw_events::HttpRawEventsHttpRawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionRecordsOnHttpRawEvent,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnHttpRawEvent
]))]
#[graphql(complex)]
struct HttpRawEvent {
    /// Event Time
    ///
    /// The timestamp the sensor sent with this event. The event is stored under
    /// this time, and the `time` range of a query filter matches it. Sensors send
    /// the time they created the event, not the session start time, which is
    /// `startTime`. When a different event of the same kind from the same sensor
    /// already holds this time, the event is stored at the next free nanosecond.
    time: DateTime,
    /// Source IP Address
    orig_addr: String,
    /// Source Port Number
    orig_port: u16,
    /// Destination IP Address
    resp_addr: String,
    /// Destination Port Number
    resp_port: u16,
    /// Protocol Number
    ///
    /// TCP is 6, and UDP is 17.
    proto: u8,
    /// Start Time
    start_time: DateTime,
    /// Duration
    ///
    /// It is measured in nanoseconds.
    duration: StringNumberI64,
    /// Packets Sent by Source
    orig_pkts: StringNumberU64,
    /// Packets Received by Destination
    resp_pkts: StringNumberU64,
    /// Layer 2 Bytes Sent by Source
    orig_l2_bytes: StringNumberU64,
    /// Layer 2 Bytes Received by Destination
    resp_l2_bytes: StringNumberU64,
    /// HTTP Method
    method: String,
    /// Host
    host: String,
    /// URI
    uri: String,
    /// Referer
    referer: String,
    /// HTTP Version
    version: String,
    /// User Agent
    user_agent: String,
    /// Request Length
    request_len: StringNumberUsize,
    /// Response Length
    response_len: StringNumberUsize,
    /// Status Code
    status_code: u16,
    /// Status Message
    status_msg: String,
    /// Username
    username: String,
    /// Password
    password: String,
    /// Cookie
    cookie: String,
    /// Content Encoding
    content_encoding: String,
    /// Content Type
    content_type: String,
    /// Cache Control
    cache_control: String,
    /// Filenames
    filenames: Vec<String>,
    /// MIME Types
    mime_types: Vec<String>,
    /// Body
    body: Vec<u8>,
    /// Last State
    state: String,
    /// Request Header Names
    ///
    /// The names of the request headers in the order they were received, in
    /// their original case, with duplicates kept. Empty when unknown.
    request_header_names: Vec<String>,
    /// Accept
    ///
    /// The value of the request's `Accept` header. Empty when unknown.
    accept: String,
    /// Connection
    ///
    /// The value of the request's `Connection` header. Empty when unknown.
    connection: String,
    /// Accept Encoding
    ///
    /// The value of the request's `Accept-Encoding` header. Empty when
    /// unknown.
    accept_encoding: String,
    /// Accept Language
    ///
    /// The value of the request's `Accept-Language` header. Empty when
    /// unknown.
    accept_language: String,
    /// Pragma
    ///
    /// The value of the request's `Pragma` header. Empty when unknown.
    pragma: String,
    /// File SHA-256
    ///
    /// The SHA-256 of each file in lowercase hexadecimal, at the same position
    /// as in `filenames`. A file whose hash is unknown has an empty string at
    /// its position.
    file_sha256: Vec<String>,
    /// The number of entries left out at the end of each of `filenames`,
    /// `mimeTypes` and `fileSha256`: the entries that followed the last one.
    /// These lists end at the same position. 0 means that none was left out
    /// at the end.
    omitted_files: StringNumberU64,
    /// Input Port
    ///
    /// The device name of the sensor's input port on which the traffic was
    /// captured. Empty when there is none, as for imported data.
    input_port: String,
    /// Channel VLAN
    ///
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `null` when it does not, or when there is no tag.
    channel_vlan: Option<u16>,
    /// VLAN
    ///
    /// The VLAN ID of the original network. `null` when untagged. It is never
    /// the channel tag, which is `channelVlan`.
    vlan: Option<u16>,
}

/// Represents an event extracted from the RDP protocol.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    rdp_raw_events::RdpRawEventsRdpRawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionRecordsOnRdpRawEvent,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnRdpRawEvent
]))]
#[graphql(complex)]
struct RdpRawEvent {
    /// Event Time
    ///
    /// The timestamp the sensor sent with this event. The event is stored under
    /// this time, and the `time` range of a query filter matches it. Sensors send
    /// the time they created the event, not the session start time, which is
    /// `startTime`. When a different event of the same kind from the same sensor
    /// already holds this time, the event is stored at the next free nanosecond.
    time: DateTime,
    /// Source IP Address
    orig_addr: String,
    /// Source Port Number
    orig_port: u16,
    /// Destination IP Address
    resp_addr: String,
    /// Destination Port Number
    resp_port: u16,
    /// Protocol Number
    ///
    /// TCP is 6, and UDP is 17.
    proto: u8,
    /// Start Time
    start_time: DateTime,
    /// Duration
    ///
    /// It is measured in nanoseconds.
    duration: StringNumberI64,
    /// Packets Sent by Source
    orig_pkts: StringNumberU64,
    /// Packets Received by Destination
    resp_pkts: StringNumberU64,
    /// Layer 2 Bytes Sent by Source
    orig_l2_bytes: StringNumberU64,
    /// Layer 2 Bytes Received by Destination
    resp_l2_bytes: StringNumberU64,
    /// Cookie
    cookie: String,
    /// Input Port
    ///
    /// The device name of the sensor's input port on which the traffic was
    /// captured. Empty when there is none, as for imported data.
    input_port: String,
    /// Channel VLAN
    ///
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `null` when it does not, or when there is no tag.
    channel_vlan: Option<u16>,
    /// VLAN
    ///
    /// The VLAN ID of the original network. `null` when untagged. It is never
    /// the channel tag, which is `channelVlan`.
    vlan: Option<u16>,
}

/// Represents an event extracted from the SMTP protocol.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    smtp_raw_events::SmtpRawEventsSmtpRawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionRecordsOnSmtpRawEvent,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnSmtpRawEvent
]))]
#[graphql(complex)]
struct SmtpRawEvent {
    /// Event Time
    ///
    /// The timestamp the sensor sent with this event. The event is stored under
    /// this time, and the `time` range of a query filter matches it. Sensors send
    /// the time they created the event, not the session start time, which is
    /// `startTime`. When a different event of the same kind from the same sensor
    /// already holds this time, the event is stored at the next free nanosecond.
    time: DateTime,
    /// Source IP Address
    orig_addr: String,
    /// Source Port Number
    orig_port: u16,
    /// Destination IP Address
    resp_addr: String,
    /// Destination Port Number
    resp_port: u16,
    /// Protocol Number
    ///
    /// TCP is 6, and UDP is 17.
    proto: u8,
    /// Start Time
    start_time: DateTime,
    /// Duration
    ///
    /// It is measured in nanoseconds.
    duration: StringNumberI64,
    /// Packets Sent by Source
    orig_pkts: StringNumberU64,
    /// Packets Received by Destination
    resp_pkts: StringNumberU64,
    /// Layer 2 Bytes Sent by Source
    orig_l2_bytes: StringNumberU64,
    /// Layer 2 Bytes Received by Destination
    resp_l2_bytes: StringNumberU64,
    /// Mail From
    mailfrom: String,
    /// Date
    date: String,
    /// From
    from: String,
    /// To
    to: String,
    /// Subject
    subject: String,
    /// Agent
    agent: String,
    /// State
    state: String,
    /// Message SHA-256
    ///
    /// The SHA-256 of the whole mail message, not of an attachment, in lowercase
    /// hexadecimal. Empty when unknown.
    message_sha256: String,
    /// Input Port
    ///
    /// The device name of the sensor's input port on which the traffic was
    /// captured. Empty when there is none, as for imported data.
    input_port: String,
    /// Channel VLAN
    ///
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `null` when it does not, or when there is no tag.
    channel_vlan: Option<u16>,
    /// VLAN
    ///
    /// The VLAN ID of the original network. `null` when untagged. It is never
    /// the channel tag, which is `channelVlan`.
    vlan: Option<u16>,
}

/// Represents an event extracted from the NTLM protocol.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    ntlm_raw_events::NtlmRawEventsNtlmRawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionRecordsOnNtlmRawEvent,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnNtlmRawEvent
]))]
#[graphql(complex)]
struct NtlmRawEvent {
    /// Event Time
    ///
    /// The timestamp the sensor sent with this event. The event is stored under
    /// this time, and the `time` range of a query filter matches it. Sensors send
    /// the time they created the event, not the session start time, which is
    /// `startTime`. When a different event of the same kind from the same sensor
    /// already holds this time, the event is stored at the next free nanosecond.
    time: DateTime,
    /// Source IP Address
    orig_addr: String,
    /// Source Port Number
    orig_port: u16,
    /// Destination IP Address
    resp_addr: String,
    /// Destination Port Number
    resp_port: u16,
    /// Protocol Number
    ///
    /// TCP is 6, and UDP is 17.
    proto: u8,
    /// Start Time
    start_time: DateTime,
    /// Duration
    ///
    /// It is measured in nanoseconds.
    duration: StringNumberI64,
    /// Packets Sent by Source
    orig_pkts: StringNumberU64,
    /// Packets Received by Destination
    resp_pkts: StringNumberU64,
    /// Layer 2 Bytes Sent by Source
    orig_l2_bytes: StringNumberU64,
    /// Layer 2 Bytes Received by Destination
    resp_l2_bytes: StringNumberU64,
    /// Username
    username: String,
    /// Hostname
    hostname: String,
    /// Domain Name
    domainname: String,
    /// Authentication Success
    success: String,
    /// Transport Protocol
    protocol: String,
    /// Input Port
    ///
    /// The device name of the sensor's input port on which the traffic was
    /// captured. Empty when there is none, as for imported data.
    input_port: String,
    /// Channel VLAN
    ///
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `null` when it does not, or when there is no tag.
    channel_vlan: Option<u16>,
    /// VLAN
    ///
    /// The VLAN ID of the original network. `null` when untagged. It is never
    /// the channel tag, which is `channelVlan`.
    vlan: Option<u16>,
}

/// Represents an event extracted from the Kerberos protocol.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    kerberos_raw_events::KerberosRawEventsKerberosRawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionRecordsOnKerberosRawEvent,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnKerberosRawEvent
]))]
#[graphql(complex)]
struct KerberosRawEvent {
    /// Event Time
    ///
    /// The timestamp the sensor sent with this event. The event is stored under
    /// this time, and the `time` range of a query filter matches it. Sensors send
    /// the time they created the event, not the session start time, which is
    /// `startTime`. When a different event of the same kind from the same sensor
    /// already holds this time, the event is stored at the next free nanosecond.
    time: DateTime,
    /// Source IP Address
    orig_addr: String,
    /// Source Port Number
    orig_port: u16,
    /// Destination IP Address
    resp_addr: String,
    /// Destination Port Number
    resp_port: u16,
    /// Protocol Number
    ///
    /// TCP is 6, and UDP is 17.
    proto: u8,
    /// Start Time
    start_time: DateTime,
    /// Duration
    ///
    /// It is measured in nanoseconds.
    duration: StringNumberI64,
    /// Packets Sent by Source
    orig_pkts: StringNumberU64,
    /// Packets Received by Destination
    resp_pkts: StringNumberU64,
    /// Layer 2 Bytes Sent by Source
    orig_l2_bytes: StringNumberU64,
    /// Layer 2 Bytes Received by Destination
    resp_l2_bytes: StringNumberU64,
    /// Client Time
    client_time: StringNumberI64,
    /// Server Time
    server_time: StringNumberI64,
    /// Error Code
    error_code: StringNumberU32,
    /// Client Realm
    client_realm: String,
    /// Client Name Type
    cname_type: u8,
    /// Client Name
    cname: Vec<String>,
    /// Realm
    realm: String,
    /// Service Name Type
    sname_type: u8,
    /// Service Name
    sname: Vec<String>,
    /// Message Type
    ///
    /// The Kerberos message type: 10 is AS-REQ, 11 AS-REP, 12 TGS-REQ, 13
    /// TGS-REP, and 30 KRB-ERROR. 0 means unknown.
    msg_type: u8,
    /// Pre-authentication State
    ///
    /// 0 is unknown, 1 none, and 2 pre-authentication data sent. On an AS-REP,
    /// 2 means only that an AS-REP was observed for a request that sent
    /// pre-authentication data; it does not mean the KDC verified that data.
    preauth: u8,
    /// Requested Encryption Types
    ///
    /// The encryption types listed in the request, in request order. Values
    /// follow the IANA "Kerberos Encryption Type Numbers" registry (e.g. 17
    /// aes128-cts-hmac-sha1-96, 18 aes256-cts-hmac-sha1-96, 23 rc4-hmac);
    /// negative values are vendor-specific. Filled only for requests (AS-REQ
    /// and TGS-REQ), and empty when unknown.
    req_etypes: Vec<i32>,
    /// Reply Encryption Type
    ///
    /// The encryption type of the reply's `enc-part`, numbered as in
    /// `reqEtypes`. Filled only for replies (AS-REP and TGS-REP), and `null`
    /// when absent.
    enc_part_etype: Option<i32>,
    /// Ticket Encryption Type
    ///
    /// The encryption type of the ticket's `enc-part`, numbered as in
    /// `reqEtypes`. Filled only for replies (AS-REP and TGS-REP), and `null`
    /// when absent.
    ticket_etype: Option<i32>,
    /// Input Port
    ///
    /// The device name of the sensor's input port on which the traffic was
    /// captured. Empty when there is none, as for imported data.
    input_port: String,
    /// Channel VLAN
    ///
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `null` when it does not, or when there is no tag.
    channel_vlan: Option<u16>,
    /// VLAN
    ///
    /// The VLAN ID of the original network. `null` when untagged. It is never
    /// the channel tag, which is `channelVlan`.
    vlan: Option<u16>,
}

/// Represents an event extracted from the SSH protocol.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    ssh_raw_events::SshRawEventsSshRawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionRecordsOnSshRawEvent,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnSshRawEvent
]))]
#[graphql(complex)]
struct SshRawEvent {
    /// Event Time
    ///
    /// The timestamp the sensor sent with this event. The event is stored under
    /// this time, and the `time` range of a query filter matches it. Sensors send
    /// the time they created the event, not the session start time, which is
    /// `startTime`. When a different event of the same kind from the same sensor
    /// already holds this time, the event is stored at the next free nanosecond.
    time: DateTime,
    /// Source IP Address
    orig_addr: String,
    /// Source Port Number
    orig_port: u16,
    /// Destination IP Address
    resp_addr: String,
    /// Destination Port Number
    resp_port: u16,
    /// Protocol Number
    ///
    /// TCP is 6, and UDP is 17.
    proto: u8,
    /// Start Time
    start_time: DateTime,
    /// Duration
    ///
    /// It is measured in nanoseconds.
    duration: StringNumberI64,
    /// Packets Sent by Source
    orig_pkts: StringNumberU64,
    /// Packets Received by Destination
    resp_pkts: StringNumberU64,
    /// Layer 2 Bytes Sent by Source
    orig_l2_bytes: StringNumberU64,
    /// Layer 2 Bytes Received by Destination
    resp_l2_bytes: StringNumberU64,
    /// Client
    client: String,
    /// Server
    server: String,
    /// Cipher Algorithm
    cipher_alg: String,
    /// MAC Algorithms
    mac_alg: String,
    /// Compression Algorithm
    compression_alg: String,
    /// Key Exchange Algorithm
    kex_alg: String,
    /// Host Key Algorithm
    host_key_alg: String,
    /// HASSH Algorithms
    hassh_algorithms: String,
    /// HASSH
    hassh: String,
    /// HASSH Server Algorithm
    hassh_server_algorithms: String,
    /// HASSH Server
    hassh_server: String,
    /// Client Signed Host Key Algorithm
    client_shka: String,
    /// Server Signed Host Key Algorithm
    server_shka: String,
    /// Input Port
    ///
    /// The device name of the sensor's input port on which the traffic was
    /// captured. Empty when there is none, as for imported data.
    input_port: String,
    /// Channel VLAN
    ///
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `null` when it does not, or when there is no tag.
    channel_vlan: Option<u16>,
    /// VLAN
    ///
    /// The VLAN ID of the original network. `null` when untagged. It is never
    /// the channel tag, which is `channelVlan`.
    vlan: Option<u16>,
}

/// Represents a DCE-RPC bind context entry.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    dce_rpc_raw_events::DceRpcRawEventsDceRpcRawEventsEdgesNodeContext,
    network_session::NetworkSessionNetworkSessionRecordsOnDceRpcRawEventContext,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnDceRpcRawEventContext
]))]
struct DceRpcContextRawEvent {
    /// Context ID
    id: u16,
    /// Abstract Syntax identifier encoded as a 32-digit uppercase hexadecimal string
    abstract_syntax: String,
    /// Abstract Syntax Major Version
    abstract_major: u16,
    /// Abstract Syntax Minor Version
    abstract_minor: u16,
    /// Transfer Syntax identifier encoded as a 32-digit uppercase hexadecimal string
    transfer_syntax: String,
    /// Transfer Syntax Major Version
    transfer_major: u16,
    /// Transfer Syntax Minor Version
    transfer_minor: u16,
    /// Acceptance Result
    acceptance: u16,
    /// Rejection Reason
    reason: u16,
}

/// Represents an event extracted from the DCE-RPC protocol.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    dce_rpc_raw_events::DceRpcRawEventsDceRpcRawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionRecordsOnDceRpcRawEvent,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnDceRpcRawEvent
]))]
#[graphql(complex)]
struct DceRpcRawEvent {
    /// Event Time
    ///
    /// The timestamp the sensor sent with this event. The event is stored under
    /// this time, and the `time` range of a query filter matches it. Sensors send
    /// the time they created the event, not the session start time, which is
    /// `startTime`. When a different event of the same kind from the same sensor
    /// already holds this time, the event is stored at the next free nanosecond.
    time: DateTime,
    /// Source IP Address of the SMB connection for a record inside a pipe
    orig_addr: String,
    /// Source Port Number of the SMB connection for a record inside a pipe
    orig_port: u16,
    /// Destination IP Address of the SMB connection for a record inside a pipe
    resp_addr: String,
    /// Destination Port Number of the SMB connection for a record inside a pipe
    resp_port: u16,
    /// Protocol Number
    ///
    /// TCP is 6, UDP is 17.
    proto: u8,
    /// Start Time
    ///
    /// The session start time for direct TCP. Inside an SMB pipe, the time of
    /// the first DCE/RPC message in this record.
    start_time: DateTime,
    /// Duration
    ///
    /// From `startTime` to the last packet of the connection for direct TCP,
    /// in nanoseconds. Inside an SMB pipe, from the first to the last DCE/RPC
    /// message in this record.
    duration: StringNumberI64,
    /// Packets Sent by Source; 0 inside an SMB pipe
    orig_pkts: StringNumberU64,
    /// Packets Received by Destination; 0 inside an SMB pipe
    resp_pkts: StringNumberU64,
    /// Layer 2 Bytes Sent by Source; 0 inside an SMB pipe
    orig_l2_bytes: StringNumberU64,
    /// Layer 2 Bytes Received by Destination; 0 inside an SMB pipe
    resp_l2_bytes: StringNumberU64,
    /// Bind Contexts
    ///
    /// Later records of the same pipe repeat accepted contexts and contexts whose
    /// response was not seen. An unseen response has acceptance 0 and all-0
    /// transferSyntax, over TCP too. Context IDs are valid within one pipe only.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    context: Vec<DceRpcContextRawEvent>,
    /// Requests
    ///
    /// Operations are not repeated in later records of the pipe.
    request: Vec<String>,
    /// The number of entries left out at the end of `context`: the entries
    /// that followed its last entry. `request` is counted separately in
    /// `omittedRequests`, so a request can name a context ID absent from
    /// `context`. 0 means that none was left out at the end.
    omitted_contexts: StringNumberU64,
    /// The number of entries left out at the end of `request`: the entries
    /// that followed its last entry. `context` is counted separately in
    /// `omittedContexts`. 0 means that none was left out at the end.
    omitted_requests: StringNumberU64,
    /// The SMB named pipe name as given in the open request; it can contain a host name.
    /// Unknown: empty, also when the open was not seen. Empty for direct TCP.
    pipe: String,
    /// The SMB session that opened the pipe, as in `SmbRawEvent`. Unknown: 0. Also 0 for direct
    /// TCP.
    session_id: StringNumberU64,
    /// The SMB2 file ID of the pipe: 32 lowercase hexadecimal digits in packet order. A value
    /// not all 0 marks a record inside a pipe even when `pipe` is empty. Unknown: all 0. Also
    /// all 0 for direct TCP.
    fid: String,
    /// The SMB server GUID: 32 lowercase hexadecimal digits in packet order. Unknown: all 0,
    /// also when negotiation was not seen. Also all 0 for direct TCP.
    server_guid: String,
    /// Input Port
    ///
    /// The device name of the sensor's input port on which the traffic was
    /// captured. Empty when there is none, as for imported data.
    input_port: String,
    /// Channel VLAN
    ///
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `null` when it does not, or when there is no tag.
    channel_vlan: Option<u16>,
    /// VLAN
    ///
    /// The VLAN ID of the original network. `null` when untagged. It is never
    /// the channel tag, which is `channelVlan`.
    vlan: Option<u16>,
}

/// Represents an individual FTP command with its response and associated data.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    ftp_raw_events::FtpRawEventsFtpRawEventsEdgesNodeCommands,
    network_session::NetworkSessionNetworkSessionRecordsOnFtpRawEventCommands,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnFtpRawEventCommands
]))]
struct FtpCommandRawEvent {
    /// Command
    command: String,
    /// Reply Code
    reply_code: String,
    /// Reply Message
    reply_msg: String,
    /// Passive Mode Flag
    data_passive: bool,
    /// Data Channel Source IP Address
    data_orig_addr: String,
    /// Data Channel Destination IP Address
    data_resp_addr: String,
    /// Data Channel Destination Port Number
    data_resp_port: u16,
    /// Filename
    file: String,
    /// File Size
    file_size: StringNumberU64,
    /// File ID
    file_id: String,
    /// Time
    ///
    /// The time of the command. The Unix epoch when unknown.
    time: DateTime,
    /// File SHA-256
    ///
    /// The SHA-256 of the transferred file in lowercase hexadecimal. Empty when
    /// unknown.
    file_sha256: String,
    /// User
    ///
    /// The user logged in when the command was issued. Empty when unknown.
    user: String,
}

/// Represents a login attempt of an FTP connection. It never carries a password.
///
/// An attempt begins with a `USER` command, or with a `PASS` command while no
/// attempt is open. It ends with the reply that accepts or refuses it, or
/// without one, for example when another `USER` arrives first or when the
/// connection ends.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    ftp_raw_events::FtpRawEventsFtpRawEventsEdgesNodeLogins,
    network_session::NetworkSessionNetworkSessionRecordsOnFtpRawEventLogins,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnFtpRawEventLogins
]))]
struct FtpLogin {
    /// Time
    ///
    /// The time of the command that began the attempt. It can lie before the
    /// `startTime` of the record, because an attempt is in the record that was
    /// being written when it ended. The Unix epoch when unknown.
    time: DateTime,
    /// User
    ///
    /// The username sent, whether or not the server accepted it. Empty when
    /// unknown, as for an attempt that began with `PASS`.
    user: String,
    /// Reply Code
    ///
    /// The code of the reply that ended the attempt, as sent. A code from `200`
    /// to `299` means that the server accepted the login, and one of `400` or
    /// higher that it did not, whatever the reason. Codes from `100` to `199`
    /// and from `300` to `399`, such as `331`, do not end an attempt. Empty when
    /// no reply that ends the attempt was seen, so its result is unknown.
    reply_code: String,
}

/// Represents an event extracted from the FTP protocol.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    ftp_raw_events::FtpRawEventsFtpRawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionRecordsOnFtpRawEvent,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnFtpRawEvent
]))]
#[graphql(complex)]
struct FtpRawEvent {
    /// Event Time
    ///
    /// The timestamp the sensor sent with this event. The event is stored under
    /// this time, and the `time` range of a query filter matches it. Sensors send
    /// the time they created the event, not the start time of this part, which is
    /// `startTime`. When a different event of the same kind from the same sensor
    /// already holds this time, the event is stored at the next free nanosecond.
    time: DateTime,
    /// Source IP Address
    orig_addr: String,
    /// Source Port Number
    orig_port: u16,
    /// Destination IP Address
    resp_addr: String,
    /// Destination Port Number
    resp_port: u16,
    /// Protocol Number
    ///
    /// TCP is 6, and UDP is 17.
    proto: u8,
    /// The time of the first packet in this record.
    start_time: DateTime,
    /// From the first to the last packet in this record, in nanoseconds.
    duration: StringNumberI64,
    /// Packets Sent by Source in this record
    orig_pkts: StringNumberU64,
    /// Packets Received by Destination in this record
    resp_pkts: StringNumberU64,
    /// Layer 2 Bytes Sent by Source in this record
    orig_l2_bytes: StringNumberU64,
    /// Layer 2 Bytes Received by Destination in this record
    resp_l2_bytes: StringNumberU64,
    /// The last one sent during this part. Empty if none was.
    user: String,
    /// The last one sent during this part. Empty if none was.
    password: String,
    /// Commands and their responses
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    commands: Vec<FtpCommandRawEvent>,
    /// Login Attempts
    ///
    /// The login attempts seen in the span of this record, in the order in which
    /// they began. When `omittedLogins` is not 0, the missing ones can lie
    /// anywhere before, between or after them. An empty list with an
    /// `omittedLogins` of 0 means that no attempt was seen or that the sensor
    /// does not record them, not that nobody logged in.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    logins: Vec<FtpLogin>,
    /// Omitted Login Attempts
    ///
    /// The number of attempts of this record that `logins` leaves out. They can
    /// lie anywhere in the list, not only at its end.
    omitted_logins: StringNumberU64,
    /// The number of this record among the records of its connection, starting
    /// at 1. A connection can have several records, each covering only its own
    /// span, counts and lists. Only a record with `part` 1 counts as a
    /// connection. The unknown value is 1.
    part: StringNumberU32,
    /// Input Port
    ///
    /// The device name of the sensor's input port on which the traffic was
    /// captured. Empty when there is none, as for imported data.
    input_port: String,
    /// Channel VLAN
    ///
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `null` when it does not, or when there is no tag.
    channel_vlan: Option<u16>,
    /// VLAN
    ///
    /// The VLAN ID of the original network. `null` when untagged. It is never
    /// the channel tag, which is `channelVlan`.
    vlan: Option<u16>,
}

/// Represents an event extracted from the MQTT protocol.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    mqtt_raw_events::MqttRawEventsMqttRawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionRecordsOnMqttRawEvent,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnMqttRawEvent
]))]
#[graphql(complex)]
struct MqttRawEvent {
    /// Event Time
    ///
    /// The timestamp the sensor sent with this event. The event is stored under
    /// this time, and the `time` range of a query filter matches it. Sensors send
    /// the time they created the event, not the session start time, which is
    /// `startTime`. When a different event of the same kind from the same sensor
    /// already holds this time, the event is stored at the next free nanosecond.
    time: DateTime,
    /// Source IP Address
    orig_addr: String,
    /// Source Port Number
    orig_port: u16,
    /// Destination IP Address
    resp_addr: String,
    /// Destination Port Number
    resp_port: u16,
    /// Protocol Number
    ///
    /// TCP is 6, and UDP is 17.
    proto: u8,
    /// Start Time
    start_time: DateTime,
    /// Duration
    ///
    /// It is measured in nanoseconds.
    duration: StringNumberI64,
    /// Packets Sent by Source
    orig_pkts: StringNumberU64,
    /// Packets Received by Destination
    resp_pkts: StringNumberU64,
    /// Layer 2 Bytes Sent by Source
    orig_l2_bytes: StringNumberU64,
    /// Layer 2 Bytes Received by Destination
    resp_l2_bytes: StringNumberU64,
    /// MQTT Protocol
    protocol: String,
    /// Version
    version: u8,
    /// Client ID
    client_id: String,
    /// Connection Acknowledgement Response
    connack_reason: u8,
    /// Subscription Request
    subscribe: Vec<String>,
    /// Subscription Acknowledgement Response
    suback_reason: Vec<u8>,
    /// The number of entries left out at the end of each of `subscribe` and
    /// `subackReason`: the entries that followed the last one. These lists
    /// end at the same position. 0 means that none was left out at the end.
    omitted_subscriptions: StringNumberU64,
    /// Input Port
    ///
    /// The device name of the sensor's input port on which the traffic was
    /// captured. Empty when there is none, as for imported data.
    input_port: String,
    /// Channel VLAN
    ///
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `null` when it does not, or when there is no tag.
    channel_vlan: Option<u16>,
    /// VLAN
    ///
    /// The VLAN ID of the original network. `null` when untagged. It is never
    /// the channel tag, which is `channelVlan`.
    vlan: Option<u16>,
}

/// Represents an event extracted from the LDAP protocol.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    ldap_raw_events::LdapRawEventsLdapRawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionRecordsOnLdapRawEvent,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnLdapRawEvent
]))]
#[graphql(complex)]
struct LdapRawEvent {
    /// Event Time
    ///
    /// The timestamp the sensor sent with this event. The event is stored under
    /// this time, and the `time` range of a query filter matches it. Sensors send
    /// the time they created the event, not the session start time, which is
    /// `startTime`. When a different event of the same kind from the same sensor
    /// already holds this time, the event is stored at the next free nanosecond.
    time: DateTime,
    /// Source IP Address
    orig_addr: String,
    /// Source Port Number
    orig_port: u16,
    /// Destination IP Address
    resp_addr: String,
    /// Destination Port Number
    resp_port: u16,
    /// Protocol Number
    ///
    /// TCP is 6, and UDP is 17.
    proto: u8,
    /// Start Time
    start_time: DateTime,
    /// Duration
    ///
    /// It is measured in nanoseconds.
    duration: StringNumberI64,
    /// Packets Sent by Source
    orig_pkts: StringNumberU64,
    /// Packets Received by Destination
    resp_pkts: StringNumberU64,
    /// Layer 2 Bytes Sent by Source
    orig_l2_bytes: StringNumberU64,
    /// Layer 2 Bytes Received by Destination
    resp_l2_bytes: StringNumberU64,
    /// Message ID
    message_id: StringNumberU32,
    /// Version
    version: u8,
    /// Operation Code
    opcode: Vec<String>,
    /// Result Code
    result: Vec<String>,
    /// Diagnostic Message
    diagnostic_message: Vec<String>,
    /// Object
    object: Vec<String>,
    /// Argument
    argument: Vec<String>,
    /// Operation Times
    ///
    /// The time of each operation, at the same position as in `opcode`. Empty
    /// when unknown.
    times: Vec<DateTime>,
    /// The number of entries left out at the end of each of `opcode`, `result`,
    /// `diagnosticMessage`, `object`, `argument` and `times`: the entries that
    /// followed the last one. These lists end at the same position. 0 means
    /// that none was left out at the end.
    omitted_operations: StringNumberU64,
    /// Input Port
    ///
    /// The device name of the sensor's input port on which the traffic was
    /// captured. Empty when there is none, as for imported data.
    input_port: String,
    /// Channel VLAN
    ///
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `null` when it does not, or when there is no tag.
    channel_vlan: Option<u16>,
    /// VLAN
    ///
    /// The VLAN ID of the original network. `null` when untagged. It is never
    /// the channel tag, which is `channelVlan`.
    vlan: Option<u16>,
}

/// Represents an event extracted from the TLS protocol.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    tls_raw_events::TlsRawEventsTlsRawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionRecordsOnTlsRawEvent,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnTlsRawEvent
]))]
#[graphql(complex)]
struct TlsRawEvent {
    /// Event Time
    ///
    /// The timestamp the sensor sent with this event. The event is stored under
    /// this time, and the `time` range of a query filter matches it. Sensors send
    /// the time they created the event, not the session start time, which is
    /// `startTime`. When a different event of the same kind from the same sensor
    /// already holds this time, the event is stored at the next free nanosecond.
    time: DateTime,
    /// Source IP Address
    orig_addr: String,
    /// Source Port Number
    orig_port: u16,
    /// Destination IP Address
    resp_addr: String,
    /// Destination Port Number
    resp_port: u16,
    /// Protocol Number
    ///
    /// TCP is 6, and UDP is 17.
    proto: u8,
    /// Start Time
    start_time: DateTime,
    /// Duration
    ///
    /// It is measured in nanoseconds.
    duration: StringNumberI64,
    /// Packets Sent by Source
    orig_pkts: StringNumberU64,
    /// Packets Received by Destination
    resp_pkts: StringNumberU64,
    /// Layer 2 Bytes Sent by Source
    orig_l2_bytes: StringNumberU64,
    /// Layer 2 Bytes Received by Destination
    resp_l2_bytes: StringNumberU64,
    /// Server Name
    server_name: String,
    /// ALPN Protocol
    alpn_protocol: String,
    /// JA3 Fingerprint
    ja3: String,
    /// TLS Version
    version: String,
    /// Client Cipher Suites
    client_cipher_suites: Vec<u16>,
    /// Client Extensions
    client_extensions: Vec<u16>,
    /// Cipher
    cipher: u16,
    /// Extensions
    extensions: Vec<u16>,
    /// JA3S Fingerprint
    #[cfg_attr(feature = "cluster", graphql_client_type(from_name = "ja3_s"))]
    ja3s: String,
    /// Certificate Serial Number
    serial: String,
    /// Certificate Subject Country Name
    subject_country: String,
    /// Certificate Subject Organization Name
    subject_org_name: String,
    /// Certificate Common Name
    subject_common_name: String,
    /// Certificate Validity Start
    validity_not_before: StringNumberI64,
    /// Certificate Validity End
    validity_not_after: StringNumberI64,
    /// Certificate Subject Alternative Name
    subject_alt_name: String,
    /// Certificate Issuer Country
    issuer_country: String,
    /// Certificate Issuer Organization Name
    issuer_org_name: String,
    /// Certificate Issuer Organization Unit Name
    issuer_org_unit_name: String,
    /// Certificate Issuer Common Name
    issuer_common_name: String,
    /// Last Alert Message
    last_alert: u8,
    /// JA4 Fingerprint
    ///
    /// The JA4 TLS client fingerprint. Empty when unknown.
    ja4: String,
    /// Input Port
    ///
    /// The device name of the sensor's input port on which the traffic was
    /// captured. Empty when there is none, as for imported data.
    input_port: String,
    /// Channel VLAN
    ///
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `null` when it does not, or when there is no tag.
    channel_vlan: Option<u16>,
    /// VLAN
    ///
    /// The VLAN ID of the original network. `null` when untagged. It is never
    /// the channel tag, which is `channelVlan`.
    vlan: Option<u16>,
}

/// Represents an event extracted from the SMB protocol.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    smb_raw_events::SmbRawEventsSmbRawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionRecordsOnSmbRawEvent,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnSmbRawEvent
]))]
#[graphql(complex)]
// The SMB record carries independent protocol flags as separate booleans.
#[allow(clippy::struct_excessive_bools)]
struct SmbRawEvent {
    /// Event Time
    ///
    /// The timestamp the sensor sent with this event. The event is stored under
    /// this time, and the `time` range of a query filter matches it. Sensors send
    /// the time they created the event, not the session start time, which is
    /// `startTime`. When a different event of the same kind from the same sensor
    /// already holds this time, the event is stored at the next free nanosecond.
    time: DateTime,
    /// Source IP Address
    orig_addr: String,
    /// Source Port Number
    orig_port: u16,
    /// Destination IP Address
    resp_addr: String,
    /// Destination Port Number
    resp_port: u16,
    /// Protocol Number
    ///
    /// TCP is 6, and UDP is 17.
    proto: u8,
    /// Start Time
    start_time: DateTime,
    /// Duration
    ///
    /// From the first to the last command the sensor reads, in nanoseconds.
    /// Commands it passes over, such as queries, do not extend it.
    duration: StringNumberI64,
    /// Packets Sent by Source
    orig_pkts: StringNumberU64,
    /// Packets Received by Destination
    resp_pkts: StringNumberU64,
    /// Layer 2 Bytes Sent by Source
    orig_l2_bytes: StringNumberU64,
    /// Layer 2 Bytes Received by Destination
    resp_l2_bytes: StringNumberU64,
    /// Command
    ///
    /// The SMB1 or SMB2 command number; `dialect` tells which. 65535 when
    /// encryption hides it.
    command: u16,
    /// Path
    path: String,
    /// Service
    service: String,
    /// Filename
    ///
    /// For an open by file ID (`createOptions` has 0x2000), `#` followed by
    /// the name bytes in packet order, in lowercase hexadecimal.
    file_name: String,
    /// File Size
    ///
    /// Size reported by the open response; 0 means unknown when the open was not seen.
    file_size: StringNumberU64,
    /// Resource Type
    ///
    /// 0 means unknown when the open was not seen.
    resource_type: u16,
    /// File ID
    ///
    /// The 16 bytes of the file ID in packet order, as 32 lowercase hexadecimal
    /// digits. An SMB1 file ID takes the first 2 bytes (little-endian), and the
    /// rest are 0. All 0 when the record is not about a file.
    fid: String,
    /// Create Time
    create_time: StringNumberI64,
    /// Access Time
    access_time: StringNumberI64,
    /// Write Time
    write_time: StringNumberI64,
    /// Change Time
    change_time: StringNumberI64,
    /// Dialect
    ///
    /// The negotiated dialect. 1 for SMB1; 767 (0x02ff) when headers show SMB2
    /// or SMB3 but the version is unknown. 0 when not even that is known.
    dialect: u16,
    /// NT Status
    ///
    /// The NT status of the final response to the command that started the
    /// record (session setup, tree connect or open). 4294967295 when unknown, including when the open was not seen.
    status: StringNumberU32,
    /// Session ID
    ///
    /// The UID in SMB1. 0 when unknown.
    session_id: StringNumberU64,
    /// Tree Connect ID
    ///
    /// The TID in SMB1. 0 when unknown.
    tree_id: StringNumberU32,
    /// User
    ///
    /// The account name seen in the session setup. Empty when unknown.
    user: String,
    /// Domain
    ///
    /// The account domain seen in the session setup. Empty when unknown.
    domain: String,
    /// Desired Access
    ///
    /// The access mask requested by the open. 0 when unknown.
    desired_access: StringNumberU32,
    /// Create Disposition
    ///
    /// The create disposition requested by the open. 0 when unknown, but 0 is
    /// also a real value (supersede).
    create_disposition: StringNumberU32,
    /// Create Action
    ///
    /// The result of the open: 0 superseded, 1 opened, 2 created, 3
    /// overwritten. 4294967295 when unknown, including when the open was not seen.
    create_action: StringNumberU32,
    /// Bytes Read
    ///
    /// The bytes read from the file during this record, including data received
    /// through a named pipe. Only successful server responses count. 0 when unknown.
    read_bytes: StringNumberU64,
    /// Bytes Written
    ///
    /// The bytes written to the file during this record, including data sent
    /// through a named pipe and data copied or cloned inside the server. Zeroed
    /// ranges do not count. Only successful server responses count. 0 when unknown.
    write_bytes: StringNumberU64,
    /// New Filename
    ///
    /// The last new name accepted during this record. A hard link requested
    /// with replacement is recorded like a rename. Empty otherwise.
    new_file_name: String,
    /// Deleted
    ///
    /// Whether the server accepted a request to delete the file during this
    /// record, including delete-on-close at the open. `false` when unknown.
    deleted: bool,
    /// Encrypted
    ///
    /// Whether SMB3 encryption or compression covering the command header hides the content. `false` when unknown.
    encrypted: bool,
    /// Continued
    ///
    /// Whether this record does not start a newly opened file or a new logon.
    /// For a file, true also covers an open the sensor did not see or no longer
    /// remembers, or an accepted open that resumes a file after a lost connection.
    /// A later record of the same open file has true. It repeats `fileSize`,
    /// `createOptions` and `fileAttributes`; `minWriteOffset`, `setFileSize`,
    /// `renameReplaces` and byte counts cover this record only. For session setup,
    /// true means this is not a new successful logon. A refused setup is its own
    /// attempt regardless of this value. Unknown: false.
    continued: bool,
    /// Previous Session ID
    ///
    /// The ID of the lost session that this session setup replaces. 0 when
    /// there is none.
    previous_session_id: StringNumberU64,
    /// Server GUID
    ///
    /// The 16 bytes of the server's GUID in packet order, as 32 lowercase
    /// hexadecimal digits. All 0 when unknown.
    server_guid: String,
    /// The lowest file offset written by accepted requests in this record. Server-side copies,
    /// zeroed ranges and cloned blocks count; append requests do not. With a known open, a
    /// value below `fileSize` means existing content was overwritten. Unknown:
    /// 18446744073709551615. SMB1 and encrypted traffic have the unknown value.
    min_write_offset: StringNumberU64,
    /// The smallest file length set by accepted requests in this record, by setting end of file
    /// or an allocation size that shortens it. Unknown: 18446744073709551615. SMB1 and
    /// encrypted traffic have the unknown value.
    set_file_size: StringNumberU64,
    /// Whether the accepted rename in `newFileName` requested replacement of an existing file
    /// at the new name; this does not say that one existed. Unknown: false. SMB1 and encrypted
    /// traffic have the unknown value.
    rename_replaces: bool,
    /// The create options requested by the open, including directory, delete on close, backup
    /// intent and open by file ID. Unknown: 0, also when the open was not seen. SMB1 and
    /// encrypted traffic have the unknown value.
    create_options: StringNumberU32,
    /// The file attributes reported by the open response, including directory. Unknown: 0, also
    /// when the open was not seen. SMB1 and encrypted traffic have the unknown value.
    file_attributes: StringNumberU32,
    /// The response `SessionFlags` (guest, anonymous, encryption required) for session setup, or
    /// `ShareFlags` for tree connect. 0 in every other record. Unknown: 0, which is also a real
    /// value. SMB1 and encrypted traffic have the unknown value.
    server_flags: StringNumberU32,
    /// Input Port
    ///
    /// The device name of the sensor's input port on which the traffic was
    /// captured. Empty when there is none, as for imported data.
    input_port: String,
    /// Channel VLAN
    ///
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `null` when it does not, or when there is no tag.
    channel_vlan: Option<u16>,
    /// VLAN
    ///
    /// The VLAN ID of the original network. `null` when untagged. It is never
    /// the channel tag, which is `channelVlan`.
    vlan: Option<u16>,
}

/// Represents an event extracted from the NFS protocol.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    nfs_raw_events::NfsRawEventsNfsRawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionRecordsOnNfsRawEvent,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnNfsRawEvent
]))]
#[graphql(complex)]
struct NfsRawEvent {
    /// Event Time
    ///
    /// The timestamp the sensor sent with this event. The event is stored under
    /// this time, and the `time` range of a query filter matches it. Sensors send
    /// the time they created the event, not the start time of this part, which is
    /// `startTime`. When a different event of the same kind from the same sensor
    /// already holds this time, the event is stored at the next free nanosecond.
    time: DateTime,
    /// Source IP Address
    orig_addr: String,
    /// Source Port Number
    orig_port: u16,
    /// Destination IP Address
    resp_addr: String,
    /// Destination Port Number
    resp_port: u16,
    /// Protocol Number
    ///
    /// TCP is 6, and UDP is 17.
    proto: u8,
    /// The time of the first packet in this record.
    start_time: DateTime,
    /// From the first to the last packet in this record, in nanoseconds.
    duration: StringNumberI64,
    /// Packets Sent by Source in this record
    orig_pkts: StringNumberU64,
    /// Packets Received by Destination in this record
    resp_pkts: StringNumberU64,
    /// Layer 2 Bytes Sent by Source in this record
    orig_l2_bytes: StringNumberU64,
    /// Layer 2 Bytes Received by Destination in this record
    resp_l2_bytes: StringNumberU64,
    /// Read Files
    read_files: Vec<String>,
    /// Write Files
    write_files: Vec<String>,
    /// The number of this record among the records of its connection, starting
    /// at 1. A connection can have several records, each covering only its own
    /// span, counts and lists. Only a record with `part` 1 counts as a
    /// connection. The unknown value is 1.
    part: StringNumberU32,
    /// Input Port
    ///
    /// The device name of the sensor's input port on which the traffic was
    /// captured. Empty when there is none, as for imported data.
    input_port: String,
    /// Channel VLAN
    ///
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `null` when it does not, or when there is no tag.
    channel_vlan: Option<u16>,
    /// VLAN
    ///
    /// The VLAN ID of the original network. `null` when untagged. It is never
    /// the channel tag, which is `channelVlan`.
    vlan: Option<u16>,
}

/// Represents an event extracted from the BOOTP protocol.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    bootp_raw_events::BootpRawEventsBootpRawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionRecordsOnBootpRawEvent,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnBootpRawEvent
]))]
#[graphql(complex)]
struct BootpRawEvent {
    /// Event Time
    ///
    /// The timestamp the sensor sent with this event. The event is stored under
    /// this time, and the `time` range of a query filter matches it. Sensors send
    /// the time they created the event, not the session start time, which is
    /// `startTime`. When a different event of the same kind from the same sensor
    /// already holds this time, the event is stored at the next free nanosecond.
    time: DateTime,
    /// Source IP Address
    orig_addr: String,
    /// Source Port Number
    orig_port: u16,
    /// Destination IP Address
    resp_addr: String,
    /// Destination Port Number
    resp_port: u16,
    /// Protocol Number
    ///
    /// TCP is 6, and UDP is 17.
    proto: u8,
    /// Start Time
    start_time: DateTime,
    /// Duration
    ///
    /// It is measured in nanoseconds.
    duration: StringNumberI64,
    /// Packets Sent by Source
    orig_pkts: StringNumberU64,
    /// Packets Received by Destination
    resp_pkts: StringNumberU64,
    /// Layer 2 Bytes Sent by Source
    orig_l2_bytes: StringNumberU64,
    /// Layer 2 Bytes Received by Destination
    resp_l2_bytes: StringNumberU64,
    /// Operation Code
    op: u8,
    /// Hardware Type
    htype: u8,
    /// Hop Count
    hops: u8,
    /// Transaction ID
    xid: StringNumberU32,
    /// Client IP Address
    ciaddr: String,
    /// Your IP Address
    yiaddr: String,
    /// Server IP Address
    siaddr: String,
    /// Gateway IP Address
    giaddr: String,
    /// Client Hardware IP Address
    chaddr: Vec<u8>,
    /// Server Hostname
    sname: String,
    /// Boot Filename
    file: String,
    /// Input Port
    ///
    /// The device name of the sensor's input port on which the traffic was
    /// captured. Empty when there is none, as for imported data.
    input_port: String,
    /// Channel VLAN
    ///
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `null` when it does not, or when there is no tag.
    channel_vlan: Option<u16>,
    /// VLAN
    ///
    /// The VLAN ID of the original network. `null` when untagged. It is never
    /// the channel tag, which is `channelVlan`.
    vlan: Option<u16>,
}

impl From<i64> for StringNumberI64 {
    fn from(val: i64) -> Self {
        Self(val)
    }
}

impl From<u64> for StringNumberU64 {
    fn from(val: u64) -> Self {
        Self(val)
    }
}

impl From<u32> for StringNumberU32 {
    fn from(val: u32) -> Self {
        Self(val)
    }
}

impl From<usize> for StringNumberUsize {
    fn from(val: usize) -> Self {
        Self(val)
    }
}

/// Represents a DHCP option code-value pair.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    dhcp_raw_events::DhcpRawEventsDhcpRawEventsEdgesNodeOptions,
    network_session::NetworkSessionNetworkSessionRecordsOnDhcpRawEventOptions,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnDhcpRawEventOptions
]))]
struct DhcpOptionRawEvent {
    /// DHCP Option Code Number
    code: u8,
    /// DHCP Option Value
    value: Vec<u8>,
}

/// Represents an event extracted from the DHCP protocol.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    dhcp_raw_events::DhcpRawEventsDhcpRawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionRecordsOnDhcpRawEvent,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnDhcpRawEvent
]))]
#[graphql(complex)]
struct DhcpRawEvent {
    /// Event Time
    ///
    /// The timestamp the sensor sent with this event. The event is stored under
    /// this time, and the `time` range of a query filter matches it. Sensors send
    /// the time they created the event, not the session start time, which is
    /// `startTime`. When a different event of the same kind from the same sensor
    /// already holds this time, the event is stored at the next free nanosecond.
    time: DateTime,
    /// Source IP Address
    orig_addr: String,
    /// Source Port Number
    orig_port: u16,
    /// Destination IP Address
    resp_addr: String,
    /// Destination Port Number
    resp_port: u16,
    /// Protocol Number
    ///
    /// TCP is 6, and UDP is 17.
    proto: u8,
    /// Start Time
    start_time: DateTime,
    /// Duration
    ///
    /// It is measured in nanoseconds.
    duration: StringNumberI64,
    /// Packets Sent by Source
    orig_pkts: StringNumberU64,
    /// Packets Received by Destination
    resp_pkts: StringNumberU64,
    /// Layer 2 Bytes Sent by Source
    orig_l2_bytes: StringNumberU64,
    /// Layer 2 Bytes Received by Destination
    resp_l2_bytes: StringNumberU64,
    /// Message Type
    msg_type: u8,
    /// Client IP Address
    ciaddr: String,
    /// Your IP Address
    yiaddr: String,
    /// Server IP Address
    siaddr: String,
    /// Gateway IP Address
    giaddr: String,
    /// Subnet Mask
    subnet_mask: String,
    /// Routers
    router: Vec<String>,
    /// Domain Name Servers
    domain_name_server: Vec<String>,
    /// Request IP Address
    req_ip_addr: String,
    /// Lease Time
    lease_time: StringNumberU32,
    /// Server ID
    server_id: String,
    /// Parameter Request List
    param_req_list: Vec<u8>,
    /// Message
    message: String,
    /// Renewal Time
    renewal_time: StringNumberU32,
    /// Rebinding Time
    rebinding_time: StringNumberU32,
    /// Class ID List
    class_id: Vec<u8>,
    /// Client ID Type
    client_id_type: u8,
    /// Client ID List
    client_id: Vec<u8>,
    /// DHCP Options
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    options: Vec<DhcpOptionRawEvent>,
    /// Transaction ID
    ///
    /// The BOOTP transaction id. 0 means unknown.
    xid: StringNumberU32,
    /// Client Hardware Address
    ///
    /// The first `hlen` bytes of the BOOTP `chaddr` field, the same value as
    /// `BootpRawEvent.chaddr`. Empty when unknown.
    chaddr: Vec<u8>,
    /// Source MAC Address
    ///
    /// The six bytes of the Ethernet source MAC address of the frame that
    /// carried the message: the server, or the last relay or router, rather
    /// than necessarily the client. `null` when absent.
    src_mac: Option<Vec<u8>>,
    /// BOOTP message operation code.
    op: u8,
    /// BOOTP hardware address type.
    htype: u8,
    /// BOOTP relay hop count.
    hops: u8,
    /// BOOTP flags.
    flags: u16,
    /// Server host name.
    sname: String,
    /// Boot file name.
    file: String,
    /// TTL of the `IPv4` packet carrying the message, or null when unknown.
    ip_ttl: Option<u8>,
    /// Option Codes
    ///
    /// The codes of the options in the order received, without 0 (pad) and 255
    /// (end). Empty when unknown.
    option_codes: Vec<u8>,
    /// Maximum DHCP Message Size
    ///
    /// The Maximum DHCP Message Size option (57), or `null` when absent.
    max_msg_size: Option<u16>,
    /// Input Port
    ///
    /// The device name of the sensor's input port on which the traffic was
    /// captured. Empty when there is none, as for imported data.
    input_port: String,
    /// Channel VLAN
    ///
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `null` when it does not, or when there is no tag.
    channel_vlan: Option<u16>,
    /// VLAN
    ///
    /// The VLAN ID of the original network. `null` when untagged. It is never
    /// the channel tag, which is `channelVlan`.
    vlan: Option<u16>,
}

/// A fingerprint of the first packet of a TCP flow when it is SYN without ACK.
///
/// SYN retransmissions and flows first seen mid-stream produce no record.
/// The flow's connection record has the same `start_time`, allowing a join by
/// sensor, 5-tuple and `startTime`.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    tcp_syn_raw_events::TcpSynRawEventsTcpSynRawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionRecordsOnTcpSynRawEvent,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnTcpSynRawEvent
]))]
#[graphql(complex)]
struct TcpSynRawEvent {
    /// Storage-key timestamp used for ranges, cursors and merge ordering.
    time: DateTime,
    /// The packet sender address.
    orig_addr: String,
    /// The packet sender port.
    orig_port: u16,
    /// The packet receiver address, preserving multicast and broadcast destinations.
    resp_addr: String,
    /// The packet receiver port.
    resp_port: u16,
    /// The packet time supplied by the sensor, unchanged on storage-key collisions.
    start_time: DateTime,
    /// The lowercase colon-separated Ethernet source MAC, or null without an Ethernet header.
    eth_src_mac: Option<String>,
    /// The lowercase colon-separated Ethernet destination MAC, or null without an Ethernet header.
    eth_dst_mac: Option<String>,
    /// The `IPv4` TTL or `IPv6` hop limit.
    ip_ttl: u8,
    /// The `IPv4` Don't Fragment bit; false for `IPv6`.
    df: bool,
    /// The SYN flag byte as carried, including ECE and CWR.
    tcp_flags: u8,
    /// The advertised TCP window.
    window: u16,
    /// The window scale, or `None` when absent.
    window_scale: Option<u8>,
    /// The maximum segment size, or `None` when absent.
    mss: Option<u16>,
    /// TCP option kind numbers in order of appearance, including NOP and EOL.
    options: Vec<u8>,
    /// Input Port
    ///
    /// The device name of the sensor's input port on which the traffic was
    /// captured. Empty when there is none, as for imported data.
    input_port: String,
    /// Channel VLAN
    ///
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `null` when it does not, or when there is no tag.
    channel_vlan: Option<u16>,
    /// VLAN
    ///
    /// The VLAN ID of the original network. `null` when untagged. It is never
    /// the channel tag, which is `channelVlan`.
    vlan: Option<u16>,
}

/// A single mDNS message, including queries, responses and unsolicited announcements.
///
/// A response and its query are separate records. `IPv6` messages appear only
/// from sensors with `IPv6` enabled.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    mdns_raw_events::MdnsRawEventsMdnsRawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionRecordsOnMdnsRawEvent,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnMdnsRawEvent
]))]
#[graphql(complex)]
struct MdnsRawEvent {
    /// Storage-key timestamp used for ranges, cursors and merge ordering.
    time: DateTime,
    /// Packet sender address.
    orig_addr: String,
    /// Packet sender port.
    orig_port: u16,
    /// Packet receiver address, which may be the multicast group.
    resp_addr: String,
    /// Packet receiver port.
    resp_port: u16,
    /// Packet time supplied by the sensor, unchanged on storage-key collisions.
    start_time: DateTime,
    /// Lowercase colon-separated Ethernet source MAC, or null without an Ethernet header.
    eth_src_mac: Option<String>,
    /// Header transaction identifier.
    trans_id: u16,
    /// Header flags word as carried: QR, opcode, AA, TC and rcode.
    flags: u16,
    /// Questions in wire order; qclass preserves the mDNS QU bit (0x8000).
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    questions: Vec<DnsQuestion>,
    /// Answer records; class preserves the mDNS cache-flush bit (0x8000).
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    answers: Vec<DnsResourceRecord>,
    /// Authority records; class preserves the mDNS cache-flush bit (0x8000).
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    authorities: Vec<DnsResourceRecord>,
    /// Additional records excluding the EDNS OPT pseudo-record.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    additionals: Vec<DnsResourceRecord>,
    /// EDNS OPT pseudo-record, carried here and never in additionals; null when absent.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    edns: Option<DnsEdns>,
    /// Input Port
    ///
    /// The device name of the sensor's input port on which the traffic was
    /// captured. Empty when there is none, as for imported data.
    input_port: String,
    /// Channel VLAN
    ///
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `null` when it does not, or when there is no tag.
    channel_vlan: Option<u16>,
    /// VLAN
    ///
    /// The VLAN ID of the original network. `null` when untagged. It is never
    /// the channel tag, which is `channelVlan`.
    vlan: Option<u16>,
}

impl FromKeyValue<Mdns> for MdnsRawEvent {
    fn from_key_value(key: &[u8], val: Mdns) -> Result<Self> {
        Ok(Self {
            time: get_time_from_key(key)?,
            orig_addr: val.orig_addr.to_string(),
            orig_port: val.orig_port,
            resp_addr: val.resp_addr.to_string(),
            resp_port: val.resp_port,
            start_time: DateTime::from_timestamp_nanos(val.start_time),
            eth_src_mac: val.eth_src_mac.map(format_mac),
            trans_id: val.trans_id,
            flags: val.flags,
            questions: val.questions.into_iter().map(Into::into).collect(),
            answers: val.answers.into_iter().map(Into::into).collect(),
            authorities: val.authorities.into_iter().map(Into::into).collect(),
            additionals: val.additionals.into_iter().map(Into::into).collect(),
            edns: val.edns.map(Into::into),
            input_port: val.origin.input_port,
            channel_vlan: val.origin.channel_vlan,
            vlan: val.origin.vlan,
        })
    }
}

/// A single LLMNR message, including queries, responses and unsolicited announcements.
///
/// A response and its query are separate records. `IPv6` messages appear only
/// from sensors with `IPv6` enabled.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    llmnr_raw_events::LlmnrRawEventsLlmnrRawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionRecordsOnLlmnrRawEvent,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnLlmnrRawEvent
]))]
#[graphql(complex)]
struct LlmnrRawEvent {
    /// Storage-key timestamp used for ranges, cursors and merge ordering.
    time: DateTime,
    /// Packet sender address.
    orig_addr: String,
    /// Packet sender port.
    orig_port: u16,
    /// Packet receiver address, which may be the multicast group.
    resp_addr: String,
    /// Packet receiver port.
    resp_port: u16,
    /// Packet time supplied by the sensor, unchanged on storage-key collisions.
    start_time: DateTime,
    /// Lowercase colon-separated Ethernet source MAC, or null without an Ethernet header.
    eth_src_mac: Option<String>,
    /// Header transaction identifier.
    trans_id: u16,
    /// Header flags word as carried: QR, opcode, C, TC, T and rcode.
    flags: u16,
    /// Questions in wire order; qclass preserves the mDNS QU bit (0x8000).
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    questions: Vec<DnsQuestion>,
    /// Answer records; class preserves the mDNS cache-flush bit (0x8000).
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    answers: Vec<DnsResourceRecord>,
    /// Authority records; class preserves the mDNS cache-flush bit (0x8000).
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    authorities: Vec<DnsResourceRecord>,
    /// Additional records excluding the EDNS OPT pseudo-record.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    additionals: Vec<DnsResourceRecord>,
    /// EDNS OPT pseudo-record, carried here and never in additionals; null when absent.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    edns: Option<DnsEdns>,
    /// Input Port
    ///
    /// The device name of the sensor's input port on which the traffic was
    /// captured. Empty when there is none, as for imported data.
    input_port: String,
    /// Channel VLAN
    ///
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `null` when it does not, or when there is no tag.
    channel_vlan: Option<u16>,
    /// VLAN
    ///
    /// The VLAN ID of the original network. `null` when untagged. It is never
    /// the channel tag, which is `channelVlan`.
    vlan: Option<u16>,
}

impl FromKeyValue<Llmnr> for LlmnrRawEvent {
    fn from_key_value(key: &[u8], val: Llmnr) -> Result<Self> {
        Ok(Self {
            time: get_time_from_key(key)?,
            orig_addr: val.orig_addr.to_string(),
            orig_port: val.orig_port,
            resp_addr: val.resp_addr.to_string(),
            resp_port: val.resp_port,
            start_time: DateTime::from_timestamp_nanos(val.start_time),
            eth_src_mac: val.eth_src_mac.map(format_mac),
            trans_id: val.trans_id,
            flags: val.flags,
            questions: val.questions.into_iter().map(Into::into).collect(),
            answers: val.answers.into_iter().map(Into::into).collect(),
            authorities: val.authorities.into_iter().map(Into::into).collect(),
            additionals: val.additionals.into_iter().map(Into::into).collect(),
            edns: val.edns.map(Into::into),
            input_port: val.origin.input_port,
            channel_vlan: val.origin.channel_vlan,
            vlan: val.origin.vlan,
        })
    }
}

/// A single `NetBIOS` Name Service message.
///
/// Broadcast name queries, unicast responses and node status queries and
/// responses are supported. A response and its query are separate records.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    nbns_raw_events::NbnsRawEventsNbnsRawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionRecordsOnNbnsRawEvent,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnNbnsRawEvent
]))]
#[graphql(complex)]
struct NbnsRawEvent {
    /// Storage-key timestamp used for ranges, cursors and merge ordering.
    time: DateTime,
    /// Packet sender address.
    orig_addr: String,
    /// Packet sender port.
    orig_port: u16,
    /// Packet receiver address, which may be a broadcast or multicast address.
    resp_addr: String,
    /// Packet receiver port.
    resp_port: u16,
    /// Packet time supplied by the sensor, unchanged on storage-key collisions.
    start_time: DateTime,
    /// Lowercase colon-separated Ethernet source MAC, or null without an Ethernet header.
    eth_src_mac: Option<String>,
    /// Header transaction identifier.
    trans_id: u16,
    /// Header word holding opcode, `NM_FLAGS` (including B) and rcode as carried.
    flags: u16,
    /// Questions in message order.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    questions: Vec<NbnsQuestion>,
    /// Answer records in message order.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    answers: Vec<NbnsResourceRecord>,
    /// Authority records in message order.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    authorities: Vec<NbnsResourceRecord>,
    /// Additional records in message order.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    additionals: Vec<NbnsResourceRecord>,
    /// Input Port
    ///
    /// The device name of the sensor's input port on which the traffic was
    /// captured. Empty when there is none, as for imported data.
    input_port: String,
    /// Channel VLAN
    ///
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `null` when it does not, or when there is no tag.
    channel_vlan: Option<u16>,
    /// VLAN
    ///
    /// The VLAN ID of the original network. `null` when untagged. It is never
    /// the channel tag, which is `channelVlan`.
    vlan: Option<u16>,
}

/// A `NetBIOS` Name Service question.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    nbns_raw_events::NbnsRawEventsNbnsRawEventsEdgesNodeQuestions,
    network_session::NetworkSessionNetworkSessionRecordsOnNbnsRawEventQuestions,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnNbnsRawEventQuestions
]))]
struct NbnsQuestion {
    /// First-level-decoded 15-byte name with trailing spaces removed.
    /// If the first label is not 32 bytes long or contains a byte outside `A`–`P`,
    /// name holds that label's raw bytes decoded as lossy UTF-8 and suffix is 0.
    name: String,
    /// Decoded 16th byte. If the first label is not 32 bytes long or contains
    /// a byte outside `A`–`P`, suffix is 0 and name holds that label's raw bytes
    /// decoded as lossy UTF-8.
    suffix: u8,
    /// `NetBIOS` scope identifier.
    scope: String,
    /// Question type number as carried.
    qtype: u16,
    /// Question class as carried.
    qclass: u16,
}

/// A `NetBIOS` Name Service resource record.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    nbns_raw_events::NbnsRawEventsNbnsRawEventsEdgesNodeAnswers,
    nbns_raw_events::NbnsRawEventsNbnsRawEventsEdgesNodeAuthorities,
    nbns_raw_events::NbnsRawEventsNbnsRawEventsEdgesNodeAdditionals,
    network_session::NetworkSessionNetworkSessionRecordsOnNbnsRawEventAnswers,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnNbnsRawEventAnswers,
    network_session::NetworkSessionNetworkSessionRecordsOnNbnsRawEventAuthorities,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnNbnsRawEventAuthorities,
    network_session::NetworkSessionNetworkSessionRecordsOnNbnsRawEventAdditionals,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnNbnsRawEventAdditionals
]))]
struct NbnsResourceRecord {
    /// First-level-decoded 15-byte name with trailing spaces removed.
    /// If the first label is not 32 bytes long or contains a byte outside `A`–`P`,
    /// name holds that label's raw bytes decoded as lossy UTF-8 and suffix is 0.
    name: String,
    /// Decoded 16th byte. If the first label is not 32 bytes long or contains
    /// a byte outside `A`–`P`, suffix is 0 and name holds that label's raw bytes
    /// decoded as lossy UTF-8.
    suffix: u8,
    /// `NetBIOS` scope identifier.
    scope: String,
    /// Resource record type number as carried.
    rtype: u16,
    /// Resource record class as carried.
    class: u16,
    /// Time to live in seconds.
    ttl: StringNumberU32,
    /// Parsed address or node status data, or unparsed record bytes.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    data: NbnsRecordData,
}

/// `NetBIOS` Name Service resource record data.
#[derive(Union, Debug)]
enum NbnsRecordData {
    Nb(NbnsNbData),
    Nbstat(NbnsNbstatData),
    Raw(NbnsRawData),
}

/// NB address entries.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    nbns_raw_events::NbnsRawEventsNbnsRawEventsEdgesNodeAnswersDataOnNbnsNbData,
    nbns_raw_events::NbnsRawEventsNbnsRawEventsEdgesNodeAuthoritiesDataOnNbnsNbData,
    nbns_raw_events::NbnsRawEventsNbnsRawEventsEdgesNodeAdditionalsDataOnNbnsNbData,
    network_session::NetworkSessionNetworkSessionRecordsOnNbnsRawEventAnswersDataOnNbnsNbData,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnNbnsRawEventAnswersDataOnNbnsNbData,
    network_session::NetworkSessionNetworkSessionRecordsOnNbnsRawEventAuthoritiesDataOnNbnsNbData,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnNbnsRawEventAuthoritiesDataOnNbnsNbData,
    network_session::NetworkSessionNetworkSessionRecordsOnNbnsRawEventAdditionalsDataOnNbnsNbData,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnNbnsRawEventAdditionalsDataOnNbnsNbData
]))]
struct NbnsNbData {
    /// Address entries in record order.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    addresses: Vec<NbAddress>,
}

/// A `NetBIOS` `IPv4` address entry.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    nbns_raw_events::NbnsRawEventsNbnsRawEventsEdgesNodeAnswersDataOnNbnsNbDataAddresses,
    nbns_raw_events::NbnsRawEventsNbnsRawEventsEdgesNodeAuthoritiesDataOnNbnsNbDataAddresses,
    nbns_raw_events::NbnsRawEventsNbnsRawEventsEdgesNodeAdditionalsDataOnNbnsNbDataAddresses,
    network_session::NetworkSessionNetworkSessionRecordsOnNbnsRawEventAnswersDataOnNbnsNbDataAddresses,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnNbnsRawEventAnswersDataOnNbnsNbDataAddresses,
    network_session::NetworkSessionNetworkSessionRecordsOnNbnsRawEventAuthoritiesDataOnNbnsNbDataAddresses,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnNbnsRawEventAuthoritiesDataOnNbnsNbDataAddresses,
    network_session::NetworkSessionNetworkSessionRecordsOnNbnsRawEventAdditionalsDataOnNbnsNbDataAddresses,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnNbnsRawEventAdditionalsDataOnNbnsNbDataAddresses
]))]
struct NbAddress {
    /// Address flags word as carried.
    flags: u16,
    /// `IPv4` address.
    addr: String,
}

/// A `NetBIOS` node status response.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    nbns_raw_events::NbnsRawEventsNbnsRawEventsEdgesNodeAnswersDataOnNbnsNbstatData,
    nbns_raw_events::NbnsRawEventsNbnsRawEventsEdgesNodeAuthoritiesDataOnNbnsNbstatData,
    nbns_raw_events::NbnsRawEventsNbnsRawEventsEdgesNodeAdditionalsDataOnNbnsNbstatData,
    network_session::NetworkSessionNetworkSessionRecordsOnNbnsRawEventAnswersDataOnNbnsNbstatData,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnNbnsRawEventAnswersDataOnNbnsNbstatData,
    network_session::NetworkSessionNetworkSessionRecordsOnNbnsRawEventAuthoritiesDataOnNbnsNbstatData,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnNbnsRawEventAuthoritiesDataOnNbnsNbstatData,
    network_session::NetworkSessionNetworkSessionRecordsOnNbnsRawEventAdditionalsDataOnNbnsNbstatData,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnNbnsRawEventAdditionalsDataOnNbnsNbstatData
]))]
struct NbnsNbstatData {
    /// Registered names in response order.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    names: Vec<NbstatName>,
    /// Unit ID (MAC) reported by the node status response, in lowercase colon-separated hexadecimal.
    unit_id: String,
    /// Rest of the node status response, as raw bytes.
    statistics: Vec<u8>,
}

/// A registered name in a `NetBIOS` node status response.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    nbns_raw_events::NbnsRawEventsNbnsRawEventsEdgesNodeAnswersDataOnNbnsNbstatDataNames,
    nbns_raw_events::NbnsRawEventsNbnsRawEventsEdgesNodeAuthoritiesDataOnNbnsNbstatDataNames,
    nbns_raw_events::NbnsRawEventsNbnsRawEventsEdgesNodeAdditionalsDataOnNbnsNbstatDataNames,
    network_session::NetworkSessionNetworkSessionRecordsOnNbnsRawEventAnswersDataOnNbnsNbstatDataNames,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnNbnsRawEventAnswersDataOnNbnsNbstatDataNames,
    network_session::NetworkSessionNetworkSessionRecordsOnNbnsRawEventAuthoritiesDataOnNbnsNbstatDataNames,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnNbnsRawEventAuthoritiesDataOnNbnsNbstatDataNames,
    network_session::NetworkSessionNetworkSessionRecordsOnNbnsRawEventAdditionalsDataOnNbnsNbstatDataNames,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnNbnsRawEventAdditionalsDataOnNbnsNbstatDataNames
]))]
struct NbstatName {
    /// Registered 15-byte name with trailing spaces removed.
    name: String,
    /// 16th byte of the registered name.
    suffix: u8,
    /// Name flags word as carried.
    flags: u16,
}

/// Record data that was not parsed.
///
/// Undecodable owner names are the exception to keeping unparsed input as raw
/// bytes: a first label not 32 bytes long or containing a byte outside `A`–`P`
/// is kept as lossy UTF-8 in name with suffix 0.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    nbns_raw_events::NbnsRawEventsNbnsRawEventsEdgesNodeAnswersDataOnNbnsRawData,
    nbns_raw_events::NbnsRawEventsNbnsRawEventsEdgesNodeAuthoritiesDataOnNbnsRawData,
    nbns_raw_events::NbnsRawEventsNbnsRawEventsEdgesNodeAdditionalsDataOnNbnsRawData,
    network_session::NetworkSessionNetworkSessionRecordsOnNbnsRawEventAnswersDataOnNbnsRawData,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnNbnsRawEventAnswersDataOnNbnsRawData,
    network_session::NetworkSessionNetworkSessionRecordsOnNbnsRawEventAuthoritiesDataOnNbnsRawData,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnNbnsRawEventAuthoritiesDataOnNbnsRawData,
    network_session::NetworkSessionNetworkSessionRecordsOnNbnsRawEventAdditionalsDataOnNbnsRawData,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnNbnsRawEventAdditionalsDataOnNbnsRawData
]))]
struct NbnsRawData {
    /// Unparsed resource record data bytes.
    data: Vec<u8>,
}

impl FromKeyValue<Nbns> for NbnsRawEvent {
    fn from_key_value(key: &[u8], val: Nbns) -> Result<Self> {
        Ok(Self {
            time: get_time_from_key(key)?,
            orig_addr: val.orig_addr.to_string(),
            orig_port: val.orig_port,
            resp_addr: val.resp_addr.to_string(),
            resp_port: val.resp_port,
            start_time: DateTime::from_timestamp_nanos(val.start_time),
            eth_src_mac: val.eth_src_mac.map(format_mac),
            trans_id: val.trans_id,
            flags: val.flags,
            questions: val.questions.into_iter().map(Into::into).collect(),
            answers: val.answers.into_iter().map(Into::into).collect(),
            authorities: val.authorities.into_iter().map(Into::into).collect(),
            additionals: val.additionals.into_iter().map(Into::into).collect(),
            input_port: val.origin.input_port,
            channel_vlan: val.origin.channel_vlan,
            vlan: val.origin.vlan,
        })
    }
}

impl FromKeyValue<Ssdp> for SsdpRawEvent {
    fn from_key_value(key: &[u8], val: Ssdp) -> Result<Self> {
        Ok(Self {
            time: get_time_from_key(key)?,
            orig_addr: val.orig_addr.to_string(),
            orig_port: val.orig_port,
            resp_addr: val.resp_addr.to_string(),
            resp_port: val.resp_port,
            start_time: DateTime::from_timestamp_nanos(val.start_time),
            eth_src_mac: val.eth_src_mac.map(format_mac),
            start_line: val.start_line,
            headers: val.headers.into_iter().map(Into::into).collect(),
            input_port: val.origin.input_port,
            channel_vlan: val.origin.channel_vlan,
            vlan: val.origin.vlan,
        })
    }
}

impl FromKeyValue<Ndp> for NdpRawEvent {
    fn from_key_value(key: &[u8], val: Ndp) -> Result<Self> {
        Ok(Self {
            time: get_time_from_key(key)?,
            orig_addr: val.orig_addr.to_string(),
            resp_addr: val.resp_addr.to_string(),
            start_time: DateTime::from_timestamp_nanos(val.start_time),
            eth_src_mac: val.eth_src_mac.map(format_mac),
            eth_dst_mac: val.eth_dst_mac.map(format_mac),
            icmp_type: val.icmp_type,
            icmp_code: val.icmp_code,
            hop_limit: val.hop_limit,
            target_addr: val.target_addr.map(|addr| addr.to_string()),
            link_addr: val.link_addr.map(format_mac),
            flags: val.flags,
            router_lifetime: val.router_lifetime,
            prefixes: val.prefixes.into_iter().map(Into::into).collect(),
            dns_servers: val.dns_servers.iter().map(ToString::to_string).collect(),
            mtu: val.mtu.map(Into::into),
            input_port: val.origin.input_port,
            channel_vlan: val.origin.channel_vlan,
            vlan: val.origin.vlan,
        })
    }
}

impl From<giganto_client::ingest::network::NbnsQuestion> for NbnsQuestion {
    fn from(value: giganto_client::ingest::network::NbnsQuestion) -> Self {
        Self {
            name: value.name,
            suffix: value.suffix,
            scope: value.scope,
            qtype: value.qtype,
            qclass: value.qclass,
        }
    }
}

impl From<giganto_client::ingest::network::NbnsResourceRecord> for NbnsResourceRecord {
    fn from(value: giganto_client::ingest::network::NbnsResourceRecord) -> Self {
        Self {
            name: value.name,
            suffix: value.suffix,
            scope: value.scope,
            rtype: value.rtype,
            class: value.class,
            ttl: value.ttl.into(),
            data: value.data.into(),
        }
    }
}

impl From<giganto_client::ingest::network::NbAddress> for NbAddress {
    fn from(value: giganto_client::ingest::network::NbAddress) -> Self {
        Self {
            flags: value.flags,
            addr: value.addr.to_string(),
        }
    }
}

impl From<giganto_client::ingest::network::NbstatName> for NbstatName {
    fn from(value: giganto_client::ingest::network::NbstatName) -> Self {
        Self {
            name: value.name,
            suffix: value.suffix,
            flags: value.flags,
        }
    }
}

impl From<giganto_client::ingest::network::SsdpHeader> for SsdpHeader {
    fn from(value: giganto_client::ingest::network::SsdpHeader) -> Self {
        Self {
            name: value.name,
            value: value.value,
        }
    }
}

impl From<giganto_client::ingest::network::NdpPrefix> for NdpPrefix {
    fn from(value: giganto_client::ingest::network::NdpPrefix) -> Self {
        Self {
            prefix: value.prefix.to_string(),
            length: value.length,
            flags: value.flags,
            valid_lifetime: value.valid_lifetime.into(),
            preferred_lifetime: value.preferred_lifetime.into(),
        }
    }
}

impl From<giganto_client::ingest::network::NbnsRecordData> for NbnsRecordData {
    fn from(value: giganto_client::ingest::network::NbnsRecordData) -> Self {
        use giganto_client::ingest::network::NbnsRecordData as Data;
        match value {
            Data::Nb(addresses) => Self::Nb(NbnsNbData {
                addresses: addresses.into_iter().map(Into::into).collect(),
            }),
            Data::Nbstat {
                names,
                unit_id,
                statistics,
            } => Self::Nbstat(NbnsNbstatData {
                names: names.into_iter().map(Into::into).collect(),
                unit_id: format_mac(unit_id),
                statistics,
            }),
            Data::Raw(data) => Self::Raw(NbnsRawData { data }),
        }
    }
}

/// Converts the record data in a peer's answer, which every query and section has
/// a type of its own for.
#[cfg(feature = "cluster")]
macro_rules! impl_nbns_record_data_from_peer {
    ($($data:ty),+ $(,)?) => {$(
        impl From<$data> for NbnsRecordData {
            fn from(value: $data) -> Self {
                type Data = $data;
                match value {
                    Data::NbnsNbData(data) => Self::Nb(data.into()),
                    Data::NbnsNbstatData(data) => Self::Nbstat(data.into()),
                    Data::NbnsRawData(data) => Self::Raw(data.into()),
                }
            }
        }
    )+};
}

#[cfg(feature = "cluster")]
impl_nbns_record_data_from_peer!(
    nbns_raw_events::NbnsRawEventsNbnsRawEventsEdgesNodeAnswersData,
    nbns_raw_events::NbnsRawEventsNbnsRawEventsEdgesNodeAuthoritiesData,
    nbns_raw_events::NbnsRawEventsNbnsRawEventsEdgesNodeAdditionalsData,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnNbnsRawEventAnswersData,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnNbnsRawEventAuthoritiesData,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnNbnsRawEventAdditionalsData,
    network_session::NetworkSessionNetworkSessionRecordsOnNbnsRawEventAnswersData,
    network_session::NetworkSessionNetworkSessionRecordsOnNbnsRawEventAuthoritiesData,
    network_session::NetworkSessionNetworkSessionRecordsOnNbnsRawEventAdditionalsData,
);

/// A single SSDP message: NOTIFY, M-SEARCH or an HTTP/1.1 200 OK response.
///
/// A response and its query are separate records. The device description at
/// `LOCATION` is not fetched. `IPv6` messages appear only from sensors with `IPv6` enabled.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    ssdp_raw_events::SsdpRawEventsSsdpRawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionRecordsOnSsdpRawEvent,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnSsdpRawEvent
]))]
#[graphql(complex)]
struct SsdpRawEvent {
    /// Storage-key timestamp used for ranges, cursors and merge ordering.
    time: DateTime,
    /// Packet sender address.
    orig_addr: String,
    /// Packet sender port.
    orig_port: u16,
    /// Packet receiver address, which may be a broadcast or multicast address.
    resp_addr: String,
    /// Packet receiver port.
    resp_port: u16,
    /// Packet time supplied by the sensor, unchanged on storage-key collisions.
    start_time: DateTime,
    /// Lowercase colon-separated Ethernet source MAC, or null without an Ethernet header.
    eth_src_mac: Option<String>,
    /// First line as carried.
    start_line: String,
    /// Headers in their original order and name case, with no header extracted into its own field.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    headers: Vec<SsdpHeader>,
    /// Input Port
    ///
    /// The device name of the sensor's input port on which the traffic was
    /// captured. Empty when there is none, as for imported data.
    input_port: String,
    /// Channel VLAN
    ///
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `null` when it does not, or when there is no tag.
    channel_vlan: Option<u16>,
    /// VLAN
    ///
    /// The VLAN ID of the original network. `null` when untagged. It is never
    /// the channel tag, which is `channelVlan`.
    vlan: Option<u16>,
}

/// An SSDP header with its original name case.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    ssdp_raw_events::SsdpRawEventsSsdpRawEventsEdgesNodeHeaders,
    network_session::NetworkSessionNetworkSessionRecordsOnSsdpRawEventHeaders,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnSsdpRawEventHeaders
]))]
struct SsdpHeader {
    /// Header name as carried.
    name: String,
    /// Header value as carried.
    value: String,
}

/// A single `IPv6` neighbor discovery packet: a router solicitation (RS), router
/// advertisement (RA), neighbor solicitation (NS), neighbor advertisement (NA)
/// or redirect.
///
/// The values are those the sensor sent. A value that the packet does not carry
/// or that does not apply to its type is `null`, an empty list, or 0 in `flags`.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    ndp_raw_events::NdpRawEventsNdpRawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionRecordsOnNdpRawEvent,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnNdpRawEvent
]))]
#[graphql(complex)]
struct NdpRawEvent {
    /// Storage-key timestamp used for ranges, cursors and merge ordering.
    time: DateTime,
    /// Packet sender address.
    orig_addr: String,
    /// Packet receiver address, which is often a multicast address.
    resp_addr: String,
    /// Packet time supplied by the sensor, unchanged on storage-key collisions.
    start_time: DateTime,
    /// Lowercase colon-separated Ethernet source MAC, or `null` without an Ethernet header.
    eth_src_mac: Option<String>,
    /// Lowercase colon-separated Ethernet destination MAC, or `null` without an Ethernet header.
    eth_dst_mac: Option<String>,
    /// `ICMPv6` type: 133 router solicitation (RS), 134 router advertisement (RA),
    /// 135 neighbor solicitation (NS), 136 neighbor advertisement (NA), 137 redirect.
    icmp_type: u8,
    /// `ICMPv6` code.
    icmp_code: u8,
    /// Hop limit of the `IPv6` header. Any value but 255 means the packet was forged
    /// from outside the link.
    hop_limit: u8,
    /// Target address of an NS, NA or redirect, or `null` for other types.
    target_addr: Option<String>,
    /// Lowercase colon-separated MAC address in the source or target link-layer
    /// address option, or `null` when absent.
    link_addr: Option<String>,
    /// Flags byte as in the packet, not shifted: R (0x80), S (0x40) and O (0x20) of
    /// an NA, M (0x80) and O (0x40) of an RA. 0 for other types.
    flags: u8,
    /// Router lifetime of an RA in seconds, or `null` for other types.
    router_lifetime: Option<u16>,
    /// Prefix information options of an RA, empty when there are none.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    prefixes: Vec<NdpPrefix>,
    /// Recursive DNS servers (RDNSS) of an RA, empty when there are none.
    dns_servers: Vec<String>,
    /// MTU option of an RA, or `null` when absent.
    mtu: Option<StringNumberU32>,
    /// Input Port
    ///
    /// The device name of the sensor's input port on which the traffic was
    /// captured. Empty when there is none, as for imported data.
    input_port: String,
    /// Channel VLAN
    ///
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `null` when it does not, or when there is no tag.
    channel_vlan: Option<u16>,
    /// VLAN
    ///
    /// The VLAN ID of the original network. `null` when untagged. It is never
    /// the channel tag, which is `channelVlan`.
    vlan: Option<u16>,
}

/// A prefix information option of a router advertisement.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    ndp_raw_events::NdpRawEventsNdpRawEventsEdgesNodePrefixes,
    network_session::NetworkSessionNetworkSessionRecordsOnNdpRawEventPrefixes,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnNdpRawEventPrefixes
]))]
struct NdpPrefix {
    /// `IPv6` prefix.
    prefix: String,
    /// Prefix length in bits.
    length: u8,
    /// Flags byte as in the packet.
    flags: u8,
    /// Valid lifetime in seconds.
    valid_lifetime: StringNumberU32,
    /// Preferred lifetime in seconds.
    preferred_lifetime: StringNumberU32,
}

/// A DNS question with its name, type and class as carried.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    mdns_raw_events::MdnsRawEventsMdnsRawEventsEdgesNodeQuestions,
    llmnr_raw_events::LlmnrRawEventsLlmnrRawEventsEdgesNodeQuestions,
    network_session::NetworkSessionNetworkSessionRecordsOnMdnsRawEventQuestions,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnMdnsRawEventQuestions,
    network_session::NetworkSessionNetworkSessionRecordsOnLlmnrRawEventQuestions,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnLlmnrRawEventQuestions
]))]
struct DnsQuestion {
    /// Question name.
    name: String,
    /// DNS question type number.
    qtype: u16,
    /// Class as carried, preserving the mDNS unicast-response QU bit (0x8000).
    qclass: u16,
}

impl From<giganto_client::ingest::network::DnsQuestion> for DnsQuestion {
    fn from(question: giganto_client::ingest::network::DnsQuestion) -> Self {
        Self {
            name: question.name,
            qtype: question.qtype,
            qclass: question.qclass,
        }
    }
}

/// A single `DHCPv6` message, including all relay layers.
///
/// Relay-Forward and Relay-Reply form one record with the relay layers in
/// `relays` and the innermost message in the remaining fields.
/// Each scope (message, `IA_NA`, IAADDR, `IA_PD`, IAPREFIX) holds its own Status
/// Code in `status` and other options in `options`; nothing moves up a scope.
/// When a scope has multiple Status Codes, the first is in `status` and the
/// rest remain raw in that scope's `options`.
/// An `IA_NA`, `IA_PD`, IAADDR or IAPREFIX shorter than its fixed part stays
/// whole and raw in the enclosing scope's `options`.
/// Produced only by sensors with `IPv6` enabled.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    dhcpv6_raw_events::Dhcpv6RawEventsDhcpv6RawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionRecordsOnDhcpv6RawEvent,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnDhcpv6RawEvent
]))]
#[graphql(complex)]
struct Dhcpv6RawEvent {
    /// Storage-key timestamp used for ranges, cursors and merge ordering.
    time: DateTime,
    /// The packet sender address.
    orig_addr: String,
    /// The packet sender port.
    orig_port: u16,
    /// The packet receiver address, preserving multicast and broadcast destinations.
    resp_addr: String,
    /// The packet receiver port.
    resp_port: u16,
    /// The packet time supplied by the sensor, unchanged on storage-key collisions.
    start_time: DateTime,
    /// The lowercase colon-separated Ethernet source MAC, or null without an Ethernet header.
    eth_src_mac: Option<String>,
    /// The relay layers, outermost first; the remaining fields describe the innermost message.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    relays: Vec<Dhcpv6Relay>,
    /// The innermost message type.
    msg_type: u8,
    /// The innermost message transaction identifier (24 bits).
    transaction_id: StringNumberU32,
    /// The option 1 value as carried, empty when absent.
    client_duid: Vec<u8>,
    /// The option 2 value as carried, empty when absent.
    server_duid: Vec<u8>,
    /// The message-level `IA_NA` options (3); options shorter than the fixed part stay raw in
    /// `options`.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    ia_na: Vec<Dhcpv6Ia>,
    /// The message-level `IA_PD` options (25); options shorter than the fixed part stay raw in
    /// `options`.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    ia_pd: Vec<Dhcpv6IaPd>,
    /// The first message-level Status Code (13), never one from a nested scope.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    status: Option<Dhcpv6Status>,
    /// Other message-level options in order, including extra Status Codes and whole truncated
    /// IAs; nested options stay in their own scope.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    options: Vec<Dhcpv6Option>,
    /// Input Port
    ///
    /// The device name of the sensor's input port on which the traffic was
    /// captured. Empty when there is none, as for imported data.
    input_port: String,
    /// Channel VLAN
    ///
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `null` when it does not, or when there is no tag.
    channel_vlan: Option<u16>,
    /// VLAN
    ///
    /// The VLAN ID of the original network. `null` when untagged. It is never
    /// the channel tag, which is `channelVlan`.
    vlan: Option<u16>,
}

/// A `DHCPv6` relay layer.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    dhcpv6_raw_events::Dhcpv6RawEventsDhcpv6RawEventsEdgesNodeRelays,
    network_session::NetworkSessionNetworkSessionRecordsOnDhcpv6RawEventRelays,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnDhcpv6RawEventRelays
]))]
struct Dhcpv6Relay {
    /// The relay message type.
    msg_type: u8,
    /// The relay hop count.
    hop_count: u8,
    /// The relay link address.
    link_addr: String,
    /// The relay peer address.
    peer_addr: String,
    /// This relay message's options in order, excluding the relayed message.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    options: Vec<Dhcpv6Option>,
}

/// A `DHCPv6` `IA_NA` option (3) with its own status and options.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    dhcpv6_raw_events::Dhcpv6RawEventsDhcpv6RawEventsEdgesNodeIaNa,
    network_session::NetworkSessionNetworkSessionRecordsOnDhcpv6RawEventIaNa,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnDhcpv6RawEventIaNa
]))]
struct Dhcpv6Ia {
    /// The identity association identifier.
    iaid: StringNumberU32,
    /// The renewal time in seconds.
    t1: StringNumberU32,
    /// The rebinding time in seconds.
    t2: StringNumberU32,
    /// IAADDR options (5); any shorter than their fixed part stay whole and raw in this scope's
    /// `options`.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    addresses: Vec<Dhcpv6Address>,
    /// The first Status Code in this scope; extra Status Codes stay raw in this scope's
    /// `options`, and nothing moves up a scope.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    status: Option<Dhcpv6Status>,
    /// Other options in this scope in order, including extra Status Codes; nothing moves up to
    /// an enclosing scope.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    options: Vec<Dhcpv6Option>,
}

/// A `DHCPv6` IAADDR option (5) with its own status and options.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    dhcpv6_raw_events::Dhcpv6RawEventsDhcpv6RawEventsEdgesNodeIaNaAddresses,
    network_session::NetworkSessionNetworkSessionRecordsOnDhcpv6RawEventIaNaAddresses,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnDhcpv6RawEventIaNaAddresses
]))]
struct Dhcpv6Address {
    /// The assigned `IPv6` address.
    addr: String,
    /// The preferred lifetime in seconds.
    preferred_lifetime: StringNumberU32,
    /// The valid lifetime in seconds.
    valid_lifetime: StringNumberU32,
    /// The first Status Code in this scope; extra Status Codes stay raw in this scope's
    /// `options`, and nothing moves up a scope.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    status: Option<Dhcpv6Status>,
    /// Other options in this scope in order, including extra Status Codes; nothing moves up to
    /// an enclosing scope.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    options: Vec<Dhcpv6Option>,
}

/// A `DHCPv6` `IA_PD` option (25) with its own status and options.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    dhcpv6_raw_events::Dhcpv6RawEventsDhcpv6RawEventsEdgesNodeIaPd,
    network_session::NetworkSessionNetworkSessionRecordsOnDhcpv6RawEventIaPd,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnDhcpv6RawEventIaPd
]))]
struct Dhcpv6IaPd {
    /// The identity association identifier.
    iaid: StringNumberU32,
    /// The renewal time in seconds.
    t1: StringNumberU32,
    /// The rebinding time in seconds.
    t2: StringNumberU32,
    /// IAPREFIX options (26); any shorter than their fixed part stay whole and raw in this
    /// scope's `options`.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    prefixes: Vec<Dhcpv6Prefix>,
    /// The first Status Code in this scope; extra Status Codes stay raw in this scope's
    /// `options`, and nothing moves up a scope.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    status: Option<Dhcpv6Status>,
    /// Other options in this scope in order, including extra Status Codes; nothing moves up to
    /// an enclosing scope.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    options: Vec<Dhcpv6Option>,
}

/// A `DHCPv6` IAPREFIX option (26) with its own status and options.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    dhcpv6_raw_events::Dhcpv6RawEventsDhcpv6RawEventsEdgesNodeIaPdPrefixes,
    network_session::NetworkSessionNetworkSessionRecordsOnDhcpv6RawEventIaPdPrefixes,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnDhcpv6RawEventIaPdPrefixes
]))]
struct Dhcpv6Prefix {
    /// The delegated `IPv6` prefix.
    prefix: String,
    /// The prefix length in bits.
    prefix_len: u8,
    /// The preferred lifetime in seconds.
    preferred_lifetime: StringNumberU32,
    /// The valid lifetime in seconds.
    valid_lifetime: StringNumberU32,
    /// The first Status Code in this scope; extra Status Codes stay raw in this scope's
    /// `options`, and nothing moves up a scope.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    status: Option<Dhcpv6Status>,
    /// Other options in this scope in order, including extra Status Codes; nothing moves up to
    /// an enclosing scope.
    #[cfg_attr(feature = "cluster", graphql_client_type(recursive_into = true))]
    options: Vec<Dhcpv6Option>,
}

/// A `DHCPv6` Status Code option (13).
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    dhcpv6_raw_events::Dhcpv6RawEventsDhcpv6RawEventsEdgesNodeIaNaAddressesStatus,
    dhcpv6_raw_events::Dhcpv6RawEventsDhcpv6RawEventsEdgesNodeIaNaStatus,
    dhcpv6_raw_events::Dhcpv6RawEventsDhcpv6RawEventsEdgesNodeIaPdPrefixesStatus,
    dhcpv6_raw_events::Dhcpv6RawEventsDhcpv6RawEventsEdgesNodeIaPdStatus,
    dhcpv6_raw_events::Dhcpv6RawEventsDhcpv6RawEventsEdgesNodeStatus,
    network_session::NetworkSessionNetworkSessionRecordsOnDhcpv6RawEventIaNaAddressesStatus,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnDhcpv6RawEventIaNaAddressesStatus,
    network_session::NetworkSessionNetworkSessionRecordsOnDhcpv6RawEventIaNaStatus,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnDhcpv6RawEventIaNaStatus,
    network_session::NetworkSessionNetworkSessionRecordsOnDhcpv6RawEventIaPdPrefixesStatus,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnDhcpv6RawEventIaPdPrefixesStatus,
    network_session::NetworkSessionNetworkSessionRecordsOnDhcpv6RawEventIaPdStatus,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnDhcpv6RawEventIaPdStatus,
    network_session::NetworkSessionNetworkSessionRecordsOnDhcpv6RawEventStatus,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnDhcpv6RawEventStatus
]))]
struct Dhcpv6Status {
    /// The status code.
    code: u16,
    /// The status message decoded as lossy UTF-8.
    message: String,
}

/// A `DHCPv6` option retained as carried.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    dhcpv6_raw_events::Dhcpv6RawEventsDhcpv6RawEventsEdgesNodeRelaysOptions,
    dhcpv6_raw_events::Dhcpv6RawEventsDhcpv6RawEventsEdgesNodeIaNaAddressesOptions,
    dhcpv6_raw_events::Dhcpv6RawEventsDhcpv6RawEventsEdgesNodeIaNaOptions,
    dhcpv6_raw_events::Dhcpv6RawEventsDhcpv6RawEventsEdgesNodeIaPdPrefixesOptions,
    dhcpv6_raw_events::Dhcpv6RawEventsDhcpv6RawEventsEdgesNodeIaPdOptions,
    dhcpv6_raw_events::Dhcpv6RawEventsDhcpv6RawEventsEdgesNodeOptions,
    network_session::NetworkSessionNetworkSessionRecordsOnDhcpv6RawEventRelaysOptions,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnDhcpv6RawEventRelaysOptions,
    network_session::NetworkSessionNetworkSessionRecordsOnDhcpv6RawEventIaNaAddressesOptions,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnDhcpv6RawEventIaNaAddressesOptions,
    network_session::NetworkSessionNetworkSessionRecordsOnDhcpv6RawEventIaNaOptions,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnDhcpv6RawEventIaNaOptions,
    network_session::NetworkSessionNetworkSessionRecordsOnDhcpv6RawEventIaPdPrefixesOptions,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnDhcpv6RawEventIaPdPrefixesOptions,
    network_session::NetworkSessionNetworkSessionRecordsOnDhcpv6RawEventIaPdOptions,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnDhcpv6RawEventIaPdOptions,
    network_session::NetworkSessionNetworkSessionRecordsOnDhcpv6RawEventOptions,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnDhcpv6RawEventOptions
]))]
struct Dhcpv6Option {
    /// The option code.
    code: u16,
    /// The raw option value.
    data: Vec<u8>,
}

/// An ARP frame.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    arp_raw_events::ArpRawEventsArpRawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionRecordsOnArpRawEvent,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnArpRawEvent
]))]
#[graphql(complex)]
struct ArpRawEvent {
    /// Storage-key timestamp used for ranges, cursors and merge ordering.
    time: DateTime,
    /// Frame receipt time supplied by the producer, unchanged on collision.
    start_time: DateTime,
    op: u16,
    sender_mac: String,
    sender_ip: String,
    target_mac: String,
    target_ip: String,
    eth_src_mac: Option<String>,
    eth_dst_mac: Option<String>,
    gratuitous: bool,
    /// Input Port
    ///
    /// The device name of the sensor's input port on which the traffic was
    /// captured. Empty when there is none, as for imported data.
    input_port: String,
    /// Channel VLAN
    ///
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `null` when it does not, or when there is no tag.
    channel_vlan: Option<u16>,
    /// VLAN
    ///
    /// The VLAN ID of the original network. `null` when untagged. It is never
    /// the channel tag, which is `channelVlan`.
    vlan: Option<u16>,
}

/// Represents an event extracted from the RADIUS protocol.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    radius_raw_events::RadiusRawEventsRadiusRawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionRecordsOnRadiusRawEvent,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnRadiusRawEvent
]))]
#[graphql(complex)]
struct RadiusRawEvent {
    /// Event Time
    ///
    /// The timestamp the sensor sent with this event. The event is stored under
    /// this time, and the `time` range of a query filter matches it. Sensors send
    /// the time they created the event, not the session start time, which is
    /// `startTime`. When a different event of the same kind from the same sensor
    /// already holds this time, the event is stored at the next free nanosecond.
    time: DateTime,
    /// Source IP Address
    orig_addr: String,
    /// Source Port Number
    orig_port: u16,
    /// Destination IP Address
    resp_addr: String,
    /// Destination Port Number
    resp_port: u16,
    /// Protocol Number
    ///
    /// TCP is 6, and UDP is 17.
    proto: u8,
    /// Start Time
    start_time: DateTime,
    /// Duration
    ///
    /// It is measured in nanoseconds.
    duration: StringNumberI64,
    /// Packets Sent by Source
    orig_pkts: StringNumberU64,
    /// Packets Received by Destination
    resp_pkts: StringNumberU64,
    /// Layer 2 Bytes Sent by Source
    orig_l2_bytes: StringNumberU64,
    /// Layer 2 Bytes Received by Destination
    resp_l2_bytes: StringNumberU64,
    /// Identifier
    id: u8,
    /// Code
    code: u8,
    /// Response Code
    resp_code: u8,
    /// Authenticator
    auth: String,
    /// Response Authenticator
    resp_auth: String,
    /// User Name
    user_name: Vec<u8>,
    /// User Password
    user_passwd: Vec<u8>,
    /// CHAP Password
    chap_passwd: Vec<u8>,
    /// NAS IP Address
    nas_ip: String,
    /// NAS Port
    nas_port: StringNumberU32,
    /// State
    state: Vec<u8>,
    /// NAS Identifier
    nas_id: Vec<u8>,
    /// NAS Port Type
    nas_port_type: StringNumberU32,
    /// Message
    message: String,
    /// Acct-Status-Type attribute (40).
    acct_status_type: StringNumberU32,
    /// Framed-IP-Address attribute (8).
    framed_ip: String,
    /// Calling-Station-Id attribute (31).
    calling_station_id: Vec<u8>,
    /// Called-Station-Id attribute (30).
    called_station_id: Vec<u8>,
    /// NAS-Port-Id attribute (87).
    nas_port_id: Vec<u8>,
    /// Acct-Session-Id attribute (44).
    acct_session_id: Vec<u8>,
    /// Acct-Session-Time attribute (46), or `null` when absent.
    acct_session_time: Option<StringNumberU32>,
    /// Acct-Terminate-Cause attribute (49), or `null` when absent.
    acct_terminate_cause: Option<StringNumberU32>,
    /// Framed-IPv6-Address attributes (168). Empty when absent.
    framed_ipv6_addrs: Vec<String>,
    /// Framed-IPv6-Prefix attributes (97), each as `address/length`. Empty when
    /// absent.
    framed_ipv6_prefixes: Vec<String>,
    /// Framed-Interface-Id attribute (96) as 16 lowercase hexadecimal digits, or
    /// `null` when absent.
    framed_interface_id: Option<String>,
    /// Input Port
    ///
    /// The device name of the sensor's input port on which the traffic was
    /// captured. Empty when there is none, as for imported data.
    input_port: String,
    /// Channel VLAN
    ///
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `null` when it does not, or when there is no tag.
    channel_vlan: Option<u16>,
    /// VLAN
    ///
    /// The VLAN ID of the original network. `null` when untagged. It is never
    /// the channel tag, which is `channelVlan`.
    vlan: Option<u16>,
}

/// Represents an event extracted from the ICMP protocol.
#[derive(SimpleObject, Debug)]
#[cfg_attr(feature = "cluster", derive(ConvertGraphQLEdgesNode))]
#[cfg_attr(feature = "cluster", graphql_client_type(names = [
    icmp_raw_events::IcmpRawEventsIcmpRawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionRecordsOnIcmpRawEvent,
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNodeOnIcmpRawEvent
]))]
#[graphql(complex)]
struct IcmpRawEvent {
    /// Event Time
    ///
    /// The timestamp the sensor sent with this event. The event is stored under
    /// this time, and the `time` range of a query filter matches it. Sensors send
    /// the time they created the event, not the session start time, which is
    /// `startTime`. When a different event of the same kind from the same sensor
    /// already holds this time, the event is stored at the next free nanosecond.
    time: DateTime,
    /// Source IP Address
    orig_addr: String,
    /// Destination IP Address
    resp_addr: String,
    /// Protocol Number
    proto: u8,
    /// Start Time
    start_time: DateTime,
    /// Duration
    ///
    /// It is measured in nanoseconds.
    duration: StringNumberI64,
    /// Packets Sent by Source
    orig_pkts: StringNumberU64,
    /// Packets Received by Destination
    resp_pkts: StringNumberU64,
    /// Layer 2 Bytes Sent by Source
    orig_l2_bytes: StringNumberU64,
    /// Layer 2 Bytes Received by Destination
    resp_l2_bytes: StringNumberU64,
    /// ICMP Type
    icmp_type: u8,
    /// ICMP Code
    icmp_code: u8,
    /// Identifier
    id: u16,
    /// Sequence Number
    seq_num: u16,
    /// Data Length
    data_len: u16,
    /// Payload
    payload: Vec<u8>,
    /// Input Port
    ///
    /// The device name of the sensor's input port on which the traffic was
    /// captured. Empty when there is none, as for imported data.
    input_port: String,
    /// Channel VLAN
    ///
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag. `null` when it does not, or when there is no tag.
    channel_vlan: Option<u16>,
    /// VLAN
    ///
    /// The VLAN ID of the original network. `null` when untagged. It is never
    /// the channel tag, which is `channelVlan`.
    vlan: Option<u16>,
}

#[allow(clippy::enum_variant_names)]
#[derive(Union)]
enum NetworkRawEvents {
    ConnRawEvent(ConnRawEvent),
    DnsRawEvent(DnsRawEvent),
    MalformedDnsRawEvent(MalformedDnsRawEvent),
    HttpRawEvent(HttpRawEvent),
    RdpRawEvent(RdpRawEvent),
    NtlmRawEvent(NtlmRawEvent),
    KerberosRawEvent(KerberosRawEvent),
    SshRawEvent(SshRawEvent),
    DceRpcRawEvent(DceRpcRawEvent),
    FtpRawEvent(FtpRawEvent),
    MqttRawEvent(MqttRawEvent),
    LdapRawEvent(LdapRawEvent),
    TlsRawEvent(TlsRawEvent),
    SmbRawEvent(SmbRawEvent),
    NfsRawEvent(NfsRawEvent),
    SmtpRawEvent(SmtpRawEvent),
    BootpRawEvent(BootpRawEvent),
    DhcpRawEvent(DhcpRawEvent),
    RadiusRawEvent(RadiusRawEvent),
    IcmpRawEvent(IcmpRawEvent),
    ArpRawEvent(ArpRawEvent),
    TcpSynRawEvent(TcpSynRawEvent),
    Dhcpv6RawEvent(Dhcpv6RawEvent),
    MdnsRawEvent(MdnsRawEvent),
    LlmnrRawEvent(LlmnrRawEvent),
    NbnsRawEvent(NbnsRawEvent),
    SsdpRawEvent(SsdpRawEvent),
    NdpRawEvent(NdpRawEvent),
}

/// Converts the events of any kind in a peer's answer, which every query has a
/// type of its own for.
#[cfg(feature = "cluster")]
macro_rules! impl_network_raw_events_from_peer {
    ($($node:ty),+ $(,)?) => {$(
        impl From<$node> for NetworkRawEvents {
            fn from(node: $node) -> Self {
                type Node = $node;
                match node {
                    Node::ConnRawEvent(event) => Self::ConnRawEvent(event.into()),
                    Node::DnsRawEvent(event) => Self::DnsRawEvent(event.into()),
                    Node::MalformedDnsRawEvent(event) => Self::MalformedDnsRawEvent(event.into()),
                    Node::HttpRawEvent(event) => Self::HttpRawEvent(event.into()),
                    Node::RdpRawEvent(event) => Self::RdpRawEvent(event.into()),
                    Node::NtlmRawEvent(event) => Self::NtlmRawEvent(event.into()),
                    Node::KerberosRawEvent(event) => Self::KerberosRawEvent(event.into()),
                    Node::SshRawEvent(event) => Self::SshRawEvent(event.into()),
                    Node::DceRpcRawEvent(event) => Self::DceRpcRawEvent(event.into()),
                    Node::FtpRawEvent(event) => Self::FtpRawEvent(event.into()),
                    Node::MqttRawEvent(event) => Self::MqttRawEvent(event.into()),
                    Node::LdapRawEvent(event) => Self::LdapRawEvent(event.into()),
                    Node::TlsRawEvent(event) => Self::TlsRawEvent(event.into()),
                    Node::SmbRawEvent(event) => Self::SmbRawEvent(event.into()),
                    Node::NfsRawEvent(event) => Self::NfsRawEvent(event.into()),
                    Node::SmtpRawEvent(event) => Self::SmtpRawEvent(event.into()),
                    Node::BootpRawEvent(event) => Self::BootpRawEvent(event.into()),
                    Node::DhcpRawEvent(event) => Self::DhcpRawEvent(event.into()),
                    Node::RadiusRawEvent(event) => Self::RadiusRawEvent(event.into()),
                    Node::IcmpRawEvent(event) => Self::IcmpRawEvent(event.into()),
                    Node::ArpRawEvent(event) => Self::ArpRawEvent(event.into()),
                    Node::TcpSynRawEvent(event) => Self::TcpSynRawEvent(event.into()),
                    Node::Dhcpv6RawEvent(event) => Self::Dhcpv6RawEvent(event.into()),
                    Node::MdnsRawEvent(event) => Self::MdnsRawEvent(event.into()),
                    Node::LlmnrRawEvent(event) => Self::LlmnrRawEvent(event.into()),
                    Node::NbnsRawEvent(event) => Self::NbnsRawEvent(event.into()),
                    Node::SsdpRawEvent(event) => Self::SsdpRawEvent(event.into()),
                    Node::NdpRawEvent(event) => Self::NdpRawEvent(event.into()),
                }
            }
        }
    )+};
}

#[cfg(feature = "cluster")]
impl_network_raw_events_from_peer!(
    network_raw_events::NetworkRawEventsNetworkRawEventsEdgesNode,
    network_session::NetworkSessionNetworkSessionRecords,
);

/// Implements `FromKeyValue` for a record that has the common session fields.
///
/// The fields after the record type are moved as they are, those after the first
/// `;` become string numbers, and those after the second `;` go through the
/// function given with `=>`.
macro_rules! from_key_value {
    (
        $to:ty, $from:ty, $( $plain_field:ident ),* ;
        $( $str_num_field:ident ),*
        $( ; $( $converted_field:ident => $convert:expr ),+ )?
    ) => {
        impl FromKeyValue<$from> for $to {
            fn from_key_value(key: &[u8], val: $from) -> Result<Self> {
                let time = get_time_from_key(key)?;
                Ok(Self {
                    time,
                    orig_addr: val.orig_addr.to_string(),
                    resp_addr: val.resp_addr.to_string(),
                    orig_port: val.orig_port,
                    resp_port: val.resp_port,
                    proto: val.proto,
                    start_time: DateTime::from_timestamp_nanos(val.start_time),
                    duration: val.duration.into(),
                    orig_pkts: val.orig_pkts.into(),
                    resp_pkts: val.resp_pkts.into(),
                    orig_l2_bytes: val.orig_l2_bytes.into(),
                    resp_l2_bytes: val.resp_l2_bytes.into(),
                    $(
                        $plain_field: val.$plain_field,
                    )*
                    $(
                        $str_num_field: {
                            val.$str_num_field.into()
                        },
                    )*
                    $( $(
                        $converted_field: $convert(val.$converted_field),
                    )+ )?
                    input_port: val.origin.input_port,
                    channel_vlan: val.origin.channel_vlan,
                    vlan: val.origin.vlan,
                })
            }
        }
    };
}

impl FromKeyValue<Http> for HttpRawEvent {
    fn from_key_value(key: &[u8], val: Http) -> Result<Self> {
        Ok(HttpRawEvent {
            time: get_time_from_key(key)?,
            orig_addr: val.orig_addr.to_string(),
            resp_addr: val.resp_addr.to_string(),
            orig_port: val.orig_port,
            resp_port: val.resp_port,
            proto: val.proto,
            start_time: DateTime::from_timestamp_nanos(val.start_time),
            duration: val.duration.into(),
            orig_pkts: val.orig_pkts.into(),
            resp_pkts: val.resp_pkts.into(),
            orig_l2_bytes: val.orig_l2_bytes.into(),
            resp_l2_bytes: val.resp_l2_bytes.into(),
            method: val.method,
            host: val.host,
            uri: val.uri,
            referer: val.referer,
            version: val.version,
            user_agent: val.user_agent,
            status_code: val.status_code,
            status_msg: val.status_msg,
            username: val.username,
            password: val.password,
            cookie: val.cookie,
            content_encoding: val.content_encoding,
            content_type: val.content_type,
            cache_control: val.cache_control,
            filenames: val.filenames.clone(),
            mime_types: val.mime_types.clone(),
            body: val.body.clone(),
            state: val.state,
            request_len: StringNumberUsize(val.request_len),
            response_len: StringNumberUsize(val.response_len),
            request_header_names: val.request_header_names,
            accept: val.accept,
            connection: val.connection,
            accept_encoding: val.accept_encoding,
            accept_language: val.accept_language,
            pragma: val.pragma,
            file_sha256: val.file_sha256,
            omitted_files: val.omitted_files.into(),
            input_port: val.origin.input_port,
            channel_vlan: val.origin.channel_vlan,
            vlan: val.origin.vlan,
        })
    }
}

impl FromKeyValue<MalformedDns> for MalformedDnsRawEvent {
    fn from_key_value(key: &[u8], val: MalformedDns) -> Result<Self> {
        Ok(MalformedDnsRawEvent {
            time: get_time_from_key(key)?,
            orig_addr: val.orig_addr.to_string(),
            resp_addr: val.resp_addr.to_string(),
            orig_port: val.orig_port,
            resp_port: val.resp_port,
            proto: val.proto,
            start_time: DateTime::from_timestamp_nanos(val.start_time),
            duration: val.duration.into(),
            orig_pkts: val.orig_pkts.into(),
            resp_pkts: val.resp_pkts.into(),
            orig_l2_bytes: val.orig_l2_bytes.into(),
            resp_l2_bytes: val.resp_l2_bytes.into(),
            trans_id: val.trans_id,
            flags: val.flags,
            question_count: val.question_count,
            answer_count: val.answer_count,
            authority_count: val.authority_count,
            additional_count: val.additional_count,
            query_count: val.query_count.into(),
            resp_count: val.resp_count.into(),
            query_bytes: val.query_bytes.into(),
            resp_bytes: val.resp_bytes.into(),
            query_body: val.query_body,
            resp_body: val.resp_body,
            input_port: val.origin.input_port,
            channel_vlan: val.origin.channel_vlan,
            vlan: val.origin.vlan,
        })
    }
}

impl FromKeyValue<Conn> for ConnRawEvent {
    fn from_key_value(key: &[u8], val: Conn) -> Result<Self> {
        Ok(ConnRawEvent {
            time: get_time_from_key(key)?,
            orig_addr: val.orig_addr.to_string(),
            resp_addr: val.resp_addr.to_string(),
            orig_port: val.orig_port,
            resp_port: val.resp_port,
            proto: val.proto,
            conn_state: val.conn_state,
            start_time: DateTime::from_timestamp_nanos(val.start_time),
            duration: val.duration.into(),
            service: val.service,
            orig_bytes: val.orig_bytes.into(),
            resp_bytes: val.resp_bytes.into(),
            orig_pkts: val.orig_pkts.into(),
            resp_pkts: val.resp_pkts.into(),
            orig_l2_bytes: val.orig_l2_bytes.into(),
            resp_l2_bytes: val.resp_l2_bytes.into(),
            continued: val.continued,
            orig_missed_bytes: val.orig_missed_bytes.into(),
            resp_missed_bytes: val.resp_missed_bytes.into(),
            input_port: val.origin.input_port,
            channel_vlan: val.origin.channel_vlan,
            vlan: val.origin.vlan,
        })
    }
}

impl FromKeyValue<Ftp> for FtpRawEvent {
    fn from_key_value(key: &[u8], val: Ftp) -> Result<Self> {
        Ok(FtpRawEvent {
            time: get_time_from_key(key)?,
            orig_addr: val.orig_addr.to_string(),
            resp_addr: val.resp_addr.to_string(),
            orig_port: val.orig_port,
            resp_port: val.resp_port,
            proto: val.proto,
            start_time: DateTime::from_timestamp_nanos(val.start_time),
            duration: val.duration.into(),
            orig_pkts: val.orig_pkts.into(),
            resp_pkts: val.resp_pkts.into(),
            orig_l2_bytes: val.orig_l2_bytes.into(),
            resp_l2_bytes: val.resp_l2_bytes.into(),
            user: val.user,
            password: val.password,
            commands: val
                .commands
                .into_iter()
                .map(|cmd| FtpCommandRawEvent {
                    command: cmd.command,
                    reply_code: cmd.reply_code,
                    reply_msg: cmd.reply_msg,
                    data_passive: cmd.data_passive,
                    data_orig_addr: cmd.data_orig_addr.to_string(),
                    data_resp_addr: cmd.data_resp_addr.to_string(),
                    data_resp_port: cmd.data_resp_port,
                    file: cmd.file,
                    file_size: cmd.file_size.into(),
                    file_id: cmd.file_id,
                    time: DateTime::from_timestamp_nanos(cmd.time),
                    file_sha256: cmd.file_sha256,
                    user: cmd.user,
                })
                .collect(),
            logins: val
                .logins
                .into_iter()
                .map(|login| FtpLogin {
                    time: DateTime::from_timestamp_nanos(login.time),
                    user: login.user,
                    reply_code: login.reply_code,
                })
                .collect(),
            omitted_logins: val.omitted_logins.into(),
            part: val.part.into(),
            input_port: val.origin.input_port,
            channel_vlan: val.origin.channel_vlan,
            vlan: val.origin.vlan,
        })
    }
}

impl FromKeyValue<Bootp> for BootpRawEvent {
    fn from_key_value(key: &[u8], val: Bootp) -> Result<Self> {
        Ok(BootpRawEvent {
            time: get_time_from_key(key)?,
            orig_addr: val.orig_addr.to_string(),
            orig_port: val.orig_port,
            resp_addr: val.resp_addr.to_string(),
            resp_port: val.resp_port,
            proto: val.proto,
            start_time: DateTime::from_timestamp_nanos(val.start_time),
            duration: val.duration.into(),
            orig_pkts: val.orig_pkts.into(),
            resp_pkts: val.resp_pkts.into(),
            orig_l2_bytes: val.orig_l2_bytes.into(),
            resp_l2_bytes: val.resp_l2_bytes.into(),
            op: val.op,
            htype: val.htype,
            hops: val.hops,
            xid: val.xid.into(),
            ciaddr: val.ciaddr.to_string(),
            yiaddr: val.yiaddr.to_string(),
            siaddr: val.siaddr.to_string(),
            giaddr: val.giaddr.to_string(),
            chaddr: val.chaddr.clone(),
            sname: val.sname.clone(),
            file: val.file.clone(),
            input_port: val.origin.input_port,
            channel_vlan: val.origin.channel_vlan,
            vlan: val.origin.vlan,
        })
    }
}

impl FromKeyValue<Dhcp> for DhcpRawEvent {
    fn from_key_value(key: &[u8], val: Dhcp) -> Result<Self> {
        Ok(DhcpRawEvent {
            time: get_time_from_key(key)?,
            orig_addr: val.orig_addr.to_string(),
            orig_port: val.orig_port,
            resp_addr: val.resp_addr.to_string(),
            resp_port: val.resp_port,
            proto: val.proto,
            start_time: DateTime::from_timestamp_nanos(val.start_time),
            duration: val.duration.into(),
            orig_pkts: val.orig_pkts.into(),
            resp_pkts: val.resp_pkts.into(),
            orig_l2_bytes: val.orig_l2_bytes.into(),
            resp_l2_bytes: val.resp_l2_bytes.into(),
            msg_type: val.msg_type,
            ciaddr: val.ciaddr.to_string(),
            yiaddr: val.yiaddr.to_string(),
            siaddr: val.siaddr.to_string(),
            giaddr: val.giaddr.to_string(),
            subnet_mask: val.subnet_mask.to_string(),
            router: val.router.iter().map(ToString::to_string).collect(),
            domain_name_server: val
                .domain_name_server
                .iter()
                .map(ToString::to_string)
                .collect(),
            req_ip_addr: val.req_ip_addr.to_string(),
            lease_time: StringNumberU32(val.lease_time),
            server_id: val.server_id.to_string(),
            param_req_list: val.param_req_list.clone(),
            message: val.message.clone(),
            renewal_time: StringNumberU32(val.renewal_time),
            rebinding_time: StringNumberU32(val.rebinding_time),
            class_id: val.class_id.clone(),
            client_id_type: val.client_id_type,
            client_id: val.client_id.clone(),
            options: val
                .options
                .into_iter()
                .map(|(code, value)| DhcpOptionRawEvent { code, value })
                .collect(),
            xid: StringNumberU32(val.xid),
            chaddr: val.chaddr,
            src_mac: val.src_mac.map(|mac| mac.to_vec()),
            op: val.op,
            htype: val.htype,
            hops: val.hops,
            flags: val.flags,
            sname: val.sname,
            file: val.file,
            ip_ttl: val.ip_ttl,
            option_codes: val.option_codes,
            max_msg_size: val.max_msg_size,
            input_port: val.origin.input_port,
            channel_vlan: val.origin.channel_vlan,
            vlan: val.origin.vlan,
        })
    }
}

/// Converts times in nanoseconds since the Unix epoch.
fn to_date_times(times: Vec<i64>) -> Vec<DateTime> {
    times
        .into_iter()
        .map(DateTime::from_timestamp_nanos)
        .collect()
}

/// Formats 16 bytes in their order as 32 lowercase hexadecimal digits.
fn format_bytes(bytes: [u8; 16]) -> String {
    to_hex(&bytes)
}

/// Formats each `IPv6` prefix as `address/length`.
#[must_use]
pub(super) fn format_ipv6_prefixes(prefixes: &[(Ipv6Addr, u8)]) -> Vec<String> {
    prefixes
        .iter()
        .map(|(prefix, length)| format!("{prefix}/{length}"))
        .collect()
}

/// Formats a MAC address as lowercase colon-separated hexadecimal.
#[must_use]
pub(super) fn format_mac(mac: [u8; 6]) -> String {
    let [first, second, third, fourth, fifth, sixth] = mac;
    format!("{first:02x}:{second:02x}:{third:02x}:{fourth:02x}:{fifth:02x}:{sixth:02x}")
}

impl FromKeyValue<TcpSyn> for TcpSynRawEvent {
    fn from_key_value(key: &[u8], val: TcpSyn) -> Result<Self> {
        Ok(Self {
            time: get_time_from_key(key)?,
            orig_addr: val.orig_addr.to_string(),
            orig_port: val.orig_port,
            resp_addr: val.resp_addr.to_string(),
            resp_port: val.resp_port,
            start_time: DateTime::from_timestamp_nanos(val.start_time),
            eth_src_mac: val.eth_src_mac.map(format_mac),
            eth_dst_mac: val.eth_dst_mac.map(format_mac),
            ip_ttl: val.ip_ttl,
            df: val.df,
            tcp_flags: val.tcp_flags,
            window: val.window,
            window_scale: val.window_scale,
            mss: val.mss,
            options: val.options,
            input_port: val.origin.input_port,
            channel_vlan: val.origin.channel_vlan,
            vlan: val.origin.vlan,
        })
    }
}

impl FromKeyValue<Dhcpv6> for Dhcpv6RawEvent {
    fn from_key_value(key: &[u8], val: Dhcpv6) -> Result<Self> {
        Ok(Self {
            time: get_time_from_key(key)?,
            orig_addr: val.orig_addr.to_string(),
            orig_port: val.orig_port,
            resp_addr: val.resp_addr.to_string(),
            resp_port: val.resp_port,
            start_time: DateTime::from_timestamp_nanos(val.start_time),
            eth_src_mac: val.eth_src_mac.map(format_mac),
            relays: val.relays.into_iter().map(Into::into).collect(),
            msg_type: val.msg_type,
            transaction_id: val.transaction_id.into(),
            client_duid: val.client_duid,
            server_duid: val.server_duid,
            ia_na: val.ia_na.into_iter().map(Into::into).collect(),
            ia_pd: val.ia_pd.into_iter().map(Into::into).collect(),
            status: val.status.map(Into::into),
            options: val.options.into_iter().map(Into::into).collect(),
            input_port: val.origin.input_port,
            channel_vlan: val.origin.channel_vlan,
            vlan: val.origin.vlan,
        })
    }
}

impl From<giganto_client::ingest::network::Dhcpv6Relay> for Dhcpv6Relay {
    fn from(val: giganto_client::ingest::network::Dhcpv6Relay) -> Self {
        Self {
            msg_type: val.msg_type,
            hop_count: val.hop_count,
            link_addr: val.link_addr.to_string(),
            peer_addr: val.peer_addr.to_string(),
            options: val.options.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<giganto_client::ingest::network::Dhcpv6Ia> for Dhcpv6Ia {
    fn from(val: giganto_client::ingest::network::Dhcpv6Ia) -> Self {
        Self {
            iaid: val.iaid.into(),
            t1: val.t1.into(),
            t2: val.t2.into(),
            addresses: val.addresses.into_iter().map(Into::into).collect(),
            status: val.status.map(Into::into),
            options: val.options.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<giganto_client::ingest::network::Dhcpv6Address> for Dhcpv6Address {
    fn from(val: giganto_client::ingest::network::Dhcpv6Address) -> Self {
        Self {
            addr: val.addr.to_string(),
            preferred_lifetime: val.preferred_lifetime.into(),
            valid_lifetime: val.valid_lifetime.into(),
            status: val.status.map(Into::into),
            options: val.options.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<giganto_client::ingest::network::Dhcpv6IaPd> for Dhcpv6IaPd {
    fn from(val: giganto_client::ingest::network::Dhcpv6IaPd) -> Self {
        Self {
            iaid: val.iaid.into(),
            t1: val.t1.into(),
            t2: val.t2.into(),
            prefixes: val.prefixes.into_iter().map(Into::into).collect(),
            status: val.status.map(Into::into),
            options: val.options.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<giganto_client::ingest::network::Dhcpv6Prefix> for Dhcpv6Prefix {
    fn from(val: giganto_client::ingest::network::Dhcpv6Prefix) -> Self {
        Self {
            prefix: val.prefix.to_string(),
            prefix_len: val.prefix_len,
            preferred_lifetime: val.preferred_lifetime.into(),
            valid_lifetime: val.valid_lifetime.into(),
            status: val.status.map(Into::into),
            options: val.options.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<giganto_client::ingest::network::Dhcpv6Status> for Dhcpv6Status {
    fn from(val: giganto_client::ingest::network::Dhcpv6Status) -> Self {
        Self {
            code: val.code,
            message: val.message,
        }
    }
}

impl From<giganto_client::ingest::network::Dhcpv6Option> for Dhcpv6Option {
    fn from(val: giganto_client::ingest::network::Dhcpv6Option) -> Self {
        Self {
            code: val.code,
            data: val.data,
        }
    }
}

impl FromKeyValue<Arp> for ArpRawEvent {
    fn from_key_value(key: &[u8], val: Arp) -> Result<Self> {
        Ok(Self {
            time: get_time_from_key(key)?,
            start_time: DateTime::from_timestamp_nanos(val.start_time),
            op: val.op,
            sender_mac: format_mac(val.sender_mac),
            sender_ip: val.sender_ip.to_string(),
            target_mac: format_mac(val.target_mac),
            target_ip: val.target_ip.to_string(),
            eth_src_mac: val.eth_src_mac.map(format_mac),
            eth_dst_mac: val.eth_dst_mac.map(format_mac),
            gratuitous: val.gratuitous,
            input_port: val.origin.input_port,
            channel_vlan: val.origin.channel_vlan,
            vlan: val.origin.vlan,
        })
    }
}

impl FromKeyValue<Radius> for RadiusRawEvent {
    fn from_key_value(key: &[u8], val: Radius) -> Result<Self> {
        Ok(RadiusRawEvent {
            time: get_time_from_key(key)?,
            orig_addr: val.orig_addr.to_string(),
            orig_port: val.orig_port,
            resp_addr: val.resp_addr.to_string(),
            resp_port: val.resp_port,
            proto: val.proto,
            start_time: DateTime::from_timestamp_nanos(val.start_time),
            duration: val.duration.into(),
            orig_pkts: val.orig_pkts.into(),
            resp_pkts: val.resp_pkts.into(),
            orig_l2_bytes: val.orig_l2_bytes.into(),
            resp_l2_bytes: val.resp_l2_bytes.into(),
            id: val.id,
            code: val.code,
            resp_code: val.resp_code,
            auth: val.auth.clone(),
            resp_auth: val.resp_auth.clone(),
            user_name: val.user_name.clone(),
            user_passwd: val.user_passwd.clone(),
            chap_passwd: val.chap_passwd.clone(),
            nas_ip: val.nas_ip.to_string(),
            nas_port: StringNumberU32(val.nas_port),
            state: val.state.clone(),
            nas_id: val.nas_id.clone(),
            nas_port_type: StringNumberU32(val.nas_port_type),
            message: val.message.clone(),
            acct_status_type: val.acct_status_type.into(),
            framed_ip: val.framed_ip.to_string(),
            calling_station_id: val.calling_station_id,
            called_station_id: val.called_station_id,
            nas_port_id: val.nas_port_id,
            acct_session_id: val.acct_session_id,
            acct_session_time: val.acct_session_time.map(Into::into),
            acct_terminate_cause: val.acct_terminate_cause.map(Into::into),
            framed_ipv6_addrs: val
                .framed_ipv6_addrs
                .iter()
                .map(ToString::to_string)
                .collect(),
            framed_ipv6_prefixes: format_ipv6_prefixes(&val.framed_ipv6_prefixes),
            framed_interface_id: val.framed_interface_id.map(|id| to_hex(&id)),
            input_port: val.origin.input_port,
            channel_vlan: val.origin.channel_vlan,
            vlan: val.origin.vlan,
        })
    }
}

impl FromKeyValue<Icmp> for IcmpRawEvent {
    fn from_key_value(key: &[u8], val: Icmp) -> Result<Self> {
        Ok(IcmpRawEvent {
            time: get_time_from_key(key)?,
            orig_addr: val.orig_addr.to_string(),
            resp_addr: val.resp_addr.to_string(),
            proto: val.proto,
            start_time: DateTime::from_timestamp_nanos(val.start_time),
            duration: val.duration.into(),
            orig_pkts: val.orig_pkts.into(),
            resp_pkts: val.resp_pkts.into(),
            orig_l2_bytes: val.orig_l2_bytes.into(),
            resp_l2_bytes: val.resp_l2_bytes.into(),
            icmp_type: val.icmp_type,
            icmp_code: val.icmp_code,
            id: val.id,
            seq_num: val.seq_num,
            data_len: val.data_len,
            payload: val.payload,
            input_port: val.origin.input_port,
            channel_vlan: val.origin.channel_vlan,
            vlan: val.origin.vlan,
        })
    }
}

from_key_value!(RdpRawEvent, Rdp, cookie;);

impl FromKeyValue<Dns> for DnsRawEvent {
    fn from_key_value(key: &[u8], val: Dns) -> Result<Self> {
        Ok(Self {
            time: get_time_from_key(key)?,
            orig_addr: val.orig_addr.to_string(),
            resp_addr: val.resp_addr.to_string(),
            orig_port: val.orig_port,
            resp_port: val.resp_port,
            proto: val.proto,
            start_time: DateTime::from_timestamp_nanos(val.start_time),
            duration: val.duration.into(),
            orig_pkts: val.orig_pkts.into(),
            resp_pkts: val.resp_pkts.into(),
            orig_l2_bytes: val.orig_l2_bytes.into(),
            resp_l2_bytes: val.resp_l2_bytes.into(),
            query: val.query,
            trans_id: val.trans_id,
            rtt: val.rtt.into(),
            qclass: val.qclass,
            qtype: val.qtype,
            rcode: val.rcode,
            aa_flag: val.aa_flag,
            tc_flag: val.tc_flag,
            rd_flag: val.rd_flag,
            ra_flag: val.ra_flag,
            ad_flag: val.ad_flag,
            cd_flag: val.cd_flag,
            answers: val.answers.into_iter().map(Into::into).collect(),
            authorities: val.authorities.into_iter().map(Into::into).collect(),
            additionals: val.additionals.into_iter().map(Into::into).collect(),
            edns: val.edns.map(Into::into),
            input_port: val.origin.input_port,
            channel_vlan: val.origin.channel_vlan,
            vlan: val.origin.vlan,
        })
    }
}

from_key_value!(
    SmtpRawEvent,
    Smtp,
    mailfrom,
    date,
    from,
    to,
    subject,
    agent,
    state,
    message_sha256;
);

from_key_value!(
    NtlmRawEvent,
    Ntlm,
    username,
    hostname,
    domainname,
    success,
    protocol;
);

from_key_value!(
    KerberosRawEvent,
    Kerberos,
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
    ticket_etype;
    client_time,
    server_time,
    error_code
);

from_key_value!(
    SshRawEvent,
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
    server_shka;
);

impl FromKeyValue<DceRpc> for DceRpcRawEvent {
    fn from_key_value(key: &[u8], val: DceRpc) -> Result<Self> {
        let time = get_time_from_key(key)?;
        Ok(Self {
            time,
            orig_addr: val.orig_addr.to_string(),
            resp_addr: val.resp_addr.to_string(),
            orig_port: val.orig_port,
            resp_port: val.resp_port,
            proto: val.proto,
            start_time: DateTime::from_timestamp_nanos(val.start_time),
            duration: val.duration.into(),
            orig_pkts: val.orig_pkts.into(),
            resp_pkts: val.resp_pkts.into(),
            orig_l2_bytes: val.orig_l2_bytes.into(),
            resp_l2_bytes: val.resp_l2_bytes.into(),
            context: val
                .context
                .into_iter()
                .map(|c| DceRpcContextRawEvent {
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
                .collect(),
            request: val.request,
            omitted_contexts: val.omitted_contexts.into(),
            omitted_requests: val.omitted_requests.into(),
            pipe: val.pipe,
            session_id: val.session_id.into(),
            fid: format_bytes(val.fid),
            server_guid: format_bytes(val.server_guid),
            input_port: val.origin.input_port,
            channel_vlan: val.origin.channel_vlan,
            vlan: val.origin.vlan,
        })
    }
}

from_key_value!(
    MqttRawEvent,
    Mqtt,
    protocol,
    version,
    client_id,
    connack_reason,
    subscribe,
    suback_reason;
    omitted_subscriptions
);

from_key_value!(
    LdapRawEvent,
    Ldap,
    version,
    opcode,
    result,
    diagnostic_message,
    object,
    argument;
    omitted_operations,
    message_id;
    times => to_date_times
);

from_key_value!(
    TlsRawEvent,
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
    subject_alt_name,
    issuer_country,
    issuer_org_name,
    issuer_org_unit_name,
    issuer_common_name,
    last_alert,
    ja4;
    validity_not_before,
    validity_not_after
);

from_key_value!(
    SmbRawEvent,
    Smb,
    command,
    path,
    service,
    file_name,
    resource_type,
    dialect,
    user,
    domain,
    new_file_name,
    deleted,
    encrypted,
    continued,
    rename_replaces;
    min_write_offset,
    set_file_size,
    create_options,
    file_attributes,
    server_flags,
    file_size,
    create_time,
    access_time,
    write_time,
    change_time,
    status,
    session_id,
    tree_id,
    desired_access,
    create_disposition,
    create_action,
    read_bytes,
    write_bytes,
    previous_session_id;
    fid => format_bytes,
    server_guid => format_bytes
);

from_key_value!(NfsRawEvent, Nfs, read_files, write_files; part);

async fn handle_paged_conn_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, ConnRawEvent, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let store = db.conn_store()?;

    handle_paged_network_events(store, filter, after, before, first, last, scan_limit).await
}

async fn handle_paged_dns_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, DnsRawEvent, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let store = db.dns_store()?;

    handle_paged_network_events(store, filter, after, before, first, last, scan_limit).await
}

async fn handle_paged_malformed_dns_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, MalformedDnsRawEvent, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let store = db.malformed_dns_store()?;

    handle_paged_network_events(store, filter, after, before, first, last, scan_limit).await
}

async fn handle_paged_http_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, HttpRawEvent, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let store = db.http_store()?;

    handle_paged_network_events(store, filter, after, before, first, last, scan_limit).await
}

async fn handle_paged_rdp_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, RdpRawEvent, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let store = db.rdp_store()?;

    handle_paged_network_events(store, filter, after, before, first, last, scan_limit).await
}

async fn handle_paged_smtp_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, SmtpRawEvent, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let store = db.smtp_store()?;

    handle_paged_network_events(store, filter, after, before, first, last, scan_limit).await
}

async fn handle_paged_ntlm_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, NtlmRawEvent, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let store = db.ntlm_store()?;

    handle_paged_network_events(store, filter, after, before, first, last, scan_limit).await
}

async fn handle_paged_kerberos_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, KerberosRawEvent, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let store = db.kerberos_store()?;

    handle_paged_network_events(store, filter, after, before, first, last, scan_limit).await
}

async fn handle_paged_ssh_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, SshRawEvent, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let store = db.ssh_store()?;

    handle_paged_network_events(store, filter, after, before, first, last, scan_limit).await
}

async fn handle_paged_dce_rpc_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, DceRpcRawEvent, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let store = db.dce_rpc_store()?;

    handle_paged_network_events(store, filter, after, before, first, last, scan_limit).await
}
async fn handle_paged_ftp_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, FtpRawEvent, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let store = db.ftp_store()?;

    handle_paged_network_events(store, filter, after, before, first, last, scan_limit).await
}

async fn handle_paged_mqtt_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>, // TODO: fix this
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, MqttRawEvent, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let store = db.mqtt_store()?;

    handle_paged_network_events(store, filter, after, before, first, last, scan_limit).await
}

async fn handle_paged_ldap_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>, // TODO: fix this
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, LdapRawEvent, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let store = db.ldap_store()?;

    handle_paged_network_events(store, filter, after, before, first, last, scan_limit).await
}

async fn handle_paged_tls_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, TlsRawEvent, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let store = db.tls_store()?;
    handle_paged_network_events(store, filter, after, before, first, last, scan_limit).await
}

async fn handle_paged_smb_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, SmbRawEvent, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let store = db.smb_store()?;

    handle_paged_network_events(store, filter, after, before, first, last, scan_limit).await
}

async fn handle_paged_nfs_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, NfsRawEvent, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let store = db.nfs_store()?;

    handle_paged_network_events(store, filter, after, before, first, last, scan_limit).await
}

async fn handle_paged_bootp_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, BootpRawEvent, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let store = db.bootp_store()?;

    handle_paged_network_events(store, filter, after, before, first, last, scan_limit).await
}

async fn handle_paged_dhcp_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, DhcpRawEvent, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let store = db.dhcp_store()?;

    handle_paged_network_events(store, filter, after, before, first, last, scan_limit).await
}

async fn handle_paged_arp_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, ArpRawEvent, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let store = db.arp_store()?;

    handle_paged_network_events(store, filter, after, before, first, last, scan_limit).await
}
async fn handle_paged_tcp_syn_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, TcpSynRawEvent, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let store = db.tcp_syn_store()?;

    handle_paged_network_events(store, filter, after, before, first, last, scan_limit).await
}
/// Returns LLMNR messages matching the filter.
async fn handle_paged_llmnr_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, LlmnrRawEvent, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let store = db.llmnr_store()?;

    handle_paged_network_events(store, filter, after, before, first, last, scan_limit).await
}
/// Returns mDNS messages matching the filter.
async fn handle_paged_mdns_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, MdnsRawEvent, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let store = db.mdns_store()?;

    handle_paged_network_events(store, filter, after, before, first, last, scan_limit).await
}
/// Returns NBNS messages matching the filter.
async fn handle_paged_nbns_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, NbnsRawEvent, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let store = db.nbns_store()?;

    handle_paged_network_events(store, filter, after, before, first, last, scan_limit).await
}
/// Returns SSDP messages matching the filter.
async fn handle_paged_ssdp_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, SsdpRawEvent, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let store = db.ssdp_store()?;

    handle_paged_network_events(store, filter, after, before, first, last, scan_limit).await
}
/// Returns `IPv6` neighbor discovery packets matching the filter.
async fn handle_paged_ndp_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, NdpRawEvent, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let store = db.ndp_store()?;

    handle_paged_network_events(store, filter, after, before, first, last, scan_limit).await
}
async fn handle_paged_dhcpv6_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, Dhcpv6RawEvent, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let store = db.dhcpv6_store()?;

    handle_paged_network_events(store, filter, after, before, first, last, scan_limit).await
}

async fn handle_paged_radius_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, RadiusRawEvent, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let store = db.radius_store()?;

    handle_paged_network_events(store, filter, after, before, first, last, scan_limit).await
}

async fn handle_paged_icmp_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, IcmpRawEvent, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let store = db.icmp_store()?;

    handle_paged_network_events(store, filter, after, before, first, last, scan_limit).await
}

// Discriminants are part of opaque union cursors; append new kinds rather than
// renumbering them. A storage key alone cannot distinguish a SYN from its flow.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, IntoPrimitive, TryFromPrimitive)]
#[repr(u8)]
enum NetworkEventKind {
    Conn = 0,
    Dns = 1,
    MalformedDns = 2,
    Http = 3,
    Rdp = 4,
    Ntlm = 5,
    Kerberos = 6,
    Ssh = 7,
    DceRpc = 8,
    Ftp = 9,
    Mqtt = 10,
    Ldap = 11,
    Tls = 12,
    Smb = 13,
    Nfs = 14,
    Smtp = 15,
    Bootp = 16,
    Dhcp = 17,
    Arp = 18,
    TcpSyn = 19,
    Dhcpv6 = 20,
    Radius = 21,
    Icmp = 22,
    Mdns = 23,
    Llmnr = 24,
    Nbns = 25,
    Ssdp = 26,
    Ndp = 27,
}

fn network_cursor(key: &[u8], kind: NetworkEventKind) -> String {
    format!("{}:{}", base64_engine.encode(key), u8::from(kind))
}

fn get_network_iter<'db, T>(
    store: &RawEventStore<'db, T>,
    filter: &'db NetworkFilter,
    after: Option<&str>,
    before: Option<&str>,
    first: Option<usize>,
    last: Option<usize>,
    kind: NetworkEventKind,
) -> Result<(Peekable<FilteredIter<'db, T>>, usize)>
where
    T: DeserializeOwned + EventFilter + 'db,
{
    let (iter, size) = get_network_filtered_iter(store, filter, after, before, first, last, kind)?;
    Ok((iter.peekable(), size))
}

/// Returns the records of one kind that follow a cursor of the merged query,
/// and the page size.
fn get_network_filtered_iter<'db, T>(
    store: &RawEventStore<'db, T>,
    filter: &'db NetworkFilter,
    after: Option<&str>,
    before: Option<&str>,
    first: Option<usize>,
    last: Option<usize>,
    kind: NetworkEventKind,
) -> Result<(FilteredIter<'db, T>, usize)>
where
    T: DeserializeOwned + EventFilter + 'db,
{
    let reverse = before.is_some() || last.is_some();
    let (key_cursor, cursor_kind) = match after.or(before) {
        Some(cursor) => match cursor.rsplit_once(':') {
            Some((key, kind)) => (
                Some(key),
                Some(NetworkEventKind::try_from(kind.parse::<u8>()?)?),
            ),
            // Accept the storage-key cursors returned before kinds were tagged.
            None => (Some(cursor), None),
        },
        None => (None, None),
    };
    let include_cursor = cursor_kind.is_some_and(|cursor_kind| {
        if reverse {
            kind < cursor_kind
        } else {
            kind > cursor_kind
        }
    });
    let (iter, _, size) = get_filtered_iter(
        store,
        filter,
        after.and(key_cursor),
        before.and(key_cursor),
        first,
        last,
        include_cursor,
    )?;
    Ok((iter, size))
}

#[allow(clippy::too_many_lines)]
async fn handle_network_raw_events(
    ctx: &Context<'_>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, NetworkRawEvents, ScanFields>> {
    let db = ctx.data::<Database>()?;
    let scan_limit = scan_limit.map(parse_scan_limit).transpose()?;
    query(
        after,
        before,
        first,
        last,
        |after, before, first, last| async move {
            if let Some(scan_limit) = scan_limit {
                let sources = NetworkScanSources {
                    filter: &filter,
                    after: after.as_deref(),
                    before: before.as_deref(),
                    first,
                    last,
                };
                return sources.connection(db, scan_limit);
            }

            let (conn_iter, size) = get_network_iter(
                &db.conn_store()?,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                NetworkEventKind::Conn,
            )?;

            let (dns_iter, _) = get_network_iter(
                &db.dns_store()?,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                NetworkEventKind::Dns,
            )?;

            let (malformed_dns_iter, _) = get_network_iter(
                &db.malformed_dns_store()?,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                NetworkEventKind::MalformedDns,
            )?;

            let (http_iter, _) = get_network_iter(
                &db.http_store()?,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                NetworkEventKind::Http,
            )?;

            let (rdp_iter, _) = get_network_iter(
                &db.rdp_store()?,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                NetworkEventKind::Rdp,
            )?;

            let (ntlm_iter, _) = get_network_iter(
                &db.ntlm_store()?,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                NetworkEventKind::Ntlm,
            )?;

            let (kerberos_iter, _) = get_network_iter(
                &db.kerberos_store()?,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                NetworkEventKind::Kerberos,
            )?;

            let (ssh_iter, _) = get_network_iter(
                &db.ssh_store()?,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                NetworkEventKind::Ssh,
            )?;

            let (dce_rpc_iter, _) = get_network_iter(
                &db.dce_rpc_store()?,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                NetworkEventKind::DceRpc,
            )?;

            let (ftp_iter, _) = get_network_iter(
                &db.ftp_store()?,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                NetworkEventKind::Ftp,
            )?;

            let (mqtt_iter, _) = get_network_iter(
                &db.mqtt_store()?,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                NetworkEventKind::Mqtt,
            )?;

            let (ldap_iter, _) = get_network_iter(
                &db.ldap_store()?,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                NetworkEventKind::Ldap,
            )?;

            let (tls_iter, _) = get_network_iter(
                &db.tls_store()?,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                NetworkEventKind::Tls,
            )?;

            let (smb_iter, _) = get_network_iter(
                &db.smb_store()?,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                NetworkEventKind::Smb,
            )?;

            let (nfs_iter, _) = get_network_iter(
                &db.nfs_store()?,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                NetworkEventKind::Nfs,
            )?;

            let (smtp_iter, _) = get_network_iter(
                &db.smtp_store()?,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                NetworkEventKind::Smtp,
            )?;

            let (bootp_iter, _) = get_network_iter(
                &db.bootp_store()?,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                NetworkEventKind::Bootp,
            )?;

            let (dhcp_iter, _) = get_network_iter(
                &db.dhcp_store()?,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                NetworkEventKind::Dhcp,
            )?;

            let (arp_iter, _) = get_network_iter(
                &db.arp_store()?,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                NetworkEventKind::Arp,
            )?;
            let (tcp_syn_iter, _) = get_network_iter(
                &db.tcp_syn_store()?,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                NetworkEventKind::TcpSyn,
            )?;
            let (llmnr_iter, _) = get_network_iter(
                &db.llmnr_store()?,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                NetworkEventKind::Llmnr,
            )?;
            let (mdns_iter, _) = get_network_iter(
                &db.mdns_store()?,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                NetworkEventKind::Mdns,
            )?;
            let (nbns_iter, _) = get_network_iter(
                &db.nbns_store()?,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                NetworkEventKind::Nbns,
            )?;
            let (ssdp_iter, _) = get_network_iter(
                &db.ssdp_store()?,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                NetworkEventKind::Ssdp,
            )?;
            let (ndp_iter, _) = get_network_iter(
                &db.ndp_store()?,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                NetworkEventKind::Ndp,
            )?;
            let (dhcpv6_iter, _) = get_network_iter(
                &db.dhcpv6_store()?,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                NetworkEventKind::Dhcpv6,
            )?;

            let (radius_iter, _) = get_network_iter(
                &db.radius_store()?,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                NetworkEventKind::Radius,
            )?;

            let (icmp_iter, _) = get_network_iter(
                &db.icmp_store()?,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                NetworkEventKind::Icmp,
            )?;

            let mut is_forward: bool = true;
            if before.is_some() || last.is_some() {
                is_forward = false;
            }

            network_connection(
                conn_iter,
                dns_iter,
                malformed_dns_iter,
                http_iter,
                rdp_iter,
                ntlm_iter,
                kerberos_iter,
                ssh_iter,
                dce_rpc_iter,
                ftp_iter,
                mqtt_iter,
                ldap_iter,
                tls_iter,
                smb_iter,
                nfs_iter,
                smtp_iter,
                bootp_iter,
                dhcp_iter,
                arp_iter,
                tcp_syn_iter,
                llmnr_iter,
                mdns_iter,
                nbns_iter,
                ssdp_iter,
                ndp_iter,
                dhcpv6_iter,
                radius_iter,
                icmp_iter,
                size,
                is_forward,
            )
            .map(without_scan_limit)
        },
    )
    .await
}

// The arguments of a resolver are those of its GraphQL query.
#[allow(clippy::too_many_arguments)]
#[Object(guard = "CommunityIdSeeds")]
impl NetworkQuery {
    async fn conn_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, ConnRawEvent, ScanFields>> {
        let handler = handle_paged_conn_raw_events;

        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            ConnRawEvents,
            conn_raw_events::Variables,
            conn_raw_events::ResponseData,
            conn_raw_events,
            with_scan_limit(scan_limit)
        )
    }

    async fn dns_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, DnsRawEvent, ScanFields>> {
        let handler = handle_paged_dns_raw_events;

        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            DnsRawEvents,
            dns_raw_events::Variables,
            dns_raw_events::ResponseData,
            dns_raw_events,
            with_scan_limit(scan_limit)
        )
    }

    async fn malformed_dns_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, MalformedDnsRawEvent, ScanFields>> {
        let handler = handle_paged_malformed_dns_raw_events;

        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            MalformedDnsRawEvents,
            malformed_dns_raw_events::Variables,
            malformed_dns_raw_events::ResponseData,
            malformed_dns_raw_events,
            with_scan_limit(scan_limit)
        )
    }

    async fn http_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, HttpRawEvent, ScanFields>> {
        let handler = handle_paged_http_raw_events;

        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            HttpRawEvents,
            http_raw_events::Variables,
            http_raw_events::ResponseData,
            http_raw_events,
            with_scan_limit(scan_limit)
        )
    }

    async fn rdp_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, RdpRawEvent, ScanFields>> {
        let handler = handle_paged_rdp_raw_events;

        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            RdpRawEvents,
            rdp_raw_events::Variables,
            rdp_raw_events::ResponseData,
            rdp_raw_events,
            with_scan_limit(scan_limit)
        )
    }

    async fn smtp_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, SmtpRawEvent, ScanFields>> {
        let handler = handle_paged_smtp_raw_events;

        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            SmtpRawEvents,
            smtp_raw_events::Variables,
            smtp_raw_events::ResponseData,
            smtp_raw_events,
            with_scan_limit(scan_limit)
        )
    }

    async fn ntlm_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, NtlmRawEvent, ScanFields>> {
        let handler = handle_paged_ntlm_raw_events;

        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            NtlmRawEvents,
            ntlm_raw_events::Variables,
            ntlm_raw_events::ResponseData,
            ntlm_raw_events,
            with_scan_limit(scan_limit)
        )
    }

    async fn kerberos_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, KerberosRawEvent, ScanFields>> {
        let handler = handle_paged_kerberos_raw_events;

        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            KerberosRawEvents,
            kerberos_raw_events::Variables,
            kerberos_raw_events::ResponseData,
            kerberos_raw_events,
            with_scan_limit(scan_limit)
        )
    }

    async fn ssh_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, SshRawEvent, ScanFields>> {
        let handler = handle_paged_ssh_raw_events;

        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            SshRawEvents,
            ssh_raw_events::Variables,
            ssh_raw_events::ResponseData,
            ssh_raw_events,
            with_scan_limit(scan_limit)
        )
    }

    async fn dce_rpc_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, DceRpcRawEvent, ScanFields>> {
        let handler = handle_paged_dce_rpc_raw_events;

        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            DceRpcRawEvents,
            dce_rpc_raw_events::Variables,
            dce_rpc_raw_events::ResponseData,
            dce_rpc_raw_events,
            with_scan_limit(scan_limit)
        )
    }

    async fn ftp_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, FtpRawEvent, ScanFields>> {
        let handler = handle_paged_ftp_raw_events;

        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            FtpRawEvents,
            ftp_raw_events::Variables,
            ftp_raw_events::ResponseData,
            ftp_raw_events,
            with_scan_limit(scan_limit)
        )
    }

    async fn mqtt_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, MqttRawEvent, ScanFields>> {
        let handler = handle_paged_mqtt_raw_events;

        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            MqttRawEvents,
            mqtt_raw_events::Variables,
            mqtt_raw_events::ResponseData,
            mqtt_raw_events,
            with_scan_limit(scan_limit)
        )
    }

    async fn ldap_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, LdapRawEvent, ScanFields>> {
        let handler = handle_paged_ldap_raw_events;

        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            LdapRawEvents,
            ldap_raw_events::Variables,
            ldap_raw_events::ResponseData,
            ldap_raw_events,
            with_scan_limit(scan_limit)
        )
    }

    async fn tls_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, TlsRawEvent, ScanFields>> {
        let handler = handle_paged_tls_raw_events;

        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            TlsRawEvents,
            tls_raw_events::Variables,
            tls_raw_events::ResponseData,
            tls_raw_events,
            with_scan_limit(scan_limit)
        )
    }

    async fn smb_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, SmbRawEvent, ScanFields>> {
        let handler = handle_paged_smb_raw_events;

        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            SmbRawEvents,
            smb_raw_events::Variables,
            smb_raw_events::ResponseData,
            smb_raw_events,
            with_scan_limit(scan_limit)
        )
    }

    async fn nfs_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, NfsRawEvent, ScanFields>> {
        let handler = handle_paged_nfs_raw_events;
        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            NfsRawEvents,
            nfs_raw_events::Variables,
            nfs_raw_events::ResponseData,
            nfs_raw_events,
            with_scan_limit(scan_limit)
        )
    }

    async fn bootp_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, BootpRawEvent, ScanFields>> {
        let handler = handle_paged_bootp_raw_events;
        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            BootpRawEvents,
            bootp_raw_events::Variables,
            bootp_raw_events::ResponseData,
            bootp_raw_events,
            with_scan_limit(scan_limit)
        )
    }

    async fn dhcp_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, DhcpRawEvent, ScanFields>> {
        let handler = handle_paged_dhcp_raw_events;
        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            DhcpRawEvents,
            dhcp_raw_events::Variables,
            dhcp_raw_events::ResponseData,
            dhcp_raw_events,
            with_scan_limit(scan_limit)
        )
    }

    async fn arp_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, ArpRawEvent, ScanFields>> {
        let handler = handle_paged_arp_raw_events;
        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            ArpRawEvents,
            arp_raw_events::Variables,
            arp_raw_events::ResponseData,
            arp_raw_events,
            with_scan_limit(scan_limit)
        )
    }
    /// Returns paginated fingerprints of the first SYN without ACK in each TCP flow.
    async fn tcp_syn_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, TcpSynRawEvent, ScanFields>> {
        let handler = handle_paged_tcp_syn_raw_events;
        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            TcpSynRawEvents,
            tcp_syn_raw_events::Variables,
            tcp_syn_raw_events::ResponseData,
            tcp_syn_raw_events,
            with_scan_limit(scan_limit)
        )
    }
    /// Returns paginated LLMNR messages matching the network filter.
    async fn llmnr_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, LlmnrRawEvent, ScanFields>> {
        let handler = handle_paged_llmnr_raw_events;
        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            LlmnrRawEvents,
            llmnr_raw_events::Variables,
            llmnr_raw_events::ResponseData,
            llmnr_raw_events,
            with_scan_limit(scan_limit)
        )
    }
    /// Returns paginated mDNS messages matching the network filter.
    async fn mdns_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, MdnsRawEvent, ScanFields>> {
        let handler = handle_paged_mdns_raw_events;
        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            MdnsRawEvents,
            mdns_raw_events::Variables,
            mdns_raw_events::ResponseData,
            mdns_raw_events,
            with_scan_limit(scan_limit)
        )
    }
    /// Returns paginated NBNS messages matching the network filter.
    async fn nbns_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, NbnsRawEvent, ScanFields>> {
        let handler = handle_paged_nbns_raw_events;
        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            NbnsRawEvents,
            nbns_raw_events::Variables,
            nbns_raw_events::ResponseData,
            nbns_raw_events,
            with_scan_limit(scan_limit)
        )
    }
    /// Returns paginated SSDP messages matching the network filter.
    async fn ssdp_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, SsdpRawEvent, ScanFields>> {
        let handler = handle_paged_ssdp_raw_events;
        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            SsdpRawEvents,
            ssdp_raw_events::Variables,
            ssdp_raw_events::ResponseData,
            ssdp_raw_events,
            with_scan_limit(scan_limit)
        )
    }
    /// Returns paginated `IPv6` neighbor discovery packets matching the network filter.
    async fn ndp_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, NdpRawEvent, ScanFields>> {
        let handler = handle_paged_ndp_raw_events;
        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            NdpRawEvents,
            ndp_raw_events::Variables,
            ndp_raw_events::ResponseData,
            ndp_raw_events,
            with_scan_limit(scan_limit)
        )
    }
    /// Returns paginated `DHCPv6` messages, including their relay layers and scoped options.
    async fn dhcpv6_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, Dhcpv6RawEvent, ScanFields>> {
        let handler = handle_paged_dhcpv6_raw_events;
        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            Dhcpv6RawEvents,
            dhcpv6_raw_events::Variables,
            dhcpv6_raw_events::ResponseData,
            dhcpv6_raw_events,
            with_scan_limit(scan_limit)
        )
    }

    async fn radius_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, RadiusRawEvent, ScanFields>> {
        let handler = handle_paged_radius_raw_events;
        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            RadiusRawEvents,
            radius_raw_events::Variables,
            radius_raw_events::ResponseData,
            radius_raw_events,
            with_scan_limit(scan_limit)
        )
    }

    async fn icmp_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, IcmpRawEvent, ScanFields>> {
        let handler = handle_paged_icmp_raw_events;
        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            IcmpRawEvents,
            icmp_raw_events::Variables,
            icmp_raw_events::ResponseData,
            icmp_raw_events,
            with_scan_limit(scan_limit)
        )
    }

    async fn network_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: NetworkFilter,
        after: Option<String>,
        before: Option<String>,
        first: Option<i32>,
        last: Option<i32>,
        scan_limit: Option<i32>,
    ) -> Result<Connection<String, NetworkRawEvents, ScanFields>> {
        let handler = handle_network_raw_events;

        paged_events_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            after,
            before,
            first,
            last,
            handler,
            GraphQlNetworkRawEvents,
            network_raw_events::Variables,
            network_raw_events::ResponseData,
            network_raw_events,
            with_scan_limit(scan_limit)
        )
    }

    /// Lists the capture points that the latest `Conn` records of a sensor
    /// were captured at, by when each was last seen, latest first.
    ///
    /// It reads at most `scanLimit` records, which must be at least 1, from the
    /// latest one backward.
    async fn capture_origins(
        &self,
        ctx: &Context<'_>,
        sensor: String,
        time: TimeRange,
        scan_limit: i32,
    ) -> Result<CaptureOrigins> {
        handle_capture_origins(ctx, sensor, time, scan_limit).await
    }

    /// Returns the session of the record stored at `time`: its `Conn` records,
    /// the pieces, and its records of other kinds.
    ///
    /// Records match by their sensor, their Community ID for `communityIdSeed`,
    /// and their input port and channel VLAN, which `origin` has. It scans up to
    /// `range` seconds, 1 to 604800, from `time` in each direction, and at most
    /// `scanLimit` records, which must be at least 1, in each. Pass the tokens of
    /// a response to `resumeBack` and `resumeForward` to go on where it stopped.
    async fn network_session(
        &self,
        ctx: &Context<'_>,
        sensor: String,
        community_id: String,
        #[graphql(default)] community_id_seed: u16,
        time: DateTime,
        origin: CaptureChannel,
        #[graphql(default_with = "DEFAULT_RANGE")] range: i32,
        scan_limit: i32,
        resume_back: Option<String>,
        resume_forward: Option<String>,
    ) -> Result<NetworkSession> {
        let arguments = SessionArguments {
            sensor,
            community_id,
            community_id_seed,
            time,
            origin,
            range,
            scan_limit,
            resume_back,
            resume_forward,
        };
        handle_network_session(ctx, arguments).await
    }

    async fn search_conn_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: SearchFilter,
    ) -> Result<Vec<DateTime>> {
        let handler = |ctx: &Context<'_>, filter: &SearchFilter| {
            let db = ctx.data::<Database>()?;
            let store = db.conn_store()?;
            let exist_data = store
                .batched_multi_get_from_ts(&filter.sensor, &filter.times)
                .into_iter()
                .collect::<BTreeSet<(DateTime, Vec<u8>)>>();
            Ok(collect_exist_times::<Conn>(&exist_data, filter))
        };

        events_vec_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            handler,
            SearchConnRawEvents,
            search_conn_raw_events::Variables,
            search_conn_raw_events::ResponseData,
            search_conn_raw_events
        )
    }

    async fn search_dns_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: SearchFilter,
    ) -> Result<Vec<DateTime>> {
        let handler = |ctx: &Context<'_>, filter: &SearchFilter| {
            let db = ctx.data::<Database>()?;
            let store = db.dns_store()?;
            let exist_data = store
                .batched_multi_get_from_ts(&filter.sensor, &filter.times)
                .into_iter()
                .collect::<BTreeSet<(DateTime, Vec<u8>)>>();
            Ok(collect_exist_times::<Dns>(&exist_data, filter))
        };

        events_vec_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            handler,
            SearchDnsRawEvents,
            search_dns_raw_events::Variables,
            search_dns_raw_events::ResponseData,
            search_dns_raw_events
        )
    }

    async fn search_malformed_dns_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: SearchFilter,
    ) -> Result<Vec<DateTime>> {
        let handler = |ctx: &Context<'_>, filter: &SearchFilter| {
            let db = ctx.data::<Database>()?;
            let store = db.malformed_dns_store()?;
            let exist_data = store
                .batched_multi_get_from_ts(&filter.sensor, &filter.times)
                .into_iter()
                .collect::<BTreeSet<(DateTime, Vec<u8>)>>();
            Ok(collect_exist_times::<MalformedDns>(&exist_data, filter))
        };

        events_vec_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            handler,
            SearchMalformedDnsRawEvents,
            search_malformed_dns_raw_events::Variables,
            search_malformed_dns_raw_events::ResponseData,
            search_malformed_dns_raw_events
        )
    }

    async fn search_http_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: SearchFilter,
    ) -> Result<Vec<DateTime>> {
        let handler = |ctx: &Context<'_>, filter: &SearchFilter| {
            let db = ctx.data::<Database>()?;
            let store = db.http_store()?;
            let exist_data = store
                .batched_multi_get_from_ts(&filter.sensor, &filter.times)
                .into_iter()
                .collect::<BTreeSet<(DateTime, Vec<u8>)>>();
            Ok(collect_exist_times::<Http>(&exist_data, filter))
        };
        events_vec_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            handler,
            SearchHttpRawEvents,
            search_http_raw_events::Variables,
            search_http_raw_events::ResponseData,
            search_http_raw_events
        )
    }

    async fn search_rdp_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: SearchFilter,
    ) -> Result<Vec<DateTime>> {
        let handler = |ctx: &Context<'_>, filter: &SearchFilter| {
            let db = ctx.data::<Database>()?;
            let store = db.rdp_store()?;
            let exist_data = store
                .batched_multi_get_from_ts(&filter.sensor, &filter.times)
                .into_iter()
                .collect::<BTreeSet<(DateTime, Vec<u8>)>>();
            Ok(collect_exist_times::<Rdp>(&exist_data, filter))
        };

        events_vec_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            handler,
            SearchRdpRawEvents,
            search_rdp_raw_events::Variables,
            search_rdp_raw_events::ResponseData,
            search_rdp_raw_events
        )
    }

    async fn search_smtp_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: SearchFilter,
    ) -> Result<Vec<DateTime>> {
        let handler = |ctx: &Context<'_>, filter: &SearchFilter| {
            let db = ctx.data::<Database>()?;
            let store = db.smtp_store()?;
            let exist_data = store
                .batched_multi_get_from_ts(&filter.sensor, &filter.times)
                .into_iter()
                .collect::<BTreeSet<(DateTime, Vec<u8>)>>();
            Ok(collect_exist_times::<Smtp>(&exist_data, filter))
        };

        events_vec_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            handler,
            SearchSmtpRawEvents,
            search_smtp_raw_events::Variables,
            search_smtp_raw_events::ResponseData,
            search_smtp_raw_events
        )
    }

    async fn search_ntlm_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: SearchFilter,
    ) -> Result<Vec<DateTime>> {
        let handler = |ctx: &Context<'_>, filter: &SearchFilter| {
            let db = ctx.data::<Database>()?;
            let store = db.ntlm_store()?;
            let exist_data = store
                .batched_multi_get_from_ts(&filter.sensor, &filter.times)
                .into_iter()
                .collect::<BTreeSet<(DateTime, Vec<u8>)>>();
            Ok(collect_exist_times::<Ntlm>(&exist_data, filter))
        };

        events_vec_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            handler,
            SearchNtlmRawEvents,
            search_ntlm_raw_events::Variables,
            search_ntlm_raw_events::ResponseData,
            search_ntlm_raw_events
        )
    }

    async fn search_kerberos_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: SearchFilter,
    ) -> Result<Vec<DateTime>> {
        let handler = |ctx: &Context<'_>, filter: &SearchFilter| {
            let db = ctx.data::<Database>()?;
            let store = db.kerberos_store()?;
            let exist_data = store
                .batched_multi_get_from_ts(&filter.sensor, &filter.times)
                .into_iter()
                .collect::<BTreeSet<(DateTime, Vec<u8>)>>();

            Ok(collect_exist_times::<Kerberos>(&exist_data, filter))
        };
        events_vec_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            handler,
            SearchKerberosRawEvents,
            search_kerberos_raw_events::Variables,
            search_kerberos_raw_events::ResponseData,
            search_kerberos_raw_events
        )
    }

    async fn search_ssh_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: SearchFilter,
    ) -> Result<Vec<DateTime>> {
        let handler = |ctx: &Context<'_>, filter: &SearchFilter| {
            let db = ctx.data::<Database>()?;
            let store = db.ssh_store()?;
            let exist_data = store
                .batched_multi_get_from_ts(&filter.sensor, &filter.times)
                .into_iter()
                .collect::<BTreeSet<(DateTime, Vec<u8>)>>();

            Ok(collect_exist_times::<Ssh>(&exist_data, filter))
        };

        events_vec_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            handler,
            SearchSshRawEvents,
            search_ssh_raw_events::Variables,
            search_ssh_raw_events::ResponseData,
            search_ssh_raw_events
        )
    }

    async fn search_dce_rpc_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: SearchFilter,
    ) -> Result<Vec<DateTime>> {
        let handler = |ctx: &Context<'_>, filter: &SearchFilter| {
            let db = ctx.data::<Database>()?;
            let store = db.dce_rpc_store()?;
            let exist_data = store
                .batched_multi_get_from_ts(&filter.sensor, &filter.times)
                .into_iter()
                .collect::<BTreeSet<(DateTime, Vec<u8>)>>();

            Ok(collect_exist_times::<DceRpc>(&exist_data, filter))
        };

        events_vec_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            handler,
            SearchDceRpcRawEvents,
            search_dce_rpc_raw_events::Variables,
            search_dce_rpc_raw_events::ResponseData,
            search_dce_rpc_raw_events
        )
    }

    async fn search_ftp_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: SearchFilter,
    ) -> Result<Vec<DateTime>> {
        let handler = |ctx: &Context<'_>, filter: &SearchFilter| {
            let db = ctx.data::<Database>()?;
            let store = db.ftp_store()?;
            let exist_data = store
                .batched_multi_get_from_ts(&filter.sensor, &filter.times)
                .into_iter()
                .collect::<BTreeSet<(DateTime, Vec<u8>)>>();

            Ok(collect_exist_times::<Ftp>(&exist_data, filter))
        };

        events_vec_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            handler,
            SearchFtpRawEvents,
            search_ftp_raw_events::Variables,
            search_ftp_raw_events::ResponseData,
            search_ftp_raw_events
        )
    }

    async fn search_mqtt_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: SearchFilter,
    ) -> Result<Vec<DateTime>> {
        let handler = |ctx: &Context<'_>, filter: &SearchFilter| {
            let db = ctx.data::<Database>()?;
            let store = db.mqtt_store()?;
            let exist_data = store
                .batched_multi_get_from_ts(&filter.sensor, &filter.times)
                .into_iter()
                .collect::<BTreeSet<(DateTime, Vec<u8>)>>();

            Ok(collect_exist_times::<Mqtt>(&exist_data, filter))
        };

        events_vec_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            handler,
            SearchMqttRawEvents,
            search_mqtt_raw_events::Variables,
            search_mqtt_raw_events::ResponseData,
            search_mqtt_raw_events
        )
    }

    async fn search_ldap_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: SearchFilter,
    ) -> Result<Vec<DateTime>> {
        let handler = |ctx: &Context<'_>, filter: &SearchFilter| {
            let db = ctx.data::<Database>()?;
            let store = db.ldap_store()?;
            let exist_data = store
                .batched_multi_get_from_ts(&filter.sensor, &filter.times)
                .into_iter()
                .collect::<BTreeSet<(DateTime, Vec<u8>)>>();

            Ok(collect_exist_times::<Ldap>(&exist_data, filter))
        };

        events_vec_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            handler,
            SearchLdapRawEvents,
            search_ldap_raw_events::Variables,
            search_ldap_raw_events::ResponseData,
            search_ldap_raw_events
        )
    }

    async fn search_tls_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: SearchFilter,
    ) -> Result<Vec<DateTime>> {
        let handler = |ctx: &Context<'_>, filter: &SearchFilter| {
            let db = ctx.data::<Database>()?;
            let store = db.tls_store()?;
            let exist_data = store
                .batched_multi_get_from_ts(&filter.sensor, &filter.times)
                .into_iter()
                .collect::<BTreeSet<(DateTime, Vec<u8>)>>();

            Ok(collect_exist_times::<Tls>(&exist_data, filter))
        };

        events_vec_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            handler,
            SearchTlsRawEvents,
            search_tls_raw_events::Variables,
            search_tls_raw_events::ResponseData,
            search_tls_raw_events
        )
    }

    async fn search_smb_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: SearchFilter,
    ) -> Result<Vec<DateTime>> {
        let handler = |ctx: &Context<'_>, filter: &SearchFilter| {
            let db = ctx.data::<Database>()?;

            let store = db.smb_store()?;
            let exist_data = store
                .batched_multi_get_from_ts(&filter.sensor, &filter.times)
                .into_iter()
                .collect::<BTreeSet<(DateTime, Vec<u8>)>>();

            Ok(collect_exist_times::<Smb>(&exist_data, filter))
        };

        events_vec_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            handler,
            SearchSmbRawEvents,
            search_smb_raw_events::Variables,
            search_smb_raw_events::ResponseData,
            search_smb_raw_events
        )
    }

    async fn search_nfs_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: SearchFilter,
    ) -> Result<Vec<DateTime>> {
        let handler = |ctx: &Context<'_>, filter: &SearchFilter| {
            let db = ctx.data::<Database>()?;
            let store = db.nfs_store()?;
            let exist_data = store
                .batched_multi_get_from_ts(&filter.sensor, &filter.times)
                .into_iter()
                .collect::<BTreeSet<(DateTime, Vec<u8>)>>();

            Ok(collect_exist_times::<Nfs>(&exist_data, filter))
        };

        events_vec_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            handler,
            SearchNfsRawEvents,
            search_nfs_raw_events::Variables,
            search_nfs_raw_events::ResponseData,
            search_nfs_raw_events
        )
    }

    async fn search_bootp_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: SearchFilter,
    ) -> Result<Vec<DateTime>> {
        let handler = |ctx: &Context<'_>, filter: &SearchFilter| {
            let db = ctx.data::<Database>()?;
            let store = db.bootp_store()?;
            let exist_data = store
                .batched_multi_get_from_ts(&filter.sensor, &filter.times)
                .into_iter()
                .collect::<BTreeSet<(DateTime, Vec<u8>)>>();

            Ok(collect_exist_times::<Bootp>(&exist_data, filter))
        };

        events_vec_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            handler,
            SearchBootpRawEvents,
            search_bootp_raw_events::Variables,
            search_bootp_raw_events::ResponseData,
            search_bootp_raw_events
        )
    }

    async fn search_dhcp_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: SearchFilter,
    ) -> Result<Vec<DateTime>> {
        let handler = |ctx: &Context<'_>, filter: &SearchFilter| {
            let db = ctx.data::<Database>()?;
            let store = db.dhcp_store()?;
            let exist_data = store
                .batched_multi_get_from_ts(&filter.sensor, &filter.times)
                .into_iter()
                .collect::<BTreeSet<(DateTime, Vec<u8>)>>();

            Ok(collect_exist_times::<Dhcp>(&exist_data, filter))
        };

        events_vec_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            handler,
            SearchDhcpRawEvents,
            search_dhcp_raw_events::Variables,
            search_dhcp_raw_events::ResponseData,
            search_dhcp_raw_events
        )
    }

    async fn search_arp_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: SearchFilter,
    ) -> Result<Vec<DateTime>> {
        let handler = |ctx: &Context<'_>, filter: &SearchFilter| {
            let db = ctx.data::<Database>()?;
            let store = db.arp_store()?;
            let exist_data = store
                .batched_multi_get_from_ts(&filter.sensor, &filter.times)
                .into_iter()
                .collect::<BTreeSet<(DateTime, Vec<u8>)>>();

            Ok(collect_exist_times::<Arp>(&exist_data, filter))
        };

        events_vec_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            handler,
            SearchArpRawEvents,
            search_arp_raw_events::Variables,
            search_arp_raw_events::ResponseData,
            search_arp_raw_events
        )
    }
    /// Returns storage times of TCP SYN fingerprints matching the search filter.
    async fn search_tcp_syn_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: SearchFilter,
    ) -> Result<Vec<DateTime>> {
        let handler = |ctx: &Context<'_>, filter: &SearchFilter| {
            let db = ctx.data::<Database>()?;
            let store = db.tcp_syn_store()?;
            let exist_data = store
                .batched_multi_get_from_ts(&filter.sensor, &filter.times)
                .into_iter()
                .collect::<BTreeSet<(DateTime, Vec<u8>)>>();

            Ok(collect_exist_times::<TcpSyn>(&exist_data, filter))
        };

        events_vec_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            handler,
            SearchTcpSynRawEvents,
            search_tcp_syn_raw_events::Variables,
            search_tcp_syn_raw_events::ResponseData,
            search_tcp_syn_raw_events
        )
    }
    /// Returns storage times of LLMNR messages matching the search filter.
    async fn search_llmnr_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: SearchFilter,
    ) -> Result<Vec<DateTime>> {
        let handler = |ctx: &Context<'_>, filter: &SearchFilter| {
            let db = ctx.data::<Database>()?;
            let store = db.llmnr_store()?;
            let exist_data = store
                .batched_multi_get_from_ts(&filter.sensor, &filter.times)
                .into_iter()
                .collect::<BTreeSet<(DateTime, Vec<u8>)>>();

            Ok(collect_exist_times::<Llmnr>(&exist_data, filter))
        };

        events_vec_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            handler,
            SearchLlmnrRawEvents,
            search_llmnr_raw_events::Variables,
            search_llmnr_raw_events::ResponseData,
            search_llmnr_raw_events
        )
    }
    /// Returns storage times of mDNS messages matching the search filter.
    async fn search_mdns_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: SearchFilter,
    ) -> Result<Vec<DateTime>> {
        let handler = |ctx: &Context<'_>, filter: &SearchFilter| {
            let db = ctx.data::<Database>()?;
            let store = db.mdns_store()?;
            let exist_data = store
                .batched_multi_get_from_ts(&filter.sensor, &filter.times)
                .into_iter()
                .collect::<BTreeSet<(DateTime, Vec<u8>)>>();

            Ok(collect_exist_times::<Mdns>(&exist_data, filter))
        };

        events_vec_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            handler,
            SearchMdnsRawEvents,
            search_mdns_raw_events::Variables,
            search_mdns_raw_events::ResponseData,
            search_mdns_raw_events
        )
    }
    /// Returns storage times of NBNS messages matching the search filter.
    async fn search_nbns_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: SearchFilter,
    ) -> Result<Vec<DateTime>> {
        let handler = |ctx: &Context<'_>, filter: &SearchFilter| {
            let db = ctx.data::<Database>()?;
            let store = db.nbns_store()?;
            let exist_data = store
                .batched_multi_get_from_ts(&filter.sensor, &filter.times)
                .into_iter()
                .collect::<BTreeSet<(DateTime, Vec<u8>)>>();

            Ok(collect_exist_times::<Nbns>(&exist_data, filter))
        };

        events_vec_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            handler,
            SearchNbnsRawEvents,
            search_nbns_raw_events::Variables,
            search_nbns_raw_events::ResponseData,
            search_nbns_raw_events
        )
    }
    /// Returns storage times of SSDP messages matching the search filter.
    async fn search_ssdp_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: SearchFilter,
    ) -> Result<Vec<DateTime>> {
        let handler = |ctx: &Context<'_>, filter: &SearchFilter| {
            let db = ctx.data::<Database>()?;
            let store = db.ssdp_store()?;
            let exist_data = store
                .batched_multi_get_from_ts(&filter.sensor, &filter.times)
                .into_iter()
                .collect::<BTreeSet<(DateTime, Vec<u8>)>>();

            Ok(collect_exist_times::<Ssdp>(&exist_data, filter))
        };

        events_vec_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            handler,
            SearchSsdpRawEvents,
            search_ssdp_raw_events::Variables,
            search_ssdp_raw_events::ResponseData,
            search_ssdp_raw_events
        )
    }
    /// Returns storage times of `IPv6` neighbor discovery packets matching the search filter.
    async fn search_ndp_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: SearchFilter,
    ) -> Result<Vec<DateTime>> {
        let handler = |ctx: &Context<'_>, filter: &SearchFilter| {
            let db = ctx.data::<Database>()?;
            let store = db.ndp_store()?;
            let exist_data = store
                .batched_multi_get_from_ts(&filter.sensor, &filter.times)
                .into_iter()
                .collect::<BTreeSet<(DateTime, Vec<u8>)>>();

            Ok(collect_exist_times::<Ndp>(&exist_data, filter))
        };

        events_vec_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            handler,
            SearchNdpRawEvents,
            search_ndp_raw_events::Variables,
            search_ndp_raw_events::ResponseData,
            search_ndp_raw_events
        )
    }
    /// Returns storage times of `DHCPv6` messages matching the search filter.
    async fn search_dhcpv6_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: SearchFilter,
    ) -> Result<Vec<DateTime>> {
        let handler = |ctx: &Context<'_>, filter: &SearchFilter| {
            let db = ctx.data::<Database>()?;
            let store = db.dhcpv6_store()?;
            let exist_data = store
                .batched_multi_get_from_ts(&filter.sensor, &filter.times)
                .into_iter()
                .collect::<BTreeSet<(DateTime, Vec<u8>)>>();

            Ok(collect_exist_times::<Dhcpv6>(&exist_data, filter))
        };

        events_vec_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            handler,
            SearchDhcpv6RawEvents,
            search_dhcpv6_raw_events::Variables,
            search_dhcpv6_raw_events::ResponseData,
            search_dhcpv6_raw_events
        )
    }

    async fn search_radius_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: SearchFilter,
    ) -> Result<Vec<DateTime>> {
        let handler = |ctx: &Context<'_>, filter: &SearchFilter| {
            let db = ctx.data::<Database>()?;
            let store = db.radius_store()?;
            let exist_data = store
                .batched_multi_get_from_ts(&filter.sensor, &filter.times)
                .into_iter()
                .collect::<BTreeSet<(DateTime, Vec<u8>)>>();

            Ok(collect_exist_times::<Radius>(&exist_data, filter))
        };

        events_vec_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            handler,
            SearchRadiusRawEvents,
            search_radius_raw_events::Variables,
            search_radius_raw_events::ResponseData,
            search_radius_raw_events
        )
    }

    async fn search_icmp_raw_events(
        &self,
        ctx: &Context<'_>,
        filter: SearchFilter,
    ) -> Result<Vec<DateTime>> {
        let handler = |ctx: &Context<'_>, filter: &SearchFilter| {
            let db = ctx.data::<Database>()?;
            let store = db.icmp_store()?;
            let exist_data = store
                .batched_multi_get_from_ts(&filter.sensor, &filter.times)
                .into_iter()
                .collect::<BTreeSet<(DateTime, Vec<u8>)>>();

            Ok(collect_exist_times::<Icmp>(&exist_data, filter))
        };

        events_vec_in_cluster!(
            ctx,
            filter,
            filter.sensor,
            handler,
            SearchIcmpRawEvents,
            search_icmp_raw_events::Variables,
            search_icmp_raw_events::ResponseData,
            search_icmp_raw_events
        )
    }
}

fn merged_read_error(error: &rocksdb::Error) -> async_graphql::Error {
    tracing::error!(%error, "Failed to read network events");
    async_graphql::Error::new("failed to read network events")
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn network_connection(
    mut conn_iter: Peekable<FilteredIter<Conn>>,
    mut dns_iter: Peekable<FilteredIter<Dns>>,
    mut malformed_dns_iter: Peekable<FilteredIter<MalformedDns>>,
    mut http_iter: Peekable<FilteredIter<Http>>,
    mut rdp_iter: Peekable<FilteredIter<Rdp>>,
    mut ntlm_iter: Peekable<FilteredIter<Ntlm>>,
    mut kerberos_iter: Peekable<FilteredIter<Kerberos>>,
    mut ssh_iter: Peekable<FilteredIter<Ssh>>,
    mut dce_rpc_iter: Peekable<FilteredIter<DceRpc>>,
    mut ftp_iter: Peekable<FilteredIter<Ftp>>,
    mut mqtt_iter: Peekable<FilteredIter<Mqtt>>,
    mut ldap_iter: Peekable<FilteredIter<Ldap>>,
    mut tls_iter: Peekable<FilteredIter<Tls>>,
    mut smb_iter: Peekable<FilteredIter<Smb>>,
    mut nfs_iter: Peekable<FilteredIter<Nfs>>,
    mut smtp_iter: Peekable<FilteredIter<Smtp>>,
    mut bootp_iter: Peekable<FilteredIter<Bootp>>,
    mut dhcp_iter: Peekable<FilteredIter<Dhcp>>,
    mut arp_iter: Peekable<FilteredIter<Arp>>,
    mut tcp_syn_iter: Peekable<FilteredIter<TcpSyn>>,
    mut llmnr_iter: Peekable<FilteredIter<Llmnr>>,
    mut mdns_iter: Peekable<FilteredIter<Mdns>>,
    mut nbns_iter: Peekable<FilteredIter<Nbns>>,
    mut ssdp_iter: Peekable<FilteredIter<Ssdp>>,
    mut ndp_iter: Peekable<FilteredIter<Ndp>>,
    mut dhcpv6_iter: Peekable<FilteredIter<Dhcpv6>>,
    mut radius_iter: Peekable<FilteredIter<Radius>>,
    mut icmp_iter: Peekable<FilteredIter<Icmp>>,
    size: usize,
    is_forward: bool,
) -> Result<Connection<String, NetworkRawEvents>> {
    let mut result_vec: Vec<Edge<String, NetworkRawEvents, _>> = Vec::new();
    let mut has_previous_page: bool = false;
    let mut has_next_page: bool = false;
    let mut has_next_value: bool = false;

    let mut conn_data = conn_iter
        .next()
        .transpose()
        .map_err(|error| merged_read_error(&error))?;
    let mut dns_data = dns_iter
        .next()
        .transpose()
        .map_err(|error| merged_read_error(&error))?;
    let mut malformed_dns_data = malformed_dns_iter
        .next()
        .transpose()
        .map_err(|error| merged_read_error(&error))?;
    let mut http_data = http_iter
        .next()
        .transpose()
        .map_err(|error| merged_read_error(&error))?;
    let mut rdp_data = rdp_iter
        .next()
        .transpose()
        .map_err(|error| merged_read_error(&error))?;
    let mut ntlm_data = ntlm_iter
        .next()
        .transpose()
        .map_err(|error| merged_read_error(&error))?;
    let mut kerberos_data = kerberos_iter
        .next()
        .transpose()
        .map_err(|error| merged_read_error(&error))?;
    let mut ssh_data = ssh_iter
        .next()
        .transpose()
        .map_err(|error| merged_read_error(&error))?;
    let mut dce_rpc_data = dce_rpc_iter
        .next()
        .transpose()
        .map_err(|error| merged_read_error(&error))?;
    let mut ftp_data = ftp_iter
        .next()
        .transpose()
        .map_err(|error| merged_read_error(&error))?;
    let mut mqtt_data = mqtt_iter
        .next()
        .transpose()
        .map_err(|error| merged_read_error(&error))?;
    let mut ldap_data = ldap_iter
        .next()
        .transpose()
        .map_err(|error| merged_read_error(&error))?;
    let mut tls_data = tls_iter
        .next()
        .transpose()
        .map_err(|error| merged_read_error(&error))?;
    let mut smb_data = smb_iter
        .next()
        .transpose()
        .map_err(|error| merged_read_error(&error))?;
    let mut nfs_data = nfs_iter
        .next()
        .transpose()
        .map_err(|error| merged_read_error(&error))?;
    let mut smtp_data = smtp_iter
        .next()
        .transpose()
        .map_err(|error| merged_read_error(&error))?;
    let mut bootp_data = bootp_iter
        .next()
        .transpose()
        .map_err(|error| merged_read_error(&error))?;
    let mut dhcp_data = dhcp_iter
        .next()
        .transpose()
        .map_err(|error| merged_read_error(&error))?;
    let mut arp_data = arp_iter
        .next()
        .transpose()
        .map_err(|error| merged_read_error(&error))?;
    let mut tcp_syn_data = tcp_syn_iter
        .next()
        .transpose()
        .map_err(|error| merged_read_error(&error))?;
    let mut llmnr_data = llmnr_iter
        .next()
        .transpose()
        .map_err(|error| merged_read_error(&error))?;
    let mut mdns_data = mdns_iter
        .next()
        .transpose()
        .map_err(|error| merged_read_error(&error))?;
    let mut nbns_data = nbns_iter
        .next()
        .transpose()
        .map_err(|error| merged_read_error(&error))?;
    let mut ssdp_data = ssdp_iter
        .next()
        .transpose()
        .map_err(|error| merged_read_error(&error))?;
    let mut ndp_data = ndp_iter
        .next()
        .transpose()
        .map_err(|error| merged_read_error(&error))?;
    let mut dhcpv6_data = dhcpv6_iter
        .next()
        .transpose()
        .map_err(|error| merged_read_error(&error))?;
    let mut radius_data = radius_iter
        .next()
        .transpose()
        .map_err(|error| merged_read_error(&error))?;
    let mut icmp_data = icmp_iter
        .next()
        .transpose()
        .map_err(|error| merged_read_error(&error))?;

    loop {
        if (result_vec.len() >= size)
            || (conn_data.is_none()
                && dns_data.is_none()
                && malformed_dns_data.is_none()
                && http_data.is_none()
                && rdp_data.is_none()
                && ntlm_data.is_none()
                && kerberos_data.is_none()
                && ssh_data.is_none()
                && dce_rpc_data.is_none()
                && ftp_data.is_none()
                && mqtt_data.is_none()
                && ldap_data.is_none()
                && tls_data.is_none()
                && smb_data.is_none()
                && nfs_data.is_none()
                && smtp_data.is_none()
                && bootp_data.is_none()
                && dhcp_data.is_none()
                && arp_data.is_none()
                && tcp_syn_data.is_none()
                && llmnr_data.is_none()
                && mdns_data.is_none()
                && nbns_data.is_none()
                && ssdp_data.is_none()
                && ndp_data.is_none()
                && dhcpv6_data.is_none()
                && radius_data.is_none()
                && icmp_data.is_none())
        {
            if conn_data.is_some()
                || dns_data.is_some()
                || malformed_dns_data.is_some()
                || http_data.is_some()
                || rdp_data.is_some()
                || ntlm_data.is_some()
                || kerberos_data.is_some()
                || ssh_data.is_some()
                || dce_rpc_data.is_some()
                || ftp_data.is_some()
                || mqtt_data.is_some()
                || ldap_data.is_some()
                || tls_data.is_some()
                || smb_data.is_some()
                || nfs_data.is_some()
                || smtp_data.is_some()
                || bootp_data.is_some()
                || dhcp_data.is_some()
                || arp_data.is_some()
                || tcp_syn_data.is_some()
                || llmnr_data.is_some()
                || mdns_data.is_some()
                || nbns_data.is_some()
                || ssdp_data.is_some()
                || ndp_data.is_some()
                || dhcpv6_data.is_some()
                || radius_data.is_some()
                || icmp_data.is_some()
            {
                has_next_value = true;
            }
            if is_forward {
                has_next_page = has_next_value;
            } else {
                result_vec.reverse();
                has_previous_page = has_next_value;
            }
            break;
        }

        let conn_ts = if let Some((ref key, _)) = conn_data {
            get_time_from_key(key)?
        } else {
            min_max_time(is_forward)
        };

        let dns_ts = if let Some((ref key, _)) = dns_data {
            get_time_from_key(key)?
        } else {
            min_max_time(is_forward)
        };

        let malformed_dns_ts = if let Some((ref key, _)) = malformed_dns_data {
            get_time_from_key(key)?
        } else {
            min_max_time(is_forward)
        };

        let http_ts = if let Some((ref key, _)) = http_data {
            get_time_from_key(key)?
        } else {
            min_max_time(is_forward)
        };

        let rdp_ts = if let Some((ref key, _)) = rdp_data {
            get_time_from_key(key)?
        } else {
            min_max_time(is_forward)
        };

        let ntlm_ts = if let Some((ref key, _)) = ntlm_data {
            get_time_from_key(key)?
        } else {
            min_max_time(is_forward)
        };

        let kerberos_ts = if let Some((ref key, _)) = kerberos_data {
            get_time_from_key(key)?
        } else {
            min_max_time(is_forward)
        };

        let ssh_ts = if let Some((ref key, _)) = ssh_data {
            get_time_from_key(key)?
        } else {
            min_max_time(is_forward)
        };

        let dce_rpc_ts = if let Some((ref key, _)) = dce_rpc_data {
            get_time_from_key(key)?
        } else {
            min_max_time(is_forward)
        };

        let ftp_ts = if let Some((ref key, _)) = ftp_data {
            get_time_from_key(key)?
        } else {
            min_max_time(is_forward)
        };

        let mqtt_ts = if let Some((ref key, _)) = mqtt_data {
            get_time_from_key(key)?
        } else {
            min_max_time(is_forward)
        };

        let ldap_ts = if let Some((ref key, _)) = ldap_data {
            get_time_from_key(key)?
        } else {
            min_max_time(is_forward)
        };

        let tls_ts = if let Some((ref key, _)) = tls_data {
            get_time_from_key(key)?
        } else {
            min_max_time(is_forward)
        };

        let smb_ts = if let Some((ref key, _)) = smb_data {
            get_time_from_key(key)?
        } else {
            min_max_time(is_forward)
        };

        let nfs_ts = if let Some((ref key, _)) = nfs_data {
            get_time_from_key(key)?
        } else {
            min_max_time(is_forward)
        };

        let smtp_ts = if let Some((ref key, _)) = smtp_data {
            get_time_from_key(key)?
        } else {
            min_max_time(is_forward)
        };

        let bootp_ts = if let Some((ref key, _)) = bootp_data {
            get_time_from_key(key)?
        } else {
            min_max_time(is_forward)
        };

        let dhcp_ts = if let Some((ref key, _)) = dhcp_data {
            get_time_from_key(key)?
        } else {
            min_max_time(is_forward)
        };

        let arp_ts = if let Some((ref key, _)) = arp_data {
            get_time_from_key(key)?
        } else {
            min_max_time(is_forward)
        };
        let tcp_syn_ts = if let Some((ref key, _)) = tcp_syn_data {
            get_time_from_key(key)?
        } else {
            min_max_time(is_forward)
        };
        let llmnr_ts = if let Some((ref key, _)) = llmnr_data {
            get_time_from_key(key)?
        } else {
            min_max_time(is_forward)
        };
        let mdns_ts = if let Some((ref key, _)) = mdns_data {
            get_time_from_key(key)?
        } else {
            min_max_time(is_forward)
        };
        let nbns_ts = if let Some((ref key, _)) = nbns_data {
            get_time_from_key(key)?
        } else {
            min_max_time(is_forward)
        };
        let ssdp_ts = if let Some((ref key, _)) = ssdp_data {
            get_time_from_key(key)?
        } else {
            min_max_time(is_forward)
        };
        let ndp_ts = if let Some((ref key, _)) = ndp_data {
            get_time_from_key(key)?
        } else {
            min_max_time(is_forward)
        };
        let dhcpv6_ts = if let Some((ref key, _)) = dhcpv6_data {
            get_time_from_key(key)?
        } else {
            min_max_time(is_forward)
        };

        let radius_ts = if let Some((ref key, _)) = radius_data {
            get_time_from_key(key)?
        } else {
            min_max_time(is_forward)
        };

        let icmp_ts = if let Some((ref key, _)) = icmp_data {
            get_time_from_key(key)?
        } else {
            min_max_time(is_forward)
        };

        // Reverse the tie order as well as the timestamps, so `last` and
        // `before` traverse the same total order as `first` and `after`.
        let candidates = [
            (conn_ts, NetworkEventKind::Conn, conn_data.is_some()),
            (dns_ts, NetworkEventKind::Dns, dns_data.is_some()),
            (
                malformed_dns_ts,
                NetworkEventKind::MalformedDns,
                malformed_dns_data.is_some(),
            ),
            (http_ts, NetworkEventKind::Http, http_data.is_some()),
            (rdp_ts, NetworkEventKind::Rdp, rdp_data.is_some()),
            (ntlm_ts, NetworkEventKind::Ntlm, ntlm_data.is_some()),
            (
                kerberos_ts,
                NetworkEventKind::Kerberos,
                kerberos_data.is_some(),
            ),
            (ssh_ts, NetworkEventKind::Ssh, ssh_data.is_some()),
            (dce_rpc_ts, NetworkEventKind::DceRpc, dce_rpc_data.is_some()),
            (ftp_ts, NetworkEventKind::Ftp, ftp_data.is_some()),
            (mqtt_ts, NetworkEventKind::Mqtt, mqtt_data.is_some()),
            (ldap_ts, NetworkEventKind::Ldap, ldap_data.is_some()),
            (tls_ts, NetworkEventKind::Tls, tls_data.is_some()),
            (smb_ts, NetworkEventKind::Smb, smb_data.is_some()),
            (nfs_ts, NetworkEventKind::Nfs, nfs_data.is_some()),
            (smtp_ts, NetworkEventKind::Smtp, smtp_data.is_some()),
            (bootp_ts, NetworkEventKind::Bootp, bootp_data.is_some()),
            (dhcp_ts, NetworkEventKind::Dhcp, dhcp_data.is_some()),
            (arp_ts, NetworkEventKind::Arp, arp_data.is_some()),
            (tcp_syn_ts, NetworkEventKind::TcpSyn, tcp_syn_data.is_some()),
            (llmnr_ts, NetworkEventKind::Llmnr, llmnr_data.is_some()),
            (mdns_ts, NetworkEventKind::Mdns, mdns_data.is_some()),
            (nbns_ts, NetworkEventKind::Nbns, nbns_data.is_some()),
            (ssdp_ts, NetworkEventKind::Ssdp, ssdp_data.is_some()),
            (ndp_ts, NetworkEventKind::Ndp, ndp_data.is_some()),
            (dhcpv6_ts, NetworkEventKind::Dhcpv6, dhcpv6_data.is_some()),
            (radius_ts, NetworkEventKind::Radius, radius_data.is_some()),
            (icmp_ts, NetworkEventKind::Icmp, icmp_data.is_some()),
        ]
        .into_iter()
        .filter_map(|(time, kind, present)| present.then_some((time, kind)));
        let Some((_, selected)) = (if is_forward {
            candidates.min()
        } else {
            candidates.max()
        }) else {
            break;
        };

        match selected {
            NetworkEventKind::Conn => {
                if let Some((key, value)) = conn_data {
                    result_vec.push(Edge::new(
                        network_cursor(&key, selected),
                        NetworkRawEvents::ConnRawEvent(ConnRawEvent::from_key_value(&key, value)?),
                    ));
                    conn_data = conn_iter
                        .next()
                        .transpose()
                        .map_err(|error| merged_read_error(&error))?;
                }
            }
            NetworkEventKind::Dns => {
                if let Some((key, value)) = dns_data {
                    result_vec.push(Edge::new(
                        network_cursor(&key, selected),
                        NetworkRawEvents::DnsRawEvent(DnsRawEvent::from_key_value(&key, value)?),
                    ));
                    dns_data = dns_iter
                        .next()
                        .transpose()
                        .map_err(|error| merged_read_error(&error))?;
                }
            }
            NetworkEventKind::MalformedDns => {
                if let Some((key, value)) = malformed_dns_data {
                    result_vec.push(Edge::new(
                        network_cursor(&key, selected),
                        NetworkRawEvents::MalformedDnsRawEvent(
                            MalformedDnsRawEvent::from_key_value(&key, value)?,
                        ),
                    ));
                    malformed_dns_data = malformed_dns_iter
                        .next()
                        .transpose()
                        .map_err(|error| merged_read_error(&error))?;
                }
            }
            NetworkEventKind::Http => {
                if let Some((key, value)) = http_data {
                    result_vec.push(Edge::new(
                        network_cursor(&key, selected),
                        NetworkRawEvents::HttpRawEvent(HttpRawEvent::from_key_value(&key, value)?),
                    ));
                    http_data = http_iter
                        .next()
                        .transpose()
                        .map_err(|error| merged_read_error(&error))?;
                }
            }
            NetworkEventKind::Rdp => {
                if let Some((key, value)) = rdp_data {
                    result_vec.push(Edge::new(
                        network_cursor(&key, selected),
                        NetworkRawEvents::RdpRawEvent(RdpRawEvent::from_key_value(&key, value)?),
                    ));
                    rdp_data = rdp_iter
                        .next()
                        .transpose()
                        .map_err(|error| merged_read_error(&error))?;
                }
            }
            NetworkEventKind::Ntlm => {
                if let Some((key, value)) = ntlm_data {
                    result_vec.push(Edge::new(
                        network_cursor(&key, selected),
                        NetworkRawEvents::NtlmRawEvent(NtlmRawEvent::from_key_value(&key, value)?),
                    ));
                    ntlm_data = ntlm_iter
                        .next()
                        .transpose()
                        .map_err(|error| merged_read_error(&error))?;
                }
            }
            NetworkEventKind::Kerberos => {
                if let Some((key, value)) = kerberos_data {
                    result_vec.push(Edge::new(
                        network_cursor(&key, selected),
                        NetworkRawEvents::KerberosRawEvent(KerberosRawEvent::from_key_value(
                            &key, value,
                        )?),
                    ));
                    kerberos_data = kerberos_iter
                        .next()
                        .transpose()
                        .map_err(|error| merged_read_error(&error))?;
                }
            }
            NetworkEventKind::Ssh => {
                if let Some((key, value)) = ssh_data {
                    result_vec.push(Edge::new(
                        network_cursor(&key, selected),
                        NetworkRawEvents::SshRawEvent(SshRawEvent::from_key_value(&key, value)?),
                    ));
                    ssh_data = ssh_iter
                        .next()
                        .transpose()
                        .map_err(|error| merged_read_error(&error))?;
                }
            }
            NetworkEventKind::DceRpc => {
                if let Some((key, value)) = dce_rpc_data {
                    result_vec.push(Edge::new(
                        network_cursor(&key, selected),
                        NetworkRawEvents::DceRpcRawEvent(DceRpcRawEvent::from_key_value(
                            &key, value,
                        )?),
                    ));
                    dce_rpc_data = dce_rpc_iter
                        .next()
                        .transpose()
                        .map_err(|error| merged_read_error(&error))?;
                }
            }
            NetworkEventKind::Ftp => {
                if let Some((key, value)) = ftp_data {
                    result_vec.push(Edge::new(
                        network_cursor(&key, selected),
                        NetworkRawEvents::FtpRawEvent(FtpRawEvent::from_key_value(&key, value)?),
                    ));
                    ftp_data = ftp_iter
                        .next()
                        .transpose()
                        .map_err(|error| merged_read_error(&error))?;
                }
            }
            NetworkEventKind::Mqtt => {
                if let Some((key, value)) = mqtt_data {
                    result_vec.push(Edge::new(
                        network_cursor(&key, selected),
                        NetworkRawEvents::MqttRawEvent(MqttRawEvent::from_key_value(&key, value)?),
                    ));
                    mqtt_data = mqtt_iter
                        .next()
                        .transpose()
                        .map_err(|error| merged_read_error(&error))?;
                }
            }
            NetworkEventKind::Ldap => {
                if let Some((key, value)) = ldap_data {
                    result_vec.push(Edge::new(
                        network_cursor(&key, selected),
                        NetworkRawEvents::LdapRawEvent(LdapRawEvent::from_key_value(&key, value)?),
                    ));
                    ldap_data = ldap_iter
                        .next()
                        .transpose()
                        .map_err(|error| merged_read_error(&error))?;
                }
            }
            NetworkEventKind::Tls => {
                if let Some((key, value)) = tls_data {
                    result_vec.push(Edge::new(
                        network_cursor(&key, selected),
                        NetworkRawEvents::TlsRawEvent(TlsRawEvent::from_key_value(&key, value)?),
                    ));
                    tls_data = tls_iter
                        .next()
                        .transpose()
                        .map_err(|error| merged_read_error(&error))?;
                }
            }
            NetworkEventKind::Smb => {
                if let Some((key, value)) = smb_data {
                    result_vec.push(Edge::new(
                        network_cursor(&key, selected),
                        NetworkRawEvents::SmbRawEvent(SmbRawEvent::from_key_value(&key, value)?),
                    ));
                    smb_data = smb_iter
                        .next()
                        .transpose()
                        .map_err(|error| merged_read_error(&error))?;
                }
            }
            NetworkEventKind::Nfs => {
                if let Some((key, value)) = nfs_data {
                    result_vec.push(Edge::new(
                        network_cursor(&key, selected),
                        NetworkRawEvents::NfsRawEvent(NfsRawEvent::from_key_value(&key, value)?),
                    ));
                    nfs_data = nfs_iter
                        .next()
                        .transpose()
                        .map_err(|error| merged_read_error(&error))?;
                }
            }
            NetworkEventKind::Smtp => {
                if let Some((key, value)) = smtp_data {
                    result_vec.push(Edge::new(
                        network_cursor(&key, selected),
                        NetworkRawEvents::SmtpRawEvent(SmtpRawEvent::from_key_value(&key, value)?),
                    ));
                    smtp_data = smtp_iter
                        .next()
                        .transpose()
                        .map_err(|error| merged_read_error(&error))?;
                }
            }
            NetworkEventKind::Bootp => {
                if let Some((key, value)) = bootp_data {
                    result_vec.push(Edge::new(
                        network_cursor(&key, selected),
                        NetworkRawEvents::BootpRawEvent(BootpRawEvent::from_key_value(
                            &key, value,
                        )?),
                    ));
                    bootp_data = bootp_iter
                        .next()
                        .transpose()
                        .map_err(|error| merged_read_error(&error))?;
                }
            }
            NetworkEventKind::Dhcp => {
                if let Some((key, value)) = dhcp_data {
                    result_vec.push(Edge::new(
                        network_cursor(&key, selected),
                        NetworkRawEvents::DhcpRawEvent(DhcpRawEvent::from_key_value(&key, value)?),
                    ));
                    dhcp_data = dhcp_iter
                        .next()
                        .transpose()
                        .map_err(|error| merged_read_error(&error))?;
                }
            }
            NetworkEventKind::Arp => {
                if let Some((key, value)) = arp_data {
                    result_vec.push(Edge::new(
                        network_cursor(&key, selected),
                        NetworkRawEvents::ArpRawEvent(ArpRawEvent::from_key_value(&key, value)?),
                    ));
                    arp_data = arp_iter
                        .next()
                        .transpose()
                        .map_err(|error| merged_read_error(&error))?;
                }
            }
            NetworkEventKind::TcpSyn => {
                if let Some((key, value)) = tcp_syn_data {
                    result_vec.push(Edge::new(
                        network_cursor(&key, selected),
                        NetworkRawEvents::TcpSynRawEvent(TcpSynRawEvent::from_key_value(
                            &key, value,
                        )?),
                    ));
                    tcp_syn_data = tcp_syn_iter
                        .next()
                        .transpose()
                        .map_err(|error| merged_read_error(&error))?;
                }
            }
            NetworkEventKind::Llmnr => {
                if let Some((key, value)) = llmnr_data {
                    result_vec.push(Edge::new(
                        network_cursor(&key, selected),
                        NetworkRawEvents::LlmnrRawEvent(LlmnrRawEvent::from_key_value(
                            &key, value,
                        )?),
                    ));
                    llmnr_data = llmnr_iter
                        .next()
                        .transpose()
                        .map_err(|error| merged_read_error(&error))?;
                }
            }
            NetworkEventKind::Mdns => {
                if let Some((key, value)) = mdns_data {
                    result_vec.push(Edge::new(
                        network_cursor(&key, selected),
                        NetworkRawEvents::MdnsRawEvent(MdnsRawEvent::from_key_value(&key, value)?),
                    ));
                    mdns_data = mdns_iter
                        .next()
                        .transpose()
                        .map_err(|error| merged_read_error(&error))?;
                }
            }
            NetworkEventKind::Nbns => {
                if let Some((key, value)) = nbns_data {
                    result_vec.push(Edge::new(
                        network_cursor(&key, selected),
                        NetworkRawEvents::NbnsRawEvent(NbnsRawEvent::from_key_value(&key, value)?),
                    ));
                    nbns_data = nbns_iter
                        .next()
                        .transpose()
                        .map_err(|error| merged_read_error(&error))?;
                }
            }
            NetworkEventKind::Ssdp => {
                if let Some((key, value)) = ssdp_data {
                    result_vec.push(Edge::new(
                        network_cursor(&key, selected),
                        NetworkRawEvents::SsdpRawEvent(SsdpRawEvent::from_key_value(&key, value)?),
                    ));
                    ssdp_data = ssdp_iter
                        .next()
                        .transpose()
                        .map_err(|error| merged_read_error(&error))?;
                }
            }
            NetworkEventKind::Ndp => {
                if let Some((key, value)) = ndp_data {
                    result_vec.push(Edge::new(
                        network_cursor(&key, selected),
                        NetworkRawEvents::NdpRawEvent(NdpRawEvent::from_key_value(&key, value)?),
                    ));
                    ndp_data = ndp_iter
                        .next()
                        .transpose()
                        .map_err(|error| merged_read_error(&error))?;
                }
            }
            NetworkEventKind::Dhcpv6 => {
                if let Some((key, value)) = dhcpv6_data {
                    result_vec.push(Edge::new(
                        network_cursor(&key, selected),
                        NetworkRawEvents::Dhcpv6RawEvent(Dhcpv6RawEvent::from_key_value(
                            &key, value,
                        )?),
                    ));
                    dhcpv6_data = dhcpv6_iter
                        .next()
                        .transpose()
                        .map_err(|error| merged_read_error(&error))?;
                }
            }
            NetworkEventKind::Radius => {
                if let Some((key, value)) = radius_data {
                    result_vec.push(Edge::new(
                        network_cursor(&key, selected),
                        NetworkRawEvents::RadiusRawEvent(RadiusRawEvent::from_key_value(
                            &key, value,
                        )?),
                    ));
                    radius_data = radius_iter
                        .next()
                        .transpose()
                        .map_err(|error| merged_read_error(&error))?;
                }
            }
            NetworkEventKind::Icmp => {
                if let Some((key, value)) = icmp_data {
                    result_vec.push(Edge::new(
                        network_cursor(&key, selected),
                        NetworkRawEvents::IcmpRawEvent(IcmpRawEvent::from_key_value(&key, value)?),
                    ));
                    icmp_data = icmp_iter
                        .next()
                        .transpose()
                        .map_err(|error| merged_read_error(&error))?;
                }
            }
        }
    }
    let mut connection: Connection<String, NetworkRawEvents> =
        Connection::new(has_previous_page, has_next_page);
    connection.edges.extend(result_vec);

    Ok(connection)
}

#[cfg(feature = "cluster")]
impl_from_giganto_range_structs_for_graphql_client!(
    network_raw_events,
    conn_raw_events,
    dns_raw_events,
    malformed_dns_raw_events,
    http_raw_events,
    rdp_raw_events,
    smtp_raw_events,
    ntlm_raw_events,
    kerberos_raw_events,
    ssh_raw_events,
    dce_rpc_raw_events,
    ftp_raw_events,
    mqtt_raw_events,
    ldap_raw_events,
    tls_raw_events,
    nfs_raw_events,
    smb_raw_events,
    bootp_raw_events,
    dhcp_raw_events,
    arp_raw_events,
    tcp_syn_raw_events,
    llmnr_raw_events,
    mdns_raw_events,
    nbns_raw_events,
    ssdp_raw_events,
    ndp_raw_events,
    dhcpv6_raw_events,
    radius_raw_events,
    icmp_raw_events,
    search_conn_raw_events,
    search_dce_rpc_raw_events,
    search_dns_raw_events,
    search_malformed_dns_raw_events,
    search_ftp_raw_events,
    search_http_raw_events,
    search_kerberos_raw_events,
    search_ldap_raw_events,
    search_mqtt_raw_events,
    search_nfs_raw_events,
    search_ntlm_raw_events,
    search_rdp_raw_events,
    search_smb_raw_events,
    search_smtp_raw_events,
    search_ssh_raw_events,
    search_tls_raw_events,
    search_bootp_raw_events,
    search_dhcp_raw_events,
    search_arp_raw_events,
    search_tcp_syn_raw_events,
    search_llmnr_raw_events,
    search_mdns_raw_events,
    search_nbns_raw_events,
    search_ssdp_raw_events,
    search_ndp_raw_events,
    search_dhcpv6_raw_events,
    search_radius_raw_events,
    search_icmp_raw_events
);

#[cfg(feature = "cluster")]
impl_from_giganto_network_filter_for_graphql_client!(
    network_raw_events,
    conn_raw_events,
    dns_raw_events,
    malformed_dns_raw_events,
    http_raw_events,
    rdp_raw_events,
    smtp_raw_events,
    ntlm_raw_events,
    kerberos_raw_events,
    ssh_raw_events,
    dce_rpc_raw_events,
    ftp_raw_events,
    mqtt_raw_events,
    ldap_raw_events,
    tls_raw_events,
    nfs_raw_events,
    smb_raw_events,
    bootp_raw_events,
    dhcp_raw_events,
    arp_raw_events,
    tcp_syn_raw_events,
    llmnr_raw_events,
    mdns_raw_events,
    nbns_raw_events,
    ssdp_raw_events,
    ndp_raw_events,
    dhcpv6_raw_events,
    radius_raw_events,
    icmp_raw_events
);

#[cfg(feature = "cluster")]
impl_from_giganto_search_filter_for_graphql_client!(
    search_conn_raw_events,
    search_dce_rpc_raw_events,
    search_dns_raw_events,
    search_malformed_dns_raw_events,
    search_ftp_raw_events,
    search_http_raw_events,
    search_kerberos_raw_events,
    search_ldap_raw_events,
    search_mqtt_raw_events,
    search_nfs_raw_events,
    search_ntlm_raw_events,
    search_rdp_raw_events,
    search_smb_raw_events,
    search_smtp_raw_events,
    search_ssh_raw_events,
    search_tls_raw_events,
    search_bootp_raw_events,
    search_dhcp_raw_events,
    search_arp_raw_events,
    search_tcp_syn_raw_events,
    search_llmnr_raw_events,
    search_mdns_raw_events,
    search_nbns_raw_events,
    search_ssdp_raw_events,
    search_ndp_raw_events,
    search_dhcpv6_raw_events,
    search_radius_raw_events,
    search_icmp_raw_events
);
