use std::net::IpAddr;

use giganto_client::ingest::{
    Packet,
    host_state::HostState,
    log::{Amsi, Auditd, Etw, Journald, Log, OpLog, OpLogLevel, SecuLog, WindowsEventLog},
    macos::{MacosEvent, MacosFile, MacosNetwork, MacosProcessExec, MacosProcessExit},
    netflow::{Netflow5, Netflow9},
    network::{
        Arp, Bootp, CaptureOrigin, CommunityId, Conn, DceRpc, Dhcp, Dhcpv6, Dns, Ftp, Http, Icmp,
        Kerberos, Ldap, Llmnr, MalformedDns, Mdns, Mqtt, Nbns, Ndp, Nfs, Ntlm, Radius, Rdp, Smb,
        Smtp, Ssdp, Ssh, TcpSyn, Tls,
    },
    statistics::Statistics,
    sysmon::{
        CreateRemoteThread, DnsEvent, DriverLoad, FileCreate, FileCreateStreamHash,
        FileCreationTimeChanged, FileDelete, FileDeleteDetected, ImageLoaded, NetworkConnection,
        PipeEvent, ProcessAccess, ProcessCreate, ProcessTampering, ProcessTerminated,
        RawAccessRead, RegistryKeyValueRename, RegistryObjectAddDel, RegistryValueSet,
        SysmonConfigChange, SysmonError, SysmonServiceStateChange,
    },
    timeseries::PeriodicTimeSeries,
};

/// The protocol numbers of the network records without a `proto` field.
pub(crate) const PROTO_TCP: u8 = 6;
pub(crate) const PROTO_UDP: u8 = 17;
pub(crate) const PROTO_ICMPV6: u8 = 58;

/// Common event metadata used by GraphQL filters.
///
/// `agent_id` is used by Sysmon event filters.
/// `service_name` is used by `OpLogFilter`.
pub trait EventFilter {
    /// Returns the host snapshot when the record carries host state metadata.
    #[must_use]
    fn host_state(&self) -> Option<&HostState> {
        None
    }
    /// Returns the AMSI record when present.
    #[must_use]
    fn amsi(&self) -> Option<&Amsi> {
        None
    }
    /// Returns the ETW record when present.
    #[must_use]
    fn etw(&self) -> Option<&Etw> {
        None
    }
    /// Returns the macOS process execution record when present.
    #[must_use]
    fn macos_process_exec(&self) -> Option<&MacosProcessExec> {
        None
    }
    /// Returns the macOS process exit record when present.
    #[must_use]
    fn macos_process_exit(&self) -> Option<&MacosProcessExit> {
        None
    }
    /// Returns the macOS file record when present.
    #[must_use]
    fn macos_file(&self) -> Option<&MacosFile> {
        None
    }
    /// Returns the macOS network record when present.
    #[must_use]
    fn macos_network(&self) -> Option<&MacosNetwork> {
        None
    }
    /// Returns the record of another macOS event when present.
    #[must_use]
    fn macos_event(&self) -> Option<&MacosEvent> {
        None
    }
    /// Returns the Windows event log record when present.
    #[must_use]
    fn windows_event_log(&self) -> Option<&WindowsEventLog> {
        None
    }
    fn data_type(&self) -> String;
    fn orig_addr(&self) -> Option<IpAddr>;
    fn resp_addr(&self) -> Option<IpAddr>;
    fn orig_port(&self) -> Option<u16>;
    fn resp_port(&self) -> Option<u16>;
    fn log_level(&self) -> Option<String>;
    fn log_contents(&self) -> Option<String>;
    fn text(&self) -> Option<String> {
        None
    }
    fn sensor(&self) -> Option<String> {
        None
    }
    fn agent_id(&self) -> Option<String> {
        None
    }
    fn service_name(&self) -> Option<String> {
        None
    }
    /// Returns the transport protocol number of a network record, which is
    /// fixed for the kinds that do not store one. `Arp` has none.
    #[must_use]
    fn proto(&self) -> Option<u8> {
        None
    }
    /// Returns where the traffic of a network record was captured.
    #[must_use]
    fn origin(&self) -> Option<&CaptureOrigin> {
        None
    }
    /// Returns the start time of a network record in nanoseconds since the Unix
    /// epoch, 0 when it is unknown.
    #[must_use]
    fn start_time(&self) -> Option<i64> {
        None
    }
    /// Returns the Community ID v1 of a network record for the given seed.
    /// `Arp` has none.
    #[must_use]
    fn community_id(&self, _seed: u16) -> Option<String> {
        None
    }
    /// Returns the frame bytes the originator and the responder of a network
    /// record sent, in that order, when its kind counts them.
    #[must_use]
    fn l2_bytes(&self) -> Option<(u64, u64)> {
        None
    }
}

impl EventFilter for Conn {
    fn data_type(&self) -> String {
        "conn".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.orig_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.resp_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        Some(self.orig_port)
    }
    fn resp_port(&self) -> Option<u16> {
        Some(self.resp_port)
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn proto(&self) -> Option<u8> {
        Some(self.proto)
    }
    fn origin(&self) -> Option<&CaptureOrigin> {
        Some(&self.origin)
    }
    fn start_time(&self) -> Option<i64> {
        Some(self.start_time)
    }
    fn community_id(&self, seed: u16) -> Option<String> {
        CommunityId::community_id(self, seed)
    }
    fn l2_bytes(&self) -> Option<(u64, u64)> {
        Some((self.orig_l2_bytes, self.resp_l2_bytes))
    }
}

impl EventFilter for Dns {
    fn data_type(&self) -> String {
        "dns".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.orig_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.resp_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        Some(self.orig_port)
    }
    fn resp_port(&self) -> Option<u16> {
        Some(self.resp_port)
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn proto(&self) -> Option<u8> {
        Some(self.proto)
    }
    fn origin(&self) -> Option<&CaptureOrigin> {
        Some(&self.origin)
    }
    fn start_time(&self) -> Option<i64> {
        Some(self.start_time)
    }
    fn community_id(&self, seed: u16) -> Option<String> {
        CommunityId::community_id(self, seed)
    }
    fn l2_bytes(&self) -> Option<(u64, u64)> {
        Some((self.orig_l2_bytes, self.resp_l2_bytes))
    }
}

impl EventFilter for MalformedDns {
    fn data_type(&self) -> String {
        "malformed_dns".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.orig_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.resp_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        Some(self.orig_port)
    }
    fn resp_port(&self) -> Option<u16> {
        Some(self.resp_port)
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn proto(&self) -> Option<u8> {
        Some(self.proto)
    }
    fn origin(&self) -> Option<&CaptureOrigin> {
        Some(&self.origin)
    }
    fn start_time(&self) -> Option<i64> {
        Some(self.start_time)
    }
    fn community_id(&self, seed: u16) -> Option<String> {
        CommunityId::community_id(self, seed)
    }
    fn l2_bytes(&self) -> Option<(u64, u64)> {
        Some((self.orig_l2_bytes, self.resp_l2_bytes))
    }
}

impl EventFilter for Http {
    fn data_type(&self) -> String {
        "http".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.orig_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.resp_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        Some(self.orig_port)
    }
    fn resp_port(&self) -> Option<u16> {
        Some(self.resp_port)
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn text(&self) -> Option<String> {
        Some(self.to_string())
    }
    fn proto(&self) -> Option<u8> {
        Some(self.proto)
    }
    fn origin(&self) -> Option<&CaptureOrigin> {
        Some(&self.origin)
    }
    fn start_time(&self) -> Option<i64> {
        Some(self.start_time)
    }
    fn community_id(&self, seed: u16) -> Option<String> {
        CommunityId::community_id(self, seed)
    }
    fn l2_bytes(&self) -> Option<(u64, u64)> {
        Some((self.orig_l2_bytes, self.resp_l2_bytes))
    }
}

impl EventFilter for Rdp {
    fn data_type(&self) -> String {
        "rdp".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.orig_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.resp_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        Some(self.orig_port)
    }
    fn resp_port(&self) -> Option<u16> {
        Some(self.resp_port)
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn proto(&self) -> Option<u8> {
        Some(self.proto)
    }
    fn origin(&self) -> Option<&CaptureOrigin> {
        Some(&self.origin)
    }
    fn start_time(&self) -> Option<i64> {
        Some(self.start_time)
    }
    fn community_id(&self, seed: u16) -> Option<String> {
        CommunityId::community_id(self, seed)
    }
    fn l2_bytes(&self) -> Option<(u64, u64)> {
        Some((self.orig_l2_bytes, self.resp_l2_bytes))
    }
}

impl EventFilter for Smtp {
    fn data_type(&self) -> String {
        "smtp".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.orig_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.resp_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        Some(self.orig_port)
    }
    fn resp_port(&self) -> Option<u16> {
        Some(self.resp_port)
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn proto(&self) -> Option<u8> {
        Some(self.proto)
    }
    fn origin(&self) -> Option<&CaptureOrigin> {
        Some(&self.origin)
    }
    fn start_time(&self) -> Option<i64> {
        Some(self.start_time)
    }
    fn community_id(&self, seed: u16) -> Option<String> {
        CommunityId::community_id(self, seed)
    }
    fn l2_bytes(&self) -> Option<(u64, u64)> {
        Some((self.orig_l2_bytes, self.resp_l2_bytes))
    }
}

impl EventFilter for Ntlm {
    fn data_type(&self) -> String {
        "ntlm".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.orig_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.resp_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        Some(self.orig_port)
    }
    fn resp_port(&self) -> Option<u16> {
        Some(self.resp_port)
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn proto(&self) -> Option<u8> {
        Some(self.proto)
    }
    fn origin(&self) -> Option<&CaptureOrigin> {
        Some(&self.origin)
    }
    fn start_time(&self) -> Option<i64> {
        Some(self.start_time)
    }
    fn community_id(&self, seed: u16) -> Option<String> {
        CommunityId::community_id(self, seed)
    }
    fn l2_bytes(&self) -> Option<(u64, u64)> {
        Some((self.orig_l2_bytes, self.resp_l2_bytes))
    }
}

impl EventFilter for Kerberos {
    fn data_type(&self) -> String {
        "kerberos".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.orig_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.resp_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        Some(self.orig_port)
    }
    fn resp_port(&self) -> Option<u16> {
        Some(self.resp_port)
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn proto(&self) -> Option<u8> {
        Some(self.proto)
    }
    fn origin(&self) -> Option<&CaptureOrigin> {
        Some(&self.origin)
    }
    fn start_time(&self) -> Option<i64> {
        Some(self.start_time)
    }
    fn community_id(&self, seed: u16) -> Option<String> {
        CommunityId::community_id(self, seed)
    }
    fn l2_bytes(&self) -> Option<(u64, u64)> {
        Some((self.orig_l2_bytes, self.resp_l2_bytes))
    }
}

impl EventFilter for Ssh {
    fn data_type(&self) -> String {
        "ssh".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.orig_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.resp_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        Some(self.orig_port)
    }
    fn resp_port(&self) -> Option<u16> {
        Some(self.resp_port)
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn proto(&self) -> Option<u8> {
        Some(self.proto)
    }
    fn origin(&self) -> Option<&CaptureOrigin> {
        Some(&self.origin)
    }
    fn start_time(&self) -> Option<i64> {
        Some(self.start_time)
    }
    fn community_id(&self, seed: u16) -> Option<String> {
        CommunityId::community_id(self, seed)
    }
    fn l2_bytes(&self) -> Option<(u64, u64)> {
        Some((self.orig_l2_bytes, self.resp_l2_bytes))
    }
}

impl EventFilter for DceRpc {
    fn data_type(&self) -> String {
        "dce rpc".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.orig_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.resp_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        Some(self.orig_port)
    }
    fn resp_port(&self) -> Option<u16> {
        Some(self.resp_port)
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn proto(&self) -> Option<u8> {
        Some(self.proto)
    }
    fn origin(&self) -> Option<&CaptureOrigin> {
        Some(&self.origin)
    }
    fn start_time(&self) -> Option<i64> {
        Some(self.start_time)
    }
    fn community_id(&self, seed: u16) -> Option<String> {
        CommunityId::community_id(self, seed)
    }
    fn l2_bytes(&self) -> Option<(u64, u64)> {
        Some((self.orig_l2_bytes, self.resp_l2_bytes))
    }
}

impl EventFilter for Log {
    fn data_type(&self) -> String {
        "log".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        None
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        None
    }
    fn orig_port(&self) -> Option<u16> {
        None
    }
    fn resp_port(&self) -> Option<u16> {
        None
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
}

impl EventFilter for OpLog {
    fn data_type(&self) -> String {
        "oplog".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        None
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        None
    }
    fn orig_port(&self) -> Option<u16> {
        None
    }
    fn resp_port(&self) -> Option<u16> {
        None
    }
    fn log_level(&self) -> Option<String> {
        match self.log_level {
            OpLogLevel::Info => Some("Info".to_string()),
            OpLogLevel::Warn => Some("Warn".to_string()),
            OpLogLevel::Error => Some("Error".to_string()),
        }
    }
    fn log_contents(&self) -> Option<String> {
        Some(self.contents.clone())
    }
    fn service_name(&self) -> Option<String> {
        Some(self.service_name.clone())
    }

    fn sensor(&self) -> Option<String> {
        Some(self.sensor.clone())
    }
}

impl EventFilter for PeriodicTimeSeries {
    fn data_type(&self) -> String {
        "periodic time series".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        None
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        None
    }
    fn orig_port(&self) -> Option<u16> {
        None
    }
    fn resp_port(&self) -> Option<u16> {
        None
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
}

impl EventFilter for Packet {
    fn data_type(&self) -> String {
        "packet".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        None
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        None
    }
    fn orig_port(&self) -> Option<u16> {
        None
    }
    fn resp_port(&self) -> Option<u16> {
        None
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
}

impl EventFilter for Ftp {
    fn data_type(&self) -> String {
        "ftp".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.orig_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.resp_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        Some(self.orig_port)
    }
    fn resp_port(&self) -> Option<u16> {
        Some(self.resp_port)
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn proto(&self) -> Option<u8> {
        Some(self.proto)
    }
    fn origin(&self) -> Option<&CaptureOrigin> {
        Some(&self.origin)
    }
    fn start_time(&self) -> Option<i64> {
        Some(self.start_time)
    }
    fn community_id(&self, seed: u16) -> Option<String> {
        CommunityId::community_id(self, seed)
    }
    fn l2_bytes(&self) -> Option<(u64, u64)> {
        Some((self.orig_l2_bytes, self.resp_l2_bytes))
    }
}

impl EventFilter for Mqtt {
    fn data_type(&self) -> String {
        "mqtt".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.orig_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.resp_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        Some(self.orig_port)
    }
    fn resp_port(&self) -> Option<u16> {
        Some(self.resp_port)
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn proto(&self) -> Option<u8> {
        Some(self.proto)
    }
    fn origin(&self) -> Option<&CaptureOrigin> {
        Some(&self.origin)
    }
    fn start_time(&self) -> Option<i64> {
        Some(self.start_time)
    }
    fn community_id(&self, seed: u16) -> Option<String> {
        CommunityId::community_id(self, seed)
    }
    fn l2_bytes(&self) -> Option<(u64, u64)> {
        Some((self.orig_l2_bytes, self.resp_l2_bytes))
    }
}

impl EventFilter for Ldap {
    fn data_type(&self) -> String {
        "ldap".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.orig_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.resp_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        Some(self.orig_port)
    }
    fn resp_port(&self) -> Option<u16> {
        Some(self.resp_port)
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn proto(&self) -> Option<u8> {
        Some(self.proto)
    }
    fn origin(&self) -> Option<&CaptureOrigin> {
        Some(&self.origin)
    }
    fn start_time(&self) -> Option<i64> {
        Some(self.start_time)
    }
    fn community_id(&self, seed: u16) -> Option<String> {
        CommunityId::community_id(self, seed)
    }
    fn l2_bytes(&self) -> Option<(u64, u64)> {
        Some((self.orig_l2_bytes, self.resp_l2_bytes))
    }
}

impl EventFilter for Tls {
    fn data_type(&self) -> String {
        "tls".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.orig_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.resp_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        Some(self.orig_port)
    }
    fn resp_port(&self) -> Option<u16> {
        Some(self.resp_port)
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn proto(&self) -> Option<u8> {
        Some(self.proto)
    }
    fn origin(&self) -> Option<&CaptureOrigin> {
        Some(&self.origin)
    }
    fn start_time(&self) -> Option<i64> {
        Some(self.start_time)
    }
    fn community_id(&self, seed: u16) -> Option<String> {
        CommunityId::community_id(self, seed)
    }
    fn l2_bytes(&self) -> Option<(u64, u64)> {
        Some((self.orig_l2_bytes, self.resp_l2_bytes))
    }
}

impl EventFilter for Smb {
    fn data_type(&self) -> String {
        "smb".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.orig_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.resp_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        Some(self.orig_port)
    }
    fn resp_port(&self) -> Option<u16> {
        Some(self.resp_port)
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn proto(&self) -> Option<u8> {
        Some(self.proto)
    }
    fn origin(&self) -> Option<&CaptureOrigin> {
        Some(&self.origin)
    }
    fn start_time(&self) -> Option<i64> {
        Some(self.start_time)
    }
    fn community_id(&self, seed: u16) -> Option<String> {
        CommunityId::community_id(self, seed)
    }
    fn l2_bytes(&self) -> Option<(u64, u64)> {
        Some((self.orig_l2_bytes, self.resp_l2_bytes))
    }
}

impl EventFilter for Nfs {
    fn data_type(&self) -> String {
        "nfs".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.orig_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.resp_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        Some(self.orig_port)
    }
    fn resp_port(&self) -> Option<u16> {
        Some(self.resp_port)
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn proto(&self) -> Option<u8> {
        Some(self.proto)
    }
    fn origin(&self) -> Option<&CaptureOrigin> {
        Some(&self.origin)
    }
    fn start_time(&self) -> Option<i64> {
        Some(self.start_time)
    }
    fn community_id(&self, seed: u16) -> Option<String> {
        CommunityId::community_id(self, seed)
    }
    fn l2_bytes(&self) -> Option<(u64, u64)> {
        Some((self.orig_l2_bytes, self.resp_l2_bytes))
    }
}

impl EventFilter for Bootp {
    fn data_type(&self) -> String {
        "bootp".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.orig_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.resp_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        Some(self.orig_port)
    }
    fn resp_port(&self) -> Option<u16> {
        Some(self.resp_port)
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn proto(&self) -> Option<u8> {
        Some(self.proto)
    }
    fn origin(&self) -> Option<&CaptureOrigin> {
        Some(&self.origin)
    }
    fn start_time(&self) -> Option<i64> {
        Some(self.start_time)
    }
    fn community_id(&self, seed: u16) -> Option<String> {
        CommunityId::community_id(self, seed)
    }
    fn l2_bytes(&self) -> Option<(u64, u64)> {
        Some((self.orig_l2_bytes, self.resp_l2_bytes))
    }
}

impl EventFilter for Dhcp {
    fn data_type(&self) -> String {
        "dhcp".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.orig_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.resp_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        Some(self.orig_port)
    }
    fn resp_port(&self) -> Option<u16> {
        Some(self.resp_port)
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn proto(&self) -> Option<u8> {
        Some(self.proto)
    }
    fn origin(&self) -> Option<&CaptureOrigin> {
        Some(&self.origin)
    }
    fn start_time(&self) -> Option<i64> {
        Some(self.start_time)
    }
    fn community_id(&self, seed: u16) -> Option<String> {
        CommunityId::community_id(self, seed)
    }
    fn l2_bytes(&self) -> Option<(u64, u64)> {
        Some((self.orig_l2_bytes, self.resp_l2_bytes))
    }
}

impl EventFilter for TcpSyn {
    fn data_type(&self) -> String {
        "tcp syn".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.orig_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.resp_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        Some(self.orig_port)
    }
    fn resp_port(&self) -> Option<u16> {
        Some(self.resp_port)
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn proto(&self) -> Option<u8> {
        Some(PROTO_TCP)
    }
    fn origin(&self) -> Option<&CaptureOrigin> {
        Some(&self.origin)
    }
    fn start_time(&self) -> Option<i64> {
        Some(self.start_time)
    }
    fn community_id(&self, seed: u16) -> Option<String> {
        CommunityId::community_id(self, seed)
    }
}
impl EventFilter for Mdns {
    fn data_type(&self) -> String {
        "mdns".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.orig_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.resp_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        Some(self.orig_port)
    }
    fn resp_port(&self) -> Option<u16> {
        Some(self.resp_port)
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn proto(&self) -> Option<u8> {
        Some(PROTO_UDP)
    }
    fn origin(&self) -> Option<&CaptureOrigin> {
        Some(&self.origin)
    }
    fn start_time(&self) -> Option<i64> {
        Some(self.start_time)
    }
    fn community_id(&self, seed: u16) -> Option<String> {
        CommunityId::community_id(self, seed)
    }
}
impl EventFilter for Nbns {
    fn data_type(&self) -> String {
        "nbns".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.orig_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.resp_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        Some(self.orig_port)
    }
    fn resp_port(&self) -> Option<u16> {
        Some(self.resp_port)
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn proto(&self) -> Option<u8> {
        Some(PROTO_UDP)
    }
    fn origin(&self) -> Option<&CaptureOrigin> {
        Some(&self.origin)
    }
    fn start_time(&self) -> Option<i64> {
        Some(self.start_time)
    }
    fn community_id(&self, seed: u16) -> Option<String> {
        CommunityId::community_id(self, seed)
    }
}
impl EventFilter for Ssdp {
    fn data_type(&self) -> String {
        "ssdp".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.orig_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.resp_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        Some(self.orig_port)
    }
    fn resp_port(&self) -> Option<u16> {
        Some(self.resp_port)
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn proto(&self) -> Option<u8> {
        Some(PROTO_UDP)
    }
    fn origin(&self) -> Option<&CaptureOrigin> {
        Some(&self.origin)
    }
    fn start_time(&self) -> Option<i64> {
        Some(self.start_time)
    }
    fn community_id(&self, seed: u16) -> Option<String> {
        CommunityId::community_id(self, seed)
    }
}
impl EventFilter for Llmnr {
    fn data_type(&self) -> String {
        "llmnr".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.orig_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.resp_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        Some(self.orig_port)
    }
    fn resp_port(&self) -> Option<u16> {
        Some(self.resp_port)
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn proto(&self) -> Option<u8> {
        Some(PROTO_UDP)
    }
    fn origin(&self) -> Option<&CaptureOrigin> {
        Some(&self.origin)
    }
    fn start_time(&self) -> Option<i64> {
        Some(self.start_time)
    }
    fn community_id(&self, seed: u16) -> Option<String> {
        CommunityId::community_id(self, seed)
    }
}

impl EventFilter for Dhcpv6 {
    fn data_type(&self) -> String {
        "dhcpv6".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.orig_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.resp_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        Some(self.orig_port)
    }
    fn resp_port(&self) -> Option<u16> {
        Some(self.resp_port)
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn proto(&self) -> Option<u8> {
        Some(PROTO_UDP)
    }
    fn origin(&self) -> Option<&CaptureOrigin> {
        Some(&self.origin)
    }
    fn start_time(&self) -> Option<i64> {
        Some(self.start_time)
    }
    fn community_id(&self, seed: u16) -> Option<String> {
        CommunityId::community_id(self, seed)
    }
}

impl EventFilter for Radius {
    fn data_type(&self) -> String {
        "radius".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.orig_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.resp_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        Some(self.orig_port)
    }
    fn resp_port(&self) -> Option<u16> {
        Some(self.resp_port)
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn proto(&self) -> Option<u8> {
        Some(self.proto)
    }
    fn origin(&self) -> Option<&CaptureOrigin> {
        Some(&self.origin)
    }
    fn start_time(&self) -> Option<i64> {
        Some(self.start_time)
    }
    fn community_id(&self, seed: u16) -> Option<String> {
        CommunityId::community_id(self, seed)
    }
    fn l2_bytes(&self) -> Option<(u64, u64)> {
        Some((self.orig_l2_bytes, self.resp_l2_bytes))
    }
}

impl EventFilter for Arp {
    fn data_type(&self) -> String {
        "arp".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.sender_ip)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.target_ip)
    }
    fn orig_port(&self) -> Option<u16> {
        None
    }
    fn resp_port(&self) -> Option<u16> {
        None
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn origin(&self) -> Option<&CaptureOrigin> {
        Some(&self.origin)
    }
    fn start_time(&self) -> Option<i64> {
        Some(self.start_time)
    }
    fn community_id(&self, seed: u16) -> Option<String> {
        CommunityId::community_id(self, seed)
    }
}

impl EventFilter for Ndp {
    fn data_type(&self) -> String {
        "ndp".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.orig_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.resp_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        None
    }
    fn resp_port(&self) -> Option<u16> {
        None
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn proto(&self) -> Option<u8> {
        Some(PROTO_ICMPV6)
    }
    fn origin(&self) -> Option<&CaptureOrigin> {
        Some(&self.origin)
    }
    fn start_time(&self) -> Option<i64> {
        Some(self.start_time)
    }
    fn community_id(&self, seed: u16) -> Option<String> {
        CommunityId::community_id(self, seed)
    }
}

impl EventFilter for Icmp {
    fn data_type(&self) -> String {
        "icmp".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.orig_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.resp_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        None
    }
    fn resp_port(&self) -> Option<u16> {
        None
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn proto(&self) -> Option<u8> {
        Some(self.proto)
    }
    fn origin(&self) -> Option<&CaptureOrigin> {
        Some(&self.origin)
    }
    fn start_time(&self) -> Option<i64> {
        Some(self.start_time)
    }
    fn community_id(&self, seed: u16) -> Option<String> {
        CommunityId::community_id(self, seed)
    }
    fn l2_bytes(&self) -> Option<(u64, u64)> {
        Some((self.orig_l2_bytes, self.resp_l2_bytes))
    }
}

impl EventFilter for Statistics {
    fn data_type(&self) -> String {
        "statistics".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        None
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        None
    }
    fn orig_port(&self) -> Option<u16> {
        None
    }
    fn resp_port(&self) -> Option<u16> {
        None
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
}

impl EventFilter for ProcessCreate {
    fn data_type(&self) -> String {
        "process create".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        None
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        None
    }
    fn orig_port(&self) -> Option<u16> {
        None
    }
    fn resp_port(&self) -> Option<u16> {
        None
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn agent_id(&self) -> Option<String> {
        Some(self.agent_id.clone())
    }
}

impl EventFilter for FileCreationTimeChanged {
    fn data_type(&self) -> String {
        "file creation time changed".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        None
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        None
    }
    fn orig_port(&self) -> Option<u16> {
        None
    }
    fn resp_port(&self) -> Option<u16> {
        None
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn agent_id(&self) -> Option<String> {
        Some(self.agent_id.clone())
    }
}

impl EventFilter for NetworkConnection {
    fn data_type(&self) -> String {
        "network connection".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.source_ip)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.destination_ip)
    }
    fn orig_port(&self) -> Option<u16> {
        Some(self.source_port)
    }
    fn resp_port(&self) -> Option<u16> {
        Some(self.destination_port)
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn agent_id(&self) -> Option<String> {
        Some(self.agent_id.clone())
    }
}

impl EventFilter for ProcessTerminated {
    fn data_type(&self) -> String {
        "process terminated".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        None
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        None
    }
    fn orig_port(&self) -> Option<u16> {
        None
    }
    fn resp_port(&self) -> Option<u16> {
        None
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn agent_id(&self) -> Option<String> {
        Some(self.agent_id.clone())
    }
}

impl EventFilter for ImageLoaded {
    fn data_type(&self) -> String {
        "image loaded".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        None
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        None
    }
    fn orig_port(&self) -> Option<u16> {
        None
    }
    fn resp_port(&self) -> Option<u16> {
        None
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn agent_id(&self) -> Option<String> {
        Some(self.agent_id.clone())
    }
}

impl EventFilter for FileCreate {
    fn data_type(&self) -> String {
        "file create".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        None
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        None
    }
    fn orig_port(&self) -> Option<u16> {
        None
    }
    fn resp_port(&self) -> Option<u16> {
        None
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn agent_id(&self) -> Option<String> {
        Some(self.agent_id.clone())
    }
}

impl EventFilter for RegistryValueSet {
    fn data_type(&self) -> String {
        "registry value set".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        None
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        None
    }
    fn orig_port(&self) -> Option<u16> {
        None
    }
    fn resp_port(&self) -> Option<u16> {
        None
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn agent_id(&self) -> Option<String> {
        Some(self.agent_id.clone())
    }
}

impl EventFilter for RegistryKeyValueRename {
    fn data_type(&self) -> String {
        "registry key value rename".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        None
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        None
    }
    fn orig_port(&self) -> Option<u16> {
        None
    }
    fn resp_port(&self) -> Option<u16> {
        None
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn agent_id(&self) -> Option<String> {
        Some(self.agent_id.clone())
    }
}

impl EventFilter for FileCreateStreamHash {
    fn data_type(&self) -> String {
        "file create stream hash".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        None
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        None
    }
    fn orig_port(&self) -> Option<u16> {
        None
    }
    fn resp_port(&self) -> Option<u16> {
        None
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn agent_id(&self) -> Option<String> {
        Some(self.agent_id.clone())
    }
}

impl EventFilter for PipeEvent {
    fn data_type(&self) -> String {
        "pipe event".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        None
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        None
    }
    fn orig_port(&self) -> Option<u16> {
        None
    }
    fn resp_port(&self) -> Option<u16> {
        None
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn agent_id(&self) -> Option<String> {
        Some(self.agent_id.clone())
    }
}

impl EventFilter for DnsEvent {
    fn data_type(&self) -> String {
        "dns event".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        None
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        None
    }
    fn orig_port(&self) -> Option<u16> {
        None
    }
    fn resp_port(&self) -> Option<u16> {
        None
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn agent_id(&self) -> Option<String> {
        Some(self.agent_id.clone())
    }
}

impl EventFilter for FileDelete {
    fn data_type(&self) -> String {
        "file delete".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        None
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        None
    }
    fn orig_port(&self) -> Option<u16> {
        None
    }
    fn resp_port(&self) -> Option<u16> {
        None
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn agent_id(&self) -> Option<String> {
        Some(self.agent_id.clone())
    }
}

impl EventFilter for ProcessTampering {
    fn data_type(&self) -> String {
        "process tampering".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        None
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        None
    }
    fn orig_port(&self) -> Option<u16> {
        None
    }
    fn resp_port(&self) -> Option<u16> {
        None
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn agent_id(&self) -> Option<String> {
        Some(self.agent_id.clone())
    }
}

impl EventFilter for FileDeleteDetected {
    fn data_type(&self) -> String {
        "file delete detected".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        None
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        None
    }
    fn orig_port(&self) -> Option<u16> {
        None
    }
    fn resp_port(&self) -> Option<u16> {
        None
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
    fn agent_id(&self) -> Option<String> {
        Some(self.agent_id.clone())
    }
}

impl EventFilter for Netflow5 {
    fn data_type(&self) -> String {
        "netflow v5".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.src_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.dst_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        Some(self.src_port)
    }
    fn resp_port(&self) -> Option<u16> {
        Some(self.dst_port)
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
}

impl EventFilter for Netflow9 {
    fn data_type(&self) -> String {
        "netflow v9".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        Some(self.orig_addr)
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        Some(self.resp_addr)
    }
    fn orig_port(&self) -> Option<u16> {
        Some(self.orig_port)
    }
    fn resp_port(&self) -> Option<u16> {
        Some(self.resp_port)
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        Some(self.contents.clone())
    }
}

impl EventFilter for SecuLog {
    fn data_type(&self) -> String {
        "security log".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        self.orig_addr
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        self.resp_addr
    }
    fn orig_port(&self) -> Option<u16> {
        self.orig_port
    }
    fn resp_port(&self) -> Option<u16> {
        self.resp_port
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        Some(self.contents.clone())
    }
}

/// Implements `EventFilter` for a Sysmon kind that carries no address, port,
/// log level or contents and is filtered by its agent ID.
macro_rules! impl_sysmon_agent_event_filter {
    ($($ty:ty => $data_type:literal),* $(,)?) => {
        $(
            impl EventFilter for $ty {
                fn data_type(&self) -> String {
                    $data_type.to_string()
                }
                fn orig_addr(&self) -> Option<IpAddr> {
                    None
                }
                fn resp_addr(&self) -> Option<IpAddr> {
                    None
                }
                fn orig_port(&self) -> Option<u16> {
                    None
                }
                fn resp_port(&self) -> Option<u16> {
                    None
                }
                fn log_level(&self) -> Option<String> {
                    None
                }
                fn log_contents(&self) -> Option<String> {
                    None
                }
                fn agent_id(&self) -> Option<String> {
                    Some(self.agent_id.clone())
                }
            }
        )*
    };
}

impl_sysmon_agent_event_filter!(
    DriverLoad => "driver load",
    SysmonServiceStateChange => "sysmon service state change",
    SysmonConfigChange => "sysmon config change",
    SysmonError => "sysmon error",
    CreateRemoteThread => "create remote thread",
    RawAccessRead => "raw access read",
    ProcessAccess => "process access",
    RegistryObjectAddDel => "registry object add del",
);

/// Implements `EventFilter` for an endpoint log kind, which carries no
/// address, port, log level, contents or agent ID.
macro_rules! impl_endpoint_log_event_filter {
    ($($ty:ty => $data_type:literal $(, $accessor:ident)?);* $(;)?) => {
        $(
            impl EventFilter for $ty {
                $(fn $accessor(&self) -> Option<&$ty> { Some(self) })?
                fn data_type(&self) -> String {
                    $data_type.to_string()
                }
                fn orig_addr(&self) -> Option<IpAddr> {
                    None
                }
                fn resp_addr(&self) -> Option<IpAddr> {
                    None
                }
                fn orig_port(&self) -> Option<u16> {
                    None
                }
                fn resp_port(&self) -> Option<u16> {
                    None
                }
                fn log_level(&self) -> Option<String> {
                    None
                }
                fn log_contents(&self) -> Option<String> {
                    None
                }
            }
        )*
    };
}

impl_endpoint_log_event_filter!(
    WindowsEventLog => "endpoint windows event log", windows_event_log;
    Journald => "endpoint journald";
    Auditd => "endpoint auditd";
    giganto_client::ingest::endpoint_verdict::EndpointVerdict => "endpoint verdict";
    Amsi => "endpoint amsi", amsi;
    Etw => "endpoint etw", etw;
    MacosProcessExec => "endpoint macos process exec", macos_process_exec;
    MacosProcessExit => "endpoint macos process exit", macos_process_exit;
    MacosFile => "endpoint macos file", macos_file;
    MacosNetwork => "endpoint macos network", macos_network;
    MacosEvent => "endpoint macos event", macos_event;
);

impl EventFilter for HostState {
    fn host_state(&self) -> Option<&HostState> {
        Some(self)
    }
    fn data_type(&self) -> String {
        "endpoint host state".to_string()
    }
    fn orig_addr(&self) -> Option<IpAddr> {
        None
    }
    fn resp_addr(&self) -> Option<IpAddr> {
        None
    }
    fn orig_port(&self) -> Option<u16> {
        None
    }
    fn resp_port(&self) -> Option<u16> {
        None
    }
    fn log_level(&self) -> Option<String> {
        None
    }
    fn log_contents(&self) -> Option<String> {
        None
    }
}
