//! Reading network records under a caller's limit on how many are scanned.
//!
//! The records of a query are read one at a time in the order of the query, and
//! each of them counts, whether it matches, misses a condition or cannot be
//! decoded. The conditions are therefore applied after the kinds are merged,
//! so that a query that stops has checked every record of every kind up to one
//! position.

use std::{iter::Peekable, num::NonZeroUsize};

use async_graphql::{
    OutputType, Result, SimpleObject,
    connection::{Connection, Edge, query},
};
use base64::Engine;
use serde::de::DeserializeOwned;

use super::{
    NetworkEventKind, NetworkRawEvents, get_network_filtered_iter, merged_read_error,
    network_cursor,
};
use crate::{
    comm::ingest::implement::EventFilter,
    datetime::DateTime,
    graphql::{
        FromKeyValue, MAXIMUM_PAGE_SIZE, NetworkFilter, base64_engine, get_filtered_iter,
        get_time_from_key, load_connection,
    },
    storage::{Database, FilteredIter, RawEventStore},
};

/// Where a query with a scan limit stopped.
#[derive(SimpleObject, Debug, Default)]
pub(super) struct ScanFields {
    /// Cursor of the last record scanned when the query stopped at `scanLimit`,
    /// otherwise `null`. Pass it to `after`, or to `before` when scanning
    /// backward, to go on with the next record.
    pub(super) scan_cursor: Option<String>,
    /// Storage-key time of the last record scanned when the query stopped at
    /// `scanLimit`, otherwise `null`.
    pub(super) scanned_to: Option<DateTime>,
}

/// Reads a `scanLimit` argument.
///
/// # Errors
///
/// Returns an error if the limit is below 1.
pub(super) fn parse_scan_limit(scan_limit: i32) -> Result<NonZeroUsize> {
    usize::try_from(scan_limit)
        .ok()
        .and_then(NonZeroUsize::new)
        .ok_or_else(|| "scanLimit must be at least 1".into())
}

/// Turns the connection of a query without a limit into one that says so.
pub(super) fn without_scan_limit<N: OutputType>(
    connection: Connection<String, N>,
) -> Connection<String, N, ScanFields> {
    let mut unlimited = Connection::with_additional_fields(
        connection.has_previous_page,
        connection.has_next_page,
        ScanFields::default(),
    );
    unlimited.edges = connection.edges;
    unlimited
}

/// Returns a page of one kind's records, scanning at most `scan_limit` of them.
pub(super) async fn handle_paged_network_events<N, T>(
    store: RawEventStore<'_, T>,
    filter: NetworkFilter,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
    scan_limit: Option<i32>,
) -> Result<Connection<String, N, ScanFields>>
where
    N: FromKeyValue<T> + OutputType,
    T: DeserializeOwned + EventFilter,
{
    let scan_limit = scan_limit.map(parse_scan_limit).transpose()?;
    query(
        after,
        before,
        first,
        last,
        |after, before, first, last| async move {
            let Some(scan_limit) = scan_limit else {
                return load_connection::<N, T>(&store, &filter, after, before, first, last)
                    .map(without_scan_limit);
            };
            let is_forward = before.is_none() && last.is_none();
            let (iter, _, size) = get_filtered_iter(
                &store,
                &filter,
                after.as_deref(),
                before.as_deref(),
                first,
                last,
                false,
            )?;
            let records = scanned_records(iter, None, |node: N| node);
            scan_connection(records, size, scan_limit, is_forward)
        },
    )
    .await
}

/// The place of a record in the scan order of a query.
struct Position {
    key: Box<[u8]>,
    time: DateTime,
    /// The kind, in the query that merges all kinds.
    kind: Option<NetworkEventKind>,
}

impl Position {
    /// Returns the cursor in the form of the query's own cursors.
    fn cursor(&self) -> String {
        self.kind.map_or_else(
            || base64_engine.encode(&self.key),
            |kind| network_cursor(&self.key, kind),
        )
    }
}

/// A record that was read, with its node only if it matches.
struct ScannedRecord<N> {
    position: Position,
    node: Option<N>,
}

/// Returns every record `iter` reads, those that do not match included.
fn scanned_records<'db, T, N, U>(
    mut iter: FilteredIter<'db, T>,
    kind: Option<NetworkEventKind>,
    into_node: fn(N) -> U,
) -> impl Iterator<Item = Result<ScannedRecord<U>>> + 'db + use<'db, T, N, U>
where
    N: FromKeyValue<T> + 'db,
    T: DeserializeOwned + EventFilter + 'db,
    U: 'db,
{
    std::iter::from_fn(move || iter.scan_next()).map(move |item| {
        let (key, record) = item.map_err(|error| merged_read_error(&error))?;
        let time = get_time_from_key(&key)?;
        let node = record
            .map(|record| N::from_key_value(&key, record))
            .transpose()?
            .map(into_node);
        Ok(ScannedRecord {
            position: Position { key, time, kind },
            node,
        })
    })
}

/// Collects a page of at most `size` matching records from `records`, which
/// are in scan order, scanning at most `scan_limit` of them.
///
/// The scan ends when the page is full and one more match is found, when no
/// record is left, or at the limit if a record is left after it.
fn scan_connection<N: OutputType>(
    records: impl Iterator<Item = Result<ScannedRecord<N>>>,
    size: usize,
    scan_limit: NonZeroUsize,
    is_forward: bool,
) -> Result<Connection<String, N, ScanFields>> {
    let mut edges = Vec::new();
    let mut fields = ScanFields::default();
    let mut has_more = false;
    let mut last_scanned: Option<Position> = None;
    for (scanned, record) in records.enumerate() {
        let ScannedRecord { position, node } = record?;
        if scanned == scan_limit.get() {
            // This record is not scanned; it only shows that one is left.
            has_more = true;
            if let Some(last) = last_scanned {
                fields = ScanFields {
                    scan_cursor: Some(last.cursor()),
                    scanned_to: Some(last.time),
                };
            }
            break;
        }
        if let Some(node) = node {
            if edges.len() == size {
                has_more = true;
                break;
            }
            edges.push(Edge::new(position.cursor(), node));
        }
        last_scanned = Some(position);
    }
    let (has_previous_page, has_next_page) = if is_forward {
        (false, has_more)
    } else {
        edges.reverse();
        (has_more, false)
    };
    let mut connection =
        Connection::with_additional_fields(has_previous_page, has_next_page, fields);
    connection.edges = edges;
    Ok(connection)
}

type NetworkScanSource<'db> =
    Peekable<Box<dyn Iterator<Item = Result<ScannedRecord<NetworkRawEvents>>> + 'db>>;

/// The records of all kinds in the order of the merged query: by time, then by
/// kind number, or the reverse of that.
struct MergedScan<'db> {
    sources: Vec<NetworkScanSource<'db>>,
    is_forward: bool,
}

impl Iterator for MergedScan<'_> {
    type Item = Result<ScannedRecord<NetworkRawEvents>>;

    fn next(&mut self) -> Option<Self::Item> {
        let mut selected = None;
        for source in &mut self.sources {
            let order = match source.peek() {
                Some(Ok(record)) => (record.position.time, record.position.kind),
                // Which record comes next is unknown if one cannot be read.
                Some(Err(_)) => return source.next(),
                None => continue,
            };
            let precedes = selected.as_ref().is_none_or(|(selected, _)| {
                if self.is_forward {
                    order < *selected
                } else {
                    order > *selected
                }
            });
            if precedes {
                selected = Some((order, source));
            }
        }
        selected?.1.next()
    }
}

/// The arguments that select the records `networkRawEvents` scans.
pub(super) struct NetworkScanSources<'a> {
    pub(super) filter: &'a NetworkFilter,
    pub(super) after: Option<&'a str>,
    pub(super) before: Option<&'a str>,
    pub(super) first: Option<usize>,
    pub(super) last: Option<usize>,
}

impl<'a> NetworkScanSources<'a> {
    /// Returns a page of the records of all kinds, scanning at most
    /// `scan_limit` of them.
    ///
    /// # Errors
    ///
    /// Returns an error if a cursor or the time range is invalid, or if a store
    /// cannot be read.
    pub(super) fn connection(
        &self,
        db: &'a Database,
        scan_limit: NonZeroUsize,
    ) -> Result<Connection<String, NetworkRawEvents, ScanFields>> {
        use NetworkEventKind as Kind;
        use NetworkRawEvents as Event;

        let mut sources = Vec::new();
        macro_rules! add_sources {
            ($($store:ident, $kind:ident, $event:ident;)+) => {$(
                sources.push(self.source(&db.$store()?, Kind::$kind, Event::$event)?);
            )+};
        }
        add_sources!(
            conn_store, Conn, ConnRawEvent;
            dns_store, Dns, DnsRawEvent;
            malformed_dns_store, MalformedDns, MalformedDnsRawEvent;
            http_store, Http, HttpRawEvent;
            rdp_store, Rdp, RdpRawEvent;
            ntlm_store, Ntlm, NtlmRawEvent;
            kerberos_store, Kerberos, KerberosRawEvent;
            ssh_store, Ssh, SshRawEvent;
            dce_rpc_store, DceRpc, DceRpcRawEvent;
            ftp_store, Ftp, FtpRawEvent;
            mqtt_store, Mqtt, MqttRawEvent;
            ldap_store, Ldap, LdapRawEvent;
            tls_store, Tls, TlsRawEvent;
            smb_store, Smb, SmbRawEvent;
            nfs_store, Nfs, NfsRawEvent;
            smtp_store, Smtp, SmtpRawEvent;
            bootp_store, Bootp, BootpRawEvent;
            dhcp_store, Dhcp, DhcpRawEvent;
            arp_store, Arp, ArpRawEvent;
            tcp_syn_store, TcpSyn, TcpSynRawEvent;
            dhcpv6_store, Dhcpv6, Dhcpv6RawEvent;
            radius_store, Radius, RadiusRawEvent;
            icmp_store, Icmp, IcmpRawEvent;
            mdns_store, Mdns, MdnsRawEvent;
            llmnr_store, Llmnr, LlmnrRawEvent;
            nbns_store, Nbns, NbnsRawEvent;
            ssdp_store, Ssdp, SsdpRawEvent;
            ndp_store, Ndp, NdpRawEvent;
        );
        // The sources have refused the arguments that cannot be combined.
        let size = self
            .first
            .or(self.last)
            .unwrap_or(MAXIMUM_PAGE_SIZE)
            .min(MAXIMUM_PAGE_SIZE);
        let is_forward = self.before.is_none() && self.last.is_none();
        let records = MergedScan {
            sources,
            is_forward,
        };
        scan_connection(records, size, scan_limit, is_forward)
    }

    /// Returns the records of one kind in scan order.
    fn source<T, N>(
        &self,
        store: &RawEventStore<'a, T>,
        kind: NetworkEventKind,
        into_event: fn(N) -> NetworkRawEvents,
    ) -> Result<NetworkScanSource<'a>>
    where
        N: FromKeyValue<T> + 'a,
        T: DeserializeOwned + EventFilter + 'a,
    {
        let (iter, _) = get_network_filtered_iter(
            store,
            self.filter,
            self.after,
            self.before,
            self.first,
            self.last,
            kind,
        )?;
        let records: Box<dyn Iterator<Item = _> + 'a> =
            Box::new(scanned_records(iter, Some(kind), into_event));
        Ok(records.peekable())
    }
}
