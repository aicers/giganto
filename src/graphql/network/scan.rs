//! Reading network records under a caller's limit on how many are scanned.
//!
//! The records of a query are read one at a time in the order of the query, and
//! each of them counts, whether it matches, misses a condition or cannot be
//! decoded. The kinds are therefore merged by the keys of their records, and
//! only a record that is selected and counted is decoded and checked. A query
//! that stops has checked every record of every kind up to one position, and
//! none beyond it.

use std::num::NonZeroUsize;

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
use crate::storage::read::read_step;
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
    N: FromKeyValue<T> + OutputType + 'static,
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
                    .await
                    .map(without_scan_limit);
            };
            let is_forward = before.is_none() && last.is_none();
            let (iter, _, size) = read_step(|| {
                get_filtered_iter(
                    &store,
                    &filter,
                    after.as_deref(),
                    before.as_deref(),
                    first,
                    last,
                    false,
                )
            })
            .await?;
            let sources = vec![KindSource::boxed(iter, None, |node: N| node)];
            MergedScan {
                sources,
                is_forward,
            }
            .connection(size, scan_limit)
            .await
        },
    )
    .await
}

/// The place of a record in the scan order of a query.
pub(super) struct Position {
    key: Box<[u8]>,
    pub(super) time: DateTime,
    /// The kind, in the query that merges all kinds.
    pub(super) kind: Option<NetworkEventKind>,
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

/// The records of one kind in scan order, whatever type they are stored as.
pub(super) trait ScanSource<N>: Send {
    /// Returns the position of the next record, which is read but neither
    /// decoded nor checked.
    fn peek(&mut self) -> Result<Option<&Position>>;

    /// Returns whether the next merge position still needs a store read.
    fn needs_read(&self) -> bool;

    /// Moves past the next record and checks it. Returns its position, and its
    /// node only if it matches.
    fn scan(&mut self) -> Result<Option<(Position, Option<N>)>>;
}

/// The records `iter` reads, as nodes of type `U`.
struct KindSource<'db, T, N, U> {
    iter: FilteredIter<'db, T>,
    kind: Option<NetworkEventKind>,
    into_node: fn(N) -> U,
    /// The next record and its undecoded value, once it was peeked at.
    peeked: Option<(Position, Box<[u8]>)>,
    exhausted: bool,
}

impl<'db, T, N, U> KindSource<'db, T, N, U>
where
    N: FromKeyValue<T> + 'db,
    T: DeserializeOwned + EventFilter + 'db,
    U: 'db,
{
    fn boxed(
        iter: FilteredIter<'db, T>,
        kind: Option<NetworkEventKind>,
        into_node: fn(N) -> U,
    ) -> Box<dyn ScanSource<U> + 'db> {
        Box::new(Self {
            iter,
            kind,
            into_node,
            peeked: None,
            exhausted: false,
        })
    }
}

impl<T, N, U> ScanSource<U> for KindSource<'_, T, N, U>
where
    N: FromKeyValue<T>,
    T: DeserializeOwned + EventFilter,
{
    fn peek(&mut self) -> Result<Option<&Position>> {
        if self.peeked.is_none() && !self.exhausted {
            if let Some(item) = self.iter.read_next() {
                let (key, value) = item.map_err(|error| merged_read_error(&error))?;
                if self.iter.valid_key(&key) {
                    let time = get_time_from_key(&key)?;
                    self.peeked = Some((
                        Position {
                            key,
                            time,
                            kind: self.kind,
                        },
                        value,
                    ));
                }
            } else {
                self.exhausted = true;
            }
        }

        Ok(self.peeked.as_ref().map(|(position, _)| position))
    }

    fn needs_read(&self) -> bool {
        self.peeked.is_none() && !self.exhausted
    }

    fn scan(&mut self) -> Result<Option<(Position, Option<U>)>> {
        self.peek()?;
        let Some((position, value)) = self.peeked.take() else {
            return Ok(None);
        };
        let node = self
            .iter
            .check(&position.key, &value)
            .map(|record| N::from_key_value(&position.key, record))
            .transpose()?
            .map(self.into_node);
        Ok(Some((position, node)))
    }
}

/// The records of all `sources` in the order of the query: by time, then by
/// kind number, or the reverse of that.
pub(super) struct MergedScan<'db, N> {
    sources: Vec<Box<dyn ScanSource<N> + 'db>>,
    is_forward: bool,
}

impl<'db, N: OutputType> MergedScan<'db, N> {
    /// Returns the source of the next record, or `None` if no record is left.
    ///
    /// # Errors
    ///
    /// Returns an error if any source cannot be read, as it is then unknown
    /// which record comes next.
    pub(super) async fn next_source(&mut self) -> Result<Option<&mut (dyn ScanSource<N> + 'db)>> {
        let mut selected = None;
        for source in &mut self.sources {
            // A malformed key used a raw step but has no merge position.
            while source.needs_read() {
                read_step(|| source.peek().map(|_| ())).await?;
            }
            let Some(position) = source.peek()? else {
                continue;
            };
            let order = (position.time, position.kind);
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
        Ok(selected.map(|(_, source)| source.as_mut()))
    }

    /// Collects a page of at most `size` matching records, scanning at most
    /// `scan_limit` records.
    ///
    /// The scan ends when the page is full and one more match is found, when no
    /// record is left, or at the limit if a record is left after it.
    async fn connection(
        mut self,
        size: usize,
        scan_limit: NonZeroUsize,
    ) -> Result<Connection<String, N, ScanFields>> {
        let mut edges = Vec::new();
        let mut fields = ScanFields::default();
        let mut has_more = false;
        let mut last_scanned: Option<Position> = None;
        let mut scanned = 0;
        while let Some(source) = self.next_source().await? {
            if scanned == scan_limit.get() {
                // The next record is not scanned; it only shows that one is left.
                has_more = true;
                if let Some(last) = last_scanned {
                    fields = ScanFields {
                        scan_cursor: Some(last.cursor()),
                        scanned_to: Some(last.time),
                    };
                }
                break;
            }
            let Some((position, node)) = source.scan()? else {
                break;
            };
            scanned += 1;
            if let Some(node) = node {
                if edges.len() == size {
                    has_more = true;
                    break;
                }
                edges.push(Edge::new(position.cursor(), node));
            }
            last_scanned = Some(position);
        }
        let (has_previous_page, has_next_page) = if self.is_forward {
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
    pub(super) async fn connection(
        &self,
        db: &'a Database,
        scan_limit: NonZeroUsize,
    ) -> Result<Connection<String, NetworkRawEvents, ScanFields>> {
        // Merging the sources refuses the arguments that cannot be combined.
        let scan = read_step(|| self.merged(db)).await?;
        let size = self
            .first
            .or(self.last)
            .unwrap_or(MAXIMUM_PAGE_SIZE)
            .min(MAXIMUM_PAGE_SIZE);
        scan.connection(size, scan_limit).await
    }

    /// Returns the records of all kinds in scan order.
    ///
    /// # Errors
    ///
    /// Returns an error if a cursor or the time range is invalid, or if a store
    /// cannot be opened.
    pub(super) fn merged(&self, db: &'a Database) -> Result<MergedScan<'a, NetworkRawEvents>> {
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
        Ok(MergedScan {
            sources,
            is_forward: self.before.is_none() && self.last.is_none(),
        })
    }

    /// Returns the records of one kind in scan order.
    fn source<T, N>(
        &self,
        store: &RawEventStore<'a, T>,
        kind: NetworkEventKind,
        into_event: fn(N) -> NetworkRawEvents,
    ) -> Result<Box<dyn ScanSource<NetworkRawEvents> + 'a>>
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
        Ok(KindSource::boxed(iter, Some(kind), into_event))
    }
}
