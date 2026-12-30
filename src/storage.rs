//! Raw event storage based on RocksDB.

mod decode;
pub mod deletion_coordination;
pub(crate) mod endpoint;
mod migration;
mod packet_sources;
pub(crate) mod read;
#[cfg(test)]
mod read_gate;
pub(crate) mod sensor_periods;

use std::{
    collections::HashSet,
    hash::{BuildHasher, RandomState},
    marker::PhantomData,
    ops::Deref,
    path::{Path, PathBuf},
    ptr,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
pub(crate) use decode::decode_record;
pub use giganto_client::ingest::network::{Conn, Http, Ntlm, Smtp, Ssh, Tls};
use giganto_client::ingest::{
    Packet,
    host_state::HostState,
    log::{Amsi, Auditd, Etw, Journald, Log, OpLog, SecuLog, WindowsEventLog},
    macos::{MacosEvent, MacosFile, MacosNetwork, MacosProcessExec, MacosProcessExit},
    netflow::{Netflow5, Netflow9},
    network::{
        Arp, Bootp, DceRpc, Dhcp, Dhcpv6, Dns, Ftp, Icmp, Kerberos, Ldap, Llmnr,
        MalformedDns as ClientMalformedDns, Mdns, Mqtt, Nbns, Ndp, Nfs, Radius, Rdp, Smb, Ssdp,
        TcpSyn,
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
#[cfg(test)]
pub(crate) use migration::COMPATIBLE_VERSION_REQ;
pub use migration::migrate_data_dir;
pub use rocksdb::Direction;
#[cfg(feature = "storage_diagnostics")]
use rocksdb::properties;
use rocksdb::{
    ColumnFamily, ColumnFamilyDescriptor, DB, DBIteratorWithThreadMode, Options, ReadOptions,
    Snapshot, WriteBatch,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::{select, sync::Mutex, task::JoinHandle, time};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use self::deletion_coordination::CustomerDeletionCoordinator;
use crate::datetime::DateTime;
use crate::{
    comm::ingest::implement::EventFilter,
    graphql::{RawEventFilter, TIMESTAMP_SIZE},
};

pub(crate) const RAW_DATA_COLUMN_FAMILY_NAMES: [&str; 70] = [
    "conn",
    "dns",
    "malformed_dns",
    "log",
    "http",
    "rdp",
    "periodic time series",
    "smtp",
    "ntlm",
    "kerberos",
    "ssh",
    "dce rpc",
    "statistics",
    "oplog",
    "packet",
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
    "process create",
    "file create time",
    "network connect",
    "process terminate",
    "image load",
    "file create",
    "registry value set",
    "registry key rename",
    "file create stream hash",
    "pipe event",
    "dns query",
    "file delete",
    "process tamper",
    "file delete detected",
    "netflow5",
    "netflow9",
    "seculog",
    "sysmon service state change",
    "sysmon config change",
    "sysmon error",
    "driver load",
    "create remote thread",
    "raw access read",
    "process access",
    "registry object add del",
    "endpoint windows event log",
    "endpoint journald",
    "endpoint auditd",
    "arp",
    "tcp syn",
    "dhcpv6",
    "mdns",
    "llmnr",
    "nbns",
    "ssdp",
    "ndp",
    "endpoint host state",
    "endpoint amsi",
    "endpoint verdict",
    "endpoint etw",
    "endpoint macos process exec",
    "endpoint macos process exit",
    "endpoint macos file",
    "endpoint macos network",
    "endpoint macos event",
];
/// The column family naming every sensor whose events are stored, with the
/// time it was last active; retention walks these names.
pub(crate) const SENSORS_CF: &str = "sensors";
const META_DATA_COLUMN_FAMILY_NAMES: [&str; 2] = [SENSORS_CF, packet_sources::PACKET_SOURCES_CF];
const CUSTOMER_DELETION_JOBS_CF: &str = "customer deletion jobs";
/// The column family holding periodic time series, keyed by series ID and
/// window start rather than by sensor.
///
/// A series ID is the time-series-generation-policy ID `P` for a policy that
/// does not group, or `P/<IP>` for one that groups by IP. Reads, deletions and
/// probes by policy ID therefore cover the keys of `P` and of every `P/...`.
pub(crate) const PERIODIC_TIME_SERIES_CF: &str = "periodic time series";
/// The byte between a time-series-generation-policy ID and the IP in the
/// series ID of a policy that groups by IP.
const SERIES_ID_GROUP_SEPARATOR: u8 = b'/';

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CustomerDataDeletionStatus {
    InProgress,
    Succeeded,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomerDataDeletion {
    pub service_fqdn_list: Vec<String>,
    pub requested_at: i64,
    pub status: CustomerDataDeletionStatus,
    pub completed_at: Option<i64>,
    pub error: Option<String>,
    /// The time-series-generation-policy IDs whose periodic time series the
    /// job deletes.
    ///
    /// The field is the last one of the stored layout. Moving it changes the
    /// stored format of every job.
    pub periodic_time_series_ids: Vec<String>,
}

/// Returns the key range `[prefix 0x00, prefix 0x01)`, which holds every key
/// whose first component, before the `0x00` separator, is exactly `prefix`.
fn key_prefix_range(prefix: &str) -> (Vec<u8>, Vec<u8>) {
    let mut from = Vec::with_capacity(prefix.len() + 1);
    from.extend_from_slice(prefix.as_bytes());
    from.push(0x00);
    let mut to = Vec::with_capacity(prefix.len() + 1);
    to.extend_from_slice(prefix.as_bytes());
    to.push(0x01);
    (from, to)
}

/// Returns the two key ranges that hold the periodic time series of the
/// time-series-generation-policy `policy_id`: `[P 0x00, P 0x01)`, the keys of
/// the series `P` itself, and `[P /, P 0)`, the keys of every series `P/...`.
///
/// `0` is the byte after `/`, so the second range holds exactly the keys that
/// start with `P/`. Neither range reaches a key of another policy: `P0/...`
/// starts with `P0`, and a policy ID contains neither `/` nor `0x00`.
fn policy_series_key_ranges(policy_id: &str) -> [(Vec<u8>, Vec<u8>); 2] {
    let grouped = |last: u8| {
        let mut key = Vec::with_capacity(policy_id.len() + 1);
        key.extend_from_slice(policy_id.as_bytes());
        key.push(last);
        key
    };
    [
        key_prefix_range(policy_id),
        (
            grouped(SERIES_ID_GROUP_SEPARATOR),
            grouped(SERIES_ID_GROUP_SEPARATOR + 1),
        ),
    ]
}

/// Returns the first component of a store key, the part before its first
/// `0x00`, or `None` if the key has no `0x00`.
fn key_first_component(key: &[u8]) -> Option<&[u8]> {
    key.iter()
        .position(|&b| b == 0x00)
        .and_then(|len| key.get(..len))
}

// Not a `sensor`+`time` event.
const NON_STANDARD_CFS: [&str; 3] = ["log", "statistics", "seculog"];
const USAGE_THRESHOLD: u64 = 95;
const USAGE_LOW: u64 = 85;
/// How many timestamps, starting at the received one, `append_unique` looks
/// at for one event before giving up on it.
pub(crate) const APPEND_UNIQUE_MAX_PROBES: i64 = 65_536;
const APPEND_UNIQUE_LOCK_COUNT: usize = 64;

/// The locks that serialize `append_unique`'s lookups and write.
///
/// One array for the whole process: every ingest stream gets its own
/// `RawEventStore`, so locks held per store would serialize nothing between
/// two streams writing the same keys.
static APPEND_UNIQUE_LOCKS: [Mutex<()>; APPEND_UNIQUE_LOCK_COUNT] =
    [const { Mutex::const_new(()) }; APPEND_UNIQUE_LOCK_COUNT];
/// Picks the lock in `APPEND_UNIQUE_LOCKS`. Seeded randomly, so a sender
/// cannot choose sensor or kind names that crowd onto one lock.
static APPEND_UNIQUE_LOCK_HASHER: LazyLock<RandomState> = LazyLock::new(RandomState::new);

pub struct RetentionStores<'db, T> {
    pub standard_cfs: Vec<RawEventStore<'db, T>>,
    pub non_standard_cfs: Vec<RawEventStore<'db, T>>,
    pub periodic_time_series: RawEventStore<'db, ()>,
    pub op_log_cf: RawEventStore<'db, OpLog>,
}

impl<'db, T> RetentionStores<'db, T> {
    fn new(db: &'db Database) -> Result<Self> {
        Ok(RetentionStores {
            standard_cfs: Vec::new(),
            non_standard_cfs: Vec::new(),
            periodic_time_series: RawEventStore::new(
                db,
                db.get_cf_handle(PERIODIC_TIME_SERIES_CF)?,
                db.append_unique_max_probes,
            ),
            op_log_cf: db.op_log_store()?,
        })
    }
}

#[cfg(feature = "storage_diagnostics")]
pub struct CfProperties {
    pub estimate_live_data_size: u64,
    pub estimate_num_keys: u64,
    pub stats: String,
}

pub struct DbOptions {
    max_open_files: i32,
    max_mb_of_level_base: u64,
    num_of_thread: i32,
    max_subcompactions: u32,
    compression: bool,
}

impl Default for DbOptions {
    fn default() -> Self {
        Self {
            max_open_files: 8000,
            max_mb_of_level_base: 512,
            num_of_thread: 8,
            max_subcompactions: 2,
            compression: true,
        }
    }
}

impl DbOptions {
    pub fn new(
        max_open_files: i32,
        max_mb_of_level_base: u64,
        num_of_thread: i32,
        max_subcompactions: u32,
        compression: bool,
    ) -> Self {
        DbOptions {
            max_open_files,
            max_mb_of_level_base,
            num_of_thread,
            max_subcompactions,
            compression,
        }
    }
}

#[derive(Clone)]
pub struct Database {
    db: Arc<DB>,
    append_unique_max_probes: i64,
    /// Makes `replace_endpoint_entry_id` fail, writing nothing, while set;
    /// shared by every clone.
    #[cfg(test)]
    entry_id_write_fault: Arc<AtomicBool>,
    #[cfg(test)]
    packet_sources_write_fault: Arc<AtomicBool>,
    #[cfg(test)]
    packet_sources_write_panic: Arc<AtomicBool>,
    #[cfg(test)]
    read_gates: Arc<read_gate::ReadGates>,
}

impl Database {
    /// Returns the directory holding the database.
    pub fn path(&self) -> &Path {
        self.db.path()
    }

    /// Opens the database at the given path.
    pub fn open(path: &Path, db_options: &DbOptions) -> Result<Database> {
        let (db_opts, cf_opts) = rocksdb_options(db_options);
        let mut cfs_name: Vec<&str> = Vec::with_capacity(
            RAW_DATA_COLUMN_FAMILY_NAMES.len() + META_DATA_COLUMN_FAMILY_NAMES.len(),
        );
        cfs_name.extend(RAW_DATA_COLUMN_FAMILY_NAMES);
        cfs_name.extend(META_DATA_COLUMN_FAMILY_NAMES);
        cfs_name.push(CUSTOMER_DELETION_JOBS_CF);
        cfs_name.push(endpoint::ENDPOINT_ENTRY_CF);
        cfs_name.push(endpoint::ENDPOINT_EVENTS_CF);
        cfs_name.push(endpoint::ENDPOINT_STREAMS_CF);
        cfs_name.push(endpoint::ENDPOINT_LOSSES_CF);
        cfs_name.push(endpoint::ENDPOINT_LAST_RECEIVED_CF);
        cfs_name.push(endpoint::ENDPOINT_BLOCKED_CF);
        cfs_name.push(endpoint::ENDPOINT_DELETION_JOBS_CF);
        cfs_name.push(sensor_periods::SENSOR_DELETION_PERIODS_CF);

        let cfs = cfs_name
            .into_iter()
            .map(|name| ColumnFamilyDescriptor::new(name, cf_opts.clone()));

        let db = DB::open_cf_descriptors(&db_opts, path, cfs).context("cannot open database")?;
        Ok(Database {
            db: Arc::new(db),
            append_unique_max_probes: APPEND_UNIQUE_MAX_PROBES,
            #[cfg(test)]
            entry_id_write_fault: Arc::default(),
            #[cfg(test)]
            packet_sources_write_fault: Arc::default(),
            #[cfg(test)]
            packet_sources_write_panic: Arc::default(),
            #[cfg(test)]
            read_gates: Arc::default(),
        })
    }

    /// Blocks reads of this database's sensor after `after` read calls.
    #[cfg(test)]
    pub(crate) fn gate_reads(&self, sensor: &str, after: usize) -> read_gate::ReadGate {
        self.read_gates.close(sensor, after)
    }

    /// Sets the append-unique probe limit for stores created from this database.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_append_unique_max_probes(mut self, limit: i64) -> Self {
        assert!(limit > 0, "the probe limit must be positive");
        self.append_unique_max_probes = limit;
        self
    }

    /// Shuts down the database, ensuring data integrity and consistency before exiting.
    ///
    /// This method flushes all in-memory changes to disk, writes all pending Write Ahead Log (WAL) entries to disk,
    /// and cancels all background work to safely shut down the database.
    pub fn shutdown(&self) -> Result<()> {
        self.db.flush()?;
        self.db.flush_wal(true)?;
        self.db.cancel_all_background_work(true);

        Ok(())
    }

    #[cfg(feature = "storage_diagnostics")]
    pub fn properties_cf(&self, cf_name: &str) -> Result<CfProperties> {
        let stats = if let Some(s) = self
            .db
            .property_value_cf(&self.get_cf_handle(cf_name)?, properties::STATS)?
        {
            s
        } else {
            "invalid".to_string()
        };
        let size = self
            .db
            .property_int_value_cf(
                &self.get_cf_handle(cf_name)?,
                properties::ESTIMATE_LIVE_DATA_SIZE,
            )?
            .unwrap_or_default();
        let num_keys = self
            .db
            .property_int_value_cf(&self.get_cf_handle(cf_name)?, properties::ESTIMATE_NUM_KEYS)?
            .unwrap_or_default();

        Ok(CfProperties {
            estimate_live_data_size: size,
            estimate_num_keys: num_keys,
            stats,
        })
    }

    /// Returns the raw event store for all types.
    pub fn retain_period_store(&self) -> Result<RetentionStores<'_, ()>> {
        let mut stores = RetentionStores::new(self)?;

        for store in RAW_DATA_COLUMN_FAMILY_NAMES {
            if store == PERIODIC_TIME_SERIES_CF || store == "oplog" {
                // Already in its own slot, set by `RetentionStores::new`.
                continue;
            }
            if NON_STANDARD_CFS.contains(&store) {
                let cf = self.get_cf_handle(store)?;
                stores.non_standard_cfs.push(RawEventStore::new(
                    self,
                    cf,
                    self.append_unique_max_probes,
                ));
            } else {
                let cf = self.get_cf_handle(store)?;
                stores.standard_cfs.push(RawEventStore::new(
                    self,
                    cf,
                    self.append_unique_max_probes,
                ));
            }
        }
        Ok(stores)
    }

    fn get_cf_handle(&self, cf_name: &str) -> Result<&ColumnFamily> {
        self.db
            .cf_handle(cf_name)
            .with_context(|| format!("cannot access {cf_name} column family"))
    }

    /// Counts entries in a column family from one consistent snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error if the column family cannot be opened or read, or the
    /// number of entries exceeds `u64::MAX`.
    #[cfg(feature = "storage_diagnostics")]
    pub async fn count_cf_entries(&self, cf_name: &str) -> Result<u64> {
        let cf = self.get_cf_handle(cf_name)?;
        let snap = read::read_step(|| self.db.snapshot()).await;

        let mut ro = rocksdb::ReadOptions::default();
        ro.set_total_order_seek(true);
        let mut iter = read::read_step(|| {
            snap.iterator_cf_opt(cf, ro, rocksdb::IteratorMode::Start)
                .peekable()
        })
        .await;

        let mut count = 0u64;
        loop {
            let part = read::read_step(|| read::range_part(&mut iter, usize::MAX)).await;
            if part.is_empty() {
                break;
            }
            for item in part {
                item.context("failed to read from database")?;
                count = count
                    .checked_add(1)
                    .ok_or_else(|| anyhow!("count overflow"))?;
            }
        }

        Ok(count)
    }

    /// Returns the raw event store for connections.
    pub fn conn_store(&self) -> Result<RawEventStore<'_, Conn>> {
        let cf = self.get_cf_handle("conn")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the raw event store for dns.
    pub fn dns_store(&self) -> Result<RawEventStore<'_, Dns>> {
        let cf = self.get_cf_handle("dns")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the raw event store for `malformed_dns`.
    pub fn malformed_dns_store(&self) -> Result<RawEventStore<'_, ClientMalformedDns>> {
        let cf = self.get_cf_handle("malformed_dns")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the raw event store for log.
    pub fn log_store(&self) -> Result<RawEventStore<'_, Log>> {
        let cf = self.get_cf_handle("log")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the raw event store for http.
    pub fn http_store(&self) -> Result<RawEventStore<'_, Http>> {
        let cf = self.get_cf_handle("http")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the raw event store for rdp.
    pub fn rdp_store(&self) -> Result<RawEventStore<'_, Rdp>> {
        let cf = self.get_cf_handle("rdp")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the raw event store for periodic time series.
    pub fn periodic_time_series_store(&self) -> Result<RawEventStore<'_, PeriodicTimeSeries>> {
        let cf = self.get_cf_handle(PERIODIC_TIME_SERIES_CF)?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the raw event store for smtp.
    pub fn smtp_store(&self) -> Result<RawEventStore<'_, Smtp>> {
        let cf = self.get_cf_handle("smtp")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the raw event store for ntlm.
    pub fn ntlm_store(&self) -> Result<RawEventStore<'_, Ntlm>> {
        let cf = self.get_cf_handle("ntlm")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the raw event store for kerberos.
    pub fn kerberos_store(&self) -> Result<RawEventStore<'_, Kerberos>> {
        let cf = self.get_cf_handle("kerberos")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the raw event store for ssh.
    pub fn ssh_store(&self) -> Result<RawEventStore<'_, Ssh>> {
        let cf = self.get_cf_handle("ssh")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the raw event store for dce rpc.
    pub fn dce_rpc_store(&self) -> Result<RawEventStore<'_, DceRpc>> {
        let cf = self.get_cf_handle("dce rpc")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for statistics
    pub fn statistics_store(&self) -> Result<RawEventStore<'_, Statistics>> {
        let cf = self.get_cf_handle("statistics")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for operation log
    pub fn op_log_store(&self) -> Result<RawEventStore<'_, OpLog>> {
        let cf = self.get_cf_handle("oplog")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for packet
    pub fn packet_store(&self) -> Result<RawEventStore<'_, Packet>> {
        let cf = self.get_cf_handle("packet")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for connection sensors
    pub fn sensors_store(&self) -> Result<SensorStore<'_>> {
        let cf = self.get_cf_handle(SENSORS_CF)?;
        Ok(SensorStore { db: &self.db, cf })
    }

    pub fn customer_deletion_job_store(&self) -> Result<CustomerDeletionJobStore<'_>> {
        let cf = self.get_cf_handle(CUSTOMER_DELETION_JOBS_CF)?;
        Ok(CustomerDeletionJobStore { db: &self.db, cf })
    }

    pub(crate) fn delete_customer_event_ranges(
        &self,
        service_fqdn: &str,
        cf_names: &[&str],
    ) -> Result<()> {
        let (from, to) = key_prefix_range(service_fqdn);

        let mut batch = WriteBatch::default();
        for cf_name in cf_names {
            let cf = self.get_cf_handle(cf_name)?;
            batch.delete_range_cf(cf, &from, &to);
        }
        self.db.write(batch)?;
        Ok(())
    }

    /// Deletes every periodic time series of the time-series-generation
    /// policy `id`: every key that starts with `id 0x00` or with `id /`.
    ///
    /// Both ranges go in one write, so a reader sees either all of the
    /// policy's series or none of them.
    ///
    /// # Errors
    ///
    /// Returns an error if the column family cannot be accessed or the write
    /// fails.
    pub(crate) fn delete_periodic_time_series(&self, id: &str) -> Result<()> {
        let cf = self.get_cf_handle(PERIODIC_TIME_SERIES_CF)?;
        let mut batch = WriteBatch::default();
        for (from, to) in policy_series_key_ranges(id) {
            batch.delete_range_cf(cf, from, to);
        }
        self.db.write(batch)?;
        Ok(())
    }

    /// Returns whether the periodic time series column family holds at least
    /// one window of a series of the time-series generation policy `id`: a
    /// key that starts with `id 0x00` or with `id /`.
    ///
    /// # Errors
    ///
    /// Returns an error if the column family cannot be accessed or read.
    pub(crate) fn has_periodic_time_series(&self, id: &str) -> Result<bool> {
        let cf = self.get_cf_handle(PERIODIC_TIME_SERIES_CF)?;
        for (from, to) in policy_series_key_ranges(id) {
            let mut read_options = ReadOptions::default();
            read_options.set_iterate_upper_bound(to);
            let mut iter = self.db.raw_iterator_cf_opt(cf, read_options);
            iter.seek(&from);
            if iter.valid() {
                return Ok(true);
            }
            let status = iter.status();
            status.with_context(|| format!("cannot read periodic time series of policy {id}"))?;
        }
        Ok(false)
    }

    #[cfg(test)]
    pub(crate) fn put_cf_for_test(&self, cf_name: &str, key: &[u8], value: &[u8]) -> Result<()> {
        let cf = self.get_cf_handle(cf_name)?;
        self.db.put_cf(cf, key, value)?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn get_cf_for_test(&self, cf_name: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let cf = self.get_cf_handle(cf_name)?;
        Ok(self.db.get_cf(cf, key)?)
    }

    /// Runs one retention cleanup that deletes the events of every sensor in
    /// the `sensors` column family older than `cutoff`.
    #[cfg(test)]
    pub(crate) fn retain_older_than_for_test(&self, cutoff: i64) -> Result<()> {
        retain_cleanup_iteration(
            self,
            RetentionCutoffs {
                data: cutoff,
                oplog: 0,
            },
            &AtomicBool::new(false),
            &CancellationToken::new(),
        )
    }

    /// Returns every key and value of `cf_name`, in key order.
    #[cfg(test)]
    pub(crate) fn entries_for_test(&self, cf_name: &str) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let cf = self.get_cf_handle(cf_name)?;
        self.db
            .iterator_cf(cf, rocksdb::IteratorMode::Start)
            .map(|item| {
                item.map(|(key, value)| (key.to_vec(), value.to_vec()))
                    .map_err(Into::into)
            })
            .collect()
    }

    /// Flushes the column family `cf_name` and overwrites the start of each of
    /// its files, so reading its first records fails with a checksum mismatch.
    #[cfg(test)]
    pub(crate) fn corrupt_cf_for_test(&self, cf_name: &str) -> Result<()> {
        use std::os::unix::fs::FileExt;

        self.db.flush_cf(self.get_cf_handle(cf_name)?)?;
        let mut corrupted = 0;
        for file in self.db.live_files()? {
            if file.column_family_name == cf_name {
                let path = self.path().join(file.name.trim_start_matches('/'));
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(path)?
                    .write_all_at(&[0xff; 16], 0)?;
                corrupted += 1;
            }
        }
        anyhow::ensure!(corrupted > 0, "no file to corrupt in {cf_name}");
        Ok(())
    }

    /// Drops the column family `cf_name`, so opening its store fails.
    #[cfg(test)]
    pub(crate) fn drop_cf_for_test(&mut self, cf_name: &str) -> Result<()> {
        Arc::get_mut(&mut self.db)
            .context("the database is shared")?
            .drop_cf(cf_name)?;
        Ok(())
    }

    /// Returns the store for Ftp
    pub fn ftp_store(&self) -> Result<RawEventStore<'_, Ftp>> {
        let cf = self.get_cf_handle("ftp")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for Mqtt
    pub fn mqtt_store(&self) -> Result<RawEventStore<'_, Mqtt>> {
        let cf = self.get_cf_handle("mqtt")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for ldap
    pub fn ldap_store(&self) -> Result<RawEventStore<'_, Ldap>> {
        let cf = self.get_cf_handle("ldap")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for tls
    pub fn tls_store(&self) -> Result<RawEventStore<'_, Tls>> {
        let cf = self.get_cf_handle("tls")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for smb
    pub fn smb_store(&self) -> Result<RawEventStore<'_, Smb>> {
        let cf = self.get_cf_handle("smb")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for nfs
    pub fn nfs_store(&self) -> Result<RawEventStore<'_, Nfs>> {
        let cf = self.get_cf_handle("nfs")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for bootp
    pub fn bootp_store(&self) -> Result<RawEventStore<'_, Bootp>> {
        let cf = self.get_cf_handle("bootp")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for dhcp
    pub fn dhcp_store(&self) -> Result<RawEventStore<'_, Dhcp>> {
        let cf = self.get_cf_handle("dhcp")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for ARP frames.
    ///
    /// # Errors
    ///
    /// Returns an error if the ARP column family cannot be opened.
    pub fn arp_store(&self) -> Result<RawEventStore<'_, Arp>> {
        let cf = self.get_cf_handle("arp")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for `DHCPv6` messages.
    ///
    /// # Errors
    ///
    /// Returns an error if the dhcpv6 column family cannot be opened.
    pub(crate) fn dhcpv6_store(&self) -> Result<RawEventStore<'_, Dhcpv6>> {
        let cf = self.get_cf_handle("dhcpv6")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for TCP SYN fingerprints.
    ///
    /// # Errors
    ///
    /// Returns an error if the tcp syn column family cannot be opened.
    pub(crate) fn tcp_syn_store(&self) -> Result<RawEventStore<'_, TcpSyn>> {
        let cf = self.get_cf_handle("tcp syn")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for mDNS messages.
    ///
    /// # Errors
    ///
    /// Returns an error if the mdns column family cannot be opened.
    pub(crate) fn mdns_store(&self) -> Result<RawEventStore<'_, Mdns>> {
        let cf = self.get_cf_handle("mdns")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }
    /// Returns the store for NBNS messages.
    ///
    /// # Errors
    ///
    /// Returns an error if the nbns column family cannot be opened.
    pub(crate) fn nbns_store(&self) -> Result<RawEventStore<'_, Nbns>> {
        let cf = self.get_cf_handle("nbns")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }
    /// Returns the store for SSDP messages.
    ///
    /// # Errors
    ///
    /// Returns an error if the ssdp column family cannot be opened.
    pub(crate) fn ssdp_store(&self) -> Result<RawEventStore<'_, Ssdp>> {
        let cf = self.get_cf_handle("ssdp")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for `IPv6` neighbor discovery packets.
    ///
    /// # Errors
    ///
    /// Returns an error if the ndp column family cannot be opened.
    pub(crate) fn ndp_store(&self) -> Result<RawEventStore<'_, Ndp>> {
        let cf = self.get_cf_handle("ndp")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for LLMNR messages.
    ///
    /// # Errors
    ///
    /// Returns an error if the llmnr column family cannot be opened.
    pub(crate) fn llmnr_store(&self) -> Result<RawEventStore<'_, Llmnr>> {
        let cf = self.get_cf_handle("llmnr")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for radius
    pub fn radius_store(&self) -> Result<RawEventStore<'_, Radius>> {
        let cf = self.get_cf_handle("radius")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for icmp
    pub fn icmp_store(&self) -> Result<RawEventStore<'_, Icmp>> {
        let cf = self.get_cf_handle("icmp")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for sysmon event `ProcessCreate` (#1).
    pub fn process_create_store(&self) -> Result<RawEventStore<'_, ProcessCreate>> {
        let cf = self.get_cf_handle("process create")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for sysmon event `FileCreateTime` (#2).
    pub fn file_create_time_store(&self) -> Result<RawEventStore<'_, FileCreationTimeChanged>> {
        let cf = self.get_cf_handle("file create time")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for sysmon event `NetworkConnect` (#3).
    pub fn network_connect_store(&self) -> Result<RawEventStore<'_, NetworkConnection>> {
        let cf = self.get_cf_handle("network connect")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for sysmon event `ProcessTerminate` (#5).
    pub fn process_terminate_store(&self) -> Result<RawEventStore<'_, ProcessTerminated>> {
        let cf = self.get_cf_handle("process terminate")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for sysmon event `ImageLoad` (#7).
    pub fn image_load_store(&self) -> Result<RawEventStore<'_, ImageLoaded>> {
        let cf = self.get_cf_handle("image load")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for sysmon event `FileCreate` (#11).
    pub fn file_create_store(&self) -> Result<RawEventStore<'_, FileCreate>> {
        let cf = self.get_cf_handle("file create")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for sysmon event `RegistryValueSet` (#13).
    pub fn registry_value_set_store(&self) -> Result<RawEventStore<'_, RegistryValueSet>> {
        let cf = self.get_cf_handle("registry value set")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for sysmon event `RegistryKeyRename` (#14).
    pub fn registry_key_rename_store(&self) -> Result<RawEventStore<'_, RegistryKeyValueRename>> {
        let cf = self.get_cf_handle("registry key rename")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for sysmon event `FileCreateStreamHash` (#15).
    pub fn file_create_stream_hash_store(&self) -> Result<RawEventStore<'_, FileCreateStreamHash>> {
        let cf = self.get_cf_handle("file create stream hash")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for sysmon event `PipeEvent` (#17).
    pub fn pipe_event_store(&self) -> Result<RawEventStore<'_, PipeEvent>> {
        let cf = self.get_cf_handle("pipe event")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for sysmon event `DnsQuery` (#22).
    pub fn dns_query_store(&self) -> Result<RawEventStore<'_, DnsEvent>> {
        let cf = self.get_cf_handle("dns query")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for sysmon event `FileDelete` (#23).
    pub fn file_delete_store(&self) -> Result<RawEventStore<'_, FileDelete>> {
        let cf = self.get_cf_handle("file delete")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for sysmon event `ProcessTamper` (#25).
    pub fn process_tamper_store(&self) -> Result<RawEventStore<'_, ProcessTampering>> {
        let cf = self.get_cf_handle("process tamper")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for sysmon event `FileDeleteDetected` (#26).
    pub fn file_delete_detected_store(&self) -> Result<RawEventStore<'_, FileDeleteDetected>> {
        let cf = self.get_cf_handle("file delete detected")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for event `netflow5`.
    pub fn netflow5_store(&self) -> Result<RawEventStore<'_, Netflow5>> {
        let cf = self.get_cf_handle("netflow5")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for event `netflow9`.
    pub fn netflow9_store(&self) -> Result<RawEventStore<'_, Netflow9>> {
        let cf = self.get_cf_handle("netflow9")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for security log.
    pub fn secu_log_store(&self) -> Result<RawEventStore<'_, SecuLog>> {
        let cf = self.get_cf_handle("seculog")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for sysmon event `DriverLoad` (#6).
    pub fn driver_load_store(&self) -> Result<RawEventStore<'_, DriverLoad>> {
        let cf = self.get_cf_handle("driver load")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for sysmon event `SysmonServiceStateChange`.
    pub(crate) fn sysmon_service_state_change_store(
        &self,
    ) -> Result<RawEventStore<'_, SysmonServiceStateChange>> {
        let cf = self.get_cf_handle("sysmon service state change")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for sysmon event `SysmonConfigChange`.
    pub(crate) fn sysmon_config_change_store(
        &self,
    ) -> Result<RawEventStore<'_, SysmonConfigChange>> {
        let cf = self.get_cf_handle("sysmon config change")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for sysmon event `SysmonError`.
    pub(crate) fn sysmon_error_store(&self) -> Result<RawEventStore<'_, SysmonError>> {
        let cf = self.get_cf_handle("sysmon error")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for sysmon event `CreateRemoteThread` (#8).
    pub fn create_remote_thread_store(&self) -> Result<RawEventStore<'_, CreateRemoteThread>> {
        let cf = self.get_cf_handle("create remote thread")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for sysmon event `RawAccessRead` (#9).
    pub fn raw_access_read_store(&self) -> Result<RawEventStore<'_, RawAccessRead>> {
        let cf = self.get_cf_handle("raw access read")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for sysmon event `ProcessAccess` (#10).
    pub fn process_access_store(&self) -> Result<RawEventStore<'_, ProcessAccess>> {
        let cf = self.get_cf_handle("process access")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for sysmon event `RegistryObjectAddDel` (#12).
    pub fn registry_object_add_del_store(&self) -> Result<RawEventStore<'_, RegistryObjectAddDel>> {
        let cf = self.get_cf_handle("registry object add del")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for endpoint Windows event log records.
    pub fn endpoint_windows_event_log_store(&self) -> Result<RawEventStore<'_, WindowsEventLog>> {
        let cf = self.get_cf_handle("endpoint windows event log")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for endpoint journald records.
    pub fn endpoint_journald_store(&self) -> Result<RawEventStore<'_, Journald>> {
        let cf = self.get_cf_handle("endpoint journald")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for endpoint auditd records.
    pub fn endpoint_auditd_store(&self) -> Result<RawEventStore<'_, Auditd>> {
        let cf = self.get_cf_handle("endpoint auditd")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the endpoint verdict store.
    ///
    /// # Errors
    /// Returns an error when the column family is unavailable.
    pub(crate) fn endpoint_verdict_store(
        &self,
    ) -> Result<RawEventStore<'_, giganto_client::ingest::endpoint_verdict::EndpointVerdict>> {
        let cf = self.get_cf_handle("endpoint verdict")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for endpoint Amsi records.
    ///
    /// # Errors
    ///
    /// Returns an error if the endpoint Amsi column family is unavailable.
    pub(crate) fn endpoint_amsi_store(&self) -> Result<RawEventStore<'_, Amsi>> {
        let cf = self.get_cf_handle("endpoint amsi")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for endpoint Etw records.
    ///
    /// # Errors
    ///
    /// Returns an error if the endpoint Etw column family is unavailable.
    pub(crate) fn endpoint_etw_store(&self) -> Result<RawEventStore<'_, Etw>> {
        let cf = self.get_cf_handle("endpoint etw")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for macOS endpoint process execution records.
    ///
    /// # Errors
    ///
    /// Returns an error if the `endpoint macos process exec` column family is unavailable.
    pub(crate) fn endpoint_macos_process_exec_store(
        &self,
    ) -> Result<RawEventStore<'_, MacosProcessExec>> {
        let cf = self.get_cf_handle("endpoint macos process exec")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for macOS endpoint process exit records.
    ///
    /// # Errors
    ///
    /// Returns an error if the `endpoint macos process exit` column family is unavailable.
    pub(crate) fn endpoint_macos_process_exit_store(
        &self,
    ) -> Result<RawEventStore<'_, MacosProcessExit>> {
        let cf = self.get_cf_handle("endpoint macos process exit")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for macOS endpoint file records.
    ///
    /// # Errors
    ///
    /// Returns an error if the `endpoint macos file` column family is unavailable.
    pub(crate) fn endpoint_macos_file_store(&self) -> Result<RawEventStore<'_, MacosFile>> {
        let cf = self.get_cf_handle("endpoint macos file")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for macOS endpoint network records.
    ///
    /// # Errors
    ///
    /// Returns an error if the `endpoint macos network` column family is unavailable.
    pub(crate) fn endpoint_macos_network_store(&self) -> Result<RawEventStore<'_, MacosNetwork>> {
        let cf = self.get_cf_handle("endpoint macos network")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for other macOS endpoint event records.
    ///
    /// # Errors
    ///
    /// Returns an error if the `endpoint macos event` column family is unavailable.
    pub(crate) fn endpoint_macos_event_store(&self) -> Result<RawEventStore<'_, MacosEvent>> {
        let cf = self.get_cf_handle("endpoint macos event")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }

    /// Returns the store for endpoint host state snapshots.
    ///
    /// # Errors
    ///
    /// Returns an error if the endpoint host state column family is unavailable.
    pub(crate) fn endpoint_host_state_store(&self) -> Result<RawEventStore<'_, HostState>> {
        let cf = self.get_cf_handle("endpoint host state")?;
        Ok(RawEventStore::new(self, cf, self.append_unique_max_probes))
    }
}

/// Returns the lock in `APPEND_UNIQUE_LOCKS` for the keys of `cf` that start
/// with `prefix`.
///
/// The column family is identified by its handle's address because a store
/// keeps no name for it; the handle lives as long as the database.
fn append_unique_lock(cf: &ColumnFamily, prefix: &[u8]) -> &'static Mutex<()> {
    &APPEND_UNIQUE_LOCKS[append_unique_lock_index(cf, prefix)]
}

/// Returns the index in `APPEND_UNIQUE_LOCKS` of the lock for the keys of
/// `cf` that start with `prefix`, always below the lock count.
fn append_unique_lock_index(cf: &ColumnFamily, prefix: &[u8]) -> usize {
    let hash = APPEND_UNIQUE_LOCK_HASHER.hash_one((ptr::from_ref(cf).addr(), prefix));
    let lock_count = u64::try_from(APPEND_UNIQUE_LOCKS.len()).expect("the lock count fits in u64");
    usize::try_from(hash % lock_count).expect("a remainder below the lock count fits in usize")
}

/// Where `RawEventStore::append_unique` put an event, or why it did not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UniqueAppend {
    /// The event was written with this timestamp in its key.
    Stored(i64),
    /// A byte-identical event is already stored with this timestamp in its
    /// key, so nothing was written.
    Duplicate(i64),
    /// Every timestamp up to `i64::MAX` holds a different event.
    Overflow,
    /// The store's probe limit of consecutive timestamps all hold different events.
    ProbeLimit,
}

pub struct RawEventStore<'db, T> {
    db: &'db DB,
    cf: &'db ColumnFamily,
    #[cfg(test)]
    read_gates: &'db read_gate::ReadGates,
    append_unique_max_probes: i64,
    phantom: PhantomData<T>,
}

// RocksDB must manage thread safety for `ColumnFamily`.
// See rust-rocksdb/rust-rocksdb#407.
unsafe impl<T> Send for RawEventStore<'_, T> {}

impl<'db, T> RawEventStore<'db, T> {
    fn new(
        db: &'db Database,
        cf: &'db ColumnFamily,
        append_unique_max_probes: i64,
    ) -> RawEventStore<'db, T> {
        RawEventStore {
            db: &db.db,
            cf,
            #[cfg(test)]
            read_gates: &db.read_gates,
            append_unique_max_probes,
            phantom: PhantomData,
        }
    }

    /// Returns the maximum number of timestamps probed by `append_unique`.
    #[must_use]
    pub(crate) fn append_unique_max_probes(&self) -> i64 {
        self.append_unique_max_probes
    }

    pub fn append(&self, key: &[u8], raw_event: &[u8]) -> Result<()> {
        self.db.put_cf(self.cf, key, raw_event)?;
        Ok(())
    }

    /// Writes every `(key, value)` row of `rows` in one write, so a reader
    /// sees either all of them or none of them.
    ///
    /// Like `append`, a row replaces whatever its key holds, and of two rows
    /// with the same key the later one is kept.
    ///
    /// # Errors
    ///
    /// Returns an error if the write fails, in which case no row is written.
    pub(crate) fn append_batch(&self, rows: &[(Vec<u8>, Vec<u8>)]) -> Result<()> {
        let mut batch = WriteBatch::default();
        for (key, value) in rows {
            batch.put_cf(self.cf, key, value);
        }
        self.db.write(batch)?;
        Ok(())
    }

    /// Takes a snapshot of the store, which every read made through it sees
    /// as it was at this moment.
    #[must_use]
    pub(crate) fn snapshot(&self) -> StoreSnapshot<'db, T> {
        StoreSnapshot {
            db: self.db,
            cf: self.cf,
            snapshot: Arc::new(self.db.snapshot()),
            #[cfg(test)]
            read_gates: self.read_gates,
            phantom: PhantomData,
        }
    }

    /// Appends an event without overwriting a different one stored under the
    /// same key.
    ///
    /// `key` ends with a big-endian timestamp. If that key holds a different
    /// event, the timestamp is moved forward one nanosecond at a time until
    /// the key is free, in which case the event is written there, or holds a
    /// byte-identical event, in which case nothing is written. Unlike
    /// `append`, this never replaces a stored value.
    ///
    /// # Errors
    ///
    /// Returns an error if `key` is too short to end with a timestamp, or if
    /// a lookup or the write fails.
    pub(crate) async fn append_unique(&self, key: &[u8], raw_event: &[u8]) -> Result<UniqueAppend> {
        let Some((prefix, timestamp)) = key.split_last_chunk::<TIMESTAMP_SIZE>() else {
            bail!("key of {} bytes has no timestamp", key.len());
        };
        let timestamp = i64::from_be_bytes(*timestamp);
        let lock = append_unique_lock(self.cf, prefix);
        // Nothing below awaits, so the guard is held only for the lookups and
        // the write.
        let _guard = lock.lock().await;

        let mut probe_key = key.to_vec();
        for offset in 0..self.append_unique_max_probes {
            let Some(probe_timestamp) = timestamp.checked_add(offset) else {
                return Ok(UniqueAppend::Overflow);
            };
            probe_key.truncate(prefix.len());
            probe_key.extend_from_slice(&probe_timestamp.to_be_bytes());
            match self.db.get_pinned_cf(self.cf, &probe_key)? {
                None => {
                    self.db.put_cf(self.cf, &probe_key, raw_event)?;
                    return Ok(UniqueAppend::Stored(probe_timestamp));
                }
                Some(stored) if *stored == *raw_event => {
                    return Ok(UniqueAppend::Duplicate(probe_timestamp));
                }
                Some(_) => {}
            }
        }
        Ok(UniqueAppend::ProbeLimit)
    }

    #[cfg(test)]
    pub fn delete(&self, key: &[u8]) -> Result<()> {
        self.db.delete_cf(self.cf, key)?;
        Ok(())
    }

    pub fn flush(&self) -> Result<()> {
        self.db.flush_wal(true)?;
        Ok(())
    }

    pub fn batched_multi_get_from_ts(
        &self,
        sensor: &str,
        times: &[DateTime],
    ) -> Vec<(DateTime, Vec<u8>)> {
        #[cfg(test)]
        self.read_gates.enter(sensor.as_bytes());
        let mut times = times.to_vec();
        times.sort_unstable();
        let keys = times
            .iter()
            .map(|time| {
                StorageKey::builder()
                    .start_key(sensor)
                    .end_key(time.timestamp_nanos_opt().unwrap_or(i64::MAX))
                    .build()
                    .key()
            })
            .collect::<Vec<Vec<u8>>>();
        let keys = keys.iter().map(std::vec::Vec::as_slice);

        let result_vector: Vec<(DateTime, Vec<u8>)> = times
            .iter()
            .zip(self.db.batched_multi_get_cf(&self.cf, keys, true))
            .filter_map(|(time, result_value)| {
                result_value
                    .ok()
                    .and_then(|val| val.map(|inner_val| (*time, inner_val.deref().to_vec())))
            })
            .collect();
        result_vector
    }

    pub fn batched_multi_get_with_sensor(
        &self,
        sensor: &str,
        timestamps: &[i64],
    ) -> Vec<(i64, String, Vec<u8>)> {
        #[cfg(test)]
        self.read_gates.enter(sensor.as_bytes());
        let mut timestamps = timestamps.to_vec();
        timestamps.sort_unstable();
        let keys = timestamps
            .iter()
            .map(|timestamp| {
                StorageKey::builder()
                    .start_key(sensor)
                    .end_key(*timestamp)
                    .build()
                    .key()
            })
            .collect::<Vec<Vec<u8>>>();
        let keys = keys.iter().map(std::vec::Vec::as_slice);

        let result_vector: Vec<(i64, String, Vec<u8>)> = timestamps
            .iter()
            .zip(self.db.batched_multi_get_cf(&self.cf, keys, true))
            .filter_map(|(timestamp, result_value)| {
                result_value.ok().and_then(|val| {
                    val.map(|inner_val| {
                        (*timestamp, sensor.to_string(), inner_val.deref().to_vec())
                    })
                })
            })
            .collect();
        result_vector
    }

    /// Looks up the events of `sensor` at `timestamps` and returns each key's
    /// lookup result, in ascending timestamp order.
    ///
    /// `mid_key`, when given, sits between the sensor and the timestamp, as it
    /// does in the keys of log events. Unlike `batched_multi_get_with_sensor`,
    /// a failed lookup is returned rather than dropped, so a caller can tell an
    /// event that is not stored from one that could not be read.
    pub fn checked_multi_get(
        &self,
        sensor: &str,
        mid_key: Option<&[u8]>,
        timestamps: &[i64],
    ) -> Vec<(i64, CheckedValue)> {
        #[cfg(test)]
        self.read_gates.enter(sensor.as_bytes());
        let mut timestamps = timestamps.to_vec();
        timestamps.sort_unstable();
        timestamps.dedup();
        let keys = timestamps
            .iter()
            .map(|timestamp| {
                StorageKey::builder()
                    .start_key(sensor)
                    .mid_key(mid_key.map(<[u8]>::to_vec))
                    .end_key(*timestamp)
                    .build()
                    .key()
            })
            .collect::<Vec<Vec<u8>>>();
        let keys = keys.iter().map(std::vec::Vec::as_slice);

        timestamps
            .iter()
            .zip(self.db.batched_multi_get_cf(self.cf, keys, true))
            .map(|(timestamp, result)| {
                #[cfg(test)]
                if let Some(error) = self.read_gates.failure(sensor.as_bytes(), *timestamp) {
                    return (*timestamp, Err(error));
                }
                (
                    *timestamp,
                    result.map(|value| value.map(|value| value.deref().to_vec())),
                )
            })
            .collect()
    }
}

impl<'db, T> RawEventStore<'db, T> {
    /// Returns the undecoded records under `prefix` whose timestamp, the
    /// eight bytes right after `prefix`, is in `[start, end)`, in timestamp
    /// order.
    ///
    /// A key holds its timestamp as a big-endian `i64`, so every negative
    /// timestamp sorts after every non-negative one. The stored keys stay as
    /// they are: the range is read as two key ranges, the negative timestamps
    /// and the non-negative ones, in the order `direction` visits them. An
    /// omitted bound is unbounded. With `cursor`, reading resumes strictly
    /// after that key, or strictly before it in reverse. With `include_cursor`,
    /// the cursor key is included instead. Reading stops after
    /// the first read error, as it does on a single RocksDB iterator, so an
    /// error in one key range never lets the other range's records follow.
    // The two key ranges share their bounds and cursor handling, which would
    // be harder to follow split across functions.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn timestamp_range_raw_iter(
        &self,
        prefix: &[u8],
        start: Option<DateTime>,
        end: Option<DateTime>,
        cursor: Option<&[u8]>,
        direction: Direction,
        include_cursor: bool,
    ) -> impl Iterator<Item = Result<RawValue, rocksdb::Error>> + 'db + use<'db, T>
    where
        T: 'db,
    {
        self.timestamp_range_raw_iter_with_snapshot(
            prefix,
            start,
            end,
            cursor,
            direction,
            include_cursor,
            None,
            false,
        )
    }

    /// Returns range rows before malformed keys are skipped, for bounded reads.
    pub(crate) fn timestamp_range_read_iter(
        &self,
        prefix: &[u8],
        start: Option<DateTime>,
        end: Option<DateTime>,
        cursor: Option<&[u8]>,
        direction: Direction,
        include_cursor: bool,
    ) -> impl Iterator<Item = Result<RawValue, rocksdb::Error>> + 'db + use<'db, T>
    where
        T: 'db,
    {
        self.timestamp_range_raw_iter_with_snapshot(
            prefix,
            start,
            end,
            cursor,
            direction,
            include_cursor,
            None,
            true,
        )
    }

    /// Returns raw publish rows, including malformed keys for read budgeting.
    ///
    /// Callers skip keys shorter than `prefix.len() + TIMESTAMP_SIZE` after
    /// counting them, so a run of skipped keys cannot monopolize a read place.
    pub(crate) fn timestamp_range_scan(
        &self,
        prefix: &[u8],
        start: Option<DateTime>,
        end: Option<DateTime>,
    ) -> impl Iterator<Item = Result<RawValue, rocksdb::Error>> + 'db + use<'db, T>
    where
        T: 'db,
    {
        self.timestamp_range_raw_iter_with_snapshot(
            prefix,
            start,
            end,
            None,
            Direction::Forward,
            false,
            None,
            true,
        )
    }

    // The extra snapshot parameter keeps live and snapshot reads on exactly
    // the same signed bounds and cursor algorithm.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn timestamp_range_raw_iter_with_snapshot(
        &self,
        prefix: &[u8],
        start: Option<DateTime>,
        end: Option<DateTime>,
        cursor: Option<&[u8]>,
        direction: Direction,
        include_cursor: bool,
        snapshot: Option<Arc<Snapshot<'db>>>,
        include_malformed: bool,
    ) -> impl Iterator<Item = Result<RawValue, rocksdb::Error>> + 'db + use<'db, T>
    where
        T: 'db,
    {
        #[cfg(test)]
        let gate_sensor = key_first_component(prefix).unwrap_or(prefix).to_vec();
        #[cfg(test)]
        let gates = self.read_gates;
        #[cfg(test)]
        gates.enter(&gate_sensor);
        // One past the last representable timestamp: an exclusive end that
        // keeps a record at `i64::MAX`.
        let after_last = i128::from(i64::MAX) + 1;
        let start =
            i128::from(start.map_or(i64::MIN, |t| t.timestamp_nanos_opt().unwrap_or(i64::MAX)));
        let end = end.map_or(after_last, |t| {
            i128::from(t.timestamp_nanos_opt().unwrap_or(i64::MAX))
        });
        let prefix = prefix.to_vec();
        let cursor = cursor.map(<[u8]>::to_vec);
        let cursor_time = cursor.as_ref().and_then(|key| {
            key.get(prefix.len()..prefix.len() + TIMESTAMP_SIZE)
                .map(|bytes| {
                    i128::from(i64::from_be_bytes(
                        bytes
                            .try_into()
                            .expect("an eight-byte slice converts to [u8; 8]"),
                    ))
                })
        });
        let mut segments = vec![
            (start.max(i128::from(i64::MIN)), end.min(0)),
            (start.max(0), end.min(after_last)),
        ];
        if matches!(direction, Direction::Reverse) {
            segments.reverse();
        }
        let mut iterators = Vec::new();
        for (lower, upper) in segments {
            if lower >= upper {
                continue;
            }
            if cursor_time.is_some_and(|time| match direction {
                Direction::Forward => time >= upper,
                Direction::Reverse => time < lower,
            }) {
                continue;
            }
            let mut lower_key = prefix.clone();
            lower_key.extend_from_slice(
                &i64::try_from(lower)
                    .expect("a lower bound lies between i64::MIN and i64::MAX")
                    .to_be_bytes(),
            );
            let upper_key = if upper == 0 {
                let mut key = prefix.clone();
                while key.last() == Some(&u8::MAX) {
                    key.pop();
                }
                if let Some(last) = key.last_mut() {
                    *last += 1;
                }
                if key.is_empty() { None } else { Some(key) }
            } else {
                let mut key = prefix.clone();
                if upper == after_last {
                    key.extend_from_slice(&i64::MIN.to_be_bytes());
                } else {
                    key.extend_from_slice(
                        &i64::try_from(upper)
                            .expect("an upper bound other than 0 and after_last lies in i64")
                            .to_be_bytes(),
                    );
                }
                Some(key)
            };
            let mut options = ReadOptions::default();
            if let Some(snapshot) = &snapshot {
                options.set_snapshot(snapshot);
            }
            options.set_iterate_lower_bound(lower_key.clone());
            if let Some(key) = &upper_key {
                options.set_iterate_upper_bound(key.clone());
            }
            let cursor_in_segment = cursor_time.is_some_and(|time| time >= lower && time < upper);
            let mode = if cursor_in_segment {
                rocksdb::IteratorMode::From(
                    cursor
                        .as_deref()
                        .expect("cursor_time is only set from a cursor"),
                    direction,
                )
            } else {
                match direction {
                    Direction::Forward => rocksdb::IteratorMode::From(&lower_key, direction),
                    Direction::Reverse => upper_key
                        .as_ref()
                        .map_or(rocksdb::IteratorMode::End, |key| {
                            rocksdb::IteratorMode::From(key, direction)
                        }),
                }
            };
            iterators.push(self.db.iterator_cf_opt(self.cf, options, mode));
        }
        let mut failed = false;
        iterators
            .into_iter()
            .flatten()
            .inspect(move |_| {
                #[cfg(test)]
                gates.enter(&gate_sensor);
            })
            .filter(move |item| {
                let Ok((key, _)) = item else {
                    return true;
                };
                let Some(bytes) = key.get(prefix.len()..prefix.len() + TIMESTAMP_SIZE) else {
                    return include_malformed;
                };
                let timestamp = i64::from_be_bytes(
                    bytes
                        .try_into()
                        .expect("an eight-byte slice converts to [u8; 8]"),
                );
                if let Some(cursor) = &cursor {
                    let Some(cursor_bytes) =
                        cursor.get(prefix.len()..prefix.len() + TIMESTAMP_SIZE)
                    else {
                        return false;
                    };
                    let cursor_timestamp = i64::from_be_bytes(
                        cursor_bytes
                            .try_into()
                            .expect("an eight-byte slice converts to [u8; 8]"),
                    );
                    let order = timestamp
                        .cmp(&cursor_timestamp)
                        .then_with(|| key.as_ref().cmp(cursor));
                    return match direction {
                        Direction::Forward => order.is_gt() || (include_cursor && order.is_eq()),
                        Direction::Reverse => order.is_lt() || (include_cursor && order.is_eq()),
                    };
                }
                true
            })
            .inspect(move |_| {
                let _keep_snapshot_alive = &snapshot;
            })
            .take_while(move |item| {
                let resume = !failed;
                failed = item.is_err();
                resume
            })
    }
}

impl RawEventStore<'_, Statistics> {
    /// Returns the core numbers `sensor` has a statistics record for, in
    /// ascending order.
    ///
    /// Each core is skipped past at its first key, by seeking to the next
    /// core number, so the walk costs one seek per stored core, however many
    /// records a core has and however far apart the numbers are. The core is
    /// read as the four bytes after `sensor 0x00`, not up to the next `0x00`,
    /// because a big-endian core number itself contains zero bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the store cannot be read.
    pub(crate) fn statistics_cores(&self, sensor: &str) -> Result<Vec<u32>, rocksdb::Error> {
        let (from, to) = key_prefix_range(sensor);
        let mut read_options = ReadOptions::default();
        read_options.set_iterate_upper_bound(to);
        let mut iter = self.db.raw_iterator_cf_opt(self.cf, read_options);
        let mut cores = Vec::new();
        iter.seek(&from);
        while let Some(key) = iter.key() {
            let core = key
                .get(from.len()..)
                .and_then(<[u8]>::first_chunk)
                .map(|bytes| u32::from_be_bytes(*bytes));
            let next = if let Some(core) = core {
                cores.push(core);
                let Some(next_core) = core.checked_add(1) else {
                    break;
                };
                let mut next = from.clone();
                next.extend_from_slice(&next_core.to_be_bytes());
                next
            } else {
                // Too short to hold a core, which ingest never writes.
                let mut next = key.to_vec();
                next.push(0x00);
                next
            };
            iter.seek(&next);
        }
        iter.status()?;
        Ok(cores)
    }

    /// Lists stored statistics cores, yielding after each seek.
    ///
    /// # Errors
    ///
    /// Returns an error if the statistics store cannot be read.
    pub(crate) async fn statistics_cores_bounded(
        &self,
        sensor: &str,
    ) -> Result<Vec<u32>, rocksdb::Error> {
        let (from, to) = key_prefix_range(sensor);
        let mut read_options = ReadOptions::default();
        read_options.set_iterate_upper_bound(to);
        let mut iter = read::read_step(|| self.db.raw_iterator_cf_opt(self.cf, read_options)).await;
        let mut cores = Vec::new();
        read::read_step(|| {
            #[cfg(test)]
            self.read_gates.enter(sensor.as_bytes());
            iter.seek(&from);
        })
        .await;
        while let Some(key) = read::read_step(|| iter.key().map(<[u8]>::to_vec)).await {
            let core = key
                .get(from.len()..)
                .and_then(<[u8]>::first_chunk)
                .map(|bytes| u32::from_be_bytes(*bytes));
            let next = if let Some(core) = core {
                cores.push(core);
                let Some(next_core) = core.checked_add(1) else {
                    break;
                };
                let mut next = from.clone();
                next.extend_from_slice(&next_core.to_be_bytes());
                next
            } else {
                // Too short to hold a core, which ingest never writes.
                let mut next = key;
                next.push(0x00);
                next
            };
            read::read_step(|| {
                #[cfg(test)]
                self.read_gates.enter(sensor.as_bytes());
                iter.seek(&next);
            })
            .await;
        }
        read::read_step(|| iter.status()).await?;
        Ok(cores)
    }
}

impl<'db, T: DeserializeOwned> RawEventStore<'db, T> {
    /// Returns the records under `prefix` whose timestamp is in
    /// `[start, end)`, decoded, in timestamp order.
    ///
    /// See [`Self::timestamp_range_raw_iter`] for how the range, `cursor` and
    /// `direction` are read. A record that fails to decode is an error item;
    /// reading continues past it.
    pub(crate) fn timestamp_range_iter(
        &self,
        prefix: &[u8],
        start: Option<DateTime>,
        end: Option<DateTime>,
        cursor: Option<&[u8]>,
        direction: Direction,
    ) -> impl Iterator<Item = Result<KeyValue<T>>> + 'db + use<'db, T>
    where
        T: 'db,
    {
        self.timestamp_range_raw_iter(prefix, start, end, cursor, direction, false)
            .map(|item| {
                let (key, value) = item?;
                Ok((key, decode_record::<T>(&value)?))
            })
    }

    #[cfg(test)]
    pub fn boundary_iter(
        &self,
        from: &[u8],
        to: &[u8],
        direction: Direction,
    ) -> BoundaryIter<'db, T> {
        let mut read_options = ReadOptions::default();
        match direction {
            Direction::Forward => {
                read_options.set_iterate_upper_bound(to);
            }
            Direction::Reverse => {
                read_options.set_iterate_lower_bound(to);
            }
        }
        BoundaryIter::new(self.db.iterator_cf_opt(
            self.cf,
            read_options,
            rocksdb::IteratorMode::From(from, direction),
        ))
    }

    #[cfg(test)]
    pub fn iter_forward(&self) -> Iter<'db> {
        Iter::new(self.db.iterator_cf(self.cf, rocksdb::IteratorMode::Start))
    }
}

/// A point-in-time view of one store: every read made through it sees the
/// store as it was when `RawEventStore::snapshot` took it, whatever is
/// written afterwards.
pub(crate) struct StoreSnapshot<'db, T> {
    db: &'db DB,
    cf: &'db ColumnFamily,
    #[cfg(test)]
    read_gates: &'db read_gate::ReadGates,
    /// Shared with every iterator made from this view, which keeps it alive
    /// for as long as any of them reads.
    snapshot: Arc<Snapshot<'db>>,
    phantom: PhantomData<T>,
}

impl<T> StoreSnapshot<'_, T> {
    fn read_options(&self) -> ReadOptions {
        let mut read_options = ReadOptions::default();
        read_options.set_snapshot(&self.snapshot);
        read_options
    }

    /// Returns the series IDs the time-series generation policy `policy_id`
    /// has in this view, in byte order: `policy_id` itself if it has a key,
    /// then every `policy_id/...` that has one.
    ///
    /// Each series is skipped past at its first key, by seeking to
    /// `id 0x01`, so the rows of a series are not read. A key with no `0x00`
    /// carries no series ID and is skipped, as retention skips it; so is one
    /// whose series ID is not UTF-8, which ingest never writes.
    ///
    /// # Errors
    ///
    /// Returns an error if the store cannot be read.
    #[cfg(test)]
    pub(crate) fn series_ids(&self, policy_id: &str) -> Result<Vec<String>> {
        let mut ids = Vec::new();
        let mut cursor = None;
        loop {
            let (part, done) = self.series_ids_part(policy_id, &mut cursor)?;
            ids.extend(part);
            if done {
                return Ok(ids);
            }
        }
    }

    /// Reads a bounded part of the series index, resuming at `cursor`.
    ///
    /// Counts raw keys and values before admitting each record. A record that
    /// would exceed the byte budget resumes in the next part; an oversized
    /// record occupies a part alone.
    ///
    /// # Errors
    ///
    /// Returns an error if seeking or reading the series index fails.
    pub(crate) fn series_ids_part(
        &self,
        policy_id: &str,
        cursor: &mut Option<(usize, Vec<u8>)>,
    ) -> Result<(Vec<String>, bool)> {
        #[cfg(test)]
        self.read_gates.enter(policy_id.as_bytes());
        let ranges = policy_series_key_ranges(policy_id);
        let (mut segment, mut from) = cursor.take().unwrap_or_else(|| (0, ranges[0].0.clone()));
        let mut ids = Vec::new();
        let mut records = 0;
        let mut bytes = 0_usize;
        while let Some((_, to)) = ranges.get(segment) {
            let mut read_options = self.read_options();
            read_options.set_iterate_upper_bound(to.as_slice());
            let mut iter = self.db.raw_iterator_cf_opt(self.cf, read_options);
            iter.seek(&from);
            while let Some(key) = iter.key() {
                let record_bytes = key
                    .len()
                    .saturating_add(iter.value().map_or(0, <[u8]>::len));
                if records > 0 && record_bytes > read::RANGE_BYTES.saturating_sub(bytes) {
                    *cursor = Some((segment, key.to_vec()));
                    return Ok((ids, false));
                }
                records += 1;
                bytes = bytes.saturating_add(record_bytes);
                let next = if let Some(id) = key_first_component(key) {
                    if let Ok(id) = std::str::from_utf8(id) {
                        ids.push(id.to_owned());
                    }
                    let mut next = id.to_vec();
                    next.push(0x01);
                    next
                } else {
                    let mut next = key.to_vec();
                    next.push(0x00);
                    next
                };
                if records >= read::RANGE_RECORDS || bytes >= read::RANGE_BYTES {
                    *cursor = Some((segment, next));
                    return Ok((ids, false));
                }
                iter.seek(&next);
            }
            iter.status()
                .with_context(|| format!("cannot read the series of policy {policy_id}"))?;
            segment += 1;
            if let Some((next, _)) = ranges.get(segment) {
                from.clone_from(next);
            }
        }
        Ok((ids, true))
    }
}

impl<'db, T: 'db> StoreSnapshot<'db, T> {
    /// Returns raw rows in timestamp order from this consistent view.
    #[cfg(test)]
    pub(crate) fn timestamp_range_raw_iter(
        &self,
        prefix: &[u8],
        start: Option<DateTime>,
        end: Option<DateTime>,
        cursor: Option<&[u8]>,
        direction: Direction,
    ) -> impl Iterator<Item = Result<RawValue, rocksdb::Error>> + Send + 'db + use<'db, T> {
        RawEventStore::<T> {
            db: self.db,
            cf: self.cf,
            append_unique_max_probes: APPEND_UNIQUE_MAX_PROBES,
            phantom: PhantomData,
            #[cfg(test)]
            read_gates: self.read_gates,
        }
        .timestamp_range_raw_iter_with_snapshot(
            prefix,
            start,
            end,
            cursor,
            direction,
            false,
            Some(Arc::clone(&self.snapshot)),
            false,
        )
    }

    /// Returns raw publish rows from this view, including malformed keys.
    ///
    /// See [`RawEventStore::timestamp_range_scan`] for read budgeting.
    pub(crate) fn timestamp_range_scan(
        &self,
        prefix: &[u8],
        start: Option<DateTime>,
        end: Option<DateTime>,
    ) -> impl Iterator<Item = Result<RawValue, rocksdb::Error>> + Send + 'db + use<'db, T> {
        RawEventStore::<T> {
            db: self.db,
            cf: self.cf,
            append_unique_max_probes: APPEND_UNIQUE_MAX_PROBES,
            phantom: PhantomData,
            #[cfg(test)]
            read_gates: self.read_gates,
        }
        .timestamp_range_raw_iter_with_snapshot(
            prefix,
            start,
            end,
            None,
            Direction::Forward,
            false,
            Some(Arc::clone(&self.snapshot)),
            true,
        )
    }
}

impl<'db, T: DeserializeOwned> StoreSnapshot<'db, T> {
    /// Returns decoded rows in timestamp order from this consistent view.
    #[cfg(test)]
    pub(crate) fn timestamp_range_iter(
        &self,
        prefix: &[u8],
        start: Option<DateTime>,
        end: Option<DateTime>,
        cursor: Option<&[u8]>,
        direction: Direction,
    ) -> impl Iterator<Item = Result<KeyValue<T>>> + Send + 'db + use<'db, T>
    where
        T: 'db,
    {
        self.timestamp_range_raw_iter(prefix, start, end, cursor, direction)
            .map(|row| {
                let (key, value) = row?;
                Ok((key, decode_record::<T>(&value)?))
            })
    }

    /// Returns the entries of this view from `from` (inclusive) to `to`
    /// (exclusive), in key order.
    #[must_use]
    pub(crate) fn boundary_iter(&self, from: &[u8], to: &[u8]) -> SnapshotIter<'db, T> {
        #[cfg(test)]
        let gate_sensor = key_first_component(from).unwrap_or(from).to_vec();
        #[cfg(test)]
        self.read_gates.enter(&gate_sensor);
        let mut read_options = self.read_options();
        read_options.set_iterate_upper_bound(to);
        SnapshotIter {
            inner: BoundaryIter::new(self.db.iterator_cf_opt(
                self.cf,
                read_options,
                rocksdb::IteratorMode::From(from, Direction::Forward),
            )),
            _snapshot: Arc::clone(&self.snapshot),
            #[cfg(test)]
            read_gates: self.read_gates,
            #[cfg(test)]
            gate_sensor,
        }
    }
}

/// An iterator over a `StoreSnapshot`.
///
/// It holds the snapshot it reads from, so the snapshot outlives it however
/// long the view that made it lives. `inner` is declared first, so it is
/// dropped before the snapshot is released.
pub(crate) struct SnapshotIter<'db, T> {
    inner: BoundaryIter<'db, T>,
    _snapshot: Arc<Snapshot<'db>>,
    #[cfg(test)]
    read_gates: &'db read_gate::ReadGates,
    #[cfg(test)]
    gate_sensor: Vec<u8>,
}

impl<T: DeserializeOwned> Iterator for SnapshotIter<'_, T> {
    type Item = anyhow::Result<KeyValue<T>>;

    fn next(&mut self) -> Option<Self::Item> {
        #[cfg(test)]
        self.read_gates.enter(&self.gate_sensor);
        self.inner.next()
    }
}

pub struct SensorStore<'db> {
    db: &'db DB,
    cf: &'db ColumnFamily,
}

impl SensorStore<'_> {
    /// Inserts a sensor name and its last active time.
    ///
    /// If the sensor already exists, its last active time is updated.
    pub fn insert(&self, name: &str, last_active: DateTime) -> Result<()> {
        self.db.put_cf(
            self.cf,
            name,
            last_active
                .timestamp_nanos_opt()
                .unwrap_or(i64::MAX)
                .to_be_bytes(),
        )?;
        Ok(())
    }

    /// Returns the names of all sensors.
    pub fn names(&self) -> Vec<Vec<u8>> {
        self.db
            .iterator_cf(self.cf, rocksdb::IteratorMode::Start)
            .flatten()
            .map(|(key, _value)| key.to_vec())
            .collect()
    }

    /// Returns the sensor list that sent the data to ingest.
    pub fn sensor_list(&self) -> HashSet<String> {
        self.db
            .iterator_cf(self.cf, rocksdb::IteratorMode::Start)
            .flatten()
            .map(|(key, _)| String::from_utf8(key.to_vec()).expect("from utf8"))
            .collect()
    }

    pub fn delete(&self, name: &str) -> Result<()> {
        self.db.delete_cf(self.cf, name)?;
        Ok(())
    }
}

// RocksDB must manage thread safety for `ColumnFamily`.
// See rust-rocksdb/rust-rocksdb#407.
unsafe impl Send for SensorStore<'_> {}

pub struct CustomerDeletionJobStore<'db> {
    db: &'db DB,
    cf: &'db ColumnFamily,
}

impl CustomerDeletionJobStore<'_> {
    pub fn create(&self, customer_id: u32, job: &CustomerDataDeletion) -> Result<()> {
        if self
            .db
            .get_cf(self.cf, customer_id.to_be_bytes())?
            .is_some()
        {
            bail!("customer deletion job already exists for customer {customer_id}");
        }
        self.put(customer_id, job)
    }

    pub fn get(&self, customer_id: u32) -> Result<Option<CustomerDataDeletion>> {
        self.db
            .get_cf(self.cf, customer_id.to_be_bytes())?
            .map(|value| bincode::deserialize(&value).context("invalid customer deletion job"))
            .transpose()
    }

    /// Returns every persisted job in ascending customer ID order.
    pub fn list_all(&self) -> Result<Vec<(u32, CustomerDataDeletion)>> {
        self.db
            .iterator_cf(self.cf, rocksdb::IteratorMode::Start)
            .map(|entry| {
                let (key, value) = entry.context("cannot iterate customer deletion jobs")?;
                let customer_id = u32::from_be_bytes(key.as_ref().try_into().map_err(|_| {
                    anyhow!(
                        "invalid customer deletion job key length: expected 4 bytes, got {}",
                        key.len()
                    )
                })?);
                let job = bincode::deserialize(&value).with_context(|| {
                    format!("invalid customer deletion job for customer {customer_id}")
                })?;
                Ok((customer_id, job))
            })
            .collect()
    }

    pub fn update(&self, customer_id: u32, job: &CustomerDataDeletion) -> Result<()> {
        if self
            .db
            .get_cf(self.cf, customer_id.to_be_bytes())?
            .is_none()
        {
            bail!("customer deletion job does not exist for customer {customer_id}");
        }
        self.put(customer_id, job)
    }

    /// Removes a customer's job, which is how a request refused by shutdown
    /// undoes the `InProgress` job it had already written.
    pub fn delete(&self, customer_id: u32) -> Result<()> {
        self.db.delete_cf(self.cf, customer_id.to_be_bytes())?;
        Ok(())
    }

    fn put(&self, customer_id: u32, job: &CustomerDataDeletion) -> Result<()> {
        let value = bincode::serialize(job).context("cannot serialize customer deletion job")?;
        self.db
            .put_cf(self.cf, customer_id.to_be_bytes(), value)
            .context("cannot persist customer deletion job")
    }
}

// RocksDB must manage thread safety for `ColumnFamily`.
// See rust-rocksdb/rust-rocksdb#407.
unsafe impl Send for CustomerDeletionJobStore<'_> {}

#[allow(clippy::module_name_repetitions)]
#[derive(Default, Debug, Clone)]
pub struct StorageKey(Vec<u8>);

impl StorageKey {
    #[must_use]
    pub fn builder() -> StorageKeyBuilder {
        StorageKeyBuilder::default()
    }

    pub fn timestamp_builder() -> StorageTimestampKeyBuilder {
        StorageTimestampKeyBuilder::default()
    }

    pub fn key(self) -> Vec<u8> {
        self.0
    }
}

pub trait KeyExtractor {
    fn get_start_key(&self) -> &str;
    fn get_mid_key(&self) -> Option<Vec<u8>>;
    fn get_range_end_key(&self) -> (Option<DateTime>, Option<DateTime>);
}

pub trait TimestampKeyExtractor {
    fn get_range_start_key(&self) -> (Option<DateTime>, Option<DateTime>);
}

#[allow(clippy::module_name_repetitions)]
#[derive(Default, Debug, Clone)]
pub struct StorageKeyBuilder {
    pre_key: Vec<u8>,
}

impl StorageKeyBuilder {
    pub fn start_key(mut self, key: &str) -> Self {
        let start_key = key.as_bytes();
        self.pre_key.reserve(start_key.len() + 1);
        self.pre_key.extend_from_slice(start_key);
        self.pre_key.push(0);
        self
    }

    pub fn mid_key(mut self, key: Option<Vec<u8>>) -> Self {
        if let Some(mid_key) = key {
            self.pre_key.reserve(mid_key.len() + 1);
            self.pre_key.extend_from_slice(&mid_key);
            self.pre_key.push(0);
        }
        self
    }

    pub fn end_key(mut self, key: i64) -> Self {
        self.pre_key.reserve(TIMESTAMP_SIZE);
        self.pre_key.extend_from_slice(&key.to_be_bytes());
        self
    }

    pub fn build(self) -> StorageKey {
        StorageKey(self.pre_key)
    }
}

#[allow(clippy::module_name_repetitions)]
#[derive(Default, Debug, Clone)]
pub struct StorageTimestampKeyBuilder {
    pre_key: Vec<u8>,
}

impl StorageTimestampKeyBuilder {
    pub fn start_key(mut self, key: i64) -> Self {
        self.pre_key.reserve(TIMESTAMP_SIZE);
        self.pre_key.extend_from_slice(&key.to_be_bytes());
        self
    }

    pub fn mid_key(mut self, key: u64) -> Self {
        let mid_key = key.to_be_bytes();
        self.pre_key.reserve(mid_key.len());
        self.pre_key.extend_from_slice(&mid_key);
        self
    }

    pub fn build(self) -> StorageKey {
        StorageKey(self.pre_key)
    }
}

pub type KeyValue<T> = (Box<[u8]>, T);

/// The result of looking up one key: its value if stored, or the lookup error.
pub type CheckedValue = Result<Option<Vec<u8>>, rocksdb::Error>;
pub type RawValue = (Box<[u8]>, Box<[u8]>);

#[cfg(test)]
thread_local! {
    static FILTERED_ITER_ERROR: std::cell::RefCell<Option<(rocksdb::Error, bool, Option<&'static str>)>> = const { std::cell::RefCell::new(None) };
    static CHECKED_RECORDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Returns how many records the filtered iterators of this thread have decoded
/// and checked since the last call.
#[cfg(test)]
pub(crate) fn take_checked_records() -> usize {
    CHECKED_RECORDS.take()
}

#[cfg(test)]
pub(crate) fn inject_filtered_iter_error(error: rocksdb::Error) {
    FILTERED_ITER_ERROR.with(|slot| *slot.borrow_mut() = Some((error, false, None)));
}

#[cfg(test)]
pub(crate) fn inject_filtered_iter_error_after_record(error: rocksdb::Error) {
    FILTERED_ITER_ERROR.with(|slot| *slot.borrow_mut() = Some((error, true, None)));
}

#[cfg(test)]
pub(crate) fn inject_filtered_iter_error_for<T>(error: rocksdb::Error, after_record: bool) {
    FILTERED_ITER_ERROR.with(|slot| {
        *slot.borrow_mut() = Some((error, after_record, Some(std::any::type_name::<T>())));
    });
}

pub struct FilteredIter<'d, T, F: RawEventFilter = crate::graphql::NetworkFilter> {
    inner: Box<dyn Iterator<Item = Result<RawValue, rocksdb::Error>> + Send + 'd>,
    filter: &'d F,
    minimum_key_len: usize,
    /// The number of records skipped because they failed to deserialize,
    /// reported once when the iterator is dropped.
    skipped: usize,
    /// The sensor in the key of the first skipped record, reported with
    /// `skipped`.
    skipped_sensor: Option<String>,
    #[cfg(test)]
    returned_record: bool,
    kind: PhantomData<fn() -> T>,
}

impl<'d, T, F: RawEventFilter> FilteredIter<'d, T, F> {
    pub fn new(
        inner: impl Iterator<Item = Result<RawValue, rocksdb::Error>> + Send + 'd,
        filter: &'d F,
    ) -> Self {
        Self {
            inner: Box::new(inner),
            filter,
            minimum_key_len: 0,
            skipped: 0,
            skipped_sensor: None,
            #[cfg(test)]
            returned_record: false,
            kind: PhantomData,
        }
    }
}

impl<T, F: RawEventFilter> FilteredIter<'_, T, F> {
    /// Sets the minimum key length checked after raw read budgeting.
    #[must_use]
    pub(crate) fn with_minimum_key_len(mut self, minimum_key_len: usize) -> Self {
        self.minimum_key_len = minimum_key_len;
        self
    }

    /// Returns whether the key has enough bytes to hold its timestamp.
    #[must_use]
    pub(crate) fn valid_key(&self, key: &[u8]) -> bool {
        key.len() >= self.minimum_key_len
    }
}

impl<T, F: RawEventFilter> Drop for FilteredIter<'_, T, F> {
    fn drop(&mut self) {
        if self.skipped > 0 {
            let kind = std::any::type_name::<T>();
            let kind = kind.rsplit("::").next().unwrap_or(kind);
            let sensor = self.skipped_sensor.as_deref().unwrap_or_default();
            warn!(kind = %kind, %sensor, skipped = self.skipped, "Failed to decode events");
        }
    }
}

impl<T, F: RawEventFilter> FilteredIter<'_, T, F>
where
    T: DeserializeOwned + EventFilter,
{
    /// Reads the next stored record without decoding it or checking it against
    /// the filter, which `check` does.
    pub(crate) fn read_next(&mut self) -> Option<Result<RawValue, rocksdb::Error>> {
        #[cfg(test)]
        let injected = FILTERED_ITER_ERROR.with(|slot| {
            let mut slot = slot.borrow_mut();
            if slot.as_ref().is_some_and(|(_, after_record, target)| {
                target.is_none_or(|target| target == std::any::type_name::<T>())
                    && (!after_record || self.returned_record)
            }) {
                slot.take().map(|(error, _, _)| error)
            } else {
                None
            }
        });
        #[cfg(not(test))]
        let injected: Option<rocksdb::Error> = None;
        if let Some(error) = injected {
            return Some(Err(error));
        }
        self.inner.next()
    }

    /// Decodes a record that `read_next` returned, and returns it only if it
    /// can be decoded and matches the filter.
    pub(crate) fn check(&mut self, key: &[u8], value: &[u8]) -> Option<T> {
        if !self.valid_key(key) {
            return None;
        }
        #[cfg(test)]
        CHECKED_RECORDS.set(CHECKED_RECORDS.get() + 1);
        let Ok(value) = decode_record::<T>(value) else {
            self.skipped += 1;
            if self.skipped_sensor.is_none() {
                let sensor = key.split(|&byte| byte == 0).next().unwrap_or_default();
                self.skipped_sensor = Some(String::from_utf8_lossy(sensor).into_owned());
            }
            return None;
        };
        if !self.filter.matches(key, &value) {
            return None;
        }
        #[cfg(test)]
        {
            self.returned_record = true;
        }
        Some(value)
    }
}

impl<T, F: RawEventFilter> Iterator for FilteredIter<'_, T, F>
where
    T: DeserializeOwned + EventFilter,
{
    type Item = Result<KeyValue<T>, rocksdb::Error>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let (key, value) = match self.read_next()? {
                Ok(item) => item,
                Err(error) => return Some(Err(error)),
            };
            if let Some(value) = self.check(&key, &value) {
                return Some(Ok((key, value)));
            }
        }
    }
}

pub struct BoundaryIter<'d, T> {
    inner: DBIteratorWithThreadMode<'d, DB>,
    phantom: PhantomData<T>,
}

impl<'d, T> BoundaryIter<'d, T> {
    pub fn new(inner: DBIteratorWithThreadMode<'d, DB>) -> Self {
        Self {
            inner,
            phantom: PhantomData,
        }
    }
}

impl<T> Iterator for BoundaryIter<'_, T>
where
    T: DeserializeOwned,
{
    type Item = anyhow::Result<KeyValue<T>>;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|item| match item {
            Ok((key, value)) => decode_record::<T>(&value)
                .map(|value| (key, value))
                .map_err(Into::into),

            Err(e) => Err(e.into()),
        })
    }
}

pub struct Iter<'d> {
    inner: DBIteratorWithThreadMode<'d, DB>,
}

impl<'d> Iter<'d> {
    #[allow(dead_code)]
    pub fn new(inner: DBIteratorWithThreadMode<'d, DB>) -> Self {
        Self { inner }
    }
}

impl Iterator for Iter<'_> {
    type Item = anyhow::Result<RawValue>;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|item| match item {
            Ok((key, value)) => Ok((key, value)),
            Err(e) => Err(e.into()),
        })
    }
}

/// The timestamps, in nanoseconds since the Unix epoch, before which a
/// retention pass deletes records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RetentionCutoffs {
    /// The cutoff for every column family other than the operation log,
    /// derived from `retention`.
    data: i64,
    /// The cutoff for the operation log, derived from `oplog_retention`.
    oplog: i64,
}

/// Performs one iteration of synchronous RocksDB retention cleanup.
///
/// Cancellation skips stores that have not begun and returns successfully.
/// Grouped stores and periodic time series also stop between their groups
/// or series, finishing the current store's flush and compaction first.
///
/// `warned_malformed_series` belongs to the pass, not the iteration: every
/// iteration of one pass gets the same flag, so a periodic time series key
/// without a policy ID, which survives every iteration, is warned about once
/// per pass rather than once per iteration.
fn retain_cleanup_iteration(
    db: &Database,
    cutoffs: RetentionCutoffs,
    warned_malformed_series: &AtomicBool,
    cancel: &CancellationToken,
) -> Result<()> {
    if cancel.is_cancelled() {
        return Ok(());
    }
    let sensors = db.sensors_store()?.names();
    let all_store = db.retain_period_store()?;

    for sensor in sensors {
        let mut prefix = sensor;
        prefix.push(0x00);

        for store in &all_store.standard_cfs {
            if cancel.is_cancelled() {
                return Ok(());
            }
            retain_timestamp_ranges(store, &prefix, cutoffs.data)?;
            #[cfg(test)]
            retention_checkpoint(RetentionCheckpoint::Store);
        }

        for store in &all_store.non_standard_cfs {
            if cancel.is_cancelled() {
                return Ok(());
            }
            retain_sensor_groups(store, &prefix, cutoffs.data, cancel)?;
            #[cfg(test)]
            retention_checkpoint(RetentionCheckpoint::Store);
        }
    }

    if cancel.is_cancelled() {
        return Ok(());
    }
    retain_periodic_time_series(
        &all_store.periodic_time_series,
        cutoffs.data,
        warned_malformed_series,
        cancel,
    )?;
    #[cfg(test)]
    retention_checkpoint(RetentionCheckpoint::Store);
    if cancel.is_cancelled() {
        return Ok(());
    }
    retain_timestamp_ranges(&all_store.op_log_cf, &[], cutoffs.oplog)?;
    #[cfg(test)]
    retention_checkpoint(RetentionCheckpoint::Store);

    Ok(())
}

/// Returns the byte ranges containing timestamps strictly below `cutoff`,
/// compared as signed integers, including any suffix after the timestamp.
///
/// `prefix` is empty for 16-byte operation log keys, or ends in a separator.
fn expired_timestamp_ranges(prefix: &[u8], cutoff: i64) -> Vec<(Vec<u8>, Vec<u8>)> {
    timestamp_ranges(prefix, i64::MIN, Some(cutoff))
}

/// Returns the byte ranges containing the timestamps from `start` up to but
/// not including `end`, or all from `start` on without an `end`, compared as
/// signed integers, including any suffix after the timestamp.
///
/// Two's-complement timestamps sort with all non-negative values first and
/// negative values second. Each half therefore needs its own range.
/// `prefix` is empty for 16-byte operation log keys, or ends in a separator.
fn timestamp_ranges(prefix: &[u8], start: i64, end: Option<i64>) -> Vec<(Vec<u8>, Vec<u8>)> {
    const OPLOG_RANGE_END: [u8; 17] = [0xFF; 17];

    let timestamp_key = |timestamp: i64| {
        let mut key = prefix.to_vec();
        key.extend_from_slice(&timestamp.to_be_bytes());
        key
    };
    let mut ranges = Vec::with_capacity(2);
    let first = start.max(0);
    if end.is_none_or(|end| end > first) {
        // The key of `i64::MIN` follows every key of `i64::MAX`.
        ranges.push((timestamp_key(first), timestamp_key(end.unwrap_or(i64::MIN))));
    }
    if start < 0 {
        match end {
            Some(end) if end < 0 => {
                if start < end {
                    ranges.push((timestamp_key(start), timestamp_key(end)));
                }
            }
            _ => {
                let mut after_last = prefix.to_vec();
                if let Some(last) = after_last.last_mut() {
                    debug_assert_eq!(*last, 0x00);
                    *last += 1;
                } else {
                    // Longer than every operation log key, even one of all 0xFF.
                    after_last.extend_from_slice(&OPLOG_RANGE_END);
                }
                ranges.push((timestamp_key(start), after_last));
            }
        }
    }
    ranges
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RetentionCheckpoint {
    RangeDeleted,
    Store,
    Group,
    Series,
}

#[cfg(test)]
type RetentionHook = Box<dyn FnMut(RetentionCheckpoint)>;

#[cfg(test)]
thread_local! {
    static RETENTION_CHECKPOINT: std::cell::RefCell<Option<RetentionHook>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn retention_checkpoint(checkpoint: RetentionCheckpoint) {
    RETENTION_CHECKPOINT.with_borrow_mut(|hook| {
        if let Some(hook) = hook {
            hook(checkpoint);
        }
    });
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RetentionDelete {
    Files,
    Keys,
}

#[cfg(test)]
thread_local! {
    static RETENTION_DELETE_ERROR: std::cell::Cell<Option<RetentionDelete>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn check_retention_delete_error(operation: RetentionDelete) -> Result<()> {
    RETENTION_DELETE_ERROR.with(|slot| {
        if slot.get() == Some(operation) {
            slot.take();
            bail!("injected retention deletion failure")
        }
        Ok(())
    })
}

fn retention_delete_files<T>(store: &RawEventStore<'_, T>, from: &[u8], to: &[u8]) -> Result<()> {
    #[cfg(test)]
    check_retention_delete_error(RetentionDelete::Files)?;
    store.db.delete_file_in_range_cf(store.cf, from, to)?;
    Ok(())
}

fn retention_delete_keys<T>(store: &RawEventStore<'_, T>, from: &[u8], to: &[u8]) -> Result<()> {
    #[cfg(test)]
    check_retention_delete_error(RetentionDelete::Keys)?;
    store.db.delete_range_cf(store.cf, from, to)?;
    #[cfg(test)]
    retention_checkpoint(RetentionCheckpoint::RangeDeleted);
    Ok(())
}

/// Deletes expired timestamp ranges from a sensor-prefixed store or the
/// operation log, flushing and compacting each range separately.
fn retain_timestamp_ranges<T>(
    store: &RawEventStore<'_, T>,
    prefix: &[u8],
    cutoff: i64,
) -> Result<()> {
    for (from, to) in expired_timestamp_ranges(prefix, cutoff) {
        store.flush()?;
        if let Err(error) = retention_delete_files(store, &from, &to) {
            warn!(%error, "Failed to delete file in retention range");
            continue;
        }
        store.flush()?;
        if let Err(error) = retention_delete_keys(store, &from, &to) {
            warn!(%error, "Failed to delete retention range");
            continue;
        }
        store.db.compact_range_cf(store.cf, Some(&from), Some(&to));
    }
    Ok(())
}

/// Deletes expired records of every kind or core within one sensor's range.
///
/// Cancellation skips the remaining groups, then flushes and compacts the
/// store before returning, just as a complete walk does.
fn retain_sensor_groups(
    store: &RawEventStore<'_, ()>,
    sensor_prefix: &[u8],
    cutoff: i64,
    cancel: &CancellationToken,
) -> Result<()> {
    let mut sensor_end = sensor_prefix.to_vec();
    *sensor_end
        .last_mut()
        .expect("sensor prefixes include a separator") = 0x01;
    store.flush()?;
    let mut iter = store.db.raw_iterator_cf(store.cf);
    iter.seek(sensor_prefix);
    while let Some(key) = iter.key().filter(|key| *key < sensor_end.as_slice()) {
        if cancel.is_cancelled() {
            break;
        }
        let group = key
            .len()
            .checked_sub(TIMESTAMP_SIZE)
            .filter(|&len| len > sensor_prefix.len())
            .and_then(|len| key.get(..len))
            .filter(|group| group.last() == Some(&0x00));
        let next = if let Some(group) = group {
            for (from, to) in expired_timestamp_ranges(group, cutoff) {
                if let Err(error) = retention_delete_files(store, &from, &to) {
                    warn!(%error, "Failed to delete file in group retention range");
                    continue;
                }
                if let Err(error) = retention_delete_keys(store, &from, &to) {
                    warn!(%error, "Failed to delete group retention range");
                }
            }
            let mut next = group.to_vec();
            *next.last_mut().expect("group prefixes end in a separator") = 0x01;
            next
        } else {
            let mut next = key.to_vec();
            next.push(0x00);
            next
        };
        iter.seek(&next);
        #[cfg(test)]
        retention_checkpoint(RetentionCheckpoint::Group);
    }
    iter.status().with_context(|| {
        format!("failed to walk retention groups for sensor prefix {sensor_prefix:?}")
    })?;
    drop(iter);
    store.flush()?;
    store
        .db
        .compact_range_cf(store.cf, Some(sensor_prefix), Some(&sensor_end));
    Ok(())
}

/// Deletes the periodic time series windows that start before `cutoff`.
///
/// Series are keyed by series ID (`P` or `P/<IP>` for a policy `P`), then
/// window start, so the sensor-prefixed range deletes the other column
/// families get match none of them; walking the names in the `sensors` store
/// would leave every window in place forever, including those of deleted
/// policies. The IDs are not recorded anywhere else, so the walk reads them
/// from the keys themselves: it range-deletes the expired windows of one ID,
/// seeks past every key of that ID, and repeats until the column family runs
/// out.
///
/// A key with no `0x00` byte carries no ID this walk can tell apart from its
/// timestamp, so it is left alone and skipped. The first such key warns and
/// sets `warned_malformed`; the rest of the pass stays quiet about them.
/// Cancellation skips the remaining series, then finishes the store's flush
/// and compaction.
fn retain_periodic_time_series(
    store: &RawEventStore<'_, ()>,
    cutoff: i64,
    warned_malformed: &AtomicBool,
    cancel: &CancellationToken,
) -> Result<()> {
    let mut iter = store.db.raw_iterator_cf(store.cf);
    iter.seek_to_first();
    while let Some(key) = iter.key() {
        if cancel.is_cancelled() {
            break;
        }
        let id = key
            .iter()
            .position(|&b| b == 0x00)
            .and_then(|id_len| key.get(..id_len));
        let next = if let Some(id) = id {
            let mut prefix = id.to_vec();
            prefix.push(0x00);
            for (from, to) in expired_timestamp_ranges(&prefix, cutoff) {
                if let Err(error) = retention_delete_files(store, &from, &to) {
                    warn!(%error, "Failed to delete file in range for periodic time series");
                    continue;
                }
                if let Err(error) = retention_delete_keys(store, &from, &to) {
                    warn!(%error, "Failed to delete range for periodic time series");
                }
            }

            // `id 0x01` sorts after every `id 0x00 ...` key and before the key
            // of any other ID.
            let mut next = id.to_vec();
            next.push(0x01);
            next
        } else {
            if !warned_malformed.swap(true, Ordering::Relaxed) {
                warn!("Skipping periodic time series keys without a policy ID separator");
            }
            let mut next = key.to_vec();
            next.push(0x00);
            next
        };
        iter.seek(&next);
        #[cfg(test)]
        retention_checkpoint(RetentionCheckpoint::Series);
    }
    iter.status()
        .context("failed to walk the periodic time series column family")?;
    // Released first so the files it pins do not outlive the compaction.
    drop(iter);

    store.flush()?;
    store
        .db
        .compact_range_cf(store.cf, None::<&[u8]>, None::<&[u8]>);
    Ok(())
}

/// How long a cleanup pass waits before retrying an iteration whose blocking
/// task failed to join.
const BLOCKING_JOIN_BACKOFF: Duration = Duration::from_secs(1);

/// One day, in nanoseconds.
///
/// The step by which a pass relaxes its retention timestamp when disk usage
/// stays above `USAGE_LOW` after an iteration.
const ONE_DAY_TIMESTAMP_NANOS: i64 = 86_400_000_000_000;

/// How a cleanup pass ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PassOutcome {
    /// The pass ran every iteration it wanted to run.
    Completed,
    /// The pass observed cancellation and stopped early.
    Cancelled,
}

/// Applies the shortened retention windows a pass runs under while the disk is
/// over `USAGE_THRESHOLD`.
///
/// Returns the cutoffs the pass starts from, both moved a day forward under
/// disk pressure, and whether it runs under disk pressure — the flag
/// [`retain_cleanup_pass`] reads to decide whether asking the filesystem about
/// usage again is worth it.
///
/// `over_threshold` is passed in rather than read here so that the decision
/// this makes is exercised by tests, which have no disk to fill.
fn open_under_disk_pressure(
    cutoffs: RetentionCutoffs,
    over_threshold: bool,
) -> (RetentionCutoffs, bool) {
    if !over_threshold {
        return (cutoffs, false);
    }
    info!(
        "Disk usage is over {USAGE_THRESHOLD}%. \
        Retention period is temporarily reduced."
    );
    (
        RetentionCutoffs {
            data: cutoffs.data.saturating_add(ONE_DAY_TIMESTAMP_NANOS),
            oplog: cutoffs.oplog.saturating_add(ONE_DAY_TIMESTAMP_NANOS),
        },
        true,
    )
}

/// Moves the retention windows a further day forward for a pass that is still
/// over `USAGE_LOW` after an iteration.
///
/// Each cutoff moves on its own: one whose next step would pass
/// `now_timestamp` stays where it is while the other may still move.
///
/// Returns `None` when the pass is done: either the disk has come back under
/// `USAGE_LOW`, or both windows have caught up with `now_timestamp` and every
/// record the retention policy allows deleting is already gone, so no further
/// iteration could bring usage down.
///
/// `still_over_low` is passed in rather than read here so that the decision
/// this makes is exercised by tests, which have no disk to fill.
fn relax_retention_timestamp(
    cutoffs: RetentionCutoffs,
    now_timestamp: i64,
    still_over_low: bool,
) -> Option<RetentionCutoffs> {
    if !still_over_low {
        info!("Disk usage is under {USAGE_LOW}%");
        return None;
    }
    let relax = |cutoff: i64| {
        let relaxed = cutoff.saturating_add(ONE_DAY_TIMESTAMP_NANOS);
        (relaxed <= now_timestamp).then_some(relaxed)
    };
    let (data, oplog) = (relax(cutoffs.data), relax(cutoffs.oplog));
    if data.is_none() && oplog.is_none() {
        warn!("cannot delete data to usage under {USAGE_LOW}");
        return None;
    }
    Some(RetentionCutoffs {
        data: data.unwrap_or(cutoffs.data),
        oplog: oplog.unwrap_or(cutoffs.oplog),
    })
}

/// Runs the blocking cleanup iterations of one retention pass.
///
/// A pass is normally a single iteration. It repeats only while disk usage
/// stays above `USAGE_LOW`, each repeat relaxing `cutoffs` by a further day
/// until the pass either brings usage down or reaches `now_timestamp` with
/// nothing left to give.
///
/// `spawn_iteration` is what the pass calls to put one iteration on the
/// blocking pool; taking it as an argument is what lets a test drive the
/// cancellation and failure branches below without a database behind them.
///
/// # Cancellation
///
/// The pass never abandons an iteration it has already started: a blocking
/// task holds a database handle, and returning while it still runs would let
/// the lifecycle owner close the database underneath it. It stops between
/// iterations and, within an iteration, between stores, groups and series,
/// finishing the current store's flush and compaction. The permitted loss is
/// the cleanup that was not started yet. Nothing is lost by that: retention
/// only deletes data that has aged out, and data that has aged out stays aged
/// out, so the next pass — in this generation or the next — deletes exactly
/// what this one skipped.
///
/// # Errors
///
/// Returns an error if an iteration reports one, or if an iteration's blocking
/// task cannot be joined while cancellation is in progress. A join failure
/// outside shutdown is retried after [`BLOCKING_JOIN_BACKOFF`] instead.
async fn retain_cleanup_pass<F>(
    cancel: &CancellationToken,
    db_path: &Path,
    mut cutoffs: RetentionCutoffs,
    now_timestamp: i64,
    usage_flag: bool,
    mut spawn_iteration: F,
) -> Result<PassOutcome>
where
    F: FnMut(RetentionCutoffs) -> JoinHandle<Result<()>>,
{
    loop {
        // Nothing is in flight here, so this is the cheap place to stop: the
        // iteration that is not scheduled is the one the next pass picks up.
        if cancel.is_cancelled() {
            return Ok(PassOutcome::Cancelled);
        }

        // Awaited, never aborted. `JoinHandle::abort` cannot stop a blocking
        // task that has already begun anyway, so aborting would only detach a
        // live RocksDB operation from the task that is supposed to be waiting
        // for it.
        match spawn_iteration(cutoffs).await {
            Ok(Ok(())) => {}
            // A cleanup error is the pass's own failure and is surfaced
            // whether or not shutdown is under way.
            Ok(Err(e)) => return Err(e),
            // The blocking task panicked or was aborted. During shutdown there
            // is no next pass to retry it, so it leaves through the return
            // value rather than a log line nobody is watching for.
            Err(e) if cancel.is_cancelled() => return Err(e.into()),
            Err(e) => {
                warn!(
                    "retention cleanup blocking task failed: {e}; \
                    retrying after backoff"
                );
                if cancel
                    .run_until_cancelled(time::sleep(BLOCKING_JOIN_BACKOFF))
                    .await
                    .is_none()
                {
                    return Ok(PassOutcome::Cancelled);
                }
                continue;
            }
        }

        // The iteration that was in flight has finished. Report the stop here
        // rather than falling through to the disk-usage decision, which would
        // announce a pass that shutdown cut short as a completed one.
        if cancel.is_cancelled() {
            return Ok(PassOutcome::Cancelled);
        }

        // Only a pass that started because the disk was over `USAGE_THRESHOLD`
        // has a reason to look at usage again, so the check is behind
        // `usage_flag` rather than beside it: a pass on a healthy disk asks
        // the filesystem nothing.
        if !usage_flag {
            return Ok(PassOutcome::Completed);
        }
        let still_over_low = !cfg!(test) && check_db_usage(db_path).1;
        let Some(relaxed) = relax_retention_timestamp(cutoffs, now_timestamp, still_over_low)
        else {
            return Ok(PassOutcome::Completed);
        };
        cutoffs = relaxed;
    }
}

/// Deletes data that has aged out of the retention window, once per
/// `interval`, until `cancel` is cancelled.
///
/// This is the retention subsystem's entry task. It is registered in the
/// generation's top-level tracker, which is where `cancel` comes from and what
/// waits for this function to return; the lifecycle owner keeps the
/// [`JoinHandle`] so the value returned here — and a panic in place of one —
/// stays observable.
///
/// # Cancellation
///
/// Once cancellation begins no further pass is scheduled, and a pass that is
/// under way stops before the next store, group or periodic time series. A
/// store already begun finishes its flush, deletion and compaction before
/// stopping. The cleanup that shutdown defers this way is not lost work:
/// expired data stays expired, so the next pass deletes it. This function
/// never returns while an iteration is still running on the blocking pool,
/// because the caller closes the database as soon as this returns.
///
/// # Exclusion with customer data deletion
///
/// Customer data deletion is the other bulk range delete over this store, and
/// the two never overlap. `deletion_coordination` is the state they agree on:
/// a cycle that comes due while a deletion is in flight is skipped rather than
/// queued, for the same reason cancellation may skip one — expired data stays
/// expired, so the next cycle deletes what this one did not. While a cycle
/// holds the claim, a deletion request is refused instead.
///
/// # Errors
///
/// Returns an error if either retention period cannot be expressed in
/// nanoseconds, or if a cleanup pass fails.
pub async fn retain_periodically(
    interval: Duration,
    retention_period: Duration,
    oplog_retention_period: Duration,
    db: Database,
    cancel: CancellationToken,
    deletion_coordination: Arc<CustomerDeletionCoordinator>,
) -> Result<()> {
    retain_periodically_with_hook(
        interval,
        retention_period,
        oplog_retention_period,
        db,
        cancel,
        deletion_coordination,
        || {},
    )
    .await
}

async fn retain_periodically_with_hook(
    interval: Duration,
    retention_period: Duration,
    oplog_retention_period: Duration,
    db: Database,
    cancel: CancellationToken,
    deletion_coordination: Arc<CustomerDeletionCoordinator>,
    before_cleanup: impl Fn() + Send + Sync + 'static,
) -> Result<()> {
    let before_cleanup = Arc::new(before_cleanup);

    let mut itv = time::interval(interval);
    let retention_duration = i64::try_from(retention_period.as_nanos())?;
    let oplog_retention_duration = i64::try_from(oplog_retention_period.as_nanos())?;
    loop {
        select! {
            // Biased so that a tick that came due in the same poll as the
            // cancellation cannot win the race and open one more pass.
            biased;
            () = cancel.cancelled() => return Ok(()),
            _ = itv.tick() => {}
        }

        // Ahead of the claim: both this expiry and customer data deletion
        // only delete from these column families, so they may run at the
        // same time, and a deletion in progress is no reason to skip it.
        expire_endpoint_history(&db).await;

        // Claimed for the whole cycle and released when the guard goes out
        // of scope at the end of this iteration, on every path out of it. The
        // claim is a flag, not a held lock: nothing below waits on a mutex.
        let Some(_retention_guard) = deletion_coordination.begin_retention() else {
            // The running total goes with the line so an operator who finds
            // retention quiet can see whether this is one deletion it gave way
            // to or a store it has been kept off for a while.
            info!(
                skipped_cycles = deletion_coordination.skipped_retention_cycles(),
                "Skipping the retention cleanup: a customer data deletion is in progress."
            );
            continue;
        };

        info!("Begin to cleanup the database based on retention period.");
        let now = DateTime::now();
        let cutoffs = RetentionCutoffs {
            data: now.timestamp_nanos_opt().unwrap_or(retention_duration) - retention_duration,
            oplog: now
                .timestamp_nanos_opt()
                .unwrap_or(oplog_retention_duration)
                - oplog_retention_duration,
        };
        let (cutoffs, usage_flag) =
            open_under_disk_pressure(cutoffs, !cfg!(test) && check_db_usage(db.path()).0);

        let now_timestamp = now.timestamp_nanos_opt().unwrap_or(0);
        // One per pass, so that each pass warns about malformed series keys
        // once however many iterations disk pressure makes it run.
        let warned_malformed_series = Arc::new(AtomicBool::new(false));
        let outcome = retain_cleanup_pass(
            &cancel,
            db.path(),
            cutoffs,
            now_timestamp,
            usage_flag,
            |cutoffs| {
                let db = db.clone();
                let warned_malformed_series = Arc::clone(&warned_malformed_series);
                let before_cleanup = Arc::clone(&before_cleanup);
                let cancel = cancel.clone();
                tokio::task::spawn_blocking(move || {
                    before_cleanup();
                    retain_cleanup_iteration(&db, cutoffs, &warned_malformed_series, &cancel)
                })
            },
        )
        .await?;

        if outcome == PassOutcome::Cancelled {
            info!("Retention cleanup stopped; the next pass will continue the cleanup.");
            return Ok(());
        }
        info!("Database cleanup completed.");
    }
}

/// Deletes the endpoint loss records and events received
/// [`endpoint::ENDPOINT_HISTORY_RETENTION_NS`] or more ago.
///
/// It runs once per retention cycle, in every generation, whether or not the
/// endpoint entry is open: what the entry wrote while it was open must expire
/// after it closes too. A failure is logged and left to the next cycle, which
/// deletes whatever this one did not; it does not stop retention. The blocking
/// task is awaited, never abandoned, for the reason [`retain_cleanup_pass`]
/// gives.
async fn expire_endpoint_history(db: &Database) {
    let db = db.clone();
    let now_ns = DateTime::now().timestamp_nanos_opt().unwrap_or(i64::MAX);
    report_endpoint_expiry(
        tokio::task::spawn_blocking(move || db.expire_endpoint_history(now_ns)).await,
    );
}

/// Logs the outcome of one [`expire_endpoint_history`] run: what it deleted,
/// or why it could not.
fn report_endpoint_expiry(
    outcome: std::result::Result<Result<endpoint::ExpiredEndpointHistory>, tokio::task::JoinError>,
) {
    match outcome {
        Ok(Ok(expired)) => debug!(
            losses = expired.losses,
            events = expired.events,
            "Deleted expired endpoint loss records and events"
        ),
        Ok(Err(error)) => warn!(
            error = %format_args!("{error:#}"),
            "Cannot delete expired endpoint loss records and events"
        ),
        Err(error) => warn!(%error, "Deleting expired endpoint loss records and events failed"),
    }
}

/// Measures the filesystem holding `path`, returning used and available bytes.
fn disk_usage(path: &Path) -> Result<(u64, u64)> {
    fn widen<T: Into<u64>>(value: T) -> u64 {
        value.into()
    }

    let stats = nix::sys::statvfs::statvfs(path)?;
    let fragment_size = widen(stats.fragment_size());
    let used = widen(stats.blocks())
        .saturating_sub(widen(stats.blocks_free()))
        .saturating_mul(fragment_size);
    let available = widen(stats.blocks_available()).saturating_mul(fragment_size);
    Ok((used, available))
}

/// Returns whether disk usage exceeds `USAGE_THRESHOLD` and `USAGE_LOW`.
fn disk_pressure(used: u64, available: u64) -> (bool, bool) {
    let usage = used
        .saturating_mul(100)
        .checked_div(used.saturating_add(available))
        .unwrap_or(0);
    (usage > USAGE_THRESHOLD, usage > USAGE_LOW)
}

fn check_db_usage(path: &Path) -> (bool, bool) {
    match disk_usage(path) {
        Ok((used, available)) => {
            let pressure = disk_pressure(used, available);
            debug!(used, available, "Database filesystem usage");
            pressure
        }
        Err(error) => {
            warn!(path = %path.display(), %error, "Cannot measure database filesystem usage");
            (false, false)
        }
    }
}

fn level_base_bytes(megabytes: u64) -> u64 {
    megabytes.saturating_mul(1024 * 1024)
}

pub(crate) fn rocksdb_options(db_options: &DbOptions) -> (Options, Options) {
    let max_bytes = level_base_bytes(db_options.max_mb_of_level_base);
    let mut db_opts = Options::default();
    db_opts.create_if_missing(true);
    db_opts.create_missing_column_families(true);
    db_opts.set_max_open_files(db_options.max_open_files);
    db_opts.set_keep_log_file_num(10);
    db_opts.set_stats_dump_period_sec(3600);
    db_opts.set_max_total_wal_size(max_bytes);
    db_opts.set_manual_wal_flush(true);
    db_opts.increase_parallelism(db_options.num_of_thread);
    db_opts.set_max_subcompactions(db_options.max_subcompactions);

    let mut cf_opts = Options::default();
    cf_opts.set_write_buffer_size((max_bytes / 4).try_into().expect("u64 to usize"));
    cf_opts.set_max_bytes_for_level_base(max_bytes);
    cf_opts.set_target_file_size_base(max_bytes / 10);
    cf_opts.set_target_file_size_multiplier(10);

    if db_options.compression {
        cf_opts.set_compression_type(rocksdb::DBCompressionType::Lz4);
        cf_opts.set_bottommost_compression_type(rocksdb::DBCompressionType::Zstd);
        cf_opts.set_bottommost_zstd_max_train_bytes(0, true);
    } else {
        cf_opts.set_compression_type(rocksdb::DBCompressionType::None);
        cf_opts.set_bottommost_compression_type(rocksdb::DBCompressionType::None);
    }

    (db_opts, cf_opts)
}

pub(crate) fn data_dir_to_db_path(data_dir: &Path) -> PathBuf {
    data_dir.join("db")
}

/// Stores the compression setting to a metadata file.
///
/// # Errors
///
/// Returns an error if the file cannot be created or written to.
fn store_compression_metadata(data_dir: &Path, compression: bool) -> Result<()> {
    let metadata_path = data_dir.join("COMPRESSION");
    let content = if compression { "enabled" } else { "disabled" };
    std::fs::write(metadata_path, content).context("failed to write compression metadata")?;
    Ok(())
}

/// Reads the compression setting from the metadata file.
///
/// Returns `None` if the file doesn't exist (first run).
///
/// # Errors
///
/// Returns an error if the file exists but cannot be read or contains invalid data.
fn read_compression_metadata(data_dir: &Path) -> Result<Option<bool>> {
    let metadata_path = data_dir.join("COMPRESSION");
    if !metadata_path.exists() {
        return Ok(None);
    }

    let content =
        std::fs::read_to_string(&metadata_path).context("failed to read compression metadata")?;
    match content.trim() {
        "enabled" => Ok(Some(true)),
        "disabled" => Ok(Some(false)),
        other => Err(anyhow!("invalid compression metadata: {other}")),
    }
}

/// Validates that the compression setting matches the stored metadata.
///
/// If this is the first run (no metadata file), the setting is stored.
///
/// # Errors
///
/// Returns an error if:
/// - The metadata file cannot be read
/// - The compression setting doesn't match the stored metadata
pub fn validate_compression_metadata(data_dir: &Path, compression: bool) -> Result<()> {
    if let Some(stored_compression) = read_compression_metadata(data_dir)? {
        if stored_compression != compression {
            let stored_str = if stored_compression {
                "enabled"
            } else {
                "disabled"
            };
            let current_str = if compression { "enabled" } else { "disabled" };
            bail!(
                "Compression scheme mismatch: database was created with compression {stored_str}, \
                 but current configuration has compression {current_str}. \
                 Changing compression settings is not supported for existing databases. \
                 Please restore the original compression setting or create a new database."
            );
        }
        Ok(())
    } else {
        info!(
            "First run: storing compression metadata (compression: {})",
            compression
        );
        store_compression_metadata(data_dir, compression)
    }
}

pub fn db_path_and_option(
    data_dir: &Path,
    max_open_files: i32,
    max_mb_of_level_base: u64,
    num_of_thread: i32,
    max_subcompactions: u32,
    compression: bool,
) -> (PathBuf, DbOptions) {
    let db_path = data_dir_to_db_path(data_dir);
    let db_options = DbOptions::new(
        max_open_files,
        max_mb_of_level_base,
        num_of_thread,
        max_subcompactions,
        compression,
    );
    (db_path, db_options)
}

fn to_hms(dur: Duration) -> String {
    let total_sec = dur.as_secs();
    let hours = total_sec / 3600;
    let minutes = (total_sec % 3600) / 60;
    let seconds = total_sec % 60;

    format!("{hours:02}:{minutes:02}:{seconds:02}")
}

pub fn repair_db(
    data_dir: &Path,
    max_open_files: i32,
    max_mb_of_level_base: u64,
    num_of_thread: i32,
    max_subcompactions: u32,
    compression: bool,
) {
    let (db_path, db_options) = db_path_and_option(
        data_dir,
        max_open_files,
        max_mb_of_level_base,
        num_of_thread,
        max_subcompactions,
        compression,
    );
    let start = Instant::now();
    let (db_opts, _) = rocksdb_options(&db_options);
    info!("Starting DB repair");
    match DB::repair(&db_opts, db_path) {
        Ok(()) => info!("DB repair completed successfully"),
        Err(e) => error!("DB repair failed: {e}"),
    }
    let dur = start.elapsed();
    info!("DB repair duration: {}", to_hms(dur));
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use anyhow::anyhow;
    use giganto_client::ingest::host_state::HostState;
    use giganto_client::ingest::network::{CaptureOrigin, Conn};
    use rocksdb::WriteBatch;
    use tempfile::TempDir;
    use tokio::{sync::Barrier, task::JoinSet};
    use tokio_util::sync::CancellationToken;

    use super::{
        APPEND_UNIQUE_MAX_PROBES, BoundaryIter, Database, DbOptions, NON_STANDARD_CFS,
        RAW_DATA_COLUMN_FAMILY_NAMES, RawEventStore, StorageKey, UniqueAppend,
        deletion_coordination::CustomerDeletionCoordinator, read_compression_metadata,
        store_compression_metadata,
    };
    use super::{
        CUSTOMER_DELETION_JOBS_CF, CustomerDataDeletion, CustomerDataDeletionStatus,
        PeriodicTimeSeries,
    };
    use crate::datetime::DateTime;

    #[test]
    fn level_base_byte_conversion_saturates() {
        assert_eq!(super::level_base_bytes(1 << 44), u64::MAX);
        assert_eq!(super::level_base_bytes(u64::MAX), u64::MAX);
        assert_eq!(super::level_base_bytes(262_144), 274_877_906_944);
    }

    #[test]
    fn boundary_options_are_unchanged() {
        const CHILD: &str = "GIGANTO_BOUNDARY_OPTIONS_CHILD";
        const NAME: &str = "storage::tests::boundary_options_are_unchanged";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success(),
                "{stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(stdout.contains("1 passed"), "{stdout}");
            return;
        }
        let soft = nix::sys::resource::getrlimit(nix::sys::resource::Resource::RLIMIT_NOFILE)
            .ok()
            .map(|(soft, _)| soft);
        let cap = *crate::settings::RocksDbLimits::new(soft).open_files().end();
        for (open, level, threads, subcompactions) in [(20, 1, 1, 1), (cap, 262_144, 128, 8)] {
            let dir = tempfile::tempdir().unwrap();
            let options = DbOptions::new(open, level, threads, subcompactions, false);
            let db = Database::open(dir.path(), &options).unwrap();
            let options_file = std::fs::read_dir(dir.path())
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .filter(|path| {
                    path.file_name()
                        .unwrap()
                        .to_string_lossy()
                        .starts_with("OPTIONS-")
                })
                .max()
                .unwrap();
            let content = std::fs::read_to_string(options_file).unwrap();
            let mut section = "";
            let mut checked_db = 0;
            let mut checked_cf = 0;
            for line in content.lines().map(str::trim) {
                if line.starts_with('[') {
                    section = line;
                }
                let Some((key, value)) = line.split_once('=') else {
                    continue;
                };
                let expected = if section == "[DBOptions]" {
                    match key.trim() {
                        "max_open_files" => Some(i64::from(open)),
                        "max_subcompactions" => Some(i64::from(subcompactions)),
                        "max_background_jobs" => Some(i64::from(threads)),
                        _ => None,
                    }
                } else if section.starts_with("[CFOptions ") && section != "[CFOptions \"default\"]"
                {
                    let bytes = i64::try_from(super::level_base_bytes(level)).unwrap();
                    match key.trim() {
                        "write_buffer_size" => Some(bytes / 4),
                        "max_bytes_for_level_base" => Some(bytes),
                        "target_file_size_base" => Some(bytes / 10),
                        _ => None,
                    }
                } else {
                    None
                };
                if let Some(expected) = expected {
                    assert_eq!(
                        value.trim().parse::<i64>().unwrap(),
                        expected,
                        "{section} {key}"
                    );
                    if section == "[DBOptions]" {
                        checked_db += 1;
                    } else {
                        checked_cf += 1;
                    }
                }
            }
            assert_eq!(checked_db, 3);
            assert_eq!(
                checked_cf,
                // The customer deletion jobs, the sensor periods stored beside
                // them and the seven endpoint families are in neither list.
                3 * (RAW_DATA_COLUMN_FAMILY_NAMES.len()
                    + super::META_DATA_COLUMN_FAMILY_NAMES.len()
                    + 9)
            );
            drop(db);
        }
    }

    fn setup_db() -> (TempDir, Database) {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        (dir, db)
    }

    #[test]
    fn series_index_parts_defer_records_that_exceed_the_remaining_byte_budget() {
        for sizes in [
            vec![3 * 1024 * 1024, 3 * 1024 * 1024],
            vec![1, super::read::RANGE_BYTES, 1],
        ] {
            let (_dir, db) = setup_db();
            let store = db.periodic_time_series_store().unwrap();
            for (index, size) in sizes.iter().enumerate() {
                store
                    .append(
                        &StorageKey::builder()
                            .start_key(&format!("42/{index}"))
                            .end_key(-1)
                            .build()
                            .key(),
                        &vec![0; *size],
                    )
                    .unwrap();
            }
            let snapshot = store.snapshot();
            let mut cursor = None;
            let mut done = false;
            for index in 0..sizes.len() {
                assert!(!done);
                let (part, finished) = snapshot.series_ids_part("42", &mut cursor).unwrap();
                assert_eq!(part, [format!("42/{index}")]);
                done = finished;
            }
            if !done {
                let (part, finished) = snapshot.series_ids_part("42", &mut cursor).unwrap();
                assert_eq!(part.len(), 0);
                assert!(finished);
            }
        }
    }

    #[test]
    fn series_index_parts_count_malformed_and_non_utf8_record_bytes() {
        let (_dir, db) = setup_db();
        let store = db.periodic_time_series_store().unwrap();
        let malformed = b"42/0";
        let non_utf8 = b"42/1\xff\0";
        for key in [malformed.as_slice(), non_utf8.as_slice()] {
            store.append(key, &vec![0; 3 * 1024 * 1024]).unwrap();
        }
        store.append(b"42/2\0", b"undecodable").unwrap();
        let snapshot = store.snapshot();
        let mut cursor = None;
        let (part, done) = snapshot.series_ids_part("42", &mut cursor).unwrap();
        assert_eq!(part.len(), 0);
        assert!(!done);
        assert_eq!(cursor, Some((1, non_utf8.to_vec())));
        let (part, done) = snapshot.series_ids_part("42", &mut cursor).unwrap();
        assert_eq!(part, ["42/2"]);
        assert!(done);
    }

    #[test]
    fn series_index_parts_bound_discovery_before_decoding() {
        let (_dir, db) = setup_db();
        let store = db.periodic_time_series_store().unwrap();
        for index in 0..=super::read::RANGE_RECORDS {
            let series = format!("42/{index:04}");
            store
                .append(
                    &StorageKey::builder()
                        .start_key(&series)
                        .end_key(-1)
                        .build()
                        .key(),
                    b"undecodable",
                )
                .unwrap();
        }
        let snapshot = store.snapshot();
        let mut cursor = None;
        let (first, done) = snapshot.series_ids_part("42", &mut cursor).unwrap();
        assert!(!done);
        assert_eq!(first.len(), super::read::RANGE_RECORDS);
        let (last, done) = snapshot.series_ids_part("42", &mut cursor).unwrap();
        assert!(done);
        assert_eq!(last, [format!("42/{:04}", super::read::RANGE_RECORDS)]);
        assert!(first.last().unwrap() < last.first().unwrap());
    }

    #[test]
    fn publish_range_parts_count_keys_without_timestamps() {
        let (_dir, db) = setup_db();
        let store = db.conn_store().unwrap();
        let prefix = b"sensor\0";
        for index in 0..=super::read::RANGE_RECORDS {
            let mut key = prefix.to_vec();
            key.push(0x81);
            key.extend_from_slice(&u16::try_from(index).unwrap().to_be_bytes());
            store.append(&key, b"invalid").unwrap();
        }
        let mut iter = store.timestamp_range_scan(prefix, None, None).peekable();
        assert_eq!(
            super::read::range_part(&mut iter, usize::MAX).len(),
            super::read::RANGE_RECORDS,
            "skipped keys must consume the raw record budget"
        );
        assert_eq!(super::read::range_part(&mut iter, usize::MAX).len(), 1);
        let snapshot = store.snapshot();
        let mut iter = snapshot.timestamp_range_scan(prefix, None, None).peekable();
        assert_eq!(
            super::read::range_part(&mut iter, usize::MAX).len(),
            super::read::RANGE_RECORDS
        );
        assert_eq!(super::read::range_part(&mut iter, usize::MAX).len(), 1);
        assert_eq!(
            store
                .timestamp_range_iter(prefix, None, None, None, super::Direction::Forward)
                .count(),
            0
        );
        let mut key = prefix.to_vec();
        key.extend_from_slice(&[0x81, 0, 0]);
        store
            .append(&key, &vec![0; super::read::RANGE_BYTES])
            .unwrap();
        let mut iter = store.timestamp_range_scan(prefix, None, None).peekable();
        assert_eq!(super::read::range_part(&mut iter, usize::MAX).len(), 1);
        assert_eq!(
            super::read::range_part(&mut iter, usize::MAX).len(),
            super::read::RANGE_RECORDS,
            "malformed keys must also consume the byte budget"
        );
    }

    #[test]
    fn snapshot_timestamp_ranges_match_store_and_keep_one_view() {
        let (_dir, db) = setup_db();
        let store = RawEventStore::<i64>::new(&db, db.get_cf_handle("conn").unwrap(), 1);
        let prefix = b"sensor\0";
        for time in [i64::MIN, -2, -1, 0, 1, 2, i64::MAX] {
            store
                .append(
                    &StorageKey::builder()
                        .start_key("sensor")
                        .end_key(time)
                        .build()
                        .key(),
                    &bincode::serialize(&time).unwrap(),
                )
                .unwrap();
        }
        let snapshot = store.snapshot();
        for direction in [super::Direction::Forward, super::Direction::Reverse] {
            for start in [None, Some(-2), Some(0), Some(1)] {
                for end in [None, Some(-1), Some(0), Some(2)] {
                    let start = start.map(DateTime::from_timestamp_nanos);
                    let end = end.map(DateTime::from_timestamp_nanos);
                    let expected = store
                        .timestamp_range_iter(prefix, start, end, None, direction)
                        .collect::<anyhow::Result<Vec<_>>>()
                        .unwrap();
                    let actual = snapshot
                        .timestamp_range_iter(prefix, start, end, None, direction)
                        .collect::<anyhow::Result<Vec<_>>>()
                        .unwrap();
                    assert_eq!(actual, expected);
                    for (cursor, _) in &expected {
                        let expected = store
                            .timestamp_range_iter(prefix, start, end, Some(cursor), direction)
                            .collect::<anyhow::Result<Vec<_>>>()
                            .unwrap();
                        let actual = snapshot
                            .timestamp_range_iter(prefix, start, end, Some(cursor), direction)
                            .collect::<anyhow::Result<Vec<_>>>()
                            .unwrap();
                        assert_eq!(actual, expected);
                    }
                }
            }
        }
        store
            .append(
                &StorageKey::builder()
                    .start_key("sensor")
                    .end_key(3)
                    .build()
                    .key(),
                &bincode::serialize(&3_i64).unwrap(),
            )
            .unwrap();
        let values: Vec<_> = snapshot
            .timestamp_range_iter(prefix, None, None, None, super::Direction::Forward)
            .map(|row| row.unwrap().1)
            .collect();
        assert_eq!(values, [i64::MIN, -2, -1, 0, 1, 2, i64::MAX]);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn legacy_timestamp_ranges_and_cursors_cross_epoch() {
        let (_dir, db) = setup_db();
        for (prefix, cf) in [(b"sensor\0".as_slice(), "conn"), (b"".as_slice(), "oplog")] {
            let store = RawEventStore::<i64>::new(&db, db.get_cf_handle(cf).unwrap(), 1);
            for timestamp in [-2_i64, -1, 0, 1, 2] {
                let key = if prefix.is_empty() {
                    StorageKey::timestamp_builder()
                        .start_key(timestamp)
                        .mid_key(1)
                        .build()
                        .key()
                } else {
                    StorageKey::builder()
                        .start_key("sensor")
                        .end_key(timestamp)
                        .build()
                        .key()
                };
                store
                    .append(&key, &bincode::serialize(&timestamp).unwrap())
                    .unwrap();
            }
            let query = |start: Option<i64>, end: Option<i64>, cursor: Option<&[u8]>, direction| {
                store
                    .timestamp_range_iter(
                        prefix,
                        start.map(DateTime::from_timestamp_nanos),
                        end.map(DateTime::from_timestamp_nanos),
                        cursor,
                        direction,
                    )
                    .map(|item| item.unwrap())
                    .collect::<Vec<_>>()
            };
            let values = |items: Vec<(Box<[u8]>, i64)>| {
                items
                    .into_iter()
                    .map(|(_, value)| value)
                    .collect::<Vec<_>>()
            };
            assert_eq!(
                values(query(Some(-2), Some(2), None, super::Direction::Forward)),
                [-2, -1, 0, 1]
            );
            assert_eq!(
                values(query(Some(-2), Some(0), None, super::Direction::Forward)),
                [-2, -1]
            );
            assert_eq!(
                values(query(Some(0), None, None, super::Direction::Forward)),
                [0, 1, 2]
            );
            assert_eq!(
                values(query(None, Some(0), None, super::Direction::Forward)),
                [-2, -1]
            );
            assert_eq!(
                values(query(None, None, None, super::Direction::Forward)),
                [-2, -1, 0, 1, 2]
            );
            assert_eq!(
                values(query(Some(-2), Some(2), None, super::Direction::Reverse)),
                [1, 0, -1, -2]
            );
            assert_eq!(
                values(query(None, Some(0), None, super::Direction::Reverse)),
                [-1, -2]
            );
            for direction in [super::Direction::Forward, super::Direction::Reverse] {
                let mut cursor = None;
                let mut all = Vec::new();
                loop {
                    let page = query(Some(-2), Some(2), cursor.as_deref(), direction)
                        .into_iter()
                        .take(2)
                        .collect::<Vec<_>>();
                    if page.is_empty() {
                        break;
                    }
                    cursor = Some(page.last().unwrap().0.to_vec());
                    all.extend(values(page));
                }
                if matches!(direction, super::Direction::Reverse) {
                    all.reverse();
                }
                assert_eq!(all, [-2, -1, 0, 1]);
            }
            for timestamp in [i64::MIN, i64::MAX] {
                let key = if prefix.is_empty() {
                    StorageKey::timestamp_builder()
                        .start_key(timestamp)
                        .mid_key(1)
                        .build()
                        .key()
                } else {
                    StorageKey::builder()
                        .start_key("sensor")
                        .end_key(timestamp)
                        .build()
                        .key()
                };
                store
                    .append(&key, &bincode::serialize(&timestamp).unwrap())
                    .unwrap();
            }
            assert_eq!(
                values(query(None, None, None, super::Direction::Forward)),
                [i64::MIN, -2, -1, 0, 1, 2, i64::MAX]
            );
            assert_eq!(
                values(query(None, Some(i64::MIN), None, super::Direction::Reverse)),
                [] as [i64; 0]
            );
            assert_eq!(
                values(query(Some(i64::MAX), None, None, super::Direction::Reverse)),
                [i64::MAX]
            );
            let overflow =
                DateTime::from("3000-01-01T00:00:00Z".parse::<jiff::Timestamp>().unwrap());
            let overflow_values = store
                .timestamp_range_iter(
                    prefix,
                    Some(overflow),
                    None,
                    None,
                    super::Direction::Forward,
                )
                .map(|item| item.unwrap().1)
                .collect::<Vec<_>>();
            assert_eq!(overflow_values, [i64::MAX]);
        }
    }

    /// Records sharing a timestamp, as operation-log records with different
    /// sequence numbers do, are each read once when a cursor falls between
    /// them, and a reverse read honors a negative exclusive end.
    #[test]
    fn timestamp_range_iter_resumes_between_records_of_one_timestamp() {
        let (_dir, db) = setup_db();
        let store = RawEventStore::<u64>::new(&db, db.get_cf_handle("oplog").unwrap(), 1);
        let key = |timestamp: i64, sequence: u64| {
            StorageKey::timestamp_builder()
                .start_key(timestamp)
                .mid_key(sequence)
                .build()
                .key()
        };
        for (timestamp, sequence) in [(-2, 1), (-1, 1), (-1, 2), (-1, 3), (0, 1)] {
            store
                .append(
                    &key(timestamp, sequence),
                    &bincode::serialize(&sequence).unwrap(),
                )
                .unwrap();
        }
        let read = |end: i64, cursor: Option<&[u8]>, direction| {
            store
                .timestamp_range_iter(
                    &[],
                    Some(DateTime::from_timestamp_nanos(-2)),
                    Some(DateTime::from_timestamp_nanos(end)),
                    cursor,
                    direction,
                )
                .map(|item| {
                    let (key, sequence) = item.unwrap();
                    let timestamp = i64::from_be_bytes(
                        key[..crate::graphql::TIMESTAMP_SIZE].try_into().unwrap(),
                    );
                    (timestamp, sequence)
                })
                .collect::<Vec<_>>()
        };
        let middle = key(-1, 2);
        assert_eq!(
            read(1, Some(&middle), super::Direction::Forward),
            [(-1, 3), (0, 1)]
        );
        assert_eq!(
            read(1, Some(&middle), super::Direction::Reverse),
            [(-1, 1), (-2, 1)]
        );
        assert_eq!(read(-1, None, super::Direction::Reverse), [(-2, 1)]);
        assert_eq!(
            read(0, None, super::Direction::Reverse),
            [(-1, 3), (-1, 2), (-1, 1), (-2, 1)]
        );
    }

    fn conn_key(sensor: &str, timestamp: i64) -> Vec<u8> {
        StorageKey::builder()
            .start_key(sensor)
            .end_key(timestamp)
            .build()
            .key()
    }

    fn register_sensor(db: &Database, sensor: &str) {
        let sensor_store = db.sensors_store().unwrap();
        sensor_store.insert(sensor, DateTime::now()).unwrap();
    }

    /// A coordinator nothing has claimed, for the tests that are not about the
    /// exclusion: every cycle they open is admitted.
    fn idle_coordination() -> Arc<CustomerDeletionCoordinator> {
        Arc::new(CustomerDeletionCoordinator::new())
    }

    #[test]
    fn customer_deletion_job_uses_customer_id_key_and_roundtrips_value() {
        let (_dir, db) = setup_db();
        let store = db.customer_deletion_job_store().unwrap();
        let customer_id = 0x0102_0304;
        let requested_at = DateTime::now().timestamp_nanos_opt().unwrap();
        let job = CustomerDataDeletion {
            service_fqdn_list: vec![
                "piglet.node1.example.test".to_string(),
                "reproduce.node1.example.test".to_string(),
            ],
            requested_at,
            status: CustomerDataDeletionStatus::InProgress,
            completed_at: None,
            error: None,
            periodic_time_series_ids: vec!["3".to_string(), "10".to_string()],
        };

        store.create(customer_id, &job).unwrap();

        assert_eq!(store.get(customer_id).unwrap(), Some(job.clone()));
        let duplicate = CustomerDataDeletion {
            status: CustomerDataDeletionStatus::Failed,
            completed_at: Some(requested_at),
            error: Some("must not replace the existing job".to_string()),
            ..job.clone()
        };
        assert!(store.create(customer_id, &duplicate).is_err());
        assert_eq!(store.get(customer_id).unwrap(), Some(job.clone()));

        let missing_customer_id = customer_id + 1;
        assert!(store.update(missing_customer_id, &duplicate).is_err());
        assert!(store.get(missing_customer_id).unwrap().is_none());

        let cf = db.get_cf_handle(CUSTOMER_DELETION_JOBS_CF).unwrap();
        let entries = db
            .db
            .iterator_cf(cf, rocksdb::IteratorMode::Start)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(&*entries[0].0, customer_id.to_be_bytes());
        let stored: CustomerDataDeletion = bincode::deserialize(&entries[0].1).unwrap();
        assert_eq!(stored.service_fqdn_list, job.service_fqdn_list);
        assert_eq!(stored.requested_at, requested_at);
        assert_eq!(
            stored.periodic_time_series_ids,
            job.periodic_time_series_ids
        );

        let completed_at = DateTime::now().timestamp_nanos_opt().unwrap();
        let failed = CustomerDataDeletion {
            status: CustomerDataDeletionStatus::Failed,
            completed_at: Some(completed_at),
            error: Some("failure".to_string()),
            ..job
        };
        store.update(customer_id, &failed).unwrap();
        assert_eq!(store.get(customer_id).unwrap(), Some(failed));

        store.delete(customer_id).unwrap();
        assert!(store.get(customer_id).unwrap().is_none());
    }

    #[test]
    fn periodic_time_series_probe_matches_only_the_exact_policy_id() {
        let (_dir, db) = setup_db();
        for id in ["3", "30", "03"] {
            let mut key = id.as_bytes().to_vec();
            key.push(0x00);
            key.extend_from_slice(&1_i64.to_be_bytes());
            db.put_cf_for_test(super::PERIODIC_TIME_SERIES_CF, &key, b"series")
                .unwrap();
        }
        // A key that starts with the ID but is not followed by the separator
        // belongs to no window of that ID.
        db.put_cf_for_test(super::PERIODIC_TIME_SERIES_CF, b"7", b"bare")
            .unwrap();

        assert!(db.has_periodic_time_series("3").unwrap());
        assert!(db.has_periodic_time_series("30").unwrap());
        assert!(db.has_periodic_time_series("03").unwrap());
        assert!(!db.has_periodic_time_series("1").unwrap());
        assert!(!db.has_periodic_time_series("300").unwrap());
        assert!(!db.has_periodic_time_series("7").unwrap());
    }

    fn put_series_window(db: &Database, series_id: &str, start: i64) {
        let mut key = series_id.as_bytes().to_vec();
        key.push(0x00);
        key.extend_from_slice(&start.to_be_bytes());
        let value = bincode::serialize(&PeriodicTimeSeries {
            id: series_id.to_string(),
            data: vec![1.0],
        })
        .unwrap();
        db.put_cf_for_test(super::PERIODIC_TIME_SERIES_CF, &key, &value)
            .unwrap();
    }

    /// A policy whose series are all per-IP series has a series, and neither a
    /// policy whose ID is a prefix of its own nor one whose ID starts with its
    /// own does.
    #[test]
    fn periodic_time_series_probe_covers_the_series_of_a_grouping_policy() {
        let (_dir, db) = setup_db();
        put_series_window(&db, "42/10.0.0.1", 1);
        put_series_window(&db, "42/2001:db8::1", 1);

        assert!(db.has_periodic_time_series("42").unwrap());
        assert!(!db.has_periodic_time_series("4").unwrap());
        assert!(!db.has_periodic_time_series("420").unwrap());

        // The probe looks at key prefixes only, so a `42/` key counts even
        // though it carries no series ID.
        let (_dir, db) = setup_db();
        db.put_cf_for_test(super::PERIODIC_TIME_SERIES_CF, b"42/", b"bare")
            .unwrap();
        assert!(db.has_periodic_time_series("42").unwrap());
    }

    #[test]
    fn periodic_time_series_deletion_covers_every_series_of_the_policy_only() {
        let (_dir, db) = setup_db();
        let owned = ["42", "42/10.0.0.1", "42/10.0.0.2"];
        let kept = ["4", "4/10.0.0.1", "420", "420/10.0.0.1", "42\x01"];
        for id in owned.iter().chain(&kept) {
            put_series_window(&db, id, 1);
            put_series_window(&db, id, 2);
        }

        db.delete_periodic_time_series("42").unwrap();

        let store = db.periodic_time_series_store().unwrap();
        let ids: Vec<String> = store
            .iter_forward()
            .map(|item| {
                let (key, _) = item.unwrap();
                let id = super::key_first_component(&key).unwrap();
                String::from_utf8(id.to_vec()).unwrap()
            })
            .collect();
        let mut expected: Vec<String> = kept
            .iter()
            .flat_map(|id| [id.to_string(), id.to_string()])
            .collect();
        expected.sort_unstable();
        assert_eq!(ids, expected);
    }

    fn put_statistics_key(db: &Database, sensor: &str, core: u32, timestamp: i64) {
        let key = StorageKey::builder()
            .start_key(sensor)
            .mid_key(Some(core.to_be_bytes().to_vec()))
            .end_key(timestamp)
            .build()
            .key();
        db.put_cf_for_test("statistics", &key, b"").unwrap();
    }

    #[test]
    fn statistics_cores_lists_every_core_of_the_sensor_once() {
        let (_dir, db) = setup_db();
        let store = db.statistics_store().unwrap();
        assert_eq!(store.statistics_cores("s1").unwrap(), [] as [u32; 0]);

        let cores = [0, 1, 15, 16, 47, 255, 256, 257, 65_536, 1 << 24, u32::MAX];
        for core in cores {
            for timestamp in [i64::MIN, -1, 0, 1, i64::MAX] {
                put_statistics_key(&db, "s1", core, timestamp);
            }
        }
        for (sensor, core) in [("s", 2), ("s10", 3), ("s2", 4)] {
            put_statistics_key(&db, sensor, core, 1);
        }
        // Too short to hold a core.
        for key in [b"s1\x00".as_slice(), b"s1\x00\x00\x00\x01"] {
            db.put_cf_for_test("statistics", key, b"").unwrap();
        }

        assert_eq!(store.statistics_cores("s1").unwrap(), cores);
        assert_eq!(store.statistics_cores("s").unwrap(), [2]);
        assert_eq!(store.statistics_cores("s10").unwrap(), [3]);
        assert_eq!(store.statistics_cores("s3").unwrap(), [] as [u32; 0]);
    }

    #[test]
    fn statistics_cores_does_not_read_every_record() {
        use rocksdb::perf::{PerfContext, PerfMetric, PerfStatsLevel, set_perf_stats};

        let (_dir, db) = setup_db();
        let store = db.statistics_store().unwrap();
        for core in [3, 70_000] {
            for timestamp in 0..500 {
                put_statistics_key(&db, "s1", core, timestamp);
            }
        }
        // Both the level and the counters are local to this thread.
        set_perf_stats(PerfStatsLevel::EnableCount);
        let mut perf = PerfContext::default();
        let skipped = |perf: &PerfContext| perf.metric(PerfMetric::InternalKeySkippedCount);

        perf.reset();
        assert_eq!(store.statistics_cores("s1").unwrap(), [3, 70_000]);
        let walk = skipped(&perf);
        perf.reset();
        assert_eq!(store.iter_forward().count(), 1_000);
        let scan = skipped(&perf);
        set_perf_stats(PerfStatsLevel::Disable);

        assert!(scan >= 999, "a full scan steps over every record: {scan}");
        assert!(walk <= 2, "the walk stepped over {walk} records");
    }

    #[test]
    fn statistics_cores_reports_read_errors() {
        let (_dir, db) = setup_db();
        put_statistics_key(&db, "s1", 0, 1);
        db.corrupt_cf_for_test("statistics").unwrap();
        let store = db.statistics_store().unwrap();
        let error = store.statistics_cores("s1").unwrap_err();
        assert_eq!(error.kind(), rocksdb::ErrorKind::Corruption, "{error}");
    }

    #[test]
    fn series_ids_lists_every_series_of_the_policy_in_byte_order() {
        let (_dir, db) = setup_db();
        for id in [
            "42/10.0.0.2",
            "42",
            "42/10.0.0.1",
            "42/2001:db8::1",
            "420/10.0.0.1",
            "4",
            "4/10.0.0.1",
            "43",
        ] {
            put_series_window(&db, id, 1);
            put_series_window(&db, id, 2);
        }
        // Neither carries a series ID.
        db.put_cf_for_test(super::PERIODIC_TIME_SERIES_CF, b"42/", b"bare")
            .unwrap();
        db.put_cf_for_test(super::PERIODIC_TIME_SERIES_CF, b"42/x", b"bare")
            .unwrap();
        // Ingest never writes a series ID that is not UTF-8.
        let mut key = b"42/\xff\x00".to_vec();
        key.extend_from_slice(&1_i64.to_be_bytes());
        db.put_cf_for_test(super::PERIODIC_TIME_SERIES_CF, &key, b"not utf-8")
            .unwrap();

        let store = db.periodic_time_series_store().unwrap();
        let snapshot = store.snapshot();
        assert_eq!(
            snapshot.series_ids("42").unwrap(),
            ["42", "42/10.0.0.1", "42/10.0.0.2", "42/2001:db8::1"]
        );
        assert_eq!(snapshot.series_ids("4").unwrap(), ["4", "4/10.0.0.1"]);
        assert_eq!(snapshot.series_ids("420").unwrap(), ["420/10.0.0.1"]);
        assert_eq!(snapshot.series_ids("7").unwrap(), Vec::<String>::new());
    }

    /// A snapshot sees neither a row nor a series written after it was taken,
    /// while the store does.
    #[test]
    fn a_snapshot_does_not_see_later_writes() {
        let (_dir, db) = setup_db();
        put_series_window(&db, "42/10.0.0.1", 1);
        let store = db.periodic_time_series_store().unwrap();
        let snapshot = store.snapshot();

        put_series_window(&db, "42/10.0.0.1", 2);
        put_series_window(&db, "42/10.0.0.2", 1);
        put_series_window(&db, "42", 1);

        assert_eq!(snapshot.series_ids("42").unwrap(), ["42/10.0.0.1"]);
        let mut from = b"42/10.0.0.1\x00".to_vec();
        let mut to = from.clone();
        from.extend_from_slice(&0_i64.to_be_bytes());
        to.extend_from_slice(&i64::MAX.to_be_bytes());
        let read: Vec<Vec<u8>> = snapshot
            .boundary_iter(&from, &to)
            .map(|item| item.unwrap().0.to_vec())
            .collect();
        assert_eq!(read.len(), 1);
        assert_eq!(
            store.snapshot().series_ids("42").unwrap(),
            ["42", "42/10.0.0.1", "42/10.0.0.2"]
        );
    }

    #[test]
    fn append_batch_writes_every_row_and_keeps_the_last_of_one_key() {
        let (_dir, db) = setup_db();
        let store = db.periodic_time_series_store().unwrap();
        let key = |id: &str, start: i64| {
            let mut key = id.as_bytes().to_vec();
            key.push(0x00);
            key.extend_from_slice(&start.to_be_bytes());
            key
        };
        store.append(&key("42", 1), b"old").unwrap();

        store
            .append_batch(&[
                (key("42/10.0.0.1", 1), b"a".to_vec()),
                (key("42", 1), b"marker".to_vec()),
                (key("42/10.0.0.2", 1), b"b".to_vec()),
                (key("42/10.0.0.2", 1), b"c".to_vec()),
            ])
            .unwrap();

        let rows: Vec<(Vec<u8>, Vec<u8>)> = store
            .iter_forward()
            .map(|item| {
                let (key, value) = item.unwrap();
                (key.to_vec(), value.to_vec())
            })
            .collect();
        assert_eq!(
            rows,
            vec![
                (key("42", 1), b"marker".to_vec()),
                (key("42/10.0.0.1", 1), b"a".to_vec()),
                (key("42/10.0.0.2", 1), b"c".to_vec()),
            ]
        );
    }

    fn insert_conn(store: &RawEventStore<Conn>, sensor: &str, timestamp: i64, value: &[u8]) {
        let key = conn_key(sensor, timestamp);
        store.append(&key, value).unwrap();
    }

    fn assert_conn_key_exists(db: &Database, key: &[u8]) {
        let cf = db.get_cf_handle("conn").unwrap();
        assert!(db.db.get_cf(cf, key).unwrap().is_some());
    }

    fn conn_key_is_gone(db: &Database, key: &[u8]) -> bool {
        let cf = db.get_cf_handle("conn").unwrap();
        db.db.get_cf(cf, key).unwrap().is_none()
    }

    /// Writes an operation log record under the key ingest writes, and returns
    /// that key.
    fn insert_oplog(db: &Database, timestamp: i64) -> Vec<u8> {
        let key = StorageKey::timestamp_builder()
            .start_key(timestamp)
            .mid_key(1)
            .build()
            .key();
        db.op_log_store().unwrap().append(&key, b"oplog").unwrap();
        key
    }

    fn oplog_key_is_gone(db: &Database, key: &[u8]) -> bool {
        let cf = db.get_cf_handle("oplog").unwrap();
        db.db.get_cf(cf, key).unwrap().is_none()
    }

    /// A hang guard for storage polling and the runtime-progress handshake.
    const STORAGE_TEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

    /// Waits for state a test set up to be reached. The deadline is only a
    /// hang guard; the condition synchronizes successful runs.
    async fn wait_until(condition: impl Fn() -> bool, what: &str) {
        let deadline = std::time::Instant::now() + STORAGE_TEST_TIMEOUT;
        while !condition() {
            assert!(std::time::Instant::now() < deadline, "{what}");
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    fn append_and_assert_first_conn(db: &Database, key: &[u8], value: &[u8]) {
        let conn_store = db.conn_store().unwrap();
        conn_store.append(key, value).unwrap();
        let mut iter = conn_store.iter_forward();
        let (k, v) = iter.next().unwrap().unwrap();
        assert_eq!(&*k, key);
        assert_eq!(&*v, value);
    }

    #[test]
    fn test_compression_metadata_enabled() {
        let dir = tempfile::tempdir().unwrap();

        store_compression_metadata(dir.path(), true).unwrap();
        let value = read_compression_metadata(dir.path()).unwrap();

        assert_eq!(value, Some(true));
    }

    #[test]
    fn test_compression_metadata_disabled() {
        let dir = tempfile::tempdir().unwrap();

        store_compression_metadata(dir.path(), false).unwrap();
        let value = read_compression_metadata(dir.path()).unwrap();

        assert_eq!(value, Some(false));
    }

    #[test]
    fn test_compression_metadata_missing_file() {
        let dir = tempfile::tempdir().unwrap();

        let value = read_compression_metadata(dir.path()).unwrap();

        assert_eq!(value, None);
    }

    #[test]
    fn test_compression_metadata_invalid_data() {
        let dir = tempfile::tempdir().unwrap();

        std::fs::write(dir.path().join("COMPRESSION"), "invalid").unwrap();

        let result = read_compression_metadata(dir.path());
        let err = result.expect_err("Operation should have failed");
        assert!(err.to_string().contains("invalid compression metadata:"));
    }

    #[test]
    fn test_database_open_fails_with_file_path() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("not_a_dir");
        std::fs::write(&file_path, "not a directory").unwrap();

        let result = Database::open(&file_path, &DbOptions::default());
        let Err(err) = result else {
            panic!("expected open to fail for file path")
        };
        let has_rocksdb = err
            .chain()
            .any(|cause| cause.downcast_ref::<rocksdb::Error>().is_some());
        let has_not_a_directory = err.chain().any(|cause| {
            cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotADirectory)
        });
        assert!(
            has_rocksdb || has_not_a_directory,
            "unexpected error chain: {err:?}"
        );
    }

    /// Test `SensorStore` insert with `DateTime` conversion
    #[test]
    fn test_sensor_store_datetime_to_timestamp() {
        let (_dir, db) = setup_db();
        let sensor_store = db.sensors_store().unwrap();

        // Test with current time
        let now = DateTime::now();
        let result = sensor_store.insert("test_sensor", now);
        assert!(result.is_ok());

        // Test with specific timestamp
        let specific_time = DateTime::from_timestamp_nanos(1_700_000_000_000_000_000);
        let result = sensor_store.insert("test_sensor_2", specific_time);
        assert!(result.is_ok());

        // Test with boundary values
        let min_time = DateTime::min_utc();
        let result = sensor_store.insert("test_sensor_min", min_time);
        assert!(result.is_ok());

        let max_time = DateTime::max_utc();
        let result = sensor_store.insert("test_sensor_max", max_time);
        assert!(result.is_ok());

        // Verify inserted values
        let list = sensor_store.sensor_list();
        assert_eq!(list.len(), 4);
        assert!(list.contains("test_sensor"));
        assert!(list.contains("test_sensor_2"));
        assert!(list.contains("test_sensor_min"));
        assert!(list.contains("test_sensor_max"));

        let cf = db.get_cf_handle("sensors").unwrap();
        let val = db.db.get_cf(cf, "test_sensor").unwrap().unwrap();
        assert_eq!(
            val,
            now.timestamp_nanos_opt().unwrap().to_be_bytes().to_vec()
        );

        let val = db.db.get_cf(cf, "test_sensor_2").unwrap().unwrap();
        assert_eq!(
            val,
            specific_time
                .timestamp_nanos_opt()
                .unwrap()
                .to_be_bytes()
                .to_vec()
        );

        let val = db.db.get_cf(cf, "test_sensor_min").unwrap().unwrap();
        assert_eq!(
            val,
            min_time
                .timestamp_nanos_opt()
                .unwrap_or(i64::MAX)
                .to_be_bytes()
                .to_vec()
        );

        let val = db.db.get_cf(cf, "test_sensor_max").unwrap().unwrap();
        assert_eq!(
            val,
            max_time
                .timestamp_nanos_opt()
                .unwrap_or(i64::MAX)
                .to_be_bytes()
                .to_vec()
        );
    }

    #[test]
    fn test_sensor_store_names_and_list() {
        let (_dir, db) = setup_db();
        let sensor_store = db.sensors_store().unwrap();

        let now = DateTime::now();
        sensor_store.insert("sensor1", now).unwrap();
        sensor_store.insert("sensor2", now).unwrap();

        let names = sensor_store.names();
        assert_eq!(names.len(), 2);
        assert!(names.contains(&b"sensor1".to_vec()));
        assert!(names.contains(&b"sensor2".to_vec()));

        let list = sensor_store.sensor_list();
        assert_eq!(list.len(), 2);
        assert!(list.contains("sensor1"));
        assert!(list.contains("sensor2"));
    }

    #[test]
    fn test_batched_multi_get_from_ts_returns_sorted_values() {
        let (_dir, db) = setup_db();
        let store = db.conn_store().unwrap();
        let sensor = "batch-sensor";
        let other_sensor = "ignored-sensor";

        let ts_early_nanos = 1_700_000_000_000_000_000_i64;
        let ts_late_nanos = ts_early_nanos + 2_000_000_000;
        let ts_missing_nanos = ts_late_nanos + 2_000_000_000;
        let ts_early = DateTime::from_timestamp_nanos(ts_early_nanos);
        let ts_late = DateTime::from_timestamp_nanos(ts_late_nanos);
        let ts_missing = DateTime::from_timestamp_nanos(ts_missing_nanos);

        let key_early = StorageKey::builder()
            .start_key(sensor)
            .end_key(ts_early_nanos)
            .build()
            .key();
        store.append(&key_early, b"alpha").unwrap();

        let key_late = StorageKey::builder()
            .start_key(sensor)
            .end_key(ts_late_nanos)
            .build()
            .key();
        store.append(&key_late, b"omega").unwrap();

        // Insert an entry for another sensor to ensure filtering by sensor id.
        let other_key = StorageKey::builder()
            .start_key(other_sensor)
            .end_key(ts_early_nanos)
            .build()
            .key();
        store.append(&other_key, b"other").unwrap();

        let query_times = [ts_late, ts_missing, ts_early];
        let results = store.batched_multi_get_from_ts(sensor, &query_times);
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].0, ts_early);
        assert_eq!(results[0].1, b"alpha");
        assert_eq!(results[1].0, ts_late);
        assert_eq!(results[1].1, b"omega");
    }

    #[test]
    fn test_raw_event_store_delete() {
        let (_dir, db) = setup_db();
        let store = db.conn_store().unwrap();
        let key = b"test_key";
        let value = b"test_value";

        store.append(key, value).unwrap();
        store.delete(key).unwrap();

        let deleted = store.db.get_cf(store.cf, key).unwrap();
        assert!(deleted.is_none());
    }

    #[test]
    fn test_raw_event_store_batched_multi_get_with_sensor() {
        let (_dir, db) = setup_db();
        let store = db.conn_store().unwrap();
        let sensor = "sensor1";

        let ts1 = 1_000_000_000;
        let ts2 = 2_000_000_000;

        let key1 = StorageKey::builder()
            .start_key(sensor)
            .end_key(ts1)
            .build()
            .key();
        let key2 = StorageKey::builder()
            .start_key(sensor)
            .end_key(ts2)
            .build()
            .key();

        store.append(&key1, b"val1").unwrap();
        store.append(&key2, b"val2").unwrap();

        let timestamps = [ts1, ts2, 3_000_000_000];
        let results = store.batched_multi_get_with_sensor(sensor, &timestamps);

        assert_eq!(results.len(), 2);
        assert_eq!(results[0].0, ts1);
        assert_eq!(results[0].1, sensor);
        assert_eq!(results[0].2, b"val1");
        assert_eq!(results[1].0, ts2);
        assert_eq!(results[1].1, sensor);
        assert_eq!(results[1].2, b"val2");
    }

    #[test]
    fn test_raw_event_store_batched_multi_get_with_sensor_sorts_input() {
        let (_dir, db) = setup_db();
        let store = db.conn_store().unwrap();
        let sensor = "sensor-sort";

        let ts1 = 1_000_000_000;
        let ts2 = 2_000_000_000;

        let key1 = conn_key(sensor, ts1);
        let key2 = conn_key(sensor, ts2);

        store.append(&key1, b"val1").unwrap();
        store.append(&key2, b"val2").unwrap();

        let timestamps = [ts2, ts1];
        let results = store.batched_multi_get_with_sensor(sensor, &timestamps);

        assert_eq!(results.len(), 2);
        assert_eq!(results[0].0, ts1);
        assert_eq!(results[0].1, sensor);
        assert_eq!(results[0].2, b"val1");
        assert_eq!(results[1].0, ts2);
        assert_eq!(results[1].1, sensor);
        assert_eq!(results[1].2, b"val2");
    }

    #[test]
    fn test_raw_event_store_iter_forward() {
        let (_dir, db) = setup_db();
        let store = db.conn_store().unwrap();

        store.append(b"key1", b"val1").unwrap();
        store.append(b"key2", b"val2").unwrap();

        let mut iter = store.iter_forward();
        let item1 = iter.next().unwrap().unwrap();
        assert_eq!(item1.0.as_ref(), b"key1");
        assert_eq!(item1.1.as_ref(), b"val1");

        let item2 = iter.next().unwrap().unwrap();
        assert_eq!(item2.0.as_ref(), b"key2");
        assert_eq!(item2.1.as_ref(), b"val2");

        assert!(iter.next().is_none());
    }

    fn create_test_conn(orig_addr: &str) -> Conn {
        Conn {
            orig_addr: orig_addr.parse().unwrap(),
            orig_port: 46378,
            resp_addr: "31.3.245.133".parse().unwrap(),
            resp_port: 80,
            proto: 6,
            conn_state: "sf".to_string(),
            start_time: DateTime::now().timestamp_nanos_opt().unwrap(),
            duration: 1000,
            service: "-".to_string(),
            orig_bytes: 77,
            resp_bytes: 295,
            orig_pkts: 397,
            resp_pkts: 511,
            orig_l2_bytes: 21515,
            resp_l2_bytes: 27889,
            continued: false,
            orig_missed_bytes: 0,
            resp_missed_bytes: 0,
            origin: CaptureOrigin::default(),
        }
    }

    fn assert_conn_fields(actual: &Conn, expected: &Conn) {
        assert_eq!(actual.orig_addr, expected.orig_addr);
        assert_eq!(actual.orig_port, expected.orig_port);
        assert_eq!(actual.resp_addr, expected.resp_addr);
        assert_eq!(actual.resp_port, expected.resp_port);
        assert_eq!(actual.proto, expected.proto);
        assert_eq!(actual.conn_state, expected.conn_state);
        assert_eq!(actual.start_time, expected.start_time);
        assert_eq!(actual.duration, expected.duration);
        assert_eq!(actual.service, expected.service);
        assert_eq!(actual.orig_bytes, expected.orig_bytes);
        assert_eq!(actual.resp_bytes, expected.resp_bytes);
        assert_eq!(actual.orig_pkts, expected.orig_pkts);
        assert_eq!(actual.resp_pkts, expected.resp_pkts);
        assert_eq!(actual.orig_l2_bytes, expected.orig_l2_bytes);
        assert_eq!(actual.resp_l2_bytes, expected.resp_l2_bytes);
    }

    fn insert_conn_keys(store: &RawEventStore<Conn>, conn: &Conn, keys: &[&[u8]]) {
        let value = bincode::serialize(conn).unwrap();
        for key in keys {
            store.append(key, &value).unwrap();
        }
    }

    fn assert_next_conn(
        iter: &mut BoundaryIter<'_, Conn>,
        expected_key: &[u8],
        expected_conn: &Conn,
    ) {
        let item = iter.next().unwrap().unwrap();
        assert_eq!(item.0.as_ref(), expected_key);
        assert_conn_fields(&item.1, expected_conn);
    }

    #[test]
    fn test_boundary_iter() {
        let (_dir, db) = setup_db();
        let store = db.conn_store().unwrap();

        let conn = create_test_conn("192.168.4.76");
        insert_conn_keys(&store, &conn, &[b"key0", b"key1", b"key2"]);

        let mut boundary_iter = store.boundary_iter(b"key1", b"key2", super::Direction::Forward);

        assert_next_conn(&mut boundary_iter, b"key1", &conn);
        assert!(boundary_iter.next().is_none());
    }

    #[test]
    fn test_boundary_iter_reverse() {
        let (_dir, db) = setup_db();
        let store = db.conn_store().unwrap();

        let conn = create_test_conn("192.168.4.76");
        insert_conn_keys(&store, &conn, &[b"key0", b"key1", b"key2"]);

        let mut boundary_iter = store.boundary_iter(b"key2", b"key1", super::Direction::Reverse);

        assert_next_conn(&mut boundary_iter, b"key2", &conn);
        assert_next_conn(&mut boundary_iter, b"key1", &conn);
        assert!(boundary_iter.next().is_none());
    }

    #[test]
    fn test_boundary_iter_reverse_from_equals_to() {
        let (_dir, db) = setup_db();
        let store = db.conn_store().unwrap();

        let conn = create_test_conn("192.168.4.76");
        insert_conn_keys(&store, &conn, &[b"key1", b"key2"]);

        let mut same_iter = store.boundary_iter(b"key1", b"key1", super::Direction::Reverse);
        assert_next_conn(&mut same_iter, b"key1", &conn);
        assert!(same_iter.next().is_none());
    }

    #[test]
    fn test_boundary_iter_reverse_empty_range() {
        let (_dir, db) = setup_db();
        let store = db.conn_store().unwrap();

        let conn = create_test_conn("192.168.4.76");
        insert_conn_keys(&store, &conn, &[b"key1", b"key2"]);

        let mut empty_iter = store.boundary_iter(b"key0", b"key2", super::Direction::Reverse);
        assert!(empty_iter.next().is_none());
    }

    #[test]
    fn test_boundary_iter_reverse_missing_bounds() {
        let (_dir, db) = setup_db();
        let store = db.conn_store().unwrap();

        let conn = create_test_conn("192.168.4.76");
        insert_conn_keys(&store, &conn, &[b"key1", b"key2"]);

        let mut high_from_iter = store.boundary_iter(b"key3", b"key1", super::Direction::Reverse);
        assert_next_conn(&mut high_from_iter, b"key2", &conn);
        assert_next_conn(&mut high_from_iter, b"key1", &conn);
        assert!(high_from_iter.next().is_none());

        let mut missing_range_iter =
            store.boundary_iter(b"key4", b"key3", super::Direction::Reverse);
        assert!(missing_range_iter.next().is_none());
    }

    #[test]
    fn test_storage_key_builder_mid_key() {
        let key = StorageKey::builder()
            .start_key("source")
            .mid_key(Some(b"mid".to_vec()))
            .end_key(12345)
            .build()
            .key();

        let mut expected = b"source\0".to_vec();
        expected.extend_from_slice(b"mid\0");
        expected.extend_from_slice(&12345_i64.to_be_bytes());
        assert_eq!(key, expected);

        let key_none = StorageKey::builder()
            .start_key("source")
            .mid_key(None)
            .end_key(12345)
            .build()
            .key();

        let mut expected_none = b"source\0".to_vec();
        expected_none.extend_from_slice(&12345_i64.to_be_bytes());
        assert_eq!(key_none, expected_none);
    }

    #[test]
    fn test_to_hms() {
        assert_eq!(super::to_hms(std::time::Duration::from_secs(0)), "00:00:00");
        assert_eq!(
            super::to_hms(std::time::Duration::from_secs(61)),
            "00:01:01"
        );
        assert_eq!(
            super::to_hms(std::time::Duration::from_secs(3661)),
            "01:01:01"
        );
    }

    #[test]
    fn test_data_dir_to_db_path() {
        let path = std::path::Path::new("/tmp/data");
        let db_path = super::data_dir_to_db_path(path);
        assert_eq!(db_path, path.join("db"));
    }

    #[test]
    fn test_validate_compression_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();

        // First run: should create metadata
        super::validate_compression_metadata(data_dir, true).unwrap();
        let metadata_path = data_dir.join("COMPRESSION");
        assert!(metadata_path.exists());
        assert_eq!(std::fs::read_to_string(metadata_path).unwrap(), "enabled");

        // Second run: should match
        super::validate_compression_metadata(data_dir, true).unwrap();

        // Third run: should mismatch
        let result = super::validate_compression_metadata(data_dir, false);
        let err = result.expect_err("Operation should have failed");
        assert!(err.to_string().contains("Compression scheme mismatch"));
    }

    #[test]
    fn test_database_shutdown() {
        let (dir, db) = setup_db();
        assert_eq!(db.path(), dir.path());
        let result = db.shutdown();
        assert!(result.is_ok());
    }

    #[cfg(all(test, feature = "storage_diagnostics"))]
    #[test]
    fn test_properties_cf() {
        let (_dir, db) = setup_db();
        let conn = db.conn_store().unwrap();
        conn.append(b"key", b"value").unwrap();
        let props = db
            .properties_cf("conn")
            .expect("properties_cf should succeed");
        assert!(props.estimate_num_keys > 0);
        assert_ne!(props.stats, "");
    }

    #[test]
    fn test_retain_period_store() {
        let (_dir, db) = setup_db();
        let stores = db
            .retain_period_store()
            .expect("Failed to get retain stores");

        let total_count = stores.standard_cfs.len() + stores.non_standard_cfs.len() + 2;
        assert_eq!(total_count, RAW_DATA_COLUMN_FAMILY_NAMES.len());

        for (name, store) in [
            (
                super::PERIODIC_TIME_SERIES_CF,
                stores.periodic_time_series.cf,
            ),
            ("oplog", stores.op_log_cf.cf),
        ] {
            let cf = db.get_cf_handle(name).unwrap();
            assert!(std::ptr::eq(store, cf));
            assert!(
                stores
                    .standard_cfs
                    .iter()
                    .chain(&stores.non_standard_cfs)
                    .all(|store| !std::ptr::eq(store.cf, cf)),
                "{name} should get no per-sensor retention"
            );
        }
    }

    #[tokio::test]
    async fn test_retain_periodically_shutdown() {
        let (_dir, db) = setup_db();
        let cancel = CancellationToken::new();

        let task = tokio::spawn(super::retain_periodically(
            std::time::Duration::from_millis(10),
            std::time::Duration::from_hours(1),
            std::time::Duration::from_hours(1),
            db,
            cancel.clone(),
            idle_coordination(),
        ));

        cancel.cancel();
        let result = task.await.unwrap();
        assert!(result.is_ok());
    }

    /// A token cancelled before the entry task is ever polled opens no pass.
    ///
    /// The interval fires its first tick immediately, so this is the race the
    /// biased `select!` decides: cancellation wins, and the expired data is
    /// left for the next generation to delete.
    #[tokio::test]
    async fn cancellation_before_the_first_tick_opens_no_pass() {
        let (_dir, db) = setup_db();
        let sensor = "cancelled_before_start";
        register_sensor(&db, sensor);

        let now_nanos = DateTime::now().timestamp_nanos_opt().unwrap();
        let expired_key = conn_key(sensor, now_nanos - 10_000_000_000);
        insert_conn(
            &db.conn_store().unwrap(),
            sensor,
            now_nanos - 10_000_000_000,
            b"old",
        );
        assert_conn_key_exists(&db, &expired_key);

        let cancel = CancellationToken::new();
        cancel.cancel();

        let result = super::retain_periodically(
            std::time::Duration::from_millis(10),
            std::time::Duration::from_secs(2),
            std::time::Duration::from_secs(2),
            db.clone(),
            cancel,
            idle_coordination(),
        )
        .await;

        assert!(result.is_ok());
        // The permitted loss, stated as a test: cleanup that never started is
        // deferred, not performed.
        assert_conn_key_exists(&db, &expired_key);
    }

    /// A pass that is cancelled does not schedule another iteration.
    #[tokio::test]
    async fn a_cancelled_pass_schedules_no_iteration() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cancel = CancellationToken::new();
        cancel.cancel();

        let iterations = Arc::new(AtomicUsize::new(0));
        let outcome = super::retain_cleanup_pass(&cancel, dir.path(), NO_CUTOFFS, 0, true, {
            let iterations = Arc::clone(&iterations);
            move |_cutoffs| {
                iterations.fetch_add(1, Ordering::SeqCst);
                tokio::task::spawn_blocking(|| Ok(()))
            }
        })
        .await
        .expect("a cancelled pass is not a failure");

        assert_eq!(outcome, super::PassOutcome::Cancelled);
        assert_eq!(
            iterations.load(Ordering::SeqCst),
            0,
            "a cancelled pass must not schedule an iteration"
        );
    }

    /// Installs a hook only on the thread performing this iteration, and
    /// removes it even when a test assertion panics.
    fn with_retention_hook<T>(
        hook: impl FnMut(super::RetentionCheckpoint) + 'static,
        run: impl FnOnce() -> T,
    ) -> T {
        struct ResetHook;
        impl Drop for ResetHook {
            fn drop(&mut self) {
                super::RETENTION_CHECKPOINT.with_borrow_mut(|hook| *hook = None);
            }
        }
        super::RETENTION_CHECKPOINT.with_borrow_mut(|slot| {
            assert!(slot.replace(Box::new(hook)).is_none());
        });
        let _reset = ResetHook;
        run()
    }

    /// Cancellation in the blocking hook happens after the pass has claimed
    /// the store but before it starts cleanup. It must return and release the
    /// claim without touching even the first store.
    #[tokio::test]
    async fn retention_cancelled_before_cleanup_releases_the_claim() {
        let (_dir, db) = setup_db();
        register_sensor(&db, "s1");
        let expired = conn_key("s1", 1);
        db.put_cf_for_test("conn", &expired, b"old").unwrap();
        let cancel = CancellationToken::new();
        let coordination = idle_coordination();
        let hook_ran = Arc::new(AtomicBool::new(false));
        tokio::time::timeout(
            STORAGE_TEST_TIMEOUT,
            super::retain_periodically_with_hook(
                std::time::Duration::from_secs(3600),
                std::time::Duration::from_secs(2),
                std::time::Duration::from_secs(2),
                db.clone(),
                cancel.clone(),
                Arc::clone(&coordination),
                {
                    let coordination = Arc::clone(&coordination);
                    let hook_ran = Arc::clone(&hook_ran);
                    move || {
                        assert!(coordination.begin_deletion(1).is_err());
                        hook_ran.store(true, Ordering::SeqCst);
                        cancel.cancel();
                    }
                },
            ),
        )
        .await
        .expect("cancelled cleanup must return")
        .unwrap();
        assert!(hook_ran.load(Ordering::SeqCst));
        assert_retention_keys(&db, "conn", vec![expired]);
        let _claim = coordination
            .begin_deletion(1)
            .expect("a stopped pass must release its retention claim");
    }

    /// Populates every retention store, with multiple sensors, groups and
    /// series and timestamps on both sides of the cutoff (including signed
    /// timestamps). The operation log deliberately has a different cutoff.
    fn cancellation_retention_fixture(db: &Database) {
        for sensor in ["s1", "s2", "s3"] {
            register_sensor(db, sensor);
            for cf in RAW_DATA_COLUMN_FAMILY_NAMES {
                if [super::PERIODIC_TIME_SERIES_CF, "oplog"].contains(&cf) {
                    continue;
                }
                for timestamp in [-1, 49, 50, 51] {
                    if NON_STANDARD_CFS.contains(&cf) {
                        for group in [b"a", b"b"] {
                            db.put_cf_for_test(
                                cf,
                                &grouped_retention_key(sensor, group, timestamp),
                                b"record",
                            )
                            .unwrap();
                        }
                    } else {
                        let key = if cf == "packet" {
                            packet_retention_key(sensor, timestamp, 1)
                        } else {
                            conn_key(sensor, timestamp)
                        };
                        db.put_cf_for_test(cf, &key, b"record").unwrap();
                    }
                }
            }
        }
        for timestamp in [-1, 39, 40, 41] {
            db.put_cf_for_test("oplog", &oplog_retention_key(timestamp, 1), b"record")
                .unwrap();
        }
        for id in ["7", "8"] {
            for timestamp in [-1, 49, 50, 51] {
                db.put_cf_for_test(
                    super::PERIODIC_TIME_SERIES_CF,
                    &conn_key(id, timestamp),
                    b"record",
                )
                .unwrap();
            }
        }
    }

    /// A real blocking iteration stops at each kind of boundary. A restart
    /// then finishes the deferred cleanup with the same result as a full pass.
    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn retention_cancelled_at_boundaries_resumes_after_restart() {
        use super::RetentionCheckpoint::{Group, Series, Store};

        let sensor_stores = RAW_DATA_COLUMN_FAMILY_NAMES.len() - 2;
        let standard_stores = sensor_stores - NON_STANDARD_CFS.len();
        let (_full_dir, full_db) = setup_db();
        cancellation_retention_fixture(&full_db);
        run_retention(&full_db, 50, 40);
        for (checkpoint, stop_after) in [
            (Store, 1),
            (Group, 1),
            (Store, 3 * sensor_stores),
            (Series, 1),
            (Store, 3 * sensor_stores + 1),
        ] {
            let (dir, db) = setup_db();
            cancellation_retention_fixture(&db);
            let cancel = CancellationToken::new();
            let touched = Arc::new(std::sync::Mutex::new(Vec::new()));
            let outcome = super::retain_cleanup_pass(
                &cancel,
                db.path(),
                super::RetentionCutoffs {
                    data: 50,
                    oplog: 40,
                },
                100,
                false,
                |_| {
                    let db = db.clone();
                    let cancel = cancel.clone();
                    let touched = Arc::clone(&touched);
                    tokio::task::spawn_blocking(move || {
                        let mut matching = 0;
                        with_retention_hook(
                            {
                                let cancel = cancel.clone();
                                move |step| {
                                    touched.lock().unwrap().push(step);
                                    if step == checkpoint {
                                        matching += 1;
                                        if matching == stop_after {
                                            cancel.cancel();
                                        }
                                    }
                                }
                            },
                            || {
                                super::retain_cleanup_iteration(
                                    &db,
                                    super::RetentionCutoffs {
                                        data: 50,
                                        oplog: 40,
                                    },
                                    &AtomicBool::new(false),
                                    &cancel,
                                )
                            },
                        )
                    })
                },
            )
            .await
            .unwrap();
            assert_eq!(outcome, super::PassOutcome::Cancelled);
            let touched = touched.lock().unwrap();
            let count = |step| touched.iter().filter(|&&seen| seen == step).count();
            assert_eq!(count(checkpoint), stop_after);
            let expected_stores = match checkpoint {
                Group => standard_stores + 1,
                Series => 3 * sensor_stores + 1,
                Store => stop_after,
                super::RetentionCheckpoint::RangeDeleted => {
                    unreachable!("not a stop boundary here")
                }
            };
            assert_eq!(count(Store), expected_stores, "no later store may begin");
            if checkpoint == Group {
                assert_eq!(
                    touched.last(),
                    Some(&Store),
                    "the partial store must finish"
                );
            }
            if checkpoint == Series {
                assert_eq!(
                    touched.last(),
                    Some(&Store),
                    "the partial series store must finish"
                );
            }
            // Check the actual records as well as the completion hooks, so a
            // store that silently skipped its deletion cannot satisfy the test.
            for sensor in ["s1", "s2", "s3"] {
                for cf in RAW_DATA_COLUMN_FAMILY_NAMES {
                    if [super::PERIODIC_TIME_SERIES_CF, "oplog"].contains(&cf) {
                        continue;
                    }
                    let groups: &[&[u8]] = if NON_STANDARD_CFS.contains(&cf) {
                        &[b"a", b"b"]
                    } else {
                        &[b""]
                    };
                    for group in groups {
                        let cleaned = match (checkpoint, stop_after) {
                            (Store, 1) => sensor == "s1" && cf == "conn",
                            (Group, _) => {
                                sensor == "s1"
                                    && (!NON_STANDARD_CFS.contains(&cf)
                                        || (cf == "log" && *group == b"a"))
                            }
                            _ => true,
                        };
                        for timestamp in [-1, 49, 50, 51] {
                            let key = if NON_STANDARD_CFS.contains(&cf) {
                                grouped_retention_key(sensor, group, timestamp)
                            } else if cf == "packet" {
                                packet_retention_key(sensor, timestamp, 1)
                            } else {
                                conn_key(sensor, timestamp)
                            };
                            assert_eq!(
                                db.get_cf_for_test(cf, &key).unwrap().is_none(),
                                cleaned && timestamp < 50,
                                "{checkpoint:?}/{stop_after}: {cf}, {sensor}, {group:?}, {timestamp}"
                            );
                        }
                    }
                }
            }
            for id in ["7", "8"] {
                let cleaned = checkpoint == Series && id == "7"
                    || checkpoint == Store && stop_after == 3 * sensor_stores + 1;
                for timestamp in [-1, 49, 50, 51] {
                    assert_eq!(
                        db.get_cf_for_test(
                            super::PERIODIC_TIME_SERIES_CF,
                            &conn_key(id, timestamp)
                        )
                        .unwrap()
                        .is_none(),
                        cleaned && timestamp < 50
                    );
                }
            }
            assert_eq!(db.entries_for_test("oplog").unwrap().len(), 4);
            drop(touched);
            drop(db);
            let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
            run_retention(&db, 50, 40);
            for cf in RAW_DATA_COLUMN_FAMILY_NAMES {
                assert_eq!(
                    db.entries_for_test(cf).unwrap(),
                    full_db.entries_for_test(cf).unwrap(),
                    "{checkpoint:?}/{stop_after}: restart must finish {cf}"
                );
            }
        }
    }

    /// Cancellation inside a group or series finishes both signed timestamp
    /// ranges while leaving the next group or series for a later pass.
    #[test]
    fn retention_cancellation_finishes_the_current_group_and_series() {
        use super::RetentionCheckpoint::{Group, RangeDeleted, Series};

        for (cf, boundary) in [("log", Group), (super::PERIODIC_TIME_SERIES_CF, Series)] {
            let (_dir, db) = setup_db();
            let mut expected = Vec::new();
            for group in ["a", "b"] {
                for timestamp in [-1, 49, 50, 51] {
                    let key = if boundary == Group {
                        grouped_retention_key("s1", group.as_bytes(), timestamp)
                    } else {
                        conn_key(group, timestamp)
                    };
                    db.put_cf_for_test(cf, &key, b"record").unwrap();
                    if group == "b" || timestamp >= 50 {
                        expected.push(key);
                    }
                }
            }
            let store = RawEventStore::<()>::new(
                &db,
                db.get_cf_handle(cf).unwrap(),
                db.append_unique_max_probes,
            );
            let cancel = CancellationToken::new();
            let touched = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
            with_retention_hook(
                {
                    let cancel = cancel.clone();
                    let touched = std::rc::Rc::clone(&touched);
                    move |step| {
                        touched.borrow_mut().push(step);
                        if step == RangeDeleted {
                            cancel.cancel();
                        }
                    }
                },
                || {
                    if boundary == Group {
                        super::retain_sensor_groups(&store, b"s1\0", 50, &cancel)
                    } else {
                        super::retain_periodic_time_series(
                            &store,
                            50,
                            &AtomicBool::new(false),
                            &cancel,
                        )
                    }
                    .unwrap();
                },
            );
            assert!(cancel.is_cancelled());
            assert_eq!(*touched.borrow(), [RangeDeleted, RangeDeleted, boundary]);
            assert_retention_keys(&db, cf, expected);
        }
    }

    /// Cancellation while the first signed range is being deleted must wait
    /// for the rest of that store, including the other range and compaction.
    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn retention_cancelled_inside_a_store_finishes_it_before_returning() {
        let (_dir, db) = setup_db();
        cancellation_retention_fixture(&db);
        let cancel = CancellationToken::new();
        let finished_stores = Arc::new(AtomicUsize::new(0));
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let mut rendezvous = Some((entered_tx, release_rx));
        let pass = super::retain_cleanup_pass(
            &cancel,
            db.path(),
            super::RetentionCutoffs {
                data: 50,
                oplog: 40,
            },
            100,
            false,
            |_| {
                let db = db.clone();
                let cancel = cancel.clone();
                let finished_stores = Arc::clone(&finished_stores);
                let mut rendezvous = rendezvous.take();
                tokio::task::spawn_blocking(move || {
                    with_retention_hook(
                        move |step| {
                            if step == super::RetentionCheckpoint::RangeDeleted
                                && let Some((entered_tx, release_rx)) = rendezvous.take()
                            {
                                entered_tx.send(()).unwrap();
                                release_rx.recv_timeout(STORAGE_TEST_TIMEOUT).unwrap();
                            }
                            if step == super::RetentionCheckpoint::Store {
                                finished_stores.fetch_add(1, Ordering::SeqCst);
                            }
                        },
                        || {
                            super::retain_cleanup_iteration(
                                &db,
                                super::RetentionCutoffs {
                                    data: 50,
                                    oplog: 40,
                                },
                                &AtomicBool::new(false),
                                &cancel,
                            )
                        },
                    )
                })
            },
        );
        tokio::pin!(pass);
        tokio::select! {
            entered = entered_rx => entered.unwrap(),
            result = &mut pass => panic!("pass returned before finishing the store: {result:?}"),
        }
        cancel.cancel();
        assert!(futures_util::poll!(&mut pass).is_pending());
        release_tx.send(()).unwrap();
        assert_eq!(pass.await.unwrap(), super::PassOutcome::Cancelled);
        assert_eq!(finished_stores.load(Ordering::SeqCst), 1);
        assert_retention_keys(
            &db,
            "conn",
            ["s1", "s2", "s3"]
                .into_iter()
                .flat_map(|sensor| {
                    [-1, 49, 50, 51]
                        .into_iter()
                        .filter(move |&timestamp| sensor != "s1" || timestamp >= 50)
                        .map(move |timestamp| conn_key(sensor, timestamp))
                })
                .collect(),
        );
        assert_eq!(db.entries_for_test("dns").unwrap().len(), 12);
    }

    /// Cutoffs for passes that never look at them.
    const NO_CUTOFFS: super::RetentionCutoffs = super::RetentionCutoffs { data: 0, oplog: 0 };

    /// The data cutoff the disk-pressure tests start from; the operation log
    /// cutoff sits ten days earlier, as with a longer `oplog_retention`.
    const PRESSURE_CUTOFFS: super::RetentionCutoffs = super::RetentionCutoffs {
        data: 1_700_000_000_000_000_000,
        oplog: 1_700_000_000_000_000_000 - 10 * super::ONE_DAY_TIMESTAMP_NANOS,
    };

    /// `cutoffs` with both moved one day forward.
    fn one_day_later(cutoffs: super::RetentionCutoffs) -> super::RetentionCutoffs {
        super::RetentionCutoffs {
            data: cutoffs.data + super::ONE_DAY_TIMESTAMP_NANOS,
            oplog: cutoffs.oplog + super::ONE_DAY_TIMESTAMP_NANOS,
        }
    }

    /// A disk under `USAGE_THRESHOLD` leaves both retention windows alone.
    #[test]
    fn a_healthy_disk_shortens_no_retention_window() {
        let (opened, usage_flag) = super::open_under_disk_pressure(PRESSURE_CUTOFFS, false);

        assert_eq!(opened, PRESSURE_CUTOFFS);
        assert!(!usage_flag);
    }

    /// A disk over `USAGE_THRESHOLD` opens the pass a day further along, for
    /// the operation log as for every other column family.
    #[test]
    fn disk_pressure_shortens_the_retention_window_by_a_day() {
        let (opened, usage_flag) = super::open_under_disk_pressure(PRESSURE_CUTOFFS, true);

        assert_eq!(
            opened,
            one_day_later(PRESSURE_CUTOFFS),
            "both shortened windows should reach a day further into the data"
        );
        assert!(
            usage_flag,
            "a pass opened under disk pressure should be told so"
        );
    }

    /// Windows that have not caught up with the present are relaxed by a day.
    #[test]
    fn a_relaxed_window_reaches_one_day_further() {
        let now_timestamp = PRESSURE_CUTOFFS.data + 2 * super::ONE_DAY_TIMESTAMP_NANOS;

        assert_eq!(
            super::relax_retention_timestamp(PRESSURE_CUTOFFS, now_timestamp, true),
            Some(one_day_later(PRESSURE_CUTOFFS))
        );
    }

    /// A disk back under `USAGE_LOW` ends the pass where it stands.
    #[test]
    fn a_recovered_disk_relaxes_the_window_no_further() {
        let now_timestamp = PRESSURE_CUTOFFS.data + 2 * super::ONE_DAY_TIMESTAMP_NANOS;

        assert_eq!(
            super::relax_retention_timestamp(PRESSURE_CUTOFFS, now_timestamp, false),
            None
        );
    }

    /// A cutoff a few hours before the present stays where it is, while the
    /// other, still days behind, keeps moving.
    #[test]
    fn a_cutoff_near_the_present_stays_while_the_other_moves() {
        let now_timestamp = 1_700_000_000_000_000_000;
        let a_few_hours = 3 * 3_600_000_000_000;
        let days_behind = now_timestamp - 5 * super::ONE_DAY_TIMESTAMP_NANOS;

        let data_near = super::RetentionCutoffs {
            data: now_timestamp - a_few_hours,
            oplog: days_behind,
        };
        assert_eq!(
            super::relax_retention_timestamp(data_near, now_timestamp, true),
            Some(super::RetentionCutoffs {
                data: data_near.data,
                oplog: days_behind + super::ONE_DAY_TIMESTAMP_NANOS,
            })
        );

        let oplog_near = super::RetentionCutoffs {
            data: days_behind,
            oplog: now_timestamp - a_few_hours,
        };
        assert_eq!(
            super::relax_retention_timestamp(oplog_near, now_timestamp, true),
            Some(super::RetentionCutoffs {
                data: days_behind + super::ONE_DAY_TIMESTAMP_NANOS,
                oplog: oplog_near.oplog,
            })
        );
    }

    /// Once both windows would pass the present there is nothing left to
    /// delete.
    ///
    /// The pass has to stop there rather than keep relaxing: every record the
    /// retention policy allows deleting is already gone, so another iteration
    /// would do nothing but reread the same data.
    #[test]
    fn a_window_that_caught_up_with_the_present_is_not_relaxed() {
        let now_timestamp = 1_700_000_000_000_000_000;

        assert_eq!(
            super::relax_retention_timestamp(
                super::RetentionCutoffs {
                    data: now_timestamp,
                    oplog: now_timestamp - 3_600_000_000_000,
                },
                now_timestamp,
                true
            ),
            None
        );
        assert_eq!(
            super::relax_retention_timestamp(
                super::RetentionCutoffs {
                    data: i64::MAX,
                    oplog: i64::MAX,
                },
                now_timestamp,
                true
            ),
            None,
            "a window at the end of the range should stop, not overflow"
        );
    }

    /// A pass opened by disk pressure still runs one iteration and completes.
    ///
    /// Under `cfg!(test)` the pass skips filesystem checks, so the repeat that
    /// disk pressure would drive never triggers here; what this pins down is
    /// that raising `usage_flag` neither skips the iteration nor turns a
    /// finished pass into a repeating one.
    #[tokio::test]
    async fn a_disk_pressure_pass_completes_after_one_iteration() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cancel = CancellationToken::new();
        let iterations = Arc::new(AtomicUsize::new(0));

        let outcome =
            super::retain_cleanup_pass(&cancel, dir.path(), NO_CUTOFFS, i64::MAX, true, {
                let iterations = Arc::clone(&iterations);
                move |_cutoffs| {
                    iterations.fetch_add(1, Ordering::SeqCst);
                    tokio::task::spawn_blocking(|| Ok(()))
                }
            })
            .await
            .expect("a pass with no failing iteration should complete");

        assert_eq!(outcome, super::PassOutcome::Completed);
        assert_eq!(iterations.load(Ordering::SeqCst), 1);
    }

    /// Cancellation waits out the blocking iteration that is already running.
    ///
    /// The stand-in iteration blocks until the test releases it, which is what
    /// lets the test assert the thing that matters: the pass is still waiting
    /// while the iteration runs, and the iteration ran to its end rather than
    /// being abandoned.
    #[tokio::test]
    async fn cancellation_awaits_the_running_blocking_iteration() {
        let cancel = CancellationToken::new();
        let started = Arc::new(AtomicBool::new(false));
        let finished = Arc::new(AtomicBool::new(false));
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();

        let pass = tokio::spawn({
            let cancel = cancel.clone();
            let started = Arc::clone(&started);
            let finished = Arc::clone(&finished);
            let mut release_rx = Some(release_rx);
            async move {
                let dir = tempfile::tempdir().expect("tempdir");
                super::retain_cleanup_pass(
                    &cancel,
                    dir.path(),
                    NO_CUTOFFS,
                    0,
                    false,
                    move |_cutoffs| {
                        let release_rx = release_rx.take().expect("one iteration only");
                        let started = Arc::clone(&started);
                        let finished = Arc::clone(&finished);
                        tokio::task::spawn_blocking(move || {
                            started.store(true, Ordering::SeqCst);
                            release_rx.recv().expect("the test releases the iteration");
                            finished.store(true, Ordering::SeqCst);
                            Ok(())
                        })
                    },
                )
                .await
            }
        });

        while !started.load(Ordering::SeqCst) {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        cancel.cancel();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        assert!(
            !pass.is_finished(),
            "the pass returned while its blocking iteration was still running"
        );
        assert!(!finished.load(Ordering::SeqCst));

        release_tx.send(()).expect("the iteration is waiting");
        let outcome = pass
            .await
            .expect("the pass task should not panic")
            .expect("a cancelled pass is not a failure");

        assert_eq!(outcome, super::PassOutcome::Cancelled);
        assert!(
            finished.load(Ordering::SeqCst),
            "the blocking iteration should have run to its end"
        );
    }

    /// A cleanup error leaves through the return value, cancelled or not.
    #[tokio::test]
    async fn a_failed_iteration_is_reported_to_the_caller() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cancel = CancellationToken::new();

        let error =
            super::retain_cleanup_pass(&cancel, dir.path(), NO_CUTOFFS, 0, false, |_cutoffs| {
                tokio::task::spawn_blocking(|| Err(anyhow!("cleanup failed")))
            })
            .await
            .expect_err("a failed iteration should fail the pass");

        assert!(error.to_string().contains("cleanup failed"));
    }

    /// A blocking iteration that panics during shutdown is not swallowed.
    ///
    /// Outside shutdown the pass retries, so there is a next iteration to
    /// report the trouble. During shutdown there is not, and the lifecycle
    /// owner reads the return value.
    #[tokio::test]
    async fn a_panic_during_cancellation_is_reported_to_the_caller() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cancel = CancellationToken::new();

        let error = super::retain_cleanup_pass(&cancel, dir.path(), NO_CUTOFFS, 0, false, {
            let cancel = cancel.clone();
            move |_cutoffs| {
                let cancel = cancel.clone();
                tokio::task::spawn_blocking(move || {
                    cancel.cancel();
                    panic!("cleanup panicked");
                })
            }
        })
        .await
        .expect_err("a panicking iteration should fail the pass during shutdown");

        assert!(error.to_string().contains("panic"));
    }

    /// A blocking iteration that panics outside shutdown is retried.
    ///
    /// Time is paused, so the backoff between the two iterations costs no
    /// wall-clock time.
    #[tokio::test(start_paused = true)]
    async fn a_panicking_iteration_is_retried_outside_shutdown() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cancel = CancellationToken::new();
        let iterations = Arc::new(AtomicUsize::new(0));

        let outcome = super::retain_cleanup_pass(&cancel, dir.path(), NO_CUTOFFS, 0, false, {
            let iterations = Arc::clone(&iterations);
            move |_cutoffs| {
                let attempt = iterations.fetch_add(1, Ordering::SeqCst);
                tokio::task::spawn_blocking(move || {
                    assert!(attempt > 0, "cleanup panicked");
                    Ok(())
                })
            }
        })
        .await
        .expect("the retry should carry the pass to completion");

        assert_eq!(outcome, super::PassOutcome::Completed);
        assert_eq!(iterations.load(Ordering::SeqCst), 2);
    }

    /// Cancellation during the retry backoff ends the pass without waiting it out.
    ///
    /// Unfinished `spawn_blocking` work inhibits paused time's auto-advance.
    /// When it completes, Tokio wakes the `JoinHandle` before lifting that
    /// inhibition, so the pass observes the join error and arms the 1 s
    /// backoff before virtual time advances. Cancellation before observing
    /// the join error would yield `Err`; cancellation in backoff yields
    /// `Ok(Cancelled)`. The 300 ms timeout also rejects an uncancellable backoff.
    #[tokio::test(start_paused = true)]
    async fn cancellation_during_the_retry_backoff_stops_the_pass() {
        let cancel = CancellationToken::new();
        let iterations = Arc::new(AtomicUsize::new(0));
        let (about_to_panic_tx, about_to_panic_rx) = tokio::sync::oneshot::channel::<()>();

        let pass = tokio::spawn({
            let cancel = cancel.clone();
            let iterations = Arc::clone(&iterations);
            let mut about_to_panic_tx = Some(about_to_panic_tx);
            async move {
                let dir = tempfile::tempdir().expect("tempdir");
                super::retain_cleanup_pass(
                    &cancel,
                    dir.path(),
                    NO_CUTOFFS,
                    0,
                    false,
                    move |_cutoffs| {
                        iterations.fetch_add(1, Ordering::SeqCst);
                        let about_to_panic_tx =
                            about_to_panic_tx.take().expect("one iteration only");
                        tokio::task::spawn_blocking(move || {
                            let _ = about_to_panic_tx.send(());
                            panic!("cleanup panicked");
                        })
                    },
                )
                .await
            }
        });

        about_to_panic_rx
            .await
            .expect("the iteration should have started");
        // Unfinished blocking work inhibits auto-advance. Tokio wakes the
        // JoinHandle before lifting that inhibition, letting the pass observe
        // the error and arm its 1 s backoff before this 100 ms wait advances.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        cancel.cancel();

        // The 300 ms virtual deadline expires before the remaining backoff.
        let outcome = tokio::time::timeout(std::time::Duration::from_millis(300), pass)
            .await
            .expect("a cancelled backoff should end the pass, not be slept out")
            .expect("the pass task should not panic")
            .expect("a pass cancelled in its backoff is not a failure");

        assert_eq!(outcome, super::PassOutcome::Cancelled);
        assert_eq!(
            iterations.load(Ordering::SeqCst),
            1,
            "the deferred retry should not have been scheduled"
        );
    }

    #[tokio::test]
    async fn test_retain_periodically_deletes_expired_data() {
        let (_dir, db) = setup_db();
        let sensor = "retain_sensor";
        register_sensor(&db, sensor);

        let store = db.conn_store().unwrap();
        let now_nanos = DateTime::now().timestamp_nanos_opt().unwrap();
        let retention_period = std::time::Duration::from_secs(3600);
        let old_ts_nanos = now_nanos - 7_200_000_000_000;
        let new_ts_nanos = now_nanos - 60_000_000_000;

        let old_key = StorageKey::builder()
            .start_key(sensor)
            .end_key(old_ts_nanos)
            .build()
            .key();
        let new_key = StorageKey::builder()
            .start_key(sensor)
            .end_key(new_ts_nanos)
            .build()
            .key();

        insert_conn(&store, sensor, old_ts_nanos, b"old");
        insert_conn(&store, sensor, new_ts_nanos, b"new");

        assert_conn_key_exists(&db, &old_key);
        assert_conn_key_exists(&db, &new_key);

        let cancel = CancellationToken::new();
        let task = tokio::spawn(super::retain_periodically(
            std::time::Duration::from_millis(10),
            retention_period,
            retention_period,
            db.clone(),
            cancel.clone(),
            idle_coordination(),
        ));

        let deadline = std::time::Instant::now() + STORAGE_TEST_TIMEOUT;
        loop {
            if db
                .db
                .get_cf(db.get_cf_handle("conn").unwrap(), &old_key)
                .unwrap()
                .is_none()
            {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "cleanup did not delete old data"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        assert_conn_key_exists(&db, &new_key);

        cancel.cancel();
        let result = task.await.unwrap();
        assert!(result.is_ok());
    }

    /// The record column families of the endpoint record kinds.
    const ENDPOINT_RECORD_CFS: [&str; 9] = [
        "driver load",
        "create remote thread",
        "raw access read",
        "process access",
        "registry object add del",
        "endpoint windows event log",
        "endpoint journald",
        "endpoint auditd",
        "endpoint host state",
    ];

    #[test]
    fn endpoint_record_column_families_are_raw_data_with_stores() {
        let (_dir, db) = setup_db();
        for cf in ENDPOINT_RECORD_CFS {
            assert!(RAW_DATA_COLUMN_FAMILY_NAMES.contains(&cf), "{cf}");
            assert!(!NON_STANDARD_CFS.contains(&cf), "{cf}");
            assert!(db.get_cf_handle(cf).is_ok(), "{cf}");
        }
        assert!(db.driver_load_store().is_ok());
        assert!(db.create_remote_thread_store().is_ok());
        assert!(db.raw_access_read_store().is_ok());
        assert!(db.process_access_store().is_ok());
        assert!(db.registry_object_add_del_store().is_ok());
        assert!(db.endpoint_windows_event_log_store().is_ok());
        assert!(db.endpoint_journald_store().is_ok());
        assert!(db.endpoint_auditd_store().is_ok());
        assert!(db.endpoint_host_state_store().is_ok());
    }

    #[tokio::test]
    async fn retain_periodically_deletes_expired_endpoint_records() {
        let (_dir, db) = setup_db();
        let sensor = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0";
        register_sensor(&db, sensor);

        let now_nanos = DateTime::now().timestamp_nanos_opt().unwrap();
        let retention_period = std::time::Duration::from_secs(3600);
        let key = |timestamp: i64| {
            StorageKey::builder()
                .start_key(sensor)
                .end_key(timestamp)
                .build()
                .key()
        };
        let old_key = key(now_nanos - 7_200_000_000_000);
        let new_key = key(now_nanos - 60_000_000_000);
        for cf in ENDPOINT_RECORD_CFS {
            let handle = db.get_cf_handle(cf).unwrap();
            db.db.put_cf(handle, &old_key, b"old").unwrap();
            db.db.put_cf(handle, &new_key, b"new").unwrap();
        }

        let (cancel, task) = spawn_retention(&db, retention_period, retention_period);

        let deadline = std::time::Instant::now() + STORAGE_TEST_TIMEOUT;
        for cf in ENDPOINT_RECORD_CFS {
            let handle = db.get_cf_handle(cf).unwrap();
            while db.db.get_cf(handle, &old_key).unwrap().is_some() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "cleanup did not delete old {cf} records"
                );
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            assert!(
                db.db.get_cf(handle, &new_key).unwrap().is_some(),
                "cleanup kept recent {cf} records"
            );
        }

        cancel.cancel();
        assert!(task.await.unwrap().is_ok());
    }

    /// A retention cycle deletes the endpoint loss records and events
    /// received 30 days or more ago and keeps the newer ones and every last
    /// received time, with no endpoint entry running and while a customer
    /// data deletion holds the store.
    #[tokio::test]
    async fn retain_periodically_expires_endpoint_losses_and_events() {
        use uuid::Uuid;

        use super::endpoint::{
            DuplicateKeyEvent, ENDPOINT_HISTORY_RETENTION_NS, EndpointBatch, EndpointChange,
            LossReason,
        };

        let (_dir, db) = setup_db();
        let now_nanos = DateTime::now().timestamp_nanos_opt().unwrap();
        let old = now_nanos - ENDPOINT_HISTORY_RETENTION_NS - 3_600_000_000_000;
        let new = now_nanos - ENDPOINT_HISTORY_RETENTION_NS + 3_600_000_000_000;
        let endpoint_id = Uuid::from_u128(1);
        for (at, from) in [(old, 1), (new, 2)] {
            db.write_endpoint_batch(EndpointBatch {
                entry_id: Uuid::from_u128(9),
                received_ns: at,
                changes: vec![EndpointChange::Loss {
                    endpoint_id,
                    stream: Uuid::from_u128(2),
                    from,
                    to: from,
                    reason: LossReason::Dropped,
                    detail: "queue_full".to_owned(),
                }],
                received_from: vec![endpoint_id],
            })
            .unwrap();
            db.append_endpoint_duplicate_key(
                at,
                endpoint_id,
                &DuplicateKeyEvent {
                    spki_sha256: [1; 32],
                    addresses: Vec::new(),
                    replacements: 1,
                },
            )
            .unwrap();
        }

        let coordination = idle_coordination();
        let deletion = coordination
            .begin_deletion(1)
            .expect("no retention cycle holds the store yet");
        let cancel = CancellationToken::new();
        let task = tokio::spawn(super::retain_periodically(
            std::time::Duration::from_millis(10),
            std::time::Duration::from_secs(3600),
            std::time::Duration::from_secs(3600),
            db.clone(),
            cancel.clone(),
            Arc::clone(&coordination),
        ));

        let deadline = std::time::Instant::now() + STORAGE_TEST_TIMEOUT;
        while db.endpoint_losses_since(0).unwrap().len() > 1
            || db.endpoint_events_since(0).unwrap().len() > 1
        {
            assert!(
                std::time::Instant::now() < deadline,
                "cleanup did not expire the old endpoint losses and events"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let losses = db.endpoint_losses_since(0).unwrap();
        assert_eq!(
            losses
                .iter()
                .map(|loss| loss.received_ns)
                .collect::<Vec<_>>(),
            vec![new]
        );
        let events = db.endpoint_events_since(0).unwrap();
        assert_eq!(
            events
                .iter()
                .map(|event| event.received_ns)
                .collect::<Vec<_>>(),
            vec![new]
        );
        assert_eq!(
            db.endpoint_last_received(None, 10).unwrap(),
            (vec![(endpoint_id, new)], false)
        );

        cancel.cancel();
        assert!(task.await.unwrap().is_ok());
        drop(deletion);
    }

    /// A failed endpoint expiry, whether the deletion returned an error or
    /// its blocking task did not finish, is logged as a warning with the
    /// cause, so that retention carries on and an operator can see why.
    #[tokio::test]
    async fn a_failed_endpoint_expiry_is_logged_as_a_warning() {
        let (logs, _guard) = crate::test_bootroot::capture_logs();

        super::report_endpoint_expiry(Ok(Err(anyhow!("the store is gone"))));
        let contents = logs.contents();
        assert!(
            contents.contains("WARN")
                && contents.contains("Cannot delete expired endpoint loss records and events")
                && contents.contains("the store is gone"),
            "{contents}"
        );

        let task = tokio::spawn(std::future::pending::<
            anyhow::Result<super::endpoint::ExpiredEndpointHistory>,
        >());
        task.abort();
        super::report_endpoint_expiry(task.await);
        let contents = logs.contents();
        assert!(
            contents.contains("Deleting expired endpoint loss records and events failed")
                && contents.contains("cancelled"),
            "{contents}"
        );
    }

    /// Starts a retention task over `db` that runs a pass every 10ms.
    fn spawn_retention(
        db: &Database,
        retention: std::time::Duration,
        oplog_retention: std::time::Duration,
    ) -> (
        CancellationToken,
        tokio::task::JoinHandle<anyhow::Result<()>>,
    ) {
        let cancel = CancellationToken::new();
        let task = tokio::spawn(super::retain_periodically(
            std::time::Duration::from_millis(10),
            retention,
            oplog_retention,
            db.clone(),
            cancel.clone(),
            idle_coordination(),
        ));
        (cancel, task)
    }

    /// With `oplog_retention` the longer period, operation logs outlive the
    /// other data of the same age.
    #[tokio::test]
    async fn oplog_retention_longer_than_retention_keeps_oplog_longer() {
        let (_dir, db) = setup_db();
        let sensor = "oplog_longer_sensor";
        register_sensor(&db, sensor);

        // Two hours old sits past the one-hour data retention and inside the
        // four-hour operation log retention. The margins keep a loaded machine
        // from carrying the wall clock past either cutoff before the first
        // pass runs.
        let now_nanos = DateTime::now().timestamp_nanos_opt().unwrap();
        let two_hours_ago = now_nanos - 7_200_000_000_000;
        let conn = conn_key(sensor, two_hours_ago);
        insert_conn(&db.conn_store().unwrap(), sensor, two_hours_ago, b"old");
        let recent_oplog = insert_oplog(&db, two_hours_ago);
        let expired_oplog = insert_oplog(&db, now_nanos - 18_000_000_000_000);

        let (cancel, task) = spawn_retention(
            &db,
            std::time::Duration::from_secs(3600),
            std::time::Duration::from_hours(4),
        );

        wait_until(
            || conn_key_is_gone(&db, &conn) && oplog_key_is_gone(&db, &expired_oplog),
            "retention did not delete the data older than its period",
        )
        .await;
        assert!(
            !oplog_key_is_gone(&db, &recent_oplog),
            "an operation log within oplog_retention should be kept"
        );

        cancel.cancel();
        assert!(task.await.unwrap().is_ok());
    }

    /// With `oplog_retention` the shorter period, operation logs go before the
    /// other data of the same age.
    #[tokio::test]
    async fn oplog_retention_shorter_than_retention_deletes_oplog_first() {
        let (_dir, db) = setup_db();
        let sensor = "oplog_shorter_sensor";
        register_sensor(&db, sensor);

        // Two hours old sits past the one-hour operation log retention and
        // inside the four-hour data retention. The margins keep a loaded
        // machine from carrying the wall clock past either cutoff before the
        // first pass runs.
        let now_nanos = DateTime::now().timestamp_nanos_opt().unwrap();
        let two_hours_ago = now_nanos - 7_200_000_000_000;
        let conn = conn_key(sensor, two_hours_ago);
        insert_conn(&db.conn_store().unwrap(), sensor, two_hours_ago, b"old");
        let oplog = insert_oplog(&db, two_hours_ago);

        let (cancel, task) = spawn_retention(
            &db,
            std::time::Duration::from_hours(4),
            std::time::Duration::from_secs(3600),
        );

        wait_until(
            || oplog_key_is_gone(&db, &oplog),
            "retention did not delete the operation log older than oplog_retention",
        )
        .await;
        assert_conn_key_exists(&db, &conn);

        cancel.cancel();
        assert!(task.await.unwrap().is_ok());
    }

    /// The longest `oplog_retention` validation accepts still leaves the cutoff
    /// after the epoch, so it deletes only what is older than it.
    #[tokio::test]
    async fn the_longest_oplog_retention_deletes_only_older_oplog() {
        let (_dir, db) = setup_db();

        let now_nanos = DateTime::now().timestamp_nanos_opt().unwrap();
        let recent = insert_oplog(&db, now_nanos - 10_000_000_000);
        // Older than 3650 days, and after the 61s a pass starts from.
        let ancient = insert_oplog(&db, 100_000_000_000);

        let (cancel, task) = spawn_retention(
            &db,
            std::time::Duration::from_secs(2),
            std::time::Duration::from_hours(3650 * 24),
        );

        wait_until(
            || oplog_key_is_gone(&db, &ancient),
            "retention did not delete the operation log older than 3650 days",
        )
        .await;
        assert!(
            !oplog_key_is_gone(&db, &recent),
            "an operation log within oplog_retention should be kept"
        );

        cancel.cancel();
        assert!(task.await.unwrap().is_ok());
    }

    /// A cycle that comes due while a customer's deletion owns the store gives
    /// way to it, and the first cycle after that deletion ends does the work
    /// the skipped one did not.
    ///
    /// What the test waits on is the coordinator's skip counter, not a clock:
    /// the counter is what tells a cycle that was refused apart from one that
    /// never came due, so the assertion below runs at a point where retention
    /// has demonstrably opened a cycle and been turned away.
    #[tokio::test]
    async fn a_retention_cycle_gives_way_to_a_deletion_in_flight() {
        let (_dir, db) = setup_db();
        let sensor = "deletion_blocks_retention";
        register_sensor(&db, sensor);

        let now_nanos = DateTime::now().timestamp_nanos_opt().unwrap();
        let expired_ts_nanos = now_nanos - 10_000_000_000;
        let expired_key = conn_key(sensor, expired_ts_nanos);
        insert_conn(&db.conn_store().unwrap(), sensor, expired_ts_nanos, b"old");
        assert_conn_key_exists(&db, &expired_key);

        let coordination = idle_coordination();
        let deletion_guard = coordination
            .begin_deletion(1)
            .expect("nothing has claimed the store yet");

        let cancel = CancellationToken::new();
        let task = tokio::spawn(super::retain_periodically(
            std::time::Duration::from_millis(10),
            std::time::Duration::from_secs(2),
            std::time::Duration::from_secs(2),
            db.clone(),
            cancel.clone(),
            Arc::clone(&coordination),
        ));

        wait_until(
            || coordination.skipped_retention_cycles() > 0,
            "retention never opened a cycle for the deletion to turn away",
        )
        .await;
        assert_conn_key_exists(&db, &expired_key);

        // Releasing the claim is the only thing that changes, so the deletion
        // that follows is the skipped cycle's work being picked up.
        drop(deletion_guard);
        wait_until(
            || conn_key_is_gone(&db, &expired_key),
            "retention did not resume once the deletion released the store",
        )
        .await;

        cancel.cancel();
        assert!(task.await.unwrap().is_ok());
    }

    #[test]
    fn retention_keeps_data_inside_the_window() {
        let (_dir, db) = setup_db();
        let sensor = "retain_boundary_sensor";
        register_sensor(&db, sensor);
        let cutoff = PRESSURE_CUTOFFS.data;
        let an_hour = 3_600_000_000_000;
        let expired = conn_key(sensor, cutoff - an_hour);
        let kept = conn_key(sensor, cutoff + an_hour);
        let store = db.conn_store().unwrap();
        insert_conn(&store, sensor, cutoff - an_hour, b"old");
        insert_conn(&store, sensor, cutoff + an_hour, b"new");

        super::retain_cleanup_iteration(
            &db,
            PRESSURE_CUTOFFS,
            &AtomicBool::new(false),
            &CancellationToken::new(),
        )
        .unwrap();

        assert!(conn_key_is_gone(&db, &expired));
        assert_conn_key_exists(&db, &kept);
    }

    fn retention_timestamps() -> [i64; 8] {
        let cutoff = PRESSURE_CUTOFFS.data;
        [
            i64::MIN,
            -5_000_000_000,
            -1,
            0,
            30_000_000_000,
            cutoff - 1,
            cutoff,
            cutoff + 1,
        ]
    }

    fn run_retention(db: &Database, data: i64, oplog: i64) {
        super::retain_cleanup_iteration(
            db,
            super::RetentionCutoffs { data, oplog },
            &AtomicBool::new(false),
            &CancellationToken::new(),
        )
        .unwrap();
    }

    fn assert_retention_keys(db: &Database, cf: &str, mut expected: Vec<Vec<u8>>) {
        expected.sort_unstable();
        let actual: Vec<_> = db
            .entries_for_test(cf)
            .unwrap()
            .into_iter()
            .map(|(key, _)| key)
            .collect();
        assert_eq!(actual, expected, "retained keys in {cf}");
    }

    #[test]
    fn retention_deletes_pre_epoch_and_early_epoch_standard_records() {
        let (_dir, db) = setup_db();
        register_sensor(&db, "s1");
        let cutoff = PRESSURE_CUTOFFS.data;
        // All standard layouts, including netflow and endpoint families,
        // share the same timestamp position. Packet suffixes are tested below.
        let cfs: Vec<_> = RAW_DATA_COLUMN_FAMILY_NAMES
            .into_iter()
            .filter(|cf| {
                !NON_STANDARD_CFS.contains(cf)
                    && ![super::PERIODIC_TIME_SERIES_CF, "oplog", "packet"].contains(cf)
            })
            .collect();
        for cf in &cfs {
            for timestamp in retention_timestamps() {
                db.put_cf_for_test(cf, &conn_key("s1", timestamp), b"record")
                    .unwrap();
            }
            for timestamp in [-1, cutoff - 1] {
                db.put_cf_for_test(cf, &conn_key("s10", timestamp), b"unregistered")
                    .unwrap();
            }
        }
        run_retention(&db, cutoff, cutoff);
        for cf in cfs {
            assert_retention_keys(
                &db,
                cf,
                vec![
                    conn_key("s1", cutoff),
                    conn_key("s1", cutoff + 1),
                    conn_key("s10", -1),
                    conn_key("s10", cutoff - 1),
                ],
            );
        }
    }

    #[test]
    fn retention_with_negative_cutoff_keeps_non_expired_records() {
        let (_dir, db) = setup_db();
        register_sensor(&db, "s1");
        let cutoff = -10_000_000_000;
        for timestamp in [
            i64::MIN,
            -11_000_000_000,
            cutoff,
            -1,
            0,
            100_000_000_000,
            7_200_000_000_000,
        ] {
            db.put_cf_for_test("conn", &conn_key("s1", timestamp), b"record")
                .unwrap();
        }
        run_retention(&db, cutoff, cutoff);
        assert_retention_keys(
            &db,
            "conn",
            [cutoff, -1, 0, 100_000_000_000, 7_200_000_000_000]
                .map(|timestamp| conn_key("s1", timestamp))
                .to_vec(),
        );
    }

    #[test]
    fn retention_with_zero_cutoff_deletes_only_negative_timestamps() {
        let (_dir, db) = setup_db();
        register_sensor(&db, "s1");
        for timestamp in [i64::MIN, -1, 0, 1] {
            db.put_cf_for_test("conn", &conn_key("s1", timestamp), b"record")
                .unwrap();
        }
        run_retention(&db, 0, 0);
        assert_retention_keys(&db, "conn", vec![conn_key("s1", 0), conn_key("s1", 1)]);
    }

    fn grouped_retention_key(sensor: &str, group: &[u8], timestamp: i64) -> Vec<u8> {
        StorageKey::builder()
            .start_key(sensor)
            .mid_key(Some(group.to_vec()))
            .end_key(timestamp)
            .build()
            .key()
    }

    fn check_group_retention(cfs: &[&str], groups: &[&[u8]], malformed: &[&[u8]]) {
        let (_dir, db) = setup_db();
        register_sensor(&db, "s1");
        let cutoff = PRESSURE_CUTOFFS.data;
        let mut expected = Vec::new();
        for &key in malformed {
            expected.push(key.to_vec());
        }
        for group in groups {
            for timestamp in retention_timestamps() {
                let key = grouped_retention_key("s1", group, timestamp);
                for cf in cfs {
                    db.put_cf_for_test(cf, &key, b"record").unwrap();
                }
                if timestamp >= cutoff {
                    expected.push(key);
                }
            }
        }
        for timestamp in [-1, cutoff - 1] {
            let key = grouped_retention_key("s10", groups.first().unwrap(), timestamp);
            for cf in cfs {
                db.put_cf_for_test(cf, &key, b"unregistered").unwrap();
            }
            expected.push(key);
        }
        for cf in cfs {
            for key in malformed {
                db.put_cf_for_test(cf, key, b"malformed").unwrap();
            }
        }
        run_retention(&db, cutoff, cutoff);
        for cf in cfs {
            assert_retention_keys(&db, cf, expected.clone());
        }
    }

    #[test]
    fn retention_cleans_every_log_kind_and_skips_keys_without_a_group() {
        check_group_retention(
            &["log", "seculog"],
            &[b"a", b"b"],
            &[
                b"s1\x00\x01\x02\x03\x04\x05",
                // Long enough for a timestamp, but no group separator.
                b"s1\x00\x06abcdefgh",
            ],
        );
    }

    #[test]
    fn retention_cleans_every_statistics_core() {
        check_group_retention(
            &["statistics"],
            &[&0_u32.to_be_bytes(), &1_u32.to_be_bytes()],
            &[],
        );
    }

    fn packet_retention_key(sensor: &str, event_timestamp: i64, packet_timestamp: i64) -> Vec<u8> {
        let mut key = conn_key(sensor, event_timestamp);
        key.push(0x00);
        key.extend_from_slice(b"requested-sensor\0");
        key.extend_from_slice(&packet_timestamp.to_be_bytes());
        key
    }

    #[test]
    fn retention_expires_packets_by_event_timestamp() {
        let (_dir, db) = setup_db();
        register_sensor(&db, "s1");
        let cutoff = PRESSURE_CUTOFFS.data;
        let mut expected = Vec::new();
        for (sensor, timestamps) in [
            ("s1", retention_timestamps().to_vec()),
            ("s10", vec![-1, cutoff - 1]),
        ] {
            for timestamp in timestamps {
                for requested in ["other", "other-long"] {
                    let mut key = conn_key(sensor, timestamp);
                    key.push(0);
                    key.extend_from_slice(requested.as_bytes());
                    key.push(0);
                    key.extend_from_slice(&(cutoff + 1).to_be_bytes());
                    db.put_cf_for_test("packet", &key, b"packet").unwrap();
                    if sensor == "s10" || timestamp >= cutoff {
                        expected.push(key);
                    }
                }
            }
        }
        run_retention(&db, cutoff, cutoff);
        assert_retention_keys(&db, "packet", expected);
    }

    #[test]
    fn retention_deletes_pre_epoch_windows_of_every_series() {
        let (_dir, db) = setup_db();
        register_sensor(&db, "s1");
        let cutoff = PRESSURE_CUTOFFS.data;
        let mut expected = Vec::new();
        for id in ["7", "7/10.0.0.1"] {
            for timestamp in retention_timestamps() {
                let key = insert_series(&db, id, timestamp);
                if timestamp >= cutoff {
                    expected.push(key);
                }
            }
        }
        run_retention(&db, cutoff, cutoff);
        assert_retention_keys(&db, super::PERIODIC_TIME_SERIES_CF, expected);
    }

    fn oplog_retention_key(timestamp: i64, sequence: u64) -> Vec<u8> {
        StorageKey::timestamp_builder()
            .start_key(timestamp)
            .mid_key(sequence)
            .build()
            .key()
    }

    #[test]
    fn retention_expires_oplog_by_its_own_cutoff_for_every_sequence() {
        let (_dir, db) = setup_db();
        register_sensor(&db, "s1");
        let cutoff = PRESSURE_CUTOFFS.data;
        let mut expected = Vec::new();
        for timestamp in retention_timestamps() {
            for sequence in [1, u64::MAX] {
                let key = oplog_retention_key(timestamp, sequence);
                db.put_cf_for_test("oplog", &key, b"oplog").unwrap();
                if timestamp >= cutoff {
                    expected.push(key);
                }
            }
        }
        run_retention(&db, i64::MIN, cutoff);
        assert_retention_keys(&db, "oplog", expected);
    }

    #[test]
    fn retention_does_not_apply_sensor_ranges_to_oplog() {
        let (_dir, db) = setup_db();
        register_sensor(&db, "a");
        let key = oplog_retention_key(0x6100_8000_0000_0000, 1);
        assert!(key.starts_with(b"a\x00\x80"));
        db.put_cf_for_test("oplog", &key, b"future").unwrap();
        run_retention(&db, PRESSURE_CUTOFFS.data, PRESSURE_CUTOFFS.data);
        assert_retention_keys(&db, "oplog", vec![key]);
    }

    #[test]
    fn retention_ranges_cover_exactly_the_signed_timestamp_interval() {
        let prefix = b"s1\x00";
        let key = |timestamp: i64| [prefix.as_slice(), &timestamp.to_be_bytes()].concat();
        assert_eq!(super::expired_timestamp_ranges(prefix, i64::MIN), vec![]);
        assert_eq!(
            super::expired_timestamp_ranges(prefix, -1),
            vec![(key(i64::MIN), key(-1))]
        );
        assert_eq!(
            super::expired_timestamp_ranges(prefix, 0),
            vec![(key(i64::MIN), b"s1\x01".to_vec())]
        );
        for cutoff in [1, i64::MAX] {
            assert_eq!(
                super::expired_timestamp_ranges(prefix, cutoff),
                vec![(key(0), key(cutoff)), (key(i64::MIN), b"s1\x01".to_vec())]
            );
        }
        assert_eq!(
            super::expired_timestamp_ranges(&[], 1),
            vec![
                (0_i64.to_be_bytes().to_vec(), 1_i64.to_be_bytes().to_vec()),
                (i64::MIN.to_be_bytes().to_vec(), vec![0xFF; 17]),
            ]
        );
    }

    #[test]
    fn retention_handles_non_positive_cutoffs_in_every_layout() {
        for cutoff in [i64::MIN, -10_000_000_000, 0] {
            let (_dir, db) = setup_db();
            register_sensor(&db, "s1");
            let timestamps = [i64::MIN, -11_000_000_000, -10_000_000_000, -1, 0, 1];
            let mut cases = Vec::new();
            for timestamp in timestamps {
                for (cf, key) in [
                    ("conn", conn_key("s1", timestamp)),
                    ("netflow5", conn_key("s1", timestamp)),
                    ("netflow9", conn_key("s1", timestamp)),
                    ("log", grouped_retention_key("s1", b"a", timestamp)),
                    ("seculog", grouped_retention_key("s1", b"a", timestamp)),
                    (
                        "statistics",
                        grouped_retention_key("s1", &0_u32.to_be_bytes(), timestamp),
                    ),
                    ("packet", packet_retention_key("s1", timestamp, 1)),
                    (super::PERIODIC_TIME_SERIES_CF, conn_key("7", timestamp)),
                    ("oplog", oplog_retention_key(timestamp, u64::MAX)),
                ] {
                    db.put_cf_for_test(cf, &key, b"record").unwrap();
                    cases.push((cf, key, timestamp));
                }
            }
            run_retention(&db, cutoff, cutoff);
            for (cf, key, timestamp) in cases {
                assert_eq!(
                    db.get_cf_for_test(cf, &key).unwrap().is_some(),
                    timestamp >= cutoff,
                    "{cf}: timestamp {timestamp} at cutoff {cutoff}"
                );
            }
        }
    }

    /// Deletion failures warn without preventing cleanup of later ranges
    /// and groups. Exercise both failures at the RocksDB call boundary.
    #[test]
    fn retention_continues_after_range_deletion_errors() {
        struct ResetFailure;

        impl Drop for ResetFailure {
            fn drop(&mut self) {
                super::RETENTION_DELETE_ERROR.with(|slot| slot.set(None));
            }
        }

        for operation in [super::RetentionDelete::Files, super::RetentionDelete::Keys] {
            for cf in [
                "conn",
                "oplog",
                "log",
                "seculog",
                "statistics",
                super::PERIODIC_TIME_SERIES_CF,
            ] {
                let (dir, db) = setup_db();
                let cutoff = PRESSURE_CUTOFFS.data;
                let prefixes = match cf {
                    "conn" => vec![b"s1\x00".to_vec()],
                    "oplog" => vec![Vec::new()],
                    "log" | "seculog" => vec![b"s1\x00a\x00".to_vec(), b"s1\x00b\x00".to_vec()],
                    "statistics" => [0_u32, 1]
                        .map(|core| {
                            [b"s1\x00".as_slice(), core.to_be_bytes().as_slice(), &[0]].concat()
                        })
                        .to_vec(),
                    _ => vec![b"7\x00".to_vec(), b"7/10.0.0.1\x00".to_vec()],
                };
                let mut expected = Vec::new();
                for (group, prefix) in prefixes.iter().enumerate() {
                    for timestamp in [-1, cutoff - 1, cutoff, cutoff + 1] {
                        let mut key = [prefix.as_slice(), &timestamp.to_be_bytes()].concat();
                        if cf == "oplog" {
                            key.extend_from_slice(&1_u64.to_be_bytes());
                        }
                        db.put_cf_for_test(cf, &key, b"record").unwrap();
                        if timestamp >= cutoff || (group == 0 && timestamp == cutoff - 1) {
                            expected.push(key);
                        }
                    }
                }

                crate::cancellation::hold_callsite_interest_open();
                let log_path = dir.path().join("retention.log");
                let subscriber = tracing_subscriber::fmt()
                    .with_ansi(false)
                    .without_time()
                    .with_writer(std::sync::Mutex::new(
                        std::fs::File::create(&log_path).unwrap(),
                    ))
                    .finish();
                let _subscriber = tracing::subscriber::set_default(subscriber);
                let _reset = ResetFailure;
                super::RETENTION_DELETE_ERROR.with(|slot| {
                    assert!(slot.replace(Some(operation)).is_none());
                });
                let store = RawEventStore::<()>::new(
                    &db,
                    db.get_cf_handle(cf).unwrap(),
                    db.append_unique_max_probes,
                );
                match cf {
                    "conn" | "oplog" => {
                        super::retain_timestamp_ranges(&store, prefixes.first().unwrap(), cutoff)
                    }
                    "log" | "seculog" | "statistics" => super::retain_sensor_groups(
                        &store,
                        b"s1\x00",
                        cutoff,
                        &CancellationToken::new(),
                    ),
                    _ => super::retain_periodic_time_series(
                        &store,
                        cutoff,
                        &AtomicBool::new(false),
                        &CancellationToken::new(),
                    ),
                }
                .unwrap();

                super::RETENTION_DELETE_ERROR.with(|slot| assert_eq!(slot.get(), None));
                assert_retention_keys(&db, cf, expected);
                let warnings = std::fs::read_to_string(&log_path).unwrap();
                assert_eq!(
                    warnings
                        .matches("injected retention deletion failure")
                        .count(),
                    1,
                    "{cf}: {operation:?}: {warnings}"
                );
            }
        }
    }

    /// Writes a periodic time series window under the key ingest writes, and
    /// returns that key.
    fn insert_series(db: &Database, id: &str, window_start: i64) -> Vec<u8> {
        let key = StorageKey::builder()
            .start_key(id)
            .end_key(window_start)
            .build()
            .key();
        db.periodic_time_series_store()
            .unwrap()
            .append(&key, b"series")
            .unwrap();
        key
    }

    /// Returns every key in the periodic time series column family, in order.
    fn series_keys(db: &Database) -> Vec<Vec<u8>> {
        let cf = db.get_cf_handle(super::PERIODIC_TIME_SERIES_CF).unwrap();
        db.db
            .iterator_cf(cf, rocksdb::IteratorMode::Start)
            .map(|item| item.unwrap().0.to_vec())
            .collect()
    }

    fn series_key_is_gone(db: &Database, key: &[u8]) -> bool {
        let cf = db.get_cf_handle(super::PERIODIC_TIME_SERIES_CF).unwrap();
        db.db.get_cf(cf, key).unwrap().is_none()
    }

    /// One iteration deletes the windows of every policy ID that start before
    /// the data cutoff, and only those.
    ///
    /// `"1"` and `"10"` share a leading byte, so a range delete over one that
    /// spilled into the other would show up here as a missing newer window.
    #[test]
    fn retention_deletes_expired_windows_of_every_policy_id() {
        let (_dir, db) = setup_db();
        let cutoff = PRESSURE_CUTOFFS.data;
        let an_hour = 3_600_000_000_000;

        let mut kept = Vec::new();
        let mut expired = Vec::new();
        for id in ["1", "3", "10", "3/10.0.0.1", "3/2001:db8::1", "10/10.0.0.1"] {
            expired.push(insert_series(&db, id, cutoff - 2 * an_hour));
            expired.push(insert_series(&db, id, cutoff - 1));
            kept.push(insert_series(&db, id, cutoff));
            kept.push(insert_series(&db, id, cutoff + an_hour));
        }

        super::retain_cleanup_iteration(
            &db,
            super::RetentionCutoffs {
                data: cutoff,
                oplog: 0,
            },
            &AtomicBool::new(false),
            &CancellationToken::new(),
        )
        .unwrap();

        kept.sort_unstable();
        assert_eq!(series_keys(&db), kept);
        assert!(expired.iter().all(|key| series_key_is_gone(&db, key)));
    }

    /// A key with no `0x00` byte is left alone, and the walk still reaches
    /// the IDs after it, including when two such keys sit side by side.
    #[test]
    fn retention_skips_a_series_key_without_a_policy_id() {
        let (_dir, db) = setup_db();
        let cutoff = PRESSURE_CUTOFFS.data;

        let malformed = b"abc".to_vec();
        let next_malformed = b"abd".to_vec();
        let store = db.periodic_time_series_store().unwrap();
        store.append(&malformed, b"malformed").unwrap();
        store.append(&next_malformed, b"malformed").unwrap();
        let before = insert_series(&db, "a", cutoff - 1);
        let after = insert_series(&db, "b", cutoff - 1);
        let after_kept = insert_series(&db, "b", cutoff + 1);
        assert_eq!(
            series_keys(&db),
            vec![
                before.clone(),
                malformed.clone(),
                next_malformed.clone(),
                after.clone(),
                after_kept.clone()
            ]
        );

        super::retain_cleanup_iteration(
            &db,
            super::RetentionCutoffs {
                data: cutoff,
                oplog: 0,
            },
            &AtomicBool::new(false),
            &CancellationToken::new(),
        )
        .unwrap();

        assert_eq!(
            series_keys(&db),
            vec![malformed, next_malformed, after_kept]
        );
    }

    /// A malformed series key survives every iteration of a pass, so the
    /// iterations of one pass, which share a flag, warn about it once, and the
    /// next pass, with a flag of its own, warns again.
    #[test]
    fn malformed_series_keys_warn_once_per_pass() {
        use std::sync::Mutex;

        const WARNING: &str = "Skipping periodic time series keys without a policy ID separator";

        let (dir, db) = setup_db();
        let cutoff = PRESSURE_CUTOFFS.data;
        let store = db.periodic_time_series_store().unwrap();
        store.append(b"abc", b"malformed").unwrap();
        store.append(b"abd", b"malformed").unwrap();

        crate::cancellation::hold_callsite_interest_open();
        let log_path = dir.path().join("retention.log");
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_writer(Mutex::new(std::fs::File::create(&log_path).unwrap()))
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let warnings = || {
            std::fs::read_to_string(&log_path)
                .unwrap()
                .matches(WARNING)
                .count()
        };
        let iterate = |warned: &AtomicBool| {
            super::retain_cleanup_iteration(
                &db,
                super::RetentionCutoffs {
                    data: cutoff,
                    oplog: 0,
                },
                warned,
                &CancellationToken::new(),
            )
            .unwrap();
        };

        let first_pass = AtomicBool::new(false);
        iterate(&first_pass);
        iterate(&first_pass);
        assert_eq!(warnings(), 1, "one pass should warn once");

        iterate(&AtomicBool::new(false));
        assert_eq!(warnings(), 2, "the next pass should warn again");
        assert_eq!(series_keys(&db), vec![b"abc".to_vec(), b"abd".to_vec()]);
    }

    /// A pass opened under disk pressure deletes the windows older than the
    /// cutoff it tightened, not only those older than `retention`.
    #[tokio::test]
    async fn disk_pressure_deletes_series_windows_older_than_the_tightened_cutoff() {
        let (dir, db) = setup_db();
        let an_hour = 3_600_000_000_000;
        let (cutoffs, usage_flag) = super::open_under_disk_pressure(PRESSURE_CUTOFFS, true);
        assert!(usage_flag);

        let expired = insert_series(&db, "7", PRESSURE_CUTOFFS.data - an_hour);
        let expired_under_pressure = insert_series(&db, "7", PRESSURE_CUTOFFS.data + an_hour);
        let kept = insert_series(&db, "7", cutoffs.data + an_hour);

        let warned_malformed_series = Arc::new(AtomicBool::new(false));
        let outcome = super::retain_cleanup_pass(
            &CancellationToken::new(),
            dir.path(),
            cutoffs,
            cutoffs.data + 2 * super::ONE_DAY_TIMESTAMP_NANOS,
            usage_flag,
            |cutoffs| {
                let db = db.clone();
                let warned_malformed_series = Arc::clone(&warned_malformed_series);
                tokio::task::spawn_blocking(move || {
                    super::retain_cleanup_iteration(
                        &db,
                        cutoffs,
                        &warned_malformed_series,
                        &CancellationToken::new(),
                    )
                })
            },
        )
        .await
        .unwrap();

        assert_eq!(outcome, super::PassOutcome::Completed);
        assert!(series_key_is_gone(&db, &expired));
        assert!(
            series_key_is_gone(&db, &expired_under_pressure),
            "a window older than the tightened cutoff should be deleted"
        );
        assert!(!series_key_is_gone(&db, &kept));
    }

    /// `retain_periodically` deletes expired windows end to end and keeps
    /// those inside the retention window.
    #[tokio::test]
    async fn test_retain_periodically_deletes_expired_series_windows() {
        let (_dir, db) = setup_db();
        let now_nanos = DateTime::now().timestamp_nanos_opt().unwrap();
        let expired = insert_series(&db, "1", now_nanos - 7_200_000_000_000);
        let other_expired = insert_series(&db, "10", now_nanos - 7_200_000_000_000);
        let recent = insert_series(&db, "1", now_nanos - 60_000_000_000);

        let (cancel, task) = spawn_retention(
            &db,
            std::time::Duration::from_secs(3600),
            std::time::Duration::from_secs(3600),
        );

        wait_until(
            || series_key_is_gone(&db, &expired) && series_key_is_gone(&db, &other_expired),
            "retention did not delete the expired time series windows",
        )
        .await;
        assert!(
            !series_key_is_gone(&db, &recent),
            "a window inside the retention window should be kept"
        );

        cancel.cancel();
        assert!(task.await.unwrap().is_ok());
    }

    #[test]
    fn retention_skips_an_unregistered_sensor() {
        let (_dir, db) = setup_db();
        let sensor = "registered_sensor";
        register_sensor(&db, sensor);
        let expired_at = PRESSURE_CUTOFFS.data - 3_600_000_000_000;
        let store = db.conn_store().unwrap();
        let registered = conn_key(sensor, expired_at);
        let orphan = conn_key("orphan_sensor", expired_at);
        insert_conn(&store, sensor, expired_at, b"old");
        insert_conn(&store, "orphan_sensor", expired_at, b"orphan");

        super::retain_cleanup_iteration(
            &db,
            PRESSURE_CUTOFFS,
            &AtomicBool::new(false),
            &CancellationToken::new(),
        )
        .unwrap();

        assert!(conn_key_is_gone(&db, &registered));
        assert_conn_key_exists(&db, &orphan);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn test_retain_periodically_does_not_block_runtime() {
        let (_dir, db) = setup_db();
        let sensor = "block_test_sensor";
        register_sensor(&db, sensor);
        let now_nanos = DateTime::now().timestamp_nanos_opt().unwrap();
        let expired = conn_key(sensor, now_nanos - 7_200_000_000_000);
        insert_conn(
            &db.conn_store().unwrap(),
            sensor,
            now_nanos - 7_200_000_000_000,
            b"old",
        );

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (ack_tx, ack_rx) = std::sync::mpsc::channel();
        let first_call = std::sync::Mutex::new(Some((entered_tx, ack_rx)));
        let acknowledged = Arc::new(AtomicBool::new(false));
        let cancel = CancellationToken::new();
        let task = tokio::spawn(super::retain_periodically_with_hook(
            std::time::Duration::from_millis(10),
            std::time::Duration::from_secs(3600),
            std::time::Duration::from_secs(3600),
            db.clone(),
            cancel.clone(),
            idle_coordination(),
            {
                let acknowledged = Arc::clone(&acknowledged);
                move || {
                    let Some((entered_tx, ack_rx)) = first_call.lock().unwrap().take() else {
                        return;
                    };
                    let _ = entered_tx.send(());
                    // The receiver is dropped when this call returns, including
                    // on timeout, so inline cleanup makes the test's send fail.
                    if ack_rx.recv_timeout(STORAGE_TEST_TIMEOUT).is_ok() {
                        acknowledged.store(true, Ordering::SeqCst);
                    }
                }
            },
        ));

        tokio::time::timeout(STORAGE_TEST_TIMEOUT, entered_rx)
            .await
            .expect("cleanup should enter before the hang guard")
            .expect("cleanup should signal entry");
        ack_tx
            .send(())
            .expect("runtime must acknowledge while cleanup waits");
        wait_until(
            || conn_key_is_gone(&db, &expired),
            "retention did not delete the expired key",
        )
        .await;
        cancel.cancel();
        assert!(task.await.unwrap().is_ok());
        assert!(acknowledged.load(Ordering::SeqCst));
    }

    #[test]
    fn test_disk_pressure() {
        for (used, available, expected) in [
            (0, 100, (false, false)),
            (84, 16, (false, false)),
            (85, 15, (false, false)),
            (86, 14, (false, true)),
            (95, 5, (false, true)),
            (96, 4, (true, true)),
            (100, 0, (true, true)),
            (0, 0, (false, false)),
            (859, 141, (false, false)),
            (959, 41, (false, true)),
            (u64::MAX, u64::MAX, (false, false)),
        ] {
            assert_eq!(super::disk_pressure(used, available), expected);
        }
    }

    #[test]
    fn test_disk_usage() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (used, available) = super::disk_usage(dir.path()).expect("disk usage");
        assert!(used.saturating_add(available) > 0);
    }

    #[test]
    fn test_check_db_usage_failure() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(
            super::check_db_usage(&dir.path().join("missing")),
            (false, false)
        );
    }

    #[test]
    fn test_repair_db() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = super::data_dir_to_db_path(dir.path());

        let db_opts = DbOptions::default();
        let db = Database::open(&db_path, &db_opts).unwrap();
        let key = b"test_key";
        let value = b"test_value";
        append_and_assert_first_conn(&db, key, value);
        db.shutdown().unwrap();
        drop(db);

        super::repair_db(dir.path(), 8000, 512, 8, 2, true);

        let db = Database::open(&db_path, &db_opts).unwrap();
        assert!(db.conn_store().is_ok());
        append_and_assert_first_conn(&db, key, value);
        db.shutdown().unwrap();
        drop(db);
    }

    fn get_conn(store: &RawEventStore<'_, Conn>, sensor: &str, timestamp: i64) -> Option<Vec<u8>> {
        store
            .db
            .get_cf(store.cf, conn_key(sensor, timestamp))
            .expect("read conn event")
    }

    #[tokio::test]
    async fn append_unique_moves_past_different_events_and_skips_identical_ones() {
        let (_dir, db) = setup_db();
        let store = db.conn_store().unwrap();
        let timestamp = 1_000;

        let key = conn_key("sensor", timestamp);
        assert_eq!(
            store.append_unique(&key, b"first").await.unwrap(),
            UniqueAppend::Stored(timestamp)
        );
        assert_eq!(
            store.append_unique(&key, b"second").await.unwrap(),
            UniqueAppend::Stored(timestamp + 1)
        );
        assert_eq!(
            store.append_unique(&key, b"third").await.unwrap(),
            UniqueAppend::Stored(timestamp + 2)
        );
        assert_eq!(
            store.append_unique(&key, b"second").await.unwrap(),
            UniqueAppend::Duplicate(timestamp + 1)
        );
        // Only the timestamp moves: another sensor's key at the same time is
        // free.
        assert_eq!(
            store
                .append_unique(&conn_key("other", timestamp), b"second")
                .await
                .unwrap(),
            UniqueAppend::Stored(timestamp)
        );

        assert_eq!(
            get_conn(&store, "sensor", timestamp).as_deref(),
            Some(&b"first"[..])
        );
        assert_eq!(
            get_conn(&store, "sensor", timestamp + 1).as_deref(),
            Some(&b"second"[..])
        );
        assert_eq!(
            get_conn(&store, "sensor", timestamp + 2).as_deref(),
            Some(&b"third"[..])
        );
        assert_eq!(get_conn(&store, "sensor", timestamp + 3), None);
    }

    #[tokio::test]
    async fn append_unique_rejects_a_key_without_a_timestamp() {
        let (_dir, db) = setup_db();
        let store = db.conn_store().unwrap();
        assert!(store.append_unique(b"short", b"event").await.is_err());
    }

    #[tokio::test]
    async fn append_unique_drops_a_collision_at_the_overflow_boundary() {
        let (_dir, db) = setup_db();
        let store = db.conn_store().unwrap();
        let key = conn_key("sensor", i64::MAX);
        let below = conn_key("sensor", i64::MAX - 1);

        store.append(&below, b"below").unwrap();
        assert_eq!(
            store.append_unique(&below, b"event").await.unwrap(),
            UniqueAppend::Stored(i64::MAX)
        );
        assert_eq!(
            store.append_unique(&key, b"event").await.unwrap(),
            UniqueAppend::Duplicate(i64::MAX)
        );
        assert_eq!(
            store.append_unique(&key, b"other").await.unwrap(),
            UniqueAppend::Overflow
        );
        assert_eq!(
            get_conn(&store, "sensor", i64::MAX).as_deref(),
            Some(&b"event"[..])
        );
    }

    #[test]
    fn default_database_uses_the_production_probe_limit() {
        let (_dir, db) = setup_db();
        assert_eq!(APPEND_UNIQUE_MAX_PROBES, 65_536);
        assert_eq!(db.append_unique_max_probes, 65_536);
        assert_eq!(db.conn_store().unwrap().append_unique_max_probes(), 65_536);
    }

    #[tokio::test]
    async fn append_unique_stops_at_the_probe_limit() {
        const LIMIT: i64 = 64;
        let (_dir, db) = setup_db();
        let db = db.with_append_unique_max_probes(LIMIT);
        let retention = db.retain_period_store().unwrap();
        for store in retention
            .standard_cfs
            .iter()
            .chain(&retention.non_standard_cfs)
        {
            assert_eq!(store.append_unique_max_probes(), LIMIT);
        }
        assert_eq!(
            retention.periodic_time_series.append_unique_max_probes(),
            LIMIT
        );
        assert_eq!(retention.op_log_cf.append_unique_max_probes(), LIMIT);
        let store = db.conn_store().unwrap();
        let timestamp = 1_000;
        let key = conn_key("sensor", timestamp);

        let mut batch = WriteBatch::default();
        for offset in 0..LIMIT - 1 {
            batch.put_cf(
                store.cf,
                conn_key("sensor", timestamp + offset),
                offset.to_be_bytes(),
            );
        }
        store.db.write(batch).unwrap();

        // The last slot within the limit is still found.
        assert_eq!(
            store.append_unique(&key, b"last").await.unwrap(),
            UniqueAppend::Stored(timestamp + LIMIT - 1)
        );
        assert_eq!(
            store.append_unique(&key, b"last").await.unwrap(),
            UniqueAppend::Duplicate(timestamp + LIMIT - 1)
        );
        assert_eq!(
            store.append_unique(&key, b"beyond").await.unwrap(),
            UniqueAppend::ProbeLimit
        );
        assert_eq!(get_conn(&store, "sensor", timestamp + LIMIT), None);
    }

    /// Two ingest streams of one sensor and kind, each with its own store,
    /// write different events under the same key at the same moment.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn append_unique_keeps_both_of_two_concurrent_writes() {
        const KEYS: i64 = 1_000;

        let (_dir, db) = setup_db();
        let barrier = Arc::new(Barrier::new(2));
        let mut tasks = JoinSet::new();
        for value in [b"left", b"rght"] {
            let db = db.clone();
            let barrier = Arc::clone(&barrier);
            tasks.spawn(async move {
                let store = db.conn_store().unwrap();
                for key_index in 0..KEYS {
                    let key = conn_key("sensor", key_index * 10);
                    barrier.wait().await;
                    store.append_unique(&key, value).await.unwrap();
                }
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }

        let store = db.conn_store().unwrap();
        for key_index in 0..KEYS {
            let mut stored = [
                get_conn(&store, "sensor", key_index * 10).expect("first slot is taken"),
                get_conn(&store, "sensor", key_index * 10 + 1).expect("second slot is taken"),
            ];
            stored.sort_unstable();
            assert_eq!(stored, [b"left".to_vec(), b"rght".to_vec()]);
        }
    }
    #[test]
    fn arp_column_family_is_created_without_changing_existing_records() {
        let (dir, db) = setup_db();
        let key = conn_key("sensor", 10);
        db.conn_store().unwrap().append(&key, b"existing").unwrap();
        let mut raw = Arc::try_unwrap(db.db).expect("no database clones exist");
        raw.drop_cf("arp").unwrap();
        drop(raw);
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        assert!(db.arp_store().is_ok());
        assert_eq!(
            db.db
                .get_cf(db.get_cf_handle("conn").unwrap(), &key)
                .unwrap()
                .unwrap(),
            b"existing"
        );
    }

    #[test]
    fn arp_retention_expires_only_keys_before_the_cutoff() {
        use crate::graphql::network::tests::arp_body;
        let (_dir, db) = setup_db();
        register_sensor(&db, "sensor");
        let store = db.arp_store().unwrap();
        // Receipt time deliberately differs from every key: retention uses keys.
        let bytes = bincode::serialize(&arp_body(1)).unwrap();
        for timestamp in [99, 100, 101] {
            store
                .append(&conn_key("sensor", timestamp), &bytes)
                .unwrap();
        }
        super::retain_cleanup_iteration(
            &db,
            super::RetentionCutoffs {
                data: 100,
                oplog: 100,
            },
            &AtomicBool::new(false),
            &CancellationToken::new(),
        )
        .unwrap();
        let records = store.iter_forward().collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].0.as_ref(), conn_key("sensor", 100));
        assert_eq!(records[1].0.as_ref(), conn_key("sensor", 101));
        assert!(records.iter().all(|(_, value)| value.as_ref() == bytes));
    }
    #[test]
    fn amsi_roundtrip_reopen_and_retention() {
        use crate::graphql::endpoint_content::tests::amsi_records;
        let (dir, db) = setup_db();
        register_sensor(&db, "endpoint");
        assert!(RAW_DATA_COLUMN_FAMILY_NAMES.contains(&"endpoint amsi"));
        let store = db.endpoint_amsi_store().unwrap();
        let record = amsi_records().into_iter().next().unwrap();
        let bytes = bincode::serialize(&record).unwrap();
        for at in [99, 100, 101] {
            store.append(&conn_key("endpoint", at), &bytes).unwrap();
        }
        for (_, read) in store.iter_forward().map(Result::unwrap) {
            assert_eq!(
                bincode::deserialize::<giganto_client::ingest::log::Amsi>(&read).unwrap(),
                record
            );
        }
        db.retain_older_than_for_test(100).unwrap();
        let kept = store.iter_forward().collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(kept.len(), 2);
        assert_eq!(kept[0].0.as_ref(), conn_key("endpoint", 100));
        assert_eq!(kept[1].0.as_ref(), conn_key("endpoint", 101));
        assert!(kept.iter().all(|(_, value)| value.as_ref() == bytes));
        db.conn_store()
            .unwrap()
            .append(b"existing", b"unchanged")
            .unwrap();
        let mut raw = Arc::try_unwrap(db.db).expect("no database clones exist");
        raw.drop_cf("endpoint amsi").unwrap();
        drop(raw);
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        assert!(
            db.endpoint_amsi_store()
                .unwrap()
                .iter_forward()
                .next()
                .is_none()
        );
        assert_eq!(
            db.db
                .get_cf(db.get_cf_handle("conn").unwrap(), b"existing")
                .unwrap()
                .unwrap(),
            b"unchanged"
        );
    }

    #[test]
    fn etw_roundtrip_reopen_and_retention() {
        use crate::graphql::endpoint_content::tests::etw_records;
        let (dir, db) = setup_db();
        register_sensor(&db, "endpoint");
        assert!(RAW_DATA_COLUMN_FAMILY_NAMES.contains(&"endpoint etw"));
        let store = db.endpoint_etw_store().unwrap();
        let record = etw_records().into_iter().next().unwrap();
        let bytes = bincode::serialize(&record).unwrap();
        for at in [99, 100, 101] {
            store.append(&conn_key("endpoint", at), &bytes).unwrap();
        }
        for (_, read) in store.iter_forward().map(Result::unwrap) {
            assert_eq!(
                bincode::deserialize::<giganto_client::ingest::log::Etw>(&read).unwrap(),
                record
            );
        }
        db.retain_older_than_for_test(100).unwrap();
        let kept = store.iter_forward().collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(kept.len(), 2);
        assert_eq!(kept[0].0.as_ref(), conn_key("endpoint", 100));
        assert_eq!(kept[1].0.as_ref(), conn_key("endpoint", 101));
        assert!(kept.iter().all(|(_, value)| value.as_ref() == bytes));
        db.conn_store()
            .unwrap()
            .append(b"existing", b"unchanged")
            .unwrap();
        let mut raw = Arc::try_unwrap(db.db).expect("no database clones exist");
        raw.drop_cf("endpoint etw").unwrap();
        drop(raw);
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        assert!(
            db.endpoint_etw_store()
                .unwrap()
                .iter_forward()
                .next()
                .is_none()
        );
        assert_eq!(
            db.db
                .get_cf(db.get_cf_handle("conn").unwrap(), b"existing")
                .unwrap()
                .unwrap(),
            b"unchanged"
        );
    }

    /// Asserts that `record` survives reopening the database and retention, and
    /// that a database without the column family `cf` gains it empty and keeps
    /// what it has.
    fn assert_macos_column_family<T>(
        cf: &str,
        open: impl Fn(&Database) -> RawEventStore<'_, T>,
        records: &[T],
    ) where
        T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
    {
        assert!(RAW_DATA_COLUMN_FAMILY_NAMES.contains(&cf));
        let (dir, db) = setup_db();
        register_sensor(&db, "endpoint");
        let store = open(&db);
        for record in records {
            for at in [99, 100, 101] {
                store
                    .append(
                        &conn_key("endpoint", at),
                        &bincode::serialize(record).unwrap(),
                    )
                    .unwrap();
            }
            let read = |db: &Database| {
                let prefix = StorageKey::builder().start_key("endpoint").build().key();
                open(db)
                    .timestamp_range_iter(&prefix, None, None, None, super::Direction::Forward)
                    .map(|item| item.unwrap().1)
                    .collect::<Vec<_>>()
            };
            assert!(read(&db).iter().eq([record; 3]), "{cf}");
        }
        let last = records.last().expect("at least one record");
        db.conn_store()
            .unwrap()
            .append(b"existing", b"unchanged")
            .unwrap();
        drop(db);

        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let entries = |db: &Database| db.entries_for_test(cf).unwrap();
        let bytes = bincode::serialize(last).unwrap();
        let entry = |at| (conn_key("endpoint", at).clone(), bytes.clone());
        assert_eq!(entries(&db), [entry(99), entry(100), entry(101)], "{cf}");
        db.retain_older_than_for_test(100).unwrap();
        assert_eq!(entries(&db), [entry(100), entry(101)], "{cf}");

        let mut raw = Arc::try_unwrap(db.db).expect("no database clones exist");
        raw.drop_cf(cf).unwrap();
        drop(raw);
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        assert!(entries(&db).is_empty(), "{cf}");
        assert_eq!(
            db.get_cf_for_test("conn", b"existing").unwrap().unwrap(),
            b"unchanged"
        );
    }

    #[test]
    fn macos_records_survive_reopening_and_retention() {
        use crate::graphql::endpoint_macos::tests::{
            event_records, file_records, network_records, process_exec_records,
            process_exit_records,
        };
        assert_macos_column_family(
            "endpoint macos process exec",
            |db| db.endpoint_macos_process_exec_store().unwrap(),
            &process_exec_records(),
        );
        assert_macos_column_family(
            "endpoint macos process exit",
            |db| db.endpoint_macos_process_exit_store().unwrap(),
            &process_exit_records(),
        );
        assert_macos_column_family(
            "endpoint macos file",
            |db| db.endpoint_macos_file_store().unwrap(),
            &file_records(),
        );
        assert_macos_column_family(
            "endpoint macos network",
            |db| db.endpoint_macos_network_store().unwrap(),
            &network_records(),
        );
        assert_macos_column_family(
            "endpoint macos event",
            |db| db.endpoint_macos_event_store().unwrap(),
            &event_records(),
        );
    }

    #[test]
    fn host_state_column_family_reopens_without_changing_existing_records() {
        let (dir, db) = setup_db();
        let key = conn_key("endpoint", 10);
        let record = crate::graphql::endpoint_host_state::tests::records()
            .into_iter()
            .next()
            .unwrap();
        let store = db.endpoint_host_state_store().unwrap();
        store
            .append(&key, &bincode::serialize(&record).unwrap())
            .unwrap();
        let (_, read) = store.iter_forward().next().unwrap().unwrap();
        assert_eq!(bincode::deserialize::<HostState>(&read).unwrap(), record);
        db.conn_store().unwrap().append(&key, b"existing").unwrap();
        let mut raw = Arc::try_unwrap(db.db).expect("no database clones exist");
        raw.drop_cf("endpoint host state").unwrap();
        drop(raw);
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        assert!(db.endpoint_host_state_store().is_ok());
        assert_eq!(
            db.db
                .get_cf(db.get_cf_handle("conn").unwrap(), &key)
                .unwrap()
                .unwrap(),
            b"existing"
        );
    }

    #[test]
    fn host_state_retention_uses_the_storage_key_cutoff() {
        let (_dir, db) = setup_db();
        register_sensor(&db, "endpoint");
        let store = db.endpoint_host_state_store().unwrap();
        let records = crate::graphql::endpoint_host_state::tests::records();
        for (timestamp, record) in [99, 100, 101].into_iter().zip(&records) {
            store
                .append(
                    &conn_key("endpoint", timestamp),
                    &bincode::serialize(record).unwrap(),
                )
                .unwrap();
        }
        db.retain_older_than_for_test(100).unwrap();
        let kept = store.iter_forward().collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(kept.len(), 2);
        assert_eq!(kept[0].0.as_ref(), conn_key("endpoint", 100));
        assert_eq!(kept[1].0.as_ref(), conn_key("endpoint", 101));
        assert_eq!(
            bincode::deserialize::<HostState>(&kept[0].1).unwrap(),
            records[1]
        );
        assert_eq!(
            bincode::deserialize::<HostState>(&kept[1].1).unwrap(),
            records[2]
        );
    }
    #[test]
    fn sysmon_service_state_change_roundtrip_reopen_and_retention() {
        use crate::graphql::endpoint_header::fixtures::{full_header, sysmon_service_state_change};
        let (dir, db) = setup_db();
        register_sensor(&db, "endpoint");
        assert!(RAW_DATA_COLUMN_FAMILY_NAMES.contains(&"sysmon service state change"));
        let store = db.sysmon_service_state_change_store().unwrap();
        for timestamp in [99, 100, 101] {
            let record = sysmon_service_state_change(if timestamp == 100 {
                None
            } else {
                Some(full_header())
            });
            store
                .append(
                    &conn_key("endpoint", timestamp),
                    &bincode::serialize(&record).unwrap(),
                )
                .unwrap();
        }
        let records = store.iter_forward().collect::<Result<Vec<_>, _>>().unwrap();
        for ((key, bytes), timestamp) in records.iter().zip([99, 100, 101]) {
            assert_eq!(key.as_ref(), conn_key("endpoint", timestamp));
            assert_eq!(
                bincode::deserialize::<giganto_client::ingest::sysmon::SysmonServiceStateChange>(
                    bytes
                )
                .unwrap(),
                sysmon_service_state_change(if timestamp == 100 {
                    None
                } else {
                    Some(full_header())
                })
            );
        }
        db.retain_older_than_for_test(100).unwrap();
        let records = store.iter_forward().collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].0.as_ref(), conn_key("endpoint", 100));
        assert_eq!(records[1].0.as_ref(), conn_key("endpoint", 101));
        db.conn_store()
            .unwrap()
            .append(&conn_key("endpoint", 100), b"existing")
            .unwrap();
        let mut raw = Arc::try_unwrap(db.db).expect("no database clones exist");
        raw.drop_cf("sysmon service state change").unwrap();
        drop(raw);
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        assert!(db.sysmon_service_state_change_store().is_ok());
        assert_eq!(
            db.db
                .get_cf(db.get_cf_handle("conn").unwrap(), conn_key("endpoint", 100))
                .unwrap()
                .unwrap(),
            b"existing"
        );
    }

    #[test]
    fn sysmon_config_change_roundtrip_reopen_and_retention() {
        use crate::graphql::endpoint_header::fixtures::{full_header, sysmon_config_change};
        let (dir, db) = setup_db();
        register_sensor(&db, "endpoint");
        assert!(RAW_DATA_COLUMN_FAMILY_NAMES.contains(&"sysmon config change"));
        let store = db.sysmon_config_change_store().unwrap();
        for timestamp in [99, 100, 101] {
            let record = sysmon_config_change(if timestamp == 100 {
                None
            } else {
                Some(full_header())
            });
            store
                .append(
                    &conn_key("endpoint", timestamp),
                    &bincode::serialize(&record).unwrap(),
                )
                .unwrap();
        }
        let records = store.iter_forward().collect::<Result<Vec<_>, _>>().unwrap();
        for ((key, bytes), timestamp) in records.iter().zip([99, 100, 101]) {
            assert_eq!(key.as_ref(), conn_key("endpoint", timestamp));
            assert_eq!(
                bincode::deserialize::<giganto_client::ingest::sysmon::SysmonConfigChange>(bytes)
                    .unwrap(),
                sysmon_config_change(if timestamp == 100 {
                    None
                } else {
                    Some(full_header())
                })
            );
        }
        db.retain_older_than_for_test(100).unwrap();
        let records = store.iter_forward().collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].0.as_ref(), conn_key("endpoint", 100));
        assert_eq!(records[1].0.as_ref(), conn_key("endpoint", 101));
        db.conn_store()
            .unwrap()
            .append(&conn_key("endpoint", 100), b"existing")
            .unwrap();
        let mut raw = Arc::try_unwrap(db.db).expect("no database clones exist");
        raw.drop_cf("sysmon config change").unwrap();
        drop(raw);
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        assert!(db.sysmon_config_change_store().is_ok());
        assert_eq!(
            db.db
                .get_cf(db.get_cf_handle("conn").unwrap(), conn_key("endpoint", 100))
                .unwrap()
                .unwrap(),
            b"existing"
        );
    }

    #[test]
    fn sysmon_error_roundtrip_reopen_and_retention() {
        use crate::graphql::endpoint_header::fixtures::{full_header, sysmon_error};
        let (dir, db) = setup_db();
        register_sensor(&db, "endpoint");
        assert!(RAW_DATA_COLUMN_FAMILY_NAMES.contains(&"sysmon error"));
        let store = db.sysmon_error_store().unwrap();
        for timestamp in [99, 100, 101] {
            let record = sysmon_error(if timestamp == 100 {
                None
            } else {
                Some(full_header())
            });
            store
                .append(
                    &conn_key("endpoint", timestamp),
                    &bincode::serialize(&record).unwrap(),
                )
                .unwrap();
        }
        let records = store.iter_forward().collect::<Result<Vec<_>, _>>().unwrap();
        for ((key, bytes), timestamp) in records.iter().zip([99, 100, 101]) {
            assert_eq!(key.as_ref(), conn_key("endpoint", timestamp));
            assert_eq!(
                bincode::deserialize::<giganto_client::ingest::sysmon::SysmonError>(bytes).unwrap(),
                sysmon_error(if timestamp == 100 {
                    None
                } else {
                    Some(full_header())
                })
            );
        }
        db.retain_older_than_for_test(100).unwrap();
        let records = store.iter_forward().collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].0.as_ref(), conn_key("endpoint", 100));
        assert_eq!(records[1].0.as_ref(), conn_key("endpoint", 101));
        db.conn_store()
            .unwrap()
            .append(&conn_key("endpoint", 100), b"existing")
            .unwrap();
        let mut raw = Arc::try_unwrap(db.db).expect("no database clones exist");
        raw.drop_cf("sysmon error").unwrap();
        drop(raw);
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        assert!(db.sysmon_error_store().is_ok());
        assert_eq!(
            db.db
                .get_cf(db.get_cf_handle("conn").unwrap(), conn_key("endpoint", 100))
                .unwrap()
                .unwrap(),
            b"existing"
        );
    }
    #[test]
    fn tcp_syn_column_family_is_created_without_changing_existing_records() {
        let (dir, db) = setup_db();
        let key = conn_key("sensor", 10);
        db.conn_store().unwrap().append(&key, b"existing").unwrap();
        let mut raw = Arc::try_unwrap(db.db).expect("no database clones exist");
        raw.drop_cf("tcp syn").unwrap();
        drop(raw);
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let bytes = bincode::serialize(&crate::graphql::network::tests::tcp_syn_body(10)).unwrap();
        db.tcp_syn_store().unwrap().append(&key, &bytes).unwrap();
        drop(db);
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let (_, value) = db
            .tcp_syn_store()
            .unwrap()
            .iter_forward()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(value.as_ref(), bytes);
        assert_eq!(
            db.db
                .get_cf(db.get_cf_handle("conn").unwrap(), &key)
                .unwrap()
                .unwrap(),
            b"existing"
        );
    }

    #[test]
    fn dhcpv6_column_family_is_created_without_changing_existing_records() {
        let (dir, db) = setup_db();
        let key = conn_key("sensor", 10);
        db.conn_store().unwrap().append(&key, b"existing").unwrap();
        let mut raw = Arc::try_unwrap(db.db).expect("no database clones exist");
        raw.drop_cf("dhcpv6").unwrap();
        drop(raw);
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let bytes = bincode::serialize(&crate::graphql::network::tests::dhcpv6_body(10)).unwrap();
        db.dhcpv6_store().unwrap().append(&key, &bytes).unwrap();
        drop(db);
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let (_, value) = db
            .dhcpv6_store()
            .unwrap()
            .iter_forward()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(value.as_ref(), bytes);
        assert_eq!(
            db.db
                .get_cf(db.get_cf_handle("conn").unwrap(), &key)
                .unwrap()
                .unwrap(),
            b"existing"
        );
    }

    #[test]
    fn tcp_syn_retention_expires_only_keys_before_the_cutoff() {
        use crate::graphql::network::tests::tcp_syn_body;
        let (_dir, db) = setup_db();
        register_sensor(&db, "sensor");
        let store = db.tcp_syn_store().unwrap();
        // Receipt time deliberately differs from every key: retention uses keys.
        let bytes = bincode::serialize(&tcp_syn_body(1)).unwrap();
        for timestamp in [99, 100, 101] {
            store
                .append(&conn_key("sensor", timestamp), &bytes)
                .unwrap();
        }
        super::retain_cleanup_iteration(
            &db,
            super::RetentionCutoffs {
                data: 100,
                oplog: 100,
            },
            &AtomicBool::new(false),
            &CancellationToken::new(),
        )
        .unwrap();
        let records = store.iter_forward().collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].0.as_ref(), conn_key("sensor", 100));
        assert_eq!(records[1].0.as_ref(), conn_key("sensor", 101));
        assert!(records.iter().all(|(_, value)| value.as_ref() == bytes));
    }

    #[test]
    fn dhcpv6_retention_expires_only_keys_before_the_cutoff() {
        use crate::graphql::network::tests::dhcpv6_body;
        let (_dir, db) = setup_db();
        register_sensor(&db, "sensor");
        let store = db.dhcpv6_store().unwrap();
        // Receipt time deliberately differs from every key: retention uses keys.
        let bytes = bincode::serialize(&dhcpv6_body(1)).unwrap();
        for timestamp in [99, 100, 101] {
            store
                .append(&conn_key("sensor", timestamp), &bytes)
                .unwrap();
        }
        super::retain_cleanup_iteration(
            &db,
            super::RetentionCutoffs {
                data: 100,
                oplog: 100,
            },
            &AtomicBool::new(false),
            &CancellationToken::new(),
        )
        .unwrap();
        let records = store.iter_forward().collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].0.as_ref(), conn_key("sensor", 100));
        assert_eq!(records[1].0.as_ref(), conn_key("sensor", 101));
        assert!(records.iter().all(|(_, value)| value.as_ref() == bytes));
    }

    #[test]
    fn mdns_column_family_is_created_without_changing_existing_records() {
        let (dir, db) = setup_db();
        let key = conn_key("sensor", 10);
        db.conn_store().unwrap().append(&key, b"existing").unwrap();
        let mut raw = Arc::try_unwrap(db.db).expect("no database clones exist");
        raw.drop_cf("mdns").unwrap();
        drop(raw);
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let bytes = bincode::serialize(&crate::graphql::network::tests::mdns_body(10)).unwrap();
        db.mdns_store().unwrap().append(&key, &bytes).unwrap();
        drop(db);
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let (_, value) = db
            .mdns_store()
            .unwrap()
            .iter_forward()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(value.as_ref(), bytes);
        assert_eq!(
            db.db
                .get_cf(db.get_cf_handle("conn").unwrap(), &key)
                .unwrap()
                .unwrap(),
            b"existing"
        );
    }

    #[test]
    fn nbns_column_family_is_created_without_changing_existing_records() {
        let (dir, db) = setup_db();
        let key = conn_key("sensor", 10);
        db.conn_store().unwrap().append(&key, b"existing").unwrap();
        let mut raw = Arc::try_unwrap(db.db).expect("no database clones exist");
        raw.drop_cf("nbns").unwrap();
        drop(raw);
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let bytes = bincode::serialize(&crate::graphql::network::tests::nbns_body(10)).unwrap();
        db.nbns_store().unwrap().append(&key, &bytes).unwrap();
        drop(db);
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let (_, value) = db
            .nbns_store()
            .unwrap()
            .iter_forward()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(value.as_ref(), bytes);
        assert_eq!(
            db.db
                .get_cf(db.get_cf_handle("conn").unwrap(), &key)
                .unwrap()
                .unwrap(),
            b"existing"
        );
    }

    #[test]
    fn ssdp_column_family_is_created_without_changing_existing_records() {
        let (dir, db) = setup_db();
        let key = conn_key("sensor", 10);
        db.conn_store().unwrap().append(&key, b"existing").unwrap();
        let mut raw = Arc::try_unwrap(db.db).expect("no database clones exist");
        raw.drop_cf("ssdp").unwrap();
        drop(raw);
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let bytes = bincode::serialize(&crate::graphql::network::tests::ssdp_body(10)).unwrap();
        db.ssdp_store().unwrap().append(&key, &bytes).unwrap();
        drop(db);
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let (_, value) = db
            .ssdp_store()
            .unwrap()
            .iter_forward()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(value.as_ref(), bytes);
        assert_eq!(
            db.db
                .get_cf(db.get_cf_handle("conn").unwrap(), &key)
                .unwrap()
                .unwrap(),
            b"existing"
        );
    }

    #[test]
    fn llmnr_column_family_is_created_without_changing_existing_records() {
        let (dir, db) = setup_db();
        let key = conn_key("sensor", 10);
        db.conn_store().unwrap().append(&key, b"existing").unwrap();
        let mut raw = Arc::try_unwrap(db.db).expect("no database clones exist");
        raw.drop_cf("llmnr").unwrap();
        drop(raw);
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let bytes = bincode::serialize(&crate::graphql::network::tests::llmnr_body(10)).unwrap();
        db.llmnr_store().unwrap().append(&key, &bytes).unwrap();
        drop(db);
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let (_, value) = db
            .llmnr_store()
            .unwrap()
            .iter_forward()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(value.as_ref(), bytes);
        assert_eq!(
            db.db
                .get_cf(db.get_cf_handle("conn").unwrap(), &key)
                .unwrap()
                .unwrap(),
            b"existing"
        );
    }

    #[test]
    fn mdns_retention_expires_only_keys_before_the_cutoff() {
        use crate::graphql::network::tests::mdns_body;
        let (_dir, db) = setup_db();
        register_sensor(&db, "sensor");
        let store = db.mdns_store().unwrap();
        // Receipt time deliberately differs from every key: retention uses keys.
        let bytes = bincode::serialize(&mdns_body(1)).unwrap();
        for timestamp in [99, 100, 101] {
            store
                .append(&conn_key("sensor", timestamp), &bytes)
                .unwrap();
        }
        super::retain_cleanup_iteration(
            &db,
            super::RetentionCutoffs {
                data: 100,
                oplog: 100,
            },
            &AtomicBool::new(false),
            &CancellationToken::new(),
        )
        .unwrap();
        let records = store.iter_forward().collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].0.as_ref(), conn_key("sensor", 100));
        assert_eq!(records[1].0.as_ref(), conn_key("sensor", 101));
        assert!(records.iter().all(|(_, value)| value.as_ref() == bytes));
    }

    #[test]
    fn nbns_retention_expires_only_keys_before_the_cutoff() {
        use crate::graphql::network::tests::nbns_body;
        let (_dir, db) = setup_db();
        register_sensor(&db, "sensor");
        let store = db.nbns_store().unwrap();
        // Receipt time deliberately differs from every key: retention uses keys.
        let bytes = bincode::serialize(&nbns_body(1)).unwrap();
        for timestamp in [99, 100, 101] {
            store
                .append(&conn_key("sensor", timestamp), &bytes)
                .unwrap();
        }
        super::retain_cleanup_iteration(
            &db,
            super::RetentionCutoffs {
                data: 100,
                oplog: 100,
            },
            &AtomicBool::new(false),
            &CancellationToken::new(),
        )
        .unwrap();
        let records = store.iter_forward().collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].0.as_ref(), conn_key("sensor", 100));
        assert_eq!(records[1].0.as_ref(), conn_key("sensor", 101));
        assert!(records.iter().all(|(_, value)| value.as_ref() == bytes));
    }

    #[test]
    fn ssdp_retention_expires_only_keys_before_the_cutoff() {
        use crate::graphql::network::tests::ssdp_body;
        let (_dir, db) = setup_db();
        register_sensor(&db, "sensor");
        let store = db.ssdp_store().unwrap();
        // Receipt time deliberately differs from every key: retention uses keys.
        let bytes = bincode::serialize(&ssdp_body(1)).unwrap();
        for timestamp in [99, 100, 101] {
            store
                .append(&conn_key("sensor", timestamp), &bytes)
                .unwrap();
        }
        super::retain_cleanup_iteration(
            &db,
            super::RetentionCutoffs {
                data: 100,
                oplog: 100,
            },
            &AtomicBool::new(false),
            &CancellationToken::new(),
        )
        .unwrap();
        let records = store.iter_forward().collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].0.as_ref(), conn_key("sensor", 100));
        assert_eq!(records[1].0.as_ref(), conn_key("sensor", 101));
        assert!(records.iter().all(|(_, value)| value.as_ref() == bytes));
    }

    #[test]
    fn ndp_retention_expires_only_keys_before_the_cutoff() {
        use crate::graphql::network::tests::ndp::ndp_body;
        let (_dir, db) = setup_db();
        register_sensor(&db, "sensor");
        let store = db.ndp_store().unwrap();
        // Receipt time deliberately differs from every key: retention uses keys.
        let bytes = bincode::serialize(&ndp_body(1)).unwrap();
        for timestamp in [99, 100, 101] {
            store
                .append(&conn_key("sensor", timestamp), &bytes)
                .unwrap();
        }
        super::retain_cleanup_iteration(
            &db,
            super::RetentionCutoffs {
                data: 100,
                oplog: 100,
            },
            &AtomicBool::new(false),
            &CancellationToken::new(),
        )
        .unwrap();
        let records = store.iter_forward().collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].0.as_ref(), conn_key("sensor", 100));
        assert_eq!(records[1].0.as_ref(), conn_key("sensor", 101));
        assert!(records.iter().all(|(_, value)| value.as_ref() == bytes));
    }

    #[test]
    fn llmnr_retention_expires_only_keys_before_the_cutoff() {
        use crate::graphql::network::tests::llmnr_body;
        let (_dir, db) = setup_db();
        register_sensor(&db, "sensor");
        let store = db.llmnr_store().unwrap();
        // Receipt time deliberately differs from every key: retention uses keys.
        let bytes = bincode::serialize(&llmnr_body(1)).unwrap();
        for timestamp in [99, 100, 101] {
            store
                .append(&conn_key("sensor", timestamp), &bytes)
                .unwrap();
        }
        super::retain_cleanup_iteration(
            &db,
            super::RetentionCutoffs {
                data: 100,
                oplog: 100,
            },
            &AtomicBool::new(false),
            &CancellationToken::new(),
        )
        .unwrap();
        let records = store.iter_forward().collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].0.as_ref(), conn_key("sensor", 100));
        assert_eq!(records[1].0.as_ref(), conn_key("sensor", 101));
        assert!(records.iter().all(|(_, value)| value.as_ref() == bytes));
    }
}
