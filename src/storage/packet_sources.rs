//! Persistent packet-source announcements, independent of connection state and retention.

use anyhow::{Context, Result};
use giganto_client::ingest::packet_source::PacketSourceAnnouncement;
use rocksdb::WriteOptions;

use super::Database;

/// The column family of complete announcements keyed by recording sensor.
pub(super) const PACKET_SOURCES_CF: &str = "packet sources";

fn durable_write_options() -> WriteOptions {
    // Routing must recover acknowledged announcements after a crash, and
    // customer deletion must not resurrect them from the manually flushed WAL.
    let mut options = WriteOptions::default();
    options.set_sync(true);
    options
}

impl Database {
    /// Sets the isolated store's announcement-write fault for tests.
    #[cfg(test)]
    pub(crate) fn fail_packet_source_writes(&self, fail: bool) {
        self.packet_sources_write_fault
            .store(fail, std::sync::atomic::Ordering::Relaxed);
    }

    /// Sets the isolated store's announcement-worker panic for tests.
    #[cfg(test)]
    pub(crate) fn panic_packet_source_writes(&self, panic: bool) {
        self.packet_sources_write_panic
            .store(panic, std::sync::atomic::Ordering::Relaxed);
    }

    /// Replaces a sensor's complete announcement independently of connection metadata.
    ///
    /// # Errors
    ///
    /// Returns an error if the announcement cannot be encoded or written.
    pub(crate) fn store_packet_sources(
        &self,
        sensor: &str,
        announcement: &PacketSourceAnnouncement,
    ) -> Result<()> {
        #[cfg(test)]
        assert!(
            !self
                .packet_sources_write_panic
                .load(std::sync::atomic::Ordering::Relaxed),
            "injected packet source worker panic for {sensor}"
        );
        #[cfg(test)]
        if self
            .packet_sources_write_fault
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            anyhow::bail!("injected packet source write failure for {sensor}");
        }
        let cf = self.get_cf_handle(PACKET_SOURCES_CF)?;
        let bytes = bincode::serialize(announcement)
            .with_context(|| format!("encoding packet sources of {sensor}"))?;
        self.db
            .put_cf_opt(cf, sensor, bytes, &durable_write_options())
            .with_context(|| format!("storing packet sources of {sensor}"))
    }

    /// Reads the complete announcement, distinguishing an absent row from empty groups.
    ///
    /// # Errors
    ///
    /// Returns an error if the row cannot be read or decoded.
    pub(crate) fn packet_sources(&self, sensor: &str) -> Result<Option<PacketSourceAnnouncement>> {
        let cf = self.get_cf_handle(PACKET_SOURCES_CF)?;
        self.db
            .get_cf(cf, sensor)
            .with_context(|| format!("reading packet sources of {sensor}"))?
            .map(|bytes| {
                bincode::deserialize(&bytes)
                    .with_context(|| format!("decoding packet sources of {sensor}"))
            })
            .transpose()
    }

    /// Deletes only the named sensor's announcement.
    ///
    /// # Errors
    ///
    /// Returns an error if the row cannot be deleted.
    pub(crate) fn delete_packet_sources(&self, sensor: &str) -> Result<()> {
        let cf = self.get_cf_handle(PACKET_SOURCES_CF)?;
        self.db
            .delete_cf_opt(cf, sensor, &durable_write_options())
            .with_context(|| format!("deleting packet sources of {sensor}"))
    }
}

#[cfg(test)]
mod tests {
    use std::{
        env,
        io::{BufRead, BufReader, Write},
        process::{Command, Stdio},
    };

    use giganto_client::ingest::packet_source::{PacketSourceAnnouncement, PacketSources};

    use crate::storage::{Database, DbOptions};

    #[test]
    fn announcement_changes_survive_process_restarts() {
        const CHILD_DIR: &str = "GIGANTO_PACKET_SOURCE_RESTART_DIR";
        const CHILD_DELETE: &str = "GIGANTO_PACKET_SOURCE_RESTART_DELETE";
        const CHILD_CRASH: &str = "GIGANTO_PACKET_SOURCE_RESTART_CRASH";
        const READY: &str = "announcement operation completed\n";
        let replacement = PacketSourceAnnouncement {
            sources: PacketSources::Groups(vec![]),
            vlan_split_ports: vec![],
        };
        if let Some(path) = env::var_os(CHILD_DIR) {
            let db = Database::open(std::path::Path::new(&path), &DbOptions::default()).unwrap();
            if env::var_os(CHILD_DELETE).is_some() {
                db.delete_packet_sources("recording").unwrap();
            } else {
                db.store_packet_sources("recording", &replacement).unwrap();
            }
            let mut stdout = std::io::stdout().lock();
            stdout.write_all(READY.as_bytes()).unwrap();
            stdout.flush().unwrap();
            if env::var_os(CHILD_CRASH).is_some() {
                // The parent kills this process without running RocksDB's destructor.
                loop {
                    std::thread::park();
                }
            }
            return;
        }
        for (delete, crash) in [(false, false), (true, false), (false, true), (true, true)] {
            let dir = tempfile::tempdir().unwrap();
            {
                let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
                db.store_packet_sources(
                    "recording",
                    &PacketSourceAnnouncement {
                        sources: PacketSources::Itself,
                        vlan_split_ports: vec!["old port".into()],
                    },
                )
                .unwrap();
                db.shutdown().unwrap();
            }
            let mut child = Command::new(env::current_exe().unwrap());
            child
                .args([
                    "--exact",
                    "storage::packet_sources::tests::announcement_changes_survive_process_restarts",
                    "--nocapture",
                ])
                .env(CHILD_DIR, dir.path())
                .env_remove(CHILD_DELETE)
                .env_remove(CHILD_CRASH);
            if delete {
                child.env(CHILD_DELETE, "1");
            }
            if crash {
                child.env(CHILD_CRASH, "1");
            }
            let mut child = child.stdout(Stdio::piped()).spawn().unwrap();
            let mut stdout = BufReader::new(child.stdout.take().unwrap());
            let mut output = String::new();
            while !output.ends_with(READY) {
                assert_ne!(stdout.read_line(&mut output).unwrap(), 0, "{output}");
            }
            if crash {
                child.kill().unwrap();
            } else {
                // Drain libtest's result before waiting so the graceful child
                // can finish and prove the exact test actually completed.
                std::io::Read::read_to_string(&mut stdout, &mut output).unwrap();
                assert!(output.contains("1 passed"), "{output}");
            }
            assert_eq!(child.wait().unwrap().success(), !crash);
            assert!(output.contains("running 1 test"), "{output}");
            let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
            assert_eq!(
                db.packet_sources("recording").unwrap(),
                (!delete).then(|| replacement.clone()),
                "announcement change must survive a process restart (crash: {crash})"
            );
        }
    }

    #[test]
    fn an_unreadable_database_row_reports_the_recording_sensor() {
        let dir = tempfile::tempdir().unwrap();
        let faulty_dir = tempfile::tempdir().unwrap();
        let mut db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let mut options = rocksdb::Options::default();
        options.create_if_missing(true);
        options.create_missing_column_families(true);
        // A failing merge leaves a row RocksDB itself cannot read, rather
        // than bytes that only the announcement decoder cannot understand.
        let mut cf_options = rocksdb::Options::default();
        cf_options.set_merge_operator_associative("unreadable announcement", |_, _, _| None);
        db.db = std::sync::Arc::new(
            rocksdb::DB::open_cf_descriptors(
                &options,
                faulty_dir.path(),
                [rocksdb::ColumnFamilyDescriptor::new(
                    super::PACKET_SOURCES_CF,
                    cf_options,
                )],
            )
            .unwrap(),
        );
        let cf = db.get_cf_handle(super::PACKET_SOURCES_CF).unwrap();
        db.db.merge_cf(cf, "recording", b"unreadable").unwrap();
        let error = db.packet_sources("recording").unwrap_err();
        assert!(
            error
                .to_string()
                .contains("reading packet sources of recording")
        );
        assert!(error.chain().count() > 1, "{error:#}");
    }

    #[test]
    fn read_only_storage_refuses_changes_without_losing_the_announcement() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let original = PacketSourceAnnouncement {
            sources: PacketSources::Itself,
            vlan_split_ports: vec!["port".into()],
        };
        db.store_packet_sources("recording", &original).unwrap();
        db.shutdown().unwrap();
        let options = rocksdb::Options::default();
        let families = rocksdb::DB::list_cf(&options, dir.path()).unwrap();
        db.db = std::sync::Arc::new(
            rocksdb::DB::open_cf_for_read_only(&options, dir.path(), families, false).unwrap(),
        );
        let replacement = PacketSourceAnnouncement {
            sources: PacketSources::Groups(vec![]),
            vlan_split_ports: vec![],
        };
        let error = db
            .store_packet_sources("recording", &replacement)
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("storing packet sources of recording")
        );
        let error = db.delete_packet_sources("recording").unwrap_err();
        assert!(
            error
                .to_string()
                .contains("deleting packet sources of recording")
        );
        assert_eq!(db.packet_sources("recording").unwrap(), Some(original));
    }

    #[test]
    fn corrupt_announcement_is_a_read_error() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
        let cf = db.get_cf_handle(super::PACKET_SOURCES_CF).unwrap();
        db.db.put_cf(cf, "recording", [255; 4]).unwrap();
        assert!(db.packet_sources("recording").is_err());
    }

    #[test]
    fn announcements_replace_whole_rows_survive_reopening_and_delete_exactly() {
        let dir = tempfile::tempdir().unwrap();
        let forms = [
            PacketSources::Itself,
            PacketSources::Groups(vec![vec!["store-a".into()], vec!["store-b".into()]]),
            PacketSources::Groups(vec![]),
        ];
        for sources in forms {
            for vlan_split_ports in [vec!["port".into()], vec![]] {
                let expected = PacketSourceAnnouncement {
                    sources: sources.clone(),
                    vlan_split_ports,
                };
                {
                    let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
                    db.store_packet_sources("recording", &expected).unwrap();
                    db.store_packet_sources("other", &expected).unwrap();
                    // Connection metadata is deliberately unrelated to announcements.
                    db.sensors_store()
                        .unwrap()
                        .insert("recording", crate::datetime::DateTime::now())
                        .unwrap();
                    db.sensors_store().unwrap().delete("recording").unwrap();
                    db.retain_older_than_for_test(i64::MAX).unwrap();
                    assert_eq!(
                        db.packet_sources("recording").unwrap(),
                        Some(expected.clone())
                    );
                }
                let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
                assert_eq!(
                    db.packet_sources("recording").unwrap(),
                    Some(expected.clone())
                );
                db.delete_packet_sources("recording").unwrap();
                assert_eq!(db.packet_sources("recording").unwrap(), None);
                assert_eq!(db.packet_sources("other").unwrap(), Some(expected));
            }
        }
    }
}
