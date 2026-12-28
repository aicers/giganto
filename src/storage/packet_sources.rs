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
    fn announcement_changes_survive_an_ungraceful_restart() {
        const CHILD_DIR: &str = "GIGANTO_PACKET_SOURCE_RESTART_DIR";
        const CHILD_DELETE: &str = "GIGANTO_PACKET_SOURCE_RESTART_DELETE";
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
            // The parent kills this process without running RocksDB's destructor.
            loop {
                std::thread::park();
            }
        }
        for delete in [false, true] {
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
                    "storage::packet_sources::tests::announcement_changes_survive_an_ungraceful_restart",
                    "--nocapture",
                ])
                .env(CHILD_DIR, dir.path())
                .env_remove(CHILD_DELETE);
            if delete {
                child.env(CHILD_DELETE, "1");
            }
            let mut child = child.stdout(Stdio::piped()).spawn().unwrap();
            let mut stdout = BufReader::new(child.stdout.take().unwrap());
            let mut output = String::new();
            while !output.ends_with(READY) {
                assert_ne!(stdout.read_line(&mut output).unwrap(), 0, "{output}");
            }
            child.kill().unwrap();
            assert!(!child.wait().unwrap().success());
            assert!(output.contains("running 1 test"), "{output}");
            let db = Database::open(dir.path(), &DbOptions::default()).unwrap();
            assert_eq!(
                db.packet_sources("recording").unwrap(),
                (!delete).then(|| replacement.clone()),
                "announcement change must survive without the database destructor"
            );
        }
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
