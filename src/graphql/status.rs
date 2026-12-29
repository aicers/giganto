use std::{io::Write, path::Path, time::Duration};

use anyhow::{Context as AnyhowContext, anyhow};
use async_graphql::{Context, Object, Result};
#[cfg(feature = "storage_diagnostics")]
use async_graphql::{InputObject, SimpleObject};
use tokio::sync::mpsc::{Sender, error::TrySendError};
use toml_edit::{DocumentMut, InlineTable};
use tracing::{info, warn};

use super::TerminateNotify;
use crate::graphql::{StringNumberU32, StringNumberU64};
use crate::settings::ConfigVisible;
#[cfg(feature = "storage_diagnostics")]
use crate::storage::Database;
use crate::{comm::peer::PeerIdentity, settings::Settings};

pub const CONFIG_PUBLISH_SRV_ADDR: &str = "publish_srv_addr";
pub const CONFIG_GRAPHQL_SRV_ADDR: &str = "graphql_srv_addr";

pub trait TomlPeers {
    fn get_hostname(&self) -> String;
    fn get_addr(&self) -> String;
}

#[cfg(feature = "storage_diagnostics")]
#[derive(InputObject)]
struct PropertyFilter {
    record_type: String,
}

#[cfg(feature = "storage_diagnostics")]
#[derive(SimpleObject, Debug)]
struct Properties {
    estimate_live_data_size: u64,
    estimate_num_keys: u64,
    stats: String,
}

/// Formats a retention period as whole days, rounded up, such as `"100d"`.
fn format_retention_days(period: Duration) -> String {
    let secs = period.as_secs();
    let days = secs / 86400;
    let days = if secs.is_multiple_of(86400) {
        days
    } else {
        days + 1
    };
    format!("{days}d")
}

#[Object(name = "Config")]
impl ConfigVisible {
    async fn ingest_srv_addr(&self) -> String {
        self.ingest_srv_addr.to_string()
    }

    async fn publish_srv_addr(&self) -> String {
        self.publish_srv_addr.to_string()
    }

    async fn graphql_srv_addr(&self) -> String {
        self.graphql_srv_addr.to_string()
    }

    /// The address of the endpoint entry, or `null` when it is not
    /// configured and the entry is not opened.
    async fn endpoint_srv_addr(&self) -> Option<String> {
        self.endpoint_srv_addr.map(|addr| addr.to_string())
    }

    async fn retention(&self) -> String {
        format_retention_days(self.retention)
    }

    async fn oplog_retention(&self) -> String {
        format_retention_days(self.oplog_retention)
    }

    async fn data_dir(&self) -> String {
        self.data_dir.to_string_lossy().to_string()
    }

    async fn export_dir(&self) -> String {
        self.export_dir.to_string_lossy().to_string()
    }

    async fn max_open_files(&self) -> i32 {
        self.max_open_files
    }

    async fn max_mb_of_level_base(&self) -> StringNumberU64 {
        self.max_mb_of_level_base.into()
    }

    async fn num_of_thread(&self) -> i32 {
        self.num_of_thread
    }

    async fn max_subcompactions(&self) -> StringNumberU32 {
        self.max_subcompactions.into()
    }

    async fn ack_transmission(&self) -> u16 {
        self.ack_transmission
    }
}

#[Object]
impl PeerIdentity {
    async fn addr(&self) -> String {
        self.addr.to_string()
    }

    async fn hostname(&self) -> String {
        self.hostname.clone()
    }
}

#[derive(Default)]
pub(super) struct StatusQuery;

#[derive(Default)]
pub(super) struct ConfigMutation;

#[Object]
impl StatusQuery {
    #[cfg(feature = "storage_diagnostics")]
    async fn properties_cf(&self, ctx: &Context<'_>, filter: PropertyFilter) -> Result<Properties> {
        let cfname = filter.record_type;
        let db = ctx.data::<Database>()?;

        let props = crate::storage::read::read_step(|| db.properties_cf(&cfname)).await?;

        crate::graphql::ready(Ok(Properties {
            estimate_live_data_size: props.estimate_live_data_size,
            estimate_num_keys: props.estimate_num_keys,
            stats: props.stats,
        }))
        .await
    }

    /// Returns the current visible Giganto configuration.
    async fn config(&self, ctx: &Context<'_>) -> Result<ConfigVisible> {
        let s = ctx.data::<Settings>()?;
        crate::graphql::ready(Ok(s.config.visible.clone())).await
    }

    /// Returns `true` when the GraphQL service is reachable.
    async fn ping(&self) -> Result<bool> {
        crate::graphql::ready(Ok(true)).await
    }
}

#[Object]
impl ConfigMutation {
    /// Requests a configuration update. A successful response means that the service accepted the
    /// request for processing, not that the update has already been applied.
    /// If the next generation fails while validating compression metadata, migrating the data
    /// directory, or opening the database, the previous configuration is restored and restarted.
    /// A restore-write failure is logged and the previous in-memory configuration is still used.
    /// Failures after the store opens are not recovered. Check the effective outcome with `config`.
    ///
    /// # Errors
    ///
    /// Rejects `max_open_files` outside 20..=C (including -1), where C is the process soft
    /// `RLIMIT_NOFILE` open-file limit bounded to `20..=i32::MAX` (fallback 4194304).
    /// Rejects `max_mb_of_level_base` outside 1..=262144, `num_of_thread` outside 1..=128,
    /// and `max_subcompactions` outside 1..=8. These are validity limits, not tuning advice.
    /// Returns an error if `new` is empty or if either `old` or `new` cannot be parsed as a
    /// configuration. It also returns an error if `old` does not match the current configuration, if
    /// `new` matches the current configuration, or if the `data_dir` in `new` does not name an existing
    /// directory. It also refuses a `new` whose `retention` is above 3650 days, or whose
    /// `oplog_retention` is below one day or above 3650 days.
    /// A configuration update is also rejected when another update is already pending, or
    /// when the service is stopping or restarting.
    async fn update_config(
        &self,
        ctx: &Context<'_>,
        old: String,
        new: String,
    ) -> Result<ConfigVisible> {
        if new.is_empty() {
            return Err("Cannot update data store's config with an empty new config"
                .to_string()
                .into());
        }

        if old == new {
            return Err(
                "Cannot update data store's config with the same old and new configs"
                    .to_string()
                    .into(),
            );
        }

        let s = ctx.data::<Settings>()?;
        let old_config: ConfigVisible = toml::from_str(&old)?;
        if s.config.visible != old_config {
            info!("Old config does not match the current config.");
            return Err("Old config does not match the current config."
                .to_string()
                .into());
        }

        let new_config: ConfigVisible = toml::from_str(&new)?;
        new_config.validate(*ctx.data::<crate::settings::RocksDbLimits>()?)?;

        if s.config.visible == new_config {
            info!("No changes");
            return Err("No changes".to_string().into());
        }

        let config_update_tx = ctx.data::<Sender<ConfigVisible>>()?;
        match config_update_tx.try_send(new_config.clone()) {
            Ok(()) => {
                info!("Configuration update request accepted");
                crate::graphql::ready(Ok(new_config)).await
            }
            Err(TrySendError::Full(_)) => {
                warn!("Configuration update rejected: another update is pending");
                Err(
                    "Another configuration update is already pending; try again later"
                        .to_string()
                        .into(),
                )
            }
            Err(TrySendError::Closed(_)) => {
                warn!("Configuration update rejected: service is stopping or restarting");
                Err("Configuration updates are unavailable while the service is stopping or restarting"
                    .to_string()
                    .into())
            }
        }
    }

    async fn stop(&self, ctx: &Context<'_>) -> Result<bool> {
        info!("Received request to stop service");
        let terminate_notify = ctx.data::<TerminateNotify>()?;
        terminate_notify.0.notify_one();

        crate::graphql::ready(Ok(true)).await
    }
}

pub fn read_toml_file(path: &str) -> anyhow::Result<DocumentMut> {
    let toml = std::fs::read_to_string(path).context("toml not found")?;
    let doc = toml.parse::<DocumentMut>()?;
    Ok(doc)
}

fn parent_directory(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

pub fn write_toml_file(doc: &DocumentMut, path: &str) -> anyhow::Result<()> {
    let output = doc.to_string();
    let path = Path::new(path);
    let parent = parent_directory(path);
    let mut config_file = tempfile::Builder::new()
        .prefix(".giganto-config-")
        .tempfile_in(parent)
        .context("failed to create temporary config file")?;
    if let Ok(metadata) = path.metadata() {
        config_file
            .as_file()
            .set_permissions(metadata.permissions())
            .context("failed to preserve config file permissions")?;
    }
    config_file
        .write_all(output.as_bytes())
        .context("failed to write temporary config file")?;
    if !output.ends_with('\n') {
        writeln!(config_file).context("failed to finish temporary config file")?;
    }
    config_file
        .as_file()
        .sync_all()
        .context("failed to sync temporary config file")?;
    config_file
        .persist(path)
        .map_err(|error| error.error)
        .context("failed to atomically replace config file")?;
    std::fs::File::open(parent)
        .context("failed to open config directory")?
        .sync_all()
        .context("failed to sync config directory")?;
    Ok(())
}

pub fn parse_toml_element_to_string(key: &str, doc: &DocumentMut) -> Result<String> {
    let Some(item) = doc.get(key) else {
        return Err(anyhow!("{key} not found.").into());
    };
    let Some(value) = item.as_str() else {
        return Err(anyhow!("parse failed: {key}'s item format is not available.").into());
    };
    Ok(value.to_string())
}

pub fn insert_toml_peers<T>(doc: &mut DocumentMut, input: Option<Vec<T>>) -> Result<()>
where
    T: TomlPeers,
{
    if let Some(peer_list) = input {
        let Some(array) = doc["peers"].as_array_mut() else {
            return Err(anyhow!("insert failed: peers option not found").into());
        };
        array.clear();
        for peer in peer_list {
            let mut table = InlineTable::new();
            table.insert("addr", peer.get_addr().into());
            table.insert("hostname", peer.get_hostname().into());
            array.push(table);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        io::Write,
        net::SocketAddr,
        path::Path,
        str::FromStr,
        sync::{Arc, Mutex},
    };

    use toml_edit::DocumentMut;
    use tracing::subscriber::DefaultGuard;
    use tracing_subscriber::fmt::MakeWriter;

    use super::{
        Duration, format_retention_days, insert_toml_peers, parent_directory,
        parse_toml_element_to_string, read_toml_file, write_toml_file,
    };
    use crate::{comm::peer::PeerIdentity, graphql::tests::TestSchema};

    struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for CaptureWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("lock").write(buf)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for CaptureWriter {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            Self(Arc::clone(&self.0))
        }
    }

    fn capture_logs() -> (Arc<Mutex<Vec<u8>>>, DefaultGuard) {
        crate::cancellation::hold_callsite_interest_open();
        let logs = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_target(false)
            .with_writer(CaptureWriter(Arc::clone(&logs)))
            .finish();
        (logs, tracing::subscriber::set_default(subscriber))
    }

    fn captured(logs: &Arc<Mutex<Vec<u8>>>) -> String {
        String::from_utf8(logs.lock().expect("lock").clone()).expect("utf8 log output")
    }

    fn assert_update_rejected_logs(output: &str, rejection: &str) {
        assert!(
            output.contains(rejection),
            "missing rejection log: {output}"
        );
        assert!(
            !output.contains("Configuration update request accepted")
                && !output.contains("Configuration update applied"),
            "a rejected update must not be logged as accepted or applied: {output}"
        );
    }

    #[tokio::test]
    async fn test_ping() {
        let schema = TestSchema::new();

        let query = "{ ping }";

        let res = schema.execute(query).await;

        assert_eq!(res.data.to_string(), "{ping: true}");
    }

    #[tokio::test]
    async fn test_update_config_with_empty_string() {
        let schema = TestSchema::new();

        let old_config = old_config();

        // set_config
        let query = format!(
            r#"
            mutation {{
                updateConfig(old: {old_config:?} new: "") {{
                    ingestSrvAddr
                }}
            }}
            "#
        );

        let res = schema.execute(&query).await;
        assert!(
            res.errors
                .first()
                .is_some_and(|error| error.message.contains("empty new config"))
        );
    }

    #[tokio::test]
    async fn test_update_config_with_same_old_and_new() {
        let schema = TestSchema::new();

        let old_config = old_config();
        let query = format!(
            r"
            mutation {{
                updateConfig(old: {old_config:?} new: {old_config:?}) {{
                    ingestSrvAddr
                }}
            }}
            "
        );

        let res = schema.execute(&query).await;
        assert!(
            res.errors
                .first()
                .is_some_and(|error| error.message.contains("same old and new configs"))
        );
    }

    #[tokio::test]
    async fn test_config() {
        let mut schema = TestSchema::new();

        // config
        let query = r"
            {
                config {
                    ingestSrvAddr
                    publishSrvAddr
                    graphqlSrvAddr
                    dataDir
                    retention
                    oplogRetention
                    exportDir
                    ackTransmission
                    maxOpenFiles
                    maxMbOfLevelBase
                    numOfThread
                    maxSubcompactions
                }
            }
        ";

        let res = schema.execute(query).await;

        let data = res.data.to_string();
        assert!(
            data.contains("ackTransmission: 1024, maxOpenFiles: 8000, maxMbOfLevelBase: \"512\", numOfThread: 8, maxSubcompactions: \"2\"")
        );

        let old_config = old_config();
        let new_config = changed_config();
        let expected_config: crate::settings::ConfigVisible = toml::from_str(&new_config).unwrap();

        // set_config
        let query = format!(
            r"
            mutation {{
                updateConfig(old: {old_config:?} new: {new_config:?}) {{
                    ingestSrvAddr
                    publishSrvAddr
                    graphqlSrvAddr
                    dataDir
                    retention
                    oplogRetention
                    exportDir
                    ackTransmission
                    maxOpenFiles
                    maxMbOfLevelBase
                    numOfThread
                    maxSubcompactions
                }}
            }}
            "
        );

        let res = schema.execute(&query).await;
        assert_eq!(
            res.data.to_string(),
            "{updateConfig: {ingestSrvAddr: \"0.0.0.0:48370\", publishSrvAddr: \"0.0.0.0:48371\", graphqlSrvAddr: \"127.0.0.1:8443\", dataDir: \"tests\", retention: \"100d\", oplogRetention: \"365d\", exportDir: \"tests\", ackTransmission: 1024, maxOpenFiles: 8000, maxMbOfLevelBase: \"512\", numOfThread: 10, maxSubcompactions: \"2\"}}"
        );
        assert_eq!(
            schema.config_update_rx.recv().await,
            Some(expected_config.clone()),
            "a successful response must correspond to the same admitted configuration"
        );

        let res = schema.execute(&query).await;
        assert!(
            res.errors.is_empty(),
            "processing the pending update should allow a subsequent update: {:?}",
            res.errors
        );
        assert_eq!(schema.config_update_rx.recv().await, Some(expected_config));
    }

    #[tokio::test]
    async fn test_update_config_reports_pending_update() {
        let (logs, _guard) = capture_logs();
        let mut schema = TestSchema::new();
        let queued: crate::settings::ConfigVisible = toml::from_str(&old_config()).unwrap();
        schema
            .config_update_tx
            .try_send(queued.clone())
            .expect("the empty capacity-one queue should accept its first item");

        let query = update_config_query(&old_config(), &changed_config());
        let res = schema.execute(&query).await;

        assert_eq!(
            res.errors.first().map(|error| error.message.as_str()),
            Some("Another configuration update is already pending; try again later")
        );
        assert_eq!(
            schema.config_update_rx.try_recv(),
            Ok(queued),
            "a rejected update must not replace the update already pending"
        );
        assert_update_rejected_logs(
            &captured(&logs),
            "Configuration update rejected: another update is pending",
        );
    }

    #[tokio::test]
    async fn test_update_config_reports_unavailable_service() {
        let (logs, _guard) = capture_logs();
        let mut schema = TestSchema::new();
        schema.config_update_rx.close();

        let query = update_config_query(&old_config(), &changed_config());
        let res = schema.execute(&query).await;

        assert_eq!(
            res.errors.first().map(|error| error.message.as_str()),
            Some(
                "Configuration updates are unavailable while the service is stopping or restarting"
            )
        );
        assert!(schema.config_update_rx.try_recv().is_err());
        assert_update_rejected_logs(
            &captured(&logs),
            "Configuration update rejected: service is stopping or restarting",
        );
    }

    #[tokio::test]
    async fn config_retention_format_stability() {
        let schema = TestSchema::new();
        let query = r"
        {
            config {
                retention
            }
        }";

        let res = schema.execute(query).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let config = data["config"].as_object().unwrap();
        assert_eq!(config["retention"].as_str().unwrap(), "100d");
    }

    #[tokio::test]
    async fn config_oplog_retention_defaults_to_365_days() {
        let schema = TestSchema::new();
        let query = r"
        {
            config {
                oplogRetention
            }
        }";

        let res = schema.execute(query).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let config = data["config"].as_object().unwrap();
        assert_eq!(config["oplogRetention"].as_str().unwrap(), "365d");
    }

    #[test]
    fn format_retention_days_rounds_up_to_whole_days() {
        assert_eq!(format_retention_days(Duration::from_hours(36)), "2d");
        assert_eq!(format_retention_days(Duration::from_hours(24)), "1d");
    }

    #[tokio::test]
    async fn test_update_config_changing_only_oplog_retention() {
        let mut schema = TestSchema::new();
        let new_config = format!("{}oplog_retention = \"30d\"\n", old_config());

        let res = schema
            .execute(&update_config_query(&old_config(), &new_config))
            .await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        let sent = schema
            .config_update_rx
            .recv()
            .await
            .expect("the accepted update should be sent");
        assert_eq!(sent.oplog_retention, Duration::from_hours(30 * 24));
    }

    #[tokio::test]
    async fn test_update_config_refuses_oplog_retention_below_one_day() {
        let mut schema = TestSchema::new();
        let new_config = format!("{}oplog_retention = \"12h\"\n", old_config());

        let res = schema
            .execute(&update_config_query(&old_config(), &new_config))
            .await;
        assert_eq!(
            res.errors.first().map(|error| error.message.as_str()),
            Some("oplog_retention must be at least one day")
        );
        assert!(schema.config_update_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn test_update_config_refuses_retention_above_3650_days() {
        let mut schema = TestSchema::new();
        let new_config = old_config().replace("retention = \"100d\"", "retention = \"3651d\"");
        assert_ne!(new_config, old_config());

        let res = schema
            .execute(&update_config_query(&old_config(), &new_config))
            .await;
        assert_eq!(
            res.errors.first().map(|error| error.message.as_str()),
            Some("retention must be at most 3650 days")
        );
        assert!(schema.config_update_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn test_update_config_validation_error_precedence() {
        let mut schema = TestSchema::new();
        let dir = tempfile::tempdir().unwrap();
        let old = old_config();
        let base: crate::settings::ConfigVisible = toml::from_str(&old).unwrap();
        for (open_files, level_base, threads, subcompactions, field) in [
            (19, 512, 8, 2, "max_open_files"),
            (8000, 0, 8, 2, "max_mb_of_level_base"),
            (8000, 512, 0, 2, "num_of_thread"),
            (8000, 512, 8, 0, "max_subcompactions"),
        ] {
            for (oplog_retention, oplog_error) in [
                (Duration::ZERO, "oplog_retention must be at least one day"),
                (
                    Duration::from_hours(3651 * 24),
                    "oplog_retention must be at most 3650 days",
                ),
            ] {
                let mut new = crate::settings::ConfigVisible {
                    data_dir: dir.path().join("missing"),
                    retention: Duration::from_hours(3651 * 24),
                    oplog_retention,
                    max_open_files: open_files,
                    max_mb_of_level_base: level_base,
                    num_of_thread: threads,
                    max_subcompactions: subcompactions,
                    ..base.clone()
                };
                for expected in [
                    "data directory is invalid",
                    "retention must be at most 3650 days",
                    oplog_error,
                    field,
                ] {
                    let res = schema
                        .execute(&update_config_query(&old, &toml::to_string(&new).unwrap()))
                        .await;
                    assert_eq!(res.errors.len(), 1, "{:?}", res.errors);
                    let message = &res.errors.first().unwrap().message;
                    assert!(message.starts_with(expected), "{message}");
                    assert!(schema.config_update_rx.try_recv().is_err());

                    match expected {
                        "data directory is invalid" => new.data_dir = base.data_dir.clone(),
                        "retention must be at most 3650 days" => new.retention = base.retention,
                        _ => new.oplog_retention = base.oplog_retention,
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn test_update_config_accepts_retention_of_3650_days() {
        let mut schema = TestSchema::new();
        let new_config = old_config().replace("retention = \"100d\"", "retention = \"3650d\"");
        assert_ne!(new_config, old_config());

        let res = schema
            .execute(&update_config_query(&old_config(), &new_config))
            .await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        let sent = schema
            .config_update_rx
            .recv()
            .await
            .expect("the accepted update should be sent");
        assert_eq!(sent.retention, Duration::from_hours(3650 * 24));
    }

    #[tokio::test]
    async fn test_update_config_with_old_oplog_retention_mismatch() {
        let mut schema = TestSchema::new();
        let mismatched_old_config = format!("{}oplog_retention = \"30d\"\n", old_config());

        let res = schema
            .execute(&update_config_query(
                &mismatched_old_config,
                &changed_config(),
            ))
            .await;
        assert_eq!(
            res.errors.first().map(|error| error.message.as_str()),
            Some("Old config does not match the current config.")
        );
        assert!(schema.config_update_rx.try_recv().is_err());
    }

    #[cfg(all(test, feature = "storage_diagnostics"))]
    #[tokio::test]
    async fn test_properties_cf() {
        let schema = TestSchema::new();
        let query = r#"
        {
            propertiesCf(filter: { recordType: "conn" }) {
                estimateLiveDataSize
                estimateNumKeys
                stats
            }
        }
        "#;

        let res = schema.execute(query).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        let data = res.data.into_json().unwrap();
        let props = data["propertiesCf"].as_object().unwrap();
        assert!(props.contains_key("estimateLiveDataSize"));
        assert!(props.contains_key("estimateNumKeys"));
        assert!(props.contains_key("stats"));
    }

    #[tokio::test]
    async fn test_update_config_with_old_mismatch() {
        let schema = TestSchema::new();

        let mismatched_old_config = toml::toml!(
            ingest_srv_addr = "0.0.0.0:38370"
            publish_srv_addr = "0.0.0.0:38371"
            graphql_srv_addr = "127.0.0.1:8443"
            data_dir = "tests"
            retention = "101d"
            export_dir = "tests"
            ack_transmission = 1024
            max_open_files = 8000
            max_mb_of_level_base = 512
            num_of_thread = 8
            max_subcompactions = 2
        )
        .to_string();
        let new_config = old_config();

        let query = format!(
            r"
            mutation {{
                updateConfig(old: {mismatched_old_config:?} new: {new_config:?}) {{
                    ingestSrvAddr
                }}
            }}
            "
        );

        let res = schema.execute(&query).await;
        assert!(
            res.errors
                .first()
                .is_some_and(|error| error.message.contains("Old config does not match"))
        );
    }

    #[tokio::test]
    async fn test_update_config_with_no_changes() {
        let schema = TestSchema::new();

        let old_config = old_config();
        let new_config = format!("{old_config}\n");
        let query = format!(
            r"
            mutation {{
                updateConfig(old: {old_config:?} new: {new_config:?}) {{
                    ingestSrvAddr
                }}
            }}
            "
        );

        let res = schema.execute(&query).await;
        assert!(
            res.errors
                .first()
                .is_some_and(|error| error.message.contains("No changes"))
        );
    }

    #[tokio::test]
    async fn test_stop() {
        let schema = TestSchema::new();
        let query = "mutation { stop }";
        let res = schema.execute(query).await;
        assert_eq!(res.data.to_string(), "{stop: true}");
    }

    #[test]
    fn parse_toml_element_to_string_handles_errors_and_success() {
        let doc = "title = \"ok\"\ncount = 3\n"
            .parse::<DocumentMut>()
            .unwrap();

        let ok = parse_toml_element_to_string("title", &doc).unwrap();
        assert_eq!(ok, "ok");

        let missing = parse_toml_element_to_string("missing", &doc).unwrap_err();
        assert!(
            missing.message.contains("missing not found"),
            "unexpected error: {missing:?}"
        );

        let non_string = parse_toml_element_to_string("count", &doc).unwrap_err();
        assert!(
            non_string
                .message
                .contains("parse failed: count's item format is not available"),
            "unexpected error: {non_string:?}"
        );
    }

    #[test]
    fn test_insert_toml_peers() {
        let mut doc = "peers = []\n".parse::<DocumentMut>().unwrap();
        let peers = vec![PeerIdentity {
            addr: SocketAddr::from_str("127.0.0.1:38384").unwrap(),
            hostname: "node1".to_string(),
        }];

        insert_toml_peers(&mut doc, Some(peers)).unwrap();
        let out = doc.to_string();
        assert!(out.contains("127.0.0.1:38384"));
        assert!(out.contains("node1"));

        insert_toml_peers::<PeerIdentity>(&mut doc, None).unwrap();

        let mut missing = "title = \"ok\"\n".parse::<DocumentMut>().unwrap();
        let peers = vec![PeerIdentity {
            addr: SocketAddr::from_str("127.0.0.1:38384").unwrap(),
            hostname: "node1".to_string(),
        }];
        let err = insert_toml_peers(&mut missing, Some(peers)).unwrap_err();
        assert!(
            err.message
                .contains("insert failed: peers option not found"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn write_toml_file_allows_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let doc = r#"
            ingest_srv_addr = "0.0.0.0:38370"
            publish_srv_addr = "0.0.0.0:38371"
            graphql_srv_addr = "127.0.0.1:8443"
        "#
        .trim()
        .parse::<DocumentMut>()
        .unwrap();

        write_toml_file(&doc, path.to_str().unwrap()).unwrap();
        let read_doc = read_toml_file(path.to_str().unwrap()).unwrap();

        assert_eq!(read_doc.to_string().trim_end(), doc.to_string().trim_end());
    }

    #[test]
    fn parent_directory_uses_current_directory_for_bare_filename() {
        assert_eq!(parent_directory(Path::new("config.toml")), Path::new("."));
    }

    #[test]
    fn read_toml_file_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing.toml");

        let err = read_toml_file(path.to_str().unwrap()).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("toml not found"));
    }

    #[tokio::test]
    async fn rocksdb_update_ranges_reject_without_state_or_queue_changes() {
        let mut schema = TestSchema::new();
        let before = schema
            .execute("{ config { maxOpenFiles maxMbOfLevelBase numOfThread maxSubcompactions } }")
            .await
            .data;
        for (field, values, range) in [
            (
                "max_open_files",
                vec![i64::from(i32::MIN), -1, 0, 19, 8001],
                "20..=8000",
            ),
            ("max_mb_of_level_base", vec![0, 262_145], "1..=262144"),
            (
                "num_of_thread",
                vec![i64::from(i32::MIN), -1, 0, 129],
                "1..=128",
            ),
            ("max_subcompactions", vec![0, 9], "1..=8"),
        ] {
            for value in values {
                let mut config: toml::Value = toml::from_str(&changed_config()).unwrap();
                config[field] = toml::Value::Integer(value);
                let response = schema
                    .execute(&update_config_query(
                        &old_config(),
                        &toml::to_string(&config).unwrap(),
                    ))
                    .await;
                let message = &response
                    .errors
                    .first()
                    .expect("out of range should fail")
                    .message;
                for expected in [field.to_string(), value.to_string(), range.to_string()] {
                    assert!(message.contains(&expected), "{message}");
                }
                if field == "max_open_files" {
                    assert!(message.contains("process soft RLIMIT_NOFILE"));
                }
                assert!(matches!(
                    schema.config_update_rx.try_recv(),
                    Err(tokio::sync::mpsc::error::TryRecvError::Empty)
                ));
                assert_eq!(schema.execute("{ config { maxOpenFiles maxMbOfLevelBase numOfThread maxSubcompactions } }").await.data, before);
            }
        }
    }

    #[tokio::test]
    async fn rocksdb_update_ranges_accept_boundaries() {
        let mut schema = TestSchema::new();
        for (open, level, threads, subcompactions) in [(20, 1, 1, 1), (8000, 262_144, 128, 8)] {
            let mut config: crate::settings::ConfigVisible =
                toml::from_str(&changed_config()).unwrap();
            config.max_open_files = open;
            config.max_mb_of_level_base = level;
            config.num_of_thread = threads;
            config.max_subcompactions = subcompactions;
            let response = schema
                .execute(&update_config_query(
                    &old_config(),
                    &toml::to_string(&config).unwrap(),
                ))
                .await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            assert_eq!(schema.config_update_rx.try_recv().unwrap(), config);
        }
    }

    #[tokio::test]
    async fn config_reports_endpoint_srv_addr_as_null_when_unset() {
        let schema = TestSchema::new();
        let res = schema.execute("{ config { endpointSrvAddr } }").await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        assert_eq!(res.data.to_string(), "{config: {endpointSrvAddr: null}}");
    }

    #[tokio::test]
    async fn update_config_adds_endpoint_srv_addr() {
        let mut schema = TestSchema::new();
        let new_config = format!("{}endpoint_srv_addr = \"127.0.0.1:38372\"\n", old_config());
        let query = format!(
            r"
            mutation {{
                updateConfig(old: {old:?} new: {new_config:?}) {{
                    endpointSrvAddr
                }}
            }}
            ",
            old = old_config(),
        );

        let res = schema.execute(&query).await;
        assert!(res.errors.is_empty(), "GraphQL errors: {:?}", res.errors);
        assert_eq!(
            res.data.to_string(),
            "{updateConfig: {endpointSrvAddr: \"127.0.0.1:38372\"}}"
        );
        let sent = schema
            .config_update_rx
            .recv()
            .await
            .expect("the accepted update should be sent");
        assert_eq!(
            sent.endpoint_srv_addr,
            Some(SocketAddr::from_str("127.0.0.1:38372").unwrap())
        );
    }

    #[tokio::test]
    async fn update_config_refuses_an_empty_endpoint_srv_addr() {
        let mut schema = TestSchema::new();
        for value in ["", "   "] {
            let new_config = format!("{}endpoint_srv_addr = \"{value}\"\n", old_config());
            let res = schema
                .execute(&update_config_query(&old_config(), &new_config))
                .await;
            assert_eq!(res.errors.len(), 1, "{:?}", res.errors);
            let message = &res.errors.first().unwrap().message;
            assert!(
                message.contains("endpoint_srv_addr"),
                "the error must name the key, got: {message}"
            );
            assert!(schema.config_update_rx.try_recv().is_err());
        }
    }

    fn old_config() -> String {
        toml::toml!(
            ingest_srv_addr = "0.0.0.0:38370"
            publish_srv_addr = "0.0.0.0:38371"
            graphql_srv_addr = "127.0.0.1:8443"
            data_dir = "tests"
            retention = "100d"
            log_dir = "/data/logs/apps"
            export_dir = "tests"
            ack_transmission = 1024
            max_open_files = 8000
            max_mb_of_level_base = 512
            num_of_thread = 8
            max_subcompactions = 2
        )
        .to_string()
    }

    fn changed_config() -> String {
        toml::toml!(
            ingest_srv_addr = "0.0.0.0:48370"
            publish_srv_addr = "0.0.0.0:48371"
            graphql_srv_addr = "127.0.0.1:8443"
            data_dir = "tests"
            retention = "100d"
            export_dir = "tests"
            ack_transmission = 1024
            max_open_files = 8000
            max_mb_of_level_base = 512
            num_of_thread = 10
            max_subcompactions = 2
        )
        .to_string()
    }

    fn update_config_query(old: &str, new: &str) -> String {
        format!(
            r"
            mutation {{
                updateConfig(old: {old:?} new: {new:?}) {{
                    ingestSrvAddr
                }}
            }}
            "
        )
    }
}
