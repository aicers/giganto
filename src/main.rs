pub mod cancellation;
mod comm;
mod datetime;
mod graphql;
mod logging;
mod server;
mod settings;
mod storage;
#[cfg(test)]
mod test_bootroot;
mod tls_reload;
mod version_req;
mod web;

use std::{io, ops::ControlFlow, process::ExitCode, sync::Arc, time::Duration};

use anyhow::{Context, Result, anyhow, bail};
use clap::Parser;
use comm::{
    endpoint, ingest,
    peer::{self},
    publish,
};
use rustls::pki_types::CertificateDer;
use senta_protocol::auth::active_list::DEFAULT_LEASE_LENGTH;
use settings::{ConfigVisible, RocksDbLimits, Settings};
use storage::{db_path_and_option, repair_db};
use tokio::{
    select,
    sync::{
        Notify,
        mpsc::{self},
    },
    task,
    time::sleep,
};
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use crate::{
    cancellation::{ObservedHandle, TaskTracker, drain_with_report},
    comm::{
        IngestSensors, PcapSensors, RunTimeIngestSensors, StreamDirectChannels, new_ingest_sensors,
        new_pcap_sensors, new_peers_data, new_runtime_ingest_sensors, new_stream_direct_channels,
    },
    graphql::{
        NodeName,
        customer_deletion::{
            DeletionOutcome, WorkerOutcome, start_customer_deletion_worker_from_stored_job,
        },
    },
    server::{SERVER_REBOOT_DELAY, host_fqdn_from_cert},
    settings::Args,
    storage::{
        CustomerDataDeletionStatus, Database, deletion_coordination::CustomerDeletionCoordinator,
        migrate_data_dir, validate_compression_metadata,
    },
    tls_reload::{CertPaths, ReloadHandle, load_tls_material},
    web::WebController,
};

const ONE_DAY: Duration = Duration::from_hours(24);
/// Names the per-generation top-level tracker in the drain progress log.
///
/// Every tracker in the process is drained by the same policy, so the label is
/// what tells a shutdown that is waiting on a subsystem apart from one waiting
/// on the top level.
const TOP_LEVEL_DRAIN_LABEL: &str = "shutdown";

/// Drain label for the web-owned PCAP reaper tracker, distinct from the
/// top-level label so a shutdown waiting on a `tcpdump` reaper is told apart
/// from one waiting on a tracked subsystem.
const WEB_REAPER_DRAIN_LABEL: &str = "web PCAP reaper";

/// Prefix every phase marker of the shutdown sequence carries.
///
/// The sequence is otherwise nearly silent on a clean shutdown, so these are
/// what say which phase a stalled shutdown is stuck in — and what lets a test
/// pull the whole sequence out of a captured log by filtering on one string.
/// It is deliberately not a prefix of the drain's own round reports, which
/// name their tracker instead.
const SHUTDOWN_PHASE: &str = "shutdown phase";

/// The exit status clap uses for a command line it does not accept.
const USAGE_EXIT_STATUS: u8 = 2;

/// Installs [`server::server_crypto_provider`] as the process-wide default.
///
/// Every TLS configuration poem and reqwest build reads the process default,
/// so the server policy must be the one in force.
///
/// # Errors
///
/// Returns an error if a process-wide provider is already installed.
fn install_tls_policy() -> Result<()> {
    server::server_crypto_provider()
        .install_default()
        .map_err(|_| anyhow!("a process-wide TLS crypto provider is already installed"))
}

#[tokio::main]
async fn main() -> ExitCode {
    // The one place outside tests that reads the environment for logging.
    let journal_stream = std::env::var_os(logging::JOURNAL_STREAM_ENV);
    let journal = logging::output_is_journal(journal_stream.as_deref());
    // The policy is installed before tracing, so either failure is reported
    // on standard error.
    let guard = match install_tls_policy().and_then(|()| logging::init_tracing(journal)) {
        Ok(guard) => guard,
        Err(error) => {
            eprintln!("Error: {error:?}");
            return ExitCode::FAILURE;
        }
    };

    let args = match Args::try_parse() {
        Ok(args) => args,
        Err(error) => return refuse_command_line(&error, journal, guard),
    };

    let soft_limit = nix::sys::resource::getrlimit(nix::sys::resource::Resource::RLIMIT_NOFILE)
        .ok()
        .map(|(soft, _)| soft);
    let result = run(args, RocksDbLimits::new(soft_limit)).await;
    let final_error = result.as_ref().err().and_then(|error| {
        if journal {
            Some(format!("{error:#}"))
        } else {
            eprintln!("Error: {error:?}");
            None
        }
    });
    // Guard shutdown is best-effort with internal timeouts; queued writes might
    // not complete after a timeout. A full queue may drop events while running,
    // and blocked stdout can block exit, including the direct exit writes.
    logging::finish_logging(guard, journal, io::stdout(), final_error.as_deref());
    if result.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Answers a command line clap did not accept, returning the exit status or
/// exiting through clap.
///
/// Help and version requests are printed as clap prints them, under the
/// journal too: that output is not logging. Every other error is a usage
/// error: under the journal it is written directly as one ERROR line, since clap's
/// plain text on stderr would be stored at priority 6, and the process exits
/// with clap's usage status; elsewhere clap prints it and exits as it always
/// has. Guard shutdown is best-effort with internal timeouts; queued writes
/// might not complete after a timeout. A full queue may drop events while
/// running, and blocked stdout can block exit. Shutdown runs before clap exits,
/// since `error.exit()` skips destructors.
fn refuse_command_line(
    error: &clap::Error,
    journal: bool,
    guard: tracing_appender::non_blocking::WorkerGuard,
) -> ExitCode {
    use clap::error::ErrorKind;

    if journal
        && !matches!(
            error.kind(),
            ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
        )
    {
        // `render` styles nothing that `Display` writes, and clap ends its
        // message with a line feed. The direct write appends its own, so trim
        // the trailing whitespace to avoid an escaped literal `\n` at the end.
        logging::finish_logging(
            guard,
            journal,
            io::stdout(),
            Some(error.render().to_string().trim_end()),
        );
        return ExitCode::from(USAGE_EXIT_STATUS);
    }
    logging::finish_logging(guard, journal, io::stdout(), None);
    error.exit();
}

/// Runs Giganto once the command line has been parsed and logging set up.
///
/// # Errors
///
/// Returns an error if the command line names the removed `--log-path`, if
/// the configuration cannot be read or is invalid, or if the lifecycle fails.
async fn run(args: Args, limits: RocksDbLimits) -> Result<()> {
    if args.log_path.is_some() {
        bail!(logging::LOG_PATH_REMOVED);
    }

    let mut settings = Settings::load_startup(&args.config, limits)?;

    if args.repair {
        repair_db(
            &settings.config.visible.data_dir,
            settings.config.visible.max_open_files,
            settings.config.visible.max_mb_of_level_base,
            settings.config.visible.num_of_thread,
            settings.config.visible.max_subcompactions,
            settings.config.compression,
        );
        return Ok(());
    }

    let cert_paths = CertPaths {
        cert_path: args.cert.clone(),
        key_path: args.key.clone(),
        ca_certs_paths: args.ca_certs.clone(),
    };
    let notify_terminate = Arc::new(Notify::new());
    let notify_tls_reload = Arc::new(Notify::new());
    let process = ProcessContext::new(
        cert_paths,
        Arc::clone(&notify_terminate),
        Arc::clone(&notify_tls_reload),
        limits,
    )?;
    process.prepare_endpoint_tls(settings.config.visible.endpoint_srv_addr.is_some())?;

    #[cfg(unix)]
    {
        let mut sigterm_stream =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .map_err(|e| anyhow!("failed to install SIGTERM handler: {e}"))?;
        let mut sigint_stream =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                .map_err(|e| anyhow!("failed to install SIGINT handler: {e}"))?;
        let r = notify_terminate.clone();
        task::spawn(async move {
            select! {
                _ = sigterm_stream.recv() => r.notify_one(),
                _ = sigint_stream.recv() => r.notify_one(),
            }
        });

        let mut sighup_stream =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
                .map_err(|e| anyhow!("failed to install SIGHUP handler: {e}"))?;
        let tls_reload_notify = notify_tls_reload.clone();
        task::spawn(async move {
            loop {
                sighup_stream.recv().await;
                tls_reload_notify.notify_one();
            }
        });
    }

    #[cfg(not(unix))]
    {
        let r = notify_terminate.clone();
        if let Err(ctrlc::Error::System(e)) = ctrlc::set_handler(move || r.notify_one()) {
            return Err(anyhow!("failed to set signal handler: {e}"));
        }
    }

    // The seam is built here and lent to the lifecycle rather than
    // constructed inside it: a lifecycle that owned its own production effects
    // could never be driven by a test without a second, test-only entry point,
    // and the two would drift.
    run_lifecycle(&mut settings, &process, &HostEffects).await
}

/// The effects the lifecycle performs on something outside its own control
/// flow.
///
/// The store shutdown is synchronous. The trait is `Send + Sync` because
/// teardown holds a reference across awaits in spawnable futures.
trait LifecycleEffects: Send + Sync {
    /// Flushes the store, writes its WAL and cancels its background work.
    ///
    /// This does not close the database and does not release RocksDB's file
    /// `LOCK`: the lock goes when the last [`storage::Database`] clone is
    /// dropped, which happens as the generation returns.
    ///
    /// # Errors
    ///
    /// Returns an error if the store could not be flushed. That is the one
    /// outcome the lifecycle refuses to follow with a new generation.
    fn shutdown_database(&self, database: &storage::Database) -> Result<()>;

    /// Restores the previous file without changing its backup.
    fn restore_config(&self, settings: &Settings) -> Result<()> {
        settings.write_config(&settings.config)
    }
}

/// The production seam for shutting down the real store.
struct HostEffects;

impl LifecycleEffects for HostEffects {
    fn shutdown_database(&self, database: &storage::Database) -> Result<()> {
        database.shutdown()
    }
}

/// Runs generations until one of them ends the process.
///
/// This is the whole of the process lifecycle: it starts a generation, takes
/// the action the generation's ending asks for, and either comes back around
/// for another generation or returns. `main` keeps only argument parsing,
/// process-wide setup, and the call into here.
///
/// This order is important. [`run_generation`] drops every
/// [`storage::Database`] clone before returning. Afterward,
/// [`act_on_generation_end`] performs the requested action.
///
/// A restart for a configuration update opens the same database path in a new
/// generation. `Database::open` fails if any database clone from the old
/// generation remains alive.
///
/// # Errors
///
/// Returns an error if a generation failed, if the store could not be shut
/// down, if an entry task ended on its own, or if a generation ended degraded
/// on an ending other than a configuration update.
async fn run_lifecycle(
    settings: &mut Settings,
    process: &ProcessContext,
    effects: &dyn LifecycleEffects,
) -> Result<()> {
    let mut previous = None;
    loop {
        let before = settings.config.clone();
        let outcome = match run_generation(settings, process, effects).await {
            Ok(outcome) => outcome,
            Err(GenerationError::StoreOpen(cause)) if previous.is_some() => {
                error!(
                    "configuration update failed during store opening: {cause:#}; restoring previous configuration"
                );
                settings.config = previous
                    .take()
                    .expect("recovery requires a previous configuration");
                if let Err(error) = effects.restore_config(settings) {
                    error!(
                        "failed to restore configuration file {}: {error:#}; the file needs to be checked",
                        settings.cfg_path
                    );
                }
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        match act_on_generation_end(outcome)? {
            ControlFlow::Continue(()) => previous = Some(before),
            ControlFlow::Break(()) => return Ok(()),
        }
    }
}

/// Takes the one action a generation's ending asks for, and says whether the
/// lifecycle carries on.
///
/// This runs after teardown and records the final action before reporting
/// degraded health. Configuration updates continue into a new generation;
/// other endings return from the lifecycle.
///
/// # Errors
///
/// Returns an error if an entry task ended on its own or if the generation
/// ended degraded on an ending other than a configuration update.
fn act_on_generation_end(outcome: GenerationOutcome) -> Result<ControlFlow<()>> {
    let GenerationOutcome { ending, health } = outcome;

    match ending {
        GenerationEnd::RestartForConfigUpdate => {
            info!("{SHUTDOWN_PHASE}: final action, starting the next generation ({ending:?})");
        }
        GenerationEnd::Terminate => {
            info!("{SHUTDOWN_PHASE}: final action, returning from the lifecycle ({ending:?})");
        }
        // The generation has already drained and closed itself down; what is
        // left is to tell the process manager that this exit was not asked
        // for, so a unit configured to restart on failure does. What failed
        // was reported at the shutdown coordination boundary.
        GenerationEnd::EntryTaskExited(_) => {
            info!("{SHUTDOWN_PHASE}: final action, failing the lifecycle ({ending:?})");
        }
    }

    let degraded = health == GenerationHealth::Degraded;
    if degraded {
        error!(ending = ?ending, "generation ended degraded");
    }

    match ending {
        GenerationEnd::EntryTaskExited(subsystem) => Err(anyhow!(
            "the {subsystem} subsystem ended before the daemon did"
        )),
        // The one row a degradation does not fail. A handle that came back
        // badly is a task that ended, and ending is what gives up what the
        // next generation needs: the listeners are unbound, the drain reported
        // the tracker empty, the store was shut down, and the last `Database`
        // clone goes as the generation returns. So the handoff holds, and the
        // failure is logged rather than propagated.
        GenerationEnd::RestartForConfigUpdate => Ok(ControlFlow::Continue(())),
        GenerationEnd::Terminate if degraded => {
            Err(anyhow!("the generation ended degraded ({ending:?})"))
        }
        GenerationEnd::Terminate => Ok(ControlFlow::Break(())),
    }
}

/// State that outlives every generation.
///
/// `main` builds this once, before the first generation, and lends it to each
/// one. Everything here is either read-only for a generation — the node
/// certificate, the TLS material watch — or a process-wide channel a
/// generation only listens on. The configuration is not here: it is the one
/// piece a generation can rewrite, so it is lent separately as `&mut
/// Settings`.
struct ProcessContext {
    rocksdb_limits: RocksDbLimits,
    /// The node's own certificate chain, which the node name is derived from.
    cert: Vec<CertificateDer<'static>>,
    /// Trigger that re-reads the TLS material from disk.
    reload_handle: ReloadHandle,
    /// The current TLS material, republished on every successful reload.
    tls_watch: tls_reload::TlsWatch,
    /// Raised by the SIGTERM/SIGINT handler and by the GraphQL `stop` mutation.
    notify_terminate: Arc<Notify>,
    /// Raised by the SIGHUP handler.
    notify_tls_reload: Arc<Notify>,
    /// The endpoint entry's TLS configuration built last, which a generation
    /// falls back to when the chain cannot be chosen from the current
    /// material.
    endpoint_tls: Arc<endpoint::EndpointTls>,
    /// The node's endpoint active list, with its lease and the connections
    /// it admitted. A generation restart keeps it; only a process restart
    /// loses it.
    endpoint_list: Arc<endpoint::EndpointList>,
}

impl ProcessContext {
    /// Builds the state every generation borrows.
    ///
    /// The node certificate and the reload watch are both derived from one
    /// load of the TLS material on disk, so they are built together here
    /// rather than assembled by the caller. This load is also where TLS
    /// material the process cannot use is caught, before the first generation
    /// opens the database.
    ///
    /// The two notifiers are passed in because the signal handlers `main`
    /// installs raise them, so `main` needs its own handles on them.
    ///
    /// # Errors
    ///
    /// Returns an error if the TLS material cannot be loaded.
    fn new(
        cert_paths: CertPaths,
        notify_terminate: Arc<Notify>,
        notify_tls_reload: Arc<Notify>,
        rocksdb_limits: RocksDbLimits,
    ) -> Result<Self> {
        let loaded =
            load_tls_material(&cert_paths).context("failed to load initial TLS material")?;
        let cert = loaded.certs.certs.clone();
        let (reload_handle, tls_watch) = ReloadHandle::new(cert_paths, Arc::new(loaded));

        Ok(Self {
            rocksdb_limits,
            cert,
            reload_handle,
            tls_watch,
            notify_terminate,
            notify_tls_reload,
            endpoint_tls: Arc::default(),
            endpoint_list: Arc::new(endpoint::EndpointList::new(DEFAULT_LEASE_LENGTH)),
        })
    }

    /// Chooses the endpoint entry's certificate chain from the TLS material
    /// loaded at startup, when the entry is configured.
    ///
    /// With the entry not configured nothing is chosen, and the CA bundle is
    /// not looked at for an intermediate.
    ///
    /// # Errors
    ///
    /// Returns an error if the entry is configured and its chain cannot be
    /// chosen or its TLS configuration cannot be built.
    fn prepare_endpoint_tls(&self, endpoint_configured: bool) -> Result<()> {
        if !endpoint_configured {
            return Ok(());
        }
        let material = tls_reload::get_current_tls_material(&self.tls_watch);
        self.endpoint_tls.build(&material).context(
            "endpoint_srv_addr is set, but the endpoint TLS configuration cannot be built",
        )?;
        Ok(())
    }
}

/// The subsystems whose entry tasks a generation observes.
///
/// One per long-running subsystem registered in the generation's top-level
/// tracker and watched by [`wait_for_generation_end`]. The order the variants
/// are written in is the order that wait polls them and the order the teardown
/// reads back what it was handed, so two subsystems that die together always
/// produce the same choice of which one the generation names as its ending.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Subsystem {
    Ingest,
    Publish,
    Peer,
    Endpoint,
    Retention,
}

impl std::fmt::Display for Subsystem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            Self::Ingest => "ingest",
            Self::Publish => "publish",
            Self::Peer => "peer",
            Self::Endpoint => "endpoint",
            Self::Retention => "retention",
        };
        f.write_str(name)
    }
}

/// Why a generation ended.
///
/// Two of these are intents that arrive from outside; the third is a
/// subsystem entry task ending on its own, which is not an intent but is just
/// as final. Each one names a different final action for
/// [`act_on_generation_end`] to take.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GenerationEnd {
    /// The configuration file was rewritten. The next generation starts from
    /// the updated settings.
    RestartForConfigUpdate,
    /// The daemon was asked to exit.
    Terminate,
    /// This subsystem's entry task ended while the generation was still
    /// serving.
    ///
    /// Nobody asked for this one. An entry task returns on its own only when
    /// it cannot do its job — a listener whose address is taken — or when it
    /// panics, and a node that keeps serving everything but the subsystem that
    /// died is not a node anyone asked for either. So the early exit ends the
    /// generation through the same shutdown sequence as the intents, and the
    /// lifecycle reports it as a failure rather than returning cleanly.
    EntryTaskExited(Subsystem),
}

/// Whether a generation reached its end with everything it observed
/// accounted for.
///
/// Degraded is an internal outcome of one generation, never a lifecycle return
/// value: what it means for the process is decided by
/// [`act_on_generation_end`], from the ending it is paired with. Nothing here
/// names what degraded the generation, so a second producer can raise it on
/// the same mapping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GenerationHealth {
    /// Everything the generation observed was accounted for.
    Clean,
    /// Something the generation observed ended abnormally. The rest of the
    /// teardown ran all the same, and the ending's action still stands.
    Degraded,
}

impl GenerationHealth {
    /// The value for one source, from whether what it observed was abnormal.
    fn degraded_if(abnormal: bool) -> Self {
        if abnormal {
            Self::Degraded
        } else {
            Self::Clean
        }
    }

    /// Folds one more source into the generation's outcome.
    ///
    /// A monotonic OR: degradation never clears, so the fold does not depend
    /// on the order the teardown's phases report in, and no source can undo
    /// what another said. Each source has already emitted its own record where
    /// it happened, so folding says nothing of its own.
    fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Clean, Self::Clean) => Self::Clean,
            _ => Self::Degraded,
        }
    }
}

/// What one generation ended as.
///
/// The ending on its own could not carry a degradation: an `Err` out of
/// [`run_generation`] short-circuits on `?` and is exactly what makes the
/// lifecycle skip the final action, and a degraded generation must still take
/// it. So a degraded outcome is a value, and `Err` keeps its one meaning —
/// the failures that suppress the action.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct GenerationOutcome {
    /// Why the generation ended.
    ending: GenerationEnd,
    /// Whether it got there with everything accounted for.
    health: GenerationHealth,
}

/// Recovers persisted `InProgress` deletion jobs sequentially in a tracked
/// startup task.
///
/// Recovery reserves the coordinator for the entire batch so new GraphQL
/// deletions cannot claim it between recovered customers.
///
/// Other subsystems may start while recovery is running, but the retention
/// entry task waits for recovery to finish. Shutdown does not cancel the
/// currently running deletion and waits for the tracked recovery task before
/// closing the database.
///
/// # Errors
///
/// Returns an error if the persisted jobs cannot be read.
#[allow(clippy::too_many_arguments)]
// One loop over the recovered jobs, each step logged where it happens.
#[allow(clippy::too_many_lines)]
async fn recover_inprogress_deletions(
    database: &Database,
    top_level_tracker: &TaskTracker,
    deletion_coordination: &Arc<CustomerDeletionCoordinator>,
    endpoint_flows: &Arc<endpoint::EndpointFlows>,
    ingest_sensors: &IngestSensors,
    runtime_ingest_sensors: &RunTimeIngestSensors,
    pcap_sensors: &PcapSensors,
    stream_direct_channels: &StreamDirectChannels,
    peer_notify: Option<Arc<Notify>>,
) -> Result<()> {
    let recovery_guard = match deletion_coordination.begin_recovery() {
        Ok(guard) => guard,
        Err(blocked) => {
            warn!(
                ?blocked,
                "Deferring customer data deletion recovery because the store is already claimed"
            );
            return Ok(());
        }
    };
    let mut jobs = database.customer_deletion_job_store()?.list_all()?;
    jobs.retain(|(_, job)| job.status == CustomerDataDeletionStatus::InProgress);

    if jobs.is_empty() {
        return Ok(());
    }
    info!(
        job_count = jobs.len(),
        "Recovering interrupted customer data deletions"
    );

    for (customer_id, job) in jobs {
        if top_level_tracker.is_closed() {
            info!(
                customer_id,
                "Stopping customer data deletion recovery because shutdown has started"
            );
            break;
        }

        let deletion_guard = match recovery_guard.begin_deletion(customer_id) {
            Ok(guard) => guard,
            Err(blocked) => {
                warn!(
                    customer_id,
                    ?blocked,
                    "Could not claim the next recovered customer data deletion"
                );
                break;
            }
        };

        let endpoint_ids = match database.endpoint_deletion_job(customer_id) {
            Ok(endpoint_ids) => endpoint_ids.unwrap_or_default(),
            Err(error) => {
                error!(
                    customer_id,
                    "Could not read the endpoint IDs of the recovered customer data deletion: \
                     {error:#}"
                );
                break;
            }
        };
        let sensor_periods =
            match database.resume_sensor_deletion_periods(customer_id, job.requested_at) {
                Ok(sensor_periods) => sensor_periods,
                Err(error) => {
                    error!(
                        customer_id,
                        "Could not resume the sensor periods of the recovered customer data \
                         deletion: {error:#}"
                    );
                    break;
                }
            };
        info!(
            customer_id,
            target_count = job.service_fqdn_list.len(),
            sensor_period_target_count = sensor_periods.len(),
            periodic_time_series_count = job.periodic_time_series_ids.len(),
            endpoint_count = endpoint_ids.len(),
            requested_at = job.requested_at,
            "Starting recovered customer data deletion"
        );
        let handle = match start_customer_deletion_worker_from_stored_job(
            top_level_tracker,
            deletion_guard,
            database.clone(),
            customer_id,
            job,
            endpoint_ids,
            sensor_periods,
            Arc::clone(endpoint_flows),
            ingest_sensors.clone(),
            runtime_ingest_sensors.clone(),
            pcap_sensors.clone(),
            stream_direct_channels.clone(),
            peer_notify.clone(),
        ) {
            Ok(handle) => handle,
            Err(error) => {
                warn!(
                    customer_id,
                    %error,
                    "Could not register recovered customer data deletion"
                );
                break;
            }
        };

        match handle.await {
            Ok(DeletionOutcome::StatusPersisted(WorkerOutcome::Succeeded)) => info!(
                customer_id,
                outcome = "succeeded",
                "Finished recovered customer data deletion"
            ),
            Ok(DeletionOutcome::StatusPersisted(WorkerOutcome::Failed(error))) => warn!(
                customer_id,
                outcome = "failed",
                %error,
                "Finished recovered customer data deletion"
            ),
            Ok(DeletionOutcome::StatusPersistenceFailed(worker_outcome)) => error!(
                customer_id,
                outcome = "status_persistence_failed",
                deletion_outcome = worker_outcome.as_str(),
                "Recovered customer data deletion did not reach a durable terminal status"
            ),
            Err(error) => {
                error!(
                    customer_id,
                    %error,
                    "Recovered customer data deletion supervisor did not finish normally"
                );
            }
        }
    }

    Ok(())
}

/// Startup errors are recoverable only before any store clone or listener escapes.
#[derive(Debug, thiserror::Error)]
enum GenerationError {
    #[error("store opening failed: {0:#}")]
    StoreOpen(#[source] anyhow::Error),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// Runs one generation and reports why it ended.
///
/// A generation is one turn of the process lifecycle: it opens the database,
/// starts the subsystems, serves until a shutdown intent arrives, and shuts
/// everything it built back down. Everything it owns — the database handle,
/// the subsystem tasks, and the top-level [`TaskTracker`] — is dropped before
/// it returns, so the next generation starts from a clean slate. That matters
/// for more than tidiness: RocksDB holds a file lock on the data directory, so
/// a handle surviving into the next generation would fail its `Database::open`.
///
/// [`run_lifecycle`] keeps only the loop and acts on the returned
/// [`GenerationOutcome`].
///
/// # Errors
///
/// Returns an error if the data directory fails compression validation or
/// migration, if the database cannot be opened, if a required task cannot be
/// registered, if the node certificate carries no usable node name, if the
/// peer GraphQL client or the peer subsystem cannot be built, or if the
/// teardown could not shut the store down. A generation that ended degraded
/// is not one of them: that is carried out as a value, because the ending's
/// final action must still be taken.
#[allow(clippy::too_many_lines)]
async fn run_generation(
    settings: &mut Settings,
    process: &ProcessContext,
    effects: &dyn LifecycleEffects,
) -> std::result::Result<GenerationOutcome, GenerationError> {
    info!("Data store started");
    let (db_path, db_options) = db_path_and_option(
        &settings.config.visible.data_dir,
        settings.config.visible.max_open_files,
        settings.config.visible.max_mb_of_level_base,
        settings.config.visible.num_of_thread,
        settings.config.visible.max_subcompactions,
        settings.config.compression,
    );

    validate_compression_metadata(
        &settings.config.visible.data_dir,
        settings.config.compression,
    )
    .inspect_err(|error| error!("Compression validation failed: {error:#}"))
    .context("compression validation failed")
    .map_err(GenerationError::StoreOpen)?;
    migrate_data_dir(&settings.config.visible.data_dir, &db_options)
        .inspect_err(|error| error!("Migration failed: {error:#}"))
        .context("migration failed")
        .map_err(GenerationError::StoreOpen)?;
    let database = storage::Database::open(&db_path, &db_options)
        .context("opening database")
        .map_err(GenerationError::StoreOpen)?;
    // The active list outlives the generation; the `entry_id` is this
    // database's.
    process.endpoint_list.load_entry_id(&database);
    // The endpoint entry's telemetry streams are this database's, whether or
    // not the entry runs: the active list's updates move them to a new
    // `entry_id`. Reading their state blocks, so it is read on a blocking
    // thread; a failure is logged and read again at the next use.
    let endpoint_flows = Arc::new(endpoint::EndpointFlows::new(database.clone()));
    {
        let flows = Arc::clone(&endpoint_flows);
        if let Err(e) = tokio::task::spawn_blocking(move || flows.load()).await {
            error!("Endpoint entry: reading the telemetry streams failed: {e}");
        }
    }

    let (config_update_tx, config_update_rx) = mpsc::channel::<ConfigVisible>(1);

    let pcap_sensors = new_pcap_sensors();
    let ingest_sensors = new_ingest_sensors(&database);
    let runtime_ingest_sensors = new_runtime_ingest_sensors();
    let stream_direct_channels = new_stream_direct_channels();
    let notify_sensor_change = settings
        .config
        .peer_srv_addr
        .is_some()
        .then(|| Arc::new(Notify::new()));
    let (peers, peer_idents) = new_peers_data(settings.config.peers.clone());
    // Per generation, over this generation's peer sets; it rebuilds its
    // `reqwest::Client` itself when the TLS material is reloaded.
    #[cfg(feature = "cluster")]
    let peer_graphql_client = graphql::peer_client::PeerGraphqlClient::new(
        Arc::clone(&peer_idents),
        Arc::clone(&peers),
        process.tls_watch.clone(),
    )?;
    let ack_transmission_cnt = settings.config.visible.ack_transmission;

    // One top-level tracker per generation. It is created here so that it is
    // in scope where the subsystems below are spawned, it is drained on every
    // shutdown arm, and it is dropped with the generation — a `TaskTracker`
    // cannot be reopened once closed, so two generations can never share one
    // registry. Ingest, retention, peer, and publish are all registered in it
    // below.
    let top_level_tracker = TaskTracker::new();

    // A separate, web-owned tracker for the PCAP resolver's `tcpdump`-reaping
    // tasks. It is drained as part of web shutdown (right after `shutdown_web`
    // below), before the top-level tracker is cancelled and drained, so a PCAP
    // request cut off by the web graceful-shutdown timeout has its child killed
    // and reaped before subsystem cancellation begins. Kept out of the top-level
    // tracker precisely because that one is cancelled and drained *after* web
    // shutdown; a reaper registered there would be waited too late.
    let web_reaper_tracker = TaskTracker::new();

    // The one piece of state customer deletion and retention agree on, created
    // here because both sides are built from here: it goes into the GraphQL
    // context for the `deleteCustomerData` resolver and into the retention
    // entry task below. Per generation, like the trackers, and for the same
    // reason — a claim only ever describes work running now, so it must not
    // outlive the store it was claimed over.
    let deletion_coordination = Arc::new(CustomerDeletionCoordinator::new());

    let recovery_handle = {
        let database = database.clone();
        let tracker = top_level_tracker.clone();
        let deletion_coordination = Arc::clone(&deletion_coordination);
        let endpoint_flows = Arc::clone(&endpoint_flows);
        let ingest_sensors = ingest_sensors.clone();
        let runtime_ingest_sensors = runtime_ingest_sensors.clone();
        let pcap_sensors = pcap_sensors.clone();
        let stream_direct_channels = stream_direct_channels.clone();
        let peer_notify = notify_sensor_change.clone();
        top_level_tracker
            .spawn("customer-deletion-recovery", move |_cancel| async move {
                recover_inprogress_deletions(
                    &database,
                    &tracker,
                    &deletion_coordination,
                    &endpoint_flows,
                    &ingest_sensors,
                    &runtime_ingest_sensors,
                    &pcap_sensors,
                    &stream_direct_channels,
                    peer_notify,
                )
                .await
            })
            .context("failed to register customer data deletion recovery")?
    };

    let tls = tls_reload::get_current_tls_material(&process.tls_watch);
    let certs = Arc::clone(&tls.certs);

    #[cfg(feature = "cluster")]
    let peer_context = graphql::PeerContext {
        idents: Arc::clone(&peer_idents),
        client: peer_graphql_client,
    };
    #[cfg(not(feature = "cluster"))]
    let peer_context = graphql::PeerContext;
    let schema = graphql::schema(
        NodeName(host_fqdn_from_cert(&process.cert)?),
        database.clone(),
        pcap_sensors.clone(),
        ingest_sensors.clone(),
        runtime_ingest_sensors.clone(),
        stream_direct_channels.clone(),
        notify_sensor_change.clone(),
        peers.clone(),
        peer_context,
        settings.config.visible.export_dir.clone(),
        config_update_tx,
        process.notify_terminate.clone(),
        settings.clone(),
        process.rocksdb_limits,
        top_level_tracker.clone(),
        web_reaper_tracker.clone(),
        Arc::clone(&deletion_coordination),
        Arc::clone(&process.endpoint_list),
        Arc::clone(&endpoint_flows),
    );

    let web_addr = settings.config.visible.graphql_srv_addr;
    let web_shutdown_timeout = settings.config.web_shutdown_timeout;
    // Resolved once, here, and handed to every drain this generation performs:
    // the top-level one, the web PCAP reaper's, and each subsystem's. One
    // process-wide cadence, so a shutdown reports at one rhythm whichever
    // tracker is still waiting.
    let drain_report_interval = settings.config.drain_report_interval;
    let mut web_controller: Option<WebController> = match web::serve(
        schema.clone(),
        web_addr,
        Arc::clone(&tls.certs),
        web_shutdown_timeout,
    )
    .await
    {
        Ok(controller) => Some(controller),
        Err(e) => {
            error!("Failed to start GraphQL server: {e}");
            None
        }
    };

    // Retention is tracked, not detached: the tracker's cancellation is what
    // stops it, the tracker's drain is what waits for it, and the handle kept
    // here is what says how it ended. This entry task first awaits the tracked
    // startup recovery handle, keeping recovery and retention ordered without
    // blocking the rest of generation startup. Its child token reaches
    // retention through the closure argument, which is the only thing its
    // shutdown travels on.
    let retention = settings.config.visible.retention;
    let oplog_retention = settings.config.visible.oplog_retention;
    let retain_task_handle: ObservedHandle<Result<()>> = top_level_tracker
        .spawn_observed("retention", {
            let db = database.clone();
            let deletion_coordination = Arc::clone(&deletion_coordination);
            move |cancel| async move {
                match recovery_handle.await {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => error!(
                        error = %format_args!("{error:#}"),
                        "Failed to recover in-progress customer data deletions"
                    ),
                    Err(error) => error!(
                        %error,
                        "Customer data deletion recovery task did not finish normally"
                    ),
                }

                run_retention(
                    ONE_DAY,
                    retention,
                    oplog_retention,
                    db,
                    cancel,
                    deletion_coordination,
                )
                .await
            }
        })
        .map_err(|e| anyhow!("failed to register the retention task: {e}"))?;

    // Peer is tracked the way retention and ingest are: the tracker hands it
    // the generation's cancellation token and waits for its entry task in the
    // drain below. Its handle is kept so the wait below watches it and the
    // teardown reads back whatever it was not handed — the peer subsystem
    // reports its own `Err` where it happens, but an early return and a panic
    // are outcomes only the handle carries. It is the one entry task that may
    // be absent, because peer runs only when an address is configured for it.
    let peer_task_handle: Option<ObservedHandle<Result<()>>> =
        if let Some(peer_srv_addr) = settings.config.peer_srv_addr {
            let peer_server = peer::Peer::new(peer_srv_addr, &certs.clone(), tls.generation)?;
            let notify_sensor = notify_sensor_change
                .clone()
                .expect("peer notify exists when peer server is configured");
            let handle = top_level_tracker
                .spawn_observed("peer", {
                    let ingest_sensors = ingest_sensors.clone();
                    let peers = peers.clone();
                    let peer_idents = peer_idents.clone();
                    let cfg_path = settings.cfg_path.clone();
                    let tls_watch = process.tls_watch.clone();
                    move |token| async move {
                        let result = peer_server
                            .run(
                                ingest_sensors,
                                peers,
                                peer_idents,
                                notify_sensor,
                                cfg_path,
                                tls_watch,
                                token,
                                drain_report_interval,
                            )
                            .await;
                        if let Err(e) = &result {
                            error!("Peer subsystem terminated unexpectedly: {e:#}");
                        }
                        result
                    }
                })
                .context("failed to register the peer entry task")?;
            Some(handle)
        } else {
            None
        };

    // The endpoint entry is optional the way peer is: it runs only when an
    // address is configured for it and a TLS configuration exists for it. The
    // chain is chosen from the material as it is now, and the watch handed to
    // the entry is marked as having seen that material, so the entry does not
    // choose again until a reload publishes something new.
    let endpoint_task_handle: Option<ObservedHandle<Result<()>>> =
        if let Some(endpoint_srv_addr) = settings.config.visible.endpoint_srv_addr {
            let mut tls_watch = process.tls_watch.clone();
            let material = Arc::clone(&tls_watch.borrow_and_update());
            match process.endpoint_tls.for_generation(&material) {
                Some(tls_config) => {
                    let endpoint_server = endpoint::Server::new(
                        endpoint_srv_addr,
                        tls_config,
                        Arc::clone(&process.endpoint_tls),
                        Arc::clone(&process.endpoint_list),
                        database.clone(),
                        Arc::clone(&endpoint_flows),
                        endpoint::EndpointSensors::new(
                            database.clone(),
                            ingest_sensors.clone(),
                            runtime_ingest_sensors.clone(),
                            notify_sensor_change.clone(),
                        ),
                        stream_direct_channels.clone(),
                    );
                    let handle = top_level_tracker
                        .spawn_observed("endpoint", move |token| async move {
                            let result = endpoint_server
                                .run(tls_watch, token, drain_report_interval)
                                .await;
                            if let Err(e) = &result {
                                error!("Endpoint entry terminated unexpectedly: {e:#}");
                            }
                            result
                        })
                        .context("failed to register the endpoint entry task")?;
                    Some(handle)
                }
                None => None,
            }
        } else {
            None
        };

    // Publish is tracked the way peer is, and its handle is kept for the same
    // reason: the wait below ends the generation when this task ends, and the
    // teardown reads the handle back when something else ended it first.
    let publish_server =
        publish::Server::new(settings.config.visible.publish_srv_addr, &certs.clone());
    let publish_task_handle = top_level_tracker
        .spawn_observed("publish", {
            let db = database.clone();
            let pcap_sensors = pcap_sensors.clone();
            let stream_direct_channels = stream_direct_channels.clone();
            let ingest_sensors = ingest_sensors.clone();
            let peers = peers.clone();
            let peer_idents = peer_idents.clone();
            let tls_watch = process.tls_watch.clone();
            move |token| async move {
                let result = publish_server
                    .run(
                        db,
                        pcap_sensors,
                        stream_direct_channels,
                        ingest_sensors,
                        peers,
                        peer_idents,
                        tls_watch,
                        token,
                        drain_report_interval,
                    )
                    .await;
                // Reported here, the way ingest's and peer's are, rather than
                // at a call site that reads the handle back: a listener whose
                // address is taken returns at once, and a node left running
                // without publish must not go unreported until shutdown.
                if let Err(e) = &result {
                    error!("Publish subsystem terminated unexpectedly: {e:#}");
                }
                result
            }
        })
        .context("failed to register the publish entry task")?;

    let ingest_server =
        ingest::Server::new(settings.config.visible.ingest_srv_addr, &certs.clone());
    // Ingest is tracked the way retention is: the tracker hands it the
    // generation's cancellation token, and the drain below waits for the entry
    // task to return before the generation lets go of the database handle. The
    // handle is kept because the tracker cannot stand in for it: the wait below
    // watches it so an entry task that ends on its own takes the generation
    // down with it rather than leaving a node serving everything but ingest,
    // and reading it back after the drain adds the outcome the drain cannot
    // see — a panic as a `JoinError`.
    let ingest_task_handle = top_level_tracker
        .spawn_observed("ingest", {
            let db = database.clone();
            let tls_watch = process.tls_watch.clone();
            move |token| async move {
                let result = ingest_server
                    .run(
                        db,
                        pcap_sensors,
                        ingest_sensors,
                        runtime_ingest_sensors,
                        stream_direct_channels,
                        notify_sensor_change,
                        ack_transmission_cnt,
                        tls_watch,
                        token,
                        drain_report_interval,
                    )
                    .await;
                // Reported here, the way the peer subsystem reports its own,
                // rather than where the handle is read back: this task can end
                // long before the generation does — a listener whose address
                // is taken returns at once — and a node left running without
                // ingest must not go unreported until shutdown.
                if let Err(e) = &result {
                    error!("Ingest subsystem terminated unexpectedly: {e:#}");
                }
                result
            }
        })
        .context("failed to register the ingest entry task")?;

    let mut intents = GenerationIntents { config_update_rx };
    let mut entry_tasks = EntryTasks {
        ingest: Some(ingest_task_handle),
        publish: Some(publish_task_handle),
        peer: peer_task_handle,
        endpoint: endpoint_task_handle,
        retention: Some(retain_task_handle),
    };
    let generation_end = wait_for_generation_end(
        settings,
        process,
        &mut intents,
        &mut entry_tasks,
        &mut web_controller,
        &schema,
        web_addr,
        web_shutdown_timeout,
    )
    .await;
    // Choosing an ending closes configuration-update admission immediately. This receiver
    // closure is the linearization point: a GraphQL `try_send` after it returns
    // `Closed`, before web shutdown or any tracker cancellation/drain begins.
    close_config_update_admission(&mut intents.config_update_rx);
    // Read here rather than inside the teardown: what an `Ok(())` means
    // depends on whether the handle had already finished at the moment the
    // wait ended, and the drain that runs later is what cancels the rest.
    let retained_entry_tasks = entry_tasks.into_retained();

    // Every ending is shut down the same way after configuration-update admission has been
    // closed, so the whole sequence is one call rather than a step per arm.
    // Nothing is cancelled here: the only cancellation of the top-level
    // tracker is the close-then-cancel inside the drain, so the tracker is
    // never left cancelled but still admitting.
    let health = shutdown_generation(
        GenerationTeardown {
            web_controller: web_controller.take(),
            web_reaper_tracker,
            top_level_tracker,
            entry_tasks: retained_entry_tasks,
        },
        generation_end,
        &database,
        effects,
        drain_report_interval,
    )
    .await?;

    // Returning is what releases the store. The teardown flushed it; the file
    // `LOCK` goes only when the last `Database` clone is dropped, and the
    // clones this generation still holds — its own handle, the schema's, the
    // listeners' — go here. That guarantee is exactly as wide as the tracker's
    // registry, and an accepted customer deletion is inside it: the resolver
    // registers its observer on `top_level_tracker`, so the drain above has
    // already waited for it. Work that never entered the registry could still
    // hold a clone past this point.
    Ok(GenerationOutcome {
        ending: generation_end,
        health,
    })
}

/// The configuration-update input a generation owns.
///
/// Terminate and TLS reload arrive from outside a generation and live in
/// [`ProcessContext`]; configuration updates use a channel created per
/// generation, handed to the GraphQL schema, and listened on only here. This keeps
/// [`wait_for_generation_end`]'s parameter list readable and gives a test one
/// place to build the intents from.
struct GenerationIntents {
    /// Receives configuration update requests accepted from `updateConfig`.
    config_update_rx: mpsc::Receiver<ConfigVisible>,
}

/// Closes a generation's configuration-update admission without discarding
/// requests that were already accepted for processing.
fn close_config_update_admission(config_update_rx: &mut mpsc::Receiver<ConfigVisible>) {
    config_update_rx.close();
}

/// The five entry tasks a generation observes, each until something reads
/// its handle back.
///
/// A slot goes to `None` two ways: peer and the endpoint entry start there
/// when they are not running, and any of the five is taken out by the arm
/// that read it. What
/// is left when the wait returns is exactly what the teardown is handed, so
/// nothing that ended is dropped unobserved and nothing already read is polled
/// twice.
struct EntryTasks {
    ingest: Option<ObservedHandle<Result<()>>>,
    publish: Option<ObservedHandle<Result<()>>>,
    peer: Option<ObservedHandle<Result<()>>>,
    endpoint: Option<ObservedHandle<Result<()>>>,
    retention: Option<ObservedHandle<Result<()>>>,
}

impl EntryTasks {
    /// The slot one subsystem's handle lives in.
    fn slot(&mut self, subsystem: Subsystem) -> &mut Option<ObservedHandle<Result<()>>> {
        match subsystem {
            Subsystem::Ingest => &mut self.ingest,
            Subsystem::Publish => &mut self.publish,
            Subsystem::Peer => &mut self.peer,
            Subsystem::Endpoint => &mut self.endpoint,
            Subsystem::Retention => &mut self.retention,
        }
    }

    /// Everything the wait did not read, in the order the teardown reads it.
    ///
    /// Each handle carries whether it had already finished at this moment —
    /// the moment the wait returned. Cancellation happens inside the drain, so
    /// a handle that was finished already cannot have finished because of it,
    /// and the `Ok(())` it carries is an early exit rather than a clean stop.
    fn into_retained(self) -> Vec<RetainedEntryTask> {
        [
            self.ingest,
            self.publish,
            self.peer,
            self.endpoint,
            self.retention,
        ]
        .into_iter()
        .flatten()
        .map(|handle| RetainedEntryTask {
            already_finished: handle.is_finished(),
            handle,
        })
        .collect()
    }
}

/// One entry task handed to the teardown, and what the wait knew about it.
struct RetainedEntryTask {
    handle: ObservedHandle<Result<()>>,
    /// Whether the task had already finished when the wait ended.
    already_finished: bool,
}

/// What awaiting an entry task's handle yields.
type EntryTaskOutput = std::result::Result<Result<()>, task::JoinError>;

/// Where in the shutdown an entry task's outcome was observed.
///
/// Two and no others: the generation was still serving, or the handle was read
/// back after the drain.
///
/// Only the second carries whether the handle had already finished when the
/// wait ended, because that is the only phase the answer changes anything in:
/// a task read by its own arm ended before anything cancelled it, so an
/// `Ok(())` observed while serving is an early exit whatever else is true.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ObservationPhase {
    Serving,
    AfterDrain { already_finished: bool },
}

impl ObservationPhase {
    fn as_str(self) -> &'static str {
        match self {
            Self::Serving => "serving",
            Self::AfterDrain { .. } => "after_drain",
        }
    }

    /// Whether an `Ok(())` observed in this phase can only have come from the
    /// drain's cancellation.
    ///
    /// Cancellation happens inside the drain, so a handle that was already
    /// finished when the wait ended cannot have finished because of it.
    fn stopped_on_cancellation(self) -> bool {
        matches!(
            self,
            Self::AfterDrain {
                already_finished: false
            }
        )
    }
}

/// Awaits an entry task's handle, or never resolves when there is none.
///
/// Peer runs only when an address is configured for it, and the `select!` arm
/// that watches it has to be written either way, so the absent case is a
/// future that stays pending rather than a fabricated handle.
async fn watch_entry_task(handle: Option<&mut ObservedHandle<Result<()>>>) -> EntryTaskOutput {
    match handle {
        Some(handle) => handle.await,
        None => std::future::pending().await,
    }
}

/// Reports one entry task's outcome, and says whether it was abnormal.
///
/// This is the single report at the shutdown coordination boundary. It does
/// not replace the two others that exist for their own reasons — what a
/// subsystem logs where its own failure happens, and the tracker registration
/// guard's abnormal-completion warning — so an operator sees the same failure
/// from more than one angle, which is intended.
///
/// Both shapes carry all five fields, always: the abnormal one at `error!` and
/// a task that was cancelled and stopped at `info!`. Only a cause is optional,
/// because an early exit and a clean stop have none. What tells a clean stop
/// from an early exit is the phase, which carries at
/// [`AfterDrain`](ObservationPhase::AfterDrain) whether the handle had already
/// finished when the wait ended.
///
/// One window is left. A task that finishes on its own between the wait
/// returning and the drain cancelling — the span covering web shutdown, the
/// web reaper drain and the tracker's own `close` — is still read as clean.
/// Closing it would need a completion time stamped inside the task itself.
fn report_entry_task_outcome(
    handle: &ObservedHandle<Result<()>>,
    phase: ObservationPhase,
    outcome: &EntryTaskOutput,
) -> bool {
    // Recorded with `?` so a dynamic name and a rendered duration cannot break
    // the line-oriented log format, the way the registration guard records
    // the same two.
    let name = handle.name();
    let id = handle.id();
    let age = handle.age();
    // The one shape an `Ok(())` can be normal in: a handle read back after the
    // drain, from a task that was still running when the wait ended and so can
    // only have stopped because the drain cancelled it.
    let stopped_on_cancellation = phase.stopped_on_cancellation();
    let phase = phase.as_str();

    match outcome {
        Ok(Ok(())) if stopped_on_cancellation => {
            info!(
                name = ?name,
                id,
                phase,
                outcome = "clean",
                age = ?age,
                "entry task stopped"
            );
            false
        }
        Ok(Ok(())) => {
            error!(
                name = ?name,
                id,
                phase,
                outcome = "early_exit",
                age = ?age,
                "entry task ended abnormally"
            );
            true
        }
        Ok(Err(e)) => {
            let cause = format!("{e:#}");
            error!(
                name = ?name,
                id,
                phase,
                outcome = "error",
                age = ?age,
                error = %cause,
                "entry task ended abnormally"
            );
            true
        }
        Err(e) if e.is_panic() => {
            error!(
                name = ?name,
                id,
                phase,
                outcome = "panic",
                age = ?age,
                error = %e,
                "entry task ended abnormally"
            );
            true
        }
        Err(e) => {
            error!(
                name = ?name,
                id,
                phase,
                outcome = "cancelled",
                age = ?age,
                error = %e,
                "entry task ended abnormally"
            );
            true
        }
    }
}

/// Takes the handle whose arm ended the wait, reports it, and names the
/// ending.
///
/// The handle is taken rather than left behind: it has been read, and a
/// `JoinHandle` polled again after it has completed is not a handle that
/// resolves a second time. Everything still in [`EntryTasks`] goes to the
/// teardown.
fn end_on_entry_task(
    entry_tasks: &mut EntryTasks,
    subsystem: Subsystem,
    outcome: &EntryTaskOutput,
) -> GenerationEnd {
    let handle = entry_tasks
        .slot(subsystem)
        .take()
        .expect("the arm that ended the wait polled a handle that was there");
    // The report's answer is not needed here: an arm that ended the wait ended
    // it on an outcome that is abnormal by definition, and the
    // `EntryTaskExited` returned below is what carries that into the lifecycle
    // result.
    let _abnormal = report_entry_task_outcome(&handle, ObservationPhase::Serving, outcome);
    GenerationEnd::EntryTaskExited(subsystem)
}

/// Serves until a shutdown intent arrives or a subsystem entry task ends, and
/// reports which it was.
///
/// This is the whole of a generation's steady state. Every arm but two ends
/// the generation; a TLS reload rebinds the HTTPS server in place and keeps
/// serving, which is why the wait is a loop rather than a single `select!`,
/// and a configuration update that cannot be persisted also keeps serving, on
/// the configuration the generation started with.
///
/// One selection covers both the wait and the readiness check that follows a
/// configuration write that failed. The check is that same selection with the
/// configuration update taken out for one round and an immediately ready arm
/// put in below the handles, so the precedence an operator gets is written
/// once rather than restated in a second block that could drift from it.
///
/// The entry-task arms are why the handles are borrowed here rather than only
/// read back after the drain: an entry task that ends on its own is an event
/// the generation has to act on, not one it can discover at shutdown.
/// Borrowing leaves the handles with the caller, so an arm that loses the race
/// has taken nothing from them.
///
/// Shutting the generation's own machinery down is the caller's, not this
/// function's: every arm that ends a generation is torn down the same way, so
/// the sequence runs once at the call site instead of once per arm.
#[allow(clippy::too_many_arguments)]
async fn wait_for_generation_end<S>(
    settings: &mut Settings,
    process: &ProcessContext,
    intents: &mut GenerationIntents,
    entry_tasks: &mut EntryTasks,
    web_controller: &mut Option<WebController>,
    schema: &S,
    web_addr: std::net::SocketAddr,
    web_shutdown_timeout: Duration,
) -> GenerationEnd
where
    S: async_graphql::Executor + Clone,
{
    // `poll_config_updates` is what makes the readiness check below a check.
    //
    // A configuration update whose write failed does not end the generation
    // and another accepted configuration update can already be ready — the capacity-one
    // channel may have been refilled after the failed request was taken — so
    // on its own it would keep the entry-task arms beneath it from ever being
    // polled. And the
    // condition that fails a configuration write, a full disk or a path gone
    // read-only, is the same one that kills subsystems, so detection must not
    // depend on an entry-task arm winning. Clearing this flag takes the
    // configuration update out of the next round, and the last arm — ready on
    // its first poll, and enabled only for that round — is what makes that
    // round a single pass over readiness rather than a second place the wait
    // can park. Only termination and a pending TLS reload
    // outrank the handles in it, and when none of those is ready it falls
    // straight back to the full selection.
    let mut poll_config_updates = true;
    loop {
        // `biased`, so the order the arms are written in is the policy.
        //
        // Termination comes first because an explicit request to stop is the
        // strongest thing that can arrive.
        //
        // The TLS reload sits directly below it because it is the one arm
        // with a deadline. giganto does not rotate certificates itself: an
        // operator replaces the files and sends SIGHUP, at a cadence that may
        // be as short as an hour, so this arm is a recurring operation rather
        // than a one-off. `Notify` stores at most one permit, so several
        // signals collapse into one reload and the reload rereads whatever
        // files are current when it runs — the collapse costs nothing, and the
        // reload is only ever delayed. But a short-lived certificate delayed
        // far enough expires, an expired certificate under mTLS cuts both
        // directions, and the GraphQL endpoint it takes down is the very path
        // a configuration update arrives on. Repeated SIGHUP can therefore
        // delay the arms below; at that cadence the frequency does not arise,
        // and the delay is accepted.
        //
        // The configuration update sits above the entry-task arms because an
        // entry-task exit ends the generation, and a generation that starts
        // from the new configuration also restarts the subsystem that died.
        // `recv` is cancel safe, so losing a poll consumes no message, but the
        // receiver is dropped with the generation, so an update that was never
        // applied is discarded. Taking the entry-task exit first would throw
        // away the recovery the operator asked for.
        //
        // The entry-task arms are next and in a fixed order, so two subsystems
        // dying together always produce the same choice of which one the
        // generation names as its ending. Precedence decides which ending is
        // reported, not which outcomes are: a handle left unpolled because a
        // higher arm won is handed to the teardown and reported there.
        select! {
            biased;
            () = process.notify_terminate.notified() => {
                info!("Termination signal: daemon exit");
                return GenerationEnd::Terminate;
            }
            () = process.notify_tls_reload.notified() => {
                reload_https_server(
                    &process.reload_handle,
                    &process.tls_watch,
                    web_controller,
                    schema,
                    web_addr,
                    web_shutdown_timeout,
                ).await;
                // Back to the full selection, with no readiness check of its
                // own. Checking after a TLS reload would let a configuration
                // update that arrived during its `await` lose to a finished
                // entry handle and be discarded, which is exactly what putting
                // the configuration update above the entry-task arms is for.
                //
                // Restoring the flag is what that costs: a TLS reload that wins
                // during a check round drops that check rather than deferring
                // it, so the next configuration message can be taken before
                // the handles are looked at. It converges, because every
                // failed write arms the check again.
                poll_config_updates = true;
            }
            Some(new_config) = intents.config_update_rx.recv(), if poll_config_updates => {
                match settings.update_config_file(&new_config) {
                    Ok(()) => return GenerationEnd::RestartForConfigUpdate,
                    Err(e) => {
                        warn!("Failed to update configuration: {e:#}, run with previous config");
                        poll_config_updates = false;
                    }
                }
            }
            outcome = watch_entry_task(entry_tasks.ingest.as_mut()) => {
                return end_on_entry_task(entry_tasks, Subsystem::Ingest, &outcome);
            }
            outcome = watch_entry_task(entry_tasks.publish.as_mut()) => {
                return end_on_entry_task(entry_tasks, Subsystem::Publish, &outcome);
            }
            outcome = watch_entry_task(entry_tasks.peer.as_mut()) => {
                return end_on_entry_task(entry_tasks, Subsystem::Peer, &outcome);
            }
            outcome = watch_entry_task(entry_tasks.endpoint.as_mut()) => {
                return end_on_entry_task(entry_tasks, Subsystem::Endpoint, &outcome);
            }
            outcome = watch_entry_task(entry_tasks.retention.as_mut()) => {
                return end_on_entry_task(entry_tasks, Subsystem::Retention, &outcome);
            }
            // Enabled only for the round that follows a configuration write
            // that failed, and ready on its first poll, so that round is a
            // pass over the arms above rather than a wait on them.
            () = std::future::ready(()), if !poll_config_updates => {
                poll_config_updates = true;
            }
        }
    }
}

/// Everything a generation hands to its teardown.
///
/// The teardown takes ownership of all of it: the web controller it shuts
/// down, the two trackers it drains, and the entry-task handles it reads back.
/// They travel together because the teardown is one unit — grouping them is
/// also what keeps its parameter list within reach of a test that builds one
/// by hand.
struct GenerationTeardown {
    /// The HTTPS GraphQL server, or `None` when the bind failed and the
    /// generation carried on without one.
    web_controller: Option<WebController>,
    /// The web-owned tracker holding the PCAP `tcpdump` reaping.
    web_reaper_tracker: TaskTracker,
    /// The generation's own tracker, holding every subsystem and every
    /// long-running piece of web-origin work.
    top_level_tracker: TaskTracker,
    /// The entry tasks the wait did not read back, in the order they are read.
    ///
    /// The one whose arm ended the wait is not here: it has already been read
    /// and reported, and a `JoinHandle` polled again after it has completed is
    /// not a handle that resolves a second time. Everything else is, including
    /// a handle that had finished but lost to a higher arm.
    entry_tasks: Vec<RetainedEntryTask>,
}

/// Runs the whole teardown of a generation, in the one order every ending
/// shares.
///
/// Five phases followed by a common tail delay: web shutdown, the web reaper
/// drain, the top-level tracker's close-cancel-drain, the retained-handle
/// observation, and the database shutdown. Each phase leaves a marker behind,
/// so a shutdown that stalls says which phase it stalled in and a test can
/// read the sequence back out of one log.
///
/// The order is the whole of it. The drain closes the tracker, cancels it, and
/// does not return until every tracked task has returned, so the retention and
/// ingest entry tasks — and with them any cleanup still running on the
/// blocking pool or any handler still writing — have stopped before their
/// handles are read and before the store is shut down. Retention holds a
/// database handle on a blocking thread; flushing the store while it still ran
/// would pull it out from under a live RocksDB operation, which is why nothing
/// here is reordered.
///
/// What that ordering buys is bounded by the tracker's registry: shutting the
/// database down is not closing it, and the file `LOCK` is released only when
/// the last [`storage::Database`] clone is dropped as the generation returns,
/// so work that never entered the tracker can still hold a clone past this
/// point.
///
/// # Errors
///
/// Returns an error if the database could not be shut down. Neither a
/// retained handle that came back badly nor a drain that had to recover from a
/// poisoned tracker lock is one: each is reported where it happens, each makes
/// the returned outcome degraded, and none of them suppresses the later
/// database shutdown phase or the ending's requested action. A
/// database-shutdown failure returns before that action.
///
/// The three sources of degradation — the web reaper drain, the top-level
/// drain, and the retained-handle observation — are folded into one outcome by
/// [`GenerationHealth::merge`], a monotonic OR, so which phase found it makes
/// no difference to what is returned.
///
/// `drain_report_interval` is the configured cadence both drains report on. It
/// changes nothing about the order or about how long any phase waits.
async fn shutdown_generation(
    teardown: GenerationTeardown,
    generation_end: GenerationEnd,
    database: &storage::Database,
    effects: &dyn LifecycleEffects,
    drain_report_interval: Duration,
) -> Result<GenerationHealth> {
    let GenerationTeardown {
        web_controller,
        web_reaper_tracker,
        top_level_tracker,
        entry_tasks,
    } = teardown;

    shutdown_web(web_controller).await;
    info!("{SHUTDOWN_PHASE}: web shutdown returned ({generation_end:?})");
    // Web shutdown is not complete until the `tcpdump` children of any PCAP
    // requests the graceful-shutdown timeout cut off have been reaped. Draining
    // the web-owned reaper tracker here waits for them before subsystem
    // cancellation and drain begin, so a timed-out PCAP child is killed and
    // reaped ahead of the drain rather than as detached work that could outlive
    // web shutdown. The placement is cheap only because that tracker holds
    // nothing but the reaping: a long-running job registered there would
    // serialize the whole of subsystem cancellation behind it, which is why
    // long-running web-origin work goes in the top-level tracker instead.
    let mut health = drain_web_reaper_tracker(&web_reaper_tracker, drain_report_interval).await;
    info!("{SHUTDOWN_PHASE}: web reaper drain returned ({generation_end:?})");
    health = health.merge(drain_top_level_tracker(&top_level_tracker, drain_report_interval).await);
    info!("{SHUTDOWN_PHASE}: top-level drain returned ({generation_end:?})");
    for retained in entry_tasks {
        health = health.merge(GenerationHealth::degraded_if(
            observe_entry_task(retained).await,
        ));
    }
    info!("{SHUTDOWN_PHASE}: retained handles read ({generation_end:?})");
    finish_generation(generation_end, database, effects).await?;
    Ok(health)
}

/// Reads one retained entry task back and reports how it ended.
///
/// A drain waits for tracked tasks to exit but says nothing about how they
/// exited, so this is where the generation accounts for a handle it was
/// handed. All four endings reach the log: the value the task returned, the
/// error it returned, a panic, and an abort nobody asked for. Only the first
/// two are anything the task could have reported on its own; a panic and an
/// abort leave no return value behind, so this is the only place they can be
/// seen at all. Awaiting costs nothing — the drain has already waited for this
/// task — and it is what makes the report the last observation before the
/// database shutdown.
///
/// Returns whether the outcome was abnormal, which is what degrades the
/// generation.
async fn observe_entry_task(retained: RetainedEntryTask) -> bool {
    let RetainedEntryTask {
        mut handle,
        already_finished,
    } = retained;
    let outcome = (&mut handle).await;
    report_entry_task_outcome(
        &handle,
        ObservationPhase::AfterDrain { already_finished },
        &outcome,
    )
}

/// Runs the retention entry task, reporting a failure the moment it happens.
///
/// The handle the generation retains carries whatever this returns to
/// [`report_entry_task_outcome`], which classes the outcome but says nothing
/// about which pass failed or why. The cause is only here, so it is reported
/// here as well, the way ingest, publish and peer report their own. The
/// duplication is intended: the boundary record is what an operator greps for
/// across the subsystems, and this line is what says what retention was
/// doing.
///
/// # Errors
///
/// Returns whatever [`storage::retain_periodically`] returned, unchanged: the
/// report is in addition to the return value, never in place of it.
async fn run_retention(
    interval: Duration,
    retention_period: Duration,
    oplog_retention_period: Duration,
    db: storage::Database,
    cancel: CancellationToken,
    deletion_coordination: Arc<CustomerDeletionCoordinator>,
) -> Result<()> {
    let result = storage::retain_periodically(
        interval,
        retention_period,
        oplog_retention_period,
        db,
        cancel,
        deletion_coordination,
    )
    .await;
    if let Err(e) = &result {
        error!("Retention terminated unexpectedly: {e:#}");
    }
    result
}

/// Shuts the store down, then waits for the common tail delay.
///
/// By the time this runs the subsystems have been cancelled and joined and the
/// top-level tracker has drained, so nothing tracked is left holding the
/// database and the flush cannot be surprised by a retention cleanup on a
/// blocking thread. The shutdown itself runs on every ending, before the tail,
/// so the flush, the WAL write and the cancellation of background work happen
/// once and unconditionally.
///
/// It does not close the database and does not release RocksDB's file `LOCK`:
/// the lock goes when the last [`storage::Database`] clone is dropped, as the
/// generation returns.
///
/// The marker is emitted before the seam is called, not after it returns: it
/// records that the phase was entered, so it is there whether the shutdown
/// succeeds or fails. What says it succeeded is the lifecycle carrying on.
///
/// # Errors
///
/// Returns an error if the store could not be shut down. Its on-disk state is
/// then unknown, so the caller must start no further generation on that path.
async fn finish_generation(
    generation_end: GenerationEnd,
    database: &storage::Database,
    effects: &dyn LifecycleEffects,
) -> Result<()> {
    info!("{SHUTDOWN_PHASE}: shutting the database down ({generation_end:?})");
    if let Err(e) = effects.shutdown_database(database) {
        error!("Database shutdown failed: {e:#}");
        return Err(e);
    }

    sleep(Duration::from_millis(SERVER_REBOOT_DELAY)).await;

    Ok(())
}

async fn shutdown_web(web_controller: Option<WebController>) {
    if let Some(controller) = web_controller
        && let Err(e) = controller.shutdown().await
    {
        warn!("web task shutdown error: {e}");
    }
}

/// Handles an HTTPS reload trigger: validates the refreshed TLS
/// material, then — if validation produced new material that differs
/// from the current TLS state — shuts down the existing HTTPS GraphQL
/// server and attempts to start a replacement from the validated
/// shared state.
///
/// If validation fails, the previous material is preserved by the
/// common TLS reload plumbing and the existing HTTPS server keeps
/// running. A successful reread that produces identical bytes is
/// treated as a no-op *only when a live HTTPS server is already
/// serving*: if the previous startup or restart failed and no
/// controller is active, the reload trigger retries `web::serve`
/// against the current material so a transient bind failure does not
/// permanently suppress HTTPS. If the post-stop bind/start fails, the
/// error is logged using the same policy as initial startup failure.
///
/// The new server is built from the already-validated TLS material in
/// the shared watch channel rather than re-reading cert/key/CA files
/// from disk, so the restart does not reopen the TOCTOU window
/// between validation and rebind.
async fn reload_https_server<S>(
    reload_handle: &ReloadHandle,
    tls_watch: &tls_reload::TlsWatch,
    web_controller: &mut Option<WebController>,
    schema: &S,
    web_addr: std::net::SocketAddr,
    web_shutdown_timeout: Duration,
) where
    S: async_graphql::Executor + Clone,
{
    let outcome = reload_handle.reload();
    let current = tls_reload::get_current_tls_material(tls_watch);

    if outcome != tls_reload::ReloadOutcome::Updated && web_controller.is_some() {
        // A live server is already serving this exact material — either
        // validation failed (common plumbing preserved the previous
        // material) or the reread matched byte-for-byte. Leave the
        // running server untouched.
        info!("HTTPS reload: no TLS material changes detected, keeping current server");
        return;
    }

    if web_controller.is_some() {
        info!("HTTPS reload: initiating graceful shutdown of existing GraphQL server");
        if let Some(controller) = web_controller.take()
            && let Err(e) = controller.shutdown().await
        {
            warn!("HTTPS reload: graceful shutdown reported error: {e}");
        }
        info!("HTTPS reload: shutdown complete, starting new GraphQL server");
    } else {
        // No live server to preserve — a prior startup or restart
        // failed. Retry bind/start against the current material even
        // when the bytes are unchanged so transient failures are
        // recoverable on the next reload trigger.
        info!("HTTPS reload: no live HTTPS server; attempting startup with current TLS material");
    }

    match web::serve(
        schema.clone(),
        web_addr,
        Arc::clone(&current.certs),
        web_shutdown_timeout,
    )
    .await
    {
        Ok(controller) => {
            info!("HTTPS reload: new GraphQL server started");
            *web_controller = Some(controller);
        }
        Err(e) => {
            error!("HTTPS reload: failed to start new GraphQL server: {e:#}");
        }
    }
}

/// Drains the per-generation top-level tracker for one shutdown arm, and says
/// whether it had to recover from a poisoned tracker lock.
///
/// The wrapper decides nothing about waiting. [`drain_with_report`] has closed
/// the tracker, cancelled it, and waited until it was observed empty by the
/// time an error reaches here, so a returned [`LockPoisonedError`] records how
/// the drain got there rather than saying the drain was skipped: nothing after
/// this point runs underneath a live tracked task. What is left is to report
/// it and to hand the caller a value it has to look at, because a generation
/// that recovered that way must not end as a silent success.
///
/// `report_interval` is the configured drain reporting cadence, resolved once
/// where the generation starts. It paces what the drain says while it waits,
/// nothing about how long it waits.
///
/// [`LockPoisonedError`]: cancellation::LockPoisonedError
async fn drain_top_level_tracker(
    tracker: &TaskTracker,
    report_interval: Duration,
) -> GenerationHealth {
    if let Err(e) = drain_with_report(tracker, report_interval, TOP_LEVEL_DRAIN_LABEL).await {
        error!("shutdown drain could not read the top-level tracker: {e}");
        return GenerationHealth::Degraded;
    }
    GenerationHealth::Clean
}

/// Drains the web-owned PCAP reaper tracker as the final step of web shutdown,
/// before the top-level tracker is cancelled and drained.
///
/// Waiting here is what turns the PCAP endpoint's "kill *and* await" contract
/// into an ordering guarantee: a request cut off by the web graceful-shutdown
/// timeout registers its `tcpdump` child's kill-and-reap on this tracker, and
/// draining it now makes that reaping complete before subsystem cancellation
/// begins rather than racing it as detached work. The reaper ignores its
/// cancellation token — `drain_with_report` cancels the tracker's children, but
/// a `SIGKILL` followed by `wait()` must not be abandoned mid-reap — so the
/// drain waits for the reap itself, bounded only by how long the kernel takes to
/// reap a `SIGKILL`ed child.
///
/// A poisoned lock is not waved through here either, for the same reason the
/// reaping is waited on at all: those `tcpdump` children have to be reaped
/// before the process exits. [`drain_with_report`] has already waited until
/// this tracker was observed empty by the time an error reaches here, so what
/// is reported is how the drain got there — and, as at the top level, it is
/// handed back as a value the caller has to look at rather than a log line it
/// may not read.
///
/// `report_interval` is the same configured cadence the top-level drain takes:
/// one process-wide rhythm, so a shutdown that is waiting sounds the same
/// whichever tracker it is waiting on.
async fn drain_web_reaper_tracker(
    tracker: &TaskTracker,
    report_interval: Duration,
) -> GenerationHealth {
    if let Err(e) = drain_with_report(tracker, report_interval, WEB_REAPER_DRAIN_LABEL).await {
        error!("shutdown drain could not read the web PCAP reaper tracker: {e}");
        return GenerationHealth::Degraded;
    }
    GenerationHealth::Clean
}

#[cfg(test)]
mod tests {
    use std::{
        io::Write,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
            mpsc::{Receiver as BlockingReceiver, SyncSender},
        },
        time::Duration,
    };

    use regex::Regex;
    use tokio::{sync::oneshot, time::sleep};
    use tracing::metadata::LevelFilter;
    use tracing::subscriber::DefaultGuard;
    use tracing_subscriber::{
        EnvFilter, Layer, fmt, fmt::MakeWriter, prelude::__tracing_subscriber_SubscriberExt,
    };

    use super::*;

    /// Upper bound on how long a drain loop may take to finish once its tasks
    /// have been released. Also virtual time: a loop that fails to make
    /// progress cannot hang the test, it fails it.
    const DRAIN_LOOP_TIMEOUT: Duration = Duration::from_mins(10);

    /// The drain reporting cadence these tests hand to the shutdown path,
    /// standing in for the one a generation resolves from its settings. No
    /// test here waits a round out, so the value only has to be non-zero.
    const TEST_DRAIN_REPORT_INTERVAL: Duration = Duration::from_secs(5);

    /// Upper bound on either side of a [`RecordGate`] handover.
    ///
    /// The two threads hand control across a pair of one-slot channels, so
    /// this is what keeps a handover that never comes a failure rather than a
    /// hang. It is a bound, not a wait: neither side reaches it when the
    /// handover works.
    const GATE_TIMEOUT: Duration = Duration::from_mins(1);

    /// Parks the capturing writer on the first record carrying `marker`, until
    /// another thread releases it.
    ///
    /// A record is written from inside whatever produced it, so a gate here is
    /// somewhere to stand in the middle of a code path that offers no other
    /// seam: the producer is held at its own logging statement, and whatever
    /// the releasing thread does meanwhile is in place by the time the
    /// producer resumes.
    ///
    /// Only the first matching record is held. The producer carries on logging
    /// after the handover, and a gate that closed again would have no releaser
    /// left to open it.
    struct RecordGate {
        /// The text identifying the record to park on.
        marker: &'static str,
        /// Signalled when that record reaches the writer.
        reached: SyncSender<()>,
        /// Awaited until the releasing thread has done its work.
        ///
        /// A `Receiver` is neither `Sync` nor `Clone` and a gate shared by a
        /// `MakeWriter` has to be both, so the one receiver sits behind a lock
        /// rather than being copied. Nothing contends for it: exactly one
        /// write ever takes it.
        released: Mutex<BlockingReceiver<()>>,
        /// Whether the gate has already been crossed.
        crossed: AtomicBool,
    }

    impl RecordGate {
        /// Holds the caller on the first record carrying the marker, and lets
        /// every other record straight through.
        fn cross(&self, record: &[u8]) {
            let is_marked =
                std::str::from_utf8(record).is_ok_and(|record| record.contains(self.marker));
            if is_marked && !self.crossed.swap(true, Ordering::SeqCst) {
                self.reached
                    .send(())
                    .expect("the releasing thread should still be waiting for the record");
                self.released
                    .lock()
                    .expect("lock")
                    .recv_timeout(GATE_TIMEOUT)
                    .expect("the releasing thread should have released the record");
            }
        }
    }

    /// The writer every log-capturing subscriber in these tests writes
    /// through.
    ///
    /// A test that only reads the buffer afterwards leaves `gate` unset; one
    /// that needs to act while a particular record is being written puts a
    /// [`RecordGate`] there.
    struct CaptureBuf {
        buf: Arc<Mutex<Vec<u8>>>,
        gate: Option<Arc<RecordGate>>,
    }

    impl CaptureBuf {
        /// A writer that only captures.
        fn new(buf: &Arc<Mutex<Vec<u8>>>) -> Self {
            Self {
                buf: Arc::clone(buf),
                gate: None,
            }
        }
    }

    impl Write for CaptureBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if let Some(gate) = &self.gate {
                gate.cross(buf);
            }
            self.buf.lock().expect("lock").write(buf)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for CaptureBuf {
        type Writer = CaptureBuf;

        fn make_writer(&'a self) -> CaptureBuf {
            CaptureBuf {
                buf: Arc::clone(&self.buf),
                gate: self.gate.clone(),
            }
        }
    }

    #[test]
    fn stdout_fmt_layer_excludes_line_numbers() {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let writer = CaptureBuf::new(&buf);

        let layer = fmt::Layer::default()
            .with_ansi(false)
            .with_writer(writer)
            .with_filter(
                EnvFilter::builder()
                    .with_default_directive(LevelFilter::INFO.into())
                    .from_env_lossy(),
            );

        let subscriber = tracing_subscriber::Registry::default().with(layer);

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("test log message");
        });

        let output = String::from_utf8(buf.lock().expect("lock").clone()).expect("utf8 output");
        let re = Regex::new(r"\w+\.rs:\d+").expect("valid regex");
        assert!(
            !re.is_match(&output),
            "stdout should not include file:line numbers, got: {output}"
        );
    }

    #[test]
    fn install_tls_policy_refuses_a_second_provider() {
        crate::test_bootroot::init_crypto();
        let error = install_tls_policy().expect_err("a provider is already installed");
        assert_eq!(
            format!("{error:?}"),
            "a process-wide TLS crypto provider is already installed"
        );
    }

    mod reload_https_server_tests {
        use std::{
            fs,
            net::{Ipv4Addr, SocketAddr},
            sync::Once,
            time::Duration,
        };

        use async_graphql::{EmptyMutation, EmptySubscription, Object, Schema};
        use tempfile::tempdir;
        use tokio::time::sleep;

        use super::*;
        use crate::tls_reload::{CertPaths, ReloadHandle, load_tls_material};

        static INSTALL_PROVIDER: Once = Once::new();

        fn install_crypto_provider() {
            INSTALL_PROVIDER.call_once(|| {
                let _ = crate::server::server_crypto_provider().install_default();
            });
        }

        struct Query;

        #[Object]
        impl Query {
            async fn hello(&self) -> &'static str {
                "world"
            }
        }

        fn test_schema() -> Schema<Query, EmptyMutation, EmptySubscription> {
            Schema::build(Query, EmptyMutation, EmptySubscription).finish()
        }

        fn free_addr() -> SocketAddr {
            let listener =
                std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve port");
            listener.local_addr().expect("local addr")
        }

        fn write_pki(dir: &std::path::Path) -> (String, String, String) {
            let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()])
                .expect("generate self-signed cert");
            let cert_path = dir.join("cert.pem");
            let key_path = dir.join("key.pem");
            let ca_path = dir.join("ca.pem");
            fs::write(&cert_path, ck.cert.pem().as_bytes()).expect("write cert");
            fs::write(&key_path, ck.signing_key.serialize_pem().as_bytes()).expect("write key");
            fs::write(&ca_path, ck.cert.pem().as_bytes()).expect("write ca");
            (
                cert_path.to_str().expect("cert path").to_string(),
                key_path.to_str().expect("key path").to_string(),
                ca_path.to_str().expect("ca path").to_string(),
            )
        }

        fn rewrite_pki(cert_path: &str, key_path: &str, ca_path: &str) {
            let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()])
                .expect("generate replacement cert");
            fs::write(cert_path, ck.cert.pem().as_bytes()).expect("write cert");
            fs::write(key_path, ck.signing_key.serialize_pem().as_bytes()).expect("write key");
            fs::write(ca_path, ck.cert.pem().as_bytes()).expect("write ca");
        }

        fn setup(
            dir: &std::path::Path,
        ) -> (ReloadHandle, tls_reload::TlsWatch, String, String, String) {
            install_crypto_provider();
            let (cert_path, key_path, ca_path) = write_pki(dir);
            let paths = CertPaths {
                cert_path: cert_path.clone(),
                key_path: key_path.clone(),
                ca_certs_paths: vec![ca_path.clone()],
            };
            let loaded = load_tls_material(&paths).expect("initial load");
            let initial = Arc::new(loaded);
            let (handle, watch) = ReloadHandle::new(paths, initial);
            (handle, watch, cert_path, key_path, ca_path)
        }

        /// Builds an mTLS-capable reqwest client that presents the given
        /// client cert/key and trusts only the given CA bytes.
        ///
        /// Visible to the sibling test module too: the reload handoff drive
        /// needs the same client identity to reach a generation's own HTTPS
        /// server.
        pub(super) fn build_mtls_client(
            cert_pem: &[u8],
            key_pem: &[u8],
            ca_pem: &[u8],
        ) -> reqwest::Client {
            let identity =
                reqwest::Identity::from_pem(&[cert_pem, key_pem].concat()).expect("identity");
            let ca = reqwest::Certificate::from_pem(ca_pem).expect("ca cert");
            reqwest::Client::builder()
                .identity(identity)
                .add_root_certificate(ca)
                .tls_sni(false)
                .danger_accept_invalid_hostnames(true)
                .timeout(Duration::from_secs(5))
                .build()
                .expect("build mTLS client")
        }

        async fn hello_query(
            client: &reqwest::Client,
            addr: SocketAddr,
        ) -> Result<String, reqwest::Error> {
            let url = format!("https://{addr}/graphql");
            let resp = client
                .post(&url)
                .header("Content-Type", "application/json")
                .body(r#"{"query":"{ hello }"}"#)
                .send()
                .await?;
            resp.error_for_status()?.text().await
        }

        #[tokio::test]
        async fn reload_restarts_server_and_old_trust_is_rejected() {
            // Exercises the full acceptance path: after reload, the
            // restarted HTTPS server must present the new server
            // certificate (verifiable by a client trusting only the new
            // CA) and must reject clients presenting certs signed under
            // the old trust path.
            let dir = tempdir().expect("tempdir");
            let (reload_handle, tls_watch, cert_path, key_path, ca_path) = setup(dir.path());

            let initial = tls_reload::get_current_tls_material(&tls_watch);
            let initial_cert = initial.cert_pem.clone();
            let initial_key = initial.key_pem.clone();
            let initial_ca = initial.ca_pem.clone();

            let addr = free_addr();
            let schema = test_schema();
            let initial_controller = web::serve(
                schema.clone(),
                addr,
                Arc::clone(&initial.certs),
                Duration::from_secs(30),
            )
            .await
            .expect("initial serve");
            let mut web_controller = Some(initial_controller);

            // Sanity check: the initial client can talk to the initial
            // server before any reload.
            sleep(Duration::from_millis(50)).await;
            let old_client = build_mtls_client(&initial_cert, &initial_key, &initial_ca);
            hello_query(&old_client, addr)
                .await
                .expect("pre-reload handshake with old client should succeed");

            // Rotate the on-disk PKI and drive a full reload.
            rewrite_pki(&cert_path, &key_path, &ca_path);
            reload_https_server(
                &reload_handle,
                &tls_watch,
                &mut web_controller,
                &schema,
                addr,
                Duration::from_secs(30),
            )
            .await;
            assert!(
                web_controller.is_some(),
                "a new web controller should be installed after reload"
            );

            let updated = tls_reload::get_current_tls_material(&tls_watch);
            assert_ne!(
                initial_cert, updated.cert_pem,
                "reload should have updated the server cert"
            );
            assert_ne!(
                initial_ca, updated.ca_pem,
                "reload should have updated the trusted CA bundle"
            );

            sleep(Duration::from_millis(50)).await;

            // A client that trusts only the NEW CA and presents the NEW
            // client cert must successfully complete mTLS against the
            // restarted server, proving the server presents the new
            // certificate.
            let new_client =
                build_mtls_client(&updated.cert_pem, &updated.key_pem, &updated.ca_pem);
            hello_query(&new_client, addr)
                .await
                .expect("post-reload handshake with new client should succeed");

            // A client presenting the OLD client cert (signed by the
            // old, now-unused CA) must be rejected by the new server
            // because the old trust path is no longer accepted.
            let stale_client = build_mtls_client(&initial_cert, &initial_key, &updated.ca_pem);
            assert!(
                hello_query(&stale_client, addr).await.is_err(),
                "post-reload handshake with old client cert must be rejected"
            );

            shutdown_web(web_controller.take()).await;
        }

        /// A reload rebuilds the GraphQL TLS configuration under the same
        /// policy: an X25519-only client is still refused and logged, and a
        /// client on the process default negotiates X25519MLKEM768 and sees
        /// the new server certificate.
        #[tokio::test]
        async fn reload_keeps_graphql_server_hybrid_only() {
            use crate::test_bootroot::{
                assert_tls_refused_with_one_warning, capture_logs, tls_handshake,
                x25519_only_tls_client,
            };

            let (logs, _guard) = capture_logs();
            let dir = tempdir().expect("tempdir");
            let (reload_handle, tls_watch, cert_path, key_path, ca_path) = setup(dir.path());

            let initial = tls_reload::get_current_tls_material(&tls_watch);
            let addr = free_addr();
            let schema = test_schema();
            let mut web_controller = Some(
                web::serve(
                    schema.clone(),
                    addr,
                    Arc::clone(&initial.certs),
                    Duration::from_secs(30),
                )
                .await
                .expect("initial serve"),
            );

            rewrite_pki(&cert_path, &key_path, &ca_path);
            reload_https_server(
                &reload_handle,
                &tls_watch,
                &mut web_controller,
                &schema,
                addr,
                Duration::from_secs(30),
            )
            .await;
            assert!(
                web_controller.is_some(),
                "a new web controller should be installed after reload"
            );
            let updated = tls_reload::get_current_tls_material(&tls_watch);
            assert_ne!(
                initial.cert_pem, updated.cert_pem,
                "reload should have updated the server cert"
            );

            assert_tls_refused_with_one_warning(
                addr,
                x25519_only_tls_client(),
                &updated.certs,
                &logs,
                "NoKxGroupsInCommon",
            )
            .await;

            let builder = rustls::ClientConfig::builder_with_provider(
                rustls::crypto::CryptoProvider::get_default()
                    .expect("process crypto provider")
                    .clone(),
            )
            .with_safe_default_protocol_versions()
            .expect("client protocol versions");
            let (_, accepted) = tls_handshake(addr, builder, &updated.certs).await;
            let conn = accepted.expect("a default client should complete its handshake");
            let session = conn.get_ref().1;
            assert_eq!(
                session
                    .negotiated_key_exchange_group()
                    .map(rustls::crypto::SupportedKxGroup::name),
                Some(rustls::NamedGroup::X25519MLKEM768),
            );
            assert_eq!(
                session.peer_certificates().and_then(<[_]>::first),
                updated.certs.certs.first(),
                "the reloaded server should present the new certificate"
            );

            drop(conn);
            shutdown_web(web_controller.take()).await;
        }

        #[tokio::test]
        async fn reload_preserves_controller_on_validation_failure() {
            let dir = tempdir().expect("tempdir");
            let (reload_handle, tls_watch, cert_path, _key_path, _ca_path) = setup(dir.path());

            let addr = free_addr();
            let schema = test_schema();
            let initial = tls_reload::get_current_tls_material(&tls_watch);
            let initial_cert = initial.cert_pem.clone();
            let initial_key = initial.key_pem.clone();
            let initial_ca = initial.ca_pem.clone();
            let initial_material_ptr = Arc::as_ptr(&initial);
            let initial_controller = web::serve(
                schema.clone(),
                addr,
                Arc::clone(&initial.certs),
                Duration::from_secs(30),
            )
            .await
            .expect("initial serve");
            let mut web_controller = Some(initial_controller);

            // Sanity check: the live server serves with the old
            // material before the failing reload.
            sleep(Duration::from_millis(50)).await;
            let client = build_mtls_client(&initial_cert, &initial_key, &initial_ca);
            hello_query(&client, addr)
                .await
                .expect("pre-reload handshake with old material should succeed");

            // Corrupt the cert file so validation fails during reload.
            fs::write(&cert_path, b"not a cert").expect("corrupt cert");

            reload_https_server(
                &reload_handle,
                &tls_watch,
                &mut web_controller,
                &schema,
                addr,
                Duration::from_secs(30),
            )
            .await;

            let current = tls_reload::get_current_tls_material(&tls_watch);
            assert_eq!(
                initial_material_ptr,
                Arc::as_ptr(&current),
                "pre-stop validation failure must preserve previous TLS material"
            );
            assert!(
                web_controller.is_some(),
                "validation failure must not take the existing web controller"
            );

            // The acceptance guarantee: after a pre-stop validation
            // failure the existing HTTPS server must still serve the
            // old TLS material over a real mTLS handshake.
            hello_query(&client, addr)
                .await
                .expect("post-validation-failure handshake should still succeed on old server");

            shutdown_web(web_controller.take()).await;
        }

        #[tokio::test]
        async fn reload_retries_startup_when_no_live_controller() {
            // If a prior startup failed and no live web controller
            // exists, a follow-up reload trigger must retry `web::serve`
            // against the current TLS material even when the bytes are
            // byte-for-byte unchanged. Otherwise a transient bind
            // failure would be locked in until the cert/key/CA bytes
            // change again.
            let dir = tempdir().expect("tempdir");
            let (reload_handle, tls_watch, _cert_path, _key_path, _ca_path) = setup(dir.path());

            let addr = free_addr();
            let schema = test_schema();

            // Simulate the prior-startup-failed state: no live
            // controller, material unchanged on disk.
            let mut web_controller: Option<WebController> = None;

            reload_https_server(
                &reload_handle,
                &tls_watch,
                &mut web_controller,
                &schema,
                addr,
                Duration::from_secs(30),
            )
            .await;

            assert!(
                web_controller.is_some(),
                "reload with no live controller must retry startup even when material is unchanged"
            );

            // Prove the retried server actually serves.
            let tls = tls_reload::get_current_tls_material(&tls_watch);
            sleep(Duration::from_millis(50)).await;
            let client = build_mtls_client(&tls.cert_pem, &tls.key_pem, &tls.ca_pem);
            hello_query(&client, addr)
                .await
                .expect("post-retry handshake should succeed on the newly started server");

            shutdown_web(web_controller.take()).await;
        }

        #[tokio::test]
        async fn reload_is_noop_when_material_unchanged() {
            // A successful reread whose bytes are identical to the
            // current TLS state must not restart the HTTPS server. The
            // reload plumbing should swallow the no-op and leave the
            // live controller untouched.
            let dir = tempdir().expect("tempdir");
            let (reload_handle, tls_watch, _cert_path, _key_path, _ca_path) = setup(dir.path());

            let addr = free_addr();
            let schema = test_schema();
            let initial = tls_reload::get_current_tls_material(&tls_watch);
            let initial_material_ptr = Arc::as_ptr(&initial);
            let initial_controller = web::serve(
                schema.clone(),
                addr,
                Arc::clone(&initial.certs),
                Duration::from_secs(30),
            )
            .await
            .expect("initial serve");
            let mut web_controller = Some(initial_controller);

            // Sanity check: the server is serving before reload.
            sleep(Duration::from_millis(50)).await;
            let client = build_mtls_client(&initial.cert_pem, &initial.key_pem, &initial.ca_pem);
            hello_query(&client, addr)
                .await
                .expect("pre-reload handshake should succeed");

            // Drive a reload with no on-disk changes. The watch should
            // keep the same Arc, and the controller must be preserved.
            reload_https_server(
                &reload_handle,
                &tls_watch,
                &mut web_controller,
                &schema,
                addr,
                Duration::from_secs(30),
            )
            .await;

            let current = tls_reload::get_current_tls_material(&tls_watch);
            assert_eq!(
                initial_material_ptr,
                Arc::as_ptr(&current),
                "unchanged material must not publish a new TLS state"
            );
            assert!(
                web_controller.is_some(),
                "unchanged material must not restart the HTTPS server"
            );

            // Confirm the same live server is still serving after the
            // no-op reload.
            hello_query(&client, addr)
                .await
                .expect("post-no-op handshake should still succeed");

            shutdown_web(web_controller.take()).await;
        }

        #[tokio::test]
        async fn reload_drops_controller_when_restart_fails() {
            // Exercise the real "stop a live server, then fail to
            // rebind" branch: a live controller is handed to
            // reload_https_server, the reload is driven with
            // successfully validated new material, and the bind step
            // fails because the target address is occupied. The
            // function is expected to still tear down the live
            // controller and surface the failure by leaving the
            // controller slot unset — the same policy as an initial
            // startup failure.
            let dir = tempdir().expect("tempdir");
            let (reload_handle, tls_watch, cert_path, key_path, ca_path) = setup(dir.path());

            let live_addr = free_addr();
            let schema = test_schema();
            let initial = tls_reload::get_current_tls_material(&tls_watch);
            let initial_cert = initial.cert_pem.clone();
            let initial_key = initial.key_pem.clone();
            let initial_ca = initial.ca_pem.clone();

            let live_controller = web::serve(
                schema.clone(),
                live_addr,
                Arc::clone(&initial.certs),
                Duration::from_secs(30),
            )
            .await
            .expect("initial serve");
            let mut web_controller = Some(live_controller);

            // Prove the live server is accepting connections.
            sleep(Duration::from_millis(50)).await;
            let live_client = build_mtls_client(&initial_cert, &initial_key, &initial_ca);
            hello_query(&live_client, live_addr)
                .await
                .expect("pre-reload handshake with live server should succeed");

            // Occupy a separate address so the post-stop bind attempt
            // fails during reload. We point reload at this busy address
            // to force the bind/start step inside reload_https_server
            // to fail after the live controller has already been
            // gracefully shut down.
            let blocker = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("reserve busy port");
            let busy_addr = blocker.local_addr().expect("busy addr");

            // Update on-disk PKI so reload validation succeeds and the
            // only thing that fails is the bind step.
            rewrite_pki(&cert_path, &key_path, &ca_path);

            reload_https_server(
                &reload_handle,
                &tls_watch,
                &mut web_controller,
                &schema,
                busy_addr,
                Duration::from_secs(30),
            )
            .await;

            assert!(
                web_controller.is_none(),
                "post-stop bind failure should leave web controller unset"
            );

            // The previously live controller should have been shut down
            // as part of reload. Re-binding on the live address must
            // therefore succeed, confirming the old listener released
            // the port before bind failure was surfaced.
            let probe = tokio::net::TcpListener::bind(live_addr)
                .await
                .expect("live addr should be rebindable after reload shutdown");
            drop(probe);
            drop(blocker);
        }
    }

    /// Installs a log-capturing subscriber for the current thread and returns
    /// the buffer it writes into.
    ///
    /// The drain-loop tests run on a current-thread runtime, so the tasks they
    /// spawn are polled on this same thread and their events land in this
    /// buffer.
    fn capture_logs() -> (Arc<Mutex<Vec<u8>>>, DefaultGuard) {
        capture_logs_gated(None)
    }

    /// Installs that same subscriber over a writer the given gate holds, so a
    /// test can stand in the middle of the path that logs.
    ///
    /// The format is what the assertions read — fields rather than prose, and
    /// no timestamp or target in front of them — so the two entry points share
    /// one builder rather than each carrying a copy to drift from. Both go on
    /// top of the dispatcher `hold_callsite_interest_open` keeps registered, so
    /// that a parallel test cannot cache one of the callsites asserted on here
    /// off for the whole process.
    fn capture_logs_gated(gate: Option<Arc<RecordGate>>) -> (Arc<Mutex<Vec<u8>>>, DefaultGuard) {
        crate::cancellation::hold_callsite_interest_open();
        let buf = Arc::new(Mutex::new(Vec::new()));
        let subscriber = fmt::fmt()
            .with_ansi(false)
            .without_time()
            .with_target(false)
            .with_writer(CaptureBuf {
                buf: Arc::clone(&buf),
                gate,
            })
            .finish();
        (buf, tracing::subscriber::set_default(subscriber))
    }

    fn captured(buf: &Arc<Mutex<Vec<u8>>>) -> String {
        String::from_utf8(buf.lock().expect("lock").clone()).expect("utf8 log output")
    }

    thread_local! {
        /// Whether the panic hook reports to this thread's subscriber.
        static REPORT_PANICS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Holds panic reporting open on the thread that asked for it.
    struct PanicReports;

    impl Drop for PanicReports {
        fn drop(&mut self) {
            REPORT_PANICS.with(|on| on.set(false));
        }
    }

    /// Routes panics raised on this thread into the captured log, for as long
    /// as the returned guard is held.
    ///
    /// Rust's panic hook writes to stderr, which no assertion here reads, and
    /// a task the generation only keeps a dropped handle of can panic without
    /// leaving anything in the log at all. Reporting the panic through
    /// `tracing` is what puts it where a test asserting that a shutdown
    /// carried no panic can actually see it.
    ///
    /// The hook is installed once for the process and never taken back off:
    /// [`std::panic::set_hook`] is global, and a test that restored the
    /// previous hook on its way out could drop one a parallel test had
    /// installed in the meantime. What is scoped is the reporting. The hook
    /// forwards to the previous one either way and logs only on a thread that
    /// asked it to, which lines up with the capturing subscriber — that is
    /// thread-local too — so a panic reported here reaches the buffer of the
    /// test standing on this thread and a parallel test's panics stay out of
    /// it.
    ///
    /// Threads are what this covers, not the process: a panic on a blocking or
    /// database thread is raised somewhere that never opted in, and goes to
    /// stderr alone.
    fn report_panics_to_logs() -> PanicReports {
        static HOOK: std::sync::Once = std::sync::Once::new();
        HOOK.call_once(|| {
            let previous = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                // Cleared across the report, so that a panic raised by the
                // reporting itself cannot re-enter this hook without end.
                if REPORT_PANICS.with(|on| on.replace(false)) {
                    let payload = info.payload();
                    let message = payload
                        .downcast_ref::<&str>()
                        .copied()
                        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                        .unwrap_or("a payload that is not a string");
                    let location = info
                        .location()
                        .map_or_else(|| "an unknown location".to_string(), ToString::to_string);
                    // Not a `message` field: `tracing` reserves that name for
                    // the record's own text, which is the needle to search for.
                    error!(location = %location, panic = message, "panicked at");
                    REPORT_PANICS.with(|on| on.set(true));
                }
                previous(info);
            }));
        });
        REPORT_PANICS.with(|on| on.set(true));
        PanicReports
    }

    /// A task that panics where only its join handle would have seen it is
    /// reported to the captured log.
    ///
    /// What [`report_panics_to_logs`] exists for is the assertion that a
    /// window carried no panic, and a search that could never match would pass
    /// that assertion for the wrong reason. So the reporting is checked here
    /// rather than assumed wherever it is relied on.
    #[tokio::test]
    async fn a_panicking_task_is_reported_to_the_captured_log() {
        let (logs, _guard) = capture_logs();
        let _panic_reports = report_panics_to_logs();

        let joined = tokio::spawn(async { panic!("a task that could not go on") }).await;

        assert!(
            joined.is_err_and(|e| e.is_panic()),
            "the spawned task should have panicked"
        );
        let output = captured(&logs);
        assert!(
            output.contains("panicked at"),
            "the panic should have reached the log, got: {output}"
        );
        assert!(
            output.contains("a task that could not go on"),
            "the report should carry the panic's own message, got: {output}"
        );
    }

    fn in_progress_job(target: &str, requested_at: i64) -> storage::CustomerDataDeletion {
        storage::CustomerDataDeletion {
            service_fqdn_list: vec![target.to_string()],
            requested_at,
            status: storage::CustomerDataDeletionStatus::InProgress,
            completed_at: None,
            error: None,
            periodic_time_series_ids: Vec::new(),
        }
    }

    fn recovery_state(
        database: &storage::Database,
    ) -> (
        IngestSensors,
        RunTimeIngestSensors,
        PcapSensors,
        StreamDirectChannels,
    ) {
        (
            new_ingest_sensors(database),
            new_runtime_ingest_sensors(),
            new_pcap_sensors(),
            new_stream_direct_channels(),
        )
    }

    async fn recover_with_state(
        database: &storage::Database,
        tracker: &TaskTracker,
        coordination: &Arc<CustomerDeletionCoordinator>,
        state: &(
            IngestSensors,
            RunTimeIngestSensors,
            PcapSensors,
            StreamDirectChannels,
        ),
        peer_notify: Option<Arc<Notify>>,
    ) -> Result<()> {
        let endpoint_flows = Arc::new(endpoint::EndpointFlows::new(database.clone()));
        recover_inprogress_deletions(
            database,
            tracker,
            coordination,
            &endpoint_flows,
            &state.0,
            &state.1,
            &state.2,
            &state.3,
            peer_notify,
        )
        .await
    }

    /// An `InProgress` job interrupted by a restart resumes with the
    /// endpoint IDs stored with it, and deletes those endpoints' records,
    /// stream states and loss records.
    #[tokio::test]
    async fn recovery_deletes_the_endpoints_stored_with_the_job() {
        use uuid::Uuid;

        use crate::storage::endpoint::{EndpointBatch, EndpointChange, LossReason, StoredStream};

        const CUSTOMER_ID: u32 = 43;
        let deleted = Uuid::from_u128(0xde1);
        let kept = Uuid::from_u128(0xde2);
        let entry_id = Uuid::from_u128(0xe1);
        let dir = tempfile::tempdir().expect("tempdir");
        let record_key = |id: Uuid| {
            let mut key = id.to_string().into_bytes();
            key.push(0);
            key.extend_from_slice(&1_i64.to_be_bytes());
            key
        };
        {
            let database = storage::Database::open(dir.path(), &storage::DbOptions::default())
                .expect("open database");
            for id in [deleted, kept] {
                database
                    .put_cf_for_test("process create", &record_key(id), b"record")
                    .expect("seed a record");
                database
                    .write_endpoint_batch(EndpointBatch {
                        entry_id,
                        received_ns: 1,
                        changes: vec![
                            EndpointChange::SetStream {
                                endpoint_id: id,
                                stream: Uuid::from_u128(5),
                                state: StoredStream {
                                    a: 1,
                                    last_stored: None,
                                    closed_at_ns: None,
                                },
                            },
                            EndpointChange::Loss {
                                endpoint_id: id,
                                stream: Uuid::from_u128(5),
                                from: 1,
                                to: 1,
                                reason: LossReason::Dropped,
                                detail: String::new(),
                            },
                        ],
                        received_from: vec![id],
                    })
                    .expect("seed the endpoint's history");
            }
            database
                .block_endpoints(&[deleted], 1)
                .expect("blocked before the job was written");
            database
                .put_endpoint_deletion_job(CUSTOMER_ID, &[deleted])
                .expect("seed the job's endpoint ids");
            let mut job = in_progress_job("piglet.recovery.example.test", 1);
            job.service_fqdn_list.clear();
            database
                .customer_deletion_job_store()
                .expect("open job store")
                .create(CUSTOMER_ID, &job)
                .expect("seed interrupted job");
            database.shutdown().expect("shut down");
        }

        let database = storage::Database::open(dir.path(), &storage::DbOptions::default())
            .expect("reopen database");
        let state = recovery_state(&database);
        recover_with_state(
            &database,
            &TaskTracker::new(),
            &Arc::new(CustomerDeletionCoordinator::new()),
            &state,
            None,
        )
        .await
        .expect("recover interrupted deletion");

        let recovered = database
            .customer_deletion_job_store()
            .expect("open job store")
            .get(CUSTOMER_ID)
            .expect("read recovered job")
            .expect("job remains recorded");
        assert_eq!(
            recovered.status,
            storage::CustomerDataDeletionStatus::Succeeded
        );
        let present = |id| {
            database
                .get_cf_for_test("process create", &record_key(id))
                .expect("read a record")
                .is_some()
        };
        assert!(!present(deleted));
        assert!(present(kept));
        assert!(!database.holds_endpoint_data(&[deleted]).expect("read"));
        assert!(database.holds_endpoint_data(&[kept]).expect("read"));
        assert!(database.is_endpoint_blocked(deleted).expect("read"));
    }

    /// A job interrupted by a restart resumes with the names and periods
    /// stored with it, except that a period without an end then ends when the
    /// deletion was requested: what a later owner of the name stored since
    /// stays. Running it once more changes nothing.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn recovery_deletes_by_the_periods_stored_with_the_job() {
        use crate::{
            datetime::DateTime,
            storage::sensor_periods::{DeletionPeriod, SensorDeletionPeriods},
        };

        const CUSTOMER_ID: u32 = 45;
        const REQUESTED_AT: i64 = 1_000;
        let whole = "piglet.whole.example.test";
        let ended = "piglet.ended.example.test";
        let going_on = "piglet.goingon.example.test";
        let after = "piglet.after.example.test";
        let times = [-5, 10, 20, REQUESTED_AT - 1, REQUESTED_AT, REQUESTED_AT + 1];
        let record_key =
            |sensor: &str, time: i64| [sensor.as_bytes(), &[0], &time.to_be_bytes()].concat();
        let period = |start, end| DeletionPeriod { start, end };
        let periods = [
            SensorDeletionPeriods::new(
                ended.to_string(),
                vec![period(i64::MIN, Some(0)), period(20, Some(21))],
            ),
            SensorDeletionPeriods::new(
                going_on.to_string(),
                vec![period(-5, Some(-4)), period(20, None)],
            ),
            // Starts after the request, so nothing of it is left to delete.
            SensorDeletionPeriods::new(after.to_string(), vec![period(REQUESTED_AT + 1, None)]),
        ];
        let dir = tempfile::tempdir().expect("tempdir");
        {
            let database = storage::Database::open(dir.path(), &storage::DbOptions::default())
                .expect("open database");
            for sensor in [whole, ended, going_on, after] {
                database
                    .sensors_store()
                    .expect("open sensor store")
                    .insert(sensor, DateTime::now())
                    .expect("register the sensor");
                for time in times {
                    database
                        .put_cf_for_test("conn", &record_key(sensor, time), b"record")
                        .expect("seed a record");
                }
            }
            database
                .set_sensor_deletion_periods(CUSTOMER_ID, &periods.to_vec().into())
                .expect("seed the job's periods");
            database
                .customer_deletion_job_store()
                .expect("open job store")
                .create(CUSTOMER_ID, &in_progress_job(whole, REQUESTED_AT))
                .expect("seed interrupted job");
            database.shutdown().expect("shut down");
        }

        let database = storage::Database::open(dir.path(), &storage::DbOptions::default())
            .expect("reopen database");
        for _ in 0..2 {
            let state = recovery_state(&database);
            // The name's next owner is connected already.
            state
                .1
                .write()
                .await
                .insert(going_on.to_string(), DateTime::now());
            let store = database.customer_deletion_job_store().expect("job store");
            let mut job = store.get(CUSTOMER_ID).expect("read").expect("the job");
            job.status = storage::CustomerDataDeletionStatus::InProgress;
            store.update(CUSTOMER_ID, &job).expect("interrupt it");

            recover_with_state(
                &database,
                &TaskTracker::new(),
                &Arc::new(CustomerDeletionCoordinator::new()),
                &state,
                None,
            )
            .await
            .expect("recover interrupted deletion");

            let recovered = store.get(CUSTOMER_ID).expect("read").expect("the job");
            assert_eq!(
                recovered.status,
                storage::CustomerDataDeletionStatus::Succeeded
            );
            assert_eq!(recovered.requested_at, REQUESTED_AT);
            assert_eq!(
                database
                    .sensor_deletion_periods(CUSTOMER_ID)
                    .expect("read the periods")
                    .requested(),
                periods,
                "the stored periods stay as requested"
            );
            let mut left = Vec::new();
            for (sensor, kept) in [
                (after, &times[..]),
                (
                    ended,
                    &[10, REQUESTED_AT - 1, REQUESTED_AT, REQUESTED_AT + 1],
                ),
                (going_on, &[10, REQUESTED_AT, REQUESTED_AT + 1]),
            ] {
                left.extend(kept.iter().map(|&time| record_key(sensor, time)));
            }
            left.sort_unstable();
            let stored: Vec<_> = database
                .entries_for_test("conn")
                .expect("read the records")
                .into_iter()
                .map(|(key, _)| key)
                .collect();
            assert_eq!(stored, left);
            assert_eq!(
                database
                    .sensors_store()
                    .expect("open sensor store")
                    .sensor_list(),
                [after, ended, going_on].map(String::from).into()
            );
            assert!(state.1.read().await.contains_key(going_on));
        }
    }

    #[tokio::test]
    async fn recovery_preserves_requested_at_and_uses_stored_targets() {
        const CUSTOMER_ID: u32 = 42;
        const REQUESTED_AT: i64 = 123_456;
        let target = "piglet.recovery.example.test";
        let dir = tempfile::tempdir().expect("tempdir");
        let database = storage::Database::open(dir.path(), &storage::DbOptions::default())
            .expect("open database");
        let mut event_key = target.as_bytes().to_vec();
        event_key.push(0);
        event_key.extend_from_slice(b"event");
        database
            .put_cf_for_test("conn", &event_key, b"customer event")
            .expect("seed customer event");
        database
            .customer_deletion_job_store()
            .expect("open job store")
            .create(CUSTOMER_ID, &in_progress_job(target, REQUESTED_AT))
            .expect("seed interrupted job");

        let state = recovery_state(&database);
        assert!(
            !state.0.read().await.contains(target),
            "the runtime sensor list must not supply the recovered target"
        );
        let tracker = TaskTracker::new();
        recover_with_state(
            &database,
            &tracker,
            &Arc::new(CustomerDeletionCoordinator::new()),
            &state,
            None,
        )
        .await
        .expect("recover interrupted deletion");

        let recovered = database
            .customer_deletion_job_store()
            .expect("open job store")
            .get(CUSTOMER_ID)
            .expect("read recovered job")
            .expect("job remains recorded");
        assert_eq!(
            recovered.status,
            storage::CustomerDataDeletionStatus::Succeeded
        );
        assert_eq!(recovered.requested_at, REQUESTED_AT);
        assert_eq!(recovered.service_fqdn_list, [target]);
        assert!(recovered.completed_at.is_some());
        assert!(recovered.error.is_none());
        assert_eq!(
            database
                .get_cf_for_test("conn", &event_key)
                .expect("read customer event"),
            None,
            "recovery must delete data for the persisted target"
        );
        assert_eq!(tracker.pending_count(), 0);
    }

    #[tokio::test]
    async fn recovery_deletes_stored_periodic_time_series_ids() {
        const CUSTOMER_ID: u32 = 44;
        let target = "piglet.series-recovery.example.test";
        let dir = tempfile::tempdir().expect("tempdir");
        let database = storage::Database::open(dir.path(), &storage::DbOptions::default())
            .expect("open database");
        let series_key = |id: &str| {
            let mut key = id.as_bytes().to_vec();
            key.push(0);
            key.extend_from_slice(&1_i64.to_be_bytes());
            key
        };
        for id in ["3", "30"] {
            database
                .put_cf_for_test("periodic time series", &series_key(id), b"series")
                .expect("seed periodic time series");
        }
        database
            .customer_deletion_job_store()
            .expect("open job store")
            .create(
                CUSTOMER_ID,
                &storage::CustomerDataDeletion {
                    periodic_time_series_ids: vec!["3".to_string()],
                    ..in_progress_job(target, 123)
                },
            )
            .expect("seed interrupted job");

        let tracker = TaskTracker::new();
        recover_with_state(
            &database,
            &tracker,
            &Arc::new(CustomerDeletionCoordinator::new()),
            &recovery_state(&database),
            None,
        )
        .await
        .expect("recover interrupted deletion");

        let recovered = database
            .customer_deletion_job_store()
            .expect("open job store")
            .get(CUSTOMER_ID)
            .expect("read recovered job")
            .expect("job remains recorded");
        assert_eq!(
            recovered.status,
            storage::CustomerDataDeletionStatus::Succeeded
        );
        assert_eq!(recovered.periodic_time_series_ids, ["3"]);
        assert_eq!(
            database
                .get_cf_for_test("periodic time series", &series_key("3"))
                .expect("read periodic time series"),
            None,
            "recovery must delete the series of the persisted ID"
        );
        assert!(
            database
                .get_cf_for_test("periodic time series", &series_key("30"))
                .expect("read periodic time series")
                .is_some()
        );
        assert_eq!(tracker.pending_count(), 0);
    }

    /// Verifies that startup recovery removes the recovered sensor from the
    /// shared runtime sensor set and signals the peer sensor-change notifier.
    ///
    /// No task is waiting on the notifier during recovery, so consuming the stored
    /// permit afterward confirms that recovery emitted the notification.
    #[tokio::test]
    async fn recovery_notifies_peer_sensor_change_after_runtime_cleanup() {
        const CUSTOMER_ID: u32 = 43;
        let target = "piglet.peer-recovery.example.test";
        let dir = tempfile::tempdir().expect("tempdir");
        let database = storage::Database::open(dir.path(), &storage::DbOptions::default())
            .expect("open database");
        database
            .sensors_store()
            .expect("open sensor store")
            .insert(target, crate::datetime::DateTime::now())
            .expect("seed persisted sensor");
        database
            .customer_deletion_job_store()
            .expect("open job store")
            .create(CUSTOMER_ID, &in_progress_job(target, 123))
            .expect("seed interrupted job");

        let state = recovery_state(&database);
        assert!(
            state.0.read().await.contains(target),
            "startup must initially restore the persisted sensor"
        );
        let tracker = TaskTracker::new();
        let peer_notify = Arc::new(Notify::new());

        recover_with_state(
            &database,
            &tracker,
            &Arc::new(CustomerDeletionCoordinator::new()),
            &state,
            Some(Arc::clone(&peer_notify)),
        )
        .await
        .expect("recover interrupted deletion");

        assert!(
            !state.0.read().await.contains(target),
            "notification must follow removal from the shared sensor snapshot"
        );
        tokio::time::timeout(Duration::from_secs(1), peer_notify.notified())
            .await
            .expect("recovery did not leave a peer sensor-change notification");
    }

    /// Awaiting the recovery handle is a strict completion dependency rather
    /// than a reliance on Tokio's task scheduling order.
    #[tokio::test]
    async fn retention_waits_for_startup_recovery() {
        let tracker = TaskTracker::new();
        let (release_recovery_tx, release_recovery_rx) = oneshot::channel();
        let recovery_handle = tracker
            .spawn("customer-deletion-recovery", move |_cancel| async move {
                let _ = release_recovery_rx.await;
                Ok::<(), anyhow::Error>(())
            })
            .expect("register recovery");
        let (observer_started_tx, observer_started_rx) = oneshot::channel();
        let (retention_started_tx, mut retention_started_rx) = oneshot::channel();
        let retention_handle = tracker
            .spawn("retention", move |_cancel| async move {
                observer_started_tx.send(()).expect("announce observer");
                let _ = recovery_handle.await;
                retention_started_tx.send(()).expect("announce retention");
            })
            .expect("register retention observer");

        observer_started_rx.await.expect("observer should start");
        assert_eq!(
            retention_started_rx.try_recv(),
            Err(oneshot::error::TryRecvError::Empty),
            "retention must remain gated while recovery is pending"
        );

        release_recovery_tx.send(()).expect("release recovery");
        retention_started_rx
            .await
            .expect("retention should start after recovery");
        retention_handle
            .await
            .expect("retention observer should join");
        assert_eq!(tracker.pending_count(), 0);
    }

    #[tokio::test]
    async fn recovered_jobs_run_sequentially_under_the_shared_coordinator() {
        use storage::deletion_coordination::DeletionBlocked;

        const FIRST: u32 = 10;
        const SECOND: u32 = 20;
        let dir = tempfile::tempdir().expect("tempdir");
        let database = storage::Database::open(dir.path(), &storage::DbOptions::default())
            .expect("open database");
        let store = database
            .customer_deletion_job_store()
            .expect("open job store");
        // Insert in reverse order: the big-endian keys, not insertion order,
        // determine which recovery worker owns the coordinator first.
        store
            .create(SECOND, &in_progress_job("piglet.second.example.test", 2))
            .expect("seed second job");
        store
            .create(FIRST, &in_progress_job("piglet.first.example.test", 1))
            .expect("seed first job");

        let state = recovery_state(&database);
        let hold_runtime_cleanup = state.0.read().await;
        let tracker = TaskTracker::new();
        let coordination = Arc::new(CustomerDeletionCoordinator::new());
        let recovery = task::spawn({
            let database = database.clone();
            let tracker = tracker.clone();
            let coordination = Arc::clone(&coordination);
            let state = state.clone();
            async move { recover_with_state(&database, &tracker, &coordination, &state, None).await }
        });

        tokio::time::timeout(Duration::from_secs(5), async {
            while tracker.pending_count() != 1 {
                task::yield_now().await;
            }
        })
        .await
        .expect("the first recovered supervisor should be tracked");
        assert_eq!(
            coordination.begin_deletion(FIRST).unwrap_err(),
            DeletionBlocked::SameCustomer,
            "the lowest customer ID must recover first"
        );
        assert_eq!(
            coordination.begin_deletion(SECOND).unwrap_err(),
            DeletionBlocked::AnotherDeletion
        );
        assert!(coordination.begin_retention().is_none());
        assert_eq!(tracker.pending_count(), 1, "only one recovery may run");
        assert_eq!(
            store.get(SECOND).expect("read second job").unwrap().status,
            storage::CustomerDataDeletionStatus::InProgress,
            "the second job must remain untouched while the first is active"
        );

        drop(hold_runtime_cleanup);
        recovery
            .await
            .expect("recovery task should not panic")
            .expect("recover both jobs");
        assert_eq!(
            store.get(FIRST).expect("read first job").unwrap().status,
            storage::CustomerDataDeletionStatus::Succeeded
        );
        assert_eq!(
            store.get(SECOND).expect("read second job").unwrap().status,
            storage::CustomerDataDeletionStatus::Succeeded
        );
        assert_eq!(tracker.pending_count(), 0);
        drop(
            coordination
                .begin_retention()
                .expect("recovery released the coordinator"),
        );
    }

    #[tokio::test]
    async fn closed_generation_leaves_recovery_jobs_in_progress() {
        const CUSTOMER_ID: u32 = 7;
        let target = "piglet.shutdown.example.test";
        let dir = tempfile::tempdir().expect("tempdir");
        let database = storage::Database::open(dir.path(), &storage::DbOptions::default())
            .expect("open database");
        let job = in_progress_job(target, 99);
        database
            .customer_deletion_job_store()
            .expect("open job store")
            .create(CUSTOMER_ID, &job)
            .expect("seed interrupted job");
        let tracker = TaskTracker::new();
        tracker.close().expect("close generation tracker");

        recover_with_state(
            &database,
            &tracker,
            &Arc::new(CustomerDeletionCoordinator::new()),
            &recovery_state(&database),
            None,
        )
        .await
        .expect("a closed tracker cleanly defers recovery");

        assert_eq!(
            database
                .customer_deletion_job_store()
                .expect("open job store")
                .get(CUSTOMER_ID)
                .expect("read deferred job"),
            Some(job)
        );
        assert_eq!(tracker.pending_count(), 0);
    }

    /// A batch that never starts a worker must still release its reservation,
    /// including the early `?` return when a persisted record is corrupt.
    #[tokio::test]
    async fn empty_or_unreadable_jobs_release_the_recovery_claim() {
        for corrupt_record in [false, true] {
            let dir = tempfile::tempdir().expect("tempdir");
            let database = storage::Database::open(dir.path(), &storage::DbOptions::default())
                .expect("open database");
            if corrupt_record {
                database
                    .put_cf_for_test("customer deletion jobs", &7_u32.to_be_bytes(), b"invalid")
                    .expect("seed unreadable job");
            }
            let tracker = TaskTracker::new();
            let coordination = Arc::new(CustomerDeletionCoordinator::new());
            let result = recover_with_state(
                &database,
                &tracker,
                &coordination,
                &recovery_state(&database),
                None,
            )
            .await;

            assert_eq!(result.is_err(), corrupt_record);
            assert_eq!(tracker.pending_count(), 0);
            drop(
                coordination
                    .begin_deletion(8)
                    .expect("recovery released store"),
            );
            drop(
                coordination
                    .begin_retention()
                    .expect("recovery released store"),
            );
        }
    }

    /// A job whose endpoint IDs or sensor periods cannot be read is not
    /// resumed without them: recovery stops there, leaves the job
    /// `InProgress` and releases the store.
    #[tokio::test]
    async fn a_job_whose_endpoint_ids_or_periods_cannot_be_read_is_left_in_progress() {
        for unreadable in [
            storage::endpoint::ENDPOINT_DELETION_JOBS_CF,
            storage::sensor_periods::SENSOR_DELETION_PERIODS_CF,
        ] {
            assert_left_in_progress_when_unreadable(unreadable).await;
        }
    }

    /// The time at which a restart made a period without an end stop outlasts
    /// the recovery that followed: a retry that names the periods first
    /// requested, and a later restart, keep the records and the connection of
    /// the name's next owner.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn a_retry_after_a_failed_recovery_stops_where_the_recovery_did() {
        use uuid::Uuid;

        use crate::{
            datetime::DateTime,
            graphql::{caller::REVIEW_SERVICE, tests::TestSchema},
            storage::{
                CustomerDataDeletionStatus,
                sensor_periods::{DeletionPeriod, SensorDeletionPeriods},
            },
        };

        const CUSTOMER_ID: u32 = 46;
        const REQUESTED_AT: i64 = 1_000;
        let sensor = "piglet.recovery.example.test";
        let endpoint = Uuid::from_u128(0xde3);
        let record_key = |time: i64| [sensor.as_bytes(), &[0], &time.to_be_bytes()].concat();
        let schema = TestSchema::new_with_ingest_sensors(&[sensor]);
        let db = &schema.db;
        db.sensors_store()
            .expect("open sensor store")
            .insert(sensor, DateTime::now())
            .expect("register the sensor");
        // The name's next owner is connected already.
        schema
            .runtime_ingest_sensors
            .write()
            .await
            .insert(sensor.to_string(), DateTime::now());
        for time in [10, REQUESTED_AT - 1, REQUESTED_AT, REQUESTED_AT + 1] {
            db.put_cf_for_test("conn", &record_key(time), b"record")
                .expect("seed a record");
        }
        let requested = [SensorDeletionPeriods::new(
            sensor.to_string(),
            vec![DeletionPeriod {
                start: 20,
                end: None,
            }],
        )];
        db.set_sensor_deletion_periods(CUSTOMER_ID, &requested.to_vec().into())
            .expect("seed the job's periods");
        // An endpoint, because the deletion of its streams can be made to fail.
        db.put_endpoint_deletion_job(CUSTOMER_ID, &[endpoint])
            .expect("seed the job's endpoint IDs");
        let mut job = in_progress_job(sensor, REQUESTED_AT);
        job.service_fqdn_list.clear();
        let store = db.customer_deletion_job_store().expect("open job store");
        store.create(CUSTOMER_ID, &job).expect("seed the job");

        let state = (
            schema.ingest_sensors.clone(),
            schema.runtime_ingest_sensors.clone(),
            new_pcap_sensors(),
            new_stream_direct_channels(),
        );
        let retry = format!(
            r#"mutation {{
                deleteCustomerData(
                    serviceFqdnList: []
                    customerId: "{CUSTOMER_ID}"
                    endpointIds: ["{endpoint}"]
                    sensorPeriods: [{{ sensor: "{sensor}" periods: [{{ start: "20" }}] }}]
                )
            }}"#
        );
        // The recovery fails, a retry completes the job, and a restart that
        // interrupted that retry resumes it.
        for (restarted, fails) in [(true, true), (false, false), (true, false)] {
            let step = format!("restarted: {restarted}, fails: {fails}");
            if fails {
                schema.endpoint_flows.controls().panic_next_lock();
            }
            if restarted {
                let mut job = store.get(CUSTOMER_ID).expect("read").expect("the job");
                job.status = CustomerDataDeletionStatus::InProgress;
                store.update(CUSTOMER_ID, &job).expect("interrupt it");
                recover_inprogress_deletions(
                    db,
                    &schema.top_level_tracker,
                    &schema.deletion_coordination,
                    &schema.endpoint_flows,
                    &state.0,
                    &state.1,
                    &state.2,
                    &state.3,
                    None,
                )
                .await
                .expect("recover the interrupted deletion");
            } else {
                let response = schema.execute_as(Some(REVIEW_SERVICE), &retry).await;
                assert!(response.errors.is_empty(), "{step}: {:?}", response.errors);
                assert_eq!(
                    response.data.to_string(),
                    "{deleteCustomerData: ACCEPTED}",
                    "{step}"
                );
                tokio::time::timeout(Duration::from_secs(30), async {
                    while !schema.deletion_coordination.is_idle() {
                        sleep(Duration::from_millis(10)).await;
                    }
                })
                .await
                .expect("the retry finishes");
            }

            let job = store.get(CUSTOMER_ID).expect("read").expect("the job");
            let status = if fails {
                CustomerDataDeletionStatus::Failed
            } else {
                CustomerDataDeletionStatus::Succeeded
            };
            assert_eq!(job.status, status, "{step}");
            assert_eq!(
                db.sensor_deletion_periods(CUSTOMER_ID)
                    .expect("read the periods")
                    .requested(),
                requested,
                "{step}"
            );
            let stored: Vec<_> = db
                .entries_for_test("conn")
                .expect("read the records")
                .into_iter()
                .map(|(key, _)| key)
                .collect();
            assert_eq!(
                stored,
                [10, REQUESTED_AT, REQUESTED_AT + 1].map(record_key),
                "{step}"
            );
            assert!(
                state.1.read().await.contains_key(sensor),
                "{step}: the next owner's connection is kept"
            );
            assert!(state.0.read().await.contains(sensor), "{step}");
        }
    }

    /// Recovers a job with an invalid value in the column family `unreadable`
    /// and asserts that nothing was started.
    async fn assert_left_in_progress_when_unreadable(unreadable: &str) {
        const CUSTOMER_ID: u32 = 44;
        let dir = tempfile::tempdir().expect("tempdir");
        let database = storage::Database::open(dir.path(), &storage::DbOptions::default())
            .expect("open database");
        let target = "piglet.recovery.example.test";
        database
            .customer_deletion_job_store()
            .expect("job store")
            .create(CUSTOMER_ID, &in_progress_job(target, 1))
            .expect("seed the job");
        database
            .put_cf_for_test(unreadable, &CUSTOMER_ID.to_be_bytes(), &[1; 17])
            .expect("seed an unreadable value");
        let tracker = TaskTracker::new();
        let coordination = Arc::new(CustomerDeletionCoordinator::new());
        recover_with_state(
            &database,
            &tracker,
            &coordination,
            &recovery_state(&database),
            None,
        )
        .await
        .expect("recovery itself does not fail");

        assert_eq!(tracker.pending_count(), 0, "nothing was started");
        let job = database
            .customer_deletion_job_store()
            .expect("job store")
            .get(CUSTOMER_ID)
            .expect("read the job")
            .expect("the job is kept");
        assert_eq!(job.status, storage::CustomerDataDeletionStatus::InProgress);
        drop(
            coordination
                .begin_retention()
                .expect("recovery released store"),
        );
    }

    /// Close the real tracker while the first recovered customer is parked in
    /// cleanup. Shutdown must wait for that customer without starting the next.
    #[tokio::test]
    async fn shutdown_finishes_the_active_recovery_and_leaves_the_next_job() {
        use crate::cancellation::DrainOutcome;

        let dir = tempfile::tempdir().expect("tempdir");
        let database = storage::Database::open(dir.path(), &storage::DbOptions::default())
            .expect("open database");
        let store = database.customer_deletion_job_store().expect("job store");
        let first = in_progress_job("piglet.first.example.test", 1);
        let second = in_progress_job("piglet.second.example.test", 2);
        store.create(1, &first).expect("seed first job");
        store.create(2, &second).expect("seed second job");
        let state = recovery_state(&database);
        let hold_cleanup = state.0.read().await;
        let tracker = TaskTracker::new();
        let coordination = Arc::new(CustomerDeletionCoordinator::new());
        let recovery = tracker
            .spawn("customer-deletion-recovery", {
                let tracker = tracker.clone();
                let database = database.clone();
                let coordination = Arc::clone(&coordination);
                let state = state.clone();
                move |_cancel| async move {
                    recover_with_state(&database, &tracker, &coordination, &state, None).await
                }
            })
            .expect("register recovery");

        tokio::time::timeout(Duration::from_secs(5), async {
            while tracker.pending_count() != 2 {
                task::yield_now().await;
            }
        })
        .await
        .expect("outer recovery and first worker should be tracked");

        assert!(
            matches!(
                tracker.cancel_and_drain(Duration::from_millis(1)).await.expect("drain"),
                DrainOutcome::Pending(pending) if pending.len() == 2
            ),
            "shutdown must wait for the active recovery"
        );
        assert!(coordination.begin_retention().is_none());
        assert_eq!(store.get(2).expect("second job"), Some(second.clone()));

        drop(hold_cleanup);
        assert_eq!(
            tracker.drain(Duration::from_secs(5)).await.expect("drain"),
            DrainOutcome::Drained
        );
        recovery
            .await
            .expect("join recovery")
            .expect("recover first job");
        assert_eq!(
            store
                .get(1)
                .expect("first job")
                .expect("persisted job")
                .status,
            storage::CustomerDataDeletionStatus::Succeeded
        );
        assert_eq!(store.get(2).expect("second job"), Some(second));
        drop(
            coordination
                .begin_retention()
                .expect("recovery released store"),
        );
    }

    #[tokio::test(start_paused = true)]
    async fn drain_top_level_tracker_is_silent_for_an_empty_tracker() {
        let (logs, _guard) = capture_logs();
        let tracker = TaskTracker::new();

        let health = tokio::time::timeout(
            DRAIN_LOOP_TIMEOUT,
            drain_top_level_tracker(&tracker, TEST_DRAIN_REPORT_INTERVAL),
        )
        .await
        .expect("an empty tracker should drain on the first round");

        assert_eq!(health, GenerationHealth::Clean);
        assert!(tracker.is_closed());
        assert_eq!(tracker.pending_count(), 0);
        let output = captured(&logs);
        assert!(
            output.is_empty(),
            "draining an empty tracker should log nothing, got: {output}"
        );
    }

    /// The cadence the configuration file sets is the one the rounds land on.
    ///
    /// Resolving `drain_report_interval` and pacing a drain on it are covered
    /// apart — in `settings` and in `cancellation` — so what is missing between
    /// them is that the value a generation reads off its settings is what
    /// reaches the drain. Both durations a generation reads there are
    /// `Duration`, and either would compile in the other's place, so this loads
    /// a file that configures a cadence well below `web_shutdown_timeout` and
    /// drives the wrapper [`shutdown_generation`] calls with what resolves from
    /// it. Two rounds fit in the span virtual time advances below; neither the
    /// five-second default nor the web timeout would have produced one.
    #[tokio::test(start_paused = true)]
    async fn a_configured_cadence_paces_the_top_level_drain() {
        use std::fs;

        use tempfile::tempdir;

        /// What the configuration file below sets, written out rather than
        /// read back off the settings: the span virtual time advances has to
        /// be the one the file asks for, so that a drain paced on anything
        /// else — the five-second default, or the web timeout the same file
        /// sets — reports no round at all and fails the test.
        const CONFIGURED_CADENCE: Duration = Duration::from_millis(500);

        let dir = tempdir().expect("tempdir");
        let config_path = dir.path().join("config.toml");
        fs::write(
            &config_path,
            format!(
                "data_dir = \"{}\"\nexport_dir = \"{}\"\n\
                 web_shutdown_timeout = \"30s\"\ndrain_report_interval = \"500ms\"\n",
                dir.path().join("data").display(),
                dir.path().join("export").display()
            ),
        )
        .expect("write config");
        let settings =
            Settings::load(config_path.to_str().expect("config path utf8")).expect("load settings");
        let report_interval = settings.config.drain_report_interval;
        assert_eq!(
            report_interval, CONFIGURED_CADENCE,
            "a configured drain_report_interval must resolve to what the file sets"
        );

        let (logs, _guard) = capture_logs();
        let tracker = TaskTracker::new();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let straggler = tracker
            .spawn("top-level-straggler", |_token| async move {
                // Deaf to its token on purpose: what is under test is the
                // cadence the rounds land on, not the task's cooperation.
                let _ = release_rx.await;
            })
            .expect("register the straggling task");

        let drain = tokio::spawn({
            let tracker = tracker.clone();
            async move { drain_top_level_tracker(&tracker, report_interval).await }
        });

        // Virtual time advances only while every task is idle, so this lets
        // exactly two configured rounds expire and releases the straggler while
        // the third is in flight. Nothing waits out a real interval.
        sleep(CONFIGURED_CADENCE * 2 + CONFIGURED_CADENCE / 2).await;
        release_tx
            .send(())
            .expect("the drain should still be waiting on the straggler");

        let health = tokio::time::timeout(DRAIN_LOOP_TIMEOUT, drain)
            .await
            .expect("the drain should finish once the straggler returns")
            .expect("the drain task should not panic");

        assert_eq!(health, GenerationHealth::Clean);
        straggler
            .await
            .expect("the straggler should not have been aborted");

        let output = captured(&logs);
        assert!(
            output.contains("shutdown drain round 1: 1 task(s) still pending"),
            "the first round should land one configured interval in, got: {output}"
        );
        assert!(
            output.contains("shutdown drain round 2: 1 task(s) still pending"),
            "the second round should land one configured interval later, got: {output}"
        );
        assert!(
            !output.contains("shutdown drain round 3"),
            "only two rounds fit in the span virtual time advanced, got: {output}"
        );
    }

    /// The wrapper reports the poisoned lock and says it recovered from one.
    ///
    /// It decides nothing about waiting: by the time the error reaches it the
    /// drain has closed, cancelled and waited until the tracker was observed
    /// empty, so what the wrapper adds is the record and a value the caller
    /// has to look at. The lock is poisoned the way the drain-loop poison test
    /// does it, which has to happen before any runtime is entered.
    #[test]
    fn drain_top_level_tracker_reports_a_poisoned_lock() {
        let tracker = TaskTracker::new();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = tracker.spawn("no-runtime", |_token| async {});
        }));
        assert!(outcome.is_err(), "spawn outside a runtime should panic");

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .expect("current-thread runtime should build");
        let (logs, _guard) = capture_logs();
        let health = runtime.block_on(async {
            tokio::time::timeout(
                DRAIN_LOOP_TIMEOUT,
                drain_top_level_tracker(&tracker, TEST_DRAIN_REPORT_INTERVAL),
            )
            .await
            .expect("the wrapper returns once the drain has")
        });

        assert_eq!(
            health,
            GenerationHealth::Degraded,
            "a recovered poison has to reach the generation's outcome"
        );
        assert!(
            tracker.is_closed(),
            "the drain closes the tracker through the poison"
        );
        assert_eq!(
            tracker.pending_count(),
            0,
            "the wrapper returns only once the tracker is empty"
        );
        let output = captured(&logs);
        assert!(
            output.contains("task tracker lock was poisoned"),
            "the poisoned lock should be reported, got: {output}"
        );
    }

    /// The reaper wrapper answers the same way, on the tracker it owns.
    #[test]
    fn drain_web_reaper_tracker_reports_a_poisoned_lock() {
        let tracker = TaskTracker::new();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = tracker.spawn("no-runtime", |_token| async {});
        }));
        assert!(outcome.is_err(), "spawn outside a runtime should panic");

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .expect("current-thread runtime should build");
        let (logs, _guard) = capture_logs();
        let health = runtime.block_on(async {
            tokio::time::timeout(
                DRAIN_LOOP_TIMEOUT,
                drain_web_reaper_tracker(&tracker, TEST_DRAIN_REPORT_INTERVAL),
            )
            .await
            .expect("the wrapper returns once the drain has")
        });

        assert_eq!(health, GenerationHealth::Degraded);
        assert_eq!(tracker.pending_count(), 0);
        let output = captured(&logs);
        assert!(
            output.contains("web PCAP reaper tracker"),
            "the reaper wrapper names its own tracker, got: {output}"
        );
    }

    /// Degradation is folded in, never out.
    #[test]
    fn generation_health_merges_monotonically() {
        use GenerationHealth::{Clean, Degraded};

        assert_eq!(Clean.merge(Clean), Clean);
        assert_eq!(Clean.merge(Degraded), Degraded);
        assert_eq!(Degraded.merge(Clean), Degraded);
        assert_eq!(Degraded.merge(Degraded), Degraded);
        assert_eq!(GenerationHealth::degraded_if(true), Degraded);
        assert_eq!(GenerationHealth::degraded_if(false), Clean);
    }

    /// A generation, piece by piece and end to end.
    ///
    /// The generation lifecycle had no test seam before it became a set of
    /// functions: its body ran only as the process entry point. Now the wait
    /// that ends a generation, the tail that runs after it, and a whole
    /// generation over a temporary database and ephemeral ports can each be
    /// driven directly.
    mod generation_tests {
        use std::{
            collections::HashSet,
            fs,
            future::Future,
            net::{Ipv4Addr, SocketAddr},
            path::Path,
            sync::{Once, mpsc::sync_channel},
        };

        use async_graphql::{EmptyMutation, EmptySubscription, Object, Schema};
        use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair};
        use tempfile::tempdir;
        use tokio::task::JoinHandle;

        use super::*;
        use crate::{
            cancellation::{DrainOutcome, SpawnError},
            settings::Config,
        };

        static INSTALL_PROVIDER: Once = Once::new();

        /// Upper bound on one generation. The terminate arm waits
        /// `SERVER_REBOOT_DELAY` on its way out, so this is deliberately loose:
        /// it is here so a generation that never ends fails the test instead of
        /// hanging it.
        const GENERATION_TIMEOUT: Duration = Duration::from_mins(2);
        /// Upper bound on the subsystems reporting that they are up. Same
        /// purpose — a bound, not a wait.
        const READY_TIMEOUT: Duration = Duration::from_mins(1);
        /// How often the readiness wait rechecks the captured log.
        const READY_POLL: Duration = Duration::from_millis(5);
        /// How long a transition that must not have happened yet is watched
        /// for.
        ///
        /// A negative is only as good as the window it is observed over, so
        /// this one is a count of chances — twenty [`READY_POLL`]
        /// observations — handed to a teardown that would advance too early,
        /// rather than a settle delay whose end is the only moment anything
        /// is looked at. The first observation that sees the forbidden
        /// transition ends the watch there.
        const FORBIDDEN_WINDOW: Duration = READY_POLL.saturating_mul(20);

        fn install_crypto_provider() {
            INSTALL_PROVIDER.call_once(|| {
                let _ = crate::server::server_crypto_provider().install_default();
            });
        }

        fn path_string(path: &Path) -> String {
            path.to_str().expect("utf-8 path").to_string()
        }

        /// The `{hostname}` label the single-node tests' PKI is named after.
        const DEFAULT_NODE_HOSTNAME: &str = "node1";

        /// The service label every node certificate these tests generate
        /// carries.
        ///
        /// Ingest classifies a connection as a PCAP sensor by looking for
        /// `piglet` in the certificate's service name, so a node certificate
        /// reused as a client certificate is a plain sensor precisely because
        /// the label is this one.
        const NODE_SERVICE: &str = "giganto";

        /// The SAN DNS name of the node called `hostname`.
        ///
        /// Four labels, the way giganto reads them:
        /// `{instance}.{service}.{hostname}.{domain}`, with everything after
        /// the third dot taken as the domain.
        fn node_san(hostname: &str) -> String {
            format!("001.{NODE_SERVICE}.{hostname}.example.test")
        }

        /// Writes a self-signed node certificate whose four-label SAN DNS name
        /// is the identity the generation resolves a node name from. The
        /// certificate also carries a `{service}@{hostname}` CN and the bare
        /// hostname as a second SAN; giganto ignores both.
        fn write_node_pki(dir: &Path) -> CertPaths {
            write_node_pki_named(dir, DEFAULT_NODE_HOSTNAME)
        }

        /// The same certificate, named after `hostname`.
        ///
        /// A cluster test needs the two nodes told apart, so the hostname
        /// label of the SAN is what a caller chooses. The files go under
        /// `dir`, which is what keeps two nodes' material from landing on the
        /// same paths.
        fn write_node_pki_named(dir: &Path, hostname: &str) -> CertPaths {
            let key_pair = KeyPair::generate().expect("generate key pair");
            // The peer subsystem announces itself to the cluster under its
            // SAN, and the node that dials back verifies the certificate
            // against exactly that name. Giganto reads the first SAN that
            // parses into four labels, so the bare hostname alongside it
            // changes nothing.
            let mut params = CertificateParams::new(vec![node_san(hostname), hostname.to_string()])
                .expect("cert params");
            params.distinguished_name = rcgen::DistinguishedName::new();
            params
                .distinguished_name
                .push(DnType::CommonName, format!("{NODE_SERVICE}@{hostname}"));
            params.extended_key_usages = vec![
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::ClientAuth,
            ];
            let cert = params.self_signed(&key_pair).expect("self-signed cert");

            let cert_path = dir.join("cert.pem");
            let key_path = dir.join("key.pem");
            let ca_path = dir.join("ca.pem");
            fs::write(&cert_path, cert.pem()).expect("write cert");
            fs::write(&key_path, key_pair.serialize_pem()).expect("write key");
            fs::write(&ca_path, cert.pem()).expect("write ca");

            CertPaths {
                cert_path: path_string(&cert_path),
                key_path: path_string(&key_path),
                ca_certs_paths: vec![path_string(&ca_path)],
            }
        }

        /// Puts each node's certificate in the other's CA bundle.
        ///
        /// Each node's certificate is its own trust anchor, so on its own a
        /// node trusts nothing but itself and the mTLS handshake between two
        /// of them fails in both directions. Extending the bundles rather than
        /// replacing them keeps each node trusting its own material, which is
        /// what the client certificate a test presents to its own node relies
        /// on.
        fn trust_each_other(one: &mut CertPaths, other: &mut CertPaths) {
            let one_cas = one.ca_certs_paths.clone();
            one.ca_certs_paths
                .extend(other.ca_certs_paths.iter().cloned());
            other.ca_certs_paths.extend(one_cas);
        }

        /// Port 0 on the loopback: the kernel picks a free port at bind time,
        /// so no port has to be reserved and nothing depends on which it picks.
        fn ephemeral_addr() -> SocketAddr {
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
        }

        /// A loopback address a test can name in advance.
        ///
        /// The listener is bound only to learn which port the kernel handed
        /// out and is dropped before the address is returned, so the caller
        /// gets an address it can either bind itself or hand to code that
        /// will.
        fn free_addr() -> SocketAddr {
            let listener =
                std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve port");
            listener.local_addr().expect("local addr")
        }

        /// `N` loopback addresses QUIC listeners can be named at in advance.
        ///
        /// [`free_addr`] reserves its port with a TCP listener, and ingest,
        /// publish and peer all bind UDP: the two port namespaces are
        /// separate, so a port free for one says nothing about the other. The
        /// sockets are bound only to learn which ports the kernel handed out
        /// and are released together at the end of this call, before any
        /// address is used and so before any lifecycle starts, leaving the
        /// listeners that are told to bind them free to do so.
        ///
        /// All `N` are held at once rather than reserved one at a time,
        /// because the kernel is free to hand the same port back the moment it
        /// is released: a caller that asked twice could be given one port for
        /// two listeners, and the second bind would fail on an address a test
        /// had already promised to something else.
        fn free_udp_addrs<const N: usize>() -> [SocketAddr; N] {
            let reserved: Vec<std::net::UdpSocket> = (0..N)
                .map(|_| {
                    std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve udp port")
                })
                .collect();
            reserved
                .iter()
                .map(|socket| socket.local_addr().expect("local addr"))
                .collect::<Vec<_>>()
                .try_into()
                .expect("one address per reserved socket")
        }

        fn test_settings(dir: &Path) -> Settings {
            let data_dir = dir.join("data");
            let export_dir = dir.join("export");
            fs::create_dir_all(&data_dir).expect("create data dir");
            fs::create_dir_all(&export_dir).expect("create export dir");

            Settings {
                config: Config {
                    // The peer subsystem is not what most of these tests
                    // exercise, and leaving it unconfigured is a shape
                    // production supports.
                    peer_srv_addr: None,
                    peers: None,
                    visible: ConfigVisible {
                        graphql_srv_addr: ephemeral_addr(),
                        ingest_srv_addr: ephemeral_addr(),
                        publish_srv_addr: ephemeral_addr(),
                        endpoint_srv_addr: None,
                        retention: ONE_DAY * 100,
                        oplog_retention: ONE_DAY * 365,
                        export_dir,
                        data_dir,
                        max_open_files: 500,
                        max_mb_of_level_base: 512,
                        num_of_thread: 2,
                        max_subcompactions: 2,
                        ack_transmission: 1024,
                    },
                    compression: false,
                    web_shutdown_timeout: Duration::from_secs(30),
                    drain_report_interval: Duration::from_secs(5),
                },
                cfg_path: path_string(&dir.join("config.toml")),
            }
        }

        /// Materializes the configuration file at `cfg_path`.
        ///
        /// Two paths need the file to exist: the peer subsystem reads it on
        /// startup, and a configuration update backs it up before rewriting
        /// it. Tests that exercise neither leave it absent, which is also how
        /// they reach the configuration update's failure arm.
        fn write_config_file(settings: &Settings) {
            let toml = toml::to_string(&settings.config).expect("serialize config");
            fs::write(&settings.cfg_path, toml).expect("write config file");
        }

        /// The same file, with the `peers` array the peer subsystem edits.
        ///
        /// Serde renders a list of peers as an array of tables, and
        /// `insert_toml_peers` — the production writer that records a peer
        /// discovered during the init exchange — looks for `peers` as an
        /// inline array and fails on anything else. So the array is rendered
        /// here in the shape that writer expects, and it is written even when
        /// it is empty, because a node that starts with no peers is precisely
        /// the one that needs somewhere to record the first peer it meets.
        ///
        /// The array goes last because everything `Config` serializes is a
        /// plain key and value, so nothing is left after it that TOML would
        /// read as belonging to a table.
        fn write_config_file_with_peers(settings: &Settings) {
            let mut config = settings.config.clone();
            let peers = config.peers.take().unwrap_or_default();
            let toml = toml::to_string(&config).expect("serialize config");
            let entries = peers
                .iter()
                .map(|peer| {
                    format!(
                        "{{ addr = \"{}\", hostname = \"{}\" }}",
                        peer.addr, peer.hostname
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            fs::write(&settings.cfg_path, format!("{toml}peers = [{entries}]\n"))
                .expect("write config file");
        }

        /// The process-wide state one node's generations borrow, built from
        /// PKI a test has already written.
        ///
        /// Separate from [`test_process_context`] because a cluster test has
        /// to generate both nodes' certificates before either node's CA bundle
        /// is complete, so it cannot let the context build its own.
        fn process_context_from(
            cert_paths: CertPaths,
            notify_terminate: Arc<Notify>,
        ) -> ProcessContext {
            install_crypto_provider();
            ProcessContext::new(
                cert_paths,
                notify_terminate,
                Arc::new(Notify::new()),
                RocksDbLimits::new(Some(8000)),
            )
            .expect("the generated PKI should build a process context")
        }

        fn test_process_context(dir: &Path, notify_terminate: Arc<Notify>) -> ProcessContext {
            process_context_from(write_node_pki(dir), notify_terminate)
        }

        #[test]
        fn startup_clamps_after_tracing_and_keeps_toml() {
            let dir = tempdir().unwrap();
            let mut settings = test_settings(dir.path());
            for out_of_range in [true, false] {
                if out_of_range {
                    settings.config.visible.max_open_files = 8000;
                    settings.config.visible.max_mb_of_level_base = 0;
                    settings.config.visible.num_of_thread = 0;
                    settings.config.visible.max_subcompactions = 9;
                } else {
                    settings.config.visible.max_open_files = 1024;
                    settings.config.visible.max_mb_of_level_base = 1;
                    settings.config.visible.num_of_thread = 1;
                    settings.config.visible.max_subcompactions = 8;
                }
                write_config_file(&settings);
                let original = fs::read(&settings.cfg_path).unwrap();
                let (logs, _guard) = capture_logs();
                let loaded =
                    Settings::load_startup(&settings.cfg_path, RocksDbLimits::new(Some(1024)))
                        .unwrap();
                assert_eq!(loaded.config.visible.max_open_files, 1024);
                assert_eq!(loaded.config.visible.max_mb_of_level_base, 1);
                assert_eq!(loaded.config.visible.num_of_thread, 1);
                assert_eq!(loaded.config.visible.max_subcompactions, 8);
                assert_eq!(fs::read(&settings.cfg_path).unwrap(), original);
                let output = captured(&logs);
                assert_eq!(
                    output.matches("WARN").count(),
                    if out_of_range { 4 } else { 0 },
                    "{output}"
                );
                if out_of_range {
                    for message in [
                        "max_open_files: file value 8000, selected value 1024, valid range 20..=1024",
                        "max_mb_of_level_base: file value 0, selected value 1, valid range 1..=262144",
                        "num_of_thread: file value 0, selected value 1, valid range 1..=128",
                        "max_subcompactions: file value 9, selected value 8, valid range 1..=8",
                    ] {
                        assert_eq!(output.matches(message).count(), 1, "{output}");
                    }
                }
            }
        }

        fn test_database(data_dir: &Path) -> storage::Database {
            let (db_path, db_options) = db_path_and_option(data_dir, 500, 512, 2, 2, false);
            storage::Database::open(&db_path, &db_options).expect("open database")
        }

        /// Waits until every `needle` has appeared in the captured log.
        ///
        /// This is the synchronization the intent-driven tests need. The
        /// cancellation a subsystem now shuts down on stays raised, so an
        /// intent sent too early is no longer lost — but a generation that
        /// ends before its subsystems are up never produces the startup and
        /// shutdown lines those tests assert on. A subsystem announces itself
        /// with no await between the announcement and the wait that follows,
        /// so a subsystem whose line is in the log is serving.
        async fn wait_for_logs(logs: &Arc<Mutex<Vec<u8>>>, needles: &[&str]) {
            assert!(
                poll_until(READY_TIMEOUT, || needles
                    .iter()
                    .all(|needle| captured(logs).contains(needle)))
                .await,
                "expected {needles:?} in the log, got: {}",
                captured(logs)
            );
        }

        /// Polls `condition` at [`READY_POLL`], reporting whether it held
        /// within `limit`.
        ///
        /// None of what these tests synchronize on can be awaited: it is a
        /// flag another task sets, a line in a captured log, or a tracker
        /// closing. One poll covers both directions of that, which is what
        /// keeps a proof that something has not happened from being a sleep.
        /// A `true` under [`READY_TIMEOUT`] is a bounded wait for something
        /// expected; a `false` under [`FORBIDDEN_WINDOW`] is a bounded watch
        /// that saw a forbidden transition at no point in the window. The
        /// result is returned rather than asserted on so that a caller's
        /// diagnostics are read after the wait, not before it.
        async fn poll_until(limit: Duration, mut condition: impl FnMut() -> bool) -> bool {
            let wait = async {
                while !condition() {
                    sleep(READY_POLL).await;
                }
            };
            tokio::time::timeout(limit, wait).await.is_ok()
        }

        /// Unwraps `outcome`, reporting `what` with the captured log when it
        /// is an error.
        ///
        /// A wait that ran out says only that something did not happen; what
        /// the generation did instead is in the log. Reading it here keeps
        /// every call site's failure path down to the call itself, rather
        /// than a closure that has to name the log again at each one.
        fn in_time<T, E>(what: &str, logs: &Arc<Mutex<Vec<u8>>>, outcome: Result<T, E>) -> T {
            outcome.unwrap_or_else(|_| panic!("{what}, got: {}", captured(logs)))
        }

        /// Awaits `fut` under [`READY_TIMEOUT`], reporting `what` with the
        /// captured log when it does not finish in time.
        async fn before_timeout<T>(
            what: &str,
            logs: &Arc<Mutex<Vec<u8>>>,
            fut: impl Future<Output = T>,
        ) -> T {
            in_time(what, logs, tokio::time::timeout(READY_TIMEOUT, fut).await)
        }

        /// [`before_timeout`], for a future whose value is itself fallible.
        ///
        /// A transition that never arrived and one that arrived broken are the
        /// same thing to a test waiting on it — neither happened — and the
        /// captured log is what says which. Unwrapping both layers under one
        /// `what` keeps the two from being reported differently at a call site
        /// that cares about neither distinction.
        async fn ok_before_timeout<T, E>(
            what: &str,
            logs: &Arc<Mutex<Vec<u8>>>,
            fut: impl Future<Output = Result<T, E>>,
        ) -> T {
            in_time(what, logs, before_timeout(what, logs, fut).await)
        }

        struct TestQuery;

        #[Object]
        impl TestQuery {
            async fn hello(&self) -> &'static str {
                "world"
            }
        }

        fn test_schema() -> Schema<TestQuery, EmptyMutation, EmptySubscription> {
            Schema::build(TestQuery, EmptyMutation, EmptySubscription).finish()
        }

        /// Every ending a generation can have, in the order the parameterized
        /// sequence tests walk them.
        const ALL_ENDINGS: [GenerationEnd; 3] = [
            GenerationEnd::Terminate,
            GenerationEnd::RestartForConfigUpdate,
            GenerationEnd::EntryTaskExited(Subsystem::Ingest),
        ];

        /// The five teardown phases, in the one order every ending shares.
        const TEARDOWN_MARKERS: [&str; 5] = [
            "web shutdown returned",
            "web reaper drain returned",
            "top-level drain returned",
            "retained handles read",
            "shutting the database down",
        ];

        /// The sixth marker, the one that names the ending's final action.
        fn final_action_marker(generation_end: GenerationEnd) -> &'static str {
            match generation_end {
                GenerationEnd::RestartForConfigUpdate => {
                    "final action, starting the next generation"
                }
                GenerationEnd::Terminate => "final action, returning from the lifecycle",
                GenerationEnd::EntryTaskExited(_) => "final action, failing the lifecycle",
            }
        }

        /// The outcome of a generation that ended cleanly.
        fn clean(ending: GenerationEnd) -> GenerationOutcome {
            GenerationOutcome {
                ending,
                health: GenerationHealth::Clean,
            }
        }

        /// The outcome of a generation something abnormal was observed in.
        fn degraded(ending: GenerationEnd) -> GenerationOutcome {
            GenerationOutcome {
                ending,
                health: GenerationHealth::Degraded,
            }
        }

        /// The whole observable sequence for one ending: the five teardown
        /// phases and the action that follows them.
        fn full_marker_sequence(generation_end: GenerationEnd) -> Vec<&'static str> {
            let mut expected = TEARDOWN_MARKERS.to_vec();
            expected.push(final_action_marker(generation_end));
            expected
        }

        /// Pulls the shutdown sequence out of a captured log.
        ///
        /// One prefix names every phase, so filtering on it is all it takes to
        /// get the sequence — and the drain's own round reports, which name
        /// their tracker instead, are left behind.
        fn phase_markers(logs: &Arc<Mutex<Vec<u8>>>) -> Vec<String> {
            captured(logs)
                .lines()
                .filter(|line| line.contains(SHUTDOWN_PHASE))
                .map(ToString::to_string)
                .collect()
        }

        /// Asserts the captured log carries exactly `expected`, in order.
        ///
        /// One log is one ordered sink, so this is what establishes the order
        /// of the whole sequence. The seam's record is a second, independent
        /// recorder and is never compared against it.
        fn assert_marker_sequence(logs: &Arc<Mutex<Vec<u8>>>, expected: &[&str], ending: &str) {
            let markers = phase_markers(logs);
            assert_eq!(
                markers.len(),
                expected.len(),
                "{ending}: expected {} phase markers, got: {markers:#?}",
                expected.len()
            );
            for (marker, needle) in markers.iter().zip(expected) {
                assert!(
                    marker.contains(needle),
                    "{ending}: expected a marker for {needle:?}, got: {markers:#?}"
                );
            }
        }

        /// The static message every abnormal entry-task record carries.
        const ABNORMAL_RECORD: &str = "entry task ended abnormally";
        /// The message a configuration write that could not be persisted
        /// leaves behind.
        const CONFIG_FAILURE_RECORD: &str = "Failed to update configuration";
        /// The static message the record for a task that stopped carries.
        const CLEAN_RECORD: &str = "entry task stopped";
        /// The lifecycle-level record for a generation that ended degraded.
        const DEGRADED_RECORD: &str = "generation ended degraded";

        /// Every captured line carrying `needle`.
        fn records(logs: &Arc<Mutex<Vec<u8>>>, needle: &str) -> Vec<String> {
            captured(logs)
                .lines()
                .filter(|line| line.contains(needle))
                .map(ToString::to_string)
                .collect()
        }

        /// The one record carrying `needle`, or a failure naming what was
        /// there instead.
        ///
        /// Exactly one is the point: the boundary emits a single record per
        /// abnormal outcome, so a duplicate is as much a failure as a missing
        /// one.
        fn sole_record(logs: &Arc<Mutex<Vec<u8>>>, needle: &str) -> String {
            let found = records(logs, needle);
            assert_eq!(
                found.len(),
                1,
                "expected exactly one {needle:?} record, got: {found:#?}"
            );
            found[0].clone()
        }

        fn abnormal_report(logs: &Arc<Mutex<Vec<u8>>>) -> String {
            sole_record(logs, ABNORMAL_RECORD)
        }

        /// Asserts `first` reached the log before `second`, both of them
        /// having reached it at all.
        ///
        /// The presence check is what makes this an ordering assertion.
        /// `str::find` answers with an `Option`, and `None` sorts below every
        /// `Some`, so comparing the two answers directly would hold for a
        /// `first` that never appeared — which is the very failure an
        /// assertion that the higher-precedence arm ran first is there to
        /// catch.
        fn assert_precedes(logs: &Arc<Mutex<Vec<u8>>>, first: &str, second: &str, case: &str) {
            let output = captured(logs);
            let first_at = output
                .find(first)
                .unwrap_or_else(|| panic!("{case}: expected {first:?} in: {output}"));
            let second_at = output
                .find(second)
                .unwrap_or_else(|| panic!("{case}: expected {second:?} in: {output}"));
            assert!(
                first_at < second_at,
                "{case}: expected {first:?} before {second:?}, got: {output}"
            );
        }

        /// Asserts a per-task record carries the five fields, with these
        /// values.
        ///
        /// The fields are read as fields rather than as substrings of prose,
        /// which is what makes the record greppable for an operator and stable
        /// for a test.
        fn assert_report_fields(
            record: &str,
            subsystem: Subsystem,
            id: u64,
            phase: &str,
            outcome: &str,
        ) {
            for field in [
                format!("name=\"{subsystem}\""),
                format!("id={id} "),
                format!("phase=\"{phase}\""),
                format!("outcome=\"{outcome}\""),
            ] {
                assert!(
                    record.contains(&field),
                    "expected the field {field:?} in: {record}"
                );
            }
            // A `Duration` rendered with `?`: one number and one unit, the way
            // the tracker's own `age` field renders.
            let age = Regex::new(r"age=[0-9]+(\.[0-9]+)?(ns|µs|ms|s)\b").expect("valid regex");
            assert!(
                age.is_match(record),
                "expected a Duration-shaped age in: {record}"
            );
        }

        /// Asserts a lifecycle-level record is told apart from a per-task one
        /// by the fields it carries.
        fn assert_lifecycle_record(record: &str, ending: GenerationEnd) {
            assert!(
                record.contains(&format!("ending={ending:?}")),
                "expected the ending in: {record}"
            );
            assert!(
                !record.contains("name=") && !record.contains("id="),
                "a lifecycle record names no task: {record}"
            );
        }

        /// One operation of the lifecycle's effects seam.
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        enum EffectCall {
            ShutdownDatabase,
        }

        /// A seam that records what the lifecycle asked of it, and can be told
        /// to fail the database shutdown.
        ///
        /// The record answers only what a log cannot: whether an operation was
        /// invoked at all, and whether it was invoked despite a failure. It is
        /// never compared positionally against a captured log — the two are
        /// independent recorders, and a position in one says nothing about its
        /// order relative to a position in the other.
        #[derive(Clone)]
        struct RecordingEffects {
            calls: Arc<Mutex<Vec<EffectCall>>>,
            shutdown_database_fails: bool,
        }

        impl RecordingEffects {
            fn new() -> Self {
                Self {
                    calls: Arc::new(Mutex::new(Vec::new())),
                    shutdown_database_fails: false,
                }
            }

            /// A seam whose store cannot be flushed.
            fn failing() -> Self {
                Self {
                    shutdown_database_fails: true,
                    ..Self::new()
                }
            }

            fn calls(&self) -> Vec<EffectCall> {
                self.calls.lock().expect("lock").clone()
            }

            fn record(&self, call: EffectCall) {
                self.calls.lock().expect("lock").push(call);
            }
        }

        /// The message a failing seam's database shutdown carries.
        const SHUTDOWN_FAILURE: &str = "the store could not be flushed";

        impl LifecycleEffects for RecordingEffects {
            fn shutdown_database(&self, _database: &storage::Database) -> Result<()> {
                self.record(EffectCall::ShutdownDatabase);
                if self.shutdown_database_fails {
                    bail!(SHUTDOWN_FAILURE)
                }
                Ok(())
            }
        }

        /// Spawns a stand-in entry task and hands back its observed handle.
        ///
        /// The metadata the boundary reports — the name, the tracker-assigned
        /// id, the spawn instant — comes from the tracker, so a stand-in has
        /// to be registered in one to be reportable at all. The token is
        /// ignored: a stand-in that has to observe cancellation spawns
        /// through the tracker itself.
        fn stand_in<Fut>(
            tracker: &TaskTracker,
            subsystem: Subsystem,
            fut: Fut,
        ) -> ObservedHandle<Result<()>>
        where
            Fut: Future<Output = Result<()>> + Send + 'static,
        {
            tracker
                .spawn_observed(subsystem.to_string(), move |_cancel| fut)
                .expect("a fresh tracker admits a stand-in entry task")
        }

        /// A stand-in that parks until the tracker cancels it, then stops.
        ///
        /// The shape a real entry task has, and the default the wait borrows:
        /// it stays pending for as long as the test needs, and a teardown
        /// driven with the same tracker still gets it back.
        fn parking_stand_in(
            tracker: &TaskTracker,
            subsystem: Subsystem,
        ) -> ObservedHandle<Result<()>> {
            tracker
                .spawn_observed(subsystem.to_string(), |cancel| async move {
                    cancel.cancelled().await;
                    Ok(())
                })
                .expect("a fresh tracker admits a stand-in entry task")
        }

        /// A stand-in that has already finished, and is known to have.
        ///
        /// The wait's own readiness check is what a test would otherwise race,
        /// so the task is joined here — through a clone of its abort handle,
        /// which resolves only once the task is done — before the handle is
        /// handed on.
        async fn finished_stand_in<Fut>(
            tracker: &TaskTracker,
            subsystem: Subsystem,
            fut: Fut,
        ) -> ObservedHandle<Result<()>>
        where
            Fut: Future<Output = Result<()>> + Send + 'static,
        {
            let handle = stand_in(tracker, subsystem, fut);
            assert!(
                poll_until(READY_TIMEOUT, || handle.is_finished()).await,
                "the stand-in for {subsystem} should have finished"
            );
            handle
        }

        /// One entry task the teardown is handed.
        fn retained(
            handle: ObservedHandle<Result<()>>,
            already_finished: bool,
        ) -> RetainedEntryTask {
            RetainedEntryTask {
                handle,
                already_finished,
            }
        }

        /// A teardown with nothing left to do but run its phases and read the
        /// handles it is given.
        ///
        /// No web controller and a fresh empty tracker for each of the two
        /// trackers: what is left is the sequence itself.
        fn teardown_with_entry_tasks(entry_tasks: Vec<RetainedEntryTask>) -> GenerationTeardown {
            GenerationTeardown {
                web_controller: None,
                web_reaper_tracker: TaskTracker::new(),
                top_level_tracker: TaskTracker::new(),
                entry_tasks,
            }
        }

        fn empty_teardown() -> GenerationTeardown {
            teardown_with_entry_tasks(Vec::new())
        }

        /// Everything [`wait_for_generation_end`] waits on, and the handles a
        /// test drives it with.
        ///
        /// The wait needs no database and no subsystems — it is the select
        /// loop and nothing else — so its arms can be exercised one at a time
        /// without paying for a generation.
        struct WaitFixture {
            settings: Settings,
            process: ProcessContext,
            intents: GenerationIntents,
            /// The tracker the stand-in entry tasks are registered in.
            ///
            /// Nothing drains it: it is here because a observed handle can
            /// only come from a tracker, and the name, id and spawn instant
            /// the boundary reports are what the tracker stamps.
            tracker: TaskTracker,
            /// Stands in for the five entry tasks the wait watches.
            ///
            /// The wait needs handles to borrow, and the tests that drive the
            /// other arms need those handles to stay pending, so the default
            /// is five tasks that never return. A test that wants one of the
            /// entry-task arms replaces that slot.
            entry_tasks: EntryTasks,
            config_update_tx: mpsc::Sender<ConfigVisible>,
            notify_terminate: Arc<Notify>,
            notify_tls_reload: Arc<Notify>,
        }

        impl WaitFixture {
            /// Replaces one entry task with a stand-in of the test's own, and
            /// returns the id the tracker gave it.
            fn replace_entry_task<Fut>(&mut self, subsystem: Subsystem, fut: Fut) -> u64
            where
                Fut: Future<Output = Result<()>> + Send + 'static,
            {
                let handle = stand_in(&self.tracker, subsystem, fut);
                let id = handle.id();
                *self.entry_tasks.slot(subsystem) = Some(handle);
                id
            }

            /// Replaces one entry task with a stand-in already known to have
            /// finished.
            async fn finish_entry_task<Fut>(&mut self, subsystem: Subsystem, fut: Fut) -> u64
            where
                Fut: Future<Output = Result<()>> + Send + 'static,
            {
                let handle = finished_stand_in(&self.tracker, subsystem, fut).await;
                let id = handle.id();
                *self.entry_tasks.slot(subsystem) = Some(handle);
                id
            }

            /// Stops the stand-in entry tasks the test is done with.
            ///
            /// A tracked task the runtime drops without it having returned is
            /// reported by the tracker's registration guard, and by then the
            /// test's log capture is gone. That report is the first thing to
            /// reach its callsite from a thread with no subscriber at all,
            /// which caches the callsite as uninteresting process-wide — and
            /// the tests that assert on that very report then read an empty
            /// log. So a fixture drains its tracker, the way a generation
            /// drains its own.
            async fn settle(&mut self) {
                drop(self.take_retained());
                let outcome = self
                    .tracker
                    .cancel_and_drain(DRAIN_LOOP_TIMEOUT)
                    .await
                    .expect("the fixture tracker should not be poisoned");
                assert_eq!(
                    outcome,
                    DrainOutcome::Drained,
                    "the stand-in entry tasks should have stopped"
                );
            }

            /// Takes the entry tasks the wait left behind, the way the
            /// generation hands them to its teardown.
            fn take_retained(&mut self) -> Vec<RetainedEntryTask> {
                std::mem::replace(
                    &mut self.entry_tasks,
                    EntryTasks {
                        ingest: None,
                        publish: None,
                        peer: None,
                        endpoint: None,
                        retention: None,
                    },
                )
                .into_retained()
            }

            /// Queues `count` configuration updates whose write will fail.
            ///
            /// Production accepts configuration updates non-blockingly into a capacity-one
            /// channel. A larger test channel containing `count` messages puts
            /// the wait in the equivalent ready-round-after-round position,
            /// and what remains when the wait ends is exactly what it did not
            /// take.
            fn queue_failing_config_updates(&mut self, count: usize) {
                let (tx, rx) = mpsc::channel::<ConfigVisible>(count);
                for _ in 0..count {
                    tx.try_send(self.settings.config.visible.clone())
                        .expect("the channel should have room for every configuration update");
                }
                // The sender is kept so an emptied channel leaves the arm
                // pending, the way a live GraphQL handler does, rather than
                // closing it.
                self.config_update_tx = tx;
                self.intents.config_update_rx = rx;
            }

            /// Replaces one entry task with a stand-in the test aborts, so the
            /// handle carries a cancellation `JoinError`.
            async fn abort_entry_task(&mut self, subsystem: Subsystem) -> u64 {
                let handle = stand_in(&self.tracker, subsystem, std::future::pending());
                handle.abort_handle().abort();
                assert!(
                    poll_until(READY_TIMEOUT, || handle.is_finished()).await,
                    "the aborted stand-in for {subsystem} should have finished"
                );
                let id = handle.id();
                *self.entry_tasks.slot(subsystem) = Some(handle);
                id
            }
        }

        fn wait_fixture(dir: &Path) -> WaitFixture {
            let notify_terminate = Arc::new(Notify::new());
            let process = test_process_context(dir, Arc::clone(&notify_terminate));
            let notify_tls_reload = Arc::clone(&process.notify_tls_reload);
            let (config_update_tx, config_update_rx) = mpsc::channel::<ConfigVisible>(1);
            // Peer is present by default so its arm is exercised alongside the
            // other three; the shape production takes when peer is not
            // configured has a test of its own.
            let tracker = TaskTracker::new();
            let entry_tasks = EntryTasks {
                ingest: Some(parking_stand_in(&tracker, Subsystem::Ingest)),
                publish: Some(parking_stand_in(&tracker, Subsystem::Publish)),
                peer: Some(parking_stand_in(&tracker, Subsystem::Peer)),
                endpoint: Some(parking_stand_in(&tracker, Subsystem::Endpoint)),
                retention: Some(parking_stand_in(&tracker, Subsystem::Retention)),
            };

            WaitFixture {
                settings: test_settings(dir),
                process,
                intents: GenerationIntents { config_update_rx },
                tracker,
                entry_tasks,
                config_update_tx,
                notify_terminate,
                notify_tls_reload,
            }
        }

        /// The teardown a wait fixture hands over, drained on the tracker its
        /// stand-ins are registered in.
        ///
        /// That tracker is what the drain cancels, so the stand-ins that were
        /// still parked when the wait ended return rather than holding the
        /// teardown open.
        fn fixture_teardown(fixture: &mut WaitFixture) -> GenerationTeardown {
            GenerationTeardown {
                web_controller: None,
                web_reaper_tracker: TaskTracker::new(),
                top_level_tracker: fixture.tracker.clone(),
                entry_tasks: fixture.take_retained(),
            }
        }

        /// The record a TLS reload leaves when the material it reread is the
        /// material the live server is already serving.
        const TLS_NOOP_RECORD: &str = "HTTPS reload: no TLS material changes detected";

        /// A live HTTPS server built from the fixture's current TLS material.
        async fn live_web(fixture: &WaitFixture, web_addr: SocketAddr) -> WebController {
            let tls = tls_reload::get_current_tls_material(&fixture.process.tls_watch);
            web::serve(
                test_schema(),
                web_addr,
                Arc::clone(&tls.certs),
                Duration::from_secs(30),
            )
            .await
            .expect("the test server should start")
        }

        /// Runs the wait against a live HTTPS server the reload has nothing to
        /// rebind for.
        ///
        /// `reload_https_server` returns as soon as it finds unchanged
        /// material behind a live controller, so the arm still runs and still
        /// leaves its completion record — without the bind, serve and
        /// graceful shutdown a restart costs, which a test that repeats the
        /// arm would otherwise pay for on every round.
        async fn wait_with_live_web(
            fixture: &mut WaitFixture,
            web_controller: &mut Option<WebController>,
            web_addr: SocketAddr,
        ) -> GenerationEnd {
            let schema = test_schema();
            wait_for_generation_end(
                &mut fixture.settings,
                &fixture.process,
                &mut fixture.intents,
                &mut fixture.entry_tasks,
                web_controller,
                &schema,
                web_addr,
                Duration::from_secs(30),
            )
            .await
        }

        /// How many times a precedence assertion is repeated in one test.
        ///
        /// Each round is one selection over two simultaneously ready arms, so
        /// an unbiased choice would have to fall the same way every time: at
        /// this count that is about one chance in thirty million.
        const PRECEDENCE_ROUNDS: usize = 25;

        /// Runs the wait with no HTTPS server and an address nothing binds.
        ///
        /// Every arm but the TLS reload ignores both, and the tests that drive
        /// those arms have no server to keep alive.
        async fn wait_without_web(fixture: &mut WaitFixture) -> GenerationEnd {
            let schema = test_schema();
            let mut web_controller = None;
            wait_for_generation_end(
                &mut fixture.settings,
                &fixture.process,
                &mut fixture.intents,
                &mut fixture.entry_tasks,
                &mut web_controller,
                &schema,
                ephemeral_addr(),
                Duration::from_secs(30),
            )
            .await
        }

        #[tokio::test]
        async fn a_terminate_intent_ends_the_wait() {
            let dir = tempdir().expect("tempdir");
            let mut fixture = wait_fixture(dir.path());

            // `notify_one` leaves a permit behind when nothing is waiting yet,
            // so the intent is already there when the wait first polls it.
            fixture.notify_terminate.notify_one();

            assert_eq!(
                wait_without_web(&mut fixture).await,
                GenerationEnd::Terminate
            );
            fixture.settle().await;
        }

        #[tokio::test]
        async fn generation_ending_closes_config_update_admission() {
            let dir = tempdir().expect("tempdir");
            let mut fixture = wait_fixture(dir.path());
            fixture.notify_terminate.notify_one();

            assert_eq!(
                wait_without_web(&mut fixture).await,
                GenerationEnd::Terminate
            );
            close_config_update_admission(&mut fixture.intents.config_update_rx);

            assert!(matches!(
                fixture
                    .config_update_tx
                    .try_send(fixture.settings.config.visible.clone()),
                Err(mpsc::error::TrySendError::Closed(_))
            ));
            fixture.settle().await;
        }

        /// An entry task ending is not an intent, but it ends the wait all the
        /// same — for each of the five, and for each class of outcome.
        ///
        /// Nothing is notified here: the only thing that happens is that one
        /// of the tasks the wait borrows returns. A wait that ignored it would
        /// leave the generation serving with nothing behind that subsystem's
        /// port. The outcome class is varied across the five so the serving
        /// phase covers all four classes.
        #[tokio::test]
        async fn an_entry_task_that_ends_ends_the_wait() {
            for (subsystem, outcome) in [
                (Subsystem::Ingest, "early_exit"),
                (Subsystem::Publish, "error"),
                (Subsystem::Peer, "panic"),
                (Subsystem::Endpoint, "error"),
                (Subsystem::Retention, "cancelled"),
            ] {
                let dir = tempdir().expect("tempdir");
                let mut fixture = wait_fixture(dir.path());
                // Installed before the stand-in is built: a panic and an abort
                // are both reported by the registration guard the moment they
                // happen, which is before the wait is even entered.
                let (logs, guard) = capture_logs();
                let id = match outcome {
                    "early_exit" => fixture.replace_entry_task(subsystem, async { Ok(()) }),
                    "error" => fixture.replace_entry_task(subsystem, async {
                        Err(anyhow!("the listener is gone"))
                    }),
                    "panic" => fixture
                        .replace_entry_task(subsystem, async { panic!("the entry task panicked") }),
                    _ => fixture.abort_entry_task(subsystem).await,
                };

                assert_eq!(
                    wait_without_web(&mut fixture).await,
                    GenerationEnd::EntryTaskExited(subsystem),
                    "{subsystem}/{outcome}"
                );

                let report = abnormal_report(&logs);
                assert_report_fields(&report, subsystem, id, "serving", outcome);
                fixture.settle().await;
                drop(guard);
            }
        }

        /// The peer arm is the one that may not be there at all.
        ///
        /// With peer unconfigured its slot is empty, which must leave the
        /// other three arms working rather than fabricate a handle or take
        /// the selection down.
        #[tokio::test]
        async fn an_absent_peer_entry_task_leaves_the_other_arms_watching() {
            let dir = tempdir().expect("tempdir");
            let mut fixture = wait_fixture(dir.path());
            fixture.entry_tasks.peer = None;
            let id = fixture.replace_entry_task(Subsystem::Publish, async { Ok(()) });

            let (logs, _guard) = capture_logs();
            assert_eq!(
                wait_without_web(&mut fixture).await,
                GenerationEnd::EntryTaskExited(Subsystem::Publish)
            );
            assert_report_fields(
                &abnormal_report(&logs),
                Subsystem::Publish,
                id,
                "serving",
                "early_exit",
            );
            fixture.settle().await;
        }

        #[tokio::test]
        async fn a_persisted_configuration_update_ends_the_wait() {
            let dir = tempdir().expect("tempdir");
            let mut fixture = wait_fixture(dir.path());
            write_config_file(&fixture.settings);

            let mut new_config = fixture.settings.config.visible.clone();
            new_config.ack_transmission = 2048;
            fixture
                .config_update_tx
                .send(new_config)
                .await
                .expect("the wait should still hold the receiver");

            assert_eq!(
                wait_without_web(&mut fixture).await,
                GenerationEnd::RestartForConfigUpdate
            );
            // The configuration update is what the next generation starts from, so the wait
            // must leave the persisted settings behind it.
            assert_eq!(fixture.settings.config.visible.ack_transmission, 2048);
            fixture.settle().await;
        }

        /// A configuration update that cannot be written down is not a shutdown.
        ///
        /// `cfg_path` names a file that was never created, so the backup that
        /// precedes the rewrite fails and the generation keeps serving the
        /// configuration it started with — until a terminate intent ends it
        /// for real.
        #[tokio::test]
        async fn a_configuration_update_that_cannot_be_persisted_keeps_serving() {
            let dir = tempdir().expect("tempdir");
            let mut fixture = wait_fixture(dir.path());
            let notify_terminate = Arc::clone(&fixture.notify_terminate);
            let config_update_tx = fixture.config_update_tx.clone();
            let mut new_config = fixture.settings.config.visible.clone();
            new_config.ack_transmission = 2048;

            let (logs, _guard) = capture_logs();
            let (end, ()) = tokio::join!(wait_without_web(&mut fixture), async {
                config_update_tx
                    .send(new_config)
                    .await
                    .expect("the wait should still hold the receiver");
                wait_for_logs(&logs, &[CONFIG_FAILURE_RECORD]).await;
                notify_terminate.notify_one();
            });

            assert_eq!(end, GenerationEnd::Terminate);
            assert_eq!(
                fixture.settings.config.visible.ack_transmission, 1024,
                "an update that was not persisted must not change the in-memory configuration"
            );
            fixture.settle().await;
        }

        /// A TLS reload rebinds the HTTPS server and keeps serving.
        ///
        /// It is the one arm that does not end the generation, so the wait has
        /// to come back around and still be able to observe the next intent.
        #[tokio::test]
        async fn a_tls_reload_intent_keeps_serving() {
            let dir = tempdir().expect("tempdir");
            let mut fixture = wait_fixture(dir.path());
            let notify_terminate = Arc::clone(&fixture.notify_terminate);
            let notify_tls_reload = Arc::clone(&fixture.notify_tls_reload);
            let schema = test_schema();
            let mut web_controller = None;
            let web_addr = free_addr();

            let (logs, _guard) = capture_logs();
            let (end, ()) = tokio::join!(
                wait_for_generation_end(
                    &mut fixture.settings,
                    &fixture.process,
                    &mut fixture.intents,
                    &mut fixture.entry_tasks,
                    &mut web_controller,
                    &schema,
                    web_addr,
                    Duration::from_secs(30),
                ),
                async {
                    notify_tls_reload.notify_one();
                    wait_for_logs(&logs, &["HTTPS reload: new GraphQL server started"]).await;
                    notify_terminate.notify_one();
                }
            );

            assert_eq!(end, GenerationEnd::Terminate);
            assert!(
                web_controller.is_some(),
                "the reload should have left a live server behind"
            );
            shutdown_web(web_controller.take()).await;
            fixture.settle().await;
        }

        /// A terminal intent decides the ending over a queued configuration
        /// update, every time.
        ///
        /// The configuration update is queued once and never consumed: `recv` is cancel
        /// safe, so an arm that is not polled takes no message, which is what
        /// lets the same queued message lose round after round.
        #[tokio::test]
        async fn a_terminal_intent_outranks_a_queued_configuration_update() {
            let dir = tempdir().expect("tempdir");
            let mut fixture = wait_fixture(dir.path());
            write_config_file(&fixture.settings);
            let before = fixture.settings.config.visible.ack_transmission;

            let mut new_config = fixture.settings.config.visible.clone();
            new_config.ack_transmission = before + 1;
            fixture
                .config_update_tx
                .send(new_config)
                .await
                .expect("the wait should still hold the receiver");

            for round in 0..PRECEDENCE_ROUNDS {
                fixture.notify_terminate.notify_one();
                assert_eq!(
                    wait_without_web(&mut fixture).await,
                    GenerationEnd::Terminate,
                    "round {round}"
                );
            }

            assert_eq!(
                fixture.settings.config.visible.ack_transmission, before,
                "the queued configuration update should never have been taken"
            );
            fixture.settle().await;
        }

        /// A terminal intent decides the ending over an entry handle that has
        /// already finished, every time — and that handle is still read at the
        /// teardown boundary afterwards.
        ///
        /// Precedence decides which ending the generation reports, not which
        /// outcomes get reported: the handle that lost is handed over, read
        /// after the drain, and reported there as an early exit rather than a
        /// clean stop, which is what degrades the generation.
        #[tokio::test(start_paused = true)]
        async fn a_terminal_intent_outranks_a_finished_entry_handle() {
            let dir = tempdir().expect("tempdir");
            let mut fixture = wait_fixture(dir.path());
            let id = fixture
                .finish_entry_task(Subsystem::Ingest, async { Ok(()) })
                .await;

            for round in 0..PRECEDENCE_ROUNDS {
                fixture.process.notify_terminate.notify_one();
                assert_eq!(
                    wait_without_web(&mut fixture).await,
                    GenerationEnd::Terminate,
                    "round {round}"
                );
            }
            assert!(
                fixture.entry_tasks.ingest.is_some(),
                "the arm that lost took nothing from the handle"
            );

            let database = test_database(&fixture.settings.config.visible.data_dir);
            let effects = RecordingEffects::new();
            let (logs, _guard) = capture_logs();
            let health = shutdown_generation(
                fixture_teardown(&mut fixture),
                GenerationEnd::Terminate,
                &database,
                &effects,
                TEST_DRAIN_REPORT_INTERVAL,
            )
            .await
            .expect("the teardown should not fail");

            assert_eq!(health, GenerationHealth::Degraded);
            assert_report_fields(
                &abnormal_report(&logs),
                Subsystem::Ingest,
                id,
                "after_drain",
                "early_exit",
            );
            // The four that were still parked stopped because the drain
            // cancelled them, so they are the clean shape.
            assert_eq!(
                records(&logs, CLEAN_RECORD).len(),
                4,
                "got: {}",
                captured(&logs)
            );
            // Teardown completes before the lifecycle reports degraded health.
            assert!(
                act_on_generation_end(degraded(GenerationEnd::Terminate)).is_err(),
                "a degraded terminate should fail the lifecycle"
            );
            assert_eq!(effects.calls(), vec![EffectCall::ShutdownDatabase]);
            // Five retained handles, and the six markers still in the one
            // order every ending shares.
            assert_marker_sequence(
                &logs,
                &full_marker_sequence(GenerationEnd::Terminate),
                "Terminate with five retained handles",
            );
        }

        /// A queued configuration update decides the ending over an entry
        /// handle that has already finished, every time.
        ///
        /// The configuration update is what restarts the subsystem that died, so taking the
        /// entry-task exit first would throw away the recovery the operator
        /// asked for. The handle is still reported after the drain.
        #[tokio::test(start_paused = true)]
        async fn a_configuration_update_outranks_a_finished_entry_handle() {
            let dir = tempdir().expect("tempdir");
            let mut fixture = wait_fixture(dir.path());
            write_config_file(&fixture.settings);
            let id = fixture
                .finish_entry_task(Subsystem::Publish, async { Ok(()) })
                .await;

            for round in 0..PRECEDENCE_ROUNDS {
                let new_config = fixture.settings.config.visible.clone();
                fixture
                    .config_update_tx
                    .send(new_config)
                    .await
                    .expect("the wait should still hold the receiver");
                assert_eq!(
                    wait_without_web(&mut fixture).await,
                    GenerationEnd::RestartForConfigUpdate,
                    "round {round}"
                );
            }
            assert!(fixture.entry_tasks.publish.is_some());

            let database = test_database(&fixture.settings.config.visible.data_dir);
            let effects = RecordingEffects::new();
            let (logs, _guard) = capture_logs();
            let health = shutdown_generation(
                fixture_teardown(&mut fixture),
                GenerationEnd::RestartForConfigUpdate,
                &database,
                &effects,
                TEST_DRAIN_REPORT_INTERVAL,
            )
            .await
            .expect("the teardown should not fail");

            assert_eq!(health, GenerationHealth::Degraded);
            assert_report_fields(
                &abnormal_report(&logs),
                Subsystem::Publish,
                id,
                "after_drain",
                "early_exit",
            );
            // The one row a degradation does not fail: the next generation
            // still starts, and the failure is logged rather than propagated.
            assert_eq!(
                act_on_generation_end(degraded(GenerationEnd::RestartForConfigUpdate))
                    .expect("a degraded configuration update should not fail the lifecycle"),
                ControlFlow::Continue(())
            );
        }

        /// A TLS reload runs before a queued configuration update, and the
        /// generation still ends as a configuration update.
        ///
        /// The two are ready together; the reload is the arm with a deadline,
        /// so it goes first, and the configuration update it delayed is taken
        /// on the next turn of the loop.
        #[tokio::test]
        async fn a_tls_reload_outranks_a_queued_configuration_update() {
            let dir = tempdir().expect("tempdir");
            let mut fixture = wait_fixture(dir.path());
            write_config_file(&fixture.settings);
            let web_addr = free_addr();
            let mut web_controller = Some(live_web(&fixture, web_addr).await);

            for round in 0..PRECEDENCE_ROUNDS {
                let new_config = fixture.settings.config.visible.clone();
                fixture
                    .config_update_tx
                    .send(new_config)
                    .await
                    .expect("the wait should still hold the receiver");
                fixture.notify_tls_reload.notify_one();

                let (logs, guard) = capture_logs();
                assert_eq!(
                    wait_with_live_web(&mut fixture, &mut web_controller, web_addr).await,
                    GenerationEnd::RestartForConfigUpdate,
                    "round {round}"
                );
                assert_eq!(
                    records(&logs, TLS_NOOP_RECORD).len(),
                    1,
                    "round {round}: the TLS reload should have run first, got: {}",
                    captured(&logs)
                );
                drop(guard);
            }
            shutdown_web(web_controller.take()).await;
            fixture.settle().await;
        }

        /// A TLS reload runs before an entry handle that has already finished,
        /// and the generation then ends on that handle.
        #[tokio::test]
        async fn a_tls_reload_outranks_a_finished_entry_handle() {
            let dir = tempdir().expect("tempdir");
            let mut fixture = wait_fixture(dir.path());
            let web_addr = free_addr();
            let mut web_controller = Some(live_web(&fixture, web_addr).await);

            for round in 0..PRECEDENCE_ROUNDS {
                let id = fixture
                    .finish_entry_task(Subsystem::Retention, async { Ok(()) })
                    .await;
                fixture.notify_tls_reload.notify_one();

                let (logs, guard) = capture_logs();
                assert_eq!(
                    wait_with_live_web(&mut fixture, &mut web_controller, web_addr).await,
                    GenerationEnd::EntryTaskExited(Subsystem::Retention),
                    "round {round}"
                );
                assert_precedes(
                    &logs,
                    TLS_NOOP_RECORD,
                    ABNORMAL_RECORD,
                    &format!("round {round}: the TLS reload should have run first"),
                );
                assert_report_fields(
                    &abnormal_report(&logs),
                    Subsystem::Retention,
                    id,
                    "serving",
                    "early_exit",
                );
                drop(guard);
            }
            shutdown_web(web_controller.take()).await;
            fixture.settle().await;
        }

        /// A terminal intent ready alongside a TLS reload ends the generation
        /// at once, and no reload runs.
        ///
        /// The TLS permit is never consumed, which is what says the arm was
        /// not merely lost but never reached.
        #[tokio::test]
        async fn a_terminal_intent_outranks_a_tls_reload() {
            let dir = tempdir().expect("tempdir");
            let mut fixture = wait_fixture(dir.path());

            let (logs, _guard) = capture_logs();
            for round in 0..PRECEDENCE_ROUNDS {
                fixture.notify_tls_reload.notify_one();
                fixture.process.notify_terminate.notify_one();
                assert_eq!(
                    wait_without_web(&mut fixture).await,
                    GenerationEnd::Terminate,
                    "round {round}"
                );
            }

            let output = captured(&logs);
            assert!(
                !output.contains("HTTPS reload"),
                "no TLS reload should have run, got: {output}"
            );
            fixture.settle().await;
        }

        /// A finished entry handle is detected while failing configuration
        /// updates are still pending.
        ///
        /// The configuration file is never created, so every write fails on
        /// the backup that precedes it — a failure of the path, not of timing.
        /// That arm does not end the generation and refills at once, so
        /// without the check that follows it the entry-task arms below would
        /// go unpolled for as long as the configuration updates keep coming.
        ///
        /// What is left in the receiver is what pins the check. Two configuration updates
        /// are queued before the wait is entered and the wait may take only
        /// the first: the check the failed write arms takes the configuration
        /// arm out of the round that follows, so the finished handle is
        /// reached with the second update still unread. Were the arm polled
        /// again instead, the second update would be taken as well and the
        /// receiver would come back empty. The leftover message and the count
        /// of failed writes are therefore what tell the two apart, neither of
        /// them depending on how the runtime schedules a sender.
        #[tokio::test]
        async fn a_finished_handle_is_detected_while_failing_config_updates_keep_arriving() {
            let dir = tempdir().expect("tempdir");
            let mut fixture = wait_fixture(dir.path());
            let id = fixture
                .finish_entry_task(Subsystem::Peer, async { Ok(()) })
                .await;
            fixture.queue_failing_config_updates(2);

            let (logs, _guard) = capture_logs();
            let end = tokio::time::timeout(READY_TIMEOUT, wait_without_web(&mut fixture))
                .await
                .expect(
                    "the wait should end on the finished handle, not on the updates running out",
                );

            assert_eq!(end, GenerationEnd::EntryTaskExited(Subsystem::Peer));
            assert!(
                fixture.intents.config_update_rx.try_recv().is_ok(),
                "a pending configuration update should have been left unread, so the handle was reached \
                 while configuration updates were still there to take"
            );
            assert_eq!(
                records(&logs, CONFIG_FAILURE_RECORD).len(),
                1,
                "exactly one configuration update should have been taken before the check, got: {}",
                captured(&logs)
            );
            assert_report_fields(
                &abnormal_report(&logs),
                Subsystem::Peer,
                id,
                "serving",
                "early_exit",
            );
            fixture.settle().await;
        }

        /// One failed configuration write on its own leaves the generation
        /// serving.
        ///
        /// The check that follows it finds nothing ready, so it returns to the
        /// selection immediately — and the next configuration update, sent once the
        /// configuration file exists, is applied normally.
        #[tokio::test]
        async fn a_failed_configuration_write_alone_keeps_the_generation_serving() {
            let dir = tempdir().expect("tempdir");
            let mut fixture = wait_fixture(dir.path());
            let config_update_tx = fixture.config_update_tx.clone();
            let settings = fixture.settings.clone();
            let mut applied = settings.config.visible.clone();
            applied.ack_transmission = settings.config.visible.ack_transmission + 1;

            let (logs, _guard) = capture_logs();
            let (end, ()) = tokio::join!(wait_without_web(&mut fixture), async {
                config_update_tx
                    .send(settings.config.visible.clone())
                    .await
                    .expect("the wait should still hold the receiver");
                wait_for_logs(&logs, &[CONFIG_FAILURE_RECORD]).await;

                // The path is writable now, so the next configuration update is persisted.
                write_config_file(&settings);
                config_update_tx
                    .send(applied)
                    .await
                    .expect("the wait should still hold the receiver");
            });

            assert_eq!(end, GenerationEnd::RestartForConfigUpdate);
            assert_eq!(
                fixture.settings.config.visible.ack_transmission,
                settings.config.visible.ack_transmission + 1,
                "the second configuration update should have been applied"
            );
            assert!(
                records(&logs, ABNORMAL_RECORD).is_empty(),
                "nothing ended abnormally, got: {}",
                captured(&logs)
            );
            fixture.settle().await;
        }

        /// A pending TLS reload outranks a finished entry handle in the check
        /// round that a configuration write failure arms.
        ///
        /// The other precedence tests reach that round with nothing above the
        /// handles ready, so what the check round does when a TLS reload is
        /// pending in it has been the production arm order's claim rather than
        /// a covered one. Reaching it is the whole difficulty: the failure
        /// branch logs, clears `poll_config_updates` and re-enters the
        /// selection with no await in between, so a permit installed from
        /// another task could only land there by luck.
        ///
        /// A [`RecordGate`] on the failure record is what removes the luck.
        /// The writer parks on the one record the branch emits; a plain OS
        /// thread — not a task, because the parked writer is holding the
        /// runtime thread — installs the TLS permit, and only then is the
        /// writer released. The round that follows is therefore entered with
        /// `poll_config_updates` false, a permit waiting on
        /// `notify_tls_reload`, and a retention handle already known to have
        /// finished.
        ///
        /// Everything the round is driven with is real: the configuration file
        /// is never created, so `Settings::update_config_file` fails on the
        /// backup that precedes the rewrite, and the live HTTPS server is
        /// serving the material the reload rereads, so the TLS arm leaves its
        /// no-op completion record without paying for a rebind.
        #[tokio::test]
        async fn a_tls_reload_outranks_a_finished_handle_in_the_armed_check() {
            let dir = tempdir().expect("tempdir");
            let mut fixture = wait_fixture(dir.path());
            let id = fixture
                .finish_entry_task(Subsystem::Retention, async { Ok(()) })
                .await;
            // One configuration update, so the single failure record the gate holds is also
            // the only one the wait can produce.
            fixture.queue_failing_config_updates(1);
            let web_addr = free_addr();
            let mut web_controller = Some(live_web(&fixture, web_addr).await);

            let (reached_tx, reached_rx) = sync_channel::<()>(1);
            let (released_tx, released_rx) = sync_channel::<()>(1);
            let gate = Arc::new(RecordGate {
                marker: CONFIG_FAILURE_RECORD,
                reached: reached_tx,
                released: Mutex::new(released_rx),
                crossed: AtomicBool::new(false),
            });
            let notify_tls_reload = Arc::clone(&fixture.notify_tls_reload);
            let helper = std::thread::spawn(move || {
                reached_rx
                    .recv_timeout(GATE_TIMEOUT)
                    .expect("the failure record should have reached the writer");
                // `notify_one` leaves a permit behind whether or not the round
                // that lost the race is still holding a waiter, so the arm the
                // next round polls is ready on its first poll.
                notify_tls_reload.notify_one();
                released_tx
                    .send(())
                    .expect("the writer should still be holding the failure record");
            });
            let (logs, _guard) = capture_logs_gated(Some(gate));

            let end = tokio::time::timeout(
                GENERATION_TIMEOUT,
                wait_with_live_web(&mut fixture, &mut web_controller, web_addr),
            )
            .await
            .expect("the armed check should end the wait on the finished handle");

            assert_eq!(end, GenerationEnd::EntryTaskExited(Subsystem::Retention));
            let output = captured(&logs);
            assert_eq!(
                records(&logs, CONFIG_FAILURE_RECORD).len(),
                1,
                "the one pending configuration update should have failed exactly once, got: {output}"
            );
            assert_precedes(
                &logs,
                CONFIG_FAILURE_RECORD,
                TLS_NOOP_RECORD,
                "the TLS reload should have run in the round the failed write armed",
            );
            assert_precedes(
                &logs,
                TLS_NOOP_RECORD,
                ABNORMAL_RECORD,
                "the pending TLS reload should outrank the finished handle",
            );
            assert_report_fields(
                &abnormal_report(&logs),
                Subsystem::Retention,
                id,
                "serving",
                "early_exit",
            );

            helper.join().expect("the helper thread should not panic");
            shutdown_web(web_controller.take()).await;
            fixture.settle().await;
        }

        /// A resolver that parks until the test releases it.
        ///
        /// `entered` fires the first time the resolver is reached, so a test
        /// can prove a request is genuinely in flight rather than infer it
        /// from a wall-clock sleep; `release` is what lets the request answer.
        /// A request that has not been released is what keeps
        /// [`WebController::shutdown`] from returning, which is how a TLS
        /// reload is held mid-flight without a production seam.
        #[derive(Clone)]
        struct ParkSignal {
            entered: Arc<Notify>,
            release: Arc<Notify>,
        }

        struct ParkQuery;

        #[Object]
        impl ParkQuery {
            async fn hello(&self) -> &'static str {
                "world"
            }

            async fn park(&self, ctx: &async_graphql::Context<'_>) -> &'static str {
                let (entered, release) = {
                    let signal = ctx
                        .data::<ParkSignal>()
                        .expect("the parking schema carries its signal");
                    (Arc::clone(&signal.entered), Arc::clone(&signal.release))
                };
                entered.notify_one();
                release.notified().await;
                "released"
            }
        }

        fn parking_schema(
            signal: &ParkSignal,
        ) -> Schema<ParkQuery, EmptyMutation, EmptySubscription> {
            Schema::build(ParkQuery, EmptyMutation, EmptySubscription)
                .data(signal.clone())
                .finish()
        }

        /// The graceful-shutdown timeout the held TLS reload runs under.
        ///
        /// Long enough that the parked request is never cut off before the
        /// test releases it, which is what makes the hold a hold rather than a
        /// race against a deadline.
        const WEB_HOLD_TIMEOUT: Duration = Duration::from_secs(30);

        /// What the test raises while the TLS reload is held mid-flight.
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        enum MidFlight {
            /// A configuration update whose write succeeds, over a
            /// finished handle.
            PersistedConfigUpdate,
            /// A configuration update whose write fails, so the check that
            /// follows it is what finds the finished handle.
            FailingConfigUpdate,
            /// Another SIGHUP alongside a configuration update whose write
            /// fails, so the reload outranks both.
            AnotherTlsReload,
        }

        /// What outranks what at the selection a non-ending arm returns to.
        ///
        /// The TLS reload is held mid-flight by a real request that has not
        /// been answered: `reload_https_server` shuts the live HTTPS server
        /// down gracefully, and `WebController::shutdown` cannot return while
        /// a request is still in its resolver. The graceful-shutdown record is
        /// what confirms the branch was entered, and the request that has not
        /// been released is what keeps it there — nothing here is inferred
        /// from a wall-clock sleep.
        ///
        /// The TLS material has to actually change for that path to run at
        /// all: with a live controller and unchanged material the reload
        /// returns before it touches the server. So a valid but different
        /// certificate set is written to the same paths before the SIGHUP.
        ///
        /// This is the order that applies immediately after the branch
        /// returns, not preemption of the reload that was running.
        // Three rounds of one drive, each with its own live server, parked
        // request and assertions; splitting them would mean three copies of the
        // setup rather than one.
        #[allow(clippy::too_many_lines)]
        #[tokio::test]
        async fn what_outranks_what_when_a_tls_reload_returns() {
            for injection in [
                MidFlight::PersistedConfigUpdate,
                MidFlight::FailingConfigUpdate,
                MidFlight::AnotherTlsReload,
            ] {
                let case = format!("{injection:?}");
                let dir = tempdir().expect("tempdir");
                let mut fixture = wait_fixture(dir.path());
                // A persisted update needs the file the rewrite backs up;
                // the other cases reach the failure arm without it.
                if injection == MidFlight::PersistedConfigUpdate {
                    write_config_file(&fixture.settings);
                }
                let id = fixture
                    .finish_entry_task(Subsystem::Ingest, async { Ok(()) })
                    .await;

                // A live HTTPS server with one request parked inside it.
                let tls = tls_reload::get_current_tls_material(&fixture.process.tls_watch);
                let web_addr = free_addr();
                let signal = ParkSignal {
                    entered: Arc::new(Notify::new()),
                    release: Arc::new(Notify::new()),
                };
                let mut web_controller = Some(
                    web::serve(
                        parking_schema(&signal),
                        web_addr,
                        Arc::clone(&tls.certs),
                        WEB_HOLD_TIMEOUT,
                    )
                    .await
                    .unwrap_or_else(|e| panic!("{case}: the parking server should start: {e:#}")),
                );
                let client = super::reload_https_server_tests::build_mtls_client(
                    &tls.cert_pem,
                    &tls.key_pem,
                    &tls.ca_pem,
                );
                let parked = task::spawn(async move {
                    client
                        .post(format!("https://{web_addr}/graphql"))
                        .header("Content-Type", "application/json")
                        .body(r#"{"query":"{ park }"}"#)
                        .send()
                        .await
                });
                tokio::time::timeout(READY_TIMEOUT, signal.entered.notified())
                    .await
                    .unwrap_or_else(|_| {
                        panic!("{case}: the request should have reached the resolver")
                    });

                // Valid but different material on the same paths, so the
                // reload has something to rebind for.
                write_node_pki(dir.path());
                fixture.notify_tls_reload.notify_one();

                let notify_tls_reload = Arc::clone(&fixture.notify_tls_reload);
                let config_update_tx = fixture.config_update_tx.clone();
                let release = Arc::clone(&signal.release);
                let mut injected = fixture.settings.config.visible.clone();
                injected.ack_transmission += 1;
                let before = fixture.settings.config.visible.ack_transmission;
                let schema = parking_schema(&signal);

                let (logs, guard) = capture_logs();
                let (end, ()) = tokio::time::timeout(GENERATION_TIMEOUT, async {
                    tokio::join!(
                        wait_for_generation_end(
                            &mut fixture.settings,
                            &fixture.process,
                            &mut fixture.intents,
                            &mut fixture.entry_tasks,
                            &mut web_controller,
                            &schema,
                            web_addr,
                            WEB_HOLD_TIMEOUT,
                        ),
                        async {
                            wait_for_logs(&logs, &["HTTPS reload: initiating graceful shutdown"])
                                .await;
                            match injection {
                                MidFlight::AnotherTlsReload => {
                                    notify_tls_reload.notify_one();
                                    config_update_tx
                                        .send(injected)
                                        .await
                                        .expect("the wait still holds the receiver");
                                }
                                _ => config_update_tx
                                    .send(injected)
                                    .await
                                    .expect("the wait still holds the receiver"),
                            }
                            release.notify_one();
                        }
                    )
                })
                .await
                .unwrap_or_else(|_| panic!("{case}: the wait should have ended"));

                let output = captured(&logs);
                match injection {
                    MidFlight::PersistedConfigUpdate => {
                        assert_eq!(end, GenerationEnd::RestartForConfigUpdate, "{case}");
                        assert!(
                            fixture.entry_tasks.ingest.is_some(),
                            "{case}: the update outranks the finished handle"
                        );
                        assert_eq!(
                            fixture.settings.config.visible.ack_transmission,
                            before + 1,
                            "{case}: the update should have been applied"
                        );
                    }
                    MidFlight::FailingConfigUpdate => {
                        assert_eq!(
                            end,
                            GenerationEnd::EntryTaskExited(Subsystem::Ingest),
                            "{case}"
                        );
                        assert!(
                            output.contains(CONFIG_FAILURE_RECORD),
                            "{case}: the check follows a write that failed, got: {output}"
                        );
                        assert_report_fields(
                            &abnormal_report(&logs),
                            Subsystem::Ingest,
                            id,
                            "serving",
                            "early_exit",
                        );
                    }
                    MidFlight::AnotherTlsReload => {
                        assert_eq!(
                            end,
                            GenerationEnd::EntryTaskExited(Subsystem::Ingest),
                            "{case}"
                        );
                        // The second reload has nothing to rebind — the files
                        // have not changed since the first one read them — so
                        // it returns at once. That it ran at all, and ran
                        // before the finished handle was taken, is the order
                        // under test.
                        assert_precedes(
                            &logs,
                            TLS_NOOP_RECORD,
                            ABNORMAL_RECORD,
                            &format!("{case}: the pending reload should have gone first"),
                        );
                        assert_report_fields(
                            &abnormal_report(&logs),
                            Subsystem::Ingest,
                            id,
                            "serving",
                            "early_exit",
                        );
                    }
                }
                drop(guard);

                fixture.settle().await;
                shutdown_web(web_controller.take()).await;
                tokio::time::timeout(READY_TIMEOUT, parked)
                    .await
                    .unwrap_or_else(|_| panic!("{case}: the released request should have answered"))
                    .unwrap_or_else(|e| panic!("{case}: the request task should join: {e}"))
                    .unwrap_or_else(|e| panic!("{case}: the request should succeed: {e}"));
            }
        }

        /// Every ending shuts the store down before the tail delay.
        ///
        /// This is the rule that replaced the one where a configuration update, a terminate
        /// and an early exit fell through to their delay with the store never
        /// flushed. Time is paused, so the tail costs no wall-clock time.
        #[tokio::test(start_paused = true)]
        async fn every_ending_shuts_the_database_down_before_its_tail() {
            let dir = tempdir().expect("tempdir");
            let settings = test_settings(dir.path());
            let database = test_database(&settings.config.visible.data_dir);

            for generation_end in ALL_ENDINGS {
                let ending = format!("{generation_end:?}");
                let effects = RecordingEffects::new();
                let (_logs, guard) = capture_logs();
                finish_generation(generation_end, &database, &effects)
                    .await
                    .unwrap_or_else(|e| panic!("{ending}: the tail should not fail: {e:#}"));

                assert_eq!(
                    effects.calls(),
                    vec![EffectCall::ShutdownDatabase],
                    "{ending}: the store should have been shut down exactly once"
                );
                drop(guard);
            }
        }

        /// Runs the real `Database::shutdown` through the production seam.
        /// Time is paused so the tail delay costs no wall-clock time.
        #[tokio::test(start_paused = true)]
        async fn a_terminate_tail_flushes_the_database() {
            let dir = tempdir().expect("tempdir");
            let settings = test_settings(dir.path());
            let database = test_database(&settings.config.visible.data_dir);

            let (logs, _guard) = capture_logs();
            finish_generation(GenerationEnd::Terminate, &database, &HostEffects)
                .await
                .expect("the terminate tail should flush the database");

            assert!(captured(&logs).contains("shutting the database down (Terminate)"));
        }

        /// The whole sequence, for every ending, at the boundary the lifecycle
        /// calls.
        ///
        /// Both trackers are empty and no drain round can go pending, so this
        /// is also what says the markers do not depend on one: all six appear
        /// with neither of the drain's own report lines anywhere in the log.
        /// Time is paused, so the tails cost nothing.
        #[tokio::test(start_paused = true)]
        async fn the_shutdown_sequence_runs_in_order_for_every_ending() {
            let dir = tempdir().expect("tempdir");
            let settings = test_settings(dir.path());
            let database = test_database(&settings.config.visible.data_dir);

            for generation_end in ALL_ENDINGS {
                let ending = format!("{generation_end:?}");
                let effects = RecordingEffects::new();
                let (logs, guard) = capture_logs();

                let health = shutdown_generation(
                    empty_teardown(),
                    generation_end,
                    &database,
                    &effects,
                    TEST_DRAIN_REPORT_INTERVAL,
                )
                .await
                .unwrap_or_else(|e| panic!("{ending}: the teardown should not fail: {e:#}"));
                assert_eq!(
                    health,
                    GenerationHealth::Clean,
                    "{ending}: a teardown with nothing to read back is not degraded"
                );
                let flow = act_on_generation_end(clean(generation_end));

                assert_marker_sequence(&logs, &full_marker_sequence(generation_end), &ending);
                let output = captured(&logs);
                assert!(
                    !output.contains("shutdown drain round")
                        && !output.contains("shutdown drain complete"),
                    "{ending}: two empty trackers should report no drain round, got: {output}"
                );

                // A second recorder, read only for what it alone can say:
                // which operations were invoked. Its order is never used.
                let expected_calls = vec![EffectCall::ShutdownDatabase];
                assert_eq!(effects.calls(), expected_calls, "{ending}");

                match generation_end {
                    // The configuration update ends here, at the boundary: no second
                    // generation is started, and the store was shut down once.
                    GenerationEnd::RestartForConfigUpdate => assert_eq!(
                        flow.unwrap_or_else(|e| panic!("{ending}: {e:#}")),
                        ControlFlow::Continue(()),
                        "{ending}: a configuration update should ask for another generation"
                    ),
                    GenerationEnd::EntryTaskExited(subsystem) => {
                        let error = flow
                            .err()
                            .unwrap_or_else(|| panic!("{ending}: an early exit should fail"));
                        assert!(
                            error
                                .to_string()
                                .contains(&format!("the {subsystem} subsystem ended")),
                            "{ending}: got: {error:#}"
                        );
                    }
                    GenerationEnd::Terminate => assert_eq!(
                        flow.unwrap_or_else(|e| panic!("{ending}: {e:#}")),
                        ControlFlow::Break(()),
                        "{ending}: this ending should end the lifecycle"
                    ),
                }
                drop(guard);
            }
        }

        /// A store that cannot be shut down stops the sequence where it is.
        ///
        /// The teardown returns the failure, so `act_on_generation_end` is
        /// never reached: termination stops at teardown, and a configuration
        /// update starts no next generation. Five markers and no sixth, on
        /// every ending.
        #[tokio::test(start_paused = true)]
        async fn a_failed_database_shutdown_takes_no_action_on_any_ending() {
            let dir = tempdir().expect("tempdir");
            let settings = test_settings(dir.path());
            let database = test_database(&settings.config.visible.data_dir);

            for generation_end in ALL_ENDINGS {
                let ending = format!("{generation_end:?}");
                let effects = RecordingEffects::failing();
                let (logs, guard) = capture_logs();

                let error = shutdown_generation(
                    empty_teardown(),
                    generation_end,
                    &database,
                    &effects,
                    TEST_DRAIN_REPORT_INTERVAL,
                )
                .await
                .err()
                .unwrap_or_else(|| {
                    panic!("{ending}: a failed database shutdown should end the teardown")
                });

                assert!(
                    error.to_string().contains(SHUTDOWN_FAILURE),
                    "{ending}: the seam's failure should be what propagates, got: {error:#}"
                );
                assert_marker_sequence(&logs, &TEARDOWN_MARKERS, &ending);
                assert_eq!(
                    effects.calls(),
                    vec![EffectCall::ShutdownDatabase],
                    "{ending}: no new generation may follow a store whose state is unknown"
                );
                assert!(
                    captured(&logs).contains("Database shutdown failed"),
                    "{ending}: the failure should be reported where it happened"
                );
                drop(guard);
            }
        }

        /// A retained handle that came back badly is reported, degrades the
        /// generation, and suppresses nothing.
        ///
        /// The three abnormal completions a handle can carry, against the two
        /// shapes of final action: termination and the next generation.
        /// The rest of the teardown and the database shutdown still run, the
        /// action is still taken, and the record names the task at
        /// `phase="after_drain"`.
        #[tokio::test(start_paused = true)]
        async fn a_failed_retained_handle_is_reported_and_suppresses_no_action() {
            let dir = tempdir().expect("tempdir");
            let settings = test_settings(dir.path());
            let database = test_database(&settings.config.visible.data_dir);
            let tracker = TaskTracker::new();

            for outcome in ["error", "panic", "cancelled"] {
                for generation_end in [
                    GenerationEnd::Terminate,
                    GenerationEnd::RestartForConfigUpdate,
                ] {
                    let case = format!("{outcome}/{generation_end:?}");
                    // Installed before the stand-in is built: a panic and an
                    // abort are reported by the registration guard the moment
                    // they happen, not when the handle is read back.
                    let (logs, guard) = capture_logs();
                    let handle = match outcome {
                        "error" => stand_in(&tracker, Subsystem::Retention, async {
                            Err(anyhow!("a retention pass failed"))
                        }),
                        "panic" => stand_in(&tracker, Subsystem::Retention, async {
                            panic!("the retention task panicked")
                        }),
                        _ => {
                            // Aborted before the teardown reads it, so the
                            // join returns a cancellation `JoinError`.
                            let handle =
                                stand_in(&tracker, Subsystem::Retention, std::future::pending());
                            handle.abort();
                            handle
                        }
                    };
                    let id = handle.id();

                    let effects = RecordingEffects::new();
                    let health = shutdown_generation(
                        teardown_with_entry_tasks(vec![retained(handle, false)]),
                        generation_end,
                        &database,
                        &effects,
                        TEST_DRAIN_REPORT_INTERVAL,
                    )
                    .await
                    .unwrap_or_else(|e| panic!("{case}: the teardown should not fail: {e:#}"));
                    assert_eq!(
                        health,
                        GenerationHealth::Degraded,
                        "{case}: an abnormal handle degrades the generation"
                    );
                    let flow = act_on_generation_end(GenerationOutcome {
                        ending: generation_end,
                        health,
                    });

                    assert_report_fields(
                        &abnormal_report(&logs),
                        Subsystem::Retention,
                        id,
                        "after_drain",
                        outcome,
                    );
                    assert_marker_sequence(&logs, &full_marker_sequence(generation_end), &case);
                    assert_lifecycle_record(&sole_record(&logs, DEGRADED_RECORD), generation_end);

                    if generation_end == GenerationEnd::Terminate {
                        assert_eq!(
                            effects.calls(),
                            vec![EffectCall::ShutdownDatabase],
                            "{case}: the database should still have been shut down"
                        );
                        let error = flow.err().unwrap_or_else(|| {
                            panic!("{case}: a degraded terminate should fail the lifecycle")
                        });
                        assert!(
                            error.to_string().contains("degraded"),
                            "{case}: got: {error:#}"
                        );
                    } else {
                        assert_eq!(
                            flow.unwrap_or_else(|e| panic!("{case}: {e:#}")),
                            ControlFlow::Continue(()),
                            "{case}: the next generation should still start"
                        );
                    }
                    drop(guard);
                }
            }
        }

        /// A retained handle that stopped because the drain cancelled it is
        /// not a failure.
        ///
        /// It is the one shape reported at `info!`, with `outcome="clean"`,
        /// and it leaves the generation undegraded and the lifecycle result a
        /// success. The stand-in waits for its token, so it returns `Ok(())`
        /// only because the drain cancelled it.
        #[tokio::test(start_paused = true)]
        async fn a_retained_handle_that_stopped_on_cancellation_is_clean() {
            let dir = tempdir().expect("tempdir");
            let settings = test_settings(dir.path());
            let database = test_database(&settings.config.visible.data_dir);

            let top_level_tracker = TaskTracker::new();
            let handle = top_level_tracker
                .spawn_observed("retention", |cancel| async move {
                    cancel.cancelled().await;
                    Ok(())
                })
                .expect("a fresh tracker admits the retention stand-in");
            let id = handle.id();

            let effects = RecordingEffects::new();
            let (logs, _guard) = capture_logs();
            let health = shutdown_generation(
                GenerationTeardown {
                    web_controller: None,
                    web_reaper_tracker: TaskTracker::new(),
                    top_level_tracker,
                    entry_tasks: vec![retained(handle, false)],
                },
                GenerationEnd::Terminate,
                &database,
                &effects,
                TEST_DRAIN_REPORT_INTERVAL,
            )
            .await
            .expect("the teardown should not fail");

            assert_eq!(health, GenerationHealth::Clean);
            assert_report_fields(
                &sole_record(&logs, CLEAN_RECORD),
                Subsystem::Retention,
                id,
                "after_drain",
                "clean",
            );
            assert!(
                records(&logs, ABNORMAL_RECORD).is_empty(),
                "a cancelled task that stopped is not abnormal, got: {}",
                captured(&logs)
            );
            assert_eq!(
                act_on_generation_end(clean(GenerationEnd::Terminate))
                    .expect("a clean terminate should not fail"),
                ControlFlow::Break(())
            );
        }

        /// An `Ok(())` from a handle that had already finished when the wait
        /// ended is an early exit, not a clean stop.
        ///
        /// Cancellation happens inside the drain, so a task that was already
        /// finished cannot have finished because of it. The two cases differ
        /// only in that flag, and they are read as different outcomes.
        #[tokio::test(start_paused = true)]
        async fn an_already_finished_handle_reads_as_an_early_exit() {
            let dir = tempdir().expect("tempdir");
            let settings = test_settings(dir.path());
            let database = test_database(&settings.config.visible.data_dir);
            let tracker = TaskTracker::new();
            let handle = finished_stand_in(&tracker, Subsystem::Publish, async { Ok(()) }).await;
            let id = handle.id();

            let effects = RecordingEffects::new();
            let (logs, _guard) = capture_logs();
            let health = shutdown_generation(
                teardown_with_entry_tasks(vec![retained(handle, true)]),
                GenerationEnd::Terminate,
                &database,
                &effects,
                TEST_DRAIN_REPORT_INTERVAL,
            )
            .await
            .expect("the teardown should not fail");

            assert_eq!(health, GenerationHealth::Degraded);
            assert_report_fields(
                &abnormal_report(&logs),
                Subsystem::Publish,
                id,
                "after_drain",
                "early_exit",
            );
        }

        /// What the lifecycle returns for a degraded generation, per ending.
        ///
        /// The final action is taken on every row; only the result differs,
        /// and the configuration update is the one row a degradation does not
        /// fail. One outcome class is enough here: the ending contract does
        /// not vary by class.
        #[tokio::test(start_paused = true)]
        async fn a_degraded_generation_still_takes_its_action() {
            let dir = tempdir().expect("tempdir");
            let settings = test_settings(dir.path());
            let database = test_database(&settings.config.visible.data_dir);
            let tracker = TaskTracker::new();

            for generation_end in ALL_ENDINGS {
                let ending = format!("{generation_end:?}");
                let handle = stand_in(&tracker, Subsystem::Ingest, async {
                    Err(anyhow!("the listener is gone"))
                });

                let effects = RecordingEffects::new();
                let (logs, guard) = capture_logs();
                let health = shutdown_generation(
                    teardown_with_entry_tasks(vec![retained(handle, false)]),
                    generation_end,
                    &database,
                    &effects,
                    TEST_DRAIN_REPORT_INTERVAL,
                )
                .await
                .unwrap_or_else(|e| panic!("{ending}: the teardown should not fail: {e:#}"));
                assert_eq!(health, GenerationHealth::Degraded, "{ending}");

                let flow = act_on_generation_end(degraded(generation_end));
                let expected_calls = vec![EffectCall::ShutdownDatabase];
                assert_eq!(
                    effects.calls(),
                    expected_calls,
                    "{ending}: the ending's action is taken whatever the health"
                );

                if generation_end == GenerationEnd::RestartForConfigUpdate {
                    assert_eq!(
                        flow.unwrap_or_else(|e| panic!("{ending}: {e:#}")),
                        ControlFlow::Continue(()),
                        "{ending}: a degraded configuration update still hands over to the next generation"
                    );
                } else {
                    assert!(
                        flow.is_err(),
                        "{ending}: a degraded generation should fail the lifecycle"
                    );
                }
                assert_lifecycle_record(&sole_record(&logs, DEGRADED_RECORD), generation_end);
                drop(guard);
            }
        }

        /// A store that cannot be shut down still suppresses the action, even
        /// when the generation is also degraded.
        #[tokio::test(start_paused = true)]
        async fn a_failed_database_shutdown_beats_a_degraded_generation() {
            let dir = tempdir().expect("tempdir");
            let settings = test_settings(dir.path());
            let database = test_database(&settings.config.visible.data_dir);
            let tracker = TaskTracker::new();
            let handle = stand_in(&tracker, Subsystem::Ingest, async {
                Err(anyhow!("the listener is gone"))
            });
            let id = handle.id();

            let effects = RecordingEffects::failing();
            let (logs, _guard) = capture_logs();
            let error = shutdown_generation(
                teardown_with_entry_tasks(vec![retained(handle, false)]),
                GenerationEnd::Terminate,
                &database,
                &effects,
                TEST_DRAIN_REPORT_INTERVAL,
            )
            .await
            .expect_err("a failed database shutdown should end the teardown");

            assert!(
                error.to_string().contains(SHUTDOWN_FAILURE),
                "the seam's failure should be what propagates, got: {error:#}"
            );
            assert_eq!(
                effects.calls(),
                vec![EffectCall::ShutdownDatabase],
                "no new generation may follow a store whose state is unknown"
            );
            // The handle was still read, before the store was touched.
            assert_report_fields(
                &abnormal_report(&logs),
                Subsystem::Ingest,
                id,
                "after_drain",
                "error",
            );
        }

        /// A task that has completed and left the registry is still reported
        /// with its name, id and elapsed time.
        ///
        /// The registration guard removes the registry entry as the task
        /// returns, which is the very moment the boundary reads the handle, so
        /// nothing about the task is recoverable from the tracker by then. The
        /// copy the observed handle carries is what survives that.
        #[tokio::test]
        async fn a_observed_handle_names_a_task_the_registry_has_forgotten() {
            let tracker = TaskTracker::new();
            let handle = finished_stand_in(&tracker, Subsystem::Peer, async { Ok(()) }).await;
            let id = handle.id();
            assert_eq!(
                tracker.pending_count(),
                0,
                "the task should have left the registry"
            );

            let (logs, _guard) = capture_logs();
            assert!(observe_entry_task(retained(handle, true)).await);
            assert_report_fields(
                &abnormal_report(&logs),
                Subsystem::Peer,
                id,
                "after_drain",
                "early_exit",
            );

            // The other half: `spawn` is untouched, so a caller that wants a
            // bare handle still gets one.
            let plain: JoinHandle<Result<()>> = tracker
                .spawn("plain", |_cancel| async { Ok(()) })
                .expect("the tracker still admits a plain spawn");
            plain
                .await
                .expect("the plain task should join")
                .expect("the plain task should succeed");
        }

        /// The store is shut down only after the drain reports the tracker
        /// empty on every ending.
        ///
        /// The stand-in retention task is written the way the real one is: it
        /// waits for cancellation, and then waits out a cleanup already
        /// running on the blocking pool before returning. The sequence must
        /// not reach the database shutdown until that blocking cleanup has
        /// finished, so the test releases the blocking work only after
        /// checking that the sequence is still waiting. The phase marker is
        /// the observable, which is why this holds for a terminate and a
        /// configuration update.
        #[allow(clippy::too_many_lines)]
        #[tokio::test]
        async fn the_database_is_shut_down_only_after_the_drain_reports_the_tracker_empty() {
            let dir = tempdir().expect("tempdir");
            let settings = test_settings(dir.path());
            let database = test_database(&settings.config.visible.data_dir);
            let shutdown_marker = format!("{SHUTDOWN_PHASE}: shutting the database down");

            for generation_end in [
                GenerationEnd::Terminate,
                GenerationEnd::RestartForConfigUpdate,
            ] {
                let ending = format!("{generation_end:?}");
                let tracker = TaskTracker::new();

                let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
                let cleanup_started = Arc::new(AtomicBool::new(false));
                let cleanup_finished = Arc::new(AtomicBool::new(false));
                let retain_task_handle = tracker
                    .spawn_observed("retention", {
                        let db = database.clone();
                        let cleanup_started = Arc::clone(&cleanup_started);
                        let cleanup_finished = Arc::clone(&cleanup_finished);
                        move |cancel| async move {
                            cancel.cancelled().await;
                            // The handle is awaited, never aborted: the
                            // blocking cleanup holds a database handle.
                            task::spawn_blocking(move || {
                                cleanup_started.store(true, Ordering::SeqCst);
                                let _ = release_rx.recv();
                                // Touching the store is the point: it is what
                                // would race a store flushed too early.
                                db.sensors_store().expect("sensors store");
                                cleanup_finished.store(true, Ordering::SeqCst);
                            })
                            .await?;
                            Ok(())
                        }
                    })
                    .expect("a fresh tracker admits the retention task");
                let retain_task_id = retain_task_handle.id();

                let effects = RecordingEffects::new();
                let (logs, guard) = capture_logs();
                let shutdown = task::spawn({
                    let database = database.clone();
                    let effects = effects.clone();
                    let top_level_tracker = tracker.clone();
                    async move {
                        shutdown_generation(
                            GenerationTeardown {
                                web_controller: None,
                                web_reaper_tracker: TaskTracker::new(),
                                top_level_tracker,
                                entry_tasks: vec![retained(retain_task_handle, false)],
                            },
                            generation_end,
                            &database,
                            &effects,
                            TEST_DRAIN_REPORT_INTERVAL,
                        )
                        .await
                    }
                });

                // Cancellation has to reach the stand-in and its blocking
                // cleanup has to be running before the ordering under test
                // means anything.
                assert!(
                    poll_until(READY_TIMEOUT, || cleanup_started.load(Ordering::SeqCst)).await,
                    "{ending}: the drain should have cancelled the retention stand-in"
                );

                // The drain is the only thing between the sequence and the
                // tail, so a sequence that did not wait for it would leave the
                // phase it is parked in: by announcing the database shutdown,
                // by reaching the seam, or by emitting any marker beyond the
                // two the phases before the drain already left. The window
                // below is watched rather than slept through — whichever of
                // the three happened first would end it there — so an advance
                // anywhere inside it fails, not only one that is still the
                // state of the world when a single check runs.
                let advanced = || {
                    captured(&logs).contains(&shutdown_marker)
                        || !effects.calls().is_empty()
                        || phase_markers(&logs).len() > 2
                };
                assert!(
                    !poll_until(FORBIDDEN_WINDOW, advanced).await,
                    "{ending}: the sequence advanced past the drain while a blocking cleanup was \
                     still running, markers {:#?}, seam calls {:?}",
                    phase_markers(&logs),
                    effects.calls()
                );
                let markers = phase_markers(&logs);
                assert_eq!(
                    markers.len(),
                    2,
                    "{ending}: the sequence should be waiting on the top-level drain, got: \
                     {markers:#?}"
                );

                release_tx
                    .send(())
                    .expect("the blocking cleanup is waiting");
                wait_for_logs(&logs, &[shutdown_marker.as_str()]).await;
                // The marker says the phase was entered; the seam is what says
                // the store was actually handed over to be shut down.
                assert!(
                    poll_until(READY_TIMEOUT, || effects
                        .calls()
                        .contains(&EffectCall::ShutdownDatabase))
                    .await,
                    "{ending}: the store should have been shut down once the cleanup was released"
                );
                assert!(
                    cleanup_finished.load(Ordering::SeqCst),
                    "{ending}: the blocking cleanup should have run to the end first"
                );
                assert_report_fields(
                    &sole_record(&logs, CLEAN_RECORD),
                    Subsystem::Retention,
                    retain_task_id,
                    "after_drain",
                    "clean",
                );

                // What is left of the tail is a delay, and this test is not
                // waiting it out.
                shutdown.abort();
                drop(guard);
            }
        }

        /// Each drain phase waits on its own tracker, in the order the
        /// sequence puts them in.
        ///
        /// Both trackers are empty in the sequence test above, so nothing there
        /// would notice a phase draining the wrong one. Here the web reaper
        /// tracker holds a stand-in written the way the real reaper is — it
        /// ignores its cancellation token, because a `SIGKILL` followed by
        /// `wait()` must not be abandoned mid-reap — and the sequence has to
        /// stop at it: the top-level tracker is not even closed to new
        /// admissions until the reaping has finished, which is what says
        /// subsystem cancellation had not begun.
        #[tokio::test]
        async fn the_web_reaper_drain_waits_on_its_own_tracker_before_the_top_level_one() {
            let dir = tempdir().expect("tempdir");
            let settings = test_settings(dir.path());
            let database = test_database(&settings.config.visible.data_dir);

            let web_reaper_tracker = TaskTracker::new();
            let top_level_tracker = TaskTracker::new();
            let (release_tx, release_rx) = oneshot::channel::<()>();
            let reaping = Arc::new(AtomicBool::new(false));
            web_reaper_tracker
                .spawn("pcap reaper", {
                    let reaping = Arc::clone(&reaping);
                    move |_cancel| async move {
                        reaping.store(true, Ordering::SeqCst);
                        let _ = release_rx.await;
                    }
                })
                .expect("a fresh tracker admits the reaper stand-in");

            let effects = RecordingEffects::new();
            let (logs, _guard) = capture_logs();
            let shutdown = task::spawn({
                let database = database.clone();
                let effects = effects.clone();
                let web_reaper_tracker = web_reaper_tracker.clone();
                let top_level_tracker = top_level_tracker.clone();
                async move {
                    shutdown_generation(
                        GenerationTeardown {
                            web_controller: None,
                            web_reaper_tracker,
                            top_level_tracker,
                            entry_tasks: Vec::new(),
                        },
                        GenerationEnd::Terminate,
                        &database,
                        &effects,
                        TEST_DRAIN_REPORT_INTERVAL,
                    )
                    .await
                }
            });

            assert!(
                poll_until(READY_TIMEOUT, || reaping.load(Ordering::SeqCst)).await,
                "the reaper drain should have started its stand-in"
            );
            assert!(
                web_reaper_tracker.is_closed(),
                "the reaper drain should have closed its own tracker to new admissions"
            );

            // Nothing stands between this phase and the rest of the teardown,
            // so a sequence that did not wait would show it in one of two
            // ways: subsystem cancellation closing the top-level tracker, or
            // the next phase marker. Both are watched for the whole window
            // rather than looked at once at the end of a settle delay, so
            // either one, at any point inside it, fails here.
            let advanced = || top_level_tracker.is_closed() || phase_markers(&logs).len() > 1;
            assert!(
                !poll_until(FORBIDDEN_WINDOW, advanced).await,
                "the teardown left the reaper phase while a `tcpdump` child was still being \
                 reaped, markers {:#?}",
                phase_markers(&logs)
            );
            let markers = phase_markers(&logs);
            assert_eq!(
                markers.len(),
                1,
                "the sequence should be waiting on the reaper drain, got: {markers:#?}"
            );

            release_tx.send(()).expect("the reaper stand-in is waiting");
            assert!(
                poll_until(READY_TIMEOUT, || top_level_tracker.is_closed()).await,
                "the top-level drain should have closed its tracker once the reaping was done"
            );
            wait_for_logs(
                &logs,
                &[&format!("{SHUTDOWN_PHASE}: shutting the database down")],
            )
            .await;

            // What is left of the tail is a delay, and this test is not waiting
            // it out.
            shutdown.abort();
        }

        /// A retention failure is reported when it happens, not at shutdown.
        ///
        /// The generation's accounting for the retention handle runs only when
        /// the generation ends, so on a node that is simply left running an
        /// error reported only there would sit unread for as long as the node
        /// stays up. The retention period used here overflows the nanosecond
        /// arithmetic the entry task does before its first tick, which is the
        /// cheapest failure that reaches the same return path a failed cleanup
        /// pass does.
        #[tokio::test]
        async fn a_retention_failure_is_reported_when_it_happens() {
            let dir = tempdir().expect("tempdir");
            let settings = test_settings(dir.path());
            let database = test_database(&settings.config.visible.data_dir);

            let (logs, _guard) = capture_logs();
            let result = run_retention(
                ONE_DAY,
                Duration::from_secs(u64::MAX),
                ONE_DAY * 365,
                database,
                CancellationToken::new(),
                Arc::new(CustomerDeletionCoordinator::new()),
            )
            .await;

            assert!(
                result.is_err(),
                "a retention period that cannot be expressed in nanoseconds should fail"
            );
            let output = captured(&logs);
            assert!(
                output.contains("Retention terminated unexpectedly"),
                "the failure should be reported where it happened, got: {output}"
            );
        }

        /// A data directory whose compression setting no longer matches the
        /// configuration ends the generation before the database is opened.
        #[tokio::test]
        async fn a_generation_refuses_a_changed_compression_setting() {
            let dir = tempdir().expect("tempdir");
            let process = test_process_context(dir.path(), Arc::new(Notify::new()));
            let mut settings = test_settings(dir.path());
            fs::write(
                settings.config.visible.data_dir.join("COMPRESSION"),
                "enabled",
            )
            .expect("write compression metadata");

            let (logs, _guard) = capture_logs();
            let error = run_generation(&mut settings, &process, &HostEffects)
                .await
                .expect_err("a compression mismatch should end the generation");

            assert!(error.to_string().contains("compression validation failed"));
            assert!(
                captured(&logs).contains("Compression validation failed"),
                "the mismatch itself should be reported, not just the summary"
            );
        }

        /// A data directory written by a release too old to migrate from ends
        /// the generation before the database is opened.
        #[tokio::test]
        async fn a_generation_stops_when_the_data_directory_cannot_be_migrated() {
            let dir = tempdir().expect("tempdir");
            let process = test_process_context(dir.path(), Arc::new(Notify::new()));
            let mut settings = test_settings(dir.path());
            fs::write(settings.config.visible.data_dir.join("VERSION"), "0.1.0")
                .expect("write version file");

            let (logs, _guard) = capture_logs();
            let error = run_generation(&mut settings, &process, &HostEffects)
                .await
                .expect_err("an unsupported data directory should end the generation");

            assert!(error.to_string().contains("migration failed"));
            assert!(
                captured(&logs).contains("Migration failed"),
                "the migration error itself should be reported, not just the summary"
            );
        }

        /// Exercise the actual recovery observer in `run_generation`: a bad
        /// job must be reported even though no per-customer worker ever starts,
        /// and retention and the rest of the generation must still run.
        #[tokio::test]
        async fn a_recovery_read_failure_is_logged_and_retention_still_runs() {
            let dir = tempdir().expect("tempdir");
            let notify_terminate = Arc::new(Notify::new());
            let process = test_process_context(dir.path(), Arc::clone(&notify_terminate));
            let mut settings = test_settings(dir.path());
            let database = test_database(&settings.config.visible.data_dir);
            database
                .put_cf_for_test("customer deletion jobs", &7_u32.to_be_bytes(), b"invalid")
                .expect("seed unreadable job");
            drop(database);

            let (logs, _guard) = capture_logs();
            let (outcome, ()) = tokio::join!(
                tokio::time::timeout(
                    GENERATION_TIMEOUT,
                    run_generation(&mut settings, &process, &HostEffects)
                ),
                async {
                    wait_for_logs(
                        &logs,
                        &[
                            "Failed to recover in-progress customer data deletions",
                            "Ingest listening on",
                            "Publish listening on",
                            "Database cleanup completed.",
                        ],
                    )
                    .await;
                    notify_terminate.notify_one();
                }
            );
            assert_eq!(
                outcome
                    .expect("generation should stop")
                    .expect("generation outcome"),
                clean(GenerationEnd::Terminate)
            );
            let report = sole_record(
                &logs,
                "Failed to recover in-progress customer data deletions",
            );
            assert!(report.contains("ERROR"), "{report}");
            assert!(
                report.contains("invalid customer deletion job for customer 7"),
                "{report}"
            );
            assert_precedes(
                &logs,
                "Failed to recover in-progress customer data deletions",
                "Database cleanup completed.",
                "recovery read failure",
            );
        }

        /// A terminate intent taken through the real lifecycle, with the
        /// production seam and real subsystems in the tracker.
        ///
        /// Nothing is asserted about whether a drain round went pending: with
        /// real subsystems that is a race against the reporting cadence, and
        /// the empty-tracker boundary test is what shows the markers do not
        /// depend on it.
        #[tokio::test]
        async fn a_generation_ends_on_a_terminate_intent() {
            let dir = tempdir().expect("tempdir");
            let notify_terminate = Arc::new(Notify::new());
            let process = test_process_context(dir.path(), Arc::clone(&notify_terminate));
            let mut settings = test_settings(dir.path());

            let (logs, _guard) = capture_logs();
            // `join!` drives both on this task: the lifecycle runs while the
            // other side watches the log for readiness and then sends the
            // intent that ends it.
            let (outcome, ()) = tokio::join!(
                tokio::time::timeout(
                    GENERATION_TIMEOUT,
                    run_lifecycle(&mut settings, &process, &HostEffects)
                ),
                async {
                    wait_for_logs(
                        &logs,
                        &[
                            "Ingest listening on",
                            "Publish listening on",
                            "Database cleanup completed.",
                        ],
                    )
                    .await;
                    notify_terminate.notify_one();
                }
            );
            outcome
                .expect("a terminate intent should end the lifecycle")
                .expect("the lifecycle should not fail");

            let output = captured(&logs);
            assert!(
                output.contains("Termination signal: daemon exit"),
                "the terminate arm should have run, got: {output}"
            );
            assert!(
                records(&logs, CLEAN_RECORD).len() == 3,
                "the three entry tasks should each have stopped cleanly, got: {output}"
            );
            assert!(
                records(&logs, ABNORMAL_RECORD).is_empty(),
                "nothing should have ended abnormally, got: {output}"
            );
            // Nothing here joins a publish handle, so this line can only come
            // from the token the top-level tracker handed its entry task.
            assert!(
                output.contains("Shutting down publish"),
                "the generation's cancellation should reach publish, got: {output}"
            );
            assert!(
                !output.contains("tracked task did not run to completion"),
                "the tracked tasks should have returned, not vanished, got: {output}"
            );
            assert_marker_sequence(
                &logs,
                &full_marker_sequence(GenerationEnd::Terminate),
                "Terminate",
            );
        }

        /// A store the lifecycle cannot shut down ends it, and no action is
        /// taken.
        ///
        /// The propagation proof through the real lifecycle: the same drive as
        /// the terminate test above, with a seam whose database shutdown
        /// fails.
        #[tokio::test]
        async fn a_failing_database_shutdown_ends_the_lifecycle_with_no_action() {
            let dir = tempdir().expect("tempdir");
            let notify_terminate = Arc::new(Notify::new());
            let process = test_process_context(dir.path(), Arc::clone(&notify_terminate));
            let mut settings = test_settings(dir.path());
            let effects = RecordingEffects::failing();

            let (logs, _guard) = capture_logs();
            let (outcome, ()) = tokio::join!(
                tokio::time::timeout(
                    GENERATION_TIMEOUT,
                    run_lifecycle(&mut settings, &process, &effects)
                ),
                async {
                    wait_for_logs(
                        &logs,
                        &[
                            "Ingest listening on",
                            "Publish listening on",
                            "Database cleanup completed.",
                        ],
                    )
                    .await;
                    notify_terminate.notify_one();
                }
            );
            let error = outcome
                .expect("a terminate intent should end the lifecycle")
                .expect_err("a failed database shutdown should fail the lifecycle");

            assert!(
                error.to_string().contains(SHUTDOWN_FAILURE),
                "the seam's failure should be what propagates, got: {error:#}"
            );
            assert_eq!(
                effects.calls(),
                vec![EffectCall::ShutdownDatabase],
                "no new generation may follow a store whose state is unknown"
            );
            assert_marker_sequence(&logs, &TEARDOWN_MARKERS, "Terminate/failing seam");
        }

        /// A generation with the peer subsystem configured and no HTTPS
        /// server.
        ///
        /// `peer_srv_addr` is set, so the branch that builds and spawns the
        /// peer subsystem runs; the GraphQL address is one this test is
        /// already listening on, so `web::serve` fails and the generation
        /// carries on without a web server — which is what production does
        /// when the port is taken.
        #[tokio::test]
        async fn a_generation_serves_peers_and_survives_a_failed_web_bind() {
            let dir = tempdir().expect("tempdir");
            let notify_terminate = Arc::new(Notify::new());
            let process = test_process_context(dir.path(), Arc::clone(&notify_terminate));
            let mut settings = test_settings(dir.path());
            settings.config.peer_srv_addr = Some(ephemeral_addr());
            settings.config.peers = Some(HashSet::new());
            write_config_file(&settings);

            let occupied = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .expect("occupy the GraphQL port");
            settings.config.visible.graphql_srv_addr =
                occupied.local_addr().expect("occupied addr");

            let (logs, _guard) = capture_logs();
            let (end, ()) = tokio::join!(
                tokio::time::timeout(
                    GENERATION_TIMEOUT,
                    run_generation(&mut settings, &process, &HostEffects)
                ),
                async {
                    wait_for_logs(
                        &logs,
                        &[
                            "Ingest listening on",
                            "Publish listening on",
                            // The peer subsystem logs a bare `listening on`,
                            // so the level that precedes it is what tells it
                            // apart from the two lines above.
                            "INFO listening on",
                            "Database cleanup completed.",
                        ],
                    )
                    .await;
                    notify_terminate.notify_one();
                }
            );
            let end = end
                .expect("a terminate intent should end the generation")
                .expect("the generation should not fail");

            assert_eq!(end, clean(GenerationEnd::Terminate));

            let output = captured(&logs);
            assert!(
                output.contains("Failed to start GraphQL server"),
                "the taken port should have been reported, got: {output}"
            );
            assert!(
                output.contains("Shutting down peer"),
                "the peer subsystem should have been joined, got: {output}"
            );
            // Drain-round appearance races the reporting interval, so it is
            // not asserted; task completion is checked independently below.
            assert!(
                !output.contains("tracked task did not run to completion"),
                "every peer task should have returned, not vanished, got: {output}"
            );
        }

        /// Everything both configuration-update drives need.
        ///
        /// The QUIC addresses are pinned together with `free_udp_addrs()` and
        /// GraphQL with `free_addr()` so both generations can reuse the same
        /// ports. The peer subsystem is configured so its listener is bound.
        /// The configuration file has to exist: peer reads it on startup, and
        /// a configuration update backs it up before rewriting it.
        struct ConfigUpdateFixture {
            settings: Settings,
            process: ProcessContext,
            notify_terminate: Arc<Notify>,
            graphql_addr: SocketAddr,
        }

        fn config_update_fixture(dir: &Path) -> ConfigUpdateFixture {
            let notify_terminate = Arc::new(Notify::new());
            let process = test_process_context(dir, Arc::clone(&notify_terminate));
            let mut settings = test_settings(dir);
            let [ingest_addr, publish_addr, peer_addr] = free_udp_addrs::<3>();
            let graphql_addr = free_addr();
            settings.config.visible.graphql_srv_addr = graphql_addr;
            settings.config.visible.ingest_srv_addr = ingest_addr;
            settings.config.visible.publish_srv_addr = publish_addr;
            // `update_config_file` carries these two through the rewrite
            // unchanged, so the second generation is handed the same peer
            // address.
            settings.config.peer_srv_addr = Some(peer_addr);
            settings.config.peers = Some(HashSet::new());
            write_config_file(&settings);

            ConfigUpdateFixture {
                settings,
                process,
                notify_terminate,
                graphql_addr,
            }
        }

        /// The four readiness lines, one per pinned address.
        const READINESS_LINES: [&str; 4] = [
            "Ingest listening on",
            "Publish listening on",
            // The peer subsystem logs a bare `listening on`, so the level that
            // precedes it is what tells it apart from the two lines above.
            "INFO listening on",
            "GraphQL web server is starting on",
        ];

        fn occurrences(logs: &Arc<Mutex<Vec<u8>>>, needle: &str) -> usize {
            captured(logs).matches(needle).count()
        }

        /// Waits until `needle` has appeared `count` times in the captured log.
        ///
        /// The same bounded poll [`wait_for_logs`] uses, for the assertions
        /// that are about a second occurrence rather than a first.
        async fn wait_for_occurrences(logs: &Arc<Mutex<Vec<u8>>>, needle: &str, count: usize) {
            assert!(
                poll_until(READY_TIMEOUT, || occurrences(logs, needle) >= count).await,
                "expected {needle:?} {count} time(s) in the log, got: {}",
                captured(logs)
            );
        }

        /// Sends a configuration update the only way production sends one: an
        /// mTLS `updateConfig` mutation against the generation's own HTTPS
        /// server.
        ///
        /// The resolver returns success only after its non-blocking admission
        /// succeeds. The generation receives and processes the request in
        /// main; graceful web shutdown gives this HTTP response a chance to
        /// complete, while an admitted request may still be discarded if a
        /// higher-priority ending wins.
        async fn send_update_config_mutation(
            process: &ProcessContext,
            addr: SocketAddr,
            current: &ConfigVisible,
        ) {
            let mut updated = current.clone();
            updated.ack_transmission += 1;
            send_config_change(process, addr, current, &updated).await;
        }

        async fn send_config_change(
            process: &ProcessContext,
            addr: SocketAddr,
            current: &ConfigVisible,
            updated: &ConfigVisible,
        ) {
            let tls = tls_reload::get_current_tls_material(&process.tls_watch);
            let client = super::reload_https_server_tests::build_mtls_client(
                &tls.cert_pem,
                &tls.key_pem,
                &tls.ca_pem,
            );

            let old = toml::to_string(current).expect("serialize the current config");
            let new = toml::to_string(updated).expect("serialize the new config");

            let body = serde_json::json!({
                "query": "mutation($old: String!, $new: String!) \
                          { updateConfig(old: $old, new: $new) { ackTransmission } }",
                "variables": { "old": old, "new": new },
            });
            let response = client
                .post(format!("https://{addr}/graphql"))
                .json(&body)
                .send()
                .await
                .expect("the updateConfig mutation should reach the generation's web server")
                .text()
                .await
                .expect("the mutation response should decode");
            assert!(
                !response.contains("\"errors\""),
                "the updateConfig mutation should have been accepted, got: {response}"
            );
        }

        async fn assert_config_query(
            process: &ProcessContext,
            addr: SocketAddr,
            expected: &ConfigVisible,
        ) {
            let tls = tls_reload::get_current_tls_material(&process.tls_watch);
            let client = super::reload_https_server_tests::build_mtls_client(
                &tls.cert_pem,
                &tls.key_pem,
                &tls.ca_pem,
            );
            let response: serde_json::Value = client.post(format!("https://{addr}/graphql"))
                .json(&serde_json::json!({"query": "{ config { dataDir ackTransmission maxOpenFiles numOfThread } }"}))
                .send().await.unwrap().json().await.unwrap();
            assert!(response.get("errors").is_none(), "{response}");
            let config = &response["data"]["config"];
            assert_eq!(config["dataDir"], expected.data_dir.to_str().unwrap());
            assert_eq!(config["ackTransmission"], expected.ack_transmission);
            assert_eq!(config["maxOpenFiles"], expected.max_open_files);
            assert_eq!(config["numOfThread"], expected.num_of_thread);
        }

        #[tokio::test]
        async fn store_open_failures_restore_last_successful_update_repeatedly() {
            let dir = tempdir().unwrap();
            let mut fixture = config_update_fixture(dir.path());
            // Quinn releases a closed endpoint's UDP socket on its driver's
            // next poll. This test exercises repeated configuration recovery;
            // fixed-port rebinding has its own lifecycle test.
            fixture.settings.config.visible.ingest_srv_addr = ephemeral_addr();
            fixture.settings.config.visible.publish_srv_addr = ephemeral_addr();
            fixture.settings.config.peer_srv_addr = Some(ephemeral_addr());
            write_config_file(&fixture.settings);
            let first = fixture.settings.config.visible.clone();
            let mut previous = first.clone();
            previous.ack_transmission += 1;
            let cfg_path = fixture.settings.cfg_path.clone();
            let backup_path = Path::new(&cfg_path).with_extension("toml.bak");
            let bad_compression = dir.path().join("bad-compression");
            let bad_version = dir.path().join("bad-version");
            let locked = dir.path().join("locked");
            for path in [&bad_compression, &bad_version, &locked] {
                fs::create_dir(path).unwrap();
            }
            fs::write(bad_compression.join("COMPRESSION"), "enabled").unwrap();
            fs::write(bad_version.join("VERSION"), "0.1.0").unwrap();
            fs::write(locked.join("VERSION"), env!("CARGO_PKG_VERSION")).unwrap();
            let _lock = test_database(&locked);
            let (logs, _guard) = capture_logs();
            let (outcome, ()) = tokio::join!(
                tokio::time::timeout(
                    GENERATION_TIMEOUT,
                    run_lifecycle(&mut fixture.settings, &fixture.process, &HostEffects)
                ),
                async {
                    wait_for_logs(&logs, &READINESS_LINES).await;
                    send_config_change(&fixture.process, fixture.graphql_addr, &first, &previous)
                        .await;
                    for line in READINESS_LINES {
                        wait_for_occurrences(&logs, line, 2).await;
                    }
                    for (index, path) in [bad_compression, bad_version, locked]
                        .into_iter()
                        .enumerate()
                    {
                        let before = fs::read(&cfg_path).unwrap();
                        let mut changed = previous.clone();
                        changed.data_dir = path;
                        send_config_change(
                            &fixture.process,
                            fixture.graphql_addr,
                            &previous,
                            &changed,
                        )
                        .await;
                        for line in READINESS_LINES {
                            wait_for_occurrences(&logs, line, index + 3).await;
                        }
                        assert_eq!(Settings::load(&cfg_path).unwrap().config.visible, previous);
                        assert_eq!(fs::read(&backup_path).unwrap(), before);
                        assert_config_query(&fixture.process, fixture.graphql_addr, &previous)
                            .await;
                    }
                    fixture.notify_terminate.notify_one();
                }
            );
            outcome.unwrap().unwrap();
            assert_eq!(fixture.settings.config.visible, previous);
            let output = captured(&logs);
            assert_eq!(
                output.matches("restoring previous configuration").count(),
                3,
                "{output}"
            );
            for cause in [
                "compression validation failed",
                "migration failed",
                "opening database",
            ] {
                assert!(output.contains(cause), "{output}");
            }
        }

        struct RestoreFailure;

        impl LifecycleEffects for RestoreFailure {
            fn shutdown_database(&self, database: &storage::Database) -> Result<()> {
                database.shutdown()
            }
            fn restore_config(&self, _settings: &Settings) -> Result<()> {
                bail!("injected restore write failure")
            }
        }

        #[tokio::test]
        async fn failed_restore_write_keeps_previous_memory_and_requires_file_check() {
            let dir = tempdir().unwrap();
            let mut fixture = config_update_fixture(dir.path());
            let previous = fixture.settings.config.visible.clone();
            let bad = dir.path().join("bad");
            fs::create_dir(&bad).unwrap();
            fs::write(bad.join("COMPRESSION"), "enabled").unwrap();
            let mut changed = previous.clone();
            changed.data_dir = bad;
            let cfg_path = fixture.settings.cfg_path.clone();
            let (logs, _guard) = capture_logs();
            let (result, ()) = tokio::join!(
                tokio::time::timeout(
                    GENERATION_TIMEOUT,
                    run_lifecycle(&mut fixture.settings, &fixture.process, &RestoreFailure)
                ),
                async {
                    wait_for_logs(&logs, &READINESS_LINES).await;
                    send_config_change(&fixture.process, fixture.graphql_addr, &previous, &changed)
                        .await;
                    for line in READINESS_LINES {
                        wait_for_occurrences(&logs, line, 2).await;
                    }
                    assert_config_query(&fixture.process, fixture.graphql_addr, &previous).await;
                    fixture.notify_terminate.notify_one();
                }
            );
            result.unwrap().unwrap();
            assert_eq!(fixture.settings.config.visible, previous);
            assert_eq!(Settings::load(&cfg_path).unwrap().config.visible, changed);
            let output = captured(&logs);
            assert!(
                output.contains("ERROR failed to restore configuration file"),
                "{output}"
            );
            assert!(output.contains("the file needs to be checked"), "{output}");
        }

        #[tokio::test]
        async fn failed_restored_generation_exits_without_second_recovery() {
            let dir = tempdir().unwrap();
            let mut fixture = config_update_fixture(dir.path());
            let previous = fixture.settings.config.visible.clone();
            let bad = dir.path().join("bad");
            fs::create_dir(&bad).unwrap();
            fs::write(bad.join("COMPRESSION"), "enabled").unwrap();
            let mut changed = previous.clone();
            changed.data_dir = bad;
            let (logs, _guard) = capture_logs();
            let (result, ()) = tokio::join!(
                tokio::time::timeout(
                    GENERATION_TIMEOUT,
                    run_lifecycle(&mut fixture.settings, &fixture.process, &HostEffects)
                ),
                async {
                    wait_for_logs(&logs, &READINESS_LINES).await;
                    fs::write(previous.data_dir.join("COMPRESSION"), "enabled").unwrap();
                    send_config_change(&fixture.process, fixture.graphql_addr, &previous, &changed)
                        .await;
                }
            );
            let error = result.unwrap().unwrap_err();
            assert!(error.to_string().contains("compression validation failed"));
            assert_eq!(fixture.settings.config.visible, previous);
            assert_eq!(occurrences(&logs, "restoring previous configuration"), 1);
            assert_eq!(occurrences(&logs, READINESS_LINES[0]), 1);
        }

        #[tokio::test]
        async fn update_listener_bind_failure_after_store_open_is_not_recovered() {
            let dir = tempdir().unwrap();
            let mut fixture = config_update_fixture(dir.path());
            let previous = fixture.settings.config.visible.clone();
            let occupied = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let mut changed = previous.clone();
            changed.ingest_srv_addr = occupied.local_addr().unwrap();
            let (logs, _guard) = capture_logs();
            let (result, ()) = tokio::join!(
                tokio::time::timeout(
                    GENERATION_TIMEOUT,
                    run_lifecycle(&mut fixture.settings, &fixture.process, &HostEffects)
                ),
                async {
                    wait_for_logs(&logs, &READINESS_LINES).await;
                    send_config_change(&fixture.process, fixture.graphql_addr, &previous, &changed)
                        .await;
                }
            );
            assert!(result.unwrap().is_err());
            assert_eq!(fixture.settings.config.visible, changed);
            assert_eq!(occurrences(&logs, "restoring previous configuration"), 0);
        }

        /// The lifecycle loops on a configuration update, and the next generation reopens the
        /// same store and rebinds the same addresses.
        ///
        /// This is the drive that proves the previous generation dropped every
        /// `Database` clone and every listener binding it held: nothing
        /// untracked holds either here, so a second `Database::open` on that
        /// path, and a second bind on each pinned address, could not have
        /// succeeded otherwise.
        ///
        /// A second occurrence of the four readiness lines is the whole of
        /// that evidence. Each is logged only after its own address has bound,
        /// and every one of those points is reached after a successful
        /// `Database::open` — the store is opened before any listener binds —
        /// so the rebind and the reopen behind it are both covered. The four
        /// are all needed, one per pinned address, and the GraphQL one is not
        /// substitutable: `web::serve` logs it only after the acceptor has
        /// bound, so a second occurrence is what says this lifecycle released
        /// the pinned GraphQL port and took it again.
        #[tokio::test]
        async fn a_config_update_reopens_the_same_store_and_rebinds_the_same_addresses() {
            let dir = tempdir().expect("tempdir");
            let mut fixture = config_update_fixture(dir.path());
            let notify_terminate = Arc::clone(&fixture.notify_terminate);
            let graphql_addr = fixture.graphql_addr;
            let first_config = fixture.settings.config.visible.clone();
            let process = fixture.process;
            let config_update_marker = final_action_marker(GenerationEnd::RestartForConfigUpdate);
            let shutdown_marker = format!("{SHUTDOWN_PHASE}: shutting the database down");

            let (logs, _guard) = capture_logs();
            let (outcome, ()) = tokio::join!(
                tokio::time::timeout(
                    GENERATION_TIMEOUT,
                    run_lifecycle(&mut fixture.settings, &process, &HostEffects)
                ),
                async {
                    wait_for_logs(&logs, &READINESS_LINES).await;
                    send_update_config_mutation(&process, graphql_addr, &first_config).await;

                    // The first generation ended on the configuration update, shut its store
                    // down, and asked for another generation.
                    wait_for_logs(&logs, &[shutdown_marker.as_str(), config_update_marker]).await;

                    // The second generation took every pinned address back,
                    // and so reopened the store behind them: `Database::open`
                    // runs before any listener binds, and each of these lines
                    // is logged only once its own address is bound.
                    for line in READINESS_LINES {
                        wait_for_occurrences(&logs, line, 2).await;
                    }

                    notify_terminate.notify_one();
                }
            );
            outcome
                .expect("the lifecycle should end on the terminate intent")
                .expect("the lifecycle should not fail");

            let output = captured(&logs);
            // A bind failure there is non-fatal, so a second generation that
            // came up without a web server would satisfy everything else.
            assert!(
                !output.contains("Failed to start GraphQL server"),
                "both generations should have bound the pinned GraphQL address, got: {output}"
            );
            assert_eq!(
                fixture.settings.config.visible.ack_transmission,
                first_config.ack_transmission + 1,
                "the configuration update should have left the rewritten configuration behind it"
            );
            // Two endings, two full sequences: the configuration update and the terminate.
            assert_marker_sequence(
                &logs,
                &[
                    full_marker_sequence(GenerationEnd::RestartForConfigUpdate),
                    full_marker_sequence(GenerationEnd::Terminate),
                ]
                .concat(),
                "RestartForConfigUpdate then Terminate",
            );
            assert_eq!(
                occurrences(&logs, &shutdown_marker),
                2,
                "each generation shuts its own store down, got: {output}"
            );
        }

        /// A store the first generation could not shut down stops the configuration update
        /// there: the second generation never starts.
        #[tokio::test]
        async fn a_failed_shutdown_on_a_config_update_starts_no_second_generation() {
            let dir = tempdir().expect("tempdir");
            let mut fixture = config_update_fixture(dir.path());
            let graphql_addr = fixture.graphql_addr;
            let first_config = fixture.settings.config.visible.clone();
            let process = fixture.process;
            let effects = RecordingEffects::failing();

            let (logs, _guard) = capture_logs();
            let (outcome, ()) = tokio::join!(
                tokio::time::timeout(
                    GENERATION_TIMEOUT,
                    run_lifecycle(&mut fixture.settings, &process, &effects)
                ),
                async {
                    wait_for_logs(&logs, &READINESS_LINES).await;
                    send_update_config_mutation(&process, graphql_addr, &first_config).await;
                }
            );
            let error = outcome
                .expect("a failed database shutdown should end the lifecycle")
                .expect_err("a failed database shutdown should fail the lifecycle");

            assert!(
                error.to_string().contains(SHUTDOWN_FAILURE),
                "the seam's failure should be what propagates, got: {error:#}"
            );
            assert_eq!(
                occurrences(&logs, "Ingest listening on"),
                1,
                "no second generation should have started, got: {}",
                captured(&logs)
            );
            assert_marker_sequence(
                &logs,
                &TEARDOWN_MARKERS,
                "RestartForConfigUpdate/failing seam",
            );
            assert_eq!(effects.calls(), vec![EffectCall::ShutdownDatabase]);
        }

        /// A peer subsystem that ends on its own takes the generation with it.
        ///
        /// The configuration file is never written, so the peer subsystem
        /// fails the read it performs on startup and returns an error instead
        /// of parking. Nothing is notified here: the only thing that can end
        /// this generation is the peer entry task, and a generation that
        /// carried on serving without peer would sit here until
        /// `GENERATION_TIMEOUT`.
        #[tokio::test]
        async fn a_peer_subsystem_that_ends_early_ends_the_generation() {
            let dir = tempdir().expect("tempdir");
            let process = test_process_context(dir.path(), Arc::new(Notify::new()));
            let mut settings = test_settings(dir.path());
            settings.config.peer_srv_addr = Some(ephemeral_addr());

            let (logs, _guard) = capture_logs();
            let end = tokio::time::timeout(
                GENERATION_TIMEOUT,
                run_generation(&mut settings, &process, &HostEffects),
            )
            .await
            .expect("a failed peer subsystem should end the generation on its own")
            .expect("an entry task that ended is not a failure of the generation itself");

            assert_eq!(
                end,
                clean(GenerationEnd::EntryTaskExited(Subsystem::Peer)),
                "the generation should name the subsystem that ended it"
            );

            let output = captured(&logs);
            // The subsystem still reports its own failure where it happens;
            // the boundary record is in addition to it, not in place of it.
            assert!(
                output.contains("Peer subsystem terminated unexpectedly"),
                "the peer subsystem should report its own error, got: {output}"
            );
            let report = abnormal_report(&logs);
            assert!(
                report.contains("name=\"peer\"") && report.contains("phase=\"serving\""),
                "the boundary should name the task it observed, got: {report}"
            );
        }

        /// An ingest entry task that ends on its own takes the generation
        /// down with it.
        ///
        /// The address it is told to bind is already held by a UDP socket this
        /// test keeps open, so `Endpoint::server` fails and the entry task
        /// returns before the generation has even reached its steady state.
        /// Nothing is notified here — no terminate intent is ever sent — so
        /// the only thing that can end this generation is the entry task
        /// itself. A node left serving GraphQL and publish while ingesting
        /// nothing would instead sit here until `GENERATION_TIMEOUT`.
        #[tokio::test]
        async fn an_ingest_listener_that_cannot_bind_ends_the_generation() {
            let dir = tempdir().expect("tempdir");
            let notify_terminate = Arc::new(Notify::new());
            let process = test_process_context(dir.path(), Arc::clone(&notify_terminate));
            let mut settings = test_settings(dir.path());

            // QUIC is UDP, so the port has to be held by a UDP socket for the
            // ingest listener to lose it.
            let occupied = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .expect("occupy the ingest port");
            settings.config.visible.ingest_srv_addr = occupied.local_addr().expect("occupied addr");

            let (logs, _guard) = capture_logs();
            let effects = RecordingEffects::new();
            let error = tokio::time::timeout(
                GENERATION_TIMEOUT,
                run_lifecycle(&mut settings, &process, &effects),
            )
            .await
            .expect("a failed ingest listener should end the generation on its own")
            .expect_err("an entry task that ended on its own is a failure of the lifecycle");

            assert!(
                error
                    .to_string()
                    .contains("the ingest subsystem ended before the daemon did"),
                "the lifecycle should name what ended it, got: {error:#}"
            );
            // The store was shut down like every other ending, and no second
            // generation was started.
            assert_eq!(effects.calls(), vec![EffectCall::ShutdownDatabase]);

            let output = captured(&logs);
            assert!(
                output.contains("failed to bind the ingest listener"),
                "the bind failure itself should be reported, got: {output}"
            );
            assert!(
                output.contains("Ingest subsystem terminated unexpectedly"),
                "the entry task should report its own error, got: {output}"
            );
            // One record at the coordination boundary, naming the task and
            // classing the outcome: the task returned an error, it did not
            // panic and it was not cancelled.
            let report = abnormal_report(&logs);
            assert!(
                report.contains("name=\"ingest\"")
                    && report.contains("phase=\"serving\"")
                    && report.contains("outcome=\"error\""),
                "the boundary should class what it observed, got: {report}"
            );
            // The generation still went down the common shutdown sequence:
            // the subsystems it did start were notified and the drain ran.
            assert!(
                output.contains("Shutting down publish"),
                "the early exit should run the same shutdown sequence as an intent, got: {output}"
            );
            assert_marker_sequence(
                &logs,
                &full_marker_sequence(GenerationEnd::EntryTaskExited(Subsystem::Ingest)),
                "EntryTaskExited(Ingest)",
            );
        }

        /// A publish listener that cannot bind ends the generation too.
        ///
        /// The other half of the ingest case above, and the whole point of
        /// watching more than one entry task: a node serving no publish
        /// traffic used to run to the end of the generation with nothing but
        /// the subsystem's own line about it. Nothing is notified here, so the
        /// publish entry task is the only thing that can end this generation.
        #[tokio::test]
        async fn a_publish_listener_that_cannot_bind_ends_the_generation() {
            let dir = tempdir().expect("tempdir");
            let process = test_process_context(dir.path(), Arc::new(Notify::new()));
            let mut settings = test_settings(dir.path());

            // QUIC is UDP, so the port has to be held by a UDP socket for the
            // publish listener to lose it.
            let occupied = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .expect("occupy the publish port");
            settings.config.visible.publish_srv_addr =
                occupied.local_addr().expect("occupied addr");

            let (logs, _guard) = capture_logs();
            let end = tokio::time::timeout(
                GENERATION_TIMEOUT,
                run_generation(&mut settings, &process, &HostEffects),
            )
            .await
            .expect("a failed publish listener should end the generation on its own")
            .expect("an entry task that ended is not a failure of the generation itself");

            assert_eq!(
                end,
                clean(GenerationEnd::EntryTaskExited(Subsystem::Publish))
            );

            let output = captured(&logs);
            assert!(
                output.contains("failed to bind the publish listener"),
                "the bind failure itself should be reported, got: {output}"
            );
            assert!(
                output.contains("Publish subsystem terminated unexpectedly"),
                "the entry task should report its own error, got: {output}"
            );
            assert!(
                !output.contains("tracked task did not run to completion"),
                "the entry task returned, it did not vanish, got: {output}"
            );
            let report = abnormal_report(&logs);
            assert!(
                report.contains("name=\"publish\"") && report.contains("phase=\"serving\""),
                "the boundary should name the task it observed, got: {report}"
            );
        }

        /// A sensor ingests through a whole generation, and the generation
        /// releases it.
        ///
        /// Everything above drives ingest either as a bare entry task or from
        /// the outside; this is the seam between the two. The sensor connects
        /// to the listener the generation bound, its event is acknowledged by
        /// the generation's own store, and its connection is still open when
        /// the terminate intent arrives. So the generation has to cancel it:
        /// the top-level drain waits for the ingest entry task, which waits in
        /// turn for this connection's handler, and a connection nothing
        /// released would hold the generation until `GENERATION_TIMEOUT`
        /// rather than ending on the intent. That the event is readable from
        /// a reopened data directory afterwards is the other half — the
        /// generation let go of the database only once ingest was done with
        /// it.
        #[tokio::test]
        async fn a_generation_ingests_from_a_sensor_and_releases_it_on_terminate() {
            use giganto_client::{
                RawEventKind,
                connection::client_handshake,
                frame::send_raw,
                ingest::{log::Log, receive_ack_timestamp, send_record_header},
            };

            use crate::server::config_client;

            const TIMESTAMP: i64 = 1_700_000_000_000_000_000;

            let dir = tempdir().expect("tempdir");
            let notify_terminate = Arc::new(Notify::new());
            let process = test_process_context(dir.path(), Arc::clone(&notify_terminate));
            let mut settings = test_settings(dir.path());
            // One event per acknowledgement, so a single batch is enough to
            // get a reply back and the test needs no second sync point.
            settings.config.visible.ack_transmission = 1;
            let data_dir = settings.config.visible.data_dir.clone();

            let log = Log {
                kind: String::from("generation ingest test"),
                log: vec![7; 8],
            };
            let expected = bincode::serialize(&log).expect("serialize the log body");

            let (logs, _guard) = capture_logs();
            let (end, conn) = tokio::join!(
                tokio::time::timeout(
                    GENERATION_TIMEOUT,
                    run_generation(&mut settings, &process, &HostEffects)
                ),
                async {
                    wait_for_logs(
                        &logs,
                        &["Ingest listening on", "Database cleanup completed."],
                    )
                    .await;
                    // The sensor learns the ephemeral address after the
                    // generation binds the listener.
                    let output = captured(&logs);
                    let ingest_addr: SocketAddr = output
                        .split("Ingest listening on ")
                        .nth(1)
                        .and_then(|rest| rest.split_whitespace().next())
                        .expect("ingest readiness log should contain an address")
                        .parse()
                        .expect("ingest readiness address should be valid");

                    // Bound on IPv4 because the listener is: quinn will not
                    // send from a v6 socket to a v4 peer.
                    let mut endpoint =
                        quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
                            .expect("create the sensor endpoint");
                    let certs =
                        Arc::clone(&tls_reload::get_current_tls_material(&process.tls_watch).certs);
                    endpoint.set_default_client_config(
                        config_client(&certs).expect("build the sensor client config"),
                    );
                    let conn = endpoint
                        .connect(ingest_addr, &node_san(DEFAULT_NODE_HOSTNAME))
                        .expect("the sensor client config should build")
                        .await
                        .expect("the sensor should reach the ingest listener");
                    client_handshake(&conn, env!("CARGO_PKG_VERSION"))
                        .await
                        .expect("the version handshake should succeed");

                    let (mut send, mut recv) =
                        conn.open_bi().await.expect("open the sensor stream");
                    send_record_header(&mut send, RawEventKind::Log)
                        .await
                        .expect("send the record header");
                    let batch = bincode::serialize(&vec![(TIMESTAMP, expected.clone())])
                        .expect("serialize the log batch");
                    send_raw(&mut send, &batch).await.expect("send the log");
                    let acked =
                        tokio::time::timeout(READY_TIMEOUT, receive_ack_timestamp(&mut recv))
                            .await
                            .expect("the generation should acknowledge the event")
                            .expect("the acknowledgement should decode");
                    assert_eq!(acked, TIMESTAMP);

                    // The connection is deliberately left open across the
                    // intent, and `conn` is returned so it stays open: this is
                    // what the generation's drain has to cancel.
                    notify_terminate.notify_one();
                    conn
                }
            );
            let end = end
                .expect("a live sensor connection should not hold the generation open")
                .expect("the generation should not fail");
            assert_eq!(end, clean(GenerationEnd::Terminate));
            drop(conn);

            let output = captured(&logs);
            assert!(
                output.contains("Shutting down ingest"),
                "the ingest listener should have observed cancellation, got: {output}"
            );
            // What follows is read from a store that was shut down, not merely
            // dropped: the flush, the WAL write and the cancellation of
            // background work all ran before the generation let go of it.
            assert!(
                output.contains(&format!("{SHUTDOWN_PHASE}: shutting the database down")),
                "the store should have been shut down before the reopen, got: {output}"
            );

            let reopened = test_database(Path::new(&data_dir));
            let stored: Vec<Vec<u8>> = reopened
                .log_store()
                .expect("open the log store")
                .iter_forward()
                .filter_map(|entry| entry.ok().map(|(_, value)| value.to_vec()))
                .collect();
            assert_eq!(
                stored,
                vec![expected],
                "the event the generation acknowledged did not survive its shutdown"
            );
        }

        /// A generation with a peer connection, an ingest stream and the
        /// realtime subscription that ingest feeds all live at once ends on a
        /// terminate intent.
        ///
        /// Each of the three has a test of its own above; what is untested
        /// until here is the three of them together. Every one of them is a
        /// connection the generation has to let go of on its way out — the
        /// outbound peer connection to the supporting node, the sensor's
        /// ingest stream, and the publish subscription registered in the
        /// direct-stream channels — and the drain waits for all three through
        /// their subsystems' entry tasks. A connection nothing released would
        /// hold the target lifecycle to `GENERATION_TIMEOUT` rather than
        /// ending it on the intent.
        ///
        /// Two nodes, two lifecycles, one process. Nothing here is about the
        /// OS process boundary: the peer connection only needs a second node
        /// that is really listening, really presents a certificate of its own
        /// and really completes the init exchange, which is what the
        /// supporting lifecycle is for.
        #[tokio::test]
        #[allow(clippy::too_many_lines)]
        async fn active_ingest_publish_and_peer_connections_terminate_cleanly() {
            use giganto_client::{
                RawEventKind,
                connection::client_handshake,
                frame::send_raw,
                ingest::{log::Log, receive_ack_timestamp, send_record_header},
                publish::{
                    receive_semi_supervised_data, receive_semi_supervised_stream_start_message,
                    send_stream_request,
                    stream::{
                        RequestSemiSupervisedStream, RequestStreamRecord,
                        STREAM_REQUEST_ALL_SENSOR, StreamRequestPayload,
                    },
                },
            };

            use crate::server::{config_client, peer_dedup_key_from_cert, service_fqdn_from_cert};

            /// The `{hostname}` of the node that is only here to be a peer.
            const SUPPORT_HOSTNAME: &str = "support";
            /// The `{hostname}` of the node whose teardown is under test.
            ///
            /// Neither name is a prefix of the other, so the two identities
            /// these generate are told apart by their whole value under either
            /// build rather than by where they stop agreeing.
            const TARGET_HOSTNAME: &str = "target";

            const TIMESTAMP: i64 = 1_700_000_000_000_000_000;
            /// What makes the one record this test ingests its own, so that
            /// the ACK and the publish payload are both answers to it and not
            /// to something else the generation happened to carry.
            const MARKER_KIND: &str = "generation teardown marker";

            /// The three records whose absence says the target's shutdown was
            /// the ordinary one.
            ///
            /// Deliberately just these three. The supporting node loses its
            /// connection to the target the moment the target is gone, and the
            /// warning it may emit about retrying is the behavior it is
            /// supposed to have; a condition widened to "no WARN and no ERROR"
            /// would read that as a failure.
            const FORBIDDEN_RECORDS: [&str; 3] = [ABNORMAL_RECORD, DEGRADED_RECORD, "panicked at"];

            /// What a node logs once a peer it learned of in the init exchange
            /// is in its peer list and in its configuration file, the write
            /// having already succeeded by the time this is emitted.
            const PEER_LIST_RECORDED: &str = "Peer list updated";

            /// Splits one semi-supervised frame into its three parts.
            ///
            /// The frame is a timestamp, a bincode-encoded sensor and the
            /// record, concatenated. `comm::publish` has a decoder of its own,
            /// but it belongs to that module's tests, and widening either it
            /// or a production API to reach here would put a test helper in
            /// the crate's surface for the sake of one assertion.
            ///
            /// A frame that will not decode is a payload failure like any
            /// other, so the log the lifecycles share is reported with it.
            fn decode_semi_supervised(
                frame: &[u8],
                logs: &Arc<Mutex<Vec<u8>>>,
            ) -> (i64, String, Vec<u8>) {
                assert!(
                    frame.len() >= size_of::<i64>(),
                    "a semi-supervised frame opens with a timestamp, got: {frame:?}, log: {}",
                    captured(logs)
                );
                let (timestamp, rest) = frame.split_at(size_of::<i64>());
                let timestamp =
                    i64::from_le_bytes(timestamp.try_into().expect("eight bytes of timestamp"));
                let mut cursor = std::io::Cursor::new(rest);
                let sensor: String = in_time(
                    "the frame's sensor should decode",
                    logs,
                    bincode::deserialize_from(&mut cursor),
                );
                let consumed = usize::try_from(cursor.position()).expect("frame position");
                (timestamp, sensor, rest[consumed..].to_vec())
            }

            let support_dir = tempdir().expect("tempdir");
            let target_dir = tempdir().expect("tempdir");

            // Both certificates exist before either node's trust is settled,
            // because each one's bundle has to name the other.
            let mut support_pki = write_node_pki_named(support_dir.path(), SUPPORT_HOSTNAME);
            let mut target_pki = write_node_pki_named(target_dir.path(), TARGET_HOSTNAME);
            trust_each_other(&mut support_pki, &mut target_pki);

            let support_terminate = Arc::new(Notify::new());
            let target_terminate = Arc::new(Notify::new());
            let support_process = process_context_from(support_pki, Arc::clone(&support_terminate));
            let target_process = process_context_from(target_pki, Arc::clone(&target_terminate));

            // Reserve each node's QUIC addresses together. The target's are
            // selected only after all support listeners have bound theirs.
            let [support_peer_addr, support_ingest_addr, support_publish_addr] =
                free_udp_addrs::<3>();

            let mut support_settings = test_settings(support_dir.path());
            support_settings.config.visible.graphql_srv_addr = free_addr();
            support_settings.config.visible.ingest_srv_addr = support_ingest_addr;
            support_settings.config.visible.publish_srv_addr = support_publish_addr;
            support_settings.config.peer_srv_addr = Some(support_peer_addr);
            // The supporting node bootstraps from nothing: it learns about the
            // target from the init exchange the target opens, which is what
            // gives its own configuration file a peer to record.
            support_settings.config.peers = None;
            write_config_file_with_peers(&support_settings);

            // What the target's peer subsystem calls the supporting node once
            // it has read its certificate: the whole SAN. The address in
            // the same record is a loopback IP with no port, so it is the same
            // for both nodes and says nothing about which one answered.
            let support_dedup_key = peer_dedup_key_from_cert(&support_process.cert)
                .expect("the supporting node's certificate should carry a peer identity");
            // The sensor ingest derives from the client certificate. The node
            // certificate is what the clients present, and its service label
            // is `giganto`, so ingest takes the connection for a plain sensor
            // rather than a PCAP one.
            let (_service, expected_sensor) = service_fqdn_from_cert(&target_process.cert)
                .expect("the ingest client certificate should carry a sensor");

            let support_peer_ready = format!("INFO listening on {support_peer_addr}");
            // The whole name, with the role that follows it: a record whose
            // name merely starts with the supporting node's does not match
            // this, which is what keeps two nodes named alike apart.
            let peer_established = format!(
                "Peer connection established to {}/{support_dedup_key} (client role)",
                Ipv4Addr::LOCALHOST
            );

            let marker = Log {
                kind: MARKER_KIND.to_string(),
                log: b"active ingest, publish and peer".to_vec(),
            };
            let marker_bytes = bincode::serialize(&marker).expect("serialize the marker");

            let (logs, _guard) = capture_logs();
            // A panic anywhere the two lifecycles reach on this thread ends up
            // in that same log, which is what the assertion below is able to
            // read. Without this the search for a panic finds nothing because
            // nothing put one there, not because none happened.
            let _panic_reports = report_panics_to_logs();
            let support_effects = RecordingEffects::new();
            let target_effects = RecordingEffects::new();
            let (support_outcome, (target_outcome, target_peer_addr)) = tokio::join!(
                tokio::time::timeout(
                    GENERATION_TIMEOUT,
                    run_lifecycle(&mut support_settings, &support_process, &support_effects)
                ),
                async {
                    let support_ingest_ready = format!("Ingest listening on {support_ingest_addr}");
                    let support_publish_ready =
                        format!("Publish listening on {support_publish_addr}");
                    // Wait for all support ports to be bound before selecting
                    // the target ports, so the two nodes cannot pick the same port.
                    wait_for_logs(
                        &logs,
                        &[
                            support_peer_ready.as_str(),
                            support_ingest_ready.as_str(),
                            support_publish_ready.as_str(),
                        ],
                    )
                    .await;
                    let [target_peer_addr, target_ingest_addr, target_publish_addr] =
                        free_udp_addrs::<3>();

                    let mut target_settings = test_settings(target_dir.path());
                    target_settings.config.visible.graphql_srv_addr = free_addr();
                    target_settings.config.visible.ingest_srv_addr = target_ingest_addr;
                    target_settings.config.visible.publish_srv_addr = target_publish_addr;
                    target_settings.config.peer_srv_addr = Some(target_peer_addr);
                    // The hostname is the SAN DNS name of the supporting node's
                    // certificate because it is the name the TLS handshake verifies
                    // that certificate against, not merely a label.
                    target_settings.config.peers = Some(HashSet::from([peer::PeerIdentity {
                        addr: support_peer_addr,
                        hostname: node_san(SUPPORT_HOSTNAME),
                    }]));
                    // One event per acknowledgement, so the single marker below
                    // produces an ACK on its own and the test needs no second record
                    // to flush one out.
                    target_settings.config.visible.ack_transmission = 1;
                    write_config_file_with_peers(&target_settings);

                    let target_peer_ready = format!("INFO listening on {target_peer_addr}");
                    let target_ingest_ready = format!("Ingest listening on {target_ingest_addr}");
                    let target_publish_ready =
                        format!("Publish listening on {target_publish_addr}");
                    let (target_outcome, ()) = tokio::join!(
                        tokio::time::timeout(
                            GENERATION_TIMEOUT,
                            run_lifecycle(&mut target_settings, &target_process, &target_effects),
                        ),
                        async {
                            wait_for_logs(
                                &logs,
                                &[
                                    target_ingest_ready.as_str(),
                                    target_publish_ready.as_str(),
                                    target_peer_ready.as_str(),
                                    peer_established.as_str(),
                                    // The supporting node, having written the peer it
                                    // just met back to its configuration file. Waited
                                    // on here rather than left to finish on its own,
                                    // so the file the assertion at the end reads is
                                    // one the peer subsystem was done with before the
                                    // shutdown that follows could cancel the write.
                                    PEER_LIST_RECORDED,
                                ],
                            )
                            .await;

                            let certs = Arc::clone(
                                &tls_reload::get_current_tls_material(&target_process.tls_watch)
                                    .certs,
                            );
                            let target_name = node_san(TARGET_HOSTNAME);

                            // The subscription first: the marker is ingested only once
                            // the direct-stream channel is registered, and the start
                            // message is what says it is.
                            let mut publish_endpoint = quinn::Endpoint::client(SocketAddr::from((
                                Ipv4Addr::UNSPECIFIED,
                                0,
                            )))
                            .expect("create the publish endpoint");
                            publish_endpoint.set_default_client_config(
                                config_client(&certs).expect("build the publish client config"),
                            );
                            // Every step of getting a client onto the target is a
                            // state transition like any the lifecycle makes, and one
                            // that stalls would hold this branch open past the
                            // lifecycle timeouts the other two are under.
                            let publish_conn = ok_before_timeout(
                                "the subscriber should reach the publish listener",
                                &logs,
                                publish_endpoint
                                    .connect(target_publish_addr, &target_name)
                                    .expect("the publish client config should build"),
                            )
                            .await;
                            let (mut publish_send, _publish_recv) = ok_before_timeout(
                                "the publish version handshake should succeed",
                                &logs,
                                client_handshake(&publish_conn, env!("CARGO_PKG_VERSION")),
                            )
                            .await;
                            ok_before_timeout(
                                "the semi-supervised stream request should be sent",
                                &logs,
                                send_stream_request(
                                    &mut publish_send,
                                    StreamRequestPayload::SemiSupervised {
                                        record_type: RequestStreamRecord::Log,
                                        request: RequestSemiSupervisedStream {
                                            start: 0,
                                            sensor: Some(vec![
                                                STREAM_REQUEST_ALL_SENSOR.to_string(),
                                            ]),
                                        },
                                    },
                                ),
                            )
                            .await;
                            let mut stream = ok_before_timeout(
                                "the subscription should open its stream",
                                &logs,
                                publish_conn.accept_uni(),
                            )
                            .await;
                            let started = ok_before_timeout(
                                "the subscription should have started",
                                &logs,
                                receive_semi_supervised_stream_start_message(&mut stream),
                            )
                            .await;
                            let output = captured(&logs);
                            assert_eq!(
                                started,
                                RequestStreamRecord::Log,
                                "the subscription should have started on the record it asked for, \
                         got: {output}"
                            );

                            // Bound on IPv4 because the listener is: quinn will not
                            // send from a v6 socket to a v4 peer.
                            let mut ingest_endpoint = quinn::Endpoint::client(SocketAddr::from((
                                Ipv4Addr::UNSPECIFIED,
                                0,
                            )))
                            .expect("create the sensor endpoint");
                            ingest_endpoint.set_default_client_config(
                                config_client(&certs).expect("build the sensor client config"),
                            );
                            let ingest_conn = ok_before_timeout(
                                "the sensor should reach the ingest listener",
                                &logs,
                                ingest_endpoint
                                    .connect(target_ingest_addr, &target_name)
                                    .expect("the sensor client config should build"),
                            )
                            .await;
                            let _ingest_handshake = ok_before_timeout(
                                "the ingest version handshake should succeed",
                                &logs,
                                client_handshake(&ingest_conn, env!("CARGO_PKG_VERSION")),
                            )
                            .await;
                            let (mut send, mut recv) = ok_before_timeout(
                                "the sensor stream should open",
                                &logs,
                                ingest_conn.open_bi(),
                            )
                            .await;
                            ok_before_timeout(
                                "the record header should be sent",
                                &logs,
                                send_record_header(&mut send, RawEventKind::Log),
                            )
                            .await;
                            let batch =
                                bincode::serialize(&vec![(TIMESTAMP, marker_bytes.clone())])
                                    .expect("serialize the log batch");
                            ok_before_timeout(
                                "the marker should be sent",
                                &logs,
                                send_raw(&mut send, &batch),
                            )
                            .await;

                            let acked = ok_before_timeout(
                                "the generation should acknowledge the marker",
                                &logs,
                                receive_ack_timestamp(&mut recv),
                            )
                            .await;
                            let output = captured(&logs);
                            assert_eq!(
                                acked, TIMESTAMP,
                                "the acknowledgement should name the marker's timestamp, got: {output}"
                            );

                            let frame = ok_before_timeout(
                                "the subscription should have carried the marker",
                                &logs,
                                receive_semi_supervised_data(&mut stream),
                            )
                            .await;
                            let (published_at, published_sensor, published) =
                                decode_semi_supervised(&frame, &logs);
                            let output = captured(&logs);
                            assert_eq!(
                                published_at, TIMESTAMP,
                                "the published frame should carry the marker's timestamp, got: {output}"
                            );
                            assert_eq!(
                                published_sensor, expected_sensor,
                                "the publish payload should name the sensor the ingest certificate \
                         resolves to, got: {output}"
                            );
                            assert_eq!(
                                published, marker_bytes,
                                "the subscription should have carried the record that was ingested, \
                         got: {output}"
                            );

                            // The peer connection, the ingest stream and the
                            // subscription are all still open here, and stay open:
                            // they are what the target's shutdown has to release.
                            target_terminate.notify_one();

                            let expected_sequence = full_marker_sequence(GenerationEnd::Terminate);
                            wait_for_logs(&logs, &expected_sequence).await;
                            let markers = phase_markers(&logs);
                            let output = captured(&logs);
                            assert_eq!(
                                markers.len(),
                                expected_sequence.len(),
                                "the target should have run the six shutdown phases once, got: \
                         {markers:#?}, log: {output}"
                            );
                            for (marker, needle) in markers.iter().zip(&expected_sequence) {
                                assert!(
                                    marker.contains(needle),
                                    "expected a marker for {needle:?}, got: {markers:#?}, log: {output}"
                                );
                            }
                            for forbidden in FORBIDDEN_RECORDS {
                                assert!(
                                    !output.contains(forbidden),
                                    "the target's shutdown should have carried no {forbidden:?}, \
                             got: {output}"
                                );
                            }
                            // Each of the three subsystems holding a live connection
                            // announced that it was letting go of it. Read here, in
                            // the same window as the markers above, because the
                            // supporting node emits these lines too once it is asked
                            // to stop, and after that point the log no longer says
                            // which node released what.
                            for released in [
                                "Shutting down ingest",
                                "Shutting down publish",
                                "Shutting down peer",
                            ] {
                                assert!(
                                    output.contains(released),
                                    "the target should have released every live connection, expected \
                             {released:?} in: {output}"
                                );
                            }

                            // Only now: the supporting node's own six markers would
                            // otherwise land in the log the assertions above read.
                            support_terminate.notify_one();

                            // Bounded like every other wait here: a drain that never
                            // settles is a listener left behind, which is the thing
                            // this is checking, not a reason to hang.
                            ingest_conn.close(0_u32.into(), b"test done");
                            before_timeout(
                                "the sensor endpoint should drain",
                                &logs,
                                ingest_endpoint.wait_idle(),
                            )
                            .await;
                            publish_conn.close(0_u32.into(), b"test done");
                            before_timeout(
                                "the publish endpoint should drain",
                                &logs,
                                publish_endpoint.wait_idle(),
                            )
                            .await;
                        }
                    );
                    (target_outcome, target_peer_addr)
                }
            );
            in_time(
                "live connections should not hold the target lifecycle open",
                &logs,
                target_outcome,
            )
            .expect("the target lifecycle should not fail");
            in_time(
                "the supporting lifecycle should end on its terminate intent",
                &logs,
                support_outcome,
            )
            .expect("the supporting lifecycle should not fail");

            // Each node shut its own store down exactly once.
            assert_eq!(target_effects.calls(), vec![EffectCall::ShutdownDatabase]);
            assert_eq!(support_effects.calls(), vec![EffectCall::ShutdownDatabase]);

            // The peer the supporting node met is in the file it started from.
            // The init exchange is only half of what the peer subsystem does
            // with a configuration file, and the writing half fails on a
            // `peers` array in the wrong shape — quietly, as a logged error on
            // a path no connection depends on. Read after both lifecycles have
            // returned, so nothing is still writing it.
            let persisted: Config = toml::from_str(
                &fs::read_to_string(&support_settings.cfg_path)
                    .expect("read the supporting config"),
            )
            .expect("the supporting config should still parse after the peer subsystem wrote it");
            let recorded = persisted.peers.unwrap_or_default();
            assert!(
                recorded.iter().any(|peer| peer.addr == target_peer_addr),
                "the supporting node should have recorded the target it met at \
                 {target_peer_addr}, got: {recorded:?}, log: {}",
                captured(&logs)
            );
        }

        async fn accept_shutdown_test_export(
            schema: &crate::graphql::tests::TestSchema,
            ending: &str,
        ) -> std::path::PathBuf {
            use giganto_client::ingest::log::Log;

            const TIMESTAMP: i64 = 1_700_000_000_000_000_000;
            const KIND: &str = "shutdown-export";

            let mut key = Vec::new();
            key.extend_from_slice(b"src1\0");
            key.extend_from_slice(KIND.as_bytes());
            key.push(0);
            key.extend_from_slice(&TIMESTAMP.to_be_bytes());
            let event = Log {
                kind: KIND.to_string(),
                log: SHUTDOWN_EXPORT_TEXT.as_bytes().to_vec(),
            };
            schema
                .db
                .log_store()
                .expect("open the log store")
                .append(
                    &key,
                    &bincode::serialize(&event).expect("serialize the log"),
                )
                .expect("insert the log");

            let accepted = schema
                .execute(&format!(
                    r#"{{
                            export(
                                filter: {{
                                    protocol: "log"
                                    sensorId: "src1"
                                    kind: "{KIND}"
                                }}
                                exportType: "csv"
                            )
                        }}"#
                ))
                .await;
            assert!(
                accepted.errors.is_empty(),
                "{ending}: {:?}",
                accepted.errors
            );
            let download = accepted.data.into_json().expect("export response")["export"]
                .as_str()
                .expect("export path")
                .to_string();
            Path::new(
                download
                    .rsplit_once('@')
                    .map_or(download.as_str(), |(path, _node)| path),
            )
            .to_path_buf()
        }

        const SHUTDOWN_EXPORT_TEXT: &str = "shutdown export regression";

        /// An accepted export finishes before the generation closes the
        /// database, on every ending an operator can ask for.
        #[tokio::test]
        async fn an_accepted_export_finishes_before_the_generation_closes_the_database() {
            for generation_end in [
                GenerationEnd::Terminate,
                GenerationEnd::RestartForConfigUpdate,
            ] {
                let ending = format!("{generation_end:?}");
                let schema = crate::graphql::tests::TestSchema::new();
                let control = Arc::new(crate::graphql::ExportTestControl::new());
                let finished = Arc::clone(&control.finished);
                let _registration = crate::graphql::register_export_test_control(
                    schema.export_dir.path(),
                    Arc::clone(&control),
                );
                let export_path = accept_shutdown_test_export(&schema, &ending).await;

                assert!(
                    tokio::time::timeout(READY_TIMEOUT, control.started.notified())
                        .await
                        .is_ok(),
                    "{ending}: the export task never reached its test gate"
                );

                let effects = ExportStatusAtShutdown::new(Arc::clone(&finished));
                let shutdown = task::spawn({
                    let database = schema.db.clone();
                    let effects = effects.clone();
                    let top_level_tracker = schema.top_level_tracker.clone();
                    async move {
                        shutdown_generation(
                            GenerationTeardown {
                                web_controller: None,
                                web_reaper_tracker: TaskTracker::new(),
                                top_level_tracker,
                                entry_tasks: Vec::new(),
                            },
                            generation_end,
                            &database,
                            &effects,
                            TEST_DRAIN_REPORT_INTERVAL,
                        )
                        .await
                    }
                });

                assert!(
                    poll_until(READY_TIMEOUT, || schema.top_level_tracker.is_closed()).await,
                    "{ending}: the teardown never reached the drain"
                );
                assert!(
                    !finished.load(Ordering::SeqCst),
                    "{ending}: the held export unexpectedly finished"
                );
                assert!(
                    effects.observed().is_none(),
                    "{ending}: the store was shut down while the export was still running"
                );

                control.release.notify_one();
                assert!(
                    poll_until(READY_TIMEOUT, || effects.observed().is_some()).await,
                    "{ending}: the teardown never shut the store down"
                );
                assert_eq!(
                    effects.observed(),
                    Some(true),
                    "{ending}: the export had not finished when the store was shut down"
                );
                assert!(
                    export_path.exists(),
                    "{ending}: export file was not created"
                );
                let contents = fs::read_to_string(&export_path).expect("read export file");
                assert!(
                    contents.contains(SHUTDOWN_EXPORT_TEXT),
                    "{ending}: export file did not contain the expected event: {contents:?}"
                );

                // What is left of the teardown is the pause before the
                // ending's action, and this test is not waiting it out.
                shutdown.abort();
                let _ = shutdown.await;
            }
        }

        /// An accepted customer deletion finishes before the generation closes
        /// the database, on every ending an operator can ask for.
        ///
        /// The observable is the deletion job's own status, read at the moment
        /// the teardown shuts the store down: a teardown that reached that
        /// point while the job was still `InProgress` did not wait for the
        /// deletion, whatever the log says. The deletion is held past the
        /// start of the drain by a read guard on the sensor list — the
        /// observer takes that lock for writing once the RocksDB deletes are
        /// done — and the drain's own `close` is what the test waits on, so no
        /// step here is timed.
        #[tokio::test]
        async fn an_accepted_deletion_finishes_before_the_generation_closes_the_database() {
            use crate::storage::CustomerDataDeletionStatus;

            const CUSTOMER_ID: u32 = 400;
            let target = "piglet.node1.example.test";

            for generation_end in [
                GenerationEnd::Terminate,
                GenerationEnd::RestartForConfigUpdate,
            ] {
                let ending = format!("{generation_end:?}");
                let schema = crate::graphql::tests::TestSchema::new_with_ingest_sensors(&[target]);
                let hold_sensors = schema.ingest_sensors.read().await;

                let accepted = schema
                    .execute(&format!(
                        r#"mutation {{
                            deleteCustomerData(
                                serviceFqdnList: ["{target}"]
                                customerId: "{CUSTOMER_ID}"
                            )
                        }}"#
                    ))
                    .await;
                assert!(
                    accepted.errors.is_empty(),
                    "{ending}: {:?}",
                    accepted.errors
                );
                assert_eq!(
                    accepted.data.to_string(),
                    "{deleteCustomerData: ACCEPTED}",
                    "{ending}"
                );

                let effects = JobStatusAtShutdown::new(schema.db.clone(), CUSTOMER_ID);
                let shutdown = task::spawn({
                    let database = schema.db.clone();
                    let effects = effects.clone();
                    let top_level_tracker = schema.top_level_tracker.clone();
                    async move {
                        shutdown_generation(
                            GenerationTeardown {
                                web_controller: None,
                                web_reaper_tracker: TaskTracker::new(),
                                top_level_tracker,
                                entry_tasks: Vec::new(),
                            },
                            generation_end,
                            &database,
                            &effects,
                            TEST_DRAIN_REPORT_INTERVAL,
                        )
                        .await
                    }
                });

                // The drain closes the tracker on its way in, so this is the
                // teardown having reached the phase that has to wait.
                let closed = async {
                    while !schema.top_level_tracker.is_closed() {
                        sleep(READY_POLL).await;
                    }
                };
                assert!(
                    tokio::time::timeout(READY_TIMEOUT, closed).await.is_ok(),
                    "{ending}: the teardown never reached the drain"
                );
                assert_eq!(
                    job_status(&schema.db, CUSTOMER_ID),
                    Some(CustomerDataDeletionStatus::InProgress),
                    "{ending}: the deletion should still have been running"
                );
                assert!(
                    effects.observed().is_none(),
                    "{ending}: the store was shut down while a deletion was still running"
                );

                drop(hold_sensors);
                let store_shutdown = async {
                    while effects.observed().is_none() {
                        sleep(READY_POLL).await;
                    }
                };
                assert!(
                    tokio::time::timeout(READY_TIMEOUT, store_shutdown)
                        .await
                        .is_ok(),
                    "{ending}: the teardown never shut the store down"
                );
                assert_eq!(
                    effects.observed(),
                    Some(ShutdownObservation::Job(
                        CustomerDataDeletionStatus::Succeeded
                    )),
                    "{ending}: the deletion had not finished when the store was shut down"
                );

                // What is left of the teardown is the pause before the
                // ending's action, and this test is not waiting it out.
                shutdown.abort();
                let _ = shutdown.await;
            }
        }

        fn job_status(
            db: &storage::Database,
            customer_id: u32,
        ) -> Option<crate::storage::CustomerDataDeletionStatus> {
            db.customer_deletion_job_store()
                .expect("open the customer deletion job store")
                .get(customer_id)
                .expect("read the customer deletion job")
                .map(|job| job.status)
        }

        // ── A drain that recovered from a poisoned lock ──────────────────

        /// The whole poisoned-drain contract at the teardown boundary, per
        /// ending.
        ///
        /// The tracker is poisoned in place so the pending task can be
        /// registered first — the production trigger poisons a tracker before
        /// any runtime exists, which is a tracker that can hold nothing. What
        /// the sequence must do with it is wait: the tracker is closed and
        /// cancelled straight away, a registration attempted while the drain
        /// is still waiting is refused as closed rather than as poisoned, and
        /// nothing past the drain runs until the task has returned. Then the
        /// generation ends degraded, and the ending decides what that means.
        #[allow(clippy::too_many_lines)]
        #[tokio::test]
        async fn a_poisoned_top_level_drain_waits_and_degrades_the_generation() {
            let dir = tempdir().expect("tempdir");
            let settings = test_settings(dir.path());
            let database = test_database(&settings.config.visible.data_dir);

            for generation_end in [
                GenerationEnd::Terminate,
                GenerationEnd::RestartForConfigUpdate,
            ] {
                let ending = format!("{generation_end:?}");
                let top_level_tracker = TaskTracker::new();
                let (release_tx, release_rx) = oneshot::channel::<()>();
                let cancelled = Arc::new(AtomicBool::new(false));
                let held = top_level_tracker
                    .spawn("held", {
                        let cancelled = Arc::clone(&cancelled);
                        move |token| async move {
                            token.cancelled().await;
                            cancelled.store(true, Ordering::SeqCst);
                            let _ = release_rx.await;
                        }
                    })
                    .expect("a fresh tracker admits the held task");
                top_level_tracker.poison_admission_lock();

                let effects = RecordingEffects::new();
                let (logs, guard) = capture_logs();
                let shutdown = task::spawn({
                    let database = database.clone();
                    let effects = effects.clone();
                    let top_level_tracker = top_level_tracker.clone();
                    async move {
                        shutdown_generation(
                            GenerationTeardown {
                                web_controller: None,
                                web_reaper_tracker: TaskTracker::new(),
                                top_level_tracker,
                                entry_tasks: Vec::new(),
                            },
                            generation_end,
                            &database,
                            &effects,
                            TEST_DRAIN_REPORT_INTERVAL,
                        )
                        .await
                    }
                });

                assert!(
                    poll_until(READY_TIMEOUT, || cancelled.load(Ordering::SeqCst)).await,
                    "{ending}: the drain should have cancelled the held task"
                );
                assert!(
                    top_level_tracker.is_closed(),
                    "{ending}: the drain closes the tracker through the poison"
                );
                assert!(
                    matches!(
                        top_level_tracker.spawn("late", |_token| async {}),
                        Err(SpawnError::Closed)
                    ),
                    "{ending}: a registration during the wait is refused as closed"
                );

                // Watched for the whole window rather than looked at once: the
                // seam reaching the store, or any marker past the two phases
                // before the drain, would mean the sequence walked past a
                // tracker it had not proved empty.
                let advanced = || !effects.calls().is_empty() || phase_markers(&logs).len() > 2;
                assert!(
                    !poll_until(FORBIDDEN_WINDOW, advanced).await,
                    "{ending}: the sequence advanced past the poisoned drain, markers {:#?}, \
                     seam calls {:?}",
                    phase_markers(&logs),
                    effects.calls()
                );

                // The negative window above needed real time; what is left of
                // the teardown is the ending's tail delay, and this test is
                // not waiting that out.
                tokio::time::pause();
                release_tx.send(()).expect("the held task is waiting");
                held.await.expect("the held task should not be aborted");
                let health = tokio::time::timeout(GENERATION_TIMEOUT, shutdown)
                    .await
                    .unwrap_or_else(|_| panic!("{ending}: the teardown should have returned"))
                    .unwrap_or_else(|e| panic!("{ending}: the teardown task panicked: {e}"))
                    .unwrap_or_else(|e| panic!("{ending}: the teardown should not fail: {e:#}"));
                tokio::time::resume();

                assert_eq!(
                    health,
                    GenerationHealth::Degraded,
                    "{ending}: a drain that recovered from a poisoned lock degrades the generation"
                );
                assert_eq!(
                    top_level_tracker.pending_count(),
                    0,
                    "{ending}: the drain returns only over an empty tracker"
                );
                assert!(
                    captured(&logs).contains("shutdown drain could not read the top-level tracker"),
                    "{ending}: the poisoned lock should be reported, got: {}",
                    captured(&logs)
                );
                assert!(
                    effects.calls().contains(&EffectCall::ShutdownDatabase),
                    "{ending}: the store is still shut down after a recovered drain"
                );

                let flow = act_on_generation_end(GenerationOutcome {
                    ending: generation_end,
                    health,
                });
                assert_marker_sequence(&logs, &full_marker_sequence(generation_end), &ending);
                assert_lifecycle_record(&sole_record(&logs, DEGRADED_RECORD), generation_end);

                if generation_end == GenerationEnd::RestartForConfigUpdate {
                    assert_eq!(
                        flow.unwrap_or_else(|e| panic!("{ending}: {e:#}")),
                        ControlFlow::Continue(()),
                        "{ending}: a degraded configuration update still hands over to the next generation"
                    );
                } else {
                    assert_eq!(
                        effects.calls(),
                        vec![EffectCall::ShutdownDatabase],
                        "{ending}: termination shuts the database down"
                    );
                    let error = flow.expect_err("a degraded terminate should fail the lifecycle");
                    assert!(error.to_string().contains("degraded"), "got: {error:#}");
                }
                drop(guard);
            }
        }

        /// The reaper tracker is not waved through either: its `tcpdump`
        /// children have to be reaped before the process exits.
        ///
        /// Everything after the reaper phase is what this watches: the
        /// top-level drain has not even closed its tracker, no handle has been
        /// read, and the store has not been shut down, until the reaper
        /// tracker has emptied.
        #[tokio::test]
        async fn a_poisoned_web_reaper_drain_waits_and_degrades_the_generation() {
            let dir = tempdir().expect("tempdir");
            let settings = test_settings(dir.path());
            let database = test_database(&settings.config.visible.data_dir);

            let web_reaper_tracker = TaskTracker::new();
            let top_level_tracker = TaskTracker::new();
            let (release_tx, release_rx) = oneshot::channel::<()>();
            let reaping = Arc::new(AtomicBool::new(false));
            let reaper = web_reaper_tracker
                .spawn("pcap reaper", {
                    let reaping = Arc::clone(&reaping);
                    // Written the way the real reaper is: a `SIGKILL` followed
                    // by a `wait()` must not be abandoned mid-reap, so it
                    // ignores its cancellation token.
                    move |_token| async move {
                        reaping.store(true, Ordering::SeqCst);
                        let _ = release_rx.await;
                    }
                })
                .expect("a fresh tracker admits the reaper stand-in");
            web_reaper_tracker.poison_admission_lock();

            let handle = top_level_tracker
                .spawn_observed("retention", |cancel| async move {
                    cancel.cancelled().await;
                    Ok(())
                })
                .expect("a fresh tracker admits the retention stand-in");

            let effects = RecordingEffects::new();
            let (logs, _guard) = capture_logs();
            let shutdown = task::spawn({
                let database = database.clone();
                let effects = effects.clone();
                let web_reaper_tracker = web_reaper_tracker.clone();
                let top_level_tracker = top_level_tracker.clone();
                async move {
                    shutdown_generation(
                        GenerationTeardown {
                            web_controller: None,
                            web_reaper_tracker,
                            top_level_tracker,
                            entry_tasks: vec![retained(handle, false)],
                        },
                        GenerationEnd::Terminate,
                        &database,
                        &effects,
                        TEST_DRAIN_REPORT_INTERVAL,
                    )
                    .await
                }
            });

            assert!(
                poll_until(READY_TIMEOUT, || reaping.load(Ordering::SeqCst)).await,
                "the reaper drain should have started its stand-in"
            );
            assert!(
                web_reaper_tracker.is_closed(),
                "the reaper drain closes its own tracker through the poison"
            );
            let advanced = || {
                top_level_tracker.is_closed()
                    || !effects.calls().is_empty()
                    || phase_markers(&logs).len() > 1
            };
            assert!(
                !poll_until(FORBIDDEN_WINDOW, advanced).await,
                "the teardown left the reaper phase while a `tcpdump` child was still being \
                 reaped, markers {:#?}",
                phase_markers(&logs)
            );

            release_tx.send(()).expect("the reaper stand-in is waiting");
            reaper.await.expect("the reaper should not be aborted");
            let health = tokio::time::timeout(GENERATION_TIMEOUT, shutdown)
                .await
                .expect("the teardown should have returned")
                .expect("the teardown task should not panic")
                .expect("the teardown should not fail");

            assert_eq!(
                health,
                GenerationHealth::Degraded,
                "a recovered reaper drain degrades the generation too"
            );
            assert_eq!(web_reaper_tracker.pending_count(), 0);
            assert!(
                captured(&logs)
                    .contains("shutdown drain could not read the web PCAP reaper tracker"),
                "the poisoned reaper lock should be reported, got: {}",
                captured(&logs)
            );
            assert_marker_sequence(&logs, &TEARDOWN_MARKERS, "reaper");
            assert!(
                effects.calls().contains(&EffectCall::ShutdownDatabase),
                "the store is still shut down once the reaping is done"
            );
        }

        /// Three degradation sources at once fold to one degraded outcome, and
        /// each still reports itself exactly once.
        ///
        /// That is the whole of what the fold is: a monotonic OR that adds no
        /// reporting of its own, and a `Degraded` that no later source can
        /// clear. The lifecycle's own record is the single line the ending
        /// leaves behind, not one per source.
        #[tokio::test]
        async fn every_degradation_source_folds_into_one_outcome() {
            let dir = tempdir().expect("tempdir");
            let settings = test_settings(dir.path());
            let database = test_database(&settings.config.visible.data_dir);

            let web_reaper_tracker = TaskTracker::new();
            web_reaper_tracker.poison_admission_lock();
            let top_level_tracker = TaskTracker::new();
            let handle = finished_stand_in(&top_level_tracker, Subsystem::Ingest, async {
                bail!("ingest gave up")
            })
            .await;
            let id = handle.id();
            top_level_tracker.poison_admission_lock();

            let effects = RecordingEffects::new();
            let (logs, _guard) = capture_logs();
            let health = shutdown_generation(
                GenerationTeardown {
                    web_controller: None,
                    web_reaper_tracker,
                    top_level_tracker,
                    entry_tasks: vec![retained(handle, true)],
                },
                GenerationEnd::Terminate,
                &database,
                &effects,
                TEST_DRAIN_REPORT_INTERVAL,
            )
            .await
            .expect("the teardown should not fail");

            assert_eq!(health, GenerationHealth::Degraded);
            // One record per source, and no more.
            sole_record(
                &logs,
                "shutdown drain could not read the web PCAP reaper tracker",
            );
            sole_record(&logs, "shutdown drain could not read the top-level tracker");
            assert_report_fields(
                &abnormal_report(&logs),
                Subsystem::Ingest,
                id,
                "after_drain",
                "error",
            );

            let error = act_on_generation_end(GenerationOutcome {
                ending: GenerationEnd::Terminate,
                health,
            })
            .expect_err("a degraded terminate should fail the lifecycle");
            assert!(error.to_string().contains("degraded"), "got: {error:#}");
            assert_lifecycle_record(
                &sole_record(&logs, DEGRADED_RECORD),
                GenerationEnd::Terminate,
            );
        }

        /// The hazard the issue names, closed end to end.
        ///
        /// The stand-in entry task is built the way ingest's is: a subsystem
        /// tracker that is a child of the token the top-level tracker handed
        /// it, one nested handler holding a `Database` clone, and a
        /// `drain_with_report` of its own over a tracker whose admission lock
        /// is poisoned. Before this issue the entry task returned at its
        /// preliminary `close()`, the top-level drain then truthfully reported
        /// its own registry empty, and the store was shut down underneath a
        /// handler still holding a database clone. Now the entry task waits,
        /// the top-level drain waits on it, and the failure travels out
        /// through the retained handle that already existed.
        #[allow(clippy::too_many_lines)]
        #[tokio::test]
        async fn a_poisoned_subsystem_drain_degrades_the_generation_through_its_handle() {
            let dir = tempdir().expect("tempdir");
            let settings = test_settings(dir.path());
            let database = test_database(&settings.config.visible.data_dir);

            let top_level_tracker = TaskTracker::new();
            let (release_tx, release_rx) = oneshot::channel::<()>();
            let handler_returned = Arc::new(AtomicBool::new(false));
            let subsystem_armed = Arc::new(AtomicBool::new(false));
            let entry = top_level_tracker
                .spawn_observed(Subsystem::Ingest.to_string(), {
                    let handler_returned = Arc::clone(&handler_returned);
                    let subsystem_armed = Arc::clone(&subsystem_armed);
                    let db = database.clone();
                    move |token| async move {
                        let tracker = TaskTracker::with_token(token.clone());
                        tracker
                            .spawn("ingest-conn-stand-in", {
                                let handler_returned = Arc::clone(&handler_returned);
                                move |token| async move {
                                    token.cancelled().await;
                                    let _ = release_rx.await;
                                    // Touching the store on the way out is the
                                    // point: it is what would race a store
                                    // flushed too early.
                                    db.sensors_store().expect("sensors store");
                                    handler_returned.store(true, Ordering::SeqCst);
                                }
                            })
                            .expect("the subsystem tracker admits its handler");
                        // Poisoned only once the handler is registered, and
                        // announced only once poisoned.
                        tracker.poison_admission_lock();
                        subsystem_armed.store(true, Ordering::SeqCst);

                        token.cancelled().await;
                        // The subsystem's own drain, with the preliminary
                        // close that no longer short-circuits it.
                        if let Err(e) = tracker.close() {
                            error!("failed to close the ingest task tracker: {e}");
                        }
                        drain_with_report(&tracker, TEST_DRAIN_REPORT_INTERVAL, "ingest")
                            .await
                            .context("failed to drain the ingest task tracker")?;
                        Ok(())
                    }
                })
                .expect("a fresh tracker admits the entry stand-in");
            let entry_id = entry.id();

            assert!(
                poll_until(READY_TIMEOUT, || subsystem_armed.load(Ordering::SeqCst)).await,
                "the subsystem tracker should be poisoned before shutdown begins"
            );

            let effects = RecordingEffects::new();
            let (logs, _guard) = capture_logs();
            let shutdown = task::spawn({
                let database = database.clone();
                let effects = effects.clone();
                let top_level_tracker = top_level_tracker.clone();
                async move {
                    shutdown_generation(
                        GenerationTeardown {
                            web_controller: None,
                            web_reaper_tracker: TaskTracker::new(),
                            top_level_tracker,
                            entry_tasks: vec![retained(entry, false)],
                        },
                        GenerationEnd::Terminate,
                        &database,
                        &effects,
                        TEST_DRAIN_REPORT_INTERVAL,
                    )
                    .await
                }
            });

            // The nested handler is still running, and nothing past the
            // top-level drain may have happened.
            let advanced = || !effects.calls().is_empty() || phase_markers(&logs).len() > 2;
            assert!(
                !poll_until(FORBIDDEN_WINDOW, advanced).await,
                "the store was reached while an ingest handler was still running, markers {:#?}, \
                 seam calls {:?}",
                phase_markers(&logs),
                effects.calls()
            );
            assert!(
                !handler_returned.load(Ordering::SeqCst),
                "the nested handler should still be holding its database clone"
            );

            release_tx.send(()).expect("the nested handler is waiting");
            let health = tokio::time::timeout(GENERATION_TIMEOUT, shutdown)
                .await
                .expect("the teardown should have returned")
                .expect("the teardown task should not panic")
                .expect("the teardown should not fail");

            assert!(
                handler_returned.load(Ordering::SeqCst),
                "the nested handler should have run to its end"
            );
            assert_eq!(
                health,
                GenerationHealth::Degraded,
                "the subsystem's error reaches the outcome through its retained handle"
            );
            assert_report_fields(
                &abnormal_report(&logs),
                Subsystem::Ingest,
                entry_id,
                "after_drain",
                "error",
            );
            assert!(
                effects.calls().contains(&EffectCall::ShutdownDatabase),
                "the store is still shut down, once the handler has returned"
            );
        }

        /// What the seam below found in the job store when it ran.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum ShutdownObservation {
            /// The customer had no deletion job at all.
            NoJob,
            /// The customer's deletion job stood at this status.
            Job(crate::storage::CustomerDataDeletionStatus),
        }

        /// A lifecycle seam that records a customer deletion job's status at
        /// the moment the store is shut down.
        ///
        /// The ordering under test is a fact about the job rather than a line
        /// in a log, and this is where that fact is legible: the seam runs
        /// exactly once, at the top of the last teardown phase.
        #[derive(Clone)]
        struct JobStatusAtShutdown {
            db: storage::Database,
            customer_id: u32,
            /// `None` until the store is shut down; then what the job store
            /// held at that moment.
            observed: Arc<Mutex<Option<ShutdownObservation>>>,
        }

        impl JobStatusAtShutdown {
            fn new(db: storage::Database, customer_id: u32) -> Self {
                Self {
                    db,
                    customer_id,
                    observed: Arc::new(Mutex::new(None)),
                }
            }

            fn observed(&self) -> Option<ShutdownObservation> {
                *self.observed.lock().expect("lock")
            }
        }

        impl LifecycleEffects for JobStatusAtShutdown {
            fn shutdown_database(&self, _database: &storage::Database) -> Result<()> {
                let observation = job_status(&self.db, self.customer_id)
                    .map_or(ShutdownObservation::NoJob, ShutdownObservation::Job);
                *self.observed.lock().expect("lock") = Some(observation);
                Ok(())
            }
        }

        /// A lifecycle seam that records whether an export had returned at
        /// the moment the store would be shut down.
        #[derive(Clone)]
        struct ExportStatusAtShutdown {
            finished: Arc<AtomicBool>,
            observed: Arc<Mutex<Option<bool>>>,
        }

        impl ExportStatusAtShutdown {
            fn new(finished: Arc<AtomicBool>) -> Self {
                Self {
                    finished,
                    observed: Arc::new(Mutex::new(None)),
                }
            }

            fn observed(&self) -> Option<bool> {
                *self.observed.lock().expect("lock")
            }
        }

        impl LifecycleEffects for ExportStatusAtShutdown {
            fn shutdown_database(&self, _database: &storage::Database) -> Result<()> {
                *self.observed.lock().expect("lock") = Some(self.finished.load(Ordering::SeqCst));
                Ok(())
            }
        }

        /// The endpoint entry within a generation and across generations.
        mod endpoint_entry {
            use rustls::pki_types::{CertificateDer, ServerName};

            use super::*;
            use crate::{
                server::{Certs, config_client, server_crypto_provider},
                test_bootroot::{
                    CaGeneration, endpoint_client_config_trusting, endpoint_connect,
                    presented_chain, write_node_files,
                },
            };

            const ENDPOINT_LISTENING: &str = "Endpoint entry listening on";
            const GRAPHQL_READY: &str = "GraphQL web server is starting on";

            /// An endpoint address on port 0, which the entry binds to a port
            /// of the system's choosing; [`endpoint_listening_addrs`] reads it
            /// back.
            ///
            /// A port reserved ahead and bound again by a later generation is
            /// free in between, and another test binding port 0 can take it.
            fn any_endpoint_addr() -> SocketAddr {
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
            }

            /// Returns the addresses the endpoint entry has logged it listens
            /// on, in order.
            fn endpoint_listening_addrs(logs: &Arc<Mutex<Vec<u8>>>) -> Vec<SocketAddr> {
                captured(logs)
                    .lines()
                    .filter_map(|line| line.split_once(ENDPOINT_LISTENING))
                    .map(|(_, addr)| addr.trim().parse().expect("a logged listening address"))
                    .collect()
            }

            /// A node whose certificate file holds only the leaf an
            /// intermediate of `ca` issued, with `ca`'s bundle as its CA file.
            fn bootroot_process(
                dir: &Path,
                ca: &CaGeneration,
                notify_terminate: Arc<Notify>,
            ) -> (ProcessContext, crate::test_bootroot::NodeCert) {
                let cert = ca.issue_node_cert(&node_san(DEFAULT_NODE_HOSTNAME));
                let paths = write_node_files(dir, &cert, &ca.bundle_pem());
                (process_context_from(paths, notify_terminate), cert)
            }

            /// Connects a fake endpoint trusting only `root_pem` and returns
            /// the chain the entry presented.
            async fn endpoint_chain(
                addr: SocketAddr,
                root_pem: String,
            ) -> Vec<CertificateDer<'static>> {
                let stream = tokio::time::timeout(
                    READY_TIMEOUT,
                    endpoint_connect(
                        addr,
                        endpoint_client_config_trusting(&[root_pem]),
                        &node_san(DEFAULT_NODE_HOSTNAME),
                    ),
                )
                .await
                .expect("the endpoint handshake finishes in time")
                .expect("the endpoint completes the TLS handshake");
                presented_chain(&stream)
            }

            /// Returns the chain a QUIC listener at `addr` presents to a client
            /// that authenticates with `certs`.
            async fn quic_chain(addr: SocketAddr, certs: &Certs) -> Vec<CertificateDer<'static>> {
                let mut endpoint =
                    quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
                        .expect("create the QUIC client");
                endpoint.set_default_client_config(config_client(certs).expect("client config"));
                let conn = tokio::time::timeout(
                    READY_TIMEOUT,
                    endpoint
                        .connect(addr, &node_san(DEFAULT_NODE_HOSTNAME))
                        .expect("the QUIC client config should build"),
                )
                .await
                .expect("the QUIC handshake finishes in time")
                .expect("the QUIC listener accepts the node certificate");
                let chain = conn
                    .peer_identity()
                    .and_then(|identity| identity.downcast::<Vec<CertificateDer<'static>>>().ok())
                    .expect("the QUIC listener presented certificates");
                conn.close(0_u32.into(), b"done");
                endpoint.close(0_u32.into(), b"done");
                *chain
            }

            /// Returns the chain the GraphQL listener at `addr` presents to a
            /// client trusting `roots` and authenticating with `client`.
            async fn graphql_chain(
                addr: SocketAddr,
                roots: rustls::RootCertStore,
                client: &Certs,
            ) -> Vec<CertificateDer<'static>> {
                let config =
                    rustls::ClientConfig::builder_with_provider(Arc::new(server_crypto_provider()))
                        .with_protocol_versions(&[&rustls::version::TLS13])
                        .expect("TLS 1.3")
                        .with_root_certificates(roots)
                        .with_client_auth_cert(client.certs.clone(), client.key.clone_key())
                        .expect("client auth");
                let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
                let tcp = tokio::net::TcpStream::connect(addr)
                    .await
                    .expect("connect to GraphQL");
                let name =
                    ServerName::try_from(node_san(DEFAULT_NODE_HOSTNAME)).expect("server name");
                let stream = tokio::time::timeout(READY_TIMEOUT, connector.connect(name, tcp))
                    .await
                    .expect("the GraphQL handshake finishes in time")
                    .expect("the GraphQL listener accepts the client");
                stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .expect("GraphQL presented certificates")
                    .iter()
                    .map(|cert| cert.clone().into_owned())
                    .collect()
            }

            /// Returns `endpointSrvAddr` from the `config` query.
            async fn endpoint_srv_addr_query(
                process: &ProcessContext,
                addr: SocketAddr,
            ) -> serde_json::Value {
                let tls = tls_reload::get_current_tls_material(&process.tls_watch);
                let client = super::super::reload_https_server_tests::build_mtls_client(
                    &tls.cert_pem,
                    &tls.key_pem,
                    &tls.ca_pem,
                );
                let response: serde_json::Value = client
                    .post(format!("https://{addr}/graphql"))
                    .json(&serde_json::json!({"query": "{ config { endpointSrvAddr } }"}))
                    .send()
                    .await
                    .expect("the config query reaches the generation")
                    .json()
                    .await
                    .expect("the config query response decodes");
                assert!(response.get("errors").is_none(), "{response}");
                response["data"]["config"]["endpointSrvAddr"].clone()
            }

            async fn assert_port_closed(addr: SocketAddr) {
                assert!(
                    tokio::net::TcpStream::connect(addr).await.is_err(),
                    "nothing should listen on {addr}"
                );
            }

            #[test]
            fn startup_chooses_the_chain_only_when_the_entry_is_configured() {
                // A self-signed node certificate: its only issuer in the
                // bundle is itself, which is not an intermediate.
                let dir = tempdir().expect("tempdir");
                let process = test_process_context(dir.path(), Arc::new(Notify::new()));
                process
                    .prepare_endpoint_tls(false)
                    .expect("without the entry nothing is chosen");
                assert!(process.endpoint_tls.last_built().is_none());
                let error = process
                    .prepare_endpoint_tls(true)
                    .expect_err("with the entry configured, no match fails startup");
                let message = format!("{error:#}");
                assert!(message.contains("endpoint_srv_addr"), "{message}");
                assert!(message.contains("endpoint certificate chain"), "{message}");
                assert!(message.contains("self-signed"), "{message}");

                // No issuer at all in the bundle.
                let dir = tempdir().expect("tempdir");
                let ca = CaGeneration::new("Issuing");
                let other = CaGeneration::new("Other");
                let cert = ca.issue_node_cert(&node_san(DEFAULT_NODE_HOSTNAME));
                let paths = write_node_files(dir.path(), &cert, &other.bundle_pem());
                let process = process_context_from(paths, Arc::new(Notify::new()));
                let error = process
                    .prepare_endpoint_tls(true)
                    .expect_err("with no issuer in the bundle, startup fails");
                assert!(format!("{error:#}").contains("endpoint certificate chain"));

                let dir = tempdir().expect("tempdir");
                let (process, _cert) = bootroot_process(dir.path(), &ca, Arc::new(Notify::new()));
                process
                    .prepare_endpoint_tls(true)
                    .expect("the issuing intermediate is in the bundle");
                assert!(process.endpoint_tls.last_built().is_some());
            }

            #[tokio::test]
            async fn the_endpoint_port_adds_the_intermediate_and_the_module_ports_do_not() {
                let dir = tempdir().expect("tempdir");
                let notify_terminate = Arc::new(Notify::new());
                let ca = CaGeneration::new("Node");
                let (process, cert) =
                    bootroot_process(dir.path(), &ca, Arc::clone(&notify_terminate));
                let mut settings = test_settings(dir.path());
                let [ingest_addr, publish_addr, peer_addr] = free_udp_addrs::<3>();
                let graphql_addr = free_addr();
                let endpoint_addr = free_addr();
                settings.config.visible.ingest_srv_addr = ingest_addr;
                settings.config.visible.publish_srv_addr = publish_addr;
                settings.config.visible.graphql_srv_addr = graphql_addr;
                settings.config.visible.endpoint_srv_addr = Some(endpoint_addr);
                settings.config.peer_srv_addr = Some(peer_addr);
                settings.config.peers = Some(HashSet::new());
                write_config_file(&settings);
                let certs =
                    Arc::clone(&tls_reload::get_current_tls_material(&process.tls_watch).certs);

                let (logs, _guard) = capture_logs();
                let (end, ()) = tokio::join!(
                    tokio::time::timeout(
                        GENERATION_TIMEOUT,
                        run_generation(&mut settings, &process, &HostEffects)
                    ),
                    async {
                        wait_for_logs(
                            &logs,
                            &[READINESS_LINES.as_slice(), &[ENDPOINT_LISTENING]].concat(),
                        )
                        .await;

                        assert_eq!(
                            endpoint_chain(endpoint_addr, ca.root.pem()).await,
                            vec![cert.der.clone(), ca.intermediate.der().clone()],
                            "the endpoint port presents the leaf and its intermediate"
                        );
                        for addr in [ingest_addr, publish_addr, peer_addr] {
                            assert_eq!(
                                quic_chain(addr, &certs).await,
                                vec![cert.der.clone()],
                                "the QUIC port at {addr} presents the certificate file as is"
                            );
                        }
                        assert_eq!(
                            graphql_chain(graphql_addr, certs.root.clone(), &certs).await,
                            vec![cert.der.clone()],
                            "the GraphQL port presents the certificate file as is"
                        );
                        notify_terminate.notify_one();
                    }
                );
                let end = end
                    .expect("a terminate intent should end the generation")
                    .expect("the generation should not fail");
                assert_eq!(end, clean(GenerationEnd::Terminate));
                assert!(captured(&logs).contains("Shutting down the endpoint entry"));
            }

            /// A rotation whose bundle lacks the new intermediate leaves the
            /// endpoint port on the previous chain and key, through the SIGHUP
            /// and through the generation that follows it, while the module
            /// ports take up the new material.
            #[tokio::test]
            async fn a_reload_without_the_new_intermediate_keeps_the_endpoint_chain_and_key() {
                let dir = tempdir().expect("tempdir");
                let notify_terminate = Arc::new(Notify::new());
                let old = CaGeneration::new("Old");
                let (process, old_cert) =
                    bootroot_process(dir.path(), &old, Arc::clone(&notify_terminate));
                let old_certs =
                    Arc::clone(&tls_reload::get_current_tls_material(&process.tls_watch).certs);
                let mut settings = test_settings(dir.path());
                let graphql_addr = free_addr();
                settings.config.visible.graphql_srv_addr = graphql_addr;
                settings.config.visible.endpoint_srv_addr = Some(any_endpoint_addr());
                let old_chain = vec![old_cert.der.clone(), old.intermediate.der().clone()];

                let new = CaGeneration::new("New");
                let new_cert = new.issue_node_cert(&node_san(DEFAULT_NODE_HOSTNAME));
                // The client of the GraphQL port verifies the new leaf, which
                // nothing in the node's bundle chains up to.
                let mut new_roots = rustls::RootCertStore::empty();
                new_roots
                    .add(new.intermediate.der().clone())
                    .expect("trust the new intermediate");

                let (logs, _guard) = capture_logs();
                let (end, ()) = tokio::join!(
                    tokio::time::timeout(
                        GENERATION_TIMEOUT,
                        run_generation(&mut settings, &process, &HostEffects)
                    ),
                    async {
                        wait_for_logs(
                            &logs,
                            &[ENDPOINT_LISTENING, "GraphQL web server is starting on"],
                        )
                        .await;
                        let endpoint_addr = *endpoint_listening_addrs(&logs)
                            .first()
                            .expect("the first generation's endpoint address");
                        // The new leaf and key, and a bundle with the new root
                        // but not the new intermediate.
                        write_node_files(
                            dir.path(),
                            &new_cert,
                            &format!("{}{}", old.bundle_pem(), new.root.pem()),
                        );
                        process.notify_tls_reload.notify_one();
                        wait_for_logs(
                            &logs,
                            &[
                                "TLS material reloaded successfully",
                                "keeping the previous TLS configuration",
                                "Ingest listener: server config reloaded",
                                "HTTPS reload: new GraphQL server started",
                            ],
                        )
                        .await;

                        assert_eq!(
                            endpoint_chain(endpoint_addr, old.root.pem()).await,
                            old_chain
                        );
                        assert_eq!(
                            graphql_chain(graphql_addr, new_roots.clone(), &old_certs).await,
                            vec![new_cert.der.clone()],
                            "the GraphQL port took up the new certificate"
                        );
                        notify_terminate.notify_one();
                    }
                );
                assert_eq!(
                    end.expect("the first generation ends")
                        .expect("the first generation succeeds"),
                    clean(GenerationEnd::Terminate)
                );

                // The next generation chooses again, fails again, and serves
                // the configuration built last, key included.
                let (end, ()) = tokio::join!(
                    tokio::time::timeout(
                        GENERATION_TIMEOUT,
                        run_generation(&mut settings, &process, &HostEffects)
                    ),
                    async {
                        wait_for_occurrences(&logs, ENDPOINT_LISTENING, 2).await;
                        assert!(
                            captured(&logs).contains("serving the TLS configuration built last"),
                            "{}",
                            captured(&logs)
                        );
                        let endpoint_addr = *endpoint_listening_addrs(&logs)
                            .get(1)
                            .expect("the second generation's endpoint address");
                        assert_eq!(
                            endpoint_chain(endpoint_addr, old.root.pem()).await,
                            old_chain
                        );
                        notify_terminate.notify_one();
                    }
                );
                assert_eq!(
                    end.expect("the second generation ends")
                        .expect("the second generation succeeds"),
                    clean(GenerationEnd::Terminate)
                );
            }

            #[tokio::test]
            async fn an_update_config_opens_moves_and_closes_the_endpoint_port() {
                let dir = tempdir().expect("tempdir");
                let notify_terminate = Arc::new(Notify::new());
                let ca = CaGeneration::new("Node");
                let (process, cert) =
                    bootroot_process(dir.path(), &ca, Arc::clone(&notify_terminate));
                let mut settings = test_settings(dir.path());
                let graphql_addr = free_addr();
                settings.config.visible.graphql_srv_addr = graphql_addr;
                write_config_file(&settings);
                let expected_chain = vec![cert.der.clone(), ca.intermediate.der().clone()];

                let (logs, _guard) = capture_logs();
                let (outcome, ()) = tokio::join!(
                    tokio::time::timeout(
                        GENERATION_TIMEOUT.saturating_mul(2),
                        run_lifecycle(&mut settings, &process, &HostEffects)
                    ),
                    async {
                        wait_for_occurrences(&logs, GRAPHQL_READY, 1).await;
                        let mut current = test_settings(dir.path()).config.visible;
                        current.graphql_srv_addr = graphql_addr;
                        assert_eq!(
                            endpoint_srv_addr_query(&process, graphql_addr).await,
                            serde_json::Value::Null
                        );

                        // Added: the port opens. It is bound to a port of the
                        // system's choosing, and the second address is reserved
                        // only just before the update that binds it, so neither
                        // is left free across a generation restart.
                        let mut updated = current.clone();
                        updated.endpoint_srv_addr = Some(any_endpoint_addr());
                        send_config_change(&process, graphql_addr, &current, &updated).await;
                        wait_for_occurrences(&logs, GRAPHQL_READY, 2).await;
                        wait_for_occurrences(&logs, ENDPOINT_LISTENING, 1).await;
                        let first_addr = *endpoint_listening_addrs(&logs)
                            .first()
                            .expect("the endpoint address after the key was added");
                        assert_eq!(
                            endpoint_srv_addr_query(&process, graphql_addr).await,
                            serde_json::Value::String(any_endpoint_addr().to_string())
                        );
                        assert_eq!(
                            endpoint_chain(first_addr, ca.root.pem()).await,
                            expected_chain
                        );

                        // Changed: the port moves.
                        let current = updated;
                        let mut updated = current.clone();
                        let second_addr = free_addr();
                        updated.endpoint_srv_addr = Some(second_addr);
                        send_config_change(&process, graphql_addr, &current, &updated).await;
                        wait_for_occurrences(&logs, GRAPHQL_READY, 3).await;
                        wait_for_logs(&logs, &[&format!("{ENDPOINT_LISTENING} {second_addr}")])
                            .await;
                        assert_eq!(
                            endpoint_chain(second_addr, ca.root.pem()).await,
                            expected_chain
                        );
                        assert_port_closed(first_addr).await;

                        // Removed: the port closes.
                        let current = updated;
                        let mut updated = current.clone();
                        updated.endpoint_srv_addr = None;
                        send_config_change(&process, graphql_addr, &current, &updated).await;
                        wait_for_occurrences(&logs, GRAPHQL_READY, 4).await;
                        wait_for_occurrences(&logs, "Ingest listening on", 4).await;
                        assert_eq!(
                            endpoint_srv_addr_query(&process, graphql_addr).await,
                            serde_json::Value::Null
                        );
                        assert_port_closed(second_addr).await;
                        notify_terminate.notify_one();
                    }
                );
                outcome
                    .expect("the lifecycle should end on the terminate intent")
                    .expect("the lifecycle should not fail");
                assert_eq!(
                    occurrences(&logs, ENDPOINT_LISTENING),
                    2,
                    "only the two generations with the key open the port, got: {}",
                    captured(&logs)
                );
                assert_eq!(settings.config.visible.endpoint_srv_addr, None);
            }

            /// An endpoint address that cannot be bound ends the generation,
            /// as peer's does.
            #[tokio::test]
            async fn an_endpoint_listener_that_cannot_bind_ends_the_generation() {
                let dir = tempdir().expect("tempdir");
                let ca = CaGeneration::new("Node");
                let (process, _cert) = bootroot_process(dir.path(), &ca, Arc::new(Notify::new()));
                let mut settings = test_settings(dir.path());
                let occupied = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                    .expect("occupy the endpoint port");
                settings.config.visible.endpoint_srv_addr =
                    Some(occupied.local_addr().expect("occupied addr"));

                let (logs, _guard) = capture_logs();
                let end = tokio::time::timeout(
                    GENERATION_TIMEOUT,
                    run_generation(&mut settings, &process, &HostEffects),
                )
                .await
                .expect("a failed endpoint listener should end the generation on its own")
                .expect("an entry task that ended is not a failure of the generation itself");
                assert_eq!(
                    end,
                    clean(GenerationEnd::EntryTaskExited(Subsystem::Endpoint))
                );
                let output = captured(&logs);
                assert!(
                    output.contains("failed to bind the endpoint listener"),
                    "the bind failure itself should be reported, got: {output}"
                );
                let report = abnormal_report(&logs);
                assert!(
                    report.contains("name=\"endpoint\"") && report.contains("phase=\"serving\""),
                    "the boundary should name the task it observed, got: {report}"
                );
            }

            const REVIEW_SAN: &str = "001.review.manager.example.test";
            const PIGLET_SAN: &str = "001.piglet.sensor.example.test";
            const LIST_ENTRY_ID: &str = "3f9c2d6e-8a41-4b7f-9c1d-2e5a6b7c8d9e";
            const OTHER_LIST_ENTRY_ID: &str = "7a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";

            /// A GraphQL client presenting a certificate `ca` issued for
            /// `san`.
            fn graphql_client_as(ca: &CaGeneration, san: &str) -> reqwest::Client {
                let cert = ca.issue_node_cert(san);
                super::super::reload_https_server_tests::build_mtls_client(
                    cert.cert_pem.as_bytes(),
                    cert.key_pem.as_bytes(),
                    ca.bundle_pem().as_bytes(),
                )
            }

            async fn graphql(
                client: &reqwest::Client,
                addr: SocketAddr,
                query: &str,
            ) -> serde_json::Value {
                client
                    .post(format!("https://{addr}/graphql"))
                    .json(&serde_json::json!({ "query": query }))
                    .send()
                    .await
                    .expect("the request reaches the generation")
                    .json()
                    .await
                    .expect("the response decodes")
            }

            /// The standard base64 of a full list, version `version`, that
            /// lists the fake endpoint's key as active.
            fn full_list(version: u64) -> String {
                use base64::Engine;
                use senta_protocol::auth::active_list::{EntryState, ListEntry, ListUpdate};

                let update = ListUpdate::Full {
                    version,
                    entries: vec![ListEntry {
                        endpoint_id: uuid::Uuid::from_u128(1),
                        spki_sha256: crate::test_bootroot::endpoint_spki(
                            &crate::test_bootroot::ENDPOINT_SEED,
                        ),
                        customer_endpoint_id: uuid::Uuid::from_u128(2),
                        state: EntryState::Active,
                    }],
                };
                base64::engine::general_purpose::STANDARD
                    .encode(update.encode().expect("encode the list"))
            }

            fn apply_query(version: u64, entry_id: &str) -> String {
                format!(
                    r#"mutation {{ endpointApplyActiveList(update: "{}", entryId: "{entry_id}") {{ ready version }} }}"#,
                    full_list(version)
                )
            }

            fn confirm_query(version: u64) -> String {
                format!(
                    r#"mutation {{ endpointConfirmActiveList(version: "{version}") {{ ready version }} }}"#
                )
            }

            const STATE_QUERY: &str = "{ endpointActiveListState { entryId ready version } }";

            /// Says `hello` on the endpoint port at `addr` and returns the
            /// `entry_id` of the `hello_ack`, or `None` when the entry closed
            /// the connection instead.
            async fn hello_ack_entry_id(addr: SocketAddr, root_pem: String) -> Option<uuid::Uuid> {
                use senta_protocol::connection::{
                    ENDPOINT_RECEIVE_LIMIT, EndpointChannel, EndpointConfig, EndpointConnection,
                    Envelope, FrameDecoder, HelloAck, Message,
                };
                use tokio::io::{AsyncReadExt, AsyncWriteExt};

                let mut stream = tokio::time::timeout(
                    READY_TIMEOUT,
                    endpoint_connect(
                        addr,
                        endpoint_client_config_trusting(&[root_pem]),
                        &node_san(DEFAULT_NODE_HOSTNAME),
                    ),
                )
                .await
                .expect("the endpoint handshake finishes in time")
                .expect("the endpoint completes the TLS handshake");
                let (_endpoint, hello) = EndpointConnection::new(
                    EndpointConfig::new(
                        EndpointChannel::Telemetry {
                            expected_entry_id: uuid::Uuid::nil(),
                        },
                        "0.1.0",
                    ),
                    jiff::Timestamp::now(),
                    Duration::ZERO,
                )
                .expect("encode the hello");
                stream
                    .write_all(hello.as_bytes())
                    .await
                    .expect("send the hello");
                stream.flush().await.expect("flush");
                let mut decoder = FrameDecoder::new(ENDPOINT_RECEIVE_LIMIT);
                let mut buf = vec![0_u8; 16 * 1024];
                loop {
                    if let Some(payload) = decoder.next_frame().expect("a frame within the limit") {
                        let envelope = Envelope::parse(&payload).expect("an envelope");
                        assert_eq!(envelope.t(), HelloAck::T);
                        let ack: HelloAck = envelope.body().decode().expect("a hello_ack");
                        return ack.entry_id;
                    }
                    let n = tokio::time::timeout(READY_TIMEOUT, stream.read(&mut buf))
                        .await
                        .expect("the entry answers in time")
                        .unwrap_or(0);
                    if n == 0 {
                        return None;
                    }
                    decoder.push(&buf[..n]);
                }
            }

            /// Only REview drives the active list over GraphQL; an endpoint
            /// is admitted once it has, with the `entry_id` REview gave.
            #[tokio::test]
            async fn review_drives_the_active_list_and_no_other_caller_does() {
                let dir = tempdir().expect("tempdir");
                let notify_terminate = Arc::new(Notify::new());
                let ca = CaGeneration::new("Node");
                let (process, _cert) =
                    bootroot_process(dir.path(), &ca, Arc::clone(&notify_terminate));
                let mut settings = test_settings(dir.path());
                let graphql_addr = free_addr();
                settings.config.visible.graphql_srv_addr = graphql_addr;
                settings.config.visible.endpoint_srv_addr = Some(any_endpoint_addr());
                let review = graphql_client_as(&ca, REVIEW_SAN);
                let piglet = graphql_client_as(&ca, PIGLET_SAN);
                // A peer Giganto presents a certificate of service `giganto`.
                let peer = graphql_client_as(&ca, &node_san("node2"));

                let (logs, _guard) = capture_logs();
                let (end, ()) = tokio::join!(
                    tokio::time::timeout(
                        GENERATION_TIMEOUT,
                        run_generation(&mut settings, &process, &HostEffects)
                    ),
                    async {
                        wait_for_logs(&logs, &[ENDPOINT_LISTENING, GRAPHQL_READY]).await;
                        let endpoint_addr = *endpoint_listening_addrs(&logs)
                            .first()
                            .expect("the endpoint address");
                        assert_eq!(
                            hello_ack_entry_id(endpoint_addr, ca.root.pem()).await,
                            None,
                            "an unready node closes the hello"
                        );

                        for client in [&piglet, &peer] {
                            for query in [apply_query(1, LIST_ENTRY_ID), confirm_query(1)] {
                                let response = graphql(client, graphql_addr, &query).await;
                                assert!(response.get("errors").is_some(), "{response}");
                                assert_eq!(response["data"], serde_json::Value::Null);
                            }
                            let response = graphql(client, graphql_addr, STATE_QUERY).await;
                            assert!(response.get("errors").is_some(), "{response}");
                            // Another field still answers every caller.
                            let response =
                                graphql(client, graphql_addr, "{ config { endpointSrvAddr } }")
                                    .await;
                            assert!(response.get("errors").is_none(), "{response}");
                        }
                        assert_eq!(
                            graphql(&review, graphql_addr, STATE_QUERY).await,
                            serde_json::json!({ "data": { "endpointActiveListState": {
                                "entryId": null, "ready": false, "version": null
                            } } }),
                            "the refused calls had no effect"
                        );

                        assert_eq!(
                            graphql(&review, graphql_addr, &apply_query(1, LIST_ENTRY_ID)).await,
                            serde_json::json!({ "data": { "endpointApplyActiveList": {
                                "ready": true, "version": "1"
                            } } })
                        );
                        assert_eq!(
                            hello_ack_entry_id(endpoint_addr, ca.root.pem()).await,
                            Some(LIST_ENTRY_ID.parse().expect("a UUID"))
                        );
                        notify_terminate.notify_one();
                    }
                );
                assert_eq!(
                    end.expect("the generation ends")
                        .expect("the generation succeeds"),
                    clean(GenerationEnd::Terminate)
                );
            }

            /// A generation restart keeps the list, its version and its
            /// lease; a database without a stored `entry_id` leaves the node
            /// unready until REview sends a full list with one.
            #[tokio::test]
            async fn a_generation_restart_keeps_the_active_list() {
                let dir = tempdir().expect("tempdir");
                let notify_terminate = Arc::new(Notify::new());
                let ca = CaGeneration::new("Node");
                let (process, _cert) =
                    bootroot_process(dir.path(), &ca, Arc::clone(&notify_terminate));
                let mut settings = test_settings(dir.path());
                let graphql_addr = free_addr();
                settings.config.visible.graphql_srv_addr = graphql_addr;
                write_config_file(&settings);
                let review = graphql_client_as(&ca, REVIEW_SAN);
                let other_data_dir = dir.path().join("other-data");
                fs::create_dir_all(&other_data_dir).expect("create the other data dir");

                let (logs, _guard) = capture_logs();
                let (outcome, ()) = tokio::join!(
                    tokio::time::timeout(
                        GENERATION_TIMEOUT.saturating_mul(2),
                        run_lifecycle(&mut settings, &process, &HostEffects)
                    ),
                    async {
                        wait_for_occurrences(&logs, GRAPHQL_READY, 1).await;
                        let mut current = test_settings(dir.path()).config.visible;
                        current.graphql_srv_addr = graphql_addr;
                        // No endpoint entry runs: the fields work all the same.
                        assert_eq!(
                            graphql(&review, graphql_addr, &apply_query(4, LIST_ENTRY_ID)).await,
                            serde_json::json!({ "data": { "endpointApplyActiveList": {
                                "ready": true, "version": "4"
                            } } })
                        );
                        assert_eq!(
                            graphql(&review, graphql_addr, &confirm_query(4)).await,
                            serde_json::json!({ "data": { "endpointConfirmActiveList": {
                                "ready": true, "version": "4"
                            } } })
                        );
                        let deadline = process.endpoint_list.lease_deadline();
                        assert!(deadline.is_some());

                        // A restart of the services keeps the list.
                        let mut updated = current.clone();
                        updated.ack_transmission = current.ack_transmission + 1;
                        send_config_change(&process, graphql_addr, &current, &updated).await;
                        wait_for_occurrences(&logs, GRAPHQL_READY, 2).await;
                        assert_eq!(
                            graphql(&review, graphql_addr, STATE_QUERY).await,
                            serde_json::json!({ "data": { "endpointActiveListState": {
                                "entryId": LIST_ENTRY_ID, "ready": true, "version": "4"
                            } } })
                        );
                        assert_eq!(process.endpoint_list.lease_deadline(), deadline);

                        // A database with no `entry_id` stored.
                        let current = updated;
                        let mut updated = current.clone();
                        updated.data_dir.clone_from(&other_data_dir);
                        send_config_change(&process, graphql_addr, &current, &updated).await;
                        wait_for_occurrences(&logs, GRAPHQL_READY, 3).await;
                        assert_eq!(
                            graphql(&review, graphql_addr, STATE_QUERY).await,
                            serde_json::json!({ "data": { "endpointActiveListState": {
                                "entryId": null, "ready": false, "version": null
                            } } })
                        );
                        assert_eq!(
                            graphql(&review, graphql_addr, &confirm_query(4)).await,
                            serde_json::json!({ "data": { "endpointConfirmActiveList": {
                                "ready": false, "version": null
                            } } })
                        );
                        assert_eq!(
                            graphql(&review, graphql_addr, &apply_query(5, OTHER_LIST_ENTRY_ID))
                                .await,
                            serde_json::json!({ "data": { "endpointApplyActiveList": {
                                "ready": true, "version": "5"
                            } } })
                        );
                        notify_terminate.notify_one();
                    }
                );
                outcome
                    .expect("the lifecycle should end on the terminate intent")
                    .expect("the lifecycle should not fail");
            }

            /// A process restart loses the list but not the stored
            /// `entry_id`.
            #[tokio::test]
            async fn a_process_restart_is_unready_with_the_stored_entry_id() {
                let dir = tempdir().expect("tempdir");
                let ca = CaGeneration::new("Node");
                let mut settings = test_settings(dir.path());
                let graphql_addr = free_addr();
                settings.config.visible.graphql_srv_addr = graphql_addr;
                let review = graphql_client_as(&ca, REVIEW_SAN);
                let (logs, _guard) = capture_logs();

                for (round, expected) in [
                    (
                        1,
                        serde_json::json!({ "entryId": null, "ready": false, "version": null }),
                    ),
                    (
                        2,
                        serde_json::json!({
                            "entryId": LIST_ENTRY_ID, "ready": false, "version": null
                        }),
                    ),
                ] {
                    let notify_terminate = Arc::new(Notify::new());
                    let (process, _cert) =
                        bootroot_process(dir.path(), &ca, Arc::clone(&notify_terminate));
                    let (end, ()) = tokio::join!(
                        tokio::time::timeout(
                            GENERATION_TIMEOUT,
                            run_generation(&mut settings, &process, &HostEffects)
                        ),
                        async {
                            wait_for_occurrences(&logs, GRAPHQL_READY, round).await;
                            assert_eq!(
                                graphql(&review, graphql_addr, STATE_QUERY).await,
                                serde_json::json!({ "data": { "endpointActiveListState": expected } }),
                                "round {round}"
                            );
                            if round == 1 {
                                let applied =
                                    graphql(&review, graphql_addr, &apply_query(1, LIST_ENTRY_ID))
                                        .await;
                                assert!(applied.get("errors").is_none(), "{applied}");
                            }
                            notify_terminate.notify_one();
                        }
                    );
                    assert_eq!(
                        end.expect("the generation ends")
                            .expect("the generation succeeds"),
                        clean(GenerationEnd::Terminate)
                    );
                }
            }

            /// The key added by a configuration update to a node with no
            /// issuing intermediate: the endpoint port stays closed for the
            /// generation, and a later SIGHUP does not open it, while
            /// everything else serves.
            #[tokio::test]
            async fn a_restart_with_no_endpoint_configuration_leaves_the_port_closed() {
                let dir = tempdir().expect("tempdir");
                let mut fixture = config_update_fixture(dir.path());
                let notify_terminate = Arc::clone(&fixture.notify_terminate);
                let graphql_addr = fixture.graphql_addr;
                let current = fixture.settings.config.visible.clone();
                let process = fixture.process;
                let endpoint_addr = free_addr();

                let (logs, _guard) = capture_logs();
                let (outcome, ()) = tokio::join!(
                    tokio::time::timeout(
                        GENERATION_TIMEOUT,
                        run_lifecycle(&mut fixture.settings, &process, &HostEffects)
                    ),
                    async {
                        wait_for_logs(&logs, &READINESS_LINES).await;
                        let mut updated = current.clone();
                        updated.endpoint_srv_addr = Some(endpoint_addr);
                        send_config_change(&process, graphql_addr, &current, &updated).await;
                        for line in READINESS_LINES {
                            wait_for_occurrences(&logs, line, 2).await;
                        }
                        wait_for_logs(
                            &logs,
                            &["the endpoint port stays closed for this generation"],
                        )
                        .await;
                        assert_port_closed(endpoint_addr).await;

                        // A SIGHUP that loads material the chain could now be
                        // chosen from does not open it either.
                        let ca = CaGeneration::new("Later");
                        write_node_files(
                            dir.path(),
                            &ca.issue_node_cert(&node_san(DEFAULT_NODE_HOSTNAME)),
                            &ca.bundle_pem(),
                        );
                        process.notify_tls_reload.notify_one();
                        wait_for_logs(&logs, &["HTTPS reload: new GraphQL server started"]).await;
                        assert_port_closed(endpoint_addr).await;
                        notify_terminate.notify_one();
                    }
                );
                outcome
                    .expect("the lifecycle should end on the terminate intent")
                    .expect("the lifecycle should not fail");
                assert!(!captured(&logs).contains(ENDPOINT_LISTENING));
            }
        }
    }
}
