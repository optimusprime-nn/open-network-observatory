//! SQLite persistence for flows, traffic rollups, inventory and topology.
//!
//! One writer thread owns the write connection and commits in batches; the
//! NetFlow path only ever does a non-blocking `try_send` into its queue, so
//! storage can never stall packet reception. Readers use their own
//! connection (WAL mode), so dashboard queries do not block ingestion.
//!
//! Counters are `u64` on the wire. SQLite integers are signed 64-bit, so a
//! counter above `i64::MAX` is stored as NULL and counted in
//! [`StoreStats::counters_out_of_range`] rather than being wrapped.

mod accounts;
mod compliance;
mod config_backups;
mod federation;
mod groups;
mod hypervisor;
mod ingest;
mod logs;
mod merge;
mod monitor;
mod query;
mod report;
mod schema;
mod service_checks;
mod sso;

pub use accounts::*;
pub use compliance::*;
pub use config_backups::*;
pub use federation::*;
pub use groups::*;
pub use logs::*;
pub use monitor::*;
pub use query::*;
pub use report::*;
pub use service_checks::*;
pub use sso::*;

use ono_core::{inventory::HostObservation, netflow::Packet};
use rusqlite::Connection;
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub type Result<T> = std::result::Result<T, rusqlite::Error>;

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

pub(crate) fn to_ms(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

#[derive(Debug, Clone)]
pub struct StoreConfig {
    pub raw_retention: Duration,
    pub aggregate_retention: Duration,
    /// Raw flows are pruned oldest-first while the database exceeds this.
    pub max_db_bytes: u64,
    pub queue_capacity: usize,
    pub batch_max: usize,
    pub batch_age: Duration,
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            raw_retention: Duration::from_secs(48 * 3600),
            aggregate_retention: Duration::from_secs(30 * 86400),
            max_db_bytes: 2048 * 1024 * 1024,
            queue_capacity: 16_384,
            batch_max: 5000,
            batch_age: Duration::from_millis(1000),
        }
    }
}

/// Discovery pass bookkeeping.
#[derive(Debug, Clone)]
pub struct DiscoveryRun {
    pub started_ms: i64,
    pub finished_ms: i64,
    pub networks: String,
    pub hosts_probed: u64,
    pub error: Option<String>,
}

/// Code a test runs on the writer's connection.
#[cfg(test)]
pub(crate) type TestJob = Box<dyn FnOnce(&Connection) -> Result<()> + Send>;

pub(crate) enum Job {
    Packet(SystemTime, Box<Packet>),
    Rejected(SystemTime, std::net::SocketAddr),
    Discovery(Vec<HostObservation>, Option<DiscoveryRun>),
    Interfaces(i64, Vec<ono_core::inventory::InterfaceFacts>),
    Hypervisors(Vec<ono_core::inventory::HypervisorHost>),
    Checks(Vec<monitor::CheckResult>, u32),
    Syslog(Vec<logs::SyslogMessage>),
    ExporterSweep(i64),
    Event {
        kind: String,
        severity: monitor::Severity,
        device_id: Option<i64>,
        subject: String,
        message: String,
    },
    Flush(mpsc::Sender<()>),
    /// Run code on the writer's connection inside its batch (tests only).
    #[cfg(test)]
    Test(TestJob),
}

#[derive(Debug, Default)]
pub(crate) struct Counters {
    pub queue_drops: AtomicU64,
    pub batches: AtomicU64,
    pub flows_written: AtomicU64,
    /// Flow records in batches that failed to commit (lost).
    pub flows_failed: AtomicU64,
    pub write_errors: AtomicU64,
    pub counters_out_of_range: AtomicU64,
    pub pruned_flows: AtomicU64,
    /// Times raw flows were pruned to make room after a full disk.
    pub full_prunes: AtomicU64,
    /// Interface utilization alert threshold in percent; 0 = off.
    pub util_alert_pct: AtomicU64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct StoreStats {
    pub path: String,
    pub db_bytes: u64,
    pub queue_drops: u64,
    pub batches: u64,
    pub flows_written: u64,
    /// Flow records lost because their batch failed to commit (for
    /// example on a full disk).
    pub flows_failed: u64,
    pub write_errors: u64,
    pub counters_out_of_range: u64,
    pub pruned_flows: u64,
    /// Times raw flows were pruned to make room after the disk (or the
    /// database) was full.
    pub full_prunes: u64,
    pub last_error: Option<String>,
}

pub struct Store {
    path: PathBuf,
    tx: Option<SyncSender<Job>>,
    reader: Mutex<Connection>,
    counters: Arc<Counters>,
    last_error: Arc<Mutex<Option<String>>>,
    writer: Option<JoinHandle<()>>,
}

fn open_conn(path: &Path) -> Result<Connection> {
    let conn = Connection::open(path)?;
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    Ok(conn)
}

impl Store {
    pub fn open(path: impl AsRef<Path>, config: StoreConfig) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(dir) = path.parent()
            && !dir.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(dir);
        }
        let mut writer_conn = open_conn(&path)?;
        schema::migrate(&mut writer_conn, now_ms())?;
        let reader = open_conn(&path)?;
        let counters = Arc::new(Counters::default());
        let last_error = Arc::new(Mutex::new(None));
        let (tx, rx) = mpsc::sync_channel(config.queue_capacity.max(1));
        let writer = {
            let counters = counters.clone();
            let last_error = last_error.clone();
            thread::Builder::new()
                .name("ono-store-writer".into())
                .spawn(move || writer_loop(writer_conn, rx, config, counters, last_error))
                .map_err(|e| crate::err(e.to_string()))?
        };
        Ok(Self {
            path,
            tx: Some(tx),
            reader: Mutex::new(reader),
            counters,
            last_error,
            writer: Some(writer),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Queue a decoded packet. Never blocks; returns false (and counts a
    /// drop) when the writer is behind.
    pub fn submit_packet(&self, received: SystemTime, packet: Packet) -> bool {
        self.try_job(Job::Packet(received, Box::new(packet)))
    }

    pub fn submit_rejected(&self, received: SystemTime, exporter: std::net::SocketAddr) -> bool {
        self.try_job(Job::Rejected(received, exporter))
    }

    pub(crate) fn try_job(&self, job: Job) -> bool {
        let Some(tx) = &self.tx else { return false };
        match tx.try_send(job) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.counters.queue_drops.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    /// Record discovery results (blocks while the queue is full; discovery
    /// is low-rate and must not lose observations).
    pub fn record_discovery(&self, observations: Vec<HostObservation>, run: Option<DiscoveryRun>) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(Job::Discovery(observations, run));
        }
    }

    /// Record hypervisor hosts and their guests (Proxmox VE API).
    pub fn record_hypervisors(&self, hosts: Vec<ono_core::inventory::HypervisorHost>) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(Job::Hypervisors(hosts));
        }
    }

    /// Update interface counters for a device (SNMP polling).
    pub fn record_interfaces(
        &self,
        device_id: i64,
        interfaces: Vec<ono_core::inventory::InterfaceFacts>,
    ) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(Job::Interfaces(device_id, interfaces));
        }
    }

    /// Blocking send for low-rate jobs that must not be dropped.
    pub(crate) fn send(&self, job: Job) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(job);
        }
    }

    /// Wait until everything queued so far is committed.
    pub fn flush(&self) {
        let (done_tx, done_rx) = mpsc::channel();
        if let Some(tx) = &self.tx
            && tx.send(Job::Flush(done_tx)).is_ok()
        {
            let _ = done_rx.recv_timeout(Duration::from_secs(30));
        }
    }

    /// Alert when an interface runs at or above `percent` of its speed
    /// (0 turns it off). Takes effect for the next counter sample.
    pub fn set_utilization_alert(&self, percent: u64) {
        self.counters
            .util_alert_pct
            .store(percent.min(100), Ordering::Relaxed);
    }

    pub fn stats(&self) -> StoreStats {
        let c = &self.counters;
        let db_bytes = ["", "-wal"]
            .iter()
            .filter_map(|s| {
                let mut p = self.path.clone().into_os_string();
                p.push(s);
                std::fs::metadata(p).ok()
            })
            .map(|m| m.len())
            .sum();
        StoreStats {
            path: self.path.display().to_string(),
            db_bytes,
            queue_drops: c.queue_drops.load(Ordering::Relaxed),
            batches: c.batches.load(Ordering::Relaxed),
            flows_written: c.flows_written.load(Ordering::Relaxed),
            flows_failed: c.flows_failed.load(Ordering::Relaxed),
            write_errors: c.write_errors.load(Ordering::Relaxed),
            counters_out_of_range: c.counters_out_of_range.load(Ordering::Relaxed),
            pruned_flows: c.pruned_flows.load(Ordering::Relaxed),
            full_prunes: c.full_prunes.load(Ordering::Relaxed),
            last_error: self.last_error.lock().ok().and_then(|e| e.clone()),
        }
    }

    pub(crate) fn read<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let conn = self
            .reader
            .lock()
            .map_err(|_| crate::err("reader lock poisoned".into()))?;
        f(&conn)
    }

    /// Writes from the API (device edits) go through the reader connection
    /// as small, immediate transactions; WAL serializes them with the writer.
    pub(crate) fn write_now<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        self.read(f)
    }

    /// Stop the writer after committing everything queued.
    pub fn close(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.tx.take();
        if let Some(w) = self.writer.take() {
            let _ = w.join();
        }
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn writer_loop(
    mut conn: Connection,
    rx: Receiver<Job>,
    config: StoreConfig,
    counters: Arc<Counters>,
    last_error: Arc<Mutex<Option<String>>>,
) {
    let mut batch: Vec<Job> = Vec::new();
    let mut batch_started = Instant::now();
    // Maintenance runs in short bounded steps between write batches: every
    // 250 ms while retention or the size budget has a backlog, otherwise every
    // second (a cheap size check); housekeeping each minute, PRAGMA optimize
    // hourly (docs/BENCHMARKS.md, finding 1).
    let mut next_maintenance = Instant::now() + Duration::from_secs(5);
    let mut last_housekeeping = Instant::now();
    let mut last_optimize = Instant::now();
    let mut writer = ingest::Writer::default();
    let mut disconnected = false;
    // A batch failed on a full disk: make room at the next maintenance.
    let mut full = false;
    while !disconnected {
        let wait = config
            .batch_age
            .saturating_sub(batch_started.elapsed())
            .max(Duration::from_millis(10));
        match rx.recv_timeout(wait) {
            Ok(job) => {
                if batch.is_empty() {
                    batch_started = Instant::now();
                }
                let flush = matches!(job, Job::Flush(_));
                batch.push(job);
                if !flush
                    && batch.len() < config.batch_max
                    && batch_started.elapsed() < config.batch_age
                {
                    continue;
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => disconnected = true,
        }
        if !batch.is_empty() {
            let jobs = std::mem::take(&mut batch);
            let mut waiters = Vec::new();
            match writer.apply(&mut conn, jobs, &counters, &mut waiters) {
                Ok(()) => {
                    counters.batches.fetch_add(1, Ordering::Relaxed);
                }
                Err(e) => {
                    counters.write_errors.fetch_add(1, Ordering::Relaxed);
                    if is_full(&e) && !full {
                        full = true;
                        next_maintenance = Instant::now();
                    }
                    if let Ok(mut l) = last_error.lock() {
                        *l = Some(e.to_string());
                    }
                }
            }
            for w in waiters {
                let _ = w.send(());
            }
        }
        if Instant::now() >= next_maintenance || disconnected {
            let housekeeping =
                last_housekeeping.elapsed() >= Duration::from_secs(60) || disconnected;
            let optimize = last_optimize.elapsed() >= Duration::from_secs(3600);
            if housekeeping {
                last_housekeeping = Instant::now();
            }
            if optimize {
                last_optimize = Instant::now();
            }
            match ingest::maintenance(&conn, &config, &counters, housekeeping, optimize, full) {
                Ok(backlog) => {
                    full = false;
                    next_maintenance = Instant::now()
                        + if backlog {
                            Duration::from_millis(250)
                        } else {
                            Duration::from_secs(1)
                        };
                }
                Err(e) => {
                    next_maintenance = Instant::now() + Duration::from_secs(60);
                    counters.write_errors.fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut l) = last_error.lock() {
                        *l = Some(e.to_string());
                    }
                }
            }
        }
    }
    let _ = conn.pragma_update(None, "wal_checkpoint", "TRUNCATE");
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod recovery_tests;

/// SQLITE_FULL: the disk, or the database's page limit, is full.
fn is_full(e: &rusqlite::Error) -> bool {
    matches!(e, rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::DiskFull)
}

/// Wrap a store-level error message in rusqlite's error type.
pub(crate) fn err(msg: String) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(msg.into())
}
