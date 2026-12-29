//! Loopback end to end: paced senders -> `Collector` (std UDP sockets) ->
//! sink -> `Store::submit_packet` -> SQLite, wired like the daemon.
//!
//! Loss is attributed to where it happened:
//!
//! * socket: sent by the bench but never returned by `recv_from` (the OS
//!   receive buffer overflowed; loopback has no other loss source),
//! * collector queue: `CollectorStats::queue_drops`,
//! * store queue: `StoreStats::queue_drops` (counted in packets; flows lost
//!   there are decoded flows minus flows written),
//! * write errors: failed SQLite batches.
//!
//! Latency is send -> commit for the k-th flow, from two monotonic
//! timelines sampled every `sample_ms`: flows sent (bench counter) and
//! flows committed (`MAX(id)` of the flows table on a separate read-only
//! connection, so only committed rows count).

use crate::inventory::{self, Shape};
use crate::report::{Table, Timing, bytes, float, int, opt_bytes, percentile, timing_table};
use crate::sender::{self, SendCounters, SenderPlan};
use crate::synth::{GenConfig, Proto};
use crate::sys::{self, Memory};
use ono_core::collector::{Collector, CollectorConfig, Event};
use ono_store::{Store, StoreConfig, TopBy};
use serde::Serialize;
use std::{
    net::{SocketAddr, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Serialize)]
pub struct PipelineOptions {
    pub protocols: Vec<Proto>,
    pub senders: u32,
    /// Total datagrams per second across senders; `None` = flat out.
    pub rate_pps: Option<u64>,
    pub duration_s: f64,
    pub burst: u64,
    pub sockets: usize,
    pub flows_per_packet: Option<usize>,
    pub template_every: u64,
    pub active_flows: u64,
    pub devices: u64,
    pub collector_queue: usize,
    pub store_queue: usize,
    pub batch_max: usize,
    pub batch_age_ms: u64,
    /// Store size budget (`StoreConfig::max_db_bytes`).
    pub max_db_bytes: u64,
    pub query_runs: usize,
    pub sample_ms: u64,
}

impl Default for PipelineOptions {
    fn default() -> Self {
        let store = StoreConfig::default();
        Self {
            protocols: vec![Proto::V9],
            senders: 1,
            rate_pps: Some(1000),
            duration_s: 10.0,
            burst: 1,
            sockets: 1,
            flows_per_packet: None,
            template_every: 20,
            active_flows: 100_000,
            devices: 0,
            collector_queue: CollectorConfig::default().queue_capacity,
            store_queue: store.queue_capacity,
            batch_max: store.batch_max,
            batch_age_ms: store.batch_age.as_millis() as u64,
            max_db_bytes: store.max_db_bytes,
            query_runs: 5,
            sample_ms: 10,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PipelineResult {
    pub target_pps: Option<u64>,
    pub senders: u32,
    pub protocols: Vec<Proto>,
    pub duration_s: f64,
    pub os_default_rcvbuf_bytes: Option<usize>,
    pub sent_datagrams: u64,
    pub sent_flows: u64,
    pub sent_bytes: u64,
    pub send_errors: u64,
    pub send_seconds: f64,
    pub achieved_pps: f64,
    pub offered_flows_per_s: f64,
    pub received_datagrams: u64,
    pub socket_loss_datagrams: u64,
    pub collector_queue_drops: u64,
    pub collector_queue_peak: u64,
    pub malformed: u64,
    pub decoded_flows: u64,
    pub sequence_gaps: u64,
    pub store_queue_drops_packets: u64,
    pub store_lost_flows: u64,
    pub store_write_errors: u64,
    pub store_last_error: Option<String>,
    pub store_batches: u64,
    pub store_pruned_flows: u64,
    pub max_db_bytes: u64,
    pub flows_written: u64,
    pub flows_committed: u64,
    pub lost_flows: u64,
    pub loss_pct: f64,
    /// Seconds from the end of sending until the last flow was committed.
    pub drain_seconds: f64,
    /// Flows committed per second over the whole run (send + drain).
    pub committed_flows_per_s: f64,
    /// True when the store kept up: no loss and the backlog drained quickly.
    pub sustained: bool,
    pub latency_p50_ms: Option<f64>,
    pub latency_p99_ms: Option<f64>,
    pub latency_max_ms: Option<f64>,
    pub latency_resolution_ms: u64,
    /// Longest interval with flows outstanding but no new commit, and when
    /// it started (seconds after the first send).
    pub longest_commit_stall_s: f64,
    pub longest_commit_stall_at_s: f64,
    pub cpu_seconds: Option<f64>,
    pub cpu_cores_avg: Option<f64>,
    pub memory: Memory,
    pub memory_before: Memory,
    pub seed_devices: u64,
    pub seed_ms: Option<f64>,
    pub db_bytes_before: u64,
    pub db_bytes: u64,
    pub db_bytes_after_close: u64,
    pub db_bytes_per_flow: Option<f64>,
    pub queries: Vec<Timing>,
}

#[derive(Debug, Clone, Copy)]
struct Sample {
    t: f64,
    sent: u64,
    committed: u64,
    queue_depth: u64,
}

/// The receive buffer the OS gives a fresh std `UdpSocket` (what the
/// collector gets, since it does not set SO_RCVBUF).
pub fn os_default_rcvbuf() -> Option<usize> {
    let s = UdpSocket::bind("127.0.0.1:0").ok()?;
    socket2::SockRef::from(&s).recv_buffer_size().ok()
}

fn committed_probe(path: &std::path::Path) -> Option<rusqlite::Connection> {
    let c = rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    c.busy_timeout(Duration::from_secs(1)).ok()?;
    Some(c)
}

fn committed(c: &rusqlite::Connection) -> u64 {
    c.query_row("SELECT COALESCE(MAX(id), 0) FROM flows", [], |r| {
        r.get::<_, i64>(0)
    })
    .map_or(0, |v| v.max(0) as u64)
}

pub fn run(opts: &PipelineOptions) -> Result<PipelineResult, String> {
    let dir = tempfile::Builder::new()
        .prefix("ono-bench-pipe-")
        .tempdir()
        .map_err(|e| e.to_string())?;
    let path = dir.path().join("bench.db");
    let store_cfg = StoreConfig {
        queue_capacity: opts.store_queue,
        batch_max: opts.batch_max,
        batch_age: Duration::from_millis(opts.batch_age_ms),
        max_db_bytes: opts.max_db_bytes,
        ..StoreConfig::default()
    };
    let store = Arc::new(Store::open(&path, store_cfg).map_err(|e| e.to_string())?);
    let (seed_ms, shape) = if opts.devices > 0 {
        let shape = Shape::new(opts.devices);
        (
            Some(crate::report::ms(inventory::seed(&store, &shape))),
            Some(shape),
        )
    } else {
        (None, None)
    };
    let db_bytes_before = store.stats().db_bytes;

    let sink_store = store.clone();
    let any: SocketAddr = "127.0.0.1:0".parse().expect("literal");
    let extra = vec![any; opts.sockets.max(1) - 1];
    let collector = Collector::start_multi(
        CollectorConfig {
            bind: any,
            queue_capacity: opts.collector_queue,
            ..CollectorConfig::default()
        },
        &extra,
        move |event| match event {
            Event::Packet { received, packet } => {
                sink_store.submit_packet(received, packet);
            }
            Event::Rejected {
                received, exporter, ..
            } => {
                sink_store.submit_rejected(received, exporter);
            }
        },
    )
    .map_err(|e| format!("collector: {e}"))?;
    let addrs = collector.local_addrs().to_vec();

    let memory_before = sys::memory();
    let cpu_before = sys::cpu_seconds();
    let counters = Arc::new(SendCounters::default());
    let senders = opts.senders.max(1);
    let per_sender = opts
        .rate_pps
        .filter(|&r| r > 0)
        .map(|r| r as f64 / f64::from(senders));
    let duration = Duration::from_secs_f64(opts.duration_s.max(0.1));

    // Sampler: sent and committed flow timelines plus collector queue depth.
    let stop_sampling = Arc::new(AtomicBool::new(false));
    let start = Instant::now() + Duration::from_millis(50);
    let collector = Arc::new(std::sync::Mutex::new(Some(collector)));
    let sampler = {
        let stop = stop_sampling.clone();
        let counters = counters.clone();
        let collector = collector.clone();
        let probe = committed_probe(&path);
        let every = Duration::from_millis(opts.sample_ms.max(1));
        thread::spawn(move || {
            let mut samples = Vec::new();
            while !stop.load(Ordering::Relaxed) {
                let t = Instant::now()
                    .saturating_duration_since(start)
                    .as_secs_f64();
                samples.push(Sample {
                    t,
                    sent: counters.flows.load(Ordering::Relaxed),
                    committed: probe.as_ref().map_or(0, committed),
                    queue_depth: collector
                        .lock()
                        .ok()
                        .and_then(|c| c.as_ref().map(|c| c.stats().queue_depth))
                        .unwrap_or(0),
                });
                thread::sleep(every);
            }
            samples
        })
    };

    let mut handles = Vec::new();
    for i in 0..senders {
        let proto = opts.protocols[i as usize % opts.protocols.len().max(1)];
        let plan = SenderPlan {
            exporter: GenConfig {
                proto,
                exporter_index: i,
                flows_per_packet: opts
                    .flows_per_packet
                    .unwrap_or_else(|| proto.default_flows_per_packet()),
                template_every: opts.template_every,
                active_flows: (opts.active_flows / u64::from(senders)).max(1),
                key_offset: u64::from(i) * (opts.active_flows / u64::from(senders)).max(1),
            },
            target: addrs[i as usize % addrs.len()],
            rate: per_sender,
            burst: opts.burst,
            start,
            duration,
        };
        handles.push(sender::spawn(plan, counters.clone()).map_err(|e| e.to_string())?);
    }
    for h in handles {
        let _ = h.join();
    }
    let send_end = Instant::now();
    let sent_datagrams = counters.datagrams.load(Ordering::Relaxed);
    let sent_flows = counters.flows.load(Ordering::Relaxed);

    // Let the receivers empty the socket buffers before stopping them:
    // Collector::stop discards whatever is still in the OS buffer.
    let received = || {
        collector
            .lock()
            .ok()
            .and_then(|c| c.as_ref().map(|c| c.stats().datagrams_received))
            .unwrap_or(0)
    };
    let mut last = (u64::MAX, Instant::now());
    loop {
        let got = received();
        if got >= sent_datagrams {
            break;
        }
        if got != last.0 {
            last = (got, Instant::now());
        } else if last.1.elapsed() > Duration::from_millis(500) {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    let collector = collector
        .lock()
        .map_err(|_| "collector lock poisoned".to_string())?
        .take()
        .ok_or("collector missing")?
        .stop();
    // Every decoded packet is now queued or dropped; wait for the writer.
    let wait_until = Instant::now() + Duration::from_secs(300);
    let mut written = store.stats().flows_written;
    loop {
        store.flush();
        let now_written = store.stats().flows_written;
        if now_written == written || Instant::now() > wait_until {
            break;
        }
        written = now_written;
    }
    let commit_end = Instant::now();
    // One last sample after the final commit, then stop the sampler.
    thread::sleep(Duration::from_millis(opts.sample_ms.max(1) * 2));
    stop_sampling.store(true, Ordering::Relaxed);
    let samples = sampler.join().unwrap_or_default();
    let cpu_after = sys::cpu_seconds();
    let memory = sys::memory();

    let st = store.stats();
    let flows_committed = committed_probe(&path).map_or(0, |c| committed(&c));
    let busy_device = shape.and_then(|_| {
        // Host 0 sends the most flows (k % HOSTS == 0 for every sender).
        store
            .devices("host-0.bench.lan", 1, 0, 15 * 60_000)
            .ok()
            .and_then(|v| v.first().map(|d| d.id))
    });
    let queries = if opts.query_runs > 0 {
        pipeline_queries(&store, opts.query_runs, busy_device)?
    } else {
        Vec::new()
    };
    close_store(store)?;
    let db_bytes_after_close = std::fs::metadata(&path).map_or(0, |m| m.len());
    drop(dir);

    let lost_flows = sent_flows.saturating_sub(st.flows_written);
    let loss_pct = if sent_flows == 0 {
        0.0
    } else {
        lost_flows as f64 * 100.0 / sent_flows as f64
    };
    let send_seconds = send_end.saturating_duration_since(start).as_secs_f64();
    let drain_seconds = commit_end.duration_since(send_end).as_secs_f64();
    let total_seconds = commit_end.saturating_duration_since(start).as_secs_f64();
    let latencies = latency_ms(&samples, flows_committed.min(sent_flows));
    let stall = longest_stall(&samples);
    let backlog_limit = opts.batch_age_ms as f64 / 1000.0 + 1.0 + 0.05 * opts.duration_s;
    let new_db = st.db_bytes.saturating_sub(db_bytes_before);
    let cpu = match (cpu_before, cpu_after) {
        (Some(a), Some(b)) => Some(b - a),
        _ => None,
    };
    Ok(PipelineResult {
        target_pps: opts.rate_pps.filter(|&r| r > 0),
        senders,
        protocols: opts.protocols.clone(),
        duration_s: opts.duration_s,
        os_default_rcvbuf_bytes: os_default_rcvbuf(),
        sent_datagrams,
        sent_flows,
        sent_bytes: counters.bytes.load(Ordering::Relaxed),
        send_errors: counters.errors.load(Ordering::Relaxed),
        send_seconds,
        achieved_pps: sent_datagrams as f64 / send_seconds.max(1e-9),
        offered_flows_per_s: sent_flows as f64 / send_seconds.max(1e-9),
        received_datagrams: collector.datagrams_received,
        socket_loss_datagrams: sent_datagrams.saturating_sub(collector.datagrams_received),
        collector_queue_drops: collector.queue_drops,
        collector_queue_peak: samples.iter().map(|s| s.queue_depth).max().unwrap_or(0),
        malformed: collector.decoder.malformed,
        decoded_flows: collector.decoder.flows,
        sequence_gaps: collector.decoder.sequence_gaps,
        store_queue_drops_packets: st.queue_drops,
        store_lost_flows: collector.decoder.flows.saturating_sub(st.flows_written),
        store_write_errors: st.write_errors,
        store_last_error: st.last_error,
        store_batches: st.batches,
        store_pruned_flows: st.pruned_flows,
        max_db_bytes: opts.max_db_bytes,
        flows_written: st.flows_written,
        flows_committed,
        lost_flows,
        loss_pct,
        drain_seconds,
        committed_flows_per_s: st.flows_written as f64 / total_seconds.max(1e-9),
        sustained: loss_pct <= 0.1 && drain_seconds <= backlog_limit,
        latency_p50_ms: percentile(&latencies, 50.0),
        latency_p99_ms: percentile(&latencies, 99.0),
        latency_max_ms: latencies.last().copied(),
        latency_resolution_ms: opts.sample_ms,
        longest_commit_stall_s: stall.0,
        longest_commit_stall_at_s: stall.1,
        cpu_seconds: cpu,
        cpu_cores_avg: cpu.map(|c| c / total_seconds.max(1e-9)),
        memory,
        memory_before,
        seed_devices: opts.devices,
        seed_ms,
        db_bytes_before,
        db_bytes: st.db_bytes,
        db_bytes_after_close,
        db_bytes_per_flow: (st.flows_written > 0)
            .then_some(new_db as f64 / st.flows_written as f64),
        queries,
    })
}

/// Close the store (commits and checkpoints the WAL) once the sink's clone
/// is gone.
fn close_store(store: Arc<Store>) -> Result<(), String> {
    match Arc::try_unwrap(store) {
        Ok(s) => {
            s.close();
            Ok(())
        }
        Err(_) => Err("store still shared after collector stop".into()),
    }
}

/// Longest stretch where flows were outstanding (sent > committed) and the
/// committed count did not move: (duration, start), in seconds.
fn longest_stall(samples: &[Sample]) -> (f64, f64) {
    let mut best = (0.0, 0.0);
    let Some(first) = samples.first() else {
        return best;
    };
    let (mut t0, mut c0) = (first.t, first.committed);
    for s in samples {
        // Sent is monotonic: flows were outstanding during this interval
        // if they are outstanding now relative to the last commit level.
        if s.sent > c0 && s.t - t0 > best.0 {
            best = (s.t - t0, t0);
        }
        if s.committed != c0 {
            (t0, c0) = (s.t, s.committed);
        }
    }
    best
}

/// Send -> commit latency for evenly spaced flow indices, ascending.
fn latency_ms(samples: &[Sample], flows: u64) -> Vec<f64> {
    if samples.is_empty() || flows == 0 {
        return Vec::new();
    }
    let points = 1000.min(flows);
    let mut out = Vec::with_capacity(points as usize);
    for i in 1..=points {
        let k = (i * flows).div_ceil(points);
        let s = samples.partition_point(|x| x.sent < k);
        let c = samples.partition_point(|x| x.committed < k);
        if s < samples.len() && c < samples.len() {
            out.push(((samples[c].t - samples[s].t) * 1000.0).max(0.0));
        }
    }
    out.sort_by(f64::total_cmp);
    out
}

fn pipeline_queries(
    store: &Store,
    runs: usize,
    device: Option<i64>,
) -> Result<Vec<Timing>, String> {
    let e = |x: ono_store::Result<usize>| x.map_err(|e| e.to_string());
    let mut q = vec![
        Timing::measure("top talkers (60 min)", runs, || {
            e(store.top(TopBy::Talkers, 60, 10).map(|v| v.len()))
        })?,
        Timing::measure("top conversations (60 min)", runs, || {
            e(store.top(TopBy::Conversations, 60, 10).map(|v| v.len()))
        })?,
        Timing::measure("top ports (60 min)", runs, || {
            e(store.top(TopBy::Ports, 60, 10).map(|v| v.len()))
        })?,
        Timing::measure("series (60 min, all)", runs, || {
            e(store.series(60, None).map(|v| v.len()))
        })?,
        Timing::measure("recent flows (15 min, 100)", runs, || {
            e(store.flows(15, None, None, 100).map(|v| v.len()))
        })?,
        Timing::measure("flows for one IP (15 min, 100)", runs, || {
            e(store
                .flows(15, Some("10.1.0.0"), None, 100)
                .map(|v| v.len()))
        })?,
        Timing::measure("topology (15 min traffic)", runs, || {
            e(store
                .topology(15 * 60_000, 15)
                .map(|t| t.nodes.len() + t.edges.len()))
        })?,
        Timing::measure("overview", runs, || {
            e(store.overview(15 * 60_000).map(|o| o.kinds.len()))
        })?,
    ];
    if let Some(id) = device {
        q.push(Timing::measure(
            "series (60 min, busiest host)",
            runs,
            || e(store.series(60, Some(id)).map(|v| v.len())),
        )?);
        q.push(Timing::measure(
            "device detail (busiest host)",
            runs,
            || {
                e(store
                    .device(id, 15 * 60_000)
                    .map(|d| d.map_or(0, |d| d.top_peers.len())))
            },
        )?);
    }
    Ok(q)
}

pub fn print(r: &PipelineResult) {
    let rate = r
        .target_pps
        .map_or_else(|| "flat out".into(), |p| format!("{} pps target", int(p)));
    let protos: Vec<&str> = r.protocols.iter().map(|p| p.name()).collect();
    println!(
        "Pipeline: {rate}, {} sender(s), {}, {:.1} s",
        r.senders,
        protos.join(" + "),
        r.duration_s
    );
    let mut t = Table::new(&["measure", "value"]);
    let pct = |n: u64, of: u64| {
        if of == 0 {
            String::new()
        } else {
            format!(" ({:.3}%)", n as f64 * 100.0 / of as f64)
        }
    };
    let rows: Vec<(&str, String)> = vec![
        (
            "OS default SO_RCVBUF (std socket)",
            r.os_default_rcvbuf_bytes
                .map_or("n/a".into(), |b| bytes(b as u64)),
        ),
        ("datagrams sent", int(r.sent_datagrams)),
        ("flows sent", int(r.sent_flows)),
        ("send errors", int(r.send_errors)),
        ("achieved send rate (pps)", float(r.achieved_pps)),
        ("offered flows/s", float(r.offered_flows_per_s)),
        ("datagrams received", int(r.received_datagrams)),
        (
            "socket loss (datagrams)",
            format!(
                "{}{}",
                int(r.socket_loss_datagrams),
                pct(r.socket_loss_datagrams, r.sent_datagrams)
            ),
        ),
        ("collector queue drops", int(r.collector_queue_drops)),
        ("collector queue peak depth", int(r.collector_queue_peak)),
        ("rejected datagrams", int(r.malformed)),
        ("decoded flows", int(r.decoded_flows)),
        (
            "store queue drops (packets)",
            int(r.store_queue_drops_packets),
        ),
        ("store write errors", int(r.store_write_errors)),
        ("store batches", int(r.store_batches)),
        ("flows written", int(r.flows_written)),
        (
            "flows pruned by retention/size budget",
            int(r.store_pruned_flows),
        ),
        (
            "flows lost (all causes)",
            format!("{} ({:.3}%)", int(r.lost_flows), r.loss_pct),
        ),
        ("drain after send (s)", format!("{:.2}", r.drain_seconds)),
        (
            "longest commit stall (s, starting at)",
            format!(
                "{:.2} s at t={:.1} s",
                r.longest_commit_stall_s, r.longest_commit_stall_at_s
            ),
        ),
        (
            "committed flows/s (whole run)",
            float(r.committed_flows_per_s),
        ),
        (
            "sustained (no loss, no backlog)",
            if r.sustained { "yes" } else { "NO" }.into(),
        ),
        (
            "send->commit latency p50 / p99 / max (ms)",
            match (r.latency_p50_ms, r.latency_p99_ms, r.latency_max_ms) {
                (Some(a), Some(b), Some(c)) => format!(
                    "{a:.0} / {b:.0} / {c:.0} (+/-{} ms)",
                    r.latency_resolution_ms
                ),
                _ => "n/a".into(),
            },
        ),
        (
            "process CPU (s, avg cores)",
            match (r.cpu_seconds, r.cpu_cores_avg) {
                (Some(s), Some(c)) => format!("{s:.1} s, {c:.2} cores"),
                _ => "n/a".into(),
            },
        ),
        ("peak working set / RSS", opt_bytes(r.memory.peak_rss_bytes)),
        (
            "working set / RSS before -> after",
            format!(
                "{} -> {}",
                opt_bytes(r.memory_before.current_rss_bytes),
                opt_bytes(r.memory.current_rss_bytes)
            ),
        ),
        ("peak private bytes", opt_bytes(r.memory.peak_private_bytes)),
        ("store size budget", bytes(r.max_db_bytes)),
        ("database before flows", bytes(r.db_bytes_before)),
        ("database main + WAL", bytes(r.db_bytes)),
        ("database after close", bytes(r.db_bytes_after_close)),
        (
            "database bytes per flow",
            r.db_bytes_per_flow.map_or("n/a".into(), float),
        ),
    ];
    for (k, v) in rows {
        t.row(vec![k.into(), v]);
    }
    if let Some(ms) = r.seed_ms {
        t.row(vec![
            format!("inventory seed ({} devices)", int(r.seed_devices)),
            format!("{ms:.0} ms"),
        ]);
    }
    if let Some(e) = &r.store_last_error {
        t.row(vec!["store last error".into(), e.clone()]);
    }
    t.print();
    if !r.queries.is_empty() {
        println!();
        println!("Read queries with the database populated");
        timing_table(&r.queries).print();
    }
    println!();
}

#[derive(Debug, Clone, Serialize)]
pub struct StepReport {
    pub steps: Vec<PipelineResult>,
    pub highest_sustained_pps: Option<u64>,
    pub highest_sustained_flows_per_s: Option<f64>,
}

/// Raise the rate geometrically until a step is not sustained, then bisect
/// between the last good and first bad rate `refine` times.
pub fn step(
    base: &PipelineOptions,
    start_pps: u64,
    factor: f64,
    max_pps: u64,
    refine: u32,
    mut on_step: impl FnMut(&PipelineResult),
) -> Result<StepReport, String> {
    let mut steps = Vec::new();
    let mut bad: Option<u64> = None;
    let mut rate = start_pps.max(1);
    let mut try_rate = |rate: u64, steps: &mut Vec<PipelineResult>| -> Result<bool, String> {
        let opts = PipelineOptions {
            rate_pps: Some(rate),
            query_runs: 0,
            ..base.clone()
        };
        let r = run(&opts)?;
        on_step(&r);
        let ok = r.sustained;
        steps.push(r);
        Ok(ok)
    };
    let mut lo = 0;
    loop {
        if !try_rate(rate, &mut steps)? {
            bad = Some(rate);
            break;
        }
        lo = rate;
        if rate >= max_pps {
            break;
        }
        rate = ((rate as f64 * factor.max(1.05)) as u64).clamp(rate + 1, max_pps);
    }
    if let Some(mut hi) = bad {
        for _ in 0..refine {
            let mid = (lo + hi) / 2;
            if mid <= lo || mid >= hi {
                break;
            }
            if try_rate(mid, &mut steps)? {
                lo = mid;
            } else {
                hi = mid;
            }
        }
    }
    // The best sustained rate below the lowest rate that failed.
    let first_bad = steps
        .iter()
        .filter(|s| !s.sustained)
        .filter_map(|s| s.target_pps)
        .min()
        .unwrap_or(u64::MAX);
    let best = steps
        .iter()
        .filter(|s| s.sustained && s.target_pps.unwrap_or(0) < first_bad)
        .max_by_key(|s| s.target_pps.unwrap_or(0));
    Ok(StepReport {
        highest_sustained_pps: best.and_then(|s| s.target_pps),
        highest_sustained_flows_per_s: best.map(|s| s.offered_flows_per_s),
        steps,
    })
}

pub fn print_steps(report: &StepReport) {
    let mut t = Table::new(&[
        "target pps",
        "sent pps",
        "flows/s",
        "socket loss",
        "cq drops",
        "sq drops",
        "loss %",
        "drain s",
        "p99 ms",
        "cores",
        "peak WS",
        "B/flow",
        "sustained",
    ]);
    for s in &report.steps {
        t.row(vec![
            s.target_pps.map_or("max".into(), int),
            float(s.achieved_pps),
            float(s.offered_flows_per_s),
            int(s.socket_loss_datagrams),
            int(s.collector_queue_drops),
            int(s.store_queue_drops_packets),
            format!("{:.3}", s.loss_pct),
            format!("{:.2}", s.drain_seconds),
            s.latency_p99_ms.map_or("n/a".into(), |v| format!("{v:.0}")),
            s.cpu_cores_avg.map_or("n/a".into(), |v| format!("{v:.2}")),
            opt_bytes(s.memory.peak_rss_bytes),
            s.db_bytes_per_flow
                .map_or("n/a".into(), |v| format!("{v:.0}")),
            if s.sustained { "yes" } else { "NO" }.into(),
        ]);
    }
    println!("Step mode (sustained = loss <= 0.1% and backlog drained promptly)");
    t.print();
    match (
        report.highest_sustained_pps,
        report.highest_sustained_flows_per_s,
    ) {
        (Some(p), Some(f)) => println!(
            "Highest sustained rate: {} datagrams/s ({} flows/s)",
            int(p),
            float(f)
        ),
        _ => println!("No step was sustained."),
    }
    println!();
}

/// Smoke assertions: nothing lost anywhere, every flow committed.
pub fn check_smoke(r: &PipelineResult) -> Result<(), String> {
    let mut problems = Vec::new();
    if r.sent_flows == 0 {
        problems.push("no flows sent".to_string());
    }
    if r.flows_written != r.sent_flows {
        problems.push(format!(
            "flows written {} != flows sent {}",
            r.flows_written, r.sent_flows
        ));
    }
    if r.flows_committed != r.sent_flows {
        problems.push(format!(
            "flows committed {} != flows sent {}",
            r.flows_committed, r.sent_flows
        ));
    }
    for (what, n) in [
        ("socket loss", r.socket_loss_datagrams),
        ("collector queue drops", r.collector_queue_drops),
        ("store queue drops", r.store_queue_drops_packets),
        ("store write errors", r.store_write_errors),
        ("rejected datagrams", r.malformed),
        ("send errors", r.send_errors),
    ] {
        if n != 0 {
            problems.push(format!("{what}: {n}"));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!("smoke check failed: {}", problems.join("; ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latency_from_timelines() {
        // Sent 100 flows at t=0, committed at t=0.5.
        let s = [
            Sample {
                t: 0.0,
                sent: 100,
                committed: 0,
                queue_depth: 0,
            },
            Sample {
                t: 0.5,
                sent: 100,
                committed: 100,
                queue_depth: 0,
            },
        ];
        let l = latency_ms(&s, 100);
        assert_eq!(l.len(), 100);
        assert!(l.iter().all(|&v| (v - 500.0).abs() < 1e-6));
        assert!(latency_ms(&[], 10).is_empty());
        let (d, at) = longest_stall(&s);
        assert!((d - 0.5).abs() < 1e-9 && at == 0.0, "{d} {at}");
    }

    #[test]
    fn short_pipeline_loses_nothing() {
        let r = run(&PipelineOptions {
            protocols: Proto::ALL.to_vec(),
            senders: 4,
            rate_pps: Some(80),
            duration_s: 1.0,
            query_runs: 1,
            devices: 50,
            ..PipelineOptions::default()
        })
        .unwrap();
        check_smoke(&r).unwrap();
        assert!(!r.queries.is_empty());
    }
}
