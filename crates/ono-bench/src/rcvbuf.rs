//! Socket receive-buffer experiment, separate from the collector.
//!
//! The collector binds plain `std::net::UdpSocket`s and never sets
//! SO_RCVBUF, so it always gets the OS default. This experiment rebuilds the
//! collector's reception model (one receiver thread, copy, bounded queue,
//! one decoder thread; no storage) on a socket2 socket whose receive buffer
//! is set explicitly, and measures loss at the same offered load for each
//! buffer size. It answers one question: how much loss is the socket buffer
//! alone responsible for?

use crate::report::{Table, bytes, float, int};
use crate::sender::{self, SendCounters, SenderPlan};
use crate::synth::{GenConfig, Proto};
use ono_core::netflow::{Decoder, DecoderConfig};
use serde::Serialize;
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io,
    net::{SocketAddr, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, TrySendError},
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Debug, Clone)]
pub struct RcvbufOptions {
    /// Requested SO_RCVBUF sizes; 0 = leave the OS default.
    pub sizes: Vec<usize>,
    pub proto: Proto,
    pub senders: u32,
    pub rate_pps: Option<u64>,
    pub burst: u64,
    pub duration_s: f64,
    pub queue: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct RcvbufResult {
    pub requested_bytes: usize,
    pub effective_bytes: Option<usize>,
    pub sent: u64,
    pub received: u64,
    pub socket_loss: u64,
    pub socket_loss_pct: f64,
    pub queue_drops: u64,
    pub decoded_flows: u64,
    pub achieved_pps: f64,
}

fn bind(size: usize) -> io::Result<(UdpSocket, Option<usize>)> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    if size > 0 {
        s.set_recv_buffer_size(size)?;
    }
    let addr: SocketAddr = "127.0.0.1:0".parse().expect("literal");
    s.bind(&addr.into())?;
    let effective = s.recv_buffer_size().ok();
    let u: UdpSocket = s.into();
    u.set_read_timeout(Some(Duration::from_millis(200)))?;
    Ok((u, effective))
}

fn one(opts: &RcvbufOptions, size: usize) -> Result<RcvbufResult, String> {
    let (socket, effective) = bind(size).map_err(|e| e.to_string())?;
    let target = socket.local_addr().map_err(|e| e.to_string())?;
    let stop = Arc::new(AtomicBool::new(false));
    let received = Arc::new(AtomicU64::new(0));
    let drops = Arc::new(AtomicU64::new(0));
    let (tx, rx) = mpsc::sync_channel::<(SocketAddr, Vec<u8>)>(opts.queue.max(1));
    let rx_thread = {
        let stop = stop.clone();
        let received = received.clone();
        let drops = drops.clone();
        thread::spawn(move || {
            let mut buf = vec![0u8; 65535];
            while !stop.load(Ordering::Relaxed) {
                if let Ok((n, from)) = socket.recv_from(&mut buf) {
                    received.fetch_add(1, Ordering::Relaxed);
                    if let Err(TrySendError::Full(_)) = tx.try_send((from, buf[..n].to_vec())) {
                        drops.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        })
    };
    let decode_thread = thread::spawn(move || {
        let mut d = Decoder::new(DecoderConfig::default());
        for (from, dg) in rx {
            let _ = d.decode(from, &dg);
        }
        d.stats().flows
    });
    let counters = Arc::new(SendCounters::default());
    let start = Instant::now() + Duration::from_millis(20);
    let senders = opts.senders.max(1);
    let mut handles = Vec::new();
    for i in 0..senders {
        let plan = SenderPlan {
            exporter: GenConfig {
                proto: opts.proto,
                exporter_index: i,
                flows_per_packet: opts.proto.default_flows_per_packet(),
                template_every: 20,
                active_flows: 100_000,
                key_offset: u64::from(i) * 100_000,
            },
            target,
            rate: opts
                .rate_pps
                .filter(|&r| r > 0)
                .map(|r| r as f64 / f64::from(senders)),
            burst: opts.burst,
            start,
            duration: Duration::from_secs_f64(opts.duration_s.max(0.1)),
        };
        handles.push(sender::spawn(plan, counters.clone()).map_err(|e| e.to_string())?);
    }
    for h in handles {
        let _ = h.join();
    }
    let send_secs = start.elapsed().as_secs_f64();
    let sent = counters.datagrams.load(Ordering::Relaxed);
    let mut last = (u64::MAX, Instant::now());
    loop {
        let got = received.load(Ordering::Relaxed);
        if got >= sent {
            break;
        }
        if got != last.0 {
            last = (got, Instant::now());
        } else if last.1.elapsed() > Duration::from_millis(300) {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    stop.store(true, Ordering::Relaxed);
    let _ = rx_thread.join();
    let decoded_flows = decode_thread.join().unwrap_or(0);
    let got = received.load(Ordering::Relaxed);
    let loss = sent.saturating_sub(got);
    Ok(RcvbufResult {
        requested_bytes: size,
        effective_bytes: effective,
        sent,
        received: got,
        socket_loss: loss,
        socket_loss_pct: if sent == 0 {
            0.0
        } else {
            loss as f64 * 100.0 / sent as f64
        },
        queue_drops: drops.load(Ordering::Relaxed),
        decoded_flows,
        achieved_pps: sent as f64 / send_secs.max(1e-9),
    })
}

pub fn run(opts: &RcvbufOptions) -> Result<Vec<RcvbufResult>, String> {
    opts.sizes.iter().map(|&s| one(opts, s)).collect()
}

pub fn print(opts: &RcvbufOptions, results: &[RcvbufResult]) {
    println!(
        "Receive buffer experiment: {}, {} sender(s), {}, burst {}, {:.1} s per size (no storage)",
        opts.proto.name(),
        opts.senders,
        opts.rate_pps
            .filter(|&r| r > 0)
            .map_or_else(|| "flat out".into(), |r| format!("{} pps", int(r))),
        opts.burst,
        opts.duration_s
    );
    let mut t = Table::new(&[
        "SO_RCVBUF requested",
        "effective",
        "sent",
        "sent pps",
        "received",
        "socket loss",
        "loss %",
        "queue drops",
        "decoded flows",
    ]);
    for r in results {
        t.row(vec![
            if r.requested_bytes == 0 {
                "OS default".into()
            } else {
                bytes(r.requested_bytes as u64)
            },
            r.effective_bytes.map_or("n/a".into(), |b| bytes(b as u64)),
            int(r.sent),
            float(r.achieved_pps),
            int(r.received),
            int(r.socket_loss),
            format!("{:.3}", r.socket_loss_pct),
            int(r.queue_drops),
            int(r.decoded_flows),
        ]);
    }
    t.print();
    println!();
}
