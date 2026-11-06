//! Paced loopback exporters.

use crate::synth::{GenConfig, Generator};
use std::{
    io,
    net::{SocketAddr, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Shared counters, updated after each successful `send`.
#[derive(Debug, Default)]
pub struct SendCounters {
    pub datagrams: AtomicU64,
    pub flows: AtomicU64,
    pub bytes: AtomicU64,
    pub errors: AtomicU64,
}

pub struct SenderPlan {
    pub exporter: GenConfig,
    pub target: SocketAddr,
    /// Datagrams per second for this sender; `None` sends flat out.
    pub rate: Option<f64>,
    /// Datagrams sent back to back whenever the schedule allows.
    pub burst: u64,
    pub start: Instant,
    pub duration: Duration,
}

pub fn spawn(plan: SenderPlan, counters: Arc<SendCounters>) -> io::Result<JoinHandle<()>> {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    socket.connect(plan.target)?;
    thread::Builder::new()
        .name("ono-bench-tx".into())
        .spawn(move || run(plan, &socket, &counters))
}

fn run(plan: SenderPlan, socket: &UdpSocket, counters: &SendCounters) {
    let mut generator = Generator::new(plan.exporter);
    let flows = generator.flows_per_packet() as u64;
    let burst = plan.burst.max(1);
    let end = plan.start + plan.duration;
    let mut sent = 0u64;
    loop {
        let now = Instant::now();
        if now >= end {
            break;
        }
        if let Some(rate) = plan.rate {
            let elapsed = now.duration_since(plan.start).as_secs_f64();
            let due = (elapsed * rate) as u64;
            // Round the schedule up to whole bursts.
            let allowed = due.div_ceil(burst) * burst;
            if sent >= allowed {
                let next = plan.start + Duration::from_secs_f64((sent + 1) as f64 / rate);
                let wait = next.saturating_duration_since(now);
                if wait > Duration::from_millis(2) {
                    thread::sleep(wait - Duration::from_millis(1));
                } else {
                    thread::yield_now();
                }
                continue;
            }
        }
        let uptime = 600_000u32.wrapping_add(now.duration_since(plan.start).as_millis() as u32);
        let unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as u32);
        let datagram = generator.next(uptime, unix);
        match socket.send(&datagram) {
            Ok(_) => {
                sent += 1;
                counters.datagrams.fetch_add(1, Ordering::Relaxed);
                counters.flows.fetch_add(flows, Ordering::Relaxed);
                counters
                    .bytes
                    .fetch_add(datagram.len() as u64, Ordering::Relaxed);
            }
            Err(_) => {
                // A datagram that was never sent is not counted as sent,
                // but the generator has advanced: the receiver will see a
                // sequence gap, which is what a real exporter would cause.
                counters.errors.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}
