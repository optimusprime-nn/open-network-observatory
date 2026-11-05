//! Bounded NetFlow v9 collection pipeline.
//!
//! ```text
//! UDP socket -> receiver thread -> bounded queue -> decoder thread -> sink
//! ```
//!
//! The receiver never blocks on the decoder or the sink: when the queue is
//! full, datagrams are dropped and counted. UDP offers no backpressure, so
//! dropping at a known point with a counter is the honest overload policy.
//! [`Collector::stop`] stops reception, drains what is already queued, and
//! joins both threads.

use crate::netflow::{DecodeError, Decoder, DecoderConfig, DecoderStats, Packet};
use std::{
    io,
    net::{IpAddr, SocketAddr, UdpSocket},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, TrySendError},
    },
    thread::{self, JoinHandle},
    time::{Duration, SystemTime},
};

#[derive(Debug, Clone)]
pub struct CollectorConfig {
    pub bind: SocketAddr,
    /// Datagrams buffered between receiver and decoder.
    pub queue_capacity: usize,
    /// Exporters allowed to send; empty accepts any source.
    pub allow: Vec<IpAddr>,
    pub decoder: DecoderConfig,
}

impl Default for CollectorConfig {
    fn default() -> Self {
        Self {
            bind: SocketAddr::from(([127, 0, 0, 1], 2055)),
            queue_capacity: 8192,
            allow: Vec::new(),
            decoder: DecoderConfig::default(),
        }
    }
}

/// What the decoder thread hands to the sink.
#[derive(Debug)]
pub enum Event {
    Packet {
        received: SystemTime,
        packet: Packet,
    },
    Rejected {
        received: SystemTime,
        exporter: SocketAddr,
        error: DecodeError,
    },
}

#[derive(Debug, Default)]
struct Counters {
    received: AtomicU64,
    bytes: AtomicU64,
    queue_drops: AtomicU64,
    not_allowed: AtomicU64,
    recv_errors: AtomicU64,
    dequeued: AtomicU64,
}

/// Point-in-time collector counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CollectorStats {
    pub datagrams_received: u64,
    pub bytes_received: u64,
    pub queue_drops: u64,
    pub not_allowed: u64,
    pub recv_errors: u64,
    /// Datagrams accepted into the queue but not yet decoded.
    pub queue_depth: u64,
    pub decoder: DecoderStats,
}

/// A running collector. Dropping it without [`Collector::stop`] detaches the
/// threads; they exit once the shutdown flag is observed.
pub struct Collector {
    local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    counters: Arc<Counters>,
    decoder_stats: Arc<Mutex<DecoderStats>>,
    receiver: Option<JoinHandle<()>>,
    worker: Option<JoinHandle<()>>,
}

impl Collector {
    /// Bind and start. `sink` runs on the decoder thread for every event.
    pub fn start<F>(config: CollectorConfig, sink: F) -> io::Result<Self>
    where
        F: FnMut(Event) + Send + 'static,
    {
        let socket = UdpSocket::bind(config.bind)?;
        socket.set_read_timeout(Some(Duration::from_millis(200)))?;
        let local_addr = socket.local_addr()?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let counters = Arc::new(Counters::default());
        let decoder_stats = Arc::new(Mutex::new(DecoderStats::default()));
        let (tx, rx) =
            mpsc::sync_channel::<(SystemTime, SocketAddr, Vec<u8>)>(config.queue_capacity.max(1));

        let receiver = {
            let shutdown = shutdown.clone();
            let counters = counters.clone();
            let allow = config.allow.clone();
            thread::Builder::new()
                .name("ono-netflow-rx".into())
                .spawn(move || {
                    let mut buf = vec![0u8; 65535];
                    while !shutdown.load(Ordering::Relaxed) {
                        let (n, from) = match socket.recv_from(&mut buf) {
                            Ok(v) => v,
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                                ) =>
                            {
                                continue;
                            }
                            Err(_) => {
                                // Windows reports ICMP port-unreachable as a
                                // receive error (WSAECONNRESET); keep going.
                                counters.recv_errors.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                        };
                        counters.received.fetch_add(1, Ordering::Relaxed);
                        counters.bytes.fetch_add(n as u64, Ordering::Relaxed);
                        if !allow.is_empty() && !allow.contains(&from.ip()) {
                            counters.not_allowed.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        match tx.try_send((SystemTime::now(), from, buf[..n].to_vec())) {
                            Ok(()) => {}
                            Err(TrySendError::Full(_)) => {
                                counters.queue_drops.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(TrySendError::Disconnected(_)) => break,
                        }
                    }
                })?
        };

        let worker = {
            let counters = counters.clone();
            let decoder_stats = decoder_stats.clone();
            let decoder_config = config.decoder.clone();
            let mut sink = sink;
            thread::Builder::new()
                .name("ono-netflow-decode".into())
                .spawn(move || {
                    let mut decoder = Decoder::new(decoder_config);
                    // Ends when the receiver drops its sender and the queue is empty.
                    for (received, exporter, datagram) in rx {
                        let event = match decoder.decode(exporter, &datagram) {
                            Ok(packet) => Event::Packet { received, packet },
                            Err(error) => Event::Rejected {
                                received,
                                exporter,
                                error,
                            },
                        };
                        counters.dequeued.fetch_add(1, Ordering::Relaxed);
                        if let Ok(mut s) = decoder_stats.lock() {
                            *s = decoder.stats();
                        }
                        sink(event);
                    }
                })?
        };

        Ok(Self {
            local_addr,
            shutdown,
            counters,
            decoder_stats,
            receiver: Some(receiver),
            worker: Some(worker),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn stats(&self) -> CollectorStats {
        let c = &self.counters;
        let received = c.received.load(Ordering::Relaxed);
        let dropped = c.queue_drops.load(Ordering::Relaxed) + c.not_allowed.load(Ordering::Relaxed);
        let dequeued = c.dequeued.load(Ordering::Relaxed);
        CollectorStats {
            datagrams_received: received,
            bytes_received: c.bytes.load(Ordering::Relaxed),
            queue_drops: c.queue_drops.load(Ordering::Relaxed),
            not_allowed: c.not_allowed.load(Ordering::Relaxed),
            recv_errors: c.recv_errors.load(Ordering::Relaxed),
            queue_depth: received.saturating_sub(dropped).saturating_sub(dequeued),
            decoder: self.decoder_stats.lock().map(|s| *s).unwrap_or_default(),
        }
    }

    /// Stop receiving, decode everything already queued, and join.
    pub fn stop(mut self) -> CollectorStats {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(h) = self.receiver.take() {
            let _ = h.join();
        }
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
        self.stats()
    }
}

impl Drop for Collector {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netflow::builder::{PacketBuilder, STANDARD_V4_TEMPLATE, V4Record};
    use std::time::Instant;

    fn record(i: u32) -> Vec<u8> {
        V4Record {
            src: "10.1.0.1".parse().unwrap(),
            dst: std::net::Ipv4Addr::from(0x0a02_0000 + i),
            src_port: 40000,
            dst_port: 443,
            protocol: 6,
            tcp_flags: 0x18,
            input_if: 1,
            output_if: 2,
            bytes: 1500,
            packets: 1,
            first_ms: 0,
            last_ms: 10,
        }
        .encode()
    }

    fn config() -> CollectorConfig {
        CollectorConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            ..CollectorConfig::default()
        }
    }

    #[test]
    fn loopback_collects_and_drains_on_stop() {
        let flows = Arc::new(AtomicU64::new(0));
        let seen = flows.clone();
        let collector = Collector::start(config(), move |e| {
            if let Event::Packet { packet, .. } = e {
                seen.fetch_add(packet.flows.len() as u64, Ordering::Relaxed);
            }
        })
        .unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        for seq in 1..=50u32 {
            let p = PacketBuilder::new(seq, 1)
                .template(256, STANDARD_V4_TEMPLATE)
                .data(256, &[record(seq), record(seq + 1000)])
                .build();
            tx.send_to(&p, collector.local_addr()).unwrap();
        }
        tx.send_to(b"garbage", collector.local_addr()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while collector.stats().datagrams_received < 51 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        let stats = collector.stop();
        assert_eq!(stats.datagrams_received, 51);
        assert_eq!(stats.queue_depth, 0);
        assert_eq!(stats.decoder.malformed, 1);
        assert_eq!(flows.load(Ordering::Relaxed), 100);
    }

    #[test]
    fn allowlist_rejects_other_sources() {
        let mut cfg = config();
        cfg.allow = vec!["192.0.2.55".parse().unwrap()];
        let collector = Collector::start(cfg, |_| {}).unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.send_to(&PacketBuilder::new(1, 0).build(), collector.local_addr())
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while collector.stats().not_allowed < 1 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        let stats = collector.stop();
        assert_eq!(stats.not_allowed, 1);
        assert_eq!(stats.decoder.packets, 0);
    }

    #[test]
    fn full_queue_drops_are_counted() {
        let mut cfg = config();
        cfg.queue_capacity = 1;
        let gate = Arc::new(Mutex::new(()));
        let held = gate.lock().unwrap();
        let g = gate.clone();
        let collector = Collector::start(cfg, move |_| {
            let _wait = g.lock();
        })
        .unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        for seq in 1..=20u32 {
            tx.send_to(&PacketBuilder::new(seq, 0).build(), collector.local_addr())
                .unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while collector.stats().datagrams_received < 20 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        drop(held);
        let stats = collector.stop();
        assert_eq!(stats.datagrams_received, 20);
        assert!(stats.queue_drops >= 1, "{stats:?}");
        assert_eq!(stats.decoder.packets + stats.queue_drops, 20);
    }
}
