//! Bounded flow collection pipeline (NetFlow v5/v9, IPFIX, sFlow v5).
//!
//! ```text
//! UDP socket(s) -> one receiver thread each -> bounded queue -> decoder thread -> sink
//! ```
//!
//! Receivers never block on the decoder or the sink: when the shared queue
//! is full, datagrams are dropped and counted. UDP offers no backpressure, so
//! dropping at a known point with a counter is the honest overload policy.
//! The decoder detects the protocol of each datagram, so any port may carry
//! any supported protocol. [`Collector::stop`] stops reception, drains what is
//! already queued, and joins every thread.

use crate::netflow::{DecodeError, Decoder, DecoderConfig, DecoderStats, Packet};
use std::{
    io,
    net::{IpAddr, SocketAddr, UdpSocket},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, SyncSender, TrySendError},
    },
    thread::{self, JoinHandle},
    time::{Duration, SystemTime},
};

/// Collector settings. Extra listening sockets are passed to
/// [`Collector::start_multi`] rather than stored here, so existing struct
/// literals keep compiling.
#[derive(Debug, Clone)]
pub struct CollectorConfig {
    /// Primary listening socket ([`Collector::local_addr`]).
    pub bind: SocketAddr,
    /// Datagrams buffered between the receivers and the decoder.
    pub queue_capacity: usize,
    /// Exporters allowed to send; empty accepts any source.
    pub allow: Vec<IpAddr>,
    /// Decoder limits; `decoder.protocols` selects the accepted protocols
    /// (default: NetFlow v5/v9, IPFIX and sFlow v5).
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

/// The conventional IPFIX (udp/4739) and sFlow (udp/6343) sockets on the
/// same address as `bind`, omitting `bind` itself. Pass the result to
/// [`Collector::start_multi`].
pub fn standard_extra_binds(bind: SocketAddr) -> Vec<SocketAddr> {
    [4739, 6343]
        .into_iter()
        .map(|port| SocketAddr::new(bind.ip(), port))
        .filter(|a| *a != bind)
        .collect()
}

type Datagram = (SystemTime, SocketAddr, Vec<u8>);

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
    /// Senders whose datagrams were dropped, by address (bounded).
    dropped: Mutex<std::collections::HashMap<IpAddr, DroppedSender>>,
}

/// Most senders kept in [`Collector::dropped_senders`]; the one dropped
/// longest ago makes room.
pub const MAX_DROPPED_SENDERS: usize = 64;

/// A sender whose datagrams the collector dropped, and why. An exporter
/// whose every datagram is dropped never reaches the store, so this is the
/// only place it shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DroppedSender {
    pub ip: IpAddr,
    /// Not in the allow list.
    pub not_allowed: u64,
    /// Accepted but not decodable.
    pub undecodable: u64,
    /// The newest decode error.
    pub last_error: Option<String>,
    /// When the newest one was dropped.
    pub last: SystemTime,
}

impl Counters {
    fn record_drop(&self, ip: IpAddr, error: Option<String>) {
        let Ok(mut map) = self.dropped.lock() else {
            return;
        };
        if !map.contains_key(&ip)
            && map.len() >= MAX_DROPPED_SENDERS
            && let Some(oldest) = map.values().min_by_key(|d| d.last).map(|d| d.ip)
        {
            map.remove(&oldest);
        }
        let d = map.entry(ip).or_insert(DroppedSender {
            ip,
            not_allowed: 0,
            undecodable: 0,
            last_error: None,
            last: SystemTime::now(),
        });
        d.last = SystemTime::now();
        match error {
            None => d.not_allowed += 1,
            Some(e) => {
                d.undecodable += 1;
                d.last_error = Some(e);
            }
        }
    }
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
    local_addrs: Vec<SocketAddr>,
    shutdown: Arc<AtomicBool>,
    counters: Arc<Counters>,
    decoder_stats: Arc<Mutex<DecoderStats>>,
    receivers: Vec<JoinHandle<()>>,
    worker: Option<JoinHandle<()>>,
}

fn spawn_receiver(
    index: usize,
    socket: UdpSocket,
    tx: SyncSender<Datagram>,
    shutdown: Arc<AtomicBool>,
    counters: Arc<Counters>,
    allow: Vec<IpAddr>,
) -> io::Result<JoinHandle<()>> {
    thread::Builder::new()
        .name(format!("ono-flow-rx-{index}"))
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
                    counters.record_drop(from.ip(), None);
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
        })
}

impl Collector {
    /// Bind `config.bind` and start. `sink` runs on the decoder thread for
    /// every event.
    pub fn start<F>(config: CollectorConfig, sink: F) -> io::Result<Self>
    where
        F: FnMut(Event) + Send + 'static,
    {
        Self::start_multi(config, &[], sink)
    }

    /// Bind `config.bind` plus every address in `extra_binds` (for example
    /// from [`standard_extra_binds`]) and start one receiver thread per
    /// socket, all feeding the same bounded queue and decoder. All sockets
    /// are bound before any thread starts, so a bind failure returns an
    /// error without leaving threads behind.
    pub fn start_multi<F>(
        config: CollectorConfig,
        extra_binds: &[SocketAddr],
        sink: F,
    ) -> io::Result<Self>
    where
        F: FnMut(Event) + Send + 'static,
    {
        let mut sockets = Vec::with_capacity(1 + extra_binds.len());
        for addr in std::iter::once(&config.bind).chain(extra_binds) {
            sockets.push(UdpSocket::bind(addr)?);
        }
        Self::start_with_sockets(config, sockets, sink)
    }

    /// Start on sockets the caller already bound (for example with a larger
    /// `SO_RCVBUF` than std can set). `config.bind` is ignored. Fails if
    /// `sockets` is empty.
    pub fn start_with_sockets<F>(
        config: CollectorConfig,
        sockets: Vec<UdpSocket>,
        sink: F,
    ) -> io::Result<Self>
    where
        F: FnMut(Event) + Send + 'static,
    {
        if sockets.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "no sockets"));
        }
        for socket in &sockets {
            socket.set_read_timeout(Some(Duration::from_millis(200)))?;
        }
        let local_addrs = sockets
            .iter()
            .map(UdpSocket::local_addr)
            .collect::<io::Result<Vec<_>>>()?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let counters = Arc::new(Counters::default());
        let decoder_stats = Arc::new(Mutex::new(DecoderStats::default()));
        let (tx, rx) = mpsc::sync_channel::<Datagram>(config.queue_capacity.max(1));

        let worker = {
            let counters = counters.clone();
            let decoder_stats = decoder_stats.clone();
            let decoder_config = config.decoder.clone();
            let mut sink = sink;
            thread::Builder::new()
                .name("ono-flow-decode".into())
                .spawn(move || {
                    let mut decoder = Decoder::new(decoder_config);
                    // Ends when every receiver has dropped its sender and the
                    // queue is empty.
                    for (received, exporter, datagram) in rx {
                        let event = match decoder.decode(exporter, &datagram) {
                            Ok(packet) => Event::Packet { received, packet },
                            Err(error) => {
                                counters.record_drop(exporter.ip(), Some(error.to_string()));
                                Event::Rejected {
                                    received,
                                    exporter,
                                    error,
                                }
                            }
                        };
                        counters.dequeued.fetch_add(1, Ordering::Relaxed);
                        if let Ok(mut s) = decoder_stats.lock() {
                            *s = decoder.stats();
                        }
                        sink(event);
                    }
                })?
        };

        let mut receivers = Vec::with_capacity(sockets.len());
        for (i, socket) in sockets.into_iter().enumerate() {
            match spawn_receiver(
                i,
                socket,
                tx.clone(),
                shutdown.clone(),
                counters.clone(),
                config.allow.clone(),
            ) {
                Ok(h) => receivers.push(h),
                Err(e) => {
                    shutdown.store(true, Ordering::Relaxed);
                    drop(tx);
                    for h in receivers {
                        let _ = h.join();
                    }
                    let _ = worker.join();
                    return Err(e);
                }
            }
        }
        // Only the receivers hold senders now, so the decoder finishes once
        // they all exit.
        drop(tx);

        Ok(Self {
            local_addrs,
            shutdown,
            counters,
            decoder_stats,
            receivers,
            worker: Some(worker),
        })
    }

    /// The primary socket's address (`bind`).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addrs[0]
    }

    /// Every bound address: `bind` first, then `extra_binds` in order.
    pub fn local_addrs(&self) -> &[SocketAddr] {
        &self.local_addrs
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

    /// Senders whose datagrams were dropped (not allowed or undecodable),
    /// most recent first.
    pub fn dropped_senders(&self) -> Vec<DroppedSender> {
        let mut list: Vec<DroppedSender> = self
            .counters
            .dropped
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        list.sort_by_key(|d| std::cmp::Reverse(d.last));
        list
    }

    /// Stop receiving, decode everything already queued, and join.
    pub fn stop(mut self) -> CollectorStats {
        self.shutdown.store(true, Ordering::Relaxed);
        for h in self.receivers.drain(..) {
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

    /// Two sockets, four protocols, one queue: every datagram is decoded by
    /// protocol detection regardless of the port it arrived on, and stop()
    /// drains and joins every receiver.
    #[test]
    fn loopback_two_sockets_all_protocols() {
        use crate::netflow::{
            FlowProtocol,
            builder::{
                IpfixBuilder, IpfixV4Record, STANDARD_IPFIX_V4_TEMPLATE, SflowBuilder,
                SflowFlowSample, SflowRecord, V5Builder, V5Record, ethernet_ipv4_tcp,
            },
        };
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink_seen = seen.clone();
        let extra: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let collector = Collector::start_multi(config(), &[extra], move |e| {
            if let Event::Packet { packet, .. } = e {
                sink_seen
                    .lock()
                    .unwrap()
                    .push((packet.protocol, packet.flows.len()));
            }
        })
        .unwrap();
        let addrs = collector.local_addrs().to_vec();
        assert_eq!(addrs.len(), 2);
        assert_eq!(addrs[0], collector.local_addr());
        assert_ne!(addrs[0], addrs[1]);

        let v9 = PacketBuilder::new(1, 1)
            .template(256, STANDARD_V4_TEMPLATE)
            .data(256, &[record(1)])
            .build();
        let v5 = V5Builder::new(0)
            .records(&[V5Record::default(), V5Record::default()])
            .build();
        let ipfix = IpfixBuilder::new(0, 9)
            .template(300, STANDARD_IPFIX_V4_TEMPLATE)
            .data(
                300,
                &[IpfixV4Record {
                    src: "10.0.0.1".parse().unwrap(),
                    dst: "10.0.0.2".parse().unwrap(),
                    src_port: 1,
                    dst_port: 2,
                    protocol: 17,
                    tcp_flags: 0,
                    input_if: 1,
                    output_if: 2,
                    bytes: 100,
                    packets: 1,
                    start_ms: 1,
                    end_ms: 2,
                }
                .encode()],
            )
            .build();
        let frame = ethernet_ipv4_tcp(
            "10.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            1,
            2,
            0x02,
        );
        let sflow = SflowBuilder::new(Some("192.0.2.7".parse().unwrap()), 0, 1)
            .flow_sample(&SflowFlowSample {
                records: vec![SflowRecord::ethernet(&frame)],
                ..SflowFlowSample::default()
            })
            .build();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.send_to(&v9, addrs[0]).unwrap();
        tx.send_to(&v5, addrs[1]).unwrap();
        tx.send_to(&ipfix, addrs[1]).unwrap();
        tx.send_to(&sflow, addrs[0]).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while collector.stats().datagrams_received < 4 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        let stats = collector.stop();
        assert_eq!(stats.datagrams_received, 4);
        assert_eq!(stats.queue_depth, 0);
        assert_eq!(stats.decoder.packets, 4);
        assert_eq!(stats.decoder.flows, 5);
        assert_eq!(stats.decoder.netflow_v5.flows, 2);
        assert_eq!(stats.decoder.netflow_v9.packets, 1);
        assert_eq!(stats.decoder.ipfix.flows, 1);
        assert_eq!(stats.decoder.sflow5.flows, 1);
        let mut got = seen.lock().unwrap().clone();
        got.sort();
        assert_eq!(
            got,
            vec![
                (FlowProtocol::NetflowV5, 2),
                (FlowProtocol::NetflowV9, 1),
                (FlowProtocol::Ipfix, 1),
                (FlowProtocol::Sflow5, 1),
            ]
        );
    }

    #[test]
    fn bind_failure_on_extra_socket_starts_nothing() {
        let taken = UdpSocket::bind("127.0.0.1:0").unwrap();
        let busy = taken.local_addr().unwrap();
        assert!(Collector::start_multi(config(), &[busy], |_| {}).is_err());
    }

    #[test]
    fn standard_extra_binds_skip_primary() {
        let bind: SocketAddr = "0.0.0.0:4739".parse().unwrap();
        assert_eq!(
            standard_extra_binds(bind),
            vec!["0.0.0.0:6343".parse::<SocketAddr>().unwrap()]
        );
        let bind: SocketAddr = "127.0.0.1:2055".parse().unwrap();
        assert_eq!(standard_extra_binds(bind).len(), 2);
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
        let dropped = collector.dropped_senders();
        let stats = collector.stop();
        assert_eq!(stats.not_allowed, 1);
        assert_eq!(stats.decoder.packets, 0);
        // The refused sender is listed with the reason.
        assert_eq!(dropped.len(), 1);
        assert_eq!(dropped[0].ip, "127.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!((dropped[0].not_allowed, dropped[0].undecodable), (1, 0));
    }

    #[test]
    fn undecodable_senders_are_listed_with_the_error() {
        let collector = Collector::start(config(), |_| {}).unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        // NetFlow v9 header claiming a FlowSet longer than the datagram.
        let mut bad = PacketBuilder::new(1, 0).build();
        bad.extend([1, 0, 0, 200]);
        tx.send_to(&bad, collector.local_addr()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while collector.dropped_senders().is_empty() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        let dropped = collector.dropped_senders();
        collector.stop();
        assert_eq!(dropped.len(), 1);
        assert_eq!((dropped[0].not_allowed, dropped[0].undecodable), (0, 1));
        assert!(
            dropped[0]
                .last_error
                .as_deref()
                .is_some_and(|e| !e.is_empty()),
            "{dropped:?}"
        );
    }

    #[test]
    fn dropped_senders_are_bounded() {
        let c = Counters::default();
        for i in 0..(MAX_DROPPED_SENDERS as u32 + 10) {
            c.record_drop(
                IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i)),
                None,
            );
        }
        assert_eq!(c.dropped.lock().unwrap().len(), MAX_DROPPED_SENDERS);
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
