//! Bounded, parallel TCP-connect probing.
//!
//! Work is shared by a fixed number of worker threads; each host is probed
//! on every requested port with a per-connection timeout. Results are
//! reported as they are found and returned sorted by address.

use crate::Device;
use std::{
    net::{IpAddr, SocketAddr, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub ports: Vec<u16>,
    pub timeout: Duration,
    pub workers: usize,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            ports: vec![22, 53, 80, 443, 445, 3389, 8006, 8080],
            timeout: Duration::from_millis(150),
            workers: 64,
        }
    }
}

/// Probe `hosts` and call `on_found` (on the calling thread) for every host
/// with at least one open port. Setting `cancel` stops new probes.
pub fn tcp_scan(
    hosts: &[IpAddr],
    config: &ScanConfig,
    cancel: &AtomicBool,
    mut on_found: impl FnMut(&Device),
) -> Vec<Device> {
    let hosts: Arc<Vec<IpAddr>> = Arc::new(hosts.to_vec());
    let next = Arc::new(AtomicUsize::new(0));
    let workers = config.workers.clamp(1, 1024).min(hosts.len().max(1));
    let (tx, rx) = mpsc::channel::<Device>();
    let mut found = Vec::new();
    thread::scope(|scope| {
        for _ in 0..workers {
            let tx = tx.clone();
            let hosts = hosts.clone();
            let next = next.clone();
            let ports = &config.ports;
            let timeout = config.timeout;
            scope.spawn(move || {
                loop {
                    if cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&address) = hosts.get(i) else { break };
                    let open: Vec<u16> = ports
                        .iter()
                        .copied()
                        .filter(|&p| {
                            TcpStream::connect_timeout(&SocketAddr::new(address, p), timeout)
                                .is_ok()
                        })
                        .collect();
                    if !open.is_empty() {
                        let _ = tx.send(Device {
                            address,
                            open_tcp_ports: open,
                        });
                    }
                }
            });
        }
        drop(tx);
        for device in rx {
            on_found(&device);
            found.push(device);
        }
    });
    found.sort_by_key(|d| d.address);
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn finds_open_loopback_port_only() {
        let open = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let port = open.local_addr().unwrap().port();
        let cfg = ScanConfig {
            ports: vec![port, closed_port],
            timeout: Duration::from_millis(500),
            workers: 4,
        };
        let mut calls = 0;
        let found = tcp_scan(
            &["127.0.0.1".parse().unwrap()],
            &cfg,
            &AtomicBool::new(false),
            |_| calls += 1,
        );
        assert_eq!(calls, 1);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].open_tcp_ports, vec![port]);
    }

    #[test]
    fn cancelled_scan_probes_nothing() {
        let found = tcp_scan(
            &["127.0.0.1".parse().unwrap()],
            &ScanConfig::default(),
            &AtomicBool::new(true),
            |_| {},
        );
        assert!(found.is_empty());
    }
}
