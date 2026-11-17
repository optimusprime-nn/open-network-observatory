//! Reverse DNS names of outside addresses, for the traffic analysis page.
//!
//! Lookups go through this machine's resolver on a few background threads,
//! so a page never waits on DNS: [`Names::get`] answers from the cache and
//! queues addresses it has not looked up yet; the next refresh shows them.
//! The cache and the queue are bounded.

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

/// Most addresses remembered.
const CAPACITY: usize = 8192;
/// Most addresses waiting for a lookup.
const QUEUE: usize = 1024;
/// Lookups running at once.
const WORKERS: usize = 4;
/// How long a name, or the absence of one, is remembered.
const TTL_FOUND: Duration = Duration::from_secs(24 * 3600);
const TTL_NONE: Duration = Duration::from_secs(3600);

/// What the cache knows about an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    /// Looked up: the name, or `None` when the address has no PTR record.
    Done(Option<String>),
    /// Not looked up yet (queued, or lookups are off).
    Pending,
}

struct Entry {
    name: Option<String>,
    at: Instant,
}

#[derive(Default)]
struct Inner {
    cache: HashMap<IpAddr, Entry>,
    queued: HashSet<IpAddr>,
}

pub struct Names {
    inner: Mutex<Inner>,
    tx: Mutex<Option<mpsc::SyncSender<IpAddr>>>,
}

impl Default for Names {
    fn default() -> Self {
        Self::idle()
    }
}

fn fresh(e: &Entry, now: Instant) -> bool {
    let ttl = if e.name.is_some() {
        TTL_FOUND
    } else {
        TTL_NONE
    };
    now.duration_since(e.at) < ttl
}

impl Names {
    /// A cache without lookup threads (lookups stay pending).
    pub fn idle() -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            tx: Mutex::new(None),
        }
    }

    /// The cached name of `ip`; queues a lookup when there is none (or it
    /// expired) and `enabled` is set.
    pub fn get(&self, ip: IpAddr, enabled: bool) -> Lookup {
        let now = Instant::now();
        let Ok(mut inner) = self.inner.lock() else {
            return Lookup::Pending;
        };
        if let Some(e) = inner.cache.get(&ip)
            && (fresh(e, now) || !enabled)
        {
            return Lookup::Done(e.name.clone());
        }
        if enabled && !inner.queued.contains(&ip) {
            let sent = self
                .tx
                .lock()
                .ok()
                .and_then(|tx| tx.as_ref().map(|tx| tx.try_send(ip).is_ok()))
                .unwrap_or(false);
            if sent {
                inner.queued.insert(ip);
            }
        }
        // An expired name is still better than nothing while it is refreshed.
        match inner.cache.get(&ip) {
            Some(e) => Lookup::Done(e.name.clone()),
            None => Lookup::Pending,
        }
    }

    /// The name of `ip`, looked up now (on the caller's thread) unless a
    /// fresh one is cached. For a single address someone asked about.
    pub fn resolve_now(&self, ip: IpAddr) -> Option<String> {
        let now = Instant::now();
        if let Ok(inner) = self.inner.lock()
            && let Some(e) = inner.cache.get(&ip)
            && fresh(e, now)
        {
            return e.name.clone();
        }
        let name = crate::net::reverse_dns(ip).and_then(|s| clean(ip, &s));
        self.put(ip, name.clone());
        name
    }

    /// Record a lookup's result.
    fn put(&self, ip: IpAddr, name: Option<String>) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        inner.queued.remove(&ip);
        let now = Instant::now();
        if inner.cache.len() >= CAPACITY && !inner.cache.contains_key(&ip) {
            inner.cache.retain(|_, e| fresh(e, now));
            if inner.cache.len() >= CAPACITY {
                // Still full: forget the oldest quarter.
                let mut ages: Vec<Instant> = inner.cache.values().map(|e| e.at).collect();
                ages.sort_unstable();
                let cut = ages[ages.len() / 4];
                inner.cache.retain(|_, e| e.at > cut);
            }
        }
        inner.cache.insert(ip, Entry { name, at: now });
    }

    /// Record a result as a lookup would (tests).
    #[cfg(test)]
    pub fn put_for_test(&self, ip: IpAddr, name: Option<String>) {
        self.put(ip, name);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.inner.lock().map(|i| i.cache.len()).unwrap_or(0)
    }
}

/// A clean PTR answer: lower case, without the trailing dot, and only when
/// it looks like a host name (resolvers hand back the address itself when
/// there is no record).
fn clean(ip: IpAddr, name: &str) -> Option<String> {
    let n = name.trim().trim_end_matches('.').to_ascii_lowercase();
    let ok = !n.is_empty()
        && n.len() <= 253
        && n != ip.to_string()
        && n.parse::<IpAddr>().is_err()
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_');
    ok.then_some(n)
}

/// Start the lookup threads.
pub fn spawn() -> Arc<Names> {
    let names = Arc::new(Names::idle());
    let (tx, rx) = mpsc::sync_channel::<IpAddr>(QUEUE);
    if let Ok(mut t) = names.tx.lock() {
        *t = Some(tx);
    }
    let rx = Arc::new(Mutex::new(rx));
    for i in 0..WORKERS {
        let rx = rx.clone();
        let n = names.clone();
        thread::Builder::new()
            .name(format!("ono-names-{i}"))
            .spawn(move || {
                loop {
                    let next = rx.lock().ok().and_then(|r| r.recv().ok());
                    let Some(ip) = next else { return };
                    let name = crate::net::reverse_dns(ip).and_then(|s| clean(ip, &s));
                    n.put(ip, name);
                }
            })
            .expect("spawn reverse DNS thread");
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_cleaned() {
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        assert_eq!(
            clean(ip, "Host-7.Example.NET."),
            Some("host-7.example.net".into())
        );
        assert_eq!(clean(ip, "198.51.100.7"), None, "no record");
        assert_eq!(clean(ip, "10.0.0.1"), None);
        assert_eq!(clean(ip, ""), None);
        assert_eq!(clean(ip, "bad name;rm"), None);
    }

    #[test]
    fn pending_until_looked_up_then_cached() {
        let n = Names::idle();
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        assert_eq!(n.get(ip, true), Lookup::Pending);
        n.put(ip, Some("peer.example.net".into()));
        assert_eq!(
            n.get(ip, true),
            Lookup::Done(Some("peer.example.net".into()))
        );
        let other: IpAddr = "198.51.100.8".parse().unwrap();
        n.put(other, None);
        assert_eq!(
            n.get(other, true),
            Lookup::Done(None),
            "no PTR is remembered"
        );
    }

    #[test]
    fn queued_once_and_bounded() {
        let n = Names::idle();
        let (tx, rx) = mpsc::sync_channel(2);
        *n.tx.lock().unwrap() = Some(tx);
        let a: IpAddr = "198.51.100.1".parse().unwrap();
        let b: IpAddr = "198.51.100.2".parse().unwrap();
        let c: IpAddr = "198.51.100.3".parse().unwrap();
        n.get(a, true);
        n.get(a, true);
        n.get(b, true);
        n.get(c, true); // queue full: tried again on a later refresh
        assert_eq!(rx.try_iter().collect::<Vec<_>>(), vec![a, b]);
        n.get(c, false);
        assert!(
            rx.try_recv().is_err(),
            "nothing queued while lookups are off"
        );
    }

    #[test]
    fn the_cache_stays_bounded() {
        let n = Names::idle();
        for i in 0..(CAPACITY as u32 + 100) {
            n.put(IpAddr::from(i.to_be_bytes()), Some(format!("h{i}.example")));
        }
        assert!(n.len() <= CAPACITY, "{}", n.len());
    }
}
