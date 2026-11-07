//! Flow searches on remote collectors. Raw flow records stay on each
//! collector; the central asks for them when someone searches.
//!
//! The central does not connect to its collectors (they are often behind
//! NAT). Each collector keeps a long poll open to the central with its
//! collector token; a search is handed to it there, the collector runs it
//! on its own database and posts the rows back, and the central returns
//! them to the user who asked.

use super::{Federation, agent, check_central_url};
use crate::log;
use ono_store::{FlowRow, Store};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    io::Read as _,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
use tokio::sync::{Notify, oneshot};

/// Most rows a collector returns for one search.
pub const MAX_ROWS: i64 = 1000;
/// Longest window a search may cover (one day; raw flows are kept 48 h by
/// default).
pub const MAX_MINUTES: i64 = 24 * 60;
/// Searches waiting for one collector; more are refused.
pub const MAX_PENDING: usize = 4;
/// How long a collector's long poll is held open when nothing is asked.
pub const POLL_SECONDS: u64 = 25;
/// Largest answer a collector may post.
pub const MAX_ANSWER_BYTES: usize = 2 * 1024 * 1024;

/// One search, as the central hands it to a collector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowQuery {
    pub id: u64,
    pub minutes: i64,
    pub ip: Option<String>,
    pub port: Option<u16>,
    pub limit: i64,
}

impl FlowQuery {
    /// Bounds both sides apply: a sane window and row count, and an IP
    /// filter that is an address.
    pub fn clean(mut self) -> Result<Self, String> {
        self.minutes = self.minutes.clamp(1, MAX_MINUTES);
        self.limit = self.limit.clamp(1, MAX_ROWS);
        self.ip = match self.ip.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(ip) => Some(
                ip.parse::<std::net::IpAddr>()
                    .map_err(|_| format!("not an IP address: {ip}"))?
                    .to_string(),
            ),
        };
        Ok(self)
    }
}

/// A collector's answer.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FlowAnswer {
    pub rows: Vec<FlowRow>,
    pub error: Option<String>,
}

type Reply = oneshot::Sender<FlowAnswer>;

#[derive(Default)]
struct Inner {
    next_id: u64,
    /// Searches not yet handed out, per collector id.
    queued: HashMap<i64, VecDeque<FlowQuery>>,
    /// Searches handed out or queued, awaiting an answer: (collector, reply).
    waiting: HashMap<u64, (i64, Reply)>,
}

/// Central side: searches waiting for their collectors.
#[derive(Default)]
pub struct FlowQueries {
    inner: Mutex<Inner>,
    /// Wakes collectors' long polls when a search is queued.
    wake: Notify,
}

/// Why a search did not get an answer.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    Busy,
    TimedOut,
}

impl FlowQueries {
    /// Queue a search for `collector` and wait up to `wait` for its answer.
    pub async fn ask(
        &self,
        collector: i64,
        mut q: FlowQuery,
        wait: Duration,
    ) -> Result<FlowAnswer, Refused> {
        let (tx, rx) = oneshot::channel();
        let id = {
            let mut g = self.inner.lock().map_err(|_| Refused::Busy)?;
            let queue = g.queued.entry(collector).or_default();
            if queue.len() >= MAX_PENDING {
                return Err(Refused::Busy);
            }
            g.next_id += 1;
            let id = g.next_id;
            q.id = id;
            g.queued.entry(collector).or_default().push_back(q);
            g.waiting.insert(id, (collector, tx));
            id
        };
        self.wake.notify_waiters();
        let r = tokio::time::timeout(wait, rx).await;
        // Whatever happened, the search is over: forget it.
        if let Ok(mut g) = self.inner.lock() {
            g.waiting.remove(&id);
            if let Some(queue) = g.queued.get_mut(&collector) {
                queue.retain(|x| x.id != id);
            }
        }
        match r {
            Ok(Ok(answer)) => Ok(answer),
            _ => Err(Refused::TimedOut),
        }
    }

    fn take(&self, collector: i64) -> Vec<FlowQuery> {
        self.inner
            .lock()
            .ok()
            .and_then(|mut g| g.queued.remove(&collector))
            .map(Vec::from)
            .unwrap_or_default()
    }

    /// A collector's long poll: the searches queued for it, waiting up to
    /// `wait` for one to arrive.
    pub async fn poll(&self, collector: i64, wait: Duration) -> Vec<FlowQuery> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            // Register for a wake-up before looking, so none is missed.
            let woken = self.wake.notified();
            tokio::pin!(woken);
            woken.as_mut().enable();
            let got = self.take(collector);
            if !got.is_empty() {
                return got;
            }
            if tokio::time::timeout_at(deadline, woken).await.is_err() {
                return Vec::new();
            }
        }
    }

    /// A collector's answer. False when the search is unknown (finished,
    /// timed out) or belongs to another collector.
    pub fn answer(&self, collector: i64, id: u64, answer: FlowAnswer) -> bool {
        let Ok(mut g) = self.inner.lock() else {
            return false;
        };
        match g.waiting.get(&id) {
            Some((c, _)) if *c == collector => {}
            _ => return false,
        }
        g.waiting
            .remove(&id)
            .is_some_and(|(_, reply)| reply.send(answer).is_ok())
    }
}

/// Run one search on this collector's own flows.
pub fn run(store: &Store, q: &FlowQuery) -> FlowAnswer {
    match q.clone().clean().and_then(|q| {
        store
            .flows(q.minutes, q.ip.as_deref(), q.port, q.limit)
            .map_err(|e| e.to_string())
    }) {
        Ok(rows) => FlowAnswer { rows, error: None },
        Err(e) => FlowAnswer {
            rows: Vec::new(),
            error: Some(e),
        },
    }
}

/// Remote side: one long poll to the central, answering every search it
/// hands out. Returns how many were answered.
pub fn answer_once(cfg: &Federation, store: &Store) -> Result<usize, String> {
    check_central_url(&cfg.central_url)?;
    let token = cfg.token()?;
    if token.is_empty() {
        return Err("no collector token".into());
    }
    let base = cfg.central_url.trim().trim_end_matches('/');
    let agent = agent(cfg)?;
    let mut res = agent
        .get(format!("{base}/api/v1/federation/queries"))
        .header("Authorization", format!("Bearer {token}"))
        .call()
        .map_err(|e| crate::checks::http_error(&e))?;
    let status = res.status().as_u16();
    let mut text = String::new();
    let _ = res
        .body_mut()
        .as_reader()
        .take(256 * 1024)
        .read_to_string(&mut text);
    if status == 404 {
        return Err("the central does not offer flow searches (older version)".into());
    }
    if !(200..300).contains(&status) {
        return Err(format!("HTTP {status} asking for flow searches"));
    }
    #[derive(Deserialize)]
    struct Polled {
        queries: Vec<FlowQuery>,
    }
    let polled: Polled =
        serde_json::from_str(&text).map_err(|e| format!("unexpected answer: {e}"))?;
    let mut answered = 0;
    for q in polled.queries {
        let answer = run(store, &q);
        let body = serde_json::to_string(&answer).map_err(|e| e.to_string())?;
        let r = agent
            .post(format!("{base}/api/v1/federation/queries/{}", q.id))
            .header("Authorization", format!("Bearer {token}"))
            .header("Content-Type", "application/json")
            .send(body)
            .map_err(|e| crate::checks::http_error(&e))?;
        if r.status().is_success() {
            answered += 1;
        }
    }
    Ok(answered)
}

/// Remote side: keep a long poll open to the central while this ONO reports
/// to one and `answer_flow_searches` is on.
pub fn spawn(
    config: Arc<RwLock<crate::config::Config>>,
    store: Arc<Store>,
    shutdown: Arc<AtomicBool>,
) {
    thread::Builder::new()
        .name("ono-flow-searches".into())
        .spawn(move || {
            let mut last_error: Option<String> = None;
            while !shutdown.load(Ordering::Relaxed) {
                let fed = config
                    .read()
                    .map(|c| c.federation.clone())
                    .unwrap_or_default();
                if !fed.enabled() || !fed.answer_flow_searches {
                    thread::sleep(Duration::from_secs(2));
                    continue;
                }
                match answer_once(&fed, &store) {
                    Ok(_) => last_error = None,
                    Err(e) => {
                        if last_error.as_deref() != Some(e.as_str()) {
                            log::warn(format!("federation: flow searches: {e}"));
                        }
                        last_error = Some(e);
                        // Back off; the report loop shows the central's state.
                        for _ in 0..15 {
                            if shutdown.load(Ordering::Relaxed) {
                                break;
                            }
                            thread::sleep(Duration::from_secs(1));
                        }
                    }
                }
            }
        })
        .expect("spawn flow search thread");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(limit: i64) -> FlowQuery {
        FlowQuery {
            id: 0,
            minutes: 5,
            ip: None,
            port: None,
            limit,
        }
    }

    #[test]
    fn searches_are_cleaned() {
        let c = FlowQuery {
            minutes: 99_999,
            limit: 0,
            ip: Some(" 2001:DB8::1 ".into()),
            ..q(1)
        }
        .clean()
        .unwrap();
        assert_eq!((c.minutes, c.limit), (MAX_MINUTES, 1));
        assert_eq!(c.ip.as_deref(), Some("2001:db8::1"));
        assert_eq!(
            FlowQuery {
                ip: Some(String::new()),
                ..q(1)
            }
            .clean()
            .unwrap()
            .ip,
            None
        );
        assert!(
            FlowQuery {
                ip: Some("10.0.0.1' OR 1=1".into()),
                ..q(1)
            }
            .clean()
            .is_err()
        );
        assert_eq!(q(5000).clean().unwrap().limit, MAX_ROWS);
    }

    #[tokio::test]
    async fn a_search_waits_for_its_collector() {
        let hub = Arc::new(FlowQueries::default());
        // The collector is already polling when the search arrives.
        let poll = tokio::spawn({
            let hub = hub.clone();
            async move { hub.poll(7, Duration::from_secs(5)).await }
        });
        tokio::task::yield_now().await;
        let ask = tokio::spawn({
            let hub = hub.clone();
            async move { hub.ask(7, q(10), Duration::from_secs(5)).await }
        });
        let got = poll.await.unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].limit, 10);
        let id = got[0].id;
        // Another collector cannot answer it; its own can, once.
        assert!(!hub.answer(8, id, FlowAnswer::default()));
        let answer = FlowAnswer {
            error: Some("x".into()),
            ..Default::default()
        };
        assert!(hub.answer(7, id, answer));
        assert!(!hub.answer(7, id, FlowAnswer::default()));
        assert_eq!(ask.await.unwrap().unwrap().error.as_deref(), Some("x"));
        // Nothing is left behind.
        let g = hub.inner.lock().unwrap();
        assert!(g.waiting.is_empty());
        assert!(g.queued.values().all(VecDeque::is_empty));
    }

    #[tokio::test]
    async fn unanswered_and_excess_searches_are_refused() {
        let hub = Arc::new(FlowQueries::default());
        // Nobody polls: the search times out and is withdrawn.
        assert_eq!(
            hub.ask(1, q(1), Duration::from_millis(50))
                .await
                .unwrap_err(),
            Refused::TimedOut
        );
        assert!(hub.poll(1, Duration::from_millis(10)).await.is_empty());
        // At most MAX_PENDING wait for one collector.
        let waiting: Vec<_> = (0..MAX_PENDING)
            .map(|_| {
                let hub = hub.clone();
                tokio::spawn(async move { hub.ask(2, q(1), Duration::from_secs(5)).await })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            hub.ask(2, q(1), Duration::from_secs(1)).await.unwrap_err(),
            Refused::Busy
        );
        // Other collectors are not affected.
        assert_eq!(
            hub.ask(3, q(1), Duration::from_millis(20))
                .await
                .unwrap_err(),
            Refused::TimedOut
        );
        let handed = hub.poll(2, Duration::from_secs(1)).await;
        assert_eq!(handed.len(), MAX_PENDING);
        for x in &handed {
            assert!(hub.answer(2, x.id, FlowAnswer::default()));
        }
        for w in waiting {
            assert!(w.await.unwrap().is_ok());
        }
    }
}
