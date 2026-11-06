//! SNMP notification receiver: SNMPv1 Trap-PDU, SNMPv2c traps/informs and
//! SNMPv3 (USM) traps/informs.
//!
//! [`Receiver::handle`] takes one datagram and returns what to do with it;
//! it owns no socket, so it is deterministic and testable without one.
//!
//! SNMPv3 (RFC 3414):
//!
//! * Traps are unconfirmed: the *sender* is authoritative, so keys are
//!   localized with the msgAuthoritativeEngineID carried in the message.
//!   A per-engine (boots, time) high-water mark rejects replays older than
//!   the 150 s window (RFC 3414 3.2 step 7b, simplified).
//! * Informs are confirmed: *we* are authoritative. A message for another
//!   engine ID gets a `usmStatsUnknownEngineIDs` Report carrying our engine
//!   ID/boots/time (discovery, RFC 3414 section 4). An authenticated inform
//!   outside the 150 s window gets an authenticated `usmStatsNotInTimeWindows`
//!   Report so the sender can resynchronise; an accepted one gets an
//!   authenticated Response.
//! * Our engine ID is random per [`Receiver`] (unless configured) and boots
//!   is always 1, so a sender that caches our engine ID across a restart
//!   must re-discover; senders do that on the unknownEngineIDs Report.
//! * Other USM failures (unknown user, wrong digest, decryption error,
//!   unsupported security level) are counted and dropped without a Report,
//!   so the receiver is not an oracle or a reflector.
//! * Work is bounded: datagrams over [`MAX_MESSAGE`] are dropped, password
//!   to key runs once per configured user, localized keys are cached for at
//!   most [`KEY_CACHE_CAPACITY`] (user, engine) pairs (LRU, filled only after
//!   a message authenticates), and a source with [`MAX_FAILURES_PER_MINUTE`]
//!   failures or Reports in the current minute is ignored for SNMPv3 until
//!   the minute ends.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::ber::{DecodeError, Oid, Value};
use crate::error::{Error, Result};
use crate::pdu::{self, MsgData, Pdu, PduType, ScopedPdu, UsmParams, flags, version};
use crate::usm::{self, AuthProtocol, LocalKeys, OpenError, PrivProtocol};

/// Largest datagram processed; larger ones are dropped as [`Reject::TooLarge`].
pub const MAX_MESSAGE: usize = 16 * 1024;
/// Localized key sets kept (per user and engine ID).
pub const KEY_CACHE_CAPACITY: usize = 256;
/// SNMPv3 failures plus Reports per source per minute before the source is
/// ignored for the rest of that minute.
pub const MAX_FAILURES_PER_MINUTE: u32 = 20;
/// Sources tracked by the rate limiter (the oldest window is evicted).
pub const RATE_LIMIT_SOURCES: usize = 1024;
/// USM time window in seconds (RFC 3414 section 3.2 step 7).
pub const TIME_WINDOW_SECS: u32 = 150;
/// Configured users with the same name tried per message.
const MAX_CANDIDATES: usize = 8;
const BOOTS_LATCHED: u32 = i32::MAX as u32;
const USM_STATS: [u32; 9] = [1, 3, 6, 1, 6, 3, 15, 1, 1];

/// One SNMPv3 user accepted for traps/informs.
#[derive(Clone)]
pub struct V3User {
    /// msgUserName (1..=32 octets).
    pub user: String,
    /// Authentication protocol and password, `None` for noAuthNoPriv.
    pub auth: Option<(AuthProtocol, String)>,
    /// Privacy protocol and password (requires `auth`).
    pub privacy: Option<(PrivProtocol, String)>,
    /// If set, traps from this user must carry this authoritative engine ID
    /// (5..=32 octets). Informs always use our engine ID, so the pin does
    /// not apply to them.
    pub engine_id: Option<Vec<u8>>,
}

impl std::fmt::Debug for V3User {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("V3User")
            .field("user", &self.user)
            .field("auth", &self.auth.as_ref().map(|a| a.0))
            .field("privacy", &self.privacy.as_ref().map(|p| p.0))
            .field("engine_id", &self.engine_id)
            .finish()
    }
}

/// Receiver configuration.
#[derive(Debug, Clone, Default)]
pub struct ReceiverConfig {
    /// Accepted v1/v2c communities; empty accepts any.
    pub communities: Vec<Vec<u8>>,
    /// Accepted SNMPv3 users; empty rejects every SNMPv3 notification.
    pub users: Vec<V3User>,
    /// Our (authoritative) engine ID for informs, 5..=32 octets; `None`
    /// generates a random one.
    pub engine_id: Option<Vec<u8>>,
}

/// Why a datagram was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reject {
    /// Larger than [`MAX_MESSAGE`].
    TooLarge,
    /// Not a decodable SNMP message.
    Malformed,
    /// SNMP version other than 1, 2c or 3.
    UnsupportedVersion,
    /// Not a trap or inform (or an inform/trap in the wrong place).
    UnsupportedPdu,
    /// Community not in `[traps] communities`.
    BadCommunity,
    /// Unknown / mismatched engine ID (includes discovery requests).
    UnknownEngineId,
    /// No configured user of that name.
    UnknownUser,
    /// The message's auth/priv level differs from the user's.
    UnsupportedSecLevel,
    /// HMAC did not verify.
    WrongDigest,
    /// Decryption failed or produced garbage.
    DecryptionError,
    /// Outside the 150 s time window, or a replay.
    NotInTimeWindow,
    /// The source exceeded [`MAX_FAILURES_PER_MINUTE`].
    RateLimited,
}

/// Receiver counters, shared with whoever reports them.
#[derive(Debug, Default)]
pub struct Stats {
    /// Accepted SNMPv1 traps.
    pub received_v1: AtomicU64,
    /// Accepted SNMPv2c traps and informs.
    pub received_v2c: AtomicU64,
    /// Accepted SNMPv3 traps and informs.
    pub received_v3: AtomicU64,
    /// Informs acknowledged (any version).
    pub informs_acknowledged: AtomicU64,
    /// Reports sent (discovery and time-window).
    pub reports_sent: AtomicU64,
    /// See [`Reject::TooLarge`].
    pub too_large: AtomicU64,
    /// See [`Reject::Malformed`].
    pub malformed: AtomicU64,
    /// See [`Reject::UnsupportedVersion`].
    pub unsupported_version: AtomicU64,
    /// See [`Reject::UnsupportedPdu`].
    pub unsupported_pdu: AtomicU64,
    /// See [`Reject::BadCommunity`].
    pub bad_community: AtomicU64,
    /// See [`Reject::UnknownEngineId`] (usmStatsUnknownEngineIDs).
    pub unknown_engine_id: AtomicU64,
    /// See [`Reject::UnknownUser`] (usmStatsUnknownUserNames).
    pub unknown_user: AtomicU64,
    /// See [`Reject::UnsupportedSecLevel`] (usmStatsUnsupportedSecLevels).
    pub unsupported_sec_level: AtomicU64,
    /// See [`Reject::WrongDigest`] (usmStatsWrongDigests).
    pub wrong_digest: AtomicU64,
    /// See [`Reject::DecryptionError`] (usmStatsDecryptionErrors).
    pub decryption_error: AtomicU64,
    /// See [`Reject::NotInTimeWindow`] (usmStatsNotInTimeWindows).
    pub not_in_time_window: AtomicU64,
    /// See [`Reject::RateLimited`].
    pub rate_limited: AtomicU64,
}

/// Plain copy of [`Stats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct StatsSnapshot {
    pub received_v1: u64,
    pub received_v2c: u64,
    pub received_v3: u64,
    pub informs_acknowledged: u64,
    pub reports_sent: u64,
    pub too_large: u64,
    pub malformed: u64,
    pub unsupported_version: u64,
    pub unsupported_pdu: u64,
    pub bad_community: u64,
    pub unknown_engine_id: u64,
    pub unknown_user: u64,
    pub unsupported_sec_level: u64,
    pub wrong_digest: u64,
    pub decryption_error: u64,
    pub not_in_time_window: u64,
    pub rate_limited: u64,
}

impl StatsSnapshot {
    /// Accepted notifications of all versions.
    pub fn received(&self) -> u64 {
        self.received_v1 + self.received_v2c + self.received_v3
    }

    /// Rejected datagrams of all reasons (discovery requests included).
    pub fn rejected(&self) -> u64 {
        self.too_large
            + self.malformed
            + self.unsupported_version
            + self.unsupported_pdu
            + self.bad_community
            + self.unknown_engine_id
            + self.unknown_user
            + self.unsupported_sec_level
            + self.wrong_digest
            + self.decryption_error
            + self.not_in_time_window
            + self.rate_limited
    }
}

impl Stats {
    /// Read every counter.
    pub fn snapshot(&self) -> StatsSnapshot {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        StatsSnapshot {
            received_v1: g(&self.received_v1),
            received_v2c: g(&self.received_v2c),
            received_v3: g(&self.received_v3),
            informs_acknowledged: g(&self.informs_acknowledged),
            reports_sent: g(&self.reports_sent),
            too_large: g(&self.too_large),
            malformed: g(&self.malformed),
            unsupported_version: g(&self.unsupported_version),
            unsupported_pdu: g(&self.unsupported_pdu),
            bad_community: g(&self.bad_community),
            unknown_engine_id: g(&self.unknown_engine_id),
            unknown_user: g(&self.unknown_user),
            unsupported_sec_level: g(&self.unsupported_sec_level),
            wrong_digest: g(&self.wrong_digest),
            decryption_error: g(&self.decryption_error),
            not_in_time_window: g(&self.not_in_time_window),
            rate_limited: g(&self.rate_limited),
        }
    }

    fn reject_counter(&self, r: Reject) -> &AtomicU64 {
        match r {
            Reject::TooLarge => &self.too_large,
            Reject::Malformed => &self.malformed,
            Reject::UnsupportedVersion => &self.unsupported_version,
            Reject::UnsupportedPdu => &self.unsupported_pdu,
            Reject::BadCommunity => &self.bad_community,
            Reject::UnknownEngineId => &self.unknown_engine_id,
            Reject::UnknownUser => &self.unknown_user,
            Reject::UnsupportedSecLevel => &self.unsupported_sec_level,
            Reject::WrongDigest => &self.wrong_digest,
            Reject::DecryptionError => &self.decryption_error,
            Reject::NotInTimeWindow => &self.not_in_time_window,
            Reject::RateLimited => &self.rate_limited,
        }
    }
}

/// An accepted trap or inform, in SNMPv2 form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    /// [`version::V1`], [`version::V2C`] or [`version::V3`].
    pub version: i64,
    /// InformRequest (acknowledged) rather than a trap.
    pub inform: bool,
    /// SNMPv2 varbinds (`sysUpTime.0`, `snmpTrapOID.0`, ...). SNMPv1 traps are
    /// translated per RFC 3584 section 3.1.
    pub varbinds: Vec<(Oid, Value)>,
    /// SNMPv3 user name (authenticated unless the user is noAuthNoPriv).
    pub user: Option<String>,
    /// SNMPv3 engine ID: the sender's authoritative engine for traps, the
    /// contextEngineID for informs.
    pub engine_id: Option<Vec<u8>>,
    /// SNMPv1 agent-addr. Written by the sender and not authenticated:
    /// attribute the notification to the datagram's source address instead.
    pub agent_addr: Option<Ipv4Addr>,
}

/// What to do with one datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// A notification; send `reply` (inform acknowledgement) to the source.
    Accepted {
        /// The notification.
        notification: Notification,
        /// Response to send back, for informs.
        reply: Option<Vec<u8>>,
    },
    /// Not a notification, but send this Report back (engine discovery or
    /// time-window resynchronisation).
    Report {
        /// The Report message.
        reply: Vec<u8>,
        /// Why (counted like a rejection).
        reason: Reject,
    },
    /// Dropped silently.
    Rejected(Reject),
}

struct UserEntry {
    name: Vec<u8>,
    /// Non-localized keys (Ku).
    auth: Option<(AuthProtocol, Vec<u8>)>,
    privacy: Option<(PrivProtocol, Vec<u8>)>,
    pin: Option<Vec<u8>>,
}

impl UserEntry {
    fn level(&self) -> u8 {
        match (&self.auth, &self.privacy) {
            (None, _) => 0,
            (Some(_), None) => flags::AUTH,
            (Some(_), Some(_)) => flags::AUTH | flags::PRIV,
        }
    }

    fn localize(&self, engine_id: &[u8]) -> LocalKeys {
        let auth = self
            .auth
            .as_ref()
            .map(|(p, ku)| (*p, usm::localize_key(*p, ku, engine_id)));
        let privacy = match (&self.auth, &self.privacy) {
            (Some((ap, _)), Some((pp, ku))) => Some((*pp, usm::localize_key(*ap, ku, engine_id))),
            _ => None,
        };
        LocalKeys { auth, privacy }
    }
}

struct CacheEntry {
    keys: LocalKeys,
    last_used: u64,
    /// Highest (boots, time) seen from this remote authoritative engine.
    latest: Option<(u32, u32)>,
}

/// LRU map of localized keys per (user index, engine ID).
struct KeyCache {
    map: HashMap<(usize, Vec<u8>), CacheEntry>,
    tick: u64,
    cap: usize,
}

impl KeyCache {
    fn new(cap: usize) -> Self {
        Self {
            map: HashMap::new(),
            tick: 0,
            cap: cap.max(1),
        }
    }

    fn get(&mut self, user: usize, engine: &[u8]) -> Option<&mut CacheEntry> {
        self.tick += 1;
        let tick = self.tick;
        let e = self.map.get_mut(&(user, engine.to_vec()))?;
        e.last_used = tick;
        Some(e)
    }

    fn insert(&mut self, user: usize, engine: &[u8], keys: LocalKeys) {
        self.tick += 1;
        let key = (user, engine.to_vec());
        if !self.map.contains_key(&key)
            && self.map.len() >= self.cap
            && let Some(oldest) = self
                .map
                .iter()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| k.clone())
        {
            self.map.remove(&oldest);
        }
        let tick = self.tick;
        self.map.entry(key).or_insert(CacheEntry {
            keys,
            last_used: tick,
            latest: None,
        });
    }
}

/// Per-source failure budget for SNMPv3.
struct RateLimiter {
    map: HashMap<IpAddr, (Instant, u32)>,
    cap: usize,
    limit: u32,
}

const MINUTE: Duration = Duration::from_secs(60);

impl RateLimiter {
    fn blocked(&self, ip: IpAddr, now: Instant) -> bool {
        self.map
            .get(&ip)
            .is_some_and(|(start, n)| now.duration_since(*start) < MINUTE && *n >= self.limit)
    }

    fn fail(&mut self, ip: IpAddr, now: Instant) {
        if !self.map.contains_key(&ip) && self.map.len() >= self.cap {
            self.map.retain(|_, (s, _)| now.duration_since(*s) < MINUTE);
            if self.map.len() >= self.cap
                && let Some(oldest) = self
                    .map
                    .iter()
                    .min_by_key(|(_, (s, _))| *s)
                    .map(|(k, _)| *k)
            {
                self.map.remove(&oldest);
            }
        }
        let e = self.map.entry(ip).or_insert((now, 0));
        if now.duration_since(e.0) >= MINUTE {
            *e = (now, 0);
        }
        e.1 = e.1.saturating_add(1);
    }
}

/// Generate a random RFC 3411 engine ID: `80 00 00 00 05` (enterprise 0,
/// octets format) followed by 8 random octets.
pub fn random_engine_id() -> Vec<u8> {
    let mut id = vec![0x80, 0, 0, 0, 5];
    id.extend_from_slice(&crate::client::seed().to_be_bytes());
    id
}

/// Build a signed (and, with privacy, encrypted) SNMPv3 SNMPv2-Trap or
/// InformRequest as a sender would, with `engine_id`/`boots`/`time` as the
/// authoritative engine values (the sender's own for traps, the receiver's
/// for informs). Converts passwords to keys on every call (about 1 MiB of
/// hashing each); meant for tests and occasional test notifications.
#[allow(clippy::too_many_arguments)]
pub fn encode_v3_notification(
    user: &V3User,
    engine_id: &[u8],
    boots: u32,
    time: u32,
    inform: bool,
    msg_id: i32,
    request_id: i32,
    varbinds: Vec<(Oid, Value)>,
) -> Result<Vec<u8>> {
    if user.user.is_empty() || user.user.len() > pdu::MAX_ENGINE_ID {
        return Err(Error::Config("SNMPv3 user name must be 1..=32 octets"));
    }
    let entry = UserEntry {
        name: user.user.as_bytes().to_vec(),
        auth: match &user.auth {
            Some((p, pw)) => Some((*p, usm::password_to_key(*p, pw.as_bytes())?)),
            None => None,
        },
        privacy: match (&user.auth, &user.privacy) {
            (Some((ap, _)), Some((pp, pw))) => {
                Some((*pp, usm::password_to_key(*ap, pw.as_bytes())?))
            }
            (None, Some(_)) => return Err(Error::Config("SNMPv3 privacy requires authentication")),
            _ => None,
        },
        pin: None,
    };
    let keys = entry.localize(engine_id);
    let scoped = ScopedPdu {
        context_engine_id: engine_id.to_vec(),
        context_name: Vec::new(),
        pdu: Pdu {
            kind: if inform {
                PduType::InformRequest
            } else {
                PduType::TrapV2
            },
            request_id,
            error_status: 0,
            error_index: 0,
            varbinds,
        },
    };
    let params = UsmParams {
        engine_id: engine_id.to_vec(),
        boots,
        time,
        user: entry.name.clone(),
        ..UsmParams::default()
    };
    let extra = if inform { flags::REPORTABLE } else { 0 };
    usm::seal(
        msg_id,
        65_507,
        extra,
        params,
        &keys,
        crate::client::seed(),
        &scoped,
    )
}

/// Socket-independent trap/inform receiver. See the module docs.
pub struct Receiver {
    communities: Vec<Vec<u8>>,
    users: Vec<UserEntry>,
    engine_id: Vec<u8>,
    boots: u32,
    started: Instant,
    cache: KeyCache,
    limiter: RateLimiter,
    stats: Arc<Stats>,
    salt: u64,
}

impl std::fmt::Debug for Receiver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Receiver")
            .field("engine_id", &self.engine_id)
            .field("users", &self.users.len())
            .finish_non_exhaustive()
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl Receiver {
    /// Build a receiver. Converts every SNMPv3 password to a key (about
    /// 1 MiB of hashing each), so call it off any latency-sensitive path.
    pub fn new(cfg: ReceiverConfig) -> Result<Self> {
        let mut users = Vec::with_capacity(cfg.users.len());
        for u in cfg.users {
            if u.user.is_empty() || u.user.len() > pdu::MAX_ENGINE_ID {
                return Err(Error::Config("SNMPv3 user name must be 1..=32 octets"));
            }
            if u.privacy.is_some() && u.auth.is_none() {
                return Err(Error::Config("SNMPv3 privacy requires authentication"));
            }
            if let Some(e) = &u.engine_id
                && !(5..=pdu::MAX_ENGINE_ID).contains(&e.len())
            {
                return Err(Error::Config("SNMPv3 engine ID must be 5..=32 octets"));
            }
            let auth = match &u.auth {
                Some((p, pw)) => Some((*p, usm::password_to_key(*p, pw.as_bytes())?)),
                None => None,
            };
            let privacy = match (&u.auth, &u.privacy) {
                (Some((ap, _)), Some((pp, pw))) => {
                    Some((*pp, usm::password_to_key(*ap, pw.as_bytes())?))
                }
                _ => None,
            };
            users.push(UserEntry {
                name: u.user.into_bytes(),
                auth,
                privacy,
                pin: u.engine_id,
            });
        }
        let engine_id = match cfg.engine_id {
            Some(e) if (5..=pdu::MAX_ENGINE_ID).contains(&e.len()) => e,
            Some(_) => return Err(Error::Config("SNMPv3 engine ID must be 5..=32 octets")),
            None => random_engine_id(),
        };
        Ok(Self {
            communities: cfg.communities,
            users,
            engine_id,
            boots: 1,
            started: Instant::now(),
            cache: KeyCache::new(KEY_CACHE_CAPACITY),
            limiter: RateLimiter {
                map: HashMap::new(),
                cap: RATE_LIMIT_SOURCES,
                limit: MAX_FAILURES_PER_MINUTE,
            },
            stats: Arc::new(Stats::default()),
            salt: crate::client::seed(),
        })
    }

    /// Our authoritative engine ID (used for informs).
    pub fn engine_id(&self) -> &[u8] {
        &self.engine_id
    }

    /// Our snmpEngineBoots (always 1).
    pub fn engine_boots(&self) -> u32 {
        self.boots
    }

    /// Our snmpEngineTime: seconds since this receiver was built.
    pub fn engine_time(&self) -> u32 {
        u32::try_from(self.started.elapsed().as_secs())
            .unwrap_or(u32::MAX)
            .min(i32::MAX as u32)
    }

    /// Shared counters.
    pub fn stats(&self) -> Arc<Stats> {
        self.stats.clone()
    }

    /// Number of cached localized key sets (at most [`KEY_CACHE_CAPACITY`]).
    pub fn cached_keys(&self) -> usize {
        self.cache.map.len()
    }

    /// Process one datagram from `from` (the UDP source address, the only
    /// trustworthy origin). Never panics on malformed input.
    pub fn handle(&mut self, buf: &[u8], from: IpAddr) -> Outcome {
        let out = self.dispatch(buf, from, Instant::now());
        let s = &self.stats;
        match &out {
            Outcome::Accepted {
                notification,
                reply,
            } => {
                let c = match notification.version {
                    version::V1 => &s.received_v1,
                    version::V2C => &s.received_v2c,
                    _ => &s.received_v3,
                };
                c.fetch_add(1, Ordering::Relaxed);
                if reply.is_some() {
                    s.informs_acknowledged.fetch_add(1, Ordering::Relaxed);
                }
            }
            Outcome::Report { reason, .. } => {
                s.reports_sent.fetch_add(1, Ordering::Relaxed);
                s.reject_counter(*reason).fetch_add(1, Ordering::Relaxed);
            }
            Outcome::Rejected(r) => {
                s.reject_counter(*r).fetch_add(1, Ordering::Relaxed);
            }
        }
        out
    }

    fn dispatch(&mut self, buf: &[u8], from: IpAddr, now: Instant) -> Outcome {
        if buf.len() > MAX_MESSAGE {
            return Outcome::Rejected(Reject::TooLarge);
        }
        match pdu::peek_version(buf) {
            Ok(version::V1) => self.handle_v1(buf),
            Ok(version::V2C) => self.handle_v2c(buf),
            Ok(version::V3) => self.handle_v3(buf, from, now),
            Ok(_) => Outcome::Rejected(Reject::UnsupportedVersion),
            Err(_) => Outcome::Rejected(Reject::Malformed),
        }
    }

    fn community_ok(&self, c: &[u8]) -> bool {
        self.communities.is_empty() || self.communities.iter().any(|x| ct_eq(x, c))
    }

    fn handle_v1(&mut self, buf: &[u8]) -> Outcome {
        let m = match pdu::decode_v1_trap(buf) {
            Ok(m) => m,
            Err(DecodeError::UnknownPduType(_)) if pdu::decode_community(buf).is_ok() => {
                return Outcome::Rejected(Reject::UnsupportedPdu);
            }
            Err(_) => return Outcome::Rejected(Reject::Malformed),
        };
        if !self.community_ok(&m.community) {
            return Outcome::Rejected(Reject::BadCommunity);
        }
        let Ok(varbinds) = m.trap.to_v2_varbinds() else {
            return Outcome::Rejected(Reject::Malformed);
        };
        Outcome::Accepted {
            notification: Notification {
                version: version::V1,
                inform: false,
                varbinds,
                user: None,
                engine_id: None,
                agent_addr: Some(Ipv4Addr::from(m.trap.agent_addr)),
            },
            reply: None,
        }
    }

    fn handle_v2c(&mut self, buf: &[u8]) -> Outcome {
        let Ok(m) = pdu::decode_community(buf) else {
            return Outcome::Rejected(Reject::Malformed);
        };
        if !matches!(m.pdu.kind, PduType::TrapV2 | PduType::InformRequest) {
            return Outcome::Rejected(Reject::UnsupportedPdu);
        }
        if !self.community_ok(&m.community) {
            return Outcome::Rejected(Reject::BadCommunity);
        }
        let inform = m.pdu.kind == PduType::InformRequest;
        let reply = inform.then(|| {
            let ack = Pdu {
                kind: PduType::Response,
                request_id: m.pdu.request_id,
                error_status: 0,
                error_index: 0,
                varbinds: m.pdu.varbinds.clone(),
            };
            pdu::encode_community(m.version, &m.community, &ack)
        });
        Outcome::Accepted {
            notification: Notification {
                version: version::V2C,
                inform,
                varbinds: m.pdu.varbinds,
                user: None,
                engine_id: None,
                agent_addr: None,
            },
            reply,
        }
    }

    fn fail(&mut self, from: IpAddr, now: Instant, r: Reject) -> Outcome {
        self.limiter.fail(from, now);
        Outcome::Rejected(r)
    }

    /// Build a Report for `usmStats.<arc>.0` (RFC 3414 section 3.2).
    fn report(
        &mut self,
        msg_id: i32,
        request_id: i32,
        arc: u32,
        user: &[u8],
        keys: &LocalKeys,
        reason: Reject,
    ) -> Option<Outcome> {
        let mut arcs = USM_STATS.to_vec();
        arcs.extend([arc, 0]);
        let oid = Oid::new(&arcs).ok()?;
        let count = self.stats.reject_counter(reason).load(Ordering::Relaxed) + 1;
        let scoped = ScopedPdu {
            context_engine_id: self.engine_id.clone(),
            context_name: Vec::new(),
            pdu: Pdu {
                kind: PduType::Report,
                request_id,
                error_status: 0,
                error_index: 0,
                varbinds: vec![(oid, Value::Counter32(count as u32))],
            },
        };
        let params = UsmParams {
            engine_id: self.engine_id.clone(),
            boots: self.boots,
            time: self.engine_time(),
            user: user.to_vec(),
            ..UsmParams::default()
        };
        self.salt = self.salt.wrapping_add(1);
        let reply = usm::seal(msg_id, 65_507, 0, params, keys, self.salt, &scoped).ok()?;
        Some(Outcome::Report { reply, reason })
    }

    fn handle_v3(&mut self, buf: &[u8], from: IpAddr, now: Instant) -> Outcome {
        let Ok(m) = pdu::decode_v3(buf) else {
            return Outcome::Rejected(Reject::Malformed);
        };
        if self.limiter.blocked(from, now) {
            return Outcome::Rejected(Reject::RateLimited);
        }
        let reportable = m.flags & flags::REPORTABLE != 0;
        let level = m.flags & (flags::AUTH | flags::PRIV);
        let no_keys = LocalKeys {
            auth: None,
            privacy: None,
        };
        if reportable && m.usm.engine_id != self.engine_id {
            // Engine discovery (RFC 3414 section 4), or a sender holding a
            // stale engine ID from before our restart.
            self.limiter.fail(from, now);
            let request_id = match m.data {
                MsgData::Plain(b) => pdu::decode_scoped_pdu(b).map_or(0, |s| s.pdu.request_id),
                MsgData::Encrypted(_) => 0,
            };
            let user = m.usm.user.clone();
            return self
                .report(
                    m.msg_id,
                    request_id,
                    4,
                    &user,
                    &no_keys,
                    Reject::UnknownEngineId,
                )
                .unwrap_or(Outcome::Rejected(Reject::UnknownEngineId));
        }
        if m.usm.engine_id.is_empty() {
            return self.fail(from, now, Reject::UnknownEngineId);
        }
        // Candidate users: same name; for traps, pinned to this engine or
        // unpinned (pinned first).
        let named: Vec<usize> = (0..self.users.len())
            .filter(|&i| self.users[i].name == m.usm.user)
            .collect();
        if named.is_empty() {
            return self.fail(from, now, Reject::UnknownUser);
        }
        let mut candidates: Vec<usize> = if reportable {
            named
        } else {
            let pinned = named
                .iter()
                .copied()
                .filter(|&i| self.users[i].pin.as_deref() == Some(m.usm.engine_id.as_slice()));
            let unpinned = named
                .iter()
                .copied()
                .filter(|&i| self.users[i].pin.is_none());
            pinned.chain(unpinned).collect()
        };
        if candidates.is_empty() {
            return self.fail(from, now, Reject::UnknownEngineId);
        }
        candidates.retain(|&i| self.users[i].level() == level);
        if candidates.is_empty() {
            return self.fail(from, now, Reject::UnsupportedSecLevel);
        }
        candidates.truncate(MAX_CANDIDATES);
        let engine = m.usm.engine_id.clone();
        let mut last = Reject::WrongDigest;
        let mut found = None;
        for &i in &candidates {
            let keys = match self.cache.get(i, &engine) {
                Some(e) => e.keys.clone(),
                None => self.users[i].localize(&engine),
            };
            match usm::open(buf, &keys) {
                Ok(o) => {
                    found = Some((i, keys, o));
                    break;
                }
                Err(OpenError::BadDigest) => last = Reject::WrongDigest,
                Err(OpenError::Crypto(_)) => last = Reject::DecryptionError,
                Err(OpenError::Decode(_)) if level & flags::PRIV != 0 => {
                    last = Reject::DecryptionError;
                }
                Err(OpenError::Decode(_)) => last = Reject::Malformed,
                Err(OpenError::MissingKey) => last = Reject::UnsupportedSecLevel,
            }
        }
        let Some((user_idx, keys, opened)) = found else {
            return self.fail(from, now, last);
        };
        let authenticated = level & flags::AUTH != 0;
        let (boots, time) = (opened.usm.boots, opened.usm.time);
        if authenticated && reportable {
            // We are authoritative (RFC 3414 3.2 step 7a).
            let ours = self.engine_time();
            if boots != self.boots
                || boots == BOOTS_LATCHED
                || time.abs_diff(ours) > TIME_WINDOW_SECS
            {
                self.limiter.fail(from, now);
                let auth_only = LocalKeys {
                    auth: keys.auth.clone(),
                    privacy: None,
                };
                let user = m.usm.user.clone();
                return self
                    .report(
                        opened.msg_id,
                        opened.scoped.pdu.request_id,
                        2,
                        &user,
                        &auth_only,
                        Reject::NotInTimeWindow,
                    )
                    .unwrap_or(Outcome::Rejected(Reject::NotInTimeWindow));
            }
        }
        if self.cache.get(user_idx, &engine).is_none() {
            self.cache.insert(user_idx, &engine, keys.clone());
        }
        let Some(entry) = self.cache.get(user_idx, &engine) else {
            return Outcome::Rejected(Reject::Malformed);
        };
        if authenticated && !reportable {
            // The sender is authoritative (RFC 3414 3.2 step 7b, without
            // clock extrapolation): refuse anything older than the
            // newest (boots, time) seen minus the window.
            let stale = boots == BOOTS_LATCHED
                || entry.latest.is_some_and(|(b, t)| {
                    boots < b || (boots == b && time.saturating_add(TIME_WINDOW_SECS) < t)
                });
            if stale {
                return self.fail(from, now, Reject::NotInTimeWindow);
            }
            if entry
                .latest
                .is_none_or(|(b, t)| boots > b || (boots == b && time > t))
            {
                entry.latest = Some((boots, time));
            }
        }
        let pdu_ok = if reportable {
            opened.scoped.pdu.kind == PduType::InformRequest
        } else {
            opened.scoped.pdu.kind == PduType::TrapV2
        };
        if !pdu_ok {
            return Outcome::Rejected(Reject::UnsupportedPdu);
        }
        let user_name = String::from_utf8_lossy(&m.usm.user).into_owned();
        let reply = if reportable {
            let ack = ScopedPdu {
                context_engine_id: opened.scoped.context_engine_id.clone(),
                context_name: opened.scoped.context_name.clone(),
                pdu: Pdu {
                    kind: PduType::Response,
                    request_id: opened.scoped.pdu.request_id,
                    error_status: 0,
                    error_index: 0,
                    varbinds: opened.scoped.pdu.varbinds.clone(),
                },
            };
            let params = UsmParams {
                engine_id: self.engine_id.clone(),
                boots: self.boots,
                time: self.engine_time(),
                user: m.usm.user.clone(),
                ..UsmParams::default()
            };
            self.salt = self.salt.wrapping_add(1);
            usm::seal(opened.msg_id, 65_507, 0, params, &keys, self.salt, &ack).ok()
        } else {
            None
        };
        let engine_id = if reportable {
            opened.scoped.context_engine_id
        } else {
            engine
        };
        Outcome::Accepted {
            notification: Notification {
                version: version::V3,
                inform: reportable,
                varbinds: opened.scoped.pdu.varbinds,
                user: Some(user_name),
                engine_id: Some(engine_id),
                agent_addr: None,
            },
            reply,
        }
    }
}
