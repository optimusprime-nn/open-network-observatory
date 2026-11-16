//! Blocking UDP SNMP client.

use std::fmt;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::ber::{Oid, Value};
use crate::error::{Error, ReportKind, Result};
use crate::pdu::{self, Pdu, PduType, ScopedPdu, UsmParams, flags, version};
use crate::usm::{self, AuthProtocol, LocalKeys, OpenError, PrivProtocol};

/// Largest datagram we accept and the msgMaxSize we advertise.
const MAX_DATAGRAM: usize = 65_507;
const NO_SUCH_NAME: i32 = 2;
const TOO_BIG: i32 = 1;

/// Credentials for one SNMP attempt. `Debug` redacts secrets.
#[derive(Clone, PartialEq, Eq)]
pub enum Credentials {
    /// SNMPv1 community.
    V1 {
        /// Community string.
        community: String,
    },
    /// SNMPv2c community.
    V2c {
        /// Community string.
        community: String,
    },
    /// SNMPv3 USM user.
    V3 {
        /// Security name.
        user: String,
        /// Authentication protocol and password (`None` = noAuthNoPriv).
        auth: Option<(AuthProtocol, String)>,
        /// Privacy protocol and password (requires `auth`).
        privacy: Option<(PrivProtocol, String)>,
    },
}

impl Credentials {
    /// SNMPv2c with the given community.
    pub fn v2c(community: impl Into<String>) -> Self {
        Self::V2c {
            community: community.into(),
        }
    }

    /// SNMPv1 with the given community.
    pub fn v1(community: impl Into<String>) -> Self {
        Self::V1 {
            community: community.into(),
        }
    }

    /// Short label safe to log: "v1", "v2c", "v3 noAuthNoPriv" etc.
    pub fn label(&self) -> &'static str {
        match self {
            Self::V1 { .. } => "v1",
            Self::V2c { .. } => "v2c",
            Self::V3 { auth: None, .. } => "v3 noAuthNoPriv",
            Self::V3 { privacy: None, .. } => "v3 authNoPriv",
            Self::V3 { .. } => "v3 authPriv",
        }
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V1 { .. } => f.write_str("V1 { community: <redacted> }"),
            Self::V2c { .. } => f.write_str("V2c { community: <redacted> }"),
            Self::V3 {
                user,
                auth,
                privacy,
            } => f
                .debug_struct("V3")
                .field("user", user)
                .field("auth", &auth.as_ref().map(|(p, _)| p))
                .field("privacy", &privacy.as_ref().map(|(p, _)| p))
                .finish_non_exhaustive(),
        }
    }
}

/// Client tuning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientConfig {
    /// Per-attempt response timeout.
    pub timeout: Duration,
    /// Additional attempts after the first.
    pub retries: u32,
    /// GetBulk max-repetitions used by [`Client::walk`].
    pub max_repetitions: u32,
    /// Row cap for [`Client::walk`]; exceeding it is [`Error::WalkLimit`].
    pub max_walk_rows: usize,
}

impl Default for ClientConfig {
    /// Matches the `[snmp]` defaults in docs/CONFIG.md.
    fn default() -> Self {
        Self {
            timeout: Duration::from_millis(1500),
            retries: 1,
            max_repetitions: 20,
            max_walk_rows: 100_000,
        }
    }
}

/// SNMPv3 engine state learned by discovery.
#[derive(Clone)]
struct Engine {
    id: Vec<u8>,
    boots: u32,
    time: u32,
    learned: Instant,
    keys: LocalKeys,
}

impl Engine {
    fn now_time(&self) -> u32 {
        let elapsed = u32::try_from(self.learned.elapsed().as_secs()).unwrap_or(u32::MAX);
        self.time.saturating_add(elapsed).min(i32::MAX as u32)
    }
}

struct Usm {
    user: Vec<u8>,
    /// Non-localized keys (Ku) derived from the passwords.
    auth: Option<(AuthProtocol, Vec<u8>)>,
    privacy: Option<(PrivProtocol, Vec<u8>)>,
    engine: Mutex<Option<Engine>>,
}

impl Usm {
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

enum Security {
    Community { version: i64, community: Vec<u8> },
    Usm(Box<Usm>),
}

/// A blocking SNMP client bound to one agent.
///
/// `Client` is `Send + Sync`, but it owns a single socket: two threads issuing
/// requests on the same client at once may each discard the other's response
/// as stray and then time out. Use one client per thread (they are cheap for
/// v1/v2c; for v3 each one repeats engine discovery).
pub struct Client {
    socket: UdpSocket,
    target: SocketAddr,
    security: Security,
    /// SNMPv3 context name (Cisco `vlan-N` for one VLAN's bridge tables).
    context: Vec<u8>,
    cfg: ClientConfig,
    next_id: AtomicU32,
    salt: AtomicU64,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("target", &self.target)
            .field("version", &self.version_label())
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

/// Unpredictable 64-bit seed. std's `RandomState` keys come from the OS
/// random source (e.g. BCryptGenRandom, getrandom); mixing in the clock
/// keeps successive clients distinct.
pub(crate) fn seed() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x5eed);
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(t);
    h.finish()
}

impl Client {
    /// Create a client. Binds an ephemeral UDP socket of the target's address
    /// family and connects it to `target`, so the OS discards datagrams from
    /// other sources. SNMPv3 passwords are converted to keys here (about 1 MiB
    /// of hashing per password); engine discovery happens on the first request.
    pub fn new(target: SocketAddr, credentials: Credentials, cfg: ClientConfig) -> Result<Self> {
        let security = match credentials {
            Credentials::V1 { community } => Security::Community {
                version: version::V1,
                community: community.into_bytes(),
            },
            Credentials::V2c { community } => Security::Community {
                version: version::V2C,
                community: community.into_bytes(),
            },
            Credentials::V3 {
                user,
                auth,
                privacy,
            } => {
                if user.is_empty() || user.len() > pdu::MAX_ENGINE_ID {
                    return Err(Error::Config("SNMPv3 user name must be 1..=32 octets"));
                }
                if privacy.is_some() && auth.is_none() {
                    return Err(Error::Config("SNMPv3 privacy requires authentication"));
                }
                let auth_ku = match &auth {
                    Some((p, pw)) => Some((*p, usm::password_to_key(*p, pw.as_bytes())?)),
                    None => None,
                };
                let priv_ku = match (&auth, &privacy) {
                    (Some((ap, _)), Some((pp, pw))) => {
                        Some((*pp, usm::password_to_key(*ap, pw.as_bytes())?))
                    }
                    _ => None,
                };
                Security::Usm(Box::new(Usm {
                    user: user.into_bytes(),
                    auth: auth_ku,
                    privacy: priv_ku,
                    engine: Mutex::new(None),
                }))
            }
        };
        let bind: SocketAddr = match target {
            SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
            SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        let socket = UdpSocket::bind(bind)?;
        socket.connect(target)?;
        let s = seed();
        Ok(Self {
            socket,
            target,
            security,
            context: Vec::new(),
            cfg,
            next_id: AtomicU32::new((s as u32) & 0x7fff_ffff),
            salt: AtomicU64::new(s.rotate_left(17)),
        })
    }

    /// A client for one VLAN's view of a Cisco IOS agent, whose bridge
    /// tables (BRIDGE-MIB) show only VLAN 1 by default: the community
    /// `community@vlan` on v1/v2c, the context `vlan-N` on v3 (the agent's
    /// group must allow it: `snmp-server group G v3 priv context vlan- match
    /// prefix`). Opens its own socket; a v3 client reuses the learned engine.
    pub fn for_vlan(&self, vlan: u16) -> Result<Self> {
        let (security, context) = match &self.security {
            Security::Community { version, community } => {
                let mut c = community.clone();
                c.extend_from_slice(format!("@{vlan}").as_bytes());
                (
                    Security::Community {
                        version: *version,
                        community: c,
                    },
                    Vec::new(),
                )
            }
            Security::Usm(u) => (
                Security::Usm(Box::new(Usm {
                    user: u.user.clone(),
                    auth: u.auth.clone(),
                    privacy: u.privacy.clone(),
                    engine: Mutex::new(lock(&u.engine).clone()),
                })),
                format!("vlan-{vlan}").into_bytes(),
            ),
        };
        let bind: SocketAddr = match self.target {
            SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
            SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        let socket = UdpSocket::bind(bind)?;
        socket.connect(self.target)?;
        let s = seed();
        Ok(Self {
            socket,
            target: self.target,
            security,
            context,
            cfg: self.cfg,
            next_id: AtomicU32::new((s as u32) & 0x7fff_ffff),
            salt: AtomicU64::new(s.rotate_left(17)),
        })
    }

    /// The agent address.
    pub fn target(&self) -> SocketAddr {
        self.target
    }

    /// The configuration in use.
    pub fn config(&self) -> &ClientConfig {
        &self.cfg
    }

    /// "v1", "v2c" or "v3".
    pub fn version_label(&self) -> &'static str {
        match &self.security {
            Security::Community { version, .. } if *version == version::V1 => "v1",
            Security::Community { .. } => "v2c",
            Security::Usm(_) => "v3",
        }
    }

    /// True for SNMPv1 (no GetBulk, no Counter64).
    pub fn is_v1(&self) -> bool {
        matches!(&self.security, Security::Community { version, .. } if *version == version::V1)
    }

    /// SNMPv3 authoritative engine ID, once discovered.
    pub fn engine_id(&self) -> Option<Vec<u8>> {
        match &self.security {
            Security::Usm(u) => lock(&u.engine).as_ref().map(|e| e.id.clone()),
            Security::Community { .. } => None,
        }
    }

    fn new_id(&self) -> i32 {
        loop {
            let v = self.next_id.fetch_add(1, Ordering::Relaxed) & 0x7fff_ffff;
            if v != 0 {
                return v as i32;
            }
        }
    }

    /// GetRequest. Returns the varbinds of the response. On v2c/v3, missing
    /// objects come back as `NoSuchObject`/`NoSuchInstance` values; on v1 the
    /// agent returns `Error::Snmp { status: 2 (noSuchName), .. }`.
    pub fn get(&self, oids: &[Oid]) -> Result<Vec<(Oid, Value)>> {
        self.simple(PduType::GetRequest, oids)
    }

    /// GetNextRequest.
    pub fn get_next(&self, oids: &[Oid]) -> Result<Vec<(Oid, Value)>> {
        self.simple(PduType::GetNextRequest, oids)
    }

    /// GetBulkRequest (v2c/v3 only; SNMPv1 returns `Error::Config`).
    pub fn get_bulk(
        &self,
        non_repeaters: u32,
        max_repetitions: u32,
        oids: &[Oid],
    ) -> Result<Vec<(Oid, Value)>> {
        if self.is_v1() {
            return Err(Error::Config("GetBulk is not available in SNMPv1"));
        }
        let nr = i32::try_from(non_repeaters).unwrap_or(i32::MAX);
        let mr = i32::try_from(max_repetitions).unwrap_or(i32::MAX);
        let p = self.request(PduType::GetBulkRequest, nr, mr, oids)?;
        check_status(&p)?;
        Ok(p.varbinds)
    }

    fn simple(&self, kind: PduType, oids: &[Oid]) -> Result<Vec<(Oid, Value)>> {
        let p = self.request(kind, 0, 0, oids)?;
        check_status(&p)?;
        Ok(p.varbinds)
    }

    /// Walk the subtree under `root` (exclusive), using GetBulk on v2c/v3 and
    /// GetNext on v1. Stops at the end of the subtree or endOfMibView. Fails
    /// with [`Error::NonIncreasing`] if the agent loops and
    /// [`Error::WalkLimit`] past `max_walk_rows`.
    pub fn walk(&self, root: &Oid) -> Result<Vec<(Oid, Value)>> {
        let mut rows: Vec<(Oid, Value)> = Vec::new();
        let mut cursor = root.clone();
        let mut reps = self.cfg.max_repetitions.max(1);
        loop {
            let batch = if self.is_v1() {
                let p =
                    self.request(PduType::GetNextRequest, 0, 0, std::slice::from_ref(&cursor))?;
                if p.error_status == NO_SUCH_NAME {
                    return Ok(rows);
                }
                check_status(&p)?;
                p.varbinds
            } else {
                let mr = i32::try_from(reps).unwrap_or(i32::MAX);
                let p = self.request(
                    PduType::GetBulkRequest,
                    0,
                    mr,
                    std::slice::from_ref(&cursor),
                )?;
                if p.error_status == TOO_BIG && reps > 1 {
                    reps /= 2;
                    continue;
                }
                check_status(&p)?;
                p.varbinds
            };
            if batch.is_empty() {
                return Ok(rows);
            }
            for (oid, value) in batch {
                if matches!(value, Value::EndOfMibView)
                    || !oid.starts_with(root)
                    || oid.len() <= root.len()
                {
                    return Ok(rows);
                }
                if oid <= cursor {
                    return Err(Error::NonIncreasing {
                        previous: cursor,
                        next: oid,
                    });
                }
                if rows.len() >= self.cfg.max_walk_rows {
                    return Err(Error::WalkLimit(self.cfg.max_walk_rows));
                }
                cursor = oid.clone();
                rows.push((oid, value));
            }
        }
    }

    /// Send one request PDU and wait for the matching response.
    fn request(&self, kind: PduType, a: i32, b: i32, oids: &[Oid]) -> Result<Pdu> {
        let varbinds: Vec<(Oid, Value)> = oids.iter().map(|o| (o.clone(), Value::Null)).collect();
        match &self.security {
            Security::Community { version, community } => {
                let id = self.new_id();
                let pdu = Pdu {
                    kind,
                    request_id: id,
                    error_status: a,
                    error_index: b,
                    varbinds,
                };
                let msg = pdu::encode_community(*version, community, &pdu);
                self.exchange(&msg, |buf| {
                    let m = pdu::decode_community(buf).ok()?;
                    (m.version == *version
                        && m.pdu.request_id == id
                        && m.pdu.kind == PduType::Response)
                        .then_some(Ok(m.pdu))
                })
            }
            Security::Usm(u) => self.request_v3(u, kind, a, b, varbinds),
        }
    }

    fn request_v3(
        &self,
        u: &Usm,
        kind: PduType,
        a: i32,
        b: i32,
        varbinds: Vec<(Oid, Value)>,
    ) -> Result<Pdu> {
        let mut engine = self.engine(u)?;
        let mut resynced = false;
        loop {
            let id = self.new_id();
            let msg_id = self.new_id();
            let scoped = ScopedPdu {
                context_engine_id: engine.id.clone(),
                context_name: self.context.clone(),
                pdu: Pdu {
                    kind,
                    request_id: id,
                    error_status: a,
                    error_index: b,
                    varbinds: varbinds.clone(),
                },
            };
            let params = UsmParams {
                engine_id: engine.id.clone(),
                boots: engine.boots,
                time: engine.now_time(),
                user: u.user.clone(),
                ..UsmParams::default()
            };
            let salt = self.salt.fetch_add(1, Ordering::Relaxed);
            let msg = usm::seal(
                msg_id,
                MAX_DATAGRAM as i32,
                flags::REPORTABLE,
                params,
                &engine.keys,
                salt,
                &scoped,
            )?;
            let want = engine.keys.flags();
            let opened = self.exchange(&msg, |buf| {
                let o = match usm::open(buf, &engine.keys) {
                    Ok(o) => o,
                    // Undecodable, forged or wrongly keyed: treat as stray.
                    Err(OpenError::Decode(_) | OpenError::BadDigest | OpenError::MissingKey) => {
                        return None;
                    }
                    Err(OpenError::Crypto(e)) => return Some(Err(e)),
                };
                if o.msg_id != msg_id {
                    return None;
                }
                let level = o.flags & (flags::AUTH | flags::PRIV);
                match o.scoped.pdu.kind {
                    PduType::Report => Some(Ok(o)),
                    PduType::Response if level == want && o.scoped.pdu.request_id == id => {
                        Some(Ok(o))
                    }
                    _ => None,
                }
            })?;
            let authenticated = opened.flags & flags::AUTH != 0;
            if authenticated && opened.usm.engine_id == engine.id {
                engine.boots = opened.usm.boots;
                engine.time = opened.usm.time;
                engine.learned = Instant::now();
                self.store_engine(u, &engine);
            }
            if opened.scoped.pdu.kind == PduType::Report {
                let kind =
                    ReportKind::from_report_oid(opened.scoped.pdu.varbinds.first().map(|(o, _)| o));
                if kind == ReportKind::NotInTimeWindow && authenticated && !resynced {
                    resynced = true;
                    continue;
                }
                if kind == ReportKind::UnknownEngineId && !resynced {
                    // Agent rebooted with a new engine ID: rediscover once.
                    *lock(&u.engine) = None;
                    engine = self.engine(u)?;
                    resynced = true;
                    continue;
                }
                return Err(Error::Report(kind));
            }
            return Ok(opened.scoped.pdu);
        }
    }

    fn store_engine(&self, u: &Usm, e: &Engine) {
        *lock(&u.engine) = Some(e.clone());
    }

    /// Return the cached engine, discovering it if needed (RFC 3414 section 4).
    fn engine(&self, u: &Usm) -> Result<Engine> {
        if let Some(e) = lock(&u.engine).as_ref() {
            return Ok(e.clone());
        }
        let msg_id = self.new_id();
        let id = self.new_id();
        let scoped = ScopedPdu {
            context_engine_id: Vec::new(),
            context_name: Vec::new(),
            pdu: Pdu {
                kind: PduType::GetRequest,
                request_id: id,
                error_status: 0,
                error_index: 0,
                varbinds: Vec::new(),
            },
        };
        let none = LocalKeys {
            auth: None,
            privacy: None,
        };
        let msg = usm::seal(
            msg_id,
            MAX_DATAGRAM as i32,
            flags::REPORTABLE,
            UsmParams::default(),
            &none,
            0,
            &scoped,
        )?;
        let report = self.exchange(&msg, |buf| {
            let m = pdu::decode_v3(buf).ok()?;
            if m.msg_id != msg_id || m.usm.engine_id.is_empty() {
                return None;
            }
            Some(Ok(m.usm))
        })?;
        let e = Engine {
            keys: u.localize(&report.engine_id),
            id: report.engine_id,
            boots: report.boots,
            time: report.time,
            learned: Instant::now(),
        };
        self.store_engine(u, &e);
        Ok(e)
    }

    /// Send `msg` up to `1 + retries` times; `accept` returns `None` for
    /// datagrams that are not the answer (stray or stale responses).
    fn exchange<T>(
        &self,
        msg: &[u8],
        mut accept: impl FnMut(&[u8]) -> Option<Result<T>>,
    ) -> Result<T> {
        let mut buf = vec![0u8; MAX_DATAGRAM + 1];
        for _ in 0..=self.cfg.retries {
            self.socket.send(msg)?;
            let deadline = Instant::now() + self.cfg.timeout;
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                self.socket
                    .set_read_timeout(Some(remaining.max(Duration::from_millis(1))))?;
                match self.socket.recv(&mut buf) {
                    Ok(n) => {
                        if n > MAX_DATAGRAM {
                            continue;
                        }
                        if let Some(r) = buf.get(..n).and_then(&mut accept) {
                            return r;
                        }
                    }
                    Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                        break;
                    }
                    // Windows reports ICMP port-unreachable as a reset on the
                    // next recv; Linux as ConnectionRefused. Keep waiting.
                    Err(e)
                        if matches!(
                            e.kind(),
                            ErrorKind::ConnectionReset | ErrorKind::ConnectionRefused
                        ) =>
                    {
                        std::thread::sleep(Duration::from_millis(5).min(remaining));
                    }
                    Err(e) => return Err(Error::Io(e)),
                }
            }
        }
        Err(Error::Timeout)
    }
}

fn check_status(p: &Pdu) -> Result<()> {
    if p.error_status != 0 {
        return Err(Error::Snmp {
            status: p.error_status,
            index: p.error_index,
        });
    }
    Ok(())
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}
