//! In-process fake SNMP agent for loopback tests. Serves a
//! `BTreeMap<Oid, Value>` over UDP on 127.0.0.1:0 and answers
//! Get/GetNext/GetBulk for v1, v2c and (one user) v3 USM.

use std::collections::BTreeMap;
use std::net::{SocketAddr, UdpSocket};
use std::ops::Bound;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::Instant;

use crate::ber::{Oid, Value};
use crate::pdu::{
    self, Pdu, PduType, ScopedPdu, UsmParams, decode_community, decode_v3, encode_community, flags,
    version,
};
use crate::usm::{self, AuthProtocol, LocalKeys, OpenError, PrivProtocol};

/// SNMPv3 user served by the agent.
#[derive(Clone)]
pub struct V3User {
    pub name: String,
    pub auth: Option<(AuthProtocol, String)>,
    pub privacy: Option<(PrivProtocol, String)>,
}

#[derive(Clone)]
pub struct AgentConfig {
    pub community: String,
    pub data: BTreeMap<Oid, Value>,
    pub v3: Option<V3User>,
    pub engine_id: Vec<u8>,
    pub boots: u32,
    /// Ignore the first N requests (to exercise retries).
    pub drop_first: usize,
    /// Before each real answer, send garbage and a response with a wrong
    /// request ID.
    pub stray: bool,
    /// GetNext/GetBulk always return sysDescr.0 (a looping agent).
    pub broken_next: bool,
    /// GetBulk with max-repetitions above this answers tooBig.
    pub too_big_above: Option<i32>,
    /// Agent's engine time starts here (to force notInTimeWindow).
    pub time_offset: u32,
    /// Per-VLAN views (Cisco): community `community@N` or v3 context
    /// `vlan-N` answer from `contexts["N"]`.
    pub contexts: BTreeMap<String, BTreeMap<Oid, Value>>,
}

impl AgentConfig {
    pub fn new(data: BTreeMap<Oid, Value>) -> Self {
        Self {
            community: "public".into(),
            data,
            v3: None,
            engine_id: vec![0x80, 0x00, 0x1f, 0x88, 0x80, 1, 2, 3, 4, 5, 6, 7, 8],
            boots: 7,
            drop_first: 0,
            stray: false,
            broken_next: false,
            too_big_above: None,
            time_offset: 1000,
            contexts: BTreeMap::new(),
        }
    }
}

pub struct Agent {
    pub addr: SocketAddr,
    pub requests: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Agent {
    pub fn start(cfg: AgentConfig) -> Self {
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind loopback");
        let addr = sock.local_addr().expect("addr");
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(AtomicUsize::new(0));
        let (s2, r2) = (stop.clone(), requests.clone());
        let handle = std::thread::spawn(move || run(sock, cfg, &s2, &r2));
        Self {
            addr,
            requests,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wake the blocking recv. (No read timeout is used: on Windows a
        // receive timeout racing an arriving datagram can lose it.)
        if let Ok(s) = UdpSocket::bind("127.0.0.1:0") {
            let _ = s.send_to(&[], self.addr);
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct State {
    cfg: AgentConfig,
    keys: Option<LocalKeys>,
    started: Instant,
    salt: u64,
}

impl State {
    fn time(&self) -> u32 {
        self.cfg.time_offset + self.started.elapsed().as_secs() as u32
    }
}

fn run(sock: UdpSocket, cfg: AgentConfig, stop: &AtomicBool, requests: &AtomicUsize) {
    let keys = cfg.v3.as_ref().map(|u| {
        let auth = u.auth.as_ref().map(|(p, pw)| {
            let ku = usm::password_to_key(*p, pw.as_bytes()).expect("auth pw");
            (*p, usm::localize_key(*p, &ku, &cfg.engine_id))
        });
        let privacy = match (&u.auth, &u.privacy) {
            (Some((ap, _)), Some((pp, pw))) => {
                let ku = usm::password_to_key(*ap, pw.as_bytes()).expect("priv pw");
                Some((*pp, usm::localize_key(*ap, &ku, &cfg.engine_id)))
            }
            _ => None,
        };
        LocalKeys { auth, privacy }
    });
    let mut st = State {
        cfg,
        keys,
        started: Instant::now(),
        salt: 0x1234_5678,
    };
    let mut buf = vec![0u8; 65_535];
    while !stop.load(Ordering::SeqCst) {
        let Ok((n, peer)) = sock.recv_from(&mut buf) else {
            continue;
        };
        if stop.load(Ordering::SeqCst) {
            break;
        }
        let seen = requests.fetch_add(1, Ordering::SeqCst);
        if seen < st.cfg.drop_first {
            continue;
        }
        let Some((reply, stray)) = handle(&mut st, &buf[..n]) else {
            continue;
        };
        if st.cfg.stray {
            let _ = sock.send_to(&[0x30, 0x03, 0x02, 0x01], peer);
            if let Some(s) = stray {
                let _ = sock.send_to(&s, peer);
            }
        }
        let _ = sock.send_to(&reply, peer);
    }
}

/// Returns (reply, optional stray reply with a wrong request ID).
fn handle(st: &mut State, buf: &[u8]) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    match pdu::peek_version(buf).ok()? {
        version::V1 | version::V2C => {
            let m = decode_community(buf).ok()?;
            let data = if m.community == st.cfg.community.as_bytes() {
                &st.cfg.data
            } else {
                // `community@N`: VLAN N's view; anything else is a bad
                // community, and real agents stay silent on those.
                let text = std::str::from_utf8(&m.community).ok()?;
                let vlan = text
                    .strip_prefix(st.cfg.community.as_str())?
                    .strip_prefix('@')?;
                st.cfg.contexts.get(vlan)?
            };
            let resp = serve(&st.cfg, data, &m.pdu, m.version == version::V1);
            let mut stray = resp.clone();
            stray.request_id = stray.request_id.wrapping_add(1);
            stray.varbinds = vec![];
            Some((
                encode_community(m.version, &m.community, &resp),
                Some(encode_community(m.version, &m.community, &stray)),
            ))
        }
        version::V3 => handle_v3(st, buf).map(|r| (r, None)),
        _ => None,
    }
}

fn report(
    st: &mut State,
    msg_id: i32,
    oid_arc: u32,
    keys: &LocalKeys,
    user: &[u8],
) -> Option<Vec<u8>> {
    let oid = Oid::new(&[1, 3, 6, 1, 6, 3, 15, 1, 1, oid_arc, 0]).ok()?;
    let scoped = ScopedPdu {
        context_engine_id: st.cfg.engine_id.clone(),
        context_name: vec![],
        pdu: Pdu {
            kind: PduType::Report,
            request_id: 0,
            error_status: 0,
            error_index: 0,
            varbinds: vec![(oid, Value::Counter32(1))],
        },
    };
    let usm_params = UsmParams {
        engine_id: st.cfg.engine_id.clone(),
        boots: st.cfg.boots,
        time: st.time(),
        user: user.to_vec(),
        ..UsmParams::default()
    };
    st.salt += 1;
    usm::seal(msg_id, 65_507, 0, usm_params, keys, st.salt, &scoped).ok()
}

fn handle_v3(st: &mut State, buf: &[u8]) -> Option<Vec<u8>> {
    let m = decode_v3(buf).ok()?;
    let none = LocalKeys {
        auth: None,
        privacy: None,
    };
    if m.usm.engine_id.is_empty() {
        return report(st, m.msg_id, 4, &none, &[]); // unknownEngineIDs
    }
    let user = st.cfg.v3.clone()?;
    if m.usm.user != user.name.as_bytes() {
        return report(st, m.msg_id, 3, &none, &m.usm.user);
    }
    let keys = st.keys.clone()?;
    if m.usm.engine_id != st.cfg.engine_id {
        return report(st, m.msg_id, 4, &none, &m.usm.user);
    }
    if m.flags & (flags::AUTH | flags::PRIV) != keys.flags() {
        return report(st, m.msg_id, 1, &none, &m.usm.user); // unsupportedSecLevels
    }
    let opened = match usm::open(buf, &keys) {
        Ok(o) => o,
        Err(OpenError::BadDigest) => return report(st, m.msg_id, 5, &none, &m.usm.user),
        Err(OpenError::Crypto(_)) => return report(st, m.msg_id, 6, &none, &m.usm.user),
        Err(_) => return None,
    };
    if keys.auth.is_some() {
        let now = st.time();
        if opened.usm.boots != st.cfg.boots || opened.usm.time.abs_diff(now) > 150 {
            let auth_only = LocalKeys {
                auth: keys.auth.clone(),
                privacy: None,
            };
            return report(st, m.msg_id, 2, &auth_only, &m.usm.user);
        }
    }
    let data = std::str::from_utf8(&opened.scoped.context_name)
        .ok()
        .and_then(|c| c.strip_prefix("vlan-"))
        .and_then(|v| st.cfg.contexts.get(v))
        .unwrap_or(&st.cfg.data);
    let resp = serve(&st.cfg, data, &opened.scoped.pdu, false);
    let scoped = ScopedPdu {
        context_engine_id: st.cfg.engine_id.clone(),
        context_name: opened.scoped.context_name,
        pdu: resp,
    };
    let usm_params = UsmParams {
        engine_id: st.cfg.engine_id.clone(),
        boots: st.cfg.boots,
        time: st.time(),
        user: m.usm.user.clone(),
        ..UsmParams::default()
    };
    st.salt += 1;
    usm::seal(m.msg_id, 65_507, 0, usm_params, &keys, st.salt, &scoped).ok()
}

fn next_after<'a>(data: &'a BTreeMap<Oid, Value>, oid: &Oid) -> Option<(&'a Oid, &'a Value)> {
    data.range((Bound::Excluded(oid.clone()), Bound::Unbounded))
        .next()
}

fn serve(cfg: &AgentConfig, data: &BTreeMap<Oid, Value>, req: &Pdu, v1: bool) -> Pdu {
    let mut resp = Pdu {
        kind: PduType::Response,
        request_id: req.request_id,
        error_status: 0,
        error_index: 0,
        varbinds: Vec::new(),
    };
    let fail = |mut r: Pdu, status: i32, idx: usize| {
        r.error_status = status;
        r.error_index = idx as i32 + 1;
        r.varbinds = req.varbinds.clone();
        r
    };
    let next = |o: &Oid| -> Option<(Oid, Value)> {
        if cfg.broken_next {
            return Some(("1.3.6.1.2.1.1.1.0".parse().ok()?, Value::Integer(1)));
        }
        next_after(data, o).map(|(a, b)| (a.clone(), b.clone()))
    };
    match req.kind {
        PduType::GetRequest => {
            for (i, (o, _)) in req.varbinds.iter().enumerate() {
                match data.get(o) {
                    Some(v) => resp.varbinds.push((o.clone(), v.clone())),
                    None if v1 => return fail(resp, 2, i),
                    None => resp.varbinds.push((o.clone(), Value::NoSuchObject)),
                }
            }
        }
        PduType::GetNextRequest => {
            for (i, (o, _)) in req.varbinds.iter().enumerate() {
                match next(o) {
                    Some(vb) => resp.varbinds.push(vb),
                    None if v1 => return fail(resp, 2, i),
                    None => resp.varbinds.push((o.clone(), Value::EndOfMibView)),
                }
            }
        }
        PduType::GetBulkRequest if !v1 => {
            if let Some(limit) = cfg.too_big_above
                && req.error_index > limit
            {
                resp.error_status = 1;
                return resp;
            }
            let nr = (req.error_status.max(0) as usize).min(req.varbinds.len());
            let mr = req.error_index.max(0) as usize;
            for (o, _) in &req.varbinds[..nr] {
                resp.varbinds
                    .push(next(o).unwrap_or((o.clone(), Value::EndOfMibView)));
            }
            let mut cursors: Vec<Oid> = req.varbinds[nr..].iter().map(|(o, _)| o.clone()).collect();
            'outer: for _ in 0..mr {
                let mut all_end = true;
                for c in cursors.iter_mut() {
                    match next(c) {
                        Some((o, v)) => {
                            *c = o.clone();
                            resp.varbinds.push((o, v));
                            all_end = false;
                        }
                        None => resp.varbinds.push((c.clone(), Value::EndOfMibView)),
                    }
                }
                if all_end || resp.varbinds.len() > 1000 {
                    break 'outer;
                }
            }
        }
        _ => {
            resp.error_status = 5; // genErr
        }
    }
    resp
}
