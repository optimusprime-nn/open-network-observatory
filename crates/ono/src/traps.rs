//! SNMP trap and inform receiver (SNMPv1, SNMPv2c, SNMPv3/USM).
//!
//! Well-known traps (RFC 3418 / IF-MIB: coldStart, warmStart, linkDown,
//! linkUp, authenticationFailure) become events; every trap is also stored
//! as a log line (app `snmptrap`) so it shows on the Logs page and in the
//! device panel. Informs are acknowledged. Protocol handling (community
//! filter, SNMPv1 to SNMPv2 translation, USM, engine discovery, rate
//! limiting) lives in [`ono_snmp::notify`]; this module owns the socket and
//! the store. Events are attributed to the UDP source address, never to the
//! SNMPv1 agent-addr field (which the sender can set to anything).

use crate::{
    config::{TrapV3, Traps as Config},
    log,
};
use ono_snmp::{
    AuthProtocol, Oid, PrivProtocol, Value,
    notify::{Outcome, Receiver, ReceiverConfig, Stats, StatsSnapshot, V3User},
};
use ono_store::{Severity, Store, SyslogMessage, now_ms};
use serde::Serialize;
use std::{
    net::UdpSocket,
    panic::AssertUnwindSafe,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

const SNMP_TRAP_OID: &str = "1.3.6.1.6.3.1.1.4.1.0";
const SNMP_TRAP_ADDRESS: &str = "1.3.6.1.6.3.18.1.3.0";
const SNMP_TRAP_ENTERPRISE: &str = "1.3.6.1.6.3.1.1.4.3.0";
const IF_INDEX: &str = "1.3.6.1.2.1.2.2.1.1";
const IF_DESCR: &str = "1.3.6.1.2.1.2.2.1.2";
const IF_NAME: &str = "1.3.6.1.2.1.31.1.1.1.1";
const IF_ALIAS: &str = "1.3.6.1.2.1.31.1.1.1.18";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trap {
    pub name: String,
    pub severity: Option<Severity>,
    /// syslog-style severity for the log line
    pub log_severity: u8,
    pub interface: Option<String>,
    pub summary: String,
}

fn text(v: &Value) -> String {
    match v {
        Value::Integer(i) => i.to_string(),
        Value::OctetString(b) | Value::Opaque(b) => {
            let s = String::from_utf8_lossy(b);
            if s.chars().all(|c| !c.is_control()) {
                s.into_owned()
            } else {
                b.iter()
                    .map(|x| format!("{x:02x}"))
                    .collect::<Vec<_>>()
                    .join(":")
            }
        }
        Value::Null => "null".into(),
        Value::ObjectId(o) => o.to_string(),
        Value::IpAddress(a) => std::net::Ipv4Addr::from(*a).to_string(),
        Value::Counter32(x) | Value::Gauge32(x) => x.to_string(),
        Value::TimeTicks(t) => format!("{:.1}s", f64::from(*t) / 100.0),
        Value::Counter64(x) => x.to_string(),
        Value::NoSuchObject | Value::NoSuchInstance | Value::EndOfMibView => "-".into(),
    }
}

/// Interpret a trap's (SNMPv2-form) varbinds.
pub fn interpret(varbinds: &[(Oid, Value)]) -> Trap {
    let oid_of = |prefix: &str| -> Option<&Value> {
        let p: Oid = prefix.parse().ok()?;
        varbinds
            .iter()
            .find(|(o, _)| o.starts_with(&p))
            .map(|(_, v)| v)
    };
    let trap_oid = oid_of(SNMP_TRAP_OID).and_then(|v| match v {
        Value::ObjectId(o) => Some(o.to_string()),
        _ => None,
    });
    let iface = oid_of(IF_NAME)
        .or_else(|| oid_of(IF_DESCR))
        .map(text)
        .or_else(|| oid_of(IF_INDEX).map(|v| format!("ifIndex {}", text(v))))
        .map(
            |n| match oid_of(IF_ALIAS).map(text).filter(|a| !a.is_empty()) {
                Some(a) => format!("{n} ({a})"),
                None => n,
            },
        );
    let (name, severity, log_severity) = match trap_oid.as_deref() {
        Some("1.3.6.1.6.3.1.1.5.1") => ("coldStart", Some(Severity::Warning), 4),
        Some("1.3.6.1.6.3.1.1.5.2") => ("warmStart", Some(Severity::Warning), 4),
        Some("1.3.6.1.6.3.1.1.5.3") => ("linkDown", Some(Severity::Warning), 3),
        Some("1.3.6.1.6.3.1.1.5.4") => ("linkUp", Some(Severity::Info), 5),
        Some("1.3.6.1.6.3.1.1.5.5") => ("authenticationFailure", Some(Severity::Warning), 4),
        _ => ("trap", None, 5),
    };
    let name = if name == "trap" {
        trap_oid.clone().unwrap_or_else(|| "trap".into())
    } else {
        name.to_string()
    };
    let details: Vec<String> = varbinds
        .iter()
        .filter(|(o, _)| {
            o.to_string() != SNMP_TRAP_OID && !o.to_string().starts_with("1.3.6.1.2.1.1.3")
        })
        .take(12)
        .map(|(o, v)| {
            // RFC 3584 additions from SNMPv1 traps get readable names; the
            // agent-addr is shown as information only.
            let key = match o.to_string().as_str() {
                SNMP_TRAP_ADDRESS => "agent-addr".to_string(),
                SNMP_TRAP_ENTERPRISE => "enterprise".to_string(),
                other => other.to_string(),
            };
            format!("{key}={}", text(v))
        })
        .collect();
    let mut summary = name.clone();
    if let Some(i) = &iface {
        summary = format!("{summary} {i}");
    }
    if !details.is_empty() {
        summary = format!("{summary} [{}]", details.join(" "));
    }
    Trap {
        name,
        severity,
        log_severity,
        interface: iface,
        summary: summary.chars().take(1000).collect(),
    }
}

/// Parse a hex SNMP engine ID (optional `0x` prefix, optional `:` or space
/// separators), 5..=32 octets.
pub fn parse_engine_id(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    let digits: Vec<u8> = s.bytes().filter(|b| *b != b':' && *b != b' ').collect();
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    let out = digits
        .chunks(2)
        .map(|p| {
            let h = char::from(p[0]).to_digit(16)?;
            let l = char::from(p[1]).to_digit(16)?;
            u8::try_from(h * 16 + l).ok()
        })
        .collect::<Option<Vec<u8>>>()?;
    (5..=32).contains(&out.len()).then_some(out)
}

fn v3_user(u: &TrapV3) -> Result<V3User, String> {
    let auth = match u.auth_protocol.as_str() {
        "" => None,
        "md5" => Some(AuthProtocol::Md5),
        "sha" => Some(AuthProtocol::Sha1),
        "sha256" => Some(AuthProtocol::Sha256),
        other => return Err(format!("traps.v3.auth_protocol: {other}")),
    };
    let privacy = match u.priv_protocol.as_str() {
        "" => None,
        "des" => Some(PrivProtocol::Des),
        "aes" => Some(PrivProtocol::Aes128),
        other => return Err(format!("traps.v3.priv_protocol: {other}")),
    };
    let engine_id = if u.engine_id.is_empty() {
        None
    } else {
        Some(
            parse_engine_id(&u.engine_id)
                .ok_or_else(|| format!("traps.v3.engine_id: {}", u.engine_id))?,
        )
    };
    Ok(V3User {
        user: u.user.clone(),
        auth: auth.map(|a| (a, u.auth_password.clone())),
        privacy: privacy.map(|p| (p, u.priv_password.clone())),
        engine_id,
    })
}

/// Build the protocol receiver from `[traps]` (derives SNMPv3 keys).
pub fn receiver(cfg: &Config) -> Result<Receiver, String> {
    let users = cfg.v3.iter().map(v3_user).collect::<Result<Vec<_>, _>>()?;
    Receiver::new(ReceiverConfig {
        communities: cfg
            .communities
            .iter()
            .map(|c| c.as_bytes().to_vec())
            .collect(),
        users,
        engine_id: None,
    })
    .map_err(|e| format!("traps.v3: {e}"))
}

/// Trap receiver counters in API form (`/api/status` "traps" object).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct TrapStats {
    pub received_v1: u64,
    pub received_v2c: u64,
    pub received_v3: u64,
    pub informs_acknowledged: u64,
    pub reports_sent: u64,
    pub rejected: u64,
    pub rejected_too_large: u64,
    pub rejected_malformed: u64,
    pub rejected_unsupported_version: u64,
    pub rejected_unsupported_pdu: u64,
    pub rejected_bad_community: u64,
    pub rejected_unknown_engine_id: u64,
    pub rejected_unknown_user: u64,
    pub rejected_unsupported_sec_level: u64,
    pub rejected_wrong_digest: u64,
    pub rejected_decryption_error: u64,
    pub rejected_not_in_time_window: u64,
    pub rejected_rate_limited: u64,
}

impl From<StatsSnapshot> for TrapStats {
    fn from(s: StatsSnapshot) -> Self {
        Self {
            received_v1: s.received_v1,
            received_v2c: s.received_v2c,
            received_v3: s.received_v3,
            informs_acknowledged: s.informs_acknowledged,
            reports_sent: s.reports_sent,
            rejected: s.rejected(),
            rejected_too_large: s.too_large,
            rejected_malformed: s.malformed,
            rejected_unsupported_version: s.unsupported_version,
            rejected_unsupported_pdu: s.unsupported_pdu,
            rejected_bad_community: s.bad_community,
            rejected_unknown_engine_id: s.unknown_engine_id,
            rejected_unknown_user: s.unknown_user,
            rejected_unsupported_sec_level: s.unsupported_sec_level,
            rejected_wrong_digest: s.wrong_digest,
            rejected_decryption_error: s.decryption_error,
            rejected_not_in_time_window: s.not_in_time_window,
            rejected_rate_limited: s.rate_limited,
        }
    }
}

/// A running trap listener.
#[derive(Debug, Clone)]
pub struct TrapReceiver {
    /// Notifications accepted (all versions); the existing status counter.
    pub received: Arc<AtomicU64>,
    /// Detailed counters.
    pub stats: Arc<Stats>,
    /// Our SNMPv3 engine ID (hex), for informs; random per start.
    #[allow(dead_code)] // for web.rs; see docs/CONFIG.md [traps]
    pub engine_id: String,
}

impl TrapReceiver {
    /// Counter snapshot for the API.
    #[allow(dead_code)] // for web.rs; see docs/CONFIG.md [traps]
    pub fn stats(&self) -> TrapStats {
        self.stats.snapshot().into()
    }
}

/// Start the listener; returns the accepted-notification counter.
pub fn spawn(
    cfg: &Config,
    store: Arc<Store>,
    shutdown: Arc<AtomicBool>,
) -> std::io::Result<Arc<AtomicU64>> {
    start(cfg, store, shutdown).map(|r| r.received)
}

/// Start the listener; returns counters and the engine ID.
pub fn start(
    cfg: &Config,
    store: Arc<Store>,
    shutdown: Arc<AtomicBool>,
) -> std::io::Result<TrapReceiver> {
    let mut rx = receiver(cfg).map_err(std::io::Error::other)?;
    let socket = UdpSocket::bind(&cfg.listen)?;
    socket.set_read_timeout(Some(Duration::from_millis(250)))?;
    let received = Arc::new(AtomicU64::new(0));
    let counter = received.clone();
    let stats = rx.stats();
    let engine_id: String = rx.engine_id().iter().map(|b| format!("{b:02x}")).collect();
    log::info(format!(
        "SNMP trap receiver on udp/{} (SNMPv3 engine ID {engine_id}, {} v3 user(s))",
        socket.local_addr()?,
        cfg.v3.len()
    ));
    thread::Builder::new()
        .name("ono-traps".into())
        .spawn(move || {
            let mut buf = vec![0u8; 65535];
            while !shutdown.load(Ordering::Relaxed) {
                let Ok((n, from)) = socket.recv_from(&mut buf) else {
                    continue;
                };
                let Some(datagram) = buf.get(..n) else {
                    continue;
                };
                let Ok(outcome) =
                    std::panic::catch_unwind(AssertUnwindSafe(|| rx.handle(datagram, from.ip())))
                else {
                    continue;
                };
                let notification = match outcome {
                    Outcome::Accepted {
                        notification,
                        reply,
                    } => {
                        if let Some(r) = reply {
                            let _ = socket.send_to(&r, from);
                        }
                        notification
                    }
                    Outcome::Report { reply, .. } => {
                        let _ = socket.send_to(&reply, from);
                        continue;
                    }
                    Outcome::Rejected(_) => continue,
                };
                counter.fetch_add(1, Ordering::Relaxed);
                let t = interpret(&notification.varbinds);
                let ip = from.ip().to_string();
                store.submit_syslog(vec![SyslogMessage {
                    ts: now_ms(),
                    source_ip: ip.clone(),
                    facility: None,
                    severity: Some(t.log_severity),
                    host: None,
                    app: Some("snmptrap".into()),
                    message: t.summary.clone(),
                    raise_event: false,
                }]);
                if let Some(sev) = t.severity {
                    let device = store.device_for_ip(&ip).ok().flatten();
                    let who = device
                        .and_then(|id| store.device(id, i64::MAX / 4).ok().flatten())
                        .map_or(ip.clone(), |d| d.summary.name);
                    let subject = match &t.interface {
                        Some(i) => format!("{}: {} {i}", who, t.name),
                        None => format!("{}: {}", who, t.name),
                    };
                    store.add_event("trap", sev, device, &subject, &t.summary);
                }
            }
        })?;
    Ok(TrapReceiver {
        received,
        stats,
        engine_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ono_snmp::notify::encode_v3_notification;
    use ono_snmp::pdu::{self, Pdu, PduType, TrapV1};

    fn oid(s: &str) -> Oid {
        s.parse().unwrap()
    }

    #[test]
    fn link_down_with_interface() {
        let vb = vec![
            (oid("1.3.6.1.2.1.1.3.0"), Value::TimeTicks(12345)),
            (
                oid(SNMP_TRAP_OID),
                Value::ObjectId(oid("1.3.6.1.6.3.1.1.5.3")),
            ),
            (oid("1.3.6.1.2.1.2.2.1.1.7"), Value::Integer(7)),
            (
                oid("1.3.6.1.2.1.31.1.1.1.1.7"),
                Value::OctetString(b"Gi1/0/7".to_vec()),
            ),
            (
                oid("1.3.6.1.2.1.31.1.1.1.18.7"),
                Value::OctetString(b"printer".to_vec()),
            ),
        ];
        let t = interpret(&vb);
        assert_eq!(t.name, "linkDown");
        assert_eq!(t.severity, Some(Severity::Warning));
        assert_eq!(t.interface.as_deref(), Some("Gi1/0/7 (printer)"));
        assert!(t.summary.starts_with("linkDown Gi1/0/7"));
    }

    #[test]
    fn unknown_trap_is_logged_not_alerted() {
        let vb = vec![(
            oid(SNMP_TRAP_OID),
            Value::ObjectId(oid("1.3.6.1.4.1.9.9.41.2.0.1")),
        )];
        let t = interpret(&vb);
        assert_eq!(t.severity, None);
        assert_eq!(t.name, "1.3.6.1.4.1.9.9.41.2.0.1");
        assert_eq!(interpret(&[]).name, "trap");
    }

    #[test]
    fn translated_v1_trap_is_interpreted() {
        let t = TrapV1 {
            enterprise: oid("1.3.6.1.4.1.9"),
            agent_addr: [192, 0, 2, 7],
            generic_trap: 3,
            specific_trap: 0,
            time_stamp: 5,
            varbinds: vec![(oid("1.3.6.1.2.1.2.2.1.1.4"), Value::Integer(4))],
        };
        let i = interpret(&t.to_v2_varbinds().unwrap());
        assert_eq!(i.name, "linkUp");
        assert_eq!(i.interface.as_deref(), Some("ifIndex 4"));
        assert!(i.summary.contains("agent-addr=192.0.2.7"), "{}", i.summary);
        assert!(i.summary.contains("enterprise=1.3.6.1.4.1.9"));
    }

    #[test]
    fn engine_id_parsing() {
        assert_eq!(
            parse_engine_id("0x80001f8880aabbccdd"),
            Some(vec![0x80, 0, 0x1f, 0x88, 0x80, 0xaa, 0xbb, 0xcc, 0xdd])
        );
        assert_eq!(
            parse_engine_id("80:00:1f:88:04"),
            Some(vec![0x80, 0, 0x1f, 0x88, 4])
        );
        for bad in ["", "80001f88", "8000 1f880", "zz00000000", &"00".repeat(33)] {
            assert_eq!(parse_engine_id(bad), None, "{bad}");
        }
    }

    fn v3cfg(user: &str, pw: &str, engine: &str) -> TrapV3 {
        TrapV3 {
            user: user.into(),
            auth_protocol: "sha".into(),
            auth_password: pw.into(),
            priv_protocol: "aes".into(),
            priv_password: pw.into(),
            engine_id: engine.into(),
        }
    }

    #[test]
    fn v3_users_validate_redact_and_merge() {
        let mut c = crate::config::Config::default();
        c.traps.v3 = vec![
            v3cfg("ono", "secret-pass", ""),
            v3cfg("ono", "other-pass", "8000000501"),
        ];
        assert!(c.validate().is_ok(), "{:?}", c.validate());
        let shown = c.redacted();
        assert!(
            shown
                .traps
                .v3
                .iter()
                .all(|u| u.auth_password == crate::config::REDACTED
                    && u.priv_password == crate::config::REDACTED)
        );
        let merged = shown.clone().merge_secrets(&c);
        assert_eq!(merged.traps.v3, c.traps.v3);
        for (bad, why) in [
            (v3cfg("", "secret-pass", ""), "user"),
            (v3cfg(&"u".repeat(33), "secret-pass", ""), "user"),
            (v3cfg("a", "short", ""), "8+"),
            (v3cfg("a", "secret-pass", "zz"), "engine_id"),
            (
                TrapV3 {
                    auth_protocol: "sha512".into(),
                    ..v3cfg("a", "secret-pass", "")
                },
                "auth_protocol",
            ),
            (
                TrapV3 {
                    priv_protocol: "3des".into(),
                    ..v3cfg("a", "secret-pass", "")
                },
                "priv_protocol",
            ),
            (
                TrapV3 {
                    auth_protocol: String::new(),
                    ..v3cfg("a", "secret-pass", "")
                },
                "privacy needs",
            ),
            (v3cfg("ono", "secret-pass", ""), "duplicate"),
        ] {
            let mut c2 = c.clone();
            c2.traps.v3.push(bad);
            let e = c2.validate().unwrap_err();
            assert!(e.contains(why), "{why}: {e}");
        }
        // TOML form
        let parsed = crate::config::Config::parse(
            "[[traps.v3]]\nuser = \"ono\"\nauth_protocol = \"sha256\"\nauth_password = \"12345678\"\n",
        )
        .unwrap();
        assert_eq!(parsed.traps.v3[0].auth_protocol, "sha256");
        assert!(receiver(&parsed.traps).is_ok());
    }

    fn free_port() -> u16 {
        let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    }

    fn wait_for(count: &AtomicU64, n: u64) {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while count.load(Ordering::Relaxed) < n && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        thread::sleep(Duration::from_millis(100));
    }

    #[test]
    fn loopback_trap_and_inform() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path().join("t.db"), Default::default()).unwrap());
        let cfg = Config {
            enabled: true,
            listen: format!("127.0.0.1:{}", free_port()),
            communities: vec![],
            v3: vec![],
        };
        let stop = Arc::new(AtomicBool::new(false));
        let count = spawn(&cfg, store.clone(), stop.clone()).unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let trap = |kind| Pdu {
            kind,
            request_id: 99,
            error_status: 0,
            error_index: 0,
            varbinds: vec![
                (oid("1.3.6.1.2.1.1.3.0"), Value::TimeTicks(1)),
                (
                    oid(SNMP_TRAP_OID),
                    Value::ObjectId(oid("1.3.6.1.6.3.1.1.5.1")),
                ),
            ],
        };
        tx.send_to(
            &pdu::encode_community(pdu::version::V2C, b"public", &trap(PduType::TrapV2)),
            cfg.listen.as_str(),
        )
        .unwrap();
        tx.send_to(
            &pdu::encode_community(pdu::version::V2C, b"public", &trap(PduType::InformRequest)),
            cfg.listen.as_str(),
        )
        .unwrap();
        let mut buf = [0u8; 1500];
        let (n, _) = tx.recv_from(&mut buf).expect("inform acknowledged");
        let ack = pdu::decode_community(&buf[..n]).unwrap();
        assert_eq!((ack.pdu.kind, ack.pdu.request_id), (PduType::Response, 99));
        wait_for(&count, 2);
        store.flush();
        stop.store(true, Ordering::Relaxed);
        let logs = store
            .logs(&ono_store::LogQuery {
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(logs.len(), 2);
        assert!(logs[0].message.starts_with("coldStart"));
        let ev = store
            .events(&ono_store::EventQuery {
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(ev.iter().filter(|e| e.kind == "trap").count(), 2);
    }

    /// SNMPv1 and SNMPv3 traps end to end: the v1 agent-addr is reported as
    /// information only; the event and log line belong to the UDP source.
    #[test]
    fn loopback_v1_and_v3_traps() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path().join("t.db"), Default::default()).unwrap());
        let cfg = Config {
            enabled: true,
            listen: format!("127.0.0.1:{}", free_port()),
            communities: vec!["s3cret".into()],
            v3: vec![v3cfg("ono", "authpriv-pass", "")],
        };
        let stop = Arc::new(AtomicBool::new(false));
        let rx = start(&cfg, store.clone(), stop.clone()).unwrap();
        assert_eq!(rx.engine_id.len(), 26);
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let v1 = TrapV1 {
            enterprise: oid("1.3.6.1.4.1.9"),
            agent_addr: [203, 0, 113, 9],
            generic_trap: 2,
            specific_trap: 0,
            time_stamp: 100,
            varbinds: vec![(oid("1.3.6.1.2.1.2.2.1.1.2"), Value::Integer(2))],
        };
        let send = |b: &[u8]| tx.send_to(b, cfg.listen.as_str()).unwrap();
        send(&pdu::encode_v1_trap(b"s3cret", &v1));
        send(&pdu::encode_v1_trap(b"wrong", &v1));
        let user = v3_user(&cfg.v3[0]).unwrap();
        let sender_engine = [0x80, 0, 0x1f, 0x88, 0x80, 1, 2, 3, 4];
        let vb = vec![
            (oid("1.3.6.1.2.1.1.3.0"), Value::TimeTicks(7)),
            (
                oid(SNMP_TRAP_OID),
                Value::ObjectId(oid("1.3.6.1.6.3.1.1.5.5")),
            ),
        ];
        send(
            &encode_v3_notification(&user, &sender_engine, 2, 500, false, 1, 2, vb.clone())
                .unwrap(),
        );
        let wrong = V3User {
            auth: Some((AuthProtocol::Sha1, "not-the-password".into())),
            ..user.clone()
        };
        send(&encode_v3_notification(&wrong, &sender_engine, 2, 500, false, 3, 4, vb).unwrap());
        wait_for(&rx.received, 2);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while rx.stats().rejected < 2 && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        store.flush();
        stop.store(true, Ordering::Relaxed);
        let s = rx.stats();
        assert_eq!((s.received_v1, s.received_v3), (1, 1));
        assert_eq!((s.rejected_bad_community, s.rejected_wrong_digest), (1, 1));
        assert_eq!(s.rejected, 2);
        assert_eq!(rx.received.load(Ordering::Relaxed), 2);
        let logs = store
            .logs(&ono_store::LogQuery {
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(logs.len(), 2);
        assert!(logs.iter().all(|l| l.source_ip == "127.0.0.1"));
        assert!(
            logs.iter().any(|l| l.message.starts_with("linkDown")
                && l.message.contains("agent-addr=203.0.113.9"))
        );
        assert!(
            logs.iter()
                .any(|l| l.message.starts_with("authenticationFailure"))
        );
        let ev = store
            .events(&ono_store::EventQuery {
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        let traps: Vec<_> = ev.iter().filter(|e| e.kind == "trap").collect();
        assert_eq!(traps.len(), 2);
        assert!(traps.iter().all(|e| !e.subject.contains("203.0.113.9")));
    }
}
