//! SNMPv2c trap and inform receiver.
//!
//! Well-known traps (RFC 3418 / IF-MIB: coldStart, warmStart, linkDown,
//! linkUp, authenticationFailure) become events; every trap is also stored
//! as a log line (app `snmptrap`) so it shows on the Logs page and in the
//! device panel. Informs are acknowledged. SNMPv1 and v3 traps are not
//! decoded yet and are counted as rejected.

use crate::{config::Traps as Config, log};
use ono_snmp::{
    Oid, Value,
    pdu::{self, Pdu, PduType},
};
use ono_store::{Severity, Store, SyslogMessage, now_ms};
use std::{
    net::UdpSocket,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

const SNMP_TRAP_OID: &str = "1.3.6.1.6.3.1.1.4.1.0";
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

/// Interpret a trap's varbinds.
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
        .map(|(o, v)| format!("{o}={}", text(v)))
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

pub fn spawn(
    cfg: &Config,
    store: Arc<Store>,
    shutdown: Arc<AtomicBool>,
) -> std::io::Result<Arc<AtomicU64>> {
    let socket = UdpSocket::bind(&cfg.listen)?;
    socket.set_read_timeout(Some(Duration::from_millis(250)))?;
    let received = Arc::new(AtomicU64::new(0));
    let counter = received.clone();
    let communities: Vec<Vec<u8>> = cfg
        .communities
        .iter()
        .map(|c| c.as_bytes().to_vec())
        .collect();
    log::info(format!(
        "SNMP trap receiver on udp/{}",
        socket.local_addr()?
    ));
    thread::Builder::new()
        .name("ono-traps".into())
        .spawn(move || {
            let mut buf = vec![0u8; 65535];
            while !shutdown.load(Ordering::Relaxed) {
                let Ok((n, from)) = socket.recv_from(&mut buf) else {
                    continue;
                };
                let Ok(Ok(msg)) = std::panic::catch_unwind(|| pdu::decode_community(&buf[..n]))
                else {
                    continue;
                };
                if msg.version != pdu::version::V2C
                    || !matches!(msg.pdu.kind, PduType::TrapV2 | PduType::InformRequest)
                    || (!communities.is_empty() && !communities.contains(&msg.community))
                {
                    continue;
                }
                counter.fetch_add(1, Ordering::Relaxed);
                if msg.pdu.kind == PduType::InformRequest {
                    let ack = Pdu {
                        kind: PduType::Response,
                        request_id: msg.pdu.request_id,
                        error_status: 0,
                        error_index: 0,
                        varbinds: msg.pdu.varbinds.clone(),
                    };
                    let _ = socket.send_to(
                        &pdu::encode_community(msg.version, &msg.community, &ack),
                        from,
                    );
                }
                let t = interpret(&msg.pdu.varbinds);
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
    Ok(received)
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn loopback_trap_and_inform() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path().join("t.db"), Default::default()).unwrap());
        let cfg = Config {
            enabled: true,
            listen: "127.0.0.1:0".into(),
            communities: vec![],
        };
        // Bind to an ephemeral port: find it by binding first, then reuse the number.
        let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let cfg = Config {
            listen: format!("127.0.0.1:{port}"),
            ..cfg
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
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while count.load(Ordering::Relaxed) < 2 && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        thread::sleep(Duration::from_millis(100));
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
}
