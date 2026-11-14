//! Service check tests on loopback: HTTP server, TCP ports, TLS servers
//! with generated certificates (trusted through a test CA, self-signed,
//! expiring, expired) and a fake DNS server.

use super::*;
use std::net::{TcpListener, UdpSocket};

fn opts(f: impl FnOnce(&mut Options)) -> Options {
    let mut o = Options::default();
    f(&mut o);
    o
}

const T: Duration = Duration::from_secs(3);

#[test]
fn targets_and_validation() {
    assert_eq!(host_port("10.0.0.1:22", None), Ok(("10.0.0.1".into(), 22)));
    assert_eq!(
        host_port("example.com", Some(443)),
        Ok(("example.com".into(), 443))
    );
    assert_eq!(
        host_port("[2001:db8::1]:8443", None),
        Ok(("2001:db8::1".into(), 8443))
    );
    assert_eq!(host_port("[::1]", Some(443)), Ok(("::1".into(), 443)));
    for bad in [
        "example.com",
        "x:0",
        "x:99999",
        "2001:db8::1:443",
        "a b:1",
        ":80",
        "[::1]x",
    ] {
        assert!(host_port(bad, None).is_err(), "{bad}");
    }
    let ok = |k: &str, t: &str, o: Options| validate(k, t, &o);
    assert!(ok("http", "https://nas.lan/health", Options::default()).is_ok());
    assert!(ok("http", "ftp://x/", Options::default()).is_err());
    assert!(ok("http", "https://user:pw@x/", Options::default()).is_err());
    assert!(ok("http", "http://x/", opts(|o| o.expect_status = vec![99])).is_err());
    assert!(ok("http", "http://x/", opts(|o| o.method = "POST".into())).is_err());
    assert!(
        ok(
            "http",
            "http://x/",
            opts(|o| {
                o.method = "HEAD".into();
                o.keyword = "x".into()
            })
        )
        .is_err()
    );
    assert!(ok("tcp", "10.0.0.1:22", Options::default()).is_ok());
    assert!(ok("tcp", "10.0.0.1", Options::default()).is_err());
    assert!(ok("tls", "mail.example.com", Options::default()).is_ok());
    assert!(ok("tls", "x:443", opts(|o| o.warn_days = 400)).is_err());
    assert!(
        ok(
            "dns",
            "www.example.com",
            opts(|o| o.server = "192.168.1.1".into())
        )
        .is_ok()
    );
    assert!(
        ok(
            "dns",
            "www.example.com",
            opts(|o| o.server = "dns.example".into())
        )
        .is_err()
    );
    assert!(ok("dns", "bad name", Options::default()).is_err());
    assert!(ok("dns", "x.example", opts(|o| o.record = "MX".into())).is_err());
    assert!(ok("dns", "x.example", opts(|o| o.expect = vec!["nope".into()])).is_err());
    assert!(ok("ping", "x", Options::default()).is_err());
    assert!(Options::parse(r#"{"keyword":"ok","bogus":1}"#).is_err());
    assert_eq!(Options::parse("").unwrap(), Options::default());
    // prepare() normalises the options JSON.
    let n = prepare(NewService {
        device_id: None,
        name: "x".into(),
        kind: "http".into(),
        target: " http://127.0.0.1/ ".into(),
        options: r#"{"keyword":"ok"}"#.into(),
        interval_s: 60,
        timeout_ms: 1000,
        fail_threshold: 2,
        enabled: true,
    })
    .unwrap();
    assert_eq!(n.target, "http://127.0.0.1/");
    assert_eq!(Options::parse(&n.options).unwrap().keyword, "ok");
}

#[test]
fn tcp_open_and_closed() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let r = run("tcp", &format!("127.0.0.1:{port}"), &Options::default(), T);
    assert!(r.ok, "{r:?}");
    drop(l);
    // A port that stays closed: bound but not listening, so no test running
    // in parallel can take it (a just-freed port is reused at once). FreeBSD
    // can still report such a port open now and then (seen twice in CI): the
    // check's own socket can be given the same local port, since only the
    // full address pair has to be unique, and a TCP connect to itself
    // completes. A few fresh ports make that chance negligible.
    let closed_port = || {
        let s = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        s.bind(
            &"127.0.0.1:0"
                .parse::<std::net::SocketAddr>()
                .unwrap()
                .into(),
        )
        .unwrap();
        let port = s.local_addr().unwrap().as_socket().unwrap().port();
        (s, port)
    };
    let mut r = None;
    for _ in 0..5 {
        let (_held, port) = closed_port();
        let attempt = run("tcp", &format!("127.0.0.1:{port}"), &Options::default(), T);
        let done = !attempt.ok;
        r = Some(attempt);
        if done {
            break;
        }
    }
    let r = r.unwrap();
    assert!(!r.ok, "{r:?}");
    assert!(
        r.detail.contains("refused") || r.detail.contains("timed out"),
        "{}",
        r.detail
    );
}

fn http_server() -> String {
    use axum::{Router, http::StatusCode, response::Redirect, routing::get};
    let app = Router::new()
        .route("/ok", get(|| async { "hello from the test server" }))
        .route(
            "/fail",
            get(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "boom") }),
        )
        .route("/moved", get(|| async { Redirect::temporary("/ok") }))
        .route("/loop", get(|| async { Redirect::temporary("/loop") }));
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async move {
                axum::serve(tokio::net::TcpListener::from_std(l).unwrap(), app)
                    .await
                    .unwrap()
            })
    });
    base
}

#[test]
fn http_status_keyword_and_redirects() {
    let base = http_server();
    let check = |path: &str, o: Options| run("http", &format!("{base}{path}"), &o, T);
    let r = check("/ok", Options::default());
    assert!(r.ok && r.detail.starts_with("HTTP 200"), "{r:?}");
    assert!(r.rtt_ms.is_some());
    assert!(check("/ok", opts(|o| o.keyword = "test server".into())).ok);
    let r = check("/ok", opts(|o| o.keyword = "missing".into()));
    assert!(!r.ok && r.detail.contains("not found"), "{r:?}");
    let r = check("/fail", Options::default());
    assert!(!r.ok && r.detail.contains("HTTP 500"), "{r:?}");
    assert!(check("/fail", opts(|o| o.expect_status = vec![500])).ok);
    assert!(check("/ok", opts(|o| o.method = "HEAD".into())).ok);
    assert!(check("/moved", opts(|o| o.keyword = "hello".into())).ok);
    let r = check("/loop", Options::default());
    assert!(!r.ok && r.detail.contains("redirect"), "{r:?}");
    let r = check("/nothing-here", Options::default());
    assert!(!r.ok && r.detail.contains("404"), "{r:?}");
    let closed = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let r = run(
        "http",
        &format!("http://127.0.0.1:{closed}/"),
        &Options::default(),
        T,
    );
    assert!(!r.ok, "{r:?}");
}

// ---------- TLS ----------

struct Pki {
    ca_der: Vec<u8>,
    ca_params: rcgen::CertificateParams,
    ca_key: rcgen::KeyPair,
}

/// A date `days` from now, as rcgen wants it.
macro_rules! ymd {
    ($days:expr) => {{
        use chrono::Datelike;
        let d = chrono::Utc::now() + chrono::Duration::days($days);
        rcgen::date_time_ymd(d.year(), d.month() as u8, d.day() as u8)
    }};
}

fn pki() -> Pki {
    let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    p.distinguished_name
        .push(rcgen::DnType::CommonName, "ONO Test CA");
    p.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    p.not_before = ymd!(-2);
    p.not_after = ymd!(3650);
    let key = rcgen::KeyPair::generate().unwrap();
    let ca = p.self_signed(&key).unwrap();
    Pki {
        ca_der: ca.der().to_vec(),
        ca_params: p,
        ca_key: key,
    }
}

/// Serve TLS on loopback with a leaf for "localhost" valid from
/// `from` to `to` days from now, signed by the test CA or self-signed.
fn tls_server(pki: &Pki, from: i64, to: i64, self_signed: bool) -> u16 {
    let mut p = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    p.distinguished_name
        .push(rcgen::DnType::CommonName, "localhost");
    p.not_before = ymd!(from);
    p.not_after = ymd!(to);
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = if self_signed {
        p.self_signed(&key).unwrap()
    } else {
        let issuer = rcgen::Issuer::from_params(&pki.ca_params, &pki.ca_key);
        p.signed_by(&key, &issuer).unwrap()
    };
    let chain = vec![rustls::pki_types::CertificateDer::from(cert.der().to_vec())];
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
    let cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap(),
    );
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    thread::spawn(move || {
        for s in l.incoming().flatten() {
            let cfg = cfg.clone();
            thread::spawn(move || {
                let mut s = s;
                let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                if let Ok(mut c) = rustls::ServerConnection::new(cfg) {
                    while c.is_handshaking() {
                        if c.complete_io(&mut s).is_err() {
                            return;
                        }
                    }
                    let _ = c.complete_io(&mut s);
                }
            });
        }
    });
    port
}

fn trusting(pki: &Pki) -> Arc<rustls::RootCertStore> {
    let mut r = rustls::RootCertStore::empty();
    r.add(rustls::pki_types::CertificateDer::from(pki.ca_der.clone()))
        .unwrap();
    Arc::new(r)
}

#[test]
fn tls_certificates() {
    let pki = pki();
    let now = now_ms();
    let day = 86_400_000;
    // Trusted, valid for 30 days.
    let port = tls_server(&pki, -1, 30, false);
    let target = format!("localhost:{port}");
    let r = check_tls_with(&target, &Options::default(), T, now, trusting(&pki));
    assert!(r.ok, "{r:?}");
    assert!(
        r.detail.contains("TLS 1.3") && r.detail.contains("from ONO Test CA"),
        "{}",
        r.detail
    );
    let days = (r.cert_expires_ms.unwrap() - now) / day;
    assert!((28..=30).contains(&days), "{days}");
    // The same server against the public roots is not trusted, unless
    // insecure; the expiry is reported either way.
    let r = check_tls(&target, &Options::default(), T, now);
    assert!(!r.ok && r.detail.contains("not trusted"), "{r:?}");
    assert!(r.cert_expires_ms.is_some());
    let r = check_tls(&target, &opts(|o| o.insecure = true), T, now);
    assert!(r.ok, "{r:?}");
    // Self-signed.
    let port = tls_server(&pki, -1, 400, true);
    let r = check_tls_with(
        &format!("localhost:{port}"),
        &Options::default(),
        T,
        now,
        trusting(&pki),
    );
    assert!(!r.ok && r.detail.contains("not trusted"), "{r:?}");
    // Expired: down even when insecure.
    let port = tls_server(&pki, -30, -2, false);
    let r = check_tls_with(
        &format!("localhost:{port}"),
        &opts(|o| o.insecure = true),
        T,
        now,
        trusting(&pki),
    );
    assert!(!r.ok && r.detail.contains("expired"), "{r:?}");
    // Wrong name: the leaf is for "localhost", asked as 127.0.0.1.
    let port = tls_server(&pki, -1, 30, false);
    let r = check_tls_with(
        &format!("127.0.0.1:{port}"),
        &Options::default(),
        T,
        now,
        trusting(&pki),
    );
    assert!(!r.ok && r.detail.contains("not trusted"), "{r:?}");
    // Not TLS at all.
    let base = http_server();
    let plain = base.trim_start_matches("http://").to_string();
    let r = check_tls_with(&plain, &Options::default(), T, now, trusting(&pki));
    assert!(!r.ok && r.detail.contains("TLS handshake"), "{r:?}");
}

#[test]
fn tls_expiry_warning_is_raised_through_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("t.db"), ono_store::StoreConfig::default()).unwrap();
    let pki = pki();
    let port = tls_server(&pki, -1, 5, false);
    let id = store
        .create_service(&NewService {
            device_id: None,
            name: "mail".into(),
            kind: "tls".into(),
            target: format!("localhost:{port}"),
            options: r#"{"insecure":true,"warn_days":14}"#.into(),
            interval_s: 60,
            timeout_ms: 3000,
            fail_threshold: 1,
            enabled: true,
        })
        .unwrap();
    let row = store.service(id).unwrap().unwrap();
    let r = run_and_record(&store, &row);
    assert!(r.ok, "{r:?}");
    let ev = store
        .events(&ono_store::EventQuery {
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert!(
        ev.iter()
            .any(|e| e.kind == "cert_expiring" && e.subject.contains("expires in")),
        "{ev:?}"
    );
    assert_eq!(store.service(id).unwrap().unwrap().state, "up");
}

// ---------- DNS ----------

/// Answers A queries for "nas.lan" with 192.168.1.20, NXDOMAIN otherwise.
fn dns_server() -> String {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = s.local_addr().unwrap().to_string();
    thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = s.recv_from(&mut buf) {
            let q = &buf[..n];
            let qend = dns::skip_name_for_test(q, 12).unwrap() + 4;
            let name_is_nas = q[12..].starts_with(b"\x03nas\x03lan\x00");
            let mut r = q[..qend].to_vec();
            r[2] = 0x81;
            r[3] = if name_is_nas { 0x80 } else { 0x83 };
            if name_is_nas {
                r[7] = 2; // two answers: a CNAME-ish record to skip, then the A record
                r.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12]);
                r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 168, 1, 20]);
            }
            let _ = s.send_to(&r, peer);
        }
    });
    addr
}

#[test]
fn dns_queries() {
    let server = dns_server();
    let o = |f: &dyn Fn(&mut Options)| {
        let mut o = Options {
            server: server.clone(),
            ..Options::default()
        };
        f(&mut o);
        o
    };
    let r = run("dns", "nas.lan", &o(&|_| {}), T);
    assert!(r.ok && r.detail == "192.168.1.20", "{r:?}");
    assert!(
        run(
            "dns",
            "nas.lan",
            &o(&|o| o.expect = vec!["192.168.1.20".into()]),
            T
        )
        .ok
    );
    let r = run(
        "dns",
        "nas.lan",
        &o(&|o| o.expect = vec!["10.0.0.1".into()]),
        T,
    );
    assert!(!r.ok && r.detail.contains("unexpected"), "{r:?}");
    let r = run("dns", "nas.lan", &o(&|o| o.record = "AAAA".into()), T);
    assert!(!r.ok && r.detail.contains("no AAAA"), "{r:?}");
    let r = run("dns", "other.lan", &o(&|_| {}), T);
    assert!(!r.ok && r.detail.contains("NXDOMAIN"), "{r:?}");
    // Nothing answering.
    let dead = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead.local_addr().unwrap().to_string();
    let r = run(
        "dns",
        "nas.lan",
        &Options {
            server: dead_addr,
            ..Options::default()
        },
        Duration::from_millis(400),
    );
    assert!(!r.ok, "{r:?}");
    // System resolver for localhost.
    assert!(run("dns", "localhost", &Options::default(), T).ok || cfg!(target_os = "freebsd"));
}

#[test]
fn dns_parser_is_bounded() {
    let q = dns::query(0x1234, "a.example", 1);
    assert_eq!(&q[..2], &[0x12, 0x34]);
    assert!(q.ends_with(&[0, 1, 0, 1]));
    // Not a response / wrong id / truncated: no answer, no panic.
    assert_eq!(dns::parse(&q, 0x1234, 1), None);
    let mut resp = q.clone();
    resp[2] |= 0x80;
    assert_eq!(dns::parse(&resp, 0x9999, 1), None);
    assert_eq!(
        dns::parse(&resp, 0x1234, 1),
        Some(dns::Answer::Addresses(vec![]))
    );
    resp[7] = 1;
    assert_eq!(dns::parse(&resp, 0x1234, 1), None);
    // A pointer loop in a name.
    let mut looped = resp.clone();
    looped.extend_from_slice(&[0x40, 0x00]);
    assert_eq!(dns::parse(&looped, 0x1234, 1), None);
    // Mutations of a valid answer never panic.
    let mut good = resp[..q.len()].to_vec();
    good[7] = 1;
    good.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 1]);
    assert_eq!(
        dns::parse(&good, 0x1234, 1),
        Some(dns::Answer::Addresses(vec!["10.0.0.1".parse().unwrap()]))
    );
    let mut seed = 0x9e37_79b9u32;
    for _ in 0..20_000 {
        let mut m = good.clone();
        for _ in 0..3 {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            let i = seed as usize % m.len();
            m[i] = (seed >> 8) as u8;
        }
        if seed & 1 == 0 {
            m.truncate(seed as usize % m.len());
        }
        let _ = dns::parse(&m, 0x1234, 1);
    }
}
