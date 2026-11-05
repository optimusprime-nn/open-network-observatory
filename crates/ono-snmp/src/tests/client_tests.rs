use std::sync::atomic::Ordering;
use std::time::Duration;

use super::agent::{Agent, AgentConfig, V3User};
use super::fixtures::{self, s};
use crate::{
    AuthProtocol, Client, ClientConfig, Credentials, Error, Oid, PrivProtocol, ReportKind, Value,
    mib, probe,
};

fn o(x: &str) -> Oid {
    x.parse().unwrap()
}

fn fast() -> ClientConfig {
    ClientConfig {
        timeout: Duration::from_millis(2000),
        retries: 0,
        max_repetitions: 3,
        max_walk_rows: 100_000,
    }
}

fn v2c(agent: &Agent, cfg: ClientConfig) -> Client {
    Client::new(agent.addr, Credentials::v2c("public"), cfg).unwrap()
}

#[test]
fn v2c_get_and_missing_object() {
    let agent = Agent::start(AgentConfig::new(fixtures::system_only()));
    let c = v2c(&agent, fast());
    let r = c
        .get(&[o("1.3.6.1.2.1.1.5.0"), o("1.3.6.1.2.1.1.99.0")])
        .unwrap();
    assert_eq!(r[0], (o("1.3.6.1.2.1.1.5.0"), s("core-sw1")));
    assert_eq!(r[1], (o("1.3.6.1.2.1.1.99.0"), Value::NoSuchObject));
    let n = c.get_next(&[o("1.3.6.1.2.1.1.1.0")]).unwrap();
    assert_eq!(n[0].0, o("1.3.6.1.2.1.1.2.0"));
    let b = c.get_bulk(0, 2, &[o("1.3.6.1.2.1.1")]).unwrap();
    assert_eq!(b.len(), 2);
}

#[test]
fn bulk_walk_spans_requests_and_stops_at_subtree_end() {
    let agent = Agent::start(AgentConfig::new(fixtures::switch()));
    let c = v2c(&agent, fast());
    let rows = c.walk(&o("1.3.6.1.2.1.1")).unwrap();
    let names: Vec<String> = rows.iter().map(|(o, _)| o.to_string()).collect();
    assert_eq!(
        names,
        (1..=7)
            .map(|n| format!("1.3.6.1.2.1.1.{n}.0"))
            .collect::<Vec<_>>()
    );
    // 7 rows with max-repetitions 3: at least 3 requests.
    assert!(agent.requests.load(Ordering::SeqCst) >= 3);
    // Walk of the last subtree in the MIB ends on endOfMibView.
    let tail = c.walk(&o("1.3.6.1.4.1.9.9.23")).unwrap();
    assert_eq!(tail.len(), 6);
    assert!(c.walk(&o("1.3.6.1.6")).unwrap().is_empty());
}

#[test]
fn v1_uses_getnext_and_reports_nosuchname() {
    let agent = Agent::start(AgentConfig::new(fixtures::switch()));
    let c = Client::new(agent.addr, Credentials::v1("public"), fast()).unwrap();
    assert!(c.is_v1());
    let rows = c.walk(&o("1.3.6.1.2.1.1")).unwrap();
    assert_eq!(rows.len(), 7);
    let tail = c.walk(&o("1.3.6.1.4.1.9.9.23")).unwrap();
    assert_eq!(tail.len(), 6, "noSuchName at end of MIB ends the walk");
    assert!(matches!(
        c.get(&[o("1.3.6.1.2.1.1.99.0")]),
        Err(Error::Snmp {
            status: 2,
            index: 1
        })
    ));
    assert!(matches!(
        c.get_bulk(0, 5, &[o("1.3")]),
        Err(Error::Config(_))
    ));
    // The tolerant system() walker drops the missing varbind and retries.
    let sys = mib::system(&c).unwrap();
    assert_eq!(sys.name.as_deref(), Some("core-sw1"));
}

#[test]
fn wrong_community_times_out() {
    let agent = Agent::start(AgentConfig::new(fixtures::system_only()));
    let cfg = ClientConfig {
        timeout: Duration::from_millis(100),
        ..fast()
    };
    let c = Client::new(agent.addr, Credentials::v2c("private"), cfg).unwrap();
    assert!(matches!(
        c.get(&[o("1.3.6.1.2.1.1.5.0")]),
        Err(Error::Timeout)
    ));
}

#[test]
fn retries_after_dropped_request() {
    let mut cfg = AgentConfig::new(fixtures::system_only());
    cfg.drop_first = 1;
    let agent = Agent::start(cfg);
    let c = v2c(
        &agent,
        ClientConfig {
            timeout: Duration::from_millis(1000),
            retries: 1,
            ..fast()
        },
    );
    let r = c.get(&[o("1.3.6.1.2.1.1.5.0")]);
    let seen = agent.requests.load(Ordering::SeqCst);
    let r = r.unwrap_or_else(|e| panic!("{e} after agent saw {seen} requests"));
    assert_eq!(r[0].1, s("core-sw1"));
    assert_eq!(seen, 2);
}

#[test]
fn stray_and_garbage_datagrams_are_ignored() {
    let mut cfg = AgentConfig::new(fixtures::switch());
    cfg.stray = true;
    let agent = Agent::start(cfg);
    let c = v2c(&agent, fast());
    assert_eq!(c.walk(&o("1.3.6.1.2.1.1")).unwrap().len(), 7);
}

#[test]
fn looping_agent_is_detected() {
    let mut cfg = AgentConfig::new(fixtures::switch());
    cfg.broken_next = true;
    let agent = Agent::start(cfg);
    let c = v2c(&agent, fast());
    assert!(matches!(
        c.walk(&o("1.3.6.1.2.1.1")),
        Err(Error::NonIncreasing { .. })
    ));
    let c1 = Client::new(agent.addr, Credentials::v1("public"), fast()).unwrap();
    assert!(matches!(
        c1.walk(&o("1.3.6.1.2.1.1")),
        Err(Error::NonIncreasing { .. })
    ));
}

#[test]
fn walk_row_cap() {
    let agent = Agent::start(AgentConfig::new(fixtures::switch()));
    let c = v2c(
        &agent,
        ClientConfig {
            max_walk_rows: 5,
            ..fast()
        },
    );
    assert!(matches!(
        c.walk(&o("1.3.6.1.2.1.1")),
        Err(Error::WalkLimit(5))
    ));
}

#[test]
fn too_big_halves_max_repetitions() {
    let mut cfg = AgentConfig::new(fixtures::switch());
    cfg.too_big_above = Some(4);
    let agent = Agent::start(cfg);
    let c = v2c(
        &agent,
        ClientConfig {
            max_repetitions: 20,
            ..fast()
        },
    );
    assert_eq!(c.walk(&o("1.3.6.1.2.1.1")).unwrap().len(), 7);
}

fn v3_agent(auth: Option<AuthProtocol>, privacy: Option<PrivProtocol>) -> Agent {
    let mut cfg = AgentConfig::new(fixtures::switch());
    cfg.v3 = Some(V3User {
        name: "ono".into(),
        auth: auth.map(|a| (a, "authpassword".into())),
        privacy: privacy.map(|p| (p, "privpassword".into())),
    });
    Agent::start(cfg)
}

fn v3_creds(auth: Option<AuthProtocol>, privacy: Option<PrivProtocol>, pw: &str) -> Credentials {
    Credentials::V3 {
        user: "ono".into(),
        auth: auth.map(|a| (a, pw.into())),
        privacy: privacy.map(|p| (p, "privpassword".into())),
    }
}

#[test]
fn v3_all_security_levels() {
    let combos = [
        (None, None),
        (Some(AuthProtocol::Md5), None),
        (Some(AuthProtocol::Sha1), Some(PrivProtocol::Des)),
        (Some(AuthProtocol::Md5), Some(PrivProtocol::Aes128)),
        (Some(AuthProtocol::Sha256), Some(PrivProtocol::Aes128)),
        (Some(AuthProtocol::Sha256), Some(PrivProtocol::Des)),
    ];
    for (auth, privacy) in combos {
        let agent = v3_agent(auth, privacy);
        let c = Client::new(agent.addr, v3_creds(auth, privacy, "authpassword"), fast()).unwrap();
        let sys = mib::system(&c).unwrap();
        assert_eq!(
            sys.name.as_deref(),
            Some("core-sw1"),
            "{auth:?}/{privacy:?}"
        );
        assert_eq!(
            c.engine_id().unwrap(),
            vec![0x80, 0x00, 0x1f, 0x88, 0x80, 1, 2, 3, 4, 5, 6, 7, 8]
        );
        assert_eq!(c.walk(&o("1.3.6.1.2.1.1")).unwrap().len(), 7);
        assert_eq!(mib::interfaces(&c).unwrap().len(), 2);
    }
}

#[test]
fn v3_errors_are_reported() {
    let agent = v3_agent(Some(AuthProtocol::Sha1), Some(PrivProtocol::Aes128));
    let wrong_pw = Client::new(
        agent.addr,
        v3_creds(
            Some(AuthProtocol::Sha1),
            Some(PrivProtocol::Aes128),
            "not-the-password",
        ),
        fast(),
    )
    .unwrap();
    assert!(matches!(
        wrong_pw.get(&[o("1.3.6.1.2.1.1.5.0")]),
        Err(Error::Report(ReportKind::WrongDigest))
    ));
    let wrong_user = Client::new(
        agent.addr,
        Credentials::V3 {
            user: "nobody".into(),
            auth: Some((AuthProtocol::Sha1, "authpassword".into())),
            privacy: None,
        },
        fast(),
    )
    .unwrap();
    assert!(matches!(
        wrong_user.get(&[o("1.3.6.1.2.1.1.5.0")]),
        Err(Error::Report(ReportKind::UnknownUserName))
    ));
    let wrong_level = Client::new(
        agent.addr,
        v3_creds(Some(AuthProtocol::Sha1), None, "authpassword"),
        fast(),
    )
    .unwrap();
    assert!(matches!(
        wrong_level.get(&[o("1.3.6.1.2.1.1.5.0")]),
        Err(Error::Report(ReportKind::UnsupportedSecLevel))
    ));
}

#[test]
fn invalid_credentials_rejected_locally() {
    let addr = "127.0.0.1:9".parse().unwrap();
    let short = v3_creds(Some(AuthProtocol::Md5), None, "short");
    assert!(matches!(
        Client::new(addr, short, fast()),
        Err(Error::Config(_))
    ));
    let priv_only = Credentials::V3 {
        user: "ono".into(),
        auth: None,
        privacy: Some((PrivProtocol::Aes128, "privpassword".into())),
    };
    assert!(matches!(
        Client::new(addr, priv_only, fast()),
        Err(Error::Config(_))
    ));
    let no_user = Credentials::V3 {
        user: String::new(),
        auth: None,
        privacy: None,
    };
    assert!(matches!(
        Client::new(addr, no_user, fast()),
        Err(Error::Config(_))
    ));
}

#[test]
fn debug_output_redacts_secrets() {
    let c = Credentials::V3 {
        user: "ono".into(),
        auth: Some((AuthProtocol::Sha256, "hunter2hunter2".into())),
        privacy: Some((PrivProtocol::Aes128, "swordfish!".into())),
    };
    let d = format!("{c:?}");
    assert!(d.contains("ono") && d.contains("Sha256"));
    assert!(!d.contains("hunter2") && !d.contains("swordfish"));
    let d = format!("{:?}", Credentials::v2c("s3cret-community"));
    assert!(!d.contains("s3cret"));
    assert_eq!(Credentials::v2c("x").label(), "v2c");
}

#[test]
fn probe_tries_credentials_in_order() {
    let agent = v3_agent(Some(AuthProtocol::Sha1), None);
    let cfg = ClientConfig {
        timeout: Duration::from_millis(500),
        ..fast()
    };
    let creds = [
        Credentials::v2c("wrong"),
        v3_creds(Some(AuthProtocol::Md5), None, "x"), // invalid locally: skipped
        v3_creds(Some(AuthProtocol::Sha1), None, "authpassword"),
        Credentials::v2c("public"),
    ];
    let (client, sys) = probe(agent.addr, &creds, cfg).unwrap();
    assert_eq!(client.version_label(), "v3");
    assert_eq!(sys.name.as_deref(), Some("core-sw1"));
    assert!(probe(agent.addr, &[Credentials::v2c("nope")], cfg).is_none());
    let (client, _) = probe(agent.addr, &[Credentials::v2c("public")], cfg).unwrap();
    assert_eq!(client.version_label(), "v2c");
}
