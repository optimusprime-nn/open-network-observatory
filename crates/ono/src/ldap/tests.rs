//! Directory sign-in against an in-process fake LDAP server on loopback.
//!
//! The fake speaks enough LDAP v3 (BER over TCP, optionally ldaps:// or
//! StartTLS) for bind, search and unbind, and evaluates the filters ONO
//! sends: and, or, not, equality, presence and Active Directory's
//! in-chain match. Its rules follow real directories where it matters:
//! a bind with an empty password succeeds as "unauthenticated", searches
//! need a bound connection, and the size limit is enforced.

use super::*;
use crate::config::Ldap;
use ldap3::asn1::{PL, StructureTag, TagClass, parse_tag};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

// ----- the fake server -----

#[derive(Clone)]
pub struct Entry {
    pub dn: String,
    pub attrs: Vec<(String, Vec<Vec<u8>>)>,
    pub password: Option<String>,
}

impl Entry {
    pub fn new(dn: &str) -> Self {
        Entry {
            dn: dn.into(),
            attrs: Vec::new(),
            password: None,
        }
    }
    pub fn attr(mut self, name: &str, values: &[&str]) -> Self {
        self.attrs.push((
            name.into(),
            values.iter().map(|v| v.as_bytes().to_vec()).collect(),
        ));
        self
    }
    pub fn bin(mut self, name: &str, value: &[u8]) -> Self {
        self.attrs.push((name.into(), vec![value.to_vec()]));
        self
    }
    pub fn password(mut self, pw: &str) -> Self {
        self.password = Some(pw.into());
        self
    }
    fn values(&self, name: &str) -> Vec<&[u8]> {
        self.attrs
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .flat_map(|(_, v)| v.iter().map(Vec::as_slice))
            .collect()
    }
}

#[derive(Default)]
pub struct Directory {
    pub entries: Vec<Entry>,
    /// Bind requests with a password, of any outcome.
    pub binds: AtomicUsize,
    /// Every search filter, as sent.
    pub searches: Mutex<Vec<String>>,
}

#[derive(Clone)]
pub enum Tls {
    Plain,
    Ldaps(Arc<rustls::ServerConfig>),
    /// StartTLS.
    Upgrade(Arc<rustls::ServerConfig>),
}

enum Stream {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ServerConnection, TcpStream>>),
}

impl Read for Stream {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Stream::Plain(s) => s.read(b),
            Stream::Tls(s) => s.read(b),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        match self {
            Stream::Plain(s) => s.write(b),
            Stream::Tls(s) => s.write(b),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Stream::Plain(s) => s.flush(),
            Stream::Tls(s) => s.flush(),
        }
    }
}

/// Serve `dir` on a loopback port; returns "ldap[s]://127.0.0.1:port".
pub fn start(dir: Arc<Directory>, tls: Tls) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let scheme = if matches!(tls, Tls::Ldaps(_)) {
        "ldaps"
    } else {
        "ldap"
    };
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let (dir, tls) = (dir.clone(), tls.clone());
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(20)));
                let stream = match &tls {
                    Tls::Ldaps(c) => Stream::Tls(Box::new(rustls::StreamOwned::new(
                        rustls::ServerConnection::new(c.clone()).unwrap(),
                        s,
                    ))),
                    _ => Stream::Plain(s),
                };
                serve_conn(&dir, stream, &tls);
            });
        }
    });
    format!("{scheme}://{addr}")
}

fn read_frame(s: &mut impl Read) -> Option<Vec<u8>> {
    let mut head = [0u8; 2];
    s.read_exact(&mut head).ok()?;
    let mut frame = head.to_vec();
    let len = if head[1] & 0x80 == 0 {
        head[1] as usize
    } else {
        let n = (head[1] & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let mut b = vec![0u8; n];
        s.read_exact(&mut b).ok()?;
        frame.extend_from_slice(&b);
        b.iter().fold(0usize, |a, x| (a << 8) | *x as usize)
    };
    if len > 1 << 20 {
        return None;
    }
    let mut body = vec![0u8; len];
    s.read_exact(&mut body).ok()?;
    frame.extend_from_slice(&body);
    Some(frame)
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 128 {
        out.push(n as u8);
    } else {
        let bytes: Vec<u8> = n
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(content);
    out
}

fn int(tag: u8, v: u64) -> Vec<u8> {
    let mut b: Vec<u8> = v
        .to_be_bytes()
        .into_iter()
        .skip_while(|b| *b == 0)
        .collect();
    if b.is_empty() || b[0] & 0x80 != 0 {
        b.insert(0, 0);
    }
    tlv(tag, &b)
}

fn os(v: &[u8]) -> Vec<u8> {
    tlv(0x04, v)
}

fn result(rc: u64, diag: &str) -> Vec<u8> {
    [int(0x0a, rc), os(b""), os(diag.as_bytes())].concat()
}

fn message(id: u64, op: Vec<u8>) -> Vec<u8> {
    tlv(0x30, &[int(0x02, id), op].concat())
}

fn children(t: &StructureTag) -> &[StructureTag] {
    match &t.payload {
        PL::C(c) => c,
        PL::P(_) => &[],
    }
}

fn bytes(t: &StructureTag) -> &[u8] {
    match &t.payload {
        PL::P(b) => b,
        PL::C(_) => &[],
    }
}

fn uint(t: &StructureTag) -> u64 {
    bytes(t).iter().fold(0, |a, b| (a << 8) | *b as u64)
}

fn norm(dn: &str) -> String {
    super::normalize_dn(dn)
}

fn serve_conn(dir: &Directory, mut s: Stream, tls: &Tls) {
    let mut bound = false;
    while let Some(frame) = read_frame(&mut s) {
        let Ok((_, msg)) = parse_tag(&frame) else {
            return;
        };
        let parts = children(&msg);
        if parts.len() < 2 {
            return;
        }
        let id = uint(&parts[0]);
        let op = &parts[1];
        if op.class != TagClass::Application {
            return;
        }
        let reply: Vec<Vec<u8>> = match op.id {
            0 => {
                let f = children(op);
                let name = String::from_utf8_lossy(bytes(&f[1])).to_string();
                let pw = String::from_utf8_lossy(bytes(&f[2])).to_string();
                let rc = if pw.is_empty() {
                    // Anonymous or unauthenticated bind: accepted, but the
                    // connection stays anonymous.
                    bound = false;
                    0
                } else {
                    dir.binds.fetch_add(1, Ordering::SeqCst);
                    let ok = dir.entries.iter().any(|e| {
                        (norm(&e.dn) == norm(&name)
                            || e.values("userPrincipalName")
                                .iter()
                                .any(|v| v.eq_ignore_ascii_case(name.as_bytes())))
                            && e.password.as_deref() == Some(pw.as_str())
                    });
                    bound = ok;
                    if ok { 0 } else { 49 }
                };
                let diag = if rc == 49 {
                    "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 52e, v4563"
                } else {
                    ""
                };
                vec![message(id, tlv(0x61, &result(rc, diag)))]
            }
            2 => return,
            3 => search(dir, id, op, bound),
            23 => {
                let oid = children(op).first().map(bytes).unwrap_or_default();
                if oid == b"1.3.6.1.4.1.1466.20037"
                    && let (Tls::Upgrade(cfg), Stream::Plain(_)) = (tls, &s)
                {
                    let ok = message(
                        id,
                        tlv(
                            0x78,
                            &[result(0, ""), tlv(0x8a, b"1.3.6.1.4.1.1466.20037")].concat(),
                        ),
                    );
                    if s.write_all(&ok).is_err() {
                        return;
                    }
                    let Stream::Plain(tcp) = s else { return };
                    s = Stream::Tls(Box::new(rustls::StreamOwned::new(
                        rustls::ServerConnection::new(cfg.clone()).unwrap(),
                        tcp,
                    )));
                    continue;
                }
                vec![message(
                    id,
                    tlv(0x78, &result(2, "unsupported extended operation")),
                )]
            }
            _ => vec![message(id, tlv(0x65, &result(53, "unsupported")))],
        };
        for r in reply {
            if s.write_all(&r).is_err() {
                return;
            }
        }
        let _ = s.flush();
    }
}

fn search(dir: &Directory, id: u64, op: &StructureTag, bound: bool) -> Vec<Vec<u8>> {
    let f = children(op);
    let base = String::from_utf8_lossy(bytes(&f[0])).to_string();
    let size = uint(&f[3]) as usize;
    let filter = &f[6];
    let wanted: Vec<String> = children(&f[7])
        .iter()
        .map(|a| String::from_utf8_lossy(bytes(a)).to_string())
        .collect();
    dir.searches.lock().unwrap().push(show(filter));
    if !bound {
        return vec![message(
            id,
            tlv(
                0x65,
                &result(1, "000004DC: LdapErr: a successful bind must be completed"),
            ),
        )];
    }
    let nb = norm(&base);
    if !dir.entries.iter().any(|e| norm(&e.dn).ends_with(&nb)) {
        return vec![message(id, tlv(0x65, &result(32, "no such object")))];
    }
    let found: Vec<&Entry> = dir
        .entries
        .iter()
        .filter(|e| norm(&e.dn).ends_with(&nb) && matches(dir, e, filter, 0))
        .collect();
    let mut out = Vec::new();
    for e in found.iter().take(if size == 0 { usize::MAX } else { size }) {
        let attrs: Vec<u8> = e
            .attrs
            .iter()
            .filter(|(n, _)| {
                !wanted.iter().any(|w| w == "1.1")
                    && (wanted.is_empty() || wanted.iter().any(|w| w.eq_ignore_ascii_case(n)))
            })
            .flat_map(|(n, vs)| {
                let vals: Vec<u8> = vs.iter().flat_map(|v| os(v)).collect();
                tlv(0x30, &[os(n.as_bytes()), tlv(0x31, &vals)].concat())
            })
            .collect();
        out.push(message(
            id,
            tlv(0x64, &[os(e.dn.as_bytes()), tlv(0x30, &attrs)].concat()),
        ));
    }
    let rc = if size > 0 && found.len() > size { 4 } else { 0 };
    out.push(message(id, tlv(0x65, &result(rc, ""))));
    out
}

fn show(f: &StructureTag) -> String {
    let c = children(f);
    let s = |t: &StructureTag| String::from_utf8_lossy(bytes(t)).to_string();
    match f.id {
        0 => format!("(&{})", c.iter().map(show).collect::<String>()),
        1 => format!("(|{})", c.iter().map(show).collect::<String>()),
        2 => format!("(!{})", c.iter().map(show).collect::<String>()),
        3 => format!("({}={})", s(&c[0]), s(&c[1])),
        7 => format!("({}=*)", String::from_utf8_lossy(bytes(f))),
        9 => {
            let part = |id: u64| c.iter().find(|t| t.id == id).map(s).unwrap_or_default();
            format!("({}:{}:={})", part(2), part(1), part(3))
        }
        n => format!("(?{n})"),
    }
}

fn matches(dir: &Directory, e: &Entry, f: &StructureTag, depth: usize) -> bool {
    let c = children(f);
    match f.id {
        0 => c.iter().all(|x| matches(dir, e, x, depth)),
        1 => c.iter().any(|x| matches(dir, e, x, depth)),
        2 => !c.iter().any(|x| matches(dir, e, x, depth)),
        3 => {
            let attr = String::from_utf8_lossy(bytes(&c[0])).to_string();
            let want = bytes(&c[1]);
            e.values(&attr).iter().any(|v| {
                v.eq_ignore_ascii_case(want)
                    || (attr.to_ascii_lowercase().contains("member")
                        && norm(&String::from_utf8_lossy(v))
                            == norm(&String::from_utf8_lossy(want)))
            })
        }
        7 => !e.values(&String::from_utf8_lossy(bytes(f))).is_empty(),
        9 => {
            let part = |id: u64| c.iter().find(|t| t.id == id).map(bytes).unwrap_or_default();
            if part(1) != AD_IN_CHAIN.as_bytes() || !part(2).eq_ignore_ascii_case(b"member") {
                return false;
            }
            let target = norm(&String::from_utf8_lossy(part(3)));
            in_chain(dir, e, &target, depth)
        }
        _ => false,
    }
}

/// `group` lists `target` as a member, directly or through member groups.
fn in_chain(dir: &Directory, group: &Entry, target: &str, depth: usize) -> bool {
    if depth > 8 {
        return false;
    }
    group.values("member").iter().any(|m| {
        let m = norm(&String::from_utf8_lossy(m));
        m == target
            || dir
                .entries
                .iter()
                .find(|x| norm(&x.dn) == m)
                .is_some_and(|sub| in_chain(dir, sub, target, depth + 1))
    })
}

// ----- fixtures -----

const BASE: &str = "DC=corp,DC=example";
const GUID: [u8; 16] = [
    0xff, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0,
];

/// A small Active Directory.
pub fn ad() -> Arc<Directory> {
    let g = |cn: &str| format!("CN={cn},OU=Groups,{BASE}");
    let person = |cn: &str, sam: &str| {
        Entry::new(&format!("CN={cn},OU=People,{BASE}"))
            .attr(
                "objectClass",
                &["top", "person", "organizationalPerson", "user"],
            )
            .attr("sAMAccountName", &[sam])
            .attr("userPrincipalName", &[&format!("{sam}@corp.example")])
    };
    let carol = format!("CN=Carol Nested,OU=People,{BASE}");
    Arc::new(Directory {
        entries: vec![
            Entry::new(BASE).attr("objectClass", &["domain"]),
            Entry::new(&format!("CN=ono-svc,OU=Service,{BASE}"))
                .attr("objectClass", &["top", "person", "user"])
                .attr("sAMAccountName", &["ono-svc"])
                .password("svc-pass-1"),
            person("Alice Admin", "alice")
                .bin("objectGUID", &GUID)
                .attr("memberOf", &[&g("NetOps"), &g("Paris")])
                .password("alice-pass-1"),
            person("Bob Viewer", "bob")
                .attr("memberOf", &[&g("Helpdesk")])
                .password("bob-pass-1"),
            person("Carol Nested", "carol").password("carol-pass-1"),
            person("Eve Nobody", "eve").password("eve-pass-1"),
            person("Dup One", "dup").password("dup-pass-1"),
            person("Dup Two", "dup").password("dup-pass-2"),
            Entry::new(&g("NetOps"))
                .attr("objectClass", &["group"])
                .attr(
                    "member",
                    &[&format!("CN=Alice Admin,OU=People,{BASE}"), &g("Tier2")],
                ),
            Entry::new(&g("Tier2"))
                .attr("objectClass", &["group"])
                .attr("member", &[&carol]),
            Entry::new(&g("Helpdesk")).attr("objectClass", &["group"]),
            Entry::new(&g("Paris")).attr("objectClass", &["group"]),
        ],
        ..Default::default()
    })
}

/// A small OpenLDAP directory without memberOf.
pub fn openldap() -> Arc<Directory> {
    Arc::new(Directory {
        entries: vec![
            Entry::new("dc=example,dc=org").attr("objectClass", &["dcObject"]),
            Entry::new("uid=dave,ou=people,dc=example,dc=org")
                .attr("objectClass", &["inetOrgPerson", "person", "posixAccount"])
                .attr("uid", &["dave"])
                .attr("entryUUID", &["5B1F7C9A-0000-4000-8000-00000000D4E5"])
                .password("dave-pass-1"),
            Entry::new("cn=noc,ou=groups,dc=example,dc=org")
                .attr("objectClass", &["groupOfNames"])
                .attr("member", &["uid=dave,ou=people,dc=example,dc=org"]),
            Entry::new("cn=staff,ou=groups,dc=example,dc=org")
                .attr("objectClass", &["posixGroup"])
                .attr("memberUid", &["dave"]),
        ],
        ..Default::default()
    })
}

pub fn ad_config(url: &str) -> Ldap {
    Ldap {
        enabled: true,
        url: url.into(),
        bind_dn: format!("CN=ono-svc,OU=Service,{BASE}"),
        bind_password: "svc-pass-1".into(),
        user_base: BASE.into(),
        admin_groups: vec!["NetOps".into()],
        viewer_groups: vec![format!("cn=helpdesk, ou=groups, {}", BASE.to_lowercase())],
        timeout_seconds: 5,
        ..Default::default()
    }
}

pub fn tls_pair() -> (Arc<rustls::ServerConfig>, String) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".into(), "localhost".into()]).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.cert.der().clone()], key)
    .unwrap();
    (Arc::new(cfg), cert.cert.pem())
}

async fn auth(cfg: &Ldap, user: &str, pw: &str) -> (Result<Identity, Failure>, Vec<String>) {
    let mut trace = Vec::new();
    let r = authenticate(cfg, user, pw, &mut trace).await;
    (r, trace)
}

fn credentials(r: Result<Identity, Failure>) -> String {
    match r {
        Err(Failure::Credentials(m)) => m,
        other => panic!("expected a credentials failure, got {other:?}"),
    }
}

fn directory(r: Result<Identity, Failure>) -> String {
    match r {
        Err(Failure::Directory(m)) => m,
        other => panic!("expected a directory failure, got {other:?}"),
    }
}

// ----- unit tests -----

#[test]
fn urls() {
    assert_eq!(
        check_url("ldaps://dc1.corp.example", false).unwrap(),
        "dc1.corp.example"
    );
    assert_eq!(check_url("ldaps://dc1:3269/", false).unwrap(), "dc1");
    assert!(check_url("ldap://dc1.corp.example", true).is_ok());
    assert!(check_url("ldap://127.0.0.1:3389", false).is_ok());
    assert!(check_url("ldap://[::1]:389", false).is_ok());
    for bad in [
        ("ldap://dc1.corp.example", false),
        ("ldaps://dc1", true),
        ("ldaps://user:pw@dc1", false),
        ("ldaps://dc1/dc=corp", false),
        ("https://dc1", false),
        ("dc1", false),
        ("ldaps://", false),
    ] {
        assert!(check_url(bad.0, bad.1).is_err(), "{bad:?}");
    }
}

#[test]
fn filters() {
    assert!(check_filter(DEFAULT_USER_FILTER, &["user"]).is_ok());
    assert!(check_filter(DEFAULT_GROUP_FILTER, &["user", "dn"]).is_ok());
    assert!(check_filter("(member={dn})", &["user", "dn"]).is_ok());
    assert!(check_filter("(uid=alice)", &["user"]).is_err());
    assert!(check_filter("(uid={user}", &["user"]).is_err());
    assert!(check_filter("(uid={name})(uid={user})", &["user"]).is_err());
    assert!(check_filter("(member={dn})", &["user"]).is_err());
}

#[test]
fn login_names() {
    for ok in ["alice", "alice@corp.example", "a.b-c_d", "A1"] {
        assert!(login_name_ok(ok), "{ok}");
    }
    let long = "a".repeat(129);
    for bad in [
        "", "*", "a)(uid=*", "a,ou=x", "a\\b", "a b", "-a", "@x", "é", "a=b", &long,
    ] {
        assert!(!login_name_ok(bad), "{bad}");
    }
}

#[test]
fn group_names_and_dns() {
    let dn = "CN=Net Ops,OU=Groups,DC=corp,DC=example";
    assert_eq!(first_rdn_value(dn), "Net Ops");
    assert_eq!(first_rdn_value("cn=a\\,b,ou=x"), "a,b");
    assert!(group_matches(dn, "net ops"));
    assert!(group_matches(
        dn,
        "cn=net ops, ou=groups, dc=corp, dc=example"
    ));
    assert!(!group_matches(dn, "Net"));
    assert!(!group_matches(dn, "CN=Net Ops,OU=Other,DC=corp,DC=example"));
    assert!(!group_matches(dn, "Groups"));
}

#[test]
fn validation() {
    let mut c = ad_config("ldap://dc1.corp.example");
    let mut cfg = crate::config::Config {
        ldap: c.clone(),
        ..Default::default()
    };
    let e = cfg.validate().unwrap_err();
    assert!(e.contains("ldap.url"), "{e}");
    c.url = "ldaps://dc1.corp.example".into();
    cfg.ldap = c.clone();
    cfg.validate().unwrap();
    let broken = Ldap {
        bind_dn: String::new(),
        user_base: String::new(),
        admin_groups: vec![],
        viewer_groups: vec![],
        user_filter: "(uid=fixed)".into(),
        timeout_seconds: 0,
        ..c.clone()
    };
    cfg.ldap = broken;
    let e = cfg.validate().unwrap_err();
    for k in [
        "ldap.bind_template",
        "ldap.bind_password",
        "ldap.user_base",
        "ldap.user_filter",
        "ldap.admin_groups",
        "ldap.timeout_seconds",
    ] {
        assert!(e.contains(k), "{k} missing from {e}");
    }
    let mut sites = std::collections::BTreeMap::new();
    sites.insert("Paris".to_string(), vec!["   ".to_string()]);
    cfg.ldap = Ldap {
        site_groups: sites,
        ..c
    };
    assert!(cfg.validate().unwrap_err().contains("ldap.site_groups"));
}

// ----- against the fake directory -----

#[tokio::test]
async fn service_account_sign_in_reads_groups_and_role() {
    let dir = ad();
    let cfg = ad_config(&start(dir.clone(), Tls::Plain));
    let (r, trace) = auth(&cfg, "alice", "alice-pass-1").await;
    let i = r.unwrap();
    assert_eq!(i.dn, format!("CN=Alice Admin,OU=People,{BASE}"));
    assert_eq!(i.subject, "guid:ff102030405060708090a0b0c0d0e0f0");
    assert_eq!(i.names, ["alice", "alice"]);
    assert_eq!(i.groups.len(), 2);
    assert_eq!(role_for(&i.groups, &cfg), Some(Role::Admin));
    assert!(
        trace.iter().any(|t| t.contains("service account")),
        "{trace:?}"
    );
    assert!(trace.last().unwrap().contains("Password accepted"));
    // The user name is the user principal name too.
    let (r, _) = auth(&cfg, "alice@corp.example", "alice-pass-1").await;
    assert_eq!(r.unwrap().subject, "guid:ff102030405060708090a0b0c0d0e0f0");
    // A DN in viewer_groups matches regardless of case and spacing.
    let (r, _) = auth(&cfg, "bob", "bob-pass-1").await;
    let groups = r.unwrap().groups;
    assert_eq!(role_for(&groups, &cfg), Some(Role::Viewer));
    // In no listed group.
    let (r, _) = auth(&cfg, "eve", "eve-pass-1").await;
    assert_eq!(role_for(&r.unwrap().groups, &cfg), None);
}

#[tokio::test]
async fn wrong_password_and_unknown_user_look_the_same() {
    let dir = ad();
    let cfg = ad_config(&start(dir.clone(), Tls::Plain));
    let m = credentials(auth(&cfg, "alice", "wrong-password").await.0);
    assert!(m.contains("result 49") && m.contains("data 52e"), "{m}");
    let m = credentials(auth(&cfg, "nobody", "whatever-1").await.0);
    assert!(m.contains("no directory entry"), "{m}");
    let m = credentials(auth(&cfg, "dup", "dup-pass-1").await.0);
    assert!(m.contains("more than one"), "{m}");
}

#[tokio::test]
async fn empty_passwords_and_odd_names_never_reach_the_directory() {
    let dir = ad();
    let cfg = ad_config(&start(dir.clone(), Tls::Plain));
    // The fake, like real directories, accepts an empty password as an
    // unauthenticated bind; ONO must refuse it first.
    credentials(auth(&cfg, "alice", "").await.0);
    for name in ["*", "alice)(uid=*", "alice,OU=People", "a\\b"] {
        credentials(auth(&cfg, name, "alice-pass-1").await.0);
    }
    assert_eq!(dir.binds.load(Ordering::SeqCst), 0);
    assert!(dir.searches.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_password_is_checked_after_every_read() {
    let dir = ad();
    let cfg = ad_config(&start(dir.clone(), Tls::Plain));
    auth(&cfg, "alice", "alice-pass-1").await.0.unwrap();
    // Service bind, then the user's bind last.
    assert_eq!(dir.binds.load(Ordering::SeqCst), 2);
    let s = dir.searches.lock().unwrap().clone();
    assert_eq!(s.len(), 1, "{s:?}");
    assert!(s[0].contains("(sAMAccountName=alice)"), "{s:?}");
}

#[tokio::test]
async fn nested_groups_use_the_in_chain_rule() {
    let dir = ad();
    let mut cfg = ad_config(&start(dir.clone(), Tls::Plain));
    let (r, _) = auth(&cfg, "carol", "carol-pass-1").await;
    assert_eq!(role_for(&r.unwrap().groups, &cfg), None);
    cfg.nested_groups = true;
    let (r, trace) = auth(&cfg, "carol", "carol-pass-1").await;
    let groups = r.unwrap().groups;
    assert_eq!(role_for(&groups, &cfg), Some(Role::Admin), "{trace:?}");
    assert!(groups.iter().any(|g| g.starts_with("CN=Tier2")));
    assert!(
        dir.searches
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.contains(AD_IN_CHAIN))
    );
}

#[tokio::test]
async fn bind_template_without_a_service_account() {
    let dir = ad();
    let cfg = Ldap {
        bind_dn: String::new(),
        bind_password: String::new(),
        bind_template: "{user}@corp.example".into(),
        ..ad_config(&start(dir.clone(), Tls::Plain))
    };
    let (r, trace) = auth(&cfg, "alice", "alice-pass-1").await;
    assert_eq!(r.unwrap().groups.len(), 2, "{trace:?}");
    assert!(trace[1].contains("alice@corp.example"));
    credentials(auth(&cfg, "alice", "nope-nope-1").await.0);
    // Only the one bind each time: no service account.
    assert_eq!(dir.binds.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn openldap_groups_by_search() {
    let dir = openldap();
    let url = start(dir.clone(), Tls::Plain);
    let cfg = Ldap {
        enabled: true,
        url,
        bind_template: "uid={user},ou=people,dc=example,dc=org".into(),
        user_base: "dc=example,dc=org".into(),
        group_base: "ou=groups,dc=example,dc=org".into(),
        admin_groups: vec!["noc".into()],
        viewer_groups: vec!["staff".into()],
        timeout_seconds: 5,
        ..Default::default()
    };
    let (r, trace) = auth(&cfg, "dave", "dave-pass-1").await;
    let i = r.unwrap();
    assert_eq!(i.subject, "uuid:5b1f7c9a-0000-4000-8000-00000000d4e5");
    assert_eq!(i.names[0], "dave");
    assert_eq!(i.groups.len(), 2, "{trace:?}");
    assert_eq!(role_for(&i.groups, &cfg), Some(Role::Admin));
}

#[tokio::test]
async fn directory_problems_are_not_password_problems() {
    let dir = ad();
    let url = start(dir.clone(), Tls::Plain);
    let wrong_service = Ldap {
        bind_password: "not-the-password".into(),
        ..ad_config(&url)
    };
    let m = directory(auth(&wrong_service, "alice", "alice-pass-1").await.0);
    assert!(m.contains("service account"), "{m}");
    let wrong_base = Ldap {
        user_base: "DC=other,DC=example".into(),
        ..ad_config(&url)
    };
    let m = directory(auth(&wrong_base, "alice", "alice-pass-1").await.0);
    assert!(m.contains("result 32"), "{m}");
    // Nothing listening.
    let free = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    let m = directory(
        auth(
            &ad_config(&format!("ldap://127.0.0.1:{port}")),
            "alice",
            "x-1",
        )
        .await
        .0,
    );
    assert!(m.contains("connecting"), "{m}");
    // The service password file is read at sign-in.
    let missing = Ldap {
        bind_password: String::new(),
        bind_password_file: "Z:/no/such/ono-ldap-secret.txt".into(),
        ..ad_config(&url)
    };
    directory(auth(&missing, "alice", "alice-pass-1").await.0);
}

#[tokio::test]
async fn a_silent_server_times_out() {
    // Accepts connections and never answers.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        let held: Vec<_> = l.incoming().take(4).collect();
        std::thread::sleep(std::time::Duration::from_secs(30));
        drop(held);
    });
    let cfg = Ldap {
        timeout_seconds: 2,
        ..ad_config(&format!("ldap://{addr}"))
    };
    let t = std::time::Instant::now();
    directory(auth(&cfg, "alice", "alice-pass-1").await.0);
    assert!(t.elapsed() < std::time::Duration::from_secs(20));
}

#[tokio::test]
async fn ldaps_trusts_only_the_configured_ca() {
    let (server, pem) = tls_pair();
    let url = start(ad(), Tls::Ldaps(server));
    let tmp = tempfile::tempdir().unwrap();
    let ca = tmp.path().join("ca.pem");
    std::fs::write(&ca, &pem).unwrap();
    let trusted = Ldap {
        ca_file: ca.display().to_string(),
        ..ad_config(&url)
    };
    auth(&trusted, "alice", "alice-pass-1").await.0.unwrap();
    // Another certificate is not trusted.
    let (_, other) = tls_pair();
    let ca2 = tmp.path().join("other.pem");
    std::fs::write(&ca2, &other).unwrap();
    let untrusted = Ldap {
        ca_file: ca2.display().to_string(),
        ..ad_config(&url)
    };
    directory(auth(&untrusted, "alice", "alice-pass-1").await.0);
    // Neither is the operating system's store, for a self-signed server.
    directory(auth(&ad_config(&url), "alice", "alice-pass-1").await.0);
    // A file with no certificate is an error, not a fallback.
    let empty = tmp.path().join("empty.pem");
    std::fs::write(&empty, "nothing").unwrap();
    let m = directory(
        auth(
            &Ldap {
                ca_file: empty.display().to_string(),
                ..ad_config(&url)
            },
            "alice",
            "alice-pass-1",
        )
        .await
        .0,
    );
    assert!(m.contains("no certificate"), "{m}");
}

#[tokio::test]
async fn starttls_upgrades_before_any_password() {
    let (server, pem) = tls_pair();
    let url = start(ad(), Tls::Upgrade(server));
    let tmp = tempfile::tempdir().unwrap();
    let ca = tmp.path().join("ca.pem");
    std::fs::write(&ca, &pem).unwrap();
    let cfg = Ldap {
        starttls: true,
        ca_file: ca.display().to_string(),
        ..ad_config(&url)
    };
    let (r, trace) = auth(&cfg, "alice", "alice-pass-1").await;
    r.unwrap();
    assert!(trace[0].contains("StartTLS"));
}
