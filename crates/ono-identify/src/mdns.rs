//! Multicast DNS / DNS-SD probes (RFC 6762, RFC 6763).
//!
//! - [`mdns_query_host`]: a *legacy unicast* query (RFC 6762 6.7: source port
//!   is not 5353, so the responder answers unicast to our port, echoing the
//!   ID) sent directly to `ip:5353`, with the QU bit set (RFC 6762 5.4). Round
//!   one asks for the reverse PTR `d.c.b.a.in-addr.arpa` and the DNS-SD
//!   service-type enumeration `_services._dns-sd._udp.local` (RFC 6763 9);
//!   round two asks for instances of the service types learned, to collect
//!   SRV/TXT records. Many responders (Apple, Avahi, printers) answer; some
//!   only answer multicast queries and will not respond at all.
//! - [`mdns_browse`]: the same two rounds sent once to 224.0.0.251:5353 out of
//!   a given local interface, collecting unicast replies for a bounded window.
//!
//! Evidence is attributed only to the datagram's source address: A records
//! and reverse PTRs that name a *different* address are ignored, so one
//! responder cannot assign names to other hosts.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    time::Duration,
};

use crate::{
    dns::{CLASS_IN, CLASS_TOP_BIT, Message, Name, Question, RData, TYPE_PTR},
    net::{Deadline, clean_text, recv_until, transient, txid, udp_for, udp_multicast},
};

pub const MDNS_PORT: u16 = 5353;
pub const MDNS_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const SERVICES_NAME: &str = "_services._dns-sd._udp.local";
/// Bounds on what one host may contribute.
const MAX_SERVICES: usize = 64;
const MAX_INSTANCES: usize = 64;
const MAX_HINTS: usize = 32;
const MAX_HINT_VALUE: usize = 128;
const MAX_HOSTS: usize = 1024;
/// Service types asked about in round two (questions per message).
const MAX_TYPE_QUERIES: usize = 24;

/// TXT keys kept as model/identity hints (lower-cased):
/// `model` (Apple `_device-info`, AirPlay), `am` (AirPlay model), `md`
/// (Google Cast model), `fn` (Cast friendly name), `ty` (printer make and
/// model, RFC 6763-based Bonjour Printing spec), `product`, `usb_mfg`,
/// `usb_mdl` (printers), `mfg`, `manufacturer`, `osxvers`, `vendor`.
pub const HINT_KEYS: &[&str] = &[
    "model",
    "am",
    "md",
    "fn",
    "ty",
    "product",
    "usb_mfg",
    "usb_mdl",
    "mfg",
    "manufacturer",
    "osxvers",
    "vendor",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsHost {
    pub ip: IpAddr,
    /// e.g. `printer.local` (from the reverse PTR, an A record for this IP,
    /// or an SRV target).
    pub hostname: Option<String>,
    /// Service types such as `_ipp._tcp` (without `.local`).
    pub services: Vec<String>,
    /// Instance labels such as `Office Printer`.
    pub instances: Vec<String>,
    /// `(key, value)` TXT pairs whose key is in [`HINT_KEYS`].
    pub txt_hints: Vec<(String, String)>,
}

impl MdnsHost {
    pub fn new(ip: IpAddr) -> Self {
        MdnsHost {
            ip,
            hostname: None,
            services: vec![],
            instances: vec![],
            txt_hints: vec![],
        }
    }

    pub fn has_service(&self, ty: &str) -> bool {
        self.services.iter().any(|s| s.eq_ignore_ascii_case(ty))
    }

    pub fn hint(&self, key: &str) -> Option<&str> {
        self.txt_hints
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    fn is_empty(&self) -> bool {
        self.hostname.is_none() && self.services.is_empty() && self.instances.is_empty()
    }
}

/// `d.c.b.a.in-addr.arpa` for `a.b.c.d` (RFC 1035 3.5).
pub fn reverse_name(ip: Ipv4Addr) -> Name {
    let o = ip.octets();
    Name(
        [o[3], o[2], o[1], o[0]]
            .iter()
            .map(|b| b.to_string().into_bytes())
            .chain([b"in-addr".to_vec(), b"arpa".to_vec()])
            .collect(),
    )
}

fn parse_reverse(name: &Name) -> Option<Ipv4Addr> {
    if name.0.len() != 6
        || !name.0[4].eq_ignore_ascii_case(b"in-addr")
        || !name.0[5].eq_ignore_ascii_case(b"arpa")
    {
        return None;
    }
    let mut o = [0u8; 4];
    for (i, label) in name.0[..4].iter().enumerate() {
        o[3 - i] = std::str::from_utf8(label).ok()?.parse().ok()?;
    }
    Some(Ipv4Addr::from(o))
}

fn services_name() -> Name {
    Name::from_dotted(SERVICES_NAME).unwrap_or_default()
}

fn qu(name: Name) -> Question {
    Question {
        name,
        qtype: TYPE_PTR,
        qclass: CLASS_IN | CLASS_TOP_BIT,
    }
}

/// Round one for a single host: reverse PTR + service enumeration, QU bit.
pub fn host_query(id: u16, ip: Ipv4Addr) -> Vec<u8> {
    let m = Message {
        id,
        questions: vec![qu(reverse_name(ip)), qu(services_name())],
        ..Default::default()
    };
    m.encode().unwrap_or_default()
}

/// Round one for a browse: service enumeration only.
pub fn browse_query(id: u16) -> Vec<u8> {
    let m = Message {
        id,
        questions: vec![qu(services_name())],
        ..Default::default()
    };
    m.encode().unwrap_or_default()
}

/// Round two: PTR questions for up to 24 service types (e.g. `_ipp._tcp.local`).
pub fn instance_query(id: u16, types: &[Name]) -> Vec<u8> {
    let questions = types
        .iter()
        .take(MAX_TYPE_QUERIES)
        .cloned()
        .map(qu)
        .collect();
    Message {
        id,
        questions,
        ..Default::default()
    }
    .encode()
    .unwrap_or_default()
}

/// `_ipp._tcp.local` -> `_ipp._tcp` if it looks like a DNS-SD service type.
fn service_type(name: &Name) -> Option<String> {
    let l = &name.0;
    if l.len() == 3
        && l[0].first() == Some(&b'_')
        && (l[1].eq_ignore_ascii_case(b"_tcp") || l[1].eq_ignore_ascii_case(b"_udp"))
        && l[2].eq_ignore_ascii_case(b"local")
    {
        let s = clean_text(&l[0], 64);
        let proto = if l[1].eq_ignore_ascii_case(b"_tcp") {
            "_tcp"
        } else {
            "_udp"
        };
        Some(format!("{}.{proto}", s.to_ascii_lowercase()))
    } else {
        None
    }
}

fn push_unique(v: &mut Vec<String>, s: String, max: usize) {
    if v.len() < max && !v.iter().any(|x| x.eq_ignore_ascii_case(&s)) {
        v.push(s);
    }
}

fn display_host(name: &Name) -> String {
    clean_text(name.to_string().trim_end_matches('.').as_bytes(), 255)
}

/// Accumulates evidence from responses, keyed by source address.
#[derive(Debug, Default)]
pub struct Collector {
    hosts: BTreeMap<IpAddr, MdnsHost>,
    /// Service-type names seen (for round two).
    types: Vec<Name>,
}

impl Collector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Fold one decoded response from `src` into the collection.
    pub fn absorb(&mut self, src: IpAddr, msg: &Message) {
        if !msg.is_response() || msg.rcode() != 0 {
            return;
        }
        if !self.hosts.contains_key(&src) && self.hosts.len() >= MAX_HOSTS {
            return;
        }
        let services = services_name();
        let host = self.hosts.entry(src).or_insert_with(|| MdnsHost::new(src));
        let mut srv_target = None;
        for r in msg.records() {
            match &r.data {
                RData::Ptr(target) if r.name.eq_ignore_case(&services) => {
                    if let Some(t) = service_type(target) {
                        push_unique(&mut host.services, t, MAX_SERVICES);
                        if self.types.len() < MAX_TYPE_QUERIES * 4
                            && !self.types.iter().any(|x| x.eq_ignore_case(target))
                        {
                            self.types.push(target.clone());
                        }
                    }
                }
                RData::Ptr(target) if parse_reverse(&r.name).is_some() => {
                    if parse_reverse(&r.name).map(IpAddr::V4) == Some(src) {
                        host.hostname = Some(display_host(target));
                    }
                }
                RData::Ptr(target) => {
                    if let Some(t) = service_type(&r.name)
                        && target.ends_with(&r.name)
                        && target.0.len() == r.name.0.len() + 1
                    {
                        push_unique(&mut host.services, t, MAX_SERVICES);
                        if let Some(inst) = target.first_label() {
                            push_unique(
                                &mut host.instances,
                                clean_text(inst.as_bytes(), 63),
                                MAX_INSTANCES,
                            );
                        }
                    }
                }
                RData::A(a) if IpAddr::V4(*a) == src => {
                    host.hostname.get_or_insert_with(|| display_host(&r.name));
                }
                RData::Aaaa(a) if IpAddr::V6(*a) == src => {
                    host.hostname.get_or_insert_with(|| display_host(&r.name));
                }
                RData::Srv { target, .. } => {
                    if srv_target.is_none() && !target.0.is_empty() {
                        srv_target = Some(display_host(target));
                    }
                    if let Some(t) = service_type(&r.name.parent(1)) {
                        push_unique(&mut host.services, t, MAX_SERVICES);
                    }
                }
                RData::Txt(strings) => {
                    for s in strings {
                        let Some(eq) = s.iter().position(|&b| b == b'=') else {
                            continue;
                        };
                        let key = String::from_utf8_lossy(&s[..eq]).to_ascii_lowercase();
                        if !HINT_KEYS.contains(&key.as_str()) || host.txt_hints.len() >= MAX_HINTS {
                            continue;
                        }
                        let value = clean_text(&s[eq + 1..], MAX_HINT_VALUE);
                        if !value.is_empty()
                            && !host.txt_hints.iter().any(|(k, v)| *k == key && *v == value)
                        {
                            host.txt_hints.push((key, value));
                        }
                    }
                }
                _ => {}
            }
        }
        if host.hostname.is_none() {
            host.hostname = srv_target;
        }
    }

    /// Service types learned so far, for an instance query.
    pub fn service_types(&self) -> &[Name] {
        &self.types
    }

    /// Hosts that contributed something.
    pub fn finish(self) -> Vec<MdnsHost> {
        self.hosts.into_values().filter(|h| !h.is_empty()).collect()
    }
}

/// Query one host directly (legacy unicast to `ip:5353`).
pub fn mdns_query_host(ip: Ipv4Addr, timeout: Duration) -> Option<MdnsHost> {
    mdns_query_host_at(SocketAddr::new(ip.into(), MDNS_PORT), ip, timeout)
}

/// As [`mdns_query_host`], sending to `addr` and asking about `ip`.
/// Half the timeout is spent on round one, the rest on round two (only if
/// round one found service types). Returns `None` if nothing answered.
pub fn mdns_query_host_at(addr: SocketAddr, ip: Ipv4Addr, timeout: Duration) -> Option<MdnsHost> {
    let deadline = Deadline::after(timeout);
    let half = Deadline::after(timeout / 2);
    let socket = udp_for(addr).ok()?;
    let target = IpAddr::V4(ip);
    let mut collector = Collector::new();
    let id = txid();
    socket.send_to(&host_query(id, ip), addr).ok()?;
    let mut buf = vec![0u8; crate::dns::MAX_MESSAGE];
    let mut round_two = false;
    let mut answered = false;
    loop {
        let window = if round_two { deadline } else { half };
        match recv_until(&socket, window, &mut buf) {
            Ok(Some((n, from))) if from.ip() == addr.ip() => {
                let Ok(m) = Message::decode(&buf[..n]) else {
                    continue;
                };
                if !m.is_response() {
                    continue;
                }
                answered = true;
                // Only datagrams from `addr` get here; attribute them to `ip`
                // (identical except in tests).
                collector.absorb(target, &m);
                if round_two {
                    break; // responders answer the instance query in one packet
                }
                // Stop round one early once both questions are answered.
                if collector
                    .hosts
                    .get(&target)
                    .is_some_and(|h| h.hostname.is_some() && !h.services.is_empty())
                {
                    round_two = true;
                    if !send_round_two(&socket, addr, &collector) {
                        break;
                    }
                }
            }
            Ok(Some(_)) => {}
            Ok(None) if !round_two => {
                round_two = true;
                if !send_round_two(&socket, addr, &collector) {
                    break;
                }
            }
            Ok(None) => break,
            Err(e) if transient(&e) && deadline.remaining().is_some() => {}
            Err(_) => break,
        }
    }
    if !answered {
        return None;
    }
    collector.finish().pop()
}

fn send_round_two(socket: &std::net::UdpSocket, addr: SocketAddr, c: &Collector) -> bool {
    let types = c.service_types();
    !types.is_empty() && socket.send_to(&instance_query(txid(), types), addr).is_ok()
}

/// One-shot DNS-SD browse out of the interface with address `local`:
/// sends to 224.0.0.251:5353 and collects unicast replies for `window`.
pub fn mdns_browse(local: Ipv4Addr, window: Duration) -> std::io::Result<Vec<MdnsHost>> {
    mdns_browse_at(
        SocketAddr::new(local.into(), 0),
        SocketAddrV4::new(MDNS_GROUP, MDNS_PORT).into(),
        window,
    )
}

/// As [`mdns_browse`] with an explicit bind address and destination (a
/// unicast destination works too, which is how the tests run).
pub fn mdns_browse_at(
    bind: SocketAddr,
    target: SocketAddr,
    window: Duration,
) -> std::io::Result<Vec<MdnsHost>> {
    let deadline = Deadline::after(window);
    let half = Deadline::after(window / 2);
    // RFC 6762 11: multicast DNS packets are sent with IP TTL 255.
    let socket = udp_multicast(bind, target, 255)?;
    socket.send_to(&browse_query(txid()), target)?;
    let mut collector = Collector::new();
    let mut buf = vec![0u8; crate::dns::MAX_MESSAGE];
    let mut round_two = false;
    loop {
        let w = if round_two { deadline } else { half };
        match recv_until(&socket, w, &mut buf) {
            Ok(Some((n, from))) => {
                if let Ok(m) = Message::decode(&buf[..n]) {
                    collector.absorb(from.ip(), &m);
                }
            }
            Ok(None) if !round_two => {
                round_two = true;
                let types = collector.service_types();
                if !types.is_empty() {
                    for chunk in types.chunks(MAX_TYPE_QUERIES) {
                        let _ = socket.send_to(&instance_query(txid(), chunk), target);
                    }
                }
            }
            Ok(None) => break,
            Err(e) if transient(&e) && deadline.remaining().is_some() => {}
            Err(e) => return Err(e),
        }
    }
    Ok(collector.finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{Record, TYPE_A, TYPE_SRV, TYPE_TXT};
    use std::{net::UdpSocket, thread};

    fn n(s: &str) -> Name {
        Name::from_dotted(s).unwrap()
    }

    fn rec(name: Name, rtype: u16, data: RData) -> Record {
        Record {
            name,
            rtype,
            class: CLASS_IN | CLASS_TOP_BIT,
            ttl: 120,
            data,
        }
    }

    #[test]
    fn host_query_bytes() {
        let b = host_query(0x0102, Ipv4Addr::new(192, 168, 1, 20));
        let mut want = vec![0x01, 0x02, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0];
        want.extend_from_slice(b"\x0220\x011\x03168\x03192\x07in-addr\x04arpa\x00\x00\x0c\x80\x01");
        want.extend_from_slice(b"\x09_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x80\x01");
        assert_eq!(b, want);
        assert_eq!(
            parse_reverse(&reverse_name(Ipv4Addr::new(10, 1, 2, 3))),
            Some(Ipv4Addr::new(10, 1, 2, 3))
        );
        assert_eq!(parse_reverse(&n("300.1.1.1.in-addr.arpa")), None);
        assert_eq!(parse_reverse(&n("1.1.1.in-addr.arpa")), None);
    }

    #[test]
    fn instance_query_compresses() {
        let b = instance_query(1, &[n("_ipp._tcp.local"), n("_http._tcp.local")]);
        let m = Message::decode(&b).unwrap();
        assert_eq!(m.questions.len(), 2);
        assert_eq!(m.questions[1].name, n("_http._tcp.local"));
        // Second question: "_http" label + pointer to "_tcp.local" (offset 17).
        assert!(b.ends_with(b"\x05_http\xc0\x11\x00\x0c\x80\x01"));
    }

    fn printer_response(id: u16, ip: Ipv4Addr) -> Vec<u8> {
        let inst = n("_ipp._tcp.local").child(b"Office Printer").unwrap();
        Message {
            id,
            flags: 0x8400,
            questions: vec![],
            answers: vec![
                rec(
                    reverse_name(ip),
                    TYPE_PTR,
                    RData::Ptr(n("prn-office.local")),
                ),
                rec(n(SERVICES_NAME), TYPE_PTR, RData::Ptr(n("_ipp._tcp.local"))),
                rec(
                    n(SERVICES_NAME),
                    TYPE_PTR,
                    RData::Ptr(n("_printer._tcp.local")),
                ),
            ],
            authorities: vec![],
            additionals: vec![
                rec(n("_ipp._tcp.local"), TYPE_PTR, RData::Ptr(inst.clone())),
                rec(
                    inst.clone(),
                    TYPE_SRV,
                    RData::Srv {
                        priority: 0,
                        weight: 0,
                        port: 631,
                        target: n("prn-office.local"),
                    },
                ),
                rec(
                    inst,
                    TYPE_TXT,
                    RData::Txt(vec![
                        b"txtvers=1".to_vec(),
                        b"ty=Brother HL-L2350DW".to_vec(),
                        b"TY=dup".to_vec(),
                        b"md".to_vec(),
                    ]),
                ),
                // An A record for some *other* address must be ignored.
                rec(
                    n("evil.local"),
                    TYPE_A,
                    RData::A(Ipv4Addr::new(10, 9, 9, 9)),
                ),
                rec(
                    reverse_name(Ipv4Addr::new(10, 9, 9, 9)),
                    TYPE_PTR,
                    RData::Ptr(n("evil.local")),
                ),
            ],
        }
        .encode()
        .unwrap()
    }

    #[test]
    fn absorb_printer() {
        let ip = Ipv4Addr::new(192, 168, 1, 20);
        let mut c = Collector::new();
        c.absorb(
            ip.into(),
            &Message::decode(&printer_response(0, ip)).unwrap(),
        );
        assert_eq!(c.service_types().len(), 2);
        let hosts = c.finish();
        assert_eq!(hosts.len(), 1);
        let h = &hosts[0];
        assert_eq!(h.hostname.as_deref(), Some("prn-office.local"));
        assert_eq!(h.services, vec!["_ipp._tcp", "_printer._tcp"]);
        assert_eq!(h.instances, vec!["Office Printer"]);
        assert_eq!(h.hint("ty"), Some("Brother HL-L2350DW"));
        assert_eq!(h.txt_hints.len(), 2); // ty twice (different values), txtvers dropped
        assert!(h.has_service("_IPP._tcp"));
    }

    #[test]
    fn absorb_ignores_queries_and_errors() {
        let mut c = Collector::new();
        let q = Message::decode(&browse_query(1)).unwrap();
        c.absorb(Ipv4Addr::LOCALHOST.into(), &q);
        assert!(c.finish().is_empty());
    }

    #[test]
    fn fuzz_absorb() {
        let ip = Ipv4Addr::new(192, 168, 1, 20);
        let seed = printer_response(5, ip);
        let mut c = Collector::new();
        crate::fuzz::mutate_each(&[&seed], 4000, 0x5353, |b| {
            if let Ok(m) = Message::decode(b) {
                c.absorb(ip.into(), &m);
            }
        });
        let hosts = c.finish();
        assert!(hosts.len() <= 1);
        if let Some(h) = hosts.first() {
            assert!(h.services.len() <= MAX_SERVICES && h.txt_hints.len() <= MAX_HINTS);
        }
    }

    /// Fake responder: answers each query with `reply(query)`.
    fn fake(
        replies: usize,
        reply: impl Fn(&Message) -> Vec<u8> + Send + 'static,
    ) -> (SocketAddr, thread::JoinHandle<Vec<Message>>) {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let addr = server.local_addr().unwrap();
        let t = thread::spawn(move || {
            let mut seen = Vec::new();
            let mut buf = [0u8; 9000];
            for _ in 0..replies {
                let Ok((len, from)) = server.recv_from(&mut buf) else {
                    break;
                };
                let q = Message::decode(&buf[..len]).unwrap();
                server.send_to(&reply(&q), from).unwrap();
                seen.push(q);
            }
            seen
        });
        (addr, t)
    }

    #[test]
    fn query_host_two_rounds() {
        let ip = Ipv4Addr::new(192, 168, 1, 20);
        let (addr, t) = fake(2, move |q| {
            if q.questions.len() == 2 && q.questions[0].name == reverse_name(ip) {
                // Round one: only the reverse + enumeration answers.
                let mut m = Message::decode(&printer_response(q.id, ip)).unwrap();
                m.additionals.clear();
                m.encode().unwrap()
            } else {
                printer_response(q.id, ip)
            }
        });
        let h = mdns_query_host_at(addr, ip, Duration::from_secs(3)).unwrap();
        let seen = t.join().unwrap();
        assert_eq!(seen.len(), 2);
        assert!(seen.iter().all(|q| {
            q.questions
                .iter()
                .all(|x| x.qclass == CLASS_IN | CLASS_TOP_BIT)
        }));
        assert_eq!(seen[1].questions.len(), 2); // _ipp._tcp, _printer._tcp
        assert_eq!(h.ip, IpAddr::V4(ip));
        assert_eq!(h.hostname.as_deref(), Some("prn-office.local"));
        assert_eq!(h.hint("ty"), Some("Brother HL-L2350DW"));
        assert_eq!(h.instances, vec!["Office Printer"]);
    }

    #[test]
    fn query_host_silent() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        assert!(
            mdns_query_host_at(addr, Ipv4Addr::LOCALHOST, Duration::from_millis(300)).is_none()
        );
    }

    #[test]
    fn browse_unicast_target() {
        let ip = Ipv4Addr::LOCALHOST;
        let (addr, t) = fake(2, move |q| printer_response(q.id, ip));
        let hosts = mdns_browse_at(
            "127.0.0.1:0".parse().unwrap(),
            addr,
            Duration::from_millis(800),
        )
        .unwrap();
        let seen = t.join().unwrap();
        assert_eq!(seen[0].questions[0].name, n(SERVICES_NAME));
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].ip, IpAddr::V4(ip));
        assert_eq!(hosts[0].hostname.as_deref(), Some("prn-office.local"));
    }
}
