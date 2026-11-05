//! SSDP discovery (UPnP Device Architecture 2.0, section 1.3) and UPnP device
//! description fetch (section 2).
//!
//! [`ssdp_search`] multicasts `M-SEARCH * HTTP/1.1` to 239.255.255.250:1900
//! from a given local interface and collects the unicast `HTTP/1.1 200 OK`
//! replies for a bounded window. [`fetch_description`] then GETs the
//! `LOCATION` URL — only `http://`, only when the URL's host is the IP literal
//! that sent the reply — and extracts the root device's fields.

use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    time::Duration,
};

use crate::{
    http::{self, decode_entities, element_text},
    net::{Deadline, clean_text, recv_until, transient, udp_multicast},
};

pub const SSDP_ADDR: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900);
/// Description documents larger than this are truncated.
pub const MAX_DESCRIPTION: usize = 64 * 1024;
const MAX_RESPONSES: usize = 512;
const MAX_VALUE: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsdpResponse {
    pub from: SocketAddr,
    pub location: Option<String>,
    pub server: Option<String>,
    /// `ST` of a search reply (or `NT` of a NOTIFY).
    pub st: Option<String>,
    pub usn: Option<String>,
}

/// `M-SEARCH` request. `st` is sanitized (no CR/LF); `mx` clamped to 1..=5
/// (UDA 2.0 1.3.2).
pub fn msearch_request(st: &str, mx: u8) -> Vec<u8> {
    let st: String = st.chars().filter(|c| !c.is_control()).take(200).collect();
    format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: {}\r\nST: {st}\r\nUSER-AGENT: ono-identify/{} UPnP/2.0\r\n\r\n",
        mx.clamp(1, 5),
        env!("CARGO_PKG_VERSION")
    )
    .into_bytes()
}

/// Parse a search reply (`HTTP/1.1 200 OK`) or `NOTIFY * HTTP/1.1`.
pub fn parse_response(from: SocketAddr, buf: &[u8]) -> Option<SsdpResponse> {
    let text = String::from_utf8_lossy(buf.get(..buf.len().min(8192))?);
    let mut lines = text.split('\n').map(|l| l.trim_end_matches('\r'));
    let first = lines.next()?;
    let notify = first.starts_with("NOTIFY ");
    let ok = first.starts_with("HTTP/1.") && first.split(' ').nth(1) == Some("200");
    if !ok && !notify {
        return None;
    }
    let mut r = SsdpResponse {
        from,
        location: None,
        server: None,
        st: None,
        usn: None,
    };
    for line in lines.take(64) {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let v = clean_text(v.as_bytes(), MAX_VALUE);
        if v.is_empty() {
            continue;
        }
        let slot = match k.trim().to_ascii_lowercase().as_str() {
            "location" => &mut r.location,
            "server" => &mut r.server,
            "st" if !notify => &mut r.st,
            "nt" if notify => &mut r.st,
            "usn" => &mut r.usn,
            _ => continue,
        };
        slot.get_or_insert(v);
    }
    Some(r)
}

/// Search for all devices (`ST: ssdp:all`) from the interface with address
/// `local`, collecting replies for `window`.
pub fn ssdp_search(local: Ipv4Addr, window: Duration) -> std::io::Result<Vec<SsdpResponse>> {
    ssdp_search_at(SocketAddr::new(local.into(), 0), SSDP_ADDR.into(), window)
}

/// As [`ssdp_search`] with explicit bind and destination addresses (a
/// unicast destination works too, which is how the tests run). The request
/// is sent twice (UDA recommends repetition over lossy UDP); replies are
/// de-duplicated by (source IP, USN, ST).
pub fn ssdp_search_at(
    bind: SocketAddr,
    target: SocketAddr,
    window: Duration,
) -> std::io::Result<Vec<SsdpResponse>> {
    let deadline = Deadline::after(window);
    let resend = Deadline::after(window / 3);
    // UDA 2.0 1.1.2: TTL should default to 2.
    let socket = udp_multicast(bind, target, 2)?;
    let mx = (window.as_secs() as u8).clamp(1, 5);
    let req = msearch_request("ssdp:all", mx);
    socket.send_to(&req, target)?;
    let mut resent = false;
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let w = if resent { deadline } else { resend };
        match recv_until(&socket, w, &mut buf) {
            Ok(Some((n, from))) => {
                if out.len() >= MAX_RESPONSES {
                    continue;
                }
                if let Some(r) = parse_response(from, &buf[..n])
                    && seen.insert((from.ip(), r.usn.clone(), r.st.clone()))
                {
                    out.push(r);
                }
            }
            Ok(None) if !resent => {
                resent = true;
                let _ = socket.send_to(&req, target);
            }
            Ok(None) => break,
            Err(e) if transient(&e) && deadline.remaining().is_some() => {}
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

/// `http://host[:port]/path` -> (ip, port, path). Only IP-literal hosts.
pub fn parse_http_url(url: &str) -> Option<(IpAddr, u16, String)> {
    let rest = url.trim().strip_prefix("http://").or_else(|| {
        let u = url.trim();
        u.get(..7)
            .filter(|p| p.eq_ignore_ascii_case("http://"))
            .map(|_| &u[7..])
    })?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.contains('@') {
        return None;
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let end = v6.find(']')?;
        let port = match &v6[end + 1..] {
            "" => 80,
            p => p.strip_prefix(':')?.parse().ok()?,
        };
        (IpAddr::V6(v6[..end].parse().ok()?), port)
    } else {
        let (h, p) = match authority.rsplit_once(':') {
            Some((h, p)) => (h, p.parse().ok()?),
            None => (authority, 80),
        };
        (IpAddr::V4(h.parse().ok()?), p)
    };
    if port == 0 {
        return None;
    }
    let path = path.split('#').next().unwrap_or("/").to_string();
    Some((host, port, path))
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeviceDescription {
    pub friendly_name: Option<String>,
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
    pub model_number: Option<String>,
    pub model_description: Option<String>,
    /// e.g. `urn:schemas-upnp-org:device:InternetGatewayDevice:1`
    pub device_type: Option<String>,
}

/// Extract the root `<device>`'s fields (the first occurrence of each
/// element inside the first `<device>`; embedded devices come later in
/// document order so they do not override the root).
pub fn parse_description(xml: &str) -> DeviceDescription {
    let scope = element_text(xml, "device").unwrap_or(xml);
    let field = |name: &str| {
        element_text(scope, name)
            .map(|t| decode_entities(t.trim()))
            .map(|t| clean_text(t.as_bytes(), 256))
            .filter(|t| !t.is_empty())
    };
    DeviceDescription {
        friendly_name: field("friendlyName"),
        manufacturer: field("manufacturer"),
        model_name: field("modelName"),
        model_number: field("modelNumber"),
        model_description: field("modelDescription"),
        device_type: field("deviceType"),
    }
}

/// Fetch and parse the description at `resp.location`. Refused (returns
/// `None`) unless the URL is `http://` with an IP-literal host equal to the
/// address that sent the SSDP reply.
pub fn fetch_description(resp: &SsdpResponse, timeout: Duration) -> Option<DeviceDescription> {
    let (ip, port, path) = parse_http_url(resp.location.as_deref()?)?;
    if ip != resp.from.ip() {
        return None;
    }
    let r = http::get(SocketAddr::new(ip, port), &path, timeout, MAX_DESCRIPTION)?;
    if r.status != 200 {
        return None;
    }
    let d = parse_description(&String::from_utf8_lossy(&r.body));
    (d != DeviceDescription::default()).then_some(d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::UdpSocket, thread};

    const REPLY: &[u8] = b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\nSERVER: Linux/5.4 UPnP/1.1 MiniUPnPd/2.2\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nUSN: uuid:abcd::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";

    const DESC: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <specVersion><major>1</major><minor>0</minor></specVersion>
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <friendlyName>Home Router &amp; AP</friendlyName>
    <manufacturer>ExampleCo</manufacturer>
    <modelName>XR-500</modelName>
    <modelNumber>v2</modelNumber>
    <deviceList><device>
      <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
      <friendlyName>WANDevice</friendlyName>
    </device></deviceList>
  </device>
</root>"#;

    #[test]
    fn request_bytes() {
        let r = String::from_utf8(msearch_request("ssdp:all\r\nX: y", 9)).unwrap();
        assert!(r.starts_with("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 5\r\nST: ssdp:allX: y\r\n"));
        assert!(r.ends_with("\r\n\r\n"));
    }

    #[test]
    fn parse_reply_and_notify() {
        let from: SocketAddr = "192.168.1.1:1900".parse().unwrap();
        let r = parse_response(from, REPLY).unwrap();
        assert_eq!(
            r.location.as_deref(),
            Some("http://192.168.1.1:5000/rootDesc.xml")
        );
        assert_eq!(
            r.server.as_deref(),
            Some("Linux/5.4 UPnP/1.1 MiniUPnPd/2.2")
        );
        assert_eq!(
            r.st.as_deref(),
            Some("urn:schemas-upnp-org:device:InternetGatewayDevice:1")
        );
        assert!(r.usn.unwrap().starts_with("uuid:abcd"));
        let n = parse_response(
            from,
            b"NOTIFY * HTTP/1.1\nNT: upnp:rootdevice\nST: ignored\nNTS: ssdp:alive\n\n",
        )
        .unwrap();
        assert_eq!(n.st.as_deref(), Some("upnp:rootdevice"));
        assert!(parse_response(from, b"M-SEARCH * HTTP/1.1\r\n\r\n").is_none());
        assert!(parse_response(from, b"HTTP/1.1 404 Not Found\r\n\r\n").is_none());
    }

    #[test]
    fn urls() {
        assert_eq!(
            parse_http_url("http://192.168.1.1:5000/rootDesc.xml"),
            Some(("192.168.1.1".parse().unwrap(), 5000, "/rootDesc.xml".into()))
        );
        assert_eq!(
            parse_http_url("HTTP://10.0.0.2"),
            Some(("10.0.0.2".parse().unwrap(), 80, "/".into()))
        );
        assert_eq!(
            parse_http_url("http://[fe80::1]:8080/d.xml#x"),
            Some(("fe80::1".parse().unwrap(), 8080, "/d.xml".into()))
        );
        assert_eq!(parse_http_url("https://10.0.0.2/"), None);
        assert_eq!(parse_http_url("http://router.local/"), None);
        assert_eq!(parse_http_url("http://user@10.0.0.2/"), None);
        assert_eq!(parse_http_url("http://10.0.0.2:0/"), None);
        assert_eq!(parse_http_url("http://10.0.0.2:99999/"), None);
        assert_eq!(parse_http_url("ftp://10.0.0.2/"), None);
    }

    #[test]
    fn description_root_device() {
        let d = parse_description(DESC);
        assert_eq!(d.friendly_name.as_deref(), Some("Home Router & AP"));
        assert_eq!(d.manufacturer.as_deref(), Some("ExampleCo"));
        assert_eq!(d.model_name.as_deref(), Some("XR-500"));
        assert_eq!(d.model_number.as_deref(), Some("v2"));
        assert_eq!(
            d.device_type.as_deref(),
            Some("urn:schemas-upnp-org:device:InternetGatewayDevice:1")
        );
        assert_eq!(parse_description("garbage"), DeviceDescription::default());
    }

    #[test]
    fn search_and_fetch_against_fakes() {
        // Fake HTTP server for the description.
        let body = DESC.as_bytes();
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        resp.extend_from_slice(body);
        let (http_addr, http_thread) = crate::http::tests::serve_once(resp);
        // Fake SSDP responder replying twice (duplicate must be dropped).
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_addr = udp.local_addr().unwrap();
        let reply =
            String::from_utf8_lossy(REPLY).replace("192.168.1.1:5000", &http_addr.to_string());
        let t = thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let (n, from) = udp.recv_from(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            udp.send_to(reply.as_bytes(), from).unwrap();
            udp.send_to(reply.as_bytes(), from).unwrap();
            req
        });
        let found = ssdp_search_at(
            "127.0.0.1:0".parse().unwrap(),
            udp_addr,
            Duration::from_millis(600),
        )
        .unwrap();
        assert!(t.join().unwrap().starts_with("M-SEARCH * HTTP/1.1\r\n"));
        assert_eq!(found.len(), 1);
        let d = fetch_description(&found[0], Duration::from_secs(3)).unwrap();
        let req = http_thread.join().unwrap();
        assert!(req.starts_with("GET /rootDesc.xml HTTP/1.1\r\n"));
        assert_eq!(d.model_name.as_deref(), Some("XR-500"));
    }

    #[test]
    fn fetch_refuses_other_hosts() {
        let r = SsdpResponse {
            from: "127.0.0.1:1900".parse().unwrap(),
            location: Some("http://127.0.0.2:5000/d.xml".into()),
            server: None,
            st: None,
            usn: None,
        };
        assert!(fetch_description(&r, Duration::from_millis(100)).is_none());
    }

    #[test]
    fn fuzz_parsers() {
        let from: SocketAddr = "10.0.0.1:1900".parse().unwrap();
        crate::fuzz::mutate_each(&[REPLY, DESC.as_bytes()], 3000, 0x1900, |b| {
            let _ = parse_response(from, b);
            let text = String::from_utf8_lossy(b);
            let _ = parse_description(&text);
            let _ = parse_http_url(&text);
        });
    }
}
