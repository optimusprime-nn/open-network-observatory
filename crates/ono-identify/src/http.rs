//! Minimal HTTP/1.1 client over `std::net::TcpStream` (plain HTTP only).
//!
//! One `GET` with `Connection: close`, no redirects followed, no TLS. The
//! response head is limited to 16 KiB and the body to a caller-given cap;
//! `Content-Length` and `chunked` transfer coding are honored, a truncated
//! body is returned as far as it was read.

use std::{
    io::Write,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use crate::net::{Deadline, clean_text, read_bounded, tcp_connect};

pub const MAX_HEAD: usize = 16 * 1024;
/// Body cap for [`http_title`].
pub const TITLE_BODY_CAP: usize = 32 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_TITLE: usize = 200;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    /// Header names lower-cased, values trimmed and lossy-decoded.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Parse a raw HTTP/1.x response (head + whatever body bytes were read).
/// Returns `None` if the head is incomplete or not an HTTP status line.
pub fn parse_response(raw: &[u8], max_body: usize) -> Option<Response> {
    let (head_len, sep) = find_head_end(raw)?;
    let head = &raw[..head_len];
    let rest = &raw[head_len + sep..];
    let mut lines = head
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let status_line = lines.next()?;
    let status_line = std::str::from_utf8(status_line).ok()?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next()?;
    if !version.starts_with("HTTP/1.") {
        return None;
    }
    let code = parts.next()?;
    if code.len() != 3 {
        return None;
    }
    let status: u16 = code.parse().ok()?;
    let mut headers = Vec::new();
    for line in lines {
        if headers.len() >= MAX_HEADERS {
            break;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let name = String::from_utf8_lossy(&line[..colon])
            .trim()
            .to_ascii_lowercase();
        let value = clean_text(&line[colon + 1..], 1024);
        if !name.is_empty() {
            headers.push((name, value));
        }
    }
    let mut resp = Response {
        status,
        headers,
        body: Vec::new(),
    };
    let chunked = resp
        .header("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    resp.body = if chunked {
        dechunk(rest, max_body)
    } else if let Some(len) = resp
        .header("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        rest[..rest.len().min(len).min(max_body)].to_vec()
    } else {
        rest[..rest.len().min(max_body)].to_vec()
    };
    Some(resp)
}

fn find_head_end(raw: &[u8]) -> Option<(usize, usize)> {
    let limit = raw.len().min(MAX_HEAD);
    let window = &raw[..limit];
    let crlf = window
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| (i, 4));
    let lf = window.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2));
    match (crlf, lf) {
        (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
        (a, b) => a.or(b),
    }
}

/// Decode `chunked` transfer coding (RFC 9112 7.1), tolerating truncation.
fn dechunk(mut data: &[u8], max_body: usize) -> Vec<u8> {
    let mut out = Vec::new();
    while out.len() < max_body {
        let Some(nl) = data.iter().position(|&b| b == b'\n') else {
            break;
        };
        let line = String::from_utf8_lossy(&data[..nl]);
        let size_str = line
            .trim()
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        let Ok(size) = usize::from_str_radix(&size_str, 16) else {
            break;
        };
        data = &data[nl + 1..];
        if size == 0 {
            break;
        }
        let take = size.min(data.len()).min(max_body - out.len());
        out.extend_from_slice(&data[..take]);
        if take < size {
            break;
        }
        data = &data[size..];
        // Skip the CRLF after the chunk data.
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        } else if data.starts_with(b"\n") {
            data = &data[1..];
        }
    }
    out
}

/// `Host` header value for an address: IP literal, brackets for IPv6, port
/// omitted when 80.
pub fn host_header(addr: SocketAddr) -> String {
    let host = match addr.ip() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    if addr.port() == 80 {
        host
    } else {
        format!("{host}:{}", addr.port())
    }
}

/// One `GET path` to `addr`. `path` must start with `/` and contain no
/// whitespace or control characters.
pub fn get(addr: SocketAddr, path: &str, timeout: Duration, max_body: usize) -> Option<Response> {
    if !path.starts_with('/') || path.bytes().any(|b| b <= b' ' || b == 0x7f) || path.len() > 2048 {
        return None;
    }
    let deadline = Deadline::after(timeout);
    let mut stream = tcp_connect(addr, deadline).ok()?;
    stream.set_write_timeout(deadline.remaining()).ok()?;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: ono-identify/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        host_header(addr),
        env!("CARGO_PKG_VERSION")
    );
    stream.write_all(req.as_bytes()).ok()?;
    let cap = MAX_HEAD + max_body + max_body / 8 + 64; // allow chunk-size overhead
    let raw = read_bounded(&mut stream, deadline, cap, |buf| complete(buf, max_body)).ok()?;
    parse_response(&raw, max_body)
}

/// Have we read everything we need?
fn complete(buf: &[u8], max_body: usize) -> bool {
    let Some((h, sep)) = find_head_end(buf) else {
        return false;
    };
    let Some(resp) = parse_response(buf, max_body) else {
        return true;
    };
    let body_read = buf.len() - h - sep;
    if let Some(len) = resp
        .header("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        return body_read >= len.min(max_body);
    }
    if resp
        .header("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        return buf.ends_with(b"\r\n0\r\n\r\n") || resp.body.len() >= max_body;
    }
    resp.body.len() >= max_body
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpInfo {
    pub port: u16,
    pub status: u16,
    pub server: Option<String>,
    pub title: Option<String>,
    /// Realm from `WWW-Authenticate` (routers/printers often name the model).
    pub realm: Option<String>,
    /// Redirect target if 3xx (not followed).
    pub location: Option<String>,
}

/// `GET /` on `ip:port` and extract banner hints. Port 443 (or any TLS port)
/// will simply fail to parse: TLS is not implemented.
pub fn http_title(ip: IpAddr, port: u16, timeout: Duration) -> Option<HttpInfo> {
    http_title_at(SocketAddr::new(ip, port), timeout)
}

pub fn http_title_at(addr: SocketAddr, timeout: Duration) -> Option<HttpInfo> {
    let resp = get(addr, "/", timeout, TITLE_BODY_CAP)?;
    Some(info_from(addr.port(), &resp))
}

pub fn info_from(port: u16, resp: &Response) -> HttpInfo {
    let realm = resp.header("www-authenticate").and_then(|v| {
        let lower = v.to_ascii_lowercase();
        let i = lower.find("realm=")?;
        let rest = v.get(i + 6..)?;
        let rest = rest.trim_start_matches('"');
        let end = rest.find('"').unwrap_or(rest.len());
        let r = rest[..end].trim();
        (!r.is_empty()).then(|| r.chars().take(MAX_TITLE).collect())
    });
    HttpInfo {
        port,
        status: resp.status,
        server: resp
            .header("server")
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        title: extract_title(&resp.body),
        realm,
        location: (300..400)
            .contains(&resp.status)
            .then(|| resp.header("location").map(str::to_string))
            .flatten(),
    }
}

/// Text of the first `<title>` element: case-insensitive tag match,
/// entities decoded, whitespace collapsed, at most 200 characters.
pub fn extract_title(body: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(body);
    let inner = element_text(&text, "title")?;
    let t = collapse(&decode_entities(inner));
    (!t.is_empty()).then(|| t.chars().take(MAX_TITLE).collect())
}

/// Inner text of the first `<name ...>...</name>` (ASCII case-insensitive,
/// optional namespace prefix `ns:name`). Used for HTML and UPnP XML.
pub fn element_text<'a>(doc: &'a str, name: &str) -> Option<&'a str> {
    let mut i = 0;
    while let Some(off) = doc.get(i..)?.find('<') {
        let start = i + off + 1;
        i = start;
        let tag_end = start + doc.get(start..)?.find('>')?;
        let tag = &doc[start..tag_end];
        if tag.starts_with('/') || tag.starts_with('!') || tag.starts_with('?') {
            continue;
        }
        let tag_name = tag
            .split(|c: char| c.is_ascii_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        let local = tag_name.rsplit(':').next().unwrap_or(tag_name);
        if !local.eq_ignore_ascii_case(name) {
            continue;
        }
        if tag.ends_with('/') {
            return Some("");
        }
        let content_start = tag_end + 1;
        // Find the matching close tag `</[prefix:]name>`.
        let mut j = content_start;
        while let Some(off) = doc.get(j..)?.find("</") {
            let close = j + off + 2;
            let close_end = close + doc.get(close..)?.find('>')?;
            let cname = doc[close..close_end].trim();
            let clocal = cname.rsplit(':').next().unwrap_or(cname);
            if clocal.eq_ignore_ascii_case(name) {
                return doc.get(content_start..j + off);
            }
            j = close;
        }
        return None;
    }
    None
}

fn collapse(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Decode the five XML entities and numeric character references.
pub fn decode_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let semi = after.find(';').filter(|&k| k <= 10);
        let decoded = semi.and_then(|k| {
            let ent = &after[..k];
            let c = match ent {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some(' '),
                _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                    u32::from_str_radix(&ent[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if ent.starts_with('#') => ent[1..].parse().ok().and_then(char::from_u32),
                _ => None,
            }?;
            Some((c, k))
        });
        match decoded {
            Some((c, k)) => {
                out.push(if c.is_control() { ' ' } else { c });
                rest = &after[k + 1..];
            }
            None => {
                out.push('&');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::{io::Read, net::TcpListener, thread};

    /// Serve one connection with a canned response; returns the request.
    pub(crate) fn serve_once(response: Vec<u8>) -> (SocketAddr, thread::JoinHandle<String>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let t = thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut req = Vec::new();
            let mut b = [0u8; 1024];
            while !req.ends_with(b"\r\n\r\n") {
                let n = s.read(&mut b).unwrap();
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&b[..n]);
            }
            s.write_all(&response).unwrap();
            String::from_utf8(req).unwrap()
        });
        (addr, t)
    }

    #[test]
    fn title_and_server() {
        let body =
            "<html><HEAD><Title>\n  OPNsense &amp; friends &#x2014; Login </Title></HEAD></html>";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let (addr, t) = serve_once(resp.into_bytes());
        let info = http_title_at(addr, Duration::from_secs(3)).unwrap();
        let req = t.join().unwrap();
        assert!(req.starts_with("GET / HTTP/1.1\r\nHost: 127.0.0.1:"));
        assert!(req.contains("Connection: close\r\n"));
        assert_eq!(info.status, 200);
        assert_eq!(info.server.as_deref(), Some("nginx"));
        assert_eq!(
            info.title.as_deref(),
            Some("OPNsense & friends \u{2014} Login")
        );
    }

    #[test]
    fn realm_redirect_and_no_body() {
        let r = parse_response(
            b"HTTP/1.0 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"NETGEAR GS108Tv3\"\r\n\r\n",
            1024,
        )
        .unwrap();
        let i = info_from(80, &r);
        assert_eq!(i.realm.as_deref(), Some("NETGEAR GS108Tv3"));
        assert_eq!(i.title, None);
        let r = parse_response(b"HTTP/1.1 302 Found\nLocation: /cgi-bin/luci\n\n", 1024).unwrap();
        assert_eq!(info_from(80, &r).location.as_deref(), Some("/cgi-bin/luci"));
    }

    #[test]
    fn chunked_and_caps() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\n<titl\r\n0c\r\ne>Hi</title>\r\n0\r\n\r\n";
        let r = parse_response(raw, 1024).unwrap();
        assert_eq!(r.body, b"<title>Hi</title>");
        assert_eq!(extract_title(&r.body).as_deref(), Some("Hi"));
        // Truncated chunk and body cap.
        let r = parse_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nff\r\nabc",
            1024,
        )
        .unwrap();
        assert_eq!(r.body, b"abc");
        let r =
            parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 99999\r\n\r\nabcdef", 4).unwrap();
        assert_eq!(r.body, b"abcd");
        assert!(parse_response(b"SSH-2.0-OpenSSH\r\n\r\n", 10).is_none());
        assert!(parse_response(b"HTTP/1.1 2000 OK\r\n\r\n", 10).is_none());
        assert!(parse_response(b"HTTP/1.1 200 OK\r\n", 10).is_none());
    }

    #[test]
    fn element_text_cases() {
        assert_eq!(
            element_text("<a><b:Name x='1'>v</b:name></a>", "name"),
            Some("v")
        );
        assert_eq!(element_text("<title/>", "title"), Some(""));
        assert_eq!(
            element_text("<titlex>no</titlex><title>yes</title>", "title"),
            Some("yes")
        );
        assert_eq!(element_text("<title>unclosed", "title"), None);
        assert_eq!(element_text("<title", "title"), None);
        assert_eq!(
            decode_entities("a &lt;b&gt; &#65;&#x42; &bogus; &"),
            "a <b> AB &bogus; &"
        );
        assert_eq!(decode_entities("&#x110000;&#0;"), "&#x110000; ");
    }

    #[test]
    fn rejects_bad_paths() {
        let addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        assert!(get(addr, "no-slash", Duration::from_millis(10), 10).is_none());
        assert!(get(addr, "/a b", Duration::from_millis(10), 10).is_none());
        assert!(get(addr, "/a\r\nX: y", Duration::from_millis(10), 10).is_none());
        assert_eq!(host_header("[fe80::1]:80".parse().unwrap()), "[fe80::1]");
        assert_eq!(
            host_header("10.0.0.1:8080".parse().unwrap()),
            "10.0.0.1:8080"
        );
    }

    #[test]
    fn closed_port_is_none() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        drop(l);
        assert!(http_title_at(addr, Duration::from_millis(500)).is_none());
    }

    #[test]
    fn fuzz_parsers() {
        let seeds: [&[u8]; 3] = [
            b"HTTP/1.1 200 OK\r\nServer: x\r\nContent-Length: 30\r\n\r\n<html><title>a &amp; b</title>",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n<titl\r\n0c\r\ne>Hi</title>\r\n0\r\n\r\n",
            b"HTTP/1.1 401 X\r\nWWW-Authenticate: Digest realm=\"r\", nonce=1\r\n\r\n",
        ];
        crate::fuzz::mutate_each(&seeds, 3000, 0x80, |b| {
            if let Some(r) = parse_response(b, 64) {
                assert!(r.body.len() <= 64);
                let _ = info_from(80, &r);
            }
            let _ = extract_title(b);
            let _ = decode_entities(&String::from_utf8_lossy(b));
            let _ = complete(b, 64);
        });
    }
}
