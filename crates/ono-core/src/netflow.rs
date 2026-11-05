//! Strict, bounded NetFlow v9 template/data decoder (RFC 3954).
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flow {
    pub exporter: SocketAddr,
    pub source_id: u32,
    pub unix_secs: u32,
    pub src: Option<IpAddr>,
    pub dst: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub protocol: Option<u8>,
    pub bytes: Option<u64>,
    pub packets: Option<u64>,
}
#[derive(Clone)]
struct Template {
    fields: Vec<(u16, usize)>,
    length: usize,
    last_seen: Instant,
}
#[derive(Default)]
pub struct Decoder {
    templates: HashMap<(IpAddr, u32, u16), Template>,
}
fn be16(x: &[u8]) -> u16 {
    u16::from_be_bytes([x[0], x[1]])
}
fn be32(x: &[u8]) -> u32 {
    u32::from_be_bytes([x[0], x[1], x[2], x[3]])
}
fn number(x: &[u8]) -> Option<u64> {
    if x.is_empty() || x.len() > 8 {
        return None;
    }
    Some(x.iter().fold(0u64, |v, b| (v << 8) | u64::from(*b)))
}
impl Decoder {
    /// Returns decoded records. Malformed datagrams return an error without panicking.
    /// Template state is scoped to exporter IP + observation domain + template ID.
    pub fn decode(&mut self, exporter: SocketAddr, packet: &[u8]) -> Result<Vec<Flow>, String> {
        if packet.len() < 20 || be16(&packet[..2]) != 9 {
            return Err("not a NetFlow v9 packet".into());
        }
        if packet.len() > 65535 {
            return Err("oversized datagram".into());
        }
        let unix_secs = be32(&packet[8..12]);
        let domain = be32(&packet[16..20]);
        self.templates
            .retain(|_, t| t.last_seen.elapsed() < Duration::from_secs(1800));
        let mut flows = Vec::new();
        let mut offset = 20;
        while offset < packet.len() {
            if packet.len() - offset < 4 {
                return Err("truncated flowset header".into());
            }
            let id = be16(&packet[offset..]);
            let len = be16(&packet[offset + 2..]) as usize;
            if len < 4 || len > packet.len() - offset {
                return Err("invalid flowset length".into());
            }
            let data = &packet[offset + 4..offset + len];
            if id == 0 {
                let mut p = 0;
                while p + 4 <= data.len() {
                    let tid = be16(&data[p..]);
                    let count = be16(&data[p + 2..]) as usize;
                    if tid < 256 || count > 128 {
                        return Err("invalid template".into());
                    }
                    let n = count.checked_mul(4).ok_or("template overflow")?;
                    if p + 4 + n > data.len() {
                        return Err("truncated template".into());
                    }
                    let mut fields = Vec::with_capacity(count);
                    let mut size = 0usize;
                    for f in data[p + 4..p + 4 + n].as_chunks::<4>().0 {
                        let width = be16(&f[2..]) as usize;
                        if width == 0 || width == 65535 {
                            return Err("unsupported field length".into());
                        }
                        size = size.checked_add(width).ok_or("record overflow")?;
                        fields.push((be16(f), width));
                    }
                    if size == 0 || size > 4096 {
                        return Err("invalid record size".into());
                    }
                    self.templates.insert(
                        (exporter.ip(), domain, tid),
                        Template {
                            fields,
                            length: size,
                            last_seen: Instant::now(),
                        },
                    );
                    p += 4 + n;
                }
                if data[p..].iter().any(|&b| b != 0) {
                    return Err("invalid template padding".into());
                }
            } else if id >= 256
                && let Some(template) = self.templates.get_mut(&(exporter.ip(), domain, id))
            {
                template.last_seen = Instant::now();
                let mut p = 0;
                while p + template.length <= data.len() {
                    let mut flow = Flow {
                        exporter,
                        source_id: domain,
                        unix_secs,
                        src: None,
                        dst: None,
                        src_port: None,
                        dst_port: None,
                        protocol: None,
                        bytes: None,
                        packets: None,
                    };
                    let mut q = p;
                    for &(kind, width) in &template.fields {
                        let val = &data[q..q + width];
                        q += width;
                        match (kind, width) {
                            (8, 4) => {
                                flow.src =
                                    Some(IpAddr::V4(Ipv4Addr::new(val[0], val[1], val[2], val[3])))
                            }
                            (12, 4) => {
                                flow.dst =
                                    Some(IpAddr::V4(Ipv4Addr::new(val[0], val[1], val[2], val[3])))
                            }
                            (27, 16) => {
                                flow.src = Some(IpAddr::V6(Ipv6Addr::from(
                                    <[u8; 16]>::try_from(val).unwrap(),
                                )))
                            }
                            (28, 16) => {
                                flow.dst = Some(IpAddr::V6(Ipv6Addr::from(
                                    <[u8; 16]>::try_from(val).unwrap(),
                                )))
                            }
                            (7, 2) => flow.src_port = Some(be16(val)),
                            (11, 2) => flow.dst_port = Some(be16(val)),
                            (4, 1) => flow.protocol = Some(val[0]),
                            (1, _) => flow.bytes = number(val),
                            (2, _) => flow.packets = number(val),
                            _ => {}
                        }
                    }
                    flows.push(flow);
                    p += template.length;
                    if flows.len() > 10000 {
                        return Err("too many records".into());
                    }
                }
                if data[p..].len() > 3 || data[p..].iter().any(|&b| b != 0) {
                    return Err("invalid record padding".into());
                }
                // Unknown templates are normal when collection starts mid-stream.
            }
            // ID 1 = options templates; not used for flow decoding.
            offset += len;
        }
        Ok(flows)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn header() -> Vec<u8> {
        let mut b = vec![0u8; 20];
        b[0..2].copy_from_slice(&9u16.to_be_bytes());
        b
    }
    fn exporter() -> SocketAddr {
        "127.0.0.1:2055".parse().unwrap()
    }
    #[test]
    fn roundtrip() {
        let mut d = Decoder::default();
        let mut t = header();
        t.extend_from_slice(&[0, 0, 0, 16, 1, 0, 0, 2, 0, 8, 0, 4, 0, 1, 0, 4]);
        assert!(d.decode(exporter(), &t).unwrap().is_empty());
        let mut p = header();
        p.extend_from_slice(&[1, 0, 0, 12, 192, 168, 1, 2, 0, 0, 3, 232]);
        let f = d.decode(exporter(), &p).unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].src, Some("192.168.1.2".parse().unwrap()));
        assert_eq!(f[0].bytes, Some(1000));
    }
    #[test]
    fn rejects_bad_lengths() {
        let mut d = Decoder::default();
        let mut p = header();
        p.extend_from_slice(&[0, 0, 0, 0]);
        assert!(d.decode(exporter(), &p).is_err());
    }
    #[test]
    fn rejects_truncation() {
        let mut d = Decoder::default();
        assert!(d.decode(exporter(), &[0; 5]).is_err());
    }
    #[test]
    fn unknown_template_is_safe() {
        let mut d = Decoder::default();
        let mut p = header();
        p.extend_from_slice(&[1, 0, 0, 8, 1, 2, 3, 4]);
        assert!(d.decode(exporter(), &p).unwrap().is_empty());
    }
}
