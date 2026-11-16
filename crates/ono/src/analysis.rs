//! The traffic analysis page: applications, categories and protocols (from
//! ports), the top talkers as source-to-destination pairs, and countries of
//! public addresses.

use crate::geo::Geo;
use ono_core::apps::{classify, protocol_name};
use ono_store::TrafficBreakdown;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::HashMap;

#[derive(Debug, Default, Clone, Serialize, PartialEq)]
pub struct Total {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    pub bytes: i64,
    pub packets: i64,
    pub flows: i64,
    /// Bytes per flow.
    pub avg_flow_bytes: i64,
}

fn add(
    map: &mut HashMap<String, Total>,
    name: &str,
    category: Option<&str>,
    b: i64,
    p: i64,
    f: i64,
) {
    let t = map.entry(name.to_string()).or_insert_with(|| Total {
        name: name.to_string(),
        category: category.map(str::to_string),
        ..Default::default()
    });
    t.bytes = t.bytes.saturating_add(b);
    t.packets = t.packets.saturating_add(p);
    t.flows = t.flows.saturating_add(f);
}

fn sorted(map: HashMap<String, Total>) -> Vec<Total> {
    let mut v: Vec<Total> = map
        .into_values()
        .map(|mut t| {
            t.avg_flow_bytes = if t.flows > 0 { t.bytes / t.flows } else { 0 };
            t
        })
        .collect();
    v.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.name.cmp(&b.name)));
    v
}

/// Build the page's figures. Unknown ports are grouped as "Other" in the
/// application and category lists and listed separately (busiest first).
pub fn build(b: &TrafficBreakdown, geo: &Geo, minutes: i64) -> Value {
    let mut apps: HashMap<String, Total> = HashMap::new();
    let mut cats: HashMap<String, Total> = HashMap::new();
    let mut protos: HashMap<String, Total> = HashMap::new();
    let mut unknown: Vec<Value> = Vec::new();
    let (mut bytes, mut packets, mut flows) = (0i64, 0i64, 0i64);
    for p in &b.ports {
        bytes = bytes.saturating_add(p.bytes);
        packets = packets.saturating_add(p.packets);
        flows = flows.saturating_add(p.flows);
        add(
            &mut protos,
            &protocol_name(p.protocol),
            None,
            p.bytes,
            p.packets,
            p.flows,
        );
        match classify(p.protocol, p.port) {
            Some(a) => {
                add(
                    &mut apps,
                    a.name,
                    Some(a.category),
                    p.bytes,
                    p.packets,
                    p.flows,
                );
                add(&mut cats, a.category, None, p.bytes, p.packets, p.flows);
            }
            None => {
                add(
                    &mut apps,
                    "Other",
                    Some("Other"),
                    p.bytes,
                    p.packets,
                    p.flows,
                );
                add(&mut cats, "Other", None, p.bytes, p.packets, p.flows);
                if unknown.len() < 20 {
                    unknown.push(json!({
                        "protocol": protocol_name(p.protocol),
                        "port": p.port,
                        "bytes": p.bytes,
                        "flows": p.flows,
                    }));
                }
            }
        }
    }

    // Countries of public addresses.
    let mut countries: HashMap<String, (i64, i64, i64)> = HashMap::new();
    let (mut public_bytes, mut located_bytes) = (0i64, 0i64);
    if geo.available() {
        for a in &b.addresses {
            let Ok(ip) = a.ip.parse() else { continue };
            if !crate::geo::is_public(ip) {
                continue;
            }
            public_bytes = public_bytes.saturating_add(a.bytes);
            if let Some(cc) = geo.country(ip) {
                located_bytes = located_bytes.saturating_add(a.bytes);
                let e = countries.entry(cc).or_default();
                e.0 = e.0.saturating_add(a.bytes);
                e.1 = e.1.saturating_add(a.flows);
                e.2 += 1;
            }
        }
    }
    let mut countries: Vec<Value> = countries
        .into_iter()
        .map(|(code, (b, f, n))| json!({"code": code, "bytes": b, "flows": f, "addresses": n}))
        .collect();
    countries.sort_by(|a, b| b["bytes"].as_i64().cmp(&a["bytes"].as_i64()));

    // Outside addresses carry their country, so a bare IP says where it is.
    let cc = |ip: &str| ip.parse().ok().and_then(|a| geo.country(a));
    let talkers: Vec<Value> = b
        .pairs
        .iter()
        .map(|p| {
            let mut v = json!(p);
            v["src_country"] = json!(cc(&p.src));
            v["dst_country"] = json!(cc(&p.dst));
            v
        })
        .collect();

    let st = geo.status();
    json!({
        "minutes": minutes,
        "total": {"bytes": bytes, "packets": packets, "flows": flows},
        "applications": sorted(apps),
        "categories": sorted(cats),
        "protocols": sorted(protos),
        "unknown_ports": unknown,
        "talkers": talkers,
        "countries": countries,
        "geo": {
            "available": geo.available(),
            "database": st.database,
            "built_ms": st.built_ms,
            "attribution": st.attribution,
            "error": st.last_error,
            "public_bytes": public_bytes,
            "located_bytes": located_bytes,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ono_store::{PairTotal, PortTotal};

    fn port(protocol: u8, port: u16, bytes: i64, flows: i64) -> PortTotal {
        PortTotal {
            protocol: Some(protocol),
            port: Some(port),
            bytes,
            packets: bytes / 1000,
            flows,
        }
    }

    #[test]
    fn applications_categories_and_protocols() {
        let b = TrafficBreakdown {
            ports: vec![
                port(6, 443, 9_000, 30),
                port(17, 443, 1_000, 10),
                port(6, 993, 4_000, 2),
                port(6, 49_999, 500, 1),
                port(17, 53, 200, 40),
            ],
            pairs: vec![PairTotal {
                src: "192.0.2.10".into(),
                src_device: None,
                src_label: None,
                dst: "198.51.100.1".into(),
                dst_device: None,
                dst_label: None,
                bytes: 9_000,
                flows: 3,
            }],
            addresses: vec![],
        };
        let v = build(&b, &Geo::default(), 60);
        assert_eq!(v["total"]["bytes"], 14_700);
        let apps = v["applications"].as_array().unwrap();
        assert_eq!(apps[0]["name"], "TLS");
        assert_eq!(apps[0]["category"], "Web");
        assert_eq!(apps[0]["avg_flow_bytes"], 300);
        assert!(
            apps.iter()
                .any(|a| a["name"] == "Other" && a["bytes"] == 500)
        );
        let cats = v["categories"].as_array().unwrap();
        assert_eq!(
            (cats[0]["name"].as_str(), cats[0]["bytes"].as_i64()),
            (Some("Web"), Some(10_000))
        );
        let protos = v["protocols"].as_array().unwrap();
        assert_eq!(protos[0]["name"], "TCP");
        assert_eq!(protos[0]["bytes"], 13_500);
        assert_eq!(v["unknown_ports"][0]["port"], 49_999);
        assert_eq!(v["talkers"][0]["dst"], "198.51.100.1");
        assert!(
            v["talkers"][0]["dst_country"].is_null(),
            "no database, no country"
        );
        assert_eq!(v["geo"]["available"], false);
        assert!(v["countries"].as_array().unwrap().is_empty());
    }
}
