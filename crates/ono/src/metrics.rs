//! Prometheus text exposition (`GET /metrics`).

use crate::web::App;
use ono_core::netflow::FlowProtocol;
use std::fmt::Write;

/// Escape a label value per the exposition format.
fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

struct Out(String);

impl Out {
    fn metric(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.0, "# HELP {name} {help}\n# TYPE {name} {kind}");
    }
    fn value(&mut self, name: &str, labels: &[(&str, &str)], v: impl std::fmt::Display) {
        if labels.is_empty() {
            let _ = writeln!(self.0, "{name} {v}");
        } else {
            let l: Vec<String> = labels
                .iter()
                .map(|(k, v)| format!("{k}=\"{}\"", esc(v)))
                .collect();
            let _ = writeln!(self.0, "{name}{{{}}} {v}", l.join(","));
        }
    }
    fn one(&mut self, name: &str, kind: &str, help: &str, v: impl std::fmt::Display) {
        self.metric(name, kind, help);
        self.value(name, &[], v);
    }
}

pub fn render(app: &App) -> Result<String, String> {
    let mut o = Out(String::new());
    o.one("ono_up", "gauge", "The ONO daemon is running.", 1);
    o.one(
        "ono_uptime_seconds",
        "gauge",
        "Seconds since the daemon started.",
        app.started.elapsed().as_secs(),
    );
    if let Some(c) = app
        .collector
        .lock()
        .ok()
        .and_then(|c| c.as_ref().map(|c| c.stats()))
    {
        o.one(
            "ono_flow_datagrams_received_total",
            "counter",
            "Flow datagrams received.",
            c.datagrams_received,
        );
        o.one(
            "ono_flow_bytes_received_total",
            "counter",
            "Flow datagram bytes received.",
            c.bytes_received,
        );
        o.one(
            "ono_flow_queue_drops_total",
            "counter",
            "Datagrams dropped because the decode queue was full.",
            c.queue_drops,
        );
        o.one(
            "ono_flow_not_allowed_total",
            "counter",
            "Datagrams from exporters not on the allow list.",
            c.not_allowed,
        );
        o.one(
            "ono_flow_queue_depth",
            "gauge",
            "Datagrams waiting to be decoded.",
            c.queue_depth,
        );
        o.one(
            "ono_flow_templates_cached",
            "gauge",
            "Cached NetFlow v9/IPFIX templates.",
            c.decoder.templates_cached,
        );
        for (name, help) in [
            ("packets", "Datagrams decoded."),
            ("malformed", "Datagrams rejected as malformed."),
            ("flows", "Flow records decoded."),
            (
                "sequence_missing",
                "Units reported missing by sequence gaps (upper bound).",
            ),
            ("exporter_restarts", "Exporter restarts detected."),
        ] {
            let metric = format!("ono_flow_{name}_total");
            o.metric(&metric, "counter", help);
            for p in FlowProtocol::ALL {
                let s = c.decoder.protocol(p);
                let v = match name {
                    "packets" => s.packets,
                    "malformed" => s.malformed,
                    "flows" => s.flows,
                    "sequence_missing" => s.sequence_missing,
                    _ => s.exporter_restarts,
                };
                o.value(&metric, &[("protocol", p.name())], v);
            }
        }
    }
    let st = app.store.stats();
    o.one(
        "ono_store_bytes",
        "gauge",
        "Database size including WAL.",
        st.db_bytes,
    );
    o.one(
        "ono_store_queue_drops_total",
        "counter",
        "Writes dropped because the storage queue was full.",
        st.queue_drops,
    );
    o.one(
        "ono_store_flows_written_total",
        "counter",
        "Flow records written.",
        st.flows_written,
    );
    o.one(
        "ono_store_write_errors_total",
        "counter",
        "Failed storage batches.",
        st.write_errors,
    );
    o.one(
        "ono_store_flows_failed_total",
        "counter",
        "Flow records lost because their storage batch failed (for example on a full disk).",
        st.flows_failed,
    );
    o.one(
        "ono_store_full_prunes_total",
        "counter",
        "Times the oldest raw flows were pruned to make room after the disk was full.",
        st.full_prunes,
    );
    let window = 3_600_000;
    let ov = app.store.overview(window).map_err(|e| e.to_string())?;
    o.one(
        "ono_devices",
        "gauge",
        "Devices in the inventory.",
        ov.devices,
    );
    o.one(
        "ono_devices_up",
        "gauge",
        "Devices seen recently or checked up.",
        ov.devices_up,
    );
    o.one(
        "ono_devices_snmp",
        "gauge",
        "Devices managed over SNMP.",
        ov.snmp_devices,
    );
    o.one("ono_links", "gauge", "Mapped physical links.", ov.links);
    o.one(
        "ono_traffic_bytes_last_hour",
        "gauge",
        "Bytes in flow records received in the last hour (unsampled counts).",
        ov.bytes_last_hour,
    );
    o.one(
        "ono_open_alerts",
        "gauge",
        "Unacknowledged warning and critical events.",
        app.store.open_alerts().map_err(|e| e.to_string())?,
    );
    o.metric(
        "ono_device_up",
        "gauge",
        "Monitored device reachability (1 up, 0 down, -1 not checked yet).",
    );
    for t in app.store.monitor_targets().map_err(|e| e.to_string())? {
        let v = match t.state.as_str() {
            "up" => 1,
            "down" => 0,
            _ => -1,
        };
        o.value(
            "ono_device_up",
            &[
                ("device", &t.name),
                ("ip", &t.ip),
                ("id", &t.device_id.to_string()),
            ],
            v,
        );
    }
    o.metric(
        "ono_exporter_flows_total",
        "counter",
        "Flow records received per exporter.",
    );
    let exporters = app.store.exporters().map_err(|e| e.to_string())?;
    for e in &exporters {
        let sid = e.source_id.to_string();
        let labels = [
            ("exporter", e.ip.as_str()),
            ("source_id", sid.as_str()),
            ("protocol", e.protocol.as_deref().unwrap_or("unknown")),
        ];
        o.value("ono_exporter_flows_total", &labels, e.flows);
    }
    o.metric(
        "ono_exporter_last_seen_seconds",
        "gauge",
        "Unix time of the last packet per exporter.",
    );
    for e in &exporters {
        let sid = e.source_id.to_string();
        o.value(
            "ono_exporter_last_seen_seconds",
            &[("exporter", e.ip.as_str()), ("source_id", sid.as_str())],
            e.last_seen / 1000,
        );
    }
    let checks = app.store.services(None).map_err(|e| e.to_string())?;
    let checks: Vec<_> = checks.iter().filter(|c| c.enabled).collect();
    o.metric(
        "ono_service_up",
        "gauge",
        "1 when the service check passes, 0 when it is down; absent until checked.",
    );
    for c in &checks {
        if c.state != "unknown" {
            let id = c.id.to_string();
            o.value(
                "ono_service_up",
                &[
                    ("check", c.name.as_str()),
                    ("kind", c.kind.as_str()),
                    ("id", id.as_str()),
                ],
                u8::from(c.state == "up"),
            );
        }
    }
    o.metric(
        "ono_service_response_milliseconds",
        "gauge",
        "Response time of the last successful service check.",
    );
    for c in &checks {
        if let (Some(ms), Some(true)) = (c.last_rtt_ms, c.last_ok) {
            let id = c.id.to_string();
            o.value(
                "ono_service_response_milliseconds",
                &[("check", c.name.as_str()), ("id", id.as_str())],
                ms,
            );
        }
    }
    o.metric(
        "ono_certificate_expiry_seconds",
        "gauge",
        "Unix time when the certificate seen by a TLS check expires.",
    );
    for c in &checks {
        if let Some(exp) = c.cert_expires_ms {
            let id = c.id.to_string();
            o.value(
                "ono_certificate_expiry_seconds",
                &[("check", c.name.as_str()), ("id", id.as_str())],
                exp / 1000,
            );
        }
    }
    let jobs = app.store.backups(None).map_err(|e| e.to_string())?;
    let jobs: Vec<_> = jobs.iter().filter(|j| j.enabled).collect();
    o.metric(
        "ono_config_backup_ok",
        "gauge",
        "1 when the last configuration backup succeeded, 0 when it failed; absent until run.",
    );
    for j in &jobs {
        if let Some(ok) = j.last_ok {
            let id = j.id.to_string();
            o.value(
                "ono_config_backup_ok",
                &[("backup", j.name.as_str()), ("id", id.as_str())],
                u8::from(ok),
            );
        }
    }
    let collectors = app.store.collectors().map_err(|e| e.to_string())?;
    o.metric(
        "ono_collector_up",
        "gauge",
        "1 while a remote collector reports, 0 once it is silent; absent before its first report.",
    );
    for c in collectors.iter().filter(|c| c.last_seen_ms.is_some()) {
        let id = c.id.to_string();
        o.value(
            "ono_collector_up",
            &[("collector", c.name.as_str()), ("id", id.as_str())],
            u8::from(!c.silent),
        );
    }
    o.metric(
        "ono_collector_devices",
        "gauge",
        "Devices in a remote collector's last report.",
    );
    for c in collectors.iter().filter(|c| c.last_seen_ms.is_some()) {
        let id = c.id.to_string();
        o.value(
            "ono_collector_devices",
            &[("collector", c.name.as_str()), ("id", id.as_str())],
            c.devices,
        );
    }
    o.metric(
        "ono_collector_last_report_seconds",
        "gauge",
        "Unix time of a remote collector's last report.",
    );
    for c in &collectors {
        if let Some(t) = c.last_seen_ms {
            let id = c.id.to_string();
            o.value(
                "ono_collector_last_report_seconds",
                &[("collector", c.name.as_str()), ("id", id.as_str())],
                t / 1000,
            );
        }
    }
    let traffic = app.store.collector_traffic(60).map_err(|e| e.to_string())?;
    o.metric(
        "ono_collector_traffic_bytes_last_hour",
        "gauge",
        "Bytes a remote collector reported for the last hour (its per-minute totals added up).",
    );
    for c in collectors.iter().filter(|c| c.last_seen_ms.is_some()) {
        let id = c.id.to_string();
        let b = traffic
            .iter()
            .find(|t| t.collector_id == c.id)
            .map_or(0, |t| t.bytes);
        o.value(
            "ono_collector_traffic_bytes_last_hour",
            &[("collector", c.name.as_str()), ("id", id.as_str())],
            b,
        );
    }
    let rules = app.store.rules().map_err(|e| e.to_string())?;
    o.metric(
        "ono_compliance_failing",
        "gauge",
        "Backup jobs whose newest configuration breaks the rule (enabled rules only).",
    );
    for r in rules.iter().filter(|r| r.enabled) {
        let id = r.id.to_string();
        o.value(
            "ono_compliance_failing",
            &[
                ("rule", r.name.as_str()),
                ("id", id.as_str()),
                ("severity", r.severity.as_str()),
            ],
            r.failing,
        );
    }
    o.metric(
        "ono_config_last_change_seconds",
        "gauge",
        "Unix time when the newest stored configuration version was first fetched.",
    );
    for j in &jobs {
        if let Some(t) = j.last_change_ms {
            let id = j.id.to_string();
            o.value(
                "ono_config_last_change_seconds",
                &[("backup", j.name.as_str()), ("id", id.as_str())],
                t / 1000,
            );
        }
    }
    Ok(o.0)
}

#[cfg(test)]
mod tests {
    #[test]
    fn label_escaping() {
        assert_eq!(super::esc("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }
}
