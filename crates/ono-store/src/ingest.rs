//! Writer-side logic: flow ingestion, rollups, identity resolution and links.

use crate::{Counters, DiscoveryRun, Job, StoreConfig, now_ms, to_ms};
use ono_core::{
    inventory::{
        DeviceKind, HostObservation, InterfaceFacts, Mac, NeighborProtocol, ObservationSource,
        SnmpFacts,
    },
    netflow::{Flow, Packet, SequenceStatus},
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::IpAddr,
    sync::atomic::Ordering,
    time::SystemTime,
};

/// A switch port with at most this many learned MACs is an edge port: the
/// hosts are on it (medium confidence). A port with more, and no LLDP/CDP
/// neighbour, leads to an unmanaged switch: its hosts are placed on it with
/// low confidence, unless they are on an edge port or an AP radio elsewhere.
const EDGE_PORT_MAX_MACS: usize = 2;

/// A port with more MACs than this is a trunk towards a network ONO does not
/// see (no LLDP/CDP), not a small unmanaged switch: not used to place hosts.
const SHARED_PORT_MAX_MACS: usize = 64;

/// How long a host placed on an AP radio or an edge port is kept there
/// against a less specific port that also sees it (the one towards that AP
/// or switch): a few discovery runs, after which a host that moved follows
/// the new port.
const FDB_PLACEMENT_FRESH_MS: i64 = 3 * 3_600_000;

/// MAC prefixes hypervisors give their virtual machines: Proxmox, QEMU/KVM
/// (conventional), VMware (three), Hyper-V, VirtualBox, Xen and Parallels.
const VM_MAC_PREFIXES: [[u8; 3]; 9] = [
    [0xbc, 0x24, 0x11],
    [0x52, 0x54, 0x00],
    [0x00, 0x50, 0x56],
    [0x00, 0x0c, 0x29],
    [0x00, 0x05, 0x69],
    [0x00, 0x15, 0x5d],
    [0x08, 0x00, 0x27],
    [0x00, 0x16, 0x3e],
    [0x00, 0x1c, 0x42],
];

/// Whether a MAC is one a hypervisor gives a virtual machine.
pub(crate) fn is_vm_mac(mac: &Mac) -> bool {
    VM_MAC_PREFIXES.contains(&mac.oui())
}

/// An access point's own radio interface (Linux/OpenWrt names such as
/// `phy0-ap0`, `wlan1`, `wlan0-1`, `ath0`, `wl0`, `ra0`, `rai0`): every MAC on
/// it is a client associated with that radio, however many there are, so the
/// uplink rule above does not apply. Station/mesh interfaces (`phy0-sta0`,
/// `mesh0`, `apcli0`) are uplinks and do not match.
pub(crate) fn is_wireless_ap_port(name: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    let digit_after = |prefix: &str| {
        n.strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
    };
    if let Some(rest) = n.strip_prefix("phy") {
        return rest.contains("-ap");
    }
    ["wlan", "ath", "wl", "ra", "rai"]
        .iter()
        .any(|p| digit_after(p))
}

#[derive(Default)]
pub(crate) struct Writer {
    exporters: HashMap<(IpAddr, u32), i64>,
}

/// Convert an unsigned counter; values SQLite cannot hold become NULL.
fn counter(v: Option<u64>, counters: &Counters) -> Option<i64> {
    v.and_then(|x| match i64::try_from(x) {
        Ok(x) => Some(x),
        Err(_) => {
            counters
                .counters_out_of_range
                .fetch_add(1, Ordering::Relaxed);
            None
        }
    })
}

fn opt_i64(v: Option<u64>) -> Option<i64> {
    v.and_then(|x| i64::try_from(x).ok())
}

/// Absolute time of an exporter uptime value, if derivable.
fn uptime_to_ms(flow: &Flow, at: Option<u32>) -> Option<i64> {
    let at = at?;
    let export_ms = i64::from(flow.unix_secs) * 1000;
    if export_ms == 0 {
        return None;
    }
    // Wrapping difference handles uptime rollover between flow and export.
    let ago = flow.sys_uptime_ms.wrapping_sub(at);
    if ago > 7 * 24 * 3600 * 1000 {
        return None; // implausible: clock or uptime moved
    }
    Some(export_ms - i64::from(ago))
}

fn service_port(f: &Flow) -> i64 {
    pick_service_port(f.protocol, f.src_port, f.dst_port)
}

/// The service side of a conversation: the port of a known service when
/// exactly one of the two is one (a BitTorrent peer may connect from port
/// 1919 to a server on 51413), otherwise the lower port, since clients
/// usually use high ephemeral ports. -1 when the flow has no ports.
pub(crate) fn pick_service_port(protocol: Option<u8>, src: Option<u16>, dst: Option<u16>) -> i64 {
    match (src, dst) {
        (Some(a), Some(b)) => {
            let known = |p: u16| ono_core::apps::classify(protocol, Some(p)).is_some();
            match (known(a), known(b)) {
                (true, false) => i64::from(a),
                (false, true) => i64::from(b),
                _ => i64::from(a.min(b)),
            }
        }
        (Some(a), None) | (None, Some(a)) => i64::from(a),
        (None, None) => -1,
    }
}

impl Writer {
    pub(crate) fn apply(
        &mut self,
        conn: &mut Connection,
        jobs: Vec<Job>,
        counters: &Counters,
        waiters: &mut Vec<std::sync::mpsc::Sender<()>>,
    ) -> rusqlite::Result<()> {
        // Flush waiters are answered after the whole batch, also when it
        // fails part-way, so a flush always sees the batch's outcome
        // counted.
        let jobs: Vec<Job> = jobs
            .into_iter()
            .filter_map(|j| match j {
                Job::Flush(w) => {
                    waiters.push(w);
                    None
                }
                j => Some(j),
            })
            .collect();
        // Counted once the batch is committed; a failed batch loses them all.
        let batch_flows: u64 = jobs
            .iter()
            .map(|j| match j {
                Job::Packet(_, p) => p.flows.len() as u64,
                _ => 0,
            })
            .sum();
        let result = self.apply_tx(conn, jobs, counters, waiters);
        if result.is_ok() {
            counters
                .flows_written
                .fetch_add(batch_flows, Ordering::Relaxed);
        } else {
            // The exporter id cache may name rows that were rolled back.
            self.exporters.clear();
            counters
                .flows_failed
                .fetch_add(batch_flows, Ordering::Relaxed);
        }
        result
    }

    fn apply_tx(
        &mut self,
        conn: &mut Connection,
        jobs: Vec<Job>,
        counters: &Counters,
        waiters: &mut Vec<std::sync::mpsc::Sender<()>>,
    ) -> rusqlite::Result<()> {
        let tx = conn.transaction()?;
        let result = (|| {
            for job in jobs {
                match job {
                    Job::Packet(received, packet) => {
                        self.packet(&tx, received, &packet, counters)?
                    }
                    Job::Rejected(received, exporter) => {
                        tx.execute(
                            "UPDATE exporters SET rejected = rejected + 1, last_seen = ?2 WHERE ip = ?1",
                            params![exporter.ip().to_string(), to_ms(received)],
                        )?;
                    }
                    Job::Discovery(obs, run) => discovery(&tx, &obs, run.as_ref())?,
                    Job::Interfaces(device, ifaces) => interfaces(
                        &tx,
                        device,
                        &ifaces,
                        now_ms(),
                        counters.util_alert_pct.load(Ordering::Relaxed),
                    )?,
                    Job::Hypervisors(hosts) => crate::hypervisor::ingest(&tx, &hosts)?,
                    Job::Checks(results, threshold) => {
                        crate::monitor::apply_checks(&tx, &results, threshold)?
                    }
                    Job::Syslog(msgs) => crate::logs::insert(&tx, &msgs)?,
                    Job::ExporterSweep(after) => {
                        crate::monitor::exporter_sweep(&tx, after, now_ms())?
                    }
                    Job::Event {
                        kind,
                        severity,
                        device_id,
                        subject,
                        message,
                    } => crate::monitor::emit(
                        &tx,
                        now_ms(),
                        &kind,
                        severity,
                        device_id,
                        &subject,
                        &message,
                    )?,
                    Job::Flush(w) => waiters.push(w),
                    #[cfg(test)]
                    Job::Test(f) => f(&tx)?,
                }
            }
            Ok(())
        })();
        // On an error (or a failed commit) the transaction rolls back when
        // dropped.
        result.and_then(|()| tx.commit())
    }

    fn exporter_id(
        &mut self,
        tx: &Transaction,
        ip: IpAddr,
        source_id: u32,
        now: i64,
    ) -> rusqlite::Result<i64> {
        if let Some(&id) = self.exporters.get(&(ip, source_id)) {
            return Ok(id);
        }
        tx.execute(
            "INSERT INTO exporters(ip, source_id, first_seen, last_seen) VALUES (?1, ?2, ?3, ?3)
             ON CONFLICT(ip, source_id) DO NOTHING",
            params![ip.to_string(), source_id, now],
        )?;
        let id = tx.query_row(
            "SELECT id FROM exporters WHERE ip = ?1 AND source_id = ?2",
            params![ip.to_string(), source_id],
            |r| r.get(0),
        )?;
        self.exporters.insert((ip, source_id), id);
        Ok(id)
    }

    fn packet(
        &mut self,
        tx: &Transaction,
        received: SystemTime,
        p: &Packet,
        counters: &Counters,
    ) -> rusqlite::Result<()> {
        let now = to_ms(received);
        let exporter = self.exporter_id(tx, p.exporter.ip(), p.header.source_id, now)?;
        let (gap, missing, restart) = match p.sequence {
            SequenceStatus::Gap { missing } => (1, i64::from(missing), 0),
            SequenceStatus::Restart => (0, 0, 1),
            _ => (0, 0, 0),
        };
        // Options records (v9/IPFIX) or per-flow rates (sFlow, v5 header).
        let sampling = p
            .options
            .iter()
            .rev()
            .find_map(|o| o.sampling_interval)
            .or_else(|| p.flows.iter().find_map(|f| f.sampling_interval));
        tx.prepare_cached(
            "UPDATE exporters SET last_seen = ?2, packets = packets + 1, flows = flows + ?3,
                seq_gaps = seq_gaps + ?4, seq_missing = seq_missing + ?5, restarts = restarts + ?6,
                unknown_template_flowsets = unknown_template_flowsets + ?7,
                sampling_interval = COALESCE(?8, sampling_interval), protocol = ?9
             WHERE id = ?1",
        )?
        .execute(params![
            exporter,
            now,
            p.flows.len() as i64,
            gap,
            missing,
            restart,
            i64::from(p.unknown_template_flowsets),
            opt_i64(sampling),
            p.protocol.name(),
        ])?;
        let bucket = now - now.rem_euclid(60_000);
        let mut insert = tx.prepare_cached(
            "INSERT INTO flows(received_ms, exporter_id, src, dst, src_port, dst_port, protocol,
                bytes, packets, tcp_flags, input_if, output_if, start_ms, end_ms, sampling_interval, vlan)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        )?;
        let mut rollup = tx.prepare_cached(
            "INSERT INTO traffic_minutes(bucket_ms, exporter_id, src, dst, protocol, service_port, bytes, packets, flows)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1)
             ON CONFLICT(bucket_ms, exporter_id, src, dst, protocol, service_port) DO UPDATE SET
                bytes = bytes + excluded.bytes, packets = packets + excluded.packets, flows = flows + 1",
        )?;
        for f in &p.flows {
            let bytes = counter(f.bytes, counters);
            let packets = counter(f.packets, counters);
            let src = f.src.map(|a| a.to_string());
            let dst = f.dst.map(|a| a.to_string());
            insert.execute(params![
                now,
                exporter,
                src,
                dst,
                f.src_port,
                f.dst_port,
                f.protocol,
                bytes,
                packets,
                f.tcp_flags,
                opt_i64(f.input_if),
                opt_i64(f.output_if),
                // IPFIX carries absolute times; v5/v9 are uptime-relative.
                opt_i64(f.start_ms).or_else(|| uptime_to_ms(f, f.first_switched_ms)),
                opt_i64(f.end_ms).or_else(|| uptime_to_ms(f, f.last_switched_ms)),
                opt_i64(f.sampling_interval),
                f.vlan,
            ])?;
            // Rollups saturate instead of overflowing.
            rollup.execute(params![
                bucket,
                exporter,
                src.unwrap_or_default(),
                dst.unwrap_or_default(),
                f.protocol.map_or(-1, i64::from),
                service_port(f),
                bytes.unwrap_or(0),
                packets.unwrap_or(0),
            ])?;
        }
        if !p.interface_counters.is_empty() {
            sflow_counters(tx, p, now, counters.util_alert_pct.load(Ordering::Relaxed))?;
        }
        Ok(())
    }
}

/// sFlow counter samples update interface counters/rates of the agent's
/// device (when it is in the inventory) without overwriting SNMP names.
fn sflow_counters(tx: &Transaction, p: &Packet, now: i64, util_pct: u64) -> rusqlite::Result<()> {
    let agent = p.agent.unwrap_or(p.exporter.ip()).to_string();
    let device: Option<i64> = tx
        .prepare_cached("SELECT device_id FROM addresses WHERE ip = ?1")?
        .query_row([&agent], |r| r.get(0))
        .optional()?
        .flatten();
    let Some(device) = device else { return Ok(()) };
    for c in &p.interface_counters {
        let prev: Option<(Option<i64>, Option<i64>, i64)> = tx
            .prepare_cached("SELECT in_octets, out_octets, updated_ms FROM interfaces WHERE device_id = ?1 AND if_index = ?2")?
            .query_row(params![device, c.if_index], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?;
        let rate = |old: Option<i64>, new: Option<u64>, then: i64| -> Option<i64> {
            let (old, new) = (old?, opt_i64(new)?);
            let secs = (now - then) as f64 / 1000.0;
            (new >= old && secs >= 1.0).then(|| (((new - old) as f64 * 8.0) / secs) as i64)
        };
        let (in_bps, out_bps) = match prev {
            Some((pi, po, then)) => (rate(pi, c.in_octets, then), rate(po, c.out_octets, then)),
            None => (None, None),
        };
        tx.prepare_cached(
            "INSERT INTO interfaces(device_id, if_index, name, descr, alias, speed_bps, oper_up, in_octets, out_octets, in_bps, out_bps, updated_ms)
             VALUES (?1, ?2, 'if' || ?2, '', '', ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(device_id, if_index) DO UPDATE SET speed_bps = COALESCE(excluded.speed_bps, speed_bps),
                oper_up = excluded.oper_up, in_octets = excluded.in_octets, out_octets = excluded.out_octets,
                in_bps = COALESCE(excluded.in_bps, in_bps), out_bps = COALESCE(excluded.out_bps, out_bps),
                updated_ms = excluded.updated_ms",
        )?
        .execute(params![device, c.if_index, opt_i64(c.speed), c.oper_up, opt_i64(c.in_octets), opt_i64(c.out_octets), in_bps, out_bps, now])?;
        check_utilization(
            tx,
            device,
            i64::from(c.if_index),
            in_bps,
            out_bps,
            opt_i64(c.speed),
            util_pct,
            now,
        )?;
    }
    Ok(())
}

/// Whether an address an SNMP agent reports can identify one host: not
/// loopback, unspecified, multicast or broadcast, and for IPv6 not
/// link-local (fe80::/10 repeats on every link).
pub(crate) fn names_one_host(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_loopback() && !v4.is_unspecified() && !v4.is_multicast() && !v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            v6.segments()[0] & 0xffc0 != 0xfe80
                && !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
        }
    }
}

/// A name a device reports, or `None` when it is a placeholder that means
/// "no name": Linux's `(none)`, `localhost`, `unknown` and the like, also
/// with a domain appended. Dropping them lets the device show its address,
/// and stops unrelated devices that share a placeholder sysName from being
/// merged by name. Some LLDP agents send the literal `null`. Migrations 12
/// and 13 apply the same rule to stored names.
pub(crate) fn real_name(name: Option<&str>) -> Option<&str> {
    let n = name?.trim();
    let first = n.split('.').next().unwrap_or(n);
    let placeholder = [
        "",
        "(none)",
        "none",
        "null",
        "(null)",
        "localhost",
        "unknown",
        "(unknown)",
        "-",
    ]
    .iter()
    .any(|p| first.eq_ignore_ascii_case(p));
    (!placeholder).then_some(n)
}

fn source_name(s: ObservationSource) -> &'static str {
    match s {
        ObservationSource::Probe => "probe",
        ObservationSource::LocalArp => "arp",
        ObservationSource::RemoteArp => "remote_arp",
        ObservationSource::Snmp => "snmp",
        ObservationSource::Hypervisor => "hypervisor",
    }
}

pub(crate) fn device_by_mac(tx: &Transaction, mac: Mac) -> rusqlite::Result<Option<i64>> {
    tx.query_row(
        "SELECT device_id FROM macs WHERE mac = ?1",
        [mac.to_string()],
        |r| r.get(0),
    )
    .optional()
}

/// Whether any of these MACs belongs to a router, firewall or switch other
/// than `device` itself.
fn sees_infrastructure(tx: &Transaction, device: i64, macs: &[Mac]) -> rusqlite::Result<bool> {
    let mut q = tx.prepare_cached(
        "SELECT 1 FROM macs m JOIN devices d ON d.id = m.device_id
         WHERE m.mac = ?1 AND d.id <> ?2 AND d.kind IN ('router', 'firewall', 'switch')",
    )?;
    for mac in macs {
        if q.exists(params![mac.to_string(), device])? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn device_by_name(tx: &Transaction, name: &str) -> rusqlite::Result<Option<i64>> {
    if name.is_empty() {
        return Ok(None);
    }
    tx.query_row(
        "SELECT id FROM devices WHERE lower(sys_name) = lower(?1)
            OR (sys_name IS NULL AND lower(label) = lower(?1)) ORDER BY snmp DESC LIMIT 1",
        [name],
        |r| r.get(0),
    )
    .optional()
}

/// Find the device an (address, MAC, name) observation belongs to.
fn resolve(
    tx: &Transaction,
    ip: Option<IpAddr>,
    mac: Option<Mac>,
    sys_name: Option<&str>,
    now: i64,
) -> rusqlite::Result<i64> {
    let mac = mac.filter(Mac::is_unicast);
    if let Some(m) = mac
        && let Some(id) = device_by_mac(tx, m)?
    {
        return Ok(id);
    }
    if let Some(n) = sys_name
        && let Some(id) = device_by_name(tx, n)?
    {
        return Ok(id);
    }
    if let Some(ip) = ip {
        let row: Option<(Option<i64>, Option<String>)> = tx
            .query_row(
                "SELECT device_id, mac FROM addresses WHERE ip = ?1",
                [ip.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((Some(id), stored_mac)) = row {
            // A different MAC on the same address is reassignment, not the same device.
            let conflict = matches!((stored_mac, mac), (Some(s), Some(m)) if s != m.to_string());
            if !conflict {
                return Ok(id);
            }
        }
    }
    tx.execute(
        "INSERT INTO devices(primary_ip, primary_mac, first_seen, last_seen) VALUES (?1, ?2, ?3, ?3)",
        params![ip.map(|i| i.to_string()), mac.map(|m| m.to_string()), now],
    )?;
    Ok(tx.last_insert_rowid())
}

pub(crate) fn attach_address(
    tx: &Transaction,
    device: i64,
    ip: IpAddr,
    mac: Option<Mac>,
    hostname: Option<&str>,
    source: ObservationSource,
    now: i64,
) -> rusqlite::Result<()> {
    if ip.is_unspecified() || ip.is_multicast() {
        return Ok(());
    }
    let ip_s = ip.to_string();
    let old: Option<(Option<i64>, Option<String>, i64, i64)> = tx
        .query_row(
            "SELECT device_id, mac, first_seen, last_seen FROM addresses WHERE ip = ?1",
            [&ip_s],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    if let Some((Some(old_dev), old_mac, first, last)) = &old
        && *old_dev != device
    {
        tx.execute(
            "INSERT INTO address_history(ip, device_id, mac, first_seen, last_seen) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![ip_s, old_dev, old_mac, first, last],
        )?;
        tx.execute("DELETE FROM addresses WHERE ip = ?1", [&ip_s])?;
        // The old holder no longer has the address: it must not go on
        // showing it as its own (three devices named after one address).
        crate::merge::repoint_primary_ip(tx, *old_dev)?;
    }
    tx.execute(
        "INSERT INTO addresses(ip, device_id, family, mac, hostname, source, first_seen, last_seen)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)
         ON CONFLICT(ip) DO UPDATE SET device_id = excluded.device_id,
            mac = COALESCE(excluded.mac, mac), hostname = COALESCE(excluded.hostname, hostname),
            source = excluded.source, last_seen = excluded.last_seen",
        params![
            ip_s,
            device,
            if ip.is_ipv4() { 4 } else { 6 },
            mac.filter(Mac::is_unicast).map(|m| m.to_string()),
            hostname,
            source_name(source),
            now
        ],
    )?;
    Ok(())
}

pub(crate) fn attach_mac(
    tx: &Transaction,
    device: i64,
    mac: Mac,
    now: i64,
) -> rusqlite::Result<()> {
    if !mac.is_unicast() {
        return Ok(());
    }
    tx.execute(
        "INSERT INTO macs(mac, device_id, first_seen, last_seen) VALUES (?1, ?2, ?3, ?3)
         ON CONFLICT(mac) DO UPDATE SET device_id = excluded.device_id, last_seen = excluded.last_seen",
        params![mac.to_string(), device, now],
    )?;
    tx.execute(
        "UPDATE devices SET primary_mac = COALESCE(primary_mac, ?2) WHERE id = ?1",
        params![device, mac.to_string()],
    )?;
    Ok(())
}

fn current_kind(tx: &Transaction, device: i64) -> rusqlite::Result<(DeviceKind, bool)> {
    tx.query_row(
        "SELECT kind, kind_locked FROM devices WHERE id = ?1",
        [device],
        |r| {
            let k: String = r.get(0)?;
            let locked: bool = r.get(1)?;
            Ok((DeviceKind::parse(&k).unwrap_or_default(), locked))
        },
    )
}

pub(crate) fn set_kind(
    tx: &Transaction,
    device: i64,
    kind: DeviceKind,
    authoritative: bool,
) -> rusqlite::Result<()> {
    let (cur, locked) = current_kind(tx, device)?;
    if locked || kind == DeviceKind::Unknown {
        return Ok(());
    }
    if authoritative || kind.rank() > cur.rank() {
        tx.execute(
            "UPDATE devices SET kind = ?2 WHERE id = ?1",
            params![device, kind.as_str()],
        )?;
    }
    Ok(())
}

pub(crate) fn touch(tx: &Transaction, device: i64, now: i64) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE devices SET last_seen = MAX(last_seen, ?2) WHERE id = ?1",
        params![device, now],
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn link(
    tx: &Transaction,
    a: i64,
    a_port: &str,
    b: i64,
    b_port: &str,
    kind: &str,
    confidence: &str,
    now: i64,
) -> rusqlite::Result<()> {
    if a == b {
        return Ok(());
    }
    tx.execute(
        "INSERT INTO links(a_device, a_port, b_device, b_port, kind, confidence, first_seen, last_seen)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)
         ON CONFLICT(a_device, a_port, b_device, b_port, kind)
         DO UPDATE SET last_seen = excluded.last_seen, confidence = excluded.confidence",
        params![a, a_port, b, b_port, kind, confidence, now],
    )?;
    Ok(())
}

fn discovery(
    tx: &Transaction,
    obs: &[HostObservation],
    run: Option<&DiscoveryRun>,
) -> rusqlite::Result<()> {
    let (devices_before, max_id_before): (i64, i64) = tx.query_row(
        "SELECT COUNT(*), COALESCE(MAX(id), 0) FROM devices",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let mut snmp_devices = 0u64;
    let mut found = HashSet::new();
    for o in obs {
        let now = o.observed_ms as i64;
        let sys_name = real_name(o.snmp.as_ref().and_then(|s| s.sys_name.as_deref()));
        let hostname = real_name(o.hostname.as_deref());
        let device = resolve(tx, Some(o.ip), o.mac, sys_name, now)?;
        found.insert(device);
        attach_address(tx, device, o.ip, o.mac, hostname, o.source, now)?;
        if let Some(m) = o.mac {
            attach_mac(tx, device, m, now)?;
        }
        tx.execute(
            "UPDATE devices SET last_seen = MAX(last_seen, ?2), hostname = COALESCE(?3, hostname),
                vendor = COALESCE(vendor, ?4),
                -- The first address seen, except that IPv4 replaces IPv6.
                primary_ip = CASE WHEN primary_ip IS NULL
                    OR (instr(primary_ip, ':') > 0 AND instr(?5, ':') = 0)
                    THEN ?5 ELSE primary_ip END
             WHERE id = ?1",
            params![device, now, hostname, o.vendor, o.ip.to_string()],
        )?;
        set_kind(
            tx,
            device,
            if o.snmp.is_some() {
                DeviceKind::from_ports(&o.open_tcp_ports)
            } else {
                o.kind()
            },
            false,
        )?;
        if o.os.is_some() || o.model.is_some() {
            tx.execute(
                "UPDATE devices SET os = COALESCE(?2, os), model = COALESCE(?3, model) WHERE id = ?1",
                params![device, o.os, o.model],
            )?;
        }
        for &port in &o.open_tcp_ports {
            tx.execute(
                "INSERT INTO services(device_id, transport, port, first_seen, last_seen) VALUES (?1, 'tcp', ?2, ?3, ?3)
                 ON CONFLICT(device_id, transport, port) DO UPDATE SET last_seen = excluded.last_seen",
                params![device, port, now],
            )?;
        }
        if let Some(s) = &o.snmp {
            snmp_devices += 1;
            snmp(tx, device, o.ip, s, now)?;
        }
    }
    // Before reporting new devices: a phone's new random MAC is not one.
    crate::merge::merge_randomized_duplicates(tx)?;
    crate::merge::fold_address_shells(tx)?;
    new_device_events(tx, devices_before, max_id_before, now_ms())?;
    if let Some(r) = run {
        tx.execute(
            "INSERT INTO discovery_runs(started_ms, finished_ms, networks, hosts_probed, hosts_found, snmp_devices, error)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                r.started_ms,
                r.finished_ms,
                r.networks,
                r.hosts_probed as i64,
                found.len() as i64,
                snmp_devices as i64,
                r.error
            ],
        )?;
    }
    Ok(())
}

fn snmp(
    tx: &Transaction,
    device: i64,
    ip: IpAddr,
    s: &SnmpFacts,
    now: i64,
) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE devices SET snmp = 1, sys_name = COALESCE(?2, sys_name), sys_descr = COALESCE(?3, sys_descr),
            sys_object_id = COALESCE(?4, sys_object_id), location = COALESCE(?5, location),
            contact = COALESCE(?6, contact), uptime_s = COALESCE(?7, uptime_s),
            vendor = COALESCE(?8, vendor), primary_ip = ?9,
            model = COALESCE(?10, model), serial = COALESCE(?11, serial), os = COALESCE(?12, os)
         WHERE id = ?1",
        params![
            device,
            real_name(s.sys_name.as_deref()),
            s.sys_descr,
            s.sys_object_id,
            s.sys_location,
            s.sys_contact,
            opt_i64(s.uptime_s),
            s.vendor,
            ip.to_string(),
            s.model,
            s.serial,
            s.os
        ],
    )?;
    set_kind(tx, device, s.kind, true)?;
    interfaces(tx, device, &s.interfaces, now, 0)?;
    for i in &s.interfaces {
        if let Some(m) = i.mac {
            attach_mac(tx, device, m, now)?;
        }
    }
    for &a in &s.addresses {
        if a != ip && names_one_host(a) {
            attach_address(tx, device, a, None, None, ObservationSource::Snmp, now)?;
        }
    }

    // ARP table: every host this device has talked to at layer 2.
    for &(host_ip, host_mac) in &s.arp {
        if !host_mac.is_unicast() || !names_one_host(host_ip) {
            continue;
        }
        let host = resolve(tx, Some(host_ip), Some(host_mac), None, now)?;
        if host == device {
            continue;
        }
        attach_address(
            tx,
            host,
            host_ip,
            Some(host_mac),
            None,
            ObservationSource::RemoteArp,
            now,
        )?;
        attach_mac(tx, host, host_mac, now)?;
        touch(tx, host, now)?;
        link(tx, device, "", host, "", "arp", "low", now)?;
    }

    // LLDP/CDP neighbors: high-confidence physical links.
    let mut uplinks: HashSet<&str> = HashSet::new();
    // Some neighbours carry nothing to know them by: no chassis MAC, no
    // management address, no name (NX-OS lists an OpenWrt lldpd that way,
    // next to the same AP's CDP entry). Such a neighbour is whatever else is
    // on that port, so neighbours that identify themselves go first.
    let identified = |n: &&ono_core::inventory::NeighborFacts| {
        n.remote_chassis_mac.is_some()
            || n.remote_mgmt_ip.is_some()
            || real_name(n.remote_name.as_deref()).is_some()
    };
    let neighbors = one_cable_identities(&s.neighbors);
    let mut ordered: Vec<&ono_core::inventory::NeighborFacts> =
        neighbors.iter().filter(identified).collect();
    ordered.extend(neighbors.iter().filter(|n| !identified(n)));
    let mut on_port: HashMap<&str, i64> = HashMap::new();
    // Every device each port's neighbours resolved to.
    let mut port_remotes: HashMap<&str, HashSet<i64>> = HashMap::new();
    for n in ordered {
        uplinks.insert(n.local_port.as_str());
        if !identified(&n) {
            if on_port.contains_key(n.local_port.as_str()) {
                // Already drawn from this poll's other entry for the port.
                continue;
            }
            let known: Option<i64> = tx
                .query_row(
                    "SELECT b_device FROM links WHERE a_device = ?1 AND a_port = ?2
                        AND kind IN ('lldp', 'cdp') ORDER BY last_seen DESC, id DESC LIMIT 1",
                    params![device, n.local_port],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(remote) = known {
                touch(tx, remote, now)?;
                link(
                    tx,
                    device,
                    &n.local_port,
                    remote,
                    n.remote_port.as_deref().unwrap_or(""),
                    match n.protocol {
                        NeighborProtocol::Lldp => "lldp",
                        NeighborProtocol::Cdp => "cdp",
                    },
                    "high",
                    now,
                )?;
                on_port.insert(n.local_port.as_str(), remote);
                port_remotes
                    .entry(n.local_port.as_str())
                    .or_default()
                    .insert(remote);
                continue;
            }
        }
        let mut remote = None;
        if let Some(m) = n.remote_chassis_mac {
            remote = device_by_mac(tx, m)?;
        }
        if remote.is_none()
            && let Some(addr) = n.remote_mgmt_ip
        {
            remote = tx
                .query_row(
                    "SELECT device_id FROM addresses WHERE ip = ?1 AND device_id IS NOT NULL",
                    [addr.to_string()],
                    |r| r.get(0),
                )
                .optional()?;
        }
        if remote.is_none()
            && let Some(name) = real_name(n.remote_name.as_deref())
        {
            remote = device_by_name(tx, name)?;
        }
        let remote = match remote {
            Some(r) => r,
            None => {
                tx.execute(
                    "INSERT INTO devices(label, sys_name, sys_descr, primary_ip, first_seen, last_seen)
                     VALUES (?1, ?1, ?2, ?3, ?4, ?4)",
                    params![
                        real_name(n.remote_name.as_deref()),
                        real_name(n.remote_descr.as_deref()),
                        n.remote_mgmt_ip.map(|a| a.to_string()),
                        now
                    ],
                )?;
                tx.last_insert_rowid()
            }
        };
        if let Some(m) = n.remote_chassis_mac {
            attach_mac(tx, remote, m, now)?;
        }
        // lldpd (Linux, Proxmox) sends the interface's MAC as the port ID:
        // that MAC is the neighbour's own, not a guest or a host behind it.
        // Only from a neighbour that says who it is: a nameless entry is
        // whatever else is on the port (handled above).
        if identified(&n)
            && let Some(m) = port_id_mac(n.remote_port.as_deref())
        {
            own_port_mac(tx, device, remote, m, now)?;
        }
        if let Some(a) = n.remote_mgmt_ip {
            attach_address(tx, remote, a, None, None, ObservationSource::Snmp, now)?;
        }
        if let Some(name) = real_name(n.remote_name.as_deref()) {
            name_neighbour(tx, remote, name)?;
        }
        // A neighbour's advertised capabilities are a guess (an OpenWrt
        // access point advertises Router because it forwards IP); a device
        // that answers SNMP itself keeps its own classification.
        let self_described: bool = tx.query_row(
            "SELECT snmp = 1 FROM devices WHERE id = ?1",
            [remote],
            |r| r.get(0),
        )?;
        if !self_described {
            // A Linux host with a bridge (a hypervisor's vmbr0, a host
            // running containers) advertises Bridge: it is a server, also
            // when that guess made it a switch before.
            let linux = real_name(n.remote_descr.as_deref())
                .is_some_and(|d| d.to_ascii_lowercase().contains("linux"));
            if linux && n.remote_kind == DeviceKind::Switch {
                let (cur, _) = current_kind(tx, remote)?;
                set_kind(tx, remote, DeviceKind::Server, cur == DeviceKind::Switch)?;
            } else {
                set_kind(tx, remote, n.remote_kind, false)?;
            }
        }
        touch(tx, remote, now)?;
        let kind = match n.protocol {
            NeighborProtocol::Lldp => "lldp",
            NeighborProtocol::Cdp => "cdp",
        };
        link(
            tx,
            device,
            &n.local_port,
            remote,
            n.remote_port.as_deref().unwrap_or(""),
            kind,
            "high",
            now,
        )?;
        on_port.insert(n.local_port.as_str(), remote);
        port_remotes
            .entry(n.local_port.as_str())
            .or_default()
            .insert(remote);
    }
    forget_superseded_neighbours(tx, device)?;

    // Bridge FDB: place hosts on edge ports.
    let mut by_port: BTreeMap<&str, Vec<Mac>> = BTreeMap::new();
    for e in &s.fdb {
        if e.mac.is_unicast() {
            by_port.entry(e.port.as_str()).or_default().push(e.mac);
        }
    }
    for (port, macs) in by_port {
        if uplinks.contains(port) {
            // A server running lldpd (a Proxmox host, a Docker host) is
            // the neighbour on its own port: the other MACs there are its
            // VMs and containers, not hosts somewhere beyond an uplink.
            if let Some(server) = lone_server(tx, port_remotes.get(port))? {
                server_guests(tx, device, server, &macs, now)?;
            }
            continue;
        }
        let radio = is_wireless_ap_port(port) || s.radio_ports.iter().any(|r| r == port);
        // An edge port has the host itself (and maybe a VM or a phone behind
        // it); an AP radio has its clients. A busier port without an LLDP/CDP
        // neighbour leads to an unmanaged switch or a hub: the hosts are
        // behind it, but a more specific place found anywhere wins.
        let edge = radio || macs.len() <= EDGE_PORT_MAX_MACS;
        if !edge && macs.len() > SHARED_PORT_MAX_MACS {
            continue;
        }
        // A virtualisation host: one factory MAC and the rest virtual
        // machines. The host is on the port, its VMs hang off the host.
        if !radio && hypervisor_port(tx, device, port, &macs, now)? {
            continue;
        }
        // A busy port that sees a router, firewall or switch leads back
        // towards the core, not to an unmanaged switch: an access point's
        // wired port (its LLDP/CDP neighbour is reported on the bridge, not
        // the member port) or a switch's uplink with no neighbour protocol.
        if !edge && sees_infrastructure(tx, device, &macs)? {
            tx.execute(
                "DELETE FROM links WHERE kind = 'fdb' AND a_device = ?1 AND a_port = ?2",
                params![device, port],
            )?;
            continue;
        }
        for mac in macs {
            if device_by_mac(tx, mac)? == Some(device) {
                continue;
            }
            let host = resolve(tx, None, Some(mac), None, now)?;
            attach_mac(tx, host, mac, now)?;
            touch(tx, host, now)?;
            // A guest the hypervisor API placed stays on its host.
            if crate::hypervisor::placed_by_api(tx, host, now)? {
                continue;
            }
            let elsewhere: Vec<(String, String)> = tx
                .prepare_cached(
                    "SELECT a_port, confidence FROM links
                     WHERE kind = 'fdb' AND b_device = ?1 AND a_device <> ?2 AND last_seen >= ?3",
                )?
                .query_map(params![host, device, now - FDB_PLACEMENT_FRESH_MS], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?
                .collect::<rusqlite::Result<_>>()?;
            // A client an access point has on its radio stays there: the
            // switch port it also shows up on is the one towards that AP.
            if !radio && elsewhere.iter().any(|(p, _)| is_wireless_ap_port(p)) {
                continue;
            }
            // A host on an edge port somewhere is not moved to a shared one
            // (the port towards that switch).
            if !edge && elsewhere.iter().any(|(_, c)| c == "medium") {
                continue;
            }
            if edge {
                // A host sits on one edge port at a time: replace older
                // placements, shared ports included.
                tx.execute(
                    "DELETE FROM links WHERE kind = 'fdb' AND b_device = ?1 AND NOT (a_device = ?2 AND a_port = ?3)",
                    params![host, device, port],
                )?;
                link(tx, device, port, host, "", "fdb", "medium", now)?;
            } else {
                // Every shared port that sees the host is kept: the map draws
                // it on the one with the fewest hosts (the closest).
                link(tx, device, port, host, "", "fdb", "low", now)?;
            }
        }
    }
    Ok(())
}

/// Place the hosts on a port whose MACs are one factory MAC (the
/// virtualisation host) and virtual machines: the host on the port, as on an
/// edge port, and each VM on the host (`vm`, medium). Returns false, placing
/// nothing, when the port is not like that.
fn hypervisor_port(
    tx: &Transaction,
    device: i64,
    port: &str,
    macs: &[Mac],
    now: i64,
) -> rusqlite::Result<bool> {
    let (vms, others): (Vec<Mac>, Vec<Mac>) = macs.iter().partition(|m| is_vm_mac(m));
    let [host_mac] = others[..] else {
        return Ok(false);
    };
    if vms.is_empty() || device_by_mac(tx, host_mac)? == Some(device) {
        return Ok(false);
    }
    // The one factory MAC being a switch, router, firewall or AP makes this
    // the way towards it (an uplink), not a virtualisation host.
    let infrastructure: bool = tx
        .query_row(
            "SELECT 1 FROM macs m JOIN devices d ON d.id = m.device_id
             WHERE m.mac = ?1 AND d.kind IN ('router', 'firewall', 'switch', 'access_point')",
            [host_mac.to_string()],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    if infrastructure {
        return Ok(false);
    }
    let host = resolve(tx, None, Some(host_mac), None, now)?;
    attach_mac(tx, host, host_mac, now)?;
    touch(tx, host, now)?;
    tx.execute(
        "DELETE FROM links WHERE kind = 'fdb' AND b_device = ?1 AND NOT (a_device = ?2 AND a_port = ?3)",
        params![host, device, port],
    )?;
    link(tx, device, port, host, "", "fdb", "medium", now)?;
    for mac in vms {
        let vm = resolve(tx, None, Some(mac), None, now)?;
        if vm == host || vm == device {
            continue;
        }
        attach_mac(tx, vm, mac, now)?;
        touch(tx, vm, now)?;
        if crate::hypervisor::placed_by_api(tx, vm, now)? {
            continue;
        }
        // A VM runs on one host at a time, and is no longer on a switch port.
        tx.execute(
            "DELETE FROM links WHERE b_device = ?1 AND (kind = 'fdb' OR (kind = 'vm' AND a_device <> ?2))",
            params![vm, host],
        )?;
        link(tx, host, "", vm, "", "vm", "medium", now)?;
    }
    Ok(true)
}

/// The server a port's LLDP/CDP neighbours all resolved to, when there is
/// exactly one and it is a server (not a switch, router, firewall or AP:
/// their ports lead on to other hosts).
fn lone_server(tx: &Transaction, remotes: Option<&HashSet<i64>>) -> rusqlite::Result<Option<i64>> {
    let Some(remotes) = remotes else {
        return Ok(None);
    };
    let mut it = remotes.iter();
    let (Some(&only), None) = (it.next(), it.next()) else {
        return Ok(None);
    };
    let server: bool = tx
        .query_row(
            "SELECT kind = 'server' FROM devices WHERE id = ?1",
            [only],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(false);
    Ok(server.then_some(only))
}

/// The MACs a switch sees on the port of a server that announces itself
/// with LLDP/CDP: besides the server's own, its VMs and containers, which
/// hang off it (`vm`, medium confidence). Guests a hypervisor API placed
/// keep that place; a port with more MACs than a shared port is left alone.
fn server_guests(
    tx: &Transaction,
    device: i64,
    server: i64,
    macs: &[Mac],
    now: i64,
) -> rusqlite::Result<()> {
    if macs.len() > SHARED_PORT_MAX_MACS {
        return Ok(());
    }
    for &mac in macs {
        let owner = device_by_mac(tx, mac)?;
        if owner == Some(device) || owner == Some(server) {
            continue;
        }
        let guest = resolve(tx, None, Some(mac), None, now)?;
        if guest == server || guest == device {
            continue;
        }
        attach_mac(tx, guest, mac, now)?;
        touch(tx, guest, now)?;
        let infrastructure: bool = tx.query_row(
            "SELECT kind IN ('router', 'firewall', 'switch', 'access_point') FROM devices WHERE id = ?1",
            [guest],
            |r| r.get(0),
        )?;
        if infrastructure || crate::hypervisor::placed_by_api(tx, guest, now)? {
            continue;
        }
        // A guest runs on one host at a time, and is not on a switch port.
        tx.execute(
            "DELETE FROM links WHERE b_device = ?1 AND (kind = 'fdb' OR (kind = 'vm' AND a_device <> ?2))",
            params![guest, server],
        )?;
        link(tx, server, "", guest, "", "vm", "medium", now)?;
    }
    Ok(())
}

/// LLDP and CDP entries for the same port, one of each, are one cable to
/// one device: each entry gets what the other knows (NX-OS reports a
/// Linux lldpd's LLDP entry with its address but no name, and its CDP entry
/// with the name but no address). Ports with more entries (several
/// neighbours behind a hub or a hypervisor) are left as they are.
fn one_cable_identities(
    neighbors: &[ono_core::inventory::NeighborFacts],
) -> Vec<ono_core::inventory::NeighborFacts> {
    let mut out = neighbors.to_vec();
    let mut by_port: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, n) in neighbors.iter().enumerate() {
        by_port.entry(n.local_port.as_str()).or_default().push(i);
    }
    for idx in by_port.values() {
        let [a, b] = idx[..] else {
            continue;
        };
        if neighbors[a].protocol == neighbors[b].protocol {
            continue;
        }
        for (to, from) in [(a, b), (b, a)] {
            let other = &neighbors[from];
            let n = &mut out[to];
            n.remote_chassis_mac = n.remote_chassis_mac.or(other.remote_chassis_mac);
            n.remote_mgmt_ip = n.remote_mgmt_ip.or(other.remote_mgmt_ip);
            if real_name(n.remote_name.as_deref()).is_none() {
                n.remote_name = real_name(other.remote_name.as_deref()).map(Into::into);
            }
            if real_name(n.remote_descr.as_deref()).is_none() {
                n.remote_descr = real_name(other.remote_descr.as_deref()).map(Into::into);
            }
        }
    }
    out
}

/// An LLDP/CDP port ID that is a MAC address (`00:1E:06:00:56:64`, as
/// lldpd sends it), written with separators so a port number is never read
/// as one.
fn port_id_mac(port: Option<&str>) -> Option<Mac> {
    let port = port?.trim();
    if !port.contains([':', '-', '.']) {
        return None;
    }
    port.parse::<Mac>().ok().filter(Mac::is_unicast)
}

/// Give a neighbour's port-ID MAC to the neighbour. A device made from that
/// MAC alone before (a switch saw it on the neighbour's port and took it for
/// a guest) is folded in only when it is nothing but that MAC: no name,
/// address, other MAC or user setting, not an SNMP agent.
fn own_port_mac(
    tx: &Transaction,
    device: i64,
    remote: i64,
    mac: Mac,
    now: i64,
) -> rusqlite::Result<()> {
    match device_by_mac(tx, mac)? {
        Some(owner) if owner == device => return Ok(()),
        Some(owner) if owner != remote => {
            let copy: bool = tx
                .query_row(
                    "SELECT d.snmp = 0 AND d.kind_locked = 0 AND d.label IS NULL AND d.notes IS NULL
                        AND d.site IS NULL AND d.tags IS NULL
                        AND d.sys_name IS NULL AND d.hostname IS NULL
                        AND (SELECT COUNT(*) FROM macs WHERE device_id = d.id) = 1
                        AND NOT EXISTS (SELECT 1 FROM addresses WHERE device_id = d.id)
                        AND NOT EXISTS (SELECT 1 FROM service_checks WHERE device_id = d.id)
                        AND NOT EXISTS (SELECT 1 FROM config_backups WHERE device_id = d.id)
                     FROM devices d WHERE d.id = ?1",
                    [owner],
                    |r| r.get(0),
                )
                .optional()?
                .unwrap_or(false);
            if copy {
                crate::merge::merge_into(tx, remote, owner)?;
            }
        }
        _ => {}
    }
    attach_mac(tx, remote, mac, now)
}

/// Record the name a neighbour advertises on the device it resolved to (when
/// the device does not name itself over SNMP), and fold in the devices an
/// earlier poll made from that name alone: no MAC, no address, no user
/// settings.
fn name_neighbour(tx: &Transaction, remote: i64, name: &str) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE devices SET sys_name = COALESCE(sys_name, ?2) WHERE id = ?1 AND snmp = 0",
        params![remote, name],
    )?;
    let copies: Vec<i64> = tx
        .prepare_cached(
            "SELECT d.id FROM devices d
             WHERE d.id <> ?1 AND d.snmp = 0 AND d.kind_locked = 0 AND lower(d.sys_name) = lower(?2)
               AND d.notes IS NULL AND d.site IS NULL AND d.tags IS NULL
               AND NOT EXISTS (SELECT 1 FROM macs WHERE device_id = d.id)
               AND NOT EXISTS (SELECT 1 FROM addresses WHERE device_id = d.id)
               AND NOT EXISTS (SELECT 1 FROM service_checks WHERE device_id = d.id)
               AND NOT EXISTS (SELECT 1 FROM config_backups WHERE device_id = d.id)",
        )?
        .query_map(params![remote, name], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for copy in copies {
        crate::merge::merge_into(tx, remote, copy)?;
    }
    Ok(())
}

/// Delete the devices that nameless LLDP/CDP entries left behind on this
/// device's ports: nothing identifies them (no MAC, address or name, no
/// user settings, not an SNMP agent) and every neighbour link they have is
/// on a port where a newer neighbour link leads to another device.
fn forget_superseded_neighbours(tx: &Transaction, device: i64) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM devices WHERE id IN (
            SELECT d.id FROM devices d
            WHERE d.snmp = 0 AND d.kind_locked = 0 AND d.label IS NULL AND d.sys_name IS NULL
              AND d.hostname IS NULL AND d.notes IS NULL AND d.site IS NULL AND d.tags IS NULL
              AND NOT EXISTS (SELECT 1 FROM macs WHERE device_id = d.id)
              AND NOT EXISTS (SELECT 1 FROM addresses WHERE device_id = d.id)
              AND NOT EXISTS (SELECT 1 FROM service_checks WHERE device_id = d.id)
              AND NOT EXISTS (SELECT 1 FROM config_backups WHERE device_id = d.id)
              AND EXISTS (SELECT 1 FROM links l WHERE l.b_device = d.id AND l.a_device = ?1
                    AND l.kind IN ('lldp', 'cdp'))
              AND NOT EXISTS (SELECT 1 FROM links l WHERE (l.a_device = d.id OR l.b_device = d.id)
                    AND NOT (l.b_device = d.id AND l.kind IN ('lldp', 'cdp') AND EXISTS (
                        SELECT 1 FROM links o WHERE o.a_device = l.a_device AND o.a_port = l.a_port
                            AND o.kind IN ('lldp', 'cdp') AND o.b_device <> d.id
                            AND o.last_seen > l.last_seen))))",
        [device],
    )?;
    Ok(())
}

/// One event per newly seen device (capped), or a single summary for the
/// very first inventory so a fresh install is not flooded.
pub(crate) fn new_device_events(
    tx: &Transaction,
    before: i64,
    max_id: i64,
    now: i64,
) -> rusqlite::Result<()> {
    use crate::monitor::{Severity, emit};
    const MAX_INDIVIDUAL: usize = 25;
    // (id, name, ip, vendor, kind)
    type NewDevice = (i64, String, Option<String>, Option<String>, String);
    let new: Vec<NewDevice> = tx
        .prepare_cached(
            "SELECT id, COALESCE(label, sys_name, hostname, primary_ip, primary_mac, 'device ' || id),
                primary_ip, vendor, kind FROM devices WHERE id > ?1 ORDER BY id",
        )?
        .query_map([max_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?
        .collect::<rusqlite::Result<_>>()?;
    if new.is_empty() {
        return Ok(());
    }
    if before == 0 {
        return emit(
            tx,
            now,
            "inventory",
            Severity::Info,
            None,
            &format!("Initial inventory: {} devices", new.len()),
            "Discovery found the network for the first time. New devices will be reported individually from now on.",
        );
    }
    for (id, name, ip, vendor, kind) in new.iter().take(MAX_INDIVIDUAL) {
        let detail = [
            ip.clone(),
            vendor.clone(),
            (kind != "unknown").then(|| kind.replace('_', " ")),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(", ");
        let message = if detail.is_empty() {
            format!("{name} appeared on the network.")
        } else {
            format!("{name} ({detail}) appeared on the network.")
        };
        emit(
            tx,
            now,
            "new_device",
            Severity::Warning,
            Some(*id),
            &format!("New device: {name}"),
            &message,
        )?;
    }
    if new.len() > MAX_INDIVIDUAL {
        emit(
            tx,
            now,
            "new_device",
            Severity::Warning,
            None,
            &format!("{} more new devices", new.len() - MAX_INDIVIDUAL),
            "See the Devices page, sorted by first seen.",
        )?;
    }
    Ok(())
}

pub(crate) fn interfaces(
    tx: &Transaction,
    device: i64,
    ifaces: &[InterfaceFacts],
    now: i64,
    util_pct: u64,
) -> rusqlite::Result<()> {
    for i in ifaces {
        // (in_octets, out_octets, updated_ms, oper_up, in_errors, out_errors)
        type Previous = (
            Option<i64>,
            Option<i64>,
            i64,
            Option<bool>,
            Option<i64>,
            Option<i64>,
        );
        let prev: Option<Previous> = tx
            .query_row(
                "SELECT in_octets, out_octets, updated_ms, oper_up, in_errors, out_errors FROM interfaces
                 WHERE device_id = ?1 AND if_index = ?2",
                params![device, i.index],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()?;
        if let Some((_, _, _, Some(was_up), _, _)) = prev
            && let Some(up) = i.oper_up
            && was_up != up
            && crate::monitor::is_monitored(tx, device)?
        {
            use crate::monitor::{Severity, device_name, emit};
            let dev = device_name(tx, device)?;
            let port = if i.alias.is_empty() {
                i.name.clone()
            } else {
                format!("{} ({})", i.name, i.alias)
            };
            if up {
                emit(
                    tx,
                    now,
                    "interface_up",
                    Severity::Info,
                    Some(device),
                    &format!("{port} on {dev} is up"),
                    "Interface operational status changed to up.",
                )?;
            } else {
                emit(
                    tx,
                    now,
                    "interface_down",
                    Severity::Warning,
                    Some(device),
                    &format!("{port} on {dev} went down"),
                    "Interface operational status changed to down.",
                )?;
            }
        }
        let rate = |old: Option<i64>, new: Option<u64>, then: i64| -> Option<i64> {
            let (old, new) = (old?, opt_i64(new)?);
            let secs = (now - then) as f64 / 1000.0;
            (new >= old && secs >= 1.0).then(|| (((new - old) as f64 * 8.0) / secs) as i64)
        };
        let (in_bps, out_bps) = match prev {
            Some((pi, po, then, ..)) => (rate(pi, i.in_octets, then), rate(po, i.out_octets, then)),
            None => (None, None),
        };
        // Errors per minute since the previous sample (in + out); a counter
        // that went backwards (reset) gives none.
        let errors_per_min = prev.and_then(|(_, _, then, _, pie, poe)| {
            let mins = (now - then) as f64 / 60_000.0;
            let delta = |old: Option<i64>, new: Option<u64>| -> Option<i64> {
                let (old, new) = (old?, opt_i64(new)?);
                (new >= old).then_some(new - old)
            };
            let d = match (delta(pie, i.in_errors), delta(poe, i.out_errors)) {
                (None, None) => return None,
                (a, b) => a.unwrap_or(0) + b.unwrap_or(0),
            };
            (mins >= 1.0 / 60.0).then_some(d as f64 / mins)
        });
        tx.execute(
            "INSERT INTO interfaces(device_id, if_index, name, descr, alias, mac, speed_bps, oper_up,
                in_octets, out_octets, in_bps, out_bps, updated_ms, admin_up, in_errors, out_errors,
                errors_per_min, vlan, trunk, poe)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)
             ON CONFLICT(device_id, if_index) DO UPDATE SET name = excluded.name, descr = excluded.descr,
                alias = excluded.alias, mac = excluded.mac, speed_bps = excluded.speed_bps,
                oper_up = excluded.oper_up, in_octets = excluded.in_octets, out_octets = excluded.out_octets,
                in_bps = excluded.in_bps, out_bps = excluded.out_bps, updated_ms = excluded.updated_ms,
                admin_up = COALESCE(excluded.admin_up, admin_up),
                in_errors = excluded.in_errors, out_errors = excluded.out_errors,
                errors_per_min = excluded.errors_per_min,
                -- VLAN, trunk and PoE come from discovery, not counter polls.
                vlan = COALESCE(excluded.vlan, vlan), trunk = COALESCE(excluded.trunk, trunk),
                poe = COALESCE(excluded.poe, poe)",
            params![
                device,
                i.index,
                i.name,
                i.descr,
                i.alias,
                i.mac.map(|m| m.to_string()),
                opt_i64(i.speed_bps),
                i.oper_up,
                opt_i64(i.in_octets),
                opt_i64(i.out_octets),
                in_bps,
                out_bps,
                now,
                i.admin_up,
                opt_i64(i.in_errors),
                opt_i64(i.out_errors),
                errors_per_min,
                i.vlan,
                i.trunk,
                i.poe
            ],
        )?;
        check_utilization(
            tx,
            device,
            i64::from(i.index),
            in_bps,
            out_bps,
            opt_i64(i.speed_bps),
            util_pct,
            now,
        )?;
    }
    Ok(())
}

/// Raise `interface_high` when an interface reaches `util_pct` of its speed,
/// and `interface_normal` once it falls 10 points below (hysteresis).
#[allow(clippy::too_many_arguments)]
fn check_utilization(
    tx: &Transaction,
    device: i64,
    if_index: i64,
    in_bps: Option<i64>,
    out_bps: Option<i64>,
    speed: Option<i64>,
    util_pct: u64,
    now: i64,
) -> rusqlite::Result<()> {
    let (Some(speed), true) = (speed.filter(|&s| s > 0), util_pct > 0) else {
        return Ok(());
    };
    let Some(peak) = in_bps.into_iter().chain(out_bps).max() else {
        return Ok(());
    };
    let pct = peak as f64 / speed as f64 * 100.0;
    let high: bool = tx.query_row(
        "SELECT high_util FROM interfaces WHERE device_id = ?1 AND if_index = ?2",
        params![device, if_index],
        |r| r.get(0),
    )?;
    let threshold = util_pct as f64;
    let (now_high, changed) = if !high && pct >= threshold {
        (true, true)
    } else if high && pct < threshold - 10.0 {
        (false, true)
    } else {
        (high, false)
    };
    if !changed || !crate::monitor::is_monitored(tx, device)? {
        if changed {
            tx.execute(
                "UPDATE interfaces SET high_util = ?3 WHERE device_id = ?1 AND if_index = ?2",
                params![device, if_index, now_high],
            )?;
        }
        return Ok(());
    }
    tx.execute(
        "UPDATE interfaces SET high_util = ?3 WHERE device_id = ?1 AND if_index = ?2",
        params![device, if_index, now_high],
    )?;
    let name: String = tx.query_row(
        "SELECT CASE WHEN alias <> '' THEN name || ' (' || alias || ')' ELSE name END FROM interfaces WHERE device_id = ?1 AND if_index = ?2",
        params![device, if_index],
        |r| r.get(0),
    )?;
    let dev = crate::monitor::device_name(tx, device)?;
    use crate::monitor::{Severity, emit};
    if now_high {
        emit(
            tx,
            now,
            "interface_high",
            Severity::Warning,
            Some(device),
            &format!("{name} on {dev} at {pct:.0}%"),
            &format!(
                "Utilization reached {pct:.0}% of {} (threshold {util_pct}%).",
                human_bps(speed)
            ),
        )?;
    } else {
        emit(
            tx,
            now,
            "interface_normal",
            Severity::Info,
            Some(device),
            &format!("{name} on {dev} back to {pct:.0}%"),
            "Utilization is below the threshold again.",
        )?;
    }
    Ok(())
}

fn human_bps(bps: i64) -> String {
    let units = ["bit/s", "kbit/s", "Mbit/s", "Gbit/s", "Tbit/s"];
    let mut v = bps as f64;
    let mut i = 0;
    while v >= 1000.0 && i < units.len() - 1 {
        v /= 1000.0;
        i += 1;
    }
    format!("{v:.0} {}", units[i])
}

/// One bounded maintenance step. Returns true while retention or the size
/// budget still has a backlog, so the writer calls again soon. Each step
/// deletes at most `STEP_FLOWS` raw flows and a few rollup buckets, keeping
/// the writer's pause short.
///
/// After a write failed because the disk (or the database) was full, `full`
/// first frees room: one step of the oldest raw flows (rollups stay, so
/// charts and top lists keep their history) and a truncating WAL
/// checkpoint.
pub(crate) fn maintenance(
    conn: &Connection,
    config: &StoreConfig,
    counters: &Counters,
    housekeeping: bool,
    optimize: bool,
    full: bool,
) -> rusqlite::Result<bool> {
    const STEP_FLOWS: i64 = 50_000;
    const STEP_BUCKETS: i64 = 5;
    if full {
        let n = conn.execute(
            "DELETE FROM flows WHERE id IN (SELECT id FROM flows ORDER BY id LIMIT ?1)",
            [STEP_FLOWS],
        )?;
        counters.pruned_flows.fetch_add(n as u64, Ordering::Relaxed);
        counters.full_prunes.fetch_add(1, Ordering::Relaxed);
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
    }
    let now = now_ms();
    let raw_cut = now - config.raw_retention.as_millis() as i64;
    let agg_cut = now - config.aggregate_retention.as_millis() as i64;
    let mut backlog = false;

    let n = conn.execute(
        "DELETE FROM flows WHERE id IN (SELECT id FROM flows WHERE received_ms < ?1 ORDER BY id LIMIT ?2)",
        params![raw_cut, STEP_FLOWS],
    )?;
    counters.pruned_flows.fetch_add(n as u64, Ordering::Relaxed);
    backlog |= n as i64 == STEP_FLOWS;
    // WITHOUT ROWID table: delete whole minute buckets.
    let n = conn.execute(
        "DELETE FROM traffic_minutes WHERE bucket_ms IN
            (SELECT DISTINCT bucket_ms FROM traffic_minutes WHERE bucket_ms < ?1 ORDER BY bucket_ms LIMIT ?2)",
        params![agg_cut, STEP_BUCKETS],
    )?;
    backlog |= n > 0;
    let n = conn.execute(
        "DELETE FROM collector_traffic WHERE bucket_ms IN
            (SELECT DISTINCT bucket_ms FROM collector_traffic WHERE bucket_ms < ?1 ORDER BY bucket_ms LIMIT ?2)",
        params![agg_cut, STEP_BUCKETS * 10],
    )?;
    backlog |= n > 0;

    // Size budget: oldest raw flows first; once none are left, the oldest
    // rollup minutes.
    let pages: i64 = conn.query_row("PRAGMA page_count", [], |r| r.get(0))?;
    let free: i64 = conn.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
    let size: i64 = conn.query_row("PRAGMA page_size", [], |r| r.get(0))?;
    if ((pages - free) * size) as u64 > config.max_db_bytes {
        let n = conn.execute(
            "DELETE FROM flows WHERE id IN (SELECT id FROM flows ORDER BY id LIMIT ?1)",
            [STEP_FLOWS],
        )?;
        counters.pruned_flows.fetch_add(n as u64, Ordering::Relaxed);
        let m = if n == 0 {
            conn.execute(
                "DELETE FROM traffic_minutes WHERE bucket_ms IN
                    (SELECT DISTINCT bucket_ms FROM traffic_minutes ORDER BY bucket_ms LIMIT ?1)",
                [STEP_BUCKETS],
            )?
        } else {
            0
        };
        backlog |= n > 0 || m > 0;
    }

    if housekeeping {
        conn.execute("DELETE FROM events WHERE ts < ?1", [now - 90 * 86_400_000])?;
        crate::logs::prune(conn, now)?;
        conn.execute(
            "DELETE FROM availability WHERE bucket_ms < ?1",
            [now - 90 * 86_400_000],
        )?;
        conn.execute(
            "DELETE FROM service_history WHERE bucket_ms < ?1",
            [now - 90 * 86_400_000],
        )?;
        conn.execute(
            "DELETE FROM links WHERE last_seen < ?1",
            [now - 7 * 86_400_000],
        )?;
        conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);")?;
    }
    if optimize {
        conn.execute_batch("PRAGMA optimize;")?;
    }
    Ok(backlog)
}
