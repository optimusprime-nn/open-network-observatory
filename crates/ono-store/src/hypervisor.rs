//! Hypervisor hosts and their guests, from a management API (Proxmox VE).
//!
//! What the API reports is configuration, not evidence: a host's NIC MACs
//! and configured addresses are that host, and a guest's virtual NIC is on
//! that host, on that bridge. So it
//!
//! - folds devices discovery made for the same host (one per NIC MAC or
//!   address) into one,
//! - hangs every guest off its host with a `vm` link (high confidence) whose
//!   host-side port names the bridge, the NICs behind it and the VLAN tag,
//!   replacing switch-port and MAC-prefix guesses for that guest, and
//! - keeps the bridges and guest details for the device page.
//!
//! Stopped guests are recorded only when ONO already knows them: a VM that
//! has never been on the network is not a device.

use crate::ingest::{attach_address, attach_mac, device_by_mac, names_one_host, set_kind, touch};
use ono_core::inventory::{DeviceKind, Guest, HostBridge, HypervisorHost, ObservationSource};
use rusqlite::{OptionalExtension, Transaction, params};
use std::collections::BTreeSet;

/// How long a guest the API reported keeps its place against MAC-table
/// guesses (switch ports, MAC prefixes) after the API stops answering.
pub(crate) const GUEST_FRESH_MS: i64 = 6 * 3_600_000;

pub(crate) fn ingest(tx: &Transaction, hosts: &[HypervisorHost]) -> rusqlite::Result<()> {
    let (devices_before, max_id_before): (i64, i64) = tx.query_row(
        "SELECT COUNT(*), COALESCE(MAX(id), 0) FROM devices",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    for h in hosts {
        host(tx, h)?;
    }
    crate::ingest::new_device_events(tx, devices_before, max_id_before, crate::now_ms())?;
    Ok(())
}

fn host(tx: &Transaction, h: &HypervisorHost) -> rusqlite::Result<()> {
    let now = h.observed_ms as i64;
    let addresses: Vec<_> = h
        .addresses
        .iter()
        .copied()
        .filter(|a| names_one_host(*a))
        .collect();
    let macs: Vec<_> = h.macs.iter().copied().filter(|m| m.is_unicast()).collect();

    // Every device holding one of the host's MACs or addresses is the host.
    let mut found: BTreeSet<i64> = BTreeSet::new();
    for &m in &macs {
        if let Some(d) = device_by_mac(tx, m)? {
            found.insert(d);
        }
    }
    for a in &addresses {
        if let Some(d) = tx
            .query_row(
                "SELECT device_id FROM addresses WHERE ip = ?1 AND device_id IS NOT NULL",
                [a.to_string()],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
        {
            found.insert(d);
        }
    }
    // Only by name when nothing else matches: names repeat more easily.
    if found.is_empty()
        && let Some(d) = tx
            .query_row(
                "SELECT id FROM devices WHERE lower(hostname) = lower(?1) OR lower(sys_name) = lower(?1)
                    OR lower(hostname) LIKE lower(?1) || '.%' OR lower(sys_name) LIKE lower(?1) || '.%'
                 ORDER BY snmp DESC, id LIMIT 1",
                [&h.name],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
    {
        found.insert(d);
    }
    let device = match keeper(tx, &found)? {
        Some(d) => d,
        None => {
            tx.execute(
                "INSERT INTO devices(primary_ip, primary_mac, first_seen, last_seen) VALUES (?1, ?2, ?3, ?3)",
                params![
                    addresses.first().map(|a| a.to_string()),
                    macs.first().map(|m| m.to_string()),
                    now
                ],
            )?;
            tx.last_insert_rowid()
        }
    };
    for &other in found.iter().filter(|&&d| d != device) {
        if mergeable(tx, device, other)? {
            crate::merge::merge_into(tx, device, other)?;
        }
    }
    for &m in &macs {
        attach_mac(tx, device, m, now)?;
    }
    for &a in &addresses {
        attach_address(
            tx,
            device,
            a,
            None,
            None,
            ObservationSource::Hypervisor,
            now,
        )?;
    }
    tx.execute(
        "UPDATE devices SET hostname = COALESCE(hostname, ?2), last_seen = MAX(last_seen, ?3),
            primary_ip = COALESCE(primary_ip, ?4)
         WHERE id = ?1",
        params![
            device,
            h.name,
            now,
            addresses.first().map(|a| a.to_string())
        ],
    )?;
    set_kind(tx, device, DeviceKind::Server, true)?;
    bridges(tx, device, &h.bridges, now)?;

    let mut seen = BTreeSet::new();
    for g in &h.guests {
        if let Some(d) = guest(tx, device, h, g, now)? {
            seen.insert(d);
        }
    }
    // Guests that left this host (deleted, or moved and reported under the
    // new host in this same batch already) lose their place here.
    let gone: Vec<i64> = tx
        .prepare_cached("SELECT device_id FROM guests WHERE host_device_id = ?1")?
        .query_map([device], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<i64>>>()?
        .into_iter()
        .filter(|g| !seen.contains(g))
        .collect();
    for g in gone {
        tx.execute(
            "DELETE FROM links WHERE kind = 'vm' AND a_device = ?1 AND b_device = ?2",
            params![device, g],
        )?;
        tx.execute("DELETE FROM guests WHERE device_id = ?1", [g])?;
        tx.execute("DELETE FROM guest_nics WHERE device_id = ?1", [g])?;
    }
    Ok(())
}

/// The device to keep among those that are one host: one that answers SNMP,
/// else the oldest.
fn keeper(tx: &Transaction, found: &BTreeSet<i64>) -> rusqlite::Result<Option<i64>> {
    let mut best: Option<(bool, i64)> = None;
    for &d in found {
        let snmp: bool = tx.query_row("SELECT snmp = 1 FROM devices WHERE id = ?1", [d], |r| {
            r.get(0)
        })?;
        best = match best {
            Some((bs, bd)) if bs && !snmp => Some((bs, bd)),
            Some((bs, bd)) if bs == snmp && bd < d => Some((bs, bd)),
            _ => Some((snmp, d)),
        };
    }
    Ok(best.map(|(_, d)| d))
}

/// Two SNMP agents are two devices whatever an API says; anything else that
/// holds the host's MAC or address is a copy of the host.
fn mergeable(tx: &Transaction, keep: i64, other: i64) -> rusqlite::Result<bool> {
    let both: i64 = tx.query_row(
        "SELECT COUNT(*) FROM devices WHERE id IN (?1, ?2) AND snmp = 1",
        params![keep, other],
        |r| r.get(0),
    )?;
    Ok(both < 2)
}

fn bridges(tx: &Transaction, device: i64, list: &[HostBridge], now: i64) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM host_bridges WHERE device_id = ?1", [device])?;
    for b in list {
        let addrs: Vec<String> = b.addresses.iter().map(|a| a.to_string()).collect();
        tx.execute(
            "INSERT OR REPLACE INTO host_bridges(device_id, bridge, ports, addresses, vlan_aware, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![device, b.name, b.ports.join(" "), addrs.join(" "), b.vlan_aware, now],
        )?;
    }
    Ok(())
}

/// The host-side end of a guest NIC's link: `vmbr0 (enp59s0) VLAN 20`.
pub(crate) fn host_port(bridge: Option<&str>, uplinks: &[String], vlan: Option<u16>) -> String {
    let mut s = bridge.unwrap_or("").to_string();
    if !uplinks.is_empty() {
        s.push_str(&format!(" ({})", uplinks.join(", ")));
    }
    if let Some(v) = vlan {
        s.push_str(&format!(" VLAN {v}"));
    }
    s.trim().to_string()
}

fn guest(
    tx: &Transaction,
    host: i64,
    h: &HypervisorHost,
    g: &Guest,
    now: i64,
) -> rusqlite::Result<Option<i64>> {
    let nics: Vec<_> = g.nics.iter().filter(|n| n.mac.is_unicast()).collect();
    if nics.is_empty() {
        return Ok(None);
    }
    // The guest is whichever device holds one of its NICs; several devices
    // holding them (one per NIC, found separately) are one guest.
    let mut found: BTreeSet<i64> = BTreeSet::new();
    for n in &nics {
        if let Some(d) = device_by_mac(tx, n.mac)? {
            found.insert(d);
        }
    }
    found.remove(&host);
    let device = match keeper(tx, &found)? {
        Some(d) => d,
        None if !g.running => return Ok(None),
        None => {
            let first_ip = nics
                .iter()
                .flat_map(|n| n.addresses.iter())
                .find(|a| names_one_host(**a))
                .map(|a| a.to_string());
            tx.execute(
                "INSERT INTO devices(primary_ip, primary_mac, first_seen, last_seen) VALUES (?1, ?2, ?3, ?3)",
                params![first_ip, nics[0].mac.to_string(), now],
            )?;
            tx.last_insert_rowid()
        }
    };
    for &other in found.iter().filter(|&&d| d != device) {
        if mergeable(tx, device, other)? {
            crate::merge::merge_into(tx, device, other)?;
        }
    }
    let name = g.name.as_deref().map(str::trim).filter(|n| !n.is_empty());
    tx.execute(
        "UPDATE devices SET hostname = COALESCE(hostname, ?2) WHERE id = ?1",
        params![device, name],
    )?;
    set_kind(tx, device, DeviceKind::Server, false)?;
    if g.running {
        touch(tx, device, now)?;
    }

    let mut ports: Vec<(String, String)> = Vec::new();
    for n in &nics {
        attach_mac(tx, device, n.mac, now)?;
        if g.running {
            for &a in n.addresses.iter().filter(|a| names_one_host(**a)) {
                attach_address(
                    tx,
                    device,
                    a,
                    Some(n.mac),
                    None,
                    ObservationSource::Hypervisor,
                    now,
                )?;
            }
        }
        let uplinks: Vec<String> = n
            .bridge
            .as_deref()
            .and_then(|b| h.bridges.iter().find(|x| x.name == b))
            .map(|b| b.ports.clone())
            .unwrap_or_default();
        tx.execute(
            "INSERT OR REPLACE INTO guest_nics(mac, device_id, nic, bridge, uplinks, vlan, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                n.mac.to_string(),
                device,
                n.name,
                n.bridge,
                uplinks.join(" "),
                n.vlan,
                now
            ],
        )?;
        ports.push((
            host_port(n.bridge.as_deref(), &uplinks, n.vlan),
            n.name.clone(),
        ));
    }
    tx.execute(
        "DELETE FROM guest_nics WHERE device_id = ?1 AND last_seen < ?2",
        params![device, now],
    )?;
    tx.execute(
        "INSERT INTO guests(device_id, host_device_id, platform, cluster, node, guest_id, guest_type,
            name, running, first_seen, last_seen)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)
         ON CONFLICT(device_id) DO UPDATE SET host_device_id = excluded.host_device_id,
            platform = excluded.platform, cluster = excluded.cluster, node = excluded.node,
            guest_id = excluded.guest_id, guest_type = excluded.guest_type, name = excluded.name,
            running = excluded.running, last_seen = excluded.last_seen",
        params![
            device,
            host,
            h.platform,
            h.cluster,
            h.name,
            g.id,
            g.guest_type.as_str(),
            name,
            g.running,
            now
        ],
    )?;

    // The guest is on its host and nowhere else: no switch port, no other
    // host, and only the bridges it uses now.
    tx.execute(
        "DELETE FROM links WHERE b_device = ?1 AND (kind = 'fdb' OR (kind = 'vm' AND a_device <> ?2))",
        params![device, host],
    )?;
    let existing: Vec<(i64, String, String)> = tx
        .prepare_cached("SELECT id, a_port, b_port FROM links WHERE kind = 'vm' AND a_device = ?1 AND b_device = ?2")?
        .query_map(params![host, device], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for (id, a, b) in existing {
        if !ports.iter().any(|(pa, pb)| *pa == a && *pb == b) {
            tx.execute("DELETE FROM links WHERE id = ?1", [id])?;
        }
    }
    for (a_port, b_port) in ports {
        tx.execute(
            "INSERT INTO links(a_device, a_port, b_device, b_port, kind, confidence, first_seen, last_seen)
             VALUES (?1, ?2, ?3, ?4, 'vm', 'high', ?5, ?5)
             ON CONFLICT(a_device, a_port, b_device, b_port, kind)
             DO UPDATE SET last_seen = excluded.last_seen, confidence = 'high'",
            params![host, a_port, device, b_port, now],
        )?;
    }
    Ok(Some(device))
}

/// Whether the API placed this device as a guest recently: MAC-table
/// guesses (switch ports, a hypervisor-looking port) leave it alone.
pub(crate) fn placed_by_api(tx: &Transaction, device: i64, now: i64) -> rusqlite::Result<bool> {
    tx.prepare_cached("SELECT 1 FROM guests WHERE device_id = ?1 AND last_seen >= ?2")?
        .exists(params![device, now - GUEST_FRESH_MS])
}
