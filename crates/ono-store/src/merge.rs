//! Folding together the devices a phone or laptop leaves behind when it uses
//! a randomized (locally administered) MAC address.
//!
//! Android, iOS and Windows pick a random MAC per network, and some pick a new
//! one now and then. Each new MAC first looks like a new device, so one phone
//! shows up several times. Two such devices are the same one when every MAC
//! either has is randomized, neither answers SNMP, and
//!
//! - they have the same DNS name, or
//! - one of them took over an address the other held within the last day (a
//!   DHCP server hands a returning client its address back, so a new random
//!   MAC on a random MAC's recent address is the same client).
//!
//! A device with a factory (globally unique) MAC is never merged: a different
//! MAC on its old address is a different device.

use ono_core::inventory::Mac;
use rusqlite::{Transaction, params};
use std::collections::{BTreeMap, HashMap};

/// How recently an address must have moved from one randomized-MAC device to
/// another for the two to count as one.
const ADDRESS_MOVE_WINDOW_MS: i64 = 86_400_000;

/// Merge the duplicates described in the module comment. The oldest device
/// of each group is kept (its id, name and user settings stay), and takes the
/// others' addresses, MACs, links and history. Returns how many devices were
/// folded away.
pub(crate) fn merge_randomized_duplicates(tx: &Transaction) -> rusqlite::Result<usize> {
    // Devices that are candidates: not SNMP agents, with at least one MAC,
    // and only randomized ones.
    let mut all_local: BTreeMap<i64, bool> = BTreeMap::new();
    {
        let mut q = tx.prepare_cached(
            "SELECT m.device_id, m.mac FROM macs m JOIN devices d ON d.id = m.device_id
             WHERE d.snmp = 0",
        )?;
        let rows = q.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (device, mac) = row?;
            let local = mac.parse::<Mac>().is_ok_and(|m| m.is_local());
            all_local
                .entry(device)
                .and_modify(|all| *all &= local)
                .or_insert(local);
        }
    }
    let candidates: Vec<i64> = all_local
        .into_iter()
        .filter_map(|(id, local)| local.then_some(id))
        .collect();
    if candidates.len() < 2 {
        return Ok(0);
    }

    let index: HashMap<i64, usize> = candidates
        .iter()
        .enumerate()
        .map(|(i, &id)| (id, i))
        .collect();
    let mut parent: Vec<usize> = (0..candidates.len()).collect();
    fn find(parent: &mut [usize], mut i: usize) -> usize {
        while parent[i] != i {
            parent[i] = parent[parent[i]];
            i = parent[i];
        }
        i
    }
    let mut union = |a: usize, b: usize| {
        let (ra, rb) = (find(&mut parent, a), find(&mut parent, b));
        if ra != rb {
            parent[ra.max(rb)] = ra.min(rb);
        }
    };

    let mut by_name: HashMap<String, usize> = HashMap::new();
    let mut name_q = tx.prepare_cached("SELECT hostname FROM devices WHERE id = ?1")?;
    // Earlier holders of this device's addresses, moved away recently.
    let mut moved_q = tx.prepare_cached(
        "SELECT DISTINCT h.device_id FROM addresses a JOIN address_history h ON h.ip = a.ip
         WHERE a.device_id = ?1 AND h.device_id IS NOT NULL AND h.device_id <> ?1
            AND h.last_seen >= ?2",
    )?;
    let since = crate::now_ms() - ADDRESS_MOVE_WINDOW_MS;
    for (i, &id) in candidates.iter().enumerate() {
        let hostname: Option<String> = name_q.query_row([id], |r| r.get(0))?;
        if let Some(name) = hostname.map(|h| h.trim().to_ascii_lowercase())
            && !name.is_empty()
        {
            match by_name.get(&name) {
                Some(&j) => union(i, j),
                None => {
                    by_name.insert(name, i);
                }
            }
        }
        let earlier: Vec<i64> = moved_q
            .query_map(params![id, since], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        for e in earlier {
            if let Some(&j) = index.get(&e) {
                union(i, j);
            }
        }
    }
    drop(name_q);
    drop(moved_q);

    let mut groups: BTreeMap<usize, Vec<i64>> = BTreeMap::new();
    for (i, &id) in candidates.iter().enumerate() {
        let root = find(&mut parent, i);
        groups.entry(root).or_default().push(id);
    }
    let mut merged = 0;
    for members in groups.values().filter(|m| m.len() > 1) {
        // Candidates are in id order, so the first member is the oldest.
        let keep = members[0];
        for &donor in &members[1..] {
            merge_into(tx, keep, donor)?;
            merged += 1;
        }
    }
    Ok(merged)
}

/// Move everything of `donor` to `keep` and delete `donor`.
pub(crate) fn merge_into(tx: &Transaction, keep: i64, donor: i64) -> rusqlite::Result<()> {
    // Settings the user made on either device survive (the kept device's win),
    // and the most recently seen one's address and state describe it now.
    tx.execute(
        "UPDATE devices SET
            label = COALESCE(devices.label, d.label),
            notes = COALESCE(devices.notes, d.notes),
            site = COALESCE(devices.site, d.site),
            tags = COALESCE(devices.tags, d.tags),
            monitored = COALESCE(devices.monitored, d.monitored),
            muted_until = MAX(COALESCE(devices.muted_until, 0), COALESCE(d.muted_until, 0)),
            hostname = COALESCE(devices.hostname, d.hostname),
            vendor = COALESCE(devices.vendor, d.vendor),
            os = COALESCE(devices.os, d.os),
            model = COALESCE(devices.model, d.model),
            kind = CASE
                WHEN devices.kind_locked = 0 AND d.kind_locked = 1 THEN d.kind
                WHEN devices.kind_locked = 0 AND devices.kind = 'unknown' THEN d.kind
                ELSE devices.kind END,
            kind_locked = MAX(devices.kind_locked, d.kind_locked),
            first_seen = MIN(devices.first_seen, d.first_seen),
            primary_ip = CASE WHEN d.last_seen > devices.last_seen
                THEN COALESCE(d.primary_ip, devices.primary_ip) ELSE devices.primary_ip END,
            primary_mac = CASE WHEN d.last_seen > devices.last_seen
                THEN COALESCE(d.primary_mac, devices.primary_mac) ELSE devices.primary_mac END,
            state = CASE WHEN d.last_seen > devices.last_seen THEN d.state ELSE devices.state END,
            state_since = CASE WHEN d.last_seen > devices.last_seen
                THEN d.state_since ELSE devices.state_since END,
            fail_count = CASE WHEN d.last_seen > devices.last_seen
                THEN d.fail_count ELSE devices.fail_count END,
            last_rtt_ms = CASE WHEN d.last_seen > devices.last_seen
                THEN d.last_rtt_ms ELSE devices.last_rtt_ms END,
            last_check_ms = CASE WHEN d.last_seen > devices.last_seen
                THEN d.last_check_ms ELSE devices.last_check_ms END,
            last_seen = MAX(devices.last_seen, d.last_seen)
         FROM (SELECT * FROM devices WHERE id = ?2) AS d
         WHERE devices.id = ?1",
        params![keep, donor],
    )?;
    tx.execute(
        "UPDATE devices SET muted_until = NULL WHERE id = ?1 AND muted_until = 0",
        [keep],
    )?;
    for sql in [
        "UPDATE macs SET device_id = ?1 WHERE device_id = ?2",
        "UPDATE addresses SET device_id = ?1 WHERE device_id = ?2",
        "UPDATE address_history SET device_id = ?1 WHERE device_id = ?2",
        "UPDATE events SET device_id = ?1 WHERE device_id = ?2",
        "UPDATE syslog SET device_id = ?1 WHERE device_id = ?2",
        "UPDATE service_checks SET device_id = ?1 WHERE device_id = ?2",
        "UPDATE config_backups SET device_id = ?1 WHERE device_id = ?2",
        "UPDATE guests SET host_device_id = ?1 WHERE host_device_id = ?2",
        "UPDATE guest_nics SET device_id = ?1 WHERE device_id = ?2",
        // Rows keyed by the device: the kept device's own row wins.
        "UPDATE OR IGNORE services SET device_id = ?1 WHERE device_id = ?2",
        "UPDATE OR IGNORE interfaces SET device_id = ?1 WHERE device_id = ?2",
        "UPDATE OR IGNORE availability SET device_id = ?1 WHERE device_id = ?2",
        "UPDATE OR IGNORE guests SET device_id = ?1 WHERE device_id = ?2",
        "UPDATE OR IGNORE host_bridges SET device_id = ?1 WHERE device_id = ?2",
        "UPDATE OR IGNORE links SET a_device = ?1 WHERE a_device = ?2",
        "UPDATE OR IGNORE links SET b_device = ?1 WHERE b_device = ?2",
    ] {
        tx.execute(sql, params![keep, donor])?;
    }
    for sql in [
        "DELETE FROM services WHERE device_id = ?1",
        "DELETE FROM interfaces WHERE device_id = ?1",
        "DELETE FROM availability WHERE device_id = ?1",
        "DELETE FROM links WHERE a_device = ?1 OR b_device = ?1",
        "DELETE FROM devices WHERE id = ?1",
    ] {
        tx.execute(sql, [donor])?;
    }
    tx.execute("DELETE FROM links WHERE a_device = b_device", [])?;
    Ok(())
}

/// Point a device's primary address at one it still holds (IPv4 first, then
/// the most recently seen), or clear it. Called when an address moves to
/// another device: the old holder must not keep showing it as its own.
pub(crate) fn repoint_primary_ip(tx: &Transaction, device: i64) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE devices SET primary_ip = (SELECT a.ip FROM addresses a WHERE a.device_id = devices.id
                ORDER BY a.family, a.last_seen DESC LIMIT 1)
         WHERE id = ?1 AND (primary_ip IS NULL OR NOT EXISTS
            (SELECT 1 FROM addresses a WHERE a.ip = devices.primary_ip AND a.device_id = devices.id))",
        [device],
    )?;
    Ok(())
}

/// Devices left behind when their only address moved on, with nothing else
/// to them: no MAC, no address, no name, no SNMP, nothing the user set. They
/// were only ever that address (an LLDP neighbour known by its management
/// address, an imported row), so they are folded into the device that holds
/// it now. Then every device still naming an address it lost gets one it
/// holds, or none (it is then shown by its MAC). Returns how many devices
/// were folded away.
pub(crate) fn fold_address_shells(tx: &Transaction) -> rusqlite::Result<usize> {
    let pairs: Vec<(i64, i64)> = tx
        .prepare_cached(
            "SELECT a.device_id, d.id FROM devices d JOIN addresses a ON a.ip = d.primary_ip
             WHERE a.device_id IS NOT NULL AND a.device_id <> d.id
                AND d.snmp = 0 AND d.kind_locked = 0
                AND d.label IS NULL AND d.notes IS NULL AND d.site IS NULL AND d.tags IS NULL
                AND d.sys_name IS NULL AND d.hostname IS NULL
                AND NOT EXISTS (SELECT 1 FROM macs m WHERE m.device_id = d.id)
                AND NOT EXISTS (SELECT 1 FROM addresses x WHERE x.device_id = d.id)
                AND NOT EXISTS (SELECT 1 FROM guests g WHERE g.device_id = d.id)
             ORDER BY d.id",
        )?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for &(keep, shell) in &pairs {
        merge_into(tx, keep, shell)?;
    }
    tx.execute(
        "UPDATE devices SET primary_ip = (SELECT a.ip FROM addresses a WHERE a.device_id = devices.id
                ORDER BY a.family, a.last_seen DESC LIMIT 1)
         WHERE primary_ip IS NOT NULL AND NOT EXISTS
            (SELECT 1 FROM addresses a WHERE a.ip = devices.primary_ip AND a.device_id = devices.id)",
        [],
    )?;
    Ok(pairs.len())
}
