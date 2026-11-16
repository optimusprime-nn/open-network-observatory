//! Versioned schema migrations. Each migration is applied once, in order,
//! inside a transaction, and recorded with a checksum so an edited migration
//! is detected instead of silently diverging.

use rusqlite::{Connection, OptionalExtension, params};

pub(crate) const MIGRATIONS: &[(i64, &str)] = &[
    (
        1,
        r#"
CREATE TABLE exporters(
    id INTEGER PRIMARY KEY,
    ip TEXT NOT NULL,
    source_id INTEGER NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    packets INTEGER NOT NULL DEFAULT 0,
    flows INTEGER NOT NULL DEFAULT 0,
    rejected INTEGER NOT NULL DEFAULT 0,
    seq_gaps INTEGER NOT NULL DEFAULT 0,
    seq_missing INTEGER NOT NULL DEFAULT 0,
    restarts INTEGER NOT NULL DEFAULT 0,
    unknown_template_flowsets INTEGER NOT NULL DEFAULT 0,
    sampling_interval INTEGER,
    UNIQUE(ip, source_id)
);
CREATE TABLE devices(
    id INTEGER PRIMARY KEY,
    label TEXT,
    kind TEXT NOT NULL DEFAULT 'unknown',
    kind_locked INTEGER NOT NULL DEFAULT 0,
    vendor TEXT,
    hostname TEXT,
    primary_ip TEXT,
    primary_mac TEXT,
    sys_name TEXT,
    sys_descr TEXT,
    sys_object_id TEXT,
    location TEXT,
    contact TEXT,
    uptime_s INTEGER,
    notes TEXT,
    snmp INTEGER NOT NULL DEFAULT 0,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL
);
CREATE INDEX devices_sys_name ON devices(sys_name);
CREATE TABLE addresses(
    ip TEXT PRIMARY KEY,
    device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    family INTEGER NOT NULL,
    mac TEXT,
    hostname TEXT,
    source TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL
);
CREATE INDEX addresses_device ON addresses(device_id);
CREATE TABLE address_history(
    ip TEXT NOT NULL,
    device_id INTEGER,
    mac TEXT,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL
);
CREATE INDEX address_history_ip ON address_history(ip);
CREATE TABLE macs(
    mac TEXT PRIMARY KEY,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL
);
CREATE INDEX macs_device ON macs(device_id);
CREATE TABLE services(
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    transport TEXT NOT NULL,
    port INTEGER NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    PRIMARY KEY(device_id, transport, port)
) WITHOUT ROWID;
CREATE TABLE interfaces(
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    if_index INTEGER NOT NULL,
    name TEXT NOT NULL,
    descr TEXT NOT NULL,
    alias TEXT NOT NULL,
    mac TEXT,
    speed_bps INTEGER,
    oper_up INTEGER,
    in_octets INTEGER,
    out_octets INTEGER,
    in_bps INTEGER,
    out_bps INTEGER,
    updated_ms INTEGER NOT NULL,
    PRIMARY KEY(device_id, if_index)
) WITHOUT ROWID;
CREATE TABLE links(
    id INTEGER PRIMARY KEY,
    a_device INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    a_port TEXT NOT NULL DEFAULT '',
    b_device INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    b_port TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL,
    confidence TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    UNIQUE(a_device, a_port, b_device, b_port, kind)
);
CREATE INDEX links_b ON links(b_device);
CREATE TABLE flows(
    id INTEGER PRIMARY KEY,
    received_ms INTEGER NOT NULL,
    exporter_id INTEGER NOT NULL REFERENCES exporters(id),
    src TEXT,
    dst TEXT,
    src_port INTEGER,
    dst_port INTEGER,
    protocol INTEGER,
    bytes INTEGER,
    packets INTEGER,
    tcp_flags INTEGER,
    input_if INTEGER,
    output_if INTEGER,
    start_ms INTEGER,
    end_ms INTEGER,
    sampling_interval INTEGER
);
CREATE INDEX flows_received ON flows(received_ms);
CREATE INDEX flows_src ON flows(src, received_ms);
CREATE INDEX flows_dst ON flows(dst, received_ms);
CREATE TABLE traffic_minutes(
    bucket_ms INTEGER NOT NULL,
    exporter_id INTEGER NOT NULL,
    src TEXT NOT NULL,
    dst TEXT NOT NULL,
    protocol INTEGER NOT NULL,
    service_port INTEGER NOT NULL,
    bytes INTEGER NOT NULL,
    packets INTEGER NOT NULL,
    flows INTEGER NOT NULL,
    PRIMARY KEY(bucket_ms, exporter_id, src, dst, protocol, service_port)
) WITHOUT ROWID;
CREATE INDEX traffic_src ON traffic_minutes(src, bucket_ms);
CREATE INDEX traffic_dst ON traffic_minutes(dst, bucket_ms);
CREATE TABLE discovery_runs(
    id INTEGER PRIMARY KEY,
    started_ms INTEGER NOT NULL,
    finished_ms INTEGER,
    networks TEXT NOT NULL,
    hosts_probed INTEGER NOT NULL DEFAULT 0,
    hosts_found INTEGER NOT NULL DEFAULT 0,
    snmp_devices INTEGER NOT NULL DEFAULT 0,
    error TEXT
);
"#,
    ),
    (
        2,
        r#"
CREATE TABLE events(
    id INTEGER PRIMARY KEY,
    ts INTEGER NOT NULL,
    kind TEXT NOT NULL,
    severity TEXT NOT NULL,
    device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    subject TEXT NOT NULL,
    message TEXT NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0,
    notified INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX events_ts ON events(ts);
CREATE INDEX events_pending ON events(notified, ts);
-- NULL = automatic (infrastructure kinds are monitored), 0/1 = user choice.
ALTER TABLE devices ADD COLUMN monitored INTEGER;
ALTER TABLE devices ADD COLUMN state TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE devices ADD COLUMN state_since INTEGER;
ALTER TABLE devices ADD COLUMN fail_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE devices ADD COLUMN last_rtt_ms INTEGER;
ALTER TABLE devices ADD COLUMN last_check_ms INTEGER;
ALTER TABLE devices ADD COLUMN os TEXT;
ALTER TABLE devices ADD COLUMN model TEXT;
ALTER TABLE exporters ADD COLUMN silent INTEGER NOT NULL DEFAULT 0;
ALTER TABLE exporters ADD COLUMN protocol TEXT;
ALTER TABLE flows ADD COLUMN vlan INTEGER;
CREATE TABLE syslog(
    id INTEGER PRIMARY KEY,
    ts INTEGER NOT NULL,
    source_ip TEXT NOT NULL,
    device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    facility INTEGER,
    severity INTEGER,
    host TEXT,
    app TEXT,
    message TEXT NOT NULL
);
CREATE INDEX syslog_ts ON syslog(ts);
CREATE INDEX syslog_device ON syslog(device_id, ts);
CREATE TABLE availability(
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    bucket_ms INTEGER NOT NULL,
    checks INTEGER NOT NULL,
    ok INTEGER NOT NULL,
    rtt_sum INTEGER NOT NULL,
    PRIMARY KEY(device_id, bucket_ms)
) WITHOUT ROWID;
"#,
    ),
    (
        3,
        r#"
CREATE TABLE users(
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    disabled INTEGER NOT NULL DEFAULT 0,
    created_ms INTEGER NOT NULL,
    last_login_ms INTEGER
);
CREATE TABLE sessions(
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL,
    last_seen_ms INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE api_tokens(
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    prefix TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    last_used_ms INTEGER
);
CREATE TABLE audit_log(
    id INTEGER PRIMARY KEY,
    ts INTEGER NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL,
    source_ip TEXT
);
CREATE INDEX audit_log_ts ON audit_log(ts);
-- Notifications for a device are suppressed until this time (events are still recorded).
ALTER TABLE devices ADD COLUMN muted_until INTEGER;
-- Interface currently at or above the utilization alert threshold.
ALTER TABLE interfaces ADD COLUMN high_util INTEGER NOT NULL DEFAULT 0;
"#,
    ),
    (
        4,
        r#"
-- Operator grouping: one site per device and a tag set stored as ",a,b,".
ALTER TABLE devices ADD COLUMN site TEXT;
ALTER TABLE devices ADD COLUMN tags TEXT;
CREATE INDEX devices_site ON devices(site);
-- Scheduled reports already delivered, so a restart does not resend them.
CREATE TABLE report_runs(
    schedule TEXT NOT NULL,
    slot_ms INTEGER NOT NULL,
    sent_ms INTEGER NOT NULL,
    PRIMARY KEY(schedule, slot_ms)
) WITHOUT ROWID;
"#,
    ),
    (
        5,
        r#"
-- Single sign-on: an identity provider's (issuer, subject) pair owns one
-- account. Accounts are never linked by user name or email.
CREATE TABLE user_identities(
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_ms INTEGER NOT NULL,
    last_login_ms INTEGER,
    PRIMARY KEY(issuer, subject)
) WITHOUT ROWID;
CREATE INDEX user_identities_user ON user_identities(user_id);
"#,
    ),
    (
        6,
        r#"
-- Service checks: HTTP(S), TCP, TLS certificate and DNS probes, optionally
-- attached to a device, with state and hourly history like availability.
CREATE TABLE service_checks(
    id INTEGER PRIMARY KEY,
    device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    target TEXT NOT NULL,
    options TEXT NOT NULL DEFAULT '{}',
    interval_s INTEGER NOT NULL,
    timeout_ms INTEGER NOT NULL,
    fail_threshold INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_ms INTEGER NOT NULL,
    state TEXT NOT NULL DEFAULT 'unknown',
    state_since INTEGER,
    fails INTEGER NOT NULL DEFAULT 0,
    last_ms INTEGER,
    last_ok INTEGER,
    last_rtt_ms INTEGER,
    last_detail TEXT,
    cert_expires_ms INTEGER,
    cert_warned INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX service_checks_device ON service_checks(device_id);
CREATE TABLE service_history(
    check_id INTEGER NOT NULL REFERENCES service_checks(id) ON DELETE CASCADE,
    bucket_ms INTEGER NOT NULL,
    checks INTEGER NOT NULL,
    ok INTEGER NOT NULL,
    rtt_sum INTEGER NOT NULL,
    PRIMARY KEY(check_id, bucket_ms)
) WITHOUT ROWID;
"#,
    ),
    (
        7,
        r#"
-- Configuration backups of routers, switches and servers: what to fetch
-- (credentials live in the config file's [[backups.profiles]], referenced by
-- name) and every distinct version fetched.
CREATE TABLE config_backups(
    id INTEGER PRIMARY KEY,
    device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    profile TEXT NOT NULL,
    target TEXT NOT NULL,
    interval_hours INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_ms INTEGER NOT NULL,
    last_ms INTEGER,
    last_ok INTEGER,
    last_detail TEXT,
    last_change_ms INTEGER,
    failing INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX config_backups_device ON config_backups(device_id);
CREATE TABLE config_versions(
    id INTEGER PRIMARY KEY,
    backup_id INTEGER NOT NULL REFERENCES config_backups(id) ON DELETE CASCADE,
    taken_ms INTEGER NOT NULL,
    last_seen_ms INTEGER NOT NULL,
    hash TEXT NOT NULL,
    size INTEGER NOT NULL,
    lines INTEGER NOT NULL,
    added INTEGER,
    removed INTEGER,
    content TEXT NOT NULL
);
CREATE INDEX config_versions_backup ON config_versions(backup_id, taken_ms);
"#,
    ),
    (
        8,
        r#"
-- Compliance rules checked against each backup job's newest configuration,
-- and one result per (rule, job). Patterns are stored one per line.
CREATE TABLE compliance_rules(
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL,
    kind TEXT NOT NULL,
    patterns TEXT NOT NULL,
    block TEXT,
    unless_patterns TEXT NOT NULL DEFAULT '',
    ignore_case INTEGER NOT NULL DEFAULT 0,
    scope_profile TEXT NOT NULL DEFAULT '',
    scope_site TEXT NOT NULL DEFAULT '',
    scope_tag TEXT NOT NULL DEFAULT '',
    scope_name TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL
);
CREATE TABLE compliance_results(
    rule_id INTEGER NOT NULL REFERENCES compliance_rules(id) ON DELETE CASCADE,
    backup_id INTEGER NOT NULL REFERENCES config_backups(id) ON DELETE CASCADE,
    version_id INTEGER NOT NULL,
    ok INTEGER NOT NULL,
    total INTEGER NOT NULL,
    findings TEXT NOT NULL,
    checked_ms INTEGER NOT NULL,
    since_ms INTEGER NOT NULL,
    PRIMARY KEY(rule_id, backup_id)
) WITHOUT ROWID;
CREATE INDEX compliance_results_backup ON compliance_results(backup_id);
"#,
    ),
    (
        9,
        r#"
-- Per-site permissions: the sites a user may see, one per line; NULL = all.
ALTER TABLE users ADD COLUMN sites TEXT;
"#,
    ),
    (
        10,
        r#"
-- Federation. Central side: registered remote collectors (token stored as a
-- SHA-256 hash), the devices each last reported, and the collector of each
-- forwarded event. Remote side: small settings such as the event cursor.
CREATE TABLE collectors(
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    token_hash TEXT NOT NULL UNIQUE,
    created_ms INTEGER NOT NULL,
    last_seen_ms INTEGER,
    last_ip TEXT,
    version TEXT,
    summary TEXT,
    last_event_id INTEGER NOT NULL DEFAULT 0,
    silent INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE collector_devices(
    collector_id INTEGER NOT NULL REFERENCES collectors(id) ON DELETE CASCADE,
    remote_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    ip TEXT,
    mac TEXT,
    vendor TEXT,
    site TEXT,
    status TEXT NOT NULL,
    last_seen INTEGER NOT NULL,
    snmp INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(collector_id, remote_id)
) WITHOUT ROWID;
ALTER TABLE events ADD COLUMN collector_id INTEGER;
CREATE TABLE kv(key TEXT PRIMARY KEY, value TEXT NOT NULL);
"#,
    ),
    (
        11,
        r#"
-- Federation, part two: each collector's per-minute traffic totals, its
-- last top lists, the map links between its devices, device tags and the
-- address of its own dashboard.
CREATE TABLE collector_traffic(
    collector_id INTEGER NOT NULL REFERENCES collectors(id) ON DELETE CASCADE,
    bucket_ms INTEGER NOT NULL,
    bytes INTEGER NOT NULL,
    packets INTEGER NOT NULL,
    flows INTEGER NOT NULL,
    PRIMARY KEY(collector_id, bucket_ms)
) WITHOUT ROWID;
CREATE INDEX collector_traffic_bucket ON collector_traffic(bucket_ms);
CREATE TABLE collector_links(
    collector_id INTEGER NOT NULL REFERENCES collectors(id) ON DELETE CASCADE,
    from_id INTEGER NOT NULL,
    to_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    from_port TEXT NOT NULL,
    to_port TEXT NOT NULL,
    confidence TEXT NOT NULL,
    bytes_per_s INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(collector_id, from_id, to_id, kind, from_port, to_port)
) WITHOUT ROWID;
ALTER TABLE collector_devices ADD COLUMN tags TEXT;
ALTER TABLE collectors ADD COLUMN traffic_top TEXT;
ALTER TABLE collectors ADD COLUMN traffic_top_ms INTEGER;
ALTER TABLE collectors ADD COLUMN dashboard_url TEXT;
"#,
    ),
    (
        12,
        r#"
-- Placeholder names such as "(none)" and "localhost" mean no name: clear
-- them so devices show their address (same rule as ingest::real_name).
UPDATE devices SET hostname = NULL WHERE lower(CASE WHEN instr(trim(hostname), '.') > 0
    THEN substr(trim(hostname), 1, instr(trim(hostname), '.') - 1) ELSE trim(hostname) END)
    IN ('', '(none)', 'none', 'localhost', 'unknown', '(unknown)', '-');
UPDATE devices SET sys_name = NULL WHERE lower(CASE WHEN instr(trim(sys_name), '.') > 0
    THEN substr(trim(sys_name), 1, instr(trim(sys_name), '.') - 1) ELSE trim(sys_name) END)
    IN ('', '(none)', 'none', 'localhost', 'unknown', '(unknown)', '-');
UPDATE devices SET label = NULL WHERE lower(CASE WHEN instr(trim(label), '.') > 0
    THEN substr(trim(label), 1, instr(trim(label), '.') - 1) ELSE trim(label) END)
    IN ('', '(none)', 'none', 'localhost', 'unknown', '(unknown)', '-');
UPDATE addresses SET hostname = NULL WHERE lower(CASE WHEN instr(trim(hostname), '.') > 0
    THEN substr(trim(hostname), 1, instr(trim(hostname), '.') - 1) ELSE trim(hostname) END)
    IN ('', '(none)', 'none', 'localhost', 'unknown', '(unknown)', '-');
"#,
    ),
    (
        13,
        r#"
-- The literal "null" (sent by some LLDP agents) is a placeholder too.
UPDATE devices SET hostname = NULL WHERE lower(trim(hostname)) IN ('null', '(null)');
UPDATE devices SET sys_name = NULL WHERE lower(trim(sys_name)) IN ('null', '(null)');
UPDATE devices SET label = NULL WHERE lower(trim(label)) IN ('null', '(null)');
UPDATE addresses SET hostname = NULL WHERE lower(trim(hostname)) IN ('null', '(null)');
"#,
    ),
    (
        14,
        r#"
-- Hypervisor guests (Proxmox VE API): which host a VM or container runs on,
-- its virtual NICs and the bridges they use, and the host's bridges.
CREATE TABLE guests(
    device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    host_device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    platform TEXT NOT NULL,
    cluster TEXT,
    node TEXT NOT NULL,
    guest_id INTEGER NOT NULL,
    guest_type TEXT NOT NULL,
    name TEXT,
    running INTEGER NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL
);
CREATE INDEX guests_host ON guests(host_device_id);
CREATE TABLE guest_nics(
    mac TEXT PRIMARY KEY,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    nic TEXT NOT NULL,
    bridge TEXT,
    uplinks TEXT NOT NULL DEFAULT '',
    vlan INTEGER,
    last_seen INTEGER NOT NULL
);
CREATE INDEX guest_nics_device ON guest_nics(device_id);
CREATE TABLE host_bridges(
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    bridge TEXT NOT NULL,
    ports TEXT NOT NULL DEFAULT '',
    addresses TEXT NOT NULL DEFAULT '',
    vlan_aware INTEGER NOT NULL DEFAULT 0,
    last_seen INTEGER NOT NULL,
    PRIMARY KEY(device_id, bridge)
);
"#,
    ),
    (
        15,
        r#"
-- Chassis serial number (ENTITY-MIB), and per-port admin state, error
-- counters with their rate, VLAN, trunk and PoE status.
ALTER TABLE devices ADD COLUMN serial TEXT;
ALTER TABLE interfaces ADD COLUMN admin_up INTEGER;
ALTER TABLE interfaces ADD COLUMN in_errors INTEGER;
ALTER TABLE interfaces ADD COLUMN out_errors INTEGER;
ALTER TABLE interfaces ADD COLUMN errors_per_min REAL;
ALTER TABLE interfaces ADD COLUMN vlan INTEGER;
ALTER TABLE interfaces ADD COLUMN trunk INTEGER;
ALTER TABLE interfaces ADD COLUMN poe TEXT;
"#,
    ),
];

/// FNV-1a: stable across Rust versions, enough to detect edits.
pub(crate) fn checksum(sql: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in sql.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{h:016x}")
}

pub(crate) fn migrate(conn: &mut Connection, now_ms: i64) -> rusqlite::Result<()> {
    migrate_with(conn, MIGRATIONS, now_ms)
}

/// Apply `migrations` (versions ascending) that are not yet recorded.
pub(crate) fn migrate_with(
    conn: &mut Connection,
    migrations: &[(i64, &str)],
    now_ms: i64,
) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations(
            version INTEGER PRIMARY KEY,
            checksum TEXT NOT NULL,
            applied_ms INTEGER NOT NULL)",
    )?;
    for &(version, sql) in migrations {
        let sum = checksum(sql);
        let applied: Option<String> = conn
            .query_row(
                "SELECT checksum FROM schema_migrations WHERE version = ?1",
                [version],
                |r| r.get(0),
            )
            .optional()?;
        match applied {
            Some(existing) if existing == sum => continue,
            Some(existing) => {
                return Err(crate::err(format!(
                    "migration {version} checksum mismatch (database {existing}, binary {sum})"
                )));
            }
            None => {
                let tx = conn.transaction()?;
                tx.execute_batch(sql)?;
                tx.execute(
                    "INSERT INTO schema_migrations(version, checksum, applied_ms) VALUES (?1, ?2, ?3)",
                    params![version, sum, now_ms],
                )?;
                tx.commit()?;
            }
        }
    }
    let newest: i64 = conn.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
        [],
        |r| r.get(0),
    )?;
    let known = migrations.last().map_or(0, |m| m.0);
    if newest > known {
        return Err(crate::err(format!(
            "database schema {newest} is newer than this binary ({known}); upgrade ono"
        )));
    }
    Ok(())
}
