//! Crash recovery and full-disk behaviour of the store.
//!
//! The crash test runs the store in a child process (this test binary,
//! started again on the ignored `crash_child` test) and kills it while it
//! writes. The full-disk tests cap the database's page count with
//! `PRAGMA max_page_count` on the writer's connection, which makes SQLite
//! answer SQLITE_FULL as it would on a full disk.

use super::*;
use ono_core::netflow::{Decoder, builder::PacketBuilder, field};
use std::io::{BufRead, BufReader};

/// Flow records in every test packet.
const FLOWS_PER_PACKET: usize = 8;
const BYTES_PER_FLOW: u64 = 100;

/// A NetFlow v9 packet whose flows all come from one source address that
/// encodes `round` and `n`, so each packet's flows can be counted later.
fn numbered_packet(round: u8, n: u16, exporter: &str) -> ono_core::netflow::Packet {
    let t = &[
        (field::IPV4_SRC_ADDR, 4),
        (field::IPV4_DST_ADDR, 4),
        (field::L4_DST_PORT, 2),
        (field::PROTOCOL, 1),
        (field::IN_BYTES, 8),
    ];
    let records: Vec<Vec<u8>> = (0..FLOWS_PER_PACKET as u8)
        .map(|i| {
            let mut r = vec![10, round, (n >> 8) as u8, n as u8];
            r.extend([10, 200, 0, i]);
            r.extend(443u16.to_be_bytes());
            r.push(6);
            r.extend(BYTES_PER_FLOW.to_be_bytes());
            r
        })
        .collect();
    let p = PacketBuilder::new(u32::from(n), 0)
        .unix_secs(now_ms() as u32 / 1000)
        .template(256, t)
        .data(256, &records)
        .build();
    Decoder::default()
        .decode(exporter.parse().unwrap(), &p)
        .unwrap()
}

/// Submit, waiting for room instead of dropping.
fn submit(s: &Store, p: ono_core::netflow::Packet) {
    s.send(Job::Packet(SystemTime::now(), Box::new(p)));
}

fn integrity(path: &Path) -> String {
    let c = Connection::open(path).unwrap();
    c.query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap()
}

/// Flows stored per source address of one round.
fn flows_by_source(path: &Path, round: u8) -> HashMap<u16, i64> {
    let c = Connection::open(path).unwrap();
    let prefix = format!("10.{round}.%");
    let mut st = c
        .prepare("SELECT src, COUNT(*) FROM flows WHERE src LIKE ?1 GROUP BY src")
        .unwrap();
    st.query_map([prefix], |r| Ok((r.get::<_, String>(0)?, r.get(1)?)))
        .unwrap()
        .map(|r| {
            let (src, n) = r.unwrap();
            let o: Vec<u16> = src.split('.').map(|x| x.parse().unwrap()).collect();
            ((o[2] << 8) | o[3], n)
        })
        .collect()
}

use std::collections::HashMap;

/// Child side of the crash test: write numbered packets for ever, printing
/// how many are committed after each flush. Only runs when started by
/// `killed_writer_leaves_a_consistent_database`.
#[test]
#[ignore = "started as a child process by the crash test"]
fn crash_child() {
    let (Ok(path), Ok(round)) = (
        std::env::var("ONO_CRASH_DB"),
        std::env::var("ONO_CRASH_ROUND"),
    ) else {
        return;
    };
    let round: u8 = round.parse().unwrap();
    let s = Store::open(
        &path,
        StoreConfig {
            // Small batches: many commits, so the kill lands between or
            // inside them.
            batch_max: 7,
            batch_age: Duration::from_millis(5),
            ..Default::default()
        },
    )
    .unwrap();
    let mut n: u16 = 0;
    loop {
        for _ in 0..10 {
            submit(&s, numbered_packet(round, n, "192.0.2.1:2055"));
            n = n.checked_add(1).expect("too many packets");
        }
        s.flush();
        println!("committed {n}");
    }
}

#[test]
fn killed_writer_leaves_a_consistent_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("crash.db");
    let exe = std::env::current_exe().unwrap();
    for round in 1..=4u8 {
        let child = std::process::Command::new(&exe)
            .args([
                "recovery_tests::crash_child",
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("ONO_CRASH_DB", &path)
            .env("ONO_CRASH_ROUND", round.to_string())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let mut child = KillOnDrop(child);
        let mut lines = BufReader::new(child.0.stdout.take().unwrap()).lines();
        // Kill at a different point each round, after the writer is busy.
        let wanted = 5 + 7 * usize::from(round);
        let mut committed = 0u16;
        let mut seen = 0;
        for line in lines.by_ref() {
            let line = line.unwrap();
            if let Some(n) = line.strip_prefix("committed ") {
                committed = n.trim().parse().unwrap();
                seen += 1;
                if seen == wanted {
                    break;
                }
            }
        }
        assert_eq!(seen, wanted, "the child stopped early");
        std::thread::sleep(Duration::from_millis(u64::from(round) * 3));
        child.0.kill().unwrap();
        child.0.wait().unwrap();

        // The database opens and is intact.
        assert_eq!(integrity(&path), "ok", "round {round}");
        let s = Store::open(&path, StoreConfig::default()).unwrap();
        s.close();
        assert_eq!(integrity(&path), "ok", "round {round} after reopening");

        // Every packet the child saw committed is there; no packet is
        // half-written.
        let by_source = flows_by_source(&path, round);
        for n in 0..committed {
            assert_eq!(
                by_source.get(&n).copied(),
                Some(FLOWS_PER_PACKET as i64),
                "round {round}: committed packet {n}"
            );
        }
        assert!(
            by_source.values().all(|&c| c == FLOWS_PER_PACKET as i64),
            "round {round}: a packet was partly stored: {by_source:?}"
        );

        // Raw flows, minute rollups and exporter counters agree.
        let c = Connection::open(&path).unwrap();
        let (flows, flow_bytes): (i64, i64) = c
            .query_row("SELECT COUNT(*), SUM(bytes) FROM flows", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        let (rolled, rolled_bytes): (i64, i64) = c
            .query_row(
                "SELECT SUM(flows), SUM(bytes) FROM traffic_minutes",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let exporter_flows: i64 = c
            .query_row("SELECT SUM(flows) FROM exporters", [], |r| r.get(0))
            .unwrap();
        assert_eq!((rolled, rolled_bytes), (flows, flow_bytes), "round {round}");
        assert_eq!(exporter_flows, flows, "round {round}");
        assert_eq!(flow_bytes, flows * BYTES_PER_FLOW as i64);
    }
}

/// Cap the database at its current size plus `extra` pages, as a full disk
/// would.
fn cap(s: &Store, extra: i64) {
    s.send(Job::Test(Box::new(move |c| {
        let pages: i64 = c.query_row("PRAGMA page_count", [], |r| r.get(0))?;
        c.query_row(
            &format!("PRAGMA max_page_count = {}", pages + extra),
            [],
            |_| Ok(()),
        )
    })));
    s.flush();
}

fn stored_flows(s: &Store) -> i64 {
    s.read(|c| c.query_row("SELECT COUNT(*) FROM flows", [], |r| r.get(0)))
        .unwrap()
}

#[test]
fn a_full_disk_is_counted_and_room_is_made() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("full.db");
    let s = Store::open(
        &path,
        StoreConfig {
            batch_max: 20,
            ..Default::default()
        },
    )
    .unwrap();
    // A history of raw flows, then the disk fills up.
    for n in 0..400 {
        submit(&s, numbered_packet(1, n, "192.0.2.1:2055"));
    }
    s.flush();
    assert_eq!(stored_flows(&s), 400 * FLOWS_PER_PACKET as i64);
    cap(&s, 0);
    let mut sent = 0u16;
    while s.stats().write_errors == 0 {
        assert!(sent < 20_000, "the capped database never filled up");
        for _ in 0..20 {
            submit(&s, numbered_packet(2, sent, "192.0.2.1:2055"));
            sent += 1;
        }
        s.flush();
    }
    // The maintenance after the failed batch runs before the next flush
    // is answered.
    s.flush();
    let st = s.stats();
    assert!(
        st.last_error.as_deref().unwrap_or("").contains("full"),
        "{st:?}"
    );
    assert!(st.flows_failed > 0, "{st:?}");
    assert!(st.full_prunes >= 1, "{st:?}");
    assert!(st.pruned_flows > 0, "{st:?}");
    assert_eq!(st.queue_drops, 0);
    // Every submitted flow is either written or counted as lost.
    let submitted = (400 + u64::from(sent)) * FLOWS_PER_PACKET as u64;
    assert_eq!(st.flows_written + st.flows_failed, submitted, "{st:?}");

    // Still capped, but with the oldest raw flows gone new traffic is
    // stored again, including from an exporter the store has not seen.
    let errors = st.write_errors;
    for n in 0..20 {
        submit(&s, numbered_packet(3, n, "192.0.2.9:2055"));
    }
    s.flush();
    let st = s.stats();
    assert_eq!(st.write_errors, errors, "{st:?}");
    assert_eq!(flows_by_source(&path, 3).len(), 20);
    // Rollups were kept: the traffic series still has the pruned history.
    let series: i64 = s.series(60, None).unwrap().iter().map(|p| p.bytes).sum();
    let written_bytes = st.flows_written as i64 * BYTES_PER_FLOW as i64;
    assert_eq!(series, written_bytes);
    // Reads and small writes from the API keep working.
    assert!(s.exporters().unwrap().len() >= 2);
    s.close();
    assert_eq!(integrity(&path), "ok");
    Store::open(&path, StoreConfig::default()).unwrap().close();
}

#[test]
fn a_failed_batch_does_not_poison_the_exporter_cache() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cache.db");
    let s = Store::open(&path, StoreConfig::default()).unwrap();
    // A new exporter's first packet in a batch that then fails: its row is
    // rolled back.
    s.send(Job::Packet(
        SystemTime::now(),
        Box::new(numbered_packet(1, 0, "192.0.2.7:2055")),
    ));
    s.send(Job::Test(Box::new(|_| Err(crate::err("injected".into())))));
    s.flush();
    let st = s.stats();
    assert_eq!(st.write_errors, 1, "{st:?}");
    assert_eq!(st.flows_written, 0);
    assert_eq!(st.flows_failed, FLOWS_PER_PACKET as u64);
    assert!(s.exporters().unwrap().is_empty());
    // The same exporter again: stored, with its own row.
    submit(&s, numbered_packet(1, 1, "192.0.2.7:2055"));
    s.flush();
    let st = s.stats();
    assert_eq!(st.write_errors, 1, "{st:?}");
    assert_eq!(st.flows_written, FLOWS_PER_PACKET as u64);
    assert_eq!(s.exporters().unwrap().len(), 1);
}

/// The schema as SQLite records it, for comparing two databases.
fn schema_of(path: &Path) -> Vec<(String, String, Option<String>)> {
    let c = Connection::open(path).unwrap();
    let mut st = c
        .prepare(
            "SELECT type, name, sql FROM sqlite_master
             WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
        )
        .unwrap();
    st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(|r| r.unwrap())
        .collect()
}

fn schema_version(path: &Path) -> i64 {
    Connection::open(path)
        .unwrap()
        .query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
            r.get(0)
        })
        .unwrap()
}

#[test]
fn every_older_schema_upgrades_to_the_current_one() {
    let dir = tempfile::tempdir().unwrap();
    let fresh = dir.path().join("fresh.db");
    Store::open(&fresh, StoreConfig::default()).unwrap().close();
    let newest = schema::MIGRATIONS.last().unwrap().0;
    for k in 0..schema::MIGRATIONS.len() {
        let path = dir.path().join(format!("v{k}.db"));
        let mut c = Connection::open(&path).unwrap();
        schema::migrate_with(&mut c, &schema::MIGRATIONS[..k], 1).unwrap();
        drop(c);
        Store::open(&path, StoreConfig::default()).unwrap().close();
        assert_eq!(schema_version(&path), newest, "from version {k}");
        assert_eq!(integrity(&path), "ok", "from version {k}");
        assert_eq!(schema_of(&path), schema_of(&fresh), "from version {k}");
    }
}

/// Migration 11's own SQL followed by a long write in the same transaction:
/// a process killed during it has applied part of the migration.
fn slow_last_migration() -> String {
    let (_, sql) = schema::MIGRATIONS.last().unwrap();
    format!(
        "{sql}\nCREATE TABLE crash_filler(x BLOB);
         WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c LIMIT 50000000)
         INSERT INTO crash_filler SELECT randomblob(200) FROM c;"
    )
}

/// Child side of the migration crash test: upgrade the database with the
/// slow last migration. Only runs when started by
/// `a_migration_killed_part_way_is_rolled_back`.
#[test]
#[ignore = "started as a child process by the migration crash test"]
fn migration_crash_child() {
    let Ok(path) = std::env::var("ONO_MIGRATE_DB") else {
        return;
    };
    let mut c = open_conn(Path::new(&path)).unwrap();
    let slow = slow_last_migration();
    let mut migrations = schema::MIGRATIONS.to_vec();
    let last = migrations.len() - 1;
    migrations[last].1 = &slow;
    // libtest has printed "test ... " without a newline: start a line.
    println!("\nmigrating");
    schema::migrate_with(&mut c, &migrations, 2).unwrap();
    println!("\nfinished");
}

#[test]
fn a_migration_killed_part_way_is_rolled_back() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("upgrade.db");
    let migrations = schema::MIGRATIONS;
    let before = migrations[migrations.len() - 2].0;
    let last = migrations.last().unwrap().0;
    // A database one schema behind, with data in it.
    {
        let mut c = open_conn(&path).unwrap();
        schema::migrate_with(&mut c, &migrations[..migrations.len() - 1], 1).unwrap();
        c.execute(
            "INSERT INTO collectors(name, token_hash, created_ms) VALUES ('branch', 'h', 1)",
            [],
        )
        .unwrap();
    }
    let schema_before = schema_of(&path);
    let mut wal = path.clone().into_os_string();
    wal.push("-wal");
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "recovery_tests::migration_crash_child",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("ONO_MIGRATE_DB", &path)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    // Killed even when an assertion below fails, so the filler cannot
    // grow on.
    let mut child = KillOnDrop(child);
    let mut lines = BufReader::new(child.0.stdout.take().unwrap()).lines();
    assert!(
        lines
            .by_ref()
            .map_while(|l| l.ok())
            .any(|l| l == "migrating"),
        "the child did not start migrating"
    );
    // Kill once the migration has written a good part of its transaction.
    let started = std::time::Instant::now();
    while std::fs::metadata(&wal).map_or(0, |m| m.len()) < 8 << 20 {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "the migration did not get going"
        );
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "the migration finished before it could be killed"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    assert!(
        !lines.map_while(|l| l.ok()).any(|l| l == "finished"),
        "the migration finished"
    );

    // Nothing of the interrupted migration is left: still the old version
    // and the old schema, without the filler table.
    assert_eq!(integrity(&path), "ok");
    assert_eq!(schema_version(&path), before);
    let names: Vec<String> = schema_of(&path).into_iter().map(|s| s.1).collect();
    assert!(!names.iter().any(|n| n == "crash_filler"), "{names:?}");
    assert_eq!(schema_of(&path), schema_before);

    // The normal upgrade then succeeds and keeps the data.
    let s = Store::open(&path, StoreConfig::default()).unwrap();
    let c = s.collectors().unwrap();
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].name, "branch");
    assert_eq!(c[0].dashboard_url, None);
    s.close();
    assert_eq!(schema_version(&path), last);
    assert_eq!(integrity(&path), "ok");
    let fresh = dir.path().join("fresh.db");
    Store::open(&fresh, StoreConfig::default()).unwrap().close();
    assert_eq!(schema_of(&path), schema_of(&fresh));
}

/// A child process that is killed when the test ends, however it ends.
struct KillOnDrop(std::process::Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
