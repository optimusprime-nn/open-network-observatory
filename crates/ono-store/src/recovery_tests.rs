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
        let mut child = std::process::Command::new(&exe)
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
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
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
        child.kill().unwrap();
        child.wait().unwrap();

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
