# Benchmarks

`crates/ono-bench` (binary `ono-bench`) measures the decoder, the loopback collector-to-store
pipeline, inventory queries and the UDP receive buffer. It uses synthetic data and loopback
sockets only. Each run prints the environment (OS, CPU, Rust version, build profile) and warns
loudly when the binary was built without optimizations. Add `--json` for machine-readable output.

```text
cargo build --release -p ono-bench
target/release/ono-bench decode    [--protocol v5|v9|ipfix|sflow|all] [--iterations N] [--template-every N] [--exporters N]
target/release/ono-bench pipeline  [--protocol ..] [--senders N] [--sockets N] [--rate PPS|0] [--duration S] [--burst N]
                                   [--devices N] [--active-flows N] [--max-db-mib N] [--batch-max N] [--batch-age-ms N]
                                   [--step --start-pps N --step-factor F --max-pps N --refine N] [--smoke]
target/release/ono-bench inventory [--devices 1000,5000] [--runs N]
target/release/ono-bench rcvbuf    [--sizes-kib 0,256,1024,4096] [--senders N] [--rate PPS|0] [--burst N] [--duration S]
```

## What each benchmark measures

- **decode** times only `Decoder::decode_at` on a single thread. Datagrams come from the
  `ono_core::netflow::builder` builders and are generated in untimed chunks of 4,096. Each run
  checks that nothing was rejected and that there were no sequence anomalies.
- **pipeline** follows the daemon's wiring. Sender threads feed `Collector::start_multi` on
  127.0.0.1 ephemeral ports. Its sink calls `Store::submit_packet` (or `submit_rejected`) on a
  `Store` in a temporary directory. Loss is reported where it happens:
  - socket loss: datagrams sent but never returned by `recv_from`;
  - collector queue drops;
  - store queue drops (counted in packets);
  - write errors.

  "Flows written" is the store's counter. "Flows committed" is `MAX(id)` of `flows`, read on a
  separate read-only connection.

  Send-to-commit latency is computed from two timelines sampled every 10 ms: flows sent and
  flows committed. It is accurate to about ±10 ms, and only meaningful when nothing was lost.

  A step counts as **sustained** when both hold:
  - loss is at most 0.1%;
  - the backlog drains within `batch_age + 1 s + 5% of the duration` after sending stops.

  The backlog condition matters because the store queue holds 16,384 packets (about 490,000
  v9 flows). A short run above capacity shows up as backlog and latency long before it shows up
  as drops.

  Memory is the process peak working set (Windows `GetProcessMemoryInfo`), `VmHWM` on Linux, or
  `ru_maxrss` on FreeBSD. CPU is process user plus system time. Both include the sender threads.
- **inventory** writes a synthetic network with `Store::record_discovery`: a firewall, a core
  switch, access switches with LLDP uplinks and 48 interfaces, FDB entries for the end hosts,
  and an ARP table on the firewall. It writes the same pass twice (insert, then update) and
  times the dashboard's inventory queries.
- **rcvbuf** rebuilds the collector's reception model on a `socket2` socket with an explicit
  `SO_RCVBUF`: one receiver thread copies datagrams into a bounded queue, and one thread
  decodes them. There is no storage. This shows how much loss the socket buffer alone causes,
  something the collector itself cannot vary, because it uses `std::net::UdpSocket` with the
  OS default buffer.
- **Smoke mode** (`pipeline --smoke`, default 100 pps) fails with exit code 1 unless every flow
  sent was written and committed, with zero drops and zero rejects. The test
  `crates/ono-bench/tests/smoke.rs` runs it for 2 seconds with all four protocols. No long
  benchmark runs in CI.

Flow keys cycle through `--active-flows` distinct (source, destination, protocol, service
port) tuples, 100,000 by default. Sources are `10.1.0.0`–`10.1.3.231`, the same addresses the
inventory seeder gives its end hosts. Records per datagram keep datagrams under 1,500 bytes:
v5 30, v9 30, IPFIX 24, sFlow 8 sampled headers. The v9 and IPFIX templates are re-sent every
20 datagrams.

## Results: November 5, 2026

**Environment:** Windows 11 Enterprise 10.0.26300 x86_64; AMD Ryzen 9 9900X3D (12 cores,
24 logical), 31.2 GiB RAM; rustc 1.99.1 (58cf8f9c3 2026-10-13); release profile, opt-level 3,
x86_64-pc-windows-msvc. Source: branch `bench`, based on `main` at 77975fd. Store defaults
unless stated: batch_max 5,000 packets, batch_age 1 s, store queue 16,384 packets, collector
queue 8,192 datagrams, size budget 2 GiB, WAL with `synchronous=NORMAL`.

Temporary databases were created under `%TEMP%` and deleted after each run. The largest one
was 462 MiB.

### Decoder (single thread, no I/O)

`ono-bench decode --iterations 200000`, run three times. Values are the min–max across the
three runs.

| Protocol | Bytes/datagram | Flows/datagram | Datagrams/s | Flows/s |
| --- | --- | --- | --- | --- |
| NetFlow v5 | 1,464 | 30 | 1.35–1.38 M | 40–41 M |
| NetFlow v9 (template every 20) | 1,287 | 30 | 371–430 k | 11.1–12.9 M |
| IPFIX (template every 20) | 1,319 | 24 | 301–426 k | 7.2–10.2 M |
| sFlow v5 (raw header samples) | 964 | 8 | 1.61–2.29 M | 12.9–18.3 M |

None of the runs rejected a datagram or recorded a sequence anomaly. Run-to-run variation is
up to about 40%, which is typical for a desktop CPU with boost clocks and no core pinning.
Sending a template in every datagram (`--template-every 1`) or interleaving 64 exporters
(`--exporters 64`) stayed inside the same ranges. The decoder is 10 to 100 times faster than
the storage path below.

### Pipeline at a moderate rate

Command:

```text
ono-bench pipeline --rate 1000 --duration 10 --devices 1000
```

The run sent NetFlow v9 for 10 s with 100,000 flow keys, after seeding 1,000 inventory devices.

| Measure | Value |
| --- | --- |
| Sent | 9,999 datagrams, 299,970 flows (30,000 flows/s) |
| Socket loss / collector drops / store drops / write errors | 0 / 0 / 0 / 0 |
| Flows written = committed | 299,970 |
| Send→commit latency p50 / p99 / max | 1,774 / 3,264 / 3,368 ms |
| Drain after sending stopped | 1.50 s |
| Process CPU | 1.28 cores on average (sender, receiver, decoder and writer together) |
| Peak working set | 31.7 MiB |
| Database | 99.5 MiB main + WAL; 69.6 MiB after close (≈243 B per flow including rollups) |

With 1,000 inventory devices and 300,000 flows stored, the read queries took:

| Query | Median ms |
| --- | --- |
| top talkers, 60 min | 173 |
| top conversations, 60 min | 164 |
| top ports, 60 min | 54 |
| series, 60 min | 17 |
| recent flows, 15 min, 100 rows | 0.05 |
| flows for one IP, 15 min | 7.7 |
| topology (2,015 nodes and edges) | 96 |
| overview | 24 |
| device detail, busiest host | 0.46 |

All four protocols at once:

```text
ono-bench pipeline --protocol all --senders 4 --sockets 3 --rate 1600 --duration 10 --devices 1000
```

This run sent 367,908 flows at 36,790 flows/s. All of them were committed, with no loss, p99
latency 3,340 ms, 1.83 cores and a 40.0 MiB peak working set. Query times were within 15% of
the table above.

### Step mode: highest sustained rate

Command:

```text
ono-bench pipeline --step --start-pps 250 --step-factor 1.5 --max-pps 20000 --duration 8 --refine 2
```

The run used NetFlow v9 with 30 flows per datagram and 100,000 flow keys.

| Target pps | Flows/s | Loss | Drain s | p99 ms | Cores | Peak WS | Sustained |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 250 | 7,496 | 0 | 0.32 | 1,358 | 0.29 | 16.2 MiB | yes |
| 375 | 11,246 | 0 | 0.51 | 1,623 | 0.42 | 18.5 MiB | yes |
| 562 | 16,856 | 0 | 0.64 | 2,090 | 1.21 | 22.4 MiB | yes |
| 843 | 25,286 | 0 | 1.00 | 2,966 | 1.27 | 30.2 MiB | yes |
| 1,264 | 37,916 | 0 | 1.48 | 3,830 | 1.38 | 42.0 MiB | yes |
| 1,422 | 42,656 | 0 | 2.70 | 5,443 | 1.32 | 73.9 MiB | no (backlog) |
| 1,580 | 47,395 | 0 | 2.72 | 5,636 | 1.38 | 73.9 MiB | no (backlog) |
| 1,896 | 56,875 | 0 | 5.58 | 7,244 | 1.21 | 73.9 MiB | no (backlog) |

**Highest sustained rate in 8-second steps: 1,264 datagrams/s, about 38,000 flows/s.** No
step lost a flow. Above that rate the single SQLite writer falls behind, and the backlog grows
in the store queue. At 1,896 pps the 16,384-packet queue would fill in about 27 seconds; after
that, store queue drops begin.

Flow cardinality matters. With `--active-flows 1000` instead of 100,000, a 1,900 pps run
(57,000 flows/s) was sustained, with a 1.35 s drain and 205 B per flow. Note that the
70-second run below shows that an 8-second step overstates what can be sustained over minutes.

### Flat out

Command:

```text
ono-bench pipeline --rate 0 --duration 4
```

One v9 sender with no pacing reached 148,918 datagrams/s (4.47 M flows/s).

| Measure | Value |
| --- | --- |
| Socket loss | 536 datagrams (0.09%) |
| Collector queue drops | 0 |
| Store queue drops | 568,771 packets |
| Flows committed | 791,520 of 17.9 M (95.6% lost in the store queue) |
| Committed rate | 50,879 flows/s |
| Peak working set | 198 MiB (the full store queue of decoded packets) |

Reception and decoding kept up. Storage is the bottleneck.

### Over a minute: maintenance and the size budget

Command, run twice with the second run adding `--max-db-mib 64`:

```text
ono-bench pipeline --rate 1000 --duration 70 --query-runs 0
```

| | Default budget (2 GiB) | `--max-db-mib 64` |
| --- | --- | --- |
| Flows pruned | 0 | 1,000,000 |
| Longest commit stall | 3.50 s, starting at t = 60.3 s | 13.41 s, starting at t = 61.9 s |
| p50 / p99 / max latency | 2,825 / 4,953 / 5,089 ms | 3,037 / 14,330 / 15,033 ms |
| Drain after sending | 1.29 s | 8.79 s |
| Peak working set | 45.1 MiB | 100.1 MiB |
| Sustained | yes | no |

A 125-second run with `--max-db-mib 64` pruned exactly 2,000,000 flows in two maintenance
passes, yet the database ended at 414 MiB after close, 6.5 times the budget. That run also had
p99 latency of 15.5 s and an 11 s drain. See finding 2.

#### After the fix (same machine, same command)

Maintenance was changed to bounded steps (at most 50,000 raw flows and five rollup minutes per
step) run between write batches: every 250 ms while there is a backlog, otherwise a cheap size
check every second; housekeeping once a minute and `PRAGMA optimize` once an hour. The rollup
table now also counts toward the size budget once raw flows are exhausted.

| `--max-db-mib 64`, 70 s at 1,000 pps (≈30k flows/s) | Before | After |
| --- | --- | --- |
| Flows pruned | 1,000,000 | 1,000,000 |
| Longest commit stall | 13.41 s | 3.73 s |
| p50 / p99 latency | 3,037 / 14,330 ms | 2,515 / 4,938 ms |
| Drain after sending | 8.79 s | 2.14 s |
| Peak working set | 100.1 MiB | 50.7 MiB |
| Sustained | no | yes |
| DB file after close | — | 203 MiB |

The budget is enforced continuously now, but at ≈30k flows/s deletion (≈17k flows/s with the
three flow indexes) is still slower than ingestion, so the file exceeds a 64 MiB budget during
such a run. Size the budget for the expected rate (≈175–245 bytes per flow) or lower
`raw_retention_hours`; aggregates are unaffected. The daemon (not `ono-bench`) now also binds
flow sockets with a 4 MiB receive buffer (`[netflow] receive_buffer_kb`), addressing finding 3.

### Inventory

Command:

```text
ono-bench inventory --devices 1000,5000 --runs 5
```

| Measure | 1,000 devices | 5,000 devices |
| --- | --- | --- |
| Shape | 22 access switches, 976 hosts, 1,084 interfaces | 107 access switches, 4,891 hosts, 5,249 interfaces |
| Devices / non-ARP links stored | 1,000 / 1,022 | 5,000 / 5,107 |
| Discovery pass commit (first / repeat) | 82 / 76 ms | 427 / 417 ms |
| Database after close | 860 KiB | 3.6 MiB |
| Device list (all) | 1.45 ms | 7.2 ms |
| Device search | 0.34 ms | 1.6 ms |
| Device detail (switch / host) | 0.27 / 0.19 ms | 0.20 / 0.09 ms |
| Topology (nodes + edges) | 1.09 ms (1,999) | 5.6 ms (9,999) |
| Overview | 0.18 ms | 0.94 ms |

These inventory queries ran with no traffic stored. The pipeline section above has the times
for a database that also holds flows.

### UDP receive buffer

The collector binds `std::net::UdpSocket` and never sets `SO_RCVBUF`. On this machine the OS
default is **64 KiB**, which holds about 50 datagrams of 1,300 bytes.

Bursty sender, 500 datagrams back to back:

```text
ono-bench rcvbuf --sizes-kib 0,256,1024,4096 --rate 20000 --burst 500 --duration 3
```

| SO_RCVBUF | Sent | Socket loss |
| --- | --- | --- |
| OS default (64 KiB) | 60,000 | 133 (0.22%) |
| 256 KiB | 60,000 | 0 |
| 1 MiB | 60,000 | 0 |
| 4 MiB | 60,000 | 0 |

Four senders, flat out:

```text
ono-bench rcvbuf --sizes-kib 0,256,1024,4096 --senders 4 --rate 0 --duration 3
```

| SO_RCVBUF | Sent pps | Socket loss | Queue drops |
| --- | --- | --- | --- |
| 64 KiB | 483,660 | 0.42% | 355,763 |
| 256 KiB | 502,200 | 0.36% | 373,620 |
| 1 MiB | 570,903 | 0 | 519,963 |
| 4 MiB | 575,616 | 0 | 514,657 |

In the flat-out test the single decoder thread is saturated, so queue drops dominate. Socket
loss still goes to zero at 1 MiB.

In every paced pipeline run above, socket loss was zero, and storage, not the socket buffer,
was the limit. The 64 KiB default only causes loss when a burst arrives faster than the
receiver thread can drain it. That is exactly what real exporters do when they flush a cache
or after a link flap.

## Findings

1. **Storage is the capacity limit.** One SQLite writer sustains about 38,000 flow records/s
   (v9, 100,000 keys, 8 s steps) on this CPU. That is 10 to 100 times below the decoder. Each
   flow costs one `flows` insert (three indexes on TEXT address columns) plus one
   `traffic_minutes` upsert (six-column primary key plus two indexes), so throughput falls as
   key cardinality rises. Above that rate the cost is latency first, then store queue drops
   once 16,384 packets are queued. Peak memory under overload was 198 MiB, and it is bounded
   in packets, not flows. The decoder allows up to 10,000 records per packet, so the
   worst-case memory is far higher than measured here.
2. **Performance bug: the size budget cannot keep up, and pruning stalls ingestion.**
   `ingest::maintenance` runs on the writer thread every 60 s. While the database is over
   budget it deletes at most 50 × 20,000 = 1,000,000 raw flows per pass, so the budget can
   only hold below about 16,700 flows/s. The evidence:
   - The 125 s run at 30,000 flows/s with a 64 MiB budget pruned exactly 2,000,000 flows and
     ended at 414 MiB.
   - In the 70 s run the prune pass blocked commits for 13.4 s, compared with 3.5 s for a
     maintenance pass that pruned nothing. Latency p99 rose from 5.0 s to 14.3 s, and the
     same rate that had been sustained no longer was.
   - The store queue holds about 16 s of traffic at 1,000 pps. A slightly longer prune or a
     somewhat higher rate would therefore turn the stall into store queue drops.

   Even the pruning-free pass, which runs `PRAGMA wal_checkpoint(PASSIVE)` and
   `PRAGMA optimize` among other steps, stops commits for 3.5 s at this database size. This
   was not broken down further.

   Possible directions (not implemented here): prune in small slices between batches instead
   of in one pass; delete by `id` range rather than through an `IN (SELECT ...)` subquery;
   run `optimize` less often. The size budget also covers only raw flows: `traffic_minutes`
   rollups are not budgeted.
3. **UDP receive buffer.** The collector uses the OS default `SO_RCVBUF` (64 KiB on Windows
   11), which loses datagrams when bursts exceed about 50 datagrams. 256 KiB removed the loss
   at bursts of 500, and 1 MiB removed it when flat out. The collector would need to bind
   through `socket2` (already a dependency of `ono`) to set a larger buffer. Under steady
   load the default buffer was not the limit.
4. **Raw retention is a function of rate.** About 243 B per flow on disk with 100,000 keys
   means the default 2 GiB budget holds about 9 million raw flows. That is roughly 5 minutes
   at 30,000 flows/s, or about 1.5 h at 1,700 flows/s, far short of the 48 h raw-retention
   default at any substantial rate (see finding 2 for enforcement).
5. **Top-N queries scale with rollup rows in the window.** With about one minute of
   100,000-key rollups stored, top talkers took 173 ms, and 199 ms after the 125 s run (three minute buckets). A full
   hour at that cardinality would be about 6 million rows. That was not measured, but it
   should be expected to take seconds.
6. `Collector::stop` discards datagrams still in the OS socket buffer, which is by design. The
   harness waits for reception to go quiet before stopping, so that this does not count as
   loss.

## What these numbers do not show

- **Loopback only.** There is no NIC, no interrupt coalescing, no real packet loss, and no
  exporter jitter or clock skew. Senders and collector share one machine and compete for CPU,
  and the reported CPU includes the senders.
- **Synthetic records only.** Fixed templates, a fixed record layout, IPv4 only, no options
  or sampling records, and a uniform walk over flow keys. Real traffic has skewed key
  distributions, IPv6, more templates and more exporters.
- **One machine and one OS** (Windows 11 desktop, NVMe, default power plan). Nothing was
  measured on Linux, FreeBSD or OPNsense hardware, which typically has far less CPU and much
  slower storage. Run-to-run variation was up to 40% for the decoder.
- **Short runs.** Steps last 8 s and the longest run lasted 125 s. Nothing here measures the
  30-day aggregate target, retention deletes of old rollups, WAL growth over hours,
  fragmentation, disk-full behavior, or power-loss durability. `synchronous=NORMAL` was used
  throughout.
- **OS defaults.** UDP buffers are left at the OS defaults except in `rcvbuf`, the store and
  collector settings are defaults except where stated, and there is no core pinning.
- **Latency** is the time from send to commit at 10 ms resolution. It is dominated by the
  1 s batch age plus batch apply time, and it does not cover the time until the dashboard
  displays a flow.

### Against the roadmap targets

- **About 1,000 inventory devices:** measured. Discovery commits and inventory queries take
  milliseconds at 1,000 and 5,000 synthetic devices. Device count is not the demanding
  dimension, as docs/STORAGE.md expected.
- **100,000 active flows:** partly measured. The store sustained about 38,000 flow records/s
  while cycling 100,000 distinct keys. Whether that covers 100,000 active flows depends on
  the exporter's active timeout. At a 60 s active timeout, 100,000 flows produce about 1,700
  records/s, well inside the measured rate. At a 1 s timeout they exceed it. Maintenance
  stalls (finding 2) limit what can be sustained over minutes. Real-hardware results are
  still needed.
- **30 days of aggregates:** not measured.
