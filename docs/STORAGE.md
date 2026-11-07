# SQLite and storage plan

Status: implemented in `crates/ono-store` (schema v1) following this plan, with these choices: `synchronous=NORMAL` in WAL mode (not yet benchmarked against FULL), raw counters as SQLite INTEGER with values above `i64::MAX` stored as NULL and counted, addresses stored as canonical text. Backup and restore are implemented (`ono backup`, `ono restore`, and a download in Settings). Crash and full-disk behaviour is described and tested as set out below. SQLite is the agreed initial direction for approximately 1,000 devices. Flow rate and retention, rather than inventory count, determine the demanding part of the workload.

## Ownership and durability

Use one bounded writer queue and a single writer connection with batched transactions. Keep blocking database work outside the packet receive loop. Enable foreign keys on each connection. Evaluate WAL mode with explicit busy timeout and checkpoint monitoring; readers should use short transactions. SQLite WAL requires same-host shared state and is not suitable for a database placed on a network filesystem. See [SQLite WAL documentation](https://sqlite.org/wal.html).

Choose `synchronous=FULL` initially, then benchmark any proposed relaxation and document the power-loss tradeoff. Surface disk-full, write errors, queue drops and stalled checkpoints. Never acknowledge durable storage before commit. Batch size and maximum batch age must be configurable and measured.

## Proposed logical schema

| Entity | Key / important fields | Purpose |
| --- | --- | --- |
| schema_migrations | version, checksum, applied time | Ordered and auditable upgrades |
| exporters | internal ID, address, source ID, protocol, last seen | Collector provenance and health |
| devices | internal ID, label, identity evidence | Inventory independent of IP |
| addresses | device ID (nullable), family, address bytes, validity interval | IP reuse and uncertain ownership |
| service_observations | address, port, transport, observed time, outcome | Discovery history |
| flow_records | ID, exporter, receive time, optional start/end, endpoints, counters, sampling | Short-lived normalized records |
| traffic_minutes | bucket, exporter, endpoint dimensions, protocol, sampling policy, totals | Bounded historical reporting |

Keep UTC timestamps in a documented integer unit, with collector and exporter times separate. Use 4/16-byte address representations with an explicit family. NetFlow counters can exceed SQLite's signed 64-bit integer range: propose fixed-width 8-byte big-endian BLOBs for raw unsigned counters and perform checked aggregation in Rust. Define overflow handling for aggregates explicitly; do not cast `u64` to `i64`. Decide an exact aggregate encoding before schema acceptance.

Index time-based expiry and common queries: receive time, exporter plus time, address plus observation time, and bucket/dimensions for aggregates. Measure each index's write and storage cost. Avoid indexing every field. Raw records need stable IDs because exporter sequence numbers are not unique flow-record keys.

## Rollups and retention

Start with configurable short raw retention and a 30-day aggregate target. The exact defaults remain a product decision pending measurements. Aggregate ingestion in the same transaction as raw inserts or use an idempotent, checkpointed rollup worker. Test retries so records are not counted twice. Include provenance and sampling policy in grouping; cap conversation dimensions to avoid unbounded cardinality.

Delete expired data in bounded batches; monitor free space, WAL size and checkpoint latency. Do not schedule a full VACUUM in the receive loop. Size storage from measured records/second multiplied by row/index bytes and retention, plus aggregates, WAL and backup headroom. Set an explicit disk budget and behavior at the limit.

## Migrations, backup and recovery

Version migrations and test upgrades from every supported schema. Back up before destructive transformations and keep failure rollback explicit. Use a consistent SQLite backup mechanism or a controlled quiescent snapshot; copying the main database alone during WAL activity is not a backup plan. Restore to a temporary location and verify schema, integrity and representative totals before relying on a backup.

Required tests: missing/null fields, IPv6 and address reuse, maximum unsigned counters, atomic batch failure, repeated rollup execution, migration checksum mismatch, retention boundaries, disk errors, crash/restart, concurrent reads and checkpoint growth. Benchmark the complete writer path before claiming throughput or retention capacity.

## Crashes and a full disk

- **Each batch is one transaction.** Its flows, minute rollups and exporter counters are
  committed together or not at all. `flows_written` counts flows only after their batch has
  committed.
- **A killed process** leaves a database that opens and passes `PRAGMA integrity_check`. Every
  batch committed before the kill is kept. The batch being written is either complete or
  absent.
  - This is tested by killing a writing child process four times on one database.
  - Power loss is not tested. With `synchronous=NORMAL` in WAL mode, SQLite may lose the last
    commits on power loss.
- **Upgrades:** each schema migration runs in one transaction together with its
  `schema_migrations` row. A process killed part-way through leaves the previous schema and the
  data unchanged, and the next start applies the migration normally.
  - This is tested by killing a process during migration 11 (its own SQL followed by a long
    write in the same transaction).
  - Upgrades from every older schema version are also tested to end with the same schema as a
    new database.
- **When the disk is full** (SQLITE_FULL), the failed batch is lost.
  - `write_errors` counts the failed batch and `flows_failed` counts its flows. `last_error`
    says "database or disk is full". The metrics are `ono_store_write_errors_total` and
    `ono_store_flows_failed_total`.
  - Right after the failure, the writer makes room. It deletes one step of the oldest raw flows
    (at most 50,000) and runs a truncating WAL checkpoint. This is counted in `full_prunes` and
    `ono_store_full_prunes_total`.
  - Minute rollups are kept, so charts and top lists keep their history. New traffic is stored
    again as soon as there is room.
  - Reads and the dashboard keep working throughout.
- **How the full disk is tested:** by capping the database's page count, which makes SQLite
  answer SQLITE_FULL. A real filesystem running out of space, where the WAL file can't grow
  either, is not tested.
