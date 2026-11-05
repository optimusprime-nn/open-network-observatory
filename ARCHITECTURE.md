# Architecture

## Current implementation

| File | Actual role |
| --- | --- |
| `Cargo.toml` | Virtual workspace, resolver 3, Rust 2024, version 0.1.0, Apache-2.0 |
| `crates/ono-core/src/lib.rs` | `Device` and `ipv4_hosts`; three CIDR tests |
| `crates/ono-core/src/netflow.rs` | `Flow`, `Decoder`, private template map; four decoder tests |
| `crates/ono-cli/src/main.rs` | Argument dispatch, sequential TCP scanner, blocking UDP loop |
| `src/main.rs` | Preserved standalone HTTP telemetry prototype, outside the Cargo targets |

There are no third-party Rust dependencies. Tokio, rusqlite, Axum and Leptos are future choices, not installed libraries.

```text
scan CIDR -> ipv4_hosts (max 4096) -> sequential TCP connects -> stdout

collect-v9 -> blocking UdpSocket -> Decoder -> Vec<Flow> -> stdout
                                     |
                      HashMap<(exporter IP, source ID, template ID), Template>
```

`ipv4_hosts` excludes network/broadcast addresses for prefixes through /30, includes both /31 addresses and the /32 address, and rejects oversized target sets. There is no scan scheduler or persistent inventory. `Device` contains an IP and a list of open TCP ports; it is not a durable identity model.

`Decoder::decode(SocketAddr, &[u8])` returns `Result<Vec<Flow>, String>`. Flow fields are optional where absent, with exporter socket, source ID and exporter Unix seconds retained. The decoder reads templates and data, skips unknown templates and options, and expires cached templates after 1,800 seconds of inactivity when another packet arrives. Data use refreshes expiry. Template keys intentionally omit exporter source port.

Limits include 65,535-byte input, at most 128 fields/template, 4,096-byte records, and rejection after more than 10,000 decoded records. Expiry is not a cache-size cap; new exporter/template keys can accumulate. Header count, uptime and sequence are not interpreted. A malformed later FlowSet can leave earlier template updates installed. Options semantics, sampling, restart handling and protocol health metrics are missing.

The CLI uses no async runtime, queues, database or HTTP server. It blocks while printing flows. Receive/bind errors use `expect`. The old HTTP prototype is preserved for provenance only: Linux interface counters and neighbor output are unrelated to NetFlow ingestion, other OS interface sampling is empty, and its FreeBSD comment overstates implemented behavior.

## Planned architecture

```text
explicit discovery scope -> bounded workers -> observations -----+
                                                               |
exporters -> UDP receiver -> v9 decoder -> normalized events -----+
                                  |                            |
                        bounded template cache                 v
                                                   bounded ingestion queue
                                                               |
                                                    single SQLite writer
                                                               |
                                                   inventory + aggregates
                                                               |
                                                   query API -> dashboard
```

These are future boundaries. Separate blocking storage from reception, bound queue/cache/discovery memory, and expose overload drops. UDP has no reliable application backpressure. Decide a measured drop policy and keep discovery resource budgets independent of collection. Add shutdown deadlines and explicit transaction semantics.

Normalized events should retain collector receive time, available exporter times, interface IDs, sampling and field widths. Missing values stay missing. Addresses are observations with validity intervals, not permanent device IDs; correlation needs evidence and must handle IP reuse, NAT and multiple interfaces.

Keep parsing OS-independent. Add platform adapters only when real needs arise. NetFlow v9 is first, IPFIX next, sFlow separately. Windows and Linux CI are baseline targets; native FreeBSD and appliance verification remain separate gates. See the storage and platform plans for future contracts and acceptance criteria.
