# Architecture

```text
                        ┌──────────────── ono (one process) ────────────────┐
 exporters ──UDP 2055──▶│ receiver thread ─▶ bounded queue ─▶ v9 decoder   │
                        │                     (drops counted)    │          │
                        │                                        ▼          │
 subnets  ◀─ICMP/TCP──  │ discovery engine ─▶ observations ─▶ store queue   │
 ARP table ◀──read───── │  (scheduled /         (MAC, ports,      │         │
 SNMP agents ◀─UDP 161─ │   on demand)           SNMP facts)      ▼         │
                        │                              single SQLite writer │
                        │                              (batched, WAL)       │
                        │                                        │          │
 browser ◀──HTTP 8787── │ axum API + embedded dashboard ◀─ reader conn      │
                        └────────────────────────────────────────────────────┘
```

## Crates

| Crate | Files | Role |
| --- | --- | --- |
| `ono-core` | `netflow/` (decoder, `builder`, `field`, `sequence`), `collector.rs`, `scan.rs`, `inventory.rs`, `lib.rs` | Protocol decoding and pipelines with no I/O policy and no third-party dependencies |
| `ono-snmp` | BER codec, client (v1/v2c/v3 USM), MIB walkers | Talks to devices; returns plain structs |
| `ono-store` | `schema.rs`, `ingest.rs`, `query.rs` | SQLite persistence, identity resolution, link building, API queries |
| `ono` | `main.rs` (CLI), `discovery.rs`, `snmp.rs`, `net.rs`, `web.rs`, `config.rs`, `service.rs`, `demo.rs`, `ui/` | The product binary |

`src/main.rs` at the repository root is the original telemetry prototype, kept for provenance and
not built.

## Decoder (ono-core::netflow)

`Decoder::decode_at(exporter, datagram, now)` validates the whole datagram against an immutable
view of state first and only then commits template, sampling and sequence changes, so a
malformed packet never changes state. Templates are keyed by exporter IP + source ID + template
ID, capped globally and per exporter (LRU eviction), and expire after inactivity. Options
templates are decoded; sampling interval/algorithm/sampler records are applied to later flows,
which carry `sampling_interval: None` when unknown. Sequence numbers are classified as in-order,
gap, late, duplicate or restart; a restart (uptime reset or far backwards jump) drops that
exporter's templates. See [NetFlow notes](docs/NETFLOW_V9.md).

## Collection pipeline (ono-core::collector)

A receiver thread reads UDP and `try_send`s into a bounded channel; a decoder thread drains it
and hands events to a sink. Overload is dropped at the queue and counted. `stop()` drains and
joins. In the daemon the sink only `try_send`s into the store's queue, so storage never blocks
reception either.

## Storage (ono-store)

One writer thread commits batches (size or age bound) in single transactions; flow inserts and
minute rollups happen in the same transaction, so rollups cannot double count on retry. Readers
use a separate WAL connection. Identity: a MAC match wins, then the SNMP system name, then the
address — unless the stored MAC for that address differs (reassignment, recorded in
`address_history`). After each discovery run, devices whose MACs are all randomized (locally
administered) and that do not answer SNMP are merged into the oldest of them when they share a DNS
name, or when one took over an address the other held within the last day (`merge.rs`): phones
that pick a random MAC per network or now and then stay one device. Factory MACs are never merged
this way. When an address moves to another device the old one stops naming it as its primary address (it is shown by another address it holds, or its MAC), and a device that was only that address (no MAC, name, SNMP or user settings) is folded into the new holder. LLDP and CDP entries for one switch port (one of each) are one cable to one
device and share what each knows (NX-OS gives a Linux lldpd's LLDP entry an address but no name,
and its CDP entry the name but no address); a neighbour's name is kept on the device it resolves to
and devices made earlier from that name alone are folded in. A Linux neighbour advertising Bridge
(a hypervisor's vmbr0) is a server, not a switch. A hypervisor API (Proxmox VE `proxmox.rs`, VMware vSphere `vmware.rs`, both stored by `hypervisor.rs`) is configuration, not evidence: the host's NIC MACs and configured addresses fold every device holding them into one, and each guest gets a `vm` link (high) from its host whose port names the bridge or port group, its NICs and the VLAN; for 6 hours after the last read such a guest is not placed by FDB or the MAC-prefix rule. SNMP facts produce links: LLDP/CDP (high), FDB edge ports with ≤2 MACs
(medium, uplinks excluded), ARP adjacency (low, drawn only when nothing better exists).
Retention deletes in bounded batches; a size budget prunes the oldest raw flows.

## Discovery (ono::discovery)

Per pass: expand targets (configured or attached subnets, minus exclusions, capped), probe each
with ICMP and TCP using a worker pool (IPv4, and IPv6 prefixes from /112; larger IPv6 prefixes
only set the scope), merge the OS neighbor caches (ARP, then IPv6 neighbors inside the scope or
sharing a MAC with a host already found, which are then probed too), then resolve names and query
SNMP in parallel, and hand all observations to the store in one job. A separate poller refreshes
SNMP interface counters for rates.

## API and UI (ono::web, ono/ui)

Axum on a Tokio runtime; store calls run on the blocking pool. Optional bearer token (constant
time compare), CSP and no-store headers. The dashboard is three static files compiled into the
binary; all network-sourced strings are inserted as text nodes. The map is a canvas
force-directed layout with drag-to-pin, zoom/pan, filters and animated traffic on links.

## Platforms

Windows: service via the SCM (`ono service install`), logs to `%ProgramData%\ONO\ono.log`.
FreeBSD/OPNsense: rc.d script and MVC plugin under `packaging/freebsd` and `opnsense/`. Parsing
and storage are OS-independent; only ICMP, ARP-table reading and service management differ.
