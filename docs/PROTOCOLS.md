# Flow export protocols

Source: `crates/ono-core/src/netflow/` (`mod.rs` shared types and state, `v5.rs`, `v9.rs`,
`ipfix.rs`, `sflow.rs`, `sequence.rs`, `builder.rs`). One `netflow::Decoder` accepts NetFlow v5,
NetFlow v9 (RFC 3954), IPFIX (RFC 7011) and sFlow version 5. It detects the protocol of each
datagram, so a single UDP socket can receive all of them. NetFlow v9 specifics are documented in
[NETFLOW_V9.md](NETFLOW_V9.md).

Every decoder is tested against synthetic fixtures built from the specifications. NetFlow v9
from OPNsense and MikroTik RouterOS has been received from real exporters (docs/VERIFICATION.md
appliance rounds); the other formats have not met a real exporter yet (see [Known gaps](#known-gaps)).

## Common rules

- **Detection** (`netflow::detect`): the first 16 bits are 5 (NetFlow v5), 9 (v9) or 10
  (IPFIX). sFlow v5 starts with the 32-bit word 5 (`00 00 00 05`), so its first two bytes are
  `00 00`. That separates it from NetFlow v5's `00 05`. The next word must be a plausible agent
  address type (0, 1 or 2). Anything else is rejected as `DecodeError::UnknownProtocol`.
  `DecoderConfig::protocols` can disable protocols, which are then rejected as
  `ProtocolDisabled`. All four are enabled by default.
- **Validate, then commit**: every datagram is parsed completely against an immutable view of
  the decoder state. Templates, withdrawals, sampling tables, IPFIX init times and sequence state
  change only if the whole datagram is accepted. A rejected datagram changes nothing.
- **Bounds**: datagrams over 65535 bytes, records over `max_records_per_packet` (flows, options
  and interface counters together), templates over `max_fields` or `max_record_len`, global and
  per-exporter template caps (LRU eviction), `max_domains` and `max_samplers_per_domain` all
  apply to every protocol. Idle templates and domains expire after `template_ttl`. Every offset
  is checked, and malformed input returns an error without panicking. Each decoder has a
  deterministic mutation-fuzz test.
- **State isolation**: templates are keyed by (protocol, exporter IP, observation domain,
  template ID), and sequence and sampling state by (protocol, exporter IP or sFlow agent,
  domain). NetFlow v9 and IPFIX state never mix, even when the IDs are equal. The exporter's UDP
  source port is not part of identity.
- **Missing stays missing**: every `Flow` field the export did not carry is `None`. Counters
  are unsigned and never extrapolated: `sampling_interval` records the 1-in-N rate, and
  `bytes`/`packets` are what the exporter reported.
- **Statistics**: the top-level `DecoderStats` counters are totals across protocols.
  `stats.netflow_v5`, `.netflow_v9`, `.ipfix` and `.sflow5` (`ProtocolStats`) split packets,
  rejections, flows and sequence diagnostics. `unknown_protocol`, `disabled_protocol`,
  `template_withdrawals`, `interface_counters` and `unsupported_records` are new.
  `malformed` counts every rejection, whatever the reason.

## Header normalisation (`PacketHeader`)

| field | NetFlow v5 | NetFlow v9 | IPFIX | sFlow v5 |
| --- | --- | --- | --- | --- |
| `count` | flow records | records incl. templates | 0 (no such field) | samples (saturating at 65535) |
| `sys_uptime_ms` | uptime | uptime | 0 (not carried) | uptime |
| `unix_secs` | export time | export time | export time | 0 (not carried) |
| `sequence` | flows sent before this datagram | export packets | data records sent before this message | datagrams |
| `source_id` | `engine_type << 8 \| engine_id` | source ID | observation domain ID | sub-agent ID |
| extra | `unix_nsecs`, `engine_type`, `engine_id`, `sampling_mode` | none | none | `Packet::agent` |

`Flow::export_protocol` names the protocol, and `Packet::protocol` does the same for the
datagram. Consumers that turn uptime into wall time must not do it for IPFIX, where
`sys_uptime_ms` is 0, or for sFlow, where `unix_secs` is 0. For IPFIX use `start_ms`/`end_ms`;
for sFlow use the collector's receive time.

## NetFlow v5

The layout is the Cisco NetFlow v5 export format: a 24-byte header and 1 to 30 fixed 48-byte
records. The datagram length must be exactly `24 + 48 * count`. Count 0, count above 30, a
short datagram and trailing bytes are all rejected.

| v5 record field | `Flow` |
| --- | --- |
| srcaddr / dstaddr / nexthop | `src` / `dst` / `next_hop` (IPv4; `0.0.0.0` is kept as sent) |
| input / output | `input_if` / `output_if` |
| dPkts / dOctets | `packets` / `bytes` |
| first / last | `first_switched_ms` / `last_switched_ms` (uptime-relative) |
| srcport / dstport, prot, tcp_flags, tos | `src_port` / `dst_port`, `protocol`, `tcp_flags`, `tos` |
| src_mask / dst_mask | `src_mask` / `dst_mask` |
| src_as / dst_as | not mapped |
| header sampling (2-bit mode, 14-bit interval) | `sampling_interval = Some(interval)` when the interval is non-zero; 0 means unknown, so `None`. The mode goes to `PacketHeader::sampling_mode`. |

## IPFIX (RFC 7011)

- Message header (section 3.1): version 10. The length must equal the datagram size (one
  message per datagram).
- Sets (section 3.3): ID 2 is a Template Set, 3 an Options Template Set (with the scope field
  count; it must be between 1 and the field count), and 256 and above are Data Sets. IDs 0, 1
  and 4 to 255 are counted in `reserved_flowsets` and skipped.
- Field specifiers (section 3.2): the enterprise bit (bit 15) means a 4-byte Private Enterprise
  Number follows. Enterprise-specific IEs are kept in the template, skipped by length when data
  is decoded, and never confused with the IANA IE of the same number.
- Variable-length fields (section 7): a declared length of 65535 means each value carries a
  1-byte length, or 255 followed by a 2-byte length. A template's minimum record length counts
  one byte per variable field. A record that runs past its Set is rejected (`TruncatedRecord`).
- Template withdrawal (section 8.1): a field count of 0 withdraws that template. A template ID
  equal to the Set ID (2 or 3) withdraws every data template or every options template of the
  domain. Withdrawals and redefinitions apply in message order, within the message too.
  Withdrawing a reserved ID (1 to 255, other than the Set ID) is rejected.
- Padding (section 3.3.1, and NetFlow v9 alike): trailing bytes shorter than the minimum record
  length (or than a template header, in template sets) are padding. Only the exporter is asked
  to zero them; some (MikroTik RouterOS) send leftover bytes, so the content is not checked,
  and FlowSets ending in non-zero padding are counted in `DecoderStats::nonzero_padding`.
  When records are shorter than 4 bytes, or contain only variable-length fields, zero padding
  looks like empty records and is decoded as records. This is the same ambiguity v9 has.

| IANA IE | `Flow` |
| --- | --- |
| 8 sourceIPv4Address, 27 sourceIPv6Address | `src` |
| 12 destinationIPv4Address, 28 destinationIPv6Address | `dst` |
| 15 ipNextHopIPv4Address, 62 ipNextHopIPv6Address | `next_hop` |
| 7 / 11 source/destinationTransportPort | `src_port` / `dst_port` |
| 4 protocolIdentifier, 5 ipClassOfService | `protocol`, `tos` |
| 6 tcpControlBits (1 byte, or 2 bytes per RFC 7125, low byte kept) | `tcp_flags` |
| 9 / 13, 29 / 30 prefix lengths | `src_mask` / `dst_mask` |
| 10 ingressInterface / 14 egressInterface | `input_if` / `output_if` |
| 61 flowDirection | `direction` |
| 58 vlanId | `vlan` |
| 1 octetDeltaCount / 2 packetDeltaCount | `bytes` / `packets` |
| 85 octetTotalCount / 86 packetTotalCount | `bytes` / `packets`, **only when the delta IE is absent** |
| 152 / 153 flowStart/EndMilliseconds | `start_ms` / `end_ms` |
| 150 / 151 flowStart/EndSeconds | `start_ms` / `end_ms` (× 1000), if no millisecond IE |
| 158 / 159 flowStart/EndDeltaMicroseconds | export time − delta, if neither of the above |
| 22 / 21 flowStart/EndSysUpTime | `first_switched_ms` / `last_switched_ms`; also `start_ms`/`end_ms` = systemInitTimeMilliseconds + uptime when the domain has reported IE 160 in options data |
| 48 samplerId, 302 selectorId | `sampler_id` (samplerId preferred) |
| 34 samplingInterval | `sampling_interval` |
| 305 / 306 samplingPacketInterval / Space | `sampling_interval = (interval + space) / interval` when exact |
| 309 / 310 samplingSize / Population | `sampling_interval = population / size` when exact |

Total counters are cumulative since the flow began. They are not per-export deltas, so summing
them across exports of a long-lived flow double counts. They are used only when the exporter
sends no delta counter, and consumers should treat such flows as cumulative. Inexact sampling
ratios (for example 3 out of 10) stay `None` rather than being rounded.

Options records (`OptionsRecord`) keep their scope and decode samplingInterval,
samplingAlgorithm, samplerId, samplerMode, samplerRandomInterval, selectorId, the RFC 5477
interval/space and size/population pairs, and systemInitTimeMilliseconds (160, kept in
`system_init_ms`). A record scoped by samplerId or selectorId updates that sampler's interval.
A record without a sampler or selector sets the domain default. Flows that carry no interval of
their own use their sampler's interval, or else the domain default.

## sFlow version 5

The structures are from the sFlow v5 specification (`sflow_version_5.txt`). All values are XDR:
32-bit big-endian words, with opaque data padded to 4 bytes. Agent address types 0, 1 and 2 are
accepted. The datagram must end exactly after `num_samples` samples, and each sample and record
length must account for its contents exactly.

| sample (enterprise:format) | handling |
| --- | --- |
| 0:1 flow_sample, 0:3 flow_sample_expanded | one `Flow` per sample (see below) |
| 0:2 counters_sample, 0:4 counters_sample_expanded | generic interface counters go to `Packet::interface_counters` |
| anything else | skipped by length, counted in `unsupported_records` |

Flow records inside a flow sample:

| record | fills |
| --- | --- |
| 0:1 sampled_header, header_protocol 1 (Ethernet), 11 (IPv4), 12 (IPv6) | Ethernet with up to two 802.1Q/802.1ad tags (the outer VLAN goes to `vlan`), IPv4 (with IHL; non-first fragments get no ports), IPv6 (hop-by-hop, routing, destination options, AH and fragment headers, at most 8), then TCP (ports, flags), UDP and SCTP (ports), ICMP and ICMPv6 (type << 8 \| code in `dst_port`, `src_port` None). `bytes` = frame_length. A header truncated by the agent's snap length fills only what is present. |
| 0:3 sampled_ipv4, 0:4 sampled_ipv6 | addresses, ports, protocol, tcp flags, tos/priority; `bytes` = IP length |
| 0:1001 extended_switch | `vlan` from src_vlan (1 to 4094) |
| 0:1002 extended_router | `next_hop`, `src_mask`, `dst_mask` |
| others | skipped by length, counted in `unsupported_records` |

When a sample has several records, the first record to supply a field wins. A flow sample with
no packet-describing record (0:1, 0:3 or 0:4) produces no flow and is counted as unsupported.
Each flow has `packets = Some(1)` and `sampling_interval = Some(sampling_rate)`, or `None` when
the rate is 0. Counters are **not** multiplied by the rate. Estimating totals (bytes × rate) is
left to consumers and must be labelled as an estimate. `input_if` and `output_if` come from the
interface fields when they use format 0 (ifIndex) and are non-zero. 0x3FFFFFFF (the agent
itself), and the "discarded" and "multiple interfaces" formats, give `None`. `unix_secs` is 0
because sFlow carries no wall clock. `template_id` is 0.

`InterfaceCounters` covers `exporter`, `agent`, `sub_agent_id`, `sys_uptime_ms`,
`sample_sequence`, `source_id_type`/`source_id_index`, `if_index`, `if_type`, `speed`,
`direction`, `admin_up`/`oper_up` (ifStatus bits 0 and 1), in/out octets, unicast, multicast,
broadcast, discards, errors, `in_unknown_protos` and `promiscuous`. A counter reported as all
ones (2^32−1 or 2^64−1) is `None`, which is how agents report counters they cannot supply.
These are cumulative interface counters. Rates require differencing successive samples, which
the decoder does not do; the store does, for interface rates and the busy-port alert.

## Sequence numbers

`sequence.rs` classifies each datagram per domain as `First`, `InOrder`, `Gap { missing }`,
`Late { behind }`, `Duplicate` or `Restart`, using modular arithmetic and the
`reorder_window`.

| protocol | sequence counts | next expected |
| --- | --- | --- |
| NetFlow v9 | export packets | previous + 1 |
| sFlow v5 | datagrams per agent + sub-agent | previous + 1 |
| NetFlow v5 | flows sent before this datagram | previous + previous datagram's `count` |
| IPFIX | data records (data and options) sent before this message, per observation domain | previous + previous message's data record count |

- `missing` and `behind` are measured in the protocol's unit: packets for v9 and sFlow, flow
  records for v5 and IPFIX. The total `DecoderStats::sequence_missing` adds the two units
  together; use the per-protocol counters for a meaningful number. A gap is an upper bound on
  loss, because late arrivals are not subtracted.
- In record units, the late window is the number of records carried by the last
  `reorder_window` datagrams, and never less than `reorder_window`. A duplicate needs the same
  sequence number and the same non-zero record count, because IPFIX messages carrying only
  templates legitimately share their sequence number with the next data message.
- IPFIX data for an unknown template makes that message's record count unknowable. The next
  message is then accepted as `InOrder`, the stream resynchronises, and no gap is invented.
- Several runs per domain (v5, v9, sFlow): some exporters send interleaved runs of sequence
  numbers under one address and source ID. OPNsense does: one NetFlow v9 export per
  interface, all through one socket with source ID 0 and one uptime clock, e.g. a LAN run at
  0x0ffb.. and a WAN run at 0x0623... Up to 8 runs are followed per domain. Each datagram goes
  to the run it fits best (duplicate, in order, least late, then smallest gap of at most 1024
  packets or 32,768 records); one that fits none, with the uptime clock not set back, starts
  another run (`First`, no gap claimed), replacing the least used run when 8 are followed.
  Runs that begin within that gap limit of each other are taken for one run with a gap, once.
- Restart: uptime going back more than 10 seconds (v5, v9, sFlow; wraparound is tolerated;
  smaller steps back happen between interleaved runs), which resets every run; for IPFIX, which
  has no uptime and keeps one run, a sequence number far behind outside the late window. A
  restart drops that domain's templates, sampling tables and IPFIX init time. A sequence number
  far behind with the uptime moving on is another run, not a restart, and keeps the templates.
  A reboot that resets the sequence to a value still inside the late window is classified as
  `Late`, not `Restart`.
- sFlow per-sample sequence numbers (flow and counter samples per data source) are not
  tracked. `InterfaceCounters::sample_sequence` is exposed so consumers can.

## Collector

`collector::Collector::start(config, sink)` listens on `config.bind`.
`Collector::start_multi(config, &extra_binds, sink)` also binds every address in
`extra_binds`. `collector::standard_extra_binds(bind)` returns the conventional IPFIX
(udp/4739) and sFlow (udp/6343) sockets on the same IP. Each socket gets its own receiver
thread, and they all feed the same bounded queue and one decoder thread. All sockets are bound
before any thread starts, so a bind failure leaves nothing running. `local_addrs()` lists every
bound address, with `bind` first. `stop()` stops every receiver, drains the queue and joins all
threads. Any port accepts any enabled protocol, because the decoder detects it.

## Builders (synthetic fixtures)

`netflow::builder` provides:

- `PacketBuilder` (v9)
- `V5Builder` and `V5Record`
- `IpfixBuilder`, `IpfixField` (enterprise and variable-length), `ipfix_varlen`,
  `STANDARD_IPFIX_V4_TEMPLATE` and `IpfixV4Record`
- `SflowBuilder`, `SflowFlowSample`, `SflowCounterSample`, `SflowRecord` (`raw_header`,
  `ethernet`, `extended_switch`, `extended_router`) and `SflowGenericCounters`
- `builder::frame` (Ethernet with optional VLAN, IPv4, IPv6, TCP, UDP and ICMP headers),
  plus the `ethernet_ipv4_tcp` and `ethernet_ipv6_udp` shortcuts

They produce well-formed datagrams unless overrides or raw bytes are added.

## Known gaps

- **No real-exporter validation.** No capture from a router, switch, softflowd, nprobe,
  pmacct, hsflowd or similar has been decoded. All fixtures are synthetic and follow the
  specifications as read.
- NetFlow v5: AS numbers are not mapped, and neither is `unix_nsecs` into flow times. A
  `0.0.0.0` next hop is reported as given.
- IPFIX: transport is UDP only, with one message per datagram. There is no SCTP or TCP and no
  template retransmission handling beyond the TTL. These are not interpreted: structured data
  (RFC 6313: basicList, subTemplateList), options scopes other than samplerId/selectorId (for
example per-interface sampling), dateTimeMicroseconds
  and dateTimeNanoseconds (154 to 157), samplingProbability (311), RFC 5103 biflow reverse
  IEs, MPLS, BGP and application IEs. Enterprise IEs are skipped, never interpreted.
- sFlow: these are skipped: host, application and other enterprise structures; extended
  gateway, user, URL, MPLS and NAT records; Ethernet, 802.11 and processor counter records;
  discarded-packet samples (sFlow 5 extension); sampled_ethernet (0:2). Per-sample sequence
  numbers are not checked for loss. Interface counters are cumulative; no rate computation.
- Storage: `ono-store` currently persists flows only. It does not yet store `export_protocol`,
  `start_ms`/`end_ms`, `vlan` or `InterfaceCounters`. That integration happens separately.
- No cargo-fuzz harness; the deterministic mutation tests run under `cargo test`.
