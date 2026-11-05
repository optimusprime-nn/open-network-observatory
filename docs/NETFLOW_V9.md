# NetFlow v9 protocol notes

Source inspected: `crates/ono-core/src/netflow.rs`. Template/data decoding and IPv4/IPv6 extraction exist. Cache keys are exporter IP, source ID and template ID. Expiry is 30 minutes of inactivity and is refreshed by both templates and data. Limits exist for packet size, fields/template, record width and decoded record count, but there is no global cache capacity limit.

Known gaps: options and unknown templates are skipped; header count/uptime/sequence are ignored; no sampling semantics, restart invalidation or health counters exist. Cache mutations are not rolled back if a later FlowSet is invalid. Template padding accepts short zero tails; data padding is limited to three zero bytes, but tiny records can make padding ambiguous. The existing four decoder tests cover one IPv4/byte-count example, bad FlowSet length, truncation and an unknown template; IPv6 and exporter isolation have implementation paths but lack dedicated existing tests.

## Wire-format reference

NetFlow v9 uses a 20-byte network-order header: version, count, system uptime, Unix seconds, sequence number and source ID. Count describes records, not bytes. A FlowSet starts with ID and length, including its header. ID 0 carries templates, ID 1 options templates, and IDs 256+ identify data templates. Template fields specify type and length; options distinguish scopes from options. Data decoding needs the corresponding template. FlowSets may have padding. The sequence number counts export packets, unlike IPFIX's data-record sequence semantics. Scope templates by exporter address and source ID rather than template ID alone. These facts follow [RFC 3954](https://www.rfc-editor.org/rfc/rfc3954), particularly sections 5â€“7. NetFlow v9 is distinct from IPFIX and sFlow; do not reuse their layouts or field rules blindly.

## Proposed decoder policy and tests

The following are project requirements to verify or implement, not claims about current behavior:

1. Require a complete header and version 9. Use checked offsets and arithmetic; reject a FlowSet shorter than its header, extending past the datagram, or making no forward progress.
2. For each template, validate field count and total record width against explicit limits. Reject zero-width records. Replace templates atomically only after full validation.
3. Cache by collector context, exporter address, source ID and template ID. Record the transport source port for diagnostics; decide its role in identity after testing exporter port changes.
4. Bound cache size globally and per exporter; expire inactive entries; invalidate relevant state on credible exporter restart evidence. Test source-ID collisions across exporters.
5. Count unknown-template data drops. Initially discard unknown-template records rather than buffering without limits. Distinguish unsupported options from malformed options.
6. Decode recognized fields only at supported widths. Skip structurally valid unknown fields using their declared lengths. Preserve absent ports, counters and timestamps as missing.
7. Handle padding only at a legal record boundary, based on the template width and FlowSet length. Test short templates where zero-valued records resemble padding; do not strip every trailing zero byte.
8. Preserve 64-bit unsigned counters. Carry sampling metadata and interface IDs when supported; never silently extrapolate sampled counts.
9. Keep collector receive time alongside exporter timestamps. Test uptime rollover and clock movement before deriving absolute start/end times.
10. Maintain per-exporter sequence diagnostics with modular arithmetic and a reorder tolerance. A gap is a diagnostic, not proof of an exact number of lost flow records. Test duplicate packets, out-of-order packets, wraparound and restart separately.

## Fixture matrix

Include template plus data in one datagram; data before template; template refresh and replacement; exporter and source-ID isolation; IPv4 and IPv6; 32/64-bit counters; omitted optional fields; unknown valid fields; truncated headers/templates/data; invalid FlowSet lengths; oversized field counts; legal padding; malformed options; restart and sequence wraparound.

Use synthetic fixtures with expected decoded values and explicit error/drop outcomes. Add a fuzz harness when source interfaces are known. Keep live captures out of the repository unless sanitized and licensed. Initial UDP exposure should remain local; deployment requires exporter allowlists, appropriate firewall rules and resource limits.
