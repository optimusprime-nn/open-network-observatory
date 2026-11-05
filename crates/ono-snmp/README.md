# ono-snmp

Minimal blocking SNMP client and MIB walkers used by ONO discovery.

## Implemented

- **BER codec** (`ber`, std only): INTEGER, OCTET STRING, NULL, OBJECT IDENTIFIER, SEQUENCE,
  IpAddress, Counter32, Gauge32, TimeTicks, Opaque, Counter64 and the noSuchObject /
  noSuchInstance / endOfMibView exceptions. Definite lengths only (at most 4 length octets),
  every TLV bounds-checked against its parent, nesting limited to 8, OIDs limited to 128 arcs
  with minimal sub-identifiers. Unsigned types accept the common agent bug of a missing leading
  zero octet. Malformed input returns an error; a deterministic mutation-fuzz test checks that
  no decoder panics.
- **PDUs** (`pdu`): GetRequest, GetNextRequest, GetBulkRequest, Response, Report (Set, Inform
  and SNMPv2-Trap decode only; SNMPv1 Trap is rejected). v1/v2c community messages and v3
  messages. At most 4096 varbinds per PDU.
- **Client** (`Client`): `get`, `get_next`, `get_bulk`, `walk` (GetBulk on v2c/v3, GetNext on
  v1; stops at subtree end or endOfMibView; halves max-repetitions on tooBig; fails on
  non-increasing OIDs and past `max_walk_rows`, default 100,000). Request IDs (and v3 msgIDs)
  are matched and anything else received is ignored. Timeouts and retries per `ClientConfig`.
- **SNMPv3 USM** (`usm`): engine discovery, RFC 3414 password-to-key and key localization,
  HMAC-MD5-96, HMAC-SHA-96, HMAC-SHA-256-192 (RFC 7860), CBC-DES and CFB128-AES-128
  (RFC 3826). Re-synchronises once on notInTimeWindow and rediscovers once on
  unknownEngineID. Reports surface as `Error::Report(ReportKind)`.
- **MIB walkers** (`mib`): `system`, `interfaces` (ifTable + ifXTable), `ip_addresses`
  (ipAddrTable + ipAddressTable), `arp_table` (ipNetToMediaTable + ipNetToPhysicalTable),
  `lldp_neighbors` (LLDP-MIB, falling back to LLDP-V2-MIB), `cdp_neighbors`, `fdb`
  (Q-BRIDGE preferred, BRIDGE-MIB fallback, dot1dBasePortIfIndex mapping),
  `classify_hints` + `classify` (device-kind heuristic) and `vendor_from_enterprise`.
  Absent tables give empty results; absent columns give `None`, never zero.
- **`probe`**: try a list of credentials against one host, return the first working client
  with its `SystemInfo`.

## How it is tested

`cargo test -p ono-snmp` runs everything on loopback only:

- BER/PDU round-trips, malformed-input cases and byte-exact encodings checked against
  hand-assembled v1 GetNext, v2c GetRequest (sysDescr.0, community `public`) and v2c GetBulk.
- RFC 3414 A.3 key-localization vectors (MD5, SHA-1). The SHA-256 vector was computed
  independently with Python's `hashlib` (RFC 7860 publishes none). HMAC truncation against
  RFC 2202 / RFC 4231 case 1; AES-CFB against NIST SP 800-38A; DES-CBC against the FIPS 81
  example.
- An in-process fake agent (`src/tests/agent.rs`, UDP on 127.0.0.1:0) serving a
  `BTreeMap<Oid, Value>` over v1, v2c and v3 (all auth/priv combinations above), with modes
  for dropped requests, stray datagrams, looping agents and tooBig. Every walker runs against
  a synthetic switch fixture.

## Not tested / not implemented

- **Nothing here has been run against a real SNMP agent or device.** The fake agent uses this
  crate's own codec and USM code, so it proves self-consistency and RFC test vectors, not
  interoperability with net-snmp, Cisco, Juniper, MikroTik or others.
- The LLDP-V2-MIB column layout and the CDP capability bits above 0x40 come from the MIB
  documents and have not been seen on the wire.
- `classify` is a heuristic over sysObjectID, sysDescr, sysServices, FDB presence,
  ipForwarding and Printer-MIB presence; it has not been validated on a device corpus.
- Not implemented: SetRequest sending, traps/informs, 3DES and AES-192/256 privacy (and the
  key-extension schemes they need), receiver-side USM time-window enforcement, contexts other
  than the default, Cisco per-VLAN community indexing (`community@vlan`) for FDB, and zeroizing
  key material in memory.
- One `Client` owns one socket; concurrent calls on the same client can steal each other's
  responses. Use one client per thread.
- On Windows a socket receive timeout that races an arriving datagram can lose that datagram;
  the client then treats the attempt as timed out and retries.
