# ono-snmp

Minimal blocking SNMP client and MIB walkers used by ONO discovery, plus the protocol side of
ONO's trap/inform receiver.

## Implemented

- **BER codec** (`ber`, std only): INTEGER, OCTET STRING, NULL, OBJECT IDENTIFIER, SEQUENCE,
  IpAddress, Counter32, Gauge32, TimeTicks, Opaque, Counter64 and the noSuchObject /
  noSuchInstance / endOfMibView exceptions. Definite lengths only (at most 4 length octets),
  every TLV bounds-checked against its parent, nesting limited to 8, OIDs limited to 128 arcs
  with minimal sub-identifiers. Unsigned types accept the common agent bug of a missing leading
  zero octet. Malformed input returns an error; a deterministic mutation-fuzz test checks that
  no decoder panics.
- **PDUs** (`pdu`): GetRequest, GetNextRequest, GetBulkRequest, Response, Report (Set, Inform
  and SNMPv2-Trap decode only). v1/v2c community messages and v3 messages. At most 4096
  varbinds per PDU. The SNMPv1 Trap-PDU (RFC 1157 4.1.6, tag 0xA4) has its own
  `encode_v1_trap` / `decode_v1_trap` and `TrapV1::to_v2_varbinds` (RFC 3584 3.1:
  `sysUpTime.0`, `snmpTrapOID.0` = `snmpTraps.(generic+1)` or `enterprise.0.specific`, the
  original varbinds, then `snmpTrapAddress.0` = agent-addr and `snmpTrapEnterprise.0`;
  `snmpTrapCommunity.0` is left out because it is a secret). `decode_community` still
  refuses tag 0xA4.
- **Notification receiver** (`notify::Receiver`, no socket): one datagram in, an `Outcome`
  out (`Accepted` with an optional inform acknowledgement, `Report` to send back, or
  `Rejected(reason)`), with counters in `notify::Stats`.
  - v1 Trap-PDU and v2c SNMPv2-Trap/InformRequest, filtered by community (constant-time
    compare; empty list = any). v1 traps are translated as above; `agent_addr` is reported
    separately and is not authenticated.
  - SNMPv3 traps: the sender is authoritative, so keys are localized with the message's
    msgAuthoritativeEngineID. Users may be pinned to one engine ID. A per-(user, engine)
    high-water mark of (boots, time) rejects replays older than 150 s (RFC 3414 3.2 step 7b,
    without clock extrapolation).
  - SNMPv3 informs: the receiver is authoritative. Messages for another engine ID get a
    `usmStatsUnknownEngineIDs` Report with our engine ID/boots/time (discovery); an
    authenticated inform outside the 150 s window (or with other boots) gets an authNoPriv
    `usmStatsNotInTimeWindows` Report; an accepted one gets a Response sealed at the same
    security level. The engine ID is random per `Receiver` (`80 00 00 00 05` + 8 random
    octets; enterprise 0) and boots is always 1, so senders re-discover after a restart.
  - The message's auth/priv level must equal the user's configured level exactly. Unknown
    users, wrong digests, decryption failures and level mismatches are counted and dropped
    without a Report.
  - Bounds: datagrams over 16 KiB are dropped; password-to-key runs once per configured user;
    localized keys are cached for at most 256 (user, engine) pairs, LRU, and only after a
    message authenticated; a source with 20 SNMPv3 failures or Reports in a minute is ignored
    for SNMPv3 for the rest of that minute (1024 sources tracked); at most 8 same-name users
    are tried per message.
  - `notify::encode_v3_notification` builds a v3 trap/inform as a sender would (tests).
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
- Notifications (`src/tests/notify_tests.rs`): a v1 Trap-PDU checked byte for byte against a
  hand-assembled RFC 1157 message, RFC 3584 translation for generic traps 0..=6, v3 traps with
  noAuthNoPriv and every auth/priv combination, rejection of unknown user / wrong auth or priv
  password / keys for the wrong engine / wrong level / pinned engine mismatch / empty engine,
  trap replay outside the window, the key-cache bound, per-source rate limiting, and a
  loopback inform exchange (discovery Report, notInTimeWindow Report for wrong time and
  wrong boots, authenticated encrypted Response, silent drop on a wrong password). The
  receiver and `decode_v1_trap` are mutation-fuzzed like the other decoders.

## Not tested / not implemented

- **Nothing here has been run against a real SNMP agent or device.** The fake agent uses this
  crate's own codec and USM code, so it proves self-consistency and RFC test vectors, not
  interoperability with net-snmp, Cisco, Juniper, MikroTik or others.
- The LLDP-V2-MIB column layout and the CDP capability bits above 0x40 come from the MIB
  documents and have not been seen on the wire.
- `classify` is a heuristic over sysObjectID, sysDescr, sysServices, FDB presence,
  ipForwarding and Printer-MIB presence; it has not been validated on a device corpus.
- The trap/inform receiver has only been exercised against senders built from this crate
  (`usm::seal`), not net-snmp `snmptrap`/`snmpinform` or device firmware.
- Not implemented: SetRequest sending, sending traps/informs (other than the test helper),
  3DES and AES-192/256 privacy (and the key-extension schemes they need), contexts other
  than the default, a persistent receiver engine ID / boots counter, Reports for USM
  failures other than unknownEngineID and notInTimeWindow, Cisco per-VLAN community
  indexing (`community@vlan`) for FDB, and zeroizing key material in memory.
- One `Client` owns one socket; concurrent calls on the same client can steal each other's
  responses. Use one client per thread.
- On Windows a socket receive timeout that races an arriving datagram can lose that datagram;
  the client then treats the attempt as timed out and retries.
