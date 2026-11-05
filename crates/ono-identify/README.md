# ono-identify

Per-host identification probes and device classification for Open Network
Observatory. Every network call is a blocking function with an explicit
timeout, meant to run in discovery's worker pool, and each has an `_at`
variant that takes an explicit `SocketAddr` (used by the loopback tests).
Parsers are pure functions over byte slices with checked offsets and bounded
allocation.

Not wired into `ono` discovery yet.

## What is implemented

| Probe | Function(s) | Notes |
|---|---|---|
| OUI vendor | `Oui::builtin`, `Oui::parse_csv`, `Oui::load_csv`, `Oui::load_state_dir`, `Oui::lookup`, `Oui::identify`, `normalize_org` | Built-in table is a **convenience subset** (~110 well-known MA-L prefixes). For full coverage put the IEEE `oui.csv` (and optionally `mam.csv`, `oui36.csv`, `iab.csv`) in ONO's state directory. Longest prefix: MA-S 36 bit > MA-M 28 bit > MA-L 24 bit. Locally administered MACs report `vendor = None, randomized = true`; QEMU `52:54:00` and Docker `02:42` are flagged as conventional local prefixes. |
| NetBIOS | `netbios_names(ip, timeout)` | RFC 1002 node status request for `*`, UDP 137. Computer name, workgroup, unit-ID MAC, full name table. |
| mDNS | `mdns_query_host(ip, timeout)`, `mdns_browse(local_ip, window)` | Legacy-unicast queries with the QU bit: reverse PTR, `_services._dns-sd._udp.local`, then instance PTRs of the learned service types. Collects hostname, service types, instance names and TXT model hints (`model`, `am`, `md`, `fn`, `ty`, `usb_mdl`, ...). Full DNS codec in `dns` (compression, strictly-backward pointers, length and count limits). IPv4 only. |
| SSDP / UPnP | `ssdp_search(local_ip, window)`, `fetch_description(resp, timeout)` | M-SEARCH `ssdp:all` to 239.255.255.250:1900 from a chosen interface (sent twice), replies de-duplicated. The description is fetched only from `http://` URLs whose host is the replying IP; body capped at 64 KiB; root device's friendlyName, manufacturer, modelName, modelNumber, modelDescription, deviceType. |
| HTTP | `http_title(ip, port, timeout)` | `GET /` with `Host`, `Connection: close`; 16 KiB head, 32 KiB body; `Content-Length` and chunked supported. Returns status, `Server`, `<title>`, `WWW-Authenticate` realm, redirect `Location` (not followed). |
| SSH | `ssh_banner(ip, timeout)` | Reads the RFC 4253 identification line (skipping preamble lines); sends nothing. `os_hint()` for Ubuntu/Debian/Raspbian/FreeBSD/Windows/RouterOS/Cisco/Comware/Dropbear. |
| Classification | `guess(&Evidence) -> Guess` | Scored rules over all of the above plus open ports; every rule is listed in the `classify` module docs. Returns kind, score, model, OS and the reasons that fired. |

Dependencies: `ono-core` (for `Mac`, `DeviceKind`) and `socket2` (already in
the workspace lock; used only to set the outgoing multicast interface and TTL,
which std cannot do).

## Not implemented

- TLS: no ClientHello / certificate subject parsing; `http_title` on a TLS
  port simply returns `None`.
- IPv6 for NetBIOS (does not exist) and for mDNS reverse lookups (`ip6.arpa`)
  and multicast browse (`ff02::fb`).
- HTTP redirects are reported, not followed; no HTTP keep-alive or
  compression.
- mDNS browse listens only for unicast replies to its own port (legacy
  unicast); it does not bind 5353 or join the group, so responders that answer
  only by multicast are missed.

## Tested vs untested

Tested (all on loopback or as pure functions, `cargo test -p ono-identify`):
DNS codec round trips against hand-assembled bytes (RFC 1035 4.1, 4.1.4;
RFC 6762 5.4), pointer loops, forward pointers, oversized names and counts,
truncation; NetBIOS request bytes and response parsing; CSV quoting (quoted
commas, `""`, embedded newlines, BOM, unterminated quotes); OUI longest-prefix
and randomized-MAC behavior; organization name normalization; fake UDP
NetBIOS / mDNS / SSDP responders and fake TCP HTTP / SSH servers (including
silent hosts and timeouts); deterministic mutation fuzzing of every parser.
The multicast send paths are exercised by pointing the `_at` variants at a
unicast loopback responder; actual multicast delivery is not tested.

**Untested against real devices:** every probe. Response layouts follow the
RFCs / UPnP Device Architecture and commonly documented behavior (Windows vs
Samba unit IDs, Apple TXT keys, printer `ty=`), but none of it has been checked
against captures from real Windows, Samba, Apple, Avahi, printer, router or
camera responders. The classification weights are hand-assigned heuristics,
not measured against a labeled device corpus. The built-in OUI subset was
written from memory of well-known assignments; the IEEE CSV is authoritative.
