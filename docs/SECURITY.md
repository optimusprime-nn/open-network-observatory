# Security

## Model

ONO runs with enough privilege to probe the network (LocalSystem as a Windows service, an
unprivileged `ono` user on FreeBSD/OPNsense). It holds secrets (API token, SNMP communities and
v3 passwords, webhook/ntfy URLs, SMTP password, TLS key) and receives untrusted UDP (flows,
syslog, traps) and responses from untrusted hosts (SNMP, mDNS, SSDP/UPnP, HTTP/SSH banners).

What protects what:

| Boundary | Protection |
| --- | --- |
| Accounts | Optional until the first account is created (from this machine). Then: argon2id password hashes; sessions and API tokens are 256-bit random values stored only as SHA-256; session cookie HttpOnly, SameSite=Strict, Secure under TLS, 7-day lifetime; admin and read-only viewer roles; last administrator protected; failed sign-ins limited per IP and per user name, with equal-cost failures for unknown names; audit log of sign-ins and administrative changes. `ono user passwd` resets a password from the console. |
| Single sign-on | OpenID Connect code flow with PKCE (S256), `state` and `nonce`; flows single-use, 5-minute, bound to the starting browser by an HttpOnly cookie and to the configured issuer/client/redirect. Discovery must name the configured issuer and keep endpoints on its origin; HTTPS only (loopback excepted); no redirects followed; bounded responses. ID tokens RS256/ES256 only, checked against the issuer's JWKS with issuer, audience, azp, expiry and nonce; `none`/HMAC refused. Accounts bound to (issuer, `sub`), never linked by name or email; roles only from listed groups, refused otherwise; disabled ONO accounts stay locked out. Details: [SSO.md](SSO.md). |
| Browser → API | `Host` must be a known name (loopback, listen/local addresses, machine name, `[server] allowed_hosts`) — blocks DNS rebinding. State-changing requests with a foreign `Origin`, `Origin: null` or `Sec-Fetch-Site: cross-site` are refused — blocks CSRF. Optional bearer token, required for non-loopback listeners; compared in constant time. CSP without inline script, `frame-ancestors 'none'` + `X-Frame-Options: DENY` unless `[server] frame_ancestors` allows a parent. |
| API → filesystem | `storage.path`, `server.cert`, `server.key` and `oidc.client_secret_file` are not editable over the API; UNC/network paths are refused. |
| API → network | On-demand discovery is limited to the configured (or attached) networks, so SNMP credentials go only where the administrator scoped them. Alert webhooks/ntfy may not resolve to loopback, link-local (incl. cloud metadata) or multicast addresses unless `[alerts] allow_local_destinations`. UPnP descriptions are fetched only from the IP that answered SSDP. |
| Untrusted input | Parsers use checked offsets and bounded caches; every decoder is mutation-fuzzed in the unit tests; syslog/trap receivers survive a parser panic. |
| Local users | Windows: `%ProgramData%\ONO` is restricted to SYSTEM and Administrators at install and at each service start. Unix: config and TLS key are written mode 0600; FreeBSD package uses root:ono 0640/0750. |
| Storage | All SQL values are bound parameters; formatted SQL fragments are compile-time constants. Tables are bounded by retention and size limits. |
| Backups | The database (password hashes, inventory, flows, audit log) is downloadable by administrators only; each download is audited. The snapshot is written next to the database inside the protected state directory, streamed, then deleted. `ono restore` verifies integrity and schema version, refuses while the database is open, and keeps the previous file. |
| Service checks | Defined by administrators only (viewers can read them, so do not put secrets in targets); URLs with `user:password@` are refused. Each probe makes one connection with a timeout (200 ms-30 s); HTTP follows at most 5 redirects and reads at most 1 MiB; the DNS parser uses checked offsets and bounded pointer chasing and is mutation-tested. TLS checks verify against Mozilla's roots (webpki-roots) and only skip trust when `insecure` is set; handshake signatures are always verified. Checks are not subject to the alert destination filter: they are meant to reach your own network. At most 1000 checks. |
| Configuration backups | Profiles (credentials, key and password file paths, commands) live only in the config file: redacted in `GET /config`, and `PUT /config` refuses any change to them, to `backups.ssh_program` and to `backups.known_hosts`. Jobs only name a profile; their targets are checked per kind (no leading `-`, no `user:password@`). SSH runs the system OpenSSH with `-F none`, no agent/X11/port forwarding, host keys trusted on first use in ONO's own known-hosts file, the target after `--`; passwords reach ssh through `SSH_ASKPASS` (this binary) in that process's environment, never argv, and only password prompts are answered. HTTP and OPNsense fetches follow no redirects. Output is bounded (8 MiB, stderr 16 KiB) and every fetch has a deadline. Stored configurations contain device secrets: version text and diffs are administrator-only and each read is audited; they are part of the database and its backup. At most 500 jobs. Interactive sessions type the enable password only after the device prompts for it and replace it in error messages; the enable password is redacted like the login password. |
| Per-site permissions | An account (viewer or administrator) can be limited to some sites. Requests from it are refused unless the route is on an explicit list (default deny, checked in the authentication middleware before any handler), and each listed route narrows its answer to the devices at those sites: device lists and searches filter in SQL; events and logs by their device's site; the map, traffic and flows by the devices and their known addresses; checks, backup jobs, versions and compliance results by their device. Objects outside the sites answer 404 rather than 403. Rows without a device (and devices without a site) are outside every limit. A limited administrator can edit, delete, wake and scan their own devices and only assign their own sites; they cannot create or change backup jobs (a job aims stored credentials at a target) or service checks (a check makes ONO connect to any host), ping or trace other addresses, manage accounts, settings, discovery, alerts, reports, exporters, metrics, the database copy or other users' tokens, and they do not count as an administrator for the last-administrator protection. Site names are matched ASCII case-insensitively and exactly (a comma is part of a name). The limit is read from the account at every request, so a change applies at once to its sessions and tokens. Accounts created by single sign-on start without a limit. |
| Configuration compliance | Rules hold patterns only (no secrets) and are readable by viewers; results show viewers pass/fail and counts, while the offending lines (configuration text) and the rule dry run are administrator-only. Events and alert messages name the rule and the number of offending lines, never the lines. Patterns are linear-time globs with length and count limits; at most 200 rules. Rule changes and checks are audited. |
| Exports and reports | CSV cells a spreadsheet would run as a formula (leading `=`, `+`, `-`, `@`) are prefixed with `'`. HTML reports escape all network-supplied text and contain no script or external resources. Imports are validated completely before anything is written. |

Not provided: LDAP sign-in, sign-on logout at the provider (back-channel/RP-initiated), per-device permissions, HTTPS by default (enable `[server] tls`;
the UI warns on plain HTTP from another machine), SNMPv3 USM receive-side time-window checks
for requests ONO sends (it is the client there), authenticated syslog (use `allow` lists). SNMP traps: v1/v2c are filtered by community; v3 traps/informs are authenticated (and decrypted) per configured USM user, with a 150 s window, bounded key cache and per-source failure budget.

## Audit, November 5, 2026

An independent review of `main` at 938f3ee (code reading, live PoCs on loopback, ~300k-iteration
mutation fuzzing of every parser, `cargo audit`). Findings and status:

| ID | Severity | Finding | Status |
| --- | --- | --- | --- |
| ONO-1 | Critical | No Host/Origin checks: DNS rebinding and CSRF could drive the open loopback API from any website | Fixed: Host allow-list, Origin/Sec-Fetch-Site checks; PoCs now get 421/403 |
| ONO-2 | High | `PUT /config` could point the database/cert/key at arbitrary or UNC paths (LocalSystem SMB auth, file overwrite) | Fixed: paths not API-editable; UNC refused; numeric limits capped |
| ONO-3 | High | On-demand discovery to any address sent SNMP communities to an attacker host | Fixed: targets must lie inside the discovery networks |
| ONO-4 | High | RFC 3164 parser sliced a `str` at a non-character boundary: one datagram stopped syslog | Fixed + regression test; receivers catch parser panics |
| ONO-5 | High | `%ProgramData%\ONO` (config secrets, TLS key) readable by all local users | Fixed: icacls at install and service start (SYSTEM + Administrators) |
| ONO-6 | Medium | Alert destinations could target local/metadata services (SSRF) | Fixed: loopback/link-local/multicast refused unless allowed |
| ONO-7 | Medium | Dashboard could be framed (clickjacking) | Fixed: `frame-ancestors`/`X-Frame-Options` |
| ONO-8 | Low | SNMP salt/request-id seed from clock and a stack address | Fixed: seeded from the OS random source |
| ONO-9 | Low | Token length timing leak; token over plain HTTP | Fixed compare; UI warns on plain HTTP; HTTPS optional |
| — | Info | `cargo audit`: 0 advisories; no SQL injection; no DOM XSS (text nodes only); SSDP fetch guard sound; ICMP `unsafe` sound | — |
| — | Info | HTML title/element extraction can take ~1 s on a crafted 64 KiB description | Open (bounded by size caps) |

Report suspected vulnerabilities privately to the repository owner rather than in a public issue.
