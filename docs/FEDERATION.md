# Federation: several ONO installations, one dashboard

Each site can run its own ONO: it discovers the local network, collects its flows, monitors its
devices, and keeps working when the link to head office is down. Any number of these **remote
collectors** report to one **central** ONO, which shows:

- every collector's devices
- whether each collector is reporting
- all their events, delivered through the central's own alert channels (webhooks, ntfy, email)

Status: implemented. It has been tested in three ways:
- in-process on loopback, over HTTP and over HTTPS with a self-signed certificate
- with two ONO processes on one PC
- with the seeded collector in `ono demo`

It has not been run between separate machines or across a WAN yet.

## How it works

- A remote collector sends a report every `interval_seconds` (default 60):
  - its devices: name, address, type, vendor, site, up/down, last seen (up to 5000)
  - a summary of its own counts: devices, flows, open alerts
  - the events since its last report (up to 500 per report; more wait for the next one)
- **Push, not pull.** The remote opens the connection, so a branch behind NAT only needs outbound
  HTTPS to the central.
- **Devices.** The central replaces that collector's device list with each report.
- **Events.**
  - Events are added to the central event stream, prefixed with the collector's name, for example
    `[branch-paris] core-sw (10.1.0.2) is down`. Alerts for them go out from the central.
  - Each event carries the remote's id. The central stores only ids above the last one it stored,
    and answers with that id; the remote moves on only after that answer. A report that fails or
    times out is sent again, and nothing arrives twice.
  - A collector's first report starts at its newest event, so its history is not replayed.
  - Events that a central received from collectors are not forwarded again.
- **Silent collectors.** A collector that has reported before and then sends nothing for
  `silent_after_minutes` (default 5, set on the central) raises **Collector silent**. Its next
  report raises **Collector reporting again**.

## Setting it up

1. On the central ONO, open **Collectors** and choose **Add collector**. Give it a name.
   - The central shows a token once, with the settings to copy.
   - The token is stored only as a SHA-256 hash.
   - Each collector has its own token. **New token** replaces it (the old one stops working at once),
     and **Remove** deletes the collector and its devices; its events stay.
2. On the remote ONO, add the shown settings to its config file and restart it:

   ```toml
   [federation]
   central_url = "https://central.example:8787"
   token_file = "C:/ProgramData/ONO/secrets/collector-token.txt"   # or token = "onoc_..."
   # ca_file = "C:/ProgramData/ONO/central-cert.pem"               # for a self-signed central
   # interval_seconds = 60
   ```

3. The collector appears as **Reporting** within a minute.
   - On the remote, the Collectors page says where it reports and whether the last report worked.

### HTTPS and certificates

- The central must be reachable over HTTPS. Plain `http://` is accepted only to a loopback address,
  for testing.
- If the central uses ONO's generated self-signed certificate, copy that certificate to the remote
  and set `ca_file` to it. That file is `ono-tls-cert.pem`, next to the central's config file.
- With `ca_file` set, only certificates that chain to that file are trusted, not the public CAs.
- Redirects are not followed.
- The host name in `central_url` must be one the central accepts, as for a browser. If it is not
  in `[server] allowed_hosts`, the central refuses the report with HTTP 421 and the remote shows
  "unknown host name".
- The central needs `server.tls = true` and a listen address the remotes can reach. A non-loopback
  listen address already requires `server.token`. Collector tokens are separate from user accounts
  and API tokens: they can only send reports.

## Where it shows

- **Collectors** page: each collector's state, version, address, last report, devices (with the
  number down) and its own open-alert count. **Devices** lists what it reported, and **All their
  devices** searches every collector.
- **Overview:** a Remote collectors tile (reporting, silent, devices there).
- **Events:** forwarded events, plus Collector silent and Collector reporting again.
- **Summary report:** a Remote collectors section.
- **Metrics:** `ono_collector_up{collector,id}` and `ono_collector_devices{collector,id}`.

## Who sees what

- Viewers can see collectors and their devices.
- Adding, re-keying and removing collectors needs an administrator of all sites.
- Accounts limited to some sites do not see collectors.
- On the remote, the federation settings are config file only. The API refuses changes to
  `central_url`, `token`, `token_file` and `ca_file`, because they decide where data is sent, and
  shows the token redacted.

## Limits

- At most 200 collectors per central.
- At most 20,000 devices and 1,000 events per report; a remote sends at most 5,000 devices and 500
  events.
- A report body is at most 8 MiB.
- Text from collectors is cleaned of control characters and shortened (names 200, subjects 300,
  messages 2000 characters).
- Event times are kept, but never later than the time of receipt.

## Not yet

- Traffic from remote collectors (flows and top talkers) stays on each remote. The central shows
  their flow totals in the summary only.
- Remote devices are listed per collector and are not merged into the central inventory, map or
  device search.
- No measurements yet of many collectors or large reports.
