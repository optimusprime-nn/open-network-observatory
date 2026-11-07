# Federation: several ONO installations, one dashboard

Each site can run its own ONO: it discovers the local network, collects its flows, monitors its
devices, and keeps working when the link to head office is down. Any number of these **remote
collectors** report to one **central** ONO, which shows:

- every collector's devices, in the device list and on the map next to its own
- every collector's traffic: throughput over time and its top talkers, conversations, services
  and protocols
- whether each collector is reporting
- all their events, delivered through the central's own alert channels (webhooks, ntfy, email)

Status: implemented. It has been tested in three ways:
- in-process on loopback, over HTTP and over HTTPS with a self-signed certificate
- with two ONO processes on one PC
- with the seeded collector in `ono demo`

It has not been run between separate machines or across a WAN yet.

## How it works

- A remote collector sends a report every `interval_seconds` (default 60):
  - its devices: name, address, type, vendor, site, tags, up/down, last seen (up to 5000)
  - the map links between those devices (LLDP/CDP, switch ports, inferred), up to 20,000
  - a summary of its own counts: devices, flows, open alerts
  - its traffic per minute since its last good report, from 5 minutes earlier for late flow
    records (the last hour on its first report, at most a day after an outage)
  - its top talkers, conversations, services and protocols over the last hour (20 each)
  - its `dashboard_url`, when set, so the central can link to it
  - the events since its last report (up to 500 per report; more wait for the next one)
- **Push, not pull.** The remote opens the connection, so a branch behind NAT only needs outbound
  HTTPS to the central.
- **Flow searches.** Raw flow records stay on each collector. The remote also keeps a request
  open to the central (a long poll, renewed every 25 seconds, with the same collector token).
  When someone on the central searches a collector's flows, the search is handed out on that
  request, the remote runs it on its own database and sends back the rows. A remote can switch
  this off with `answer_flow_searches = false`.
- **Devices and links.** The central replaces that collector's devices and links with each
  report.
- **Traffic.** Each minute is stored per collector. A minute sent again replaces the stored
  one, so overlapping and retried reports never count traffic twice. Collector traffic is kept
  as long as the central's own per-minute traffic (`storage` aggregate retention). The top
  lists are replaced with each report; they always cover the collector's last hour.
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
   # dashboard_url = "https://ono.branch.example:8787"             # linked from the central
   # answer_flow_searches = true                                    # let the central search raw flows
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
  number down), traffic in the last hour, its own open-alert count and **Open ↗** to its own
  dashboard. **Devices** opens the device list at that collector; **All their devices** searches
  every collector.
- **Devices:** **Where** chooses this ONO, **Everywhere**, or one collector. Remote devices
  carry the collector's name and open a read-only panel (edit them on the collector). A search
  on this ONO alone says when collectors have more matches.
- **Network map:** **Remote collectors** adds every collector's devices and links. Their site is
  shown as "collector · site", and the site filter has one choice per collector.
- **Traffic:** the source can be this ONO, **Every site** (throughput added up, with a table by
  source), or one collector (its throughput and its top lists, with when they were reported).
  With one collector chosen, **Search** asks it for its flow records: up to 200 of the chosen
  period (at most 24 hours), filtered by IP and port, usually within a second. Clicking a talker
  or conversation searches for that address.
- **Overview:** a Remote collectors tile (reporting, silent, devices there).
- **Events:** forwarded events, plus Collector silent and Collector reporting again.
- **Summary report:** a Remote collectors section with each collector's traffic in the period,
  and the remote collectors' total next to this ONO's own traffic.
- **Metrics:** `ono_collector_up{collector,id}`, `ono_collector_devices{collector,id}`,
  `ono_collector_last_report_seconds{collector,id}` (Unix time) and
  `ono_collector_traffic_bytes_last_hour{collector,id}` (the collector's per-minute totals added up).

## Who sees what

- Viewers can see collectors and their devices.
- Adding, re-keying and removing collectors needs an administrator of all sites.
- Accounts limited to some sites do not see collectors.
- Viewers can search collectors' flow records. Every search is in the audit log
  (`federation_flow_search`, with the collector, period and filters).
- On the remote, the federation settings are config file only. The API refuses changes to
  `central_url`, `token`, `token_file` and `ca_file`, because they decide where data is sent, and
  shows the token redacted.

## Limits

- At most 200 collectors per central.
- At most 20,000 devices, 20,000 links, 1,500 traffic minutes and 1,000 events per report, and
  256 KiB of top lists; a remote sends at most 5,000 devices and 500 events.
- The map can number devices from collectors with ids below 4096: a central where more than 4,095
  collectors have ever been added shows the later ones in the device list, but not on the map.
- A report body is at most 8 MiB.
- Flow searches: at most 1,000 rows and 24 hours per search, 4 waiting per collector, a
  2 MiB answer; the central waits 20 seconds for the answer (`wait`, 1-60).
- Text from collectors is cleaned of control characters and shortened (names 200, subjects 300,
  messages 2000 characters).
- Event times are kept, but never later than the time of receipt.

## Not yet

- The central searches one collector's flow records at a time, not every collector at once.
- Top lists from collectors cover their last hour only, whatever window the Traffic page shows.
- Remote devices are not merged with local devices that have the same address, and are not in
  the central's reports, metrics or site permissions (accounts limited to sites see no remote
  data).
- No measurements yet of many collectors or large reports.
