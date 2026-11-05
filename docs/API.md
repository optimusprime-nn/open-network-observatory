# HTTP API (v1)

Served by `ono serve` (and the Windows service / OPNsense daemon) at the `[server] listen`
address. All responses are JSON. When `[server] token` is set every `/api/` request needs
`Authorization: Bearer <token>`. Time values are Unix milliseconds (UTC). Counters are
unsigned; values that were not observed are `null`, never `0`.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/v1/health` | `{status, version, uptime_s}` — no auth required |
| GET | `/api/v1/stats` | collector, decoder, discovery and storage counters |
| GET | `/api/v1/devices` | inventory list (`?q=` filter, `?limit=`, `?offset=`) |
| GET | `/api/v1/devices/{id}` | one device: addresses, MACs, services, interfaces, neighbors, traffic summary |
| PATCH | `/api/v1/devices/{id}` | set `label`, `kind`, `notes`, `monitored` (`true`, `false` or `"auto"`) |
| GET | `/api/v1/topology` | `{nodes:[...], edges:[...]}` for the network map |
| GET | `/api/v1/traffic/top` | `?minutes=60&by=talkers\|conversations\|ports\|protocols\|exporters&limit=20` |
| GET | `/api/v1/traffic/series` | `?minutes=60&device={id}` per-minute bytes/packets |
| GET | `/api/v1/flows` | recent raw flows `?minutes=5&ip=&port=&limit=200` |
| GET | `/api/v1/exporters` | NetFlow exporters with sequence/template health |
| GET | `/api/v1/devices/{id}/availability` | `?days=7` state, uptime %, hourly check buckets |
| GET | `/api/v1/events` | `?limit=&since=&kind=&device=&open=true&min=warning` → `{events, open_alerts}` |
| POST | `/api/v1/events/ack` | `{ids:[...]}`; empty list acknowledges all |
| POST | `/api/v1/alerts/test` | send a test message to every configured destination; per-destination results |
| GET | `/api/v1/logs` | syslog and trap lines `?device=&ip=&max_severity=&q=&limit=` |
| GET | `/api/v1/overview` | inventory, traffic and alert counts, monitored devices that are down |
| POST | `/api/v1/discovery/run` | start a discovery pass now (`{networks?:[...]}`); 202 |
| GET | `/api/v1/discovery/status` | running/idle, progress, last run |
| GET | `/api/v1/config` | effective config with secrets redacted |
| PUT | `/api/v1/config` | replace config (same shape); written to `ono.toml`, applied on restart of affected subsystems |

## Topology

```json
{
  "nodes": [{"id": 12, "label": "core-sw1", "kind": "switch", "ip": "10.0.0.2",
             "vendor": "Cisco", "status": "up", "last_seen": 1700000000000}],
  "edges": [{"from": 12, "to": 40, "kind": "lldp", "from_port": "Gi1/0/1",
             "to_port": "eth0", "bytes_per_s": 123456, "confidence": "high"}]
}
```

`kind` for nodes: `router`, `switch`, `firewall`, `access_point`, `server`, `workstation`,
`printer`, `phone`, `iot`, `unknown`. Edge `kind`: `lldp`, `cdp`, `fdb` (MAC learned on a
switch port), `arp` (layer-3 adjacency via a router/gateway), `flow` (traffic seen only), with
`confidence` `high` (LLDP/CDP), `medium` (FDB), `low` (ARP/flow inference).
