# Traffic analysis

The **Analysis** page (next to Traffic) breaks the traffic of a period down
by what it is and where it goes. It is built from the per-minute traffic ONO
already keeps from NetFlow, IPFIX and sFlow, so it covers the same period as
the traffic history (`aggregate_retention_days`, 30 days by default). Pick
the last 15 minutes up to the last 30 days; the page refreshes every minute.

## What it shows

| Card | What it is |
| --- | --- |
| Categories | The whole period split into Web, File sharing, Peer-to-peer, VPN, Email, Streaming, Network services and so on (the six largest and Other) |
| Top talkers | The 15 busiest source → destination pairs as a flow diagram; band width is traffic. Outside addresses show their country code (`185.199.111.133 · US`). Click a device to open it |
| Protocols | TCP, UDP, ICMP, ESP, GRE... by traffic |
| Applications | Named services by traffic: TLS, QUIC, DNS, SMB, IMAPS, WireGuard, RTSP... |
| Flows by application | The same applications by number of flows (DNS and NTP make many small ones) |
| Average flow size | Bytes per flow, for applications with at least 5 flows (backups, video and VPN tunnels stand out) |
| Unrecognised ports | The busiest ports ONO has no name for (counted as Other above) |
| Countries | A world map shaded by traffic, and the busiest countries with their share, flows and number of addresses |

## How applications are named

Flow records carry addresses, ports and counters, not payload. ONO names
an application from the IP protocol and the flow's service port: TCP 993 is
IMAPS, UDP 51820 is WireGuard, TCP 443 is TLS. The service port is the one of
the flow's two ports that names a known service (so a torrent peer connecting
from port 1919 to your server on 51413 counts as BitTorrent), and the lower
port when neither or both do (clients usually use high ports). This is
decided as traffic is stored, so a change applies to new traffic. So:

- Encrypted traffic shows as what its port says (TLS, QUIC), not the
  website or app inside it.
- A service on a non-standard port is not recognised (it is listed under
  Unrecognised ports).
- The table covers the common ports of home and small-office networks; it is
  in `crates/ono-core/src/apps.rs`. Protocol number 0 shows as "Unknown (0)": exporters
  send it when they leave the field empty.

Traffic seen by several exporters (a switch and the firewall both exporting
the same flows) is counted once per exporter, as on the Traffic page.

## Countries

Only public addresses get a country; private, CGNAT, link-local and
multicast addresses are left out. Lookups are local, from an IP-to-country
database in MaxMind format (`.mmdb`):

- **By default** ONO downloads DB-IP's free *IP to Country Lite* database
  (CC BY 4.0, about 8 MB) from download.db-ip.com shortly after it starts and
  again once a month, into its state directory (`dbip-country-lite.mmdb` next
  to the database). The page credits DB-IP as the licence asks.
- **Your own file:** set `[geo] file` to a `.mmdb` country database, such as
  MaxMind GeoLite2-Country (free account at maxmind.com) or a DB-IP file you
  downloaded. ONO then never downloads anything for geo.
- **Off:** `[geo] auto_download = false` (or untick *Countries of addresses*
  on the OPNsense plugin's NetFlow tab) stops the download; `[geo] enabled =
  false` turns country lookups off.

ONO reloads the file when it changes. Without a database the Countries card
says so, with the download error if there was one; the rest of the page works
as before.

The world map's outlines are Natural Earth's 1:110m countries (public
domain), built into ONO; the dashboard fetches nothing from the internet.

## Site-limited accounts

An account limited to some sites sees only traffic to or from its sites'
devices on this page, as on the Traffic page.
